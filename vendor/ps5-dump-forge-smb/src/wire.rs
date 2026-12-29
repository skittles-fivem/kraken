//! SMB2 messages on one TCP connection (direct TCP: a 4-byte length, then the message).

use crate::{Entry, ntlm};
use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::io::{self, Read, Write};
use std::net::TcpStream;

const NEGOTIATE: u16 = 0;
const SESSION_SETUP: u16 = 1;
const TREE_CONNECT: u16 = 3;
const CREATE: u16 = 5;
const CLOSE: u16 = 6;
const FLUSH: u16 = 7;
const READ: u16 = 8;
const WRITE: u16 = 9;
const IOCTL: u16 = 11;
const QUERY_DIRECTORY: u16 = 14;
const QUERY_INFO: u16 = 16;
const SET_INFO: u16 = 17;
const MORE_PROCESSING: u32 = 0xC000_0016;
const PENDING: u32 = 0x0000_0103;
const NO_MORE_FILES: u32 = 0x8000_0006;
const END_OF_FILE: u32 = 0xC000_0011;
const BUFFER_OVERFLOW: u32 = 0x8000_0005;
/// The largest read or write at once (multi-credit, SMB 2.1's large MTU).
const READ_MAX: usize = 1 << 20;
/// kraken-mount: so many reads or writes of one call are under way at once, or the line stands idle for a round trip
/// after each.
const PIPE: usize = 4;
/// kraken-mount: the dialects offered: 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1.
const DIALECTS: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, SMB311];
const SMB311: u16 = 0x0311;
const SIGNED: u32 = 8;

/// How [`Conn::create`] opens a path; `Delete`/`DeleteDir` delete when closed.
#[derive(Clone, Copy)]
pub(crate) enum Open {
    Read { pipe: bool },
    NewFile,
    /// kraken-mount: a file that is there, for more writes.
    Write,
    NewDir,
    Rename,
    Delete,
    DeleteDir,
}

/// The body is what follows the 64-byte header.
pub(crate) struct Req {
    cmd: u16,
    tree: u32,
    body: Vec<u8>,
    charge: u16,
}

pub(crate) struct Resp {
    pub status: u32,
    pub head: Vec<u8>,
    /// Header included: offsets in bodies count from the header.
    pub msg: Vec<u8>,
}

impl Resp {
    fn u16(&self, at: usize) -> usize {
        self.msg
            .get(64 + at..66 + at)
            .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize)
    }
    fn u32(&self, at: usize) -> u32 {
        self.msg
            .get(64 + at..68 + at)
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    fn u64(&self, at: usize) -> u64 {
        self.msg
            .get(64 + at..72 + at)
            .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    fn bytes(&self, off: usize, len: usize) -> io::Result<&[u8]> {
        self.msg
            .get(off..off.saturating_add(len))
            .ok_or_else(|| bad("a short reply"))
    }
    /// `len` bytes at the server's offset `off`, which must point past the reply's fixed part.
    fn data(&self, off: usize, len: usize, fixed: usize) -> io::Result<&[u8]> {
        if len == 0 {
            return Ok(&[]);
        }
        if off < 64 + fixed {
            return Err(bad("a reply whose data overlaps its header"));
        }
        self.bytes(off, len)
    }
}

/// Replies skipped while one request waits (interim or late ones), so none holds a job forever.
const MAX_SKIPPED: usize = 64;

impl Req {
    pub(crate) fn close(tree: u32, id: &[u8; 16]) -> Req {
        let mut b = vec![24, 0, 0, 0, 0, 0, 0, 0];
        b.extend_from_slice(id);
        Req {
            cmd: CLOSE,
            tree,
            body: b,
            charge: 1,
        }
    }
}

pub(crate) struct Conn {
    tcp: TcpStream,
    next_id: u64,
    credits: u32,
    session: u64,
    sign_key: Option<[u8; 16]>,
    dialect: u16,
    large_mtu: bool,
    max_read: usize,
    max_write: usize,
    sign_required: bool,
    /// kraken-mount: SMB 3.1.1's running hash of the negotiate and session setup messages; both sides derive the
    /// signing key from it, so a message changed on the way (a downgrade) fails the login.
    preauth: Option<[u8; 64]>,
    /// kraken-mount: an I/O error left the stream who knows where: every later call fails at once.
    broken: bool,
}

fn written(n: usize, len: usize) -> io::Result<usize> {
    match n {
        0 => Err(bad("a WRITE that wrote nothing")),
        n if n > len => Err(bad("a WRITE that wrote more than was sent")),
        n => Ok(n),
    }
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("SMB: {what}"))
}

pub(crate) fn status_error(status: u32, what: &str) -> io::Error {
    use io::ErrorKind::*;
    let (kind, text) = match status {
        0xC000_0034 | 0xC000_003A | 0xC000_000F => (NotFound, "not found"),
        0xC000_00CC => (NotFound, "no such share"),
        0xC000_0022 => (PermissionDenied, "access denied"),
        0xC000_006D => (PermissionDenied, "wrong user name or password"),
        0xC000_006E | 0xC000_0072 | 0xC000_0193 => (PermissionDenied, "the account can't log in"),
        0xC000_00BB => (Unsupported, "not supported by the server"),
        0xC000_0035 => (AlreadyExists, "already exists"),
        0xC000_007F => (StorageFull, "the disk is full"),
        0xC000_00A2 => (ReadOnlyFilesystem, "the share is read only"),
        0xC000_0043 => (ResourceBusy, "in use"),
        0xC000_0101 => (DirectoryNotEmpty, "the folder isn't empty"),
        0xC000_00BA => (IsADirectory, "a folder"),
        0xC000_0103 => (NotADirectory, "not a folder"),
        _ => (Other, "failed"),
    };
    io::Error::new(kind, format!("{what}: {text} (NT status 0x{status:08X})"))
}

/// kraken-mount: `write_all` that waits for a dead line once. A send that ran out of time after a part of it went is a
/// short write, no error, and the rest would wait as long again. In small pieces, so a line that is only slow is none.
fn send_all(tcp: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let limit = tcp.write_timeout()?;
    for mut piece in data.chunks(64 << 10) {
        while !piece.is_empty() {
            let t0 = std::time::Instant::now();
            match tcp.write(piece) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) if n < piece.len() && limit.is_some_and(|l| t0.elapsed() >= l) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(n) => piece = &piece[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

impl Conn {
    pub(crate) fn new(tcp: TcpStream) -> Conn {
        Conn {
            tcp,
            next_id: 0,
            credits: 1,
            session: 0,
            sign_key: None,
            dialect: 0,
            large_mtu: false,
            max_read: 65536,
            max_write: 65536,
            sign_required: false,
            preauth: Some([0; 64]),
            broken: false,
        }
    }

    fn hash(&mut self, msg: &[u8]) {
        if let Some(h) = &mut self.preauth {
            *h = Sha512::new().chain_update(&h[..]).chain_update(msg).finalize().into();
        }
    }

    pub(crate) fn send(&mut self, r: Req) -> io::Result<Resp> {
        let id = self.post(r)?;
        Ok(self.reply(&[id])?.1)
    }

    /// kraken-mount: runs `f` on a connection that is good, and gives that up after an error of the line.
    fn line<T>(&mut self, f: impl FnOnce(&mut Conn) -> io::Result<T>) -> io::Result<T> {
        if self.broken {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "SMB: the connection was lost"));
        }
        f(self).inspect_err(|_| self.broken = true)
    }

    /// Sends a request; its reply comes from [`Conn::reply`] under the message id returned.
    fn post(&mut self, r: Req) -> io::Result<u64> {
        let charge = if self.dialect >= 0x0210 {
            r.charge.max(1)
        } else {
            0
        };
        let id = self.next_id;
        self.next_id += u64::from(charge.max(1));
        self.credits = self.credits.saturating_sub(u32::from(charge.max(1)));
        let mut m = Vec::with_capacity(64 + r.body.len());
        m.extend_from_slice(b"\xFESMB");
        m.extend_from_slice(&64u16.to_le_bytes());
        m.extend_from_slice(&charge.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&r.cmd.to_le_bytes());
        m.extend_from_slice(&64u16.to_le_bytes()); // credits asked for
        // SMB 3.1.1 wants the tree connect signed always (MS-SMB2 3.2.4.1.1).
        let wanted = self.sign_required || (self.dialect == SMB311 && r.cmd == TREE_CONNECT);
        let key = self.sign_key.filter(|_| wanted && r.cmd != SESSION_SETUP);
        m.extend_from_slice(&(if key.is_some() { SIGNED } else { 0 }).to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&id.to_le_bytes());
        m.extend_from_slice(&0xFEFFu32.to_le_bytes());
        m.extend_from_slice(&r.tree.to_le_bytes());
        m.extend_from_slice(&self.session.to_le_bytes());
        m.extend_from_slice(&[0; 16]);
        m.extend_from_slice(&r.body);
        if let Some(key) = key {
            let mac = signature(self.dialect, &key, &m);
            m[48..64].copy_from_slice(&mac);
        }
        self.hash(&m);
        let len = u32::try_from(m.len()).map_err(|_| bad("a request too large"))?;
        self.line(|c| {
            send_all(&mut c.tcp, &len.to_be_bytes())?;
            send_all(&mut c.tcp, &m)
        })?;
        Ok(id)
    }

    /// The next final reply to one of the requests `ids`, and which of them it answers: they come in any order.
    fn reply(&mut self, ids: &[u64]) -> io::Result<(usize, Resp)> {
        self.line(|c| c.read_reply(ids))
    }

    fn read_reply(&mut self, ids: &[u64]) -> io::Result<(usize, Resp)> {
        let mut skipped = 0;
        loop {
            let mut n = [0u8; 4];
            self.tcp.read_exact(&mut n)?;
            let len = (u32::from_be_bytes(n) & 0x00FF_FFFF) as usize;
            // Grown as bytes arrive: a server naming 16 MiB and stalling costs no 16 MiB.
            let mut msg = Vec::with_capacity(len.min(2 << 20));
            (&mut self.tcp).take(len as u64).read_to_end(&mut msg)?;
            if msg.len() != len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if len < 64 || &msg[..4] != b"\xFESMB" {
                // Out of step: a connection-level error, so the session cache logs in afresh.
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "SMB: not an SMB2 reply",
                ));
            }
            let status = u32::from_le_bytes(msg[8..12].try_into().unwrap());
            let granted = u16::from_le_bytes([msg[14], msg[15]]);
            self.credits = self.credits.saturating_add(u32::from(granted));
            let flags = u32::from_le_bytes(msg[16..20].try_into().unwrap());
            let mid = u64::from_le_bytes(msg[24..32].try_into().unwrap());
            let which = ids.iter().position(|i| *i == mid);
            let Some(which) = which.filter(|_| status != PENDING || flags & 2 == 0) else {
                skipped += 1;
                if skipped > MAX_SKIPPED {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "SMB: no final reply",
                    ));
                }
                continue;
            };
            let head = msg[..64].to_vec();
            return Ok((which, Resp { status, head, msg }));
        }
    }

    /// kraken-mount: moves `len` bytes in pieces of at most `max`, up to [`PIPE`] of them under way. `req` makes the
    /// request of a piece (its offset and length), `got` takes the reply and tells how much of it was moved. Returns
    /// what was moved from the start without a gap. After an error no more is asked for, but every reply under way is
    /// waited for, so the next call finds the stream in step.
    fn pieces(
        &mut self,
        len: usize,
        max: usize,
        req: impl Fn(usize, usize) -> Req,
        mut got: impl FnMut(usize, usize, &Resp) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let (mut next, mut whole, mut failed) = (0, len, None);
        let (mut ids, mut under_way) = (Vec::new(), Vec::new());
        loop {
            while failed.is_none() && next < whole && ids.len() < PIPE {
                // Every credit covers 64 KiB; ask for no more than the credits we hold.
                let credits = if self.large_mtu { self.credits as usize } else { usize::from(self.credits > 0) };
                let n = (whole - next).min(max).min(if ids.is_empty() { credits.max(1) * 65536 } else { usize::MAX });
                if !ids.is_empty() && credits < n.div_ceil(65536) {
                    break;
                }
                ids.push(self.post(req(next, n))?);
                under_way.push((next, n));
                next += n;
            }
            if ids.is_empty() {
                return failed.map_or(Ok(whole.min(next)), Err);
            }
            let (i, r) = self.reply(&ids)?;
            ids.remove(i);
            let (at, n) = under_way.remove(i);
            match got(at, n, &r) {
                Ok(m) if m < n => whole = whole.min(at + m),
                Ok(_) => {}
                Err(e) => failed = failed.or(Some(e)),
            }
        }
    }

    pub(crate) fn negotiate(&mut self) -> io::Result<()> {
        let r = self.send(Conn::negotiate_req()?)?;
        if r.status != 0 {
            return Err(status_error(r.status, "negotiate"));
        }
        self.sign_required = r.u16(2) & 2 != 0;
        self.dialect = r.u16(4) as u16;
        if !DIALECTS.contains(&self.dialect) {
            return Err(bad("the server chose a dialect we didn't offer"));
        }
        if self.dialect == SMB311 {
            self.hash(&r.msg);
        } else {
            self.preauth = None;
        }
        self.large_mtu = self.dialect >= 0x0210 && r.u32(24) & 4 != 0;
        let cap = |max: u32| {
            let max = max as usize;
            if self.large_mtu {
                max.min(READ_MAX)
            } else {
                max.min(65536)
            }
        };
        self.max_read = cap(r.u32(32));
        self.max_write = cap(r.u32(36));
        // A zero size would make every READ and WRITE move nothing, forever.
        if self.max_read == 0 || self.max_write == 0 {
            return Err(bad("the server allows no reads or writes (max size 0)"));
        }
        Ok(())
    }

    pub(crate) fn negotiate_req() -> io::Result<Req> {
        let mut b = Vec::new();
        b.extend_from_slice(&36u16.to_le_bytes());
        b.extend_from_slice(&(DIALECTS.len() as u16).to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes()); // signing enabled
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&4u32.to_le_bytes()); // large MTU
        let mut guid = [0u8; 16];
        getrandom::fill(&mut guid).map_err(|e| io::Error::other(e.to_string()))?;
        b.extend_from_slice(&guid);
        // SMB 3.1.1's one context, which every such client must send: the hash (SHA-512) and a salt. No context for
        // encryption or signing: none of the first, AES-CMAC for the second.
        let contexts = (64 + 36 + 2 * DIALECTS.len()).next_multiple_of(8);
        b.extend_from_slice(&(contexts as u32).to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes()); // context count, reserved
        for d in DIALECTS {
            b.extend_from_slice(&d.to_le_bytes());
        }
        b.resize(contexts - 64, 0);
        for v in [1u16, 38, 0, 0, 1, 32, 1] {
            b.extend_from_slice(&v.to_le_bytes()); // type, length, reserved (4), hash count, salt length, SHA-512
        }
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
        b.extend_from_slice(&salt);
        Ok(Req {
            cmd: NEGOTIATE,
            tree: 0,
            body: b,
            charge: 0,
        })
    }

    pub(crate) fn login(&mut self, user: &str, pass: &str) -> io::Result<()> {
        let r = self.setup(&ntlm::negotiate())?;
        if r.status != MORE_PROCESSING {
            return Err(status_error(r.status, "log in"));
        }
        self.hash(&r.msg);
        self.session = u64::from_le_bytes(r.head[40..48].try_into().unwrap());
        let challenge = r.data(r.u16(4), r.u16(6), 8)?.to_vec();
        let (token, key) = ntlm::authenticate(&challenge, user, pass)?;
        let r = self.setup(&token)?;
        // The hash stops before this last reply; nothing after it is hashed.
        let preauth = self.preauth.take();
        if r.status != 0 {
            return Err(self.refused(r.status, "log in"));
        }
        if r.u16(2) & 4 != 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "SMB: the server requires encryption, which Kraken doesn't have"));
        }
        let guest = r.u16(2) & 3 != 0; // IS_GUEST or IS_NULL
        let Some(key) = key.filter(|_| !guest) else { return Ok(()) };
        let key = signing_key(self.dialect, &key, preauth.as_ref());
        if self.dialect == SMB311 {
            let mut m = r.msg;
            let theirs: [u8; 16] = m[48..64].try_into().unwrap();
            m[48..64].fill(0);
            let flags = u32::from_le_bytes(m[16..20].try_into().unwrap());
            if flags & SIGNED == 0 || signature(self.dialect, &key, &m) != theirs {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SMB: the server's login reply isn't signed as it should be"));
            }
        }
        self.sign_key = Some(key);
        Ok(())
    }

    /// A server or share that insists on encryption turns even the right password away with "access denied".
    fn refused(&self, status: u32, what: &str) -> io::Error {
        if status == 0xC000_0022 && self.dialect >= 0x0300 {
            return status_error(status, &format!("{what} (does the server require encryption? Kraken has none)"));
        }
        status_error(status, what)
    }

    fn setup(&mut self, token: &[u8]) -> io::Result<Resp> {
        let mut b = vec![25, 0, 0, 1]; // structure size, flags, signing enabled
        b.extend_from_slice(&0u32.to_le_bytes()); // capabilities
        b.extend_from_slice(&0u32.to_le_bytes()); // channel
        b.extend_from_slice(&(64u16 + 24).to_le_bytes());
        b.extend_from_slice(&(token.len() as u16).to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(token);
        self.send(Req {
            cmd: SESSION_SETUP,
            tree: 0,
            body: b,
            charge: 1,
        })
    }

    pub(crate) fn tree_connect(&mut self, unc: &str) -> io::Result<u32> {
        let path = ntlm::utf16(unc);
        let mut b = vec![9, 0, 0, 0];
        b.extend_from_slice(&(64u16 + 8).to_le_bytes());
        b.extend_from_slice(&(path.len() as u16).to_le_bytes());
        b.extend_from_slice(&path);
        let r = self.send(Req {
            cmd: TREE_CONNECT,
            tree: 0,
            body: b,
            charge: 1,
        })?;
        if r.status != 0 {
            return Err(self.refused(r.status, unc));
        }
        Ok(u32::from_le_bytes(r.head[36..40].try_into().unwrap()))
    }
}

/// kraken-mount: HMAC-SHA256 up to SMB 2.1, AES-128-CMAC from 3.0 on; `m` with a zero signature field.
fn signature(dialect: u16, key: &[u8; 16], m: &[u8]) -> [u8; 16] {
    if dialect >= 0x0300 {
        let mut mac = <Cmac<Aes128> as KeyInit>::new_from_slice(key).expect("16-byte key");
        mac.update(m);
        return mac.finalize().into_bytes().into();
    }
    hmac_sha256(key, &[m])
}

/// kraken-mount: the login's session key itself up to SMB 2.1, a key derived from it (SP800-108, MS-SMB2 3.1.4.2) after.
fn signing_key(dialect: u16, session: &[u8; 16], preauth: Option<&[u8; 64]>) -> [u8; 16] {
    let (label, context): (&[u8], &[u8]) = match preauth {
        _ if dialect < 0x0300 => return *session,
        Some(h) if dialect == SMB311 => (b"SMBSigningKey\0", h),
        _ => (b"SMB2AESCMAC\0", b"SmbSign\0"),
    };
    hmac_sha256(session, &[&1u32.to_be_bytes(), label, &[0], context, &128u32.to_be_bytes()])
}

/// The first 16 bytes.
fn hmac_sha256(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("16-byte key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes()[..16].try_into().unwrap()
}

fn filetime_to_unix(ft: u64) -> i64 {
    (ft / 10_000_000) as i64 - 11_644_473_600
}

impl Conn {
    pub(crate) fn create(
        &mut self,
        tree: u32,
        name: &str,
        how: Open,
    ) -> io::Result<([u8; 16], Entry)> {
        let name16 = ntlm::utf16(name);
        // Dispositions FILE_OPEN 1, FILE_CREATE 2. Options: DIRECTORY 1, NON_DIRECTORY 0x40,
        // DELETE_ON_CLOSE 0x1000, OPEN_REPARSE_POINT 0x20_0000 (a delete removes a link itself).
        let (access, disposition, options): (u32, u32, u32) = match how {
            Open::Read { pipe: true } => (0x0012_019F, 1, 0),
            Open::Read { pipe: false } => (0x0012_0089, 1, 0),
            Open::NewFile => (0x0013_019F, 2, 0x40),
            Open::Write => (0x0013_019F, 1, 0x40),
            Open::NewDir => (0x0012_0089, 2, 1),
            Open::Rename => (0x0011_0080, 1, 0),
            Open::Delete => (0x0011_0080, 1, 0x0020_1040),
            Open::DeleteDir => (0x0011_0080, 1, 0x0020_1001),
        };
        let mut b = vec![57, 0, 0, 0];
        b.extend_from_slice(&2u32.to_le_bytes()); // impersonation
        b.extend_from_slice(&[0; 16]); // create flags, reserved
        b.extend_from_slice(&access.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes()); // attributes
        b.extend_from_slice(&7u32.to_le_bytes()); // share read | write | delete
        b.extend_from_slice(&disposition.to_le_bytes());
        b.extend_from_slice(&options.to_le_bytes());
        b.extend_from_slice(&(64u16 + 56).to_le_bytes());
        b.extend_from_slice(&(name16.len() as u16).to_le_bytes());
        b.extend_from_slice(&[0; 8]); // no create contexts
        b.extend_from_slice(&name16);
        if name16.is_empty() {
            b.push(0);
        }
        let r = self.send(Req {
            cmd: CREATE,
            tree,
            body: b,
            charge: 1,
        })?;
        if r.status != 0 {
            return Err(status_error(
                r.status,
                if name.is_empty() { "the share" } else { name },
            ));
        }
        let e = Entry {
            name: String::new(),
            dir: r.u32(56) & 0x10 != 0,
            size: r.u64(48),
            mtime: filetime_to_unix(r.u64(24)),
            link: r.u32(56) & REPARSE_POINT != 0,
        };
        Ok((r.bytes(64 + 64, 16)?.try_into().unwrap(), e))
    }

    /// One batch of FileDirectoryInformation; `None` once there are no more.
    pub(crate) fn query_dir(
        &mut self,
        tree: u32,
        id: &[u8; 16],
        restart: bool,
    ) -> io::Result<Option<Vec<Entry>>> {
        let pattern = ntlm::utf16("*");
        let mut b = vec![33, 0, 1, u8::from(restart)];
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(id);
        b.extend_from_slice(&(64u16 + 32).to_le_bytes());
        b.extend_from_slice(&(pattern.len() as u16).to_le_bytes());
        b.extend_from_slice(&65536u32.to_le_bytes());
        b.extend_from_slice(&pattern);
        let r = self.send(Req {
            cmd: QUERY_DIRECTORY,
            tree,
            body: b,
            charge: 1,
        })?;
        if r.status == NO_MORE_FILES {
            return Ok(None);
        }
        if r.status != 0 {
            return Err(status_error(r.status, "list a folder"));
        }
        let mut buf = r.data(r.u16(2), r.u32(4) as usize, 8)?;
        let mut out = Vec::new();
        loop {
            if buf.len() < 64 {
                return Err(bad("a short folder entry"));
            }
            let u32at = |at: usize| u32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
            let u64at = |at: usize| u64::from_le_bytes(buf[at..at + 8].try_into().unwrap());
            let (next, name_len) = (u32at(0) as usize, u32at(60) as usize);
            if name_len % 2 != 0 {
                return Err(bad("a folder entry with an odd name length"));
            }
            let name = buf
                .get(64..64 + name_len)
                .ok_or_else(|| bad("a short folder entry"))?;
            let name: Vec<u16> = name
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            out.push(Entry {
                name: String::from_utf16(&name).map_err(|_| bad("a name that isn't UTF-16"))?,
                dir: u32at(56) & 0x10 != 0,
                size: u64at(40),
                mtime: filetime_to_unix(u64at(24)),
                link: u32at(56) & REPARSE_POINT != 0,
            });
            if next == 0 {
                break;
            }
            // Past its own entry and within the batch, or the rest of the batch would be lost.
            if next < 64 + name_len || next > buf.len() {
                return Err(bad("a folder entry pointing outside its batch"));
            }
            buf = &buf[next..];
        }
        Ok(Some(out))
    }

    pub(crate) fn read(
        &mut self,
        tree: u32,
        id: &[u8; 16],
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        self.pieces(buf.len(), self.max_read, |at, len| {
            let mut b = vec![49, 0, 0x50, 0];
            b.extend_from_slice(&(len as u32).to_le_bytes());
            b.extend_from_slice(&(offset + at as u64).to_le_bytes());
            b.extend_from_slice(id);
            b.extend_from_slice(&[0; 16]); // minimum, channel, remaining, channel info
            b.push(0);
            Req { cmd: READ, tree, body: b, charge: len.div_ceil(65536) as u16 }
        }, |at, len, r| {
            if r.status == END_OF_FILE {
                return Ok(0);
            }
            if r.status != 0 {
                return Err(status_error(r.status, "read"));
            }
            let from = *r.msg.get(64 + 2).ok_or_else(|| bad("a short READ reply"))?;
            let data = r.data(from as usize, r.u32(4) as usize, 16)?;
            let n = data.len().min(len);
            buf[at..at + n].copy_from_slice(&data[..n]);
            Ok(n)
        })
    }

    pub(crate) fn write(
        &mut self,
        tree: u32,
        id: &[u8; 16],
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<usize> {
        self.pieces(bytes.len(), self.max_write, |at, len| {
            let mut b = Vec::with_capacity(48 + len);
            b.extend_from_slice(&[49, 0]);
            b.extend_from_slice(&(64u16 + 48).to_le_bytes()); // data offset
            b.extend_from_slice(&(len as u32).to_le_bytes());
            b.extend_from_slice(&(offset + at as u64).to_le_bytes());
            b.extend_from_slice(id);
            b.extend_from_slice(&[0; 16]); // channel, remaining, channel info, flags
            b.extend_from_slice(&bytes[at..at + len]);
            Req { cmd: WRITE, tree, body: b, charge: len.div_ceil(65536) as u16 }
        }, |_, len, r| {
            if r.status != 0 {
                return Err(status_error(r.status, "write"));
            }
            written(r.u32(4) as usize, len)
        })
    }

    pub(crate) fn flush(&mut self, tree: u32, id: &[u8; 16]) -> io::Result<()> {
        let mut b = vec![24, 0, 0, 0, 0, 0, 0, 0];
        b.extend_from_slice(id);
        let r = self.send(Req {
            cmd: FLUSH,
            tree,
            body: b,
            charge: 1,
        })?;
        match r.status {
            0 => Ok(()),
            s => Err(status_error(s, "flush")),
        }
    }

    /// `to` a `\`-separated share path; `replace` is FileRenameInformation's ReplaceIfExists.
    pub(crate) fn rename(
        &mut self,
        tree: u32,
        id: &[u8; 16],
        to: &str,
        replace: bool,
    ) -> io::Result<()> {
        let name = ntlm::utf16(to);
        let mut info = vec![0u8; 16]; // ReplaceIfExists, reserved, RootDirectory
        info[0] = u8::from(replace);
        info.extend_from_slice(&(name.len() as u32).to_le_bytes());
        info.extend_from_slice(&name);
        info.resize(info.len().max(24), 0); // the record is at least 24 bytes (MS-FSCC)
        let r = self.set_info(tree, id, 10, &info)?;
        match r {
            0 => Ok(()),
            s => Err(status_error(s, to)),
        }
    }

    fn set_info(&mut self, tree: u32, id: &[u8; 16], class: u8, info: &[u8]) -> io::Result<u32> {
        let mut b = vec![33, 0, 1, class]; // SMB2_0_INFO_FILE
        b.extend_from_slice(&(info.len() as u32).to_le_bytes());
        b.extend_from_slice(&(64u16 + 32).to_le_bytes());
        b.extend_from_slice(&[0; 6]); // reserved, additional information
        b.extend_from_slice(id);
        b.extend_from_slice(info);
        Ok(self
            .send(Req {
                cmd: SET_INFO,
                tree,
                body: b,
                charge: 1,
            })?
            .status)
    }

    /// FileFsFullSizeInformation's caller-available bytes.
    pub(crate) fn free_space(&mut self, tree: u32, id: &[u8; 16]) -> io::Result<u64> {
        let mut b = vec![41, 0, 2, 7]; // SMB2_0_INFO_FILESYSTEM, FileFsFullSizeInformation
        b.extend_from_slice(&64u32.to_le_bytes()); // output buffer length
        b.extend_from_slice(&[0; 16]); // input offset, reserved, input length, additional, flags
        b.extend_from_slice(id);
        let r = self.send(Req {
            cmd: QUERY_INFO,
            tree,
            body: b,
            charge: 1,
        })?;
        if r.status != 0 {
            return Err(status_error(r.status, "free space"));
        }
        let info = r.data(r.u16(2), r.u32(4) as usize, 8)?;
        let field = |at: usize| -> io::Result<u64> {
            info.get(at..at + 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                .ok_or_else(|| bad("a short free space reply"))
        };
        let units = field(8)?;
        let unit = info
            .get(24..32)
            .map(|b| {
                let spu = u32::from_le_bytes(b[..4].try_into().unwrap());
                let bps = u32::from_le_bytes(b[4..].try_into().unwrap());
                u64::from(spu) * u64::from(bps)
            })
            .ok_or_else(|| bad("a short free space reply"))?;
        Ok(units.saturating_mul(unit))
    }

    pub(crate) fn ioctl(
        &mut self,
        tree: u32,
        id: &[u8; 16],
        code: u32,
        input: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut b = vec![57, 0, 0, 0];
        b.extend_from_slice(&code.to_le_bytes());
        b.extend_from_slice(id);
        b.extend_from_slice(&(64u32 + 56).to_le_bytes());
        b.extend_from_slice(&(input.len() as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes()); // max input response
        b.extend_from_slice(&0u32.to_le_bytes()); // output offset
        b.extend_from_slice(&0u32.to_le_bytes()); // output count
        b.extend_from_slice(&65536u32.to_le_bytes()); // max output response
        b.extend_from_slice(&1u32.to_le_bytes()); // FSCTL
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(input);
        let r = self.send(Req {
            cmd: IOCTL,
            tree,
            body: b,
            charge: 1,
        })?;
        if r.status != 0 && r.status != BUFFER_OVERFLOW {
            return Err(status_error(r.status, "list shares"));
        }
        Ok(r.data(r.u32(32) as usize, r.u32(36) as usize, 48)?.to_vec())
    }
}

/// FILE_ATTRIBUTE_REPARSE_POINT (a server following links itself shows the target instead).
const REPARSE_POINT: u32 = 0x400;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_data_never_comes_from_the_header() {
        let mut msg = vec![0u8; 64 + 16];
        msg.extend_from_slice(b"data");
        let r = Resp {
            status: 0,
            head: msg[..64].to_vec(),
            msg,
        };
        assert_eq!(r.data(80, 4, 16).unwrap(), b"data");
        assert_eq!(r.data(0, 0, 16).unwrap(), b"");
        assert!(r.data(0, 4, 16).is_err()); // the header as file data
        assert!(r.data(79, 4, 16).is_err()); // inside the fixed part
        assert!(r.data(80, 5, 16).is_err()); // past the reply
    }

    /// A server that answers what `script` says for each request (its message id, command, offset and length).
    fn conn(credits: u32, script: impl FnOnce(&mut dyn FnMut() -> (u64, u16, u64, u32), &mut dyn FnMut(&[u8])) + Send + 'static) -> Conn {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut s, _) = l.accept().unwrap();
        let mut w = s.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut next = || {
                let mut n = [0u8; 4];
                s.read_exact(&mut n).unwrap();
                let mut m = vec![0u8; u32::from_be_bytes(n) as usize];
                s.read_exact(&mut m).unwrap();
                let at = |i: usize| u64::from_le_bytes(m[i..i + 8].try_into().unwrap());
                (at(24), u16::from_le_bytes([m[12], m[13]]), at(64 + 8), at(64 + 4) as u32)
            };
            script(&mut next, &mut |m| w.write_all(m).unwrap());
            let _ = s.read(&mut [0]);
        });
        let mut c = Conn::new(tcp);
        (c.dialect, c.large_mtu, c.max_read, c.max_write, c.credits) = (0x0210, true, 1 << 20, 1 << 20, credits);
        c
    }

    fn answer(id: u64, status: u32, credits: u16, body: &[u8]) -> Vec<u8> {
        let mut m = ((64 + body.len()) as u32).to_be_bytes().to_vec();
        m.extend_from_slice(b"\xFESMB\x40\0\0\0");
        m.extend_from_slice(&status.to_le_bytes());
        m.extend_from_slice(&[0, 0]);
        m.extend_from_slice(&credits.to_le_bytes());
        m.extend_from_slice(&(if status == PENDING { 3u64 } else { 1 }).to_le_bytes());
        m.extend_from_slice(&id.to_le_bytes());
        m.resize(68, 0);
        m.extend_from_slice(body);
        m
    }

    fn data(at: u64, n: u32) -> Vec<u8> {
        let mut b = vec![17, 0, 80, 0];
        b.extend_from_slice(&n.to_le_bytes());
        b.resize(16, 0);
        b.extend((at..at + u64::from(n)).map(|i| (i / 1000) as u8));
        b
    }

    /// The replies to four reads come in another order, one of them after an interim one.
    #[test]
    fn replies_in_any_order() {
        let mut c = conn(200, |next, say| {
            let q: Vec<_> = (0..4).map(|_| next()).collect();
            say(&answer(q[1].0, PENDING, 5, &[0; 9]));
            for i in [2, 0, 3, 1] {
                assert_eq!((q[i].1, q[i].2, q[i].3), (READ, 7 + ((i as u64) << 20), if i == 3 { 1000 } else { 1 << 20 }));
                say(&answer(q[i].0, 0, 16, &data(q[i].2, q[i].3)));
            }
        });
        let mut b = vec![0u8; (3 << 20) + 1000];
        assert_eq!(c.read(1, &[0; 16], 7, &mut b).unwrap(), b.len());
        assert!(b.iter().enumerate().all(|(i, x)| *x == ((i + 7) / 1000) as u8));
        assert_eq!(c.credits, 200 - 49 + 5 + 64);
    }

    /// A short or a failed one: nothing behind the gap counts, and the next call gets its own reply.
    #[test]
    fn a_gap_ends_what_was_moved() {
        let mut c = conn(200, |next, say| {
            let q: Vec<_> = (0..4).map(|_| next()).collect();
            say(&answer(q[3].0, 0, 16, &data(q[3].2, 1 << 20)));
            say(&answer(q[1].0, 0, 16, &data(q[1].2, 10)));
            say(&answer(q[0].0, 0, 16, &data(q[0].2, 1 << 20)));
            say(&answer(q[2].0, END_OF_FILE, 16, &[0; 9]));
            // Four writes, the second of them refused: no fifth comes.
            let q: Vec<_> = (0..4).map(|_| next()).collect();
            let wrote = |n: u32| [&[17, 0, 0, 0][..], &n.to_le_bytes(), &[0; 8]].concat();
            say(&answer(q[1].0, 0xC000_007F, 16, &[0; 9]));
            for i in [0, 2, 3] {
                say(&answer(q[i].0, 0, 16, &wrote(1 << 20)));
            }
            let f = next();
            assert_eq!(f.1, FLUSH);
            say(&answer(f.0, 0, 1, &[4, 0, 0, 0]));
        });
        assert_eq!(c.read(1, &[0; 16], 0, &mut vec![0; 4 << 20]).unwrap(), (1 << 20) + 10);
        let e = c.write(1, &[0; 16], 0, &vec![0; 6 << 20]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        c.flush(1, &[0; 16]).unwrap();
    }

    /// Never more than the credits held: with few, one small piece at a time.
    #[test]
    fn few_credits() {
        let mut c = conn(2, |next, say| {
            for (at, n) in [(0, 128 << 10), (128 << 10, 192 << 10), (320 << 10, 192 << 10)] {
                let q = next();
                assert_eq!((q.2, q.3), (at, n));
                say(&answer(q.0, 0, 3, &data(q.2, q.3)));
            }
        });
        assert_eq!(c.read(1, &[0; 16], 0, &mut vec![0; 512 << 10]).unwrap(), 512 << 10);
    }

    /// A server that takes nothing any more in the middle of a request is waited for once, not once more for the rest.
    #[test]
    fn a_line_that_fills_up_is_waited_for_once() {
        let mut c = conn(200, |_, _| std::thread::sleep(std::time::Duration::from_secs(9)));
        let second = std::time::Duration::from_secs(1);
        c.tcp.set_write_timeout(Some(second)).unwrap();
        (c.preauth, c.sign_key) = (None, None);
        let body = vec![0; 64 << 20];
        let t0 = std::time::Instant::now();
        assert!(c.send(Req { charge: 1, cmd: 9, tree: 1, body }).is_err());
        assert!((second..second * 17 / 10).contains(&t0.elapsed()), "{:?}", t0.elapsed());
    }

    /// After an error of the line nothing waits on it again.
    #[test]
    fn a_broken_connection_stays_broken() {
        let mut c = conn(200, |next, _| {
            next();
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        c.tcp.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        assert!(c.flush(1, &[0; 16]).is_err());
        let t0 = std::time::Instant::now();
        for _ in 0..50 {
            assert_eq!(c.flush(1, &[0; 16]).unwrap_err().kind(), io::ErrorKind::NotConnected);
        }
        assert!(t0.elapsed().as_millis() < 100);
    }

    #[test]
    fn write_counts_past_what_was_sent_are_refused() {
        assert_eq!(written(3, 4).unwrap(), 3);
        assert_eq!(written(4, 4).unwrap(), 4);
        assert!(written(0, 4).is_err());
        assert!(written(5, 4).is_err());
    }
}
