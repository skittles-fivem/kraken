//! A private samba server exporting the share `sub` with the folder `disk images`, behind a proxy a test can slow down or
//! freeze, saved as the storage `n1`; and the /data the code under test writes to.
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};

use crate::netfs::store;

/// The console's library folder.
pub const LIB: &str = "/data/homebrew";
/// The storage's packages folder.
pub const NET: &str = "net://n1/sub/disk images";
/// Marks a /data/krakenmount this harness made: anything else there is never touched.
const MARK: &str = "/data/krakenmount/.netcopy-test";
pub const FULL_SPEED: u64 = u64::MAX;

pub struct Nas {
    dir: PathBuf,
    port: u16,
    smbd: Option<Child>,
    line: Arc<Line>,
    _one: MutexGuard<'static, ()>,
}

pub fn wait<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn smbd_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).chain(["/usr/sbin".into(), "/usr/local/sbin".into()]).map(|d| d.join("smbd")).find(|p| p.is_file())
}

fn wipe() {
    for d in ["/data/krakenmount", LIB] {
        match std::fs::remove_dir_all(d) {
            Err(e) if e.kind() != ErrorKind::NotFound => eprintln!("{d}: {e}"),
            _ => {}
        }
    }
    // Only when nothing else is in it.
    let _ = std::fs::remove_dir("/data");
}

/// What the proxy does with the connections, shared with its threads.
struct Line {
    /// Bytes per second; 0: nothing passes, the connections stay.
    rate: AtomicU64,
    /// Connections accepted before this many [`Nas::cut`]s are cut: the client's side closed, the server's left open
    /// until as many [`Nas::hang_up`]s.
    cuts: AtomicU64,
    ended: AtomicU64,
    closed: AtomicBool,
}

fn pump(mut r: TcpStream, mut w: TcpStream, client: TcpStream, born: u64, line: &Line) {
    let mut buf = vec![0u8; 256 << 10];
    let _ = (r.set_nodelay(true), w.set_nodelay(true), r.set_read_timeout(Some(Duration::from_millis(50))));
    let cut = || line.cuts.load(SeqCst) > born;
    while !line.closed.load(SeqCst) {
        if cut() {
            let _ = client.shutdown(Shutdown::Both);
            while line.ended.load(SeqCst) <= born && !line.closed.load(SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            break;
        }
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => break,
        };
        while line.rate.load(SeqCst) == 0 && !line.closed.load(SeqCst) && !cut() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let per_s = line.rate.load(SeqCst);
        if per_s != FULL_SPEED && per_s != 0 {
            std::thread::sleep(Duration::from_secs_f64(n as f64 / per_s as f64));
        }
        if !cut() && w.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = (r.shutdown(Shutdown::Both), w.shutdown(Shutdown::Both));
}

fn proxy(l: TcpListener, to: u16, line: Arc<Line>) -> u16 {
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for a in l.incoming() {
            if line.closed.load(SeqCst) {
                return;
            }
            let Ok(a) = a else { continue };
            let Ok(b) = TcpStream::connect(("127.0.0.1", to)) else { continue };
            let born = line.cuts.load(SeqCst);
            let dup = |s: &TcpStream| s.try_clone().unwrap();
            for (r, w, client) in [(dup(&a), dup(&b), dup(&a)), (dup(&b), dup(&a), dup(&a))] {
                let line = line.clone();
                std::thread::spawn(move || pump(r, w, client, born, &line));
            }
        }
    });
    port
}

impl Nas {
    /// None, with a message, without samba (an error when NETCOPY_REQUIRE_SMBD is set).
    pub fn start() -> Option<Nas> {
        Nas::with("")
    }

    /// `conf`: more lines of the server's [global] section.
    pub fn with(conf: &str) -> Option<Nas> {
        static ONE: Mutex<()> = Mutex::new(());
        // One at a time: the code under test has one job, one network.json and one /data.
        let one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let why = if smbd_path().is_none() {
            "smbd (samba) is not installed"
        } else if unsafe { libc::geteuid() } != 0 {
            "not root (it runs a samba server and writes to /data)"
        } else {
            ""
        };
        if !why.is_empty() {
            assert!(std::env::var_os("NETCOPY_REQUIRE_SMBD").is_none(), "{why}, and NETCOPY_REQUIRE_SMBD is set");
            // Not eprintln: the test harness hides that of a test that passes.
            let _ = writeln!(std::io::stderr(), "SKIPPED {}: {why}", std::thread::current().name().unwrap_or("test"));
            return None;
        }
        // Left by a run that was killed; anything else at these paths is somebody's.
        if Path::new(MARK).exists() {
            wipe();
        }
        crate::files::reread();
        for d in ["/data/krakenmount", LIB] {
            assert!(!Path::new(d).exists(), "{d} exists and is not this harness's: run it on a disposable machine");
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(MARK, "").unwrap();
        }
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("netcopy-{}-{}", std::process::id(), N.fetch_add(1, SeqCst)));
        std::fs::create_dir_all(dir.join("share/disk images")).unwrap();
        std::fs::create_dir_all(dir.join("s")).unwrap();
        // The proxy's port first: a port only found free could be given to the proxy, which would then call itself.
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let (d, port) = (dir.display(), free_port());
        std::fs::write(dir.join("smb.conf"), format!("[global]\nserver role = standalone server\nsmb ports = {port}\ninterfaces = lo\n\
            bind interfaces only = yes\ndisable netbios = yes\nload printers = no\nprintcap name = /dev/null\npassdb backend = tdbsam:{d}/s/passdb.tdb\n\
            private dir = {d}/s\nlock directory = {d}/s\nstate directory = {d}/s\ncache directory = {d}/s\npid directory = {d}/s\n\
            ncalrpc dir = {d}/s/rpc\nlog file = {d}/s/log\ndfree command = {d}/dfree\ndfree cache time = 0\n{conf}\n\
            [sub]\npath = {d}/share\nread only = no\n")).unwrap();
        let line = Arc::new(Line { rate: AtomicU64::new(FULL_SPEED), cuts: AtomicU64::new(0), ended: AtomicU64::new(0), closed: AtomicBool::new(false) });
        let door = proxy(door, port, line.clone());
        let mut nas = Nas { dir, port, smbd: None, line, _one: one };
        nas.set_free(500 << 30);
        let mut pw = Command::new("smbpasswd").arg("-c").arg(nas.dir.join("smb.conf")).args(["-s", "-a", "root"])
            .stdin(Stdio::piped()).stdout(Stdio::null()).spawn().expect("smbpasswd");
        pw.stdin.take().unwrap().write_all(b"pa ss\npa ss\n").unwrap();
        assert!(pw.wait().unwrap().success(), "smbpasswd");
        nas.up();
        let id = store::upsert(&serde_json::json!({"name": "NAS", "protocol": "smb", "host": "127.0.0.1", "port": door,
            "user": "root", "pass": "pa ss", "packages": "sub/disk images"})).unwrap();
        assert_eq!(id, "n1");
        static NETFS: Once = Once::new();
        NETFS.call_once(store::start);
        wait("the storage to be online", 20, || store::online("n1").then_some(()));
        Some(nas)
    }

    /// The storage without the proxy between: a server that is down refuses the connection, as a NAS that restarts does.
    pub fn direct(&self) {
        store::upsert(&serde_json::json!({"id": "n1", "name": "NAS", "protocol": "smb", "host": "127.0.0.1", "port": self.port,
            "user": "root", "pass": "pa ss", "packages": "sub/disk images"})).unwrap();
        self.checked();
    }

    /// Waits until the storage was checked just now, and its images listed: the next check is 30 s away.
    pub fn checked(&self) {
        let ago = || store::status_json()["storages"][0]["checked"].as_u64().unwrap_or(0);
        // The list comes a moment after the check. A second check begins only when that of the first is there.
        for _ in 0..2 {
            std::thread::sleep(Duration::from_millis(1100));
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            store::refresh();
            wait("the storage to be checked", 20, || (ago() >= now && store::online("n1") && store::listed("n1")).then_some(()));
        }
    }

    /// Bytes per second from now on; 0 freezes the line.
    pub fn speed(&self, rate: u64) {
        self.line.rate.store(rate, SeqCst);
    }

    /// The console drops off the network without a word: its connections break, the server still holds their files open.
    pub fn cut(&self) {
        self.line.cuts.fetch_add(1, SeqCst);
    }

    /// The server notices the [`cut`](Nas::cut)s.
    pub fn hang_up(&self) {
        self.line.ended.store(self.line.cuts.load(SeqCst), SeqCst);
    }

    /// The server starts again with `conf` in that section of its settings.
    pub fn reconf(&mut self, section: &str, conf: &str) {
        self.kill();
        let p = self.dir.join("smb.conf");
        let old = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, old.replacen(&format!("[{section}]\n"), &format!("[{section}]\n{conf}\n"), 1)).unwrap();
        self.up();
    }

    /// Starts smbd (again).
    pub fn up(&mut self) {
        let log = std::fs::File::create(self.dir.join("smbd.out")).unwrap();
        self.smbd = Some(Command::new(smbd_path().unwrap()).args(["--foreground", "--no-process-group", "-s"]).arg(self.dir.join("smb.conf"))
            .stdin(Stdio::null()).stdout(log.try_clone().unwrap()).stderr(log).process_group(0).spawn().unwrap());
        let port = self.port;
        wait("smbd to listen", 20, || TcpStream::connect(("127.0.0.1", port)).ok().map(drop));
    }

    /// Kills smbd and every process it made, at once, as a power cut would.
    pub fn kill(&mut self) {
        if let Some(mut c) = self.smbd.take() {
            unsafe { libc::kill(-(c.id() as i32), libc::SIGKILL) };
            let _ = c.wait();
        }
        // Its RPC helpers are sessions of their own, told by this server's config path.
        let conf = format!("--configfile={}/smb.conf", self.dir.display());
        for e in std::fs::read_dir("/proc").unwrap().flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
            if std::fs::read(e.path().join("cmdline")).is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == conf.as_bytes())) {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }

    /// What the server tells as free.
    pub fn set_free(&self, bytes: u64) {
        use std::os::unix::fs::PermissionsExt;
        let p = self.dir.join("dfree");
        // Renamed into place: the server may be running the old one.
        let tmp = self.dir.join("dfree.new");
        std::fs::write(&tmp, format!("#!/bin/sh\necho {} {}\n", 1u64 << 30, bytes / 1024)).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(tmp, p).unwrap();
    }

    /// The folder on the server's disk.
    pub fn games(&self) -> PathBuf {
        self.dir.join("share/disk images")
    }
}

impl Drop for Nas {
    fn drop(&mut self) {
        self.speed(FULL_SPEED);
        crate::files::cancel();
        let end = Instant::now() + Duration::from_secs(40);
        while crate::files::active() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Err(e) = store::forget("n1") {
            eprintln!("forget: {e:?}");
        }
        self.kill();
        self.line.closed.store(true, SeqCst);
        crate::storage::FREE.store(u64::MAX, SeqCst);
        crate::storage::FAT32.store(false, SeqCst);
        crate::shutdown::SLEEPING.store(false, SeqCst);
        crate::update::HOLDING.store(false, SeqCst);
        *crate::install::EJECTING.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let _ = std::fs::remove_dir_all(&self.dir);
        wipe();
    }
}
