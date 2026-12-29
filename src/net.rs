//! Minimal HTTPS GET over libSceHttp/libSceSsl (from SMP's sm_ampr_updater.c). Blocking HTTP/1.1,
//! trust limited to the root CAs in src/ca (GitHub's chains).

use std::ffi::{c_char, c_int, c_void, CString};
use std::io;
use std::sync::Once;

const NET_POOL_SIZE: c_int = 32 * 1024;
const SSL_POOL_SIZE: usize = (256 + 4 * CAS[0].len()) * 1024;
const HTTP_POOL_SIZE: usize = 256 * 1024;
const HTTP_HEADER_MAX_SIZE: usize = 32 * 1024;
const IO_BUFFER_SIZE: usize = 64 * 1024;
const HTTP_TIMEOUT_US: u32 = 30 * 1000 * 1000;
const HTTP_VERSION_1_1: c_int = 2;

#[repr(C)]
struct SceSslData {
    ptr: *mut c_char,
    size: usize,
}

extern "C" {
    fn sceNetInit() -> c_int;
    fn sceNetPoolCreate(name: *const c_char, size: c_int, flags: c_int) -> c_int;
    fn sceNetPoolDestroy(pool_id: c_int) -> c_int;
    fn sceSslInit(pool_size: usize) -> c_int;
    fn sceSslTerm(ssl_id: c_int) -> c_int;
    fn sceSslLoadCert(
        ssl_id: c_int,
        ca_count: c_int,
        ca_list: *const *const SceSslData,
        cert: *const SceSslData,
        private_key: *const SceSslData,
    ) -> c_int;
    fn sceSslUnloadCert(ssl_id: c_int) -> c_int;
    fn sceHttpInit(net_pool_id: c_int, ssl_id: c_int, pool_size: usize) -> c_int;
    fn sceHttpTerm(http_id: c_int) -> c_int;
    fn sceHttpCreateTemplate(
        http_id: c_int,
        user_agent: *const c_char,
        http_version: c_int,
        auto_proxy_config: c_int,
    ) -> c_int;
    fn sceHttpDeleteTemplate(template_id: c_int) -> c_int;
    fn sceHttpCreateConnectionWithURL(
        template_id: c_int,
        url: *const c_char,
        enable_keepalive: c_int,
    ) -> c_int;
    fn sceHttpDeleteConnection(connection_id: c_int) -> c_int;
    fn sceHttpCreateRequestWithURL2(
        connection_id: c_int,
        method: *const c_char,
        url: *const c_char,
        content_length: u64,
    ) -> c_int;
    fn sceHttpDeleteRequest(request_id: c_int) -> c_int;
    fn sceHttpSendRequest(request_id: c_int, data: *const c_void, size: usize) -> c_int;
    fn sceHttpGetStatusCode(request_id: c_int, status_code: *mut c_int) -> c_int;
    fn sceHttpReadData(request_id: c_int, buffer: *mut c_void, size: usize) -> c_int;
    fn sceHttpSetAutoRedirect(id: c_int, enabled: c_int) -> c_int;
    fn sceHttpSetResponseHeaderMaxSize(id: c_int, size: usize) -> c_int;
    fn sceHttpSetResolveTimeOut(id: c_int, timeout_us: u32) -> c_int;
    fn sceHttpSetConnectTimeOut(id: c_int, timeout_us: u32) -> c_int;
    fn sceHttpSetSendTimeOut(id: c_int, timeout_us: u32) -> c_int;
    fn sceHttpSetRecvTimeOut(id: c_int, timeout_us: u32) -> c_int;
}

/// Runs its release function on drop (handles go away in reverse order on every path).
struct Guard(c_int, unsafe extern "C" fn(c_int) -> c_int);

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe { (self.1)(self.0) };
    }
}

fn sce_err(op: &str, url: &str, rc: c_int) -> io::Error {
    io::Error::other(format!("{op} failed for {url}: 0x{:08x}", rc as u32))
}

/// rc as a handle (>= 0) or the error.
fn handle(op: &str, url: &str, rc: c_int) -> io::Result<c_int> {
    if rc < 0 {
        Err(sce_err(op, url, rc))
    } else {
        Ok(rc)
    }
}

/// rc == 0 or the error.
fn ok(op: &str, url: &str, rc: c_int) -> io::Result<()> {
    if rc != 0 {
        Err(sce_err(op, url, rc))
    } else {
        Ok(())
    }
}

/// GETs `url` and returns the body; Err on a non-200 status, a sce error or a body over `max` bytes.
pub fn https_get(url: &str, max: usize) -> io::Result<Vec<u8>> {
    let mut no_root = false;
    match get(url, max, CAS[0], &mut no_root) {
        Err(e) if no_root => {
            log!("net: {e}; trying the other roots");
            get(url, max, CAS[1], &mut no_root).map_err(|e| match no_root {
                true => io::Error::other(format!("GitHub's certificate leads to no root this version knows: {e}")),
                false => e,
            })
        }
        r => r,
    }
}

/// One GET that trusts `cas`; `no_root` is set when it failed for want of the right one.
fn get(url: &str, max: usize, cas: &[&[u8]], no_root: &mut bool) -> io::Result<Vec<u8>> {
    *no_root = false;
    static NET_INIT: Once = Once::new();
    // ponytail: the result is ignored (non-zero when the library is already up); a real failure
    // shows at sceNetPoolCreate.
    NET_INIT.call_once(|| unsafe {
        sceNetInit();
    });
    let c_url = CString::new(url).map_err(|_| io::Error::other(format!("bad url {url}")))?;
    unsafe {
        let pool = handle("sceNetPoolCreate", url, sceNetPoolCreate(c"kraken-mount".as_ptr(), NET_POOL_SIZE, 0))?;
        let _pool = Guard(pool, sceNetPoolDestroy);
        let ssl = handle("sceSslInit", url, sceSslInit(SSL_POOL_SIZE))?;
        let _ssl = Guard(ssl, sceSslTerm);
        // Writable copies (SMP passes non-const arrays); they outlive the unload.
        let mut pems: Vec<Vec<u8>> = cas.iter().map(|c| c.to_vec()).collect();
        let datas: Vec<SceSslData> = pems
            .iter_mut()
            .map(|p| SceSslData { ptr: p.as_mut_ptr().cast(), size: p.len() })
            .collect();
        let list: Vec<*const SceSslData> = datas.iter().map(|d| d as *const _).collect();
        let n = list.len() as c_int;
        ok("sceSslLoadCert", url, sceSslLoadCert(ssl, n, list.as_ptr(), std::ptr::null(), std::ptr::null()))?;
        let _certs = Guard(ssl, sceSslUnloadCert);
        // Blocking HTTP/1.1 avoids libhttp2's internal event-thread affinity (SMP).
        let http = handle("sceHttpInit", url, sceHttpInit(pool, ssl, HTTP_POOL_SIZE))?;
        let _http = Guard(http, sceHttpTerm);
        let agent = concat!("kraken-mount/", env!("CARGO_PKG_VERSION"), "\0");
        let tmpl = sceHttpCreateTemplate(http, agent.as_ptr().cast(), HTTP_VERSION_1_1, 1);
        let tmpl = handle("sceHttpCreateTemplate", url, tmpl)?;
        let _tmpl = Guard(tmpl, sceHttpDeleteTemplate);
        ok("sceHttpSetAutoRedirect", url, sceHttpSetAutoRedirect(tmpl, 1))?;
        ok("sceHttpSetResponseHeaderMaxSize", url, sceHttpSetResponseHeaderMaxSize(tmpl, HTTP_HEADER_MAX_SIZE))?;
        ok("sceHttpSetResolveTimeOut", url, sceHttpSetResolveTimeOut(tmpl, HTTP_TIMEOUT_US))?;
        ok("sceHttpSetConnectTimeOut", url, sceHttpSetConnectTimeOut(tmpl, HTTP_TIMEOUT_US))?;
        ok("sceHttpSetSendTimeOut", url, sceHttpSetSendTimeOut(tmpl, HTTP_TIMEOUT_US))?;
        ok("sceHttpSetRecvTimeOut", url, sceHttpSetRecvTimeOut(tmpl, HTTP_TIMEOUT_US))?;
        let conn = sceHttpCreateConnectionWithURL(tmpl, c_url.as_ptr(), 1);
        let conn = handle("sceHttpCreateConnectionWithURL", url, conn)?;
        let _conn = Guard(conn, sceHttpDeleteConnection);
        let req = sceHttpCreateRequestWithURL2(conn, c"GET".as_ptr(), c_url.as_ptr(), 0);
        let req = handle("sceHttpCreateRequestWithURL2", url, req)?;
        let _req = Guard(req, sceHttpDeleteRequest);
        let rc = sceHttpSendRequest(req, std::ptr::null(), 0);
        *no_root = rc == NO_ROOT;
        ok("sceHttpSendRequest", url, rc)?;
        let mut status: c_int = 0;
        ok("sceHttpGetStatusCode", url, sceHttpGetStatusCode(req, &mut status))?;
        if status != 200 {
            return Err(io::Error::other(format!("GET {url}: HTTP status {status}")));
        }
        let mut body = Vec::new();
        let mut buf = vec![0u8; IO_BUFFER_SIZE];
        loop {
            let n = sceHttpReadData(req, buf.as_mut_ptr().cast(), buf.len());
            let n = handle("sceHttpReadData", url, n)? as usize;
            if n == 0 {
                return Ok(body);
            }
            if n > max - body.len() {
                return Err(io::Error::other(format!("GET {url}: body over {max} bytes")));
            }
            body.extend_from_slice(&buf[..n]);
        }
    }
}

macro_rules! ca {
    ($($name:literal)*) => { &[$(include_bytes!(concat!("ca/", $name, ".pem"))),*] };
}
/// The roots of GitHub's chains, two ways: first with the cross-signed ones the servers send, then only self-signed
/// ones. The second is tried when the console's library finds no way from the first (NO_ROOT): which one it wants for
/// a new chain can't be seen before a console tried it. ponytail: when GitHub moves to another root every request fails;
/// .github/certs.sh (CI) checks both against the live servers.
const CAS: [&[&[u8]]; 2] = [
    ca!("sectigo-e46-by-usertrust" "usertrust-ecc" "isrg-yr-by-x1" "isrg-ye-by-x2" "isrg-x2" "isrg-x1"),
    ca!("isrg-ye" "isrg-yr" "isrg-x2" "isrg-x1" "usertrust-ecc"),
];
/// libSceSsl: the server's certificate leads to no root we trust.
const NO_ROOT: c_int = 0x8095_f00c_u32 as c_int;
