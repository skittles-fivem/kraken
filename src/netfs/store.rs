//! Saved network storages (`/data/krakenmount/network.json`), their live status, the background
//! auto-connect and package scan thread (`start`), and the FLINK pairing state.
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::Fs;

const FILE: &str = "/data/krakenmount/network.json";
const MAX_STORAGES: usize = 9;
const TICK: Duration = Duration::from_secs(5);
const RECHECK: Duration = Duration::from_secs(30);
const RESCAN: Duration = Duration::from_secs(15 * 60);
const SCAN_DEPTH: usize = 4;
/// Each folder read costs some questions to the server; the files in it come along for nothing.
const SCAN_FOLDERS: usize = 2000;
const SCAN_FOUND: usize = 5000;
/// Reading the titles inside images: at most this long for one, and this long before the other storages get a turn.
const TITLE_TIME: Duration = Duration::from_secs(10);
const TITLES_TIME: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, Default)]
pub struct Storage {
    pub id: String,
    pub name: String,
    /// smb | ftp | nfs | flink
    pub protocol: String,
    pub host: String,
    /// 0 = the protocol's default port.
    pub port: u16,
    pub user: String,
    pub pass: String,
    /// A folder on it whose packages join the Install lists and whose images the Library's Network section ("" = none).
    pub packages: String,
    /// The FLINK pairing record (flink.rs), Null for a NAS.
    pub flink: Value,
}

#[derive(Clone, Default)]
struct Status {
    online: bool,
    error: Option<String>,
    checked: u64,
    free: Option<u64>,
    pkgs: usize,
    /// The last check was refused (wrong login): no retry until an edit or Refresh, so a NAS never locks the account.
    denied: bool,
}

/// A `.exfat` disk image in a storage's packages folder: listed and copied, never mounted from there.
#[derive(Clone, Debug)]
pub struct Image {
    /// `net://<id>/<rel>`
    pub path: String,
    pub name: String,
    pub size: u64,
    pub mtime: i64,
    /// The storage's id.
    pub storage: String,
    /// The image's own (title id, name, version), else the id in the file name with no name or version.
    pub title: Option<(String, String, String)>,
    /// The title was looked for inside the image, found or not.
    pub probed: bool,
}

#[derive(Default)]
struct Live {
    status: HashMap<String, Status>,
    pkgs: HashMap<String, Vec<crate::scan::Package>>,
    images: HashMap<String, Vec<Image>>,
    /// Why a storage's packages folder could not be read at its last scan.
    scan_error: HashMap<String, String>,
    /// The storages whose packages folder holds more than the scan looks through.
    cut: std::collections::HashSet<String>,
    /// The storage whose packages folder is being walked now.
    scanning: Option<String>,
    /// Images without a readable title, by (path, size, mtime): not read again until they change.
    untitled: std::collections::HashSet<(String, u64, i64)>,
    /// How often reading one failed for a reason that may pass (a lost connection, a slow server).
    tries: HashMap<(String, u64, i64), u8>,
    /// Last package scan, and last check (online ones are re-checked every 30 s).
    scanned: HashMap<String, Instant>,
    checked: HashMap<String, Instant>,
}

fn live() -> MutexGuard<'static, Live> {
    static L: OnceLock<Mutex<Live>> = OnceLock::new();
    L.get_or_init(Mutex::default).lock().unwrap_or_else(|e| e.into_inner())
}

fn sessions() -> MutexGuard<'static, HashMap<String, Arc<dyn Fs>>> {
    static S: OnceLock<Mutex<HashMap<String, Arc<dyn Fs>>>> = OnceLock::new();
    S.get_or_init(Mutex::default).lock().unwrap_or_else(|e| e.into_inner())
}

/// Serializes the read-modify-write of network.json.
fn file_lock() -> MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    L.lock().unwrap_or_else(|e| e.into_inner())
}

fn s_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn load() -> Vec<Storage> {
    let bytes = match std::fs::read(FILE) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            log!("network: {FILE}: {e}");
            return Vec::new();
        }
    };
    let Ok(Value::Array(list)) = serde_json::from_slice::<Value>(&bytes) else {
        log!("network: {FILE}: not a JSON array, ignored");
        return Vec::new();
    };
    list.iter()
        .map(|v| Storage {
            id: s_of(v, "id"),
            name: s_of(v, "name"),
            protocol: s_of(v, "protocol"),
            host: s_of(v, "host"),
            port: v.get("port").and_then(Value::as_u64).unwrap_or(0).min(65535) as u16,
            user: s_of(v, "user"),
            pass: s_of(v, "pass"),
            packages: s_of(v, "packages"),
            flink: v.get("flink").cloned().unwrap_or(Value::Null),
        })
        .filter(|s| valid_id(&s.id))
        .take(MAX_STORAGES)
        .collect()
}

fn save(list: &[Storage]) -> Result<(), (u16, String)> {
    let arr: Vec<Value> = list
        .iter()
        .map(|s| {
            json!({"id": s.id, "name": s.name, "protocol": s.protocol, "host": s.host, "port": s.port,
                "user": s.user, "pass": s.pass, "packages": s.packages, "flink": s.flink})
        })
        .collect();
    let bytes = serde_json::to_vec_pretty(&arr).unwrap_or_default();
    crate::sys::write_atomic(FILE, format!("{FILE}.tmp"), &bytes, Some(0o600), true).map_err(|e| {
        log!("network: {FILE}: {e}");
        (500, format!("saving the storages failed: {e}"))
    })
}

fn valid_id(id: &str) -> bool {
    (1..=16).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn free_id(list: &[Storage]) -> String {
    (1..).map(|n| format!("n{n}")).find(|c| !list.iter().any(|s| &s.id == c)).unwrap_or_default()
}

/// Whether `id` is not saved for sure: a list that can't be read says nothing.
pub fn forgotten(id: &str) -> bool {
    match std::fs::read(FILE) {
        Ok(b) => matches!(serde_json::from_slice::<Value>(&b), Ok(Value::Array(l)) if !l.iter().any(|v| s_of(v, "id") == id)),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

pub fn get(id: &str) -> Option<Storage> {
    load().into_iter().find(|s| s.id == id)
}

/// A packages folder in rel form: `/`-separated parts, none empty, `.`, `..`, or with `\` or NUL.
fn clean_folder(p: &str) -> Result<String, (u16, String)> {
    let p = p.trim().trim_matches('/');
    if p.is_empty() {
        return Ok(String::new());
    }
    let bad = |s: &str| s.is_empty() || s == "." || s == ".." || s.contains(['\\', '\0']);
    if p.len() > 300 || p.split('/').any(bad) {
        return Err((400, "the packages folder is not a valid path".into()));
    }
    Ok(p.to_string())
}

fn clean_name(name: &str, host: &str) -> Result<String, (u16, String)> {
    let name = name.trim();
    let name = if name.is_empty() { host } else { name };
    if name.is_empty() || name.chars().count() > 40 || name.chars().any(char::is_control) {
        return Err((400, "the name must be 1 to 40 characters".into()));
    }
    Ok(name.to_string())
}

/// The storage a request describes (id left to the caller); `old` keeps its password on a null `pass`.
fn build(req: &Value, old: Option<&Storage>) -> Result<Storage, (u16, String)> {
    let packages = clean_folder(&s_of(req, "packages"))?;
    if let Some(o) = old.filter(|o| o.protocol == "flink") {
        // A pairing's address and key come from pairing only.
        let name = clean_name(&s_of(req, "name"), &o.host)?;
        return Ok(Storage { name, packages, ..o.clone() });
    }
    let protocol = s_of(req, "protocol");
    if !matches!(protocol.as_str(), "smb" | "ftp" | "nfs") {
        return Err((400, "the protocol must be smb, ftp or nfs".into()));
    }
    let host = s_of(req, "host").trim().to_string();
    if host.is_empty() || host.contains(|c: char| c.is_whitespace() || c == '/' || c == '\\' || c.is_control()) {
        return Err((400, "the host is not a valid address".into()));
    }
    let port = match req.get("port") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_u64().filter(|&p| p <= 65535).ok_or((400, "the port must be 0 to 65535".to_string()))? as u16,
    };
    let (user, pass) = if protocol == "nfs" {
        (String::new(), String::new())
    } else {
        let pass = match req.get("pass") {
            // Kept only for the same server: a new address never gets the old password.
            None | Some(Value::Null) => old
                .filter(|o| o.protocol == protocol && o.host == host && o.port == port)
                .map(|o| o.pass.clone())
                .unwrap_or_default(),
            Some(v) => v.as_str().unwrap_or("").to_string(),
        };
        (s_of(req, "user").trim().to_string(), pass)
    };
    let name = clean_name(&s_of(req, "name"), &host)?;
    Ok(Storage { id: String::new(), name, protocol, host, port, user, pass, packages, flink: Value::Null })
}

/// A changed storage reconnects and rescans at once.
fn changed(id: &str) {
    drop_session(id);
    live().checked.remove(id);
    wake().0.lock().unwrap_or_else(|e| e.into_inner()).1.insert(id.to_string());
    wake().1.notify_all();
}

pub fn upsert(req: &Value) -> Result<String, (u16, String)> {
    let _g = file_lock();
    let mut list = load();
    let id = s_of(req, "id");
    let at = if id.is_empty() { None } else { Some(list.iter().position(|s| s.id == id).ok_or((404, "no such storage".to_string()))?) };
    let mut s = build(req, at.map(|i| &list[i]))?;
    // An edit while a job or an install uses the storage would point its next call at another server.
    let _hold = match at {
        Some(_) => {
            let busy = || (409, "the storage is in use".to_string());
            let hold = crate::install::hold_drive(&format!("net://{id}/")).map_err(|_| busy())?;
            if crate::files::uses(&format!("net://{id}/")) {
                return Err(busy());
            }
            Some(hold)
        }
        None => None,
    };
    let id = match at {
        Some(i) => {
            s.id = id;
            s.flink = list[i].flink.clone();
            list[i] = s;
            list[i].id.clone()
        }
        None => {
            if list.len() >= MAX_STORAGES {
                return Err((409, format!("at most {MAX_STORAGES} storages")));
            }
            s.id = free_id(&list);
            list.push(s.clone());
            s.id
        }
    };
    save(&list)?;
    changed(&id);
    Ok(id)
}

pub fn add_paired(name: &str, host: &str, port: u16, record: Value) -> Result<String, (u16, String)> {
    let _g = file_lock();
    let mut list = load();
    let key = record.get("id").filter(|v| !v.is_null());
    let same = |s: &Storage| s.protocol == "flink" && (key.is_some_and(|k| s.flink.get("id") == Some(k)) || (s.host == host && s.port == port));
    let mut _hold = None;
    let id = match list.iter().position(same) {
        Some(i) => {
            let sid = list[i].id.clone();
            let busy = || (409, "the storage is in use".to_string());
            _hold = Some(crate::install::hold_drive(&format!("net://{sid}/")).map_err(|_| busy())?);
            if crate::files::uses(&format!("net://{sid}/")) {
                return Err(busy());
            }
            let s = &mut list[i];
            (s.host, s.port, s.flink) = (host.to_string(), port, record);
            s.id.clone()
        }
        None => {
            if list.len() >= MAX_STORAGES {
                return Err((409, format!("at most {MAX_STORAGES} storages")));
            }
            let id = free_id(&list);
            // The peer chose this name: trimmed to fit instead of failing a pairing it already saved.
            let name: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
            let name = clean_name(&name, host)?;
            list.push(Storage { id: id.clone(), name, protocol: "flink".into(), host: host.into(), port, flink: record, ..Default::default() });
            id
        }
    };
    save(&list)?;
    changed(&id);
    Ok(id)
}

/// Whether a pairing with host:port can be saved (checked before asking the peer).
pub fn can_pair(host: &str, port: u16) -> bool {
    let list = load();
    list.len() < MAX_STORAGES || list.iter().any(|s| s.protocol == "flink" && s.host == host && s.port == port)
}

pub fn forget(id: &str) -> Result<(), (u16, String)> {
    let _g = file_lock();
    let mut list = load();
    let i = list.iter().position(|s| s.id == id).ok_or((404, "no such storage".to_string()))?;
    let busy = || (409, "the storage is in use".to_string());
    // The hold keeps an install from queuing from here while it goes.
    let _hold = crate::install::hold_drive(&format!("net://{id}/")).map_err(|_| busy())?;
    if crate::files::uses(&format!("net://{id}/")) {
        return Err(busy());
    }
    list.remove(i);
    save(&list)?;
    drop_session(id);
    let mut l = live();
    l.status.remove(id);
    l.pkgs.remove(id);
    l.images.remove(id);
    l.scan_error.remove(id);
    l.cut.remove(id);
    l.scanned.remove(id);
    l.checked.remove(id);
    Ok(())
}

pub fn session(id: &str) -> io::Result<Arc<dyn Fs>> {
    if let Some(s) = sessions().get(id) {
        return Ok(s.clone());
    }
    // A refused login is not retried until the storage is edited or refreshed.
    if let Some(e) = live().status.get(id).filter(|st| st.denied).map(|st| st.error.clone().unwrap_or_default()) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("the storage refused the login: {e}")));
    }
    // A storage found offline lately fails at once: only the netfs thread waits on a dead server.
    let recent = live().checked.get(id).is_some_and(|t| t.elapsed() < RECHECK);
    if let Some(e) = live().status.get(id).filter(|st| recent && !st.online).and_then(|st| st.error.clone()) {
        return Err(io::Error::new(io::ErrorKind::NotConnected, format!("the storage is offline: {e}")));
    }
    connect(id)
}

/// A new session for `id` (the netfs thread's checks, and `session` on a storage not known offline).
fn connect(id: &str) -> io::Result<Arc<dyn Fs>> {
    let s = get(id).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such network storage"))?;
    let fs = match s.protocol.as_str() {
        "smb" => super::smb::connect(&s),
        "ftp" => super::ftp::connect(&s),
        "nfs" => super::nfs::connect(&s),
        "flink" => super::flink::connect(&s),
        p => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown protocol {p}"))),
    }
    // Nobody at this address of the own network: std knows no kind for it.
    .map_err(|e| if e.raw_os_error() == Some(libc::EHOSTDOWN) { io::Error::new(io::ErrorKind::HostUnreachable, e.to_string()) } else { e })?;
    // A racing connect keeps the first one.
    Ok(sessions().entry(id.to_string()).or_insert(fs).clone())
}

pub fn drop_session(id: &str) {
    sessions().remove(id);
}

/// Drops `id`'s session only when it is still `fs`: a late error of an old session keeps a newer one.
pub fn drop_dead(id: &str, fs: &Arc<dyn Fs>) {
    let mut s = sessions();
    if s.get(id).is_some_and(|cur| Arc::ptr_eq(cur, fs)) {
        s.remove(id);
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn status_json() -> Value {
    let list = load();
    let l = live();
    let storages: Vec<Value> = list
        .iter()
        .map(|s| {
            let st = l.status.get(&s.id).cloned().unwrap_or_default();
            json!({"id": s.id, "name": s.name, "protocol": s.protocol, "host": s.host, "port": s.port,
                "user": s.user, "has_pass": !s.pass.is_empty(), "packages": s.packages, "online": st.online,
                "error": st.error, "checked": st.checked, "free": st.free, "pkgs": st.pkgs,
                "imgs": l.images.get(&s.id).map_or(0, Vec::len)})
        })
        .collect();
    drop(l);
    json!({"storages": storages, "pairing": super::flink::pairing_json()})
}

pub fn drives() -> Vec<Value> {
    let list = load();
    let l = live();
    let mut out: Vec<Value> = list
        .iter()
        .map(|s| {
            let st = l.status.get(&s.id).cloned().unwrap_or_default();
            json!({"mount": format!("net://{}", s.id), "label": s.name, "kind": "net", "protocol": s.protocol,
                "online": st.online, "total": 0, "free": st.free.unwrap_or(0)})
        })
        .collect();
    drop(l);
    out.extend(super::ntfs::volumes().iter().map(|v| {
        json!({"mount": format!("ntfs://{}", v.id), "label": v.label, "kind": "ntfs", "total": v.total,
            "free": v.free.unwrap_or(0), "writable": v.writable, "dirty": v.dirty, "reason": v.reason})
    }));
    out
}

pub fn packages() -> Vec<crate::scan::Package> {
    live().pkgs.values().flatten().cloned().collect()
}

/// The images of every online storage, by name.
pub fn images() -> Vec<Image> {
    let mut v: Vec<Image> = live().images.values().flatten().cloned().collect();
    v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| a.path.cmp(&b.path)));
    v
}

/// `storages` of GET /api/network/images.
pub fn image_storages() -> Vec<Value> {
    let list = load();
    let l = live();
    list.iter()
        .map(|s| {
            let st = l.status.get(&s.id).cloned().unwrap_or_default();
            json!({"id": s.id, "name": s.name, "protocol": s.protocol, "online": st.online, "folder": s.packages, "free": st.free, "cut": l.cut.contains(&s.id),
                "scanning": l.scanning.as_ref() == Some(&s.id), "error": st.error.as_ref().or_else(|| l.scan_error.get(&s.id))})
        })
        .collect()
}

pub fn online(id: &str) -> bool {
    live().status.get(id).is_some_and(|s| s.online)
}

/// Whether [`images`] tells what is on `id`: its packages folder was looked through since it came online, or it has none.
pub fn listed(id: &str) -> bool {
    live().scanned.contains_key(id) || get(id).is_none_or(|s| s.packages.is_empty())
}

/// Scans `id`'s packages folder again soon (an image was copied there).
pub fn rescan(id: &str) {
    wake().0.lock().unwrap_or_else(|e| e.into_inner()).1.insert(id.to_string());
    wake().1.notify_all();
}

/// What the netfs thread is woken for: every storage (Refresh) and/or these ids (a save or pairing).
type Wanted = (bool, std::collections::HashSet<String>);

fn wake() -> &'static (Mutex<Wanted>, Condvar) {
    static W: OnceLock<(Mutex<Wanted>, Condvar)> = OnceLock::new();
    W.get_or_init(Default::default)
}

pub fn refresh() {
    wake().0.lock().unwrap_or_else(|e| e.into_inner()).0 = true;
    wake().1.notify_all();
}

pub fn start() {
    if let Err(e) = std::thread::Builder::new().name("netfs".into()).spawn(run) {
        log!("network: thread: {e}");
    }
}

fn run() {
    let (mut forced, mut ids) = (true, std::collections::HashSet::new());
    loop {
        if !crate::shutdown::stopping() {
            let mut last = Instant::now();
            super::ntfs::rescan();
            // ponytail: storages are checked one after another, a dead one holds the rest up by its timeout; split per storage if that hurts.
            for s in load() {
                if last.elapsed() >= TICK {
                    super::ntfs::rescan();
                    last = Instant::now();
                }
                if crate::shutdown::stopping() {
                    break;
                }
                tend(&s, forced || ids.contains(&s.id));
            }
            forced = false;
            ids.clear();
            if !crate::shutdown::stopping() {
                crate::files::sweep();
            }
        }
        let (m, cv) = wake();
        let g = m.lock().unwrap_or_else(|e| e.into_inner());
        let (mut g, _) = cv.wait_timeout_while(g, TICK, |w| !w.0 && w.1.is_empty()).unwrap_or_else(|e| e.into_inner());
        let (all, wanted) = std::mem::take(&mut *g);
        forced |= all;
        ids.extend(wanted);
    }
}

/// One storage's turn: connect or re-check, then the package scan when due.
fn tend(s: &Storage, forced: bool) {
    let (denied, due) = {
        let l = live();
        (l.status.get(&s.id).is_some_and(|x| x.denied), l.checked.get(&s.id).is_none_or(|t| t.elapsed() >= RECHECK))
    };
    // Online and offline storages alike are checked every 30 s; a refused login waits for an edit or Refresh.
    if !forced && (!due || denied) {
        return;
    }
    if forced {
        drop_session(&s.id);
        // Refresh looks into the images without a title again.
        let (mut l, root) = (live(), format!("net://{}/", s.id));
        l.untitled.retain(|k| !k.0.starts_with(&root));
        l.tries.retain(|k, _| !k.0.starts_with(&root));
    }
    let cached = sessions().get(&s.id).cloned();
    let res = cached.map_or_else(|| connect(&s.id), Ok).and_then(|fs| fs.list("").map(|_| fs));
    let mut st = live().status.get(&s.id).cloned().unwrap_or_default();
    st.checked = now();
    match res {
        Ok(fs) => {
            st.free = fs.free_space(&s.packages);
            (st.error, st.online, st.denied) = (None, true, false);
            sessions().entry(s.id.clone()).or_insert(fs);
        }
        Err(e) => {
            drop_session(&s.id);
            let msg = e.to_string();
            if st.error.as_deref() != Some(&msg) {
                log!("network {} ({}): {msg}", s.id, s.host);
            }
            st.denied = e.kind() == io::ErrorKind::PermissionDenied;
            (st.online, st.error, st.free) = (false, Some(msg), None);
        }
    }
    let online = st.online;
    {
        let mut l = live();
        l.status.insert(s.id.clone(), st);
        l.checked.insert(s.id.clone(), Instant::now());
        if !online || s.packages.is_empty() {
            l.pkgs.remove(&s.id);
            l.images.remove(&s.id);
            l.scan_error.remove(&s.id);
            l.cut.remove(&s.id);
            l.scanned.remove(&s.id);
            if let Some(st) = l.status.get_mut(&s.id) {
                st.pkgs = 0;
            }
        }
    }
    let scan_due = online && !s.packages.is_empty() && (forced || live().scanned.get(&s.id).is_none_or(|t| t.elapsed() >= RESCAN));
    if scan_due {
        live().scanning = Some(s.id.clone());
        let (list, images, error, more) = scan_folder(s);
        live().scanning = None;
        // Forgotten or edited meanwhile: the result is stale (the id may already name another storage).
        if get(&s.id).is_none_or(|now| now.host != s.host || now.packages != s.packages) {
            return;
        }
        let mut l = live();
        l.scanned.insert(s.id.clone(), Instant::now());
        if let Some(st) = l.status.get_mut(&s.id) {
            st.pkgs = list.len();
        }
        l.pkgs.insert(s.id.clone(), list);
        l.images.insert(s.id.clone(), images);
        if more { l.cut.insert(s.id.clone()) } else { l.cut.remove(&s.id) };
        match error {
            Some(e) => l.scan_error.insert(s.id.clone(), e),
            None => l.scan_error.remove(&s.id),
        };
    }
    if online {
        read_titles(s);
    }
}

fn mtime_stamp(i: &Image) -> crate::memo::Stamp {
    (i.size, i.mtime, 0)
}

/// An image as the scan lists it: its title from the memo, else the id in its name until `read_titles` looks inside.
fn image_at(storage: &str, path: String, e: super::Entry) -> Image {
    let mut i = Image { path, name: e.name, size: e.size, mtime: e.mtime, storage: storage.into(), title: None, probed: true };
    let known = crate::memo::get("netimg", std::path::Path::new(&i.path), mtime_stamp(&i))
        .and_then(|v| <[String; 3]>::try_from(crate::memo::strs(&v, 3)?).ok());
    i.title = known.map(|[tid, name, version]| (tid, name, version));
    if i.title.is_none() {
        i.probed = live().untitled.contains(&(i.path.clone(), i.size, i.mtime));
        i.title = crate::netimg::title_id(&i.name).map(|tid| (tid, String::new(), String::new()));
    }
    i
}

/// Reads the titles inside the images not looked into yet, for a bounded time; the rest wait for the storage's next
/// turn. Not while a file job uses the storage: the copy has the connection.
fn read_titles(s: &Storage) {
    let t0 = Instant::now();
    let key = |i: &Image| (i.path.clone(), i.size, i.mtime);
    let mut todo: Vec<(u8, Image)> = {
        let l = live();
        l.images.get(&s.id).into_iter().flatten().filter(|i| !i.probed)
            .map(|i| (l.tries.get(&key(i)).copied().unwrap_or(0), i.clone())).collect()
    };
    // One that failed before never keeps the others waiting.
    todo.sort_by_key(|(tries, _)| *tries);
    for (tries, i) in todo {
        if t0.elapsed() >= TITLES_TIME || crate::shutdown::stopping() || crate::files::uses(&format!("net://{}/", s.id)) {
            return;
        }
        // Edited or forgotten meanwhile: a new login is tried by `tend` alone, once.
        if get(&s.id).is_none_or(|now| (now.host, now.port, now.user, now.pass, now.packages)
            != (s.host.clone(), s.port, s.user.clone(), s.pass.clone(), s.packages.clone())) {
            return;
        }
        let title = crate::image::remote(&i.path, TITLE_TIME).and_then(|p| crate::scan::parse_game(&p.param));
        if let Err(e) = &title {
            log!("network {}: {}: no title: {e}", s.id, i.path);
            // Anything but a bad image may pass: tried again, a few times, on a later turn.
            if e.kind() != io::ErrorKind::InvalidData && tries < 2 {
                live().tries.insert(key(&i), tries + 1);
                // The connection is gone or refused: nothing more to read now.
                if super::dead(e) || !sessions().contains_key(&s.id) {
                    return;
                }
                continue;
            }
        }
        let mut l = live();
        match &title {
            Ok((tid, name, version)) => crate::memo::put("netimg", std::path::Path::new(&i.path), mtime_stamp(&i), json!([tid, name, version])),
            Err(_) => {
                l.untitled.insert((i.path.clone(), i.size, i.mtime));
            }
        }
        // Only the entry read: a rescan may have replaced the list meanwhile.
        if let Some(x) = l.images.get_mut(&s.id).and_then(|v| v.iter_mut().find(|x| x.path == i.path && x.size == i.size && x.mtime == i.mtime)) {
            x.probed = true;
            if let Ok(title) = title {
                x.title = Some(title);
            }
        }
    }
}

/// The packages and `.exfat` images in the packages folder: depth <= 4, the near folders first, <= [`SCAN_FOLDERS`] of
/// them and <= [`SCAN_FOUND`] finds; every `.pkg` through `scan::package_at`. Also why the folder itself could not be
/// read, and whether more is in it than that.
fn scan_folder(s: &Storage) -> (Vec<crate::scan::Package>, Vec<Image>, Option<String>, bool) {
    let (mut out, mut images, mut error, mut read, mut more) = (Vec::new(), Vec::new(), None, 0usize, false);
    let mut todo = std::collections::VecDeque::from([(format!("net://{}/{}", s.id, s.packages), 0usize)]);
    while let Some((dir, depth)) = todo.pop_front() {
        if crate::shutdown::stopping() {
            break;
        }
        read += 1;
        let list = match super::list(&dir) {
            Ok(l) => l,
            Err(e) => {
                log!("network {}: packages {dir}: {e}", s.id);
                if depth == 0 {
                    error = Some(format!("{}: {e}", s.packages));
                }
                continue;
            }
        };
        for e in list {
            if out.len() + images.len() >= SCAN_FOUND {
                (more, todo) = (true, Default::default());
                break;
            }
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            if e.dir {
                if depth < SCAN_DEPTH && read + todo.len() < SCAN_FOLDERS {
                    todo.push_back((path, depth + 1));
                } else if depth < SCAN_DEPTH {
                    more = true;
                }
            } else if e.name.to_ascii_lowercase().ends_with(".pkg") {
                if let Some(mut p) = crate::scan::package_at(&path) {
                    p.drive = format!("net://{}", s.id);
                    out.push(p);
                }
            } else if crate::netimg::is_image(&e.name) && e.size > 0 {
                images.push(image_at(&s.id, path, e));
            }
        }
    }
    if more {
        log!("network {}: {}: too much in it; only the first {SCAN_FOLDERS} folders and {SCAN_FOUND} files are listed", s.id, s.packages);
    }
    (out, images, error, more)
}
