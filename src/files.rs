//! The Files tab: a port of ps5-dump-forge's file manager (core listing.rs, delete.rs). Browse, make
//! a folder, and copy / move / unpack / delete as one job at a time with progress and cancel.
//! Every change goes through `check` / `target`, the port of delete.rs's refusals (DESIGN.md "Files").
use crate::image::{self, Fs};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{self, Error, ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// (HTTP code, message) of a refusal.
pub type Fail = (u16, String);

/// At most this many entries in one listing (ps5-dump-forge's LIST_MAX).
pub const LIST_MAX: usize = 10_000;
/// Copy buffer and unpack read size.
const CHUNK: usize = 4 << 20;
/// A folder holding ShadowMount+ images is searched this far (delete.rs FIND_MAX).
const FIND_MAX: usize = 200_000;

fn refuse(m: impl Into<String>) -> Fail {
    (409, m.into())
}

/// The errno of `e`, Sony's 0x8002xxxx form folded to the low 16 bits (dump-forge durable.rs).
fn errno(e: &Error) -> Option<i32> {
    e.raw_os_error().map(|c| if c as u32 >> 16 == 0x8002 { c & 0xffff } else { c })
}

/// `e` with the path it happened at (same kind), for the log and the job's error.
fn at(p: &Path) -> impl Fn(Error) -> Error + '_ {
    move |e| Error::new(e.kind(), format!("{}: {e}", p.display()))
}

/// `e` as a refusal: 500 with `what` and the error.
fn fail(e: &Error, what: impl std::fmt::Display) -> Fail {
    (500, format!("{what}: {e}"))
}

/// Like [`fail`], but 404 when the path is not there.
fn lookup_fail(e: &Error, what: impl std::fmt::Display) -> Fail {
    (if e.kind() == ErrorKind::NotFound { 404 } else { 500 }, format!("{what}: {e}"))
}

/// A ps5upload_fpkg error as io::Error (its own io error kept).
fn fpkg_io(e: ps5upload_fpkg::Error) -> Error {
    match e {
        ps5upload_fpkg::Error::Io(io) => io,
        other => Error::new(ErrorKind::InvalidData, other.to_string()),
    }
}

// ---- path rules (pure; tested in a scratch file) ----

/// The drives files can be changed on: the internal /data, USB and extended storage.
fn roots() -> Vec<PathBuf> {
    crate::storage::mount_points().into_iter().map(PathBuf::from).collect()
}

fn root_of(p: &Path) -> Option<PathBuf> {
    roots().into_iter().find(|r| p.starts_with(r))
}

/// `p` is on a USB or extended drive that is not there now.
pub fn unplugged(p: &str) -> bool {
    if let Some(p) = p.strip_prefix("ntfs://") {
        return !crate::netfs::ntfs::is_there(p.split('/').next().unwrap_or(""));
    }
    root_of(Path::new(p)).is_some_and(|r| !crate::storage::is_mounted(&r.to_string_lossy()))
}

/// Why `p` must not be touched, else None. `change`: deleted or moved (a path at, inside or above
/// `protected` is refused); otherwise it is written to (only at or inside `protected` is refused).
/// `protected`: Kraken Mount's mounts and games, built by web.rs.
fn rule(p: &Path, change: bool, protected: &[PathBuf]) -> Option<String> {
    if !p.is_absolute() || p.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) {
        return Some(format!("{}: not a plain absolute path", p.display()));
    }
    let Some(root) = root_of(p) else {
        return Some(format!("{} is outside the drives (/data, /mnt/usbN, /mnt/extN)", p.display()));
    };
    let rel = p.strip_prefix(&root).unwrap_or(p);
    if rel.as_os_str().is_empty() {
        return Some(format!("{} is the root of a drive", p.display()));
    }
    if !crate::storage::is_mounted(&root.to_string_lossy()) {
        return Some(format!("{}: no drive is mounted at {}", p.display(), root.display()));
    }
    // The console's own tree on extended storage (installed games, patches, saves).
    if root.to_string_lossy().starts_with("/mnt/ext") && rel.starts_with("user") {
        return Some(format!("{} belongs to the console (installed games), which is read only", p.display()));
    }
    protected.iter().find(|k| p.starts_with(k) || (change && k.starts_with(p))).map(|k| {
        format!("{} is, or holds, {}, which Kraken Mount has mounted or serves (use the game's own Delete)", p.display(), k.display())
    })
}

/// The stem ShadowMount+ names the mount of `name` by (delete.rs smp_stem), when it mounts it.
fn smp_stem(name: &str) -> Option<&str> {
    let (stem, ext) = name.rsplit_once('.')?;
    ["exfat", "ffpkg", "ffpfs", "ffpfsc"].iter().any(|e| e.eq_ignore_ascii_case(ext)).then_some(stem)
}

/// A rename's new name: one plain component.
fn plain_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains(['/', '\\', '\0'])
}

/// A relative path inside an image that stays inside the folder it is unpacked to.
fn safe_rel(rel: &str) -> bool {
    !rel.is_empty() && rel.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains('\0'))
}

// ---- checks that read the file system ----

/// SMP's mounts, `<stem>_<8 hex>` folders that are mount points (delete.rs smp_mounts). Fails closed.
fn smp_mounted() -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for dir in ["/mnt/shadowmnt", "/mnt/shadowmnt/pfsc"] {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if errno(&e) == Some(libc::ENOENT) => continue,
            Err(e) => return Err(format!("{dir}: {e}")),
        };
        let dev = fs::metadata(dir).map_err(|e| format!("{dir}: {e}"))?.dev();
        for e in rd {
            let e = e.map_err(|e| format!("{dir}: {e}"))?;
            let name = e.file_name().to_string_lossy().into_owned();
            let Some((stem, hex)) = name.rsplit_once('_') else { continue };
            if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            match fs::symlink_metadata(e.path()) {
                Ok(m) if m.is_dir() && m.dev() != dev => found.push(stem.to_string()),
                Ok(_) => {}
                Err(e) if errno(&e) == Some(libc::ENOENT) => {}
                Err(e) => return Err(format!("{dir}/{name}: {e}")),
            }
        }
    }
    Ok(found)
}

/// Refuses an image ShadowMount+ has mounted, or a folder holding one (delete.rs smp_refusal).
fn smp_refusal(real: &Path, dir: bool, verb: &str) -> Option<String> {
    let stems = match smp_mounted() {
        Ok(s) if s.is_empty() => return None,
        Ok(s) => s,
        Err(e) => return Some(format!("can't tell what ShadowMount+ has mounted ({e}); nothing changed")),
    };
    let held = |name: &str| smp_stem(name).is_some_and(|s| stems.iter().any(|m| m == s));
    let why = |image: &Path| Some(format!("ShadowMount+ has {} mounted: stop the game and turn ShadowMount+ off, then {verb} it", image.display()));
    if !dir {
        return real.file_name().and_then(|n| n.to_str()).filter(|n| held(n)).and_then(|_| why(real));
    }
    let (mut todo, mut seen) = (vec![real.to_path_buf()], 0usize);
    while let Some(d) = todo.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(rd) => rd,
            Err(e) => return Some(format!("can't tell whether {} holds an image ShadowMount+ has mounted ({}: {e})", real.display(), d.display())),
        };
        for e in rd {
            seen += 1;
            if seen > FIND_MAX {
                return Some(format!("{} holds more than {FIND_MAX} entries to look through for ShadowMount+ images", real.display()));
            }
            // Fails closed: an entry that can't be read may be a mounted image.
            let (e, t) = match e.and_then(|e| e.file_type().map(|t| (e, t))) {
                Ok(x) => x,
                Err(err) => return Some(format!("can't tell whether {} holds an image ShadowMount+ has mounted ({}: {err})", real.display(), d.display())),
            };
            if t.is_dir() {
                todo.push(e.path());
            } else if t.is_file() && e.file_name().to_str().is_some_and(held) {
                return why(&e.path());
            }
        }
    }
    None
}

/// The first folder under `dir` (links not followed) on another volume (delete.rs mount_inside).
fn mount_inside(dir: &Path, dev: u64) -> io::Result<Option<PathBuf>> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        // DirEntry::metadata is lstat on Unix: a link is never followed here.
        let m = e.metadata()?;
        if !m.is_dir() {
            continue;
        }
        if m.dev() != dev {
            return Ok(Some(e.path()));
        }
        if let Some(m) = mount_inside(&e.path(), dev)? {
            return Ok(Some(m));
        }
    }
    Ok(None)
}

/// `path` as a file or folder that exists, no link: its real path and whether it is a folder. With
/// `change` it is also no drive or volume root, holds no mount, and is none of ShadowMount+'s.
fn check(path: &str, change: bool, verb: &str, protected: &[PathBuf]) -> Result<(PathBuf, bool), Fail> {
    let p = PathBuf::from(path);
    if let Some(m) = rule(&p, change, protected) {
        return Err(refuse(m));
    }
    let meta = fs::symlink_metadata(&p).map_err(|e| lookup_fail(&e, path))?;
    if meta.file_type().is_symlink() {
        return Err(refuse(format!("{path} is a link; pick what it points at instead")));
    }
    if !meta.is_file() && !meta.is_dir() {
        return Err(refuse(format!("{path} is not a file or folder")));
    }
    let real = p.canonicalize().map_err(|e| fail(&e, path))?;
    if let Some(m) = rule(&real, change, protected) {
        return Err(refuse(m));
    }
    let dir = meta.is_dir();
    if change {
        let parent = real.parent().ok_or_else(|| refuse(format!("{path} is the root of a volume")))?;
        let pdev = fs::metadata(parent).map_err(|e| fail(&e, parent.display()))?.dev();
        if pdev != meta.dev() {
            return Err(refuse(format!("{path} is the root of a drive or volume")));
        }
        if dir {
            match mount_inside(&real, meta.dev()) {
                Ok(None) => {}
                Ok(Some(m)) => return Err(refuse(format!("{path} holds {}, where another volume is mounted", m.display()))),
                Err(e) => return Err(fail(&e, format!("reading {path}"))),
            }
        }
        if let Some(m) = smp_refusal(&real, dir, verb) {
            return Err(refuse(m));
        }
    }
    Ok((real, dir))
}

/// Where a new file or folder goes: `to` must not exist ([`place`]).
fn target(to: &str, protected: &[PathBuf]) -> Result<(PathBuf, PathBuf), Fail> {
    let (parent, t) = place(to, protected)?;
    if fs::symlink_metadata(&t).is_ok() {
        return Err(refuse(format!("{to} already exists; nothing is replaced")));
    }
    Ok((parent, t))
}

/// Where a file or folder goes: a name in a folder that exists, on a drive that is not Kraken
/// Mount's. Returns the real parent and the target.
fn place(to: &str, protected: &[PathBuf]) -> Result<(PathBuf, PathBuf), Fail> {
    let p = PathBuf::from(to);
    if let Some(m) = rule(&p, false, protected) {
        return Err(refuse(m));
    }
    let name = match p.components().next_back() {
        Some(Component::Normal(n)) if !n.as_encoded_bytes().contains(&b'\\') => n.to_os_string(),
        _ => return Err(refuse(format!("{to}: not a file or folder name"))),
    };
    let up = p.parent().unwrap_or(Path::new("/"));
    let parent = up.canonicalize().map_err(|e| lookup_fail(&e, up.display()))?;
    if !parent.is_dir() {
        return Err(refuse(format!("{} is not a folder", parent.display())));
    }
    let t = parent.join(name);
    if let Some(m) = rule(&t, false, protected) {
        return Err(refuse(m));
    }
    Ok((parent, t))
}

// ---- replace and merge (dump-forge delete.rs plan_merge; tested in a scratch file) ----

struct Step {
    from: PathBuf,
    to: PathBuf,
    /// `to` exists: a file replaced.
    over: bool,
}

#[derive(Default)]
struct Merge {
    steps: Vec<Step>,
    /// Source folders a move empties, deepest first: removed after.
    emptied: Vec<PathBuf>,
}

fn meta(p: &Path) -> Result<fs::Metadata, Fail> {
    fs::symlink_metadata(p).map_err(|e| fail(&e, format!("reading {}", p.display())))
}

/// Only a file over a file and a folder into a folder, never a link or special file.
fn clash(from: &Path, f: &fs::FileType, to: &Path, t: &fs::FileType) -> Option<String> {
    let (a, b) = (from.display(), to.display());
    Some(if t.is_symlink() {
        format!("{b} is a link: nothing is put in its place")
    } else if !t.is_file() && !t.is_dir() {
        format!("{b} is not a file or folder: nothing is put in its place")
    } else if !f.is_file() && !f.is_dir() {
        format!("{a} is not a file or folder: it doesn't replace {b}")
    } else if f.is_file() && t.is_dir() {
        format!("{b} is a folder: a file is not put in its place")
    } else if f.is_dir() && t.is_file() {
        format!("{b} is a file: a folder is not put in its place")
    } else {
        return None;
    })
}

/// A replaced file is deleted in effect: refused as a delete is.
fn replace_refusal(p: &Path, protected: &[PathBuf]) -> Result<(), Fail> {
    check(&p.to_string_lossy(), true, "replace", protected).map(|_| ())
}

/// Plans `from` onto the existing `to`: a file over a file, a folder merged. Every refusal comes
/// before anything changes; `dev`: the drive `to` must be on.
fn merge_plan(from: &Path, to: &Path, dev: u64, protected: &[PathBuf]) -> Result<Merge, Fail> {
    let (f, t) = (meta(from)?, meta(to)?);
    if (f.dev(), f.ino()) == (t.dev(), t.ino()) {
        return Err(refuse(format!("{} is {} itself; nothing to replace", to.display(), from.display())));
    }
    if let Some(m) = clash(from, &f.file_type(), to, &t.file_type()) {
        return Err(refuse(m));
    }
    let mut merge = Merge::default();
    if f.is_file() {
        replace_refusal(to, protected)?;
        merge.steps.push(Step { from: from.into(), to: to.into(), over: true });
        return Ok(merge);
    }
    if from.starts_with(to) {
        return Err(refuse(format!("{} holds {}; it can't be merged into it", to.display(), from.display())));
    }
    merge_dirs(from, to, dev, protected, &mut merge)?;
    Ok(merge)
}

/// [`merge_plan`] for folders, recursing into folders both hold; links moved, never followed.
fn merge_dirs(from: &Path, to: &Path, dev: u64, protected: &[PathBuf], merge: &mut Merge) -> Result<(), Fail> {
    // A folder merged into takes new files: on the same drive, never Kraken Mount's.
    if meta(to)?.dev() != dev {
        return Err(refuse(format!("{} is another drive or volume; nothing is merged into it", to.display())));
    }
    if let Some(m) = rule(to, false, protected) {
        return Err(refuse(m));
    }
    let mut entries = Vec::new();
    let rd = |e: Error| fail(&e, format!("reading {}", from.display()));
    for e in fs::read_dir(from).map_err(rd)? {
        let e = e.map_err(rd)?;
        let kind = e.file_type().map_err(rd)?;
        entries.push((e.file_name(), kind));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, kind) in entries {
        let (s, t) = (from.join(&name), to.join(&name));
        let tm = match fs::symlink_metadata(&t) {
            Ok(m) => m,
            Err(e) if errno(&e) == Some(libc::ENOENT) => {
                merge.steps.push(Step { from: s, to: t, over: false });
                continue;
            }
            Err(e) => return Err(fail(&e, format!("reading {}", t.display()))),
        };
        if let Some(m) = clash(&s, &kind, &t, &tm.file_type()) {
            return Err(refuse(m));
        }
        if kind.is_dir() {
            merge_dirs(&s, &t, dev, protected, merge)?;
            continue;
        }
        let sm = meta(&s)?;
        if (sm.dev(), sm.ino()) == (tm.dev(), tm.ino()) {
            return Err(refuse(format!("{} is {} itself; nothing to replace", t.display(), s.display())));
        }
        replace_refusal(&t, protected)?;
        merge.steps.push(Step { from: s, to: t, over: true });
    }
    merge.emptied.push(from.into());
    Ok(())
}

/// Whether `to` is `from` under a name differing only in case (a case-insensitive drive finds one
/// at the other; a hard link listed under its own name is not that).
fn recased(from: &Path, to: &Path) -> bool {
    let (Some(a), Some(b)) = (from.file_name(), to.file_name()) else { return false };
    let same = |m: &fs::Metadata, n: &fs::Metadata| (m.dev(), m.ino()) == (n.dev(), n.ino());
    from.parent() == to.parent()
        && a != b
        && a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
        && fs::symlink_metadata(from).is_ok_and(|m| fs::symlink_metadata(to).is_ok_and(|n| same(&m, &n)))
        && fs::read_dir(to.parent().unwrap_or(Path::new("/"))).is_ok_and(|mut rd| rd.all(|e| e.is_ok_and(|e| e.file_name() != b)))
}

// ---- network and NTFS storages (netfs: a PathBuf holds their `net://` / `ntfs://` text as is) ----

/// A `net://` or `ntfs://` path.
fn virt(p: &Path) -> bool {
    crate::netfs::is_virtual(&p.to_string_lossy())
}

fn text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// A netfs error as a refusal: 400 a bad path, 404 not there, 409 refused by the drive, 503 the storage does not answer, else 500.
fn net_fail(e: &Error, what: impl std::fmt::Display) -> Fail {
    let code = match e.kind() {
        ErrorKind::InvalidInput => 400,
        ErrorKind::NotFound => 404,
        ErrorKind::Unsupported | ErrorKind::AlreadyExists | ErrorKind::PermissionDenied => 409,
        _ if crate::netfs::away(e) => 503,
        _ => 500,
    };
    (code, format!("{what}: {e}"))
}

/// What is at `p`: Some(true) a folder, Some(false) a file, None a link or special file (links not followed).
fn kind(p: &Path) -> io::Result<Option<bool>> {
    if virt(p) {
        return crate::netfs::stat(&text(p)).map(|e| Some(e.dir));
    }
    let t = fs::symlink_metadata(p)?.file_type();
    Ok((t.is_dir() || t.is_file()).then_some(t.is_dir()))
}

/// Whether anything is at `p`; a failed look that is not "not there" refuses.
fn exists(p: &Path) -> Result<bool, Fail> {
    match kind(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(net_fail(&e, p.display())),
    }
}

/// The names in a folder; a storage listing a name that is not one plain component fails (it could leave the folder).
fn children(p: &Path) -> io::Result<Vec<std::ffi::OsString>> {
    if !virt(p) {
        return fs::read_dir(p).map_err(at(p))?.map(|e| e.map(|e| e.file_name()).map_err(at(p))).collect();
    }
    crate::netfs::list_raw(&text(p)).map_err(at(p))?.into_iter().map(|e| match plain_name(&e.name) {
        true => Ok(e.name.into()),
        false => Err(Error::new(ErrorKind::InvalidData, format!("{}: the drive lists {:?}, not a plain name", p.display(), e.name))),
    }).collect()
}

/// A storage's root (`net://<id>`, `ntfs://<vol>`): never changed or replaced as a whole.
fn vroot(p: &Path) -> bool {
    let s = text(p);
    crate::netfs::storage_of(&s) == Some(s.trim_end_matches('/'))
}

/// Whether `p` is a storage's root, a share or an export.
fn root(p: &Path) -> Result<bool, Fail> {
    crate::netfs::is_root(&text(p)).map_err(|e| net_fail(&e, p.display()))
}

/// A virtual source: there, and not a storage's root (`change`: nor a share, an export or above one).
fn vcheck(from: &str, change: bool) -> Result<PathBuf, Fail> {
    crate::netfs::stat(from).map_err(|e| net_fail(&e, from))?;
    let p = PathBuf::from(from);
    if vroot(&p) || (change && root(&p)?) {
        return Err(refuse(format!("{from} is the root of a drive")));
    }
    Ok(p)
}

/// [`place`] on a storage: a name in a folder that exists. Returns the parent and the target.
fn vplace(to: &str) -> Result<(PathBuf, PathBuf), Fail> {
    let t = PathBuf::from(to.trim_end_matches('/'));
    let up = t.parent().filter(|_| !vroot(&t)).ok_or_else(|| refuse(format!("{to}: not a file or folder name")))?;
    if root(&t)? {
        return Err(refuse(format!("{to}: not a file or folder name")));
    }
    match crate::netfs::stat(&text(up)) {
        Ok(e) if e.dir => Ok((up.to_path_buf(), t.clone())),
        Ok(_) => Err(refuse(format!("{} is not a folder", up.display()))),
        Err(e) => Err(net_fail(&e, up.display())),
    }
}

/// The running job's paths keep a virtual `p` from being written (`change`: or moved), as [`job_guard`].
fn vjob(p: &Path, change: bool) -> Result<(), Fail> {
    vguard(p, change, &job_guard(&[]))
}

/// [`rule`]'s `protected` check for a virtual `p`: at or inside one (`change`: or above it) is refused.
fn vguard(p: &Path, change: bool, guard: &[PathBuf]) -> Result<(), Fail> {
    match guard.iter().find(|k| p.starts_with(k) || (change && k.starts_with(p))) {
        Some(k) => Err(refuse(format!("{} is, or holds, {}, which an install or the running file job uses", p.display(), k.display()))),
        None => Ok(()),
    }
}

/// [`list`] of a folder on a storage: folders first, then by name.
fn vlist(path: &str) -> Result<Value, Fail> {
    let dir = PathBuf::from(path.trim_end_matches('/'));
    let mut all: Vec<_> = crate::netfs::list(path).map_err(|e| net_fail(&e, path))?.into_iter().filter(|e| plain_name(&e.name)).collect();
    let truncated = all.len() > LIST_MAX;
    all.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.cmp(&b.name)));
    all.truncate(LIST_MAX);
    let entries: Vec<Value> = all.iter().map(|e| json!({
        "name": e.name, "path": dir.join(&e.name).to_string_lossy(), "dir": e.dir, "size": (!e.dir).then_some(e.size),
        "mtime": (e.mtime != 0).then_some(e.mtime), "link": false, "image": false, "mounted": false,
    })).collect();
    let parent = if vroot(&dir) { String::new() } else { dir.parent().map(text).unwrap_or_default() };
    Ok(json!({"path": path, "parent": parent, "entries": entries, "truncated": truncated, "free": crate::netfs::free_space(path), "total": null}))
}

fn vmkdir(path: &str) -> Result<(), Fail> {
    let (_, t) = vplace(path)?;
    vjob(&t, false)?;
    if exists(&t)? {
        return Err(refuse(format!("{path} already exists; nothing is replaced")));
    }
    crate::netfs::mkdir(&text(&t)).map_err(|e| net_fail(&e, path))
}

/// [`rename`] on a storage: netfs::rename, never over what is there `guard`: [`job_guard`].
fn vrename(path: &str, name: &str, guard: &[PathBuf]) -> Result<PathBuf, Fail> {
    let p = PathBuf::from(path.trim_end_matches('/'));
    let to = match p.parent() {
        Some(d) if !root(&p)? => d.join(name),
        _ => return Err(refuse(format!("{path} is the root of a drive, a share or an export"))),
    };
    crate::netfs::stat(path).map_err(|e| net_fail(&e, path))?;
    vguard(&p, true, guard)?;
    vguard(&to, false, guard)?;
    if case_only(&text(&p), &text(&to)) {
        return Err(refuse(format!("{path}: a rename that only changes case isn't done on a network or NTFS drive")));
    }
    if exists(&to)? {
        return Err(refuse(format!("{} already exists; nothing is replaced", to.display())));
    }
    crate::netfs::rename(&text(&p), &text(&to)).map_err(|e| net_fail(&e, format!("renaming {path} to {name}")))?;
    Ok(to)
}

// ---- listing and mkdir ----

/// The Files tab's listing: `path` empty = the drives, else a folder at or inside one (a port of
/// listing::list_dir: folders first, then by name; names that are not UTF-8 left out). `mounted`: at a
/// `protected` path, or an image ShadowMount+ has mounted (listing.rs smp_marked; links never marked).
pub fn list(path: &str, protected: &[PathBuf]) -> Result<Value, Fail> {
    if path.is_empty() {
        let mut entries: Vec<Value> = crate::storage::drives().iter().map(|d| json!({
            "name": d.label, "path": d.mount, "dir": true, "size": null, "mtime": null, "link": false,
            "image": false, "mounted": false, "total": d.total, "free": d.free,
        })).collect();
        // NTFS volumes and the network storages online now, with their own fields (kind, protocol, writable, ...).
        entries.extend(crate::netfs::store::drives().into_iter().filter(|d| d["kind"] == "ntfs" || d["online"] == true).map(|d| {
            let mut v = json!({"name": d["label"], "path": d["mount"], "dir": true, "size": null, "mtime": null, "link": false,
                "image": false, "mounted": false});
            if let (Some(o), Some(extra)) = (v.as_object_mut(), d.as_object()) {
                o.extend(extra.iter().filter(|(k, _)| *k != "mount" && *k != "label").map(|(k, x)| (k.clone(), x.clone())));
            }
            v
        }));
        return Ok(json!({"path": null, "parent": null, "entries": entries, "truncated": false, "free": null, "total": null}));
    }
    if crate::netfs::is_virtual(path) {
        return vlist(path);
    }
    let dir = PathBuf::from(path);
    if !dir.is_absolute() || dir.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) {
        return Err((400, "path: expected a plain absolute path".into()));
    }
    let real = dir.canonicalize().map_err(|e| lookup_fail(&e, path))?;
    let Some(root) = root_of(&real) else { return Err((403, format!("{path} is outside the drives"))) };
    if !crate::storage::is_mounted(&root.to_string_lossy()) {
        return Err((404, format!("{path}: no drive is mounted at {}", root.display())));
    }
    let rd = fs::read_dir(&real).map_err(|e| fail(&e, path))?;
    let (mut entries, mut truncated) = (Vec::new(), false);
    for e in rd.flatten() {
        let Ok(name) = e.file_name().into_string() else { continue };
        if entries.len() == LIST_MAX {
            truncated = true;
            break;
        }
        let full = dir.join(&name);
        let link = e.file_type().is_ok_and(|t| t.is_symlink());
        // A link shows what it points at; a dangling one, itself.
        let Ok(m) = fs::metadata(&full).or_else(|_| e.metadata()) else { continue };
        entries.push((name, full, m, link));
    }
    entries.sort_by(|a, b| b.2.is_dir().cmp(&a.2.is_dir()).then_with(|| a.0.cmp(&b.0)));
    // Mounts that can't be read mark every image (fails closed).
    let smp = smp_mounted();
    if let Err(e) = &smp {
        log!("files: list {path}: {e}; every image shown as mounted");
    }
    let smp_held = |name: &str| smp_stem(name).is_some_and(|s| smp.as_ref().map_or(true, |m| m.iter().any(|x| x == s)));
    let entries: Vec<Value> = entries.into_iter().map(|(name, full, m, link)| json!({
        "name": name, "path": full.to_string_lossy(), "dir": m.is_dir(), "size": (!m.is_dir()).then_some(m.len()),
        "mtime": m.mtime(), "link": link, "image": !m.is_dir() && (image::is_image(&full)
            || full.extension().is_some_and(|e| e.eq_ignore_ascii_case("pkg")) && image::ps4_magic(&full)),
        "mounted": protected.iter().any(|k| *k == full || *k == real.join(&name)) || (!link && !m.is_dir() && smp_held(&name)),
    })).collect();
    // ponytail: "" (the drives) above a drive, else the folder above as typed.
    let parent = if real == root { String::new() } else { dir.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default() };
    let (free, total) = crate::storage::space(&real).unzip();
    Ok(json!({"path": path, "parent": parent, "entries": entries, "truncated": truncated, "free": free, "total": total}))
}

/// The path and, when it resolves, where it leads (a symlink can point onto a drive): what eject_guard checks.
fn eject_paths(p: &str) -> Vec<PathBuf> {
    let p = Path::new(p);
    let real = p.canonicalize().ok().or_else(|| Some(p.parent()?.canonicalize().ok()?.join(p.file_name()?)));
    std::iter::once(p.to_path_buf()).chain(real).collect()
}

/// 409 while an eject releases the drive under one of `paths`.
fn eject_guard(paths: &[PathBuf]) -> Result<(), Fail> {
    if paths.iter().any(|p| crate::install::ejecting(p)) {
        return Err((409, "the drive is being ejected".into()));
    }
    Ok(())
}

pub fn mkdir(path: &str, protected: &[PathBuf]) -> Result<(), Fail> {
    eject_guard(&eject_paths(path))?;
    let r = if crate::netfs::is_virtual(path) {
        vmkdir(path)
    } else {
        target(path, &job_guard(protected)).and_then(|(_, t)| fs::create_dir(&t).map_err(|e| fail(&e, path)))
    };
    match &r {
        Ok(()) => log!("files: made folder {path}"),
        Err((code, m)) => log!("files: mkdir {path} failed ({code}): {m}"),
    }
    r
}

/// `protected` plus the running job's paths: mkdir and rename stay out from under its feet.
fn job_guard(protected: &[PathBuf]) -> Vec<PathBuf> {
    let mut guard = protected.to_vec();
    if let Some(j) = job().as_ref().filter(|j| j.state == "running") {
        for p in [&j.from, &j.to].into_iter().filter(|p| !p.is_empty()).map(PathBuf::from) {
            // Also as resolved: the job ran on real paths, a request may name them through a link.
            let real = p.parent().and_then(|d| d.canonicalize().ok()).zip(p.file_name()).map(|(d, n)| d.join(n));
            guard.extend(real);
            guard.push(p);
        }
    }
    guard
}

/// Renames `path` to `name` in its folder now, refused as a move is (never a replace).
pub fn rename(path: &str, name: &str, protected: &[PathBuf]) -> Result<(), Fail> {
    if !plain_name(name) {
        return Err((400, format!("{name:?}: expected one plain file or folder name")));
    }
    eject_guard(&eject_paths(path))?;
    let guard = job_guard(protected);
    let to = Path::new(path).parent().unwrap_or(Path::new("/")).join(name);
    let to = to.to_string_lossy();
    let r = if crate::netfs::is_virtual(path) { vrename(path, name, &guard) } else { plan("move", path, &to, false, &guard).and_then(|p| match p {
        Plan::Move(from, to, way) => move_now(&from, &to, &way).map(|_| to).map_err(|e| {
            (if e.kind() == ErrorKind::AlreadyExists { 409 } else { 500 }, format!("renaming {path} to {name}: {e}"))
        }),
        _ => Err((500, "bad plan".into())),
    }) };
    match r {
        Ok(ref to) => log!("files: renamed {path} -> {}", to.display()),
        Err((code, ref m)) => log!("files: rename {path} -> {name} failed ({code}): {m}"),
    }
    r.map(|_| ())
}

// ---- the job ----

#[derive(Clone)]
struct Job {
    id: u64,
    op: &'static str,
    from: String,
    to: String,
    /// running | done | error | cancelled
    state: &'static str,
    done_bytes: u64,
    total_bytes: u64,
    done_files: u64,
    total_files: u64,
    current: String,
    error: Option<String>,
    /// "download" | "upload" of an image between the Library's Network section and the console ([`transfer`]).
    transfer: Option<&'static str>,
    rate: crate::netimg::Rate,
    /// Stop was asked for ([`cleanup`] clears `CANCEL`).
    stopped: bool,
    /// It was rest mode that asked, not the user.
    rest: bool,
    /// Where a transfer went on from.
    began: u64,
    /// Its part is kept: the copy can go on.
    kept: bool,
    /// It would be, on a Stop.
    keeps: bool,
    /// A move's copy is whole ([`End::Half`]).
    copied: bool,
}

/// The running job, or the last one until the next starts. ponytail: one job at a time.
static JOB: Mutex<Option<Job>> = Mutex::new(None);
static CANCEL: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(1);

fn job() -> std::sync::MutexGuard<'static, Option<Job>> {
    JOB.lock().unwrap_or_else(|e| e.into_inner())
}

fn with(f: impl FnOnce(&mut Job)) {
    if let Some(j) = job().as_mut() {
        f(j);
    }
}

/// `n` more bytes copied.
fn progress(n: usize) {
    with(|j| {
        j.done_bytes += n as u64;
        j.rate.add(Instant::now(), j.done_bytes);
    });
}

pub fn status() -> Value {
    let speed = |j: &Job| if j.state == "running" { j.rate.speed(Instant::now(), j.done_bytes) } else { 0 };
    match job().as_ref() {
        None => Value::Null,
        Some(j) => json!({
            "kept": j.kept, "keeps": j.keeps, "transfer": j.transfer, "speed": speed(j), "eta": crate::netimg::eta(j.done_bytes, j.total_bytes, speed(j)),
            "id": j.id, "op": j.op, "from": j.from, "to": j.to, "state": j.state, "done_bytes": j.done_bytes,
            "total_bytes": j.total_bytes, "done_files": j.done_files, "total_files": j.total_files,
            "current": j.current, "error": j.error,
        }),
    }
}

/// Whether a job runs: quit refuses then.
pub fn active() -> bool {
    job().as_ref().is_some_and(|j| j.state == "running")
}

/// Whether the running job writes or removes (a move or delete source) at, under or above `path` (the scan's stability check).
pub fn writing(path: &Path) -> bool {
    job().as_ref().is_some_and(|j| {
        let near = |p: &str| !p.is_empty() && (path.starts_with(p) || Path::new(p).starts_with(path));
        j.state == "running" && (near(&j.to) || (matches!(j.op, "move" | "delete") && near(&j.from)))
    })
}

/// Whether the running job has its source or target at or under `prefix` (forget, NTFS eject).
pub fn uses(prefix: &str) -> bool {
    job().as_ref().is_some_and(|j| j.state == "running"
        && [&j.from, &j.to].into_iter().any(|p| !p.is_empty() && Path::new(p.as_str()).starts_with(prefix)))
}

pub fn cancel() -> bool {
    stop(false)
}

/// [`cancel`], unless the running job is not `id` any more: the next one in the queue starts by itself.
pub fn cancel_only(id: u64) -> bool {
    job().as_ref().is_some_and(|j| j.id == id) && cancel()
}

/// [`cancel`] by rest mode: a copy that the user did not stop goes on after the wake.
pub fn cancel_for_rest() -> bool {
    stop(true)
}

fn stop(rest: bool) -> bool {
    let running = active();
    if running {
        with(|j| {
            // The user's Stop counts, before rest mode's or after it.
            j.rest = rest && (j.rest || !j.stopped);
            j.stopped = true;
        });
        CANCEL.store(true, Ordering::SeqCst);
    }
    running
}

fn cancelled() -> io::Result<()> {
    if CANCEL.load(Ordering::SeqCst) {
        return Err(Error::new(ErrorKind::Interrupted, "stopped"));
    }
    Ok(())
}

/// Files and bytes under `p` (regular files only, links not followed). `strict`: a link or special
/// file, which a copy skips, is an error (a move across drives would lose it).
fn tally(p: &Path, strict: bool) -> io::Result<(u64, u64)> {
    cancelled()?;
    if virt(p) {
        let e = crate::netfs::stat(&text(p)).map_err(at(p))?;
        let (mut todo, mut n, mut b) = (vec![p.to_path_buf()], 0, 0);
        if !e.dir {
            return Ok((1, e.size));
        }
        while let Some(d) = todo.pop() {
            cancelled()?;
            for e in crate::netfs::list_raw(&text(&d)).map_err(at(&d))? {
                if !plain_name(&e.name) {
                    return Err(Error::new(ErrorKind::InvalidData, format!("{}: the drive lists {:?}, not a plain name; nothing changed", d.display(), e.name)));
                }
                if e.dir { todo.push(d.join(&e.name)) } else { (n, b) = (n + 1, b + e.size) }
            }
        }
        return Ok((n, b));
    }
    let m = fs::symlink_metadata(p).map_err(at(p))?;
    if m.is_file() {
        return Ok((1, m.len()));
    }
    let (mut n, mut b) = (0, 0);
    if m.is_dir() {
        for e in fs::read_dir(p).map_err(at(p))? {
            let (fn_, fb) = tally(&e.map_err(at(p))?.path(), strict)?;
            n += fn_;
            b += fb;
        }
    } else if strict {
        return Err(Error::other(format!("{} is a link or special file, which a copy to another drive skips; nothing moved", p.display())));
    }
    Ok((n, b))
}

/// Refuses a copy of `bytes` the drive of `to` has no room for.
fn room(to: &Path, bytes: u64) -> io::Result<()> {
    // ponytail: a merge counts every byte, also those of the files it replaces.
    let up = to.parent().unwrap_or(Path::new("/"));
    // A storage that can't tell (FTP) is not checked.
    let free = if virt(to) { crate::netfs::free_space(&text(up)) } else { crate::storage::space(up).map(|s| s.0) };
    match free {
        Some(free) if free < bytes => Err(Error::new(ErrorKind::StorageFull, format!("{}: not enough free space", to.display()))),
        _ => Ok(()),
    }
}

/// Copies a file to `dst`, made with O_EXCL (never over what appeared since the plan); a failure
/// removes only the file this made.
fn copy_file(src: &Path, dst: &Path) -> io::Result<()> {
    if virt(src) || virt(dst) {
        return copy_net(src, dst);
    }
    with(|j| j.current = src.to_string_lossy().into_owned());
    let mut r = File::open(src).map_err(at(src))?;
    // The source's mode: an eboot.bin that loses its exec bit fails to spawn (errno 13).
    let mode = r.metadata().map_err(at(src))?.mode() & 0o7777;
    let mut w = std::os::unix::fs::OpenOptionsExt::mode(fs::OpenOptions::new().write(true).create_new(true), mode)
        .open(dst).map_err(at(dst))?;
    let mut buf = vec![0u8; CHUNK];
    let copied = (|| {
        loop {
            cancelled()?;
            let n = r.read(&mut buf).map_err(at(src))?;
            if n == 0 {
                break;
            }
            w.write_all(&buf[..n]).map_err(at(dst))?;
            progress(n);
        }
        w.sync_all().map_err(at(dst))
    })();
    if copied.is_err() {
        drop(w);
        cleanup(dst);
        return copied;
    }
    with(|j| j.done_files += 1);
    Ok(())
}

/// A local file a copy from a storage writes: synced at the end as a local copy is.
struct Synced(File);

impl crate::netfs::WriteSeq for Synced {
    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.write_all(buf)
    }
    fn sync(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
    fn finish(self: Box<Self>) -> io::Result<()> {
        self.0.sync_all()
    }
}

/// [`copy_file`] with a side on a storage: netfs reads and writes in CHUNK pieces.
fn copy_net(src: &Path, dst: &Path) -> io::Result<()> {
    with(|j| j.current = text(src));
    let r = crate::netfs::open(&text(src)).map_err(at(src))?;
    let size = r.size();
    let mut w: Box<dyn crate::netfs::WriteSeq> = if virt(dst) {
        crate::netfs::create(&text(dst), size).map_err(at(dst))?
    } else {
        // 0777 as unpack: an eboot.bin without the exec bit fails to spawn (errno 13).
        let f = std::os::unix::fs::OpenOptionsExt::mode(fs::OpenOptions::new().write(true).create_new(true), 0o777)
            .open(dst).map_err(at(dst))?;
        Box::new(Synced(f))
    };
    let mut buf = vec![0u8; CHUNK];
    let copied = (|| -> io::Result<()> {
        let mut off = 0u64;
        while off < size {
            cancelled()?;
            let want = usize::try_from(size - off).map_or(CHUNK, |n| n.min(CHUNK));
            let n = r.read_at(off, &mut buf[..want]).map_err(at(src))?;
            if n == 0 {
                return Err(Error::new(ErrorKind::UnexpectedEof, format!("{}: ends at {off} of {size}", src.display())));
            }
            w.write(&buf[..n]).map_err(at(dst))?;
            off += n as u64;
            progress(n);
        }
        Ok(())
    })();
    // An unfinished writer is dropped (abandoned) before its partial file is removed.
    let copied = match copied {
        Ok(()) => w.finish().map_err(at(dst)),
        Err(e) => {
            drop(w);
            Err(e)
        }
    };
    if let Err(e) = &copied {
        // AlreadyExists at the end: the name was taken meanwhile by another file, not ours to delete.
        if e.kind() != ErrorKind::AlreadyExists {
            cleanup(dst);
        }
        return copied;
    }
    with(|j| j.done_files += 1);
    Ok(())
}

/// [`copy_tree`] with a side on a storage.
fn copy_tree_net(src: &Path, dst: &Path) -> io::Result<()> {
    match kind(src).map_err(at(src))? {
        Some(true) => {}
        Some(false) => return copy_file(src, dst),
        None => return Ok(()),
    }
    if virt(dst) { crate::netfs::mkdir(&text(dst)) } else { fs::create_dir(dst) }.map_err(at(dst))?;
    let r = children(src).and_then(|names| names.iter().try_for_each(|n| copy_tree(&src.join(n), &dst.join(n))));
    if r.is_err() {
        cleanup(dst);
    }
    r
}

/// Copies `src` to `dst`, which must not exist (mkdir and O_EXCL fail on what appeared since the
/// plan); a failure removes only what this made. A link or special file is skipped, never followed.
fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    if virt(src) || virt(dst) {
        return copy_tree_net(src, dst);
    }
    let m = fs::symlink_metadata(src).map_err(at(src))?;
    if m.is_file() {
        return copy_file(src, dst);
    }
    if !m.is_dir() {
        return Ok(());
    }
    fs::create_dir(dst).map_err(at(dst))?;
    let r = fs::read_dir(src).map_err(at(src)).and_then(|rd| {
        rd.into_iter().try_for_each(|e| {
            let e = e.map_err(at(src))?;
            copy_tree(&e.path(), &dst.join(e.file_name()))
        })
    });
    if r.is_err() {
        cleanup(dst);
    }
    r
}

/// Removes a file or folder bottom-up, links not followed, no other volume entered.
fn remove_tree(p: &Path) -> io::Result<()> {
    cancelled()?;
    if virt(p) {
        let s = text(p);
        if !crate::netfs::stat(&s).map_err(at(p))?.dir {
            with(|j| {
                j.current = s.clone();
                j.done_files += 1;
            });
            return crate::netfs::remove(&s).map_err(at(p));
        }
        children(p)?.iter().try_for_each(|n| remove_tree(&p.join(n)))?;
        return crate::netfs::rmdir(&s).map_err(at(p));
    }
    let m = fs::symlink_metadata(p).map_err(at(p))?;
    if !m.is_dir() {
        with(|j| {
            j.current = p.to_string_lossy().into_owned();
            j.done_files += 1;
        });
        return fs::remove_file(p).map_err(at(p));
    }
    for e in fs::read_dir(p).map_err(at(p))? {
        let e = e.map_err(at(p))?;
        let em = e.metadata().map_err(at(&e.path()))?;
        if em.is_dir() && em.dev() != m.dev() {
            return Err(Error::other(format!("{}: another volume is mounted here", e.path().display())));
        }
        remove_tree(&e.path())?;
    }
    fs::remove_dir(p).map_err(at(p))
}

/// Deletes `p` unless it became a volume's root since the plan (a mount there is never emptied).
fn delete(p: &Path) -> io::Result<()> {
    if virt(p) {
        if crate::netfs::is_root(&text(p)).map_err(at(p))? {
            return Err(Error::other(format!("{} is the root of a drive, a share or an export; nothing deleted", p.display())));
        }
        return remove_tree(p);
    }
    let dir = p.parent().unwrap_or(Path::new("/"));
    if fs::symlink_metadata(p).map_err(at(p))?.dev() != fs::metadata(dir).map_err(at(dir))?.dev() {
        return Err(Error::other(format!("{} is now the root of a volume; nothing deleted", p.display())));
    }
    remove_tree(p)
}

fn unpack(image: &Path, fs_: Fs, dst: &Path) -> io::Result<()> {
    let mut tree = image::open(image, fs_).map_err(fpkg_io)?.0;
    let files: Vec<(String, u64)> = tree.files().iter().map(|f| (f.path.clone(), f.size)).collect();
    let dirs = tree.empty_dirs().to_vec();
    if let Some(p) = files.iter().map(|f| &f.0).chain(&dirs).find(|p| !safe_rel(p)) {
        return Err(Error::new(ErrorKind::InvalidData, format!("{p:?}: a path that leaves the folder")));
    }
    let total: u64 = files.iter().map(|f| f.1).sum();
    with(|j| {
        j.total_bytes = total;
        j.total_files = files.len() as u64;
    });
    let parent = dst.parent().unwrap_or(Path::new("/"));
    if crate::storage::space(parent).is_some_and(|(f, _)| f < total) {
        return Err(Error::new(ErrorKind::StorageFull, "not enough free space"));
    }
    fs::create_dir(dst).map_err(at(dst))?;
    // Only the folder this made is removed on a failure, never one that appeared since the plan.
    let r = unpack_into(&mut *tree, &files, &dirs, dst);
    if r.is_err() {
        cleanup(dst);
    }
    r
}

fn unpack_into(tree: &mut dyn ps5upload_fpkg::source::SourceTree, files: &[(String, u64)], dirs: &[String], dst: &Path) -> io::Result<()> {
    for (rel, size) in files {
        cancelled()?;
        with(|j| j.current = rel.clone());
        let out = dst.join(rel);
        if let Some(d) = out.parent() {
            fs::create_dir_all(d).map_err(at(d))?;
        }
        // 0777 as a title's own files: an eboot.bin or .sprx without the exec bit fails to spawn (errno 13).
        let mut w = std::os::unix::fs::OpenOptionsExt::mode(fs::OpenOptions::new().write(true).create_new(true), 0o777)
            .open(&out).map_err(at(&out))?;
        let mut off = 0u64;
        while off < *size {
            cancelled()?;
            let part = tree.read_range(rel, off, CHUNK.min((*size - off) as usize)).map_err(fpkg_io)?;
            if part.is_empty() {
                return Err(Error::new(ErrorKind::UnexpectedEof, format!("{rel}: ends at {off} of {size}")));
            }
            w.write_all(&part).map_err(at(&out))?;
            off += part.len() as u64;
            progress(part.len());
        }
        w.sync_all().map_err(at(&out))?;
        with(|j| j.done_files += 1);
    }
    for d in dirs {
        let d = dst.join(d);
        fs::create_dir_all(&d).map_err(at(&d))?;
    }
    Ok(())
}

enum Plan {
    /// A merge when the target exists (`replace`).
    Copy(PathBuf, PathBuf, Option<Merge>),
    Move(PathBuf, PathBuf, Way),
    Unpack(PathBuf, Fs, PathBuf),
    Delete(PathBuf),
    /// One image to or from a network storage ([`transfer`]).
    Transfer(PathBuf, PathBuf),
}

enum Way {
    New,
    /// A case-only rename.
    Recase,
    Merge(Merge),
    /// To another drive: copied (a merge when the target exists), then the original deleted.
    Copy(Option<Merge>),
}

/// A rename across devices panics the PS5 kernel (dump-forge finalize.rs): checked right before each.
fn same_dev(from: &Path, to: &Path) -> io::Result<()> {
    let dir = to.parent().unwrap_or(Path::new("/"));
    if fs::symlink_metadata(from).map_err(at(from))?.dev() != fs::metadata(dir).map_err(at(dir))?.dev() {
        return Err(Error::other(format!("{} and {} are on different drives; nothing moved", from.display(), dir.display())));
    }
    Ok(())
}

/// Renames `from` to `to` on one device, never over what is at `to` (AlreadyExists). FreeBSD has
/// no no-replace rename: a file goes by link(2) + unlink, a folder onto an empty folder made first.
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    if virt(from) {
        // netfs::rename never replaces; a server that would is caught by this look first.
        if kind(to).is_ok() {
            return Err(Error::new(ErrorKind::AlreadyExists, format!("{} already exists; nothing is replaced", to.display())));
        }
        return crate::netfs::rename(&text(from), &text(to)).map_err(at(from));
    }
    same_dev(from, to)?;
    let exists = || Error::new(ErrorKind::AlreadyExists, format!("{} already exists; nothing is replaced", to.display()));
    let kind = fs::symlink_metadata(from).map_err(at(from))?.file_type();
    if kind.is_dir() {
        // rename(2) replaces only an empty folder, so the one made here reserves `to`.
        fs::create_dir(to).map_err(|e| if errno(&e) == Some(libc::EEXIST) { exists() } else { at(to)(e) })?;
        let Err(e) = fs::rename(from, to) else { return Ok(()) };
        // Not empty any more: someone else's files went in; kept.
        if fs::remove_dir(to).is_err() || !matches!(errno(&e), Some(libc::EEXIST | libc::ENOTEMPTY)) {
            return Err(at(from)(e));
        }
    } else if kind.is_file() {
        match fs::hard_link(from, to) {
            Ok(()) => return fs::remove_file(from).map_err(|e| {
                let _ = fs::remove_file(to);
                at(from)(e)
            }),
            Err(e) if errno(&e) == Some(libc::EEXIST) => return Err(exists()),
            Err(_) => {}
        }
    }
    // ponytail: a link, a drive without link(2) (exFAT) or a folder over an empty one refused: an entry made at `to` between this look and the rename is replaced; no atomic way on FreeBSD.
    if fs::symlink_metadata(to).is_ok() {
        return Err(exists());
    }
    fs::rename(from, to).map_err(at(from))
}

/// A move: renames, or a copy then a delete across drives. A merge that fails part way says how much
/// moved, and that stays.
fn move_now(from: &Path, to: &Path, way: &Way) -> io::Result<()> {
    match way {
        Way::New => rename_new(from, to),
        Way::Recase => {
            // Through a temp name: a case-insensitive drive may take the direct rename for a no-op.
            let tmp = from.with_file_name(format!(".kraken-rename-{}", std::process::id()));
            rename_new(from, &tmp)?;
            rename_new(&tmp, to).map_err(|e| match rename_new(&tmp, from) {
                Ok(()) => e,
                Err(_) => Error::new(e.kind(), format!("{e}; {} is left as {}", from.display(), tmp.display())),
            })
        }
        Way::Merge(m) => {
            for (n, s) in m.steps.iter().enumerate() {
                // A Stop between steps leaves the entries moved so far where they are.
                cancelled()?;
                with(|j| j.current = s.from.to_string_lossy().into_owned());
                // A replaced file is the user's choice; a new name is never put over what appeared.
                let r = if s.over && virt(&s.from) {
                    vswap(&s.from, &s.to)
                } else if s.over { same_dev(&s.from, &s.to).and_then(|_| fs::rename(&s.from, &s.to)) } else { rename_new(&s.from, &s.to) };
                r.map_err(|e| Error::new(e.kind(), format!("moving {} to {}: {e}; {n} of {} entries were moved before it and stay", s.from.display(), s.to.display(), m.steps.len())))?;
                with(|j| j.done_files += 1);
            }
            m.emptied.iter().try_for_each(|d| {
                if virt(d) { crate::netfs::rmdir(&text(d)) } else { fs::remove_dir(d) }.map_err(|e| Error::new(e.kind(), format!("moved everything in {} to {}, but removing {}: {e}", from.display(), to.display(), d.display())))
            })
        }
        Way::Copy(merge) => {
            // Copied in full first; the original goes only after (never a cross-device rename).
            copy_all(from, to, merge, true)?;
            with(|j| j.copied = true);
            // A Stop as the copy ended keeps both; one during the delete leaves the original partial, the copy whole.
            cancelled().map_err(|e| Error::other(format!("copied {} to {}; the original is still there: {e}", from.display(), to.display())))?;
            CANCEL.store(false, Ordering::SeqCst);
            delete(from).map_err(|e| Error::other(format!("copied {} to {}, but deleting the original stopped part way: {e}", from.display(), to.display())))
        }
    }
}

/// Counts and checks room for `from`, then copies it (`merge`'s steps when set); `strict`: see [`tally`].
fn copy_all(from: &Path, to: &Path, merge: &Option<Merge>, strict: bool) -> io::Result<()> {
    let (n, b) = tally(from, strict)?;
    with(|j| (j.total_files, j.total_bytes) = (n, b));
    room(to, b)?;
    match merge {
        Some(m) => copy_merge(m),
        None => copy_tree(from, to),
    }
}

/// A new number per temp name: a left-over one (a failed removal) never blocks the next replace in this run;
/// one left by an earlier run with the same pid makes the replace fail with nothing changed.
fn aside_n() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

/// Copies a merge's steps; a replaced file is written beside it, then renamed over it. A failure
/// removes what the step it stopped in made; what was copied before stays.
fn copy_merge(m: &Merge) -> io::Result<()> {
    for (n, s) in m.steps.iter().enumerate() {
        let r = if s.over {
            let tmp = s.to.with_file_name(format!(".kraken-copy-{}-{}", std::process::id(), aside_n()));
            copy_file(&s.from, &tmp).and_then(|_| over(&tmp, &s.to))
        } else {
            copy_tree(&s.from, &s.to)
        };
        if let Err(e) = r {
            return Err(match n {
                0 => e,
                _ if e.kind() == ErrorKind::Interrupted => e,
                _ => Error::new(e.kind(), format!("{e}; {n} of {} entries were copied before it and stay", m.steps.len())),
            });
        }
    }
    Ok(())
}

/// Puts the finished copy `tmp` in place of `to`; a failure removes the copy (the source stays).
fn over(tmp: &Path, to: &Path) -> io::Result<()> {
    let drop_tmp = |e: Error| {
        cleanup(tmp);
        at(to)(e)
    };
    if !virt(to) {
        return fs::rename(tmp, to).map_err(drop_tmp);
    }
    vswap(tmp, to).map_err(drop_tmp)
}

/// Puts `new` at `to` on one storage, which has no replacing rename, never leaving `to` missing on
/// a failure: the old one goes aside first, comes back when the rename fails, and is removed after.
fn vswap(new: &Path, to: &Path) -> io::Result<()> {
    let (n, t) = (text(new), text(to));
    let old = text(&to.with_file_name(format!(".kraken-old-{}-{}", std::process::id(), aside_n())));
    crate::netfs::rename(&t, &old)?;
    if let Err(e) = crate::netfs::rename(&n, &t) {
        return Err(match crate::netfs::rename(&old, &t) {
            Ok(()) => Error::new(e.kind(), format!("{e}; {t} is kept as it was")),
            Err(_) => Error::new(e.kind(), format!("{e}; the old {t} is left as {old}")),
        });
    }
    if let Err(e) = crate::netfs::remove(&old) {
        log!("files: replaced {t}, but removing the old copy {old}: {e}");
    }
    Ok(())
}

/// Two paths on one storage that differ only by case: one entry on a case-insensitive server.
fn case_only(a: &str, b: &str) -> bool {
    a != b && a.eq_ignore_ascii_case(b)
}

fn run(plan: &Plan) -> io::Result<()> {
    // A Stop during the plan (start keeps it): nothing has changed yet.
    cancelled()?;
    match plan {
        Plan::Delete(p) => {
            let (n, b) = tally(p, false)?;
            with(|j| (j.total_files, j.total_bytes) = (n, b));
            delete(p)
        }
        Plan::Move(from, to, way) => {
            with(|j| j.total_files = match way {
                Way::Merge(m) => m.steps.len() as u64,
                _ => 1,
            });
            move_now(from, to, way)?;
            with(|j| j.done_files = j.total_files);
            Ok(())
        }
        Plan::Copy(from, to, merge) => {
            copy_all(from, to, merge, false)
        }
        Plan::Unpack(image, fs_, to) => unpack(image, *fs_, to),
        Plan::Transfer(from, to) => transfer_now(from, to),
    }
}

// ---- image transfers (DESIGN.md "Network images") ----

/// The hidden files transfers write to: one of a copy that was cut off is written on later or removed.
const PARTS_FILE: &str = "/data/krakenmount/transfers.json";
/// How often a copy is synced and the point it can go on from saved.
const CHECKPOINT: u64 = 256 << 20;
/// The same on a storage when the line is slow: after a break nothing more can be saved there, so a line that breaks
/// often would never get to the next point.
const CHECKPOINT_NET: (u64, std::time::Duration) = (64 << 20, std::time::Duration::from_secs(10));
/// Pieces of [`CHUNK`] read ahead of the writer.
const AHEAD: usize = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    pub part: String,
    pub from: String,
    pub to: String,
    /// The source as it was: another one is never continued.
    pub size: u64,
    mtime: i64,
    /// The bytes that are on the drive for sure.
    pub safe: u64,
    /// To be continued; else a sweep removes it.
    pub keep: bool,
}

impl Part {
    fn json(&self) -> Value {
        json!({"part": self.part, "from": self.from, "to": self.to, "size": self.size, "mtime": self.mtime, "safe": self.safe, "keep": self.keep})
    }

    /// Only names a transfer makes: a damaged or edited file never gets anything else written or removed.
    fn parse(v: &Value) -> Option<Part> {
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        // Up to the first test build the list held plain paths.
        let part = v.as_str().map_or_else(|| s("part"), String::from);
        let (from, to, size, safe) = (s("from"), s("to"), v["size"].as_u64().unwrap_or(0), v["safe"].as_u64().unwrap_or(0));
        let beside = Path::new(&part).parent() == Path::new(&to).parent();
        let keep = v["keep"] == true && beside && !from.is_empty() && safe > 0 && safe <= size;
        crate::netimg::is_part(&part).then(|| Part { part, from, to, size, mtime: v["mtime"].as_i64().unwrap_or(0), safe, keep })
    }
}

#[derive(Default)]
struct Parts {
    /// None until read from [`PARTS_FILE`].
    list: Option<Vec<Part>>,
    /// The running transfer's own: a sweep leaves it alone.
    now: Option<String>,
}

fn parts() -> std::sync::MutexGuard<'static, Parts> {
    static P: Mutex<Parts> = Mutex::new(Parts { list: None, now: None });
    P.lock().unwrap_or_else(|e| e.into_inner())
}

impl Parts {
    fn list(&mut self) -> &mut Vec<Part> {
        self.list.get_or_insert_with(|| match fs::read(PARTS_FILE) {
            Ok(b) => serde_json::from_slice::<Vec<Value>>(&b).unwrap_or_else(|e| {
                log!("files: {PARTS_FILE}: {e}, ignored");
                Vec::new()
            }).iter().filter_map(Part::parse).collect(),
            Err(_) => Vec::new(),
        })
    }

    /// Refused while the file is there but can't be read: saving over it would forget parts nobody else knows of.
    fn readable(&self) -> io::Result<()> {
        match (&self.list, fs::read(PARTS_FILE)) {
            (None, Err(e)) if e.kind() != ErrorKind::NotFound => Err(Error::new(e.kind(), format!("{PARTS_FILE}: {e}"))),
            _ => Ok(()),
        }
    }

    fn save(&mut self) -> io::Result<()> {
        let bytes = Value::Array(self.list().iter().map(Part::json).collect()).to_string();
        crate::sys::write_atomic(PARTS_FILE, format!("{PARTS_FILE}.tmp"), bytes.as_bytes(), None, true)
    }

    fn logged_save(&mut self) {
        if let Err(e) = self.save() {
            log!("files: {PARTS_FILE}: {e}");
        }
    }

    fn drop_part(&mut self, part: &str) {
        self.list().retain(|p| p.part != part);
        self.logged_save();
    }

    fn change(&mut self, part: &str, f: impl FnOnce(&mut Part)) {
        if let Some(p) = self.list().iter_mut().find(|p| p.part == part) {
            f(p);
        }
        self.logged_save();
    }
}

/// The copies that stopped and can go on, without the running one.
pub fn paused() -> Vec<Part> {
    let mut p = parts();
    let now = p.now.clone();
    if p.readable().is_err() {
        return Vec::new();
    }
    p.list().iter().filter(|x| x.keep && Some(&x.part) != now.as_ref()).cloned().collect()
}

/// As a new start: the record is read again (tests/netcopy).
#[cfg(test)]
pub fn reread() {
    *parts() = Parts::default();
}

/// Gives a paused copy up: its part is removed now, or by a sweep when its drive or storage is back.
pub fn discard(part: &str) -> bool {
    {
        let mut p = parts();
        let running = p.now.as_deref() == Some(part);
        if running || p.readable().is_err() || !p.list().iter().any(|x| x.part == part && x.keep) {
            return false;
        }
        p.change(part, |x| x.keep = false);
    }
    remove_part(part);
    true
}

/// Whether the copy is whole at its place though its record says it is not: the power went, or the answer to the
/// rename was lost, right after it. The record goes then.
pub fn landed(to: &str) -> bool {
    let done: Vec<Part> = paused().into_iter().filter(|p| p.to == to).collect();
    done.iter().any(|p| {
        let yes = crate::netfs::stat(to).is_ok_and(|e| !e.dir && e.size == p.size) && part_gone(&p.part);
        if yes {
            log!("files: {to} is whole");
            parts().drop_part(&p.part);
        }
        yes
    })
}

/// Removes a part nobody goes on with, and its record once it is gone for sure.
fn remove_part(part: &str) {
    // Looked at after the removal too: SMB says yes and deletes once the last session with the file open is gone.
    let gone = part_names(part).iter().all(|p| part_gone(p) || (crate::netfs::remove(p)
        .inspect(|()| log!("files: removed {p}, left by a transfer that was cut off")).is_ok() && part_gone(p)));
    if gone {
        parts().drop_part(part);
    }
}

/// Whether nothing is at `p` for sure: its drive is mounted, or its folder on the storage reads (a NAS whose pool is
/// not mounted yet answers "not found" for everything in it).
fn part_gone(p: &str) -> bool {
    let path = Path::new(p);
    let there = || match crate::netfs::is_virtual(p) {
        true => path.parent().is_some_and(|d| matches!(kind(d), Ok(Some(true)))),
        false => root_of(path).is_some_and(|r| crate::storage::is_mounted(&r.to_string_lossy())),
    };
    // Asked again after the look: an unmount in between shows an empty folder.
    there() && matches!(kind(path), Err(e) if e.kind() == ErrorKind::NotFound) && there()
}

/// A part and, on a storage, the name a Dump Forge may still have it under.
fn part_names(part: &str) -> Vec<String> {
    let peer = crate::netimg::peer_name(part).filter(|_| crate::netfs::is_virtual(part));
    std::iter::once(part.to_string()).chain(peer).collect()
}

/// Removes the parts nobody goes on with and the records of copies that ended well after all (the netfs thread, each tick; nothing to do most of the time).
/// ponytail: a part on a USB drive is forgotten when another drive sits in its slot.
pub fn sweep() {
    let todo: Vec<Part> = {
        let mut p = parts();
        if p.readable().is_err() {
            return;
        }
        let now = p.now.clone();
        p.list().iter().filter(|x| Some(&x.part) != now.as_ref()).cloned().collect()
    };
    if todo.is_empty() {
        return;
    }
    // One that can't be removed now is not asked for on every tick.
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed().as_secs() < 30) {
            return;
        }
        *last = Some(Instant::now());
    }
    for Part { part, to, keep, .. } in todo {
        // Drives are about to go: rest mode, a shutdown, an eject.
        if crate::shutdown::stopping() {
            return;
        }
        if !crate::netfs::is_virtual(&part) && crate::install::ejecting(Path::new(&part)) {
            continue;
        }
        if let Some(id) = part.strip_prefix("net://").and_then(|r| r.split('/').next()) {
            if crate::netfs::store::forgotten(id) {
                parts().drop_part(&part);
                continue;
            }
            if !crate::netfs::store::online(id) {
                continue;
            }
        }
        // One that fails is tried again later; a drive that is out or read only stays quiet.
        if keep {
            landed(&to);
        } else {
            remove_part(&part);
        }
    }
}

/// The source is not the one the copy began with, or the copy is not whole: nothing of it is of use.
#[derive(Debug)]
struct Changed(String);

impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Changed {}

fn changed(m: String) -> Error {
    Error::new(ErrorKind::InvalidData, Changed(m))
}

/// How long a finished copy waits for a storage that dropped off just then (longer than its check takes to come round).
const SETTLE: std::time::Duration = std::time::Duration::from_secs(90);

/// Checks the finished `part` against the source and gives it its name. A lost connection is waited out: hours of
/// copying are not thrown away for it.
fn settle(from: &Path, before: (u64, i64), part: &Path, to: &Path) -> io::Result<()> {
    let t0 = Instant::now();
    let mut asked = false;
    loop {
        cancelled()?;
        let r = (|| {
            let gone = |p: &Path| matches!(crate::netfs::stat(&text(p)), Err(e) if e.kind() == ErrorKind::NotFound);
            // The answer to an earlier rename was lost, but it was done.
            if asked && gone(part) && crate::netfs::stat(&text(to)).is_ok_and(|e| e.size == before.0) {
                return Ok(());
            }
            let (after, made) = (crate::netfs::stat(&text(from)).map_err(at(from))?, crate::netfs::stat(&text(part)).map_err(at(part))?);
            if (after.size, after.mtime) != before || made.size != before.0 {
                return Err(changed(format!("{} changed while it was copied, or the copy is not whole ({} of {} bytes)", from.display(), made.size, before.0)));
            }
            asked = true;
            rename_new(part, to)
        })();
        match r {
            Err(e) if crate::netfs::away(&e) && t0.elapsed() < SETTLE => log!("files: {e}; tried again"),
            r => return r,
        }
        for _ in 0..12 {
            cancelled()?;
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
}

/// The kept part of a copy of `from` (as it is now) to `to`, and where to go on. One that does not fit is given up.
fn resume_point(from: &Path, to: &Path, now: &crate::netfs::Entry) -> io::Result<Option<(String, u64)>> {
    let (src, dst) = (text(from), text(to));
    let mine: Vec<Part> = {
        let mut p = parts();
        p.readable()?;
        p.list().iter().filter(|x| x.keep && x.to == dst).cloned().collect()
    };
    let mut found = None;
    for x in mine {
        let fits = found.is_none() && x.from == src && now.mtime != 0 && (x.size, x.mtime) == (now.size, now.mtime) && match crate::netfs::stat(&x.part) {
            Ok(e) => !e.dir && e.size >= x.safe && same_pieces(from, &x.part, x.safe)?,
            // Not there for sure, or not to be told now: then neither thrown away nor copied anew.
            Err(e) if !part_gone(&x.part) => return Err(e),
            Err(_) => false,
        };
        if fits {
            found = Some((x.part, x.safe));
        } else {
            log!("files: {} does not fit {src} any more; starting over", x.part);
            parts().change(&x.part, |p| p.keep = false);
            remove_part(&x.part);
        }
    }
    Ok(found)
}

/// Whether pieces of `part`, up to `end`, are the source's: the first and the last 4 MiB (an image's tables and what was
/// written last) and 16 smaller ones between. A size and time alone may be those of another image.
fn same_pieces(from: &Path, part: &str, end: u64) -> io::Result<bool> {
    let (a, b) = (crate::netfs::open(&text(from))?, crate::netfs::open(part)?);
    let read = |r: &crate::netfs::Reader, start: u64, len: usize| -> io::Result<Vec<u8>> {
        let (mut b, mut n) = (vec![0u8; len], 0);
        while n < len {
            cancelled()?;
            match r.read_at(start + n as u64, &mut b[n..])? {
                0 => return Err(ErrorKind::UnexpectedEof.into()),
                got => n += got,
            }
        }
        Ok(b)
    };
    let big = end.min(CHUNK as u64);
    let small = end.min(256 << 10);
    let pieces = [(0, big), (end - big, big)].into_iter().chain((1..=16).map(|i| ((end / 17 * i).min(end - small), small)));
    for (start, len) in pieces {
        if read(&a, start, len as usize)? != read(&b, start, len as usize)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Copies one image under a hidden name beside its target and renames it once it is whole, so neither the library
/// nor a storage's list ever shows a part of one. What was copied is kept when it stops or fails, and the next copy of
/// the same image to the same place goes on from there.
fn transfer_now(from: &Path, to: &Path) -> io::Result<()> {
    let (src, dst) = (text(from), text(to));
    with(|j| j.current = src.clone());
    let before = crate::netfs::stat(&src).map_err(at(from))?;
    with(|j| (j.total_files, j.total_bytes) = (1, before.size));
    let (part_text, start) = match resume_point(from, to, &before)? {
        Some(p) => p,
        None => {
            let name = to.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            // Unlike any other's: two consoles may send one image to one storage.
            let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
            (text(&to.with_file_name(crate::netimg::part_name(&name, n))), 0)
        }
    };
    // What it holds after `start` is written anew: its room is free again.
    if start > 0 && !virt(to) {
        fs::OpenOptions::new().write(true).open(&part_text).and_then(|f| f.set_len(start)).map_err(at(Path::new(&part_text)))?;
    }
    room(to, (before.size - start).saturating_add(if virt(to) { 0 } else { crate::netimg::RESERVE }))?;
    let part = PathBuf::from(&part_text);
    {
        let mut p = parts();
        p.readable()?;
        p.now = Some(part_text.clone());
        if start == 0 {
            p.list().push(Part { part: part_text.clone(), from: src.clone(), to: dst.clone(), size: before.size, mtime: before.mtime, safe: 0, keep: false });
        }
        if let Err(e) = p.save() {
            p.now = None;
            if start == 0 {
                p.list().retain(|x| x.part != part_text);
            }
            return Err(Error::new(e.kind(), format!("{PARTS_FILE}: {e}")));
        }
    }
    let keeps = crate::netfs::resumable(&part_text);
    with(|j| j.keeps = keeps);
    let r = copy_part(from, &part, start, before.size, keeps).and_then(|()| settle(from, (before.size, before.mtime), &part, to));
    // Kept, unless going on can't help: another source, a taken name, a drive it filled up.
    let keep = keeps && r.as_ref().is_err_and(|e| !e.get_ref().is_some_and(|i| i.is::<Changed>()) && !matches!(e.kind(), ErrorKind::AlreadyExists | ErrorKind::StorageFull))
        && parts().list().iter().any(|x| x.part == part_text && x.safe > 0);
    if keep {
        let mut p = parts();
        p.now = None;
        p.change(&part_text, |x| x.keep = true);
        return r;
    }
    if r.is_err() {
        parts().change(&part_text, |x| x.keep = false);
        cleanup(&part);
    }
    // The rename is on the drive before the record goes: a power cut now never leaves a part nothing knows of.
    // Without that sync the record stays, and a sweep drops it once it sees the part gone.
    let gone = match &r {
        Ok(()) => virt(to) || to.parent().is_some_and(|d| File::open(d).and_then(|d| d.sync_all()).is_ok()),
        Err(_) => part_names(&part_text).iter().all(|p| part_gone(p)),
    };
    let mut p = parts();
    p.now = None;
    if gone {
        p.drop_part(&part_text);
    } else {
        p.change(&part_text, |x| x.keep = false);
        if r.is_err() {
            log!("files: {part_text} could not be removed yet; tried again while Kraken Mount runs");
        }
    }
    drop(p);
    r.inspect(|()| log!("files: {src} is whole at {dst}"))
}

/// Writes `part` from `start` to the end of the source, `size`. `keeps`: the point it can go on from is saved on the way
/// and at the end, whatever that is.
fn copy_part(src: &Path, part: &Path, start: u64, size: u64, keeps: bool) -> io::Result<()> {
    let name = text(part);
    let r = crate::netfs::open(&text(src)).map_err(at(src))?;
    if r.size() != size {
        return Err(changed(format!("{} changed while it was copied", src.display())));
    }
    let mut w: Box<dyn crate::netfs::WriteSeq> = if start > 0 {
        log!("files: {} goes on from {start} of {size} bytes", src.display());
        crate::netfs::append(&name, start).map_err(at(part))?
    } else if virt(part) {
        crate::netfs::create(&name, size).map_err(at(part))?
    } else {
        // 0777 as unpack: an eboot.bin without the exec bit fails to spawn (errno 13).
        let f = std::os::unix::fs::OpenOptionsExt::mode(fs::OpenOptions::new().write(true).create_new(true), 0o777)
            .open(part).map_err(at(part))?;
        Box::new(Synced(f))
    };
    with(|j| {
        (j.done_bytes, j.began) = (start, start);
        j.rate.add(Instant::now(), start);
    });
    let (mut off, mut safe) = (start, start);
    // After a sync that failed nothing written since the last point is trusted: the copy ends there.
    let mut save = |w: &mut Box<dyn crate::netfs::WriteSeq>, off: u64| -> io::Result<()> {
        if keeps && off > safe {
            w.sync().map_err(at(part))?;
            safe = off;
            // `keep` from the first point on: also a crash or a power cut leaves a copy that can go on.
            parts().change(&name, |x| (x.safe, x.keep) = (off, true));
        }
        Ok(())
    };
    let (mut saved, mut when, mut broken) = (start, Instant::now(), false);
    let copied = std::thread::scope(|sc| -> io::Result<()> {
        // The next pieces are read while one is written: neither the line nor the drive waits for the other.
        let (tx, pieces) = std::sync::mpsc::sync_channel::<io::Result<Vec<u8>>>(AHEAD - 1);
        let (back, empty) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::Builder::new().name("files-read".into()).spawn_scoped(sc, move || {
            let mut from = start;
            while from < size {
                let mut buf = empty.try_recv().unwrap_or_default();
                buf.resize(usize::try_from(size - from).map_or(CHUNK, |n| n.min(CHUNK)), 0);
                let r = r.read_at(from, &mut buf).map_err(at(src)).and_then(|n| match n {
                    0 => Err(changed(format!("{} changed while it was copied: ends at {from} of {size}", src.display()))),
                    n => {
                        buf.truncate(n);
                        from += n as u64;
                        Ok(buf)
                    }
                });
                // Nobody takes it any more: the copy was stopped, or its other side failed.
                let failed = r.is_err();
                if tx.send(r).is_err() || failed {
                    return;
                }
            }
        })?;
        while off < size {
            cancelled()?;
            let buf = pieces.recv().map_err(|_| Error::other("the reading thread ended"))??;
            cancelled()?;
            w.write(&buf).map_err(at(part))?;
            off += buf.len() as u64;
            progress(buf.len());
            let _ = back.send(buf);
            let (much, long) = CHECKPOINT_NET;
            if off - saved >= CHECKPOINT || (virt(part) && off - saved >= much && when.elapsed() >= long) {
                broken = true;
                save(&mut w, off)?;
                (saved, when, broken) = (off, Instant::now(), false);
            }
        }
        Ok(())
    });
    if copied.is_err() {
        // Rest mode does not wait long: the last point is good enough then, and after a failed sync.
        if !broken && !crate::shutdown::sleeping() {
            let _ = save(&mut w, off);
        }
        return copied;
    }
    save(&mut w, off)?;
    w.finish().map_err(at(part))?;
    with(|j| j.done_files = 1);
    Ok(())
}

/// How a job ended.
#[derive(Debug, PartialEq)]
pub enum End {
    Done,
    /// `rest`: by rest mode, not by the user.
    Stopped { rest: bool },
    /// `lost`: the connection went and the copy can go on; `moved`: more of it is safe than when it began.
    Failed { why: String, lost: bool, moved: bool },
    /// A move to another drive whose copy is whole, but the original is not, or not all, deleted.
    Half(String),
}

/// Starts the copy of one image from a network storage to a local drive or back; `to` is the new file. Never over
/// what is there. `done` gets how it ended.
pub fn transfer(from: &str, to: &str, protected: &[PathBuf], done: impl FnOnce(End) + Send + 'static) -> Result<(), Fail> {
    let down = match (from.starts_with("net://"), to.starts_with("net://")) {
        (true, false) if !crate::netfs::is_virtual(to) => true,
        (false, true) if !crate::netfs::is_virtual(from) => false,
        _ => return Err((400, "expected one side on a network storage and the other on the console".into())),
    };
    launch("copy", Some(if down { "download" } else { "upload" }), from, to, || {
        // SMB: a `:` would make a stream of another file, the others are refused with a bare code.
        let smb = to.strip_prefix("net://").and_then(|r| r.split('/').next()).and_then(crate::netfs::store::get).is_some_and(|s| s.protocol == "smb");
        let name = to.rsplit('/').next().unwrap_or("");
        if smb && (name.contains([':', '*', '?', '"', '<', '>', '|']) || name.ends_with(['.', ' '])) {
            return Err(refuse(format!("{name}: an SMB storage can't hold a name with : * ? \" < > | or a dot or space at its end; rename the file first")));
        }
        // The checks of a plain copy, then the ones an image needs.
        let Plan::Copy(src, dst, None) = plan_net("copy", from, to, false, protected)? else {
            return Err((500, "bad plan".into()));
        };
        let e = crate::netfs::stat(from).map_err(|e| net_fail(&e, from))?;
        if e.dir {
            return Err(refuse(format!("{from} is a folder")));
        }
        let up = dst.parent().map(text).unwrap_or_default();
        if down && e.size >= crate::netimg::FAT32_MAX && crate::storage::fat32(&up) {
            return Err(refuse(format!("{up} is on a FAT32 drive, which can't hold a file of 4 GB or more")));
        }
        // What a paused copy holds already is not needed again.
        let held = paused().iter().filter(|p| p.to == to && p.from == from && p.size == e.size).filter_map(|p| crate::netfs::stat(&p.part).ok()).map(|s| s.size.min(e.size)).max().unwrap_or(0);
        let need = (e.size - held).saturating_add(if down { crate::netimg::RESERVE } else { 0 });
        if let Some(free) = crate::netfs::free_space(&up).filter(|&f| f < need) {
            return Err(refuse(format!("not enough free space in {up}: {free} bytes free, {need} needed")));
        }
        Ok(Plan::Transfer(src, dst))
    }, done)
}

/// Removes what a failed or stopped job made at `p`, a stop notwithstanding; a failure is logged.
fn cleanup(p: &Path) {
    CANCEL.store(false, Ordering::SeqCst);
    if let Err(e) = remove_tree(p) {
        log!("files: removing {} after a failed or stopped job: {e}", p.display());
    }
}

/// The code of a start that the user stopped while its checks ran.
pub const STOPPED: u16 = 410;

/// Checks, then starts `op` (copy | move | unpack | delete) on a thread; `done` gets how it ended.
/// `replace`: copy and move go over a target of the same kind (a file replaced, a folder merged).
pub fn start(op: &str, from: &str, to: &str, replace: bool, protected: &[PathBuf], done: impl FnOnce(End) + Send + 'static) -> Result<(), Fail> {
    let op = known(op)?;
    launch(op, None, from, to, || plan(op, from, to, replace, protected), done)
}

fn known(op: &str) -> Result<&'static str, Fail> {
    ["copy", "move", "unpack", "delete"].into_iter().find(|o| *o == op).ok_or((400, "op: expected copy, move, unpack or delete".into()))
}

/// The checks of [`start`] for a job that has to wait, which are all made again then; its size when it is one file.
pub fn check_job(op: &str, from: &str, to: &str, protected: &[PathBuf]) -> Result<u64, Fail> {
    plan(known(op)?, from, to, false, protected)?;
    let size = match crate::netfs::is_virtual(from) {
        true => crate::netfs::stat(from).ok().filter(|e| !e.dir).map(|e| e.size),
        false => fs::metadata(from).ok().filter(|m| m.is_file()).map(|m| m.len()),
    };
    Ok(size.unwrap_or(0))
}

/// Reserves the one job, plans it and runs it on a thread; `done` gets how it ended (see [`transfer`]).
fn launch(op: &'static str, transfer: Option<&'static str>, from: &str, to: &str, plan: impl FnOnce() -> Result<Plan, Fail>, done: impl FnOnce(End) + Send + 'static) -> Result<(), Fail> {
    // Resolved before the job lock (it may touch a slow drive); checked under it, see web.rs eject.
    let paths: Vec<PathBuf> = eject_paths(from).into_iter().chain(eject_paths(to)).collect();
    let id = NEXT.fetch_add(1, Ordering::SeqCst);
    if crate::shutdown::sleeping() {
        return Err((409, "the console is going to rest mode; try again after it wakes".into()));
    }
    // Reserved before the checks (they may walk a big folder): a second start finds it running.
    let prev = {
        let mut slot = job();
        if slot.as_ref().is_some_and(|j| j.state == "running") {
            return Err((409, "a file job is running; wait for it or stop it first".into()));
        }
        eject_guard(&paths)?;
        slot.replace(Job { id, op, from: from.into(), to: to.into(), state: "running", done_bytes: 0, total_bytes: 0,
            done_files: 0, total_files: 0, current: String::new(), error: None, transfer, rate: Default::default(), stopped: false, rest: false, began: 0, kept: false, keeps: false, copied: false })
    };
    // Cleared here, not after the plan: a Stop during a long plan still stops the job.
    CANCEL.store(false, Ordering::SeqCst);
    let plan = plan().map_err(|(code, m)| {
        log!("files: {op} {from} -> {to} refused ({code}): {m}");
        let was = std::mem::replace(&mut *job(), prev);
        // A Stop while a dead storage was asked: the queue must not try it again.
        if was.is_some_and(|j| j.id == id && j.stopped && !j.rest) { (STOPPED, format!("stopped; {m}")) } else { (code, m) }
    })?;
    // Rest mode sets sleeping before it cancels: a sleep during the planning is seen here.
    if crate::shutdown::sleeping() {
        *job() = None;
        return Err((409, "the console is going to rest mode; try again after it wakes".into()));
    }
    log!("files: {op} {from}{}{to}", if to.is_empty() { "" } else { " -> " });
    let (from, to) = (from.to_string(), to.to_string());
    let spawned = std::thread::Builder::new().name("files".into()).spawn(move || {
        let r = run(&plan);
        let (stopped, copied) = job().as_ref().map_or((false, false), |j| (j.stopped, j.copied));
        let (state, error) = match &r {
            Ok(()) => ("done", None),
            // Also after a Stop: what is where has to be told.
            Err(e) if copied => ("error", Some(e.to_string())),
            // Also when the connection gave up before the Stop was seen.
            Err(e) if e.kind() == ErrorKind::Interrupted || stopped => ("cancelled", None),
            Err(e) => ("error", Some(e.to_string())),
        };
        match &error {
            Some(e) => log!("files: {op} {from} -> {to} failed: {e}"),
            None => log!("files: {op} {from}: {state}"),
        }
        let part = paused().into_iter().find(|p| transfer.is_some() && p.to == to && p.from == from);
        let kept = part.is_some();
        let end = match (&r, &error) {
            (Ok(()), _) => End::Done,
            (Err(_), None) => End::Stopped { rest: job().as_ref().is_some_and(|j| j.rest) },
            (Err(_), Some(why)) if copied => End::Half(why.clone()),
            (Err(e), Some(why)) => End::Failed {
                why: why.clone(),
                lost: crate::netfs::away(e) && crate::netfs::resumable(&to),
                moved: part.is_some_and(|p| job().as_ref().is_some_and(|j| p.safe > j.began)),
            },
        };
        with(|j| {
            j.state = state;
            j.error = error;
            j.kept = kept;
            if state == "done" {
                j.done_bytes = j.total_bytes;
            } else if j.transfer.is_some() {
                // Not the hidden part, which the cleanup counted.
                (j.current, j.done_files) = (j.from.clone(), 0);
            }
        });
        done(end);
    });
    if let Err(e) = spawned {
        log!("files: {op}: can't start the job thread: {e}");
        with(|j| {
            j.state = "error";
            j.error = Some(e.to_string());
        });
        return Err((500, format!("can't start the job: {e}")));
    }
    Ok(())
}

/// The checks of one operation, all before anything changes. `replace`: see [`start`].
fn plan(op: &str, from: &str, to: &str, replace: bool, protected: &[PathBuf]) -> Result<Plan, Fail> {
    if crate::netfs::is_virtual(from) || crate::netfs::is_virtual(to) {
        return plan_net(op, from, to, replace, protected);
    }
    match op {
        "delete" => Ok(Plan::Delete(check(from, true, "delete", protected)?.0)),
        "copy" | "move" | "unpack" => {
            let change = op == "move";
            // Reading a game Kraken Mount serves is fine; only a move changes the source.
            let (src, dir) = check(from, change, op, if change { protected } else { &[] })?;
            let (parent, dst) = if op == "unpack" { target(to, protected)? } else { place(to, protected)? };
            if dst.starts_with(&src) {
                return Err(refuse(format!("{from} can't go into itself ({to})")));
            }
            let dev = |p: &Path| fs::metadata(p).map(|m| m.dev()).map_err(|e| fail(&e, p.display()));
            // A cross-device rename can panic the PS5 kernel: another drive is a copy, then a delete.
            let cross = change && dev(&src)? != dev(&parent)?;
            // An existing target: a case-only rename, refused, or (replace) replaced / merged into.
            let exists = fs::symlink_metadata(&dst).is_ok();
            let merge = match exists {
                true if op == "move" && recased(&src, &dst) => None,
                true if !replace => return Err(refuse(format!("{to} already exists; nothing is replaced"))),
                true => Some(merge_plan(&src, &dst, dev(&parent)?, protected)?),
                false => None,
            };
            match op {
                "copy" => Ok(Plan::Copy(src, dst, merge)),
                "move" => {
                    let way = match merge {
                        _ if cross => Way::Copy(merge),
                        Some(m) => Way::Merge(m),
                        None if exists => Way::Recase,
                        None => Way::New,
                    };
                    Ok(Plan::Move(src, dst, way))
                }
                _ => match image::fs_of(&src).or_else(|| image::ps4_magic(&src).then_some(image::Fs::Ps4Pkg)).filter(|_| !dir) {
                    Some(f) => Ok(Plan::Unpack(src, f, dst)),
                    None => Err((400, format!("{from} is not a .exfat, .ffpkg, .ffpfs, .ffpfsc image or PS4 .pkg"))),
                },
            }
        }
        _ => Err((400, "bad op".into())),
    }
}

/// [`plan`] with a side on a network or NTFS drive; the local side keeps every check of its own.
/// One storage moves by netfs::rename, anything else is a copy (then a delete for a move).
fn plan_net(op: &str, from: &str, to: &str, replace: bool, protected: &[PathBuf]) -> Result<Plan, Fail> {
    let local = |p: &str| !crate::netfs::is_virtual(p);
    if op == "unpack" {
        return Err(refuse("unpacking works only from and to the console's own drives (not NTFS or network ones): copy the image there first"));
    }
    let change = op != "copy";
    let src = if local(from) { check(from, change, op, if change { protected } else { &[] })?.0 } else { vcheck(from, change)? };
    if !local(from) && change {
        vguard(&src, true, protected)?;
    }
    if op == "delete" {
        return Ok(Plan::Delete(src));
    }
    let (parent, dst) = if local(to) { place(to, protected)? } else { vplace(to)? };
    if dst.starts_with(&src) {
        return Err(refuse(format!("{from} can't go into itself ({to})")));
    }
    // A rename can't cross two shares or exports of one storage: that move is a copy and a delete.
    let one = !local(from) && crate::netfs::storage_of(from) == crate::netfs::storage_of(to) && crate::netfs::same_part(from, to);
    let dev = match local(to) {
        true => Some(fs::metadata(&parent).map_err(|e| fail(&e, parent.display()))?.dev()),
        false => None,
    };
    let merge = match exists(&dst)? {
        true if one && case_only(from.trim_end_matches('/'), to.trim_end_matches('/')) => {
            return Err(refuse(format!("{from} and {to} differ only by case: such a move isn't done on a network or NTFS drive")));
        }
        true if !replace => return Err(refuse(format!("{to} already exists; nothing is replaced"))),
        true => Some(merge_net(&src, &dst, dev, protected, true)?),
        false => None,
    };
    // Two saved storages may be one folder (a NAS by name and by IP): the copy's delete would remove what it replaced.
    if op == "move" && merge.is_some() && !one && from.starts_with("net://") && to.starts_with("net://") {
        return Err(refuse(format!("{from} and {to} are on two network storages that may be the same folder: nothing is replaced")));
    }
    Ok(match op {
        "copy" => Plan::Copy(src, dst, merge),
        _ => Plan::Move(src, dst, match merge {
            _ if !one => Way::Copy(merge),
            Some(m) => Way::Merge(m),
            None => Way::New,
        }),
    })
}

/// [`merge_plan`] with a side on a storage: a file over a file, a folder merged, all refusals first.
/// A local target keeps its own (`dev`: the drive its merged folders stay on).
fn merge_net(from: &Path, to: &Path, dev: Option<u64>, protected: &[PathBuf], top: bool) -> Result<Merge, Fail> {
    let look = |p: &Path| kind(p).map_err(|e| fail(&e, format!("reading {}", p.display())));
    let (f, t) = (look(from)?, look(to)?);
    let (a, b) = (from.display(), to.display());
    let why = match (f, t) {
        (_, None) => format!("{b} is a link or not a file or folder: nothing is put in its place"),
        (None, _) => format!("{a} is not a file or folder: it doesn't replace {b}"),
        (Some(false), Some(true)) => format!("{b} is a folder: a file is not put in its place"),
        (Some(true), Some(false)) => format!("{b} is a file: a folder is not put in its place"),
        _ => String::new(),
    };
    if !why.is_empty() {
        return Err(refuse(why));
    }
    let mut merge = Merge::default();
    if f == Some(false) {
        if virt(to) { vguard(to, true, protected)? } else { replace_refusal(to, protected)? }
        merge.steps.push(Step { from: from.into(), to: to.into(), over: true });
        return Ok(merge);
    }
    if top && from.starts_with(to) {
        return Err(refuse(format!("{b} holds {a}; it can't be merged into it")));
    }
    if let Some(dev) = dev {
        if meta(to)?.dev() != dev {
            return Err(refuse(format!("{b} is another drive or volume; nothing is merged into it")));
        }
        if let Some(m) = rule(to, false, protected) {
            return Err(refuse(m));
        }
    }
    for n in children(from).map_err(|e| fail(&e, format!("reading {a}")))? {
        let (s, t) = (from.join(&n), to.join(&n));
        if exists(&t)? {
            let sub = merge_net(&s, &t, dev, protected, false)?;
            merge.steps.extend(sub.steps);
            merge.emptied.extend(sub.emptied);
        } else {
            merge.steps.push(Step { from: s, to: t, over: false });
        }
    }
    merge.emptied.push(from.into());
    Ok(merge)
}
