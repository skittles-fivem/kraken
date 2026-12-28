//! The copies between a network storage and the console (DESIGN.md "Network images"): started one after another, tried
//! again when the connection went. What a copy is and where it goes tells the [`Site`], so tests/netcopy runs all of it.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::files::{End, Fail};
use crate::netfs::store;
use crate::netimg::{Queue, Queued, TRIES};

pub trait Site: Send + Sync + 'static {
    /// The new file a copy of `path` to `to` makes, and its size: every check made afresh.
    fn target(&self, path: &str, to: &str) -> Result<(String, u64), Fail>;
    /// What no file job may touch.
    fn guard(&self) -> Vec<PathBuf>;
    /// The library is looked through again.
    fn wake(&self);
}

pub fn queue() -> MutexGuard<'static, Queue> {
    static Q: Mutex<Queue> = Mutex::new(Queue::new());
    Q.lock().unwrap_or_else(|e| e.into_inner())
}

/// Copies `path` to `to` now, or once the running file job is done: then true.
pub fn copy<S: Site>(site: &Arc<S>, path: &str, to: &str) -> Result<bool, Fail> {
    // The new version takes over in a moment: the queue would be forgotten, and a running copy would keep it out.
    if crate::update::holding() {
        return Err((409, "an update is being installed; copy again when it is done".into()));
    }
    let (file, size) = site.target(path, to)?;
    if !crate::files::active() && !queue().waiting() {
        return start(site, path, to, 0).map(|()| false);
    }
    if !file.starts_with("net://") && std::fs::symlink_metadata(&file).is_ok() {
        return Err((409, format!("{file} already exists; nothing is replaced")));
    }
    if crate::files::status()["to"] == file.as_str() && crate::files::active() {
        return Err((409, "this copy is running".into()));
    }
    queue().add(path, to, &file, size, None, false).map_err(|m| (409, m.to_string()))?;
    work(site).map_err(|e| (500, format!("can't start the queue: {e}")))?;
    Ok(true)
}

/// Starts a copy now. `tries`: how many before it got nowhere.
fn start<S: Site>(site: &Arc<S>, path: &str, to: &str, tries: u8) -> Result<(), Fail> {
    let (file, size) = site.target(path, to)?;
    if !file.starts_with("net://") {
        // The default roots need not exist yet.
        let folder = Path::new(&file).parent().unwrap_or(Path::new("/"));
        std::fs::create_dir_all(folder).map_err(|e| (500, format!("{}: {e}", folder.display())))?;
    }
    let (st, from, to, f) = (site.clone(), path.to_string(), to.to_string(), file.clone());
    crate::files::transfer(path, &file, &site.guard(), move |end| match end {
        End::Done if f.starts_with("net://") => store::rescan(&to),
        End::Done => st.wake(),
        End::Stopped { rest: false } => {}
        End::Failed { why, lost, moved } if !crate::shutdown::sleeping() => {
            let mut q = queue();
            let tries = if moved { 0 } else { tries.saturating_add(1) };
            if lost && tries < TRIES && q.add(&from, &to, &f, size, None, true).is_ok() {
                q.again(&f, tries, Instant::now(), true);
                drop(q);
                log!("files: {from}: goes on when the connection is back");
                let _ = work(&st);
            } else if q.waiting() {
                // The next one takes the job's place: this one's failure stays visible in the queue.
                let _ = q.add(&from, &to, &f, size, Some(why), true);
            }
        }
        // Rest mode stopped it: it goes on after the wake, before the others.
        End::Stopped { .. } | End::Failed { .. } => {
            let _ = queue().add(&from, &to, &f, size, None, true);
            let _ = work(&st);
        }
    })
}

/// Makes sure a thread starts the waiting copies one after another; it ends with the last one.
fn work<S: Site>(site: &Arc<S>) -> std::io::Result<()> {
    let mut q = queue();
    if q.worked {
        return Ok(());
    }
    let site = site.clone();
    std::thread::Builder::new().name("netqueue".into()).spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let waiting: Vec<Queued> = {
            let mut q = queue();
            if !q.waiting() {
                q.worked = false;
                return;
            }
            q.list().iter().filter(|x| x.error.is_none()).cloned().collect()
        };
        if crate::shutdown::stopping() || crate::files::active() || crate::update::holding() {
            continue;
        }
        // One whose storage is offline (a NAS still waking up), or not looked through again yet, lets the others go first.
        let ready = |x: &Queued| {
            let id = x.storage();
            store::forgotten(id) || (store::online(id) && (x.file.starts_with("net://") || store::listed(id)))
        };
        let now = Instant::now();
        let Some(x) = waiting.into_iter().find(|x| x.after.is_none_or(|t| t <= now) && ready(x)) else { continue };
        // Out before it starts: one that fails at once is put back.
        if !queue().remove(x.id) {
            continue;
        }
        let Err((code, why)) = start(&site, &x.path, &x.to, x.tries) else { continue };
        if code == 409 && crate::files::landed(&x.file) {
            store::rescan(&x.to);
            site.wake();
            continue;
        }
        let mut q = queue();
        // Another file job was first, or rest mode began: it stays.
        if crate::files::active() || crate::shutdown::stopping() {
            q.back(x);
            continue;
        }
        let (file, tries) = (x.file.clone(), x.tries.saturating_add(1));
        if matches!(code, 404 | 500 | 503) && tries < TRIES {
            q.back(x);
            // 503, the storage does not answer: neither would it for the others.
            q.again(&file, tries, now, code == 503);
        } else {
            let _ = q.add(&x.path, &x.to, &x.file, x.size, Some(why), true);
        }
    })?;
    q.worked = true;
    Ok(())
}
