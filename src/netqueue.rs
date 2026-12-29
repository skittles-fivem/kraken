//! The copies between a network storage and the console (DESIGN.md "Network images") and the jobs of the Files screen:
//! started one after another, the copies tried again when the connection went. What a copy is and where it goes tells the [`Site`], so tests/netcopy runs all of it.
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
    if !crate::files::active() && !queue().busy() {
        return start(site, path, to, 0).map(|()| false);
    }
    if !file.starts_with("net://") && std::fs::symlink_metadata(&file).is_ok() {
        return Err((409, format!("{file} already exists; nothing is replaced")));
    }
    if crate::files::status()["to"] == file.as_str() && crate::files::active() {
        return Err((409, "this copy is running".into()));
    }
    wait(site, Queued::copy(path, to, &file, size))
}

fn wait<S: Site>(site: &Arc<S>, x: Queued) -> Result<bool, Fail> {
    queue().add(x, None, false).map_err(|m| (409, m.to_string()))?;
    work(site).map_err(|e| (500, format!("can't start the queue: {e}")))?;
    Ok(true)
}

/// Starts a job of the Files screen (see [`crate::files::start`]) now, or once the running one is done: then true.
/// A delete and a replace never wait: they would come after a copy that failed, or hit what took the place meanwhile.
pub fn job<S: Site>(site: &Arc<S>, op: &str, from: &str, to: &str, replace: bool) -> Result<bool, Fail> {
    if crate::update::holding() {
        return Err((409, "an update is being installed; try again when it is done".into()));
    }
    if !crate::files::active() && !queue().busy() {
        match start_job(site, op, from, to, replace) {
            // Another one was first.
            Err((409, _)) if crate::files::active() => {}
            r => return r.map(|()| false),
        }
    }
    if replace || op == "delete" {
        return Err((409, format!("a {} can't wait in the queue: do it when no file job runs or waits any more", if replace { "replace" } else { "delete" })));
    }
    let s = crate::files::status();
    if s["state"] == "running" && s["op"] == op && s["from"] == from && s["to"] == to {
        return Err((409, "this is running already".into()));
    }
    let size = crate::files::check_job(op, from, to, &site.guard())?;
    wait(site, Queued::job(op, from, to, size))
}

fn start_job<S: Site>(site: &Arc<S>, op: &str, from: &str, to: &str, replace: bool) -> Result<(), Fail> {
    let (st, x) = (site.clone(), Queued::job(op, from, to, 0));
    let again = !replace && op != "delete";
    crate::files::start(op, from, to, replace, &site.guard(), move |end| {
        match end {
            End::Done | End::Stopped { rest: false } => {}
            // The copy is there: starting over would only find it in the way.
            End::Half(why) => failed(&x, why),
            // Rest mode ended it: it starts over after the wake.
            End::Stopped { .. } | End::Failed { .. } if again && (end == End::Stopped { rest: true } || crate::shutdown::sleeping()) => {
                let _ = queue().add(x, None, true);
                let _ = work(&st);
            }
            End::Stopped { .. } => failed(&x, "rest mode stopped it".into()),
            End::Failed { why, .. } => failed(&x, why),
        }
        st.wake();
    })
}

/// The next one takes the job's place: this one's failure stays visible in the queue.
fn failed(x: &Queued, why: String) {
    let mut q = queue();
    if q.waiting() {
        let _ = q.add(x.clone(), Some(why), true);
    }
}

/// Starts a copy now. `tries`: how many before it got nowhere.
fn start<S: Site>(site: &Arc<S>, path: &str, to: &str, tries: u8) -> Result<(), Fail> {
    let (file, size) = site.target(path, to)?;
    if !file.starts_with("net://") {
        // The default roots need not exist yet.
        let folder = Path::new(&file).parent().unwrap_or(Path::new("/"));
        std::fs::create_dir_all(folder).map_err(|e| (500, format!("{}: {e}", folder.display())))?;
    }
    let (st, to, f) = (site.clone(), to.to_string(), file.clone());
    let x = Queued::copy(path, &to, &file, size);
    crate::files::transfer(path, &file, &site.guard(), move |end| match end {
        End::Done if f.starts_with("net://") => store::rescan(&to),
        End::Done => st.wake(),
        End::Stopped { rest: false } => {}
        End::Failed { why, lost, moved } if !crate::shutdown::sleeping() => {
            let mut q = queue();
            let tries = if moved { 0 } else { tries.saturating_add(1) };
            let again = if lost && tries < TRIES { q.add(x.clone(), None, true).ok() } else { None };
            if let Some(id) = again {
                q.again(id, tries, Instant::now(), true);
                drop(q);
                log!("files: {}: goes on when the connection is back", x.path);
                let _ = work(&st);
            } else {
                drop(q);
                failed(&x, why);
            }
        }
        // Rest mode stopped it: it goes on after the wake, before the others.
        End::Stopped { .. } | End::Failed { .. } | End::Half(_) => {
            let _ = queue().add(x, None, true);
            let _ = work(&st);
        }
    })
}

/// Makes sure a thread starts what waits, one after another; it ends with the last one.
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
        let ready = |x: &Queued| x.storages().all(|id| {
            store::forgotten(id) || (store::online(id) && (x.job.is_some() || x.file.starts_with("net://") || store::listed(id)))
        });
        let now = Instant::now();
        let Some(x) = waiting.into_iter().find(|x| x.after.is_none_or(|t| t <= now) && ready(x)) else { continue };
        // A drive comes back a while after the wake: a minute for that.
        if x.job.is_some() && x.tries < 4 && [&x.path, &x.to].into_iter().any(|p| crate::files::unplugged(p)) {
            queue().again(x.id, x.tries + 1, now, false);
            continue;
        }
        // Out before it starts: one that fails at once is put back.
        if !queue().take(x.id) {
            queue().started();
            continue;
        }
        let started = match &x.job {
            Some(op) => start_job(&site, op, &x.path, &x.to, false),
            None => start(&site, &x.path, &x.to, x.tries),
        };
        if started.is_ok() {
            queue().started();
        }
        let Err((code, why)) = started else { continue };
        // The user stopped it before it had really begun.
        if code == crate::files::STOPPED {
            queue().started();
            continue;
        }
        if code == 409 && x.job.is_none() && crate::files::landed(&x.file) {
            queue().started();
            store::rescan(&x.to);
            site.wake();
            continue;
        }
        let mut q = queue();
        q.started();
        // Another file job was first, or rest mode began: it stays.
        if crate::files::active() || crate::shutdown::stopping() {
            q.back(x);
            continue;
        }
        let (id, tries) = (x.id, x.tries.saturating_add(1));
        if tries < TRIES && (code == 503 || (x.job.is_none() && matches!(code, 404 | 500))) {
            q.back(x);
            // 503, the storage does not answer: neither would it for the others.
            q.again(id, tries, now, code == 503);
        } else {
            let _ = q.add(x, Some(why), true);
        }
    })?;
    q.worked = true;
    Ok(())
}
