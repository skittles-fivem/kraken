//! Pure parts of the network image library (DESIGN.md "Network images"): names, title ids in file names, the
//! destination folder of a drive, and a job's speed. std only, so its tests run on the host:
//! `rustc --test --edition 2021 src/netimg.rs -o /tmp/netimg && /tmp/netimg`.
use std::collections::VecDeque;
use std::path::Path;
use std::time::{Duration, Instant};

/// Kept free on the console's own drive or a USB one: a copy needs the image's size plus this.
pub const RESERVE: u64 = 1 << 30;
/// The largest file FAT32 holds is one byte less.
pub const FAT32_MAX: u64 = 1 << 32;
/// Ends the hidden name a transfer writes under until it is complete.
const PART: &str = ".kraken-part";

/// A disk image the library lists: `.exfat` in any case, no dot file (macOS writes `._X.exfat` beside X.exfat).
pub fn is_image(name: &str) -> bool {
    !name.starts_with('.') && name.len() > 6 && name.rsplit_once('.').is_some_and(|(_, e)| e.eq_ignore_ascii_case("exfat"))
}

/// The hidden name `name` is written under: a dot file with no image extension, which no scan takes for a game.
/// `n` keeps two apart. Cut to the 255 bytes a file name may have.
pub fn part_name(name: &str, n: u64) -> String {
    let tail = format!(".{n:x}{PART}");
    let mut end = name.len().min(254 - tail.len());
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!(".{}{tail}", &name[..end])
}

/// Whether the last part of `path` is a [`part_name`]: the only files a sweep ever removes.
pub fn is_part(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    name.strip_suffix(PART).and_then(|r| r.strip_prefix('.')).and_then(|r| r.rsplit_once('.'))
        .is_some_and(|(stem, n)| !stem.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The name a paired Dump Forge gets a [`part_name`] file under before it is that (netfs/flink.rs writes every new file
/// under a name of its own first): known from the part's name, so a sweep finds it too. None for any other path.
pub fn peer_name(part: &str) -> Option<String> {
    is_part(part).then(|| format!("{}.kraken-tmp", &part[..part.len() - PART.len()]))
}

/// The first PS5 or PS4 title id (PPSA12345, CUSA12345; any case, `PPSA-12345` too) standing alone in a file name.
pub fn title_id(name: &str) -> Option<String> {
    let b = name.as_bytes();
    let digits = |at: usize| b.get(at..at + 5).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && !b.get(at + 5).is_some_and(u8::is_ascii_digit);
    (0..b.len()).find_map(|i| {
        let head = b.get(i..i + 4)?;
        if !(head.eq_ignore_ascii_case(b"PPSA") || head.eq_ignore_ascii_case(b"CUSA")) || (i > 0 && b[i - 1].is_ascii_alphanumeric()) {
            return None;
        }
        let at = i + 4 + usize::from(matches!(b.get(i + 4), Some(b'-' | b'_')));
        // ASCII by the checks above, so the slices are on character boundaries.
        digits(at).then(|| format!("{}{}", name[i..i + 4].to_ascii_uppercase(), &name[at..at + 5]))
    })
}

/// Where a copy to the drive at `mount` goes, so that the scan finds it: its `homebrew` folder when that is one of
/// `roots` (the scan roots that are not excluded), else the first of them on the drive; None when none is.
pub fn folder_on(mount: &str, roots: &[String]) -> Option<String> {
    let on = |r: &&String| r.as_str() == mount || r.strip_prefix(mount).is_some_and(|x| x.starts_with('/'));
    let home = format!("{mount}/homebrew");
    roots.iter().find(|r| **r == home).or_else(|| roots.iter().find(on)).cloned()
}

/// Seconds a speed is measured over.
const WINDOW: Duration = Duration::from_secs(10);
const STEP: Duration = Duration::from_millis(500);

/// Bytes per second of a running job over the last [`WINDOW`]; falls to 0 when it stalls.
#[derive(Clone, Default)]
pub struct Rate(VecDeque<(Instant, u64)>);

impl Rate {
    /// `done` bytes at `now` (called per piece; kept twice a second).
    pub fn add(&mut self, now: Instant, done: u64) {
        if self.0.back().is_some_and(|(t, _)| now.saturating_duration_since(*t) < STEP) {
            return;
        }
        while self.0.front().is_some_and(|(t, _)| now.saturating_duration_since(*t) > WINDOW) {
            self.0.pop_front();
        }
        self.0.push_back((now, done));
    }

    /// 0 = not known yet, or stalled.
    pub fn speed(&self, now: Instant, done: u64) -> u64 {
        let Some((t, b)) = self.0.iter().find(|(t, _)| now.saturating_duration_since(*t) <= WINDOW) else { return 0 };
        let secs = now.saturating_duration_since(*t).as_secs_f64();
        if secs < 1.0 { 0 } else { (done.saturating_sub(*b) as f64 / secs) as u64 }
    }
}

/// Seconds left at `speed`, None when that can't be told.
pub fn eta(done: u64, total: u64, speed: u64) -> Option<u64> {
    (speed > 0 && total > 0).then(|| total.saturating_sub(done).div_ceil(speed))
}

/// What a waiting job of the Files screen does: copy | move | unpack | delete, over what is there when `replace`.
#[derive(Clone, Debug, PartialEq)]
pub struct Op {
    pub op: String,
    pub replace: bool,
}

/// A copy, or a job of the Files screen, asked for while another file job ran.
#[derive(Clone, Debug, PartialEq)]
pub struct Queued {
    pub id: u64,
    /// The list is in this order.
    place: i64,
    /// The image, and the drive's mount or the storage's id it goes to: checked again as its turn comes. A Files job: its
    /// source and its target.
    pub path: String,
    pub to: String,
    /// The new file: what makes two entries the same copy. A Files job: its target, for a delete what goes.
    pub file: String,
    /// None: a copy of the Library's Network section.
    pub job: Option<Op>,
    pub size: u64,
    /// Why it could not be copied; it stays listed until it is removed or asked for again.
    pub error: Option<String>,
    /// Starts in a row that got nowhere, and when the next one may be.
    pub tries: u8,
    pub after: Option<Instant>,
}

impl Queued {
    pub fn copy(path: &str, to: &str, file: &str, size: u64) -> Queued {
        Queued { id: 0, place: 0, path: path.into(), to: to.into(), file: file.into(), job: None, size, error: None, tries: 0, after: None }
    }

    pub fn job(op: &str, from: &str, to: &str, replace: bool) -> Queued {
        let file = if op == "delete" { from } else { to };
        Queued { job: Some(Op { op: op.into(), replace }), ..Queued::copy(from, to, file, 0) }
    }

    fn same(&self, x: &Queued) -> bool {
        let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        match (&self.job, &x.job) {
            (None, None) => eq(&self.file, &x.file),
            (Some(a), Some(b)) => a.op == b.op && eq(&self.path, &x.path) && eq(&self.to, &x.to),
            _ => false,
        }
    }

    /// Whether one of the two changes what the other reads or changes: at, under or above the same path. ponytail: paths
    /// as text; one place reached by two names (a link, a NAS saved twice) is not seen.
    fn meets(&self, x: &Queued) -> bool {
        let near = |a: &str, b: &str| {
            let (a, b) = (a.to_lowercase(), b.to_lowercase());
            !a.is_empty() && !b.is_empty() && (Path::new(&a).starts_with(&b) || Path::new(&b).starts_with(&a))
        };
        let moves = |q: &Queued| q.job.as_ref().is_some_and(|j| j.op == "move");
        near(&self.file, &x.file) || near(&self.file, &x.path) || near(&self.path, &x.file)
            || ((moves(self) || moves(x)) && near(&self.path, &x.path))
    }

    /// The ids of the network storages it needs.
    pub fn storages(&self) -> impl Iterator<Item = &str> {
        [&self.path, &self.file].into_iter().filter_map(|p| p.strip_prefix("net://")?.split('/').next())
    }

    /// The id of the network storage it comes from or goes to.
    pub fn storage(&self) -> &str {
        let net = if self.path.starts_with("net://") { &self.path } else { &self.file };
        net.strip_prefix("net://").and_then(|r| r.split('/').next()).unwrap_or("")
    }
}

/// The copies that wait for the running file job. ponytail: in memory, a restart of the payload forgets them.
#[derive(Default)]
pub struct Queue {
    list: Vec<Queued>,
    next: u64,
    /// A thread works through it.
    pub worked: bool,
}

pub const QUEUE_MAX: usize = 50;
/// A lost connection is tried again this often in a row, this far apart (a NAS that restarts takes minutes).
pub const TRIES: u8 = 20;
const PAUSE: Duration = Duration::from_secs(15);

impl Queue {
    pub const fn new() -> Queue {
        Queue { list: Vec::new(), next: 1, worked: false }
    }

    /// At the end, or with `first` before all others; its id. Replaces a failed entry of the same file or job.
    pub fn add(&mut self, x: Queued, error: Option<String>, first: bool) -> Result<u64, &'static str> {
        if self.list.iter().any(|q| q.error.is_none() && q.same(&x)) {
            return Err(if x.job.is_some() { "this is already in the queue" } else { "this copy is already in the queue" });
        }
        self.list.retain(|q| !q.same(&x));
        // One that ran is never turned away.
        if !first && self.list.len() >= QUEUE_MAX {
            return Err("the queue is full; remove something from it first");
        }
        let place = if first { self.list.first().map_or(0, |q| q.place.min(0)) - 1 } else { self.next as i64 };
        let id = self.next;
        self.next += 1;
        self.back(Queued { id, place, error, tries: 0, after: None, ..x });
        Ok(id)
    }

    /// Puts an entry taken out with [`Queue::remove`] back at its old place, unless the same copy was asked for meanwhile.
    pub fn back(&mut self, x: Queued) {
        if !self.list.iter().any(|q| q.same(&x)) {
            let at = self.list.iter().position(|q| q.place > x.place).unwrap_or(self.list.len());
            self.list.insert(at, x);
        }
    }

    /// Waits a while and is tried again; false once it was tried [`TRIES`] times. `all`: its storage does not answer, so
    /// all that need it wait as long, and the first of them is the first again.
    pub fn again(&mut self, id: u64, tries: u8, now: Instant, all: bool) -> bool {
        let Some(q) = self.list.iter_mut().find(|q| tries < TRIES && q.error.is_none() && q.id == id) else { return false };
        (q.tries, q.after) = (tries, Some(now + PAUSE));
        let id = q.storage().to_string();
        for q in self.list.iter_mut().filter(|q| all && !id.is_empty() && q.storage() == id) {
            q.after = Some(now + PAUSE);
        }
        true
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let n = self.list.len();
        self.list.retain(|q| q.id != id);
        self.list.len() < n
    }

    /// `x` did not happen (`why`): what waits after it (from `at` on) and meets it, or meets one of those, does not start
    /// by itself any more. A delete or a replace may count on the copy before it.
    fn hold_from(&mut self, at: usize, x: &Queued, why: &str) {
        let mut undone = vec![x.clone()];
        for q in self.list.iter_mut().skip(at).filter(|q| q.error.is_none()) {
            if let Some(u) = undone.iter().find(|u| u.meets(q)) {
                q.error = Some(format!("not started: the job with {} before it {why}", u.path.rsplit('/').next().unwrap_or("")));
                undone.push(q.clone());
            }
        }
    }

    pub fn hold(&mut self, x: &Queued, why: &str) {
        self.hold_from(0, x, why);
    }

    /// The user takes an entry out.
    pub fn give_up(&mut self, id: u64) -> bool {
        let Some(at) = self.list.iter().position(|q| q.id == id) else { return false };
        let x = self.list.remove(at);
        if x.error.is_none() {
            self.hold_from(at, &x, "was taken out of the queue");
        }
        true
    }

    /// Nothing that waits before the entry `id` meets it: it may go first.
    pub fn free(&self, id: u64) -> bool {
        let Some(at) = self.list.iter().position(|q| q.id == id) else { return false };
        !self.list[..at].iter().any(|q| q.error.is_none() && q.meets(&self.list[at]))
    }

    pub fn list(&self) -> &[Queued] {
        &self.list
    }

    pub fn waiting(&self) -> bool {
        self.list.iter().any(|q| q.error.is_none())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn queue_keeps_order_and_one_of_each() {
        let mut q = Queue::new();
        assert!(q.add(Queued::copy("net://a/1", "/data", "/data/1", 1), None, false).is_ok());
        assert!(q.add(Queued::copy("net://a/2", "/data", "/data/2", 1), None, false).is_ok());
        assert!(q.add(Queued::copy("net://a/1", "/data", "/DATA/1", 1), None, false).is_err());
        assert!(q.add(Queued::copy("net://a/0", "/data", "/data/0", 1), None, true).is_ok());
        let files = |q: &Queue| q.list().iter().map(|x| x.file.clone()).collect::<Vec<_>>();
        assert_eq!(files(&q), ["/data/0", "/data/1", "/data/2"]);
        let now = Instant::now();
        assert!(q.again(q.list()[0].id, 1, now, false) && q.list()[0].after.unwrap() > now && q.list()[1].after.is_none());
        assert!(!q.again(q.list()[0].id, TRIES, now, true) && !q.again(99, 0, now, true));
        let id = q.list()[1].id;
        assert!(q.remove(id) && q.add(Queued::copy("net://a/1", "/data", "/data/1", 1), Some("no".into()), true).is_ok());
        assert!(q.add(Queued::copy("net://a/1", "/data", "/data/1", 1), None, false).is_ok());
        assert_eq!(files(&q), ["/data/0", "/data/2", "/data/1"]);
        for id in q.list().iter().map(|x| x.id).collect::<Vec<_>>() {
            assert!(q.waiting() && q.remove(id));
        }
        assert!(!q.waiting() && !q.remove(id));
        for n in 0..QUEUE_MAX {
            assert!(q.add(Queued::copy("p", "/data", &format!("/data/{n}"), 1), None, false).is_ok());
        }
        assert!(q.add(Queued::copy("p", "/data", "/data/more", 1), None, false).is_err());
    }

    /// What is tried in vain keeps its place, and a storage that does not answer is not asked for each copy in turn.
    #[test]
    fn queue_goes_on_in_order() {
        let mut q = Queue::new();
        for n in ["a", "b", "c"] {
            q.add(Queued::copy(&format!("net://n1/{n}"), "/data", &format!("/data/{n}"), 1), None, false).unwrap();
        }
        q.add(Queued::copy("/data/u", "n2", "net://n2/u", 1), None, false).unwrap();
        assert_eq!((q.list()[0].storage(), q.list()[3].storage()), ("n1", "n2"));
        let (now, files) = (Instant::now(), |q: &Queue| q.list().iter().map(|x| x.file.clone()).collect::<Vec<_>>().join(" "));
        let all = "/data/a /data/b /data/c net://n2/u";
        for i in [1, 0, 2, 3] {
            let x = q.list()[i].clone();
            assert!(q.remove(x.id));
            q.back(x.clone());
            assert_eq!(files(&q), all);
            q.back(x);
            assert_eq!(files(&q), all);
        }
        // The copy that ran is cut off: before the others, who wait with it, but not one for another storage.
        let id = q.add(Queued::copy("net://n1/r", "/data", "/data/r", 1), None, true).unwrap();
        assert!(q.again(id, 0, now, true));
        assert_eq!(files(&q), format!("/data/r {all}"));
        assert_eq!(q.list().iter().map(|x| (x.after.is_some(), x.tries)).collect::<Vec<_>>(), [(true, 0), (true, 0), (true, 0), (true, 0), (false, 0)]);
        // Taken out while another one is put before all: it stays behind that one.
        let r = q.list()[0].clone();
        assert!(q.remove(r.id) && q.add(Queued::copy("net://n1/s", "/data", "/data/s", 1), None, true).is_ok());
        q.back(r);
        assert_eq!(files(&q), format!("/data/s /data/r {all}"));
    }

    /// A delete never runs when the copy it counts on did not happen.
    #[test]
    fn what_counts_on_a_job_waits_with_it() {
        let state = |q: &Queue| q.list().iter().map(|x| if x.error.is_some() { 'x' } else { '.' }).collect::<String>();
        let fill = |jobs: &[(&str, &str, &str)]| {
            let mut q = Queue::new();
            for (op, from, to) in jobs {
                q.add(Queued::job(op, from, to, false), None, false).unwrap();
            }
            q
        };
        let ran = Queued::job("copy", "/data/a/Game", "/mnt/usb0/Game", false);
        let mut q = fill(&[("copy", "/data/a/Game", "/mnt/usb1/Game"), ("delete", "/data/a/game/", ""), ("delete", "/data/a/Game2", ""),
            ("delete", "/data/a", ""), ("move", "/data/b", "/data/a/b"), ("copy", "/data/c", "/mnt/usb0/c"), ("copy", "/data/b", "/mnt/usb0/b")]);
        q.hold(&ran, "failed");
        assert_eq!(state(&q), ".x.xx.x");
        assert_eq!(q.list()[1].error.as_deref(), Some("not started: the job with Game before it failed"));
        // The network copy that ran counts as well, and so does one that is taken out; what stands before it does not.
        let mut q = fill(&[("delete", "/data/x.exfat", "")]);
        q.hold(&Queued::copy("/data/x.exfat", "n1", "net://n1/games/x.exfat", 1), "was stopped");
        assert_eq!(state(&q), "x");
        let mut q = fill(&[("copy", "/data/x", "/data/y"), ("copy", "/data/x", "/data/z"), ("delete", "/data/x", "")]);
        let ids: Vec<u64> = q.list().iter().map(|x| x.id).collect();
        assert!(q.free(ids[0]) && q.free(ids[1]) && !q.free(ids[2]));
        assert!(q.give_up(ids[1]) && !q.give_up(ids[1]));
        assert_eq!(state(&q), ".x");
        assert!(q.give_up(ids[2]) && q.add(Queued::job("delete", "/data/x", "", false), None, false).is_ok());
        assert!(q.add(Queued::job("delete", "/data/X", "", false), None, false).is_err());
        assert!(q.add(Queued::job("copy", "/data/x", "/data/w", false), None, false).is_ok());
        assert_eq!(state(&q), "...");
    }

    use super::*;

    #[test]
    fn images() {
        assert!(is_image("Game [PPSA01234].exfat") && is_image("a.EXFAT") && is_image("Игра.exfat"));
        assert!(!is_image("._Game.exfat") && !is_image(".exfat") && !is_image("a.exfat.part") && !is_image("a.pkg") && !is_image("exfat"));
    }

    #[test]
    fn parts() {
        let p = part_name("My Game.exfat", 0x1f);
        assert_eq!(p, ".My Game.exfat.1f.kraken-part");
        assert!(is_part(&format!("/data/homebrew/{p}")) && is_part(&format!("net://n1/sub/disk images/{p}")));
        assert!(!is_image(&p));
        // Never anything a user could have named: no sweep of a plain file.
        for n in ["/data/a.exfat", "/data/.a.kraken-part", "/data/a.1f.kraken-part", "/data/.a.zz.kraken-part", "/data/..1f.kraken-part", ".kraken-part", ""] {
            assert!(!is_part(n), "{n}");
        }
        assert_eq!(peer_name(&format!("sub/{p}")).as_deref(), Some("sub/.My Game.exfat.1f.kraken-tmp"));
        assert_eq!(peer_name("sub/a.exfat"), None);
        let long = part_name(&"й".repeat(127), u64::MAX);
        assert!(long.len() <= 255 && is_part(&long));
    }

    #[test]
    fn title_ids() {
        let id = |n| title_id(n);
        assert_eq!(id("PPSA01234.exfat").as_deref(), Some("PPSA01234"));
        assert_eq!(id("Some Game [ppsa-01234] v1.exfat").as_deref(), Some("PPSA01234"));
        assert_eq!(id("Игра_CUSA00001_x.exfat").as_deref(), Some("CUSA00001"));
        assert_eq!(id("PPSA0123.exfat"), None);
        assert_eq!(id("PPSA012345.exfat"), None);
        assert_eq!(id("XPPSA01234.exfat"), None);
        assert_eq!(id("PPSA é1234 PPSA"), None);
        assert_eq!(id("bad PPSA12 then CUSA54321.exfat").as_deref(), Some("CUSA54321"));
    }

    #[test]
    fn folders() {
        let r: Vec<String> = ["/data/etaHEN/games", "/data/homebrew", "/mnt/usb0", "/mnt/usb0/homebrew", "/mnt/usb1/x"].map(String::from).to_vec();
        assert_eq!(folder_on("/data", &r).as_deref(), Some("/data/homebrew"));
        assert_eq!(folder_on("/mnt/usb0", &r).as_deref(), Some("/mnt/usb0/homebrew"));
        assert_eq!(folder_on("/mnt/usb1", &r).as_deref(), Some("/mnt/usb1/x"));
        assert_eq!(folder_on("/mnt/usb2", &r), None);
        assert_eq!(folder_on("/mnt/usb", &r), None);
        assert_eq!(folder_on("/mnt/usb0", &r[2..3]).as_deref(), Some("/mnt/usb0"));
    }

    #[test]
    fn speed_and_eta() {
        let (t0, s) = (Instant::now(), |n| Duration::from_millis(n));
        let mut r = Rate::default();
        assert_eq!(r.speed(t0, 0), 0);
        for i in 0..=100u64 {
            r.add(t0 + s(i * 200), i * 20_000_000);
        }
        // 100 MB/s, past 4 GiB without losing precision that matters.
        let v = r.speed(t0 + s(20_000), 2_000_000_000);
        assert!((99_000_000..=101_000_000).contains(&v), "{v}");
        // A stall lets it fall, then 0; it recovers.
        assert!(r.speed(t0 + s(28_000), 2_000_000_000) < 30_000_000);
        assert_eq!(r.speed(t0 + s(60_000), 2_000_000_000), 0);
        r.add(t0 + s(60_000), 2_000_000_000);
        assert_eq!(r.speed(t0 + s(62_000), 2_020_000_000), 10_000_000);
        assert_eq!(eta(0, 150_000_000_000, 100_000_000), Some(1500));
        assert_eq!(eta(5, 10, 0), None);
        assert_eq!(eta(10, 10, 5), Some(0));
    }
}
