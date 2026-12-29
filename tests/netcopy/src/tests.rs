use std::fs;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;

use crate::nas::{wait, Nas, FULL_SPEED, LIB, NET};
use crate::netfs::store;
use crate::{exfat, files, netfs, netqueue, scan, shutdown, storage, update};

const MB: u64 = 1 << 20;
const GB: u64 = 1 << 30;
/// Slow enough to look at a copy of [`SOME`] bytes while it runs.
const SLOW: u64 = 40 * MB;
/// Seconds a sweep may take to come round (files::sweep tries every 30 s) and be done.
const SWEEP: u64 = 75;
const SOME: u64 = 160 * MB + 12_345;

/// `len` bytes that repeat nowhere (xorshift).
fn noise(path: &Path, len: u64) {
    let (mut x, mut left, mut out) = (len | 1, len as usize, Vec::with_capacity(len as usize + 8));
    while left > 0 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let n = left.min(8);
        out.extend_from_slice(&x.to_le_bytes()[..n]);
        left -= n;
    }
    fs::write(path, out).unwrap();
}

/// Byte for byte the same.
fn same(a: &Path, b: &Path) -> bool {
    let (mut fa, mut fb) = (fs::File::open(a).unwrap(), fs::File::open(b).unwrap());
    let len = fa.metadata().unwrap().len();
    if fb.metadata().unwrap().len() != len {
        return false;
    }
    let (mut x, mut y, mut left) = (vec![0u8; 4 << 20], vec![0u8; 4 << 20], len);
    while left > 0 {
        let n = left.min(4 << 20) as usize;
        fa.read_exact(&mut x[..n]).unwrap();
        fb.read_exact(&mut y[..n]).unwrap();
        if x[..n] != y[..n] {
            return false;
        }
        left -= n as u64;
    }
    true
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

/// Starts a transfer; the receiver gets whether `done` was told it worked.
fn begin(from: &str, to: &str) -> Receiver<bool> {
    let (tx, rx) = channel();
    files::transfer(from, to, &[], move |end| tx.send(end == files::End::Done).unwrap()).unwrap();
    rx
}

fn finish(rx: Receiver<bool>, secs: u64) -> (bool, Value) {
    (rx.recv_timeout(Duration::from_secs(secs)).expect("the transfer did not end"), files::status())
}

/// Waits until some of the file went over and more is to come.
fn part_way() -> Value {
    wait("the copy to be part way", 30, || {
        let s = files::status();
        assert_eq!(s["state"], "running", "{s}");
        (s["done_bytes"].as_u64().unwrap() >= 8 * MB).then_some(s)
    })
}

fn refused(from: &str, to: &str, code: u16, words: &str) {
    let e = files::transfer(from, to, &[], |_| panic!("a refused transfer ran")).unwrap_err();
    assert!(e.0 == code && e.1.contains(words), "expected {code} {words:?}, got {e:?}");
}

fn recorded_parts() -> Vec<String> {
    let v: Vec<Value> = fs::read("/data/krakenmount/transfers.json").ok().map(|b| serde_json::from_slice(&b).unwrap()).unwrap_or_default();
    v.iter().map(|v| v["part"].as_str().or(v.as_str()).unwrap().to_string()).collect()
}

/// The one paused copy.
fn kept() -> files::Part {
    let v = files::paused();
    assert_eq!(v.len(), 1, "{v:?}");
    v.into_iter().next().unwrap()
}

/// Goes on with a paused copy to the end and returns where that began.
fn resume(from: &str, to: &str) -> u64 {
    let at = kept().safe;
    let rx = begin(from, to);
    let s = wait("the copy to go on", 30, || Some(files::status()).filter(|s| s["done_bytes"].as_u64().unwrap() > 0));
    let first = s["done_bytes"].as_u64().unwrap();
    let (ok, s) = finish(rx, 60);
    assert!(ok, "{s}");
    assert!(files::paused().is_empty() && recorded_parts().is_empty());
    assert!(first >= at, "{first} of {at}: started over");
    at
}

fn is_part_of(n: &str, name: &str) -> bool {
    n.starts_with(&format!(".{name}.")) && n.ends_with(".kraken-part")
}

/// The real library scan of the console's folder: (title ids, what could not be read).
fn library() -> (Vec<String>, Vec<(PathBuf, String)>) {
    let r = scan::scan(&[LIB.to_string()], &[], &[], false, 0, 2, None, &|_| false);
    assert!(r.unstable.is_empty(), "{:?}", r.unstable);
    (r.games.into_iter().map(|g| g.title_id).collect(), r.errors)
}

fn set_mtime(p: &Path, secs: u64) {
    fs::File::options().write(true).open(p).unwrap().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs)).unwrap();
}

fn image(name: &str) -> Option<store::Image> {
    store::images().into_iter().find(|i| i.name == name)
}

fn rss_mb() -> u64 {
    let s = fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("VmRSS:")).unwrap().trim().trim_end_matches(" kB").parse::<u64>().unwrap() >> 10
}

/// A debug package's CNT header: enough for the scan to class it as a patch.
fn patch_pkg(path: &Path, cid: &str) {
    let mut h = vec![0u8; 0x2000];
    h[..4].copy_from_slice(b"\x7FCNT");
    h[0x40..0x40 + cid.len()].copy_from_slice(cid.as_bytes());
    h[0x74..0x78].copy_from_slice(&0x1Au32.to_be_bytes());
    h[0x78..0x7C].copy_from_slice(&0x0010_0000u32.to_be_bytes());
    fs::write(path, h).unwrap();
}

#[test]
fn discovers_images_beside_packages() {
    let Some(nas) = Nas::start() else { return };
    let g = nas.games();
    fs::create_dir_all(g.join("RPG (EU)/диск 1")).unwrap();
    exfat::game(&g.join("inside.exfat"), 8 * MB, Some(&exfat::param("PPSA11111", "Title From Inside")));
    exfat::game(&g.join("RPG (EU)/диск 1/Имя [PPSA22222] é.EXFAT"), 8 * MB, Some(&exfat::param("PPSA22223", "Нутро")));
    exfat::game(&g.join("empty PPSA33333.exfat"), 8 * MB, None);
    fs::write(g.join("broken.exfat"), vec![7u8; 100_000]).unwrap();
    patch_pkg(&g.join("patch.pkg"), "EP0000-PPSA44444_00-0000000000000000");
    for n in ["._inside.exfat", ".hidden.exfat", "inside.exfat.txt", "zero.exfat"] {
        fs::write(g.join(n), if n == "zero.exfat" { &b""[..] } else { &b"x"[..] }).unwrap();
    }
    fs::write(g.join(".inside.exfat.1f.kraken-part"), "x").unwrap();
    store::refresh();
    let v = wait("four images, all looked into", 40, || Some(store::images()).filter(|v| v.len() == 4 && v.iter().all(|i| i.probed)));
    let t = |n: &str| v.iter().find(|i| i.name == n).unwrap_or_else(|| panic!("{n} not in {v:?}")).title.clone();
    let s = |a: &str, b: &str, c: &str| Some((a.to_string(), b.to_string(), c.to_string()));
    assert_eq!(t("inside.exfat"), s("PPSA11111", "Title From Inside", "01.002.003"));
    // The image's own id wins over the one in its name.
    assert_eq!(t("Имя [PPSA22222] é.EXFAT"), s("PPSA22223", "Нутро", "01.002.003"));
    assert_eq!(t("empty PPSA33333.exfat"), s("PPSA33333", "", ""));
    assert_eq!(t("broken.exfat"), None);
    let deep = image("Имя [PPSA22222] é.EXFAT").unwrap();
    assert_eq!(deep.path, format!("{NET}/RPG (EU)/диск 1/Имя [PPSA22222] é.EXFAT"));
    assert_eq!((deep.size, deep.storage.as_str()), (8 * MB, "n1"));
    let mtime = fs::metadata(g.join("inside.exfat")).unwrap().modified().unwrap().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    assert_eq!(image("inside.exfat").unwrap().mtime as u64, mtime);
    // The package scan is as it was.
    let p = store::packages();
    assert_eq!(p.iter().map(|p| (p.path.to_str().unwrap(), p.kind, p.title_id.as_str(), p.drive.as_str())).collect::<Vec<_>>(),
        [(format!("{NET}/patch.pkg").as_str(), scan::PkgKind::Patch, "PPSA44444", "net://n1")]);
    let st = &store::image_storages()[0];
    assert!(st["online"] == true && st["error"].is_null() && st["folder"] == "sub/disk images" && st["protocol"] == "smb", "{st}");
    // A folder that is gone is told, and the images go with it.
    fs::rename(&g, g.with_file_name("moved")).unwrap();
    store::refresh();
    wait("the missing folder to be told", 20, || store::image_storages()[0]["error"].as_str().map(|e| assert!(e.contains("disk images"), "{e}")));
    assert!(store::images().is_empty());
}

#[test]
fn download_is_whole_and_hidden_until_done() {
    let Some(nas) = Nas::start() else { return };
    let name = "Игра & Déjà vu [PPSA55555] (v1.0) 100%.exfat";
    let src = nas.games().join(name);
    exfat::game(&src, SOME.next_multiple_of(512), Some(&exfat::param("PPSA55555", "Whole")));
    let size = fs::metadata(&src).unwrap().len();
    // Not only zeros: noise over the free middle of the volume.
    let mid = nas.games().join("noise");
    noise(&mid, 100 * MB);
    fs::File::options().write(true).open(&src).unwrap().write_all_at(&fs::read(&mid).unwrap(), 30 * MB + 1).unwrap();
    let (from, to) = (format!("{NET}/{name}"), format!("{LIB}/{name}"));
    nas.speed(SLOW);
    let rx = begin(&from, &to);
    assert!(files::active() && files::uses("net://n1/"));
    // A Refresh meanwhile takes a connection of its own.
    store::refresh();
    let (mut last, mut timed) = (0, 0);
    while files::active() {
        let s = files::status();
        if s["state"] != "running" {
            break;
        }
        let (done, total) = (s["done_bytes"].as_u64().unwrap(), s["total_bytes"].as_u64().unwrap());
        assert!(done >= last && done <= size && (total == size || (total, done) == (0, 0)), "{s}");
        assert!(s["transfer"] == "download" && s["op"] == "copy" && s["from"] == from && s["to"] == to && s["error"].is_null(), "{s}");
        last = done;
        let speed = s["speed"].as_u64().unwrap();
        assert_eq!(s["eta"].is_null(), speed == 0 || total == 0, "{s}");
        if speed > 0 && done < total {
            timed += 1;
            // The proxy never lets more through; well under it on a busy machine is fine.
            assert!((MB..=2 * SLOW).contains(&speed), "{s}");
            assert_eq!(s["eta"].as_u64().unwrap(), (total - done).div_ceil(speed), "{s}");
        }
        // The library never sees it, under any name.
        let there = names(Path::new(LIB));
        if done > 0 && done < total {
            assert!(there.len() == 1 && is_part_of(&there[0], name), "{there:?}");
            assert_eq!(recorded_parts(), [format!("{LIB}/{}", there[0])]);
            let (games, errors) = library();
            assert!(games.is_empty() && errors.is_empty(), "{games:?} {errors:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(timed > 5, "the speed was hardly ever told ({timed})");
    let (ok, s) = finish(rx, 10);
    assert!(ok && s["state"] == "done" && s["done_bytes"] == size && s["total_bytes"] == size && s["done_files"] == 1 && s["speed"] == 0, "{s}");
    assert_eq!(names(Path::new(LIB)), [name]);
    assert!(same(&src, Path::new(&to)));
    assert!(recorded_parts().is_empty());
    let (games, errors) = library();
    assert!(games == ["PPSA55555"] && errors.is_empty(), "{games:?} {errors:?}");
    // Not a second time, and nothing of the first changes.
    refused(&from, &to, 409, "already exists");
    assert_eq!(files::status()["state"], "done");
    assert!(same(&src, Path::new(&to)));
}

/// Stopped, then with the server gone: each time it goes on where it was, and the file is the same in the end.
#[test]
fn stopped_and_cut_downloads_go_on() {
    let Some(mut nas) = Nas::start() else { return };
    let (src, out) = (nas.games().join("a.exfat"), Path::new(LIB).join("a.exfat"));
    noise(&src, SOME);
    let (from, to) = (format!("{NET}/a.exfat"), format!("{LIB}/a.exfat"));
    nas.speed(SLOW);
    let rx = begin(&from, &to);
    part_way();
    assert!(files::cancel());
    let (ok, s) = finish(rx, 10);
    assert!(!ok && s["state"] == "cancelled" && s["kept"] == true && s["error"].is_null() && s["speed"] == 0, "{s}");
    assert!(!files::cancel(), "nothing runs any more");
    let one = kept();
    assert!(one.safe >= 8 * MB && one.size == SOME && one.from == from && one.to == to, "{one:?}");
    assert_eq!(names(Path::new(LIB)).len(), 1);
    let (games, errors) = library();
    assert!(games.is_empty() && errors.is_empty(), "{games:?} {errors:?}");
    // The server dies further on.
    let rx = begin(&from, &to);
    wait("more of it", 30, || (files::status()["done_bytes"].as_u64().unwrap() >= one.safe + 12 * MB).then_some(()));
    nas.kill();
    let (ok, s) = finish(rx, 40);
    assert!(!ok && s["state"] == "error" && s["kept"] == true && s["error"].as_str().is_some_and(|e| e.contains("a.exfat")), "{s}");
    let two = kept();
    assert!(two.safe >= one.safe + 8 * MB && two.part == one.part, "{one:?} {two:?}");
    nas.speed(FULL_SPEED);
    nas.up();
    store::refresh();
    wait("the image to be listed again", 20, || image("a.exfat"));
    resume(&from, &to);
    assert!(same(&src, &out));
    assert_eq!(names(Path::new(LIB)), ["a.exfat"]);
}

/// A kept part is only written on when it and the source are what they were; else the copy starts over.
#[test]
fn a_part_that_does_not_fit_is_not_continued() {
    let Some(nas) = Nas::start() else { return };
    let (src, out) = (nas.games().join("b.exfat"), Path::new(LIB).join("b.exfat"));
    let (from, to) = (format!("{NET}/b.exfat"), format!("{LIB}/b.exfat"));
    for case in 0..5 {
        noise(&src, SOME);
        nas.speed(SLOW);
        let rx = begin(&from, &to);
        part_way();
        files::cancel();
        assert!(!finish(rx, 10).0);
        let k = kept();
        let part = fs::File::options().write(true).open(&k.part).unwrap();
        match case {
            0 => set_mtime(&src, 1_700_000_000),
            1 => part.set_len(k.safe - 1).unwrap(),
            2 => part.write_all_at(b"damaged", k.safe - 100).unwrap(),
            // Another image of the same size and time that ends the same.
            3 => {
                let time = fs::metadata(&src).unwrap().modified().unwrap();
                let f = fs::File::options().write(true).open(&src).unwrap();
                f.write_all_at(b"another", MB).unwrap();
                f.set_modified(time).unwrap();
            }
            _ => fs::remove_file(&k.part).unwrap(),
        }
        nas.speed(FULL_SPEED);
        let (ok, s) = finish(begin(&from, &to), 30);
        assert!(ok, "case {case}: {s}");
        assert!(same(&src, &out), "case {case}");
        assert_eq!(names(Path::new(LIB)), ["b.exfat"], "case {case}");
        assert!(files::paused().is_empty() && recorded_parts().is_empty(), "case {case}");
        fs::remove_file(&out).unwrap();
    }
    // Whole although the record says paused (the power went right after the rename): the record goes, the file stays.
    nas.speed(SLOW);
    let rx = begin(&from, &to);
    part_way();
    files::cancel();
    finish(rx, 10);
    assert!(!files::landed(&to));
    fs::copy(&src, &out).unwrap();
    assert!(!files::landed(&to), "the part is there");
    fs::remove_file(kept().part).unwrap();
    assert!(files::landed(&to) && files::paused().is_empty() && same(&src, &out));
    fs::remove_file(&out).unwrap();
    // Given up: the part goes, once, and only a paused copy's.
    nas.speed(SLOW);
    let rx = begin(&from, &to);
    part_way();
    let running = recorded_parts().remove(0);
    assert!(!files::discard(&running), "it runs");
    files::cancel();
    finish(rx, 10);
    assert!(!files::discard(&format!("{LIB}/.x.kraken-part")));
    assert!(files::discard(&kept().part) && names(Path::new(LIB)).is_empty() && recorded_parts().is_empty());
}

/// Killed in the middle after a checkpoint, as by a power cut: the next start goes on from it.
#[test]
fn a_crash_goes_on_from_the_checkpoint() {
    let Some(nas) = Nas::start() else { return };
    let src = nas.games().join("crash.exfat");
    noise(&src, 640 * MB);
    nas.speed(100 * MB);
    let (from, to) = (format!("{NET}/crash.exfat"), format!("{LIB}/crash.exfat"));
    let mut c = child("child_transfer", &format!("{from}|{to}"));
    wait("the checkpoint", 60, || fs::read_to_string("/data/krakenmount/transfers.json").is_ok_and(|s| s.contains("\"keep\":true")).then_some(()));
    c.kill().unwrap();
    c.wait().unwrap();
    files::reread();
    // What is after the checkpoint may be anything.
    let k = kept();
    assert_eq!(k.safe, 256 * MB);
    let f = fs::File::options().write(true).open(&k.part).unwrap();
    f.set_len(k.safe + 40 * MB).unwrap();
    f.write_all_at(&vec![0xAA; (40 * MB) as usize], k.safe).unwrap();
    nas.speed(FULL_SPEED);
    assert_eq!(resume(&from, &to), 256 * MB);
    assert!(same(&src, &Path::new(LIB).join("crash.exfat")));
}

#[test]
fn hung_server_does_not_hold_the_job_for_ever() {
    let Some(nas) = Nas::start() else { return };
    noise(&nas.games().join("h.exfat"), SOME);
    nas.speed(SLOW);
    let rx = begin(&format!("{NET}/h.exfat"), &format!("{LIB}/h.exfat"));
    part_way();
    nas.speed(0);
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(2));
    assert!(files::cancel());
    // The read alone waits its 30 s: nothing more is asked on that connection.
    let (ok, s) = finish(rx, 40);
    eprintln!("ended {:?} after the server hung: {s}", t0.elapsed());
    assert!(!ok && s["state"] == "cancelled", "{s}");
    assert_eq!(names(Path::new(LIB)).len(), 1);
    assert!(kept().safe > 0);
}

/// The same for an upload, whose save at the end needs that connection, too.
#[test]
fn hung_server_does_not_hold_an_upload() {
    let Some(nas) = Nas::start() else { return };
    noise(&Path::new(LIB).join("h.exfat"), SOME);
    nas.speed(SLOW);
    let rx = begin(&format!("{LIB}/h.exfat"), &format!("{NET}/h.exfat"));
    part_way();
    nas.speed(0);
    std::thread::sleep(Duration::from_secs(2));
    assert!(files::cancel());
    let (ok, s) = finish(rx, 40);
    assert!(!ok && s["state"] == "cancelled", "{s}");
}

#[test]
fn refusals_change_nothing() {
    let Some(nas) = Nas::start() else { return };
    noise(&nas.games().join("c.exfat"), SOME);
    fs::create_dir(nas.games().join("folder.exfat")).unwrap();
    let (from, to) = (format!("{NET}/c.exfat"), format!("{LIB}/c.exfat"));
    // Room for the image but not for the reserve kept free.
    storage::FREE.store(SOME + crate::netimg::RESERVE - 1, SeqCst);
    refused(&from, &to, 409, "not enough free space");
    storage::FREE.store(u64::MAX, SeqCst);
    refused(&format!("{NET}/none.exfat"), &to, 404, "none.exfat");
    refused(&from, &format!("{LIB}/no such/c.exfat"), 404, "no such");
    refused(&format!("{NET}/folder.exfat"), &to, 409, "folder");
    refused(&from, &format!("{NET}/d.exfat"), 400, "one side");
    refused(&format!("{LIB}/x.exfat"), &to, 400, "one side");
    noise(&Path::new(LIB).join("a: b.exfat"), 1);
    refused(&format!("{LIB}/a: b.exfat"), &format!("{NET}/a: b.exfat"), 409, "rename the file");
    fs::remove_file(Path::new(LIB).join("a: b.exfat")).unwrap();
    refused(&from, "/etc/c.exfat", 409, "outside the drives");
    refused(&from, "/data/homebrew/../../etc/c.exfat", 409, "");
    *crate::install::EJECTING.lock().unwrap() = Some("/data".into());
    refused(&from, &to, 409, "ejected");
    *crate::install::EJECTING.lock().unwrap() = None;
    crate::shutdown::SLEEPING.store(true, SeqCst);
    refused(&from, &to, 409, "rest mode");
    crate::shutdown::SLEEPING.store(false, SeqCst);
    let big = nas.games().join("big.exfat");
    fs::File::create(&big).unwrap().set_len(4 * GB).unwrap();
    storage::FAT32.store(true, SeqCst);
    refused(&format!("{NET}/big.exfat"), &format!("{LIB}/big.exfat"), 409, "FAT32");
    storage::FAT32.store(false, SeqCst);
    assert!(names(Path::new(LIB)).is_empty() && recorded_parts().is_empty());
    // One job at a time, and the storage can't be edited or forgotten under it.
    nas.speed(SLOW);
    let rx = begin(&from, &to);
    part_way();
    refused(&from, &format!("{LIB}/other.exfat"), 409, "running");
    assert_eq!(files::start("copy", &from, &format!("{LIB}/other.exfat"), false, &[], |_| ()).unwrap_err().0, 409);
    assert_eq!(store::forget("n1").unwrap_err().0, 409);
    files::cancel();
    finish(rx, 10);
}

#[test]
fn a_source_changed_during_the_copy_is_refused() {
    let Some(nas) = Nas::start() else { return };
    let (net, local) = (nas.games().join("s.exfat"), Path::new(LIB).join("up.exfat"));
    noise(&net, SOME);
    noise(&local, SOME);
    let out = nas.games().join("up.exfat");
    for (from, to, src) in [(format!("{NET}/s.exfat"), format!("{LIB}/s.exfat"), &net), (format!("{LIB}/up.exfat"), format!("{NET}/up.exfat"), &local)] {
        set_mtime(src, 1_700_000_000);
        nas.speed(SLOW);
        let rx = begin(&from, &to);
        part_way();
        // Same size, a newer time.
        set_mtime(src, 1_700_000_100);
        nas.speed(FULL_SPEED);
        let (ok, s) = finish(rx, 30);
        assert!(!ok && s["state"] == "error" && s["error"].as_str().unwrap().contains("changed"), "{s}");
    }
    assert!(!out.exists());
    // Cut short.
    nas.speed(SLOW);
    let rx = begin(&format!("{NET}/s.exfat"), &format!("{LIB}/s.exfat"));
    part_way();
    fs::File::options().write(true).open(&net).unwrap().set_len(MB).unwrap();
    let (ok, s) = finish(rx, 30);
    assert!(!ok && s["state"] == "error", "{s}");
    assert_eq!(names(Path::new(LIB)), ["up.exfat"]);
    assert_eq!(names(&nas.games()), ["s.exfat"]);
}

/// A file that takes the name while the copy runs is kept, and the copy goes.
#[test]
fn never_over_a_file_that_appeared() {
    let Some(nas) = Nas::start() else { return };
    let (net, lib) = (nas.games(), Path::new(LIB));
    noise(&net.join("t.exfat"), SOME);
    noise(&lib.join("u.exfat"), SOME);
    for (from, to, there) in [(format!("{NET}/t.exfat"), format!("{LIB}/t.exfat"), lib.join("t.exfat")), (format!("{LIB}/u.exfat"), format!("{NET}/u.exfat"), net.join("u.exfat"))] {
        nas.speed(SLOW);
        let rx = begin(&from, &to);
        part_way();
        fs::write(&there, "mine").unwrap();
        nas.speed(FULL_SPEED);
        let (ok, s) = finish(rx, 30);
        assert!(!ok && s["state"] == "error" && s["error"].as_str().unwrap().contains("exist"), "{s}");
        assert_eq!(fs::read(&there).unwrap(), b"mine");
    }
    assert_eq!(names(lib), ["t.exfat", "u.exfat"]);
    assert_eq!(names(&net), ["t.exfat", "u.exfat"]);
    assert!(recorded_parts().is_empty());
}

#[test]
fn upload_is_whole_and_listed() {
    let Some(nas) = Nas::start() else { return };
    let name = "Résumé Игра [PPSA66666] (2).exfat";
    let (src, out) = (Path::new(LIB).join(name), nas.games().join(name));
    noise(&src, SOME);
    nas.speed(SLOW);
    let (from, to) = (format!("{LIB}/{name}"), format!("{NET}/{name}"));
    let (tx, rx) = channel();
    files::transfer(&from, &to, &[], move |end| {
        store::rescan("n1"); // as web.rs
        tx.send(end == files::End::Done).unwrap();
    }).unwrap();
    let s = part_way();
    assert!(s["transfer"] == "upload" && s["total_bytes"] == SOME, "{s}");
    let there = names(&nas.games());
    assert!(there.len() == 1 && is_part_of(&there[0], name), "{there:?}");
    assert_eq!(recorded_parts(), [format!("{NET}/{}", there[0])]);
    let (ok, s) = finish(rx, 30);
    assert!(ok && s["state"] == "done" && s["done_bytes"] == SOME, "{s}");
    assert!(same(&src, &out));
    assert_eq!(names(&nas.games()), [name]);
    let i = wait("the storage's list to show it", 20, || image(name));
    assert!(i.title.unwrap().0 == "PPSA66666" && i.size == SOME);
    // No replace, in another letter case neither.
    refused(&from, &to, 409, "already exists");
    noise(&nas.games().join("Other.exfat"), 100);
    refused(&from, &format!("{NET}/OTHER.EXFAT"), 409, "already exists");
    // The server's own free space counts (nothing kept back there).
    nas.set_free(SOME - 4096);
    refused(&from, &format!("{NET}/more.exfat"), 409, "not enough free space");
    assert_eq!(names(&nas.games()), ["Other.exfat", name]);
    assert!(recorded_parts().is_empty());
}

#[test]
fn stopped_and_cut_uploads_go_on() {
    let Some(mut nas) = Nas::start() else { return };
    let src = Path::new(LIB).join("e.exfat");
    noise(&src, SOME);
    let (from, to) = (format!("{LIB}/e.exfat"), format!("{NET}/e.exfat"));
    nas.speed(SLOW);
    let rx = begin(&from, &to);
    part_way();
    files::cancel();
    let (ok, s) = finish(rx, 10);
    assert!(!ok && s["state"] == "cancelled" && s["kept"] == true, "{s}");
    let one = kept();
    let rx = begin(&from, &to);
    wait("more of it", 30, || (files::status()["done_bytes"].as_u64().unwrap() >= one.safe + 12 * MB).then_some(()));
    nas.kill();
    let (ok, s) = finish(rx, 40);
    assert!(!ok && s["state"] == "error" && s["kept"] == true, "{s}");
    // The sweep leaves a kept part and other people's files alone.
    noise(&nas.games().join(".foreign.exfat.1f.kraken-part"), 10);
    nas.speed(FULL_SPEED);
    nas.up();
    store::refresh();
    wait("the storage", 30, || store::online("n1").then_some(()));
    assert!(resume(&from, &to) >= one.safe);
    assert!(same(&src, &nas.games().join("e.exfat")));
    assert_eq!(names(&nas.games()), [".foreign.exfat.1f.kraken-part", "e.exfat"]);
}

/// The console loses the network in an upload: the server may keep the part open for minutes. The next one goes on
/// all the same; one given up instead goes in the end.
#[test]
fn part_held_open_by_the_server() {
    let Some(nas) = Nas::start() else { return };
    let src = Path::new(LIB).join("w.exfat");
    noise(&src, SOME);
    let (from, to) = (format!("{LIB}/w.exfat"), format!("{NET}/w.exfat"));
    let cut = || {
        nas.speed(SLOW);
        let rx = begin(&from, &to);
        part_way();
        // Something is saved to go on from.
        files::cancel();
        finish(rx, 10);
        let at = kept().safe;
        let rx = begin(&from, &to);
        wait("more of it", 30, || (files::status()["done_bytes"].as_u64().unwrap() >= at + 8 * MB).then_some(()));
        nas.cut();
        let (ok, s) = finish(rx, 40);
        assert!(!ok && s["state"] == "error" && s["kept"] == true, "{s}");
        nas.speed(FULL_SPEED);
    };
    cut();
    resume(&from, &to);
    assert!(same(&src, &nas.games().join("w.exfat")));
    fs::remove_file(nas.games().join("w.exfat")).unwrap();
    cut();
    assert!(files::discard(&kept().part));
    assert!(recorded_parts().len() == 1 || names(&nas.games()).is_empty(), "{:?} {:?}", recorded_parts(), names(&nas.games()));
    nas.hang_up();
    wait("the part to go", SWEEP, || names(&nas.games()).is_empty().then_some(()));
    wait("its record to go", SWEEP, || recorded_parts().is_empty().then_some(()));
}

/// Runs a `child_*` test of this program in a process of its own, on this one's server and /data.
fn child(name: &str, args: &str) -> std::process::Child {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args([&format!("tests::{name}"), "--exact", "--ignored", "--nocapture"]).env("NETCOPY_CHILD", args).spawn().unwrap()
}

#[test]
#[ignore = "run by the tests that need another process"]
fn child_transfer() {
    let Ok(v) = std::env::var("NETCOPY_CHILD") else { return };
    let (from, to) = v.split_once('|').unwrap();
    let _ = begin(from, to).recv();
}

/// A new start of Kraken Mount: its netfs thread sweeps.
#[test]
#[ignore = "run by the tests that need another process"]
fn child_start() {
    if std::env::var_os("NETCOPY_CHILD").is_none() {
        return;
    }
    store::start();
    std::thread::sleep(Duration::from_secs(60));
}

/// The console loses power during a copy, both ways: the next start removes the parts and nothing else.
#[test]
fn next_start_sweeps_what_a_crash_left() {
    let Some(nas) = Nas::start() else { return };
    let (net, lib) = (nas.games(), PathBuf::from(LIB));
    noise(&net.join("k.exfat"), SOME);
    noise(&lib.join("l.exfat"), SOME);
    nas.speed(SLOW);
    for (from, to, dir) in [(format!("{NET}/k.exfat"), format!("{LIB}/k.exfat"), &lib), (format!("{LIB}/l.exfat"), format!("{NET}/l.exfat"), &net)] {
        let mut c = child("child_transfer", &format!("{from}|{to}"));
        wait("the part to grow", 30, || names(dir).iter().any(|n| n.ends_with(".kraken-part") && fs::metadata(dir.join(n)).unwrap().len() > 8 * MB).then_some(()));
        c.kill().unwrap();
        c.wait().unwrap();
        assert!(names(dir).iter().any(|n| n.ends_with(".kraken-part")));
    }
    let left = recorded_parts();
    assert!(left.len() == 2 && left[0].starts_with(LIB) && left[1].starts_with(NET), "{left:?}");
    // A damaged record names files that no transfer made; others look like parts but are not recorded.
    let mut list = left.clone();
    list.extend([format!("{LIB}/l.exfat"), format!("{NET}/k.exfat"), format!("{LIB}/.x.kraken-part")]);
    // Plain paths, as the first builds wrote them.
    fs::write("/data/krakenmount/transfers.json", serde_json::to_vec(&list).unwrap()).unwrap();
    fs::write(lib.join(".x.kraken-part"), "x").unwrap();
    fs::write(lib.join(".y.exfat.1f.kraken-part"), "y").unwrap();
    let (games, errors) = library();
    assert!(games.is_empty() && errors.iter().all(|e| e.0.ends_with("l.exfat")), "{games:?} {errors:?}");
    nas.speed(FULL_SPEED);
    let mut c = child("child_start", "1");
    let ok = std::panic::catch_unwind(|| wait("the sweep", SWEEP, || recorded_parts().is_empty().then_some(())));
    c.kill().unwrap();
    c.wait().unwrap();
    ok.unwrap();
    assert_eq!(names(&lib), [".x.kraken-part", ".y.exfat.1f.kraken-part", "l.exfat"]);
    assert_eq!(names(&net), ["k.exfat"]);
}

/// The drive fills up although the check before the copy found room.
#[test]
fn a_full_drive_fails_and_is_cleaned() {
    let Some(nas) = Nas::start() else { return };
    let c = |s: &str| std::ffi::CString::new(s).unwrap();
    let small = format!("{LIB}/small");
    fs::create_dir(&small).unwrap();
    let rc = unsafe { libc::mount(c("tmpfs").as_ptr(), c(&small).as_ptr(), c("tmpfs").as_ptr(), 0, c("size=32m").as_ptr().cast()) };
    if rc != 0 {
        eprintln!("SKIPPED: no mount here: {}", std::io::Error::last_os_error());
        return;
    }
    noise(&nas.games().join("f.exfat"), SOME);
    storage::FREE.store(1 << 40, SeqCst);
    let (ok, s) = finish(begin(&format!("{NET}/f.exfat"), &format!("{small}/f.exfat")), 30);
    let left = names(Path::new(&small));
    unsafe { libc::umount(c(&small).as_ptr()) };
    assert!(!ok && s["state"] == "error" && s["error"].as_str().unwrap().to_lowercase().contains("space"), "{s}");
    assert!(left.is_empty(), "{left:?}");
}

/// A whole copy past 4 GiB, then one back: no offset is cut to 32 bits.
#[test]
fn past_4_gib_whole() {
    let Some(nas) = Nas::start() else { return };
    let (src, len) = (nas.games().join("4g.exfat"), 4 * GB + 40 * MB + 3);
    let f = fs::File::create(&src).unwrap();
    f.set_len(len).unwrap();
    for at in [0, 2 * GB - 5, 4 * GB - 5, 4 * GB + 4 * MB - 5, len - 10] {
        f.write_all_at(format!("{at:010}").as_bytes(), at).unwrap();
    }
    let (ok, s) = finish(begin(&format!("{NET}/4g.exfat"), &format!("{LIB}/4g.exfat")), 120);
    assert!(ok && s["done_bytes"] == len, "{s}");
    let copy = Path::new(LIB).join("4g.exfat");
    assert!(same(&src, &copy));
    // Back from a sparse one, so the disk holds one full copy at a time.
    fs::remove_file(&copy).unwrap();
    fs::rename(&src, &copy).unwrap();
    let (ok, s) = finish(begin(&format!("{LIB}/4g.exfat"), &format!("{NET}/back.exfat")), 120);
    assert!(ok && s["done_bytes"] == len, "{s}");
    assert!(same(&copy, &nas.games().join("back.exfat")));
}

/// 101 GiB (sparse): the title and marks past 100 GiB are read, and a copy of it runs a while in little memory.
#[test]
fn past_100_gib() {
    let Some(nas) = Nas::start() else { return };
    let (src, len) = (nas.games().join("huge.exfat"), 101 * GB);
    exfat::game(&src, len, Some(&exfat::param("PPSA77777", "Huge")));
    let f = fs::File::options().write(true).open(&src).unwrap();
    for at in [5 * GB, 100 * GB, 100 * GB + 777] {
        f.write_all_at(&at.to_le_bytes(), at).unwrap();
    }
    store::refresh();
    let i = wait("the title inside", 40, || image("huge.exfat").filter(|i| i.probed));
    assert_eq!((i.size, i.title.unwrap().1.as_str()), (len, "Huge"));
    let path = format!("{NET}/huge.exfat");
    let r = netfs::open(&path).unwrap();
    assert_eq!(r.size(), len);
    for at in [5 * GB, 100 * GB, 100 * GB + 777] {
        let mut b = [0u8; 24];
        assert_eq!(r.read_at(at - 8, &mut b).unwrap(), 24);
        assert_eq!((&b[..8], &b[8..16], &b[16..]), (&[0u8; 8][..], &at.to_le_bytes()[..], &[0u8; 8][..]), "at {at}");
    }
    let mut b = [1u8; 100];
    assert_eq!(r.read_at(len - 40, &mut b).unwrap(), 40, "a read over the end");
    drop(r);
    refused_when_short(&path, len);
    storage::FREE.store(200 * GB, SeqCst);
    let before = rss_mb();
    let rx = begin(&path, &format!("{LIB}/huge.exfat"));
    let (t0, mut top, mut s) = (Instant::now(), 0, Value::Null);
    while t0.elapsed() < Duration::from_secs(6) {
        s = files::status();
        assert_eq!(s["state"], "running", "{s}");
        top = top.max(rss_mb());
        // Never fill the machine's disk.
        if s["done_bytes"].as_u64().unwrap() > 4 * GB {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    eprintln!("memory {before} MB before, at most {top} MB in the copy: {s}");
    assert!(s["total_bytes"] == len && s["done_bytes"].as_u64().unwrap() > 16 * MB, "{s}");
    assert!(top < before + 64, "{before} MB grew to {top} MB");
    files::cancel();
    let (ok, s) = finish(rx, 30);
    assert!(!ok && s["state"] == "cancelled", "{s}");
    assert!(files::discard(&kept().part) && names(Path::new(LIB)).is_empty());
}

fn refused_when_short(path: &str, len: u64) {
    storage::FREE.store(len, SeqCst);
    refused(path, &format!("{LIB}/huge.exfat"), 409, "not enough free space");
}

/// A server that wants every message signed.
#[test]
fn signed_connection() {
    let Some(nas) = Nas::with("server signing = mandatory") else { return };
    let src = nas.games().join("signed.exfat");
    noise(&src, 20 * MB + 1);
    assert!(finish(begin(&format!("{NET}/signed.exfat"), &format!("{LIB}/signed.exfat")), 60).0);
    assert!(same(&src, &Path::new(LIB).join("signed.exfat")));
    assert!(finish(begin(&format!("{LIB}/signed.exfat"), &format!("{NET}/back.exfat")), 60).0);
    assert!(same(&src, &nas.games().join("back.exfat")));
}

/// Servers that take only one SMB version (3 alone is TrueNAS with Minimum Protocol SMB3), with and without signing.
#[test]
fn every_smb_version() {
    for version in ["SMB2_02", "SMB2_10", "SMB3_00", "SMB3_02", "SMB3_11"] {
        for signing in ["auto", "mandatory"] {
            let conf = format!("server min protocol = {version}\nserver max protocol = {version}\nserver signing = {signing}");
            let Some(nas) = Nas::with(&conf) else { return };
            let (a, b, c) = (nas.games().join("a.exfat"), Path::new(LIB).join("a.exfat"), nas.games().join("b.exfat"));
            noise(&a, 20 * MB + 7);
            store::rescan("n1");
            assert_eq!(wait("the image to be listed", 20, || image("a.exfat")).size, 20 * MB + 7);
            let (ok, s) = finish(begin(&format!("{NET}/a.exfat"), &format!("{LIB}/a.exfat")), 60);
            assert!(ok && same(&a, &b), "{version} {signing}: {s}");
            let (ok, s) = finish(begin(&format!("{LIB}/a.exfat"), &format!("{NET}/b.exfat")), 60);
            assert!(ok && same(&a, &c), "{version} {signing}: {s}");
        }
    }
}

/// Encryption is not there: the storage says so.
#[test]
fn a_server_that_insists_on_encryption_is_named() {
    for section in ["global", "sub"] {
        let Some(mut nas) = Nas::start() else { return };
        nas.reconf(section, "server smb encrypt = required");
        wait("the storage to say why", 60, || {
            store::refresh();
            store::image_storages()[0]["error"].as_str()?.contains("encryption").then_some(())
        });
    }
}

/// The Files tab's own copies and moves with a storage are as they were.
#[test]
fn files_tab_jobs_still_work() {
    let Some(nas) = Nas::start() else { return };
    fs::create_dir(nas.games().join("dir")).unwrap();
    noise(&nas.games().join("dir/x.bin"), 9 * MB);
    let job = |op, from: String, to: String| {
        let (tx, rx) = channel();
        files::start(op, &from, &to, false, &[], move |_| tx.send(()).unwrap()).unwrap();
        rx.recv_timeout(Duration::from_secs(30)).unwrap();
        let s = files::status();
        assert!(s["state"] == "done" && s["transfer"].is_null() && s["op"] == op, "{s}");
    };
    job("copy", format!("{NET}/dir"), format!("{LIB}/dir"));
    assert!(same(&nas.games().join("dir/x.bin"), Path::new("/data/homebrew/dir/x.bin")));
    job("move", format!("{LIB}/dir"), format!("{NET}/dir2"));
    assert!(names(Path::new(LIB)).is_empty() && nas.games().join("dir2/x.bin").exists());
    job("delete", format!("{NET}/dir"), String::new());
    assert_eq!(names(&nas.games()), ["dir2"]);
}

// ---- the queue ----

/// As web.rs has it, without scan paths.
struct Page;

impl netqueue::Site for Page {
    fn target(&self, path: &str, to: &str) -> Result<(String, u64), files::Fail> {
        let name = path.rsplit('/').next().unwrap();
        if path.starts_with("net://") {
            let i = store::images().into_iter().find(|i| i.path == path).ok_or((404, "no such network image; refresh the list".to_string()))?;
            return Ok((format!("{LIB}/{name}"), i.size));
        }
        if !store::online(to) {
            return Err((503, "it is offline".into()));
        }
        Ok((format!("{NET}/{name}"), fs::metadata(path).unwrap().len()))
    }
    fn guard(&self) -> Vec<PathBuf> {
        Vec::new()
    }
    fn wake(&self) {}
}

/// Asks for all, and that the first runs and the others wait.
fn ask(paths: &[String], to: &str) {
    for (i, p) in paths.iter().enumerate() {
        assert_eq!(netqueue::copy(&Arc::new(Page), p, to), Ok(i > 0), "{p}");
    }
}

fn waiting() -> Vec<String> {
    netqueue::queue().list().iter().map(|q| {
        assert!(q.error.is_none(), "{q:?}");
        q.path.rsplit('/').next().unwrap().to_string()
    }).collect()
}

/// The order in which so many files come to be in `dir`.
fn arrivals(dir: &Path, n: usize, secs: u64) -> Vec<String> {
    let mut there: Vec<String> = Vec::new();
    wait("all copies", secs, || {
        waiting();
        let new: Vec<String> = names(dir).into_iter().filter(|x| !x.starts_with('.') && !there.contains(x)).collect();
        there.extend(new);
        (there.len() == n && !files::active()).then_some(())
    });
    there
}

/// A job of the Files screen; whether it waits.
fn screen(op: &str, from: &str, to: &str, replace: bool) -> Result<bool, files::Fail> {
    netqueue::job(&Arc::new(Page), op, from, to, replace)
}

/// The source's or target's name of each entry, with `!` when it failed or is held.
fn queue() -> Vec<String> {
    netqueue::queue().list().iter().map(|q| format!("{}{}:{}", if q.error.is_some() { "!" } else { "" }, q.job.as_ref().map_or("net", |j| j), q.path.rsplit('/').next().unwrap())).collect()
}

fn idle() {
    wait("the queue to end", 60, || (!files::active() && !netqueue::queue().waiting()).then_some(()));
}

/// Jobs of the Files screen wait for the one that runs, in order, beside a copy of the Network section.
#[test]
fn files_jobs_wait_their_turn() {
    let Some(nas) = Nas::start() else { return };
    let lib = |n: &str| format!("{LIB}/{n}");
    noise(&nas.games().join("big.exfat"), SOME);
    noise(&nas.games().join("img.exfat"), 9 * MB);
    noise(Path::new(&lib("a.bin")), 5 * MB);
    noise(Path::new("/data/keep.bin"), 5 * MB);
    fs::copy(lib("a.bin"), "/data/a.org").unwrap();
    nas.checked();
    nas.speed(SLOW);
    assert_eq!(screen("copy", &format!("{NET}/big.exfat"), &lib("big.exfat"), false), Ok(false));
    part_way();
    std::thread::sleep(Duration::from_secs(2));
    let s = files::status();
    assert!(s["speed"].as_u64().unwrap() > MB && s["eta"].as_u64().is_some() && s["transfer"].is_null(), "{s}");
    assert_eq!(screen("copy", &lib("a.bin"), "/data/out.bin", false), Ok(true));
    assert_eq!(netqueue::copy(&Arc::new(Page), &format!("{NET}/img.exfat"), "/data"), Ok(true));
    assert_eq!(screen("move", "/data/keep.bin", "/data/moved.bin", false), Ok(true));
    let code = |r: Result<bool, files::Fail>| r.unwrap_err().0;
    // Refused as it is asked for, not when its turn comes.
    assert_eq!(code(screen("copy", &lib("a.bin"), "/data/out.bin", false)), 409);
    assert_eq!(code(screen("copy", &format!("{NET}/big.exfat"), &lib("big.exfat"), true)), 409);
    assert_eq!(code(screen("copy", &lib("nothing"), "/data/x", false)), 404);
    assert_eq!(code(screen("copy", &lib("a.bin"), "/data/a.org", false)), 409);
    assert_eq!(code(screen("burn", &lib("a.bin"), "/data/x", false)), 400);
    assert_eq!(code(screen("burn", &format!("{NET}/img.exfat"), "/data/x", false)), 400);
    assert_eq!(queue(), ["copy:a.bin", "net:img.exfat", "move:keep.bin"]);
    assert_eq!(netqueue::queue().list()[0].size, 5 * MB);
    let id = files::status()["id"].as_u64().unwrap();
    assert!(!files::cancel_only(id + 1) && files::active());
    nas.speed(FULL_SPEED);
    idle();
    assert!(queue().is_empty(), "{:?}", queue());
    assert_eq!(names(Path::new(LIB)), ["a.bin", "big.exfat", "img.exfat"]);
    assert!(same(Path::new("/data/a.org"), Path::new("/data/out.bin")) && same(&nas.games().join("big.exfat"), Path::new(&lib("big.exfat"))));
    assert!(Path::new("/data/moved.bin").exists() && !Path::new("/data/keep.bin").exists());
}

/// A delete and a replace never wait: they are done at once, or refused while a job runs or waits, whatever becomes of it.
#[test]
fn nothing_is_deleted_or_replaced_later() {
    let Some(mut nas) = Nas::start() else { return };
    let (game, mine) = (format!("{NET}/game.exfat"), format!("{LIB}/game.exfat"));
    noise(&nas.games().join("game.exfat"), SOME);
    noise(Path::new("/data/new.exfat"), MB);
    let refused = |when: &str| {
        for (op, from, to, replace) in [("delete", game.as_str(), "", false), ("copy", "/data/new.exfat", &game, true), ("move", "/data/new.exfat", &game, true)] {
            let (code, why) = screen(op, from, to, replace).unwrap_err();
            assert!(code == 409 && why.contains("can't wait"), "{when}: {why}");
        }
    };
    nas.checked();
    nas.speed(SLOW);
    // Stopped, with one behind it that goes on.
    assert_eq!(screen("copy", &game, &mine, false), Ok(false));
    assert_eq!(screen("copy", "/data/new.exfat", "/data/new2.exfat", false), Ok(true));
    part_way();
    refused("while it runs");
    assert!(files::cancel_only(files::status()["id"].as_u64().unwrap()));
    wait("the stop", 30, || (files::status()["state"] != "running" || files::status()["to"] != mine.as_str()).then_some(()));
    idle();
    assert!(queue().is_empty() && Path::new("/data/new2.exfat").exists(), "{:?}", queue());
    // Failed, with one that waits for the storage: it is still listed, and so is what waits.
    assert_eq!(screen("copy", &game, &mine, false), Ok(false));
    assert_eq!(screen("copy", "/data/new.exfat", &format!("{NET}/new.exfat"), false), Ok(true));
    part_way();
    nas.kill();
    wait("the failure", 60, || (!files::active()).then_some(()));
    refused("while another waits");
    assert_eq!(queue(), ["!copy:game.exfat", "copy:new.exfat"]);
    nas.speed(FULL_SPEED);
    nas.up();
    wait("the one that waited", 90, || (nas.games().join("new.exfat").exists() && !files::active()).then_some(()));
    assert_eq!(queue(), ["!copy:game.exfat"]);
    assert!(fs::metadata(nas.games().join("game.exfat")).unwrap().len() == SOME && !Path::new(&mine).exists());
    // With nothing else going on they are done at once.
    assert_eq!(screen("copy", "/data/new.exfat", &game, true), Ok(false));
    idle();
    assert!(same(Path::new("/data/new.exfat"), &nas.games().join("game.exfat")));
    assert_eq!(screen("delete", &game, "", false), Ok(false));
    idle();
    assert!(!nas.games().join("game.exfat").exists());
}

/// Rest mode ends a copy of the Files screen: it starts over after the wake, before the others. One that the user had
/// stopped by then does not.
#[test]
fn rest_mode_keeps_the_files_queue() {
    let Some(nas) = Nas::start() else { return };
    let (from, to) = (format!("{NET}/r.exfat"), format!("{LIB}/r.exfat"));
    noise(&nas.games().join("r.exfat"), SOME);
    noise(Path::new("/data/s.bin"), MB);
    for stopped in [true, false] {
        nas.checked();
        nas.speed(SLOW);
        assert_eq!(screen("copy", &from, &to, false), Ok(false));
        assert_eq!(screen("move", "/data/s.bin", "/data/t.bin", false), Ok(true));
        part_way();
        if stopped {
            // The dead line keeps the job until after the console fell asleep.
            nas.speed(0);
            assert!(files::cancel());
        }
        shutdown::SLEEPING.store(true, SeqCst);
        assert!(files::cancel_for_rest());
        // As shutdown.rs does again for a job on an NTFS drive.
        files::cancel_for_rest();
        wait("the job to end", 60, || (!files::active()).then_some(()));
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(queue(), if stopped { vec!["move:s.bin"] } else { vec!["copy:r.exfat", "move:s.bin"] });
        assert!(!Path::new(&to).exists());
        nas.speed(FULL_SPEED);
        shutdown::SLEEPING.store(false, SeqCst);
        idle();
        assert!(queue().is_empty(), "{:?}", queue());
        assert_eq!(Path::new(&to).exists(), !stopped);
        fs::rename("/data/t.bin", "/data/s.bin").unwrap();
    }
    assert!(same(&nas.games().join("r.exfat"), Path::new(&to)));
}

/// The user stops a job that rest mode had stopped, but that still hangs after the wake: that counts.
#[test]
fn a_stop_after_the_wake_counts() {
    let Some(nas) = Nas::start() else { return };
    noise(&nas.games().join("r.exfat"), SOME);
    nas.checked();
    nas.speed(SLOW);
    assert_eq!(screen("copy", &format!("{NET}/r.exfat"), &format!("{LIB}/r.exfat"), false), Ok(false));
    part_way();
    nas.speed(0);
    shutdown::SLEEPING.store(true, SeqCst);
    assert!(files::cancel_for_rest());
    std::thread::sleep(Duration::from_secs(1));
    shutdown::SLEEPING.store(false, SeqCst);
    assert!(files::cancel_only(files::status()["id"].as_u64().unwrap()));
    wait("the job to end", 60, || (!files::active()).then_some(()));
    nas.speed(FULL_SPEED);
    std::thread::sleep(Duration::from_secs(3));
    assert!(queue().is_empty() && !files::active() && names(Path::new(LIB)).is_empty(), "{:?}", queue());
}

/// Rest mode comes as a move deletes its originals: it is not started over, and what is where is told.
#[test]
fn a_move_that_rest_mode_ends_half_way() {
    let Some(nas) = Nas::start() else { return };
    let dir = nas.games().join("dir");
    fs::create_dir(&dir).unwrap();
    (0..1500).for_each(|i| fs::write(dir.join(format!("{i}")), "x").unwrap());
    noise(Path::new("/data/s.bin"), MB);
    let to = format!("{LIB}/dir");
    assert_eq!(screen("move", &format!("{NET}/dir"), &to, false), Ok(false));
    assert_eq!(screen("copy", "/data/s.bin", "/data/t.bin", false), Ok(true));
    wait("the first originals to go", 60, || (names(&dir).len() < 1500).then_some(()));
    shutdown::SLEEPING.store(true, SeqCst);
    assert!(files::cancel_for_rest());
    wait("the move to end", 60, || (!files::active()).then_some(()));
    let s = files::status();
    assert!(s["state"] == "error" && s["error"].as_str().unwrap().contains("deleting the original stopped part way"), "{s}");
    shutdown::SLEEPING.store(false, SeqCst);
    idle();
    assert_eq!(queue(), ["!move:dir"]);
    assert!(netqueue::queue().list()[0].error.as_ref().unwrap().contains("copied"));
    assert!(names(Path::new(&to)).len() == 1500 && !names(&dir).is_empty() && Path::new("/data/t.bin").exists());
}

/// The NAS hangs as a job's turn comes, and the user stops it while its checks still wait: it does not come back.
#[test]
fn a_stop_during_the_checks_is_final() {
    let Some(nas) = Nas::start() else { return };
    let from = format!("{NET}/c.exfat");
    noise(&nas.games().join("c.exfat"), MB);
    noise(Path::new("/data/big.bin"), 700 * MB);
    nas.checked();
    assert_eq!(screen("copy", "/data/big.bin", "/data/big2.bin", false), Ok(false));
    assert_eq!(screen("move", &from, &format!("{LIB}/c.exfat"), false), Ok(true));
    nas.speed(0);
    wait("its turn", 20, || (files::active() && files::status()["op"] == "move").then_some(()));
    assert!(files::cancel_only(files::status()["id"].as_u64().unwrap()));
    wait("the end of the checks", 50, || (!files::active()).then_some(()));
    nas.speed(FULL_SPEED);
    std::thread::sleep(Duration::from_secs(3));
    assert!(queue().is_empty() && nas.games().join("c.exfat").exists() && names(Path::new(LIB)).is_empty(), "{:?}", queue());
}

/// A USB drive that is back a while after the wake: the job that needs it is tried again meanwhile.
#[test]
fn a_drive_that_comes_back_late() {
    noise(Path::new("/data/k.bin"), MB);
    noise(Path::new("/data/big.bin"), 700 * MB);
    storage::USB.store(true, SeqCst);
    fs::create_dir_all("/mnt/usb0").unwrap();
    let to = format!("/mnt/usb0/k-{}.bin", std::process::id());
    assert_eq!(screen("copy", "/data/big.bin", "/data/big2.bin", false), Ok(false));
    assert_eq!(screen("copy", "/data/k.bin", &to, false), Ok(true));
    storage::USB.store(false, SeqCst);
    wait("the first try", 20, || netqueue::queue().list().first().is_some_and(|q| q.tries == 1 && q.error.is_none()).then_some(()));
    storage::USB.store(true, SeqCst);
    idle();
    assert!(queue().is_empty() && same(Path::new("/data/k.bin"), Path::new(&to)), "{:?}", queue());
    fs::remove_file(&to).unwrap();
}

/// The NAS is gone for a moment while several copies wait: all go on by themselves, the one that ran first.
#[test]
fn queue_outlasts_an_outage() {
    let Some(mut nas) = Nas::start() else { return };
    let files = ["u0.exfat", "u1.exfat", "u2.exfat", "u3.exfat"];
    files.iter().for_each(|f| noise(&Path::new(LIB).join(f), SOME / 4));
    // The first is away so long that a copy is tried again in vain, before the check that finds the storage offline.
    for (up, direct, away) in [(true, false, 20), (false, false, 4), (true, true, 4)] {
        if direct {
            nas.direct();
        } else {
            nas.checked();
        }
        let (from, to, dir) = if up { (LIB, "n1", nas.games()) } else { (NET, "/data", PathBuf::from(LIB)) };
        if !direct {
            nas.speed(SLOW / 2);
        }
        ask(&files.map(|f| format!("{from}/{f}")), to);
        // Not through the proxy it is over before it can be looked at: then the outage is felt by one that begins.
        wait("the first to run", 30, || (files::status()["done_bytes"].as_u64().unwrap_or(0) >= 8 * MB).then_some(()));
        nas.kill();
        std::thread::sleep(Duration::from_secs(away));
        let left = waiting();
        assert!(!left.is_empty() && files.map(String::from).ends_with(&left), "the order was {left:?}");
        nas.speed(FULL_SPEED);
        nas.up();
        assert_eq!(arrivals(&dir, files.len(), 100), files, "up: {up}");
        files.iter().for_each(|f| assert!(same(&Path::new(LIB).join(f), &nas.games().join(f)), "{f}"));
        // The next round goes the other way.
        let source = if up { PathBuf::from(LIB) } else { nas.games() };
        files.iter().for_each(|f| fs::remove_file(source.join(f)).unwrap());
    }
}

/// The server restarts just as the last bytes were written, and refuses the connection meanwhile.
#[test]
fn a_refused_connection_at_the_end_is_waited_out() {
    let Some(mut nas) = Nas::start() else { return };
    noise(&nas.games().join("end.exfat"), 2 * SOME);
    nas.direct();
    let rx = begin(&format!("{NET}/end.exfat"), &format!("{LIB}/end.exfat"));
    wait("the last byte", 60, || (files::status()["done_bytes"] == 2 * SOME).then_some(()));
    nas.kill();
    assert!(files::active(), "it was over too soon to tell anything");
    std::thread::sleep(Duration::from_secs(5));
    nas.up();
    let (ok, s) = finish(rx, 60);
    assert!(ok, "{s}");
    assert!(same(&nas.games().join("end.exfat"), &Path::new(LIB).join("end.exfat")));
}

/// The console falls asleep while the line is dead, and the copy only ends after the wake: it goes on all the same.
/// What the user stopped does not.
#[test]
fn rest_mode_is_no_stop() {
    let Some(nas) = Nas::start() else { return };
    noise(&nas.games().join("r.exfat"), SOME);
    for rest in [true, false] {
        // Again after the first round, whose dead line may have put the storage offline.
        nas.checked();
        nas.speed(SLOW);
        ask(&[format!("{NET}/r.exfat")], "/data");
        part_way();
        nas.speed(0);
        assert!(if rest { files::cancel_for_rest() } else { files::cancel() });
        shutdown::SLEEPING.store(rest, SeqCst);
        std::thread::sleep(Duration::from_secs(1));
        shutdown::SLEEPING.store(false, SeqCst);
        assert!(files::active());
        wait("the job to end", 60, || (!files::active()).then_some(()));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(waiting().len(), usize::from(rest));
        nas.speed(FULL_SPEED);
        if rest {
            // A check that the dead line swallowed ends after 30 s, and the next one comes 30 s later.
            arrivals(Path::new(LIB), 1, 90);
            fs::remove_file(Path::new(LIB).join("r.exfat")).unwrap();
        }
    }
    assert!(files::discard(&kept().part));
}

/// While an update is installed no copy starts, not one that waited either; when it did not happen, they go on.
#[test]
fn no_copy_starts_during_an_update() {
    let Some(nas) = Nas::start() else { return };
    let paths: Vec<String> = ["a.exfat", "b.exfat"].iter().map(|n| {
        noise(&nas.games().join(n), 20 * MB);
        format!("{NET}/{n}")
    }).collect();
    nas.checked();
    nas.speed(SLOW);
    ask(&paths, "/data");
    update::HOLDING.store(true, SeqCst);
    let (code, why) = netqueue::copy(&Arc::new(Page), &paths[1], "/data").unwrap_err();
    assert!(code == 409 && why.contains("update"), "{why}");
    nas.speed(FULL_SPEED);
    wait("the first copy", 40, || (!files::active()).then_some(()));
    std::thread::sleep(Duration::from_secs(4));
    assert!(!files::active() && waiting() == ["b.exfat"], "{:?}", waiting());
    update::HOLDING.store(false, SeqCst);
    wait("both copies", 40, || (names(Path::new(LIB)).contains(&"b.exfat".to_string()) && !files::active()).then_some(()));
    assert!(waiting().is_empty() && same(&nas.games().join("b.exfat"), &Path::new(LIB).join("b.exfat")));
}

/// A slow line that breaks again and again before 256 MiB went over: an upload gets further all the same.
#[test]
fn slow_uploads_save_on_the_way() {
    let Some(nas) = Nas::start() else { return };
    noise(&Path::new(LIB).join("s.exfat"), 2 * SOME);
    nas.speed(12 * MB);
    let rx = begin(&format!("{LIB}/s.exfat"), &format!("{NET}/s.exfat"));
    let done = wait("a point to go on from", 40, || (files::status()["done_bytes"].as_u64().unwrap() >= 140 * MB).then_some(140 * MB));
    nas.cut();
    let (ok, s) = finish(rx, 40);
    assert!(!ok && s["kept"] == true, "{s}");
    assert!((64 * MB..=done).contains(&kept().safe), "{:?}", kept());
    nas.speed(FULL_SPEED);
    resume(&format!("{LIB}/s.exfat"), &format!("{NET}/s.exfat"));
    assert!(same(&Path::new(LIB).join("s.exfat"), &nas.games().join("s.exfat")));
}

/// A folder with thousands of files, as an unpacked game has, hides nothing beside it; too many folders are told.
#[test]
fn a_big_game_beside_the_images_hides_nothing() {
    let Some(nas) = Nas::start() else { return };
    let g = nas.games();
    for d in ["PPSA00001-app/data", "images", "zz/y/x/w"] {
        fs::create_dir_all(g.join(d)).unwrap();
    }
    for i in 0..6000 {
        fs::write(g.join(format!("PPSA00001-app/data/{i}.bin")), "").unwrap();
    }
    for p in ["images/wanted.exfat", "zz/y/x/w/deep.exfat"] {
        noise(&g.join(p), 5000);
    }
    store::refresh();
    wait("both images", 40, || (image("wanted.exfat").is_some() && image("deep.exfat").is_some()).then_some(()));
    let st = || store::image_storages()[0].clone();
    assert!(st()["cut"] == false && st()["error"].is_null(), "{}", st());
    for i in 0..2100 {
        fs::create_dir(g.join(format!("PPSA00001-app/{i}"))).unwrap();
    }
    store::refresh();
    wait("the limit to be told", 60, || (st()["cut"] == true).then_some(()));
    assert!(image("wanted.exfat").is_some() && st()["error"].is_null() && store::online("n1"));
}
