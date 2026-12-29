//! Stand-ins for the modules that only build for the PS5, with the names and signatures the real sources use.

pub mod sys {
    use std::io::{self, Write};

    pub fn log_line(line: &str) {
        eprintln!("  | {line}");
    }

    /// As src/sys.rs: a temp file, then a rename.
    pub fn write_atomic(path: impl AsRef<std::path::Path>, tmp: impl AsRef<std::path::Path>, bytes: &[u8], mode: Option<u32>, sync: bool) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode.unwrap_or(0o666)).open(&tmp)?;
        f.write_all(bytes)?;
        if sync {
            f.sync_all()?;
        }
        std::fs::rename(tmp, path)
    }
}

/// One internal drive, /data (a plain folder of the test machine), whose free space a test can fake.
pub mod storage {
    use std::ffi::CString;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    pub struct Drive {
        pub mount: String,
        pub label: String,
        pub kind: &'static str,
        pub total: u64,
        pub free: u64,
    }

    /// The free bytes `space` tells; u64::MAX: the real ones.
    pub static FREE: AtomicU64 = AtomicU64::new(u64::MAX);
    /// Whether the drive passes for FAT32.
    pub static FAT32: AtomicBool = AtomicBool::new(false);

    /// Whether a drive is at /mnt/usb0 (a plain folder, too).
    pub static USB: AtomicBool = AtomicBool::new(false);

    pub fn fat32(_: &str) -> bool {
        FAT32.load(Ordering::SeqCst)
    }

    pub fn space(path: impl AsRef<Path>) -> Option<(u64, u64)> {
        let p = CString::new(path.as_ref().as_os_str().as_encoded_bytes()).ok()?;
        let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(p.as_ptr(), &mut fs) } != 0 {
            return None;
        }
        let free = FREE.load(Ordering::SeqCst);
        let real = (fs.f_bavail as u64 * fs.f_frsize as u64, fs.f_blocks as u64 * fs.f_frsize as u64);
        Some(if free == u64::MAX { real } else { (free, real.1) })
    }

    pub fn mount_points() -> Vec<String> {
        vec!["/data".into(), "/mnt/usb0".into()]
    }

    pub fn drives() -> Vec<Drive> {
        let (free, total) = space("/data").unwrap_or_default();
        vec![Drive { mount: "/data".into(), label: "Internal".into(), kind: "internal", total, free }]
    }

    pub fn drive_of(_: &Path) -> String {
        "/data".into()
    }

    pub fn is_mounted(mount: &str) -> bool {
        mount == "/data" || (mount == "/mnt/usb0" && USB.load(Ordering::SeqCst))
    }
}

pub mod install {
    use std::path::Path;
    use std::sync::Mutex;

    /// The drive an eject holds, set by a test.
    pub static EJECTING: Mutex<Option<String>> = Mutex::new(None);

    pub struct DriveHold;

    pub fn hold_drive(_: &str) -> Result<DriveHold, ()> {
        Ok(DriveHold)
    }

    pub fn ejecting(path: &Path) -> bool {
        let p = format!("{}/", path.display());
        EJECTING.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|d| p.starts_with(d.as_str()))
    }
}

pub mod update {
    use std::sync::atomic::{AtomicBool, Ordering};

    pub static HOLDING: AtomicBool = AtomicBool::new(false);

    pub fn holding() -> bool {
        HOLDING.load(Ordering::SeqCst)
    }
}

pub mod shutdown {
    use std::sync::atomic::{AtomicBool, Ordering};

    pub static SLEEPING: AtomicBool = AtomicBool::new(false);

    pub fn sleeping() -> bool {
        SLEEPING.load(Ordering::SeqCst)
    }

    pub fn stopping() -> bool {
        sleeping()
    }
}

/// No game is cached or installed here; a debug FPKG is not read.
pub mod cache {
    use std::io::{self, ErrorKind};
    use std::path::{Path, PathBuf};

    pub const CACHES: &str = "/data/krakenmount/caches";
    pub const DONE: &str = ".done";
    pub const STAMP_PKG: &str = "pkg";

    pub fn dir(tid: &str) -> PathBuf {
        Path::new(CACHES).join(tid)
    }
    pub fn peek_pkg(_: &Path) -> io::Result<(String, String, String)> {
        Err(ErrorKind::InvalidData.into())
    }
    pub fn pkg_own_ampr(_: &Path) -> io::Result<bool> {
        Ok(false)
    }
    pub fn stamp_kind(_: &str) -> Option<String> {
        None
    }
    pub fn stamp_ps4(_: &str) -> bool {
        false
    }
    pub fn du(_: &Path) -> u64 {
        0
    }
}

pub mod ps4fake {
    #[derive(Clone)]
    pub struct Info {
        pub app_ver: String,
        pub title: String,
    }

    pub fn eligible(_: &std::path::Path, _: u64) -> Result<Info, String> {
        Err("not on this host".into())
    }
}

pub mod i18n {
    pub fn title_tag() -> &'static str {
        "en-US"
    }
}

/// No mount table: ntfs::rescan then probes nothing.
pub mod register {
    pub struct Statfs {
        pub f_mntfromname: [libc::c_char; 88],
    }

    pub fn statfs_table() -> std::io::Result<Vec<Statfs>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

pub mod launch {
    pub fn c_field(b: &[libc::c_char]) -> String {
        let b: Vec<u8> = b.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&b).into_owned()
    }
}

/// The NTFS driver's C symbols: never called (no volume is ever mounted here), only linked.
mod ntfs_c {
    macro_rules! absent {
        ($($name:ident)*) => { $(#[no_mangle] extern "C" fn $name() { unreachable!(stringify!($name)) })* };
    }
    absent!(bdev_open bdev_slice bdev_close part_scan part_is_ntfs kntfs_mount kntfs_umount kntfs_get_info kntfs_free_bytes
        kntfs_lookup kntfs_stat kntfs_readdir kntfs_open kntfs_pread kntfs_file_size kntfs_close kntfs_can_write
        kntfs_enable_write kntfs_is_writable kntfs_disable_write kntfs_sync kntfs_mkdir kntfs_create kntfs_unlink
        kntfs_wwrite kntfs_wclose kntfs_rename kntfs_abandon kntfs_rmdir);
}
