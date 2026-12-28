//! The parts of src/image.rs that don't attach anything; its reader (probe.rs) is the real one.
use std::io::{self, Error, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[path = "../../../src/image/probe.rs"]
mod probe;
pub(crate) use probe::open;
pub use probe::{remote, Probe};

pub const MOUNT_BASE: &str = "/mnt/krakenmount";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fs {
    Exfat,
    Ufs,
    Pfs,
    Pfsc,
    Ps4Pkg,
}

pub fn ps4_magic(path: &Path) -> bool {
    use std::io::Read;
    let mut m = [0u8; 4];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut m)).is_ok() && m == *b"\x7FCNT"
}

pub fn fs_of(path: &Path) -> Option<Fs> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "exfat" => Some(Fs::Exfat),
        "ffpkg" => Some(Fs::Ufs),
        "ffpfs" => Some(Fs::Pfs),
        "ffpfsc" => Some(Fs::Pfsc),
        _ => None,
    }
}

pub fn is_image(path: &Path) -> bool {
    fs_of(path).is_some()
}

pub fn probe(image: &Path) -> io::Result<Probe> {
    let fs = fs_of(image).ok_or_else(|| Error::new(ErrorKind::InvalidInput, "not an image"))?;
    let m = std::fs::metadata(image)?;
    probe::probe(image, fs, m.len(), (m.mtime(), m.mtime_nsec() as u32))
}

pub fn mount_point(image: &Path) -> PathBuf {
    Path::new(MOUNT_BASE).join(image.file_stem().unwrap_or_default())
}

pub fn dir_of(image: &Path, _: &Probe) -> PathBuf {
    mount_point(image)
}

/// Nothing is attached: the scan only gets the folder a mount would have.
pub fn ensure(image: &Path, p: &Probe) -> io::Result<PathBuf> {
    Ok(dir_of(image, p))
}
