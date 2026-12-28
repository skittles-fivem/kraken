//! Host test harness: the REAL sources of the network copy, compiled for Linux by path, with small stubs
//! for what only the PS5 has (`stubs.rs`). The tests are in `tests.rs`; they need samba's `smbd`.
#![cfg(all(test, target_os = "linux"))]
#![allow(dead_code, unused_imports, unused_macros)]

/// The main crate's `log!` (src/sys.rs).
macro_rules! log {
    ($($arg:tt)*) => { crate::sys::log_line(&format!($($arg)*)) };
}

/// The inline module's path makes `mod netfs;` find src/netfs/ for its submodules, as in the main crate.
#[path = "../../../src"]
mod real {
    pub mod files;
    pub mod installed;
    pub mod memo;
    pub mod netfs;
    pub mod netimg;
    pub mod netqueue;
    pub mod scan;
}
mod exfat;
mod image;
mod nas;
mod stubs;
mod tests;

pub(crate) use real::{files, installed, memo, netfs, netimg, netqueue, scan};
pub(crate) use stubs::{cache, i18n, install, launch, ps4fake, register, shutdown, storage, sys, update};

pub const DATA_DIR: &str = "/data/krakenmount";
