//! Writes a small but valid exFAT volume (checked with `fsck.exfat`), sparse, of any size.
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

const SECTOR: u64 = 512;

fn sum16(sum: u16, b: u8) -> u16 {
    sum.rotate_right(1).wrapping_add(b as u16)
}

fn sum32(sum: u32, b: u8) -> u32 {
    sum.rotate_right(1).wrapping_add(b as u32)
}

/// A file or folder's entry set: `clusters` from `first` on, contiguous (no FAT chain).
fn entry_set(name: &str, dir: bool, first: u32, size: u64) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let names = name.len().div_ceil(15);
    let mut b = vec![0u8; 32 * (2 + names)];
    b[0] = 0x85;
    b[1] = 1 + names as u8;
    b[4] = if dir { 0x10 } else { 0x20 };
    for at in [8, 12, 16] {
        b[at..at + 4].copy_from_slice(&0x5A21_0000u32.to_le_bytes()); // 2025-01-01
    }
    b[32] = 0xC0;
    b[33] = 3; // allocated, no FAT chain
    b[35] = name.len() as u8;
    let up = |c: u16| if (0x61..=0x7a).contains(&c) { c - 32 } else { c };
    let hash = name.iter().flat_map(|c| up(*c).to_le_bytes()).fold(0, sum16);
    b[36..38].copy_from_slice(&hash.to_le_bytes());
    b[40..48].copy_from_slice(&size.to_le_bytes());
    b[52..56].copy_from_slice(&first.to_le_bytes());
    b[56..64].copy_from_slice(&size.to_le_bytes());
    for (i, part) in name.chunks(15).enumerate() {
        let at = 64 + 32 * i;
        b[at] = 0xC1;
        for (j, c) in part.iter().enumerate() {
            b[at + 2 + 2 * j..at + 4 + 2 * j].copy_from_slice(&c.to_le_bytes());
        }
    }
    let sum = b.iter().enumerate().filter(|(i, _)| *i != 2 && *i != 3).fold(0, |s, (_, b)| sum16(s, *b));
    b[2..4].copy_from_slice(&sum.to_le_bytes());
    b
}

/// An image of `len` bytes holding a game: `eboot.bin` and `sce_sys/param.json` in its last clusters, so reading the
/// title takes offsets near `len`. No `param`: no `sce_sys`, thus no game.
pub fn game(path: &Path, len: u64, param: Option<&str>) {
    let cluster_shift = if len > 1 << 30 { 8u32 } else { 3 };
    let cluster = SECTOR << cluster_shift;
    let fat_at = 2048u64;
    let fat_sectors = (len / cluster * 4 + 8).div_ceil(SECTOR);
    let heap_at = (fat_at + fat_sectors).next_multiple_of(1 << cluster_shift);
    let count = ((len / SECTOR - heap_at) >> cluster_shift) as u32;
    let f = File::options().read(true).write(true).create(true).truncate(true).open(path).unwrap();
    f.set_len(len).unwrap();
    let at = |c: u32| heap_at * SECTOR + (c as u64 - 2) * cluster;

    // Bitmap from cluster 2, then the up-case table and the root; files at the end.
    let bitmap_len = (count as u64).div_ceil(8);
    let bitmap_n = bitmap_len.div_ceil(cluster) as u32;
    let (upcase_c, root_c, last) = (2 + bitmap_n, 3 + bitmap_n, count + 1);
    let mut fat = vec![0xFFFF_FFF8u32, u32::MAX];
    fat.extend((2..2 + bitmap_n).map(|c| if c + 1 < 2 + bitmap_n { c + 1 } else { u32::MAX }));
    fat.extend([u32::MAX, u32::MAX]);
    f.write_all_at(&fat.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>(), fat_at * SECTOR).unwrap();

    let mut used: Vec<u32> = (2..=root_c).collect();
    let mut root = vec![0u8; 64];
    // ASCII letters folded; every other character is itself (0xFFFF, n: a run of n).
    let mut up: Vec<u16> = (0..0x7Bu16).map(|c| if c >= 0x61 { c - 32 } else { c }).collect();
    up.extend([0xFFFF, 0xFF85]);
    let up: Vec<u8> = up.iter().flat_map(|c| c.to_le_bytes()).collect();
    root[0] = 0x81;
    root[20..24].copy_from_slice(&2u32.to_le_bytes());
    root[24..32].copy_from_slice(&bitmap_len.to_le_bytes());
    root[32] = 0x82;
    root[36..40].copy_from_slice(&up.iter().fold(0, |s, b| sum32(s, *b)).to_le_bytes());
    root[52..56].copy_from_slice(&upcase_c.to_le_bytes());
    root[56..64].copy_from_slice(&(up.len() as u64).to_le_bytes());
    f.write_all_at(&up, at(upcase_c)).unwrap();

    let mut put = |c: u32, bytes: &[u8]| {
        assert!(bytes.len() as u64 <= cluster);
        f.write_all_at(bytes, at(c)).unwrap();
        used.push(c);
    };
    put(last, b"eboot");
    root.extend(entry_set("eboot.bin", false, last, 5));
    if let Some(p) = param {
        put(last - 1, p.as_bytes());
        put(last - 2, &entry_set("param.json", false, last - 1, p.len() as u64));
        root.extend(entry_set("sce_sys", true, last - 2, cluster));
    }
    f.write_all_at(&root, at(root_c)).unwrap();
    for c in used {
        let (byte, bit) = ((c - 2) / 8, (c - 2) % 8);
        let mut b = [0u8];
        f.read_exact_at(&mut b, at(2) + byte as u64).unwrap();
        b[0] |= 1 << bit;
        f.write_all_at(&b, at(2) + byte as u64).unwrap();
    }

    // The boot region and its backup: boot sector, 8 extended ones, OEM parameters, a reserved one, the checksum.
    let mut boot = vec![0u8; 12 * SECTOR as usize];
    boot[..11].copy_from_slice(b"\xEB\x76\x90EXFAT   ");
    boot[72..80].copy_from_slice(&(len / SECTOR).to_le_bytes());
    for (i, v) in [fat_at as u32, fat_sectors as u32, heap_at as u32, count, root_c, 0x1234_5678].into_iter().enumerate() {
        boot[80 + 4 * i..84 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    boot[105] = 1; // revision 1.00
    (boot[108], boot[109], boot[110], boot[111]) = (9, cluster_shift as u8, 1, 0x80);
    for s in 0..9 {
        boot[512 * s + 510..512 * s + 512].copy_from_slice(&[0x55, 0xAA]);
    }
    let sum = boot[..11 * 512].iter().enumerate().filter(|(i, _)| ![106, 107, 112].contains(i)).fold(0, |s, (_, b)| sum32(s, *b));
    boot[11 * 512..].chunks_exact_mut(4).for_each(|c| c.copy_from_slice(&sum.to_le_bytes()));
    f.write_all_at(&boot, 0).unwrap();
    f.write_all_at(&boot, 12 * SECTOR).unwrap();
}

pub fn param(tid: &str, name: &str) -> String {
    format!(r#"{{"titleId":"{tid}","contentVersion":"01.002.003","localizedParameters":{{"defaultLanguage":"en-US","en-US":{{"titleName":"{name}"}}}}}}"#)
}
