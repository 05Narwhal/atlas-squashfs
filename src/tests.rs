// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
use atlas_fs_core::io::block::{BlockSource, MemSource};
use atlas_fs_core::io::file::FileSource;

use crate::testkit::{fuzz_open, tiny, tiny_content};
use crate::{Compressor, Squashfs, mount};

fn testing_dir() -> PathBuf {
    std::env::var_os("DISK_ATLAS_Y4B_DIR").map_or_else(
        || PathBuf::from("X:/disk-atlas-testing/y4-b"),
        PathBuf::from,
    )
}

fn names(fs: &dyn FileSystem, dir: NodeId) -> Vec<(String, NodeId, NodeKind)> {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = DirBatch::new();
    let mut out = Vec::new();
    loop {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 64).unwrap();
        out.extend(batch.iter().map(|e| (e.name.to_owned(), e.node, e.kind)));
        if progress == DirProgress::Done {
            break;
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// The same lines `manifest.py` prints for a tree on disk, and `manifest-x.py`'s attribute lines.
fn manifest(fs: &dyn FileSystem, dir: NodeId, rel: &str, out: &mut String, xs: &mut String) {
    for (name, node, kind) in names(fs, dir) {
        let path = format!("{rel}/{name}");
        let meta = fs.metadata(node).unwrap();
        let mode = meta.owner.map_or(0, |o| o.mode) & 0o7777;
        let mut attrs = fs.xattrs(node).unwrap();
        attrs.sort_by(|a, b| a.name.cmp(&b.name));
        for a in attrs {
            let v = fs.read_xattr(node, &a.name, 1 << 24).unwrap().unwrap();
            assert_eq!(v.len() as u64, a.size, "{path} {}", a.name);
            writeln!(xs, "x {path} {} {} {:08x}", a.name, v.len(), crc32(&v)).unwrap();
        }
        match kind {
            NodeKind::Directory => {
                writeln!(out, "d {path} {mode:o}").unwrap();
                manifest(fs, node, &path, out, xs);
            }
            NodeKind::Symlink => {
                writeln!(out, "l {path} {}", meta.link_target.unwrap()).unwrap();
            }
            NodeKind::File => {
                let src = fs.open(node, Stream::Data).unwrap();
                let mut data = vec![0u8; usize::try_from(src.len()).unwrap()];
                src.read_at(0, &mut data).unwrap();
                writeln!(out, "f {path} {mode:o} {} {:08x}", data.len(), crc32(&data)).unwrap();
            }
            NodeKind::Other => writeln!(out, "o {path}").unwrap(),
        }
    }
}

fn mount_mem(bytes: Vec<u8>) -> Squashfs {
    mount(Arc::new(MemSource::new(bytes))).unwrap()
}

#[test]
fn the_tiny_image_reads() {
    let fs = mount_mem(tiny());
    assert_eq!(fs.compressor(), Compressor::Gzip);
    assert_eq!(fs.block_size(), 4096);
    let root = names(&fs, fs.root());
    let list: Vec<_> = root.iter().map(|(n, _, k)| (n.as_str(), *k)).collect();
    assert_eq!(
        list,
        [
            ("a.txt", NodeKind::File),
            ("ln", NodeKind::Symlink),
            ("sub", NodeKind::Directory)
        ]
    );
    let a = fs.lookup(fs.root(), "a.txt").unwrap().unwrap();
    let src = fs.open(a, Stream::Data).unwrap();
    assert_eq!(src.len(), 5000);
    let mut buf = vec![0u8; 5000];
    src.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, tiny_content());
    // A read that starts inside the first block and ends in the second.
    let mut part = vec![0u8; 100];
    src.read_at(4050, &mut part).unwrap();
    assert_eq!(part, tiny_content()[4050..4150]);
    let ln = fs.lookup(fs.root(), "ln").unwrap().unwrap();
    assert_eq!(
        fs.metadata(ln).unwrap().link_target.as_deref(),
        Some("a.txt")
    );
    let sub = fs.lookup(fs.root(), "sub").unwrap().unwrap();
    let x = fs.lookup(sub, "x").unwrap().unwrap();
    assert_eq!(fs.metadata(x).unwrap().size, Some(0));
    assert_eq!(fs.metadata(a).unwrap().owner.unwrap().mode, 0o100_644);
    assert!(fs.lookup(sub, "nope").unwrap().is_none());
    assert!(fs.open(sub, Stream::Data).is_err());
    assert!(fs.xattrs(a).unwrap().is_empty());
    assert_eq!(fs.info().format, Some("SquashFS"));
}

#[test]
fn refuses_what_is_not_an_image() {
    for bad in [Vec::new(), vec![0u8; 50], vec![0u8; 4096], b"hsqs".to_vec()] {
        assert!(mount(Arc::new(MemSource::new(bad))).is_err());
    }
}

fn patched(at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut v = tiny();
    v[at..at + bytes.len()].copy_from_slice(bytes);
    v
}

#[test]
fn hostile_superblocks_are_refused() {
    // A block size that is no power of two; an unknown compressor; a version 3 image;
    // an image longer than its file; a table past the end; a block log that disagrees.
    for (at, bytes) in [
        (12usize, 5000u32.to_le_bytes().to_vec()),
        (20, 9u16.to_le_bytes().to_vec()),
        (28, 3u16.to_le_bytes().to_vec()),
        (40, u64::MAX.to_le_bytes().to_vec()),
        (64, u64::MAX.to_le_bytes().to_vec()),
        (72, 90_000u64.to_le_bytes().to_vec()),
        (22, 13u16.to_le_bytes().to_vec()),
        (24, 0x8000u16.to_le_bytes().to_vec()),
    ] {
        assert!(
            mount(Arc::new(MemSource::new(patched(at, &bytes)))).is_err(),
            "patch at {at}"
        );
    }
}

#[test]
fn a_truncated_image_is_an_error_not_a_panic() {
    let full = tiny();
    for cut in (0..full.len()).step_by(7) {
        let part = full.get(..cut).unwrap().to_vec();
        fuzz_open(&part);
    }
}

#[test]
fn every_damaged_byte_of_the_tables_is_survived() {
    let full = tiny();
    // The superblock and everything after the file data.
    let tail = 96 + 5000;
    for at in (0..96).chain(tail..full.len()) {
        for val in [0x00u8, 0xFF, 0x80, 0x7F] {
            let mut v = full.clone();
            v[at] = val;
            fuzz_open(&v);
        }
    }
}

#[test]
fn a_directory_that_claims_more_than_it_has_is_an_error() {
    // The root's listing size grows past the directory table.
    let fs = mount_mem(tiny());
    let _ = fs;
    let img = tiny();
    // Find the root inode (the last inode): its file_size field is the u16 at +24 of the inode.
    let root_ref = u64::from_le_bytes(img[32..40].try_into().unwrap());
    let inode_table = u64::from_le_bytes(img[64..72].try_into().unwrap());
    let at = usize::try_from(inode_table + 2 + (root_ref & 0xFFFF) + 16 + 8).unwrap();
    let mut v = img;
    v[at..at + 2].copy_from_slice(&5000u16.to_le_bytes());
    let fs = mount_mem(v);
    let mut s = fs.read_dir(fs.root()).unwrap();
    let mut batch = DirBatch::new();
    let mut failed = false;
    loop {
        batch.clear();
        match s.next_batch(&mut batch, 64) {
            Ok(DirProgress::More) => {}
            Ok(DirProgress::Done) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    assert!(failed);
}

fn image(name: &str) -> Option<Arc<dyn BlockSource>> {
    let path = testing_dir()
        .join("images/squashfs")
        .join(format!("{name}.sqfs"));
    FileSource::open(&path)
        .ok()
        .map(|f| Arc::new(f) as Arc<dyn BlockSource>)
}

const B0_IMAGES: [&str; 20] = [
    "gzip",
    "gzip1",
    "lzo",
    "lz4",
    "lz4hc",
    "xz",
    "xzbcj",
    "xzdict",
    "lzma",
    "zstd",
    "nofrag",
    "noxattr",
    "tailfrag",
    "b4k",
    "b1m",
    "exports",
    "noexports",
    "uncomp",
    "extra",
    "extra-gz",
];

/// Every B0 image reads exactly as `unsquashfs -d` extracts it.
#[test]
#[ignore = "needs the B0 images and manifests (b5/squashfs-manifests.sh)"]
fn b0_images_match_the_outside_manifests() {
    let dir = testing_dir().join("b5/manifests");
    for name in B0_IMAGES {
        let src = image(name).unwrap_or_else(|| panic!("no image {name}"));
        let fs = mount(src).unwrap();
        let mut got = String::new();
        let mut xs = String::new();
        manifest(&fs, fs.root(), "", &mut got, &mut xs);
        let want = std::fs::read_to_string(dir.join(format!("sq-{name}.txt"))).unwrap();
        assert_eq!(got.trim_end(), want.trim_end(), "{name}");
        let want_x = std::fs::read_to_string(dir.join(format!("sq-{name}.x.txt"))).unwrap();
        assert_eq!(xs.trim_end(), want_x.trim_end(), "{name} attributes");
        assert!(got.lines().count() > 100, "{name}");
    }
}

/// The compressor options of the images made with options are kept as stored.
#[test]
#[ignore = "needs the B0 images"]
fn b0_compressor_options_are_kept() {
    for (name, comp, has) in [
        ("gzip", Compressor::Gzip, false),
        ("gzip1", Compressor::Gzip, true),
        ("lz4hc", Compressor::Lz4, true),
        ("xzbcj", Compressor::Xz, true),
        ("zstd", Compressor::Zstd, false),
    ] {
        let fs = mount(image(name).unwrap()).unwrap();
        assert_eq!(fs.compressor(), comp, "{name}");
        assert_eq!(!fs.compressor_options().is_empty(), has, "{name}");
    }
}

/// Seeds for the fuzz target: `DISK_ATLAS_FUZZ_SEEDS=<dir> cargo test --lib write_fuzz_seeds -- --ignored`
/// (and the B0 images, when `DISK_ATLAS_Y4B_DIR` has them).
#[test]
#[ignore = "writes the fuzz seeds"]
fn write_fuzz_seeds() {
    let Some(dir) = std::env::var_os("DISK_ATLAS_FUZZ_SEEDS") else {
        return;
    };
    let dir = PathBuf::from(dir).join("open");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in crate::testkit::seeds() {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    for name in B0_IMAGES {
        if let Ok(bytes) = std::fs::read(testing_dir().join(format!("images/squashfs/{name}.sqfs")))
            && bytes.len() < 400_000
        {
            std::fs::write(dir.join(format!("b0-{name}")), bytes).unwrap();
        }
    }
}

/// The export table finds an inode by its number.
#[test]
#[ignore = "needs the B0 images"]
fn b0_export_table_finds_inodes() {
    let fs = mount(image("exports").unwrap()).unwrap();
    let mut seen = 0;
    for (_, node, _) in names(&fs, fs.root()) {
        let n = fs.number(node).unwrap();
        assert_eq!(fs.node_by_number(n).unwrap(), Some(node));
        seen += 1;
    }
    assert!(seen > 0);
    let plain = mount(image("noexports").unwrap()).unwrap();
    assert_eq!(plain.node_by_number(1).unwrap(), None);
}
