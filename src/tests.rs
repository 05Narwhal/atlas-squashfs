// SPDX-License-Identifier: MIT OR Apache-2.0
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

mod encoded {
    use super::*;
    use crate::build::{Content, Data, Node, Options, Special, encode};
    use crate::testkit::pattern;

    fn sample() -> Node {
        let mut big = Node::file("big.bin", 0o644, Data::Bytes(pattern(300_000).into()));
        big.uid = 1000;
        big.gid = 100;
        big.mtime = 1_700_000_001;
        big.xattrs = vec![
            ("user.note".into(), b"hello".to_vec()),
            ("security.cap".into(), vec![1, 2, 3]),
        ];
        // Blocks of zeros are left out, and the tail is a fragment.
        let mut holey = vec![0u8; 3 * 65_536 + 123];
        holey[70_000..70_010].copy_from_slice(b"0123456789");
        let mut linked = Node::file("hard-a", 0o600, Data::Bytes(pattern(5000).into()));
        linked.id = Some(7);
        let mut linked2 = Node::file("hard-b", 0o600, Data::Bytes(pattern(5000).into()));
        linked2.id = Some(7);
        let mut dev = Node::dir("dev", 0o755, Vec::new());
        dev.content = Content::Dir(vec![
            Node {
                content: Content::Special(Special::Char(0x0501)),
                ..Node::file("console", 0o600, Data::Bytes(Vec::new().into()))
            },
            Node {
                content: Content::Special(Special::Fifo),
                ..Node::file("pipe", 0o600, Data::Bytes(Vec::new().into()))
            },
        ]);
        let many: Vec<Node> = (0..700)
            .map(|i| {
                Node::file(
                    &format!("file-with-a-long-name-{i:04}.txt"),
                    0o644,
                    Data::Bytes(format!("{i}").into_bytes().into()),
                )
            })
            .collect();
        Node::dir(
            "",
            0o755,
            vec![
                big,
                Node::file("empty", 0o644, Data::Bytes(Vec::new().into())),
                Node::file("holey", 0o644, Data::Bytes(holey.into())),
                Node::file("small", 0o644, Data::Bytes(b"tiny".to_vec().into())),
                Node::link("lnk", "big.bin"),
                linked,
                linked2,
                dev,
                Node::dir("many", 0o755, many),
                Node::dir("nothing", 0o700, Vec::new()),
            ],
        )
    }

    fn manifest_of(bytes: Vec<u8>) -> (String, String) {
        let fs = mount_mem(bytes);
        let (mut out, mut xs) = (String::new(), String::new());
        manifest(&fs, fs.root(), "", &mut out, &mut xs);
        (out, xs)
    }

    fn rebuilt(fs: &Squashfs, options: &Options) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        encode(&fs.tree().unwrap(), options, &mut out).unwrap();
        out.into_inner()
    }

    fn options_of(fs: &Squashfs) -> Options {
        Options {
            compressor: fs.compressor(),
            block_size: fs.block_size(),
            compressor_options: fs.compressor_options().to_vec(),
            mod_time: fs.mod_time(),
            fragments: !fs.flags().has(crate::Flags::NO_FRAGMENTS),
            exportable: fs.flags().has(crate::Flags::EXPORTABLE),
        }
    }

    #[test]
    fn every_compressor_writes_what_the_reader_reads() {
        for comp in [
            Compressor::Gzip,
            Compressor::Lzma,
            Compressor::Lzo,
            Compressor::Xz,
            Compressor::Lz4,
            Compressor::Zstd,
        ] {
            for (fragments, exportable) in [(true, true), (false, false)] {
                let options = Options {
                    compressor: comp,
                    block_size: 65_536,
                    fragments,
                    exportable,
                    mod_time: 1_700_000_000,
                    ..Options::default()
                };
                let mut out = std::io::Cursor::new(Vec::new());
                encode(&sample(), &options, &mut out).unwrap();
                let bytes = out.into_inner();
                assert_eq!(bytes.len() % 4096, 0);
                let fs = mount_mem(bytes.clone());
                assert_eq!(fs.compressor(), comp);
                assert_eq!(fs.fragment_count() > 0, fragments, "{comp:?}");
                let (m, x) = manifest_of(bytes);
                assert!(m.contains("f /big.bin 644 300000"), "{comp:?}\n{m}");
                assert!(m.contains("f /holey 644 196731"), "{comp:?}");
                assert!(m.contains("l /lnk big.bin"), "{comp:?}");
                assert_eq!(m.lines().filter(|l| l.contains("/many/")).count(), 700);
                assert!(x.contains("x /big.bin user.note 5"), "{comp:?}");
                assert!(x.contains("x /big.bin security.cap 3"), "{comp:?}");
                // The file read back is the file written, through the tree again.
                let fs = mount_mem(rebuilt(&mount_mem(encode_to_vec(&options)), &options));
                let a = fs.lookup(fs.root(), "big.bin").unwrap().unwrap();
                let src = fs.open(a, Stream::Data).unwrap();
                let mut buf = vec![0u8; 300_000];
                src.read_at(0, &mut buf).unwrap();
                assert_eq!(buf, pattern(300_000), "{comp:?}");
                // Hard links are one inode.
                let h1 = fs.lookup(fs.root(), "hard-a").unwrap().unwrap();
                let h2 = fs.lookup(fs.root(), "hard-b").unwrap().unwrap();
                assert_eq!(h1, h2, "{comp:?}");
                if exportable {
                    let n = fs.number(h1).unwrap();
                    assert_eq!(fs.node_by_number(n).unwrap(), Some(h1));
                }
            }
        }
    }

    fn encode_to_vec(options: &Options) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        encode(&sample(), options, &mut out).unwrap();
        out.into_inner()
    }

    #[test]
    fn a_rebuilt_tree_reads_the_same_and_copies_stored_blocks() {
        for comp in [Compressor::Gzip, Compressor::Zstd, Compressor::Xz] {
            let options = Options {
                compressor: comp,
                block_size: 65_536,
                ..Options::default()
            };
            let first = encode_to_vec(&options);
            let fs = mount_mem(first.clone());
            let again = rebuilt(&fs, &options_of(&fs));
            let (m1, x1) = manifest_of(again.clone());
            let (m0, x0) = manifest_of(first.clone());
            for (a, b) in m1.lines().zip(m0.lines()) {
                assert_eq!(a, b, "{comp:?}");
            }
            assert_eq!(m1.lines().count(), m0.lines().count(), "{comp:?}");
            assert_eq!(x1, x0, "{comp:?}");
            // Same encoder, same blocks: the stored blocks are copied, so the image is the same size.
            assert_eq!(again.len(), first.len(), "{comp:?}");
            // Another block size recompresses.
            let other = Options {
                block_size: 131_072,
                ..options_of(&fs)
            };
            assert_eq!(manifest_of(rebuilt(&fs, &other)), manifest_of(first));
        }
    }

    #[test]
    fn what_the_format_cannot_hold_is_refused() {
        let mut out = std::io::Cursor::new(Vec::new());
        let options = Options::default();
        let mut long = sample();
        if let Content::Dir(k) = &mut long.content {
            k.push(Node::file(
                &"n".repeat(257),
                0o644,
                Data::Bytes(Vec::new().into()),
            ));
        }
        assert!(encode(&long, &options, &mut out).is_err());
        let mut bad = sample();
        if let Content::Dir(k) = &mut bad.content {
            k.push(Node {
                xattrs: vec![("system.posix_acl_access".into(), vec![1])],
                ..Node::file("x", 0o644, Data::Bytes(Vec::new().into()))
            });
        }
        assert!(encode(&bad, &options, &mut std::io::Cursor::new(Vec::new())).is_err());
        let mut dup = sample();
        if let Content::Dir(k) = &mut dup.content {
            k.push(Node::file("lnk", 0o644, Data::Bytes(Vec::new().into())));
        }
        assert!(encode(&dup, &options, &mut std::io::Cursor::new(Vec::new())).is_err());
        let small = Options {
            block_size: 1000,
            ..options
        };
        assert!(encode(&sample(), &small, &mut std::io::Cursor::new(Vec::new())).is_err());
    }

    /// Writes the encoder's own images (every compressor, with and without fragments) and our
    /// manifest of each, for the outside checkers (`b5/squashfs-encoded-check.sh`).
    #[test]
    #[ignore = "writes images under the testing folder"]
    fn write_images_for_the_outside_checkers() {
        let dir = testing_dir().join("b5/out-sq");
        std::fs::create_dir_all(&dir).unwrap();
        for comp in [
            Compressor::Gzip,
            Compressor::Lzma,
            Compressor::Lzo,
            Compressor::Xz,
            Compressor::Lz4,
            Compressor::Zstd,
        ] {
            for (tag, fragments, exportable, bs) in
                [("frag", true, true, 65_536), ("nofrag", false, false, 4096)]
            {
                let options = Options {
                    compressor: comp,
                    block_size: bs,
                    fragments,
                    exportable,
                    mod_time: 1_700_000_000,
                    ..Options::default()
                };
                let bytes = encode_to_vec(&options);
                let name = format!("enc-{}-{tag}", comp.name());
                std::fs::write(dir.join(format!("{name}.sqfs")), &bytes).unwrap();
                let (m, x) = manifest_of(bytes);
                std::fs::write(dir.join(format!("{name}.txt")), m).unwrap();
                std::fs::write(dir.join(format!("{name}.x.txt")), x).unwrap();
            }
        }
    }

    /// Every B0 image rebuilt without a change reads as `unsquashfs` shows the original.
    #[test]
    #[ignore = "needs the B0 images and manifests; writes the rebuilt images under b5/rebuild-sq"]
    fn b0_images_rebuild_unchanged() {
        let dir = testing_dir().join("b5/rebuild-sq");
        std::fs::create_dir_all(&dir).unwrap();
        let mut n = 0;
        for e in std::fs::read_dir(testing_dir().join("images/squashfs")).unwrap() {
            let path = e.unwrap().path();
            if path.extension().and_then(|x| x.to_str()) != Some("sqfs") {
                continue;
            }
            let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
            let fs = mount(Arc::new(FileSource::open(&path).unwrap())).unwrap();
            let bytes = rebuilt(&fs, &options_of(&fs));
            std::fs::write(dir.join(format!("{name}.sqfs")), &bytes).unwrap();
            let (m, x) = manifest_of(bytes.clone());
            let m0 =
                std::fs::read_to_string(testing_dir().join(format!("b5/manifests/sq-{name}.txt")))
                    .unwrap();
            let x0 = std::fs::read_to_string(
                testing_dir().join(format!("b5/manifests/sq-{name}.x.txt")),
            )
            .unwrap_or_default();
            assert_eq!(m.trim_end(), m0.trim_end(), "{name}");
            assert_eq!(x.trim_end(), x0.trim_end(), "{name}: attributes");
            let orig = std::fs::metadata(&path).unwrap().len();
            // Copied blocks keep the size; the fragment and table layout may differ by a page or two.
            assert!(
                bytes.len() as u64 <= orig + 8192,
                "{name}: {} -> {}",
                orig,
                bytes.len()
            );
            n += 1;
        }
        assert!(n >= 18, "only {n} images");
    }
}
