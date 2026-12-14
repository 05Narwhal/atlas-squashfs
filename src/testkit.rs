// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! A small synthetic image and the fuzz entry point.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
use atlas_fs_core::io::block::MemSource;

use crate::mount;

/// Bytes that do not repeat a block.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 7 + i / 251) % 256).unwrap_or(0))
        .collect()
}

fn meta_block(data: &[u8]) -> Vec<u8> {
    let mut out = (0x8000u16 | u16::try_from(data.len()).unwrap())
        .to_le_bytes()
        .to_vec();
    out.extend_from_slice(data);
    out
}

fn put_inode_head(b: &mut Vec<u8>, ty: u16, mode: u16, number: u32) {
    b.extend_from_slice(&ty.to_le_bytes());
    b.extend_from_slice(&mode.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    b.extend_from_slice(&number.to_le_bytes());
}

/// The files of [`tiny`]: the 5000 bytes of `a.txt`.
pub fn tiny_content() -> Vec<u8> {
    pattern(5000)
}

/// A hand-made image with no compression and no fragments: `a.txt` (5000
/// bytes in two blocks), `ln` (a link to `a.txt`) and `sub/x` (empty).
pub fn tiny() -> Vec<u8> {
    let content = tiny_content();
    let data_at = 96u64;
    let mut inodes: Vec<u8> = Vec::new();
    // a.txt, inode 1: a basic file of two stored blocks.
    let a_off = inodes.len();
    put_inode_head(&mut inodes, 2, 0o644, 1);
    inodes.extend_from_slice(&u32::try_from(data_at).unwrap().to_le_bytes());
    inodes.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    inodes.extend_from_slice(&0u32.to_le_bytes());
    inodes.extend_from_slice(&5000u32.to_le_bytes());
    inodes.extend_from_slice(&(4096u32 | (1 << 24)).to_le_bytes());
    inodes.extend_from_slice(&((5000u32 - 4096) | (1 << 24)).to_le_bytes());
    // x, inode 2: an empty file.
    let x_off = inodes.len();
    put_inode_head(&mut inodes, 2, 0o600, 2);
    for w in [0u32, 0xFFFF_FFFF, 0, 0] {
        inodes.extend_from_slice(&w.to_le_bytes());
    }
    // ln, inode 3: a symbolic link to "a.txt".
    let ln_off = inodes.len();
    put_inode_head(&mut inodes, 3, 0o777, 3);
    inodes.extend_from_slice(&1u32.to_le_bytes());
    inodes.extend_from_slice(&5u32.to_le_bytes());
    inodes.extend_from_slice(b"a.txt");
    // The directory table: sub's listing, then the root's.
    let mut dirs: Vec<u8> = Vec::new();
    dirs.extend_from_slice(&0u32.to_le_bytes());
    dirs.extend_from_slice(&0u32.to_le_bytes());
    dirs.extend_from_slice(&2u32.to_le_bytes());
    dirs.extend_from_slice(&u16::try_from(x_off).unwrap().to_le_bytes());
    dirs.extend_from_slice(&0i16.to_le_bytes());
    dirs.extend_from_slice(&2u16.to_le_bytes());
    dirs.extend_from_slice(&0u16.to_le_bytes());
    dirs.extend_from_slice(b"x");
    let sub_listing = dirs.len();
    // sub, inode 4.
    let sub_off = inodes.len();
    put_inode_head(&mut inodes, 1, 0o755, 4);
    inodes.extend_from_slice(&0u32.to_le_bytes());
    inodes.extend_from_slice(&2u32.to_le_bytes());
    inodes.extend_from_slice(&u16::try_from(sub_listing + 3).unwrap().to_le_bytes());
    inodes.extend_from_slice(&0u16.to_le_bytes());
    inodes.extend_from_slice(&5u32.to_le_bytes());
    // The root's listing.
    let root_at = dirs.len();
    dirs.extend_from_slice(&2u32.to_le_bytes());
    dirs.extend_from_slice(&0u32.to_le_bytes());
    dirs.extend_from_slice(&1u32.to_le_bytes());
    for (off, delta, ty, name) in [
        (a_off, 0i16, 2u16, &b"a.txt"[..]),
        (ln_off, 2, 3, b"ln"),
        (sub_off, 3, 1, b"sub"),
    ] {
        dirs.extend_from_slice(&u16::try_from(off).unwrap().to_le_bytes());
        dirs.extend_from_slice(&delta.to_le_bytes());
        dirs.extend_from_slice(&ty.to_le_bytes());
        dirs.extend_from_slice(&u16::try_from(name.len() - 1).unwrap().to_le_bytes());
        dirs.extend_from_slice(name);
    }
    let root_listing = dirs.len() - root_at;
    // The root, inode 5.
    let root_off = inodes.len();
    put_inode_head(&mut inodes, 1, 0o755, 5);
    inodes.extend_from_slice(&0u32.to_le_bytes());
    inodes.extend_from_slice(&4u32.to_le_bytes());
    inodes.extend_from_slice(&u16::try_from(root_listing + 3).unwrap().to_le_bytes());
    inodes.extend_from_slice(&u16::try_from(root_at).unwrap().to_le_bytes());
    inodes.extend_from_slice(&5u32.to_le_bytes());

    let inode_table = data_at + content.len() as u64;
    let inode_block = meta_block(&inodes);
    let dir_table = inode_table + inode_block.len() as u64;
    let dir_block = meta_block(&dirs);
    let id_block_at = dir_table + dir_block.len() as u64;
    let id_block = meta_block(&0u32.to_le_bytes());
    let id_table = id_block_at + id_block.len() as u64;
    let bytes_used = id_table + 8;

    let mut sb = Vec::new();
    sb.extend_from_slice(&0x7371_7368u32.to_le_bytes());
    sb.extend_from_slice(&5u32.to_le_bytes());
    sb.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    sb.extend_from_slice(&4096u32.to_le_bytes());
    sb.extend_from_slice(&0u32.to_le_bytes());
    sb.extend_from_slice(&1u16.to_le_bytes());
    sb.extend_from_slice(&12u16.to_le_bytes());
    sb.extend_from_slice(&(0x1u16 | 0x2 | 0x8 | 0x10 | 0x200 | 0x800).to_le_bytes());
    sb.extend_from_slice(&1u16.to_le_bytes());
    sb.extend_from_slice(&4u16.to_le_bytes());
    sb.extend_from_slice(&0u16.to_le_bytes());
    sb.extend_from_slice(&(root_off as u64).to_le_bytes());
    sb.extend_from_slice(&bytes_used.to_le_bytes());
    sb.extend_from_slice(&id_table.to_le_bytes());
    sb.extend_from_slice(&u64::MAX.to_le_bytes());
    sb.extend_from_slice(&inode_table.to_le_bytes());
    sb.extend_from_slice(&dir_table.to_le_bytes());
    sb.extend_from_slice(&u64::MAX.to_le_bytes());
    sb.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(sb.len(), 96);
    let mut out = sb;
    out.extend_from_slice(&content);
    out.extend_from_slice(&inode_block);
    out.extend_from_slice(&dir_block);
    out.extend_from_slice(&id_block);
    out.extend_from_slice(&id_block_at.to_le_bytes());
    out
}

/// The images used as fuzz seeds.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out = vec![("squashfs-tiny", tiny())];
    for (name, comp) in [
        ("squashfs-enc-gzip", crate::Compressor::Gzip),
        ("squashfs-enc-zstd", crate::Compressor::Zstd),
        ("squashfs-enc-lz4", crate::Compressor::Lz4),
        ("squashfs-enc-xz", crate::Compressor::Xz),
        ("squashfs-enc-lzo", crate::Compressor::Lzo),
        ("squashfs-enc-lzma", crate::Compressor::Lzma),
    ] {
        out.push((name, encoded_small(comp)));
    }
    out
}

/// A small tree encoded with `comp`: a file of two blocks and a fragment tail,
/// a block of zeros, attributes, a link, two names of one file and an empty folder.
pub fn encoded_small(comp: crate::Compressor) -> Vec<u8> {
    use crate::build::{Data, Node, Options, encode};
    let mut a = Node::file("a", 0o644, Data::Bytes(pattern(9000).into()));
    a.xattrs = vec![("user.k".into(), b"value".to_vec())];
    let mut zeros = vec![0u8; 8192];
    zeros.extend_from_slice(b"tail");
    let mut h1 = Node::file("h1", 0o600, Data::Bytes(pattern(100).into()));
    h1.id = Some(1);
    let mut h2 = Node::file("h2", 0o600, Data::Bytes(pattern(100).into()));
    h2.id = Some(1);
    let root = Node::dir(
        "",
        0o755,
        vec![
            a,
            Node::file("z", 0o644, Data::Bytes(zeros.into())),
            Node::link("l", "a"),
            h1,
            h2,
            Node::dir("d", 0o700, Vec::new()),
        ],
    );
    let options = Options {
        compressor: comp,
        block_size: 4096,
        exportable: true,
        ..Options::default()
    };
    let mut out = std::io::Cursor::new(Vec::new());
    encode(&root, &options, &mut out).unwrap();
    out.into_inner()
}

/// Mounts `data` and walks and reads everything reachable. Never panics.
pub fn fuzz_open(data: &[u8]) {
    let Ok(fs) = mount(Arc::new(MemSource::new(data.to_vec()))) else {
        return;
    };
    let _ = fs.compressor();
    let mut stack = vec![fs.root()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(mut stream) = fs.read_dir(dir) else {
            continue;
        };
        let mut batch = DirBatch::new();
        loop {
            batch.clear();
            let progress = stream.next_batch(&mut batch, 64);
            for e in batch.iter() {
                seen = seen.saturating_add(1);
                if seen > 20_000 {
                    return;
                }
                let _ = fs.metadata(e.node);
                let _ = fs.xattrs(e.node);
                let _ = fs.read_xattr(e.node, "user.x", 1 << 16);
                match e.kind {
                    NodeKind::Directory => stack.push(NodeId(e.node.0)),
                    NodeKind::File => {
                        if let Ok(src) = fs.open(e.node, Stream::Data) {
                            let n = src.len().min(1 << 16);
                            let mut buf = vec![0u8; usize::try_from(n).unwrap_or(0)];
                            let _ = src.read_at(0, &mut buf);
                        }
                    }
                    _ => {}
                }
            }
            if !matches!(progress, Ok(DirProgress::More)) {
                break;
            }
        }
    }
}

/// One line per node of a mounted image: kind, path, permission bits, size,
/// link target or CRC-32, and its attributes. `None` when the walk cannot
/// finish (an error, or too much to read).
fn digest(fs: &crate::Squashfs) -> Option<Vec<String>> {
    use std::fmt::Write as _;
    let mut out = Vec::new();
    let mut total = 0u64;
    let mut stack = vec![(fs.root(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut stream = fs.read_dir(dir).ok()?;
        let mut batch = DirBatch::new();
        loop {
            batch.clear();
            let progress = stream.next_batch(&mut batch, 64).ok()?;
            for e in batch.iter() {
                if out.len() > 20_000 {
                    return None;
                }
                let path = format!("{rel}/{}", e.name);
                let meta = fs.metadata(e.node).ok()?;
                let owner = meta.owner?;
                // The inode's kind: a directory entry may name another kind, and the rebuild writes the inode's.
                let kind = meta.kind;
                let mut line = format!(
                    "{:?} {path} {:o} {} {}",
                    kind, owner.mode, owner.user, owner.group
                );
                match kind {
                    NodeKind::Directory => stack.push((e.node, path.clone())),
                    NodeKind::Symlink => {
                        let _ = write!(line, " {}", meta.link_target.unwrap_or_default());
                    }
                    NodeKind::File => {
                        let src = fs.open(e.node, Stream::Data).ok()?;
                        total = total.saturating_add(src.len());
                        if src.len() > 1 << 20 || total > 4 << 20 {
                            return None;
                        }
                        let mut buf = vec![0u8; usize::try_from(src.len()).ok()?];
                        src.read_at(0, &mut buf).ok()?;
                        let _ = write!(line, " {} {:08x}", buf.len(), crc(&buf));
                    }
                    NodeKind::Other => {}
                }
                let mut attrs = fs.xattrs(e.node).ok()?;
                attrs.sort_by(|a, b| a.name.cmp(&b.name));
                for a in attrs {
                    let v = fs.read_xattr(e.node, &a.name, 1 << 16).ok()??;
                    let _ = write!(line, " [{} {:08x}]", a.name, crc(&v));
                }
                out.push(line);
            }
            if !matches!(progress, DirProgress::More) {
                break;
            }
        }
    }
    out.sort();
    Some(out)
}

fn crc(data: &[u8]) -> u32 {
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

/// Mounts `data`; if it mounts and its tree is small enough to read, encodes
/// the tree again with the image's own settings (the stored blocks are
/// copied) and with 4096-byte gzip blocks and the opposite fragment setting
/// (everything is recompressed), and checks that each result reads exactly
/// as the original. Never panics.
pub fn fuzz_rebuild(data: &[u8]) {
    use crate::build::{Options, encode};
    let Ok(fs) = mount(Arc::new(MemSource::new(data.to_vec()))) else {
        return;
    };
    let Ok(tree) = fs.tree() else { return };
    let Some(before) = digest(&fs) else { return };
    let own = Options {
        compressor: fs.compressor(),
        block_size: fs.block_size(),
        compressor_options: fs.compressor_options().to_vec(),
        mod_time: fs.mod_time(),
        fragments: !fs.flags().has(crate::Flags::NO_FRAGMENTS),
        exportable: fs.flags().has(crate::Flags::EXPORTABLE),
    };
    for options in [
        own.clone(),
        Options {
            compressor: crate::Compressor::Gzip,
            block_size: 4096,
            compressor_options: Vec::new(),
            fragments: !own.fragments,
            ..own
        },
    ] {
        let mut out = std::io::Cursor::new(Vec::new());
        if encode(&tree, &options, &mut out).is_err() {
            continue;
        }
        let again = mount(Arc::new(MemSource::new(out.into_inner())))
            .expect("an image this crate wrote does not mount");
        let after = digest(&again).expect("a rebuilt image does not read");
        assert_eq!(before, after, "a rebuilt image reads differently");
    }
}
