// SPDX-License-Identifier: GPL-3.0-or-later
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
    vec![("squashfs-tiny", tiny())]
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
