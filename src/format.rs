// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The on-disk records: the superblock, the inode kinds and the small readers
//! that take them apart without indexing.

use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location, Result};

pub(crate) const STRUCTURE: &str = "SquashFS";
/// `hsqs` read as a little-endian `u32`.
pub(crate) const MAGIC: u32 = 0x7371_7368;
pub(crate) const SUPER_LEN: u64 = 96;
/// The most a metadata block holds once decompressed.
pub(crate) const META_MAX: usize = 8192;
/// Smallest and largest data block size.
pub const MIN_BLOCK: u32 = 4096;
/// The largest data block size.
pub const MAX_BLOCK: u32 = 1 << 20;
/// "No fragment", "no xattrs": all ones.
pub(crate) const NONE32: u32 = 0xFFFF_FFFF;
/// Set in a data or fragment block size word when the block is stored as is.
pub(crate) const UNCOMPRESSED_BLOCK: u32 = 1 << 24;
/// Bit 15 of a metadata block's header: stored as is.
pub(crate) const META_STORED: u16 = 0x8000;

/// How the image's blocks are compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compressor {
    /// zlib streams (`mksquashfs`'s default).
    Gzip,
    /// LZMA alone (the 13-byte header form).
    Lzma,
    /// LZO1X blocks.
    Lzo,
    /// xz streams.
    Xz,
    /// Raw LZ4 blocks.
    Lz4,
    /// zstd frames.
    Zstd,
}

impl Compressor {
    /// From the superblock's id.
    pub fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            1 => Self::Gzip,
            2 => Self::Lzma,
            3 => Self::Lzo,
            4 => Self::Xz,
            5 => Self::Lz4,
            6 => Self::Zstd,
            _ => return None,
        })
    }

    /// The superblock's id.
    pub fn id(self) -> u16 {
        match self {
            Self::Gzip => 1,
            Self::Lzma => 2,
            Self::Lzo => 3,
            Self::Xz => 4,
            Self::Lz4 => 5,
            Self::Zstd => 6,
        }
    }

    /// The name `mksquashfs -comp` takes.
    pub fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Lzma => "lzma",
            Self::Lzo => "lzo",
            Self::Xz => "xz",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
}

/// The superblock's feature flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(pub u16);

impl Flags {
    /// The inode table is stored as is.
    pub const UNCOMPRESSED_INODES: u16 = 0x1;
    /// Data blocks are stored as is.
    pub const UNCOMPRESSED_DATA: u16 = 0x2;
    /// The fragment table's blocks are stored as is.
    pub const UNCOMPRESSED_FRAGMENTS: u16 = 0x8;
    /// No file has a fragment tail.
    pub const NO_FRAGMENTS: u16 = 0x10;
    /// Every file's tail is a fragment.
    pub const ALWAYS_FRAGMENTS: u16 = 0x20;
    /// Duplicate files were stored once.
    pub const DUPLICATES: u16 = 0x40;
    /// The export (inode number to inode) table is present.
    pub const EXPORTABLE: u16 = 0x80;
    /// The xattr table is stored as is.
    pub const UNCOMPRESSED_XATTRS: u16 = 0x100;
    /// No xattrs.
    pub const NO_XATTRS: u16 = 0x200;
    /// A compressor options block follows the superblock.
    pub const COMPRESSOR_OPTIONS: u16 = 0x400;
    /// The id table is stored as is.
    pub const UNCOMPRESSED_IDS: u16 = 0x800;
    /// Every flag this crate understands.
    pub const KNOWN: u16 =
        0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800;

    /// True when `bit` is set.
    pub const fn has(self, bit: u16) -> bool {
        self.0 & bit != 0
    }
}

pub(crate) fn corrupt(location: Location, kind: CorruptKind) -> Error {
    Corruption::new(STRUCTURE, location, kind).into()
}

pub(crate) fn invalid(at: u64, field: &'static str, value: u64) -> Error {
    corrupt(
        Location::Byte(at),
        CorruptKind::InvalidValue { field, value },
    )
}

pub(crate) fn out_of_range(
    at: u64,
    field: &'static str,
    value: u64,
    limit_name: &'static str,
    limit: u64,
) -> Error {
    corrupt(
        Location::Byte(at),
        CorruptKind::OutOfRange {
            field,
            value,
            limit_name,
            limit,
        },
    )
}

/// A little-endian reader over a byte slice that fails instead of panicking.
pub(crate) struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
    at: u64,
}

impl<'a> Rd<'a> {
    /// `at` is only the byte position quoted in an error.
    pub(crate) fn new(b: &'a [u8], at: u64) -> Self {
        Self { b, pos: 0, at }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.saturating_add(n);
        let s = self.b.get(self.pos..end).ok_or_else(|| {
            corrupt(
                Location::Byte(self.at),
                CorruptKind::Truncated {
                    needed: u64::try_from(end).unwrap_or(u64::MAX),
                    available: u64::try_from(self.b.len()).unwrap_or(0),
                },
            )
        })?;
        self.pos = end;
        Ok(s)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n).map(|_| ())
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([
            s.first().copied().unwrap_or(0),
            s.get(1).copied().unwrap_or(0),
        ]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(s);
        Ok(u32::from_le_bytes(a))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }
}

/// The superblock.
#[derive(Debug, Clone)]
pub(crate) struct Super {
    pub inode_count: u32,
    pub mod_time: u32,
    pub block_size: u32,
    pub frag_count: u32,
    pub comp: Compressor,
    pub flags: Flags,
    pub id_count: u16,
    pub root: u64,
    pub bytes_used: u64,
    pub id_table: u64,
    pub xattr_table: u64,
    pub inode_table: u64,
    pub dir_table: u64,
    pub frag_table: u64,
    pub export_table: u64,
}

impl Super {
    pub(crate) fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Rd::new(b, 0);
        let magic = r.u32()?;
        if magic != MAGIC {
            return Err(corrupt(
                Location::Byte(0),
                CorruptKind::BadSignature {
                    expected: u64::from(MAGIC),
                    found: u64::from(magic),
                },
            ));
        }
        let inode_count = r.u32()?;
        let mod_time = r.u32()?;
        let block_size = r.u32()?;
        let frag_count = r.u32()?;
        let comp_id = r.u16()?;
        let block_log = r.u16()?;
        let flags = r.u16()?;
        let id_count = r.u16()?;
        let major = r.u16()?;
        let minor = r.u16()?;
        let root = r.u64()?;
        let bytes_used = r.u64()?;
        let id_table = r.u64()?;
        let xattr_table = r.u64()?;
        let inode_table = r.u64()?;
        let dir_table = r.u64()?;
        let frag_table = r.u64()?;
        let export_table = r.u64()?;
        if major != 4 || minor != 0 {
            return Err(Error::Unsupported(
                format!("SquashFS version {major}.{minor} (only 4.0)").into(),
            ));
        }
        let comp = Compressor::from_id(comp_id)
            .ok_or_else(|| invalid(20, "compression id", u64::from(comp_id)))?;
        if !(MIN_BLOCK..=MAX_BLOCK).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(invalid(12, "block size", u64::from(block_size)));
        }
        if u32::from(block_log) != block_size.trailing_zeros() {
            return Err(invalid(22, "block log", u64::from(block_log)));
        }
        if flags & !Flags::KNOWN != 0 {
            return Err(invalid(24, "flags", u64::from(flags)));
        }
        Ok(Self {
            inode_count,
            mod_time,
            block_size,
            frag_count,
            comp,
            flags: Flags(flags),
            id_count,
            root,
            bytes_used,
            id_table,
            xattr_table,
            inode_table,
            dir_table,
            frag_table,
            export_table,
        })
    }
}

/// What an inode is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    File,
    Link,
    Block,
    Char,
    Fifo,
    Socket,
}

impl Kind {
    /// From an inode or directory entry type (the basic kinds 1 to 7 and the
    /// extended 8 to 14).
    pub(crate) fn from_type(t: u16) -> Option<Self> {
        Some(match t {
            1 | 8 => Self::Dir,
            2 | 9 => Self::File,
            3 | 10 => Self::Link,
            4 | 11 => Self::Block,
            5 | 12 => Self::Char,
            6 | 13 => Self::Fifo,
            7 | 14 => Self::Socket,
            _ => return None,
        })
    }
}

/// An inode, without its block list.
#[derive(Debug, Clone)]
pub(crate) struct Inode {
    pub kind: Kind,
    pub mode: u16,
    pub uid: u16,
    pub gid: u16,
    pub mtime: u32,
    pub number: u32,
    /// File size, link target length, or a folder's listing size plus 3.
    pub size: u64,
    /// A folder: the directory table block (relative) and the offset in it.
    pub start: u64,
    pub offset: u32,
    /// A file: the fragment index, or `NONE32`, and the tail's offset in it.
    pub frag: u32,
    pub frag_offset: u32,
    /// The xattr id, or `NONE32`.
    pub xattr: u32,
    pub nlink: u32,
    pub rdev: u32,
    /// A link's target.
    pub target: Vec<u8>,
    /// The number of 4-byte block size words a file has.
    pub blocks: u64,
}
