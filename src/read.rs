// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The reader: a mounted image as an `atlas-fs-core` file system.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use atlas_fs_core::error::{CorruptKind, Error, Location, Result};
use atlas_fs_core::fs::{
    DirBatch, DirEntry, DirProgress, DirStream, EntryFlags, FileSystem, Metadata, NodeId, NodeKind,
    Owner, Stream, Timestamp, VolumeInfo, XattrInfo,
};
use atlas_fs_core::io::block::{BlockSource, check_range};

use crate::comp::decompress;
use crate::format::{
    Compressor, Flags, Inode, Kind, META_MAX, META_STORED, NONE32, Rd, SUPER_LEN, Super,
    UNCOMPRESSED_BLOCK, corrupt, invalid, out_of_range,
};

/// The longest symbolic link target read.
const MAX_LINK: u64 = 65_535;
/// The most block size words one file may have (a 64 MiB list).
const MAX_BLOCKS: u64 = 1 << 24;
/// Decompressed metadata blocks kept.
const CACHE_BLOCKS: usize = 64;
/// The most bytes of attributes one inode may have.
const MAX_XATTRS: u64 = 1 << 26;
/// The most attributes one inode may have.
const MAX_XATTR_COUNT: u64 = 1 << 16;

/// A mounted SquashFS image.
pub struct Squashfs {
    inner: Arc<Inner>,
}

/// An attribute: its name, its value's size and, when asked for, the value.
type Attribute = (String, u64, Option<Vec<u8>>);

type MetaEntry = (u64, Arc<Vec<u8>>, u64);

pub(crate) struct Inner {
    pub(crate) source: Arc<dyn BlockSource>,
    pub(crate) sup: Super,
    /// The end of the image: bytes at or past it are not read.
    pub(crate) limit: u64,
    /// The compressor options block's bytes (after its 2-byte header).
    pub(crate) options: Vec<u8>,
    meta: Mutex<VecDeque<MetaEntry>>,
    frag: Mutex<Option<(u32, Arc<Vec<u8>>)>>,
}

/// Mounts `source`.
pub fn mount(source: Arc<dyn BlockSource>) -> Result<Squashfs> {
    let len = source.len();
    if len < SUPER_LEN {
        return Err(corrupt(
            Location::Byte(0),
            CorruptKind::Truncated {
                needed: SUPER_LEN,
                available: len,
            },
        ));
    }
    let mut head = [0u8; 96];
    source.read_at(0, &mut head)?;
    let sup = Super::parse(&head)?;
    if sup.bytes_used > len {
        return Err(corrupt(
            Location::Byte(40),
            CorruptKind::Truncated {
                needed: sup.bytes_used,
                available: len,
            },
        ));
    }
    let limit = sup.bytes_used;
    let in_image = |at: u64, field: &'static str| -> Result<()> {
        if at < SUPER_LEN || at >= limit {
            Err(out_of_range(at, field, at, "image size", limit))
        } else {
            Ok(())
        }
    };
    in_image(sup.inode_table, "inode table")?;
    in_image(sup.dir_table, "directory table")?;
    if sup.id_count > 0 {
        in_image(sup.id_table, "id table")?;
    }
    if sup.frag_count > 0 {
        in_image(sup.frag_table, "fragment table")?;
    }
    let mut options = Vec::new();
    if sup.flags.has(Flags::COMPRESSOR_OPTIONS) {
        let mut h = [0u8; 2];
        source.read_at(SUPER_LEN, &mut h)?;
        let word = u16::from_le_bytes(h);
        let n = usize::from(word & !META_STORED);
        if word & META_STORED == 0 {
            return Err(Error::Unsupported(
                "a compressed compressor options block".into(),
            ));
        }
        if SUPER_LEN.saturating_add(2).saturating_add(n as u64) > limit {
            return Err(invalid(SUPER_LEN, "compressor options length", n as u64));
        }
        options = vec![0u8; n];
        source.read_at(SUPER_LEN.saturating_add(2), &mut options)?;
    }
    let inner = Arc::new(Inner {
        source,
        sup,
        limit,
        options,
        meta: Mutex::new(VecDeque::new()),
        frag: Mutex::new(None),
    });
    let root = inner.inode(inner.sup.root)?;
    if root.kind != Kind::Dir {
        return Err(invalid(40, "root inode kind", 0));
    }
    Ok(Squashfs { inner })
}

impl Inner {
    fn read(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let end = at.saturating_add(len as u64);
        if at < SUPER_LEN || end > self.limit {
            return Err(out_of_range(at, "block end", end, "image size", self.limit));
        }
        let mut b = vec![0u8; len];
        self.source.read_at(at, &mut b)?;
        Ok(b)
    }

    /// The metadata block at `abs`, decompressed, and where the next one starts.
    fn meta_block(&self, abs: u64) -> Result<(Arc<Vec<u8>>, u64)> {
        if let Ok(g) = self.meta.lock()
            && let Some((_, b, n)) = g.iter().find(|(k, _, _)| *k == abs)
        {
            return Ok((Arc::clone(b), *n));
        }
        let head = self.read(abs, 2)?;
        let word = u16::from_le_bytes([
            head.first().copied().unwrap_or(0),
            head.get(1).copied().unwrap_or(0),
        ]);
        let len = usize::from(word & !META_STORED);
        if len == 0 || len > META_MAX {
            return Err(invalid(abs, "metadata block length", len as u64));
        }
        let data_at = abs.saturating_add(2);
        let raw = self.read(data_at, len)?;
        let data = if word & META_STORED != 0 {
            raw
        } else {
            decompress(self.sup.comp, &raw, META_MAX, abs)?
        };
        if data.is_empty() {
            return Err(invalid(abs, "metadata block length", 0));
        }
        let next = data_at.saturating_add(len as u64);
        let data = Arc::new(data);
        if let Ok(mut g) = self.meta.lock() {
            if g.len() >= CACHE_BLOCKS {
                g.pop_front();
            }
            g.push_back((abs, Arc::clone(&data), next));
        }
        Ok((data, next))
    }

    /// Entry `index` of a two-level table: `per_block` entries of `size` bytes
    /// in each metadata block, the blocks' addresses as u64s at `ptrs_at`.
    fn table_entry(
        &self,
        ptrs_at: u64,
        index: u64,
        per_block: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        let bi = index.checked_div(per_block).unwrap_or(0);
        let p = self.read(ptrs_at.saturating_add(bi.saturating_mul(8)), 8)?;
        let abs = Rd::new(&p, ptrs_at).u64()?;
        let (buf, _) = self.meta_block(abs)?;
        let within = usize::try_from(index.checked_rem(per_block).unwrap_or(0))
            .unwrap_or(0)
            .saturating_mul(size);
        buf.get(within..within.saturating_add(size))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| invalid(abs, "table entry", index))
    }

    fn id(&self, idx: u16) -> Result<u32> {
        if idx >= self.sup.id_count {
            return Err(out_of_range(
                self.sup.id_table,
                "id index",
                u64::from(idx),
                "id count",
                u64::from(self.sup.id_count),
            ));
        }
        let e = self.table_entry(self.sup.id_table, u64::from(idx), 2048, 4)?;
        Rd::new(&e, self.sup.id_table).u32()
    }

    /// An inode, without its block list.
    pub(crate) fn inode(self: &Arc<Self>, r: u64) -> Result<Inode> {
        self.inode_at(r).map(|(i, _)| i)
    }

    /// An inode, and the cursor left at the end of its fixed part (where a
    /// file's block size words are).
    fn inode_at(self: &Arc<Self>, r: u64) -> Result<(Inode, Meta)> {
        let off = usize::try_from(r & 0xFFFF).unwrap_or(usize::MAX);
        let at = self.sup.inode_table.saturating_add(r >> 16);
        let mut m = Meta::open(self, at, off)?;
        let h = m.read(16)?;
        let mut rd = Rd::new(&h, at);
        let ty = rd.u16()?;
        let mode = rd.u16()?;
        let uid = rd.u16()?;
        let gid = rd.u16()?;
        let mtime = rd.u32()?;
        let number = rd.u32()?;
        let kind = Kind::from_type(ty).ok_or_else(|| invalid(at, "inode type", u64::from(ty)))?;
        let mut i = Inode {
            kind,
            mode,
            uid,
            gid,
            mtime,
            number,
            size: 0,
            start: 0,
            offset: 0,
            frag: NONE32,
            frag_offset: 0,
            xattr: NONE32,
            nlink: 1,
            rdev: 0,
            target: Vec::new(),
            blocks: 0,
        };
        match ty {
            1 => {
                let b = m.read(16)?;
                let mut r = Rd::new(&b, at);
                i.start = u64::from(r.u32()?);
                i.nlink = r.u32()?;
                i.size = u64::from(r.u16()?);
                i.offset = u32::from(r.u16()?);
            }
            8 => {
                let b = m.read(24)?;
                let mut r = Rd::new(&b, at);
                i.nlink = r.u32()?;
                i.size = u64::from(r.u32()?);
                i.start = u64::from(r.u32()?);
                r.skip(4)?;
                r.skip(2)?;
                i.offset = u32::from(r.u16()?);
                i.xattr = r.u32()?;
            }
            2 => {
                let b = m.read(16)?;
                let mut r = Rd::new(&b, at);
                i.start = u64::from(r.u32()?);
                i.frag = r.u32()?;
                i.frag_offset = r.u32()?;
                i.size = u64::from(r.u32()?);
            }
            9 => {
                let b = m.read(40)?;
                let mut r = Rd::new(&b, at);
                i.start = r.u64()?;
                i.size = r.u64()?;
                r.skip(8)?;
                i.nlink = r.u32()?;
                i.frag = r.u32()?;
                i.frag_offset = r.u32()?;
                i.xattr = r.u32()?;
            }
            3 | 10 => {
                let b = m.read(8)?;
                let mut r = Rd::new(&b, at);
                i.nlink = r.u32()?;
                i.size = u64::from(r.u32()?);
                if i.size > MAX_LINK {
                    return Err(out_of_range(
                        at,
                        "link length",
                        i.size,
                        "link limit",
                        MAX_LINK,
                    ));
                }
                i.target = m.read(usize::try_from(i.size).unwrap_or(0))?;
                if ty == 10 {
                    let x = m.read(4)?;
                    i.xattr = Rd::new(&x, at).u32()?;
                }
            }
            4 | 5 | 11 | 12 => {
                let b = m.read(if ty > 10 { 12 } else { 8 })?;
                let mut r = Rd::new(&b, at);
                i.nlink = r.u32()?;
                i.rdev = r.u32()?;
                if ty > 10 {
                    i.xattr = r.u32()?;
                }
            }
            _ => {
                let b = m.read(if ty > 10 { 8 } else { 4 })?;
                let mut r = Rd::new(&b, at);
                i.nlink = r.u32()?;
                if ty > 10 {
                    i.xattr = r.u32()?;
                }
            }
        }
        if kind == Kind::File {
            let bs = u64::from(self.sup.block_size);
            i.blocks = if i.frag == NONE32 {
                i.size.div_ceil(bs)
            } else {
                i.size.checked_div(bs).unwrap_or(0)
            };
            if i.blocks > MAX_BLOCKS || i.blocks.saturating_mul(4) > self.limit {
                return Err(out_of_range(
                    at,
                    "file blocks",
                    i.blocks,
                    "image size",
                    self.limit,
                ));
            }
        }
        Ok((i, m))
    }

    /// The decompressed fragment `index`.
    fn fragment(&self, index: u32) -> Result<Arc<Vec<u8>>> {
        if let Ok(g) = self.frag.lock()
            && let Some((i, d)) = g.as_ref()
            && *i == index
        {
            return Ok(Arc::clone(d));
        }
        if index >= self.sup.frag_count {
            return Err(out_of_range(
                self.sup.frag_table,
                "fragment index",
                u64::from(index),
                "fragment count",
                u64::from(self.sup.frag_count),
            ));
        }
        let e = self.table_entry(self.sup.frag_table, u64::from(index), 512, 16)?;
        let mut r = Rd::new(&e, self.sup.frag_table);
        let start = r.u64()?;
        let word = r.u32()?;
        let clen = u64::from(word & !UNCOMPRESSED_BLOCK);
        let bs = u64::from(self.sup.block_size);
        if clen == 0 || clen > bs {
            return Err(invalid(start, "fragment length", clen));
        }
        let raw = self.read(start, usize::try_from(clen).unwrap_or(0))?;
        let data = if word & UNCOMPRESSED_BLOCK != 0 {
            raw
        } else {
            decompress(self.sup.comp, &raw, usize::try_from(bs).unwrap_or(0), start)?
        };
        let data = Arc::new(data);
        if let Ok(mut g) = self.frag.lock() {
            *g = Some((index, Arc::clone(&data)));
        }
        Ok(data)
    }

    fn walk(self: &Arc<Self>, dir: &Inode) -> Result<Walk> {
        let left = dir
            .size
            .checked_sub(3)
            .ok_or_else(|| invalid(dir.start, "directory size", dir.size))?;
        let m = if left == 0 {
            None
        } else {
            Some(Meta::open(
                self,
                self.sup.dir_table.saturating_add(dir.start),
                usize::try_from(dir.offset).unwrap_or(usize::MAX),
            )?)
        };
        Ok(Walk {
            m,
            left,
            run: 0,
            start: 0,
            base: 0,
        })
    }

    fn next(&self, w: &mut Walk) -> Result<Option<Found>> {
        let Some(m) = w.m.as_mut() else {
            return Ok(None);
        };
        if w.run == 0 {
            if w.left == 0 {
                return Ok(None);
            }
            if w.left < 12 {
                return Err(invalid(0, "directory header", w.left));
            }
            let h = m.read(12)?;
            let mut r = Rd::new(&h, 0);
            let count = r.u32()?;
            if count >= 256 {
                return Err(invalid(0, "directory run length", u64::from(count)));
            }
            w.run = count.saturating_add(1);
            w.start = r.u32()?;
            w.base = r.u32()?;
            w.left = w.left.saturating_sub(12);
        }
        if w.left < 8 {
            return Err(invalid(0, "directory entry", w.left));
        }
        let e = m.read(8)?;
        let mut r = Rd::new(&e, 0);
        let offset = r.u16()?;
        let delta = i16::from_le_bytes(r.u16()?.to_le_bytes());
        let ty = r.u16()?;
        let nlen = u64::from(r.u16()?).saturating_add(1);
        if w.left < nlen.saturating_add(8) {
            return Err(invalid(0, "directory entry name", nlen));
        }
        let raw = m.read(usize::try_from(nlen).unwrap_or(0))?;
        w.left = w.left.saturating_sub(nlen.saturating_add(8));
        w.run = w.run.saturating_sub(1);
        let number = u32::try_from(i64::from(w.base).saturating_add(i64::from(delta)))
            .map_err(|_| invalid(0, "entry inode number", u64::from(w.base)))?;
        let kind = Kind::from_type(ty).ok_or_else(|| invalid(0, "entry type", u64::from(ty)))?;
        if raw.contains(&b'/') || raw.contains(&0) {
            return Err(invalid(0, "entry name", nlen));
        }
        Ok(Some(Found {
            node: (u64::from(w.start) << 16) | u64::from(offset),
            kind,
            name: String::from_utf8_lossy(&raw).into_owned(),
            number,
        }))
    }

    /// The xattr id table header: where the key and value table starts and
    /// how many ids there are.
    fn xattr_header(&self) -> Result<(u64, u32)> {
        let start = self.sup.xattr_table;
        if self.sup.flags.has(Flags::NO_XATTRS) || start == u64::MAX {
            return Ok((0, 0));
        }
        let h = self.read(start, 16)?;
        let mut r = Rd::new(&h, start);
        let kv = r.u64()?;
        let ids = r.u32()?;
        if kv < SUPER_LEN || kv >= self.limit {
            return Err(out_of_range(
                start,
                "xattr table",
                kv,
                "image size",
                self.limit,
            ));
        }
        Ok((kv, ids))
    }

    /// The attributes of `i`: name and value size, and the value when `want`
    /// names this attribute and it is at most `max` bytes.
    fn attributes(
        self: &Arc<Self>,
        i: &Inode,
        want: Option<&str>,
        max: usize,
    ) -> Result<Vec<Attribute>> {
        if i.xattr == NONE32 {
            return Ok(Vec::new());
        }
        let (kv, ids) = self.xattr_header()?;
        if i.xattr >= ids {
            return Err(out_of_range(
                self.sup.xattr_table,
                "xattr id",
                u64::from(i.xattr),
                "xattr ids",
                u64::from(ids),
            ));
        }
        let ptrs = self.sup.xattr_table.saturating_add(16);
        let e = self.table_entry(ptrs, u64::from(i.xattr), 512, 16)?;
        let mut r = Rd::new(&e, ptrs);
        let first = r.u64()?;
        let count = u64::from(r.u32()?);
        // The id entry's third word is not the length of the entries (measured:
        // 12 for one 14-byte entry), so the walk is bounded by its own sums.
        if count > MAX_XATTR_COUNT {
            return Err(invalid(ptrs, "xattr count", count));
        }
        let mut m = Meta::open(
            self,
            kv.saturating_add(first >> 16),
            usize::try_from(first & 0xFFFF).unwrap_or(usize::MAX),
        )?;
        let mut out = Vec::new();
        let mut used = 0u64;
        for _ in 0..count {
            let h = m.read(4)?;
            let mut r = Rd::new(&h, kv);
            let ty = r.u16()?;
            let nlen = usize::from(r.u16()?);
            let prefix = match ty & 0xFF {
                0 => "user.",
                1 => "trusted.",
                2 => "security.",
                other => return Err(invalid(kv, "xattr type", u64::from(other))),
            };
            let name = m.read(nlen)?;
            let v = m.read(4)?;
            let vlen = u64::from(Rd::new(&v, kv).u32()?);
            used = used
                .saturating_add(8)
                .saturating_add(nlen as u64)
                .saturating_add(vlen);
            if used > MAX_XATTRS {
                return Err(invalid(kv, "xattr entry size", used));
            }
            let name = format!("{prefix}{}", String::from_utf8_lossy(&name));
            let wanted = want.is_none_or(|w| w == name);
            let fetch = want.is_some() && wanted;
            let (len, value) = if ty & 0x100 != 0 {
                if vlen != 8 {
                    return Err(invalid(kv, "out of line xattr", vlen));
                }
                if !wanted {
                    m.skip(8)?;
                    continue;
                }
                let rf = m.read(8)?;
                let rf = Rd::new(&rf, kv).u64()?;
                let mut far = Meta::open(
                    self,
                    kv.saturating_add(rf >> 16),
                    usize::try_from(rf & 0xFFFF).unwrap_or(usize::MAX),
                )?;
                let l = far.read(4)?;
                let l = u64::from(Rd::new(&l, kv).u32()?);
                if l > MAX_XATTRS {
                    return Err(invalid(kv, "xattr value", l));
                }
                let value = if fetch && l <= max as u64 {
                    Some(far.read(usize::try_from(l).unwrap_or(0))?)
                } else {
                    None
                };
                (l, value)
            } else if fetch && vlen <= max as u64 {
                (vlen, Some(m.read(usize::try_from(vlen).unwrap_or(0))?))
            } else {
                if vlen > MAX_XATTRS {
                    return Err(invalid(kv, "xattr value", vlen));
                }
                m.skip(usize::try_from(vlen).unwrap_or(0))?;
                (vlen, None)
            };
            if wanted {
                out.push((name, len, value));
                if want.is_some() {
                    break;
                }
            }
        }
        Ok(out)
    }
}

/// A cursor over a stream of metadata blocks.
pub(crate) struct Meta {
    inner: Arc<Inner>,
    buf: Arc<Vec<u8>>,
    pos: usize,
    next: u64,
}

impl Meta {
    fn open(inner: &Arc<Inner>, abs: u64, skip: usize) -> Result<Self> {
        let (buf, next) = inner.meta_block(abs)?;
        if skip > buf.len() {
            return Err(invalid(abs, "offset in metadata block", skip as u64));
        }
        Ok(Self {
            inner: Arc::clone(inner),
            buf,
            pos: skip,
            next,
        })
    }

    fn refill(&mut self) -> Result<()> {
        if self.pos >= self.buf.len() {
            let (b, nx) = self.inner.meta_block(self.next)?;
            self.buf = b;
            self.next = nx;
            self.pos = 0;
        }
        Ok(())
    }

    fn read(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n.min(65_536));
        while out.len() < n {
            self.refill()?;
            let take = n
                .saturating_sub(out.len())
                .min(self.buf.len().saturating_sub(self.pos));
            let end = self.pos.saturating_add(take);
            out.extend_from_slice(self.buf.get(self.pos..end).unwrap_or(&[]));
            self.pos = end;
        }
        Ok(out)
    }

    fn skip(&mut self, n: usize) -> Result<()> {
        let mut left = n;
        while left > 0 {
            self.refill()?;
            let take = left.min(self.buf.len().saturating_sub(self.pos));
            self.pos = self.pos.saturating_add(take);
            left = left.saturating_sub(take);
        }
        Ok(())
    }
}

/// A folder being listed.
pub(crate) struct Walk {
    m: Option<Meta>,
    left: u64,
    run: u32,
    start: u32,
    base: u32,
}

/// One directory entry.
pub(crate) struct Found {
    pub node: u64,
    pub kind: Kind,
    pub name: String,
    #[allow(dead_code)]
    pub number: u32,
}

/// A file's data: its blocks and tail, read through the cache.
pub(crate) struct SqFile {
    inner: Arc<Inner>,
    size: u64,
    /// The on-disk start of each block, and the end of the last.
    offs: Vec<u64>,
    sizes: Vec<u32>,
    frag: Option<(u32, u32)>,
    cache: Mutex<Option<(u64, Arc<Vec<u8>>)>>,
}

impl SqFile {
    fn block(&self, index: u64) -> Result<Arc<Vec<u8>>> {
        if let Ok(g) = self.cache.lock()
            && let Some((i, d)) = g.as_ref()
            && *i == index
        {
            return Ok(Arc::clone(d));
        }
        let bs = u64::from(self.inner.sup.block_size);
        let n = u64::try_from(self.sizes.len()).unwrap_or(0);
        let at = index.saturating_mul(bs);
        let data = if index < n {
            let want = usize::try_from(self.size.saturating_sub(at).min(bs)).unwrap_or(0);
            let i = usize::try_from(index).unwrap_or(usize::MAX);
            let word = self.sizes.get(i).copied().unwrap_or(0);
            let clen = u64::from(word & !UNCOMPRESSED_BLOCK);
            let start = self.offs.get(i).copied().unwrap_or(0);
            if clen == 0 {
                vec![0u8; want]
            } else {
                if clen > bs {
                    return Err(invalid(start, "block length", clen));
                }
                let raw = self.inner.read(start, usize::try_from(clen).unwrap_or(0))?;
                let out = if word & UNCOMPRESSED_BLOCK != 0 {
                    raw
                } else {
                    decompress(self.inner.sup.comp, &raw, want, start)?
                };
                if out.len() != want {
                    return Err(invalid(start, "block size", out.len() as u64));
                }
                out
            }
        } else if let Some((fi, off)) = self.frag {
            let tail = usize::try_from(self.size.saturating_sub(at)).unwrap_or(0);
            let f = self.inner.fragment(fi)?;
            let o = usize::try_from(off).unwrap_or(usize::MAX);
            f.get(o..o.saturating_add(tail))
                .map(<[u8]>::to_vec)
                .ok_or_else(|| {
                    invalid(self.inner.sup.frag_table, "fragment tail", u64::from(off))
                })?
        } else {
            return Err(invalid(0, "block index", index));
        };
        let data = Arc::new(data);
        if let Ok(mut g) = self.cache.lock() {
            *g = Some((index, Arc::clone(&data)));
        }
        Ok(data)
    }
}

impl BlockSource for SqFile {
    fn len(&self) -> u64 {
        self.size
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.size)?;
        let bs = u64::from(self.inner.sup.block_size);
        let mut done = 0usize;
        let mut pos = offset;
        while done < buf.len() {
            let index = pos.checked_div(bs).unwrap_or(0);
            let within = usize::try_from(pos.checked_rem(bs).unwrap_or(0)).unwrap_or(0);
            let block = self.block(index)?;
            let src = block.get(within..).unwrap_or(&[]);
            let n = src.len().min(buf.len().saturating_sub(done));
            if n == 0 {
                return Err(invalid(pos, "block shorter than the file", index));
            }
            let blen = u64::try_from(buf.len()).unwrap_or(u64::MAX);
            buf.get_mut(done..done.saturating_add(n))
                .ok_or(Error::OutOfBounds {
                    offset,
                    len: blen,
                    size: self.size,
                })?
                .copy_from_slice(src.get(..n).unwrap_or(&[]));
            done = done.saturating_add(n);
            pos = pos.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        Ok(())
    }
}

/// A file's data with access to its stored blocks, so [`crate::build`] can
/// copy them into a new image without decompressing and compressing them
/// again. Reading it as a [`BlockSource`] gives the decompressed bytes.
pub struct RawFile {
    file: SqFile,
}

impl RawFile {
    /// The data block size of the image this file is in.
    pub fn block_size(&self) -> u32 {
        self.file.inner.sup.block_size
    }

    /// The compressor of the image this file is in.
    pub fn compressor(&self) -> Compressor {
        self.file.inner.sup.comp
    }

    /// The size word of each block (the length as stored, with bit 24 set when
    /// the block is not compressed; 0 for a block of zeros left out).
    pub fn words(&self) -> &[u32] {
        &self.file.sizes
    }

    /// Where the first block starts in the image.
    pub fn start(&self) -> u64 {
        self.file.offs.first().copied().unwrap_or(0)
    }

    /// Block `index` as stored (empty for a block of zeros left out).
    pub fn raw_block(&self, index: usize) -> Result<Vec<u8>> {
        let word = self
            .file
            .sizes
            .get(index)
            .copied()
            .ok_or(Error::OutOfBounds {
                offset: index as u64,
                len: 1,
                size: self.file.sizes.len() as u64,
            })?;
        let clen = word & !UNCOMPRESSED_BLOCK;
        let start = self.file.offs.get(index).copied().unwrap_or(0);
        if clen == 0 {
            return Ok(Vec::new());
        }
        if u64::from(clen) > u64::from(self.file.inner.sup.block_size) {
            return Err(invalid(start, "block length", u64::from(clen)));
        }
        self.file
            .inner
            .read(start, usize::try_from(clen).unwrap_or(0))
    }
}

impl BlockSource for RawFile {
    fn len(&self) -> u64 {
        self.file.len()
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.file.read_at(offset, buf)
    }
}

/// The most nodes [`Squashfs::tree`] walks.
const MAX_TREE_NODES: u32 = 4 << 20;
/// The most bytes of names, link targets and attributes [`Squashfs::tree`] holds.
const MAX_TREE_BYTES: u64 = 64 << 20;

/// What `tree` may still spend, and the folder listings it has walked.
struct TreeBudget {
    nodes: u32,
    bytes: u64,
    folders: std::collections::HashSet<(u64, u32)>,
}

impl TreeBudget {
    fn spend(&mut self, at: u64, n: u64) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_sub(n)
            .ok_or_else(|| invalid(at, "bytes of names and attributes", MAX_TREE_BYTES))?;
        Ok(())
    }
}

impl Squashfs {
    /// The whole tree, ready to encode again. File data stays in the image
    /// (nothing is read until [`crate::build::encode`] runs) and is copied
    /// block by block as stored. Names that are one inode (the same directory
    /// entry reference) stay one file.
    pub fn tree(&self) -> Result<crate::build::Node> {
        let mut budget = TreeBudget {
            nodes: MAX_TREE_NODES,
            bytes: MAX_TREE_BYTES,
            folders: std::collections::HashSet::new(),
        };
        self.node_tree(self.inner.sup.root, "", 0, &mut budget)
    }

    fn node_tree(
        &self,
        at: u64,
        name: &str,
        depth: u32,
        budget: &mut TreeBudget,
    ) -> Result<crate::build::Node> {
        use crate::build::{Content, Data, Node, Special};
        if depth > 256 {
            return Err(invalid(at, "folder depth", u64::from(depth)));
        }
        // A folder that lists itself would otherwise be walked without end.
        budget.nodes = budget
            .nodes
            .checked_sub(1)
            .ok_or_else(|| invalid(at, "entries in the image", u64::from(MAX_TREE_NODES)))?;
        budget.spend(at, name.len() as u64)?;
        let (i, m) = self.inner.inode_at(at)?;
        let mut id = Some(at);
        let content = match i.kind {
            Kind::Dir => {
                id = None;
                // A folder has one name: its listing reached twice is a cycle or a shared subtree.
                if i.size > 3 && !budget.folders.insert((i.start, i.offset)) {
                    return Err(invalid(at, "folder listed twice", i.start));
                }
                let mut kids = Vec::new();
                let mut walk = self.inner.walk(&i)?;
                while let Some(f) = self.inner.next(&mut walk)? {
                    kids.push(self.node_tree(f.node, &f.name, depth.saturating_add(1), budget)?);
                }
                Content::Dir(kids)
            }
            Kind::File => Content::File(Data::Raw(Arc::new(RawFile {
                file: self.file_of(at, &i, m)?,
            }))),
            Kind::Link => {
                budget.spend(at, i.target.len() as u64)?;
                Content::Link(String::from_utf8_lossy(&i.target).into_owned())
            }
            Kind::Block => Content::Special(Special::Block(i.rdev)),
            Kind::Char => Content::Special(Special::Char(i.rdev)),
            Kind::Fifo => Content::Special(Special::Fifo),
            Kind::Socket => Content::Special(Special::Socket),
        };
        let mut xattrs = Vec::new();
        for (attr, size, _) in self.inner.attributes(&i, None, 0)? {
            budget.spend(at, size.saturating_add(attr.len() as u64))?;
            let value = self
                .inner
                .attributes(
                    &i,
                    Some(&attr),
                    usize::try_from(MAX_XATTRS).unwrap_or(usize::MAX),
                )?
                .into_iter()
                .find_map(|(_, _, v)| v)
                .unwrap_or_default();
            xattrs.push((attr, value));
        }
        Ok(Node {
            name: name.into(),
            mode: i.mode & 0o7777,
            uid: self.inner.id(i.uid)?,
            gid: self.inner.id(i.gid)?,
            mtime: i.mtime,
            xattrs,
            id,
            content,
        })
    }
}

fn node_kind(k: Kind) -> NodeKind {
    match k {
        Kind::Dir => NodeKind::Directory,
        Kind::File => NodeKind::File,
        Kind::Link => NodeKind::Symlink,
        Kind::Block | Kind::Char | Kind::Fifo | Kind::Socket => NodeKind::Other,
    }
}

/// The file type bits of a mode.
fn type_bits(k: Kind) -> u16 {
    match k {
        Kind::Dir => 0o040_000,
        Kind::File => 0o100_000,
        Kind::Link => 0o120_000,
        Kind::Block => 0o060_000,
        Kind::Char => 0o020_000,
        Kind::Fifo => 0o010_000,
        Kind::Socket => 0o140_000,
    }
}

impl Squashfs {
    /// The blocks of a file whose inode is `i`, found at the cursor `m` left by `inode_at`.
    fn file_of(&self, node_at: u64, i: &Inode, mut m: Meta) -> Result<SqFile> {
        let n = usize::try_from(i.blocks).unwrap_or(0);
        let raw = m.read(n.saturating_mul(4))?;
        let mut r = Rd::new(&raw, node_at);
        let mut sizes = Vec::with_capacity(n);
        let mut offs = Vec::with_capacity(n.saturating_add(1));
        let mut at = i.start;
        if n > 0 && at < SUPER_LEN {
            return Err(invalid(node_at, "file data start", at));
        }
        offs.push(at);
        for _ in 0..n {
            let w = r.u32()?;
            at = at.saturating_add(u64::from(w & !UNCOMPRESSED_BLOCK));
            sizes.push(w);
            offs.push(at);
        }
        if at > self.inner.limit {
            return Err(out_of_range(
                node_at,
                "file data end",
                at,
                "image size",
                self.inner.limit,
            ));
        }
        let frag = (i.frag != NONE32).then_some((i.frag, i.frag_offset));
        if let Some((fi, _)) = frag
            && fi >= self.inner.sup.frag_count
        {
            return Err(out_of_range(
                node_at,
                "fragment index",
                u64::from(fi),
                "fragment count",
                u64::from(self.inner.sup.frag_count),
            ));
        }
        Ok(SqFile {
            inner: Arc::clone(&self.inner),
            size: i.size,
            offs,
            sizes,
            frag,
            cache: Mutex::new(None),
        })
    }
}

impl Squashfs {
    /// The compressor the image uses.
    pub fn compressor(&self) -> Compressor {
        self.inner.sup.comp
    }

    /// The data block size.
    pub fn block_size(&self) -> u32 {
        self.inner.sup.block_size
    }

    /// The superblock's feature flags.
    pub fn flags(&self) -> Flags {
        self.inner.sup.flags
    }

    /// The compressor options block as stored (empty when the image has none).
    pub fn compressor_options(&self) -> &[u8] {
        &self.inner.options
    }

    /// The time the image was made, in seconds since 1970.
    pub fn mod_time(&self) -> u32 {
        self.inner.sup.mod_time
    }

    /// The number of inodes the superblock records.
    pub fn inode_count(&self) -> u32 {
        self.inner.sup.inode_count
    }

    /// The number of fragments.
    pub fn fragment_count(&self) -> u32 {
        self.inner.sup.frag_count
    }

    /// The inode with number `number`, through the export table. `Ok(None)`
    /// when the image has no export table or no such inode.
    pub fn node_by_number(&self, number: u32) -> Result<Option<NodeId>> {
        let sup = &self.inner.sup;
        if !sup.flags.has(Flags::EXPORTABLE)
            || sup.export_table == u64::MAX
            || number == 0
            || number > sup.inode_count
        {
            return Ok(None);
        }
        let e = self.inner.table_entry(
            sup.export_table,
            u64::from(number).saturating_sub(1),
            1024,
            8,
        )?;
        Ok(Some(NodeId(Rd::new(&e, sup.export_table).u64()?)))
    }

    /// The inode number of `node`.
    pub fn number(&self, node: NodeId) -> Result<u32> {
        Ok(self.inner.inode(node.0)?.number)
    }

    fn owner(&self, i: &Inode) -> Result<Owner> {
        Ok(Owner {
            user: self.inner.id(i.uid)?,
            group: self.inner.id(i.gid)?,
            mode: type_bits(i.kind) | (i.mode & 0o7777),
        })
    }
}

struct SqDir {
    inner: Arc<Inner>,
    walk: Walk,
    done: bool,
}

impl DirStream for SqDir {
    fn next_batch(&mut self, out: &mut DirBatch, max: usize) -> Result<DirProgress> {
        if self.done {
            return Ok(DirProgress::Done);
        }
        let mut added = 0usize;
        while added < max {
            match self.inner.next(&mut self.walk) {
                Ok(Some(f)) => {
                    let kind = node_kind(f.kind);
                    let (size, modified) = match kind {
                        NodeKind::File | NodeKind::Symlink => match self.inner.inode(f.node) {
                            Ok(i) => (
                                Some(i.size),
                                Some(Timestamp::from_unix(i64::from(i.mtime), 0)),
                            ),
                            Err(_) => (None, None),
                        },
                        _ => (None, None),
                    };
                    out.push(DirEntry {
                        node: NodeId(f.node),
                        name: &f.name,
                        kind,
                        size,
                        resource_size: None,
                        modified,
                        flags: EntryFlags::EMPTY,
                    });
                    added = added.saturating_add(1);
                }
                Ok(None) => {
                    self.done = true;
                    return Ok(DirProgress::Done);
                }
                Err(e) => {
                    self.done = true;
                    return Err(e);
                }
            }
        }
        Ok(DirProgress::More)
    }
}

impl FileSystem for Squashfs {
    fn info(&self) -> VolumeInfo {
        let mut info = VolumeInfo::new("SquashFS");
        info.format = Some("SquashFS");
        info.total_bytes = Some(self.inner.limit);
        info
    }

    fn root(&self) -> NodeId {
        NodeId(self.inner.sup.root)
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let i = self.inner.inode(node.0)?;
        let kind = node_kind(i.kind);
        let link_target =
            (i.kind == Kind::Link).then(|| String::from_utf8_lossy(&i.target).into_owned());
        Ok(Metadata {
            node,
            kind,
            size: (kind != NodeKind::Directory).then_some(i.size),
            resource_size: None,
            created: None,
            modified: Some(Timestamp::from_unix(i64::from(i.mtime), 0)),
            accessed: None,
            flags: EntryFlags::EMPTY,
            link_target,
            finder_codes: None,
            owner: Some(self.owner(&i)?),
            attributes: None,
            finder_info: None,
        })
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        let i = self.inner.inode(dir.0)?;
        if i.kind != Kind::Dir {
            return Err(Error::NotADirectory { node: dir.0 });
        }
        let mut w = self.inner.walk(&i)?;
        while let Some(f) = self.inner.next(&mut w)? {
            if f.name == name {
                return Ok(Some(NodeId(f.node)));
            }
        }
        Ok(None)
    }

    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        let i = self.inner.inode(dir.0)?;
        if i.kind != Kind::Dir {
            return Err(Error::NotADirectory { node: dir.0 });
        }
        let walk = self.inner.walk(&i)?;
        Ok(Box::new(SqDir {
            inner: Arc::clone(&self.inner),
            walk,
            done: false,
        }))
    }

    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        let (i, m) = self.inner.inode_at(node.0)?;
        if i.kind == Kind::Dir {
            return Err(Error::IsADirectory { node: node.0 });
        }
        if stream == Stream::Resource || i.kind != Kind::File {
            return Err(Error::NoSuchStream { node: node.0 });
        }
        Ok(Arc::new(self.file_of(node.0, &i, m)?))
    }

    fn xattrs(&self, node: NodeId) -> Result<Vec<XattrInfo>> {
        let i = self.inner.inode(node.0)?;
        Ok(self
            .inner
            .attributes(&i, None, 0)?
            .into_iter()
            .map(|(name, size, _)| XattrInfo { name, size })
            .collect())
    }

    fn read_xattr(&self, node: NodeId, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
        let i = self.inner.inode(node.0)?;
        let found = self.inner.attributes(&i, Some(name), max)?;
        match found.into_iter().next() {
            None => Ok(None),
            Some((_, _, Some(v))) => Ok(Some(v)),
            Some((_, size, None)) => Err(Error::Unsupported(
                format!("an attribute of {size} bytes (limit {max})").into(),
            )),
        }
    }
}
