// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Encodes a tree as a SquashFS 4.0 image.
//!
//! Layout: the superblock, the compressor options block when there is one, the
//! file data (every file's blocks in one run, fragment blocks between files as
//! they fill), then the inode table, the directory table, the fragment table,
//! the export table, the id table and the xattr tables, each as metadata
//! blocks with an index of their positions. Inodes are written children
//! first, so a folder's listing already knows its entries' inode positions.
//! File data streams from a [`BlockSource`] a block at a time; the blocks of a
//! file that comes from a mounted image with the same block size and
//! compressor are copied as stored ([`Data::Raw`]).

// The numbers below are sizes and positions of the tree being written, not
// values read from a disk; every conversion to a narrower width goes through
// `try_from`.
#![allow(clippy::arithmetic_side_effects)]

use std::collections::HashMap;
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;

use atlas_fs_core::error::{Error, IoContext, Result};
use atlas_fs_core::io::block::BlockSource;

use crate::comp::{Effort, compress};
use crate::format::{
    Compressor, Flags, MAX_BLOCK, META_MAX, META_STORED, MIN_BLOCK, NONE32, SUPER_LEN,
    UNCOMPRESSED_BLOCK,
};
use crate::read::RawFile;

/// What a file's bytes are.
#[derive(Clone)]
pub enum Data {
    /// Bytes in memory.
    Bytes(Arc<[u8]>),
    /// Bytes read from a source when the image is encoded.
    Source(Arc<dyn BlockSource>),
    /// A file of a mounted image ([`crate::Squashfs::tree`]): its stored blocks
    /// are copied as they are when the block size and compressor are the same.
    Raw(Arc<RawFile>),
}

impl Data {
    fn len(&self) -> u64 {
        match self {
            Self::Bytes(b) => u64::try_from(b.len()).unwrap_or(u64::MAX),
            Self::Source(s) => s.len(),
            Self::Raw(r) => r.len(),
        }
    }

    fn read(&self, at: u64, buf: &mut [u8]) -> Result<()> {
        match self {
            Self::Bytes(b) => {
                let start = usize::try_from(at).unwrap_or(usize::MAX);
                let part =
                    b.get(start..start.saturating_add(buf.len()))
                        .ok_or(Error::OutOfBounds {
                            offset: at,
                            len: buf.len() as u64,
                            size: self.len(),
                        })?;
                buf.copy_from_slice(part);
                Ok(())
            }
            Self::Source(s) => s.read_at(at, buf),
            Self::Raw(r) => r.read_at(at, buf),
        }
    }
}

/// A device, pipe or socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Special {
    /// A block device and its device number.
    Block(u32),
    /// A character device and its device number.
    Char(u32),
    /// A named pipe.
    Fifo,
    /// A socket.
    Socket,
}

/// What a node is.
#[derive(Clone)]
pub enum Content {
    /// A regular file.
    File(Data),
    /// A folder: its children, in any order (they are sorted by name).
    Dir(Vec<Node>),
    /// A symbolic link and its target.
    Link(String),
    /// A device, pipe or socket.
    Special(Special),
}

/// A named node, its owner, mode, time and attributes.
#[derive(Clone)]
pub struct Node {
    /// The name (empty for the root).
    pub name: String,
    /// The permission bits (`0o7777`).
    pub mode: u16,
    /// The owning user.
    pub uid: u32,
    /// The owning group.
    pub gid: u32,
    /// The modification time, seconds since 1970.
    pub mtime: u32,
    /// Extended attributes: the full name (`user.`, `trusted.` or `security.`
    /// first) and the value.
    pub xattrs: Vec<(String, Vec<u8>)>,
    /// Names that are the same file share one `id`; the file is written once
    /// and its link count is the number of names. Only files, links and
    /// special nodes can share.
    pub id: Option<u64>,
    /// What it is.
    pub content: Content,
}

impl Node {
    fn with(name: &str, mode: u16, content: Content) -> Self {
        Self {
            name: name.into(),
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            id: None,
            content,
        }
    }

    /// A folder named `name`.
    pub fn dir(name: &str, mode: u16, children: Vec<Node>) -> Self {
        Self::with(name, mode, Content::Dir(children))
    }

    /// A file named `name`.
    pub fn file(name: &str, mode: u16, data: Data) -> Self {
        Self::with(name, mode, Content::File(data))
    }

    /// A symbolic link named `name`.
    pub fn link(name: &str, target: &str) -> Self {
        Self::with(name, 0o777, Content::Link(target.into()))
    }
}

/// How to encode.
#[derive(Debug, Clone)]
pub struct Options {
    /// The compressor of data, fragments and tables.
    pub compressor: Compressor,
    /// The data block size, a power of two from 4096 to 1 MiB.
    pub block_size: u32,
    /// The compressor options block to store after the superblock, as the
    /// source image had it (empty for none). Also sets the effort: zstd's level,
    /// gzip's level, the dictionary of xz and lzma.
    pub compressor_options: Vec<u8>,
    /// The time the image is made, seconds since 1970.
    pub mod_time: u32,
    /// The end of a file goes in a shared fragment block (what `mksquashfs`
    /// does) instead of a block of its own.
    pub fragments: bool,
    /// Write the export table (inode number to inode, for NFS).
    pub exportable: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            compressor: Compressor::Gzip,
            block_size: 131_072,
            compressor_options: Vec::new(),
            mod_time: 0,
            fragments: true,
            exportable: false,
        }
    }
}

fn refuse(text: &'static str) -> Error {
    Error::Unsupported(text.into())
}

fn io(source: std::io::Error) -> Error {
    Error::Io {
        context: IoContext::Write { offset: 0, len: 0 },
        source,
    }
}

fn too_big() -> Error {
    refuse("a SquashFS image part is too large for its 32-bit field")
}

fn u32_of(v: u64) -> Result<u32> {
    u32::try_from(v).map_err(|_| too_big())
}

/// The deepest nesting of folders.
const MAX_DEPTH: usize = 1000;

struct Flat<'a> {
    node: &'a Node,
    kids: Vec<usize>,
    /// The first node of the same `id` (itself when it has none or is first).
    canon: usize,
    /// The folder this is in (`usize::MAX` for the root).
    parent: usize,
    number: u32,
    links: u32,
}

fn check_name(name: &str) -> Result<()> {
    let n = name.len();
    if n == 0 || n > 256 || name.contains(['/', '\0']) || name == "." || name == ".." {
        return Err(Error::InvalidName {
            reason: "not a SquashFS name (1 to 256 bytes, no slash)".into(),
        });
    }
    Ok(())
}

fn flatten<'a>(
    node: &'a Node,
    arena: &mut Vec<Flat<'a>>,
    ids: &mut HashMap<u64, usize>,
    parent: usize,
    depth: usize,
) -> Result<usize> {
    if depth > MAX_DEPTH {
        return Err(refuse("folders nested more than 1000 deep"));
    }
    let idx = arena.len();
    let mut canon = idx;
    if let Some(id) = node.id {
        if matches!(node.content, Content::Dir(_)) {
            return Err(refuse("a folder cannot have two names"));
        }
        canon = *ids.entry(id).or_insert(idx);
    }
    arena.push(Flat {
        node,
        kids: Vec::new(),
        canon,
        parent,
        number: 0,
        links: 1,
    });
    if canon != idx {
        let same = arena.get(canon).map(|c| kind_of(&c.node.content));
        if same != Some(kind_of(&node.content)) {
            return Err(refuse("names of one file differ in kind"));
        }
        if let Some(c) = arena.get_mut(canon) {
            c.links = c.links.saturating_add(1);
        }
    }
    if let Content::Dir(children) = &node.content {
        let mut order: Vec<&Node> = children.iter().collect();
        order.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        let mut kids = Vec::with_capacity(order.len());
        let mut prev: Option<&str> = None;
        for child in order {
            check_name(&child.name)?;
            if prev == Some(child.name.as_str()) {
                return Err(Error::AlreadyExists {
                    name: child.name.clone(),
                });
            }
            prev = Some(&child.name);
            kids.push(flatten(child, arena, ids, idx, depth + 1)?);
        }
        if let Some(slot) = arena.get_mut(idx) {
            slot.kids = kids;
        }
    }
    Ok(idx)
}

/// The kind of a node, for the type field and for comparing names of one file.
fn kind_of(c: &Content) -> u16 {
    match c {
        Content::Dir(_) => 1,
        Content::File(_) => 2,
        Content::Link(_) => 3,
        Content::Special(Special::Block(_)) => 4,
        Content::Special(Special::Char(_)) => 5,
        Content::Special(Special::Fifo) => 6,
        Content::Special(Special::Socket) => 7,
    }
}

/// Numbers inodes children first, as `mksquashfs` does; the root is last.
fn number(arena: &mut [Flat<'_>], idx: usize, next: &mut u32) {
    let kids = arena.get(idx).map(|f| f.kids.clone()).unwrap_or_default();
    for k in kids {
        number(arena, k, next);
    }
    let canon = arena.get(idx).map_or(idx, |f| f.canon);
    if canon == idx {
        *next += 1;
        if let Some(f) = arena.get_mut(idx) {
            f.number = *next;
        }
    }
}

/// A stream of metadata blocks being built.
struct MetaOut {
    comp: Compressor,
    effort: Effort,
    buf: Vec<u8>,
    out: Vec<u8>,
}

impl MetaOut {
    fn new(comp: Compressor, effort: Effort) -> Self {
        Self {
            comp,
            effort,
            buf: Vec::new(),
            out: Vec::new(),
        }
    }

    /// Where the next byte goes: the block's start in this stream, and the
    /// offset in the block once decompressed.
    fn pos(&self) -> (u64, u16) {
        (
            self.out.len() as u64,
            u16::try_from(self.buf.len()).unwrap_or(0),
        )
    }

    fn flush(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        meta_block(self.comp, self.effort, &self.buf, &mut self.out);
        self.buf.clear();
    }

    fn put(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let n = META_MAX.saturating_sub(self.buf.len()).min(bytes.len());
            let (now, rest) = bytes.split_at(n);
            self.buf.extend_from_slice(now);
            bytes = rest;
            if self.buf.len() >= META_MAX {
                self.flush();
            }
        }
    }
}

/// Appends `data` (at most 8 KiB) to `out` as a metadata block.
fn meta_block(comp: Compressor, effort: Effort, data: &[u8], out: &mut Vec<u8>) {
    let packed = compress(comp, data, effort).filter(|p| p.len() < data.len());
    let (header, body): (u16, &[u8]) = match &packed {
        Some(p) => (u16::try_from(p.len()).unwrap_or(0), p),
        None => (META_STORED | u16::try_from(data.len()).unwrap_or(0), data),
    };
    out.extend_from_slice(&header.to_le_bytes());
    out.extend_from_slice(body);
}

/// Where an inode went.
#[derive(Clone, Copy)]
struct Done {
    iref: u64,
    ty: u16,
    number: u32,
}

/// What a file's data wrote.
struct FileOut {
    start: u64,
    words: Vec<u32>,
    frag: u32,
    frag_offset: u32,
    sparse: u64,
}

struct Enc<'o, W: Write + Seek> {
    out: &'o mut W,
    pos: u64,
    comp: Compressor,
    effort: Effort,
    bs: u64,
    fragments: bool,
    frag_buf: Vec<u8>,
    /// Each fragment block's start and size word.
    frags: Vec<(u64, u32)>,
    inodes: MetaOut,
    dirs: MetaOut,
    ids: Vec<u32>,
    id_index: HashMap<u32, u16>,
    kv: MetaOut,
    xattr_ids: Vec<(u64, u32, u32)>,
    xattr_index: HashMap<Vec<(String, Vec<u8>)>, u32>,
    /// The inode reference of each inode number, for the export table.
    refs: Vec<u64>,
    /// Source start and block words of data already copied, to its new start.
    copied: HashMap<(u64, Vec<u32>), u64>,
    done: Vec<Option<Done>>,
    /// The parent number the root records: one past the last inode.
    root_parent: u32,
}

impl<W: Write + Seek> Enc<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.out.write_all(bytes).map_err(io)?;
        self.pos += bytes.len() as u64;
        Ok(())
    }

    /// The size word and bytes of one block as it is stored.
    fn pack(&self, data: &[u8]) -> Result<(u32, Option<Vec<u8>>)> {
        let len = u32_of(data.len() as u64)?;
        Ok(match compress(self.comp, data, self.effort) {
            Some(p) if p.len() < data.len() => (u32_of(p.len() as u64)?, Some(p)),
            _ => (len | UNCOMPRESSED_BLOCK, None),
        })
    }

    fn write_block(&mut self, data: &[u8]) -> Result<u32> {
        let (word, packed) = self.pack(data)?;
        match packed {
            Some(p) => self.write(&p)?,
            None => self.write(data)?,
        }
        Ok(word)
    }

    fn flush_fragment(&mut self) -> Result<()> {
        if self.frag_buf.is_empty() {
            return Ok(());
        }
        let buf = std::mem::take(&mut self.frag_buf);
        let start = self.pos;
        let word = self.write_block(&buf)?;
        self.frags.push((start, word));
        Ok(())
    }

    fn uid_index(&mut self, id: u32) -> Result<u16> {
        if let Some(&i) = self.id_index.get(&id) {
            return Ok(i);
        }
        let i = u16::try_from(self.ids.len())
            .map_err(|_| refuse("a SquashFS image has at most 65536 user and group IDs"))?;
        self.ids.push(id);
        self.id_index.insert(id, i);
        Ok(i)
    }

    /// The xattr id of a set of attributes, adding it when new.
    fn xattr_id(&mut self, attrs: &[(String, Vec<u8>)]) -> Result<u32> {
        if attrs.is_empty() {
            return Ok(NONE32);
        }
        if let Some(&i) = self.xattr_index.get(attrs) {
            return Ok(i);
        }
        let (block, off) = self.kv.pos();
        let mut size = 0u64;
        for (name, value) in attrs {
            let (ty, rest) = [("user.", 0u16), ("trusted.", 1), ("security.", 2)]
                .iter()
                .find_map(|&(p, t)| name.strip_prefix(p).map(|r| (t, r)))
                .ok_or_else(|| {
                    refuse("a SquashFS attribute name starts user., trusted. or security.")
                })?;
            if rest.is_empty() || rest.len() > 0xffff {
                return Err(refuse(
                    "an attribute name is 1 to 65535 bytes after its prefix",
                ));
            }
            self.kv.put(&ty.to_le_bytes());
            self.kv.put(
                &u16::try_from(rest.len())
                    .map_err(|_| too_big())?
                    .to_le_bytes(),
            );
            self.kv.put(rest.as_bytes());
            self.kv.put(&u32_of(value.len() as u64)?.to_le_bytes());
            self.kv.put(value);
            // Measured: the size word counts the full name, one byte and the value.
            size += name.len() as u64 + 1 + value.len() as u64;
        }
        let id = u32_of(self.xattr_ids.len() as u64)?;
        self.xattr_ids.push((
            (block << 16) | u64::from(off),
            u32_of(attrs.len() as u64)?,
            u32_of(size)?,
        ));
        self.xattr_index.insert(attrs.to_vec(), id);
        Ok(id)
    }

    /// Writes a file's blocks and keeps its tail for a fragment.
    fn file_data(&mut self, data: &Data) -> Result<FileOut> {
        let size = data.len();
        let full = size / self.bs;
        let tail = size % self.bs;
        let nfull = usize::try_from(full).map_err(|_| too_big())?;
        let mut words = Vec::with_capacity(nfull + 1);
        let mut sparse = 0u64;
        let mut start = self.pos;
        let mut raw_done = false;
        if let Data::Raw(r) = data
            && u64::from(r.block_size()) == self.bs
            && r.compressor() == self.comp
            && r.words().len() >= nfull
        {
            let src: Vec<u32> = r.words().iter().take(nfull).copied().collect();
            if nfull > 0
                && let Some(&at) = self.copied.get(&(r.start(), src.clone()))
            {
                start = at;
            } else {
                for i in 0..nfull {
                    let bytes = r.raw_block(i)?;
                    self.write(&bytes)?;
                }
                if nfull > 0 {
                    self.copied.insert((r.start(), src.clone()), start);
                }
            }
            sparse = src.iter().filter(|&&w| w == 0).count() as u64 * self.bs;
            words = src;
            raw_done = true;
        }
        if !raw_done {
            let mut buf = vec![0u8; usize::try_from(self.bs).map_err(|_| too_big())?];
            for b in 0..full {
                data.read(b * self.bs, &mut buf)?;
                if buf.iter().all(|&x| x == 0) {
                    words.push(0);
                    sparse += self.bs;
                } else {
                    let word = self.write_block(&buf)?;
                    words.push(word);
                }
            }
        }
        let mut frag = NONE32;
        let mut frag_offset = 0;
        if tail > 0 {
            let mut t = vec![0u8; usize::try_from(tail).map_err(|_| too_big())?];
            data.read(full * self.bs, &mut t)?;
            if self.fragments {
                if self.frag_buf.len() as u64 + tail > self.bs {
                    self.flush_fragment()?;
                }
                frag = u32_of(self.frags.len() as u64)?;
                frag_offset = u32_of(self.frag_buf.len() as u64)?;
                self.frag_buf.extend_from_slice(&t);
            } else {
                let word = self.write_block(&t)?;
                words.push(word);
            }
        }
        Ok(FileOut {
            start,
            words,
            frag,
            frag_offset,
            sparse,
        })
    }

    /// Writes metadata blocks of `raw` and returns where each starts.
    fn table_blocks(&mut self, raw: &[u8]) -> Result<Vec<u64>> {
        let mut at = Vec::new();
        for chunk in raw.chunks(META_MAX) {
            at.push(self.pos);
            let mut block = Vec::new();
            meta_block(self.comp, self.effort, chunk, &mut block);
            self.write(&block)?;
        }
        Ok(at)
    }

    /// Writes an index of block positions and returns where it starts.
    fn pointers(&mut self, blocks: &[u64]) -> Result<u64> {
        let at = self.pos;
        let mut raw = Vec::with_capacity(blocks.len() * 8);
        for b in blocks {
            raw.extend_from_slice(&b.to_le_bytes());
        }
        self.write(&raw)?;
        Ok(at)
    }

    fn table(&mut self, raw: &[u8]) -> Result<u64> {
        let blocks = self.table_blocks(raw)?;
        self.pointers(&blocks)
    }

    fn emit(&mut self, arena: &[Flat<'_>], idx: usize) -> Result<Done> {
        let f = arena.get(idx).ok_or(Error::InvalidCursor)?;
        if f.canon != idx
            && let Some(Some(d)) = self.done.get(f.canon)
        {
            return Ok(*d);
        }
        let node = f.node;
        let number = f.number;
        let mut listing_at = (0u64, 0u16, 0u32);
        let mut subdirs = 0u32;
        if matches!(node.content, Content::Dir(_)) {
            let mut entries: Vec<(&str, Done)> = Vec::with_capacity(f.kids.len());
            for &k in &f.kids {
                let d = self.emit(arena, k)?;
                if d.ty == 1 {
                    subdirs += 1;
                }
                let kid = arena.get(k).ok_or(Error::InvalidCursor)?;
                entries.push((kid.node.name.as_str(), d));
            }
            listing_at = self.listing(&entries)?;
        }
        let xattr = self.xattr_id(&node.xattrs)?;
        let uid = self.uid_index(node.uid)?;
        let gid = self.uid_index(node.gid)?;
        let (block, off) = self.inodes.pos();
        let iref = (block << 16) | u64::from(off);
        let parent = if f.parent == usize::MAX {
            self.root_parent
        } else {
            arena.get(f.parent).map_or(1, |p| p.number)
        };
        let mut body = Vec::new();
        let ty = kind_of(&node.content);
        let ext = xattr != NONE32;
        let mut itype = ty;
        match &node.content {
            Content::Dir(_) => {
                let (dblock, doff, len) = listing_at;
                let size = u64::from(len) + 3;
                let big = size > 0xffff || ext;
                let start = u32_of(dblock)?;
                itype = if big { 8 } else { 1 };
                if big {
                    body.extend_from_slice(&(2 + subdirs).to_le_bytes());
                    body.extend_from_slice(&u32_of(size)?.to_le_bytes());
                    body.extend_from_slice(&start.to_le_bytes());
                    body.extend_from_slice(&parent.to_le_bytes());
                    body.extend_from_slice(&0u16.to_le_bytes());
                    body.extend_from_slice(&doff.to_le_bytes());
                    body.extend_from_slice(&xattr.to_le_bytes());
                } else {
                    body.extend_from_slice(&start.to_le_bytes());
                    body.extend_from_slice(&(2 + subdirs).to_le_bytes());
                    body.extend_from_slice(
                        &u16::try_from(size).map_err(|_| too_big())?.to_le_bytes(),
                    );
                    body.extend_from_slice(&doff.to_le_bytes());
                    body.extend_from_slice(&parent.to_le_bytes());
                }
            }
            Content::File(data) => {
                let size = data.len();
                let w = self.file_data(data)?;
                let big = size > u64::from(u32::MAX)
                    || w.start > u64::from(u32::MAX)
                    || w.sparse > 0
                    || f.links > 1
                    || ext;
                if big {
                    itype = 9;
                    body.extend_from_slice(&w.start.to_le_bytes());
                    body.extend_from_slice(&size.to_le_bytes());
                    body.extend_from_slice(&w.sparse.to_le_bytes());
                    body.extend_from_slice(&f.links.to_le_bytes());
                    body.extend_from_slice(&w.frag.to_le_bytes());
                    body.extend_from_slice(&w.frag_offset.to_le_bytes());
                    body.extend_from_slice(&xattr.to_le_bytes());
                } else {
                    body.extend_from_slice(&u32_of(w.start)?.to_le_bytes());
                    body.extend_from_slice(&w.frag.to_le_bytes());
                    body.extend_from_slice(&w.frag_offset.to_le_bytes());
                    body.extend_from_slice(&u32_of(size)?.to_le_bytes());
                }
                for word in &w.words {
                    body.extend_from_slice(&word.to_le_bytes());
                }
            }
            Content::Link(target) => {
                if target.len() > 65_535 {
                    return Err(refuse("a SquashFS link target is at most 65535 bytes"));
                }
                itype = if ext { 10 } else { 3 };
                body.extend_from_slice(&f.links.to_le_bytes());
                body.extend_from_slice(&u32_of(target.len() as u64)?.to_le_bytes());
                body.extend_from_slice(target.as_bytes());
                if ext {
                    body.extend_from_slice(&xattr.to_le_bytes());
                }
            }
            Content::Special(s) => {
                itype = if ext { ty + 7 } else { ty };
                body.extend_from_slice(&f.links.to_le_bytes());
                if let Special::Block(r) | Special::Char(r) = s {
                    body.extend_from_slice(&r.to_le_bytes());
                }
                if ext {
                    body.extend_from_slice(&xattr.to_le_bytes());
                }
            }
        }
        let mut inode = Vec::with_capacity(16 + body.len());
        inode.extend_from_slice(&itype.to_le_bytes());
        inode.extend_from_slice(&(node.mode & 0o7777).to_le_bytes());
        inode.extend_from_slice(&uid.to_le_bytes());
        inode.extend_from_slice(&gid.to_le_bytes());
        inode.extend_from_slice(&node.mtime.to_le_bytes());
        inode.extend_from_slice(&number.to_le_bytes());
        inode.extend_from_slice(&body);
        self.inodes.put(&inode);
        let at = usize::try_from(number.saturating_sub(1)).map_err(|_| too_big())?;
        if self.refs.len() <= at {
            self.refs.resize(at + 1, 0);
        }
        if let Some(slot) = self.refs.get_mut(at) {
            *slot = iref;
        }
        let d = Done { iref, ty, number };
        if let Some(slot) = self.done.get_mut(idx) {
            *slot = Some(d);
        }
        Ok(d)
    }

    /// Writes a folder's listing to the directory table: where it starts (block,
    /// offset) and how long it is.
    fn listing(&mut self, entries: &[(&str, Done)]) -> Result<(u64, u16, u32)> {
        let (block, off) = self.dirs.pos();
        let mut out = Vec::new();
        let mut i = 0;
        while i < entries.len() {
            let Some((_, first)) = entries.get(i) else {
                break;
            };
            let start_block = first.iref >> 16;
            let base = first.number;
            let mut run = Vec::new();
            while let Some((name, d)) = entries.get(i + run.len()) {
                let delta = i64::from(d.number) - i64::from(base);
                if run.len() >= 256 || d.iref >> 16 != start_block || i16::try_from(delta).is_err()
                {
                    break;
                }
                run.push((*name, *d, i16::try_from(delta).unwrap_or(0)));
            }
            out.extend_from_slice(&u32_of(run.len() as u64 - 1)?.to_le_bytes());
            out.extend_from_slice(&u32_of(start_block)?.to_le_bytes());
            out.extend_from_slice(&base.to_le_bytes());
            for (name, d, delta) in &run {
                out.extend_from_slice(&u16::try_from(d.iref & 0xffff).unwrap_or(0).to_le_bytes());
                out.extend_from_slice(&delta.to_le_bytes());
                out.extend_from_slice(&d.ty.to_le_bytes());
                out.extend_from_slice(
                    &u16::try_from(name.len() - 1)
                        .map_err(|_| too_big())?
                        .to_le_bytes(),
                );
                out.extend_from_slice(name.as_bytes());
            }
            i += run.len();
        }
        self.dirs.put(&out);
        Ok((block, off, u32_of(out.len() as u64)?))
    }
}

/// Encodes `root` (a folder) into `out`, which must be empty and seekable.
///
/// Refuses what the format cannot hold: a name over 256 bytes, a link target
/// over 65535, more than 65536 distinct user and group IDs, an attribute not
/// named `user.`, `trusted.` or `security.`.
pub fn encode<W: Write + Seek>(root: &Node, options: &Options, out: &mut W) -> Result<()> {
    if !(MIN_BLOCK..=MAX_BLOCK).contains(&options.block_size)
        || !options.block_size.is_power_of_two()
    {
        return Err(refuse(
            "a SquashFS block size is a power of two from 4096 to 1 MiB",
        ));
    }
    if !matches!(root.content, Content::Dir(_)) {
        return Err(refuse("the root of a SquashFS image is a folder"));
    }
    if options.compressor_options.len() > 0x7fff {
        return Err(refuse("the compressor options block is too long"));
    }
    let comp = options.compressor;
    // lz4 images always carry their options (version 1, flags); readers refuse one without.
    let mut options = options.clone();
    if comp == Compressor::Lz4 && options.compressor_options.is_empty() {
        options.compressor_options = vec![1, 0, 0, 0, 0, 0, 0, 0];
    }
    let options = &options;
    let effort = Effort::of(comp, &options.compressor_options, options.block_size);
    let mut arena = Vec::new();
    let mut ids = HashMap::new();
    flatten(root, &mut arena, &mut ids, usize::MAX, 0)?;
    let mut next = 0u32;
    number(&mut arena, 0, &mut next);
    let inode_count = next;
    let opts_len = if options.compressor_options.is_empty() {
        0
    } else {
        2 + options.compressor_options.len() as u64
    };
    let data_start = SUPER_LEN + opts_len;
    out.seek(SeekFrom::Start(data_start)).map_err(io)?;
    let mut enc = Enc {
        out,
        pos: data_start,
        comp,
        effort,
        bs: u64::from(options.block_size),
        fragments: options.fragments,
        frag_buf: Vec::new(),
        frags: Vec::new(),
        inodes: MetaOut::new(comp, effort),
        dirs: MetaOut::new(comp, effort),
        ids: Vec::new(),
        id_index: HashMap::new(),
        kv: MetaOut::new(comp, effort),
        xattr_ids: Vec::new(),
        xattr_index: HashMap::new(),
        refs: Vec::new(),
        copied: HashMap::new(),
        done: vec![None; arena.len()],
        root_parent: inode_count + 1,
    };
    let root_done = enc.emit(&arena, 0)?;
    enc.flush_fragment()?;
    enc.inodes.flush();
    enc.dirs.flush();
    enc.kv.flush();

    let inode_table = enc.pos;
    let bytes = std::mem::take(&mut enc.inodes.out);
    enc.write(&bytes)?;
    let dir_table = enc.pos;
    let bytes = std::mem::take(&mut enc.dirs.out);
    enc.write(&bytes)?;

    let mut frag_table = u64::MAX;
    if !enc.frags.is_empty() {
        let mut raw = Vec::with_capacity(enc.frags.len() * 16);
        for &(start, word) in &enc.frags {
            raw.extend_from_slice(&start.to_le_bytes());
            raw.extend_from_slice(&word.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
        }
        frag_table = enc.table(&raw)?;
    }
    let mut export_table = u64::MAX;
    if options.exportable {
        let mut raw = Vec::with_capacity(enc.refs.len() * 8);
        for r in &enc.refs {
            raw.extend_from_slice(&r.to_le_bytes());
        }
        export_table = enc.table(&raw)?;
    }
    let id_count = u16::try_from(enc.ids.len()).map_err(|_| too_big())?;
    let mut raw = Vec::with_capacity(enc.ids.len() * 4);
    for id in &enc.ids {
        raw.extend_from_slice(&id.to_le_bytes());
    }
    let id_table = enc.table(&raw)?;

    let mut xattr_table = u64::MAX;
    if !enc.xattr_ids.is_empty() {
        let kv_start = enc.pos;
        let bytes = std::mem::take(&mut enc.kv.out);
        enc.write(&bytes)?;
        let mut raw = Vec::with_capacity(enc.xattr_ids.len() * 16);
        for &(r, count, size) in &enc.xattr_ids {
            raw.extend_from_slice(&r.to_le_bytes());
            raw.extend_from_slice(&count.to_le_bytes());
            raw.extend_from_slice(&size.to_le_bytes());
        }
        let blocks = enc.table_blocks(&raw)?;
        xattr_table = enc.pos;
        let mut head = Vec::with_capacity(16);
        head.extend_from_slice(&kv_start.to_le_bytes());
        head.extend_from_slice(&u32_of(enc.xattr_ids.len() as u64)?.to_le_bytes());
        head.extend_from_slice(&0u32.to_le_bytes());
        enc.write(&head)?;
        enc.pointers(&blocks)?;
    }
    let used = enc.pos;
    let end = used.div_ceil(4096) * 4096;
    enc.write(&vec![
        0u8;
        usize::try_from(end - used).map_err(|_| too_big())?
    ])?;

    let mut flags = 0u16;
    if enc.frags.is_empty() {
        flags |= Flags::NO_FRAGMENTS;
    }
    if options.exportable {
        flags |= Flags::EXPORTABLE;
    }
    if xattr_table == u64::MAX {
        flags |= Flags::NO_XATTRS;
    }
    if opts_len > 0 {
        flags |= Flags::COMPRESSOR_OPTIONS;
    }
    let frag_count = u32_of(enc.frags.len() as u64)?;
    let mut sb = Vec::with_capacity(96);
    sb.extend_from_slice(&0x7371_7368u32.to_le_bytes());
    sb.extend_from_slice(&inode_count.to_le_bytes());
    sb.extend_from_slice(&options.mod_time.to_le_bytes());
    sb.extend_from_slice(&options.block_size.to_le_bytes());
    sb.extend_from_slice(&frag_count.to_le_bytes());
    sb.extend_from_slice(&comp.id().to_le_bytes());
    sb.extend_from_slice(
        &u16::try_from(options.block_size.trailing_zeros())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    sb.extend_from_slice(&flags.to_le_bytes());
    sb.extend_from_slice(&id_count.to_le_bytes());
    sb.extend_from_slice(&4u16.to_le_bytes());
    sb.extend_from_slice(&0u16.to_le_bytes());
    sb.extend_from_slice(&root_done.iref.to_le_bytes());
    for v in [
        used,
        id_table,
        xattr_table,
        inode_table,
        dir_table,
        frag_table,
        export_table,
    ] {
        sb.extend_from_slice(&v.to_le_bytes());
    }
    enc.out.seek(SeekFrom::Start(0)).map_err(io)?;
    enc.out.write_all(&sb).map_err(io)?;
    if opts_len > 0 {
        let n = u16::try_from(options.compressor_options.len()).map_err(|_| too_big())?;
        enc.out
            .write_all(&(META_STORED | n).to_le_bytes())
            .map_err(io)?;
        enc.out.write_all(&options.compressor_options).map_err(io)?;
    }
    enc.out.flush().map_err(io)?;
    Ok(())
}
