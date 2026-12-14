// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Decompression of one block with the image's compressor.

use std::io::{Cursor, Read};

use atlas_fs_core::error::{CorruptKind, Location, Result};

use crate::format::{Compressor, corrupt};

/// The most memory a decoder may ask for (a hostile header names any dictionary size), in KiB.
const MEM_LIMIT_KB: u32 = 1 << 16;

fn bad(at: u64, why: &'static str) -> atlas_fs_core::error::Error {
    corrupt(Location::Byte(at), CorruptKind::Other(why))
}

fn read_capped<R: Read>(mut r: R, cap: usize, at: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    r.by_ref()
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|_| bad(at, "block does not decompress"))?;
    if out.len() > cap {
        return Err(bad(at, "block expands past its size"));
    }
    Ok(out)
}

/// Decompresses `raw` (a whole block) with `comp`; the result is at most `cap`
/// bytes. `at` is only the position quoted in an error.
pub(crate) fn decompress(comp: Compressor, raw: &[u8], cap: usize, at: u64) -> Result<Vec<u8>> {
    match comp {
        Compressor::Gzip => miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, cap)
            .map_err(|_| bad(at, "block does not decompress (gzip)")),
        Compressor::Zstd => zstd::bulk::decompress(raw, cap)
            .map_err(|_| bad(at, "block does not decompress (zstd)")),
        Compressor::Lz4 => {
            // A raw block: the decoder is told the size it must produce at most.
            let out = lz4_flex::block::decompress(raw, cap)
                .map_err(|_| bad(at, "block does not decompress (lz4)"))?;
            if out.len() > cap {
                return Err(bad(at, "block expands past its size"));
            }
            Ok(out)
        }
        Compressor::Lzo => lzokay_native::decompress_all_bounded(raw, cap)
            .map_err(|_| bad(at, "block does not decompress (lzo)")),
        Compressor::Xz => {
            let r = lzma_rust2::XzReader::new_mem_limit(Cursor::new(raw), false, MEM_LIMIT_KB);
            read_capped(r, cap, at)
        }
        Compressor::Lzma => {
            let r = lzma_rust2::LzmaReader::new_mem_limit(Cursor::new(raw), MEM_LIMIT_KB, None)
                .map_err(|_| bad(at, "block does not decompress (lzma header)"))?;
            read_capped(r, cap, at)
        }
    }
}

/// How hard to compress, from the image's compressor options block where it
/// has one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Effort {
    /// gzip 1 to 9, zstd 1 to 19.
    pub level: u32,
    /// The dictionary an xz or lzma stream may use (the decoder's limit).
    pub dict: u32,
}

impl Effort {
    /// The effort the stored options ask for, within what is quick.
    pub(crate) fn of(comp: Compressor, options: &[u8], block_size: u32) -> Self {
        let word = |at: usize| {
            options
                .get(at..at.saturating_add(4))
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_le_bytes)
        };
        let (level, dict) = match comp {
            Compressor::Gzip => (word(0).unwrap_or(9).clamp(1, 9), block_size),
            Compressor::Zstd => (word(0).unwrap_or(3).clamp(1, 19), block_size),
            Compressor::Xz | Compressor::Lzma => (6, word(0).unwrap_or(block_size)),
            Compressor::Lz4 | Compressor::Lzo => (0, block_size),
        };
        // xz and lzma must not use a dictionary larger than the decoder was told.
        Self {
            level,
            dict: dict.clamp(4096, 1 << 26).min(block_size.max(4096)),
        }
    }
}

/// Compresses one block; `None` when the compressor fails, and the caller
/// stores the block.
pub(crate) fn compress(comp: Compressor, data: &[u8], effort: Effort) -> Option<Vec<u8>> {
    use std::io::Write;
    match comp {
        Compressor::Gzip => Some(miniz_oxide::deflate::compress_to_vec_zlib(
            data,
            u8::try_from(effort.level).unwrap_or(9),
        )),
        Compressor::Zstd => zstd::bulk::compress(data, i32::try_from(effort.level).ok()?).ok(),
        Compressor::Lz4 => Some(lz4_flex::block::compress(data)),
        Compressor::Lzo => lzokay_native::compress(data).ok(),
        Compressor::Xz => {
            let mut options = lzma_rust2::XzOptions::with_preset(effort.level);
            options.lzma_options.dict_size = effort.dict;
            let mut w = lzma_rust2::XzWriter::new(Vec::new(), options).ok()?;
            w.write_all(data).ok()?;
            w.finish().ok()
        }
        Compressor::Lzma => {
            let mut options = lzma_rust2::LzmaOptions::with_preset(effort.level);
            options.dict_size = effort.dict;
            let mut w = lzma_rust2::LzmaWriter::new_use_header(
                Vec::new(),
                &options,
                Some(u64::try_from(data.len()).ok()?),
            )
            .ok()?;
            w.write_all(data).ok()?;
            w.finish().ok()
        }
    }
}
