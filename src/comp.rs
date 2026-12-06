// SPDX-License-Identifier: GPL-3.0-or-later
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
