// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Read SquashFS 4 images.
//!
//! SquashFS is the compressed read-only filesystem of Linux live systems,
//! firmware and containers: a 96-byte superblock, metadata blocks of up to
//! 8 KiB holding the inode and directory tables, data in blocks of 4 KiB to
//! 1 MiB with small file tails packed into shared fragments, and tables for
//! owner ids, fragments, exports and extended attributes. This crate reads all
//! six compressors (gzip, lzma, lzo, xz, lz4 and zstd).
//!
//! Every length, offset and count read from the image is validated before use;
//! the readers return errors and never panic.

#![forbid(unsafe_code)]
#![warn(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
#![cfg_attr(
    test,
    allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

pub mod build;
mod comp;
mod format;
mod read;
#[cfg(any(test, feature = "test-util"))]
pub mod testkit;
#[cfg(test)]
mod tests;

pub use format::{Compressor, Flags, MAX_BLOCK, MIN_BLOCK};
pub use read::{RawFile, Squashfs, mount};
