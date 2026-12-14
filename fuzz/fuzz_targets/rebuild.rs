// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Opens arbitrary bytes as a SquashFS image, encodes its tree again and
//! checks that the new image reads the same.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    atlas_squashfs::testkit::fuzz_rebuild(data);
});
