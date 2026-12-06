// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! Opens arbitrary bytes as a SquashFS image and reads what is reachable.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    atlas_squashfs::testkit::fuzz_open(data);
});
