# Changelog

## 26.1.1-a

- Licence: MIT OR Apache-2.0 (was GPL-3.0-or-later). The version moves to 26.1.1-a so the new licence is on crates.io; earlier releases keep theirs.

## 26.1.0-a

First release: SquashFS of Disk Atlas as its own crate.

- Reads SquashFS 4.0 with all six compressors, fragments, sparse blocks, extended inodes, the id, export and xattr tables, and keeps the compressor options block.
