# atlas-squashfs

Read SquashFS 4 images in pure Rust, with no driver, no mounting and no `unsafe`. Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family: the image opens as an `atlas-fs-core` `FileSystem`, so a file explorer can list and read it like any other volume.

## Quick start

```rust,no_run
use std::sync::Arc;
use atlas_fs_core::fs::{FileSystem, Stream};
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open("rootfs.squashfs".as_ref())?);
let fs = atlas_squashfs::mount(source)?;
let node = fs.lookup(fs.root(), "etc")?.expect("a folder called etc");
println!("{:?} with {}", fs.metadata(node)?.owner, fs.compressor().name());
# Ok::<(), atlas_fs_core::error::Error>(())
```

## Features

| Area | Supported |
|---|---|
| Compressors | gzip, lzma, lzo, xz (with the BCJ filters), lz4 and zstd, as the superblock says |
| Layout | any data block size from 4 KiB to 1 MiB, fragments (packed file tails), sparse blocks, the compressor options block (kept as stored: `compressor_options`), the export table (`node_by_number`) |
| Entries | folders, files, symbolic links, devices, pipes and sockets (basic and extended inodes); mode, user and group through the id table, modification time |
| Extended attributes | `user.`, `trusted.` and `security.` names, values kept in line or out of line |
| Checks | every offset, length and count is validated; metadata blocks are bounded to 8 KiB; block lengths must fit the block size; decoders are given a size cap and a memory limit |

Not supported (reported as an unsupported-feature error): SquashFS versions before 4.0 and images whose compressor options block is compressed.

A hostile image can name a folder as its own child: a program that walks the whole tree needs its own depth or visited-set bound.

Licence: MIT OR Apache-2.0.

## Install

```toml
[dependencies]
atlas-squashfs = "26.1.1-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

