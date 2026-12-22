# keepass 0.17.0 (patched copy)

Upstream: https://crates.io/crates/keepass/0.17.0 (MIT, see `LICENSE`).

Changes, all marked `LockAlperen patch` in the code:

1. **Gzip bomb, `src/compression.rs`.** Upstream reads a whole gzip stream into
   memory, so a small KDBX file with the right password could inflate to
   gigabytes and crash the app. `GZipCompression::decompress` now draws from a
   budget of `MAX_DECOMPRESSED` (384 MiB) that is shared by **every** stream
   of one parse: the XML body and each compressed binary
   (`<Binary Compressed="True">` in the XML `Meta`, possible in KDBX 3 and in
   a crafted KDBX 4). A per-stream bound alone let many small compressed
   attachments add up. The budget is reset at the start of
   `Database::parse` / `Database::get_xml` (`src/db/open.rs`).
2. **KDBX 3 header, `src/format/kdbx3.rs`.** Upstream reads the compression,
   transform-rounds and inner-stream fields with `byteorder`, which panics on
   a shorter field. They must now have exactly 4, 8 and 4 bytes. (The
   importer checks the whole header itself before the crate sees the file;
   this is defence in depth.)

The bound covers the importer's own limits (64 MiB file, 256 MiB of
attachments in total).

When upgrading keepass: check whether upstream fixed these; if not, copy the
new version here and apply the same changes. Tests:
`cargo test -p keepass --features save_kdbx4 lockalperen` in this folder and
`import::kdbx3_tests` in the app.

`cargo audit` does not see this crate (it is a path dependency): check new
keepass advisories by hand.
