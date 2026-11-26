//! ProgramDB L0 storage layer — pure codecs over byte slices.
//!
//! This module tree contains NO file I/O and NO FFI exports: every function is
//! a pure transformation over `&[u8]` / `Vec<u8>` so it can be unit-tested
//! exhaustively (gate G0: no panic on malformed input) and reused by the
//! file-handle layer (`bfile`, next slice) and the eventual FFI layer.
//!
//! * [`gbf`] — Ghidra `.gbf` V1 block-file format codec
//!   (mirrors `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java`).

pub mod bfile;
pub mod ffi_bfile;
pub mod gbf;