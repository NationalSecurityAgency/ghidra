//! ProgramDB L0 storage layer.
//!
//! * [`gbf`] — Ghidra `.gbf` V1 block-file format codec
//!   (mirrors `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java`).
//! * [`bfile`] — native buffer-file handle over [`gbf`] (`LocalBufferFile`).
//! * [`bmgr`] — native buffer-manager kernel (`BufferMgr`), L0 step 4 / S1.
//! * [`ffi_bfile`] / [`ffi_bmgr`] — the `gn_bfile_*` / `gn_bmgr_*` C ABI.
//! * [`ffi_version`] — the `gn_version_handler_*` C ABI (read-only `.ver.N.gbf`).

pub mod bfile;
pub mod bmgr;
pub mod chained;
pub mod changemap;
pub mod ffi_bfile;
pub mod ffi_bmgr;
pub mod ffi_changemap;
pub mod ffi_recovery;
pub mod ffi_version;
pub mod gbf;
pub mod intint;
pub mod recovery;
pub mod version_file;
