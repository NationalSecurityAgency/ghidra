//! ProgramDB L0 storage layer.
//!
//! * [`gbf`] — Ghidra `.gbf` V1 block-file format codec
//!   (mirrors `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java`).
//! * [`bfile`] — native buffer-file handle over [`gbf`] (`LocalBufferFile`).
//! * [`bmgr`] — native buffer-manager kernel (`BufferMgr`), L0 step 4 / S1.
//! * [`ffi_bfile`] / [`ffi_bmgr`] — the `gn_bfile_*` / `gn_bmgr_*` C ABI.
//! * [`ffi_chained`] — the `gn_chained_*` C ABI (C1, M1: `ChainedBuffer` proxy
//!   surface over [`chained`]).
//! * [`ffi_version`] — the `gn_version_handler_*` C ABI (read-only `.ver.N.gbf`).
//! * [`ffi_table`] — the `gn_table_*` C ABI (long-key tables, design §7).
//! * [`native_reader`] — JVM-free table reading for slice evidence (`dbdump`).
//! * [`btree`] — persistent long-key B+ tree engine; [`table`] selects it by
//!   default and retains the memory engine only for ABI/FFM contract tests.
//! * [`events`] — the per-manager row-level event queue (G6, A13): `seq` is
//!   assigned at the production point, `visible` is the `eventsEnabled`
//!   snapshot, and the queue is attached to the `gn_handle bm` that G2
//!   transactions use.
//! * [`ffi_events`] — the `gn_event_*` C ABI over [`events`] (append-only).
//! * [`row_codec_memory`] — V3 memory block/sub-block row codec and helpers
//!   (T1 LS-1 U1, append-only).
//! * [`mem_addr_index`] — A03 address -> block resolution, addrSet snapshot and
//!   cache invalidation (T1 LS-1 U2, append-only).
//! * [`mem_mapped`] — A11 mapped-semantics sink: byte/bit scheme codec,
//!   forward/reverse offset mapping and the `gn_mem_mapped_*` ABI (T1 LS-1
//!   C5a, append-only).

pub mod address_map;
pub mod bfile;
pub mod bmgr;
pub mod btree;
pub mod chained;
pub mod changemap;
pub mod code;
pub mod events;
pub mod ffi_address_map;
pub mod ffi_bfile;
pub mod ffi_bmgr;
pub mod ffi_chained;
pub mod ffi_changemap;
pub mod ffi_code;
pub mod ffi_events;
pub mod ffi_mem;
pub mod ffi_recovery;
pub mod ffi_table;
pub mod ffi_version;
pub mod gbf;
pub mod intint;
pub mod mem;
pub mod mem_addr_index;
pub mod mem_mapped;
pub mod mem_struct;
pub mod native_reader;
pub mod recovery;
pub mod row_codec_memory;
pub mod table;
pub mod version_file;
