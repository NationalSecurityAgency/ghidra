//! `gn_mem_*` C ABI — LS-1 mem M1: the memory-block image mirror.
//!
//! `MemoryBlockDB` splits one block into an ordered run of sub-blocks, each
//! living at a within-block offset over its own chain ([`super::mem`]). At open
//! time — and after every structural change — Java pushes that image down here,
//! so the read path can resolve `(block, offset, len)` to `(chain, chain_offset,
//! len)` segments without Java ever walking the sub-block table again. This
//! module carries the image in, serves reads out of it ([`gn_mem_get_into`]), and
//! reports the `FileBytes` bytes it served ([`gn_mem_file_bytes_hits`]).
//!
//! # Handles
//!
//! The handle is the **full** `gn_bmgr` handle, `bm: u64` — the same argument
//! [`gn_chained_open`] takes, not a projection of it. Nothing here decomposes it:
//! validity is decided by the existing buffer-manager handle table through
//! `with_bm`, which refuses an unknown slot or a stale generation with
//! `GN_E_BAD_HANDLE`, a closed manager with `GN_E_CLOSED`, and a disposed one
//! (the tombstone left by `gn_bmgr_close`) with `GN_E_BAD_HANDLE` again
//! (`ffi_bmgr::lookup_cell`, `with_bm`). Every one of those refusals is this
//! module's `-1`, so the mem ABI never has to know how a handle is encoded and a
//! future change to the encoding cannot silently address the wrong manager.
//!
//! # Storage
//!
//! One [`MemStore`] per manager handle: the block images keyed by block id, plus
//! the `FileBytes` hit counter Task 3 publishes. The images live here rather than
//! in [`super::bmgr::Bm`] because the manager kernel is frozen for this milestone
//! (and must not learn about `MemoryBlockDB`'s layout), so the store is anchored
//! to the manager only through the handle it arrived on.
//!
//! The registry is keyed by the whole `u64` handle, and keys are never reused
//! because slots are not: `insert_bm` hands out `table.next_index` and increments
//! it monotonically (`ffi_bmgr.rs:180-199`), so a closed or disposed manager's
//! slot is never given to another manager. The generation half is the constant
//! `1` today (`ffi_bmgr.rs:184`), so key uniqueness rests on the slot alone;
//! **if slot reuse is ever introduced, the generation must start incrementing in
//! the same change**, otherwise two managers would share one store. Because
//! nothing is reclaimed, a store outlives its manager: the registry grows for the
//! life of the process, linearly in the number of `gn_bmgr_open` calls and, per
//! open, in the number of sub-blocks of the whole database
//! (`O(opens × sub-blocks)`). M1 accepts that growth because it is not a
//! cross-talk hazard — no key is ever reused, so a dead entry can only be garbage
//! that no later call can reach.
//!
//! # Chain ownership
//!
//! `Bm::with_chained` does **not** open a chain: it removes an entry from the
//! manager's handle table and fails with `IllegalState("Chained buffer not
//! open")` when there is none (`bmgr.rs:946-964`). A read therefore cannot rely
//! on the Java `ChainedBuffer` having opened its own handle first, so this store
//! owns what it is given (R14). On `attach`/`reload` it takes exactly one owner
//! reference per distinct chain id of the image — `Buffer` and `FileBytes` both
//! read through a chain the image names, so both are collected — `Bm::chained_ref`
//! (`bmgr.rs:863`) when a live handle already exists, otherwise
//! `ChainedBuffer::open` plus `Bm::chained_register` (`bmgr.rs:829`, which starts
//! the handle at `refs = 1`) — and records those ids in [`MemStore::owned`], so
//! `detach` and `reload` can drop exactly the references they took through
//! `Bm::chained_close` (`bmgr.rs:986`, idempotent). A chain it cannot open is
//! recorded in [`MemStore::unavailable`] instead: the image stays attached (Java
//! can still serve those bytes on its own path) but a read that would need that
//! chain is refused with `-13` before it writes, which makes the failure
//! deterministic instead of a mid-copy surprise (R15).
//!
//! Disposing the manager needs no hook here: the handle table lives in the `Bm`
//! and every chain registered in it dies with the manager, so the references
//! this store took go away with the rest. The only thing left behind is the
//! [`MemStore`] itself, which is unreachable garbage for the reason above.
//!
//! # Reads
//!
//! [`gn_mem_get_into`] is one call for a whole block-relative range: resolve it
//! into spans ([`BlockImage::resolve`]), decide whether every span can be served,
//! then copy span by span straight into the caller's buffer (no intermediate
//! `Vec<u8>` — the point of the slice is that the batch read costs one copy, the
//! same as Java's `ChainedBuffer` loop).
//!
//! * The block end clamps silently, like `MemoryBlockDB`'s `Math.min` (design D6):
//!   `offset >= block_len` writes nothing and returns `0`, and a request that
//!   overruns the end returns the tail length. Nothing here throws
//!   `IndexOutOfBoundsException`; Java synthesizes it from the short count when
//!   its own API promises one (R3).
//! * A `FileBytes` sub-block is served (ABI v1.1): its segment is copied from
//!   the layer's `originalBuffers[layer]` chain at `chain_base + within-block
//!   offset`, and the bytes produced that way are added to
//!   [`MemStore::file_bytes_hits`] (design D4: the counter is the only way "we
//!   think we covered it" stops being an assumption). A range that runs over two
//!   layers arrives as two segments with their own `chain_base`, so the read
//!   crosses them without knowing that layers exist.
//! * A read whose span set touches a mapped sub-block with **no
//!   registration** writes **nothing** and returns `-12` (R9, OQ-9①), without
//!   being counted, since mapped spans are not `FileBytes`. Since C5c a
//!   *registered* mapped span is served through its record (source read
//!   recurses into the source block's own plan); the `-12` gate is decided
//!   after the `FileBytes` accounting, so a request that touches both is
//!   counted for what it would have served and then refused whole.
//! * A read that needs a chain this store could not open when the image
//!   arrived ([`MemStore::unavailable`], R15) is `-13` and writes nothing: the
//!   bytes are this block's, native just cannot reach them right now, and a
//!   deterministic refusal is worth more than a mid-copy surprise.
//! * `-1`, `-2` and `-12` are all decided before the first byte moves, so none of
//!   those codes can come back with a half-written destination. `-13` is the one
//!   code that can: a chain that was openable when the image arrived may die
//!   before the copy reaches its span, and that is discovered span by span. The
//!   Java side treats `out` as undefined for `-13` and re-reads the range; the
//!   alternative (opening every chain before every call) would cost a second open
//!   per span and still not close the window, because the chain can die right
//!   after the check as well.
//! * Argument errors are decided before the clamp, so the `0` that
//!   `offset >= block_len` returns only happens once the arguments are legal — an
//!   unattached block id is `-2` even when the offset is past the block end.
//!
//! `out` must be 8-byte aligned (`align_of::<u64>()`) when `len > 0`: the count is
//! an `i64` and the destination the Java side passes is an `Arena` segment, so the
//! alignment is already there, and checking it turns a silently slow or UB-adjacent
//! copy into `-2`. Chain offsets are `i32` in both layers (R10): a span whose
//! `chain_offset` does not fit cannot be served by any `ChainedBuffer`, so it is
//! `-12` — the bytes are this block's, this path just cannot reach them — not a
//! truncated read and not a bad argument. That check runs after the `FileBytes`
//! accounting on purpose: otherwise a read of a block above 2 GiB would lose its
//! coverage count.
//!
//! There is a deliberate window between the two locks: [`check_handle`] releases
//! the manager (`with_bm`'s per-handle mutex) before [`stores`] is taken, so a
//! concurrent `gn_bmgr_close` can land in between and the image is then stored
//! under a handle that is already dead. That is harmless by construction — the
//! entry becomes unreachable garbage (see above) and can never serve a read for a
//! different manager — and it is why the "validate first, then store" order is
//! kept instead of holding both locks at once.
//!
//! # Error codes
//!
//! `0` success, `-1` invalid handle, `-2` illegal argument, `-12` the requested
//! bytes are not served by this path (a mapped sub-block, or a segment deeper
//! than `i32` can address), `-13` this manager cannot serve them right now (it is
//! closed, or the chain is not openable or died after the image arrived).
//! Postcondition: `-1`, `-2` and `-12` never touch the destination; `-13` may
//! leave a written prefix, so the Java side must treat `dst` as undefined for it
//! (R13).
//!
//! The handle is checked **first**, so a bad handle is never reported as a bad
//! argument. A Rust panic (which must not cross the boundary) still maps to the
//! crate-wide `GN_E_INTERNAL` (-101) through `ffi_body!`; that is the only other
//! code the lifecycle entry points can return. [`gn_mem_get_into`] returns a byte
//! count instead of `0`, and widens that same -101 into the count's `i64`.
//!
//! These codes are a namespace of their own and they collide by value with the
//! crate-wide table: `-1` is also `GN_E_IO`, `-2` is also `GN_E_EOF` and `-12` is
//! also `GN_E_NO_SUCH_ELEMENT` (`ffi_bmgr.rs:27-31`). The Java shell therefore
//! has to translate per entry point (`gn_mem_*` → "bad handle" / "bad argument" /
//! "not in this block" / "native cannot serve it right now") and must **not** run
//! `gn_last_error` through the generic `GN_E_IO` / `GN_E_EOF` description
//! mapping, which would report a stale manager as an I/O failure. `-13` happens
//! to be unused by the crate-wide table today, which is a convenience, not a
//! contract: the shell still translates by entry point. That is also why no crate
//! error code may leak out of this module: a chain that cannot serve its span is
//! reported as `-13`, never as the kernel's `GN_E_ILLEGAL_STATE`.

//!
//! An empty image (`count == 0`) is legal and describes a zero-length block,
//! which is what `MemoryBlockDB` creates for a block whose sub-block list is
//! empty; `subs` is ignored entirely in that case, so a non-NULL array with
//! `count == 0` is accepted and nothing is read. A `count > 0` with a NULL array,
//! an unparseable `kind`, or a layout [`BlockImage::new`] rejects (hole, overlap,
//! non-positive `byte_len`, first offset not 0) is `-2`. Three further arguments
//! are rejected as `-2` because this ABI cannot read them safely: a negative
//! `count` (only `0` is the legal empty image), a `count` above [`MAX_SUBS`]
//! (checked before the array is touched, so a corrupt count can never make this
//! module read past the caller's buffer), and an array address that is not a
//! multiple of [`GnMemSub`]'s alignment.

use std::collections::{BTreeSet, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::sync::{LazyLock, Mutex, MutexGuard};

use super::address_map;
use super::chained::ChainedBuffer;
use super::events::{
    encode_mem_address, GnMemEventDetail, GN_EVENT_NO_KEY, GN_EV_MEM_BYTES_CHANGED,
};
use super::ffi_bmgr::{ffi_body, with_bm};
use super::mem::{BlockImage, Span, SubBlock, SubKind};
use super::mem_mapped::{validate_record, GnMemMappedSub};
use super::table::{self, Bounds, Direction};
// `ffi_body!` expands to `catch_unwind` / `AssertUnwindSafe` / `set_err` /
// `GN_E_INTERNAL` at the *call* site, so this module names them itself.
use crate::{set_err, GN_E_INTERNAL, GN_OK};

/// The handle does not resolve to a live buffer manager.
const GN_MEM_BAD_HANDLE: i32 = -1;
/// An argument is illegal: bad count/pointer pair, unknown `kind`, bad layout.
const GN_MEM_ILLEGAL_ARG: i32 = -2;
/// The bytes are not served by this path: they live in a mapped sub-block, or in
/// a segment whose position is deeper than a `ChainedBuffer` offset can address
/// (R9, R10). Never written, and never counted as a coverage hit for mapped
/// spans.
///
/// Deliberately not `-3..-8`: those values are `GN_E_CLOSED`,
/// `GN_E_ILLEGAL_ARG`, `GN_E_NO_SUCH_ELEMENT`, `GN_E_CANCELLED`,
/// `GN_E_ILLEGAL_STATE` and `GN_E_FILE_NOT_FOUND` in the crate-wide table, and
/// the mem ABI's Java shell must not have to tell two meanings of `-5` apart.
const GN_MEM_NOT_IN_BLOCK: i32 = -12;
/// This manager cannot serve the request right now: it is closed, or a chain the
/// image names (`Buffer` or `FileBytes`) is not openable or has died since the
/// image arrived (R13).
///
/// Distinct from `-12` on purpose. `-12` means "this path does not serve those
/// bytes", which is a statement about the block and never writes; `-13` means
/// "they are this block's bytes but native cannot reach them at the moment",
/// which can only be discovered span by span and therefore may leave a written
/// prefix. Java re-reads the range on its own path for both, but it must not
/// report the second one as a mapped coverage hole — that would hide a real
/// "native is not serving what it should" failure inside the metric that is
/// supposed to prove the opposite.
const GN_MEM_UNAVAILABLE: i32 = -13;

/// Alignment the destination buffer must have for [`gn_mem_get_into`].
///
/// The ABI hands back an `i64` count and copies in machine words, and the Java
/// side passes an `Arena`-allocated segment (maximally aligned by construction),
/// so this rejects only a caller that spliced the destination out of something
/// else — the case where a torn or shifting pointer would go unnoticed.
const OUT_ALIGN: usize = std::mem::align_of::<u64>();

/// Upper bound on the sub-block count one block may push down (1 Mi entries, far
/// above any real block: the largest Java block is a few GB, i.e. at most a
/// handful of 4 GiB-sized spans). Checked before the array is read, so a corrupt
/// or hostile `count` cannot walk past the caller's buffer.
const MAX_SUBS: usize = 1 << 20;

/// One sub-block as it crosses the ABI, laid out for a Java `Arena`-allocated
/// array of structs (`#[repr(C)]`: size 32, align 8, `kind` at 0, `chain_id` at
/// 4, `byte_len` at 8, `block_offset` at 16 and `chain_base` at 24).
///
/// Every member sits at its natural offset, so the struct has no implicit
/// padding for the Java side to guess at — the ABI v1.1 (`0x00010001`) bump
/// widened `kind` from a `u8` plus three hand-written `pad` bytes to a `u32`,
/// which keeps `chain_id` at 4 without a pad field, and appended `chain_base`.
/// `byte_len` stays an `i64`: narrowing it to the `u32` the widening sketch
/// listed would cap one sub-block at 4 GiB and either truncate or refuse a
/// larger block's span, a semantic change this bump does not need.
///
/// `kind` is the persisted `V3_SUB_TYPE_COL` value — `0 = BitMapped`,
/// `1 = ByteMapped`, `2 = Buffer`, `3 = Uninitialized`, `4 = FileBytes`
/// (`MemoryMapDBAdapterV3.java:54-58`), the same order as [`SubKind`]'s
/// discriminants. A value outside `0..=4` is refused by the decoder instead of
/// being truncated to a byte first.
///
/// `chain_base` is where this sub-block's window starts inside the chain it
/// names: `0` for a `Buffer` or `Uninitialized` sub-block, the `fileBytesOffset`
/// for a `FileBytes` segment (Java cuts a range that spans layers into one
/// segment per layer, and each segment restarts at its own offset), and the
/// mapped block's own offset for the mapped kinds. [`BlockImage::resolve`]
/// re-bases every span onto it, so a reader only ever sees
/// `chain_offset = chain_base + (block offset - block_offset)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemSub {
    pub kind: u32,
    pub chain_id: i32,
    pub byte_len: i64,
    pub block_offset: u64,
    pub chain_base: u64,
}

/// One `FileBytes` layer as it crosses the ABI (U5), laid out for a Java
/// `Arena`-allocated array of structs (`#[repr(C)]`: size 24, align 8, `layer`
/// at 0, `original_chain_id` at 4, `layered_chain_id` at 8, `layer_size` at 16 —
/// the four bytes at 12..16 are implicit padding, never read, and what the Java
/// side zeroes along with the rest of its `Arena` segment).
///
/// `original_chain_id` is the id the block image names for that layer's segments
/// (the chain the read path serves from, and the one a layered write must never
/// touch); `layered_chain_id` is the chain a write goes to; `layer_size` is the
/// layer length — the length of both chains, and the window a segment's
/// `chain_base + len` must fit inside (Java `FileBytes` layers are all equal to
/// `buffers[0].length()`, `FileBytesAdapterV0.java:153-159`).
///
/// The records are **mirror state**, not image state: they are pushed after
/// [`gn_mem_attach`] and dropped by a replace/detach of the image. A block whose
/// shell has not pushed them keeps refusing `FileBytes` writes with `-12`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemFileBytesChain {
    pub layer: i32,
    pub original_chain_id: i32,
    pub layered_chain_id: i32,
    pub layer_size: i64,
}

/// Upper bound on the layer records one block may carry: 65536 layers, far
/// above the handful a program database has, checked before the array is read so
/// a corrupt `count` cannot walk past the caller's buffer.
const MAX_FILE_BYTES_LAYERS: usize = 1 << 16;

/// The block images one manager handle carries.
///
/// `images` is keyed by Java's block id (`MemoryBlockDB` id); [`gn_mem_attach`]
/// and [`gn_mem_reload`] replace an existing entry rather than accumulating one.
/// `file_bytes_hits` counts the bytes that fell on a `FileBytes` sub-block; only
/// the read path (Task 3) touches it, and it is per handle because the Java
/// counter `memFileBytesHits` is per program database.
///
/// `owned` and `unavailable` are the chain bookkeeping from R14/R15, also keyed
/// by block id so a `detach`/`reload` can give back exactly what that block's
/// image took: `owned` is the set of chain ids (`Buffer` and `FileBytes` alike)
/// this store holds one owner reference for, `unavailable` the set it could not
/// open. Both are empty for most blocks — only images that name a chain acquire
/// anything, and a store whose chains are all openable carries no `unavailable`
/// entry at all.
/// Kernel-side sources for the mirror metadata the Java shell no longer
/// pushes (C2h): the sub-block V3 table root, the `FileBytes` table root, an
/// address-map snapshot and the rank/space-id pairing that turns decoded
/// addresses into Java space ids.
///
/// The roots are read through the kernel's own table engine on the same
/// buffer manager. They are roots (not handles) so the read also works when
/// the Java shell is on its Java table backend; only the buffer manager has to
/// be the native one for the rows to be visible here.
#[derive(Debug, Clone)]
pub struct MemSources {
    pub subs_root: i32,
    pub file_bytes_root: i32,
    pub address_map: Option<super::address_map::Store>,
    pub space_ids: Vec<i32>,
    pub special_ids: [i32; 7],
}

#[derive(Debug, Default)]
pub struct MemStore {
    pub images: HashMap<i32, BlockImage>,
    pub file_bytes_hits: u64,
    pub owned: HashMap<i32, BTreeSet<i32>>,
    pub unavailable: HashMap<i32, BTreeSet<i32>>,
    /// Monotonic counter bumped by every mirror mutation (attach, reload,
    /// detach of an attached block, and the initialized-projection pushes
    /// below). The initialized-projection reader compares it across a
    /// count/fetch pair and retries when it moved, the same pattern the
    /// table engine's `view_epoch` uses for `gn_table_mod_count` (DA114).
    pub generation: u64,
    /// Per-block address facts for the initialized projection (DA123 route C):
    /// the space and base offset Java pushes with `gn_mem_set_block_addr`.
    pub block_addr: HashMap<i32, BlockAddrInfo>,
    /// Per-block opaque long-key ranges, one `(key_lo, key_hi)` pair per
    /// sub-block entry, aligned with the image's block-offset order. Java
    /// computes them with its single `AddressMapDB` implementation; the
    /// kernel only stores, sorts and compares them, never derives a key.
    /// Cleared whenever `put_image`/`detach` replaces or drops the image, so
    /// a block whose keys were not re-pushed is absent from the projection
    /// rather than served with stale ranges.
    pub span_keys: HashMap<i32, Vec<(i64, i64)>>,
    /// Per-block `FileBytes` chain records (U5): one entry per layer, in
    /// ascending layer order, pushed by the shell with
    /// [`gn_mem_set_file_bytes_chains`] after the image arrives. An entry pairs
    /// the layer's *original* chain (the one the image names and the read path
    /// shadows) with its *layered* chain (where a write lands) and the layer
    /// length both are validated against. Absent for any block whose shell has
    /// not pushed records: every `FileBytes` write there stays `-12` (R2), and a
    /// read stays served from the original chain alone.
    ///
    /// Cleared by `put_image` and `detach`, so a block whose image was replaced
    /// never writes through a record that described the old layout.
    pub file_bytes_chains: HashMap<i32, Vec<GnMemFileBytesChain>>,
    /// Per-block mapped sub-block registrations (T1 LS-1 C5a): the A11 mapped
    /// semantics the shell pushes with `gn_mem_mapped_register` after the
    /// image arrives, one record per mapped sub-block in the block's list.
    /// Mirror state like `file_bytes_chains`: cleared by `put_image` and
    /// `detach`, so a block whose image was replaced never resolves through a
    /// registration that described the old layout. This module only stores
    /// the records; `db::mem_mapped` owns the mapping arithmetic.
    pub mapped: HashMap<i32, Vec<crate::db::mem_mapped::GnMemMappedSub>>,
    /// Sources used to derive the mirror records at image commit time.
    /// `None` until the shell binds them; an unbound store keeps every
    /// pre-C2h refusal and never invents metadata.
    pub sources: Option<MemSources>,
    /// Per-block stamp of the current image, plus the counter that hands one
    /// out. A derivation runs outside the registry lock (it reads tables and
    /// opens chains), so it carries the stamp of the image it read and the
    /// apply step refuses to write records for an image that was replaced in
    /// the meantime.
    pub image_epoch: HashMap<i32, u64>,
    pub next_image_epoch: u64,
}

/// Address facts of one block for [`gn_mem_initialized_iter`]: which space
/// the block lives in, the space offset of its first byte, and its
/// permissions packed as `read=1 | write=2 | execute=4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockAddrInfo {
    pub space_id: u32,
    pub base_offset: i64,
    pub perm: u8,
}

/// The stores, one per live manager handle (keyed by the whole `u64` handle).
///
/// Process-wide, like the buffer-manager handle table: the Java side holds one
/// manager for the life of a program database and its block images must outlive
/// every individual call.
static STORES: LazyLock<Mutex<HashMap<u64, MemStore>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Take the store registry, recovering from a poisoned mutex (a panic in one
/// call must not brick the images of every other block).
pub(crate) fn stores() -> MutexGuard<'static, HashMap<u64, MemStore>> {
    STORES.lock().unwrap_or_else(|error| error.into_inner())
}

/* ------------------------------------------------------------------ *
 * Argument and handle validation
 * ------------------------------------------------------------------ */

/// `GN_MEM_ILLEGAL_ARG` with the reason published through `gn_last_error`.
fn illegal_arg(msg: &str) -> i32 {
    set_err(msg, GN_MEM_ILLEGAL_ARG);
    GN_MEM_ILLEGAL_ARG
}

/// `GN_MEM_BAD_HANDLE` with the reason published through `gn_last_error`.
fn bad_handle(bm: u64) -> i32 {
    set_err(
        &format!("invalid memory handle: {:#x}", bm),
        GN_MEM_BAD_HANDLE,
    );
    GN_MEM_BAD_HANDLE
}

/// `GN_MEM_NOT_IN_BLOCK` with the reason published through `gn_last_error`.
fn not_in_block(msg: &str) -> i32 {
    set_err(msg, GN_MEM_NOT_IN_BLOCK);
    GN_MEM_NOT_IN_BLOCK
}

/// `GN_MEM_UNAVAILABLE` with the reason published through `gn_last_error`.
fn unavailable(msg: &str) -> i32 {
    set_err(msg, GN_MEM_UNAVAILABLE);
    GN_MEM_UNAVAILABLE
}

/// `GN_MEM_UNAVAILABLE` for the case where the manager itself refused the call
/// (`with_bm` found it closed, disposed or busy).
///
/// The message says what happened to the manager, not what happened to a chain:
/// `with_bm` failing means no chain was even reached, and claiming otherwise
/// would send the Java side looking for a chain bug that does not exist.
fn manager_unavailable(bm: u64) -> i32 {
    unavailable(&format!(
        "buffer manager {:#x} is closed or unavailable to this call",
        bm
    ))
}

/// Check that `bm` still names a live buffer manager.
///
/// This is the `-1` gate and it runs before anything else in every entry point,
/// so the argument codes never mask a dead handle. The lookup is the one every
/// `gn_chained_*` entry point performs — `with_bm` → `lookup_cell`, which checks
/// the slot, the generation, the closed flag and the disposed tombstone — and its
/// refusal codes are collapsed into this ABI's single `-1`.
///
/// The store is deliberately not evicted here: it is keyed by the whole handle,
/// so a dead one can never be confused with a live one, and the only cost of
/// leaving it is the bounded per-open entry the module docs describe.
fn check_handle(bm: u64) -> Result<(), i32> {
    match with_bm(bm, |_| Ok(())) {
        Ok(()) => Ok(()),
        Err(_) => Err(bad_handle(bm)),
    }
}

/// Decode the caller's `GnMemSub` array into a validated [`BlockImage`].
///
/// `count == 0` is a legal empty image, and the only case in which `subs` may be
/// NULL; `count > 0` with a NULL or misaligned array is `-2`. Each `kind` is
/// decoded with [`SubKind::from_u8`] — the persisted value is the discriminant,
/// so there is exactly one encoding table in the crate and this module does not
/// carry a second, reverse copy of it. The layout invariants (start at 0,
/// contiguous, positive lengths) are [`BlockImage::new`]'s, and its refusal text
/// is published as this module's `-2` message.
///
/// # Safety
///
/// The caller must pass `count` readable `GnMemSub` values at `subs`, or a NULL
/// `subs` with `count == 0`; both are checked here before any read.
fn decode_image(subs: *const GnMemSub, count: i32) -> Result<BlockImage, i32> {
    if count < 0 {
        return Err(illegal_arg("negative sub-block count"));
    }
    let count = count as usize;
    if count > MAX_SUBS {
        // Bounded *before* the slice exists, so an absurd count is a refusal
        // rather than a walk past the caller's array.
        return Err(illegal_arg(&format!(
            "sub-block count {} exceeds the limit of {}",
            count, MAX_SUBS
        )));
    }
    if count == 0 {
        // Zero-length block: no entries to tile, which `BlockImage::new`
        // accepts as the empty image. `subs` is ignored here.
        return BlockImage::new(Vec::new()).map_err(|message| illegal_arg(&message));
    }
    if subs.is_null() {
        return Err(illegal_arg("null sub-block array"));
    }
    if subs as usize % std::mem::align_of::<GnMemSub>() != 0 {
        return Err(illegal_arg("misaligned sub-block array"));
    }
    // Safety: `subs` was checked non-NULL and aligned, and `count` is in
    // `1..=MAX_SUBS`, so the caller's contract is `count` initialised
    // `GnMemSub` values.
    let raw = unsafe { slice::from_raw_parts(subs, count) };
    let mut entries = Vec::with_capacity(raw.len());
    for (index, sub) in raw.iter().enumerate() {
        // The ABI carries `kind` as a `u32`; a value the persisted encoding does
        // not define is refused rather than narrowed to a byte and guessed at.
        let kind = match u8::try_from(sub.kind).ok().and_then(SubKind::from_u8) {
            Some(kind) => kind,
            None => {
                return Err(illegal_arg(&format!(
                    "sub-block {} has unknown kind {}",
                    index, sub.kind
                )))
            }
        };
        // `block_offset` and `chain_base` are `u64` on the wire and `i64` here;
        // a value past `i64::MAX` is an illegal argument, not a wrapped offset.
        let block_offset = match i64::try_from(sub.block_offset) {
            Ok(value) => value,
            Err(_) => {
                return Err(illegal_arg(&format!(
                    "sub-block {} has block offset {} beyond the i64 range",
                    index, sub.block_offset
                )))
            }
        };
        let chain_base = match i64::try_from(sub.chain_base) {
            Ok(value) => value,
            Err(_) => {
                return Err(illegal_arg(&format!(
                    "sub-block {} has chain base {} beyond the i64 range",
                    index, sub.chain_base
                )))
            }
        };
        entries.push(SubBlock {
            kind,
            chain_id: sub.chain_id,
            byte_len: sub.byte_len,
            block_offset,
            chain_base,
        });
    }
    BlockImage::new(entries).map_err(|message| illegal_arg(&message))
}

/// The distinct chain ids of `image`: the chains a read of that block may need
/// to open.
///
/// `Buffer`, `FileBytes` and `FileBytesLive` all read through a chain the
/// image names, so they are collected: a plain `FileBytes` segment's bytes
/// live in the layer's `originalBuffers[layer]` chain, and a live segment
/// (kind 6) names that same original chain even though its bytes come from
/// the layered chain found through the layer record. Keeping the original
/// chain opened is required both as the prefill source for a layered write
/// and to keep the chain alive; an image whose only spans are file-bytes
/// must still take its owner reference or the read would be `-13`.
/// `Uninitialized` names no chain, and the mapped kinds are never served by
/// this ABI, so neither contributes.
///
/// A set, because two sub-blocks may name the same chain and one owner reference
/// must cover both (`chained_ref` is per handle, not per use).
fn image_chain_ids(image: &BlockImage) -> BTreeSet<i32> {
    image
        .sub_blocks()
        .iter()
        .filter(|sub| {
            matches!(
                sub.kind,
                SubKind::Buffer | SubKind::FileBytes | SubKind::FileBytesLive
            )
        })
        .map(|sub| sub.chain_id)
        .collect()
}

/// Take one owner reference for every id in `ids`, opening the chain when the
/// manager has no live handle for it (R14).
///
/// Returns the ids this call now holds a reference for, and the ids it could not
/// open at all (R15). `Bm::chained_ref` is tried first: a live handle is shared
/// by adding one owner, which is exactly what a second Java `ChainedBuffer` over
/// one id does; otherwise the chain is rebuilt from its pages
/// (`ChainedBuffer::open`) and registered with `refs = 1`
/// (`Bm::chained_register`). A chain that cannot even be rebuilt is recorded as
/// unavailable rather than failing the attach: Java keeps serving that range on
/// its own path, and the read path reports `-13` if it is ever asked for it.
///
/// Runs inside `with_bm`, i.e. never while the store registry lock is held, so
/// the two locks are always taken in the same order (manager, then registry) and
/// cannot deadlock against the read path.
fn open_chains(bm: u64, ids: &BTreeSet<i32>) -> Result<(BTreeSet<i32>, BTreeSet<i32>), i32> {
    let mut owned = BTreeSet::new();
    let mut unavailable_ids = BTreeSet::new();
    let outcome = with_bm(bm, |m| {
        for id in ids {
            let acquired = if m.chained_ref(*id) {
                Ok(())
            } else {
                match ChainedBuffer::open(m, *id) {
                    Ok(chained) => m.chained_register(chained).map(|_| ()),
                    Err(error) => Err(error),
                }
            };
            match acquired {
                Ok(()) => {
                    owned.insert(*id);
                }
                Err(_) => {
                    unavailable_ids.insert(*id);
                }
            }
        }
        Ok(())
    });
    match outcome {
        Ok(()) => Ok((owned, unavailable_ids)),
        // `with_bm` refused: the manager is closed, disposed or gone. Nothing was
        // opened, so there is nothing to roll back.
        Err(_) => Err(manager_unavailable(bm)),
    }
}

/// Give back one owner reference for every id in `ids`
/// (`Bm::chained_close`, idempotent and a no-op for an already-dropped handle).
///
/// A manager that is itself unavailable needs no release: the handle table lives
/// in the `Bm`, so the chains and every reference to them die with it.
fn release_chains(bm: u64, ids: &BTreeSet<i32>) {
    if ids.is_empty() {
        return;
    }
    let _ = with_bm(bm, |m| {
        for id in ids {
            m.chained_close(*id);
        }
        Ok(())
    });
}

/* ------------------------------------------------------------------ *
 * C2h: kernel-derived mirror metadata (FileBytes layers + mapped subs)
 * ------------------------------------------------------------------ */

const NATIVE_KEY_LONG: u8 = 3;
const V3_SUB_SCHEMA: [u8; 6] = [3, 0, 3, 3, 2, 3];
const FILE_BYTES_SCHEMA: [u8; 5] = [4, 3, 3, 5, 5];

/// One V3 sub-block row, decoded from its 37-byte body.
#[derive(Clone, Copy, Debug)]
struct SubRowV3 {
    parent_id: i64,
    kind: u8,
    length: i64,
    start_offset: i64,
    data1: i32,
    data2: i64,
}

/// The `FileBytes` layer arrays of one FileBytes row.
#[derive(Clone, Debug, Default)]
struct FileBytesLayers {
    original: Vec<i32>,
    layered: Vec<i32>,
}

fn be_i32_at(bytes: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_be_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn be_i64_at(bytes: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_be_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn parse_sub_row_v3(body: &[u8]) -> Option<SubRowV3> {
    if body.len() != 37 {
        return None;
    }
    let kind = *body.get(8)?;
    Some(SubRowV3 {
        parent_id: be_i64_at(body, 0)?,
        kind,
        length: be_i64_at(body, 9)?,
        start_offset: be_i64_at(body, 17)?,
        data1: be_i32_at(body, 25)?,
        data2: be_i64_at(body, 29)?,
    })
}

fn skip_be_string(body: &[u8], at: usize) -> Option<usize> {
    let len = be_i32_at(body, at)?;
    if len < 0 {
        return Some(at + 4);
    }
    (at + 4)
        .checked_add(len as usize)
        .filter(|end| *end <= body.len())
}

/// Read a binary field: BE4 length (`-1` = NULL) followed by the bytes.
fn read_binary_field(body: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = be_i32_at(body, at)?;
    if len < 0 {
        return Some((&[], at + 4));
    }
    let start = at + 4;
    let end = start.checked_add(len as usize)?;
    Some((body.get(start..end)?, end))
}

/// Java `BinaryCodedField` holding an `int[]`: type byte 4, null flag byte
/// (`-1` when null), then BIG-ENDIAN ints. An empty or absent field is an
/// empty array; any other type/shape is not decodable here.
fn parse_binary_int_array(bytes: &[u8]) -> Option<Vec<i32>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() < 2 || bytes[0] != 4 {
        return None;
    }
    if (bytes[1] as i8) < 0 {
        return Some(Vec::new());
    }
    let payload = &bytes[2..];
    if payload.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(payload.len() / 4);
    for chunk in payload.chunks_exact(4) {
        out.push(i32::from_be_bytes(chunk.try_into().ok()?));
    }
    Some(out)
}

fn parse_file_bytes_row(body: &[u8]) -> Option<FileBytesLayers> {
    // String name, Long file offset, Long length, Binary original ids,
    // Binary layered ids.
    let after_name = skip_be_string(body, 0)?;
    let after_longs = after_name.checked_add(16)?;
    if after_longs > body.len() {
        return None;
    }
    let (original, next) = read_binary_field(body, after_longs)?;
    let (layered, _) = read_binary_field(body, next)?;
    Some(FileBytesLayers {
        original: parse_binary_int_array(original)?,
        layered: parse_binary_int_array(layered)?,
    })
}

fn read_i32_args(ptr: *const i32, len: i32, what: &str) -> Result<Vec<i32>, i32> {
    if len < 0 {
        return Err(illegal_arg(&format!("negative {what} length {len}")));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(illegal_arg(&format!("null {what} pointer")));
    }
    if ptr as usize % std::mem::align_of::<i32>() != 0 {
        return Err(illegal_arg(&format!("misaligned {what} pointer")));
    }
    // Safety: non-null, aligned, and the caller passes `len` readable ints.
    Ok(unsafe { slice::from_raw_parts(ptr, len as usize) }.to_vec())
}

fn read_table_rows(
    bm: u64,
    root: i32,
    schema_version: u8,
    field_types: &[u8],
) -> Result<Vec<(i64, Vec<u8>)>, i32> {
    if root < 0 {
        return Ok(Vec::new());
    }
    let fixed_length = crate::db::ffi_table::parse_schema(NATIVE_KEY_LONG, field_types)?;
    let table = table::open_table_typed(
        bm,
        root,
        schema_version,
        field_types,
        fixed_length,
        NATIVE_KEY_LONG,
    )?;
    let rows = scan_table_rows(table);
    let _ = table::dispose_table(table);
    rows
}

fn scan_table_rows(table: u64) -> Result<Vec<(i64, Vec<u8>)>, i32> {
    let cursor = table::open_cursor(
        table,
        Bounds {
            min_key: i64::MIN,
            max_key: i64::MAX,
            start_key: i64::MIN,
            start_inclusive: true,
        },
    )?;
    let mut rows = Vec::new();
    loop {
        let page = table::next_page(cursor, Direction::Forward, 4096)?;
        let mut at = 0usize;
        for _ in 0..page.count {
            let key = be_i64_at(&page.bytes, at).ok_or(GN_MEM_ILLEGAL_ARG)?;
            let len = be_i32_at(&page.bytes, at + 8).ok_or(GN_MEM_ILLEGAL_ARG)?;
            if len < 0 {
                return Err(GN_MEM_ILLEGAL_ARG);
            }
            let body_start = at + 12;
            let body_end = body_start
                .checked_add(len as usize)
                .filter(|end| *end <= page.bytes.len())
                .ok_or(GN_MEM_ILLEGAL_ARG)?;
            rows.push((key, page.bytes[body_start..body_end].to_vec()));
            at = body_end;
        }
        if !page.has_more {
            break;
        }
    }
    let _ = table::close_cursor(cursor);
    Ok(rows)
}

fn block_sub_rows(bm: u64, sources: &MemSources, block_id: i32) -> Result<Vec<SubRowV3>, i32> {
    let rows = read_table_rows(bm, sources.subs_root, 3, &V3_SUB_SCHEMA)?;
    let mut out = Vec::new();
    for (_, body) in rows {
        let row = parse_sub_row_v3(&body).ok_or(GN_MEM_ILLEGAL_ARG)?;
        if row.parent_id == i64::from(block_id) {
            out.push(row);
        }
    }
    Ok(out)
}

fn read_file_bytes_table(
    bm: u64,
    sources: &MemSources,
) -> Result<HashMap<i32, FileBytesLayers>, i32> {
    let rows = read_table_rows(bm, sources.file_bytes_root, 0, &FILE_BYTES_SCHEMA)?;
    let mut out = HashMap::new();
    for (key, body) in rows {
        let layers = parse_file_bytes_row(&body).ok_or(GN_MEM_ILLEGAL_ARG)?;
        let id = i32::try_from(key).map_err(|_| GN_MEM_ILLEGAL_ARG)?;
        out.insert(id, layers);
    }
    Ok(out)
}

/// Turn an encoded source address from a mapped sub-block row into the Java
/// space offset + space id pair `GnMemMappedSub` carries.
fn mapped_source(sources: &MemSources, encoded: i64) -> Option<(i64, u32)> {
    let store = sources.address_map.as_ref()?;
    let decoded = store.decode(encoded).ok()?;
    let rank_space = |rank: i32| -> Option<u32> {
        let index = usize::try_from(rank).ok()?;
        u32::try_from(*sources.space_ids.get(index)?).ok()
    };
    let special =
        |index: usize| -> Option<u32> { u32::try_from(*sources.special_ids.get(index)?).ok() };
    match decoded.kind {
        address_map::KIND_OLD => {
            // AddressFactory.oldGetAddressFromLong: space id in the top 16
            // bits, offset in the low 32.
            let space = ((encoded >> 48) as i32) as u32;
            let offset = encoded & 0xffff_ffff;
            Some((offset, space))
        }
        address_map::KIND_ABSOLUTE => {
            let base = store.bases.get(usize::try_from(decoded.base_index).ok()?)?;
            Some((
                base.offset.wrapping_add(decoded.offset),
                rank_space(base.rank)?,
            ))
        }
        address_map::KIND_RELOCATABLE => {
            let base = store.bases.get(usize::try_from(decoded.base_index).ok()?)?;
            Some((
                base.offset.wrapping_add(decoded.offset),
                rank_space(base.rank)?,
            ))
        }
        address_map::KIND_VARIABLE => Some((decoded.offset, special(0)?)),
        address_map::KIND_REGISTER => Some((decoded.offset, special(1)?)),
        address_map::KIND_STACK => Some((decoded.offset, special(2)?)),
        address_map::KIND_EXTERNAL => Some((decoded.offset, special(3)?)),
        address_map::KIND_HASH => Some((decoded.offset, special(4)?)),
        address_map::KIND_NO_ADDRESS => {
            if decoded.flags & address_map::DECODE_FLAG_EXT_FROM != 0 {
                Some((0, special(6)?))
            } else {
                Some((0, special(5)?))
            }
        }
        _ => None,
    }
}

fn derive_mapped_records(
    rows: &[SubRowV3],
    sources: &MemSources,
    block_id: i32,
) -> Vec<GnMemMappedSub> {
    let mut out = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if row.kind > 1 {
            continue;
        }
        let Some((source_base, source_space_id)) = mapped_source(sources, row.data2) else {
            continue;
        };
        let record = GnMemMappedSub {
            kind: u32::from(row.kind),
            flags: 0,
            block_id,
            sub_index: i32::try_from(index).unwrap_or(i32::MAX),
            sub_offset: row.start_offset,
            sub_length: row.length,
            source_base,
            source_space_id,
            mapping_scheme: if row.kind == 1 { row.data1 as u32 } else { 0 },
            length_bits: if row.kind == 0 { row.length } else { 0 },
            reserved: 0,
        };
        if validate_record(&record).is_ok() {
            out.push(record);
        }
    }
    out
}

fn derive_file_bytes_records(
    bm: u64,
    rows: &[SubRowV3],
    used_originals: &BTreeSet<i32>,
    sources: &MemSources,
) -> Vec<GnMemFileBytesChain> {
    if used_originals.is_empty() {
        return Vec::new();
    }
    // FileBytes ids in the order the block's sub-block rows first name them.
    // The V3 row's data1 is the FileBytes id for kind 4.
    let mut file_bytes_ids: Vec<i32> = Vec::new();
    for row in rows {
        if row.kind == 4 && row.data1 >= 0 && !file_bytes_ids.contains(&row.data1) {
            file_bytes_ids.push(row.data1);
        }
    }
    if file_bytes_ids.is_empty() {
        return Vec::new();
    }
    let layers = match read_file_bytes_table(bm, sources) {
        Ok(layers) => layers,
        Err(_) => return Vec::new(),
    };
    let mut records = Vec::new();
    for file_bytes_id in file_bytes_ids {
        let Some(layers) = layers.get(&file_bytes_id) else {
            continue;
        };
        let count = layers.original.len().min(layers.layered.len());
        for layer in 0..count {
            let original = layers.original[layer];
            if !used_originals.contains(&original) {
                continue;
            }
            let layered = layers.layered[layer];
            if original < 0 || layered < 0 {
                continue;
            }
            // `layer_size` is the real length of both chains; a chain that is
            // not open here means the push cannot describe this image, so the
            // derived set is abandoned (the image's own open records the
            // chain as unavailable and reads report -13).
            let Ok(layer_size) = chain_length(bm, original) else {
                return Vec::new();
            };
            records.push(GnMemFileBytesChain {
                layer: records.len() as i32,
                original_chain_id: original,
                layered_chain_id: layered,
                layer_size,
            });
        }
    }
    records
}

fn derive_committed_image(
    bm: u64,
    block_id: i32,
    image_epoch: u64,
    file_bytes: bool,
    mapped: bool,
    used_originals: &BTreeSet<i32>,
) {
    let sources = {
        let registry = stores();
        registry.get(&bm).and_then(|store| store.sources.clone())
    };
    let Some(sources) = sources else {
        return;
    };
    let rows = match block_sub_rows(bm, &sources, block_id) {
        Ok(rows) => rows,
        Err(_) => return,
    };
    if file_bytes {
        let records = derive_file_bytes_records(bm, &rows, used_originals, &sources);
        if !records.is_empty() && records.len() <= MAX_FILE_BYTES_LAYERS {
            let _ = set_file_bytes_chains_at(
                bm,
                block_id,
                records.as_ptr(),
                records.len() as i32,
                Some(image_epoch),
            );
        }
    }
    if mapped {
        let records = derive_mapped_records(&rows, &sources, block_id);
        let mut registry = stores();
        if let Some(store) = registry.get_mut(&bm) {
            if store.image_epoch.get(&block_id) == Some(&image_epoch) && !records.is_empty() {
                store.mapped.insert(block_id, records);
                store.generation = store.generation.wrapping_add(1);
            }
        }
    }
}

/// Bind the kernel-side sources used to derive the two mirrors that the Java
/// shell used to push: the V3 sub-block table root, the FileBytes table root,
/// an address-map snapshot and its rank/space-id mapping. Additive C2h export;
/// it changes neither the existing exports nor the ABI version.
///
/// `addr_blob_len == 0` leaves the address map unbound (FileBytes derivation
/// does not need it). `special_ids` is the seven fixed Java space ids in the
/// order VARIABLE, REGISTER, STACK, EXTERNAL, HASH, NO_ADDRESS, EXT_FROM;
/// a negative id means "no such space".
#[no_mangle]
pub extern "C" fn gn_mem_bind_sources(
    bm: u64,
    subs_root: i32,
    file_bytes_root: i32,
    addr_blob: *const u8,
    addr_blob_len: i32,
    space_ids: *const i32,
    space_ids_len: i32,
    special_ids: *const i32,
    special_ids_len: i32,
) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if subs_root < -1 || file_bytes_root < -1 {
            return illegal_arg("invalid source table root");
        }
        if addr_blob_len < 0 {
            return illegal_arg("negative address map snapshot length");
        }
        let address_map = if addr_blob_len == 0 {
            None
        } else {
            if addr_blob.is_null() {
                return illegal_arg("null address map snapshot");
            }
            // Safety: non-null and `addr_blob_len` readable bytes.
            let blob = unsafe { slice::from_raw_parts(addr_blob, addr_blob_len as usize) };
            match address_map::Store::from_blob(blob) {
                Ok(store) => Some(store),
                Err(reason) => return illegal_arg(&reason),
            }
        };
        let space_ids = match read_i32_args(space_ids, space_ids_len, "space-id") {
            Ok(ids) => ids,
            Err(code) => return code,
        };
        let special = match read_i32_args(special_ids, special_ids_len, "special space-id") {
            Ok(ids) if ids.len() == 7 => ids,
            Ok(_) => return illegal_arg("special space-id array must have 7 entries"),
            Err(code) => return code,
        };
        let mut special_array = [0i32; 7];
        special_array.copy_from_slice(&special);
        let mut registry = stores();
        let store = registry.entry(bm).or_default();
        store.sources = Some(MemSources {
            subs_root,
            file_bytes_root,
            address_map,
            space_ids,
            special_ids: special_array,
        });
        GN_OK
    })
}

/// Shared body of [`gn_mem_attach`] and [`gn_mem_reload`]: validate, take the
/// chains the image needs, then replace the image for `block_id`.
///
/// The image and its chains are prepared **before** the registry is touched, so a
/// refused layout leaves the previous image — if any — in place; that is what
/// makes `reload` safe to call after every structural change. The references for
/// the new image are taken *before* the old ones are released, so a reload that
/// keeps a chain cannot drop it to zero owners in between (the two sets may
/// overlap; each acquire is +1 and each release -1).
fn put_image(bm: u64, block_id: i32, subs: *const GnMemSub, count: i32) -> i32 {
    if let Err(code) = check_handle(bm) {
        return code;
    }
    let image = match decode_image(subs, count) {
        Ok(image) => image,
        Err(code) => return code,
    };
    let spans = image.sub_blocks();
    let used_file_bytes_originals: BTreeSet<i32> = spans
        .iter()
        .filter(|span| matches!(span.kind, SubKind::FileBytes | SubKind::FileBytesLive))
        .map(|span| span.chain_id)
        .collect();
    let has_file_bytes = !used_file_bytes_originals.is_empty();
    let has_mapped = spans
        .iter()
        .any(|span| matches!(span.kind, SubKind::BitMapped | SubKind::ByteMapped));
    let (owned, unavailable_ids) = match open_chains(bm, &image_chain_ids(&image)) {
        Ok(sets) => sets,
        Err(code) => return code,
    };
    let (previous, image_epoch) = {
        let mut registry = stores();
        let store = registry.entry(bm).or_default();
        let previous = store.owned.remove(&block_id).unwrap_or_default();
        store.unavailable.remove(&block_id);
        if !unavailable_ids.is_empty() {
            store.unavailable.insert(block_id, unavailable_ids);
        }
        if !owned.is_empty() {
            store.owned.insert(block_id, owned);
        }
        store.images.insert(block_id, image);
        // The replaced image invalidates any previously pushed projection
        // facts for this block (DA123): Java re-pushes them after a
        // successful attach/reload, and until it does the block is simply
        // absent from `gn_mem_initialized_iter`.
        store.block_addr.remove(&block_id);
        store.span_keys.remove(&block_id);
        // A record set described the *old* layout; it dies with the image (the
        // layered ids it named are in `previous`, released below).
        store.file_bytes_chains.remove(&block_id);
        // C5a: the mapped registration described the old layout too; it dies
        // with the image and the shell re-pushes it (same generation rule).
        store.mapped.remove(&block_id);
        store.next_image_epoch = store.next_image_epoch.wrapping_add(1);
        let image_epoch = store.next_image_epoch;
        store.image_epoch.insert(block_id, image_epoch);
        store.generation = store.generation.wrapping_add(1);
        (previous, image_epoch)
    };
    // Outside the registry lock: `release_chains` takes the manager.
    release_chains(bm, &previous);
    // C2h: with sources bound, derive the FileBytes layer records and mapped
    // sub-block semantics from the persisted V3/FileBytes rows at image commit
    // time. Unbound keeps the pre-C2h behaviour exactly (the old shell pushes
    // are still accepted over the ABI).
    if has_file_bytes || has_mapped {
        derive_committed_image(
            bm,
            block_id,
            image_epoch,
            has_file_bytes,
            has_mapped,
            &used_file_bytes_originals,
        );
    }
    GN_OK
}

/* ------------------------------------------------------------------ *
 * Lifecycle
 * ------------------------------------------------------------------ */

/// Attach (or replace) the sub-block image of `block_id`.
///
/// `subs[0..count]` is the block's complete sub-block list in any order; it is
/// sorted and validated by [`BlockImage::new`], so a hole, an overlap, a
/// non-positive length or a first offset other than 0 is `-2` and changes
/// nothing. Re-attaching a block id that is already attached replaces its image,
/// so the Java side does not have to distinguish "first attach" from "reload".
///
/// It also takes the chains the image names (R14): one owner reference per
/// distinct chain id, `Buffer` and `FileBytes` alike, opening the chain if the
/// manager has no live handle for it. A chain that cannot be opened does not fail
/// the attach; it is recorded as unavailable and a later read that needs it is
/// `-13` (R15).
#[no_mangle]
pub extern "C" fn gn_mem_attach(bm: u64, block_id: i32, subs: *const GnMemSub, count: i32) -> i32 {
    ffi_body!({ put_image(bm, block_id, subs, count) })
}

/// Rebuild the image of `block_id` after a structural change (`split`, `join`,
/// `convert`, `initialize`): same contract as [`gn_mem_attach`], whose whole
/// image it replaces.
///
/// M1 deliberately rebuilds instead of patching the existing image (plan §D3):
/// the pushed layout is the authority, and a full rebuild cannot drift.
#[no_mangle]
pub extern "C" fn gn_mem_reload(bm: u64, block_id: i32, subs: *const GnMemSub, count: i32) -> i32 {
    ffi_body!({ put_image(bm, block_id, subs, count) })
}

/// Drop the image of `block_id` (Java `MemoryBlockDB` disposal).
///
/// Idempotent: detaching a block id that was never attached, or detaching it
/// twice, is a success — the Java object tree is torn down in arbitrary order
/// and a missing image already means "reads fall back". Only an invalid handle
/// is `-1`.
///
/// Also gives back the owner references this block's image took on its chains
/// (R14): a chain the Java side still owns stays open at its own count, and one
/// mem opened itself is closed here, so a detached block leaves no handle behind.
#[no_mangle]
pub extern "C" fn gn_mem_detach(bm: u64, block_id: i32) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        let released = {
            let mut registry = stores();
            match registry.get_mut(&bm) {
                Some(store) => {
                    let had_image = store.images.remove(&block_id).is_some();
                    store.block_addr.remove(&block_id);
                    store.span_keys.remove(&block_id);
                    store.file_bytes_chains.remove(&block_id);
                    store.mapped.remove(&block_id);
                    store.image_epoch.remove(&block_id);
                    if had_image {
                        store.generation = store.generation.wrapping_add(1);
                    }
                    store.unavailable.remove(&block_id);
                    store.owned.remove(&block_id).unwrap_or_default()
                }
                None => BTreeSet::new(),
            }
        };
        // Outside the registry lock: `release_chains` takes the manager.
        release_chains(bm, &released);
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * Read path
 * ------------------------------------------------------------------ */

/// Resolve a block-relative read and decide, before a byte moves, whether it can
/// be served at all (R9, R15).
///
/// The returned span vector is owned, so the registry lock is gone by the time
/// the copy runs; a read therefore never holds two locks, and the span set and
/// [`MemStore::file_bytes_hits`] always move together.
///
/// * An unattached `block_id` is `-2`: a block id the manager never pushed is an
///   illegal argument, not "these bytes are elsewhere". `offset >= block_len`
///   never reaches here as an error — [`BlockImage::resolve`] clamps it to an
///   empty span set, which the caller turns into a count of `0` (R3).
/// * Every `FileBytes` span is **served** (ABI v1.1): its length is added to the
///   handle's `file_bytes_hits` and the span is copied from its layer's chain at
///   `chain_base + local`, exactly like a `Buffer` span. The counter no longer
///   measures a hole — it measures how much of the read the kernel produced from
///   `FileBytes` bytes, which is what the Java-side coverage assertion compares
///   against its own path.
/// * Any mapped span: `-12` without counting (R9). Checked after the
///   `FileBytes` accounting, so a request that touches both is counted for the
///   `FileBytes` part and then refused whole — never silently half-served.
/// * A span naming a chain this store recorded as unopenable when the image
///   arrived: `-13` before the write (R15), after the `-12` checks, because
///   "not this block's bytes" describes the block itself and must keep counting.
///   `Buffer` and `FileBytes` spans both have a chain and both are checked.
/// * A span whose chain offset does not fit `i32` is `-12` (R10: Java's
///   `ChainedBuffer` addresses with `int`, so 2 GiB is an existing invariant of
///   both layers, not a limit this ABI invents). It is a `-12` and not a `-2`
///   because the bytes really are this block's: no chain in either layer can
///   reach them, which is precisely "this path cannot serve them, Java must".
///   Checked last, after the `FileBytes` accounting, so a >2 GiB block's
///   coverage count is never lost to the refusal.
fn plan_spans(
    bm: u64,
    block_id: i32,
    offset: i64,
    len: i64,
    count_file_bytes: bool,
) -> Result<Vec<Span>, i32> {
    let mut registry = stores();
    let store = match registry.get_mut(&bm) {
        Some(store) => store,
        None => return Err(illegal_arg(&format!("block {} is not attached", block_id))),
    };
    let spans = match store.images.get(&block_id) {
        Some(image) => image
            .resolve(offset, len)
            .map_err(|message| illegal_arg(&message))?,
        None => return Err(illegal_arg(&format!("block {} is not attached", block_id))),
    };
    let file_bytes: i64 = spans
        .iter()
        .filter(|span| matches!(span.kind, SubKind::FileBytes | SubKind::FileBytesLive))
        .map(|span| span.len)
        .sum();
    if count_file_bytes && file_bytes > 0 {
        // Saturating: the counter is a diagnostic, so wrapping it around in a
        // long-lived program would be the one way it could lie.
        store.file_bytes_hits = store.file_bytes_hits.saturating_add(file_bytes as u64);
    }
    // T1 LS-1 C5c: a mapped span is served when its block carries a registered
    // mapped record covering the span (the registration was pushed after the
    // image arrived, same generation). Without that registration the old
    // single-block answer stays `-12` (OQ-9): the shell's existing fail-closed
    // path still hands these bytes back to Java. Checked after the FileBytes
    // accounting so a window touching both still counts its FileBytes part.
    for span in spans
        .iter()
        .filter(|span| matches!(span.kind, SubKind::BitMapped | SubKind::ByteMapped))
    {
        // Same-lock coverage check (T1 LS-1 C5c): the registry lock is
        // already held, so this must NOT go through
        // `mapped_span_covered`, which would re-lock and deadlock. The
        // predicate is the same one: a byte-mapped record covers
        // `sub_length` view bytes, a bit-mapped record covers
        // `bit_length` view bits, and the span must lie inside one record.
        let covered = store
            .mapped
            .get(&block_id)
            .map(|records| {
                records.iter().any(|record| {
                    let width = if record.kind == 0 {
                        crate::db::mem_mapped::mapped_record_width(record)
                    } else {
                        record.sub_length
                    };
                    span.block_offset >= record.sub_offset
                        && span
                            .block_offset
                            .checked_add(span.len)
                            .is_some_and(|end| end <= record.sub_offset + width)
                })
            })
            .unwrap_or(false);
        if !covered {
            return Err(not_in_block(&format!(
                "block {} offset {} is a {:?} sub-block with no mapped registration; \
                 its mapped bytes are not this block's bytes on this path",
                block_id, offset, span.kind
            )));
        }
    }
    if spans.iter().any(|span| span.kind == SubKind::Unrouted) {
        return Err(not_in_block(&format!(
            "block {} offset {} is an unrouted sub-block: the shell could name no \
             chain window for it, so this entry only tiles the image and the kernel \
             must never answer its bytes",
            block_id, offset
        )));
    }
    // T1 LS-1 C2d: a *written* FileBytes layer (kind 6) is only answerable
    // through the layered chain. Without a chain record the kernel must not
    // fall back to the original chain it names — that would resurrect the
    // pre-write bytes instead of reporting "not served" (DA187 D-5).
    if spans.iter().any(|span| {
        span.kind == SubKind::FileBytesLive
            && !store
                .file_bytes_chains
                .get(&block_id)
                .is_some_and(|records| {
                    records.iter().any(|record| {
                        record.original_chain_id == span.chain_id
                            && span
                                .chain_offset
                                .checked_add(span.len)
                                .is_some_and(|end| end <= record.layer_size)
                    })
                })
    }) {
        return Err(not_in_block(&format!(
            "block {} offset {} needs a layered chain record for its file-bytes layer; \
             the written layer has no record, so this kernel cannot serve its bytes",
            block_id, offset
        )));
    }
    if let Some(closed) = store.unavailable.get(&block_id).and_then(|ids| {
        spans.iter().find(|span| {
            matches!(
                span.kind,
                SubKind::Buffer | SubKind::FileBytes | SubKind::FileBytesLive
            ) && ids.contains(&span.chain_id)
        })
    }) {
        return Err(unavailable(&format!(
            "block {} offset {} needs chain {}, which could not be opened when the block \
             was attached",
            block_id, offset, closed.chain_id
        )));
    }
    // Mapped spans carry no chain offset of their own (the source block's
    // plan resolves it); C5c serves them through the registration, so the
    // 32-bit chain-offset gate below applies to chain spans only.
    for span in spans
        .iter()
        .filter(|span| !matches!(span.kind, SubKind::BitMapped | SubKind::ByteMapped))
    {
        if i32::try_from(span.chain_offset).is_err() {
            return Err(not_in_block(&format!(
                "block {} offset {} needs chain {} at offset {}, which does not fit the \
                 32-bit ChainedBuffer offsets",
                block_id, offset, span.chain_id, span.chain_offset
            )));
        }
    }
    Ok(spans)
}

/// Plan a read: the resolver's spans, with the mapped kinds and the chains
/// that could not be opened refused, and the file-bytes hit counter bumped.
pub(crate) fn plan_read(bm: u64, block_id: i32, offset: i64, len: i64) -> Result<Vec<Span>, i32> {
    plan_spans(bm, block_id, offset, len, true)
}

/// Plan a write: the reader's plan, without its read-only diagnostics, and
/// with the spans that store nothing refused here so the writer never has to
/// create the storage a block is missing.
///
/// `Uninitialized` bytes are one refusal that is a *policy* rather than a
/// limit: writing them would mean giving the block a chain, which is a
/// structural change the Java shell owns (`MemoryMapDB` allocates the buffer
/// and rewrites the sub-block table). Writing zero bytes into the hole is not
/// the same thing as the block becoming backed, so refusing is the honest
/// answer instead of a silent no-op.
///
/// `FileBytes` bytes are the second policy refusal — unless the shell has pushed
/// a chain record covering that layer (U5, [`gn_mem_set_file_bytes_chains`]).
/// Without a record the image names the segment's *original* chain, because that
/// is the chain the read path serves from, while Java writes every `FileBytes`
/// byte into the segment's *layered* chain and leaves the original untouched
/// (`FileBytes.putByte/putBytes`): a write that followed the image would
/// overwrite the original chain — silently diverging from what Java reads back
/// through the layered chain. Such a write is `-12`: corrupting the original is
/// not a service the kernel may perform, and refusing is a gap the caller falls
/// back across. With a record the span is redirected to the layered chain and
/// marked as shadowed ([`WriteTarget::shadow`]) so the writer prefills the layer
/// nodes it allocates from the original.
pub(crate) fn plan_write(
    bm: u64,
    block_id: i32,
    offset: i64,
    len: i64,
) -> Result<Vec<WriteTarget>, i32> {
    let spans = plan_spans(bm, block_id, offset, len, false)?;
    if let Some(span) = spans
        .iter()
        .find(|span| span.kind == SubKind::Uninitialized)
    {
        return Err(not_in_block(&format!(
            "block {} offset {} is uninitialized for {} byte(s); giving the block \
             storage a chain is a structural change the shell owns",
            block_id, offset, span.len
        )));
    }
    let records = block_file_bytes_chains(bm, block_id);
    let mut targets = Vec::with_capacity(spans.len());
    for span in spans {
        let shadow = if matches!(span.kind, SubKind::FileBytes | SubKind::FileBytesLive) {
            // The record is keyed by the *original* chain the image names; a
            // layer with no record is the U4 refusal (kind 4) or was already
            // refused by `plan_spans` (kind 6).
            match records
                .iter()
                .find(|record| record.original_chain_id == span.chain_id)
            {
                Some(record) => Some(ShadowSource {
                    original_chain_id: record.original_chain_id,
                    layered_chain_id: record.layered_chain_id,
                    layer_size: record.layer_size,
                }),
                None => {
                    return Err(not_in_block(&format!(
                        "block {} offset {} is a file-bytes segment for {} byte(s); its image \
                         names the original chain, but the shell writes that segment to its \
                         layered chain, so writing through this image would corrupt the \
                         original bytes (no layered chain record for {})",
                        block_id,
                        offset,
                        span.len,
                        if span.kind == SubKind::FileBytesLive {
                            "a written layer"
                        } else {
                            "this layer"
                        }
                    )))
                }
            }
        } else {
            None
        };
        targets.push(WriteTarget { span, shadow });
    }
    Ok(targets)
}

/// Plan a write prefix: like [`plan_write`], except an `Uninitialized` span
/// truncates the plan instead of refusing the whole window.
///
/// `put_spans` stops at the first span it cannot write, so a window that
/// runs into an `Uninitialized` span has a writable prefix the oracle
/// (`MemoryBlockDB.putBytes` → `UninitializedSubMemoryBlock.putBytes`
/// throws at the span) writes before it throws. `plan_write` refuses that
/// whole window `-12` before writing anything, which is the right answer for
/// the single-block entrance (`gn_mem_put_into` never writes a partial
/// block). The cross-block write (T1 LS-1 C2e) stops *in* blocks, so it
/// needs the writable prefix and the stop reason separately: the returned
/// targets are exactly the spans before the first `Uninitialized` span (empty
/// when the window starts on one), and `Some(WriteStop::Uninitialized)`
/// marks the stop. A window with no `Uninitialized` span returns the same
/// targets [`plan_write`] would, with `None`.
///
/// Everything else refuses exactly as [`plan_write`] does — `Unrouted` spans (or
/// unregistered mapped spans, since C5c)
/// spans, a `FileBytes` span without a chain record, an unavailable chain
/// (`-13`), a chain offset past `i32` — including when the refusal sits
/// *after* the `Uninitialized` span: spans are resolved over the whole
/// window first ([`plan_spans`]), so a window the reader would refuse stays
/// refused here rather than silently stopping at the hole.
fn plan_write_prefix(
    bm: u64,
    block_id: i32,
    offset: i64,
    len: i64,
) -> Result<(Vec<WriteTarget>, Option<WriteStop>), i32> {
    let spans = plan_spans(bm, block_id, offset, len, false)?;
    let (kept, stop) = match spans
        .iter()
        .position(|span| span.kind == SubKind::Uninitialized)
    {
        Some(index) => (spans[..index].to_vec(), Some(WriteStop::Uninitialized)),
        None => (spans, None),
    };
    let records = block_file_bytes_chains(bm, block_id);
    let mut targets = Vec::with_capacity(kept.len());
    for span in kept {
        let shadow = if matches!(span.kind, SubKind::FileBytes | SubKind::FileBytesLive) {
            // Same record rule as `plan_write`: the record is keyed by the
            // *original* chain the image names; a layer with no record is the
            // U4 refusal (kind 4) or was already refused by `plan_spans`
            // (kind 6).
            match records
                .iter()
                .find(|record| record.original_chain_id == span.chain_id)
            {
                Some(record) => Some(ShadowSource {
                    original_chain_id: record.original_chain_id,
                    layered_chain_id: record.layered_chain_id,
                    layer_size: record.layer_size,
                }),
                None => {
                    return Err(not_in_block(&format!(
                        "block {} offset {} is a file-bytes segment for {} byte(s); its image \
                         names the original chain, but the shell writes that segment to its \
                         layered chain, so writing through this image would corrupt the \
                         original bytes (no layered chain record for {})",
                        block_id,
                        offset,
                        span.len,
                        if span.kind == SubKind::FileBytesLive {
                            "a written layer"
                        } else {
                            "this layer"
                        }
                    )))
                }
            }
        } else {
            None
        };
        targets.push(WriteTarget { span, shadow });
    }
    Ok((targets, stop))
}

/// Write `src` into `targets`, in block order.
///
/// The mirror of [`write_spans`]: each span goes to its own chain at its own
/// chain offset, so a write that straddles a seam lands in two chains. A
/// `FileBytes` target whose layer has a chain record goes to the layer's
/// *layered* chain and prefills the nodes it allocates ([`put_layered`]); one
/// without a record never reaches here ([`plan_write`] refuses it, R2).
///
/// A chain that refuses is `-13`, the same story the reader tells: the bytes
/// are this block's, native just cannot reach them right now. Spans before the
/// failing one are already written, and the caller is told the count it stored
/// only on full success — a partial write returns the code, not a short count,
/// so the Java side can treat "some bytes changed" as a failed operation.
pub(crate) fn put_spans(
    bm: u64,
    block_id: i32,
    targets: &[WriteTarget],
    src: &[u8],
) -> Result<(), i32> {
    let mut stack: Vec<(i32, i64)> = Vec::new();
    put_spans_stack(bm, block_id, targets, src, &mut stack)
}

/// [`put_spans`] with the caller-held mapped cycle stack (T1 LS-1 C5c).
///
/// A mapped target copies through the registered record (`mem_mapped`); the
/// source write recurses into the source block's own write path with the same
/// stack, so a cycle through mapped blocks is detected at `(block_id,
/// sub_offset)` granularity and refused `-21`.
pub(crate) fn put_spans_stack(
    bm: u64,
    block_id: i32,
    targets: &[WriteTarget],
    src: &[u8],
    stack: &mut Vec<(i32, i64)>,
) -> Result<(), i32> {
    let mut position = 0usize;
    for target in targets {
        let span = &target.span;
        let end = position + span.len as usize;
        let piece = &src[position..end];
        if matches!(span.kind, SubKind::BitMapped | SubKind::ByteMapped) {
            let served = crate::db::mem_mapped::mapped_write_from(
                bm,
                block_id,
                span.block_offset,
                piece,
                stack,
            )?;
            if served != span.len {
                return Err(unavailable(&format!(
                    "block {} mapped span at offset {} stored {} of {} byte(s)",
                    block_id, span.block_offset, served, span.len
                )));
            }
            position = end;
            continue;
        }
        match target.shadow {
            Some(shadow) => put_layered(bm, span, shadow, piece)?,
            None => {
                let offset = span.chain_offset as i32;
                let mut reason = String::new();
                let outcome = with_bm(bm, |m| {
                    m.with_chained(span.chain_id, |m, chained| chained.put(m, offset, piece))
                        .map_err(|error| {
                            reason = error.message().to_string();
                            GN_MEM_UNAVAILABLE
                        })
                });
                if outcome.is_err() {
                    return Err(unavailable(&format!(
                        "chain {} could not take {} byte(s) at chain offset {}: this manager \
                         cannot write it right now ({})",
                        span.chain_id,
                        span.len,
                        span.chain_offset,
                        if reason.is_empty() {
                            "manager closed or unavailable"
                        } else {
                            reason.as_str()
                        }
                    )));
                }
            }
        }
        position = end;
    }
    Ok(())
}

/// Write a block-relative range from the caller's buffer, returning the number
/// of bytes stored (`>= 0`) or a negative code.
///
/// The write mirror of [`gn_mem_get_into`]: one call resolves the sub-block
/// spans and copies each one into its own chain. The clamp is the reader's, so
/// a write past the block end stores the tail that fits and returns that count;
/// a read of the same range returns what was stored.
///
/// Three spans are refused rather than written: `Uninitialized` bytes have no
/// chain to write (`-12`), `BitMapped`/`ByteMapped` bytes belong to another
/// block (`-12`), and `FileBytes` bytes are refused when the shell has not
/// pushed a chain record for their layer (`-12`, see [`plan_write`]). A
/// `FileBytes` layer that does carry a record is written into its *layered*
/// chain, with every node the write allocates prefilled from the original
/// (U5, [`gn_mem_set_file_bytes_chains`]) so a read through the layer still
/// sees the whole block. `-13` means the chain could not be opened or written
/// right now.
///
/// `src` must be either NULL with `len == 0`, or point at `len` readable bytes;
/// both are checked before any slice is formed. Unlike the read path there is
/// no alignment requirement, because a byte copy has none.
#[no_mangle]
pub extern "C" fn gn_mem_put_into(
    bm: u64,
    block_id: i32,
    offset: i64,
    src: *const u8,
    len: i64,
) -> i64 {
    // Same shape as `gn_mem_get_into`: the success type is the `i64` count, so
    // `ffi_body!` cannot wrap it and the internal code is widened by hand.
    match catch_unwind(AssertUnwindSafe(|| {
        put_into_checked(bm, block_id, offset, src, len)
    })) {
        Ok(count) => count,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            GN_E_INTERNAL as i64
        }
    }
}

/// Body of [`gn_mem_put_into`], inside the panic guard.
fn put_into_checked(bm: u64, block_id: i32, offset: i64, src: *const u8, len: i64) -> i64 {
    // The handle gate runs first, so a dead handle is `-1` even when the
    // arguments are illegal too — the reader's rule, kept here on purpose.
    if let Err(code) = check_handle(bm) {
        return code as i64;
    }
    if offset < 0 {
        return illegal_arg(&format!("negative write offset {}", offset)) as i64;
    }
    if len < 0 {
        return illegal_arg(&format!("negative write length {}", len)) as i64;
    }
    if len > 0 && src.is_null() {
        return illegal_arg("null source buffer") as i64;
    }
    let targets = match plan_write(bm, block_id, offset, len) {
        Ok(targets) => targets,
        Err(code) => return code as i64,
    };
    let total: i64 = targets.iter().map(|target| target.span.len).sum();
    if total == 0 {
        // `len == 0`, or `offset` at/past the block end: nothing to store, and
        // `src` is not even dereferenced (it may be NULL here).
        return 0;
    }
    debug_assert!(
        total <= len,
        "resolved {} byte(s) for a {}-byte write",
        total,
        len
    );
    // Safety: `total > 0` means `len > 0` (the spans clamp to it), so `src` was
    // checked non-NULL above and the caller promised `len >= total` readable
    // bytes; the span offsets cannot run past the slice's end.
    let source = unsafe { slice::from_raw_parts(src, total as usize) };
    match put_spans(bm, block_id, &targets, source) {
        Ok(()) => {
            // U7 (A14/A15) design §4.4: `fireBytesChanged` after the bytes are
            // actually stored and before the count is returned; the addresses
            // are the block's pushed facts, never the Java offset guessed.
            emit_bytes_changed(bm, block_id, offset, total);
            total
        }
        Err(code) => code as i64,
    }
}

/// U7: publish `GN_EV_MEM_BYTES_CHANGED` for the write [`put_into_checked`]
/// just completed — `n = total` is the number of bytes actually stored, so a
/// clamped write (past the block end) reports the clamp, not the request
/// (design §4.1/§4.4, R7).
///
/// `key`/`addr1` are the encoded start address, `addr2` the encoded last byte
/// (`start + n - 1`); `table_num` is `0` because no block id is part of the
/// Java event. Without address facts the three addresses are
/// `GN_EVENT_NO_KEY` — never an unencoded offset. The event is queued through
/// the manager's own `EventQueue`, so it takes the same `seq`/txn/visibility
/// mechanism as every G6 event and does not disturb the returned count.
fn emit_bytes_changed(bm: u64, block_id: i32, offset: i64, n: i64) {
    let start = mem_event_address(bm, block_id, offset);
    let end = n
        .checked_sub(1)
        .and_then(|last| offset.checked_add(last))
        .and_then(|last| mem_event_address(bm, block_id, last));
    let (key, addr1, addr2) = match (start, end) {
        (Some(first), Some(last)) => (first, first, last),
        _ => (GN_EVENT_NO_KEY, GN_EVENT_NO_KEY, GN_EVENT_NO_KEY),
    };
    let len = i32::try_from(n).unwrap_or(i32::MAX);
    let detail = GnMemEventDetail {
        addr1,
        addr2,
        ..GnMemEventDetail::default()
    };
    // A closed manager mid-call simply records nothing: the events live in the
    // manager, and by the time it is gone no shell can poll them anyway.
    let _ = with_bm(bm, |m| {
        m.record_event_detailed(GN_EV_MEM_BYTES_CHANGED, 0, key, len, detail);
        Ok(())
    });
}

/// Copy `spans` into `dst`, in block order.
///
/// `dst` is exactly the resolved length, so `position` always lands on a span
/// boundary. A `Buffer` span is read through its own chain handle —
/// `Bm::with_chained` takes the handle out of the registry and puts it back on
/// every path, so a failed read cannot leave a chain open or a page locked, and
/// this function never owns a handle it has to remember to release. A
/// `FileBytes` span is the same read: its `chain_offset` already includes the
/// segment's `chain_base`, so the only difference between the two kinds is which
/// chain they name and where inside it the window starts. When the shell pushed
/// a chain record for that layer (U5, [`gn_mem_set_file_bytes_chains`]) the
/// span is read node by node instead: an allocated data node from the layer's
/// *layered* chain, an unallocated one from the *original*, which is how Java's
/// `ChainedBuffer` shadow reads back ([`read_file_bytes_layer`]).
/// `Uninitialized` is filled with zeros, which is its actual content rather than
/// a placeholder for something missing — at the kernel storage layer. The Java
/// shell never routes such a span here (`canRouteToNative`) and throws
/// `MemoryAccessException` instead; that policy stays in the shell (DA74).
/// The mapped kinds are served through their registration since C5c
/// ([`write_spans_stack`]); `Unrouted` never reaches here because
/// [`plan_read`] refuses it.
///
/// A chain that cannot be read — gone, expired, or the manager itself refused the
/// call — is `-13`, never `-12`: the bytes belong to this block, native just
/// cannot reach them at the moment (R13). It is also the one refusal that can
/// arrive after earlier spans were copied, which is why the Java side must treat
/// `dst` as undefined for `-13`. No crate error code may leak out here either:
/// the mem namespace is closed over `{0, -1, -2, -12, -13}` (R8, R13) and a Java
/// caller that got `-5` would read it as `GN_E_ILLEGAL_STATE` from another table.
pub(crate) fn write_spans(
    bm: u64,
    block_id: i32,
    spans: &[Span],
    dst: &mut [u8],
) -> Result<(), i32> {
    let mut stack: Vec<(i32, i64)> = Vec::new();
    write_spans_stack(bm, block_id, spans, dst, &mut stack)
}

/// [`write_spans`] with the caller-held mapped cycle stack (T1 LS-1 C5c).
///
/// A mapped span is produced through the registered record
/// (`mem_mapped::mapped_read_into`); the source read recurses into the source
/// block's own `plan_read`/`write_spans_stack` with the same stack, so a cycle
/// through mapped blocks is refused `-21` and the destination keeps whatever
/// the earlier spans already produced.
pub(crate) fn write_spans_stack(
    bm: u64,
    block_id: i32,
    spans: &[Span],
    dst: &mut [u8],
    stack: &mut Vec<(i32, i64)>,
) -> Result<(), i32> {
    let mut position = 0usize;
    for span in spans {
        let end = position + span.len as usize;
        match span.kind {
            SubKind::BitMapped | SubKind::ByteMapped => {
                let piece = &mut dst[position..end];
                let served = crate::db::mem_mapped::mapped_read_into(
                    bm,
                    block_id,
                    span.block_offset,
                    piece,
                    stack,
                )?;
                if served != span.len {
                    return Err(unavailable(&format!(
                        "block {} mapped span at offset {} served {} of {} byte(s)",
                        block_id, span.block_offset, served, span.len
                    )));
                }
            }
            SubKind::Buffer | SubKind::FileBytes | SubKind::FileBytesLive => {
                let offset = span.chain_offset as i32;
                let piece = &mut dst[position..end];
                let shadow = if matches!(span.kind, SubKind::FileBytes | SubKind::FileBytesLive) {
                    shadow_source(bm, block_id, span.chain_id)
                } else {
                    None
                };
                // T1 LS-1 C2d: a written layer must be answered through its
                // layered chain; `plan_spans` already refused it when the
                // record is absent, so None here is impossible for kind 6.
                let written_layer = span.kind == SubKind::FileBytesLive;
                if let Some(shadow) = shadow {
                    // A FileBytes span whose layer carries a chain record reads
                    // through the layered chain node by node: an allocated node
                    // from the layered chain, an unallocated one from the
                    // original (U5, R3/R4). Java's layered read is exactly
                    // this: `ChainedBuffer.getBuffer` answers a missing node
                    // from the shadow without allocating it.
                    read_file_bytes_layer(bm, span, shadow, piece)?;
                    position = end;
                    continue;
                }
                if written_layer {
                    return Err(not_in_block(&format!(
                        "block {} offset {} has no layered chain record for its written file-bytes layer",
                        block_id, offset
                    )));
                }
                let mut reason = String::new();
                let outcome = with_bm(bm, |m| {
                    m.with_chained(span.chain_id, |m, chained| {
                        chained.get_into(m, offset, piece)
                    })
                    .map_err(|error| {
                        reason = error.message().to_string();
                        GN_MEM_UNAVAILABLE
                    })
                });
                if outcome.is_err() {
                    // The chain was openable when the image arrived and is not
                    // any more, or the manager went away between the handle
                    // check and this span: the bytes are this block's, but
                    // native cannot produce them right now. `-13`, and the
                    // prefix of the earlier spans may already be in `dst`.
                    return Err(unavailable(&format!(
                        "chain {} could not serve {} byte(s) at chain offset {}: this manager \
                         cannot read it right now ({})",
                        span.chain_id,
                        span.len,
                        span.chain_offset,
                        if reason.is_empty() {
                            "manager closed or unavailable"
                        } else {
                            &reason
                        }
                    )));
                }
            }
            SubKind::Uninitialized => dst[position..end].fill(0),
            // OQ-6: only Unrouted keeps the unreachable arm — `plan_read`
            // refuses it, so the kernel must never answer its bytes. (The
            // mapped kinds are served by the arm above since C5c.)
            SubKind::Unrouted => {
                unreachable!("plan_read produces no Unrouted spans")
            }
        }
        position = end;
    }
    Ok(())
}

/// Read a block-relative range straight into the caller's buffer, returning the
/// number of bytes written (`>= 0`) or a negative code.
///
/// This is the batch primitive the slice exists for (design D6): one call
/// resolves the sub-block spans and copies each one from its own chain into
/// `out`. The clamp is Java's silent `Math.min` (see the module docs), a read
/// past the block end returns `0`, and the codes `-1`, `-2` and `-12` are all
/// decided before the destination is touched. `-13` is the exception the module
/// docs describe: the bytes are this block's but cannot be reached right now, so
/// `out` is undefined and Java re-reads the range.
///
/// # Safety
///
/// `out` must be either NULL with `len == 0`, or point at `len` writable bytes
/// that are 8-byte aligned. Both are checked here before any slice is formed,
/// and no more than `len` bytes are ever written (the resolved length is clamped
/// to it).
#[no_mangle]
pub extern "C" fn gn_mem_get_into(
    bm: u64,
    block_id: i32,
    offset: i64,
    out: *mut u8,
    len: i64,
) -> i64 {
    // `ffi_body!` cannot wrap this one: its panic arm returns the `i32`
    // `GN_E_INTERNAL` while the success type here is the `i64` byte count, so the
    // guard is spelled out and the internal code is widened. The value stays the
    // crate-wide -101, which the Java side treats as "native call failed, fall
    // back" exactly like an unexpected negative.
    match catch_unwind(AssertUnwindSafe(|| {
        get_into_checked(bm, block_id, offset, out, len)
    })) {
        Ok(count) => count,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            GN_E_INTERNAL as i64
        }
    }
}

/// Body of [`gn_mem_get_into`], inside the panic guard.
fn get_into_checked(bm: u64, block_id: i32, offset: i64, out: *mut u8, len: i64) -> i64 {
    // The handle gate runs first, so a dead handle is `-1` even when the
    // arguments are illegal too.
    if let Err(code) = check_handle(bm) {
        return code as i64;
    }
    if offset < 0 {
        return illegal_arg(&format!("negative read offset {}", offset)) as i64;
    }
    if len < 0 {
        return illegal_arg(&format!("negative read length {}", len)) as i64;
    }
    if len > 0 && out.is_null() {
        return illegal_arg("null destination buffer") as i64;
    }
    if len > 0 && out as usize % OUT_ALIGN != 0 {
        return illegal_arg(&format!(
            "destination buffer {:#x} is not {}-byte aligned",
            out as usize, OUT_ALIGN
        )) as i64;
    }
    let spans = match plan_read(bm, block_id, offset, len) {
        Ok(spans) => spans,
        Err(code) => return code as i64,
    };
    let total: i64 = spans.iter().map(|span| span.len).sum();
    if total == 0 {
        // `len == 0`, or `offset` at/past the block end: nothing to serve, and
        // `out` is not even dereferenced (it may be NULL here).
        return 0;
    }
    // The clamp is `BlockImage::resolve`'s, i.e. `total <= len`; asserted here so
    // a future resolver change cannot hand this function a slice longer than the
    // caller's buffer.
    debug_assert!(
        total <= len,
        "resolved {} byte(s) for a {}-byte read",
        total,
        len
    );
    // Safety: `total > 0` means `len > 0` (the spans clamp to it), so `out` was
    // checked non-NULL and aligned above, and the caller promised `len >= total`
    // writable bytes. The slice is exactly the resolved length, so the span
    // offsets cannot run past its end.
    let dst = unsafe { slice::from_raw_parts_mut(out, total as usize) };
    match write_spans(bm, block_id, &spans, dst) {
        Ok(()) => total,
        Err(code) => code as i64,
    }
}

/// Bytes that reads of this handle took from `FileBytes` sub-blocks (Java
/// `memFileBytesHits`, design D4).
///
/// Cumulative for the life of the store, and per manager handle because the Java
/// counter is per program database. Since ABI v1.1 the kernel serves `FileBytes`
/// bytes, so this counts the bytes a read actually produced from them: the number
/// the Java side compares with its own path to prove the kernel is not silently
/// returning something else, not a count of a hole.
///
/// An unknown handle reads as `0` rather than an error: this is a query, not an
/// operation, and one counter is not worth a second return type that the Java
/// side would have to check on every call.
#[no_mangle]
pub extern "C" fn gn_mem_file_bytes_hits(bm: u64) -> u64 {
    match catch_unwind(AssertUnwindSafe(|| {
        if with_bm(bm, |_| Ok(())).is_err() {
            return 0;
        }
        stores().get(&bm).map_or(0, |store| store.file_bytes_hits)
    })) {
        Ok(hits) => hits,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            0
        }
    }
}

/* ------------------------------------------------------------------ *
 * Initialized-address projection (LS-2 code-M3-6, DA123 route C)
 * ------------------------------------------------------------------ *
 *
 * The mirror above knows spans; it does not know addresses. These exports
 * add the address facts Java pushes alongside the image — per block a
 * space id, a base offset and permissions, per span an opaque long-key
 * range computed by Java's single `AddressMapDB` implementation — and
 * serve the initialized spans (Buffer and FileBytes kinds, the same two
 * the read path serves) as key-sorted segments. The kernel never derives,
 * decodes or does arithmetic on a key: it stores, sorts and compares the
 * longs Java handed it. That boundary is the DA123 settlement of the
 * DA122 conflict; `gn_mem_key_*` does not exist and must not be added
 * here.
 */

/// One span's opaque long-key range `[key_lo, key_hi)` as Java computed it
/// (`AddressMapDB.getKey` of the first and last byte, hi exclusive). 16
/// bytes, 8-byte aligned; `NativeMemoryView` asserts the same arithmetic.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemSpanKey {
    pub key_lo: i64,
    pub key_hi: i64,
}

/// One initialized segment served by [`gn_mem_initialized_iter`]: the span's
/// key range, its space-offset range (`base_offset + block_offset`, plain
/// offset addition, no key arithmetic), and the block it came from.
/// 48 bytes: four `i64` fields, then `space_id` at 32, `perm` at 36,
/// `block_id` at 40.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemInitSeg {
    pub key_lo: i64,
    pub key_hi: i64,
    pub off_lo: i64,
    pub off_hi: i64,
    pub space_id: u32,
    pub perm: u8,
    pub _pad: [u8; 3],
    pub block_id: i32,
}

/// Push the address facts of one attached block: its space id, the space
/// offset of its first byte and its permissions (`read=1 | write=2 |
/// execute=4`, so `perm > 7` is illegal). Re-pushable; the last push wins.
/// The block must currently hold an image — facts for a block with no
/// image are refused (`-2`) rather than stored against a future attach,
/// whose `put_image` would clear them anyway.
#[no_mangle]
pub extern "C" fn gn_mem_set_block_addr(
    bm: u64,
    block_id: i32,
    space_id: u32,
    base_offset: i64,
    perm: u32,
) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if perm > 7 {
            return illegal_arg("perm packs read/write/execute bits only (0..=7)");
        }
        if base_offset < 0 {
            return illegal_arg("negative block base offset");
        }
        let mut registry = stores();
        let store = match registry.get_mut(&bm) {
            Some(store) => store,
            None => return illegal_arg("block not attached"),
        };
        if !store.images.contains_key(&block_id) {
            return illegal_arg("block not attached");
        }
        store.block_addr.insert(
            block_id,
            BlockAddrInfo {
                space_id,
                base_offset,
                perm: perm as u8,
            },
        );
        store.generation = store.generation.wrapping_add(1);
        GN_OK
    })
}

/// Push one block's per-span key ranges: `keys[0..count]` aligned with the
/// image's sub-blocks in block-offset order (the order Java attached them
/// in — Java builds that order, the kernel validated it into the image).
/// `count` must equal the image's entry count, every range must be
/// non-empty (`key_hi > key_lo`); anything else is `-2` and stores nothing.
#[no_mangle]
pub extern "C" fn gn_mem_set_span_keys(
    bm: u64,
    block_id: i32,
    keys: *const GnMemSpanKey,
    count: u32,
) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if count > 0 && keys.is_null() {
            return illegal_arg("null span-key array");
        }
        if count > 0 && keys as usize % std::mem::align_of::<GnMemSpanKey>() != 0 {
            return illegal_arg("misaligned span-key array");
        }
        let mut registry = stores();
        let store = match registry.get_mut(&bm) {
            Some(store) => store,
            None => return illegal_arg("block not attached"),
        };
        let image_len = match store.images.get(&block_id) {
            Some(image) => image.sub_blocks().len(),
            None => return illegal_arg("block not attached"),
        };
        // The count is checked against the image BEFORE the caller's array is
        // touched: `count` is caller-claimed, and copying first would read
        // `count` entries out of an array that may hold fewer (R-M1).
        if count as usize != image_len {
            return illegal_arg("span-key count does not match the block image");
        }
        let raw: Vec<GnMemSpanKey> = if count == 0 {
            Vec::new()
        } else {
            // Safety: non-NULL and aligned (checked above), and `count` now
            // equals the attached image's entry count, so the copy stays
            // within what the caller must have provided for this block.
            unsafe { slice::from_raw_parts(keys, count as usize) }.to_vec()
        };
        for key in &raw {
            if key.key_hi <= key.key_lo {
                return illegal_arg("empty or reversed span-key range");
            }
        }
        store.span_keys.insert(
            block_id,
            raw.iter().map(|key| (key.key_lo, key.key_hi)).collect(),
        );
        store.generation = store.generation.wrapping_add(1);
        GN_OK
    })
}

/// The store's mutation generation (see [`MemStore::generation`]): written
/// to `out_gen`, which must be non-null. A handle with no store yet reads
/// as generation `0` — the same lookup-or-zero courtesy
/// [`gn_mem_file_bytes_hits`] extends to its counter — while an invalid
/// handle is `-1`.
#[no_mangle]
pub extern "C" fn gn_mem_initialized_generation(bm: u64, out_gen: *mut u64) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if out_gen.is_null() {
            return illegal_arg("null generation out");
        }
        let generation = {
            let registry = stores();
            registry.get(&bm).map_or(0, |store| store.generation)
        };
        // Safety: `out_gen` was checked non-NULL; the caller promised one
        // writable `u64`.
        unsafe { *out_gen = generation };
        GN_OK
    })
}

/// Snapshot of the initialized projection: the store's generation and
/// the sorted segment set, taken under one registry lock so the pair is
/// always consistent. Shared with the code unit merge
/// (`gn_code_unit_merge_page`), whose memory stream is exactly this set;
/// a missing store snapshots as generation 0 with no segments. The
/// caller must have validated the handle (`check_handle`) first.
pub(crate) fn initialized_segments_snapshot(bm: u64) -> (u64, Vec<GnMemInitSeg>) {
    let registry = stores();
    let store = match registry.get(&bm) {
        Some(store) => store,
        None => return (0, Vec::new()),
    };
    let mut collected: Vec<GnMemInitSeg> = Vec::new();
    for (block_id, image) in &store.images {
        let (addr, keys) = match (
            store.block_addr.get(block_id),
            store.span_keys.get(block_id),
        ) {
            (Some(addr), Some(keys)) => (addr, keys),
            _ => continue,
        };
        for (index, sub) in image.sub_blocks().iter().enumerate() {
            if !matches!(
                sub.kind,
                SubKind::Buffer | SubKind::FileBytes | SubKind::FileBytesLive
            ) {
                continue;
            }
            let &(key_lo, key_hi) = match keys.get(index) {
                Some(pair) => pair,
                None => continue,
            };
            let off_lo = match addr.base_offset.checked_add(sub.block_offset) {
                Some(value) => value,
                None => continue,
            };
            let off_hi = match off_lo.checked_add(sub.byte_len) {
                Some(value) => value,
                None => continue,
            };
            collected.push(GnMemInitSeg {
                key_lo,
                key_hi,
                off_lo,
                off_hi,
                space_id: addr.space_id,
                perm: addr.perm,
                _pad: [0; 3],
                block_id: *block_id,
            });
        }
    }
    collected.sort_by_key(|seg| (seg.key_lo, seg.block_id, seg.off_lo));
    (store.generation, collected)
}

/// C11 (A02): the Java space id of one address-map rank, taken from the
/// rank/space-id array the shell bound with [`gn_mem_bind_sources`].
///
/// `None` when the store, its sources or the rank are unavailable: the kernel
/// then has no space id and says so, instead of guessing one. No export, no ABI
/// change.
pub(crate) fn bound_space_id(bm: u64, rank: i32) -> Option<u32> {
    let registry = stores();
    let sources = registry.get(&bm)?.sources.as_ref()?;
    let index = usize::try_from(rank).ok()?;
    u32::try_from(*sources.space_ids.get(index)?).ok()
}

/// U7 (A14/A15): the encoded address of `block_id`'s `offset`, or `None` when
/// the shell has not pushed that block's address facts
/// (`gn_mem_set_block_addr`) or the result does not fit the 15/48 encoding.
///
/// This is the only bridge between the memory mirror and the event queue:
/// `mem_struct` asks it for the address of a *committed* block, so the event
/// never carries a caller-computed address.
pub(crate) fn mem_event_address(bm: u64, block_id: i32, offset: i64) -> Option<i64> {
    let registry = stores();
    let addr = registry.get(&bm)?.block_addr.get(&block_id)?;
    let absolute = addr.base_offset.checked_add(offset)?;
    encode_mem_address(i64::from(addr.space_id), absolute)
}

/// Serve the initialized segments of every block that currently carries
/// both address facts and span keys, sorted by `(key_lo, block_id,
/// off_lo)`. Writes up to `cap` segments into `out` (which may be NULL
/// exactly when `cap` is 0, the count-only form), always reporting the
/// total segment count in `out_total` and the written count in
/// `out_written`; `written < total` means the caller's buffer was short.
/// Segments are rebuilt per call from the live mirror — there is no
/// cursor, so a generation change between a count call and a fetch call
/// is detected by comparing [`gn_mem_initialized_generation`] around the
/// pair, never by resuming inside a changed set.
#[no_mangle]
pub extern "C" fn gn_mem_initialized_iter(
    bm: u64,
    out: *mut GnMemInitSeg,
    cap: u32,
    out_total: *mut u32,
    out_written: *mut u32,
) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if out_total.is_null() || out_written.is_null() {
            return illegal_arg("null count out");
        }
        if cap > 0 && out.is_null() {
            return illegal_arg("null segment array");
        }
        if cap > 0 && out as usize % std::mem::align_of::<GnMemInitSeg>() != 0 {
            return illegal_arg("misaligned segment array");
        }
        let (_generation, segments) = initialized_segments_snapshot(bm);
        let total = u32::try_from(segments.len()).unwrap_or(u32::MAX);
        let written = segments.len().min(cap as usize);
        if written > 0 {
            // Safety: `out` was checked non-NULL and aligned, and `written`
            // never exceeds `cap` nor the collected segment count.
            let dst = unsafe { slice::from_raw_parts_mut(out, written) };
            dst.copy_from_slice(&segments[..written]);
        }
        // Safety: both outs were checked non-NULL above.
        unsafe {
            *out_total = total;
            *out_written = written as u32;
        }
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * Cross-block read loop (T1 LS-1 U3, A06)
 * ------------------------------------------------------------------ *
 *
 * Java's `MemoryMapDB.getBytes(Address, ...)` (`MemoryMapDB.java:1340-1367`) is
 * not one block read: it starts wherever the address lands, advances block by
 * block with `addr.addNoWrap(lastRead)`, and has three outcomes an FFI caller
 * cannot reconstruct from this module's block-relative entry points — a silent
 * short read (`getBlock` returned null, or the block is neither initialized nor
 * mapped), a mapped run that must stay in Java, and the "no bytes at all" case
 * the oracle turns into `MemoryAccessException("Unable to read bytes at ...")`.
 *
 * [`gn_mem_get_bytes_at`] answers all three in one downcall: it resolves
 * addresses through the U2 index, reads each block through the same
 * [`plan_read`] / [`write_spans`] pair [`gn_mem_get_into`] uses (so the clamps
 * and the `FileBytes` accounting cannot drift), and reports the stopped-at
 * address so the Java shell can re-create the oracle's message text verbatim.
 * The kernel has no `MemoryAccessException`: it reports facts, Java translates.
 */

/// One cross-block read's outcome, 32 bytes with the offsets the Java client
/// spells out (`ghidra_native_db.h` §U3).
///
/// `reserved` stays zero: the 4 bytes after `status` and the 4 bytes of padding
/// before `end_addr` are named so the Java layout has no unnamed hole.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnCrossReadResult {
    /// Bytes produced (the oracle's `numRead`).
    pub count: i64,
    /// One of the `READ_*` values below.
    pub status: i32,
    pub reserved: [i32; 2],
    /// The address the loop stopped at (the oracle's `addr` when it throws).
    pub end_addr: i64,
}

/// The loop stopped because it served the whole request, or because a block was
/// missing / not initialized after some bytes were already produced (the
/// oracle's silent short read).
const READ_OK: i32 = 0;
/// `numRead == 0 && size > 0`: the oracle throws `MemoryAccessException`
/// ("Unable to read bytes at " + `end_addr`). Since C5c (OQ-9④) this also
/// reports a registered mapped window whose source runs out, with `count`
/// carrying the servable prefix before the first failing mapped address
/// (count>0 is therefore possible with status 1).
const READ_NO_BYTES: i32 = 1;
/// The next byte run lives in a mapped block **with no registration**: Java
/// re-runs the remainder on its mapped path. `count` may be non-zero (the
/// bytes served before the mapped run). Registered mapped runs are served
/// by the kernel since C5c.
const READ_NOT_SERVED: i32 = 2;
/// A mirror/ABI failure (`-2` block read, `-13` chain, impossible zero progress).
/// Never reported as a short read: see [`gn_mem_get_bytes_at`].
const READ_INTERNAL: i32 = 3;
/// A span inside an otherwise initialized block is Uninitialized: Java's
/// `UninitializedSubMemoryBlock.getBytes` throws immediately, so this is a
/// distinct loop outcome (`GN_CROSS_READ_UNINITIALIZED`), not a short read and
/// not the mapped `NOT_SERVED` disposition. `count` may be non-zero (the bytes
/// served before the first Uninitialized byte).
pub const GN_CROSS_READ_UNINITIALIZED: i32 = 4;

/// T1 LS-1 C2e: `gn_mem_put_bytes_at`'s status values, placed in the same
/// `GnCrossReadResult` the read loop reports through. The numeric values
/// deliberately mirror the read side (`GN_CROSS_READ_*`) so one shell switch
/// can read both; the `GN_CROSS_WRITE_*` names are the write loop's own —
/// status 1 on this side means "nothing was written and the oracle reported
/// the address as missing" (`NO_BYTES`), not the read side's "unable to read"
/// message. See the header for the per-value oracle text.
pub const GN_CROSS_WRITE_OK: i32 = 0;
/// Nothing written (`count == 0 && len > 0`) because no block covers the
/// address: the oracle throws `MemoryAccessException` with
/// `"Address " + end_addr + " does not exist in memory"`.
pub const GN_CROSS_WRITE_NO_BYTES: i32 = 1;
/// The next run is not served by this path (an **unregistered** mapped
/// block or span, an `Unrouted` span, a kind 4/6 span with no valid
/// layered-chain record, or the plan's other `-12` refusals): an explicit
/// failure. `count` is the bytes already written before the run — they
/// are on disk and must never be re-written by the shell. Registered
/// mapped runs are written by the kernel since C5c.
pub const GN_CROSS_WRITE_NOT_SERVED: i32 = 2;
/// A mirror/chain failure (`-13`, or the loop's zero-progress guard). Never a
/// short write: the shell latches and reports an internal failure; the
/// prefix in `count` is already written and is never rolled back.
pub const GN_CROSS_WRITE_INTERNAL: i32 = 3;
/// The first unwritten span is `Uninitialized`: the oracle throws at
/// `UninitializedSubMemoryBlock.putBytes` (`"Attempted to write to an
/// uninitialized block"`). `count` is the writable prefix already written
/// (possibly 0 inside a later block).
pub const GN_CROSS_WRITE_UNINITIALIZED: i32 = 4;

/// Private aliases for the write statuses, mirroring the read side's `READ_*`.
const WRITE_OK: i32 = GN_CROSS_WRITE_OK;
const WRITE_NO_BYTES: i32 = GN_CROSS_WRITE_NO_BYTES;
const WRITE_NOT_SERVED: i32 = GN_CROSS_WRITE_NOT_SERVED;
const WRITE_INTERNAL: i32 = GN_CROSS_WRITE_INTERNAL;
const WRITE_UNINITIALIZED: i32 = GN_CROSS_WRITE_UNINITIALIZED;

/// Why one block's write stopped before its window was exhausted. The
/// cross-block loop maps this onto `WRITE_UNINITIALIZED`; the plan's `-12`
/// refusals for the other non-writable spans (unregistered mapped / `Unrouted` / no chain
/// record / past a 2 GiB chain offset) ride the error channel instead, and
/// `put_spans` failures and the plan's `-13` never become a `WriteStop` —
/// they are internal failures, not loop outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteStop {
    /// An `Uninitialized` span sits inside this block's window: the writable
    /// prefix before it was written, and Java throws on the span itself.
    /// (`plan_write` refuses the whole window `-12` for this; the prefix is
    /// recovered by [`plan_write_prefix`].)
    Uninitialized,
}

/// Store the outcome and return `rc`.
///
/// # Safety
///
/// `result` must be non-NULL and 8-byte aligned; every caller checks that
/// before the loop starts.
fn write_cross_read_result(
    result: *mut GnCrossReadResult,
    count: i64,
    status: i32,
    end_addr: i64,
    rc: i32,
) -> i32 {
    let outcome = GnCrossReadResult {
        count,
        status,
        reserved: [0; 2],
        end_addr,
    };
    // Safety: checked by the caller; `write_unaligned` keeps the write sound
    // regardless and there is no other reader of this object.
    unsafe { std::ptr::write_unaligned(result, outcome) };
    rc
}

/// Fail the loop with `GN_E_INTERNAL`, carrying `message` to `gn_last_error`.
fn cross_read_internal(
    result: *mut GnCrossReadResult,
    count: i64,
    end_addr: i64,
    message: String,
) -> i32 {
    set_err(&message, GN_E_INTERNAL);
    write_cross_read_result(result, count, READ_INTERNAL, end_addr, GN_E_INTERNAL)
}

/// The first sub-block kind of `block_id`'s attached image.
///
/// This is the native projection of the `subBlocks.get(0)` the oracle consults
/// for `isInitialized()` / `isMapped()`: the image kind is the authority, and a
/// pushed `GnMemBlockDesc.flags` bit can only agree with it.
fn image_first_kind(bm: u64, block_id: i32) -> Result<SubKind, String> {
    let registry = stores();
    let image = registry
        .get(&bm)
        .and_then(|store| store.images.get(&block_id))
        .ok_or_else(|| {
            format!(
                "addr index names block {} but no image is attached",
                block_id
            )
        })?;
    image
        .sub_blocks()
        .first()
        .map(|sub| sub.kind)
        .ok_or_else(|| format!("block {} has an empty image", block_id))
}

/// Advance the loop address by `delta`, in the caller's space ordering
/// (`Address.addNoWrap`).
///
/// `None` is `AddressOverflowException`: the signed space uses `i64`, the
/// unsigned space `u64`, and the caller breaks without assigning, exactly where
/// the Java `try` block catches.
fn advance_addr(addr: i64, delta: i64, signed_space: bool) -> Option<i64> {
    debug_assert!(delta > 0, "the loop only advances by bytes it read");
    if signed_space {
        addr.checked_add(delta)
    } else {
        (addr as u64)
            .checked_add(delta as u64)
            .map(|next| next as i64)
    }
}

/// Read one block-relative window into `out`, clamped at the block end.
///
/// The body of [`get_into_checked`] without its argument gates: the loop's
/// destination is `out + num_read`, which is not necessarily 8-byte aligned (the
/// oracle's `dest` is a plain `byte[]`), and its offset is already known to be
/// inside the block. Re-using [`plan_read`] and [`write_spans`] keeps the clamp,
/// the `-12`/`-13` split and the `FileBytes` accounting identical to the
/// block-relative entrance.
///
/// Returns `(bytes_written, hit_uninitialized)`. The storage layer zero-fills
/// an `Uninitialized` span, but Java's `MemoryBlockDB.getBytes` asks each
/// `SubMemoryBlock` and an `UninitializedSubMemoryBlock` throws. In that case
/// only the initialized prefix is copied, so the cross-read loop can report the
/// independent status 4 at the first byte of the span instead of returning
/// zeros. The initialized prefix before the span is still valid Java output.
fn read_block_into(
    bm: u64,
    block_id: i32,
    offset: i64,
    out: *mut u8,
    len: i64,
) -> Result<(i64, bool), i32> {
    let spans = plan_read(bm, block_id, offset, len)?;
    let (served, hit_uninitialized) = match spans
        .iter()
        .position(|span| span.kind == SubKind::Uninitialized)
    {
        Some(index) => (&spans[..index], true),
        None => (&spans[..], false),
    };
    let total: i64 = served.iter().map(|span| span.len).sum();
    if total == 0 {
        return Ok((0, hit_uninitialized));
    }
    debug_assert!(
        total <= len,
        "resolved {} byte(s) for a {}-byte window",
        total,
        len
    );
    // Safety: `total > 0` implies `len > 0`, so the caller checked `out`
    // non-NULL and promised `count + len <= the request` writable bytes; the
    // slice is exactly the resolved length.
    let dst = unsafe { slice::from_raw_parts_mut(out, total as usize) };
    write_spans(bm, block_id, served, dst)?;
    Ok((total, hit_uninitialized))
}

/// Body of [`gn_mem_get_bytes_at`], inside the panic guard.
fn cross_read_checked(
    bm: u64,
    space_id: u32,
    start_offset: i64,
    out: *mut u8,
    len: u32,
    result: *mut GnCrossReadResult,
) -> i32 {
    // The handle gate runs first, so a dead handle is `-1` even when the other
    // arguments are illegal too (same order as `gn_mem_get_into`).
    if let Err(code) = check_handle(bm) {
        return code;
    }
    let result_align = std::mem::align_of::<GnCrossReadResult>();
    if result.is_null() || result as usize % result_align != 0 {
        return illegal_arg("null or misaligned cross-read result");
    }
    if len > 0 && out.is_null() {
        return illegal_arg("null destination buffer");
    }
    if len > 0 && out as usize % OUT_ALIGN != 0 {
        return illegal_arg(&format!(
            "destination buffer {:#x} is not {}-byte aligned",
            out as usize, OUT_ALIGN
        ));
    }

    let total = len as i64;
    let mut count: i64 = 0;
    let mut status = READ_OK;
    let mut addr = start_offset;

    while count < total {
        // `getBlock(addr)`: a miss ends the loop with whatever was read.
        let Some(hit) = crate::db::mem_addr_index::find_block_for_read(bm, space_id, addr) else {
            break;
        };
        let first_kind = match image_first_kind(bm, hit.block_id) {
            Ok(kind) => kind,
            Err(message) => return cross_read_internal(result, count, addr, message),
        };
        match first_kind {
            // Neither initialized nor mapped: the oracle breaks without reading.
            SubKind::Uninitialized => break,
            // T1 LS-1 C5c: a mapped head is served by the kernel when its
            // block carries a registration; unregistered keeps NOT_SERVED
            // through the -12 arm below (OQ-9③), and a registered window
            // whose source runs out becomes NO_BYTES below (OQ-9④).
            SubKind::BitMapped | SubKind::ByteMapped => {}
            SubKind::Buffer | SubKind::FileBytes | SubKind::FileBytesLive | SubKind::Unrouted => {}
        }
        let remaining = total - count;
        // Safety: `count < total`, so `out + count` is still inside the
        // caller's buffer and `remaining` bytes of it are writable.
        let dst = unsafe { out.add(count as usize) };
        let (read, hit_uninitialized) =
            match read_block_into(bm, hit.block_id, hit.block_offset, dst, remaining) {
                Ok(pair) => pair,
                // Unregistered mapped / unrouted span: the same "this path
                // does not serve those bytes" fact (OQ-9③, status 2).
                Err(code) if code == GN_MEM_NOT_IN_BLOCK => {
                    status = READ_NOT_SERVED;
                    break;
                }
                // T1 LS-1 C5c (OQ-9④): a registered mapped window whose
                // source runs out answers -13 here; the cross-read surface
                // reports NO_BYTES(1) at the first failing mapped address,
                // with the servable prefix counted before it.
                Err(code) if code == GN_MEM_UNAVAILABLE => {
                    match crate::db::mem_mapped::mapped_missing_prefix(
                        bm,
                        hit.block_id,
                        hit.block_offset,
                        remaining,
                    ) {
                        Some(prefix) => {
                            status = READ_NO_BYTES;
                            count += prefix;
                            if prefix > 0 {
                                if let Some(next) = advance_addr(addr, prefix, hit.signed_space) {
                                    addr = next;
                                }
                            }
                            break;
                        }
                        None => {
                            return cross_read_internal(
                                result,
                                count,
                                addr,
                                format!(
                                    "cross-block read of block {} at offset {} failed with {}",
                                    hit.block_id, hit.block_offset, code
                                ),
                            )
                        }
                    }
                }
                // A mapped cycle (`-21`) or a mapping overflow (`-23`): read
                // from the registered source cannot even start or runs past
                // the source block end, so — like the registered source-
                // missing case above (OQ-9④) — the surface is NO_BYTES at
                // the failing address with the servable prefix counted. It
                // must never ride the INTERNAL arm below: `-21`/`-23` are
                // kernel-domain codes, not OS/JNA failures.
                Err(code)
                    if code == crate::db::mem_mapped::GN_MEM_MAPPED_CYCLE
                        || code == crate::db::mem_mapped::GN_MEM_MAPPED_OVERFLOW =>
                {
                    status = READ_NO_BYTES;
                    break;
                }
                Err(code) => {
                    return cross_read_internal(
                        result,
                        count,
                        addr,
                        format!(
                            "cross-block read of block {} at offset {} failed with {}",
                            hit.block_id, hit.block_offset, code
                        ),
                    )
                }
            };
        if hit_uninitialized {
            // `read` is the initialized prefix of this block's window. The
            // Java oracle has copied it and then thrown on the first byte of
            // the Uninitialized span; `count` plus the current loop address
            // reproduce that stop point exactly.
            status = GN_CROSS_READ_UNINITIALIZED;
            count += read;
            if read > 0 {
                match advance_addr(addr, read, hit.signed_space) {
                    Some(next) => addr = next,
                    // `AddressOverflowException`: the assignment never happened,
                    // so the loop ends at the last successfully read byte.
                    None => {}
                }
            }
            break;
        }
        // Guards for a Java-less mirror inconsistency. Java never sees either:
        // a negative `getBytes` and a zero-length read on a non-empty window
        // would spin its loop forever (R-3) or corrupt its `numRead`. The
        // Uninitialized branch above legitimately has `read == 0` when the
        // window starts on the span.
        if read <= 0 || read > remaining {
            return cross_read_internal(
                result,
                count,
                addr,
                format!(
                    "block {} produced {} byte(s) for a remaining {}-byte window",
                    hit.block_id, read, remaining
                ),
            );
        }
        count += read;
        if count >= total {
            // The oracle's `addr` is not advanced by the chunks that finished
            // the request: it exits the loop with the last chunk's address.
            break;
        }
        match advance_addr(addr, read, hit.signed_space) {
            Some(next) => addr = next,
            // `AddressOverflowException`: the assignment never happened, so the
            // loop ends at the last chunk's address.
            None => break,
        }
    }

    if count == 0 && total > 0 && status == READ_OK {
        status = READ_NO_BYTES;
    }
    write_cross_read_result(result, count, status, addr, GN_OK)
}

/// Java `MemoryMapDB.getBytes(Address, byte[], int, int)` without a JVM: the
/// address -> block -> next-address loop in one downcall (T1 LS-1 U3, A06).
///
/// Returns `GN_OK` for every **loop outcome**, including the three the oracle
/// turns into Java-level events: `result.status == 1` is
/// `MemoryAccessException("Unable to read bytes at " + end_addr)`,
/// `result.status == 2` is "the mapped run starts at `end_addr`", and
/// `result.status == 4` is a block-interior Uninitialized span (the oracle's
/// `UninitializedSubMemoryBlock.getBytes` throws at `end_addr`; `count` is the
/// initialized prefix already copied). `-1` (bad handle), `-2` (bad argument)
/// and `-101` (internal) are ABI failures; an internal failure never comes back
/// as a short read, because a silent short read is precisely what the oracle
/// reports as success.
///
/// `len == 0` is served without touching `out`: `count = 0`, `status = 0`,
/// `end_addr = start_offset`.
///
/// # Safety
///
/// `out` must be NULL or point to `len` writable bytes, and `result` must be
/// NULL or point to a writable `GnCrossReadResult`; both are checked here.
#[no_mangle]
pub extern "C" fn gn_mem_get_bytes_at(
    bm: u64,
    space_id: u32,
    start_offset: i64,
    out: *mut u8,
    len: u32,
    result: *mut GnCrossReadResult,
) -> i32 {
    ffi_body!({ cross_read_checked(bm, space_id, start_offset, out, len, result) })
}

/* ------------------------------------------------------------------ *
 * Cross-block write loop (T1 LS-1 C2e, A5)
 * ------------------------------------------------------------------ *
 *
 * Java's `MemoryMapDB.setBytes(Address, ...)` (`MemoryMapDB.java:2228-2268`)
 * is not one block write: it pre-scans the whole range for block existence,
 * then writes block by block (`block.putBytes`), and a block-interior
 * `Uninitialized` sub-block throws after the prefix before it was written.
 * [`gn_mem_put_bytes_at`] answers that loop in one downcall: it resolves
 * addresses through the same U2 index the read loop uses, writes each block
 * through the same [`plan_write_prefix`] / [`put_spans`] pair
 * [`gn_mem_put_into`] uses (so the clamps, the layered-chain prefill and the
 * `-12`/`-13` split cannot drift), and reports the stopped-at address so the
 * Java shell can re-create the oracle's message text verbatim.
 *
 * One deliberate deviation from the oracle, registered in the C2e CONTRACT:
 * the oracle pre-scans, so a missing or not-served *second* block means zero
 * bytes are written before it throws. This loop is single-pass (like the
 * read loop): the earlier blocks' bytes are really on disk when it stops,
 * and `count` reports that written prefix truthfully. The shell must never
 * re-run the remainder after a partial write — the bytes are stored, not
 * staged.
 */

/// Write one block-relative window from `src`, clamped at the block end.
///
/// The write mirror of [`read_block_into`]: the loop's source is
/// `src + count`, which is not necessarily word-aligned (the oracle's
/// source is a plain `byte[]`), and its offset is already known to be inside
/// the block. Re-using [`plan_write_prefix`] and [`put_spans`] keeps the
/// clamp, the layered-chain shadow write and the `-12`/`-13` split identical
/// to the block-relative entrance. The whole-window plan is
/// [`plan_write`]'s; the prefix form only separates the
/// `Uninitialized`-span stop, which stops *after* the writable prefix (the
/// oracle's per-sub-block write order) instead of refusing the window
/// up front.
///
/// Returns `(bytes_written, stop)`. `bytes_written` is the prefix actually
/// stored — the full window when `stop` is `None`. A `GN_EV_MEM_BYTES_CHANGED`
/// event is emitted for every block whose `put_spans` succeeded, with the
/// block-relative `offset` and the bytes just written — the same event
/// [`put_into_checked`] fires, once per block instead of once per call, so
/// the shell must not fire the whole range again. A failed block emits
/// nothing, and an `Uninitialized` stop emits for the prefix it wrote (the
/// bytes really changed). `put_spans`'s `-13` failures return as `Err` with
/// no event, and the bytes of any spans before the failing one are already
/// written without a written count — the single-block entrance's documented
/// partial-write window, carried into the loop unchanged.
fn write_block_into(
    bm: u64,
    block_id: i32,
    offset: i64,
    src: *const u8,
    len: i64,
) -> Result<(i64, Option<WriteStop>), i32> {
    let (targets, stop) = plan_write_prefix(bm, block_id, offset, len)?;
    let total: i64 = targets.iter().map(|target| target.span.len).sum();
    if total == 0 {
        return Ok((0, stop));
    }
    debug_assert!(
        total <= len,
        "resolved {} byte(s) for a {}-byte window",
        total,
        len
    );
    // Safety: `total > 0` implies `len > 0`, so the caller checked `src`
    // non-NULL and promised `count + len <= the request` readable bytes; the
    // slice is exactly the resolved length.
    let source = unsafe { slice::from_raw_parts(src, total as usize) };
    put_spans(bm, block_id, &targets, source)?;
    emit_bytes_changed(bm, block_id, offset, total);
    Ok((total, stop))
}

/// Fail the write loop with status `WRITE_INTERNAL` and return `rc`.
///
/// The write-side mirror of [`cross_read_internal`], except the caller
/// chooses `rc`: a `-13` the loop has already turned into a written prefix
/// is still a *loop outcome* (`rc == GN_OK`, status `WRITE_INTERNAL`) —
/// `count` tells the shell exactly how much landed — while a mirror
/// inconsistency with nothing written keeps the read side's `GN_E_INTERNAL`
/// ABI failure. The message is published through `gn_last_error` either way.
fn cross_write_internal(
    result: *mut GnCrossReadResult,
    count: i64,
    end_addr: i64,
    message: String,
    rc: i32,
) -> i32 {
    set_err(&message, GN_E_INTERNAL);
    write_cross_read_result(result, count, WRITE_INTERNAL, end_addr, rc)
}

/// Body of [`gn_mem_put_bytes_at`], inside the panic guard.
fn cross_write_checked(
    bm: u64,
    space_id: u32,
    start_offset: i64,
    src: *const u8,
    len: u32,
    result: *mut GnCrossReadResult,
) -> i32 {
    // The handle gate runs first, so a dead handle is `-1` even when the other
    // arguments are illegal too (same order as the read loop).
    if let Err(code) = check_handle(bm) {
        return code;
    }
    let result_align = std::mem::align_of::<GnCrossReadResult>();
    if result.is_null() || result as usize % result_align != 0 {
        return illegal_arg("null or misaligned cross-write result");
    }
    // No `src` alignment gate: a byte copy has none (the write side of
    // `gn_mem_put_into` documents the same asymmetry against the read side).
    if len > 0 && src.is_null() {
        return illegal_arg("null source buffer");
    }

    let total = len as i64;
    let mut count: i64 = 0;
    let mut status = WRITE_OK;
    let mut addr = start_offset;

    while count < total {
        // `getBlock(addr)`: a miss ends the loop with whatever was written.
        // Unlike the oracle's pre-scan this is a short write after a written
        // prefix (see the section header above): the bytes before the gap
        // are on disk either way.
        let Some(hit) = crate::db::mem_addr_index::find_block_for_read(bm, space_id, addr) else {
            break;
        };
        let first_kind = match image_first_kind(bm, hit.block_id) {
            Ok(kind) => kind,
            Err(message) => {
                return cross_write_internal(result, count, addr, message, GN_E_INTERNAL)
            }
        };
        match first_kind {
            // Neither initialized nor mapped: the loop breaks without writing
            // (the read side's silent-short mirror; the oracle's pre-scan
            // would have caught the hole before writing anything — the
            // deviation the section header above registers).
            SubKind::Uninitialized => break,
            // T1 LS-1 C5c: a mapped head is written through the kernel when
            // its block carries a registration (`plan_write` refuses `-12`
            // otherwise, mapped to NOT_SERVED below — OQ-9③).
            SubKind::BitMapped | SubKind::ByteMapped => {}
            SubKind::Buffer | SubKind::FileBytes | SubKind::FileBytesLive | SubKind::Unrouted => {}
        }
        let remaining = total - count;
        // Safety: `count < total`, so `src + count` is still inside the
        // caller's buffer and `remaining` bytes of it are readable.
        let source = unsafe { src.add(count as usize) };
        let (written, stop) =
            match write_block_into(bm, hit.block_id, hit.block_offset, source, remaining) {
                Ok(pair) => pair,
                // The window's spans are not this path's to write (a mapped or
                // unrouted span inside the block, a kind 4/6 layer with no
                // record, a >2GiB chain offset): the same explicit failure
                // as a mapped head, with the earlier blocks' prefix kept.
                Err(code) if code == GN_MEM_NOT_IN_BLOCK => {
                    status = WRITE_NOT_SERVED;
                    break;
                }
                // A mapped cycle (`-21`), mapping overflow (`-23`) or
                // registered source missing (`-13`): the bytes through the
                // mapped run are not this path's to write (OQ-9③/④: the
                // earlier blocks' prefix stays on disk, the run itself is
                // handed back to the shell's mapped path), so report
                // NOT_SERVED with the written prefix kept. `-23` cannot ride
                // the INTERNAL arm: that rc exists for OS/JNA failures, and
                // a pure kernel-domain refusal is exactly NOT_SERVED. The
                // mapped-source `-13` is told apart from a plain chain `-13`
                // by asking whether the failing window is covered by a
                // registration (only mapped spans have one): a plain
                // unavailable chain keeps the INTERNAL arm below (w9).
                Err(code)
                    if code == crate::db::mem_mapped::GN_MEM_MAPPED_CYCLE
                        || code == crate::db::mem_mapped::GN_MEM_MAPPED_OVERFLOW
                        || (code == GN_MEM_UNAVAILABLE
                            && crate::db::mem_mapped::mapped_span_covered(
                                bm,
                                hit.block_id,
                                hit.block_offset,
                                remaining,
                            )) =>
                {
                    status = WRITE_NOT_SERVED;
                    break;
                }
                // A chain the manager cannot reach right now (any other
                // `-13`): the prefix before it is really written, so report
                // it in `count` instead of flattening the failure into a
                // no-write. (The mapped-source `-13` above breaks as
                // NOT_SERVED instead; the earlier blocks' prefix is kept in
                // `count` either way.)
                Err(code) => {
                    return cross_write_internal(
                        result,
                        count,
                        addr,
                        format!(
                            "cross-block write of block {} at offset {} failed with {}",
                            hit.block_id, hit.block_offset, code
                        ),
                        GN_OK,
                    )
                }
            };
        if stop == Some(WriteStop::Uninitialized) {
            // `written` is this block's writable prefix before the
            // `Uninitialized` span. The oracle has written it and then throws
            // on the span's first byte; `count` plus the current loop address
            // reproduce that stop point exactly.
            status = WRITE_UNINITIALIZED;
            count += written;
            if written > 0 {
                match advance_addr(addr, written, hit.signed_space) {
                    Some(next) => addr = next,
                    // `AddressOverflowException`: the assignment never happened,
                    // so the loop ends at the last successfully written byte.
                    None => {}
                }
            }
            break;
        }
        // Guards for a Java-less mirror inconsistency. `written == 0` with no
        // stop would spin the loop forever on a non-empty window (the read
        // side's R-3, mirrored): this path never produces it, but the guard
        // keeps a mirror bug from hanging the shell.
        if written <= 0 || written > remaining {
            return cross_write_internal(
                result,
                count,
                addr,
                format!(
                    "block {} produced {} byte(s) for a remaining {}-byte window",
                    hit.block_id, written, remaining
                ),
                GN_E_INTERNAL,
            );
        }
        count += written;
        if count >= total {
            // The oracle's `addr` is not advanced by the chunks that finished
            // the request: it exits the loop with the last chunk's address.
            break;
        }
        match advance_addr(addr, written, hit.signed_space) {
            Some(next) => addr = next,
            // `AddressOverflowException`: the assignment never happened, so the
            // loop ends at the last chunk's address.
            None => break,
        }
    }

    if count == 0 && total > 0 && status == WRITE_OK {
        status = WRITE_NO_BYTES;
    }
    write_cross_read_result(result, count, status, addr, GN_OK)
}

/// Java `MemoryMapDB.setBytes(Address, ...)` without a JVM: the
/// address -> block -> next-address write loop in one downcall (T1 LS-1 C2e,
/// A5).
///
/// Returns `GN_OK` for every **loop outcome**, and the loop outcome carries
/// the truth about the bytes: the write is **not atomic**. Blocks are written
/// in address order and a stop — missing block after a written prefix,
/// unregistered mapped/`Unrouted` run, block-interior `Uninitialized` span, unreachable
/// chain — leaves the earlier bytes on disk; `result.count` is exactly the
/// written prefix and the shell must never re-run the remainder.
/// `result.status == WRITE_NO_BYTES` is
/// `count == 0 && len > 0` with nothing written (the oracle throws
/// `"Address " + end_addr + " does not exist in memory"`);
/// `WRITE_NOT_SERVED` is an explicit failure at `end_addr` (a mapped run,
/// an `Unrouted` span, a kind 4/6 layer without its chain record, or a
/// span past a 2 GiB chain offset); `WRITE_UNINITIALIZED` is the oracle's
/// `"Attempted to write to an uninitialized block"` at `end_addr` with the
/// writable prefix in `count`. `-1` (bad handle), `-2` (bad argument) and
/// `-101` (internal: a mirror inconsistency or a panic) are ABI failures
/// and write nothing. A `-13` chain failure inside the loop is *not* an ABI
/// failure: it comes back as `rc == GN_OK` with `status == WRITE_INTERNAL`,
/// because the bytes before it really landed and flattening it into `-101`
/// would hide the prefix (the read side's `-13` flattens into `-101`
/// because a short read is indistinguishable from success there; a write
/// prefix is not).
///
/// `len == 0` is served without touching `src`: `count = 0`, `status = 0`,
/// `end_addr = start_offset`.
///
/// Each block whose spans were all written fires one
/// `GN_EV_MEM_BYTES_CHANGED` event for exactly the bytes that block stored,
/// after the write; a block the loop stops in fires for its written prefix
/// only, and a refused block fires nothing. The shell dispatches those
/// events once and must not fire the whole range again.
///
/// # Safety
///
/// `src` must be NULL or point to `len` readable bytes, and `result` must be
/// NULL or point to a writable `GnCrossReadResult`; both are checked here.
#[no_mangle]
pub extern "C" fn gn_mem_put_bytes_at(
    bm: u64,
    space_id: u32,
    start_offset: i64,
    src: *const u8,
    len: u32,
    result: *mut GnCrossReadResult,
) -> i32 {
    ffi_body!({ cross_write_checked(bm, space_id, start_offset, src, len, result) })
}

/* ------------------------------------------------------------------ *
 * Tests
 * ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    // The brief's test bodies wrap each downcall in `unsafe {}` (FFI call
    // shape). These entry points are safe `extern "C"` fns, so the wrapper is
    // redundant; it is allowed rather than edited so the tests stay verbatim.
    #![allow(unused_unsafe)]

    use super::*;
    use crate::db::ffi_bmgr::gn_bmgr_open;
    use crate::db::ffi_chained::{
        gn_chained_close, gn_chained_create, gn_chained_get, gn_chained_put,
    };
    use std::ffi::CStr;

    /// One ABI sub-block, spelled out, with `chain_base == 0` — the value a
    /// `Buffer`, an `Uninitialized` or a mapped sub-block carries, and the one an
    /// image that reads a whole chain from its first byte uses.
    const fn sub(kind: u8, chain_id: i32, byte_len: i64, block_offset: i64) -> GnMemSub {
        sub_at(kind, chain_id, byte_len, block_offset, 0)
    }

    /// One ABI sub-block with an explicit `chain_base`: the window a `FileBytes`
    /// segment occupies inside its layer's `originalBuffers[layer]` chain, i.e.
    /// the segment's `fileBytesOffset`. `kind` stays a plain byte here (the
    /// persisted `V3_SUB_TYPE_COL` value) and is widened once, in the literal.
    const fn sub_at(
        kind: u8,
        chain_id: i32,
        byte_len: i64,
        block_offset: i64,
        chain_base: i64,
    ) -> GnMemSub {
        GnMemSub {
            kind: kind as u32,
            chain_id,
            byte_len,
            block_offset: block_offset as u64,
            chain_base: chain_base as u64,
        }
    }

    /// `byte_len` and `(chain_id, kind)` of the image stored for `block_id`, or
    /// `None` when the manager has no such image.
    ///
    /// Takes and releases the registry lock in one go, so a caller can never hold
    /// it across a downcall (which locks the same mutex).
    fn stored_image(bm: u64, block_id: i32) -> Option<(i64, Vec<(i32, u8)>)> {
        let registry = stores();
        let image = registry.get(&bm)?.images.get(&block_id)?;
        Some((
            image.byte_len(),
            image
                .sub_blocks()
                .iter()
                .map(|sub| (sub.chain_id, sub.kind as u8))
                .collect(),
        ))
    }

    /// Open a buffer manager the way the `ffi_chained` tests do and hand back its
    /// handle unchanged: the mem ABI takes the full `u64` handle, `bm`.
    ///
    /// The manager is left open for the lifetime of the test process (the same
    /// way the other FFI test suites leave their managers to the test binary):
    /// the mem ABI validates against it, so disposing it would invalidate the
    /// handle under test.
    fn fresh_handle() -> u64 {
        let mut bm: u64 = 0;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
            GN_OK
        );
        bm
    }

    /// `ID1`/`ID2` are block ids; `ID3` stays unattached.
    const ID1: i32 = 1;
    const ID2: i32 = 2;

    /// The struct is the wire format: 32 bytes, 8-byte aligned, with the offsets
    /// the Java client (`NativeMemoryView`) and the C header
    /// (`include/ghidra_native_db.h`) both spell out. ABI `0x00010001` widened it
    /// from the 24-byte v1.0 entry, and nothing but this test would notice a
    /// field reordered behind `#[repr(C)]`.
    #[test]
    fn gn_mem_sub_layout_is_the_32_byte_wire_format() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnMemSub>(), 32, "GnMemSub is 32 bytes");
        assert_eq!(align_of::<GnMemSub>(), 8, "GnMemSub is 8-byte aligned");
        assert_eq!(offset_of!(GnMemSub, kind), 0);
        assert_eq!(offset_of!(GnMemSub, chain_id), 4);
        assert_eq!(offset_of!(GnMemSub, byte_len), 8);
        assert_eq!(offset_of!(GnMemSub, block_offset), 16);
        assert_eq!(offset_of!(GnMemSub, chain_base), 24);
    }

    /// The projection wire formats: `GnMemSpanKey` is two `i64`s;
    /// `GnMemInitSeg` is 48 bytes with `space_id`/`perm`/`block_id` at
    /// 32/36/40 — the offsets `NativeMemoryView` spells out.
    #[test]
    fn initialized_projection_layout_is_the_wire_format() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnMemSpanKey>(), 16);
        assert_eq!(align_of::<GnMemSpanKey>(), 8);
        assert_eq!(size_of::<GnMemInitSeg>(), 48);
        assert_eq!(align_of::<GnMemInitSeg>(), 8);
        assert_eq!(offset_of!(GnMemInitSeg, key_lo), 0);
        assert_eq!(offset_of!(GnMemInitSeg, key_hi), 8);
        assert_eq!(offset_of!(GnMemInitSeg, off_lo), 16);
        assert_eq!(offset_of!(GnMemInitSeg, off_hi), 24);
        assert_eq!(offset_of!(GnMemInitSeg, space_id), 32);
        assert_eq!(offset_of!(GnMemInitSeg, perm), 36);
        assert_eq!(offset_of!(GnMemInitSeg, block_id), 40);
    }

    fn zero_segs<const N: usize>() -> [GnMemInitSeg; N] {
        [GnMemInitSeg {
            key_lo: 0,
            key_hi: 0,
            off_lo: 0,
            off_hi: 0,
            space_id: 0,
            perm: 0,
            _pad: [0; 3],
            block_id: 0,
        }; N]
    }

    /// The projection serves Buffer and FileBytes spans of blocks carrying
    /// both pushes, sorted by the opaque key Java computed; Uninitialized
    /// spans and blocks without pushes are absent. Off ranges are plain
    /// base-plus-offset arithmetic, keys pass through untouched.
    #[test]
    fn initialized_projection_serves_sorted_initialized_spans() {
        let h = fresh_handle();
        // ID1: Buffer(64) + Uninitialized(16) + FileBytes(32).
        attach_image(
            h,
            ID1,
            &[sub(2, 7, 64, 0), sub(3, -1, 16, 64), sub(4, 11, 32, 80)],
        );
        // ID2: Buffer(32) whose keys sort before ID1's.
        attach_image(h, ID2, &[sub(2, 8, 32, 0)]);
        assert_eq!(
            unsafe { gn_mem_set_block_addr(h, ID1, 3, 0x1000, 0b101) },
            0
        );
        assert_eq!(unsafe { gn_mem_set_block_addr(h, ID2, 3, 0x800, 0b001) }, 0);
        let keys1 = [
            GnMemSpanKey {
                key_lo: 1000,
                key_hi: 1064,
            },
            GnMemSpanKey {
                key_lo: 1064,
                key_hi: 1080,
            },
            GnMemSpanKey {
                key_lo: 1080,
                key_hi: 1112,
            },
        ];
        let keys2 = [GnMemSpanKey {
            key_lo: 500,
            key_hi: 532,
        }];
        assert_eq!(
            unsafe { gn_mem_set_span_keys(h, ID1, keys1.as_ptr(), 3) },
            0
        );
        assert_eq!(
            unsafe { gn_mem_set_span_keys(h, ID2, keys2.as_ptr(), 1) },
            0
        );

        // Count-only form.
        let (mut total, mut written) = (0u32, 0u32);
        assert_eq!(
            unsafe {
                gn_mem_initialized_iter(h, std::ptr::null_mut(), 0, &mut total, &mut written)
            },
            0
        );
        assert_eq!((total, written), (3, 0), "Buffer + FileBytes spans only");

        // Short buffer: written < total, still in sorted order.
        let mut out = zero_segs::<2>();
        assert_eq!(
            unsafe { gn_mem_initialized_iter(h, out.as_mut_ptr(), 2, &mut total, &mut written) },
            0
        );
        assert_eq!((total, written), (3, 2));
        assert_eq!(out[0].block_id, ID2);
        assert_eq!((out[0].key_lo, out[0].key_hi), (500, 532));
        assert_eq!((out[0].off_lo, out[0].off_hi), (0x800, 0x820));
        assert_eq!((out[0].space_id, out[0].perm), (3, 0b001));
        assert_eq!(out[1].block_id, ID1);
        assert_eq!(
            (out[1].key_lo, out[1].off_lo, out[1].off_hi),
            (1000, 0x1000, 0x1040)
        );
        assert_eq!(out[1].perm, 0b101);

        // Full fetch: the third segment is the FileBytes span at block
        // offset 80 (0x1050), off_hi past the Uninitialized hole.
        let mut out = zero_segs::<3>();
        assert_eq!(
            unsafe { gn_mem_initialized_iter(h, out.as_mut_ptr(), 3, &mut total, &mut written) },
            0
        );
        assert_eq!((total, written), (3, 3));
        assert_eq!((out[2].key_lo, out[2].key_hi), (1080, 1112));
        assert_eq!((out[2].off_lo, out[2].off_hi), (0x1050, 0x1070));
    }

    /// Every mirror mutation moves the generation, and a reload dropping
    /// the pushed keys removes the block from the projection until Java
    /// pushes again — stale ranges are never served.
    #[test]
    fn initialized_projection_generation_and_reload_clears_keys() {
        let h = fresh_handle();
        let total_of = |h: u64| {
            let (mut total, mut written) = (0u32, 0u32);
            assert_eq!(
                unsafe {
                    gn_mem_initialized_iter(h, std::ptr::null_mut(), 0, &mut total, &mut written)
                },
                0
            );
            total
        };
        let gen_of = |h: u64| {
            let mut gen = 0u64;
            assert_eq!(unsafe { gn_mem_initialized_generation(h, &mut gen) }, 0);
            gen
        };
        assert_eq!(gen_of(h), 0, "a fresh handle sits at generation 0");
        let subs = [sub(2, 7, 64, 0)];
        attach_image(h, ID1, &subs);
        let after_attach = gen_of(h);
        assert!(after_attach > 0);
        assert_eq!(unsafe { gn_mem_set_block_addr(h, ID1, 0, 0, 0b010) }, 0);
        let keys = [GnMemSpanKey {
            key_lo: 42,
            key_hi: 106,
        }];
        assert_eq!(unsafe { gn_mem_set_span_keys(h, ID1, keys.as_ptr(), 1) }, 0);
        assert!(gen_of(h) > after_attach);
        assert_eq!(total_of(h), 1);

        assert_eq!(unsafe { gn_mem_reload(h, ID1, subs.as_ptr(), 1) }, 0);
        assert_eq!(total_of(h), 0, "reload clears the pushed keys");

        assert_eq!(unsafe { gn_mem_set_span_keys(h, ID1, keys.as_ptr(), 1) }, 0);
        assert_eq!(unsafe { gn_mem_set_block_addr(h, ID1, 0, 0, 0b010) }, 0);
        assert_eq!(total_of(h), 1);
        let before_detach = gen_of(h);
        assert_eq!(unsafe { gn_mem_detach(h, ID1) }, 0);
        assert_eq!(total_of(h), 0);
        assert!(gen_of(h) > before_detach);
    }

    /// Refusals store nothing: pushes need an attached block, perm is
    /// three bits, base offsets are non-negative, key ranges are non-empty
    /// and count-matched, and NULL outs are illegal (not crashes).
    #[test]
    fn initialized_projection_refuses_bad_arguments() {
        let h = fresh_handle();
        assert_eq!(
            unsafe { gn_mem_set_block_addr(h, ID1, 0, 0, 1) },
            GN_MEM_ILLEGAL_ARG,
            "facts for an unattached block are refused"
        );
        attach_image(h, ID1, &[sub(2, 7, 64, 0)]);
        assert_eq!(
            unsafe { gn_mem_set_block_addr(h, ID1, 0, 0, 8) },
            GN_MEM_ILLEGAL_ARG
        );
        assert_eq!(
            unsafe { gn_mem_set_block_addr(h, ID1, 0, -1, 1) },
            GN_MEM_ILLEGAL_ARG
        );
        let empty = [GnMemSpanKey {
            key_lo: 10,
            key_hi: 10,
        }];
        assert_eq!(
            unsafe { gn_mem_set_span_keys(h, ID1, empty.as_ptr(), 1) },
            GN_MEM_ILLEGAL_ARG
        );
        let two = [
            GnMemSpanKey {
                key_lo: 0,
                key_hi: 32,
            },
            GnMemSpanKey {
                key_lo: 32,
                key_hi: 64,
            },
        ];
        assert_eq!(
            unsafe { gn_mem_set_span_keys(h, ID1, two.as_ptr(), 2) },
            GN_MEM_ILLEGAL_ARG,
            "count must match the image entry count"
        );
        // R-M1 regression: an inflated `count` past the caller's real array
        // must be refused by the image check BEFORE any byte is copied — the
        // two-element array would be over-read if the copy came first. The
        // image above has one entry, so count=2 against a 2-element backing
        // store is legal as a slice but illegal as a claim; count=64 against
        // this [empty;1] backing store is the out-of-bounds case proper.
        assert_eq!(
            unsafe { gn_mem_set_span_keys(h, ID1, empty.as_ptr(), 64) },
            GN_MEM_ILLEGAL_ARG,
            "an inflated count is refused without touching the caller's array"
        );
        assert_eq!(
            unsafe { gn_mem_set_span_keys(h, ID1, empty.as_ptr(), u32::MAX) },
            GN_MEM_ILLEGAL_ARG,
            "a maximal count is refused the same way"
        );
        assert_eq!(
            unsafe { gn_mem_set_span_keys(h, ID1, std::ptr::null(), 1) },
            GN_MEM_ILLEGAL_ARG
        );
        assert_eq!(
            unsafe { gn_mem_set_span_keys(u64::MAX, ID1, empty.as_ptr(), 1) },
            GN_MEM_BAD_HANDLE
        );
        assert_eq!(
            unsafe { gn_mem_initialized_generation(h, std::ptr::null_mut()) },
            GN_MEM_ILLEGAL_ARG
        );
        let (mut total, mut written) = (0u32, 0u32);
        assert_eq!(
            unsafe {
                gn_mem_initialized_iter(h, std::ptr::null_mut(), 4, &mut total, &mut written)
            },
            GN_MEM_ILLEGAL_ARG
        );
        assert_eq!(
            unsafe {
                gn_mem_initialized_iter(u64::MAX, std::ptr::null_mut(), 0, &mut total, &mut written)
            },
            GN_MEM_BAD_HANDLE
        );
    }

    #[test]
    fn attach_reload_detach_roundtrip() {
        let h = fresh_handle();
        // 2 = Buffer, 3 = Uninitialized; both name no window inside a chain, so
        // `chain_base` is 0.
        let subs = [sub(2, 7, 64, 0), sub(3, -1, 16, 64)];
        assert_eq!(unsafe { gn_mem_attach(h, ID1, subs.as_ptr(), 2) }, 0);
        // The image is really there, decoded from the pushed array: 64 + 16 bytes,
        // two spans, and each span keeps its own kind and chain id.
        assert_eq!(
            stored_image(h, ID1),
            Some((80, vec![(7, 2), (-1, 3)])),
            "attach must store the decoded image for its block id"
        );
        assert_eq!(unsafe { gn_mem_reload(h, ID1, subs.as_ptr(), 2) }, 0);
        assert_eq!(
            stored_image(h, ID1),
            Some((80, vec![(7, 2), (-1, 3)])),
            "reload of the same layout must leave the same image"
        );
        assert_eq!(unsafe { gn_mem_detach(h, ID1) }, 0);
        assert_eq!(stored_image(h, ID1), None, "detach must drop the image");
        assert_eq!(unsafe { gn_mem_detach(h, ID1) }, 0); // idempotent
    }

    /// Images are keyed by the Java block id and live per manager handle: a
    /// second block id does not overwrite the first, and a second manager does
    /// not see either.
    #[test]
    fn attach_keys_images_by_block_id_and_manager() {
        let h = fresh_handle();
        let one = [sub(2, 7, 64, 0)];
        let two = [sub(0, 9, 32, 0), sub(4, 11, 32, 32)];
        assert_eq!(unsafe { gn_mem_attach(h, ID1, one.as_ptr(), 1) }, 0);
        assert_eq!(unsafe { gn_mem_attach(h, ID2, two.as_ptr(), 2) }, 0);
        assert_eq!(stored_image(h, ID1), Some((64, vec![(7, 2)])));
        assert_eq!(stored_image(h, ID2), Some((64, vec![(9, 0), (11, 4)])));

        let other = fresh_handle();
        assert_eq!(
            stored_image(other, ID1),
            None,
            "a different manager handle must not see this store"
        );
        assert_eq!(stored_image(h, 3), None, "no image for an unattached id");
    }

    /// A successful reload replaces the whole image, and a refused reload keeps
    /// the previous one (Java calls reload after every structural change, so a
    /// partial failure must not lose a block's layout).
    #[test]
    fn reload_replaces_the_image_and_keeps_it_on_refusal() {
        let h = fresh_handle();
        let before = [sub(2, 7, 64, 0), sub(3, -1, 16, 64)];
        let after = [sub(1, 11, 32, 0)];
        assert_eq!(unsafe { gn_mem_attach(h, ID1, before.as_ptr(), 2) }, 0);
        assert_eq!(stored_image(h, ID1), Some((80, vec![(7, 2), (-1, 3)])));

        assert_eq!(unsafe { gn_mem_reload(h, ID1, after.as_ptr(), 1) }, 0);
        assert_eq!(
            stored_image(h, ID1),
            Some((32, vec![(11, 1)])),
            "reload must replace the image, not merge or keep the old one"
        );

        // Refused reload (`count > 0` with a NULL array) changes nothing.
        assert_eq!(unsafe { gn_mem_reload(h, ID1, std::ptr::null(), 3) }, -2);
        assert_eq!(
            stored_image(h, ID1),
            Some((32, vec![(11, 1)])),
            "a refused reload must leave the previous image in place"
        );
    }

    /// An empty image is legal and its pointer is ignored; the block stays
    /// attached with zero length.
    #[test]
    fn empty_image_is_legal_and_ignores_the_pointer() {
        let h = fresh_handle();
        let ignored = [sub(2, 7, 64, 0)];
        assert_eq!(unsafe { gn_mem_attach(h, ID1, ignored.as_ptr(), 0) }, 0);
        assert_eq!(stored_image(h, ID1), Some((0, vec![])));
    }

    /// The handle is checked before the arguments, so a dead handle never shows
    /// up as a bad argument (and `detach` really does check it).
    #[test]
    fn handle_is_checked_before_arguments() {
        assert_eq!(
            unsafe { gn_mem_attach(u64::MAX, ID1, std::ptr::null(), 3) },
            -1
        );
        // Legal arguments, impossible handle: still `-1`.
        assert_eq!(
            unsafe { gn_mem_reload(u64::MAX, ID1, std::ptr::null(), 0) },
            -1
        );
        assert_eq!(unsafe { gn_mem_detach(u64::MAX, ID1) }, -1);
    }

    #[test]
    fn attach_rejects_bad_arguments() {
        // `-1` is not a representable `u64` handle, so the brief's "impossible
        // handle" is spelled `u64::MAX`: slot `u32::MAX` was never allocated, so
        // `lookup_cell` refuses it exactly like a closed or disposed manager.
        assert_eq!(
            unsafe { gn_mem_attach(u64::MAX, ID1, std::ptr::null(), 0) },
            -1
        );
        assert_eq!(
            unsafe { gn_mem_attach(fresh_handle(), ID1, std::ptr::null(), 3) },
            -2
        );
    }

    /// Everything `decode_image` refuses is `-2`: a hole, an unknown kind, a
    /// negative count and an absurd count. The last one must be refused before
    /// the array is read (the array here holds a single element). Kind `5`
    /// is not unknown any more — it is the wire-only `Unrouted` tile (J-M3);
    /// kind `6` is the wire-only `FileBytesLive` tile (T1 LS-1 C2d); kind `7`
    /// takes its place as the refusal probe.
    #[test]
    fn attach_rejects_bad_layouts_and_counts() {
        let h = fresh_handle();
        let holed = [sub(2, 7, 64, 0), sub(2, 8, 16, 80)];
        assert_eq!(unsafe { gn_mem_attach(h, ID1, holed.as_ptr(), 2) }, -2);
        assert_eq!(
            stored_image(h, ID1),
            None,
            "a refused layout stores nothing"
        );

        let unknown_kind = [sub(7, 7, 64, 0)];
        assert_eq!(
            unsafe { gn_mem_attach(h, ID1, unknown_kind.as_ptr(), 1) },
            -2
        );

        let one = [sub(2, 7, 64, 0)];
        assert_eq!(unsafe { gn_mem_attach(h, ID1, one.as_ptr(), -1) }, -2);
        assert_eq!(
            unsafe { gn_mem_attach(h, ID1, one.as_ptr(), MAX_SUBS as i32 + 1) },
            -2,
            "a count above MAX_SUBS must be refused before the array is read"
        );
        assert_eq!(stored_image(h, ID1), None);
    }

    /* -------------------------------------------------------------- *
     * Read path (Task 3)
     * -------------------------------------------------------------- */

    /// The `byte_len` of the image for `block_id`, or `None` when unattached.
    ///
    /// Used by the read tests to prove a read did not mutate the image, and to
    /// ask "what does the resolver think this block is made of" without
    /// re-deriving it in the test.
    fn image_len(bm: u64, block_id: i32) -> Option<i64> {
        stored_image(bm, block_id).map(|(len, _)| len)
    }

    /// Create a chain of `bytes.len()` bytes, fill it with `bytes`, and hand back
    /// its id.
    ///
    /// `gn_chained_create` registers the chain as an open handle, which is what
    /// `Bm::with_chained` requires, so the mem read path can serve the span.
    fn chain_with(bm: u64, bytes: &[u8]) -> i32 {
        let mut id: i32 = -1;
        assert_eq!(
            gn_chained_create(bm, bytes.len() as i32, &mut id),
            GN_OK,
            "chained create failed"
        );
        assert_eq!(
            gn_chained_put(bm, id, 0, bytes.as_ptr(), bytes.len() as i32),
            GN_OK,
            "chained put failed"
        );
        id
    }

    /// A destination buffer with the alignment [`gn_mem_get_into`] requires.
    ///
    /// A plain `[u8; N]` only promises 1-byte alignment, so the pointer checks in
    /// the success cases would depend on where the compiler put the local.
    #[repr(align(8))]
    struct Dst<const N: usize>([u8; N]);

    /// Fill a block id with `subs` and assert it was accepted.
    fn attach_image(bm: u64, block_id: i32, subs: &[GnMemSub]) {
        assert_eq!(
            unsafe { gn_mem_attach(bm, block_id, subs.as_ptr(), subs.len() as i32) },
            GN_OK,
            "attach failed"
        );
    }

    /// The text of the last refusal, the way the Java shell explains a failure.
    ///
    /// Two mem codes are close enough in meaning (`-12` vs `-13`) that the
    /// message is the only place a test can see which story the native side told.
    fn last_error() -> String {
        unsafe { CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    /// `Bm::chained_ref_count` for `id`: `0` when the manager holds no handle, so
    /// it also answers "is this chain open at all".
    fn ref_count(bm: u64, id: i32) -> u32 {
        with_bm(bm, |m| Ok(m.chained_ref_count(id))).expect("the manager must be live")
    }

    /// Assert the destination meets the alignment the ABI requires (M5).
    ///
    /// The success cases are the ones that must not pass by luck of the stack
    /// layout: `Dst` asks for 8-byte alignment, and this proves the compiler
    /// honoured it before the pointer is handed to the downcall.
    fn assert_aligned<const N: usize>(dst: &Dst<N>) {
        assert_eq!(
            dst as *const Dst<N> as usize % OUT_ALIGN,
            0,
            "the test destination must meet the ABI's {}-byte alignment",
            OUT_ALIGN
        );
    }

    /// Two 64-byte `Buffer` chains — `0..=63` then `100..=163` — tiled into one
    /// 128-byte block: a read straddling the seam must take each half from its own
    /// chain, and the block end must clamp silently instead of erroring.
    #[test]
    fn get_into_reads_across_spans_and_clamps() {
        let h = fresh_handle();
        let first = chain_with(h, &(0u8..64).collect::<Vec<u8>>());
        let second = chain_with(h, &(100u8..164).collect::<Vec<u8>>());
        attach_image(h, ID1, &[sub(2, first, 64, 0), sub(2, second, 64, 64)]);

        let mut out = Dst([0xAAu8; 128]);
        assert_aligned(&out);
        let n = unsafe { gn_mem_get_into(h, ID1, 60, out.0.as_mut_ptr(), 8) };
        assert_eq!(n, 8, "a read inside the block returns the bytes asked for");
        assert_eq!(
            &out.0[..4],
            &[60, 61, 62, 63],
            "the first four bytes come from the first chain at chain offset 60"
        );
        assert_eq!(
            &out.0[4..8],
            &[100, 101, 102, 103],
            "the last four bytes come from the second chain at chain offset 0, \
             so the seam is crossed by chain, not by one flat range"
        );

        let clamped = unsafe { gn_mem_get_into(h, ID1, 124, out.0.as_mut_ptr(), 64) };
        assert_eq!(
            clamped, 4,
            "a read past the block end is clamped to the tail, not refused"
        );
        assert_eq!(
            &out.0[..4],
            &[160, 161, 162, 163],
            "the clamped read returns the tail bytes (block offset 124 is chain \
             offset 60 of the second chain), not a zero run"
        );

        let mut untouched = Dst([0xAAu8; 4]);
        assert_aligned(&untouched);
        let past_end = unsafe { gn_mem_get_into(h, ID1, 128, untouched.0.as_mut_ptr(), 4) };
        assert_eq!(
            past_end, 0,
            "a read starting at the block end reads nothing"
        );
        assert_eq!(
            untouched.0, [0xAA; 4],
            "a read that returns 0 must not write a single byte"
        );
        assert_eq!(
            image_len(h, ID1),
            Some(128),
            "reads must not mutate the attached image"
        );
    }

    /// `Uninitialized` bytes read as zeros — the kernel storage layer's real
    /// semantics, not a fallback (the Java shell's throwing policy is not
    /// exercised here; it never routes such a span to the kernel) — and the
    /// returned count covers both spans.
    #[test]
    fn get_into_fills_uninitialized_with_zeros() {
        let h = fresh_handle();
        let head = (0u8..16).collect::<Vec<u8>>();
        let chain = chain_with(h, &head);
        attach_image(h, ID1, &[sub(2, chain, 16, 0), sub(3, -1, 21, 16)]);

        let mut out = Dst([0xAAu8; 37]);
        assert_aligned(&out);
        let n = unsafe { gn_mem_get_into(h, ID1, 8, out.0.as_mut_ptr(), 64) };
        assert_eq!(
            n, 29,
            "the count covers the Buffer tail plus the whole Uninitialized span"
        );
        assert_eq!(
            &out.0[..8],
            &head[8..16],
            "the Buffer span is served from its chain at the right offset"
        );
        assert!(
            out.0[8..29].iter().all(|&byte| byte == 0),
            "Uninitialized bytes read as zero, not as the destination's old \
             content (the buffer was pre-filled with 0xAA)"
        );
        assert_eq!(
            out.0[29], 0xAA,
            "the bytes past the block end are left alone"
        );
    }

    /// A `FileBytes` sub-block is served from its own chain: a read that crosses
    /// the seam from the block's `Buffer` chain into the file-bytes chain returns
    /// both halves, and the counter moves by exactly the `FileBytes` bytes the
    /// read produced — not by the whole request.
    #[test]
    fn file_bytes_spans_are_served_and_counted() {
        let h = fresh_handle();
        let head = (0u8..8).collect::<Vec<u8>>();
        let buffer = chain_with(h, &head);
        let file = chain_with(h, &(100u8..116).collect::<Vec<u8>>());
        attach_image(h, ID1, &[sub(2, buffer, 8, 0), sub(4, file, 16, 8)]);

        let mut out = Dst([0xAAu8; 24]);
        assert_aligned(&out);
        let n = unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 24) };
        assert_eq!(n, 24, "a FileBytes span is served, not refused");
        assert_eq!(
            &out.0[..8],
            &head[..],
            "the Buffer span still comes from its own chain"
        );
        assert_eq!(
            &out.0[8..],
            &(100u8..116).collect::<Vec<u8>>()[..],
            "the FileBytes span comes from the file-bytes chain at its window"
        );
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            16,
            "only the FileBytes span's own length is counted (16), not the whole \
             24-byte request"
        );

        let mut buffer_only = Dst([0xAAu8; 8]);
        assert_aligned(&buffer_only);
        let served = unsafe { gn_mem_get_into(h, ID1, 0, buffer_only.0.as_mut_ptr(), 8) };
        assert_eq!(
            served, 8,
            "a request that stays on the Buffer span is served normally"
        );
        assert_eq!(&buffer_only.0[..], &head[..]);
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            16,
            "the counter is per handle and cumulative; a Buffer-only read leaves it alone"
        );
    }

    /// The window a `FileBytes` segment occupies inside its layer's chain is its
    /// `chain_base`: a segment that starts 41 bytes into the layer must return
    /// bytes 41.. for a read at block offset 0, and the block offset must keep
    /// shifting the read from there. This is the `fileBytesOffset` half of the
    /// segment — the field the ABI v1.1 bump added — and it is the whole reason
    /// the entry grew from 24 to 32 bytes.
    #[test]
    fn file_bytes_segment_reads_from_its_chain_base() {
        let h = fresh_handle();
        let layer = chain_with(h, &(0u8..200).collect::<Vec<u8>>());
        attach_image(h, ID1, &[sub_at(4, layer, 7, 0, 41)]);

        let mut out = Dst([0xAAu8; 7]);
        assert_aligned(&out);
        let n = unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 7) };
        assert_eq!(n, 7, "the segment's window is served");
        assert_eq!(
            &out.0[..],
            &(41u8..48).collect::<Vec<u8>>()[..],
            "the read starts at chain_base 41, not at the chain's first byte"
        );
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            7,
            "served file-bytes bytes are counted"
        );

        let mut shifted = Dst([0xAAu8; 4]);
        assert_aligned(&shifted);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 3, shifted.0.as_mut_ptr(), 4) },
            4,
            "a read further into the block keeps the window and adds the local offset"
        );
        assert_eq!(
            &shifted.0[..],
            &(44u8..48).collect::<Vec<u8>>()[..],
            "block offset 3 inside a segment at chain_base 41 reads chain bytes 44..48"
        );
    }

    /// The mapped kinds are refused without being counted, and the refusal is
    /// real: the span names a chain that could have served the bytes, so an
    /// implementation that ignored `kind` would return 8 here.
    #[test]
    fn mapped_spans_are_refused_without_counting() {
        let h = fresh_handle();
        let readable = chain_with(h, &[0x5Au8; 8]);

        attach_image(h, ID1, &[sub(0 /* BitMapped */, readable, 8, 0)]);
        let mut bit = Dst([0xAAu8; 8]);
        assert_aligned(&bit);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, bit.0.as_mut_ptr(), 8) },
            -12,
            "a BitMapped span is refused: the mapped bytes are not this block's bytes"
        );
        assert!(
            last_error().contains("sub-block"),
            "the refusal must say the bytes live in a sub-block this path does not \
             serve, so the Java side can explain it and fall back: {}",
            last_error()
        );
        assert_eq!(
            bit.0, [0xAA; 8],
            "the refusal writes nothing, even though a chain was named"
        );
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            0,
            "mapped spans are not FileBytes and must not be counted"
        );

        attach_image(h, ID2, &[sub(1 /* ByteMapped */, readable, 8, 0)]);
        let mut byte_mapped = Dst([0xAAu8; 8]);
        assert_aligned(&byte_mapped);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID2, 0, byte_mapped.0.as_mut_ptr(), 8) },
            -12,
            "a ByteMapped span is refused the same way as a BitMapped one"
        );
        assert_eq!(byte_mapped.0, [0xAA; 8]);
        assert_eq!(unsafe { gn_mem_file_bytes_hits(h) }, 0);
    }

    /// An unrouted entry only tiles the image: the kernel refuses it before
    /// writing a byte and never counts it, while the routable half of the
    /// same mixed image still serves. This is the J-M3 regression shape —
    /// with the forged FileBytes window the old code pushed, the first read
    /// of the unrouted half would have gone to whatever chain offset 0 held.
    #[test]
    fn unrouted_spans_are_refused_while_the_rest_of_the_image_serves() {
        let h = fresh_handle();
        let readable = chain_with(h, &[0x5Au8; 8]);
        attach_image(
            h,
            ID1,
            &[
                sub(5 /* Unrouted */, -1, 8, 0),
                sub(2 /* Buffer */, readable, 8, 8),
            ],
        );
        let mut first = Dst([0xAAu8; 8]);
        assert_aligned(&first);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, first.0.as_mut_ptr(), 8) },
            -12,
            "an Unrouted span is refused: it names no chain window at all"
        );
        assert!(
            last_error().contains("unrouted"),
            "the refusal must name the unrouted entry: {}",
            last_error()
        );
        assert_eq!(first.0, [0xAA; 8], "the refusal writes nothing");
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            0,
            "an Unrouted span is not a FileBytes hit and must not be counted"
        );

        let mut second = Dst([0xAAu8; 8]);
        assert_aligned(&second);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 8, second.0.as_mut_ptr(), 8) },
            8,
            "the Buffer half of the same image still serves"
        );
        assert_eq!(second.0, [0x5A; 8]);
    }

    /// Every argument refusal is `-2` (and writes nothing), an unattached block
    /// id is `-2`, and the handle check still wins over illegal arguments.
    #[test]
    fn bad_arguments_are_rejected_before_writing() {
        let h = fresh_handle();
        let chain = chain_with(h, &[0x11u8; 8]);
        attach_image(h, ID1, &[sub(2, chain, 8, 0)]);

        let mut out = Dst([0xAAu8; 16]);
        assert_aligned(&out);
        let dst = out.0.as_mut_ptr();
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, -1, dst, 8) },
            -2,
            "a negative offset is an illegal argument, not an empty read"
        );
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, dst, -1) },
            -2,
            "a negative length is an illegal argument"
        );
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, std::ptr::null_mut(), 8) },
            -2,
            "a null destination with a positive length is illegal"
        );
        let misaligned = unsafe { dst.add(1) };
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, misaligned, 8) },
            -2,
            "a destination that does not meet the 8-byte alignment is illegal"
        );
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID2, 0, dst, 8) },
            -2,
            "an unattached block id is an illegal argument, not 'not in this block'"
        );
        assert_eq!(out.0, [0xAA; 16], "none of the refusals may write a byte");

        assert_eq!(
            unsafe { gn_mem_get_into(u64::MAX, ID1, -1, std::ptr::null_mut(), -1) },
            -1,
            "a dead handle is -1 even when the arguments are illegal too"
        );

        // Non-vacuous: the same block, handle and buffer do serve a legal read.
        assert_eq!(unsafe { gn_mem_get_into(h, ID1, 0, dst, 8) }, 8);
        assert_eq!(&out.0[..8], &[0x11; 8]);
    }

    /* -------------------------------------------------------------- *
     * Chain ownership and code separation (fix round 1)
     * -------------------------------------------------------------- */

    /// mem takes its own owner reference on every chain an image names (R14):
    /// the read works even though nobody opened the chain for it, and the
    /// reference is given back on detach.
    ///
    /// `gn_chained_create` registers one owner; closing that one leaves the chain
    /// on disk with no open handle — exactly the state a Java `ChainedBuffer`
    /// object is in as far as native knows, since Java never calls
    /// `gn_chained_open` for a read.
    #[test]
    fn get_into_opens_the_chain_it_was_given() {
        let h = fresh_handle();
        let head = (40u8..48).collect::<Vec<u8>>();
        let id = chain_with(h, &head);
        assert_eq!(
            gn_chained_close(h, id),
            GN_OK,
            "closing the creator's reference failed"
        );
        assert_eq!(
            ref_count(h, id),
            0,
            "precondition: no handle is open for the chain"
        );

        attach_image(h, ID1, &[sub(2, id, 8, 0)]);
        assert_eq!(
            ref_count(h, id),
            1,
            "attach must own one reference to the chain it will read later"
        );

        let mut out = Dst([0xAAu8; 8]);
        assert_aligned(&out);
        let n = unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 8) };
        assert_eq!(n, 8, "a chain mem opened itself must be readable");
        assert_eq!(
            &out.0[..],
            &head[..],
            "the bytes are the chain's, read at its own offset"
        );

        assert_eq!(unsafe { gn_mem_detach(h, ID1) }, GN_OK);
        assert_eq!(
            ref_count(h, id),
            0,
            "detach must give back exactly the one reference attach took"
        );
    }

    /// A chain that dies after attach is `-13`, not `-12`: the bytes are still
    /// this block's, native just cannot reach them, and the Java side must not
    /// book that as a FileBytes/mapped coverage hole (R13, R15).
    #[test]
    fn expired_chain_is_unavailable_not_missing() {
        let h = fresh_handle();
        let id = chain_with(h, &[0x77u8; 8]);
        attach_image(h, ID1, &[sub(2, id, 8, 0)]);
        assert_eq!(
            ref_count(h, id),
            2,
            "the creator's reference plus the one attach took"
        );

        // attach holds a reference of its own, so the creator's close leaves the
        // handle open; the second close is what actually takes the chain away.
        assert_eq!(gn_chained_close(h, id), GN_OK);
        assert_eq!(
            ref_count(h, id),
            1,
            "attach's reference must still hold the chain open"
        );
        assert_eq!(gn_chained_close(h, id), GN_OK);
        assert_eq!(ref_count(h, id), 0, "now no handle is open for the chain");

        let mut out = Dst([0xAAu8; 8]);
        assert_aligned(&out);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 8) },
            -13,
            "an unreachable chain means 'native cannot serve this now', not 'not in block'"
        );
        assert!(
            !last_error().contains("not in block"),
            "the two codes must stay distinguishable in the message too: {}",
            last_error()
        );
        assert_eq!(
            out.0, [0xAA; 8],
            "-13 may leave a prefix, but a failure on the first span writes nothing"
        );

        // A chain the manager could not open at attach time is the same verdict,
        // decided in the prescan (R15): the good span before it must not be
        // copied, so the failure is deterministic rather than "however far the
        // loop got".
        let other = chain_with(h, &[0xFFu8; 8]);
        attach_image(h, ID2, &[sub(2, other, 8, 0), sub(2, 4242, 8, 8)]);
        let mut two = Dst([0xAAu8; 16]);
        assert_aligned(&two);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID2, 0, two.0.as_mut_ptr(), 16) },
            -13,
            "a chain that was never openable is 'unavailable' for this block"
        );
        assert_eq!(
            two.0, [0xAA; 16],
            "the prescan must refuse before the earlier Buffer span is copied"
        );
    }

    /// A `FileBytes` image owns its layer chain exactly like a `Buffer` image:
    /// `attach` takes one reference to a chain the Java side has already closed,
    /// the read works, and `detach` gives the reference back. Without this the
    /// serving path would be `-13` for every file-bytes read.
    #[test]
    fn file_bytes_chain_is_opened_by_attach_and_released_by_detach() {
        let h = fresh_handle();
        let layer = chain_with(h, &(0u8..64).collect::<Vec<u8>>());
        assert_eq!(
            gn_chained_close(h, layer),
            GN_OK,
            "closing the creator's reference failed"
        );
        assert_eq!(
            ref_count(h, layer),
            0,
            "precondition: no handle is open for the layer chain"
        );

        attach_image(h, ID1, &[sub_at(4, layer, 8, 0, 40)]);
        assert_eq!(
            ref_count(h, layer),
            1,
            "attach must own one reference to a FileBytes chain"
        );

        let mut out = Dst([0xAAu8; 8]);
        assert_aligned(&out);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 8) },
            8,
            "a file-bytes chain mem opened itself must be readable"
        );
        assert_eq!(
            &out.0[..],
            &(40u8..48).collect::<Vec<u8>>()[..],
            "the bytes are the layer's, read at the segment's chain_base"
        );

        assert_eq!(unsafe { gn_mem_detach(h, ID1) }, GN_OK);
        assert_eq!(
            ref_count(h, layer),
            0,
            "detach must give back exactly the one reference attach took"
        );
    }

    /// A file-bytes chain that could not be opened when the image arrived is
    /// `-13` on read, the same verdict a `Buffer` chain gets — never `-12`, which
    /// would tell Java the bytes belong to another block. The `FileBytes`
    /// accounting still runs first, so the bytes are not lost from the counter.
    #[test]
    fn unopenable_file_bytes_chain_is_unavailable_not_missing() {
        let h = fresh_handle();
        attach_image(h, ID1, &[sub(4, 4242, 8, 0)]);

        let mut out = Dst([0xAAu8; 8]);
        assert_aligned(&out);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 8) },
            -13,
            "a FileBytes chain that never opened is 'unavailable', not 'not in block'"
        );
        assert!(
            !last_error().contains("not in block"),
            "the two codes must stay distinguishable in the message too: {}",
            last_error()
        );
        assert_eq!(out.0, [0xAA; 8], "-13 on the first span writes nothing");
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            8,
            "the FileBytes bytes are counted before the chain is known to be missing"
        );
    }

    /// Only the part of the `FileBytes` span the read actually overlaps is
    /// served and counted: a request covering 4 of its 16 bytes returns those 4
    /// bytes from the layer's chain at `chain_base` and adds 4 to the counter.
    #[test]
    fn file_bytes_partial_overlap_serves_the_span_only() {
        let h = fresh_handle();
        let head = (0u8..8).collect::<Vec<u8>>();
        let buffer = chain_with(h, &head);
        let file = chain_with(h, &(100u8..116).collect::<Vec<u8>>());
        attach_image(h, ID1, &[sub(2, buffer, 8, 0), sub(4, file, 16, 8)]);

        let mut out = Dst([0xAAu8; 4]);
        assert_aligned(&out);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 8, out.0.as_mut_ptr(), 4) },
            4,
            "a read starting inside the FileBytes span is served from that span"
        );
        assert_eq!(
            &out.0[..],
            &[100u8, 101, 102, 103],
            "the segment starts at its own chain_base (0 here), not at the block's \
             first byte"
        );
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            4,
            "the overlap is 4 bytes — not the span's whole length, not the request"
        );
    }

    /// A zero-length read is legal and dereferences nothing — the destination is
    /// NULL — and returns 0; a legal read starting past the end is also 0. The
    /// clamp is only ever reached with legal arguments, because `-2` is decided
    /// first (M4).
    #[test]
    fn zero_length_read_is_legal_with_a_null_destination() {
        let h = fresh_handle();
        let chain = chain_with(h, &[0x33u8; 8]);
        attach_image(h, ID1, &[sub(2, chain, 8, 0)]);

        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, std::ptr::null_mut(), 0) },
            0,
            "an empty read with a NULL destination is legal and returns 0"
        );
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 9, std::ptr::null_mut(), 0) },
            0,
            "an empty read past the end is still 0, not an error"
        );

        let mut out = Dst([0xAAu8; 4]);
        assert_aligned(&out);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 9, out.0.as_mut_ptr(), 4) },
            0,
            "a read starting past the block end reads nothing"
        );
        assert_eq!(out.0, [0xAA; 4], "past-the-end reads write nothing");
    }

    /// An `Uninitialized` span and a `FileBytes` span in one request are both
    /// served: zeros for the first (kernel storage-layer semantics; the Java
    /// shell never routes such a span here), the layer's own bytes for the
    /// second, and the counter moves by the `FileBytes` part only.
    #[test]
    fn uninitialized_then_file_bytes_serves_zeros_then_bytes() {
        let h = fresh_handle();
        let file = chain_with(h, &(200u8..208).collect::<Vec<u8>>());
        attach_image(h, ID1, &[sub(3, -1, 8, 0), sub(4, file, 8, 8)]);

        let mut out = Dst([0xAAu8; 16]);
        assert_aligned(&out);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 16) },
            16,
            "both spans are served, so the whole request is served"
        );
        assert!(
            out.0[..8].iter().all(|&byte| byte == 0),
            "the Uninitialized span reads as zero, not as the destination's old \
             content (the buffer was pre-filled with 0xAA)"
        );
        assert_eq!(
            &out.0[8..],
            &(200u8..208).collect::<Vec<u8>>()[..],
            "the FileBytes span reads from the layer's chain"
        );
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            8,
            "only the FileBytes span is counted"
        );
    }

    /// The `FileBytes` accounting runs before the 32-bit chain-offset refusal
    /// (M2): a block whose `Buffer` span sits deeper than `i32::MAX` is refused as
    /// `-12` (this path cannot reach those bytes) and still counts the
    /// `FileBytes` bytes the same request would have served.
    ///
    /// The huge lengths are declared only; attach stores the layout and nothing
    /// is allocated for it, so the test costs nothing.
    #[test]
    fn file_bytes_accounting_survives_a_beyond_32bit_chain_offset() {
        const HUGE: i64 = i32::MAX as i64 + 4096;
        let h = fresh_handle();
        let chain = chain_with(h, &[0x01u8; 8]);
        let file = chain_with(h, &(100u8..116).collect::<Vec<u8>>());
        attach_image(h, ID1, &[sub(2, chain, HUGE, 0), sub(4, file, 16, HUGE)]);

        let mut out = Dst([0xAAu8; 20]);
        assert_aligned(&out);
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, HUGE - 4, out.0.as_mut_ptr(), 20) },
            -12,
            "a span deeper than 2 GiB is 'not served by this path', not an illegal argument"
        );
        assert!(
            last_error().contains("32-bit"),
            "the refusal must name the offset limit rather than claim the bytes belong \
             to another block: {}",
            last_error()
        );
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            16,
            "the coverage count must not be lost to the chain-offset refusal"
        );
        assert_eq!(out.0, [0xAA; 20], "the refusal writes nothing");
    }

    /* -------------------------------------------------------------- *\
     * Block-level writes (LS-1 debt T1)                              *
     * -------------------------------------------------------------- */

    /// A write that straddles the seam of two `Buffer` sub-blocks: each half
    /// lands in its own chain, and the same range reads back byte for byte.
    #[test]
    fn put_into_writes_across_spans() {
        let bm = fresh_handle();
        let low = chain_with(bm, &[0u8; 64]);
        let high = chain_with(bm, &[0u8; 64]);
        attach_image(bm, ID1, &[sub(2, low, 64, 0), sub(2, high, 64, 64)]);

        let src = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06];
        assert_eq!(
            unsafe { gn_mem_put_into(bm, ID1, 62, src.as_ptr(), src.len() as i64) },
            6,
            "the write reports the bytes it stored"
        );

        // The seam is at block offset 64: two bytes went to the low chain, four
        // to the high one, and neither chain saw the other's bytes.
        let mut dst = Dst::<16>([0; 16]);
        assert_aligned(&dst);
        assert_eq!(
            unsafe { gn_mem_get_into(bm, ID1, 62, dst.0.as_mut_ptr(), 2) },
            2
        );
        assert_eq!(&dst.0[..2], &src[..2], "the low chain holds the first half");
        assert_eq!(
            unsafe { gn_mem_get_into(bm, ID1, 64, dst.0.as_mut_ptr(), 4) },
            4
        );
        assert_eq!(
            &dst.0[..4],
            &src[2..],
            "the high chain holds the second half"
        );
    }

    /// A `FileBytes` sub-block write is refused `-12`: the image names the
    /// segment's original chain (the chain the read path serves from), but the
    /// Java shell writes every `FileBytes` byte into the segment's layered
    /// chain. Writing through this image would overwrite the original bytes
    /// and silently diverge from what Java reads back, so the refusal — like
    /// the `Uninitialized` one — is the honest answer until a caller can
    /// mirror both chains. Verified through `gn_chained_get` on the original
    /// chain itself: the refusal must leave every byte untouched.
    #[test]
    fn put_into_refuses_file_bytes_bytes() {
        let bm = fresh_handle();
        let original = chain_with(bm, &[0u8; 32]);
        attach_image(bm, ID1, &[sub_at(4, original, 4, 0, 8)]);

        let src = [0x09u8, 0x08, 0x07];
        let code = unsafe { gn_mem_put_into(bm, ID1, 1, src.as_ptr(), 3) };
        assert_eq!(
            code, -12,
            "a file-bytes range is not writable through the read image"
        );
        let message = last_error();
        assert!(
            message.contains("file-bytes") && message.contains("layered chain"),
            "the refusal must say why: {message}"
        );

        let mut chain = [0u8; 32];
        assert_eq!(
            unsafe { gn_chained_get(bm, original, 0, chain.as_mut_ptr(), 32) },
            GN_OK
        );
        assert_eq!(
            &chain, &[0u8; 32],
            "the refused write stored nothing in the original chain"
        );
    }

    /// Writing an `Uninitialized` range is a structural change, not a byte
    /// write: the refusal names it and stores nothing.
    #[test]
    fn put_into_refuses_uninitialized_bytes() {
        let bm = fresh_handle();
        attach_image(bm, ID1, &[sub(3, -1, 16, 0)]);
        let src = [0x5Au8; 4];
        let code = unsafe { gn_mem_put_into(bm, ID1, 0, src.as_ptr(), 4) };
        assert_eq!(
            code, -12,
            "an uninitialized range is not in this block's chains"
        );
        let message = last_error();
        assert!(
            message.contains("uninitialized") && message.contains("structural change"),
            "the refusal must say why: {message}"
        );
        let mut dst = Dst::<16>([0xAA; 16]);
        assert_eq!(
            unsafe { gn_mem_get_into(bm, ID1, 0, dst.0.as_mut_ptr(), 4) },
            4,
            "the block still reads, as zeros"
        );
        assert_eq!(&dst.0[..4], &[0u8; 4], "the refused write stored nothing");
    }

    /// The write path's argument checks, mirroring the reader's order: handle
    /// first, then offset, length, the pointer, and finally the block id.
    #[test]
    fn put_into_rejects_bad_arguments() {
        let bm = fresh_handle();
        let chain = chain_with(bm, &[0x11u8; 8]);
        attach_image(bm, ID1, &[sub(2, chain, 8, 0)]);
        let src = [0x22u8; 8];

        assert_eq!(
            unsafe { gn_mem_put_into(bm, ID1, -1, src.as_ptr(), 8) },
            -2,
            "a negative offset is an illegal argument"
        );
        assert_eq!(
            unsafe { gn_mem_put_into(bm, ID1, 0, src.as_ptr(), -1) },
            -2,
            "a negative length is an illegal argument"
        );
        assert_eq!(
            unsafe { gn_mem_put_into(bm, ID1, 0, std::ptr::null(), 8) },
            -2,
            "a null source with a positive length is illegal"
        );
        assert_eq!(
            unsafe { gn_mem_put_into(bm, ID2, 0, src.as_ptr(), 8) },
            -2,
            "an unattached block id is an illegal argument"
        );
        assert_eq!(
            unsafe { gn_mem_put_into(u64::MAX, ID1, -1, std::ptr::null(), -1) },
            -1,
            "a dead handle is -1 even when the arguments are illegal too"
        );

        // A zero-length write dereferences nothing, so a NULL source is legal
        // and the range is not even resolved.
        assert_eq!(
            unsafe { gn_mem_put_into(bm, ID1, 0, std::ptr::null(), 0) },
            0,
            "a zero-length write is legal with a null source"
        );

        // Non-vacuous: nothing above wrote, and the same arguments below do.
        let mut dst = Dst::<8>([0; 8]);
        assert_eq!(
            unsafe { gn_mem_get_into(bm, ID1, 0, dst.0.as_mut_ptr(), 8) },
            8
        );
        assert_eq!(&dst.0[..8], &[0x11u8; 8], "the refusals stored nothing");
        assert_eq!(unsafe { gn_mem_put_into(bm, ID1, 0, src.as_ptr(), 8) }, 8);
        assert_eq!(
            unsafe { gn_mem_get_into(bm, ID1, 0, dst.0.as_mut_ptr(), 8) },
            8
        );
        assert_eq!(&dst.0[..8], &[0x22u8; 8], "the legal write did store");
    }
}

/* ------------------------------------------------------------------ *
 * T1 LS-1 U4 (A12): read-only mirror queries for the structure planner
 * ------------------------------------------------------------------ */

/// U4: the attached image of `block_id` in wire form, or `None` when the block
/// has no image in this manager.
///
/// The V3 rows do not persist a `FileBytes` segment's *chain* (only the
/// fileBytes id and the offset inside the layer chain), so the structure
/// planner reads the chain id back from the image the shell already attached
/// instead of inventing one. Read-only: it never opens a chain, never takes an
/// owner reference and never changes the store generation.
pub(crate) fn struct_image_subs(bm: u64, block_id: i32) -> Option<Vec<GnMemSub>> {
    let mut registry = stores();
    let store = registry.get_mut(&bm)?;
    let image = store.images.get(&block_id)?;
    Some(
        image
            .sub_blocks()
            .iter()
            .map(|sub| GnMemSub {
                kind: sub.kind as u8 as u32,
                chain_id: sub.chain_id,
                byte_len: sub.byte_len,
                block_offset: sub.block_offset as u64,
                chain_base: sub.chain_base as u64,
            })
            .collect(),
    )
}

/// U4: every block id that currently has an attached image in this manager.
///
/// `initializeBlocks` (`gn_mem_rebuild_from_tables`) uses it to detach the
/// images whose block row the tables no longer carry, so the mirror never keeps
/// a block the tables dropped.
pub(crate) fn struct_attached_blocks(bm: u64) -> Vec<i32> {
    let mut registry = stores();
    match registry.get_mut(&bm) {
        Some(store) => store.images.keys().copied().collect(),
        None => Vec::new(),
    }
}

/* ------------------------------------------------------------------ *
 * FileBytes layered write (U5, A14/A15)
 * ------------------------------------------------------------------ */

/// One write target: the resolved span, plus — for a `FileBytes` span whose
/// layer carries a chain record — the original chain it shadows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteTarget {
    pub(crate) span: Span,
    shadow: Option<ShadowSource>,
}

/// The layered chain a `FileBytes` write lands in and the original chain it
/// prefills from, with the layer length that bounds both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShadowSource {
    original_chain_id: i32,
    layered_chain_id: i32,
    layer_size: i64,
}

/// The layer record of `block_id` whose *original* chain is `chain_id`.
///
/// `None` means no record covers that layer: its `FileBytes` writes stay `-12`
/// and its reads stay served from the original chain alone.
fn shadow_source(bm: u64, block_id: i32, chain_id: i32) -> Option<ShadowSource> {
    let registry = stores();
    registry
        .get(&bm)
        .and_then(|store| store.file_bytes_chains.get(&block_id))
        .and_then(|records| {
            records
                .iter()
                .find(|record| record.original_chain_id == chain_id)
        })
        .map(|record| ShadowSource {
            original_chain_id: record.original_chain_id,
            layered_chain_id: record.layered_chain_id,
            layer_size: record.layer_size,
        })
}

/// The layer records of `block_id`, copied out so no registry lock is held
/// while the chains are used. Empty for an unattached block, or one with no
/// records.
fn block_file_bytes_chains(bm: u64, block_id: i32) -> Vec<GnMemFileBytesChain> {
    let registry = stores();
    registry
        .get(&bm)
        .and_then(|store| store.file_bytes_chains.get(&block_id))
        .cloned()
        .unwrap_or_default()
}

/// The real length of chain `id` in `bm`, or why it cannot be asked.
///
/// Used only by the record push: it takes no reference and opens nothing, so a
/// chain the image does not own stays untouched.
fn chain_length(bm: u64, id: i32) -> Result<i64, String> {
    let mut reason = String::new();
    let outcome = with_bm(bm, |m| {
        m.with_chained(id, |_, chained| Ok(i64::from(chained.length())))
            .map_err(|error| {
                reason = error.message().to_string();
                GN_MEM_UNAVAILABLE
            })
    });
    match outcome {
        Ok(length) => Ok(length),
        Err(_) => Err(if reason.is_empty() {
            format!("chain {} is not open in this manager", id)
        } else {
            reason
        }),
    }
}

/// The data nodes `[start, end)` touches in a layer of `layer_size` bytes with
/// `data_space` payload bytes per node, as `(node index, node start, node end)`
/// in layer offsets. `node end` is clamped to `layer_size`, because the last
/// node of a layer is a partial node (Java's `ChainedBuffer` clamps the same
/// way: `Math.min(size, dataSpace * (index + 1))` via its length check).
fn layer_nodes(start: i64, end: i64, data_space: i64, layer_size: i64) -> Vec<(i64, i64, i64)> {
    let mut nodes = Vec::new();
    if end <= start || data_space <= 0 {
        return nodes;
    }
    let first = start / data_space;
    let last = (end - 1) / data_space;
    for node in first..=last {
        let node_start = node * data_space;
        if node_start >= layer_size {
            break;
        }
        let node_end = ((node + 1) * data_space).min(layer_size);
        if node_end > node_start {
            nodes.push((node, node_start, node_end));
        }
    }
    nodes
}

/// The layered chain's payload-per-node geometry, checked against the record.
///
/// The record's `layer_size` must still be the chain's real length: a chain
/// that shrank or grew since the push would make the node windows and the
/// prefill extents describe bytes that are not the layer's. Out of range is
/// `-13` (the chain is not the layer this block writes to right now), never a
/// silent write into a chain of another shape.
fn layer_data_space(bm: u64, layered: i32, layer_size: i64) -> Result<i64, String> {
    let mut reason = String::new();
    let outcome = with_bm(bm, |m| {
        m.with_chained(layered, |_, chained| Ok(chained.shape()))
            .map_err(|error| {
                reason = error.message().to_string();
                GN_MEM_UNAVAILABLE
            })
    });
    match outcome {
        Ok(shape) => {
            if i64::from(shape.size) != layer_size || shape.data_space <= 0 {
                Err(format!(
                    "layered chain {} is {} byte(s) with {} byte(s) per node, but its \
                     layer record says {}",
                    layered, shape.size, shape.data_space, layer_size
                ))
            } else {
                Ok(i64::from(shape.data_space))
            }
        }
        Err(_) => Err(if reason.is_empty() {
            format!("chain {} is not open in this manager", layered)
        } else {
            reason
        }),
    }
}

/// The allocation state of the nodes `nodes` names: one `data_table` slot per
/// node, `>= 0` when the node is allocated. A slot past the table is reported
/// as unallocated (`-1`), which is what the `put`/`get` that follows then
/// refuses or serves from the original — the geometry check above makes that
/// case unreachable for a chain of the recorded length.
fn layer_slots(bm: u64, layered: i32, nodes: &[(i64, i64, i64)]) -> Result<Vec<i32>, String> {
    let first = match nodes.first() {
        Some(node) => node.0 as usize,
        None => return Ok(Vec::new()),
    };
    let last = match nodes.last() {
        Some(node) => node.0 as usize,
        None => return Ok(Vec::new()),
    };
    let mut reason = String::new();
    let outcome = with_bm(bm, |m| {
        m.with_chained(layered, |_, chained| {
            let table = chained.data_table();
            Ok((first..=last)
                .map(|index| table.get(index).copied().unwrap_or(-1))
                .collect::<Vec<i32>>())
        })
        .map_err(|error| {
            reason = error.message().to_string();
            GN_MEM_UNAVAILABLE
        })
    });
    match outcome {
        Ok(slots) => Ok(slots),
        Err(_) => Err(if reason.is_empty() {
            format!("chain {} is not open in this manager", layered)
        } else {
            reason
        }),
    }
}

/// Write `piece` into the *layered* chain of `span`, prefilling every data node
/// it touches that is still unallocated from the layer's original chain (U5,
/// R3).
///
/// Java allocates a missing data node on write inside
/// `ChainedBuffer.getBuffer(index)`, and for a `FileBytes` layer the new node is
/// initialized from the original chain over the node's **whole** extent
/// (`FileBytesAdapterV0.initializeAllocatedBuffer`, `FileBytesAdapterV0.java:
/// 116-136`). Byte-granular shadowing would give the same bytes for the written
/// piece but zeros — or stale bytes — for the rest of the node, so the prefill
/// is node-granular on purpose.
///
/// The chain is never written through the original id: that chain is shared,
/// read-only state of the file, and a write there would be visible outside the
/// `FileBytes`. A layered chain that cannot be read, is not the recorded length,
/// or is not open is `-13` — the bytes are this block's but native cannot reach
/// the layer (R15).
fn put_layered(bm: u64, span: &Span, shadow: ShadowSource, piece: &[u8]) -> Result<(), i32> {
    let layered = shadow.layered_chain_id;
    let original = shadow.original_chain_id;
    let layer_size = shadow.layer_size;
    let start = span.chain_offset;
    let end = start + span.len;
    let data_space = match layer_data_space(bm, layered, layer_size) {
        Ok(data_space) => data_space,
        Err(reason) => {
            return Err(unavailable(&format!(
                "layered chain {} could not take {} byte(s) at chain offset {}: {}",
                layered, span.len, start, reason
            )))
        }
    };
    let nodes = layer_nodes(start, end, data_space, layer_size);
    let slots = match layer_slots(bm, layered, &nodes) {
        Ok(slots) => slots,
        Err(reason) => {
            return Err(unavailable(&format!(
                "layered chain {} could not take {} byte(s) at chain offset {}: {}",
                layered, span.len, start, reason
            )))
        }
    };
    // The prefill extents, one per node that is still unallocated. Computed
    // before the write so the allocation decision and the write are one step.
    let prefills: Vec<(i64, i64)> = nodes
        .iter()
        .zip(&slots)
        .filter(|(_, slot)| **slot < 0)
        .map(|((_, node_start, node_end), _)| (*node_start, *node_end))
        .collect();
    let mut reason = String::new();
    let outcome = with_bm(bm, |m| {
        for (node_start, node_end) in &prefills {
            let mut shadow_bytes = vec![0u8; (*node_end - *node_start) as usize];
            m.with_chained(original, |m, source| {
                source.get_into(m, *node_start as i32, &mut shadow_bytes)
            })
            .map_err(|error| {
                reason = error.message().to_string();
                GN_MEM_UNAVAILABLE
            })?;
            m.with_chained(layered, |m, target| {
                target.put(m, *node_start as i32, &shadow_bytes)
            })
            .map_err(|error| {
                reason = error.message().to_string();
                GN_MEM_UNAVAILABLE
            })?;
        }
        m.with_chained(layered, |m, target| target.put(m, start as i32, piece))
            .map_err(|error| {
                reason = error.message().to_string();
                GN_MEM_UNAVAILABLE
            })?;
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(()),
        Err(_) => Err(unavailable(&format!(
            "layered chain {} could not take {} byte(s) at chain offset {} (original chain \
             {}): {}",
            layered,
            span.len,
            start,
            original,
            if reason.is_empty() {
                "manager closed or unavailable"
            } else {
                reason.as_str()
            }
        ))),
    }
}

/// Read `piece` from the layered chain of `span`, node by node: an allocated
/// node is answered by the layered chain, an unallocated one by the original
/// chain at the same layer offset (U5, R4).
///
/// Java's `ChainedBuffer.getBuffer(index)` answers a missing node from its
/// shadow `DataSource` for exactly the requested range and does not allocate it
/// (`getBuffer` returns the shadow buffer, no `addBuffer`), so a read never
/// turns a sparse layer into an allocated one. The node split here is the same
/// one the write path uses; a layered chain that is not open or no longer has
/// the recorded length is `-13`, never a silent read of the original (a layered
/// chain is the only place a write could have landed, so "cannot read the
/// layered chain" is not the same statement as "the bytes are the original's").
fn read_file_bytes_layer(
    bm: u64,
    span: &Span,
    shadow: ShadowSource,
    piece: &mut [u8],
) -> Result<(), i32> {
    let layered = shadow.layered_chain_id;
    let original = shadow.original_chain_id;
    let layer_size = shadow.layer_size;
    let start = span.chain_offset;
    let end = start + span.len;
    let data_space = match layer_data_space(bm, layered, layer_size) {
        Ok(data_space) => data_space,
        Err(reason) => {
            return Err(unavailable(&format!(
                "layered chain {} could not serve {} byte(s) at chain offset {}: {}",
                layered, span.len, start, reason
            )))
        }
    };
    let nodes = layer_nodes(start, end, data_space, layer_size);
    let slots = match layer_slots(bm, layered, &nodes) {
        Ok(slots) => slots,
        Err(reason) => {
            return Err(unavailable(&format!(
                "layered chain {} could not serve {} byte(s) at chain offset {}: {}",
                layered, span.len, start, reason
            )))
        }
    };
    let mut reason = String::new();
    let outcome = with_bm(bm, |m| {
        for ((_, node_start, node_end), slot) in nodes.iter().zip(&slots) {
            let low = start.max(*node_start);
            let high = end.min(*node_end);
            if low >= high {
                continue;
            }
            let range = (low - start) as usize..(high - start) as usize;
            if *slot >= 0 {
                m.with_chained(layered, |m, chained| {
                    chained.get_into(m, low as i32, &mut piece[range])
                })
                .map_err(|error| {
                    reason = error.message().to_string();
                    GN_MEM_UNAVAILABLE
                })?;
            } else {
                m.with_chained(original, |m, source| {
                    source.get_into(m, low as i32, &mut piece[range])
                })
                .map_err(|error| {
                    reason = error.message().to_string();
                    GN_MEM_UNAVAILABLE
                })?;
            }
        }
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(()),
        Err(_) => Err(unavailable(&format!(
            "layered chain {} could not serve {} byte(s) at chain offset {} (original chain \
             {}): {}",
            layered,
            span.len,
            start,
            original,
            if reason.is_empty() {
                "manager closed or unavailable"
            } else {
                reason.as_str()
            }
        ))),
    }
}

/// Body of [`gn_mem_set_file_bytes_chains`], inside the panic guard.
fn set_file_bytes_chains_at(
    bm: u64,
    block_id: i32,
    chains: *const GnMemFileBytesChain,
    count: i32,
    expected_epoch: Option<u64>,
) -> i32 {
    if let Err(code) = check_handle(bm) {
        return code;
    }
    if count < 0 {
        return illegal_arg(&format!("negative layer count {}", count));
    }
    let count = count as usize;
    if count > MAX_FILE_BYTES_LAYERS {
        // Bounded before the slice exists, like `decode_image` does for sub-blocks.
        return illegal_arg(&format!(
            "layer count {} exceeds the limit of {}",
            count, MAX_FILE_BYTES_LAYERS
        ));
    }
    if count == 0 {
        // A push of no layers clears the block's records. Always safe: clearing
        // only narrows writes back to `-12` and reads back to the original.
        let mut registry = stores();
        let store = registry.entry(bm).or_default();
        if store.file_bytes_chains.remove(&block_id).is_some() {
            store.generation = store.generation.wrapping_add(1);
        }
        return GN_OK;
    }
    if chains.is_null() {
        return illegal_arg("null layer array");
    }
    if chains as usize % std::mem::align_of::<GnMemFileBytesChain>() != 0 {
        return illegal_arg("misaligned layer array");
    }
    // Safety: `chains` was checked non-NULL and aligned and `count` is in
    // `1..=MAX_FILE_BYTES_LAYERS`, so the caller's contract is `count`
    // initialised records.
    let raw = unsafe { slice::from_raw_parts(chains, count) };
    let mut records: Vec<GnMemFileBytesChain> = Vec::with_capacity(raw.len());
    let mut seen: BTreeSet<i32> = BTreeSet::new();
    for (index, entry) in raw.iter().enumerate() {
        if entry.layer < 0 {
            return illegal_arg(&format!(
                "layer record {} has negative layer {}",
                index, entry.layer
            ));
        }
        if let Some(last) = records.last() {
            if entry.layer <= last.layer {
                return illegal_arg(&format!(
                    "layer record {} names layer {}, which is not after the previous layer {}",
                    index, entry.layer, last.layer
                ));
            }
        }
        if entry.original_chain_id < 0 || entry.layered_chain_id < 0 {
            return illegal_arg(&format!(
                "layer record {} names a negative chain id (original {}, layered {})",
                index, entry.original_chain_id, entry.layered_chain_id
            ));
        }
        if entry.original_chain_id == entry.layered_chain_id {
            return illegal_arg(&format!(
                "layer record {} uses chain {} as both its original and its layered chain",
                index, entry.original_chain_id
            ));
        }
        if entry.layer_size <= 0 || entry.layer_size > i64::from(i32::MAX) {
            return illegal_arg(&format!(
                "layer record {} has layer size {}, which is not a positive ChainedBuffer length",
                index, entry.layer_size
            ));
        }
        if !seen.insert(entry.original_chain_id) || !seen.insert(entry.layered_chain_id) {
            return illegal_arg(&format!(
                "layer record {} reuses a chain id: a chain belongs to exactly one layer role",
                index
            ));
        }
        records.push(*entry);
    }
    // The records must describe the image that is attached right now: the block
    // must have one at all, and every `FileBytes` segment must lie inside the
    // layer its record names. A segment whose layer has no record is left alone
    // (it keeps refusing with `-12`); a segment that runs past its layer's
    // record would be written where the layer has no bytes.
    {
        let registry = stores();
        let store = match registry.get(&bm) {
            Some(store) => store,
            None => return illegal_arg(&format!("block {} is not attached", block_id)),
        };
        let image = match store.images.get(&block_id) {
            Some(image) => image,
            None => return illegal_arg(&format!("block {} is not attached", block_id)),
        };
        for span in image
            .sub_blocks()
            .iter()
            .filter(|span| matches!(span.kind, SubKind::FileBytes | SubKind::FileBytesLive))
        {
            let record = match records
                .iter()
                .find(|record| record.original_chain_id == span.chain_id)
            {
                Some(record) => record,
                None => continue,
            };
            // A FileBytes sub-block's window in its layer chain starts at
            // `chain_base` (resolve re-bases to `chain_base + local`, and a
            // segment's first byte is local 0), so that is what must fit.
            let fits = span
                .chain_base
                .checked_add(span.byte_len)
                .is_some_and(|end| end <= record.layer_size);
            if !fits {
                return illegal_arg(&format!(
                    "block {} file-bytes segment at chain offset {} for {} byte(s) does not \
                     fit layer {} (original chain {}) of {} byte(s)",
                    block_id,
                    span.chain_base,
                    span.byte_len,
                    record.layer,
                    record.original_chain_id,
                    record.layer_size
                ));
            }
        }
    }
    // Take one owner reference per layered chain first. The original chains are
    // already owned by the image; the layered ones are new to the store, so they
    // must stay open for as long as the records do (a detach or a replaced image
    // releases them through `owned`). Opening first also means a layered chain
    // the shell has closed can be rebuilt from its pages, exactly like a chain
    // the image names.
    let layered_ids: BTreeSet<i32> = records
        .iter()
        .map(|record| record.layered_chain_id)
        .collect();
    let (owned, unavailable_ids) = match open_chains(bm, &layered_ids) {
        Ok(sets) => sets,
        Err(code) => return code,
    };
    if let Some(missing) = unavailable_ids.iter().next() {
        // Nothing was kept: every ref this call took is given back, and the
        // records are not stored, so a half-configured layer set never applies.
        release_chains(bm, &owned);
        return illegal_arg(&format!("layered chain {} could not be opened", missing));
    }
    // Both chains of every record must be readable and really as long as the
    // record says: a write prefills from the original and lands in the layered
    // chain over exactly `layer_size` bytes, so a chain of another length would
    // put the layer's tail in the wrong place.
    for record in &records {
        for (id, named) in [
            (record.original_chain_id, "original"),
            (record.layered_chain_id, "layered"),
        ] {
            match chain_length(bm, id) {
                Ok(length) if length == record.layer_size => {}
                Ok(length) => {
                    release_chains(bm, &owned);
                    return illegal_arg(&format!(
                        "layer {} {} chain {} is {} byte(s), but its record says {}",
                        record.layer, named, id, length, record.layer_size
                    ));
                }
                Err(reason) => {
                    release_chains(bm, &owned);
                    return illegal_arg(&format!(
                        "layer {} {} chain {} cannot be read: {}",
                        record.layer, named, id, reason
                    ));
                }
            }
        }
    }
    let stored = {
        let mut registry = stores();
        let store = registry.entry(bm).or_default();
        if !store.images.contains_key(&block_id)
            || expected_epoch.is_some_and(|epoch| store.image_epoch.get(&block_id) != Some(&epoch))
        {
            // The image went away (or was replaced) between validation and
            // here; `detach`/the replace would have removed the records anyway.
            false
        } else {
            store
                .owned
                .entry(block_id)
                .or_default()
                .extend(owned.iter().copied());
            store.file_bytes_chains.insert(block_id, records);
            store.generation = store.generation.wrapping_add(1);
            true
        }
    };
    if !stored {
        release_chains(bm, &owned);
        return illegal_arg(&format!("block {} is not attached", block_id));
    }
    GN_OK
}

/// Push (or clear) the `FileBytes` layer records of `block_id` (U5).
///
/// `chains[0..count]` is the block's layers, in strictly ascending `layer`
/// order; each record pairs the layer's original chain (what the image names and
/// the read path shadows) with its layered chain (where a write lands) and the
/// layer length both chains must have. The array is copied: the caller's
/// storage is not held after the call.
///
/// `count == 0` clears the block's records (writes fall back to `-12`, reads to
/// the original alone); any `count` is accepted for an attached block whose
/// older records it replaces. A block that is not attached, a negative `count`,
/// a misaligned or NULL array, a record with a negative layer or chain id, a
/// repeated layer, a non-ascending layer, a chain id used twice, a non-positive
/// or over-`i32` layer size, a segment that does not fit its layer's record, or
/// a chain whose length differs from the record is `-2` and leaves the previous
/// records in place. A layered chain that cannot be opened is `-2` too.
///
/// This is mirror state: it is dropped by the next [`gn_mem_attach`] /
/// [`gn_mem_reload`] of the block, by [`gn_mem_detach`], and by a later call
/// with `count == 0`.
#[no_mangle]
pub extern "C" fn gn_mem_set_file_bytes_chains(
    bm: u64,
    block_id: i32,
    chains: *const GnMemFileBytesChain,
    count: i32,
) -> i32 {
    ffi_body!({ set_file_bytes_chains_at(bm, block_id, chains, count, None) })
}

/// Whether `block_id` currently carries `FileBytes` layer records (U5).
///
/// `1` when at least one record is stored, `0` when it is not (including a block
/// with no image), and `-1` for a handle that does not resolve. A probe, not a
/// guarantee: the shell compares it with its own
/// `canRouteFileBytesWrite` state to know whether a write can be routed at all.
#[no_mangle]
pub extern "C" fn gn_mem_has_file_bytes_chains(bm: u64, block_id: i32) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        let present = stores().get(&bm).is_some_and(|store| {
            store
                .file_bytes_chains
                .get(&block_id)
                .is_some_and(|records| !records.is_empty())
        });
        if present {
            1
        } else {
            0
        }
    })
}
