//! `gn_mem_*` C ABI — LS-1 mem M1: the memory-block image mirror.
//!
//! `MemoryBlockDB` splits one block into an ordered run of sub-blocks, each
//! living at a within-block offset over its own chain ([`super::mem`]). At open
//! time — and after every structural change — Java pushes that image down here,
//! so the read path can resolve `(block, offset, len)` to `(chain, chain_offset,
//! len)` segments without Java ever walking the sub-block table again. This
//! module carries the image in, serves reads out of it ([`gn_mem_get_into`]), and
//! reports the `FileBytes` coverage gap ([`gn_mem_file_bytes_hits`]).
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
//! * A read whose span set touches a `FileBytes` or mapped sub-block writes
//!   **nothing** and returns `-12` (R9). Plan T3 said "fill zeros" for
//!   `FileBytes`; that was overridden — zeros are silently wrong bytes, and Java
//!   re-reads those ranges on its own path. The `FileBytes` bytes it would have
//!   needed are added to [`MemStore::file_bytes_hits`] first (design D4: the
//!   counter is the only way "we think we covered it" stops being an assumption);
//!   mapped spans are refused without being counted, since they are not
//!   `FileBytes` and the mapped path stays in Java (design D5).
//! * The whole span set is validated before the first byte moves, so no failure
//!   path can leave a half-written destination — with one deliberate exception: a
//!   `Buffer` chain that the image names but that can no longer serve its range
//!   (closed, deleted or too short) is discovered only when that span is read.
//!   That is a stale image, i.e. a bug on the pushing side; the call then returns
//!   `-12` and Java falls back and re-reads the range, discarding whatever prefix
//!   had been copied. Pre-validating instead would mean opening every chain
//!   twice, so the cheaper order is kept and the window is documented rather than
//!   hidden.
//!
//! `out` must be 8-byte aligned (`align_of::<u64>()`) when `len > 0`: the count is
//! an `i64` and the destination the Java side passes is an `Arena` segment, so the
//! alignment is already there, and checking it turns a silently slow or UB-adjacent
//! copy into `-2`. Chain offsets are `i32` in both layers (R10): a span whose
//! `chain_offset` does not fit is `-2`, not a truncated read.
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
//! bytes are not served by this block (a `FileBytes` or mapped sub-block). The
//! handle is checked **first**, so a bad handle is never reported as a bad
//! argument. A Rust panic (which must not cross the boundary) still maps to the
//! crate-wide `GN_E_INTERNAL` (-101) through `ffi_body!`; that is the only other
//! code the lifecycle entry points can return. [`gn_mem_get_into`] returns a byte
//! count instead of `0`, and widens that same -101 into the count's `i64`.
//!
//! These codes are a namespace of their own and they collide by value with the
//! crate-wide table: `-1` is also `GN_E_IO`, `-2` is also `GN_E_EOF` and `-12` is
//! also `GN_E_NO_SUCH_ELEMENT` (`ffi_bmgr.rs:27-31`). The Java shell therefore
//! has to translate per entry point (`gn_mem_*` → "bad handle" / "bad argument" /
//! "not in this block") and must **not** run `gn_last_error` through the generic
//! `GN_E_IO` / `GN_E_EOF` description mapping, which would report a stale manager
//! as an I/O failure. That is also why no crate error code may leak out of this
//! module: a chain that cannot serve its span is reported as `-12`, never as the
//! kernel's `GN_E_ILLEGAL_STATE`.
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

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::sync::{LazyLock, Mutex, MutexGuard};

use super::ffi_bmgr::{ffi_body, with_bm};
use super::mem::{BlockImage, Span, SubBlock, SubKind};
// `ffi_body!` expands to `catch_unwind` / `AssertUnwindSafe` / `set_err` /
// `GN_E_INTERNAL` at the *call* site, so this module names them itself.
use crate::{set_err, GN_E_INTERNAL, GN_OK};

/// The handle does not resolve to a live buffer manager.
const GN_MEM_BAD_HANDLE: i32 = -1;
/// An argument is illegal: bad count/pointer pair, unknown `kind`, bad layout.
const GN_MEM_ILLEGAL_ARG: i32 = -2;
/// The bytes are not served by this block: they live in a `FileBytes` or mapped
/// sub-block (R9).
///
/// Deliberately not `-3..-8`: those values are `GN_E_CLOSED`,
/// `GN_E_ILLEGAL_ARG`, `GN_E_NO_SUCH_ELEMENT`, `GN_E_CANCELLED`,
/// `GN_E_ILLEGAL_STATE` and `GN_E_FILE_NOT_FOUND` in the crate-wide table, and
/// the mem ABI's Java shell must not have to tell two meanings of `-5` apart.
const GN_MEM_NOT_IN_BLOCK: i32 = -12;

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
/// array of structs (`#[repr(C)]`: `kind`+`pad` = 4 bytes, then `chain_id`,
/// `byte_len`, `block_offset` at their natural offsets, size 24, align 8).
///
/// `pad` keeps the C layout free of implicit padding so the Java side and the
/// Rust side cannot disagree about where `chain_id` starts. `kind` is the
/// persisted `V3_SUB_TYPE_COL` value — `0 = BitMapped`, `1 = ByteMapped`,
/// `2 = Buffer`, `3 = Uninitialized`, `4 = FileBytes`
/// (`MemoryMapDBAdapterV3.java:54-58`), the same order as
/// [`SubKind`]'s discriminants.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemSub {
    pub kind: u8,
    pub pad: [u8; 3],
    pub chain_id: i32,
    pub byte_len: i64,
    pub block_offset: i64,
}

/// The block images one manager handle carries.
///
/// `images` is keyed by Java's block id (`MemoryBlockDB` id); [`gn_mem_attach`]
/// and [`gn_mem_reload`] replace an existing entry rather than accumulating one.
/// `file_bytes_hits` counts the bytes that fell on a `FileBytes` sub-block; only
/// the read path (Task 3) touches it, and it is per handle because the Java
/// counter `memFileBytesHits` is per program database.
#[derive(Debug, Default)]
pub struct MemStore {
    pub images: HashMap<i32, BlockImage>,
    pub file_bytes_hits: u64,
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
fn stores() -> MutexGuard<'static, HashMap<u64, MemStore>> {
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
        let kind = match SubKind::from_u8(sub.kind) {
            Some(kind) => kind,
            None => {
                return Err(illegal_arg(&format!(
                    "sub-block {} has unknown kind {}",
                    index, sub.kind
                )))
            }
        };
        entries.push(SubBlock {
            kind,
            chain_id: sub.chain_id,
            byte_len: sub.byte_len,
            block_offset: sub.block_offset,
        });
    }
    BlockImage::new(entries).map_err(|message| illegal_arg(&message))
}

/// Shared body of [`gn_mem_attach`] and [`gn_mem_reload`]: validate, then
/// replace the image for `block_id`.
///
/// The image is built and validated **before** the registry is touched, so a
/// refused layout leaves the previous image — if any — in place; that is what
/// makes `reload` safe to call after every structural change.
fn put_image(bm: u64, block_id: i32, subs: *const GnMemSub, count: i32) -> i32 {
    if let Err(code) = check_handle(bm) {
        return code;
    }
    let image = match decode_image(subs, count) {
        Ok(image) => image,
        Err(code) => return code,
    };
    stores()
        .entry(bm)
        .or_default()
        .images
        .insert(block_id, image);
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
#[no_mangle]
pub extern "C" fn gn_mem_detach(bm: u64, block_id: i32) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if let Some(store) = stores().get_mut(&bm) {
            store.images.remove(&block_id);
        }
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * Read path
 * ------------------------------------------------------------------ */

/// Resolve a block-relative read and decide, before a byte moves, whether it can
/// be served at all (R9).
///
/// The returned span vector is owned, so the registry lock is gone by the time
/// the copy runs; a read therefore never holds two locks, and the span set and
/// [`MemStore::file_bytes_hits`] always move together.
///
/// * An unattached `block_id` is `-2`: a block id the manager never pushed is an
///   illegal argument, not "these bytes are elsewhere". `offset >= block_len`
///   never reaches here as an error — [`BlockImage::resolve`] clamps it to an
///   empty span set, which the caller turns into a count of `0` (R3).
/// * A span whose chain offset does not fit `i32` is `-2` (R10: Java's
///   `ChainedBuffer` addresses with `int`, so 2 GiB is an existing invariant of
///   both layers, not a limit this ABI invents).
/// * Any `FileBytes` span: its length is added to the handle's
///   `file_bytes_hits` and then the read is refused with `-12` — the counter is
///   the M1 coverage assertion (design D4), and the write must not start, because
///   zeros in place of `FileBytes` bytes would be silently wrong (R9).
/// * Any mapped span: `-12` without counting (R9). `FileBytes` is checked first,
///   so a request that touches both is counted and refused, never silently
///   half-served.
fn plan_read(bm: u64, block_id: i32, offset: i64, len: i64) -> Result<Vec<Span>, i32> {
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
    for span in &spans {
        if i32::try_from(span.chain_offset).is_err() {
            return Err(illegal_arg(&format!(
                "chain offset {} does not fit the 32-bit ChainedBuffer offsets",
                span.chain_offset
            )));
        }
    }
    let file_bytes: i64 = spans
        .iter()
        .filter(|span| span.kind == SubKind::FileBytes)
        .map(|span| span.len)
        .sum();
    if file_bytes > 0 {
        // Saturating: the counter is a diagnostic, so wrapping it around in a
        // long-lived program would be the one way it could lie.
        store.file_bytes_hits = store.file_bytes_hits.saturating_add(file_bytes as u64);
        return Err(not_in_block(&format!(
            "{} FileBytes byte(s) at block offset {} are not served by this block",
            file_bytes, offset
        )));
    }
    if let Some(span) = spans
        .iter()
        .find(|span| matches!(span.kind, SubKind::BitMapped | SubKind::ByteMapped))
    {
        return Err(not_in_block(&format!(
            "block {} offset {} is a {:?} sub-block; its mapped bytes are not this block's bytes",
            block_id, offset, span.kind
        )));
    }
    Ok(spans)
}

/// Copy `spans` into `dst`, in block order.
///
/// `dst` is exactly the resolved length, so `position` always lands on a span
/// boundary. A `Buffer` span is read through its own chain handle —
/// `Bm::with_chained` takes the handle out of the registry and puts it back on
/// every path, so a failed read cannot leave a chain open or a page locked, and
/// this function never owns a handle it has to remember to release.
/// `Uninitialized` is filled with zeros, which is its actual content rather than
/// a placeholder for something missing. `FileBytes` and the mapped kinds never
/// reach here: [`plan_read`] refuses them.
///
/// A chain failure is reported as `-12` with the underlying message, never as the
/// kernel's own error code: the mem namespace is closed over `{0, -1, -2, -12}`
/// (R8) and a Java caller that got `-5` here would read it as `GN_E_ILLEGAL_STATE`
/// from a different table.
fn write_spans(bm: u64, spans: &[Span], dst: &mut [u8]) -> Result<(), i32> {
    let mut position = 0usize;
    for span in spans {
        let end = position + span.len as usize;
        match span.kind {
            SubKind::Buffer => {
                let offset = span.chain_offset as i32;
                let piece = &mut dst[position..end];
                let mut reason = String::new();
                let outcome = with_bm(bm, |m| {
                    m.with_chained(span.chain_id, |m, chained| {
                        chained.get_into(m, offset, piece)
                    })
                    .map_err(|error| {
                        reason = error.message().to_string();
                        GN_MEM_NOT_IN_BLOCK
                    })
                });
                if outcome.is_err() {
                    // Either the chain cannot serve the range (the image and the
                    // bytes disagree) or the manager went away between the handle
                    // check and this span; both mean "the bytes are not coming
                    // from this block", which is what `-12` says.
                    return Err(not_in_block(&format!(
                        "chain {} could not serve {} byte(s) at chain offset {}: {}",
                        span.chain_id,
                        span.len,
                        span.chain_offset,
                        if reason.is_empty() {
                            "the chain handle is not open"
                        } else {
                            &reason
                        }
                    )));
                }
            }
            SubKind::Uninitialized => dst[position..end].fill(0),
            SubKind::FileBytes | SubKind::BitMapped | SubKind::ByteMapped => {
                unreachable!("plan_read refuses FileBytes and mapped spans")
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
/// past the block end returns `0`, and every refusal (`-1`, `-2`, `-12`) is
/// decided before the destination is touched.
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
    // Safety: `total > 0` means `len > 0` (the spans clamp to it), so `out` was
    // checked non-NULL and aligned above, and the caller promised `len >= total`
    // writable bytes. The slice is exactly the resolved length, so the span
    // offsets cannot run past its end.
    let dst = unsafe { slice::from_raw_parts_mut(out, total as usize) };
    match write_spans(bm, &spans, dst) {
        Ok(()) => total,
        Err(code) => code as i64,
    }
}

/// Bytes that reads of this handle have asked for and found in `FileBytes`
/// sub-blocks (Java `memFileBytesHits`, design D4).
///
/// Cumulative for the life of the store, and per manager handle because the Java
/// counter is per program database. A read that touches `FileBytes` is refused
/// (R9) but still counts the `FileBytes` bytes it would have needed, so the
/// number answers "how much of the byte path would this path miss", which is the
/// question the M1 release gate asks.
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
    use crate::db::ffi_chained::{gn_chained_create, gn_chained_put};

    /// One ABI sub-block, spelled out (the `pad` field is explicit so `chain_id`
    /// lands where Java's `Arena` layout puts it).
    const fn sub(kind: u8, chain_id: i32, byte_len: i64, block_offset: i64) -> GnMemSub {
        GnMemSub {
            kind,
            pad: [0; 3],
            chain_id,
            byte_len,
            block_offset,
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

    #[test]
    fn attach_reload_detach_roundtrip() {
        let h = fresh_handle();
        let subs = [
            GnMemSub {
                kind: 2,
                pad: [0; 3], /* 2 = Buffer */
                chain_id: 7,
                byte_len: 64,
                block_offset: 0,
            },
            GnMemSub {
                kind: 3,
                pad: [0; 3], /* 3 = Uninitialized */
                chain_id: -1,
                byte_len: 16,
                block_offset: 64,
            },
        ];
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
    /// the array is read (the array here holds a single element).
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

        let unknown_kind = [sub(5, 7, 64, 0)];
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

    /// `Uninitialized` bytes read as zeros — their real semantics, not a
    /// fallback — and the returned count covers both spans.
    #[test]
    fn get_into_fills_uninitialized_with_zeros() {
        let h = fresh_handle();
        let head = (0u8..16).collect::<Vec<u8>>();
        let chain = chain_with(h, &head);
        attach_image(h, ID1, &[sub(2, chain, 16, 0), sub(3, -1, 21, 16)]);

        let mut out = Dst([0xAAu8; 37]);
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

    /// A read that touches a `FileBytes` span is refused whole, counts the
    /// `FileBytes` bytes it would have needed, and writes nothing; a read that
    /// stays on the `Buffer` span is unaffected and does not move the counter.
    #[test]
    fn file_bytes_spans_are_counted_and_refused() {
        let h = fresh_handle();
        let head = (0u8..8).collect::<Vec<u8>>();
        let chain = chain_with(h, &head);
        attach_image(h, ID1, &[sub(2, chain, 8, 0), sub(4, -1, 16, 8)]);

        let mut out = Dst([0xAAu8; 24]);
        let refused = unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 24) };
        assert_eq!(
            refused, -12,
            "bytes in a FileBytes sub-block are not served by this path"
        );
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            16,
            "only the FileBytes span's own length is counted (16), not the whole \
             24-byte request"
        );
        assert_eq!(
            out.0, [0xAA; 24],
            "a refused read must not write even the Buffer span it could have served"
        );

        let served = unsafe { gn_mem_get_into(h, ID1, 0, out.0.as_mut_ptr(), 8) };
        assert_eq!(
            served, 8,
            "a request that stays on the Buffer span is served normally"
        );
        assert_eq!(&out.0[..8], &head[..]);
        assert_eq!(
            unsafe { gn_mem_file_bytes_hits(h) },
            16,
            "the counter is per handle and cumulative; a Buffer-only read leaves it alone"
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
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID1, 0, bit.0.as_mut_ptr(), 8) },
            -12,
            "a BitMapped span is refused: the mapped bytes are not this block's bytes"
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
        assert_eq!(
            unsafe { gn_mem_get_into(h, ID2, 0, byte_mapped.0.as_mut_ptr(), 8) },
            -12,
            "a ByteMapped span is refused the same way as a BitMapped one"
        );
        assert_eq!(byte_mapped.0, [0xAA; 8]);
        assert_eq!(unsafe { gn_mem_file_bytes_hits(h) }, 0);
    }

    /// Every argument refusal is `-2` (and writes nothing), an unattached block
    /// id is `-2`, and the handle check still wins over illegal arguments.
    #[test]
    fn bad_arguments_are_rejected_before_writing() {
        let h = fresh_handle();
        let chain = chain_with(h, &[0x11u8; 8]);
        attach_image(h, ID1, &[sub(2, chain, 8, 0)]);

        let mut out = Dst([0xAAu8; 16]);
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
}
