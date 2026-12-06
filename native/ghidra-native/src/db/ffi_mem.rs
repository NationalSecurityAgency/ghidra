//! `gn_mem_*` C ABI — LS-1 mem M1: the memory-block image mirror.
//!
//! `MemoryBlockDB` splits one block into an ordered run of sub-blocks, each
//! living at a within-block offset over its own chain ([`super::mem`]). At open
//! time — and after every structural change — Java pushes that image down here,
//! so the read path can resolve `(block, offset, len)` to `(chain, chain_offset,
//! len)` segments without Java ever walking the sub-block table again. This
//! module only carries the image in and out; the read itself is Task 3's
//! `gn_mem_get_into`.
//!
//! Nothing here does I/O: attach/reload validate the layout and store it, and a
//! chain id is a plain number (a chain that does not exist is discovered when it
//! is read, not here).
//!
//! # Storage
//!
//! One [`MemStore`] per manager handle: the block images keyed by block id, plus
//! the `FileBytes` hit counter Task 3 publishes. The images live here rather than
//! in [`super::bmgr::Bm`] because the manager kernel is frozen for this milestone
//! (and must not learn about `MemoryBlockDB`'s layout), so the store is anchored
//! to the manager only through the handle it arrived on.
//!
//! # Handles
//!
//! The mem ABI takes the handle as `i32`, the way the Java side holds it: it is
//! the **slot** half of a `gn_bmgr` handle, `(slot << 32) | generation`, so
//! `handle == (bm >> 32) as i32`. There is no second handle table: validity is
//! decided by the existing buffer-manager table ([`with_bm`]), so a handle whose
//! manager was closed or disposed — or one that was never a manager — is `-1`,
//! exactly where a `gn_bmgr_*` call would refuse it. The generation the manager
//! table currently uses is [`HANDLE_GENERATION`]; the tests pin it so a change
//! there fails loudly instead of silently addressing the wrong slot.
//!
//! # Error codes
//!
//! `0` success, `-1` invalid handle, `-2` illegal argument. The handle is checked
//! **first**, so a bad handle is never reported as a bad argument. A Rust panic
//! (which must not cross the boundary) still maps to the crate-wide
//! `GN_E_INTERNAL` (-101) through `ffi_body!`; that is the only other code these
//! three entry points can return.
//!
//! An empty image (`count == 0`, `subs == NULL`) is legal and describes a
//! zero-length block, which is what `MemoryBlockDB` creates for a block whose
//! sub-block list is empty. A `count > 0` with a NULL array, an unparseable
//! `kind`, or a layout [`BlockImage::new`] rejects (hole, overlap, non-positive
//! `byte_len`, first offset not 0) is `-2`.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::sync::{LazyLock, Mutex, MutexGuard};

use super::ffi_bmgr::{ffi_body, with_bm};
use super::mem::{BlockImage, SubBlock, SubKind};
// `ffi_body!` expands to `catch_unwind` / `AssertUnwindSafe` / `set_err` /
// `GN_E_INTERNAL` at the *call* site, so this module names them itself.
use crate::{set_err, GN_E_INTERNAL, GN_OK};

/// Success.
const GN_MEM_OK: i32 = 0;
/// The handle does not resolve to a live buffer manager.
const GN_MEM_BAD_HANDLE: i32 = -1;
/// An argument is illegal: bad count/pointer pair, unknown `kind`, bad layout.
const GN_MEM_ILLEGAL_ARG: i32 = -2;

/// The generation field the buffer-manager handle table stamps on every handle
/// (`ffi_bmgr::insert_bm`). The mem ABI keeps only the slot, so this is what it
/// restores to ask the manager table whether the handle is live.
const HANDLE_GENERATION: u32 = 1;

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

/// The stores, one per live manager handle (keyed by the `i32` handle).
///
/// Process-wide, like the buffer-manager handle table: the Java side holds one
/// manager for the life of a program database and its block images must outlive
/// every individual call.
static STORES: LazyLock<Mutex<HashMap<i32, MemStore>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Take the store registry, recovering from a poisoned mutex (a panic in one
/// call must not brick the images of every other block).
fn stores() -> MutexGuard<'static, HashMap<i32, MemStore>> {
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
fn bad_handle(handle: i32) -> i32 {
    set_err(
        &format!("invalid memory handle: {}", handle),
        GN_MEM_BAD_HANDLE,
    );
    GN_MEM_BAD_HANDLE
}

/// Widen the `i32` mem handle back to the buffer-manager handle it projects.
fn bmgr_handle(handle: i32) -> u64 {
    ((handle as u32 as u64) << 32) | HANDLE_GENERATION as u64
}

/// Check that `handle` still names a live buffer manager.
///
/// This is the `-1` gate and it runs before anything else in every entry point,
/// so the argument codes never mask a dead handle. Anchoring validity in the
/// manager table (rather than in [`STORES`]) means the mem images follow the
/// manager's lifetime rules for free: closing or disposing the manager is
/// enough, and the images go with it. A manager that is already gone also drops
/// its images here, so a long-lived process that reopens program databases does
/// not accumulate dead block tables.
fn check_handle(handle: i32) -> Result<(), i32> {
    match with_bm(bmgr_handle(handle), |_| Ok(())) {
        Ok(()) => Ok(()),
        Err(_) => {
            stores().remove(&handle);
            Err(bad_handle(handle))
        }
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
    if count == 0 {
        // Zero-length block: no entries to tile, which `BlockImage::new`
        // accepts as the empty image.
        return BlockImage::new(Vec::new()).map_err(|message| illegal_arg(&message));
    }
    if subs.is_null() {
        return Err(illegal_arg("null sub-block array"));
    }
    if subs as usize % std::mem::align_of::<GnMemSub>() != 0 {
        return Err(illegal_arg("misaligned sub-block array"));
    }
    // Safety: `subs` was checked non-NULL and aligned, and `count > 0`, so the
    // caller's contract is `count` initialised `GnMemSub` values.
    let raw = unsafe { slice::from_raw_parts(subs, count as usize) };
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
fn put_image(handle: i32, block_id: i32, subs: *const GnMemSub, count: i32) -> i32 {
    if let Err(code) = check_handle(handle) {
        return code;
    }
    let image = match decode_image(subs, count) {
        Ok(image) => image,
        Err(code) => return code,
    };
    stores()
        .entry(handle)
        .or_default()
        .images
        .insert(block_id, image);
    GN_MEM_OK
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
pub extern "C" fn gn_mem_attach(
    handle: i32,
    block_id: i32,
    subs: *const GnMemSub,
    count: i32,
) -> i32 {
    ffi_body!({ put_image(handle, block_id, subs, count) })
}

/// Rebuild the image of `block_id` after a structural change (`split`, `join`,
/// `convert`, `initialize`): same contract as [`gn_mem_attach`], whose whole
/// image it replaces.
///
/// M1 deliberately rebuilds instead of patching the existing image (plan §D3):
/// the pushed layout is the authority, and a full rebuild cannot drift.
#[no_mangle]
pub extern "C" fn gn_mem_reload(
    handle: i32,
    block_id: i32,
    subs: *const GnMemSub,
    count: i32,
) -> i32 {
    ffi_body!({ put_image(handle, block_id, subs, count) })
}

/// Drop the image of `block_id` (Java `MemoryBlockDB` disposal).
///
/// Idempotent: detaching a block id that was never attached, or detaching it
/// twice, is a success — the Java object tree is torn down in arbitrary order
/// and a missing image already means "reads fall back". Only an invalid handle
/// is `-1`.
#[no_mangle]
pub extern "C" fn gn_mem_detach(handle: i32, block_id: i32) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(handle) {
            return code;
        }
        if let Some(store) = stores().get_mut(&handle) {
            store.images.remove(&block_id);
        }
        GN_OK
    })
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

    /// Open a buffer manager the way the `ffi_chained` tests do, and project its
    /// handle into the mem ABI's `i32` handle: the slot, i.e. `(bm >> 32) as i32`.
    ///
    /// The manager is left open for the lifetime of the test process (the same
    /// way the other FFI test suites leave their managers to the test binary):
    /// the mem ABI validates against it, so disposing it would invalidate the
    /// handle under test.
    fn fresh_handle() -> i32 {
        let mut bm: u64 = 0;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
            GN_OK
        );
        // Pin the encoding the `i32` projection depends on: the slot is the high
        // half and the generation is the low half.
        assert_eq!(bm as u32, HANDLE_GENERATION, "manager handle generation");
        (bm >> 32) as i32
    }

    #[test]
    fn attach_reload_detach_roundtrip() {
        let h = fresh_handle();
        let subs = [GnMemSub { kind: 2, pad: [0; 3]  /* 2 = Buffer */, chain_id: 7, byte_len: 64, block_offset: 0 }];
        assert_eq!(unsafe { gn_mem_attach(h, 1, subs.as_ptr(), 1) }, 0);
        assert_eq!(unsafe { gn_mem_reload(h, 1, subs.as_ptr(), 1) }, 0);
        assert_eq!(unsafe { gn_mem_detach(h, 1) }, 0);
        assert_eq!(unsafe { gn_mem_detach(h, 1) }, 0); // idempotent
    }

    #[test]
    fn attach_rejects_bad_arguments() {
        assert_eq!(unsafe { gn_mem_attach(-1, 1, std::ptr::null(), 0) }, -1);
        assert_eq!(unsafe { gn_mem_attach(fresh_handle(), 1, std::ptr::null(), 3) }, -2);
    }
}
