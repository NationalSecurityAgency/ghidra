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
//! `0` success, `-1` invalid handle, `-2` illegal argument. The handle is checked
//! **first**, so a bad handle is never reported as a bad argument. A Rust panic
//! (which must not cross the boundary) still maps to the crate-wide
//! `GN_E_INTERNAL` (-101) through `ffi_body!`; that is the only other code these
//! three entry points can return.
//!
//! These three codes are a namespace of their own and they collide by value with
//! the crate-wide table: `-1` is also `GN_E_IO` and `-2` is also `GN_E_EOF`
//! (`ffi_bmgr.rs:27-31`). The Java shell therefore has to translate per entry
//! point (`gn_mem_*` → "bad handle" / "bad argument") and must **not** run
//! `gn_last_error` through the generic `GN_E_IO` / `GN_E_EOF` description
//! mapping, which would report a stale manager as an I/O failure.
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
use super::mem::{BlockImage, SubBlock, SubKind};
// `ffi_body!` expands to `catch_unwind` / `AssertUnwindSafe` / `set_err` /
// `GN_E_INTERNAL` at the *call* site, so this module names them itself.
use crate::{set_err, GN_E_INTERNAL, GN_OK};

/// The handle does not resolve to a live buffer manager.
const GN_MEM_BAD_HANDLE: i32 = -1;
/// An argument is illegal: bad count/pointer pair, unknown `kind`, bad layout.
const GN_MEM_ILLEGAL_ARG: i32 = -2;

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
            GnMemSub { kind: 2, pad: [0; 3]  /* 2 = Buffer */, chain_id: 7, byte_len: 64, block_offset: 0 },
            GnMemSub { kind: 3, pad: [0; 3]  /* 3 = Uninitialized */, chain_id: -1, byte_len: 16, block_offset: 64 },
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
}
