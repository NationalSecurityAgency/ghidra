//! `gn_chained_*` C ABI — C1 / M1 kernel half.
//!
//! Thin shims over [`super::chained`] (plan: `docs/programdb/rust-core-c1-chained-buffer-plan.md`
//! §4) so `db.ChainedBuffer` can become a proxy over the native kernel without
//! the Java side ever touching a page.
//!
//! Shape is copied from [`super::ffi_bmgr`]: `ffi_body!` guards every call,
//! out-pointers are witnessed with `require_out`, the manager is reached through
//! `with_bm`, and every kernel error is published through `map_bm`, so the codes
//! and the message text follow the same table as the `gn_bmgr_*` family
//! (`docs/programdb/rust-core-boundary-contract.md` §3.2). The one difference is
//! the key: a chained buffer is addressed by the `i32` id of its **first node** —
//! exactly the id the Java shell keeps in `ChainedBuffer.firstBufferId` — and the
//! open handles live in the manager ([`Bm::chained_register`]) rather than in the
//! FFI handle table, so a handle can never outlive the state it walks.
//!
//! Two kernel-side rules carry the Java `ChainedBuffer` object model:
//!
//! * open is re-entrant — `gn_chained_open` on an id that already has a handle
//!   adds an owner instead of failing, because Java lets several objects share
//!   one `firstBufferId`;
//! * a handle whose cached id tables may no longer be current (undo, redo,
//!   recovery import, `delete_buffer` on the chain's first node) is refused with
//!   `GN_E_ILLEGAL_STATE` / `Chained buffer handle expired: <id>` and dropped, so
//!   the caller reopens instead of reading freed nodes.
//!
//! Deliberately absent in M1: `setSize` / `split` / `append` need new layout code
//! in the kernel (plan §2), and `length` / `getId` are answered from the handle
//! without touching a page.
//!
//! Writes go through [`ChainedBuffer::put`] → `Bm::release_buffer(dirty)`, so they
//! land on the checkpoint ledger exactly like the Java `deleteBuffer` /
//! `releaseBuffer` loop they replace (contract §9): nothing here bypasses the
//! manager.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use super::bmgr::BmError;
use super::chained::ChainedBuffer;
use super::ffi_bmgr::{ffi_body, illegal, map_bm, require_out, with_bm};
// `ffi_body!` expands to `catch_unwind` / `AssertUnwindSafe` / `set_err` /
// `GN_E_INTERNAL` at the *call* site (macro bodies are resolved where they
// expand), so this module has to name them itself.
use crate::{set_err, GN_E_INTERNAL, GN_OK};

/* ------------------------------------------------------------------ *
 * Lifecycle
 * ------------------------------------------------------------------ */

/// Create a chain of `size` bytes and register a handle for it.
///
/// `out_id` receives the id of the first node (Java `ChainedBuffer.getId()`).
/// The layout is Java's: one non-indexed data node while `size` fits in a page,
/// otherwise an eagerly allocated index chain whose data nodes are allocated
/// zero-filled on first write. An invalid `size` is `GN_E_ILLEGAL_ARG` with the
/// exact Java text (`Zero length buffer not permitted` / `Maximum bufer size is
/// …`), and nothing is allocated or left locked.
#[no_mangle]
pub extern "C" fn gn_chained_create(bm: u64, size: i32, out_id: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_id) {
            return c;
        }
        match with_bm(bm, |m| {
            let chained = ChainedBuffer::new(size, m).map_err(map_bm)?;
            m.chained_register(chained).map_err(map_bm)
        }) {
            Ok(id) => {
                unsafe { *out_id = id };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Open a chain and register a handle for it.
///
/// `buffer_id` is the id of the chain's first node. Open is **re-entrant**, the
/// way Java is: nothing stops two `ChainedBuffer` objects from being built over
/// one id (an editor and a walker, say), and both must keep working. Opening an
/// id that already has a live handle adds an owner (`+1` refcount) and returns
/// `GN_OK` without re-reading the pages; both owners then share one id table,
/// which is exactly why neither can diverge from the other. The handle goes away
/// when the last owner calls [`gn_chained_close`].
///
/// A node that is not a chained-buffer first node, a corrupt chain, or a freed id
/// is `GN_E_IO` with Java's `Invalid Buffer` (or the manager's `Invalid buffer:
/// <id>`); every page the walk touched is released either way. An expired handle
/// (see `Chained buffer handle expired`) is dropped and the chain is re-read from
/// the pages, so reopening after an undo/redo is the supported recovery.
#[no_mangle]
pub extern "C" fn gn_chained_open(bm: u64, buffer_id: i32) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            if m.chained_ref(buffer_id) {
                return Ok(());
            }
            let chained = ChainedBuffer::open(m, buffer_id).map_err(map_bm)?;
            m.chained_register(chained).map(|_| ()).map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Drop one owner of the handle for `buffer_id`; the last one removes it.
///
/// The chain itself is untouched, so the id can be opened again (that is the
/// `close → reopen` path the Java proxy uses for `dispose`). Idempotent: closing
/// a handle that is not open, or closing it one time too many, is not an error.
#[no_mangle]
pub extern "C" fn gn_chained_close(bm: u64, buffer_id: i32) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            m.chained_close(buffer_id);
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Delete the whole chain (Java `ChainedBuffer.delete()`) and drop its handle.
///
/// Every data node and then every index node goes through `Bm::delete_buffer`, so
/// the deletion is on the checkpoint ledger like the Java `deleteBuffer` loop.
/// The handle must be open (`GN_E_ILLEGAL_STATE` otherwise); on failure the chain
/// is partly deleted and the handle stays registered so the caller can retry,
/// exactly like the Java object that keeps its id while its `delete()` throws.
///
/// Delete wins over the other owners: the handle is dropped even when more than
/// one `gn_chained_open` is outstanding, because Java's `delete()` destroys the
/// chain for everybody and the remaining owners must not keep addressing a chain
/// that no longer exists. They get `Chained buffer not open: <id>` on their next
/// call (reopening fails on the freed first node), which is a state error the
/// shell can act on rather than a silent read of stale pages.
#[no_mangle]
pub extern "C" fn gn_chained_delete(bm: u64, buffer_id: i32) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| m.chained_delete(buffer_id).map_err(map_bm)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/* ------------------------------------------------------------------ *
 * Reads and writes
 * ------------------------------------------------------------------ */

/// `ChainedBuffer.length()` — answered from the handle, no page I/O.
///
/// The size is cached at open time, so this only reports it while the handle is
/// still valid: an expired handle (undo/redo/recovery/external node delete) is
/// `GN_E_ILLEGAL_STATE` with `Chained buffer handle expired: <id>` and is dropped,
/// instead of answering with the old length.
#[no_mangle]
pub extern "C" fn gn_chained_length(bm: u64, buffer_id: i32, out_len: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_len) {
            return c;
        }
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |_, chained| Ok(chained.length()))
                .map_err(map_bm)
        }) {
            Ok(len) => {
                unsafe { *out_len = len };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Read `len` bytes at `offset` into `dst`.
///
/// The range is validated inside the handle *before* `dst` is turned into a
/// slice, so an out-of-range request neither touches caller memory nor locks a
/// page; a zero-length request dereferences nothing, so `dst` may be NULL.
#[no_mangle]
pub extern "C" fn gn_chained_get(
    bm: u64,
    buffer_id: i32,
    offset: i32,
    dst: *mut u8,
    len: i32,
) -> i32 {
    ffi_body!({
        if len < 0 {
            return illegal("ChainedBuffer offset out of bounds");
        }
        if len > 0 && dst.is_null() {
            return illegal("null out pointer");
        }
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |m, chained| {
                chained.check_range(offset, len)?;
                // Safety: `dst` was checked non-NULL and the range was checked
                // against the chain, so the caller promised `len` writable bytes.
                // A zero-length request never dereferences the pointer, and
                // `from_raw_parts_mut` would still demand a non-NULL one, so an
                // empty target is used instead.
                let out: &mut [u8] = if len == 0 {
                    &mut []
                } else {
                    unsafe { slice::from_raw_parts_mut(dst, len as usize) }
                };
                chained.get_into(m, offset, out)
            })
            .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Write `len` bytes at `offset` from `src`, allocating data nodes on first
/// touch (the Java `put` path). Same validation order as [`gn_chained_get`].
#[no_mangle]
pub extern "C" fn gn_chained_put(
    bm: u64,
    buffer_id: i32,
    offset: i32,
    src: *const u8,
    len: i32,
) -> i32 {
    ffi_body!({
        if len < 0 {
            return illegal("ChainedBuffer offset out of bounds");
        }
        if len > 0 && src.is_null() {
            return illegal("null input buffer");
        }
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |m, chained| {
                chained.check_range(offset, len)?;
                // Safety: `src` was checked non-NULL and the range was checked
                // against the chain, so the caller promised `len` readable bytes.
                // Zero length never reads, so no slice is formed at all.
                let data: &[u8] = if len == 0 {
                    &[]
                } else {
                    unsafe { slice::from_raw_parts(src, len as usize) }
                };
                chained.put(m, offset, data)
            })
            .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// `ChainedBuffer.getByte(offset)`, returned through `out_byte`.
#[no_mangle]
pub extern "C" fn gn_chained_get_byte(
    bm: u64,
    buffer_id: i32,
    offset: i32,
    out_byte: *mut u8,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_byte) {
            return c;
        }
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |m, chained| chained.get_byte(m, offset))
                .map_err(map_bm)
        }) {
            Ok(byte) => {
                unsafe { *out_byte = byte };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// `ChainedBuffer.putByte(offset, value)`.
#[no_mangle]
pub extern "C" fn gn_chained_put_byte(bm: u64, buffer_id: i32, offset: i32, value: u8) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |m, chained| chained.put_byte(m, offset, value))
                .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Read `len` bytes at `offset` straight into the zero-copy plane of page
/// `dst_plane_id` (C1 §3 `gn_chained_get_into`).
///
/// The destination must be a page the caller already holds as a view
/// (`gn_bmgr_pin_buffer` / `gn_bmgr_create_buffer_view`); `dst_offset` is where
/// inside that page the bytes land. The plane is moved out of `views` for the
/// duration and put back on every path, so the pointer the caller was given stays
/// valid and the page stays locked and dirty; nothing here releases it — the
/// caller still owns `gn_bmgr_unpin_buffer(dirty)` — so a write that lands
/// through this entry is checkpointed exactly like one that went through
/// [`gn_chained_put`].
///
/// A destination range outside the page is `GN_E_ILLEGAL_ARG` (`Bad buffer
/// size`), a page that is not currently handed out as a view is
/// `GN_E_ILLEGAL_STATE` (`Invalid buffer: <id>`); both leave the view, the handle
/// and the lock count untouched.
#[no_mangle]
pub extern "C" fn gn_chained_get_into(
    bm: u64,
    buffer_id: i32,
    offset: i32,
    dst_plane_id: i32,
    dst_offset: i32,
    len: i32,
) -> i32 {
    ffi_body!({
        if len < 0 {
            return illegal("ChainedBuffer offset out of bounds");
        }
        match with_bm(bm, |m| {
            m.chained_get_into(buffer_id, offset, dst_plane_id, dst_offset, len)
                .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/* ------------------------------------------------------------------ *
 * Structural operations (C1 M2)
 * ------------------------------------------------------------------ */

/// `ChainedBuffer.setSize` — grow or shrink the chain in place.
///
/// The kernel owns the id tables, so the handle stays open across the change and
/// no page is re-read: the shell only refreshes its mirror afterwards. Argument
/// errors (`Zero length buffer not permitted`, out-of-range size) are
/// `GN_E_ILLEGAL_ARG`; a missing or expired handle stays `GN_E_ILLEGAL_STATE`;
/// a damaged layout is `GN_E_IO` with `Invalid Buffer`.
#[no_mangle]
pub extern "C" fn gn_chained_set_size(
    bm: u64,
    buffer_id: i32,
    new_size: i32,
    preserve_data: i32,
) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |m, chained| {
                chained.set_size(m, new_size, preserve_data != 0)
            })
            .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// `ChainedBuffer.split` — the tail becomes a new chain, registered for the
/// caller with one reference (the shell attaches its new object to it).
#[no_mangle]
pub extern "C" fn gn_chained_split(bm: u64, buffer_id: i32, offset: i32, out_id: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_id) {
            return c;
        }
        match with_bm(bm, |m| {
            let tail = m
                .with_chained(buffer_id, |m, chained| chained.split(m, offset))
                .map_err(map_bm)?;
            m.chained_register(tail).map_err(map_bm)
        }) {
            Ok(id) => {
                unsafe { *out_id = id };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// `ChainedBuffer.append` — move the source chain's bytes into `buffer_id`.
///
/// The source is opened by its first buffer id, which is what the shell keeps
/// when the source object runs the Java implementation; afterwards its nodes are
/// freed and its handle is marked expired, matching the Java object that ends up
/// with `firstBufferId == -1` and null tables.
#[no_mangle]
pub extern "C" fn gn_chained_append(bm: u64, buffer_id: i32, src_id: i32) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            let mut other = ChainedBuffer::open(m, src_id).map_err(map_bm)?;
            m.with_chained(buffer_id, |m, chained| chained.append(m, &mut other))
                .map_err(map_bm)?;
            m.chained_absorb(src_id);
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Report the chain layout: `size, data_space, data_base_offset, data_count,
/// index_count, indexes_per_buffer` as six `i32` fields.
///
/// This is how the shell keeps its id-table mirror truthful without re-reading
/// the pages (the `reloadNativeIdTables` path this milestone removes).
#[no_mangle]
pub extern "C" fn gn_chained_shape(bm: u64, buffer_id: i32, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |_, chained| Ok(chained.shape()))
                .map_err(map_bm)
        }) {
            Ok(shape) => {
                let fields = [
                    shape.size,
                    shape.data_space,
                    shape.data_base_offset,
                    shape.data_count,
                    shape.index_count,
                    shape.indexes_per_buffer,
                ];
                unsafe {
                    for (index, value) in fields.iter().enumerate() {
                        *out.add(index) = *value;
                    }
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Copy the data-node ids followed by the index-node ids into `dst`
/// (`cap` slots), reporting the total in `out_len`.
///
/// The total is always reported, so a caller with a short buffer learns the
/// required capacity instead of truncating a table.
#[no_mangle]
pub extern "C" fn gn_chained_tables(
    bm: u64,
    buffer_id: i32,
    dst: *mut i32,
    cap: i32,
    out_len: *mut i32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_len) {
            return c;
        }
        if cap < 0 {
            return illegal("ChainedBuffer table capacity is invalid");
        }
        match with_bm(bm, |m| {
            m.with_chained(buffer_id, |_, chained| {
                let data = chained.data_table();
                let indexes = chained.index_table();
                let total = data.len() + indexes.len();
                unsafe { *out_len = total as i32 };
                if (cap as usize) < total {
                    return Err(BmError::illegal_arg(
                        "ChainedBuffer table capacity is too small",
                    ));
                }
                if total > 0 && dst.is_null() {
                    return Err(BmError::illegal_arg("null out pointer"));
                }
                unsafe {
                    for (index, id) in data.iter().chain(indexes.iter()).enumerate() {
                        *dst.add(index) = *id;
                    }
                }
                Ok(())
            })
            .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/* ------------------------------------------------------------------ *
 * Tests
 * ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::bmgr::Bm;
    use crate::db::chained::{
        encode_data_length, write_i32, DATA_BASE_OFFSET_NONINDEXED, DATA_LENGTH_OFFSET,
        NODE_TYPE_DATA, NODE_TYPE_OFFSET, XOR_MASK_BYTES,
    };
    use crate::db::ffi_bfile::GnBuf;
    use crate::db::ffi_bmgr::{
        gn_bmgr_checkpoint, gn_bmgr_close, gn_bmgr_create_buffer_view, gn_bmgr_delete_buffer,
        gn_bmgr_dispose, gn_bmgr_get_allocated_count, gn_bmgr_get_buffer, gn_bmgr_get_lock_count,
        gn_bmgr_get_undo_count, gn_bmgr_open, gn_bmgr_release_buffer, gn_bmgr_undo,
        gn_bmgr_unpin_buffer, lock_bm, lookup_cell, GN_E_BAD_HANDLE, GN_E_CLOSED,
        GN_E_ILLEGAL_STATE, GN_E_IO,
    };
    use crate::GN_E_ILLEGAL_ARG;
    use std::ffi::CStr;

    /// 1024-byte pages: `buffer_size()` ends up 1019, so `gn_chained_create`
    /// stays on one non-indexed node up to 1014 bytes and every indexed data node
    /// holds 1018 bytes of payload.
    const PAGE_SIZE: i32 = 1019;
    const DATA_SPACE: i32 = PAGE_SIZE - 1;
    const SINGLE_NODE_SPACE: i32 = PAGE_SIZE - 5;

    fn last_error() -> String {
        unsafe { CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    fn open_bm() -> u64 {
        let mut h: u64 = 0;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut h),
            GN_OK,
            "open failed: {}",
            last_error()
        );
        assert_ne!(h, 0);
        h
    }

    /// Reach into the manager behind `h`, the way the kernel tests do.
    fn with_manager<R>(h: u64, f: impl FnOnce(&mut Bm) -> R) -> R {
        let cell = lookup_cell(h).expect("manager handle");
        let mut bm = lock_bm(&cell);
        f(&mut bm)
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 37 + 11) as u8).collect()
    }

    fn lock_count(h: u64) -> i32 {
        let mut n: i32 = -1;
        assert_eq!(gn_bmgr_get_lock_count(h, &mut n), GN_OK);
        n
    }

    fn allocated_count(h: u64) -> i32 {
        let mut n: i32 = -1;
        assert_eq!(gn_bmgr_get_allocated_count(h, &mut n), GN_OK);
        n
    }

    /// Non-test code never needs the raw bytes of a page; the XOR test does.
    fn page_bytes(h: u64, id: i32) -> Vec<u8> {
        let bs = PAGE_SIZE as usize;
        let mut data = vec![0u8; bs];
        let mut buf = GnBuf {
            id: 0,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        let mut out_id: i32 = -1;
        let mut empty: u8 = 0;
        let mut dirty: u8 = 0;
        assert_eq!(
            gn_bmgr_get_buffer(h, id, &mut buf, &mut out_id, &mut empty, &mut dirty),
            GN_OK,
            "get_buffer {}: {}",
            id,
            last_error()
        );
        assert_eq!(gn_bmgr_release_buffer(h, id, &buf, 0, 0), GN_OK);
        data
    }

    /// Single non-indexed node: whole-range round trip plus both tail edges.
    #[test]
    fn ffi_chained_single_node_roundtrip() {
        let h = open_bm();
        let size = 64;
        assert!(size <= SINGLE_NODE_SPACE);
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);
        assert_eq!(id, 0);
        assert_eq!(allocated_count(h), 1, "one non-indexed data node");

        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_OK);
        assert_eq!(len, size);

        let bytes = pattern(size as usize);
        assert_eq!(gn_chained_put(h, id, 0, bytes.as_ptr(), size), GN_OK);
        let mut got = vec![0u8; size as usize];
        assert_eq!(gn_chained_get(h, id, 0, got.as_mut_ptr(), size), GN_OK);
        assert_eq!(got, bytes);
        assert_eq!(lock_count(h), 0);

        // Tail boundary: the last byte and the empty range that starts at `size`.
        let mut last = [0u8; 1];
        assert_eq!(gn_chained_get(h, id, size - 1, last.as_mut_ptr(), 1), GN_OK);
        assert_eq!(last[0], bytes[size as usize - 1]);
        assert_eq!(gn_chained_get(h, id, size, std::ptr::null_mut(), 0), GN_OK);
        assert_eq!(gn_chained_put(h, id, size, std::ptr::null(), 0), GN_OK);

        // Byte entry points go through the same range check.
        let mut byte: u8 = 0;
        assert_eq!(gn_chained_get_byte(h, id, size - 1, &mut byte), GN_OK);
        assert_eq!(byte, bytes[size as usize - 1]);
        assert_eq!(gn_chained_put_byte(h, id, 0, 0xAB), GN_OK);
        assert_eq!(gn_chained_get_byte(h, id, 0, &mut byte), GN_OK);
        assert_eq!(byte, 0xAB);
        assert_eq!(
            gn_chained_get_byte(h, id, size, &mut byte),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "ChainedBuffer offset out of bounds");
        assert_eq!(lock_count(h), 0, "a refused read leaves no lock");

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// Indexed chain: round trip across data-node boundaries and at the exact
    /// boundary offsets.
    #[test]
    fn ffi_chained_indexed_chain_crosses_node_boundaries() {
        let h = open_bm();
        let size = DATA_SPACE * 3 + 7;
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);
        assert_eq!(id, 0);
        assert_eq!(
            allocated_count(h),
            1,
            "create eagerly allocates the index node only"
        );

        let bytes = pattern(size as usize);
        assert_eq!(gn_chained_put(h, id, 0, bytes.as_ptr(), size), GN_OK);
        let mut got = vec![0u8; size as usize];
        assert_eq!(gn_chained_get(h, id, 0, got.as_mut_ptr(), size), GN_OK);
        assert_eq!(got, bytes);
        assert_eq!(lock_count(h), 0, "every data node is released");
        assert_eq!(
            allocated_count(h),
            5,
            "three full data nodes, one partial, plus the index node"
        );

        // Offsets exactly on the boundary, and a window straddling it.
        let mut one = [0u8; 1];
        assert_eq!(
            gn_chained_get(h, id, DATA_SPACE - 1, one.as_mut_ptr(), 1),
            GN_OK
        );
        assert_eq!(one[0], bytes[DATA_SPACE as usize - 1]);
        assert_eq!(
            gn_chained_get(h, id, DATA_SPACE, one.as_mut_ptr(), 1),
            GN_OK
        );
        assert_eq!(one[0], bytes[DATA_SPACE as usize]);
        let mut window = [0u8; 4];
        assert_eq!(
            gn_chained_get(h, id, DATA_SPACE - 2, window.as_mut_ptr(), 4),
            GN_OK
        );
        assert_eq!(
            window,
            bytes[DATA_SPACE as usize - 2..DATA_SPACE as usize + 2]
        );

        // A write that starts at the last byte of node 1 and runs into node 2.
        let patch = pattern(9);
        assert_eq!(
            gn_chained_put(
                h,
                id,
                DATA_SPACE * 2 - 1,
                patch.as_ptr(),
                patch.len() as i32
            ),
            GN_OK
        );
        let mut expected = bytes.clone();
        expected[DATA_SPACE as usize * 2 - 1..DATA_SPACE as usize * 2 + 8].copy_from_slice(&patch);
        assert_eq!(gn_chained_get(h, id, 0, got.as_mut_ptr(), size), GN_OK);
        assert_eq!(got, expected);
        assert_eq!(lock_count(h), 0);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// Zero-length calls are no-ops; out-of-range calls fail without a lock.
    #[test]
    fn ffi_chained_zero_length_and_out_of_range() {
        let h = open_bm();
        let size = DATA_SPACE * 2 + 3;
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);

        // Zero length, NULL pointers: legal, and no page is touched.
        assert_eq!(gn_chained_get(h, id, 0, std::ptr::null_mut(), 0), GN_OK);
        assert_eq!(gn_chained_get(h, id, size, std::ptr::null_mut(), 0), GN_OK);
        assert_eq!(gn_chained_put(h, id, 0, std::ptr::null(), 0), GN_OK);
        assert_eq!(gn_chained_put(h, id, size, std::ptr::null(), 0), GN_OK);
        assert_eq!(lock_count(h), 0);
        assert_eq!(
            allocated_count(h),
            1,
            "a zero-length write must not allocate a data node"
        );

        // Reading a range that only partly exists.
        let mut dst = [0u8; 8];
        assert_eq!(
            gn_chained_get(h, id, size - 4, dst.as_mut_ptr(), 8),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "ChainedBuffer offset out of bounds");
        // Writing into it must not allocate or lock either.
        assert_eq!(
            gn_chained_put(h, id, size - 4, dst.as_ptr(), 8),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "ChainedBuffer offset out of bounds");
        assert_eq!(
            gn_chained_get(h, id, -1, dst.as_mut_ptr(), 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(gn_chained_put(h, id, 0, dst.as_ptr(), -1), GN_E_ILLEGAL_ARG);
        assert_eq!(lock_count(h), 0, "no lock survives a refused call");
        assert_eq!(
            allocated_count(h),
            1,
            "no data node was allocated by the refused writes"
        );

        // A NULL out pointer is an argument error, not a crash.
        assert_eq!(
            gn_chained_get(h, id, 0, std::ptr::null_mut(), 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "null out pointer");
        assert_eq!(
            gn_chained_put(h, id, 0, std::ptr::null(), 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_chained_get_byte(h, id, 0, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// Open is re-entrant, like the Java object model: several owners may share
    /// one chain, the last close drops the handle, and a closed handle is dead
    /// until it is opened again.
    #[test]
    fn ffi_chained_open_is_reentrant_and_close_counts() {
        let h = open_bm();
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, 32, &mut id), GN_OK);
        assert_eq!(
            with_manager(h, |m| m.chained_ref_count(id)),
            1,
            "create registers the first owner"
        );

        // Java builds one `ChainedBuffer` per consumer over the same
        // `firstBufferId`; the second open must add an owner, not fail.
        assert_eq!(gn_chained_open(h, id), GN_OK);
        assert_eq!(
            with_manager(h, |m| (m.chained_handle_count(), m.chained_ref_count(id))),
            (1, 2)
        );

        // One owner leaves: the handle (and the chain) stays usable.
        assert_eq!(gn_chained_close(h, id), GN_OK);
        assert_eq!(
            with_manager(h, |m| (m.chained_handle_count(), m.chained_ref_count(id))),
            (1, 1)
        );
        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_OK);
        assert_eq!(len, 32);

        // The last close removes the handle; extra closes stay harmless.
        assert_eq!(gn_chained_close(h, id), GN_OK);
        assert_eq!(gn_chained_close(h, id), GN_OK);
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 0);

        // Every entry point on the closed handle reports it, with the id.
        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_E_ILLEGAL_STATE);
        assert_eq!(last_error(), format!("Chained buffer not open: {}", id));
        let mut byte: u8 = 0;
        let patch = [0u8; 1];
        assert_eq!(gn_chained_get(h, id, 0, &mut byte, 1), GN_E_ILLEGAL_STATE);
        assert_eq!(
            gn_chained_put(h, id, 0, patch.as_ptr(), 1),
            GN_E_ILLEGAL_STATE
        );
        assert_eq!(gn_chained_get_byte(h, id, 0, &mut byte), GN_E_ILLEGAL_STATE);
        assert_eq!(gn_chained_put_byte(h, id, 0, 1), GN_E_ILLEGAL_STATE);
        assert_eq!(gn_chained_delete(h, id), GN_E_ILLEGAL_STATE);
        assert_eq!(lock_count(h), 0);

        // Reopen sees the chain the create left behind.
        assert_eq!(gn_chained_open(h, id), GN_OK);
        assert_eq!(gn_chained_length(h, id, &mut len), GN_OK);
        assert_eq!(len, 32);
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 1);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// Delete frees the whole chain; the id is a free buffer afterwards.
    #[test]
    fn ffi_chained_delete_then_open_is_rejected() {
        let h = open_bm();
        let size = DATA_SPACE * 2 + 3;
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);
        let bytes = pattern(DATA_SPACE as usize + 5);
        assert_eq!(
            gn_chained_put(h, id, 0, bytes.as_ptr(), bytes.len() as i32),
            GN_OK
        );
        assert!(allocated_count(h) > 1);

        assert_eq!(gn_chained_delete(h, id), GN_OK);
        assert_eq!(allocated_count(h), 0, "data and index nodes are released");
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 0);

        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_E_ILLEGAL_STATE);
        // The first node is free now, so opening the id finds no chain.
        assert_eq!(gn_chained_open(h, id), GN_E_IO);
        assert_eq!(last_error(), format!("Invalid buffer: {}", id));
        assert_eq!(lock_count(h), 0);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// create → write → close → open → read: the bytes live on the pages, not in
    /// the handle, and the writes were on the checkpoint ledger.
    #[test]
    fn ffi_chained_close_and_reopen_reads_stored_bytes() {
        let h = open_bm();
        let size = DATA_SPACE * 2 + 13;
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);

        let bytes = pattern(size as usize);
        // Two separate writes, one on each side of a data-node boundary.
        let split = DATA_SPACE as usize + 2;
        assert_eq!(
            gn_chained_put(h, id, 0, bytes.as_ptr(), split as i32),
            GN_OK
        );
        assert_eq!(
            gn_chained_put(
                h,
                id,
                split as i32,
                bytes[split..].as_ptr(),
                (bytes.len() - split) as i32
            ),
            GN_OK
        );

        // The writes reach the checkpoint ledger through `release_buffer(dirty)`
        // (contract §9): a checkpoint sees them as changes.
        let mut ok: u8 = 0;
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(
            ok, 1,
            "chained writes must dirty pages through release_buffer"
        );

        assert_eq!(gn_chained_close(h, id), GN_OK);
        assert_eq!(gn_chained_open(h, id), GN_OK);
        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_OK);
        assert_eq!(len, size);

        let mut got = vec![0u8; size as usize];
        assert_eq!(gn_chained_get(h, id, 0, got.as_mut_ptr(), size), GN_OK);
        assert_eq!(got, bytes);
        assert_eq!(lock_count(h), 0);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// Undo frees and reassigns buffer ids, so a handle opened before it cannot
    /// keep walking its cached tables: it is refused, drops out of the registry,
    /// and the caller reopens to get a handle built from the current pages.
    #[test]
    fn ffi_chained_handle_expires_on_undo() {
        let h = open_bm();
        let size = DATA_SPACE + 7;
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);
        let bytes = pattern(size as usize);
        assert_eq!(gn_chained_put(h, id, 0, bytes.as_ptr(), 10), GN_OK);

        // Close the current checkpoint, then make a change that can be undone.
        let mut ok: u8 = 0;
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(
            gn_chained_put(h, id, 10, bytes[10..].as_ptr(), size - 10),
            GN_OK
        );
        let mut undos: i32 = -1;
        assert_eq!(gn_bmgr_get_undo_count(h, &mut undos), GN_OK);
        assert!(undos > 0, "the second write must be undoable");

        let epoch_before = with_manager(h, |m| m.chained_epoch());
        assert_eq!(gn_bmgr_undo(h, 0, &mut ok), GN_OK);
        assert_eq!(ok, 1, "undo must have had something to revert");
        assert_eq!(
            with_manager(h, |m| m.chained_epoch()),
            epoch_before + 1,
            "a successful undo invalidates every open handle"
        );

        // First touch of the stale handle: reported, then gone.
        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_E_ILLEGAL_STATE);
        assert_eq!(
            last_error(),
            format!("Chained buffer handle expired: {}", id)
        );
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 0);

        // Reopening re-reads the pages: the chain itself survived the undo.
        assert_eq!(gn_chained_open(h, id), GN_OK);
        assert_eq!(gn_chained_length(h, id, &mut len), GN_OK);
        assert_eq!(len, size);
        let mut got = vec![0u8; size as usize];
        assert_eq!(gn_chained_get(h, id, 0, got.as_mut_ptr(), size), GN_OK);
        assert_eq!(
            &got[..10],
            &bytes[..10],
            "the pre-checkpoint write survived"
        );
        assert_eq!(lock_count(h), 0);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// An external `gn_bmgr_delete_buffer` of the chain's first node invalidates
    /// that handle — and only that one: deleting somebody else's id leaves the
    /// chain usable, so the check is per id, not a global epoch bump.
    #[test]
    fn ffi_chained_handle_expires_on_external_delete() {
        let h = open_bm();
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, 64, &mut id), GN_OK);
        let bytes = pattern(64);
        assert_eq!(gn_chained_put(h, id, 0, bytes.as_ptr(), 64), GN_OK);

        // A second chain: deleting it must not disturb the first.
        let mut other: i32 = -1;
        assert_eq!(gn_chained_create(h, 32, &mut other), GN_OK);
        assert_ne!(other, id);
        assert_eq!(gn_bmgr_delete_buffer(h, other), GN_OK);

        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_OK);
        assert_eq!(len, 64);
        let mut got = vec![0u8; 64];
        assert_eq!(gn_chained_get(h, id, 0, got.as_mut_ptr(), 64), GN_OK);
        assert_eq!(got, bytes);

        // The deleted chain's own handle is expired, and now gone.
        assert_eq!(gn_chained_length(h, other, &mut len), GN_E_ILLEGAL_STATE);
        assert_eq!(
            last_error(),
            format!("Chained buffer handle expired: {}", other)
        );
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 1);

        // Its own root deleted under it: same verdict for `id`.
        assert_eq!(gn_bmgr_delete_buffer(h, id), GN_OK);
        assert_eq!(gn_chained_length(h, id, &mut len), GN_E_ILLEGAL_STATE);
        assert_eq!(
            last_error(),
            format!("Chained buffer handle expired: {}", id)
        );
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 0);

        // Reopening finds no chain: the root id is free now.
        assert_eq!(gn_chained_open(h, id), GN_E_IO);
        assert_eq!(last_error(), format!("Invalid buffer: {}", id));
        assert_eq!(lock_count(h), 0);

        // A *data* node is just as fatal: once the id is free it can be
        // reallocated, and the cached table would address a foreign page.
        let size = DATA_SPACE + 16;
        let mut chained_id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut chained_id), GN_OK);
        let bytes = pattern(size as usize);
        assert_eq!(
            gn_chained_put(h, chained_id, 0, bytes.as_ptr(), size),
            GN_OK
        );
        let data_node = with_manager(h, |m| {
            (0..64)
                .find(|&candidate| {
                    candidate != chained_id
                        && m.with_chained(chained_id, |_, chained| Ok(chained.owns_id(candidate)))
                            .unwrap()
                })
                .expect("an indexed chain addresses at least one other node")
        });
        assert_eq!(gn_bmgr_delete_buffer(h, data_node), GN_OK);
        let mut got = vec![0u8; size as usize];
        assert_eq!(
            gn_chained_get(h, chained_id, 0, got.as_mut_ptr(), size),
            GN_E_ILLEGAL_STATE
        );
        assert_eq!(
            last_error(),
            format!("Chained buffer handle expired: {}", chained_id)
        );
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 0);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// Teardown with a handle still open: the manager drops it and every later
    /// call is refused. Unlike an unreleased page view — whose plane is caller
    /// memory — a chained handle owns no pointer, so the teardown is clean and
    /// reports `GN_OK`.
    #[test]
    fn ffi_chained_dispose_with_open_handle_is_safe() {
        let h = open_bm();
        let size = DATA_SPACE * 2 + 3;
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);
        let bytes = pattern(size as usize);
        assert_eq!(gn_chained_put(h, id, 0, bytes.as_ptr(), size), GN_OK);
        assert_eq!(with_manager(h, |m| m.chained_handle_count()), 1);

        // Keep the manager alive past the teardown so the map can be inspected.
        let cell = lookup_cell(h).expect("manager handle");
        assert_eq!(gn_bmgr_close(h), GN_OK);
        {
            let bm = lock_bm(&cell);
            assert_eq!(
                bm.chained_handle_count(),
                0,
                "dispose must drop the handles"
            );
            assert!(bm.is_disposed());
            assert_eq!(bm.lock_count(), 0);
        }

        // The disposed manager refuses everything; the chained entries do not
        // touch the (already cleared) handle map first.
        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_E_CLOSED);
        assert_eq!(last_error(), "buffer manager is closed");
        let mut byte: u8 = 0;
        assert_eq!(gn_chained_get_byte(h, id, 0, &mut byte), GN_E_CLOSED);

        // After the handle itself is gone the calls report a bad handle.
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        assert_eq!(gn_chained_length(h, id, &mut len), GN_E_BAD_HANDLE);
        // Disposing again is still a no-op, not a crash.
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// `gn_chained_get_into` writes the chain into a page the caller holds as a
    /// zero-copy view, byte for byte like `gn_chained_get`, and the page keeps
    /// those bytes once it is released dirty (`put` path equivalent).
    #[test]
    fn ffi_chained_get_into_matches_get_and_writes_the_plane() {
        let h = open_bm();
        // One non-indexed node, so the whole chain fits in one page plane.
        let size = 900;
        assert!(size <= SINGLE_NODE_SPACE);
        let mut id: i32 = -1;
        assert_eq!(gn_chained_create(h, size, &mut id), GN_OK);
        let bytes = pattern(size as usize);
        assert_eq!(gn_chained_put(h, id, 0, bytes.as_ptr(), size), GN_OK);

        // Reference bytes through the copy-based read.
        let mut expected = vec![0u8; size as usize];
        assert_eq!(gn_chained_get(h, id, 0, expected.as_mut_ptr(), size), GN_OK);

        let mut plane_id: i32 = -1;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut plane_len: i32 = -1;
        assert_eq!(
            gn_bmgr_create_buffer_view(h, &mut plane_id, &mut ptr, &mut plane_len),
            GN_OK
        );
        assert_eq!(plane_len, PAGE_SIZE);

        // (a) whole chain into the page, compared byte for byte with `get`.
        assert_eq!(gn_chained_get_into(h, id, 0, plane_id, 0, size), GN_OK);
        let plane = unsafe { slice::from_raw_parts(ptr, PAGE_SIZE as usize) };
        assert_eq!(&plane[..size as usize], &expected[..]);
        // The bytes are in the page, not in a copy: writing them there is what
        // `unpin(dirty)` will checkpoint below.
        assert_eq!(gn_chained_get_into(h, id, 7, plane_id, 32, 41), GN_OK);
        let mut window = [0u8; 41];
        assert_eq!(gn_chained_get(h, id, 7, window.as_mut_ptr(), 41), GN_OK);
        let plane = unsafe { slice::from_raw_parts(ptr, PAGE_SIZE as usize) };
        assert_eq!(&plane[32..32 + 41], &window[..]);

        // (b) destination ranges are validated before the view is disturbed.
        assert_eq!(
            gn_chained_get_into(h, id, 0, plane_id, PAGE_SIZE - 4, 8),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "Bad buffer size");
        assert_eq!(
            gn_chained_get_into(h, id, 0, plane_id + 100, 0, 4),
            GN_E_ILLEGAL_STATE
        );
        assert_eq!(last_error(), format!("Invalid buffer: {}", plane_id + 100));
        // A bad source range is refused too, and the view survives it.
        assert_eq!(
            gn_chained_get_into(h, id, size - 4, plane_id, 0, 8),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_chained_get_into(h, id, 0, plane_id, 0, size),
            GN_OK,
            "the view is still usable after the refusals"
        );

        // (c) release the page dirty: the page now holds exactly what `put`
        // would have written, i.e. the chain bytes at `[0, size)`.
        assert_eq!(
            gn_bmgr_unpin_buffer(h, plane_id, 0, std::ptr::null(), 1, 0),
            GN_OK
        );
        let stored = page_bytes(h, plane_id);
        assert_eq!(&stored[..size as usize], &bytes[..]);
        assert_eq!(lock_count(h), 0);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// A chain written by Java with the XOR mask (MSB of the length field) opens
    /// through the FFI layer and round-trips through the mask, in both
    /// directions.
    #[test]
    fn ffi_chained_obfuscated_node_roundtrips_through_open() {
        let h = open_bm();
        let size = 40usize;
        let logical = pattern(size);

        // Build the node the way Java's `ChainedBuffer` constructor writes it.
        let mut node = vec![0u8; PAGE_SIZE as usize];
        node[NODE_TYPE_OFFSET] = NODE_TYPE_DATA;
        write_i32(
            &mut node,
            DATA_LENGTH_OFFSET,
            encode_data_length(size as i32, true),
        )
        .expect("length field");
        for (index, byte) in logical.iter().enumerate() {
            node[DATA_BASE_OFFSET_NONINDEXED + index] =
                byte ^ XOR_MASK_BYTES[index % XOR_MASK_BYTES.len()];
        }
        let id = with_manager(h, |m| {
            let (id, mut plane) = m.create_buffer().expect("create buffer");
            plane.copy_from_slice(&node);
            m.release_buffer(id, &plane, true, false).expect("release");
            id
        });

        assert_eq!(gn_chained_open(h, id), GN_OK, "{}", last_error());
        let mut len: i32 = -1;
        assert_eq!(gn_chained_length(h, id, &mut len), GN_OK);
        assert_eq!(len as usize, size);

        let mut got = vec![0u8; size];
        assert_eq!(
            gn_chained_get(h, id, 0, got.as_mut_ptr(), size as i32),
            GN_OK
        );
        assert_eq!(got, logical, "the mask is removed on read");

        // The write path must re-apply the mask instead of storing plain bytes.
        let patch = pattern(5);
        assert_eq!(
            gn_chained_put(h, id, 3, patch.as_ptr(), patch.len() as i32),
            GN_OK
        );
        let stored = page_bytes(h, id);
        for (index, byte) in patch.iter().enumerate() {
            let at = DATA_BASE_OFFSET_NONINDEXED + 3 + index;
            assert_eq!(
                stored[at],
                byte ^ XOR_MASK_BYTES[(3 + index) % XOR_MASK_BYTES.len()],
                "byte {} must be stored obfuscated",
                3 + index
            );
        }
        // ... and read back as the caller wrote it.
        let mut back = [0u8; 5];
        assert_eq!(gn_chained_get(h, id, 3, back.as_mut_ptr(), 5), GN_OK);
        assert_eq!(back, patch[..]);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }
}
