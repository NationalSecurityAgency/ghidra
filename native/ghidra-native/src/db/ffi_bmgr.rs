//! `gn_bmgr_*` C ABI — L0 step 4, stage S1.
//!
//! Thin shims over the native kernel in [`super::bmgr`].  The handle discipline,
//! the `ffi_body!` guard and the out-pointer checks are copied verbatim from
//! [`super::ffi_bfile`] (recon §6.1): handles are `(slot << 32) | generation`,
//! every call runs under `catch_unwind`, and the exact Java message text is
//! published through `gn_last_error()`.
//!
//! Unlike `ffi_bfile`, one handle may be called from several threads at once
//! (`docs/programdb/design/l0-abi-draft.md:227`): every slot stores an
//! `Arc<Mutex<Bm>>` and each call takes that per-handle lock, so concurrent
//! calls queue instead of failing with `GN_E_ILLEGAL_STATE`.
//!
//! The export list is exactly the draft in `docs/programdb/design/
//! l0-buffermgr-recon.md` §6.1 — same names, same parameter order.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::bmgr::{cleanup_old_cache_files, Bm, BmError, BmErrorKind};
use super::ffi_bfile::{monitor_cancelled, GnBuf, GnMonitor};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

/// Underlying I/O failure.
pub(crate) const GN_E_IO: i32 = -1;
/// Cancelled through the `gn_monitor` callback (S3).
const GN_E_CANCELLED: i32 = -6;
/// Handle was closed but not disposed.
pub(crate) const GN_E_CLOSED: i32 = -3;
/// Handle is currently owned by another in-flight call, or the manager is in a
/// state the ABI forbids.
pub(crate) const GN_E_ILLEGAL_STATE: i32 = -7;
/// Unknown or already-disposed handle.
pub(crate) const GN_E_BAD_HANDLE: i32 = -100;

/// Run `$body` (an `i32`-returning block) under `catch_unwind`.
macro_rules! ffi_body {
    ($body:block) => {
        match catch_unwind(AssertUnwindSafe(|| $body)) {
            Ok(v) => v,
            Err(_) => {
                set_err("panic", GN_E_INTERNAL);
                GN_E_INTERNAL
            }
        }
    };
}

// Shared with `ffi_chained` so the `gn_chained_*` family runs under the same
// panic guard instead of a second copy of it.
pub(crate) use ffi_body;

/// Record an illegal-argument error with `msg` and return `GN_E_ILLEGAL_ARG`.
pub(crate) fn illegal(msg: &str) -> i32 {
    set_err(msg, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

/// Translate a kernel error into the ABI error code, publishing the Java-parity
/// message first (recon §3.5).
pub(crate) fn map_bm(e: BmError) -> i32 {
    let code = match e.kind() {
        BmErrorKind::Io => GN_E_IO,
        BmErrorKind::IllegalArg => GN_E_ILLEGAL_ARG,
        BmErrorKind::IllegalState => GN_E_ILLEGAL_STATE,
        BmErrorKind::Closed => GN_E_CLOSED,
        // UnsupportedOperationException maps to GN_E_ILLEGAL_STATE (§3.5).
        BmErrorKind::Unsupported => GN_E_ILLEGAL_STATE,
        // CancelledException maps to GN_E_CANCELLED (§3.5, S3).
        BmErrorKind::Cancelled => GN_E_CANCELLED,
    };
    set_err(e.message(), code);
    code
}

/// Read a required out-pointer witness; NULL -> `GN_E_ILLEGAL_ARG`.
pub(crate) fn require_out<T>(p: *mut T) -> Result<*mut T, i32> {
    if p.is_null() {
        Err(illegal("null out pointer"))
    } else {
        Ok(p)
    }
}

/// Decode an optional UTF-8 C string (NULL -> `None`).
fn cpath_opt(p: *const c_char) -> Result<Option<String>, i32> {
    if p.is_null() {
        return Ok(None);
    }
    // Safety: non-NULL, NUL-terminated, caller-owned.
    match unsafe { CStr::from_ptr(p) }.to_str() {
        Ok(s) => Ok(Some(s.to_owned())),
        Err(_) => Err(illegal("Invalid UTF-8")),
    }
}

/* ------------------------------------------------------------------ *
 * Handle table (same shape as ffi_bfile)
 * ------------------------------------------------------------------ */

/// One handle slot.
///
/// `bm` is shared (`Arc`) with every in-flight call, so a call that is already
/// running keeps the manager alive after `gn_bmgr_dispose` took the slot's
/// reference; the `Mutex` inside is the per-handle call lock required by
/// `docs/programdb/design/l0-abi-draft.md:227` ("同一个句柄允许跨线程调用 …
/// Rust 内部对每个句柄加一把 Mutex").
struct Slot {
    gen: u32,
    bm: Option<Arc<Mutex<Bm>>>,
    /// Set by `gn_bmgr_close`: the manager is disposed but the slot stays so the
    /// handle keeps reporting `GN_E_CLOSED` until `gn_bmgr_dispose`.
    closed: bool,
}

#[derive(Default)]
struct Table {
    next_index: u32,
    /// Indexed by [`slot_index`].  Indexes are handed out monotonically and are
    /// never reused; a disposed slot stays behind as a tombstone (`bm == None`)
    /// so this `Vec` keeps the index -> slot mapping stable and a stale handle
    /// keeps reporting `GN_E_BAD_HANDLE`.
    slots: Vec<Slot>,
}

/// The handle table — read-mostly, so lookups take it **shared**.
///
/// Every downcall performs exactly one lookup while the table is only mutated by
/// `gn_bmgr_open` / `gn_bmgr_close` / `gn_bmgr_dispose`.  A plain `Mutex` made
/// all ~5.7 M lookups per headless analysis — from 4+ analysis threads — queue
/// on the same lock; with an `RwLock` the lookup path only takes the shared side
/// (several threads may hold it at once) and the exclusive side still orders
/// insert/close/dispose against every running lookup.
static HANDLES: LazyLock<RwLock<Table>> = LazyLock::new(|| RwLock::new(Table::default()));

/// Take the handle table shared (lookup path), recovering from a poisoned lock.
fn read_handles() -> RwLockReadGuard<'static, Table> {
    HANDLES.read().unwrap_or_else(|e| e.into_inner())
}

/// Take the handle table exclusively (insert / close / dispose), recovering from
/// a poisoned lock.
fn write_handles() -> RwLockWriteGuard<'static, Table> {
    HANDLES.write().unwrap_or_else(|e| e.into_inner())
}

/// Lock one handle's manager, recovering from a poisoned mutex exactly like
/// [`read_handles`], so a panicking call does not brick the handle.
pub(crate) fn lock_bm(cell: &Mutex<Bm>) -> MutexGuard<'_, Bm> {
    cell.lock().unwrap_or_else(|e| e.into_inner())
}

/// `GN_E_CLOSED` with the exact Java-parity message.
fn closed() -> i32 {
    set_err("buffer manager is closed", GN_E_CLOSED);
    GN_E_CLOSED
}

/// `GN_E_BAD_HANDLE` with the exact Java-parity message.
fn bad_handle() -> i32 {
    set_err("bad handle", GN_E_BAD_HANDLE);
    GN_E_BAD_HANDLE
}

fn slot_index(h: u64) -> u32 {
    (h >> 32) as u32
}

fn handle_gen(h: u64) -> u32 {
    h as u32
}

fn encode(idx: u32, gen: u32) -> u64 {
    ((idx as u64) << 32) | gen as u64
}

/// Insert a manager and return its opaque handle.
fn insert_bm(bm: Bm) -> u64 {
    let mut table = write_handles();
    let idx = table.next_index;
    table.next_index = table.next_index.wrapping_add(1);
    let gen = 1;
    let slot = Slot {
        gen,
        bm: Some(Arc::new(Mutex::new(bm))),
        closed: false,
    };
    let at = idx as usize;
    if at < table.slots.len() {
        // Only reachable if `next_index` wrapped a u32; keep the slot aligned.
        table.slots[at] = slot;
    } else {
        debug_assert_eq!(at, table.slots.len(), "handle table index out of sync");
        table.slots.push(slot);
    }
    encode(idx, gen)
}

/// Resolve `h` to its shared manager cell.
///
/// Clones the `Arc` while the table's **shared** lock is held and returns with
/// that lock released, so the caller can take the per-handle mutex without ever
/// holding both (see [`with_bm`]).  The generation check and the closed/disposed
/// state are validated under that lock: an unknown index or a stale generation
/// is `GN_E_BAD_HANDLE`, a closed manager is `GN_E_CLOSED`, and a disposed one
/// (tombstone) is `GN_E_BAD_HANDLE` again.
pub(crate) fn lookup_cell(h: u64) -> Result<Arc<Mutex<Bm>>, i32> {
    let table = read_handles();
    match table.slots.get(slot_index(h) as usize) {
        Some(slot) if slot.gen == handle_gen(h) => match &slot.bm {
            Some(cell) if !slot.closed => Ok(Arc::clone(cell)),
            // Closed, not yet disposed: the handle is still known to the table.
            Some(_) => Err(closed()),
            // Disposed tombstone: the handle is gone.
            None => Err(bad_handle()),
        },
        // Slot never allocated (or `Vec` not grown that far) / generation stale.
        _ => Err(bad_handle()),
    }
}

/// Run `f` on the handle's manager while holding only that handle's lock.
///
/// Lock order is fixed: the handle table is taken shared, the generation and
/// closed state are checked, the `Arc` is cloned, the table lock is released,
/// and only then is the per-handle mutex taken.  The table lock is never held
/// across a per-handle lock (nor re-taken while one is held), so different
/// handles do not serialize against each other and the two locks cannot be taken
/// in opposite orders.  Concurrent calls on the *same* handle still queue on its
/// mutex, as `l0-abi-draft.md:227` requires (gate G8).
pub(crate) fn with_bm<T>(h: u64, f: impl FnOnce(&mut Bm) -> Result<T, i32>) -> Result<T, i32> {
    let cell = lookup_cell(h)?;
    let mut bm = lock_bm(&cell);
    if bm.is_disposed() {
        // `gn_bmgr_close` won the handle lock while this call was queued behind
        // it: report what a later call on the closed handle reports.
        return Err(closed());
    }
    f(&mut bm)
}

/* ------------------------------------------------------------------ *
 * §6.1 lifecycle
 * ------------------------------------------------------------------ */

/// Open a buffer manager.  `source_path_utf8 == NULL` creates an empty manager
/// with `requested_buffer_size` (BufferMgr.java:213-217); otherwise the source
/// file's own buffer size wins (BufferMgr.java:211) and
/// `requested_buffer_size` is ignored.
#[no_mangle]
pub extern "C" fn gn_bmgr_open(
    source_path_utf8: *const c_char,
    requested_buffer_size: i32,
    approx_cache_size: i64,
    max_undos: i32,
    out: *mut u64,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        let path = match cpath_opt(source_path_utf8) {
            Ok(p) => p,
            Err(c) => return c,
        };
        let path_ref = path.as_deref().map(Path::new);
        match Bm::open(
            path_ref,
            requested_buffer_size,
            approx_cache_size,
            max_undos,
        ) {
            Ok(bm) => {
                unsafe { *out = insert_bm(bm) };
                GN_OK
            }
            Err(e) => map_bm(e),
        }
    })
}

/// Close the manager (`BufferMgr.dispose()` — the cache file is deleted).
/// The handle stays valid and reports `GN_E_CLOSED`, like `gn_bfile_close`.
#[no_mangle]
pub extern "C" fn gn_bmgr_close(bm: u64) -> i32 {
    ffi_body!({
        // Mark the slot closed under the table lock, then dispose under the
        // per-handle lock: an in-flight call finishes first, and every later
        // call sees GN_E_CLOSED without ever touching the disposed manager.
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(bm) as usize) {
                Some(slot) if slot.gen == handle_gen(bm) => {
                    if slot.closed {
                        // Already closed: report GN_E_CLOSED below.
                        None
                    } else if slot.bm.is_some() {
                        slot.closed = true;
                        slot.bm.clone()
                    } else {
                        // Disposed tombstone.
                        return bad_handle();
                    }
                }
                _ => return bad_handle(),
            }
        };
        match cell {
            Some(cell) => {
                // The teardown always completes; a page the caller still holds
                // as a zero-copy view is reported as GN_E_ILLEGAL_STATE instead
                // of leaving a dangling `MemorySegment` behind.
                match lock_bm(&cell).try_dispose() {
                    Ok(()) => GN_OK,
                    Err(e) => map_bm(e),
                }
            }
            None => closed(),
        }
    })
}

/// Dispose the manager and release the handle.  Idempotent (unknown handles are
/// already gone), like `gn_bfile_dispose`.
#[no_mangle]
pub extern "C" fn gn_bmgr_dispose(bm: u64) -> i32 {
    ffi_body!({
        // Take the slot out of the table first: later calls with this handle see
        // GN_E_BAD_HANDLE, while an in-flight call keeps its cloned `Arc` — and
        // therefore the `Bm` — alive until it returns.  The (now empty) slot
        // stays as a tombstone so the index is never reused.
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(bm) as usize) {
                Some(slot) if slot.gen == handle_gen(bm) => slot.bm.take(),
                _ => None,
            }
        };
        if let Some(cell) = cell {
            // Wait for the last in-flight call, dispose, then drop the manager
            // exactly once when this `Arc` (the slot's last reference) goes away.
            // A view the caller never returned is reported like in
            // `gn_bmgr_close`: the slot is already gone, so the handle cannot be
            // reused, and the code tells the caller its `MemorySegment` died.
            match lock_bm(&cell).try_dispose() {
                Ok(()) => GN_OK,
                Err(e) => map_bm(e),
            }
        } else {
            GN_OK
        }
    })
}

/* ------------------------------------------------------------------ *
 * §6.1 simple state
 * ------------------------------------------------------------------ */

#[no_mangle]
pub extern "C" fn gn_bmgr_get_buffer_size(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.buffer_size())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_lock_count(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.lock_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// L1′ step 3: enable transaction pinning with at most `limit` pages.
///
/// A pinned page stays locked in the cache and reports no page version, so an
/// already-imaged page is served without a version lookup. `limit == 0`
/// disables the mode and releases every pin. Pins are flushed automatically at
/// checkpoint/undo/redo/save boundaries, so `lock_count` returns to zero.
#[no_mangle]
pub extern "C" fn gn_bmgr_set_pin_limit(bm: u64, limit: i32) -> i32 {
    ffi_body!({
        let limit = usize::try_from(limit.max(0)).unwrap_or(0);
        match with_bm(bm, |m| m.set_pin_limit(limit).map_err(map_bm)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Release every transaction pin now (explicit DBHandle boundary hook).
#[no_mangle]
pub extern "C" fn gn_bmgr_unpin_all(bm: u64) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            m.unpin_all();
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Report the number of pinned pages and the pin-flush epoch.
#[no_mangle]
pub extern "C" fn gn_bmgr_get_pin_stats(bm: u64, out_pinned: *mut i32, out_epoch: *mut u64) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_pinned) {
            return c;
        }
        if let Err(c) = require_out(out_epoch) {
            return c;
        }
        match with_bm(bm, |m| Ok((m.pinned_count(), m.pin_epoch()))) {
            Ok((pinned, epoch)) => {
                unsafe {
                    *out_pinned = pinned as i32;
                    *out_epoch = epoch;
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_shared_handles(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.shared_handle_count() as i32)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_is_corrupted(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.is_corrupted() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_set_corrupted_state(bm: u64) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            m.set_corrupted_state();
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_index_count(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.index_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_allocated_count(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.allocated_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_free_count(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.free_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/* ------------------------------------------------------------------ *
 * §6.1 buffer plane (two-phase, fixed buffer size)
 * ------------------------------------------------------------------ */

/// Read buffer `id` into the caller's `inout.data` plane.
///
/// `inout` is in/out: `data`/`data_len` address the caller-owned plane and must
/// be `gn_bmgr_get_buffer_size()` bytes; on success `id`, `empty` and `dirty`
/// describe the buffer.  The buffer stays locked until
/// `gn_bmgr_release_buffer`.
#[no_mangle]
pub extern "C" fn gn_bmgr_get_buffer(
    bm: u64,
    id: i32,
    inout: *mut GnBuf,
    out_id: *mut i32,
    out_empty: *mut u8,
    out_dirty: *mut u8,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_id) {
            return c;
        }
        if let Err(c) = require_out(out_empty) {
            return c;
        }
        if let Err(c) = require_out(out_dirty) {
            return c;
        }
        if inout.is_null() {
            return illegal("null out pointer");
        }
        let b = unsafe { &mut *inout };
        match with_bm(bm, |m| {
            let bs = m.buffer_size().max(0) as usize;
            if b.data.is_null() {
                return Err(illegal("null out pointer"));
            }
            if b.data_len as usize != bs {
                return Err(illegal("Bad buffer size"));
            }
            // One copy, straight from the cache plane into the caller's plane:
            // the manager keeps the cache plane for reuse, so no intermediate
            // `Vec` is built here.
            let dst = unsafe { std::slice::from_raw_parts_mut(b.data, bs) };
            m.copy_buffer_into(id, dst).map_err(map_bm)?;
            b.id = id;
            b.empty = 0;
            b.dirty = 0;
            unsafe {
                *out_id = id;
                *out_empty = 0;
                *out_dirty = 0;
            }
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Allocate a new (or recycled) buffer.  `inout.data` receives the current
/// bytes; the buffer is dirty until released (BufferMgr.java:1013-1016).
#[no_mangle]
pub extern "C" fn gn_bmgr_create_buffer(bm: u64, inout: *mut GnBuf, out_id: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_id) {
            return c;
        }
        if inout.is_null() {
            return illegal("null out pointer");
        }
        let b = unsafe { &mut *inout };
        match with_bm(bm, |m| {
            let bs = m.buffer_size().max(0) as usize;
            if b.data.is_null() {
                return Err(illegal("null out pointer"));
            }
            if b.data_len as usize != bs {
                return Err(illegal("Bad buffer size"));
            }
            let dst = unsafe { std::slice::from_raw_parts_mut(b.data, bs) };
            let id = m.create_buffer_into(dst).map_err(map_bm)?;
            b.id = id;
            b.empty = 0;
            b.dirty = 1;
            unsafe { *out_id = id };
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Give a locked buffer back.  `dirty` / `empty` come from the Java
/// `DataBuffer` (recon R2); the native side must not re-derive them.
#[no_mangle]
pub extern "C" fn gn_bmgr_release_buffer(
    bm: u64,
    id: i32,
    input: *const GnBuf,
    dirty: u8,
    empty: u8,
) -> i32 {
    ffi_body!({
        // `input` is a caller-owned *input* buffer, not an out parameter, so the
        // rejection names it as such instead of reusing the out-parameter text.
        if input.is_null() {
            return illegal("null input buffer");
        }
        let b = unsafe { &*input };
        match with_bm(bm, |m| {
            let bs = m.buffer_size().max(0) as usize;
            if b.data.is_null() {
                return Err(illegal("null input data"));
            }
            if b.data_len as usize != bs {
                return Err(illegal("Bad buffer size"));
            }
            // Hand the caller's plane over as a borrow: `Bm` copies it once into
            // the buffer manager's own plane (no intermediate `to_vec()` here).
            let data = unsafe { std::slice::from_raw_parts(b.data, bs) };
            m.release_buffer(id, data, dirty != 0, empty != 0)
                .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Pin buffer `id` as a zero-copy view.  On success `out_ptr` / `out_len`
/// describe the page bytes in the manager's own cache memory and `out_empty` the
/// page's empty flag.  The page stays locked — and out of the eviction scan —
/// until `gn_bmgr_unpin_buffer`.
#[no_mangle]
pub extern "C" fn gn_bmgr_pin_buffer(
    bm: u64,
    id: i32,
    out_ptr: *mut *mut u8,
    out_len: *mut i32,
    out_empty: *mut u8,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_ptr) {
            return c;
        }
        if let Err(c) = require_out(out_len) {
            return c;
        }
        if let Err(c) = require_out(out_empty) {
            return c;
        }
        match with_bm(bm, |m| m.pin_buffer_view(id).map_err(map_bm)) {
            Ok((ptr, len, empty)) => {
                unsafe {
                    *out_ptr = ptr;
                    *out_len = len as i32;
                    *out_empty = empty as u8;
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Release a page pinned by `gn_bmgr_pin_buffer` / `gn_bmgr_create_buffer_view`.
/// `copied != 0` copies `input`'s bytes back into the page first (the caller had
/// to materialise the page as a Java array); `copied == 0` means the caller wrote
/// the page in place, so nothing is copied.
#[no_mangle]
pub extern "C" fn gn_bmgr_unpin_buffer(
    bm: u64,
    id: i32,
    copied: u8,
    input: *const GnBuf,
    dirty: u8,
    empty: u8,
) -> i32 {
    ffi_body!({
        // Same top-level witness check as `gn_bmgr_release_buffer`: the input
        // buffer is only required when the caller materialised the page.
        // `input` is an *input* buffer here too: only the page bytes cross back,
        // so a null one is reported as a missing input, not as an out pointer.
        if copied != 0 && input.is_null() {
            return illegal("null input buffer");
        }
        match with_bm(bm, |m| {
            let bs = m.buffer_size().max(0) as usize;
            let data = if copied != 0 {
                let b = unsafe { &*input };
                if b.data.is_null() {
                    return Err(illegal("null input data"));
                }
                if b.data_len as usize != bs {
                    return Err(illegal("Bad buffer size"));
                }
                Some(unsafe { std::slice::from_raw_parts(b.data, bs) })
            } else {
                None
            };
            m.unpin_buffer_view(id, data, dirty != 0, empty != 0)
                .map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Allocate a new (or recycled) buffer and pin it as a zero-copy view.  The
/// buffer is dirty until released (BufferMgr.java:1013-1016).
#[no_mangle]
pub extern "C" fn gn_bmgr_create_buffer_view(
    bm: u64,
    out_id: *mut i32,
    out_ptr: *mut *mut u8,
    out_len: *mut i32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_id) {
            return c;
        }
        if let Err(c) = require_out(out_ptr) {
            return c;
        }
        if let Err(c) = require_out(out_len) {
            return c;
        }
        match with_bm(bm, |m| m.create_buffer_view().map_err(map_bm)) {
            Ok((id, ptr, len)) => {
                unsafe {
                    *out_id = id;
                    *out_ptr = ptr;
                    *out_len = len as i32;
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Delete buffer `id` (`BufferMgr.deleteBuffer`: empty + dirty release).
#[no_mangle]
pub extern "C" fn gn_bmgr_delete_buffer(bm: u64, id: i32) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| m.delete_buffer(id).map_err(map_bm)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/* ------------------------------------------------------------------ *
 * §6.1 checkpoint plane
 * ------------------------------------------------------------------ */

#[no_mangle]
pub extern "C" fn gn_bmgr_at_checkpoint(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.at_checkpoint() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_checkpoint(bm: u64, out_ok: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_ok) {
            return c;
        }
        match with_bm(bm, |m| m.checkpoint().map_err(map_bm)) {
            Ok(v) => {
                unsafe { *out_ok = v as u8 };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_undo(bm: u64, redoable: u8, out_ok: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_ok) {
            return c;
        }
        match with_bm(bm, |m| {
            let undone = m.undo(redoable != 0).map_err(map_bm)?;
            // Java `DBHandle.undo` refreshes the cached change state after the
            // manager moved (`DBHandle.java:664-678`).
            m.txn_cache_changed();
            Ok(undone)
        }) {
            Ok(v) => {
                // The page plane moved: every table on this manager re-checks
                // its root (`Table.resetNativeStorage`, `Table.java:292-308`).
                if v {
                    crate::db::table::reset_tables_on_bmgr(bm);
                }
                unsafe { *out_ok = v as u8 };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_redo(bm: u64, out_ok: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_ok) {
            return c;
        }
        match with_bm(bm, |m| {
            let redone = m.redo().map_err(map_bm)?;
            // Java `DBHandle.redo` refreshes the cached change state
            // (`DBHandle.java:710-724`).
            m.txn_cache_changed();
            Ok(redone)
        }) {
            Ok(v) => {
                if v {
                    crate::db::table::reset_tables_on_bmgr(bm);
                }
                unsafe { *out_ok = v as u8 };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_clear_checkpoints(bm: u64) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| m.clear_checkpoints().map_err(map_bm)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_set_max_undos(bm: u64, max_undos: i32) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| m.set_max_undos(max_undos).map_err(map_bm)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_max_undos(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.max_undos())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_has_undo(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.has_undo() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_has_redo(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.has_redo() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_undo_count(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.undo_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_redo_count(bm: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.redo_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_get_mod_count(bm: u64, out: *mut i64) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.mod_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_is_changed(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.is_changed() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/* ------------------------------------------------------------------ *
 * G2 (A04): engine-owned transaction boundary
 * ------------------------------------------------------------------ */

/// Begin (or re-enter) a transaction; `*out_depth` is the depth after the call.
///
/// The nesting count is the engine's own (`Bm::txn_begin`), sunk from the
/// caller-level count A04 asks for; Java `DBHandle.startTransaction`
/// (`DBHandle.java:480-494`) itself is single-level.
#[no_mangle]
pub extern "C" fn gn_txn_begin(bm: u64, out_depth: *mut i64) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_depth) {
            return c;
        }
        match with_bm(bm, |m| {
            let depth = m.txn_begin();
            // G6 (A13): only the outermost begin opens a transaction number and
            // records the boundary, like `TraceSink.txnBegin`
            // (`TraceSink.java:121-124`). A nested begin is not a boundary.
            if depth == 1 {
                m.record_txn_boundary(crate::db::events::GN_EV_TXN_BEGIN);
            }
            Ok(depth)
        }) {
            Ok(v) => {
                unsafe { *out_depth = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Close one transaction level; `*out_committed` is 1 only when the outermost
/// level committed a checkpoint. No open transaction is `GN_E_ILLEGAL_STATE`
/// (`DBHandle.java:417-424`).
#[no_mangle]
pub extern "C" fn gn_txn_commit(bm: u64, out_committed: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_committed) {
            return c;
        }
        match with_bm(bm, |m| {
            let committed = m.txn_commit().map_err(map_bm)?;
            // G6 (A13): the end is recorded when the outermost level really
            // committed a checkpoint, after the call that moved the pages
            // (`TraceSink.java:130-131`). An inner level, or an outermost level
            // with nothing pending, closes no boundary.
            if committed && m.txn_depth() == 0 {
                m.record_txn_boundary(crate::db::events::GN_EV_TXN_END);
            }
            Ok(committed)
        }) {
            Ok(v) => {
                unsafe { *out_committed = v as u8 };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Close one transaction level; the outermost level undoes the pages it wrote.
#[no_mangle]
pub extern "C" fn gn_txn_abort(bm: u64, out_undone: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_undone) {
            return c;
        }
        match with_bm(bm, |m| {
            let undone = m.txn_abort().map_err(map_bm)?;
            // G6 (A13): the rollback is recorded whenever the outermost level
            // closed, whether or not there was anything to undo — Java's
            // `endTransaction` traces on the rollback path too
            // (`DBHandle.java:507-519`). The events the aborted writes already
            // produced are not retracted (design §2.3).
            if m.txn_depth() == 0 {
                m.record_txn_boundary(crate::db::events::GN_EV_ROLLBACK);
            }
            Ok(undone)
        }) {
            Ok(v) => {
                if v {
                    // The outermost abort undid the pages: same root re-check
                    // as a direct `gn_bmgr_undo`.
                    crate::db::table::reset_tables_on_bmgr(bm);
                }
                unsafe { *out_undone = v as u8 };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_txn_depth(bm: u64, out: *mut i64) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.txn_depth())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_txn_is_active(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.txn_is_active() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Java `DBHandle.isChanged` (`DBHandle.java:790-795`).
#[no_mangle]
pub extern "C" fn gn_txn_is_changed(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.txn_is_changed() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Java `DBHandle.canUndo` (`DBHandle.java:653-655`).
#[no_mangle]
pub extern "C" fn gn_txn_can_undo(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.txn_can_undo() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_modified_since_snapshot(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.modified_since_snapshot() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_reset_modified_since_snapshot(bm: u64) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| m.reset_modified_since_snapshot().map_err(map_bm)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/* ------------------------------------------------------------------ *
 * §6.1 diagnostics
 * ------------------------------------------------------------------ */

#[no_mangle]
pub extern "C" fn gn_bmgr_get_cache_stats(
    bm: u64,
    hits: *mut i64,
    misses: *mut i64,
    low_water: *mut i32,
    cache_size: *mut i32,
    buffers_on_hand: *mut i32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(hits) {
            return c;
        }
        if let Err(c) = require_out(misses) {
            return c;
        }
        if let Err(c) = require_out(low_water) {
            return c;
        }
        if let Err(c) = require_out(cache_size) {
            return c;
        }
        if let Err(c) = require_out(buffers_on_hand) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.cache_stats())) {
            Ok(s) => {
                unsafe {
                    *hits = s.hits;
                    *misses = s.misses;
                    *low_water = s.low_water;
                    *cache_size = s.cache_size;
                    *buffers_on_hand = s.buffers_on_hand;
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// `getStatusInfo()` with the same two-phase string negotiation as
/// `gn_bfile_get_param_names`: `out_len` always receives the required byte count
/// (UTF-8 text plus the terminating NUL); a NULL `buf` or a `cap` that is too
/// small is the length-probe call and returns `GN_OK`.
#[no_mangle]
pub extern "C" fn gn_bmgr_get_status_info(
    bm: u64,
    buf: *mut c_char,
    cap: u32,
    out_len: *mut u32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_len) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.status_info())) {
            Ok(text) => {
                let total = text.len() + 1;
                unsafe { *out_len = total as u32 };
                if buf.is_null() || (cap as usize) < total {
                    return GN_OK; // ask-for-the-length call
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(text.as_ptr(), buf as *mut u8, text.len());
                    *buf.add(text.len()) = 0;
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bmgr_reset_cache_stats(bm: u64) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            m.reset_cache_stats();
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// `BufferMgr.cleanupOldCacheFiles()`: delete stale `ghidra*.cache` files in the
/// temp directory.  No handle, no state.
#[no_mangle]
pub extern "C" fn gn_bmgr_cleanup_old_cache_files() -> i32 {
    ffi_body!({
        let _ = cleanup_old_cache_files();
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * §6.1 save plane (stubbed for S1 — see the module docs)
 * ------------------------------------------------------------------ */

#[no_mangle]
pub extern "C" fn gn_bmgr_can_save(bm: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.can_save() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// `save(...)`: write the current generation into the target buffer file.
///
/// `out_path_utf8` is the file the host obtained from
/// `ManagedBufferFile.getSaveFile()`; the kernel opens/writes/closes it.  The
/// host keeps the `associate` / rebaseline step (`doSetSourceFile`) because
/// Java runs it after `saveCompleted` and after `outFile.setReadOnly()`.
#[no_mangle]
pub extern "C" fn gn_bmgr_save(
    bm: u64,
    out_path_utf8: *const c_char,
    mon: *const GnMonitor,
) -> i32 {
    ffi_body!({
        let out_path = match cpath_opt(out_path_utf8) {
            Ok(Some(p)) => p,
            Ok(None) => return illegal("null out path"),
            Err(code) => return code,
        };
        let cancel = || unsafe { monitor_cancelled(mon) };
        match with_bm(bm, |m| {
            m.save(Path::new(&out_path), &cancel).map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// `saveAs(...)`: same as [`gn_bmgr_save`] but the target must be empty.  The
/// `associate` flag is applied by the host (`BufferMgr.saveAs` → `doSetSourceFile`).
#[no_mangle]
pub extern "C" fn gn_bmgr_save_as(
    bm: u64,
    out_path_utf8: *const c_char,
    mon: *const GnMonitor,
) -> i32 {
    ffi_body!({
        let out_path = match cpath_opt(out_path_utf8) {
            Ok(Some(p)) => p,
            Ok(None) => return illegal("null out path"),
            Err(code) => return code,
        };
        let cancel = || unsafe { monitor_cancelled(mon) };
        match with_bm(bm, |m| {
            m.save_as(Path::new(&out_path), &cancel).map_err(map_bm)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// The ascending free-index list of the current generation (`doSave`'s
/// `outFile.setFreeIndexes(indexProvider.getFreeIndexes())`).
///
/// Length-probe semantics like `gn_bfile_get_param_names`: with `out == NULL`
/// (or `cap` too small) nothing is written, `*out_len` receives the required
/// count and `GN_OK` is returned.
#[no_mangle]
pub extern "C" fn gn_bmgr_get_free_indexes(
    bm: u64,
    out: *mut i32,
    cap: u32,
    out_len: *mut u32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_len) {
            return c;
        }
        let free = match with_bm(bm, |m| Ok(m.get_free_indexes())) {
            Ok(v) => v,
            Err(c) => return c,
        };
        unsafe { *out_len = free.len() as u32 };
        if out.is_null() || (cap as usize) < free.len() {
            return GN_OK; // ask-for-the-length call
        }
        for (i, index) in free.iter().enumerate() {
            unsafe { *out.add(i) = *index };
        }
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * Tests
 * ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{c_void, CString};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Barrier;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn last_error() -> String {
        unsafe { CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    fn open_bm(buffer_size: i32, max_undos: i32) -> u64 {
        let mut h: u64 = 0;
        let rc = gn_bmgr_open(std::ptr::null(), buffer_size, 64 * 1024, max_undos, &mut h);
        assert_eq!(rc, GN_OK, "open failed: {}", last_error());
        assert_ne!(h, 0);
        h
    }

    fn buffer_size_of(h: u64) -> usize {
        let mut bs: i32 = 0;
        assert_eq!(gn_bmgr_get_buffer_size(h, &mut bs), GN_OK);
        bs.max(0) as usize
    }

    #[test]
    fn ffi_create_release_checkpoint_undo_roundtrip() {
        let h = open_bm(1024, 10);
        let bs = buffer_size_of(h);
        assert_eq!(bs, 1019);

        let mut data = vec![0u8; bs];
        let mut buf = GnBuf {
            id: 0,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        let mut id: i32 = -1;
        assert_eq!(gn_bmgr_create_buffer(h, &mut buf, &mut id), GN_OK);
        assert_eq!(id, 0);
        assert_eq!(buf.dirty, 1);

        let mut ok: u8 = 0;
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(ok, 0, "a locked buffer must not checkpoint");

        // Release inside a tiny helper so the borrow of `data` ends.
        data[0] = 0x42;
        let release = GnBuf {
            id,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        assert_eq!(gn_bmgr_release_buffer(h, id, &release, 1, 0), GN_OK);
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(ok, 1);

        let mut allocated: i32 = -1;
        assert_eq!(gn_bmgr_get_allocated_count(h, &mut allocated), GN_OK);
        assert_eq!(allocated, 1);

        let mut undo_ok: u8 = 0;
        assert_eq!(gn_bmgr_undo(h, 1, &mut undo_ok), GN_OK);
        assert_eq!(undo_ok, 1);
        assert_eq!(gn_bmgr_get_allocated_count(h, &mut allocated), GN_OK);
        assert_eq!(allocated, 0);

        let mut redo_ok: u8 = 0;
        assert_eq!(gn_bmgr_redo(h, &mut redo_ok), GN_OK);
        assert_eq!(redo_ok, 1);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        assert_eq!(gn_bmgr_dispose(h), GN_OK, "dispose must be idempotent");
    }

    /// Create one buffer and release it dirty, leaving a change to checkpoint.
    fn seed_dirty(h: u64) {
        let bs = buffer_size_of(h);
        let mut data = vec![0u8; bs];
        let mut buf = GnBuf {
            id: 0,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        let mut id: i32 = -1;
        assert_eq!(gn_bmgr_create_buffer(h, &mut buf, &mut id), GN_OK);
        assert_eq!(gn_bmgr_release_buffer(h, id, &buf, 1, 0), GN_OK);
    }

    /// Seed one dirty buffer then checkpoint, so `undo`/`redo` have a transaction.
    fn seed_and_checkpoint(h: u64) {
        seed_dirty(h);
        let mut ok: u8 = 0;
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(ok, 1);
    }

    #[test]
    fn ffi_index_count_and_snapshot_flag_reset_cover_logical_extent() {
        let h = open_bm(1024, 10);
        let bs = buffer_size_of(h);
        let mut data = vec![0u8; bs];
        let mut ids = Vec::new();
        for i in 0..3u8 {
            let mut buf = GnBuf {
                id: 0,
                empty: 0,
                dirty: 1,
                _pad: [0; 2],
                data: data.as_mut_ptr(),
                data_len: bs as u32,
            };
            let mut id = -1;
            assert_eq!(gn_bmgr_create_buffer(h, &mut buf, &mut id), GN_OK);
            data[0] = i;
            assert_eq!(gn_bmgr_release_buffer(h, id, &buf, 1, 0), GN_OK);
            ids.push(id);
        }
        assert_eq!(gn_bmgr_delete_buffer(h, ids[1]), GN_OK);

        let mut count = -1;
        assert_eq!(gn_bmgr_get_index_count(h, &mut count), GN_OK);
        assert_eq!(count, 3, "logical extent retains the non-tail free index");
        let mut modified = 0;
        assert_eq!(gn_bmgr_modified_since_snapshot(h, &mut modified), GN_OK);
        assert_eq!(modified, 1);
        assert_eq!(gn_bmgr_reset_modified_since_snapshot(h), GN_OK);
        assert_eq!(gn_bmgr_modified_since_snapshot(h, &mut modified), GN_OK);
        assert_eq!(modified, 0);

        assert_eq!(
            gn_bmgr_get_index_count(h, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(gn_bmgr_close(h), GN_OK);
        assert_eq!(gn_bmgr_get_index_count(h, &mut count), GN_E_CLOSED);
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    #[test]
    fn ffi_bad_and_closed_handles_report_the_abi_codes() {
        let mut bs: i32 = 0;
        assert_eq!(
            gn_bmgr_get_buffer_size(0xdead_beef, &mut bs),
            GN_E_BAD_HANDLE
        );
        assert_eq!(last_error(), "bad handle");

        let h = open_bm(1024, 4);
        assert_eq!(gn_bmgr_close(h), GN_OK);
        assert_eq!(gn_bmgr_get_buffer_size(h, &mut bs), GN_E_CLOSED);
        assert_eq!(last_error(), "buffer manager is closed");
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    #[test]
    fn ffi_dispose_with_a_live_view_reports_illegal_state() {
        let h = open_bm(1024, 10);
        let mut id: i32 = -1;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: i32 = 0;
        assert_eq!(
            gn_bmgr_create_buffer_view(h, &mut id, &mut ptr, &mut len),
            GN_OK
        );
        assert!(!ptr.is_null());
        assert_eq!(len as usize, buffer_size_of(h));

        // The view the caller never returned is reported, rather than leaving a
        // `MemorySegment` pointing into a freed cache page.
        assert_eq!(gn_bmgr_dispose(h), GN_E_ILLEGAL_STATE);
        assert_eq!(last_error(), format!("Buffer in use: {}", id));
        // The slot is gone either way, so a repeated dispose finds nothing.
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    #[test]
    fn ffi_status_info_is_two_phase() {
        let h = open_bm(1024, 10);
        let mut len: u32 = 0;
        assert_eq!(
            gn_bmgr_get_status_info(h, std::ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        assert!(len > 1);
        let mut text = vec![0u8; len as usize];
        assert_eq!(
            gn_bmgr_get_status_info(h, text.as_mut_ptr() as *mut c_char, len, &mut len),
            GN_OK
        );
        let s = String::from_utf8_lossy(&text[..text.len() - 1]).into_owned();
        assert!(s.starts_with("Checkpoints: "), "got {s:?}");
        assert!(s.contains("Buffer size: 1019"));
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    #[test]
    fn ffi_save_without_source_is_rejected_and_can_save_is_false() {
        let h = open_bm(1024, 10);
        let mut can: u8 = 9;
        assert_eq!(gn_bmgr_can_save(h, &mut can), GN_OK);
        assert_eq!(can, 0, "no source file => canSave() is false");
        let out = temp_path("nosrc");
        let out_c = CString::new(out.to_string_lossy().into_owned()).expect("path");
        assert_eq!(gn_bmgr_save(h, out_c.as_ptr(), std::ptr::null()), GN_E_IO);
        assert_eq!(last_error(), "Save not allowed");
        // saveAs does not need a source (JavaBufferMgr.saveAs:1927-1953).
        assert_eq!(gn_bmgr_save_as(h, out_c.as_ptr(), std::ptr::null()), GN_OK);
        assert!(out.is_file(), "saveAs must create the target file");
        let mut len: u32 = 0;
        assert_eq!(
            gn_bmgr_get_free_indexes(h, std::ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        assert_eq!(len, 0);
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn ffi_save_as_roundtrip_through_path_and_free_indexes() {
        let h = open_bm(1024, 10);
        let bs = buffer_size_of(h);
        let mut data = vec![0u8; bs];
        let mut id: i32 = -1;
        let mut ids = Vec::new();
        for i in 0..3u8 {
            let mut buf = GnBuf {
                id: 0,
                empty: 0,
                dirty: 1,
                _pad: [0; 2],
                data: data.as_mut_ptr(),
                data_len: bs as u32,
            };
            // create_buffer is in/out: it fills the plane, so set the payload
            // afterwards and release it as dirty.
            assert_eq!(gn_bmgr_create_buffer(h, &mut buf, &mut id), GN_OK);
            data[0] = i;
            assert_eq!(gn_bmgr_release_buffer(h, id, &buf, 1, 0), GN_OK);
            ids.push(id);
        }
        // Free a non-last id: freeing the last id truncates the index space.
        assert_eq!(gn_bmgr_delete_buffer(h, ids[1]), GN_OK);

        let out = temp_path("as_path");
        let out_c = CString::new(out.to_string_lossy().into_owned()).expect("path");
        assert_eq!(gn_bmgr_save_as(h, out_c.as_ptr(), std::ptr::null()), GN_OK);

        let mut len: u32 = u32::MAX;
        assert_eq!(
            gn_bmgr_get_free_indexes(h, std::ptr::null_mut(), 0, &mut len),
            GN_OK,
            "NULL buffer is the ask-for-the-length call"
        );
        assert_eq!(len, 1);
        let mut free = vec![0i32; len as usize];
        assert_eq!(
            gn_bmgr_get_free_indexes(h, free.as_mut_ptr(), len, &mut len),
            GN_OK
        );
        assert_eq!(free, vec![1]);

        let mut f = crate::db::bfile::BufferFile::open(&out, true).expect("reopen");
        assert_eq!(f.index_count(), 3);
        assert_eq!(f.get_free_indexes().to_vec(), vec![1]);
        let mut got = vec![0u8; bs];
        f.get_buffer(0, &mut got).expect("get 0");
        assert_eq!(got[0], 0);
        f.get_buffer(2, &mut got).expect("get 2");
        assert_eq!(got[0], 2);
        drop(f);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn ffi_save_reports_cancellation() {
        let h = open_bm(1024, 10);
        let bs = buffer_size_of(h);
        let mut data = vec![0u8; bs];
        let mut buf = GnBuf {
            id: 0,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        let mut id: i32 = -1;
        assert_eq!(gn_bmgr_create_buffer(h, &mut buf, &mut id), GN_OK);
        assert_eq!(gn_bmgr_release_buffer(h, id, &buf, 1, 0), GN_OK);
        assert_eq!(last_error(), "");

        unsafe extern "C" fn cancelled(_ctx: *mut c_void) -> i32 {
            1
        }
        let mon = GnMonitor {
            is_cancelled: Some(cancelled),
            ctx: std::ptr::null_mut(),
        };
        let out = temp_path("cancel");
        let out_c = CString::new(out.to_string_lossy().into_owned()).expect("path");
        let rc = gn_bmgr_save_as(h, out_c.as_ptr(), &mon);
        let _ = mon;
        assert_eq!(rc, GN_E_CANCELLED, "msg={}", last_error());
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&out);
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "gn_ffi_bmgr_save_{}_{}_{}.gbf",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    #[test]
    fn ffi_corrupted_manager_refuses_buffers_but_reports_can_save() {
        let h = open_bm(1024, 10);
        assert_eq!(gn_bmgr_set_corrupted_state(h), GN_OK);
        let mut corrupt: u8 = 0;
        assert_eq!(gn_bmgr_is_corrupted(h, &mut corrupt), GN_OK);
        assert_eq!(corrupt, 1);
        let mut can: u8 = 9;
        assert_eq!(gn_bmgr_can_save(h, &mut can), GN_OK);
        assert_eq!(can, 0);
        let bs = buffer_size_of(h);
        let mut data = vec![0u8; bs];
        let mut buf = GnBuf {
            id: 0,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        let mut id: i32 = -1;
        assert_eq!(
            gn_bmgr_create_buffer(h, &mut buf, &mut id),
            GN_E_IO,
            "corrupted manager must refuse"
        );
        assert_eq!(last_error(), "Corrupted BufferMgr state");
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        let _ = SystemTime::now().duration_since(UNIX_EPOCH);
    }

    /// ABI-level regression for the fresh-manager `isChanged()` defect: the
    /// facade reads the initial state right after gn_bmgr_open and must see an
    /// unchanged manager sitting at the baseline checkpoint.
    #[test]
    fn ffi_fresh_manager_is_not_changed() {
        let h = open_bm(1024, 10);

        let mut changed: u8 = 9;
        assert_eq!(gn_bmgr_is_changed(h, &mut changed), GN_OK);
        assert_eq!(changed, 0, "fresh manager must not report a change");

        let mut at_cp: u8 = 9;
        assert_eq!(gn_bmgr_at_checkpoint(h, &mut at_cp), GN_OK);
        assert_eq!(at_cp, 1);

        let mut mod_count: i64 = -1;
        assert_eq!(gn_bmgr_get_mod_count(h, &mut mod_count), GN_OK);
        assert_eq!(mod_count, 0);

        let mut can: u8 = 9;
        assert_eq!(gn_bmgr_can_save(h, &mut can), GN_OK);
        assert_eq!(can, 0, "no source file yet, so saving is not allowed");

        // The initial status text shows the 0-based baseline id.
        let mut len: u32 = 0;
        assert_eq!(
            gn_bmgr_get_status_info(h, std::ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        let mut text = vec![0i8; len as usize];
        assert_eq!(
            gn_bmgr_get_status_info(h, text.as_mut_ptr(), len, &mut len),
            GN_OK
        );
        let s = unsafe { CStr::from_ptr(text.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        assert!(s.starts_with("Checkpoints: 0"), "got {s:?}");

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// ABI-level regression for the freed-then-reallocated undo/redo sequence
    /// that native-mode `BufferMgrTest.testRedo` hit (BufferMgrTest.java:581).
    /// Java's undo/redo free the index unconditionally
    /// (JavaBufferMgr.java:1355-1358 and :1433-1439), so the ABI must return
    /// GN_OK for a correct sequence instead of a reconciliation error.
    #[test]
    fn ffi_reallocated_buffer_undo_redo_returns_ok() {
        let h = open_bm(1024, 10);
        let bs = buffer_size_of(h);
        let mut data = vec![0u8; bs];
        let mut id: i32 = -1;

        {
            let mut buf = GnBuf {
                id: 0,
                empty: 0,
                dirty: 0,
                _pad: [0; 2],
                data: data.as_mut_ptr(),
                data_len: bs as u32,
            };
            assert_eq!(gn_bmgr_create_buffer(h, &mut buf, &mut id), GN_OK);
        }
        assert_eq!(id, 0);
        data[0] = 1;
        let rel = GnBuf {
            id,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        assert_eq!(gn_bmgr_release_buffer(h, id, &rel, 1, 0), GN_OK);

        let mut ok: u8 = 0;
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(ok, 1);

        // Free buffer 0 and hand the freed index out again in a later checkpoint.
        assert_eq!(gn_bmgr_delete_buffer(h, id), GN_OK);
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(ok, 1);

        let mut reused: i32 = -1;
        {
            let mut buf = GnBuf {
                id: 0,
                empty: 0,
                dirty: 0,
                _pad: [0; 2],
                data: data.as_mut_ptr(),
                data_len: bs as u32,
            };
            assert_eq!(gn_bmgr_create_buffer(h, &mut buf, &mut reused), GN_OK);
        }
        assert_eq!(reused, id, "the freed index must be reused");
        let rel2 = GnBuf {
            id: reused,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: bs as u32,
        };
        assert_eq!(gn_bmgr_release_buffer(h, reused, &rel2, 1, 0), GN_OK);
        assert_eq!(gn_bmgr_checkpoint(h, &mut ok), GN_OK);
        assert_eq!(ok, 1);

        // undo the re-allocation: Java frees the index, no guard.
        let mut undo_ok: u8 = 0;
        let rc = gn_bmgr_undo(h, 1, &mut undo_ok);
        assert_eq!(rc, GN_OK, "gn_bmgr_undo: {}", last_error());
        assert_eq!(undo_ok, 1);
        let mut free: i32 = -1;
        assert_eq!(gn_bmgr_get_free_count(h, &mut free), GN_OK);
        assert_eq!(free, 1);

        // redo it: the index is allocated again.
        let mut redo_ok: u8 = 0;
        let rc = gn_bmgr_redo(h, &mut redo_ok);
        assert_eq!(rc, GN_OK, "gn_bmgr_redo: {}", last_error());
        assert_eq!(redo_ok, 1);
        let mut allocated: i32 = -1;
        assert_eq!(gn_bmgr_get_allocated_count(h, &mut allocated), GN_OK);
        assert_eq!(allocated, 1);

        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /* -------------------------------------------------------------- *
     * Concurrency regressions (`l0-abi-draft.md:227`)
     * -------------------------------------------------------------- */

    /// Regression for the frozen ABI rule "同一个句柄允许跨线程调用 … Rust 内部
    /// 对每个句柄加一把 Mutex" (`docs/programdb/design/l0-abi-draft.md:227`).
    ///
    /// The old `take_bm`/`put_bm` protocol moved the `Bm` out of the handle table
    /// for the duration of every call, so a second overlapping call on the same
    /// handle failed with `GN_E_ILLEGAL_STATE` ("handle is in use").  Calls must
    /// now queue on the per-handle mutex and all return `GN_OK`.
    #[test]
    fn concurrent_calls_on_same_handle_queue() {
        const THREADS: usize = 4;
        const ITERS: usize = 100;
        let h = open_bm(1024, 10);
        let gate = Arc::new(Barrier::new(THREADS));
        let rejections = Arc::new(Mutex::new(Vec::<String>::new()));

        let mut workers = Vec::new();
        for t in 0..THREADS {
            let gate = Arc::clone(&gate);
            let rejections = Arc::clone(&rejections);
            workers.push(std::thread::spawn(move || {
                for i in 0..ITERS {
                    // Keep the four threads in lockstep so the calls overlap.
                    gate.wait();
                    let mut bs: i32 = 0;
                    let rc = gn_bmgr_get_buffer_size(h, &mut bs);
                    if rc != GN_OK {
                        rejections.lock().unwrap().push(format!(
                            "thread {t} iter {i}: get_buffer_size rc={rc} msg={:?}",
                            last_error()
                        ));
                    }
                    let mut len: u32 = 0;
                    let rc = gn_bmgr_get_status_info(h, std::ptr::null_mut(), 0, &mut len);
                    if rc != GN_OK {
                        rejections.lock().unwrap().push(format!(
                            "thread {t} iter {i}: get_status_info rc={rc} msg={:?}",
                            last_error()
                        ));
                    }
                    let (mut hits, mut misses) = (0i64, 0i64);
                    let (mut low_water, mut cache_size, mut on_hand) = (0i32, 0i32, 0i32);
                    let rc = gn_bmgr_get_cache_stats(
                        h,
                        &mut hits,
                        &mut misses,
                        &mut low_water,
                        &mut cache_size,
                        &mut on_hand,
                    );
                    if rc != GN_OK {
                        rejections.lock().unwrap().push(format!(
                            "thread {t} iter {i}: get_cache_stats rc={rc} msg={:?}",
                            last_error()
                        ));
                    }
                    gate.wait();
                }
            }));
        }
        for w in workers {
            w.join().expect("calls on a shared handle must not panic");
        }

        let rejections = rejections.lock().unwrap().clone();
        assert!(
            !rejections.iter().any(|r| r.contains("handle is in use")),
            "the moved-out-of-slot protocol must be unreachable: {:?}",
            rejections
        );
        assert!(
            !rejections
                .iter()
                .any(|r| r.contains(&format!("rc={GN_E_ILLEGAL_STATE} "))),
            "no call may report GN_E_ILLEGAL_STATE: {:?}",
            rejections
        );
        assert!(
            rejections.is_empty(),
            "every concurrent call on one handle must succeed, got {} failure(s): {:?}",
            rejections.len(),
            &rejections[..rejections.len().min(5)]
        );
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// `gn_bmgr_dispose` while other threads are inside calls: the in-flight
    /// calls keep the `Bm` alive through their cloned `Arc` (no use-after-free,
    /// no panic), concurrent callers still queue instead of rejecting each other
    /// (the old protocol answered `GN_E_ILLEGAL_STATE`), and every later call
    /// reports `GN_E_BAD_HANDLE`.
    #[test]
    fn dispose_while_call_in_flight_is_safe() {
        let h = open_bm(1024, 10);
        let stop = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicUsize::new(0));
        let unexpected = Arc::new(Mutex::new(Vec::<String>::new()));

        fn hammer(
            h: u64,
            stop: &AtomicBool,
            completed: &AtomicUsize,
            unexpected: &Mutex<Vec<String>>,
        ) {
            let mut bs: i32 = 0;
            while !stop.load(Ordering::Relaxed) {
                let rc = gn_bmgr_get_buffer_size(h, &mut bs);
                // GN_OK while the handle lives; GN_E_BAD_HANDLE / GN_E_CLOSED
                // once the dispose won.  Anything else is a defect: a panic
                // reports GN_E_INTERNAL, and the old moved-out-of-slot protocol
                // reported GN_E_ILLEGAL_STATE here.
                if rc != GN_OK && rc != GN_E_BAD_HANDLE && rc != GN_E_CLOSED {
                    unexpected
                        .lock()
                        .unwrap()
                        .push(format!("in-flight rc={rc} msg={:?}", last_error()));
                }
                completed.fetch_add(1, Ordering::Relaxed);
            }
        }

        // Two callers, so the dispose lands while one call is genuinely in
        // flight and the other caller is queued on the same handle.
        let mut workers = Vec::new();
        for _ in 0..2 {
            let stop = Arc::clone(&stop);
            let completed = Arc::clone(&completed);
            let unexpected = Arc::clone(&unexpected);
            workers.push(std::thread::spawn(move || {
                hammer(h, &stop, &completed, &unexpected)
            }));
        }

        // Let the worker get well into the call loop, then pull the handle out
        // from under it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while completed.load(Ordering::Relaxed) < 10_000 && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        stop.store(true, Ordering::Relaxed);
        for worker in workers {
            worker.join().expect("an in-flight call must not panic");
        }

        let unexpected = unexpected.lock().unwrap().clone();
        assert!(
            unexpected.is_empty(),
            "in-flight call failed: {unexpected:?}"
        );

        let mut bs: i32 = 0;
        assert_eq!(gn_bmgr_get_buffer_size(h, &mut bs), GN_E_BAD_HANDLE);
        assert_eq!(last_error(), "bad handle");
        assert_eq!(gn_bmgr_dispose(h), GN_OK, "dispose stays idempotent");
    }

    /// Per-handle serialization keeps the manager's own state consistent: with
    /// four threads creating and releasing buffers on one handle, every id is
    /// handed out exactly once and the manager's allocated count equals the
    /// number of successful creations.
    #[test]
    fn serialized_calls_see_consistent_state() {
        const THREADS: usize = 4;
        const ITERS: usize = 50;
        let h = open_bm(1024, 10);
        let bs = buffer_size_of(h);
        let ids = Arc::new(Mutex::new(Vec::<i32>::new()));
        let failures = Arc::new(Mutex::new(Vec::<String>::new()));

        let mut workers = Vec::new();
        for t in 0..THREADS {
            let ids = Arc::clone(&ids);
            let failures = Arc::clone(&failures);
            workers.push(std::thread::spawn(move || {
                let mut data = vec![0u8; bs];
                for i in 0..ITERS {
                    let mut created = GnBuf {
                        id: 0,
                        empty: 0,
                        dirty: 0,
                        _pad: [0; 2],
                        data: data.as_mut_ptr(),
                        data_len: bs as u32,
                    };
                    let mut id: i32 = -1;
                    let rc = gn_bmgr_create_buffer(h, &mut created, &mut id);
                    if rc != GN_OK {
                        failures.lock().unwrap().push(format!(
                            "thread {t} iter {i}: create_buffer rc={rc} msg={:?}",
                            last_error()
                        ));
                        continue;
                    }
                    data[0] = t as u8;
                    data[1] = i as u8;
                    let payload = GnBuf {
                        id,
                        empty: 0,
                        dirty: 1,
                        _pad: [0; 2],
                        data: data.as_mut_ptr(),
                        data_len: bs as u32,
                    };
                    let rc = gn_bmgr_release_buffer(h, id, &payload, 1, 0);
                    if rc != GN_OK {
                        failures.lock().unwrap().push(format!(
                            "thread {t} iter {i}: release_buffer id={id} rc={rc} msg={:?}",
                            last_error()
                        ));
                        continue;
                    }
                    ids.lock().unwrap().push(id);
                }
            }));
        }
        for w in workers {
            w.join().expect("concurrent create/release must not panic");
        }

        let failures = failures.lock().unwrap().clone();
        assert!(
            failures.is_empty(),
            "concurrent create/release failed: {failures:?}"
        );

        let mut seen = ids.lock().unwrap().clone();
        assert_eq!(seen.len(), THREADS * ITERS);
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(
            seen.len(),
            THREADS * ITERS,
            "the same buffer id was handed out twice"
        );

        let mut allocated: i32 = -1;
        assert_eq!(gn_bmgr_get_allocated_count(h, &mut allocated), GN_OK);
        assert_eq!(
            allocated as usize,
            THREADS * ITERS,
            "allocated count must equal the successful creations"
        );
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// Same-handle serialization after the handle table became read-mostly: with
    /// the manager mutex held (as a long call would hold it), a second call on
    /// that handle must **block** until the first finishes and then return
    /// `GN_OK` — it may neither fail (`GN_E_ILLEGAL_STATE` / "handle is in use",
    /// the removed `take_bm`/`put_bm` behaviour) nor run concurrently.
    #[test]
    fn second_call_on_one_handle_waits_for_the_first() {
        let h = open_bm(1024, 10);

        // Hold the manager exactly like an in-flight call does.
        let cell = lookup_cell(h).expect("a live handle must resolve");
        let guard = lock_bm(&cell);

        let finished = Arc::new(AtomicBool::new(false));
        let queued = {
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                let mut bs: i32 = 0;
                let rc = gn_bmgr_get_buffer_size(h, &mut bs);
                let msg = last_error();
                finished.store(true, Ordering::SeqCst);
                (rc, msg)
            })
        };

        // Give the queued call ample time to (wrongly) return early.
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !finished.load(Ordering::SeqCst),
            "a call on a busy handle must queue on its mutex, not race or fail"
        );

        drop(guard);
        let (rc, msg) = queued.join().expect("the queued call must not panic");
        assert_eq!(rc, GN_OK, "the queued call failed: {msg:?}");
        assert!(finished.load(Ordering::SeqCst));
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
    }

    /// The new lookup path must keep the exact ABI codes: a stale generation or
    /// a disposed handle is `GN_E_BAD_HANDLE` (-100), a closed-but-known handle is
    /// `GN_E_CLOSED` (-3), and the messages stay byte-identical to Java's.
    #[test]
    fn lookup_rejects_stale_and_closed_handles_with_their_abi_codes() {
        // Pin the numbers the Java side compares against.
        assert_eq!(GN_E_BAD_HANDLE, -100);
        assert_eq!(GN_E_CLOSED, -3);

        let h = open_bm(1024, 10);
        let (idx, gen) = (slot_index(h), handle_gen(h));
        // Same slot, generation + 1: never handed out.
        let stale = encode(idx, gen.wrapping_add(1));
        // Same generation, slot far past the end of the table.
        let unknown = encode(idx.wrapping_add(1000), gen);

        let mut bs: i32 = 0;
        assert_eq!(gn_bmgr_get_buffer_size(stale, &mut bs), GN_E_BAD_HANDLE);
        assert_eq!(last_error(), "bad handle");
        assert!(matches!(lookup_cell(stale), Err(GN_E_BAD_HANDLE)));

        assert_eq!(gn_bmgr_get_buffer_size(unknown, &mut bs), GN_E_BAD_HANDLE);
        assert_eq!(last_error(), "bad handle");
        assert!(matches!(lookup_cell(unknown), Err(GN_E_BAD_HANDLE)));

        // The live handle is unaffected by the rejected lookups.
        assert_eq!(gn_bmgr_get_buffer_size(h, &mut bs), GN_OK);
        assert_eq!(bs, 1019);

        // Closed but still in the table: GN_E_CLOSED with Java's message.
        assert_eq!(gn_bmgr_close(h), GN_OK);
        assert_eq!(gn_bmgr_get_buffer_size(h, &mut bs), GN_E_CLOSED);
        assert_eq!(last_error(), "buffer manager is closed");
        // A stale generation of the closed slot is still a bad handle, not closed.
        assert_eq!(gn_bmgr_get_buffer_size(stale, &mut bs), GN_E_BAD_HANDLE);
        assert_eq!(last_error(), "bad handle");
        // Closing twice reports closed again (the slot is known).
        assert_eq!(gn_bmgr_close(h), GN_E_CLOSED);
        assert_eq!(last_error(), "buffer manager is closed");

        // Disposed: the slot becomes a tombstone and the handle is unknown again.
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        assert_eq!(gn_bmgr_get_buffer_size(h, &mut bs), GN_E_BAD_HANDLE);
        assert_eq!(last_error(), "bad handle");
        assert!(matches!(lookup_cell(h), Err(GN_E_BAD_HANDLE)));

        // Dispose stays idempotent, also for handles that were never inserted.
        assert_eq!(gn_bmgr_dispose(h), GN_OK);
        assert_eq!(gn_bmgr_dispose(unknown), GN_OK);
        assert_eq!(gn_bmgr_get_buffer_size(h, &mut bs), GN_E_BAD_HANDLE);
    }
}
