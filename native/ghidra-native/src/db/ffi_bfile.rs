//! C ABI (`gn_bfile_*`) for the L0 buffer layer.
//!
//! Thin, panic-safe wrapper over [`BufferFile`].  Every export declared in
//! `include/ghidra_native_db.h` §1.3 / §1.3a lives here; the header is the
//! authority for signatures and semantics.
//!
//! ## Handle table
//!
//! `HANDLES` maps a slot index to `Slot { gen, file, closed }`.  A handle is an
//! opaque `u64` built as `(slot_index << 32) | generation`; `0` is never issued
//! (generations start at 1), so `GN_NULL_HANDLE` always reports
//! `GN_E_BAD_HANDLE`.  NOTE: the header's §0 comment says the opposite split
//! (low = index, high = generation); the split used here is the one frozen for
//! this slice by the caller of this module.  Both halves are opaque to C, so
//! only the Rust side is affected.
//!
//! ## Locking
//!
//! One handle may be called from several threads at once
//! (`docs/programdb/design/l0-abi-draft.md:227`): every slot stores an
//! `Arc<Mutex<BufferFile>>` and each call takes that per-handle lock, so
//! concurrent calls on one handle queue instead of failing.  Lock order is
//! fixed and never violated: global table mutex -> validate `gen` ->
//! `Arc::clone` -> release the table mutex -> per-handle mutex -> body.  The
//! table mutex is never held across a per-handle lock (nor re-taken while one is
//! held), so different handles do not serialize against each other and the two
//! locks cannot be taken in opposite orders.  See
//! `docs/programdb/design/l0-bfile-concurrency-rust.md`.
//!
//! ## Panic safety
//!
//! Every `extern "C"` body is wrapped in `catch_unwind`: a panic becomes
//! `GN_E_INTERNAL` (-101) with `gn_last_error() == "panic"`.

use std::collections::HashMap;
use std::ffi::CStr;
use std::os::raw::{c_char, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use crate::db::bfile::BufferFile;
use crate::db::gbf::GbfError;
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

/// Underlying I/O failure (`GbfError::Io`, `GbfError::Corrupt`).
const GN_E_IO: i32 = -1;
/// Read past the end / buffer index too large.
const GN_E_EOF: i32 = -2;
/// File was closed but the handle was not disposed.
const GN_E_CLOSED: i32 = -3;
/// Parameter name absent (§1.3 `get_param`).
const GN_E_NO_SUCH_ELEMENT: i32 = -5;
/// Cancelled through the `gn_monitor` callback.
const GN_E_CANCELLED: i32 = -6;
/// Unknown or already-disposed handle.
const GN_E_BAD_HANDLE: i32 = -100;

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

/// Record an illegal-argument error with `msg` and return `GN_E_ILLEGAL_ARG`.
fn illegal(msg: &str) -> i32 {
    set_err(msg, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

/// Translate a codec/IO error into the ABI error code, recording the exact
/// message first so `gn_last_error()` reports Java-parity text.
fn map_gbf(e: GbfError) -> i32 {
    let (code, msg) = match e {
        GbfError::Io(m) => (GN_E_IO, m),
        GbfError::Eof(m) => (GN_E_EOF, m),
        GbfError::IllegalArg(m) => (GN_E_ILLEGAL_ARG, m),
        // §0: there is deliberately no "corrupt" code — report GN_E_IO and
        // carry the Java message ("Corrupt file", "Unrecognized file format").
        GbfError::Corrupt(m) => (GN_E_IO, m),
        GbfError::Cancelled => (GN_E_CANCELLED, "cancelled".to_string()),
    };
    set_err(&msg, code);
    code
}

/// Read a required out-pointer witness; NULL -> `GN_E_ILLEGAL_ARG`.
fn require_out<T>(p: *mut T) -> Result<*mut T, i32> {
    if p.is_null() {
        Err(illegal("null out pointer"))
    } else {
        Ok(p)
    }
}

/// Decode a required UTF-8 C string path/name.
fn cpath(p: *const c_char) -> Result<String, i32> {
    if p.is_null() {
        return Err(illegal("null out pointer"));
    }
    // Safety: non-NULL, NUL-terminated, caller-owned (header §1.3).
    match unsafe { CStr::from_ptr(p) }.to_str() {
        Ok(s) => Ok(s.to_owned()),
        Err(_) => Err(illegal("Invalid UTF-8")),
    }
}

/* ------------------------------------------------------------------ *
 * Handle table
 * ------------------------------------------------------------------ */

/// One handle slot.
///
/// `file` is shared (`Arc`) with every in-flight call, so a call that is already
/// running keeps the `BufferFile` alive after `gn_bfile_dispose` removed the
/// slot; the `Mutex` inside is the per-handle call lock required by
/// `docs/programdb/design/l0-abi-draft.md:227` ("同一个句柄允许跨线程调用 …
/// Rust 内部对每个句柄加一把 Mutex").
struct Slot {
    gen: u32,
    file: Option<Arc<Mutex<BufferFile>>>,
    /// Set by `gn_bfile_close`: the file is closed but the slot stays so the
    /// handle keeps reporting `GN_E_CLOSED` until `gn_bfile_dispose`.
    closed: bool,
}

#[derive(Default)]
struct Table {
    next_index: u32,
    slots: HashMap<u32, Slot>,
}

static HANDLES: LazyLock<Mutex<Table>> = LazyLock::new(|| Mutex::new(Table::default()));

/// Lock the handle table, recovering from a poisoned mutex (a panic in one
/// call must not brick every other handle).
fn lock_handles() -> MutexGuard<'static, Table> {
    HANDLES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lock one handle's buffer file, recovering from a poisoned mutex exactly like
/// [`lock_handles`], so a panicking call does not brick the handle.
fn lock_bf(cell: &Mutex<BufferFile>) -> MutexGuard<'_, BufferFile> {
    cell.lock().unwrap_or_else(|e| e.into_inner())
}

/// `GN_E_CLOSED` with the message this module has always published for a closed
/// handle (the Java facade does not assert on the text).
fn closed() -> i32 {
    set_err("file is closed", GN_E_CLOSED);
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

/// Allocate a slot for `file` and return its handle.
fn insert_file(file: BufferFile) -> u64 {
    let mut table = lock_handles();
    let idx = table.next_index;
    table.next_index = table.next_index.wrapping_add(1);
    let gen = 1;
    table.slots.insert(
        idx,
        Slot {
            gen,
            file: Some(Arc::new(Mutex::new(file))),
            closed: false,
        },
    );
    encode(idx, gen)
}

/// Resolve `h` to its shared file cell.
///
/// Clones the `Arc` while the table lock is held and returns with the table lock
/// **released**, so the caller can take the per-handle lock without ever holding
/// both (see [`with_bf`]).
fn lookup_cell(h: u64) -> Result<Arc<Mutex<BufferFile>>, i32> {
    let table = lock_handles();
    match table.slots.get(&slot_index(h)) {
        Some(slot) if slot.gen == handle_gen(h) => match &slot.file {
            Some(cell) if !slot.closed => Ok(Arc::clone(cell)),
            _ => Err(closed()),
        },
        _ => Err(bad_handle()),
    }
}

/// Run `f` on the handle's file while holding only that handle's lock.
///
/// Lock order is fixed: the global table mutex is taken, the `Arc` is cloned, the
/// table mutex is dropped, and only then is the per-handle mutex taken.  The
/// table mutex is never held across a per-handle lock (nor re-taken while one is
/// held), so different handles do not serialize against each other and the two
/// locks cannot be taken in opposite orders.  Concurrent calls on the *same*
/// handle queue on its mutex, as `l0-abi-draft.md:227` requires.
fn with_bf<T>(h: u64, f: impl FnOnce(&mut BufferFile) -> Result<T, i32>) -> Result<T, i32> {
    let cell = lookup_cell(h)?;
    let mut file = lock_bf(&cell);
    f(&mut file)
}

/* ------------------------------------------------------------------ *
 * C structs
 * ------------------------------------------------------------------ */

/// Mirror of `gn_buf` (include/ghidra_native_db.h §1.2).  Layout:
/// id(0..4) empty(4) dirty(5) _pad(6..8) data(8..16) data_len(16..20).
#[repr(C)]
pub struct GnBuf {
    pub id: i32,
    pub empty: u8,
    pub dirty: u8,
    pub _pad: [u8; 2],
    pub data: *mut u8,
    pub data_len: u32,
}

/// Mirror of `gn_monitor` (§1.1).
#[repr(C)]
pub struct GnMonitor {
    pub is_cancelled: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub ctx: *mut c_void,
}

/// True when the monitor is present, has a callback, and reports cancellation.
///
/// # Safety
/// `mon`, when non-NULL, must point to a valid `gn_monitor` for this call.
pub(crate) unsafe fn monitor_cancelled(mon: *const GnMonitor) -> bool {
    if mon.is_null() {
        return false;
    }
    let m = &*mon;
    match m.is_cancelled {
        Some(f) => f(m.ctx) != 0,
        None => false,
    }
}

/* ------------------------------------------------------------------ *
 * Block I/O cores (shared by handle calls and peek/poke)
 * ------------------------------------------------------------------ */

/// Fill the caller's `gn_buf` from `index`.
///
/// # Safety
/// `inout` must be non-NULL and point to a writable `gn_buf` whose `data`
/// field is valid for `data_len` bytes when the block is non-empty.
unsafe fn buf_read(file: &mut BufferFile, index: i32, inout: *mut GnBuf) -> i32 {
    if inout.is_null() {
        return illegal("null out pointer");
    }
    let bs = file.buffer_size();
    // Always read into a native scratch buffer: the caller's `data` may be NULL
    // for an empty block, and an empty block is the "is this slot free?" probe.
    let mut scratch = vec![0u8; bs];
    match file.get_buffer(index, &mut scratch) {
        Ok(info) => {
            let b = &mut *inout;
            if info.empty {
                b.id = -1;
                b.empty = 1;
                b.dirty = 0;
                GN_OK
            } else if b.data.is_null() {
                illegal("null out pointer")
            } else if b.data_len as usize != bs {
                illegal("Bad buffer size")
            } else {
                std::ptr::copy_nonoverlapping(scratch.as_ptr(), b.data, bs);
                b.id = info.id;
                b.empty = 0;
                b.dirty = 0;
                GN_OK
            }
        }
        Err(e) => map_gbf(e),
    }
}

/// Write the caller's `gn_buf` at `index`.
///
/// # Safety
/// `input` must be non-NULL and point to a readable `gn_buf` whose `data`
/// field is valid for `data_len` bytes when the block is non-empty.
unsafe fn buf_write(file: &mut BufferFile, index: i32, input: *const GnBuf) -> i32 {
    if input.is_null() {
        return illegal("null out pointer");
    }
    let b = &*input;
    let bs = file.buffer_size();
    if b.empty != 0 {
        match file.put_buffer(index, b.id, true, None) {
            Ok(()) => GN_OK,
            Err(e) => map_gbf(e),
        }
    } else if b.data.is_null() {
        illegal("null out pointer")
    } else if b.data_len as usize != bs {
        illegal("Bad buffer size")
    } else {
        let data = std::slice::from_raw_parts(b.data as *const u8, bs);
        match file.put_buffer(index, b.id, false, Some(data)) {
            Ok(()) => GN_OK,
            Err(e) => map_gbf(e),
        }
    }
}

/* ------------------------------------------------------------------ *
 * §1.3 LocalBufferFile
 * ------------------------------------------------------------------ */

#[no_mangle]
pub extern "C" fn gn_bfile_create(
    path_utf8: *const c_char,
    buffer_size: i32,
    out: *mut u64,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        let path = match cpath(path_utf8) {
            Ok(p) => p,
            Err(c) => return c,
        };
        match BufferFile::create(Path::new(&path), buffer_size) {
            Ok(file) => {
                unsafe { *out = insert_file(file) };
                GN_OK
            }
            Err(e) => map_gbf(e),
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_open(path_utf8: *const c_char, read_only: u8, out: *mut u64) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        let path = match cpath(path_utf8) {
            Ok(p) => p,
            Err(c) => return c,
        };
        match BufferFile::open(Path::new(&path), read_only != 0) {
            Ok(file) => {
                unsafe { *out = insert_file(file) };
                GN_OK
            }
            Err(e) => map_gbf(e),
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_close(f: u64) -> i32 {
    ffi_body!({
        // Mark the slot closed under the table lock, then close the file under
        // the per-handle lock: an in-flight call finishes first, and every later
        // call sees GN_E_CLOSED without touching a closed file.
        let cell = {
            let mut table = lock_handles();
            match table.slots.get_mut(&slot_index(f)) {
                Some(slot) if slot.gen == handle_gen(f) && !slot.closed => {
                    slot.closed = true;
                    slot.file.clone()
                }
                Some(slot) if slot.gen == handle_gen(f) => None,
                _ => return bad_handle(),
            }
        };
        match cell {
            Some(cell) => match lock_bf(&cell).close() {
                Ok(()) => GN_OK,
                Err(e) => map_gbf(e),
            },
            None => closed(),
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_dispose(f: u64) -> i32 {
    ffi_body!({
        // Take the slot out of the table first: later calls with this handle see
        // GN_E_BAD_HANDLE, while an in-flight call keeps its cloned `Arc` — and
        // therefore the `BufferFile` — alive until it returns.  Idempotent
        // (§1.3, §0 "Ownership"): an unknown handle is already gone.
        let cell = {
            let mut table = lock_handles();
            let idx = slot_index(f);
            let ours = matches!(table.slots.get(&idx), Some(slot) if slot.gen == handle_gen(f));
            if ours {
                table.slots.remove(&idx).and_then(|slot| slot.file)
            } else {
                None
            }
        };
        // Finish outside the table lock: when no call is in flight this is the
        // last reference, so the `BufferFile` is dropped here (never while the
        // table lock is held).
        drop(cell);
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_set_path(f: u64, path_utf8: *const c_char) -> i32 {
    ffi_body!({
        let path = match cpath(path_utf8) {
            Ok(p) => p,
            Err(c) => return c,
        };
        match with_bf(f, |file| file.set_path(Path::new(&path)).map_err(map_gbf)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_delete(f: u64, out_ok: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_ok) {
            return c;
        }
        match with_bf(f, |file| file.delete().map(|b| b as u8).map_err(map_gbf)) {
            Ok(v) => {
                unsafe { *out_ok = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_is_read_only(f: u64, out: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bf(f, |file| Ok(file.is_read_only() as u8)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_set_read_only(f: u64, read_only: u8, out_changed: *mut u8) -> i32 {
    ffi_body!({
        match with_bf(f, |file| {
            file.set_read_only(read_only != 0).map_err(map_gbf)
        }) {
            Ok(changed) => {
                // §1.3: out_changed is optional.
                if !out_changed.is_null() {
                    unsafe { *out_changed = changed as u8 };
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_get_buffer_size(f: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bf(f, |file| Ok(file.buffer_size() as i32)) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_get_index_count(f: u64, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bf(f, |file| Ok(file.index_count())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_get_file_id(f: u64, out: *mut i64) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        match with_bf(f, |file| Ok(file.file_id())) {
            Ok(v) => {
                unsafe { *out = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_set_file_id(f: u64, file_id: i64) -> i32 {
    ffi_body!({
        match with_bf(f, |file| {
            file.set_file_id(file_id);
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_set_buffer_count(f: u64, count: i32) -> i32 {
    ffi_body!({
        match with_bf(f, |file| file.set_buffer_count(count).map_err(map_gbf)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_get(f: u64, index: i32, inout: *mut GnBuf) -> i32 {
    ffi_body!({
        if inout.is_null() {
            return illegal("null out pointer");
        }
        match with_bf(f, |file| Ok(unsafe { buf_read(file, index, inout) })) {
            Ok(code) => code,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_put(f: u64, index: i32, input: *const GnBuf) -> i32 {
    ffi_body!({
        if input.is_null() {
            return illegal("null out pointer");
        }
        match with_bf(f, |file| Ok(unsafe { buf_write(file, index, input) })) {
            Ok(code) => code,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_get_free_indexes(
    f: u64,
    buf: *mut i32,
    cap: u32,
    out_len: *mut u32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_len) {
            return c;
        }
        match with_bf(f, |file| Ok(file.get_free_indexes().to_vec())) {
            Ok(indexes) => {
                let len = indexes.len() as u32;
                unsafe { *out_len = len };
                // Two-phase (§1.3): NULL buf or too-small cap is the
                // "ask for the length" call and still succeeds.
                if buf.is_null() || cap < len {
                    return GN_OK;
                }
                if len > 0 {
                    unsafe { std::ptr::copy_nonoverlapping(indexes.as_ptr(), buf, len as usize) };
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_set_free_indexes(f: u64, idx: *const i32, len: u32) -> i32 {
    ffi_body!({
        if idx.is_null() && len > 0 {
            return illegal("null out pointer");
        }
        let values: Vec<i32> = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(idx, len as usize) }.to_vec()
        };
        match with_bf(f, |file| file.set_free_indexes(&values).map_err(map_gbf)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_put_free_block(f: u64, index: i32, next_index: i32) -> i32 {
    ffi_body!({
        match with_bf(f, |file| {
            file.put_free_block(index, next_index).map_err(map_gbf)
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_truncate(f: u64, index_count: i32) -> i32 {
    ffi_body!({
        match with_bf(f, |file| file.truncate(index_count).map_err(map_gbf)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_get_param(f: u64, name_utf8: *const c_char, out: *mut i32) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        let name = match cpath(name_utf8) {
            Ok(n) => n,
            Err(c) => return c,
        };
        match with_bf(f, |file| Ok(file.get_param(&name))) {
            Ok(Some(v)) => {
                unsafe { *out = v };
                GN_OK
            }
            Ok(None) => {
                set_err("No such element", GN_E_NO_SUCH_ELEMENT);
                GN_E_NO_SUCH_ELEMENT
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_set_param(f: u64, name_utf8: *const c_char, value: i32) -> i32 {
    ffi_body!({
        let name = match cpath(name_utf8) {
            Ok(n) => n,
            Err(c) => return c,
        };
        match with_bf(f, |file| file.set_param(&name, value).map_err(map_gbf)) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_clear_params(f: u64) -> i32 {
    ffi_body!({
        match with_bf(f, |file| {
            file.clear_params();
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_get_param_names(
    f: u64,
    buf: *mut c_char,
    cap: u32,
    out_bytes: *mut u32,
    out_count: *mut u32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_bytes) {
            return c;
        }
        if let Err(c) = require_out(out_count) {
            return c;
        }
        match with_bf(f, |file| Ok(file.param_names())) {
            Ok(names) => {
                let total: usize = names.iter().map(|n| n.len() + 1).sum();
                unsafe {
                    *out_bytes = total as u32;
                    *out_count = names.len() as u32;
                }
                if buf.is_null() || (cap as usize) < total {
                    return GN_OK; // ask-for-the-length call
                }
                let mut off = 0usize;
                for name in &names {
                    let bytes = name.as_bytes();
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            buf.add(off) as *mut u8,
                            bytes.len(),
                        );
                        *buf.add(off + bytes.len()) = 0;
                    }
                    off += bytes.len() + 1;
                }
                GN_OK
            }
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_set_param_order(f: u64, names: *const c_char, count: u32) -> i32 {
    ffi_body!({
        if names.is_null() && count > 0 {
            return illegal("null out pointer");
        }
        let mut ordered: Vec<String> = Vec::with_capacity(count as usize);
        let mut p = names;
        for _ in 0..count {
            // Safety: `names` is `count` consecutive NUL-terminated blobs (§1.3a).
            let raw = unsafe { CStr::from_ptr(p) };
            match raw.to_str() {
                Ok(s) => ordered.push(s.to_owned()),
                Err(_) => return illegal("Invalid UTF-8"),
            }
            p = unsafe { p.add(raw.to_bytes_with_nul().len()) };
        }
        match with_bf(f, |file| {
            file.set_param_order(ordered.clone());
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_clone(
    f: u64,
    dest_path_utf8: *const c_char,
    mon: *const GnMonitor,
) -> i32 {
    ffi_body!({
        let dest = match cpath(dest_path_utf8) {
            Ok(d) => d,
            Err(c) => return c,
        };
        // Cancellation is checked once before and once after the copy (§1.3).
        if unsafe { monitor_cancelled(mon) } {
            set_err("cancelled", GN_E_CANCELLED);
            return GN_E_CANCELLED;
        }
        let copied = with_bf(f, |file| file.clone_to(Path::new(&dest)).map_err(map_gbf));
        match copied {
            Ok(()) => {}
            Err(c) => return c,
        }
        if unsafe { monitor_cancelled(mon) } {
            set_err("cancelled", GN_E_CANCELLED);
            return GN_E_CANCELLED;
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_peek(path_utf8: *const c_char, index: i32, inout: *mut GnBuf) -> i32 {
    ffi_body!({
        if inout.is_null() {
            return illegal("null out pointer");
        }
        let path = match cpath(path_utf8) {
            Ok(p) => p,
            Err(c) => return c,
        };
        // peek must work on a non-writable file: always open read-only.
        match BufferFile::open(Path::new(&path), true) {
            Ok(mut file) => {
                let code = unsafe { buf_read(&mut file, index, inout) };
                let _ = file.close();
                code
            }
            Err(e) => map_gbf(e),
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_bfile_poke(path_utf8: *const c_char, index: i32, input: *const GnBuf) -> i32 {
    ffi_body!({
        if input.is_null() {
            return illegal("null out pointer");
        }
        let path = match cpath(path_utf8) {
            Ok(p) => p,
            Err(c) => return c,
        };
        match BufferFile::open(Path::new(&path), false) {
            Ok(mut file) => {
                let code = unsafe { buf_write(&mut file, index, input) };
                let _ = file.close();
                code
            }
            Err(e) => map_gbf(e),
        }
    })
}

/* ------------------------------------------------------------------ *
 * Tests
 * ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    const BS: i32 = 1024;

    /// A unique, non-existent temp path for one test.
    fn temp_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "gn_ffi_bfile_{}_{}_{}.gbf",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn cpath_of(p: &Path) -> CString {
        CString::new(p.to_str().unwrap()).unwrap()
    }

    fn create_file(p: &Path) -> u64 {
        let cp = cpath_of(p);
        let mut h: u64 = 0;
        assert_eq!(gn_bfile_create(cp.as_ptr(), BS, &mut h), GN_OK);
        assert_ne!(h, 0);
        h
    }

    fn open_file(p: &Path, ro: bool) -> u64 {
        let cp = cpath_of(p);
        let mut h: u64 = 0;
        assert_eq!(gn_bfile_open(cp.as_ptr(), ro as u8, &mut h), GN_OK);
        h
    }

    /// Create a file with an explicit buffer size (`block_size = buffer_size + 5`;
    /// the helpers above use [`BS`]).
    fn create_file_sized(p: &Path, buffer_size: i32) -> u64 {
        let cp = cpath_of(p);
        let mut h: u64 = 0;
        assert_eq!(gn_bfile_create(cp.as_ptr(), buffer_size, &mut h), GN_OK);
        assert_ne!(h, 0);
        h
    }

    unsafe fn last_error() -> String {
        CStr::from_ptr(crate::gn_last_error())
            .to_str()
            .unwrap_or("")
            .to_owned()
    }

    #[test]
    fn create_put_get_dispose() {
        let path = temp_path("putget");
        let h = create_file(&path);

        let mut d0 = vec![0xABu8; BS as usize];
        let b0 = GnBuf {
            id: 7,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: d0.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_put(h, 0, &b0), GN_OK);

        let mut d1 = vec![0xCDu8; BS as usize];
        let b1 = GnBuf {
            id: 9,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: d1.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_put(h, 1, &b1), GN_OK);

        let mut out0 = vec![0u8; BS as usize];
        let mut r0 = GnBuf {
            id: 0,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: out0.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_get(h, 0, &mut r0), GN_OK);
        assert_eq!(r0.id, 7);
        assert_eq!(r0.empty, 0);
        assert_eq!(r0.dirty, 0);
        assert!(out0.iter().all(|&b| b == 0xAB));

        let mut out1 = vec![0u8; BS as usize];
        let mut r1 = GnBuf {
            id: 0,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: out1.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_get(h, 1, &mut r1), GN_OK);
        assert_eq!(r1.id, 9);
        assert!(out1.iter().all(|&b| b == 0xCD));

        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bad_handle_codes() {
        let mut size = 0i32;
        assert_eq!(gn_bfile_get_buffer_size(0, &mut size), GN_E_BAD_HANDLE);
        assert_eq!(size, 0);

        let path = temp_path("badhandle");
        let h = create_file(&path);
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        // Second dispose is idempotent (§1.3).
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        // Use after dispose.
        assert_eq!(gn_bfile_get_buffer_size(h, &mut size), GN_E_BAD_HANDLE);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn null_out_pointer() {
        let path = temp_path("nullout");
        let h = create_file(&path);
        assert_eq!(
            gn_bfile_get_buffer_size(h, ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        let msg = unsafe { last_error() };
        assert_eq!(msg, "null out pointer");
        assert_eq!(crate::gn_last_error_kind(), GN_E_ILLEGAL_ARG);
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn free_indexes_two_segment() {
        let path = temp_path("freelist");
        let h = create_file(&path);

        let idx = [2i32, 5, 9];
        assert_eq!(
            gn_bfile_set_free_indexes(h, idx.as_ptr(), idx.len() as u32),
            GN_OK
        );

        // Phase 1: NULL buf -> only the length.
        let mut len: u32 = 0;
        assert_eq!(
            gn_bfile_get_free_indexes(h, ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        assert_eq!(len, 3);

        // Phase 2: real buffer.
        let mut buf = [0i32; 3];
        let mut len2: u32 = 0;
        assert_eq!(
            gn_bfile_get_free_indexes(h, buf.as_mut_ptr(), 3, &mut len2),
            GN_OK
        );
        assert_eq!(len2, 3);
        assert_eq!(buf, [2, 5, 9]);

        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn param_order_via_ffi() {
        let path = temp_path("params");
        let h = create_file(&path);

        for (name, value) in [("alpha", 1i32), ("beta", 2), ("gamma", 3)] {
            let c = CString::new(name).unwrap();
            assert_eq!(gn_bfile_set_param(h, c.as_ptr(), value), GN_OK);
        }
        // Hashtable semantics: a repeated name replaces the value in place and
        // does not add a second entry or move the position.
        assert_eq!(
            gn_bfile_set_param(h, CString::new("alpha").unwrap().as_ptr(), 99),
            GN_OK
        );

        // Facade-supplied order: gamma, alpha, beta (packed NUL-separated).
        let packed = b"gamma\0alpha\0beta\0";
        assert_eq!(
            gn_bfile_set_param_order(h, packed.as_ptr() as *const c_char, 3),
            GN_OK
        );
        assert_eq!(gn_bfile_close(h), GN_OK);

        let h2 = open_file(&path, false);
        let mut bytes: u32 = 0;
        let mut count: u32 = 0;
        assert_eq!(
            gn_bfile_get_param_names(h2, ptr::null_mut(), 0, &mut bytes, &mut count),
            GN_OK
        );
        assert_eq!(count, 3);
        assert_eq!(
            bytes,
            ("gamma".len() + 1 + "alpha".len() + 1 + "beta".len() + 1) as u32
        );

        let mut buf = vec![0 as c_char; bytes as usize];
        let mut bytes2: u32 = 0;
        let mut count2: u32 = 0;
        assert_eq!(
            gn_bfile_get_param_names(h2, buf.as_mut_ptr(), bytes, &mut bytes2, &mut count2),
            GN_OK
        );
        assert_eq!((bytes2, count2), (bytes, 3));
        let raws: Vec<&[u8]> = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const u8, bytes as usize)
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .collect()
        };
        assert_eq!(raws, vec![b"gamma".as_slice(), b"alpha", b"beta"]);
        assert_eq!(
            gn_bfile_get_param(h2, CString::new("beta").unwrap().as_ptr(), &mut 0i32),
            GN_OK
        );
        let mut alpha = 0i32;
        assert_eq!(
            gn_bfile_get_param(h2, CString::new("alpha").unwrap().as_ptr(), &mut alpha),
            GN_OK
        );
        assert_eq!(alpha, 99);

        assert_eq!(gn_bfile_dispose(h2), GN_OK);
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn close_then_get_returns_closed() {
        let path = temp_path("closed");
        let h = create_file(&path);
        assert_eq!(gn_bfile_close(h), GN_OK);

        let mut out = vec![0u8; BS as usize];
        let mut b = GnBuf {
            id: 0,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: out.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_get(h, 0, &mut b), GN_E_CLOSED);
        // The handle is still disposable after close.
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn peek_poke_static() {
        let path = temp_path("pokee");
        let h = create_file(&path);
        let mut d = vec![0x11u8; BS as usize];
        let b = GnBuf {
            id: 1,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: d.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_put(h, 0, &b), GN_OK);
        assert_eq!(gn_bfile_close(h), GN_OK);

        let cp = cpath_of(&path);
        let mut pd = vec![0x22u8; BS as usize];
        let pbuf = GnBuf {
            id: 42,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: pd.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_poke(cp.as_ptr(), 0, &pbuf), GN_OK);

        let mut out = vec![0u8; BS as usize];
        let mut rb = GnBuf {
            id: 0,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: out.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_peek(cp.as_ptr(), 0, &mut rb), GN_OK);
        assert_eq!(rb.id, 42);
        assert_eq!(rb.dirty, 0);
        assert!(out.iter().all(|&x| x == 0x22));

        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_file_id_roundtrip() {
        let path = temp_path("fileid");
        let h = create_file(&path);
        let wanted: i64 = 0x1122_3344_5566_7788;

        assert_eq!(gn_bfile_set_file_id(h, wanted), GN_OK);
        let mut id = 0i64;
        assert_eq!(gn_bfile_get_file_id(h, &mut id), GN_OK);
        assert_eq!(id, wanted);
        assert_eq!(gn_bfile_close(h), GN_OK);

        let h2 = open_file(&path, false);
        let mut id2 = 0i64;
        assert_eq!(gn_bfile_get_file_id(h2, &mut id2), GN_OK);
        assert_eq!(id2, wanted);

        // set_buffer_count mirrors the package-private Java setter.
        assert_eq!(gn_bfile_set_buffer_count(h2, -1), GN_E_ILLEGAL_ARG);
        assert_eq!(gn_bfile_set_buffer_count(h2, 3), GN_OK);
        let mut n = 0i32;
        assert_eq!(gn_bfile_get_index_count(h2, &mut n), GN_OK);
        assert_eq!(n, 3);

        assert_eq!(gn_bfile_dispose(h2), GN_OK);
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_read_only_explicit_state() {
        let path = temp_path("setro");
        let h = create_file(&path);

        // Requested read-only: changed, and is_read_only reflects the request.
        let mut changed = 0u8;
        assert_eq!(gn_bfile_set_read_only(h, 1, &mut changed), GN_OK);
        assert_eq!(changed, 1);
        let mut ro = 0u8;
        assert_eq!(gn_bfile_is_read_only(h, &mut ro), GN_OK);
        assert_eq!(ro, 1);
        // Same request again: no change.
        changed = 1;
        assert_eq!(gn_bfile_set_read_only(h, 1, &mut changed), GN_OK);
        assert_eq!(changed, 0);

        // Back to writable; out_changed may be NULL.
        assert_eq!(gn_bfile_set_read_only(h, 0, ptr::null_mut()), GN_OK);
        assert_eq!(gn_bfile_is_read_only(h, &mut ro), GN_OK);
        assert_eq!(ro, 0);
        changed = 1;
        assert_eq!(gn_bfile_set_read_only(h, 0, &mut changed), GN_OK);
        assert_eq!(changed, 0);

        // The reopening really restored write access.
        let mut d = vec![0x77u8; BS as usize];
        let b = GnBuf {
            id: 1,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: d.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(gn_bfile_put(h, 0, &b), GN_OK);

        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_path_then_set_read_only_via_ffi() {
        let old = temp_path("setpathffi");
        let new = temp_path("setpathffi-new");
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::remove_file(&new);
        let h = create_file(&old);
        assert!(old.exists());
        std::fs::rename(&old, &new).unwrap();

        let cp = cpath_of(&new);
        assert_eq!(gn_bfile_set_path(h, cp.as_ptr()), GN_OK);
        let mut changed = 0u8;
        assert_eq!(gn_bfile_set_read_only(h, 1, &mut changed), GN_OK);
        assert_eq!(changed, 1);
        let mut ro = 0u8;
        assert_eq!(gn_bfile_is_read_only(h, &mut ro), GN_OK);
        assert_eq!(ro, 1);

        // delete() after the rename must target the new name, not ENOENT.
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&new);
        assert!(!new.exists());
    }

    #[test]
    fn set_path_error_codes_via_ffi() {
        let path = temp_path("setpatherr");
        let _ = std::fs::remove_file(&path);
        let h = create_file(&path);

        // A NULL path is an illegal argument, not a crash.
        assert_eq!(gn_bfile_set_path(h, ptr::null()), GN_E_ILLEGAL_ARG);
        assert_eq!(crate::gn_last_error_kind(), GN_E_ILLEGAL_ARG);

        // A path that does not exist is rejected (GN_E_IO) instead of being
        // adopted, so a typo can never retarget the handle silently.
        let missing = temp_path("setpatherr-missing");
        let _ = std::fs::remove_file(&missing);
        let cp = cpath_of(&missing);
        assert_eq!(gn_bfile_set_path(h, cp.as_ptr()), GN_E_IO);
        assert_eq!(crate::gn_last_error_kind(), GN_E_IO);

        // After close the handle exists but has no file.
        assert_eq!(gn_bfile_close(h), GN_OK);
        let cp2 = cpath_of(&path);
        assert_eq!(gn_bfile_set_path(h, cp2.as_ptr()), GN_E_CLOSED);
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn put_free_block_appends() {
        let path = temp_path("putfree");
        let h = create_file_sized(&path, 512 - 5);
        let bs = 512 - 5;

        let mut d = vec![0x5Au8; bs];
        let b = GnBuf {
            id: 3,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: d.as_mut_ptr(),
            data_len: bs as u32,
        };
        assert_eq!(gn_bfile_put(h, 0, &b), GN_OK);
        // Index == bufferCount (1) appends a free block at the end, but the
        // free index list is owned by the caller and must stay untouched.
        assert_eq!(gn_bfile_put_free_block(h, 1, -1), GN_OK);
        let mut free_len: u32 = 0;
        assert_eq!(
            gn_bfile_get_free_indexes(h, ptr::null_mut(), 0, &mut free_len),
            GN_OK
        );
        assert_eq!(free_len, 0);

        let mut count = 0i32;
        assert_eq!(gn_bfile_get_index_count(h, &mut count), GN_OK);
        assert_eq!(count, 2);
        assert_eq!(gn_bfile_close(h), GN_OK);

        let h2 = open_file(&path, false);
        let mut len: u32 = 0;
        assert_eq!(
            gn_bfile_get_free_indexes(h2, ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        assert_eq!(len, 0);

        assert_eq!(gn_bfile_dispose(h2), GN_OK);
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn truncate_drops_blocks() {
        let path = temp_path("truncate");
        let h = create_file_sized(&path, 512 - 5);
        let bs = 512 - 5;

        for i in 0..4 {
            let mut d = vec![i as u8; bs];
            let b = GnBuf {
                id: i,
                empty: 0,
                dirty: 0,
                _pad: [0; 2],
                data: d.as_mut_ptr(),
                data_len: bs as u32,
            };
            assert_eq!(gn_bfile_put(h, i, &b), GN_OK);
        }
        assert_eq!(gn_bfile_truncate(h, 1), GN_OK);

        let mut count = 0i32;
        assert_eq!(gn_bfile_get_index_count(h, &mut count), GN_OK);
        assert_eq!(count, 1);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), (1 + 1) * 512);

        let mut out = vec![0u8; bs];
        let mut r = GnBuf {
            id: 0,
            empty: 0,
            dirty: 1,
            _pad: [0; 2],
            data: out.as_mut_ptr(),
            data_len: bs as u32,
        };
        assert_eq!(gn_bfile_get(h, 1, &mut r), GN_E_EOF);

        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn put_free_block_index_too_large() {
        let path = temp_path("putfreebig");
        let h = create_file_sized(&path, 512 - 5);

        assert_eq!(gn_bfile_put_free_block(h, 5, -1), GN_E_EOF);
        assert_eq!(
            unsafe { last_error() },
            "Free buffer index too large (5 > 0)"
        );

        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    /* -------------------------------------------------------------- *
     * Concurrency regressions (`l0-abi-draft.md:227`)
     * -------------------------------------------------------------- */

    /// Regression for the frozen ABI rule "同一个句柄允许跨线程调用 … Rust 内部
    /// 对每个句柄加一把 Mutex" (`docs/programdb/design/l0-abi-draft.md:227`).
    ///
    /// The old `take_file`/`put_file` protocol moved the `BufferFile` out of the
    /// handle table for the duration of every call, so a second overlapping call
    /// on the same handle failed with `GN_E_ILLEGAL_STATE` (-7, "handle is in
    /// use").  Calls must now queue on the per-handle mutex and all return
    /// `GN_OK`.
    #[test]
    fn concurrent_calls_on_same_handle_queue() {
        const THREADS: usize = 4;
        const ITERS: usize = 100;
        let path = temp_path("concurrent");
        let h = create_file(&path);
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
                    let rc = gn_bfile_get_buffer_size(h, &mut bs);
                    if rc != GN_OK || bs != BS {
                        rejections.lock().unwrap().push(format!(
                            "thread {t} iter {i}: get_buffer_size rc={rc} out={bs} msg={:?}",
                            unsafe { last_error() }
                        ));
                    }
                    let mut count: i32 = -1;
                    let rc = gn_bfile_get_index_count(h, &mut count);
                    if rc != GN_OK || count != 0 {
                        rejections.lock().unwrap().push(format!(
                            "thread {t} iter {i}: get_index_count rc={rc} out={count} msg={:?}",
                            unsafe { last_error() }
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
            !rejections.iter().any(|r| r.contains("rc=-7 ")),
            "no call may report GN_E_ILLEGAL_STATE: {:?}",
            rejections
        );
        assert!(
            rejections.is_empty(),
            "every concurrent call on one handle must succeed, got {} failure(s): {:?}",
            rejections.len(),
            &rejections[..rejections.len().min(5)]
        );
        assert_eq!(gn_bfile_dispose(h), GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    /// `gn_bfile_dispose` while other threads are inside calls: the in-flight
    /// calls keep the `BufferFile` alive through their cloned `Arc` (no
    /// use-after-free, no panic), concurrent callers still queue instead of
    /// rejecting each other (the old protocol answered `GN_E_ILLEGAL_STATE`),
    /// and every later call reports `GN_E_BAD_HANDLE`.
    #[test]
    fn dispose_while_call_in_flight_is_safe() {
        let path = temp_path("disposeinflight");
        let h = create_file(&path);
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
            let mut count: i32 = 0;
            while !stop.load(Ordering::Relaxed) {
                let rc = gn_bfile_get_buffer_size(h, &mut bs);
                // GN_OK while the handle lives; GN_E_BAD_HANDLE / GN_E_CLOSED
                // once the dispose won.  Anything else is a defect: a panic
                // reports GN_E_INTERNAL, and the old moved-out-of-slot protocol
                // reported GN_E_ILLEGAL_STATE (-7) here.
                if rc != GN_OK && rc != GN_E_BAD_HANDLE && rc != GN_E_CLOSED {
                    unexpected.lock().unwrap().push(format!(
                        "in-flight get_buffer_size rc={rc} msg={:?}",
                        unsafe { last_error() }
                    ));
                }
                let rc = gn_bfile_get_index_count(h, &mut count);
                if rc != GN_OK && rc != GN_E_BAD_HANDLE && rc != GN_E_CLOSED {
                    unexpected.lock().unwrap().push(format!(
                        "in-flight get_index_count rc={rc} msg={:?}",
                        unsafe { last_error() }
                    ));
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

        // Let the workers get well into the call loop, then pull the handle out
        // from under them.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while completed.load(Ordering::Relaxed) < 10_000 && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(gn_bfile_dispose(h), GN_OK);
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
        assert_eq!(gn_bfile_get_buffer_size(h, &mut bs), GN_E_BAD_HANDLE);
        assert_eq!(gn_bfile_dispose(h), GN_OK, "dispose stays idempotent");
        let _ = std::fs::remove_file(&path);
    }
}
