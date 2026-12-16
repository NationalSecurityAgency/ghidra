//! `gn_table_*` C ABI — long-key table facade over a native table engine.
//!
//! The ABI is frozen in `docs/programdb/design/l1-table-dbrecord-design.md` §7
//! and mirrored by `include/ghidra_native_db.h`. Every body runs inside
//! `catch_unwind`; a panic becomes `GN_E_INTERNAL`, never an unwind into the
//! JVM. Handles are opaque `u64` slot+generation values, failure details go to
//! the thread-local `gn_last_error()`, and every buffer is caller-allocated and
//! caller-owned: no Rust-owned allocation ever escapes an export.
//!
//! The production storage behind the ABI is the persistent B+ tree engine in
//! [`super::btree::engine`]. The process-local `BTreeMap` is used only under
//! `cfg(test)` / the `test-table-engine` feature for ABI/FFM contract tests.

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::ffi_bfile::{monitor_cancelled, GnMonitor};
use super::table::{self, Bounds, Direction, KeyBound, Page, Stats, GN_E_BUFFER_TOO_SMALL};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

const GN_E_CANCELLED: i32 = -6;

macro_rules! ffi_body {
    ($body:block) => {
        match catch_unwind(AssertUnwindSafe(|| $body)) {
            Ok(value) => value,
            Err(_) => {
                set_err("panic", GN_E_INTERNAL);
                GN_E_INTERNAL
            }
        }
    };
}

fn illegal(message: &str) -> i32 {
    set_err(message, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

fn require_out<T>(pointer: *mut T) -> Result<*mut T, i32> {
    if pointer.is_null() {
        Err(illegal("null out pointer"))
    } else {
        Ok(pointer)
    }
}

/// Value of `gn_table_statistics` (§7.2); mirrors `db.TableStatistics`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GnTableStatistics {
    pub buffer_count: i32,
    pub size: i32,
    pub interior_node_count: i32,
    pub record_node_count: i32,
    pub chained_buffer_count: i32,
}

/// Value of `gn_table_get_shape` (`LS-4` 缺口②): the same five node counters plus
/// the row count Java needs as a cache-invalidation signal.
///
/// `record_count` is `i64` because `db.Table.getRecordCount()` is a `long`; the
/// field sits after five `i32`s, so it lands at offset 24 with the 8-byte
/// alignment the other side must reproduce.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GnTableShape {
    pub buffer_count: i32,
    pub size: i32,
    pub interior_node_count: i32,
    pub record_node_count: i32,
    pub chained_buffer_count: i32,
    pub record_count: i64,
}

fn parse_direction(direction: u8) -> Result<Direction, i32> {
    match direction {
        0 => Ok(Direction::Forward),
        1 => Ok(Direction::Reverse),
        _ => Err(illegal("direction must be 0 (forward) or 1 (reverse)")),
    }
}

/// Body length of one field type, or `None` for a variable-length field.
///
/// Field type numbers come from `db.Field` (BYTE 0, SHORT 1, INT 2, LONG 3,
/// STRING 4, BINARY 5, BOOLEAN 6, FIXED_10 7).
fn field_length(field_type: u8) -> Option<i32> {
    match field_type {
        0 | 6 => Some(1),
        1 => Some(2),
        2 => Some(4),
        3 => Some(8),
        4 | 5 => None,
        7 => Some(10),
        _ => None,
    }
}

/// Parse an encoded field type list and return the fixed body length.
///
/// Mirrors `Schema.initializeFields`/`Schema.parseSparseColumnIndexes`
/// (`Ghidra/Framework/DB/src/main/java/db/Schema.java:281-336`): types `0..=7`,
/// then at most one `-1` extension group holding the sparse column list.
/// `Ok(None)` means the schema is variable length (a string/binary field or a
/// non-empty sparse list), so no body length can be checked up front.
pub(crate) fn parse_schema(key_type: u8, field_types: &[u8]) -> Result<Option<i32>, i32> {
    const EXTENSION_INDICATOR: u8 = 0xff;
    const SPARSE_FIELD_LIST_EXTENSION: u8 = 1;

    // Field-key tables carry no record codec here: their bodies are reachable
    // only through the raw-key iterator, so nothing about them can be
    // length-checked at open time. An unknown key type still fails here, before
    // a handle exists.
    if !table::check_key_type(key_type)? {
        return Ok(None);
    }

    let mut fixed_length: i32 = 0;
    let mut variable = false;
    let mut field_count: usize = 0;
    let mut at = 0usize;
    while at < field_types.len() {
        let field_type = field_types[at];
        at += 1;
        if field_type == EXTENSION_INDICATOR {
            break;
        }
        match field_length(field_type) {
            Some(length) => fixed_length = fixed_length.saturating_add(length),
            None => {
                if field_type > 7 {
                    return Err(illegal("unsupported field type"));
                }
                variable = true;
            }
        }
        field_count += 1;
    }

    if at < field_types.len() {
        let extension = field_types[at];
        at += 1;
        if extension != SPARSE_FIELD_LIST_EXTENSION {
            return Err(illegal("unsupported field extension"));
        }
        let mut columns: Vec<u8> = Vec::new();
        while at < field_types.len() && field_types[at] != EXTENSION_INDICATOR {
            let column = field_types[at];
            at += 1;
            if column > 127 || column as usize >= field_count {
                return Err(illegal("sparse column index out of range"));
            }
            if columns.contains(&column) {
                return Err(illegal("duplicate sparse column index"));
            }
            columns.push(column);
        }
        // `Schema` consumes exactly one extension group; anything still left is
        // a malformed encoding.
        if at != field_types.len() {
            return Err(illegal("unsupported trailing schema extension"));
        }
        variable |= !columns.is_empty();
    }

    Ok(if variable { None } else { Some(fixed_length) })
}

/// Copy a page into caller memory and report the two-phase result.
///
/// `page.required` is only set when not a single entry fits. That case is
/// answered before any copy, so the caller's plane is untouched and the retry
/// sees exactly the same entry.
fn write_page(
    out_page: *mut u8,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    page: &Page,
) -> i32 {
    if let Some(required) = page.required {
        // Nothing was written: report the size retry and keep the position.
        unsafe {
            *out_bytes = required;
            *out_count = 0;
            *out_has_more = 1;
        }
        set_err("page output buffer is too small", GN_E_BUFFER_TOO_SMALL);
        return GN_E_BUFFER_TOO_SMALL;
    }
    unsafe {
        *out_bytes = page.bytes.len() as i32;
        *out_count = page.count;
        *out_has_more = u8::from(page.has_more);
    }
    // The engine only fills `bytes` when the whole page fits the caller's
    // capacity, so this copy never truncates an entry.
    if !page.bytes.is_empty() {
        unsafe { std::ptr::copy_nonoverlapping(page.bytes.as_ptr(), out_page, page.bytes.len()) };
    }
    GN_OK
}

/// Open a table over a live native buffer manager (§7.3).
///
/// `root_buffer_id < 0` denotes an empty table. The table binds `bmgr` for its
/// whole lifetime and never closes it. On failure `*out_table` is 0.
#[no_mangle]
pub extern "C" fn gn_table_open(
    bmgr: u64,
    root_buffer_id: i32,
    key_type: u8,
    schema_version: i32,
    field_types: *const u8,
    field_types_len: i32,
    out_table: *mut u64,
) -> i32 {
    ffi_body!({
        let out_table = match require_out(out_table) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe { *out_table = 0 };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        if field_types_len < 0 {
            return illegal("negative field type count");
        }
        let field_types: &[u8] = if field_types_len == 0 {
            &[]
        } else {
            if field_types.is_null() {
                return illegal("null field type pointer");
            }
            // Safety: the caller passes `field_types_len` readable bytes.
            unsafe { std::slice::from_raw_parts(field_types, field_types_len as usize) }
        };
        let schema_version = match u8::try_from(schema_version) {
            Ok(value) => value,
            Err(_) => return illegal("schema version out of range"),
        };
        let fixed_length = match parse_schema(key_type, field_types) {
            Ok(value) => value,
            Err(code) => return code,
        };
        match table::open_table_typed(
            bmgr,
            root_buffer_id,
            schema_version,
            field_types,
            fixed_length,
            key_type,
        ) {
            Ok(handle) => {
                unsafe { *out_table = handle };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Close the table and every cursor built on it. Idempotent (§7.3).
#[no_mangle]
pub extern "C" fn gn_table_close(table: u64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::close_table(table) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Release the table handle. Idempotent, including for unknown handles.
#[no_mangle]
pub extern "C" fn gn_table_dispose(table: u64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::dispose_table(table) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Bind a session to a live table handle (L1′ prototype). The session is
/// closed exactly once, before the table; `*out_session` is 0 on failure.
#[no_mangle]
pub extern "C" fn gn_session_open(table: u64, out_session: *mut u64) -> i32 {
    ffi_body!({
        let out_session = match require_out(out_session) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe { *out_session = 0 };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::session_open(table) {
            Ok(session) => {
                unsafe { *out_session = session };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Release a session token (L1′ prototype). The token must not be reused.
#[no_mangle]
pub extern "C" fn gn_session_close(session: u64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::session_close(session) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Register a zero-copy view of one record (L1′ prototype, step 2).
///
/// Given a start key, an inclusivity flag and a direction, descend once and
/// return the record's location inside the already-loaded page image: token in
/// `*out_view`, byte offset and length inside that image, and the record key.
/// No body is copied and no page is assembled. `*out_found = 0` means the range
/// is empty. `GN_E_ILLEGAL_STATE` means the record exists but its bytes are not
/// inside a page image (an indirect variable record, or a tree read without the
/// image store); the caller must keep the copying read.
#[no_mangle]
pub extern "C" fn gn_session_lookup_view(
    session: u64,
    start_key: i64,
    start_inclusive: u8,
    direction: u8,
    out_view: *mut u64,
    out_offset: *mut u64,
    out_length: *mut u64,
    out_key: *mut i64,
    out_found: *mut u8,
) -> i32 {
    ffi_body!({
        let out_view = match require_out(out_view) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_offset = match require_out(out_offset) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_length = match require_out(out_length) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_key = match require_out(out_key) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_found = match require_out(out_found) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe {
            *out_view = 0;
            *out_offset = 0;
            *out_length = 0;
            *out_key = 0;
            *out_found = 0;
        }
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let direction = match parse_direction(direction) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let start_inclusive = match start_inclusive {
            0 => false,
            1 => true,
            _ => return illegal("start_inclusive must be 0 or 1"),
        };
        match table::session_lookup_view(session, start_key, start_inclusive, direction) {
            Ok(Some((view, offset, length, key))) => {
                unsafe {
                    *out_view = view;
                    *out_offset = offset;
                    *out_length = length;
                    *out_key = key;
                    *out_found = 1;
                }
                GN_OK
            }
            Ok(None) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Resolve a view token to `(address, length, key)` in its page image.
///
/// The address is borrowed: it stays valid only until `gn_session_view_release`
/// or any write/close/invalidate on the session, and the caller must not keep it
/// across another table call. `GN_E_ILLEGAL_STATE` means the token is stale or
/// unknown; the caller falls back to the copying read.
#[no_mangle]
pub extern "C" fn gn_session_view(
    session: u64,
    view: u64,
    out_address: *mut u64,
    out_length: *mut u64,
    out_key: *mut i64,
) -> i32 {
    ffi_body!({
        let out_address = match require_out(out_address) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_length = match require_out(out_length) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_key = match require_out(out_key) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe {
            *out_address = 0;
            *out_length = 0;
            *out_key = 0;
        }
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::session_view(session, view) {
            Ok(Some((address, length, key))) => {
                unsafe {
                    *out_address = address;
                    *out_length = length;
                    *out_key = key;
                }
                GN_OK
            }
            Ok(None) => {
                set_err("view is stale or unknown", table::GN_E_ILLEGAL_STATE);
                table::GN_E_ILLEGAL_STATE
            }
            Err(code) => code,
        }
    })
}

/// Drop one view. Releasing an unknown or already stale token succeeds.
#[no_mangle]
pub extern "C" fn gn_session_view_release(session: u64, view: u64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::session_view_release(session, view) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Invalidate every view of the session (undo/redo and close hook).
#[no_mangle]
pub extern "C" fn gn_session_invalidate_views(session: u64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::session_invalidate_views(session) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Read one record body (§7.3).
///
/// Missing key: `GN_OK`, `*out_found = 0`, `*out_len = 0`. Found but
/// `out_cap < required`: `GN_E_BUFFER_TOO_SMALL` with the exact `*out_len` and
/// no partial write. A NULL `out_body` is a size probe: it behaves like
/// `out_cap == 0` so callers can ask for the length first.
#[no_mangle]
pub extern "C" fn gn_table_get(
    table: u64,
    key: i64,
    out_body: *mut u8,
    out_cap: i32,
    out_len: *mut i32,
    out_found: *mut u8,
) -> i32 {
    ffi_body!({ get_impl(table, false, key, out_body, out_cap, out_len, out_found) })
}

/// Session counterpart of [`gn_table_get`] (L1′ prototype). Same result and
/// error codes; the session token skips the table-handle registry lookup.
#[no_mangle]
pub extern "C" fn gn_session_get(
    session: u64,
    key: i64,
    out_body: *mut u8,
    out_cap: i32,
    out_len: *mut i32,
    out_found: *mut u8,
) -> i32 {
    ffi_body!({ get_impl(session, true, key, out_body, out_cap, out_len, out_found) })
}

fn get_impl(
    handle: u64,
    session: bool,
    key: i64,
    out_body: *mut u8,
    out_cap: i32,
    out_len: *mut i32,
    out_found: *mut u8,
) -> i32 {
    {
        let out_len = match require_out(out_len) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_found = match require_out(out_found) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_len = 0;
            *out_found = 0;
        }
        if out_cap < 0 {
            return illegal("negative output capacity");
        }
        let body = if session {
            table::session_get_body(handle, key)
        } else {
            table::get_body(handle, key)
        };
        let body = match body {
            Ok(value) => value,
            Err(code) => return code,
        };
        let body = match body {
            Some(body) => body,
            None => return GN_OK,
        };
        unsafe {
            *out_len = body.len() as i32;
            *out_found = 1;
        }
        if body.is_empty() {
            return GN_OK;
        }
        if out_body.is_null() || (out_cap as usize) < body.len() {
            set_err("output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        // Safety: `out_body` holds at least `out_cap >= body.len()` bytes.
        unsafe { std::ptr::copy_nonoverlapping(body.as_ptr(), out_body, body.len()) };
        GN_OK
    }
}

/// Store a record body and report the new root plus the insert flag (§7.3).
#[no_mangle]
pub extern "C" fn gn_table_put(
    table: u64,
    key: i64,
    body: *const u8,
    body_len: i32,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        put_impl(
            table,
            false,
            key,
            body,
            body_len,
            out_root_buffer_id,
            out_inserted,
        )
    })
}

/// Session counterpart of [`gn_table_put`] (L1′ prototype).
#[no_mangle]
pub extern "C" fn gn_session_put(
    session: u64,
    key: i64,
    body: *const u8,
    body_len: i32,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        put_impl(
            session,
            true,
            key,
            body,
            body_len,
            out_root_buffer_id,
            out_inserted,
        )
    })
}

fn put_impl(
    handle: u64,
    session: bool,
    key: i64,
    body: *const u8,
    body_len: i32,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    {
        let out_root = match require_out(out_root_buffer_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_inserted = match require_out(out_inserted) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_root = -1;
            *out_inserted = 0;
        }
        if body_len < 0 {
            return illegal("negative body length");
        }
        if body_len > 0 && body.is_null() {
            return illegal("null body pointer");
        }
        let body: &[u8] = if body_len == 0 {
            &[]
        } else {
            // Safety: the caller passes `body_len` readable bytes.
            unsafe { std::slice::from_raw_parts(body, body_len as usize) }
        };
        let result = if session {
            table::session_put_body(handle, key, body)
        } else {
            table::put_body(handle, key, body)
        };
        match result {
            Ok((root, inserted)) => {
                unsafe {
                    *out_root = root;
                    *out_inserted = u8::from(inserted);
                }
                GN_OK
            }
            Err(code) => code,
        }
    }
}

/// Put a record and invoke `observer` inside the located leaf, before the record
/// is replaced or inserted, so a caller maintaining a secondary index does not
/// pay a second descent to fetch the replaced body. `observer(ctx, key, NULL, 0)`
/// means the key is being inserted; a non-NULL body is the record being replaced.
#[no_mangle]
pub extern "C" fn gn_table_put_observed(
    table: u64,
    key: i64,
    body: *const u8,
    body_len: i32,
    observer: Option<unsafe extern "C" fn(*mut std::ffi::c_void, i64, *const u8, i32) -> i32>,
    observer_ctx: *mut std::ffi::c_void,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        put_observed_impl(
            table,
            false,
            key,
            body,
            body_len,
            observer,
            observer_ctx,
            out_root_buffer_id,
            out_inserted,
        )
    })
}

/// Session counterpart of [`gn_table_put_observed`] (L1′ prototype).
#[no_mangle]
pub extern "C" fn gn_session_put_observed(
    session: u64,
    key: i64,
    body: *const u8,
    body_len: i32,
    observer: Option<unsafe extern "C" fn(*mut std::ffi::c_void, i64, *const u8, i32) -> i32>,
    observer_ctx: *mut std::ffi::c_void,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        put_observed_impl(
            session,
            true,
            key,
            body,
            body_len,
            observer,
            observer_ctx,
            out_root_buffer_id,
            out_inserted,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn put_observed_impl(
    handle: u64,
    session: bool,
    key: i64,
    body: *const u8,
    body_len: i32,
    observer: Option<unsafe extern "C" fn(*mut std::ffi::c_void, i64, *const u8, i32) -> i32>,
    observer_ctx: *mut std::ffi::c_void,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    {
        let observer = match observer {
            Some(callback) => callback,
            None => return illegal("null old-record observer"),
        };
        let out_root = match require_out(out_root_buffer_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_inserted = match require_out(out_inserted) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_root = -1;
            *out_inserted = 0;
        }
        if body_len < 0 {
            return illegal("negative body length");
        }
        if body_len > 0 && body.is_null() {
            return illegal("null body pointer");
        }
        let body: &[u8] = if body_len == 0 {
            &[]
        } else {
            // Safety: the caller passes `body_len` readable bytes.
            unsafe { std::slice::from_raw_parts(body, body_len as usize) }
        };
        // The observer may re-enter this ABI on another table (index maintenance)
        // and reuse the caller's scratch plane, so keep our own copy for the
        // duration of the put.
        let body = body.to_vec();
        let mut call = |old: Option<&[u8]>| -> Result<(), i32> {
            let (pointer, length) = match old {
                Some(bytes) => (bytes.as_ptr(), bytes.len() as i32),
                None => (std::ptr::null(), 0),
            };
            let rc = unsafe { observer(observer_ctx, key, pointer, length) };
            if rc == GN_OK {
                Ok(())
            } else {
                Err(rc)
            }
        };
        let result = if session {
            table::session_put_body_observed(handle, key, &body, &mut call)
        } else {
            table::put_body_observed(handle, key, &body, &mut call)
        };
        match result {
            Ok((root, inserted)) => {
                unsafe {
                    *out_root = root;
                    *out_inserted = u8::from(inserted);
                }
                GN_OK
            }
            Err(code) => code,
        }
    }
}

/// Report whether a key is present.
#[no_mangle]
pub extern "C" fn gn_table_has(table: u64, key: i64, out_found: *mut u8) -> i32 {
    ffi_body!({ has_impl(table, false, key, out_found) })
}

/// Session counterpart of [`gn_table_has`] (L1′ prototype).
#[no_mangle]
pub extern "C" fn gn_session_has(session: u64, key: i64, out_found: *mut u8) -> i32 {
    ffi_body!({ has_impl(session, true, key, out_found) })
}

fn has_impl(handle: u64, session: bool, key: i64, out_found: *mut u8) -> i32 {
    {
        let out_found = match require_out(out_found) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out_found = 0 };
        let result = if session {
            table::session_has_key(handle, key)
        } else {
            table::has_key(handle, key)
        };
        match result {
            Ok(found) => {
                unsafe { *out_found = u8::from(found) };
                GN_OK
            }
            Err(code) => code,
        }
    }
}

/// Delete a record and report the new root plus the delete flag (§7.3).
#[no_mangle]
pub extern "C" fn gn_table_delete(
    table: u64,
    key: i64,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
    ffi_body!({ delete_impl(table, false, key, out_root_buffer_id, out_deleted) })
}

/// Session counterpart of [`gn_table_delete`] (L1′ prototype).
#[no_mangle]
pub extern "C" fn gn_session_delete(
    session: u64,
    key: i64,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
    ffi_body!({ delete_impl(session, true, key, out_root_buffer_id, out_deleted) })
}

/// Insert into a variable-string field-key table (LS-3 T2 Phase 3 probe,
/// DA132; splits, same-key updates and chained bodies since G7, DA173): the
/// table must be a `0x34`/`0x84` index table; a same-key put rewrites the row
/// and returns `inserted = 0`. `key` is the full stored key encoding
/// `[len][value][primaryKey]`.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_table_put_fieldkey(
    table: u64,
    key: *const u8,
    key_len: i32,
    body: *const u8,
    body_len: i32,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        let out_root = match require_out(out_root_buffer_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_inserted = match require_out(out_inserted) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_root = -1;
            *out_inserted = 0;
        }
        if key_len <= 0 || body_len < 0 {
            return illegal("bad field-key or body length");
        }
        if key.is_null() || (body_len > 0 && body.is_null()) {
            return illegal("null field-key or body pointer");
        }
        // Safety: the caller promised `key_len` readable key bytes and
        // `body_len` readable body bytes.
        let key = unsafe { std::slice::from_raw_parts(key, key_len as usize) };
        let body = if body_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(body, body_len as usize) }
        };
        match table::put_fieldkey_body(table, key, body) {
            Ok((root, inserted)) => {
                unsafe {
                    *out_root = root;
                    *out_inserted = u8::from(inserted);
                }
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Delete from a variable-string field-key table (DA132 probe scope, see
/// [`gn_table_put_fieldkey`]). A missing key reports `out_deleted = 0`.
#[no_mangle]
pub extern "C" fn gn_table_delete_fieldkey(
    table: u64,
    key: *const u8,
    key_len: i32,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
    ffi_body!({
        let out_root = match require_out(out_root_buffer_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_deleted = match require_out(out_deleted) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_root = -1;
            *out_deleted = 0;
        }
        if key_len <= 0 || key.is_null() {
            return illegal("bad field-key");
        }
        // Safety: the caller promised `key_len` readable key bytes.
        let key = unsafe { std::slice::from_raw_parts(key, key_len as usize) };
        match table::delete_fieldkey_body(table, key) {
            Ok((root, deleted)) => {
                unsafe {
                    *out_root = root;
                    *out_deleted = u8::from(deleted);
                }
                GN_OK
            }
            Err(code) => code,
        }
    })
}

fn delete_impl(
    handle: u64,
    session: bool,
    key: i64,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
    {
        let out_root = match require_out(out_root_buffer_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_deleted = match require_out(out_deleted) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_root = -1;
            *out_deleted = 0;
        }
        let result = if session {
            table::session_delete_key(handle, key)
        } else {
            table::delete_key(handle, key)
        };
        match result {
            Ok((root, deleted)) => {
                unsafe {
                    *out_root = root;
                    *out_deleted = u8::from(deleted);
                }
                GN_OK
            }
            Err(code) => code,
        }
    }
}

/// Open a cursor and return its first page (§7.4).
///
/// `direction` is 0 (forward) or 1 (reverse); `min_key`/`max_key` are
/// inclusive, unbounded is `i64::MIN`/`i64::MAX`; `start_key` with
/// `start_inclusive = 0` starts strictly beyond the start key. A page which
/// stops on a full capacity returns `GN_OK` with the entries that fit and
/// `*out_has_more = 1`; when not even the first entry fits the cursor is still
/// reported (with `GN_E_BUFFER_TOO_SMALL`), so the caller can retry with a
/// larger buffer without losing its position.
#[no_mangle]
pub extern "C" fn gn_table_iter_open(
    table: u64,
    min_key: i64,
    max_key: i64,
    start_key: i64,
    start_inclusive: u8,
    direction: u8,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_cursor: *mut u64,
) -> i32 {
    ffi_body!({
        iter_open_impl(
            table,
            false,
            min_key,
            max_key,
            start_key,
            start_inclusive,
            direction,
            out_page,
            out_page_cap,
            out_bytes,
            out_count,
            out_has_more,
            out_cursor,
        )
    })
}

/// Session counterpart of [`gn_table_iter_open`] (L1′ prototype). The cursor it
/// returns is an ordinary cursor handle; later pages go through
/// [`gn_table_iter_next_page`].
#[no_mangle]
pub extern "C" fn gn_session_iter_open(
    session: u64,
    min_key: i64,
    max_key: i64,
    start_key: i64,
    start_inclusive: u8,
    direction: u8,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_cursor: *mut u64,
) -> i32 {
    ffi_body!({
        iter_open_impl(
            session,
            true,
            min_key,
            max_key,
            start_key,
            start_inclusive,
            direction,
            out_page,
            out_page_cap,
            out_bytes,
            out_count,
            out_has_more,
            out_cursor,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn iter_open_impl(
    handle: u64,
    session: bool,
    min_key: i64,
    max_key: i64,
    start_key: i64,
    start_inclusive: u8,
    direction: u8,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_cursor: *mut u64,
) -> i32 {
    {
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_has_more = match require_out(out_has_more) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_cursor = match require_out(out_cursor) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_bytes = 0;
            *out_count = 0;
            *out_has_more = 0;
            *out_cursor = 0;
        }
        if out_page_cap < 0 {
            return illegal("negative page capacity");
        }
        if out_page.is_null() && out_page_cap > 0 {
            return illegal("null page pointer");
        }
        let direction = match parse_direction(direction) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let start_inclusive = match start_inclusive {
            0 => false,
            1 => true,
            _ => return illegal("start_inclusive must be 0 or 1"),
        };
        let bounds = Bounds {
            min_key,
            max_key,
            start_key,
            start_inclusive,
        };
        let opened = if session {
            table::session_open_cursor(handle, bounds)
        } else {
            table::open_cursor(handle, bounds)
        };
        let cursor = match opened {
            Ok(value) => value,
            Err(code) => return code,
        };
        match table::next_page(cursor, direction, out_page_cap as usize) {
            Ok(page) => {
                unsafe { *out_cursor = cursor };
                write_page(out_page, out_bytes, out_count, out_has_more, &page)
            }
            Err(code) => {
                // Never leak the cursor of a failed open.
                let _ = table::close_cursor(cursor);
                code
            }
        }
    }
}

/// Continue a cursor in `direction` (§7.4).
///
/// A page which stops because the *next* entry does not fit is not an error: it
/// returns `GN_OK` with the entries that fit and `*out_has_more = 1`, and the
/// next call resumes at the entry that did not fit. Only a page where not even
/// the first entry fits returns `GN_E_BUFFER_TOO_SMALL`, with `*out_bytes`
/// required, `*out_count = 0`, `*out_has_more = 1`, nothing written and no
/// position change; retrying the same direction then returns that same entry.
/// `out_page == NULL` with `out_page_cap == 0` is a probe: it reports
/// `GN_OK`/count 0/has_more 0 when no entry remains and the required size
/// otherwise.
#[no_mangle]
pub extern "C" fn gn_table_iter_next_page(
    cursor: u64,
    direction: u8,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_has_more = match require_out(out_has_more) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_bytes = 0;
            *out_count = 0;
            *out_has_more = 0;
        }
        if out_page_cap < 0 {
            return illegal("negative page capacity");
        }
        if out_page.is_null() && out_page_cap > 0 {
            return illegal("null page pointer");
        }
        let direction = match parse_direction(direction) {
            Ok(value) => value,
            Err(code) => return code,
        };
        match table::next_page(cursor, direction, out_page_cap as usize) {
            Ok(page) => write_page(out_page, out_bytes, out_count, out_has_more, &page),
            Err(code) => code,
        }
    })
}

/// Positioned read with an optional cursor (P5 window read).
///
/// `max_records == 1` is a one-shot read: no cursor slot is created, the first
/// matching record is returned, and `*out_cursor` stays 0. A larger
/// `max_records` returns up to that many records and a cursor for
/// [`gn_table_read_window`], so a caller can continue without another descent.
/// The page envelope is the same `[key][bodyLen][body]` layout used by
/// `gn_table_iter_open`. A page which does not fit even one record reports
/// `GN_E_BUFFER_TOO_SMALL`, writes nothing, closes the cursor and lets the
/// caller retry with the reported size.
#[no_mangle]
pub extern "C" fn gn_table_read_at(
    table: u64,
    min_key: i64,
    max_key: i64,
    start_key: i64,
    start_inclusive: u8,
    direction: u8,
    max_records: i32,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_cursor: *mut u64,
) -> i32 {
    ffi_body!({
        read_at_impl(
            table,
            false,
            min_key,
            max_key,
            start_key,
            start_inclusive,
            direction,
            max_records,
            out_page,
            out_page_cap,
            out_bytes,
            out_count,
            out_has_more,
            out_cursor,
        )
    })
}

/// Session counterpart of [`gn_table_read_at`] (L1′ prototype).
#[no_mangle]
pub extern "C" fn gn_session_read_at(
    session: u64,
    min_key: i64,
    max_key: i64,
    start_key: i64,
    start_inclusive: u8,
    direction: u8,
    max_records: i32,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_cursor: *mut u64,
) -> i32 {
    ffi_body!({
        read_at_impl(
            session,
            true,
            min_key,
            max_key,
            start_key,
            start_inclusive,
            direction,
            max_records,
            out_page,
            out_page_cap,
            out_bytes,
            out_count,
            out_has_more,
            out_cursor,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn read_at_impl(
    handle: u64,
    session: bool,
    min_key: i64,
    max_key: i64,
    start_key: i64,
    start_inclusive: u8,
    direction: u8,
    max_records: i32,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_cursor: *mut u64,
) -> i32 {
    {
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_has_more = match require_out(out_has_more) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_cursor = match require_out(out_cursor) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_bytes = 0;
            *out_count = 0;
            *out_has_more = 0;
            *out_cursor = 0;
        }
        if out_page_cap < 0 {
            return illegal("negative page capacity");
        }
        if out_page.is_null() && out_page_cap > 0 {
            return illegal("null page pointer");
        }
        if max_records < 1 {
            return illegal("max_records must be at least 1");
        }
        let direction = match parse_direction(direction) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let start_inclusive = match start_inclusive {
            0 => false,
            1 => true,
            _ => return illegal("start_inclusive must be 0 or 1"),
        };
        let bounds = Bounds {
            min_key,
            max_key,
            start_key,
            start_inclusive,
        };
        let max_records = max_records as usize;
        if max_records == 1 {
            let read = if session {
                table::session_read_at(handle, bounds, direction, out_page_cap as usize, 1)
            } else {
                table::read_at(handle, bounds, direction, out_page_cap as usize, 1)
            };
            return match read {
                Ok(page) => write_page(out_page, out_bytes, out_count, out_has_more, &page),
                Err(code) => code,
            };
        }
        let opened = if session {
            table::session_open_cursor(handle, bounds)
        } else {
            table::open_cursor(handle, bounds)
        };
        let cursor = match opened {
            Ok(value) => value,
            Err(code) => return code,
        };
        match table::next_page_limited(cursor, direction, out_page_cap as usize, max_records) {
            Ok(page) => {
                let rc = write_page(out_page, out_bytes, out_count, out_has_more, &page);
                if rc == crate::GN_OK {
                    unsafe { *out_cursor = cursor };
                } else {
                    // Nothing was written and the caller retries the open.
                    let _ = table::close_cursor(cursor);
                }
                rc
            }
            Err(code) => {
                let _ = table::close_cursor(cursor);
                code
            }
        }
    }
}

/// Continue a window read (§P5). Resumes strictly beyond the last key returned
/// by the previous window; a page with no remaining record reports count 0 and
/// `*out_has_more = 0`.
#[no_mangle]
pub extern "C" fn gn_table_read_window(
    cursor: u64,
    direction: u8,
    max_records: i32,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_has_more = match require_out(out_has_more) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_bytes = 0;
            *out_count = 0;
            *out_has_more = 0;
        }
        if out_page_cap < 0 {
            return illegal("negative page capacity");
        }
        if out_page.is_null() && out_page_cap > 0 {
            return illegal("null page pointer");
        }
        if max_records < 1 {
            return illegal("max_records must be at least 1");
        }
        let direction = match parse_direction(direction) {
            Ok(value) => value,
            Err(code) => return code,
        };
        match table::next_page_limited(
            cursor,
            direction,
            out_page_cap as usize,
            max_records as usize,
        ) {
            Ok(page) => write_page(out_page, out_bytes, out_count, out_has_more, &page),
            Err(code) => code,
        }
    })
}

/// Smallest key in an inclusive range without creating a cursor (task 14d-2).
///
/// A single descent (plus a short sibling walk at a leaf boundary). `*out_found`
/// is 0 when the range holds no record; the table is never modified.
#[no_mangle]
pub extern "C" fn gn_table_first_key_in_range(
    table: u64,
    min_key: i64,
    max_key: i64,
    out_key: *mut i64,
    out_found: *mut u8,
) -> i32 {
    ffi_body!({
        let out_key = match require_out(out_key) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_found = match require_out(out_found) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_key = 0;
            *out_found = 0;
        }
        match table::first_key_in_range(table, min_key, max_key) {
            Ok(Some(key)) => {
                unsafe {
                    *out_key = key;
                    *out_found = 1;
                }
                GN_OK
            }
            Ok(None) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Largest key in an inclusive range without creating a cursor (task 14d-2).
#[no_mangle]
pub extern "C" fn gn_table_last_key_in_range(
    table: u64,
    min_key: i64,
    max_key: i64,
    out_key: *mut i64,
    out_found: *mut u8,
) -> i32 {
    ffi_body!({
        let out_key = match require_out(out_key) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_found = match require_out(out_found) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_key = 0;
            *out_found = 0;
        }
        match table::last_key_in_range(table, min_key, max_key) {
            Ok(Some(key)) => {
                unsafe {
                    *out_key = key;
                    *out_found = 1;
                }
                GN_OK
            }
            Ok(None) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Open a cursor with a direction-agnostic first window (DA61).
///
/// The window is the leaf holding `anchor`, in ascending key order, starting at
/// its first in-range entry. `*out_anchor_index` is the position in the returned
/// window of the first entry satisfying the anchor predicate (`>= anchor` when
/// `anchor_inclusive` is 1, `> anchor` otherwise), or the window length when no
/// entry matches. `*out_has_prev` reports that entries before the window may
/// still be in range. Capacity follows [`gn_table_iter_open`]: when the whole
/// window does not fit, `GN_E_BUFFER_TOO_SMALL` reports the required bytes and
/// the caller retries; the returned cursor is closed by the caller.
#[no_mangle]
pub extern "C" fn gn_table_iter_open_anchored(
    table: u64,
    min_key: i64,
    max_key: i64,
    anchor: i64,
    anchor_inclusive: u8,
    out_page: *mut u8,
    out_page_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_has_prev: *mut u8,
    out_anchor_index: *mut i32,
    out_cursor: *mut u64,
) -> i32 {
    ffi_body!({
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_has_more = match require_out(out_has_more) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_has_prev = match require_out(out_has_prev) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_anchor_index = match require_out(out_anchor_index) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_cursor = match require_out(out_cursor) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe {
            *out_bytes = 0;
            *out_count = 0;
            *out_has_more = 0;
            *out_has_prev = 0;
            *out_anchor_index = 0;
            *out_cursor = 0;
        }
        if out_page_cap < 0 {
            return illegal("negative page capacity");
        }
        if out_page.is_null() && out_page_cap > 0 {
            return illegal("null page pointer");
        }
        let anchor_inclusive = match anchor_inclusive {
            0 => false,
            1 => true,
            _ => return illegal("anchor_inclusive must be 0 or 1"),
        };
        let bounds = Bounds {
            min_key,
            max_key,
            start_key: anchor,
            start_inclusive: anchor_inclusive,
        };
        match table::open_cursor_anchored(
            table,
            bounds,
            anchor,
            anchor_inclusive,
            out_page_cap as usize,
        ) {
            Ok((cursor, page)) => {
                unsafe {
                    *out_cursor = cursor;
                    *out_has_prev = u8::from(page.has_prev);
                    *out_anchor_index = page.anchor_index;
                }
                write_page(out_page, out_bytes, out_count, out_has_more, &page.page)
            }
            Err(code) => code,
        }
    })
}

/// Release a cursor. Unknown handles report `GN_E_BAD_HANDLE`.
#[no_mangle]
pub extern "C" fn gn_table_iter_close(cursor: u64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let rc = match table::close_cursor(cursor) {
            Ok(()) => GN_OK,
            Err(code) => code,
        };
        rc
    })
}

/// A10: the table's view generation (one number shared with
/// `gn_table_mod_count`). The shell compares it with the generation it cached
/// to decide whether a view must be rebuilt.
#[no_mangle]
pub extern "C" fn gn_table_generation(table: u64, out: *mut i64) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::table_generation(table) {
            Ok(value) => {
                unsafe { *out = value as i64 };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// A10: the generation this cursor (record or raw-key) anchored on.
#[no_mangle]
pub extern "C" fn gn_table_iter_generation(cursor: u64, out: *mut i64) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::cursor_generation(cursor) {
            Ok(value) => {
                unsafe { *out = value as i64 };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// A10: whether the table moved since this cursor opened. The answer is a
/// report, not a failure: a stale cursor still steps, and the caller re-anchors
/// it by its last key (Java `Table.java:2775-2824`).
#[no_mangle]
pub extern "C" fn gn_table_iter_is_stale(cursor: u64, out: *mut u8) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::cursor_is_stale(cursor) {
            Ok(value) => {
                unsafe { *out = value as u8 };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Table node statistics (§7.2).
#[no_mangle]
pub extern "C" fn gn_table_get_statistics(table: u64, out_stats: *mut GnTableStatistics) -> i32 {
    ffi_body!({
        let out_stats = match require_out(out_stats) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out_stats = GnTableStatistics::default() };
        match table::statistics(table) {
            Ok(Stats {
                buffer_count,
                size,
                interior_node_count,
                record_node_count,
                chained_buffer_count,
            }) => {
                unsafe {
                    *out_stats = GnTableStatistics {
                        buffer_count,
                        size,
                        interior_node_count,
                        record_node_count,
                        chained_buffer_count,
                    };
                }
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Node statistics **plus the row count** (`LS-4` 缺口②, contract §10.1 item 4).
///
/// `gn_table_get_statistics` cannot serve as a cache-invalidation signal: its
/// `record_node_count` counts leaves, so adding or deleting a row inside one leaf
/// leaves every field unchanged. Java's `getBaseAddresses(forceRead = false)`
/// compares `Table.getRecordCount()`, which is rows, so that number needs its own
/// export. A new struct keeps the old one byte-identical (append-only ABI).
///
/// The answer is a full traversal of the leaves: the tree carries no row counter,
/// and a row inserted by any writer is visible to the next call because nothing
/// is cached between calls.
#[no_mangle]
pub extern "C" fn gn_table_get_shape(table: u64, out_shape: *mut GnTableShape) -> i32 {
    ffi_body!({
        let out_shape = match require_out(out_shape) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out_shape = GnTableShape::default() };
        match table::shape(table) {
            Ok((
                Stats {
                    buffer_count,
                    size,
                    interior_node_count,
                    record_node_count,
                    chained_buffer_count,
                },
                record_count,
            )) => {
                unsafe {
                    *out_shape = GnTableShape {
                        buffer_count,
                        size,
                        interior_node_count,
                        record_node_count,
                        chained_buffer_count,
                        record_count,
                    };
                }
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Record-key high-water mark of one table (`gn_table_key_state`).
///
/// `max_key` is Java's `Table.maximumKey` (`db/Table.java:46`), persisted as
/// master-record column 7: `INT64_MIN` means no key was ever used. `next_key` is
/// the key `Table.getKey()` (`db/Table.java:862-869`) would hand out now -
/// `max_key + 1`, or 0 when `max_key` is `INT64_MIN`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GnKeyState {
    pub max_key: i64,
    pub next_key: i64,
}

/// Report a table's key high-water mark without reserving anything (G1).
///
/// Long-key tables only: a field-key table has no numeric key space to report
/// here (`GN_E_ILLEGAL_ARG`), because its keys are composed from column values by
/// the shell. An unbound table reports `(INT64_MIN, 0)`.
#[no_mangle]
pub extern "C" fn gn_table_key_state(table: u64, out_state: *mut GnKeyState) -> i32 {
    ffi_body!({
        let out_state = match require_out(out_state) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out_state = GnKeyState::default() };
        match table::key_state(table) {
            Ok((max_key, next_key)) => {
                unsafe {
                    *out_state = GnKeyState { max_key, next_key };
                }
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Hand out the next record key, exactly like Java `Table.getKey()`: a pure read
/// that reserves nothing (G1).
///
/// Two calls in a row return the same key, and that is faithful: Java raises the
/// mark only when a record actually reaches the tree (`db/Table.java:1372-1375`),
/// so a caller that abandons the key leaves no gap behind. Long-key tables only;
/// a field-key table reports `GN_E_ILLEGAL_ARG`.
#[no_mangle]
pub extern "C" fn gn_table_alloc_key(table: u64, out_key: *mut i64) -> i32 {
    ffi_body!({
        let out_key = match require_out(out_key) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out_key = 0 };
        match table::alloc_key(table) {
            Ok(key) => {
                unsafe { *out_key = key };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Reset a table's key high-water mark to `INT64_MIN` (LS-2 #10, DA181): the
/// kernel half of Java `Table.deleteAll` (`db/Table.java:782-808`), whose
/// reset leaves the next `getKey()` at 0.
///
/// The shell calls this after deleting the rows, never as part of a
/// single-row delete (which never lowers the mark). A bound table rewrites
/// master column 7 to `INT64_MIN` in the caller's current transaction -
/// the same single `persist_max_key` write point a raising put uses - so an
/// abort rolls the reset back and a rebind reloads it; an unbound table
/// clears only the engine cache. Long-key tables only: a field-key table
/// has no numeric key space and reports `GN_E_ILLEGAL_ARG`, like
/// `gn_table_key_state`/`gn_table_alloc_key`. No event is emitted.
#[no_mangle]
pub extern "C" fn gn_table_clear_keys(table: u64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::clear_keys(table) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Bind a table to its master-table record and load the persisted high-water mark
/// (G1).
///
/// `master_root` is the master table's root buffer id and `table_num` the key of
/// this table's record in it (Java `TableRecord`, `db/TableRecord.java:28-49`);
/// both are facts the shell already holds. The record body must carry column 7
/// (`maxKey`); a body that does not is `GN_E_ILLEGAL_ARG`. Once bound, every put
/// that raises the mark rewrites that column in place - same key, same record
/// length - through the ordinary long-key write path, so the journal, image store
/// and root bookkeeping are the ones any other write uses.
///
/// A missing master record, a non-negative-`master_root` violation or a
/// field-key table reports `GN_E_ILLEGAL_ARG`; rebinding is allowed and simply
/// reloads the column.
///
/// G5 (A09, DA175): the record's schema version (column 1) is loaded and kept as
/// the stored value, reported by `gn_table_schema_version`. Binding never
/// compares it with the `schema_version` passed to `gn_table_open` and never
/// rewrites the record; the comparison and any upgrade decision stay with the
/// adapter/shell (`data/CompositeDBAdapterV1.java:58-68`, `OpenMode.UPGRADE`).
#[no_mangle]
pub extern "C" fn gn_table_bind_master(table: u64, master_root: i32, table_num: i64) -> i32 {
    ffi_body!({
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::bind_master(table, master_root, table_num) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Report the schema version stored in the bound master record's column 1 (G5,
/// A09, DA175).
///
/// This is a read-only value export: the kernel only reports what the record
/// holds. Comparing it with the adapter's version and deciding whether the data
/// is upgradable stays with the shell (`data/CompositeDBAdapterV1.java:58-68`),
/// so nothing here can fail a bind or rewrite the record. A table that has not
/// been bound to a master record reports `GN_E_ILLEGAL_STATE`, a NULL out
/// pointer is `GN_E_ILLEGAL_ARG`.
#[no_mangle]
pub extern "C" fn gn_table_schema_version(table: u64, out_version: *mut i32) -> i32 {
    ffi_body!({
        let out_version = match require_out(out_version) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out_version = 0 };
        match table::schema_version(table) {
            Ok(version) => {
                unsafe { *out_version = version };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Structural self-check (§7.3).
///
/// A cancelled monitor reports `GN_E_CANCELLED` and writes no verdict; a failed
/// check is `GN_OK` with `*out_consistent = 0`, matching Java `isConsistent`.
#[no_mangle]
pub extern "C" fn gn_table_is_consistent(
    table: u64,
    monitor: *const GnMonitor,
    out_consistent: *mut u8,
) -> i32 {
    ffi_body!({
        let out_consistent = match require_out(out_consistent) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let cancel = || unsafe { monitor_cancelled(monitor) };
        if cancel() {
            set_err("cancelled", GN_E_CANCELLED);
            return GN_E_CANCELLED;
        }
        #[cfg(any(test, feature = "test-table-engine"))]
        let result = table::is_consistent(table);
        #[cfg(not(any(test, feature = "test-table-engine")))]
        let result = crate::db::btree::engine::is_consistent_with_cancel(table, &cancel);
        match result {
            Ok(consistent) => {
                if cancel() {
                    set_err("cancelled", GN_E_CANCELLED);
                    return GN_E_CANCELLED;
                }
                unsafe { *out_consistent = u8::from(consistent) };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Open a read-only ascending iterator over a raw-key table (§7.4 extension).
///
/// Long-key tables use [`gn_table_iter_open`]; this entry point exists for the
/// index backing tables (`key_type` `0x33`, `0x34`, `0x36`), whose node families
/// hold field bytes rather than `i64` keys. The returned handle is closed through
/// the ordinary [`gn_table_iter_close`], so callers keep a single close path.
#[no_mangle]
pub extern "C" fn gn_table_raw_iter_open(table: u64, out_cursor: *mut u64) -> i32 {
    ffi_body!({
        let out_cursor = match require_out(out_cursor) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe { *out_cursor = 0 };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::raw_iter_open(table) {
            Ok(handle) => {
                unsafe { *out_cursor = handle };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Open a read-only descending iterator over a raw-key table (§7.4 extension).
///
/// The backward twin of [`gn_table_raw_iter_open`]: the scan starts at the last leaf
/// and runs towards the first, so a descending index stream needs no buffering. The
/// handle closes through [`gn_table_iter_close`] like the ascending one, and
/// [`gn_table_raw_iter_next_page`] serves both directions.
#[no_mangle]
pub extern "C" fn gn_table_raw_iter_open_reverse(table: u64, out_cursor: *mut u64) -> i32 {
    ffi_body!({
        let out_cursor = match require_out(out_cursor) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe { *out_cursor = 0 };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        match table::raw_iter_open_reverse(table) {
            Ok(handle) => {
                unsafe { *out_cursor = handle };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Open a read-only iterator over a raw-key range (§7.4 extension).
///
/// `min_flags`/`max_flags` are `0` for "no bound on this side", `1` for an inclusive
/// bound and `2` for an exclusive one; `direction` is `0` for ascending and `1` for
/// descending. Bounds compare as unsigned bytes, the order the Java `BTree` search uses
/// for `Field.getBinaryData()`, so a caller can pass `IndexField` bytes verbatim. A
/// range no key satisfies opens an iterator whose first page is empty, not an error.
/// Variable-string keys (0x34, DA130) compare by decoded Java string order
/// instead (see `table::KeyOrder::var_pk`); their bound bytes are the full
/// stored encoding including the length prefix.
#[no_mangle]
pub extern "C" fn gn_table_raw_iter_open_range(
    table: u64,
    min: *const u8,
    min_len: i32,
    min_flags: u8,
    max: *const u8,
    max_len: i32,
    max_flags: u8,
    direction: u8,
    out_cursor: *mut u64,
) -> i32 {
    ffi_body!({
        let out_cursor = match require_out(out_cursor) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe { *out_cursor = 0 };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let lower = match bound_from(min, min_len, min_flags) {
            Ok(bound) => bound,
            Err(code) => return code,
        };
        let upper = match bound_from(max, max_len, max_flags) {
            Ok(bound) => bound,
            Err(code) => return code,
        };
        let reverse = match direction {
            0 => false,
            1 => true,
            _ => return illegal("unknown raw-key direction"),
        };
        match table::raw_iter_open_range(table, lower, upper, reverse) {
            Ok(handle) => {
                unsafe { *out_cursor = handle };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Decode one optional byte-key bound: `flags` `0` = absent, `1` = inclusive, `2` =
/// exclusive.
fn bound_from(bytes: *const u8, length: i32, flags: u8) -> Result<Option<KeyBound>, i32> {
    if flags == 0 {
        if length != 0 || !bytes.is_null() {
            return Err(illegal("bound flags say absent but bytes were passed"));
        }
        return Ok(None);
    }
    if flags > 2 {
        return Err(illegal("unknown raw-key bound flags"));
    }
    if length <= 0 {
        return Err(illegal("bound bytes missing"));
    }
    if bytes.is_null() {
        return Err(illegal("null bound bytes"));
    }
    // Safety: the caller passes `length` readable bytes for the duration of the call.
    let key = unsafe { std::slice::from_raw_parts(bytes, length as usize) }.to_vec();
    Ok(Some(KeyBound {
        key,
        inclusive: flags == 1,
    }))
}

/// Next page of a raw-key iterator: `[keyLen:u32be][key][bodyLen:i32be][body]`.
///
/// Keys are the node's own bytes (an index key is `value || primary key`; a
/// primary-key table's key is the key field) and bodies the record bytes, so
/// nothing is reinterpreted as a long key. `out_page_cap` is a byte budget and an
/// entry is never split: a page that cannot hold even one entry writes nothing,
/// reports the entry's size in `*out_bytes` and answers `GN_E_BUFFER_TOO_SMALL`,
/// so a retry with a larger page sees the same entry.
#[no_mangle]
pub extern "C" fn gn_table_raw_iter_next_page(
    cursor: u64,
    direction: u8,
    out_page: *mut u8,
    out_page_cap: i32,
    out_entries: *mut i32,
    out_bytes: *mut i32,
) -> i32 {
    ffi_body!({
        let out_entries = match require_out(out_entries) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe {
            *out_entries = 0;
            *out_bytes = 0;
        }
        let direction = match parse_direction(direction) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let reverse = match table::raw_iter_direction(cursor) {
            Ok(value) => value,
            Err(code) => return code,
        };
        if (direction == Direction::Reverse) != reverse {
            return illegal("page direction does not match the cursor's direction");
        }
        if out_page_cap < 0 {
            return illegal("negative page capacity");
        }
        if out_page.is_null() {
            return illegal("null page pointer");
        }
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let (rows, required) = match table::raw_iter_next_page(cursor, out_page_cap as usize) {
            Ok(page) => page,
            Err(code) => return code,
        };
        if let Some(required) = required {
            // Nothing was written and the row stays pending: report the retry size.
            unsafe {
                *out_bytes = required;
                *out_entries = 0;
            }
            set_err("page output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        let mut page: Vec<u8> = Vec::with_capacity(out_page_cap as usize);
        for (key, body) in &rows {
            page.extend_from_slice(&(key.len() as u32).to_be_bytes());
            page.extend_from_slice(key);
            page.extend_from_slice(&(body.len() as i32).to_be_bytes());
            page.extend_from_slice(body);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(page.as_ptr(), out_page, page.len());
            *out_entries = rows.len() as i32;
            *out_bytes = page.len() as i32;
        }
        GN_OK
    })
}

/// Mutations this table has seen through the kernel (`>= 0`), or a negative
/// code.
///
/// The Java side compares this with `Table.modCount` before serving a cached
/// page: a kernel write that the Java counter never saw has to invalidate the
/// page, and this is the only signal that can say so. Conservative by design
/// — a failed write counts, because the engine's own `view_epoch` already
/// treats a failed write as "may have touched a page".
#[no_mangle]
pub extern "C" fn gn_table_mod_count(table: u64, out: *mut i64) -> i32 {
    ffi_body!({ mod_count_impl(table, out) })
}

fn mod_count_impl(table: u64, out: *mut i64) -> i32 {
    let out = match require_out(out) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    match table::table_mod_count(table) {
        Ok(count) => {
            unsafe {
                *out = count as i64;
            }
            GN_OK
        }
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::super::ffi_bmgr::gn_bmgr_open;
    use super::*;
    use std::ffi::{c_void, CStr};

    use crate::db::ffi_bfile::GnMonitor;

    const GN_E_CLOSED: i32 = -3;
    const GN_E_CANCELLED: i32 = -6;
    const GN_E_BAD_HANDLE: i32 = -100;

    fn last_error() -> String {
        unsafe { CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    fn open_bmgr() -> u64 {
        let mut handle = 0u64;
        let rc = gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut handle);
        assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
        assert_ne!(handle, 0);
        handle
    }

    fn open_table(bm: u64, root: i32, field_types: &[u8]) -> u64 {
        let mut handle = 0u64;
        let rc = gn_table_open(
            bm,
            root,
            3,
            0,
            field_types.as_ptr(),
            field_types.len() as i32,
            &mut handle,
        );
        assert_eq!(rc, GN_OK, "table open failed: {}", last_error());
        assert_ne!(handle, 0);
        handle
    }

    fn put(table: u64, key: i64, body: &[u8]) -> (i32, i32, u8) {
        let mut root = -99i32;
        let mut inserted = 9u8;
        let rc = gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted,
        );
        (rc, root, inserted)
    }

    fn get(table: u64, key: i64, cap: usize) -> (i32, i32, u8, Vec<u8>) {
        let mut body = vec![0xAAu8; cap];
        let mut len = -5i32;
        let mut found = 9u8;
        let rc = gn_table_get(
            table,
            key,
            body.as_mut_ptr(),
            cap as i32,
            &mut len,
            &mut found,
        );
        (rc, len, found, body)
    }

    fn has(table: u64, key: i64) -> (i32, u8) {
        let mut found = 9u8;
        let rc = gn_table_has(table, key, &mut found);
        (rc, found)
    }

    fn delete(table: u64, key: i64) -> (i32, i32, u8) {
        let mut root = -99i32;
        let mut deleted = 9u8;
        let rc = gn_table_delete(table, key, &mut root, &mut deleted);
        (rc, root, deleted)
    }

    /// One `gn_table_iter_*` page as seen by the caller.
    struct PageView {
        rc: i32,
        bytes: i32,
        count: i32,
        has_more: u8,
        buffer: Vec<u8>,
        entries: Vec<(i64, Vec<u8>)>,
    }

    impl PageView {
        fn keys(&self) -> Vec<i64> {
            self.entries.iter().map(|(key, _)| *key).collect()
        }

        fn bodies(&self) -> Vec<&[u8]> {
            self.entries
                .iter()
                .map(|(_, body)| body.as_slice())
                .collect()
        }
    }

    fn decode_entries(bytes: &[u8], count: i32) -> Vec<(i64, Vec<u8>)> {
        let mut entries = Vec::new();
        let mut at = 0usize;
        for _ in 0..count {
            assert!(
                at + 12 <= bytes.len(),
                "truncated page entry header at {at} of {}",
                bytes.len()
            );
            let key = i64::from_be_bytes(bytes[at..at + 8].try_into().expect("key bytes"));
            let body_len =
                i32::from_be_bytes(bytes[at + 8..at + 12].try_into().expect("length bytes"));
            assert!(body_len >= 0, "negative body length in page");
            let body_len = body_len as usize;
            assert!(
                at + 12 + body_len <= bytes.len(),
                "truncated page entry body at {at} of {}",
                bytes.len()
            );
            entries.push((key, bytes[at + 12..at + 12 + body_len].to_vec()));
            at += 12 + body_len;
        }
        assert_eq!(at, bytes.len(), "page must be fully consumed");
        entries
    }

    fn page_from(rc: i32, buffer: Vec<u8>, bytes: i32, count: i32, has_more: u8) -> PageView {
        let entries = if rc == GN_OK && bytes > 0 {
            decode_entries(&buffer[..bytes as usize], count)
        } else {
            Vec::new()
        };
        assert_eq!(entries.len() as i32, if rc == GN_OK { count } else { 0 });
        PageView {
            rc,
            bytes,
            count,
            has_more,
            buffer,
            entries,
        }
    }

    fn iter_first_page(
        table: u64,
        min: i64,
        max: i64,
        start: i64,
        inclusive: u8,
        direction: u8,
        cap: usize,
    ) -> (u64, PageView) {
        let mut page = vec![0xAAu8; cap];
        let mut bytes = -5i32;
        let mut count = -5i32;
        let mut has_more = 9u8;
        let mut cursor = 0u64;
        let rc = gn_table_iter_open(
            table,
            min,
            max,
            start,
            inclusive,
            direction,
            page.as_mut_ptr(),
            cap as i32,
            &mut bytes,
            &mut count,
            &mut has_more,
            &mut cursor,
        );
        (cursor, page_from(rc, page, bytes, count, has_more))
    }

    fn iter_page(cursor: u64, direction: u8, cap: usize) -> PageView {
        let mut page = vec![0xAAu8; cap];
        let mut bytes = -5i32;
        let mut count = -5i32;
        let mut has_more = 9u8;
        let rc = gn_table_iter_next_page(
            cursor,
            direction,
            page.as_mut_ptr(),
            cap as i32,
            &mut bytes,
            &mut count,
            &mut has_more,
        );
        page_from(rc, page, bytes, count, has_more)
    }

    unsafe extern "C" fn cancel(_ctx: *mut c_void) -> i32 {
        1
    }

    unsafe extern "C" fn cancel_on_second_check(ctx: *mut c_void) -> i32 {
        let checks = &mut *(ctx as *mut std::cell::Cell<u32>);
        checks.set(checks.get() + 1);
        i32::from(checks.get() >= 2)
    }

    #[test]
    fn open_get_put_has_delete_roundtrip() {
        let bm = open_bmgr();
        // One variable-length column (STRING_TYPE) so any body length is legal.
        let table = open_table(bm, -1, &[4]);

        let (rc, len, found, _) = get(table, 5, 32);
        assert_eq!(rc, GN_OK);
        assert_eq!(len, 0, "a missing key reports length 0");
        assert_eq!(found, 0);
        assert_eq!(has(table, 5), (GN_OK, 0));

        let (rc, root, inserted) = put(table, 5, b"hello");
        assert_eq!(rc, GN_OK, "put failed: {}", last_error());
        assert_eq!(inserted, 1);
        assert_eq!(root, 7);

        let (rc, len, found, body) = get(table, 5, 32);
        assert_eq!(rc, GN_OK);
        assert_eq!((len, found), (5, 1));
        assert_eq!(&body[..5], b"hello");
        assert_eq!(has(table, 5), (GN_OK, 1));

        // Replacing an existing key is not an insert.
        let (rc, root, inserted) = put(table, 5, b"hi");
        assert_eq!(rc, GN_OK);
        assert_eq!(inserted, 0);
        assert_eq!(root, 7);
        let (_, len, _, body) = get(table, 5, 32);
        assert_eq!(len, 2);
        assert_eq!(&body[..2], b"hi");

        // Several keys coexist and every body round-trips byte for byte.
        assert_eq!(put(table, -3, b"neg").0, GN_OK);
        assert_eq!(put(table, i64::MAX, &[]).0, GN_OK);
        let binary: Vec<u8> = (0u8..=255).collect();
        assert_eq!(put(table, 42, &binary).0, GN_OK);
        let (_, _, _, body) = get(table, 42, 300);
        assert_eq!(&body[..binary.len()], binary.as_slice());
        let (_, len, found, _) = get(table, i64::MAX, 0);
        assert_eq!((len, found), (0, 1), "an empty body is found with length 0");

        let (rc, root, deleted) = delete(table, 5);
        assert_eq!(rc, GN_OK);
        assert_eq!(deleted, 1);
        assert_eq!(root, 7, "the table still holds other records");
        assert_eq!(has(table, 5), (GN_OK, 0));
        let (_, len, found, _) = get(table, 5, 32);
        assert_eq!((len, found), (0, 0));

        let (rc, root, deleted) = delete(table, 5);
        assert_eq!(rc, GN_OK);
        assert_eq!(deleted, 0, "deleting an absent key reports deleted=0");
        assert_eq!(root, 7);

        // A fixed-length schema rejects bodies of the wrong size.
        let fixed = open_table(bm, -1, &[3]);
        let (rc, _, _) = put(fixed, 1, &[0u8; 8]);
        assert_eq!(rc, GN_OK, "fixed-length put failed: {}", last_error());
        let (rc, _, _) = put(fixed, 2, &[0u8; 7]);
        assert_eq!(rc, GN_E_ILLEGAL_ARG);
        assert!(!last_error().is_empty());
        let (rc, _, _) = put(fixed, 3, &[0u8; 9]);
        assert_eq!(rc, GN_E_ILLEGAL_ARG);

        // Every stored byte is returned verbatim; a 256-byte body needs 256 bytes.
        let (rc, len, found, body) = get(table, 42, 256);
        assert_eq!(rc, GN_OK);
        assert_eq!((len, found), (256, 1));
        assert_eq!(&body[..256], binary.as_slice());

        assert_eq!(gn_table_close(table), GN_OK);
        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(gn_table_close(fixed), GN_OK);
        assert_eq!(gn_table_dispose(fixed), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn put_delete_return_root_and_flags() {
        let bm = open_bmgr();
        let table = open_table(bm, -1, &[]);

        // The test engine reports the fixed root id 7 while the table is non-empty
        // and -1 for an empty table.
        let (rc, root, inserted) = put(table, 1, &[]);
        assert_eq!(rc, GN_OK);
        assert_eq!((root, inserted), (7, 1));

        let (rc, root, inserted) = put(table, 1, &[]);
        assert_eq!(rc, GN_OK);
        assert_eq!((root, inserted), (7, 0), "same body, still not an insert");

        let (rc, root, deleted) = delete(table, 2);
        assert_eq!(rc, GN_OK);
        assert_eq!((root, deleted), (7, 0), "absent key leaves the root alone");

        let (rc, root, deleted) = delete(table, 1);
        assert_eq!(rc, GN_OK);
        assert_eq!((root, deleted), (-1, 1), "an emptied table has no root");

        // Re-opening an existing root id is accepted; the root is recomputed.
        let reopened = open_table(bm, 7, &[]);
        assert_eq!(put(reopened, 9, &[]).1, 7);
        assert_eq!(delete(reopened, 9).1, -1);

        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(gn_table_dispose(reopened), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn reopen_same_root_restores_rows_on_same_manager() {
        let bm = open_bmgr();
        let first = open_table(bm, -1, &[4]);
        assert_eq!(put(first, 10, b"ten").0, GN_OK);
        assert_eq!(put(first, 20, b"twenty").0, GN_OK);
        assert_eq!(put(first, 30, b"thirty").0, GN_OK);
        let (_, root, _) = put(first, 50, b"fifty");
        assert_eq!(root, 7);
        assert_eq!(gn_table_close(first), GN_OK);
        assert_eq!(gn_table_dispose(first), GN_OK);

        let second = open_table(bm, root, &[4]);
        assert_eq!(has(second, 10), (GN_OK, 1));
        assert_eq!(has(second, 20), (GN_OK, 1));
        assert_eq!(has(second, 30), (GN_OK, 1));
        assert_eq!(has(second, 50), (GN_OK, 1));
        let (_, len, found, body) = get(second, 10, 32);
        assert_eq!((len, found), (3, 1));
        assert_eq!(&body[..3], b"ten");

        assert_eq!(gn_table_dispose(second), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn buffer_too_small_reports_required_bytes() {
        let bm = open_bmgr();
        let table = open_table(bm, -1, &[4]);
        assert_eq!(put(table, 1, b"0123456789").0, GN_OK);

        // Too small: exact required length, no partial body written.
        let (rc, len, found, body) = get(table, 1, 4);
        assert_eq!(rc, GN_E_BUFFER_TOO_SMALL);
        assert_eq!(len, 10, "out_len carries the exact body length");
        assert_eq!(found, 1);
        assert_eq!(body, vec![0xAAu8; 4], "no partial body may be written");

        // Exact size succeeds.
        let (rc, len, found, body) = get(table, 1, 10);
        assert_eq!(rc, GN_OK);
        assert_eq!((len, found), (10, 1));
        assert_eq!(body, b"0123456789");

        // A NULL body pointer is a size probe, not a partial write.
        let mut len = -5i32;
        let mut found = 9u8;
        assert_eq!(
            gn_table_get(table, 1, std::ptr::null_mut(), 0, &mut len, &mut found),
            GN_E_BUFFER_TOO_SMALL
        );
        assert_eq!((len, found), (10, 1));

        // Zero-length bodies need no buffer at all.
        assert_eq!(put(table, 2, &[]).0, GN_OK);
        let mut len = -5i32;
        let mut found = 9u8;
        assert_eq!(
            gn_table_get(table, 2, std::ptr::null_mut(), 0, &mut len, &mut found),
            GN_OK
        );
        assert_eq!((len, found), (0, 1));

        // A missing key keeps its two-phase answer even with no buffer.
        let mut len = -5i32;
        let mut found = 9u8;
        assert_eq!(
            gn_table_get(table, 3, std::ptr::null_mut(), 0, &mut len, &mut found),
            GN_OK
        );
        assert_eq!((len, found), (0, 0));

        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn iterator_forward_reverse_and_bounds() {
        let bm = open_bmgr();
        let table = open_table(bm, -1, &[0]);
        for key in [10i64, 20, 30, 40, 50] {
            assert_eq!(put(table, key, &[key as u8]).0, GN_OK);
        }

        let (cursor, page) = iter_first_page(table, i64::MIN, i64::MAX, i64::MIN, 1, 0, 4096);
        assert_eq!(page.rc, GN_OK);
        assert_eq!(page.keys(), vec![10, 20, 30, 40, 50]);
        assert_eq!(page.count, 5);
        assert_eq!(page.has_more, 0);
        assert_eq!(page.bodies()[2], &[30u8]);
        assert_ne!(cursor, 0);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        // min/max are inclusive bounds.
        let (cursor, page) = iter_first_page(table, 20, 40, 20, 1, 0, 4096);
        assert_eq!(page.keys(), vec![20, 30, 40]);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        let (cursor, page) = iter_first_page(table, 25, 45, 25, 1, 0, 4096);
        assert_eq!(page.keys(), vec![30, 40]);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        let (cursor, page) = iter_first_page(table, 100, 200, 100, 1, 0, 4096);
        assert_eq!(page.rc, GN_OK, "an empty range is not an error");
        assert!(page.keys().is_empty());
        assert_eq!((page.bytes, page.count, page.has_more), (0, 0, 0));
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        let (cursor, page) = iter_first_page(table, 40, 20, 40, 1, 0, 4096);
        assert!(page.keys().is_empty(), "min above max yields an empty page");
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        // start_key with start_inclusive 1 (inclusive) and 0 (exclusive).
        let (cursor, page) = iter_first_page(table, 10, 50, 30, 1, 0, 4096);
        assert_eq!(page.keys(), vec![30, 40, 50]);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        let (cursor, page) = iter_first_page(table, 10, 50, 30, 0, 0, 4096);
        assert_eq!(
            page.keys(),
            vec![40, 50],
            "start_inclusive=0 skips the start key"
        );
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        // Reverse: the first page starts at start_key and walks down.
        let (cursor, page) = iter_first_page(table, i64::MIN, i64::MAX, i64::MAX, 1, 1, 4096);
        assert_eq!(page.keys(), vec![50, 40, 30, 20, 10]);
        assert_eq!(page.has_more, 0);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        let (cursor, page) = iter_first_page(table, 10, 50, 40, 1, 1, 4096);
        assert_eq!(page.keys(), vec![40, 30, 20, 10]);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        let (cursor, page) = iter_first_page(table, 10, 50, 40, 0, 1, 4096);
        assert_eq!(page.keys(), vec![30, 20, 10]);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        // Pages split on capacity and resume where they stopped.
        // One entry is 12 header bytes + 1 body byte = 13 bytes.
        let (cursor, page) = iter_first_page(table, 10, 50, 10, 1, 0, 26);
        assert_eq!(page.keys(), vec![10, 20]);
        assert_eq!((page.bytes, page.count, page.has_more), (26, 2, 1));
        let page = iter_page(cursor, 0, 26);
        assert_eq!(page.keys(), vec![30, 40]);
        assert_eq!(page.has_more, 1);
        let page = iter_page(cursor, 0, 4096);
        assert_eq!(page.keys(), vec![50]);
        assert_eq!(page.has_more, 0);
        let page = iter_page(cursor, 0, 4096);
        assert_eq!((page.rc, page.count, page.has_more), (GN_OK, 0, 0));
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        // Switching direction resumes strictly beyond the last returned key.
        let (cursor, page) = iter_first_page(table, 10, 50, 10, 1, 0, 39);
        assert_eq!(page.keys(), vec![10, 20, 30]);
        let page = iter_page(cursor, 1, 4096);
        assert_eq!(page.keys(), vec![20, 10]);
        assert_eq!(page.has_more, 0);
        let page = iter_page(cursor, 1, 4096);
        assert_eq!((page.rc, page.count), (GN_OK, 0));
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        // An illegal direction is rejected.
        let (_, page) = iter_first_page(table, i64::MIN, i64::MAX, i64::MIN, 1, 2, 4096);
        assert_eq!(page.rc, GN_E_ILLEGAL_ARG);
        assert!(!last_error().is_empty());

        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn iterator_page_too_small_retries_without_position_change() {
        let bm = open_bmgr();
        let table = open_table(bm, -1, &[4]);
        for key in [1i64, 2, 3] {
            assert_eq!(put(table, key, &[7u8; 10]).0, GN_OK);
        }
        // One entry is 12 + 10 = 22 bytes.

        let (cursor, page) = iter_first_page(table, i64::MIN, i64::MAX, i64::MIN, 1, 0, 30);
        assert_eq!(page.rc, GN_OK);
        assert_eq!(page.keys(), vec![1]);
        assert_eq!(page.has_more, 1);

        // A NULL page with capacity 0 is the documented probe: no write, the
        // required size of the next entry, and no position change.
        let mut bytes = -1i32;
        let mut count = -1i32;
        let mut has_more = 9u8;
        assert_eq!(
            gn_table_iter_next_page(
                cursor,
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes,
                &mut count,
                &mut has_more
            ),
            GN_E_BUFFER_TOO_SMALL
        );
        assert_eq!((bytes, count, has_more), (22, 0, 1));

        // The next entry does not fit: exact required bytes, nothing written,
        // and the cursor must not move.
        let page = iter_page(cursor, 0, 21);
        assert_eq!(page.rc, GN_E_BUFFER_TOO_SMALL);
        assert_eq!(page.bytes, 22, "out_bytes is the required entry size");
        assert_eq!(page.count, 0);
        assert_eq!(page.has_more, 1);
        assert_eq!(
            page.buffer,
            vec![0xAAu8; 21],
            "no partial page may be written"
        );

        let page = iter_page(cursor, 0, 21);
        assert_eq!(page.rc, GN_E_BUFFER_TOO_SMALL);
        assert_eq!(page.bytes, 22);

        // Retrying with enough room yields the same entry, not the one after it.
        let page = iter_page(cursor, 0, 22);
        assert_eq!(page.rc, GN_OK);
        assert_eq!(page.keys(), vec![2]);
        assert_eq!((page.bytes, page.count, page.has_more), (22, 1, 1));

        let page = iter_page(cursor, 0, 4096);
        assert_eq!(page.keys(), vec![3]);
        assert_eq!(page.has_more, 0);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        // A single record larger than the page is reported, never truncated.
        let big = open_table(bm, -1, &[4]);
        assert_eq!(put(big, 1, &[0x5Au8; 100]).0, GN_OK);
        let (cursor, page) = iter_first_page(big, i64::MIN, i64::MAX, i64::MIN, 1, 0, 50);
        assert_eq!(page.rc, GN_E_BUFFER_TOO_SMALL);
        assert_eq!(page.bytes, 112, "12 header bytes plus a 100 byte body");
        assert_eq!(page.count, 0);
        assert_ne!(cursor, 0, "the cursor survives so the caller can retry");
        let page = iter_page(cursor, 0, 112);
        assert_eq!(page.rc, GN_OK);
        assert_eq!(page.keys(), vec![1]);
        assert_eq!(page.bodies()[0], &[0x5Au8; 100][..]);
        assert_eq!(page.has_more, 0);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);

        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(gn_table_dispose(big), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn statistics_and_consistency() {
        let bm = open_bmgr();
        let table = open_table(bm, -1, &[4]);

        let mut stats = GnTableStatistics {
            buffer_count: -1,
            size: -1,
            interior_node_count: -1,
            record_node_count: -1,
            chained_buffer_count: -1,
        };
        assert_eq!(gn_table_get_statistics(table, &mut stats), GN_OK);
        assert_eq!(
            (
                stats.buffer_count,
                stats.size,
                stats.interior_node_count,
                stats.record_node_count,
                stats.chained_buffer_count
            ),
            (0, 0, 0, 0, 0),
            "an empty table has no node and no bytes"
        );

        assert_eq!(put(table, 1, b"abc").0, GN_OK);
        assert_eq!(put(table, 2, b"def").0, GN_OK);
        assert_eq!(gn_table_get_statistics(table, &mut stats), GN_OK);
        assert_eq!(stats.buffer_count, 1, "the flat engine has one record node");
        assert_eq!(stats.record_node_count, 1);
        assert_eq!(stats.interior_node_count, 0);
        assert_eq!(stats.chained_buffer_count, 0);
        assert_eq!(stats.size, 2 * (12 + 3), "key + length header + body");
        assert_eq!(
            gn_table_get_statistics(table, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );

        let mut consistent = 9u8;
        assert_eq!(
            gn_table_is_consistent(table, std::ptr::null(), &mut consistent),
            GN_OK
        );
        assert_eq!(consistent, 1);

        // A cancelled monitor reports GN_E_CANCELLED and writes no verdict.
        let monitor = GnMonitor {
            is_cancelled: Some(cancel),
            ctx: std::ptr::null_mut(),
        };
        let mut consistent = 9u8;
        assert_eq!(
            gn_table_is_consistent(table, &monitor, &mut consistent),
            GN_E_CANCELLED
        );
        assert_eq!(consistent, 9);

        let checks = std::cell::Cell::new(0u32);
        let monitor = GnMonitor {
            is_cancelled: Some(cancel_on_second_check),
            ctx: std::ptr::addr_of!(checks).cast_mut().cast(),
        };
        let mut consistent = 9u8;
        assert_eq!(
            gn_table_is_consistent(table, &monitor, &mut consistent),
            GN_E_CANCELLED
        );
        assert_eq!(checks.get(), 2);
        assert_eq!(consistent, 9, "mid-check cancellation writes no verdict");

        assert_eq!(
            gn_table_is_consistent(table, std::ptr::null(), std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );

        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    /// `gn_table_get_shape` is the row-level invalidation signal: the five
    /// counters agree with `gn_table_get_statistics`, and `record_count` moves
    /// with inserts and deletes (`LS-4` 缺口②, contract §10.1 item 4).
    #[test]
    fn shape_reports_row_count_next_to_node_statistics() {
        let bm = open_bmgr();
        let table = open_table(bm, -1, &[4]);

        let mut shape = GnTableShape {
            buffer_count: -1,
            size: -1,
            interior_node_count: -1,
            record_node_count: -1,
            chained_buffer_count: -1,
            record_count: -1,
        };
        assert_eq!(gn_table_get_shape(table, &mut shape), GN_OK);
        assert_eq!(shape.record_count, 0, "an empty table has no rows");

        assert_eq!(put(table, 1, b"abc").0, GN_OK);
        assert_eq!(put(table, 2, b"def").0, GN_OK);
        assert_eq!(gn_table_get_shape(table, &mut shape), GN_OK);
        assert_eq!(shape.record_count, 2);

        let mut stats = GnTableStatistics::default();
        assert_eq!(gn_table_get_statistics(table, &mut stats), GN_OK);
        assert_eq!(
            (
                shape.buffer_count,
                shape.size,
                shape.interior_node_count,
                shape.record_node_count,
                shape.chained_buffer_count
            ),
            (
                stats.buffer_count,
                stats.size,
                stats.interior_node_count,
                stats.record_node_count,
                stats.chained_buffer_count
            ),
            "the counters are the same answer as gn_table_get_statistics"
        );

        let mut root = 0i32;
        let mut deleted = 0u8;
        assert_eq!(gn_table_delete(table, 1, &mut root, &mut deleted), GN_OK);
        assert_eq!(deleted, 1);
        assert_eq!(gn_table_get_shape(table, &mut shape), GN_OK);
        assert_eq!(shape.record_count, 1, "a delete lowers the row count");

        assert_eq!(
            gn_table_get_shape(table, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_table_get_shape(u64::MAX, &mut shape),
            GN_E_BAD_HANDLE,
            "an unknown handle is an ABI error, not a zero-row answer"
        );

        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn close_dispose_and_bad_handle() {
        let bm = open_bmgr();
        let table = open_table(bm, -1, &[4]);
        assert_eq!(put(table, 1, b"x").0, GN_OK);
        let (cursor, page) = iter_first_page(table, i64::MIN, i64::MAX, i64::MIN, 1, 0, 4096);
        assert_eq!(page.rc, GN_OK);

        // close is idempotent, and afterwards every table call reports GN_E_CLOSED.
        assert_eq!(gn_table_close(table), GN_OK);
        assert_eq!(gn_table_close(table), GN_OK, "close must be idempotent");
        assert_eq!(get(table, 1, 8).0, GN_E_CLOSED);
        assert_eq!(has(table, 1).0, GN_E_CLOSED);
        assert_eq!(put(table, 2, b"y").0, GN_E_CLOSED);
        assert_eq!(delete(table, 1).0, GN_E_CLOSED);
        let (_, page) = iter_first_page(table, i64::MIN, i64::MAX, i64::MIN, 1, 0, 8);
        assert_eq!(page.rc, GN_E_CLOSED);
        assert_eq!(
            gn_table_get_statistics(table, &mut GnTableStatistics::default()),
            GN_E_CLOSED
        );
        // Closing the table closed its cursor too.
        assert_eq!(iter_page(cursor, 0, 4096).rc, GN_E_CLOSED);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        assert_eq!(iter_page(cursor, 0, 4096).rc, GN_E_BAD_HANDLE);

        // dispose releases the handle; repeating it is harmless.
        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(gn_table_dispose(table), GN_OK);
        assert_eq!(get(table, 1, 8).0, GN_E_BAD_HANDLE);
        assert_eq!(gn_table_close(table), GN_E_BAD_HANDLE);

        // Handles that were never issued are rejected, including a stale generation.
        assert_eq!(get(0, 1, 8).0, GN_E_BAD_HANDLE);
        assert_eq!(get(u64::MAX, 1, 8).0, GN_E_BAD_HANDLE);
        assert_eq!(gn_table_iter_close(0), GN_E_BAD_HANDLE);
        assert_eq!(iter_page(u64::MAX, 0, 8).rc, GN_E_BAD_HANDLE);

        // Argument validation.
        let mut handle = 77u64;
        assert_eq!(
            gn_table_open(bm, -1, 3, 0, std::ptr::null(), 1, &mut handle),
            GN_E_ILLEGAL_ARG,
            "a NULL field_types array is rejected"
        );
        assert_eq!(handle, 0, "a failed open clears out_table");
        assert_eq!(
            gn_table_open(bm, -1, 3, 0, std::ptr::null(), -1, &mut handle),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_table_open(bm, -1, 2, 0, std::ptr::null(), 0, &mut handle),
            GN_E_ILLEGAL_ARG,
            "only long keys are supported"
        );
        let unsupported = [9u8];
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                0,
                unsupported.as_ptr(),
                unsupported.len() as i32,
                &mut handle
            ),
            GN_E_ILLEGAL_ARG
        );
        let out_of_range_sparse = [4u8, 0xFF, 0x01, 0x05];
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                0,
                out_of_range_sparse.as_ptr(),
                out_of_range_sparse.len() as i32,
                &mut handle
            ),
            GN_E_ILLEGAL_ARG,
            "a sparse column index past the last field is rejected"
        );
        let duplicate_sparse = [4u8, 4, 0xFF, 0x01, 0x00, 0x00];
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                0,
                duplicate_sparse.as_ptr(),
                duplicate_sparse.len() as i32,
                &mut handle
            ),
            GN_E_ILLEGAL_ARG,
            "duplicate sparse columns are rejected"
        );
        assert_eq!(
            gn_table_open(bm, -1, 3, 0, std::ptr::null(), 0, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_table_open(0, -1, 3, 0, std::ptr::null(), 0, &mut handle),
            GN_E_BAD_HANDLE,
            "the buffer manager handle must be live"
        );
        assert_eq!(
            gn_table_open(bm, -1, 3, 0, std::ptr::null(), 0, &mut handle),
            GN_OK,
            "a sparse-free variable-length schema opens: {}",
            last_error()
        );
        let sparse = open_table(bm, -1, &[4, 4, 0xFF, 0x01, 0x00, 0x01]);
        assert_eq!(put(sparse, 1, b"sparse").0, GN_OK);

        // A NULL mandatory out pointer is an argument error, not a panic.
        assert_eq!(
            gn_table_get(
                table,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut 9u8
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_table_put(handle, 1, b"z".as_ptr(), 1, std::ptr::null_mut(), &mut 9u8),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_table_iter_next_page(
                u64::MAX,
                0,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut 0i32,
                &mut 0u8
            ),
            GN_E_ILLEGAL_ARG
        );

        assert_eq!(gn_table_dispose(handle), GN_OK);
        assert_eq!(gn_table_dispose(sparse), GN_OK);
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
    }

    #[test]
    fn persistent_engine_is_linked_by_default() {
        // The integration test proves the default export; call the persistent
        // implementation directly here as well because unit tests select the
        // memory engine for the rest of this ABI contract suite.
        use crate::db::btree::engine as persistent;

        assert_eq!(persistent::ensure_linked(), Ok(()));
        let bm = open_bmgr();
        let table = persistent::open_table(bm, -1, 7, &[4], None).expect("open empty table");
        assert_ne!(table, 0);
        assert_eq!(persistent::get_body(table, 1), Ok(None));
        assert_eq!(persistent::has_key(table, 1), Ok(false));
        // Rootless delete is "not found", not an internal error (see
        // `empty_variable_delete_reports_not_found`).
        assert_eq!(persistent::delete_key(table, 1), Ok((-1, false)));
        let cursor = persistent::open_cursor(
            table,
            Bounds {
                min_key: i64::MIN,
                max_key: i64::MAX,
                start_key: 0,
                start_inclusive: true,
            },
        )
        .expect("open empty-table cursor");
        let page = persistent::next_page(cursor, Direction::Forward, 16).unwrap();
        assert_eq!(
            (page.bytes.len(), page.count, page.has_more),
            (0usize, 0i32, false)
        );
        assert_eq!(persistent::close_cursor(cursor), Ok(()));
        assert!(matches!(
            persistent::next_page(cursor, Direction::Forward, 16),
            Err(code) if code == GN_E_BAD_HANDLE
        ));
        assert!(matches!(
            persistent::next_page(u64::MAX, Direction::Forward, 16),
            Err(code) if code == GN_E_BAD_HANDLE
        ));
        assert_eq!(persistent::close_cursor(u64::MAX), Err(GN_E_BAD_HANDLE));
        let stats = persistent::statistics(table).expect("empty-table statistics");
        assert_eq!(
            (
                stats.buffer_count,
                stats.size,
                stats.interior_node_count,
                stats.record_node_count,
                stats.chained_buffer_count,
            ),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(persistent::is_consistent(table), Ok(true));

        assert_eq!(super::super::ffi_bmgr::gn_bmgr_close(bm), GN_OK);
        assert!(matches!(
            persistent::get_body(table, 1),
            Err(code) if code == GN_E_BAD_HANDLE || code == GN_E_CLOSED
        ));
        assert_eq!(super::super::ffi_bmgr::gn_bmgr_dispose(bm), GN_OK);
        assert!(matches!(
            persistent::put_body(table, 1, b"x"),
            Err(code) if code == GN_E_BAD_HANDLE || code == GN_E_CLOSED
        ));
        // Closing a table is tolerant of a manager that was closed or disposed
        // first (DBHandle resets table storage after BufferMgr replaces the
        // source file); the handle remains usable for dispose_table.
        assert_eq!(persistent::close_table(table), Ok(()));
        assert_eq!(persistent::dispose_table(table), Ok(()));
    }
}
