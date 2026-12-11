//! `gn_code_*` C ABI — read-only LS-2 `code` projections (M1).
//!
//! The five code tables are read through the existing `gn_table_*` handles.
//! Bodies are decoded in Rust from the same flat `DBRecord.write` byte string,
//! so Java never builds a `DBRecord` for a projection read. Cursor handles are
//! family `0x03` (DA89); table handles remain the existing `gn_table_*` values.

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GnCodeInst {
    pub key: i64,
    pub proto_id: i32,
    pub flags: u8,
    pub found: u8,
    pub pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GnCodeData {
    pub key: i64,
    pub datatype_id: i64,
    pub found: u8,
    pub pad: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GnCodeComment {
    pub key: i64,
    pub found: i32,
    pub eol_off: i32,
    pub eol_len: i32,
    pub pre_off: i32,
    pub pre_len: i32,
    pub post_off: i32,
    pub post_len: i32,
    pub plate_off: i32,
    pub plate_len: i32,
    pub repeat_off: i32,
    pub repeat_len: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GnCodeProto {
    pub proto_id: i64,
    pub address: i64,
    pub bytes_off: i32,
    pub bytes_len: i32,
    pub in_delay_slot: u8,
    pub found: u8,
    pub pad: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GnCodeContext {
    pub key: i64,
    pub off: i32,
    pub len: i32,
    pub found: i32,
}

/// LS-2 code-M3: five `(offset, len)` pairs of a decoded `Comments` body.
/// `len == -1` means a null column; offsets are relative to the body start.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnCodeCommentFields {
    pub eol_off: i32,
    pub eol_len: i32,
    pub pre_off: i32,
    pub pre_len: i32,
    pub post_off: i32,
    pub post_len: i32,
    pub plate_off: i32,
    pub plate_len: i32,
    pub repeat_off: i32,
    pub repeat_len: i32,
}

use std::panic::{catch_unwind, AssertUnwindSafe};

/// LS-2 code-M3-4: decoded `Prototypes` body; `bytes_len == -1` is a null blob.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnCodeProtoFields {
    pub bytes_off: i32,
    pub bytes_len: i32,
    pub address: i64,
    pub in_delay_slot: u8,
    pub pad: [u8; 7],
}

/// LS-2b M2: decoded `Comment History` body; a blob `len == -1` is null.
/// repr(C) layout (48 B): address@0, comment_type@8, pos1@12, pos2@16,
/// data pair@20/24, user pair@28/32, pad@36..39, date@40 (8-aligned).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnCodeHistoryFields {
    pub address: i64,
    pub comment_type: u8,
    pub pad: [u8; 3],
    pub pos1: i32,
    pub pos2: i32,
    pub data_off: i32,
    pub data_len: i32,
    pub user_off: i32,
    pub user_len: i32,
    pub date: i64,
}

/// LS-2 code-M3-4: decoded `ContextTable` body; `len == -1` is null.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnCodeContextFields {
    pub off: i32,
    pub len: i32,
    pub pad: i32,
}

use super::code;
use super::ffi_mem;
use super::table::{self, Bounds, Direction};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

const GN_E_FAILURE: i32 = -1;
const GN_E_BUFFER_TOO_SMALL: i32 = -9;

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

fn malformed(table_name: &str, key: i64, what: &'static str) -> i32 {
    set_err(
        &format!("code {table_name} key {key}: malformed body ({what})"),
        GN_E_FAILURE,
    );
    GN_E_FAILURE
}

fn malformed_at(table_name: &str, key: i64, error: code::ProjectError) -> i32 {
    match error {
        code::ProjectError::Malformed(what) => malformed(table_name, key, what),
    }
}

fn require_out<T>(pointer: *mut T) -> Result<*mut T, i32> {
    if pointer.is_null() {
        Err(illegal("null out pointer"))
    } else {
        Ok(pointer)
    }
}

fn parse_direction(direction: u8) -> Result<Direction, i32> {
    match direction {
        0 => Ok(Direction::Forward),
        1 => Ok(Direction::Reverse),
        _ => Err(illegal("direction must be 0 (forward) or 1 (reverse)")),
    }
}

fn empty_inst(key: i64) -> GnCodeInst {
    GnCodeInst {
        key,
        proto_id: 0,
        flags: 0,
        found: 0,
        pad: [0; 2],
    }
}

fn empty_data(key: i64) -> GnCodeData {
    GnCodeData {
        key,
        datatype_id: 0,
        found: 0,
        pad: [0; 7],
    }
}

fn empty_comment(key: i64) -> GnCodeComment {
    GnCodeComment {
        key,
        found: 0,
        eol_off: 0,
        eol_len: 0,
        pre_off: 0,
        pre_len: 0,
        post_off: 0,
        post_len: 0,
        plate_off: 0,
        plate_len: 0,
        repeat_off: 0,
        repeat_len: 0,
    }
}

fn empty_proto(key: i64) -> GnCodeProto {
    GnCodeProto {
        proto_id: key,
        address: 0,
        bytes_off: 0,
        bytes_len: 0,
        in_delay_slot: 0,
        found: 0,
        pad: [0; 4],
    }
}

fn empty_context(key: i64) -> GnCodeContext {
    GnCodeContext {
        key,
        off: 0,
        len: 0,
        found: 0,
    }
}

/// One positioned read, at most one record, no cursor slot.
fn read_one(
    table: u64,
    min: i64,
    max: i64,
    start: i64,
    inclusive: u8,
    direction: u8,
) -> Result<Option<(i64, Vec<u8>)>, i32> {
    if inclusive > 1 {
        return Err(illegal("inclusive must be 0 or 1"));
    }
    let dir = parse_direction(direction)?;
    if let Err(code) = table::ensure_linked() {
        return Err(code);
    }
    let bounds = Bounds {
        min_key: min,
        max_key: max,
        start_key: start,
        start_inclusive: inclusive != 0,
    };
    let page = table::read_at(table, bounds, dir, 64 * 1024, 1)?;
    let entries = code::decode_page_entries(&page.bytes, page.count)
        .map_err(|error| malformed_at("projection", start, error))?;
    Ok(entries.into_iter().next().map(|e| (e.key, e.body.to_vec())))
}

fn blob_total(blobs: &[Option<&[u8]>]) -> usize {
    blobs.iter().flatten().map(|b| b.len()).sum()
}

/// Copy one optional blob into `dst`; returns `(off, len)`, null -> `(0, -1)`.
fn put_blob(
    dst: &mut [u8],
    at: &mut usize,
    src: Option<&[u8]>,
) -> Result<(i32, i32), i32> {
    match src {
        None => Ok((0, -1)),
        Some(bytes) => {
            if *at + bytes.len() > dst.len() {
                return Err(GN_E_BUFFER_TOO_SMALL);
            }
            let off = *at as i32;
            dst[*at..*at + bytes.len()].copy_from_slice(bytes);
            *at += bytes.len();
            Ok((off, bytes.len() as i32))
        }
    }
}

fn out_slice<'a>(out: *mut u8, cap: i32) -> Result<&'a mut [u8], i32> {
    if cap < 0 {
        return Err(illegal("negative byte capacity"));
    }
    if out.is_null() && cap > 0 {
        return Err(illegal("null byte buffer"));
    }
    if cap == 0 {
        return Ok(&mut []);
    }
    Ok(unsafe { std::slice::from_raw_parts_mut(out, cap as usize) })
}

#[no_mangle]
pub extern "C" fn gn_code_inst_get(table: u64, key: i64, out: *mut GnCodeInst) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out = empty_inst(key) };
        match table::get_body(table, key) {
            Ok(None) => GN_OK,
            Ok(Some(body)) => match code::decode_instruction(&body) {
                Ok((proto_id, flags)) => {
                    unsafe {
                        *out = GnCodeInst {
                            key,
                            proto_id,
                            flags,
                            found: 1,
                            pad: [0; 2],
                        }
                    };
                    GN_OK
                }
                Err(error) => malformed_at("Instructions", key, error),
            },
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_code_inst_boundary(
    table: u64,
    min: i64,
    max: i64,
    start: i64,
    inclusive: u8,
    direction: u8,
    out: *mut GnCodeInst,
) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe { *out = empty_inst(start) };
        match read_one(table, min, max, start, inclusive, direction) {
            Ok(None) => GN_OK,
            Ok(Some((key, body))) => match code::decode_instruction(&body) {
                Ok((proto_id, flags)) => {
                    unsafe {
                        *out = GnCodeInst {
                            key,
                            proto_id,
                            flags,
                            found: 1,
                            pad: [0; 2],
                        }
                    };
                    GN_OK
                }
                Err(error) => malformed_at("Instructions", key, error),
            },
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_code_data_get(table: u64, key: i64, out: *mut GnCodeData) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        unsafe { *out = empty_data(key) };
        match table::get_body(table, key) {
            Ok(None) => GN_OK,
            Ok(Some(body)) => match code::decode_data(&body) {
                Ok(datatype_id) => {
                    unsafe {
                        *out = GnCodeData {
                            key,
                            datatype_id,
                            found: 1,
                            pad: [0; 7],
                        }
                    };
                    GN_OK
                }
                Err(error) => malformed_at("Data", key, error),
            },
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_code_data_boundary(
    table: u64,
    min: i64,
    max: i64,
    start: i64,
    inclusive: u8,
    direction: u8,
    out: *mut GnCodeData,
) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        unsafe { *out = empty_data(start) };
        match read_one(table, min, max, start, inclusive, direction) {
            Ok(None) => GN_OK,
            Ok(Some((key, body))) => match code::decode_data(&body) {
                Ok(datatype_id) => {
                    unsafe {
                        *out = GnCodeData {
                            key,
                            datatype_id,
                            found: 1,
                            pad: [0; 7],
                        }
                    };
                    GN_OK
                }
                Err(error) => malformed_at("Data", key, error),
            },
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_code_comment_get(
    table: u64,
    key: i64,
    out: *mut GnCodeComment,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_used: *mut i32,
    out_required: *mut i32,
) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_required = match require_out(out_required) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let dst = match out_slice(out_bytes, out_bytes_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        unsafe {
            *out = empty_comment(key);
            *out_used = 0;
            *out_required = 0;
        }
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let body = match table::get_body(table, key) {
            Ok(Some(body)) => body,
            Ok(None) => return GN_OK,
            Err(code) => return code,
        };
        let fields = match code::decode_comment(&body) {
            Ok(fields) => fields,
            Err(error) => return malformed_at("Comments", key, error),
        };
        let total = blob_total(&[
            fields.eol,
            fields.pre,
            fields.post,
            fields.plate,
            fields.repeatable,
        ]);
        unsafe { *out_required = total as i32 };
        if total > dst.len() {
            set_err("code Comments: output byte buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        let mut at = 0usize;
        let (eol_off, eol_len) = match put_blob(dst, &mut at, fields.eol) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (pre_off, pre_len) = match put_blob(dst, &mut at, fields.pre) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (post_off, post_len) = match put_blob(dst, &mut at, fields.post) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (plate_off, plate_len) = match put_blob(dst, &mut at, fields.plate) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (repeat_off, repeat_len) = match put_blob(dst, &mut at, fields.repeatable) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnCodeComment {
                key,
                found: 1,
                eol_off,
                eol_len,
                pre_off,
                pre_len,
                post_off,
                post_len,
                plate_off,
                plate_len,
                repeat_off,
                repeat_len,
            };
            *out_used = at as i32;
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_proto_get(
    table: u64,
    proto_id: i64,
    out: *mut GnCodeProto,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_used: *mut i32,
    out_required: *mut i32,
) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_required = match require_out(out_required) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let dst = match out_slice(out_bytes, out_bytes_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        unsafe {
            *out = empty_proto(proto_id);
            *out_used = 0;
            *out_required = 0;
        }
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let body = match table::get_body(table, proto_id) {
            Ok(Some(body)) => body,
            Ok(None) => return GN_OK,
            Err(code) => return code,
        };
        let (bytes, address, in_delay_slot) = match code::decode_prototype(&body) {
            Ok(value) => value,
            Err(error) => return malformed_at("Prototypes", proto_id, error),
        };
        let total = blob_total(&[bytes]);
        unsafe { *out_required = total as i32 };
        if total > dst.len() {
            set_err("code Prototypes: output byte buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        let mut at = 0usize;
        let (bytes_off, bytes_len) = match put_blob(dst, &mut at, bytes) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnCodeProto {
                proto_id,
                address,
                bytes_off,
                bytes_len,
                in_delay_slot: u8::from(in_delay_slot),
                found: 1,
                pad: [0; 4],
            };
            *out_used = at as i32;
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_context_get(
    table: u64,
    key: i64,
    out: *mut GnCodeContext,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_used: *mut i32,
    out_required: *mut i32,
) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_required = match require_out(out_required) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let dst = match out_slice(out_bytes, out_bytes_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        unsafe {
            *out = empty_context(key);
            *out_used = 0;
            *out_required = 0;
        }
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let body = match table::get_body(table, key) {
            Ok(Some(body)) => body,
            Ok(None) => return GN_OK,
            Err(code) => return code,
        };
        let text = match code::decode_context(&body) {
            Ok(text) => text,
            Err(error) => return malformed_at("ContextTable", key, error),
        };
        let total = blob_total(&[text]);
        unsafe { *out_required = total as i32 };
        if total > dst.len() {
            set_err("code ContextTable: output byte buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        let mut at = 0usize;
        let (off, len) = match put_blob(dst, &mut at, text) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnCodeContext {
                key,
                off,
                len,
                found: 1,
            };
            *out_used = at as i32;
        }
        GN_OK
    })
}

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard};

const GN_E_BAD_HANDLE: i32 = -100;
const CODE_FAMILY: u64 = 0x03;

struct ProjCursor {
    table: u64,
    ranges: Vec<(i64, i64)>,
    next_range: usize,
    engine: Option<u64>,
    pending: VecDeque<(i64, Vec<u8>)>,
    done: bool,
}

static CURSORS: LazyLock<Mutex<HashMap<u64, ProjCursor>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_CURSOR: AtomicU64 = AtomicU64::new(1);

fn cursor_lock() -> MutexGuard<'static, HashMap<u64, ProjCursor>> {
    CURSORS.lock().unwrap_or_else(|error| error.into_inner())
}

fn is_code_cursor(handle: u64) -> bool {
    handle != 0 && (handle >> 56) == CODE_FAMILY
}

fn cursor_id() -> u64 {
    let slot = NEXT_CURSOR.fetch_add(1, Ordering::Relaxed) & 0x00FF_FFFF;
    (CODE_FAMILY << 56) | (slot << 32) | 1
}

fn bad_handle() -> i32 {
    set_err("bad code cursor handle", GN_E_BAD_HANDLE);
    GN_E_BAD_HANDLE
}

fn open_code_cursor(
    table: u64,
    ranges: *const i64,
    range_count: i32,
    out_cursor: *mut u64,
) -> i32 {
    let out_cursor = match require_out(out_cursor) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    if range_count < 0 {
        return illegal("negative range count");
    }
    if ranges.is_null() && range_count > 0 {
        return illegal("null ranges");
    }
    if let Err(code) = table::ensure_linked() {
        return code;
    }
    // Validate the table handle without creating an engine cursor.
    if let Err(code) = table::get_body(table, 0) {
        return code;
    }
    let mut pairs = Vec::with_capacity(range_count as usize);
    for i in 0..range_count as usize {
        let min = unsafe { *ranges.add(2 * i) };
        let max = unsafe { *ranges.add(2 * i + 1) };
        if min <= max {
            pairs.push((min, max));
        }
    }
    let done = pairs.is_empty();
    let handle = cursor_id();
    cursor_lock().insert(
        handle,
        ProjCursor {
            table,
            ranges: pairs,
            next_range: 0,
            engine: None,
            pending: VecDeque::new(),
            done,
        },
    );
    unsafe { *out_cursor = handle };
    GN_OK
}

/// Shared page fill: `out_count` is the maximum record count on entry and the
/// actual count on success. `-9` reports the required entry bytes and does not
/// advance the cursor.
fn cursor_page(
    cursor: u64,
    out: *mut u8,
    out_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    if !is_code_cursor(cursor) {
        return bad_handle();
    }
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
    let dst = match out_slice(out, out_cap) {
        Ok(slice) => slice,
        Err(code) => return code,
    };
    let max_records = unsafe { *out_count };
    if max_records <= 0 {
        return illegal("out_count must be positive");
    }
    unsafe {
        *out_bytes = 0;
        *out_count = 0;
        *out_has_more = 0;
    }

    let mut cursors = cursor_lock();
    let c = match cursors.get_mut(&cursor) {
        Some(cursor) => cursor,
        None => return bad_handle(),
    };

    while c.pending.is_empty() && !c.done {
        if c.engine.is_none() {
            if c.next_range >= c.ranges.len() {
                c.done = true;
                break;
            }
            let (min, max) = c.ranges[c.next_range];
            let bounds = Bounds {
                min_key: min,
                max_key: max,
                start_key: min,
                start_inclusive: true,
            };
            match table::open_cursor(c.table, bounds) {
                Ok(engine) => c.engine = Some(engine),
                Err(code) => {
                    c.done = true;
                    return code;
                }
            }
        }
        let engine = c.engine.unwrap();
        let want = max_records as usize;
        let mut raw_cap = 64 * 1024usize;
        let page = loop {
            match table::next_page_limited(engine, Direction::Forward, raw_cap, want) {
                Ok(page) => match page.required {
                    Some(required) => {
                        let next_cap = (required.max(1) as usize)
                            .max(raw_cap.saturating_mul(2));
                        if next_cap <= raw_cap {
                            break Err(GN_E_BUFFER_TOO_SMALL);
                        }
                        raw_cap = next_cap;
                    }
                    None => break Ok(page),
                },
                Err(code) => break Err(code),
            }
        };
        let page = match page {
            Ok(page) => page,
            Err(code) => {
                let _ = table::close_cursor(engine);
                c.engine = None;
                return code;
            }
        };
        let entries = match code::decode_page_entries(&page.bytes, page.count) {
            Ok(entries) => entries,
            Err(error) => {
                let _ = table::close_cursor(engine);
                c.engine = None;
                return malformed_at("projection", 0, error);
            }
        };
        for entry in entries {
            c.pending.push_back((entry.key, entry.body.to_vec()));
        }
        if !page.has_more {
            let _ = table::close_cursor(engine);
            c.engine = None;
            c.next_range += 1;
            if c.next_range >= c.ranges.len() {
                c.done = true;
            }
        }
    }

    let mut written = 0usize;
    let mut count = 0i32;
    while count < max_records {
        let (key, body) = match c.pending.front() {
            Some((key, body)) => (*key, body.clone()),
            None => break,
        };
        let entry_len = 12 + body.len();
        if written + entry_len > dst.len() {
            if count == 0 {
                unsafe {
                    *out_bytes = entry_len as i32;
                    *out_count = 0;
                    *out_has_more = 1;
                }
                set_err(
                    "code cursor: output page is too small",
                    GN_E_BUFFER_TOO_SMALL,
                );
                return GN_E_BUFFER_TOO_SMALL;
            }
            break;
        }
        dst[written..written + 8].copy_from_slice(&key.to_be_bytes());
        dst[written + 8..written + 12].copy_from_slice(&(body.len() as i32).to_be_bytes());
        dst[written + 12..written + entry_len].copy_from_slice(&body);
        written += entry_len;
        count += 1;
        c.pending.pop_front();
    }
    unsafe {
        *out_bytes = written as i32;
        *out_count = count;
        *out_has_more = u8::from(!c.pending.is_empty() || !c.done);
    }
    GN_OK
}

fn push_front(cursor: u64, key: i64, body: Vec<u8>) -> i32 {
    let mut cursors = cursor_lock();
    match cursors.get_mut(&cursor) {
        Some(cursor) => {
            cursor.pending.push_front((key, body));
            GN_OK
        }
        None => bad_handle(),
    }
}

fn close_cursor(cursor: u64) -> i32 {
    if !is_code_cursor(cursor) {
        return bad_handle();
    }
    let mut cursors = cursor_lock();
    match cursors.remove(&cursor) {
        Some(mut cursor) => {
            if let Some(engine) = cursor.engine.take() {
                let _ = table::close_cursor(engine);
            }
            GN_OK
        }
        None => GN_OK,
    }
}

/// Fetch at most one raw entry. On a too-small scratch buffer the engine cursor
/// is not advanced, so growing and retrying is lossless.
fn next_one(cursor: u64) -> Result<(Option<(i64, Vec<u8>)>, bool), i32> {
    if !is_code_cursor(cursor) {
        return Err(bad_handle());
    }
    let mut scratch = vec![0u8; 64 * 1024];
    for _ in 0..2 {
        let mut used = 0i32;
        let mut count = 1i32;
        let mut more = 0u8;
        let rc = cursor_page(
            cursor,
            scratch.as_mut_ptr(),
            scratch.len() as i32,
            &mut used,
            &mut count,
            &mut more,
        );
        if rc == GN_E_BUFFER_TOO_SMALL {
            let need = (used as usize).max(1);
            if need <= scratch.len() {
                return Err(GN_E_BUFFER_TOO_SMALL);
            }
            scratch.resize(need, 0);
            continue;
        }
        if rc != 0 {
            return Err(rc);
        }
        if count == 0 {
            return Ok((None, more != 0));
        }
        let entries = code::decode_page_entries(&scratch[..used as usize], count)
            .map_err(|error| malformed_at("projection", 0, error))?;
        let entry = &entries[0];
        return Ok((Some((entry.key, entry.body.to_vec())), more != 0));
    }
    Err(GN_E_BUFFER_TOO_SMALL)
}

fn inst_next(
    cursor: u64,
    out: *mut GnCodeInst,
    out_cap: i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    if !is_code_cursor(cursor) {
        return bad_handle();
    }
    let out = match require_out(out) {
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
    if out_cap <= 0 {
        return illegal("out_cap must be positive");
    }
    let max_records = unsafe { *out_count };
    if max_records <= 0 {
        return illegal("out_count must be positive");
    }
    let want = max_records.min(out_cap) as usize;
    let mut scratch = vec![0u8; 64 * 1024 + want * 32];
    let mut used = 0i32;
    let mut count = want as i32;
    let mut more = 0u8;
    let rc = cursor_page(
        cursor,
        scratch.as_mut_ptr(),
        scratch.len() as i32,
        &mut used,
        &mut count,
        &mut more,
    );
    if rc != 0 {
        unsafe {
            *out_count = 0;
            *out_has_more = u8::from(rc == GN_E_BUFFER_TOO_SMALL);
        }
        return rc;
    }
    let entries = match code::decode_page_entries(&scratch[..used as usize], count) {
        Ok(entries) => entries,
        Err(error) => return malformed_at("projection", 0, error),
    };
    let n = entries.len().min(out_cap as usize);
    for (i, entry) in entries.iter().take(n).enumerate() {
        match code::decode_instruction(entry.body) {
            Ok((proto_id, flags)) => unsafe {
                *out.add(i) = GnCodeInst {
                    key: entry.key,
                    proto_id,
                    flags,
                    found: 1,
                    pad: [0; 2],
                };
            },
            Err(error) => return malformed_at("Instructions", entry.key, error),
        }
    }
    unsafe {
        *out_count = n as i32;
        *out_has_more = more;
    }
    GN_OK
}

fn data_next(
    cursor: u64,
    out: *mut GnCodeData,
    out_cap: i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    if !is_code_cursor(cursor) {
        return bad_handle();
    }
    let out = match require_out(out) {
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
    if out_cap <= 0 {
        return illegal("out_cap must be positive");
    }
    let max_records = unsafe { *out_count };
    if max_records <= 0 {
        return illegal("out_count must be positive");
    }
    let want = max_records.min(out_cap) as usize;
    let mut scratch = vec![0u8; 64 * 1024 + want * 32];
    let mut used = 0i32;
    let mut count = want as i32;
    let mut more = 0u8;
    let rc = cursor_page(
        cursor,
        scratch.as_mut_ptr(),
        scratch.len() as i32,
        &mut used,
        &mut count,
        &mut more,
    );
    if rc != 0 {
        unsafe {
            *out_count = 0;
            *out_has_more = u8::from(rc == GN_E_BUFFER_TOO_SMALL);
        }
        return rc;
    }
    let entries = match code::decode_page_entries(&scratch[..used as usize], count) {
        Ok(entries) => entries,
        Err(error) => return malformed_at("projection", 0, error),
    };
    let n = entries.len().min(out_cap as usize);
    for (i, entry) in entries.iter().take(n).enumerate() {
        match code::decode_data(entry.body) {
            Ok(datatype_id) => unsafe {
                *out.add(i) = GnCodeData {
                    key: entry.key,
                    datatype_id,
                    found: 1,
                    pad: [0; 7],
                };
            },
            Err(error) => return malformed_at("Data", entry.key, error),
        }
    }
    unsafe {
        *out_count = n as i32;
        *out_has_more = more;
    }
    GN_OK
}

fn comment_next(
    cursor: u64,
    out: *mut GnCodeComment,
    out_cap: i32,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_count: *mut i32,
    out_used: *mut i32,
    out_required: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    if !is_code_cursor(cursor) {
        return bad_handle();
    }
    let out = match require_out(out) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_count = match require_out(out_count) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_used = match require_out(out_used) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_required = match require_out(out_required) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_has_more = match require_out(out_has_more) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    if out_cap <= 0 {
        return illegal("out_cap must be positive");
    }
    if unsafe { *out_count } <= 0 {
        return illegal("out_count must be positive");
    }
    let dst = match out_slice(out_bytes, out_bytes_cap) {
        Ok(slice) => slice,
        Err(code) => return code,
    };
    unsafe {
        *out_count = 0;
        *out_used = 0;
        *out_required = 0;
        *out_has_more = 0;
    }
    let (entry, more) = match next_one(cursor) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let (key, body) = match entry {
        Some(entry) => entry,
        None => return GN_OK,
    };
    let fields = match code::decode_comment(&body) {
        Ok(fields) => fields,
        Err(error) => return malformed_at("Comments", key, error),
    };
    let total = blob_total(&[
        fields.eol,
        fields.pre,
        fields.post,
        fields.plate,
        fields.repeatable,
    ]);
    unsafe { *out_required = total as i32 };
    if total > dst.len() {
        let code = push_front(cursor, key, body);
        if code != GN_OK {
            return code;
        }
        unsafe { *out_has_more = 1 };
        set_err(
            "code Comments: output byte buffer is too small",
            GN_E_BUFFER_TOO_SMALL,
        );
        return GN_E_BUFFER_TOO_SMALL;
    }
    let mut at = 0usize;
    let (eol_off, eol_len) = match put_blob(dst, &mut at, fields.eol) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let (pre_off, pre_len) = match put_blob(dst, &mut at, fields.pre) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let (post_off, post_len) = match put_blob(dst, &mut at, fields.post) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let (plate_off, plate_len) = match put_blob(dst, &mut at, fields.plate) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let (repeat_off, repeat_len) = match put_blob(dst, &mut at, fields.repeatable) {
        Ok(value) => value,
        Err(code) => return code,
    };
    unsafe {
        *out = GnCodeComment {
            key,
            found: 1,
            eol_off,
            eol_len,
            pre_off,
            pre_len,
            post_off,
            post_len,
            plate_off,
            plate_len,
            repeat_off,
            repeat_len,
        };
        *out_count = 1;
        *out_used = at as i32;
        *out_has_more = u8::from(more);
    }
    GN_OK
}

fn proto_next(
    cursor: u64,
    out: *mut GnCodeProto,
    out_cap: i32,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_count: *mut i32,
    out_used: *mut i32,
    out_required: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    if !is_code_cursor(cursor) {
        return bad_handle();
    }
    let out = match require_out(out) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_count = match require_out(out_count) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_used = match require_out(out_used) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_required = match require_out(out_required) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_has_more = match require_out(out_has_more) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    if out_cap <= 0 {
        return illegal("out_cap must be positive");
    }
    if unsafe { *out_count } <= 0 {
        return illegal("out_count must be positive");
    }
    let dst = match out_slice(out_bytes, out_bytes_cap) {
        Ok(slice) => slice,
        Err(code) => return code,
    };
    unsafe {
        *out_count = 0;
        *out_used = 0;
        *out_required = 0;
        *out_has_more = 0;
    }
    let (entry, more) = match next_one(cursor) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let (key, body) = match entry {
        Some(entry) => entry,
        None => return GN_OK,
    };
    let (bytes, address, in_delay_slot) = match code::decode_prototype(&body) {
        Ok(value) => value,
        Err(error) => return malformed_at("Prototypes", key, error),
    };
    let total = blob_total(&[bytes]);
    unsafe { *out_required = total as i32 };
    if total > dst.len() {
        let code = push_front(cursor, key, body);
        if code != GN_OK {
            return code;
        }
        unsafe { *out_has_more = 1 };
        set_err(
            "code Prototypes: output byte buffer is too small",
            GN_E_BUFFER_TOO_SMALL,
        );
        return GN_E_BUFFER_TOO_SMALL;
    }
    let mut at = 0usize;
    let (bytes_off, bytes_len) = match put_blob(dst, &mut at, bytes) {
        Ok(value) => value,
        Err(code) => return code,
    };
    unsafe {
        *out = GnCodeProto {
            proto_id: key,
            address,
            bytes_off,
            bytes_len,
            in_delay_slot: u8::from(in_delay_slot),
            found: 1,
            pad: [0; 4],
        };
        *out_count = 1;
        *out_used = at as i32;
        *out_has_more = u8::from(more);
    }
    GN_OK
}

fn context_next(
    cursor: u64,
    out: *mut GnCodeContext,
    out_cap: i32,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_count: *mut i32,
    out_used: *mut i32,
    out_required: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    if !is_code_cursor(cursor) {
        return bad_handle();
    }
    let out = match require_out(out) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_count = match require_out(out_count) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_used = match require_out(out_used) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_required = match require_out(out_required) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    let out_has_more = match require_out(out_has_more) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    if out_cap <= 0 {
        return illegal("out_cap must be positive");
    }
    if unsafe { *out_count } <= 0 {
        return illegal("out_count must be positive");
    }
    let dst = match out_slice(out_bytes, out_bytes_cap) {
        Ok(slice) => slice,
        Err(code) => return code,
    };
    unsafe {
        *out_count = 0;
        *out_used = 0;
        *out_required = 0;
        *out_has_more = 0;
    }
    let (entry, more) = match next_one(cursor) {
        Ok(value) => value,
        Err(code) => return code,
    };
    let (key, body) = match entry {
        Some(entry) => entry,
        None => return GN_OK,
    };
    let text = match code::decode_context(&body) {
        Ok(text) => text,
        Err(error) => return malformed_at("ContextTable", key, error),
    };
    let total = blob_total(&[text]);
    unsafe { *out_required = total as i32 };
    if total > dst.len() {
        let code = push_front(cursor, key, body);
        if code != GN_OK {
            return code;
        }
        unsafe { *out_has_more = 1 };
        set_err(
            "code ContextTable: output byte buffer is too small",
            GN_E_BUFFER_TOO_SMALL,
        );
        return GN_E_BUFFER_TOO_SMALL;
    }
    let mut at = 0usize;
    let (off, len) = match put_blob(dst, &mut at, text) {
        Ok(value) => value,
        Err(code) => return code,
    };
    unsafe {
        *out = GnCodeContext {
            key,
            off,
            len,
            found: 1,
        };
        *out_count = 1;
        *out_used = at as i32;
        *out_has_more = u8::from(more);
    }
    GN_OK
}

macro_rules! code_iter_open {
    ($name:ident) => {
        #[no_mangle]
        pub extern "C" fn $name(
            table: u64,
            ranges: *const i64,
            range_count: i32,
            out_cursor: *mut u64,
        ) -> i32 {
            ffi_body!({ open_code_cursor(table, ranges, range_count, out_cursor) })
        }
    };
}

macro_rules! code_iter_close {
    ($name:ident) => {
        #[no_mangle]
        pub extern "C" fn $name(cursor: u64) -> i32 {
            ffi_body!({ close_cursor(cursor) })
        }
    };
}

code_iter_open!(gn_code_inst_iter_open);
code_iter_open!(gn_code_data_iter_open);
code_iter_open!(gn_code_comment_iter_open);
code_iter_open!(gn_code_proto_iter_open);
code_iter_open!(gn_code_context_iter_open);

code_iter_close!(gn_code_inst_iter_close);
code_iter_close!(gn_code_data_iter_close);
code_iter_close!(gn_code_comment_iter_close);
code_iter_close!(gn_code_proto_iter_close);
code_iter_close!(gn_code_context_iter_close);

#[no_mangle]
pub extern "C" fn gn_code_cursor_page(
    cursor: u64,
    out: *mut u8,
    out_cap: i32,
    out_bytes: *mut i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({ cursor_page(cursor, out, out_cap, out_bytes, out_count, out_has_more) })
}

#[no_mangle]
pub extern "C" fn gn_code_cursor_close(cursor: u64) -> i32 {
    ffi_body!({ close_cursor(cursor) })
}

#[no_mangle]
pub extern "C" fn gn_code_inst_iter_next(
    cursor: u64,
    out: *mut GnCodeInst,
    out_cap: i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({ inst_next(cursor, out, out_cap, out_count, out_has_more) })
}

#[no_mangle]
pub extern "C" fn gn_code_data_iter_next(
    cursor: u64,
    out: *mut GnCodeData,
    out_cap: i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({ data_next(cursor, out, out_cap, out_count, out_has_more) })
}

#[no_mangle]
pub extern "C" fn gn_code_comment_iter_next(
    cursor: u64,
    out: *mut GnCodeComment,
    out_cap: i32,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_count: *mut i32,
    out_used: *mut i32,
    out_required: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({
        comment_next(
            cursor,
            out,
            out_cap,
            out_bytes,
            out_bytes_cap,
            out_count,
            out_used,
            out_required,
            out_has_more,
        )
    })
}

#[no_mangle]
pub extern "C" fn gn_code_proto_iter_next(
    cursor: u64,
    out: *mut GnCodeProto,
    out_cap: i32,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_count: *mut i32,
    out_used: *mut i32,
    out_required: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({
        proto_next(
            cursor,
            out,
            out_cap,
            out_bytes,
            out_bytes_cap,
            out_count,
            out_used,
            out_required,
            out_has_more,
        )
    })
}

#[no_mangle]
pub extern "C" fn gn_code_context_iter_next(
    cursor: u64,
    out: *mut GnCodeContext,
    out_cap: i32,
    out_bytes: *mut u8,
    out_bytes_cap: i32,
    out_count: *mut i32,
    out_used: *mut i32,
    out_required: *mut i32,
    out_has_more: *mut u8,
) -> i32 {
    ffi_body!({
        context_next(
            cursor,
            out,
            out_cap,
            out_bytes,
            out_bytes_cap,
            out_count,
            out_used,
            out_required,
            out_has_more,
        )
    })
}

/* ==================== LS-2 code-M3 row codec ==================== */

/// A `(ptr, len)` blob argument; `len < 0` is null, `len == 0` is empty.
fn blob_arg<'a>(ptr: *const u8, len: i32, what: &'static str) -> Result<Option<&'a [u8]>, i32> {
    if len < 0 {
        return Ok(None);
    }
    if len == 0 {
        return Ok(Some(&[]));
    }
    if ptr.is_null() {
        return Err(illegal(what));
    }
    Ok(Some(unsafe { std::slice::from_raw_parts(ptr, len as usize) }))
}

fn body_arg<'a>(body: *const u8, body_len: i32) -> Result<&'a [u8], i32> {
    if body_len < 0 {
        return Err(illegal("negative body length"));
    }
    if body_len == 0 {
        return Ok(&[]);
    }
    if body.is_null() {
        return Err(illegal("null body"));
    }
    Ok(unsafe { std::slice::from_raw_parts(body, body_len as usize) })
}

fn malformed_body(table: &'static str, error: code::ProjectError) -> i32 {
    let detail = match error {
        code::ProjectError::Malformed(what) => what,
    };
    set_err(&format!("code {table}: malformed body ({detail})"), GN_E_FAILURE);
    GN_E_FAILURE
}

/// `(offset, len)` of a blob inside `body`; null -> `(0, -1)`.
fn blob_slice(body: &[u8], blob: Option<&[u8]>) -> (i32, i32) {
    match blob {
        None => (0, -1),
        Some(bytes) => {
            let start = bytes.as_ptr() as usize - body.as_ptr() as usize;
            (start as i32, bytes.len() as i32)
        }
    }
}

#[no_mangle]
pub extern "C" fn gn_code_inst_encode(
    proto_id: i32,
    flags: u8,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let mut body = [0u8; 5];
        let n = match code::encode_instruction(proto_id, flags, &mut body) {
            Ok(n) => n,
            Err(error) => return malformed_body("Instructions", error),
        };
        if n > dst.len() {
            set_err("code Instructions: output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        dst[..n].copy_from_slice(&body[..n]);
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_data_encode(
    datatype_id: i64,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let mut body = [0u8; 8];
        let n = match code::encode_data(datatype_id, &mut body) {
            Ok(n) => n,
            Err(error) => return malformed_body("Data", error),
        };
        if n > dst.len() {
            set_err("code Data: output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        dst[..n].copy_from_slice(&body[..n]);
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_comment_encode(
    eol: *const u8,
    eol_len: i32,
    pre: *const u8,
    pre_len: i32,
    post: *const u8,
    post_len: i32,
    plate: *const u8,
    plate_len: i32,
    repeatable: *const u8,
    repeatable_len: i32,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let fields = code::CommentBody {
            eol: match blob_arg(eol, eol_len, "null EOL bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            pre: match blob_arg(pre, pre_len, "null Pre bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            post: match blob_arg(post, post_len, "null Post bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            plate: match blob_arg(plate, plate_len, "null Plate bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            repeatable: match blob_arg(repeatable, repeatable_len, "null Repeatable bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
        };
        let need = match code::comment_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Comments", error),
        };
        if need > dst.len() {
            set_err("code Comments: output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_comment(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Comments", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_inst_decode(
    body: *const u8,
    body_len: i32,
    out_proto_id: *mut i32,
    out_flags: *mut u8,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let proto = match require_out(out_proto_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let flags = match require_out(out_flags) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let (proto_id, flag) = match code::decode_instruction(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Instructions", error),
        };
        unsafe {
            *proto = proto_id;
            *flags = flag;
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_data_decode(
    body: *const u8,
    body_len: i32,
    out_datatype_id: *mut i64,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let out = match require_out(out_datatype_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let datatype = match code::decode_data(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Data", error),
        };
        unsafe { *out = datatype };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_comment_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnCodeCommentFields,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let fields = match code::decode_comment(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Comments", error),
        };
        let (eol_off, eol_len) = blob_slice(src, fields.eol);
        let (pre_off, pre_len) = blob_slice(src, fields.pre);
        let (post_off, post_len) = blob_slice(src, fields.post);
        let (plate_off, plate_len) = blob_slice(src, fields.plate);
        let (repeat_off, repeat_len) = blob_slice(src, fields.repeatable);
        unsafe {
            *out = GnCodeCommentFields {
                eol_off,
                eol_len,
                pre_off,
                pre_len,
                post_off,
                post_len,
                plate_off,
                plate_len,
                repeat_off,
                repeat_len,
            };
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_proto_encode(
    bytes: *const u8,
    bytes_len: i32,
    address: i64,
    in_delay_slot: u8,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let blob = match blob_arg(bytes, bytes_len, "null prototype bytes") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let need = match code::prototype_body_len(blob) {
            Ok(n) => n,
            Err(error) => return malformed_body("Prototypes", error),
        };
        if need > dst.len() {
            set_err(
                "code Prototypes: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_prototype(blob, address, in_delay_slot != 0, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Prototypes", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_proto_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnCodeProtoFields,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let (bytes, address, in_delay_slot) = match code::decode_prototype(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Prototypes", error),
        };
        let (bytes_off, bytes_len) = blob_slice(src, bytes);
        unsafe {
            *out = GnCodeProtoFields {
                bytes_off,
                bytes_len,
                address,
                in_delay_slot: u8::from(in_delay_slot),
                pad: [0; 7],
            };
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_context_encode(
    text: *const u8,
    text_len: i32,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let blob = match blob_arg(text, text_len, "null context bytes") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let need = match code::context_body_len(blob) {
            Ok(n) => n,
            Err(error) => return malformed_body("ContextTable", error),
        };
        if need > dst.len() {
            set_err(
                "code ContextTable: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_context(blob, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("ContextTable", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_context_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnCodeContextFields,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let text = match code::decode_context(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("ContextTable", error),
        };
        let (off, len) = blob_slice(src, text);
        unsafe {
            *out = GnCodeContextFields { off, len, pad: 0 };
        }
        GN_OK
    })
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_code_history_encode(
    address: i64,
    comment_type: u8,
    pos1: i32,
    pos2: i32,
    data: *const u8,
    data_len: i32,
    user: *const u8,
    user_len: i32,
    date: i64,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let fields = code::HistoryBody {
            address,
            comment_type,
            pos1,
            pos2,
            data: match blob_arg(data, data_len, "null history data bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            user: match blob_arg(user, user_len, "null history user bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            date,
        };
        let need = match code::history_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("CommentHistory", error),
        };
        if need > dst.len() {
            set_err(
                "code CommentHistory: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_history(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("CommentHistory", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_history_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnCodeHistoryFields,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let fields = match code::decode_history(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("CommentHistory", error),
        };
        let (data_off, data_len) = blob_slice(src, fields.data);
        let (user_off, user_len) = blob_slice(src, fields.user);
        unsafe {
            *out = GnCodeHistoryFields {
                address: fields.address,
                comment_type: fields.comment_type,
                pad: [0; 3],
                pos1: fields.pos1,
                pos2: fields.pos2,
                data_off,
                data_len,
                user_off,
                user_len,
                date: fields.date,
            };
        }
        GN_OK
    })
}

/* ---- code-unit merge starts (LS-2 code-M3-6, DA126) ---- *
 *
 * Stateless page over the three start streams — Instructions table,
 * Data table, and the DA125 initialized projection of `bm` — merged by
 * the pure ordering in `code::pick_merge_next`. Each emitted row costs
 * three positioned reads (`read_one` seeks); no cursor is held between
 * pages, so a page call is self-contained and resumable from the
 * returned `(resume_key, resume_rank)` alone. `expected_gen` pins the
 * projection snapshot: `u64::MAX` skips the check, any other value must
 * equal the mirror generation or the call refuses (`-2`, "generation
 * changed") and the Java caller falls back whole-iterator. A `bm` of 0
 * (or a handle with no mirror store) simply contributes an empty memory
 * stream at generation 0.
 */

/// One merged start row: 24 bytes, 8-byte aligned. `kind` is the merge
/// rank (0 instruction, 1 data, 2 memory); `ref_id` is the row's
/// `proto_id` / `datatype_id` / packed `perm`; `flags` carries
/// instruction flags, else 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnCodeUnitRow {
    pub key: i64,
    pub ref_id: i64,
    pub kind: u8,
    pub flags: u8,
    pub _pad: [u8; 6],
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_code_unit_merge_page(
    inst_table: u64,
    data_table: u64,
    bm: u64,
    lo: i64,
    hi: i64,
    resume_key: i64,
    resume_rank: u8,
    expected_gen: u64,
    out: *mut GnCodeUnitRow,
    cap: i32,
    out_count: *mut i32,
    out_has_more: *mut u8,
    out_resume_key: *mut i64,
    out_resume_rank: *mut u8,
) -> i32 {
    ffi_body!({
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_has_more = match require_out(out_has_more) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_resume_key = match require_out(out_resume_key) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_resume_rank = match require_out(out_resume_rank) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if cap <= 0 {
            return illegal("merge page capacity must be positive");
        }
        if out.is_null() {
            return illegal("null merge row array");
        }
        if out as usize % std::mem::align_of::<GnCodeUnitRow>() != 0 {
            return illegal("misaligned merge row array");
        }
        if lo > hi {
            return illegal("merge bounds are reversed");
        }
        if !matches!(
            resume_rank,
            code::MERGE_RANK_INST
                | code::MERGE_RANK_DATA
                | code::MERGE_RANK_MEMORY
                | code::MERGE_RESUME_START
        ) {
            return illegal("bad merge resume rank");
        }
        if let Err(code) = table::ensure_linked() {
            return code;
        }
        let (generation, segments) = if bm == 0 {
            (0, Vec::new())
        } else {
            ffi_mem::initialized_segments_snapshot(bm)
        };
        if expected_gen != u64::MAX && expected_gen != generation {
            return illegal("projection generation changed");
        }
        let mut cur_key = if resume_rank == code::MERGE_RESUME_START {
            lo
        } else {
            resume_key
        };
        let mut cur_rank = resume_rank;
        let mut mem_idx = segments.partition_point(|seg| {
            seg.key_lo < cur_key
                || (seg.key_lo == cur_key
                    && cur_rank != code::MERGE_RESUME_START
                    && code::MERGE_RANK_MEMORY <= cur_rank)
        });
        let want = cap as usize;
        let mut rows: Vec<GnCodeUnitRow> = Vec::new();
        loop {
            if rows.len() > want {
                break;
            }
            let inclusive = |rank: u8| -> u8 {
                u8::from(cur_rank == code::MERGE_RESUME_START || rank > cur_rank)
            };
            let inst_cand = match read_one(
                inst_table,
                lo,
                hi,
                cur_key,
                inclusive(code::MERGE_RANK_INST),
                0,
            ) {
                Ok(found) => found,
                Err(code) => return code,
            };
            let data_cand = match read_one(
                data_table,
                lo,
                hi,
                cur_key,
                inclusive(code::MERGE_RANK_DATA),
                0,
            ) {
                Ok(found) => found,
                Err(code) => return code,
            };
            let mem_key = segments
                .get(mem_idx)
                .filter(|seg| seg.key_lo <= hi)
                .map(|seg| seg.key_lo);
            let cands = [
                (inst_cand.as_ref().map(|e| e.0), code::MERGE_RANK_INST),
                (data_cand.as_ref().map(|e| e.0), code::MERGE_RANK_DATA),
                (mem_key, code::MERGE_RANK_MEMORY),
            ];
            let (key, rank, stream) =
                match code::pick_merge_next(&cands, cur_key, cur_rank) {
                    Some(picked) => picked,
                    None => break,
                };
            let row = match stream {
                0 => {
                    let body = &inst_cand.expect("inst candidate picked").1;
                    let (proto_id, flags) = match code::decode_instruction(body) {
                        Ok(decoded) => decoded,
                        Err(error) => return malformed_at("Instructions", key, error),
                    };
                    GnCodeUnitRow {
                        key,
                        ref_id: proto_id as i64,
                        kind: rank,
                        flags,
                        _pad: [0; 6],
                    }
                }
                1 => {
                    let body = &data_cand.expect("data candidate picked").1;
                    let datatype_id = match code::decode_data(body) {
                        Ok(decoded) => decoded,
                        Err(error) => return malformed_at("Data", key, error),
                    };
                    GnCodeUnitRow {
                        key,
                        ref_id: datatype_id,
                        kind: rank,
                        flags: 0,
                        _pad: [0; 6],
                    }
                }
                _ => {
                    let seg = &segments[mem_idx];
                    mem_idx += 1;
                    GnCodeUnitRow {
                        key,
                        ref_id: seg.perm as i64,
                        kind: rank,
                        flags: 0,
                        _pad: [0; 6],
                    }
                }
            };
            rows.push(row);
            cur_key = key;
            cur_rank = rank;
        }
        let has_more = rows.len() > want;
        let written = rows.len().min(want);
        if written > 0 {
            // Safety: `out` was checked non-NULL and aligned, `written`
            // never exceeds `cap` nor the collected row count.
            let dst = unsafe { std::slice::from_raw_parts_mut(out, written) };
            dst.copy_from_slice(&rows[..written]);
        }
        let (next_key, next_rank) = if written > 0 {
            (rows[written - 1].key, rows[written - 1].kind)
        } else {
            (resume_key, resume_rank)
        };
        // Safety: all four outs were checked non-NULL above.
        unsafe {
            *out_count = written as i32;
            *out_has_more = u8::from(has_more);
            *out_resume_key = next_key;
            *out_resume_rank = next_rank;
        }
        GN_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ffi_bmgr::gn_bmgr_open;
    use crate::db::ffi_table::{gn_table_open, gn_table_put};

    /// The Java side allocates a fixed buffer and reads named offsets; pin
    /// the repr(C) layout so a field reorder fails here, not in Java.
    #[test]
    fn history_fields_layout_is_pinned() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<GnCodeHistoryFields>(), 48);
        assert_eq!(offset_of!(GnCodeHistoryFields, address), 0);
        assert_eq!(offset_of!(GnCodeHistoryFields, comment_type), 8);
        assert_eq!(offset_of!(GnCodeHistoryFields, pos1), 12);
        assert_eq!(offset_of!(GnCodeHistoryFields, pos2), 16);
        assert_eq!(offset_of!(GnCodeHistoryFields, data_off), 20);
        assert_eq!(offset_of!(GnCodeHistoryFields, data_len), 24);
        assert_eq!(offset_of!(GnCodeHistoryFields, user_off), 28);
        assert_eq!(offset_of!(GnCodeHistoryFields, user_len), 32);
        assert_eq!(offset_of!(GnCodeHistoryFields, date), 40);
    }

    fn open_bmgr() -> u64 {
        let mut h = 0u64;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut h),
            0
        );
        h
    }

    fn open_table(bm: u64, fields: &[u8]) -> u64 {
        let mut h = 0u64;
        assert_eq!(
            gn_table_open(bm, -1, 3, 0, fields.as_ptr(), fields.len() as i32, &mut h),
            0
        );
        h
    }

    fn put(t: u64, k: i64, body: &[u8]) {
        let (mut root, mut ins) = (-1i32, 0u8);
        assert_eq!(
            gn_table_put(t, k, body.as_ptr(), body.len() as i32, &mut root, &mut ins),
            0
        );
    }

    fn last_error() -> String {
        unsafe {
            std::ffi::CStr::from_ptr(crate::gn_last_error())
                .to_string_lossy()
                .into_owned()
        }
    }

    fn empty_inst(key: i64) -> GnCodeInst {
        GnCodeInst {
            key,
            proto_id: 0,
            flags: 0,
            found: 0,
            pad: [0; 2],
        }
    }

    fn empty_data(key: i64) -> GnCodeData {
        GnCodeData {
            key,
            datatype_id: 0,
            found: 0,
            pad: [0; 7],
        }
    }

    fn empty_comment(key: i64) -> GnCodeComment {
        GnCodeComment {
            key,
            found: 0,
            eol_off: 0,
            eol_len: 0,
            pre_off: 0,
            pre_len: 0,
            post_off: 0,
            post_len: 0,
            plate_off: 0,
            plate_len: 0,
            repeat_off: 0,
            repeat_len: 0,
        }
    }

    #[test]
    fn inst_get_missing_found_zero() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]); // INT, BYTE
        let mut out = empty_inst(0);
        assert_eq!(unsafe { gn_code_inst_get(t, 100, &mut out) }, 0);
        assert_eq!((out.found, out.proto_id, out.flags), (0, 0, 0));
    }

    #[test]
    fn inst_get_decodes_row() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        let mut body = 42i32.to_be_bytes().to_vec();
        body.push(0xA5);
        put(t, 100, &body);
        let mut out = empty_inst(0);
        assert_eq!(unsafe { gn_code_inst_get(t, 100, &mut out) }, 0);
        assert_eq!((out.key, out.found, out.proto_id, out.flags), (100, 1, 42, 0xA5));
    }

    #[test]
    fn inst_boundary_direction_and_inclusive() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        for k in [10i64, 20, 30] {
            let mut b = (k as i32).to_be_bytes().to_vec();
            b.push(0);
            put(t, k, &b);
        }
        let mut o = empty_inst(0);
        assert_eq!(
            unsafe { gn_code_inst_boundary(t, i64::MIN, i64::MAX, 25, 1, 0, &mut o) },
            0
        );
        assert_eq!((o.key, o.found), (30, 1));
        assert_eq!(
            unsafe { gn_code_inst_boundary(t, i64::MIN, i64::MAX, 30, 0, 0, &mut o) },
            0
        );
        assert_eq!(o.found, 0);
        assert_eq!(
            unsafe { gn_code_inst_boundary(t, i64::MIN, i64::MAX, 25, 1, 1, &mut o) },
            0
        );
        assert_eq!((o.key, o.found), (20, 1));
        assert_eq!(
            unsafe { gn_code_inst_boundary(t, 10, 20, 100, 1, 1, &mut o) },
            0
        );
        assert_eq!(o.key, 20);
    }

    /// DA126: the stateless merge page walks inst/data/projection streams
    /// in (key, rank) order, resumes strictly after the last emitted row,
    /// refuses a stale projection generation, and degrades to the two
    /// table streams when `bm` is 0.
    #[test]
    fn unit_merge_page_merges_tables_and_projection() {
        use crate::db::ffi_mem::{
            gn_mem_attach, gn_mem_initialized_generation, gn_mem_set_block_addr,
            gn_mem_set_span_keys, GnMemSpanKey, GnMemSub,
        };
        let bm = open_bmgr();
        let inst = open_table(bm, &[2, 0]);
        let data = open_table(bm, &[3]);
        for (key, proto, flags) in [(100i64, 7i32, 0x40u8), (130, 8, 0)] {
            let mut body = proto.to_be_bytes().to_vec();
            body.push(flags);
            put(inst, key, &body);
        }
        put(data, 100, &55i64.to_be_bytes());
        put(data, 120, &56i64.to_be_bytes());
        // One Buffer span (served) + one Uninitialized span (skipped),
        // keys 100..164 and 164..180, perm 5 (read+execute).
        let subs = [
            GnMemSub { kind: 2, chain_id: -1, byte_len: 64, block_offset: 0, chain_base: 0 },
            GnMemSub { kind: 3, chain_id: -1, byte_len: 16, block_offset: 64, chain_base: 0 },
        ];
        assert_eq!(unsafe { gn_mem_attach(bm, 1, subs.as_ptr(), 2) }, 0);
        assert_eq!(unsafe { gn_mem_set_block_addr(bm, 1, 0, 0, 5) }, 0);
        let keys = [
            GnMemSpanKey { key_lo: 100, key_hi: 164 },
            GnMemSpanKey { key_lo: 164, key_hi: 180 },
        ];
        assert_eq!(unsafe { gn_mem_set_span_keys(bm, 1, keys.as_ptr(), 2) }, 0);
        let mut gen = 0u64;
        assert_eq!(unsafe { gn_mem_initialized_generation(bm, &mut gen) }, 0);

        let page = |bm: u64,
                      resume_key: i64,
                      resume_rank: u8,
                      expected: u64,
                      cap: i32|
         -> (i32, Vec<(i64, u8, i64, u8)>, u8, i64, u8) {
            let mut out = [GnCodeUnitRow {
                key: 0,
                ref_id: 0,
                kind: 0,
                flags: 0,
                _pad: [0; 6],
            }; 8];
            let (mut count, mut more, mut next_key, mut next_rank) = (0i32, 0u8, 0i64, 0u8);
            let rc = unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    0,
                    200,
                    resume_key,
                    resume_rank,
                    expected,
                    out.as_mut_ptr(),
                    cap,
                    &mut count,
                    &mut more,
                    &mut next_key,
                    &mut next_rank,
                )
            };
            let rows = out[..count.max(0) as usize]
                .iter()
                .map(|r| (r.key, r.kind, r.ref_id, r.flags))
                .collect();
            (rc, rows, more, next_key, next_rank)
        };

        let (rc, rows, more, nk, nr) = page(bm, 0, code::MERGE_RESUME_START, gen, 3);
        assert_eq!(rc, 0);
        assert_eq!(
            rows,
            [(100, 0, 7, 0x40), (100, 1, 55, 0), (100, 2, 5, 0)],
            "tie at 100 orders inst < data < memory"
        );
        assert_eq!((more, nk, nr), (1, 100, 2));

        let (rc, rows, more, _, _) = page(bm, nk, nr, gen, 8);
        assert_eq!(rc, 0);
        assert_eq!(rows, [(120, 1, 56, 0), (130, 0, 8, 0)]);
        assert_eq!(more, 0);

        // A stale generation refuses rather than serving a torn merge.
        let (rc, _, _, _, _) = page(bm, 0, code::MERGE_RESUME_START, gen + 999, 8);
        assert_ne!(rc, 0, "generation mismatch must refuse");

        // bm == 0: table streams only, no memory rows.
        let (rc, rows, more, _, _) = page(0, 0, code::MERGE_RESUME_START, u64::MAX, 8);
        assert_eq!(rc, 0);
        assert_eq!(
            rows,
            [(100, 0, 7, 0x40), (100, 1, 55, 0), (120, 1, 56, 0), (130, 0, 8, 0)]
        );
        assert_eq!(more, 0);

        // Reversed bounds are illegal, not an empty page.
        let mut row = GnCodeUnitRow { key: 0, ref_id: 0, kind: 0, flags: 0, _pad: [0; 6] };
        let (mut c, mut m, mut k, mut r) = (0i32, 0u8, 0i64, 0u8);
        assert_ne!(
            unsafe {
                gn_code_unit_merge_page(
                    inst, data, bm, 200, 0, 0, code::MERGE_RESUME_START, u64::MAX,
                    &mut row, 1, &mut c, &mut m, &mut k, &mut r,
                )
            },
            0
        );
    }

    #[test]
    fn data_get_and_malformed_body_reports_reason() {
        let bm = open_bmgr();
        let t = open_table(bm, &[3]); // LONG
        put(t, 5, &77i64.to_be_bytes());
        let mut o = empty_data(0);
        assert_eq!(unsafe { gn_code_data_get(t, 5, &mut o) }, 0);
        assert_eq!((o.found, o.datatype_id), (1, 77));

        // A variable-length schema lets the test store a corrupt 4-byte body
        // that the write path would otherwise reject; the decoder still fails.
        let bad = open_table(bm, &[4]); // STRING
        put(bad, 6, &[0u8; 4]);
        assert_eq!(unsafe { gn_code_data_get(bad, 6, &mut o) }, -1);
        let message = last_error();
        assert!(message.contains("Data"), "{message}");
        assert!(message.contains("key 6"), "{message}");
    }

    #[test]
    fn comment_get_decodes_real_java_bytes() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4, 4, 4, 4, 4]); // five STRING
        // Captured from db.DBRecord.write: null, "", "中", "a", null.
        let body = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe4, 0xb8,
            0xad, 0x00, 0x00, 0x00, 0x01, 0x61, 0xff, 0xff, 0xff, 0xff,
        ];
        put(t, 1, &body);

        let mut meta = empty_comment(0);
        let mut bytes = [0u8; 64];
        let (mut used, mut required) = (0i32, 0i32);
        assert_eq!(
            unsafe {
                gn_code_comment_get(t, 1, &mut meta, bytes.as_mut_ptr(), 64, &mut used, &mut required)
            },
            0
        );
        assert_eq!(meta.found, 1);
        assert_eq!((meta.eol_len, meta.pre_len, meta.post_len), (-1, 0, 3));
        assert_eq!((meta.plate_len, meta.repeat_len), (1, -1));
        assert_eq!(&bytes[meta.post_off as usize..(meta.post_off + 3) as usize], "中".as_bytes());
        assert_eq!(&bytes[meta.plate_off as usize..(meta.plate_off + 1) as usize], b"a");
        assert_eq!(used, 4);
    }

    #[test]
    fn comment_get_small_buffer_reports_required() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4, 4, 4, 4, 4]);
        let body = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe4, 0xb8,
            0xad, 0x00, 0x00, 0x00, 0x01, 0x61, 0xff, 0xff, 0xff, 0xff,
        ];
        put(t, 1, &body);

        let mut meta = empty_comment(0);
        let mut bytes = [0u8; 1];
        let (mut used, mut required) = (0i32, 0i32);
        assert_eq!(
            unsafe {
                gn_code_comment_get(t, 1, &mut meta, bytes.as_mut_ptr(), 1, &mut used, &mut required)
            },
            -9
        );
        assert_eq!((meta.found, used, required), (0, 0, 4));

        let mut big = [0u8; 4];
        assert_eq!(
            unsafe {
                gn_code_comment_get(t, 1, &mut meta, big.as_mut_ptr(), 4, &mut used, &mut required)
            },
            0
        );
        assert_eq!((meta.found, used), (1, 4));
    }

    #[test]
    fn bad_handle_and_null_out() {
        let mut o = empty_inst(0);
        assert_eq!(unsafe { gn_code_inst_get(0, 1, &mut o) }, -100);
        assert_eq!(
            unsafe { gn_code_inst_get(1, 1, std::ptr::null_mut()) },
            -4
        );
    }

    fn empty_proto(key: i64) -> GnCodeProto {
        GnCodeProto {
            proto_id: key,
            address: 0,
            bytes_off: 0,
            bytes_len: 0,
            in_delay_slot: 0,
            found: 0,
            pad: [0; 4],
        }
    }

    fn empty_context(key: i64) -> GnCodeContext {
        GnCodeContext {
            key,
            off: 0,
            len: 0,
            found: 0,
        }
    }

    fn put_inst_range(t: u64, keys: std::ops::RangeInclusive<i64>) {
        for k in keys {
            let mut b = (k as i32).to_be_bytes().to_vec();
            b.push(0);
            put(t, k, &b);
        }
    }

    fn drain_inst(cur: u64, page: i32) -> Vec<i64> {
        let mut seen = Vec::new();
        loop {
            let mut arr = [empty_inst(0); 8];
            let (mut n, mut more) = (page, 0u8);
            assert_eq!(
                unsafe { gn_code_inst_iter_next(cur, arr.as_mut_ptr(), page, &mut n, &mut more) },
                0
            );
            for entry in arr.iter().take(n as usize) {
                seen.push(entry.key);
            }
            if more == 0 {
                break;
            }
        }
        seen
    }

    #[test]
    fn inst_iter_multi_range_no_dup_miss() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        put_inst_range(t, 10..=40);
        let ranges = [10i64, 20, 21, 30, 31, 40];
        let mut cur = 0u64;
        let rc = unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), 3, &mut cur) };
        assert_eq!(rc, 0, "open failed: {}", last_error());
        assert_eq!(drain_inst(cur, 4), (10..=40).collect::<Vec<_>>());
        assert_eq!(unsafe { gn_code_inst_iter_close(cur) }, 0);
    }

    #[test]
    fn inst_iter_disjoint_ranges() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        put_inst_range(t, 10..=30);
        let ranges = [10i64, 12, 20, 22];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), 2, &mut cur) },
            0
        );
        assert_eq!(drain_inst(cur, 2), vec![10, 11, 12, 20, 21, 22]);
        assert_eq!(unsafe { gn_code_inst_iter_close(cur) }, 0);
    }

    #[test]
    fn inst_iter_close_is_idempotent_and_bad_family_rejected() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        put_inst_range(t, 10..=10);
        let ranges = [10i64, 10];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        assert_eq!(unsafe { gn_code_inst_iter_close(cur) }, 0);
        assert_eq!(unsafe { gn_code_inst_iter_close(cur) }, 0);

        let mut arr = [empty_inst(0); 1];
        let (mut n, mut more) = (1i32, 0u8);
        assert_eq!(
            unsafe { gn_code_inst_iter_next(cur, arr.as_mut_ptr(), 1, &mut n, &mut more) },
            -100
        );
        assert_eq!(unsafe { gn_code_cursor_close((0x01u64 << 56) | 1) }, -100);
    }

    #[test]
    fn generic_cursor_page_returns_raw_envelope() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        put_inst_range(t, 10..=10);
        let ranges = [10i64, 10];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        let mut raw = [0u8; 64];
        let mut used = 0i32;
        let mut count = 4i32;
        let mut more = 0u8;
        assert_eq!(
            unsafe {
                gn_code_cursor_page(cur, raw.as_mut_ptr(), 64, &mut used, &mut count, &mut more)
            },
            0
        );
        assert_eq!((count, more), (1, 0));
        assert_eq!(i64::from_be_bytes(raw[0..8].try_into().unwrap()), 10);
        assert_eq!(i32::from_be_bytes(raw[8..12].try_into().unwrap()), 5);
        assert_eq!(used, 17);
        assert_eq!(unsafe { gn_code_cursor_close(cur) }, 0);
    }

    #[test]
    fn comment_iter_carries_bytes_and_null() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4, 4, 4, 4, 4]);
        let body = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe4, 0xb8,
            0xad, 0x00, 0x00, 0x00, 0x01, 0x61, 0xff, 0xff, 0xff, 0xff,
        ];
        put(t, 1, &body);

        let ranges = [1i64, 1];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_comment_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        let mut meta = [empty_comment(0); 4];
        let mut bytes = [0u8; 64];
        let (mut n, mut used, mut required, mut more) = (4i32, 0i32, 0i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_comment_iter_next(
                    cur,
                    meta.as_mut_ptr(),
                    4,
                    bytes.as_mut_ptr(),
                    64,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            0
        );
        assert_eq!(n, 1);
        assert_eq!((meta[0].eol_len, meta[0].pre_len, meta[0].post_len), (-1, 0, 3));
        assert_eq!((meta[0].plate_len, meta[0].repeat_len), (1, -1));
        assert_eq!(
            &bytes[meta[0].post_off as usize..(meta[0].post_off + 3) as usize],
            "中".as_bytes()
        );
        assert_eq!(used, 4);

        n = 1;
        let (mut d_used, mut d_required, mut d_more) = (0i32, 0i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_comment_iter_next(
                    cur,
                    meta.as_mut_ptr(),
                    4,
                    bytes.as_mut_ptr(),
                    64,
                    &mut n,
                    &mut d_used,
                    &mut d_required,
                    &mut d_more,
                )
            },
            0
        );
        assert_eq!((n, d_more), (0, 0));
        assert_eq!(unsafe { gn_code_comment_iter_close(cur) }, 0);
    }

    #[test]
    fn comment_iter_buffer_too_small_does_not_advance() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4, 4, 4, 4, 4]);
        let body = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe4, 0xb8,
            0xad, 0x00, 0x00, 0x00, 0x01, 0x61, 0xff, 0xff, 0xff, 0xff,
        ];
        put(t, 1, &body);

        let ranges = [1i64, 1];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_comment_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        let mut meta = [empty_comment(0); 1];
        let mut small = [0u8; 1];
        let (mut n, mut used, mut required, mut more) = (1i32, 0i32, 0i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_comment_iter_next(
                    cur,
                    meta.as_mut_ptr(),
                    1,
                    small.as_mut_ptr(),
                    1,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            -9
        );
        assert_eq!((n, used, required, more), (0, 0, 4, 1));

        n = 1;
        let mut big = [0u8; 4];
        assert_eq!(
            unsafe {
                gn_code_comment_iter_next(
                    cur,
                    meta.as_mut_ptr(),
                    1,
                    big.as_mut_ptr(),
                    4,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            0
        );
        assert_eq!((n, used), (1, 4));

        n = 1;
        assert_eq!(
            unsafe {
                gn_code_comment_iter_next(
                    cur,
                    meta.as_mut_ptr(),
                    1,
                    big.as_mut_ptr(),
                    4,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            0
        );
        assert_eq!((n, more), (0, 0));
        assert_eq!(unsafe { gn_code_comment_iter_close(cur) }, 0);
    }

    #[test]
    fn proto_iter_decodes_real_java_bytes() {
        let bm = open_bmgr();
        let t = open_table(bm, &[5, 3, 6]); // BINARY, LONG, BOOLEAN
        // Captured from db.DBRecord.write: {DE,AD}, 0x1000, true.
        put(t, 7, &[0, 0, 0, 2, 0xde, 0xad, 0, 0, 0, 0, 0, 0, 0x10, 0, 1]);

        let ranges = [7i64, 7];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_proto_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        let mut meta = empty_proto(0);
        let mut bytes = [0u8; 64];
        let (mut n, mut used, mut required, mut more) = (1i32, 0i32, 0i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_proto_iter_next(
                    cur,
                    &mut meta,
                    1,
                    bytes.as_mut_ptr(),
                    64,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            0
        );
        assert_eq!(n, 1);
        assert_eq!((meta.proto_id, meta.address, meta.found), (7, 0x1000, 1));
        assert_eq!(meta.in_delay_slot, 1);
        assert_eq!(&bytes[..2], &[0xde, 0xad]);

        n = 1;
        assert_eq!(
            unsafe {
                gn_code_proto_iter_next(
                    cur,
                    &mut meta,
                    1,
                    bytes.as_mut_ptr(),
                    64,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            0
        );
        assert_eq!((n, more), (0, 0));
        assert_eq!(unsafe { gn_code_proto_iter_close(cur) }, 0);
    }

    #[test]
    fn context_iter_decodes_real_java_bytes() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4]);
        put(t, 3, &[0, 0, 0, 3, b'a', b'b', b'c']);

        let ranges = [3i64, 3];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_context_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        let mut meta = empty_context(0);
        let mut bytes = [0u8; 64];
        let (mut n, mut used, mut required, mut more) = (1i32, 0i32, 0i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_context_iter_next(
                    cur,
                    &mut meta,
                    1,
                    bytes.as_mut_ptr(),
                    64,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            0
        );
        assert_eq!(n, 1);
        assert_eq!((meta.key, meta.len, meta.found), (3, 3, 1));
        assert_eq!(&bytes[meta.off as usize..(meta.off + 3) as usize], b"abc");

        n = 1;
        assert_eq!(
            unsafe {
                gn_code_context_iter_next(
                    cur,
                    &mut meta,
                    1,
                    bytes.as_mut_ptr(),
                    64,
                    &mut n,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            0
        );
        assert_eq!((n, more), (0, 0));
        assert_eq!(unsafe { gn_code_context_iter_close(cur) }, 0);
    }
}
