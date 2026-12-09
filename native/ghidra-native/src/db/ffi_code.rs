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

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::code;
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
        // Only the encoders can raise this: a field is longer than i32::MAX, so
        // the row format cannot express it. It is a caller error (the value it
        // handed us is unusable), not a damaged on-disk body.
        code::ProjectError::FieldTooLong(what) => {
            illegal(&format!("code {table_name} key {key}: field too long ({what})"))
        }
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

// ---- M2: write path -------------------------------------------------------
//
// Each `*_put` encodes the caller's fields into the exact `DBRecord.write` byte
// string and then defers to the table write primitive, so undo, the change map
// and the observed-callback contract all stay in one place. No transaction
// logic is duplicated here; this layer only marshals and encodes.

/// Shared tail of every `*_put`: reset the out-params, then write.
fn put_encoded(
    table: u64,
    key: i64,
    body: &[u8],
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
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
    match table::put_body(table, key, body) {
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

/// Shared tail of every `*_delete`.
fn delete_encoded(
    table: u64,
    key: i64,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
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
    match table::delete_key(table, key) {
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

/// Borrow a caller-supplied input buffer. Mirrors the validation `put_impl` in
/// `ffi_table` does, so both entry points reject the same bad pairs.
fn in_slice<'a>(src: *const u8, len: i32) -> Result<&'a [u8], i32> {
    if len < 0 {
        return Err(illegal("negative byte length"));
    }
    if len > 0 && src.is_null() {
        return Err(illegal("null byte buffer"));
    }
    if len == 0 {
        return Ok(&[]);
    }
    // Safety: the caller passes `len` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(src, len as usize) })
}

/// Resolve one `(off, len)` slice of the caller's buffer: `len < 0` is null.
/// The bounds are checked here rather than trusted, because `off`/`len` arrive
/// from C and a bad pair would otherwise read outside the caller's buffer.
fn blob_at<'a>(
    bytes: &'a [u8],
    off: i32,
    len: i32,
    what: &'static str,
) -> Result<Option<&'a [u8]>, i32> {
    if len < 0 {
        return Ok(None);
    }
    let off = match usize::try_from(off) {
        Ok(value) => value,
        Err(_) => return Err(illegal(&format!("code Comments: negative {what} offset"))),
    };
    let len = len as usize;
    let end = match off.checked_add(len) {
        Some(value) => value,
        None => return Err(illegal(&format!("code Comments: {what} slice overflows"))),
    };
    if end > bytes.len() {
        return Err(illegal(&format!(
            "code Comments: {what} slice [{off}, {end}) exceeds {n} bytes",
            n = bytes.len()
        )));
    }
    Ok(Some(&bytes[off..end]))
}

/// Write one `Instructions` row. `body` is `proto_id:i32be | flags:u8`.
#[no_mangle]
pub extern "C" fn gn_code_inst_put(
    table: u64,
    key: i64,
    proto_id: i32,
    flags: u8,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        let body = code::encode_instruction(proto_id, flags);
        put_encoded(table, key, &body, out_root_buffer_id, out_inserted)
    })
}

#[no_mangle]
pub extern "C" fn gn_code_inst_delete(
    table: u64,
    key: i64,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
    ffi_body!({
        delete_encoded(table, key, out_root_buffer_id, out_deleted)
    })
}

/// Write one `Data` row. `body` is `datatype_id:i64be`.
#[no_mangle]
pub extern "C" fn gn_code_data_put(
    table: u64,
    key: i64,
    datatype_id: i64,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        let body = code::encode_data(datatype_id);
        put_encoded(table, key, &body, out_root_buffer_id, out_inserted)
    })
}

#[no_mangle]
pub extern "C" fn gn_code_data_delete(
    table: u64,
    key: i64,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
    ffi_body!({
        delete_encoded(table, key, out_root_buffer_id, out_deleted)
    })
}

/// Write one `Comments` row. The five `(off, len)` pairs slice the caller's
/// `bytes` buffer in schema order (eol, pre, post, plate, repeatable) and
/// `len < 0` means null — the exact mirror of [`gn_code_comment_get`], so a
/// read can be fed straight back into a write.
#[no_mangle]
pub extern "C" fn gn_code_comment_put(
    table: u64,
    key: i64,
    eol_off: i32,
    eol_len: i32,
    pre_off: i32,
    pre_len: i32,
    post_off: i32,
    post_len: i32,
    plate_off: i32,
    plate_len: i32,
    repeat_off: i32,
    repeat_len: i32,
    bytes: *const u8,
    bytes_len: i32,
    out_root_buffer_id: *mut i32,
    out_inserted: *mut u8,
) -> i32 {
    ffi_body!({
        let src = match in_slice(bytes, bytes_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let eol = match blob_at(src, eol_off, eol_len, "eol") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let pre = match blob_at(src, pre_off, pre_len, "pre") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let post = match blob_at(src, post_off, post_len, "post") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let plate = match blob_at(src, plate_off, plate_len, "plate") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let repeatable = match blob_at(src, repeat_off, repeat_len, "repeatable") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let fields = code::CommentFields {
            eol,
            pre,
            post,
            plate,
            repeatable,
        };
        let body = match code::encode_comment(&fields) {
            Ok(body) => body,
            Err(error) => return malformed_at("Comments", key, error),
        };
        put_encoded(table, key, &body, out_root_buffer_id, out_inserted)
    })
}

#[no_mangle]
pub extern "C" fn gn_code_comment_delete(
    table: u64,
    key: i64,
    out_root_buffer_id: *mut i32,
    out_deleted: *mut u8,
) -> i32 {
    ffi_body!({
        delete_encoded(table, key, out_root_buffer_id, out_deleted)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ffi_bmgr::gn_bmgr_open;
    use crate::db::ffi_table::{gn_table_open, gn_table_put};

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

    // ---- M2 write path ----

    /// Read a raw row body. A NULL buffer probes the length and answers
    /// `GN_E_BUFFER_TOO_SMALL` with `*out_len` filled (an empty body is `GN_OK`),
    /// so the probe status is checked explicitly rather than assumed.
    fn get_body_raw(t: u64, k: i64) -> Option<Vec<u8>> {
        let mut cap = 0i32;
        let mut found = 0u8;
        let probe = unsafe {
            crate::db::ffi_table::gn_table_get(
                t,
                k,
                std::ptr::null_mut(),
                0,
                &mut cap,
                &mut found,
            )
        };
        assert!(
            probe == GN_OK || probe == GN_E_BUFFER_TOO_SMALL,
            "probe returned {probe}"
        );
        if found == 0 {
            return None;
        }
        if cap == 0 {
            return Some(Vec::new());
        }
        let mut buf = vec![0u8; cap as usize];
        assert_eq!(
            unsafe {
                crate::db::ffi_table::gn_table_get(
                    t,
                    k,
                    buf.as_mut_ptr(),
                    cap,
                    &mut cap,
                    &mut found,
                )
            },
            GN_OK
        );
        buf.truncate(cap as usize);
        Some(buf)
    }

    #[test]
    fn inst_put_writes_the_same_bytes_as_java() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]); // INT, BYTE
        let (mut root, mut ins) = (-1i32, 0u8);
        assert_eq!(
            unsafe { gn_code_inst_put(t, 100, 42, 0xA5, &mut root, &mut ins) },
            0
        );
        assert_eq!(ins, 1, "first put is an insert");
        assert_eq!(get_body_raw(t, 100).unwrap(), vec![0, 0, 0, 42, 0xA5]);

        // Round-trips through the reader unchanged.
        let mut out = empty_inst(0);
        assert_eq!(unsafe { gn_code_inst_get(t, 100, &mut out) }, 0);
        assert_eq!((out.found, out.proto_id, out.flags), (1, 42, 0xA5));

        // Second put is an update, not an insert.
        assert_eq!(
            unsafe { gn_code_inst_put(t, 100, 7, 0x00, &mut root, &mut ins) },
            0
        );
        assert_eq!(ins, 0, "second put replaces");
        assert_eq!(get_body_raw(t, 100).unwrap(), vec![0, 0, 0, 7, 0]);
    }

    #[test]
    fn data_put_writes_the_same_bytes_as_java() {
        let bm = open_bmgr();
        let t = open_table(bm, &[3]); // LONG (fixed 8 bytes)
        let (mut root, mut ins) = (-1i32, 0u8);
        assert_eq!(
            unsafe { gn_code_data_put(t, 200, 0x0102_0304_0506_0708, &mut root, &mut ins) },
            0
        );
        assert_eq!(ins, 1);
        assert_eq!(
            get_body_raw(t, 200).unwrap(),
            vec![1, 2, 3, 4, 5, 6, 7, 8]
        );
        let mut out = empty_data(0);
        assert_eq!(unsafe { gn_code_data_get(t, 200, &mut out) }, 0);
        assert_eq!((out.found, out.datatype_id), (1, 0x0102_0304_0506_0708));
    }

    /// The strongest form of the equivalence claim: take a real Java row, decode
    /// it, feed the decoded fields back through `gn_code_comment_put`, and the
    /// stored body must be byte-identical. Anything the encoder got wrong
    /// (field order, null spelling, length width) shows up here.
    #[test]
    fn comment_put_reproduces_a_real_java_row_byte_for_byte() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4, 4, 4, 4, 4]); // five STRING (variable length)
        // COMMENT_BODY from code.rs: EOL=null, PRE="", POST="中", PLATE="a",
        // REPEATABLE=null.
        let original = vec![
            0xFF, 0xFF, 0xFF, 0xFF, // eol = -1
            0x00, 0x00, 0x00, 0x00, // pre = ""
            0x00, 0x00, 0x00, 0x03, 0xE4, 0xB8, 0xAD, // post = "中"
            0x00, 0x00, 0x00, 0x01, 0x61, // plate = "a"
            0xFF, 0xFF, 0xFF, 0xFF, // repeatable = -1
        ];
        put(t, 300, &original);

        // Read it back the way a Java caller would.
        let mut meta = empty_comment(0);
        let mut buf = vec![0u8; 64];
        let (mut used, mut required) = (0i32, 0i32);
        assert_eq!(
            unsafe {
                gn_code_comment_get(
                    t,
                    300,
                    &mut meta,
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    &mut used,
                    &mut required,
                )
            },
            0
        );
        // POST "中" is 3 bytes and PLATE "a" is 1; PRE is empty and the other two
        // are null, so the caller's buffer only needs those 4 bytes.
        assert_eq!((meta.found, used, required), (1, 4, 4));

        // Feed those exact fields back in and compare the stored body.
        let (mut root, mut ins) = (-1i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_comment_put(
                    t, 300, meta.eol_off, meta.eol_len, meta.pre_off, meta.pre_len,
                    meta.post_off, meta.post_len, meta.plate_off, meta.plate_len,
                    meta.repeat_off, meta.repeat_len, buf.as_ptr(), used, &mut root, &mut ins,
                )
            },
            0
        );
        assert_eq!(ins, 0, "same key, so it replaces");
        assert_eq!(get_body_raw(t, 300).unwrap(), original);
    }

    #[test]
    fn comment_put_accepts_null_and_empty_distinctly() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4, 4, 4, 4, 4]); // five STRING
        let (mut root, mut ins) = (-1i32, 0u8);
        // All five null: len = -1, offsets ignored.
        assert_eq!(
            unsafe {
                gn_code_comment_put(
                    t, 400, 0, -1, 0, -1, 0, -1, 0, -1, 0, -1,
                    std::ptr::null(), 0, &mut root, &mut ins,
                )
            },
            0
        );
        assert_eq!(get_body_raw(t, 400).unwrap(), vec![0xFFu8; 20]);

        // All five empty: len = 0, which is NOT null.
        assert_eq!(
            unsafe {
                gn_code_comment_put(
                    t, 401, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    std::ptr::null(), 0, &mut root, &mut ins,
                )
            },
            0
        );
        assert_eq!(get_body_raw(t, 401).unwrap(), vec![0u8; 20]);

        let mut out = empty_comment(0);
        let mut buf = vec![0u8; 8];
        let (mut used, mut required) = (0i32, 0i32);
        assert_eq!(
            unsafe {
                gn_code_comment_get(
                    t, 400, &mut out, buf.as_mut_ptr(), 8, &mut used, &mut required,
                )
            },
            0
        );
        assert_eq!((out.eol_len, out.pre_len, out.repeat_len), (-1, -1, -1));
        assert_eq!(
            unsafe {
                gn_code_comment_get(
                    t, 401, &mut out, buf.as_mut_ptr(), 8, &mut used, &mut required,
                )
            },
            0
        );
        assert_eq!((out.eol_len, out.pre_len, out.repeat_len), (0, 0, 0));
    }

    #[test]
    fn comment_put_rejects_out_of_range_slices() {
        let bm = open_bmgr();
        let t = open_table(bm, &[4, 4, 4, 4, 4]); // five STRING
        let (mut root, mut ins) = (-1i32, 0u8);
        let src = b"abc";
        // len 4 with off 0 needs 4 bytes but only 3 are there.
        assert_eq!(
            unsafe {
                gn_code_comment_put(
                    t, 500, 0, 4, 0, -1, 0, -1, 0, -1, 0, -1,
                    src.as_ptr(), 3, &mut root, &mut ins,
                )
            },
            GN_E_ILLEGAL_ARG
        );
        // Negative offset is refused rather than wrapped.
        assert_eq!(
            unsafe {
                gn_code_comment_put(
                    t, 500, -1, 1, 0, -1, 0, -1, 0, -1, 0, -1,
                    src.as_ptr(), 3, &mut root, &mut ins,
                )
            },
            GN_E_ILLEGAL_ARG
        );
        // Nothing was written by either refusal.
        assert!(get_body_raw(t, 500).is_none());
        assert_eq!((root, ins), (-1, 0));
    }

    #[test]
    fn delete_removes_the_row_and_reports_the_flag() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        let (mut root, mut ins) = (-1i32, 0u8);
        assert_eq!(
            unsafe { gn_code_inst_put(t, 600, 1, 0, &mut root, &mut ins) },
            0
        );
        assert!(get_body_raw(t, 600).is_some());

        let (mut droot, mut del) = (-1i32, 0u8);
        assert_eq!(
            unsafe { gn_code_inst_delete(t, 600, &mut droot, &mut del) },
            0
        );
        assert_eq!(del, 1, "the row existed");
        assert!(get_body_raw(t, 600).is_none());

        // Deleting again is a no-op, not an error.
        assert_eq!(
            unsafe { gn_code_inst_delete(t, 600, &mut droot, &mut del) },
            0
        );
        assert_eq!(del, 0, "second delete reports nothing removed");
    }

    #[test]
    fn delete_rejects_a_null_out_pointer_before_touching_the_tree() {
        let bm = open_bmgr();
        let t = open_table(bm, &[3]); // LONG
        let (mut root, mut ins) = (-1i32, 0u8);
        assert_eq!(
            unsafe { gn_code_data_put(t, 700, 5, &mut root, &mut ins) },
            0
        );
        let mut del = 0u8;
        assert_eq!(
            unsafe { gn_code_data_delete(t, 700, std::ptr::null_mut(), &mut del) },
            GN_E_ILLEGAL_ARG
        );
        assert!(get_body_raw(t, 700).is_some(), "row must survive");
    }
}
