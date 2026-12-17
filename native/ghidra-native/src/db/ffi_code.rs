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

/// LS-5a M2: decoded `Category` body; `name_len == -1` is a null column.
/// repr(C) layout (16 B): name pair@0/4, parent@8 (8-aligned).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtCategoryFields {
    pub name_off: i32,
    pub name_len: i32,
    pub parent: i64,
}

/// LS-5a M2: decoded `ArchiveIDs` body; a blob `len == -1` is null.
/// repr(C) layout (40 B): domain pair@0/4, name pair@8/12, type_b@16,
/// pad0@17..23, last_sync@24 (8-aligned), dirty@32, pad1@33..39.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtArchiveFields {
    pub domain_off: i32,
    pub domain_len: i32,
    pub name_off: i32,
    pub name_len: i32,
    pub type_b: u8,
    pub pad0: [u8; 7],
    pub last_sync: i64,
    pub dirty: u8,
    pub pad1: [u8; 7],
}

/// LS-5a M2 second leg: decoded `Composite Data Types` body (13 columns);
/// a blob `len == -1` is null. repr(C) layout (88 B): name pair@0/4,
/// comment pair@8/12, is_union@16, pad0@17..23, category_id@24,
/// length@32, alignment@36, num_components@40, pad1@44..47,
/// source_archive_id@48, source_data_type_id@56, source_sync_time@64,
/// last_change_time@72, pack@80, min_align@84. Field order mirrors the
/// body column order; pinned by `dt_composite_fields_layout_is_pinned`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtCompositeFields {
    pub name_off: i32,
    pub name_len: i32,
    pub comment_off: i32,
    pub comment_len: i32,
    pub is_union: u8,
    pub pad0: [u8; 7],
    pub category_id: i64,
    pub length: i32,
    pub alignment: i32,
    pub num_components: i32,
    pub pad1: [u8; 4],
    pub source_archive_id: i64,
    pub source_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
    pub pack: i32,
    pub min_align: i32,
}

/// LS-5a M2 second leg: decoded `Component Data Types` body (7 columns);
/// a blob `len == -1` is null. repr(C) layout (48 B): parent@0,
/// offset@8, pad0@12..15, data_type_id@16, field_name pair@24/28,
/// comment pair@32/36, component_size@40, ordinal@44. Field order
/// mirrors the body column order; pinned by
/// `dt_component_fields_layout_is_pinned`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtComponentFields {
    pub parent: i64,
    pub offset: i32,
    pub pad0: [u8; 4],
    pub data_type_id: i64,
    pub field_name_off: i32,
    pub field_name_len: i32,
    pub comment_off: i32,
    pub comment_len: i32,
    pub component_size: i32,
    pub ordinal: i32,
}

/// LS-5b M2: decoded `Typedefs` body (8 columns: LONG | SHORT | STRING |
/// LONG | LONG | LONG | LONG | LONG); `name_len == -1` is a null column.
/// repr(C) layout (64 B): data_type_id@0, flags@8 (i16), pad@10..11,
/// name pair@12/16, category_id@24, source_archive_id@32,
/// universal_data_type_id@40, source_sync_time@48, last_change_time@56.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtLeafTypedefFields {
    pub data_type_id: i64,
    pub flags: i16,
    pub pad0: [u8; 2],
    pub name_off: i32,
    pub name_len: i32,
    pub category_id: i64,
    pub source_archive_id: i64,
    pub universal_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
}

/// LS-5b M2: decoded `Pointers` body (3 columns: LONG | LONG | BYTE).
/// repr(C) layout (24 B): data_type_id@0, category_id@8, length@16,
/// pad1@17..23.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtLeafPointerFields {
    pub data_type_id: i64,
    pub category_id: i64,
    pub length: u8,
    pub pad0: [u8; 7],
}

/// LS-5b M2: decoded `Arrays` body (4 columns: LONG | INT | INT | LONG).
/// repr(C) layout (32 B): data_type_id@0, dimension@8, length@12,
/// pad0@16..23, category_id@24 (i64, 8-aligned).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtLeafArrayFields {
    pub data_type_id: i64,
    pub dimension: i32,
    pub length: i32,
    pub pad0: [u8; 8],
    pub category_id: i64,
}

/// LS-5b M2: decoded `Enumeration Data Types` body (8 columns: STRING |
/// STRING | LONG | BYTE | LONG | LONG | LONG | LONG); a blob
/// `len == -1` is null. repr(C) layout (72 B): name pair@0/4, comment
/// pair@8/12, category_id@16 (aligned down from 16: i64 needs 8-align,
/// lands @16), size@24, pad0@25..31, source_archive_id@32,
/// source_data_type_id@40, source_sync_time@48, last_change_time@56.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtLeafEnumFields {
    pub name_off: i32,
    pub name_len: i32,
    pub comment_off: i32,
    pub comment_len: i32,
    pub category_id: i64,
    pub size: u8,
    pub pad0: [u8; 7],
    pub source_archive_id: i64,
    pub source_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
}

/// LS-5b M2: decoded `Enumeration Data Type Values` body (4 columns:
/// STRING | LONG | LONG | STRING); a blob `len == -1` is null.
/// repr(C) layout (40 B): name pair@0/4, value@8, enum_id@16,
/// comment pair@24/28, pad0@32..39.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtLeafEnumValueFields {
    pub name_off: i32,
    pub name_len: i32,
    pub value: i64,
    pub enum_id: i64,
    pub comment_off: i32,
    pub comment_len: i32,
    pub pad0: [u8; 8],
}

/// LS-5b M2: decoded `Built-in datatypes` body (3 columns: STRING |
/// STRING | LONG); a blob `len == -1` is null. repr(C) layout (24 B):
/// name pair@0/4, class_name pair@8/12, category_id@16.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnDtLeafBuiltinFields {
    pub name_off: i32,
    pub name_len: i32,
    pub class_name_off: i32,
    pub class_name_len: i32,
    pub category_id: i64,
}

use super::code;
use super::ffi_mem;
use super::table::{self, Bounds, Direction};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

const GN_E_FAILURE: i32 = -1;
const GN_E_BUFFER_TOO_SMALL: i32 = -9;
/// Mission-local append-only code (`ghidra_native_db.h`): the `bm` memory
/// projection generation no longer matches `expected_gen` in a merge page.
const GN_E_STALE_SNAPSHOT: i32 = -10;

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
        // Cursor pages only ever decode; an encode-side error here means the
        // internal invariant broke. Answer -9 rather than a false "corrupt
        // body" so the anomaly stays visible in logs.
        code::ProjectError::MalformedOut(what) => {
            set_err(
                &format!("code {table_name} key {key}: unexpected encode error ({what})"),
                GN_E_BUFFER_TOO_SMALL,
            );
            GN_E_BUFFER_TOO_SMALL
        }
    }
}

/// Guard a length that crosses the FFI boundary as `i32`: anything above
/// `i32::MAX` is refused (`GN_E_ILLEGAL_ARG`) instead of silently truncating.
fn check_i32_len(len: usize) -> Result<i32, i32> {
    i32::try_from(len).map_err(|_| illegal("length exceeds i32 range"))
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
fn put_blob(dst: &mut [u8], at: &mut usize, src: Option<&[u8]>) -> Result<(i32, i32), i32> {
    match src {
        None => Ok((0, -1)),
        Some(bytes) => {
            if *at + bytes.len() > dst.len() {
                return Err(GN_E_BUFFER_TOO_SMALL);
            }
            let off = check_i32_len(*at)?;
            let len = check_i32_len(bytes.len())?;
            dst[*at..*at + bytes.len()].copy_from_slice(bytes);
            *at += bytes.len();
            Ok((off, len))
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

// Ns assessment (no behavior change this round): one global lock guards the
// whole registry, and `cursor_page` holds it across engine page fills
// (`next_page_limited`), so a slow table stalls every code cursor. A panic
// poisons the lock; `into_inner` recovers the (possibly inconsistent) map
// rather than failing every later call. Future work: per-cursor locks or
// fill-then-relock, plus a poison policy decision.
fn cursor_lock() -> MutexGuard<'static, HashMap<u64, ProjCursor>> {
    CURSORS.lock().unwrap_or_else(|error| error.into_inner())
}

fn is_code_cursor(handle: u64) -> bool {
    handle != 0 && (handle >> 56) == CODE_FAMILY
}

/// Pure cursor-handle encoder (R1): bits 32..56 hold the low 24 bits of the
/// mint counter `n` (the registry slot), bits 0..24 hold the next 24 bits
/// (the generation). Two handles minted `2^24` apart share a slot but differ
/// in generation, so a stale handle can never alias the live cursor that
/// reused its slot. `NEXT_CURSOR` starts at 1, so generation 0 is never
/// minted in practice.
fn encode_cursor_id(n: u64) -> u64 {
    (CODE_FAMILY << 56) | ((n & 0x00FF_FFFF) << 32) | ((n >> 24) & 0x00FF_FFFF)
}

fn cursor_id() -> u64 {
    encode_cursor_id(NEXT_CURSOR.fetch_add(1, Ordering::Relaxed))
}

fn bad_handle() -> i32 {
    set_err("bad code cursor handle", GN_E_BAD_HANDLE);
    GN_E_BAD_HANDLE
}

fn open_code_cursor(table: u64, ranges: *const i64, range_count: i32, out_cursor: *mut u64) -> i32 {
    let out_cursor = match require_out(out_cursor) {
        Ok(pointer) => pointer,
        Err(code) => return code,
    };
    if range_count < 0 {
        return illegal("negative range count");
    }
    // R4: refuse absurd counts before any deref/allocation. 1<<20 ranges is
    // far above any real listing (and matches the merge/alloc ceilings used
    // elsewhere in this layer).
    if range_count > (1 << 20) {
        return illegal("range count exceeds ceiling");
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
        // R5-3 contract: reversed pairs (min > max) are silently dropped; a
        // cursor whose ranges all drop is simply done (first page is empty
        // with OK). Contrast the merge page below, which rejects lo > hi.
        if min <= max {
            pairs.push((min, max));
        }
    }
    let done = pairs.is_empty();
    let handle = cursor_id();
    // R1 invariant: `insert` must never silently overwrite a live cursor.
    // With the generation in the handle this needs ~2^48 mints to collide,
    // but if it ever happens the displaced cursor's engine is closed here
    // (same cleanup as `close_cursor`) instead of leaking.
    let displaced = cursor_lock().insert(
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
    if let Some(mut old) = displaced {
        if let Some(engine) = old.engine.take() {
            let _ = table::close_cursor(engine);
        }
    }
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
                    // R5-4: a failed engine open means the table is gone
                    // (closed/disposed). Remove the projection cursor from
                    // the registry so later calls answer GN_E_BAD_HANDLE
                    // (-100) instead of an empty-but-successful page.
                    let handle = cursor;
                    drop(c);
                    if let Some(mut dead) = cursors.remove(&handle) {
                        if let Some(engine) = dead.engine.take() {
                            let _ = table::close_cursor(engine);
                        }
                    }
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
                        let next_cap = (required.max(1) as usize).max(raw_cap.saturating_mul(2));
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
                // R5-6: a single entry larger than i32::MAX cannot be
                // reported faithfully; refuse instead of truncating.
                let need = match check_i32_len(entry_len) {
                    Ok(n) => n,
                    Err(code) => return code,
                };
                unsafe {
                    *out_bytes = need;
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
        let body_len = match check_i32_len(body.len()) {
            Ok(n) => n,
            Err(code) => return code,
        };
        dst[written + 8..written + 12].copy_from_slice(&body_len.to_be_bytes());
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
        None => {
            // Ns: the entry being pushed back is lost with this call's
            // frame; leave a trace instead of failing silently.
            eprintln!("ghidra-native: push_front dropped an entry for missing cursor {cursor}");
            bad_handle()
        }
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

/// A `(ptr, len)` blob argument; `-1` is null, `0` is empty, anything below
/// `-1` is malformed input (`GN_E_ILLEGAL_ARG`), matching Java's writer.
fn blob_arg<'a>(ptr: *const u8, len: i32, what: &'static str) -> Result<Option<&'a [u8]>, i32> {
    if len == -1 {
        return Ok(None);
    }
    if len < -1 {
        return Err(illegal("blob length below -1"));
    }
    if len == 0 {
        return Ok(Some(&[]));
    }
    if ptr.is_null() {
        return Err(illegal(what));
    }
    Ok(Some(unsafe {
        std::slice::from_raw_parts(ptr, len as usize)
    }))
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
    match error {
        code::ProjectError::Malformed(what) => {
            set_err(
                &format!("code {table}: malformed body ({what})"),
                GN_E_FAILURE,
            );
            GN_E_FAILURE
        }
        // Encode side: the caller's buffer was too small → -9, so Java can
        // grow it and retry instead of treating the row as corrupt (-1).
        code::ProjectError::MalformedOut(what) => {
            set_err(
                &format!("code {table}: output buffer too small ({what})"),
                GN_E_BUFFER_TOO_SMALL,
            );
            GN_E_BUFFER_TOO_SMALL
        }
    }
}

/// `(offset, len)` of a blob inside `body`; null -> `(0, -1)`. Lengths that
/// do not fit `i32` answer `GN_E_ILLEGAL_ARG` via [`check_i32_len`] instead
/// of truncating (R5-6); in practice a body is at most one stored record.
fn blob_slice(body: &[u8], blob: Option<&[u8]>) -> Result<(i32, i32), i32> {
    match blob {
        None => Ok((0, -1)),
        Some(bytes) => {
            let start = bytes.as_ptr() as usize - body.as_ptr() as usize;
            Ok((check_i32_len(start)?, check_i32_len(bytes.len())?))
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
            set_err(
                "code Instructions: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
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
            set_err(
                "code Data: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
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
            set_err(
                "code Comments: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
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
        let (eol_off, eol_len) = match blob_slice(src, fields.eol) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (pre_off, pre_len) = match blob_slice(src, fields.pre) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (post_off, post_len) = match blob_slice(src, fields.post) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (plate_off, plate_len) = match blob_slice(src, fields.plate) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (repeat_off, repeat_len) = match blob_slice(src, fields.repeatable) {
            Ok(value) => value,
            Err(code) => return code,
        };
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
        let (bytes_off, bytes_len) = match blob_slice(src, bytes) {
            Ok(value) => value,
            Err(code) => return code,
        };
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
        let (off, len) = match blob_slice(src, text) {
            Ok(value) => value,
            Err(code) => return code,
        };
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
        let (data_off, data_len) = match blob_slice(src, fields.data) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (user_off, user_len) = match blob_slice(src, fields.user) {
            Ok(value) => value,
            Err(code) => return code,
        };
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

/* ==================== LS-5a M2 datatype codec ==================== */

#[no_mangle]
pub extern "C" fn gn_dt_parent_encode(
    parent: i64,
    child: i64,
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
        let n = match code::encode_parent(parent, child, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("ParentChild", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_parent_decode(
    body: *const u8,
    body_len: i32,
    out_parent: *mut i64,
    out_child: *mut i64,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let parent_out = match require_out(out_parent) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let child_out = match require_out(out_child) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let (parent, child) = match code::decode_parent(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("ParentChild", error),
        };
        unsafe {
            *parent_out = parent;
            *child_out = child;
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_category_encode(
    name: *const u8,
    name_len: i32,
    parent: i64,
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
        let fields = code::CategoryBody {
            name: match blob_arg(name, name_len, "null category name bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            parent,
        };
        let need = match code::category_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Category", error),
        };
        if need > dst.len() {
            set_err(
                "code Category: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_category(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Category", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_category_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtCategoryFields,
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
        let fields = match code::decode_category(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Category", error),
        };
        let (name_off, name_len) = match blob_slice(src, fields.name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtCategoryFields {
                name_off,
                name_len,
                parent: fields.parent,
            };
        }
        GN_OK
    })
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_dt_archive_encode(
    domain: *const u8,
    domain_len: i32,
    name: *const u8,
    name_len: i32,
    type_b: u8,
    last_sync: i64,
    dirty: u8,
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
        let fields = code::ArchiveBody {
            domain: match blob_arg(domain, domain_len, "null archive domain bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            name: match blob_arg(name, name_len, "null archive name bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            type_b,
            last_sync,
            dirty: dirty != 0,
        };
        let need = match code::archive_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("ArchiveIDs", error),
        };
        if need > dst.len() {
            set_err(
                "code ArchiveIDs: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_archive(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("ArchiveIDs", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_archive_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtArchiveFields,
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
        let fields = match code::decode_archive(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("ArchiveIDs", error),
        };
        let (domain_off, domain_len) = match blob_slice(src, fields.domain) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (name_off, name_len) = match blob_slice(src, fields.name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtArchiveFields {
                domain_off,
                domain_len,
                name_off,
                name_len,
                type_b: fields.type_b,
                pad0: [0; 7],
                last_sync: fields.last_sync,
                dirty: u8::from(fields.dirty),
                pad1: [0; 7],
            };
        }
        GN_OK
    })
}

/// LS-5a M2 second leg: encode one `Composite Data Types` body (13
/// columns, schema version 6, CompositeDBAdapterV5V6). Null STRINGs pass
/// a null segment with length -1; an empty STRING passes length 0.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_dt_composite_encode(
    name: *const u8,
    name_len: i32,
    comment: *const u8,
    comment_len: i32,
    is_union: u8,
    category_id: i64,
    length: i32,
    alignment: i32,
    num_components: i32,
    source_archive_id: i64,
    source_data_type_id: i64,
    source_sync_time: i64,
    last_change_time: i64,
    pack: i32,
    min_align: i32,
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
        let fields = code::CompositeBody {
            name: match blob_arg(name, name_len, "null composite name bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            comment: match blob_arg(comment, comment_len, "null composite comment bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            is_union: is_union != 0,
            category_id,
            length,
            alignment,
            num_components,
            source_archive_id,
            source_data_type_id,
            source_sync_time,
            last_change_time,
            pack,
            min_align,
        };
        let need = match code::composite_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Composite Data Types", error),
        };
        if need > dst.len() {
            set_err(
                "code Composite Data Types: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_composite(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Composite Data Types", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_composite_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtCompositeFields,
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
        let fields = match code::decode_composite(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Composite Data Types", error),
        };
        let (name_off, name_len) = match blob_slice(src, fields.name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (comment_off, comment_len) = match blob_slice(src, fields.comment) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtCompositeFields {
                name_off,
                name_len,
                comment_off,
                comment_len,
                is_union: u8::from(fields.is_union),
                pad0: [0; 7],
                category_id: fields.category_id,
                length: fields.length,
                alignment: fields.alignment,
                num_components: fields.num_components,
                pad1: [0; 4],
                source_archive_id: fields.source_archive_id,
                source_data_type_id: fields.source_data_type_id,
                source_sync_time: fields.source_sync_time,
                last_change_time: fields.last_change_time,
                pack: fields.pack,
                min_align: fields.min_align,
            };
        }
        GN_OK
    })
}

/// LS-5a M2 second leg: encode one `Component Data Types` body (7
/// columns, schema version 0, ComponentDBAdapterV0). Null STRINGs pass
/// a null segment with length -1; an empty STRING passes length 0.
#[no_mangle]
pub extern "C" fn gn_dt_component_encode(
    parent: i64,
    offset: i32,
    data_type_id: i64,
    field_name: *const u8,
    field_name_len: i32,
    comment: *const u8,
    comment_len: i32,
    component_size: i32,
    ordinal: i32,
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
        let fields = code::ComponentBody {
            parent,
            offset,
            data_type_id,
            field_name: match blob_arg(
                field_name,
                field_name_len,
                "null component field name bytes",
            ) {
                Ok(value) => value,
                Err(code) => return code,
            },
            comment: match blob_arg(comment, comment_len, "null component comment bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            size: component_size,
            ordinal,
        };
        let need = match code::component_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Component Data Types", error),
        };
        if need > dst.len() {
            set_err(
                "code Component Data Types: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_component(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Component Data Types", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_component_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtComponentFields,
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
        let fields = match code::decode_component(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Component Data Types", error),
        };
        let (field_name_off, field_name_len) = match blob_slice(src, fields.field_name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (comment_off, comment_len) = match blob_slice(src, fields.comment) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtComponentFields {
                parent: fields.parent,
                offset: fields.offset,
                pad0: [0; 4],
                data_type_id: fields.data_type_id,
                field_name_off,
                field_name_len,
                comment_off,
                comment_len,
                component_size: fields.size,
                ordinal: fields.ordinal,
            };
        }
        GN_OK
    })
}

/* ==================== LS-5b M2 datatype leaf codec ==================== */

/// LS-5b M2: encode one `Typedefs` body (8 columns, schema version 2,
/// TypedefDBAdapterV2). A null Name passes a null segment with length -1;
/// an empty Name passes length 0. Flags is a signed SHORT (2 bytes).
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_dt_leaf_typedef_encode(
    data_type_id: i64,
    flags: i16,
    name: *const u8,
    name_len: i32,
    category_id: i64,
    source_archive_id: i64,
    universal_data_type_id: i64,
    source_sync_time: i64,
    last_change_time: i64,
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
        let fields = code::LeafTypedefBody {
            data_type_id,
            flags,
            name: match blob_arg(name, name_len, "null typedef name bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            category_id,
            source_archive_id,
            universal_data_type_id,
            source_sync_time,
            last_change_time,
        };
        let need = match code::leaf_typedef_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Typedefs", error),
        };
        if need > dst.len() {
            set_err(
                "code Typedefs: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_leaf_typedef(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Typedefs", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_leaf_typedef_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtLeafTypedefFields,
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
        let fields = match code::decode_leaf_typedef(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Typedefs", error),
        };
        let (name_off, name_len) = match blob_slice(src, fields.name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtLeafTypedefFields {
                data_type_id: fields.data_type_id,
                flags: fields.flags,
                pad0: [0; 2],
                name_off,
                name_len,
                category_id: fields.category_id,
                source_archive_id: fields.source_archive_id,
                universal_data_type_id: fields.universal_data_type_id,
                source_sync_time: fields.source_sync_time,
                last_change_time: fields.last_change_time,
            };
        }
        GN_OK
    })
}

/// LS-5b M2: encode one `Pointers` body (3 columns, schema version 2,
/// PointerDBAdapterV2). Length is a signed BYTE.
#[no_mangle]
pub extern "C" fn gn_dt_leaf_pointer_encode(
    data_type_id: i64,
    category_id: i64,
    length: u8,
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
        let fields = code::LeafPointerBody {
            data_type_id,
            category_id,
            length,
        };
        let need = match code::leaf_pointer_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Pointers", error),
        };
        if need > dst.len() {
            set_err(
                "code Pointers: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_leaf_pointer(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Pointers", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_leaf_pointer_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtLeafPointerFields,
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
        let fields = match code::decode_leaf_pointer(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Pointers", error),
        };
        unsafe {
            *out = GnDtLeafPointerFields {
                data_type_id: fields.data_type_id,
                category_id: fields.category_id,
                length: fields.length,
                pad0: [0; 7],
            };
        }
        GN_OK
    })
}

/// LS-5b M2: encode one `Arrays` body (4 columns, schema version 1,
/// ArrayDBAdapterV1): Data Type ID, Dimension, Length, Cat ID.
#[no_mangle]
pub extern "C" fn gn_dt_leaf_array_encode(
    data_type_id: i64,
    dimension: i32,
    length: i32,
    category_id: i64,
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
        let fields = code::LeafArrayBody {
            data_type_id,
            dimension,
            length,
            category_id,
        };
        let need = match code::leaf_array_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Arrays", error),
        };
        if need > dst.len() {
            set_err(
                "code Arrays: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_leaf_array(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Arrays", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_leaf_array_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtLeafArrayFields,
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
        let fields = match code::decode_leaf_array(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Arrays", error),
        };
        unsafe {
            *out = GnDtLeafArrayFields {
                data_type_id: fields.data_type_id,
                dimension: fields.dimension,
                length: fields.length,
                pad0: [0; 8],
                category_id: fields.category_id,
            };
        }
        GN_OK
    })
}

/// LS-5b M2: encode one `Enumeration Data Types` body (8 columns, schema
/// version 1, EnumDBAdapterV1). Null STRINGs pass a null segment with
/// length -1; an empty STRING passes length 0. Size is a signed BYTE.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_dt_leaf_enum_encode(
    name: *const u8,
    name_len: i32,
    comment: *const u8,
    comment_len: i32,
    category_id: i64,
    size: u8,
    source_archive_id: i64,
    source_data_type_id: i64,
    source_sync_time: i64,
    last_change_time: i64,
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
        let fields = code::LeafEnumBody {
            name: match blob_arg(name, name_len, "null enum name bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            comment: match blob_arg(comment, comment_len, "null enum comment bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            category_id,
            size,
            source_archive_id,
            source_data_type_id,
            source_sync_time,
            last_change_time,
        };
        let need = match code::leaf_enum_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Enumeration Data Types", error),
        };
        if need > dst.len() {
            set_err(
                "code Enumeration Data Types: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_leaf_enum(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Enumeration Data Types", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_leaf_enum_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtLeafEnumFields,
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
        let fields = match code::decode_leaf_enum(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Enumeration Data Types", error),
        };
        let (name_off, name_len) = match blob_slice(src, fields.name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (comment_off, comment_len) = match blob_slice(src, fields.comment) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtLeafEnumFields {
                name_off,
                name_len,
                comment_off,
                comment_len,
                category_id: fields.category_id,
                size: fields.size,
                pad0: [0; 7],
                source_archive_id: fields.source_archive_id,
                source_data_type_id: fields.source_data_type_id,
                source_sync_time: fields.source_sync_time,
                last_change_time: fields.last_change_time,
            };
        }
        GN_OK
    })
}

/// LS-5b M2: encode one `Enumeration Data Type Values` body (4 columns,
/// schema version 1, EnumValueDBAdapterV1): Name, Value, Enum ID,
/// Comment. Null STRINGs pass a null segment with length -1.
#[no_mangle]
pub extern "C" fn gn_dt_leaf_enum_value_encode(
    name: *const u8,
    name_len: i32,
    value: i64,
    enum_id: i64,
    comment: *const u8,
    comment_len: i32,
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
        let fields = code::LeafEnumValueBody {
            name: match blob_arg(name, name_len, "null enum value name bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            value,
            enum_id,
            comment: match blob_arg(comment, comment_len, "null enum value comment bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
        };
        let need = match code::leaf_enum_value_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Enumeration Data Type Values", error),
        };
        if need > dst.len() {
            set_err(
                "code Enumeration Data Type Values: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_leaf_enum_value(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Enumeration Data Type Values", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_leaf_enum_value_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtLeafEnumValueFields,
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
        let fields = match code::decode_leaf_enum_value(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Enumeration Data Type Values", error),
        };
        let (name_off, name_len) = match blob_slice(src, fields.name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (comment_off, comment_len) = match blob_slice(src, fields.comment) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtLeafEnumValueFields {
                name_off,
                name_len,
                value: fields.value,
                enum_id: fields.enum_id,
                comment_off,
                comment_len,
                pad0: [0; 8],
            };
        }
        GN_OK
    })
}

/// LS-5b M2: encode one `Built-in datatypes` body (3 columns, schema
/// version 0, BuiltinDBAdapterV0): Name, Class Name, Category ID. Null
/// STRINGs pass a null segment with length -1.
#[no_mangle]
pub extern "C" fn gn_dt_leaf_builtin_encode(
    name: *const u8,
    name_len: i32,
    class_name: *const u8,
    class_name_len: i32,
    category_id: i64,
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
        let fields = code::LeafBuiltinBody {
            name: match blob_arg(name, name_len, "null builtin name bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            class_name: match blob_arg(class_name, class_name_len, "null builtin class name bytes")
            {
                Ok(value) => value,
                Err(code) => return code,
            },
            category_id,
        };
        let need = match code::leaf_builtin_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Built-in datatypes", error),
        };
        if need > dst.len() {
            set_err(
                "code Built-in datatypes: output buffer is too small",
                GN_E_BUFFER_TOO_SMALL,
            );
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_leaf_builtin(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Built-in datatypes", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_dt_leaf_builtin_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnDtLeafBuiltinFields,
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
        let fields = match code::decode_leaf_builtin(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Built-in datatypes", error),
        };
        let (name_off, name_len) = match blob_slice(src, fields.name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let (class_name_off, class_name_len) = match blob_slice(src, fields.class_name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        unsafe {
            *out = GnDtLeafBuiltinFields {
                name_off,
                name_len,
                class_name_off,
                class_name_len,
                category_id: fields.category_id,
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
 * equal the mirror generation or the call refuses (`-10`,
 * `GN_E_STALE_SNAPSHOT`, "generation changed") and the Java caller falls
 * back whole-iterator. A `bm` of 0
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
        // R5-3 contract: merge rejects reversed bounds (contrast the
        // iterator open above, which drops reversed ranges instead).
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
            set_err(
                "projection generation changed (stale snapshot)",
                GN_E_STALE_SNAPSHOT,
            );
            return GN_E_STALE_SNAPSHOT;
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
        // The two table streams clamp their start key up to `lo` inside
        // `read_one`; the projection stream must do the same or a resume point
        // below `lo` would surface a segment that starts before the page.
        while segments.get(mem_idx).map_or(false, |seg| seg.key_lo < lo) {
            mem_idx += 1;
        }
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
            let (key, rank, stream) = match code::pick_merge_next(&cands, cur_key, cur_rank) {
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
    // LS-5a M2 datatype fields, natural-alignment pinned:
    //   GnDtCategoryFields: name_off i32@0, name_len i32@4, parent i64@8, size 16.
    //   GnDtArchiveFields: domain_off i32@0, domain_len@4, name_off@8,
    //     name_len@12, type_b u8@16, pad0@17..23, last_sync i64@24, dirty u8@32,
    //     pad1@33..39, size 40.
    //   LS-5a M2 second leg (pinned separately below):
    //   GnDtCompositeFields: name_off i32@0, name_len@4, comment_off@8,
    //     comment_len@12, is_union u8@16, pad0@17..23, category_id i64@24,
    //     length@32, alignment@36, num_components@40, pad1@44..47,
    //     source_archive_id i64@48, source_data_type_id@56, source_sync_time@64,
    //     last_change_time@72, pack@80, min_align@84, size 88.
    //   GnDtComponentFields: parent i64@0, offset i32@8, pad0@12..15,
    //     data_type_id i64@16, field_name_off@24, field_name_len@28,
    //     comment_off@32, comment_len@36, component_size@40, ordinal@44,
    //     size 48.
    #[test]
    fn dt_fields_layout_is_pinned() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<GnDtCategoryFields>(), 16);
        assert_eq!(offset_of!(GnDtCategoryFields, name_off), 0);
        assert_eq!(offset_of!(GnDtCategoryFields, name_len), 4);
        assert_eq!(offset_of!(GnDtCategoryFields, parent), 8);
        assert_eq!(size_of::<GnDtArchiveFields>(), 40);
        assert_eq!(offset_of!(GnDtArchiveFields, domain_off), 0);
        assert_eq!(offset_of!(GnDtArchiveFields, domain_len), 4);
        assert_eq!(offset_of!(GnDtArchiveFields, name_off), 8);
        assert_eq!(offset_of!(GnDtArchiveFields, name_len), 12);
        assert_eq!(offset_of!(GnDtArchiveFields, type_b), 16);
        assert_eq!(offset_of!(GnDtArchiveFields, pad0), 17);
        assert_eq!(offset_of!(GnDtArchiveFields, last_sync), 24);
        assert_eq!(offset_of!(GnDtArchiveFields, dirty), 32);
        assert_eq!(offset_of!(GnDtArchiveFields, pad1), 33);
    }

    #[test]
    fn dt_composite_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtCompositeFields>(), 88);
        assert_eq!(align_of::<GnDtCompositeFields>(), 8);
        assert_eq!(offset_of!(GnDtCompositeFields, name_off), 0);
        assert_eq!(offset_of!(GnDtCompositeFields, name_len), 4);
        assert_eq!(offset_of!(GnDtCompositeFields, comment_off), 8);
        assert_eq!(offset_of!(GnDtCompositeFields, comment_len), 12);
        assert_eq!(offset_of!(GnDtCompositeFields, is_union), 16);
        assert_eq!(offset_of!(GnDtCompositeFields, pad0), 17);
        assert_eq!(offset_of!(GnDtCompositeFields, category_id), 24);
        assert_eq!(offset_of!(GnDtCompositeFields, length), 32);
        assert_eq!(offset_of!(GnDtCompositeFields, alignment), 36);
        assert_eq!(offset_of!(GnDtCompositeFields, num_components), 40);
        assert_eq!(offset_of!(GnDtCompositeFields, pad1), 44);
        assert_eq!(offset_of!(GnDtCompositeFields, source_archive_id), 48);
        assert_eq!(offset_of!(GnDtCompositeFields, source_data_type_id), 56);
        assert_eq!(offset_of!(GnDtCompositeFields, source_sync_time), 64);
        assert_eq!(offset_of!(GnDtCompositeFields, last_change_time), 72);
        assert_eq!(offset_of!(GnDtCompositeFields, pack), 80);
        assert_eq!(offset_of!(GnDtCompositeFields, min_align), 84);
    }

    #[test]
    fn dt_component_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtComponentFields>(), 48);
        assert_eq!(align_of::<GnDtComponentFields>(), 8);
        assert_eq!(offset_of!(GnDtComponentFields, parent), 0);
        assert_eq!(offset_of!(GnDtComponentFields, offset), 8);
        assert_eq!(offset_of!(GnDtComponentFields, pad0), 12);
        assert_eq!(offset_of!(GnDtComponentFields, data_type_id), 16);
        assert_eq!(offset_of!(GnDtComponentFields, field_name_off), 24);
        assert_eq!(offset_of!(GnDtComponentFields, field_name_len), 28);
        assert_eq!(offset_of!(GnDtComponentFields, comment_off), 32);
        assert_eq!(offset_of!(GnDtComponentFields, comment_len), 36);
        assert_eq!(offset_of!(GnDtComponentFields, component_size), 40);
        assert_eq!(offset_of!(GnDtComponentFields, ordinal), 44);
    }

    // LS-5b M2 leaf layouts (measured with offset_of on the repr(C) structs
    // above; see each struct's doc comment for the annotated map):
    //   GnDtLeafTypedefFields: data_type_id i64@0, flags i16@8, pad0@10..11,
    //     name_off@12, name_len@16, category_id@24, source_archive_id@32,
    //     universal_data_type_id@40, source_sync_time@48,
    //     last_change_time@56, size 64.
    //   GnDtLeafPointerFields: data_type_id@0, category_id@8, length@16,
    //     pad0@17..23, size 24.
    //   GnDtLeafArrayFields: data_type_id@0, dimension@8, length@12,
    //     pad0@16..23, category_id@24, size 32.
    //   GnDtLeafEnumFields: name pair@0/4, comment pair@8/12,
    //     category_id@16, size@24, pad0@25..31, source_archive_id@32,
    //     source_data_type_id@40, source_sync_time@48,
    //     last_change_time@56, size 64.
    //   GnDtLeafEnumValueFields: name pair@0/4, value@8, enum_id@16,
    //     comment pair@24/28, pad0@32..39, size 40.
    //   GnDtLeafBuiltinFields: name pair@0/4, class_name pair@8/12,
    //     category_id@16, size 24.
    #[test]
    fn dt_leaf_typedef_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtLeafTypedefFields>(), 64);
        assert_eq!(align_of::<GnDtLeafTypedefFields>(), 8);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, data_type_id), 0);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, flags), 8);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, pad0), 10);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, name_off), 12);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, name_len), 16);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, category_id), 24);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, source_archive_id), 32);
        assert_eq!(
            offset_of!(GnDtLeafTypedefFields, universal_data_type_id),
            40
        );
        assert_eq!(offset_of!(GnDtLeafTypedefFields, source_sync_time), 48);
        assert_eq!(offset_of!(GnDtLeafTypedefFields, last_change_time), 56);
    }

    #[test]
    fn dt_leaf_pointer_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtLeafPointerFields>(), 24);
        assert_eq!(align_of::<GnDtLeafPointerFields>(), 8);
        assert_eq!(offset_of!(GnDtLeafPointerFields, data_type_id), 0);
        assert_eq!(offset_of!(GnDtLeafPointerFields, category_id), 8);
        assert_eq!(offset_of!(GnDtLeafPointerFields, length), 16);
        assert_eq!(offset_of!(GnDtLeafPointerFields, pad0), 17);
    }

    #[test]
    fn dt_leaf_array_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtLeafArrayFields>(), 32);
        assert_eq!(align_of::<GnDtLeafArrayFields>(), 8);
        assert_eq!(offset_of!(GnDtLeafArrayFields, data_type_id), 0);
        assert_eq!(offset_of!(GnDtLeafArrayFields, dimension), 8);
        assert_eq!(offset_of!(GnDtLeafArrayFields, length), 12);
        assert_eq!(offset_of!(GnDtLeafArrayFields, pad0), 16);
        assert_eq!(offset_of!(GnDtLeafArrayFields, category_id), 24);
    }

    #[test]
    fn dt_leaf_enum_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtLeafEnumFields>(), 64);
        assert_eq!(align_of::<GnDtLeafEnumFields>(), 8);
        assert_eq!(offset_of!(GnDtLeafEnumFields, name_off), 0);
        assert_eq!(offset_of!(GnDtLeafEnumFields, name_len), 4);
        assert_eq!(offset_of!(GnDtLeafEnumFields, comment_off), 8);
        assert_eq!(offset_of!(GnDtLeafEnumFields, comment_len), 12);
        assert_eq!(offset_of!(GnDtLeafEnumFields, category_id), 16);
        assert_eq!(offset_of!(GnDtLeafEnumFields, size), 24);
        assert_eq!(offset_of!(GnDtLeafEnumFields, pad0), 25);
        assert_eq!(offset_of!(GnDtLeafEnumFields, source_archive_id), 32);
        assert_eq!(offset_of!(GnDtLeafEnumFields, source_data_type_id), 40);
        assert_eq!(offset_of!(GnDtLeafEnumFields, source_sync_time), 48);
        assert_eq!(offset_of!(GnDtLeafEnumFields, last_change_time), 56);
    }

    #[test]
    fn dt_leaf_enum_value_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtLeafEnumValueFields>(), 40);
        assert_eq!(align_of::<GnDtLeafEnumValueFields>(), 8);
        assert_eq!(offset_of!(GnDtLeafEnumValueFields, name_off), 0);
        assert_eq!(offset_of!(GnDtLeafEnumValueFields, name_len), 4);
        assert_eq!(offset_of!(GnDtLeafEnumValueFields, value), 8);
        assert_eq!(offset_of!(GnDtLeafEnumValueFields, enum_id), 16);
        assert_eq!(offset_of!(GnDtLeafEnumValueFields, comment_off), 24);
        assert_eq!(offset_of!(GnDtLeafEnumValueFields, comment_len), 28);
        assert_eq!(offset_of!(GnDtLeafEnumValueFields, pad0), 32);
    }

    #[test]
    fn dt_leaf_builtin_fields_layout_is_pinned() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnDtLeafBuiltinFields>(), 24);
        assert_eq!(align_of::<GnDtLeafBuiltinFields>(), 8);
        assert_eq!(offset_of!(GnDtLeafBuiltinFields, name_off), 0);
        assert_eq!(offset_of!(GnDtLeafBuiltinFields, name_len), 4);
        assert_eq!(offset_of!(GnDtLeafBuiltinFields, class_name_off), 8);
        assert_eq!(offset_of!(GnDtLeafBuiltinFields, class_name_len), 12);
        assert_eq!(offset_of!(GnDtLeafBuiltinFields, category_id), 16);
    }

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

    // R3: every other repr(C) struct gets the same size/offset pin.
    // Hand-computed from the struct definitions (natural alignment):
    //   GnCodeInst: key i64@0, proto_id i32@8, flags u8@12, found u8@13,
    //               pad[2]@14, size 16 (align 8).
    //   GnCodeData: key i64@0, datatype_id i64@8, found u8@16, pad[7]@17,
    //               size 24.
    //   GnCodeComment: key i64@0, found i32@8, pairs i32@12,16,20,24,28,32,
    //               36,40,44,48, size 56.
    //   GnCodeProto: proto_id i64@0, address i64@8, bytes_off i32@16,
    //               bytes_len i32@20, in_delay_slot u8@24, found u8@25,
    //               pad[4]@26..29, size 32 (align 8 pads tail).
    //   GnCodeContext: key i64@0, off i32@8, len i32@12, found i32@16,
    //               size 24 (4 tail pad).
    //   GnCodeCommentFields: 10 x i32 @0,4,8,...,36, size 40.
    //   GnCodeProtoFields: bytes_off i32@0, bytes_len i32@4, address i64@8,
    //               in_delay_slot u8@16, pad[7]@17..23, size 24.
    //   GnCodeContextFields: off i32@0, len i32@4, pad i32@8, size 12.
    //   GnCodeUnitRow: key i64@0, ref_id i64@8, kind u8@16, flags u8@17,
    //               _pad[6]@18..23, size 24.
    #[test]
    fn repr_c_layouts_are_pinned() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<GnCodeInst>(), 16);
        assert_eq!(offset_of!(GnCodeInst, key), 0);
        assert_eq!(offset_of!(GnCodeInst, proto_id), 8);
        assert_eq!(offset_of!(GnCodeInst, flags), 12);
        assert_eq!(offset_of!(GnCodeInst, found), 13);
        assert_eq!(offset_of!(GnCodeInst, pad), 14);

        assert_eq!(size_of::<GnCodeData>(), 24);
        assert_eq!(offset_of!(GnCodeData, key), 0);
        assert_eq!(offset_of!(GnCodeData, datatype_id), 8);
        assert_eq!(offset_of!(GnCodeData, found), 16);
        assert_eq!(offset_of!(GnCodeData, pad), 17);

        assert_eq!(size_of::<GnCodeComment>(), 56);
        assert_eq!(offset_of!(GnCodeComment, key), 0);
        assert_eq!(offset_of!(GnCodeComment, found), 8);
        assert_eq!(offset_of!(GnCodeComment, eol_off), 12);
        assert_eq!(offset_of!(GnCodeComment, eol_len), 16);
        assert_eq!(offset_of!(GnCodeComment, pre_off), 20);
        assert_eq!(offset_of!(GnCodeComment, pre_len), 24);
        assert_eq!(offset_of!(GnCodeComment, post_off), 28);
        assert_eq!(offset_of!(GnCodeComment, post_len), 32);
        assert_eq!(offset_of!(GnCodeComment, plate_off), 36);
        assert_eq!(offset_of!(GnCodeComment, plate_len), 40);
        assert_eq!(offset_of!(GnCodeComment, repeat_off), 44);
        assert_eq!(offset_of!(GnCodeComment, repeat_len), 48);

        assert_eq!(size_of::<GnCodeProto>(), 32);
        assert_eq!(offset_of!(GnCodeProto, proto_id), 0);
        assert_eq!(offset_of!(GnCodeProto, address), 8);
        assert_eq!(offset_of!(GnCodeProto, bytes_off), 16);
        assert_eq!(offset_of!(GnCodeProto, bytes_len), 20);
        assert_eq!(offset_of!(GnCodeProto, in_delay_slot), 24);
        assert_eq!(offset_of!(GnCodeProto, found), 25);
        assert_eq!(offset_of!(GnCodeProto, pad), 26);

        assert_eq!(size_of::<GnCodeContext>(), 24);
        assert_eq!(offset_of!(GnCodeContext, key), 0);
        assert_eq!(offset_of!(GnCodeContext, off), 8);
        assert_eq!(offset_of!(GnCodeContext, len), 12);
        assert_eq!(offset_of!(GnCodeContext, found), 16);

        assert_eq!(size_of::<GnCodeCommentFields>(), 40);
        assert_eq!(offset_of!(GnCodeCommentFields, eol_off), 0);
        assert_eq!(offset_of!(GnCodeCommentFields, eol_len), 4);
        assert_eq!(offset_of!(GnCodeCommentFields, pre_off), 8);
        assert_eq!(offset_of!(GnCodeCommentFields, pre_len), 12);
        assert_eq!(offset_of!(GnCodeCommentFields, post_off), 16);
        assert_eq!(offset_of!(GnCodeCommentFields, post_len), 20);
        assert_eq!(offset_of!(GnCodeCommentFields, plate_off), 24);
        assert_eq!(offset_of!(GnCodeCommentFields, plate_len), 28);
        assert_eq!(offset_of!(GnCodeCommentFields, repeat_off), 32);
        assert_eq!(offset_of!(GnCodeCommentFields, repeat_len), 36);

        assert_eq!(size_of::<GnCodeProtoFields>(), 24);
        assert_eq!(offset_of!(GnCodeProtoFields, bytes_off), 0);
        assert_eq!(offset_of!(GnCodeProtoFields, bytes_len), 4);
        assert_eq!(offset_of!(GnCodeProtoFields, address), 8);
        assert_eq!(offset_of!(GnCodeProtoFields, in_delay_slot), 16);
        assert_eq!(offset_of!(GnCodeProtoFields, pad), 17);

        assert_eq!(size_of::<GnCodeContextFields>(), 12);
        assert_eq!(offset_of!(GnCodeContextFields, off), 0);
        assert_eq!(offset_of!(GnCodeContextFields, len), 4);
        assert_eq!(offset_of!(GnCodeContextFields, pad), 8);

        assert_eq!(size_of::<GnCodeUnitRow>(), 24);
        assert_eq!(offset_of!(GnCodeUnitRow, key), 0);
        assert_eq!(offset_of!(GnCodeUnitRow, ref_id), 8);
        assert_eq!(offset_of!(GnCodeUnitRow, kind), 16);
        assert_eq!(offset_of!(GnCodeUnitRow, flags), 17);
        assert_eq!(offset_of!(GnCodeUnitRow, _pad), 18);
    }

    // R1: the pure encoder must distinguish n from n + 2^24 (slot wrap),
    // keep the family byte, and split slot/gen exactly as documented.
    #[test]
    fn cursor_id_encoding_distinguishes_wrap_and_splits() {
        let a = encode_cursor_id(1);
        let b = encode_cursor_id(1 + (1u64 << 24));
        assert_ne!(
            a, b,
            "n and n+2^24 must encode differently (generation differs)"
        );
        assert_eq!(a >> 56, CODE_FAMILY);
        assert_eq!(b >> 56, CODE_FAMILY);
        assert_eq!((a >> 32) & 0x00FF_FFFF, 1, "slot of n=1");
        assert_eq!(a & 0x00FF_FFFF, 0, "gen of n=1");
        assert_eq!((b >> 32) & 0x00FF_FFFF, 1, "slot of n=1+2^24");
        assert_eq!(b & 0x00FF_FFFF, 1, "gen of n=1+2^24");
        let c = encode_cursor_id((5u64 << 24) | 7);
        assert_eq!((c >> 32) & 0x00FF_FFFF, 7);
        assert_eq!(c & 0x00FF_FFFF, 5);
        // Two live opens never alias (sanity through the atomic counter).
        assert_ne!(cursor_id(), cursor_id());
        assert!(is_code_cursor(encode_cursor_id(9)));
    }

    // R1/R5-4: a closed cursor handle stays dead (-100 on reuse).
    #[test]
    fn stale_cursor_handle_after_close_is_bad_handle() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        put_inst_range(t, 10..=10);
        let ranges = [10i64, 10];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        let stale = cur;
        assert_eq!(unsafe { gn_code_cursor_close(stale) }, 0);
        let mut raw = [0u8; 64];
        let (mut used, mut count, mut more) = (0i32, 4i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_cursor_page(
                    stale,
                    raw.as_mut_ptr(),
                    64,
                    &mut used,
                    &mut count,
                    &mut more,
                )
            },
            -100
        );
        let mut arr = [empty_inst(0); 1];
        let (mut n, mut m2) = (1i32, 0u8);
        assert_eq!(
            unsafe { gn_code_inst_iter_next(stale, arr.as_mut_ptr(), 1, &mut n, &mut m2) },
            -100
        );
    }

    // R4: an absurd range_count must be refused before any deref/allocation.
    #[test]
    fn open_rejects_huge_range_count_without_reading() {
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        let ranges = [10i64, 20];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), i32::MAX, &mut cur) },
            -4,
            "i32::MAX ranges must be refused by the ceiling, got rc above"
        );
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), (1 << 20) + 1, &mut cur) },
            -4
        );
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), -1, &mut cur) },
            -4
        );
    }

    // R5-1 (FFI side): blob lengths below -1 are illegal, -1 stays null.
    #[test]
    fn blob_arg_rejects_lengths_below_minus_one() {
        let byte = b'x';
        assert_eq!(blob_arg(&byte, -5, "test").unwrap_err(), -4);
        assert_eq!(blob_arg(&byte, -2, "test").unwrap_err(), -4);
        assert_eq!(blob_arg(&byte, -1, "test").unwrap(), None);
        assert_eq!(blob_arg(&byte, 0, "test").unwrap(), Some(&[][..]));
    }

    // R5-6: lengths that do not fit i32 must be refused, never truncated.
    #[test]
    fn i32_len_guard_refuses_overflow() {
        assert_eq!(check_i32_len(0).unwrap(), 0);
        assert_eq!(check_i32_len(42).unwrap(), 42);
        assert_eq!(check_i32_len(i32::MAX as usize).unwrap(), i32::MAX);
        assert_eq!(check_i32_len(i32::MAX as usize + 1).unwrap_err(), -4);
        assert_eq!(check_i32_len(usize::MAX).unwrap_err(), -4);
    }

    // R5-7: merge rejection paths each answer their documented code.
    #[test]
    fn merge_rejection_paths_answer_illegal_arg() {
        let bm = open_bmgr();
        let inst = open_table(bm, &[2, 0]);
        let data = open_table(bm, &[3]);
        let mut rows = [GnCodeUnitRow {
            key: 0,
            ref_id: 0,
            kind: 0,
            flags: 0,
            _pad: [0; 6],
        }; 2];
        let (mut count, mut more, mut nk, mut nr) = (0i32, 0u8, 0i64, 0u8);
        // cap == 0 and cap < 0.
        assert_eq!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    0,
                    100,
                    0,
                    code::MERGE_RESUME_START,
                    u64::MAX,
                    rows.as_mut_ptr(),
                    0,
                    &mut count,
                    &mut more,
                    &mut nk,
                    &mut nr,
                )
            },
            -4
        );
        assert_eq!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    0,
                    100,
                    0,
                    code::MERGE_RESUME_START,
                    u64::MAX,
                    rows.as_mut_ptr(),
                    -3,
                    &mut count,
                    &mut more,
                    &mut nk,
                    &mut nr,
                )
            },
            -4
        );
        // out null.
        assert_eq!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    0,
                    100,
                    0,
                    code::MERGE_RESUME_START,
                    u64::MAX,
                    std::ptr::null_mut(),
                    2,
                    &mut count,
                    &mut more,
                    &mut nk,
                    &mut nr,
                )
            },
            -4
        );
        // misaligned out (address +1).
        let misaligned = unsafe { (rows.as_mut_ptr() as *mut u8).add(1) } as *mut GnCodeUnitRow;
        assert_eq!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    0,
                    100,
                    0,
                    code::MERGE_RESUME_START,
                    u64::MAX,
                    misaligned,
                    2,
                    &mut count,
                    &mut more,
                    &mut nk,
                    &mut nr,
                )
            },
            -4
        );
        // lo > hi.
        assert_eq!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    101,
                    100,
                    0,
                    code::MERGE_RESUME_START,
                    u64::MAX,
                    rows.as_mut_ptr(),
                    2,
                    &mut count,
                    &mut more,
                    &mut nk,
                    &mut nr,
                )
            },
            -4
        );
        // resume_rank outside {0,1,2,255}.
        assert_eq!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    0,
                    100,
                    0,
                    3,
                    u64::MAX,
                    rows.as_mut_ptr(),
                    2,
                    &mut count,
                    &mut more,
                    &mut nk,
                    &mut nr,
                )
            },
            -4
        );
        assert_eq!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    0,
                    100,
                    0,
                    254,
                    u64::MAX,
                    rows.as_mut_ptr(),
                    2,
                    &mut count,
                    &mut more,
                    &mut nk,
                    &mut nr,
                )
            },
            -4
        );
    }

    // R2: a generation mismatch answers the dedicated -10, in all three
    // shapes: stale pinned gen, and a pinned gen against an empty (bm=0)
    // projection whose generation is 0.
    #[test]
    fn merge_stale_generation_answers_minus_ten() {
        use crate::db::ffi_mem::{
            gn_mem_attach, gn_mem_initialized_generation, gn_mem_set_block_addr,
            gn_mem_set_span_keys, GnMemSpanKey, GnMemSub,
        };
        let bm = open_bmgr();
        let inst = open_table(bm, &[2, 0]);
        let data = open_table(bm, &[3]);
        let subs = [GnMemSub {
            kind: 2,
            chain_id: -1,
            byte_len: 64,
            block_offset: 0,
            chain_base: 0,
        }];
        assert_eq!(unsafe { gn_mem_attach(bm, 1, subs.as_ptr(), 1) }, 0);
        assert_eq!(unsafe { gn_mem_set_block_addr(bm, 1, 0, 0, 5) }, 0);
        let keys = [GnMemSpanKey {
            key_lo: 100,
            key_hi: 164,
        }];
        assert_eq!(unsafe { gn_mem_set_span_keys(bm, 1, keys.as_ptr(), 1) }, 0);
        let mut gen = 0u64;
        assert_eq!(unsafe { gn_mem_initialized_generation(bm, &mut gen) }, 0);
        let mut rows = [GnCodeUnitRow {
            key: 0,
            ref_id: 0,
            kind: 0,
            flags: 0,
            _pad: [0; 6],
        }; 2];
        let (mut count, mut more, mut nk, mut nr) = (0i32, 0u8, 0i64, 0u8);
        let rc = unsafe {
            gn_code_unit_merge_page(
                inst,
                data,
                bm,
                0,
                200,
                0,
                code::MERGE_RESUME_START,
                gen + 999,
                rows.as_mut_ptr(),
                2,
                &mut count,
                &mut more,
                &mut nk,
                &mut nr,
            )
        };
        assert_eq!(
            rc, -10,
            "stale generation must answer GN_E_STALE_SNAPSHOT (-10)"
        );
        assert_eq!(rc, GN_E_STALE_SNAPSHOT);
        assert!(last_error().contains("generation"), "{}", last_error());
        // bm == 0 pins generation 0: a nonzero expectation is stale too.
        let rc0 = unsafe {
            gn_code_unit_merge_page(
                inst,
                data,
                0,
                0,
                200,
                0,
                code::MERGE_RESUME_START,
                7,
                rows.as_mut_ptr(),
                2,
                &mut count,
                &mut more,
                &mut nk,
                &mut nr,
            )
        };
        assert_eq!(rc0, -10);
        // u64::MAX still skips the check.
        let rc_ok = unsafe {
            gn_code_unit_merge_page(
                inst,
                data,
                0,
                0,
                200,
                0,
                code::MERGE_RESUME_START,
                u64::MAX,
                rows.as_mut_ptr(),
                2,
                &mut count,
                &mut more,
                &mut nk,
                &mut nr,
            )
        };
        assert_eq!(rc_ok, 0);
    }

    // R5-2 (FFI side): encode calls map MalformedOut to -9, decode calls keep
    // malformed bodies at -1, so Java can tell "grow buffer" from "bad body".
    #[test]
    fn encode_out_too_small_answers_minus_nine_decode_malformed_minus_one() {
        let mut out = [0u8; 4];
        let mut used = 0i32;
        assert_eq!(
            unsafe { gn_code_inst_encode(42, 0x40, out.as_mut_ptr(), 4, &mut used) },
            -9
        );
        assert_eq!(
            unsafe { gn_code_data_encode(42, out.as_mut_ptr(), 4, &mut used) },
            -9
        );
        let mut body4 = [0u8; 4];
        assert_eq!(
            unsafe {
                gn_code_comment_encode(
                    [b'x'].as_ptr(),
                    1,
                    std::ptr::null(),
                    -1,
                    std::ptr::null(),
                    -1,
                    std::ptr::null(),
                    -1,
                    std::ptr::null(),
                    -1,
                    body4.as_mut_ptr(),
                    4,
                    &mut used,
                )
            },
            -9
        );
        assert_eq!(
            unsafe {
                gn_code_proto_encode(
                    [0xDEu8].as_ptr(),
                    1,
                    0x1000,
                    0,
                    body4.as_mut_ptr(),
                    4,
                    &mut used,
                )
            },
            -9
        );
        assert_eq!(
            unsafe { gn_code_context_encode(b"abc".as_ptr(), 3, body4.as_mut_ptr(), 2, &mut used) },
            -9
        );
        assert_eq!(
            unsafe {
                gn_code_history_encode(
                    1,
                    0,
                    0,
                    0,
                    [b'x'].as_ptr(),
                    1,
                    std::ptr::null(),
                    -1,
                    2,
                    body4.as_mut_ptr(),
                    4,
                    &mut used,
                )
            },
            -9
        );
        // Decode of a truncated body stays -1 (not -9).
        let mut proto = 0i32;
        let mut flags = 0u8;
        let tiny = [0u8; 3];
        assert_eq!(
            unsafe { gn_code_inst_decode(tiny.as_ptr(), 3, &mut proto, &mut flags) },
            -1
        );
    }

    // R5-4: if the engine fails to open mid-iteration the cursor is removed,
    // so the next call answers -100 instead of an empty successful page.
    #[test]
    fn cursor_page_engine_open_failure_removes_cursor() {
        use crate::db::ffi_table::gn_table_dispose;
        let bm = open_bmgr();
        let t = open_table(bm, &[2, 0]);
        put_inst_range(t, 10..=20);
        let ranges = [10i64, 20];
        let mut cur = 0u64;
        assert_eq!(
            unsafe { gn_code_inst_iter_open(t, ranges.as_ptr(), 1, &mut cur) },
            0
        );
        // Kill the table underneath the lazy engine open; the first page
        // must fail and the cursor must be gone afterwards.
        assert_eq!(gn_table_dispose(t), 0);
        let mut raw = [0u8; 64];
        let (mut used, mut count, mut more) = (0i32, 4i32, 0u8);
        let rc = unsafe {
            gn_code_cursor_page(cur, raw.as_mut_ptr(), 64, &mut used, &mut count, &mut more)
        };
        assert_ne!(
            rc, 0,
            "page over a disposed table must fail, not return an empty page"
        );
        // Note: the engine answers the disposed table itself with -100, so
        // the first rc may already be -100; the invariant under test is
        // that it is never an empty successful page, and stays -100.
        // The first call zeroed *out_count (in-capacity slot); restore it so
        // the second call is a well-formed request and can only fail on the
        // missing cursor.
        count = 4;
        assert_eq!(
            unsafe {
                gn_code_cursor_page(cur, raw.as_mut_ptr(), 64, &mut used, &mut count, &mut more)
            },
            -100,
            "cursor must be removed after an engine-open failure"
        );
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
        assert_eq!(
            (out.key, out.found, out.proto_id, out.flags),
            (100, 1, 42, 0xA5)
        );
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
            GnMemSub {
                kind: 2,
                chain_id: -1,
                byte_len: 64,
                block_offset: 0,
                chain_base: 0,
            },
            GnMemSub {
                kind: 3,
                chain_id: -1,
                byte_len: 16,
                block_offset: 64,
                chain_base: 0,
            },
        ];
        assert_eq!(unsafe { gn_mem_attach(bm, 1, subs.as_ptr(), 2) }, 0);
        assert_eq!(unsafe { gn_mem_set_block_addr(bm, 1, 0, 0, 5) }, 0);
        let keys = [
            GnMemSpanKey {
                key_lo: 100,
                key_hi: 164,
            },
            GnMemSpanKey {
                key_lo: 164,
                key_hi: 180,
            },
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
            [
                (100, 0, 7, 0x40),
                (100, 1, 55, 0),
                (120, 1, 56, 0),
                (130, 0, 8, 0)
            ]
        );
        assert_eq!(more, 0);

        // Reversed bounds are illegal, not an empty page.
        let mut row = GnCodeUnitRow {
            key: 0,
            ref_id: 0,
            kind: 0,
            flags: 0,
            _pad: [0; 6],
        };
        let (mut c, mut m, mut k, mut r) = (0i32, 0u8, 0i64, 0u8);
        assert_ne!(
            unsafe {
                gn_code_unit_merge_page(
                    inst,
                    data,
                    bm,
                    200,
                    0,
                    0,
                    code::MERGE_RESUME_START,
                    u64::MAX,
                    &mut row,
                    1,
                    &mut c,
                    &mut m,
                    &mut k,
                    &mut r,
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
                gn_code_comment_get(
                    t,
                    1,
                    &mut meta,
                    bytes.as_mut_ptr(),
                    64,
                    &mut used,
                    &mut required,
                )
            },
            0
        );
        assert_eq!(meta.found, 1);
        assert_eq!((meta.eol_len, meta.pre_len, meta.post_len), (-1, 0, 3));
        assert_eq!((meta.plate_len, meta.repeat_len), (1, -1));
        assert_eq!(
            &bytes[meta.post_off as usize..(meta.post_off + 3) as usize],
            "中".as_bytes()
        );
        assert_eq!(
            &bytes[meta.plate_off as usize..(meta.plate_off + 1) as usize],
            b"a"
        );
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
                gn_code_comment_get(
                    t,
                    1,
                    &mut meta,
                    bytes.as_mut_ptr(),
                    1,
                    &mut used,
                    &mut required,
                )
            },
            -9
        );
        assert_eq!((meta.found, used, required), (0, 0, 4));

        let mut big = [0u8; 4];
        assert_eq!(
            unsafe {
                gn_code_comment_get(
                    t,
                    1,
                    &mut meta,
                    big.as_mut_ptr(),
                    4,
                    &mut used,
                    &mut required,
                )
            },
            0
        );
        assert_eq!((meta.found, used), (1, 4));
    }

    #[test]
    fn bad_handle_and_null_out() {
        let mut o = empty_inst(0);
        assert_eq!(unsafe { gn_code_inst_get(0, 1, &mut o) }, -100);
        assert_eq!(unsafe { gn_code_inst_get(1, 1, std::ptr::null_mut()) }, -4);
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
        assert_eq!(
            (meta[0].eol_len, meta[0].pre_len, meta[0].post_len),
            (-1, 0, 3)
        );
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
        put(
            t,
            7,
            &[0, 0, 0, 2, 0xde, 0xad, 0, 0, 0, 0, 0, 0, 0x10, 0, 1],
        );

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
