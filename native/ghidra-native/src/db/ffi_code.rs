//! `gn_code_*` C ABI — read-only LS-2 `code` projections (M1).
//!
//! The five code tables are read through the existing `gn_table_*` handles.
//! Bodies are decoded in Rust from the same flat `DBRecord.write` byte string,
//! so Java never builds a `DBRecord` for a projection read. Cursor handles are
//! family `0x02` (DA68); table handles remain the existing `gn_table_*` values.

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
}
