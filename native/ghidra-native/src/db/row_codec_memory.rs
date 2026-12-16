//! T1 LS-1 U1 (A02): V3 memory-block / sub-block row codec and helpers.
//!
//! Append-only product surface. The byte layouts mirror the Java V3 oracle in
//! `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java`
//! (§2 of `docs/programdb/design/t1-ls1-u1-blockrows-design.md`):
//!
//! - `Memory Blocks` body: three BE4-prefixed strings (NULL = -1), flags `u8`,
//!   start/length `BE8`, segment `BE4`. The primary key is not in the body.
//! - `Sub Memory Blocks`: exactly 37 bytes — parent `BE8`, type `u8`,
//!   length/offset/data2 `BE8`, data1 `BE4` (always 4 bytes even for the
//!   FileBytes layered ID that Java reads back with `getLongValue`).
//!
//! No existing struct or export changes: all symbols here are new.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use super::ffi_table::{gn_table_alloc_key, gn_table_get, gn_table_put};
use super::mem_mapped::GN_MEM_MAPPED_BAD_SCHEME;
use super::mem_struct::{encode_overlay_split_tail, is_one_to_one_byte_scheme};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

/// Body bytes are structurally invalid (bad length, bad field width, bad
/// persisted kind, or an overlong string length).
pub const GN_MEM_BAD_ROW: i32 = -14;
/// Reserved for a future sub-block key validation rule; not used by U1.
pub const GN_MEM_BAD_SUB_KEY: i32 = -15;
pub const GN_MEM_ILLEGAL_ARG: i32 = -2;
pub const GN_E_BUFFER_TOO_SMALL: i32 = -9;

const SUB_ROW_LEN: usize = 37;
const MAX_SUBS: i32 = 1 << 20;

/// One V3 `Memory Blocks` row. `*_len < 0` or a NULL pointer is SQL NULL.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct GnMemBlockRowV3 {
    pub name: *const u8,
    pub name_len: i32,
    pub comments: *const u8,
    pub comments_len: i32,
    pub source: *const u8,
    pub source_len: i32,
    pub flags: u8,
    pub start_addr: i64,
    pub length: i64,
    pub segment: i32,
}

/// One V3 `Sub Memory Blocks` row (fixed 37-byte body).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemSubRowV3 {
    pub parent_id: i64,
    pub kind: u8,
    pub length: i64,
    pub start_offset: i64,
    pub data1: i32,
    pub data2: i64,
}

/// Pure sub-block plan entry; same column order as [`GnMemSubRowV3`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemSubBlockSpec {
    pub parent_id: i64,
    pub kind: u8,
    pub length: i64,
    pub start_offset: i64,
    pub data1: i32,
    pub data2: i64,
}

impl From<&GnMemSubRowV3> for GnMemSubBlockSpec {
    fn from(row: &GnMemSubRowV3) -> Self {
        Self {
            parent_id: row.parent_id,
            kind: row.kind,
            length: row.length,
            start_offset: row.start_offset,
            data1: row.data1,
            data2: row.data2,
        }
    }
}

fn ffi_body<T>(body: impl FnOnce() -> T) -> T
where
    T: From<i32>,
{
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            T::from(GN_E_INTERNAL)
        }
    }
}

fn il(message: &str) -> i32 {
    set_err(message, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

fn mem_illegal(message: &str) -> i32 {
    set_err(message, GN_MEM_ILLEGAL_ARG);
    GN_MEM_ILLEGAL_ARG
}

fn bad_row(message: &str) -> i32 {
    set_err(message, GN_MEM_BAD_ROW);
    GN_MEM_BAD_ROW
}

fn report_len(rc: i32, required: usize, out: *mut i32) -> i32 {
    if !out.is_null() {
        // The capacity protocol always reports the exact required size.
        unsafe { *out = required as i32 };
    }
    rc
}

fn push_be4(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_be8(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_string(out: &mut Vec<u8>, ptr: *const u8, len: i32) -> Result<(), i32> {
    if len < 0 || ptr.is_null() {
        push_be4(out, -1);
        return Ok(());
    }
    let len = len as usize;
    push_be4(out, len as i32);
    if len == 0 {
        return Ok(());
    }
    out.extend_from_slice(unsafe { slice::from_raw_parts(ptr, len) });
    Ok(())
}

fn read_be4(body: &[u8], at: usize) -> Result<i32, i32> {
    let bytes = body
        .get(at..at + 4)
        .ok_or_else(|| bad_row("truncated BE4 field"))?;
    Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_be8(body: &[u8], at: usize) -> Result<i64, i32> {
    let bytes = body
        .get(at..at + 8)
        .ok_or_else(|| bad_row("truncated BE8 field"))?;
    Ok(i64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_string(body: &[u8], at: usize) -> Result<(*const u8, i32, usize), i32> {
    let len = read_be4(body, at)?;
    if len < 0 {
        return Ok((std::ptr::null(), -1, at + 4));
    }
    let len_usize = len as usize;
    let start = at + 4;
    let end = start
        .checked_add(len_usize)
        .ok_or_else(|| bad_row("string length overflow"))?;
    if end > body.len() {
        return Err(bad_row("string exceeds body"));
    }
    Ok((body[start..].as_ptr(), len, end))
}

/// Encode a V3 block row exactly as `DBRecordCodec` writes it.
#[no_mangle]
pub extern "C" fn gn_mem_encode_block_row_v3(
    row: *const GnMemBlockRowV3,
    out_body: *mut u8,
    out_cap: i32,
    out_len: *mut i32,
) -> i32 {
    ffi_body(|| {
        if row.is_null() || out_len.is_null() || out_cap < 0 {
            return il("null row/out_len pointer or negative capacity");
        }
        let row = unsafe { &*row };
        let mut body: Vec<u8> = Vec::with_capacity(64);
        if let Err(rc) = push_string(&mut body, row.name, row.name_len) {
            return rc;
        }
        if let Err(rc) = push_string(&mut body, row.comments, row.comments_len) {
            return rc;
        }
        if let Err(rc) = push_string(&mut body, row.source, row.source_len) {
            return rc;
        }
        body.push(row.flags);
        push_be8(&mut body, row.start_addr);
        push_be8(&mut body, row.length);
        push_be4(&mut body, row.segment);
        let required = body.len();
        if out_cap < required as i32 || out_body.is_null() {
            return report_len(GN_E_BUFFER_TOO_SMALL, required, out_len);
        }
        unsafe { std::ptr::copy_nonoverlapping(body.as_ptr(), out_body, required) };
        unsafe { *out_len = required as i32 };
        GN_OK
    })
}

/// Decode a V3 block row. Key is not part of the body and is never read here.
#[no_mangle]
pub extern "C" fn gn_mem_decode_block_row_v3(
    body: *const u8,
    body_len: i32,
    out: *mut GnMemBlockRowV3,
) -> i32 {
    ffi_body(|| {
        if out.is_null() || body_len < 0 {
            return il("null out pointer or negative body length");
        }
        if body.is_null() {
            return il("null body pointer");
        }
        let body = unsafe { slice::from_raw_parts(body, body_len as usize) };
        unsafe { *out = std::mem::zeroed() };
        let (name, name_len, at) = match read_string(body, 0) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let (comments, comments_len, at) = match read_string(body, at) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let (source, source_len, at) = match read_string(body, at) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let flags = match body.get(at) {
            Some(v) => *v,
            None => return bad_row("truncated flags byte"),
        };
        let start_addr = match read_be8(body, at + 1) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let length = match read_be8(body, at + 9) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let segment = match read_be4(body, at + 17) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        if at + 21 != body.len() {
            return bad_row("block row consumed length disagrees with body length");
        }
        unsafe {
            *out = GnMemBlockRowV3 {
                name,
                name_len,
                comments,
                comments_len,
                source,
                source_len,
                flags,
                start_addr,
                length,
                segment,
            };
        }
        GN_OK
    })
}

fn encode_sub(row: &GnMemSubRowV3, out_body: *mut u8, out_cap: i32, out_len: *mut i32) -> i32 {
    if out_len.is_null() || out_cap < 0 {
        return il("null out_len pointer or negative capacity");
    }
    if row.kind > 4 {
        return bad_row("persisted sub-block kind must be 0..=4");
    }
    if out_cap < SUB_ROW_LEN as i32 || out_body.is_null() {
        return report_len(GN_E_BUFFER_TOO_SMALL, SUB_ROW_LEN, out_len);
    }
    let mut body = Vec::with_capacity(SUB_ROW_LEN);
    push_be8(&mut body, row.parent_id);
    body.push(row.kind);
    push_be8(&mut body, row.length);
    push_be8(&mut body, row.start_offset);
    push_be4(&mut body, row.data1);
    push_be8(&mut body, row.data2);
    debug_assert_eq!(body.len(), SUB_ROW_LEN);
    unsafe { std::ptr::copy_nonoverlapping(body.as_ptr(), out_body, SUB_ROW_LEN) };
    unsafe { *out_len = SUB_ROW_LEN as i32 };
    GN_OK
}

/// Encode a V3 sub-block row (fixed 37 bytes).
#[no_mangle]
pub extern "C" fn gn_mem_encode_sub_row_v3(
    row: *const GnMemSubRowV3,
    out_body: *mut u8,
    out_cap: i32,
    out_len: *mut i32,
) -> i32 {
    ffi_body(|| {
        if row.is_null() {
            return il("null row pointer");
        }
        encode_sub(unsafe { &*row }, out_body, out_cap, out_len)
    })
}

/// Decode a V3 sub-block row, enforcing consumed == length.
#[no_mangle]
pub extern "C" fn gn_mem_decode_sub_row_v3(
    body: *const u8,
    body_len: i32,
    out: *mut GnMemSubRowV3,
) -> i32 {
    ffi_body(|| {
        if out.is_null() || body_len < 0 {
            return il("null out pointer or negative body length");
        }
        if body.is_null() {
            return il("null body pointer");
        }
        if body_len as usize != SUB_ROW_LEN {
            return bad_row("sub-block row must be exactly 37 bytes");
        }
        let body = unsafe { slice::from_raw_parts(body, SUB_ROW_LEN) };
        let parent_id = match read_be8(body, 0) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let kind = body[8];
        if kind > 4 {
            return bad_row("persisted sub-block kind must be 0..=4");
        }
        let length = match read_be8(body, 9) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let start_offset = match read_be8(body, 17) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let data1 = match read_be4(body, 25) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let data2 = match read_be8(body, 29) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        unsafe {
            *out = GnMemSubRowV3 {
                parent_id,
                kind,
                length,
                start_offset,
                data1,
                data2,
            };
        }
        GN_OK
    })
}

/// Compute the Java `maxSubBlockSize` split plan (pure: no IO, no buffers).
///
/// Legacy behaviour kept for existing callers: every segment carries the same
/// `data2` (`data2_base`, or `0` for BUFFER), and no scheme is validated. That
/// constant is known to differ from Java's `MemoryBlockDB` for mapped blocks,
/// whose segments advance the encoded source address; callers that need the
/// mapped advance use [`gn_mem_sub_block_plan_mapped`] (C5b, RULINGS OQ-3).
/// FILE_BYTES stays constant here on purpose (OQ-13).
#[no_mangle]
pub extern "C" fn gn_mem_sub_block_plan(
    total_len: i64,
    max_sub_block_size: i64,
    kind: u8,
    data1: i32,
    data2_base: i64,
    out_specs: *mut GnMemSubBlockSpec,
    out_cap: i32,
    out_count: *mut i32,
) -> i32 {
    ffi_body(|| {
        if out_count.is_null() || out_cap < 0 {
            return il("null out_count pointer or negative capacity");
        }
        unsafe { *out_count = 0 };
        if max_sub_block_size <= 0 || total_len < 0 {
            return mem_illegal("invalid total length or max size");
        }
        if kind > 4 {
            return bad_row("persisted sub-block kind must be 0..=4");
        }
        let num_full = total_len / max_sub_block_size;
        let last = total_len % max_sub_block_size;
        let count = num_full + if last > 0 { 1 } else { 0 };
        if count > i32::MAX as i64 || count > MAX_SUBS as i64 {
            return il("too many sub-blocks");
        }
        let count = count as i32;
        unsafe { *out_count = count };
        if out_cap < count || (count > 0 && out_specs.is_null()) {
            return report_len(GN_E_BUFFER_TOO_SMALL, count as usize, out_count);
        }
        let specs = unsafe { slice::from_raw_parts_mut(out_specs, count as usize) };
        let mut offset = 0i64;
        for (index, spec) in specs.iter_mut().enumerate() {
            let len = if (index as i64) < num_full {
                max_sub_block_size
            } else {
                last
            };
            *spec = GnMemSubBlockSpec {
                parent_id: 0,
                kind,
                length: len,
                start_offset: offset,
                data1,
                // BUFFER always uses 0; for the other kinds data2_base is the
                // caller-supplied offset / encoded address (§2.4).
                data2: if kind == 2 { 0 } else { data2_base },
            };
            offset += len;
        }
        GN_OK
    })
}

/// C5b mapped variant of [`gn_mem_sub_block_plan`] (append-only export).
///
/// Same inputs and split sizes as the legacy plan, but a mapped segment's
/// `data2` advances with its start offset instead of staying at `data2_base`
/// (RULINGS OQ-3):
///
/// * BYTE_MAPPED: the C4 overlay encoder's encoded address for the segment
///   start offset (1:1 scheme: `data2_base + offset`). A scheme that does not
///   decode or is not 1:1 is `GN_MEM_MAPPED_BAD_SCHEME` (-22); the scheme was
///   checked up front, so every segment shares that one verdict.
/// * BIT_MAPPED: `data2_base + offset / 8` (integer division, RECON §1.3).
/// * BUFFER stays `0`; UNINITIALIZED and FILE_BYTES stay `data2_base` (the
///   FILE_BYTES constant is a known legacy gap, OQ-13).
///
/// `data1` is passed through unchanged for every segment.
#[no_mangle]
pub extern "C" fn gn_mem_sub_block_plan_mapped(
    total_len: i64,
    max_sub_block_size: i64,
    kind: u8,
    data1: i32,
    data2_base: i64,
    out_specs: *mut GnMemSubBlockSpec,
    out_cap: i32,
    out_count: *mut i32,
) -> i32 {
    ffi_body(|| {
        if out_count.is_null() || out_cap < 0 {
            return il("null out_count pointer or negative capacity");
        }
        unsafe { *out_count = 0 };
        if max_sub_block_size <= 0 || total_len < 0 {
            return mem_illegal("invalid total length or max size");
        }
        if kind > 4 {
            return bad_row("persisted sub-block kind must be 0..=4");
        }
        if kind == 1 && !is_one_to_one_byte_scheme(data1) {
            set_err(
                "byte-mapped split plan requires a 1:1 mapping scheme",
                GN_MEM_MAPPED_BAD_SCHEME,
            );
            return GN_MEM_MAPPED_BAD_SCHEME;
        }
        let num_full = total_len / max_sub_block_size;
        let last = total_len % max_sub_block_size;
        let count = num_full + if last > 0 { 1 } else { 0 };
        if count > i32::MAX as i64 || count > MAX_SUBS as i64 {
            return il("too many sub-blocks");
        }
        let count = count as i32;
        unsafe { *out_count = count };
        if out_cap < count || (count > 0 && out_specs.is_null()) {
            return report_len(GN_E_BUFFER_TOO_SMALL, count as usize, out_count);
        }
        let specs = unsafe { slice::from_raw_parts_mut(out_specs, count as usize) };
        let mut offset = 0i64;
        for (index, spec) in specs.iter_mut().enumerate() {
            let len = if (index as i64) < num_full {
                max_sub_block_size
            } else {
                last
            };
            let data2 = match kind {
                0 => data2_base.saturating_add(offset / 8), // BIT_MAPPED
                1 => {
                    encode_overlay_split_tail(kind, data1, data2_base, offset)
                        .expect("1:1 scheme was checked above")
                        .encoded_address
                } // BYTE_MAPPED
                2 => 0,                                     // BUFFER
                _ => data2_base,                            // UNINITIALIZED, FILE_BYTES
            };
            *spec = GnMemSubBlockSpec {
                parent_id: 0,
                kind,
                length: len,
                start_offset: offset,
                data1,
                data2,
            };
            offset += len;
        }
        GN_OK
    })
}

fn encode_spec(spec: &GnMemSubBlockSpec) -> Result<[u8; SUB_ROW_LEN], i32> {
    let row = GnMemSubRowV3 {
        parent_id: spec.parent_id,
        kind: spec.kind,
        length: spec.length,
        start_offset: spec.start_offset,
        data1: spec.data1,
        data2: spec.data2,
    };
    let mut body = [0u8; SUB_ROW_LEN];
    let mut len = 0i32;
    let rc = encode_sub(&row, body.as_mut_ptr(), SUB_ROW_LEN as i32, &mut len);
    if rc != GN_OK {
        return Err(rc);
    }
    Ok(body)
}

/// Commit each planned spec with a fresh sub-table key. `out_keys` receives the
/// key actually used for each spec, in plan order.
#[no_mangle]
pub extern "C" fn gn_mem_sub_block_commit(
    table: u64,
    parent_key: i64,
    specs: *const GnMemSubBlockSpec,
    spec_count: i32,
    out_root: *mut i32,
    out_keys: *mut i64,
) -> i32 {
    ffi_body(|| {
        if out_root.is_null()
            || out_keys.is_null()
            || spec_count < 0
            || (spec_count > 0 && specs.is_null())
        {
            return il("null pointer or negative spec count");
        }
        if spec_count > MAX_SUBS {
            return il("too many sub-blocks");
        }
        unsafe { *out_root = 0 };
        let specs = if spec_count == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(specs, spec_count as usize) }
        };
        let keys = unsafe { slice::from_raw_parts_mut(out_keys, spec_count as usize) };
        for (index, source) in specs.iter().enumerate() {
            let mut key = 0i64;
            let rc = gn_table_alloc_key(table, &mut key);
            if rc != GN_OK {
                return rc;
            }
            let mut spec = *source;
            spec.parent_id = parent_key;
            let body = match encode_spec(&spec) {
                Ok(body) => body,
                Err(rc) => return rc,
            };
            let mut inserted = 0u8;
            let rc = gn_table_put(
                table,
                key,
                body.as_ptr(),
                body.len() as i32,
                out_root,
                &mut inserted,
            );
            if rc != GN_OK {
                return rc;
            }
            keys[index] = key;
        }
        GN_OK
    })
}

/// Replace the mutable columns of one sub-block row in place (key unchanged).
#[no_mangle]
pub extern "C" fn gn_mem_sub_block_update_columns(
    table: u64,
    sub_key: i64,
    spec: *const GnMemSubBlockSpec,
    out_root: *mut i32,
) -> i32 {
    ffi_body(|| {
        if spec.is_null() || out_root.is_null() {
            return il("null spec/out_root pointer");
        }
        let mut body = [0u8; SUB_ROW_LEN];
        let mut len = 0i32;
        let mut found = 0u8;
        let rc = gn_table_get(
            table,
            sub_key,
            body.as_mut_ptr(),
            SUB_ROW_LEN as i32,
            &mut len,
            &mut found,
        );
        if rc != GN_OK {
            return rc;
        }
        if found != 1 || len as usize != SUB_ROW_LEN {
            return bad_row("sub-block row missing or not 37 bytes");
        }
        let mut row = GnMemSubRowV3 {
            parent_id: 0,
            kind: 0,
            length: 0,
            start_offset: 0,
            data1: 0,
            data2: 0,
        };
        let rc = gn_mem_decode_sub_row_v3(body.as_ptr(), len, &mut row);
        if rc != GN_OK {
            return rc;
        }
        let spec = unsafe { &*spec };
        // Only columns 2..5 are mutable here; parent id (column 0) and type
        // (column 1) are preserved from the stored row.
        row.length = spec.length;
        row.start_offset = spec.start_offset;
        row.data1 = spec.data1;
        row.data2 = spec.data2;
        let body = match encode_spec(&GnMemSubBlockSpec::from(&row)) {
            Ok(body) => body,
            Err(rc) => return rc,
        };
        let mut inserted = 0u8;
        gn_table_put(
            table,
            sub_key,
            body.as_ptr(),
            body.len() as i32,
            out_root,
            &mut inserted,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_append_only() {
        assert_eq!(GN_MEM_BAD_ROW, -14);
        assert_eq!(GN_MEM_BAD_SUB_KEY, -15);
    }

    #[test]
    fn sub_row_layout_is_37_bytes() {
        assert_eq!(std::mem::size_of::<GnMemSubRowV3>(), 48);
        assert_eq!(SUB_ROW_LEN, 37);
    }
}
