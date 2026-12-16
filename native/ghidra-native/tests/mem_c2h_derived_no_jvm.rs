//! C2h: the kernel derives the two mirrors the Java shell used to push.
//!
//! `gn_mem_bind_sources` names the V3 sub-block table root, the FileBytes
//! table root and an AMAP snapshot. A later attach/reload must derive the
//! layered FileBytes records and the mapped sub-block records without any
//! `gn_mem_set_file_bytes_chains` / `gn_mem_mapped_register` call.
#![allow(unused_unsafe)]

use ghidra_native::db::ffi_address_map::{gn_addr_map_close, gn_addr_map_encode, gn_addr_map_open};
use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_chained::{gn_chained_create, gn_chained_get, gn_chained_put};
use ghidra_native::db::ffi_mem::{
    gn_mem_attach, gn_mem_bind_sources, gn_mem_get_into, gn_mem_has_file_bytes_chains,
    gn_mem_put_into, GnMemSub,
};
use ghidra_native::db::ffi_table::{gn_table_close, gn_table_open, gn_table_put};
use ghidra_native::db::mem_addr_index::{gn_mem_set_addr_index, GnMemBlockDesc};
use ghidra_native::db::mem_mapped::gn_mem_mapped_resolve;
use ghidra_native::db::row_codec_memory::{gn_mem_encode_sub_row_v3, GnMemSubRowV3};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const KIND_BIT_MAPPED: u32 = 0;
const KIND_BYTE_MAPPED: u32 = 1;
const KIND_FILE_BYTES: u32 = 4;
const FILE_BYTES: i32 = 7;
const LAYER: i64 = 1200;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn fresh_handle() -> u64 {
    let mut bm = 0u64;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK,
        "bmgr open: {}",
        last_error()
    );
    bm
}

fn chain(bm: u64, len: i64) -> i32 {
    let mut id = -1i32;
    assert_eq!(
        gn_chained_create(bm, len as i32, &mut id),
        GN_OK,
        "chained create: {}",
        last_error()
    );
    id
}

fn attach(bm: u64, block_id: i32, sub: &GnMemSub) {
    assert_eq!(
        unsafe { gn_mem_attach(bm, block_id, std::ptr::addr_of!(*sub), 1) },
        GN_OK,
        "attach: {}",
        last_error()
    );
}

fn create_row_table(bm: u64, schema_version: i32, fields: &[u8], key: i64, body: &[u8]) -> i32 {
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(
            bm,
            -1,
            3,
            schema_version,
            fields.as_ptr(),
            fields.len() as i32,
            &mut table,
        ),
        GN_OK,
        "table open: {}",
        last_error()
    );
    let mut root = -1i32;
    let mut inserted = 0u8;
    assert_eq!(
        unsafe {
            gn_table_put(
                table,
                key,
                body.as_ptr(),
                body.len() as i32,
                &mut root,
                &mut inserted,
            )
        },
        GN_OK,
        "table put: {}",
        last_error()
    );
    assert_eq!(
        gn_table_close(table),
        GN_OK,
        "table close: {}",
        last_error()
    );
    assert!(root >= 0);
    root
}

fn sub_row_body(row: &GnMemSubRowV3) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut len = 0i32;
    assert_eq!(
        gn_mem_encode_sub_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len),
        GN_OK
    );
    assert_eq!(len, 37);
    out.truncate(37);
    out
}

fn binary_int_array(ids: &[i32]) -> Vec<u8> {
    let mut bytes = vec![4u8, 0u8];
    for id in ids {
        bytes.extend_from_slice(&id.to_be_bytes());
    }
    bytes
}

fn file_bytes_row_body(original: i32, layered: i32) -> Vec<u8> {
    let mut body = Vec::new();
    let name = "c2h.bin";
    body.extend_from_slice(&(name.len() as i32).to_be_bytes());
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&0i64.to_be_bytes());
    body.extend_from_slice(&LAYER.to_be_bytes());
    let original = binary_int_array(&[original]);
    let layered = binary_int_array(&[layered]);
    body.extend_from_slice(&(original.len() as i32).to_be_bytes());
    body.extend_from_slice(&original);
    body.extend_from_slice(&(layered.len() as i32).to_be_bytes());
    body.extend_from_slice(&layered);
    body
}

/// One RAM space rank 0, one base at rank 0/offset 0. Mirrors the AMAP v1
/// blob `AddressMapDB.buildNativeSnapshot` writes.
fn address_blob() -> Vec<u8> {
    let mut blob = Vec::new();
    blob.extend_from_slice(b"AMAP");
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&0i64.to_le_bytes());
    blob.extend_from_slice(&0i32.to_le_bytes());
    blob.extend_from_slice(&(-1i32).to_le_bytes());
    blob.extend_from_slice(&0i64.to_le_bytes());
    blob.extend_from_slice(&0i64.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&0i32.to_le_bytes());
    blob.extend_from_slice(&1i32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&64i32.to_le_bytes());
    blob.extend_from_slice(&(-1i64).to_le_bytes());
    blob.extend_from_slice(&0i64.to_le_bytes());
    blob.extend_from_slice(&0i32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&0i64.to_le_bytes());
    blob
}

fn encode_ram_offset(blob: &[u8], offset: i64) -> i64 {
    let mut handle = 0u64;
    assert_eq!(
        gn_addr_map_open(blob.as_ptr(), blob.len() as u32, &mut handle),
        GN_OK,
        "address map open: {}",
        last_error()
    );
    let mut key = 0i64;
    let mut status = -1i32;
    assert_eq!(
        gn_addr_map_encode(handle, 0, 1, offset, 0, 0, 0, &mut key, &mut status),
        GN_OK,
        "address map encode: {}",
        last_error()
    );
    assert_eq!(gn_addr_map_close(handle), GN_OK);
    key
}

fn bind(
    bm: u64,
    subs_root: i32,
    file_bytes_root: i32,
    blob: Option<&[u8]>,
    space_ids: &[i32],
    specials: &[i32; 7],
) {
    let (blob_ptr, blob_len) = blob.map_or((std::ptr::null(), 0), |b| {
        (b.as_ptr(), i32::try_from(b.len()).unwrap())
    });
    assert_eq!(
        unsafe {
            gn_mem_bind_sources(
                bm,
                subs_root,
                file_bytes_root,
                blob_ptr,
                blob_len,
                space_ids.as_ptr(),
                space_ids.len() as i32,
                specials.as_ptr(),
                7,
            )
        },
        GN_OK,
        "bind: {}",
        last_error()
    );
}

#[test]
fn kernel_derives_file_bytes_layers_from_v3_and_file_bytes_rows() {
    let bm = fresh_handle();
    let original = chain(bm, LAYER);
    let layered = chain(bm, LAYER);
    let data: Vec<u8> = (0..LAYER as usize).map(|i| (i as u8) ^ 0x5a).collect();
    assert_eq!(
        gn_chained_put(bm, original, 0, data.as_ptr(), LAYER as i32),
        GN_OK,
        "chain put: {}",
        last_error()
    );

    let row = GnMemSubRowV3 {
        parent_id: 0,
        kind: 4,
        length: LAYER,
        start_offset: 0,
        data1: FILE_BYTES,
        data2: 0,
    };
    let subs_root = create_row_table(bm, 3, &[3, 0, 3, 3, 2, 3], 1, &sub_row_body(&row));
    let body = file_bytes_row_body(original, layered);
    let fb_root = create_row_table(bm, 0, &[4, 3, 3, 5, 5], FILE_BYTES as i64, &body);

    let sub = GnMemSub {
        kind: KIND_FILE_BYTES,
        chain_id: original,
        byte_len: LAYER,
        block_offset: 0,
        chain_base: 0,
    };
    // Unbound: reads still come from the original chain, but layered writes
    // are refused (-12) because no record has described the overlay yet.
    attach(bm, 0, &sub);
    let mut out = vec![0xAAu8; LAYER as usize];
    assert_eq!(
        unsafe { gn_mem_get_into(bm, 0, 0, out.as_mut_ptr(), LAYER) },
        LAYER
    );
    assert_eq!(out, data);
    let payload = [0x7Fu8; 4];
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 0, 2, payload.as_ptr(), 4) },
        -12,
        "unbound file-bytes write must be refused"
    );

    bind(
        bm,
        subs_root,
        fb_root,
        None,
        &[],
        &[10, 11, 12, 13, 14, 15, 16],
    );
    attach(bm, 0, &sub);
    assert_eq!(gn_mem_has_file_bytes_chains(bm, 0), 1);

    assert_eq!(
        unsafe { gn_mem_get_into(bm, 0, 0, out.as_mut_ptr(), LAYER) },
        LAYER,
        "read: {}",
        last_error()
    );
    assert_eq!(out, data);
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 0, 2, payload.as_ptr(), 4) },
        4,
        "write: {}",
        last_error()
    );
    let mut written = vec![0u8; 4];
    assert_eq!(
        unsafe { gn_mem_get_into(bm, 0, 2, written.as_mut_ptr(), 4) },
        4,
        "read back: {}",
        last_error()
    );
    assert_eq!(written, payload, "the write lands in the layered chain");

    // The immutable original chain is untouched; the overlay lives in the
    // layered chain derived from the FileBytes row.
    let mut back = vec![0u8; LAYER as usize];
    assert_eq!(
        gn_chained_get(bm, layered, 0, back.as_mut_ptr(), LAYER as i32),
        GN_OK,
        "layered read: {}",
        last_error()
    );
    assert_eq!(&back[2..6], &payload);
}

#[test]
fn kernel_derives_mapped_records_from_v3_rows_and_amap_snapshot() {
    let bm = fresh_handle();
    let blob = address_blob();
    let encoded = encode_ram_offset(&blob, 0x2000);
    let mut blocks = [
        GnMemBlockDesc {
            block_id: 1,
            space_id: 1,
            base_offset: 0x1000,
            length: 16,
            perm: 5,
            flags: 0x1 | 0x2,
        },
        GnMemBlockDesc {
            block_id: 2,
            space_id: 1,
            base_offset: 0x2000,
            length: 16,
            perm: 5,
            flags: 0x2,
        },
    ];
    assert_eq!(
        gn_mem_set_addr_index(bm, blocks.as_mut_ptr(), blocks.len() as u32, 0),
        GN_OK,
        "address index: {}",
        last_error()
    );

    let row = GnMemSubRowV3 {
        parent_id: 1,
        kind: 1,
        length: 16,
        start_offset: 0,
        data1: 0,
        data2: encoded,
    };
    let subs_root = create_row_table(bm, 3, &[3, 0, 3, 3, 2, 3], 1, &sub_row_body(&row));

    let sub = GnMemSub {
        kind: KIND_BYTE_MAPPED,
        chain_id: -1,
        byte_len: 16,
        block_offset: 0,
        chain_base: 0,
    };
    attach(bm, 1, &sub);
    let mut addr = 0i64;
    let mut space = 0u32;
    assert_eq!(
        gn_mem_mapped_resolve(bm, 1, 4, &mut addr, &mut space),
        -20,
        "unbound mapped block must not be served"
    );

    bind(
        bm,
        subs_root,
        -1,
        Some(&blob),
        &[1],
        &[10, 11, 12, 13, 14, 15, 16],
    );
    attach(bm, 1, &sub);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 1, 4, &mut addr, &mut space),
        GN_OK,
        "resolve: {}",
        last_error()
    );
    assert_eq!(addr, 0x2004);
    assert_eq!(space, 1);

    // A bit-mapped row keeps its bit length and has no scheme.
    let row = GnMemSubRowV3 {
        parent_id: 1,
        kind: 0,
        length: 8,
        start_offset: 0,
        data1: 999,
        data2: encoded,
    };
    let subs_root = create_row_table(bm, 3, &[3, 0, 3, 3, 2, 3], 2, &sub_row_body(&row));
    let sub = GnMemSub {
        kind: KIND_BIT_MAPPED,
        chain_id: -1,
        byte_len: 8,
        block_offset: 0,
        chain_base: 0,
    };
    bind(
        bm,
        subs_root,
        -1,
        Some(&blob),
        &[1],
        &[10, 11, 12, 13, 14, 15, 16],
    );
    attach(bm, 1, &sub);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 1, 0, &mut addr, &mut space),
        GN_OK,
        "bit-mapped resolve: {}",
        last_error()
    );
    assert_eq!(addr, 0x2000);
    assert_eq!(space, 1);
}
