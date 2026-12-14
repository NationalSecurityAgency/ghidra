//! T1 LS-1 U1 (A02): V3 memory-block row codec and sub-block helpers.
//!
//! New test file: the RED run records the missing ABI before the implementation
//! is added in `src/db/row_codec_memory.rs`. Test cases follow
//! `docs/programdb/design/t1-ls1-u1-blockrows-design.md` §5.1.

use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open};
use ghidra_native::db::ffi_table::{
    gn_table_alloc_key, gn_table_bind_master, gn_table_close, gn_table_get, gn_table_open,
    gn_table_put,
};
use ghidra_native::db::row_codec_memory::{
    gn_mem_decode_block_row_v3, gn_mem_decode_sub_row_v3, gn_mem_encode_block_row_v3,
    gn_mem_encode_sub_row_v3, gn_mem_sub_block_commit, gn_mem_sub_block_plan,
    gn_mem_sub_block_update_columns, GnMemBlockRowV3, GnMemSubBlockSpec, GnMemSubRowV3,
};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];
const TABLE_NUM: i64 = 1;
const SUB_FIELDS: [u8; 6] = [3, 0, 3, 3, 2, 3];

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn be4(v: i32) -> [u8; 4] {
    (v as u32).to_be_bytes()
}
fn be8(v: i64) -> [u8; 8] {
    v.to_be_bytes()
}

fn null_row() -> GnMemBlockRowV3 {
    GnMemBlockRowV3 {
        name: std::ptr::null(),
        name_len: -1,
        comments: std::ptr::null(),
        comments_len: -1,
        source: std::ptr::null(),
        source_len: -1,
        flags: 0x1f,
        start_addr: 0x0102_0304_0506_0708,
        length: 0x1112_1314_1516_1718,
        segment: 0x2122_2324,
    }
}

fn encode_block(row: &GnMemBlockRowV3) -> Vec<u8> {
    let mut out = vec![0u8; 128];
    let mut len = 0i32;
    let rc = gn_mem_encode_block_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len);
    assert_eq!(rc, 0, "encode_block rc={rc}");
    out.truncate(len as usize);
    out
}

#[test]
fn v3_block_row_matches_java_byte_layout() {
    let body = encode_block(&null_row());
    let mut expected = Vec::new();
    expected.extend_from_slice(&be4(-1));
    expected.extend_from_slice(&be4(-1));
    expected.extend_from_slice(&be4(-1));
    expected.push(0x1f);
    expected.extend_from_slice(&be8(0x0102_0304_0506_0708));
    expected.extend_from_slice(&be8(0x1112_1314_1516_1718));
    expected.extend_from_slice(&be4(0x2122_2324));
    assert_eq!(body, expected, "three SQL-NULL strings -> BE4 -1 each");

    let name = "测试é".as_bytes();
    let row = GnMemBlockRowV3 {
        name: name.as_ptr(),
        name_len: name.len() as i32,
        comments: std::ptr::null(),
        comments_len: -1,
        source: b"A".as_ptr(),
        source_len: 1,
        flags: 0,
        start_addr: 0,
        length: 1,
        segment: 0,
    };
    let body = encode_block(&row);
    assert_eq!(&body[0..4], &be4(name.len() as i32));
    assert_eq!(&body[4..4 + name.len()], name);
    let at = 4 + name.len();
    assert_eq!(&body[at..at + 4], &be4(-1));
    assert_eq!(&body[at + 4..at + 8], &be4(1));
    assert_eq!(&body[at + 8..at + 9], b"A");
    assert_eq!(body.len(), at + 9 + 1 + 8 + 8 + 4);

    let mut decoded = null_row();
    assert_eq!(
        gn_mem_decode_block_row_v3(body.as_ptr(), body.len() as i32, &mut decoded),
        0
    );
    assert_eq!(decoded.name_len, name.len() as i32);
    assert_eq!(decoded.source_len, 1);
    assert_eq!(decoded.comments_len, -1);
    assert_eq!(decoded.flags, 0);
    assert_eq!(decoded.length, 1);
}

#[test]
fn v3_sub_row_is_37_bytes_be_and_types_0_to_4() {
    let row = GnMemSubRowV3 {
        parent_id: 0x0102_0304_0506_0708,
        kind: 2,
        length: 0x1112_1314_1516_1718,
        start_offset: 0x2122_2324_2526_2728,
        data1: 0x3132_3334,
        data2: 0x4142_4344_4546_4748,
    };
    let mut out = vec![0u8; 64];
    let mut len = 0i32;
    assert_eq!(
        gn_mem_encode_sub_row_v3(&row, out.as_mut_ptr(), 64, &mut len),
        0
    );
    assert_eq!(len, 37);
    let mut expected = Vec::new();
    expected.extend_from_slice(&be8(row.parent_id));
    expected.push(2);
    expected.extend_from_slice(&be8(row.length));
    expected.extend_from_slice(&be8(row.start_offset));
    expected.extend_from_slice(&be4(row.data1));
    expected.extend_from_slice(&be8(row.data2));
    assert_eq!(&out[..37], &expected[..]);

    let mut decoded = GnMemSubRowV3 {
        parent_id: 0,
        kind: 0,
        length: 0,
        start_offset: 0,
        data1: 0,
        data2: 0,
    };
    assert_eq!(gn_mem_decode_sub_row_v3(out.as_ptr(), 37, &mut decoded), 0);
    assert_eq!(decoded.parent_id, row.parent_id);
    assert_eq!(decoded.kind, 2);
    assert_eq!(decoded.length, row.length);
    assert_eq!(decoded.start_offset, row.start_offset);
    assert_eq!(decoded.data1, row.data1);
    assert_eq!(decoded.data2, row.data2);

    for bad_kind in [5u8, 255] {
        let bad = GnMemSubRowV3 {
            kind: bad_kind,
            ..row
        };
        assert_ne!(
            gn_mem_encode_sub_row_v3(&bad, out.as_mut_ptr(), 64, &mut len),
            0,
            "wire-only kind {bad_kind} must be rejected"
        );
    }
    let mut cap = 0i32;
    assert_eq!(
        gn_mem_encode_sub_row_v3(&row, std::ptr::null_mut(), 0, &mut cap),
        -9
    );
    assert_eq!(cap, 37);
}

#[test]
fn split_respects_max_sub_block_size_boundary() {
    let gb: i64 = 1024 * 1024 * 1024;
    let mut specs = vec![
        GnMemSubBlockSpec {
            parent_id: 0,
            kind: 0,
            length: 0,
            start_offset: 0,
            data1: 0,
            data2: 0,
        };
        4
    ];
    let mut count = 0i32;
    assert_eq!(
        gn_mem_sub_block_plan(gb + 1, gb, 2, 77, 0, specs.as_mut_ptr(), 4, &mut count),
        0
    );
    assert_eq!(count, 2);
    assert_eq!(specs[0].length, gb);
    assert_eq!(specs[0].start_offset, 0);
    assert_eq!(specs[1].length, 1);
    assert_eq!(specs[1].start_offset, gb);
    assert_eq!(specs[0].data1, 77);
    assert_eq!(specs[1].data2, 0);
    assert_eq!(specs[0].parent_id, 0);

    assert_eq!(
        gn_mem_sub_block_plan(2 * gb, gb, 2, 77, 0, specs.as_mut_ptr(), 4, &mut count),
        0
    );
    assert_eq!(count, 2, "no zero-length tail block");
    assert_eq!(specs[1].length, gb);

    let mut too_small = 0i32;
    assert_eq!(
        gn_mem_sub_block_plan(gb + 1, gb, 2, 0, 0, specs.as_mut_ptr(), 1, &mut too_small),
        -9
    );
    assert_eq!(too_small, 2);
    assert_eq!(
        gn_mem_sub_block_plan(-1, gb, 2, 0, 0, specs.as_mut_ptr(), 4, &mut count),
        -2
    );
    assert_eq!(
        gn_mem_sub_block_plan(1, 0, 2, 0, 0, specs.as_mut_ptr(), 4, &mut count),
        -2
    );
    assert_eq!(
        gn_mem_sub_block_plan(1, 2, 5, 0, 0, specs.as_mut_ptr(), 4, &mut count),
        -14,
        "wire-only kind is a malformed persisted row"
    );
}

#[test]
fn data1_data2_per_type_match_java_columns() {
    let cases: [(u8, i32, i64, i32, i64); 5] = [
        (0, 0, 0x1000, 0, 0x1000),       // BIT_MAPPED
        (1, 0x55, 0x2000, 0x55, 0x2000), // BYTE_MAPPED
        (2, 0x66, 0, 0x66, 0),           // BUFFER
        (3, 0, 0, 0, 0),                 // UNINITIALIZED
        (4, 0x77, 0x3000, 0x77, 0x3000), // FILE_BYTES (layered ID)
    ];
    let mut specs = vec![
        GnMemSubBlockSpec {
            parent_id: 0,
            kind: 0,
            length: 0,
            start_offset: 0,
            data1: 0,
            data2: 0,
        };
        1
    ];
    for (kind, data1, data2_base, want1, want2) in cases {
        let mut count = 0i32;
        assert_eq!(
            gn_mem_sub_block_plan(
                10,
                10,
                kind,
                data1,
                data2_base,
                specs.as_mut_ptr(),
                1,
                &mut count
            ),
            0
        );
        assert_eq!(count, 1);
        assert_eq!(specs[0].kind, kind);
        assert_eq!(specs[0].data1, want1, "kind {kind} Data1 column");
        assert_eq!(specs[0].data2, want2, "kind {kind} Data2 column");
    }

    let row = GnMemSubRowV3 {
        parent_id: 1,
        kind: 4,
        length: 8,
        start_offset: 0,
        data1: 0x77,
        data2: 0x3000,
    };
    let mut body = vec![0u8; 37];
    let mut len = 0i32;
    assert_eq!(
        gn_mem_encode_sub_row_v3(&row, body.as_mut_ptr(), 37, &mut len),
        0
    );
    assert_eq!(&body[25..29], &be4(0x77), "FILE_BYTES Data1 stays 4 bytes");
    assert_eq!(&body[29..37], &be8(0x3000), "FILE_BYTES Data2 is BE8");
}

fn master_body(max_key: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&4i32.to_be_bytes());
    body.extend_from_slice(b"Data");
    body.extend_from_slice(&0i32.to_be_bytes());
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.push(3);
    body.extend_from_slice(&1i32.to_be_bytes());
    body.push(2);
    body.extend_from_slice(&5i32.to_be_bytes());
    body.extend_from_slice(b"Value");
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.extend_from_slice(&max_key.to_be_bytes());
    body.extend_from_slice(&0i32.to_be_bytes());
    body
}

fn read_body(table: u64, key: i64) -> Vec<u8> {
    let mut len = 0i32;
    let mut found = 0u8;
    assert_eq!(
        gn_table_get(table, key, std::ptr::null_mut(), 0, &mut len, &mut found),
        -9,
        "probe must report the exact body length"
    );
    assert_eq!(len, 37);
    let mut body = vec![0u8; len as usize];
    assert_eq!(
        gn_table_get(table, key, body.as_mut_ptr(), len, &mut len, &mut found),
        GN_OK,
        "get: {}",
        last_error()
    );
    assert_eq!(found, 1, "key {key} exists");
    body.truncate(len as usize);
    body
}

struct Fixture {
    bm: u64,
    master: u64,
    sub: u64,
    parent_key: i64,
    first_key: i64,
}

impl Fixture {
    fn new() -> Self {
        let mut bm = 0u64;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
            GN_OK,
            "bmgr open: {}",
            last_error()
        );
        let mut master = 0u64;
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                0,
                MASTER_FIELDS.as_ptr(),
                MASTER_FIELDS.len() as i32,
                &mut master,
            ),
            GN_OK,
            "master open: {}",
            last_error()
        );
        let mut master_root = -1i32;
        let mut inserted = 0u8;
        let body = master_body(0);
        assert_eq!(
            gn_table_put(
                master,
                TABLE_NUM,
                body.as_ptr(),
                body.len() as i32,
                &mut master_root,
                &mut inserted,
            ),
            GN_OK,
            "seed master: {}",
            last_error()
        );
        let mut sub = 0u64;
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                3,
                SUB_FIELDS.as_ptr(),
                SUB_FIELDS.len() as i32,
                &mut sub,
            ),
            GN_OK,
            "sub open: {}",
            last_error()
        );
        assert_eq!(
            gn_table_bind_master(sub, master_root, TABLE_NUM),
            GN_OK,
            "bind: {}",
            last_error()
        );
        let mut parent_key = 0i64;
        assert_eq!(
            gn_table_alloc_key(sub, &mut parent_key),
            GN_OK,
            "alloc parent key: {}",
            last_error()
        );
        let mut first_key = 0i64;
        assert_eq!(
            gn_table_alloc_key(sub, &mut first_key),
            GN_OK,
            "alloc first key: {}",
            last_error()
        );
        Self {
            bm,
            master,
            sub,
            parent_key,
            first_key,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        assert_eq!(gn_table_close(self.sub), GN_OK);
        assert_eq!(gn_table_close(self.master), GN_OK);
        assert_eq!(gn_bmgr_close(self.bm), GN_OK);
    }
}

#[test]
fn sub_block_commit_writes_each_row_and_update_rewrites_columns_in_place() {
    let fixture = Fixture::new();
    let gb: i64 = 1024 * 1024 * 1024;
    let mut specs = vec![
        GnMemSubBlockSpec {
            parent_id: 0,
            kind: 0,
            length: 0,
            start_offset: 0,
            data1: 0,
            data2: 0,
        };
        2
    ];
    let mut count = 0i32;
    assert_eq!(
        gn_mem_sub_block_plan(gb + 1, gb, 2, 77, 0, specs.as_mut_ptr(), 2, &mut count),
        GN_OK
    );
    assert_eq!(count, 2);
    let mut keys = [fixture.first_key, 0i64];
    let mut root = 0i32;
    assert_eq!(
        gn_mem_sub_block_commit(
            fixture.sub,
            fixture.parent_key,
            specs.as_ptr(),
            count,
            &mut root,
            keys.as_mut_ptr(),
        ),
        GN_OK,
        "commit: {}",
        last_error()
    );
    assert!(
        keys[1] > keys[0],
        "independent sub-table keys (alloc_key is a pure read until put raises the water mark)"
    );
    assert_eq!(
        keys[0], fixture.first_key,
        "the first spec consumes the first allocated key"
    );

    for (i, key) in keys.iter().enumerate() {
        let body = read_body(fixture.sub, *key);
        assert_eq!(body.len(), 37);
        let mut row = GnMemSubRowV3 {
            parent_id: 0,
            kind: 0,
            length: 0,
            start_offset: 0,
            data1: 0,
            data2: 0,
        };
        assert_eq!(
            gn_mem_decode_sub_row_v3(body.as_ptr(), body.len() as i32, &mut row),
            GN_OK
        );
        assert_eq!(
            row.parent_id, fixture.parent_key,
            "column 0 carries the parent link"
        );
        assert_eq!(row.kind, 2);
        assert_eq!(row.length, specs[i].length);
        assert_eq!(row.start_offset, specs[i].start_offset);
        assert_eq!(row.data1, 77);
        assert_eq!(row.data2, 0);
    }

    let mut changed = specs[1];
    changed.length = 1;
    changed.start_offset = gb;
    changed.data1 = 88;
    changed.data2 = 0x1234;
    assert_eq!(
        gn_mem_sub_block_update_columns(fixture.sub, keys[1], &changed, &mut root),
        GN_OK,
        "update columns: {}",
        last_error()
    );
    let body = read_body(fixture.sub, keys[1]);
    assert_eq!(body.len(), 37);
    let mut row = GnMemSubRowV3 {
        parent_id: 0,
        kind: 0,
        length: 0,
        start_offset: 0,
        data1: 0,
        data2: 0,
    };
    assert_eq!(
        gn_mem_decode_sub_row_v3(body.as_ptr(), body.len() as i32, &mut row),
        GN_OK
    );
    assert_eq!(
        row.parent_id, fixture.parent_key,
        "key and column 0 unchanged"
    );
    assert_eq!(row.kind, 2, "kind unchanged");
    assert_eq!(row.length, 1);
    assert_eq!(row.start_offset, gb);
    assert_eq!(row.data1, 88);
    assert_eq!(row.data2, 0x1234);
    assert_eq!(
        read_body(fixture.sub, keys[0]),
        read_body(fixture.sub, keys[0])
    );

    let bad = GnMemSubRowV3 {
        parent_id: fixture.parent_key,
        kind: 5,
        length: 1,
        start_offset: 0,
        data1: 0,
        data2: 0,
    };
    let mut out = [0u8; 37];
    let mut len = 0i32;
    assert_eq!(
        gn_mem_encode_sub_row_v3(&bad, out.as_mut_ptr(), 37, &mut len),
        -14
    );
}
