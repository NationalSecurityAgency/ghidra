//! T1 LS-1 U4 (A12): block-structure operations (split / join / convert /
//! remove) planned and committed through the append-only structure ABI.
//!
//! RED phase: this file is written against
//! `docs/programdb/design/t1-ls1-u4-block-structure-design.md` §4/§5 before the
//! exports exist, so the RED run records the unresolved import of
//! `gn_mem_struct_plan` / `gn_mem_struct_commit` / `gn_mem_struct_abort` /
//! `gn_mem_rebuild_from_tables` and the new structs. The GREEN phase implements
//! `db::mem_struct` and re-runs this file unchanged.
//!
//! Every case drives the *kernel* path: rows live in the U1 V3 block/sub tables,
//! chains live in the chained-buffer engine, and the structure exports only plan
//! and commit. Nothing here calls Java; the Java `MemoryMapDB` sequences quoted
//! in the design are the oracle for **what** to assert, not part of the run.
//!
//! The two tables are built exactly like `mem_row_codec_no_jvm.rs`'s fixture: a
//! master table carrying one `TableRecord` body per table number (column 7 is
//! `maxKey`), a `Memory Blocks` table bound to table number 2 and a
//! `Sub Memory Blocks` table bound to table number 3.
#![allow(unused_unsafe)]

use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open};
use ghidra_native::db::ffi_chained::{
    gn_chained_close, gn_chained_create, gn_chained_open, gn_chained_put,
};
use ghidra_native::db::ffi_mem::{gn_mem_attach, gn_mem_detach, gn_mem_get_into, GnMemSub};
use ghidra_native::db::ffi_table::{
    gn_table_alloc_key, gn_table_bind_master, gn_table_close, gn_table_delete, gn_table_get,
    gn_table_iter_close, gn_table_iter_next_page, gn_table_iter_open, gn_table_open, gn_table_put,
};
use ghidra_native::db::mem_struct::{
    encode_overlay_split_tail, gn_mem_rebuild_from_tables, gn_mem_struct_abort,
    gn_mem_struct_commit, gn_mem_struct_plan, GnMemStructBlockReq, GnMemStructEvent,
    GnMemStructMutation, GnMemStructOp, GnMemStructPlanRequest, GnMemStructResult,
};
use ghidra_native::db::row_codec_memory::{
    gn_mem_decode_block_row_v3, gn_mem_decode_sub_row_v3, gn_mem_encode_block_row_v3,
    gn_mem_encode_sub_row_v3, gn_mem_sub_block_plan, gn_mem_sub_block_plan_mapped, GnMemBlockRowV3,
    GnMemSubBlockSpec, GnMemSubRowV3,
};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const GN_MEM_ILLEGAL_ARG: i32 = -2;
const GN_E_BUFFER_TOO_SMALL: i32 = -9;
const GN_MEM_BAD_ROW: i32 = -14;
/// C5a mapped sub-code (RULINGS OQ-3): only `gn_mem_sub_block_plan_mapped`
/// reports an invalid byte-mapping scheme with this code.
const GN_MEM_MAPPED_BAD_SCHEME: i32 = -22;

/// Table schemas (`MemoryMapDBAdapterV3.java:60-70`): the master table's
/// `TableRecord` list, the block schema `{String,String,String,Byte,Long,Long,Int}`
/// and the sub schema `{Long,Byte,Long,Long,Int,Long}`.
const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];
const BLOCK_FIELDS: [u8; 7] = [4, 4, 4, 0, 3, 3, 2];
const SUB_FIELDS: [u8; 6] = [3, 0, 3, 3, 2, 3];

/// Table numbers the two tables are bound at (an arbitrary but distinct pair;
/// `bind_master` only needs the record carrying column 7 `maxKey`).
const BLOCKS_TABLE_NUM: i64 = 2;
const SUBS_TABLE_NUM: i64 = 3;

/// `Memory.GBYTE` and `MAX_BLOCK_SIZE` (`Memory.java:39-45`).
const GBYTE: i64 = 1 << 30;
const MAX_BLOCK_SIZE: i64 = 16 * GBYTE;

/// Persisted `V3_SUB_TYPE_COL` values (`MemoryMapDBAdapterV3.java:54-58`).
const BIT_MAPPED: u8 = 0;
const BYTE_MAPPED: u8 = 1;
const BUFFER: u8 = 2;
const UNINITIALIZED: u8 = 3;
const FILE_BYTES: u8 = 4;

/// `GnMemStructOp.kind` values (design §4.1).
const OP_SPLIT: u32 = 1;
const OP_JOIN: u32 = 2;
const OP_TO_INIT: u32 = 3;
const OP_TO_UNINIT: u32 = 4;
const OP_REMOVE: u32 = 5;

/// `GnMemStructResult.mirror_action` values (design §4.1, extended by U4 for
/// the join case: reload the kept block and detach the absorbed one).
const MIRROR_NONE: u8 = 0;
const MIRROR_RELOAD: u8 = 1;
const MIRROR_DETACH: u8 = 2;
const MIRROR_RELOAD_BOTH: u8 = 3;
const MIRROR_RELOAD_AND_DETACH_SECOND: u8 = 4;

/// `GnMemStructEvent.kind` values (provisional; U7 owns the real event ABI).
const EVENT_SPLIT: u32 = 1;
const EVENT_JOINED: u32 = 2;
const EVENT_CHANGED: u32 = 3;
const EVENT_BYTES_CHANGED: u32 = 4;
const EVENT_REMOVED: u32 = 5;

/// `GnMemStructMutation.op` values.
const MUT_PUT_BLOCK: u32 = 1;
const MUT_PUT_SUB: u32 = 2;
const MUT_DELETE_BLOCK: u32 = 3;
const MUT_DELETE_SUB: u32 = 4;

/// `GnMemStructMutation.key_kind` / `table` values.
const KEY_EXISTING: u32 = 0;
const KEY_FRESH_BLOCK: u32 = 1;
const KEY_FRESH_SUB: u32 = 2;
const TABLE_BLOCKS: u32 = 1;
const TABLE_SUBS: u32 = 2;

/// Block id used for rows that are being created by the commit (the kernel
/// resolves it to the fresh key).
const NEW_BLOCK: i32 = -1;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn be4(v: i32) -> [u8; 4] {
    (v as u32).to_be_bytes()
}

/// The master-table `TableRecord` body `mem_row_codec_no_jvm.rs` pins: column 7
/// (`maxKey`) is the BE8 before the trailing BE4.
fn master_body(max_key: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&be4(4));
    body.extend_from_slice(b"Data");
    body.extend_from_slice(&be4(0));
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.push(3);
    body.extend_from_slice(&be4(1));
    body.push(2);
    body.extend_from_slice(&be4(5));
    body.extend_from_slice(b"Value");
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.extend_from_slice(&max_key.to_be_bytes());
    body.extend_from_slice(&be4(0));
    body
}

fn encode_block(row: &GnMemBlockRowV3) -> Vec<u8> {
    let mut out = vec![0u8; 256];
    let mut len = 0i32;
    let rc = gn_mem_encode_block_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len);
    assert_eq!(rc, GN_OK, "encode block row: {rc}");
    out.truncate(len as usize);
    out
}

fn encode_sub(row: &GnMemSubRowV3) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut len = 0i32;
    let rc = gn_mem_encode_sub_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len);
    assert_eq!(rc, GN_OK, "encode sub row: {rc}");
    assert_eq!(len, 37, "a V3 sub row body is 37 bytes");
    out.truncate(len as usize);
    out
}

/// One block as the caller hands it to the planner: the row values plus the
/// sub rows and their sub-table keys.
#[derive(Clone, Debug)]
struct Blk {
    id: i32,
    name: Vec<u8>,
    flags: u8,
    start: i64,
    length: i64,
    segment: i32,
    subs: Vec<GnMemSubRowV3>,
    sub_keys: Vec<i64>,
}

impl Blk {
    fn new(id: i32, name: &str, start: i64, length: i64) -> Self {
        Self {
            id,
            name: name.as_bytes().to_vec(),
            flags: 0x05,
            start,
            length,
            segment: 1,
            subs: Vec::new(),
            sub_keys: Vec::new(),
        }
    }

    fn with_sub(mut self, key: i64, row: GnMemSubRowV3) -> Self {
        self.subs.push(row);
        self.sub_keys.push(key);
        self
    }

    fn row(&self) -> GnMemBlockRowV3 {
        GnMemBlockRowV3 {
            name: self.name.as_ptr(),
            name_len: self.name.len() as i32,
            comments: std::ptr::null(),
            comments_len: -1,
            source: std::ptr::null(),
            source_len: -1,
            flags: self.flags,
            start_addr: self.start,
            length: self.length,
            segment: self.segment,
        }
    }

    fn req(&self) -> GnMemStructBlockReq {
        GnMemStructBlockReq {
            block_id: self.id,
            sub_count: self.subs.len() as i32,
            row: self.row(),
            subs: self.subs.as_ptr(),
            sub_keys: self.sub_keys.as_ptr(),
        }
    }
}

const fn sub_row(
    parent: i64,
    kind: u8,
    length: i64,
    offset: i64,
    data1: i32,
    data2: i64,
) -> GnMemSubRowV3 {
    GnMemSubRowV3 {
        parent_id: parent,
        kind,
        length,
        start_offset: offset,
        data1,
        data2,
    }
}

struct Fixture {
    bm: u64,
    blocks: u64,
    subs: u64,
    master: u64,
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
        let mut blocks_root = -1i32;
        let mut inserted = 0u8;
        // A large `maxKey` keeps the child tables' high-water mark above every
        // key this file writes, so seeding rows never rewrites the master body.
        let body = master_body(4096);
        assert_eq!(
            gn_table_put(
                master,
                BLOCKS_TABLE_NUM,
                body.as_ptr(),
                body.len() as i32,
                &mut blocks_root,
                &mut inserted,
            ),
            GN_OK,
            "seed master/blocks: {}",
            last_error()
        );
        let mut subs_root = -1i32;
        assert_eq!(
            gn_table_put(
                master,
                SUBS_TABLE_NUM,
                body.as_ptr(),
                body.len() as i32,
                &mut subs_root,
                &mut inserted,
            ),
            GN_OK,
            "seed master/subs: {}",
            last_error()
        );
        let mut blocks = 0u64;
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                3,
                BLOCK_FIELDS.as_ptr(),
                BLOCK_FIELDS.len() as i32,
                &mut blocks,
            ),
            GN_OK,
            "blocks open: {}",
            last_error()
        );
        assert_eq!(
            gn_table_bind_master(blocks, blocks_root, BLOCKS_TABLE_NUM),
            GN_OK,
            "bind blocks: {}",
            last_error()
        );
        let mut subs = 0u64;
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                3,
                SUB_FIELDS.as_ptr(),
                SUB_FIELDS.len() as i32,
                &mut subs,
            ),
            GN_OK,
            "subs open: {}",
            last_error()
        );
        assert_eq!(
            gn_table_bind_master(subs, subs_root, SUBS_TABLE_NUM),
            GN_OK,
            "bind subs: {}",
            last_error()
        );
        Self {
            bm,
            blocks,
            subs,
            master,
        }
    }

    fn put_row(&self, table: u64, key: i64, body: &[u8]) {
        let mut root = -1i32;
        let mut inserted = 0u8;
        assert_eq!(
            gn_table_put(
                table,
                key,
                body.as_ptr(),
                body.len() as i32,
                &mut root,
                &mut inserted
            ),
            GN_OK,
            "put key {key}: {}",
            last_error()
        );
    }

    fn delete_row(&self, table: u64, key: i64) {
        let mut root = -1i32;
        let mut deleted = 0u8;
        assert_eq!(
            gn_table_delete(table, key, &mut root, &mut deleted),
            GN_OK,
            "delete key {key}"
        );
        assert_eq!(deleted, 1, "key {key} existed");
    }

    /// Write one block row plus its sub rows into the two tables.
    fn write_block(&self, block: &Blk) {
        let row = block.row();
        self.put_row(self.blocks, block.id as i64, &encode_block(&row));
        for (row, key) in block.subs.iter().zip(block.sub_keys.iter()) {
            self.put_row(self.subs, *key, &encode_sub(row));
        }
    }

    fn block_body(&self, key: i64) -> Vec<u8> {
        let mut len = 0i32;
        let mut found = 0u8;
        assert_eq!(
            gn_table_get(
                self.blocks,
                key,
                std::ptr::null_mut(),
                0,
                &mut len,
                &mut found
            ),
            GN_E_BUFFER_TOO_SMALL,
            "probe must report the exact body length"
        );
        assert_eq!(found, 1, "block key {key} exists");
        let mut body = vec![0u8; len as usize];
        assert_eq!(
            gn_table_get(
                self.blocks,
                key,
                body.as_mut_ptr(),
                len,
                &mut len,
                &mut found
            ),
            GN_OK,
            "get block {key}: {}",
            last_error()
        );
        body.truncate(len as usize);
        body
    }

    /// `(name, flags, start, length, segment)` of one block row.
    fn block_row(&self, key: i64) -> (String, u8, i64, i64, i32) {
        let body = self.block_body(key);
        let mut row = unsafe { std::mem::zeroed::<GnMemBlockRowV3>() };
        assert_eq!(
            gn_mem_decode_block_row_v3(body.as_ptr(), body.len() as i32, &mut row),
            GN_OK
        );
        let name = if row.name_len < 0 {
            String::new()
        } else {
            String::from_utf8_lossy(unsafe {
                std::slice::from_raw_parts(row.name, row.name_len as usize)
            })
            .into_owned()
        };
        (name, row.flags, row.start_addr, row.length, row.segment)
    }

    fn row_exists(&self, table: u64, key: i64) -> bool {
        let mut len = 0i32;
        let mut found = 0u8;
        let rc = gn_table_get(table, key, std::ptr::null_mut(), 0, &mut len, &mut found);
        assert!(rc == GN_OK || rc == GN_E_BUFFER_TOO_SMALL, "probe rc {rc}");
        found == 1
    }

    fn sub_row(&self, key: i64) -> GnMemSubRowV3 {
        let mut len = 0i32;
        let mut found = 0u8;
        assert_eq!(
            gn_table_get(
                self.subs,
                key,
                std::ptr::null_mut(),
                0,
                &mut len,
                &mut found
            ),
            GN_E_BUFFER_TOO_SMALL,
            "sub key {key} exists"
        );
        assert_eq!(len, 37);
        let mut body = vec![0u8; 37];
        assert_eq!(
            gn_table_get(self.subs, key, body.as_mut_ptr(), 37, &mut len, &mut found),
            GN_OK
        );
        let mut row = unsafe { std::mem::zeroed::<GnMemSubRowV3>() };
        assert_eq!(gn_mem_decode_sub_row_v3(body.as_ptr(), 37, &mut row), GN_OK);
        row
    }

    fn table_keys(&self, table: u64) -> Vec<i64> {
        let mut page = vec![0u8; 4096];
        let mut bytes = 0i32;
        let mut count = 0i32;
        let mut has_more = 0u8;
        let mut cursor = 0u64;
        assert_eq!(
            gn_table_iter_open(
                table,
                i64::MIN,
                i64::MAX,
                i64::MIN,
                1,
                0,
                page.as_mut_ptr(),
                page.len() as i32,
                &mut bytes,
                &mut count,
                &mut has_more,
                &mut cursor,
            ),
            GN_OK,
            "iter open: {}",
            last_error()
        );
        let mut keys = page_keys(&page[..bytes as usize], count);
        while has_more != 0 {
            assert_eq!(
                gn_table_iter_next_page(
                    cursor,
                    0,
                    page.as_mut_ptr(),
                    page.len() as i32,
                    &mut bytes,
                    &mut count,
                    &mut has_more,
                ),
                GN_OK
            );
            keys.extend(page_keys(&page[..bytes as usize], count));
        }
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        keys
    }

    fn alloc_block_key(&self) -> i64 {
        let mut key = 0i64;
        assert_eq!(
            gn_table_alloc_key(self.blocks, &mut key),
            GN_OK,
            "alloc block key: {}",
            last_error()
        );
        key
    }

    fn alloc_sub_key(&self) -> i64 {
        let mut key = 0i64;
        assert_eq!(
            gn_table_alloc_key(self.subs, &mut key),
            GN_OK,
            "alloc sub key: {}",
            last_error()
        );
        key
    }

    fn chain(&self, bytes: &[u8]) -> i32 {
        let mut id = -1i32;
        assert_eq!(
            gn_chained_create(self.bm, bytes.len() as i32, &mut id),
            GN_OK,
            "chain create: {}",
            last_error()
        );
        assert_eq!(
            gn_chained_put(self.bm, id, 0, bytes.as_ptr(), bytes.len() as i32),
            GN_OK,
            "chain put: {}",
            last_error()
        );
        id
    }

    fn attach(&self, block_id: i32, subs: &[GnMemSub]) {
        assert_eq!(
            unsafe { gn_mem_attach(self.bm, block_id, subs.as_ptr(), subs.len() as i32) },
            GN_OK,
            "attach block {block_id}: {}",
            last_error()
        );
    }

    /// Read `len` bytes of a block image; negative `i64` values are errors.
    fn read(&self, block_id: i32, offset: i64, len: i64) -> Result<Vec<u8>, i64> {
        #[repr(align(8))]
        struct Dst([u8; 64]);
        let mut out = Dst([0u8; 64]);
        assert!(len <= 64, "test destination is 64 bytes");
        let count = unsafe { gn_mem_get_into(self.bm, block_id, offset, out.0.as_mut_ptr(), len) };
        if count < 0 {
            return Err(count);
        }
        assert_eq!(count, len, "short read of block {block_id} at {offset}");
        Ok(out.0[..len as usize].to_vec())
    }

    fn opened(&self, chain_id: i32) -> bool {
        let rc = gn_chained_open(self.bm, chain_id);
        if rc == GN_OK {
            assert_eq!(gn_chained_close(self.bm, chain_id), GN_OK);
            true
        } else {
            false
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        assert_eq!(gn_table_close(self.subs), GN_OK);
        assert_eq!(gn_table_close(self.blocks), GN_OK);
        assert_eq!(gn_table_close(self.master), GN_OK);
        assert_eq!(gn_bmgr_close(self.bm), GN_OK);
    }
}

fn page_keys(bytes: &[u8], count: i32) -> Vec<i64> {
    let mut keys = Vec::new();
    let mut at = 0usize;
    for _ in 0..count {
        let key = i64::from_be_bytes(bytes[at..at + 8].try_into().expect("key"));
        let body_len = i32::from_be_bytes(bytes[at + 8..at + 12].try_into().expect("len")) as usize;
        keys.push(key);
        at += 12 + body_len;
    }
    assert_eq!(at, bytes.len(), "page fully consumed");
    keys
}

fn op(kind: u32, block_id: i32) -> GnMemStructOp {
    GnMemStructOp {
        kind,
        block_id,
        other_block_id: -1,
        _pad: 0,
        split_offset: 0,
        initial_value: 0,
        space_flags: 0,
        _pad2: [0; 6],
    }
}

fn sentinel_result() -> GnMemStructResult {
    GnMemStructResult {
        plan: u64::MAX,
        mutations: std::ptr::null(),
        events: std::ptr::null(),
        mutation_count: u32::MAX,
        event_count: u32::MAX,
        mirror_action: 0xff,
        rebuild: 0xff,
        state: 0xff,
        _pad: [0xff; 5],
        new_block_id: -99,
        needed_keys: u32::MAX,
    }
}

/// Plan one operation and return `(rc, result)`.
fn plan_op(
    fixture: &Fixture,
    op: GnMemStructOp,
    main: &Blk,
    other: Option<&Blk>,
    block_keys: &[i64],
    sub_keys: &[i64],
    gbyte: i64,
) -> (i32, GnMemStructResult) {
    let main_req = main.req();
    let other_req = other.map(|b| b.req());
    let request = GnMemStructPlanRequest {
        op,
        blocks_table: fixture.blocks,
        subs_table: fixture.subs,
        main: &main_req,
        other: other_req.as_ref().map_or(std::ptr::null(), |r| r),
        block_keys: block_keys.as_ptr(),
        block_key_count: block_keys.len() as i32,
        sub_keys: sub_keys.as_ptr(),
        sub_key_count: sub_keys.len() as i32,
        gbyte,
    };
    let mut result = sentinel_result();
    let rc = unsafe { gn_mem_struct_plan(fixture.bm, &request, &mut result) };
    (rc, result)
}

fn mutations(result: &GnMemStructResult) -> Vec<GnMemStructMutation> {
    unsafe { std::slice::from_raw_parts(result.mutations, result.mutation_count as usize).to_vec() }
}

fn events(result: &GnMemStructResult) -> Vec<GnMemStructEvent> {
    unsafe { std::slice::from_raw_parts(result.events, result.event_count as usize).to_vec() }
}

fn commit(fixture: &Fixture, result: &GnMemStructResult) -> (i32, i32) {
    let mut new_block = -99i32;
    let rc = unsafe { gn_mem_struct_commit(fixture.bm, result.plan, &mut new_block) };
    (rc, new_block)
}

// ---- R0: ABI layout guards (design §4.1) ----

#[test]
fn r0_structure_abi_is_the_wire_format() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<GnMemStructOp>(), 32);
    assert_eq!(offset_of!(GnMemStructOp, kind), 0);
    assert_eq!(offset_of!(GnMemStructOp, block_id), 4);
    assert_eq!(offset_of!(GnMemStructOp, other_block_id), 8);
    assert_eq!(offset_of!(GnMemStructOp, split_offset), 16);
    assert_eq!(offset_of!(GnMemStructOp, initial_value), 24);
    assert_eq!(offset_of!(GnMemStructOp, space_flags), 25);

    assert_eq!(size_of::<GnMemStructMutation>(), 48);
    assert_eq!(align_of::<GnMemStructMutation>(), 8);
    assert_eq!(offset_of!(GnMemStructMutation, op), 0);
    assert_eq!(offset_of!(GnMemStructMutation, key_kind), 4);
    assert_eq!(offset_of!(GnMemStructMutation, table), 8);
    assert_eq!(offset_of!(GnMemStructMutation, block_id), 12);
    assert_eq!(offset_of!(GnMemStructMutation, chain_id), 16);
    assert_eq!(offset_of!(GnMemStructMutation, key), 24);
    assert_eq!(offset_of!(GnMemStructMutation, byte_len), 32);
    assert_eq!(offset_of!(GnMemStructMutation, fill), 40);

    assert_eq!(size_of::<GnMemStructEvent>(), 32);
    assert_eq!(align_of::<GnMemStructEvent>(), 8);
    assert_eq!(offset_of!(GnMemStructEvent, kind), 0);
    assert_eq!(offset_of!(GnMemStructEvent, block_id), 4);
    assert_eq!(offset_of!(GnMemStructEvent, other_block_id), 8);
    assert_eq!(offset_of!(GnMemStructEvent, start), 16);
    assert_eq!(offset_of!(GnMemStructEvent, length), 24);

    assert_eq!(size_of::<GnMemStructResult>(), 48);
    assert_eq!(align_of::<GnMemStructResult>(), 8);
    assert_eq!(offset_of!(GnMemStructResult, plan), 0);
    assert_eq!(offset_of!(GnMemStructResult, mutations), 8);
    assert_eq!(offset_of!(GnMemStructResult, events), 16);
    assert_eq!(offset_of!(GnMemStructResult, mutation_count), 24);
    assert_eq!(offset_of!(GnMemStructResult, event_count), 28);
    assert_eq!(offset_of!(GnMemStructResult, mirror_action), 32);
    assert_eq!(offset_of!(GnMemStructResult, rebuild), 33);
    assert_eq!(offset_of!(GnMemStructResult, state), 34);
    assert_eq!(offset_of!(GnMemStructResult, new_block_id), 40);
    assert_eq!(offset_of!(GnMemStructResult, needed_keys), 44);

    // `GnMemStructBlockReq` embeds one 72-byte block row between two i32s and
    // two pointers: 8 + 72 + 8 + 8 = 96.
    assert_eq!(size_of::<GnMemBlockRowV3>(), 72);
    assert_eq!(size_of::<GnMemStructBlockReq>(), 96);
    assert_eq!(align_of::<GnMemStructBlockReq>(), 8);
    assert_eq!(offset_of!(GnMemStructBlockReq, row), 8);
    assert_eq!(offset_of!(GnMemStructBlockReq, subs), 80);
    assert_eq!(offset_of!(GnMemStructBlockReq, sub_keys), 88);
}

// ---- R1: split in the middle of a Buffer sub-block ----

#[test]
fn r1_split_mid_buffer_makes_two_blocks_two_chains() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x11; 8]);
    let c2 = fx.chain(&[0x22; 8]);
    let block = Blk::new(100, "A", 0x1000, 16)
        .with_sub(500, sub_row(100, BUFFER, 8, 0, c1, 0))
        .with_sub(501, sub_row(100, BUFFER, 8, 8, c2, 0));
    fx.write_block(&block);
    fx.attach(
        100,
        &[
            GnMemSub {
                kind: 2,
                chain_id: c1,
                byte_len: 8,
                block_offset: 0,
                chain_base: 0,
            },
            GnMemSub {
                kind: 2,
                chain_id: c2,
                byte_len: 8,
                block_offset: 8,
                chain_base: 0,
            },
        ],
    );

    let new_block_key = fx.alloc_block_key();
    let new_sub_key = fx.alloc_sub_key();
    let mut o = op(OP_SPLIT, 100);
    o.split_offset = 4;
    let (rc, result) = plan_op(&fx, o, &block, None, &[new_block_key], &[new_sub_key], 0);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    assert_eq!(result.state, 0, "a plan is not committed");
    assert_eq!(result.mirror_action, MIRROR_RELOAD_BOTH);
    assert_eq!(result.rebuild, 1, "split runs initializeBlocks in Java");
    assert_eq!(result.needed_keys, 2, "one block key and one sub key");

    let muts = mutations(&result);
    assert_eq!(muts[0].op, MUT_PUT_BLOCK);
    assert_eq!(muts[0].key, 100);
    assert_eq!(
        (muts[1].op, muts[1].key_kind, muts[1].table, muts[1].key),
        (MUT_PUT_BLOCK, KEY_FRESH_BLOCK, TABLE_BLOCKS, 0),
        "the new block row is written under the caller's fresh key"
    );
    assert!(
        muts.iter()
            .any(|m| m.op == MUT_PUT_SUB && m.key == 500 && m.byte_len == 4),
        "the seam sub row is truncated: {muts:?}"
    );
    assert!(
        muts.iter()
            .any(|m| m.op == MUT_PUT_SUB && m.key_kind == KEY_FRESH_SUB && m.byte_len == 4),
        "the tail sub row gets a fresh key: {muts:?}"
    );
    assert!(
        muts.iter()
            .any(|m| m.op == MUT_PUT_SUB && m.key == 501 && m.byte_len == 8),
        "the following sub row keeps its key and length: {muts:?}"
    );

    let evs = events(&result);
    assert_eq!(evs.len(), 1);
    assert_eq!((evs[0].kind, evs[0].block_id), (EVENT_SPLIT, NEW_BLOCK));
    assert_eq!(evs[0].start, 0x1004, "the event carries the split address");

    let (rc, new_block) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());
    assert_eq!(new_block, new_block_key as i32);

    // Block rows: the original keeps `offset` bytes, the new row is `.split`.
    let (_, _, start, length, segment) = fx.block_row(100);
    assert_eq!((start, length), (0x1000, 4));
    let (name, flags, start, length, new_segment) = fx.block_row(new_block_key);
    assert_eq!(name, "A.split");
    assert_eq!(flags, block.flags);
    assert_eq!((start, length), (0x1004, 12));
    assert_eq!(new_segment, segment);

    // Sub rows: seam truncated, tail reparented, following row moved.
    let head = fx.sub_row(500);
    assert_eq!(
        (head.parent_id, head.length, head.start_offset),
        (100, 4, 0)
    );
    let tail = fx.sub_row(new_sub_key);
    assert_eq!(
        (tail.parent_id, tail.length, tail.start_offset),
        (new_block_key, 4, 0)
    );
    assert_ne!(tail.data1, c1, "the tail lives in a chain of its own");
    assert_eq!(tail.kind, BUFFER);
    let moved = fx.sub_row(501);
    assert_eq!(
        (
            moved.parent_id,
            moved.length,
            moved.start_offset,
            moved.data1
        ),
        (new_block_key, 8, 4, c2)
    );

    // Images: the head chain keeps the first four bytes, the new block carries
    // the truncated tail and the moved second chain (design R13).
    assert_eq!(fx.read(100, 0, 4), Ok(vec![0x11; 4]));
    assert_eq!(fx.read(new_block_key as i32, 0, 4), Ok(vec![0x11; 4]));
    assert_eq!(fx.read(new_block_key as i32, 4, 8), Ok(vec![0x22; 8]));
    assert!(fx.opened(tail.data1), "the new chain is owned by the store");
}

// ---- R2: split exactly on a sub-block boundary ----

#[test]
fn r2_split_on_sub_boundary_only_reparents() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x33; 8]);
    let c2 = fx.chain(&[0x44; 8]);
    let block = Blk::new(110, "B", 0x2000, 16)
        .with_sub(510, sub_row(110, BUFFER, 8, 0, c1, 0))
        .with_sub(511, sub_row(110, BUFFER, 8, 8, c2, 0));
    fx.write_block(&block);

    let new_block_key = fx.alloc_block_key();
    let mut o = op(OP_SPLIT, 110);
    o.split_offset = 8;
    let (rc, result) = plan_op(&fx, o, &block, None, &[new_block_key], &[], 0);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    let muts = mutations(&result);
    assert!(
        !muts.iter().any(|m| m.key_kind == KEY_FRESH_SUB),
        "a split on a boundary creates no sub row: {muts:?}"
    );
    assert_eq!(result.needed_keys, 1, "only the block key is needed");

    let (rc, new_block) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());
    assert_eq!(new_block, new_block_key as i32);

    assert_eq!(fx.sub_row(510).length, 8);
    let moved = fx.sub_row(511);
    assert_eq!(
        (
            moved.parent_id,
            moved.start_offset,
            moved.length,
            moved.data1
        ),
        (new_block_key, 0, 8, c2)
    );
    assert_eq!(fx.read(110, 0, 8), Ok(vec![0x33; 8]));
    assert_eq!(fx.read(new_block_key as i32, 0, 8), Ok(vec![0x44; 8]));
}

// ---- R3: split across a Buffer seam plus a FileBytes segment ----

#[test]
fn r3_split_keeps_file_bytes_chain_and_advances_the_offset() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x55; 8]);
    let block = Blk::new(120, "C", 0x3000, 16)
        .with_sub(520, sub_row(120, BUFFER, 8, 0, c1, 0))
        .with_sub(521, sub_row(120, FILE_BYTES, 8, 8, 7, 100));
    fx.write_block(&block);

    let new_block_key = fx.alloc_block_key();
    let new_sub_key = fx.alloc_sub_key();
    let mut o = op(OP_SPLIT, 120);
    o.split_offset = 12;
    let (rc, result) = plan_op(&fx, o, &block, None, &[new_block_key], &[new_sub_key], 0);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    let (rc, new_block) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());
    assert_eq!(new_block, new_block_key as i32);

    let head = fx.sub_row(521);
    assert_eq!(
        (head.parent_id, head.length, head.start_offset),
        (120, 4, 8)
    );
    assert_eq!((head.kind, head.data1, head.data2), (FILE_BYTES, 7, 100));
    let tail = fx.sub_row(new_sub_key);
    assert_eq!(
        (tail.parent_id, tail.kind, tail.length, tail.start_offset),
        (new_block_key, FILE_BYTES, 4, 0)
    );
    assert_eq!(
        (tail.data1, tail.data2),
        (7, 104),
        "the segment keeps the fileBytes id and advances its offset"
    );

    // A FileBytes segment is not served by this path (`-12`), so the read back
    // only covers the Buffer part.
    assert_eq!(fx.read(120, 0, 8), Ok(vec![0x55; 8]));
    assert_eq!(fx.read(new_block_key as i32, 0, 0), Ok(Vec::new()));
}

// ---- R4: split failure surface ----

#[test]
fn r4_split_refusals_leave_the_tables_and_images_alone() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x66; 8]);
    let buffer_block =
        Blk::new(130, "D", 0x4000, 8).with_sub(530, sub_row(130, BUFFER, 8, 0, c1, 0));
    fx.write_block(&buffer_block);
    let bit_block =
        Blk::new(131, "E", 0x5000, 8).with_sub(531, sub_row(131, BIT_MAPPED, 8, 0, 1, 0x5000));
    fx.write_block(&bit_block);
    let byte_block =
        Blk::new(132, "F", 0x6000, 8).with_sub(532, sub_row(132, BYTE_MAPPED, 8, 0, 2, 0x6000));
    fx.write_block(&byte_block);

    let blocks_before = fx.table_keys(fx.blocks);
    let subs_before = fx.table_keys(fx.subs);

    let new_block_key = fx.alloc_block_key();
    // Split on the block start address.
    let mut o = op(OP_SPLIT, 130);
    o.split_offset = 0;
    let (rc, result) = plan_op(&fx, o, &buffer_block, None, &[new_block_key], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert_eq!(result.plan, u64::MAX, "no plan handle on failure");
    assert!(
        last_error().contains("Split cannot be done on block start address"),
        "{}",
        last_error()
    );

    // Split outside the block.
    let mut o = op(OP_SPLIT, 130);
    o.split_offset = 8;
    let (rc, _) = plan_op(&fx, o, &buffer_block, None, &[new_block_key], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(
        last_error().contains("Block must contain split address"),
        "{}",
        last_error()
    );

    // Bit-mapped block.
    let mut o = op(OP_SPLIT, 131);
    o.split_offset = 4;
    let (rc, _) = plan_op(&fx, o, &bit_block, None, &[new_block_key], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(last_error().contains("bit-mapped"), "{}", last_error());

    // Byte-mapped block whose scheme is not one-to-one.
    let mut o = op(OP_SPLIT, 132);
    o.split_offset = 4;
    let (rc, _) = plan_op(&fx, o, &byte_block, None, &[new_block_key], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(
        last_error().contains("byte-mapped block with 2"),
        "{}",
        last_error()
    );

    // OTHER overlay space (Java refuses before touching the block).
    let mut o = op(OP_SPLIT, 130);
    o.split_offset = 4;
    o.space_flags = 0x1;
    let (rc, _) = plan_op(&fx, o, &buffer_block, None, &[new_block_key], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(
        last_error().contains("OTHER overlay block"),
        "{}",
        last_error()
    );

    // No row was written and no image moved.
    assert_eq!(fx.block_row(130).3, 8, "the block row is untouched");
    assert_eq!(fx.table_keys(fx.blocks), blocks_before);
    assert_eq!(fx.table_keys(fx.subs), subs_before);
}

#[test]
fn r4b_plan_refuses_a_short_key_pool_before_writing() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x77; 8]);
    let block = Blk::new(140, "G", 0x7000, 8).with_sub(540, sub_row(140, BUFFER, 8, 0, c1, 0));
    fx.write_block(&block);

    let mut o = op(OP_SPLIT, 140);
    o.split_offset = 4;
    let (rc, result) = plan_op(&fx, o, &block, None, &[], &[], 0);
    assert_eq!(rc, GN_E_BUFFER_TOO_SMALL, "short key pool is a size retry");
    assert_eq!(result.needed_keys, 2);
    assert!(last_error().contains("key"), "{}", last_error());
    assert_eq!(fx.block_row(140).3, 8);
}

// ---- R5: join two Uninitialized blocks ----

#[test]
fn r5_join_of_two_uninitialized_blocks_merges_the_rows() {
    let fx = Fixture::new();
    let a = Blk::new(150, "H", 0x8000, 4).with_sub(550, sub_row(150, UNINITIALIZED, 4, 0, 0, 0));
    let b = Blk::new(151, "H2", 0x8004, 4).with_sub(551, sub_row(151, UNINITIALIZED, 4, 0, 0, 0));
    fx.write_block(&a);
    fx.write_block(&b);

    let mut o = op(OP_JOIN, 150);
    o.other_block_id = 151;
    let (rc, result) = plan_op(&fx, o, &a, Some(&b), &[], &[], 0);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    assert_eq!(result.mirror_action, MIRROR_RELOAD_AND_DETACH_SECOND);
    assert_eq!(result.rebuild, 0, "join does not run initializeBlocks");
    assert_eq!(result.needed_keys, 0);

    let evs = events(&result);
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (
            evs[0].kind,
            evs[0].block_id,
            evs[0].other_block_id,
            evs[0].start
        ),
        (EVENT_JOINED, 150, 151, 0x8004)
    );

    let (rc, new_block) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());
    assert_eq!(new_block, -1, "join creates no block");

    assert_eq!(fx.block_row(150).3, 8);
    assert!(
        !fx.row_exists(fx.blocks, 151),
        "the second block row is gone"
    );
    assert!(!fx.row_exists(fx.subs, 551), "the merged sub row is gone");
    let merged = fx.sub_row(550);
    assert_eq!(
        (merged.parent_id, merged.length, merged.start_offset),
        (150, 8, 0)
    );
    assert_eq!(fx.read(150, 0, 0), Ok(Vec::new()));
    assert!(
        fx.read(151, 0, 1).is_err(),
        "the absorbed block image is detached"
    );
}

// ---- R6: Buffer join, at and over the GBYTE merge limit ----

#[test]
fn r6_buffer_join_merges_below_the_limit_and_keeps_two_rows_above_it() {
    // Below the limit: the chains append and the second row disappears.
    {
        let fx = Fixture::new();
        let c1 = fx.chain(&[0xAA; 4]);
        let c2 = fx.chain(&[0xBB; 4]);
        let a = Blk::new(160, "I", 0x9000, 4).with_sub(560, sub_row(160, BUFFER, 4, 0, c1, 0));
        let b = Blk::new(161, "J", 0x9004, 4).with_sub(561, sub_row(161, BUFFER, 4, 0, c2, 0));
        fx.write_block(&a);
        fx.write_block(&b);
        fx.attach(
            160,
            &[GnMemSub {
                kind: 2,
                chain_id: c1,
                byte_len: 4,
                block_offset: 0,
                chain_base: 0,
            }],
        );
        fx.attach(
            161,
            &[GnMemSub {
                kind: 2,
                chain_id: c2,
                byte_len: 4,
                block_offset: 0,
                chain_base: 0,
            }],
        );

        let mut o = op(OP_JOIN, 160);
        o.other_block_id = 161;
        let (rc, result) = plan_op(&fx, o, &a, Some(&b), &[], &[], 0);
        assert_eq!(rc, GN_OK, "plan: {}", last_error());
        let (rc, _) = commit(&fx, &result);
        assert_eq!(rc, GN_OK, "commit: {}", last_error());

        assert!(
            !fx.row_exists(fx.subs, 561),
            "the second row is merged away"
        );
        let merged = fx.sub_row(560);
        assert_eq!(
            (merged.length, merged.start_offset, merged.data1),
            (8, 0, c1)
        );
        let mut want = vec![0xAA; 4];
        want.extend_from_slice(&[0xBB; 4]);
        assert_eq!(fx.read(160, 0, 8), Ok(want));
    }

    // Over the limit: `BufferSubMemoryBlock.join` refuses, both rows survive.
    {
        let fx = Fixture::new();
        let c1 = fx.chain(&[0xCC; 4]);
        let c2 = fx.chain(&[0xDD; 5]);
        let a = Blk::new(170, "K", 0xA000, 4).with_sub(570, sub_row(170, BUFFER, 4, 0, c1, 0));
        let b = Blk::new(171, "L", 0xA004, 5).with_sub(571, sub_row(171, BUFFER, 5, 0, c2, 0));
        fx.write_block(&a);
        fx.write_block(&b);

        let mut o = op(OP_JOIN, 170);
        o.other_block_id = 171;
        // A `gbyte` of 8 is below 4 + 5, so the merge is refused.
        let (rc, result) = plan_op(&fx, o, &a, Some(&b), &[], &[], 8);
        assert_eq!(rc, GN_OK, "plan: {}", last_error());
        let (rc, _) = commit(&fx, &result);
        assert_eq!(rc, GN_OK, "commit: {}", last_error());

        let first = fx.sub_row(570);
        let second = fx.sub_row(571);
        assert_eq!((first.length, first.start_offset, first.data1), (4, 0, c1));
        assert_eq!(
            (second.length, second.start_offset, second.data1),
            (5, 4, c2)
        );
        let mut want = vec![0xCC; 4];
        want.extend_from_slice(&[0xDD; 5]);
        assert_eq!(fx.read(170, 0, 9), Ok(want));
    }
}

// ---- R7: FileBytes join ----

#[test]
fn r7_file_bytes_join_merges_only_a_contiguous_same_object_pair() {
    // Same fileBytes object, contiguous -> merged.
    {
        let fx = Fixture::new();
        let a = Blk::new(180, "M", 0xB000, 4).with_sub(580, sub_row(180, FILE_BYTES, 4, 0, 7, 100));
        let b = Blk::new(181, "N", 0xB004, 4).with_sub(581, sub_row(181, FILE_BYTES, 4, 0, 7, 104));
        fx.write_block(&a);
        fx.write_block(&b);
        let mut o = op(OP_JOIN, 180);
        o.other_block_id = 181;
        let (rc, result) = plan_op(&fx, o, &a, Some(&b), &[], &[], 0);
        assert_eq!(rc, GN_OK, "plan: {}", last_error());
        let (rc, _) = commit(&fx, &result);
        assert_eq!(rc, GN_OK, "commit: {}", last_error());
        assert!(!fx.row_exists(fx.subs, 581));
        let merged = fx.sub_row(580);
        assert_eq!(
            (merged.kind, merged.length, merged.data1, merged.data2),
            (FILE_BYTES, 8, 7, 100)
        );
    }

    // Different fileBytes object -> two rows.
    {
        let fx = Fixture::new();
        let a = Blk::new(182, "O", 0xB100, 4).with_sub(582, sub_row(182, FILE_BYTES, 4, 0, 7, 100));
        let b = Blk::new(183, "P", 0xB104, 4).with_sub(583, sub_row(183, FILE_BYTES, 4, 0, 8, 104));
        fx.write_block(&a);
        fx.write_block(&b);
        let mut o = op(OP_JOIN, 182);
        o.other_block_id = 183;
        let (rc, result) = plan_op(&fx, o, &a, Some(&b), &[], &[], 0);
        assert_eq!(rc, GN_OK, "plan: {}", last_error());
        let (rc, _) = commit(&fx, &result);
        assert_eq!(rc, GN_OK, "commit: {}", last_error());
        assert_eq!(fx.sub_row(582).length, 4);
        assert_eq!(
            (
                fx.sub_row(583).length,
                fx.sub_row(583).start_offset,
                fx.sub_row(583).data1
            ),
            (4, 4, 8)
        );
    }

    // Same object, but the offsets are not contiguous -> two rows.
    {
        let fx = Fixture::new();
        let a = Blk::new(184, "Q", 0xB200, 4).with_sub(584, sub_row(184, FILE_BYTES, 4, 0, 7, 100));
        let b = Blk::new(185, "R", 0xB204, 4).with_sub(585, sub_row(185, FILE_BYTES, 4, 0, 7, 200));
        fx.write_block(&a);
        fx.write_block(&b);
        let mut o = op(OP_JOIN, 184);
        o.other_block_id = 185;
        let (rc, result) = plan_op(&fx, o, &a, Some(&b), &[], &[], 0);
        assert_eq!(rc, GN_OK, "plan: {}", last_error());
        let (rc, _) = commit(&fx, &result);
        assert_eq!(rc, GN_OK, "commit: {}", last_error());
        assert_eq!(fx.sub_row(584).length, 4);
        assert_eq!(
            (fx.sub_row(585).length, fx.sub_row(585).start_offset),
            (4, 4)
        );
    }
}

// ---- R8: join failure surface ----

#[test]
fn r8_join_refusals_match_the_oracle_messages() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x88; 4]);
    let init = Blk::new(190, "S", 0xC000, 4).with_sub(590, sub_row(190, BUFFER, 4, 0, c1, 0));
    let uninit =
        Blk::new(191, "T", 0xC004, 4).with_sub(591, sub_row(191, UNINITIALIZED, 4, 0, 0, 0));
    // Same initialized state as `init`, so the contiguity check is the one
    // that fires (Java checks the mixed initialized/uninitialized pair first).
    let gap = Blk::new(192, "U", 0xC010, 4).with_sub(592, sub_row(192, BUFFER, 4, 0, c1, 0));
    let mapped =
        Blk::new(193, "V", 0xC008, 4).with_sub(593, sub_row(193, BYTE_MAPPED, 4, 0, 1, 0xC008));
    for block in [&init, &uninit, &gap, &mapped] {
        fx.write_block(block);
    }

    let mut o = op(OP_JOIN, 190);
    o.other_block_id = 191;
    let (rc, result) = plan_op(&fx, o, &init, Some(&uninit), &[], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert_eq!(result.plan, u64::MAX);
    assert!(
        last_error().contains("Both blocks must be either initialized or uninitialized"),
        "{}",
        last_error()
    );

    let mut o = op(OP_JOIN, 190);
    o.other_block_id = 192;
    let (rc, _) = plan_op(&fx, o, &init, Some(&gap), &[], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(
        last_error().contains("Blocks are not contiguous"),
        "{}",
        last_error()
    );

    let mut o = op(OP_JOIN, 190);
    o.other_block_id = 193;
    let (rc, _) = plan_op(&fx, o, &init, Some(&mapped), &[], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(
        last_error().contains("Cannot join mapped blocks"),
        "{}",
        last_error()
    );

    assert_eq!(fx.block_row(190).3, 4, "no row was written");
    assert_eq!(fx.block_row(191).3, 4);
}

// ---- R9: convertToInitialized ----

#[test]
fn r9_to_initialized_cuts_gbyte_segments_and_fills_them() {
    let fx = Fixture::new();
    let block =
        Blk::new(200, "W", 0xD000, 10).with_sub(600, sub_row(200, UNINITIALIZED, 10, 0, 0, 0));
    fx.write_block(&block);

    // `gn_table_alloc_key` reports the next free key without reserving it, so
    // the three fresh sub keys are taken as a run from that point.
    let base = fx.alloc_sub_key();
    let sub_keys = vec![base, base + 1, base + 2];
    let mut o = op(OP_TO_INIT, 200);
    o.initial_value = 0x5A;
    // A `gbyte` of 4 keeps the trace small; the real constant is 1 GiB.
    let (rc, result) = plan_op(&fx, o, &block, None, &[], &sub_keys, 4);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    assert_eq!(result.mirror_action, MIRROR_RELOAD);
    assert_eq!(result.rebuild, 1);
    assert_eq!(result.needed_keys, 3);

    let muts = mutations(&result);
    assert_eq!(muts.len(), 4, "delete + three puts: {muts:?}");
    assert_eq!((muts[0].op, muts[0].key), (MUT_DELETE_SUB, 600));
    for (idx, m) in muts[1..].iter().enumerate() {
        assert_eq!((m.op, m.table), (MUT_PUT_SUB, TABLE_SUBS));
        assert_eq!(m.byte_len, [4i64, 4, 2][idx]);
        assert_eq!(m.fill, 0x5A);
    }

    let evs = events(&result);
    assert_eq!(
        evs.iter().map(|e| e.kind).collect::<Vec<_>>(),
        vec![EVENT_CHANGED, EVENT_BYTES_CHANGED]
    );
    assert_eq!(
        (evs[1].block_id, evs[1].start, evs[1].length),
        (200, 0xD000, 10)
    );

    let (rc, _) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());

    assert!(!fx.row_exists(fx.subs, 600), "the old sub row is gone");
    assert_eq!(fx.block_row(200).3, 10, "the block length is unchanged");
    let mut want = vec![0x5A; 10];
    assert_eq!(fx.read(200, 0, 10), Ok(want.clone()));
    for (idx, key) in sub_keys.iter().enumerate() {
        let row = fx.sub_row(*key);
        assert_eq!(row.kind, BUFFER);
        assert_eq!(row.start_offset, [0i64, 4, 8][idx]);
        assert_eq!(row.length, [4i64, 4, 2][idx]);
        assert!(fx.opened(row.data1), "a created chain stays openable");
    }
    want.truncate(0);
}

// ---- R10: convertToUninitialized ----

#[test]
fn r10_to_uninitialized_drops_the_rows_and_the_chain() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x99; 8]);
    let block = Blk::new(210, "X", 0xE000, 8).with_sub(610, sub_row(210, BUFFER, 8, 0, c1, 0));
    fx.write_block(&block);
    fx.attach(
        210,
        &[GnMemSub {
            kind: 2,
            chain_id: c1,
            byte_len: 8,
            block_offset: 0,
            chain_base: 0,
        }],
    );

    let new_sub_key = fx.alloc_sub_key();
    let o = op(OP_TO_UNINIT, 210);
    let (rc, result) = plan_op(&fx, o, &block, None, &[], &[new_sub_key], 0);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    assert_eq!(result.mirror_action, MIRROR_RELOAD);
    assert_eq!(result.rebuild, 1);
    assert_eq!(
        events(&result).iter().map(|e| e.kind).collect::<Vec<_>>(),
        vec![EVENT_CHANGED, EVENT_BYTES_CHANGED]
    );

    let (rc, _) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());

    assert!(!fx.row_exists(fx.subs, 610), "the old sub row is gone");
    let row = fx.sub_row(new_sub_key);
    assert_eq!(
        (
            row.parent_id,
            row.kind,
            row.length,
            row.start_offset,
            row.data1,
            row.data2
        ),
        (210, UNINITIALIZED, 8, 0, 0, 0)
    );
    // The kernel's storage layer serves an Uninitialized span as zeros (the
    // Java shell is the layer that throws `MemoryAccessException`, DA74), and
    // the old chain is gone with its row.
    assert_eq!(fx.read(210, 0, 1), Ok(vec![0u8]));
    assert!(!fx.opened(c1), "the old chain is released");
}

// ---- R11: removeBlock ----

#[test]
fn r11_remove_deletes_rows_chains_and_the_image() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0xAB; 4]);
    let c2 = fx.chain(&[0xCD; 4]);
    let block = Blk::new(220, "Y", 0xF000, 8)
        .with_sub(620, sub_row(220, BUFFER, 4, 0, c1, 0))
        .with_sub(621, sub_row(220, BUFFER, 4, 4, c2, 0));
    fx.write_block(&block);
    fx.attach(
        220,
        &[
            GnMemSub {
                kind: 2,
                chain_id: c1,
                byte_len: 4,
                block_offset: 0,
                chain_base: 0,
            },
            GnMemSub {
                kind: 2,
                chain_id: c2,
                byte_len: 4,
                block_offset: 4,
                chain_base: 0,
            },
        ],
    );
    assert_eq!(fx.read(220, 0, 4), Ok(vec![0xAB; 4]));

    let o = op(OP_REMOVE, 220);
    let (rc, result) = plan_op(&fx, o, &block, None, &[], &[], 0);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    assert_eq!(result.mirror_action, MIRROR_DETACH);
    assert_eq!(result.rebuild, 1);
    let evs = events(&result);
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].kind, evs[0].block_id, evs[0].start),
        (EVENT_REMOVED, 220, 0xF000)
    );

    let (rc, _) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());

    assert!(!fx.row_exists(fx.blocks, 220));
    assert!(!fx.row_exists(fx.subs, 620));
    assert!(!fx.row_exists(fx.subs, 621));
    assert!(fx.read(220, 0, 4).is_err(), "the image is detached");
    assert!(!fx.opened(c1), "the first chain is released");
    assert!(!fx.opened(c2), "the second chain is released");
}

// ---- R12: initializeBlocks-style full rebuild from the two tables ----

#[test]
fn r12_rebuild_reloads_every_image_from_the_tables() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x01; 4]);
    let c2 = fx.chain(&[0x02; 4]);
    let first = Blk::new(230, "Z1", 0x1_0000, 8)
        .with_sub(630, sub_row(230, BUFFER, 4, 0, c1, 0))
        .with_sub(631, sub_row(230, BUFFER, 4, 4, c2, 0));
    let second =
        Blk::new(231, "Z2", 0x2_0000, 4).with_sub(632, sub_row(231, UNINITIALIZED, 4, 0, 0, 0));
    fx.write_block(&first);
    fx.write_block(&second);
    assert_eq!(gn_mem_detach(fx.bm, 230), GN_OK);
    assert!(fx.read(230, 0, 1).is_err(), "no image before the rebuild");

    let mut blocks = -1i32;
    assert_eq!(
        unsafe { gn_mem_rebuild_from_tables(fx.bm, fx.blocks, fx.subs, &mut blocks) },
        GN_OK,
        "rebuild: {}",
        last_error()
    );
    assert_eq!(blocks, 2, "two block rows were rebuilt");

    let mut want = vec![0x01; 4];
    want.extend_from_slice(&[0x02; 4]);
    assert_eq!(fx.read(230, 0, 8), Ok(want));
    assert_eq!(
        fx.read(231, 0, 4),
        Ok(vec![0u8; 4]),
        "the rebuilt uninitialized block serves zeros"
    );

    // A block that has no row any more is not left behind in the mirror.
    fx.delete_row(fx.blocks, 231);
    assert_eq!(gn_mem_detach(fx.bm, 231), GN_OK);
    assert_eq!(
        unsafe { gn_mem_rebuild_from_tables(fx.bm, fx.blocks, fx.subs, &mut blocks) },
        GN_OK
    );
    assert_eq!(blocks, 1);
}

// ---- R13: bytes across a seam after a structural change ----

#[test]
fn r13_reads_after_join_cross_the_old_seam_byte_for_byte() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0x10, 0x11, 0x12, 0x13]);
    let c2 = fx.chain(&[0x20, 0x21, 0x22, 0x23]);
    let a = Blk::new(240, "AA", 0x3_0000, 4).with_sub(640, sub_row(240, BUFFER, 4, 0, c1, 0));
    let b = Blk::new(241, "BB", 0x3_0004, 4).with_sub(641, sub_row(241, BUFFER, 4, 0, c2, 0));
    fx.write_block(&a);
    fx.write_block(&b);
    let mut o = op(OP_JOIN, 240);
    o.other_block_id = 241;
    let (rc, result) = plan_op(&fx, o, &a, Some(&b), &[], &[], 0);
    assert_eq!(rc, GN_OK);
    let (rc, _) = commit(&fx, &result);
    assert_eq!(rc, GN_OK);

    assert_eq!(
        fx.read(240, 0, 8),
        Ok(vec![0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23])
    );
    assert_eq!(fx.read(240, 3, 3), Ok(vec![0x13, 0x20, 0x21]));
}

// ---- R14: structure must not relax the write refusals ----

#[test]
fn r14_structural_plans_never_widen_the_write_refusals() {
    let fx = Fixture::new();
    let block =
        Blk::new(250, "CC", 0x4_0000, 4).with_sub(650, sub_row(250, UNINITIALIZED, 4, 0, 0, 0));
    fx.write_block(&block);
    let new_sub_key = fx.alloc_sub_key();
    let mut o = op(OP_TO_INIT, 250);
    o.initial_value = 0x7E;
    let (rc, result) = plan_op(&fx, o, &block, None, &[], &[new_sub_key], 4);
    assert_eq!(rc, GN_OK);
    let (rc, _) = commit(&fx, &result);
    assert_eq!(rc, GN_OK);

    // The block is initialized now; an uninitialized block still refuses writes
    // exactly as U3 pinned it (`-12`), and a structural plan does not touch the
    // write path at all.
    let uninit =
        Blk::new(251, "DD", 0x5_0000, 4).with_sub(651, sub_row(251, UNINITIALIZED, 4, 0, 0, 0));
    fx.write_block(&uninit);
    fx.attach(
        251,
        &[GnMemSub {
            kind: 3,
            chain_id: -1,
            byte_len: 4,
            block_offset: 0,
            chain_base: 0,
        }],
    );
    let written =
        unsafe { ghidra_native::db::ffi_mem::gn_mem_put_into(fx.bm, 251, 0, [0u8; 4].as_ptr(), 4) };
    assert_eq!(written, -12, "an uninitialized block still refuses writes");
    assert_eq!(
        fx.read(250, 0, 4),
        Ok(vec![0x7E; 4]),
        "the converted block serves its fill value"
    );
}

// ---- abort: a plan that is never committed leaves no trace ----

#[test]
fn abort_releases_a_plan_without_writing() {
    let fx = Fixture::new();
    let c1 = fx.chain(&[0xEE; 8]);
    let block = Blk::new(260, "EE", 0x6_0000, 8).with_sub(660, sub_row(260, BUFFER, 8, 0, c1, 0));
    fx.write_block(&block);
    let new_block_key = fx.alloc_block_key();
    let new_sub_key = fx.alloc_sub_key();
    let mut o = op(OP_SPLIT, 260);
    o.split_offset = 4;
    let (rc, result) = plan_op(&fx, o, &block, None, &[new_block_key], &[new_sub_key], 0);
    assert_eq!(rc, GN_OK, "plan: {}", last_error());
    assert_eq!(unsafe { gn_mem_struct_abort(fx.bm, result.plan) }, GN_OK);
    assert_eq!(fx.block_row(260).3, 8, "nothing was written");
    assert!(!fx.row_exists(fx.blocks, new_block_key));
    assert_eq!(
        unsafe { gn_mem_struct_abort(fx.bm, result.plan) },
        -1,
        "abort is not repeatable"
    );
}

// ---- shape checks that need no operation ----

#[test]
fn plan_rejects_a_null_request_and_an_unknown_operation() {
    let fx = Fixture::new();
    let mut result = sentinel_result();
    let rc = unsafe { gn_mem_struct_plan(fx.bm, std::ptr::null(), &mut result) };
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);

    let block =
        Blk::new(270, "FF", 0x7_0000, 4).with_sub(670, sub_row(270, UNINITIALIZED, 4, 0, 0, 0));
    fx.write_block(&block);
    let (rc, _) = plan_op(&fx, op(99, 270), &block, None, &[], &[], 0);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(last_error().contains("operation"), "{}", last_error());

    // A block whose rows do not cover its length is a bad row set.
    let broken =
        Blk::new(271, "GG", 0x8_0000, 8).with_sub(671, sub_row(271, UNINITIALIZED, 4, 0, 0, 0));
    fx.write_block(&broken);
    let o = op(OP_TO_UNINIT, 271);
    let (rc, _) = plan_op(&fx, o, &broken, None, &[], &[], 0);
    assert_eq!(
        rc,
        GN_MEM_BAD_ROW,
        "short coverage is a bad row set: {}",
        last_error()
    );
}

// ---- C4: 1:1 byte-mapped split through the overlay encoder ----

#[test]
fn c4_one_to_one_byte_mapped_split_advances_the_tail_encoded_address() {
    let fx = Fixture::new();
    let block = Blk::new(140, "M", 0x7000, 24)
        .with_sub(540, sub_row(140, BYTE_MAPPED, 8, 0, 0, 0x9000))
        .with_sub(541, sub_row(140, BYTE_MAPPED, 8, 8, 0, 0x9010))
        .with_sub(542, sub_row(140, BYTE_MAPPED, 8, 16, 0, 0x9020));
    fx.write_block(&block);

    let new_block_key = fx.alloc_block_key();
    let new_sub_key = fx.alloc_sub_key();
    let mut o = op(OP_SPLIT, 140);
    o.split_offset = 12;
    let (rc, result) = plan_op(&fx, o, &block, None, &[new_block_key], &[new_sub_key], 0);
    assert_eq!(
        rc,
        GN_OK,
        "a 1:1 byte-mapped split must be accepted: {}",
        last_error()
    );
    assert_eq!(result.needed_keys, 2, "one block key and one sub key");

    let (rc, new_block) = commit(&fx, &result);
    assert_eq!(rc, GN_OK, "commit: {}", last_error());
    assert_eq!(new_block, new_block_key as i32);

    // The head of the seam row keeps its scheme and its encoded address.
    let head = fx.sub_row(541);
    assert_eq!(
        (head.parent_id, head.kind, head.length, head.start_offset),
        (140, BYTE_MAPPED, 4, 8)
    );
    assert_eq!(
        (head.data1, head.data2),
        (0, 0x9010),
        "the head keeps the 1:1 scheme and its encoded address"
    );

    // The tail row is reparented, keeps the scheme, and advances its encoded
    // address by the source offset (local = 12 - 8 = 4).
    let tail = fx.sub_row(new_sub_key);
    assert_eq!(
        (tail.parent_id, tail.kind, tail.length, tail.start_offset),
        (new_block_key, BYTE_MAPPED, 4, 0)
    );
    assert_eq!(
        (tail.data1, tail.data2),
        (0, 0x9014),
        "the tail keeps the 1:1 scheme and advances its encoded address"
    );

    // The row before the seam is untouched; the row after it keeps its
    // encoded address and only moves.
    let first = fx.sub_row(540);
    assert_eq!(
        (
            first.parent_id,
            first.length,
            first.start_offset,
            first.data1,
            first.data2
        ),
        (140, 8, 0, 0, 0x9000)
    );
    let moved = fx.sub_row(542);
    assert_eq!(
        (
            moved.parent_id,
            moved.length,
            moved.start_offset,
            moved.data1,
            moved.data2
        ),
        (new_block_key, 8, 4, 0, 0x9020),
        "a moved row keeps its encoded address"
    );
}

#[test]
fn c4_non_one_to_one_and_bit_mapped_splits_still_refuse() {
    let fx = Fixture::new();
    let bit_block =
        Blk::new(141, "N", 0x7100, 8).with_sub(543, sub_row(141, BIT_MAPPED, 8, 0, 1, 0x7100));
    let non_1_1_block =
        Blk::new(142, "O", 0x7200, 8).with_sub(544, sub_row(142, BYTE_MAPPED, 8, 0, 130, 0x7200));
    fx.write_block(&bit_block);
    fx.write_block(&non_1_1_block);

    let new_block_key = fx.alloc_block_key();
    let new_sub_key = fx.alloc_sub_key();

    let mut o = op(OP_SPLIT, 141);
    o.split_offset = 4;
    let (rc, result) = plan_op(
        &fx,
        o,
        &bit_block,
        None,
        &[new_block_key],
        &[new_sub_key],
        0,
    );
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert_eq!(result.plan, u64::MAX, "no plan handle on failure");
    assert!(last_error().contains("bit-mapped"), "{}", last_error());

    // 130 is the 1:2 scheme (m=1, s=2): still not one-to-one.
    let mut o = op(OP_SPLIT, 142);
    o.split_offset = 4;
    let (rc, result) = plan_op(
        &fx,
        o,
        &non_1_1_block,
        None,
        &[new_block_key],
        &[new_sub_key],
        0,
    );
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert_eq!(result.plan, u64::MAX, "no plan handle on failure");
    assert!(
        last_error().contains("byte-mapped block with 130"),
        "{}",
        last_error()
    );
}

// ---- C5b: mapped sub-block plan (`gn_mem_sub_block_plan_mapped`, OQ-3) ----

const SENTINEL_SPEC: GnMemSubBlockSpec = GnMemSubBlockSpec {
    parent_id: -99,
    kind: 0xff,
    length: -1,
    start_offset: -1,
    data1: -1,
    data2: -1,
};

/// Drive the sub-block plan (legacy or mapped variant) over a 4-slot buffer.
fn plan_specs(
    mapped: bool,
    total_len: i64,
    max: i64,
    kind: u8,
    data1: i32,
    data2_base: i64,
) -> (i32, i32, Vec<GnMemSubBlockSpec>) {
    let mut specs = [SENTINEL_SPEC; 4];
    let mut count = -77i32;
    let rc = unsafe {
        if mapped {
            gn_mem_sub_block_plan_mapped(
                total_len,
                max,
                kind,
                data1,
                data2_base,
                specs.as_mut_ptr(),
                specs.len() as i32,
                &mut count,
            )
        } else {
            gn_mem_sub_block_plan(
                total_len,
                max,
                kind,
                data1,
                data2_base,
                specs.as_mut_ptr(),
                specs.len() as i32,
                &mut count,
            )
        }
    };
    let n = if rc == GN_OK { count as usize } else { 0 };
    (rc, count, specs[..n].to_vec())
}

#[test]
fn c5b_mapped_plan_byte_mapped_one_to_one_advances_data2_through_the_c4_encoder() {
    // 14 bytes in 4-byte pieces: three full segments and a 2-byte tail.
    let (rc, count, specs) = plan_specs(true, 14, 4, BYTE_MAPPED, 0, 0x9000);
    assert_eq!(rc, GN_OK, "1:1 byte-mapped plan: {}", last_error());
    assert_eq!(count, 4);
    let lengths = [4i64, 4, 4, 2];
    let mut offset = 0i64;
    for (index, spec) in specs.iter().enumerate() {
        // The advance must be exactly the C4 encoder's result, not a second
        // copy of the arithmetic (M-DEC-6).
        let tail = encode_overlay_split_tail(BYTE_MAPPED, 0, 0x9000, offset)
            .expect("a 1:1 byte-mapped tail has an encoding");
        assert_eq!(tail.scheme, 0);
        assert_eq!(
            spec.data2, tail.encoded_address,
            "segment {index} must carry the C4 encoder's encoded address"
        );
        assert_eq!(spec.data2, 0x9000 + offset);
        assert_eq!(
            (
                spec.parent_id,
                spec.kind,
                spec.length,
                spec.start_offset,
                spec.data1
            ),
            (0, BYTE_MAPPED, lengths[index], offset, 0)
        );
        offset += lengths[index];
    }
    assert_eq!(offset, 14, "all segments covered");
}

#[test]
fn c5b_mapped_plan_passes_data1_through_unchanged() {
    // 129 is the non-canonical but valid 1:1 scheme (m=1, s=1): the plan must
    // advance data2 and leave every segment's data1 exactly as supplied.
    let (rc, count, specs) = plan_specs(true, 8, 4, BYTE_MAPPED, 129, 0xA000);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(count, 2);
    for (index, spec) in specs.iter().enumerate() {
        assert_eq!(spec.data1, 129, "data1 is passed through");
        assert_eq!(spec.data2, 0xA000 + index as i64 * 4);
    }
}

#[test]
fn c5b_mapped_plan_bit_mapped_advances_data2_by_offset_over_8() {
    let (rc, count, specs) = plan_specs(true, 24, 8, BIT_MAPPED, 0, 0x7100);
    assert_eq!(rc, GN_OK, "bit-mapped plan: {}", last_error());
    assert_eq!(count, 3);
    for (index, spec) in specs.iter().enumerate() {
        assert_eq!(spec.data1, 0, "the bit-mapped data1 (scheme) stays 0");
        assert_eq!(
            (spec.kind, spec.length, spec.start_offset),
            (BIT_MAPPED, 8, index as i64 * 8)
        );
        assert_eq!(spec.data2, 0x7100 + index as i64, "offset/8 per segment");
    }

    // Boundaries that are not a multiple of 8: integer division, floor.
    let (rc, count, specs) = plan_specs(true, 12, 4, BIT_MAPPED, 0, 0x7200);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(count, 3);
    assert_eq!(
        specs.iter().map(|s| s.data2).collect::<Vec<_>>(),
        vec![0x7200, 0x7200, 0x7201],
        "4/8 and 8/8 floor to 0 and 1"
    );
}

#[test]
fn c5b_mapped_plan_byte_mapped_bad_scheme_is_minus_22_only_in_the_new_export() {
    // 130 is the 1:2 scheme; 1 decodes to m=0 (invalid). Neither is 1:1.
    for scheme in [130i32, 1] {
        let (rc, count, specs) = plan_specs(true, 8, 4, BYTE_MAPPED, scheme, 0x9000);
        assert_eq!(
            rc, GN_MEM_MAPPED_BAD_SCHEME,
            "scheme {scheme} in the mapped plan must be -22"
        );
        assert_eq!(count, 0, "no count is published on a bad scheme");
        assert!(specs.is_empty());
        assert!(
            last_error().to_lowercase().contains("scheme"),
            "the failure explains the scheme: {}",
            last_error()
        );

        // The legacy plan is unchanged: -0 with the constant data2, no scheme
        // validation (its -2 refusals live in Plan::split, not here).
        let (rc, count, specs) = plan_specs(false, 8, 4, BYTE_MAPPED, scheme, 0x9000);
        assert_eq!(rc, GN_OK, "legacy plan stays unchanged: {}", last_error());
        assert_eq!(count, 2);
        assert_eq!(
            specs.iter().map(|s| (s.data1, s.data2)).collect::<Vec<_>>(),
            vec![(scheme, 0x9000), (scheme, 0x9000)],
            "legacy data2 stays constant at the base"
        );
    }
}

#[test]
fn c5b_mapped_plan_file_bytes_and_buffer_keep_the_legacy_constant_data2() {
    for (kind, base) in [(FILE_BYTES, 0x5000i64), (BUFFER, 0x6000i64)] {
        let (rc, count, mapped) = plan_specs(true, 12, 4, kind, 0, base);
        assert_eq!(rc, GN_OK, "kind {kind}: {}", last_error());
        assert_eq!(count, 3);
        let (rc, old_count, legacy) = plan_specs(false, 12, 4, kind, 0, base);
        assert_eq!(rc, GN_OK, "legacy kind {kind}: {}", last_error());
        assert_eq!(old_count, count);
        assert_eq!(
            mapped, legacy,
            "kind {kind}: the mapped plan must keep the legacy constant data2"
        );
        let expected = if kind == BUFFER { 0 } else { base };
        assert_eq!(
            mapped.iter().map(|s| s.data2).collect::<Vec<_>>(),
            vec![expected, expected, expected]
        );
    }
}

// ---- C5b: to_uninitialized mapped message (OQ-2) ----

#[test]
fn c5b_to_uninitialized_mapped_refuses_with_the_oracle_message() {
    let fx = Fixture::new();
    let bit_block =
        Blk::new(150, "BM", 0x8000, 8).with_sub(550, sub_row(150, BIT_MAPPED, 8, 0, 0, 0x8000));
    let byte_block =
        Blk::new(151, "BY", 0x8100, 8).with_sub(551, sub_row(151, BYTE_MAPPED, 8, 0, 0, 0x8100));
    fx.write_block(&bit_block);
    fx.write_block(&byte_block);

    for (block, id) in [(&bit_block, 150i32), (&byte_block, 151)] {
        // convertToUninitialized on a mapped block: the oracle's first check
        // fails because a mapped block is not initialized.
        let (rc, result) = plan_op(&fx, op(OP_TO_UNINIT, id), block, None, &[], &[], 0);
        assert_eq!(rc, GN_MEM_ILLEGAL_ARG, "mapped to-uninit stays refused");
        assert_eq!(result.plan, u64::MAX, "no plan handle on failure");
        assert_eq!(
            last_error(),
            "Only an Initialized Block may be converted to an Uninitialized Block",
            "the mapped precheck message must match the oracle"
        );

        // convertToInitialized is unchanged (already the oracle's wording).
        let (rc, result) = plan_op(&fx, op(OP_TO_INIT, id), block, None, &[], &[], 0);
        assert_eq!(rc, GN_MEM_ILLEGAL_ARG, "mapped to-init stays refused");
        assert_eq!(result.plan, u64::MAX, "no plan handle on failure");
        assert_eq!(
            last_error(),
            "Block is of a type that cannot be initialized",
            "the mapped to-init message is unchanged"
        );
    }
}
