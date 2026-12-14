//! T1 LS-1 U7 (A14/A15): memory-domain events and the bytes-changed event.
//!
//! RED phase: this file is written against
//! `docs/programdb/design/t1-ls1-u7-events-bytes-changed-design.md` §4/§5 before
//! the exports exist, so the RED run records the unresolved imports
//! (`gn_event_*` / `gn_mem_event_detail`, `GnMemEventDetail`) and the missing
//! `GN_EV_MEM_*` values. The GREEN phase implements `db::events`,
//! `db::ffi_events`, `db::ffi_mem` and `db::mem_struct` and re-runs this file
//! unchanged.
//!
//! Every case drives the kernel: rows live in the U1 V3 block/sub tables,
//! chains live in the chained-buffer engine, events live in the G6 queue of the
//! buffer-manager handle. Nothing here calls Java; `MemoryMapDB.java` /
//! `TraceMemory` quoted in the design are the oracle for **what** to assert.
#![allow(unused_unsafe)]

use ghidra_native::db::events::{GnEvent, GnMemEventDetail, GN_EVENT_NO_KEY};
use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open};
use ghidra_native::db::ffi_chained::{gn_chained_close, gn_chained_create, gn_chained_put};
use ghidra_native::db::ffi_events::{
    gn_event_clear, gn_event_count, gn_event_poll, gn_event_suppressed_count,
    gn_events_set_enabled, gn_mem_event_detail,
};
use ghidra_native::db::ffi_mem::{gn_mem_attach, gn_mem_put_into, gn_mem_set_block_addr, GnMemSub};
use ghidra_native::db::ffi_table::{
    gn_table_bind_master, gn_table_close, gn_table_open, gn_table_put,
};
use ghidra_native::db::mem_struct::{
    gn_mem_struct_commit, gn_mem_struct_plan, GnMemStructBlockReq, GnMemStructOp,
    GnMemStructPlanRequest, GnMemStructResult,
};
use ghidra_native::db::row_codec_memory::{
    gn_mem_encode_block_row_v3, gn_mem_encode_sub_row_v3, GnMemBlockRowV3, GnMemSubRowV3,
};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const GN_E_ILLEGAL_ARG: i32 = -4;
const GN_E_NO_SUCH_ELEMENT: i32 = -5;
const GN_E_BAD_HANDLE: i32 = -100;

/// `gn_event_type` (design §4.1): 1..10 keep G6's values, 11..17 are U7.
const GN_EV_TXN_BEGIN: i32 = 6;
const GN_EV_TXN_END: i32 = 7;
const GN_EV_RESTORED: i32 = 9;
const GN_EV_MEM_BLOCK_REMOVED: i32 = 12;
const GN_EV_MEM_BLOCK_CHANGED: i32 = 13;
const GN_EV_MEM_BLOCK_MOVED: i32 = 14;
const GN_EV_MEM_BLOCK_SPLIT: i32 = 15;
const GN_EV_MEM_BLOCKS_JOINED: i32 = 16;
const GN_EV_MEM_BYTES_CHANGED: i32 = 17;

/// `(space << 48) | offset`, the Rust-side encoding Java only decodes.
fn addr(space: i64, offset: i64) -> i64 {
    (space << 48) | offset
}

/// Table schemas (`MemoryMapDBAdapterV3.java:60-70`).
const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];
const BLOCK_FIELDS: [u8; 7] = [4, 4, 4, 0, 3, 3, 2];
const SUB_FIELDS: [u8; 6] = [3, 0, 3, 3, 2, 3];
const BLOCKS_TABLE_NUM: i64 = 2;
const SUBS_TABLE_NUM: i64 = 3;

/// Persisted `V3_SUB_TYPE_COL` values.
const BUFFER: u32 = 2;
const UNINITIALIZED: u32 = 3;

const OP_SPLIT: u32 = 1;
const OP_JOIN: u32 = 2;
const OP_TO_INIT: u32 = 3;
const OP_REMOVE: u32 = 5;

const ADDRESS_SPACE: u32 = 3;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn be4(v: i32) -> [u8; 4] {
    (v as u32).to_be_bytes()
}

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
    assert_eq!(
        gn_mem_encode_block_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len),
        GN_OK
    );
    out.truncate(len as usize);
    out
}

fn encode_sub(row: &GnMemSubRowV3) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut len = 0i32;
    assert_eq!(
        gn_mem_encode_sub_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len),
        GN_OK
    );
    assert_eq!(len, 37);
    out.truncate(len as usize);
    out
}

/// One block as the planner receives it.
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
        let body = master_body(4096);
        let mut root = -1i32;
        let mut inserted = 0u8;
        assert_eq!(
            gn_table_put(
                master,
                BLOCKS_TABLE_NUM,
                body.as_ptr(),
                body.len() as i32,
                &mut root,
                &mut inserted,
            ),
            GN_OK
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
            GN_OK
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
            GN_OK
        );
        assert_eq!(gn_table_bind_master(blocks, root, BLOCKS_TABLE_NUM), GN_OK);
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
            GN_OK
        );
        assert_eq!(gn_table_bind_master(subs, subs_root, SUBS_TABLE_NUM), GN_OK);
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

    fn write_block(&self, block: &Blk) {
        self.put_row(self.blocks, block.id as i64, &encode_block(&block.row()));
        for (row, key) in block.subs.iter().zip(block.sub_keys.iter()) {
            self.put_row(self.subs, *key, &encode_sub(row));
        }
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
            "attach {block_id}: {}",
            last_error()
        );
    }

    /// The address facts Java pushes (`gn_mem_set_block_addr`).
    fn set_addr(&self, block_id: i32, base: i64) {
        assert_eq!(
            unsafe { gn_mem_set_block_addr(self.bm, block_id, ADDRESS_SPACE, base, 0b001) },
            GN_OK,
            "addr {block_id}: {}",
            last_error()
        );
    }

    fn detail(&self, seq: i64) -> GnMemEventDetail {
        let mut out = GnMemEventDetail::default();
        assert_eq!(
            unsafe { gn_mem_event_detail(self.bm, seq, &mut out) },
            GN_OK,
            "detail {seq}: {}",
            last_error()
        );
        out
    }

    fn detail_rc(&self, seq: i64) -> i32 {
        let mut out = GnMemEventDetail::default();
        unsafe { gn_mem_event_detail(self.bm, seq, &mut out) }
    }

    fn clear_events(&self) {
        assert_eq!(gn_event_clear(self.bm), GN_OK);
    }

    fn count(&self) -> i32 {
        let mut count = 0i32;
        assert_eq!(gn_event_count(self.bm, &mut count, 0), GN_OK);
        count
    }

    fn poll_all(&self, visible_only: bool) -> Vec<GnEvent> {
        let mut all = Vec::new();
        loop {
            let mut buf = vec![GnEvent::default(); 256];
            let mut taken = 0i32;
            assert_eq!(
                gn_event_poll(
                    self.bm,
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    &mut taken,
                    u8::from(visible_only)
                ),
                GN_OK
            );
            if taken == 0 {
                break;
            }
            all.extend_from_slice(&buf[..taken as usize]);
        }
        all
    }

    fn plan(
        &self,
        op: GnMemStructOp,
        main: &Blk,
        other: Option<&Blk>,
        block_keys: &[i64],
        sub_keys: &[i64],
        gbyte: i64,
    ) -> GnMemStructResult {
        let main_req = main.req();
        let other_req = other.map(|b| b.req());
        let request = GnMemStructPlanRequest {
            op,
            blocks_table: self.blocks,
            subs_table: self.subs,
            main: &main_req,
            other: other_req.as_ref().map_or(std::ptr::null(), |r| r),
            block_keys: block_keys.as_ptr(),
            block_key_count: block_keys.len() as i32,
            sub_keys: sub_keys.as_ptr(),
            sub_key_count: sub_keys.len() as i32,
            gbyte,
        };
        let mut result = GnMemStructResult {
            plan: 0,
            mutations: std::ptr::null(),
            events: std::ptr::null(),
            mutation_count: 0,
            event_count: 0,
            mirror_action: 0,
            rebuild: 0,
            state: 0,
            _pad: [0; 5],
            new_block_id: -1,
            needed_keys: 0,
        };
        assert_eq!(
            unsafe { gn_mem_struct_plan(self.bm, &request, &mut result) },
            GN_OK,
            "plan: {}",
            last_error()
        );
        result
    }

    fn commit(&self, result: &GnMemStructResult) -> i32 {
        let mut new_block = -99i32;
        assert_eq!(
            unsafe { gn_mem_struct_commit(self.bm, result.plan, &mut new_block) },
            GN_OK,
            "commit: {}",
            last_error()
        );
        new_block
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

/// The memory-domain events (11..17) in `events`: the row-table events G6
/// records for the commit's own row writes are not U7's subjects.
fn mem_events(events: &[GnEvent]) -> Vec<GnEvent> {
    events
        .iter()
        .filter(|e| (11..=17).contains(&e.kind))
        .copied()
        .collect()
}

fn op(kind: u32, block_id: i32, other: i32, split_offset: i64) -> GnMemStructOp {
    GnMemStructOp {
        kind,
        block_id,
        other_block_id: other,
        _pad: 0,
        split_offset,
        initial_value: 0,
        space_flags: 0,
        _pad2: [0; 6],
    }
}

fn uninit_sub(len: i64) -> GnMemSub {
    GnMemSub {
        kind: UNINITIALIZED,
        chain_id: -1,
        byte_len: len,
        block_offset: 0,
        chain_base: 0,
    }
}

fn buffer_sub(chain: i32, len: i64) -> GnMemSub {
    GnMemSub {
        kind: BUFFER,
        chain_id: chain,
        byte_len: len,
        block_offset: 0,
        chain_base: 0,
    }
}

// ---- R0: ABI guards ----

#[test]
fn r0_layout_and_enum_are_append_only() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<GnEvent>(), 48);
    assert_eq!(align_of::<GnEvent>(), 8);
    assert_eq!(offset_of!(GnEvent, seq), 0);
    assert_eq!(offset_of!(GnEvent, kind), 8);
    assert_eq!(offset_of!(GnEvent, len), 12);
    assert_eq!(offset_of!(GnEvent, table_num), 16);
    assert_eq!(offset_of!(GnEvent, key), 24);
    assert_eq!(offset_of!(GnEvent, txn), 32);
    assert_eq!(offset_of!(GnEvent, depth), 40);
    assert_eq!(offset_of!(GnEvent, visible), 44);

    assert_eq!(size_of::<GnMemEventDetail>(), 48);
    assert_eq!(align_of::<GnMemEventDetail>(), 8);
    assert_eq!(offset_of!(GnMemEventDetail, seq), 0);
    assert_eq!(offset_of!(GnMemEventDetail, addr1), 8);
    assert_eq!(offset_of!(GnMemEventDetail, addr2), 16);
    assert_eq!(offset_of!(GnMemEventDetail, block_id_old), 24);
    assert_eq!(offset_of!(GnMemEventDetail, block_id_new), 32);
    assert_eq!(offset_of!(GnMemEventDetail, reserved), 40);

    assert_eq!(addr(0, 0), 0);
    assert_eq!(addr(3, 0x1005), 0x0003_0000_0000_1005);
    assert!(
        GN_EVENT_NO_KEY < 0,
        "NO_KEY can never be an encoded address"
    );
}

// ---- R1: gn_mem_put_into emits BYTES_CHANGED ----

/// A block `id` of `len` bytes backed by one buffer chain, with address facts.
fn buffer_block(fx: &Fixture, id: i32, start: i64, len: i64) -> Blk {
    let chain = fx.chain(&vec![0u8; len as usize]);
    let key = i64::from(id);
    let block = Blk::new(id, "bytes", start, len)
        .with_sub(key, sub_row(key, BUFFER as u8, len, 0, chain, 0));
    fx.write_block(&block);
    fx.attach(id, &[buffer_sub(chain, len)]);
    fx.set_addr(id, start);
    block
}

#[test]
fn r1_put_into_emits_bytes_changed_with_encoded_addresses() {
    let fx = Fixture::new();
    let _block = buffer_block(&fx, 7, 0x1000, 64);
    fx.clear_events();

    let src = [0xAAu8, 0xBB, 0xCC];
    let count = unsafe { gn_mem_put_into(fx.bm, 7, 5, src.as_ptr(), src.len() as i64) };
    assert_eq!(count, 3, "the write stored three bytes");

    let events = fx.poll_all(false);
    assert_eq!(events.len(), 1, "exactly one event for one write");
    let event = &events[0];
    assert_eq!(event.kind, GN_EV_MEM_BYTES_CHANGED);
    assert_eq!(event.len, 3);
    assert_eq!(event.table_num, 0, "the Java listener takes no block id");
    assert_eq!(event.key, addr(3, 0x1005), "key is the encoded start");
    assert_eq!(event.visible, 1);

    let detail = fx.detail(event.seq);
    assert_eq!(detail.seq, event.seq);
    assert_eq!(detail.addr1, addr(3, 0x1005));
    assert_eq!(detail.addr2, addr(3, 0x1007), "addr2 is the last byte");
    assert_eq!(detail.block_id_old, 0);
    assert_eq!(detail.block_id_new, 0);

    // Read-only: polling consumed the event but the detail is still there, and
    // a second query returns it unchanged.
    assert_eq!(fx.count(), 0);
    assert_eq!(fx.detail(event.seq), detail);
}

#[test]
fn r1_sequence_is_the_queues_own_and_strictly_increasing() {
    let fx = Fixture::new();
    let _block = buffer_block(&fx, 8, 0x2000, 32);
    fx.clear_events();
    let src = [1u8, 2];
    for offset in [0i64, 10] {
        assert_eq!(
            unsafe { gn_mem_put_into(fx.bm, 8, offset, src.as_ptr(), src.len() as i64) },
            2
        );
    }
    let events = fx.poll_all(false);
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].seq, events[0].seq + 1);
    assert_eq!(events[0].key, addr(3, 0x2000));
    assert_eq!(events[1].key, addr(3, 0x200a));
}

#[test]
fn r7_clamped_write_reports_the_stored_count_not_the_request() {
    let fx = Fixture::new();
    let _block = buffer_block(&fx, 9, 0x3000, 8);
    fx.clear_events();

    let src = [0x5Au8; 10];
    let count = unsafe { gn_mem_put_into(fx.bm, 9, 6, src.as_ptr(), src.len() as i64) };
    assert_eq!(count, 2, "only the tail that fits is stored");

    let events = fx.poll_all(false);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, GN_EV_MEM_BYTES_CHANGED);
    assert_eq!(events[0].len, 2, "the event reports the clamp");
    let detail = fx.detail(events[0].seq);
    assert_eq!(detail.addr1, addr(3, 0x3006));
    assert_eq!(detail.addr2, addr(3, 0x3007), "last byte of the block");
}

#[test]
fn a_zero_length_write_emits_nothing() {
    let fx = Fixture::new();
    let _block = buffer_block(&fx, 10, 0x4000, 8);
    fx.clear_events();
    let src = [0u8; 1];
    assert_eq!(unsafe { gn_mem_put_into(fx.bm, 10, 0, src.as_ptr(), 0) }, 0);
    assert_eq!(fx.count(), 0, "nothing was stored, so nothing changed");
}

// ---- R2: convert emits CHANGED then BYTES_CHANGED ----

#[test]
fn r2_convert_to_initialized_emits_changed_then_bytes_changed() {
    let fx = Fixture::new();
    let key = 11i64;
    let block = Blk::new(11, "uninit", 0x5000, 16)
        .with_sub(key, sub_row(key, UNINITIALIZED as u8, 16, 0, 0, 0));
    fx.write_block(&block);
    fx.attach(11, &[uninit_sub(16)]);
    fx.set_addr(11, 0x5000);

    fx.clear_events();
    let result = fx.plan(op(OP_TO_INIT, 11, -1, 0), &block, None, &[], &[500, 501], 8);
    fx.commit(&result);

    let all = fx.poll_all(false);
    assert!(
        !all.iter().any(|e| e.kind == GN_EV_RESTORED),
        "no RESTORED between the two memory events"
    );
    let events = mem_events(&all);
    let kinds: Vec<i32> = events.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [GN_EV_MEM_BLOCK_CHANGED, GN_EV_MEM_BYTES_CHANGED],
        "fireBlockChanged then fireBytesChanged, with no RESTORED between"
    );
    assert_eq!(events[0].len, 0, "CHANGED carries len 0");
    assert_eq!(events[0].table_num, 11);
    assert_eq!(events[0].key, addr(3, 0x5000));
    assert_eq!(events[1].len, 16);
    assert_eq!(events[1].table_num, 0);

    let changed = fx.detail(events[0].seq);
    assert_eq!(changed.addr1, addr(3, 0x5000));
    assert_eq!(changed.addr2, GN_EVENT_NO_KEY);
    let bytes = fx.detail(events[1].seq);
    assert_eq!(bytes.addr1, addr(3, 0x5000));
    assert_eq!(bytes.addr2, addr(3, 0x500f));
}

// ---- R3: join reports JOINED, never MOVED ----

#[test]
fn r3_join_reports_joined_with_old_and_new_ids() {
    let fx = Fixture::new();
    let first_key = 20i64;
    let second_key = 21i64;
    let first = Blk::new(first_key as i32, "left", 0x6000, 16).with_sub(
        first_key,
        sub_row(first_key, UNINITIALIZED as u8, 16, 0, 0, 0),
    );
    let second = Blk::new(second_key as i32, "right", 0x6010, 16).with_sub(
        second_key,
        sub_row(second_key, UNINITIALIZED as u8, 16, 0, 0, 0),
    );
    fx.write_block(&first);
    fx.write_block(&second);
    fx.attach(first_key as i32, &[uninit_sub(16)]);
    fx.attach(second_key as i32, &[uninit_sub(16)]);
    fx.set_addr(first_key as i32, 0x6000);
    fx.set_addr(second_key as i32, 0x6010);

    fx.clear_events();
    let result = fx.plan(
        op(OP_JOIN, first_key as i32, second_key as i32, 0),
        &first,
        Some(&second),
        &[],
        &[],
        1 << 30,
    );
    fx.commit(&result);

    let events = mem_events(&fx.poll_all(false));
    let kinds: Vec<i32> = events.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [GN_EV_MEM_BLOCKS_JOINED]);
    assert_ne!(
        events[0].kind, GN_EV_MEM_BLOCK_MOVED,
        "the reserved MOVED value is never produced"
    );
    assert_eq!(events[0].table_num, first_key);
    assert_eq!(events[0].len, 32);
    assert_eq!(events[0].key, addr(3, 0x6000), "key is the merged start");
    let detail = fx.detail(events[0].seq);
    assert_eq!(detail.addr1, addr(3, 0x6010), "old (absorbed) start");
    assert_eq!(detail.addr2, addr(3, 0x6000), "new (merged) start");
    assert_eq!(detail.block_id_old, second_key);
    assert_eq!(detail.block_id_new, first_key);
}

#[test]
fn r3_join_while_disabled_is_suppressed_then_restored() {
    let fx = Fixture::new();
    let k0 = 22i64;
    let k1 = 23i64;
    let a = Blk::new(k0 as i32, "a", 0x7000, 8)
        .with_sub(k0, sub_row(k0, UNINITIALIZED as u8, 8, 0, 0, 0));
    let b = Blk::new(k1 as i32, "b", 0x7008, 8)
        .with_sub(k1, sub_row(k1, UNINITIALIZED as u8, 8, 0, 0, 0));
    fx.write_block(&a);
    fx.write_block(&b);
    fx.attach(k0 as i32, &[uninit_sub(8)]);
    fx.attach(k1 as i32, &[uninit_sub(8)]);
    fx.set_addr(k0 as i32, 0x7000);
    fx.set_addr(k1 as i32, 0x7008);
    fx.clear_events();

    assert_eq!(gn_events_set_enabled(fx.bm, 0), GN_OK);
    let result = fx.plan(
        op(OP_JOIN, k0 as i32, k1 as i32, 0),
        &a,
        Some(&b),
        &[],
        &[],
        1 << 30,
    );
    fx.commit(&result);
    assert_eq!(gn_events_set_enabled(fx.bm, 1), GN_OK);
    let mut suppressed = 0i64;
    assert_eq!(gn_event_suppressed_count(fx.bm, &mut suppressed), GN_OK);
    assert!(suppressed >= 1, "the join was produced while disabled");

    let visible = fx.poll_all(true);
    assert_eq!(
        visible.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [GN_EV_RESTORED],
        "the shell dispatches the restore, then reads the detail by seq"
    );
    let all = fx.poll_all(false);
    let mem = mem_events(&all);
    assert_eq!(
        mem.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [GN_EV_MEM_BLOCKS_JOINED],
        "the suppressed join was queued, not dropped"
    );
    assert_eq!(mem[0].visible, 0);
    assert!(fx.detail(mem[0].seq).block_id_old == k1);
}

// ---- R4: split / remove detail ----

#[test]
fn r4_split_reports_original_and_fresh_block() {
    let fx = Fixture::new();
    let key = 30i64;
    let chain = fx.chain(&[0x11; 32]);
    let block = Blk::new(key as i32, "splitme", 0x8000, 32)
        .with_sub(key, sub_row(key, BUFFER as u8, 32, 0, chain, 0));
    fx.write_block(&block);
    fx.attach(key as i32, &[buffer_sub(chain, 32)]);
    fx.set_addr(key as i32, 0x8000);
    fx.clear_events();

    let result = fx.plan(
        op(OP_SPLIT, key as i32, -1, 10),
        &block,
        None,
        &[2048],
        &[501],
        1 << 30,
    );
    let new_block = fx.commit(&result);

    let events = mem_events(&fx.poll_all(false));
    assert_eq!(
        events.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [GN_EV_MEM_BLOCK_SPLIT]
    );
    let event = &events[0];
    assert_eq!(event.table_num, key, "table_num is the original block");
    assert_eq!(event.len, 32, "len is the original block length");
    assert_eq!(event.key, addr(3, 0x8000));
    let detail = fx.detail(event.seq);
    assert_eq!(detail.addr1, addr(3, 0x8000), "original start");
    assert_eq!(detail.addr2, addr(3, 0x800a), "new half start");
    assert_eq!(detail.block_id_old, key);
    assert_eq!(detail.block_id_new, new_block as i64);
}

#[test]
fn r4_remove_reports_the_removed_range() {
    let fx = Fixture::new();
    let key = 31i64;
    let block = Blk::new(key as i32, "gone", 0x9000, 8)
        .with_sub(key, sub_row(key, UNINITIALIZED as u8, 8, 0, 0, 0));
    fx.write_block(&block);
    fx.attach(key as i32, &[uninit_sub(8)]);
    fx.set_addr(key as i32, 0x9000);
    fx.clear_events();

    let result = fx.plan(
        op(OP_REMOVE, key as i32, -1, 0),
        &block,
        None,
        &[],
        &[],
        1 << 30,
    );
    fx.commit(&result);

    let events = mem_events(&fx.poll_all(false));
    assert_eq!(
        events.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [GN_EV_MEM_BLOCK_REMOVED]
    );
    assert_eq!(events[0].len, 8);
    assert_eq!(events[0].key, addr(3, 0x9000));
    let detail = fx.detail(events[0].seq);
    assert_eq!(detail.addr1, addr(3, 0x9000));
    assert_eq!(detail.addr2, addr(3, 0x9007));
    assert_eq!(detail.block_id_old, 0);
    assert_eq!(detail.block_id_new, 0);
}

// ---- R5/R6: detail contract, pressure, clear ----

#[test]
fn r5_detail_contract() {
    let fx = Fixture::new();
    let mut out = GnMemEventDetail::default();
    assert_eq!(
        unsafe { gn_mem_event_detail(fx.bm, 1, std::ptr::null_mut()) },
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        unsafe { gn_mem_event_detail(fx.bm, 1, &mut out) },
        GN_E_NO_SUCH_ELEMENT,
        "a seq that was never produced"
    );
    assert_eq!(fx.detail_rc(i64::MAX), GN_E_NO_SUCH_ELEMENT);
    assert_eq!(
        unsafe { gn_mem_event_detail(0, 1, &mut out) },
        GN_E_BAD_HANDLE,
        "an unknown manager"
    );

    let _block = buffer_block(&fx, 12, 0xa000, 4);
    fx.clear_events();
    let src = [1u8];
    assert_eq!(unsafe { gn_mem_put_into(fx.bm, 12, 0, src.as_ptr(), 1) }, 1);
    let events = fx.poll_all(false);
    assert_eq!(fx.detail_rc(events[0].seq), GN_OK);
    fx.clear_events();
    assert_eq!(
        fx.detail_rc(events[0].seq),
        GN_E_NO_SUCH_ELEMENT,
        "clear drops the detail with its event"
    );
}

#[test]
fn r5_pressure_keeps_every_event_and_clear_keeps_the_sequence() {
    let fx = Fixture::new();
    let _block = buffer_block(&fx, 13, 0xb000, 1);
    fx.clear_events();
    let src = [7u8];
    let total = 65_538i64;
    for _ in 0..total {
        assert_eq!(unsafe { gn_mem_put_into(fx.bm, 13, 0, src.as_ptr(), 1) }, 1);
    }
    assert_eq!(fx.count(), total as i32);
    let events = fx.poll_all(false);
    assert_eq!(events.len() as i64, total);
    let base = events[0].seq;
    for pair in events.windows(2) {
        assert_eq!(
            pair[1].seq,
            pair[0].seq + 1,
            "no event is dropped or reordered"
        );
    }
    assert!(events.iter().all(|e| e.kind == GN_EV_MEM_BYTES_CHANGED));
    assert_eq!(
        fx.detail_rc(events.last().unwrap().seq),
        GN_OK,
        "the detail survives the whole queue"
    );

    fx.clear_events();
    assert_eq!(unsafe { gn_mem_put_into(fx.bm, 13, 0, src.as_ptr(), 1) }, 1);
    let after = fx.poll_all(false);
    assert_eq!(after[0].seq, base + total, "clear does not reset seq");
}

#[test]
fn r8_read_path_takes_no_event_nor_queue_growth() {
    let fx = Fixture::new();
    let _block = buffer_block(&fx, 14, 0xc000, 8);
    fx.clear_events();
    let mut dst = [0u8; 8];
    assert_eq!(
        unsafe { ghidra_native::db::ffi_mem::gn_mem_get_into(fx.bm, 14, 0, dst.as_mut_ptr(), 8) },
        8
    );
    assert_eq!(
        fx.count(),
        0,
        "reading is not a bytes-changed production point"
    );
    // Transaction boundaries also do not fabricate memory events.
    assert_eq!(fx.poll_all(false).len(), 0);
    let _ = GN_EV_TXN_BEGIN;
    let _ = GN_EV_TXN_END;
    let _ = GN_EV_MEM_BLOCK_MOVED;
    let _ = gn_chained_close;
}
