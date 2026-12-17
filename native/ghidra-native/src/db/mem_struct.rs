//! T1 LS-1 U4 (A12): block-structure operations over the V3 row tables.
//!
//! `MemoryMapDB.split` / `.join` / `.convertToInitialized` /
//! `.convertToUninitialized` / `.removeBlock` mutate the *structure* of a block
//! (`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/`):
//! they rewrite the `Memory Blocks` row, insert/delete/rewrite `Sub Memory
//! Blocks` rows, cut or append the backing chains, and then tell the shell to
//! rebuild its block objects (`initializeBlocks` / `fireBlockChanged`).
//!
//! This module is that sequence as a plan/commit pair over the append-only ABI:
//!
//! * [`gn_mem_struct_plan`] reads the current rows, checks the Java
//!   preconditions (refusal text and order from the oracle), and returns a
//!   read-only description of every mutation, event and mirror action the
//!   commit will perform. Planning never writes a row, never opens a chain and
//!   never touches the block mirror.
//! * [`gn_mem_struct_commit`] re-verifies that the rows the plan was built from
//!   are still current, runs the chain operations (split/append/create+fill),
//!   writes the rows, deletes the rows, rebuilds or drops the mirror images and
//!   releases the chains the structure dropped. A plan is committed at most
//!   once.
//! * [`gn_mem_struct_abort`] drops an uncommitted plan.
//! * [`gn_mem_rebuild_from_tables`] is the `initializeBlocks()` half: it reloads
//!   every block image from the two tables (and detaches images whose block row
//!   is gone).
//! * [`gn_mem_struct_add_block`] (C11, A02) is the *creation* half the structure
//!   operations could not express: it writes one block row plus its sub rows,
//!   registers the block's own range in the `Address Map` table, updates the
//!   address-index projection and publishes the one `GN_EV_MEM_BLOCK_ADDED`
//!   fact (`MemoryMapDBAdapterV3Base.createBlockBody` +
//!   `updateAddressMapForAllAddresses` + `MemoryMapDB.fireBlockAdded`).
//!
//! The sub-block rows are authoritative; the planner reads them from the table
//! instead of trusting the caller's `GnMemStructBlockReq` payload, which is why
//! that struct only contributes its `block_id` here (a deviation from design
//! §4.2 recorded in `docs/programdb/evidence/rust-core/u4/CONTRACT.md`).
//!
//! No existing struct, export or error code changes: the only new codes are the
//! re-used `-2`, `-9`, `-14` and `-1`, and `GN_ABI_VERSION` stays `0x0001_0002`.

// The table and chain entrances are safe `extern "C"` functions; the `unsafe`
// blocks that remain around them mark the FFI boundary without taking a
// pointer, which is why the lint is allowed module-wide instead of being
// scattered as exceptions.
#![allow(unused_unsafe)]

use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{LazyLock, Mutex};

use super::address_map;
use super::events::{
    encode_mem_address, GnMemEventDetail, GN_EVENT_NO_KEY, GN_EV_MEM_BLOCKS_JOINED,
    GN_EV_MEM_BLOCK_ADDED, GN_EV_MEM_BLOCK_CHANGED, GN_EV_MEM_BLOCK_REMOVED, GN_EV_MEM_BLOCK_SPLIT,
    GN_EV_MEM_BYTES_CHANGED,
};
use super::ffi_address_map::{self, gn_addr_map_key_range};
use super::ffi_bmgr::with_bm;
use super::ffi_chained::{
    gn_chained_append, gn_chained_close, gn_chained_create, gn_chained_delete, gn_chained_open,
    gn_chained_put, gn_chained_split,
};
use super::ffi_mem::{self, GnMemSub};
use super::ffi_table::{
    gn_table_alloc_key, gn_table_delete, gn_table_get, gn_table_iter_close,
    gn_table_iter_next_page, gn_table_iter_open, gn_table_put,
};
use super::mem_addr_index::{self, GnMemBlockDesc};
use super::row_codec_memory::{
    gn_mem_decode_block_row_v3, gn_mem_decode_sub_row_v3, gn_mem_encode_block_row_v3,
    gn_mem_encode_sub_row_v3, GnMemBlockRowV3, GnMemSubRowV3, GN_E_BUFFER_TOO_SMALL,
    GN_MEM_BAD_ROW, GN_MEM_ILLEGAL_ARG,
};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

/// `Memory.GBYTE` (`Memory.java:39-45`): the largest sub-block Java creates and
/// the ceiling the Buffer merge is compared against.
const GBYTE: i64 = 1 << 30;
/// `Memory.MAX_BLOCK_SIZE`: the largest block `convertToInitialized` accepts.
const MAX_BLOCK_SIZE: i64 = 16 * GBYTE;
/// Upper bound on the number of rows one plan may create (`MAX_SUBS` of the
/// row codec), so a corrupt length cannot turn into an unbounded row loop.
const MAX_SUBS: usize = 1 << 20;

/* ------------------------------------------------------------------ *
 * Operation / mutation / event / result ABI (design §4.1)
 * ------------------------------------------------------------------ */

/// `GnMemStructOp.kind` values, one per Java entry point.
pub const GN_MEM_STRUCT_SPLIT: u32 = 1;
pub const GN_MEM_STRUCT_JOIN: u32 = 2;
pub const GN_MEM_STRUCT_TO_INITIALIZED: u32 = 3;
pub const GN_MEM_STRUCT_TO_UNINITIALIZED: u32 = 4;
pub const GN_MEM_STRUCT_REMOVE: u32 = 5;

/// `GnMemStructMutation.op` values.
pub const GN_MEM_STRUCT_MUT_PUT_BLOCK: u32 = 1;
pub const GN_MEM_STRUCT_MUT_PUT_SUB: u32 = 2;
pub const GN_MEM_STRUCT_MUT_DELETE_BLOCK: u32 = 3;
pub const GN_MEM_STRUCT_MUT_DELETE_SUB: u32 = 4;

/// `GnMemStructMutation.key_kind` values.
pub const GN_MEM_STRUCT_KEY_EXISTING: u32 = 0;
pub const GN_MEM_STRUCT_KEY_FRESH_BLOCK: u32 = 1;
pub const GN_MEM_STRUCT_KEY_FRESH_SUB: u32 = 2;

/// `GnMemStructMutation.table` values.
pub const GN_MEM_STRUCT_TABLE_BLOCKS: u32 = 1;
pub const GN_MEM_STRUCT_TABLE_SUBS: u32 = 2;

/// `GnMemStructResult.mirror_action` values.
pub const GN_MEM_STRUCT_MIRROR_NONE: u8 = 0;
pub const GN_MEM_STRUCT_MIRROR_RELOAD: u8 = 1;
pub const GN_MEM_STRUCT_MIRROR_DETACH: u8 = 2;
pub const GN_MEM_STRUCT_MIRROR_RELOAD_BOTH: u8 = 3;
pub const GN_MEM_STRUCT_MIRROR_RELOAD_AND_DETACH_SECOND: u8 = 4;

/// `GnMemStructEvent.kind` values (provisional; U7 owns the real event ABI).
pub const GN_MEM_STRUCT_EVENT_SPLIT: u32 = 1;
pub const GN_MEM_STRUCT_EVENT_JOINED: u32 = 2;
pub const GN_MEM_STRUCT_EVENT_CHANGED: u32 = 3;
pub const GN_MEM_STRUCT_EVENT_BYTES_CHANGED: u32 = 4;
pub const GN_MEM_STRUCT_EVENT_REMOVED: u32 = 5;

/// Persisted `V3_SUB_TYPE_COL` values (`MemoryMapDBAdapterV3.java:54-58`).
const KIND_BIT_MAPPED: u8 = 0;
const KIND_BYTE_MAPPED: u8 = 1;
const KIND_BUFFER: u8 = 2;
const KIND_UNINITIALIZED: u8 = 3;
const KIND_FILE_BYTES: u8 = 4;

/// The `block_id` a plan-time event carries for the block a split creates; the
/// commit resolves it to the fresh key and reports it in `out_new_block`.
pub const GN_MEM_STRUCT_NEW_BLOCK: i32 = -1;

/// The overlay-chain encoding carried by the tail half of a split mapped
/// sub-block: its byte-ratio scheme (`data1`) and encoded source address
/// (`data2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayTail {
    pub scheme: i32,
    pub encoded_address: i64,
}

/// Decode a persisted `ByteMappingScheme` integer into its `(m, s)` ratio
/// (`ByteMappingScheme.java:36-51`). Zero is the compatibility encoding of
/// 1:1; nonzero values pack `m` in bits 7..14 and `s` in bits 0..7, and only
/// `1 <= m <= s <= 127` is valid.
pub(crate) fn decode_byte_scheme(scheme: i32) -> Option<(i32, i32)> {
    if scheme == 0 {
        return Some((1, 1));
    }
    if scheme < 0 || scheme > 0x3fff {
        return None;
    }
    let m = (scheme >> 7) & 0x7f;
    let s = scheme & 0x7f;
    if m < 1 || s < 1 || m > s {
        return None;
    }
    Some((m, s))
}

/// Whether a persisted byte-mapping scheme decodes to 1:1
/// (`ByteMappingScheme.isOneToOneMapping` judges `s <= 1`). This accepts the
/// canonical on-disk 1:1 value `0` (`ByteMappedSubMemoryBlock` writes
/// `data1 == 0`, never `1`) and the non-canonical equivalent `129`.
pub fn is_one_to_one_byte_scheme(scheme: i32) -> bool {
    decode_byte_scheme(scheme).map_or(false, |(_, s)| s <= 1)
}

/// C4 overlay-chain encoder, shared by consumers that advance a persisted
/// mapped sub-row across a split (C4's `gn_mem_struct_plan` split and C5's
/// sub-block plans; design §2.7/§3.4, M-DEC-6). For a 1:1 byte-mapped row it
/// returns the canonical scheme `0` and the encoded source address advanced by
/// `advance_bytes` source bytes. Any other mapping is not representable by
/// this encoder and yields `None`, so callers keep their refusal. This surface
/// is Rust-internal only; no FFI was added.
pub fn encode_overlay_split_tail(
    kind: u8,
    scheme: i32,
    encoded_address: i64,
    advance_bytes: i64,
) -> Option<OverlayTail> {
    if kind != KIND_BYTE_MAPPED || !is_one_to_one_byte_scheme(scheme) {
        return None;
    }
    Some(OverlayTail {
        scheme: 0,
        encoded_address: encoded_address.saturating_add(advance_bytes),
    })
}

/// One structure operation. `split_offset` is only read by `SPLIT`,
/// `other_block_id` only by `JOIN`, `initial_value` only by
/// `TO_INITIALIZED`, `space_flags` only by `SPLIT` (bit 0 = OTHER overlay).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnMemStructOp {
    pub kind: u32,
    pub block_id: i32,
    pub other_block_id: i32,
    pub _pad: u32,
    pub split_offset: i64,
    pub initial_value: u8,
    pub space_flags: u8,
    pub _pad2: [u8; 6],
}

/// One row the commit writes or deletes, as data (not as a row body).
///
/// `key_kind` says whether `key` is a table key (`EXISTING`) or an index into
/// the caller's key pool (`FRESH_BLOCK` / `FRESH_SUB`); `block_id` is the parent
/// for a sub row (`NEW_BLOCK` while the parent key is still fresh);
/// `chain_id` is the backing chain a `Buffer` row will name, or `-1`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnMemStructMutation {
    pub op: u32,
    pub key_kind: u32,
    pub table: u32,
    pub block_id: i32,
    pub chain_id: i32,
    pub reserved: i32,
    pub key: i64,
    pub byte_len: i64,
    pub fill: u8,
    pub reserved2: [u8; 7],
}

/// One shell event the commit implies (`fireBlockSplit` &c.).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnMemStructEvent {
    pub kind: u32,
    pub block_id: i32,
    pub other_block_id: i32,
    pub reserved: i32,
    pub start: i64,
    pub length: i64,
}

/// One memory-domain event the commit publishes (U7 design §4.4), recorded at
/// plan time and resolved against the live block address facts only once every
/// kernel write has succeeded — the addresses are the *committed* ones, never
/// the caller's guess.
///
/// `table`, the key and both detail addresses are block references plus a
/// block-relative offset; [`EventBlock::Fresh`] means the block this plan
/// creates (a split's right half), whose id/address is only known at commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PlanMemEvent {
    kind: i32,
    table: EventBlock,
    key: EventBlock,
    key_off: i64,
    len: i32,
    addr1: EventBlock,
    addr1_off: i64,
    addr2: EventBlock,
    addr2_off: i64,
    block_id_old: EventBlock,
    block_id_new: EventBlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventBlock {
    /// The column does not apply (`0` for ids, `GN_EVENT_NO_KEY` for addresses).
    None,
    /// A persisted block id.
    Block(i32),
    /// The block the plan creates.
    Fresh,
}

const EMPTY_MEM_EVENT: PlanMemEvent = PlanMemEvent {
    kind: 0,
    table: EventBlock::None,
    key: EventBlock::None,
    key_off: 0,
    len: 0,
    addr1: EventBlock::None,
    addr1_off: 0,
    addr2: EventBlock::None,
    addr2_off: 0,
    block_id_old: EventBlock::None,
    block_id_new: EventBlock::None,
};

/// `gn_event.len` is an `i32` (`struct gn_event`); a block len beyond i32
/// cannot be expressed and saturates, exactly as `gn_event_poll` reports it.
fn event_len(len: i64) -> i32 {
    i32::try_from(len).unwrap_or(i32::MAX)
}

/// Plan result: an opaque plan handle plus the arrays the shell reads.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnMemStructResult {
    pub plan: u64,
    pub mutations: *const GnMemStructMutation,
    pub events: *const GnMemStructEvent,
    pub mutation_count: u32,
    pub event_count: u32,
    pub mirror_action: u8,
    pub rebuild: u8,
    pub state: u8,
    pub _pad: [u8; 5],
    pub new_block_id: i32,
    pub needed_keys: u32,
}

/// Caller's view of one involved block. Only `block_id` is authoritative; the
/// planner re-reads the row and the sub rows from the tables (see the module
/// docs). The payload is kept so the shell can pass the row it already holds
/// without a second call.
#[repr(C)]
pub struct GnMemStructBlockReq {
    pub block_id: i32,
    pub sub_count: i32,
    pub row: GnMemBlockRowV3,
    pub subs: *const GnMemSubRowV3,
    pub sub_keys: *const i64,
}

/// The planning request: the operation, the two table handles, the two blocks
/// and the caller's fresh-key pools. `gbyte` is `0` for the real 1 GiB (tests
/// pass a small value to keep the trace readable).
#[repr(C)]
pub struct GnMemStructPlanRequest {
    pub op: GnMemStructOp,
    pub blocks_table: u64,
    pub subs_table: u64,
    pub main: *const GnMemStructBlockReq,
    pub other: *const GnMemStructBlockReq,
    pub block_keys: *const i64,
    pub block_key_count: i32,
    pub sub_key_count: i32,
    pub sub_keys: *const i64,
    pub gbyte: i64,
}

/* ------------------------------------------------------------------ *
 * Errors and small codec helpers
 * ------------------------------------------------------------------ */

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

fn mem_illegal(message: &str) -> i32 {
    set_err(message, GN_MEM_ILLEGAL_ARG);
    GN_MEM_ILLEGAL_ARG
}

fn bad_row(message: &str) -> i32 {
    set_err(message, GN_MEM_BAD_ROW);
    GN_MEM_BAD_ROW
}

fn unknown_plan() -> i32 {
    set_err("unknown or already aborted structure plan", -1);
    -1
}

fn plan_drift() -> i32 {
    set_err(
        "the block or sub-block rows changed after the plan was built",
        GN_MEM_ILLEGAL_ARG,
    );
    GN_MEM_ILLEGAL_ARG
}

fn copy_string(pointer: *const u8, len: i32) -> Option<Vec<u8>> {
    if len < 0 || pointer.is_null() {
        None
    } else {
        Some(unsafe { std::slice::from_raw_parts(pointer, len as usize) }.to_vec())
    }
}

fn decode_block(body: &[u8]) -> Result<GnMemBlockRowV3, i32> {
    let mut row = unsafe { std::mem::zeroed::<GnMemBlockRowV3>() };
    let rc = unsafe { gn_mem_decode_block_row_v3(body.as_ptr(), body.len() as i32, &mut row) };
    if rc != GN_OK {
        return Err(rc);
    }
    Ok(row)
}

fn decode_sub(body: &[u8]) -> Result<GnMemSubRowV3, i32> {
    let mut row = unsafe { std::mem::zeroed::<GnMemSubRowV3>() };
    let rc = unsafe { gn_mem_decode_sub_row_v3(body.as_ptr(), body.len() as i32, &mut row) };
    if rc != GN_OK {
        return Err(rc);
    }
    Ok(row)
}

fn encode_block(block: &PlannedBlock) -> Result<Vec<u8>, i32> {
    let name = block.name.as_ref();
    let comments = block.comments.as_ref();
    let source = block.source.as_ref();
    let row = GnMemBlockRowV3 {
        name: name.map_or(std::ptr::null(), |value| value.as_ptr()),
        name_len: name.map_or(-1, |value| value.len() as i32),
        comments: comments.map_or(std::ptr::null(), |value| value.as_ptr()),
        comments_len: comments.map_or(-1, |value| value.len() as i32),
        source: source.map_or(std::ptr::null(), |value| value.as_ptr()),
        source_len: source.map_or(-1, |value| value.len() as i32),
        flags: block.flags,
        start_addr: block.start,
        length: block.length,
        segment: block.segment,
    };
    encode_block_row(&row)
}

fn encode_block_row(row: &GnMemBlockRowV3) -> Result<Vec<u8>, i32> {
    let mut capacity = 256usize;
    loop {
        let mut out = vec![0u8; capacity];
        let mut len = 0i32;
        let rc = unsafe {
            gn_mem_encode_block_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len)
        };
        if rc == GN_OK {
            out.truncate(len as usize);
            return Ok(out);
        }
        if rc == GN_E_BUFFER_TOO_SMALL {
            let next = if len > 0 {
                len as usize
            } else {
                capacity.saturating_mul(2)
            };
            capacity = next.max(capacity.saturating_mul(2));
            continue;
        }
        return Err(rc);
    }
}

fn encode_sub(row: &GnMemSubRowV3) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; 64];
    let mut len = 0i32;
    let rc = unsafe { gn_mem_encode_sub_row_v3(row, out.as_mut_ptr(), out.len() as i32, &mut len) };
    if rc != GN_OK {
        return Err(rc);
    }
    out.truncate(len as usize);
    Ok(out)
}

/* ------------------------------------------------------------------ *
 * Table access (get / put / delete / full scan)
 * ------------------------------------------------------------------ */

fn read_body(table: u64, key: i64) -> Result<Option<Vec<u8>>, i32> {
    let mut len = 0i32;
    let mut found = 0u8;
    let rc = unsafe { gn_table_get(table, key, std::ptr::null_mut(), 0, &mut len, &mut found) };
    if rc == GN_E_BUFFER_TOO_SMALL {
        if found == 0 {
            return Ok(None);
        }
        if len <= 0 {
            return Ok(Some(Vec::new()));
        }
        let mut body = vec![0u8; len as usize];
        let mut got = len;
        let mut found = 1u8;
        let rc = unsafe { gn_table_get(table, key, body.as_mut_ptr(), got, &mut got, &mut found) };
        if rc != GN_OK {
            return Err(rc);
        }
        body.truncate(got.max(0) as usize);
        return Ok(Some(body));
    }
    if rc != GN_OK {
        return Err(rc);
    }
    if found == 0 {
        return Ok(None);
    }
    Ok(Some(Vec::new()))
}

fn put_body(table: u64, key: i64, body: &[u8]) -> i32 {
    let mut root = -1i32;
    let mut inserted = 0u8;
    unsafe {
        gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted,
        )
    }
}

fn delete_body(table: u64, key: i64) -> i32 {
    let mut root = -1i32;
    let mut deleted = 0u8;
    let rc = unsafe { gn_table_delete(table, key, &mut root, &mut deleted) };
    if rc != GN_OK {
        return rc;
    }
    if deleted == 0 {
        return plan_drift();
    }
    GN_OK
}

fn parse_records(page: &[u8], count: i32, out: &mut Vec<(i64, Vec<u8>)>) -> Result<(), i32> {
    let mut at = 0usize;
    for index in 0..count {
        if at + 12 > page.len() {
            return Err(bad_row(&format!(
                "table page ends inside entry {} after {} byte(s)",
                index, at
            )));
        }
        let key = i64::from_be_bytes(page[at..at + 8].try_into().map_err(|_| bad_row("key"))?);
        let body_len = i32::from_be_bytes(
            page[at + 8..at + 12]
                .try_into()
                .map_err(|_| bad_row("len"))?,
        );
        if body_len < 0 {
            return Err(bad_row(&format!(
                "table entry {} has negative body length",
                index
            )));
        }
        at += 12;
        let end = at.saturating_add(body_len as usize);
        if end > page.len() {
            return Err(bad_row(&format!(
                "table entry {} body runs past the page",
                index
            )));
        }
        out.push((key, page[at..end].to_vec()));
        at = end;
    }
    Ok(())
}

/// Every `[key, body]` of one table, forward.
fn scan_table(table: u64) -> Result<Vec<(i64, Vec<u8>)>, i32> {
    let mut page = vec![0u8; 16 * 1024];
    let mut bytes = 0i32;
    let mut count = 0i32;
    let mut has_more = 0u8;
    let mut cursor = 0u64;
    let mut rc = unsafe {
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
        )
    };
    let mut records = Vec::new();
    loop {
        if rc == GN_E_BUFFER_TOO_SMALL {
            let required = (bytes.max(1) as usize).max(page.len() * 2);
            page.resize(required, 0);
            rc = if cursor == 0 {
                unsafe {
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
                    )
                }
            } else {
                unsafe {
                    gn_table_iter_next_page(
                        cursor,
                        0,
                        page.as_mut_ptr(),
                        page.len() as i32,
                        &mut bytes,
                        &mut count,
                        &mut has_more,
                    )
                }
            };
            continue;
        }
        if rc != GN_OK {
            if cursor != 0 {
                unsafe { gn_table_iter_close(cursor) };
            }
            return Err(rc);
        }
        parse_records(&page[..bytes.max(0) as usize], count, &mut records)?;
        if has_more == 0 {
            break;
        }
        rc = unsafe {
            gn_table_iter_next_page(
                cursor,
                0,
                page.as_mut_ptr(),
                page.len() as i32,
                &mut bytes,
                &mut count,
                &mut has_more,
            )
        };
    }
    if cursor != 0 {
        unsafe { gn_table_iter_close(cursor) };
    }
    Ok(records)
}

/* ------------------------------------------------------------------ *
 * Plan model
 * ------------------------------------------------------------------ */

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParentRef {
    Existing(i64),
    Fresh(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyRef {
    Existing(i64),
    Fresh(u32),
}

struct PlannedBlock {
    key: KeyRef,
    name: Option<Vec<u8>>,
    comments: Option<Vec<u8>>,
    source: Option<Vec<u8>>,
    flags: u8,
    start: i64,
    length: i64,
    segment: i32,
}

struct PlannedSub {
    key: KeyRef,
    parent: ParentRef,
    row: GnMemSubRowV3,
    /// Index of the chain operation whose result becomes `row.data1`.
    chain_slot: Option<usize>,
    /// Chain a `FileBytes` row's window lives in, when the block already had an
    /// attached image (the V3 row only persists the fileBytes id + offset).
    fb_chain: Option<i32>,
}

enum ChainOp {
    Create { size: i64, fill: u8 },
    Split { chain: i32, offset: i32 },
    Append { dst: i32, src: i32 },
}

struct LoadedBlock {
    key: i64,
    name: Option<Vec<u8>>,
    comments: Option<Vec<u8>>,
    source: Option<Vec<u8>>,
    flags: u8,
    start: i64,
    length: i64,
    segment: i32,
    subs: Vec<(i64, GnMemSubRowV3)>,
    fb_chain: Option<i32>,
}

struct Plan {
    bm: u64,
    blocks_table: u64,
    subs_table: u64,
    block_keys: Vec<i64>,
    sub_keys: Vec<i64>,
    gbyte: i64,
    blocks: Vec<PlannedBlock>,
    subs: Vec<PlannedSub>,
    block_writes: Vec<usize>,
    sub_writes: Vec<usize>,
    block_deletes: Vec<(i64, i64)>,
    sub_deletes: Vec<(i64, i64)>,
    chain_ops: Vec<ChainOp>,
    chain_results: Vec<i32>,
    free_chains: Vec<i32>,
    snapshots: Vec<(u64, i64, Vec<u8>)>,
    mutations: Vec<GnMemStructMutation>,
    events: Vec<GnMemStructEvent>,
    /// U7: memory-domain events, in production order, published by the commit.
    mem_events: Vec<PlanMemEvent>,
    image_targets: Vec<(ParentRef, u8)>,
    mirror_action: u8,
    rebuild: u8,
    block_fresh_used: u32,
    sub_fresh_used: u32,
    new_block_fresh: Option<u32>,
    committed: bool,
}

static PLANS: LazyLock<Mutex<std::collections::HashMap<u64, Plan>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));
static NEXT_PLAN: AtomicU64 = AtomicU64::new(1);

impl Plan {
    fn new(bm: u64, request: &GnMemStructPlanRequest) -> Result<Plan, i32> {
        if request.block_key_count < 0 || request.sub_key_count < 0 {
            return Err(mem_illegal("negative fresh-key count"));
        }
        let block_keys = if request.block_key_count == 0 {
            Vec::new()
        } else {
            if request.block_keys.is_null() {
                return Err(mem_illegal("null block-key pool"));
            }
            unsafe {
                std::slice::from_raw_parts(request.block_keys, request.block_key_count as usize)
            }
            .to_vec()
        };
        let sub_keys = if request.sub_key_count == 0 {
            Vec::new()
        } else {
            if request.sub_keys.is_null() {
                return Err(mem_illegal("null sub-key pool"));
            }
            unsafe { std::slice::from_raw_parts(request.sub_keys, request.sub_key_count as usize) }
                .to_vec()
        };
        Ok(Plan {
            bm,
            blocks_table: request.blocks_table,
            subs_table: request.subs_table,
            block_keys,
            sub_keys,
            gbyte: if request.gbyte > 0 {
                request.gbyte
            } else {
                GBYTE
            },
            blocks: Vec::new(),
            subs: Vec::new(),
            block_writes: Vec::new(),
            sub_writes: Vec::new(),
            block_deletes: Vec::new(),
            sub_deletes: Vec::new(),
            chain_ops: Vec::new(),
            chain_results: Vec::new(),
            free_chains: Vec::new(),
            snapshots: Vec::new(),
            mutations: Vec::new(),
            events: Vec::new(),
            mem_events: Vec::new(),
            image_targets: Vec::new(),
            mirror_action: GN_MEM_STRUCT_MIRROR_NONE,
            rebuild: 0,
            block_fresh_used: 0,
            sub_fresh_used: 0,
            new_block_fresh: None,
            committed: false,
        })
    }

    fn needed_keys(&self) -> u32 {
        self.block_fresh_used + self.sub_fresh_used
    }

    /// Read one block row and its sub rows, snapshotting every body the plan
    /// is built from so the commit can prove they are still current.
    fn load(&mut self, block_id: i64) -> Result<LoadedBlock, i32> {
        let body = match read_body(self.blocks_table, block_id)? {
            Some(body) => body,
            None => {
                return Err(mem_illegal(&format!(
                    "block {} has no row in the blocks table",
                    block_id
                )))
            }
        };
        self.snapshots
            .push((self.blocks_table, block_id, body.clone()));
        let row = decode_block(&body)?;
        let name = copy_string(row.name, row.name_len);
        let comments = copy_string(row.comments, row.comments_len);
        let source = copy_string(row.source, row.source_len);
        let mut subs: Vec<(i64, GnMemSubRowV3)> = Vec::new();
        for (key, body) in scan_table(self.subs_table)? {
            let sub = decode_sub(&body)?;
            if sub.parent_id == block_id {
                self.snapshots.push((self.subs_table, key, body.clone()));
                subs.push((key, sub));
            }
        }
        subs.sort_by_key(|(_, sub)| sub.start_offset);
        check_coverage(block_id, row.length, &subs)?;
        let fb_chain = ffi_mem::struct_image_subs(self.bm, i32::try_from(block_id).unwrap_or(-1))
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| entry.kind == KIND_FILE_BYTES as u32)
                    .map(|entry| entry.chain_id)
            });
        Ok(LoadedBlock {
            key: block_id,
            name,
            comments,
            source,
            flags: row.flags,
            start: row.start_addr,
            length: row.length,
            segment: row.segment,
            subs,
            fb_chain,
        })
    }

    fn push_block_put(&mut self, key: KeyRef, block_id: i32, length: i64) {
        self.mutations.push(GnMemStructMutation {
            op: GN_MEM_STRUCT_MUT_PUT_BLOCK,
            key_kind: match key {
                KeyRef::Existing(_) => GN_MEM_STRUCT_KEY_EXISTING,
                KeyRef::Fresh(_) => GN_MEM_STRUCT_KEY_FRESH_BLOCK,
            },
            table: GN_MEM_STRUCT_TABLE_BLOCKS,
            block_id,
            chain_id: -1,
            reserved: 0,
            key: match key {
                KeyRef::Existing(value) => value,
                KeyRef::Fresh(index) => index as i64,
            },
            byte_len: length,
            fill: 0,
            reserved2: [0; 7],
        });
    }

    fn push_sub_put(&mut self, key: KeyRef, parent: ParentRef, length: i64, fill: u8) {
        self.mutations.push(GnMemStructMutation {
            op: GN_MEM_STRUCT_MUT_PUT_SUB,
            key_kind: match key {
                KeyRef::Existing(_) => GN_MEM_STRUCT_KEY_EXISTING,
                KeyRef::Fresh(_) => GN_MEM_STRUCT_KEY_FRESH_SUB,
            },
            table: GN_MEM_STRUCT_TABLE_SUBS,
            block_id: match parent {
                ParentRef::Existing(id) => id as i32,
                ParentRef::Fresh(_) => GN_MEM_STRUCT_NEW_BLOCK,
            },
            chain_id: -1,
            reserved: 0,
            key: match key {
                KeyRef::Existing(value) => value,
                KeyRef::Fresh(index) => index as i64,
            },
            byte_len: length,
            fill,
            reserved2: [0; 7],
        });
    }

    fn push_sub_delete(&mut self, key: i64, length: i64) {
        self.mutations.push(GnMemStructMutation {
            op: GN_MEM_STRUCT_MUT_DELETE_SUB,
            key_kind: GN_MEM_STRUCT_KEY_EXISTING,
            table: GN_MEM_STRUCT_TABLE_SUBS,
            block_id: -1,
            chain_id: -1,
            reserved: 0,
            key,
            byte_len: length,
            fill: 0,
            reserved2: [0; 7],
        });
    }

    fn push_block_delete(&mut self, key: i64, length: i64) {
        self.mutations.push(GnMemStructMutation {
            op: GN_MEM_STRUCT_MUT_DELETE_BLOCK,
            key_kind: GN_MEM_STRUCT_KEY_EXISTING,
            table: GN_MEM_STRUCT_TABLE_BLOCKS,
            block_id: -1,
            chain_id: -1,
            reserved: 0,
            key,
            byte_len: length,
            fill: 0,
            reserved2: [0; 7],
        });
    }

    fn event(&mut self, kind: u32, block_id: i32, other: i32, start: i64, length: i64) {
        self.events.push(GnMemStructEvent {
            kind,
            block_id,
            other_block_id: other,
            reserved: 0,
            start,
            length,
        });
    }

    /// U7: queue one memory-domain event for the commit to publish.
    fn mem_event(&mut self, event: PlanMemEvent) {
        self.mem_events.push(event);
    }

    /// `MemoryMapDB.split`: one block becomes two at `split_offset`.
    fn split(&mut self, op: &GnMemStructOp) -> i32 {
        let main = match self.load(op.block_id as i64) {
            Ok(block) => block,
            Err(code) => return code,
        };
        let offset = op.split_offset;
        // Oracle order (`MemoryMapDB.java:957-998`): contains, then start,
        // then OTHER overlay, then mapped.
        if offset < 0 || offset >= main.length {
            return mem_illegal("Block must contain split address");
        }
        if offset == 0 {
            return mem_illegal("Split cannot be done on block start address");
        }
        if op.space_flags & 0x1 != 0 {
            return mem_illegal("Split cannot be done on an OTHER overlay block");
        }
        let first = &main.subs[0].1;
        if first.kind == KIND_BIT_MAPPED {
            return mem_illegal("Split cannot be done on a bit-mapped block");
        }
        if first.kind == KIND_BYTE_MAPPED {
            if !is_one_to_one_byte_scheme(first.data1) {
                return mem_illegal(&format!(
                    "Split cannot be done on a byte-mapped block with {}",
                    first.data1
                ));
            }
            // C4 (DA186/DA187): a 1:1 byte-mapped block splits like the Java
            // oracle. The tail row's encoded address is advanced by the
            // shared overlay encoder below; the canonical on-disk scheme is
            // 0, so the pre-C4 `data1 != 1` test rejected every 1:1 block.
        }
        let new_start = match main.start.checked_add(offset) {
            Some(value) => value,
            None => return mem_illegal("split address overflows the i64 address space"),
        };
        let mut new_name = main.name.clone();
        if let Some(name) = new_name.as_mut() {
            // Java `MemoryBlockDB.split`: `getName() + ".split"`.
            name.extend_from_slice(b".split");
        }

        // The two block rows.
        self.blocks.push(PlannedBlock {
            key: KeyRef::Existing(main.key),
            name: main.name.clone(),
            comments: main.comments.clone(),
            source: main.source.clone(),
            flags: main.flags,
            start: main.start,
            length: offset,
            segment: main.segment,
        });
        self.block_writes.push(0);
        self.push_block_put(KeyRef::Existing(main.key), op.block_id, offset);
        self.blocks.push(PlannedBlock {
            key: KeyRef::Fresh(0),
            name: new_name,
            comments: None,
            source: None,
            flags: main.flags,
            start: new_start,
            length: main.length - offset,
            segment: main.segment,
        });
        self.block_writes.push(1);
        self.push_block_put(
            KeyRef::Fresh(0),
            GN_MEM_STRUCT_NEW_BLOCK,
            main.length - offset,
        );
        self.block_fresh_used = 1;
        self.new_block_fresh = Some(0);

        // U7 (design §4.4): `fireBlockSplit(oldBlock, newBlock)`. The event
        // carries the original block's start and length and the new half's
        // start; both ids come from the two block rows the commit writes, so
        // the fresh half is resolved to its committed key then.
        self.mem_event(PlanMemEvent {
            kind: GN_EV_MEM_BLOCK_SPLIT,
            table: EventBlock::Block(op.block_id),
            key: EventBlock::Block(op.block_id),
            len: event_len(main.length),
            addr1: EventBlock::Block(op.block_id),
            addr2: EventBlock::Block(op.block_id),
            addr2_off: offset,
            block_id_old: EventBlock::Block(op.block_id),
            block_id_new: EventBlock::Fresh,
            ..EMPTY_MEM_EVENT
        });

        // The sub rows: the seam row is cut (or moved whole on a boundary) and
        // everything after it is re-parented onto the new block.
        let mut tail_used = false;
        for (key, row) in main.subs.clone() {
            let start = row.start_offset;
            let end = start.saturating_add(row.length);
            if start >= offset {
                let mut moved = row;
                moved.parent_id = GN_MEM_STRUCT_NEW_BLOCK as i64;
                moved.start_offset = start - offset;
                let index = self.subs.len();
                self.subs.push(PlannedSub {
                    key: KeyRef::Existing(key),
                    parent: ParentRef::Fresh(0),
                    row: moved,
                    chain_slot: None,
                    fb_chain: main.fb_chain,
                });
                self.sub_writes.push(index);
                self.push_sub_put(KeyRef::Existing(key), ParentRef::Fresh(0), moved.length, 0);
            } else if end <= offset {
                self.subs.push(PlannedSub {
                    key: KeyRef::Existing(key),
                    parent: ParentRef::Existing(main.key),
                    row,
                    chain_slot: None,
                    fb_chain: main.fb_chain,
                });
            } else {
                let local = offset - start;
                if local > i32::MAX as i64 {
                    return mem_illegal("split offset is beyond the 32-bit ChainedBuffer offsets");
                }
                // Head: the original row truncated.
                let mut head = row;
                head.length = local;
                let head_index = self.subs.len();
                self.subs.push(PlannedSub {
                    key: KeyRef::Existing(key),
                    parent: ParentRef::Existing(main.key),
                    row: head,
                    chain_slot: None,
                    fb_chain: main.fb_chain,
                });
                self.sub_writes.push(head_index);
                self.push_sub_put(
                    KeyRef::Existing(key),
                    ParentRef::Existing(main.key),
                    local,
                    0,
                );
                // Tail: a new row that owns what the seam kept.
                let mut tail = GnMemSubRowV3 {
                    parent_id: GN_MEM_STRUCT_NEW_BLOCK as i64,
                    kind: row.kind,
                    length: row.length - local,
                    start_offset: 0,
                    data1: row.data1,
                    data2: row.data2,
                };
                let chain_slot = match row.kind {
                    KIND_BUFFER => {
                        let slot = self.chain_ops.len();
                        self.chain_ops.push(ChainOp::Split {
                            chain: row.data1,
                            offset: local as i32,
                        });
                        tail.data1 = -1;
                        Some(slot)
                    }
                    KIND_FILE_BYTES => {
                        // `FileBytesSubMemoryBlock.split` keeps the fileBytes
                        // id and advances the offset inside the layer chain.
                        tail.data2 = row.data2.saturating_add(local);
                        None
                    }
                    KIND_BYTE_MAPPED => {
                        // C4: the 1:1 gate above accepted this block. The tail
                        // keeps the canonical scheme and advances its encoded
                        // source address by the seam offset; it must not lose
                        // either field (pre-C4 the `_` arm zeroed both).
                        let encoding = match encode_overlay_split_tail(
                            row.kind, row.data1, row.data2, local,
                        ) {
                            Some(encoding) => encoding,
                            None => {
                                return mem_illegal(&format!(
                                    "Split cannot be done on a byte-mapped block \
                                     with {}",
                                    row.data1
                                ))
                            }
                        };
                        tail.data1 = encoding.scheme;
                        tail.data2 = encoding.encoded_address;
                        None
                    }
                    _ => {
                        tail.data1 = 0;
                        tail.data2 = 0;
                        None
                    }
                };
                let tail_index = self.subs.len();
                self.subs.push(PlannedSub {
                    key: KeyRef::Fresh(0),
                    parent: ParentRef::Fresh(0),
                    row: tail,
                    chain_slot,
                    fb_chain: main.fb_chain,
                });
                self.sub_writes.push(tail_index);
                self.push_sub_put(KeyRef::Fresh(0), ParentRef::Fresh(0), tail.length, 0);
                tail_used = true;
            }
        }
        if tail_used {
            self.sub_fresh_used = 1;
        }

        self.event(
            GN_MEM_STRUCT_EVENT_SPLIT,
            GN_MEM_STRUCT_NEW_BLOCK,
            -1,
            new_start,
            main.length - offset,
        );
        self.image_targets = vec![
            (ParentRef::Existing(main.key), GN_MEM_STRUCT_MIRROR_RELOAD),
            (ParentRef::Fresh(0), GN_MEM_STRUCT_MIRROR_RELOAD),
        ];
        self.mirror_action = GN_MEM_STRUCT_MIRROR_RELOAD_BOTH;
        self.rebuild = 1;
        GN_OK
    }

    /// `MemoryMapDB.join`: two contiguous blocks become one.
    fn join(&mut self, op: &GnMemStructOp) -> i32 {
        let first = match self.load(op.block_id as i64) {
            Ok(block) => block,
            Err(code) => return code,
        };
        let second = match self.load(op.other_block_id as i64) {
            Ok(block) => block,
            Err(code) => return code,
        };
        // Java swaps so the lower-start block is the keeper.
        let (main, other) = if first.start <= second.start {
            (first, second)
        } else {
            (second, first)
        };
        for block in [&main, &other] {
            let kind = block.subs[0].1.kind;
            if kind == KIND_BIT_MAPPED || kind == KIND_BYTE_MAPPED {
                return mem_illegal("Cannot join mapped blocks");
            }
        }
        let init_main = main.subs[0].1.kind != KIND_UNINITIALIZED;
        let init_other = other.subs[0].1.kind != KIND_UNINITIALIZED;
        if init_main != init_other {
            return mem_illegal("Both blocks must be either initialized or uninitialized");
        }
        if main.start.checked_add(main.length) != Some(other.start) {
            return mem_illegal("Blocks are not contiguous");
        }
        let total = match main.length.checked_add(other.length) {
            Some(value) => value,
            None => return mem_illegal("joined block length overflows i64"),
        };

        // `possiblyMergeSubBlocks(n-1, n)`: exactly the seam pair is tried.
        let (last_key, last_row) = main.subs[main.subs.len() - 1];
        let (_first_key, first_row) = other.subs[0];
        let merge = match (last_row.kind, first_row.kind) {
            (KIND_BUFFER, KIND_BUFFER) => match first_row.length.checked_add(last_row.length) {
                Some(sum) => sum <= self.gbyte,
                None => false,
            },
            (KIND_FILE_BYTES, KIND_FILE_BYTES) => {
                first_row.data1 == last_row.data1
                    && last_row.data2.checked_add(last_row.length) == Some(first_row.data2)
            }
            (KIND_UNINITIALIZED, KIND_UNINITIALIZED) => true,
            _ => false,
        };
        if merge && last_row.kind == KIND_BUFFER {
            self.chain_ops.push(ChainOp::Append {
                dst: last_row.data1,
                src: first_row.data1,
            });
        }

        // The keeper's rows, with the seam merged when the oracle merges. Only
        // the seam row changes (and is written); the rest are already tiled.
        for (key, row) in main.subs.clone() {
            let mut planned = row;
            if key == last_key {
                if merge {
                    planned.length = row.length + first_row.length;
                }
                self.push_sub_put(
                    KeyRef::Existing(key),
                    ParentRef::Existing(main.key),
                    planned.length,
                    0,
                );
            }
            let index = self.subs.len();
            self.subs.push(PlannedSub {
                key: KeyRef::Existing(key),
                parent: ParentRef::Existing(main.key),
                row: planned,
                chain_slot: None,
                fb_chain: main.fb_chain,
            });
            if key == last_key {
                self.sub_writes.push(index);
            }
        }
        // The absorbed block's rows: the seam row when it was not merged, the
        // rest re-parented onto the keeper at the shifted offsets.
        for (index, (key, row)) in other.subs.clone().into_iter().enumerate() {
            if index == 0 && merge {
                self.sub_deletes.push((key, row.length));
                self.push_sub_delete(key, row.length);
                continue;
            }
            let mut moved = row;
            moved.parent_id = main.key;
            moved.start_offset = main.length + row.start_offset;
            let planned_index = self.subs.len();
            self.subs.push(PlannedSub {
                key: KeyRef::Existing(key),
                parent: ParentRef::Existing(main.key),
                row: moved,
                chain_slot: None,
                fb_chain: other.fb_chain,
            });
            self.sub_writes.push(planned_index);
            self.push_sub_put(
                KeyRef::Existing(key),
                ParentRef::Existing(main.key),
                moved.length,
                0,
            );
        }

        self.blocks.push(PlannedBlock {
            key: KeyRef::Existing(main.key),
            name: main.name.clone(),
            comments: main.comments.clone(),
            source: main.source.clone(),
            flags: main.flags,
            start: main.start,
            length: total,
            segment: main.segment,
        });
        self.block_writes.push(0);
        self.push_block_put(KeyRef::Existing(main.key), main.key as i32, total);
        self.block_deletes.push((other.key, other.length));
        self.push_block_delete(other.key, other.length);

        self.event(
            GN_MEM_STRUCT_EVENT_JOINED,
            main.key as i32,
            other.key as i32,
            other.start,
            other.length,
        );
        // U7 (design §4.4): `fireBlocksJoined` — the merged block's start and
        // total length, with the absorbed block as the `old` argument. A moved
        // block is reported as JOINED too, never as the reserved type 14.
        self.mem_event(PlanMemEvent {
            kind: GN_EV_MEM_BLOCKS_JOINED,
            table: EventBlock::Block(main.key as i32),
            key: EventBlock::Block(main.key as i32),
            len: event_len(total),
            addr1: EventBlock::Block(other.key as i32),
            addr2: EventBlock::Block(main.key as i32),
            block_id_old: EventBlock::Block(other.key as i32),
            block_id_new: EventBlock::Block(main.key as i32),
            ..EMPTY_MEM_EVENT
        });
        self.image_targets = vec![
            (ParentRef::Existing(main.key), GN_MEM_STRUCT_MIRROR_RELOAD),
            (ParentRef::Existing(other.key), GN_MEM_STRUCT_MIRROR_DETACH),
        ];
        self.mirror_action = GN_MEM_STRUCT_MIRROR_RELOAD_AND_DETACH_SECOND;
        self.rebuild = 0;
        GN_OK
    }

    /// `MemoryMapDB.convertToInitialized`: cut the length into `GBYTE` segments.
    fn to_initialized(&mut self, op: &GnMemStructOp) -> i32 {
        let main = match self.load(op.block_id as i64) {
            Ok(block) => block,
            Err(code) => return code,
        };
        let first = &main.subs[0].1;
        if first.kind != KIND_UNINITIALIZED {
            if first.kind == KIND_BUFFER {
                return mem_illegal(
                    "Only an Uninitialized Block may be converted to an Initialized Block",
                );
            }
            return mem_illegal("Block is of a type that cannot be initialized");
        }
        if main.length > MAX_BLOCK_SIZE {
            return mem_illegal("Block too large to initialize");
        }
        if main.length <= 0 {
            return mem_illegal("Block has no length to initialize");
        }
        let gbyte = self.gbyte;
        let mut sizes = Vec::new();
        let mut start = 0i64;
        while start < main.length {
            let size = std::cmp::min(gbyte, main.length - start);
            sizes.push(size);
            start = match start.checked_add(size) {
                Some(value) => value,
                None => return mem_illegal("block length overflows i64"),
            };
        }
        if sizes.len() > MAX_SUBS {
            return mem_illegal("Block would initialize more sub-blocks than the ABI allows");
        }
        // `initializeBlock` deletes every old sub row first.
        for (key, row) in main.subs.clone() {
            self.sub_deletes.push((key, row.length));
            self.push_sub_delete(key, row.length);
        }
        let fill = op.initial_value;
        let mut start = 0i64;
        for (index, size) in sizes.iter().enumerate() {
            let slot = self.chain_ops.len();
            self.chain_ops.push(ChainOp::Create { size: *size, fill });
            let row = GnMemSubRowV3 {
                parent_id: main.key,
                kind: KIND_BUFFER,
                length: *size,
                start_offset: start,
                data1: -1,
                data2: 0,
            };
            let planned = self.subs.len();
            self.subs.push(PlannedSub {
                key: KeyRef::Fresh(index as u32),
                parent: ParentRef::Existing(main.key),
                row,
                chain_slot: Some(slot),
                fb_chain: None,
            });
            self.sub_writes.push(planned);
            self.push_sub_put(
                KeyRef::Fresh(index as u32),
                ParentRef::Existing(main.key),
                *size,
                fill,
            );
            start += *size;
        }
        self.sub_fresh_used = sizes.len() as u32;

        self.event(
            GN_MEM_STRUCT_EVENT_CHANGED,
            main.key as i32,
            -1,
            main.start,
            main.length,
        );
        self.event(
            GN_MEM_STRUCT_EVENT_BYTES_CHANGED,
            main.key as i32,
            -1,
            main.start,
            main.length,
        );
        // U7 (design §4.4): `fireBlockChanged` then `fireBytesChanged`, in
        // that order and with no transaction event between them.
        self.mem_event(PlanMemEvent {
            kind: GN_EV_MEM_BLOCK_CHANGED,
            table: EventBlock::Block(main.key as i32),
            key: EventBlock::Block(main.key as i32),
            addr1: EventBlock::Block(main.key as i32),
            ..EMPTY_MEM_EVENT
        });
        self.mem_event(PlanMemEvent {
            kind: GN_EV_MEM_BYTES_CHANGED,
            key: EventBlock::Block(main.key as i32),
            len: event_len(main.length),
            addr1: EventBlock::Block(main.key as i32),
            addr2: EventBlock::Block(main.key as i32),
            addr2_off: main.length - 1,
            ..EMPTY_MEM_EVENT
        });
        self.image_targets = vec![(ParentRef::Existing(main.key), GN_MEM_STRUCT_MIRROR_RELOAD)];
        self.mirror_action = GN_MEM_STRUCT_MIRROR_RELOAD;
        self.rebuild = 1;
        GN_OK
    }

    /// `MemoryMapDB.convertToUninitialized`: one Uninitialized row again.
    fn to_uninitialized(&mut self, op: &GnMemStructOp) -> i32 {
        let main = match self.load(op.block_id as i64) {
            Ok(block) => block,
            Err(code) => return code,
        };
        let first = &main.subs[0].1;
        if first.kind == KIND_UNINITIALIZED {
            return mem_illegal(
                "Only an Initialized Block may be converted to an Uninitialized Block",
            );
        }
        // A mapped block is not initialized, so the oracle's first check
        // (`!isInitialized()`) fails before the type check (RULINGS OQ-2).
        if first.kind == KIND_BIT_MAPPED || first.kind == KIND_BYTE_MAPPED {
            return mem_illegal(
                "Only an Initialized Block may be converted to an Uninitialized Block",
            );
        }
        if first.kind != KIND_BUFFER {
            return mem_illegal("Block is of a type that cannot be uninitialized");
        }
        for (key, row) in main.subs.clone() {
            if row.kind == KIND_BUFFER {
                self.free_chains.push(row.data1);
            }
            self.sub_deletes.push((key, row.length));
            self.push_sub_delete(key, row.length);
        }
        let row = GnMemSubRowV3 {
            parent_id: main.key,
            kind: KIND_UNINITIALIZED,
            length: main.length,
            start_offset: 0,
            data1: 0,
            data2: 0,
        };
        self.subs.push(PlannedSub {
            key: KeyRef::Fresh(0),
            parent: ParentRef::Existing(main.key),
            row,
            chain_slot: None,
            fb_chain: None,
        });
        let planned = self.subs.len() - 1;
        self.sub_writes.push(planned);
        self.push_sub_put(
            KeyRef::Fresh(0),
            ParentRef::Existing(main.key),
            main.length,
            0,
        );
        self.sub_fresh_used = 1;

        self.event(
            GN_MEM_STRUCT_EVENT_CHANGED,
            main.key as i32,
            -1,
            main.start,
            main.length,
        );
        self.event(
            GN_MEM_STRUCT_EVENT_BYTES_CHANGED,
            main.key as i32,
            -1,
            main.start,
            main.length,
        );
        // U7 (design §4.4): `fireBlockChanged` then `fireBytesChanged`, in
        // that order and with no transaction event between them.
        self.mem_event(PlanMemEvent {
            kind: GN_EV_MEM_BLOCK_CHANGED,
            table: EventBlock::Block(main.key as i32),
            key: EventBlock::Block(main.key as i32),
            addr1: EventBlock::Block(main.key as i32),
            ..EMPTY_MEM_EVENT
        });
        self.mem_event(PlanMemEvent {
            kind: GN_EV_MEM_BYTES_CHANGED,
            key: EventBlock::Block(main.key as i32),
            len: event_len(main.length),
            addr1: EventBlock::Block(main.key as i32),
            addr2: EventBlock::Block(main.key as i32),
            addr2_off: main.length - 1,
            ..EMPTY_MEM_EVENT
        });
        self.image_targets = vec![(ParentRef::Existing(main.key), GN_MEM_STRUCT_MIRROR_RELOAD)];
        self.mirror_action = GN_MEM_STRUCT_MIRROR_RELOAD;
        self.rebuild = 1;
        GN_OK
    }

    /// `MemoryMapDB.removeBlock`: delete the rows, the chains and the image.
    fn remove(&mut self, op: &GnMemStructOp) -> i32 {
        let main = match self.load(op.block_id as i64) {
            Ok(block) => block,
            Err(code) => return code,
        };
        for (key, row) in main.subs.clone() {
            if row.kind == KIND_BUFFER {
                self.free_chains.push(row.data1);
            }
            self.sub_deletes.push((key, row.length));
            self.push_sub_delete(key, row.length);
        }
        self.block_deletes.push((main.key, main.length));
        self.push_block_delete(main.key, main.length);

        self.event(
            GN_MEM_STRUCT_EVENT_REMOVED,
            main.key as i32,
            -1,
            main.start,
            main.length,
        );
        // U7 (design §4.4): `fireBlockRemoved`.
        self.mem_event(PlanMemEvent {
            kind: GN_EV_MEM_BLOCK_REMOVED,
            table: EventBlock::Block(main.key as i32),
            key: EventBlock::Block(main.key as i32),
            len: event_len(main.length),
            addr1: EventBlock::Block(main.key as i32),
            addr2: EventBlock::Block(main.key as i32),
            addr2_off: main.length - 1,
            ..EMPTY_MEM_EVENT
        });
        self.image_targets = vec![(ParentRef::Existing(main.key), GN_MEM_STRUCT_MIRROR_DETACH)];
        self.mirror_action = GN_MEM_STRUCT_MIRROR_DETACH;
        self.rebuild = 1;
        GN_OK
    }
}

fn check_coverage(block_id: i64, length: i64, subs: &[(i64, GnMemSubRowV3)]) -> Result<(), i32> {
    if subs.is_empty() {
        return Err(bad_row(&format!(
            "block {} has no sub-block rows for its {} byte(s)",
            block_id, length
        )));
    }
    let mut end = 0i64;
    for (index, (_, row)) in subs.iter().enumerate() {
        if row.length <= 0 {
            return Err(bad_row(&format!(
                "block {} sub-block {} has non-positive length {}",
                block_id, index, row.length
            )));
        }
        if index == 0 {
            if row.start_offset != 0 {
                return Err(bad_row(&format!(
                    "block {} first sub-block starts at offset {} instead of 0",
                    block_id, row.start_offset
                )));
            }
        } else if row.start_offset != end {
            return Err(bad_row(&format!(
                "block {} sub-block rows do not tile the block: offset {} follows end {}",
                block_id, row.start_offset, end
            )));
        }
        end = match row.start_offset.checked_add(row.length) {
            Some(value) => value,
            None => {
                return Err(bad_row(&format!(
                    "block {} sub-block {} overflows the i64 offset space",
                    block_id, index
                )))
            }
        };
    }
    if end != length {
        return Err(bad_row(&format!(
            "block {} sub-block rows cover {} byte(s) but the row says {}",
            block_id, end, length
        )));
    }
    Ok(())
}

/* ------------------------------------------------------------------ *
 * Plan / commit / abort
 * ------------------------------------------------------------------ */

/// Plan one structure operation (design §4.2).
///
/// The request is validated against the tables, never against the caller's row
/// payload: the sub rows are read back from `subs_table` and must tile the
/// block row. A refusal writes `needed_keys` and leaves `out.plan` untouched,
/// so a two-phase caller can retry with exactly the key pool the plan needs.
#[no_mangle]
pub extern "C" fn gn_mem_struct_plan(
    bm: u64,
    request: *const GnMemStructPlanRequest,
    out: *mut GnMemStructResult,
) -> i32 {
    ffi_body(|| {
        if out.is_null() {
            return mem_illegal("null structure result pointer");
        }
        if request.is_null() {
            return mem_illegal("null structure plan request");
        }
        let request = unsafe { &*request };
        let mut plan = match Plan::new(bm, request) {
            Ok(plan) => plan,
            Err(code) => return code,
        };
        let rc = match request.op.kind {
            GN_MEM_STRUCT_SPLIT => plan.split(&request.op),
            GN_MEM_STRUCT_JOIN => plan.join(&request.op),
            GN_MEM_STRUCT_TO_INITIALIZED => plan.to_initialized(&request.op),
            GN_MEM_STRUCT_TO_UNINITIALIZED => plan.to_uninitialized(&request.op),
            GN_MEM_STRUCT_REMOVE => plan.remove(&request.op),
            other => mem_illegal(&format!(
                "unknown structure operation {} (expected 1..=5)",
                other
            )),
        };
        if rc != GN_OK {
            return rc;
        }
        let needed = plan.needed_keys();
        let missing_block = (plan.block_fresh_used as usize).saturating_sub(plan.block_keys.len());
        let missing_sub = (plan.sub_fresh_used as usize).saturating_sub(plan.sub_keys.len());
        if missing_block > 0 || missing_sub > 0 {
            set_err(
                &format!(
                    "structure plan needs {} key(s) (missing {} block-table and {} sub-table \
                     key(s)); the caller supplied {} and {}",
                    needed,
                    missing_block,
                    missing_sub,
                    plan.block_keys.len(),
                    plan.sub_keys.len()
                ),
                GN_E_BUFFER_TOO_SMALL,
            );
            unsafe { (*out).needed_keys = needed };
            return GN_E_BUFFER_TOO_SMALL;
        }
        let handle = NEXT_PLAN.fetch_add(1, AtomicOrdering::Relaxed);
        let result = GnMemStructResult {
            plan: handle,
            mutations: plan.mutations.as_ptr(),
            events: plan.events.as_ptr(),
            mutation_count: plan.mutations.len() as u32,
            event_count: plan.events.len() as u32,
            mirror_action: plan.mirror_action,
            rebuild: plan.rebuild,
            state: 0,
            _pad: [0; 5],
            new_block_id: GN_MEM_STRUCT_NEW_BLOCK,
            needed_keys: needed,
        };
        let mut registry = PLANS.lock().unwrap_or_else(|poison| poison.into_inner());
        registry.insert(handle, plan);
        drop(registry);
        unsafe { *out = result };
        GN_OK
    })
}

fn resolve_key(key: KeyRef, pool: &[i64]) -> Option<i64> {
    match key {
        KeyRef::Existing(value) => Some(value),
        KeyRef::Fresh(index) => pool.get(index as usize).copied(),
    }
}

/// The committed id of an event column: `0` for "not applicable", the fresh
/// block's committed key when the plan created it.
fn event_id(block: EventBlock, fresh: Option<i32>) -> i64 {
    match block {
        EventBlock::None => 0,
        EventBlock::Block(id) => i64::from(id),
        EventBlock::Fresh => fresh.map(i64::from).unwrap_or(0),
    }
}

/// The encoded address of an event column (design §4.3). The caller's block
/// must carry the address facts Java pushed with `gn_mem_set_block_addr`;
/// without them the kernel knows no address and reports `GN_EVENT_NO_KEY`
/// rather than guessing one. `EventBlock::Fresh` never resolves here: a fresh
/// block's start is expressed as the original block plus an offset instead.
fn event_addr(bm: u64, block: EventBlock, offset: i64, fresh: Option<i32>) -> i64 {
    let block_id = match block {
        EventBlock::None => return GN_EVENT_NO_KEY,
        EventBlock::Block(id) => id,
        EventBlock::Fresh => match fresh {
            Some(id) => id,
            None => return GN_EVENT_NO_KEY,
        },
    };
    ffi_mem::mem_event_address(bm, block_id, offset).unwrap_or(GN_EVENT_NO_KEY)
}

/// U7 (A14/A15) design §4.4: publish the plan's memory-domain events once the
/// commit has written every row, swapped/reloaded the images and freed the
/// dropped chains — so the ids and addresses are the committed ones and an
/// event never describes a structure that then fails to land.
///
/// Emission is infallible: the event queue is `push`-only (no cap, no drop),
/// so a full or disabled queue records the event as invisible instead of
/// failing the commit, exactly like the G6 events. Nothing here can change the
/// returned code.
fn publish_mem_events(bm: u64, resolved: &[(i32, i64, i64, i32, GnMemEventDetail)]) {
    if resolved.is_empty() {
        return;
    }
    let _ = with_bm(bm, |m| {
        for (kind, table_num, key, len, detail) in resolved {
            m.record_event_detailed(*kind, *table_num, *key, *len, *detail);
        }
        Ok(())
    });
}

/// Resolve the plan's memory events against the address facts as they stand
/// *before* the commit's image swap: `gn_mem_reload`/`gn_mem_detach` drop the
/// block's pushed address facts (the replacement image invalidates them), so a
/// resolution after the mirror step would lose the addresses the Java listener
/// needs. The facts are the ones the caller pushed for the operation's blocks;
/// the actual id/address assignment of a SPLIT fresh half is the committed
/// row's key and the original address plus the split offset.
fn resolve_mem_events(
    bm: u64,
    plan: &Plan,
    block_keys: &[i64],
) -> Vec<(i32, i64, i64, i32, GnMemEventDetail)> {
    if plan.mem_events.is_empty() {
        return Vec::new();
    }
    let fresh = plan
        .new_block_fresh
        .and_then(|index| block_keys.get(index as usize))
        .and_then(|key| i32::try_from(*key).ok());
    plan.mem_events
        .iter()
        .map(|event| {
            (
                event.kind,
                event_id(event.table, fresh),
                event_addr(bm, event.key, event.key_off, fresh),
                event.len,
                GnMemEventDetail {
                    addr1: event_addr(bm, event.addr1, event.addr1_off, fresh),
                    addr2: event_addr(bm, event.addr2, event.addr2_off, fresh),
                    block_id_old: event_id(event.block_id_old, fresh),
                    block_id_new: event_id(event.block_id_new, fresh),
                    ..GnMemEventDetail::default()
                },
            )
        })
        .collect()
}

fn block_id_of(parent: ParentRef, pool: &[i64]) -> Option<i64> {
    match parent {
        ParentRef::Existing(id) => Some(id),
        ParentRef::Fresh(index) => pool.get(index as usize).copied(),
    }
}

fn image_subs(plan: &Plan, parent: ParentRef) -> Vec<GnMemSub> {
    let mut rows: Vec<&PlannedSub> = plan
        .subs
        .iter()
        .filter(|sub| sub.parent == parent)
        .collect();
    rows.sort_by_key(|sub| sub.row.start_offset);
    rows.into_iter()
        .map(|sub| {
            let row = sub.row;
            let (chain_id, chain_base) = match row.kind {
                KIND_BUFFER => (row.data1, 0u64),
                KIND_FILE_BYTES => (sub.fb_chain.unwrap_or(-1), row.data2.max(0) as u64),
                _ => (-1, 0u64),
            };
            GnMemSub {
                kind: row.kind as u32,
                chain_id,
                byte_len: row.length,
                block_offset: row.start_offset.max(0) as u64,
                chain_base,
            }
        })
        .collect()
}

fn run_chain_op(bm: u64, op: &ChainOp, out: &mut Vec<i32>) -> i32 {
    match op {
        ChainOp::Create { size, fill } => {
            let mut id = -1i32;
            let rc = unsafe { gn_chained_create(bm, *size as i32, &mut id) };
            if rc != GN_OK {
                return rc;
            }
            if *fill != 0 {
                // `adapter.createBuffer(size, initialValue)` pre-fills the
                // chain; write it in page-sized runs instead of allocating the
                // whole segment twice.
                const CHUNK: i64 = 64 * 1024;
                let chunk = vec![*fill; CHUNK as usize];
                let mut written = 0i64;
                while written < *size {
                    let take = std::cmp::min(CHUNK, *size - written);
                    let rc = unsafe {
                        gn_chained_put(bm, id, written as i32, chunk.as_ptr(), take as i32)
                    };
                    if rc != GN_OK {
                        return rc;
                    }
                    written += take;
                }
            }
            out.push(id);
            GN_OK
        }
        ChainOp::Split { chain, offset } => {
            let opened = unsafe { gn_chained_open(bm, *chain) } == GN_OK;
            let mut tail = -1i32;
            let rc = unsafe { gn_chained_split(bm, *chain, *offset, &mut tail) };
            if opened {
                unsafe { gn_chained_close(bm, *chain) };
            }
            if rc != GN_OK {
                return rc;
            }
            out.push(tail);
            GN_OK
        }
        ChainOp::Append { dst, src } => {
            let opened = unsafe { gn_chained_open(bm, *dst) } == GN_OK;
            let rc = unsafe { gn_chained_append(bm, *dst, *src) };
            if opened {
                unsafe { gn_chained_close(bm, *dst) };
            }
            rc
        }
    }
}

/// Commit a plan (design §7.1): verify, run the chain operations, write the
/// rows, delete the rows, rebuild/drop the mirror images, free the chains the
/// structure dropped.
///
/// `out_new_block` receives the key of the block a split created and `-1` for
/// every operation that creates no block. The plan stays registered after a
/// successful commit so the result arrays the caller is pointing at stay valid;
/// `abort` releases it. A second commit is refused with `-1`.
#[no_mangle]
pub extern "C" fn gn_mem_struct_commit(bm: u64, plan: u64, out_new_block: *mut i32) -> i32 {
    ffi_body(|| {
        if out_new_block.is_null() {
            return mem_illegal("null new-block pointer");
        }
        let mut registry = PLANS.lock().unwrap_or_else(|poison| poison.into_inner());
        let plan = match registry.get_mut(&plan) {
            Some(plan) => plan,
            None => return unknown_plan(),
        };
        if plan.bm != bm {
            return mem_illegal("structure plan belongs to another buffer manager");
        }
        if plan.committed {
            set_err("structure plan is already committed", -1);
            return -1;
        }
        // The rows the plan was built from must still be current.
        for (table, key, body) in &plan.snapshots {
            match read_body(*table, *key) {
                Ok(Some(current)) if current == *body => {}
                Ok(_) => return plan_drift(),
                Err(code) => return code,
            }
        }
        let mut results = Vec::with_capacity(plan.chain_ops.len());
        for op in &plan.chain_ops {
            let rc = run_chain_op(bm, op, &mut results);
            if rc != GN_OK {
                return rc;
            }
        }
        plan.chain_results = results;
        for sub in &mut plan.subs {
            if let Some(slot) = sub.chain_slot {
                if let Some(id) = plan.chain_results.get(slot) {
                    sub.row.data1 = *id;
                }
            }
        }
        let block_keys = plan.block_keys.clone();
        let sub_keys = plan.sub_keys.clone();

        for index in plan.block_writes.clone() {
            let block = &plan.blocks[index];
            let key = match resolve_key(block.key, &block_keys) {
                Some(key) => key,
                None => return mem_illegal("plan lost its fresh block key"),
            };
            let body = match encode_block(block) {
                Ok(body) => body,
                Err(code) => return code,
            };
            let rc = put_body(plan.blocks_table, key, &body);
            if rc != GN_OK {
                return rc;
            }
        }
        for index in plan.sub_writes.clone() {
            let sub = &plan.subs[index];
            let key = match resolve_key(sub.key, &sub_keys) {
                Some(key) => key,
                None => return mem_illegal("plan lost its fresh sub key"),
            };
            let mut row = sub.row;
            if let ParentRef::Fresh(fresh) = sub.parent {
                match block_keys.get(fresh as usize) {
                    Some(parent) => row.parent_id = *parent,
                    None => return mem_illegal("plan lost the fresh parent key"),
                }
            }
            let body = match encode_sub(&row) {
                Ok(body) => body,
                Err(code) => return code,
            };
            let rc = put_body(plan.subs_table, key, &body);
            if rc != GN_OK {
                return rc;
            }
        }
        for (key, _) in plan.sub_deletes.clone() {
            let rc = delete_body(plan.subs_table, key);
            if rc != GN_OK {
                return rc;
            }
        }
        for (key, _) in plan.block_deletes.clone() {
            let rc = delete_body(plan.blocks_table, key);
            if rc != GN_OK {
                return rc;
            }
        }

        // U7: resolve the memory events' ids and addresses now, while the
        // caller's address facts are still there — the mirror swap below
        // drops them with the replaced images. Publishing still waits for the
        // very end of the commit, so a failure below emits nothing.
        let mem_events = resolve_mem_events(bm, &plan, &block_keys);

        for (target, action) in plan.image_targets.clone() {
            let id = match block_id_of(target, &block_keys) {
                Some(id) => match i32::try_from(id) {
                    Ok(value) => value,
                    Err(_) => return mem_illegal("block key does not fit the i32 block id"),
                },
                None => return mem_illegal("plan lost the fresh block id for its image"),
            };
            match action {
                GN_MEM_STRUCT_MIRROR_RELOAD => {
                    let subs = image_subs(plan, target);
                    let rc =
                        unsafe { ffi_mem::gn_mem_reload(bm, id, subs.as_ptr(), subs.len() as i32) };
                    if rc != GN_OK {
                        return rc;
                    }
                }
                GN_MEM_STRUCT_MIRROR_DETACH => {
                    let rc = unsafe { ffi_mem::gn_mem_detach(bm, id) };
                    if rc != GN_OK {
                        return rc;
                    }
                }
                _ => {}
            }
        }
        // Only after the images released their owner references: a chain the
        // structure dropped may still have been held by the replaced image.
        let mut freed = BTreeSet::new();
        for id in plan.free_chains.clone() {
            if !freed.insert(id) {
                continue;
            }
            if unsafe { gn_chained_open(bm, id) } == GN_OK {
                let rc = unsafe { gn_chained_delete(bm, id) };
                if rc != GN_OK {
                    return rc;
                }
            }
            unsafe { gn_chained_close(bm, id) };
        }
        // U7 (A14/A15): every row write, image swap and chain free above has
        // succeeded, so the memory-domain events can name the committed ids and
        // addresses (design §4.4). Publishing last also means a commit that
        // fails anywhere above emits nothing.
        publish_mem_events(bm, &mem_events);
        plan.committed = true;
        let new_block = match plan.new_block_fresh {
            Some(index) => block_keys
                .get(index as usize)
                .map(|key| *key as i32)
                .unwrap_or(GN_MEM_STRUCT_NEW_BLOCK),
            None => GN_MEM_STRUCT_NEW_BLOCK,
        };
        unsafe { *out_new_block = new_block };
        GN_OK
    })
}

/// Drop a plan without writing anything. Aborting an unknown or already
/// aborted plan is `-1`; aborting a committed plan simply releases its arrays.
#[no_mangle]
pub extern "C" fn gn_mem_struct_abort(bm: u64, plan: u64) -> i32 {
    ffi_body(|| {
        let mut registry = PLANS.lock().unwrap_or_else(|poison| poison.into_inner());
        let known = registry.get(&plan).map(|entry| entry.bm);
        match known {
            Some(owner) if owner == bm => {
                registry.remove(&plan);
                GN_OK
            }
            Some(_) => mem_illegal("structure plan belongs to another buffer manager"),
            None => unknown_plan(),
        }
    })
}

/* ------------------------------------------------------------------ *
 * initializeBlocks() from the tables
 * ------------------------------------------------------------------ */

/// Rebuild every block image from the two tables (`MemoryMapDB.initializeBlocks`).
///
/// The sub rows are grouped by `parent_id`, sorted by `start_offset` and
/// validated as a tiling; a block whose rows do not tile is refused whole
/// (`-14`) after the blocks processed before it were already rebuilt, which is
/// the same partial state Java's `initializeBlocks` starts from. Images whose
/// block row is gone are detached, so the mirror never keeps a block the tables
/// no longer have. `out_blocks` reports the number of block rows read.
#[no_mangle]
pub extern "C" fn gn_mem_rebuild_from_tables(
    bm: u64,
    blocks_table: u64,
    subs_table: u64,
    out_blocks: *mut i32,
) -> i32 {
    ffi_body(|| {
        if out_blocks.is_null() {
            return mem_illegal("null rebuilt-block count pointer");
        }
        let mut subs_by_parent: std::collections::HashMap<i64, Vec<(i64, GnMemSubRowV3)>> =
            std::collections::HashMap::new();
        for (key, body) in match scan_table(subs_table) {
            Ok(records) => records,
            Err(code) => return code,
        } {
            let row = match decode_sub(&body) {
                Ok(row) => row,
                Err(code) => return code,
            };
            subs_by_parent
                .entry(row.parent_id)
                .or_default()
                .push((key, row));
        }
        let blocks = match scan_table(blocks_table) {
            Ok(records) => records,
            Err(code) => return code,
        };
        let mut present = BTreeSet::new();
        for (key, body) in &blocks {
            let row = match decode_block(body) {
                Ok(row) => row,
                Err(code) => return code,
            };
            let mut subs = subs_by_parent.remove(key).unwrap_or_default();
            subs.sort_by_key(|(_, sub)| sub.start_offset);
            if let Err(code) = check_coverage(*key, row.length, &subs) {
                return code;
            }
            let entries: Vec<GnMemSub> = subs
                .iter()
                .map(|(_, sub)| {
                    let (chain_id, chain_base) = match sub.kind {
                        KIND_BUFFER => (sub.data1, 0u64),
                        KIND_FILE_BYTES => (-1, sub.data2.max(0) as u64),
                        _ => (-1, 0u64),
                    };
                    GnMemSub {
                        kind: sub.kind as u32,
                        chain_id,
                        byte_len: sub.length,
                        block_offset: sub.start_offset.max(0) as u64,
                        chain_base,
                    }
                })
                .collect();
            let id = match i32::try_from(*key) {
                Ok(id) => id,
                Err(_) => return mem_illegal("block key does not fit the i32 block id"),
            };
            let rc =
                unsafe { ffi_mem::gn_mem_reload(bm, id, entries.as_ptr(), entries.len() as i32) };
            if rc != GN_OK {
                return rc;
            }
            present.insert(id);
        }
        for id in ffi_mem::struct_attached_blocks(bm) {
            if !present.contains(&id) {
                let rc = unsafe { ffi_mem::gn_mem_detach(bm, id) };
                if rc != GN_OK {
                    return rc;
                }
            }
        }
        unsafe { *out_blocks = blocks.len() as i32 };
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * C11 (A02): add one block -- row + sub rows + Address Map + event 11
 * ------------------------------------------------------------------ */

/// The block address facts C11 derives from the row's persisted start column.
///
/// `MemoryMapDBAdapterV3Base.createMemoryBlockRecord` stores
/// `addrMap.getKey(startAddr, true)` in `START_ADDR`, so the kernel decodes the
/// key instead of trusting a caller-supplied offset. The rank/space type come
/// from the same snapshot the exports read; the Java space id comes from the
/// rank/space-id array the shell bound with `gn_mem_bind_sources`.
struct BlockAddrFacts {
    rank: i32,
    space_type: i32,
    /// Absolute space offset of the block's first byte.
    start: i64,
    /// Absolute space offset of the block's last byte (`start + length - 1`).
    end: i64,
    space_id: u32,
    /// Whether the stored key was encoded with `absolute` (not image-base
    /// relative) semantics: `getKeyRanges` has to use the same encoding.
    absolute: bool,
}

fn illegal_arg(message: &str) -> i32 {
    set_err(message, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

/// Decode the block row's `START_ADDR` key into its address facts.
///
/// The base coverage check is `createBaseSegments`' half of Java's
/// `updateAddressMapForAllAddresses`: the range's first and last 4 GiB base
/// segments (image-base normalized in the default space, like
/// `getNormalizedOffset`) must already be in the snapshot. A range that needs a
/// base the shell has not created is refused, because allocating a base row is
/// the Java-owned `ADDRESS MAP` write (`address_map.rs` models `create` as
/// `NeedCreate`), never something the kernel may invent.
fn block_addr_facts(
    bm: u64,
    addr_map: u64,
    start_key: i64,
    length: i64,
) -> Result<BlockAddrFacts, i32> {
    let decoded = match ffi_address_map::with_store_snapshot(addr_map, |store| {
        let decoded = store.decode(start_key).ok()?;
        let base = usize::try_from(decoded.base_index)
            .ok()
            .and_then(|index| store.bases.get(index))
            .copied()?;
        let space = store
            .spaces
            .iter()
            .find(|space| space.rank == base.rank)
            .copied()?;
        if !matches!(
            decoded.kind,
            address_map::KIND_ABSOLUTE | address_map::KIND_RELOCATABLE
        ) {
            return None;
        }
        let start = base.offset.wrapping_add(decoded.offset);
        let end = start.checked_add(length - 1)?;
        // `getNormalizedOffset` for the default space, raw offsets otherwise.
        let normalize = |offset: i64| -> i64 {
            if decoded.kind == address_map::KIND_ABSOLUTE || base.rank != store.default_rank {
                return offset;
            }
            let mut normalized = offset.wrapping_sub(store.base_image_offset);
            if space.max_offset > 0 && normalized < 0 {
                normalized = normalized.wrapping_add(space.max_offset).wrapping_add(1);
            }
            normalized
        };
        let mask = 0xffff_ffff_0000_0000u64 as i64;
        let minimum_base = normalize(start) & mask;
        let maximum_base = normalize(end) & mask;
        // Java's `createBaseSegments` accepts at most two upper-half segments.
        let segments = (
            (minimum_base as u64 >> 32) as i64,
            (maximum_base as u64 >> 32) as i64,
        );
        let span = if segments.0 <= segments.1 {
            segments.1 - segments.0 + 1
        } else {
            segments.1 + (0x1_0000_0000i64 - segments.0) + 1
        };
        if span > 2 {
            return None;
        }
        for required in [minimum_base, maximum_base] {
            let present = store.bases.iter().any(|candidate| {
                candidate.rank == base.rank && (candidate.offset & mask) == required
            });
            if !present {
                return Some(Err(required));
            }
        }
        Some(Ok((decoded, base, space, start, end)))
    }) {
        Some(Some(Ok(value))) => value,
        Some(Some(Err(required))) => {
            return Err(illegal_arg(&format!(
                "the block range needs the address map base at {:#x}, which has no base row; \
                 base creation is the shell's updateAddressMapForAllAddresses path",
                required
            )))
        }
        Some(None) => {
            return Err(bad_row(
                "the block row's start address key is not a decodable memory-space key",
            ))
        }
        None => return Err(illegal_arg("invalid address map snapshot handle")),
    };
    let (decoded, base, space, start, end) = decoded;
    let space_id = match ffi_mem::bound_space_id(bm, base.rank) {
        Some(id) => id,
        None => {
            return Err(illegal_arg(
                "the block's address-space id is unknown: gn_mem_bind_sources must be bound",
            ))
        }
    };
    Ok(BlockAddrFacts {
        rank: base.rank,
        space_type: space.type_,
        start,
        end,
        space_id,
        absolute: decoded.kind == address_map::KIND_ABSOLUTE,
    })
}

/// `updateAddressMapForAllAddresses(start, length)`: the block's own range as
/// address-map key ranges, encoded by the frozen `addr_map` snapshot handle.
fn block_key_ranges(addr_map: u64, facts: &BlockAddrFacts) -> Result<Vec<(i64, i64)>, i32> {
    let flags = address_map::DESC_FLAG_MEMORY;
    let absolute = u8::from(facts.absolute);
    let mut count = 0u32;
    let rc = unsafe {
        gn_addr_map_key_range(
            addr_map,
            facts.rank,
            facts.space_type,
            facts.start,
            flags,
            0,
            facts.rank,
            facts.space_type,
            facts.end,
            flags,
            0,
            absolute,
            std::ptr::null_mut(),
            0,
            &mut count,
        )
    };
    if rc != GN_OK {
        return Err(rc);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut pairs = vec![0i64; count as usize * 2];
    let mut fetched = count;
    let rc = unsafe {
        gn_addr_map_key_range(
            addr_map,
            facts.rank,
            facts.space_type,
            facts.start,
            flags,
            0,
            facts.rank,
            facts.space_type,
            facts.end,
            flags,
            0,
            absolute,
            pairs.as_mut_ptr(),
            pairs.len() as u32,
            &mut fetched,
        )
    };
    if rc != GN_OK {
        return Err(rc);
    }
    Ok(pairs
        .chunks_exact(2)
        .map(|pair| (pair[0], pair[1]))
        .collect())
}

/// The base index an address-map key names (`AddressMapDB`: bits 32..59).
fn key_base_index(key: i64) -> i64 {
    ((key as u64) >> 32) as i64 & 0x0fff_ffff
}

/// Undo the rows a failed add-block wrote, newest first.
fn rollback_rows(written: &[(u64, i64)]) {
    for (table, key) in written.iter().rev() {
        let mut root = -1i32;
        let mut deleted = 0u8;
        unsafe {
            gn_table_delete(*table, *key, &mut root, &mut deleted);
        }
    }
}

/// The address-index descriptor of the block the add creates.
fn projection_desc(
    block_id: i32,
    row: &GnMemBlockRowV3,
    subs: &[GnMemSubRowV3],
    facts: &BlockAddrFacts,
) -> GnMemBlockDesc {
    let first = subs.first().map_or(0u8, |sub| sub.kind);
    let mapped = first == KIND_BIT_MAPPED || first == KIND_BYTE_MAPPED;
    let initialized = first == KIND_BUFFER || first == KIND_FILE_BYTES;
    GnMemBlockDesc {
        block_id,
        space_id: facts.space_id,
        base_offset: facts.start,
        length: row.length as u64,
        perm: u32::from(row.flags & 0x7),
        flags: u32::from(mapped) | (u32::from(initialized) << 1),
    }
}

/// C11 (A02): write one block row and its sub rows, register the block's own
/// range in the `Address Map` table and publish exactly one
/// `GN_EV_MEM_BLOCK_ADDED` (11) fact.
///
/// The frozen signature is W0's (`ls2-w0-interface-freeze.md` §2). The
/// sequence mirrors `MemoryMapDBAdapterV3Base`:
///
/// * `createMemoryBlockRecord` / `createSubBlockRecord`: the bodies come from
///   `row_codec_memory`'s V3 encoders, so they are byte-identical to
///   `gn_mem_encode_block_row_v3` / `gn_mem_encode_sub_row_v3`; a sub row keeps
///   the caller's `start_offset` and gets `parent_id` rewritten to the final
///   block key (`createBlockBody`).
/// * `memBlockTable.putRecord` / `subBlockTable.putRecord`: one `put` per row
///   with the key `gn_table_getKey` hands out (`gn_table_alloc_key`); an
///   explicit non-zero key is used as given.
/// * `updateAddressMapForAllAddresses(startAddress, length)`: the block's own
///   range is encoded into address-map key ranges through the `addr_map`
///   snapshot handle (`gn_addr_map_key_range`, same absolute/relative encoding
///   the stored key used) and every base row those ranges name must already be
///   in `addr_map_table`. Base *creation* stays the shell's path: `address_map`
///   models `create` as `NeedCreate` and UC-C1 keeps the `ADDRESS MAP` write in
///   Java, so a range that needs a new base is refused explicitly instead of
///   invented.
/// * tree projection: the new block joins the address index
///   (`mem_addr_index`), so `gn_mem_find_block` and `gn_mem_addr_set_ranges`
///   see its range immediately.
/// * event: exactly one `GN_EV_MEM_BLOCK_ADDED`, carrying the
///   `(space << 48) | offset` start address; `seq`, `txn` and `visible` are
///   stamped by the queue at the production point, so a disabled manager still
///   records the fact and marks it invisible.
///
/// Every refusal is detected before the first row write, so a failed call
/// leaves the two row tables, the `Address Map` table, the address index and
/// the event queue untouched.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn gn_mem_struct_add_block(
    bm: u64,
    blocks_table: u64,
    subs_table: u64,
    addr_map_table: u64,
    addr_map: u64,
    row: *const GnMemBlockRowV3,
    sub_count: i32,
    subs: *const GnMemSubRowV3,
    block_key: i64,
    sub_keys: *const i64,
    out_block_id: *mut i32,
    out_sub_keys: *mut i64,
) -> i32 {
    ffi_body(|| {
        if out_block_id.is_null() {
            return illegal_arg("null out_block_id pointer");
        }
        unsafe { *out_block_id = 0 };
        if row.is_null() {
            return illegal_arg("null block row");
        }
        if sub_count < 0 {
            return illegal_arg("negative sub-block count");
        }
        if sub_count as usize > MAX_SUBS {
            return illegal_arg("too many sub-blocks");
        }
        if sub_count > 0 && (subs.is_null() || out_sub_keys.is_null()) {
            return illegal_arg("null sub-block row array or out_sub_keys array");
        }
        if block_key < 0 {
            return illegal_arg("negative block key");
        }
        let row = unsafe { &*row };
        if row.length <= 0 {
            return bad_row("block length must be positive");
        }
        let sub_rows: Vec<GnMemSubRowV3> = if sub_count == 0 {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(subs, sub_count as usize) }.to_vec()
        };
        let requested: Vec<i64> = if sub_count == 0 {
            Vec::new()
        } else if sub_keys.is_null() {
            vec![0; sub_count as usize]
        } else {
            unsafe { slice::from_raw_parts(sub_keys, sub_count as usize) }.to_vec()
        };
        if let Err(code) = with_bm(bm, |_| Ok(())) {
            return code;
        }
        // 1. Row validity. The V3 encoder is the single source of the byte
        // layout, and the sub rows must tile the block exactly.
        let block_body = match encode_block_row(row) {
            Ok(body) => body,
            Err(code) => return code,
        };
        let mut ordered: Vec<(i64, GnMemSubRowV3)> =
            sub_rows.iter().map(|sub| (0i64, *sub)).collect();
        ordered.sort_by_key(|(_, sub)| sub.start_offset);
        if let Err(code) = check_coverage(0, row.length, &ordered) {
            return code;
        }
        // 2. Address facts and the block's own Address Map key ranges.
        let facts = match block_addr_facts(bm, addr_map, row.start_addr, row.length) {
            Ok(facts) => facts,
            Err(code) => return code,
        };
        let ranges = match block_key_ranges(addr_map, &facts) {
            Ok(ranges) => ranges,
            Err(code) => return code,
        };
        if ranges.is_empty() {
            return illegal_arg(
                "the block range has no address map key range: the range needs a base row \
                 the shell has not created",
            );
        }
        // Every base the ranges name must already be registered. Reading the
        // table is the whole kernel-side half of `updateAddressMapForAllAddresses`
        // when the bases exist, which is the case Java writes nothing for.
        let addr_rows = match scan_table(addr_map_table) {
            Ok(rows) => rows,
            Err(code) => return code,
        };
        for (min, max) in &ranges {
            for key in [*min, *max] {
                let base = key_base_index(key);
                if !addr_rows.iter().any(|(row_key, _)| *row_key == base) {
                    return illegal_arg(&format!(
                        "Address Map base row {} is missing; base creation is the shell's \
                         updateAddressMapForAllAddresses path",
                        base
                    ));
                }
            }
        }
        // 3. Explicit keys must be free, and sub keys must be unique.
        if block_key != 0 {
            match read_body(blocks_table, block_key) {
                Ok(None) => {}
                Ok(Some(_)) => return illegal_arg("the requested block key already has a row"),
                Err(code) => return code,
            }
        }
        let mut seen = BTreeSet::new();
        for key in &requested {
            if *key == 0 {
                continue;
            }
            if !seen.insert(*key) {
                return illegal_arg("duplicate sub-block key in the request");
            }
            match read_body(subs_table, *key) {
                Ok(None) => {}
                Ok(Some(_)) => return illegal_arg("the requested sub-block key already has a row"),
                Err(code) => return code,
            }
        }
        // 4. Allocate the block key. `gn_table_alloc_key` is `Table.getKey()`:
        // a pure read, so the key is only reserved by the row write that
        // follows. An explicit non-zero key is used as given.
        let final_key = if block_key != 0 {
            block_key
        } else {
            let mut key = 0i64;
            let rc = unsafe { gn_table_alloc_key(blocks_table, &mut key) };
            if rc != GN_OK {
                return rc;
            }
            key
        };
        let block_id = match i32::try_from(final_key) {
            Ok(id) => id,
            Err(_) => return illegal_arg("the block key does not fit the i32 block id"),
        };
        // 5. Tree projection: one descriptor, validated before the first row
        // write, so a range the index refuses costs nothing.
        let desc = projection_desc(block_id, row, &sub_rows, &facts);
        if let Err(code) = mem_addr_index::add_block_desc(bm, desc) {
            return code;
        }
        fn undo(written: &[(u64, i64)], bm: u64, block_id: i32) {
            rollback_rows(written);
            mem_addr_index::remove_block_desc(bm, block_id);
        }
        // 6. Rows: the block row first (its key is the sub rows' `parent_id`),
        // then one alloc+put per sub row — the only order in which
        // `gn_table_alloc_key` cannot hand out the same key twice.
        let mut written: Vec<(u64, i64)> = Vec::new();
        let rc = put_body(blocks_table, final_key, &block_body);
        if rc != GN_OK {
            undo(&written, bm, block_id);
            return rc;
        }
        written.push((blocks_table, final_key));
        let mut used: Vec<i64> = Vec::with_capacity(sub_rows.len());
        for (index, source) in sub_rows.iter().enumerate() {
            let key = if requested[index] != 0 {
                requested[index]
            } else {
                let mut key = 0i64;
                let rc = unsafe { gn_table_alloc_key(subs_table, &mut key) };
                if rc != GN_OK {
                    undo(&written, bm, block_id);
                    return rc;
                }
                key
            };
            let mut sub_row = *source;
            sub_row.parent_id = final_key;
            let body = match encode_sub(&sub_row) {
                Ok(body) => body,
                Err(code) => {
                    undo(&written, bm, block_id);
                    return code;
                }
            };
            let rc = put_body(subs_table, key, &body);
            if rc != GN_OK {
                undo(&written, bm, block_id);
                return rc;
            }
            written.push((subs_table, key));
            used.push(key);
        }
        // 7. Exactly one `GN_EV_MEM_BLOCK_ADDED`: the ids and the address are
        // the committed ones, and the queue stamps `seq`/`txn`/`visible`.
        let encoded =
            encode_mem_address(i64::from(facts.space_id), facts.start).unwrap_or(GN_EVENT_NO_KEY);
        let detail = GnMemEventDetail {
            addr1: encoded,
            addr2: GN_EVENT_NO_KEY,
            block_id_old: 0,
            block_id_new: i64::from(block_id),
            ..GnMemEventDetail::default()
        };
        let published = with_bm(bm, |manager| {
            manager.record_event_detailed(
                GN_EV_MEM_BLOCK_ADDED,
                i64::from(block_id),
                encoded,
                event_len(row.length),
                detail,
            );
            Ok(())
        });
        if let Err(code) = published {
            undo(&written, bm, block_id);
            return code;
        }
        // 8. Report the keys actually used.
        unsafe {
            *out_block_id = block_id;
            if sub_count > 0 {
                std::ptr::copy_nonoverlapping(used.as_ptr(), out_sub_keys, sub_count as usize);
            }
        }
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * Tests for the pure pieces (the FFI surface is tested from `tests/`)
 * ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_layout_is_48_bytes() {
        assert_eq!(std::mem::size_of::<GnMemStructMutation>(), 48);
        assert_eq!(std::mem::size_of::<GnMemStructEvent>(), 32);
        assert_eq!(std::mem::size_of::<GnMemStructOp>(), 32);
        assert_eq!(std::mem::size_of::<GnMemStructResult>(), 48);
    }

    #[test]
    fn overlay_encoder_advances_only_the_canonical_one_to_one_byte_mapping() {
        assert!(is_one_to_one_byte_scheme(0));
        assert!(is_one_to_one_byte_scheme(129));
        assert!(!is_one_to_one_byte_scheme(2));
        assert!(!is_one_to_one_byte_scheme(130));

        // `KIND_BYTE_MAPPED` is in scope via `use super::*`.
        assert_eq!(
            encode_overlay_split_tail(KIND_BYTE_MAPPED, 0, 0x9000, 4),
            Some(OverlayTail {
                scheme: 0,
                encoded_address: 0x9004,
            })
        );
        assert_eq!(
            encode_overlay_split_tail(KIND_BYTE_MAPPED, 129, 0x9000, 4),
            Some(OverlayTail {
                scheme: 0,
                encoded_address: 0x9004,
            })
        );
        assert_eq!(
            encode_overlay_split_tail(KIND_BYTE_MAPPED, 130, 0x9000, 4),
            None
        );
        assert_eq!(
            encode_overlay_split_tail(KIND_BIT_MAPPED, 0, 0x9000, 4),
            None
        );
    }

    #[test]
    fn coverage_requires_a_gap_free_tiling() {
        let row = |length: i64, start_offset: i64| GnMemSubRowV3 {
            parent_id: 1,
            kind: KIND_UNINITIALIZED,
            length,
            start_offset,
            data1: 0,
            data2: 0,
        };
        assert!(check_coverage(1, 8, &[(1, row(8, 0))]).is_ok());
        assert!(check_coverage(1, 8, &[(1, row(4, 0))]).is_err());
        assert!(check_coverage(1, 8, &[(1, row(4, 0)), (2, row(4, 8))]).is_err());
        assert!(check_coverage(1, 8, &[]).is_err());
        assert!(check_coverage(1, 0, &[(1, row(0, 0))]).is_err());
    }
}
