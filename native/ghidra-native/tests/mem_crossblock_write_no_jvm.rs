//! T1 LS-1 C2e (A5): cross-block `setBytes(Address, ...)` write loop.
//!
//! The write mirror of `mem_crossblock_read_no_jvm.rs`: every case mirrors one
//! branch of the Java oracle loop (`MemoryMapDB.setBytes(Address, ...)` —
//! pre-scan, then per-block `block.putBytes`, `MemoryMapDB.java:2228-2268`)
//! and asserts the two facts the Java shell needs: the written-prefix byte
//! count and the loop's stop status, plus the address the loop stopped at
//! (which the oracle prints in its `MemoryAccessException` texts).
//!
//! The one registered deviation (CONTRACT): the oracle pre-scans, so a
//! missing or not-served second block throws before anything is written;
//! this single-pass loop keeps the earlier blocks' bytes on disk, and
//! `count` reports that prefix truthfully. Several cases below pin exactly
//! that prefix, byte by byte — they are the deviation's evidence, not a
//! claim of oracle parity.

#![allow(unused_unsafe)]

use ghidra_native::db::events::encode_mem_address;
use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_chained::{gn_chained_create, gn_chained_get, gn_chained_put};
use ghidra_native::db::ffi_events::gn_event_poll;
use ghidra_native::db::ffi_mem::{
    gn_mem_attach, gn_mem_put_bytes_at, gn_mem_set_block_addr, gn_mem_set_file_bytes_chains,
    GnCrossReadResult, GnMemFileBytesChain, GnMemSub, GN_CROSS_WRITE_INTERNAL,
    GN_CROSS_WRITE_NOT_SERVED, GN_CROSS_WRITE_NO_BYTES, GN_CROSS_WRITE_OK,
    GN_CROSS_WRITE_UNINITIALIZED,
};
use ghidra_native::db::mem_addr_index::{gn_mem_set_addr_index, GnMemBlockDesc};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const GN_MEM_BAD_HANDLE: i32 = -1;
const GN_MEM_ILLEGAL_ARG: i32 = -2;
const GN_E_INTERNAL: i32 = -101;

/// `GnCrossReadResult.status` values on the write side (C2e); the numeric
/// values deliberately align with the read side's `GN_CROSS_READ_*` — only
/// the macro prefix is distinct.
const WR_OK: i32 = GN_CROSS_WRITE_OK;
const WR_NO_BYTES: i32 = GN_CROSS_WRITE_NO_BYTES;
const WR_NOT_SERVED: i32 = GN_CROSS_WRITE_NOT_SERVED;
const WR_INTERNAL: i32 = GN_CROSS_WRITE_INTERNAL;
const WR_UNINITIALIZED: i32 = GN_CROSS_WRITE_UNINITIALIZED;

/// `GnMemBlockDesc.flags` bits (U2): bit0 = mapped, bit1 = initialized,
/// bit2 = signed space.
const FLAG_MAPPED: u32 = 0x1;
const FLAG_INITIALIZED: u32 = 0x2;

/// `GN_EV_MEM_BYTES_CHANGED` (`db/events.rs`).
const EV_BYTES_CHANGED: i32 = 17;

/// Sub-block kinds (persisted `V3_SUB_TYPE_COL` values).
const KIND_BUFFER: u32 = 2;
const KIND_UNINITIALIZED: u32 = 3;
const KIND_FILE_BYTES: u32 = 4;
const KIND_FILE_BYTES_LIVE: u32 = 6;

fn fresh_handle() -> u64 {
    let mut bm: u64 = 0;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK
    );
    bm
}

/// One ABI sub-block with `chain_base = 0` — what a `Buffer`, an `Uninitialized`
/// or a mapped sub-block carries.
const fn sub(kind: u32, chain_id: i32, byte_len: i64, block_offset: i64) -> GnMemSub {
    sub_at(kind, chain_id, byte_len, block_offset, 0)
}

/// One ABI sub-block with an explicit `chain_base` (a `FileBytes` segment's
/// `fileBytesOffset` inside its layer's chain).
const fn sub_at(
    kind: u32,
    chain_id: i32,
    byte_len: i64,
    block_offset: i64,
    chain_base: i64,
) -> GnMemSub {
    GnMemSub {
        kind,
        chain_id,
        byte_len,
        block_offset: block_offset as u64,
        chain_base: chain_base as u64,
    }
}

fn attach(bm: u64, block_id: i32, subs: &[GnMemSub]) {
    assert_eq!(
        unsafe { gn_mem_attach(bm, block_id, subs.as_ptr(), subs.len() as i32) },
        GN_OK,
        "attach of block {} failed",
        block_id
    );
}

/// Create a chain of `bytes.len()` bytes, fill it, and hand back its id. The
/// chain is registered as an open handle, which is what the write path requires.
fn chain(bm: u64, bytes: &[u8]) -> i32 {
    let mut id: i32 = -1;
    assert_eq!(
        gn_chained_create(bm, bytes.len() as i32, &mut id),
        GN_OK,
        "chained create failed"
    );
    assert_eq!(
        gn_chained_put(bm, id, 0, bytes.as_ptr(), bytes.len() as i32),
        GN_OK,
        "chained put failed"
    );
    id
}

/// Read a whole chain back (for the written-prefix assertions).
fn chain_bytes(bm: u64, chain_id: i32, len: u32) -> Vec<u8> {
    let mut out = vec![0u8; len as usize];
    assert_eq!(
        gn_chained_get(bm, chain_id, 0, out.as_mut_ptr(), len as i32),
        GN_OK,
        "chained get failed"
    );
    out
}

const fn desc(
    block_id: i32,
    space_id: u32,
    base_offset: i64,
    length: u64,
    flags: u32,
) -> GnMemBlockDesc {
    GnMemBlockDesc {
        block_id,
        space_id,
        base_offset,
        length,
        perm: 5,
        flags,
    }
}

/// Push the address facts `emit_bytes_changed` encodes the event key/addr1/
/// addr2 from (`mem_event_address`): without them the events still queue,
/// but with `GN_EVENT_NO_KEY` for all three addresses — the production
/// shape of an attached block whose shell has not pushed its facts yet.
/// Must be called after the block's image is attached.
fn set_block_addr(bm: u64, block_id: i32, space_id: u32, base_offset: i64) {
    assert_eq!(
        gn_mem_set_block_addr(bm, block_id, space_id, base_offset, 5),
        GN_OK,
        "set_block_addr of block {} failed",
        block_id
    );
}

fn push_index(bm: u64, blocks: &mut [GnMemBlockDesc]) {
    assert_eq!(
        gn_mem_set_addr_index(bm, blocks.as_ptr(), blocks.len() as u32, 0),
        GN_OK,
        "the address index was refused"
    );
}

/// A source buffer with the alignment the ABI requires of `out_result` (the
/// source itself needs none — a byte copy).
#[repr(align(8))]
struct Dst<const N: usize>([u8; N]);

fn sentinel() -> GnCrossReadResult {
    GnCrossReadResult {
        count: -7,
        status: -7,
        reserved: [-7, -7],
        end_addr: -7,
    }
}

/// Run one cross-block write and return `(rc, result)`.
fn write_at(
    bm: u64,
    space_id: u32,
    start: i64,
    src: *const u8,
    len: u32,
) -> (i32, GnCrossReadResult) {
    let mut result = sentinel();
    let rc = unsafe { gn_mem_put_bytes_at(bm, space_id, start, src, len, &mut result) };
    (rc, result)
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

/// Poll up to `cap` queued events off the manager (self-evidence view, so no
/// visibility state can hide a produced event from these assertions).
fn poll_events(bm: u64, cap: i32) -> Vec<ghidra_native::db::events::GnEvent> {
    let mut buf = vec![ghidra_native::db::events::GnEvent::default(); cap.max(0) as usize];
    let mut taken: i32 = 0;
    assert_eq!(
        unsafe { gn_event_poll(bm, buf.as_mut_ptr(), cap, &mut taken, 0) },
        GN_OK,
        "event poll failed"
    );
    buf.truncate(taken as usize);
    buf
}

/// The subsequence of `BYTES_CHANGED` events carrying `key == (space << 48) |
/// offset` (`encode_mem_address` is the kernel's own encoder, so the test
/// compares against the production encoding instead of recomputing it).
fn bytes_changed_for(
    events: &[ghidra_native::db::events::GnEvent],
    space_id: i64,
    offset: i64,
) -> Vec<ghidra_native::db::events::GnEvent> {
    let key = encode_mem_address(space_id, offset).expect("test addresses must encode");
    events
        .iter()
        .copied()
        .filter(|e| e.kind == EV_BYTES_CHANGED && e.key == key)
        .collect()
}

// ---- W0: wire format, status constants, symbol linkage ----

#[test]
fn w0_result_is_the_read_side_wire_format_and_statuses_align() {
    use std::mem::{align_of, offset_of, size_of};
    // Same 32-byte structure the read loop returns (CONTRACT: reuse verbatim).
    assert_eq!(size_of::<GnCrossReadResult>(), 32);
    assert_eq!(align_of::<GnCrossReadResult>(), 8);
    assert_eq!(offset_of!(GnCrossReadResult, count), 0);
    assert_eq!(offset_of!(GnCrossReadResult, status), 8);
    assert_eq!(offset_of!(GnCrossReadResult, reserved), 12);
    assert_eq!(offset_of!(GnCrossReadResult, end_addr), 24);
    // Write statuses align with the read side's numeric vocabulary; only the
    // prefix is distinct (plus UNINITIALIZED, which the read side shares).
    assert_eq!(WR_OK, 0);
    assert_eq!(WR_NO_BYTES, 1);
    assert_eq!(WR_NOT_SERVED, 2);
    assert_eq!(WR_INTERNAL, 3);
    assert_eq!(WR_UNINITIALIZED, 4);
    assert_eq!(
        WR_UNINITIALIZED,
        ghidra_native::db::ffi_mem::GN_CROSS_READ_UNINITIALIZED
    );
    // The export itself links (the symbol must exist in the crate).
    let _sym: usize = gn_mem_put_bytes_at as *const () as usize;
}

// ---- W1: zero length, argument gates ----

#[test]
fn w1_zero_length_write_is_ok_and_never_touches_src() {
    let bm = fresh_handle();
    // No index, no image, and a NULL source: a zero-length write must not
    // even resolve an address, and src must not be dereferenced.
    let (rc, result) = write_at(bm, 1, 0x1000, std::ptr::null(), 0);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, WR_OK);
    assert_eq!(
        result.end_addr, 0x1000,
        "a zero write ends where it started"
    );
    assert_eq!(result.reserved, [0, 0]);
}

#[test]
fn w1b_argument_gates_precede_any_resolution() {
    let bm = fresh_handle();
    let src = Dst(*b"abcdefgh");

    // Dead handle first, even with otherwise-illegal arguments.
    let (rc, result) = write_at(0xdead_beef, 1, 0, src.0.as_ptr(), 8);
    assert_eq!(rc, GN_MEM_BAD_HANDLE);
    assert_eq!(
        result,
        sentinel(),
        "a refused call must not write the result"
    );

    // NULL result.
    let rc = unsafe { gn_mem_put_bytes_at(bm, 1, 0, src.0.as_ptr(), 8, std::ptr::null_mut()) };
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(last_error().contains("result"), "{}", last_error());

    // Misaligned result.
    let mut raw = [0u8; 64];
    let skewed = unsafe { raw.as_mut_ptr().add(1) } as *mut GnCrossReadResult;
    let rc = unsafe { gn_mem_put_bytes_at(bm, 1, 0, src.0.as_ptr(), 8, skewed) };
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(last_error().contains("result"), "{}", last_error());

    // NULL source with len > 0.
    let mut result = sentinel();
    let rc = unsafe { gn_mem_put_bytes_at(bm, 1, 0, std::ptr::null(), 8, &mut result) };
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(last_error().contains("source"), "{}", last_error());
    assert_eq!(result, sentinel(), "a refused call writes nothing");

    // An unaligned (odd) source is fine: a byte copy — never dereferenced
    // here because the loop finds no block at all, but the gate must pass.
    let odd = unsafe { src.0.as_ptr().add(1) };
    let (rc, result) = write_at(bm, 1, 0, odd, 4);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.status, WR_NO_BYTES);
}

// ---- W2: missing block -> NO_BYTES ----

#[test]
fn w2_missing_block_is_no_bytes() {
    let bm = fresh_handle();
    // No index at all: the first lookup misses.
    let (rc, result) = write_at(bm, 1, 0x1000, b"abcdefgh".as_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(
        result.status, WR_NO_BYTES,
        "count == 0 && len > 0 is the oracle's 'does not exist in memory'"
    );
    assert_eq!(result.end_addr, 0x1000);
}

// ---- W3: two Buffer blocks, full write, per-block events ----

#[test]
fn w3_two_buffer_blocks_write_fully_with_per_block_events() {
    let bm = fresh_handle();
    // Block 1 [0x1000, +16) and block 2 [0x1010, +8), both Buffer chains.
    let c1 = chain(bm, &[0u8; 16]);
    let c2 = chain(bm, &[0u8; 8]);
    attach(bm, 1, &[sub(KIND_BUFFER, c1, 16, 0)]);
    attach(bm, 2, &[sub(KIND_BUFFER, c2, 8, 0)]);
    set_block_addr(bm, 1, 1, 0x1000);
    set_block_addr(bm, 2, 1, 0x1010);
    let mut blocks = [
        desc(1, 1, 0x1000, 16, FLAG_INITIALIZED),
        desc(2, 1, 0x1010, 8, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let src = *b"0123456789ABCDEFGHIJKLMN"; // 24 bytes
    let (rc, result) = write_at(bm, 1, 0x1000, src.as_ptr(), 24);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 24);
    assert_eq!(result.status, WR_OK);
    assert_eq!(
        result.end_addr, 0x1010,
        "the loop ends at the last chunk's start"
    );
    assert_eq!(result.reserved, [0, 0]);

    // The bytes really landed, in block-relative terms.
    assert_eq!(chain_bytes(bm, c1, 16), &src[..16]);
    assert_eq!(chain_bytes(bm, c2, 8), &src[16..]);

    // Exactly one BYTES_CHANGED per block, in block order, carrying the
    // block-relative chunk: block 1 offset 0 len 16, block 2 offset 0 len 8.
    let events = poll_events(bm, 32);
    let block1 = bytes_changed_for(&events, 1, 0x1000);
    let block2 = bytes_changed_for(&events, 1, 0x1010);
    assert_eq!(block1.len(), 1, "one event for block 1: {:?}", events);
    assert_eq!(block2.len(), 1, "one event for block 2: {:?}", events);
    assert_eq!(block1[0].len, 16);
    assert_eq!(block2[0].len, 8);
    assert!(
        block1[0].seq < block2[0].seq,
        "events are produced in block order"
    );
}

// ---- W4: block-interior Uninitialized span -> prefix + status 4 ----

#[test]
fn w4_block_interior_uninitialized_writes_the_prefix_then_stops() {
    let bm = fresh_handle();
    // One block, two spans: Buffer[0,8) then Uninitialized[8,16). The oracle
    // writes the Buffer prefix and throws on the Uninitialized span's first
    // byte (MemoryMapDB.java:2251-2260); the write must NOT be refused
    // wholesale.
    let c1 = chain(bm, &[0u8; 16]);
    attach(
        bm,
        1,
        &[
            sub(KIND_BUFFER, c1, 8, 0),
            sub(KIND_UNINITIALIZED, -1, 8, 8),
        ],
    );
    set_block_addr(bm, 1, 1, 0x1000);
    let mut blocks = [desc(1, 1, 0x1000, 16, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let src = *b"ABCDEFGHabcdefgh";
    let (rc, result) = write_at(bm, 1, 0x1000, src.as_ptr(), 16);
    assert_eq!(rc, GN_OK);
    assert_eq!(
        result.count, 8,
        "the writable prefix before the span landed"
    );
    assert_eq!(result.status, WR_UNINITIALIZED);
    assert_eq!(
        result.end_addr, 0x1008,
        "the loop ended at the Uninitialized span's first byte"
    );

    // The prefix really landed (and only the prefix).
    assert_eq!(chain_bytes(bm, c1, 16)[..8], *b"ABCDEFGH");

    // One event, for the prefix; nothing for the refused span.
    let events = poll_events(bm, 32);
    let wrote = bytes_changed_for(&events, 1, 0x1000);
    assert_eq!(wrote.len(), 1);
    assert_eq!(wrote[0].len, 8);
}

// ---- W5: block-head Uninitialized -> silent short write ----

#[test]
fn w5_block_head_uninitialized_silently_stops_as_ok_short_write() {
    let bm = fresh_handle();
    // Block 1 is fully Buffer; block 2's first sub-block is Uninitialized.
    // The read side's silent-short mirror: block2.getBytes returns 0 and the
    // loop breaks with status OK (oracle: `MemoryMapDB.java:1348-1352` by
    // mirror) — the write is a short OK, distinct from the block-interior
    // UNINITIALIZED stop of w4.
    let c1 = chain(bm, &[0u8; 8]);
    attach(bm, 1, &[sub(KIND_BUFFER, c1, 8, 0)]);
    attach(bm, 2, &[sub(KIND_UNINITIALIZED, -1, 8, 0)]);
    set_block_addr(bm, 1, 1, 0x1000);
    set_block_addr(bm, 2, 1, 0x1008);
    let mut blocks = [
        desc(1, 1, 0x1000, 8, FLAG_INITIALIZED),
        desc(2, 1, 0x1008, 8, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let src = *b"0123456789ABCDEF";
    let (rc, result) = write_at(bm, 1, 0x1000, src.as_ptr(), 16);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 8);
    assert_eq!(
        result.status, WR_OK,
        "a block-head Uninitialized stops the loop silently, as the read side does"
    );
    assert_eq!(result.end_addr, 0x1008);
    assert_eq!(chain_bytes(bm, c1, 8), *b"01234567");

    // Only block 1's event; block 2 emitted nothing.
    let events = poll_events(bm, 32);
    assert_eq!(bytes_changed_for(&events, 1, 0x1000).len(), 1);
    assert!(bytes_changed_for(&events, 1, 0x1008).is_empty());
}

// ---- W6: mapped runs -> NOT_SERVED (first block, and second after prefix) ----

#[test]
fn w6_mapped_first_block_is_not_served() {
    let bm = fresh_handle();
    // BitMapped head (kind 0). The next run is not this path's to write.
    attach(bm, 1, &[sub(0, -1, 0x10, 0)]); // kind 0 = BitMapped
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_MAPPED | FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let (rc, result) = write_at(bm, 1, 0x1000, b"abcdefgh".as_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, WR_NOT_SERVED);
    assert_eq!(result.end_addr, 0x1000);
}

#[test]
fn w6b_mapped_second_block_keeps_the_written_prefix() {
    let bm = fresh_handle();
    // Block 1 Buffer (written for real), block 2 ByteMapped (kind 1).
    // DEVIATION from the oracle: Java's pre-scan would have thrown with zero
    // bytes written; the single-pass loop's prefix is already on disk and
    // count reports it.
    let c1 = chain(bm, &[0u8; 0x10]);
    attach(bm, 1, &[sub(KIND_BUFFER, c1, 0x10, 0)]);
    attach(bm, 2, &[sub(1, -1, 0x10, 0)]); // kind 1 = ByteMapped
    set_block_addr(bm, 1, 1, 0x1000);
    set_block_addr(bm, 2, 1, 0x1010);
    let mut blocks = [
        desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED),
        desc(2, 1, 0x1010, 0x10, FLAG_MAPPED | FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let src = [0x5Au8; 32];
    let (rc, result) = write_at(bm, 1, 0x1000, src.as_ptr(), 32);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0x10, "block 1's bytes are really on disk");
    assert_eq!(result.status, WR_NOT_SERVED);
    assert_eq!(result.end_addr, 0x1010);
    assert_eq!(chain_bytes(bm, c1, 0x10), src[..0x10]);

    // One event (block 1); the mapped block emitted nothing.
    let events = poll_events(bm, 32);
    assert_eq!(bytes_changed_for(&events, 1, 0x1000).len(), 1);
    assert!(bytes_changed_for(&events, 1, 0x1010).is_empty());
}

// ---- W7: FileBytes hits (kind 4 plain, kind 6 live after a written layer) ----

#[test]
fn w7_file_bytes_layer_writes_to_its_layered_chain() {
    let bm = fresh_handle();
    // Block 1 is a FileBytes layer (kind 4) with its layered chain record
    // pushed (U5): `plan_write` resolves the shadow and `put_spans` writes
    // through it, leaving the original chain untouched — the `gn_mem_put_into`
    // layered path, reached from the cross-block loop unchanged.
    let original = chain(bm, &(100u8..116).collect::<Vec<u8>>());
    let layered = chain(bm, &(100u8..116).collect::<Vec<u8>>());
    attach(bm, 1, &[sub_at(KIND_FILE_BYTES, original, 16, 0, 0)]);
    let records = [GnMemFileBytesChain {
        layer: 0,
        original_chain_id: original,
        layered_chain_id: layered,
        layer_size: 16,
    }];
    assert_eq!(
        gn_mem_set_file_bytes_chains(bm, 1, records.as_ptr(), 1),
        GN_OK,
        "pushing the layer record failed: {}",
        last_error()
    );
    let mut blocks = [desc(1, 1, 0x2000, 16, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let src = *b"0123456789ABCDEF";
    let (rc, result) = write_at(bm, 1, 0x2000, src.as_ptr(), 16);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 16);
    assert_eq!(result.status, WR_OK);
    assert_eq!(
        chain_bytes(bm, layered, 16),
        src,
        "the write lands on the layered chain"
    );
    assert_eq!(
        chain_bytes(bm, original, 16),
        &(100u8..116).collect::<Vec<u8>>()[..],
        "the original chain is never written through this path"
    );
}

#[test]
fn w7b_file_bytes_live_without_a_chain_record_is_not_served() {
    let bm = fresh_handle();
    // A written FileBytesLive layer (kind 6) with no layered chain record:
    // `plan_write` refuses the window `-12`, which the loop reports as
    // NOT_SERVED (C5 owns the layered writing; until then the shell must
    // not mistake this for a completed write).
    attach(bm, 1, &[sub(KIND_FILE_BYTES_LIVE, -1, 16, 0)]);
    let mut blocks = [desc(1, 1, 0x2000, 16, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let (rc, result) = write_at(bm, 1, 0x2000, b"0123456789ABCDEF".as_ptr(), 16);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, WR_NOT_SERVED);
    assert_eq!(result.end_addr, 0x2000);
    assert!(
        bytes_changed_for(&poll_events(bm, 32), 1, 0x2000).is_empty(),
        "a refused block emits nothing"
    );
}

// ---- W8: Unrouted kind -> NOT_SERVED ----

#[test]
fn w8_unrouted_span_is_not_served() {
    let bm = fresh_handle();
    // SubKind::Unrouted (kind 5) inside a Buffer block: the window [0,16)
    // covers the Unrouted span at [8,16), so `plan_write` refuses the whole
    // window `-12` and the loop reports NOT_SERVED with count 0 (nothing in
    // this block was written; there is no earlier block). The
    // Uninitialized-prefix recovery of w4 does NOT apply to Unrouted spans —
    // only an Uninitialized stop keeps the writable prefix.
    let c1 = chain(bm, &[0u8; 16]);
    attach(
        bm,
        1,
        &[
            sub(KIND_BUFFER, c1, 8, 0),
            sub(5, -1, 8, 8), // kind 5 = Unrouted
        ],
    );
    let mut blocks = [desc(1, 1, 0x1000, 16, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let src = *b"ABCDEFGHabcdefgh";
    let (rc, result) = write_at(bm, 1, 0x1000, src.as_ptr(), 16);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, WR_NOT_SERVED);
    assert_eq!(result.end_addr, 0x1000);
    assert_eq!(
        chain_bytes(bm, c1, 16),
        [0u8; 16],
        "the refused window wrote nothing in this block"
    );
    assert!(bytes_changed_for(&poll_events(bm, 32), 1, 0x1000).is_empty());
}

// ---- W9: -13 chain failure -> INTERNAL with the prefix kept ----

#[test]
fn w9_unavailable_chain_in_second_block_is_internal_with_prefix_kept() {
    let bm = fresh_handle();
    // Block 1 is a healthy Buffer; block 2's image names a chain the manager
    // never opened (`-13` UNAVAILABLE). On the write side the prefix really
    // landed, so the failure is a loop outcome: rc == GN_OK, status
    // WRITE_INTERNAL, count == block 1's bytes. (The read side flattens
    // `-13` into -101 because a short read is indistinguishable from
    // success there; a write prefix is not.)
    let c1 = chain(bm, &[0u8; 8]);
    attach(bm, 1, &[sub(KIND_BUFFER, c1, 8, 0)]);
    attach(bm, 2, &[sub(KIND_BUFFER, 9001, 8, 0)]);
    set_block_addr(bm, 1, 1, 0x1000);
    set_block_addr(bm, 2, 1, 0x1008);
    let mut blocks = [
        desc(1, 1, 0x1000, 8, FLAG_INITIALIZED),
        desc(2, 1, 0x1008, 8, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let src = *b"0123456789ABCDEF";
    let (rc, result) = write_at(bm, 1, 0x1000, src.as_ptr(), 16);
    assert_eq!(rc, GN_OK, "a -13 after a written prefix is a loop outcome");
    assert_eq!(result.count, 8);
    assert_eq!(result.status, WR_INTERNAL);
    assert_eq!(result.end_addr, 0x1008);
    assert_eq!(chain_bytes(bm, c1, 8), *b"01234567");

    // Block 1's event stands; the failed block emitted nothing.
    let events = poll_events(bm, 32);
    assert_eq!(bytes_changed_for(&events, 1, 0x1000).len(), 1);
    assert!(bytes_changed_for(&events, 1, 0x1008).is_empty());
    assert!(
        last_error().contains("cross-block write") && last_error().contains("-13"),
        "{}",
        last_error()
    );
}

// ---- W10: three blocks, unsigned high addresses, sign-flip advance ----

#[test]
fn w10_unsigned_high_addresses_advance_across_the_sign_flip() {
    let bm = fresh_handle();
    // Three unsigned blocks straddling the i64 sign flip (the read side's
    // r10d, extended to three blocks on the write side): 0x7FFF...FFFC,
    // 0x8000...0000 (i64::MIN when read signed), 0x8000...0004.
    let first_base = 0x7FFF_FFFF_FFFF_FFFCu64 as i64;
    let second_base = i64::MIN;
    let third_base = second_base + 4;
    let c1 = chain(bm, &[0u8; 4]);
    let c2 = chain(bm, &[0u8; 4]);
    let c3 = chain(bm, &[0u8; 4]);
    attach(bm, 1, &[sub(KIND_BUFFER, c1, 4, 0)]);
    attach(bm, 2, &[sub(KIND_BUFFER, c2, 4, 0)]);
    attach(bm, 3, &[sub(KIND_BUFFER, c3, 4, 0)]);
    let mut blocks = [
        desc(1, 3, first_base, 4, FLAG_INITIALIZED),
        desc(2, 3, second_base, 4, FLAG_INITIALIZED),
        desc(3, 3, third_base, 4, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let src = *b"ABCDEFGHIJKL";
    let (rc, result) = write_at(bm, 3, first_base, src.as_ptr(), 12);
    assert_eq!(rc, GN_OK);
    assert_eq!(
        result.count, 12,
        "the u64 advance must cross the sign flip instead of overflowing"
    );
    assert_eq!(result.status, WR_OK);
    assert_eq!(
        result.end_addr, third_base,
        "the loop ends at the last chunk's start"
    );
    assert_eq!(chain_bytes(bm, c1, 4), *b"ABCD");
    assert_eq!(chain_bytes(bm, c2, 4), *b"EFGH");
    assert_eq!(chain_bytes(bm, c3, 4), *b"IJKL");

    // Three per-block events, in block order. These unsigned bases sit above
    // the 48-bit event-address mask, so the event key/addr facts are
    // GN_EVENT_NO_KEY by design (they never carry an unencoded offset) — the
    // sequence and the three drained events are the assertion here.
    let events = poll_events(bm, 32);
    let changed: Vec<_> = events
        .iter()
        .copied()
        .filter(|event| event.kind == EV_BYTES_CHANGED)
        .collect();
    assert_eq!(changed.len(), 3, "one event per block: {:?}", events);
    assert_eq!(
        changed.iter().map(|event| event.len).collect::<Vec<_>>(),
        vec![4, 4, 4]
    );
    assert!(changed[0].seq < changed[1].seq && changed[1].seq < changed[2].seq);
    assert!(
        changed.iter().all(|event| event.key == i64::MIN),
        "offsets past the 48-bit event mask report GN_EVENT_NO_KEY"
    );
}
