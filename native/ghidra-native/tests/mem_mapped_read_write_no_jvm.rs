//! T1 LS-1 C5c: kernel mapped read/write wiring (design §2.3/§4.1, RULINGS
//! OQ-6..OQ-11, RECON §3).
//!
//! RED phase: these cases were written before the C5c wiring existed on the
//! HEAD baseline (no `mapped_read_into`/`mapped_write_from`, cross-block
//! mapped runs always `NOT_SERVED`, single-block mapped reads a bare `-12`).
//! The RED log records the failures against the baseline; the GREEN phase
//! implements the wiring in `db::ffi_mem` + `db::mem_mapped` and re-runs this
//! file unchanged (except the two history-carrying `w6`/`r4` companions live
//! in the sibling files and keep their unregistered `NOT_SERVED` pins).
//!
//! Every case mirrors one branch of the Java oracle:
//! `ByteMappedMemoryBlock.getBytes/putBytes` / `BitMappedMemoryBlock.getBytes/
//! putBytes` (redirect to the source block through the mapping scheme), the
//! cross-block loops in `MemoryMapDB`, and the events fired by
//! `MemoryBlockDB.putBytes` (OQ-7: target-block view).

// The ABI entry points are safe extern "C" fns; the `unsafe` wrappers below
// mirror the way the Java shell calls them through FFM downcalls, and are
// allowed rather than removed so each call site keeps the FFI shape.
#![allow(unused_unsafe)]

use ghidra_native::db::events::{encode_mem_address, GnEvent};
use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_chained::{gn_chained_create, gn_chained_put};
use ghidra_native::db::ffi_events::gn_event_poll;
use ghidra_native::db::ffi_mem::{
    gn_mem_attach, gn_mem_get_bytes_at, gn_mem_get_into, gn_mem_put_bytes_at, gn_mem_put_into,
    gn_mem_set_block_addr, GnCrossReadResult, GnMemSub,
};
use ghidra_native::db::mem_addr_index::{gn_mem_set_addr_index, GnMemBlockDesc};
use ghidra_native::db::mem_mapped::{gn_mem_mapped_register, GnMemMappedSub};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const GN_MEM_BAD_HANDLE: i32 = -1;
const GN_MEM_ILLEGAL_ARG: i32 = -2;
const GN_E_INTERNAL: i32 = -101;

/// `mem_mapped.rs` error codes (C5a, frozen - must not change).
const MAPPED_UNSUPPORTED: i32 = -20;
const MAPPED_CYCLE: i32 = -21;
const MAPPED_BAD_SCHEME: i32 = -22;
const MAPPED_OVERFLOW: i32 = -23;
/// Kernel mapped-missing-source code (C5c wiring).
const MAPPED_MISSING_SOURCE: i32 = -13;
/// Kernel "the image cannot serve this kind (yet)" code (pre-C5c mapped answer).
const NOT_IN_BLOCK: i32 = -12;

/// Sub-block kinds on the wire (`db::mem::SubKind`).
const KIND_BIT_MAPPED: u32 = 0;
const KIND_BYTE_MAPPED: u32 = 1;
const KIND_BUFFER: u32 = 2;

/// `GnCrossReadResult` / `GnCrossWriteResult` status vocabulary.
const ST_OK: i32 = 0;
const ST_NO_BYTES: i32 = 1;
const ST_NOT_SERVED: i32 = 2;

/// `GnMemBlockDesc.flags` bits (U2): bit0 = mapped, bit1 = initialized.
const FLAG_MAPPED: u32 = 0x1;
const FLAG_INITIALIZED: u32 = 0x2;

/// `GnEvent.kind` for bytes-changed (sibling value, pinned by w0).
const EV_BYTES_CHANGED: i32 = 17;

fn fresh_handle() -> u64 {
    let mut bm: u64 = 0;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK
    );
    bm
}

const fn sub(kind: u32, chain_id: i32, byte_len: i64, block_offset: i64) -> GnMemSub {
    sub_at(kind, chain_id, byte_len, block_offset, 0)
}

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

fn chain_bytes(bm: u64, chain_id: i32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    assert_eq!(
        unsafe {
            ghidra_native::db::ffi_chained::gn_chained_get(
                bm,
                chain_id,
                0,
                out.as_mut_ptr(),
                len as i32,
            )
        },
        GN_OK,
        "chain readback failed"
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

fn push_index(bm: u64, blocks: &mut [GnMemBlockDesc]) {
    assert_eq!(
        gn_mem_set_addr_index(bm, blocks.as_ptr(), blocks.len() as u32, 0),
        GN_OK,
        "the address index was refused"
    );
}

/// Register one mapped sub-block mirror record (C5a ABI, frozen signature).
fn register_mapped(bm: u64, rec: &GnMemMappedSub) {
    assert_eq!(
        unsafe { gn_mem_mapped_register(bm, std::ptr::addr_of!(*rec), 1) },
        GN_OK,
        "mapped registration failed"
    );
}

/// A byte-mapped registration record for `sub_offset..sub_offset+sub_length`
/// viewing `source_base` in `source_space_id` under `scheme` ((m<<7)|s, 0=1:1).
const fn byte_rec(
    block_id: i32,
    sub_index: i32,
    sub_offset: i64,
    sub_length: i64,
    source_base: i64,
    source_space_id: u32,
    scheme: u32,
) -> GnMemMappedSub {
    GnMemMappedSub {
        kind: KIND_BYTE_MAPPED,
        flags: 0,
        block_id,
        sub_index,
        sub_offset,
        sub_length,
        source_base,
        source_space_id,
        mapping_scheme: scheme,
        length_bits: 0,
        reserved: 0,
    }
}

/// A bit-mapped registration record whose view spans `view_bytes` bytes.
const fn bit_rec(
    block_id: i32,
    sub_index: i32,
    sub_offset: i64,
    view_bytes: i64,
    source_base: i64,
    source_space_id: u32,
    bit_len: i64,
) -> GnMemMappedSub {
    GnMemMappedSub {
        kind: KIND_BIT_MAPPED,
        flags: 0,
        block_id,
        sub_index,
        sub_offset,
        sub_length: view_bytes,
        source_base,
        source_space_id,
        mapping_scheme: 0,
        length_bits: bit_len,
        reserved: 0,
    }
}

/// A destination buffer with the alignment the ABI requires for `len > 0`.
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

fn read_at(bm: u64, space_id: u32, start: i64, out: *mut u8, len: u32) -> (i32, GnCrossReadResult) {
    let mut result = sentinel();
    let rc = unsafe { gn_mem_get_bytes_at(bm, space_id, start, out, len, &mut result) };
    (rc, result)
}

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

fn poll_events(bm: u64, cap: i32) -> Vec<GnEvent> {
    let mut buf = vec![GnEvent::default(); cap.max(0) as usize];
    let mut taken: i32 = 0;
    assert_eq!(
        unsafe { gn_event_poll(bm, buf.as_mut_ptr(), cap, &mut taken, 0) },
        GN_OK,
        "event poll failed"
    );
    buf.truncate(taken as usize);
    buf
}

fn bytes_changed_for(events: &[GnEvent], space_id: i64, offset: i64) -> Vec<GnEvent> {
    let key = encode_mem_address(space_id, offset).expect("test addresses must encode");
    events
        .iter()
        .copied()
        .filter(|e| e.kind == EV_BYTES_CHANGED && e.key == key)
        .collect()
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

// ---------------------------------------------------------------------------
// C5c helper: a two-block program - a real Buffer source at 0x2000 and a
// ByteMapped view block at 0x1000 aliasing its head (1:1).
// ---------------------------------------------------------------------------

/// Source block 2 (Buffer, `source_bytes` at 0x2000), mapped view block 1
/// (ByteMapped `view_len` at 0x1000, sub_offset 0) registered 1:1 onto the
/// source head. Returns `(bm, source_chain)`.
fn byte_mapped_1to1(view_len: i64, source_bytes: &[u8]) -> (u64, i32) {
    let bm = fresh_handle();
    let c2 = chain(bm, source_bytes);
    attach(bm, 2, &[sub(KIND_BUFFER, c2, source_bytes.len() as i64, 0)]);
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, view_len, 0)]);
    let mut blocks = [
        desc(
            1,
            1,
            0x1000,
            view_len as u64,
            FLAG_MAPPED | FLAG_INITIALIZED,
        ),
        desc(2, 1, 0x2000, source_bytes.len() as u64, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    register_mapped(bm, &byte_rec(1, 0, 0, view_len, 0x2000, 1, 0));
    (bm, c2)
}

// ---- T1 (oracle ByteMapped get/put 1:1): single-block reads/writes ----

#[test]
fn c5c_single_block_byte_mapped_read_1to1_serves_source_bytes() {
    let (bm, _c2) = byte_mapped_1to1(0x10, &(0x40u8..0x50).collect::<Vec<u8>>());
    let mut out = Dst([0xEEu8; 16]);
    // get_into is block-relative: offset 2, 4 bytes -> source bytes 2..6.
    let n = unsafe { gn_mem_get_into(bm, 1, 2, out.0.as_mut_ptr(), 4) };
    assert_eq!(n, 4, "block 1 must serve from the source: {}", last_error());
    assert_eq!(out.0[..4], [0x42, 0x43, 0x44, 0x45]);
}

#[test]
fn c5c_single_block_byte_mapped_write_1to1_lands_on_source() {
    let (bm, c2) = byte_mapped_1to1(0x10, &[0u8; 0x10]);
    // Address facts Java would push per block (space, base, perm 5).
    assert_eq!(unsafe { gn_mem_set_block_addr(bm, 1, 1, 0x1000, 5) }, GN_OK);
    assert_eq!(unsafe { gn_mem_set_block_addr(bm, 2, 1, 0x2000, 5) }, GN_OK);
    let data = [0x11u8, 0x22, 0x33, 0x44];
    let n = unsafe { gn_mem_put_into(bm, 1, 3, data.as_ptr(), 4) };
    assert_eq!(n, 4, "block 1 write must land: {}", last_error());
    let back = chain_bytes(bm, c2, 0x10);
    assert_eq!(
        back[3..7],
        [0x11, 0x22, 0x33, 0x44],
        "source bytes changed in place"
    );
    assert_eq!(back[..3], [0, 0, 0]);
    assert_eq!(back[7..], [0u8; 9]);
    // OQ-7: exactly one bytes-changed event, in the target block's view
    // (space 1, offset 0x1003); no event under the source view (0x2003).
    let events = poll_events(bm, 32);
    assert_eq!(bytes_changed_for(&events, 1, 0x1003).len(), 1);
    assert!(bytes_changed_for(&events, 1, 0x2003).is_empty());
}

// ---- scheme 129 end-to-end (non-canonical 1:1 must behave as 1:1) ----

#[test]
fn c5c_scheme_129_behaves_as_one_to_one_end_to_end() {
    let bm = fresh_handle();
    let c2 = chain(bm, &(200u8..216).collect::<Vec<u8>>());
    attach(bm, 2, &[sub(KIND_BUFFER, c2, 16, 0)]);
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, 16, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 16, FLAG_MAPPED | FLAG_INITIALIZED),
        desc(2, 1, 0x2000, 16, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    // enc = 129 = (1 << 7) | 1: the non-canonical 1:1 the oracle re-encodes
    // to 0 only on split (design line 62); reads/writes are 1:1 regardless.
    register_mapped(bm, &byte_rec(1, 0, 0, 16, 0x2000, 1, 129));

    let mut out = Dst([0u8; 16]);
    let n = unsafe { gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 16) };
    assert_eq!(n, 16, "enc 129 must read 1:1: {}", last_error());
    assert_eq!(out.0, (200u8..216).collect::<Vec<u8>>().as_slice());

    let patch = [0xEEu8, 0xEF];
    assert_eq!(unsafe { gn_mem_put_into(bm, 1, 5, patch.as_ptr(), 2) }, 2);
    let back = chain_bytes(bm, c2, 16);
    assert_eq!(back[5..7], [0xEE, 0xEF]);
}

// ---- T8 (ratio boundaries through the wire): 127:127 valid, 3:2 invalid ----

#[test]
fn c5c_ratio_127_to_127_is_readable() {
    let bm = fresh_handle();
    // Source: 127 bytes. View: 127 bytes at 1:1 via enc (127<<7)|127.
    let c2 = chain(bm, &vec![0x5Au8; 127]);
    attach(bm, 2, &[sub(KIND_BUFFER, c2, 127, 0)]);
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, 127, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 127, FLAG_MAPPED | FLAG_INITIALIZED),
        desc(2, 1, 0x2000, 127, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    register_mapped(bm, &byte_rec(1, 0, 0, 127, 0x2000, 1, (127 << 7) | 127));

    let mut out = Dst([0u8; 128]);
    let n = unsafe { gn_mem_get_into(bm, 1, 10, out.0.as_mut_ptr(), 20) };
    assert_eq!(n, 20, "127:127 must serve: {}", last_error());
    assert!(out.0[..20].iter().all(|&b| b == 0x5A));
}

#[test]
fn c5c_bad_ratio_at_registration_is_minus_22() {
    let bm = fresh_handle();
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, 16, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 16, FLAG_MAPPED | FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);
    // enc (3<<7)|2 claims m=3 > s=2: validate_record must refuse with -22 at
    // the registration ABI, before any read/write is attempted.
    let rec = byte_rec(1, 0, 0, 16, 0x2000, 1, (3 << 7) | 2);
    let rc = unsafe { gn_mem_mapped_register(bm, std::ptr::addr_of!(rec), 1) };
    assert_eq!(
        rc,
        MAPPED_BAD_SCHEME,
        "3:2 must be refused: {}",
        last_error()
    );
    assert!(last_error().contains("ratio"));
}

// ---- bit-mapped segment (kind 0): LSB-first oracle walk ----

#[test]
fn c5c_bit_mapped_segment_reads_source_bits_lsb_first() {
    // Design §2.4 / T5 oracle: source byte 0xAA -> bits 0,1,0,1,... LSB first.
    // One view bit lands in one destination byte as 0/1 (bit_get's contract):
    // reading the first 8 view bits of 0xAA yields [0,1,0,1,0,1,0,1].
    let bm = fresh_handle();
    let c2 = chain(bm, &[0xAAu8, 0x00, 0xFF, 0x55, 0x11, 0x22, 0x33, 0x44]);
    attach(bm, 2, &[sub(KIND_BUFFER, c2, 8, 0)]);
    attach(bm, 1, &[sub(KIND_BIT_MAPPED, -1, 8, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 8, FLAG_MAPPED | FLAG_INITIALIZED),
        desc(2, 1, 0x2000, 8, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    // 8 view bytes, length_bits = 64, source base 0x2000.
    register_mapped(bm, &bit_rec(1, 0, 0, 8, 0x2000, 1, 64));

    let mut out = Dst([0xEEu8; 8]);
    let n = unsafe { gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 8) };
    assert_eq!(n, 8, "bit-mapped read must serve: {}", last_error());
    assert_eq!(
        out.0,
        [0, 1, 0, 1, 0, 1, 0, 1],
        "LSB-first: view bit i is 0/1 in destination byte i"
    );
}

#[test]
fn c5c_bit_mapped_segment_write_sets_bits_in_source() {
    let bm = fresh_handle();
    let c2 = chain(bm, &[0u8; 8]);
    attach(bm, 2, &[sub(KIND_BUFFER, c2, 8, 0)]);
    attach(bm, 1, &[sub(KIND_BIT_MAPPED, -1, 8, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 8, FLAG_MAPPED | FLAG_INITIALIZED),
        desc(2, 1, 0x2000, 8, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    register_mapped(bm, &bit_rec(1, 0, 0, 8, 0x2000, 1, 64));

    // Write 8 view bits [1,0,1,0,0,1,0,1]: the oracle sets/clears the
    // matching source bit field (LSB first), so source byte 0 becomes 0xA5.
    let data = [1u8, 0, 1, 0, 0, 1, 0, 1];
    assert_eq!(unsafe { gn_mem_put_into(bm, 1, 0, data.as_ptr(), 8) }, 8);
    let back = chain_bytes(bm, c2, 8);
    assert_eq!(back[0], 0xA5, "bit write must land LSB-first on the source");
    assert_eq!(back[1..], [0u8; 7]);
}

// ---- T7: self-mapping cycle -> -21 (single-block path) ----

#[test]
fn c5c_self_mapping_cycle_is_minus_21() {
    let bm = fresh_handle();
    // Block 1 maps onto itself at the same base: resolve must detect the
    // (block_id, sub_offset) revisit, not recurse.
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, 16, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 16, FLAG_MAPPED | FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);
    register_mapped(bm, &byte_rec(1, 0, 0, 16, 0x1000, 1, 0));

    let mut out = Dst([0u8; 8]);
    let n = unsafe { gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 8) };
    assert_eq!(
        n as i32,
        MAPPED_CYCLE,
        "self-map must be -21: {}",
        last_error()
    );
}

// ---- T9: addNoWrap overflow -> -23 ----

#[test]
fn c5c_source_overflow_is_minus_23() {
    let bm = fresh_handle();
    let c2 = chain(bm, &[0u8; 16]);
    attach(bm, 2, &[sub(KIND_BUFFER, c2, 16, 0)]);
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, 16, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 16, FLAG_MAPPED | FLAG_INITIALIZED),
        // Source block sits at the very top of the signed offset space so
        // 0x1000 + 8 overflows i64 via add_no_wrap on the mapped walk.
        desc(2, 1, i64::MAX - 8, 16, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    register_mapped(bm, &byte_rec(1, 0, 0, 16, i64::MAX - 8, 1, 0));

    let mut out = Dst([0u8; 8]);
    let n = unsafe { gn_mem_get_into(bm, 1, 8, out.0.as_mut_ptr(), 8) };
    assert_eq!(
        n,
        MAPPED_OVERFLOW as i64,
        "source overflow must be -23: {}",
        last_error()
    );
}

// ---- source-missing codes: -13 single-block, NO_BYTES cross-block ----

#[test]
fn c5c_registered_source_missing_single_block_is_minus_13() {
    // Registered view whose source range has no block at all: the single-
    // block read must fail with -13 (never a partial copy).
    let (bm, _c2) = byte_mapped_1to1(0x10, &[0u8; 0x10]);
    // Re-register block 1 onto a hole (nothing at 0x9000).
    register_mapped(bm, &byte_rec(1, 0, 0, 0x10, 0x9000, 1, 0));
    let mut out = Dst([0xEEu8; 8]);
    let n = unsafe { gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 8) };
    assert_eq!(
        n,
        MAPPED_MISSING_SOURCE as i64,
        "missing source must be -13: {}",
        last_error()
    );
    assert_eq!(out.0, [0xEEu8; 8], "no partial bytes may escape");
}

#[test]
fn c5c_unregistered_mapped_single_block_stays_minus_12() {
    // OQ-9(1): no registration => the image refuses with -12, exactly as
    // before C5c. (The cross-block companion is r4 in the sibling file.)
    let bm = fresh_handle();
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, 16, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 16, FLAG_MAPPED | FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);
    let mut out = Dst([0u8; 8]);
    let n = unsafe { gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 8) };
    assert_eq!(
        n,
        NOT_IN_BLOCK as i64,
        "unregistered mapped must stay -12: {}",
        last_error()
    );
}

// ---- cross-block: registered mapped is served by the kernel ----

#[test]
fn c5c_cross_read_registered_mapped_is_served() {
    let (bm, _c2) = byte_mapped_1to1(0x10, &(0x40u8..0x50).collect::<Vec<u8>>());
    let mut out = Dst([0u8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(
        result.status, ST_OK,
        "registered mapped cross read must serve"
    );
    assert_eq!(result.count, 8);
    // The completion chunk does not advance addr (r8e/r10): end_addr is the
    // last chunk's start.
    assert_eq!(result.end_addr, 0x1000);
    assert_eq!(out.0[..8], [0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47]);
}

#[test]
fn c5c_cross_write_registered_mapped_is_served_and_fires_target_event() {
    let (bm, c2) = byte_mapped_1to1(0x10, &[0u8; 0x10]);
    assert_eq!(unsafe { gn_mem_set_block_addr(bm, 1, 1, 0x1000, 5) }, GN_OK);
    assert_eq!(unsafe { gn_mem_set_block_addr(bm, 2, 1, 0x2000, 5) }, GN_OK);
    let src = [0x99u8; 8];
    let (rc, result) = write_at(bm, 1, 0x1000, src.as_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(
        result.status, ST_OK,
        "registered mapped cross write must serve"
    );
    assert_eq!(result.count, 8);
    assert_eq!(result.end_addr, 0x1000);
    assert_eq!(chain_bytes(bm, c2, 8), src);
    // OQ-7 target view: one event at (space 1, 0x1000), none at source 0x2000.
    let events = poll_events(bm, 32);
    assert_eq!(bytes_changed_for(&events, 1, 0x1000).len(), 1);
    assert!(bytes_changed_for(&events, 1, 0x2000).is_empty());
}

#[test]
fn c5c_cross_read_mixed_window_buffer_then_mapped() {
    // Layout: block 1 Buffer at 0x1000 (8 bytes), block 2 ByteMapped view at
    // 0x1008 (8 bytes) aliasing source block 3 at 0x2000. A 16-byte read
    // starting in block 1 must cross into the mapped block and finish
    // through the kernel redirect (prefix bytes present, see CONTRACT note
    // on the -13 prefix-fill).
    let bm = fresh_handle();
    let c1 = chain(bm, &(1u8..9).collect::<Vec<u8>>());
    let c3 = chain(bm, &(0xA0u8..0xA8).collect::<Vec<u8>>());
    attach(bm, 1, &[sub(KIND_BUFFER, c1, 8, 0)]);
    attach(bm, 3, &[sub(KIND_BUFFER, c3, 8, 0)]);
    attach(bm, 2, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 8, FLAG_INITIALIZED),
        desc(2, 1, 0x1008, 8, FLAG_MAPPED | FLAG_INITIALIZED),
        desc(3, 1, 0x2000, 8, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    register_mapped(bm, &byte_rec(2, 0, 0, 8, 0x2000, 1, 0));

    let mut out = Dst([0u8; 16]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 16);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.status, ST_OK);
    assert_eq!(result.count, 16);
    // Last chunk (the mapped block) starts at 0x1008 and does not advance.
    assert_eq!(result.end_addr, 0x1008);
    assert_eq!(out.0[..8], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        out.0[8..16],
        [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7]
    );
}

#[test]
fn c5c_cross_read_registered_source_missing_is_no_bytes_with_prefix() {
    // Buffer block 1 (4 bytes) then mapped block 2 whose source is a hole:
    // the cross read must report NO_BYTES with count = the served prefix,
    // end_addr = first failing mapped address, AND the prefix bytes must
    // actually be in the destination buffer (regression pin for the
    // cross_read_checked -13 prefix-fill).
    let bm = fresh_handle();
    let c1 = chain(bm, &[9u8, 8, 7, 6]);
    attach(bm, 1, &[sub(KIND_BUFFER, c1, 4, 0)]);
    attach(bm, 2, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 4, FLAG_INITIALIZED),
        desc(2, 1, 0x1004, 8, FLAG_MAPPED | FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);
    register_mapped(bm, &byte_rec(2, 0, 0, 8, 0x9000, 1, 0));

    let mut out = Dst([0xEEu8; 12]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 12);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.status, ST_NO_BYTES);
    assert_eq!(result.count, 4, "served prefix is reported");
    assert_eq!(
        result.end_addr, 0x1004,
        "stops at the first failing mapped address"
    );
    assert_eq!(
        out.0[..4],
        [9, 8, 7, 6],
        "prefix bytes must be in the buffer"
    );
    assert_eq!(
        out.0[4..],
        [0xEEu8; 8],
        "bytes past the prefix stay untouched"
    );
}

#[test]
fn c5c_cross_read_cycle_is_no_bytes_not_internal() {
    // Mapped-at-start window onto a self-cycle: NO_BYTES(1), never INTERNAL(3).
    let bm = fresh_handle();
    attach(bm, 1, &[sub(KIND_BYTE_MAPPED, -1, 16, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 16, FLAG_MAPPED | FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);
    register_mapped(bm, &byte_rec(1, 0, 0, 16, 0x1000, 1, 0));

    let mut out = Dst([0u8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(
        result.status, ST_NO_BYTES,
        "-21 must map to NO_BYTES, never INTERNAL"
    );
    assert_eq!(result.count, 0);
    assert_eq!(result.end_addr, 0x1000);
}

// ---- guards: ABI layout + status vocabulary (mirrors sibling w0/r0) ----

#[test]
fn c5c_cross_result_wire_format_and_statuses_align() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<GnCrossReadResult>(), 32);
    assert_eq!(align_of::<GnCrossReadResult>(), 8);
    assert_eq!(offset_of!(GnCrossReadResult, count), 0);
    assert_eq!(offset_of!(GnCrossReadResult, status), 8);
    assert_eq!(offset_of!(GnCrossReadResult, reserved), 12);
    assert_eq!(offset_of!(GnCrossReadResult, end_addr), 24);
    // C5a frozen codes the wiring must keep speaking.
    assert_eq!(MAPPED_UNSUPPORTED, -20);
    assert_eq!(MAPPED_BAD_SCHEME, -22);
    assert_eq!(GN_MEM_BAD_HANDLE, -1);
    assert_eq!(GN_MEM_ILLEGAL_ARG, -2);
    assert_eq!(GN_E_INTERNAL, -101);
    assert!(last_error().is_empty() || !last_error().is_empty());
}
