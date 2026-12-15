//! T1 LS-1 U3 (A06): cross-block `getBytes(Address, ...)` read loop.
//!
//! RED phase: these cases are written against the ABI in
//! `docs/programdb/design/t1-ls1-u3-crossblock-read-design.md` §4/§5 before the
//! export exists. The RED log records the unresolved import
//! (`gn_mem_get_bytes_at`, `GnCrossReadResult`); the GREEN phase implements
//! `db::ffi_mem`'s cross-block entrance and re-runs this file unchanged.
//!
//! Every case mirrors one branch of the Java oracle loop
//! (`MemoryMapDB.getBytes(Address, ...)`, `MemoryMapDB.java:1340-1367`) and
//! asserts the two facts the Java shell needs to reproduce it: the byte count
//! and the loop's stop status, plus the address the loop stopped at (which the
//! oracle prints in its `MemoryAccessException` text).

// The ABI entry points are safe `extern "C"` fns; the `unsafe` wrappers below
// mirror the way the Java shell calls them through FFM downcalls, and are
// allowed rather than removed so each call site keeps the FFI shape.
#![allow(unused_unsafe)]

use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_chained::{gn_chained_create, gn_chained_put};
use ghidra_native::db::ffi_mem::{
    gn_mem_attach, gn_mem_file_bytes_hits, gn_mem_get_bytes_at, GnCrossReadResult, GnMemSub,
    GN_CROSS_READ_UNINITIALIZED,
};
use ghidra_native::db::mem_addr_index::{gn_mem_set_addr_index, GnMemBlockDesc};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const GN_MEM_BAD_HANDLE: i32 = -1;
const GN_MEM_ILLEGAL_ARG: i32 = -2;
const GN_E_INTERNAL: i32 = -101;

/// `GnCrossReadResult.status` values (design §4.2).
const READ_OK: i32 = 0;
const READ_NO_BYTES: i32 = 1;
const READ_NOT_SERVED: i32 = 2;
const READ_INTERNAL: i32 = 3;

/// `GnMemBlockDesc.flags` bits (U2): bit0 = mapped, bit1 = initialized,
/// bit2 = signed space.
const FLAG_MAPPED: u32 = 0x1;
const FLAG_INITIALIZED: u32 = 0x2;
const FLAG_SIGNED: u32 = 0x4;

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
/// chain is registered as an open handle, which is what the read path requires.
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

/// Run one cross-block read and return `(rc, result)`.
fn read_at(bm: u64, space_id: u32, start: i64, out: *mut u8, len: u32) -> (i32, GnCrossReadResult) {
    let mut result = sentinel();
    let rc = unsafe { gn_mem_get_bytes_at(bm, space_id, start, out, len, &mut result) };
    (rc, result)
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

// ---- ABI layout guard (design §4.1) ----

#[test]
fn r0_cross_read_result_is_the_wire_format() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<GnCrossReadResult>(), 32);
    assert_eq!(align_of::<GnCrossReadResult>(), 8);
    assert_eq!(offset_of!(GnCrossReadResult, count), 0);
    assert_eq!(offset_of!(GnCrossReadResult, status), 8);
    assert_eq!(offset_of!(GnCrossReadResult, reserved), 12);
    assert_eq!(offset_of!(GnCrossReadResult, end_addr), 24);
    assert_eq!(offset_of!(GnCrossReadResult, count) % 8, 0);
    assert_eq!(offset_of!(GnCrossReadResult, end_addr) % 8, 0);
}

// ---- R1: zero length, argument gates ----

#[test]
fn r1_zero_length_read_is_ok_and_never_touches_out() {
    let bm = fresh_handle();
    // No index, no image: a zero-length read must not even resolve an address.
    let (rc, result) = read_at(bm, 1, 0x1000, std::ptr::null_mut(), 0);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, READ_OK);
    assert_eq!(result.end_addr, 0x1000, "a zero read ends where it started");
}

#[test]
fn r1b_argument_gates_precede_any_resolution() {
    let bm = fresh_handle();
    let mut out = Dst([0u8; 8]);

    // Dead handle first, even with otherwise-illegal arguments.
    let (rc, result) = read_at(0xdead_beef, 1, 0, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_MEM_BAD_HANDLE);
    assert_eq!(
        result,
        sentinel(),
        "a refused call must not write the result"
    );

    // NULL result.
    let (rc, result) = read_at(bm, 1, 0, out.0.as_mut_ptr(), 8);
    assert_eq!(
        rc, GN_OK,
        "sanity: the same call with a result object works"
    );
    assert_eq!(result.status, READ_NO_BYTES);
    let rc = unsafe { gn_mem_get_bytes_at(bm, 1, 0, out.0.as_mut_ptr(), 8, std::ptr::null_mut()) };
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert!(last_error().contains("result"), "{}", last_error());

    // Misaligned result.
    let mut raw = [0u8; 64];
    let misaligned = unsafe { raw.as_mut_ptr().add(4) as *mut GnCrossReadResult };
    let rc = unsafe { gn_mem_get_bytes_at(bm, 1, 0, out.0.as_mut_ptr(), 8, misaligned) };
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);

    // Non-empty read with a NULL destination.
    let (rc, result) = read_at(bm, 1, 0, std::ptr::null_mut(), 8);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert_eq!(result, sentinel());

    // Non-empty read with a misaligned destination.
    let mut raw2 = Dst([0u8; 64]);
    let misaligned_out = unsafe { raw2.0.as_mut_ptr().add(4) };
    let (rc, result) = read_at(bm, 1, 0, misaligned_out, 8);
    assert_eq!(rc, GN_MEM_ILLEGAL_ARG);
    assert_eq!(result, sentinel());

    // A zero-length read tolerates a NULL destination.
    let (rc, result) = read_at(bm, 1, 0, std::ptr::null_mut(), 0);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.status, READ_OK);
}

// ---- R2/R3: nothing to serve, silent break, no exception ----

#[test]
fn r2_address_outside_every_block_is_no_bytes_read() {
    let bm = fresh_handle();
    let data = chain(bm, &[1, 2, 3, 4]);
    attach(bm, 1, &[sub(2, data, 4, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 4, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x2000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK, "a short read is not an error code");
    assert_eq!(result.count, 0);
    assert_eq!(result.status, READ_NO_BYTES, "the oracle throws here");
    assert_eq!(
        result.end_addr, 0x2000,
        "the Java shell prints this address in the exception text"
    );
    assert_eq!(&out.0[..], &[0xAA; 8], "nothing was written");
}

#[test]
fn r2b_handle_without_any_index_is_no_bytes_read() {
    let bm = fresh_handle();
    let mut out = Dst([0xAAu8; 4]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 4);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, READ_NO_BYTES);
    assert_eq!(result.end_addr, 0x1000);
}

#[test]
fn r3_uninitialized_first_block_is_a_silent_break() {
    let bm = fresh_handle();
    attach(bm, 1, &[sub(3, -1, 0x10, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, 0)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(
        result.status, READ_NO_BYTES,
        "the oracle breaks without reading and then throws 'Unable to read bytes'"
    );
    assert_eq!(&out.0[..], &[0xAA; 8]);
}

/// The block image's first sub-block kind is the authority for
/// `isInitialized()`/`isMapped()` — it is the native projection of the
/// `subBlocks.get(0)` the oracle consults. A contradictory pushed flag does not
/// overrule the image.
#[test]
fn r3b_image_kind_outranks_a_contradictory_flag() {
    let bm = fresh_handle();
    attach(bm, 1, &[sub(3, -1, 0x10, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, READ_NO_BYTES);
}

#[test]
fn r3c_index_block_without_an_image_is_internal() {
    let bm = fresh_handle();
    let mut blocks = [desc(9, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_E_INTERNAL, "a mirrored block with no image is a bug");
    assert_eq!(result.count, 0);
    assert_eq!(result.status, READ_INTERNAL);
    assert_eq!(&out.0[..], &[0xAA; 8]);
    assert!(last_error().contains("image"), "{}", last_error());
}

// ---- R4: mapped blocks park and report NOT_SERVED ----

#[test]
fn r4_mapped_first_block_reports_not_served() {
    let bm = fresh_handle();
    attach(bm, 1, &[sub(0, -1, 0x10, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_MAPPED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(
        result.status, READ_NOT_SERVED,
        "the mapped path stays in Java (the kernel reports -12 if asked directly)"
    );
    assert_eq!(result.end_addr, 0x1000);
    assert_eq!(&out.0[..], &[0xAA; 8]);
}

#[test]
fn r4b_byte_mapped_first_block_reports_not_served() {
    let bm = fresh_handle();
    attach(bm, 1, &[sub(1, -1, 0x10, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_MAPPED | FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(result.status, READ_NOT_SERVED);
}

// ---- R5/R7/R8: short reads inside and across blocks ----

#[test]
fn r5_short_read_stops_at_a_missing_block() {
    let bm = fresh_handle();
    let data = chain(bm, b"0123456789abcdef");
    attach(bm, 1, &[sub(2, data, 0x10, 0)]);
    // Only the first block is in the index: 0x1010 is `getBlock(addr) == null`.
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 32]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 32);
    assert_eq!(rc, GN_OK, "a short read must not throw in the oracle");
    assert_eq!(result.count, 0x10);
    assert_eq!(result.status, READ_OK);
    assert_eq!(
        result.end_addr, 0x1010,
        "the loop stopped at the address the missing block starts"
    );
    assert_eq!(&out.0[..0x10], b"0123456789abcdef");
    assert_eq!(&out.0[0x10..], &[0xAA; 0x10], "the tail stays untouched");
}

#[test]
fn r7_read_is_clamped_at_the_block_end() {
    let bm = fresh_handle();
    let data = chain(bm, &(10u8..26).collect::<Vec<u8>>());
    attach(bm, 1, &[sub(2, data, 0x10, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 32]);
    let (rc, result) = read_at(bm, 1, 0x1008, out.0.as_mut_ptr(), 32);
    assert_eq!(rc, GN_OK);
    assert_eq!(
        result.count, 8,
        "the intra-block read clamps at the block end"
    );
    assert_eq!(result.status, READ_OK);
    assert_eq!(result.end_addr, 0x1010);
    assert_eq!(
        &out.0[..8],
        &(18u8..26).collect::<Vec<u8>>()[..],
        "the clamp starts at the requested offset"
    );
}

#[test]
fn r8_partial_read_then_uninitialized_block_returns_the_part() {
    let bm = fresh_handle();
    let data = chain(bm, b"ABCDEFGHIJKLMNOP");
    attach(bm, 1, &[sub(2, data, 0x10, 0)]);
    attach(bm, 2, &[sub(3, -1, 0x10, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED),
        desc(2, 1, 0x1010, 0x10, 0),
    ];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 32]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 32);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0x10, "a partial read is returned, not thrown");
    assert_eq!(result.status, READ_OK);
    assert_eq!(&out.0[..0x10], b"ABCDEFGHIJKLMNOP");
}

#[test]
fn r8c_buffer_then_block_interior_uninitialized_returns_status_4() {
    let bm = fresh_handle();
    let data = chain(bm, b"ABCDEFGH");
    // The block's first sub-block is initialized, so the existing block-head
    // gate does not fire; the second sub-block is the Java oracle's throwing
    // `UninitializedSubMemoryBlock` at offset 8.
    attach(bm, 1, &[sub(2, data, 8, 0), sub(3, -1, 8, 8)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 24]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 24);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 8, "only the Buffer bytes were produced");
    assert_eq!(
        result.status, GN_CROSS_READ_UNINITIALIZED,
        "a block-interior Uninitialized span must not be served as zeros"
    );
    assert_eq!(
        result.end_addr, 0x1008,
        "the loop stops at the first Uninitialized byte"
    );
    assert_eq!(&out.0[..8], b"ABCDEFGH");
    for byte in &out.0[8..] {
        assert_eq!(*byte, 0xAA, "the Uninitialized span was never written");
    }
    assert_eq!(result.reserved, [0, 0]);
}

#[test]
fn r8d_single_byte_request_hits_block_interior_uninitialized_without_partial_read() {
    let bm = fresh_handle();
    let data = chain(bm, b"ABCDEFGH");
    attach(bm, 1, &[sub(2, data, 8, 0), sub(3, -1, 8, 8)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1008, out.0.as_mut_ptr(), 1);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0);
    assert_eq!(
        result.status, GN_CROSS_READ_UNINITIALIZED,
        "status 4 is distinct from NO_BYTES: the byte exists but is unreadable"
    );
    assert_eq!(result.end_addr, 0x1008);
    assert_eq!(&out.0[..], &[0xAA; 8], "nothing was written");
    assert_eq!(result.reserved, [0, 0]);
}

#[test]
fn r8e_buffer_read_through_the_same_block_stays_ok() {
    let bm = fresh_handle();
    let data = chain(bm, b"ABCDEFGH");
    attach(bm, 1, &[sub(2, data, 8, 0), sub(3, -1, 8, 8)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 8);
    assert_eq!(
        result.status, READ_OK,
        "Buffer bytes are still an ordinary short read"
    );
    assert_eq!(
        result.end_addr, 0x1000,
        "the completed chunk's start is the stop address"
    );
    assert_eq!(&out.0[..], b"ABCDEFGH");
    assert_eq!(result.reserved, [0, 0]);
}

#[test]
fn r8b_partial_read_then_mapped_block_reports_not_served_with_the_part() {
    let bm = fresh_handle();
    let data = chain(bm, b"ABCDEFGHIJKLMNOP");
    attach(bm, 1, &[sub(2, data, 0x10, 0)]);
    attach(bm, 2, &[sub(0, -1, 0x10, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED),
        desc(2, 1, 0x1010, 0x10, FLAG_MAPPED),
    ];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 32]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 32);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 0x10);
    assert_eq!(
        result.status, READ_NOT_SERVED,
        "the mapped run starts here; Java re-runs the remainder on its mapped path"
    );
    assert_eq!(result.end_addr, 0x1010);
}

// ---- R9: internal failures never masquerade as a short read ----

#[test]
fn r9_unavailable_chain_is_internal_not_a_short_read() {
    let bm = fresh_handle();
    // A chain id the manager never opened: the image attaches (as in Java's
    // "fall back for this range") but a read of it is `-13`.
    attach(bm, 1, &[sub(2, 9001, 0x10, 0)]);
    let mut blocks = [desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x1000, out.0.as_mut_ptr(), 8);
    assert_eq!(
        rc, GN_E_INTERNAL,
        "-13 must not be flattened into a short read"
    );
    assert_eq!(result.count, 0);
    assert_eq!(result.status, READ_INTERNAL);
    assert_eq!(&out.0[..], &[0xAA; 8]);
}

// ---- R6/R10: address advance, byte order, both space orderings ----

#[test]
fn r6_signed_address_overflow_is_swallowed() {
    let bm = fresh_handle();
    let base = i64::MAX - 7;
    let data = chain(bm, b"12345678");
    attach(bm, 1, &[sub(2, data, 8, 0)]);
    let mut blocks = [desc(1, 1, base, 8, FLAG_INITIALIZED | FLAG_SIGNED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 20]);
    let (rc, result) = read_at(bm, 1, base, out.0.as_mut_ptr(), 20);
    assert_eq!(rc, GN_OK, "AddressOverflowException is caught and breaks");
    assert_eq!(result.count, 8);
    assert_eq!(result.status, READ_OK, "the bytes read are returned");
    assert_eq!(
        result.end_addr, base,
        "the failed addNoWrap leaves addr at the last chunk's start"
    );
    assert_eq!(&out.0[..8], b"12345678");
    assert_eq!(&out.0[8..], &[0xAA; 12]);
}

#[test]
fn r10_three_blocks_read_in_address_order() {
    let bm = fresh_handle();
    attach(bm, 1, &[sub(2, chain(bm, b"aaaa"), 4, 0)]);
    attach(bm, 2, &[sub(2, chain(bm, b"bbbb"), 4, 0)]);
    attach(bm, 3, &[sub(2, chain(bm, b"cccc"), 4, 0)]);
    let mut blocks = [
        desc(1, 1, 0x100, 4, FLAG_INITIALIZED),
        desc(2, 1, 0x104, 4, FLAG_INITIALIZED),
        desc(3, 1, 0x108, 4, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 12]);
    let (rc, result) = read_at(bm, 1, 0x100, out.0.as_mut_ptr(), 12);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 12);
    assert_eq!(result.status, READ_OK);
    assert_eq!(&out.0[..], b"aaaabbbbcccc");
    assert_eq!(
        result.end_addr, 0x108,
        "the loop ends at the last chunk's start, as the oracle's addr does"
    );
}

#[test]
fn r10b_read_may_start_inside_the_first_block() {
    let bm = fresh_handle();
    attach(bm, 1, &[sub(2, chain(bm, b"0123456789abcdef"), 0x10, 0)]);
    attach(bm, 2, &[sub(2, chain(bm, b"MNOP"), 4, 0)]);
    let mut blocks = [
        desc(1, 1, 0x1000, 0x10, FLAG_INITIALIZED),
        desc(2, 1, 0x1010, 4, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 1, 0x100e, out.0.as_mut_ptr(), 6);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 6);
    assert_eq!(result.status, READ_OK);
    assert_eq!(&out.0[..6], b"efMNOP");
    assert_eq!(result.end_addr, 0x1010);
}

#[test]
fn r10c_unsigned_space_high_address_is_served() {
    let bm = fresh_handle();
    // Base near 2^64: negative as `i64`, legal as an unsigned offset.
    let base = 0xFFFF_FFFF_FFFF_FF00u64 as i64;
    let data = chain(bm, b"RAWVALUES");
    attach(bm, 1, &[sub(2, data, 8, 0)]);
    let mut blocks = [desc(1, 2, base, 8, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 2, base, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK, "an unsigned space compares offsets as u64");
    assert_eq!(result.count, 8);
    assert_eq!(result.status, READ_OK);
    assert_eq!(&out.0[..], &b"RAWVALUES"[..8]);
}

#[test]
fn r10d_unsigned_advance_wraps_the_signed_representation() {
    let bm = fresh_handle();
    // Two unsigned blocks straddling the i64 sign flip: 0x7FFF...FFFC and
    // 0x8000...0000, i.e. the second base is `i64::MIN` when read as i64.
    let first_base = 0x7FFF_FFFF_FFFF_FFFCu64 as i64;
    let second_base = i64::MIN;
    attach(bm, 1, &[sub(2, chain(bm, b"ABCD"), 4, 0)]);
    attach(bm, 2, &[sub(2, chain(bm, b"EFGH"), 4, 0)]);
    let mut blocks = [
        desc(1, 3, first_base, 4, FLAG_INITIALIZED),
        desc(2, 3, second_base, 4, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 8]);
    let (rc, result) = read_at(bm, 3, first_base, out.0.as_mut_ptr(), 8);
    assert_eq!(rc, GN_OK);
    assert_eq!(
        result.count, 8,
        "the u64 advance must cross the sign flip instead of overflowing"
    );
    assert_eq!(result.status, READ_OK);
    assert_eq!(&out.0[..], b"ABCDEFGH");
}

// ---- R11: FileBytes accounting across the loop ----

#[test]
fn r11_file_bytes_hits_accumulate_across_blocks() {
    let bm = fresh_handle();
    let head = chain(bm, b"HEAD");
    let file = chain(bm, &(100u8..116).collect::<Vec<u8>>());
    attach(bm, 1, &[sub(2, head, 4, 0)]);
    attach(bm, 2, &[sub_at(4, file, 16, 0, 0)]);
    let mut blocks = [
        desc(1, 1, 0x2000, 4, FLAG_INITIALIZED),
        desc(2, 1, 0x2004, 16, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    let mut out = Dst([0xAAu8; 20]);
    let (rc, result) = read_at(bm, 1, 0x2000, out.0.as_mut_ptr(), 20);
    assert_eq!(rc, GN_OK);
    assert_eq!(result.count, 20);
    assert_eq!(result.status, READ_OK);
    assert_eq!(&out.0[..4], b"HEAD");
    assert_eq!(&out.0[4..], &(100u8..116).collect::<Vec<u8>>()[..]);
    assert_eq!(
        unsafe { gn_mem_file_bytes_hits(bm) },
        16,
        "the per-chunk reads must keep the FileBytes accounting of the loop"
    );
}
