//! T1 LS-1 C5a: the A11 mapped-semantics sink — kernel-side scheme codec,
//! forward/reverse offset mapping, LSB-first bit-mapped byte production, the
//! mapped-side runtime registration, and the new `-20..-23` error vocabulary.
//!
//! RED phase: these cases are written against
//! `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md` §2.1–§2.6 and §3.2
//! before `db::mem_mapped` exists, so the RED run records the unresolved
//! imports of `gn_mem_mapped_*` / `GnMemMappedSub` and the missing
//! `MemStore.mapped` field. The GREEN phase implements `db::mem_mapped`
//! (structure + FFI + same-generation clearing in `ffi_mem`) and re-runs this
//! file unchanged.
//!
//! Every expectation mirrors the Java oracle quoted inline:
//!
//! * `ByteMappingScheme` (`.../database/mem/ByteMappingScheme.java`): the
//!   packed encoding `(m << 7) | s`, `encoded == 0` is the canonical 1:1,
//!   `validateMappingScheme` (`1 <= m <= s <= 127`, else
//!   `IllegalArgumentException("invalid byte mapping ratio: m:s")`,
//!   `:307-314`), the forward map (`:159-171`) and the reverse map with
//!   `skipBack` (`:186-207`, skipped bytes fall to `null` when
//!   `skipBack == false` and the next mapped byte is past the block end),
//!   and `addNoWrap` overflow (`AddressOverflowException`).
//! * `BitMappedSubMemoryBlock` (`.../database/mem/sub/BitMappedSubMemoryBlock.java`):
//!   `getBitOverlayByte` returns `(b >> (off % 8)) & 1` — LSB-first
//!   (`:145-150`), `doPutByte` masks `1 << (off % 8)` and sets/clears by the
//!   input byte's nonzeroness (`:152-163`). The `0xAA -> 0,1,0,1,...`
//!   sequence is `BitMappedMemoryBlockTest.testGetByte`'s expectation
//!   (`0xAA = 0b1010_1010`, bit0 = 0, bit1 = 1).
//! * `MemoryMapDB.createByteMappedBlock` (`:1443-1481`) normalizes any
//!   1:1 scheme to `0` before persisting (DA186 Q2=a, C4), so `encode(1, 1)`
//!   is `0` while the *decode* of the persisted `129` still means 1:1.
//! * The write check (`MemoryMapDB.checkMemoryWriteMappedBlock`) recurses into
//!   the source block; the C5a kernel surface stops at the positive map
//!   ([`gn_mem_mapped_resolve`]) plus the registration record, and the
//!   recursion itself belongs to C5c.
//!
//! Nothing here calls Java; the oracle is asserted, not executed, until the
//! C5e three-way comparison.

#![allow(unused_unsafe)]

use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_chained::{gn_chained_create, gn_chained_put};
use ghidra_native::db::ffi_mem::{gn_mem_attach, gn_mem_detach, gn_mem_get_into, GnMemSub};
use ghidra_native::db::mem_addr_index::gn_mem_set_addr_index;
use ghidra_native::db::mem_addr_index::GnMemBlockDesc;
use ghidra_native::db::mem_mapped::{
    gn_mem_mapped_get, gn_mem_mapped_put, gn_mem_mapped_register, gn_mem_mapped_resolve,
    gn_mem_mapped_scheme_encode, gn_mem_mapped_unmap, GnMemMappedSub, GN_MEM_MAPPED_BAD_SCHEME,
    GN_MEM_MAPPED_CYCLE, GN_MEM_MAPPED_OVERFLOW, GN_MEM_MAPPED_UNSUPPORTED,
};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const GN_MEM_BAD_HANDLE: i32 = -1;
const GN_MEM_ILLEGAL_ARG: i32 = -2;

const KIND_BIT_MAPPED: u32 = 0;
const KIND_BYTE_MAPPED: u32 = 1;
const KIND_BUFFER: u32 = 2;

// `GnMemMappedSub.flags` bit0 (design §3.2): sub_length is in bits. Kept as
// the documented bit name; the bit-record tests build `flags: 0x1` directly.
#[allow(dead_code)]
const FLAG_LENGTH_BITS: u32 = 0x1;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

/// Fresh manager: 402 cache pages of 64 KiB, exactly like the sibling suites.
fn fresh_handle() -> u64 {
    let mut bm: u64 = 0;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK
    );
    bm
}

/// One ABI sub-block with `chain_base = 0` — what a Buffer or mapped sub-block
/// carries.
const fn sub(kind: u32, chain_id: i32, byte_len: i64, block_offset: i64) -> GnMemSub {
    GnMemSub {
        kind,
        chain_id,
        byte_len,
        block_offset: block_offset as u64,
        chain_base: 0,
    }
}

/// One mapped sub-block record with every invariant the kernel validates
/// already satisfied; tests mutate single fields to exercise refusals.
fn mapped_sub(block_id: i32, kind: u32, scheme: u32) -> GnMemMappedSub {
    GnMemMappedSub {
        kind,
        flags: 0,
        block_id,
        sub_index: 0,
        sub_offset: 0,
        sub_length: 8,
        source_base: 0x1000,
        source_space_id: 0,
        mapping_scheme: scheme,
        length_bits: 0,
        reserved: 0,
    }
}

/// Create a chain of `bytes.len()` bytes, fill it, and hand back its id.
/// The chain is registered as an open handle, which is what the read path
/// requires.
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

/// Attach `block_id` with the given subs. The mapped-side registration is
/// pushed separately (implicitly same generation as put_image; C5a clears it
/// on attach, so callers register after attaching).
fn attach(bm: u64, block_id: i32, subs: &[GnMemSub]) {
    assert_eq!(
        unsafe { gn_mem_attach(bm, block_id, subs.as_ptr(), subs.len() as i32) },
        GN_OK,
        "attach of block {} failed",
        block_id
    );
}

/// Push the address index (`space_id`, base, length, perm, flags) the source
/// resolution walks. `flags`: bit0 = mapped, bit1 = initialized, bit2 = signed.
fn push_index(bm: u64, blocks: &mut [GnMemBlockDesc]) {
    assert_eq!(
        gn_mem_set_addr_index(bm, blocks.as_ptr(), blocks.len() as u32, 0),
        GN_OK,
        "the address index was refused"
    );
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

/// A destination buffer with the alignment the ABI requires for `len > 0`.
#[repr(align(8))]
struct Dst<const N: usize>([u8; N]);

// ---------------------------------------------------------------------------
// ABI layout guards (design §3.2 table)
// ---------------------------------------------------------------------------

#[test]
fn mapped_sub_layout_is_64_bytes_align_8() {
    assert_eq!(std::mem::size_of::<GnMemMappedSub>(), 64);
    assert_eq!(std::mem::align_of::<GnMemMappedSub>(), 8);
    // Field offsets, exactly the §3.2 table.
    let s = GnMemMappedSub {
        kind: 0,
        flags: 0,
        block_id: 0,
        sub_index: 0,
        sub_offset: 0,
        sub_length: 0,
        source_base: 0,
        source_space_id: 0,
        mapping_scheme: 0,
        length_bits: 0,
        reserved: 0,
    };
    let base = (&s as *const GnMemMappedSub) as usize;
    let off = |p: usize| p - base;
    assert_eq!(off((&s.kind) as *const _ as usize), 0);
    assert_eq!(off((&s.flags) as *const _ as usize), 4);
    assert_eq!(off((&s.block_id) as *const _ as usize), 8);
    assert_eq!(off((&s.sub_index) as *const _ as usize), 12);
    assert_eq!(off((&s.sub_offset) as *const _ as usize), 16);
    assert_eq!(off((&s.sub_length) as *const _ as usize), 24);
    assert_eq!(off((&s.source_base) as *const _ as usize), 32);
    assert_eq!(off((&s.source_space_id) as *const _ as usize), 40);
    assert_eq!(off((&s.mapping_scheme) as *const _ as usize), 44);
    assert_eq!(off((&s.length_bits) as *const _ as usize), 48);
    assert_eq!(off((&s.reserved) as *const _ as usize), 56);
}

// ---------------------------------------------------------------------------
// Scheme encode (pure function)
// ---------------------------------------------------------------------------

#[test]
fn scheme_encode_packs_valid_ratios() {
    let mut out: u32 = u32::MAX;
    assert_eq!(gn_mem_mapped_scheme_encode(1, 2, &mut out), GN_OK);
    assert_eq!(out, (1u32 << 7) | 2);
    assert_eq!(gn_mem_mapped_scheme_encode(2, 4, &mut out), GN_OK);
    assert_eq!(out, (2u32 << 7) | 4);
    assert_eq!(gn_mem_mapped_scheme_encode(127, 127, &mut out), GN_OK);
    assert_eq!(out, (127u32 << 7) | 127);
}

#[test]
fn scheme_encode_normalizes_one_to_one_to_zero() {
    // `createByteMappedBlock` persists 0 for any 1:1 (DA186 Q2=a, C4).
    let mut out: u32 = u32::MAX;
    assert_eq!(gn_mem_mapped_scheme_encode(1, 1, &mut out), GN_OK);
    assert_eq!(out, 0);
}

#[test]
fn scheme_encode_rejects_invalid_ratios_with_bad_scheme() {
    // validateMappingScheme: 1 <= m <= s <= 127 (ByteMappingScheme.java:307-314).
    let mut out: u32 = 0xDEAD_BEEF;
    for (m, s) in [
        (0u32, 1u32),
        (1, 0),
        (0, 0),
        (128, 1),
        (1, 128),
        (128, 128),
        (3, 2),
        (2, 1),
        (100, 99),
    ] {
        assert_eq!(
            gn_mem_mapped_scheme_encode(m, s, &mut out),
            GN_MEM_MAPPED_BAD_SCHEME,
            "ratio {}:{} must be GN_MEM_MAPPED_BAD_SCHEME",
            m,
            s
        );
        assert_eq!(out, 0xDEAD_BEEF, "rejected encode must not write *out");
    }
    assert_eq!(GN_MEM_MAPPED_BAD_SCHEME, -22);
}

// ---------------------------------------------------------------------------
// Forward map (gn_mem_mapped_resolve), byte-mapped
// ---------------------------------------------------------------------------

#[test]
fn resolve_one_to_one_is_identity_for_both_1to1_encodings() {
    // enc == 0 (canonical, what split/new blocks persist) and enc == 129 (1:1)
    // are both the identity map (ByteMappingScheme.isOneToOneMapping: s <= 1).
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    // Source block 10 at (0, 0x1000) len 64; mapped block 11 at (0, 0x2000).
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    for enc in [0u32, 129u32] {
        let mut m = mapped_sub(11, KIND_BYTE_MAPPED, enc);
        m.sub_length = 8;
        m.source_base = 0x1000;
        assert_eq!(
            gn_mem_mapped_register(bm, &m, 1),
            GN_OK,
            "register enc={} failed",
            enc
        );
        for off in [0i64, 1, 7] {
            let (mut addr, mut space) = (i64::MIN, u32::MAX);
            assert_eq!(
                gn_mem_mapped_resolve(bm, 11, off, &mut addr, &mut space),
                GN_OK,
                "resolve enc={} off={} failed",
                enc,
                off
            );
            assert_eq!(addr, 0x1000 + off);
            assert_eq!(space, 0);
        }
    }
}

#[test]
fn resolve_expands_by_ratio() {
    // 1:2 forward: getMappedSourceAddress off -> s*(off/m) + (off % m).
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, (1 << 7) | 2);
    m.sub_length = 8; // source span = 16 bytes
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    // View offset -> source offset: 0->0, 1->1, 2->2, 3->3 (mod < m? no:
    // 1:2 means every other mapped byte is a copy; off/m groups of m=1).
    // s*(off/m) + (off % m) with m=1, s=2: off 0->0, 1->2, 2->4, 3->6 ...
    for off in [0i64, 1, 2, 3, 7] {
        let (mut addr, mut space) = (i64::MIN, u32::MAX);
        assert_eq!(
            gn_mem_mapped_resolve(bm, 11, off, &mut addr, &mut space),
            GN_OK
        );
        assert_eq!(addr, 0x1000 + 2 * off, "off={}", off);
        assert_eq!(space, 0);
    }
    // One past the view end: source base + 8 -> 0x1000 + 16 is still in the
    // source block, but the sub-block itself only covers 8 view bytes; the
    // resolve at offset == sub end must be refused.
    let (mut addr, mut space) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 8, &mut addr, &mut space),
        GN_MEM_MAPPED_OVERFLOW
    );
}

#[test]
fn resolve_2to4_groups() {
    // 2:4 forward: source = 4*(off/2) + (off % 2): off 0->0, 1->1, 2->4,
    // 3->5, 4->8.
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, (2 << 7) | 4);
    m.sub_length = 8;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let expected: [(i64, i64); 5] = [(0, 0), (1, 1), (2, 4), (3, 5), (4, 8)];
    for (off, soff) in expected {
        let (mut addr, mut space) = (i64::MIN, u32::MAX);
        assert_eq!(
            gn_mem_mapped_resolve(bm, 11, off, &mut addr, &mut space),
            GN_OK
        );
        assert_eq!(addr, 0x1000 + soff, "off={}", off);
    }
}

#[test]
fn resolve_add_no_wrap_overflow_is_minus23() {
    // source_base near i64::MAX: even offset 0 is in range, offset 1 wraps.
    // (The source *block* lookup uses unsigned ordering, so no addr-index
    // block can contain 0x1000 above MAX; but the overflow decision in the
    // resolver is `source_base.checked_add(source_off)` — independent of the
    // index — so the case is exercised here with a block whose base is
    // i64::MAX - 4 and a view offset that walks off the end.)
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(bm, &mut [desc(10, 0, i64::MAX - 4, 64, 0x2)]);
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, 0); // 1:1
    m.sub_length = 8;
    m.source_base = i64::MAX - 4;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    // off=4 -> i64::MAX; off=5 -> MAX + 1 wraps -> -23.
    let (mut addr, mut space) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 4, &mut addr, &mut space),
        GN_OK
    );
    assert_eq!(addr, i64::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 5, &mut addr, &mut space),
        GN_MEM_MAPPED_OVERFLOW
    );
}

#[test]
fn resolve_past_source_block_end_is_minus23_not_partial() {
    // Forward map lands past the source block's end: AddressOutOfBounds /
    // "No memory at address" in the oracle -> -23, and the outputs untouched.
    let bm = fresh_handle();
    let src = chain(bm, &[0; 16]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 16, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 16, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, (1 << 7) | 2); // 1:2
    m.sub_length = 8; // wants 16 source bytes; the source block has 16, ok...
    m.source_base = 0x1000 + 8; // ...but shifted: source needs [0x1008, 0x1018)
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    // off 0 -> 0x1008 (inside), off 4 -> 0x1008 + 8 = 0x1010 == block end -> -23.
    let (mut addr, mut space) = (0x1008i64, 0u32);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, &mut addr, &mut space),
        GN_OK
    );
    assert_eq!(addr, 0x1008);
    let (addr_before, space_before) = (addr, space);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 4, &mut addr, &mut space),
        GN_MEM_MAPPED_OVERFLOW
    );
    assert_eq!(addr, addr_before, "overflow must not write *out_addr");
    assert_eq!(space, space_before);
}

// ---------------------------------------------------------------------------
// Reverse map (gn_mem_mapped_unmap) + skip_back
// ---------------------------------------------------------------------------

#[test]
fn unmap_skipped_bytes_return_no_owner_not_overflow() {
    // 1:2 inverse: source offsets 1, 3, 5... are the *copies* (mod < m is
    // false for mod=1, m=1? no: mod < mappedByteCount(1) is true only for
    // mod==0). So srcOff 0->0, 1->(false: += m -> 1) or (true: 0), 2->1,
    // 3->(false: 2, true: 1), 4->2.
    // Wait: getMappedAddress: mappedOff = m * (srcOff / s); mod = srcOff % s.
    // mod < m -> += mod. Else skipBack ? nothing : += m.
    // 1:2 (m=1, s=2): srcOff=1: 1*(1/2)=0, mod=1, mod<m false; skipBack=false
    // -> 0 + 1 = 1; skipBack=true -> 0.
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, (1 << 7) | 2);
    m.sub_length = 8;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let cases: [(i64, i32, i64); 6] = [
        (0, 0, 0),
        (1, 0, 1),
        (1, 1, 0),
        (2, 0, 1),
        (3, 1, 1),
        (4, 0, 2),
    ];
    for (src_off, skip_back, want) in cases {
        let mut out: i64 = i64::MIN;
        assert_eq!(
            gn_mem_mapped_unmap(bm, 11, src_off, skip_back, &mut out),
            GN_OK,
            "src_off={} skip_back={}",
            src_off,
            skip_back
        );
        assert_eq!(out, want, "src_off={} skip_back={}", src_off, skip_back);
    }
    // The "no owner" tail: the last source byte of a 1:2 view of length 8 is
    // source offset 15 (view 7). srcOff=15: 1*(15/2)=7, mod=1, mod<m false,
    // skipBack=false -> 7+1=8 > offsetLimit (8-1) -> no owner (Java null).
    // skipBack=true -> 7 (in range).
    let mut out: i64 = i64::MIN;
    assert_eq!(
        gn_mem_mapped_unmap(bm, 11, 15, 0, &mut out),
        GN_MEM_MAPPED_UNSUPPORTED,
        "non-mapped tail with skipBack=false must be the no-owner sentinel"
    );
    assert_eq!(out, i64::MIN, "no-owner must not write *out_block_offset");
    assert_eq!(gn_mem_mapped_unmap(bm, 11, 15, 1, &mut out), GN_OK);
    assert_eq!(out, 7);
}

#[test]
fn unmap_one_to_one_is_identity() {
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    m.sub_length = 8;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    for src_off in [0i64, 3, 7] {
        let mut out: i64 = i64::MIN;
        assert_eq!(gn_mem_mapped_unmap(bm, 11, src_off, 0, &mut out), GN_OK);
        assert_eq!(out, src_off);
    }
    // Negative source offset is IllegalArgument in the oracle -> -2.
    let mut out: i64 = i64::MIN;
    assert_eq!(
        gn_mem_mapped_unmap(bm, 11, -1, 0, &mut out),
        GN_MEM_ILLEGAL_ARG
    );
    assert_eq!(out, i64::MIN);
}

// ---------------------------------------------------------------------------
// Bit-mapped get/put (LSB-first)
// ---------------------------------------------------------------------------

#[test]
fn bit_mapped_get_is_lsb_first() {
    // Source bytes all 0xAA; the bit view reads bit0,bit1,... = 0,1,0,1,...
    // (BitMappedMemoryBlockTest.testGetByte expectation).
    let bm = fresh_handle();
    let src = chain(bm, &[0xAAu8; 32]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 32, 0)]);
    attach(bm, 11, &[sub(KIND_BIT_MAPPED, -1, 256, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 32, 0x2), desc(11, 0, 0x2000, 256, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BIT_MAPPED, 0);
    m.sub_length = 256; // 256 view bytes = 256 bits over 32 source bytes
    m.length_bits = 256;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let mut dst = Dst([0xFFu8; 16]);
    assert_eq!(gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), 16), 16);
    let want: [u8; 16] = [0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1];
    assert_eq!(dst.0, want);
    // Bit 8 of a 0b1000_0001 first source byte reads 0 (next byte's bit0).
    let src2 = chain(bm, &[0x81u8, 0x01u8, 0, 0, 0, 0, 0, 0]);
    attach(bm, 12, &[sub(KIND_BUFFER, src2, 8, 0)]);
    attach(bm, 13, &[sub(KIND_BIT_MAPPED, -1, 16, 0)]);
    push_index(
        bm,
        &mut [
            desc(10, 0, 0x1000, 32, 0x2),
            desc(11, 0, 0x2000, 256, 0x3),
            desc(12, 0, 0x3000, 8, 0x2),
            desc(13, 0, 0x4000, 16, 0x3),
        ],
    );
    let mut m2 = mapped_sub(13, KIND_BIT_MAPPED, 0);
    m2.sub_length = 16;
    m2.source_base = 0x3000;
    assert_eq!(gn_mem_mapped_register(bm, &m2, 1), GN_OK);
    let mut dst2 = Dst([0xFFu8; 16]);
    assert_eq!(gn_mem_mapped_get(bm, 13, 0, dst2.0.as_mut_ptr(), 16), 16);
    assert_eq!(dst2.0, [1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn bit_mapped_put_sets_and_clears_bits() {
    // doPutByte: nonzero sets, zero clears, other bits preserved.
    let bm = fresh_handle();
    let src = chain(bm, &[0x00u8; 8]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 8, 0)]);
    attach(bm, 11, &[sub(KIND_BIT_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 8, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BIT_MAPPED, 0);
    m.sub_length = 8;
    m.length_bits = 8;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    // Set bits 0, 2, 4 from 0x00 -> 0b0001_0101 = 0x15.
    let vals: [u8; 8] = [1, 0, 1, 0, 1, 0, 0, 0];
    assert_eq!(gn_mem_mapped_put(bm, 11, 0, vals.as_ptr(), 8), 8);
    // Read the *source* block back through the normal path.
    let mut back = Dst([0xFFu8; 8]);
    assert_eq!(gn_mem_get_into(bm, 10, 0, back.0.as_mut_ptr(), 8), 8);
    assert_eq!(back.0[0], 0x15);
    // Clear bit 2 (value 0).
    let clear: [u8; 1] = [0];
    assert_eq!(gn_mem_mapped_put(bm, 11, 2, clear.as_ptr(), 1), 1);
    assert_eq!(gn_mem_get_into(bm, 10, 0, back.0.as_mut_ptr(), 8), 8);
    assert_eq!(back.0[0], 0x11);
    // Any nonzero byte sets (7 counts as set: `b != 0`).
    let seven: [u8; 1] = [7];
    assert_eq!(gn_mem_mapped_put(bm, 11, 3, seven.as_ptr(), 1), 1);
    assert_eq!(gn_mem_get_into(bm, 10, 0, back.0.as_mut_ptr(), 8), 8);
    assert_eq!(back.0[0], 0x19);
}

#[test]
fn bit_mapped_put_overflow_into_source_is_no_partial_write() {
    // A put that would run past the source block's end is -23 with nothing
    // written (plan phase precedes the copy).
    let bm = fresh_handle();
    let src = chain(bm, &[0xAAu8; 2]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 2, 0)]);
    attach(bm, 11, &[sub(KIND_BIT_MAPPED, -1, 64, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 2, 0x2), desc(11, 0, 0x2000, 64, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BIT_MAPPED, 0);
    m.sub_length = 64; // 64 bits need 8 source bytes; source has 2
    m.length_bits = 64;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let vals: [u8; 64] = [1; 64];
    assert_eq!(
        gn_mem_mapped_put(bm, 11, 0, vals.as_ptr(), 64),
        GN_MEM_MAPPED_OVERFLOW as i64
    );
    // Source untouched.
    let mut back = Dst([0xFFu8; 2]);
    assert_eq!(gn_mem_get_into(bm, 10, 0, back.0.as_mut_ptr(), 2), 2);
    assert_eq!(back.0, [0xAA, 0xAA]);
    // And a get past the source end is likewise -23 with dst untouched.
    let mut dst = Dst([0x5Au8; 64]);
    assert_eq!(
        gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), 64),
        GN_MEM_MAPPED_OVERFLOW as i64
    );
    assert_eq!(dst.0, [0x5A; 64]);
}

// ---------------------------------------------------------------------------
// Byte-mapped get/put
// ---------------------------------------------------------------------------

#[test]
fn byte_mapped_get_put_round_trip_through_2to4() {
    // 2:4 round trip. Source bytes 0x10..0x17.
    // put[1,2,3,4]@view0 -> source [0,1] then [4,5] (offsets 2,3 are the
    // skipped copies: view writes land on source offsets 0,1,4,5).
    let bm = fresh_handle();
    let src = chain(bm, &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 8, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 8, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, (2 << 7) | 4);
    m.sub_length = 8;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let put: [u8; 4] = [1, 2, 3, 4];
    assert_eq!(gn_mem_mapped_put(bm, 11, 0, put.as_ptr(), 4), 4);
    let mut back = Dst([0xFFu8; 8]);
    assert_eq!(gn_mem_get_into(bm, 10, 0, back.0.as_mut_ptr(), 8), 8);
    assert_eq!(back.0, [1, 2, 0x12, 0x13, 3, 4, 0x16, 0x17]);
    // And reading the view back gives the same 4 bytes.
    let mut view = Dst([0xFFu8; 4]);
    assert_eq!(gn_mem_mapped_get(bm, 11, 0, view.0.as_mut_ptr(), 4), 4);
    assert_eq!(view.0, [1, 2, 3, 4]);
}

#[test]
fn byte_mapped_get_at_view_end_clamps_like_the_oracle() {
    // Reading a mapped view past its end: the oracle's `getBytes` over the
    // sub-block clamps at the sub-block end (Math.min). Our zero-length
    // agreement: offset at/past sub end -> 0 bytes, dst untouched.
    let bm = fresh_handle();
    let src = chain(bm, &[0x11u8; 16]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 16, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 4, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 16, 0x2), desc(11, 0, 0x2000, 4, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    m.sub_length = 4;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let mut dst = Dst([0x33u8; 4]);
    assert_eq!(gn_mem_mapped_get(bm, 11, 4, dst.0.as_mut_ptr(), 4), 0);
    assert_eq!(dst.0, [0x33; 4]);
    // A read straddling the end clamps to the tail.
    assert_eq!(gn_mem_mapped_get(bm, 11, 2, dst.0.as_mut_ptr(), 4), 2);
    assert_eq!(&dst.0[..2], &[0x11, 0x11]);
}

// ---------------------------------------------------------------------------
// Cycle detection (native -21; oracle-difference registered in design §2.5)
// ---------------------------------------------------------------------------

#[test]
fn self_mapped_block_is_a_cycle() {
    // A block whose source range is itself: the positive map from the view
    // lands back in its own block -> -21, and no bytes move.
    let bm = fresh_handle();
    let src = chain(bm, &[0x44u8; 32]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 32, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 32, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    m.sub_length = 8;
    m.source_base = 0x2000; // == its own block's base
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let (mut addr, mut space) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, &mut addr, &mut space),
        GN_MEM_MAPPED_CYCLE,
        "self-map must be -21 (got msg: {})",
        last_error()
    );
    assert_eq!(GN_MEM_MAPPED_CYCLE, -21);
    let mut dst = Dst([0x77u8; 4]);
    assert_eq!(
        gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), 4),
        GN_MEM_MAPPED_CYCLE as i64
    );
    assert_eq!(dst.0, [0x77; 4]);
}

#[test]
fn mutual_mapped_cycle_is_detected_through_the_stack() {
    // A -> B -> A: get on A walks into B's mapped region and back into A.
    let bm = fresh_handle();
    let src = chain(bm, &[0x44u8; 32]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 32, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    attach(bm, 12, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [
            desc(10, 0, 0x1000, 32, 0x2),
            desc(11, 0, 0x2000, 8, 0x3),
            desc(12, 0, 0x3000, 8, 0x3),
        ],
    );
    let mut a = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    a.sub_length = 8;
    a.source_base = 0x3000; // A reads B
    let mut b = mapped_sub(12, KIND_BYTE_MAPPED, 0);
    b.sub_length = 8;
    b.source_base = 0x2000; // B reads A
    assert_eq!(gn_mem_mapped_register(bm, [a, b].as_ptr(), 2), GN_OK);
    let mut dst = Dst([0x77u8; 4]);
    assert_eq!(
        gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), 4),
        GN_MEM_MAPPED_CYCLE as i64,
        "mutual A->B->A must be -21 (got msg: {})",
        last_error()
    );
    assert_eq!(dst.0, [0x77; 4]);
}

// ---------------------------------------------------------------------------
// Registration validation
// ---------------------------------------------------------------------------

#[test]
fn register_refuses_bad_scheme_and_bad_kind() {
    let bm = fresh_handle();
    let src = chain(bm, &[0; 8]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 8, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 8, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    // 3:2 (m > s) is invalid.
    let bad = mapped_sub(11, KIND_BYTE_MAPPED, (3 << 7) | 2);
    assert_eq!(
        gn_mem_mapped_register(bm, &bad, 1),
        GN_MEM_MAPPED_BAD_SCHEME
    );
    // kind outside 0/1.
    let bad_kind = mapped_sub(11, 2, 0);
    assert_eq!(
        gn_mem_mapped_register(bm, &bad_kind, 1),
        GN_MEM_MAPPED_BAD_SCHEME
    );
    // byte-mapped carrying length_bits (design §3.2: byte-mapped is 0).
    let mut bad_bits = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    bad_bits.length_bits = 64;
    assert_eq!(
        gn_mem_mapped_register(bm, &bad_bits, 1),
        GN_MEM_MAPPED_BAD_SCHEME
    );
    // bit-mapped carrying a scheme.
    let bad_scheme_bits = mapped_sub(11, KIND_BIT_MAPPED, (1 << 7) | 2);
    assert_eq!(
        gn_mem_mapped_register(bm, &bad_scheme_bits, 1),
        GN_MEM_MAPPED_BAD_SCHEME
    );
    // None of the failed registrations may replace/leave state: still -20.
    let mut dst = Dst([0u8; 4]);
    assert_eq!(
        gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), 4),
        GN_MEM_MAPPED_UNSUPPORTED as i64
    );
}

#[test]
fn register_negative_and_null_and_count_rules() {
    let bm = fresh_handle();
    let _src = chain(bm, &[0; 8]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    let one = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    assert_eq!(gn_mem_mapped_register(bm, &one, -1), GN_MEM_ILLEGAL_ARG);
    assert_eq!(
        gn_mem_mapped_register(bm, std::ptr::null(), 1),
        GN_MEM_ILLEGAL_ARG
    );
    // count == 0 with a NULL array is the legal empty push (clears the block
    // like attach/reload would).
    assert_eq!(gn_mem_mapped_register(bm, std::ptr::null(), 0), GN_OK);
    // Bad handle outranks everything.
    assert_eq!(
        gn_mem_mapped_register(0xDEAD_BEEF, &one, 1),
        GN_MEM_BAD_HANDLE
    );
}

#[test]
fn register_is_idempotent_replace_same_record() {
    // Re-registering the same record is a no-op success; registering a
    // different scheme for the same (block, sub) replaces it.
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let m = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK); // idempotent
                                                          // Replace with 1:2: resolve(2) now goes to source offset 4.
    let mut m2 = mapped_sub(11, KIND_BYTE_MAPPED, (1 << 7) | 2);
    m2.sub_length = 8;
    m2.source_base = 0x1000;
    assert_eq!(gn_mem_mapped_register(bm, &m2, 1), GN_OK);
    let (mut addr, mut space) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 2, &mut addr, &mut space),
        GN_OK
    );
    assert_eq!(addr, 0x1000 + 4);
}

#[test]
fn unregistered_block_is_unsupported_minus20_not_notinblock() {
    // -20 is the mapped-capability-missing code; -12 stays the old path's
    // "this entry never serves mapped" (design §2.6/§3.2 note). Unregistered
    // mapped reads through the new ABI are -20.
    let bm = fresh_handle();
    let _src = chain(bm, &[0; 8]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    let mut dst = Dst([0x11u8; 4]);
    assert_eq!(
        gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), 4),
        GN_MEM_MAPPED_UNSUPPORTED as i64
    );
    assert_eq!(GN_MEM_MAPPED_UNSUPPORTED, -20);
    assert_eq!(dst.0, [0x11; 4]);
    let (mut addr, mut space) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, &mut addr, &mut space),
        GN_MEM_MAPPED_UNSUPPORTED
    );
}

// ---------------------------------------------------------------------------
// Same-generation clearing: put_image (attach) / detach
// ---------------------------------------------------------------------------

#[test]
fn attach_and_detach_clear_the_mapped_registration() {
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    m.sub_length = 8;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    let (mut addr, mut space) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, &mut addr, &mut space),
        GN_OK
    );
    // Re-attach (put_image) replaces the image; the old registration dies.
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    let (mut addr2, mut space2) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, &mut addr2, &mut space2),
        GN_MEM_MAPPED_UNSUPPORTED,
        "put_image must clear the mapped registration"
    );
    // Register again, then detach: same clearing, and a detach on a
    // never-attached id stays a success (idempotent) with state cleared.
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    assert_eq!(unsafe { gn_mem_detach(bm, 11) }, GN_OK);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, &mut addr2, &mut space2),
        GN_MEM_MAPPED_UNSUPPORTED
    );
}

// ---------------------------------------------------------------------------
// Argument edges on get/put/resolve/unmap
// ---------------------------------------------------------------------------

#[test]
fn mapped_get_argument_edges() {
    let bm = fresh_handle();
    let src = chain(bm, &[0; 64]);
    attach(bm, 10, &[sub(KIND_BUFFER, src, 64, 0)]);
    attach(bm, 11, &[sub(KIND_BYTE_MAPPED, -1, 8, 0)]);
    push_index(
        bm,
        &mut [desc(10, 0, 0x1000, 64, 0x2), desc(11, 0, 0x2000, 8, 0x3)],
    );
    let mut m = mapped_sub(11, KIND_BYTE_MAPPED, 0);
    m.sub_length = 8;
    assert_eq!(gn_mem_mapped_register(bm, &m, 1), GN_OK);
    // Bad handle outranks illegal args.
    let mut dst = Dst([0u8; 4]);
    assert_eq!(
        gn_mem_mapped_get(u64::MAX, 11, 0, dst.0.as_mut_ptr(), 4),
        GN_MEM_BAD_HANDLE as i64
    );
    // Negative offset / length.
    assert_eq!(
        gn_mem_mapped_get(bm, 11, -1, dst.0.as_mut_ptr(), 4),
        GN_MEM_ILLEGAL_ARG as i64
    );
    assert_eq!(
        gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), -1),
        GN_MEM_ILLEGAL_ARG as i64
    );
    // Null dst with len > 0.
    assert_eq!(
        gn_mem_mapped_get(bm, 11, 0, std::ptr::null_mut(), 4),
        GN_MEM_ILLEGAL_ARG as i64
    );
    // Null dst with len == 0 is a legal no-op (0 bytes served).
    assert_eq!(gn_mem_mapped_get(bm, 11, 0, std::ptr::null_mut(), 0), 0);
    // len == 0 with a live dst also serves 0.
    assert_eq!(gn_mem_mapped_get(bm, 11, 0, dst.0.as_mut_ptr(), 0), 0);
    // resolve/unmap null outs.
    let (mut addr, mut space) = (i64::MIN, u32::MAX);
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, std::ptr::null_mut(), &mut space),
        GN_MEM_ILLEGAL_ARG
    );
    assert_eq!(
        gn_mem_mapped_resolve(bm, 11, 0, &mut addr, std::ptr::null_mut()),
        GN_MEM_ILLEGAL_ARG
    );
    let mut out: i64 = 0;
    assert_eq!(
        gn_mem_mapped_unmap(bm, 11, 0, 0, std::ptr::null_mut()),
        GN_MEM_ILLEGAL_ARG
    );
    let _ = &mut out;
    // scheme_encode with null out.
    assert_eq!(
        gn_mem_mapped_scheme_encode(1, 2, std::ptr::null_mut()),
        GN_MEM_ILLEGAL_ARG
    );
}
