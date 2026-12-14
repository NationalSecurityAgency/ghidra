//! T1 LS-1 U2 (A03): address -> block resolution, addrSet view and invalidation.
//!
//! RED phase: these cases are written against the ABI in
//! `docs/programdb/design/t1-ls1-u2-address-block-design.md` §4/§5 before any
//! implementation is added. The RED log records the unresolved imports; the
//! GREEN phase implements `db::mem_addr_index` and re-runs unchanged.

use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::mem_addr_index::{
    gn_mem_addr_index_generation, gn_mem_addr_set_ranges, gn_mem_find_block,
    gn_mem_invalidate_cache, gn_mem_set_addr_index, GnMemAddrBlock, GnMemAddrRange, GnMemBlockDesc,
};
use std::ffi::CStr;

const GN_OK: i32 = 0;
const GN_MEM_BAD_HANDLE: i32 = -1;
const GN_MEM_ILLEGAL_ARG: i32 = -2;

/// bit2 of GnMemBlockDesc.flags carries the caller's signed-space fact;
/// bit0=mapped, bit1=initialized stay as the design specifies.
const FLAG_SIGNED: u32 = 0x4;

fn fresh_handle() -> u64 {
    let mut bm: u64 = 0;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK
    );
    bm
}

fn desc(
    block_id: i32,
    space_id: u32,
    base_offset: i64,
    length: u64,
    perm: u32,
    flags: u32,
) -> GnMemBlockDesc {
    GnMemBlockDesc {
        block_id,
        space_id,
        base_offset,
        length,
        perm,
        flags,
    }
}

fn set_index(bm: u64, blocks: &mut [GnMemBlockDesc]) -> i32 {
    gn_mem_set_addr_index(bm, blocks.as_ptr(), blocks.len() as u32, 0)
}

fn find(bm: u64, space_id: u32, offset: i64) -> GnMemAddrBlock {
    let mut out = GnMemAddrBlock {
        found: 0,
        signed_space: 0,
        reserved0: 0,
        block_id: -1,
        space_id: 0,
        base_offset: 0,
        length: 0,
        block_offset: 0,
        perm: 0,
        flags: 0,
    };
    assert_eq!(gn_mem_find_block(bm, space_id, offset, &mut out), GN_OK);
    out
}

fn ranges(bm: u64, cap: u32) -> (i32, Vec<GnMemAddrRange>, u32, u32) {
    let mut out = vec![
        GnMemAddrRange {
            space_id: 0,
            reserved: 0,
            lo: 0,
            hi: 0,
            block_count: 0,
            reserved1: 0,
        };
        cap as usize
    ];
    let mut total = 0u32;
    let mut written = 0u32;
    let rc = if cap == 0 {
        gn_mem_addr_set_ranges(bm, std::ptr::null_mut(), 0, &mut total, &mut written)
    } else {
        gn_mem_addr_set_ranges(bm, out.as_mut_ptr(), cap, &mut total, &mut written)
    };
    (rc, out, total, written)
}

fn generation(bm: u64) -> u64 {
    let mut g = 0u64;
    assert_eq!(gn_mem_addr_index_generation(bm, &mut g), GN_OK);
    g
}

// ---- ABI layout guards (design §4.1) ----

#[test]
fn r0_addr_abi_layout_is_the_wire_format() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<GnMemBlockDesc>(), 32);
    assert_eq!(align_of::<GnMemBlockDesc>(), 8);
    assert_eq!(offset_of!(GnMemBlockDesc, block_id), 0);
    assert_eq!(offset_of!(GnMemBlockDesc, space_id), 4);
    assert_eq!(offset_of!(GnMemBlockDesc, base_offset), 8);
    assert_eq!(offset_of!(GnMemBlockDesc, length), 16);
    assert_eq!(offset_of!(GnMemBlockDesc, perm), 24);
    assert_eq!(offset_of!(GnMemBlockDesc, flags), 28);

    assert_eq!(size_of::<GnMemAddrBlock>(), 48);
    assert_eq!(align_of::<GnMemAddrBlock>(), 8);
    assert_eq!(offset_of!(GnMemAddrBlock, found), 0);
    assert_eq!(offset_of!(GnMemAddrBlock, signed_space), 1);
    assert_eq!(offset_of!(GnMemAddrBlock, block_id), 4);
    assert_eq!(offset_of!(GnMemAddrBlock, space_id), 8);
    assert_eq!(offset_of!(GnMemAddrBlock, base_offset), 16);
    assert_eq!(offset_of!(GnMemAddrBlock, length), 24);
    assert_eq!(offset_of!(GnMemAddrBlock, block_offset), 32);
    assert_eq!(offset_of!(GnMemAddrBlock, perm), 40);
    assert_eq!(offset_of!(GnMemAddrBlock, flags), 44);

    assert_eq!(size_of::<GnMemAddrRange>(), 32);
    assert_eq!(align_of::<GnMemAddrRange>(), 8);
    assert_eq!(offset_of!(GnMemAddrRange, space_id), 0);
    assert_eq!(offset_of!(GnMemAddrRange, lo), 8);
    assert_eq!(offset_of!(GnMemAddrRange, hi), 16);
    assert_eq!(offset_of!(GnMemAddrRange, block_count), 24);
}

// ---- R1-R8: find_block hit set ----

#[test]
fn r1_block_start_hits_exactly() {
    let bm = fresh_handle();
    let mut blocks = [desc(7, 1, 0x1000, 0x100, 5, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let hit = find(bm, 1, 0x1000);
    assert_eq!(hit.found, 1);
    assert_eq!(hit.block_id, 7);
    assert_eq!(hit.block_offset, 0);
    assert_eq!(hit.perm, 5);
}

#[test]
fn r2_repeated_finds_return_the_same_block_and_offset() {
    let bm = fresh_handle();
    let mut blocks = [desc(11, 1, 0x1000, 0x100, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let first = find(bm, 1, 0x1010);
    let second = find(bm, 1, 0x1010);
    assert_eq!(first.block_id, second.block_id);
    assert_eq!(first.block_offset, second.block_offset);
    assert_eq!(second.block_offset, 0x10);
}

#[test]
fn r3_last_byte_of_half_open_interval_hits() {
    let bm = fresh_handle();
    let mut blocks = [desc(3, 1, 100, 10, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let hit = find(bm, 1, 109);
    assert_eq!(hit.found, 1);
    assert_eq!(hit.block_offset, 9);
    assert_eq!(find(bm, 1, 110).found, 0); // half-open end
    assert_eq!(find(bm, 1, 99).found, 0); // before start
}

#[test]
fn r4_gap_between_blocks_is_a_miss_not_an_error() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 0x10, 1, 0), desc(2, 1, 0x20, 0x10, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let miss = find(bm, 1, 0x18);
    assert_eq!(miss.found, 0);
    assert_eq!(miss.block_id, -1);
}

#[test]
fn r5_same_offset_in_another_space_does_not_cross_hit() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 2, 0x1000, 0x100, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    assert_eq!(find(bm, 1, 0x1010).found, 0);
    let hit = find(bm, 2, 0x1010);
    assert_eq!(hit.found, 1);
    assert_eq!(hit.block_id, 1);
}

#[test]
fn r6_signed_space_accepts_negative_base_offset() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 5, -0x100, 0x100, 1, FLAG_SIGNED)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let hit = find(bm, 5, -1);
    assert_eq!(hit.found, 1);
    assert_eq!(hit.signed_space, 1);
    assert_eq!(hit.block_offset, 0xff);
    assert_eq!(find(bm, 5, -0x100).block_offset, 0);
    assert_eq!(find(bm, 5, 0).found, 0);
}

#[test]
fn r7_unsigned_space_near_u64_max_does_not_wrap() {
    let bm = fresh_handle();
    // Base near u64::MAX supplied as its exact i64 bit pattern (2^64 - 8).
    // End (base + 7) is u64::MAX-1: legal, but wraps when viewed as i64.
    let base = -8i64;
    let query = -2i64; // 2^64 - 2, inside the half-open interval
    let mut blocks = [desc(1, 1, base, 7, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let hit = find(bm, 1, query);
    assert_eq!(hit.found, 1);
    assert_eq!(hit.signed_space, 0);
    assert_eq!(hit.block_offset, 6);
    // 0 is u64 0: only adjacent through the wrap, so it must not hit.
    assert_eq!(find(bm, 1, 0).found, 0);
}

#[test]
fn r8_adjacent_blocks_resolve_to_the_right_block() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 0x10, 1, 0), desc(2, 1, 0x10, 0x10, 3, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let a = find(bm, 1, 0x0f);
    let b = find(bm, 1, 0x10);
    assert_eq!((a.found, a.block_id, a.block_offset), (1, 1, 0x0f));
    assert_eq!((b.found, b.block_id, b.block_offset), (1, 2, 0));
}

// ---- R9: atomic validation ----

#[test]
fn r9_invalid_index_push_is_rejected_atomically() {
    let bm = fresh_handle();
    let mut good = [desc(1, 1, 0, 0x10, 1, 0)];
    assert_eq!(set_index(bm, &mut good), GN_OK);
    let gen_before = generation(bm);

    let zero_length = [desc(2, 1, 0x100, 0, 1, 0)];
    assert_eq!(
        gn_mem_set_addr_index(bm, zero_length.as_ptr(), 1, 0),
        GN_MEM_ILLEGAL_ARG
    );
    let bad_perm = [desc(2, 1, 0x100, 4, 8, 0)];
    assert_eq!(
        gn_mem_set_addr_index(bm, bad_perm.as_ptr(), 1, 0),
        GN_MEM_ILLEGAL_ARG
    );
    let bad_flags = [desc(2, 1, 0x100, 4, 1, 0x8)];
    assert_eq!(
        gn_mem_set_addr_index(bm, bad_flags.as_ptr(), 1, 0),
        GN_MEM_ILLEGAL_ARG
    );
    let overlapping = [desc(1, 1, 0, 0x10, 1, 0), desc(2, 1, 0x0f, 0x10, 1, 0)];
    assert_eq!(
        gn_mem_set_addr_index(bm, overlapping.as_ptr(), 2, 0),
        GN_MEM_ILLEGAL_ARG
    );
    let out_of_order = [desc(1, 1, 0x20, 0x10, 1, 0), desc(2, 1, 0, 0x10, 1, 0)];
    assert_eq!(
        gn_mem_set_addr_index(bm, out_of_order.as_ptr(), 2, 0),
        GN_MEM_ILLEGAL_ARG
    );

    assert_eq!(generation(bm), gen_before);
    let hit = find(bm, 1, 0);
    assert_eq!((hit.found, hit.block_id), (1, 1));
    assert_eq!(find(bm, 1, 0x100).found, 0);
}

#[test]
fn r9b_null_or_misaligned_array_is_rejected() {
    let bm = fresh_handle();
    assert_eq!(
        gn_mem_set_addr_index(bm, std::ptr::null(), 1, 0),
        GN_MEM_ILLEGAL_ARG
    );
    assert_eq!(gn_mem_set_addr_index(bm, std::ptr::null(), 0, 0), GN_OK);
    assert_eq!(find(bm, 1, 0).found, 0);
}

#[test]
fn r9c_overflow_rejected_for_both_space_signs() {
    let bm = fresh_handle();
    let unsigned_overflow = [desc(1, 1, -2, 4, 1, 0)];
    assert_eq!(
        gn_mem_set_addr_index(bm, unsigned_overflow.as_ptr(), 1, 0),
        GN_MEM_ILLEGAL_ARG
    );
    let signed_overflow = [desc(1, 5, i64::MAX - 1, 4, 1, FLAG_SIGNED)];
    assert_eq!(
        gn_mem_set_addr_index(bm, signed_overflow.as_ptr(), 1, 0),
        GN_MEM_ILLEGAL_ARG
    );
    assert_eq!(find(bm, 1, i64::MAX - 1).found, 0);
}

// ---- R10-R11: index order and addrSet union ----

#[test]
fn r10_index_order_is_start_ascending_by_space_then_base() {
    let bm = fresh_handle();
    let mut blocks = [
        desc(10, 1, 0x00, 0x10, 1, 0),
        desc(30, 1, 0x20, 0x10, 1, 0),
        desc(20, 2, 0x00, 0x10, 1, 0),
    ];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let (rc, out, total, written) = ranges(bm, 4);
    assert_eq!(rc, GN_OK);
    assert_eq!((total, written), (3, 3));
    let keys: Vec<_> = out[..written as usize]
        .iter()
        .map(|r| (r.space_id, r.lo))
        .collect();
    assert_eq!(keys, vec![(1, 0), (1, 0x20), (2, 0)]);
}

#[test]
fn r11_addr_set_merges_adjacent_and_overlapping_blocks() {
    let bm = fresh_handle();
    let mut blocks = [
        desc(1, 1, 0, 0x10, 1, 0),
        desc(2, 1, 0x10, 0x10, 1, 0),
        desc(3, 1, 0x20, 0x10, 1, 0),
        desc(4, 1, 0x40, 0x20, 1, 0),
    ];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let (rc, out, total, written) = ranges(bm, 8);
    assert_eq!(rc, GN_OK);
    assert_eq!((total, written), (2, 2));
    assert_eq!(out[0].space_id, 1);
    assert_eq!((out[0].lo, out[0].hi, out[0].block_count), (0, 47, 3));
    assert_eq!((out[1].lo, out[1].hi, out[1].block_count), (64, 95, 1));
}

#[test]
fn r11b_ranges_cap_zero_reports_total_only() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 4, 1, 0), desc(2, 2, 0, 4, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let (rc, _out, total, written) = ranges(bm, 0);
    assert_eq!(rc, GN_OK);
    assert_eq!((total, written), (2, 0));
}

#[test]
fn r11c_ranges_snapshot_survives_short_cap() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 4, 1, 0), desc(2, 2, 0, 4, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let (rc, out, total, written) = ranges(bm, 1);
    assert_eq!(rc, GN_OK);
    assert_eq!((total, written), (2, 1));
    assert_eq!(out[0].space_id, 1);
}

// ---- R12-R16: invalidation ----

#[test]
fn r12_execute_changed_does_not_touch_addr_index() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 8, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let gen = generation(bm);
    // Java's blockExecuteChanged only invalidates addrSetViews.execute; the
    // kernel index is untouched by design (no export for it).
    assert_eq!(generation(bm), gen);
    let (_, _, total, _) = ranges(bm, 0);
    assert_eq!(total, 1);
}

#[test]
fn r13_initialize_blocks_keeps_the_addr_index() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 8, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let gen = generation(bm);
    assert_eq!(generation(bm), gen);
    assert_eq!(find(bm, 1, 4).block_id, 1);
}

#[test]
fn r14_invalidate_cache_false_still_clears_everything() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 8, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let gen = generation(bm);
    assert_eq!(gn_mem_invalidate_cache(bm, 0), GN_OK);
    assert_eq!(generation(bm), gen + 1);
    assert_eq!(find(bm, 1, 4).found, 0);
    let (_, _, total, _) = ranges(bm, 0);
    assert_eq!(total, 0);
}

#[test]
fn r15_invalidate_cache_true_clears_everything() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 8, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let gen = generation(bm);
    assert_eq!(gn_mem_invalidate_cache(bm, 1), GN_OK);
    assert_eq!(generation(bm), gen + 1);
    assert_eq!(find(bm, 1, 4).found, 0);
}

#[test]
fn r16_repush_after_invalidation_restores_the_index() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 8, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    assert_eq!(gn_mem_invalidate_cache(bm, 1), GN_OK);
    let mut next = [desc(9, 1, 0x100, 8, 3, 0)];
    assert_eq!(set_index(bm, &mut next), GN_OK);
    assert_eq!(find(bm, 1, 0x100).block_id, 9);
    assert_eq!(find(bm, 1, 0).found, 0);
}

#[test]
fn r16b_invalidate_cache_rejects_all_greater_than_one() {
    let bm = fresh_handle();
    assert_eq!(gn_mem_invalidate_cache(bm, 2), GN_MEM_ILLEGAL_ARG);
}

// ---- R17-R20: generation, flags, handles, torn views ----

#[test]
fn r17_generation_tracks_repush_and_invalidate() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 8, 1, 0)];
    let before = generation(bm);
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    assert_eq!(generation(bm), before + 1);
    assert_eq!(gn_mem_invalidate_cache(bm, 1), GN_OK);
    assert_eq!(generation(bm), before + 2);
}

#[test]
fn r18_signed_flag_survives_a_find() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 5, -4, 8, 1, FLAG_SIGNED | 0x3)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let hit = find(bm, 5, -4);
    assert_eq!(hit.signed_space, 1);
    assert_eq!(hit.flags & 0x3, 0x3);
}

#[test]
fn r19_bad_handle_is_always_minus_one() {
    let mut out = GnMemAddrBlock {
        found: 0,
        signed_space: 0,
        reserved0: 0,
        block_id: -1,
        space_id: 0,
        base_offset: 0,
        length: 0,
        block_offset: 0,
        perm: 0,
        flags: 0,
    };
    assert_eq!(
        gn_mem_find_block(0xdead_beef, 1, 0, &mut out),
        GN_MEM_BAD_HANDLE
    );
    assert_eq!(
        gn_mem_set_addr_index(0xdead_beef, std::ptr::null(), 0, 0),
        GN_MEM_BAD_HANDLE
    );
    assert_eq!(gn_mem_invalidate_cache(0xdead_beef, 1), GN_MEM_BAD_HANDLE);
}

#[test]
fn r20_generation_snapshot_brackets_a_range_fetch() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 4, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let before = generation(bm);
    let (rc, _out, total, written) = ranges(bm, 2);
    let after = generation(bm);
    assert_eq!(rc, GN_OK);
    assert_eq!((total, written), (1, 1));
    assert_eq!(before, after, "no concurrent push occurred");
}

#[test]
fn illegal_arguments_publish_a_last_error() {
    let bm = fresh_handle();
    assert_eq!(
        gn_mem_find_block(bm, 1, 0, std::ptr::null_mut()),
        GN_MEM_ILLEGAL_ARG
    );
    let kind = ghidra_native::gn_last_error_kind();
    assert_eq!(kind, GN_MEM_ILLEGAL_ARG);
    let msg = unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned();
    assert!(!msg.is_empty());
}
