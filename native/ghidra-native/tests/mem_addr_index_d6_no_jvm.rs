//! T1 LS-1 D6: focused no-JVM evidence for the U2 parking-lot items.
//!
//! This suite exercises only the committed ABI (`GnMemBlockDesc` / `GnMemAddrBlock` /
//! `GnMemAddrRange`, `gn_mem_set_addr_index`, `gn_mem_find_block`,
//! `gn_mem_addr_set_ranges`, `gn_mem_addr_index_generation`). It neither adds
//! exports nor changes kernel semantics. Each test documents which §7 item it
//! closes; items that need a new ABI are deliberately not faked here.

use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::mem_addr_index::{
    gn_mem_addr_index_generation, gn_mem_addr_set_ranges, gn_mem_find_block,
    gn_mem_invalidate_cache, gn_mem_set_addr_index, GnMemAddrBlock, GnMemAddrRange, GnMemBlockDesc,
};

const GN_OK: i32 = 0;
const GN_MEM_ILLEGAL_ARG: i32 = -2;
/// bit2 carries the caller's signed-space fact; bit0=mapped, bit1=initialized.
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

/// §7(1): signed space with negative offsets, including crossing zero and a
/// coalesced end-based interval. The view must carry the whole signed range,
/// not only the non-negative tail.
#[test]
fn d6_signed_negative_offsets_cross_zero_and_coalesce() {
    let bm = fresh_handle();
    let mut blocks = [
        desc(1, 7, -0x100, 0x100, 1, FLAG_SIGNED),
        desc(2, 7, 0, 0x100, 1, FLAG_SIGNED),
        desc(3, 7, 0x100, 0x200, 1, FLAG_SIGNED),
    ];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);

    let first = find(bm, 7, -0x100);
    assert_eq!((first.found, first.block_id, first.block_offset), (1, 1, 0));
    assert_eq!(first.signed_space, 1);
    let neg = find(bm, 7, -1);
    assert_eq!((neg.block_id, neg.block_offset), (1, 0xff));
    let zero = find(bm, 7, 0);
    assert_eq!((zero.block_id, zero.block_offset), (2, 0));
    let last = find(bm, 7, 0x2ff);
    assert_eq!((last.block_id, last.block_offset), (3, 0x1ff));
    assert_eq!(find(bm, 7, -0x101).found, 0);
    assert_eq!(find(bm, 7, 0x300).found, 0);

    let (rc, out, total, written) = ranges(bm, 2);
    assert_eq!((rc, total, written), (GN_OK, 1, 1));
    assert_eq!(out[0].space_id, 7);
    assert_eq!((out[0].lo, out[0].hi), (-0x100, 0x2ff));
    assert_eq!(out[0].block_count, 3);
}

/// §7(1): exact i64 extremes in a signed space. `base + len - 1 == i64::MAX`
/// is legal; one more byte is rejected atomically (the old index survives).
#[test]
fn d6_signed_extremes_end_at_i64_max() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 9, i64::MIN, 0x10, 1, FLAG_SIGNED)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let min_hit = find(bm, 9, i64::MIN);
    assert_eq!((min_hit.found, min_hit.block_offset), (1, 0));
    assert_eq!(find(bm, 9, i64::MIN + 0xf).block_offset, 0xf);
    assert_eq!(find(bm, 9, i64::MIN + 0x10).found, 0);

    let mut exact = [desc(2, 9, i64::MAX - 0x10, 0x11, 1, FLAG_SIGNED)];
    assert_eq!(set_index(bm, &mut exact), GN_OK);
    let top = find(bm, 9, i64::MAX);
    assert_eq!((top.found, top.block_id, top.block_offset), (1, 2, 0x10));

    let mut overflow = [desc(3, 9, i64::MAX - 1, 3, 1, FLAG_SIGNED)];
    assert_eq!(set_index(bm, &mut overflow), GN_MEM_ILLEGAL_ARG);
    let still = find(bm, 9, i64::MAX);
    assert_eq!((still.block_id, still.block_offset), (2, 0x10));
}

/// §7(1): 64-bit unsigned near-top block. The end-based rule makes
/// `base(u64::MAX-7) + 8 - 1 == u64::MAX` legal; reaching 0 must not wrap.
#[test]
fn d6_unsigned_end_at_u64_max_does_not_wrap_to_zero() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, -8i64, 8, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let top = find(bm, 1, -1);
    assert_eq!((top.found, top.signed_space, top.block_offset), (1, 0, 7));
    assert_eq!(find(bm, 1, -8).block_offset, 0);
    assert_eq!(find(bm, 1, 0).found, 0);

    let mut exact = [desc(2, 1, -1i64, 1, 1, 0)];
    assert_eq!(set_index(bm, &mut exact), GN_OK);
    assert_eq!(find(bm, 1, -1).block_id, 2);

    let mut overflow = [desc(3, 1, -1i64, 2, 1, 0)];
    assert_eq!(set_index(bm, &mut overflow), GN_MEM_ILLEGAL_ARG);
    assert_eq!(find(bm, 1, -1).block_id, 2);
}

/// §7(1): unsigned spaces order by the u64 bit pattern, so a near-top block
/// sorts after a low block even though its i64 bits are negative.
#[test]
fn d6_unsigned_space_uses_unsigned_block_order() {
    let bm = fresh_handle();
    let mut good = [desc(1, 1, 0x100, 0x10, 1, 0), desc(2, 1, -8i64, 8, 1, 0)];
    assert_eq!(set_index(bm, &mut good), GN_OK);
    assert_eq!(find(bm, 1, -1).block_id, 2);
    assert_eq!(find(bm, 1, 0x100).block_id, 1);
    let (rc, out, total, written) = ranges(bm, 3);
    assert_eq!((rc, total, written), (GN_OK, 2, 2));
    assert_eq!(
        (out[0].lo, out[0].hi, out[0].block_count),
        (0x100, 0x10f, 1)
    );
    assert_eq!(
        (out[1].lo, out[1].hi, out[1].block_count),
        (-8i64, -1i64, 1)
    );

    let mut bad = [desc(2, 1, -8i64, 8, 1, 0), desc(1, 1, 0x100, 0x10, 1, 0)];
    assert_eq!(set_index(bm, &mut bad), GN_MEM_ILLEGAL_ARG);
    assert_eq!(
        find(bm, 1, -1).block_id,
        2,
        "rejected push left the index intact"
    );
}

/// §7(2): overlay spaces are modelled as distinct space ids that may repeat
/// the same base offset as a normal space; lookup and the addrSet view keep
/// them independent. This is the observable surface the U2 ABI exposes for
/// overlays; no overlay-specific flag or export is invented here.
#[test]
fn d6_overlay_like_space_ids_are_independent() {
    let bm = fresh_handle();
    let overlay_space = 0x8000_0000u32;
    let mut blocks = [
        desc(1, 1, 0x1000, 0x100, 1, 0),
        desc(2, overlay_space, 0x1000, 0x100, 1, 0),
    ];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);

    let normal = find(bm, 1, 0x1010);
    let overlay = find(bm, overlay_space, 0x1010);
    assert_eq!((normal.found, normal.block_id, normal.space_id), (1, 1, 1));
    assert_eq!(
        (overlay.found, overlay.block_id, overlay.space_id),
        (1, 2, overlay_space)
    );
    assert_eq!(find(bm, overlay_space + 1, 0x1010).found, 0);

    let (rc, out, total, written) = ranges(bm, 2);
    assert_eq!((rc, total, written), (GN_OK, 2, 2));
    assert_eq!(out[0].space_id, 1);
    assert_eq!((out[0].lo, out[0].hi), (0x1000, 0x10ff));
    assert_eq!(out[1].space_id, overlay_space);
    assert_eq!((out[1].lo, out[1].hi), (0x1000, 0x10ff));
}

/// §7(2): the shell sorts space ids with `Integer.compareUnsigned`; the kernel
/// must agree. Reversing a high-bit and a low space id is rejected atomically.
#[test]
fn d6_space_ids_order_unsigned() {
    let bm = fresh_handle();
    let high = 0x8000_0001u32;
    let mut good = [desc(1, 1, 0, 0x10, 1, 0), desc(2, high, 0, 0x10, 1, 0)];
    assert_eq!(set_index(bm, &mut good), GN_OK);
    assert_eq!(find(bm, high, 0).block_id, 2);
    let (_, out, total, _) = ranges(bm, 2);
    assert_eq!((total, out[0].space_id, out[1].space_id), (2, 1, high));

    let mut bad = [desc(2, high, 0, 0x10, 1, 0), desc(1, 1, 0, 0x10, 1, 0)];
    assert_eq!(set_index(bm, &mut bad), GN_MEM_ILLEGAL_ARG);
    assert_eq!(find(bm, high, 0).block_id, 2);
}

/// §7(1)+(2): signedness is a per-descriptor fact, not a global index mode;
/// the same negative i64 offset can be inside one space and outside another.
#[test]
fn d6_mixed_signed_and_unsigned_spaces_in_one_index() {
    let bm = fresh_handle();
    let mut blocks = [
        desc(2, 1, -8i64, 8, 1, 0),
        desc(1, 5, -0x100, 0x80, 1, FLAG_SIGNED),
    ];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);

    let signed = find(bm, 5, -0x81);
    assert_eq!(
        (signed.found, signed.block_id, signed.signed_space),
        (1, 1, 1)
    );
    assert_eq!(signed.block_offset, 0x7f);
    assert_eq!(
        find(bm, 5, -0x80).found,
        0,
        "-0x80 is past the signed block end"
    );
    let unsigned = find(bm, 1, -1);
    assert_eq!(
        (unsigned.found, unsigned.block_id, unsigned.signed_space),
        (1, 2, 0)
    );
    assert_eq!(unsigned.block_offset, 7);

    let (rc, out, total, written) = ranges(bm, 2);
    assert_eq!((rc, total, written), (GN_OK, 2, 2));
    assert_eq!((out[0].space_id, out[0].lo, out[0].hi), (1, -8, -1));
    assert_eq!((out[1].space_id, out[1].lo, out[1].hi), (5, -0x100, -0x81));
}

/// §7(3): the ABI exposes the addrSet as *values* (range snapshots) plus a
/// generation counter, never as an object identity. This test pins the
/// shell-observable consequence: a repush or invalidation changes both the
/// generation and freshly fetched ranges, while a snapshot already read by
/// the caller stays byte-for-byte stable. Java adapter-object identity remains
/// outside this boundary and is covered by the Java shell test.
#[test]
fn d6_addr_set_view_snapshot_and_generation_semantics() {
    let bm = fresh_handle();
    let mut blocks = [desc(1, 1, 0, 0x10, 1, 0), desc(2, 1, 0x100, 0x10, 1, 0)];
    assert_eq!(set_index(bm, &mut blocks), GN_OK);
    let g1 = generation(bm);
    let (_, snapshot, total, _) = ranges(bm, 4);
    assert_eq!(total, 2);
    assert_eq!(
        (
            snapshot[0].lo,
            snapshot[0].hi,
            snapshot[1].lo,
            snapshot[1].hi
        ),
        (0, 0xf, 0x100, 0x10f)
    );

    let mut changed = [desc(3, 1, 0x200, 0x10, 1, 0)];
    assert_eq!(set_index(bm, &mut changed), GN_OK);
    let g2 = generation(bm);
    assert!(g2 > g1);
    let (_, fresh, total, _) = ranges(bm, 4);
    assert_eq!(total, 1);
    assert_eq!((fresh[0].lo, fresh[0].hi), (0x200, 0x20f));
    assert_eq!(
        (
            snapshot[0].lo,
            snapshot[0].hi,
            snapshot[1].lo,
            snapshot[1].hi
        ),
        (0, 0xf, 0x100, 0x10f),
        "old snapshot must not mutate"
    );

    assert_eq!(gn_mem_invalidate_cache(bm, 0), GN_OK);
    let g3 = generation(bm);
    assert!(g3 > g2);
    let (_, _, total, _) = ranges(bm, 0);
    assert_eq!(total, 0);
    assert_eq!(find(bm, 1, 0x200).found, 0);
    assert_eq!(
        (snapshot[0].lo, snapshot[0].hi),
        (0, 0xf),
        "snapshot survives invalidation"
    );
}
