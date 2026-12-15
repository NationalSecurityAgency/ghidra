//! T1 LS-1 C2d (A1/A5 shared kernel prerequisite, DA187 D-1 scheme A):
//! `FileBytes`-live mirror — a `FileBytes` segment whose layer has already
//! been written (`isShadowSparse(layer) == false` on the Java side).
//!
//! Wire form (append-only, DA187 D-1): a new sub-block kind
//! `GN_MEM_KIND_FILE_BYTES_LIVE = 6` in the unchanged 32-byte `GnMemSub`.
//! `chain_id` still names the layer's *original* chain and `chain_base` is
//! still the offset inside that layer's chain, exactly like kind 4
//! (`GN_MEM_KIND_FILE_BYTES`); what changes is the authority: a kind-6 span
//! is answered by the layer's *layered* chain (located through the existing
//! `gn_mem_set_file_bytes_chains` record, keyed by the original chain id),
//! never by the original chain alone. A kind-6 span without a record is
//! refused `-12` on both paths — serving the original bytes for a written
//! layer would be a silent wrong answer, which is exactly the Java-side
//! reason `FileBytesSubMemoryBlock.getNativeSegments()` returns null today
//! and the shell tiles the span as `Unrouted` (kind 5, still refused).
//!
//! RED phase: against the pre-C2d kernel every kind-6 attach is refused as
//! an unknown kind, so each case below fails at its first attach. The GREEN
//! phase adds the kind and routes it through the U5 layered read/write pair
//! (`read_file_bytes_layer` / `put_layered`) without touching kind 4.
//!
//! The Java oracle this mirrors (`FileBytes.java:169-171`, `:241-244`,
//! `:331-370`): reads go through `layeredBuffers` (an allocated data node
//! from the layered chain, an unallocated one from the original), writes go
//! to `layeredBuffers` cut at `maxBufferSize = layeredBuffers[0].length()`
//! with each node prefilled from the original on first allocation. The
//! kernel cuts at data-node granularity instead of layer granularity; the
//! contract is byte equality, asserted here against an in-test model of the
//! modified layer bytes.

#![allow(unused_unsafe)]

use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_chained::{gn_chained_create, gn_chained_get, gn_chained_put};
use ghidra_native::db::ffi_mem::{
    gn_mem_attach, gn_mem_file_bytes_hits, gn_mem_get_bytes_at, gn_mem_get_into,
    gn_mem_has_file_bytes_chains, gn_mem_put_into, gn_mem_set_file_bytes_chains, GnCrossReadResult,
    GnMemFileBytesChain, GnMemSub,
};
use ghidra_native::db::mem_addr_index::{gn_mem_set_addr_index, GnMemBlockDesc};
use std::ffi::CStr;
use std::mem::{align_of, offset_of, size_of};

const GN_OK: i32 = 0;
const GN_MEM_BAD_HANDLE: i32 = -1;
const GN_MEM_ILLEGAL_ARG: i32 = -2;
const GN_MEM_NOT_IN_BLOCK: i32 = -12;

/// Persisted/wire sub-block kinds (`gn_mem_sub.kind`).
const BUFFER: u32 = 2;
const FILE_BYTES: u32 = 4;
const UNROUTED: u32 = 5;
/// C2d: a `FileBytes` segment whose layer has been written; the layered
/// chain (via its `gn_mem_set_file_bytes_chains` record) is the authority.
const FILE_BYTES_LIVE: u32 = 6;

/// `GnCrossReadResult.status` values.
const READ_OK: i32 = 0;
const READ_NOT_SERVED: i32 = 2;

/// `GnMemBlockDesc.flags` bit1.
const FLAG_INITIALIZED: u32 = 0x2;

/// One layer's length: above 1024 so the layered chains are indexed and
/// sparse (unallocated data nodes) until written.
const LAYER: i64 = 1200;

fn fresh_handle() -> u64 {
    let mut bm: u64 = 0;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK
    );
    bm
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

/// A byte pattern that makes every position distinguishable.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(13) ^ seed)
        .collect()
}

/// One ABI sub-block with an explicit `chain_base`.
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

/// One layered-chain record: layer, the two chains of that layer, layer length.
const fn record(
    layer: i32,
    original_chain_id: i32,
    layered_chain_id: i32,
    layer_size: i64,
) -> GnMemFileBytesChain {
    GnMemFileBytesChain {
        layer,
        original_chain_id,
        layered_chain_id,
        layer_size,
    }
}

fn attach(bm: u64, block_id: i32, subs: &[GnMemSub]) {
    assert_eq!(
        unsafe { gn_mem_attach(bm, block_id, subs.as_ptr(), subs.len() as i32) },
        GN_OK,
        "attach of block {} failed: {}",
        block_id,
        last_error()
    );
}

/// `gn_mem_set_file_bytes_chains` over a slice; the array is copied by the call.
fn set(bm: u64, block_id: i32, chains: &[GnMemFileBytesChain]) -> i32 {
    let count = i32::try_from(chains.len()).expect("test array too long");
    let pointer = if chains.is_empty() {
        std::ptr::null()
    } else {
        chains.as_ptr()
    };
    gn_mem_set_file_bytes_chains(bm, block_id, pointer, count)
}

/// Create a chain of `bytes.len()` bytes, fill it, and hand back its id.
/// That is an **original** chain: every data node is allocated.
fn chain(bm: u64, bytes: &[u8]) -> i32 {
    let mut id: i32 = -1;
    assert_eq!(
        gn_chained_create(bm, bytes.len() as i32, &mut id),
        GN_OK,
        "chained create failed: {}",
        last_error()
    );
    assert_eq!(
        gn_chained_put(bm, id, 0, bytes.as_ptr(), bytes.len() as i32),
        GN_OK,
        "chained put failed: {}",
        last_error()
    );
    id
}

/// Create a chain of `len` bytes and write nothing: above one buffer the
/// chain keeps its data nodes unallocated, which is the shape of a
/// **layered** chain that has not been written yet.
fn sparse(bm: u64, len: i64) -> i32 {
    let mut id: i32 = -1;
    assert_eq!(
        gn_chained_create(bm, len as i32, &mut id),
        GN_OK,
        "chained create failed: {}",
        last_error()
    );
    id
}

fn read_chain(bm: u64, id: i32, offset: i64, len: i64) -> Vec<u8> {
    let mut out = vec![0xAAu8; len as usize];
    assert_eq!(
        gn_chained_get(bm, id, offset as i32, out.as_mut_ptr(), len as i32),
        GN_OK,
        "chained get of {} failed: {}",
        id,
        last_error()
    );
    out
}

/// Read `len` bytes at `offset` of `block_id` through `gn_mem_get_into`,
/// asserting success. The destination rides in a `u64` word buffer so it is
/// 8-byte aligned whatever `len` is.
fn read_range(bm: u64, block_id: i32, offset: i64, len: i64) -> Vec<u8> {
    let words = vec![0u64; (len.max(1) as usize).div_ceil(8)];
    let out = words.as_ptr() as *mut u8;
    let read = unsafe { gn_mem_get_into(bm, block_id, offset, out, len) };
    assert_eq!(
        read,
        len,
        "read of {} byte(s) at block {} offset {}: {}",
        len,
        block_id,
        offset,
        last_error()
    );
    unsafe { std::slice::from_raw_parts(out, len as usize) }.to_vec()
}

fn hits(bm: u64) -> u64 {
    gn_mem_file_bytes_hits(bm)
}

/// Splice `bytes` into the model at `offset` — the Java `getModifiedBytes`
/// view of a layer after the same writes.
fn splice(model: &mut [u8], offset: usize, bytes: &[u8]) {
    model[offset..offset + bytes.len()].copy_from_slice(bytes);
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
        "the address index was refused: {}",
        last_error()
    );
}

/// Run one cross-block read into a fresh aligned buffer of `len` bytes.
fn read_at(bm: u64, space_id: u32, start: i64, len: u32) -> (i32, GnCrossReadResult, Vec<u8>) {
    let words = vec![0xAAu64; (len.max(1) as usize).div_ceil(8)];
    let out = words.as_ptr() as *mut u8;
    let mut result = GnCrossReadResult {
        count: -7,
        status: -7,
        reserved: [-7, -7],
        end_addr: -7,
    };
    let rc = unsafe { gn_mem_get_bytes_at(bm, space_id, start, out, len, &mut result) };
    let bytes = if len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(out, len as usize) }.to_vec()
    };
    (rc, result, bytes)
}

/// A 20-byte block over two layers: bytes 0..10 come from layer 0 at chain
/// offset 1100 (inside that layer's second data node), bytes 10..20 from
/// layer 1 at chain offset 50.
fn two_layer_image(kind: u32, original0: i32, original1: i32) -> Vec<GnMemSub> {
    vec![
        sub_at(kind, original0, 10, 0, 1100),
        sub_at(kind, original1, 10, 10, 50),
    ]
}

fn two_layer_setup(bm: u64, kind: u32) -> (Vec<u8>, Vec<u8>, i32, i32, i32, i32) {
    let original0 = pattern(LAYER as usize, 1);
    let original1 = pattern(LAYER as usize, 2);
    let original0_chain = chain(bm, &original0);
    let original1_chain = chain(bm, &original1);
    let layered0 = sparse(bm, LAYER);
    let layered1 = sparse(bm, LAYER);
    attach(
        bm,
        1,
        &two_layer_image(kind, original0_chain, original1_chain),
    );
    (
        original0,
        original1,
        original0_chain,
        original1_chain,
        layered0,
        layered1,
    )
}

fn push_two_layer_records(bm: u64, original0: i32, layered0: i32, original1: i32, layered1: i32) {
    let chains = [
        record(0, original0, layered0, LAYER),
        record(1, original1, layered1, LAYER),
    ];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());
}

// ---- R0: kind 6 is append-only; layouts and unknown kinds are unchanged ----

#[test]
fn c2d_r0_live_kind_keeps_gnmemsub_layout_and_unknown_kinds_stay_refused() {
    // The whole point of the kind-6 form: `GnMemSub` does not move.
    assert_eq!(size_of::<GnMemSub>(), 32);
    assert_eq!(align_of::<GnMemSub>(), 8);
    assert_eq!(offset_of!(GnMemSub, kind), 0);
    assert_eq!(offset_of!(GnMemSub, chain_id), 4);
    assert_eq!(offset_of!(GnMemSub, byte_len), 8);
    assert_eq!(offset_of!(GnMemSub, block_offset), 16);
    assert_eq!(offset_of!(GnMemSub, chain_base), 24);

    let bm = fresh_handle();
    let data = chain(bm, &pattern(16, 1));
    attach(bm, 1, &[sub_at(FILE_BYTES_LIVE, data, 16, 0, 0)]);

    // Kind 7 is still unknown and refused before anything is stored; a dead
    // handle still wins over the kind check.
    let unknown = [sub_at(7, data, 16, 0, 0)];
    assert_eq!(
        unsafe { gn_mem_attach(bm, 2, unknown.as_ptr(), 1) },
        GN_MEM_ILLEGAL_ARG,
        "kind 7 must stay refused: {}",
        last_error()
    );
    assert_eq!(
        unsafe { gn_mem_attach(u64::MAX, 2, unknown.as_ptr(), 1) },
        GN_MEM_BAD_HANDLE
    );
}

// ---- R1: write a live layer, read it back through every entrance ----

#[test]
fn c2d_write_then_read_back_two_live_layers() {
    let bm = fresh_handle();
    let (original0, original1, original0_chain, original1_chain, layered0, layered1) =
        two_layer_setup(bm, FILE_BYTES_LIVE);
    push_two_layer_records(bm, original0_chain, layered0, original1_chain, layered1);

    // The write lands in both layered chains (through the live spans).
    let written = pattern(20, 9);
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 0, written.as_ptr(), 20) },
        20,
        "{}",
        last_error()
    );
    assert_eq!(hits(bm), 0, "writes never count as file-bytes hits");

    // Block-relative read: the written bytes win on both layers; the rest of
    // each window is the prefilled/original byte at the same layer offset.
    let mut want = written.clone();
    assert_eq!(&read_range(bm, 1, 0, 20)[..], &want[..]);
    assert_eq!(hits(bm), 20);

    // Cross-block entrance (U3 loop) serves the same live spans.
    let mut blocks = [desc(1, 1, 0x10000, 20, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);
    let (rc, result, bytes) = read_at(bm, 1, 0x10000, 20);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(result.status, READ_OK);
    assert_eq!(result.count, 20);
    assert_eq!(&bytes[..], &want[..]);
    assert_eq!(hits(bm), 40, "each served live read counts once");

    // Direct chain state: layered node around the write is prefilled from
    // the original; both originals are byte-identical.
    let mut want0 = Vec::new();
    want0.extend_from_slice(&original0[1050..1100]);
    want0.extend_from_slice(&written[0..10]);
    want0.extend_from_slice(&original0[1110..1200]);
    assert_eq!(read_chain(bm, layered0, 1050, 150), want0);
    let mut want1 = Vec::new();
    want1.extend_from_slice(&original1[0..50]);
    want1.extend_from_slice(&written[10..20]);
    want1.extend_from_slice(&original1[60..1000]);
    assert_eq!(read_chain(bm, layered1, 0, 1000), want1);
    assert_eq!(read_chain(bm, original0_chain, 0, LAYER), original0);
    assert_eq!(read_chain(bm, original1_chain, 0, LAYER), original1);
    let _ = &mut want;
}

// ---- R2: a layer written before the image push reads back modified ----

#[test]
fn c2d_layer_written_before_image_push_reads_modified_bytes() {
    let bm = fresh_handle();
    // Phase 1: the layer is written while the image still describes it as
    // plain FileBytes (kind 4) — the state Java is in just before a write
    // makes `isShadowSparse` false.
    let (original0, original1, original0_chain, original1_chain, layered0, layered1) =
        two_layer_setup(bm, FILE_BYTES);
    push_two_layer_records(bm, original0_chain, layered0, original1_chain, layered1);
    let head = [0xD1u8, 0xD2, 0xD3, 0xD4];
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 0, head.as_ptr(), 4) },
        4,
        "{}",
        last_error()
    );

    // Phase 2: the shell re-pushes the image; the written layer now arrives
    // as kind 6. The re-attach drops the records (existing rule), and until
    // they are re-pushed the live spans refuse rather than read originals.
    attach(
        bm,
        1,
        &two_layer_image(FILE_BYTES_LIVE, original0_chain, original1_chain),
    );
    assert_eq!(
        gn_mem_has_file_bytes_chains(bm, 1),
        0,
        "records die with the image"
    );
    push_two_layer_records(bm, original0_chain, layered0, original1_chain, layered1);

    let mut want: Vec<u8> = Vec::new();
    want.extend_from_slice(&head);
    want.extend_from_slice(&original0[1104..1110]);
    want.extend_from_slice(&original1[50..60]);
    assert_eq!(
        read_range(bm, 1, 0, 20),
        want,
        "written bytes win; the untouched layer still reads its original"
    );

    // A further write through the live image (layer 1, block offset 15 =
    // layer offset 55) prefills its node and reads back modified.
    let tail = [0xEEu8, 0xEF];
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 15, tail.as_ptr(), 2) },
        2,
        "{}",
        last_error()
    );
    want[15] = 0xEE;
    want[16] = 0xEF;
    assert_eq!(read_range(bm, 1, 0, 20), want);
    assert_eq!(hits(bm), 40, "two 20-byte live reads, writes uncounted");
    assert_eq!(read_chain(bm, original0_chain, 0, LAYER), original0);
    assert_eq!(read_chain(bm, original1_chain, 0, LAYER), original1);
}

// ---- R3: rewrite-after-write at the maxBufferSize boundaries ----

#[test]
fn c2d_rewrite_after_write_at_layer_boundaries() {
    let bm = fresh_handle();
    let original = pattern(LAYER as usize, 21);
    let orig = chain(bm, &original);
    let layered = sparse(bm, LAYER);
    // One live segment covering the whole layer: block offset == layer offset.
    attach(bm, 1, &[sub_at(FILE_BYTES_LIVE, orig, LAYER, 0, 0)]);
    assert_eq!(
        set(bm, 1, &[record(0, orig, layered, LAYER)]),
        GN_OK,
        "{}",
        last_error()
    );

    let mut model = original.clone();
    let mut put_and_check = |offset: i64, payload: &[u8]| {
        let stored =
            unsafe { gn_mem_put_into(bm, 1, offset, payload.as_ptr(), payload.len() as i64) };
        let fits = (LAYER - offset).min(payload.len() as i64).max(0);
        assert_eq!(stored, fits, "put at {}: {}", offset, last_error());
        if fits > 0 {
            splice(&mut model, offset as usize, &payload[..fits as usize]);
        }
        assert_eq!(
            read_range(bm, 1, 0, LAYER),
            model,
            "whole-layer read after put at {}",
            offset
        );
    };

    // offset = 0 / 1 / last, len = 1 — the Java `putBytes` corner cases.
    put_and_check(0, &[0xA0]);
    put_and_check(1, &[0xA1]);
    put_and_check(LAYER - 1, &[0xA9]);
    // A write crossing the layered chain's data-node boundary (the write
    // runs from inside the first node into the second).
    put_and_check(1010, &pattern(20, 31));
    // len = maxBufferSize (the whole layer), then len = max + 1 clamped at
    // the block end, then len = max again on top of the clamped state.
    let full = pattern(LAYER as usize, 32);
    put_and_check(0, &full);
    assert_eq!(
        read_chain(bm, layered, 0, LAYER),
        full,
        "after a full-layer write every node is allocated and prefilled"
    );
    put_and_check(1, &pattern((LAYER + 1) as usize, 33));
    let full_again = pattern(LAYER as usize, 34);
    put_and_check(0, &full_again);
    assert_eq!(read_chain(bm, layered, 0, LAYER), full_again);
    assert_eq!(
        read_chain(bm, orig, 0, LAYER),
        original,
        "the original chain is never written"
    );
}

// ---- R4: rewrite-after-write across the layer seam ----

#[test]
fn c2d_cross_layer_write_after_write() {
    let bm = fresh_handle();
    let (original0, original1, original0_chain, original1_chain, layered0, layered1) =
        two_layer_setup(bm, FILE_BYTES_LIVE);
    push_two_layer_records(bm, original0_chain, layered0, original1_chain, layered1);

    let mut model0 = original0.clone();
    let mut model1 = original1.clone();
    let check = |model0: &[u8], model1: &[u8]| {
        let mut want: Vec<u8> = Vec::new();
        want.extend_from_slice(&model0[1100..1110]);
        want.extend_from_slice(&model1[50..60]);
        assert_eq!(read_range(bm, 1, 0, 20), want);
    };

    // Crosses the segment seam: last 2 bytes of layer 0's window, first 4 of
    // layer 1's window.
    let p = pattern(6, 41);
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 8, p.as_ptr(), 6) },
        6,
        "{}",
        last_error()
    );
    splice(&mut model0, 1108, &p[0..2]);
    splice(&mut model1, 50, &p[2..6]);
    check(&model0, &model1);

    // A second whole-block write over both layers, then the layered chains
    // directly: the written nodes carry the model, node-granular.
    let q = pattern(20, 42);
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 0, q.as_ptr(), 20) },
        20,
        "{}",
        last_error()
    );
    splice(&mut model0, 1100, &q[0..10]);
    splice(&mut model1, 50, &q[10..20]);
    check(&model0, &model1);
    assert_eq!(
        read_chain(bm, layered0, 1050, 150),
        model0[1050..1200].to_vec()
    );
    assert_eq!(read_chain(bm, layered1, 0, 1000), model1[0..1000].to_vec());
    assert_eq!(read_chain(bm, original0_chain, 0, LAYER), original0);
    assert_eq!(read_chain(bm, original1_chain, 0, LAYER), original1);
    assert_eq!(hits(bm), 40, "two whole-block live reads");
}

// ---- R5: a cross-block read continues out of a live block ----

#[test]
fn c2d_cross_block_read_continues_from_live_block() {
    let bm = fresh_handle();
    let (_original0, original1, original0_chain, original1_chain, layered0, layered1) =
        two_layer_setup(bm, FILE_BYTES_LIVE);
    push_two_layer_records(bm, original0_chain, layered0, original1_chain, layered1);
    let head = [0xD1u8, 0xD2, 0xD3, 0xD4];
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 0, head.as_ptr(), 4) },
        4,
        "{}",
        last_error()
    );

    let buffer_data = pattern(16, 55);
    let buffer_chain = chain(bm, &buffer_data);
    attach(bm, 2, &[sub_at(BUFFER, buffer_chain, 16, 0, 0)]);
    let mut blocks = [
        desc(1, 1, 0x10000, 20, FLAG_INITIALIZED),
        desc(2, 1, 0x10014, 16, FLAG_INITIALIZED),
    ];
    push_index(bm, &mut blocks);

    // Start 8 bytes into the live block (layer 1's window, untouched) and
    // run 8 bytes past its end into the Buffer block.
    let (rc, result, bytes) = read_at(bm, 1, 0x1000C, 16);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(result.status, READ_OK);
    assert_eq!(result.count, 16);
    let mut want: Vec<u8> = Vec::new();
    want.extend_from_slice(&original1[52..60]);
    want.extend_from_slice(&buffer_data[0..8]);
    assert_eq!(bytes, want);
    assert_eq!(hits(bm), 8, "only the 8 live bytes count");
}

// ---- R6: true unrouted stays refused; recordless live refuses too ----

#[test]
fn c2d_true_unrouted_still_refused_everywhere() {
    let bm = fresh_handle();
    let buffer_data = pattern(5, 61);
    let buffer_chain = chain(bm, &buffer_data);
    attach(
        bm,
        1,
        &[
            sub_at(BUFFER, buffer_chain, 5, 0, 0),
            sub_at(UNROUTED, -1, 5, 5, 0),
        ],
    );

    let words = vec![0u64; 2];
    let out = words.as_ptr() as *mut u8;
    assert_eq!(
        unsafe { gn_mem_get_into(bm, 1, 0, out, 10) },
        GN_MEM_NOT_IN_BLOCK as i64,
        "an unrouted span is refused: {}",
        last_error()
    );
    assert!(last_error().contains("unrouted"), "{}", last_error());
    let payload = [0x7Fu8; 10];
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 0, payload.as_ptr(), 10) },
        GN_MEM_NOT_IN_BLOCK as i64
    );
    assert_eq!(hits(bm), 0, "no file-bytes bytes were served or counted");
    assert_eq!(read_chain(bm, buffer_chain, 0, 5), buffer_data);

    let mut blocks = [desc(1, 1, 0x3000, 10, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);
    let (rc, result, _) = read_at(bm, 1, 0x3000, 10);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(result.status, READ_NOT_SERVED);
    assert_eq!(result.count, 0);
    assert_eq!(result.end_addr, 0x3000);
}

#[test]
fn c2d_live_without_record_refused_not_served_from_original() {
    let bm = fresh_handle();
    let (original0, _original1, original0_chain, original1_chain, layered0, layered1) =
        two_layer_setup(bm, FILE_BYTES_LIVE);

    // No records at all: kind 6 must refuse on both paths. Serving the
    // original chain here would silently resurrect pre-write bytes.
    let words = vec![0u64; 2];
    let out = words.as_ptr() as *mut u8;
    assert_eq!(
        unsafe { gn_mem_get_into(bm, 1, 0, out, 10) },
        GN_MEM_NOT_IN_BLOCK as i64,
        "{}",
        last_error()
    );
    assert!(last_error().contains("layered"), "{}", last_error());
    // Plan counted the live window before refusing it whole — the same
    // count-then-refuse accounting a mapped-touching read has always had.
    assert_eq!(hits(bm), 10);
    let payload = [0x7Fu8; 10];
    assert_eq!(
        unsafe { gn_mem_put_into(bm, 1, 0, payload.as_ptr(), 10) },
        GN_MEM_NOT_IN_BLOCK as i64
    );
    assert_eq!(hits(bm), 10, "the write path never counts");
    assert_eq!(
        read_chain(bm, original0_chain, 0, LAYER),
        original0,
        "the refusal touched nothing"
    );

    // With records the same spans serve (sparse layered -> original bytes),
    // and clearing the records refuses again.
    push_two_layer_records(bm, original0_chain, layered0, original1_chain, layered1);
    let mut want: Vec<u8> = Vec::new();
    want.extend_from_slice(&original0[1100..1110]);
    assert_eq!(read_range(bm, 1, 0, 10), want);
    assert_eq!(hits(bm), 20);
    assert_eq!(
        gn_mem_set_file_bytes_chains(bm, 1, std::ptr::null(), 0),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(
        unsafe { gn_mem_get_into(bm, 1, 0, out, 10) },
        GN_MEM_NOT_IN_BLOCK as i64
    );
    assert_eq!(hits(bm), 30);

    // The cross-block entrance reports the recordless live block as
    // NOT_SERVED at its first byte (explicit failure upstream, D-5).
    let mut blocks = [desc(1, 1, 0x4000, 20, FLAG_INITIALIZED)];
    push_index(bm, &mut blocks);
    let (rc, result, _) = read_at(bm, 1, 0x4000, 10);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(result.status, READ_NOT_SERVED);
    assert_eq!(result.count, 0);
    assert_eq!(result.end_addr, 0x4000);
}

// ---- R7: record push validates live windows; refusal keeps the old record ----

#[test]
fn c2d_set_chains_validates_live_windows() {
    let bm = fresh_handle();
    let (original0, _original1, original0_chain, original1_chain, layered0, layered1) =
        two_layer_setup(bm, FILE_BYTES_LIVE);
    push_two_layer_records(bm, original0_chain, layered0, original1_chain, layered1);

    // A record whose layer cannot hold the live window
    // (chain_base 1100 + 10 bytes > 1105) is refused, and the accepted
    // record stays in place and keeps serving.
    let bad = [
        record(0, original0_chain, layered0, 1105),
        record(1, original1_chain, layered1, LAYER),
    ];
    assert_eq!(
        set(bm, 1, &bad),
        GN_MEM_ILLEGAL_ARG,
        "the live window must fit its layer record: {}",
        last_error()
    );
    assert_eq!(
        gn_mem_has_file_bytes_chains(bm, 1),
        1,
        "the old record survives"
    );
    let mut want: Vec<u8> = Vec::new();
    want.extend_from_slice(&original0[1100..1110]);
    assert_eq!(read_range(bm, 1, 0, 10), want);

    // A dead handle is still -1 before any record validation.
    assert_eq!(
        gn_mem_set_file_bytes_chains(u64::MAX, 1, bad.as_ptr(), bad.len() as i32),
        GN_MEM_BAD_HANDLE
    );

    // A push that records only layer 0 is accepted; the unrecorded live
    // layer keeps refusing while the recorded one serves.
    assert_eq!(
        set(bm, 1, &[record(0, original0_chain, layered0, LAYER)]),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(read_range(bm, 1, 0, 10), want);
    let words = vec![0u64; 2];
    let out = words.as_ptr() as *mut u8;
    assert_eq!(
        unsafe { gn_mem_get_into(bm, 1, 10, out, 10) },
        GN_MEM_NOT_IN_BLOCK as i64,
        "layer 1 has no record: {}",
        last_error()
    );
    assert!(last_error().contains("layered"), "{}", last_error());
}
