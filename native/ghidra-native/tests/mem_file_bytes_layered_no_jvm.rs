//! T1 LS-1 U5 (A14/A15): `FileBytes` layered write.
//!
//! RED phase: these cases are written against the ABI in
//! `docs/programdb/design/t1-ls1-u5-filebytes-layered-write-design.md` §4/§5
//! before the exports exist. The RED log records the unresolved imports
//! (`gn_mem_set_file_bytes_chains`, `gn_mem_has_file_bytes_chains`,
//! `GnMemFileBytesChain`); the GREEN phase implements `db::ffi_mem`'s layered
//! path and re-runs this file unchanged.
//!
//! The Java oracle this mirrors (`FileBytes.java:317-346`, `DBHandle.java:1076`)
//! keeps two chains per layer: reads are served from the **original** chain,
//! and every further write goes to the **layered** chain, which shadows the
//! original per data node — a node that was never written still reads the
//! original bytes. `ChainedBuffer` implements that shadow by pre-filling a data
//! node from the original when the node is first allocated
//! (`ChainedBuffer.initializeAllocatedBuffer`), which is the piece the Rust
//! chain does not have; the kernel therefore does the pre-fill itself.
//!
//! A layered chain is sparse: an indexed chain keeps its data nodes
//! unallocated (`-1`) until the first write. With the 1024-byte pages these
//! tests request, `get_recommended_buffer_size` yields 1019 bytes, so a single
//! node holds 1014 bytes and each node of an indexed chain holds 1018 bytes
//! (`bmgr.rs:72-78`, `chained.rs:107`). `LAYER` is above one buffer, which is
//! also how the tests reach a write that crosses a layer node boundary; the
//! assertions themselves stay clear of the exact split.

// The ABI entry points are safe `extern "C"` fns; the `unsafe` calls below
// mirror the way the Java shell calls them through FFM downcalls, and are
// allowed rather than removed so each call site keeps the FFI shape.
#![allow(unused_unsafe)]

use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_chained::{
    gn_chained_close, gn_chained_create, gn_chained_get, gn_chained_put,
};
use ghidra_native::db::ffi_mem::{
    gn_mem_attach, gn_mem_detach, gn_mem_get_into, gn_mem_has_file_bytes_chains, gn_mem_put_into,
    gn_mem_set_file_bytes_chains, GnMemFileBytesChain, GnMemSub,
};
use std::ffi::CStr;
use std::mem::{align_of, offset_of, size_of};

const GN_OK: i32 = 0;
const GN_MEM_BAD_HANDLE: i32 = -1;
const GN_MEM_ILLEGAL_ARG: i32 = -2;
const GN_MEM_NOT_IN_BLOCK: i32 = -12;
const GN_MEM_UNAVAILABLE: i32 = -13;
/// `GN_E_ILLEGAL_STATE` (`ffi_bmgr.rs:34`): a chained handle the manager no longer holds.
const GN_CHAINED_ILLEGAL_STATE: i32 = -7;

/// `GN_MEM_KIND_BUFFER` and `GN_MEM_KIND_FILE_BYTES` (`gn_mem_sub.kind`).
const BUFFER: u32 = 2;
const FILE_BYTES: u32 = 4;

/// One layer's length: above 1024 so the chains are indexed and sparse.
const LAYER: i64 = 1200;

/// The number of layers a `count` above this is refused with `-2` before the
/// array is read (implementation limit, `GN_MEM_MAX_CHAIN_LAYERS`).
const MAX_LAYERS_TOO_MANY: i32 = 1 << 17;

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

/// One ABI sub-block with an explicit `chain_base` (a `FileBytes` segment's
/// offset inside its layer's chain).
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

/// `gn_mem_set_file_bytes_chains` over a slice; the array is copied by the
/// call, as the header promises.
fn set(bm: u64, block_id: i32, chains: &[GnMemFileBytesChain]) -> i32 {
    let count = i32::try_from(chains.len()).expect("test array too long");
    let pointer = if chains.is_empty() {
        std::ptr::null()
    } else {
        chains.as_ptr()
    };
    gn_mem_set_file_bytes_chains(bm, block_id, pointer, count)
}

fn set_raw(bm: u64, block_id: i32, chains: *const GnMemFileBytesChain, count: i32) -> i32 {
    gn_mem_set_file_bytes_chains(bm, block_id, chains, count)
}

/// Create a chain of `bytes.len()` bytes, fill it, and hand back its id. That
/// is an **original** chain: every data node is allocated.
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

/// Create a chain of `len` bytes and write nothing: above one buffer the chain
/// keeps its data nodes unallocated, which is the shape of a **layered** chain
/// that has not been written yet.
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
    // 0xAA so an untouched destination is distinguishable from a zero-filled
    // unallocated node.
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

/// A 20-byte block over two layers: bytes 0..10 come from layer 0 at chain
/// offset 1100 (inside that layer's second data node), bytes 10..20 from layer
/// 1 at chain offset 50.
fn two_layer_image(original0: i32, original1: i32) -> Vec<GnMemSub> {
    vec![
        sub_at(FILE_BYTES, original0, 10, 0, 1100),
        sub_at(FILE_BYTES, original1, 10, 10, 50),
    ]
}

#[repr(align(8))]
struct Dst<const N: usize>([u8; N]);

// ---- R1: the record is appended, the older structures are byte-identical ----

#[test]
fn r1_chain_record_layout_is_append_only() {
    assert_eq!(size_of::<GnMemFileBytesChain>(), 24);
    assert_eq!(align_of::<GnMemFileBytesChain>(), 8);
    assert_eq!(offset_of!(GnMemFileBytesChain, layer), 0);
    assert_eq!(offset_of!(GnMemFileBytesChain, original_chain_id), 4);
    assert_eq!(offset_of!(GnMemFileBytesChain, layered_chain_id), 8);
    assert_eq!(offset_of!(GnMemFileBytesChain, layer_size), 16);

    // The record older images still use is untouched.
    assert_eq!(size_of::<GnMemSub>(), 32);
    assert_eq!(align_of::<GnMemSub>(), 8);
    assert_eq!(offset_of!(GnMemSub, kind), 0);
    assert_eq!(offset_of!(GnMemSub, chain_id), 4);
    assert_eq!(offset_of!(GnMemSub, byte_len), 8);
    assert_eq!(offset_of!(GnMemSub, block_offset), 16);
    assert_eq!(offset_of!(GnMemSub, chain_base), 24);
}

#[test]
fn r1_chains_are_probed_set_cleared_and_dropped_by_detach() {
    let bm = fresh_handle();
    let original0 = chain(bm, &pattern(LAYER as usize, 1));
    let original1 = chain(bm, &pattern(LAYER as usize, 2));
    let layered0 = sparse(bm, LAYER);
    let layered1 = sparse(bm, LAYER);
    attach(bm, 1, &two_layer_image(original0, original1));

    assert_eq!(gn_mem_has_file_bytes_chains(bm, 1), 0, "no record yet");
    assert_eq!(
        gn_mem_has_file_bytes_chains(bm, 2),
        0,
        "an unattached block is not an error"
    );
    assert_eq!(
        gn_mem_has_file_bytes_chains(u64::MAX, 1),
        GN_MEM_BAD_HANDLE,
        "the handle is checked first"
    );

    let chains = [
        record(0, original0, layered0, LAYER),
        record(1, original1, layered1, LAYER),
    ];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());
    assert_eq!(gn_mem_has_file_bytes_chains(bm, 1), 1);

    // count == 0 clears, and the pointer is ignored.
    assert_eq!(
        set_raw(bm, 1, std::ptr::null(), 0),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(gn_mem_has_file_bytes_chains(bm, 1), 0);

    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());
    assert_eq!(gn_mem_detach(bm, 1), GN_OK, "{}", last_error());
    assert_eq!(
        gn_mem_has_file_bytes_chains(bm, 1),
        0,
        "detach drops the record with the image"
    );
}

#[test]
fn r1_set_chains_guards_its_arguments_and_keeps_the_old_record_on_refusal() {
    let bm = fresh_handle();
    let original0 = chain(bm, &pattern(LAYER as usize, 1));
    let original1 = chain(bm, &pattern(LAYER as usize, 2));
    let layered0 = sparse(bm, LAYER);
    let layered1 = sparse(bm, LAYER);
    let other_length = sparse(bm, LAYER + 10);
    attach(bm, 1, &two_layer_image(original0, original1));
    let good = [
        record(0, original0, layered0, LAYER),
        record(1, original1, layered1, LAYER),
    ];

    // handle, then count, then pointer, then the block.
    assert_eq!(
        set_raw(u64::MAX, 1, std::ptr::null(), -1),
        GN_MEM_BAD_HANDLE,
        "-1 wins over every argument error"
    );
    assert_eq!(
        set_raw(bm, 1, std::ptr::null(), -1),
        GN_MEM_ILLEGAL_ARG,
        "negative count"
    );
    assert_eq!(
        set_raw(bm, 1, std::ptr::null(), 1),
        GN_MEM_ILLEGAL_ARG,
        "null array with a count"
    );
    assert_eq!(
        set_raw(bm, 1, good.as_ptr(), MAX_LAYERS_TOO_MANY),
        GN_MEM_ILLEGAL_ARG,
        "an oversized count is refused before the array is read"
    );
    assert_eq!(
        set(bm, 2, &good),
        GN_MEM_ILLEGAL_ARG,
        "a block with no image cannot take chain records"
    );

    assert_eq!(set(bm, 1, &good), GN_OK, "{}", last_error());

    // Every refusal below must leave the accepted record in place.
    let bad: [(&str, Vec<GnMemFileBytesChain>); 8] = [
        (
            "the same layer twice",
            vec![
                record(0, original0, layered0, LAYER),
                record(0, original0, layered0, LAYER),
            ],
        ),
        (
            "layers out of order",
            vec![
                record(1, original1, layered1, LAYER),
                record(0, original0, layered0, LAYER),
            ],
        ),
        (
            "a negative layer",
            vec![record(-1, original0, layered0, LAYER)],
        ),
        (
            "a negative original chain id",
            vec![record(0, -1, layered0, LAYER)],
        ),
        (
            "a negative layered chain id",
            vec![record(0, original0, -1, LAYER)],
        ),
        (
            "a chain that is its own shadow",
            vec![record(0, original0, original0, LAYER)],
        ),
        (
            "a zero layer length",
            vec![record(0, original0, layered0, 0)],
        ),
        (
            "an image window past the layer",
            vec![record(0, original0, layered0, 1100)],
        ),
    ];
    for (what, chains) in &bad {
        assert_eq!(
            set(bm, 1, chains),
            GN_MEM_ILLEGAL_ARG,
            "{} must be refused",
            what
        );
        assert_eq!(
            gn_mem_has_file_bytes_chains(bm, 1),
            1,
            "{} must not disturb the accepted record",
            what
        );
    }

    // A layered chain whose length disagrees with the record is refused too.
    let mismatch = [record(0, original0, other_length, LAYER)];
    assert_eq!(
        set(bm, 1, &mismatch),
        GN_MEM_ILLEGAL_ARG,
        "the layered chain must be exactly layer_size long"
    );
    assert_eq!(
        gn_mem_has_file_bytes_chains(bm, 1),
        1,
        "still the accepted record"
    );
}

// ---- R2: an old image without records keeps the -12 guard verbatim ----

#[test]
fn r2_image_without_records_still_refuses_file_bytes_writes() {
    let bm = fresh_handle();
    let original = pattern(64, 5);
    let original_chain = chain(bm, &original);
    attach(bm, 1, &[sub_at(FILE_BYTES, original_chain, 8, 0, 4)]);

    let mut out = Dst([0xAAu8; 8]);
    assert_eq!(
        gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 8),
        8,
        "reads keep coming from the original chain: {}",
        last_error()
    );
    assert_eq!(&out.0[..], &original[4..12]);

    let payload = [0x7Fu8; 8];
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, payload.as_ptr(), 8),
        GN_MEM_NOT_IN_BLOCK as i64,
        "the write is still refused"
    );
    let error = last_error();
    assert!(error.contains("file-bytes"), "{}", error);
    assert!(error.contains("layered chain"), "{}", error);
    assert!(error.contains("original"), "{}", error);
    assert_eq!(
        read_chain(bm, original_chain, 0, 64),
        original,
        "the refusal touched nothing"
    );

    // Clearing the records is the same as never setting them.
    assert_eq!(
        set_raw(bm, 1, std::ptr::null(), 0),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, payload.as_ptr(), 8),
        GN_MEM_NOT_IN_BLOCK as i64
    );
}

// ---- R3: one write spanning two layers lands in both layered chains ----

#[test]
fn r3_layered_write_spans_two_layers_and_leaves_both_originals() {
    let bm = fresh_handle();
    let original0 = pattern(LAYER as usize, 1);
    let original1 = pattern(LAYER as usize, 2);
    let original0_chain = chain(bm, &original0);
    let original1_chain = chain(bm, &original1);
    let layered0 = sparse(bm, LAYER);
    let layered1 = sparse(bm, LAYER);
    attach(bm, 1, &two_layer_image(original0_chain, original1_chain));
    let chains = [
        record(0, original0_chain, layered0, LAYER),
        record(1, original1_chain, layered1, LAYER),
    ];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());

    let written = pattern(20, 9);
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, written.as_ptr(), 20),
        20,
        "the whole write is served: {}",
        last_error()
    );

    // Layer 0 was written at 1100..1110, inside its second data node. That
    // node was allocated and pre-filled from the original, so its untouched
    // neighbours still hold the original bytes. The first node was never
    // touched and stays unallocated, which the chain reads as zero. The
    // assertions stay clear of the exact node split of this manager's pages.
    let mut want0 = Vec::new();
    want0.extend_from_slice(&original0[1050..1100]);
    want0.extend_from_slice(&written[0..10]);
    want0.extend_from_slice(&original0[1110..1200]);
    assert_eq!(read_chain(bm, layered0, 1050, 150), want0);
    assert_eq!(
        read_chain(bm, layered0, 0, 1000),
        vec![0u8; 1000],
        "a node the write never reached stays sparse"
    );

    // Layer 1 was written at 50..60, inside its first node.
    let mut want1 = Vec::new();
    want1.extend_from_slice(&original1[0..50]);
    want1.extend_from_slice(&written[10..20]);
    want1.extend_from_slice(&original1[60..1000]);
    assert_eq!(read_chain(bm, layered1, 0, 1000), want1);

    assert_eq!(
        read_chain(bm, original0_chain, 0, LAYER),
        original0,
        "original chain 0 is byte-identical"
    );
    assert_eq!(
        read_chain(bm, original1_chain, 0, LAYER),
        original1,
        "original chain 1 is byte-identical"
    );
}

#[test]
fn r3_mixed_image_writes_buffer_and_layered_spans_in_block_order() {
    let bm = fresh_handle();
    let buffer = chain(bm, &pattern(16, 0x40));
    let original = pattern(LAYER as usize, 3);
    let original_chain = chain(bm, &original);
    let layered = sparse(bm, LAYER);
    attach(
        bm,
        1,
        &[
            sub_at(BUFFER, buffer, 16, 0, 0),
            sub_at(FILE_BYTES, original_chain, 8, 16, 1100),
        ],
    );
    let chains = [record(0, original_chain, layered, LAYER)];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());

    let written = pattern(24, 0x70);
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, written.as_ptr(), 24),
        24,
        "{}",
        last_error()
    );
    assert_eq!(read_chain(bm, buffer, 0, 16), written[0..16].to_vec());

    // The layered chain holds the original wherever the write did not land:
    // the pre-filled node carries the original bytes and the untouched node
    // stays sparse (reads as zero). The window sits inside the written node.
    let mut want = Vec::new();
    want.extend_from_slice(&original[1050..1100]);
    want.extend_from_slice(&written[16..24]);
    want.extend_from_slice(&original[1108..1200]);
    assert_eq!(read_chain(bm, layered, 1050, 150), want);
    assert_eq!(read_chain(bm, layered, 0, 1000), vec![0u8; 1000]);
    assert_eq!(read_chain(bm, original_chain, 0, LAYER), original);

    let mut back = Dst([0xAAu8; 24]);
    assert_eq!(gn_mem_get_into(bm, 1, 0, back.0.as_mut_ptr(), 24), 24);
    assert_eq!(&back.0[..], &written[..]);
}

// ---- R4: reads shadow the original only where the layered chain has bytes ----

#[test]
fn r4_layered_read_shadows_original_only_where_written() {
    let bm = fresh_handle();
    let original0 = pattern(LAYER as usize, 1);
    let original1 = pattern(LAYER as usize, 2);
    let original0_chain = chain(bm, &original0);
    let original1_chain = chain(bm, &original1);
    let layered0 = sparse(bm, LAYER);
    let layered1 = sparse(bm, LAYER);
    attach(bm, 1, &two_layer_image(original0_chain, original1_chain));
    let chains = [
        record(0, original0_chain, layered0, LAYER),
        record(1, original1_chain, layered1, LAYER),
    ];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());

    let head = [0xD1u8, 0xD2, 0xD3, 0xD4];
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, head.as_ptr(), 4),
        4,
        "{}",
        last_error()
    );

    let mut out = Dst([0xAAu8; 20]);
    assert_eq!(
        gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 20),
        20,
        "{}",
        last_error()
    );
    let mut want: Vec<u8> = Vec::new();
    want.extend_from_slice(&head);
    want.extend_from_slice(&original0[1104..1110]);
    want.extend_from_slice(&original1[50..60]);
    assert_eq!(
        &out.0[..],
        &want[..],
        "written bytes win, the rest still reads the original"
    );

    // The same read stays stable: no allocate-on-read.
    let mut again = Dst([0x00u8; 20]);
    assert_eq!(gn_mem_get_into(bm, 1, 0, again.0.as_mut_ptr(), 20), 20);
    assert_eq!(&again.0[..], &want[..]);
    assert_eq!(
        read_chain(bm, layered1, 0, 1000),
        vec![0u8; 1000],
        "reading layer 1 did not allocate its node"
    );
}

#[test]
fn r4_write_crossing_a_layer_node_boundary_prefills_both_nodes() {
    let bm = fresh_handle();
    let original = pattern(LAYER as usize, 3);
    let original_chain = chain(bm, &original);
    let layered = sparse(bm, LAYER);
    attach(bm, 1, &[sub_at(FILE_BYTES, original_chain, 200, 0, 1000)]);
    let chains = [record(0, original_chain, layered, LAYER)];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());

    let written = pattern(200, 11);
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, written.as_ptr(), 200),
        200,
        "{}",
        last_error()
    );

    // The write starts at 1000 and runs to the end of the layer, so it reaches
    // every node the 1200 bytes are split over: each of them was allocated and
    // pre-filled, which leaves the whole layer equal to the original with the
    // written window on top.
    let mut whole = Vec::new();
    whole.extend_from_slice(&original[0..1000]);
    whole.extend_from_slice(&written);
    assert_eq!(read_chain(bm, layered, 0, LAYER), whole);
    assert_eq!(read_chain(bm, layered, 1000, 200), written.to_vec());

    let mut back = Dst([0xAAu8; 200]);
    assert_eq!(gn_mem_get_into(bm, 1, 0, back.0.as_mut_ptr(), 200), 200);
    assert_eq!(&back.0[..], &written[..]);
    assert_eq!(
        read_chain(bm, original_chain, 0, LAYER),
        original,
        "the original is still untouched"
    );
}

#[test]
fn r4_a_closed_layered_chain_is_unavailable_not_a_silent_original_read() {
    let bm = fresh_handle();
    let original0 = pattern(LAYER as usize, 1);
    let original1 = pattern(LAYER as usize, 2);
    let original0_chain = chain(bm, &original0);
    let original1_chain = chain(bm, &original1);
    let layered0 = sparse(bm, LAYER);
    let layered1 = sparse(bm, LAYER);
    // Drop the test's own handles first: the record then holds the only ref,
    // which is the state the shell leaves behind.
    assert_eq!(gn_chained_close(bm, layered0), GN_OK);
    assert_eq!(gn_chained_close(bm, layered1), GN_OK);
    attach(bm, 1, &two_layer_image(original0_chain, original1_chain));
    let chains = [
        record(0, original0_chain, layered0, LAYER),
        record(1, original1_chain, layered1, LAYER),
    ];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());

    // Somebody closes the handle the record depends on.
    assert_eq!(gn_chained_close(bm, layered0), GN_OK);

    let mut out = Dst([0xAAu8; 20]);
    assert_eq!(
        gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 20),
        GN_MEM_UNAVAILABLE as i64,
        "a layered chain that cannot be read is not answered from the original"
    );
    let payload = [0x11u8; 20];
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, payload.as_ptr(), 20),
        GN_MEM_UNAVAILABLE as i64
    );
    assert_eq!(
        read_chain(bm, original0_chain, 0, LAYER),
        original0,
        "the refusal wrote nothing"
    );
    assert_eq!(read_chain(bm, original1_chain, 0, LAYER), original1);
}

// ---- D7: the two lifecycle residuals, pinned through the existing ABI ----

/// A failed multi-span write is **not** atomic: the spans before the failing
/// one are already stored, the failing span and everything after it are not,
/// and the call returns the code (`-13`), not a short count. That is the
/// documented contract (`ffi_mem.rs:1089-1093`): Java treats "some bytes
/// changed" as a failed operation, so the partial effect must stay visible
/// here rather than being silently rolled back.
#[test]
fn d7_failed_write_keeps_earlier_spans_and_reports_unavailable() {
    let bm = fresh_handle();
    let buffer = chain(bm, &pattern(16, 0x40));
    let original = pattern(LAYER as usize, 3);
    let original_chain = chain(bm, &original);
    let layered = sparse(bm, LAYER);
    // Drop the test's own handle: the record will hold the only reference, so
    // closing it after `set` makes the layered chain unavailable.
    assert_eq!(gn_chained_close(bm, layered), GN_OK);
    attach(
        bm,
        1,
        &[
            sub_at(BUFFER, buffer, 16, 0, 0),
            sub_at(FILE_BYTES, original_chain, 8, 16, 1100),
        ],
    );
    let chains = [record(0, original_chain, layered, LAYER)];
    assert_eq!(set(bm, 1, &chains), GN_OK, "{}", last_error());
    assert_eq!(
        gn_chained_close(bm, layered),
        GN_OK,
        "the record's reference is the only one left"
    );

    let written = pattern(24, 0x70);
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, written.as_ptr(), 24),
        GN_MEM_UNAVAILABLE as i64,
        "the failing FileBytes span reports -13: {}",
        last_error()
    );

    // The Buffer span came first in block order and is already written.
    assert_eq!(
        read_chain(bm, buffer, 0, 16),
        written[0..16].to_vec(),
        "the span before the failure stays written"
    );
    assert_eq!(
        read_chain(bm, original_chain, 0, LAYER),
        original,
        "the failing layered span never touched the original"
    );

    // The read side reports the same unavailable layered chain instead of
    // answering from the original alone.
    let mut out = Dst([0xAAu8; 24]);
    assert_eq!(
        gn_mem_get_into(bm, 1, 0, out.0.as_mut_ptr(), 24),
        GN_MEM_UNAVAILABLE as i64,
        "a layered chain that cannot be read is not answered from the original"
    );

    // A retry reports the same failure: nothing was rolled back.
    assert_eq!(
        gn_mem_put_into(bm, 1, 0, written.as_ptr(), 24),
        GN_MEM_UNAVAILABLE as i64
    );
    assert_eq!(read_chain(bm, buffer, 0, 16), written[0..16].to_vec());
}

/// Replacing or clearing a block's layer records does not give back the
/// previous records' layered-chain references: they stay owned by the block
/// until `detach` (or the next `attach`/`reload`) releases every reference the
/// block took. The old layered chain therefore stays open (readable through
/// `gn_chained_get`) after its record is gone, and closes at `detach`.
#[test]
fn d7_old_layer_record_refs_are_released_only_at_detach() {
    let bm = fresh_handle();
    let original = pattern(LAYER as usize, 1);
    let original_chain = chain(bm, &original);
    let layered0 = sparse(bm, LAYER);
    let layered1 = sparse(bm, LAYER);
    // The test's own handles are gone: only a record can keep a layered chain open.
    assert_eq!(gn_chained_close(bm, layered0), GN_OK);
    assert_eq!(gn_chained_close(bm, layered1), GN_OK);
    attach(bm, 1, &[sub_at(FILE_BYTES, original_chain, 8, 0, 1100)]);

    let first = [record(0, original_chain, layered0, LAYER)];
    assert_eq!(set(bm, 1, &first), GN_OK, "{}", last_error());

    // Replace the record with another layered chain.
    let second = [record(0, original_chain, layered1, LAYER)];
    assert_eq!(set(bm, 1, &second), GN_OK, "{}", last_error());
    let mut out = [0u8; 8];
    assert_eq!(
        gn_chained_get(bm, layered0, 0, out.as_mut_ptr(), 8),
        GN_OK,
        "the replaced record's reference keeps the old layered chain open: {}",
        last_error()
    );

    // Clearing the records does not release the reference either.
    assert_eq!(
        set_raw(bm, 1, std::ptr::null(), 0),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(gn_mem_has_file_bytes_chains(bm, 1), 0);
    assert_eq!(
        gn_chained_get(bm, layered0, 0, out.as_mut_ptr(), 8),
        GN_OK,
        "clearing the record keeps the old reference until detach: {}",
        last_error()
    );

    // detach releases every reference the block owned, the old record's included.
    assert_eq!(gn_mem_detach(bm, 1), GN_OK, "{}", last_error());
    assert_eq!(
        gn_chained_get(bm, layered0, 0, out.as_mut_ptr(), 8),
        GN_CHAINED_ILLEGAL_STATE,
        "detach must give the old record's reference back"
    );
    assert_eq!(
        gn_chained_get(bm, layered1, 0, out.as_mut_ptr(), 8),
        GN_CHAINED_ILLEGAL_STATE,
        "detach releases the current record's reference too"
    );
    // The original chain is still owned by the test, so it stays open.
    assert_eq!(read_chain(bm, original_chain, 0, LAYER), original);
}
