//! A11 mapped semantics at the kernel (T1 LS-1 C5a): byte/bit scheme codec,
//! forward/reverse offset mapping, LSB-first bit-mapped byte production, the
//! mapped-side runtime registration, and the `-20..-23` error vocabulary.
//!
//! The Java oracle is `ByteMappingScheme`
//! (`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/ByteMappingScheme.java`)
//! plus `ByteMappedSubMemoryBlock` / `BitMappedSubMemoryBlock` under
//! `.../database/mem/sub/`. Design:
//! `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md` §2.1–§2.6, §3.2.
//!
//! C5a scope (kernel skeleton only): schema/structure/codec/ABI surface and
//! the standalone mapped entry points (`gn_mem_mapped_*`). The read/write
//! paths of `ffi_mem` keep their existing outward behaviour — a mapped span
//! is still `-12` there until C5c wires the plans through this module.
//! Registered state is mirror state in `MemStore::mapped`: pushed by
//! `gn_mem_mapped_register` after the image arrives and cleared by
//! `put_image`/`detach` in `ffi_mem`, same generation rule as the other
//! mirror tables.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use super::ffi_bmgr::{ffi_body, with_bm};
use super::ffi_mem::{
    plan_read, plan_write, put_spans, put_spans_stack, stores, write_spans, write_spans_stack,
};
use super::mem_addr_index::find_block_for_read;
use super::mem_struct::{decode_byte_scheme, is_one_to_one_byte_scheme};
use crate::{set_err, GN_E_INTERNAL, GN_OK};

/* ------------------------------------------------------------------ *
 * Error vocabulary (append-only in the mem sub-code space; §2.6 / §3.1-6)
 * ------------------------------------------------------------------ */

/// The mapped capability is not registered on this manager, or this entry
/// point does not serve that mapped request (e.g. a reverse-mapped source
/// byte that belongs to no mapped view position — the oracle's `null`).
///
/// `-12` (`GN_MEM_NOT_IN_BLOCK`) remains the old path's "this entry never
/// serves mapped bytes"; `-20` is the new mapped surface saying this manager
/// has no mapped registration for the block (or no owner for that byte).
pub const GN_MEM_MAPPED_UNSUPPORTED: i32 = -20;
/// The resolution walked into a mapped cycle (a block whose mapped source
/// range resolves back into itself, directly or through other mapped blocks).
/// Oracle difference registered in §2.5: Java's `ByteMappedSubMemoryBlock`
/// constructs but never throws its "Cyclic Access" (the exception object is
/// created and dropped), `BitMappedSubMemoryBlock.getByte` does throw; the
/// native kernel reports `-21` uniformly (M-DEC-7).
pub const GN_MEM_MAPPED_CYCLE: i32 = -21;
/// The byte-mapping scheme (or the mapping kind) is not a valid `m:s` ratio:
/// `1 <= m <= s <= 127` is violated, an unknown kind arrived, or a kind
/// carries a field that belongs to the other kind (byte-mapped with
/// `length_bits`, bit-mapped with a scheme).
pub const GN_MEM_MAPPED_BAD_SCHEME: i32 = -22;
/// `addNoWrap` overflow or the forward map landed past the source block's
/// end (the oracle's `AddressOverflowException` / "No memory at address").
pub const GN_MEM_MAPPED_OVERFLOW: i32 = -23;

/// `GN_MEM_BAD_HANDLE` (`ffi_mem`): the handle does not resolve to a live
/// buffer manager. Mirrored here because `ffi_mem`'s constant is private.
const GN_MEM_BAD_HANDLE: i32 = -1;
/// `GN_MEM_ILLEGAL_ARG` (`ffi_mem`): an argument is illegal (bad count/pointer
/// pair, negative offset/length, ...).
const GN_MEM_ILLEGAL_ARG: i32 = -2;

/// `GN_MEM_MAPPED_UNSUPPORTED` with the reason published through
/// `gn_last_error`.
fn unsupported(msg: &str) -> i32 {
    set_err(msg, GN_MEM_MAPPED_UNSUPPORTED);
    GN_MEM_MAPPED_UNSUPPORTED
}

/// `GN_MEM_MAPPED_CYCLE` with the reason published through `gn_last_error`.
fn cycle(msg: &str) -> i32 {
    set_err(msg, GN_MEM_MAPPED_CYCLE);
    GN_MEM_MAPPED_CYCLE
}

/// `GN_MEM_MAPPED_BAD_SCHEME` with the reason published through `gn_last_error`.
fn bad_scheme(msg: &str) -> i32 {
    set_err(msg, GN_MEM_MAPPED_BAD_SCHEME);
    GN_MEM_MAPPED_BAD_SCHEME
}

/// `GN_MEM_MAPPED_OVERFLOW` with the reason published through
/// `gn_last_error`.
fn overflow(msg: &str) -> i32 {
    set_err(msg, GN_MEM_MAPPED_OVERFLOW);
    GN_MEM_MAPPED_OVERFLOW
}

/// `-2` with the reason published through `gn_last_error`.
fn illegal_arg(msg: &str) -> i32 {
    set_err(msg, GN_MEM_ILLEGAL_ARG);
    GN_MEM_ILLEGAL_ARG
}

/// `-1` with the reason published through `gn_last_error`.
fn bad_handle(bm: u64) -> i32 {
    set_err(
        &format!("invalid memory handle: {:#x}", bm),
        GN_MEM_BAD_HANDLE,
    );
    GN_MEM_BAD_HANDLE
}

/// Check that `bm` still names a live buffer manager — the `-1` gate, running
/// before anything else exactly as in `ffi_mem`.
fn check_handle(bm: u64) -> Result<(), i32> {
    match with_bm(bm, |_| Ok(())) {
        Ok(()) => Ok(()),
        Err(_) => Err(bad_handle(bm)),
    }
}

/* ------------------------------------------------------------------ *
 * ABI structure (design §3.2 table; append-only, never reshaped)
 * ------------------------------------------------------------------ */

/// One mapped sub-block as it crosses the ABI, laid out for a Java
/// `Arena`-allocated array of structs (`#[repr(C)]`: size 64, align 8).
///
/// Offsets, exactly the §3.2 table: `kind` u32 @0, `flags` u32 @4,
/// `block_id` i32 @8, `sub_index` i32 @12, `sub_offset` i64 @16,
/// `sub_length` i64 @24, `source_base` i64 @32, `source_space_id` u32 @40,
/// `mapping_scheme` u32 @44, `length_bits` i64 @48, `reserved` u64 @56.
/// Every member sits at its natural offset, so the struct has no implicit
/// padding beyond the one the table lays out.
///
/// `kind` is the persisted `V3_SUB_TYPE_COL` value (`0 = BitMapped`,
/// `1 = ByteMapped`, same order as `SubKind`'s discriminants); any other
/// value is refused with `-22` at registration instead of being guessed.
///
/// For a byte-mapped record, `mapping_scheme` is the persisted
/// `ByteMappingScheme` integer (`0` canonical 1:1, `129` the non-canonical
/// 1:1, otherwise `(m << 7) | s`), `sub_length` is the view length in bytes
/// and `length_bits` must be `0`. For a bit-mapped record,
/// `mapping_scheme` must be `0`, `sub_length` is the view length in bits
/// when `flags & 1` (`length_bits` set) is taken as "bits" and otherwise in
/// bytes, and `length_bits` carries the bit length when nonzero (which
/// wins over `sub_length * 8`). The effective bit length is resolved at use
/// time by [`bit_length`]; registration keeps the raw fields.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GnMemMappedSub {
    pub kind: u32,
    /// bit0 = `sub_length` is in bits (bit-mapped records). All other bits
    /// are reserved and ignored.
    pub flags: u32,
    /// Java's block id (`MemoryBlockDB` id) this sub-block belongs to.
    pub block_id: i32,
    /// Index of the sub-block within the block's sub-block list (the
    /// mirror-image position; kept for diagnostics and future ordering).
    pub sub_index: i32,
    /// View offset of the sub-block's first byte inside its block.
    pub sub_offset: i64,
    /// View length: bytes for byte-mapped, bits-or-bytes for bit-mapped
    /// (see [`GnMemMappedSub::flags`]).
    pub sub_length: i64,
    /// Space offset of the mapped source range's first byte (the oracle's
    /// `mappedAddress`/encoded base), in `source_space_id`.
    pub source_base: i64,
    /// Address space the source range lives in.
    pub source_space_id: u32,
    /// Persisted `ByteMappingScheme` integer. `0` for bit-mapped records.
    pub mapping_scheme: u32,
    /// Bit length of a bit-mapped view when nonzero; `0` for byte-mapped.
    pub length_bits: i64,
    /// Reserved; never read.
    pub reserved: u64,
}

/// `GnMemMappedSub::flags` bit0: `sub_length` is expressed in bits.
pub const GN_MEM_MAPPED_FLAG_LENGTH_BITS: u32 = 0x1;

/// Upper bound on the mapped records one block may register (1 Mi, the same
/// generous bound as `MAX_SUBS`, checked before the array is read).
const MAX_MAPPED_SUBS: usize = 1 << 20;

/// Hard depth bound on the resolution walk: real chains are one or two deep;
/// anything past this is a cycle the stack check somehow missed, refused as
/// `-21` rather than recursing forever.
const MAX_RESOLVE_DEPTH: usize = 64;

/* ------------------------------------------------------------------ *
 * Scheme codec (pure functions; `ByteMappingScheme.java`)
 * ------------------------------------------------------------------ */

/// Encode a byte-mapping ratio `m:s` into the persisted scheme integer.
///
/// Validation is the oracle's `validateMappingScheme` (`:307-314`): both
/// components in `1..=127` and `m <= s`, else the oracle throws
/// `IllegalArgumentException("invalid byte mapping ratio: m:s")` — here
/// `-22`. As in `MemoryMapDB.createByteMappedBlock` (`:1450-1456`), any 1:1
/// ratio is normalized to the canonical persisted `0`; every other valid
/// ratio packs `(m << 7) | s`.
pub fn encode_byte_scheme(m: u32, s: u32) -> Result<u32, i32> {
    if m == 0 || s == 0 || m > 127 || s > 127 || m > s {
        return Err(bad_scheme(&format!(
            "invalid byte mapping ratio: {}:{}",
            m, s
        )));
    }
    if m == 1 && s == 1 {
        return Ok(0);
    }
    Ok((m << 7) | s)
}

/// Decode a persisted scheme integer into its `(m, s)` ratio, refusing every
/// value outside the oracle's `(m << 7) | s` packing with `1 <= m <= s <= 127`
/// (the C4 `decode_byte_scheme`, promoted to `pub(crate)` for this reuse).
///
/// `0` decodes to the canonical 1:1 and `129` to the non-canonical 1:1;
/// both are the identity map (`isOneToOneMapping` judges `s <= 1`).
fn decode_scheme(scheme: u32) -> Option<(i64, i64)> {
    let scheme = i64::try_from(scheme).ok()?;
    let scheme_i32 = i32::try_from(scheme).ok()?;
    decode_byte_scheme(scheme_i32).map(|(m, s)| (m as i64, s as i64))
}

/// `addNoWrap` (`GenericAddress.addNoWrap`): `base + delta` with overflow or
/// a negative result refused. The resolver treats a negative sum exactly like
/// an overflow — both mean the mapped address left the address space the
/// oracle would have produced.
fn add_no_wrap(base: i64, delta: i64) -> Result<i64, i32> {
    match base.checked_add(delta) {
        Some(sum) if sum >= 0 => Ok(sum),
        _ => Err(overflow(&format!(
            "mapped address overflow: {} + {}",
            base, delta
        ))),
    }
}

/// Forward map, byte-mapped: view offset -> source offset within the mapped
/// range (`ByteMappingScheme.getMappedSourceAddress`, `:159-171`).
///
/// 1:1 is the identity. Otherwise `s * (off / m) + (off % m)`. `off < 0` is
/// illegal in the oracle; callers validate before calling, so this function
/// treats it as `-2` defensively via the debug invariants of its callers.
fn map_offset(sub: &GnMemMappedSub, offset_in_view: i64) -> Result<i64, i32> {
    debug_assert!(offset_in_view >= 0);
    if is_one_to_one_byte_scheme(sub.mapping_scheme as i32) {
        return Ok(offset_in_view);
    }
    let (m, s) = match decode_scheme(sub.mapping_scheme) {
        Some(pair) => pair,
        None => {
            return Err(bad_scheme(&format!(
                "invalid byte mapping ratio encoding: {}",
                sub.mapping_scheme
            )))
        }
    };
    // s * (off / m) + (off % m); every term is non-negative and bounded by
    // the view length validation at registration, so this cannot overflow
    // i64 for any record the kernel stored.
    let source = s
        .checked_mul(offset_in_view / m)
        .and_then(|head| head.checked_add(offset_in_view % m));
    match source {
        Some(value) => Ok(value),
        None => Err(overflow("mapped source offset overflow")),
    }
}

/// Reverse map, byte-mapped: source offset -> view offset
/// (`ByteMappingScheme.getMappedAddress`, `:186-207`).
///
/// Returns `Err(GN_MEM_MAPPED_UNSUPPORTED)` for the oracle's `null`: the
/// source byte is one of the skipped copies, `skipBack` is false and the next
/// mapped byte would land past the view end. With `skipBack` the byte falls
/// back to the previous mapped position. 1:1 is the identity (the oracle
/// performs no end check on that path; the caller bounds by the view).
fn unmap_offset(sub: &GnMemMappedSub, src_off: i64, skip_back: bool) -> Result<i64, i32> {
    if is_one_to_one_byte_scheme(sub.mapping_scheme as i32) {
        return Ok(src_off);
    }
    let (m, s) = match decode_scheme(sub.mapping_scheme) {
        Some(pair) => pair,
        None => {
            return Err(bad_scheme(&format!(
                "invalid byte mapping ratio encoding: {}",
                sub.mapping_scheme
            )))
        }
    };
    // mappedOff = m * (srcOff / s); mod = srcOff % s.
    let mut mapped = m * (src_off / s);
    let rem = src_off % s;
    if rem < m {
        mapped += rem;
    } else if !skip_back {
        mapped += m;
        // The oracle compares against the *block* size; here the bound is
        // the sub-block's view length, which is the same edge for a single
        // mapped sub-block covering the query.
        if mapped > sub.sub_length - 1 {
            return Err(unsupported(
                "source byte has no mapped view position (non-mapped copy)",
            ));
        }
    }
    Ok(mapped)
}

/// Effective bit length of a bit-mapped view: `length_bits` when nonzero,
/// else `sub_length * 8` — or `sub_length` itself when
/// `GN_MEM_MAPPED_FLAG_LENGTH_BITS` says the field already counts bits.
fn bit_length(sub: &GnMemMappedSub) -> i64 {
    if sub.length_bits != 0 {
        return sub.length_bits;
    }
    if sub.flags & GN_MEM_MAPPED_FLAG_LENGTH_BITS != 0 {
        return sub.sub_length;
    }
    sub.sub_length.saturating_mul(8)
}

/* ------------------------------------------------------------------ *
 * Registration store access (mirror state in `MemStore::mapped`)
 * ------------------------------------------------------------------ */

/// A block's registered mapped records, copied out so no registry lock is
/// held while chains are touched (the `block_file_bytes_chains` pattern).
fn mapped_records(bm: u64, block_id: i32) -> Vec<GnMemMappedSub> {
    let registry = stores();
    registry
        .get(&bm)
        .and_then(|store| store.mapped.get(&block_id))
        .cloned()
        .unwrap_or_default()
}

/// The registered record covering byte `offset` of `block_id`'s view, if any.
///
/// Records never overlap in a well-formed push; the first covering record in
/// `sub_offset` order wins, matching the image walk's ascending order.
fn covering_record(records: &[GnMemMappedSub], offset: i64) -> Option<GnMemMappedSub> {
    let mut covering: Option<GnMemMappedSub> = None;
    for record in records {
        let end = record.sub_offset.checked_add(record.sub_length);
        if let Some(end) = end {
            if offset >= record.sub_offset && offset < end {
                match covering {
                    None => covering = Some(*record),
                    Some(current) if record.sub_offset < current.sub_offset => {
                        covering = Some(*record)
                    }
                    _ => {}
                }
            }
        }
    }
    covering
}

/* ------------------------------------------------------------------ *
 * Scheme encode (pure FFI; no handle involved)
 * ------------------------------------------------------------------ */

/// Encode the byte-mapping ratio `m:s` and write the persisted scheme into
/// `*out` (`0` for 1:1, `(m << 7) | s` otherwise).
///
/// An invalid ratio is [`GN_MEM_MAPPED_BAD_SCHEME`] and writes nothing; a
/// NULL `out` is `-2` (checked after the ratio, so a bad ratio with a NULL
/// out still reports the scheme — the argument order the tests pin).
#[no_mangle]
pub extern "C" fn gn_mem_mapped_scheme_encode(m: u32, s: u32, out: *mut u32) -> i32 {
    ffi_body!({
        let encoded = match encode_byte_scheme(m, s) {
            Ok(value) => value,
            Err(code) => return code,
        };
        if out.is_null() {
            return illegal_arg("null scheme output");
        }
        // Safety: `out` was checked non-NULL; the caller promised one u32.
        unsafe { *out = encoded };
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * Resolution (forward map + source-block walk + cycle detection)
 * ------------------------------------------------------------------ */

/// One step of the resolution walk: resolve `(block_id, offset)` — a view
/// offset inside `block_id` — to the terminal `(space_id, address)` that no
/// registered mapped record farther resolves.
///
/// `stack` holds every block id already entered on this walk (starting with
/// the queried block); re-entering one is [`GN_MEM_MAPPED_CYCLE`]. When the
/// forward-mapped address lands inside a source block that itself carries a
/// registered mapped record covering that address, the walk continues into
/// that record; anything else is terminal, subject to the source existing.
fn resolve_inner(
    bm: u64,
    block_id: i32,
    offset: i64,
    stack: &mut Vec<i32>,
) -> Result<(u32, i64), i32> {
    if stack.len() > MAX_RESOLVE_DEPTH {
        return Err(cycle("mapped resolution depth exceeded"));
    }
    let records = mapped_records(bm, block_id);
    let record = match covering_record(&records, offset) {
        Some(record) => record,
        None => {
            if records.is_empty() {
                return Err(unsupported(&format!(
                    "block {} has no mapped registration",
                    block_id
                )));
            }
            return Err(overflow(&format!(
                "mapped offset {} is outside every registered view of block {}",
                block_id, offset
            )));
        }
    };
    let offset_in_view = offset - record.sub_offset;
    // Forward map to a source-space address.
    let (space_id, address) = if record.kind == 0 {
        // Bit-mapped: view bit -> source byte, then the oracle's
        // `getBitOverlayByte` address arithmetic
        // (`mappedAddress.addNoWrap(blockOffset / 8)`).
        let byte_off = offset_in_view
            .checked_div(8)
            .ok_or_else(|| overflow("bit-mapped source offset overflow"))?;
        (
            record.source_space_id,
            add_no_wrap(record.source_base, byte_off)?,
        )
    } else {
        let source_off = map_offset(&record, offset_in_view)?;
        (
            record.source_space_id,
            add_no_wrap(record.source_base, source_off)?,
        )
    };
    // The terminal address must exist in a pushed source block: a mapped
    // address no block contains is the oracle's "No memory at address".
    let hit = match find_block_for_read(bm, space_id, address) {
        Some(hit) => hit,
        None => {
            return Err(overflow(&format!(
                "mapped address {} in space {} is outside every source block",
                address, space_id
            )))
        }
    };
    // Continue the walk only when the source block carries a mapped record
    // covering this address — the kernel-side mirror of Java recursing into
    // the source block's mapped sub-block (`checkMemoryWriteMappedBlock`).
    if let Some(next) = covering_record(&mapped_records(bm, hit.block_id), hit.block_offset) {
        let _ = next;
        if stack.contains(&hit.block_id) {
            return Err(cycle(&format!(
                "cyclic mapped access through block {}",
                hit.block_id
            )));
        }
        stack.push(hit.block_id);
        // The next offset is the address's offset inside the *view* of the
        // source block's mapped record. `hit.block_offset` is block-relative,
        // and the record's `sub_offset` is too, so the recursion's
        // `covering_record` finds it again; pass the block offset along.
        let resolved = resolve_inner(bm, hit.block_id, hit.block_offset, stack);
        stack.pop();
        return resolved;
    }
    Ok((space_id, address))
}

/* ------------------------------------------------------------------ *
 * Registration
 * ------------------------------------------------------------------ */

/// Validate one record before it is stored. Shape faults are `-2`; scheme
/// and kind faults are `-22` (design §3.2).
pub(crate) fn validate_record(record: &GnMemMappedSub) -> Result<(), i32> {
    if record.kind != 0 && record.kind != 1 {
        return Err(bad_scheme(&format!(
            "unknown mapped kind {} (0=BitMapped, 1=ByteMapped)",
            record.kind
        )));
    }
    if record.sub_offset < 0 {
        return Err(illegal_arg(&format!(
            "negative mapped sub_offset {}",
            record.sub_offset
        )));
    }
    if record.sub_length <= 0 {
        return Err(illegal_arg(&format!(
            "non-positive mapped sub_length {}",
            record.sub_length
        )));
    }
    if record.kind == 1 {
        // Byte-mapped: a valid scheme and no bit length.
        if record.length_bits != 0 {
            return Err(bad_scheme(
                "byte-mapped record carries length_bits; byte-mapped sub_length is in bytes",
            ));
        }
        if decode_scheme(record.mapping_scheme).is_none() {
            return Err(bad_scheme(&format!(
                "invalid byte mapping ratio encoding: {}",
                record.mapping_scheme
            )));
        }
    } else {
        // Bit-mapped: no scheme; the length is a bit count (`length_bits`
        // when set, else `sub_length` per the flags bit).
        if record.mapping_scheme != 0 {
            return Err(bad_scheme(
                "bit-mapped record carries a byte-mapping scheme",
            ));
        }
        if record.length_bits < 0 {
            return Err(illegal_arg(&format!(
                "negative bit-mapped length_bits {}",
                record.length_bits
            )));
        }
    }
    Ok(())
}

/// Register (or replace) the mapped records of one block: identity is
/// `(block_id, sub_offset)`; re-registering the same key replaces the old
/// record, so a re-push after a structural change is a no-op success when
/// nothing changed and an update when it did.
///
/// The whole array is validated before anything is stored, so a refused
/// record leaves the previous registration untouched. `count == 0` with any
/// array pointer (including NULL) is the legal empty push: it clears the
/// block's registration, exactly like an image replace with no mapped
/// sub-blocks would. A dead handle is `-1` before anything else.
#[no_mangle]
pub extern "C" fn gn_mem_mapped_register(bm: u64, subs: *const GnMemMappedSub, count: i32) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if count < 0 {
            return illegal_arg("negative mapped sub-block count");
        }
        let count = count as usize;
        if count > MAX_MAPPED_SUBS {
            return illegal_arg(&format!(
                "mapped sub-block count {} exceeds the limit of {}",
                count, MAX_MAPPED_SUBS
            ));
        }
        if count == 0 {
            // Legal empty push — clears every registration of the handle.
            // (One call carries one block's records; an empty push cannot
            // name a block, so it clears the handle's whole mirror.)
            let mut registry = stores();
            match registry.get_mut(&bm) {
                Some(store) => store.mapped.clear(),
                None => {}
            }
            return GN_OK;
        }
        if subs.is_null() {
            return illegal_arg("null mapped sub-block array");
        }
        if subs as usize % std::mem::align_of::<GnMemMappedSub>() != 0 {
            return illegal_arg("misaligned mapped sub-block array");
        }
        // Safety: checked non-NULL, aligned, and count bounded above.
        let raw = unsafe { slice::from_raw_parts(subs, count) };
        for record in raw {
            if let Err(code) = validate_record(record) {
                return code;
            }
        }
        let mut registry = stores();
        let store = registry.entry(bm).or_default();
        for record in raw {
            let block_records = store.mapped.entry(record.block_id).or_default();
            // Identity is (block_id, sub_offset): replace in place.
            match block_records
                .iter_mut()
                .find(|existing| existing.sub_offset == record.sub_offset)
            {
                Some(existing) => *existing = *record,
                None => block_records.push(*record),
            }
        }
        GN_OK
    })
}

/* ------------------------------------------------------------------ *
 * Resolve / unmap (standalone entry points)
 * ------------------------------------------------------------------ */

/// Resolve a mapped view offset to its terminal source address.
///
/// `block_id`/`offset` name the view byte; on success `*out_addr` /
/// `*out_space` receive the fully resolved source address (through any
/// mapped chain, cycle-checked). Unregistered is `-20`, an out-of-view or
/// overflowing map is `-23`, a cycle is `-21`; failures write nothing.
#[no_mangle]
pub extern "C" fn gn_mem_mapped_resolve(
    bm: u64,
    block_id: i32,
    offset: i64,
    out_addr: *mut i64,
    out_space: *mut u32,
) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if offset < 0 {
            return illegal_arg(&format!("negative mapped offset {}", offset));
        }
        if out_addr.is_null() || out_space.is_null() {
            return illegal_arg("null resolve output");
        }
        let mut stack = vec![block_id];
        let (space_id, address) = match resolve_inner(bm, block_id, offset, &mut stack) {
            Ok(pair) => pair,
            Err(code) => return code,
        };
        // Safety: both outputs were checked non-NULL above.
        unsafe {
            *out_addr = address;
            *out_space = space_id;
        }
        GN_OK
    })
}

/// Reverse-map a source byte back to its view position inside `block_id`'s
/// mapped record (`skip_back` is the oracle's flag).
///
/// `src_offset` is relative to the record's source range start (the offset
/// the oracle's `getMappedAddress` consumes). A source byte with no view
/// owner — a skipped copy at the view tail — is `-20` and writes nothing;
/// negative offsets are `-2`; an unregistered block is `-20`.
#[no_mangle]
pub extern "C" fn gn_mem_mapped_unmap(
    bm: u64,
    block_id: i32,
    src_offset: i64,
    skip_back: i32,
    out_block_offset: *mut i64,
) -> i32 {
    ffi_body!({
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if src_offset < 0 {
            return illegal_arg(&format!("negative mapped source offset {}", src_offset));
        }
        if out_block_offset.is_null() {
            return illegal_arg("null unmap output");
        }
        let records = mapped_records(bm, block_id);
        if records.is_empty() {
            return unsupported(&format!("block {} has no mapped registration", block_id));
        }
        // The record whose source range owns this byte: the first (lowest
        // sub_offset) byte-mapped record satisfied by the reverse map. For
        // the single-record blocks this ABI serves today that is the only
        // record; multiple records are tried in view order and the first
        // that accepts the byte wins.
        let mut ordered: Vec<GnMemMappedSub> = records.clone();
        ordered.sort_by_key(|record| record.sub_offset);
        let mut last_err: i32 = GN_MEM_MAPPED_UNSUPPORTED;
        for record in &ordered {
            if record.kind != 1 {
                continue;
            }
            match unmap_offset(record, src_offset, skip_back != 0) {
                Ok(view_off) => {
                    let block_offset = record.sub_offset + view_off;
                    // Safety: checked non-NULL above.
                    unsafe { *out_block_offset = block_offset };
                    return GN_OK;
                }
                Err(code) => last_err = code,
            }
        }
        last_err
    })
}

/* ------------------------------------------------------------------ *
 * Standalone mapped get/put (plan-before-copy, same discipline as ffi_mem)
 * ------------------------------------------------------------------ */

/// Read `len` view bytes of `block_id` at `offset` through the registered
/// mapped record, returning the byte count or a negative code.
///
/// Byte-mapped reads clamp at the view end like the oracle's `getBytes`
/// (`Math.min`): an offset at/past the end serves 0. Bit-mapped reads are
/// all-or-nothing: any source byte past the source block's end is `-23`
/// with `dst` untouched.
#[no_mangle]
pub extern "C" fn gn_mem_mapped_get(
    bm: u64,
    block_id: i32,
    offset: i64,
    dst: *mut u8,
    len: i64,
) -> i64 {
    match catch_unwind(AssertUnwindSafe(|| {
        mapped_get_checked(bm, block_id, offset, dst, len)
    })) {
        Ok(count) => count,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            GN_E_INTERNAL as i64
        }
    }
}

/// Body of [`gn_mem_mapped_get`], inside the panic guard.
fn mapped_get_checked(bm: u64, block_id: i32, offset: i64, dst: *mut u8, len: i64) -> i64 {
    if let Err(code) = check_handle(bm) {
        return code as i64;
    }
    if offset < 0 {
        return illegal_arg(&format!("negative mapped offset {}", offset)) as i64;
    }
    if len < 0 {
        return illegal_arg(&format!("negative mapped length {}", len)) as i64;
    }
    if len == 0 {
        return 0;
    }
    if dst.is_null() {
        return illegal_arg("null mapped destination buffer") as i64;
    }
    // Alignment: the mapped read copies bytewise into a caller-owned slice
    // formed here, so no ABI alignment requirement applies (unlike
    // `gn_mem_get_into`, whose machine-word copy needs one).
    let records = mapped_records(bm, block_id);
    let record = match covering_record(&records, offset) {
        Some(record) => record,
        None => {
            if records.is_empty() {
                return unsupported(&format!("block {} has no mapped registration", block_id))
                    as i64;
            }
            // The oracle clamps `getBytes` at the sub-block end: a read that
            // starts at (or past) the view end copies zero bytes.
            return 0;
        }
    };
    // Safety: dst was checked non-NULL and len >= 0; the caller promised
    // `len` writable bytes.
    let dst_slice = unsafe { slice::from_raw_parts_mut(dst, len as usize) };
    if record.kind == 0 {
        bit_get(bm, block_id, &record, offset, dst_slice)
    } else {
        byte_get(bm, block_id, &record, offset, dst_slice)
    }
}

/// Write `len` view bytes of `block_id` at `offset` through the registered
/// mapped record, returning the byte count or a negative code.
///
/// Byte-mapped writes are all-or-nothing at the plan stage (a view overrun
/// is `-23`, like the resolve surface), bit-mapped writes likewise: every
/// touched source byte is validated in bounds before the first store.
#[no_mangle]
pub extern "C" fn gn_mem_mapped_put(
    bm: u64,
    block_id: i32,
    offset: i64,
    src: *const u8,
    len: i64,
) -> i64 {
    match catch_unwind(AssertUnwindSafe(|| {
        mapped_put_checked(bm, block_id, offset, src, len)
    })) {
        Ok(count) => count,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            GN_E_INTERNAL as i64
        }
    }
}

/// Body of [`gn_mem_mapped_put`], inside the panic guard.
fn mapped_put_checked(bm: u64, block_id: i32, offset: i64, src: *const u8, len: i64) -> i64 {
    if let Err(code) = check_handle(bm) {
        return code as i64;
    }
    if offset < 0 {
        return illegal_arg(&format!("negative mapped offset {}", offset)) as i64;
    }
    if len < 0 {
        return illegal_arg(&format!("negative mapped length {}", len)) as i64;
    }
    if len == 0 {
        return 0;
    }
    if src.is_null() {
        return illegal_arg("null mapped source buffer") as i64;
    }
    let records = mapped_records(bm, block_id);
    let record = match covering_record(&records, offset) {
        Some(record) => record,
        None => {
            return unsupported(&format!(
                "block {} has no mapped registration covering offset {}",
                block_id, offset
            )) as i64
        }
    };
    // Safety: src was checked non-NULL and len >= 0; the caller promised
    // `len` readable bytes.
    let src_slice = unsafe { slice::from_raw_parts(src, len as usize) };
    if record.kind == 0 {
        bit_put(bm, block_id, &record, offset, src_slice)
    } else {
        byte_put(bm, block_id, &record, offset, src_slice)
    }
}

/* ------------------------------------------------------------------ *
 * Byte-mapped transfer
 * ------------------------------------------------------------------ */

/// The source block a record maps into, resolved through the address index.
/// `None` is the oracle's "No memory at address" — `-23` at this layer.
fn source_hit(bm: u64, record: &GnMemMappedSub) -> Result<(i32, i64), i32> {
    match find_block_for_read(bm, record.source_space_id, record.source_base) {
        Some(hit) => Ok((hit.block_id, hit.block_offset)),
        None => Err(overflow(&format!(
            "mapped source base {} in space {} is outside every source block",
            record.source_base, record.source_space_id
        ))),
    }
}

/// `GN_MEM_UNAVAILABLE` (`ffi_mem`): the bytes are this block's, but the
/// registered mapped source cannot be reached right now. Mirrored here
/// because `ffi_mem`'s constant is private (the `GN_MEM_BAD_HANDLE` pattern).
const GN_MEM_UNAVAILABLE: i32 = -13;

/// `GN_MEM_UNAVAILABLE` with the reason published through `gn_last_error`.
fn unavailable(msg: &str) -> i32 {
    set_err(msg, GN_MEM_UNAVAILABLE);
    GN_MEM_UNAVAILABLE
}

/// Whether a registered mapped record may serve `len` bytes of `block_id`'s
/// view starting at block-relative `span_offset` (T1 LS-1 C5c `plan_spans`
/// gate).
///
/// The image kind is authoritative for *which* sub-block is mapped; this
/// check only asks whether the shell's registration covers the whole span:
/// a byte-mapped record spans `sub_length` view bytes, a bit-mapped record
/// spans [`bit_length`] view bits, and a hit must lie inside one record
/// whose `sub_offset` matches the span's sub-block. An unregistered span
/// stays `-12` (OQ-9①); a registered span whose source is gone answers
/// `-13` at copy time, not here.
pub(crate) fn mapped_span_covered(bm: u64, block_id: i32, span_offset: i64, len: i64) -> bool {
    let records = mapped_records(bm, block_id);
    records.iter().any(|record| {
        let width = if record.kind == 0 {
            bit_length(record)
        } else {
            record.sub_length
        };
        span_offset >= record.sub_offset
            && span_offset
                .checked_add(len)
                .is_some_and(|end| end <= record.sub_offset + width)
    })
}

/// Length of one mapped record's view in the units its span counts:
/// view bytes for byte-mapped, view bits for bit-mapped.
///
/// `pub(crate)` so `plan_spans` can run the same width rule while it
/// already holds the registry lock (calling [`mapped_span_covered`]
/// there would re-lock the non-reentrant mutex and deadlock).
pub(crate) fn mapped_record_width(record: &GnMemMappedSub) -> i64 {
    if record.kind == 0 {
        bit_length(record)
    } else {
        record.sub_length
    }
}

/// The record covering block-relative `offset`, with the mapped-span
/// (bit-aware) width rather than the standalone entries' `sub_length` rule
/// in [`covering_record`]: a bit-mapped record whose `sub_length` counts
/// bytes covers `bit_length` offsets, not `sub_length`.
fn covering_span_record(records: &[GnMemMappedSub], offset: i64) -> Option<GnMemMappedSub> {
    records.iter().copied().find(|record| {
        offset >= record.sub_offset
            && offset
                < record
                    .sub_offset
                    .saturating_add(mapped_record_width(record))
    })
}

/// Enter `(block_id, sub_offset)` on the caller-held mapped cycle stack.
/// Re-entry is `-21` (OQ-8: every mapped kind reports the cycle uniformly).
/// The frame is popped by the caller when the copy is done, so sibling
/// spans of one request never false-positive.
fn push_mapped_frame(
    stack: &mut Vec<(i32, i64)>,
    block_id: i32,
    sub_offset: i64,
) -> Result<(), i32> {
    if stack.contains(&(block_id, sub_offset)) {
        return Err(cycle(&format!(
            "cyclic mapped access through block {} sub-block at offset {}",
            block_id, sub_offset
        )));
    }
    stack.push((block_id, sub_offset));
    Ok(())
}

/// Read one mapped span (`dst.len()` view bytes/bits at block-relative
/// `span_offset` of `block_id`) through its registered record (T1 LS-1 C5c).
/// Returns the byte count served, or a negative code: `-13` when the
/// registered source block is missing (OQ-9④), `-21` on a cycle, `-23` on
/// overflow. The source read recurses into the source block's own
/// `plan_read`/`write_spans_stack` with the same stack; direct chain reads
/// are never taken.
pub(crate) fn mapped_read_into(
    bm: u64,
    block_id: i32,
    span_offset: i64,
    dst: &mut [u8],
    stack: &mut Vec<(i32, i64)>,
) -> Result<i64, i32> {
    let records = mapped_records(bm, block_id);
    let record = match covering_span_record(&records, span_offset) {
        Some(record) => record,
        None => {
            return Err(unavailable(&format!(
                "block {} offset {} is a mapped sub-block with no registration covering it",
                block_id, span_offset
            )))
        }
    };
    // Registered but source block gone: -13 (OQ-9④), the single-block
    // surface's "these are this block's bytes, native cannot reach them".
    let present = find_block_for_read(bm, record.source_space_id, record.source_base).is_some();
    if !present {
        return Err(unavailable(&format!(
            "mapped source address {} in space {} of block {} at offset {} is outside every source block",
            record.source_base, record.source_space_id, block_id, span_offset
        )));
    }
    let served = if record.kind == 0 {
        bit_get_stack(bm, block_id, &record, span_offset, dst, stack)
    } else {
        byte_get_stack(bm, block_id, &record, span_offset, dst, stack)
    };
    if served < 0 {
        Err(served as i32)
    } else {
        Ok(served)
    }
}

/// Write one mapped span (`src` view bytes/bits at block-relative
/// `span_offset` of `block_id`) through its registered record (T1 LS-1 C5c).
/// The mirror of [`mapped_read_into`]: `-13` when the registered source
/// block is missing, `-21` on a cycle, `-23` on overflow; the source write
/// recurses into the source block's own `plan_write`/`put_spans_stack`.
pub(crate) fn mapped_write_from(
    bm: u64,
    block_id: i32,
    span_offset: i64,
    src: &[u8],
    stack: &mut Vec<(i32, i64)>,
) -> Result<i64, i32> {
    let records = mapped_records(bm, block_id);
    let record = match covering_span_record(&records, span_offset) {
        Some(record) => record,
        None => {
            return Err(unavailable(&format!(
                "block {} offset {} is a mapped sub-block with no registration covering it",
                block_id, span_offset
            )))
        }
    };
    let present = find_block_for_read(bm, record.source_space_id, record.source_base).is_some();
    if !present {
        return Err(unavailable(&format!(
            "mapped source address {} in space {} of block {} at offset {} is outside every source block",
            record.source_base, record.source_space_id, block_id, span_offset
        )));
    }
    let stored = if record.kind == 0 {
        bit_put_stack(bm, block_id, &record, span_offset, src, stack)
    } else {
        byte_put_stack(bm, block_id, &record, span_offset, src, stack)
    };
    if stored < 0 {
        Err(stored as i32)
    } else {
        Ok(stored)
    }
}

/// The servable prefix of a mapped read window whose source is missing
/// (T1 LS-1 C5c cross-block read, OQ-9④): `Some(n)` with `0 <= n < len`
/// when the window starting at block-relative `offset` of `block_id` is
/// covered by a registered mapped record whose forward-mapped source runs
/// out — `n` view units are servable before the first failing mapped
/// address. `None` when the window is not such a mapped window (the caller
/// keeps its existing status dispatch).
pub(crate) fn mapped_missing_prefix(bm: u64, block_id: i32, offset: i64, len: i64) -> Option<i64> {
    let records = mapped_records(bm, block_id);
    let record = covering_span_record(&records, offset)?;
    let (src_block, src_base_off) = match source_hit(bm, &record) {
        Ok(pair) => pair,
        Err(_) => return Some(0),
    };
    let extent = stores()
        .get(&bm)
        .and_then(|store| store.images.get(&src_block))
        .map(|image| image.byte_len())?;
    let avail_end = extent - src_base_off;
    if record.kind == 0 {
        let bits = bit_length(&record);
        let view_off = offset - record.sub_offset;
        if view_off < 0 || view_off >= bits {
            return None;
        }
        let want = len.min(bits - view_off);
        let first_byte = view_off / 8;
        let last_byte = (view_off + want - 1) / 8;
        if last_byte < avail_end {
            return None;
        }
        if first_byte >= avail_end {
            return Some(0);
        }
        return Some(((avail_end - first_byte) * 8 - (view_off % 8)).min(want));
    }
    let view_off = offset - record.sub_offset;
    if view_off < 0 || view_off >= record.sub_length {
        return None;
    }
    let want = len.min(record.sub_length - view_off);
    for i in 0..want {
        let source_off = match map_offset(&record, view_off + i) {
            Ok(value) => value,
            Err(_) => return Some(i),
        };
        if add_no_wrap(record.source_base, source_off).is_err() || source_off >= avail_end {
            return Some(i);
        }
    }
    None
}

/// Stack-carrying byte-mapped read: mirrors C5a `byte_get` (every position
/// planned before `dst` moves) but recurses through
/// `write_spans_stack` so cycles surface at `(block, sub_offset)` grain.
fn byte_get_stack(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    dst: &mut [u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    push_mapped_frame(stack, block_id, record.sub_offset).map_or_else(
        |code| code as i64,
        |()| {
            let served = byte_get_stack_inner(bm, block_id, record, offset, dst, stack);
            stack.pop();
            served
        },
    )
}

fn byte_get_stack_inner(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    dst: &mut [u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    let _ = block_id;
    let view_off = offset - record.sub_offset;
    let view_end = record.sub_length;
    if view_off >= view_end {
        return 0;
    }
    let want = (dst.len() as i64).min(view_end - view_off);
    if want <= 0 {
        return 0;
    }
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return unavailable(&format!("mapped source: {}", code)) as i64,
    };
    let mut positions: Vec<i64> = Vec::with_capacity(want as usize);
    for i in 0..want {
        let source_off = match map_offset(record, view_off + i) {
            Ok(value) => value,
            Err(code) => return code as i64,
        };
        if record.source_base.checked_add(source_off).is_none()
            || record.source_base.checked_add(source_off).unwrap() < 0
        {
            return overflow("mapped address overflow") as i64;
        }
        positions.push(src_base_off + source_off);
    }
    let first = positions[0];
    let last = positions[positions.len() - 1];
    let span_len = last - first + 1;
    let spans = match plan_read(bm, src_block, first, span_len) {
        Ok(spans) => spans,
        Err(code) => return code as i64,
    };
    let planned: i64 = spans.iter().map(|span| span.len).sum();
    if planned < span_len {
        return overflow(&format!(
            "mapped source range runs past source block {} end",
            src_block
        )) as i64;
    }
    let mut staging = vec![0u8; span_len as usize];
    if let Err(code) = write_spans_stack(bm, src_block, &spans, &mut staging, stack) {
        return code as i64;
    }
    for (i, &pos) in positions.iter().enumerate() {
        dst[i] = staging[(pos - first) as usize];
    }
    want
}

/// Stack-carrying byte-mapped write: mirrors C5a `byte_put` (every position
/// planned before the first store) through `put_spans_stack`.
fn byte_put_stack(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    src: &[u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    push_mapped_frame(stack, block_id, record.sub_offset).map_or_else(
        |code| code as i64,
        |()| {
            let stored = byte_put_stack_inner(bm, block_id, record, offset, src, stack);
            stack.pop();
            stored
        },
    )
}

fn byte_put_stack_inner(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    src: &[u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    let _ = block_id;
    let view_off = offset - record.sub_offset;
    let want = src.len() as i64;
    if view_off
        .checked_add(want)
        .map_or(true, |end| end > record.sub_length)
    {
        return overflow(&format!(
            "mapped write of {} byte(s) at view offset {} crosses the sub-block end {}",
            want, view_off, record.sub_length
        )) as i64;
    }
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return unavailable(&format!("mapped source: {}", code)) as i64,
    };
    let mut positions: Vec<i64> = Vec::with_capacity(want as usize);
    for i in 0..want {
        let source_off = match map_offset(record, view_off + i) {
            Ok(value) => value,
            Err(code) => return code as i64,
        };
        if record.source_base.checked_add(source_off).is_none()
            || record.source_base.checked_add(source_off).unwrap() < 0
        {
            return overflow("mapped address overflow") as i64;
        }
        positions.push(src_base_off + source_off);
    }
    for (i, &pos) in positions.iter().enumerate() {
        let targets = match plan_write(bm, src_block, pos, 1) {
            Ok(targets) => targets,
            Err(code) => return code as i64,
        };
        if targets.iter().map(|target| target.span.len).sum::<i64>() < 1 {
            return overflow(&format!(
                "mapped source position {} is past source block {} end",
                pos, src_block
            )) as i64;
        }
        if let Err(code) = put_spans_stack(bm, src_block, &targets, &src[i..i + 1], stack) {
            return code as i64;
        }
    }
    want
}

/// Stack-carrying bit-mapped read: `bit_get` through `write_spans_stack`.
fn bit_get_stack(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    dst: &mut [u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    push_mapped_frame(stack, block_id, record.sub_offset).map_or_else(
        |code| code as i64,
        |()| {
            let served = bit_get_stack_inner(bm, block_id, record, offset, dst, stack);
            stack.pop();
            served
        },
    )
}

fn bit_get_stack_inner(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    dst: &mut [u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    let _ = block_id;
    let bits = bit_length(record);
    let view_off = offset - record.sub_offset;
    if view_off >= bits {
        return 0;
    }
    let want = (dst.len() as i64).min(bits - view_off);
    if want <= 0 {
        return 0;
    }
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return unavailable(&format!("mapped source: {}", code)) as i64,
    };
    let first_byte = view_off / 8;
    let last_byte = (view_off + want - 1) / 8;
    let byte_len = last_byte - first_byte + 1;
    if add_no_wrap(record.source_base, first_byte).is_err()
        || add_no_wrap(record.source_base, last_byte).is_err()
    {
        return overflow("bit-mapped source address overflow") as i64;
    }
    let first_pos = src_base_off + first_byte;
    let spans = match plan_read(bm, src_block, first_pos, byte_len) {
        Ok(spans) => spans,
        Err(code) => return code as i64,
    };
    let planned: i64 = spans.iter().map(|span| span.len).sum();
    if planned < byte_len {
        return overflow(&format!(
            "bit-mapped source range runs past source block {} end",
            src_block
        )) as i64;
    }
    let mut staging = vec![0u8; byte_len as usize];
    if let Err(code) = write_spans_stack(bm, src_block, &spans, &mut staging, stack) {
        return code as i64;
    }
    for i in 0..want {
        let bit = view_off + i;
        let byte = staging[((bit / 8) - first_byte) as usize];
        dst[i as usize] = (byte >> (bit % 8)) & 0x01;
    }
    want
}

/// Stack-carrying bit-mapped write: `bit_put` through `put_spans_stack`.
fn bit_put_stack(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    src: &[u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    push_mapped_frame(stack, block_id, record.sub_offset).map_or_else(
        |code| code as i64,
        |()| {
            let stored = bit_put_stack_inner(bm, block_id, record, offset, src, stack);
            stack.pop();
            stored
        },
    )
}

fn bit_put_stack_inner(
    bm: u64,
    block_id: i32,
    record: &GnMemMappedSub,
    offset: i64,
    src: &[u8],
    stack: &mut Vec<(i32, i64)>,
) -> i64 {
    let _ = block_id;
    let bits = bit_length(record);
    let view_off = offset - record.sub_offset;
    let want = src.len() as i64;
    if want == 0 {
        return 0;
    }
    if view_off.checked_add(want).map_or(true, |end| end > bits) {
        return overflow(&format!(
            "bit-mapped write of {} bit(s) at view offset {} crosses the sub-block end {} bits",
            want, view_off, bits
        )) as i64;
    }
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return unavailable(&format!("mapped source: {}", code)) as i64,
    };
    let first_byte = view_off / 8;
    let last_byte = (view_off + want - 1) / 8;
    let byte_len = last_byte - first_byte + 1;
    if add_no_wrap(record.source_base, first_byte).is_err()
        || add_no_wrap(record.source_base, last_byte).is_err()
    {
        return overflow("bit-mapped source address overflow") as i64;
    }
    let first_pos = src_base_off + first_byte;
    let spans = match plan_read(bm, src_block, first_pos, byte_len) {
        Ok(spans) => spans,
        Err(code) => return code as i64,
    };
    let planned: i64 = spans.iter().map(|span| span.len).sum();
    if planned < byte_len {
        return overflow(&format!(
            "bit-mapped source range runs past source block {} end",
            src_block
        )) as i64;
    }
    let mut staging = vec![0u8; byte_len as usize];
    if let Err(code) = write_spans_stack(bm, src_block, &spans, &mut staging, stack) {
        return code as i64;
    }
    for i in 0..want {
        let bit = view_off + i;
        let index = ((bit / 8) - first_byte) as usize;
        let mask: u8 = 1 << (bit % 8);
        if src[i as usize] != 0 {
            staging[index] |= mask;
        } else {
            staging[index] &= !mask;
        }
    }
    let targets = match plan_write(bm, src_block, first_pos, byte_len) {
        Ok(targets) => targets,
        Err(code) => return code as i64,
    };
    if let Err(code) = put_spans_stack(bm, src_block, &targets, &staging, stack) {
        return code as i64;
    }
    want
}

/// Byte-mapped read: gather each view byte from its forward-mapped source
/// position. The view end clamps the request (the oracle's `getBytes`
/// `Math.min`); a forward map past the source block's end is `-23`.
///
/// The copy itself goes through the ordinary block read path
/// (`plan_read` + `write_spans`) on the source block, so chain faults keep
/// the mem namespace's `-13` semantics.
fn byte_get(bm: u64, _block_id: i32, record: &GnMemMappedSub, offset: i64, dst: &mut [u8]) -> i64 {
    let view_off = offset - record.sub_offset;
    let view_end = record.sub_length;
    if view_off >= view_end {
        return 0;
    }
    let want = (dst.len() as i64).min(view_end - view_off);
    // Cycle check on this record alone: its source range must not resolve
    // back into the queried block (the mutual case is caught by the stack
    // in `resolve_inner`; a direct self-map is the one-step case here).
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return code as i64,
    };
    if let Err(code) = source_chain_guard(bm, _block_id, offset, src_block, src_base_off) {
        return code as i64;
    }
    // Plan every source byte first: any forward map past the source block
    // end (or past addNoWrap) refuses the whole read before dst moves.
    let mut positions: Vec<i64> = Vec::with_capacity(want as usize);
    for i in 0..want {
        let source_off = match map_offset(record, view_off + i) {
            Ok(value) => value,
            Err(code) => return code as i64,
        };
        let _ = add_no_wrap(record.source_base, source_off);
        // `map_offset` succeeded; the no-wrap check mirrors the oracle's
        // `mappedAddress.addNoWrap(...)` and its failure is -23 as well.
        if record.source_base.checked_add(source_off).is_none()
            || record.source_base.checked_add(source_off).unwrap() < 0
        {
            return overflow("mapped address overflow") as i64;
        }
        let block_pos = src_base_off + source_off;
        positions.push(block_pos);
    }
    // Read the touched source range in one plan: from the first position,
    // `want` source bytes may span skipped copies, so read
    // [first, last] and pick. The source block's own plan clamps at its end,
    // so the explicit end check below is what refuses a tail overrun.
    let first = positions[0];
    let last = positions[positions.len() - 1];
    let span_len = last - first + 1;
    let spans = match plan_read(bm, src_block, first, span_len) {
        Ok(spans) => spans,
        Err(code) => return code as i64,
    };
    // plan_read clamped at the source block end; a short plan means the
    // forward map ran past it.
    let planned: i64 = spans.iter().map(|span| span.len).sum();
    if planned < span_len {
        return overflow(&format!(
            "mapped source range runs past source block {} end",
            src_block
        )) as i64;
    }
    let mut staging = vec![0u8; span_len as usize];
    if let Err(code) = write_spans(bm, src_block, &spans, &mut staging) {
        return code as i64;
    }
    for (i, &pos) in positions.iter().enumerate() {
        dst[i] = staging[(pos - first) as usize];
    }
    want
}

/// C5a standalone-entry chain guard, kept verbatim for the `gn_mem_mapped_*`
/// surface: a non-cyclic chain into another mapped block is not served by
/// the standalone transfer path (its source read would land on a mapped
/// span of the source block, which the old `write_spans` could not serve);
/// the kernel path (`*_stack`) recurses instead. Since C5c the old
/// `write_spans`/`put_spans` serve mapped spans through the `*_stack`
/// helpers, so this guard now only catches a direct self-map for the
/// standalone entry (`resolve_inner` bound) — the chained case resolves
/// through the stack on the kernel path.
fn source_chain_guard(
    bm: u64,
    block_id: i32,
    offset: i64,
    src_block: i32,
    src_base_off: i64,
) -> Result<(), i32> {
    if covering_record(&mapped_records(bm, src_block), src_base_off).is_none() {
        return Ok(());
    }
    let mut stack = vec![block_id];
    match resolve_inner(bm, block_id, offset, &mut stack) {
        Ok(_) => Err(unsupported("chained mapped access is not served until C5c")),
        Err(code) => Err(code),
    }
}

/// Byte-mapped write: scatter each view byte to its forward-mapped source
/// position. Non-mapped copies (the skipped source bytes) are untouched —
/// the oracle writes only the mapped positions (`putBytes` walks
/// `getMappedSourceAddress` per byte).
fn byte_put(bm: u64, _block_id: i32, record: &GnMemMappedSub, offset: i64, src: &[u8]) -> i64 {
    let view_off = offset - record.sub_offset;
    // All-or-nothing at the view end (the resolve surface's rule): a write
    // that would cross the view end is -23, unlike the read-side clamp.
    let want = src.len() as i64;
    if view_off
        .checked_add(want)
        .map_or(true, |end| end > record.sub_length)
    {
        return overflow(&format!(
            "mapped write of {} byte(s) at view offset {} crosses the sub-block end {}",
            want, view_off, record.sub_length
        )) as i64;
    }
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return code as i64,
    };
    if src_block == _block_id {
        return cycle(&format!("cyclic mapped access through block {}", _block_id)) as i64;
    }
    // Plan stage: every position must exist before the first store, so a
    // refused write leaves the source untouched.
    let mut positions: Vec<i64> = Vec::with_capacity(want as usize);
    for i in 0..want {
        let source_off = match map_offset(record, view_off + i) {
            Ok(value) => value,
            Err(code) => return code as i64,
        };
        if record.source_base.checked_add(source_off).is_none()
            || record.source_base.checked_add(source_off).unwrap() < 0
        {
            return overflow("mapped address overflow") as i64;
        }
        positions.push(src_base_off + source_off);
    }
    // Store through the ordinary write path, one single-byte target per
    // position: plan_write refuses what cannot be stored (uninitialized
    // source bytes, unrecorded FileBytes layers) with the mem namespace's
    // codes, before any byte moves for that target.
    for (i, &pos) in positions.iter().enumerate() {
        let targets = match plan_write(bm, src_block, pos, 1) {
            Ok(targets) => targets,
            Err(code) => return code as i64,
        };
        if targets.iter().map(|target| target.span.len).sum::<i64>() < 1 {
            return overflow(&format!(
                "mapped source position {} is past source block {} end",
                pos, src_block
            )) as i64;
        }
        if let Err(code) = put_spans(bm, src_block, &targets, &src[i..i + 1]) {
            return code as i64;
        }
    }
    want
}

/* ------------------------------------------------------------------ *
 * Bit-mapped transfer (LSB-first; oracle `getBitOverlayByte`/`doPutByte`)
 * ------------------------------------------------------------------ */

/// Read `len` view bytes (bits) at `offset`: bit `i` of the result is view
/// bit `offset + i`, produced LSB-first from the source byte that holds it.
///
/// All-or-nothing: the whole touched source range is validated against the
/// source block end before `dst` moves, so a runaway read is `-23` with the
/// destination untouched (the oracle surfaces address overflow the same
/// way, minus its swallowed-catch quirks — M-DEC-7). The view end clamps
/// the request like the byte path's `Math.min`, except that a request
/// starting inside the view and running past the *source* extent is `-23`.
fn bit_get(bm: u64, _block_id: i32, record: &GnMemMappedSub, offset: i64, dst: &mut [u8]) -> i64 {
    let bits = bit_length(record);
    let view_off = offset - record.sub_offset;
    if view_off >= bits {
        return 0;
    }
    let want = (dst.len() as i64).min(bits - view_off);
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return code as i64,
    };
    if src_block == _block_id {
        return cycle(&format!("cyclic mapped access through block {}", _block_id)) as i64;
    }
    let first_byte = view_off / 8;
    let last_byte = (view_off + want - 1) / 8;
    let byte_len = last_byte - first_byte + 1;
    // addNoWrap on both ends of the touched source range.
    if add_no_wrap(record.source_base, first_byte).is_err()
        || add_no_wrap(record.source_base, last_byte).is_err()
    {
        return overflow("bit-mapped source address overflow") as i64;
    }
    let first_pos = src_base_off + first_byte;
    let spans = match plan_read(bm, src_block, first_pos, byte_len) {
        Ok(spans) => spans,
        Err(code) => return code as i64,
    };
    let planned: i64 = spans.iter().map(|span| span.len).sum();
    if planned < byte_len {
        return overflow(&format!(
            "bit-mapped source range runs past source block {} end",
            src_block
        )) as i64;
    }
    let mut staging = vec![0u8; byte_len as usize];
    if let Err(code) = write_spans(bm, src_block, &spans, &mut staging) {
        return code as i64;
    }
    for i in 0..want {
        let bit = view_off + i;
        let byte = staging[((bit / 8) - first_byte) as usize];
        dst[i as usize] = (byte >> (bit % 8)) & 0x01;
    }
    want
}

/// Write `len` view bytes (bits) at `offset`: a nonzero input byte sets the
/// bit, zero clears it, all other bits preserved (`doPutByte`).
///
/// All-or-nothing at the plan stage: the touched source bytes are read
/// first (validating the whole range against the source block end), the new
/// bytes are computed in staging, and only then stored through the ordinary
/// write path — so a refused write leaves the source untouched.
fn bit_put(bm: u64, _block_id: i32, record: &GnMemMappedSub, offset: i64, src: &[u8]) -> i64 {
    let bits = bit_length(record);
    let view_off = offset - record.sub_offset;
    let want = src.len() as i64;
    if view_off.checked_add(want).map_or(true, |end| end > bits) {
        return overflow(&format!(
            "bit-mapped write of {} bit(s) at view offset {} crosses the sub-block end {} bits",
            want, view_off, bits
        )) as i64;
    }
    let (src_block, src_base_off) = match source_hit(bm, record) {
        Ok(pair) => pair,
        Err(code) => return code as i64,
    };
    if src_block == _block_id {
        return cycle(&format!("cyclic mapped access through block {}", _block_id)) as i64;
    }
    let first_byte = view_off / 8;
    let last_byte = (view_off + want - 1) / 8;
    let byte_len = last_byte - first_byte + 1;
    if add_no_wrap(record.source_base, first_byte).is_err()
        || add_no_wrap(record.source_base, last_byte).is_err()
    {
        return overflow("bit-mapped source address overflow") as i64;
    }
    let first_pos = src_base_off + first_byte;
    let spans = match plan_read(bm, src_block, first_pos, byte_len) {
        Ok(spans) => spans,
        Err(code) => return code as i64,
    };
    let planned: i64 = spans.iter().map(|span| span.len).sum();
    if planned < byte_len {
        return overflow(&format!(
            "bit-mapped source range runs past source block {} end",
            src_block
        )) as i64;
    }
    let mut staging = vec![0u8; byte_len as usize];
    if let Err(code) = write_spans(bm, src_block, &spans, &mut staging) {
        return code as i64;
    }
    for i in 0..want {
        let bit = view_off + i;
        let index = ((bit / 8) - first_byte) as usize;
        let mask: u8 = 1 << (bit % 8);
        if src[i as usize] != 0 {
            staging[index] |= mask;
        } else {
            staging[index] &= !mask;
        }
    }
    let targets = match plan_write(bm, src_block, first_pos, byte_len) {
        Ok(targets) => targets,
        Err(code) => return code as i64,
    };
    if let Err(code) = put_spans(bm, src_block, &targets, &staging) {
        return code as i64;
    }
    want
}
