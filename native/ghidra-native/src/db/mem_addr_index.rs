//! `GnMemAddr*` C ABI: A03 address -> block resolution, addrSet view and
//! invalidation (T1 LS-1 U2).
//!
//! The kernel holds a sorted index of block address facts pushed by the caller;
//! it never walks `MemoryBlockDB` tables and never derives address-map keys.
//! `gn_mem_set_addr_index` atomically replaces the whole index plus its
//! coalesced `allAddrSet` view; `gn_mem_find_block`, `gn_mem_addr_set_ranges` and
//! `gn_mem_addr_index_generation` are read-only over that snapshot.
//! `gn_mem_invalidate_cache` is the only invalidation entrance; `all == 0` is
//! deliberately a *full* clear, matching Java `MemoryMapDB.invalidateCache`.
//!
//! Signedness is a caller fact carried in `GnMemBlockDesc.flags` bit2: the
//! kernel compares with `i64` ordering for signed spaces and `u64` ordering for
//! unsigned spaces, never infers it from `space_id`, and keeps half-open
//! `[base, base + length)` intervals without ever storing an end offset.

use std::mem::align_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{LazyLock, Mutex, MutexGuard};

use crate::db::ffi_bmgr::with_bm;
use crate::{set_err, GN_E_INTERNAL, GN_OK};

const GN_MEM_ILLEGAL_ARG: i32 = -2;
const GN_MEM_BAD_HANDLE: i32 = -1;

/// Caller fact: `MemoryBlockDB.isMapped()` (first sub-block is bit- or byte-mapped).
const FLAG_MAPPED: u32 = 0x1;
/// Caller fact: `MemoryBlockDB.isInitialized()` (first sub-block is initialized).
const FLAG_INITIALIZED: u32 = 0x2;
/// Caller fact: this space compares offsets with signed `Long.compare`.
const FLAG_SIGNED: u32 = 0x4;
/// Bits 0..=2 are defined; all higher bits are reserved and rejected.
const FLAGS_ALLOWED: u32 = 0x7;

/// One attached block's address facts (`ghidra_native_db.h` §U2, 32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemBlockDesc {
    pub block_id: i32,
    pub space_id: u32,
    pub base_offset: i64,
    pub length: u64,
    pub perm: u32,
    pub flags: u32,
}

/// Result of `gn_mem_find_block` (48 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemAddrBlock {
    pub found: u8,
    pub signed_space: u8,
    pub reserved0: u16,
    pub block_id: i32,
    pub space_id: u32,
    pub base_offset: i64,
    pub length: u64,
    pub block_offset: i64,
    pub perm: u32,
    pub flags: u32,
}

impl Default for GnMemAddrBlock {
    fn default() -> Self {
        Self {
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
        }
    }
}

/// One coalesced `allAddrSet` range (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnMemAddrRange {
    pub space_id: u32,
    pub reserved: i32,
    pub lo: i64,
    pub hi: i64,
    pub block_count: i32,
    pub reserved1: i32,
}

#[derive(Debug, Clone, Copy)]
struct Block {
    block_id: i32,
    space_id: u32,
    base: i64,
    length: u64,
    perm: u32,
    flags: u32,
    signed_space: bool,
}

impl Block {
    fn from_desc(desc: GnMemBlockDesc) -> Result<Self, &'static str> {
        if desc.length == 0 {
            return Err("addr index: block length must be > 0");
        }
        if desc.perm > 7 {
            return Err("addr index: permission bits must be <= 7");
        }
        if desc.flags & !FLAGS_ALLOWED != 0 {
            return Err("addr index: reserved flag bits are set");
        }
        if desc.length > i64::MAX as u64 {
            return Err("addr index: length exceeds signed range");
        }
        let len = desc.length as i64;
        // Half-open interval check without ever forming an end offset.
        // Signed spaces use i64 space; unsigned spaces use u64 space.
        let signed_space = desc.flags & FLAG_SIGNED != 0;
        if signed_space {
            if desc.base_offset.checked_add(len - 1).is_none() {
                return Err("addr index: block end overflows signed space");
            }
        } else {
            let base = desc.base_offset as u64;
            if base.checked_add(desc.length - 1).is_none() {
                return Err("addr index: block end overflows unsigned space");
            }
        }
        Ok(Self {
            block_id: desc.block_id,
            space_id: desc.space_id,
            base: desc.base_offset,
            length: desc.length,
            perm: desc.perm,
            flags: desc.flags,
            signed_space,
        })
    }

    fn hi(&self) -> i64 {
        // Computed only when a range snapshot is materialised, never stored.
        // Both branches are overflow-free because push-time validation proved
        // base + (length - 1) fits the caller's space (signed i64 or unsigned
        // u64). The subtraction runs first: `base + length` may be one past the
        // end of the space for a block that ends on the last representable
        // byte, and `hi()` must not panic on a layout `from_desc` accepted.
        if self.signed_space {
            self.base + (self.length as i64 - 1)
        } else {
            (self.base as u64 + (self.length - 1)) as i64
        }
    }
}

/// Whether `[prev_hi]` touches (contiguous) or overlaps `[next_lo]` in the
/// caller's space ordering — the `AddressSet.add(start,end)` merge condition.
/// `i128`/`u128` intermediates keep the `+1` from wrapping at either extreme.
fn touches_or_overlaps(prev_hi: i64, next_lo: i64, signed: bool) -> bool {
    if signed {
        (prev_hi as i128) + 1 >= next_lo as i128
    } else {
        (prev_hi as u64 as u128) + 1 >= next_lo as u64 as u128
    }
}

/// Whether two half-open blocks truly overlap (adjacency is allowed).
fn overlaps(prev_hi: i64, next_lo: i64, signed: bool) -> bool {
    if signed {
        prev_hi as i128 >= next_lo as i128
    } else {
        prev_hi as u64 as u128 >= next_lo as u64 as u128
    }
}

#[derive(Debug, Default)]
struct AddrIndex {
    generation: u64,
    blocks: Vec<Block>,
    ranges: Vec<GnMemAddrRange>,
}

static INDEXES: LazyLock<Mutex<std::collections::HashMap<u64, AddrIndex>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

fn indexes() -> MutexGuard<'static, std::collections::HashMap<u64, AddrIndex>> {
    INDEXES.lock().unwrap_or_else(|err| err.into_inner())
}

fn ffi_body<T: From<i32>>(body: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            T::from(GN_E_INTERNAL)
        }
    }
}

fn illegal(msg: &str) -> i32 {
    set_err(msg, GN_MEM_ILLEGAL_ARG);
    GN_MEM_ILLEGAL_ARG
}

fn bad_handle(bm: u64) -> i32 {
    set_err(
        &format!("invalid memory handle: {:#x}", bm),
        GN_MEM_BAD_HANDLE,
    );
    GN_MEM_BAD_HANDLE
}

fn check_handle(bm: u64) -> Result<(), i32> {
    match with_bm(bm, |_| Ok(())) {
        Ok(()) => Ok(()),
        Err(_) => Err(bad_handle(bm)),
    }
}

fn check_ptr<T>(ptr: *const T) -> bool {
    !ptr.is_null() && (ptr as usize) % align_of::<T>() == 0
}

/// Compare two offsets in the caller-declared space ordering.
fn offset_cmp(a: i64, b: i64, signed: bool) -> std::cmp::Ordering {
    if signed {
        a.cmp(&b)
    } else {
        (a as u64).cmp(&(b as u64))
    }
}

/// Strict `(space_id, base_offset)` order: no duplicates, no overlap.
fn ascending(a: &Block, b: &Block) -> bool {
    if a.space_id != b.space_id {
        a.space_id < b.space_id
    } else {
        offset_cmp(a.base, b.base, a.signed_space) == std::cmp::Ordering::Less
    }
}

/// Build the coalesced closed-interval view from an already sorted block list.
fn coalesce(blocks: &[Block]) -> Result<Vec<GnMemAddrRange>, &'static str> {
    let mut ranges: Vec<GnMemAddrRange> = Vec::new();
    for block in blocks {
        let lo = block.base;
        let hi = block.hi();
        if let Some(last) = ranges.last_mut() {
            // last.hi is computed in the same space ordering as lo.
            if last.space_id == block.space_id
                && touches_or_overlaps(last.hi, lo, block.signed_space)
            {
                // Ranges are closed intervals; keep the farthest endpoint in
                // the caller's ordering, never wrap through u64/i64.
                let extend = if block.signed_space {
                    (hi as i128) > (last.hi as i128)
                } else {
                    (hi as u64 as u128) > (last.hi as u64 as u128)
                };
                if extend {
                    last.hi = hi;
                }
                last.block_count += 1;
                continue;
            }
        }
        ranges.push(GnMemAddrRange {
            space_id: block.space_id,
            reserved: 0,
            lo,
            hi,
            block_count: 1,
            reserved1: 0,
        });
    }
    let _ = ranges;
    Ok(ranges)
}

/// C11 (A02): register one block in the address index so a freshly created
/// block's range joins `allAddrSet` without waiting for the shell's next
/// `gn_mem_set_addr_index` push.
///
/// The descriptor is validated exactly like the whole-set push
/// ([`Block::from_desc`]), a duplicate block id or an overlap with a
/// registered block is refused, and the coalesced range view plus the
/// generation are rebuilt from the same primitives. A refused descriptor
/// changes nothing. No export and no ABI change.
pub(crate) fn add_block_desc(bm: u64, desc: GnMemBlockDesc) -> Result<(), i32> {
    let block = Block::from_desc(desc).map_err(illegal)?;
    let mut map = indexes();
    let entry = map.entry(bm).or_default();
    if entry
        .blocks
        .iter()
        .any(|other| other.block_id == block.block_id)
    {
        return Err(illegal("addr index: block id is already registered"));
    }
    let position = entry
        .blocks
        .iter()
        .position(|other| ascending(&block, other))
        .unwrap_or(entry.blocks.len());
    if position > 0 {
        let previous = entry.blocks[position - 1];
        if previous.space_id == block.space_id
            && overlaps(previous.hi(), block.base, block.signed_space)
        {
            return Err(illegal("addr index: block overlaps the preceding block"));
        }
    }
    if position < entry.blocks.len() {
        let next = entry.blocks[position];
        if next.space_id == block.space_id && overlaps(block.hi(), next.base, next.signed_space) {
            return Err(illegal("addr index: block overlaps the following block"));
        }
    }
    entry.blocks.insert(position, block);
    entry.ranges = coalesce(&entry.blocks).map_err(illegal)?;
    entry.generation = entry.generation.wrapping_add(1);
    Ok(())
}

/// C11: undo [`add_block_desc`] when the add-block commit fails after the
/// projection was registered (rollback only; an unknown id is a no-op).
pub(crate) fn remove_block_desc(bm: u64, block_id: i32) {
    let mut map = indexes();
    if let Some(entry) = map.get_mut(&bm) {
        if let Some(position) = entry
            .blocks
            .iter()
            .position(|block| block.block_id == block_id)
        {
            entry.blocks.remove(position);
            entry.ranges = coalesce(&entry.blocks).unwrap_or_default();
            entry.generation = entry.generation.wrapping_add(1);
        }
    }
}

/// Replace the whole address index atomically. Any invalid descriptor rejects
/// the complete push and leaves both the index and generation untouched.
#[no_mangle]
pub extern "C" fn gn_mem_set_addr_index(
    bm: u64,
    blocks: *const GnMemBlockDesc,
    count: u32,
    _generation_hint: u32,
) -> i32 {
    ffi_body(|| {
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if count == 0 {
            if !blocks.is_null() && !check_ptr(blocks) {
                return illegal("addr index: non-null block array must be aligned");
            }
        } else if !check_ptr(blocks) {
            return illegal("addr index: null or misaligned block array");
        }

        let mut decoded = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            // Safety: non-null and aligned for count > 0, verified above.
            let desc = unsafe { std::ptr::read_unaligned(blocks.add(i)) };
            match Block::from_desc(desc) {
                Ok(block) => decoded.push(block),
                Err(msg) => return illegal(msg),
            }
        }
        for pair in decoded.windows(2) {
            if !ascending(&pair[0], &pair[1]) {
                return illegal(
                    "addr index: blocks must be strictly ascending and non-overlapping",
                );
            }
            // Strictly increasing starts are not enough: the previous block's
            // half-open end must not pass the next block's start.
            if pair[0].space_id == pair[1].space_id
                && overlaps(pair[0].hi(), pair[1].base, pair[1].signed_space)
            {
                return illegal(
                    "addr index: blocks must be strictly ascending and non-overlapping",
                );
            }
        }
        let ranges = match coalesce(&decoded) {
            Ok(ranges) => ranges,
            Err(msg) => return illegal(msg),
        };

        let mut map = indexes();
        let entry = map.entry(bm).or_default();
        entry.blocks = decoded;
        entry.ranges = ranges;
        entry.generation = entry.generation.wrapping_add(1);
        GN_OK
    })
}

/// Binary search a sorted block list for the block containing `offset`.
///
/// `None` is the `getBlock(addr) == null` fact the caller may need (U3); the
/// ABI entrance below flattens it to `found = 0`.
fn lookup(blocks: &[Block], space_id: u32, offset: i64) -> Option<GnMemAddrBlock> {
    // Binary search the last block whose (space_id, base) is <= the
    // query, using the caller's signed/unsigned ordering per block.
    let mut lo = 0usize;
    let mut hi = blocks.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let block = &blocks[mid];
        let not_after = if block.space_id < space_id {
            true
        } else if block.space_id > space_id {
            false
        } else {
            offset_cmp(block.base, offset, block.signed_space) != std::cmp::Ordering::Greater
        };
        if not_after {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return None;
    }
    let block = &blocks[lo - 1];
    if block.space_id != space_id
        || offset_cmp(offset, block.base, block.signed_space) == std::cmp::Ordering::Less
    {
        return None;
    }
    // Oracle `MemoryBlockDB.contains`: `long offset =
    // addr.subtract(startAddress)` then `offset >= 0 &&
    // offset < length`. subtract() is a wrapping i64 difference
    // even in unsigned spaces; the >= 0 test rejects wrap-around
    // hits while allowing a block whose u64 base is near 2^64.
    let delta = offset.wrapping_sub(block.base);
    if delta < 0 || (delta as u64) >= block.length {
        return None;
    }
    Some(GnMemAddrBlock {
        found: 1,
        signed_space: if block.signed_space { 1 } else { 0 },
        reserved0: 0,
        block_id: block.block_id,
        space_id: block.space_id,
        base_offset: block.base,
        length: block.length,
        block_offset: delta,
        perm: block.perm,
        flags: block.flags,
    })
}

/// One resolved address fact for the cross-block read loop (T1 LS-1 U3).
///
/// Deliberately not part of the C ABI: U3 resolves addresses through this
/// crate-internal view, never by re-walking the block tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddrBlockHit {
    pub block_id: i32,
    /// Offset relative to the block start (`delta` above).
    pub block_offset: i64,
    /// Whether the caller declared this space signed (`GnMemBlockDesc.flags` bit2).
    pub signed_space: bool,
    /// `GnMemBlockDesc.flags` bit1 — the caller's `isInitialized()` fact.
    pub initialized: bool,
    /// `GnMemBlockDesc.flags` bit0 — the caller's `isMapped()` fact.
    pub mapped: bool,
}

/// Resolve `(space_id, offset)` to a block fact without any ABI marshalling.
///
/// Returns `None` for an address no pushed block contains, which the U3 loop
/// treats exactly like the oracle's `getBlock(addr) == null`.
pub(crate) fn find_block_for_read(bm: u64, space_id: u32, offset: i64) -> Option<AddrBlockHit> {
    let map = indexes();
    let hit = lookup(&map.get(&bm)?.blocks, space_id, offset)?;
    Some(AddrBlockHit {
        block_id: hit.block_id,
        block_offset: hit.block_offset,
        signed_space: hit.signed_space == 1,
        initialized: hit.flags & FLAG_INITIALIZED != 0,
        mapped: hit.flags & FLAG_MAPPED != 0,
    })
}

/// Pure address -> block lookup. A miss (`found=0`, `block_id=-1`) is success.
#[no_mangle]
pub extern "C" fn gn_mem_find_block(
    bm: u64,
    space_id: u32,
    offset: i64,
    out: *mut GnMemAddrBlock,
) -> i32 {
    ffi_body(|| {
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if !check_ptr(out) {
            return illegal("find_block: null or misaligned output");
        }
        let map = indexes();
        let hit = map
            .get(&bm)
            .and_then(|entry| lookup(&entry.blocks, space_id, offset))
            .unwrap_or_default();
        // Safety: non-null and aligned, verified above.
        unsafe { std::ptr::write_unaligned(out, hit) };
        GN_OK
    })
}

/// Read-only snapshot of the coalesced `allAddrSet` ranges.
#[no_mangle]
pub extern "C" fn gn_mem_addr_set_ranges(
    bm: u64,
    out: *mut GnMemAddrRange,
    cap: u32,
    out_total: *mut u32,
    out_written: *mut u32,
) -> i32 {
    ffi_body(|| {
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if !check_ptr(out_total) || !check_ptr(out_written) {
            return illegal("addr_set_ranges: null or misaligned out_total/out_written");
        }
        if cap == 0 {
            if !out.is_null() {
                return illegal("addr_set_ranges: cap=0 requires a null range array");
            }
        } else if !check_ptr(out) {
            return illegal("addr_set_ranges: null or misaligned range array");
        }
        let map = indexes();
        let ranges = map
            .get(&bm)
            .map(|entry| entry.ranges.as_slice())
            .unwrap_or(&[]);
        let total = ranges.len() as u32;
        let written = total.min(cap);
        // Safety: both non-null and aligned, verified above.
        unsafe {
            *out_total = total;
            *out_written = written;
            if written > 0 {
                std::ptr::copy_nonoverlapping(ranges.as_ptr(), out, written as usize);
            }
        }
        GN_OK
    })
}

/// Monotonic generation of the address index; compare before/after a
/// count/fetch pair to detect a torn view (O5).
#[no_mangle]
pub extern "C" fn gn_mem_addr_index_generation(bm: u64, out_gen: *mut u64) -> i32 {
    ffi_body(|| {
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if !check_ptr(out_gen) {
            return illegal("addr_index_generation: null or misaligned out_gen");
        }
        let map = indexes();
        let generation = map.get(&bm).map_or(0, |entry| entry.generation);
        // Safety: non-null and aligned, verified above.
        unsafe { *out_gen = generation };
        GN_OK
    })
}

/// The single invalidation entrance. `all` is kept for ABI parity but either
/// value performs a full clear; the caller must re-push the index afterwards.
#[no_mangle]
pub extern "C" fn gn_mem_invalidate_cache(bm: u64, all: u32) -> i32 {
    ffi_body(|| {
        if let Err(code) = check_handle(bm) {
            return code;
        }
        if all > 1 {
            return illegal("invalidate_cache: all must be 0 or 1");
        }
        let mut map = indexes();
        let entry = map.entry(bm).or_default();
        entry.blocks.clear();
        entry.ranges.clear();
        entry.generation = entry.generation.wrapping_add(1);
        GN_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_layout_matches_the_header() {
        assert_eq!(std::mem::size_of::<GnMemBlockDesc>(), 32);
        assert_eq!(std::mem::size_of::<GnMemAddrBlock>(), 48);
        assert_eq!(std::mem::size_of::<GnMemAddrRange>(), 32);
        assert_eq!(std::mem::align_of::<GnMemBlockDesc>(), 8);
    }

    #[test]
    fn offset_helpers_avoid_end_overflow() {
        // Signed space: a block whose last byte is i64::MAX is legal (Java
        // GenericAddress/AddressSpace use base + length - 1, not base + length).
        let base = i64::MAX - 1;
        assert!(Block::from_desc(GnMemBlockDesc {
            block_id: 1,
            space_id: 1,
            base_offset: base,
            length: 2,
            perm: 1,
            flags: FLAG_SIGNED,
        })
        .is_ok());
        assert!(Block::from_desc(GnMemBlockDesc {
            block_id: 1,
            space_id: 1,
            base_offset: base,
            length: 3,
            perm: 1,
            flags: FLAG_SIGNED,
        })
        .is_err());
        // Unsigned space: the same start with length 3 stays below 2^64.
        assert!(Block::from_desc(GnMemBlockDesc {
            block_id: 1,
            space_id: 1,
            base_offset: base,
            length: 3,
            perm: 1,
            flags: 0,
        })
        .is_ok());
        assert!(Block::from_desc(GnMemBlockDesc {
            block_id: 1,
            space_id: 1,
            base_offset: -2,
            length: 4,
            perm: 1,
            flags: 0,
        })
        .is_err());
    }
}
