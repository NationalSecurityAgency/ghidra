//! Pure model of `ghidra.program.database.map.AddressMapDB` (UC-C1).
//!
//! The Java class encodes an `Address` into a `long` key and back. Everything
//! that depends on an `Address` object identity, an `AddressSpace` instance or
//! an `AddressFactory` stays in the Java shell; this module owns the arithmetic
//! and the decisions:
//!
//! * the type tag in the upper 4 bits (old / absolute / relocatable / register /
//!   stack / external / variable / hash / no-address);
//! * the base-address table: index lookup, normalized offsets, segment masks and
//!   the `INDEX_MATCH_OR_NEXT` / `INDEX_MATCH_OR_PREVIOUS` neighbourhood rules;
//! * decoding a key back into `(kind, base index, offset, namespace)` and the
//!   stack-out-of-range truncation;
//! * `getKeyRanges` range splitting over the sorted base starts/ends.
//!
//! Nothing here persists anything. `create` is modelled as [`NeedCreate`]: the
//! Java shell performs the `ADDRESS MAP` table write (that is table ownership,
//! a later unit), re-pushes the base list and asks again. The read-only path
//! (`INDEX_MATCH`) is complete.
//!
//! The snapshot pushed by Java is a little-endian byte blob with an explicit
//! schema (no struct layout is relied upon):
//!
//! ```text
//! header  (48 bytes)
//!   u32 magic 'AMAP' | u32 version=1
//!   i64 base_image_offset
//!   i32 default_rank | i32 stack_rank
//!   i64 stack_min | i64 stack_max
//!   u32 space_count | u32 base_count
//! space (32 bytes each)
//!   i32 rank | i32 type | u32 flags(1=signed) | i32 size_bits
//!   i64 max_offset | i64 min_offset
//! base  (16 bytes each, index order = the Java array order)
//!   i32 rank | u32 flags(1=signed) | i64 offset
//! ```
//!
//! `rank` is the position of the space in Java's `AddressSpace.compareTo` order,
//! so `rank` comparisons reproduce `Address.compareTo` for spaces in one
//! program.

use std::cmp::Ordering;

/// Java `AddressMap.INVALID_ADDRESS_KEY`.
pub const INVALID_ADDRESS_KEY: i64 = -1;
/// Java `AddressMapDB.EXT_FROM_ADDRESS_LONG`.
const EXT_FROM_ADDRESS_LONG: i64 = -2;

pub const TYPE_RAM: i32 = 1;
pub const TYPE_CODE: i32 = 2;
pub const TYPE_REGISTER: i32 = 4;
pub const TYPE_STACK: i32 = 5;
pub const TYPE_OTHER: i32 = 7;
pub const TYPE_EXTERNAL: i32 = 10;
pub const TYPE_VARIABLE: i32 = 11;
pub const TYPE_DELETED: i32 = 13;
pub const TYPE_UNKNOWN: i32 = 14;
pub const TYPE_NONE: i32 = 15;

/// Index operation, matching `AddressMapDB.INDEX_*`.
pub const OP_CREATE: u8 = 0;
pub const OP_MATCH: u8 = 1;
pub const OP_MATCH_OR_NEXT: u8 = 2;
pub const OP_MATCH_OR_PREVIOUS: u8 = 3;

/// Decoded key kinds. `KIND_OLD` (0) must be delegated to the Java factory;
/// the others are the type tags and are consumed by the shell.
pub const KIND_OLD: i32 = 0;
pub const KIND_ABSOLUTE: i32 = 1;
pub const KIND_RELOCATABLE: i32 = 2;
pub const KIND_REGISTER: i32 = 3;
pub const KIND_STACK: i32 = 4;
pub const KIND_EXTERNAL: i32 = 5;
pub const KIND_VARIABLE: i32 = 6;
pub const KIND_HASH: i32 = 7;
pub const KIND_NO_ADDRESS: i32 = 15;

/// `AddrDesc.flags` bits.
pub const DESC_FLAG_HASH: u32 = 1 << 0;
pub const DESC_FLAG_OLD_NAMESPACE: u32 = 1 << 1;
pub const DESC_FLAG_EXT_FROM: u32 = 1 << 2;
pub const DESC_FLAG_MEMORY: u32 = 1 << 3;

/// `Decoded.flags` bits.
pub const DECODE_FLAG_TRUNCATED: u32 = 1 << 0;
pub const DECODE_FLAG_EXT_FROM: u32 = 1 << 1;

const ADDR_TYPE_SHIFT: u32 = 64 - 4;
const ADDR_TYPE_MASK: u64 = 0xf;
const ADDR_OFFSET_SIZE: u32 = 32;
const MAX_OFFSET: u64 = (1u64 << ADDR_OFFSET_SIZE) - 1;
const BASE_MASK: u64 = !MAX_OFFSET;
const HASH_OFFSET_MASK: u64 = (1u64 << 60) - 1;
const ID_MASK: u64 = (1u64 << 28) - 1;

pub const BLOB_MAGIC: u32 = u32::from_le_bytes(*b"AMAP");
pub const BLOB_VERSION: u32 = 1;
const BLOB_HEADER_LEN: usize = 48;
const SPACE_REC_LEN: usize = 32;
const BASE_REC_LEN: usize = 16;

fn type_long(t: i32) -> u64 {
    (t as u64) << ADDR_TYPE_SHIFT
}

/// One address as the shell sees it (no Java object crosses the boundary).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddrDesc {
    pub rank: i32,
    pub type_: i32,
    pub offset: i64,
    pub flags: u32,
    pub namespace: i64,
}

impl AddrDesc {
    pub fn is_hash(&self) -> bool {
        self.flags & DESC_FLAG_HASH != 0
    }
    pub fn is_old_namespace(&self) -> bool {
        self.flags & DESC_FLAG_OLD_NAMESPACE != 0
    }
    pub fn is_ext_from(&self) -> bool {
        self.flags & DESC_FLAG_EXT_FROM != 0
    }
    pub fn is_memory(&self) -> bool {
        self.flags & DESC_FLAG_MEMORY != 0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpaceInfo {
    pub rank: i32,
    pub type_: i32,
    pub signed: bool,
    pub size_bits: i32,
    pub max_offset: i64,
    pub min_offset: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseEntry {
    pub rank: i32,
    pub signed: bool,
    pub offset: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeOutcome {
    Key(i64),
    /// `INDEX_CREATE` needed a base that does not exist; the shell must persist
    /// it and reload the snapshot.
    NeedCreate,
    /// `getBaseAddressIndex` found nothing and `create` was false (or the
    /// address type yields no key).
    Invalid,
    /// Java would throw `IllegalArgumentException("Address type can not be encoded")`.
    IllegalClass,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub kind: i32,
    pub base_index: i32,
    pub offset: i64,
    pub namespace: i64,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub struct Store {
    pub spaces: Vec<SpaceInfo>,
    pub bases: Vec<BaseEntry>,
    /// `bases` indices ordered by Java `Address.compareTo`.
    sorted: Vec<usize>,
    pub base_image_offset: i64,
    pub default_rank: i32,
    pub stack_rank: i32,
    pub stack_min: i64,
    pub stack_max: i64,
}

enum BaseLookup {
    Index(i32),
    /// `-index-1`; the caller converts to `index = -value-1`.
    Encoded(i32),
    NotFound,
    NeedCreate,
}

impl Store {
    pub fn new(
        spaces: Vec<SpaceInfo>,
        bases: Vec<BaseEntry>,
        base_image_offset: i64,
        default_rank: i32,
        stack_rank: i32,
        stack_min: i64,
        stack_max: i64,
    ) -> Store {
        let mut sorted: Vec<usize> = (0..bases.len()).collect();
        let mut store = Store {
            spaces,
            bases,
            sorted,
            base_image_offset,
            default_rank,
            stack_rank,
            stack_min,
            stack_max,
        };
        sorted = (0..store.bases.len()).collect();
        sorted.sort_by(|&a, &b| store.cmp_base(store.bases[a], store.bases[b]));
        store.sorted = sorted;
        store
    }

    fn space(&self, rank: i32) -> Option<&SpaceInfo> {
        self.spaces.iter().find(|s| s.rank == rank)
    }

    fn cmp_base(&self, a: BaseEntry, b: BaseEntry) -> Ordering {
        if a.rank != b.rank {
            return a.rank.cmp(&b.rank);
        }
        if a.signed {
            a.offset.cmp(&b.offset)
        } else {
            (a.offset as u64).cmp(&(b.offset as u64))
        }
    }

    fn cmp_desc(&self, a: &AddrDesc, b: &AddrDesc) -> Ordering {
        if a.rank != b.rank {
            return a.rank.cmp(&b.rank);
        }
        let signed = self.space(a.rank).map_or(false, |s| s.signed);
        if signed {
            a.offset.cmp(&b.offset)
        } else {
            (a.offset as u64).cmp(&(b.offset as u64))
        }
    }

    /// Java `getNormalizedOffset`: subtract the image base, then wrap a negative
    /// result inside spaces whose maximum offset is positive.
    fn normalize_offset(&self, offset: i64, rank: i32) -> i64 {
        let max = self.space(rank).map_or(0, |s| s.max_offset);
        let mut normalized = offset.wrapping_sub(self.base_image_offset);
        if max > 0 && normalized < 0 {
            normalized = normalized.wrapping_add(max).wrapping_add(1);
        }
        normalized
    }

    /// `Arrays.binarySearch(sortedBaseStartAddrs, addr)` (Address.compareTo).
    fn binary_search_plain(&self, desc: &AddrDesc) -> isize {
        let mut low: isize = 0;
        let mut high: isize = self.sorted.len() as isize - 1;
        while low <= high {
            let mid = (low + high) >> 1;
            let base = self.bases[self.sorted[mid as usize]];
            let cmp = self.cmp_base(
                base,
                BaseEntry {
                    rank: desc.rank,
                    signed: base.signed,
                    offset: desc.offset,
                },
            );
            if cmp == Ordering::Less {
                low = mid + 1;
            } else if cmp == Ordering::Greater {
                high = mid - 1;
            } else {
                return mid;
            }
        }
        -(low + 1)
    }

    /// `Arrays.binarySearch(sortedBaseStartAddrs, addr, normalizingAddressComparator)`.
    /// The comparator subtracts the image base from the *raw* address offset and
    /// compares unsigned, without the `getNormalizedOffset` wrap.
    fn binary_search_normalized(&self, desc: &AddrDesc) -> isize {
        let other = desc.offset.wrapping_sub(self.base_image_offset) as u64;
        let mut low: isize = 0;
        let mut high: isize = self.sorted.len() as isize - 1;
        while low <= high {
            let mid = (low + high) >> 1;
            let base = self.bases[self.sorted[mid as usize]];
            let cmp = if base.rank != desc.rank {
                base.rank.cmp(&desc.rank)
            } else {
                (base.offset as u64).cmp(&other)
            };
            if cmp == Ordering::Less {
                low = mid + 1;
            } else if cmp == Ordering::Greater {
                high = mid - 1;
            } else {
                return mid;
            }
        }
        -(low + 1)
    }

    /// Last entry whose `(rank, offset)` equals the exact base address; the Java
    /// `addrToIndexMap.put` loop lets the last duplicate win.
    fn find_exact(&self, rank: i32, offset_bits: u64) -> Option<i32> {
        for i in (0..self.bases.len()).rev() {
            let base = &self.bases[i];
            if base.rank == rank && (base.offset as u64) == offset_bits {
                return Some(i as i32);
            }
        }
        None
    }

    /// `AddressMapDB.getBaseAddressIndex`.
    fn base_index(&self, desc: &AddrDesc, normalize: bool, op: u8) -> BaseLookup {
        let normalized_offset = if normalize {
            self.normalize_offset(desc.offset, desc.rank)
        } else {
            desc.offset
        };
        let normalized_base_offset = (normalized_offset as u64) & BASE_MASK;
        if let Some(index) = self.find_exact(desc.rank, normalized_base_offset) {
            return BaseLookup::Index(index);
        }
        if op == OP_MATCH {
            return BaseLookup::NotFound;
        }
        let mut search = if normalize {
            self.binary_search_normalized(desc)
        } else {
            self.binary_search_plain(desc)
        };
        if search < 0 {
            search = -search - 2;
        }
        if search >= 0 {
            let index = self.sorted[search as usize] as i32;
            let base = self.bases[index as usize];
            if base.rank == desc.rank && (base.offset as u64) == normalized_base_offset {
                return BaseLookup::Index(index);
            }
        }
        if op == OP_MATCH_OR_PREVIOUS && search >= 0 {
            let index = self.sorted[search as usize] as i32;
            return BaseLookup::Encoded(-index - 1);
        }
        if op == OP_MATCH_OR_NEXT {
            let next = search + 1;
            if next >= 0 && (next as usize) < self.sorted.len() {
                let index = self.sorted[next as usize] as i32;
                return BaseLookup::Encoded(-index - 1);
            }
        }
        if op != OP_CREATE {
            return BaseLookup::NotFound;
        }
        BaseLookup::NeedCreate
    }

    fn encode_memory_absolute(&self, desc: &AddrDesc, op: u8) -> EncodeOutcome {
        match self.base_index(desc, false, op) {
            BaseLookup::Index(index) => {
                let offset = (desc.offset as u64) & MAX_OFFSET;
                EncodeOutcome::Key(
                    (type_long(KIND_ABSOLUTE) | ((index as u64) << ADDR_OFFSET_SIZE) | offset)
                        as i64,
                )
            }
            BaseLookup::Encoded(encoded) => {
                let index = (-encoded - 1) as u64;
                let offset = if op == OP_MATCH_OR_PREVIOUS {
                    MAX_OFFSET
                } else {
                    0
                };
                EncodeOutcome::Key(
                    (type_long(KIND_ABSOLUTE) | (index << ADDR_OFFSET_SIZE) | offset) as i64,
                )
            }
            BaseLookup::NotFound => EncodeOutcome::Invalid,
            BaseLookup::NeedCreate => EncodeOutcome::NeedCreate,
        }
    }

    fn encode_memory_relative(
        &self,
        desc: &AddrDesc,
        addr_is_normalized: bool,
        op: u8,
    ) -> EncodeOutcome {
        let normalize = !addr_is_normalized && desc.rank == self.default_rank;
        match self.base_index(desc, normalize, op) {
            BaseLookup::Index(index) => {
                let offset = if normalize {
                    self.normalize_offset(desc.offset, desc.rank)
                } else {
                    desc.offset
                };
                EncodeOutcome::Key(
                    (type_long(KIND_RELOCATABLE)
                        | ((index as u64) << ADDR_OFFSET_SIZE)
                        | ((offset as u64) & MAX_OFFSET)) as i64,
                )
            }
            BaseLookup::Encoded(encoded) => {
                let index = (-encoded - 1) as u64;
                let offset = if op == OP_MATCH_OR_PREVIOUS {
                    MAX_OFFSET
                } else {
                    0
                };
                EncodeOutcome::Key(
                    (type_long(KIND_RELOCATABLE) | (index << ADDR_OFFSET_SIZE) | offset) as i64,
                )
            }
            BaseLookup::NotFound => EncodeOutcome::Invalid,
            BaseLookup::NeedCreate => EncodeOutcome::NeedCreate,
        }
    }

    fn encode_old_namespace(&self, desc: &AddrDesc) -> EncodeOutcome {
        // The descriptor carries the AddressSpace type (stack=5, register=4,
        // external=10); the key tag uses a different set (stack=4, register=3,
        // external=5), exactly like AddressMapDB.STACK_ADDR_TYPE etc.
        let tag = match desc.type_ {
            TYPE_STACK => KIND_STACK,
            TYPE_REGISTER => KIND_REGISTER,
            TYPE_EXTERNAL => KIND_EXTERNAL,
            _ => return EncodeOutcome::IllegalClass,
        };
        EncodeOutcome::Key(
            (type_long(tag)
                | ((desc.namespace as u64) << ADDR_OFFSET_SIZE)
                | ((desc.offset as u64) & MAX_OFFSET)) as i64,
        )
    }

    /// Java `AddressMapDB.encodeAbsolute`.
    pub fn encode_absolute(&self, desc: &AddrDesc, op: u8) -> EncodeOutcome {
        if desc.is_old_namespace() {
            return self.encode_old_namespace(desc);
        }
        match desc.type_ {
            TYPE_UNKNOWN if desc.is_hash() => {
                EncodeOutcome::Key((type_long(KIND_HASH) | (desc.offset as u64)) as i64)
            }
            TYPE_UNKNOWN | TYPE_RAM | TYPE_CODE | TYPE_DELETED | TYPE_OTHER => {
                self.encode_memory_absolute(desc, op)
            }
            TYPE_VARIABLE => EncodeOutcome::Key(
                (type_long(KIND_VARIABLE) | ((desc.offset as u64) & MAX_OFFSET)) as i64,
            ),
            TYPE_REGISTER => EncodeOutcome::Key(
                (type_long(KIND_REGISTER) | ((desc.offset as u64) & MAX_OFFSET)) as i64,
            ),
            TYPE_STACK => EncodeOutcome::Key(
                (type_long(KIND_STACK) | ((desc.offset as u64) & MAX_OFFSET)) as i64,
            ),
            TYPE_EXTERNAL => EncodeOutcome::Key(
                (type_long(KIND_EXTERNAL) | ((desc.offset as u64) & MAX_OFFSET)) as i64,
            ),
            TYPE_NONE => {
                if desc.is_ext_from() {
                    EncodeOutcome::Key(EXT_FROM_ADDRESS_LONG)
                } else {
                    EncodeOutcome::Invalid
                }
            }
            _ => EncodeOutcome::IllegalClass,
        }
    }

    /// Java `AddressMapDB.encodeRelative`.
    pub fn encode_relative(
        &self,
        desc: &AddrDesc,
        addr_is_normalized: bool,
        op: u8,
    ) -> EncodeOutcome {
        match desc.type_ {
            TYPE_UNKNOWN if desc.is_hash() => {
                EncodeOutcome::Key((type_long(KIND_HASH) | (desc.offset as u64)) as i64)
            }
            TYPE_UNKNOWN | TYPE_RAM | TYPE_CODE | TYPE_DELETED | TYPE_OTHER => {
                self.encode_memory_relative(desc, addr_is_normalized, op)
            }
            _ => self.encode_absolute(desc, op),
        }
    }

    /// Java `AddressMapDB.decode` (the parts that do not need Java objects).
    /// `KIND_OLD` is returned for old encodings so the shell can call
    /// `AddressFactory.oldGetAddressFromLong`.
    pub fn decode(&self, value: i64) -> Result<Decoded, String> {
        let bits = value as u64;
        let kind = ((bits >> ADDR_TYPE_SHIFT) & ADDR_TYPE_MASK) as i32;
        let mut decoded = Decoded {
            kind,
            base_index: -1,
            ..Decoded::default()
        };
        match kind {
            KIND_OLD => Ok(decoded),
            KIND_ABSOLUTE => {
                decoded.base_index = ((bits >> ADDR_OFFSET_SIZE) & ID_MASK) as i32;
                decoded.offset = (bits & MAX_OFFSET) as i64;
                Ok(decoded)
            }
            KIND_RELOCATABLE => {
                let index = ((bits >> ADDR_OFFSET_SIZE) & ID_MASK) as i32;
                if index as usize >= self.bases.len() {
                    decoded.kind = KIND_NO_ADDRESS;
                    return Ok(decoded);
                }
                let mut offset = (bits & MAX_OFFSET) as i64;
                if self.bases[index as usize].rank == self.default_rank {
                    offset = offset.wrapping_add(self.base_image_offset);
                }
                decoded.base_index = index;
                decoded.offset = offset;
                Ok(decoded)
            }
            KIND_VARIABLE => {
                decoded.offset = (bits & MAX_OFFSET) as i64;
                Ok(decoded)
            }
            KIND_REGISTER => {
                decoded.namespace = ((bits >> ADDR_OFFSET_SIZE) & ID_MASK) as i64;
                decoded.offset = (bits & MAX_OFFSET) as i64;
                Ok(decoded)
            }
            KIND_STACK => {
                decoded.namespace = ((bits >> ADDR_OFFSET_SIZE) & ID_MASK) as i64;
                // Java casts the masked value to int to force sign extension.
                let offset = (bits & MAX_OFFSET) as u32 as i32 as i64;
                let (offset, truncated) = if offset < self.stack_min || offset > self.stack_max {
                    (
                        if offset < 0 {
                            self.stack_min
                        } else {
                            self.stack_max
                        },
                        true,
                    )
                } else {
                    (offset, false)
                };
                decoded.offset = offset;
                if truncated {
                    decoded.flags |= DECODE_FLAG_TRUNCATED;
                }
                Ok(decoded)
            }
            KIND_EXTERNAL => {
                decoded.namespace = ((bits >> ADDR_OFFSET_SIZE) & ID_MASK) as i64;
                decoded.offset = (bits & MAX_OFFSET) as i64;
                Ok(decoded)
            }
            KIND_HASH => {
                decoded.offset = (bits & HASH_OFFSET_MASK) as i64;
                Ok(decoded)
            }
            KIND_NO_ADDRESS => {
                if value == EXT_FROM_ADDRESS_LONG {
                    decoded.flags |= DECODE_FLAG_EXT_FROM;
                }
                Ok(decoded)
            }
            other => Err(format!("Unsupported address type: {}", other)),
        }
    }

    fn desc_for_space_offset(&self, rank: i32, offset: i64) -> AddrDesc {
        let type_ = self.space(rank).map_or(TYPE_RAM, |s| s.type_);
        AddrDesc {
            rank,
            type_,
            offset,
            flags: 0,
            namespace: 0,
        }
    }

    fn shift_addr(&self, desc: &AddrDesc) -> AddrDesc {
        let mut shifted = *desc;
        if desc.rank == self.default_rank {
            let bits = self.space(desc.rank).map_or(64, |s| s.size_bits);
            shifted.offset = wrap_offset(desc.offset.wrapping_sub(self.base_image_offset), bits);
        }
        shifted
    }

    fn end_offset_of(&self, base: &BaseEntry) -> i64 {
        let mask = self
            .space(base.rank)
            .map_or(MAX_OFFSET as i64, |s| s.max_offset) as u64
            & MAX_OFFSET;
        base.offset | mask as i64
    }

    /// Java `AddressMapDB.addNormalizedRange`.
    fn add_normalized_range(
        &self,
        out: &mut Vec<(i64, i64)>,
        start: &AddrDesc,
        end: &AddrDesc,
        absolute: bool,
    ) {
        let encode = |desc: &AddrDesc, op: u8| -> Option<i64> {
            let outcome = if absolute {
                self.encode_absolute(desc, op)
            } else {
                self.encode_relative(desc, true, op)
            };
            match outcome {
                EncodeOutcome::Key(key) => Some(key),
                _ => None,
            }
        };

        if let Some(min_key) = encode(start, OP_MATCH) {
            if let Some(max_key) = encode(end, OP_MATCH) {
                if (min_key as u64 & BASE_MASK) == (max_key as u64 & BASE_MASK) {
                    out.push((min_key, max_key));
                    return;
                }
            }
        }

        let mut index = self.binary_search_plain(start);
        if index < 0 {
            index = -index - 2;
        }
        if index < 0 {
            index += 1;
        }
        while index >= 0 && (index as usize) < self.sorted.len() {
            let base = self.bases[self.sorted[index as usize]];
            let base_start = self.desc_for_space_offset(base.rank, base.offset);
            if self.cmp_desc(end, &base_start) == Ordering::Less {
                break;
            }
            let base_end = self.desc_for_space_offset(base.rank, self.end_offset_of(&base));
            let addr1 = if self.cmp_desc(start, &base_start) == Ordering::Less {
                base_start
            } else {
                *start
            };
            let addr2 = if self.cmp_desc(end, &base_end) == Ordering::Greater {
                base_end
            } else {
                *end
            };
            if self.cmp_desc(&addr1, &addr2) != Ordering::Greater {
                if let (Some(min_key), Some(max_key)) = (
                    encode(&addr1, OP_MATCH_OR_NEXT),
                    encode(&addr2, OP_MATCH_OR_PREVIOUS),
                ) {
                    out.push((min_key, max_key));
                }
            }
            index += 1;
        }
    }

    /// Java `AddressMapDB.addKeyRanges` / `getKeyRanges` for one range whose
    /// endpoints share an address space. `create` is not accepted: the shell
    /// keeps the base-allocation path.
    pub fn key_ranges(&self, start: &AddrDesc, end: &AddrDesc, absolute: bool) -> Vec<(i64, i64)> {
        let mut out = Vec::new();
        if start.is_memory() {
            let (normalized_start, normalized_end) = if absolute {
                (*start, *end)
            } else {
                (self.shift_addr(start), self.shift_addr(end))
            };
            if self.cmp_desc(&normalized_start, &normalized_end) == Ordering::Greater {
                let space = self
                    .space(normalized_start.rank)
                    .cloned()
                    .unwrap_or_default();
                let max_addr = self.desc_for_space_offset(space.rank, space.max_offset);
                let min_addr = self.desc_for_space_offset(space.rank, space.min_offset);
                self.add_normalized_range(&mut out, &normalized_start, &max_addr, absolute);
                self.add_normalized_range(&mut out, &min_addr, &normalized_end, absolute);
            } else {
                self.add_normalized_range(&mut out, &normalized_start, &normalized_end, absolute);
            }
        } else {
            let min_key = match self.encode_relative(start, false, OP_MATCH) {
                EncodeOutcome::Key(key) => key,
                _ => INVALID_ADDRESS_KEY,
            };
            let max_key = match self.encode_relative(end, false, OP_MATCH) {
                EncodeOutcome::Key(key) => key,
                _ => INVALID_ADDRESS_KEY,
            };
            out.push((min_key, max_key));
        }
        out
    }

    /// Parse the little-endian snapshot described in the module docs.
    pub fn from_blob(blob: &[u8]) -> Result<Store, String> {
        if blob.len() < BLOB_HEADER_LEN {
            return Err("address map blob shorter than its header".to_string());
        }
        let magic = read_u32(blob, 0)?;
        if magic != BLOB_MAGIC {
            return Err(format!("bad address map blob magic 0x{:08x}", magic));
        }
        let version = read_u32(blob, 4)?;
        if version != BLOB_VERSION {
            return Err(format!("unsupported address map blob version {}", version));
        }
        let base_image_offset = read_i64(blob, 8)?;
        let default_rank = read_i32(blob, 16)?;
        let stack_rank = read_i32(blob, 20)?;
        let stack_min = read_i64(blob, 24)?;
        let stack_max = read_i64(blob, 32)?;
        let space_count = read_u32(blob, 40)? as usize;
        let base_count = read_u32(blob, 44)? as usize;
        let expected = BLOB_HEADER_LEN
            .checked_add(
                space_count
                    .checked_mul(SPACE_REC_LEN)
                    .ok_or("space count overflow")?,
            )
            .and_then(|n| n.checked_add(base_count.checked_mul(BASE_REC_LEN)?))
            .ok_or("address map blob length overflow")?;
        if blob.len() != expected {
            return Err(format!(
                "address map blob length {} does not match {} spaces and {} bases ({})",
                blob.len(),
                space_count,
                base_count,
                expected
            ));
        }
        let mut spaces = Vec::with_capacity(space_count);
        let mut cursor = BLOB_HEADER_LEN;
        for _ in 0..space_count {
            spaces.push(SpaceInfo {
                rank: read_i32(blob, cursor)?,
                type_: read_i32(blob, cursor + 4)?,
                signed: (read_u32(blob, cursor + 8)? & 1) != 0,
                size_bits: read_i32(blob, cursor + 12)?,
                max_offset: read_i64(blob, cursor + 16)?,
                min_offset: read_i64(blob, cursor + 24)?,
            });
            cursor += SPACE_REC_LEN;
        }
        let mut bases = Vec::with_capacity(base_count);
        for _ in 0..base_count {
            bases.push(BaseEntry {
                rank: read_i32(blob, cursor)?,
                signed: (read_u32(blob, cursor + 4)? & 1) != 0,
                offset: read_i64(blob, cursor + 8)?,
            });
            cursor += BASE_REC_LEN;
        }
        Ok(Store::new(
            spaces,
            bases,
            base_image_offset,
            default_rank,
            stack_rank,
            stack_min,
            stack_max,
        ))
    }
}

fn wrap_offset(offset: i64, bits: i32) -> i64 {
    if bits <= 0 || bits >= 64 {
        offset
    } else {
        (offset as u64 & ((1u64 << bits) - 1)) as i64
    }
}

fn read_u32(blob: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset.checked_add(4).ok_or("blob offset overflow")?;
    let slice = blob.get(offset..end).ok_or("truncated address map blob")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32(blob: &[u8], offset: usize) -> Result<i32, String> {
    read_u32(blob, offset).map(|v| v as i32)
}

fn read_i64(blob: &[u8], offset: usize) -> Result<i64, String> {
    let end = offset.checked_add(8).ok_or("blob offset overflow")?;
    let slice = blob.get(offset..end).ok_or("truncated address map blob")?;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(rank: i32, type_: i32, signed: bool, bits: i32, max: i64) -> SpaceInfo {
        SpaceInfo {
            rank,
            type_,
            signed,
            size_bits: bits,
            max_offset: max,
            min_offset: if signed { -(1i64 << (bits - 1)) } else { 0 },
        }
    }

    fn desc(rank: i32, type_: i32, offset: i64) -> AddrDesc {
        AddrDesc {
            rank,
            type_,
            offset,
            ..AddrDesc::default()
        }
    }

    fn memory_desc(rank: i32, offset: i64) -> AddrDesc {
        AddrDesc {
            rank,
            type_: TYPE_RAM,
            offset,
            flags: DESC_FLAG_MEMORY,
            namespace: 0,
        }
    }

    /// A 32-bit program: rank 0 default RAM, 1 register, 2 stack (signed),
    /// 3 external, 4 variable, 5 hash.
    fn toy_store() -> Store {
        let spaces = vec![
            space(0, TYPE_RAM, false, 32, 0xffff_ffff),
            space(1, TYPE_REGISTER, false, 32, 0xffff_ffff),
            space(2, TYPE_STACK, true, 32, i32::MAX as i64),
            space(3, TYPE_EXTERNAL, false, 32, 0xffff_ffff),
            space(4, TYPE_VARIABLE, false, 32, 0xffff_ffff),
            space(5, TYPE_UNKNOWN, false, 60, (1i64 << 60) - 1),
        ];
        Store::new(
            spaces,
            vec![BaseEntry {
                rank: 0,
                signed: false,
                offset: 0,
            }],
            0,
            0,
            2,
            -(1i64 << 31),
            i32::MAX as i64,
        )
    }

    #[test]
    fn register_and_stack_keys_match_java_goldens() {
        let store = toy_store();
        assert_eq!(
            store.encode_relative(&desc(1, TYPE_REGISTER, 0), false, OP_MATCH),
            EncodeOutcome::Key(0x3000_0000_0000_0000u64 as i64)
        );
        assert_eq!(
            store.encode_relative(&desc(1, TYPE_REGISTER, 10), false, OP_MATCH),
            EncodeOutcome::Key(0x3000_0000_0000_000au64 as i64)
        );
        assert_eq!(
            store.encode_relative(&desc(1, TYPE_REGISTER, -1), false, OP_MATCH),
            EncodeOutcome::Key(0x3000_0000_ffff_ffffu64 as i64)
        );
        assert_eq!(
            store.encode_relative(&desc(2, TYPE_STACK, 0), false, OP_MATCH),
            EncodeOutcome::Key(0x4000_0000_0000_0000u64 as i64)
        );
        assert_eq!(
            store.encode_relative(&desc(2, TYPE_STACK, -1), false, OP_MATCH),
            EncodeOutcome::Key(0x4000_0000_ffff_ffffu64 as i64)
        );
    }

    #[test]
    fn decode_register_and_stack_goldens() {
        let store = toy_store();
        let decoded = store.decode(0x3000_0000_0000_000au64 as i64).unwrap();
        assert_eq!((decoded.kind, decoded.offset), (KIND_REGISTER, 10));
        let decoded = store.decode(0x4000_0000_ffff_ffffu64 as i64).unwrap();
        assert_eq!((decoded.kind, decoded.offset), (KIND_STACK, -1));
        assert_eq!(decoded.flags & DECODE_FLAG_TRUNCATED, 0);
    }

    #[test]
    fn stack_out_of_range_truncates() {
        // A 32-bit stack cannot hold an out-of-range offset, so widen the test
        // store's window to pin the truncate choice.
        let mut narrow = toy_store();
        narrow.stack_min = -10;
        narrow.stack_max = 10;
        let decoded = narrow.decode(0x4000_0000_0000_0014u64 as i64).unwrap();
        assert_eq!(decoded.offset, 10);
        assert_ne!(decoded.flags & DECODE_FLAG_TRUNCATED, 0);
        let decoded = narrow
            .decode(0x4000_0000_0000_0014u64 as i64 ^ 0x1f)
            .unwrap();
        assert_eq!(decoded.offset, 10);
    }

    #[test]
    fn hash_variable_external_and_no_address() {
        let store = toy_store();
        let hash = AddrDesc {
            rank: 5,
            type_: TYPE_UNKNOWN,
            offset: 0xabc,
            flags: DESC_FLAG_HASH,
            namespace: 0,
        };
        assert_eq!(
            store.encode_absolute(&hash, OP_MATCH),
            EncodeOutcome::Key(0x7000_0000_0000_0abcu64 as i64)
        );
        assert_eq!(
            store
                .decode(0x7000_0000_0000_0abcu64 as i64)
                .unwrap()
                .offset,
            0xabc
        );
        assert_eq!(
            store.encode_absolute(&desc(4, TYPE_VARIABLE, 7), OP_MATCH),
            EncodeOutcome::Key(0x6000_0000_0000_0007u64 as i64)
        );
        assert_eq!(
            store.encode_absolute(&desc(3, TYPE_EXTERNAL, 7), OP_MATCH),
            EncodeOutcome::Key(0x5000_0000_0000_0007u64 as i64)
        );
        let no = AddrDesc {
            rank: 0,
            type_: TYPE_NONE,
            offset: 0,
            flags: DESC_FLAG_EXT_FROM,
            namespace: 0,
        };
        assert_eq!(store.encode_absolute(&no, OP_MATCH), EncodeOutcome::Key(-2));
        let plain = AddrDesc {
            rank: 0,
            type_: TYPE_NONE,
            offset: 0,
            ..AddrDesc::default()
        };
        assert_eq!(
            store.encode_absolute(&plain, OP_MATCH),
            EncodeOutcome::Invalid
        );
        let decoded = store.decode(-2).unwrap();
        assert_eq!(decoded.kind, KIND_NO_ADDRESS);
        assert_ne!(decoded.flags & DECODE_FLAG_EXT_FROM, 0);
    }

    #[test]
    fn old_namespace_uses_key_tags_not_space_types() {
        let store = toy_store();
        let stack = AddrDesc {
            rank: 2,
            type_: TYPE_STACK,
            offset: -1,
            flags: DESC_FLAG_OLD_NAMESPACE,
            namespace: 5,
        };
        assert_eq!(
            store.encode_absolute(&stack, OP_MATCH),
            EncodeOutcome::Key(0x4000_0005_ffff_ffffu64 as i64)
        );
        let register = AddrDesc {
            rank: 1,
            type_: TYPE_REGISTER,
            offset: 10,
            flags: DESC_FLAG_OLD_NAMESPACE,
            namespace: 7,
        };
        assert_eq!(
            store.encode_absolute(&register, OP_MATCH),
            EncodeOutcome::Key(0x3000_0007_0000_000au64 as i64)
        );
        let external = AddrDesc {
            rank: 3,
            type_: TYPE_EXTERNAL,
            offset: 3,
            flags: DESC_FLAG_OLD_NAMESPACE,
            namespace: 9,
        };
        assert_eq!(
            store.encode_absolute(&external, OP_MATCH),
            EncodeOutcome::Key(0x5000_0009_0000_0003u64 as i64)
        );
    }

    #[test]
    fn memory_relocatable_and_absolute_round_trip() {
        let mut store = toy_store();
        store.base_image_offset = 0x1_0000;
        let addr = memory_desc(0, 0x1_0010);
        assert_eq!(
            store.encode_relative(&addr, false, OP_MATCH),
            EncodeOutcome::Key(0x2000_0000_0000_0010u64 as i64)
        );
        assert_eq!(
            store.encode_absolute(&addr, OP_MATCH),
            EncodeOutcome::Key(0x1000_0000_0001_0010u64 as i64)
        );
        let decoded = store.decode(0x2000_0000_0000_0010u64 as i64).unwrap();
        assert_eq!((decoded.kind, decoded.offset), (KIND_RELOCATABLE, 0x1_0010));
        let decoded = store.decode(0x1000_0000_0001_0010u64 as i64).unwrap();
        assert_eq!((decoded.kind, decoded.offset), (KIND_ABSOLUTE, 0x1_0010));
    }

    #[test]
    fn missing_base_is_invalid_without_create() {
        let store = toy_store();
        let far = memory_desc(0, 0x2_0000_0000);
        assert_eq!(
            store.encode_relative(&far, false, OP_MATCH),
            EncodeOutcome::Invalid
        );
        assert_eq!(
            store.encode_relative(&far, false, OP_CREATE),
            EncodeOutcome::NeedCreate
        );
    }

    #[test]
    fn multi_segment_index_and_ranges() {
        let store = Store::new(
            vec![space(0, TYPE_RAM, false, 64, -1)],
            vec![
                BaseEntry {
                    rank: 0,
                    signed: false,
                    offset: 0,
                },
                BaseEntry {
                    rank: 0,
                    signed: false,
                    offset: 0x1_0000_0000,
                },
            ],
            0,
            0,
            2,
            -(1i64 << 31),
            i32::MAX as i64,
        );
        let high = memory_desc(0, 0x1_0000_0010);
        assert_eq!(
            store.encode_relative(&high, false, OP_MATCH),
            EncodeOutcome::Key(0x2000_0001_0000_0010u64 as i64)
        );
        // A range entirely inside segment 0 is one key range.
        let one = store.key_ranges(&memory_desc(0, 0x100), &memory_desc(0, 0x200), false);
        assert_eq!(one.len(), 1);
        // A range spanning the segment boundary is split into two.
        let two = store.key_ranges(
            &memory_desc(0, 0xffff_fff0),
            &memory_desc(0, 0x1_0000_0010),
            false,
        );
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].0, 0x2000_0000_ffff_fff0u64 as i64);
        assert_eq!(two[1].1, 0x2000_0001_0000_0010u64 as i64);
    }

    #[test]
    fn blob_round_trip() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&BLOB_MAGIC.to_le_bytes());
        blob.extend_from_slice(&BLOB_VERSION.to_le_bytes());
        blob.extend_from_slice(&0i64.to_le_bytes());
        blob.extend_from_slice(&0i32.to_le_bytes());
        blob.extend_from_slice(&2i32.to_le_bytes());
        blob.extend_from_slice(&(-(1i64 << 31)).to_le_bytes());
        blob.extend_from_slice(&(i32::MAX as i64).to_le_bytes());
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&0i32.to_le_bytes());
        blob.extend_from_slice(&TYPE_RAM.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&32i32.to_le_bytes());
        blob.extend_from_slice(&0xffff_ffffi64.to_le_bytes());
        blob.extend_from_slice(&0i64.to_le_bytes());
        blob.extend_from_slice(&0i32.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&0i64.to_le_bytes());
        let store = Store::from_blob(&blob).unwrap();
        assert_eq!(store.bases.len(), 1);
        assert_eq!(store.spaces.len(), 1);
    }

    #[test]
    fn rejecting_bad_blob() {
        assert!(Store::from_blob(&[]).is_err());
        assert!(Store::from_blob(&[0u8; 48]).is_err());
    }
}
