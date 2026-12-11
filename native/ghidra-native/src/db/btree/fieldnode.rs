//! Read-only accessors for Ghidra's non-long-key nodes (`FixedKey*` and `VarKey*`).
//!
//! Layouts (all big-endian, offsets relative to the node buffer start):
//!
//! ```text
//! fixed-key interior (5): [type:1][keyCount:4]                 [Key(keySize)][Child:4]*
//! fixed-key leaf,varrec (6): [type:1][keyCount:4][prev:4][next:4]
//!                                                 [Key(keySize)][RecOff:4][Ind:1]*
//! fixed-key leaf,fixedrec (7): [type:1][keyCount:4][prev:4][next:4]
//!                                                 [Key(keySize)][Record(recLen)]*
//! var-key interior (3): [type:1][keyType:1][keyCount:4]        [KeyOff:4][Child:4]*
//! var-key leaf (4): [type:1][keyType:1][keyCount:4][prev:4][next:4]
//!                                                 [KeyOff:4][Ind:1]*
//! ```
//!
//! Variable-length keys grow downward from the end of the buffer; a fixed-record leaf
//! stores its records inline in the entries, and records in the two varrec families are
//! packed against the end of the buffer, so their lengths come from neighbouring offsets
//! (`db/VarKeyRecordNode.java:466-477`, same rule as `leaf_var.rs:98-105`).
//!
//! Nothing here mutates the node: the write path for these families is deliberately not
//! implemented (see the LS-4 M1 plan).

use super::fieldkey::{
    is_var_key_family, key_count_offset, leaf_header_size, node_family, var_key_len, KeyShape,
    NodeFamily, FIXED_HEADER_SIZE, LEAF_LINKS_SIZE, VARKEY_HEADER_SIZE,
};
use crate::db::table::{compare_keys, KeyOrder};
use crate::{set_err, GN_E_INTERNAL};

/// Where a record body lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordSlot {
    /// Body bytes inside this node image.
    Inline { offset: usize, length: usize },
    /// 4-byte buffer id at `offset` names a ChainedBuffer holding the body.
    Indirect { chain: i32 },
}

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<usize, i32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| internal("node offset overflow"))?;
    bytes
        .get(offset..end)
        .map(|slice| u32::from_be_bytes(slice.try_into().unwrap()) as usize)
        .ok_or_else(|| internal("node access out of bounds"))
}

fn read_i32(bytes: &[u8], offset: usize) -> Result<i32, i32> {
    read_u32(bytes, offset).map(|value| value as u32 as i32)
}

/// A leaf node of the fixed-key (6/7) or var-key (4) family.
pub(crate) struct FieldLeaf<'a> {
    bytes: &'a [u8],
    node_type: u8,
    var_key: bool,
    key_size: usize,
    pk_len: Option<usize>,
    record_length: usize,
}

impl<'a> FieldLeaf<'a> {
    /// `record_length` is the schema's fixed body width; it is only used by type-7
    /// leaves, whose records are stored inline. Zero-column index backing tables use 0.
    pub(crate) fn new(bytes: &'a [u8], shape: KeyShape, record_length: usize) -> Result<Self, i32> {
        let node_type = *bytes.first().ok_or_else(|| internal("empty node buffer"))?;
        match node_family(node_type)? {
            NodeFamily::Interior => return Err(internal("expected a leaf node")),
            NodeFamily::LeafVarRec | NodeFamily::LeafFixedRec => {}
        }
        let (key_size, pk_len) = match shape {
            KeyShape::Fixed(size) => (size, None),
            KeyShape::Var { pk_len } => (0, pk_len),
        };
        let leaf = FieldLeaf {
            bytes,
            node_type,
            var_key: is_var_key_family(node_type),
            key_size,
            pk_len,
            record_length,
        };
        leaf.validate_entry_area()?;
        Ok(leaf)
    }

    /// Node type byte, kept for diagnostics.\r
    #[allow(dead_code)]
    pub(crate) fn node_type(&self) -> u8 {
        self.node_type
    }

    /// True for the var-key family; exercised by the layout tests.\r
    #[allow(dead_code)]
    pub(crate) fn is_var_key(&self) -> bool {
        self.var_key
    }

    pub(crate) fn key_count(&self) -> usize {
        read_u32(self.bytes, key_count_offset(self.var_key)).unwrap_or(0)
    }

    /// Entry stride: keys plus the per-entry trailer of each family.
    fn entry_size(&self) -> usize {
        if self.var_key {
            // [KeyOff:4][Ind:1]
            5
        } else if self.node_type == 7 {
            self.key_size + self.record_length
        } else {
            // [Key][RecOff:4][Ind:1]
            self.key_size + 5
        }
    }

    fn entry_offset(&self, index: usize) -> Result<usize, i32> {
        if index >= self.key_count() {
            return Err(internal("leaf entry index out of range"));
        }
        leaf_header_size(self.var_key)
            .checked_add(index * self.entry_size())
            .ok_or_else(|| internal("node offset overflow"))
    }

    fn validate_entry_area(&self) -> Result<(), i32> {
        let header = leaf_header_size(self.var_key);
        let count = self.key_count();
        let end = header
            .checked_add(count.saturating_mul(self.entry_size()))
            .ok_or_else(|| internal("node offset overflow"))?;
        if end > self.bytes.len() {
            return Err(internal("leaf key count exceeds node buffer"));
        }
        Ok(())
    }

    fn key_offset(&self, index: usize) -> Result<usize, i32> {
        let entry = self.entry_offset(index)?;
        if self.var_key {
            Ok(read_u32(self.bytes, entry)?)
        } else {
            Ok(entry)
        }
    }

    fn key_length(&self, index: usize) -> Result<usize, i32> {
        if self.var_key {
            let offset = self.key_offset(index)?;
            var_key_len(self.pk_len, self.bytes, offset)
        } else {
            Ok(self.key_size)
        }
    }

    /// Key bytes exactly as stored in the node, length prefix included for
    /// var keys (the `Field.write` format; DA130). Bounds and row keys must
    /// share one encoding for range seeks to agree with Java's order --
    /// stripping here made null and empty strings indistinguishable and
    /// broke both comparisons against caller-supplied bounds. Fixed keys
    /// are unchanged (their stored form has no prefix).
    pub(crate) fn key(&self, index: usize) -> Result<&'a [u8], i32> {
        let offset = self.key_offset(index)?;
        let encoded = self.key_length(index)?;
        let end = offset
            .checked_add(encoded)
            .ok_or_else(|| internal("key length overflow"))?;
        if self.var_key && encoded < 4 {
            return Err(internal("key exceeds node buffer"));
        }
        if end > self.bytes.len() {
            return Err(internal("key exceeds node buffer"));
        }
        self.bytes
            .get(offset..end)
            .ok_or_else(|| internal("key exceeds node buffer"))
    }

    /// Where the body for `index` lives.
    pub(crate) fn record(&self, index: usize) -> Result<RecordSlot, i32> {
        if self.node_type == 7 {
            let entry = self.entry_offset(index)?;
            return Ok(RecordSlot::Inline {
                offset: entry + self.key_size,
                length: self.record_length,
            });
        }
        if !self.var_key {
            let entry = self.entry_offset(index)?;
            let offset = read_u32(self.bytes, entry + self.key_size)?;
            let indirect = self.bytes[entry + self.key_size + 4] != 0;
            if indirect {
                return read_i32(self.bytes, offset).map(|chain| RecordSlot::Indirect { chain });
            }
            return Ok(RecordSlot::Inline {
                offset,
                length: self.inline_length(index)?,
            });
        }
        let entry = self.entry_offset(index)?;
        let offset = read_u32(self.bytes, entry)?;
        let indirect = self.bytes[entry + 4] != 0;
        if indirect {
            return read_i32(self.bytes, offset).map(|chain| RecordSlot::Indirect { chain });
        }
        let key_length = self.key_length(index)?;
        let start = offset
            .checked_add(key_length)
            .ok_or_else(|| internal("record offset overflow"))?;
        Ok(RecordSlot::Inline {
            offset: start,
            length: self.inline_length(index)?,
        })
    }

    /// Bytes of an inline body; `None` when the record lives in a ChainedBuffer.
    pub(crate) fn inline_body(&self, index: usize) -> Result<Option<&'a [u8]>, i32> {
        match self.record(index)? {
            RecordSlot::Indirect { .. } => Ok(None),
            RecordSlot::Inline { offset, length } => {
                let end = offset
                    .checked_add(length)
                    .ok_or_else(|| internal("record offset overflow"))?;
                self.bytes
                    .get(offset..end)
                    .map(Some)
                    .ok_or_else(|| internal("record exceeds node buffer"))
            }
        }
    }

    /// Body length for an inline record: it ends where the previous record starts, or at
    /// the end of the buffer for index 0.
    fn inline_length(&self, index: usize) -> Result<usize, i32> {
        if self.var_key {
            // VarKeyRecordNode stores [key][record] per entry, records descending
            // with the keys: entry i's record ends where entry i-1's key starts
            // (getFullRecordLength minus this key's length), and entry 0's runs to the
            // end of the buffer. So a zero-column index table comes out with empty
            // bodies without a distance heuristic.
            let key_offset = self.key_offset(index)?;
            let key_length = self.key_length(index)?;
            let end = if index == 0 {
                self.bytes.len()
            } else {
                self.key_offset(index - 1)?
            };
            return end
                .checked_sub(key_offset)
                .and_then(|full| full.checked_sub(key_length))
                .ok_or_else(|| internal("record offsets are not descending"));
        }
        let offset = self.record_start(index)?;
        if index == 0 {
            return Ok(self.bytes.len().saturating_sub(offset));
        }
        let previous = self.record_start(index - 1)?;
        previous
            .checked_sub(offset)
            .ok_or_else(|| internal("record offsets are not descending"))
    }

    fn record_start(&self, index: usize) -> Result<usize, i32> {
        let entry = self.entry_offset(index)?;
        if !self.var_key {
            return read_u32(self.bytes, entry + self.key_size);
        }
        let key_offset = read_u32(self.bytes, entry)?;
        let key_length = self.key_length(index)?;
        key_offset
            .checked_add(key_length)
            .ok_or_else(|| internal("record offset overflow"))
    }

    pub(crate) fn previous_leaf(&self) -> i32 {
        let offset = if self.var_key {
            VARKEY_HEADER_SIZE
        } else {
            FIXED_HEADER_SIZE
        };
        read_i32(self.bytes, offset).unwrap_or(-1)
    }

    pub(crate) fn next_leaf(&self) -> i32 {
        let offset = if self.var_key {
            VARKEY_HEADER_SIZE
        } else {
            FIXED_HEADER_SIZE
        } + LEAF_LINKS_SIZE / 2;
        read_i32(self.bytes, offset).unwrap_or(-1)
    }
}

/* ---- var-key leaf mutation (LS-3 T2 Phase 3 probe, DA131) ---- *
 *
 * Single-leaf insert/delete on the raw node image, mirroring Java
 * `VarKeyRecordNode.insertRecord`/`remove` byte-for-byte: records pack
 * from the buffer tail in reverse index order, the entry table shifts
 * in place, and all offsets are absolute. Deliberate probe scope limits:
 * no splits (a full leaf is an error, never a new node), no indirect
 * chained bodies, no update-in-place. The engine integration that owns
 * splits/appends is the Phase 3 main batch; this proves the on-disk
 * write format matches Java's by byte equality against a captured leaf.
 */

/// Why a single-leaf var-key mutation was refused.
#[allow(dead_code)] // probe scope: engine integration lands in Phase 3
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeafWriteError {
    /// No room in this leaf (Java would split or append a leaf).
    Full,
    /// A row with this key already exists (Java updates in place).
    Exists,
    /// No row with this key exists.
    NotFound,
    /// Body exceeds the inline limit (Java would use a chained buffer).
    TooLarge,
    /// The existing row lives in a chained buffer (probe scope).
    Indirect,
    /// Not a var-key leaf image, or offsets/counts are inconsistent.
    Corrupt,
    /// The order is not the variable-string family.
    Unsupported,
}

#[allow(dead_code)] // probe scope: engine integration lands in Phase 3
const VAR_LEAF_HEADER: usize = 14; // VARKEY_HEADER_SIZE (6) + LEAF_LINKS_SIZE (8)
#[allow(dead_code)]
const VAR_LEAF_ENTRY: usize = 5; // [keyOffset:4][indirect flag:1]

#[allow(dead_code)]
fn var_leaf_count(bytes: &[u8]) -> Result<usize, LeafWriteError> {
    if bytes.len() < VAR_LEAF_HEADER || bytes[0] != 4 {
        return Err(LeafWriteError::Corrupt);
    }
    Ok(u32::from_be_bytes(bytes[2..6].try_into().unwrap()) as usize)
}

#[allow(dead_code)]
fn var_leaf_key_offset(bytes: &[u8], index: usize) -> Result<usize, LeafWriteError> {
    let at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    let raw = bytes
        .get(at..at + 4)
        .ok_or(LeafWriteError::Corrupt)?;
    Ok(u32::from_be_bytes(raw.try_into().unwrap()) as usize)
}

#[allow(dead_code)]
fn var_leaf_stored_key<'a>(
    bytes: &'a [u8],
    pk_len: usize,
    index: usize,
) -> Result<&'a [u8], LeafWriteError> {
    let offset = var_leaf_key_offset(bytes, index)?;
    let len = var_key_len(Some(pk_len), bytes, offset).map_err(|_| LeafWriteError::Corrupt)?;
    bytes
        .get(offset..offset + len)
        .ok_or(LeafWriteError::Corrupt)
}

/// Lower-bound index of `key` among the leaf's rows (Java `getKeyIndex`
/// insertion point): Ok(index) or Err(Exists) via the returned flag.
#[allow(dead_code)]
fn var_leaf_lower_bound(
    bytes: &[u8],
    pk_len: usize,
    pk_signed: bool,
    key: &[u8],
    count: usize,
) -> Result<(usize, bool), LeafWriteError> {
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let existing = var_leaf_stored_key(bytes, pk_len, mid)?;
        match crate::db::btree::fieldkey::compare_var_keys(existing, key, pk_len, pk_signed) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Equal => return Ok((mid, true)),
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok((lo, false))
}

/// Insert `(key, body)` into a var-key leaf image, Java `insertRecord`
/// semantics for the inline case. `order` must be the variable-string
/// order for the table's key type (`for_key_type(0x34 | 0x84)`).
#[allow(dead_code)] // probe scope: engine integration lands in Phase 3
pub(crate) fn insert_var_key(
    bytes: &mut [u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
    body: &[u8],
) -> Result<(), LeafWriteError> {
    let Some((pk_len, pk_signed)) = order.var_pk() else {
        return Err(LeafWriteError::Unsupported);
    };
    let count = var_leaf_count(bytes)?;
    if VAR_LEAF_HEADER + count * VAR_LEAF_ENTRY > bytes.len() {
        return Err(LeafWriteError::Corrupt);
    }
    let (index, exists) = var_leaf_lower_bound(bytes, pk_len, pk_signed, key, count)?;
    if exists {
        return Err(LeafWriteError::Exists);
    }
    // Java's inline ceiling: bodies that cannot leave at least four
    // records per node go indirect (chained) -- out of probe scope.
    let max_record = ((bytes.len() - VAR_LEAF_HEADER) >> 2)
        .saturating_sub(VAR_LEAF_ENTRY + key.len());
    if body.len() > max_record {
        return Err(LeafWriteError::TooLarge);
    }
    let data_end = if count == 0 {
        bytes.len()
    } else {
        var_leaf_key_offset(bytes, count - 1)?
    };
    let free = data_end
        .checked_sub(VAR_LEAF_HEADER + count * VAR_LEAF_ENTRY)
        .ok_or(LeafWriteError::Corrupt)?;
    let total = key.len() + body.len();
    if total + VAR_LEAF_ENTRY > free {
        return Err(LeafWriteError::Full);
    }
    // moveRecords(index, -(total)): shift records index..count down by
    // `total`, opening the gap the new record lands in.
    let insert_offset = if index == count {
        data_end - total
    } else {
        let start = var_leaf_key_offset(bytes, count - 1)?;
        let end = if index == 0 {
            bytes.len()
        } else {
            var_leaf_key_offset(bytes, index - 1)?
        };
        bytes.copy_within(start..end, start - total);
        for i in index..count {
            let off = var_leaf_key_offset(bytes, i)? - total;
            let at = VAR_LEAF_HEADER + i * VAR_LEAF_ENTRY;
            bytes[at..at + 4].copy_from_slice(&(off as u32).to_be_bytes());
        }
        end - total
    };
    // Entry-table shift, then the new entry itself.
    let entry_at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    bytes.copy_within(
        entry_at..VAR_LEAF_HEADER + count * VAR_LEAF_ENTRY,
        entry_at + VAR_LEAF_ENTRY,
    );
    bytes[entry_at..entry_at + 4].copy_from_slice(&(insert_offset as u32).to_be_bytes());
    bytes[entry_at + 4] = 0;
    bytes[2..6].copy_from_slice(&((count + 1) as u32).to_be_bytes());
    bytes[insert_offset..insert_offset + key.len()].copy_from_slice(key);
    bytes[insert_offset + key.len()..insert_offset + total].copy_from_slice(body);
    Ok(())
}

/// Delete the row with `key` from a var-key leaf image (Java `remove`).
#[allow(dead_code)] // probe scope: engine integration lands in Phase 3
pub(crate) fn delete_var_key(
    bytes: &mut [u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
) -> Result<(), LeafWriteError> {
    let Some((pk_len, pk_signed)) = order.var_pk() else {
        return Err(LeafWriteError::Unsupported);
    };
    let count = var_leaf_count(bytes)?;
    let (index, exists) = var_leaf_lower_bound(bytes, pk_len, pk_signed, key, count)?;
    if !exists {
        return Err(LeafWriteError::NotFound);
    }
    let entry_at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    if bytes.get(entry_at + 4).copied().unwrap_or(0) != 0 {
        return Err(LeafWriteError::Indirect);
    }
    let off = var_leaf_key_offset(bytes, index)?;
    let full_len = if index == 0 {
        bytes.len() - off
    } else {
        var_leaf_key_offset(bytes, index - 1)? - off
    };
    // moveRecords(index + 1, +full_len): pull later records up over the gap.
    if index + 1 < count {
        let start = var_leaf_key_offset(bytes, count - 1)?;
        let end = off;
        bytes.copy_within(start..end, start + full_len);
        for i in (index + 1)..count {
            let shifted = var_leaf_key_offset(bytes, i)? + full_len;
            let at = VAR_LEAF_HEADER + i * VAR_LEAF_ENTRY;
            bytes[at..at + 4].copy_from_slice(&(shifted as u32).to_be_bytes());
        }
    }
    bytes.copy_within(
        entry_at + VAR_LEAF_ENTRY..VAR_LEAF_HEADER + count * VAR_LEAF_ENTRY,
        entry_at,
    );
    bytes[2..6].copy_from_slice(&((count - 1) as u32).to_be_bytes());
    Ok(())
}

/// An interior node of the fixed-key (5) or var-key (3) family.
pub(crate) struct FieldInterior<'a> {
    bytes: &'a [u8],
    /// Node type byte, kept for diagnostics.
    #[allow(dead_code)]
    node_type: u8,
    var_key: bool,
    key_size: usize,
    /// Primary-key width for an `IndexField` key, `None` for a plain string key.
    pk_len: Option<usize>,
}

impl<'a> FieldInterior<'a> {
    pub(crate) fn new(bytes: &'a [u8], shape: KeyShape) -> Result<Self, i32> {
        let node_type = *bytes.first().ok_or_else(|| internal("empty node buffer"))?;
        match node_family(node_type)? {
            NodeFamily::Interior => {}
            _ => return Err(internal("expected an interior node")),
        }
        let key_size = match shape {
            KeyShape::Fixed(size) => size,
            KeyShape::Var { .. } => 0,
        };
        let pk_len = match shape {
            KeyShape::Var { pk_len } => pk_len,
            KeyShape::Fixed(_) => None,
        };
        let value = FieldInterior {
            bytes,
            node_type,
            var_key: is_var_key_family(node_type),
            key_size,
            pk_len,
        };
        let header = if value.var_key {
            VARKEY_HEADER_SIZE
        } else {
            FIXED_HEADER_SIZE
        };
        let end = header
            .checked_add(value.key_count().saturating_mul(value.entry_size()))
            .ok_or_else(|| internal("node offset overflow"))?;
        if end > bytes.len() {
            return Err(internal("interior key count exceeds node buffer"));
        }
        Ok(value)
    }

    /// Node type byte, kept for diagnostics.
    #[allow(dead_code)]
    pub(crate) fn node_type(&self) -> u8 {
        self.node_type
    }

    pub(crate) fn key_count(&self) -> usize {
        read_u32(self.bytes, key_count_offset(self.var_key)).unwrap_or(0)
    }

    fn entry_size(&self) -> usize {
        if self.var_key {
            // [KeyOff:4][Child:4]
            8
        } else {
            self.key_size + 4
        }
    }

    /// Leftmost child pointer (entry 0 of an interior node).
    pub(crate) fn first_child(&self) -> Result<i32, i32> {
        self.child(0)
    }

    /// Rightmost child pointer: keys at or above the last separator live in the
    /// last child (`btree/interior.rs:25-26`, "keys below separator 0 use child 0").
    pub(crate) fn last_child(&self) -> Result<i32, i32> {
        let count = self.key_count();
        if count == 0 {
            return Err(internal("interior node has no children"));
        }
        self.child(count - 1)
    }

    /// Child pointer at `index`. Interior entries are `(key, child)` pairs, so a node
    /// with `n` keys has `n` children and the leftmost child lives at index 0
    /// (`interior.rs:19-22` for the long-key sibling of this layout).
    pub(crate) fn child(&self, index: usize) -> Result<i32, i32> {
        if index >= self.key_count() {
            return Err(internal("interior child index out of range"));
        }
        let header = if self.var_key {
            VARKEY_HEADER_SIZE
        } else {
            FIXED_HEADER_SIZE
        };
        let entry = header
            .checked_add(index.saturating_mul(self.entry_size()))
            .ok_or_else(|| internal("node offset overflow"))?;
        let offset = if self.var_key {
            entry + 4
        } else {
            entry + self.key_size
        };
        read_i32(self.bytes, offset)
    }

    /// Key bytes of entry `index`, decoded the same way [`FieldLeaf::key`] decodes
    /// leaf keys (a var-key entry points at a length-prefixed `StringField`).
    pub(crate) fn key(&self, index: usize) -> Result<&'a [u8], i32> {
        if index >= self.key_count() {
            return Err(internal("interior key index out of range"));
        }
        let entry = self.entry_offset(index)?;
        if !self.var_key {
            return self
                .bytes
                .get(entry..entry + self.key_size)
                .ok_or_else(|| internal("key exceeds node buffer"));
        }
        let offset = read_u32(self.bytes, entry)?;
        let encoded = var_key_len(self.pk_len, self.bytes, offset)?;
        let end = offset
            .checked_add(encoded)
            .ok_or_else(|| internal("key length overflow"))?;
        if encoded < 4 || end > self.bytes.len() {
            return Err(internal("key exceeds node buffer"));
        }
        // Full stored encoding, length prefix included -- see FieldLeaf::key.
        Ok(&self.bytes[offset..end])
    }

    /// Child that owns `key`: the first entry whose separator is at or above it, else the
    /// last child (Ghidra's interior keys are the maximum key of the child they point
    /// at, so the rightmost child owns every key above the last separator).
    pub(crate) fn find_child(&self, key: &[u8]) -> Result<usize, i32> {
        let count = self.key_count();
        if count == 0 {
            return Err(internal("interior node has no children"));
        }
        let mut low = 0usize;
        let mut high = count;
        while low < high {
            let middle = (low + high) / 2;
            if self.key(middle)? >= key {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        Ok(low.min(count - 1))
    }

    /// Child whose key range contains `key` when the node's separators are the first
    /// key of each child (which is what Ghidra's index tables store): the last separator
    /// at or below `key`, or the first child when `key` sorts before every separator.
    ///
    /// [`Self::find_child`] answers a different question - the first separator at or
    /// above the key - which lands on the right child only when the key exists verbatim.
    pub(crate) fn find_child_floor(&self, key: &[u8], order: KeyOrder) -> Result<usize, i32> {
        let count = self.key_count();
        if count == 0 {
            return Err(internal("interior node has no children"));
        }
        let mut low = 0usize;
        let mut high = count;
        while low < high {
            let middle = (low + high) / 2;
            if compare_keys(&self.key(middle)?, key, order) != std::cmp::Ordering::Greater {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(low.saturating_sub(1))
    }

    /// Byte offset of entry `index` from the start of the node.
    fn entry_offset(&self, index: usize) -> Result<usize, i32> {
        let header = if self.var_key {
            VARKEY_HEADER_SIZE
        } else {
            FIXED_HEADER_SIZE
        };
        header
            .checked_add(index.saturating_mul(self.entry_size()))
            .ok_or_else(|| internal("node offset overflow"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn put_i32(bytes: &mut [u8], offset: usize, value: i32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Fixed-key leaf whose entries are `[key][RecOff][Ind]` (node type 6).
    fn fixed_varrec_leaf(key_size: usize, entries: &[(Vec<u8>, usize, u8)], total: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 6;
        put_u32(&mut bytes, 1, entries.len() as u32);
        put_i32(&mut bytes, 5, -1);
        put_i32(&mut bytes, 9, -1);
        let mut offset = 13;
        for (key, record_offset, indirect) in entries {
            assert_eq!(key.len(), key_size);
            bytes[offset..offset + key_size].copy_from_slice(key);
            put_u32(&mut bytes, offset + key_size, *record_offset as u32);
            bytes[offset + key_size + 4] = *indirect;
            offset += key_size + 5;
        }
        bytes
    }

    /// Fixed-key leaf whose entries are `[key][Record]` (node type 7).
    fn fixed_fixedrec_leaf(key_size: usize, record_length: usize, keys: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0u8; 13 + keys.len() * (key_size + record_length)];
        bytes[0] = 7;
        put_u32(&mut bytes, 1, keys.len() as u32);
        put_i32(&mut bytes, 5, -1);
        put_i32(&mut bytes, 9, -1);
        let mut offset = 13;
        for (index, key) in keys.iter().enumerate() {
            bytes[offset..offset + key_size].copy_from_slice(key);
            for byte in &mut bytes[offset + key_size..offset + key_size + record_length] {
                *byte = index as u8;
            }
            offset += key_size + record_length;
        }
        bytes
    }

    fn string_key(value: &[u8]) -> Vec<u8> {
        let mut bytes = (value.len() as i32).to_be_bytes().to_vec();
        bytes.extend_from_slice(value);
        bytes
    }

    #[test]
    fn fixed_rec_leaf_exposes_inline_records() {
        let keys = vec![vec![0xa1; 16], vec![0xa2; 16], vec![0xa3; 16]];
        let bytes = fixed_fixedrec_leaf(16, 4, &keys);
        let leaf = FieldLeaf::new(&bytes, KeyShape::Fixed(16), 4).unwrap();

        assert_eq!(leaf.key_count(), 3);
        assert_eq!(leaf.node_type(), 7);
        assert_eq!(leaf.key(1).unwrap(), &[0xa2; 16][..]);
        assert_eq!(
            leaf.record(0).unwrap(),
            RecordSlot::Inline {
                offset: 13 + 16,
                length: 4
            }
        );
        assert_eq!(
            leaf.record(2).unwrap(),
            RecordSlot::Inline {
                offset: 13 + 2 * 20 + 16,
                length: 4
            }
        );
    }

    #[test]
    fn fixed_rec_leaf_supports_zero_column_index_tables() {
        let keys = vec![vec![0x01; 9], vec![0x02; 9]];
        let bytes = fixed_fixedrec_leaf(9, 0, &keys);
        let leaf = FieldLeaf::new(&bytes, KeyShape::Fixed(9), 0).unwrap();

        assert_eq!(leaf.key(0).unwrap(), &[0x01; 9][..]);
        assert_eq!(
            leaf.record(1).unwrap(),
            RecordSlot::Inline {
                offset: 13 + 9 + 9,
                length: 0
            }
        );
    }

    #[test]
    fn fixed_var_rec_leaf_derives_body_lengths_from_neighbouring_offsets() {
        let entries = vec![
            (vec![0x10; 16], 200usize, 0u8),
            (vec![0x20; 16], 180, 0),
            (vec![0x30; 16], 160, 0),
        ];
        let bytes = fixed_varrec_leaf(16, &entries, 256);
        let leaf = FieldLeaf::new(&bytes, KeyShape::Fixed(16), 0).unwrap();

        assert_eq!(leaf.key(2).unwrap(), &[0x30; 16][..]);
        assert_eq!(
            leaf.record(0).unwrap(),
            RecordSlot::Inline {
                offset: 200,
                length: 56
            }
        );
        assert_eq!(
            leaf.record(1).unwrap(),
            RecordSlot::Inline {
                offset: 180,
                length: 20
            }
        );
        assert_eq!(
            leaf.record(2).unwrap(),
            RecordSlot::Inline {
                offset: 160,
                length: 20
            }
        );
    }

    #[test]
    fn fixed_var_rec_leaf_reports_indirect_records() {
        let entries = vec![(vec![0x44; 9], 240usize, 1u8)];
        let mut bytes = fixed_varrec_leaf(9, &entries, 256);
        put_i32(&mut bytes, 240, 77);
        let leaf = FieldLeaf::new(&bytes, KeyShape::Fixed(9), 0).unwrap();

        assert_eq!(leaf.record(0).unwrap(), RecordSlot::Indirect { chain: 77 });
    }

    #[test]
    fn var_key_leaf_reads_string_keys_and_inline_bodies() {
        let mut bytes = vec![0u8; 256];
        bytes[0] = 4;
        bytes[1] = 4; // StringField
        put_u32(&mut bytes, 2, 2);
        put_i32(&mut bytes, 6, -1);
        put_i32(&mut bytes, 10, -1);

        let key0 = string_key(b"ab"); // 6 bytes at 230
        let key1 = string_key(b"c"); // 5 bytes at 220
        bytes[230..236].copy_from_slice(&key0);
        bytes[220..225].copy_from_slice(&key1);
        // Entry 0 at 14, entry 1 at 19.
        put_u32(&mut bytes, 14, 230);
        bytes[18] = 0;
        put_u32(&mut bytes, 19, 220);
        bytes[23] = 0;

        let leaf = FieldLeaf::new(&bytes, KeyShape::Var { pk_len: None }, 0).unwrap();
        assert_eq!(leaf.key_count(), 2);
        assert!(leaf.is_var_key());
        // Keys come back in full stored encoding: length prefix included (DA130).
        assert_eq!(leaf.key(0).unwrap(), &[0, 0, 0, 2, b'a', b'b'][..]);
        assert_eq!(leaf.key(1).unwrap(), &[0, 0, 0, 1, b'c'][..]);
        // Java's VarKeyRecordNode packs [key][record] per entry, so entry 1's
        // record ends where entry 0's key starts: 225..230 is five bytes, not the
        // eleven a distance heuristic between record starts would report.
        assert_eq!(
            leaf.record(0).unwrap(),
            RecordSlot::Inline {
                offset: 236,
                length: 20
            }
        );
        assert_eq!(
            leaf.record(1).unwrap(),
            RecordSlot::Inline {
                offset: 225,
                length: 5
            }
        );
    }

    #[test]
    fn var_key_leaf_reads_index_keys_with_primary_key_tail() {
        let mut bytes = vec![0u8; 128];
        bytes[0] = 4;
        bytes[1] = 0x34;
        put_u32(&mut bytes, 2, 1);
        put_i32(&mut bytes, 6, -1);
        put_i32(&mut bytes, 10, -1);

        let mut key = string_key(b"zz");
        key.extend_from_slice(&7i64.to_be_bytes()); // 14 bytes at 100
        bytes[100..114].copy_from_slice(&key);
        put_u32(&mut bytes, 14, 100);

        let leaf = FieldLeaf::new(
            &bytes,
            KeyShape::Var {
                pk_len: Some(8),
            },
            0,
        )
        .unwrap();
        // Full stored encoding: [len][value][pk] (DA130).
        assert_eq!(leaf.key(0).unwrap().len(), 14);
        assert_eq!(&leaf.key(0).unwrap()[4..6], b"zz");
        assert_eq!(&leaf.key(0).unwrap()[6..], &7i64.to_be_bytes());
        assert_eq!(leaf.record(0).unwrap(), RecordSlot::Inline { offset: 114, length: 14 });
    }

    #[test]
    fn interior_nodes_expose_their_children() {
        let mut fixed = vec![0u8; 64];
        fixed[0] = 5;
        put_u32(&mut fixed, 1, 2);
        fixed[5..14].copy_from_slice(&[0x01; 9]);
        put_i32(&mut fixed, 14, 100);
        fixed[18..27].copy_from_slice(&[0x02; 9]);
        put_i32(&mut fixed, 27, 200);

        let interior = FieldInterior::new(&fixed, KeyShape::Fixed(9)).unwrap();
        assert_eq!(interior.key_count(), 2);
        assert_eq!(interior.child(0).unwrap(), 100);
        assert_eq!(interior.child(1).unwrap(), 200);

        let mut var = vec![0u8; 64];
        var[0] = 3;
        var[1] = 4;
        put_u32(&mut var, 2, 1);
        put_u32(&mut var, 6, 40);
        put_i32(&mut var, 10, 300);

        let interior = FieldInterior::new(&var, KeyShape::Var { pk_len: None }).unwrap();
        assert_eq!(interior.child(0).unwrap(), 300);
        assert_eq!(interior.child(1), Err(GN_E_INTERNAL));
    }

    #[test]
    fn corrupt_nodes_are_rejected_instead_of_panicking() {
        // Key count larger than the buffer can hold.
        let mut bytes = vec![0u8; 32];
        bytes[0] = 7;
        put_u32(&mut bytes, 1, 64);
        assert_eq!(
            FieldLeaf::new(&bytes, KeyShape::Fixed(16), 0).map(|_| ()),
            Err(GN_E_INTERNAL)
        );

        // A var-key leaf whose key offset points outside the buffer.
        let mut bytes = vec![0u8; 64];
        bytes[0] = 4;
        put_u32(&mut bytes, 2, 1);
        put_u32(&mut bytes, 14, 10_000);
        let leaf = FieldLeaf::new(&bytes, KeyShape::Var { pk_len: None }, 0).unwrap();
        assert_eq!(leaf.key(0), Err(GN_E_INTERNAL));

        // Node type 8 is a chained buffer, not a BTree node.
        let bytes = vec![8u8; 16];
        assert_eq!(
            FieldLeaf::new(&bytes, KeyShape::Fixed(8), 0).map(|_| ()),
            Err(GN_E_INTERNAL)
        );
    }

    #[test]
    fn leaf_links_use_family_specific_offsets() {
        let mut fixed = fixed_fixedrec_leaf(8, 0, &[vec![1u8; 8]]);
        put_i32(&mut fixed, 5, 12);
        put_i32(&mut fixed, 9, 34);
        let leaf = FieldLeaf::new(&fixed, KeyShape::Fixed(8), 0).unwrap();
        assert_eq!(leaf.previous_leaf(), 12);
        assert_eq!(leaf.next_leaf(), 34);

        let mut var = vec![0u8; 64];
        var[0] = 4;
        put_u32(&mut var, 2, 0);
        put_i32(&mut var, 6, 56);
        put_i32(&mut var, 10, 78);
        let leaf = FieldLeaf::new(&var, KeyShape::Var { pk_len: None }, 0).unwrap();
        assert_eq!(leaf.previous_leaf(), 56);
        assert_eq!(leaf.next_leaf(), 78);
    }

    /* ---- var-key leaf mutation (DA131 probe) ---- */

    fn idx_key(value: &str, pk: i64) -> Vec<u8> {
        let mut bytes = (value.len() as i32).to_be_bytes().to_vec();
        bytes.extend_from_slice(value.as_bytes());
        bytes.extend_from_slice(&pk.to_be_bytes());
        bytes
    }

    fn empty_var_leaf(total: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 4;
        bytes[1] = 0x34;
        put_i32(&mut bytes, 6, -1);
        put_i32(&mut bytes, 10, -1);
        bytes
    }

    /// Byte-exact against a leaf Java produced for the same three inserts
    /// (captured 2026-12-11 from VarKeyRecordNode via a 4096-byte DBHandle;
    /// buffer length 4091, entries at 14, records packed from the tail in
    /// reverse index order). This is the write-format compatibility proof:
    /// identical bytes are readable by Java's reader by construction.
    #[test]
    fn var_leaf_insert_matches_the_java_produced_bytes() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let mut bytes = empty_var_leaf(4091);
        for (value, pk) in [("alpha", 1000i64), ("beta", 1001), ("alpha", 1002)] {
            insert_var_key(&mut bytes, order, &idx_key(value, pk), &[])
                .expect("insert into empty leaf");
        }
        let mut expected = empty_var_leaf(4091);
        expected[2..6].copy_from_slice(&3u32.to_be_bytes());
        for (index, offset) in [4074u32, 4057, 4041].iter().enumerate() {
            let at = 14 + index * 5;
            expected[at..at + 4].copy_from_slice(&offset.to_be_bytes());
        }
        for (offset, key) in [
            (4074usize, idx_key("alpha", 1000)),
            (4057, idx_key("alpha", 1002)),
            (4041, idx_key("beta", 1001)),
        ] {
            expected[offset..offset + key.len()].copy_from_slice(&key);
        }
        assert_eq!(bytes, expected);
    }

    #[test]
    fn var_leaf_insert_delete_roundtrip_through_the_reader() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let shape = KeyShape::Var { pk_len: Some(8) };
        let mut bytes = empty_var_leaf(256);
        insert_var_key(&mut bytes, order, &idx_key("c", 3), &[9]).unwrap();
        insert_var_key(&mut bytes, order, &idx_key("a", 1), &[7]).unwrap();
        insert_var_key(&mut bytes, order, &idx_key("b", 2), &[]).unwrap();

        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.key_count(), 3);
        assert_eq!(leaf.key(0).unwrap(), idx_key("a", 1).as_slice());
        assert_eq!(leaf.key(1).unwrap(), idx_key("b", 2).as_slice());
        assert_eq!(leaf.key(2).unwrap(), idx_key("c", 3).as_slice());
        assert_eq!(leaf.inline_body(0).unwrap(), Some(&[7][..]));
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[][..]));
        assert_eq!(leaf.inline_body(2).unwrap(), Some(&[9][..]));

        assert_eq!(
            insert_var_key(&mut bytes, order, &idx_key("a", 1), &[]),
            Err(LeafWriteError::Exists)
        );
        delete_var_key(&mut bytes, order, &idx_key("b", 2)).unwrap();
        assert_eq!(
            delete_var_key(&mut bytes, order, &idx_key("b", 2)),
            Err(LeafWriteError::NotFound)
        );

        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.key_count(), 2);
        assert_eq!(leaf.key(0).unwrap(), idx_key("a", 1).as_slice());
        assert_eq!(leaf.key(1).unwrap(), idx_key("c", 3).as_slice());
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[9][..]));
    }

    #[test]
    fn var_leaf_insert_refuses_when_full() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let mut bytes = empty_var_leaf(512);
        let mut inserted = 0;
        loop {
            let key = idx_key(&format!("k{inserted:02}"), inserted as i64);
            match insert_var_key(&mut bytes, order, &key, &[1]) {
                Ok(()) => inserted += 1,
                Err(LeafWriteError::Full) => break,
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
            assert!(inserted < 64, "insert loop must terminate");
        }
        assert!(inserted >= 2, "some rows must fit before Full");
        let leaf = FieldLeaf::new(
            &bytes,
            KeyShape::Var { pk_len: Some(8) },
            0,
        )
        .unwrap();
        assert_eq!(leaf.key_count(), inserted);
    }
}
