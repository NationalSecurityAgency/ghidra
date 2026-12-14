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
//! Nothing here mutates the node: this module only reads. Writes for the var-key leaf and
//! the fixed-key fixed-record leaf live in `engine.rs` (G7, DA173); the fixed-key var-record
//! family (6) stays read-only until an index table needs it.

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
                // Fixed-key var-record leaves keep the key in the entry table,
                // so the record itself *is* the body (or its chain id).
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
        let key_length = self.key_length(index)?;
        if indirect {
            // Java `VarKeyRecordNode` writes the chain id at `offset + keyLen`
            // (`:771`); the record start holds the key itself.
            let at = offset
                .checked_add(key_length)
                .ok_or_else(|| internal("record offset overflow"))?;
            return read_i32(self.bytes, at).map(|chain| RecordSlot::Indirect { chain });
        }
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
    let raw = bytes.get(at..at + 4).ok_or(LeafWriteError::Corrupt)?;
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
    let max_record =
        ((bytes.len() - VAR_LEAF_HEADER) >> 2).saturating_sub(VAR_LEAF_ENTRY + key.len());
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
///
/// An indirect entry's chained body is *not* touched here: the caller owns
/// that buffer (see [`var_leaf_chain_id`]) and must release it.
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

/* ---- var-key record update / chained body write (G7) ---- *
 *
 * Java semantics ported here (`db/VarKeyRecordNode.java`):
 *   - `putRecord` on an existing key calls `updateRecord`, which rewrites the
 *     record in place and only falls back to delete+reinsert when the grown
 *     record does not fit (`updateRecord:723-725`);
 *   - bodies longer than `maxRecordLength` (`:682`, `:745`) leave a 4 byte
 *     chained buffer id in the record and set the entry's indirect flag
 *     (`:504-515`, id written at `offset + keyLen`, `:771`).
 * The chained buffer itself is owned by `db/chained.rs` (contract §2, L0);
 * these helpers only decide what the leaf image looks like.
 */

/// Java `VarKeyRecordNode.maxRecordLength`: the inline body ceiling that
/// keeps at least four records per node.
pub(crate) fn var_leaf_inline_max(bytes_len: usize, key_len: usize) -> usize {
    ((bytes_len - VAR_LEAF_HEADER) >> 2).saturating_sub(VAR_LEAF_ENTRY + key_len)
}

/// What a var-key leaf currently holds for `key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VarLeafEntry {
    /// Body stored inline; `body_len` is its length in the leaf image.
    Inline { body_len: usize },
    /// Body stored in a chained buffer; the leaf holds only the id.
    Indirect { chain_id: i32 },
}

fn var_leaf_entry_parts(
    bytes: &[u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
) -> Result<(usize, usize, usize), LeafWriteError> {
    let Some((pk_len, pk_signed)) = order.var_pk() else {
        return Err(LeafWriteError::Unsupported);
    };
    let count = var_leaf_count(bytes)?;
    let (index, exists) = var_leaf_lower_bound(bytes, pk_len, pk_signed, key, count)?;
    if !exists {
        return Err(LeafWriteError::NotFound);
    }
    let off = var_leaf_key_offset(bytes, index)?;
    let full_len = if index == 0 {
        bytes
            .len()
            .checked_sub(off)
            .ok_or(LeafWriteError::Corrupt)?
    } else {
        var_leaf_key_offset(bytes, index - 1)?
            .checked_sub(off)
            .ok_or(LeafWriteError::Corrupt)?
    };
    Ok((index, off, full_len))
}

/// Inspect the entry for `key`: `None` when the key is absent.
pub(crate) fn var_leaf_entry_state(
    bytes: &[u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
) -> Result<Option<VarLeafEntry>, LeafWriteError> {
    let (index, off, full_len) = match var_leaf_entry_parts(bytes, order, key) {
        Ok(parts) => parts,
        Err(LeafWriteError::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    let entry_at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    if bytes.get(entry_at + 4).copied().unwrap_or(0) != 0 {
        let at = off + key.len();
        let raw = bytes.get(at..at + 4).ok_or(LeafWriteError::Corrupt)?;
        return Ok(Some(VarLeafEntry::Indirect {
            chain_id: i32::from_be_bytes(raw.try_into().unwrap()),
        }));
    }
    Ok(Some(VarLeafEntry::Inline {
        body_len: full_len
            .checked_sub(key.len())
            .ok_or(LeafWriteError::Corrupt)?,
    }))
}

/// Chain id of the entry for `key`, when it stores its body indirectly.
pub(crate) fn var_leaf_chain_id(
    bytes: &[u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
) -> Result<Option<i32>, LeafWriteError> {
    match var_leaf_entry_state(bytes, order, key)? {
        Some(VarLeafEntry::Indirect { chain_id }) => Ok(Some(chain_id)),
        _ => Ok(None),
    }
}

/// Free bytes between the entry table and the lowest record (Java
/// `VarKeyRecordNode.getFreeSpace`).
fn var_leaf_free(bytes: &[u8], count: usize) -> Result<usize, LeafWriteError> {
    let data_end = if count == 0 {
        bytes.len()
    } else {
        var_leaf_key_offset(bytes, count - 1)?
    };
    data_end
        .checked_sub(VAR_LEAF_HEADER + count * VAR_LEAF_ENTRY)
        .ok_or(LeafWriteError::Corrupt)
}

/// Move records `from..count` by `delta` bytes (positive = toward the buffer
/// tail) and rewrite their entry offsets (Java `VarKeyRecordNode.moveRecords`).
/// Returns the byte offset `end + delta` Java uses as the insertion offset of
/// the new record (Java `moveRecords:543-568`).
fn var_leaf_move_records(
    bytes: &mut [u8],
    count: usize,
    from: usize,
    delta: isize,
) -> Result<usize, LeafWriteError> {
    if from > count {
        return Err(LeafWriteError::Corrupt);
    }
    // Appended record: nothing to move, the new record lands after the tail.
    if from == count {
        let end = if count == 0 {
            bytes.len()
        } else {
            var_leaf_key_offset(bytes, count - 1)?
        };
        return (end as isize)
            .checked_add(delta)
            .map(|offset| offset as usize)
            .ok_or(LeafWriteError::Corrupt);
    }
    // The moved block runs from the lowest record up to the record before
    // `from`; for `from == 0` it runs to the leaf tail.
    let start = var_leaf_key_offset(bytes, count - 1)?;
    let end = if from == 0 {
        bytes.len()
    } else {
        var_leaf_key_offset(bytes, from - 1)?
    };
    if delta != 0 {
        let target = (start as isize)
            .checked_add(delta)
            .ok_or(LeafWriteError::Corrupt)? as usize;
        bytes.copy_within(start..end, target);
        for i in from..count {
            let shifted = (var_leaf_key_offset(bytes, i)? as isize)
                .checked_add(delta)
                .ok_or(LeafWriteError::Corrupt)? as usize;
            let at = VAR_LEAF_HEADER + i * VAR_LEAF_ENTRY;
            bytes[at..at + 4].copy_from_slice(&(shifted as u32).to_be_bytes());
        }
    }
    (end as isize)
        .checked_add(delta)
        .map(|offset| offset as usize)
        .ok_or(LeafWriteError::Corrupt)
}

/// Write `key` + `body` at `offset` and point entry `index` at it.
fn var_leaf_write_record(
    bytes: &mut [u8],
    index: usize,
    offset: usize,
    key: &[u8],
    body: &[u8],
    indirect: bool,
) -> Result<(), LeafWriteError> {
    let end = offset
        .checked_add(key.len() + body.len())
        .ok_or(LeafWriteError::Corrupt)?;
    if end > bytes.len() {
        return Err(LeafWriteError::Full);
    }
    bytes[offset..offset + key.len()].copy_from_slice(key);
    bytes[offset + key.len()..end].copy_from_slice(body);
    let at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    bytes[at..at + 4].copy_from_slice(&(offset as u32).to_be_bytes());
    bytes[at + 4] = u8::from(indirect);
    Ok(())
}

/// Rewrite the body of an existing inline entry in place (Java
/// `VarKeyRecordNode.updateRecord`). `Ok(false)` means the grown record does
/// not fit next to its neighbours and the caller must fall back to
/// delete+reinsert (`updateRecord:723-725`).
pub(crate) fn update_var_key_inline(
    bytes: &mut [u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
    body: &[u8],
) -> Result<bool, LeafWriteError> {
    let (index, off, full_len) = var_leaf_entry_parts(bytes, order, key)?;
    let entry_at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    if bytes.get(entry_at + 4).copied().unwrap_or(0) != 0 {
        return Err(LeafWriteError::Indirect);
    }
    if body.len() > var_leaf_inline_max(bytes.len(), key.len()) {
        return Err(LeafWriteError::TooLarge);
    }
    let count = var_leaf_count(bytes)?;
    let old_body = full_len
        .checked_sub(key.len())
        .ok_or(LeafWriteError::Corrupt)?;
    let shift = old_body as isize - body.len() as isize;
    if shift < 0 {
        let free = var_leaf_free(bytes, count)?;
        if body.len() > old_body.saturating_add(free) {
            return Ok(false);
        }
    }
    var_leaf_move_records(bytes, count, index + 1, shift)?;
    let new_off = (off as isize)
        .checked_add(shift)
        .ok_or(LeafWriteError::Corrupt)? as usize;
    var_leaf_write_record(bytes, index, new_off, key, body, false)?;
    Ok(true)
}

/// Turn an existing inline entry into an indirect one, keeping only the
/// chain id (Java `updateRecord:682-701`).
pub(crate) fn update_var_key_to_indirect(
    bytes: &mut [u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
    chain_id: i32,
) -> Result<(), LeafWriteError> {
    let (index, off, full_len) = var_leaf_entry_parts(bytes, order, key)?;
    let count = var_leaf_count(bytes)?;
    let old_body = full_len
        .checked_sub(key.len())
        .ok_or(LeafWriteError::Corrupt)?;
    // Java writes the id over the old body tail and then shifts by
    // `oldLen - 4`; both steps require the body to be longer than the id.
    if old_body < 4 {
        return Err(LeafWriteError::Corrupt);
    }
    let shift = old_body as isize - 4;
    var_leaf_move_records(bytes, count, index + 1, shift)?;
    let new_off = (off as isize)
        .checked_add(shift)
        .ok_or(LeafWriteError::Corrupt)? as usize;
    var_leaf_write_record(bytes, index, new_off, key, &chain_id.to_be_bytes(), true)?;
    Ok(())
}

/// Turn an existing indirect entry back into an inline one (Java
/// `updateRecord:702-704`). `Ok(false)` when the body does not fit.
pub(crate) fn update_var_key_to_inline(
    bytes: &mut [u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
    body: &[u8],
) -> Result<bool, LeafWriteError> {
    let (index, off, full_len) = var_leaf_entry_parts(bytes, order, key)?;
    let entry_at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    if bytes.get(entry_at + 4).copied().unwrap_or(0) == 0 {
        return Err(LeafWriteError::Corrupt);
    }
    if body.len() > var_leaf_inline_max(bytes.len(), key.len()) {
        return Err(LeafWriteError::TooLarge);
    }
    let count = var_leaf_count(bytes)?;
    let old_body = full_len
        .checked_sub(key.len())
        .ok_or(LeafWriteError::Corrupt)?;
    let shift = old_body as isize - body.len() as isize;
    if shift < 0 {
        let free = var_leaf_free(bytes, count)?;
        if body.len() > old_body.saturating_add(free) {
            return Ok(false);
        }
    }
    var_leaf_move_records(bytes, count, index + 1, shift)?;
    let new_off = (off as isize)
        .checked_add(shift)
        .ok_or(LeafWriteError::Corrupt)? as usize;
    var_leaf_write_record(bytes, index, new_off, key, body, false)?;
    Ok(true)
}

/// Insert a new entry whose body lives in a chained buffer (Java
/// `insertRecord` indirect branch, `:745-777`).
pub(crate) fn insert_var_key_indirect(
    bytes: &mut [u8],
    order: crate::db::table::KeyOrder,
    key: &[u8],
    chain_id: i32,
) -> Result<(), LeafWriteError> {
    let Some((pk_len, pk_signed)) = order.var_pk() else {
        return Err(LeafWriteError::Unsupported);
    };
    let count = var_leaf_count(bytes)?;
    let (index, exists) = var_leaf_lower_bound(bytes, pk_len, pk_signed, key, count)?;
    if exists {
        return Err(LeafWriteError::Exists);
    }
    let body = chain_id.to_be_bytes();
    let total = key.len() + body.len();
    let free = var_leaf_free(bytes, count)?;
    if total + VAR_LEAF_ENTRY > free {
        return Err(LeafWriteError::Full);
    }
    let insert_offset = var_leaf_move_records(bytes, count, index, -(total as isize))?;
    let entry_at = VAR_LEAF_HEADER + index * VAR_LEAF_ENTRY;
    bytes.copy_within(
        entry_at..VAR_LEAF_HEADER + count * VAR_LEAF_ENTRY,
        entry_at + VAR_LEAF_ENTRY,
    );
    bytes[2..6].copy_from_slice(&((count + 1) as u32).to_be_bytes());
    var_leaf_write_record(bytes, index, insert_offset, key, &body, true)?;
    Ok(())
}

/// Overwrite the body of an existing fixed-record entry (Java
/// `FixedKeyFixedRecNode.updateRecord:146-150`).
pub(crate) fn update_fixed_key(
    bytes: &mut [u8],
    key_size: usize,
    record_length: usize,
    order: crate::db::table::KeyOrder,
    key: &[u8],
    body: &[u8],
) -> Result<(), LeafWriteError> {
    if key.len() != key_size || body.len() != record_length {
        return Err(LeafWriteError::Corrupt);
    }
    let stride = key_size + record_length;
    let count = fixed_leaf_count(bytes)?;
    let (index, exists) =
        fixed_leaf_lower_bound(bytes, key_size, record_length, order, key, count)?;
    if !exists {
        return Err(LeafWriteError::NotFound);
    }
    let at = FIXED_LEAF_HEADER + index * stride;
    bytes[at + key_size..at + stride].copy_from_slice(body);
    Ok(())
}

/* ---- var-key split/interior image manipulation (DA133) ---- *
 *
 * Pure byte-image ports of Java's VarKeyRecordNode.splitData and
 * VarKeyInteriorNode.insertEntry/updateKey/moveKeysRight: records and
 * keys pack from the buffer tail in reverse index order, entry tables
 * shift in place, separators are each child's first key. Splits choose
 * their index by the same byte-halfway rule (`getSplitIndex` /
 * `getOffsetIndex`), so tree shapes track Java's choices. Link fields
 * (prev/next leaf) are the caller's/engine's business, not these fns'.
 */

const VAR_INTERIOR_HEADER: usize = 6; // type + keyType + count
const VAR_INTERIOR_ENTRY: usize = 8; // [keyOffset:4][childId:4]

fn var_interior_count(bytes: &[u8]) -> Result<usize, LeafWriteError> {
    if bytes.len() < VAR_INTERIOR_HEADER || bytes[0] != 3 {
        return Err(LeafWriteError::Corrupt);
    }
    Ok(u32::from_be_bytes(bytes[2..6].try_into().unwrap()) as usize)
}

fn var_interior_key_offset(bytes: &[u8], index: usize) -> Result<usize, LeafWriteError> {
    let at = VAR_INTERIOR_HEADER + index * VAR_INTERIOR_ENTRY;
    let raw = bytes.get(at..at + 4).ok_or(LeafWriteError::Corrupt)?;
    Ok(u32::from_be_bytes(raw.try_into().unwrap()) as usize)
}

fn var_interior_stored_key<'a>(
    bytes: &'a [u8],
    pk_len: usize,
    index: usize,
) -> Result<&'a [u8], LeafWriteError> {
    let offset = var_interior_key_offset(bytes, index)?;
    let len = var_key_len(Some(pk_len), bytes, offset).map_err(|_| LeafWriteError::Corrupt)?;
    bytes
        .get(offset..offset + len)
        .ok_or(LeafWriteError::Corrupt)
}

fn var_interior_free(bytes: &[u8], pk_len: usize) -> Result<usize, LeafWriteError> {
    let count = var_interior_count(bytes)?;
    let data_end = if count == 0 {
        bytes.len()
    } else {
        var_interior_key_offset(bytes, count - 1)?
    };
    let _ = pk_len;
    data_end
        .checked_sub(VAR_INTERIOR_HEADER + count * VAR_INTERIOR_ENTRY)
        .ok_or(LeafWriteError::Corrupt)
}

/// Java `VarKeyRecordNode.getSplitIndex`: binary search over descending
/// key offsets for the halfway byte of the data region.
fn var_leaf_split_index(bytes: &[u8], count: usize) -> Result<usize, LeafWriteError> {
    let halfway = ((if count == 0 {
        bytes.len()
    } else {
        var_leaf_key_offset(bytes, count - 1)?
    } + bytes.len())
        / 2) as i64;
    let (mut min, mut max) = (0i64, count as i64 - 1);
    while min <= max {
        let i = ((min + max) / 2) as usize;
        let offset = var_leaf_key_offset(bytes, i)? as i64;
        if offset == halfway {
            return Ok(i);
        } else if offset < halfway {
            max = i as i64 - 1;
        } else {
            min = i as i64 + 1;
        }
    }
    Ok(min as usize)
}

/// Java `VarKeyInteriorNode.getOffsetIndex`: same search over interior
/// key offsets.
fn var_offset_index(bytes: &[u8], pk_len: usize, offset: usize) -> Result<usize, LeafWriteError> {
    let count = var_interior_count(bytes)?;
    let _ = pk_len;
    let (mut min, mut max) = (0i64, count as i64 - 1);
    while min <= max {
        let i = ((min + max) / 2) as usize;
        let key_off = var_interior_key_offset(bytes, i)? as i64;
        if key_off == offset as i64 {
            return Ok(i);
        } else if key_off < offset as i64 {
            max = i as i64 - 1;
        } else {
            min = i as i64 + 1;
        }
    }
    Ok(min as usize)
}

/// Java `splitData`: move the right half of `left` into the prepared empty
/// leaf `right` (caller zeroed it and set type/key-type/link headers).
/// Returns the split index (first index now living in `right`).
#[allow(dead_code)] // engine integration follows below in this batch
pub(crate) fn split_var_leaf(
    left: &mut [u8],
    right: &mut [u8],
    pk_len: usize,
) -> Result<usize, LeafWriteError> {
    let count = var_leaf_count(left)?;
    if count == 0 {
        return Err(LeafWriteError::Corrupt);
    }
    let split_index = var_leaf_split_index(left, count)?;
    let right_count = count - split_index;
    if right_count == 0 {
        return Err(LeafWriteError::Corrupt);
    }
    let start = var_leaf_key_offset(left, count - 1)?;
    let end = if split_index == 0 {
        left.len()
    } else {
        var_leaf_key_offset(left, split_index - 1)?
    };
    let len = end - start;
    if len > right.len() {
        return Err(LeafWriteError::Full);
    }
    let right_off = right.len() - len;
    right[right_off..right_off + len].copy_from_slice(&left[start..end]);
    right[VAR_LEAF_HEADER..VAR_LEAF_HEADER + right_count * VAR_LEAF_ENTRY].copy_from_slice(
        &left[VAR_LEAF_HEADER + split_index * VAR_LEAF_ENTRY
            ..VAR_LEAF_HEADER + count * VAR_LEAF_ENTRY],
    );
    let correction = right.len() as i64 - end as i64;
    for i in 0..right_count {
        let at = VAR_LEAF_HEADER + i * VAR_LEAF_ENTRY;
        let raw = u32::from_be_bytes(right[at..at + 4].try_into().unwrap()) as i64;
        right[at..at + 4].copy_from_slice(&((raw + correction) as u32).to_be_bytes());
    }
    left[2..6].copy_from_slice(&(split_index as u32).to_be_bytes());
    right[2..6].copy_from_slice(&(right_count as u32).to_be_bytes());
    Ok(split_index)
}

/// Java interior `moveKeys` (data-region shift shared by insert/update).
fn var_move_keys(
    bytes: &mut [u8],
    pk_len: usize,
    index: usize,
    offset: i32,
) -> Result<usize, LeafWriteError> {
    let count = var_interior_count(bytes)?;
    if index == count {
        let base = if index == 0 {
            bytes.len() as i64
        } else {
            var_interior_key_offset(bytes, count - 1)? as i64
        };
        return Ok((base + offset as i64) as usize);
    }
    if index > count {
        return Err(LeafWriteError::Corrupt);
    }
    let start = var_interior_key_offset(bytes, count - 1)?;
    let end = if index == 0 {
        bytes.len()
    } else {
        var_interior_key_offset(bytes, index - 1)?
    };
    let dst = (start as i64 + offset as i64) as usize;
    if dst > end {
        return Err(LeafWriteError::Corrupt);
    }
    bytes.copy_within(start..end, dst);
    for i in index..count {
        let at = VAR_INTERIOR_HEADER + i * VAR_INTERIOR_ENTRY;
        let current = var_interior_key_offset(bytes, i)? as i64;
        bytes[at..at + 4].copy_from_slice(&((current + offset as i64) as u32).to_be_bytes());
    }
    let _ = pk_len;
    Ok((end as i64 + offset as i64) as usize)
}

/// Java `VarKeyInteriorNode.insertEntry` (caller has checked free space
/// the way `insert` does; refused here as `Full` when it does not fit).
#[allow(dead_code)]
pub(crate) fn insert_var_interior_entry(
    bytes: &mut [u8],
    pk_len: usize,
    index: usize,
    key: &[u8],
    child: i32,
) -> Result<(), LeafWriteError> {
    let count = var_interior_count(bytes)?;
    if index > count {
        return Err(LeafWriteError::Corrupt);
    }
    if key.len() + VAR_INTERIOR_ENTRY > var_interior_free(bytes, pk_len)? {
        return Err(LeafWriteError::Full);
    }
    let offset = var_move_keys(bytes, pk_len, index, -(key.len() as i32))?;
    let start = VAR_INTERIOR_HEADER + index * VAR_INTERIOR_ENTRY;
    bytes.copy_within(
        start..VAR_INTERIOR_HEADER + count * VAR_INTERIOR_ENTRY,
        start + VAR_INTERIOR_ENTRY,
    );
    bytes[start..start + 4].copy_from_slice(&(offset as u32).to_be_bytes());
    bytes[start + 4..start + 8].copy_from_slice(&child.to_be_bytes());
    bytes[offset..offset + key.len()].copy_from_slice(key);
    bytes[2..6].copy_from_slice(&((count + 1) as u32).to_be_bytes());
    Ok(())
}

/// Java `VarKeyInteriorNode.updateKey`: replace the separator at `index`,
/// shifting the data region by the length delta.
#[allow(dead_code)]
pub(crate) fn update_var_interior_key(
    bytes: &mut [u8],
    pk_len: usize,
    index: usize,
    new_key: &[u8],
) -> Result<(), LeafWriteError> {
    let count = var_interior_count(bytes)?;
    if index >= count {
        return Err(LeafWriteError::Corrupt);
    }
    let old_len = var_interior_stored_key(bytes, pk_len, index)?.len();
    if new_key.len() > old_len + var_interior_free(bytes, pk_len)? {
        return Err(LeafWriteError::Full);
    }
    let delta = old_len as i32 - new_key.len() as i32;
    let offset = var_move_keys(bytes, pk_len, index + 1, delta)?;
    bytes[offset..offset + new_key.len()].copy_from_slice(new_key);
    let at = VAR_INTERIOR_HEADER + index * VAR_INTERIOR_ENTRY;
    bytes[at..at + 4].copy_from_slice(&(offset as u32).to_be_bytes());
    Ok(())
}

/// Java `moveKeysRight` half of interior `split`: move the last
/// `count - split_index` entries of `left` into the prepared empty
/// interior `right`. Returns the split index.
#[allow(dead_code)]
pub(crate) fn split_var_interior(
    left: &mut [u8],
    right: &mut [u8],
    pk_len: usize,
) -> Result<usize, LeafWriteError> {
    let count = var_interior_count(left)?;
    if count == 0 || var_interior_count(right)? != 0 {
        return Err(LeafWriteError::Corrupt);
    }
    let halfway = ((var_interior_key_offset(left, count - 1)? + left.len()) / 2) as i64;
    let split_index = var_offset_index(left, pk_len, halfway as usize)?;
    let right_count = count - split_index;
    if right_count == 0 {
        return Err(LeafWriteError::Corrupt);
    }
    let left_offset = var_interior_key_offset(left, count - 1)?;
    let len = var_interior_key_offset(left, split_index - 1)? - left_offset;
    let right_offset = var_move_keys(right, pk_len, 0, -(len as i32))?;
    right[right_offset..right_offset + len].copy_from_slice(&left[left_offset..left_offset + len]);
    let entry_at = VAR_INTERIOR_HEADER + split_index * VAR_INTERIOR_ENTRY;
    right[VAR_INTERIOR_HEADER..VAR_INTERIOR_HEADER + right_count * VAR_INTERIOR_ENTRY]
        .copy_from_slice(&left[entry_at..entry_at + right_count * VAR_INTERIOR_ENTRY]);
    let correction = right_offset as i64 - left_offset as i64;
    for i in 0..right_count {
        let at = VAR_INTERIOR_HEADER + i * VAR_INTERIOR_ENTRY;
        let raw = u32::from_be_bytes(right[at..at + 4].try_into().unwrap()) as i64;
        right[at..at + 4].copy_from_slice(&((raw + correction) as u32).to_be_bytes());
    }
    left[2..6].copy_from_slice(&(split_index as u32).to_be_bytes());
    right[2..6].copy_from_slice(&(right_count as u32).to_be_bytes());
    Ok(split_index)
}

/// Build a fresh var interior image from `(separator, child)` entries
/// (Java `VarKeyInteriorNode` two-child constructor generalized):
/// header `[3][keyType][count]`, entries from offset 6, keys packed
/// from the tail in reverse index order. `bytes` is fully overwritten.
#[allow(dead_code)]
pub(crate) fn build_var_interior(
    bytes: &mut [u8],
    key_type: u8,
    entries: &[(Vec<u8>, i32)],
) -> Result<(), LeafWriteError> {
    bytes.fill(0);
    if VAR_INTERIOR_HEADER + entries.len() * VAR_INTERIOR_ENTRY > bytes.len() {
        return Err(LeafWriteError::Full);
    }
    bytes[0] = 3;
    bytes[1] = key_type;
    bytes[2..6].copy_from_slice(&(entries.len() as u32).to_be_bytes());
    let mut cursor = bytes.len();
    for (index, (key, child)) in entries.iter().enumerate() {
        cursor = cursor.checked_sub(key.len()).ok_or(LeafWriteError::Full)?;
        if cursor < VAR_INTERIOR_HEADER + (index + 1) * VAR_INTERIOR_ENTRY {
            return Err(LeafWriteError::Full);
        }
        bytes[cursor..cursor + key.len()].copy_from_slice(key);
        let at = VAR_INTERIOR_HEADER + index * VAR_INTERIOR_ENTRY;
        bytes[at..at + 4].copy_from_slice(&(cursor as u32).to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&child.to_be_bytes());
    }
    Ok(())
}

/// First separator index whose key is greater than `key` -- the insertion
/// point for a new sibling entry (Java `getKeyIndex` negation).
#[allow(dead_code)]
pub(crate) fn var_interior_lower_bound(
    bytes: &[u8],
    pk_len: usize,
    pk_signed: bool,
    key: &[u8],
) -> Result<usize, LeafWriteError> {
    let count = var_interior_count(bytes)?;
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let sep = var_interior_stored_key(bytes, pk_len, mid)?;
        match crate::db::btree::fieldkey::compare_var_keys(sep, key, pk_len, pk_signed) {
            core::cmp::Ordering::Less | core::cmp::Ordering::Equal => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(lo)
}

/* ---- fixed-key leaf/interior mutation (LS-3 T2 Phase 3, DA135) ---- *
 *
 * Type 7 leaves (`FixedKeyFixedRecNode`): entries packed from the header
 * at a fixed stride of `key_size + record_length` (key inline, then the
 * fixed-length body); type 5 interiors: entries `[key][childId]` at a
 * fixed stride from offset 5. Insert/remove shift whole entries;
 * splits copy the tail entries verbatim (no data tail exists). Mirrors
 * Java's `shiftRecords`/`splitData` (split index = count/2).
 */

const FIXED_LEAF_HEADER: usize = 13; // FIXEDKEY_NODE_HEADER_SIZE (5) + LEAF_LINKS (8)
const FIXED_INTERIOR_HEADER: usize = 5;

fn fixed_leaf_count(bytes: &[u8]) -> Result<usize, LeafWriteError> {
    if bytes.len() < FIXED_LEAF_HEADER || bytes[0] != 7 {
        return Err(LeafWriteError::Corrupt);
    }
    Ok(u32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize)
}

fn fixed_leaf_lower_bound(
    bytes: &[u8],
    key_size: usize,
    record_length: usize,
    order: crate::db::table::KeyOrder,
    key: &[u8],
    count: usize,
) -> Result<(usize, bool), LeafWriteError> {
    let stride = key_size + record_length;
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let at = FIXED_LEAF_HEADER + mid * stride;
        let existing = bytes
            .get(at..at + key_size)
            .ok_or(LeafWriteError::Corrupt)?;
        match crate::db::table::compare_keys(existing, key, order) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Equal => return Ok((mid, true)),
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok((lo, false))
}

/// Insert `(key, body)` into a type-7 fixed leaf image.
#[allow(dead_code)] // engine integration in this batch
pub(crate) fn insert_fixed_key(
    bytes: &mut [u8],
    key_size: usize,
    record_length: usize,
    order: crate::db::table::KeyOrder,
    key: &[u8],
    body: &[u8],
) -> Result<(), LeafWriteError> {
    if key.len() != key_size || body.len() != record_length {
        return Err(LeafWriteError::Corrupt);
    }
    let stride = key_size + record_length;
    let count = fixed_leaf_count(bytes)?;
    if FIXED_LEAF_HEADER + (count + 1) * stride > bytes.len() {
        return Err(LeafWriteError::Full);
    }
    let (index, exists) =
        fixed_leaf_lower_bound(bytes, key_size, record_length, order, key, count)?;
    if exists {
        return Err(LeafWriteError::Exists);
    }
    let at = FIXED_LEAF_HEADER + index * stride;
    bytes.copy_within(at..FIXED_LEAF_HEADER + count * stride, at + stride);
    bytes[at..at + key_size].copy_from_slice(key);
    bytes[at + key_size..at + stride].copy_from_slice(body);
    bytes[1..5].copy_from_slice(&((count + 1) as u32).to_be_bytes());
    Ok(())
}

/// Delete `key` from a type-7 fixed leaf image.
#[allow(dead_code)]
pub(crate) fn delete_fixed_key(
    bytes: &mut [u8],
    key_size: usize,
    record_length: usize,
    order: crate::db::table::KeyOrder,
    key: &[u8],
) -> Result<(), LeafWriteError> {
    let stride = key_size + record_length;
    let count = fixed_leaf_count(bytes)?;
    let (index, exists) =
        fixed_leaf_lower_bound(bytes, key_size, record_length, order, key, count)?;
    if !exists {
        return Err(LeafWriteError::NotFound);
    }
    let at = FIXED_LEAF_HEADER + index * stride;
    bytes.copy_within(at + stride..FIXED_LEAF_HEADER + count * stride, at);
    bytes[1..5].copy_from_slice(&((count - 1) as u32).to_be_bytes());
    Ok(())
}

/// Java `FixedKeyFixedRecNode.splitData`: copy the tail entries into the
/// prepared empty right leaf; split index is `count / 2`.
#[allow(dead_code)]
pub(crate) fn split_fixed_leaf(
    left: &mut [u8],
    right: &mut [u8],
    key_size: usize,
    record_length: usize,
) -> Result<usize, LeafWriteError> {
    let stride = key_size + record_length;
    let count = fixed_leaf_count(left)?;
    let split_index = count / 2;
    let right_count = count - split_index;
    if right_count == 0 {
        return Err(LeafWriteError::Corrupt);
    }
    let start = FIXED_LEAF_HEADER + split_index * stride;
    let end = FIXED_LEAF_HEADER + count * stride;
    if end - start > right.len() - FIXED_LEAF_HEADER {
        return Err(LeafWriteError::Full);
    }
    right[FIXED_LEAF_HEADER..FIXED_LEAF_HEADER + (end - start)].copy_from_slice(&left[start..end]);
    left[1..5].copy_from_slice(&(split_index as u32).to_be_bytes());
    right[1..5].copy_from_slice(&(right_count as u32).to_be_bytes());
    Ok(split_index)
}

fn fixed_interior_count(bytes: &[u8]) -> Result<usize, LeafWriteError> {
    if bytes.len() < FIXED_INTERIOR_HEADER || bytes[0] != 5 {
        return Err(LeafWriteError::Corrupt);
    }
    Ok(u32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize)
}

fn fixed_interior_free(bytes: &[u8], key_size: usize) -> Result<usize, LeafWriteError> {
    let count = fixed_interior_count(bytes)?;
    let stride = key_size + 4;
    bytes
        .len()
        .checked_sub(FIXED_INTERIOR_HEADER + count * stride)
        .ok_or(LeafWriteError::Corrupt)
}

/// Insert `(key, child)` into a type-5 fixed interior image at `index`.
#[allow(dead_code)]
pub(crate) fn insert_fixed_interior_entry(
    bytes: &mut [u8],
    key_size: usize,
    index: usize,
    key: &[u8],
    child: i32,
) -> Result<(), LeafWriteError> {
    if key.len() != key_size {
        return Err(LeafWriteError::Corrupt);
    }
    let stride = key_size + 4;
    let count = fixed_interior_count(bytes)?;
    if index > count {
        return Err(LeafWriteError::Corrupt);
    }
    if stride > fixed_interior_free(bytes, key_size)? {
        return Err(LeafWriteError::Full);
    }
    let at = FIXED_INTERIOR_HEADER + index * stride;
    bytes.copy_within(at..FIXED_INTERIOR_HEADER + count * stride, at + stride);
    bytes[at..at + key_size].copy_from_slice(key);
    bytes[at + key_size..at + stride].copy_from_slice(&child.to_be_bytes());
    bytes[1..5].copy_from_slice(&((count + 1) as u32).to_be_bytes());
    Ok(())
}

/// Java fixed interior `splitData` analogue: split index is `count / 2`,
/// tail entries copy verbatim into the prepared empty right interior.
#[allow(dead_code)]
pub(crate) fn split_fixed_interior(
    left: &mut [u8],
    right: &mut [u8],
    key_size: usize,
) -> Result<usize, LeafWriteError> {
    let stride = key_size + 4;
    let count = fixed_interior_count(left)?;
    let split_index = count / 2;
    let right_count = count - split_index;
    if right_count == 0 {
        return Err(LeafWriteError::Corrupt);
    }
    let start = FIXED_INTERIOR_HEADER + split_index * stride;
    let end = FIXED_INTERIOR_HEADER + count * stride;
    if end - start > right.len() - FIXED_INTERIOR_HEADER {
        return Err(LeafWriteError::Full);
    }
    right[FIXED_INTERIOR_HEADER..FIXED_INTERIOR_HEADER + (end - start)]
        .copy_from_slice(&left[start..end]);
    left[1..5].copy_from_slice(&(split_index as u32).to_be_bytes());
    right[1..5].copy_from_slice(&(right_count as u32).to_be_bytes());
    Ok(split_index)
}

/// Build a fresh type-5 fixed interior image from `(key, child)` entries.
#[allow(dead_code)]
pub(crate) fn build_fixed_interior(
    bytes: &mut [u8],
    key_size: usize,
    entries: &[(Vec<u8>, i32)],
) -> Result<(), LeafWriteError> {
    bytes.fill(0);
    let stride = key_size + 4;
    if FIXED_INTERIOR_HEADER + entries.len() * stride > bytes.len() {
        return Err(LeafWriteError::Full);
    }
    bytes[0] = 5;
    bytes[1..5].copy_from_slice(&(entries.len() as u32).to_be_bytes());
    for (index, (key, child)) in entries.iter().enumerate() {
        if key.len() != key_size {
            return Err(LeafWriteError::Corrupt);
        }
        let at = FIXED_INTERIOR_HEADER + index * stride;
        bytes[at..at + key_size].copy_from_slice(key);
        bytes[at + key_size..at + stride].copy_from_slice(&child.to_be_bytes());
    }
    Ok(())
}

/// Lower-bound insertion index for fixed interior separators.
#[allow(dead_code)]
pub(crate) fn fixed_interior_lower_bound(
    bytes: &[u8],
    key_size: usize,
    order: crate::db::table::KeyOrder,
    key: &[u8],
) -> Result<usize, LeafWriteError> {
    let stride = key_size + 4;
    let count = fixed_interior_count(bytes)?;
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let at = FIXED_INTERIOR_HEADER + mid * stride;
        let sep = bytes
            .get(at..at + key_size)
            .ok_or(LeafWriteError::Corrupt)?;
        match crate::db::table::compare_keys(sep, key, order) {
            core::cmp::Ordering::Less | core::cmp::Ordering::Equal => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(lo)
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
    fn fixed_varrec_leaf(
        key_size: usize,
        entries: &[(Vec<u8>, usize, u8)],
        total: usize,
    ) -> Vec<u8> {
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

        let leaf = FieldLeaf::new(&bytes, KeyShape::Var { pk_len: Some(8) }, 0).unwrap();
        // Full stored encoding: [len][value][pk] (DA130).
        assert_eq!(leaf.key(0).unwrap().len(), 14);
        assert_eq!(&leaf.key(0).unwrap()[4..6], b"zz");
        assert_eq!(&leaf.key(0).unwrap()[6..], &7i64.to_be_bytes());
        assert_eq!(
            leaf.record(0).unwrap(),
            RecordSlot::Inline {
                offset: 114,
                length: 14
            }
        );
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

    /// An indirect insert that sorts before every existing record drives
    /// `var_leaf_move_records` with `from == 0`: the record span ends at the
    /// leaf tail (`bytes.len()`), not at a predecessor offset.
    #[test]
    fn var_leaf_indirect_insert_at_front_moves_records_to_the_leaf_tail() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let shape = KeyShape::Var { pk_len: Some(8) };
        let mut bytes = empty_var_leaf(256);
        insert_var_key(&mut bytes, order, &idx_key("b", 2), &[7]).unwrap();
        insert_var_key_indirect(&mut bytes, order, &idx_key("a", 1), 9).unwrap();

        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.key_count(), 2);
        assert_eq!(leaf.key(0).unwrap(), idx_key("a", 1).as_slice());
        assert_eq!(leaf.key(1).unwrap(), idx_key("b", 2).as_slice());
        assert_eq!(
            var_leaf_chain_id(&bytes, order, &idx_key("a", 1)).unwrap(),
            Some(9)
        );
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[7][..]));
    }

    /// An indirect insert between two records and one at the tail: the new
    /// record must land in the gap opened by `var_leaf_move_records`, not
    /// over the moved records (both cases once computed `data_end - total`).
    #[test]
    fn var_leaf_indirect_insert_in_the_middle_and_at_the_tail() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let shape = KeyShape::Var { pk_len: Some(8) };
        let mut bytes = empty_var_leaf(256);
        insert_var_key(&mut bytes, order, &idx_key("a", 1), &[7]).unwrap();
        insert_var_key(&mut bytes, order, &idx_key("c", 3), &[9]).unwrap();
        insert_var_key_indirect(&mut bytes, order, &idx_key("b", 2), 5).unwrap();
        insert_var_key_indirect(&mut bytes, order, &idx_key("d", 4), 6).unwrap();

        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.key_count(), 4);
        for (index, (name, value)) in [("a", 1), ("b", 2), ("c", 3), ("d", 4)]
            .into_iter()
            .enumerate()
        {
            assert_eq!(leaf.key(index).unwrap(), idx_key(name, value).as_slice());
        }
        assert_eq!(leaf.inline_body(0).unwrap(), Some(&[7][..]));
        assert_eq!(leaf.inline_body(1).unwrap(), None);
        assert_eq!(leaf.inline_body(2).unwrap(), Some(&[9][..]));
        assert_eq!(leaf.inline_body(3).unwrap(), None);
        assert_eq!(
            var_leaf_chain_id(&bytes, order, &idx_key("b", 2)).unwrap(),
            Some(5)
        );
        assert_eq!(
            var_leaf_chain_id(&bytes, order, &idx_key("d", 4)).unwrap(),
            Some(6)
        );
    }

    /// Java `VarKeyRecordNode.maxRecordLength`: `((bufferSize - 14) >> 2) - 5 - keyLen`.
    #[test]
    fn var_leaf_inline_max_matches_the_java_formula() {
        assert_eq!(var_leaf_inline_max(256, 17), 38);
        assert_eq!(var_leaf_inline_max(1024, 17), 230);
        assert_eq!(var_leaf_inline_max(256, 250), 0);
        assert_eq!(var_leaf_inline_max(256, 251), 0);
    }

    #[test]
    fn var_leaf_entry_state_reports_inline_and_indirect() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let mut bytes = empty_var_leaf(256);
        insert_var_key(&mut bytes, order, &idx_key("a", 1), &[7, 8]).unwrap();
        insert_var_key_indirect(&mut bytes, order, &idx_key("b", 2), 42).unwrap();

        assert_eq!(
            var_leaf_entry_state(&bytes, order, &idx_key("a", 1)).unwrap(),
            Some(VarLeafEntry::Inline { body_len: 2 })
        );
        assert_eq!(
            var_leaf_entry_state(&bytes, order, &idx_key("b", 2)).unwrap(),
            Some(VarLeafEntry::Indirect { chain_id: 42 })
        );
        assert_eq!(
            var_leaf_entry_state(&bytes, order, &idx_key("z", 9)).unwrap(),
            None
        );
        assert_eq!(
            var_leaf_chain_id(&bytes, order, &idx_key("a", 1)).unwrap(),
            None
        );
        assert_eq!(
            var_leaf_chain_id(&bytes, order, &idx_key("b", 2)).unwrap(),
            Some(42)
        );
        assert_eq!(
            var_leaf_chain_id(&bytes, order, &idx_key("z", 9)).unwrap(),
            None
        );
    }

    #[test]
    fn update_var_key_inline_grows_shrinks_and_refuses() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let shape = KeyShape::Var { pk_len: Some(8) };
        let mut bytes = empty_var_leaf(256);
        insert_var_key(&mut bytes, order, &idx_key("a", 1), &[1, 2]).unwrap();
        insert_var_key(&mut bytes, order, &idx_key("b", 2), &[3]).unwrap();

        // Grow in place: the record above moves toward the leaf tail.
        assert!(update_var_key_inline(&mut bytes, order, &idx_key("a", 1), &[9; 20]).unwrap());
        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.key(0).unwrap(), idx_key("a", 1).as_slice());
        assert_eq!(leaf.key(1).unwrap(), idx_key("b", 2).as_slice());
        assert_eq!(leaf.inline_body(0).unwrap(), Some(&[9u8; 20][..]));
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[3][..]));

        // Shrink back.
        assert!(update_var_key_inline(&mut bytes, order, &idx_key("a", 1), &[5]).unwrap());
        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.inline_body(0).unwrap(), Some(&[5][..]));
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[3][..]));

        // A body beyond the inline ceiling is refused, image untouched.
        let before = bytes.clone();
        let too_big = vec![0u8; var_leaf_inline_max(256, idx_key("a", 1).len()) + 1];
        assert_eq!(
            update_var_key_inline(&mut bytes, order, &idx_key("a", 1), &too_big),
            Err(LeafWriteError::TooLarge)
        );
        assert_eq!(bytes, before);

        assert_eq!(
            update_var_key_inline(&mut bytes, order, &idx_key("z", 9), &[1]),
            Err(LeafWriteError::NotFound)
        );
        insert_var_key_indirect(&mut bytes, order, &idx_key("c", 3), 7).unwrap();
        assert_eq!(
            update_var_key_inline(&mut bytes, order, &idx_key("c", 3), &[1]),
            Err(LeafWriteError::Indirect)
        );
    }

    #[test]
    fn update_var_key_to_indirect_and_back_roundtrip() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let shape = KeyShape::Var { pk_len: Some(8) };
        let mut bytes = empty_var_leaf(256);
        insert_var_key(&mut bytes, order, &idx_key("a", 1), &[1, 2, 3, 4, 5]).unwrap();
        insert_var_key(&mut bytes, order, &idx_key("b", 2), &[6]).unwrap();

        update_var_key_to_indirect(&mut bytes, order, &idx_key("a", 1), 0x11223344).unwrap();
        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.key(0).unwrap(), idx_key("a", 1).as_slice());
        assert_eq!(leaf.inline_body(0).unwrap(), None);
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[6][..]));
        assert_eq!(
            var_leaf_entry_state(&bytes, order, &idx_key("a", 1)).unwrap(),
            Some(VarLeafEntry::Indirect {
                chain_id: 0x11223344
            })
        );

        // A chain id needs four bytes of body; a 3-byte body is refused.
        insert_var_key(&mut bytes, order, &idx_key("c", 3), &[1, 2, 3]).unwrap();
        let before = bytes.clone();
        assert_eq!(
            update_var_key_to_indirect(&mut bytes, order, &idx_key("c", 3), 5),
            Err(LeafWriteError::Corrupt)
        );
        assert_eq!(bytes, before);

        // Back to inline, shrinking the record.
        assert!(update_var_key_to_inline(&mut bytes, order, &idx_key("a", 1), &[7, 8, 9]).unwrap());
        let leaf = FieldLeaf::new(&bytes, shape, 0).unwrap();
        assert_eq!(leaf.inline_body(0).unwrap(), Some(&[7, 8, 9][..]));
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[6][..]));
        assert_eq!(
            var_leaf_entry_state(&bytes, order, &idx_key("a", 1)).unwrap(),
            Some(VarLeafEntry::Inline { body_len: 3 })
        );

        // `to_inline` on an inline entry is refused.
        assert_eq!(
            update_var_key_to_inline(&mut bytes, order, &idx_key("b", 2), &[1]),
            Err(LeafWriteError::Corrupt)
        );

        // `to_inline` over the inline ceiling is refused.
        insert_var_key(&mut bytes, order, &idx_key("d", 4), &[1, 2, 3, 4]).unwrap();
        update_var_key_to_indirect(&mut bytes, order, &idx_key("d", 4), 9).unwrap();
        let too_big = vec![0u8; var_leaf_inline_max(256, idx_key("d", 4).len()) + 1];
        assert_eq!(
            update_var_key_to_inline(&mut bytes, order, &idx_key("d", 4), &too_big),
            Err(LeafWriteError::TooLarge)
        );
    }

    /// Filling the leaf with 13-byte-key indirect entries leaves fewer than 22
    /// bytes (one whole entry), so turning one of them into an inline body at
    /// the ceiling must report "does not fit" (`Ok(false)`) and leave the image
    /// unchanged.
    #[test]
    fn update_var_key_to_inline_refuses_growth_that_does_not_fit() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let mut bytes = empty_var_leaf(256);
        let mut entries = 0i64;
        loop {
            let before = bytes.clone();
            if insert_var_key_indirect(
                &mut bytes,
                order,
                &idx_key("k", entries),
                entries as i32 + 1,
            )
            .is_err()
            {
                bytes = before;
                break;
            }
            entries += 1;
        }
        assert!(entries >= 5, "the leaf filled after {entries} entries");
        let ceiling = var_leaf_inline_max(256, idx_key("k", 0).len());
        let before = bytes.clone();
        assert_eq!(
            update_var_key_to_inline(&mut bytes, order, &idx_key("k", 0), &vec![0u8; ceiling]),
            Ok(false)
        );
        assert_eq!(bytes, before);
        assert_eq!(
            var_leaf_entry_state(&bytes, order, &idx_key("k", 0)).unwrap(),
            Some(VarLeafEntry::Indirect { chain_id: 1 })
        );
    }

    #[test]
    fn update_fixed_key_overwrites_the_body_in_place() {
        let order = crate::db::table::KeyOrder::for_key_type(0x33);
        let mut bytes = empty_fixed_leaf(131);
        insert_fixed_key(
            &mut bytes,
            16,
            4,
            order,
            &fixed_idx_key(10, 1000),
            &[1, 2, 3, 4],
        )
        .unwrap();
        insert_fixed_key(
            &mut bytes,
            16,
            4,
            order,
            &fixed_idx_key(20, 1001),
            &[5, 6, 7, 8],
        )
        .unwrap();

        update_fixed_key(
            &mut bytes,
            16,
            4,
            order,
            &fixed_idx_key(10, 1000),
            &[9, 9, 9, 9],
        )
        .unwrap();
        let leaf = FieldLeaf::new(&bytes, KeyShape::Fixed(16), 4).unwrap();
        assert_eq!(leaf.key_count(), 2);
        assert_eq!(leaf.key(0).unwrap(), fixed_idx_key(10, 1000).as_slice());
        assert_eq!(leaf.key(1).unwrap(), fixed_idx_key(20, 1001).as_slice());
        assert_eq!(leaf.inline_body(0).unwrap(), Some(&[9u8; 4][..]));
        assert_eq!(leaf.inline_body(1).unwrap(), Some(&[5, 6, 7, 8][..]));

        let before = bytes.clone();
        assert_eq!(
            update_fixed_key(
                &mut bytes,
                16,
                4,
                order,
                &fixed_idx_key(10, 1000),
                &[1, 2, 3]
            ),
            Err(LeafWriteError::Corrupt)
        );
        assert_eq!(bytes, before);
        assert_eq!(
            update_fixed_key(&mut bytes, 16, 4, order, &fixed_idx_key(99, 9), &[0; 4]),
            Err(LeafWriteError::NotFound)
        );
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
        let leaf = FieldLeaf::new(&bytes, KeyShape::Var { pk_len: Some(8) }, 0).unwrap();
        assert_eq!(leaf.key_count(), inserted);
    }

    #[test]
    fn var_leaf_split_preserves_every_row_in_order() {
        let order = crate::db::table::KeyOrder::for_key_type(0x34);
        let mut leaf = empty_var_leaf(256);
        for (value, pk, body) in [
            ("alpha", 1000i64, vec![1u8]),
            ("beta", 1001, vec![2]),
            ("alpha", 1002, vec![3]),
            ("gamma", 1003, vec![4]),
        ] {
            insert_var_key(&mut leaf, order, &idx_key(value, pk), &body).unwrap();
        }
        let shape = KeyShape::Var { pk_len: Some(8) };
        let collect = |bytes: &[u8]| -> Vec<(Vec<u8>, Vec<u8>)> {
            let decoded = FieldLeaf::new(bytes, shape, 0).unwrap();
            (0..decoded.key_count())
                .map(|i| {
                    (
                        decoded.key(i).unwrap().to_vec(),
                        decoded.inline_body(i).unwrap().unwrap().to_vec(),
                    )
                })
                .collect()
        };
        let before = collect(&leaf);

        let mut right = empty_var_leaf(256);
        let split_index = split_var_leaf(&mut leaf, &mut right, 8).unwrap();
        assert!(
            (1..before.len()).contains(&split_index),
            "split index {split_index} must keep both halves non-empty"
        );
        let mut after = collect(&leaf);
        assert_eq!(after.len(), split_index);
        after.extend(collect(&right));
        assert_eq!(after, before);
    }

    #[test]
    fn var_interior_build_insert_update_split_roundtrip() {
        let shape = KeyShape::Var { pk_len: Some(8) };
        let mut interior = vec![0u8; 256];
        build_var_interior(
            &mut interior,
            0x34,
            &[(idx_key("a", 0), 10), (idx_key("c", 0), 11)],
        )
        .unwrap();
        let decoded = FieldInterior::new(&interior, shape).unwrap();
        assert_eq!(decoded.key_count(), 2);
        assert_eq!(decoded.key(0).unwrap(), idx_key("a", 0).as_slice());
        assert_eq!(decoded.child(1).unwrap(), 11);

        // Insert "b" between a and c, then widen it to "bb".
        insert_var_interior_entry(&mut interior, 8, 1, &idx_key("b", 0), 12).unwrap();
        update_var_interior_key(&mut interior, 8, 1, &idx_key("bb", 0)).unwrap();
        let decoded = FieldInterior::new(&interior, shape).unwrap();
        assert_eq!(decoded.key_count(), 3);
        assert_eq!(decoded.key(1).unwrap(), idx_key("bb", 0).as_slice());
        assert_eq!(decoded.child(1).unwrap(), 12);
        assert_eq!(decoded.child(2).unwrap(), 11);

        // Grow to five separators and split.
        insert_var_interior_entry(&mut interior, 8, 3, &idx_key("d", 0), 13).unwrap();
        insert_var_interior_entry(&mut interior, 8, 4, &idx_key("e", 0), 14).unwrap();
        let before: Vec<(Vec<u8>, i32)> = {
            let d = FieldInterior::new(&interior, shape).unwrap();
            (0..d.key_count())
                .map(|i| (d.key(i).unwrap().to_vec(), d.child(i).unwrap()))
                .collect()
        };
        let mut right = vec![0u8; 256];
        right[0] = 3;
        right[1] = 0x34;
        let split_index = split_var_interior(&mut interior, &mut right, 8).unwrap();
        assert!(
            (1..before.len()).contains(&split_index),
            "split index {split_index} must keep both halves non-empty"
        );
        let collect = |bytes: &[u8]| -> Vec<(Vec<u8>, i32)> {
            let d = FieldInterior::new(bytes, shape).unwrap();
            (0..d.key_count())
                .map(|i| (d.key(i).unwrap().to_vec(), d.child(i).unwrap()))
                .collect()
        };
        let mut after = collect(&interior);
        assert_eq!(after.len(), split_index);
        after.extend(collect(&right));
        assert_eq!(after, before);
    }

    fn fixed_idx_key(value: i64, pk: i64) -> Vec<u8> {
        let mut k = value.to_be_bytes().to_vec();
        k.extend_from_slice(&pk.to_be_bytes());
        k
    }

    fn empty_fixed_leaf(total: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 7;
        put_i32(&mut bytes, 5, -1);
        put_i32(&mut bytes, 9, -1);
        bytes
    }

    /// DA135 golden: inserts in Java order (30/1000, 10/1001, 20/1002, 10/1003)
    /// into a fresh 4091-byte leaf must reproduce the captured Java bytes:
    /// header 07|count=4|prev=-1|next=-1, then entries stride 16 sorted.
    #[test]
    fn fixed_leaf_insert_matches_the_java_produced_bytes() {
        let order = crate::db::table::KeyOrder::for_key_type(0x33);
        let mut bytes = empty_fixed_leaf(4091);
        for (value, pk) in [(30i64, 1000i64), (10, 1001), (20, 1002), (10, 1003)] {
            insert_fixed_key(&mut bytes, 16, 0, order, &fixed_idx_key(value, pk), &[])
                .expect("insert into empty fixed leaf");
        }
        let mut expected = empty_fixed_leaf(4091);
        expected[1..5].copy_from_slice(&4u32.to_be_bytes());
        for (index, (value, pk)) in [(10i64, 1001i64), (10, 1003), (20, 1002), (30, 1000)]
            .iter()
            .enumerate()
        {
            let at = 13 + index * 16;
            expected[at..at + 16].copy_from_slice(&fixed_idx_key(*value, *pk));
        }
        assert_eq!(bytes, expected);
    }

    #[test]
    fn fixed_leaf_split_and_interior_roundtrip() {
        let order = crate::db::table::KeyOrder::for_key_type(0x33);
        let mut leaf = empty_fixed_leaf(256);
        for i in 0..6i64 {
            insert_fixed_key(
                &mut leaf,
                16,
                0,
                order,
                &fixed_idx_key(i * 10, 1000 + i),
                &[],
            )
            .unwrap();
        }
        assert_eq!(
            insert_fixed_key(&mut leaf, 16, 0, order, &fixed_idx_key(20, 1002), &[]),
            Err(LeafWriteError::Exists)
        );
        let mut right = empty_fixed_leaf(256);
        let split_index = split_fixed_leaf(&mut leaf, &mut right, 16, 0).unwrap();
        assert_eq!(split_index, 3);
        let shape = KeyShape::Fixed(16);
        let collect = |bytes: &[u8]| -> Vec<Vec<u8>> {
            let d = FieldLeaf::new(bytes, shape, 0).unwrap();
            (0..d.key_count())
                .map(|i| d.key(i).unwrap().to_vec())
                .collect()
        };
        let mut keys = collect(&leaf);
        keys.extend(collect(&right));
        let expected: Vec<Vec<u8>> = (0..6i64).map(|i| fixed_idx_key(i * 10, 1000 + i)).collect();
        assert_eq!(keys, expected);

        delete_fixed_key(&mut leaf, 16, 0, order, &fixed_idx_key(10, 1001)).unwrap();
        assert_eq!(
            delete_fixed_key(&mut leaf, 16, 0, order, &fixed_idx_key(10, 1001)),
            Err(LeafWriteError::NotFound)
        );

        // Interior: build, insert middle, split.
        let mut interior = vec![0u8; 256];
        build_fixed_interior(
            &mut interior,
            16,
            &[(fixed_idx_key(0, 0), 10), (fixed_idx_key(30, 0), 11)],
        )
        .unwrap();
        insert_fixed_interior_entry(&mut interior, 16, 1, &fixed_idx_key(10, 0), 12).unwrap();
        let decoded = FieldInterior::new(&interior, shape).unwrap();
        assert_eq!(decoded.key_count(), 3);
        assert_eq!(decoded.key(1).unwrap(), fixed_idx_key(10, 0).as_slice());
        assert_eq!(decoded.child(1).unwrap(), 12);
        insert_fixed_interior_entry(&mut interior, 16, 3, &fixed_idx_key(40, 0), 13).unwrap();
        insert_fixed_interior_entry(&mut interior, 16, 4, &fixed_idx_key(50, 0), 14).unwrap();

        let mut right_interior = vec![0u8; 256];
        right_interior[0] = 5;
        let split_index = split_fixed_interior(&mut interior, &mut right_interior, 16).unwrap();
        assert_eq!(split_index, 2);
        let collect_i = |bytes: &[u8]| -> Vec<(Vec<u8>, i32)> {
            let d = FieldInterior::new(bytes, shape).unwrap();
            (0..d.key_count())
                .map(|i| (d.key(i).unwrap().to_vec(), d.child(i).unwrap()))
                .collect()
        };
        let mut entries = collect_i(&interior);
        entries.extend(collect_i(&right_interior));
        assert_eq!(
            entries,
            vec![
                (fixed_idx_key(0, 0), 10),
                (fixed_idx_key(10, 0), 12),
                (fixed_idx_key(30, 0), 11),
                (fixed_idx_key(40, 0), 13),
                (fixed_idx_key(50, 0), 14),
            ]
        );
    }
}
