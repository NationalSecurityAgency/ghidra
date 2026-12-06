//! Sub-block mirror and span resolution for `MemoryBlockDB`.
//!
//! A `MemoryBlockDB` splits one memory block into an ordered run of sub-blocks,
//! each of which lives inside a chain buffer at its own within-block offset
//! (mirrors `ghidra.program.database.mem.MemoryBlockDB` and its
//! `SubBlock` / `FileBytesSubBlock` / `BitMappedSubBlock` family).
//!
//! This module is pure arithmetic: it turns a block-relative `(offset, len)`
//! request into the `(chain_id, chain_offset, len)` segments the byte layer
//! must visit. It performs no I/O and owns no buffer handles — the caller reads
//! each [`Span`] through the chain identified by [`Span::chain_id`], choosing
//! the read path from [`Span::kind`].

use std::cmp::{min, Ordering};

/// Kind of storage backing one sub-block.
///
/// The numeric encoding is the one Java persists: it must stay in the same
/// order as `MemoryMapDBAdapterV3.V3_SUB_TYPE_*`
/// (`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java:54-58`),
/// where the byte is written by `setByteValue(V3_SUB_TYPE_COL, type)`
/// (`:368`) and dispatched on read (`:413-424`):
/// `0 = BitMapped`, `1 = ByteMapped`, `2 = Buffer`, `3 = Uninitialized`,
/// `4 = FileBytes`. Changing one side requires changing the other.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubKind {
    /// Bytes are addressed through a bit-mapped overlay (one source byte per
    /// exported bit field, so the mapping is not byte-identical).
    BitMapped = 0,
    /// Bytes live in the buffer chain of a byte-mapped overlay block.
    ByteMapped = 1,
    /// Bytes live in the block's own integer-address-space buffer chain.
    Buffer = 2,
    /// Reads return zero bytes; nothing is stored.
    Uninitialized = 3,
    /// Bytes live in a `FileBytes` overlay chain.
    FileBytes = 4,
}

impl SubKind {
    /// Decode the persisted `V3_SUB_TYPE_COL` value (`0..=4`), in the order of
    /// `MemoryMapDBAdapterV3.V3_SUB_TYPE_*`; any other byte is rejected.
    pub fn from_u8(value: u8) -> Option<SubKind> {
        match value {
            0 => Some(SubKind::BitMapped),
            1 => Some(SubKind::ByteMapped),
            2 => Some(SubKind::Buffer),
            3 => Some(SubKind::Uninitialized),
            4 => Some(SubKind::FileBytes),
            _ => None,
        }
    }
}

/// One sub-block of a block image: `byte_len` bytes at `block_offset` inside
/// the block, stored at offset 0 of chain `chain_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubBlock {
    pub kind: SubKind,
    pub chain_id: i32,
    pub byte_len: i64,
    pub block_offset: i64,
}

/// One contiguous run of a resolved request, within a single sub-block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub kind: SubKind,
    pub chain_id: i32,
    pub chain_offset: i64,
    pub len: i64,
}

/// Validated, gap-free layout of one block's sub-blocks.
///
/// Construction requires the sub-blocks to start at block offset 0 and to
/// tile the block exactly: any gap, overlap, non-positive length or interior
/// offset is rejected, so [`BlockImage::resolve`] never has to guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockImage {
    entries: Vec<SubBlock>,
    byte_len: i64,
}

impl BlockImage {
    /// Build a block image from its sub-blocks, in any order.
    ///
    /// Entries are sorted by `block_offset`. The layout must start at offset 0
    /// and be contiguous: for each entry `byte_len > 0`, and each entry begins
    /// exactly where the previous one ends. A first offset other than 0, an
    /// overlap, a gap, a non-positive length or an overflowing end are all
    /// reported as `Err`.
    pub fn new(mut entries: Vec<SubBlock>) -> Result<BlockImage, String> {
        entries.sort_by_key(|entry| entry.block_offset);
        let mut end: i64 = 0;
        for (index, entry) in entries.iter().enumerate() {
            if entry.byte_len <= 0 {
                return Err(format!(
                    "sub-block {} has non-positive byte_len {}",
                    index, entry.byte_len
                ));
            }
            if index == 0 && entry.block_offset != 0 {
                return Err(format!(
                    "first sub-block starts at block offset {}, expected 0",
                    entry.block_offset
                ));
            }
            if entry.block_offset != end {
                return Err(format!(
                    "sub-block {} starts at block offset {} but the previous sub-block ends at {}",
                    index, entry.block_offset, end
                ));
            }
            end = end.checked_add(entry.byte_len).ok_or_else(|| {
                format!(
                    "block offset overflow after sub-block {} at {}",
                    index, entry.block_offset
                )
            })?;
        }
        Ok(BlockImage {
            entries,
            byte_len: end,
        })
    }

    /// Total block length, i.e. the sum of every `byte_len`.
    pub fn byte_len(&self) -> i64 {
        self.byte_len
    }

    /// The sub-blocks, ordered by `block_offset`.
    pub fn sub_blocks(&self) -> &[SubBlock] {
        &self.entries
    }

    /// Map a block-relative `(offset, len)` request onto chain segments.
    ///
    /// The request is clamped to the block end (`min`, the semantics of
    /// `MemoryBlockDB.java`'s `Math.min`): bytes past the end are silently
    /// dropped rather than panicking or failing. A zero-length request, or one
    /// that starts at or past the block end, yields no spans at all — the two
    /// cases are indistinguishable to the caller and both mean "read nothing".
    ///
    /// `offset < 0` and `len < 0` are programming errors and return `Err`.
    ///
    /// Spans are returned in ascending block order and never span a sub-block
    /// boundary; `Uninitialized`, `FileBytes` and the mapped kinds are resolved
    /// exactly like `Buffer`, and the caller dispatches on [`Span::kind`].
    pub fn resolve(&self, offset: i64, len: i64) -> Result<Vec<Span>, String> {
        if offset < 0 {
            return Err(format!("negative read offset {}", offset));
        }
        if len < 0 {
            return Err(format!("negative read length {}", len));
        }
        if len == 0 || offset >= self.byte_len {
            return Ok(Vec::new());
        }
        // The block-end clamp lives here so the walk below is bounded by one
        // number. Layouts built by `new` tile the block exactly, so the loop
        // would already stop at the last sub-block and this `min` cannot be
        // observed from outside; it is kept because it is the one place that
        // states the clamp, and it keeps `resolve` total if the tiling
        // invariant is ever relaxed.
        let remaining_at_start = min(len, self.byte_len - offset);

        // Locate the sub-block containing `offset`; entries are sorted and
        // contiguous, so a miss means `offset` lies past the block end.
        let mut index = match self.entries.binary_search_by(|entry| {
            if entry.block_offset + entry.byte_len <= offset {
                Ordering::Less
            } else if entry.block_offset > offset {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }) {
            Ok(index) => index,
            Err(_) => return Ok(Vec::new()),
        };

        let mut spans = Vec::new();
        let mut consumed: i64 = 0;
        while consumed < remaining_at_start && index < self.entries.len() {
            let entry = &self.entries[index];
            let chain_offset = offset + consumed - entry.block_offset;
            let take = min(entry.byte_len - chain_offset, remaining_at_start - consumed);
            spans.push(Span {
                kind: entry.kind,
                chain_id: entry.chain_id,
                chain_offset,
                len: take,
            });
            consumed += take;
            index += 1;
        }
        Ok(spans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_single_span() {
        let img = BlockImage::new(vec![SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 100, block_offset: 0 }]).unwrap();
        let spans = img.resolve(10, 20).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!((spans[0].chain_id, spans[0].chain_offset, spans[0].len), (7, 10, 20));
    }

    #[test]
    fn resolve_crosses_boundary() {
        let img = BlockImage::new(vec![
            SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 100, block_offset: 0 },
            SubBlock { kind: SubKind::Buffer, chain_id: 8, byte_len: 50, block_offset: 100 },
        ]).unwrap();
        let spans = img.resolve(90, 20).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!((spans[0].chain_id, spans[0].chain_offset, spans[0].len), (7, 90, 10));
        assert_eq!((spans[1].chain_id, spans[1].chain_offset, spans[1].len), (8, 0, 10));
    }

    #[test]
    fn resolve_clamps_at_block_end() {
        let img = BlockImage::new(vec![SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 100, block_offset: 0 }]).unwrap();
        let spans = img.resolve(95, 100).unwrap();
        assert_eq!(spans.iter().map(|s| s.len).sum::<i64>(), 5);
    }

    #[test]
    fn resolve_clamp_yields_exactly_the_tail_span() {
        let img = BlockImage::new(vec![SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 100, block_offset: 0 }]).unwrap();
        let spans = img.resolve(95, 100).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].chain_offset, 95);
        assert_eq!(spans[0].len, 5);
        assert_eq!(spans[0].kind, SubKind::Buffer);
    }

    #[test]
    fn resolve_rejects_gap_and_overlap() {
        assert!(BlockImage::new(vec![SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 10, block_offset: 5 }]).is_err());
        assert!(BlockImage::new(vec![
            SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 10, block_offset: 0 },
            SubBlock { kind: SubKind::Buffer, chain_id: 8, byte_len: 10, block_offset: 5 },
        ]).is_err());
    }

    #[test]
    fn resolve_zero_length_writes_nothing() {
        let img = BlockImage::new(vec![SubBlock { kind: SubKind::Uninitialized, chain_id: 0, byte_len: 10, block_offset: 0 }]).unwrap();
        assert!(img.resolve(5, 0).unwrap().is_empty());
    }

    #[test]
    fn sub_kind_from_u8_matches_persisted_java_values() {
        assert_eq!(SubKind::from_u8(0), Some(SubKind::BitMapped));
        assert_eq!(SubKind::from_u8(1), Some(SubKind::ByteMapped));
        assert_eq!(SubKind::from_u8(2), Some(SubKind::Buffer));
        assert_eq!(SubKind::from_u8(3), Some(SubKind::Uninitialized));
        assert_eq!(SubKind::from_u8(4), Some(SubKind::FileBytes));
        assert_eq!(SubKind::from_u8(5), None);
        assert_eq!(SubKind::from_u8(u8::MAX), None);
    }

    #[test]
    fn resolve_rejects_interior_gap() {
        assert!(BlockImage::new(vec![
            SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 10, block_offset: 0 },
            SubBlock { kind: SubKind::Buffer, chain_id: 8, byte_len: 10, block_offset: 20 },
        ]).is_err());
    }

    #[test]
    fn resolve_rejects_negative_offset_and_length() {
        let img = BlockImage::new(vec![SubBlock { kind: SubKind::Buffer, chain_id: 7, byte_len: 100, block_offset: 0 }]).unwrap();
        assert!(img.resolve(-1, 5).is_err());
        assert!(img.resolve(0, -1).is_err());
    }

    #[test]
    fn resolve_preserves_span_kind_across_sub_blocks() {
        let img = BlockImage::new(vec![
            SubBlock { kind: SubKind::BitMapped, chain_id: 3, byte_len: 8, block_offset: 0 },
            SubBlock { kind: SubKind::Buffer, chain_id: 4, byte_len: 8, block_offset: 8 },
        ]).unwrap();
        let spans = img.resolve(7, 2).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!((spans[0].kind, spans[0].chain_id, spans[0].chain_offset, spans[0].len), (SubKind::BitMapped, 3, 7, 1));
        assert_eq!((spans[1].kind, spans[1].chain_id, spans[1].chain_offset, spans[1].len), (SubKind::Buffer, 4, 0, 1));
    }
}
