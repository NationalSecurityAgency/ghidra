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
///
/// Values `5` (`Unrouted`) and `6` (`FileBytesLive`) are the exceptions: they
/// are never persisted to the `V3_SUB_TYPE_COL`, they exist only on the
/// wire. The image must tile the block without a gap, so a sub-block that
/// can name no chain window (the `FileBytes` layer was written, so only the
/// layered chain holds the truth) still needs one entry — `Unrouted` makes
/// the kernel refuse that entry (`-12`) and keep it out of the initialized
/// projection instead of lending its true kind a forged window at chain
/// offset 0 (J-M3), while `FileBytesLive` (T1 LS-1 C2d) names the written
/// layer's original chain so the kernel can find its layered chain through
/// the `gn_mem_set_file_bytes_chains` record and answer from there.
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
    /// Reads return zero bytes; nothing is stored. That is the kernel's
    /// storage-layer semantics only: the Java shell never routes an
    /// uninitialized span to the kernel (`MemoryBlockDB.canRouteToNative`)
    /// and instead throws `MemoryAccessException` at its API surface
    /// (`UninitializedSubMemoryBlock`). The throw is shell policy and stays
    /// in the shell (DA74) — 2026-12-11 B3 adjudication.
    Uninitialized = 3,
    /// Bytes live in a `FileBytes` overlay chain.
    FileBytes = 4,
    /// The sub-block could name no chain window at all, so the shell tiles
    /// the image with this marker (chain id `-1`). The kernel never serves
    /// it (`-12`) and never projects it: the entry exists only to keep the
    /// layout contiguous, never to answer a byte. Wire-only (see the enum
    /// docs); the Java mirror is `NativeMemoryView.SUB_KIND_UNROUTED`.
    Unrouted = 5,
    /// A `FileBytes` segment whose layer has been written
    /// (`isShadowSparse(layer) == false` on the Java side), so the layered
    /// chain, not the original chain, holds the bytes. Wire form is
    /// identical to kind 4: `chain_id` still names the layer's original
    /// chain and `chain_base` its offset inside that layer. What changes is
    /// the authority — the kernel answers from the layered chain located
    /// through the `gn_mem_set_file_bytes_chains` record for that original
    /// chain (T1 LS-1 C2d, DA187 D-1 scheme A), attempts a layered write
    /// with the original as prefill source, and refuses (`-12`) when no
    /// record exists instead of silently serving the original bytes.
    /// Wire-only; the Java mirror is
    /// `NativeMemoryView.SUB_KIND_FILE_BYTES_LIVE`.
    FileBytesLive = 6,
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
            5 => Some(SubKind::Unrouted),
            6 => Some(SubKind::FileBytesLive),
            _ => None,
        }
    }
}

/// One sub-block of a block image: `byte_len` bytes at `block_offset` inside
/// the block, stored at offset `chain_base` of chain `chain_id`.
///
/// `chain_base` is the byte offset of the sub-block's first byte inside the
/// chain it names, i.e. the answer to "where does this block's window start":
///
/// * `Buffer` and `Uninitialized` never share a chain with anything else, so
///   their window is the whole chain and `chain_base` is `0`.
/// * `FileBytes` bytes live in the `originalBuffers[layer]` chain together with
///   every other file-bytes range of that layer, so a segment starts at its
///   `fileBytesOffset`. A range that runs over two layers is cut into one
///   sub-block per layer by Java, and each of those sub-blocks restarts its
///   `chain_base` at the offset inside its own layer's chain.
/// * The mapped kinds share a chain with the block they map over; the M1 ABI
///   refuses to serve them, and their `chain_base` follows the same rule.
///
/// The ABI carries it as a `u64` (`GnMemSub::chain_base`) and this struct keeps
/// it as the `i64` the rest of the resolver uses; a value that does not fit is
/// refused when the image is decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubBlock {
    pub kind: SubKind,
    pub chain_id: i32,
    pub byte_len: i64,
    pub block_offset: i64,
    pub chain_base: i64,
}

/// One contiguous run of a resolved request, within a single sub-block.
///
/// `chain_offset` is relative to the chain `chain_id` names and already
/// includes the sub-block's [`SubBlock::chain_base`], so the reader never has
/// to know where a window starts: it reads `len` bytes at `chain_offset` and
/// that is the whole rule for `Buffer` and `FileBytes` alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub kind: SubKind,
    pub chain_id: i32,
    pub chain_offset: i64,
    /// Block-relative start of this span (`entry.block_offset + local`).
    pub block_offset: i64,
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
    ///
    /// `chain_base` is validated as far as this module can: it must not be
    /// negative and `chain_base + byte_len` must not overflow, because
    /// [`BlockImage::resolve`] relies on that to stay total. What it cannot
    /// check is the one invariant that actually matters for a `FileBytes`
    /// window — that `chain_base + byte_len` stays inside the chain — because
    /// the chain's length is not part of an image. Java owns that side: a
    /// `FileBytes` segment is cut out of a layer whose size it knows
    /// (`FileBytesSubMemoryBlock`), so `fileBytesOffset + length <= layerSize`
    /// holds before the sub-block is ever pushed down, and a window that
    /// overran its chain would be a Java-side bug that this image cannot see.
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
            if entry.chain_base < 0 {
                return Err(format!(
                    "sub-block {} has negative chain_base {}",
                    index, entry.chain_base
                ));
            }
            if entry.chain_base.checked_add(entry.byte_len).is_none() {
                return Err(format!(
                    "chain_base {} plus byte_len {} overflows for sub-block {}",
                    entry.chain_base, entry.byte_len, index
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
    ///
    /// The chain offset of a span is `chain_base + (block offset - the entry's
    /// block_offset)`, i.e. the request is re-based onto the chain the span
    /// names. For a `Buffer` span (`chain_base == 0`) that is the plain
    /// within-block offset it always was; for a `FileBytes` span it shifts the
    /// read into the window the segment occupies inside its layer's chain.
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
            // Offset inside this sub-block, then re-based onto its chain by
            // `chain_base`. `local < byte_len` and `new` proved
            // `chain_base + byte_len` fits, so this addition cannot overflow.
            let local = offset + consumed - entry.block_offset;
            let chain_offset = entry.chain_base + local;
            let take = min(entry.byte_len - local, remaining_at_start - consumed);
            spans.push(Span {
                kind: entry.kind,
                chain_id: entry.chain_id,
                chain_offset,
                block_offset: offset + consumed,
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
        let img = BlockImage::new(vec![SubBlock {
            kind: SubKind::Buffer,
            chain_id: 7,
            byte_len: 100,
            block_offset: 0,
            chain_base: 0,
        }])
        .unwrap();
        let spans = img.resolve(10, 20).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(
            (spans[0].chain_id, spans[0].chain_offset, spans[0].len),
            (7, 10, 20)
        );
    }

    #[test]
    fn resolve_crosses_boundary() {
        let img = BlockImage::new(vec![
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 7,
                byte_len: 100,
                block_offset: 0,
                chain_base: 0,
            },
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 8,
                byte_len: 50,
                block_offset: 100,
                chain_base: 0,
            },
        ])
        .unwrap();
        let spans = img.resolve(90, 20).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(
            (spans[0].chain_id, spans[0].chain_offset, spans[0].len),
            (7, 90, 10)
        );
        assert_eq!(
            (spans[1].chain_id, spans[1].chain_offset, spans[1].len),
            (8, 0, 10)
        );
    }

    #[test]
    fn resolve_clamps_at_block_end() {
        let img = BlockImage::new(vec![SubBlock {
            kind: SubKind::Buffer,
            chain_id: 7,
            byte_len: 100,
            block_offset: 0,
            chain_base: 0,
        }])
        .unwrap();
        let spans = img.resolve(95, 100).unwrap();
        assert_eq!(spans.iter().map(|s| s.len).sum::<i64>(), 5);
    }

    #[test]
    fn resolve_clamp_yields_exactly_the_tail_span() {
        let img = BlockImage::new(vec![SubBlock {
            kind: SubKind::Buffer,
            chain_id: 7,
            byte_len: 100,
            block_offset: 0,
            chain_base: 0,
        }])
        .unwrap();
        let spans = img.resolve(95, 100).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].chain_offset, 95);
        assert_eq!(spans[0].len, 5);
        assert_eq!(spans[0].kind, SubKind::Buffer);
    }

    #[test]
    fn resolve_rejects_gap_and_overlap() {
        assert!(BlockImage::new(vec![SubBlock {
            kind: SubKind::Buffer,
            chain_id: 7,
            byte_len: 10,
            block_offset: 5,
            chain_base: 0
        }])
        .is_err());
        assert!(BlockImage::new(vec![
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 7,
                byte_len: 10,
                block_offset: 0,
                chain_base: 0
            },
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 8,
                byte_len: 10,
                block_offset: 5,
                chain_base: 0
            },
        ])
        .is_err());
    }

    #[test]
    fn resolve_zero_length_writes_nothing() {
        let img = BlockImage::new(vec![SubBlock {
            kind: SubKind::Uninitialized,
            chain_id: 0,
            byte_len: 10,
            block_offset: 0,
            chain_base: 0,
        }])
        .unwrap();
        assert!(img.resolve(5, 0).unwrap().is_empty());
    }

    #[test]
    fn sub_kind_from_u8_matches_persisted_java_values() {
        assert_eq!(SubKind::from_u8(0), Some(SubKind::BitMapped));
        assert_eq!(SubKind::from_u8(1), Some(SubKind::ByteMapped));
        assert_eq!(SubKind::from_u8(2), Some(SubKind::Buffer));
        assert_eq!(SubKind::from_u8(3), Some(SubKind::Uninitialized));
        assert_eq!(SubKind::from_u8(4), Some(SubKind::FileBytes));
        assert_eq!(SubKind::from_u8(5), Some(SubKind::Unrouted));
        assert_eq!(SubKind::from_u8(6), Some(SubKind::FileBytesLive));
        assert_eq!(SubKind::from_u8(7), None);
        assert_eq!(SubKind::from_u8(u8::MAX), None);
    }

    #[test]
    fn resolve_rejects_interior_gap() {
        assert!(BlockImage::new(vec![
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 7,
                byte_len: 10,
                block_offset: 0,
                chain_base: 0
            },
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 8,
                byte_len: 10,
                block_offset: 20,
                chain_base: 0
            },
        ])
        .is_err());
    }

    #[test]
    fn resolve_rejects_negative_offset_and_length() {
        let img = BlockImage::new(vec![SubBlock {
            kind: SubKind::Buffer,
            chain_id: 7,
            byte_len: 100,
            block_offset: 0,
            chain_base: 0,
        }])
        .unwrap();
        assert!(img.resolve(-1, 5).is_err());
        assert!(img.resolve(0, -1).is_err());
    }

    #[test]
    fn resolve_preserves_span_kind_across_sub_blocks() {
        let img = BlockImage::new(vec![
            SubBlock {
                kind: SubKind::BitMapped,
                chain_id: 3,
                byte_len: 8,
                block_offset: 0,
                chain_base: 0,
            },
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 4,
                byte_len: 8,
                block_offset: 8,
                chain_base: 0,
            },
        ])
        .unwrap();
        let spans = img.resolve(7, 2).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(
            (
                spans[0].kind,
                spans[0].chain_id,
                spans[0].chain_offset,
                spans[0].len
            ),
            (SubKind::BitMapped, 3, 7, 1)
        );
        assert_eq!(
            (
                spans[1].kind,
                spans[1].chain_id,
                spans[1].chain_offset,
                spans[1].len
            ),
            (SubKind::Buffer, 4, 0, 1)
        );
    }

    /// A `FileBytes` segment is served from the window its `chain_base` selects:
    /// the read is re-based onto the layer's chain, and a request that crosses
    /// from the `Buffer` span into the `FileBytes` span keeps both windows right.
    #[test]
    fn resolve_rebases_a_file_bytes_segment_onto_its_chain_base() {
        let img = BlockImage::new(vec![
            SubBlock {
                kind: SubKind::Buffer,
                chain_id: 7,
                byte_len: 8,
                block_offset: 0,
                chain_base: 0,
            },
            SubBlock {
                kind: SubKind::FileBytes,
                chain_id: 9,
                byte_len: 10,
                block_offset: 8,
                chain_base: 41,
            },
        ])
        .unwrap();
        let spans = img.resolve(10, 4).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(
            (
                spans[0].kind,
                spans[0].chain_id,
                spans[0].chain_offset,
                spans[0].len
            ),
            (SubKind::FileBytes, 9, 43, 4)
        );

        // The seam: 2 bytes of the Buffer, then the FileBytes window from 41.
        let seam = img.resolve(6, 6).unwrap();
        assert_eq!(seam.len(), 2);
        assert_eq!(
            (
                seam[0].kind,
                seam[0].chain_id,
                seam[0].chain_offset,
                seam[0].len
            ),
            (SubKind::Buffer, 7, 6, 2)
        );
        assert_eq!(
            (
                seam[1].kind,
                seam[1].chain_id,
                seam[1].chain_offset,
                seam[1].len
            ),
            (SubKind::FileBytes, 9, 41, 4)
        );
    }

    /// Two `FileBytes` segments of one block may restart their base at each
    /// layer, so the second one must not inherit the first one's offset.
    #[test]
    fn resolve_restarts_the_chain_base_at_each_file_bytes_segment() {
        let img = BlockImage::new(vec![
            SubBlock {
                kind: SubKind::FileBytes,
                chain_id: 5,
                byte_len: 4,
                block_offset: 0,
                chain_base: 12,
            },
            SubBlock {
                kind: SubKind::FileBytes,
                chain_id: 6,
                byte_len: 4,
                block_offset: 4,
                chain_base: 30,
            },
        ])
        .unwrap();
        let spans = img.resolve(3, 3).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(
            (spans[0].chain_id, spans[0].chain_offset, spans[0].len),
            (5, 15, 1)
        );
        assert_eq!(
            (spans[1].chain_id, spans[1].chain_offset, spans[1].len),
            (6, 30, 2)
        );
    }

    /// The image rejects what it can prove about `chain_base`: a negative base
    /// and a window whose end overflows. Whether the window fits the chain needs
    /// the chain's length, which an image does not carry — Java's
    /// `FileBytesSubMemoryBlock` guarantees that half, see [`BlockImage::new`].
    #[test]
    fn resolve_rejects_an_impossible_chain_base() {
        assert!(BlockImage::new(vec![SubBlock {
            kind: SubKind::FileBytes,
            chain_id: 5,
            byte_len: 4,
            block_offset: 0,
            chain_base: -1
        },])
        .is_err());
        assert!(BlockImage::new(vec![SubBlock {
            kind: SubKind::FileBytes,
            chain_id: 5,
            byte_len: 4,
            block_offset: 0,
            chain_base: i64::MAX
        },])
        .is_err());
        // Non-vacuous: the same layout with a base whose window ends at the last
        // representable byte is accepted.
        assert!(BlockImage::new(vec![SubBlock {
            kind: SubKind::FileBytes,
            chain_id: 5,
            byte_len: 4,
            block_offset: 0,
            chain_base: i64::MAX - 4
        },])
        .is_ok());
    }
}
