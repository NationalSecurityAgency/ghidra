//! Read-only full-table iteration for Ghidra's non-long-key node families.
//!
//! Scans run in both directions and may be bounded. The walk descends from the root to
//! the leaf that holds the bound (interior entry `i` is the child whose maximum key is
//! separator `i`, see `fieldnode.rs`), then follows the `nextId`/`prevId` leaf chain and
//! stops once a key leaves the range.
//! Node bytes are never pinned across calls; every page is fetched fresh from the buffer
//! manager's page cache, so nothing here can outlive an ABI call.

use std::sync::{Arc, Mutex, MutexGuard};

use super::super::bmgr::Bm;
use super::super::chained::ChainedBuffer;
use super::fieldkey::{node_family, KeyShape, NodeFamily};
use super::fieldnode::{FieldInterior, FieldLeaf, RecordSlot};
use crate::db::table::{KeyBound, KeyOrder};
use crate::{set_err, GN_E_INTERNAL};

/// Mirrors `cursor.rs`: interior nodes always hold at least two children, so an i32
/// node-id tree cannot have a legitimate path longer than this.
const MAX_DESCENT: usize = 32;

/// Guards against a corrupt `nextId` cycle turning a scan into an infinite loop.
const MAX_LEAVES: usize = 1 << 20;

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

fn lock(bm: &Mutex<Bm>) -> MutexGuard<'_, Bm> {
    bm.lock().unwrap_or_else(|error| error.into_inner())
}

fn read_node(bm: &Mutex<Bm>, id: i32) -> Result<Vec<u8>, i32> {
    let mut guard = lock(bm);
    let image = guard
        .get_buffer(id)
        .map_err(|error| internal(&error.message().to_owned()))?;
    // Read-only: hand the buffer straight back, or the cache runs out of pinned space
    // after a few dozen leaves (`ffi_bmgr` reports that as -101).
    guard
        .release_buffer(id, &image, false, false)
        .map_err(|error| internal(&error.message().to_owned()))?;
    Ok(image)
}

/// Sentinel for "this leaf has no unread entry" while walking backwards.
const EXHAUSTED: usize = usize::MAX;

pub(crate) struct FieldIter {
    bm: Arc<Mutex<Bm>>,
    shape: KeyShape,
    record_length: usize,
    leaf: Option<Vec<u8>>,
    /// Forward: index of the next entry to emit. Backward: index of the next entry
    /// to emit while counting down, `EXHAUSTED` once this leaf is used up.
    index: usize,
    /// Order this table stores its keys in; bounds and node separators compare in it.
    order: KeyOrder,
    /// Lower bound of the scan (inclusive or exclusive), `None` for unbounded.
    lower: Option<KeyBound>,
    /// Upper bound of the scan (inclusive or exclusive), `None` for unbounded.
    upper: Option<KeyBound>,
    leaves_visited: usize,
}

/// What a bounded scan does with one candidate key.
enum Verdict {
    /// Inside the range: emit it.
    Emit,
    /// Outside the range on the near side: step over it and keep scanning.
    Skip,
    /// Outside the range on the far side: the scan is over.
    Stop,
}

impl FieldIter {
    /// Descend to the leftmost leaf of `root`. An empty table yields an iterator whose
    /// first `next()` is `None`.
    #[allow(dead_code)] // Convenience wrapper; the engine opens bounded scans.
    pub(crate) fn open(
        bm: Arc<Mutex<Bm>>,
        root: i32,
        shape: KeyShape,
        record_length: usize,
    ) -> Result<Self, i32> {
        Self::open_bounded(
            bm,
            root,
            shape,
            record_length,
            KeyOrder::unsigned(),
            None,
            None,
            false,
        )
    }

    /// Descend to the rightmost leaf of `root` for a backward scan, mirroring
    /// [`FieldIter::open`]. The leaf chain then runs on `previous_leaf`.
    #[allow(dead_code)] // Convenience wrapper; the engine opens bounded scans.
    pub(crate) fn open_reverse(
        bm: Arc<Mutex<Bm>>,
        root: i32,
        shape: KeyShape,
        record_length: usize,
    ) -> Result<Self, i32> {
        Self::open_bounded(
            bm,
            root,
            shape,
            record_length,
            KeyOrder::unsigned(),
            None,
            None,
            true,
        )
    }

    /// Open a scan over the keys `lower`/`upper` admit, landing on the leaf that holds
    /// the first admissible key instead of walking the table from its end.
    ///
    /// `reverse` scans downwards through the leaf chain. An unbounded side is `None`.
    /// `order` compares the node's keys the way the table's field type orders them, so a
    /// signed column seeks by value rather than by raw byte comparison.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_bounded(
        bm: Arc<Mutex<Bm>>,
        root: i32,
        shape: KeyShape,
        record_length: usize,
        order: KeyOrder,
        lower: Option<KeyBound>,
        upper: Option<KeyBound>,
        reverse: bool,
    ) -> Result<Self, i32> {
        // A negative root id is the engine's "empty table": nothing to descend into.
        if root < 0 {
            return Ok(FieldIter {
                bm,
                shape,
                record_length,
                leaf: None,
                index: 0,
                order,
                lower,
                upper,
                leaves_visited: 0,
            });
        }
        let seek = if reverse {
            upper.as_ref()
        } else {
            lower.as_ref()
        };
        let mut id = root;
        let mut landed = None;
        for _ in 0..MAX_DESCENT {
            let image = read_node(&bm, id)?;
            let node_type = *image.first().ok_or_else(|| internal("empty node buffer"))?;
            match node_family(node_type)? {
                NodeFamily::Interior => {
                    let node = FieldInterior::new(&image, shape)?;
                    id = match seek {
                        Some(bound) => node.child(node.find_child_floor(&bound.key, order)?)?,
                        None if reverse => node.last_child()?,
                        None => node.first_child()?,
                    };
                }
                NodeFamily::LeafVarRec | NodeFamily::LeafFixedRec => {
                    let leaf = FieldLeaf::new(&image, shape, record_length)?;
                    let index = match seek {
                        Some(bound) => start_index(&leaf, bound, order, reverse)?,
                        None if reverse => {
                            let count = leaf.key_count();
                            if count == 0 {
                                EXHAUSTED
                            } else {
                                count - 1
                            }
                        }
                        None => 0,
                    };
                    landed = Some((image, index));
                    break;
                }
            }
        }
        let (leaf, index) = landed.ok_or_else(|| internal("b-tree descent exceeded"))?;
        Ok(FieldIter {
            bm,
            shape,
            record_length,
            leaf: Some(leaf),
            index,
            order,
            lower,
            upper,
            leaves_visited: 1,
        })
    }

    /// Next `(key, body)` in ascending key order.
    pub(crate) fn next(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>, i32> {
        loop {
            let image = match self.leaf.take() {
                Some(image) => image,
                None => return Ok(None),
            };
            let entry = {
                let leaf = FieldLeaf::new(&image, self.shape, self.record_length)?;
                if self.index < leaf.key_count() {
                    Some(self.row_at(&leaf, self.index)?)
                } else {
                    None
                }
            };
            if let Some((key, body)) = entry {
                self.index += 1;
                match self.forward_verdict(&key) {
                    Verdict::Emit => {
                        self.leaf = Some(image);
                        return Ok(Some((key, body)));
                    }
                    Verdict::Skip => {
                        self.leaf = Some(image);
                        continue;
                    }
                    Verdict::Stop => {
                        self.leaf = None;
                        return Ok(None);
                    }
                }
            }
            let next = {
                let leaf = FieldLeaf::new(&image, self.shape, self.record_length)?;
                leaf.next_leaf()
            };
            if next < 0 {
                return Ok(None);
            }
            self.leaves_visited += 1;
            if self.leaves_visited > MAX_LEAVES {
                return Err(internal("leaf chain exceeds the page limit"));
            }
            self.leaf = Some(read_node(&self.bm, next)?);
            self.index = 0;
        }
    }

    /// Next `(key, body)` in descending key order, for an iterator opened by
    /// [`FieldIter::open_reverse`].
    pub(crate) fn previous(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>, i32> {
        loop {
            let image = match self.leaf.take() {
                Some(image) => image,
                None => return Ok(None),
            };
            let entry = {
                let leaf = FieldLeaf::new(&image, self.shape, self.record_length)?;
                if self.index != EXHAUSTED && self.index < leaf.key_count() {
                    Some(self.row_at(&leaf, self.index)?)
                } else {
                    None
                }
            };
            if let Some((key, body)) = entry {
                self.index = if self.index == 0 {
                    EXHAUSTED
                } else {
                    self.index - 1
                };
                match self.backward_verdict(&key) {
                    Verdict::Emit => {
                        self.leaf = Some(image);
                        return Ok(Some((key, body)));
                    }
                    Verdict::Skip => {
                        self.leaf = Some(image);
                        continue;
                    }
                    Verdict::Stop => {
                        self.leaf = None;
                        return Ok(None);
                    }
                }
            }
            let previous = {
                let leaf = FieldLeaf::new(&image, self.shape, self.record_length)?;
                leaf.previous_leaf()
            };
            if previous < 0 {
                return Ok(None);
            }
            self.leaves_visited += 1;
            if self.leaves_visited > MAX_LEAVES {
                return Err(internal("leaf chain exceeds the page limit"));
            }
            let previous_image = read_node(&self.bm, previous)?;
            let count =
                FieldLeaf::new(&previous_image, self.shape, self.record_length)?.key_count();
            self.index = if count == 0 { EXHAUSTED } else { count - 1 };
            self.leaf = Some(previous_image);
        }
    }

    /// Classify a forward-scanned key: emit it, step over it (below the lower bound),
    /// or stop the scan (above the upper bound).
    fn forward_verdict(&self, key: &[u8]) -> Verdict {
        if let Some(lower) = self.lower.as_ref() {
            if !lower.admits_lower(key, self.order) {
                return Verdict::Skip;
            }
        }
        if let Some(upper) = self.upper.as_ref() {
            if !upper.admits_upper(key, self.order) {
                return Verdict::Stop;
            }
        }
        Verdict::Emit
    }

    /// Classify a backward-scanned key: the mirror of [`FieldIter::forward_verdict`].
    fn backward_verdict(&self, key: &[u8]) -> Verdict {
        if let Some(upper) = self.upper.as_ref() {
            if !upper.admits_upper(key, self.order) {
                return Verdict::Skip;
            }
        }
        if let Some(lower) = self.lower.as_ref() {
            if !lower.admits_lower(key, self.order) {
                return Verdict::Stop;
            }
        }
        Verdict::Emit
    }

    /// `(key, body)` of entry `index` of `leaf`, with an indirect record assembled
    /// from its chain. Forward and backward scans share it, so a row cannot differ
    /// by direction.
    fn row_at(&self, leaf: &FieldLeaf<'_>, index: usize) -> Result<(Vec<u8>, Vec<u8>), i32> {
        let key = leaf.key(index)?.to_vec();
        let body = match leaf.record(index)? {
            RecordSlot::Inline { .. } => leaf
                .inline_body(index)?
                .ok_or_else(|| internal("inline record has no inline body"))?
                .to_vec(),
            RecordSlot::Indirect { chain } => self.read_chain(chain)?,
        };
        Ok((key, body))
    }

    fn read_chain(&self, chain: i32) -> Result<Vec<u8>, i32> {
        let mut guard = lock(&self.bm);
        let mut chained = ChainedBuffer::open(&mut guard, chain)
            .map_err(|error| internal(&error.message().to_owned()))?;
        let length = chained.length();
        chained
            .get(&mut guard, 0, length)
            .map_err(|error| internal(&error.message().to_owned()))
    }
}

/// First entry a forward scan may emit: the lowest index whose key clears the bound
/// (`key_count` when the whole leaf sits below it, so the scan moves on to the next
/// leaf). For a backward scan it is the highest admitting index, `EXHAUSTED` when the
/// whole leaf sits above the bound.
fn start_index(
    leaf: &FieldLeaf<'_>,
    bound: &KeyBound,
    order: KeyOrder,
    reverse: bool,
) -> Result<usize, i32> {
    let count = leaf.key_count();
    let mut low = 0usize;
    let mut high = count;
    while low < high {
        let middle = (low + high) / 2;
        let key = leaf.key(middle)?;
        // A backward scan wants the last admitting index, so it searches for the
        // first key that is *above* the bound and steps back one.
        let admits = if reverse {
            !bound.admits_upper(key, order)
        } else {
            bound.admits_lower(key, order)
        };
        if admits {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    if reverse {
        Ok(low.checked_sub(1).unwrap_or(EXHAUSTED))
    } else {
        Ok(low)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ffi_bmgr;

    struct TestBm {
        bm: Arc<Mutex<Bm>>,
        handle: u64,
        node_size: usize,
        /// Allocated so `node_size` reflects a real buffer length.
        _probe: i32,
    }

    impl TestBm {
        fn open() -> Self {
            let mut handle = 0u64;
            assert_eq!(
                ffi_bmgr::gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut handle),
                crate::GN_OK
            );
            assert_ne!(handle, 0);
            let bm: Arc<Mutex<Bm>> = ffi_bmgr::lookup_cell(handle).expect("registered bmgr");
            let (probe, buffer) = {
                let mut guard = lock(&bm);
                guard.create_buffer().expect("probe buffer")
            };
            let node_size = buffer.len();
            {
                let mut guard = lock(&bm);
                guard.release_buffer(probe, &buffer, true, false).unwrap();
            }
            TestBm {
                bm,
                handle,
                node_size,
                _probe: probe,
            }
        }

        fn install(&self, bytes: &[u8]) -> i32 {
            let mut bm = lock(&self.bm);
            let (id, mut buffer) = bm.create_buffer().unwrap();
            assert!(
                bytes.len() <= buffer.len(),
                "node image {} exceeds buffer {}",
                bytes.len(),
                buffer.len()
            );
            buffer[..bytes.len()].copy_from_slice(bytes);
            bm.release_buffer(id, &buffer, true, false).unwrap();
            id
        }
    }

    impl Drop for TestBm {
        fn drop(&mut self) {
            ffi_bmgr::gn_bmgr_dispose(self.handle);
        }
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn put_i32(bytes: &mut [u8], offset: usize, value: i32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Fixed-record leaf (type 7) with zero-column records.
    fn fixed_rec_leaf(keys: &[Vec<u8>], key_size: usize, total: usize, next: i32) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 7;
        put_u32(&mut bytes, 1, keys.len() as u32);
        put_i32(&mut bytes, 5, -1);
        put_i32(&mut bytes, 9, next);
        for (index, key) in keys.iter().enumerate() {
            let offset = 13 + index * key_size;
            bytes[offset..offset + key_size].copy_from_slice(key);
        }
        bytes
    }

    /// Var-record leaf (type 6): bodies packed at the tail, offsets descending.
    fn fixed_var_rec_leaf(
        keys: &[Vec<u8>],
        key_size: usize,
        bodies: &[&[u8]],
        total: usize,
    ) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 6;
        put_u32(&mut bytes, 1, keys.len() as u32);
        put_i32(&mut bytes, 5, -1);
        put_i32(&mut bytes, 9, -1);
        let mut cursor = total;
        let mut offsets = Vec::new();
        for body in bodies {
            cursor -= body.len();
            bytes[cursor..cursor + body.len()].copy_from_slice(body);
            offsets.push(cursor);
        }
        for (index, key) in keys.iter().enumerate() {
            let entry = 13 + index * (key_size + 5);
            bytes[entry..entry + key_size].copy_from_slice(key);
            put_u32(&mut bytes, entry + key_size, offsets[index] as u32);
            bytes[entry + key_size + 4] = 0;
        }
        bytes
    }

    /// Var-key leaf (type 4) with `String` keys and no bodies.
    fn var_key_leaf(keys: &[&str], next: i32, total: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 4;
        bytes[1] = 4;
        put_u32(&mut bytes, 2, keys.len() as u32);
        put_i32(&mut bytes, 6, -1);
        put_i32(&mut bytes, 10, next);
        let mut cursor = total;
        for (index, key) in keys.iter().enumerate() {
            let mut encoded = (key.len() as i32).to_be_bytes().to_vec();
            encoded.extend_from_slice(key.as_bytes());
            cursor -= encoded.len();
            bytes[cursor..cursor + encoded.len()].copy_from_slice(&encoded);
            let entry = 14 + index * 5;
            put_u32(&mut bytes, entry, cursor as u32);
            bytes[entry + 4] = 0;
        }
        bytes
    }

    fn interior(
        total: usize,
        key_size: usize,
        children: &[i32],
        separators: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 5;
        put_u32(&mut bytes, 1, children.len() as u32);
        for (index, child) in children.iter().enumerate() {
            let entry = 5 + index * (key_size + 4);
            bytes[entry..entry + key_size].copy_from_slice(&separators[index]);
            put_i32(&mut bytes, entry + key_size, *child);
        }
        bytes
    }

    fn collect(iter: &mut FieldIter) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut rows = Vec::new();
        while let Some(row) = iter.next().expect("iteration failed") {
            rows.push(row);
        }
        rows
    }

    #[test]
    fn single_fixed_leaf_iterates_in_key_order() {
        let test = TestBm::open();
        let keys = vec![vec![0x01; 16], vec![0x02; 16], vec![0x03; 16]];
        let root = test.install(&fixed_rec_leaf(&keys, 16, test.node_size, -1));

        let mut iter = FieldIter::open(test.bm.clone(), root, KeyShape::Fixed(16), 0).unwrap();
        let rows = collect(&mut iter);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].0, vec![0x01; 16]);
        assert_eq!(rows[2].0, vec![0x03; 16]);
        assert!(rows.iter().all(|(_, body)| body.is_empty()));
    }

    #[test]
    fn leaf_chain_is_followed_after_an_interior_descent() {
        let test = TestBm::open();
        let size = test.node_size;
        let left_bodies: [&[u8]; 2] = [b"aa", b"bb"];
        let right_bodies: [&[u8]; 2] = [b"cc", b"dd"];
        let right = test.install(&fixed_var_rec_leaf(
            &[vec![0x20; 9], vec![0x30; 9]],
            9,
            &right_bodies,
            size,
        ));
        let left = test.install(&fixed_var_rec_leaf(
            &[vec![0x00; 9], vec![0x10; 9]],
            9,
            &left_bodies,
            size,
        ));
        // Link left -> right the way Java splits do, without touching the right leaf.
        {
            let mut bm = lock(&test.bm);
            let mut image = bm.get_buffer(left).unwrap();
            put_i32(&mut image, 9, right);
            bm.release_buffer(left, &image, true, false).unwrap();
        }
        let root = test.install(&interior(test.node_size, 9, &[left], &[vec![0x00; 9]]));

        let mut iter = FieldIter::open(test.bm.clone(), root, KeyShape::Fixed(9), 0).unwrap();
        let rows = collect(&mut iter);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].0, vec![0x00; 9]);
        assert_eq!(rows[1].0, vec![0x10; 9]);
        assert_eq!(rows[2].0, vec![0x20; 9]);
        assert_eq!(rows[3].0, vec![0x30; 9]);
        assert_eq!(rows[0].1, b"aa".to_vec());
        assert_eq!(rows[3].1, b"dd".to_vec());
    }

    #[test]
    fn var_key_leaves_yield_decoded_key_values() {
        let test = TestBm::open();
        let root = test.install(&var_key_leaf(&["apple", "banana"], -1, test.node_size));

        let mut iter =
            FieldIter::open(test.bm.clone(), root, KeyShape::Var { pk_len: None }, 0).unwrap();
        let rows = collect(&mut iter);
        assert_eq!(rows.len(), 2);
        // Full stored encoding (length prefix included, DA130).
        assert_eq!(
            rows[0].0,
            [0, 0, 0, 5, b'a', b'p', b'p', b'l', b'e'].to_vec()
        );
        assert_eq!(
            rows[1].0,
            [0, 0, 0, 6, b'b', b'a', b'n', b'a', b'n', b'a'].to_vec()
        );
    }

    #[test]
    fn indirect_records_are_assembled_from_chains() {
        let test = TestBm::open();
        let payload: Vec<u8> = (0..100u8).collect();
        let chain_id = {
            let mut bm = lock(&test.bm);
            let mut chain = ChainedBuffer::new(payload.len() as i32, &mut bm).unwrap();
            chain.put(&mut bm, 0, &payload).unwrap();
            chain.data_table()[0]
        };

        let size = test.node_size;
        let mut image = vec![0u8; size];
        image[0] = 6;
        put_u32(&mut image, 1, 1);
        put_i32(&mut image, 5, -1);
        put_i32(&mut image, 9, -1);
        image[13..29].copy_from_slice(&[0x5au8; 16]);
        put_u32(&mut image, 29, 900);
        image[33] = 1;
        // Fixed-key var-record leaves keep the key in the entry table, so the
        // record at 900 *is* the body (here: the chain id).
        put_i32(&mut image, 900, chain_id);
        let root = test.install(&image);

        let mut iter = FieldIter::open(test.bm.clone(), root, KeyShape::Fixed(16), 0).unwrap();
        let rows = collect(&mut iter);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, payload);
    }

    #[test]
    fn empty_leaf_iterates_to_none() {
        let test = TestBm::open();
        let root = test.install(&fixed_rec_leaf(&[], 16, test.node_size, -1));

        let mut iter = FieldIter::open(test.bm.clone(), root, KeyShape::Fixed(16), 0).unwrap();
        assert_eq!(iter.next().unwrap(), None);
    }

    /// A negative root id means "empty table", not "buffer -1": opening it must not touch
    /// the buffer manager at all.
    #[test]
    fn negative_root_opens_as_an_empty_table() {
        let test = TestBm::open();
        let mut iter = FieldIter::open(test.bm.clone(), -1, KeyShape::Fixed(16), 0).unwrap();
        assert_eq!(iter.next().unwrap(), None);
    }
    fn link_leaf(test: &TestBm, leaf: i32, offset: usize, target: i32) {
        let mut bm = lock(&test.bm);
        let mut image = bm.get_buffer(leaf).unwrap();
        put_i32(&mut image, offset, target);
        bm.release_buffer(leaf, &image, true, false).unwrap();
    }

    fn collect_reverse(iter: &mut FieldIter) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut rows = Vec::new();
        while let Some(row) = iter.previous().expect("reverse iteration failed") {
            rows.push(row);
        }
        rows
    }

    #[test]
    fn reverse_iteration_walks_the_leaf_chain_backwards() {
        let test = TestBm::open();
        let size = test.node_size;
        let left = test.install(&fixed_var_rec_leaf(
            &[vec![0x00; 9], vec![0x0f; 9]],
            9,
            &[b"a", b"b"],
            size,
        ));
        let right = test.install(&fixed_var_rec_leaf(
            &[vec![0x20; 9], vec![0x2f; 9]],
            9,
            &[b"c", b"d"],
            size,
        ));
        // Fixed-key leaf header: type:1 keyCount:4 prev:4 next:4.
        link_leaf(&test, left, 9, right);
        link_leaf(&test, right, 5, left);
        let root = test.install(&interior(
            size,
            9,
            &[left, right],
            &[vec![0x00; 9], vec![0x20; 9]],
        ));

        let mut iter =
            FieldIter::open_reverse(test.bm.clone(), root, KeyShape::Fixed(9), 0).unwrap();
        let rows = collect_reverse(&mut iter);
        let keys: Vec<Vec<u8>> = rows.iter().map(|(key, _)| key.clone()).collect();
        assert_eq!(
            keys,
            vec![vec![0x2f; 9], vec![0x20; 9], vec![0x0f; 9], vec![0x00; 9]]
        );
        // Bodies follow the same order, so the backward scan is a true mirror.
        let bodies: Vec<Vec<u8>> = rows.into_iter().map(|(_, body)| body).collect();
        assert_eq!(
            bodies,
            vec![b"d".to_vec(), b"c".to_vec(), b"b".to_vec(), b"a".to_vec()]
        );
    }

    #[test]
    fn reverse_iteration_descends_to_the_rightmost_var_key_leaf() {
        let test = TestBm::open();
        let size = test.node_size;
        let leaf = test.install(&var_key_leaf(&["alpha", "beta"], -1, size));
        let root = test.install(&interior(size, 0, &[leaf], &[vec![0x00; 0]]));

        let mut iter =
            FieldIter::open_reverse(test.bm.clone(), root, KeyShape::Var { pk_len: None }, 0)
                .unwrap();
        // Full stored encoding (length prefix included, DA130).
        let keys: Vec<Vec<u8>> = collect_reverse(&mut iter)
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        assert_eq!(
            keys,
            vec![
                [0, 0, 0, 4, b'b', b'e', b't', b'a'].to_vec(),
                [0, 0, 0, 5, b'a', b'l', b'p', b'h', b'a'].to_vec(),
            ]
        );
    }

    #[test]
    fn reverse_on_an_empty_root_yields_none() {
        let test = TestBm::open();
        let mut iter =
            FieldIter::open_reverse(test.bm.clone(), -1, KeyShape::Fixed(16), 0).unwrap();
        assert!(iter.previous().expect("reverse iteration failed").is_none());
    }

    #[test]
    fn bounded_forward_scan_skips_keys_below_the_lower_bound() {
        let test = TestBm::open();
        let size = test.node_size;
        let left = test.install(&fixed_var_rec_leaf(
            &[vec![0x00; 9], vec![0x0f; 9]],
            9,
            &[b"a", b"b"],
            size,
        ));
        let right = test.install(&fixed_var_rec_leaf(
            &[vec![0x20; 9], vec![0x2f; 9]],
            9,
            &[b"c", b"d"],
            size,
        ));
        link_leaf(&test, left, 9, right);
        link_leaf(&test, right, 5, left);
        let root = test.install(&interior(
            size,
            9,
            &[left, right],
            &[vec![0x00; 9], vec![0x20; 9]],
        ));

        let mut iter = FieldIter::open_bounded(
            test.bm.clone(),
            root,
            KeyShape::Fixed(9),
            0,
            KeyOrder::unsigned(),
            Some(KeyBound {
                key: vec![0x1f; 9],
                inclusive: true,
            }),
            None,
            false,
        )
        .unwrap();
        let keys: Vec<Vec<u8>> = collect(&mut iter).into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, vec![vec![0x20; 9], vec![0x2f; 9]]);
    }

    #[test]
    fn bounded_forward_scan_stops_at_an_exclusive_upper_bound() {
        let test = TestBm::open();
        let size = test.node_size;
        let leaf = test.install(&fixed_var_rec_leaf(
            &[vec![0x10; 9], vec![0x20; 9], vec![0x30; 9]],
            9,
            &[b"a", b"b", b"c"],
            size,
        ));
        let root = test.install(&interior(size, 9, &[leaf], &[vec![0x30; 9]]));

        let mut iter = FieldIter::open_bounded(
            test.bm.clone(),
            root,
            KeyShape::Fixed(9),
            0,
            KeyOrder::unsigned(),
            None,
            Some(KeyBound {
                key: vec![0x30; 9],
                inclusive: false,
            }),
            false,
        )
        .unwrap();
        let keys: Vec<Vec<u8>> = collect(&mut iter).into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, vec![vec![0x10; 9], vec![0x20; 9]]);
    }

    #[test]
    fn bounded_reverse_scan_starts_at_the_upper_bound_and_skips_above_it() {
        let test = TestBm::open();
        let size = test.node_size;
        let left = test.install(&fixed_var_rec_leaf(
            &[vec![0x00; 9], vec![0x0f; 9]],
            9,
            &[b"a", b"b"],
            size,
        ));
        let right = test.install(&fixed_var_rec_leaf(
            &[vec![0x20; 9], vec![0x2f; 9]],
            9,
            &[b"c", b"d"],
            size,
        ));
        link_leaf(&test, left, 9, right);
        link_leaf(&test, right, 5, left);
        let root = test.install(&interior(
            size,
            9,
            &[left, right],
            &[vec![0x00; 9], vec![0x20; 9]],
        ));

        let mut iter = FieldIter::open_bounded(
            test.bm.clone(),
            root,
            KeyShape::Fixed(9),
            0,
            KeyOrder::unsigned(),
            Some(KeyBound {
                key: vec![0x0f; 9],
                inclusive: true,
            }),
            Some(KeyBound {
                key: vec![0x20; 9],
                inclusive: true,
            }),
            true,
        )
        .unwrap();
        let keys: Vec<Vec<u8>> = collect_reverse(&mut iter)
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        assert_eq!(keys, vec![vec![0x20; 9], vec![0x0f; 9]]);
    }

    #[test]
    fn an_unsatisfiable_range_yields_no_rows() {
        let test = TestBm::open();
        let size = test.node_size;
        let leaf = test.install(&var_key_leaf(&["alpha", "beta"], -1, size));
        let root = test.install(&interior(size, 0, &[leaf], &[vec![0x00; 0]]));

        let mut iter = FieldIter::open_bounded(
            test.bm.clone(),
            root,
            KeyShape::Var { pk_len: None },
            0,
            KeyOrder::unsigned(),
            Some(KeyBound {
                key: b"m".to_vec(),
                inclusive: true,
            }),
            Some(KeyBound {
                key: b"n".to_vec(),
                inclusive: true,
            }),
            false,
        )
        .unwrap();
        assert!(iter.next().expect("bounded scan failed").is_none());
    }

    /// Var-key leaf (type 4, key type 0x34) whose entries are full index keys
    /// `[i32 len][value][pk i64be]`, packed at the tail like `var_key_leaf`.
    fn var_index_leaf(entries: &[Vec<u8>], next: i32, total: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; total];
        bytes[0] = 4;
        bytes[1] = 0x34;
        put_u32(&mut bytes, 2, entries.len() as u32);
        put_i32(&mut bytes, 6, -1);
        put_i32(&mut bytes, 10, next);
        let mut cursor = total;
        for (index, entry) in entries.iter().enumerate() {
            cursor -= entry.len();
            bytes[cursor..cursor + entry.len()].copy_from_slice(entry);
            let at = 14 + index * 5;
            put_u32(&mut bytes, at, cursor as u32);
            bytes[at + 4] = 0;
        }
        bytes
    }

    fn idx_key(value: &str, pk: i64) -> Vec<u8> {
        let mut bytes = (value.len() as i32).to_be_bytes().to_vec();
        bytes.extend_from_slice(value.as_bytes());
        bytes.extend_from_slice(&pk.to_be_bytes());
        bytes
    }

    /// DA130: a bounded scan over the variable-string family lands on the
    /// exact-value rows. Java order puts "ba" before "c" although the
    /// length prefix sorts them the other way bytewise, so this fails if
    /// the seek ever compares raw bytes instead of decoded values.
    #[test]
    fn bounded_var_scan_finds_exact_value_rows_in_java_order() {
        let test = TestBm::open();
        let entries = vec![idx_key("ba", 1000), idx_key("ba", 1001), idx_key("c", 1002)];
        // Single-leaf tree: the root is the leaf itself, so the seek lands
        // via start_index's compare (interior floor descent shares the same
        // compare_keys and is covered by the fieldkey unit tests).
        let root = test.install(&var_index_leaf(&entries, -1, test.node_size));
        let shape = KeyShape::Var { pk_len: Some(8) };
        let order = KeyOrder::for_key_type(0x34);

        let mut iter = FieldIter::open_bounded(
            test.bm.clone(),
            root,
            shape,
            0,
            order,
            Some(KeyBound {
                key: idx_key("ba", i64::MIN),
                inclusive: true,
            }),
            Some(KeyBound {
                key: idx_key("ba", i64::MAX),
                inclusive: true,
            }),
            false,
        )
        .unwrap();
        let keys: Vec<Vec<u8>> = collect(&mut iter).into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, vec![entries[0].clone(), entries[1].clone()]);

        // A lower bound between values ("ba" < "bb" < "c" in Java order)
        // seeks past both "ba" rows to "c" -- bytewise length-prefix order
        // would have kept them.
        let mut iter = FieldIter::open_bounded(
            test.bm.clone(),
            root,
            shape,
            0,
            order,
            Some(KeyBound {
                key: idx_key("bb", i64::MIN),
                inclusive: true,
            }),
            None,
            false,
        )
        .unwrap();
        let keys: Vec<Vec<u8>> = collect(&mut iter).into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, vec![entries[2].clone()]);
    }
}
