//! Read-only full-table iteration for Ghidra's non-long-key node families.
//!
//! Only ascending full scans are implemented: no bounds, no seeking, no comparison
//! semantics. The walk descends from the root to the leftmost leaf (interior entry 0 is
//! the leftmost child, see `fieldnode.rs`) and then follows the leaf `nextId` chain.
//! Node bytes are never pinned across calls; every page is fetched fresh from the buffer
//! manager's page cache, so nothing here can outlive an ABI call.

use std::sync::{Arc, Mutex, MutexGuard};

use super::super::bmgr::Bm;
use super::super::chained::ChainedBuffer;
use super::fieldkey::{node_family, KeyShape, NodeFamily};
use super::fieldnode::{FieldInterior, FieldLeaf, RecordSlot};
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

pub(crate) struct FieldIter {
    bm: Arc<Mutex<Bm>>,
    shape: KeyShape,
    record_length: usize,
    leaf: Option<Vec<u8>>,
    index: usize,
    leaves_visited: usize,
}

impl FieldIter {
    /// Descend to the leftmost leaf of `root`. An empty table yields an iterator whose
    /// first `next()` is `None`.
    pub(crate) fn open(
        bm: Arc<Mutex<Bm>>,
        root: i32,
        shape: KeyShape,
        record_length: usize,
    ) -> Result<Self, i32> {
        // A negative root id is the engine's "empty table": nothing to descend into.
        if root < 0 {
            return Ok(FieldIter { bm, shape, record_length, leaf: None, index: 0, leaves_visited: 0 });
        }
        let mut id = root;
        let mut leaf = None;
        for _ in 0..MAX_DESCENT {
            let image = read_node(&bm, id)?;
            let node_type = *image
                .first()
                .ok_or_else(|| internal("empty node buffer"))?;
            match node_family(node_type)? {
                NodeFamily::Interior => {
                    id = FieldInterior::new(&image, shape)?.first_child()?;
                }
                NodeFamily::LeafVarRec | NodeFamily::LeafFixedRec => {
                    FieldLeaf::new(&image, shape, record_length)?;
                    leaf = Some(image);
                    break;
                }
            }
        }
        let leaf = leaf.ok_or_else(|| internal("b-tree descent exceeded"))?;
        Ok(FieldIter {
            bm,
            shape,
            record_length,
            leaf: Some(leaf),
            index: 0,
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
                    let key = leaf.key(self.index)?.to_vec();
                    let body = match leaf.record(self.index)? {
                        RecordSlot::Inline { .. } => leaf
                            .inline_body(self.index)?
                            .ok_or_else(|| internal("inline record has no inline body"))?
                            .to_vec(),
                        RecordSlot::Indirect { chain } => self.read_chain(chain)?,
                    };
                    Some((key, body))
                } else {
                    None
                }
            };
            if let Some(entry) = entry {
                self.leaf = Some(image);
                self.index += 1;
                return Ok(Some(entry));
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

    fn interior(total: usize, key_size: usize, children: &[i32], separators: &[Vec<u8>]) -> Vec<u8> {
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
        assert_eq!(rows[0].0, b"apple".to_vec());
        assert_eq!(rows[1].0, b"banana".to_vec());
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
}
