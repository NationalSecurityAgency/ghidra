//! Long-key fixed-record leaf: 13-byte header followed by `(key:i64be, body[R])*`.

use super::node::{read_i32, read_i64, Node, KEY_SIZE};

pub(crate) struct FixedLeaf<'a> {
    pub(super) node: &'a Node,
    pub(super) entry_size: usize,
}

impl FixedLeaf<'_> {
    pub(super) fn key_count(&self) -> usize {
        self.node.key_count()
    }

    fn offset(&self, index: usize) -> usize {
        assert!(index < self.key_count());
        13 + index * self.entry_size
    }

    pub(super) fn key(&self, index: usize) -> i64 {
        read_i64(&self.node.bytes.borrow(), self.offset(index))
    }

    pub(super) fn body(&self, index: usize) -> Vec<u8> {
        let bytes = self.node.bytes.borrow();
        let start = self.offset(index) + KEY_SIZE;
        bytes[start..start + self.entry_size - KEY_SIZE].to_vec()
    }

    pub(super) fn previous_leaf(&self) -> i32 {
        read_i32(&self.node.bytes.borrow(), 5)
    }

    pub(super) fn next_leaf(&self) -> i32 {
        read_i32(&self.node.bytes.borrow(), 9)
    }

    pub(super) fn references(&self) -> &[i32] {
        &[]
    }

    /// One-based insertion position, or `None` when the node is full.
    pub(super) fn insert_space(&self, index: usize) -> Option<usize> {
        if index > self.key_count() {
            return None;
        }
        let bytes = self.node.bytes.borrow();
        let end = 13 + self.key_count() * self.entry_size;
        (end + self.entry_size <= bytes.len()).then_some(index + 1)
    }

    /// Java's `getKeyIndex`: found index, or `-(insertion_index + 1)`.
    pub(super) fn key_index(&self, key: i64) -> isize {
        let mut low = 0;
        let mut high = self.key_count();
        while low < high {
            let middle = low + (high - low) / 2;
            match key.cmp(&self.key(middle)) {
                std::cmp::Ordering::Equal => return middle as isize,
                std::cmp::Ordering::Greater => low = middle + 1,
                std::cmp::Ordering::Less => high = middle,
            }
        }
        -((low + 1) as isize)
    }
}
