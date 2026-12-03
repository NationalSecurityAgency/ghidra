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
        self.body_slice(index).to_vec()
    }

    pub(super) fn body_slice(&self, index: usize) -> std::cell::Ref<'_, [u8]> {
        let start = self.offset(index) + KEY_SIZE;
        std::cell::Ref::map(self.node.bytes.borrow(), move |bytes| {
            &bytes[start..start + self.entry_size - KEY_SIZE]
        })
    }

    /// Location of the body inside the node image: `(offset, length)`.
    pub(super) fn body_span(&self, index: usize) -> (usize, usize) {
        (self.offset(index) + KEY_SIZE, self.entry_size - KEY_SIZE)
    }

    pub(super) fn previous_leaf(&self) -> i32 {
        read_i32(&self.node.bytes.borrow(), 5)
    }

    pub(super) fn next_leaf(&self) -> i32 {
        read_i32(&self.node.bytes.borrow(), 9)
    }

    pub(super) fn set_links(&mut self, previous: i32, next: i32) {
        let mut bytes = self.node.bytes_mut();
        super::node::write_i32(&mut bytes, 5, previous);
        super::node::write_i32(&mut bytes, 9, next);
    }

    pub(super) fn insert(&mut self, index: usize, key: i64, body: &[u8]) {
        assert!(index <= self.key_count());
        assert_eq!(body.len() + KEY_SIZE, self.entry_size);
        let count = self.key_count();
        let mut bytes = self.node.bytes_mut();
        let end = 13 + count * self.entry_size;
        let start = 13 + index * self.entry_size;
        bytes.copy_within(start..end, start + self.entry_size);
        bytes[start..start + KEY_SIZE].copy_from_slice(&key.to_be_bytes());
        bytes[start + KEY_SIZE..start + self.entry_size].copy_from_slice(body);
        drop(bytes);
        self.node.set_key_count(count + 1);
    }

    /// FixedRecNode.remove: shift the following key/body pairs left by one.
    pub(super) fn remove(&mut self, index: usize) {
        assert!(index < self.key_count());
        let count = self.key_count();
        let mut bytes = self.node.bytes_mut();
        let start = 13 + (index + 1) * self.entry_size;
        let end = 13 + count * self.entry_size;
        bytes.copy_within(start..end, start - self.entry_size);
        drop(bytes);
        self.node.set_key_count(count - 1);
    }

    pub(super) fn update(&mut self, index: usize, body: &[u8]) {
        assert!(index < self.key_count());
        assert_eq!(body.len() + KEY_SIZE, self.entry_size);
        let start = self.offset(index) + KEY_SIZE;
        self.node.bytes_mut()[start..start + body.len()].copy_from_slice(body);
    }

    /// FixedRecNode.splitData: move the right half to an empty right leaf.
    pub(super) fn split_data(&mut self, right: &mut FixedLeaf<'_>) {
        assert_eq!(right.key_count(), 0);
        assert_eq!(right.entry_size, self.entry_size);
        let split = self.key_count() / 2;
        let count = self.key_count() - split;
        let len = count * self.entry_size;
        let source = 13 + split * self.entry_size;
        let target_len = right.node.bytes.borrow().len();
        assert!(13 + len <= target_len);
        right.node.bytes_mut()[13..13 + len]
            .copy_from_slice(&self.node.bytes.borrow()[source..source + len]);
        self.node.set_key_count(split);
        right.node.set_key_count(count);
    }

    #[cfg(test)]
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
