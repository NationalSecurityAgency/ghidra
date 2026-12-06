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
        read_i64(&self.node.bytes(), self.offset(index))
    }

    pub(super) fn body(&self, index: usize) -> Vec<u8> {
        self.body_slice(index).to_vec()
    }

    pub(super) fn body_slice(&self, index: usize) -> std::cell::Ref<'_, [u8]> {
        let start = self.offset(index) + KEY_SIZE;
        std::cell::Ref::map(self.node.bytes(), move |bytes| {
            &bytes[start..start + self.entry_size - KEY_SIZE]
        })
    }

    /// Location of the body inside the node image: `(offset, length)`.
    pub(super) fn body_span(&self, index: usize) -> (usize, usize) {
        (self.offset(index) + KEY_SIZE, self.entry_size - KEY_SIZE)
    }

    pub(super) fn previous_leaf(&self) -> i32 {
        read_i32(&self.node.bytes(), 5)
    }

    pub(super) fn next_leaf(&self) -> i32 {
        read_i32(&self.node.bytes(), 9)
    }

    pub(super) fn set_links(&mut self, previous: i32, next: i32) {
        self.node.write_bytes(5, &previous.to_be_bytes());
        self.node.write_bytes(9, &next.to_be_bytes());
    }

    pub(super) fn insert(&mut self, index: usize, key: i64, body: &[u8]) {
        assert_eq!(body.len() + KEY_SIZE, self.entry_size);
        let count = read_i32(&self.node.bytes(), 1) as usize;
        assert!(index <= count);
        let end = 13 + count * self.entry_size;
        let start = 13 + index * self.entry_size;
        self.node.shift_bytes(start, end, start + self.entry_size);
        self.node.write_bytes(start, &key.to_be_bytes());
        self.node.write_bytes(start + KEY_SIZE, body);
        self.node.set_key_count(count + 1);
    }

    /// FixedRecNode.remove: shift the following key/body pairs left by one.
    pub(super) fn remove(&mut self, index: usize) {
        assert!(index < self.key_count());
        let count = self.key_count();
        let start = 13 + (index + 1) * self.entry_size;
        let end = 13 + count * self.entry_size;
        self.node.shift_bytes(start, end, start - self.entry_size);
        self.node.set_key_count(count - 1);
    }

    pub(super) fn update(&mut self, index: usize, body: &[u8]) {
        assert!(index < self.key_count());
        assert_eq!(body.len() + KEY_SIZE, self.entry_size);
        let start = self.offset(index) + KEY_SIZE;
        self.node.write_bytes(start, body);
    }

    /// FixedRecNode.splitData: move the right half to an empty right leaf.
    pub(super) fn split_data(&mut self, right: &mut FixedLeaf<'_>) {
        assert_eq!(right.key_count(), 0);
        assert_eq!(right.entry_size, self.entry_size);
        let split = self.key_count() / 2;
        let count = self.key_count() - split;
        let len = count * self.entry_size;
        let source = 13 + split * self.entry_size;
        let target_len = right.node.bytes().len();
        assert!(13 + len <= target_len);
        {
            let bytes = self.node.bytes();
            right.node.write_bytes(13, &bytes[source..source + len]);
        }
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
        let bytes = self.node.bytes();
        let end = 13 + self.key_count() * self.entry_size;
        (end + self.entry_size <= bytes.len()).then_some(index + 1)
    }

    /// Java's `getKeyIndex`: found index, or `-(insertion_index + 1)`.
    pub(super) fn key_index(&self, key: i64) -> isize {
        // One borrow and one key-count read for the whole search; `key()`
        // re-read the count on every comparison before.
        let bytes = self.node.bytes();
        let mut low = 0;
        let mut high = read_i32(&bytes, 1) as usize;
        while low < high {
            let middle = low + (high - low) / 2;
            match key.cmp(&read_i64(&bytes, 13 + middle * self.entry_size)) {
                std::cmp::Ordering::Equal => return middle as isize,
                std::cmp::Ordering::Greater => low = middle + 1,
                std::cmp::Ordering::Less => high = middle,
            }
        }
        -((low + 1) as isize)
    }
}
