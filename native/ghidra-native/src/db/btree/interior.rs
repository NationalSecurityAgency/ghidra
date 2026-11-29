//! Long-key interior node: `type:u8 | count:i32be | (key:i64be, child:i32be)*`.

use super::node::{
    read_i32, read_i64, write_i32, Node, INTERIOR_ENTRY_SIZE, KEY_SIZE, NODE_HEADER_SIZE,
};

pub(crate) struct Interior<'a> {
    pub(super) node: &'a Node,
}

impl Interior<'_> {
    pub(super) fn key_count(&self) -> usize {
        self.node.key_count()
    }

    pub(super) fn key(&self, index: usize) -> i64 {
        assert!(index < self.key_count());
        read_i64(&self.node.bytes.borrow(), NODE_HEADER_SIZE + index * 12)
    }

    pub(super) fn child(&self, index: usize) -> i32 {
        assert!(index < self.key_count());
        read_i32(&self.node.bytes.borrow(), NODE_HEADER_SIZE + index * 12 + 8)
    }

    /// Index of the last separator <= key (Java `getIdIndex`).
    /// Keys below separator 0 use child 0, matching Java's search start at 1.
    pub(super) fn find_child(&self, key: i64) -> usize {
        assert!(self.key_count() > 0);
        let mut low = 0;
        let mut high = self.key_count();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.key(middle) <= key {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low.saturating_sub(1)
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

    pub(super) fn insert_space(&self) -> Option<usize> {
        let bytes = self.node.bytes.borrow();
        (self.key_count() < (bytes.len() - NODE_HEADER_SIZE) / INTERIOR_ENTRY_SIZE)
            .then_some(self.key_count())
    }

    pub(super) fn insert_entry(&mut self, index: usize, key: i64, child: i32) {
        assert!(index <= self.key_count());
        let count = self.key_count();
        let mut bytes = self.node.bytes.borrow_mut();
        let start = NODE_HEADER_SIZE + index * INTERIOR_ENTRY_SIZE;
        let end = NODE_HEADER_SIZE + count * INTERIOR_ENTRY_SIZE;
        bytes.copy_within(start..end, start + INTERIOR_ENTRY_SIZE);
        bytes[start..start + KEY_SIZE].copy_from_slice(&key.to_be_bytes());
        write_i32(&mut bytes, start + KEY_SIZE, child);
        drop(bytes);
        self.node.set_key_count(count + 1);
    }

    pub(super) fn set_key(&mut self, index: usize, key: i64) {
        assert!(index < self.key_count());
        let start = NODE_HEADER_SIZE + index * INTERIOR_ENTRY_SIZE;
        self.node.bytes.borrow_mut()[start..start + KEY_SIZE].copy_from_slice(&key.to_be_bytes());
    }

    /// LongKeyInteriorNode.moveKeysRight during split: move the right half
    /// into a fresh sibling; the first right key is promoted to the parent.
    pub(super) fn split_data(&mut self, right: &mut Interior<'_>) -> i64 {
        assert_eq!(right.key_count(), 0);
        let split = self.key_count() / 2;
        let count = self.key_count() - split;
        let start = NODE_HEADER_SIZE + split * INTERIOR_ENTRY_SIZE;
        let len = count * INTERIOR_ENTRY_SIZE;
        right.node.bytes.borrow_mut()[NODE_HEADER_SIZE..NODE_HEADER_SIZE + len]
            .copy_from_slice(&self.node.bytes.borrow()[start..start + len]);
        self.node.set_key_count(split);
        right.node.set_key_count(count);
        right.key(0)
    }

    /// LongKeyInteriorNode.deleteEntry, with the same one-based increment.
    pub(super) fn delete_entry(&mut self, index: usize) {
        assert!(
            self.key_count() >= 3 && index < self.key_count(),
            "count={} index={index}",
            self.key_count()
        );
        let count = self.key_count();
        let mut bytes = self.node.bytes.borrow_mut();
        let start = NODE_HEADER_SIZE + (index + 1) * INTERIOR_ENTRY_SIZE;
        let end = NODE_HEADER_SIZE + count * INTERIOR_ENTRY_SIZE;
        bytes.copy_within(start..end, start - INTERIOR_ENTRY_SIZE);
        drop(bytes);
        self.node.set_key_count(count - 1);
    }

    /// LongKeyInteriorNode.moveKeysLeft, including partial right-node movement.
    pub(super) fn move_keys_left(&mut self, right: &mut Interior<'_>, count: usize) {
        assert!(count <= right.key_count());
        let left_count = self.key_count();
        let len = count * INTERIOR_ENTRY_SIZE;
        let left_offset = NODE_HEADER_SIZE + left_count * INTERIOR_ENTRY_SIZE;
        let right_offset = NODE_HEADER_SIZE + len;
        self.node.bytes.borrow_mut()[left_offset..left_offset + len]
            .copy_from_slice(&right.node.bytes.borrow()[NODE_HEADER_SIZE..NODE_HEADER_SIZE + len]);
        self.node.set_key_count(left_count + count);
        if count < right.key_count() {
            let remaining = right.key_count() - count;
            right.node.bytes.borrow_mut().copy_within(
                right_offset..right_offset + remaining * INTERIOR_ENTRY_SIZE,
                NODE_HEADER_SIZE,
            );
            right.node.set_key_count(remaining);
        }
    }

    /// LongKeyInteriorNode.moveKeysRight.
    pub(super) fn move_keys_right(&mut self, right: &mut Interior<'_>, count: usize) {
        assert!(count <= self.key_count());
        let left_count = self.key_count();
        let right_count = right.key_count();
        let left_offset = NODE_HEADER_SIZE + (left_count - count) * INTERIOR_ENTRY_SIZE;
        let len = count * INTERIOR_ENTRY_SIZE;
        right.node.bytes.borrow_mut().copy_within(
            NODE_HEADER_SIZE..NODE_HEADER_SIZE + right_count * INTERIOR_ENTRY_SIZE,
            NODE_HEADER_SIZE + len,
        );
        right.node.bytes.borrow_mut()[NODE_HEADER_SIZE..NODE_HEADER_SIZE + len]
            .copy_from_slice(&self.node.bytes.borrow()[left_offset..left_offset + len]);
        self.node.set_key_count(left_count - count);
        right.node.set_key_count(right_count + count);
    }

    #[cfg(test)]
    pub(super) fn references(&self) -> &[i32] {
        self.node.references()
    }
}
