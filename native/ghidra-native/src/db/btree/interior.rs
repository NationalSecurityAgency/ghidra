//! Long-key interior node: `type:u8 | count:i32be | (key:i64be, child:i32be)*`.

use super::node::{read_i32, read_i64, Node, NODE_HEADER_SIZE};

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

    pub(super) fn references(&self) -> &[i32] {
        self.node.references()
    }
}
