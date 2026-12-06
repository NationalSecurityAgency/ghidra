//! Java-compatible long-key variable-record leaves and indirect records.

use std::cell::{Cell, Ref, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use crate::db::bmgr::{Bm, BmError};
use crate::db::btree::node::{read_i32, read_i64, ChainJournal, Node, OpJournal, KEY_SIZE};
use crate::db::chained::ChainedBuffer;
use crate::{set_err, GN_E_INTERNAL};

pub(crate) const VAR_LEAF_HEADER_SIZE: usize = 13;
pub(crate) const VAR_LEAF_ENTRY_SIZE: usize = 13;
const OFFSET_SIZE: usize = 4;
const INDIRECT_SIZE: usize = 4;

pub(crate) enum RecordBody<'a> {
    Borrowed(Ref<'a, [u8]>),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for RecordBody<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

fn bm_error(error: BmError) -> i32 {
    internal(&error.message().to_owned())
}

pub(crate) struct VarLeaf<'a> {
    pub(crate) node: &'a Node,
    bm: Arc<Mutex<Bm>>,
    chains: Rc<RefCell<ChainJournal>>,
    /// Shared with the owning operation so chain buffer writes count as its own
    /// `mod_count` growth (see `OpJournal::mod_delta`).
    mod_delta: Rc<Cell<i64>>,
    #[cfg(test)]
    fail_chain_put: Rc<Cell<bool>>,
}

impl<'a> VarLeaf<'a> {
    pub(crate) fn new(node: &'a Node, cache: &OpJournal) -> Self {
        Self {
            node,
            bm: Arc::clone(&cache.bm),
            chains: cache.chain_journal(),
            mod_delta: cache.mod_delta_cell(),
            #[cfg(test)]
            fail_chain_put: cache.chain_put_failure(),
        }
    }

    pub(crate) fn key_count(&self) -> usize {
        self.node.key_count()
    }

    fn entry_offset(&self, index: usize) -> usize {
        assert!(index < self.key_count());
        VAR_LEAF_HEADER_SIZE + index * VAR_LEAF_ENTRY_SIZE
    }

    fn record_offset(&self, index: usize) -> usize {
        read_i32(
            &self.node.bytes(),
            self.entry_offset(index) + KEY_SIZE,
        ) as usize
    }

    fn indirect(&self, index: usize) -> bool {
        self.node.bytes()[self.entry_offset(index) + KEY_SIZE + OFFSET_SIZE] != 0
    }

    fn set_indirect(&self, index: usize, indirect: bool) {
        let offset = self.entry_offset(index) + KEY_SIZE + OFFSET_SIZE;
        self.node.write_bytes(offset, &[u8::from(indirect)]);
    }

    fn set_record_offset(&self, index: usize, offset: usize) {
        let entry_offset = self.entry_offset(index) + KEY_SIZE;
        let offset = i32::try_from(offset).expect("variable record offset exceeds i32");
        self.node.write_bytes(entry_offset, &offset.to_be_bytes());
    }

    pub(crate) fn key(&self, index: usize) -> i64 {
        read_i64(&self.node.bytes(), self.entry_offset(index))
    }

    fn record_length(&self, index: usize) -> usize {
        let offset = self.record_offset(index);
        if index == 0 {
            self.node.bytes().len() - offset
        } else {
            self.record_offset(index - 1) - offset
        }
    }

    fn stored_length(&self, body_length: usize) -> usize {
        if body_length > Self::max_record_length(self.node.bytes().len()) {
            INDIRECT_SIZE
        } else {
            body_length
        }
    }

    fn max_record_length(buffer_length: usize) -> usize {
        ((buffer_length - VAR_LEAF_HEADER_SIZE) >> 2) - VAR_LEAF_ENTRY_SIZE
    }

    pub(crate) fn previous_leaf(&self) -> i32 {
        read_i32(&self.node.bytes(), 5)
    }

    pub(crate) fn next_leaf(&self) -> i32 {
        read_i32(&self.node.bytes(), 9)
    }

    pub(crate) fn set_links(&mut self, previous: i32, next: i32) {
        self.node.write_bytes(5, &previous.to_be_bytes());
        self.node.write_bytes(9, &next.to_be_bytes());
    }

    fn free_space(&self) -> usize {
        let bytes = self.node.bytes();
        let data_start = if self.key_count() == 0 {
            bytes.len()
        } else {
            self.record_offset(self.key_count() - 1)
        };
        data_start - VAR_LEAF_HEADER_SIZE - self.key_count() * VAR_LEAF_ENTRY_SIZE
    }

    pub(crate) fn insert_space(&self, body_length: usize) -> bool {
        let length = self.stored_length(body_length);
        length + VAR_LEAF_ENTRY_SIZE <= self.free_space()
    }

    pub(crate) fn can_update(&self, index: usize, body_length: usize) -> bool {
        self.stored_length(body_length) <= self.free_space() + self.record_length(index)
    }

    pub(crate) fn body(&self, index: usize) -> Result<Vec<u8>, i32> {
        let body = match self.cursor_body(index)? {
            RecordBody::Borrowed(bytes) => bytes.to_vec(),
            RecordBody::Owned(bytes) => bytes,
        };
        Ok(body)
    }

    /// Location of an inline body inside the node image, or `None` for an
    /// indirect record whose bytes live in a ChainedBuffer and therefore are not
    /// part of this page image.
    pub(crate) fn inline_span(&self, index: usize) -> Option<(usize, usize)> {
        if self.indirect(index) {
            return None;
        }
        Some((self.record_offset(index), self.record_length(index)))
    }

    /// Inline bodies retain a read guard over the cached node. Only indirect
    /// records allocate owned bytes while their ChainedBuffer is assembled.
    pub(crate) fn cursor_body(&self, index: usize) -> Result<RecordBody<'_>, i32> {
        let offset = self.record_offset(index);
        if !self.indirect(index) {
            let length = self.record_length(index);
            return Ok(RecordBody::Borrowed(Ref::map(
                self.node.bytes(),
                move |bytes| &bytes[offset..offset + length],
            )));
        }
        let id = read_i32(&self.node.bytes(), offset);
        let mut bm = self.bm.lock().unwrap_or_else(|error| error.into_inner());
        let mut chain = ChainedBuffer::open(&mut bm, id).map_err(bm_error)?;
        chain
            .get(&mut bm, 0, chain.length())
            .map(RecordBody::Owned)
            .map_err(|error| internal(&error.message().to_owned()))
    }

    /// Move payloads `index..` by `delta`, returning the end of the moved
    /// block. Stored offsets are adjusted exactly as in VarRecNode.moveRecords.
    fn move_records(&self, index: usize, delta: i32) -> usize {
        assert!(index <= self.key_count());
        let count = self.key_count();
        let buffer_length = self.node.bytes().len();
        if index == count {
            let end = if count == 0 {
                buffer_length
            } else {
                self.record_offset(count - 1)
            };
            return (end as i32 + delta) as usize;
        }
        let start = self.record_offset(count - 1);
        let end = if index == 0 {
            buffer_length
        } else {
            self.record_offset(index - 1)
        };
        let target = (start as i32 + delta) as usize;
        self.node.shift_bytes(start, end, target);
        if index < count {
            // One undo record for the whole run of per-entry offset fixups;
            // recording each four-byte field separately cost ~40 records a put.
            let first = VAR_LEAF_HEADER_SIZE + index * VAR_LEAF_ENTRY_SIZE + KEY_SIZE;
            let last = VAR_LEAF_HEADER_SIZE + count * VAR_LEAF_ENTRY_SIZE;
            self.node.save_range(first, last - first);
        }
        for entry in index..count {
            let offset = self.record_offset(entry) as i32 + delta;
            let entry_offset = self.entry_offset(entry) + KEY_SIZE;
            self.node
                .write_bytes_unlogged(entry_offset, &offset.to_be_bytes());
        }
        (end as i32 + delta) as usize
    }

    fn create_chain(&self, body: &[u8]) -> Result<i32, i32> {
        let length = i32::try_from(body.len()).map_err(|_| internal("record body is too large"))?;
        let mut bm = self.bm.lock().unwrap_or_else(|error| error.into_inner());
        let before = bm.mod_count();
        let result = (|| {
            let mut chain = ChainedBuffer::new(length, &mut bm).map_err(bm_error)?;
            let id = chain.get_id();
            // Register before the first data-node write: put may allocate and flush
            // some buffers before failing. Abort will reclaim this partial chain.
            self.chains.borrow_mut().created.push(id);
            #[cfg(test)]
            if self.fail_chain_put.replace(false) {
                // Arm the existing I/O hook only after ChainedBuffer::new has
                // finished, so the failure exercises partial chain population.
                bm.fail_next_dirty_release_after_io();
            }
            chain
                .put(&mut bm, 0, body)
                .map_err(|error| internal(&error.message().to_owned()))?;
            Ok(id)
        })();
        // Chain buffers are dirty-released here, outside the node release loop;
        // without this the owning operation would read the growth as foreign.
        self.mod_delta
            .set(self.mod_delta.get() + bm.mod_count() - before);
        result
    }

    fn retire_chain(&self, id: i32) {
        let mut chains = self.chains.borrow_mut();
        if !chains.retired.contains(&id) {
            chains.retired.push(id);
        }
    }

    pub(crate) fn insert(&mut self, index: usize, key: i64, body: &[u8]) -> Result<bool, i32> {
        if index > self.key_count() || !self.insert_space(body.len()) {
            return Ok(false);
        }
        let indirect = body.len() > Self::max_record_length(self.node.bytes().len());
        let length = if indirect { INDIRECT_SIZE } else { body.len() } as i32;
        let offset = self.move_records(index, -length);
        let count = self.key_count();
        let start = VAR_LEAF_HEADER_SIZE + index * VAR_LEAF_ENTRY_SIZE;
        self.node.shift_bytes(
            start,
            VAR_LEAF_HEADER_SIZE + count * VAR_LEAF_ENTRY_SIZE,
            start + VAR_LEAF_ENTRY_SIZE,
        );
        self.node.write_bytes(start, &key.to_be_bytes());
        self.node.set_key_count(count + 1);
        self.set_record_offset(index, offset);
        if indirect {
            let id = self.create_chain(body)?;
            self.node.write_bytes(offset, &id.to_be_bytes());
        } else {
            self.node.write_bytes(offset, body);
        }
        self.set_indirect(index, indirect);
        Ok(true)
    }

    /// Replace a record if it fits. Returns `false` without mutation when the
    /// caller must remove and reinsert it through the tree.
    pub(crate) fn update(&mut self, index: usize, body: &[u8]) -> Result<bool, i32> {
        assert!(index < self.key_count());
        if !self.can_update(index, body.len()) {
            return Ok(false);
        }
        let old_offset = self.record_offset(index);
        let old_length = self.record_length(index);
        let was_indirect = self.indirect(index);
        let old_chain_id = was_indirect.then(|| read_i32(&self.node.bytes(), old_offset));
        let use_indirect = body.len() > Self::max_record_length(self.node.bytes().len());
        let length = if use_indirect {
            INDIRECT_SIZE
        } else {
            body.len()
        };

        let replacement_id = if use_indirect {
            Some(self.create_chain(body)?)
        } else {
            None
        };
        if let Some(id) = old_chain_id.filter(|_| !use_indirect) {
            self.retire_chain(id);
        }
        let offset = if old_length == length {
            old_offset
        } else {
            let offset = self.move_records(index + 1, old_length as i32 - length as i32);
            self.set_record_offset(index, offset);
            offset
        };
        if let Some(id) = replacement_id {
            self.node.write_bytes(offset, &id.to_be_bytes());
            if let Some(id) = old_chain_id {
                self.retire_chain(id);
            }
        } else {
            self.node.write_bytes(offset, body);
        }
        self.set_indirect(index, use_indirect);
        Ok(true)
    }

    pub(crate) fn remove(&mut self, index: usize) -> Result<(), i32> {
        assert!(index < self.key_count());
        if self.indirect(index) {
            self.retire_chain(read_i32(
                &self.node.bytes(),
                self.record_offset(index),
            ));
        }
        let length = self.record_length(index);
        self.move_records(index + 1, length as i32);
        let count = self.key_count();
        let start = VAR_LEAF_HEADER_SIZE + (index + 1) * VAR_LEAF_ENTRY_SIZE;
        self.node.shift_bytes(
            start,
            VAR_LEAF_HEADER_SIZE + count * VAR_LEAF_ENTRY_SIZE,
            start - VAR_LEAF_ENTRY_SIZE,
        );
        self.node.set_key_count(count - 1);
        Ok(())
    }

    pub(crate) fn delete_chains(&self) -> Result<(), i32> {
        for index in 0..self.key_count() {
            if self.indirect(index) {
                self.retire_chain(read_i32(
                    &self.node.bytes(),
                    self.record_offset(index),
                ));
            }
        }
        Ok(())
    }

    /// VarRecNode.getSplitIndex/splitData: choose the payload midpoint, copy
    /// the right half to the tail of an empty leaf, and correct its offsets.
    pub(crate) fn split(&mut self, right: &mut VarLeaf<'_>) -> Result<usize, i32> {
        assert_eq!(right.key_count(), 0);
        let count = self.key_count();
        assert!(count >= 2);
        let buffer_length = self.node.bytes().len();
        let data_start = self.record_offset(count - 1);
        let halfway = (data_start + buffer_length) / 2;
        let mut min = 1;
        let mut max = count - 1;
        while min < max {
            let index = (min + max) / 2;
            let offset = self.record_offset(index);
            if offset == halfway {
                min = index;
                break;
            } else if offset < halfway {
                max = index - 1;
            } else {
                min = index + 1;
            }
        }
        let split = min;
        let right_count = count - split;
        let start = data_start;
        let end = self.record_offset(split - 1);
        let split_length = end - start;
        let right_offset = buffer_length - split_length;
        assert_eq!(right.node.bytes().len(), buffer_length);
        {
            let bytes = self.node.bytes();
            right
                .node
                .write_bytes(right_offset, &bytes[start..end]);
            right.node.write_bytes(
                VAR_LEAF_HEADER_SIZE,
                &bytes[VAR_LEAF_HEADER_SIZE + split * VAR_LEAF_ENTRY_SIZE
                    ..VAR_LEAF_HEADER_SIZE + count * VAR_LEAF_ENTRY_SIZE],
            );
        }
        let correction = (buffer_length - end) as i32;
        self.node.set_key_count(split);
        right.node.set_key_count(right_count);
        for index in 0..right_count {
            let offset = right.record_offset(index) as i32 + correction;
            right.set_record_offset(index, offset as usize);
        }
        Ok(split)
    }

    /// Java's key lookup result: found index or `-(insertion_index + 1)`.
    pub(crate) fn key_index(&self, key: i64) -> isize {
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
