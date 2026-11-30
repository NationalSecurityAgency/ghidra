//! Java-compatible node envelopes and operation-scoped buffer pin ownership.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard};

use super::super::bmgr::Bm;
use super::super::chained::ChainedBuffer;
use super::interior::Interior;
use super::leaf_fixed::FixedLeaf;
use crate::{set_err, GN_E_INTERNAL};

#[path = "leaf_var.rs"]
pub(super) mod leaf_var;
pub(super) use leaf_var::{RecordBody, VarLeaf};

pub(super) const NODE_HEADER_SIZE: usize = 5;
pub(super) const FIXED_LEAF_HEADER_SIZE: usize = 13;
pub(super) const VAR_LEAF_HEADER_SIZE: usize = 13;
pub(super) const VAR_LEAF_ENTRY_SIZE: usize = 13;
pub(super) const KEY_SIZE: usize = 8;
pub(super) const INTERIOR_ENTRY_SIZE: usize = 12;

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

fn lock<T>(cell: &Mutex<T>) -> MutexGuard<'_, T> {
    cell.lock().unwrap_or_else(|error| error.into_inner())
}

pub(super) fn read_i32(bytes: &[u8], offset: usize) -> i32 {
    i32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

pub(super) fn read_i64(bytes: &[u8], offset: usize) -> i64 {
    i64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

pub(super) fn write_i32(bytes: &mut [u8], offset: usize, value: i32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

struct CachedNode {
    bytes: Rc<RefCell<Vec<u8>>>,
    original_bytes: Rc<RefCell<Option<Vec<u8>>>>,
    dirty: Rc<Cell<bool>>,
    child_ids: Rc<Vec<i32>>,
    created: bool,
    deleted: bool,
}

/// A validated node whose bytes remain owned by its operation-scoped cache.
/// Repeated gets share the bytes; `write` only marks them dirty until the final
/// release, so Bm never sees duplicate dirty releases for one buffer id.
pub(crate) struct Node {
    buffer_id: i32,
    pub(super) bytes: Rc<RefCell<Vec<u8>>>,
    original_bytes: Rc<RefCell<Option<Vec<u8>>>>,
    dirty: Rc<Cell<bool>>,
    child_ids: Rc<Vec<i32>>,
}

impl Node {
    #[cfg(test)]
    pub(super) fn read(bytes: Vec<u8>) -> Result<Self, i32> {
        Self::from_bytes(-1, bytes)
    }

    pub(super) fn from_bytes(buffer_id: i32, bytes: Vec<u8>) -> Result<Self, i32> {
        let child_ids = Self::parse(buffer_id, &bytes)?;
        Ok(Self::from_validated(buffer_id, bytes, child_ids))
    }

    fn from_validated(buffer_id: i32, bytes: Vec<u8>, child_ids: Rc<Vec<i32>>) -> Self {
        Node {
            buffer_id,
            bytes: Rc::new(RefCell::new(bytes)),
            original_bytes: Rc::new(RefCell::new(None)),
            dirty: Rc::new(Cell::new(false)),
            child_ids,
        }
    }

    /// Validate before taking ownership so a caller can clean-release the
    /// original Bm buffer on a parse error without making another working copy.
    fn parse(_buffer_id: i32, bytes: &[u8]) -> Result<Rc<Vec<i32>>, i32> {
        if bytes.len() < NODE_HEADER_SIZE {
            return Err(internal("truncated node header"));
        }
        let key_count = read_i32(&bytes, 1);
        if key_count < 0 {
            return Err(internal("negative node key count"));
        }
        let key_count = key_count as usize;
        let mut child_ids = Vec::new();
        match bytes[0] {
            0 => {
                let count = key_count
                    .checked_mul(INTERIOR_ENTRY_SIZE)
                    .ok_or_else(|| internal("node key count overflow"))?;
                if count > bytes.len() - NODE_HEADER_SIZE {
                    return Err(internal("interior entries exceed buffer"));
                }
                let mut previous = None;
                for index in 0..key_count {
                    let offset = NODE_HEADER_SIZE + index * INTERIOR_ENTRY_SIZE;
                    let key = read_i64(&bytes, offset);
                    let child = read_i32(&bytes, offset + KEY_SIZE);
                    if child < 0 || previous.is_some_and(|last| key <= last) {
                        return Err(internal("invalid interior separator or child id"));
                    }
                    previous = Some(key);
                    child_ids.push(child);
                }
            }
            2 => {
                if bytes.len() < FIXED_LEAF_HEADER_SIZE
                    || key_count
                        .checked_mul(KEY_SIZE)
                        .is_none_or(|size| size > bytes.len() - FIXED_LEAF_HEADER_SIZE)
                {
                    return Err(internal("leaf entries exceed buffer"));
                }
            }
            1 => {
                let entries_end = key_count
                    .checked_mul(VAR_LEAF_ENTRY_SIZE)
                    .and_then(|size| size.checked_add(VAR_LEAF_HEADER_SIZE))
                    .ok_or_else(|| internal("node key count overflow"))?;
                if entries_end > bytes.len() {
                    return Err(internal("variable leaf entries exceed buffer"));
                }
                let mut data_start = bytes.len();
                let mut previous_key = None;
                for index in 0..key_count {
                    let entry = VAR_LEAF_HEADER_SIZE + index * VAR_LEAF_ENTRY_SIZE;
                    let key = read_i64(&bytes, entry);
                    let offset = read_i32(&bytes, entry + KEY_SIZE) as usize;
                    if offset < entries_end
                        || offset > data_start
                        || previous_key.is_some_and(|last| key <= last)
                    {
                        return Err(internal("invalid variable leaf key or record offset"));
                    }
                    let indirect = bytes[entry + KEY_SIZE + 4] != 0;
                    let length = data_start - offset;
                    if (indirect && (length != 4 || read_i32(&bytes, offset) < 0))
                        || (!indirect && length > i32::MAX as usize)
                    {
                        return Err(internal("invalid variable leaf record storage"));
                    }
                    previous_key = Some(key);
                    data_start = offset;
                }
            }
            _ => return Err(internal("unsupported or corrupt node type")),
        };
        Ok(Rc::new(child_ids))
    }

    pub(super) fn key_count(&self) -> usize {
        read_i32(&self.bytes.borrow(), 1) as usize
    }

    pub(super) fn set_key_count(&self, count: usize) {
        let count = i32::try_from(count).expect("node key count exceeds i32");
        write_i32(&mut self.bytes_mut(), 1, count);
    }

    pub(super) fn buffer_id(&self) -> i32 {
        self.buffer_id
    }

    pub(super) fn buffer(&self) -> std::cell::Ref<'_, [u8]> {
        std::cell::Ref::map(self.bytes.borrow(), |bytes| bytes.as_slice())
    }

    /// Snapshot the pre-mutation bytes exactly once, before any mutable borrow.
    /// Created nodes already retain their initialization snapshot.
    pub(super) fn bytes_mut(&self) -> std::cell::RefMut<'_, [u8]> {
        if self.original_bytes.borrow().is_none() {
            *self.original_bytes.borrow_mut() = Some(self.bytes.borrow().clone());
        }
        std::cell::RefMut::map(self.bytes.borrow_mut(), |bytes| bytes.as_mut_slice())
    }

    #[cfg(test)]
    pub(super) fn buffer_mut(&mut self) -> std::cell::RefMut<'_, [u8]> {
        self.bytes_mut()
    }

    #[cfg(test)]
    pub(super) fn has_original_snapshot(&self) -> bool {
        self.original_bytes.borrow().is_some()
    }

    #[cfg(test)]
    pub(super) fn original_snapshot(&self) -> Option<std::cell::Ref<'_, Vec<u8>>> {
        let original = self.original_bytes.borrow();
        (!original.is_none())
            .then(|| std::cell::Ref::map(original, |bytes| bytes.as_ref().unwrap()))
    }

    #[cfg(test)]
    pub(super) fn shared_child_ids(&self) -> &Rc<Vec<i32>> {
        &self.child_ids
    }

    #[cfg(test)]
    pub(super) fn references(&self) -> &[i32] {
        &self.child_ids
    }

    pub(super) fn as_interior(&self) -> Option<Interior<'_>> {
        (self.bytes.borrow()[0] == 0).then_some(Interior { node: self })
    }

    pub(super) fn as_var_leaf(&self, cache: &NodeCache) -> Option<VarLeaf<'_>> {
        let is_variable = self.bytes.borrow()[0] == 1;
        is_variable.then(|| VarLeaf::new(self, cache))
    }

    pub(super) fn as_fixed_leaf(&self, record_length: usize) -> Option<FixedLeaf<'_>> {
        if self.bytes.borrow()[0] != 2 {
            return None;
        }
        let entry_size = KEY_SIZE
            .checked_add(record_length)
            .ok_or_else(|| internal("record length overflow"))
            .ok()?;
        let key_count = self.key_count();
        let end = key_count
            .checked_mul(entry_size)
            .and_then(|size| size.checked_add(FIXED_LEAF_HEADER_SIZE));
        let bytes = self.bytes.borrow();
        if end.is_none_or(|end| end > bytes.len()) {
            return None;
        }
        for index in 1..key_count {
            let offset = FIXED_LEAF_HEADER_SIZE + (index - 1) * entry_size;
            if read_i64(&bytes, offset) >= read_i64(&bytes, offset + entry_size) {
                return None;
            }
        }
        Some(FixedLeaf {
            node: self,
            entry_size,
        })
    }

    pub(super) fn write(&self, cache: &mut NodeCache, dirty: bool) -> Result<(), i32> {
        cache.mark_dirty(self.buffer_id, dirty)
    }
}

#[derive(Default)]
pub(super) struct ChainJournal {
    pub(super) created: Vec<i32>,
    pub(super) retired: Vec<i32>,
}

/// Owns all nodes and variable chains touched by one engine operation. Bm pins
/// are retained from the first get/create until the final release, so dirty
/// bytes never require a cache unload/reload cycle. Dirty bytes are flushed
/// exactly once by an explicit successful `release_all`. Aborted operations
/// discard staged bytes, preserve retired chains, and free newly created chains.
/// The journal is operation-local, not a second transaction log.
pub(crate) struct NodeCache {
    bm: Arc<Mutex<Bm>>,
    nodes: HashMap<i32, CachedNode>,
    chains: Rc<RefCell<ChainJournal>>,
    #[cfg(test)]
    fail_chain_put: Rc<Cell<bool>>,
}

impl NodeCache {
    pub(super) fn new(bm: Arc<Mutex<Bm>>) -> Self {
        NodeCache {
            bm,
            nodes: HashMap::new(),
            chains: Rc::new(RefCell::new(ChainJournal::default())),
            #[cfg(test)]
            fail_chain_put: Rc::new(Cell::new(false)),
        }
    }

    pub(super) fn chain_journal(&self) -> Rc<RefCell<ChainJournal>> {
        Rc::clone(&self.chains)
    }

    #[cfg(test)]
    pub(super) fn fail_next_chain_put(&self) {
        self.fail_chain_put.set(true);
    }

    #[cfg(test)]
    pub(super) fn chain_put_failure(&self) -> Rc<Cell<bool>> {
        Rc::clone(&self.fail_chain_put)
    }

    /// Best-effort physical cleanup. Keep the first error and continue so one
    /// damaged chain does not pin buffers or prevent cleanup of other chains.
    fn cleanup_chains(&self, ids: Vec<i32>) -> Result<(), i32> {
        let mut first_error = None;
        for id in ids {
            let result = (|| {
                let mut bm = lock(&self.bm);
                let mut chain = ChainedBuffer::open(&mut bm, id)
                    .map_err(|error| internal(&error.message().to_owned()))?;
                chain
                    .delete(&mut bm)
                    .map_err(|error| internal(&error.message().to_owned()))
            })();
            if let Err(error) = result {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub(super) fn get(&mut self, id: i32) -> Result<Node, i32> {
        if let Some(cached) = self.nodes.get(&id) {
            return Ok(Node {
                buffer_id: id,
                bytes: Rc::clone(&cached.bytes),
                original_bytes: Rc::clone(&cached.original_bytes),
                dirty: Rc::clone(&cached.dirty),
                child_ids: Rc::clone(&cached.child_ids),
            });
        }
        let node = {
            let mut bm = lock(&self.bm);
            let bytes = bm
                .get_buffer(id)
                .map_err(|error| internal(&error.message().to_owned()))?;
            // Keep one working buffer. Its original snapshot is taken lazily by
            // Node::bytes_mut before the first mutation; Bm retains the pin.
            match Node::parse(id, &bytes) {
                Ok(child_ids) => {
                    let node = Node::from_validated(id, bytes, child_ids);
                    self.nodes.insert(
                        id,
                        CachedNode {
                            bytes: Rc::clone(&node.bytes),
                            original_bytes: Rc::clone(&node.original_bytes),
                            dirty: Rc::clone(&node.dirty),
                            child_ids: Rc::clone(&node.child_ids),
                            created: false,
                            deleted: false,
                        },
                    );
                    node
                }
                Err(error) => {
                    let _ = bm.release_buffer(id, &bytes, false, false);
                    return Err(error);
                }
            }
        };
        Ok(node)
    }

    pub(super) fn create(
        &mut self,
        node_type: u8,
        previous_leaf: i32,
        next_leaf: i32,
    ) -> Result<Node, i32> {
        if node_type != 0 && node_type != 1 && node_type != 2 {
            return Err(internal("unsupported node type"));
        }
        let (id, mut original_bytes) = {
            let mut bm = lock(&self.bm);
            bm.create_buffer()
                .map_err(|error| internal(&error.message().to_owned()))?
        };
        original_bytes.fill(0);
        original_bytes[0] = node_type;
        if node_type == 1 || node_type == 2 {
            write_i32(&mut original_bytes, 5, previous_leaf);
            write_i32(&mut original_bytes, 9, next_leaf);
        }
        let node = match Node::from_bytes(id, original_bytes.clone()) {
            Ok(node) => node,
            Err(_) => {
                let mut bm = lock(&self.bm);
                let _ = bm.release_buffer(id, &original_bytes, true, true);
                return Err(internal("failed to initialize node header"));
            }
        };
        self.nodes.insert(
            id,
            CachedNode {
                bytes: Rc::clone(&node.bytes),
                original_bytes: {
                    let _ = node.original_bytes.replace(Some(original_bytes));
                    Rc::clone(&node.original_bytes)
                },
                dirty: Rc::clone(&node.dirty),
                child_ids: Rc::clone(&node.child_ids),
                created: true,
                deleted: false,
            },
        );
        node.write(self, true)?;
        Ok(node)
    }

    pub(super) fn mark_dirty(&mut self, id: i32, dirty: bool) -> Result<(), i32> {
        let cached = self
            .nodes
            .get(&id)
            .ok_or_else(|| internal("node is not owned by this cache"))?;
        cached.dirty.set(cached.dirty.get() || dirty);
        Ok(())
    }

    /// Stage deletion until the operation commits. No buffer is pinned here;
    /// BufferMgr performs the physical free and its undo/redo bookkeeping.
    pub(super) fn delete_buffer(&mut self, id: i32) -> Result<(), i32> {
        let cached = self
            .nodes
            .get_mut(&id)
            .ok_or_else(|| internal("node is not owned by this cache"))?;
        cached.deleted = true;
        cached.dirty.set(false);
        Ok(())
    }

    /// Release every staged node exactly once, using modified bytes for dirty
    /// nodes and original bytes for clean or deleted nodes. Deleted nodes are
    /// unlocked before physical deletion. Retired chains are freed only after
    /// every node has published successfully. Any failure quarantines the caller's
    /// table: a post-publication cleanup failure may leave harmless unreachable
    /// chains, while a node failure may be partial and must preserve every chain
    /// for BufferMgr recovery. The caller must not publish a new root on failure.
    pub(super) fn release_all(&mut self) -> Result<(), i32> {
        let mut first_error = None;
        let mut deleted = Vec::new();
        let journal = std::mem::take(&mut *self.chains.borrow_mut());
        for (id, cached) in self.nodes.drain() {
            let dirty = !cached.deleted && cached.dirty.get();
            let bytes = cached.bytes.borrow();
            let original = cached.original_bytes.borrow();
            let release_bytes = if dirty {
                &bytes[..]
            } else {
                original.as_deref().unwrap_or(&bytes)
            };
            let mut bm = lock(&self.bm);
            if let Err(error) = bm.release_buffer(id, release_bytes, dirty, false) {
                if first_error.is_none() {
                    first_error = Some(internal(&error.message().to_owned()));
                }
            } else if cached.deleted {
                deleted.push(id);
            }
        }
        // A dirty-release failure means publication may be partial. Do not
        // perform any irreversible physical deletion after that boundary.
        if first_error.is_none() {
            for id in deleted {
                let mut bm = lock(&self.bm);
                if let Err(error) = bm.delete_buffer(id) {
                    first_error = Some(internal(&error.message().to_owned()));
                    break;
                }
            }
        }
        if first_error.is_none() {
            if let Err(error) = self.cleanup_chains(journal.retired) {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Discard every staged mutation and release all owned buffers. Existing
    /// nodes are restored and clean-released; newly created nodes are freed as
    /// empty through BufferMgr, which retains sole ownership of physical undo/redo
    /// and of the allocation/free records. No populated node or partial linkage
    /// is published by an aborted operation.
    pub(super) fn abort(&mut self) -> Result<(), i32> {
        let mut first_error = None;
        let journal = std::mem::take(&mut *self.chains.borrow_mut());
        for (id, cached) in self.nodes.drain() {
            // Existing deleted nodes still have their old bytes on disk: release
            // the retained pin cleanly and defer the physical free. New buffers
            // must instead be freed empty, including newly created deleted nodes.
            let original = cached.original_bytes.borrow();
            let bytes = cached.bytes.borrow();
            let release_bytes = original.as_deref().unwrap_or(&bytes);
            let mut bm = lock(&self.bm);
            if let Err(error) = bm.release_buffer(id, release_bytes, cached.created, cached.created)
            {
                if first_error.is_none() {
                    first_error = Some(internal(&error.message().to_owned()));
                }
            }
        }
        // Retired chains still belong to the original nodes and are untouched.
        // Cleanup errors must not replace the operation error at the caller.
        if let Err(error) = self.cleanup_chains(journal.created) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for NodeCache {
    fn drop(&mut self) {
        // Never commit implicitly on early return or panic. Successful callers
        // explicitly call `release_all` before publishing their result.
        let _ = self.abort();
    }
}
