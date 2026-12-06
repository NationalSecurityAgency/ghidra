//! Java-compatible node envelopes and operation-scoped buffer pin ownership.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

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

/// Node bytes are either a private working buffer or a borrowed image from the
/// shared store. The borrowed form makes the read path copy-free; the first
/// mutation promotes it to a private buffer exactly once (copy-on-write).
pub(super) enum NodeBytes {
    Owned(Vec<u8>),
    Shared(Arc<Vec<u8>>),
}

impl NodeBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            NodeBytes::Owned(bytes) => bytes.as_slice(),
            NodeBytes::Shared(image) => image.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            NodeBytes::Owned(bytes) => bytes.as_mut_slice(),
            // `bytes_mut` promotes a shared image before lending out a slice.
            NodeBytes::Shared(_) => unreachable!("shared node bytes were not promoted"),
        }
    }
}

impl std::ops::Deref for NodeBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

struct CachedNode {
    cell: Rc<RefCell<NodeCell>>,
    created: bool,
    deleted: bool,
    /// Whether this operation holds a BufferMgr pin for the id. Image-backed
    /// nodes taken from the store are unpinned until a write needs the pin.
    pinned: bool,
}

/// Bytes, abort snapshot and dirty flag of one buffer id, shared by every handle
/// the operation hands out. One `Rc` per node instead of three.
struct NodeCell {
    bytes: NodeBytes,
    original: Option<NodeBytes>,
    dirty: bool,
}

/// One recorded mutation, expressed so that replaying it backwards restores the
/// exact pre-mutation bytes. `kind` 0 saves the old bytes of `[a, a+b)`; kind 1
/// records `copy_within(a..b, c)` and saves the destination bytes that the copy
/// overwrites but does not restore (the saved span is implicit: `|c-a|` bytes
/// at `b` when `c > a`, at `c` otherwise).
struct UndoOp {
    id: i32,
    kind: u8,
    a: u32,
    b: u32,
    c: u32,
    at: u32,
}

/// Operation-scoped undo log shared by every node of one write. Writes record
/// only the bytes they actually overwrite, so an abort can rebuild the original
/// page without a 16 KiB snapshot; a whole page is never copied on the common
/// in-place update/insert path.
#[derive(Default)]
pub(super) struct UndoLog {
    arena: Vec<u8>,
    ops: Vec<UndoOp>,
}

const fn aux_capacity(arena: usize) -> usize {
    if arena == 0 {
        0
    } else {
        32
    }
}

impl UndoLog {
    /// Clear the records but keep the arena/ops capacity for the next operation.
    fn reset(&mut self) {
        self.arena.clear();
        self.ops.clear();
    }
    /// Reserve the arena up front: growing it record by record reallocated it
    /// ~10 times per put (8→16→…→512 B), which cost more than the bytes copied.
    fn with_capacity(arena: usize) -> Self {
        UndoLog {
            arena: Vec::with_capacity(arena),
            ops: Vec::with_capacity(aux_capacity(arena)),
        }
    }

    fn record_bytes(&mut self, id: i32, offset: usize, old: &[u8]) {
        let at = self.arena.len() as u32;
        self.arena.extend_from_slice(old);
        self.ops.push(UndoOp {
            id,
            kind: 0,
            a: offset as u32,
            b: old.len() as u32,
            c: 0,
            at,
        });
    }

    fn record_shift(&mut self, id: i32, start: usize, end: usize, dest: usize, old: &[u8]) {
        let at = self.arena.len() as u32;
        self.arena.extend_from_slice(old);
        self.ops.push(UndoOp {
            id,
            kind: 1,
            a: start as u32,
            b: end as u32,
            c: dest as u32,
            at,
        });
    }

    pub(super) fn has_ops(&self, id: i32) -> bool {
        self.ops.iter().any(|op| op.id == id)
    }

    /// Replay this node's records backwards over `bytes` (the mutated page),
    /// restoring the bytes the node had before the operation.
    pub(super) fn restore(&self, id: i32, bytes: &mut [u8]) {
        for op in self.ops.iter().rev() {
            if op.id != id {
                continue;
            }
            let (a, b, c, at) = (
                op.a as usize,
                op.b as usize,
                op.c as usize,
                op.at as usize,
            );
            match op.kind {
                0 => {
                    let len = b;
                    bytes[a..a + len].copy_from_slice(&self.arena[at..at + len]);
                }
                _ => {
                    let len = b - a;
                    bytes.copy_within(c..c + len, a);
                    let (saved_start, saved_len) = if c > a {
                        (b, c - a)
                    } else {
                        (c, a - c)
                    };
                    bytes[saved_start..saved_start + saved_len]
                        .copy_from_slice(&self.arena[at..at + saved_len]);
                }
            }
        }
    }
}

/// A validated node whose bytes remain owned by its operation-scoped cache.
/// Repeated gets share the bytes; `write` only marks them dirty until the final
/// release, so Bm never sees duplicate dirty releases for one buffer id.
pub(crate) struct Node {
    buffer_id: i32,
    cell: Rc<RefCell<NodeCell>>,
    /// Undo records for this operation. `None` for reads, tests and nodes
    /// created by this operation (an abort frees those instead of restoring).
    undo: Option<Rc<RefCell<UndoLog>>>,
}

impl Node {
    #[cfg(test)]
    pub(super) fn read(bytes: Vec<u8>) -> Result<Self, i32> {
        Self::from_bytes(-1, bytes)
    }

    pub(super) fn from_bytes(buffer_id: i32, bytes: Vec<u8>) -> Result<Self, i32> {
        Self::parse(buffer_id, &bytes)?;
        Ok(Self::from_validated(buffer_id, bytes))
    }

    /// A node that borrows a validated store image without copying it. Reads run
    /// directly on the image; the first mutation promotes it to a private
    /// buffer (see [`Node::bytes_mut`]).
    fn from_shared(buffer_id: i32, image: Arc<Vec<u8>>) -> Self {
        Self::from_storage(buffer_id, NodeBytes::Shared(image))
    }

    fn from_validated(buffer_id: i32, bytes: Vec<u8>) -> Self {
        Self::from_storage(buffer_id, NodeBytes::Owned(bytes))
    }

    fn from_storage(buffer_id: i32, bytes: NodeBytes) -> Self {
        Node {
            buffer_id,
            cell: Rc::new(RefCell::new(NodeCell {
                bytes,
                original: None,
                dirty: false,
            })),
            undo: None,
        }
    }

    /// Shared read view of the working bytes.
    pub(super) fn bytes(&self) -> std::cell::Ref<'_, NodeBytes> {
        std::cell::Ref::map(self.cell.borrow(), |cell| &cell.bytes)
    }

    /// Exclusive view used by the write primitives.
    pub(super) fn bytes_mut_raw(&self) -> std::cell::RefMut<'_, NodeBytes> {
        std::cell::RefMut::map(self.cell.borrow_mut(), |cell| &mut cell.bytes)
    }

    fn mark_dirty(&self) {
        self.cell.borrow_mut().dirty = true;
    }

    /// Share the operation's undo log with this node. Created nodes stay
    /// unattached: an abort frees them empty, so they need no restore records.
    pub(super) fn with_undo(mut self, undo: Rc<RefCell<UndoLog>>) -> Self {
        self.undo = Some(undo);
        self
    }

    /// Validate before taking ownership so a caller can clean-release the
    /// original Bm buffer on a parse error without making another working copy.
    /// Structural sizes and the type are checked here; separator/key order and
    /// child ids are validated by `stats::check_tree` instead of on every read.
    pub(super) fn parse(_buffer_id: i32, bytes: &[u8]) -> Result<(), i32> {
        if bytes.len() < NODE_HEADER_SIZE {
            return Err(internal("truncated node header"));
        }
        let key_count = read_i32(&bytes, 1);
        if key_count < 0 {
            return Err(internal("negative node key count"));
        }
        let key_count = key_count as usize;
        match bytes[0] {
            0 => {
                let count = key_count
                    .checked_mul(INTERIOR_ENTRY_SIZE)
                    .ok_or_else(|| internal("node key count overflow"))?;
                if count > bytes.len() - NODE_HEADER_SIZE {
                    return Err(internal("interior entries exceed buffer"));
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
        }
        Ok(())
    }

    pub(super) fn key_count(&self) -> usize {
        read_i32(&self.bytes(), 1) as usize
    }

    pub(super) fn set_key_count(&self, count: usize) {
        let count = i32::try_from(count).expect("node key count exceeds i32");
        self.write_bytes(1, &count.to_be_bytes());
    }

    pub(super) fn buffer_id(&self) -> i32 {
        self.buffer_id
    }

    pub(super) fn buffer(&self) -> std::cell::Ref<'_, [u8]> {
        std::cell::Ref::map(self.bytes(), |bytes| bytes.as_slice())
    }

    /// The shared image this node borrows, when it has one. A view can only be
    /// handed out for an image-backed node: cloning the `Arc` keeps the bytes
    /// alive after the operation ends, while a privately owned working buffer
    /// cannot be lent past the call that produced it.
    pub(super) fn shared_bytes(&self) -> Option<Arc<Vec<u8>>> {
        match &*self.bytes() {
            NodeBytes::Shared(image) => Some(Arc::clone(image)),
            NodeBytes::Owned(_) => None,
        }
    }

    /// Overwrite `[offset, offset+data.len())` and record the bytes it replaces
    /// in the operation undo log (no record for a node created by this
    /// operation, whose abort frees it instead of restoring it).
    pub(super) fn write_bytes(&self, offset: usize, data: &[u8]) {
        self.promote_to_owned();
        let mut bytes = self.bytes_mut_raw();
        if let Some(undo) = &self.undo {
            let old = &bytes.as_slice()[offset..offset + data.len()];
            undo.borrow_mut().record_bytes(self.buffer_id, offset, old);
        }
        bytes.as_mut_slice()[offset..offset + data.len()].copy_from_slice(data);
    }

    /// Record the old bytes of `[offset, offset+len)` once. Later
    /// [`Node::write_bytes_unlogged`] calls inside that span need no records of
    /// their own; use this for a batch of small writes (e.g. the per-entry
    /// record-offset fixups of a variable leaf) so the undo log stays at one
    /// record per batch instead of one per field.
    pub(super) fn save_range(&self, offset: usize, len: usize) {
        if let Some(undo) = &self.undo {
            let bytes = self.bytes();
            undo.borrow_mut()
                .record_bytes(self.buffer_id, offset, &bytes.as_slice()[offset..offset + len]);
        }
    }

    /// Write without recording. Only for bytes already covered by
    /// [`Node::save_range`].
    pub(super) fn write_bytes_unlogged(&self, offset: usize, data: &[u8]) {
        self.promote_to_owned();
        let mut bytes = self.bytes_mut_raw();
        bytes.as_mut_slice()[offset..offset + data.len()].copy_from_slice(data);
    }

    /// `copy_within(start..end, dest)` plus an undo record for exactly the bytes
    /// the move overwrites outside the moved span.
    pub(super) fn shift_bytes(&self, start: usize, end: usize, dest: usize) {
        if start == dest || start >= end {
            return;
        }
        self.promote_to_owned();
        let mut bytes = self.bytes_mut_raw();
        if let Some(undo) = &self.undo {
            let old = if dest > start {
                &bytes.as_slice()[end..dest + (end - start)]
            } else {
                &bytes.as_slice()[dest..start]
            };
            undo.borrow_mut()
                .record_shift(self.buffer_id, start, end, dest, old);
        }
        bytes.as_mut_slice().copy_within(start..end, dest);
    }

    /// Snapshot the pre-mutation bytes exactly once, before any mutable borrow.
    /// Kept for tests and for a caller that hands out an arbitrary mutable slice;
    /// production writes record ranges in the operation [`UndoLog`] instead.
    #[cfg(test)]
    pub(super) fn bytes_mut(&self) -> std::cell::RefMut<'_, [u8]> {
        self.snapshot_original_once();
        self.promote_to_owned();
        std::cell::RefMut::map(self.bytes_mut_raw(), |bytes| bytes.as_mut_slice())
    }

    #[cfg(test)]
    fn snapshot_original_once(&self) {
        let mut cell = self.cell.borrow_mut();
        if cell.original.is_some() {
            return;
        }
        cell.original = Some(match &cell.bytes {
            NodeBytes::Owned(bytes) => NodeBytes::Owned(bytes.clone()),
            NodeBytes::Shared(image) => NodeBytes::Shared(Arc::clone(image)),
        });
    }

    /// Copy-on-write: the image becomes a private working buffer once, and every
    /// later mutation in this operation reuses it.
    fn promote_to_owned(&self) {
        let mut bytes = self.bytes_mut_raw();
        if let NodeBytes::Shared(image) = &*bytes {
            let copy = image.as_ref().clone();
            *bytes = NodeBytes::Owned(copy);
        }
    }

    #[cfg(test)]
    pub(super) fn shares_cell(&self, other: &Node) -> bool {
        Rc::ptr_eq(&self.cell, &other.cell)
    }

    #[cfg(test)]
    pub(super) fn buffer_mut(&mut self) -> std::cell::RefMut<'_, [u8]> {
        self.bytes_mut()
    }

    #[cfg(test)]
    pub(super) fn has_original_snapshot(&self) -> bool {
        self.cell.borrow().original.is_some()
    }

    /// Whether the node still reads directly from `image`, i.e. is copy-free.
    #[cfg(test)]
    pub(super) fn borrows_image(&self, image: &Arc<Vec<u8>>) -> bool {
        matches!(&*self.bytes(), NodeBytes::Shared(shared) if Arc::ptr_eq(shared, image))
    }

    /// Whether the node already holds a private working buffer.
    #[cfg(test)]
    pub(super) fn owns_bytes(&self) -> bool {
        matches!(&*self.bytes(), NodeBytes::Owned(_))
    }

    #[cfg(test)]
    pub(super) fn original_snapshot(&self) -> std::cell::Ref<'_, NodeBytes> {
        std::cell::Ref::map(self.cell.borrow(), |cell| {
            cell.original.as_ref().expect("original snapshot")
        })
    }

    pub(super) fn as_interior(&self) -> Option<Interior<'_>> {
        (self.bytes()[0] == 0).then_some(Interior { node: self })
    }

    pub(super) fn as_var_leaf(&self, cache: &OpJournal) -> Option<VarLeaf<'_>> {
        let is_variable = self.bytes()[0] == 1;
        is_variable.then(|| VarLeaf::new(self, cache))
    }

    pub(super) fn as_fixed_leaf(&self, record_length: usize) -> Option<FixedLeaf<'_>> {
        if self.bytes()[0] != 2 {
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
        let bytes = self.bytes();
        if end.is_none_or(|end| end > bytes.len()) {
            return None;
        }
        // Key order is not rescanned here: every read-path opening would repeat
        // an O(keyCount) scan. `stats::check_tree` remains the order validator.
        Some(FixedLeaf {
            node: self,
            entry_size,
        })
    }

    pub(super) fn write(&self, cache: &mut OpJournal, dirty: bool) -> Result<(), i32> {
        cache.mark_dirty(self.buffer_id, dirty)
    }
}

#[derive(Default)]
pub(super) struct ChainJournal {
    pub(super) created: Vec<i32>,
    pub(super) retired: Vec<i32>,
}

/// Default image budget, in pages: 1024 pages of one buffer each.
const DEFAULT_IMAGE_PAGES: usize = 1024;

/// Validate images by per-page version instead of the store-wide `mod_count`
/// generation, so a write to an unrelated table's page no longer empties this
/// table's store. Enabled by default; `GN_TREE_SCOPED_CACHE=0|off|false`
/// selects the historical whole-store invalidation as a rollback switch.
pub(crate) fn tree_scoped_cache_enabled() -> bool {
    static ENABLED: LazyLock<bool> = LazyLock::new(|| match std::env::var("GN_TREE_SCOPED_CACHE") {
        Ok(value) => !matches!(value.trim(), "0" | "off" | "false"),
        Err(_) => true,
    });
    *ENABLED
}

struct StoreEntry {
    image: Arc<Vec<u8>>,
    /// Second-chance bit, set by every hit and cleared when the eviction hand
    /// passes over the entry. Keeps recency out of the hit path: a hit touches
    /// only this flag, never the eviction order.
    referenced: bool,
    /// Insertion serial, matched against the FIFO slot so a stale slot for a
    /// re-inserted id cannot evict the newer image.
    serial: u64,
    /// `Bm::page_version` of the page this image was taken from. `None` means
    /// the entry was inserted without a version (manual/test insertion) and is
    /// always served.
    page_version: Option<u64>,
}

/// Long-lived, read-only node images keyed by buffer id.
///
/// The store holds no BufferMgr pin and no `Rc`/`RefCell`, so it stays `Send`
/// and outlives every operation. Coherence is tracked by `generation`, the
/// `Bm::mod_count` at which the images were last validated: an operation that
/// begins at a different count, or that ends with an unaccounted-for change,
/// drops every image rather than serving a stale page. Eviction is
/// second-chance (clock) under a byte budget, so a hit costs one flag write; an
/// image that is still referenced by a live node stays alive through its `Arc`
/// even after it leaves the map.
pub(crate) struct NodeImageStore {
    generation: u64,
    budget_bytes: usize,
    used_bytes: usize,
    clock: u64,
    images: HashMap<i32, StoreEntry>,
    /// Insertion order `(id, serial)`; the eviction hand walks from the front.
    fifo: VecDeque<(i32, u64)>,
}

impl NodeImageStore {
    pub(crate) fn new() -> Self {
        Self::with_budget(DEFAULT_IMAGE_PAGES * 4096)
    }

    /// Store sized for a real table: the page budget times one buffer.
    pub(crate) fn for_manager(buffer_size: i32) -> Self {
        let buffer_size = usize::try_from(buffer_size).unwrap_or(4096).max(1);
        Self::with_pages(DEFAULT_IMAGE_PAGES, buffer_size)
    }

    /// Budget is expressed in bytes; `pages` comes from the buffer size so the
    /// default 1024-image budget holds regardless of the page size.
    pub(crate) fn with_pages(pages: usize, buffer_size: usize) -> Self {
        let pages = pages.max(1);
        Self::with_budget(pages * buffer_size.max(1))
    }

    pub(crate) fn with_budget(budget_bytes: usize) -> Self {
        NodeImageStore {
            generation: 0,
            budget_bytes,
            used_bytes: 0,
            clock: 0,
            images: HashMap::new(),
            fifo: VecDeque::new(),
        }
    }

    /// Number of cached images.
    pub(crate) fn len(&self) -> usize {
        self.images.len()
    }

    /// Coherence generation: the `Bm::mod_count` the images were validated at.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.images.is_empty()
    }

    /// Start an operation at `mod_count`. A generation mismatch means some
    /// writer this store cannot see moved the file, so no image survives: a
    /// direct BufferMgr write to one of this table's pages bumps `mod_count`
    /// without changing the root, and the end-of-operation check cannot see it.
    /// @return true when images were dropped
    pub(crate) fn begin(&mut self, mod_count: u64) -> bool {
        if self.generation != mod_count {
            self.clear();
            return true;
        }
        false
    }

    /// Finish a write operation. `own_delta` is the `mod_count` growth this
    /// operation observed around its own releases; anything else is a foreign
    /// write, and the whole store is dropped without adopting the new value.
    /// @return true when images were dropped
    pub(crate) fn finish_write(
        &mut self,
        m0: i64,
        m_end: i64,
        own_delta: i64,
        touched: &[i32],
    ) -> bool {
        if m_end - m0 != own_delta {
            self.clear();
            return true;
        }
        for id in touched {
            self.remove(*id);
        }
        self.generation = m_end as u64;
        false
    }

    /// Finish a read operation; a read never changes `mod_count` on its own, so
    /// any growth is a foreign write and clears the store.
    /// @return true when images were dropped
    pub(crate) fn finish_read(&mut self, m0: i64, m_end: i64, own_delta: i64) -> bool {
        if m_end - m0 != own_delta {
            self.clear();
            return true;
        }
        self.generation = m_end as u64;
        false
    }

    /// Look an image up and mark it most recently used. Version-tagged entries
    /// are served without a version check; use [`NodeImageStore::get_versioned`]
    /// when the caller knows the page's current version.
    pub(crate) fn get(&mut self, id: i32) -> Option<Arc<Vec<u8>>> {
        self.lookup(id, None)
    }

    /// Look an image up only when its recorded page version still matches
    /// `current`. A stale entry is dropped instead of served, so an invisible
    /// writer self-heals on the page it actually touched while unrelated pages
    /// keep their images.
    pub(crate) fn get_versioned(
        &mut self,
        id: i32,
        current: Option<u64>,
    ) -> Option<Arc<Vec<u8>>> {
        self.lookup(id, Some(current))
    }

    fn lookup(&mut self, id: i32, current: Option<Option<u64>>) -> Option<Arc<Vec<u8>>> {
        // One map access serves both the version check and the recency touch:
        // a hit only sets the second-chance bit, no order structure is touched.
        let mut stale = false;
        let fresh = {
            let entry = self.images.get_mut(&id)?;
            if current.is_some_and(|current| {
                entry.page_version.is_some() && entry.page_version != current
            }) {
                stale = true;
                None
            } else {
                entry.referenced = true;
                Some(Arc::clone(&entry.image))
            }
        };
        if stale {
            self.remove(id);
            return None;
        }
        fresh
    }

    /// Insert or replace an image without a page version (always served).
    pub(crate) fn insert(&mut self, id: i32, image: Arc<Vec<u8>>) {
        self.insert_entry(id, image, None);
    }

    /// Insert or replace an image tagged with the page version it was read at.
    pub(crate) fn insert_versioned(&mut self, id: i32, image: Arc<Vec<u8>>, version: u64) {
        self.insert_entry(id, image, Some(version));
    }

    /// Insert or replace an image, evicting least recently used ones until the
    /// byte budget holds again. References already handed out keep their image
    /// alive through the `Arc`.
    fn insert_entry(&mut self, id: i32, image: Arc<Vec<u8>>, page_version: Option<u64>) {
        self.remove(id);
        self.clock += 1;
        let serial = self.clock;
        self.used_bytes += image.len();
        self.fifo.push_back((id, serial));
        self.images.insert(
            id,
            StoreEntry {
                image,
                referenced: false,
                serial,
                page_version,
            },
        );
        while self.used_bytes > self.budget_bytes {
            if !self.evict_one() {
                break;
            }
        }
    }

    /// Evict one image under the second-chance hand. Stale FIFO slots (the id
    /// was removed or re-inserted since) are skipped. A full pass over
    /// referenced entries clears every bit, so the next slot is evictable.
    fn evict_one(&mut self) -> bool {
        while let Some((id, serial)) = self.fifo.pop_front() {
            let Some(entry) = self.images.get_mut(&id) else {
                continue;
            };
            if entry.serial != serial {
                continue;
            }
            if entry.referenced {
                entry.referenced = false;
                self.fifo.push_back((id, serial));
                continue;
            }
            let length = entry.image.len();
            self.images.remove(&id);
            self.used_bytes = self.used_bytes.saturating_sub(length);
            return true;
        }
        false
    }

    /// Drop the images of exactly these ids (a committed write's touched pages).
    pub(crate) fn evict(&mut self, ids: &[i32]) {
        for id in ids {
            self.remove(*id);
        }
    }

    /// Precise eviction of one id (used when its buffer is deleted). Its FIFO
    /// slot is left behind and skipped when the hand reaches it.
    pub(crate) fn remove(&mut self, id: i32) -> bool {
        match self.images.remove(&id) {
            Some(entry) => {
                self.used_bytes = self.used_bytes.saturating_sub(entry.image.len());
                true
            }
            None => false,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.images.clear();
        self.fifo.clear();
        self.used_bytes = 0;
    }
}

/// Owns all nodes and variable chains touched by one engine operation. Bm pins
/// are retained from the first get/create until the final release, so dirty
/// bytes never require a cache unload/reload cycle. Dirty bytes are flushed
/// exactly once by an explicit successful `release_all`. Aborted operations
/// discard staged bytes, preserve retired chains, and free newly created chains.
/// The journal is operation-local, not a second transaction log.
///
/// With a store attached, a node that is already imaged is taken without a
/// BufferMgr get: a read-only operation keeps it unpinned for its whole life, a
/// write operation re-takes the pin only if the node is actually published
/// (see [`OpJournal::release_all`]).
pub(crate) struct OpJournal {
    bm: Arc<Mutex<Bm>>,
    store: Option<Arc<Mutex<NodeImageStore>>>,
    read_only: bool,
    /// P6: image entries carry the page version they were read at, and a hit
    /// requires it to still match `Bm::page_version`. Off keeps the historical
    /// whole-store generation check.
    page_versions: bool,
    nodes: HashMap<i32, CachedNode>,
    /// Ids handed out by this operation, in first-touch order.
    touched: Vec<i32>,
    /// `Bm::mod_count` growth attributable to this operation's own releases.
    /// Shared with the variable-leaf chain writer, which also dirties buffers.
    mod_delta: Rc<Cell<i64>>,
    chains: Rc<RefCell<ChainJournal>>,
    /// Clean internal pages released by this write, kept as zero-copy images so
    /// the next put can descend without re-taking their pins.
    clean_internal_images: Vec<(i32, Arc<Vec<u8>>)>,
    /// Byte-precise undo records for this operation; see [`UndoLog`].
    undo: Rc<RefCell<UndoLog>>,
    #[cfg(test)]
    fail_chain_put: Rc<Cell<bool>>,
}

impl OpJournal {
    pub(super) fn new(bm: Arc<Mutex<Bm>>) -> Self {
        Self::build(bm, None, false)
    }

    pub(super) fn with_store(
        bm: Arc<Mutex<Bm>>,
        store: Arc<Mutex<NodeImageStore>>,
        read_only: bool,
    ) -> Self {
        Self::build(bm, Some(store), read_only)
    }

    fn build(
        bm: Arc<Mutex<Bm>>,
        store: Option<Arc<Mutex<NodeImageStore>>>,
        read_only: bool,
    ) -> Self {
        OpJournal {
            bm,
            store,
            read_only,
            page_versions: false,
            nodes: HashMap::new(),
            touched: Vec::new(),
            mod_delta: Rc::new(Cell::new(0)),
            chains: Rc::new(RefCell::new(ChainJournal::default())),
            clean_internal_images: Vec::new(),
            undo: Rc::new(RefCell::new(if read_only {
                UndoLog::default()
            } else {
                UndoLog::with_capacity(4096)
            })),
            #[cfg(test)]
            fail_chain_put: Rc::new(Cell::new(false)),
        }
    }

    /// P6: validate store hits by page version instead of the store-wide
    /// `mod_count` generation, so a write to another table's page leaves this
    /// table's images alive.
    pub(super) fn enable_page_versions(&mut self) {
        self.page_versions = true;
    }

    /// Re-arm a pooled journal for the next operation. Every allocation it grew
    /// last time (node map, touched list, undo arena) is kept and cleared, so a
    /// put no longer pays a fresh map + 4 KiB arena + two Vecs.
    pub(super) fn reset(
        &mut self,
        bm: Arc<Mutex<Bm>>,
        store: Option<Arc<Mutex<NodeImageStore>>>,
        read_only: bool,
    ) {
        self.bm = bm;
        self.store = store;
        self.read_only = read_only;
        self.page_versions = false;
        self.nodes.clear();
        self.touched.clear();
        self.clean_internal_images.clear();
        self.mod_delta.set(0);
        match Rc::get_mut(&mut self.chains) {
            Some(chains) => *chains.borrow_mut() = ChainJournal::default(),
            None => self.chains = Rc::new(RefCell::new(ChainJournal::default())),
        }
        match Rc::get_mut(&mut self.undo) {
            Some(undo) => undo.borrow_mut().reset(),
            None => {
                self.undo = Rc::new(RefCell::new(if read_only {
                    UndoLog::default()
                } else {
                    UndoLog::with_capacity(4096)
                }))
            }
        }
        #[cfg(test)]
        self.fail_chain_put.set(false);
    }

    /// Ids touched by this operation; a committed write evicts their images.
    pub(super) fn touched(&self) -> &[i32] {
        &self.touched
    }

    /// Clean internal pages released by this write, as images to re-insert after
    /// the operation's own eviction. Empty for reads and for pages that were
    /// dirtied in this operation.
    pub(super) fn take_clean_internal_images(&mut self) -> Vec<(i32, Arc<Vec<u8>>)> {
        std::mem::take(&mut self.clean_internal_images)
    }

    /// `Bm::mod_count` growth attributable to this operation's own releases.
    pub(super) fn mod_delta(&self) -> i64 {
        self.mod_delta.get()
    }

    /// The shared counter, so other writers in this operation (variable-record
    /// chains) can report their own `mod_count` growth.
    pub(super) fn mod_delta_cell(&self) -> Rc<Cell<i64>> {
        Rc::clone(&self.mod_delta)
    }

    /// Run `body` against `Bm` and account for any `mod_count` it produces, so
    /// the caller can tell its own writes apart from a foreign writer's.
    fn with_bm<R>(&mut self, body: impl FnOnce(&mut Bm) -> R) -> R {
        let mut bm = lock(&self.bm);
        let before = bm.mod_count();
        let output = body(&mut bm);
        self.mod_delta
            .set(self.mod_delta.get() + bm.mod_count() - before);
        output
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
    fn cleanup_chains(&mut self, ids: Vec<i32>) -> Result<(), i32> {
        let mut first_error = None;
        for id in ids {
            let result = self.with_bm(|bm| {
                let mut chain = ChainedBuffer::open(bm, id)
                    .map_err(|error| internal(&error.message().to_owned()))?;
                chain
                    .delete(bm)
                    .map_err(|error| internal(&error.message().to_owned()))
            });
            if let Err(error) = result {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn remember(&mut self, id: i32, node: &Node, created: bool, pinned: bool) {
        self.touched.push(id);
        self.nodes.insert(
            id,
            CachedNode {
                cell: Rc::clone(&node.cell),
                created,
                deleted: false,
                pinned,
            },
        );
    }

    pub(super) fn get(&mut self, id: i32) -> Result<Node, i32> {
        // A read-only operation never mutates a node, so its per-operation map
        // adds nothing: the image store is the cache and the same id is visited
        // once per descent. Skipping the map also skips its allocation.
        if !self.read_only {
            if let Some(cached) = self.nodes.get(&id) {
                let undo = (!cached.created).then(|| Rc::clone(&self.undo));
                return Ok(Node {
                    buffer_id: id,
                    cell: Rc::clone(&cached.cell),
                    undo,
                });
            }
        }

        // A validated image skips BufferMgr and the structural parse entirely.
        // Only reads use it: serving a write from a shared image would force a
        // 16 KiB copy-on-write promotion of the whole page, while a BufferMgr
        // get/release of the same (hot) page costs ~0.07 µs and needs no copy.
        if self.read_only {
            if let Some(store) = &self.store {
                let image = if self.page_versions {
                    // Scoped mode: the image is valid only while the page still
                    // carries the version it was read at. A write to any other
                    // page id leaves this entry alone.
                    let version = lock(&self.bm).page_version(id);
                    lock(store).get_versioned(id, version)
                } else {
                    lock(store).get(id)
                };
                if let Some(image) = image {
                    let node = Node::from_shared(id, image);
                    // Only the touched list is observable: pinning (optional)
                    // and write eviction (not a read). No node-map entry.
                    self.touched.push(id);
                    return Ok(node);
                }
            }
        }

        let page_versions = self.page_versions && self.read_only;
        let (bytes, page_version) = self.with_bm(|bm| {
            let bytes = bm
                .get_buffer(id)
                .map_err(|error| internal(&error.message().to_owned()))?;
            let version = page_versions.then(|| bm.page_version(id)).flatten();
            Ok::<(Vec<u8>, Option<u64>), i32>((bytes, version))
        })?;
        let parsed = Node::parse(id, &bytes);
        if let Err(error) = parsed {
            self.with_bm(|bm| {
                let _ = bm.release_buffer(id, &bytes, false, false);
            });
            return Err(error);
        }

        // Read-only operations hand the pin straight back after caching the
        // image and then read through that same image, so no page is copied.
        // Write operations keep the pin for a single get/dirty-release pair;
        // clean internal pages are turned back into images on release (see
        // `release_all`), dirty ones are evicted at commit.
        let store = self.store.clone();
        let read_only = self.read_only;
        let node = if read_only {
            if let Some(store) = &store {
                let image = Arc::new(bytes);
                self.with_bm(|bm| {
                    bm.release_buffer(id, image.as_slice(), false, false)
                        .map_err(|error| internal(&error.message().to_owned()))
                })?;
                match page_version {
                    Some(version) => {
                        lock(store).insert_versioned(id, Arc::clone(&image), version);
                    }
                    None => {
                        lock(store).insert(id, Arc::clone(&image));
                    }
                }
                Node::from_shared(id, image)
            } else {
                Node::from_validated(id, bytes)
            }
        } else {
            Node::from_validated(id, bytes).with_undo(Rc::clone(&self.undo))
        };
        let pinned = !(read_only && store.is_some());
        if read_only && store.is_some() {
            self.touched.push(id);
        } else {
            self.remember(id, &node, false, pinned);
        }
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
        let (id, mut original_bytes) = self.with_bm(|bm| {
            bm.create_buffer()
                .map_err(|error| internal(&error.message().to_owned()))
        })?;
        original_bytes.fill(0);
        original_bytes[0] = node_type;
        if node_type == 1 || node_type == 2 {
            write_i32(&mut original_bytes, 5, previous_leaf);
            write_i32(&mut original_bytes, 9, next_leaf);
        }
        let mut node = match Node::from_bytes(id, original_bytes.clone()) {
            Ok(node) => node,
            Err(_) => {
                self.with_bm(|bm| {
                    let _ = bm.release_buffer(id, &original_bytes, true, true);
                });
                return Err(internal("failed to initialize node header"));
            }
        };
        self.touched.push(id);
        if let Some(cell) = Rc::get_mut(&mut node.cell) {
            cell.get_mut().original = Some(NodeBytes::Owned(original_bytes));
        }
        self.nodes.insert(
            id,
            CachedNode {
                cell: Rc::clone(&node.cell),
                created: true,
                deleted: false,
                pinned: true,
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
        cached.cell.borrow_mut().dirty |= dirty;
        Ok(())
    }

    /// Stage deletion until the operation commits. No buffer is pinned here;
    /// BufferMgr performs the physical free and its undo/redo bookkeeping. The
    /// id's image is evicted immediately: `start_checkpoint`/`delete_buffer`
    /// never bump `mod_count`, so no later coherence check would catch it.
    pub(super) fn delete_buffer(&mut self, id: i32) -> Result<(), i32> {
        if let Some(store) = &self.store {
            lock(store).remove(id);
        }
        let cached = self
            .nodes
            .get_mut(&id)
            .ok_or_else(|| internal("node is not owned by this cache"))?;
        cached.deleted = true;
        cached.cell.borrow_mut().dirty = false;
        Ok(())
    }

    /// Release every staged node exactly once, using modified bytes for dirty
    /// nodes and original bytes for clean or deleted nodes. Deleted nodes are
    /// unlocked before physical deletion. Retired chains are freed only after
    /// every node has published successfully. Any failure quarantines the caller's
    /// table: a post-publication cleanup failure may leave harmless unreachable
    /// chains, while a node failure may be partial and must preserve every chain
    /// for BufferMgr recovery. The caller must not publish a new root on failure.
    ///
    /// Returns the image ids this commit invalidates: everything it touched
    /// except clean internal pages, whose images stay coherent (their page
    /// version did not move) and are re-used by the next operation.
    pub(super) fn release_all(&mut self) -> Result<Vec<i32>, i32> {
        let mut first_error = None;
        let mut deleted = Vec::new();
        let mut evict = Vec::new();
        let journal = std::mem::take(&mut *self.chains.borrow_mut());
        // Drain instead of take: the map keeps its allocation for the next
        // operation, which is re-armed by `reset`.
        let mut nodes = std::mem::take(&mut self.nodes);
        // Hoisted so the BufferMgr guard below does not conflict with `&mut self`.
        let mut clean_images = std::mem::take(&mut self.clean_internal_images);
        // One BufferMgr lock for the whole release loop instead of one per node.
        let mut bm = lock(&self.bm);
        let mod_before = bm.mod_count();
        for (id, cached) in nodes.drain() {
            let dirty = !cached.deleted && cached.cell.borrow().dirty;
            let deleted_node = cached.deleted;
            if !cached.pinned {
                if deleted_node {
                    // No pin to hand back; the physical free below re-takes it.
                    deleted.push(id);
                    evict.push(id);
                    continue;
                }
                if !dirty {
                    // Image-backed and never published: nothing to write back.
                    // A clean internal page's image is still valid, so the commit
                    // keeps it instead of evicting what it just read.
                    let is_internal = cached.cell.borrow().bytes.as_slice().first() == Some(&0);
                    if !is_internal {
                        evict.push(id);
                    }
                    continue;
                }
                // The image-backed node skipped BufferMgr on the way in. Re-take
                // the pin so this stays a get/dirty-release pair; the plane is
                // only lifted out of the cache and pooled, no bytes are read.
                let acquired = match bm.get_buffer(id) {
                    Ok(plane) => {
                        bm.pool_plane(plane);
                        Ok(())
                    }
                    Err(error) => Err(internal(&error.message().to_owned())),
                };
                if let Err(error) = acquired {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    evict.push(id);
                    continue;
                }
            }
            let node_type = cached
                .cell
                .borrow()
                .bytes
                .as_slice()
                .first()
                .copied()
                .unwrap_or(0);
            let mut restored: Option<Vec<u8>> = None;
            if !dirty && cached.cell.borrow().original.is_none() && self.undo.borrow().has_ops(id) {
                // A mutated node published clean (e.g. deleted this operation):
                // rebuild its pre-operation bytes from the undo records.
                let mut copy = cached.cell.borrow().bytes.as_slice().to_vec();
                self.undo.borrow().restore(id, &mut copy);
                restored = Some(copy);
            }
            let result = if dirty {
                // A dirty node owns its working page; hand that 16 KiB buffer
                // to the cache instead of copying it into a pooled plane.
                let owned = {
                    let mut cell = cached.cell.borrow_mut();
                    match &mut cell.bytes {
                        NodeBytes::Owned(vec) => Some(std::mem::take(vec)),
                        NodeBytes::Shared(_) => None,
                    }
                };
                match owned {
                    Some(plane) => bm.release_buffer_owned(id, plane, true, false),
                    None => {
                        let bytes_ref = cached.cell.borrow();
                        bm.release_buffer(id, bytes_ref.bytes.as_slice(), true, false)
                    }
                }
            } else {
                let cell = cached.cell.borrow();
                let release_bytes: &[u8] = match (&cell.original, &restored) {
                    (Some(original), _) => original.as_slice(),
                    (None, Some(copy)) => copy.as_slice(),
                    (None, None) => cell.bytes.as_slice(),
                };
                bm.release_buffer(id, release_bytes, false, false)
            };
            if let Err(error) = result {
                if first_error.is_none() {
                    first_error = Some(internal(&error.message().to_owned()));
                }
                evict.push(id);
            } else if deleted_node {
                deleted.push(id);
                evict.push(id);
            } else if !dirty && node_type == 0 && self.store.is_some() {
                // A clean internal page is unchanged by this write. Move its
                // working bytes (never copied into BufferMgr on a clean release)
                // into an image so the next put can descend without a pin.
                let mut cell = cached.cell.borrow_mut();
                if let NodeBytes::Owned(vec) = &mut cell.bytes {
                    if !vec.is_empty() {
                        clean_images.push((id, Arc::new(std::mem::take(vec))));
                    }
                }
            } else {
                evict.push(id);
            }
        }
        let mod_after = bm.mod_count();
        drop(bm);
        self.mod_delta
            .set(self.mod_delta.get() + mod_after - mod_before);
        self.clean_internal_images = clean_images;
        self.nodes = nodes;
        // A dirty-release failure means publication may be partial. Do not
        // perform any irreversible physical deletion after that boundary.
        if first_error.is_none() {
            for id in deleted {
                let result = self.with_bm(|bm| bm.delete_buffer(id));
                if let Err(error) = result {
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
        first_error.map_or(Ok(evict), Err)
    }

    /// Discard every staged mutation and release all owned buffers. Existing
    /// nodes are restored and clean-released; newly created nodes are freed as
    /// empty through BufferMgr, which retains sole ownership of physical undo/redo
    /// and of the allocation/free records. No populated node or partial linkage
    /// is published by an aborted operation.
    pub(super) fn abort(&mut self) -> Result<(), i32> {
        let mut first_error = None;
        let journal = std::mem::take(&mut *self.chains.borrow_mut());
        let mut nodes = std::mem::take(&mut self.nodes);
        for (id, cached) in nodes.drain() {
            if !cached.pinned {
                // Image-backed and never pinned by this operation.
                continue;
            }
            // Existing deleted nodes still have their old bytes on disk: release
            // the retained pin cleanly and defer the physical free. New buffers
            // must instead be freed empty, including newly created deleted nodes.
            let cell = cached.cell.borrow();
            let restored = (!cached.created
                && cell.original.is_none()
                && self.undo.borrow().has_ops(id))
            .then(|| {
                // Replay the byte-precise undo records over the working page
                // instead of keeping a 16 KiB snapshot for every mutation.
                let mut copy = cell.bytes.as_slice().to_vec();
                self.undo.borrow().restore(id, &mut copy);
                copy
            });
            let release_bytes: &[u8] = cell
                .original
                .as_ref()
                .map(|original| original.as_slice())
                .or(restored.as_deref())
                .unwrap_or_else(|| cell.bytes.as_slice());
            let result = self
                .with_bm(|bm| bm.release_buffer(id, release_bytes, cached.created, cached.created));
            if let Err(error) = result {
                if first_error.is_none() {
                    first_error = Some(internal(&error.message().to_owned()));
                }
            }
        }
        self.nodes = nodes;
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

impl Drop for OpJournal {
    fn drop(&mut self) {
        // Never commit implicitly on early return or panic. Successful callers
        // explicitly call `release_all` before publishing their result.
        let _ = self.abort();
    }
}

