//! Java-compatible node envelopes and operation-scoped buffer pin ownership.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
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
    bytes: Rc<RefCell<NodeBytes>>,
    original_bytes: Rc<RefCell<Option<NodeBytes>>>,
    dirty: Rc<Cell<bool>>,
    created: bool,
    deleted: bool,
    /// Whether this operation holds a BufferMgr pin for the id. Image-backed
    /// nodes taken from the store are unpinned until a write needs the pin.
    pinned: bool,
}

/// A validated node whose bytes remain owned by its operation-scoped cache.
/// Repeated gets share the bytes; `write` only marks them dirty until the final
/// release, so Bm never sees duplicate dirty releases for one buffer id.
pub(crate) struct Node {
    buffer_id: i32,
    pub(super) bytes: Rc<RefCell<NodeBytes>>,
    original_bytes: Rc<RefCell<Option<NodeBytes>>>,
    dirty: Rc<Cell<bool>>,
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
            bytes: Rc::new(RefCell::new(bytes)),
            original_bytes: Rc::new(RefCell::new(None)),
            dirty: Rc::new(Cell::new(false)),
        }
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

    /// The shared image this node borrows, when it has one. A view can only be
    /// handed out for an image-backed node: cloning the `Arc` keeps the bytes
    /// alive after the operation ends, while a privately owned working buffer
    /// cannot be lent past the call that produced it.
    pub(super) fn shared_bytes(&self) -> Option<Arc<Vec<u8>>> {
        match &*self.bytes.borrow() {
            NodeBytes::Shared(image) => Some(Arc::clone(image)),
            NodeBytes::Owned(_) => None,
        }
    }

    /// Snapshot the pre-mutation bytes exactly once, before any mutable borrow.
    /// Created nodes already retain their initialization snapshot. An image-backed
    /// node snapshots the shared image itself, which costs no copy.
    pub(super) fn bytes_mut(&self) -> std::cell::RefMut<'_, [u8]> {
        self.snapshot_original_once();
        self.promote_to_owned();
        std::cell::RefMut::map(self.bytes.borrow_mut(), |bytes| bytes.as_mut_slice())
    }

    fn snapshot_original_once(&self) {
        let mut original = self.original_bytes.borrow_mut();
        if original.is_some() {
            return;
        }
        *original = Some(match &*self.bytes.borrow() {
            NodeBytes::Owned(bytes) => NodeBytes::Owned(bytes.clone()),
            NodeBytes::Shared(image) => NodeBytes::Shared(Arc::clone(image)),
        });
    }

    /// Copy-on-write: the image becomes a private working buffer once, and every
    /// later mutation in this operation reuses it.
    fn promote_to_owned(&self) {
        let mut bytes = self.bytes.borrow_mut();
        if let NodeBytes::Shared(image) = &*bytes {
            *bytes = NodeBytes::Owned(image.as_ref().clone());
        }
    }

    #[cfg(test)]
    pub(super) fn buffer_mut(&mut self) -> std::cell::RefMut<'_, [u8]> {
        self.bytes_mut()
    }

    #[cfg(test)]
    pub(super) fn has_original_snapshot(&self) -> bool {
        self.original_bytes.borrow().is_some()
    }

    /// Whether the node still reads directly from `image`, i.e. is copy-free.
    #[cfg(test)]
    pub(super) fn borrows_image(&self, image: &Arc<Vec<u8>>) -> bool {
        matches!(&*self.bytes.borrow(), NodeBytes::Shared(shared) if Arc::ptr_eq(shared, image))
    }

    /// Whether the node already holds a private working buffer.
    #[cfg(test)]
    pub(super) fn owns_bytes(&self) -> bool {
        matches!(&*self.bytes.borrow(), NodeBytes::Owned(_))
    }

    #[cfg(test)]
    pub(super) fn original_snapshot(&self) -> Option<std::cell::Ref<'_, NodeBytes>> {
        let original = self.original_bytes.borrow();
        (!original.is_none())
            .then(|| std::cell::Ref::map(original, |bytes| bytes.as_ref().unwrap()))
    }

    pub(super) fn as_interior(&self) -> Option<Interior<'_>> {
        (self.bytes.borrow()[0] == 0).then_some(Interior { node: self })
    }

    pub(super) fn as_var_leaf(&self, cache: &OpJournal) -> Option<VarLeaf<'_>> {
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
    /// LRU stamp; larger is more recently used.
    stamp: u64,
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
/// drops every image rather than serving a stale page. Eviction is LRU under a
/// byte budget; an image that is still referenced by a live node stays alive
/// through its `Arc` even after it leaves the map.
pub(crate) struct NodeImageStore {
    generation: u64,
    budget_bytes: usize,
    used_bytes: usize,
    clock: u64,
    images: HashMap<i32, StoreEntry>,
    /// LRU order: stamp -> buffer id.
    order: BTreeMap<u64, i32>,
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
            order: BTreeMap::new(),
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
        // One map access serves both the version check and the LRU touch: a
        // second `get_mut` per hit was pure overhead on the read path.
        let mut stale = false;
        let fresh = {
            let entry = self.images.get_mut(&id)?;
            if current.is_some_and(|current| {
                entry.page_version.is_some() && entry.page_version != current
            }) {
                stale = true;
                None
            } else {
                self.clock += 1;
                let stamp = self.clock;
                let previous = entry.stamp;
                entry.stamp = stamp;
                Some((previous, stamp, Arc::clone(&entry.image)))
            }
        };
        if stale {
            self.remove(id);
            return None;
        }
        let (previous, stamp, image) = fresh?;
        self.order.remove(&previous);
        self.order.insert(stamp, id);
        Some(image)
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
        self.used_bytes += image.len();
        self.order.insert(self.clock, id);
        self.images.insert(
            id,
            StoreEntry {
                image,
                stamp: self.clock,
                page_version,
            },
        );
        while self.used_bytes > self.budget_bytes {
            let Some((&stamp, &victim)) = self.order.iter().next() else {
                break;
            };
            self.order.remove(&stamp);
            if let Some(entry) = self.images.remove(&victim) {
                self.used_bytes = self.used_bytes.saturating_sub(entry.image.len());
            }
        }
    }

    /// Drop the images of exactly these ids (a committed write's touched pages).
    pub(crate) fn evict(&mut self, ids: &[i32]) {
        for id in ids {
            self.remove(*id);
        }
    }

    /// Precise eviction of one id (used when its buffer is deleted).
    pub(crate) fn remove(&mut self, id: i32) -> bool {
        match self.images.remove(&id) {
            Some(entry) => {
                self.order.remove(&entry.stamp);
                self.used_bytes = self.used_bytes.saturating_sub(entry.image.len());
                true
            }
            None => false,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.images.clear();
        self.order.clear();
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
    /// Clean internal pages that were already served from an image; their entry
    /// is still valid, so the commit must not evict it.
    clean_internal_ids: Vec<i32>,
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
            clean_internal_ids: Vec::new(),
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

    /// Internal pages this write read from an image and never dirtied.
    pub(super) fn take_clean_internal_ids(&mut self) -> Vec<i32> {
        std::mem::take(&mut self.clean_internal_ids)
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
                bytes: Rc::clone(&node.bytes),
                original_bytes: Rc::clone(&node.original_bytes),
                dirty: Rc::clone(&node.dirty),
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
                return Ok(Node {
                    buffer_id: id,
                    bytes: Rc::clone(&cached.bytes),
                    original_bytes: Rc::clone(&cached.original_bytes),
                    dirty: Rc::clone(&cached.dirty),
                });
            }
        }

        // A validated image skips BufferMgr and the structural parse entirely.
        if let Some(store) = &self.store {
            let image = if self.page_versions {
                // Scoped mode: the image is valid only while the page still
                // carries the version it was read at. A write to any other page
                // id leaves this entry alone.
                let version = lock(&self.bm).page_version(id);
                lock(store).get_versioned(id, version)
            } else {
                lock(store).get(id)
            };
            if let Some(image) = image {
                let node = Node::from_shared(id, image);
                if self.read_only {
                    // Only the touched list is observable: pinning (optional)
                    // and write eviction (not a read). No node-map entry.
                    self.touched.push(id);
                } else {
                    self.remember(id, &node, false, false);
                }
                return Ok(node);
            }
        }

        let page_versions = self.page_versions;
        let (bytes, page_version) = self.with_bm(|bm| {
            let bytes = bm
                .get_buffer(id)
                .map_err(|error| internal(&error.message().to_owned()))?;
            let version = page_versions.then(|| bm.page_version(id)).flatten();
            Ok::<(Vec<u8>, Option<u64>), i32>((bytes, version))
        })?;
        if let Err(error) = Node::parse(id, &bytes) {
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
                    Some(version) => lock(store).insert_versioned(id, Arc::clone(&image), version),
                    None => lock(store).insert(id, Arc::clone(&image)),
                }
                Node::from_shared(id, image)
            } else {
                Node::from_validated(id, bytes)
            }
        } else {
            Node::from_validated(id, bytes)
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
        let node = match Node::from_bytes(id, original_bytes.clone()) {
            Ok(node) => node,
            Err(_) => {
                self.with_bm(|bm| {
                    let _ = bm.release_buffer(id, &original_bytes, true, true);
                });
                return Err(internal("failed to initialize node header"));
            }
        };
        self.touched.push(id);
        self.nodes.insert(
            id,
            CachedNode {
                bytes: Rc::clone(&node.bytes),
                original_bytes: {
                    let _ = node.original_bytes.replace(Some(NodeBytes::Owned(original_bytes)));
                    Rc::clone(&node.original_bytes)
                },
                dirty: Rc::clone(&node.dirty),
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
        cached.dirty.set(cached.dirty.get() || dirty);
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
        let nodes = std::mem::take(&mut self.nodes);
        for (id, cached) in nodes {
            let dirty = !cached.deleted && cached.dirty.get();
            let deleted_node = cached.deleted;
            if !cached.pinned {
                if deleted_node {
                    // No pin to hand back; the physical free below re-takes it.
                    deleted.push(id);
                    continue;
                }
                if !dirty {
                    // Image-backed and never published: nothing to write back.
                    // A clean internal page's image is still valid, so the commit
                    // keeps it instead of evicting what it just read.
                    let is_internal = {
                        let borrowed = cached.bytes.borrow();
                        borrowed.as_slice().first() == Some(&0)
                    };
                    if is_internal {
                        self.clean_internal_ids.push(id);
                    }
                    continue;
                }
                // The image-backed node skipped BufferMgr on the way in. Re-take
                // the pin so this stays a get/dirty-release pair; the plane is
                // only lifted out of the cache and pooled, no bytes are read.
                let acquired = self.with_bm(|bm| match bm.get_buffer(id) {
                    Ok(plane) => {
                        bm.pool_plane(plane);
                        Ok(())
                    }
                    Err(error) => Err(internal(&error.message().to_owned())),
                });
                if let Err(error) = acquired {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    continue;
                }
            }
            let CachedNode {
                bytes,
                original_bytes,
                ..
            } = cached;
            let node_type = {
                let borrowed = bytes.borrow();
                borrowed.as_slice().first().copied().unwrap_or(0)
            };
            let result = self.with_bm(|bm| {
                if dirty {
                    // A dirty node owns its working page; hand that 16 KiB buffer
                    // to the cache instead of copying it into a pooled plane.
                    let owned = {
                        let mut borrowed = bytes.borrow_mut();
                        match &mut *borrowed {
                            NodeBytes::Owned(vec) => Some(std::mem::take(vec)),
                            NodeBytes::Shared(_) => None,
                        }
                    };
                    match owned {
                        Some(plane) => bm.release_buffer_owned(id, plane, true, false),
                        None => {
                            let bytes_ref = bytes.borrow();
                            bm.release_buffer(id, bytes_ref.as_slice(), true, false)
                        }
                    }
                } else {
                    let bytes_ref = bytes.borrow();
                    let original_ref = original_bytes.borrow();
                    let release_bytes: &[u8] = original_ref
                        .as_ref()
                        .map_or(bytes_ref.as_slice(), |original| original.as_slice());
                    bm.release_buffer(id, release_bytes, false, false)
                }
            });
            if let Err(error) = result {
                if first_error.is_none() {
                    first_error = Some(internal(&error.message().to_owned()));
                }
            } else if deleted_node {
                deleted.push(id);
            } else if !dirty && node_type == 0 && self.store.is_some() {
                // A clean internal page is unchanged by this write. Move its
                // working bytes (never copied into BufferMgr on a clean release)
                // into an image so the next put can descend without a pin.
                let mut borrowed = bytes.borrow_mut();
                if let NodeBytes::Owned(vec) = &mut *borrowed {
                    if !vec.is_empty() {
                        self.clean_internal_images
                            .push((id, Arc::new(std::mem::take(vec))));
                    }
                }
            }
        }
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
        let nodes = std::mem::take(&mut self.nodes);
        for (id, cached) in nodes {
            if !cached.pinned {
                // Image-backed and never pinned by this operation.
                continue;
            }
            // Existing deleted nodes still have their old bytes on disk: release
            // the retained pin cleanly and defer the physical free. New buffers
            // must instead be freed empty, including newly created deleted nodes.
            let original = cached.original_bytes.borrow();
            let bytes = cached.bytes.borrow();
            let release_bytes = original.as_deref().unwrap_or_else(|| bytes.as_slice());
            let result = self
                .with_bm(|bm| bm.release_buffer(id, release_bytes, cached.created, cached.created));
            if let Err(error) = result {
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

impl Drop for OpJournal {
    fn drop(&mut self) {
        // Never commit implicitly on early return or panic. Successful callers
        // explicitly call `release_all` before publishing their result.
        let _ = self.abort();
    }
}

