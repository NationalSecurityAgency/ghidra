//! Native buffer-manager kernel (`BufferMgr` model) — L0 step 4, stage S1.
//!
//! This is a faithful port of
//! `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java` restricted to
//! the state the buffer manager owns itself.  The Java layer keeps its
//! `DataBuffer` byte planes; this module owns the node graph, the index
//! providers, the checkpoint / redo stacks and the disk cache file.
//!
//! Spec: `docs/programdb/design/l0-buffermgr-recon.md` §2, §6.1, §9.
//!
//! ## Fidelity notes (deliberate, see the DA27 recon)
//!
//! * The in-memory LRU cache list is modelled exactly (`cacheHead`/`cacheTail`
//!   sentinels, `buffersOnHand`, `lowWaterMark`) and the disk cache file
//!   `ghidra<N>.cache` is written through [`super::bfile`] with the same
//!   `unloadCachedNode` / `loadCachedNode` rules.
//! * Parameters live in the *cache* file (BufferMgr.java:262-267 / 383-394) and
//!   are only copied into a saved file by `doSave`; nothing here writes the
//!   source file.
//! * `clear_checkpoints()` preserves the upstream `+1` drift bug
//!   (BufferMgr.java:585-588 vs :570).  Do not "fix" it.
//! * `save()` / `save_as()` are **not** implemented in S1: the save path needs
//!   the managed-file layering (and a cross-module buffer-file handle) that S1
//!   deliberately omits.  They fail with an explicit `IllegalState`, never with
//!   `todo!()`.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use super::bfile::{BufInfo, BufferFile};
use super::chained::ChainedBuffer;
use super::gbf::{GbfError, MINIMUM_BLOCK_SIZE};

/// BufferMgr.java:43.
pub const DEFAULT_BUFFER_SIZE: i32 = 16 * 1024;
/// BufferMgr.java:44.
pub const DEFAULT_CHECKPOINT_COUNT: i32 = 10;
/// BufferMgr.java:45.
pub const DEFAULT_CACHE_SIZE: i64 = 4 * 1024 * 1024;
/// BufferMgr.java:46.
pub const MINIMUM_CACHE_SIZE: i64 = 64 * 1024;
/// BufferMgr.java:48.
pub const CACHE_FILE_PREFIX: &str = "ghidra";
/// BufferMgr.java:49.
pub const CACHE_FILE_EXT: &str = ".cache";
/// BufferMgr.java:52 — sentinel node ids.
pub const HEAD: i32 = -1;
/// BufferMgr.java:53.
pub const TAIL: i32 = -2;
/// BufferMgr.java:136.
const INITIAL_BUFFER_TABLE_SIZE: i32 = 1024;
/// LocalBufferFile.java:93 — `BUFFER_PREFIX_SIZE`.
const BUFFER_PREFIX_SIZE: i32 = 5;

/// Upper bound on the byte planes `Bm` keeps for reuse (`pooled_planes`).
///
/// A plane is only pooled while it is *out of* the memory cache — i.e. between a
/// `copy_buffer_into`/`create_buffer` handing its bytes to the caller and the
/// matching `release_buffer` giving them back — so the number of planes that can
/// ever be in the pool is bounded by the concurrent in-flight calls, not by the
/// cache size.  The cap only exists to keep an idle manager small.
const MAX_POOLED_PLANES: usize = 8;

/// LocalBufferFile.getRecommendedBufferSize(int) (LocalBufferFile.java:1586).
///
/// Used by `gn_bmgr_open` when no source file is supplied (BufferMgr.java:216).
pub fn get_recommended_buffer_size(requested_buffer_size: i32) -> i32 {
    let mut size = requested_buffer_size.wrapping_add(BUFFER_PREFIX_SIZE) & -MINIMUM_BLOCK_SIZE;
    if size <= 0 {
        size = MINIMUM_BLOCK_SIZE;
    }
    size - BUFFER_PREFIX_SIZE
}

/* ------------------------------------------------------------------ *
 * Errors
 * ------------------------------------------------------------------ */

/// Error class, mirroring the Java exception kinds the ABI maps back
/// (recon §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BmErrorKind {
    /// `IOException`
    Io,
    /// `IllegalArgumentException`
    IllegalArg,
    /// `IllegalStateException` / `AssertException` / `AssertionError` /
    /// `UnsupportedOperationException`
    IllegalState,
    /// `ClosedException`
    Closed,
    /// `UnsupportedOperationException`
    Unsupported,
    /// `TaskMonitor` cancellation (`CancelledException`); never produced by the
    /// Java reference implementation, which throws `CancelledException` out of
    /// `monitor.checkCancelled()` — mapped to `GN_E_CANCELLED` (S3).
    Cancelled,
}

/// Error with the exact Java-parity message text.
#[derive(Debug, Clone)]
pub struct BmError {
    kind: BmErrorKind,
    message: String,
}

impl BmError {
    pub fn new(kind: BmErrorKind, message: impl Into<String>) -> Self {
        BmError {
            kind,
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        BmError::new(BmErrorKind::Io, message)
    }

    pub fn illegal_arg(message: impl Into<String>) -> Self {
        BmError::new(BmErrorKind::IllegalArg, message)
    }

    pub fn illegal_state(message: impl Into<String>) -> Self {
        BmError::new(BmErrorKind::IllegalState, message)
    }

    pub fn closed(message: impl Into<String>) -> Self {
        BmError::new(BmErrorKind::Closed, message)
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        BmError::new(BmErrorKind::Unsupported, message)
    }

    /// Monitor cancellation (S3 save plane).
    pub fn cancelled() -> Self {
        BmError::new(BmErrorKind::Cancelled, "cancelled")
    }

    pub fn kind(&self) -> BmErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for BmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl From<GbfError> for BmError {
    /// Java maps every `IOException` from the buffer file layer to `GN_E_IO`
    /// (recon §3.5); `GbfError::Eof`/`Corrupt` are IO failures as well.
    fn from(e: GbfError) -> Self {
        match e {
            GbfError::Io(m) => BmError::io(m),
            GbfError::Eof(m) => BmError::io(m),
            GbfError::IllegalArg(m) => BmError::illegal_arg(m),
            GbfError::Corrupt(m) => BmError::io(m),
            GbfError::Cancelled => BmError::cancelled(),
        }
    }
}

type BmResult<T> = Result<T, BmError>;

impl Drop for Bm {
    fn drop(&mut self) {
        self.dispose();
    }
}

/* ------------------------------------------------------------------ *
 * IndexProvider (IndexProvider.java, 146 lines)
 * ------------------------------------------------------------------ */

/// Free-index allocator.  The stack order is load-bearing: `undo`/`redo` push
/// and pop ids and `get_free_indexes()` must reproduce the Java LIFO order.
#[derive(Debug, Clone, Default)]
pub struct IndexProvider {
    next_index: i32,
    /// `java.util.Stack<Integer>`: index 0 is the bottom of the stack.
    free_indexes: Vec<i32>,
}

impl IndexProvider {
    pub fn new() -> Self {
        IndexProvider {
            next_index: 0,
            free_indexes: Vec::new(),
        }
    }

    /// `IndexProvider(int indexCount, int[] freeIndexes)`.
    pub fn with_indexes(index_count: i32, free_indexes: &[i32]) -> Self {
        IndexProvider {
            next_index: index_count,
            free_indexes: free_indexes.to_vec(),
        }
    }

    /// `getIndexCount()`.
    pub fn index_count(&self) -> i32 {
        self.next_index
    }

    /// `getFreeIndexCount()`.
    pub fn free_index_count(&self) -> i32 {
        self.free_indexes.len() as i32
    }

    /// `allocateIndex()`.
    pub fn allocate_index(&mut self) -> i32 {
        match self.free_indexes.pop() {
            Some(i) => i,
            None => {
                let i = self.next_index;
                self.next_index += 1;
                i
            }
        }
    }

    /// The index [`IndexProvider::allocate_index`] would hand out next, without
    /// consuming it. Used to reject a still-live buffer view *before* an index
    /// is taken, so a rejected allocation cannot leak an index.
    fn peek_index(&self) -> i32 {
        match self.free_indexes.last() {
            Some(&i) => i,
            None => self.next_index,
        }
    }

    /// `allocateIndex(int index)` — true when `index` was free (or is new).
    pub fn allocate_index_at(&mut self, index: i32) -> bool {
        if index >= self.next_index {
            let mut i = self.next_index;
            while i < index {
                self.free_indexes.push(i);
                i += 1;
            }
            self.next_index = index + 1;
            return true;
        }
        // `Stack.remove(Integer.valueOf(index))` removes the *first* (bottom
        // most) occurrence, matching java.util.Vector.remove(Object).
        match self.free_indexes.iter().position(|&v| v == index) {
            Some(pos) => {
                self.free_indexes.remove(pos);
                true
            }
            None => false,
        }
    }

    /// `isFree(int index)`.
    pub fn is_free(&self, index: i32) -> bool {
        self.free_indexes.iter().any(|&v| v == index)
    }

    /// `freeIndex(int index)` — pushes without de-duplication, like Java.
    pub fn free_index(&mut self, index: i32) {
        self.free_indexes.push(index);
    }

    /// `truncate(int newIndexCnt)`.
    pub fn truncate(&mut self, new_index_cnt: i32) -> bool {
        if new_index_cnt >= self.next_index {
            return false;
        }
        self.next_index = new_index_cnt;
        self.free_indexes.retain(|&v| v < new_index_cnt);
        true
    }

    /// `getFreeIndexes()` — stack (LIFO) order, not sorted.
    pub fn free_indexes(&self) -> Vec<i32> {
        self.free_indexes.clone()
    }

    /// Replace the logical index extent while retaining the current free stack.
    fn restore_index_count(&mut self, count: i32) {
        if count >= self.next_index {
            self.next_index = count;
        } else {
            self.next_index = count;
            self.free_indexes.retain(|&index| index < count);
        }
    }
}

/* ------------------------------------------------------------------ *
 * BufferNode (BufferNode.java, 178 lines)
 * ------------------------------------------------------------------ */

/// Arena node handle.  Nodes are never moved out of the arena; a disposed node
/// is simply unlinked (the arena retains its slot, like a GC'd Java node).
pub type NodeId = usize;

/// One buffer version (BufferNode.java).
#[derive(Debug, Clone)]
pub struct Node {
    pub id: i32,
    pub checkpoint: i32,
    pub next_cached: Option<NodeId>,
    pub prev_cached: Option<NodeId>,
    pub next_version: Option<NodeId>,
    pub prev_version: Option<NodeId>,
    pub next_in_checkpoint: Option<NodeId>,
    pub prev_in_checkpoint: Option<NodeId>,
    /// Java `BufferNode.buffer` (the `DataBuffer` bytes), `None` while the
    /// buffer is locked by a caller.
    pub buffer: Option<Vec<u8>>,
    /// The `DataBuffer.empty` flag that travels with `buffer`
    /// (BufferMgr.java:971 `node.empty || buf.isEmpty()`).
    pub buf_empty: bool,
    pub disk_cache_index: i32,
    pub locked: bool,
    pub empty: bool,
    pub modified: bool,
    pub is_dirty: bool,
    pub snapshot_taken: [bool; 2],
    /// Monotonic stamp of the bytes this version holds. A page image cached
    /// outside BufferMgr is valid only while the current version's stamp is
    /// unchanged; every dirty release re-stamps, and undo/redo make a different
    /// (already stamped) version current.
    pub stamp: u64,
}

impl Node {
    fn new(id: i32, checkpoint: i32) -> Self {
        Node {
            id,
            checkpoint,
            next_cached: None,
            prev_cached: None,
            next_version: None,
            prev_version: None,
            next_in_checkpoint: None,
            prev_in_checkpoint: None,
            buffer: None,
            buf_empty: false,
            disk_cache_index: -1,
            locked: false,
            empty: false,
            modified: false,
            is_dirty: false,
            snapshot_taken: [false, false],
            stamp: 0,
        }
    }

    fn clear_snapshot_taken(&mut self) {
        self.snapshot_taken = [false, false];
    }
}

/// Cache statistics snapshot (`getCacheHits`/`getCacheMisses`/`getLowBufferCount`).
#[derive(Debug, Clone, Copy)]
pub struct CacheStats {
    pub hits: i64,
    pub misses: i64,
    pub low_water: i32,
    pub cache_size: i32,
    pub buffers_on_hand: i32,
}

/* ------------------------------------------------------------------ *
 * The buffer manager
 * ------------------------------------------------------------------ */

/// Live native buffer managers grouped by canonical source path.
///
/// A native table engine keeps a cross-operation page-image cache that is only
/// coherent while it is the single writer of the file (`l1-bplus-tree-design.md`
/// §15.1). Two managers over one file each hold their own memory cache, so a
/// write through one is invisible to the other's `mod_count`; the image cache
/// must therefore be off whenever the count exceeds one.
static SHARED_PATHS: LazyLock<Mutex<HashMap<PathBuf, Arc<AtomicUsize>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lock<T>(cell: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    cell.lock().unwrap_or_else(|error| error.into_inner())
}

/// One manager's registration in [`SHARED_PATHS`]; released by `Bm::dispose`
/// (or, if a manager is dropped without disposal, by `Drop`).
struct PathShare {
    key: PathBuf,
    count: Arc<AtomicUsize>,
}

impl PathShare {
    /// Register `path` for a manager that is opening. Canonicalisation failures
    /// (e.g. a path that does not exist yet) fall back to the literal path so a
    /// later manager naming the same file still matches.
    fn register(path: &Path) -> PathShare {
        let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let count = {
            let mut paths = lock(&SHARED_PATHS);
            Arc::clone(
                paths
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(AtomicUsize::new(0))),
            )
        };
        count.fetch_add(1, Ordering::AcqRel);
        PathShare { key, count }
    }

    fn handles(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
}

impl Drop for PathShare {
    fn drop(&mut self) {
        // Decrement and prune under the registry lock so a manager opening the
        // same file can never install a fresh counter between the two steps.
        let mut paths = lock(&SHARED_PATHS);
        match paths.get(&self.key) {
            Some(current) if Arc::ptr_eq(current, &self.count) => {
                if current.fetch_sub(1, Ordering::AcqRel) <= 1 {
                    paths.remove(&self.key);
                }
            }
            _ => {
                self.count.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

/// Native `BufferMgr` state (recon §2.3).
pub struct Bm {
    buffer_size: i32,
    max_checkpoints: i32,
    max_cache_size: i32,

    index_provider: IndexProvider,
    buffer_table: Vec<Option<NodeId>>,
    nodes: Vec<Node>,

    cache_head: NodeId,
    cache_tail: NodeId,
    cache_file: Option<BufferFile>,
    cache_file_path: PathBuf,
    cache_index_provider: IndexProvider,

    checkpoint_heads: Vec<NodeId>,
    redo_checkpoint_heads: Vec<NodeId>,
    baseline_checkpoint_head: NodeId,
    current_checkpoint_head: Option<NodeId>,
    current_checkpoint: i32,

    lock_count: i32,
    /// Transaction-scoped page pins (L1′ step 3). A pinned page stays locked in
    /// the cache and reports no page version, so an imaged page is served
    /// without a version lookup. `pin_limit == 0` disables the mode.
    pinned: HashMap<i32, u64>,
    pin_limit: usize,
    /// Pages handed to a caller as a zero-copy view (L1 zero-copy, branch
    /// l1/zerocopy). The plane is moved out of its node into this map while the
    /// caller reads and writes it in place: the `Vec`'s heap block does not move
    /// when the `Vec` itself is moved, so the pointer the caller was given stays
    /// valid until the page is released. The node is `locked` for the whole
    /// window and its `buffer` is `None`, exactly like `get_buffer`.
    views: HashMap<i32, Vec<u8>>,
    /// Open `ChainedBuffer` handles (C1, M1), keyed by the id of the chain's
    /// first node — the same id the Java shell holds in
    /// `ChainedBuffer.firstBufferId`.
    ///
    /// The handle lives here rather than in the FFI handle table so it cannot
    /// outlive the manager it walks: it caches the index/data id tables it read
    /// at open time, and those ids are only meaningful while this `Bm` is alive.
    /// [`Bm::try_dispose`] clears the map with the rest of the state.
    chained_handles: HashMap<i32, ChainedHandle>,
    /// Bumped whenever an operation may free or reuse buffer ids behind the
    /// handles' backs (`undo`, `redo`, recovery import, index-extent changes).
    /// A handle whose `epoch` no longer matches is refused instead of walking a
    /// stale id table; see [`Bm::with_chained`].
    chained_epoch: u64,
    /// Bumped on every flush so engine-local pin mirrors can reset without a
    /// second shared structure.
    pin_epoch: u64,
    mod_count: i64,
    /// Monotonic source of [`Node::stamp`] values. A cached page image is valid
    /// only while the page's current stamp still matches the one it recorded.
    page_clock: u64,
    cache_size: i32,
    buffers_on_hand: i32,
    free_buffers: Vec<Vec<u8>>,
    /// Spare `buffer_size` planes lifted out of the memory cache by
    /// [`Bm::copy_buffer_into`], waiting to be filled by the next
    /// [`Bm::release_buffer`] instead of allocating a fresh `Vec` per call.
    pooled_planes: Vec<Vec<u8>>,
    /// A page plane handed over by [`Bm::release_buffer_owned`] and consumed by
    /// the `plane_from` of that same release, so a whole-page dirty return does
    /// not copy the node's bytes into a pooled plane.
    pending_owned_plane: Option<Vec<u8>>,
    cache_hits: i64,
    cache_misses: i64,
    low_water_mark: i32,

    corrupted_state: bool,
    modified_since_snapshot: bool,
    has_non_undoable_changes: bool,

    /// G2 (A04): same-thread transaction nesting. `0` means no transaction is
    /// open. A `begin` inside a `begin` only raises the count; the checkpoint
    /// boundary is crossed once, when the count falls back to zero.
    txn_depth: i64,
    /// `mod_count` when the outermost `begin` ran — Java
    /// `DBHandle.txStartingModCount` (`DBHandle.java:489`). Compared with the
    /// live count by [`Bm::txn_is_changed`], so a write that was refused still
    /// reports a change.
    txn_starting_mod_count: i64,
    /// Java `DBHandle.cachedChangedState` (`DBHandle.java:566-569`): refreshed
    /// whenever a transaction boundary completes, so `is_changed` outside a
    /// transaction answers from the last boundary instead of re-deriving it.
    txn_cached_changed: bool,
    /// G6 (A13): the row-level event queue of this manager. It lives here, not
    /// on a table handle, so one manager's events survive across table handles
    /// and are read through the `gn_event_*` exports on the `gn_handle bm` that
    /// G2 transactions already use (design §1.3).
    pub(crate) events: crate::db::events::EventQueue,

    source: Option<BufferFile>,
    source_path: Option<PathBuf>,
    /// Registration of `source_path` in [`SHARED_PATHS`]; `None` for an
    /// in-memory cache manager with no source file, and cleared by
    /// `Bm::dispose` so a disposed manager stops counting as open.
    share: Option<PathShare>,
    disposed: bool,
    #[cfg(test)]
    cache_write_fail_at: Option<usize>,
    #[cfg(test)]
    recovery_cache_writes: usize,
    #[cfg(test)]
    fail_next_dirty_release_after_io: bool,
    #[cfg(test)]
    fail_next_delete_after_io: bool,
}

fn new_cache_path() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "{}{}_{}_{}{}",
        CACHE_FILE_PREFIX,
        std::process::id(),
        n,
        nanos,
        CACHE_FILE_EXT
    ))
}

/// One open chained-buffer handle (C1, M1).
///
/// `refs` counts the owners of the handle. Java has no exclusive open: several
/// `ChainedBuffer` objects may be built over one `firstBufferId` (an editor and
/// a tree walker, say) and they must keep working, so `gn_chained_open` on an
/// already-open id bumps `refs` instead of failing, and the id tables are
/// shared — every owner walks the same chain, which is also what makes the
/// object model safe (no owner can diverge from another). The last
/// `gn_chained_close` drops the handle.
struct ChainedHandle {
    chained: ChainedBuffer,
    /// Live owners; `>= 1` for a registered handle.
    refs: u32,
    /// `Bm::chained_epoch` when the id tables were read.
    epoch: u64,
    /// The chain's first node was freed under the handle (`delete_buffer`, or a
    /// recovery import that recycled the id), so the tables cannot be trusted.
    expired: bool,
}

impl Bm {
    /* -------------------------------------------------------------- *
     * Construction / teardown
     * -------------------------------------------------------------- */

    /// Collapsed form of the four Java constructors (recon §6.1):
    /// `source_path = None` behaves like `BufferMgr(BufferFile sourceFile, ...)`
    /// with `sourceFile == null` (BufferMgr.java:213-217); with a source the
    /// requested buffer size is ignored and the source size is used
    /// (BufferMgr.java:211).
    pub fn open(
        source_path: Option<&Path>,
        requested_buffer_size: i32,
        approx_cache_size: i64,
        max_undos: i32,
    ) -> BmResult<Bm> {
        let mut source: Option<BufferFile> = None;
        let mut index_provider = IndexProvider::new();
        let mut buffer_size = requested_buffer_size;
        let mut table_size = INITIAL_BUFFER_TABLE_SIZE;

        if let Some(p) = source_path {
            let src = BufferFile::open(p, true)?;
            let cnt = src.index_count();
            index_provider = IndexProvider::with_indexes(cnt, src.get_free_indexes());
            table_size = cnt + INITIAL_BUFFER_TABLE_SIZE;
            buffer_size = src.buffer_size() as i32;
            source = Some(src);
        } else {
            buffer_size = get_recommended_buffer_size(buffer_size);
        }

        // BufferMgr.java:220.
        let max_checkpoints = if max_undos < 1 {
            DEFAULT_CHECKPOINT_COUNT
        } else {
            max_undos + 1
        };
        // BufferMgr.java:223-225.
        let approx_cache_size = if approx_cache_size < MINIMUM_CACHE_SIZE {
            MINIMUM_CACHE_SIZE
        } else {
            approx_cache_size
        };
        let max_cache_size = if buffer_size > 0 {
            (approx_cache_size / buffer_size as i64) as i32
        } else {
            0
        };

        // Registered for `Bm::open`; `Bm::dispose` releases it (and `Drop`
        // releases it if the manager is never disposed).
        let share = source_path.map(PathShare::register);
        let mut bm = Bm {
            buffer_size,
            max_checkpoints,
            max_cache_size,
            index_provider,
            buffer_table: vec![None; table_size.max(0) as usize],
            nodes: Vec::new(),
            cache_head: 0,
            cache_tail: 0,
            cache_file: None,
            cache_file_path: PathBuf::new(),
            cache_index_provider: IndexProvider::new(),
            checkpoint_heads: Vec::new(),
            redo_checkpoint_heads: Vec::new(),
            baseline_checkpoint_head: 0,
            current_checkpoint_head: None,
            // JavaBufferMgr.java:67 — `private int currentCheckpoint = -1;`.
            // startCheckpoint() pre-increments (JavaBufferMgr.java:1250), so the
            // baseline installed by the constructor is checkpoint **0** and
            // isChanged()'s `currentCheckpoint != 0` test (JavaBufferMgr.java:1237)
            // reports false on a fresh manager.
            current_checkpoint: -1,
            lock_count: 0,
            pinned: HashMap::new(),
            pin_limit: 0,
            views: HashMap::new(),
            chained_handles: HashMap::new(),
            chained_epoch: 0,
            pin_epoch: 0,
            mod_count: 0,
            page_clock: 0,
            cache_size: 0,
            buffers_on_hand: 0,
            free_buffers: Vec::new(),
            pooled_planes: Vec::new(),
            pending_owned_plane: None,
            cache_hits: 0,
            cache_misses: 0,
            low_water_mark: 0,
            corrupted_state: false,
            modified_since_snapshot: false,
            has_non_undoable_changes: false,
            txn_depth: 0,
            txn_starting_mod_count: 0,
            txn_cached_changed: false,
            events: crate::db::events::EventQueue::new(),
            source,
            source_path: source_path.map(|p| p.to_path_buf()),
            share,
            disposed: false,
            #[cfg(test)]
            cache_write_fail_at: None,
            #[cfg(test)]
            recovery_cache_writes: 0,
            #[cfg(test)]
            fail_next_dirty_release_after_io: false,
            #[cfg(test)]
            fail_next_delete_after_io: false,
        };

        // JavaBufferMgr.java:234-237 — "Setup baseline - checkpoint 0":
        // startCheckpoint() pre-increments -1 to 0, then the head it installed
        // becomes the baseline and the current head is cleared.
        bm.start_checkpoint();
        let baseline = match bm.current_checkpoint_head {
            Some(h) => h,
            None => return Err(BmError::io("BufferMgr initialization failed")),
        };
        bm.baseline_checkpoint_head = baseline;
        bm.current_checkpoint_head = None;

        bm.initialize_cache()?;
        Ok(bm)
    }

    /// BufferMgr.java:237-274.
    fn initialize_cache(&mut self) -> BmResult<()> {
        if self.lock_count != 0 {
            return Err(BmError::io(
                "Unable to re-initialize buffer cache while in-use",
            ));
        }

        self.delete_cache_file();

        // Memory cache sentinels.
        self.cache_head = self.new_node(HEAD, -1);
        self.cache_tail = self.new_node(TAIL, -1);
        let (head, tail) = (self.cache_head, self.cache_tail);
        self.nodes[head].next_cached = Some(tail);
        self.nodes[tail].prev_cached = Some(head);

        self.cache_size = 0;
        self.buffers_on_hand = 0;

        // Disk cache file: `<temp>/ghidra<N>.cache`.
        self.cache_file_path = new_cache_path();
        self.cache_file = Some(BufferFile::create(&self.cache_file_path, self.buffer_size)?);
        self.cache_index_provider = IndexProvider::new();

        // BufferMgr.java:261-267 — parameters live in the cache file.
        let params: Vec<(String, i32)> = match &self.source {
            Some(src) => src
                .param_names()
                .into_iter()
                .filter_map(|n| src.get_param(&n).map(|v| (n, v)))
                .collect(),
            None => Vec::new(),
        };
        if !params.is_empty() {
            let cache = match self.cache_file.as_mut() {
                Some(c) => c,
                None => return Err(BmError::io("Cache file closed")),
            };
            for (name, value) in params {
                cache.set_param(&name, value)?;
            }
        }

        self.reset_cache_stats();
        Ok(())
    }

    /// `BufferMgr.dispose()` / `dispose(false)` — full teardown, idempotent.
    /// The cache file is always deleted (BufferMgr.java:414-430).
    ///
    /// A page still handed out as a zero-copy view is a caller bug: the plane
    /// lives in `views`, so tearing the manager down frees the memory the caller
    /// was given a pointer into. The teardown still runs — the cache file, the
    /// source handle and the `SHARED_PATHS` registration must be released even
    /// when the caller is faulty, and a `Drop` cannot report — but the misuse is
    /// *reported* instead of being swallowed, so an FFI caller sees
    /// `GN_E_ILLEGAL_STATE` rather than silently keeping a dangling
    /// `MemorySegment`. `corrupted_state` is left untouched and `lock_count`
    /// ends at zero, exactly like the ordinary teardown.
    pub fn try_dispose(&mut self) -> BmResult<()> {
        if self.disposed {
            return Ok(());
        }
        // `min()` keeps the reported id deterministic across runs; `HashMap`
        // iteration order would make the message (and any test asserting on it)
        // depend on the hasher seed.
        let unreleased_view = self.views.keys().copied().min();
        self.disposed = true;
        // A disposed manager is no longer open on its source file, so release
        // the SHARED_PATHS registration now instead of waiting for the `Bm` to
        // drop. Other owners keep a strong `Arc<Mutex<Bm>>` alive (the
        // thread-local OpJournal pool keeps the last manager used), and a
        // registration that outlives disposal makes the next manager opening
        // the same file see `shared_handle_count() > 1` — which makes
        // NativeTableStorage fall back to the Java table.
        self.share = None;
        self.has_non_undoable_changes = false;
        self.pinned.clear();
        self.pin_epoch = self.pin_epoch.wrapping_add(1);
        self.delete_cache_file();
        if let Some(mut src) = self.source.take() {
            if !src.is_read_only() {
                let _ = src.close();
            }
        }
        self.buffer_table.clear();
        self.checkpoint_heads.clear();
        self.redo_checkpoint_heads.clear();
        self.current_checkpoint_head = None;
        self.baseline_checkpoint_head = 0;
        // Open chained-buffer handles go with the nodes they point at. Unlike a
        // view there is nothing to report: a `ChainedBuffer` holds no raw
        // pointer, has no `Drop`, and every write it made already went through
        // `release_buffer`, so dropping the handles only frees their id tables.
        // A later `gn_chained_*` call on the same manager fails in `with_bm`
        // with `GN_E_CLOSED` before it can reach a stale id.
        self.chained_handles.clear();
        self.nodes.clear();
        self.pooled_planes.clear();
        // Views last: their planes are the only memory a caller was given a raw
        // pointer into, so they are released only after everything else is torn
        // down, and a live one is reported (see `unreleased_view`).
        self.views.clear();
        self.cache_head = 0;
        self.cache_tail = 0;
        self.lock_count = 0;
        match unreleased_view {
            Some(id) => Err(BmError::illegal_state(format!("Buffer in use: {}", id))),
            None => Ok(()),
        }
    }

    /// Infallible form of [`Bm::try_dispose`], used by `Drop` and by callers
    /// that cannot report. Misuse (a live zero-copy view) is not observable
    /// here; use `try_dispose` when the verdict matters.
    pub fn dispose(&mut self) {
        let _ = self.try_dispose();
    }

    /* -------------------------------------------------------------- *
     * Open `ChainedBuffer` handles (C1, M1)
     * -------------------------------------------------------------- */

    /// Register a freshly created chain under the id of its first node
    /// (`gn_chained_create`).
    ///
    /// The creator is the first owner (`refs = 1`). Java creates the object and
    /// hands it to exactly one caller, so a live entry under a freshly allocated
    /// id would mean the index provider handed out an id that is still open —
    /// refused rather than silently shared. An expired entry (its chain was
    /// freed under it) is replaced: the ids it describes are gone, this chain is
    /// a new one.
    pub fn chained_register(&mut self, chained: ChainedBuffer) -> BmResult<i32> {
        let id = chained.get_id();
        if id < 0 {
            return Err(BmError::illegal_state("Invalid Buffer"));
        }
        if let Some(existing) = self.chained_handles.get(&id) {
            if !existing.expired && existing.epoch == self.chained_epoch {
                return Err(BmError::illegal_state(format!(
                    "Chained buffer in use: {}",
                    id
                )));
            }
        }
        let epoch = self.chained_epoch;
        self.chained_handles.insert(
            id,
            ChainedHandle {
                chained,
                refs: 1,
                epoch,
                expired: false,
            },
        );
        Ok(id)
    }

    /// Add one owner to an already open chain (`gn_chained_open` on an id that
    /// is open). Returns `false` when there is no live handle, so the caller
    /// builds a fresh one from the pages.
    ///
    /// Java never closes a `ChainedBuffer`, and nothing stops two objects from
    /// being built over one id; native must follow that model or `gn_chained_open`
    /// would fail on the second one. Both owners share the handle's id tables,
    /// which is safe precisely because neither can diverge from the other.
    pub fn chained_ref(&mut self, id: i32) -> bool {
        let stale = match self.chained_handles.get(&id) {
            Some(handle) => handle.expired || handle.epoch != self.chained_epoch,
            None => return false,
        };
        if stale {
            // Dropped here, not returned as an error: this is an `open`, and a
            // stale entry must not stop the caller from reading the pages.
            self.chained_handles.remove(&id);
            return false;
        }
        if let Some(handle) = self.chained_handles.get_mut(&id) {
            handle.refs += 1;
        }
        true
    }

    /// Number of open chained-buffer handles (diagnostics / tests).
    pub fn chained_handle_count(&self) -> usize {
        self.chained_handles.len()
    }

    /// Number of owners of handle `id` (0 when it is not open).
    pub fn chained_ref_count(&self, id: i32) -> u32 {
        self.chained_handles
            .get(&id)
            .map(|handle| handle.refs)
            .unwrap_or(0)
    }

    /// `Bm`-level epoch the handles are compared against.
    pub fn chained_epoch(&self) -> u64 {
        self.chained_epoch
    }

    /// Every open handle's id tables may now be stale: some operation freed or
    /// reassigned buffer ids behind their backs.
    fn bump_chained_epoch(&mut self) {
        self.chained_epoch = self.chained_epoch.wrapping_add(1);
        // Nobody holds a handle today, so nothing to check; the bump is the
        // whole record. `u64` wraps only after 2^64 invalidating operations, at
        // which point a handle opened at epoch 0 would be accepted again — that
        // is 5.8e11 years of undos per second, so the wrap is not defended.
    }

    /// Buffer id `id` was freed from the outside: expire every open chain that
    /// addresses it.
    ///
    /// One id at a time, not a global epoch bump: `delete_buffer` is called once
    /// per node by a chain delete, and invalidating every handle each time would
    /// make an unrelated `close`/`length` fail for no reason. The lookup is the
    /// chain's own id tables (`ChainedBuffer::owns_id`), which is why the root
    /// *and* a freed data/index node count — a freed id can be reallocated to a
    /// foreign page, and the cached table would then read or write somebody
    /// else's bytes instead of failing.
    ///
    /// Called from the one place where a single id becomes free
    /// (`release_buffer_inner` with `empty`, which is the tail of
    /// `delete_buffer`); bulk invalidations bump [`Bm::chained_epoch`] instead.
    fn chained_expire_point(&mut self, id: i32) {
        for handle in self.chained_handles.values_mut() {
            if handle.chained.owns_id(id) {
                handle.expired = true;
            }
        }
    }

    /// Run `f` with the open handle `id`, which is taken out of the registry for
    /// the duration so `f` can hold `&mut Bm` **and** `&mut ChainedBuffer` at the
    /// same time — the chain's read/write paths need both.
    ///
    /// The handle goes back on every path, so a call that fails (bad range,
    /// corrupt node) leaves the chain exactly as usable as before. An id that is
    /// not open is `IllegalState`, which is what a closed or never-opened handle
    /// reports.
    ///
    /// A handle whose id tables may no longer describe this chain is **not**
    /// repaired: it is dropped from the registry and the call fails with
    /// `Chained buffer handle expired: <id>`. That is the only honest answer —
    /// `length` would otherwise keep returning the old size and `get`/`put`
    /// would address freed or reused nodes, i.e. silently read or write the wrong
    /// pages. Dropping it makes the failure recoverable: the caller reopens the
    /// id and gets a handle built from the current pages.
    pub fn with_chained<T>(
        &mut self,
        id: i32,
        f: impl FnOnce(&mut Bm, &mut ChainedBuffer) -> BmResult<T>,
    ) -> BmResult<T> {
        let mut handle = match self.chained_handles.remove(&id) {
            Some(handle) => handle,
            None => {
                return Err(BmError::illegal_state(format!(
                    "Chained buffer not open: {}",
                    id
                )))
            }
        };
        if handle.expired || handle.epoch != self.chained_epoch {
            return Err(BmError::illegal_state(format!(
                "Chained buffer handle expired: {}",
                id
            )));
        }
        let result = f(self, &mut handle.chained);
        self.chained_handles.insert(id, handle);
        result
    }

    /// Mark an open handle as no longer describing a chain.
    ///
    /// `append` frees the source chain's nodes and leaves its head id pointing at
    /// nothing, so the kernel must not keep serving reads from the tables it
    /// still holds. Marking it expired makes every later call fail like an
    /// external delete does — the shell then drops its object, which is exactly
    /// the Java state (`firstBufferId == -1`, both tables null).
    pub fn chained_absorb(&mut self, id: i32) {
        if let Some(handle) = self.chained_handles.get_mut(&id) {
            handle.expired = true;
        }
    }

    /// Drop one owner of the handle; the last one removes it (Java `ChainedBuffer`
    /// has no close, but the shell's `dispose` needs one).
    ///
    /// Only the registry entry goes away — every write already went through
    /// `release_buffer`, so the chain on disk is complete and the id can be
    /// reopened. Idempotent: an id that is not open is not an error. A stale
    /// handle is dropped outright (there is nothing left to release).
    pub fn chained_close(&mut self, id: i32) {
        let stale = match self.chained_handles.get(&id) {
            Some(handle) => handle.expired || handle.epoch != self.chained_epoch,
            None => return,
        };
        if stale {
            self.chained_handles.remove(&id);
            return;
        }
        let mut last = false;
        if let Some(handle) = self.chained_handles.get_mut(&id) {
            handle.refs = handle.refs.saturating_sub(1);
            last = handle.refs == 0;
        }
        if last {
            self.chained_handles.remove(&id);
        }
    }

    /// Delete the whole chain (Java `ChainedBuffer.delete()`) and drop its
    /// handle.
    ///
    /// Each node goes through `delete_buffer`, so the deletion is checkpointed
    /// like the Java `deleteBuffer` loop and an `undo` brings the chain back.
    /// On failure the handle goes back with its owner count intact: the chain is
    /// only partly deleted (`delete` frees data nodes first, index nodes last),
    /// so the caller must be able to retry or leak the remainder deliberately.
    ///
    /// **Delete wins over owners.** Java's `delete()` destroys the chain for
    /// everybody — the other `ChainedBuffer` objects built over the id keep their
    /// now-meaningless ids and fail on their next read. Leaving the handle
    /// registered with `refs - 1` would instead keep a chain that no longer
    /// exists addressable, which is the silent-wrong-pages mode this whole epoch
    /// machinery exists to prevent. The observable consequence is that the other
    /// owners get `Chained buffer not open: <id>` (state error, retryable by
    /// reopening — which fails on the freed first node) rather than a partial
    /// chain.
    pub fn chained_delete(&mut self, id: i32) -> BmResult<()> {
        let mut handle = match self.chained_handles.remove(&id) {
            Some(handle) => handle,
            None => {
                return Err(BmError::illegal_state(format!(
                    "Chained buffer not open: {}",
                    id
                )))
            }
        };
        if handle.expired || handle.epoch != self.chained_epoch {
            return Err(BmError::illegal_state(format!(
                "Chained buffer handle expired: {}",
                id
            )));
        }
        match handle.chained.delete(self) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.chained_handles.insert(id, handle);
                Err(e)
            }
        }
    }

    /// Read `len` bytes of chain `id` into the zero-copy plane of the page
    /// `plane_id` (`gn_chained_get_into`, C1 M1).
    ///
    /// `plane_id` must be a page the caller already holds as a view
    /// ([`Bm::create_buffer_view`] / [`Bm::pin_buffer_view`]). The plane is moved
    /// out of `views` for the duration and put back on every path, so the pointer
    /// the caller was given stays valid, the node stays locked and the page stays
    /// as dirty as it was. Nothing here releases the page: `unpin_buffer_view`
    /// still owns the dirty/unpin accounting, so a write that lands through this
    /// entry is checkpointed exactly like one that went through `put`.
    pub fn chained_get_into(
        &mut self,
        id: i32,
        offset: i32,
        plane_id: i32,
        dst_offset: i32,
        len: i32,
    ) -> BmResult<()> {
        let plane_len = match self.views.get(&plane_id) {
            Some(plane) => plane.len(),
            None => {
                return Err(BmError::illegal_state(format!(
                    "Invalid buffer: {}",
                    plane_id
                )))
            }
        };
        // The destination range is checked before anything leaves `self`, and the
        // chain range is checked by `get_into` before it writes a byte, so a bad
        // request leaves the view, the handle and the lock count exactly as they
        // were (the plane goes back into `views` on that error path).
        let start = dst_offset as i64;
        let end = start + len as i64;
        if dst_offset < 0 || len < 0 || end > plane_len as i64 {
            return Err(BmError::illegal_arg("Bad buffer size"));
        }
        let (start, end) = (start as usize, end as usize);
        let mut plane = match self.views.remove(&plane_id) {
            Some(plane) => plane,
            None => {
                return Err(BmError::illegal_state(format!(
                    "Invalid buffer: {}",
                    plane_id
                )))
            }
        };
        let result = self.with_chained(id, |m, chained| {
            chained.get_into(m, offset, &mut plane[start..end])
        });
        self.views.insert(plane_id, plane);
        result
    }

    fn delete_cache_file(&mut self) {
        if let Some(mut f) = self.cache_file.take() {
            let _ = f.close();
            let _ = f.delete();
        }
        if !self.cache_file_path.as_os_str().is_empty() && self.cache_file_path.exists() {
            let _ = fs::remove_file(&self.cache_file_path);
        }
    }

    /* -------------------------------------------------------------- *
     * Simple accessors
     * -------------------------------------------------------------- */

    pub fn buffer_size(&self) -> i32 {
        self.buffer_size
    }

    /// Number of buffer planes the cache can ever grow to. Read-lease pin
    /// budgets are derived from this so a lease can never exhaust the manager.
    pub fn max_cache_pages(&self) -> usize {
        self.max_cache_size.max(1) as usize
    }

    #[cfg(test)]
    pub fn fail_next_dirty_release_after_io(&mut self) {
        self.fail_next_dirty_release_after_io = true;
    }

    #[cfg(test)]
    pub fn fail_next_delete_after_io(&mut self) {
        self.fail_next_delete_after_io = true;
    }

    pub fn lock_count(&self) -> i32 {
        self.lock_count
    }

    pub fn is_corrupted(&self) -> bool {
        self.corrupted_state
    }

    /// Sticky corruption flag (recon R8).
    pub fn set_corrupted_state(&mut self) {
        self.corrupted_state = true;
    }

    pub fn is_disposed(&self) -> bool {
        self.disposed
    }

    pub fn source_path(&self) -> Option<&Path> {
        self.source_path.as_deref()
    }

    /// Number of live native managers registered on this manager's source file
    /// (0 for an in-memory cache manager with no source file).
    pub fn shared_handle_count(&self) -> usize {
        self.share.as_ref().map_or(0, PathShare::handles)
    }

    /// True when another native manager is open on the same source file. A
    /// native table engine must not use its cross-operation image cache then:
    /// the two managers do not share a `mod_count`, so neither can observe the
    /// other's writes.
    pub fn is_shared(&self) -> bool {
        self.shared_handle_count() > 1
    }

    pub fn cache_file_path(&self) -> &Path {
        &self.cache_file_path
    }

    /// Read a user parameter from the manager's cache-file parameter table.
    pub fn get_parameter(&self, name: &str) -> Option<i32> {
        self.cache_file.as_ref()?.get_param(name)
    }

    /// Set a user parameter in the manager's cache-file parameter table.
    ///
    /// `save_as` serializes this table, matching `BufferMgr.setParameter`.
    pub fn set_parameter(&mut self, name: &str, value: i32) -> BmResult<()> {
        self.check_recovery_target()?;
        match self.cache_file.as_mut() {
            Some(cache) => Ok(cache.set_param(name, value)?),
            None => Err(BmError::closed("Cache file closed")),
        }
    }

    /// Set the explicit header parameter order supplied by the Java facade.
    pub fn set_parameter_order(&mut self, names: &[&str]) -> BmResult<()> {
        self.check_recovery_target()?;
        match self.cache_file.as_mut() {
            Some(cache) => {
                cache.set_param_order(names.iter().map(|name| (*name).to_owned()).collect());
                Ok(())
            }
            None => Err(BmError::closed("Cache file closed")),
        }
    }

    /// `IndexProvider.getIndexCount()` — logical extent, including free indexes.
    pub fn index_count(&self) -> i32 {
        self.index_provider.index_count()
    }

    /// Whether `id` names an allocated buffer index, excluding free and
    /// out-of-range indexes without pinning or loading the buffer.
    pub fn is_allocated(&self, id: i32) -> bool {
        id >= 0 && id < self.index_provider.index_count() && !self.index_provider.is_free(id)
    }

    /// `getAllocatedBufferCount()` (BufferMgr.java:2114).
    pub fn allocated_count(&self) -> i32 {
        self.index_provider.index_count() - self.index_provider.free_index_count()
    }

    /// `getFreeBufferCount()` (BufferMgr.java:2118).
    pub fn free_count(&self) -> i32 {
        self.index_provider.free_index_count()
    }

    /// `getMaxUndos()` (BufferMgr.java:597) — returns `maxCheckpoints`, which
    /// already carries the upstream `+1`.
    pub fn max_undos(&self) -> i32 {
        self.max_checkpoints
    }

    pub fn mod_count(&self) -> i64 {
        self.mod_count
    }

    /// Stamp of the current version of `id`, or `None` when the manager has no
    /// readable version for it. A page image cached outside BufferMgr is valid
    /// only while this value is unchanged. Unlike `mod_count`, the stamp is per
    /// page, so a write to another table's page does not invalidate this one.
    pub fn page_version(&self, id: i32) -> Option<u64> {
        // A pinned page cannot be replaced or dirty-released until the pin set
        // is flushed, so the version recorded at pin time stays valid and costs
        // one hash lookup instead of the two below.
        if let Some(version) = self.pinned.get(&id) {
            return Some(*version);
        }
        let head = self.table_get(id)?;
        let current = self.nodes[head].next_version?;
        Some(self.nodes[current].stamp)
    }

    /* ---- L1′ step 3: transaction-scoped page pins ---- */

    /// Enable transaction pinning with at most `limit` pages; `0` disables and
    /// flushes. The caller (a table session) sets this from its own switch.
    pub fn set_pin_limit(&mut self, limit: usize) -> BmResult<()> {
        self.pin_limit = limit;
        if limit == 0 {
            self.unpin_all();
        }
        Ok(())
    }

    pub fn pin_limit(&self) -> usize {
        self.pin_limit
    }

    pub fn pinned_count(&self) -> usize {
        self.pinned.len()
    }

    pub fn pin_epoch(&self) -> u64 {
        self.pin_epoch
    }

    /// Pin an already-cached page until the next flush. Never loads from the
    /// source file: pinning must not turn a cache hit into I/O. Returns true
    /// when the page is now pinned; false when pinning is disabled, the page is
    /// not cached, or the pin set is full.
    pub fn pin_buffer_cached(&mut self, id: i32) -> bool {
        if self.pin_limit == 0 {
            return false;
        }
        if self.pinned.contains_key(&id) {
            return true;
        }
        if self.pinned.len() >= self.pin_limit {
            return false;
        }
        let Ok(Some(node)) = self.get_cached_buffer_node(id) else {
            return false;
        };
        let nodes = &self.nodes[node];
        if nodes.locked || nodes.empty || nodes.buf_empty || nodes.buffer.is_none() {
            return false;
        }
        // Record the version this pin freezes. Only a readable version can be
        // pinned; an unversioned page keeps the per-operation path.
        let Some(current) = self.nodes[node].next_version else {
            return false;
        };
        let version = self.nodes[current].stamp;
        self.nodes[node].locked = true;
        self.lock_count += 1;
        self.pinned.insert(id, version);
        true
    }

    /// Release every transaction pin. Idempotent and safe at any boundary
    /// (checkpoint, undo, redo, save, close), so `lock_count` can return to zero.
    pub fn unpin_all(&mut self) {
        let ids: Vec<i32> = self.pinned.drain().map(|(id, _)| id).collect();
        for id in ids {
            // The pin was taken on the current version node, not the chain head.
            let node = self.get_cached_buffer_node(id).ok().flatten();
            if let Some(node) = node {
                if self.nodes[node].locked {
                    self.nodes[node].locked = false;
                    self.lock_count -= 1;
                }
            }
        }
        self.pin_epoch = self.pin_epoch.wrapping_add(1);
    }

    /// Drop one pin, used before handing its plane back to a write path.
    fn unpin_buffer(&mut self, id: i32) {
        if self.pinned.remove(&id).is_some() {
            let node = self.get_cached_buffer_node(id).ok().flatten();
            if let Some(node) = node {
                if self.nodes[node].locked {
                    self.nodes[node].locked = false;
                    self.lock_count -= 1;
                }
            }
            self.pin_epoch = self.pin_epoch.wrapping_add(1);
        }
    }

    /// JavaBufferMgr.java:1237 — `currentCheckpoint != 0 || currentCheckpointHead
    /// != null || hasNonUndoableChanges`.  The `!= 0` test is against the
    /// 0-based baseline id, so a fresh manager (currentCheckpoint == 0, no open
    /// checkpoint, nothing packed) reports `false`.
    pub fn is_changed(&self) -> bool {
        self.current_checkpoint != 0
            || self.current_checkpoint_head.is_some()
            || self.has_non_undoable_changes
    }

    pub fn modified_since_snapshot(&self) -> bool {
        self.modified_since_snapshot
    }

    /// Exposed for the S1 fidelity tests (BufferMgr.java:509/2059/473).
    pub fn has_non_undoable_changes(&self) -> bool {
        self.has_non_undoable_changes
    }

    pub fn cache_stats(&self) -> CacheStats {
        CacheStats {
            hits: self.cache_hits,
            misses: self.cache_misses,
            low_water: self.low_water_mark,
            cache_size: self.cache_size,
            buffers_on_hand: self.buffers_on_hand,
        }
    }

    /// BufferMgr.java:2079-2083.
    pub fn reset_cache_stats(&mut self) {
        self.cache_hits = 0;
        self.cache_misses = 0;
        self.low_water_mark = self.cache_size - 1;
    }

    /// BufferMgr.java:2085-2112.
    pub fn status_info(&self) -> String {
        let mut s = String::new();
        if self.corrupted_state {
            s.push_str("BufferMgr is Corrupt!\n");
        }
        s.push_str(&format!("Checkpoints: {}", self.current_checkpoint));
        if let Some(p) = &self.source_path {
            s.push_str(&format!("\n Source file: {}", p.display()));
        }
        s.push_str(&format!(
            "\n Cache file: {}",
            self.cache_file_path.display()
        ));
        s.push_str(&format!("\n Buffer size: {}", self.buffer_size));
        s.push_str(&format!("\n Cache size: {}", self.cache_size));
        s.push_str(&format!("\n Cache hits: {}", self.cache_hits));
        s.push_str(&format!("\n Cache misses: {}", self.cache_misses));
        s.push_str(&format!("\n Locked buffers: {}", self.lock_count));
        s.push_str(&format!(
            "\n Low water buffer count: {}",
            self.low_water_mark
        ));
        s.push('\n');
        s
    }

    /* -------------------------------------------------------------- *
     * Arena / list primitives (BufferNode.java list ops)
     * -------------------------------------------------------------- */

    fn new_node(&mut self, id: i32, checkpoint: i32) -> NodeId {
        let node = Node::new(id, checkpoint);
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    fn unlink_from_cache(&mut self, n: NodeId) {
        let prev = self.nodes[n].prev_cached.take();
        let next = self.nodes[n].next_cached.take();
        if let Some(p) = prev {
            self.nodes[p].next_cached = next;
        }
        if let Some(x) = next {
            self.nodes[x].prev_cached = prev;
        }
    }

    fn add_to_cache(&mut self, n: NodeId, head: NodeId) {
        self.nodes[n].prev_cached = Some(head);
        let next = self.nodes[head].next_cached;
        self.nodes[n].next_cached = next;
        if let Some(x) = next {
            self.nodes[x].prev_cached = Some(n);
        }
        self.nodes[head].next_cached = Some(n);
    }

    fn remove_from_checkpoint(&mut self, n: NodeId) {
        let prev = self.nodes[n].prev_in_checkpoint.take();
        let next = self.nodes[n].next_in_checkpoint.take();
        if let Some(p) = prev {
            self.nodes[p].next_in_checkpoint = next;
        }
        if let Some(x) = next {
            self.nodes[x].prev_in_checkpoint = prev;
        }
    }

    fn add_to_checkpoint(&mut self, n: NodeId, head: NodeId) {
        self.nodes[n].prev_in_checkpoint = Some(head);
        let next = self.nodes[head].next_in_checkpoint;
        self.nodes[n].next_in_checkpoint = next;
        if let Some(x) = next {
            self.nodes[x].prev_in_checkpoint = Some(n);
        }
        self.nodes[head].next_in_checkpoint = Some(n);
    }

    fn remove_from_version(&mut self, n: NodeId) {
        let prev = self.nodes[n].prev_version.take();
        let next = self.nodes[n].next_version.take();
        if let Some(p) = prev {
            self.nodes[p].next_version = next;
        }
        if let Some(x) = next {
            self.nodes[x].prev_version = prev;
        }
    }

    fn add_to_version(&mut self, n: NodeId, head: NodeId) {
        self.nodes[n].prev_version = Some(head);
        let next = self.nodes[head].next_version;
        self.nodes[n].next_version = next;
        if let Some(x) = next {
            self.nodes[x].prev_version = Some(n);
        }
        self.nodes[head].next_version = Some(n);
    }

    fn table_get(&self, id: i32) -> Option<NodeId> {
        if id < 0 {
            return None;
        }
        self.buffer_table.get(id as usize).and_then(|v| *v)
    }

    /// Whether buffer `id` is still in use. A table root id that undo freed
    /// must not be followed any more (G2/A10).
    pub fn has_buffer(&self, id: i32) -> bool {
        self.table_get(id).is_some()
    }

    fn table_put(&mut self, id: i32, node: NodeId) {
        if id < 0 {
            return;
        }
        let idx = id as usize;
        if self.buffer_table.len() <= idx {
            self.buffer_table.resize(idx + 1, None);
        }
        self.buffer_table[idx] = Some(node);
    }

    fn table_remove(&mut self, id: i32) {
        if id < 0 {
            return;
        }
        if let Some(slot) = self.buffer_table.get_mut(id as usize) {
            *slot = None;
        }
    }

    /* -------------------------------------------------------------- *
     * Cache mechanics (BufferMgr.java:607-670 / 911-985)
     * -------------------------------------------------------------- */

    /// `getCacheBuffer()`.
    fn get_cache_buffer(&mut self) -> BmResult<Vec<u8>> {
        if self.cache_size < self.max_cache_size {
            self.cache_size += 1;
            self.low_water_mark = self.cache_size;
            return Ok(vec![0u8; self.buffer_size.max(0) as usize]);
        }

        if let Some(buf) = self.free_buffers.pop() {
            self.buffers_on_hand -= 1;
            if self.buffers_on_hand < self.low_water_mark {
                self.low_water_mark = self.buffers_on_hand;
            }
            return Ok(buf);
        }

        // Walk back from the tail for a page that can be evicted. A page handed
        // out as a zero-copy view is `locked` and its plane lives in `views`, so
        // it must never be chosen here: the caller is reading and writing it.
        let mut cursor = self.cache_tail;
        while let Some(old) = self.nodes[cursor].prev_cached {
            if self.nodes[old].id == HEAD {
                break;
            }
            cursor = old;
            if self.nodes[old].locked || self.nodes[old].buffer.is_none() {
                continue;
            }
            // BufferMgr.java:631-636: unload the oldest buffer, then return its
            // bytes to the caller and unlink it from the memory cache.
            self.unload_cached_node(old)?;
            if let Some(buf) = self.take_from_cache(old) {
                return Ok(buf);
            }
        }
        // Every cached page is live: locked by a caller, or pinned as a zero-copy
        // view. Same answer as the copy path gave when no plane could be found.
        Err(BmError::io("Out of cache buffer space"))
    }

    /// `removeFromCache(node)` (BufferMgr.java:644-654) — unlinks and drops the
    /// bytes, accounting only when a buffer was actually attached.  Returns the
    /// bytes so callers that must keep them (`getBuffer`) can hand them to the
    /// caller instead of discarding them.
    fn take_from_cache(&mut self, n: NodeId) -> Option<Vec<u8>> {
        if self.nodes[n].buffer.is_none() {
            return None;
        }
        self.unlink_from_cache(n);
        let buf = self.nodes[n].buffer.take();
        self.buffers_on_hand -= 1;
        if self.buffers_on_hand < self.low_water_mark {
            self.low_water_mark = self.buffers_on_hand;
        }
        buf
    }

    /// `returnToCache(node, buf)`.
    fn return_to_cache(&mut self, n: NodeId, buf: Vec<u8>) -> BmResult<()> {
        if self.nodes[n].buffer.is_some() {
            return Err(BmError::illegal_state("Invalid buffer state"));
        }
        self.nodes[n].buffer = Some(buf);
        let head = self.cache_head;
        self.add_to_cache(n, head);
        self.buffers_on_hand += 1;
        Ok(())
    }

    /// Java `returnFreeBuffer(DataBuffer)`.
    fn return_free_buffer(&mut self, buf: Vec<u8>) {
        self.free_buffers.push(buf);
    }

    /// Keep `buf` for reuse by the next [`Bm::release_buffer`] (see
    /// [`MAX_POOLED_PLANES`]).  Planes of any other size are simply dropped.
    pub(crate) fn pool_plane(&mut self, buf: Vec<u8>) {
        if buf.len() == self.buffer_size.max(0) as usize
            && self.pooled_planes.len() < MAX_POOLED_PLANES
        {
            self.pooled_planes.push(buf);
        }
    }

    /// `data` copied into a plane of exactly `data.len()` bytes — a pooled plane
    /// when one is available, a fresh allocation otherwise.  This is the single
    /// copy `release_buffer` makes; the FFI layer no longer copies on its side.
    fn plane_from(&mut self, data: &[u8]) -> Vec<u8> {
        if let Some(buf) = self.pending_owned_plane.take() {
            return buf;
        }
        match self.pooled_planes.pop() {
            Some(mut buf) if buf.len() == data.len() => {
                buf.copy_from_slice(data);
                buf
            }
            _ => data.to_vec(),
        }
    }

    fn cache_write(&mut self, n: NodeId, index: i32) -> BmResult<()> {
        let id = self.nodes[n].id;
        let empty = self.nodes[n].buf_empty;
        // Borrow the plane instead of cloning it: `nodes` and `cache_file` are
        // disjoint fields, so the immutable borrow of the node and the mutable
        // borrow of the cache file coexist (no extra 4 KB copy per disk write).
        let data = self.nodes[n].buffer.as_deref();
        match self.cache_file.as_mut() {
            Some(cf) => cf.put_buffer(index, id, empty, data)?,
            None => return Err(BmError::io("Cache file closed")),
        }
        Ok(())
    }

    /// `unloadCachedNode(node)`.
    fn unload_cached_node(&mut self, n: NodeId) -> BmResult<()> {
        if self.nodes[n].buffer.is_none() {
            return Err(BmError::illegal_state("Invalid buffer state"));
        }
        let existing = self.nodes[n].disk_cache_index;
        if existing < 0 {
            let idx = self.cache_index_provider.allocate_index();
            self.nodes[n].disk_cache_index = idx;
            self.cache_write(n, idx)?;
        } else if self.nodes[n].is_dirty {
            self.cache_write(n, existing)?;
        }
        self.nodes[n].is_dirty = false;
        Ok(())
    }

    /// `loadCachedNode(node)`.
    fn load_cached_node(&mut self, n: NodeId) -> BmResult<()> {
        if self.nodes[n].buffer.is_none() {
            if self.nodes[n].locked || self.nodes[n].empty {
                return Err(BmError::io("Invalid or locked buffer"));
            }
            let idx = self.nodes[n].disk_cache_index;
            if idx < 0 {
                return Err(BmError::io("Invalid or locked buffer"));
            }
            let mut buf = self.get_cache_buffer()?;
            let info: BufInfo = match self.cache_file.as_mut() {
                Some(cf) => match cf.get_buffer(idx, &mut buf) {
                    Ok(i) => i,
                    Err(e) => {
                        self.return_free_buffer(buf);
                        return Err(BmError::from(e));
                    }
                },
                None => {
                    self.return_free_buffer(buf);
                    return Err(BmError::io("Cache file closed"));
                }
            };
            self.nodes[n].buf_empty = info.empty;
            self.return_to_cache(n, buf)?;
            self.cache_misses += 1;
        } else {
            let head = self.cache_head;
            if self.nodes[n].prev_cached != Some(head) {
                self.unlink_from_cache(n);
                self.add_to_cache(n, head);
            }
            self.cache_hits += 1;
        }
        Ok(())
    }

    /* -------------------------------------------------------------- *
     * Node creation (BufferMgr.java:850-904)
     * -------------------------------------------------------------- */

    /// `createNewBufferNode(id, checkpointHead, versionHead)`.
    fn create_new_buffer_node(
        &mut self,
        id: i32,
        checkpoint_head: NodeId,
        version_head: Option<NodeId>,
    ) -> NodeId {
        let checkpoint = self.nodes[checkpoint_head].checkpoint;
        let node = self.new_node(id, checkpoint);
        self.add_to_checkpoint(node, checkpoint_head);
        match version_head {
            None => {
                self.create_new_buffer_list(id, node);
            }
            Some(head) => self.add_to_version(node, head),
        }
        node
    }

    /// `createNewBufferList(id, node)`.
    fn create_new_buffer_list(&mut self, id: i32, node: NodeId) -> NodeId {
        let head = self.new_node(HEAD, -1);
        let tail = self.new_node(TAIL, -1);
        self.nodes[head].next_version = Some(node);
        self.nodes[node].prev_version = Some(head);
        self.nodes[node].next_version = Some(tail);
        self.nodes[tail].prev_version = Some(node);
        self.table_put(id, head);
        head
    }

    /// `getCachedBufferNode(id)` — the head of the version list is always the
    /// current version (invariant I4).
    fn get_cached_buffer_node(&self, id: i32) -> BmResult<Option<NodeId>> {
        if self.disposed {
            return Err(BmError::closed("Buffer manager is closed"));
        }
        Ok(self
            .table_get(id)
            .and_then(|head| self.nodes[head].next_version))
    }

    /// `getBufferNode(id, load)`.
    fn get_buffer_node(&mut self, id: i32, load: bool) -> BmResult<NodeId> {
        if let Some(node) = self.get_cached_buffer_node(id)? {
            if self.nodes[node].locked {
                return Err(BmError::io(format!("Locked buffer: {}", id)));
            }
            if load {
                self.load_cached_node(node)?;
            }
            return Ok(node);
        }

        // First request for this buffer: read it from the source file.
        if self.source.is_none() {
            return Err(BmError::io("Invalid buffer"));
        }
        let mut buf = self.get_cache_buffer()?;
        let read = {
            let src = match self.source.as_mut() {
                Some(s) => s,
                None => {
                    self.return_free_buffer(buf);
                    return Err(BmError::io("Invalid buffer"));
                }
            };
            src.get_buffer(id, &mut buf)
        };
        let info: BufInfo = match read {
            Ok(i) => i,
            Err(e) => {
                self.return_free_buffer(buf);
                return Err(BmError::from(e));
            }
        };

        let baseline = self.baseline_checkpoint_head;
        let node = self.create_new_buffer_node(id, baseline, None);
        self.nodes[node].buf_empty = info.empty;
        self.return_to_cache(node, buf)?;
        Ok(node)
    }

    /* -------------------------------------------------------------- *
     * §2.1 buffer plane
     * -------------------------------------------------------------- */

    /// `getBuffer(int id)` — the returned bytes are owned by the caller until
    /// `release_buffer` gives them back (recon R1).
    pub fn get_buffer(&mut self, id: i32) -> BmResult<Vec<u8>> {
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        if id < 0 || id >= self.index_provider.index_count() {
            return Err(BmError::illegal_arg("Buffer index out of range"));
        }
        if self.index_provider.is_free(id) {
            return Err(BmError::io(format!("Invalid buffer: {}", id)));
        }
        // A pinned page is released before its plane is handed to a write path;
        // reads normally never reach here because the image store serves them.
        self.unpin_buffer(id);
        let node = self.get_buffer_node(id, true)?;
        if self.nodes[node].empty || self.nodes[node].buf_empty || self.nodes[node].buffer.is_none()
        {
            return Err(BmError::io(format!("Invalid buffer: {}", id)));
        }
        // Invariant I3: a buffer from an older checkpoint must be flushed to the
        // disk cache before its bytes leave the manager.
        if self.nodes[node].checkpoint != self.current_checkpoint
            || self.current_checkpoint_head.is_none()
        {
            self.unload_cached_node(node)?;
        }
        let buf = match self.take_from_cache(node) {
            Some(b) => b,
            None => return Err(BmError::io(format!("Invalid buffer: {}", id))),
        };
        self.nodes[node].locked = true;
        self.lock_count += 1;
        Ok(buf)
    }

    /// [`Bm::get_buffer`], with the bytes copied straight into the caller's
    /// plane instead of handed over as an owned `Vec`.
    ///
    /// The plane that carried the bytes out of the memory cache is pooled
    /// (`pooled_planes`) once it has been copied out, so the matching
    /// [`Bm::release_buffer`] fills that same plane back in: the steady-state
    /// get/release cycle allocates no memory and copies the payload exactly
    /// twice (cache -> caller here, caller -> cache on release).
    pub fn copy_buffer_into(&mut self, id: i32, dst: &mut [u8]) -> BmResult<()> {
        let buf = self.get_buffer(id)?;
        if buf.len() != dst.len() {
            self.pool_plane(buf);
            return Err(BmError::illegal_arg("Bad buffer size"));
        }
        dst.copy_from_slice(&buf);
        self.pool_plane(buf);
        Ok(())
    }

    /// `createBuffer()` — returns the new id and its (dirty, non-empty) bytes.
    /// Reused buffers keep their previous content, exactly like Java.
    pub fn create_buffer(&mut self) -> BmResult<(i32, Vec<u8>)> {
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        let id = self.index_provider.allocate_index();
        let mut reused: Option<Vec<u8>> = None;
        if let Some(node) = self.get_cached_buffer_node(id)? {
            reused = self.take_from_cache(node);
            self.nodes[node].locked = true;
        }
        let buf = match reused {
            Some(b) => b,
            None => self.get_cache_buffer()?,
        };
        self.lock_count += 1;
        Ok((id, buf))
    }

    /// `createBuffer()` handed out as a zero-copy view: the new buffer id and a
    /// pointer to its page in the cache. The page stays `locked` and its plane
    /// lives in `views` until [`Bm::unpin_buffer_view`] releases it. Reused
    /// buffers keep their previous content, exactly like Java.
    pub fn create_buffer_view(&mut self) -> BmResult<(i32, *mut u8, usize)> {
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        // Everything up to `allocate_index` is checked on the index the allocator
        // *would* hand out (`peek_index`), so a rejected call cannot drop an id
        // out of the free list (`set_free_index_list` can recycle a viewed id).
        let id = self.index_provider.peek_index();
        if self.views.contains_key(&id) {
            return Err(BmError::illegal_state(format!("Buffer in use: {}", id)));
        }
        let reused = self.get_cached_buffer_node(id)?;
        if let Some(node) = reused {
            // `views` and `pinned` are the two legitimate owners of a page whose
            // plane is out, and a page with *no* plane is the ordinary state of a
            // clean page the memory cache evicted: `get_cache_buffer` unloads the
            // page into the disk cache before it takes the bytes
            // (BufferMgr.java:631-636), which leaves `buffer == None`,
            // `locked == false` and `diskCacheIndex >= 0`. Neither is a reason to
            // refuse the recycle — `createBuffer` reuses an allocated id
            // unconditionally and only asks `getCacheBuffer()` for a plane when
            // the node has none (JavaBufferMgr.java:1021-1036), which is exactly
            // what the fallback below does.
            //
            // A page that is `locked` with no pin and no view, by contrast, is a
            // page whose plane went out and never came back (or whose id was
            // freed twice): handing that same node to a view would leave two
            // owners of one page, and the first owner's release would then trip
            // the `views` guard in `release_clean_buffer` /
            // `release_dirty_buffer` and poison the manager with a sticky
            // corruption. Refused here, before any state changes.
            //
            // A *pinned* page is not refused: `createBuffer` reuses a recycled id
            // unconditionally, and `Bm::get_buffer` already drops the pin of the
            // page it hands to a write path. Refusing here surfaced as
            // `IOException: Invalid buffer state` out of `Table.putRecord` while
            // the analysis pinned btree pages (`engine.rs` `pin_buffer_cached`) —
            // a spurious failure, not a real inconsistency.
            if !self.pinned.contains_key(&id) && self.nodes[node].locked {
                return Err(BmError::illegal_state("Invalid buffer state"));
            }
        }
        // The recycled id takes the page over, so a transaction pin on it gives
        // way — same semantics as `get_buffer` for a write path.
        self.unpin_buffer(id);
        let mut plane: Option<Vec<u8>> = None;
        if let Some(node) = reused {
            plane = self.take_from_cache(node);
            self.nodes[node].locked = true;
        }
        let mut plane = match plane {
            Some(b) => b,
            None => self.get_cache_buffer()?,
        };
        // Last step that can still be reached with a valid state: the id is only
        // consumed once its page is in hand.
        let id = self.index_provider.allocate_index();
        self.lock_count += 1;
        let ptr = plane.as_mut_ptr();
        let len = plane.len();
        self.views.insert(id, plane);
        Ok((id, ptr, len))
    }

    /// `getBuffer(id)` handed out as a zero-copy view: give the caller the page
    /// bytes in place, shaped like [`Bm::get_buffer`] (checkpoint loaded, node
    /// locked) except that a transaction pin is refused instead of dropped. The
    /// page stays `locked` and out of the eviction scan until
    /// [`Bm::unpin_buffer_view`].
    pub fn pin_buffer_view(&mut self, id: i32) -> BmResult<(*mut u8, usize, bool)> {
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        if id < 0 || id >= self.index_provider.index_count() {
            return Err(BmError::illegal_arg("Buffer index out of range"));
        }
        if self.index_provider.is_free(id) {
            return Err(BmError::io(format!("Invalid buffer: {}", id)));
        }
        if self.views.contains_key(&id) {
            return Err(BmError::illegal_state(format!("Buffer in use: {}", id)));
        }
        // `getBuffer` drops the transaction pin of the page it hands to a write
        // path (`Bm::get_buffer`). A *view* must not: the pin belongs to the
        // transaction reader that took it (see `Bm::pin_buffer_cached`), and
        // unlocking the node behind its back would let the plane be evicted or
        // rewritten under it. The caller is asking for two owners of one plane,
        // so the request is refused before any state changes and the pin stays.
        // The message names the id and the owner class, so it is distinguishable
        // from the generic `Invalid buffer state` the ledger checks report.
        if self.pinned.contains_key(&id) {
            return Err(BmError::illegal_state(format!("Buffer pinned: {}", id)));
        }
        let node = self.get_buffer_node(id, true)?;
        if self.nodes[node].empty || self.nodes[node].buf_empty {
            return Err(BmError::io(format!("Invalid buffer: {}", id)));
        }
        // Invariant I3: a buffer from an older checkpoint must be flushed to the
        // disk cache before its bytes leave the manager.
        if self.nodes[node].checkpoint != self.current_checkpoint
            || self.current_checkpoint_head.is_none()
        {
            self.unload_cached_node(node)?;
        }
        let mut plane = match self.take_from_cache(node) {
            Some(b) => b,
            None => return Err(BmError::io(format!("Invalid buffer: {}", id))),
        };
        let empty = self.nodes[node].buf_empty;
        self.nodes[node].locked = true;
        self.lock_count += 1;
        let ptr = plane.as_mut_ptr();
        let len = plane.len();
        self.views.insert(id, plane);
        Ok((ptr, len, empty))
    }

    /// Release a page handed out by [`Bm::pin_buffer_view`] or
    /// [`Bm::create_buffer_view`]. `data` is set only when the caller had to
    /// materialise the page into an array (Java `DataBuffer.getData()`); those
    /// bytes are copied back once before the page is released. With `data` unset
    /// the page already holds the caller's writes, so no copy happens at all.
    pub fn unpin_buffer_view(
        &mut self,
        id: i32,
        data: Option<&[u8]>,
        dirty: bool,
        empty: bool,
    ) -> BmResult<()> {
        // Shape before state: a caller that materialised the page into a wrongly
        // sized array must be able to retry with the right one, so nothing is
        // pooled, the view stays in `views` and no counter moves. This check has
        // to stay *outside* the corruption wrapper below — a wrong argument is
        // not a damaged ledger.
        if let (Some(src), Some(plane)) = (data, self.views.get(&id)) {
            if plane.len() != src.len() {
                return Err(BmError::illegal_arg("Bad buffer size"));
            }
        }
        match self.unpin_buffer_view_inner(id, data, dirty, empty) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.handle_corruption_exception(e)),
        }
    }

    fn unpin_buffer_view_inner(
        &mut self,
        id: i32,
        data: Option<&[u8]>,
        dirty: bool,
        empty: bool,
    ) -> BmResult<()> {
        self.check_recovery_target()?;
        // Every check runs before the view is touched, so a refused call leaves
        // the page exactly as it was — plane in `views`, node locked, `lock_count`
        // matching — and the caller can retry. (Removing the view first and
        // failing afterwards pooled the plane while the lock stayed: the page was
        // locked forever with no way back.)
        let existing = self.get_cached_buffer_node(id)?;
        let view_len = match self.views.get(&id) {
            Some(plane) => plane.len(),
            None => return Err(BmError::illegal_state(format!("Invalid buffer: {}", id))),
        };
        if let Some(src) = data {
            // The length was validated at entry, before the view left `views`,
            // so this copy cannot be short.
            debug_assert_eq!(src.len(), view_len, "view shape rechecked at entry");
        }
        // Clean release: the page must still be locked with its plane out.
        let clean_node = if dirty {
            None
        } else {
            match existing {
                Some(n) if self.nodes[n].locked && self.nodes[n].buffer.is_none() => Some(n),
                _ => return Err(BmError::illegal_state("Invalid buffer state")),
            }
        };
        if dirty {
            if let Some(n) = existing {
                if !self.nodes[n].locked || self.nodes[n].buffer.is_some() {
                    return Err(BmError::illegal_state("Invalid buffer state"));
                }
            }
            // Dirty release: the same bookkeeping as `release_dirty_buffer`, with
            // the plane already at hand instead of coming in as a copy. A freshly
            // created buffer has no node yet, exactly like the copy path.
            if self.current_checkpoint_head.is_none() {
                self.start_checkpoint();
            }
            if let Some(n) = existing {
                if self.current_checkpoint != self.nodes[n].checkpoint
                    && self.nodes[n].prev_version.map(|h| self.nodes[h].id) != Some(HEAD)
                {
                    return Err(BmError::illegal_state("Head expected"));
                }
            }
        }
        let current_head = self.current_checkpoint_head;

        // Point of no return: from here the view is gone and the bookkeeping is
        // committed on the same path the copy-based release uses.
        let mut plane = match self.views.remove(&id) {
            Some(p) => p,
            None => return Err(BmError::illegal_state(format!("Invalid buffer: {}", id))),
        };
        if let Some(src) = data {
            plane.copy_from_slice(src);
        }
        if let Some(node) = clean_node {
            self.nodes[node].locked = false;
            self.lock_count -= 1;
            self.nodes[node].buf_empty = empty;
            return self.return_to_cache(node, plane);
        }
        self.mod_count += 1;
        self.modified_since_snapshot = true;
        let current_head = match current_head {
            Some(h) => h,
            None => {
                self.pool_plane(plane);
                return Err(BmError::illegal_state("Invalid buffer state"));
            }
        };
        let node = match existing {
            None => self.create_new_buffer_node(id, current_head, None),
            Some(n) => {
                if self.current_checkpoint != self.nodes[n].checkpoint {
                    let head = self.nodes[n].prev_version;
                    self.nodes[n].locked = false;
                    self.create_new_buffer_node(id, current_head, head)
                } else {
                    n
                }
            }
        };
        self.nodes[node].is_dirty = true;
        self.nodes[node].modified = true;
        self.nodes[node].empty = empty;
        self.nodes[node].buf_empty = empty;
        self.nodes[node].locked = false;
        // New bytes become current: any cached image of the previous version
        // must miss on its next lookup.
        self.page_clock += 1;
        self.nodes[node].stamp = self.page_clock;
        if empty {
            self.index_provider.free_index(id);
        }
        self.lock_count -= 1;
        self.return_to_cache(node, plane)
    }

    /// [`Bm::create_buffer`], with the bytes copied into the caller's plane (the
    /// plane is pooled exactly like in [`Bm::copy_buffer_into`]).
    pub fn create_buffer_into(&mut self, dst: &mut [u8]) -> BmResult<i32> {
        let (id, buf) = self.create_buffer()?;
        if buf.len() != dst.len() {
            self.pool_plane(buf);
            return Err(BmError::illegal_arg("Bad buffer size"));
        }
        dst.copy_from_slice(&buf);
        self.pool_plane(buf);
        Ok(id)
    }

    /// `releaseBuffer(DataBuffer buf)` — `dirty` / `empty` are decided by the
    /// caller from its `DataBuffer` (recon R2); the native side never
    /// re-derives them.
    /// Release a buffer whose page plane the caller already owns. The plane is
    /// moved into the cache as-is; `plane_from` consumes it instead of copying.
    pub(crate) fn release_buffer_owned(
        &mut self,
        id: i32,
        data: Vec<u8>,
        dirty: bool,
        empty: bool,
    ) -> BmResult<()> {
        self.pending_owned_plane = Some(data);
        let result = self.release_buffer(id, &[], dirty, empty);
        self.pending_owned_plane = None;
        result
    }

    pub fn release_buffer(
        &mut self,
        id: i32,
        data: &[u8],
        dirty: bool,
        empty: bool,
    ) -> BmResult<()> {
        self.release_buffer_impl(id, data, dirty, empty)
    }

    fn release_buffer_impl(
        &mut self,
        id: i32,
        data: &[u8],
        dirty: bool,
        empty: bool,
    ) -> BmResult<()> {
        self.release_buffer_inner(id, data, dirty, empty)
    }

    fn release_buffer_inner(
        &mut self,
        id: i32,
        data: &[u8],
        dirty: bool,
        empty: bool,
    ) -> BmResult<()> {
        // A page handed out as a zero-copy view has exactly one owner and one
        // exit: `unpin_buffer_view`. Releasing it here would manufacture a new
        // plane from the caller's array, drop the lock count and leave the real
        // plane orphaned in `views`, so the later unpin sees a page it no longer
        // recognises (`Invalid buffer state`, sticky corruption) or silently
        // double-writes. Refuse before any state changes.
        if self.views.contains_key(&id) {
            return Err(BmError::illegal_state("Invalid buffer state"));
        }
        self.check_recovery_target()?;
        let result = if dirty {
            self.release_dirty_buffer(id, data, empty)
        } else {
            self.release_clean_buffer(id, data, empty)
        };
        match result {
            Ok(()) => {
                #[cfg(test)]
                if dirty && std::mem::take(&mut self.fail_next_dirty_release_after_io) {
                    // Model ClosedException (which Bm does not treat as
                    // corruption) reported after the flush has unlocked the
                    // buffer: no transactional rollback is available.
                    return Err(BmError::closed("injected dirty release failure after I/O"));
                }
                // The one place a single id becomes free (`delete_buffer` ends
                // here). If a chain is rooted at it, that handle's cached id
                // tables now address a node that no longer exists.
                if empty {
                    self.chained_expire_point(id);
                }
                Ok(())
            }
            Err(e) => Err(self.handle_corruption_exception(e)),
        }
    }

    /// BufferMgr.java:1052-1069: a `ClosedException` is *not* corruption.
    fn handle_corruption_exception(&mut self, e: BmError) -> BmError {
        if e.kind() == BmErrorKind::Closed {
            return e;
        }
        self.corrupted_state = true;
        e
    }

    fn release_clean_buffer(&mut self, id: i32, data: &[u8], empty: bool) -> BmResult<()> {
        if self.views.contains_key(&id) {
            return Err(BmError::illegal_state("Invalid buffer state"));
        }
        let node = match self.get_cached_buffer_node(id)? {
            Some(n) if self.nodes[n].locked => n,
            _ => return Err(BmError::illegal_state("Invalid buffer state")),
        };
        self.nodes[node].locked = false;
        self.lock_count -= 1;
        self.nodes[node].buf_empty = empty;
        let plane = self.plane_from(data);
        self.return_to_cache(node, plane)
    }

    fn release_dirty_buffer(&mut self, id: i32, data: &[u8], empty: bool) -> BmResult<()> {
        if self.views.contains_key(&id) {
            return Err(BmError::illegal_state("Invalid buffer state"));
        }
        let existing = self.get_cached_buffer_node(id)?;
        if let Some(n) = existing {
            if !self.nodes[n].locked {
                return Err(BmError::illegal_state("Invalid buffer state"));
            }
        }

        self.mod_count += 1;
        self.modified_since_snapshot = true;

        // Establish the current checkpoint if necessary.
        if self.current_checkpoint_head.is_none() {
            self.start_checkpoint();
        }
        let current_head = match self.current_checkpoint_head {
            Some(h) => h,
            None => return Err(BmError::illegal_state("Invalid buffer state")),
        };

        let node = match existing {
            None => self.create_new_buffer_node(id, current_head, None),
            Some(n) => {
                // Buffer should not be in the memory cache.
                if self.nodes[n].buffer.is_some() {
                    return Err(BmError::illegal_state("Invalid buffer state"));
                }
                if self.current_checkpoint != self.nodes[n].checkpoint {
                    let head = self.nodes[n].prev_version;
                    if head.map(|h| self.nodes[h].id) != Some(HEAD) {
                        return Err(BmError::illegal_state("Head expected"));
                    }
                    self.nodes[n].locked = false;
                    self.create_new_buffer_node(id, current_head, head)
                } else {
                    n
                }
            }
        };

        self.nodes[node].is_dirty = true;
        self.nodes[node].modified = true;
        self.nodes[node].empty = empty;
        self.nodes[node].buf_empty = empty;
        self.nodes[node].locked = false;
        // New bytes (or an empty page) become current: any cached image taken
        // from the previous version must miss on its next lookup.
        self.page_clock += 1;
        self.nodes[node].stamp = self.page_clock;

        // Deleted buffer ids go back on the free stack (I5).
        if empty {
            self.index_provider.free_index(id);
        }
        self.lock_count -= 1;
        let plane = self.plane_from(data);
        self.return_to_cache(node, plane)
    }

    /// `deleteBuffer(int id)`.
    ///
    /// A page still handed out as a zero-copy view must go back through
    /// [`Bm::unpin_buffer_view`] first: the view owns the plane, and the delete
    /// path would find the node locked (`Io("Locked buffer: {}")`) and, being
    /// inside the corruption wrapper below, turn a caller mistake into a sticky
    /// corruption. Checked before [`Bm::get_buffer`] and outside the wrapper, so
    /// the rejection leaves `lock_count`, `views`, the node state and
    /// `corrupted_state` untouched and the view stays usable. The corrupted
    /// gate keeps its usual place ahead of this check, so a manager that is
    /// already corrupt still reports `Corrupted BufferMgr state`.
    pub fn delete_buffer(&mut self, id: i32) -> BmResult<()> {
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        if self.views.contains_key(&id) {
            return Err(BmError::illegal_state("Invalid buffer state"));
        }
        let result = (|| -> BmResult<()> {
            let buf = self.get_buffer(id)?;
            self.release_buffer(id, &buf, true, true)
        })();
        match result {
            Ok(()) => {
                #[cfg(test)]
                if std::mem::take(&mut self.fail_next_delete_after_io) {
                    return Err(BmError::closed(
                        "injected physical delete failure after I/O",
                    ));
                }
                Ok(())
            }
            Err(e) => Err(self.handle_corruption_exception(e)),
        }
    }

    /* -------------------------------------------------------------- *
     * §2.1 checkpoint plane
     * -------------------------------------------------------------- */

    /// `atCheckpoint()` (invariant I1).
    pub fn at_checkpoint(&self) -> bool {
        self.current_checkpoint_head.is_none()
    }

    /// `checkpoint()`.  Note the upstream javadoc claims the redo stack is
    /// cleared here, but the code only drops `currentCheckpointHead`
    /// (BufferMgr.java:1199); the redo stack is cleared by the next
    /// `startCheckpoint` (BufferMgr.java:1230).  Copied verbatim.
    pub fn checkpoint(&mut self) -> BmResult<bool> {
        self.check_recovery_target()?;
        // Transaction pins are flushed at the commit boundary. Doing it here,
        // rather than trusting each caller, is what guarantees lock_count zero.
        self.unpin_all();
        if self.current_checkpoint_head.is_none() {
            return Ok(false);
        }
        if self.lock_count != 0 {
            return Err(BmError::illegal_state(format!(
                "Can't checkpoint with locked buffers ({} locks found)",
                self.lock_count
            )));
        }
        self.current_checkpoint_head = None;
        Ok(true)
    }

    /// `hasUndoCheckpoints()`.
    pub fn has_undo(&self) -> bool {
        self.checkpoint_heads.len() > 1
    }

    /// `hasRedoCheckpoints()`.
    pub fn has_redo(&self) -> bool {
        !self.redo_checkpoint_heads.is_empty()
    }

    /// `getAvailableUndoCount()`.
    pub fn undo_count(&self) -> i32 {
        self.checkpoint_heads.len() as i32 - 1
    }

    /// `getAvailableRedoCount()`.
    pub fn redo_count(&self) -> i32 {
        self.redo_checkpoint_heads.len() as i32
    }

    /* ------------------------------------------------------------------ *
     * G2 (A04): engine-owned transaction boundary
     * ------------------------------------------------------------------ */

    /// Open (or re-enter) a transaction and return the depth after the call.
    ///
    /// Java's `DBHandle.startTransaction` (`DBHandle.java:480-494`) is
    /// single-level and throws when a transaction is already open; the
    /// same-thread nesting A04 asks for lives one layer up, in
    /// `DomainObjectDBTransaction.activeEntries`
    /// (`DomainObjectDBTransaction.java:37/:129-158`). This is that count sunk
    /// into the engine: the outermost begin records the starting write count
    /// and the cached change state, an inner begin only raises the depth, and
    /// only the outermost commit/abort crosses the checkpoint boundary.
    pub fn txn_begin(&mut self) -> i64 {
        if self.txn_depth == 0 {
            self.txn_starting_mod_count = self.mod_count;
            self.txn_cached_changed = self.is_changed();
        }
        self.txn_depth += 1;
        self.txn_depth
    }

    /// Current nesting depth; `0` means no transaction is open.
    pub fn txn_depth(&self) -> i64 {
        self.txn_depth
    }

    /// G6 (A13): record one row-level event at its production point.
    ///
    /// The transaction number and the visibility flag are stamped by the queue
    /// as it appends; the depth is the live G2 depth, so an event produced
    /// inside a nested transaction proves its own nesting (`design §1.2`).
    pub(crate) fn record_event(&mut self, kind: i32, table_num: i64, key: i64, len: i32) {
        let depth = self.txn_depth;
        self.events.push(kind, table_num, key, len, depth as i32);
    }

    /// U7 (A14/A15): record one memory-domain event together with its full
    /// parameters (design §4.3). Same stamping as [`Bm::record_event`]: the
    /// queue assigns `seq`/`txn`/`visible`, the depth is the live G2 depth.
    pub(crate) fn record_event_detailed(
        &mut self,
        kind: i32,
        table_num: i64,
        key: i64,
        len: i32,
        detail: crate::db::events::GnMemEventDetail,
    ) -> i64 {
        let depth = self.txn_depth;
        self.events
            .push_detailed(kind, table_num, key, len, depth as i32, Some(detail))
    }

    /// LS-2 E1: record one code-domain fact. Same stamping rule as
    /// [`Bm::record_event`] and [`Bm::record_event_detailed`]: `seq`, `txn`,
    /// `visible` and suppression come from the queue, and the depth is the
    /// live G2 depth. Writes no table and changes no cache.
    pub(crate) fn record_code_event_detailed(
        &mut self,
        kind: i32,
        table_num: i64,
        key: i64,
        detail: crate::db::events::GnCodeEventDetail,
    ) -> i64 {
        let depth = self.txn_depth;
        self.events
            .push_code_detailed(kind, table_num, key, depth as i32, detail)
    }

    /// G6 (A13): record a transaction boundary.
    ///
    /// Only the outermost `begin` (`depth == 1`) opens a new transaction
    /// number, mirroring `TraceSink.txnBegin` (`TraceSink.java:121-124`); a
    /// boundary is never attributed to a table or a row.
    pub(crate) fn record_txn_boundary(&mut self, kind: i32) {
        if kind == crate::db::events::GN_EV_TXN_BEGIN {
            self.events.begin_txn();
        }
        self.record_event(kind, 0, crate::db::events::GN_EVENT_NO_KEY, 0);
    }

    /// Whether a transaction is open (`DBHandle.isTransactionActive`, `:439-441`).
    pub fn txn_is_active(&self) -> bool {
        self.txn_depth > 0
    }

    /// Close one transaction level.
    ///
    /// Returns `Ok(true)` when the outermost level committed a checkpoint,
    /// `Ok(false)` when an inner level closed or nothing was pending (Java
    /// `DBHandle.doEndTransaction` `:543` skips the checkpoint when the manager
    /// is already at a checkpoint), and `Err` when no transaction is open
    /// (`DBHandle.checkTransaction` `:417-424`).
    pub fn txn_commit(&mut self) -> BmResult<bool> {
        if self.txn_depth == 0 {
            return Err(BmError::illegal_state("no transaction is open".to_owned()));
        }
        self.txn_depth -= 1;
        if self.txn_depth > 0 {
            return Ok(false);
        }
        // `DBHandle.doEndTransaction` (`DBHandle.java:532-551`): flush native
        // pins, skip the checkpoint when nothing moved, and cache the change
        // state from the checkpoint result.
        self.unpin_all();
        let committed = if self.at_checkpoint() {
            false
        } else {
            self.checkpoint()?
        };
        self.txn_cached_changed = self.is_changed();
        Ok(committed)
    }

    /// Close one transaction level, undoing the outermost level's pages.
    ///
    /// Returns `Ok(true)` when an undo ran (`DBHandle.java:554-557`
    /// `bufferMgr.undo(false)`), `Ok(false)` when there was nothing to undo or
    /// an inner level closed, and `Err` when no transaction is open.
    pub fn txn_abort(&mut self) -> BmResult<bool> {
        if self.txn_depth == 0 {
            return Err(BmError::illegal_state("no transaction is open".to_owned()));
        }
        self.txn_depth -= 1;
        if self.txn_depth > 0 {
            return Ok(false);
        }
        self.unpin_all();
        let undone = if self.at_checkpoint() {
            false
        } else {
            self.undo(false)?
        };
        self.txn_cached_changed = self.is_changed();
        Ok(undone)
    }

    /// Java `DBHandle.isChanged` (`DBHandle.java:790-795`): inside a
    /// transaction the starting write count decides, outside it the state
    /// cached by the last boundary does.
    pub fn txn_is_changed(&self) -> bool {
        if self.txn_cached_changed {
            return true;
        }
        self.txn_depth > 0 && self.txn_starting_mod_count != self.mod_count
    }

    /// Java `DBHandle.canUndo` (`DBHandle.java:653-655`).
    pub fn txn_can_undo(&self) -> bool {
        self.txn_depth == 0 && self.has_undo()
    }

    /// Refresh the cached change state — Java `DBHandle.cacheChangedState`
    /// (`DBHandle.java:566-569`), called after commit, abort, undo and redo.
    pub fn txn_cache_changed(&mut self) {
        self.txn_cached_changed = self.is_changed();
    }

    /// `startCheckpoint()` (JavaBufferMgr.java:1244-1262).  The pre-increment at
    /// :1250 is load-bearing: with `currentCheckpoint` seeded to -1
    /// (JavaBufferMgr.java:67) the constructor's call installs checkpoint 0 as
    /// the baseline, and every later checkpoint is 1, 2, ... as in Java.
    fn start_checkpoint(&mut self) {
        self.dispose_redo_checkpoints();
        self.current_checkpoint += 1;
        let cp = self.current_checkpoint;
        let head = self.new_node(HEAD, cp);
        let tail = self.new_node(TAIL, cp);
        self.nodes[head].next_in_checkpoint = Some(tail);
        self.nodes[tail].prev_in_checkpoint = Some(head);
        self.checkpoint_heads.push(head);
        self.current_checkpoint_head = Some(head);
        self.pack_checkpoints();
    }

    /// `packCheckpoints()` (BufferMgr.java:484-510).
    fn pack_checkpoints(&mut self) {
        if self.checkpoint_heads.len() as i32 <= self.max_checkpoints {
            return;
        }
        let cp_head = self.checkpoint_heads[1]; // oldest checkpoint (not baseline)
        let mut cur = self.nodes[cp_head].next_in_checkpoint;
        while let Some(n) = cur {
            if self.nodes[n].id == TAIL {
                break;
            }
            let baseline = self.nodes[n].next_version;
            let cp_next = self.nodes[n].next_in_checkpoint;
            if let Some(b) = baseline {
                if self.nodes[b].id != TAIL {
                    // Discard the old baseline buffer node.
                    self.dispose_node(b, true);
                }
            }
            // This node becomes the new baseline version.
            self.nodes[n].checkpoint = 0;
            let base_head = self.baseline_checkpoint_head;
            self.add_to_checkpoint(n, base_head);
            cur = cp_next;
        }
        self.checkpoint_heads.remove(1);
        self.has_non_undoable_changes = true;
    }

    /// `disposeNode(node, isVersioned)` (BufferMgr.java:518-531).
    fn dispose_node(&mut self, n: NodeId, is_versioned: bool) {
        self.remove_from_checkpoint(n);
        if is_versioned {
            self.remove_from_version(n);
        }
        if let Some(buf) = self.take_from_cache(n) {
            self.free_buffers.push(buf);
        }
        if self.nodes[n].disk_cache_index >= 0 {
            let idx = self.nodes[n].disk_cache_index;
            self.cache_index_provider.free_index(idx);
            self.nodes[n].disk_cache_index = -1;
        }
    }

    /// `disposeNodeList(head)` (BufferMgr.java:537-544).
    fn dispose_node_list(&mut self, head: NodeId) {
        let mut cur = self.nodes[head].next_in_checkpoint;
        while let Some(n) = cur {
            if self.nodes[n].id == TAIL {
                break;
            }
            let next = self.nodes[n].next_in_checkpoint;
            self.dispose_node(n, false);
            cur = next;
        }
    }

    /// `disposeRedoCheckpoints()` (BufferMgr.java:549-558).
    fn dispose_redo_checkpoints(&mut self) {
        if self.redo_checkpoint_heads.is_empty() {
            return;
        }
        let heads: Vec<NodeId> = self.redo_checkpoint_heads.drain(..).collect();
        for h in heads {
            self.dispose_node_list(h);
        }
    }

    /// `undo(boolean redoable)` (BufferMgr.java:1284-1367 / JavaBufferMgr.java:1301-1384).
    ///
    /// The per-id reconciliation of `node.empty` against the index provider is
    /// invariant I5 (recon §2.2).  It fails loudly exactly where Java fails - a
    /// false return from `indexProvider.allocateIndex(id)` (JavaBufferMgr.java
    /// :1350-1352) - and nowhere else: `indexProvider.freeIndex` is called
    /// unconditionally in Java (:1355-1358) because it has no failure mode.
    pub fn undo(&mut self, redoable: bool) -> BmResult<bool> {
        self.check_recovery_target()?;
        self.unpin_all();
        if self.lock_count != 0 {
            return Err(BmError::illegal_state(format!(
                "Can't undo with locked buffers ({} locks found)",
                self.lock_count
            )));
        }
        let ix = self.checkpoint_heads.len() as i32 - 1;
        if ix < 1 {
            return Ok(false);
        }
        self.modified_since_snapshot = true;

        let cp_head = self.checkpoint_heads.remove(ix as usize);
        let src_index_cnt = match &self.source {
            Some(s) => s.index_count(),
            None => 0,
        };
        let mut revised_index_cnt = self.index_provider.index_count();

        let mut cur = self.nodes[cp_head].next_in_checkpoint;
        while let Some(n) = cur {
            if self.nodes[n].id == TAIL {
                break;
            }
            let id = self.nodes[n].id;
            let old_ver = match self.nodes[n].next_version {
                Some(v) => v,
                None => {
                    return Err(BmError::illegal_state(format!(
                        "Undo aborted: buffer {} has no previous version",
                        id
                    )))
                }
            };
            let cp_next = self.nodes[n].next_in_checkpoint;
            self.remove_from_version(n);
            let old_prev = self.nodes[old_ver].prev_version;
            if old_prev.map(|p| self.nodes[p].id) != Some(HEAD) {
                return Err(BmError::illegal_state(format!(
                    "Undo aborted: Head expected for buffer {}",
                    id
                )));
            }

            if self.nodes[old_ver].id == TAIL {
                // No older version: the buffer did not exist before.
                self.table_remove(id);
                if self.source.is_none() || id >= src_index_cnt {
                    revised_index_cnt = revised_index_cnt.min(id);
                } else if !self.nodes[n].empty {
                    self.index_provider.free_index(id);
                }
            } else {
                if self.nodes[n].empty {
                    // Node was removed within the checkpoint - reallocate if appropriate
                    // (JavaBufferMgr.java:1346-1353).  Java checks the return of
                    // indexProvider.allocateIndex and throws AssertException() when the
                    // index was not free, so that mismatch is a real Java reconciliation
                    // failure; the "previous checkpoint not empty" test mirrors
                    // `if (!oldVer.empty)`.
                    if !self.nodes[old_ver].empty && !self.index_provider.allocate_index_at(id) {
                        return Err(BmError::illegal_state(format!(
                            "Undo index reconciliation failed: buffer {} should be free but is not",
                            id
                        )));
                    }
                } else if self.nodes[old_ver].empty {
                    // Node was re-allocated within this checkpoint
                    // (JavaBufferMgr.java:1355-1358).  Java calls
                    // indexProvider.freeIndex unconditionally: IndexProvider.freeIndex has
                    // no failure mode, so there is no reconciliation to perform here and
                    // no guard may be invented.
                    self.index_provider.free_index(id);
                }
                self.nodes[old_ver].clear_snapshot_taken();
            }
            cur = cp_next;
        }

        self.index_provider.truncate(revised_index_cnt);

        if redoable {
            self.redo_checkpoint_heads.push(cp_head);
        } else {
            self.dispose_node_list(cp_head);
            self.dispose_redo_checkpoints();
        }

        let prev = self.checkpoint_heads[(ix - 1) as usize];
        self.current_checkpoint = self.nodes[prev].checkpoint;
        self.current_checkpoint_head = None;
        // Undo frees and re-allocates ids and truncates the index extent, so
        // every open chain's cached id tables are suspect from here on.
        self.bump_chained_epoch();
        Ok(true)
    }

    /// `redo()` (BufferMgr.java:1374-1446 / JavaBufferMgr.java:1391-1463).
    ///
    /// Same reconciliation rule as `undo`: only a false `allocateIndex` return is a
    /// failure (JavaBufferMgr.java:1418-1420, :1442-1444); the free path
    /// (:1433-1439) is unconditional in Java and has no guard here.
    pub fn redo(&mut self) -> BmResult<bool> {
        self.check_recovery_target()?;
        self.unpin_all();
        if self.lock_count != 0 {
            return Err(BmError::illegal_state(format!(
                "Can't redo with locked buffers ({} locks found)",
                self.lock_count
            )));
        }
        if self.redo_checkpoint_heads.is_empty() {
            return Ok(false);
        }
        self.modified_since_snapshot = true;

        let cp_head = match self.redo_checkpoint_heads.pop() {
            Some(h) => h,
            None => return Ok(false),
        };
        let mut cur = self.nodes[cp_head].next_in_checkpoint;
        while let Some(n) = cur {
            if self.nodes[n].id == TAIL {
                break;
            }
            let id = self.nodes[n].id;
            let cp_next = self.nodes[n].next_in_checkpoint;
            match self.table_get(id) {
                None => {
                    if !self.index_provider.allocate_index_at(id) {
                        return Err(BmError::illegal_state(format!(
                            "Redo index reconciliation failed: buffer {} should be free but is not",
                            id
                        )));
                    }
                    if self.nodes[n].empty {
                        self.index_provider.free_index(id);
                    }
                    self.nodes[n].clear_snapshot_taken();
                    self.create_new_buffer_list(id, n);
                }
                Some(head) => {
                    let cur_ver = self.nodes[head].next_version;
                    let cur_empty = cur_ver.map(|v| self.nodes[v].empty).unwrap_or(false);
                    if self.nodes[n].empty {
                        // Node was removed within checkpoint - free it if appropriate
                        // (JavaBufferMgr.java:1433-1439).  As in undo, Java frees
                        // unconditionally and only asserts on the allocate path below.
                        if !cur_empty {
                            self.index_provider.free_index(id);
                        }
                    } else if cur_empty && !self.index_provider.allocate_index_at(id) {
                        return Err(BmError::illegal_state(format!(
                            "Redo index reconciliation failed: buffer {} should be free but is not",
                            id
                        )));
                    }
                    self.nodes[n].clear_snapshot_taken();
                    self.add_to_version(n, head);
                }
            }
            cur = cp_next;
        }

        self.checkpoint_heads.push(cp_head);
        self.current_checkpoint = self.nodes[cp_head].checkpoint;
        self.current_checkpoint_head = None;
        // Redo re-allocates and frees ids exactly like undo.
        self.bump_chained_epoch();
        Ok(true)
    }

    /// `setMaxUndos(int)` (BufferMgr.java:567-577).  `maxUndos < 0` restores the
    /// default; `maxCheckpoints` is always `maxUndos + 1`.
    pub fn set_max_undos(&mut self, max_undos: i32) -> BmResult<()> {
        self.check_recovery_target()?;
        self.max_checkpoints = if max_undos < 0 {
            DEFAULT_CHECKPOINT_COUNT
        } else {
            max_undos + 1
        };
        while self.checkpoint_heads.len() as i32 > self.max_checkpoints {
            self.pack_checkpoints();
        }
        self.dispose_redo_checkpoints();
        Ok(())
    }

    /// `clearCheckpoints()` (BufferMgr.java:582-591).
    ///
    /// `setMaxUndos(oldMaxCheckpoints)` re-applies the `+1`, so every call
    /// raises the undo cap by one.  That is the upstream behaviour.
    pub fn clear_checkpoints(&mut self) -> BmResult<()> {
        self.check_recovery_target()?;
        // faithful to BufferMgr.clearCheckpoints (DA27-recon §2.4): upstream +1 drift preserved
        let old_max_checkpoints = self.max_checkpoints;
        self.checkpoint()?;
        self.set_max_undos(0)?;
        self.set_max_undos(old_max_checkpoints)?;
        Ok(())
    }

    /* -------------------------------------------------------------- *
     * Save plane (S3)
     * -------------------------------------------------------------- */

    /// `canSave()` (JavaBufferMgr.java:1469-1477): corruption returns `false`
    /// instead of throwing.
    ///
    /// The native kernel owns a plain buffer file, so the Java
    /// `ManagedBufferFile` branch (`((ManagedBufferFile)sourceFile).canSave()`)
    /// is answered by the host: it is `true` exactly when a source exists and
    /// the manager is not corrupted.
    pub fn can_save(&self) -> bool {
        if self.corrupted_state {
            return false;
        }
        self.source.is_some()
    }

    /// The free-index list of the current generation, ascending — the value
    /// `JavaBufferMgr.doSave` passes to `outFile.setFreeIndexes(...)`
    /// (`indexProvider.getFreeIndexes()`).
    pub fn get_free_indexes(&self) -> Vec<i32> {
        self.index_provider.free_indexes()
    }

    /// Extend or truncate the source logical index extent (L1 B2 recovery).
    pub fn set_index_count(&mut self, count: i32) -> BmResult<()> {
        self.check_recovery_target()?;
        if count < 0 || count > super::gbf::MAX_BUFFER_INDEX {
            return Err(BmError::illegal_arg("Bad index count"));
        }
        let wanted = count as usize + INITIAL_BUFFER_TABLE_SIZE as usize;
        self.buffer_table
            .try_reserve_exact(wanted.saturating_sub(self.buffer_table.len()))
            .map_err(|_| BmError::io("Unable to allocate buffer table"))?;
        let old_count = self.index_provider.index_count();
        self.index_provider.restore_index_count(count);
        if count < old_count {
            self.dispose_out_of_range_buffers(count);
        }
        if self.buffer_table.len() < wanted {
            self.buffer_table.resize(wanted, None);
        } else if count < old_count {
            self.buffer_table.truncate(wanted);
        }
        // The extent changed: ids at or above the new count are gone, and any
        // open chain may reference one of them.
        self.bump_chained_epoch();
        Ok(())
    }

    /// Replace the source logical free stack after validating every entry.
    pub fn set_free_index_list(&mut self, indexes: &[i32]) -> BmResult<()> {
        self.check_recovery_target()?;
        let count = self.index_provider.index_count();
        let mut seen = std::collections::HashSet::with_capacity(indexes.len());
        for &index in indexes {
            if index < 0 || index >= count || !seen.insert(index) {
                return Err(BmError::io("Recovery file is corrupt - bad free list"));
            }
        }
        let mut restored = Vec::new();
        restored
            .try_reserve_exact(indexes.len())
            .map_err(|_| BmError::io("Unable to allocate free index list"))?;
        restored.extend_from_slice(indexes);
        self.index_provider.free_indexes = restored;
        // Ids the recovery file calls free may be ids an open chain is using.
        self.bump_chained_epoch();
        Ok(())
    }

    /// Clear the snapshot dirty flag after a successful recovery checkpoint.
    pub fn reset_modified_since_snapshot(&mut self) -> BmResult<()> {
        self.check_recovery_target()?;
        self.modified_since_snapshot = false;
        Ok(())
    }

    fn check_recovery_target(&self) -> BmResult<()> {
        if self.disposed {
            return Err(BmError::closed("Buffer manager is closed"));
        }
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        Ok(())
    }

    /// Recovery is a new baseline: discard all target undo/redo/current
    /// checkpoint history while retaining the current version of each live id.
    /// Mapped/free ids are reconciled afterwards by `apply_recovery_inner`.
    fn clear_recovery_history(&mut self) {
        self.dispose_redo_checkpoints();
        let heads: Vec<NodeId> = self.buffer_table.iter().flatten().copied().collect();
        for head in heads {
            let current = match self.nodes[head].next_version {
                Some(node) if self.nodes[node].id != TAIL => node,
                _ => continue,
            };
            let mut version = self.nodes[current].next_version;
            while let Some(node) = version {
                if self.nodes[node].id == TAIL {
                    break;
                }
                let next = self.nodes[node].next_version;
                self.dispose_node(node, true);
                version = next;
            }
            self.remove_from_checkpoint(current);
            self.nodes[current].checkpoint = 0;
            self.nodes[current].clear_snapshot_taken();
            self.add_to_checkpoint(current, self.baseline_checkpoint_head);
        }
        if let Some(head) = self.current_checkpoint_head.take() {
            self.dispose_node_list(head);
        }
        let old: Vec<NodeId> = self.checkpoint_heads.drain(1..).collect();
        for head in old {
            self.dispose_node_list(head);
        }
        self.current_checkpoint = 0;
        self.has_non_undoable_changes = false;
    }

    fn dispose_out_of_range_buffers(&mut self, count: i32) {
        // Undone nodes are detached from their version chains but remain in the
        // redo checkpoint lists. Remove only entries outside the restored extent
        // so in-range redo remains available without allowing redo to grow it.
        for checkpoint in 0..self.redo_checkpoint_heads.len() {
            let head = self.redo_checkpoint_heads[checkpoint];
            let mut node = self.nodes[head].next_in_checkpoint;
            while let Some(n) = node {
                if self.nodes[n].id == TAIL {
                    break;
                }
                node = self.nodes[n].next_in_checkpoint;
                if self.nodes[n].id >= count {
                    self.dispose_node(n, false);
                }
            }
        }
        for id in count..self.buffer_table.len() as i32 {
            let Some(head) = self.table_get(id) else {
                continue;
            };
            self.table_remove(id);
            let mut version = self.nodes[head].next_version;
            while let Some(node) = version {
                if self.nodes[node].id == TAIL {
                    break;
                }
                let next = self.nodes[node].next_version;
                self.dispose_node(node, true);
                version = next;
            }
            self.dispose_node(head, false);
            if let Some(node) = self.nodes[head].next_version {
                self.dispose_node(node, false);
            }
        }
    }

    /// Apply a fully staged recovery snapshot in design §5 order.
    ///
    /// Validation and all variable-size reservations happen before the first
    /// state change. Cache writes are the only fallible publication step; any
    /// error (including cancellation between stages) makes the corruption flag
    /// sticky, so no caller can use a partially recovered manager.
    pub fn apply_recovery(
        &mut self,
        index_count: i32,
        free_indexes: &[i32],
        mut buffers: Vec<(i32, Vec<u8>)>,
        cancel: &dyn Fn() -> bool,
    ) -> BmResult<()> {
        let result = self.apply_recovery_inner(index_count, free_indexes, &mut buffers, cancel);
        if result.is_err() {
            self.corrupted_state = true;
        } else {
            // Recovery replaces the whole id space; no pre-recovery handle can
            // describe what came out of the file.
            self.bump_chained_epoch();
        }
        result
    }

    fn apply_recovery_inner(
        &mut self,
        index_count: i32,
        free_indexes: &[i32],
        buffers: &mut Vec<(i32, Vec<u8>)>,
        cancel: &dyn Fn() -> bool,
    ) -> BmResult<()> {
        if cancel() {
            return Err(BmError::cancelled());
        }
        self.check_recovery_target()?;
        if index_count < 0 || index_count > super::gbf::MAX_BUFFER_INDEX {
            return Err(BmError::illegal_arg("Bad index count"));
        }
        if self.lock_count != 0 {
            return Err(BmError::illegal_state(
                "Attempted recovery while buffers are locked",
            ));
        }
        let mut free = std::collections::HashSet::with_capacity(free_indexes.len());
        for &index in free_indexes {
            if index < 0 || index >= index_count || !free.insert(index) {
                return Err(BmError::io("Recovery file is corrupt - bad free list"));
            }
        }
        let mut source_ids = std::collections::HashSet::with_capacity(buffers.len());
        for (id, data) in buffers.iter() {
            if data.len() != self.buffer_size.max(0) as usize {
                return Err(BmError::illegal_arg("Bad buffer size"));
            }
            if *id < 0 || *id >= index_count || free.contains(id) || !source_ids.insert(*id) {
                return Err(BmError::io("Recovery file is corrupt - bad buffer map"));
            }
        }
        buffers.sort_unstable_by_key(|(id, _)| *id);

        #[cfg(test)]
        {
            self.recovery_cache_writes = 0;
        }
        // Reserve everything needed by index/free restoration and node creation
        // before publishing even the index count.
        let wanted_table = index_count as usize + INITIAL_BUFFER_TABLE_SIZE as usize;
        self.buffer_table
            .try_reserve_exact(wanted_table.saturating_sub(self.buffer_table.len()))
            .map_err(|_| BmError::io("Unable to allocate buffer table"))?;
        self.nodes
            .try_reserve_exact(buffers.len().saturating_mul(3))
            .map_err(|_| BmError::io("Unable to allocate buffer nodes"))?;
        let mut restored_free = Vec::new();
        restored_free
            .try_reserve_exact(free_indexes.len())
            .map_err(|_| BmError::io("Unable to allocate free index list"))?;
        restored_free.extend_from_slice(free_indexes);
        self.index_provider.restore_index_count(index_count);
        self.dispose_out_of_range_buffers(index_count);
        self.buffer_table.truncate(wanted_table);
        if self.buffer_table.len() < wanted_table {
            self.buffer_table.resize(wanted_table, None);
        }
        if cancel() {
            return Err(BmError::cancelled());
        }
        self.index_provider.free_indexes = restored_free;
        self.clear_recovery_history();

        // A restored free id must not expose a populated target node. Keep the
        // node and its bytes for Java-compatible reuse, but make it unreadable.
        for &id in free_indexes {
            if let Some(node) = self.get_cached_buffer_node(id)? {
                self.nodes[node].empty = true;
                self.nodes[node].buf_empty = true;
                self.nodes[node].modified = true;
                self.nodes[node].is_dirty = true;
            }
        }

        let baseline = self.baseline_checkpoint_head;
        for (id, data) in buffers {
            if cancel() {
                return Err(BmError::cancelled());
            }
            let cache_index = self.cache_index_provider.allocate_index();
            #[cfg(test)]
            {
                self.recovery_cache_writes += 1;
                if self.cache_write_fail_at == Some(self.recovery_cache_writes) {
                    return Err(BmError::io("injected cache write failure"));
                }
            }
            {
                let cache = self
                    .cache_file
                    .as_mut()
                    .ok_or_else(|| BmError::io("Cache file closed"))?;
                cache.put_buffer(cache_index, *id, false, Some(data))?;
            }
            let node = match self.get_cached_buffer_node(*id)? {
                Some(node) => {
                    if self.nodes[node].buffer.is_some() {
                        drop(self.take_from_cache(node));
                    }
                    if self.nodes[node].disk_cache_index >= 0 {
                        self.cache_index_provider
                            .free_index(self.nodes[node].disk_cache_index);
                    }
                    self.remove_from_checkpoint(node);
                    self.add_to_checkpoint(node, baseline);
                    node
                }
                None => self.create_new_buffer_node(*id, baseline, None),
            };
            self.nodes[node].checkpoint = 0;
            self.nodes[node].disk_cache_index = cache_index;
            self.nodes[node].buf_empty = false;
            self.nodes[node].locked = false;
            self.nodes[node].empty = false;
            self.nodes[node].modified = true;
            self.nodes[node].is_dirty = false;
            self.nodes[node].clear_snapshot_taken();
        }
        if cancel() {
            return Err(BmError::cancelled());
        }
        self.checkpoint()?;
        if cancel() {
            return Err(BmError::cancelled());
        }
        self.reset_modified_since_snapshot()?;
        Ok(())
    }

    /// `save(comment, monitor)` (JavaBufferMgr.java:1845-1916), kernel side.
    ///
    /// Writes the current generation into `out_path` (the file the host
    /// obtained from `ManagedBufferFile.getSaveFile()`), then leaves the
    /// rebaselining of the in-memory state to the host, exactly where Java
    /// `BufferMgr.save` calls `doSetSourceFile` after `saveCompleted`.
    ///
    /// The comment never reaches the buffer file (Java only stores it in the
    /// version file), so it is not part of the kernel ABI.
    pub fn save(&mut self, out_path: &Path, cancel: &dyn Fn() -> bool) -> BmResult<()> {
        if self.disposed {
            return Err(BmError::closed("Buffer manager is closed"));
        }
        self.unpin_all();
        if self.source.is_none() {
            return Err(BmError::io("Save not allowed"));
        }
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        if self.lock_count != 0 {
            return Err(BmError::io("Attempted save while buffers are locked"));
        }
        self.transfer_to_out_file(out_path, false, cancel)
    }

    /// `saveAs(outFile, associate, monitor)` (JavaBufferMgr.java:1930-1973),
    /// kernel side.  The target must be empty; `associate` stays host-side.
    pub fn save_as(&mut self, out_path: &Path, cancel: &dyn Fn() -> bool) -> BmResult<()> {
        if self.disposed {
            return Err(BmError::closed("Buffer manager is closed"));
        }
        self.unpin_all();
        if self.corrupted_state {
            return Err(BmError::io("Corrupted BufferMgr state"));
        }
        if self.lock_count != 0 {
            return Err(BmError::io("Attempted saveAs while buffers are locked"));
        }
        self.transfer_to_out_file(out_path, true, cancel)
    }

    /// `JavaBufferMgr.doSave` (JavaBufferMgr.java:1982-2052): write every
    /// dirty/allocated buffer of the current generation into `out_path`, then
    /// the free chain (`setFreeIndexes`) and every cache-file parameter.
    ///
    /// `require_empty` selects the `saveAs` check on the target
    /// (`outFile.getIndexCount() != 0`).
    fn transfer_to_out_file(
        &mut self,
        out_path: &Path,
        require_empty: bool,
        cancel: &dyn Fn() -> bool,
    ) -> BmResult<()> {
        if cancel() {
            return Err(BmError::cancelled());
        }
        // A Java `new LocalBufferFile(file, bufferSize)` never writes the
        // header (LocalBufferFile.java:244-266), so an empty file is a fresh
        // buffer file.  The save() target is the session's pre-save scratch
        // file, whose Java side writes whole buffers before the header exists
        // (LocalManagedBufferFile.PreSaveTask copies through put()), so a
        // non-empty target that is not a buffer file yet is restarted: the
        // kernel streams every allocated buffer anyway.
        let mut out = if fs::metadata(out_path).map(|m| m.len()).unwrap_or(0) == 0 {
            BufferFile::create(out_path, self.buffer_size)?
        } else {
            match BufferFile::open(out_path, false) {
                Ok(f) => f,
                Err(_e) if !require_empty => BufferFile::create(out_path, self.buffer_size)?,
                Err(e) => return Err(e.into()),
            }
        };
        if require_empty && out.index_count() != 0 {
            return Err(BmError::illegal_arg("Empty buffer file must be provided"));
        }
        let pre_save_cnt = out.index_count();
        let index_cnt = self.index_provider.index_count();
        for id in 0..index_cnt {
            if cancel() {
                return Err(BmError::cancelled());
            }
            let n = match self.get_cached_buffer_node(id)? {
                Some(n) => n,
                None if id >= pre_save_cnt && !self.index_provider.is_free(id) => {
                    self.get_buffer_node(id, true)?
                }
                None => continue,
            };
            // `if (!node.empty && (id >= preSaveCnt || node.checkpoint != 0 ||
            //  node.modified))` — JavaBufferMgr.java:2003/2031.  Empty buffers
            // are never streamed (the free list carries them).
            let write = {
                let nd = &self.nodes[n];
                !(nd.empty || nd.buf_empty)
                    && (id >= pre_save_cnt || nd.checkpoint != 0 || nd.modified)
            };
            if !write {
                continue;
            }
            self.load_cached_node(n)?;
            if let Some(data) = self.nodes[n].buffer.as_deref() {
                out.put_buffer(id, id, false, Some(data))?;
            }
        }
        if cancel() {
            return Err(BmError::cancelled());
        }
        let free = self.index_provider.free_indexes();
        out.set_free_indexes(&free)?;
        // `for (String name : cacheFile.getParameterNames()) outFile.setParameter(...)`
        let params: Vec<(String, i32)> = match self.cache_file.as_ref() {
            Some(cache) => cache
                .param_names()
                .into_iter()
                .filter_map(|name| cache.get_param(&name).map(|value| (name, value)))
                .collect(),
            None => Vec::new(),
        };
        for (name, value) in params {
            out.set_param(&name, value)?;
        }
        out.close()?;
        Ok(())
    }
}

/// `BufferMgr.cleanupOldCacheFiles()` (BufferMgr.java:2122-2132): delete every
/// `ghidra*.cache` file in the temp directory.  Returns the number removed.
pub fn cleanup_old_cache_files() -> i32 {
    let dir = std::env::temp_dir();
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(CACHE_FILE_PREFIX) && name.ends_with(CACHE_FILE_EXT) {
            if fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(max_undos: i32) -> Bm {
        Bm::open(None, 1024, MINIMUM_CACHE_SIZE, max_undos).expect("open buffer manager")
    }

    fn write_dirty(bm: &mut Bm, id: i32, byte: u8) {
        let mut data = vec![0u8; bm.buffer_size() as usize];
        data[0] = byte;
        bm.release_buffer(id, &data, true, false)
            .expect("release dirty");
    }

    #[test]
    fn recommended_buffer_size_matches_java() {
        assert_eq!(get_recommended_buffer_size(1024), 1024 - 5);
        assert_eq!(get_recommended_buffer_size(0), 507);
        assert_eq!(get_recommended_buffer_size(1), 507);
        assert_eq!(
            get_recommended_buffer_size(DEFAULT_BUFFER_SIZE),
            DEFAULT_BUFFER_SIZE - 5
        );
    }

    #[test]
    fn create_release_roundtrip() {
        let mut bm = open(10);
        assert_eq!(bm.buffer_size(), 1019);
        assert!(bm.at_checkpoint());
        let (id, buf) = bm.create_buffer().expect("create");
        assert_eq!(id, 0);
        assert_eq!(buf.len(), 1019);
        assert_eq!(bm.lock_count(), 1);
        bm.release_buffer(id, &buf, true, false).expect("release");
        assert_eq!(bm.lock_count(), 0);
        assert!(!bm.at_checkpoint());
        assert!(bm.checkpoint().expect("checkpoint"));
        assert!(bm.at_checkpoint());
        let got = bm.get_buffer(id).expect("get");
        assert_eq!(got, buf);
        bm.release_buffer(id, &got, false, false)
            .expect("clean release");
        assert_eq!(bm.allocated_count(), 1);
        assert_eq!(bm.free_count(), 0);
        assert_eq!(bm.mod_count(), 1);
        bm.dispose();
    }

    /// Regression for the Java-FFM defect where a freshly opened manager
    /// reported `isChanged() == true`: JavaBufferMgr seeds `currentCheckpoint`
    /// to -1 (:67) and pre-increments in startCheckpoint (:1250), so the
    /// baseline is checkpoint 0 and isChanged()'s `currentCheckpoint != 0`
    /// (:1237) is false right after construction.
    #[test]
    fn fresh_manager_is_not_changed() {
        let bm = open(10);
        assert_eq!(bm.current_checkpoint, 0, "baseline checkpoint id must be 0");
        assert_eq!(bm.nodes[bm.baseline_checkpoint_head].checkpoint, 0);
        assert!(bm.at_checkpoint());
        assert!(!bm.is_changed());
        assert!(!bm.has_undo());
        assert!(!bm.has_redo());
        assert_eq!(bm.mod_count(), 0);
        assert_eq!(bm.lock_count(), 0);
        assert_eq!(bm.allocated_count(), 0);
        assert_eq!(bm.free_count(), 0);
        assert_eq!(bm.max_undos(), 11);
        assert!(
            bm.status_info().contains("Checkpoints: 0"),
            "status_info was: {}",
            bm.status_info()
        );

        // checkpoint() at the baseline is the upstream no-op (returns false) and
        // must not be mistaken for a change.
        let mut bm = bm;
        assert!(!bm.checkpoint().expect("no-op checkpoint"));
        assert!(!bm.is_changed());
        bm.dispose();
    }

    /// Checkpoint ids have to be the same 0-based ids Java hands out: baseline
    /// 0, then 1, 2, ...; undoing to the baseline returns currentCheckpoint to 0
    /// and isChanged() to false, redo walks back up.
    #[test]
    fn checkpoint_ids_are_zero_based_like_java() {
        let mut bm = open(10);

        // Baseline: id 0, unchanged.
        assert_eq!(bm.current_checkpoint, 0);
        assert!(!bm.is_changed());

        // create_buffer()/getBuffer() start no checkpoint; the dirty release does
        // (JavaBufferMgr.java:1119-1125).
        let (id0, _buf) = bm.create_buffer().expect("create");
        assert_eq!(bm.current_checkpoint, 0);
        write_dirty(&mut bm, id0, 1);
        assert_eq!(bm.current_checkpoint, 1);
        assert!(bm.is_changed());
        bm.checkpoint().expect("checkpoint");

        // A change after the checkpoint opens checkpoint 2.  The bytes must be
        // fetched first: releaseDirtyBuffer requires node.buffer == null
        // (JavaBufferMgr.java:1130-1131 asserts "Invalid buffer state" otherwise).
        let mut data = bm.get_buffer(id0).expect("get for mutate");
        data[0] = 2;
        bm.release_buffer(id0, &data, true, false).expect("mutate");
        assert_eq!(bm.current_checkpoint, 2);
        let n = bm
            .get_cached_buffer_node(id0)
            .expect("node lookup")
            .expect("node");
        assert_eq!(bm.nodes[n].checkpoint, 2, "node carries its checkpoint id");
        bm.checkpoint().expect("checkpoint");

        // undo 2 -> back at checkpoint 1, still changed vs the baseline.
        assert!(bm.undo(true).expect("undo to 1"));
        assert_eq!(bm.current_checkpoint, 1);
        assert!(bm.is_changed());
        let n = bm
            .get_cached_buffer_node(id0)
            .expect("node lookup")
            .expect("node after undo");
        assert_eq!(bm.nodes[n].checkpoint, 1);

        // undo again -> the baseline: checkpoint 0, unchanged again.
        assert!(bm.undo(true).expect("undo to 0"));
        assert_eq!(bm.current_checkpoint, 0);
        assert!(!bm.is_changed(), "undo to baseline must clear isChanged()");
        assert_eq!(bm.allocated_count(), 0);
        assert!(bm.get_cached_buffer_node(id0).expect("lookup").is_none());

        // redo -> checkpoint 1 again.
        assert!(bm.redo().expect("redo"));
        assert_eq!(bm.current_checkpoint, 1);
        assert!(bm.is_changed());
        assert_eq!(bm.allocated_count(), 1);
        bm.dispose();
    }

    #[test]
    fn undo_reuses_ids_of_buffers_created_in_the_undone_checkpoint() {
        let mut bm = open(10);
        let (id0, _) = bm.create_buffer().expect("create 0");
        write_dirty(&mut bm, id0, 1);
        bm.checkpoint().expect("checkpoint");

        let (id1, _) = bm.create_buffer().expect("create 1");
        write_dirty(&mut bm, id1, 2);
        bm.checkpoint().expect("checkpoint");
        assert_eq!((id0, id1), (0, 1));
        assert_eq!(bm.allocated_count(), 2);

        // Undo the checkpoint that created id 1: its version list ends up with a
        // single TAIL entry, so the id is dropped from the table and the index
        // provider is truncated back (BufferMgr.java:1316-1326).  The next
        // createBuffer therefore reuses exactly that id.
        assert!(bm.undo(true).expect("undo"));
        assert_eq!(bm.allocated_count(), 1);
        assert_eq!(bm.free_count(), 0);
        let (id2, _) = bm.create_buffer().expect("create after undo");
        assert_eq!(id2, id1, "undo must release the id for reuse");
        bm.dispose();
    }

    #[test]
    fn undo_restores_index_when_previous_version_exists() {
        let mut bm = open(10);
        let (id, buf) = bm.create_buffer().expect("create");
        write_dirty(&mut bm, id, 1);
        bm.checkpoint().expect("checkpoint");

        // Delete the buffer, then undo the delete: the previous (non-empty)
        // version must be restored and the id re-allocated (BM:1330-1340).
        bm.delete_buffer(id).expect("delete");
        assert_eq!(bm.free_count(), 1);
        assert!(bm.undo(true).expect("undo"));
        assert_eq!(bm.free_count(), 0);
        assert_eq!(bm.allocated_count(), 1);
        let mut got = bm.get_buffer(id).expect("restored buffer");
        assert_eq!(got[0], 1);
        got[0] = 7;
        bm.release_buffer(id, &got, true, false).expect("release");
        let _ = buf;
        bm.dispose();
    }

    /// Regression for the native-mode `BufferMgrTest.testRedo` failure
    /// (BufferMgrTest.java:581): a buffer that is freed in one checkpoint and
    /// re-allocated in a later one.  Java's undo calls `indexProvider.freeIndex`
    /// with no guard at all (JavaBufferMgr.java:1355-1358), so undoing the
    /// re-allocation must succeed even though the index is currently allocated -
    /// an invented "should be allocated but is free" check breaks a correct
    /// sequence.  Redo re-allocates the index (JavaBufferMgr.java:1440-1445).
    #[test]
    fn undo_and_redo_of_a_reallocated_buffer_do_not_reconcile() {
        let mut bm = open(10);

        let (id, _) = bm.create_buffer().expect("create");
        assert_eq!(id, 0);
        write_dirty(&mut bm, id, 1);
        bm.checkpoint().expect("checkpoint 1");

        bm.delete_buffer(id).expect("delete");
        assert_eq!(bm.free_count(), 1, "delete frees the index");
        bm.checkpoint().expect("checkpoint 2");

        let (reused, buf) = bm.create_buffer().expect("re-create");
        assert_eq!(reused, id, "the freed index is handed out again");
        bm.release_buffer(reused, &buf, true, false)
            .expect("release");
        bm.checkpoint().expect("checkpoint 3");
        assert_eq!(bm.free_count(), 0, "the index is allocated again");

        // undo checkpoint 3: new version non-empty, previous version empty.
        assert!(
            bm.undo(true)
                .expect("undo must not report a reconciliation failure"),
            "undo should have reverted checkpoint 3"
        );
        assert!(bm.index_provider.is_free(0), "buffer 0 is empty again");
        assert_eq!(bm.free_count(), 1);
        assert_eq!(bm.allocated_count(), 0);

        // redo checkpoint 3: node non-empty, current version empty -> allocate.
        assert!(bm
            .redo()
            .expect("redo must not report a reconciliation failure"));
        assert_eq!(bm.free_count(), 0);
        assert_eq!(bm.allocated_count(), 1);

        let mut got = bm.get_buffer(0).expect("re-allocated buffer is readable");
        assert_eq!(got[0], 1);
        got[0] = 9;
        bm.release_buffer(0, &got, true, false).expect("release");
        bm.dispose();
    }

    /// Redo counterpart of the same defect: undo a delete (index re-allocated),
    /// then redo it.  Java frees the index unconditionally
    /// (JavaBufferMgr.java:1433-1439).
    #[test]
    fn redo_of_a_deleted_buffer_frees_the_index_without_reconciling() {
        let mut bm = open(10);
        let (id, _) = bm.create_buffer().expect("create");
        write_dirty(&mut bm, id, 1);
        bm.checkpoint().expect("checkpoint 1");

        bm.delete_buffer(id).expect("delete");
        bm.checkpoint().expect("checkpoint 2");
        assert_eq!(bm.free_count(), 1);

        // Undo the delete: previous version non-empty -> allocate (BM:1349-1353).
        assert!(bm.undo(true).expect("undo delete"));
        assert_eq!(bm.free_count(), 0);
        assert_eq!(bm.allocated_count(), 1);

        // Redo the delete: node empty, current version non-empty -> free.
        assert!(bm
            .redo()
            .expect("redo must not report a reconciliation failure"));
        assert_eq!(bm.free_count(), 1);
        assert!(bm.index_provider.is_free(0));
        assert_eq!(bm.allocated_count(), 0);
        bm.dispose();
    }

    #[test]
    fn undo_false_clears_the_redo_stack() {
        let mut bm = open(10);
        for i in 0..3 {
            let (id, _) = bm.create_buffer().expect("create");
            write_dirty(&mut bm, id, i as u8);
            bm.checkpoint().expect("checkpoint");
        }
        assert_eq!(bm.undo_count(), 3);
        assert!(bm.undo(true).expect("undo"));
        assert!(bm.has_redo());
        assert_eq!(bm.redo_count(), 1);
        assert!(bm.undo(false).expect("non-redoable undo"));
        // undo(false) disposes the redo stack (BM:1353-1357).
        assert!(!bm.has_redo());
        assert_eq!(bm.redo_count(), 0);
        bm.dispose();
    }

    #[test]
    fn redo_replays_a_non_redoable_undo() {
        let mut bm = open(10);
        let (id, _) = bm.create_buffer().expect("create");
        write_dirty(&mut bm, id, 1);
        bm.checkpoint().expect("checkpoint");
        assert_eq!(bm.allocated_count(), 1);
        assert!(bm.undo(true).expect("undo"));
        assert_eq!(bm.allocated_count(), 0);
        assert!(bm.redo().expect("redo"));
        assert_eq!(bm.allocated_count(), 1);
        assert_eq!(bm.redo_count(), 0);
        bm.dispose();
    }

    #[test]
    fn pack_checkpoints_marks_non_undoable_changes() {
        // maxUndos = 2 -> maxCheckpoints = 3, so the fourth checkpoint packs the
        // oldest one into the baseline (BM:484-510).
        let mut bm = open(2);
        assert_eq!(bm.max_undos(), 3);
        for i in 0..5 {
            let (id, _) = bm.create_buffer().expect("create");
            write_dirty(&mut bm, id, i as u8);
            bm.checkpoint().expect("checkpoint");
        }
        assert!(bm.undo_count() <= 2);
        assert!(bm.has_non_undoable_changes());
        // Undo everything: the history is gone but isChanged() stays true
        // (BM:1220, intentional).
        while bm.has_undo() {
            assert!(bm.undo(true).expect("undo"));
        }
        assert!(bm.at_checkpoint());
        assert!(bm.is_changed());
        bm.dispose();
    }

    #[test]
    fn max_undos_truncation_packs_history() {
        let mut bm = open(10);
        assert_eq!(bm.max_undos(), 11);
        for i in 0..4 {
            let (id, _) = bm.create_buffer().expect("create");
            write_dirty(&mut bm, id, i as u8);
            bm.checkpoint().expect("checkpoint");
        }
        assert_eq!(bm.undo_count(), 4);
        bm.set_max_undos(2).expect("set max undos");
        assert_eq!(bm.max_undos(), 3);
        assert!(bm.undo_count() <= 2);
        assert!(bm.has_non_undoable_changes());
        bm.dispose();
    }

    #[test]
    fn clear_checkpoints_preserves_the_upstream_plus_one_drift() {
        let mut bm = open(3);
        assert_eq!(bm.max_undos(), 4);
        let (id, _) = bm.create_buffer().expect("create");
        write_dirty(&mut bm, id, 1);
        bm.clear_checkpoints().expect("clear");
        // faithful to BufferMgr.clearCheckpoints (DA27-recon §2.4): upstream +1
        // drift preserved — 4 -> 5, not 4.
        assert_eq!(bm.max_undos(), 5);
        bm.clear_checkpoints().expect("clear");
        assert_eq!(bm.max_undos(), 6);
        bm.dispose();
    }

    #[test]
    fn corrupted_state_disables_can_save_and_buffer_access() {
        let mut bm = open(10);
        let (id, buf) = bm.create_buffer().expect("create");
        bm.release_buffer(id, &buf, true, false).expect("release");
        bm.set_corrupted_state();
        assert!(bm.is_corrupted());
        assert!(!bm.can_save());
        let err = bm
            .get_buffer(id)
            .expect_err("corrupted manager must refuse");
        assert_eq!(err.message(), "Corrupted BufferMgr state");
        assert_eq!(err.kind(), BmErrorKind::Io);
        bm.dispose();
    }

    #[test]
    fn checkpoint_rejects_locked_buffers() {
        let mut bm = open(10);
        let (id0, buf) = bm.create_buffer().expect("create");
        bm.release_buffer(id0, &buf, true, false).expect("release");
        // An *open* checkpoint plus a locked buffer is what the asserts guard
        // (BufferMgr.java:1195-1196 / 1289-1290 / 1379-1380).
        let (_id1, _locked) = bm.create_buffer().expect("create locked");
        let err = bm
            .checkpoint()
            .expect_err("checkpoint with a lock must fail");
        assert!(err
            .message()
            .starts_with("Can't checkpoint with locked buffers"));
        assert_eq!(err.kind(), BmErrorKind::IllegalState);
        let err = bm.undo(true).expect_err("undo with a lock must fail");
        assert!(err.message().starts_with("Can't undo with locked buffers"));
        let err = bm.redo().expect_err("redo with a lock must fail");
        assert!(err.message().starts_with("Can't redo with locked buffers"));
        bm.dispose();
    }

    #[test]
    fn source_file_backed_manager_reads_buffers_and_free_indexes() {
        use crate::db::bfile::BufferFile;

        let path = std::env::temp_dir().join(format!(
            "gn_bmgr_src_{}_{}.gbf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        {
            let mut f = BufferFile::create(&path, 1019).expect("create source");
            let data = vec![0x5au8; 1019];
            f.put_buffer(0, 0, false, Some(&data)).expect("put 0");
            f.put_buffer(1, 1, true, None).expect("put 1");
            f.set_free_indexes(&[1]).expect("free indexes");
            f.close().expect("close");
        }

        let mut bm = Bm::open(Some(&path), 0, MINIMUM_CACHE_SIZE, 10).expect("open from source");
        assert_eq!(bm.buffer_size(), 1019);
        assert_eq!(bm.allocated_count(), 1);
        assert_eq!(bm.free_count(), 1);
        assert!(bm.can_save());

        let got = bm.get_buffer(0).expect("get buffer 0");
        assert_eq!(got[0], 0x5a);
        bm.release_buffer(0, &got, false, false)
            .expect("clean release");

        let err = bm.get_buffer(1).expect_err("empty buffer must be rejected");
        assert_eq!(err.message(), "Invalid buffer: 1");

        bm.dispose();
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn index_provider_matches_java_semantics() {
        let mut p = IndexProvider::new();
        assert_eq!(p.allocate_index(), 0);
        assert_eq!(p.allocate_index(), 1);
        p.free_index(0);
        assert!(p.is_free(0));
        assert_eq!(p.allocate_index(), 0);
        assert!(!p.allocate_index_at(0));
        assert!(p.allocate_index_at(4));
        assert_eq!(p.index_count(), 5);
        assert_eq!(p.free_indexes(), vec![2, 3]);
        assert!(!p.truncate(5));
        assert!(p.truncate(3));
        assert_eq!(p.index_count(), 3);
        assert_eq!(p.free_indexes(), vec![2]);
    }

    #[test]
    fn status_info_reports_the_java_fields() {
        let mut bm = open(10);
        let info = bm.status_info();
        assert!(info.contains("Checkpoints: "));
        assert!(info.contains("Buffer size: 1019"));
        assert!(info.contains("Cache hits: "));
        assert!(info.contains("Locked buffers: 0"));
        assert!(info.ends_with('\n'));
        assert!(!info.contains("Corrupt"));
        bm.set_corrupted_state();
        assert!(bm.status_info().starts_with("BufferMgr is Corrupt!\n"));
        bm.dispose();
    }

    /* -------------------------------------------------------------- *
     * S3 save plane
     * -------------------------------------------------------------- */

    fn temp_file(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "gn_bmgr_save_{}_{}_{}.gbf",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn never_cancel() -> impl Fn() -> bool {
        || false
    }

    /// `save()` with no source file: Java throws `IOException("Save not allowed")`
    /// (`BufferMgr.save` first check, JavaBufferMgr.java:1847-1849).
    #[test]
    fn save_without_a_source_file_is_not_allowed() {
        let mut bm = open(10);
        let out = temp_file("nosource");
        let err = bm.save(&out, &never_cancel()).expect_err("save must fail");
        assert_eq!(err.kind(), BmErrorKind::Io);
        assert_eq!(err.message(), "Save not allowed");
        assert!(!out.exists(), "no target may be written");
        bm.dispose();
    }

    /// `save()` and `saveAs()` refuse to run while a buffer is locked
    /// (JavaBufferMgr.java:1856-1858 / 1949-1953).
    #[test]
    fn save_rejects_locked_buffers() {
        use crate::db::bfile::BufferFile;

        let src = temp_file("locked_src");
        {
            let mut f = BufferFile::create(&src, 1019).expect("create source");
            f.close().expect("close");
        }
        let mut bm = Bm::open(Some(&src), 0, MINIMUM_CACHE_SIZE, 10).expect("open source");
        let (id, buf) = bm.create_buffer().expect("create");
        let err = bm
            .save(&temp_file("locked_out"), &never_cancel())
            .expect_err("save must fail");
        assert_eq!(err.message(), "Attempted save while buffers are locked");
        let err = bm
            .save_as(&temp_file("locked_out2"), &never_cancel())
            .expect_err("saveAs must fail");
        assert_eq!(err.message(), "Attempted saveAs while buffers are locked");
        bm.release_buffer(id, &buf, true, false).expect("release");
        bm.dispose();
        let _ = fs::remove_file(&src);
    }

    /// `saveAs` needs an empty target (`LocalBufferFile.getIndexCount() != 0`
    /// → `IllegalArgumentException("Empty buffer file must be provided")`).
    #[test]
    fn save_as_requires_an_empty_target() {
        use crate::db::bfile::BufferFile;

        let src = temp_file("ne_src");
        {
            let mut f = BufferFile::create(&src, 1019).expect("create source");
            f.close().expect("close");
        }
        let out = temp_file("ne_out");
        {
            let mut f = BufferFile::create(&out, 1019).expect("create target");
            f.put_buffer(0, 0, false, Some(&vec![7u8; 1019]))
                .expect("put target block");
            f.close().expect("close");
        }
        let mut bm = Bm::open(Some(&src), 0, MINIMUM_CACHE_SIZE, 10).expect("open source");
        let err = bm
            .save_as(&out, &never_cancel())
            .expect_err("saveAs must fail");
        assert_eq!(err.kind(), BmErrorKind::IllegalArg);
        assert_eq!(err.message(), "Empty buffer file must be provided");
        bm.dispose();
        let _ = fs::remove_file(&src);
        let _ = fs::remove_file(&out);
    }

    /// The monitor short-circuits the save with `GN_E_CANCELLED` semantics.
    #[test]
    fn save_reports_monitor_cancellation() {
        let mut bm = open(10);
        let (id, buf) = bm.create_buffer().expect("create");
        bm.release_buffer(id, &buf, true, false).expect("release");
        let err = bm
            .save_as(&temp_file("cancel"), &|| true)
            .expect_err("save must be cancelled");
        assert_eq!(err.kind(), BmErrorKind::Cancelled);
        bm.dispose();
    }

    /// `saveAs` into a zero-length file (what `new LocalBufferFile(file,
    /// bufferSize)` leaves on disk, LocalBufferFile.java:244-266) must create
    /// the `.gbf` header itself.
    #[test]
    fn save_as_creates_the_header_of_a_fresh_empty_file() {
        use crate::db::bfile::BufferFile;

        let out = temp_file("empty");
        fs::File::create(&out).expect("create empty file");
        assert_eq!(fs::metadata(&out).expect("stat").len(), 0);

        let mut bm = open(10);
        let (id, mut buf) = bm.create_buffer().expect("create");
        buf[0] = 0x11;
        buf[1018] = 0x22;
        bm.release_buffer(id, &buf, true, false).expect("release");
        bm.save_as(&out, &never_cancel()).expect("saveAs");

        let mut f = BufferFile::open(&out, true).expect("reopen");
        assert_eq!(f.index_count(), 1);
        assert_eq!(f.buffer_size(), 1019);
        let mut got = vec![0u8; 1019];
        f.get_buffer(0, &mut got).expect("get");
        assert_eq!(got[0], 0x11);
        assert_eq!(got[1018], 0x22);
        bm.dispose();
        let _ = fs::remove_file(&out);
    }

    /// Full round trip: data, free chain, index count and parameters survive
    /// the native save and are readable by a freshly opened manager.
    #[test]
    fn save_as_writes_buffers_free_chain_and_parameters() {
        use crate::db::bfile::BufferFile;

        // Parameters live in the cache file, which is seeded from the source
        // (initialize_cache) — that is what `doSave` copies into the target.
        let src = temp_file("full_src");
        {
            let mut f = BufferFile::create(&src, 1019).expect("create source");
            f.set_param("Language", 17).expect("source param");
            f.close().expect("close");
        }

        let mut bm = Bm::open(Some(&src), 0, MINIMUM_CACHE_SIZE, 10).expect("open source");
        let mut ids = Vec::new();
        for i in 0..4i32 {
            let (id, mut buf) = bm.create_buffer().expect("create");
            buf[0] = 0xa0 + i as u8;
            bm.release_buffer(id, &buf, true, false).expect("release");
            ids.push(id);
        }
        // Free id 1 and id 3: the free chain must carry both.
        bm.delete_buffer(1).expect("delete 1");
        bm.delete_buffer(3).expect("delete 3");
        assert_eq!(bm.get_free_indexes(), vec![1, 3]);

        let out = temp_file("full");
        bm.save_as(&out, &never_cancel()).expect("saveAs");

        let mut f = BufferFile::open(&out, true).expect("reopen");
        assert_eq!(f.index_count(), 4);
        assert_eq!(f.get_free_indexes().to_vec(), vec![1, 3]);
        assert_eq!(f.get_param("Language"), Some(17));
        let mut got = vec![0u8; 1019];
        f.get_buffer(0, &mut got).expect("get 0");
        assert_eq!(got[0], 0xa0);
        f.get_buffer(2, &mut got).expect("get 2");
        assert_eq!(got[0], 0xa2);
        drop(f);

        let mut reopened =
            Bm::open(Some(&out), 0, MINIMUM_CACHE_SIZE, 10).expect("reopen as source");
        assert_eq!(reopened.allocated_count(), 2);
        assert_eq!(reopened.free_count(), 2);
        assert!(reopened.can_save());
        assert!(!reopened.is_changed());
        reopened.dispose();

        bm.dispose();
        let _ = fs::remove_file(&src);
        let _ = fs::remove_file(&out);
    }

    /// `save()` into the save file of an existing source: unchanged buffers are
    /// not re-streamed (the target keeps the source content through the
    /// checkpoint rule `id < preSaveCnt && checkpoint == 0 && !modified`), while
    /// the modified one is.
    #[test]
    fn save_only_streams_the_modified_buffers() {
        use crate::db::bfile::BufferFile;

        let src = temp_file("mod_src");
        {
            let mut f = BufferFile::create(&src, 1019).expect("create source");
            for id in 0..2i32 {
                f.put_buffer(id, id, false, Some(&vec![0x30 + id as u8; 1019]))
                    .expect("put");
            }
            f.close().expect("close");
        }

        let mut bm = Bm::open(Some(&src), 0, MINIMUM_CACHE_SIZE, 10).expect("open source");
        // Load buffer 1 and modify it; buffer 0 stays untouched.
        let mut buf = bm.get_buffer(1).expect("get 1");
        buf[0] = 0x99;
        bm.release_buffer(1, &buf, true, false).expect("release 1");

        let out = temp_file("mod_out");
        bm.save(&out, &never_cancel()).expect("save");

        let mut f = BufferFile::open(&out, true).expect("reopen");
        assert_eq!(f.index_count(), 2);
        let mut got = vec![0u8; 1019];
        f.get_buffer(0, &mut got).expect("get 0");
        assert_eq!(got[0], 0x30, "untouched buffer comes from the source");
        f.get_buffer(1, &mut got).expect("get 1");
        assert_eq!(got[0], 0x99, "modified buffer was streamed");
        bm.dispose();
        let _ = fs::remove_file(&src);
        let _ = fs::remove_file(&out);
    }

    /// The `save()` target is the session's pre-save scratch file: its Java side
    /// writes whole buffers through `put()` before the `.gbf` header exists
    /// (LocalManagedBufferFile.PreSaveTask), so the target can be a non-empty
    /// raw buffer stream.  The kernel must restart such a target, not fail with
    /// "Unrecognized file format" — a byte-for-byte snapshot follows anyway.
    #[test]
    fn save_restarts_a_target_that_is_not_a_buffer_file_yet() {
        use crate::db::bfile::BufferFile;

        let out = temp_file("raw_target");
        // Whole blocks of non-header bytes: length is a multiple of the block
        // size, so this is what an unflushed Java pre-save file looks like.
        fs::write(&out, vec![0x7eu8; 1024 * 2]).expect("write raw target");

        let src = temp_file("raw_src");
        {
            let mut f = BufferFile::create(&src, 1019).expect("create source");
            f.put_buffer(0, 0, false, Some(&vec![0x31u8; 1019]))
                .expect("put");
            f.close().expect("close");
        }
        let mut bm = Bm::open(Some(&src), 0, MINIMUM_CACHE_SIZE, 10).expect("open source");
        let mut buf = bm.get_buffer(0).expect("get");
        buf[0] = 0x42;
        bm.release_buffer(0, &buf, true, false).expect("release");
        bm.save(&out, &never_cancel()).expect("save");

        let mut f = BufferFile::open(&out, true).expect("reopen");
        assert_eq!(f.index_count(), 1);
        let mut got = vec![0u8; 1019];
        f.get_buffer(0, &mut got).expect("get");
        assert_eq!(got[0], 0x42);
        bm.dispose();
        let _ = fs::remove_file(&src);
        let _ = fs::remove_file(&out);
    }

    /* -------------------------------------------------------------- *
     * L1 B2 controlled recovery application
     * -------------------------------------------------------------- */

    fn recovery_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "gn_bmgr_recovery_{}_{}_{}.grf",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn recovery_snapshot(tag: &str) -> std::path::PathBuf {
        use crate::db::recovery::RecoveryFile;

        let path = recovery_path(tag);
        let mut file = RecoveryFile::create(&path, 77, 6, 1019, Vec::new()).unwrap();
        file.put_buffer(5, &vec![0x55; 1019]).unwrap();
        file.put_buffer(1, &vec![0x11; 1019]).unwrap();
        file.set_free_index_list(&[0, 3]).unwrap();
        file.close().unwrap();
        path
    }

    fn stored_buffer(bm: &Bm, id: i32) -> &[u8] {
        let node = bm.get_cached_buffer_node(id).unwrap().unwrap();
        bm.nodes[node].buffer.as_deref().unwrap()
    }

    #[test]
    fn recovery_restores_indexes_free_list_buffers_and_snapshot_flag() {
        use crate::db::recovery::RecoveryFile;

        let path = recovery_snapshot("success");
        let mut bm = open(10);
        bm.modified_since_snapshot = true;
        let mut recovery = RecoveryFile::open_read(&path).unwrap();
        recovery.apply_to_bm(&mut bm, &|| false).unwrap();

        assert_eq!(bm.index_provider.index_count(), 6);
        assert_eq!(bm.get_free_indexes(), [0, 3]);
        assert_eq!(bm.allocated_count(), 4);
        assert!(bm.at_checkpoint());
        assert!(!bm.is_changed());
        assert!(!bm.modified_since_snapshot());
        assert!(!bm.is_corrupted());
        let node1 = bm.get_cached_buffer_node(1).unwrap().unwrap();
        let node5 = bm.get_cached_buffer_node(5).unwrap().unwrap();
        assert_eq!(
            bm.nodes[node1].disk_cache_index, 0,
            "source id 1 installs first"
        );
        assert_eq!(
            bm.nodes[node5].disk_cache_index, 1,
            "source id 5 installs second"
        );
        for (id, byte) in [(1, 0x11), (5, 0x55)] {
            let data = bm.get_buffer(id).unwrap();
            assert_eq!(data, vec![byte; 1019]);
            bm.release_buffer(id, &data, false, false).unwrap();
        }
        bm.dispose();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recovery_setters_restore_layout_and_reset_snapshot_flag() {
        let mut bm = open(10);
        bm.set_index_count(6).unwrap();
        bm.set_free_index_list(&[0, 3]).unwrap();
        bm.modified_since_snapshot = true;
        bm.reset_modified_since_snapshot().unwrap();
        assert_eq!(bm.index_provider.index_count(), 6);
        assert_eq!(bm.get_free_indexes(), [0, 3]);
        assert!(!bm.modified_since_snapshot());
        assert_eq!(bm.allocated_count(), 4);
        bm.dispose();
    }

    #[test]
    fn recovery_checkpoints_an_open_target_checkpoint() {
        let mut bm = open(10);
        bm.start_checkpoint();
        bm.modified_since_snapshot = true;
        assert!(!bm.at_checkpoint());
        bm.apply_recovery(1, &[], vec![(0, vec![0x44; 1019])], &|| false)
            .unwrap();
        assert!(bm.at_checkpoint());
        assert!(!bm.modified_since_snapshot());
        assert_eq!(bm.get_buffer(0).unwrap(), vec![0x44; 1019]);
        bm.release_buffer(0, &vec![0x44; 1019], false, false)
            .unwrap();
        bm.dispose();
    }

    #[test]
    fn recovery_rejects_size_mismatch_before_changing_target() {
        use crate::db::recovery::RecoveryFile;

        let path = recovery_path("size");
        let mut file = RecoveryFile::create(&path, 77, 6, 1018, Vec::new()).unwrap();
        file.put_buffer(1, &vec![0x11; 1018]).unwrap();
        file.close().unwrap();
        let mut bm = open(10);
        let (id, data) = bm.create_buffer().unwrap();
        bm.release_buffer(id, &data, true, false).unwrap();
        bm.checkpoint().unwrap();

        let mut recovery = RecoveryFile::open_read(&path).unwrap();
        let error = recovery.apply_to_bm(&mut bm, &|| false).unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalArg);
        assert_eq!(error.message(), "Bad buffer size");
        assert_eq!(bm.index_provider.index_count(), 1);
        assert_eq!(stored_buffer(&bm, id), data);
        assert!(
            bm.is_corrupted(),
            "a failed recovery must poison the target"
        );
        bm.dispose();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recovery_cancellation_and_bad_data_never_publish_partial_state() {
        let mut bm = open(10);
        let (id, mut original) = bm.create_buffer().unwrap();
        original.fill(0x7a);
        bm.release_buffer(id, &original, true, false).unwrap();
        bm.checkpoint().unwrap();

        let error = bm
            .apply_recovery(6, &[0, 3], vec![(5, vec![0x55; 1019])], &|| true)
            .unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::Cancelled);
        assert_eq!(bm.index_provider.index_count(), 1);
        assert!(bm.get_free_indexes().is_empty());
        assert_eq!(stored_buffer(&bm, id), original);
        assert!(bm.is_corrupted());

        let mut bad = open(10);
        let error = bad
            .apply_recovery(
                6,
                &[0, 3],
                vec![(1, vec![0x11; 1019]), (5, vec![0x55; 1018])],
                &|| false,
            )
            .unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalArg);
        assert_eq!(error.message(), "Bad buffer size");
        assert_eq!(bad.index_provider.index_count(), 0);
        assert!(bad.get_free_indexes().is_empty());
        assert!(bad.is_corrupted());
        bad.dispose();
        bm.dispose();
    }

    #[test]
    fn recovery_mid_cancellation_poisons_published_indexes_before_buffers() {
        let mut bm = open(10);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let error = bm
            .apply_recovery(6, &[0, 3], vec![(5, vec![0x55; 1019])], &|| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2
            })
            .unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::Cancelled);
        assert_eq!(bm.index_provider.index_count(), 6);
        assert_eq!(bm.get_free_indexes(), [0, 3]);
        assert!(bm.get_cached_buffer_node(5).unwrap().is_none());
        assert!(bm.is_corrupted());
        bm.dispose();
    }

    #[test]
    fn recovery_late_cache_io_failure_poisons_target() {
        use crate::db::recovery::RecoveryFile;

        let path = recovery_snapshot("io");
        let mut bm = open(10);
        bm.cache_file.as_mut().unwrap().close().unwrap();
        let mut recovery = RecoveryFile::open_read(&path).unwrap();
        let error = recovery.apply_to_bm(&mut bm, &|| false).unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::Io);
        assert_eq!(
            bm.index_provider.index_count(),
            6,
            "index publication preceded cache I/O"
        );
        assert!(bm.is_corrupted());
        assert!(bm.get_buffer(5).is_err());
        bm.dispose();
        fs::remove_file(path).unwrap();
    }

    fn recovery_observable_state(bm: &Bm) -> String {
        format!(
            "index={:?} free={:?} table={:?} nodes={:#?} checkpoints={:?} redo={:?} current={:?} cp={} mods={} modified={} nonundo={} locks={} cache_free={:?} params={:?}",
            bm.index_provider,
            bm.get_free_indexes(),
            bm.buffer_table,
            bm.nodes,
            bm.checkpoint_heads,
            bm.redo_checkpoint_heads,
            bm.current_checkpoint_head,
            bm.current_checkpoint,
            bm.mod_count,
            bm.modified_since_snapshot,
            bm.has_non_undoable_changes,
            bm.lock_count,
            bm.cache_index_provider.free_indexes(),
            bm.cache_file.as_ref().map(|f| f.param_names()),
        )
    }

    fn write_allocated_dirty(bm: &mut Bm, byte: u8) {
        let (_, mut data) = bm.create_buffer().unwrap();
        data.fill(byte);
        bm.release_buffer(bm.index_provider.index_count() - 1, &data, true, false)
            .unwrap();
    }

    #[test]
    fn recovery_source_cancellation_between_reads_never_publishes() {
        use crate::db::bfile::BufferFile;
        use crate::db::recovery::RecoveryFile;

        let path = recovery_snapshot("between-reads");
        // The second mapped source buffer has a bad stored prefix. If it is read,
        // staging fails with BAD_MAP instead of observing the cancellation first.
        {
            let mut file = BufferFile::open(&path, false).unwrap();
            file.put_buffer(0, 99, false, Some(&vec![0x55; 1019]))
                .unwrap();
            file.close().unwrap();
        }
        let mut bm = open(10);
        write_allocated_dirty(&mut bm, 0x7a);
        bm.checkpoint().unwrap();
        let before = recovery_observable_state(&bm);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let mut recovery = RecoveryFile::open_read(&path).unwrap();
        let error = recovery
            .apply_to_bm(&mut bm, &|| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2
            })
            .unwrap_err();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(
            error.kind(),
            BmErrorKind::Cancelled,
            "poll 3 must cancel before the second source read"
        );
        assert_eq!(
            bm.recovery_cache_writes, 0,
            "no staged buffer was published"
        );
        assert_eq!(recovery_observable_state(&bm), before);
        assert!(bm.is_corrupted());
        bm.dispose();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recovery_failure_quarantines_every_data_and_history_mutator() {
        let mut bm = open(10);
        bm.apply_recovery(1, &[], vec![(0, vec![1; 1019])], &|| true)
            .unwrap_err();
        let before = recovery_observable_state(&bm);
        assert!(bm.create_buffer().is_err());
        assert!(bm.release_buffer(9, &[1; 1019], true, false).is_err());
        assert!(bm.delete_buffer(9).is_err());
        assert!(bm.undo(true).is_err());
        assert!(bm.redo().is_err());
        assert!(bm.set_max_undos(2).is_err());
        assert!(bm.clear_checkpoints().is_err());
        assert!(bm.checkpoint().is_err());
        assert!(bm.set_index_count(2).is_err());
        assert!(bm.set_free_index_list(&[0]).is_err());
        assert!(bm.set_parameter("x", 1).is_err());
        assert!(bm.set_parameter_order(&["x"]).is_err());
        assert!(bm.reset_modified_since_snapshot().is_err());
        let out = recovery_path("quarantined-save");
        assert!(bm.save(&out, &|| false).is_err());
        assert!(bm.save_as(&out, &|| false).is_err());
        assert_eq!(recovery_observable_state(&bm), before);
        assert!(bm.is_corrupted());
        bm.dispose();
        let _ = fs::remove_file(out);
    }

    #[test]
    fn recovery_disposes_old_history_and_keeps_reused_version_links_acyclic() {
        let mut bm = open(10);
        write_allocated_dirty(&mut bm, 0x11);
        bm.checkpoint().unwrap();
        let mut second = bm.get_buffer(0).unwrap();
        second.fill(0x22);
        bm.release_buffer(0, &second, true, false).unwrap();
        bm.checkpoint().unwrap();
        assert!(bm.undo(true).unwrap());
        assert!(bm.has_redo());
        let redo_node = bm.nodes[bm.redo_checkpoint_heads[0]]
            .next_in_checkpoint
            .unwrap();

        bm.apply_recovery(6, &[3], vec![(0, vec![0x55; 1019])], &|| false)
            .unwrap();
        assert!(!bm.has_undo());
        assert!(!bm.has_redo());
        assert_eq!(bm.checkpoint_heads.len(), 1);
        assert!(!bm.redo().unwrap());
        let node = bm.get_cached_buffer_node(0).unwrap().unwrap();
        let head = bm.table_get(0).unwrap();
        let tail = bm.nodes[node].next_version.unwrap();
        assert_eq!(bm.nodes[tail].id, TAIL);
        assert_eq!(bm.nodes[node].prev_version, Some(head));
        assert_eq!(bm.nodes[node].next_version, Some(tail));
        assert_eq!(bm.nodes[tail].prev_version, Some(node));
        assert_ne!(node, redo_node);
        assert_eq!(bm.get_buffer(0).unwrap(), vec![0x55; 1019]);
        bm.release_buffer(0, &vec![0x55; 1019], false, false)
            .unwrap();
        bm.dispose();
    }

    #[test]
    fn recovery_empties_populated_free_node_and_reuses_its_id() {
        let mut bm = open(10);
        let (id, mut old) = bm.create_buffer().unwrap();
        old.fill(0x7a);
        bm.release_buffer(id, &old, true, false).unwrap();
        bm.checkpoint().unwrap();

        bm.apply_recovery(6, &[3, 0], vec![], &|| false).unwrap();
        assert!(bm.get_buffer(0).is_err());
        assert_eq!(bm.get_free_indexes(), [3, 0]);
        let (reused, buf) = bm.create_buffer().unwrap();
        assert_eq!(reused, 0);
        assert_eq!(buf.len(), 1019);
        bm.release_buffer(reused, &buf, true, false).unwrap();
        bm.dispose();
    }

    #[test]
    fn recovery_index_setter_shrink_also_disposes_all_high_versions() {
        let mut bm = open(10);
        bm.set_index_count(9).unwrap();
        let (id, data) = bm.create_buffer().unwrap();
        assert_eq!(id, 9);
        bm.release_buffer(id, &data, true, false).unwrap();
        bm.checkpoint().unwrap();
        let mut next = bm.get_buffer(9).unwrap();
        next[0] = 0x44;
        bm.release_buffer(9, &next, true, false).unwrap();
        bm.checkpoint().unwrap();
        bm.set_index_count(2).unwrap();
        assert_eq!(
            bm.buffer_table.len(),
            2 + INITIAL_BUFFER_TABLE_SIZE as usize
        );
        for head in &bm.checkpoint_heads {
            let mut at = bm.nodes[*head].next_in_checkpoint;
            while let Some(node) = at {
                assert!(bm.nodes[node].id < 2);
                at = bm.nodes[node].next_in_checkpoint;
            }
        }
        assert!(bm.get_buffer(9).is_err());
        let (id, _) = bm.create_buffer().unwrap();
        assert_eq!(id, 2);
        bm.dispose();
    }

    #[test]
    fn recovery_index_setter_shrink_removes_only_out_of_range_redo_state() {
        let mut bm = open(10);
        for byte in [0x11, 0x22, 0x33] {
            let (id, mut data) = bm.create_buffer().unwrap();
            data.fill(byte);
            bm.release_buffer(id, &data, true, false).unwrap();
        }
        bm.checkpoint().unwrap();
        for (id, byte) in [(1, 0x44), (2, 0x55)] {
            let mut data = bm.get_buffer(id).unwrap();
            data.fill(byte);
            bm.release_buffer(id, &data, true, false).unwrap();
        }
        bm.checkpoint().unwrap();
        assert!(bm.undo(true).unwrap());
        assert_eq!(bm.redo_count(), 1);
        let redo_head = bm.redo_checkpoint_heads[0];
        let first_redo = bm.nodes[redo_head].next_in_checkpoint.unwrap();
        let in_range_redo = bm.nodes[first_redo].next_in_checkpoint.unwrap();
        let redo_tail = bm.nodes[in_range_redo].next_in_checkpoint.unwrap();
        assert_eq!(bm.nodes[first_redo].id, 2);
        assert_eq!(bm.nodes[in_range_redo].id, 1);
        assert_eq!(bm.nodes[redo_tail].id, TAIL);

        bm.set_index_count(2).unwrap();
        assert_eq!(
            bm.buffer_table.len(),
            2 + INITIAL_BUFFER_TABLE_SIZE as usize
        );
        assert_eq!(bm.redo_count(), 1, "in-range redo must survive");
        assert_eq!(bm.redo_checkpoint_heads, [redo_head]);
        assert_eq!(bm.nodes[redo_head].next_in_checkpoint, Some(in_range_redo));
        assert_eq!(bm.nodes[in_range_redo].next_in_checkpoint, Some(redo_tail));
        assert_eq!(bm.nodes[redo_tail].prev_in_checkpoint, Some(in_range_redo));
        assert_eq!(bm.nodes[first_redo].prev_in_checkpoint, None);
        assert_eq!(bm.nodes[first_redo].next_in_checkpoint, None);
        assert_eq!(bm.nodes[first_redo].disk_cache_index, -1);
        assert!(bm.get_buffer(2).is_err());
        for head in &bm.checkpoint_heads {
            let mut node = bm.nodes[*head].next_in_checkpoint;
            while let Some(n) = node {
                assert!(bm.nodes[n].id < 2);
                node = bm.nodes[n].next_in_checkpoint;
            }
        }
        for entry in bm.buffer_table.iter().flatten() {
            let mut version = bm.nodes[*entry].next_version;
            while let Some(node) = version {
                assert!(bm.nodes[node].id < 2);
                version = bm.nodes[node].next_version;
            }
        }

        assert!(bm.redo().unwrap(), "in-range redo must still execute");
        assert_eq!(bm.index_provider.index_count(), 2);
        assert_eq!(bm.get_buffer(1).unwrap(), vec![0x44; 1019]);
        bm.release_buffer(1, &vec![0x44; 1019], false, false)
            .unwrap();
        assert!(
            !bm.redo().unwrap(),
            "high-ID redo must not re-extend the table"
        );
        assert_eq!(bm.index_provider.index_count(), 2);
        assert!(bm.get_buffer(2).is_err());
        bm.dispose();
    }

    #[test]
    fn recovery_free_id_is_unreadable_even_when_source_still_has_data() {
        use crate::db::bfile::BufferFile;

        let path = recovery_path("free-source");
        let mut source = BufferFile::create(&path, 1019).unwrap();
        source
            .put_buffer(0, 0, false, Some(&vec![0x7a; 1019]))
            .unwrap();
        source.close().unwrap();
        let mut bm = Bm::open(Some(&path), 1024, MINIMUM_CACHE_SIZE, 10).unwrap();
        bm.apply_recovery(1, &[0], vec![], &|| false).unwrap();
        assert!(
            bm.get_buffer(0).is_err(),
            "a free id must not fall through to source I/O"
        );
        let (id, data) = bm.create_buffer().unwrap();
        assert_eq!(id, 0);
        bm.release_buffer(id, &data, true, false).unwrap();
        bm.dispose();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recovery_shrink_disposes_high_nodes_and_checkpoint_references() {
        let mut bm = open(10);
        bm.set_index_count(9).unwrap();
        let (high, data) = bm.create_buffer().unwrap();
        assert_eq!(high, 9);
        bm.release_buffer(high, &data, true, false).unwrap();
        bm.set_index_count(10).unwrap();
        bm.checkpoint().unwrap();

        bm.apply_recovery(2, &[], vec![(1, vec![0x44; 1019])], &|| false)
            .unwrap();
        assert_eq!(
            bm.buffer_table.len(),
            2 + INITIAL_BUFFER_TABLE_SIZE as usize
        );
        assert!(bm.get_buffer(9).is_err());
        for head in &bm.checkpoint_heads {
            let mut at = bm.nodes[*head].next_in_checkpoint;
            while let Some(node) = at {
                assert!(bm.nodes[node].id < 2);
                at = bm.nodes[node].next_in_checkpoint;
            }
        }
        for entry in bm.buffer_table.iter().flatten() {
            assert!(bm.nodes[*entry]
                .next_version
                .map_or(true, |n| bm.nodes[n].id < 2));
        }
        let (id, _) = bm.create_buffer().unwrap();
        assert_eq!(id, 2);
        bm.dispose();
    }

    #[test]
    fn recovery_cancellation_after_checkpoint_preserves_snapshot_flag() {
        let mut bm = open(10);
        bm.modified_since_snapshot = true;
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let error = bm
            .apply_recovery(1, &[], vec![(0, vec![0x44; 1019])], &|| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 4
            })
            .unwrap_err();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 5);
        assert_eq!(error.kind(), BmErrorKind::Cancelled);
        assert!(bm.at_checkpoint());
        assert!(bm.modified_since_snapshot());
        assert!(bm.is_corrupted());
        bm.dispose();
    }

    #[test]
    fn recovery_validation_table_rejects_bad_ids_without_publication() {
        let cases = [
            (-1, vec![], vec![], "Bad index count"),
            (
                crate::db::gbf::MAX_BUFFER_INDEX + 1,
                vec![],
                vec![],
                "Bad index count",
            ),
            (
                2,
                vec![-1],
                vec![],
                "Recovery file is corrupt - bad free list",
            ),
            (
                2,
                vec![2],
                vec![],
                "Recovery file is corrupt - bad free list",
            ),
            (
                2,
                vec![0, 0],
                vec![],
                "Recovery file is corrupt - bad free list",
            ),
            (
                2,
                vec![],
                vec![(-1, vec![1; 1019])],
                "Recovery file is corrupt - bad buffer map",
            ),
            (
                2,
                vec![],
                vec![(2, vec![1; 1019])],
                "Recovery file is corrupt - bad buffer map",
            ),
            (
                2,
                vec![],
                vec![(0, vec![1; 1019]), (0, vec![2; 1019])],
                "Recovery file is corrupt - bad buffer map",
            ),
            (
                2,
                vec![0],
                vec![(0, vec![1; 1019])],
                "Recovery file is corrupt - bad buffer map",
            ),
            (2, vec![], vec![(0, vec![1; 1018])], "Bad buffer size"),
        ];
        for (count, free, buffers, message) in cases {
            let mut bm = open(10);
            write_allocated_dirty(&mut bm, 0x7a);
            bm.checkpoint().unwrap();
            let before = recovery_observable_state(&bm);
            let error = bm
                .apply_recovery(count, &free, buffers, &|| false)
                .unwrap_err();
            assert_eq!(error.message(), message);
            assert_eq!(recovery_observable_state(&bm), before);
            assert!(bm.is_corrupted());
            bm.dispose();
        }
    }

    #[test]
    fn recovery_sorts_direct_input_and_cancels_at_later_boundaries() {
        let mut bm = open(10);
        bm.apply_recovery(
            6,
            &[],
            vec![(5, vec![0x55; 1019]), (1, vec![0x11; 1019])],
            &|| false,
        )
        .unwrap();
        assert_eq!(
            bm.nodes[bm.get_cached_buffer_node(1).unwrap().unwrap()].disk_cache_index,
            0
        );
        assert_eq!(
            bm.nodes[bm.get_cached_buffer_node(5).unwrap().unwrap()].disk_cache_index,
            1
        );
        bm.dispose();

        for threshold in [3, 4] {
            let mut bm = open(10);
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let error = bm
                .apply_recovery(
                    6,
                    &[],
                    vec![(1, vec![0x11; 1019]), (5, vec![0x55; 1019])],
                    &|| calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= threshold,
                )
                .unwrap_err();
            assert_eq!(error.kind(), BmErrorKind::Cancelled);
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                threshold + 1
            );
            if threshold == 3 {
                assert!(bm.get_cached_buffer_node(1).unwrap().is_some());
                assert!(bm.get_cached_buffer_node(5).unwrap().is_none());
            } else {
                assert!(bm.get_cached_buffer_node(5).unwrap().is_some());
                assert_eq!(
                    bm.nodes[bm.get_cached_buffer_node(5).unwrap().unwrap()].disk_cache_index,
                    1
                );
            }
            assert!(bm.is_corrupted());
            bm.dispose();
        }
    }

    #[test]
    fn recovery_later_cache_write_failure_keeps_sticky_corruption() {
        let mut bm = open(10);
        bm.cache_write_fail_at = Some(2);
        let error = bm
            .apply_recovery(
                6,
                &[],
                vec![(1, vec![0x11; 1019]), (5, vec![0x55; 1019])],
                &|| false,
            )
            .unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::Io);
        assert_eq!(bm.recovery_cache_writes, 2);
        assert!(bm.get_cached_buffer_node(1).unwrap().is_some());
        assert!(bm.get_cached_buffer_node(5).unwrap().is_none());
        assert!(bm.is_corrupted());
        assert!(bm.create_buffer().is_err());
        bm.dispose();
    }

    #[test]
    fn recovery_rejects_source_id_outside_index_and_free_map_overlap() {
        let mut bm = open(10);
        let error = bm
            .apply_recovery(6, &[0, 3], vec![(6, vec![0x11; 1019])], &|| false)
            .unwrap_err();
        assert_eq!(error.message(), "Recovery file is corrupt - bad buffer map");
        assert_eq!(bm.index_provider.index_count(), 0);
        assert!(bm.is_corrupted());

        let mut overlap = open(10);
        let error = overlap
            .apply_recovery(6, &[0, 3], vec![(3, vec![0x33; 1019])], &|| false)
            .unwrap_err();
        assert_eq!(error.message(), "Recovery file is corrupt - bad buffer map");
        assert_eq!(overlap.index_provider.index_count(), 0);
        assert!(overlap.is_corrupted());
        overlap.dispose();
        bm.dispose();
    }

    // ---- zero-copy page views -------------------------------------------

    #[test]
    fn buffer_view_writes_straight_into_the_cache_plane() {
        let mut bm = open(10);
        let (id, ptr, len) = bm.create_buffer_view().expect("create view");
        assert_eq!(len, bm.buffer_size() as usize);
        assert_eq!(bm.lock_count(), 1);
        // No copy anywhere between the caller and the cache plane: the bytes the
        // slice writes are the bytes the manager will later hand back.
        unsafe {
            let page = std::slice::from_raw_parts_mut(ptr, len);
            page[0] = 0x5a;
            page[len - 1] = 0xa5;
            page[len / 2] = 0x11;
        }
        bm.unpin_buffer_view(id, None, true, false)
            .expect("unpin dirty");
        assert_eq!(bm.lock_count(), 0);
        assert!(bm.allocated_count() >= 1);
        bm.checkpoint().expect("checkpoint");

        let got = bm.get_buffer(id).expect("get");
        assert_eq!(got[0], 0x5a);
        assert_eq!(got[got.len() / 2], 0x11);
        assert_eq!(got[got.len() - 1], 0xa5);
        bm.release_buffer(id, &got, false, false)
            .expect("clean release");
    }

    #[test]
    fn materialised_view_copies_back_exactly_once() {
        let mut bm = open(10);
        let (id, ptr, len) = bm.create_buffer_view().expect("create view");
        let mut copy = vec![0u8; len];
        copy.copy_from_slice(unsafe { std::slice::from_raw_parts(ptr, len) });
        copy[0] = 0x77;
        copy[len - 1] = 0x88;
        bm.unpin_buffer_view(id, Some(&copy), true, false)
            .expect("unpin dirty");
        assert_eq!(bm.lock_count(), 0);
        bm.checkpoint().expect("checkpoint");

        let got = bm.get_buffer(id).expect("get");
        assert_eq!(got, copy);
        bm.release_buffer(id, &got, false, false)
            .expect("clean release");
    }

    #[test]
    fn pinned_view_keeps_its_plane_out_of_the_writable_cache() {
        let mut bm = open(10);
        let (id, ptr, len) = bm.create_buffer_view().expect("create view");
        // A second allocation must not hand the pinned plane out again while the
        // caller still holds the view: the bytes at `ptr` stay ours.
        let (other, other_ptr, other_len) = bm.create_buffer_view().expect("second view");
        assert_ne!(ptr, other_ptr, "two live views must not share a plane");
        unsafe {
            let page = std::slice::from_raw_parts_mut(ptr, len);
            page[0] = 0x42;
            let other_page = std::slice::from_raw_parts_mut(other_ptr, other_len);
            other_page[0] = 0x24;
        }
        assert_eq!(bm.lock_count(), 2);
        bm.unpin_buffer_view(other, None, true, false)
            .expect("unpin other");
        bm.unpin_buffer_view(id, None, true, false).expect("unpin");
        assert_eq!(bm.lock_count(), 0);
        bm.checkpoint().expect("checkpoint");
        assert_eq!(bm.get_buffer(id).expect("get id")[0], 0x42);
        assert_eq!(bm.get_buffer(other).expect("get other")[0], 0x24);
        assert!(bm.checkpoint().is_err() || bm.lock_count() == 2);
        bm.unpin_all();
    }

    #[test]
    fn view_of_existing_buffer_matches_the_copied_read() {
        let mut bm = open(10);
        let (id, mut buf) = bm.create_buffer().expect("create");
        buf[0] = 0x01;
        buf[5] = 0x06;
        bm.release_buffer(id, &buf, true, false).expect("release");
        bm.checkpoint().expect("checkpoint");

        let copied = bm.get_buffer(id).expect("get copy");
        bm.release_buffer(id, &copied, false, false)
            .expect("clean release");

        let (ptr, len, empty) = bm.pin_buffer_view(id).expect("pin view");
        assert!(!empty);
        let seen = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        bm.unpin_buffer_view(id, None, false, false)
            .expect("unpin clean");
        assert_eq!(seen, copied);
        assert_eq!(bm.lock_count(), 0);
    }

    #[test]
    fn view_of_missing_buffer_is_rejected() {
        let mut bm = open(10);
        let error = bm.pin_buffer_view(7).unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalArg);
        assert_eq!(error.message(), "Buffer index out of range");
        assert_eq!(bm.lock_count(), 0);
    }

    #[test]
    fn released_view_is_rejected_before_any_state_change() {
        let mut bm = open(10);
        let (existing, mut buf) = bm.create_buffer().expect("create");
        buf[0] = 0x11;
        bm.release_buffer(existing, &buf, true, false)
            .expect("release");
        bm.checkpoint().expect("checkpoint");

        let (_, view_len, empty) = bm.pin_buffer_view(existing).expect("pin view");
        assert_eq!(view_len, bm.buffer_size() as usize);
        assert!(!empty);
        let (fresh, _, _) = bm.create_buffer_view().expect("create view");
        assert_eq!(bm.lock_count(), 2);
        let node = bm
            .table_get(existing)
            .and_then(|head| bm.nodes[head].next_version)
            .expect("live node of the pinned page");
        assert!(bm.nodes[node].locked);

        let page = vec![0xaa; bm.buffer_size() as usize];
        for dirty in [true, false] {
            for id in [existing, fresh] {
                // The three release paths a `DataBuffer` can reach: `releaseBuffer`
                // (both dirty flags), `releaseCleanBuffer` and `releaseDirtyBuffer`.
                let error = bm.release_buffer(id, &page, dirty, false).unwrap_err();
                assert_eq!(error.kind(), BmErrorKind::IllegalState);
                assert_eq!(error.message(), "Invalid buffer state");
                let error = bm.release_clean_buffer(id, &page, false).unwrap_err();
                assert_eq!(error.kind(), BmErrorKind::IllegalState);
                assert_eq!(error.message(), "Invalid buffer state");
                let error = bm.release_dirty_buffer(id, &page, false).unwrap_err();
                assert_eq!(error.kind(), BmErrorKind::IllegalState);
                assert_eq!(error.message(), "Invalid buffer state");
                // Refused before any state change: the lock count, the view entry
                // and the node's lock all survive, and the manager stays usable.
                assert_eq!(bm.lock_count(), 2, "id {} dirty {}", id, dirty);
                assert!(bm.views.contains_key(&id), "view {} must survive", id);
                assert!(bm.nodes[node].locked, "node {} must stay locked", node);
                assert!(!bm.is_corrupted(), "a wrong caller is not a damaged ledger");
            }
        }

        assert_eq!(bm.views.len(), 2);
        bm.unpin_buffer_view(fresh, None, true, false)
            .expect("unpin fresh");
        bm.unpin_buffer_view(existing, None, false, false)
            .expect("unpin existing");
        assert_eq!(bm.lock_count(), 0);
        assert!(bm.views.is_empty());
        bm.dispose();
    }

    #[test]
    fn dispose_with_a_live_view_is_reported_and_cleared() {
        let mut bm = open(10);
        let (id, _, _) = bm.create_buffer_view().expect("create view");
        let cache_path = bm.cache_file_path().to_path_buf();
        assert!(!cache_path.as_os_str().is_empty());

        let error = bm.try_dispose().unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalState);
        assert_eq!(error.message(), format!("Buffer in use: {}", id));
        // The teardown still ran — the cache file is gone and no view can point
        // into a released page afterwards — and the manager is torn down once.
        assert!(bm.views.is_empty());
        assert_eq!(bm.lock_count(), 0);
        assert!(bm.is_disposed());
        assert!(!cache_path.exists(), "the cache file is released");
        assert!(
            !bm.is_corrupted(),
            "an unreturned view is a caller bug, not a damaged ledger"
        );
        assert!(bm.try_dispose().is_ok(), "dispose stays idempotent");
        assert_eq!(bm.lock_count(), 0);
    }

    #[test]
    fn wrong_sized_view_unpin_keeps_the_view_retryable() {
        let mut bm = open(10);
        let (id, ptr, len) = bm.create_buffer_view().expect("create view");
        unsafe {
            std::slice::from_raw_parts_mut(ptr, len)[0] = 0x9c;
        }

        let short = vec![0u8; len - 1];
        let pooled_before = bm.pooled_planes.len();
        let error = bm
            .unpin_buffer_view(id, Some(&short), true, false)
            .unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalArg);
        assert_eq!(error.message(), "Bad buffer size");
        // The refused call moved nothing: the page is still the caller's view, the
        // lock count is untouched and the manager is not poisoned, so the caller
        // can simply retry — on the same id, in the same view shape.
        assert!(!bm.is_corrupted());
        assert_eq!(bm.lock_count(), 1);
        assert!(bm.views.contains_key(&id));
        assert_eq!(
            bm.pooled_planes.len(),
            pooled_before,
            "no plane to the pool"
        );

        let full = vec![0x9c; len];
        bm.unpin_buffer_view(id, Some(&full), true, false)
            .expect("retry with the right shape");
        assert_eq!(bm.lock_count(), 0);
        assert!(bm.views.is_empty());
        bm.checkpoint().expect("checkpoint");
        assert_eq!(bm.get_buffer(id).expect("get")[0], 0x9c);
    }

    #[test]
    fn deleting_a_viewed_buffer_is_rejected_before_any_state_change() {
        let mut bm = open(10);
        let (id, mut buf) = bm.create_buffer().expect("create");
        buf[0] = 0x5a;
        bm.release_buffer(id, &buf, true, false).expect("release");
        bm.checkpoint().expect("checkpoint");

        let (_, view_len, empty) = bm.pin_buffer_view(id).expect("pin view");
        assert_eq!(view_len, bm.buffer_size() as usize);
        assert!(!empty);
        let node = bm
            .table_get(id)
            .and_then(|head| bm.nodes[head].next_version)
            .expect("live node of the viewed page");

        let error = bm.delete_buffer(id).unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalState);
        assert_eq!(error.message(), "Invalid buffer state");
        // `deleteBuffer` runs inside the corruption wrapper; the guard sits ahead
        // of `get_buffer` and outside that wrapper, so a viewed page is refused
        // here instead of failing as `Io("Locked buffer")` and poisoning the
        // manager. Nothing moved: lock, view entry and node stay as they were.
        assert_eq!(bm.lock_count(), 1);
        assert!(bm.views.contains_key(&id));
        assert!(bm.nodes[node].locked);
        assert!(!bm.is_corrupted());

        let page = vec![0x5a; bm.buffer_size() as usize];
        bm.unpin_buffer_view(id, Some(&page), true, false)
            .expect("unpin view");
        assert_eq!(bm.lock_count(), 0);
        // With the view returned the ordinary delete path is unchanged: the page
        // is fetched, dropped and its id handed back to the free stack.
        bm.delete_buffer(id).expect("delete the returned page");
        assert_eq!(bm.lock_count(), 0);
        assert_eq!(bm.index_provider.free_indexes(), vec![id]);

        // A page locked by a *pin* is not a view, so the guard does not catch it
        // and the ordinary path is unchanged: `getBuffer` drops the pin first and
        // the delete goes through, without corruption.
        let (pinned, buf) = bm.create_buffer().expect("create pinned");
        bm.release_buffer(pinned, &buf, true, false)
            .expect("release");
        bm.checkpoint().expect("checkpoint");
        bm.set_pin_limit(4).expect("pin limit");
        assert!(bm.pin_buffer_cached(pinned));
        assert_eq!(bm.lock_count(), 1);
        bm.delete_buffer(pinned).expect("delete a pinned page");
        assert_eq!(bm.lock_count(), 0);
        assert_eq!(bm.pinned_count(), 0);
        assert!(!bm.is_corrupted());
        bm.dispose();
    }

    #[test]
    fn rejected_buffer_view_allocation_does_not_eat_its_index() {
        let mut bm = open(10);
        let (id, _, _) = bm.create_buffer_view().expect("create view");
        // The free list can hand back an id that is still viewed — a recovery map
        // may list it (`set_free_index_list`) — and reusing that id is refused, so
        // the rejection must not consume the index it looked at.
        bm.index_provider.free_index(id);
        let count = bm.index_provider.index_count();
        let error = bm.create_buffer_view().unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalState);
        assert_eq!(error.message(), format!("Buffer in use: {}", id));
        assert_eq!(bm.index_provider.index_count(), count);
        assert_eq!(bm.index_provider.free_indexes(), vec![id]);

        bm.unpin_buffer_view(id, None, true, false)
            .expect("unpin view");
        let (reused, _, _) = bm.create_buffer_view().expect("reuse the freed id");
        assert_eq!(reused, id);
        bm.unpin_buffer_view(reused, None, true, false)
            .expect("unpin reused");
        bm.dispose();
    }

    #[test]
    fn view_pin_never_swallows_a_transaction_pin() {
        let mut bm = open(10);
        bm.set_pin_limit(4).expect("pin limit");
        let (id, buf) = bm.create_buffer().expect("create");
        bm.release_buffer(id, &buf, true, false).expect("release");
        bm.checkpoint().expect("checkpoint");

        assert!(bm.pin_buffer_cached(id), "the read path pins the page");
        assert_eq!(bm.pinned_count(), 1);
        let error = bm.pin_buffer_view(id).unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalState);
        assert_eq!(error.message(), format!("Buffer pinned: {}", id));
        // The transaction pin is still there — a view must not take the page over
        // by dropping somebody else's pin — and no view was handed out.
        assert_eq!(bm.pinned_count(), 1);
        assert_eq!(bm.lock_count(), 1);
        assert!(bm.views.is_empty());
        assert!(!bm.is_corrupted());
        bm.unpin_all();
        assert_eq!(bm.lock_count(), 0);
        assert_eq!(bm.pinned_count(), 0);
    }

    #[test]
    fn recycled_pinned_buffer_id_is_reusable_as_a_view() {
        let mut bm = open(10);
        bm.set_pin_limit(4).expect("pin limit");
        let (id, mut buf) = bm.create_buffer().expect("create");
        buf[0] = 0x42;
        bm.release_buffer(id, &buf, true, false).expect("release");
        bm.checkpoint().expect("checkpoint");
        assert!(bm.pin_buffer_cached(id), "the read path pins the page");
        assert_eq!(bm.pinned_count(), 1);
        assert_eq!(bm.lock_count(), 1);

        // Replay of the analysis failure: the table engine pinned a btree page
        // (`engine.rs` `pin_buffer_cached`), its id went back on the free stack,
        // and the next `createBuffer` — what `Table.putRecord` asks for — reused
        // it. Refusing that reuse is what Java turned into
        // `IOException: Invalid buffer state` inside `ApplyDataArchiveAnalyzer`.
        bm.index_provider.free_index(id);
        let (reused, ptr, len) = bm.create_buffer_view().expect("reuse a pinned id");
        assert_eq!(reused, id);
        assert_eq!(len, bm.buffer_size() as usize);
        assert_eq!(bm.pinned_count(), 0, "the pin gives way to the reuse");
        assert_eq!(bm.lock_count(), 1, "only the new view holds the page");
        assert!(bm.views.contains_key(&reused));
        assert!(!bm.is_corrupted());
        unsafe {
            std::slice::from_raw_parts_mut(ptr, len)[0] = 0x7e;
        }
        assert_eq!(unsafe { *ptr }, 0x7e, "the view pointer is writable");

        bm.unpin_buffer_view(reused, None, true, false)
            .expect("unpin the recycled view");
        assert_eq!(bm.lock_count(), 0);
        assert!(bm.views.is_empty());
        bm.dispose();
    }

    #[test]
    fn recycled_view_id_is_still_refused_while_the_view_is_open() {
        let mut bm = open(10);
        let (id, _, _) = bm.create_buffer_view().expect("create view");
        // The free stack can offer an id that is open as a view (a recovery map
        // lists it). Reuse must still be refused — handing out a second owner of
        // one plane is the case the check is for — and refusing must not consume
        // the index.
        bm.index_provider.free_index(id);
        let error = bm.create_buffer_view().unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalState);
        assert_eq!(error.message(), format!("Buffer in use: {}", id));
        assert_eq!(bm.index_provider.free_indexes(), vec![id]);
        assert_eq!(bm.views.len(), 1);
        assert!(bm.views.contains_key(&id));
        assert_eq!(bm.lock_count(), 1);
        assert!(!bm.is_corrupted());

        bm.unpin_buffer_view(id, None, true, false).expect("unpin");
        assert_eq!(bm.lock_count(), 0);
        bm.dispose();
    }

    /// The state behind `IOException: Invalid buffer state` out of
    /// `gn_bmgr_create_buffer_view` (`ApplyDataArchiveAnalyzer` ->
    /// `CallingConventionDBAdapterV0.getCallingConventionId` ->
    /// `FixedKeyNode.<init>`).
    ///
    /// A deleted page puts its id back on the free stack while its node keeps the
    /// last plane in the memory cache. Reads of other pages then push that plane
    /// out (`getCacheBuffer` unloads it into the disk cache and takes the bytes:
    /// BufferMgr.java:631-636), which leaves the node in the *normal* state of a
    /// clean page — `buffer == None`, `locked == false`, `diskCacheIndex >= 0`.
    /// The next `createBuffer` recycles that id and the view path refused the
    /// reuse, although `createBuffer` (JavaBufferMgr.java:1021-1036) and
    /// `Bm::create_buffer` both take a plain `getCacheBuffer()` plane in exactly
    /// that case.
    #[test]
    fn recycled_id_whose_plane_was_evicted_is_still_allocatable_as_a_view() {
        let mut bm = open(10);
        let size = bm.buffer_size() as usize;
        let (id, mut plane) = bm.create_buffer().expect("create");
        plane[0] = 0x11;
        bm.release_buffer(id, &plane, true, true)
            .expect("delete the page");
        assert_eq!(bm.index_provider.free_indexes(), vec![id]);
        let node = bm
            .table_get(id)
            .and_then(|head| bm.nodes[head].next_version)
            .expect("the deleted page keeps its node");

        // Exactly the two steps of the eviction walk in `get_cache_buffer`.
        bm.unload_cached_node(node)
            .expect("flush to the disk cache");
        let evicted = bm.take_from_cache(node).expect("plane leaves the cache");
        bm.return_free_buffer(evicted);
        assert!(bm.nodes[node].buffer.is_none());
        assert!(!bm.nodes[node].locked);
        assert!(bm.nodes[node].disk_cache_index >= 0, "bytes are on disk");
        assert_eq!(bm.lock_count(), 0);
        assert!(!bm.is_corrupted());

        let (reused, ptr, len) = bm
            .create_buffer_view()
            .expect("a plane-less clean node is recyclable, not corrupt");
        assert_eq!(reused, id, "the peeked id is the one handed out");
        assert_eq!(len, size);
        assert_eq!(bm.lock_count(), 1);
        assert!(bm.views.contains_key(&reused));
        assert_eq!(bm.index_provider.free_indexes(), Vec::<i32>::new());
        assert!(!bm.is_corrupted());
        unsafe {
            std::slice::from_raw_parts_mut(ptr, len)[0] = 0x3c;
        }

        // The recycled page becomes an ordinary dirty page: the new plane is the
        // page, and the stale image of the deleted page (`disk_cache_index` is
        // not cleared by the recycle — Java `removeFromCache` does not clear
        // `diskCacheIndex` either) must not come back through `loadCachedNode`.
        bm.unpin_buffer_view(reused, None, true, false)
            .expect("unpin the recycled view");
        assert_eq!(bm.lock_count(), 0);
        assert!(bm.views.is_empty());
        let stale = bm.nodes[node].disk_cache_index;
        assert!(stale >= 0, "the deleted page image is still on disk");
        bm.unload_cached_node(node)
            .expect("the dirty recycle overwrites that image");
        let pushed_out = bm.take_from_cache(node).expect("evict again");
        bm.return_free_buffer(pushed_out);
        assert!(bm.nodes[node].buffer.is_none());
        let reloaded = bm.get_buffer(reused).expect("reload from the disk cache");
        assert_eq!(
            reloaded[0], 0x3c,
            "the recycled bytes, not the deleted page"
        );
        assert_eq!(reloaded.len(), size);
        bm.release_buffer(reused, &reloaded, false, false)
            .expect("clean release");
        assert_eq!(bm.lock_count(), 0);
        bm.dispose();
    }

    /// The other half of the guard in `create_buffer_view` is real and stays: a
    /// page whose plane is still handed out (locked) must not get a second owner.
    /// Here the id was freed twice — the page is out with a caller while its id
    /// sits on the free stack — and handing it to a view would give one node two
    /// owners, whose release would then trip `views.contains_key` in
    /// `release_clean_buffer`/`release_dirty_buffer` and poison the manager.
    #[test]
    fn recycled_id_whose_page_is_still_locked_is_refused_as_a_view() {
        let mut bm = open(10);
        let (id, plane) = bm.create_buffer().expect("create");
        bm.release_buffer(id, &plane, true, false)
            .expect("release the page dirty");
        // A second write path takes the page out (which locks the node) and the
        // id goes back on the free stack underneath it — the state a leaked or
        // double-freed index leaves behind.
        let held = bm.get_buffer(id).expect("take the page out");
        bm.index_provider.free_index(id);

        let error = bm.create_buffer_view().unwrap_err();
        assert_eq!(error.kind(), BmErrorKind::IllegalState);
        assert_eq!(error.message(), "Invalid buffer state");
        // Refused before any state change: the index is not consumed, the page
        // is still locked and no view exists.
        assert_eq!(bm.index_provider.free_indexes(), vec![id]);
        assert_eq!(bm.lock_count(), 1);
        assert!(bm.views.is_empty());
        assert!(!bm.is_corrupted());

        bm.release_buffer(id, &held, false, false)
            .expect("release the page");
        assert_eq!(bm.lock_count(), 0);
        bm.dispose();
    }
}
