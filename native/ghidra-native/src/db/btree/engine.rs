//! Persistent table engine shell and handle lifecycle (DA60 §5.3).
//!
//! Every table owns a strong `Arc` to its buffer manager, but keeps its opaque
//! handle as well: persistence must not turn a disposed/replaced manager into a
//! usable table. Every operation resolves that handle again and checks the cell
//! identity and disposed state before touching engine state.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use super::super::bmgr::Bm;
use super::super::ffi_bmgr::{lock_bm, lookup_cell};
use super::super::table::{
    AnchoredPage, Bounds, Direction, Page, Stats, GN_E_BAD_HANDLE, GN_E_CLOSED, GN_E_ILLEGAL_STATE,
};
use super::cursor::{self, CursorState};
use super::field_iter::FieldIter;
use super::fieldkey::{key_shape, LONG_KEY_TYPE};
use crate::db::table::KeyBound;

// Re-exported so db::table::* (and the ABI layer) can classify a key type
// without reaching into the btree module directly. The glob re-export in
// db::table is the only caller, which the lint cannot see.
#[allow(unused_imports)]
pub(crate) use super::fieldkey::check_key_type;

use super::node::{NodeImageStore, OpJournal};
use crate::db::native_reader::MASTER_FIELDS;
use crate::{set_err, GN_E_INTERNAL};

/// Owned persistent table state.
pub(crate) struct Engine {
    pub bm: Arc<Mutex<Bm>>,
    /// Cross-operation, read-only page images. Coherence is maintained by
    /// [`with_node_cache`]; disabled whenever the buffer manager is shared with
    /// another native handle on the same file.
    pub images: Arc<Mutex<NodeImageStore>>,
    /// P6: validate images by per-page version (snapshot of
    /// `GN_TREE_SCOPED_CACHE` at open time).
    pub scoped_cache: bool,
    /// Opaque manager handle used to detect disposal/replacement on every call.
    pub bmgr: u64,
    pub root: i32,
    /// A failed commit may have flushed bytes or freed buffers. Bm owns physical
    /// recovery; this handle must never traverse its retained root afterwards.
    pub commit_failed: bool,

    /// Raw key type byte the table was opened with. Only `3` (long keys) has a
    /// record codec in this engine; the field-key node families are read-only
    /// through `field_iter`, so every record API must reject them instead of
    /// decoding their bytes with the long-key layout.
    pub key_type: u8,
    pub fixed_length: Option<i32>,
    #[allow(dead_code)] // Retained schema metadata for Tasks 2–10.
    pub schema_version: u8,
    #[allow(dead_code)] // Retained schema metadata for Tasks 2–10.
    pub field_types: Vec<u8>,
    /// Monotonic token for zero-copy record views. Every write, table close and
    /// explicit invalidation bumps it; a view records the epoch it was created
    /// at, so a view handed out before a mutation can never be read afterwards.
    /// This is the invalidation rule, not a convention: `session_view` rejects a
    /// mismatched epoch on every access.
    pub view_epoch: u64,
    /// Last root page image used by the direct view path: id, the page version
    /// it was read at, and the bytes. The root is visited by every lookup, so
    /// re-resolving it through the image store each time is pure overhead. A
    /// version match is the same validity proof the store relies on, so a write
    /// to (or deletion of) the root page can never be served from here.
    pub root_image: Option<(i32, u64, Arc<Vec<u8>>)>,
    /// G1: the highest primary key ever stored in this table, Java
    /// `Table.maximumKey` (`db/Table.java:46`). `i64::MIN` is Java's
    /// `Long.MIN_VALUE` sentinel for "no key was ever used"; every raise is
    /// persisted to the master record's column 7, a delete never lowers it.
    pub max_key: i64,
    /// G1: `(master root buffer, table number)` once the caller bound this table
    /// to its master record, else `None`. Unbound tables still raise the mark
    /// in memory; they just have nowhere to persist it.
    pub master: Option<(i32, i64)>,
    /// G3: the page plane moved under this table (undo/redo), so the in-memory
    /// mark may be ahead of the master record's column 7. The next read of the
    /// mark reloads it, which is what makes a key handed out inside an aborted
    /// transaction available again (`Table.tableRecordChanged` reloads the
    /// column for the same reason, `db/Table.java:292-308`).
    pub max_key_dirty: bool,
    /// G5 (A09, DA175): the schema version read from the bound master record's
    /// column 1 (`db/TableRecord.java:29`). The engine only exposes this stored
    /// value; comparing it with the adapter's version and deciding about an
    /// upgrade stays with the shell (adapter), so nothing here rejects a bind.
    pub stored_schema_version: Option<i32>,
}

struct TableState {
    engine: Arc<Mutex<Engine>>,
    closed: bool,
}

struct CursorSlot {
    table: u64,
    generation: u32,
    /// The table's `view_epoch` when the cursor opened. A10: a caller compares
    /// this with the table's current epoch to learn its position may be stale;
    /// the engine itself never fails a step for it (Java re-anchors instead,
    /// `Table.java:2775-2824`).
    epoch: u64,
    state: Arc<Mutex<CursorState>>,
}

/// Read-only raw-key iterator handle.
///
/// It lives in its own map so the record cursor space (which owns bounds and
/// comparison order) never sees it, while `close_cursor` still accepts either
/// handle so callers keep a single close path.
struct RawIterSlot {
    table: u64,
    generation: u32,
    /// Table `view_epoch` at open time; see [`CursorSlot::epoch`].
    epoch: u64,
    state: Arc<Mutex<RawIterState>>,
}

struct RawIterState {
    iter: FieldIter,
    /// Row pulled while establishing that the previous page was the last one.
    pending: Option<(Vec<u8>, Vec<u8>)>,
    exhausted: bool,
    /// Scan direction the cursor was opened with.
    reverse: bool,
}

#[derive(Default)]
struct Handles {
    next: u64,
    tables: HashMap<u64, TableState>,

    raw_iters: HashMap<u64, RawIterSlot>,
    cursors: HashMap<u64, CursorSlot>,
}

static HANDLES: LazyLock<Mutex<Handles>> = LazyLock::new(|| Mutex::new(Handles::default()));

fn lock<T>(cell: &Mutex<T>) -> MutexGuard<'_, T> {
    cell.lock().unwrap_or_else(|error| error.into_inner())
}

fn generation(handle: u64) -> u32 {
    handle as u32
}

fn new_handle(handles: &mut Handles) -> u64 {
    let slot = handles.next;
    handles.next = handles.next.wrapping_add(1);
    (slot << 32) | 1
}

fn bad_handle() -> i32 {
    set_err("bad handle", GN_E_BAD_HANDLE);
    GN_E_BAD_HANDLE
}

fn closed() -> i32 {
    set_err("table is closed", GN_E_CLOSED);
    GN_E_CLOSED
}

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

// Run a node operation, discarding staged bytes on error and flushing only
// successful results. The caller publishes mutation results only after this
// returns `Ok`; a release failure leaves the old root published and any physical
// cleanup/recovery to BufferMgr.
//
// When the table's image store is enabled, the operation brackets `Bm::mod_count`:
// entry clears the store if another writer moved the count since the last
// validation, and exit compares the observed growth with the growth this
// operation attributes to its own releases. A mismatch means a writer this
// table cannot see touched the file, so every image is dropped (and the
// generation is left where it was) instead of being served against new pages.
thread_local! {
    /// One journal per thread, re-armed with `reset` for each operation. The
    /// node map, touched/evict lists and undo arena keep their capacity, which
    /// removes several allocations from every put (and every read).
    static POOLED_JOURNAL: std::cell::RefCell<Option<OpJournal>> =
        const { std::cell::RefCell::new(None) };
}

fn take_journal(bm: &Arc<std::sync::Mutex<crate::db::bmgr::Bm>>) -> OpJournal {
    POOLED_JOURNAL
        .with(|slot| slot.borrow_mut().take())
        .unwrap_or_else(|| OpJournal::new(Arc::clone(bm)))
}

fn put_journal(journal: OpJournal) {
    POOLED_JOURNAL.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(journal);
        }
    });
}

pub(super) fn with_node_cache<T>(
    engine: &mut Engine,
    read_only: bool,
    body: impl FnOnce(&mut OpJournal) -> Result<T, i32>,
) -> Result<T, i32> {
    let (m0, pin_limit, is_shared) = {
        let mut bm = lock(&engine.bm);
        let m0 = bm.mod_count();
        let pin_limit = bm.pin_limit();
        if !read_only && pin_limit > 0 {
            // A write may hand a pinned plane back to the dirty path; release the
            // transaction pins before the first page is taken.
            bm.unpin_all();
        }
        (m0, pin_limit, bm.is_shared())
    };
    let scoped = engine.scoped_cache;
    let store = if is_shared {
        // Two native managers on one file do not share a modification count;
        // keep reading through this manager and never serve a shared image.
        let mut guard = lock(&engine.images);
        if !guard.is_empty() {
            guard.clear();
        }
        None
    } else {
        let store = Arc::clone(&engine.images);
        // Scoped mode validates each hit against its own page version, so an
        // entry survives another table's write while a direct write to its
        // page is caught on lookup. The fallback keeps the historical
        // whole-store invalidation keyed on `Bm::mod_count`.
        if !scoped {
            lock(&store).begin(m0 as u64);
        }
        Some(store)
    };
    let mut cache = match &store {
        Some(store) => {
            let mut cache = take_journal(&engine.bm);
            cache.reset(Arc::clone(&engine.bm), Some(Arc::clone(store)), read_only);
            if scoped {
                cache.enable_page_versions();
            }
            cache
        }
        None => {
            let mut cache = take_journal(&engine.bm);
            cache.reset(Arc::clone(&engine.bm), None, read_only);
            cache
        }
    };
    let outcome = body(&mut cache);
    let result = match outcome {
        Ok(value) => match cache.release_all() {
            Ok(evict) => {
                // Clean internal pages are kept as images: a pinned one is
                // re-inserted (its bytes were never copied into BufferMgr), one
                // that was already image-backed keeps its valid entry. The
                // journal already excluded them from `evict`.
                let kept = cache.take_clean_internal_images();
                if let Some(store) = &store {
                    if scoped {
                        // Per-page versions already invalidate every page this
                        // commit dirty-released; evict precisely the ids this
                        // operation touched and leave the rest of the tree's
                        // images alone. A read never changes a page. Clean
                        // internal pages are kept instead: their version did not
                        // move, so the image stays coherent and the next put can
                        // descend without pinning them again.
                        if !read_only {
                            let mut guard = lock(store);
                            if !evict.is_empty() {
                                guard.evict(&evict);
                            }
                            if !kept.is_empty() {
                                let bm = lock(&engine.bm);
                                for (id, image) in kept {
                                    if let Some(version) = bm.page_version(id) {
                                        guard.insert_versioned(id, image, version);
                                    }
                                }
                            }
                        } else if pin_limit > 0 {
                            // Transaction pin (L1′ step 3): keep the pages this
                            // read touched resident and version-free until the
                            // next boundary flush. Only already-cached pages:
                            // pinning must never become an I/O.
                            let mut bm = lock(&engine.bm);
                            for id in cache.touched() {
                                bm.pin_buffer_cached(*id);
                            }
                        }
                    } else {
                        // Read `mod_count` growth only after the commit's own
                        // releases ran; `own_delta` covers exactly those.
                        let own_delta = cache.mod_delta();
                        let m_end = lock(&engine.bm).mod_count();
                        let mut guard = lock(store);
                        if read_only {
                            guard.finish_read(m0, m_end, own_delta);
                        } else {
                            let cleared = guard.finish_write(m0, m_end, own_delta, &evict);
                            if !cleared {
                                for (id, image) in kept {
                                    guard.insert(id, image);
                                }
                            }
                        }
                    }
                }
                Ok(value)
            }
            Err(error) => {
                // Bm cannot roll back a partially completed release. Retain the
                // old root for diagnostics but make this handle unusable until
                // BufferMgr recovery and table reopen.
                engine.commit_failed = true;
                if let Some(store) = &store {
                    lock(store).clear();
                }
                Err(error)
            }
        },
        Err(error) => {
            // Preserve both the operation code and its diagnostic. Abort/cleanup
            // may set its own error, and must not replace the original failure or
            // cause a dirty reflush during cache drop.
            let kind = crate::gn_last_error_kind();
            let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) }
                .to_string_lossy()
                .into_owned();
            let _ = cache.abort();
            if let Some(store) = &store {
                if !scoped {
                    let own_delta = cache.mod_delta();
                    let m_end = lock(&engine.bm).mod_count();
                    lock(store).finish_read(m0, m_end, own_delta);
                }
            }
            set_err(&message, kind);
            Err(error)
        }
    };
    put_journal(cache);
    result
}

fn record_length(engine: &Engine) -> Result<usize, i32> {
    engine
        .fixed_length
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(|| internal("fixed-length records required for node reads"))
}

/// A raw-key table cannot be checked with the long-key codec: the field-key
/// leaves carry their own headers, so `validate_root` would reject every one of
/// them as an "invalid leaf root". Only the node type byte is checked here;
/// the layout is decoded lazily by `fieldnode` when a node is actually read.
fn validate_foreign_root(image: &[u8]) -> Result<(), i32> {
    match image.first() {
        Some(&node_type) if super::fieldkey::node_family(node_type).is_ok() => Ok(()),
        _ => Err(internal("invalid root node type for a raw-key table")),
    }
}

fn validate_root(node: &super::Node, record_length: Option<usize>) -> Result<(), i32> {
    if let Some(interior) = node.as_interior() {
        if interior.key_count() < 2 {
            return Err(internal("interior root has fewer than two children"));
        }
        Ok(())
    } else if record_length.is_some_and(|length| node.as_fixed_leaf(length).is_some())
        || (record_length.is_none() && node.buffer()[0] == 1)
    {
        Ok(())
    } else {
        Err(internal("invalid leaf root or record length"))
    }
}

/// Clone the table cell, rejecting unknown handles regardless of closed state.
fn known_table_cell(table: u64) -> Result<(Arc<Mutex<Engine>>, bool), i32> {
    let handles = lock(&HANDLES);
    match handles.tables.get(&table) {
        Some(slot) => Ok((Arc::clone(&slot.engine), slot.closed)),
        None => Err(bad_handle()),
    }
}

/// Mutations this table has seen through the kernel.
///
/// `view_epoch` is bumped on entry to every write (`put_body_observed_in`,
/// `delete_key_in`), so this is the count the tree's own view invalidation
/// already runs on: one call is one count, however many nodes the tree
/// touched inside. A *failed* write bumps it too — the epoch already means
/// "something may have moved", and a Java page cache that invalidates once
/// too often is safe where one that misses an invalidation is not.
pub(crate) fn table_mod_count(table: u64) -> Result<u64, i32> {
    let (cell, _closed) = known_table_cell(table)?;
    let engine = lock(&cell);
    Ok(engine.view_epoch)
}

/// The page plane moved under every table opened on `bmgr` (undo / redo), so
/// each of them must re-check its root.
///
/// Java does this in `Table.tableChanged` → `resetNativeStorage`
/// (`Table.java:292-308`): the root is re-read from the master record and the
/// modification count bumps. Here the root id is re-validated against the
/// manager instead: a root buffer that undo freed becomes `-1` (the table reads
/// empty until the shell re-binds it), while an in-place update whose root
/// survived the undo keeps working with its restored bytes. The view epoch
/// always bumps, so cursors and record views from before the move are refused.
pub(crate) fn reset_tables_on_bmgr(bmgr: u64) {
    let tables: Vec<Arc<Mutex<Engine>>> = {
        let handles = lock(&HANDLES);
        handles
            .tables
            .values()
            .map(|state| Arc::clone(&state.engine))
            .collect()
    };
    for cell in tables {
        let mut engine = lock(&cell);
        if engine.bmgr != bmgr {
            continue;
        }
        let root_alive = engine.root < 0 || lock(&engine.bm).has_buffer(engine.root);
        if !root_alive {
            engine.root = -1;
        }
        engine.root_image = None;
        engine.view_epoch += 1;
        // G3: the persisted mark may have moved with the pages.
        if engine.master.is_some() {
            engine.max_key_dirty = true;
        }
    }
}

/// A10: the table's current generation, the same counter `gn_table_mod_count`
/// reports. One number, one meaning: the shell's cache invalidation and the
/// cursor staleness check must agree, or `NativeTableStorage.tableChanged`
/// (`NativeTableStorage.java:2306-2324`) sees two counters drifting.
pub(crate) fn table_generation(table: u64) -> Result<u64, i32> {
    table_mod_count(table)
}

/// The generation a cursor (record or raw-key) was opened at.
fn cursor_opened_at(cursor: u64) -> Result<(u64, u64), i32> {
    let handles = lock(&HANDLES);
    if let Some(slot) = handles.cursors.get(&cursor) {
        if slot.generation == generation(cursor) {
            return Ok((slot.table, slot.epoch));
        }
    }
    if let Some(slot) = handles.raw_iters.get(&cursor) {
        if slot.generation == generation(cursor) {
            return Ok((slot.table, slot.epoch));
        }
    }
    Err(bad_handle())
}

/// A10: the generation this cursor anchored on.
pub(crate) fn cursor_generation(cursor: u64) -> Result<u64, i32> {
    Ok(cursor_opened_at(cursor)?.1)
}

/// A10: whether the table moved since the cursor opened. Reported, never fatal:
/// Java re-anchors a stale iterator by its key (`Table.java:2775-2824`,
/// `Table.java:3477-3479`) and never raises `ConcurrentModificationException`
/// anywhere in `Ghidra/Framework/DB`.
pub(crate) fn cursor_is_stale(cursor: u64) -> Result<bool, i32> {
    let (table, epoch) = cursor_opened_at(cursor)?;
    let (cell, is_closed) = known_table_cell(table)?;
    if is_closed {
        return Err(closed());
    }
    let current = {
        let engine = lock(&cell);
        engine.view_epoch
    };
    Ok(current != epoch)
}

fn known_cursor_cell(cursor: u64) -> Result<Arc<Mutex<CursorState>>, i32> {
    let handles = lock(&HANDLES);
    match handles.cursors.get(&cursor) {
        Some(slot) if slot.generation == generation(cursor) => Ok(Arc::clone(&slot.state)),
        _ => Err(bad_handle()),
    }
}

/// Clone the table cell, rejecting stale generations and closed tables.
fn table_cell(table: u64) -> Result<Arc<Mutex<Engine>>, i32> {
    let (cell, is_closed) = known_table_cell(table)?;
    if is_closed {
        return Err(closed());
    }
    Ok(cell)
}

/// Record APIs are defined only for long-key tables (key type `3`). Every other
/// node family is addressed by raw byte keys and is read-only through
/// `raw_iter_open`, so a record call must fail rather than reinterpret bytes.
fn ensure_long_keys(engine: &Engine) -> Result<(), i32> {
    if engine.key_type == LONG_KEY_TYPE {
        Ok(())
    } else {
        set_err("only long keys are supported", crate::GN_E_ILLEGAL_ARG);
        Err(crate::GN_E_ILLEGAL_ARG)
    }
}

/// Validate that the original manager handle still names this exact live cell.
fn validate_bm(engine: &Engine) -> Result<(), i32> {
    let current = lookup_cell(engine.bmgr)?;
    if !Arc::ptr_eq(&current, &engine.bm) {
        return Err(bad_handle());
    }
    if lock_bm(&engine.bm).is_disposed() {
        return Err(closed());
    }
    Ok(())
}

fn with_engine_mut<T>(
    table: u64,
    body: impl FnOnce(&mut Engine) -> Result<T, i32>,
) -> Result<T, i32> {
    let cell = table_cell(table)?;
    let mut engine = lock(&cell);
    validate_bm(&engine)?;
    ensure_usable(&engine)?;
    ensure_long_keys(&engine)?;
    body(&mut engine)
}

fn ensure_usable(engine: &Engine) -> Result<(), i32> {
    if engine.commit_failed {
        return Err(internal(
            "table commit failed; recover BufferMgr and reopen the table",
        ));
    }
    Ok(())
}

/// L1′ prototype (`ghidra.db.nativeSession.enabled`): one per-table session
/// which holds the engine cell directly. A `session_*` call skips the global
/// handle registry lookup and its mutex; the per-table engine lock and the
/// buffer-manager identity check stay, so a session fails in exactly the same
/// situations as a table handle.
///
/// Ownership: `session_open` boxes the session and returns the pointer as the
/// token; `session_close` frees it. The token is valid exactly once, like a
/// file descriptor: the Java wrapper keeps it in one field, zeroes the field
/// before closing and never closes twice. A zero token reports
/// `GN_E_BAD_HANDLE`; the magic catches a corrupted token.
pub(crate) struct Session {
    magic: u64,
    table: u64,
    cell: Arc<Mutex<Engine>>,
    /// Outstanding zero-copy record views handed out by this session. Dropping
    /// the session drops every image reference, which is what makes a view
    /// unusable after close.
    views: Mutex<ViewTable>,
}

/// Views are addressed by opaque tokens; 0 is never handed out so the Java side
/// can keep using it as "no view".
struct ViewTable {
    next: u64,
    entries: HashMap<u64, ViewEntry>,
}

impl ViewTable {
    fn new() -> Self {
        Self {
            next: 1,
            entries: HashMap::new(),
        }
    }
}

struct ViewEntry {
    /// Keeps the page image alive independently of the image store and of the
    /// operation that produced it.
    image: Arc<Vec<u8>>,
    offset: usize,
    length: usize,
    key: i64,
    /// `Engine::view_epoch` at registration; a later epoch means the tree moved.
    epoch: u64,
}

const SESSION_MAGIC: u64 = 0x4c31_5052_4f54_4f31; // "L1PROTO1"

fn with_session<T>(session: u64, body: impl FnOnce(&Session) -> Result<T, i32>) -> Result<T, i32> {
    if session == 0 {
        return Err(bad_handle());
    }
    // Safety: a session token is only produced by `session_open`; it is freed
    // exactly once by `session_close`, and the owner never uses it afterwards
    // (see the ownership note above).
    let session = unsafe { &*(session as *const Session) };
    if session.magic != SESSION_MAGIC {
        return Err(bad_handle());
    }
    body(session)
}

fn with_session_mut<T>(
    session: u64,
    body: impl FnOnce(&mut Engine) -> Result<T, i32>,
) -> Result<T, i32> {
    with_session(session, |session| {
        let mut engine = lock(&session.cell);
        validate_bm(&engine)?;
        ensure_usable(&engine)?;
        body(&mut engine)
    })
}

pub(crate) fn ensure_linked() -> Result<(), i32> {
    Ok(())
}

pub(crate) fn open_table(
    bmgr: u64,
    root_buffer_id: i32,
    schema_version: u8,
    field_types: &[u8],
    fixed_length: Option<i32>,
) -> Result<u64, i32> {
    open_table_typed(
        bmgr,
        root_buffer_id,
        schema_version,
        field_types,
        fixed_length,
        LONG_KEY_TYPE,
    )
}

/// Open a table whose key type may belong to any node family.
///
/// `key_type` selects the record codec. Only long keys (`3`) are record
/// oriented; every other family is raw-key and read-only, so `fixed_length`
/// stays a schema hint there and root validation only checks the node type.
pub(crate) fn open_table_typed(
    bmgr: u64,
    root_buffer_id: i32,
    schema_version: u8,
    field_types: &[u8],
    fixed_length: Option<i32>,
    key_type: u8,
) -> Result<u64, i32> {
    let bm = lookup_cell(bmgr)?;
    if lock_bm(&bm).is_disposed() {
        set_err("buffer manager is closed", GN_E_CLOSED);
        return Err(GN_E_CLOSED);
    }
    if root_buffer_id >= 0 {
        // The node codec stores record lengths, not field descriptors. A fixed
        // schema selects type 2; a variable schema selects type 1. Field types
        // remain handle metadata for schema identity/validation.
        let length = fixed_length
            .map(|length| {
                usize::try_from(length).map_err(|_| {
                    set_err("invalid fixed record length", GN_E_INTERNAL);
                    GN_E_INTERNAL
                })
            })
            .transpose()?;
        let mut cache = OpJournal::new(Arc::clone(&bm));
        let result = (|| {
            if key_type == LONG_KEY_TYPE {
                let node = cache.get(root_buffer_id)?;
                validate_root(&node, length)
            } else {
                // The long-key codec parses node types 0-2 only, so a foreign
                // root is judged from its raw image: the family must be known.
                let image = lock_bm(&bm)
                    .get_buffer(root_buffer_id)
                    .map_err(|error| internal(&error.message().to_owned()))?;
                let verdict = validate_foreign_root(&image);
                lock_bm(&bm)
                    .release_buffer(root_buffer_id, &image, false, false)
                    .map_err(|error| internal(&error.message().to_owned()))?;
                verdict
            }
        })();
        let release = cache.release_all();
        result?;
        release?;
    }
    let _ = fixed_length;
    let images = {
        let bm_size = lock(&bm).buffer_size();
        Arc::new(Mutex::new(NodeImageStore::for_manager(bm_size)))
    };
    let mut handles = lock(&HANDLES);
    let handle = new_handle(&mut handles);
    handles.tables.insert(
        handle,
        TableState {
            engine: Arc::new(Mutex::new(Engine {
                bm,
                images,
                scoped_cache: super::node::tree_scoped_cache_enabled(),

                bmgr,
                root: root_buffer_id,
                commit_failed: false,

                key_type,
                fixed_length,
                schema_version,
                field_types: field_types.to_vec(),
                view_epoch: 0,
                root_image: None,
                max_key: i64::MIN,
                master: None,
                max_key_dirty: false,
                stored_schema_version: None,
            })),
            closed: false,
        },
    );
    Ok(handle)
}

pub(crate) fn close_table(table: u64) -> Result<(), i32> {
    let (cell, _) = known_table_cell(table)?;
    {
        let mut engine = lock(&cell);
        // The manager may already be disposed when Java resets this table's
        // storage: BufferMgr.doSetSourceFile replaces the manager handle before
        // DBHandle.resetNativeStorages closes the tables still bound to the old
        // one. Closing such a table is still correct - Bm::dispose already
        // released its pins and dispose_table still removes the handle - so a
        // tombstoned manager must not turn close() into "bad handle".
        engine.view_epoch = engine.view_epoch.wrapping_add(1);
        if validate_bm(&engine).is_ok() {
            // Transaction pins are per-manager; release them rather than leave a
            // lock behind for a checkpoint that follows the close.
            lock(&engine.bm).unpin_all();
        }
    }
    let cursor_cells = {
        let mut handles = lock(&HANDLES);
        {
            let slot = handles.tables.get_mut(&table).ok_or_else(bad_handle)?;
            slot.closed = true;
        }
        // A raw iterator borrows the same table; drop it with the handle.
        handles.raw_iters.retain(|_, iter| iter.table != table);
        handles
            .cursors
            .values()
            .filter(|cursor| cursor.table == table)
            .map(|cursor| Arc::clone(&cursor.state))
            .collect::<Vec<_>>()
    };
    // Do not hold the registry while locking cursor state: next_page locks the
    // state before resolving its table. Registration and table close are
    // serialized above, so no cursor can miss this close notification.
    for cell in cursor_cells {
        lock(&cell).closed = true;
    }
    Ok(())
}

pub(crate) fn dispose_table(table: u64) -> Result<(), i32> {
    if let Ok((cell, _)) = known_table_cell(table) {
        // Invalidate views before the engine cell can be dropped. The lock is
        // released before the registry lock, keeping the cell -> HANDLES order
        // used by cursor registration.
        let mut engine = lock(&cell);
        engine.view_epoch = engine.view_epoch.wrapping_add(1);
        lock(&engine.bm).unpin_all();
    }
    let mut handles = lock(&HANDLES);
    handles.tables.remove(&table);
    handles.cursors.retain(|_, cursor| cursor.table != table);
    Ok(())
}

/// Create a session bound to `table` (L1′ prototype). Validates the handle and
/// the buffer manager once; every `session_*` call then goes straight to the
/// engine cell.
pub(crate) fn session_open(table: u64) -> Result<u64, i32> {
    let cell = table_cell(table)?;
    {
        let engine = lock(&cell);
        validate_bm(&engine)?;
        ensure_usable(&engine)?;
    }
    let session = Box::new(Session {
        magic: SESSION_MAGIC,
        table,
        cell,
        views: Mutex::new(ViewTable::new()),
    });
    Ok(Box::into_raw(session) as u64)
}

/// Release a session token. `session_open` ownership is transferred here once.
pub(crate) fn session_close(session: u64) -> Result<(), i32> {
    if session == 0 {
        return Err(bad_handle());
    }
    // Safety: the token came from `session_open`; see its ownership note.
    unsafe {
        let pointer = session as *mut Session;
        if (*pointer).magic != SESSION_MAGIC {
            return Err(bad_handle());
        }
        drop(Box::from_raw(pointer));
    }
    Ok(())
}

/// Propagate a changed minimum up only the left spine (Java keyChanged).
fn change_minimum(cache: &mut OpJournal, path: &[(i32, usize)], new_key: i64) -> Result<(), i32> {
    for depth in (0..path.len()).rev() {
        let (parent_id, child_index) = path[depth];
        let parent = cache.get(parent_id)?;
        parent
            .as_interior()
            .ok_or_else(|| internal("invalid parent during minimum-key change"))?
            .set_key(child_index, new_key);
        parent.write(cache, true)?;
        if child_index != 0 {
            break;
        }
    }
    Ok(())
}

/// Repair the separator chain for `key` starting at the tree's current root.
/// A leaf split can raise a new root after the descent path was captured, so
/// the cached path may top out at the old root and leave the new one stale.
fn change_minimum_from_root(cache: &mut OpJournal, root: i32, key: i64) -> Result<(), i32> {
    let mut path = Vec::new();
    let mut id = root;
    let mut visited = HashSet::new();
    loop {
        if !visited.insert(id) {
            return Err(internal("cycle in node tree"));
        }
        let node = cache.get(id)?;
        let Some(interior) = node.as_interior() else {
            break;
        };
        if interior.key_count() < 2 {
            return Err(internal("interior node has fewer than two children"));
        }
        let index = interior.find_child(key);
        path.push((id, index));
        id = interior.child(index);
    }
    change_minimum(cache, &path, key)
}

fn new_root(
    cache: &mut OpJournal,
    left_key: i64,
    left: i32,
    right_key: i64,
    right: i32,
) -> Result<i32, i32> {
    let root = cache.create(0, -1, -1)?;
    root.as_interior().unwrap().insert_entry(0, left_key, left);
    root.as_interior()
        .unwrap()
        .insert_entry(1, right_key, right);
    root.write(cache, true)?;
    Ok(root.buffer_id())
}

/// Insert a right sibling at its parent, splitting interior nodes bottom-up.
/// `path` excludes the leaf and runs from root to the leaf's direct parent.
fn append_child(
    cache: &mut OpJournal,
    path: &mut Vec<(i32, usize)>,
    current_root: i32,
    key: i64,
    right: i32,
) -> Result<i32, i32> {
    let Some((parent_id, _)) = path.pop() else {
        return Err(internal("child insert reached above the root"));
    };
    let parent = cache.get(parent_id)?;
    let mut interior = parent
        .as_interior()
        .ok_or_else(|| internal("invalid parent during child insert"))?;
    if interior.insert_space().is_some() {
        let index = -(interior.key_index(key) + 1) as usize;
        interior.insert_entry(index, key, right);
        parent.write(cache, true)?;
        return Ok(current_root);
    }

    let right_parent = cache.create(0, -1, -1)?;
    let right_key = parent
        .as_interior()
        .unwrap()
        .split_data(&mut right_parent.as_interior().unwrap());
    let left_parent_id = parent.buffer_id();
    let right_parent_id = right_parent.buffer_id();
    // LongKeyInteriorNode.split: compare the new child against the promoted
    // right minimum, then insert into the appropriate half.
    if key < right_key {
        let index = -(parent.as_interior().unwrap().key_index(key) + 1) as usize;
        parent
            .as_interior()
            .unwrap()
            .insert_entry(index, key, right);
    } else {
        let index = -(right_parent.as_interior().unwrap().key_index(key) + 1) as usize;
        right_parent
            .as_interior()
            .unwrap()
            .insert_entry(index, key, right);
    }
    parent.write(cache, true)?;
    right_parent.write(cache, true)?;
    drop(parent);
    drop(right_parent);
    if path.is_empty() {
        let left_key = cache.get(left_parent_id)?.as_interior().unwrap().key(0);
        new_root(cache, left_key, left_parent_id, right_key, right_parent_id)
    } else {
        append_child(cache, path, current_root, right_key, right_parent_id)
    }
}

fn lookup_body(engine: &mut Engine, key: i64) -> Result<Option<Vec<u8>>, i32> {
    if engine.root < 0 {
        return Ok(None);
    }
    // One-shot point read: locate the record on the page images and copy its
    // body straight out. A shared manager or transaction pinning keeps the
    // journalled descent below.
    match cursor::lookup_record(engine, key, true, Direction::Forward, false)? {
        cursor::FastLookup::Unavailable => {}
        cursor::FastLookup::Missing => return Ok(None),
        cursor::FastLookup::Found(record) => {
            if record.key != key {
                return Ok(None);
            }
            return cursor::read_record_body(&engine.bm, &record).map(Some);
        }
    }
    if engine.fixed_length.is_none() {
        return lookup_variable_body(engine, key);
    }
    let length = record_length(engine)?;
    let root = engine.root;
    with_node_cache(engine, true, |cache| {
        let mut id = root;
        let mut visited = HashSet::new();
        loop {
            if !visited.insert(id) {
                return Err(internal("cycle in node tree"));
            }
            let node = cache.get(id)?;
            if let Some(interior) = node.as_interior() {
                if interior.key_count() < 2 {
                    return Err(internal("interior node has fewer than two children"));
                }
                id = interior.child(interior.find_child(key));
                continue;
            }
            let leaf = node
                .as_fixed_leaf(length)
                .ok_or_else(|| internal("invalid fixed leaf or record length"))?;
            let index = leaf.key_index(key);
            return Ok((index >= 0).then(|| leaf.body(index as usize)));
        }
    })
}

fn lookup_variable_body(engine: &mut Engine, key: i64) -> Result<Option<Vec<u8>>, i32> {
    let root = engine.root;
    with_node_cache(engine, true, |cache| {
        let mut id = root;
        let mut visited = HashSet::new();
        loop {
            if !visited.insert(id) {
                return Err(internal("cycle in node tree"));
            }
            let node = cache.get(id)?;
            if let Some(interior) = node.as_interior() {
                if interior.key_count() < 2 {
                    return Err(internal("interior node has fewer than two children"));
                }
                id = interior.child(interior.find_child(key));
                continue;
            }
            let leaf = node
                .as_var_leaf(cache)
                .ok_or_else(|| internal("invalid variable leaf"))?;
            let index = leaf.key_index(key);
            return Ok((index >= 0)
                .then(|| leaf.body(index as usize))
                .transpose()?);
        }
    })
}

pub(crate) fn get_body(table: u64, key: i64) -> Result<Option<Vec<u8>>, i32> {
    with_engine_mut(table, |engine| lookup_body(engine, key))
}

pub(crate) fn put_body(table: u64, key: i64, body: &[u8]) -> Result<(i32, bool), i32> {
    put_body_observed(table, key, body, &mut |_| Ok(()))
}

/// Put with an observer invoked inside the located leaf, before the record is
/// replaced or inserted. `Some(body)` is the record being replaced; `None` is an
/// insert. This replaces a second Java-initiated descent that fetched the old
/// body for secondary-index maintenance.
pub(crate) fn put_body_observed(
    table: u64,
    key: i64,
    body: &[u8],
    observer: &mut dyn FnMut(Option<&[u8]>) -> Result<(), i32>,
) -> Result<(i32, bool), i32> {
    with_engine_mut(table, |engine| {
        // G6 (A13): the put is recorded at its production point, before the
        // write and before the observer. Java `Table.putRecord` traces before
        // `storage.put` (`db/Table.java:1319-1321` vs `:1355`), so a refused
        // write still shows up in the sequence.
        let table_num = table_number(engine);
        let bm = Arc::clone(&engine.bm);
        crate::db::events::emit(
            &bm,
            crate::db::events::GN_EV_PUT,
            table_num,
            key,
            body.len() as i32,
        );
        let result = put_body_observed_in(engine, key, body, observer)?;
        // G1: a successful put raises the high-water mark (`db/Table.java:1372-1375`).
        note_key_used(engine, key)?;
        Ok(result)
    })
}

fn illegal(message: &str) -> i32 {
    set_err(message, crate::GN_E_ILLEGAL_ARG);
    crate::GN_E_ILLEGAL_ARG
}

/// Field-key put (LS-3 T2 Phase 3, DA132–DA135): insert into a
/// variable-string or fixed-width field-key table, descending interiors
/// and splitting leaves/interiors as Java does. Update-in-place and
/// chained bodies still refuse. `view_epoch` bumps on entry like every
/// write (DA114: a refused write still counts as "may have moved").
pub(crate) fn put_fieldkey_body(table: u64, key: &[u8], body: &[u8]) -> Result<(i32, bool), i32> {
    fieldkey_write(table, key, Some(body))
}

/// Field-key delete counterpart of [`put_fieldkey_body`]; a missing key
/// is `Ok((root, false))`, not an error.
pub(crate) fn delete_fieldkey_body(table: u64, key: &[u8]) -> Result<(i32, bool), i32> {
    fieldkey_write(table, key, None)
}

/// Staged field-key write transaction (DA133): node images are loaded
/// once, manipulated purely, and written back at the end, so any refusal
/// before commit leaves the tree untouched. Every loaded/created buffer
/// is released exactly once -- dirty at commit, clean on abort -- because
/// `get_buffer` locks the node and a leaked lock wedges the table.
struct FieldkeyTxn {
    bm: Arc<Mutex<Bm>>,
    images: std::collections::HashMap<i32, Vec<u8>>,
    dirty: Vec<i32>,
    loaded: Vec<i32>,
    created: Vec<i32>,
    /// Chained buffers created by this transaction (G7). Their bytes live in
    /// ordinary buffers the txn never stages, so an abort has to delete them
    /// explicitly or the file keeps an orphan chain.
    chains: Vec<i32>,
}

/// Borrowed [`FieldkeyTxn::images`] entry handed out by
/// [`FieldkeyTxn::load`]. The caller mutates the slice in place and calls
/// [`FieldkeyTxn::stage_image`] when done; the page itself is never copied
/// on the way in or out.
enum TxnImage<'a> {
    Borrowed(&'a mut Vec<u8>),
}

impl FieldkeyTxn {
    /// Borrow the staged image for `id`, loading it on first touch. The
    /// caller mutates and hands the image back through
    /// [`Self::stage_image`]; the previous `load`/`stage` pair cloned the
    /// whole page twice per node (once to hand out, once to stage back), so
    /// a steady-state write paid ~2d+1 whole-page copies for d levels.
    fn load(&mut self, id: i32) -> Result<TxnImage<'_>, i32> {
        if self.images.contains_key(&id) {
            return Ok(TxnImage::Borrowed(self.images.get_mut(&id).unwrap()));
        }
        let image = lock_bm(&self.bm)
            .get_buffer(id)
            .map_err(|error| internal(&error.message().to_owned()))?;
        self.loaded.push(id);
        self.images.insert(id, image);
        Ok(TxnImage::Borrowed(self.images.get_mut(&id).unwrap()))
    }

    /// Borrow the (possibly staged) image for an already-touched `id` when
    /// the caller needs it without handing it back. Falls back to
    /// [`Self::load`] (and therefore records the page in `loaded`) when the
    /// id was never touched.
    fn image(&mut self, id: i32) -> Result<Vec<u8>, i32> {
        match self.load(id)? {
            TxnImage::Borrowed(image) => Ok(image.clone()),
        }
    }

    /// Hand a mutated borrowed image back: the image stays in `images`, so
    /// this only records dirtiness. The borrow must have come from
    /// [`Self::load`] for the same `id`.
    fn stage_image(&mut self, id: i32) {
        if !self.dirty.contains(&id) {
            self.dirty.push(id);
        }
    }

    fn stage(&mut self, id: i32, image: Vec<u8>) {
        if !self.dirty.contains(&id) {
            self.dirty.push(id);
        }
        self.images.insert(id, image);
    }

    fn alloc_zeroed(&mut self) -> Result<(i32, Vec<u8>), i32> {
        // A fresh file manager can hand out buffer 0, which is never a
        // valid table root (the long-key open path consumes the low ids
        // for its system tables first; the field-key open does not yet).
        // Skip it: released dirty like any created buffer, so it stays
        // allocated-but-unused and the next allocation is ours to link.
        let (id, mut buf) = loop {
            let allocated = lock_bm(&self.bm)
                .create_buffer()
                .map_err(|error| internal(&error.message().to_owned()))?;
            if allocated.0 != 0 {
                break allocated;
            }
            lock_bm(&self.bm)
                .release_buffer(allocated.0, &allocated.1, true, false)
                .map_err(|error| internal(&error.message().to_owned()))?;
        };
        buf.fill(0);
        self.created.push(id);
        self.images.insert(id, buf.clone());
        Ok((id, buf))
    }

    fn abort(&mut self) {
        for id in std::mem::take(&mut self.chains) {
            let mut bm = lock_bm(&self.bm);
            if let Ok(mut chain) = crate::db::chained::ChainedBuffer::open(&mut bm, id) {
                let _ = chain.delete(&mut bm);
            }
        }
        let ids: Vec<i32> = self
            .created
            .iter()
            .chain(self.loaded.iter())
            .copied()
            .collect();
        let mut released: Vec<i32> = Vec::new();
        for id in ids {
            if !released.contains(&id) {
                released.push(id);
                if let Some(image) = self.images.remove(&id) {
                    let _ = lock_bm(&self.bm).release_buffer_owned(id, image, false, false);
                }
            }
        }
    }

    fn commit(&mut self) -> Result<(), i32> {
        let dirty: Vec<i32> = self.dirty.clone();
        for id in &dirty {
            match self.images.remove(id) {
                Some(image) => lock_bm(&self.bm)
                    .release_buffer_owned(*id, image, true, false)
                    .map_err(|error| internal(&error.message().to_owned()))?,
                None => lock_bm(&self.bm)
                    .release_buffer(*id, &[], true, false)
                    .map_err(|error| internal(&error.message().to_owned()))?,
            }
        }
        for id in self.loaded.clone() {
            if !dirty.contains(&id) {
                match self.images.remove(&id) {
                    Some(image) => {
                        let _ = lock_bm(&self.bm).release_buffer_owned(id, image, false, false);
                    }
                    None => {
                        let _ = lock_bm(&self.bm).release_buffer(id, &[], false, false);
                    }
                }
            }
        }
        // Created chains stay live at commit; only the abort list is dropped.
        self.chains.clear();
        Ok(())
    }

    /// Create a chained buffer holding `body` and return its id (G7). The id
    /// goes into the leaf record in place of the body.
    fn create_chain(&mut self, body: &[u8]) -> Result<i32, i32> {
        let id = {
            let mut bm = lock_bm(&self.bm);
            let mut chain = crate::db::chained::ChainedBuffer::new(body.len() as i32, &mut bm)
                .map_err(crate::db::ffi_bmgr::map_bm)?;
            chain
                .put(&mut bm, 0, body)
                .map_err(crate::db::ffi_bmgr::map_bm)?;
            chain.buffer_id()
        };
        self.chains.push(id);
        Ok(id)
    }

    /// Resize an existing chain and rewrite its bytes (Java
    /// `updateRecord` reuse branch, `VarKeyRecordNode.java:690-693`).
    fn rewrite_chain(&mut self, id: i32, body: &[u8]) -> Result<(), i32> {
        let mut bm = lock_bm(&self.bm);
        let mut chain = crate::db::chained::ChainedBuffer::open(&mut bm, id)
            .map_err(crate::db::ffi_bmgr::map_bm)?;
        chain
            .set_size(&mut bm, body.len() as i32, false)
            .map_err(crate::db::ffi_bmgr::map_bm)?;
        chain
            .put(&mut bm, 0, body)
            .map_err(crate::db::ffi_bmgr::map_bm)?;
        Ok(())
    }

    /// Release a chain the leaf no longer references (body shrank back inline,
    /// or the row was deleted).
    fn release_chain(&mut self, id: i32) -> Result<(), i32> {
        let mut bm = lock_bm(&self.bm);
        let mut chain = crate::db::chained::ChainedBuffer::open(&mut bm, id)
            .map_err(crate::db::ffi_bmgr::map_bm)?;
        chain.delete(&mut bm).map_err(crate::db::ffi_bmgr::map_bm)?;
        Ok(())
    }
}

/// Lazily create the chained buffer for one write call, caching the id in
/// `slot` so a retried attempt (split, alternate leaf) reuses the chain.
fn ensure_chain(txn: &mut FieldkeyTxn, slot: &mut Option<i32>, body: &[u8]) -> Result<i32, i32> {
    match *slot {
        Some(id) => Ok(id),
        None => {
            let id = txn.create_chain(body)?;
            *slot = Some(id);
            Ok(id)
        }
    }
}

fn fieldkey_write(table: u64, key: &[u8], body: Option<&[u8]>) -> Result<(i32, bool), i32> {
    let cell = table_cell(table)?;
    let mut engine = lock(&cell);
    validate_bm(&engine)?;
    ensure_usable(&engine)?;
    let outcome = fieldkey_write_in(&mut engine, key, body);
    // G6 (A13): every successful field-key write records one event, including
    // an in-place same-key update (`inserted = false`) — the event names the
    // operation, not whether a row appeared. A refused write records nothing,
    // which is what Java does: it traces nothing when the write throws
    // (`db/Table.java:1319-1321` is reached only after success for the
    // field-keyed path, `:871-879`). A field-keyed record has no long key,
    // so the event carries `GN_EVENT_NO_KEY` rather than a fabricated number.
    if outcome.is_ok() {
        let table_num = table_number(&engine);
        let bm = Arc::clone(&engine.bm);
        match body {
            Some(body) => crate::db::events::emit(
                &bm,
                crate::db::events::GN_EV_PUT_FIELDKEY,
                table_num,
                crate::db::events::GN_EVENT_NO_KEY,
                body.len() as i32,
            ),
            None => crate::db::events::emit(
                &bm,
                crate::db::events::GN_EV_DELETE_FIELDKEY,
                table_num,
                crate::db::events::GN_EVENT_NO_KEY,
                0,
            ),
        }
    }
    outcome
}

fn fieldkey_write_in(
    engine: &mut Engine,
    key: &[u8],
    body: Option<&[u8]>,
) -> Result<(i32, bool), i32> {
    use super::fieldkey::{compare_var_keys, node_family, NodeFamily};
    use super::fieldnode::LeafWriteError as W;
    let order = crate::db::table::KeyOrder::for_key_type(engine.key_type);
    let shape = super::fieldkey::key_shape(engine.key_type)?;
    #[derive(Clone, Copy)]
    enum FkMode {
        Var {
            pk_len: usize,
            signed: bool,
        },
        Fixed {
            key_size: usize,
            record_length: usize,
        },
    }
    let mode = if let Some((pk_len, signed)) = order.var_pk() {
        FkMode::Var { pk_len, signed }
    } else if order.supports_fixed() {
        let super::fieldkey::KeyShape::Fixed(key_size) = shape else {
            return Err(illegal("field-key order/shape mismatch"));
        };
        // Index backing tables carry no fields, so the engine schema has no
        // fixed length; their records are zero-length by definition. A
        // genuine fixed-schema table reports Some(len) here instead.
        let record_length = usize::try_from(engine.fixed_length.unwrap_or(0))
            .map_err(|_| illegal("field-key table has no fixed record length"))?;
        FkMode::Fixed {
            key_size,
            record_length,
        }
    } else {
        return Err(illegal("not a supported field-key table"));
    };
    let pk_of = |mode: FkMode| -> (usize, bool) {
        match mode {
            FkMode::Var { pk_len, signed } => (pk_len, signed),
            FkMode::Fixed { key_size, .. } => (key_size, false),
        }
    };
    let leaf_type = |mode: FkMode| -> u8 {
        match mode {
            FkMode::Var { .. } => 4,
            FkMode::Fixed { .. } => 7,
        }
    };
    let init_leaf_header = |mode: FkMode, buf: &mut [u8], key_type: u8| match mode {
        FkMode::Var { .. } => {
            buf[0] = 4;
            buf[1] = key_type;
            buf[6..10].copy_from_slice(&(-1i32).to_be_bytes());
            buf[10..14].copy_from_slice(&(-1i32).to_be_bytes());
        }
        FkMode::Fixed { .. } => {
            buf[0] = 7;
            buf[5..9].copy_from_slice(&(-1i32).to_be_bytes());
            buf[9..13].copy_from_slice(&(-1i32).to_be_bytes());
        }
    };
    let init_interior_header = |mode: FkMode, buf: &mut [u8], key_type: u8| match mode {
        FkMode::Var { .. } => {
            buf[0] = 3;
            buf[1] = key_type;
        }
        FkMode::Fixed { .. } => {
            buf[0] = 5;
        }
    };
    let set_prev = |mode: FkMode, img: &mut [u8], v: i32| match mode {
        FkMode::Var { .. } => img[6..10].copy_from_slice(&v.to_be_bytes()),
        FkMode::Fixed { .. } => img[5..9].copy_from_slice(&v.to_be_bytes()),
    };
    let set_next = |mode: FkMode, img: &mut [u8], v: i32| match mode {
        FkMode::Var { .. } => img[10..14].copy_from_slice(&v.to_be_bytes()),
        FkMode::Fixed { .. } => img[9..13].copy_from_slice(&v.to_be_bytes()),
    };
    let get_next = |mode: FkMode, img: &[u8]| -> i32 {
        let at = match mode {
            FkMode::Var { .. } => 10,
            FkMode::Fixed { .. } => 9,
        };
        i32::from_be_bytes(img[at..at + 4].try_into().unwrap())
    };
    engine.view_epoch = engine.view_epoch.wrapping_add(1);
    let map_write_err = |error: W| -> i32 {
        match error {
            W::Full => illegal("field-key leaf full (split pending)"),
            W::Exists => illegal("field-key update pending (insert-only)"),
            W::TooLarge => illegal("field-key body too large for inline storage"),
            W::Indirect => illegal("field-key indirect body unsupported"),
            W::Unsupported => illegal("not a supported field-key table"),
            W::Corrupt => internal("corrupt field-key leaf"),
            W::NotFound => illegal("field-key delete of a missing key"),
        }
    };
    let mut txn = FieldkeyTxn {
        bm: Arc::clone(&engine.bm),
        images: std::collections::HashMap::new(),
        dirty: Vec::new(),
        loaded: Vec::new(),
        created: Vec::new(),
        chains: Vec::new(),
    };
    macro_rules! abort_err {
        ($code:expr) => {{
            txn.abort();
            return Err($code);
        }};
    }
    // Empty table: create the root leaf on first insert; delete is a no-op.
    if engine.root < 0 {
        let Some(body) = body else {
            return Ok((-1, false));
        };
        let (root_id, mut buf) = match txn.alloc_zeroed() {
            Ok(pair) => pair,
            Err(code) => return Err(code),
        };
        init_leaf_header(mode, &mut buf, engine.key_type);
        let inserted = match mode {
            FkMode::Var { .. } => {
                match super::fieldnode::insert_var_key(&mut buf, order, key, body) {
                    Err(W::TooLarge) => txn.create_chain(body).and_then(|chain_id| {
                        super::fieldnode::insert_var_key_indirect(&mut buf, order, key, chain_id)
                            .map_err(map_write_err)
                    }),
                    other => other.map_err(map_write_err),
                }
            }
            FkMode::Fixed {
                key_size,
                record_length,
            } => super::fieldnode::insert_fixed_key(
                &mut buf,
                key_size,
                record_length,
                order,
                key,
                body,
            )
            .map_err(map_write_err),
        };
        if let Err(code) = inserted {
            abort_err!(code);
        }
        txn.stage(root_id, buf);
        if let Err(code) = txn.commit() {
            return Err(code);
        }
        engine.root = root_id;
        return Ok((root_id, true));
    }
    // Descend to the target leaf, recording the parent chain. The descent
    // only borrows node images (see FieldkeyTxn::load); the landing leaf's
    // image is cloned once so the insert loop below can retry after a
    // split without holding a borrow across the txn.
    let mut path: Vec<(i32, usize)> = Vec::new();
    let mut id = engine.root;
    let mut leaf_img: Vec<u8>;
    let leaf_id;
    loop {
        let borrowed = match txn.load(id) {
            Ok(TxnImage::Borrowed(image)) => image,
            Err(code) => abort_err!(code),
        };
        match node_family(borrowed[0]) {
            Ok(NodeFamily::Interior) => {
                let interior = match super::fieldnode::FieldInterior::new(borrowed, shape) {
                    Ok(interior) => interior,
                    Err(code) => abort_err!(code),
                };
                let idx = match interior.find_child_floor(key, order) {
                    Ok(idx) => idx,
                    Err(code) => abort_err!(code),
                };
                let child = match interior.child(idx) {
                    Ok(child) => child,
                    Err(code) => abort_err!(code),
                };
                path.push((id, idx));
                id = child;
            }
            Ok(NodeFamily::LeafVarRec) | Ok(NodeFamily::LeafFixedRec) => {
                if borrowed[0] != leaf_type(mode) {
                    abort_err!(illegal("field-key leaf family mismatch (pending)"));
                }
                leaf_id = id;
                leaf_img = borrowed.clone();
                break;
            }
            _ => abort_err!(illegal("field-key write met an unsupported node family")),
        }
    }
    let leaf_first = |img: &[u8]| -> Option<Vec<u8>> {
        let leaf = super::fieldnode::FieldLeaf::new(img, shape, 0).ok()?;
        if leaf.key_count() == 0 {
            None
        } else {
            leaf.key(0).ok().map(|k| k.to_vec())
        }
    };
    let mut cur_root = engine.root;
    // Bodies above Java's inline ceiling live in a chained buffer (G7). Every
    // leaf of a table is the same size, so the decision is made once. The
    // chain itself is created lazily, on the first attempt that actually needs
    // it, and cached here: a split retry reuses the chain instead of leaking
    // one per attempt, and an update of a row that already owns a chain never
    // allocates a spare one (Java reuses the existing chain,
    // `VarKeyRecordNode.updateRecord:690-693`).
    let body_chained = matches!(mode, FkMode::Var { .. })
        && body.is_some_and(|body| {
            body.len() > super::fieldnode::var_leaf_inline_max(leaf_img.len(), key.len())
        });
    let mut chain_id: Option<i32> = None;
    let update_entry = |txn: &mut FieldkeyTxn,
                        img: &mut Vec<u8>,
                        body: &[u8],
                        slot: &mut Option<i32>|
     -> Result<(), i32> {
        use super::fieldnode::{
            delete_var_key, insert_var_key, update_fixed_key, update_var_key_inline,
            update_var_key_to_indirect, update_var_key_to_inline, var_leaf_entry_state,
            var_leaf_inline_max, VarLeafEntry,
        };
        match mode {
            FkMode::Fixed {
                key_size,
                record_length,
            } => update_fixed_key(img, key_size, record_length, order, key, body)
                .map_err(map_write_err),
            FkMode::Var { .. } => {
                let Some(state) = var_leaf_entry_state(img, order, key).map_err(map_write_err)?
                else {
                    return Err(illegal("field-key update: key vanished mid-write"));
                };
                let too_large = body.len() > var_leaf_inline_max(img.len(), key.len());
                match (state, too_large) {
                    (VarLeafEntry::Inline { .. }, false) => {
                        if update_var_key_inline(img, order, key, body).map_err(map_write_err)? {
                            return Ok(());
                        }
                        // Java `updateRecord:723-725`: the record cannot
                        // grow in place, so delete and reinsert it.
                        delete_var_key(img, order, key).map_err(map_write_err)?;
                        insert_var_key(img, order, key, body).map_err(map_write_err)
                    }
                    (VarLeafEntry::Inline { .. }, true) => {
                        let chain = ensure_chain(txn, slot, body)?;
                        update_var_key_to_indirect(img, order, key, chain).map_err(map_write_err)
                    }
                    (VarLeafEntry::Indirect { chain_id }, true) => {
                        // A spare chain exists only when an earlier attempt
                        // in this call created one; the row already owns a
                        // chain, so drop the spare and reuse the row's.
                        if let Some(spare) = slot.take() {
                            if spare != chain_id {
                                txn.release_chain(spare)?;
                            }
                        }
                        txn.rewrite_chain(chain_id, body)
                    }
                    (VarLeafEntry::Indirect { chain_id }, false) => {
                        if let Some(spare) = slot.take() {
                            if spare != chain_id {
                                txn.release_chain(spare)?;
                            }
                        }
                        if update_var_key_to_inline(img, order, key, body).map_err(map_write_err)? {
                            txn.release_chain(chain_id)
                        } else {
                            // Java reuses the chain when the inline copy
                            // cannot hold the body (`:690-693`).
                            txn.rewrite_chain(chain_id, body)
                        }
                    }
                }
            }
        }
    };
    match body {
        Some(body) => {
            let original_first = leaf_first(&leaf_img);
            let mut cur_leaf_id = leaf_id;
            let mut cur_img = leaf_img;
            loop {
                let attempt = match mode {
                    FkMode::Var { .. } => {
                        if body_chained {
                            let chain = match ensure_chain(&mut txn, &mut chain_id, body) {
                                Ok(chain) => chain,
                                Err(code) => abort_err!(code),
                            };
                            super::fieldnode::insert_var_key_indirect(
                                &mut cur_img,
                                order,
                                key,
                                chain,
                            )
                        } else {
                            super::fieldnode::insert_var_key(&mut cur_img, order, key, body)
                        }
                    }
                    FkMode::Fixed {
                        key_size,
                        record_length,
                    } => super::fieldnode::insert_fixed_key(
                        &mut cur_img,
                        key_size,
                        record_length,
                        order,
                        key,
                        body,
                    ),
                };
                match attempt {
                    Ok(()) => {
                        // cur_img may not yet be in txn.images (landing leaf was
                        // cloned out of it); stage touches clone once, retries
                        // reload the staged clone (same bytes).
                        txn.stage(cur_leaf_id, cur_img.clone());
                        if cur_leaf_id == leaf_id {
                            if let Some(new_first) = leaf_first(&cur_img) {
                                if original_first.as_deref() != Some(new_first.as_slice()) {
                                    let mut p = path.clone();
                                    while let Some((parent_id, child_idx)) = p.pop() {
                                        if child_idx != 0 {
                                            break;
                                        }
                                        let pimg = match txn.load(parent_id) {
                                            Ok(TxnImage::Borrowed(img)) => img,
                                            Err(code) => abort_err!(code),
                                        };
                                        let sep0 =
                                            super::fieldnode::FieldInterior::new(pimg, shape)
                                                .ok()
                                                .and_then(|d| d.key(0).ok().map(|k| k.to_vec()));
                                        if sep0.as_deref() == Some(new_first.as_slice()) {
                                            break;
                                        }
                                        let upd = match mode {
                                            FkMode::Var { pk_len, .. } => {
                                                super::fieldnode::update_var_interior_key(
                                                    pimg, pk_len, 0, &new_first,
                                                )
                                            }
                                            FkMode::Fixed { key_size, .. } => {
                                                if new_first.len() != key_size {
                                                    Err(W::Corrupt)
                                                } else {
                                                    let at = 5;
                                                    pimg[at..at + key_size]
                                                        .copy_from_slice(&new_first);
                                                    Ok(())
                                                }
                                            }
                                        };
                                        if let Err(error) = upd {
                                            abort_err!(map_write_err(error));
                                        }
                                        txn.stage_image(parent_id);
                                    }
                                }
                            }
                        }
                        if let Err(code) = txn.commit() {
                            return Err(code);
                        }
                        if cur_root != engine.root {
                            engine.root = cur_root;
                        }
                        return Ok((cur_root, true));
                    }
                    Err(W::Exists) => {
                        // Java `putRecord` updates an existing key in place
                        // (`VarKeyRecordNode.putRecord:299-311`): a same-key
                        // put is an update, not an error. The updated key does
                        // not move, so no separator above needs rewriting.
                        if let Err(code) = update_entry(&mut txn, &mut cur_img, body, &mut chain_id)
                        {
                            abort_err!(code);
                        }
                        txn.stage(cur_leaf_id, cur_img.clone());
                        if let Err(code) = txn.commit() {
                            return Err(code);
                        }
                        if cur_root != engine.root {
                            engine.root = cur_root;
                        }
                        return Ok((cur_root, false));
                    }
                    Err(W::Full) => {
                        // Split the leaf, link the right sibling, insert its
                        // separator upward, then retry into the correct half.
                        let old_next = get_next(mode, &cur_img);
                        let (right_id, mut right_img) = match txn.alloc_zeroed() {
                            Ok(pair) => pair,
                            Err(code) => abort_err!(code),
                        };
                        init_leaf_header(mode, &mut right_img, engine.key_type);
                        set_prev(mode, &mut right_img, cur_leaf_id);
                        set_next(mode, &mut right_img, old_next);
                        let split_result = match mode {
                            FkMode::Var { pk_len, .. } => super::fieldnode::split_var_leaf(
                                &mut cur_img,
                                &mut right_img,
                                pk_len,
                            ),
                            FkMode::Fixed {
                                key_size,
                                record_length,
                            } => super::fieldnode::split_fixed_leaf(
                                &mut cur_img,
                                &mut right_img,
                                key_size,
                                record_length,
                            ),
                        };
                        if let Err(error) = split_result {
                            abort_err!(map_write_err(error));
                        }
                        set_next(mode, &mut cur_img, right_id);
                        let right_first = match leaf_first(&right_img) {
                            Some(k) => k,
                            None => abort_err!(internal("split produced empty right leaf")),
                        };
                        txn.stage(cur_leaf_id, cur_img.clone());
                        txn.stage(right_id, right_img.clone());
                        if old_next >= 0 {
                            let sib = match txn.load(old_next) {
                                Ok(TxnImage::Borrowed(img)) => img,
                                Err(code) => abort_err!(code),
                            };
                            set_prev(mode, sib, right_id);
                            txn.stage_image(old_next);
                        }
                        // Insert the sibling separator upward.
                        let mut up_key = right_first.clone();
                        let mut up_id = right_id;
                        let mut up_path = path.clone();
                        let mut up_left_first = leaf_first(&cur_img);
                        loop {
                            if up_path.is_empty() {
                                let (new_root, mut root_img) = match txn.alloc_zeroed() {
                                    Ok(pair) => pair,
                                    Err(code) => abort_err!(code),
                                };
                                let left_first = match up_left_first.clone() {
                                    Some(k) => k,
                                    None => {
                                        abort_err!(internal("split left node has no first key"))
                                    }
                                };
                                let built = match mode {
                                    FkMode::Var { .. } => super::fieldnode::build_var_interior(
                                        &mut root_img,
                                        engine.key_type,
                                        &[(left_first, cur_leaf_id), (up_key.clone(), up_id)],
                                    ),
                                    FkMode::Fixed { key_size, .. } => {
                                        super::fieldnode::build_fixed_interior(
                                            &mut root_img,
                                            key_size,
                                            &[(left_first, cur_leaf_id), (up_key.clone(), up_id)],
                                        )
                                    }
                                };
                                if let Err(error) = built {
                                    abort_err!(map_write_err(error));
                                }
                                txn.stage(new_root, root_img);
                                cur_root = new_root;
                                break;
                            }
                            let (parent_id, _child_idx) = *up_path.last().unwrap();
                            let pimg = match txn.load(parent_id) {
                                Ok(TxnImage::Borrowed(img)) => img,
                                Err(code) => abort_err!(code),
                            };
                            let p_first = super::fieldnode::FieldInterior::new(pimg, shape)
                                .ok()
                                .and_then(|d| d.key(0).ok().map(|k| k.to_vec()));
                            let idx = match mode {
                                FkMode::Var { pk_len, signed } => {
                                    super::fieldnode::var_interior_lower_bound(
                                        pimg, pk_len, signed, &up_key,
                                    )
                                }
                                FkMode::Fixed { key_size, .. } => {
                                    super::fieldnode::fixed_interior_lower_bound(
                                        pimg, key_size, order, &up_key,
                                    )
                                }
                            };
                            let idx = match idx {
                                Ok(idx) => idx,
                                Err(error) => abort_err!(map_write_err(error)),
                            };
                            let inserted = match mode {
                                FkMode::Var { pk_len, .. } => {
                                    super::fieldnode::insert_var_interior_entry(
                                        pimg, pk_len, idx, &up_key, up_id,
                                    )
                                }
                                FkMode::Fixed { key_size, .. } => {
                                    super::fieldnode::insert_fixed_interior_entry(
                                        pimg, key_size, idx, &up_key, up_id,
                                    )
                                }
                            };
                            match inserted {
                                Ok(()) => {
                                    txn.stage_image(parent_id);
                                    break;
                                }
                                Err(W::Full) => {
                                    // End the parent borrow before allocating:
                                    // the split path is rare, so fall back to an
                                    // owned clone of the parent image here.
                                    let mut parent_owned = pimg.clone();
                                    let (sib_id, mut sib_img) = match txn.alloc_zeroed() {
                                        Ok(pair) => pair,
                                        Err(code) => abort_err!(code),
                                    };
                                    init_interior_header(mode, &mut sib_img, engine.key_type);
                                    // The parent is split in its staged image; what
                                    // the entry failed to insert is unchanged.
                                    let split_result = match mode {
                                        FkMode::Var { pk_len, .. } => {
                                            super::fieldnode::split_var_interior(
                                                &mut parent_owned,
                                                &mut sib_img,
                                                pk_len,
                                            )
                                        }
                                        FkMode::Fixed { key_size, .. } => {
                                            super::fieldnode::split_fixed_interior(
                                                &mut parent_owned,
                                                &mut sib_img,
                                                key_size,
                                            )
                                        }
                                    };
                                    if let Err(error) = split_result {
                                        abort_err!(map_write_err(error));
                                    }
                                    let sib_first =
                                        super::fieldnode::FieldInterior::new(&sib_img, shape)
                                            .ok()
                                            .and_then(|d| d.key(0).ok().map(|k| k.to_vec()));
                                    let sib_first = match sib_first {
                                        Some(k) => k,
                                        None => abort_err!(internal(
                                            "split produced empty right interior",
                                        )),
                                    };
                                    let (pk_len, pk_signed) = pk_of(mode);
                                    let cmp = match mode {
                                        FkMode::Var { .. } => {
                                            compare_var_keys(&up_key, &sib_first, pk_len, pk_signed)
                                        }
                                        FkMode::Fixed { .. } => crate::db::table::compare_keys(
                                            &up_key, &sib_first, order,
                                        ),
                                    };
                                    if cmp == core::cmp::Ordering::Equal {
                                        abort_err!(map_write_err(W::Exists));
                                    }
                                    // Stage the split parent (owned clone taken
                                    // above) in place of the staged image.
                                    txn.stage(parent_id, parent_owned);
                                    txn.stage(sib_id, sib_img);
                                    let host_id = if cmp == core::cmp::Ordering::Less {
                                        parent_id
                                    } else {
                                        sib_id
                                    };
                                    // One clone back out of the split path: the
                                    // host image is then mutated and staged.
                                    let mut host_img =
                                        txn.images.get(&host_id).cloned().unwrap_or_default();
                                    let hidx = match mode {
                                        FkMode::Var { pk_len, signed } => {
                                            super::fieldnode::var_interior_lower_bound(
                                                &host_img, pk_len, signed, &up_key,
                                            )
                                        }
                                        FkMode::Fixed { key_size, .. } => {
                                            super::fieldnode::fixed_interior_lower_bound(
                                                &host_img, key_size, order, &up_key,
                                            )
                                        }
                                    };
                                    let hidx = match hidx {
                                        Ok(i) => i,
                                        Err(error) => abort_err!(map_write_err(error)),
                                    };
                                    let host_inserted = match mode {
                                        FkMode::Var { pk_len, .. } => {
                                            super::fieldnode::insert_var_interior_entry(
                                                &mut host_img,
                                                pk_len,
                                                hidx,
                                                &up_key,
                                                up_id,
                                            )
                                        }
                                        FkMode::Fixed { key_size, .. } => {
                                            super::fieldnode::insert_fixed_interior_entry(
                                                &mut host_img,
                                                key_size,
                                                hidx,
                                                &up_key,
                                                up_id,
                                            )
                                        }
                                    };
                                    if let Err(error) = host_inserted {
                                        abort_err!(map_write_err(error));
                                    }
                                    txn.stage(host_id, host_img);
                                    up_path.pop();
                                    up_left_first = p_first;
                                    up_key = sib_first;
                                    up_id = sib_id;
                                    continue;
                                }
                                Err(error) => abort_err!(map_write_err(error)),
                            }
                        }
                        // Retry the insert into the correct half.
                        let (pk_len, pk_signed) = pk_of(mode);
                        let cmp = match mode {
                            FkMode::Var { .. } => {
                                compare_var_keys(key, &right_first, pk_len, pk_signed)
                            }
                            FkMode::Fixed { .. } => {
                                crate::db::table::compare_keys(key, &right_first, order)
                            }
                        };
                        match cmp {
                            core::cmp::Ordering::Less => {
                                cur_img = txn.images.get(&cur_leaf_id).cloned().unwrap_or_default();
                            }
                            core::cmp::Ordering::Equal => {
                                abort_err!(map_write_err(W::Exists))
                            }
                            core::cmp::Ordering::Greater => {
                                cur_leaf_id = right_id;
                                cur_img = txn.images.get(&right_id).cloned().unwrap_or_default();
                            }
                        }
                        continue;
                    }
                    Err(error) => abort_err!(map_write_err(error)),
                }
            }
        }
        None => {
            // Delete: single-leaf scope. Emptying a non-root leaf would
            // need parent entry removal (deleteEntry) -- next batch.
            let original_first = leaf_first(&leaf_img);
            // An indirect row owns a chained buffer; release it once the leaf
            // entry is gone, so delete and chained writes stay symmetric.
            let indirect_chain = match mode {
                FkMode::Var { .. } => {
                    match super::fieldnode::var_leaf_chain_id(&leaf_img, order, key) {
                        Ok(chain) => chain,
                        Err(error) => abort_err!(map_write_err(error)),
                    }
                }
                FkMode::Fixed { .. } => None,
            };
            let deleted = match mode {
                FkMode::Var { .. } => super::fieldnode::delete_var_key(&mut leaf_img, order, key),
                FkMode::Fixed {
                    key_size,
                    record_length,
                } => super::fieldnode::delete_fixed_key(
                    &mut leaf_img,
                    key_size,
                    record_length,
                    order,
                    key,
                ),
            };
            match deleted {
                Ok(()) => {
                    if let Some(chain) = indirect_chain {
                        if let Err(code) = txn.release_chain(chain) {
                            abort_err!(code);
                        }
                    }
                    let remaining = super::fieldnode::FieldLeaf::new(&leaf_img, shape, 0)
                        .map(|l| l.key_count())
                        .unwrap_or(0);
                    if remaining == 0 && !path.is_empty() {
                        abort_err!(illegal("field-key leaf removal pending"));
                    }
                    txn.stage(leaf_id, leaf_img.clone());
                    if remaining == 0 {
                        if let Err(code) = txn.commit() {
                            return Err(code);
                        }
                        engine.root = -1;
                        return Ok((-1, true));
                    }
                    if let Some(new_first) = leaf_first(&leaf_img) {
                        if original_first.as_deref() != Some(new_first.as_slice()) {
                            let mut p = path.clone();
                            while let Some((parent_id, child_idx)) = p.pop() {
                                if child_idx != 0 {
                                    break;
                                }
                                let pimg = match txn.load(parent_id) {
                                    Ok(TxnImage::Borrowed(img)) => img,
                                    Err(code) => abort_err!(code),
                                };
                                let sep0 = super::fieldnode::FieldInterior::new(pimg, shape)
                                    .ok()
                                    .and_then(|d| d.key(0).ok().map(|k| k.to_vec()));
                                if sep0.as_deref() == Some(new_first.as_slice()) {
                                    break;
                                }
                                let upd = match mode {
                                    FkMode::Var { pk_len, .. } => {
                                        super::fieldnode::update_var_interior_key(
                                            pimg, pk_len, 0, &new_first,
                                        )
                                    }
                                    FkMode::Fixed { key_size, .. } => {
                                        if new_first.len() != key_size {
                                            Err(W::Corrupt)
                                        } else {
                                            pimg[5..5 + key_size].copy_from_slice(&new_first);
                                            Ok(())
                                        }
                                    }
                                };
                                if let Err(error) = upd {
                                    abort_err!(map_write_err(error));
                                }
                                txn.stage_image(parent_id);
                            }
                        }
                    }
                    if let Err(code) = txn.commit() {
                        return Err(code);
                    }
                    Ok((engine.root, true))
                }
                Err(W::NotFound) => {
                    txn.abort();
                    Ok((engine.root, false))
                }
                Err(error) => abort_err!(map_write_err(error)),
            }
        }
    }
}

fn put_body_observed_in(
    engine: &mut Engine,
    key: i64,
    body: &[u8],
    observer: &mut dyn FnMut(Option<&[u8]>) -> Result<(), i32>,
) -> Result<(i32, bool), i32> {
    // Any write invalidates every outstanding zero-copy view, including views
    // created through a session. Bumping on entry is conservative: a failed put
    // leaves the tree unchanged but may still have touched a page.
    engine.view_epoch = engine.view_epoch.wrapping_add(1);
    {
        if engine.fixed_length.is_none() {
            return put_variable_body(engine, key, body, observer);
        }
        let length = record_length(engine)?;
        if body.len() != length {
            return Err(internal("record body does not match fixed record length"));
        }
        let root = engine.root;
        let result = with_node_cache(engine, false, |cache| {
            if root < 0 {
                observer(None)?;
                let leaf = cache.create(2, -1, -1)?;
                leaf.as_fixed_leaf(length).unwrap().insert(0, key, body);
                leaf.write(cache, true)?;
                return Ok((leaf.buffer_id(), true));
            }

            // Descend without pins; retain only the route for separator changes
            // and bottom-up split propagation. `path` doubles as the cycle
            // guard: a descent can only revisit an ancestor.
            let mut id = root;
            let mut path = Vec::with_capacity(8);
            loop {
                if path.iter().any(|(parent, _)| *parent == id) {
                    return Err(internal("cycle in node tree"));
                }
                let node = cache.get(id)?;
                if let Some(interior) = node.as_interior() {
                    if interior.key_count() < 2 {
                        return Err(internal("interior node has fewer than two children"));
                    }
                    let index = interior.find_child(key);
                    path.push((id, index));
                    id = interior.child(index);
                    continue;
                }
                let leaf = node;
                let mut leaf = leaf
                    .as_fixed_leaf(length)
                    .ok_or_else(|| internal("invalid fixed leaf or record length"))?;
                let index = leaf.key_index(key);
                if index >= 0 {
                    // Borrow the old body instead of copying it: the observer is
                    // a no-op for a plain put, and the borrow ends before the
                    // record is rewritten.
                    {
                        let old = leaf.body_slice(index as usize);
                        observer(Some(&old))?;
                    }
                    leaf.update(index as usize, body);
                    leaf.node.write(cache, true)?;
                    return Ok((root, false));
                }
                let index = -(index + 1) as usize;
                observer(None)?;
                if leaf.insert_space(index).is_some() {
                    leaf.insert(index, key, body);
                    leaf.node.write(cache, true)?;
                    if index == 0 {
                        change_minimum(cache, &path, key)?;
                    }
                    return Ok((root, true));
                }

                let leaf_id = leaf.node.buffer_id();
                if index == leaf.key_count() {
                    // Java's special case: append a one-record right leaf.
                    let old_next = leaf.next_leaf();
                    let right = cache.create(2, leaf_id, old_next)?;
                    right.as_fixed_leaf(length).unwrap().insert(0, key, body);
                    leaf.set_links(leaf.previous_leaf(), right.buffer_id());
                    leaf.node.write(cache, true)?;
                    if old_next >= 0 {
                        let sibling = cache.get(old_next)?;
                        let mut sibling_leaf = sibling.as_fixed_leaf(length).ok_or_else(|| {
                            internal("invalid next leaf during leaf split or append")
                        })?;
                        let next = sibling_leaf.next_leaf();
                        sibling_leaf.set_links(right.buffer_id(), next);
                        sibling.write(cache, true)?;
                    }
                    let root = if path.is_empty() {
                        new_root(cache, leaf.key(0), leaf_id, key, right.buffer_id())?
                    } else {
                        append_child(cache, &mut path.clone(), root, key, right.buffer_id())?
                    };
                    right.write(cache, true)?;
                    return Ok((root, true));
                }

                // Java LongKeyRecordNode.split, then FixedRecNode.splitData.
                let old_next = leaf.next_leaf();
                let right = cache.create(2, leaf_id, old_next)?;
                leaf.set_links(leaf.previous_leaf(), right.buffer_id());
                leaf.node.write(cache, true)?;
                if old_next >= 0 {
                    let sibling = cache.get(old_next)?;
                    let mut sibling_leaf = sibling
                        .as_fixed_leaf(length)
                        .ok_or_else(|| internal("invalid next leaf during leaf split or append"))?;
                    let next = sibling_leaf.next_leaf();
                    sibling_leaf.set_links(right.buffer_id(), next);
                    sibling.write(cache, true)?;
                }
                let mut right_leaf = right.as_fixed_leaf(length).unwrap();
                leaf.split_data(&mut right_leaf);
                right.write(cache, true)?;
                let right_key = right_leaf.key(0);
                let root = if path.is_empty() {
                    new_root(cache, leaf.key(0), leaf_id, right_key, right.buffer_id())?
                } else {
                    append_child(cache, &mut path.clone(), root, right_key, right.buffer_id())?
                };
                // Complete insertion in the leaf selected by the new separator.
                let leaf_id = if key < right_key {
                    leaf_id
                } else {
                    right.buffer_id()
                };
                let target = cache.get(leaf_id)?;
                let mut target = target
                    .as_fixed_leaf(length)
                    .ok_or_else(|| internal("invalid split leaf"))?;
                let index = -(target.key_index(key) + 1) as usize;
                target.insert(index, key, body);
                target.node.write(cache, true)?;
                if index == 0 {
                    if path.is_empty() {
                        let root_node = cache.get(root)?;
                        let mut root_interior = root_node.as_interior().unwrap();
                        root_interior.set_key(0, key);
                        root_node.write(cache, true)?;
                    } else if root != path[0].0 {
                        // The split raised a new root, so the captured path
                        // still tops out at the old root.
                        change_minimum_from_root(cache, root, key)?;
                    } else {
                        change_minimum(cache, &path, key)?;
                    }
                }
                return Ok((root, true));
            }
        });
        // `with_node_cache` has flushed successfully; only now publish the root.
        let (root, inserted) = result?;
        engine.root = root;
        Ok((root, inserted))
    }
}

fn put_variable_body(
    engine: &mut Engine,
    key: i64,
    body: &[u8],
    observer: &mut dyn FnMut(Option<&[u8]>) -> Result<(), i32>,
) -> Result<(i32, bool), i32> {
    let root = engine.root;
    let result = with_node_cache(engine, false, |cache| {
        if root < 0 {
            observer(None)?;
            let leaf = cache.create(1, -1, -1)?;
            let mut leaf = leaf.as_var_leaf(cache).unwrap();
            if !leaf.insert(0, key, body)? {
                return Err(internal("record does not fit in an empty variable leaf"));
            }
            leaf.node.write(cache, true)?;
            return Ok((leaf.node.buffer_id(), true));
        }

        // Java `VarRecNode.updateRecord` (`db/VarRecNode.java:326-330`) cannot
        // grow a record in place: it removes the record (`table = null`),
        // descends from the root that removal returned, and re-adds it (`table
        // = null`). Removal can unlink a leaf, merge leaves or collapse the
        // root, so the insert is a fresh descent, and that descent decides
        // which leaf splits. `root` tracks the root it returns; the loop below
        // re-descends after the removal instead of reusing this leaf.
        let mut root = root;
        let mut id = root;
        let mut path = Vec::with_capacity(8);
        let mut inserted = true;
        // The re-add after a failed update runs with `table = null` in Java
        // and therefore sends no observer notification.
        let mut notify_insert = true;
        loop {
            if path.iter().any(|(parent, _)| *parent == id) {
                return Err(internal("cycle in node tree"));
            }
            let node = cache.get(id)?;
            if let Some(interior) = node.as_interior() {
                if interior.key_count() < 2 {
                    return Err(internal("interior node has fewer than two children"));
                }
                let index = interior.find_child(key);
                path.push((id, index));
                id = interior.child(index);
                continue;
            }
            let mut leaf = node
                .as_var_leaf(cache)
                .ok_or_else(|| internal("invalid variable leaf"))?;
            let index = leaf.key_index(key);
            if index >= 0 {
                let old = leaf.body(index as usize)?;
                observer(Some(&old))?;
                if leaf.update(index as usize, body)? {
                    leaf.node.write(cache, true)?;
                    return Ok((root, false));
                }
                // Java `VarRecNode.updateRecord` (`db/VarRecNode.java:326-330`):
                // the record does not fit in place, so delete it (no table
                // notification) and re-add it to the leaf that holds the key
                // after the removal, descending from the root the removal
                // returned. Removal can unlink or merge leaves and move the
                // root, so this is a second descent, not a retry in this leaf.
                drop(leaf);
                let (after_delete, deleted) = delete_variable_in_cache(cache, root, key)?;
                if !deleted {
                    return Err(internal("updated variable record is missing"));
                }
                root = after_delete;
                inserted = false;
                notify_insert = false;
                if root < 0 {
                    // The removal emptied the tree. Java would descend a null
                    // root here; start a fresh leaf for the re-added record.
                    let leaf = cache.create(1, -1, -1)?;
                    let mut leaf = leaf.as_var_leaf(cache).unwrap();
                    if !leaf.insert(0, key, body)? {
                        return Err(internal("record does not fit in an empty variable leaf"));
                    }
                    leaf.node.write(cache, true)?;
                    return Ok((leaf.node.buffer_id(), false));
                }
                id = root;
                path.clear();
                continue;
            }
            let mut index = -(index + 1) as usize;
            if notify_insert {
                observer(None)?;
            }
            if leaf.insert(index, key, body)? {
                leaf.node.write(cache, true)?;
                if index == 0 {
                    change_minimum(cache, &path, key)?;
                }
                return Ok((root, inserted));
            }

            let leaf_id = leaf.node.buffer_id();
            if index == leaf.key_count() {
                let old_next = leaf.next_leaf();
                let right = cache.create(1, leaf_id, old_next)?;
                let mut right_leaf = right.as_var_leaf(cache).unwrap();
                if !right_leaf.insert(0, key, body)? {
                    return Err(internal("record does not fit in an empty variable leaf"));
                }
                leaf.set_links(leaf.previous_leaf(), right.buffer_id());
                leaf.node.write(cache, true)?;
                if old_next >= 0 {
                    let sibling = cache.get(old_next)?;
                    let mut sibling = sibling
                        .as_var_leaf(cache)
                        .ok_or_else(|| internal("invalid next variable leaf"))?;
                    sibling.set_links(right.buffer_id(), sibling.next_leaf());
                    sibling.node.write(cache, true)?;
                }
                let root = if path.is_empty() {
                    new_root(cache, leaf.key(0), leaf_id, key, right.buffer_id())?
                } else {
                    append_child(cache, &mut path.clone(), root, key, right.buffer_id())?
                };
                right.write(cache, true)?;
                return Ok((root, inserted));
            }

            let old_next = leaf.next_leaf();
            let right = cache.create(1, leaf_id, old_next)?;
            leaf.set_links(leaf.previous_leaf(), right.buffer_id());
            leaf.node.write(cache, true)?;
            if old_next >= 0 {
                let sibling = cache.get(old_next)?;
                let mut sibling = sibling
                    .as_var_leaf(cache)
                    .ok_or_else(|| internal("invalid next variable leaf"))?;
                sibling.set_links(right.buffer_id(), sibling.next_leaf());
                sibling.node.write(cache, true)?;
            }
            let mut right_leaf = right.as_var_leaf(cache).unwrap();
            leaf.split(&mut right_leaf)?;
            right.write(cache, true)?;
            let right_key = right_leaf.key(0);
            root = if path.is_empty() {
                new_root(cache, leaf.key(0), leaf_id, right_key, right.buffer_id())?
            } else {
                append_child(cache, &mut path.clone(), root, right_key, right.buffer_id())?
            };
            let target_id = if key < right_key {
                leaf_id
            } else {
                right.buffer_id()
            };
            index = if key < right_key {
                index
            } else {
                -(right_leaf.key_index(key) + 1) as usize
            };
            let inserted_after_split = {
                let target = cache.get(target_id)?;
                let mut target = target
                    .as_var_leaf(cache)
                    .ok_or_else(|| internal("invalid split variable leaf"))?;
                if target.insert(index, key, body)? {
                    target.node.write(cache, true)?;
                    true
                } else {
                    false
                }
            };
            if !inserted_after_split {
                // Java `LongKeyRecordNode.putRecord` (`db/LongKeyRecordNode.java:354`)
                // recurses on the leaf `split().getLeafNode(key)` returns. A
                // payload-midpoint split can leave the target leaf too full for
                // the incoming record (many zero-length records can land on one
                // side), so that leaf splits again. Re-descend from the root the
                // split produced and let the append/split branches run on the
                // new target leaf; the observer was already notified above.
                notify_insert = false;
                id = root;
                path.clear();
                continue;
            }
            if index == 0 {
                if path.is_empty() {
                    let root_node = cache.get(root)?;
                    let mut root_interior = root_node.as_interior().unwrap();
                    root_interior.set_key(0, key);
                    root_node.write(cache, true)?;
                } else if root != path[0].0 {
                    // The split raised a new root, so the captured path still
                    // tops out at the old root.
                    change_minimum_from_root(cache, root, key)?;
                } else {
                    change_minimum(cache, &path, key)?;
                }
            }
            return Ok((root, inserted));
        }
    });
    let (root, inserted) = result?;
    engine.root = root;
    Ok((root, inserted))
}

/// Java `Table.hasRecord` parity: presence only. Descend once and check the
/// leaf's key index; never read a body or open an indirect record's chain.
pub(crate) fn has_key(table: u64, key: i64) -> Result<bool, i32> {
    with_engine_mut(table, |engine| has_key_in(engine, key))
}

fn has_key_in(engine: &mut Engine, key: i64) -> Result<bool, i32> {
    {
        if engine.root < 0 {
            return Ok(false);
        }
        // Presence needs no body: the image locate stops at the entry header.
        match cursor::lookup_record(engine, key, true, Direction::Forward, false)? {
            cursor::FastLookup::Unavailable => {}
            cursor::FastLookup::Missing => return Ok(false),
            cursor::FastLookup::Found(record) => return Ok(record.key == key),
        }
        let root = engine.root;
        let length = engine
            .fixed_length
            .is_some()
            .then(|| record_length(engine))
            .transpose()?;
        with_node_cache(engine, true, |cache| {
            let node = cursor::find_leaf(cache, root, key)?;
            let found = match length {
                Some(length) => {
                    node.as_fixed_leaf(length)
                        .ok_or_else(|| internal("invalid fixed leaf or record length"))?
                        .key_index(key)
                        >= 0
                }
                None => {
                    node.as_var_leaf(cache)
                        .ok_or_else(|| internal("invalid variable leaf"))?
                        .key_index(key)
                        >= 0
                }
            };
            Ok(found)
        })
    }
}

/// Smallest key of the inclusive range, or `None`. A key-only probe: no cursor
/// slot, no page encoding and no body decode (task 14d-2 single-record probe).
pub(crate) fn first_key_in_range(
    table: u64,
    min_key: i64,
    max_key: i64,
) -> Result<Option<i64>, i32> {
    with_engine_mut(table, |engine| {
        cursor::first_key_in_range(engine, min_key, max_key)
    })
}

/// Largest key of the inclusive range, or `None`.
pub(crate) fn last_key_in_range(
    table: u64,
    min_key: i64,
    max_key: i64,
) -> Result<Option<i64>, i32> {
    with_engine_mut(table, |engine| {
        cursor::last_key_in_range(engine, min_key, max_key)
    })
}

fn interior_max_keys(node: &super::Node) -> Result<usize, i32> {
    if node.as_interior().is_none() {
        return Err(internal("invalid interior node during delete"));
    }
    Ok((node.buffer().len() - super::node::NODE_HEADER_SIZE) / super::node::INTERIOR_ENTRY_SIZE)
}

/// LongKeyInteriorNode.deleteChild, including two-child root collapse.
/// `path` contains the parent's own route and is consumed bottom-up.
fn delete_child(
    cache: &mut OpJournal,
    path: &mut Vec<(i32, usize)>,
    current_root: i32,
    key: i64,
) -> Result<i32, i32> {
    let is_root = path.len() == 1;
    let (parent_id, _) = path
        .pop()
        .ok_or_else(|| internal("child delete reached above the root"))?;
    let parent = cache.get(parent_id)?;
    let key_index = parent
        .as_interior()
        .ok_or_else(|| internal("invalid parent during child delete"))?
        .key_index(key);
    if key_index < 0 {
        return Err(internal("missing child separator during delete"));
    }
    let index = key_index as usize;
    if parent.as_interior().unwrap().key_count() == 2 && is_root {
        let survivor = parent.as_interior().unwrap().child(1 - index);
        cache.delete_buffer(parent_id)?;
        return Ok(survivor);
    }
    parent.as_interior().unwrap().delete_entry(index);
    let new_minimum = parent.as_interior().unwrap().key(0);
    parent.write(cache, true)?;
    if index == 0 {
        change_minimum(cache, path, new_minimum)?;
    }
    // The root has no sibling to rebalance with; only a two-child root
    // collapses, handled above.
    if is_root {
        return Ok(current_root);
    }
    let balance_parent_id = path
        .last()
        .copied()
        .ok_or_else(|| internal("missing parent during interior balancing"))?
        .0;
    balance_child(cache, path, current_root, balance_parent_id, parent_id)
}

/// LongKeyInteriorNode.balanceChild: right sibling first, merge first,
/// otherwise redistribute around the integer midpoint.
fn balance_child(
    cache: &mut OpJournal,
    path: &[(i32, usize)],
    current_root: i32,
    parent_id: i32,
    node_id: i32,
) -> Result<i32, i32> {
    let parent = cache.get(parent_id)?;
    let max_keys = interior_max_keys(&parent)?;
    let node = cache.get(node_id)?;
    let node_count = node.as_interior().unwrap().key_count();
    if node_count > max_keys / 2 {
        return Ok(current_root);
    }
    let node_minimum = node.as_interior().unwrap().key(0);
    drop(node);
    let index = parent.as_interior().unwrap().find_child(node_minimum);
    let node_is_rightmost = index + 1 == parent.as_interior().unwrap().key_count();
    let (left_id, right_id) = if node_is_rightmost {
        (parent.as_interior().unwrap().child(index - 1), node_id)
    } else {
        (node_id, parent.as_interior().unwrap().child(index + 1))
    };
    let left = cache.get(left_id)?;
    let right = cache.get(right_id)?;
    let left_count = left.as_interior().unwrap().key_count();
    let right_count = right.as_interior().unwrap().key_count();
    let old_right_key = right.as_interior().unwrap().key(0);
    if left_count + right_count <= max_keys {
        left.as_interior()
            .unwrap()
            .move_keys_left(&mut right.as_interior().unwrap(), right_count);
        left.write(cache, true)?;
        cache.delete_buffer(right_id)?;
        return delete_child(cache, &mut path.to_vec(), current_root, old_right_key);
    }

    let new_left_count = (left_count + right_count) / 2;
    if new_left_count < left_count {
        left.as_interior().unwrap().move_keys_right(
            &mut right.as_interior().unwrap(),
            left_count - new_left_count,
        );
    } else if new_left_count > left_count {
        left.as_interior().unwrap().move_keys_left(
            &mut right.as_interior().unwrap(),
            new_left_count - left_count,
        );
    }
    left.write(cache, true)?;
    right.write(cache, true)?;
    let new_right_key = right.as_interior().unwrap().key(0);
    // keyChanged(rightKey, newRightKey) addresses the right child's separator,
    // not the left child's index used to choose the sibling pair.
    let right_index = if node_is_rightmost { index } else { index + 1 };
    parent
        .as_interior()
        .unwrap()
        .set_key(right_index, new_right_key);
    parent.write(cache, true)?;
    Ok(current_root)
}

pub(crate) fn delete_key(table: u64, key: i64) -> Result<(i32, bool), i32> {
    with_engine_mut(table, |engine| delete_key_in(engine, key))
}

fn delete_key_in(engine: &mut Engine, key: i64) -> Result<(i32, bool), i32> {
    // G6 (A13): the delete is recorded on entry, before the invalidation bump
    // below. Java `deleteRecord(long)` traces before the write
    // (`db/Table.java:1484-1489`), and the event reports the delete even when
    // the key turns out to be absent.
    let table_num = table_number(engine);
    let bm = Arc::clone(&engine.bm);
    crate::db::events::emit(&bm, crate::db::events::GN_EV_DELETE, table_num, key, 0);
    // Same invalidation rule as `put_body_observed_in`: a delete may republish
    // or free a page, so no view created before it may be read afterwards.
    engine.view_epoch = engine.view_epoch.wrapping_add(1);
    {
        if engine.fixed_length.is_none() {
            return delete_variable_key(engine, key);
        }
        let length = record_length(engine)?;
        let root = engine.root;
        let result = with_node_cache(engine, false, |cache| {
            if root < 0 {
                return Ok((root, false));
            }
            let mut id = root;
            let mut path = Vec::new();
            let mut visited = HashSet::new();
            loop {
                if !visited.insert(id) {
                    return Err(internal("cycle in node tree"));
                }
                let node = cache.get(id)?;
                if let Some(interior) = node.as_interior() {
                    if interior.key_count() < 2 {
                        return Err(internal("interior node has fewer than two children"));
                    }
                    let index = interior.find_child(key);
                    path.push((id, index));
                    id = interior.child(index);
                    continue;
                }
                let mut leaf = node
                    .as_fixed_leaf(length)
                    .ok_or_else(|| internal("invalid fixed leaf or record length"))?;
                let index = leaf.key_index(key);
                if index < 0 {
                    return Ok((root, false));
                }
                let index = index as usize;
                let old_minimum = leaf.key(0);
                if leaf.key_count() == 1 {
                    // LongKeyRecordNode.removeLeaf: unlink siblings before the
                    // parent removes this child; deletion itself is deferred.
                    let previous = leaf.previous_leaf();
                    let next = leaf.next_leaf();
                    if previous >= 0 {
                        let sibling = cache.get(previous)?;
                        let mut sibling = sibling
                            .as_fixed_leaf(length)
                            .ok_or_else(|| internal("invalid previous leaf during leaf removal"))?;
                        sibling.set_links(sibling.previous_leaf(), next);
                        sibling.node.write(cache, true)?;
                    }
                    if next >= 0 {
                        let sibling = cache.get(next)?;
                        let mut sibling = sibling
                            .as_fixed_leaf(length)
                            .ok_or_else(|| internal("invalid next leaf during leaf removal"))?;
                        sibling.set_links(previous, sibling.next_leaf());
                        sibling.node.write(cache, true)?;
                    }
                    cache.delete_buffer(id)?;
                    if path.is_empty() {
                        return Ok((-1, true));
                    }
                    let root = delete_child(cache, &mut path, root, old_minimum)?;
                    return Ok((root, true));
                }
                leaf.remove(index);
                leaf.node.write(cache, true)?;
                if index == 0 {
                    change_minimum(cache, &path, leaf.key(0))?;
                }
                return Ok((root, true));
            }
        });
        let (root, deleted) = result?;
        engine.root = root;
        Ok((root, deleted))
    }
}

/// Java `LongKeyRecordNode.deleteRecord(key, table = null)` inside the
/// caller's journal: unlink a one-record leaf and repair the interior chain,
/// or drop the record and report the new leftmost key. The put path reuses
/// this for the removal half of `VarRecNode.updateRecord` (`db/VarRecNode.java:326-330`),
/// then re-descends in the same page order.
fn delete_variable_in_cache(
    cache: &mut OpJournal,
    root: i32,
    key: i64,
) -> Result<(i32, bool), i32> {
    let mut id = root;
    let mut path = Vec::new();
    let mut visited = HashSet::new();
    loop {
        if !visited.insert(id) {
            return Err(internal("cycle in node tree"));
        }
        let node = cache.get(id)?;
        if let Some(interior) = node.as_interior() {
            if interior.key_count() < 2 {
                return Err(internal("interior node has fewer than two children"));
            }
            let index = interior.find_child(key);
            path.push((id, index));
            id = interior.child(index);
            continue;
        }
        let mut leaf = node
            .as_var_leaf(cache)
            .ok_or_else(|| internal("invalid variable leaf"))?;
        let index = leaf.key_index(key);
        if index < 0 {
            return Ok((root, false));
        }
        let index = index as usize;
        let old_minimum = leaf.key(0);
        if leaf.key_count() == 1 {
            leaf.delete_chains()?;
            let previous = leaf.previous_leaf();
            let next = leaf.next_leaf();
            if previous >= 0 {
                let sibling = cache.get(previous)?;
                let mut sibling = sibling
                    .as_var_leaf(cache)
                    .ok_or_else(|| internal("invalid previous variable leaf"))?;
                sibling.set_links(sibling.previous_leaf(), next);
                sibling.node.write(cache, true)?;
            }
            if next >= 0 {
                let sibling = cache.get(next)?;
                let mut sibling = sibling
                    .as_var_leaf(cache)
                    .ok_or_else(|| internal("invalid next variable leaf"))?;
                sibling.set_links(previous, sibling.next_leaf());
                sibling.node.write(cache, true)?;
            }
            cache.delete_buffer(id)?;
            if path.is_empty() {
                return Ok((-1, true));
            }
            let root = delete_child(cache, &mut path, root, old_minimum)?;
            return Ok((root, true));
        }
        leaf.remove(index)?;
        leaf.node.write(cache, true)?;
        if index == 0 {
            change_minimum(cache, &path, leaf.key(0))?;
        }
        return Ok((root, true));
    }
}

fn delete_variable_key(engine: &mut Engine, key: i64) -> Result<(i32, bool), i32> {
    let root = engine.root;
    if root < 0 {
        // Deleting from an empty variable tree is simply "not found"; only the
        // fixed path validates the record length (delete_key does that before
        // dispatching here).
        return Ok((root, false));
    }
    let result = with_node_cache(engine, false, |cache| {
        delete_variable_in_cache(cache, root, key)
    });
    let (root, deleted) = result?;
    engine.root = root;
    Ok((root, deleted))
}

pub(crate) fn open_cursor(table: u64, bounds: Bounds) -> Result<u64, i32> {
    let cell = table_cell(table)?;
    open_cursor_in(&cell, table, bounds)
}

fn open_cursor_in(cell: &Arc<Mutex<Engine>>, table: u64, bounds: Bounds) -> Result<u64, i32> {
    let engine = lock(cell);
    validate_bm(&engine)?;
    ensure_usable(&engine)?;

    // Registration and table close share the registry lock. Holding the table
    // cell here also prevents a concurrent mutation from publishing a new root
    // between validation and cursor creation.
    let mut handles = lock(&HANDLES);
    match handles.tables.get(&table) {
        Some(slot) if slot.closed => return Err(closed()),
        Some(_) => {}
        None => return Err(bad_handle()),
    }
    let handle = new_handle(&mut handles);
    handles.cursors.insert(
        handle,
        CursorSlot {
            table,
            generation: generation(handle),
            epoch: engine.view_epoch,
            state: Arc::new(Mutex::new(CursorState {
                table,
                closed: false,
                bounds,
                last_key: None,
                leaf_hint: None,
            })),
        },
    );
    Ok(handle)
}

/// Open a cursor with a direction-agnostic anchored first window. The cursor is
/// registered exactly like [`open_cursor`]; its `last_key` is the window's last
/// key so a later forward `next_page` continues beyond the window.
pub(crate) fn open_cursor_anchored(
    table: u64,
    bounds: Bounds,
    anchor: i64,
    anchor_inclusive: bool,
    cap: usize,
) -> Result<(u64, AnchoredPage), i32> {
    let handle = open_cursor(table, bounds)?;
    match with_engine_mut(table, |engine| {
        cursor::open_anchored(engine, bounds, anchor, anchor_inclusive, cap)
    }) {
        Ok(page) => {
            if let Ok(cell) = known_cursor_cell(handle) {
                let mut state = lock(&cell);
                state.last_key = page.last_key;
            }
            Ok((handle, page))
        }
        Err(code) => {
            // Never leak the cursor of a failed open.
            let _ = close_cursor(handle);
            Err(code)
        }
    }
}

pub(crate) fn next_page(cursor: u64, direction: Direction, cap: usize) -> Result<Page, i32> {
    Ok(next_page_result(cursor, direction, cap, usize::MAX)?.page)
}

/// Continue a cursor with a per-page record limit (P5 window read).
pub(crate) fn next_page_limited(
    cursor: u64,
    direction: Direction,
    cap: usize,
    max_records: usize,
) -> Result<Page, i32> {
    Ok(next_page_result(cursor, direction, cap, max_records)?.page)
}

/// Positioned read without a cursor slot (P5 one-shot read). A single operation
/// spans the whole window: pages are fetched once per leaf, never per record.
pub(crate) fn read_at(
    table: u64,
    bounds: Bounds,
    direction: Direction,
    cap: usize,
    max_records: usize,
) -> Result<Page, i32> {
    with_engine_mut(table, |engine| {
        cursor::read_at(engine, bounds, direction, cap, max_records)
    })
    .map(|page| page.page)
}

/// Advance the cursor and retain the advisory leaf hint only on success. The
/// hint holds ids and a direction; the root descent stays authoritative.
fn next_page_result(
    cursor: u64,
    direction: Direction,
    cap: usize,
    max_records: usize,
) -> Result<cursor::CursorPage, i32> {
    let cell = known_cursor_cell(cursor)?;
    let mut state = lock(&cell);
    if state.closed {
        state.leaf_hint = None;
        return Err(closed());
    }
    let table = state.table;
    let bounds = state.bounds;
    let last_key = state.last_key;
    let hint = state.leaf_hint;
    match with_engine_mut(table, |engine| {
        cursor::next_page_limited(engine, bounds, last_key, direction, cap, hint, max_records)
    }) {
        Ok(result) => {
            if let Some(key) = result.last_key {
                state.last_key = Some(key);
            }
            state.leaf_hint = result.hint;
            Ok(result)
        }
        Err(error) => {
            state.leaf_hint = None;
            Err(error)
        }
    }
}

/// cfg(test)-only observation of whether the last page used the sibling hint.
#[cfg(test)]
pub(crate) fn next_page_observed(
    cursor: u64,
    direction: Direction,
    cap: usize,
) -> Result<(Page, bool), i32> {
    let result = next_page_result(cursor, direction, cap, usize::MAX)?;
    Ok((result.page, result.used_hint))
}

#[cfg(test)]
pub(crate) fn cursor_hint(cursor: u64) -> Option<cursor::LeafHint> {
    known_cursor_cell(cursor)
        .ok()
        .and_then(|cell| lock(&cell).leaf_hint)
}

#[cfg(test)]
pub(crate) fn set_cursor_hint(cursor: u64, hint: Option<cursor::LeafHint>) -> bool {
    match known_cursor_cell(cursor) {
        Ok(cell) => {
            lock(&cell).leaf_hint = hint;
            true
        }
        Err(_) => false,
    }
}

pub(crate) fn close_cursor(cursor: u64) -> Result<(), i32> {
    let mut handles = lock(&HANDLES);
    match handles.cursors.get(&cursor) {
        Some(slot) if slot.generation == generation(cursor) => {
            handles.cursors.remove(&cursor);
            Ok(())
        }
        _ => match handles.raw_iters.get(&cursor) {
            Some(slot) if slot.generation == generation(cursor) => {
                handles.raw_iters.remove(&cursor);
                Ok(())
            }
            _ => Err(bad_handle()),
        },
    }
}

pub(crate) fn statistics(table: u64) -> Result<Stats, i32> {
    with_engine_mut(table, super::stats::statistics)
}

pub(crate) fn shape(table: u64) -> Result<(Stats, i64), i32> {
    with_engine_mut(table, super::stats::shape)
}

pub(crate) fn is_consistent(table: u64) -> Result<bool, i32> {
    with_engine_mut(table, super::stats::is_consistent)
}

pub(crate) fn is_consistent_with_cancel(
    table: u64,
    cancel: impl Fn() -> bool,
) -> Result<bool, i32> {
    with_engine_mut(table, |engine| {
        super::stats::is_consistent_with_cancel(engine, &cancel)
    })
}

/* ==================== G1: record-key allocator ==================== */
// Java keeps one high-water mark per table - "the max key ever used", held in
// `Table.maximumKey` (`db/Table.java:46`) and persisted as master-table column 7
// (`db/TableRecord.java:35,47,77,236-246`). Three rules define it:
//
//  * `getKey()` is a pure read: `maximum == Long.MIN_VALUE ? 0 : maximum + 1`
//    (`db/Table.java:862-869`). It reserves nothing, so two calls return the same
//    key and an insert that never reaches the tree leaves the mark alone.
//  * A successful put raises it when the stored key is greater (`db/Table.java`
//    `:1372-1375`, `:1415-1417`), whether it inserted or replaced; nothing ever
//    lowers it. Field-key tables have no numeric mark at all - `putFieldKeyRecord`
//    (`:1330`) does not touch one, the shell composes those keys from column
//    values - so `key_state`/`alloc_key` refuse them instead of inventing a
//    second allocator.
//  * A delete never lowers it (`db/Table.java:1484-1531`, `:1545-1566`); only
//    `deleteAll` resets it to `Long.MIN_VALUE` (`:778`, `:1588`) - `clear_keys`
//    below is that reset: it rewrites a bound table's column 7 to `i64::MIN`
//    through the same journaled `persist_max_key` path a put uses, while
//    `delete_key` deliberately leaves the counter alone.
//
// The counter lives in the engine because it *is* persisted state: Java reloads
// it from the master record whenever that record changes
// (`db/TableRecord.setRecord:118-124` -> `Table.tableRecordChanged:292-308`).
//
// The flat engine shadows `db::table` when the crate is built for its own unit
// tests (`cfg(test)` / `test-table-engine`), so the persistent copies below are
// unreachable in that build only - like the `session_*` writers beside them, they
// are marked for that one build instead of silenced everywhere.

/// The key Java's `getKey()` returns for this mark (`db/Table.java:864`): 0 when
/// no key was ever used, else one past the mark. Java's `+ 1` wraps at
/// `Long.MAX_VALUE`, and so does this.
#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
fn next_key_after(max_key: i64) -> i64 {
    if max_key == i64::MIN {
        0
    } else {
        max_key.wrapping_add(1)
    }
}

/// Current high-water mark and the key `getKey()` would hand out.
#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
pub(crate) fn key_state(table: u64) -> Result<(i64, i64), i32> {
    with_engine_mut(table, |engine| {
        refresh_max_key(engine)?;
        Ok((engine.max_key, next_key_after(engine.max_key)))
    })
}

/// G5 (A09, DA175): the schema version stored in the bound master record's
/// column 1 (`db/TableRecord.java:29`). Only this stored value is reported; the
/// engine never compares it with the version passed to open and never rewrites
/// the record. A table that has not been bound to a master record has no stored
/// version to report: `GN_E_ILLEGAL_STATE`.
#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
pub(crate) fn schema_version(table: u64) -> Result<i32, i32> {
    with_engine_mut(table, |engine| {
        engine.stored_schema_version.ok_or_else(|| {
            set_err("table has no bound master record", GN_E_ILLEGAL_STATE);
            GN_E_ILLEGAL_STATE
        })
    })
}

/// `Table.getKey()` (`db/Table.java:862-869`): the next key, without changing any
/// state. Reserving is the caller's job - a Java `DBRecord` insert raises the
/// mark only once the record actually reaches the tree.
#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
pub(crate) fn alloc_key(table: u64) -> Result<i64, i32> {
    with_engine_mut(table, |engine| {
        refresh_max_key(engine)?;
        let key = next_key_after(engine.max_key);
        // G6 (A13): `Table.getKey` traces the key it is about to return
        // (`db/Table.java:862-868`), so every successful call — a peek, even a
        // repeated one — records its own event.
        let table_num = table_number(engine);
        let bm = Arc::clone(&engine.bm);
        crate::db::events::emit(&bm, crate::db::events::GN_EV_GET_KEY, table_num, key, 0);
        Ok(key)
    })
}

/// G6 (A13): the table a record event is attributed to — the key of the master
/// record this handle is bound to. An unbound table has no master record, so
/// its events carry `0`, the value manager-level events use.
fn table_number(engine: &Engine) -> i64 {
    engine.master.map(|(_, table_num)| table_num).unwrap_or(0)
}

/// Reset this table's high-water mark to `i64::MIN` (LS-2 #10, DA181): the
/// kernel half of Java's `Table.deleteAll`, which resets `maximumKey` to
/// `Long.MIN_VALUE` so the next `getKey()` is 0 (`db/Table.java:782-808`).
///
/// A bound table rewrites master column 7 to `i64::MIN` through
/// `persist_max_key` - the same single write point (and the same Bmgr
/// transaction/journal) a raising put uses - so the reset is persisted state
/// an abort rolls back and a rebind reloads. An unbound table clears only
/// the engine cache. No event is emitted: `deleteAll` does not trace a key.
/// The mark is lowered only after the persist succeeds (or there is nothing
/// to persist), so a failed clear leaves the counter answering `getKey()`
/// exactly as before. Callers clear only after the rows are gone: the engine
/// does not verify the table is empty - that order is the shell's, mirroring
/// Java where the reset follows the row deletions.
#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
pub(crate) fn clear_keys(table: u64) -> Result<(), i32> {
    with_engine_mut(table, |engine| {
        if let Some((master_root, table_num)) = engine.master {
            persist_max_key(engine, master_root, table_num, i64::MIN)?;
        }
        engine.max_key = i64::MIN;
        engine.max_key_dirty = false;
        Ok(())
    })
}

/// Bind this table to its master-table record (`db/TableRecord.java:28-49`) and
/// load column 7. `table_num` is that record's key and `master_root` the master
/// table's root buffer id - both facts the shell already holds.
#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
pub(crate) fn bind_master(table: u64, master_root: i32, table_num: i64) -> Result<(), i32> {
    with_engine_mut(table, |engine| {
        if master_root < 0 {
            return Err(illegal("master root buffer id must not be negative"));
        }
        let body = read_master_body(engine, master_root, table_num)?;
        // G5 (A09, DA175): column 1 is the schema version the rows were written
        // under (`db/TableRecord.java:29`). The engine only records the stored
        // value and reports it through `schema_version`; comparing it with the
        // adapter's version and deciding about an upgrade (`data/
        // CompositeDBAdapterV1.java:58-68`, `OpenMode.UPGRADE`) stays with the
        // shell, so a bind never fails on a version difference.
        let stored = decode_schema_version(&body).ok_or_else(|| {
            illegal("master record body is not a v1 table record (no schema version column)")
        })?;
        engine.stored_schema_version = Some(stored);
        let max_key = decode_max_key(&body).ok_or_else(|| {
            illegal("master record body is not a v1 table record (no max key column)")
        })?;
        engine.max_key = max_key;
        engine.master = Some((master_root, table_num));
        Ok(())
    })
}

/// G3: re-read the persisted mark after the page plane moved (undo/redo).
/// Java reloads column 7 whenever the master record changes
/// (`Table.tableRecordChanged`, `db/Table.java:292-308`), so a key handed out
/// inside an aborted transaction becomes available again.
fn refresh_max_key(engine: &mut Engine) -> Result<(), i32> {
    if !engine.max_key_dirty {
        return Ok(());
    }
    let Some((master_root, table_num)) = engine.master else {
        engine.max_key_dirty = false;
        return Ok(());
    };
    let body = read_master_body(engine, master_root, table_num)?;
    // Same rule as `bind_master`: a master body that fails to decode must not
    // silently reset the mark to i64::MIN, which would hand out committed keys.
    let max_key = decode_max_key(&body).ok_or_else(|| {
        illegal("master record body is not a v1 table record (no max key column)")
    })?;
    engine.max_key = max_key;
    engine.max_key_dirty = false;
    Ok(())
}

/// Raise the mark after a successful put, persists it when the table is bound
/// (`db/Table.java:1372-1375`: `if (maximumKey < recKey) { maximumKey = recKey;
/// tableRecord.setMaxKey(maximumKey); }`).
///
/// A failed persist keeps the raised mark: handing the same key out twice would
/// break the invariant the mark exists for, so the error is reported without
/// rolling the counter back. Java does not face that case - its master-record
/// write is part of the same undo transaction as the put.
fn note_key_used(engine: &mut Engine, key: i64) -> Result<(), i32> {
    refresh_max_key(engine)?;
    if key <= engine.max_key {
        return Ok(());
    }
    engine.max_key = key;
    match engine.master {
        Some((master_root, table_num)) => persist_max_key(engine, master_root, table_num, key),
        None => Ok(()),
    }
}

/// A second engine view over the same manager, aimed at the master table: long
/// keys, the nine-column master schema, no fixed record length (two of its
/// columns are strings). The image store is shared with `engine` because both
/// views write through the same manager and validate every image before use.
fn master_engine(engine: &Engine, master_root: i32) -> Engine {
    Engine {
        bm: Arc::clone(&engine.bm),
        images: Arc::clone(&engine.images),
        scoped_cache: engine.scoped_cache,
        bmgr: engine.bmgr,
        root: master_root,
        commit_failed: false,
        key_type: LONG_KEY_TYPE,
        fixed_length: None,
        schema_version: 0,
        field_types: MASTER_FIELDS.to_vec(),
        view_epoch: 0,
        root_image: None,
        max_key: i64::MIN,
        master: None,
        max_key_dirty: false,
        stored_schema_version: None,
    }
}

#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
fn read_master_body(engine: &Engine, master_root: i32, table_num: i64) -> Result<Vec<u8>, i32> {
    let mut master = master_engine(engine, master_root);
    lookup_body(&mut master, table_num)
        .and_then(|body| body.ok_or_else(|| illegal("no master record for this table number")))
}

/// Rewrite the master record's max-key column in place: same key, same length,
/// through the ordinary long-key write path, so the journal, image store and root
/// bookkeeping are the ones every other write uses.
fn persist_max_key(
    engine: &Engine,
    master_root: i32,
    table_num: i64,
    max_key: i64,
) -> Result<(), i32> {
    let mut master = master_engine(engine, master_root);
    let mut body = lookup_body(&mut master, table_num)?
        .ok_or_else(|| illegal("no master record for this table number"))?;
    if !patch_max_key(&mut body, max_key) {
        return Err(illegal(
            "master record body is not a v1 table record (no max key column)",
        ));
    }
    let (root, _inserted) = put_body_observed_in(&mut master, table_num, &body, &mut |_| Ok(()))?;
    if root != master_root {
        // Replacing an existing key never moves a tree's root; if this one did,
        // the binding would point at a stale master root.
        return Err(internal("master record rewrite moved the master root"));
    }
    Ok(())
}

/// Offset of the `MaxKey` column inside an encoded master-record body, or `None`
/// when the body does not carry the nine columns this engine knows.
///
/// The storage order is the master schema's, all big-endian:
/// `name (be32 length + bytes)`, `version:be32`, `root:be32`, `keyType:u8`,
/// `fieldTypes (be32 length + bytes)`, `fieldNames (be32 length + bytes)`,
/// `indexed:be32`, `maxKey:be64`, `recordCount:be32` - the same order
/// `db/native_reader.rs::Database::master` decodes for columns 0-6
/// (`db/TableRecord.java:39-49`).
fn max_key_offset(body: &[u8]) -> Option<usize> {
    let at = sized_end(body, 0)?; // name
    let at = sized_end(body, at + 4 + 4 + 1)?; // version, root, key type; then field types
    let at = sized_end(body, at)?; // field names
    let at = at + 4; // indexed column
    let end = at.checked_add(8 + 4)?; // max key, then record count
    (end <= body.len()).then_some(at)
}

/// End offset of a sized column (4-byte big-endian length + that many bytes;
/// `StringField`/`BinaryField`, `db/TableRecord.java:39-49`) starting at `at`.
fn sized_end(body: &[u8], at: usize) -> Option<usize> {
    let len_bytes: [u8; 4] = body.get(at..at + 4)?.try_into().ok()?;
    let len = i32::from_be_bytes(len_bytes);
    if len < 0 || (len as usize) > body.len() {
        return None;
    }
    Some(at + 4 + len as usize)
}

/// Column 1: the schema version the rows were written under
/// (`db/TableRecord.java:29`, `VERSION_COLUMN=1`; read back by `parseSchema`,
/// `:172-178`).
#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
fn decode_schema_version(body: &[u8]) -> Option<i32> {
    let at = sized_end(body, 0)?; // after the name column
    Some(i32::from_be_bytes(body.get(at..at + 4)?.try_into().ok()?))
}

#[cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))]
fn decode_max_key(body: &[u8]) -> Option<i64> {
    let at = max_key_offset(body)?;
    Some(i64::from_be_bytes(body[at..at + 8].try_into().ok()?))
}

/// Write `max_key` into column 7; the body length is unchanged.
fn patch_max_key(body: &mut [u8], max_key: i64) -> bool {
    match max_key_offset(body) {
        Some(at) => {
            body[at..at + 8].copy_from_slice(&max_key.to_be_bytes());
            true
        }
        None => false,
    }
}

/* ==================== L1′ prototype sessions ==================== */
// Same operations as the `*_key`/`*_body` functions above, resolved through a
// session token instead of the table handle registry. Behaviour, error codes
// and buffer-manager validation are identical; only the registry lookup (and
// its mutex) is skipped.

pub(crate) fn session_get_body(session: u64, key: i64) -> Result<Option<Vec<u8>>, i32> {
    with_session_mut(session, |engine| lookup_body(engine, key))
}

pub(crate) fn session_put_body(session: u64, key: i64, body: &[u8]) -> Result<(i32, bool), i32> {
    session_put_body_observed(session, key, body, &mut |_| Ok(()))
}

pub(crate) fn session_put_body_observed(
    session: u64,
    key: i64,
    body: &[u8],
    observer: &mut dyn FnMut(Option<&[u8]>) -> Result<(), i32>,
) -> Result<(i32, bool), i32> {
    with_session_mut(session, |engine| {
        let result = put_body_observed_in(engine, key, body, observer)?;
        // G1: same rule as the handle path above; a session write is still a
        // Java `Table.putNativeRecord`.
        note_key_used(engine, key)?;
        Ok(result)
    })
}

pub(crate) fn session_has_key(session: u64, key: i64) -> Result<bool, i32> {
    with_session_mut(session, |engine| has_key_in(engine, key))
}

pub(crate) fn session_delete_key(session: u64, key: i64) -> Result<(i32, bool), i32> {
    with_session_mut(session, |engine| delete_key_in(engine, key))
}

/// Register a cursor on the session's table. Cursor handles stay in the shared
/// registry: later pages are addressed by cursor, not by table.
pub(crate) fn session_open_cursor(session: u64, bounds: Bounds) -> Result<u64, i32> {
    with_session(session, |session| {
        open_cursor_in(&session.cell, session.table, bounds)
    })
}

pub(crate) fn session_read_at(
    session: u64,
    bounds: Bounds,
    direction: Direction,
    cap: usize,
    max_records: usize,
) -> Result<Page, i32> {
    with_session_mut(session, |engine| {
        cursor::read_at(engine, bounds, direction, cap, max_records)
    })
    .map(|page| page.page)
}

fn not_representable() -> i32 {
    set_err(
        "record body is not inside a shared page image",
        GN_E_ILLEGAL_STATE,
    );
    GN_E_ILLEGAL_STATE
}

/// Locate one record and register a zero-copy view of its body. Returns
/// `(token, offset, length, key)`; `None` means the key range is empty.
///
/// `GN_E_ILLEGAL_STATE` means the record exists but its bytes cannot be viewed
/// in place (an indirect variable record, or a tree read without the image
/// store); the caller falls back to the copying read. The view is validated
/// against `Engine::view_epoch` on every later access, so a write, undo/redo
/// invalidation or close makes it unusable by construction.
pub(crate) fn session_lookup_view(
    session: u64,
    key: i64,
    inclusive: bool,
    direction: Direction,
) -> Result<Option<(u64, u64, u64, i64)>, i32> {
    with_session(session, |session| {
        let mut engine = lock(&session.cell);
        validate_bm(&engine)?;
        ensure_usable(&engine)?;
        let (key, image, offset, length) =
            match cursor::lookup_view(&mut engine, key, inclusive, direction)? {
                cursor::ViewLookup::Missing => return Ok(None),
                cursor::ViewLookup::NotRepresentable => return Err(not_representable()),
                cursor::ViewLookup::View {
                    key,
                    image,
                    offset,
                    length,
                } => (key, image, offset, length),
            };
        let epoch = engine.view_epoch;
        let mut views = lock(&session.views);
        let token = views.next;
        views.next = views.next.wrapping_add(1);
        if views.next == 0 {
            views.next = 1;
        }
        views.entries.insert(
            token,
            ViewEntry {
                image,
                offset,
                length,
                key,
                epoch,
            },
        );
        Ok(Some((token, offset as u64, length as u64, key)))
    })
}

/// Resolve a view to `(address, length, key)` in the page image. `None` means
/// the token is unknown or stale; the Java side treats both as "re-read".
pub(crate) fn session_view(session: u64, view: u64) -> Result<Option<(u64, u64, i64)>, i32> {
    with_session(session, |session| {
        let engine = lock(&session.cell);
        validate_bm(&engine)?;
        ensure_usable(&engine)?;
        let epoch = engine.view_epoch;
        let mut views = lock(&session.views);
        let (address, length, key) = match views.entries.get(&view) {
            Some(entry) if entry.epoch == epoch => (
                entry.image.as_ptr() as usize + entry.offset,
                entry.length,
                entry.key,
            ),
            Some(_) => {
                // Stale: drop the image now instead of waiting for release.
                views.entries.remove(&view);
                return Ok(None);
            }
            None => return Ok(None),
        };
        Ok(Some((address as u64, length as u64, key)))
    })
}

/// Drop one view. Unknown tokens (already stale or released) are ignored.
pub(crate) fn session_view_release(session: u64, view: u64) -> Result<(), i32> {
    with_session(session, |session| {
        lock(&session.views).entries.remove(&view);
        Ok(())
    })
}

/// Invalidate every outstanding view of this session. Used for undo/redo, which
/// move the tree without a write through this engine, and as a belt-and-braces
/// close hook.
pub(crate) fn session_invalidate_views(session: u64) -> Result<(), i32> {
    with_session(session, |session| {
        let mut engine = lock(&session.cell);
        engine.view_epoch = engine.view_epoch.wrapping_add(1);
        lock(&session.views).entries.clear();
        Ok(())
    })
}

/// Open a read-only ascending iterator over a raw-key table.
///
/// This is the only entry point that accepts a non-long key type: it validates
/// the key against `fieldkey`, resolves the leaf layout once, and then streams
/// `[key][body]` rows. Writes and the record APIs stay rejected on the same
/// handle, so the two interpretations can never be mixed.
pub(crate) fn raw_iter_open(table: u64) -> Result<u64, i32> {
    open_raw_iter(table, None, None, false)
}

/// Open a read-only descending iterator over a raw-key table.
///
/// Mirrors [`raw_iter_open`] with the scan starting at the last leaf and running
/// backwards along the leaf chain, which is what a descending index stream needs;
/// the row bytes are the same either way.
pub(crate) fn raw_iter_open_reverse(table: u64) -> Result<u64, i32> {
    open_raw_iter(table, None, None, true)
}

/// Open a read-only iterator over a raw-key range.
///
/// `lower`/`upper` are byte-key bounds (`None` = unbounded), `reverse` scans down the
/// leaf chain. The bounds seek straight to the leaf that holds the edge of the range, so
/// a caller that wants a slice of a large index never walks the part it does not need.
pub(crate) fn raw_iter_open_range(
    table: u64,
    lower: Option<KeyBound>,
    upper: Option<KeyBound>,
    reverse: bool,
) -> Result<u64, i32> {
    open_raw_iter(table, lower, upper, reverse)
}

fn open_raw_iter(
    table: u64,
    lower: Option<KeyBound>,
    upper: Option<KeyBound>,
    reverse: bool,
) -> Result<u64, i32> {
    let cell = table_cell(table)?;
    let (bm, root, shape, record_length, order, epoch) = {
        let engine = lock(&cell);
        validate_bm(&engine)?;
        ensure_usable(&engine)?;
        let shape = key_shape(engine.key_type)?;
        let record_length = engine
            .fixed_length
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(0);
        (
            Arc::clone(&engine.bm),
            engine.root,
            shape,
            record_length,
            crate::db::table::KeyOrder::for_key_type(engine.key_type),
            engine.view_epoch,
        )
    };
    if (lower.is_some() || upper.is_some())
        && !matches!(&shape, super::fieldkey::KeyShape::Fixed(_))
        && !order.is_var_string()
    {
        // The kernel orders key bytes; Java orders StringField code units and
        // truncates index values at 64 bytes, so a byte range on a variable-width
        // key would silently disagree with the caller's own comparison. The
        // variable-string family (DA130) is admitted only under its dedicated
        // order, which compares decoded values the Java way.
        set_err(
            "raw-key bounds need a fixed-width key",
            crate::GN_E_ILLEGAL_ARG,
        );
        return Err(crate::GN_E_ILLEGAL_ARG);
    }
    let iter =
        FieldIter::open_bounded(bm, root, shape, record_length, order, lower, upper, reverse)?;
    let mut handles = lock(&HANDLES);
    let handle = new_handle(&mut handles);
    handles.raw_iters.insert(
        handle,
        RawIterSlot {
            table,
            generation: generation(handle),
            epoch,
            state: Arc::new(Mutex::new(RawIterState {
                iter,
                pending: None,
                exhausted: false,
                reverse,
            })),
        },
    );
    Ok(handle)
}

fn raw_iter_cell(cursor: u64) -> Result<Arc<Mutex<RawIterState>>, i32> {
    let handles = lock(&HANDLES);
    match handles.raw_iters.get(&cursor) {
        Some(slot) if slot.generation == generation(cursor) => {
            match handles.tables.get(&slot.table) {
                Some(table) if !table.closed => Ok(Arc::clone(&slot.state)),
                _ => Err(closed()),
            }
        }
        _ => Err(bad_handle()),
    }
}

/// Direction of an open raw-key cursor: `true` when the scan runs descending.
pub(crate) fn raw_iter_direction(cursor: u64) -> Result<bool, i32> {
    let cell = raw_iter_cell(cursor)?;
    let state = lock(&cell);
    Ok(state.reverse)
}

/// Next page of rows in ascending key order.
///
/// `cap` is a byte budget and a row is never split: a page that cannot hold even
/// one row reports its size with `Some(required)` and keeps the row pending for
/// the retry; the scan ends when a page comes back empty. Rows are `(raw key
/// bytes, body bytes)`, exactly as the nodes hold them, no long-key reading.
pub(crate) fn raw_iter_next_page(
    cursor: u64,
    cap: usize,
) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, Option<i32>), i32> {
    let cell = raw_iter_cell(cursor)?;
    let mut state = lock(&cell);
    let mut rows = Vec::new();
    let mut bytes = 0usize;
    loop {
        let row = match state.pending.take() {
            Some(row) => row,
            None => {
                if state.exhausted {
                    break;
                }
                let next = if state.reverse {
                    state.iter.previous()?
                } else {
                    state.iter.next()?
                };
                match next {
                    Some(row) => row,
                    None => {
                        state.exhausted = true;
                        break;
                    }
                }
            }
        };
        let entry = 8 + row.0.len() + row.1.len();
        if bytes + entry > cap {
            state.pending = Some(row);
            if rows.is_empty() {
                let required = i32::try_from(entry).unwrap_or(i32::MAX);
                return Ok((rows, Some(required)));
            }
            break;
        }
        bytes += entry;
        rows.push(row);
    }
    Ok((rows, None))
}
