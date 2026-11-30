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
use super::super::table::{Bounds, Direction, Page, Stats, GN_E_BAD_HANDLE, GN_E_CLOSED};
use super::cursor::{self, CursorState};
use super::node::NodeCache;
use crate::{set_err, GN_E_INTERNAL};

/// Owned persistent table state.
pub(crate) struct Engine {
    pub bm: Arc<Mutex<Bm>>,
    /// Opaque manager handle used to detect disposal/replacement on every call.
    pub bmgr: u64,
    pub root: i32,
    /// A failed commit may have flushed bytes or freed buffers. Bm owns physical
    /// recovery; this handle must never traverse its retained root afterwards.
    pub commit_failed: bool,
    pub fixed_length: Option<i32>,
    #[allow(dead_code)] // Retained schema metadata for Tasks 2–10.
    pub schema_version: u8,
    #[allow(dead_code)] // Retained schema metadata for Tasks 2–10.
    pub field_types: Vec<u8>,
}

struct TableState {
    engine: Arc<Mutex<Engine>>,
    closed: bool,
}

struct CursorSlot {
    table: u64,
    generation: u32,
    state: Arc<Mutex<CursorState>>,
}

#[derive(Default)]
struct Handles {
    next: u64,
    tables: HashMap<u64, TableState>,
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

/// Run a node operation, discarding staged bytes on error and flushing only
/// successful results. The caller publishes mutation results only after this
/// returns `Ok`; a release failure leaves the old root published and any physical
/// cleanup/recovery to BufferMgr.
pub(super) fn with_node_cache<T>(
    engine: &mut Engine,
    body: impl FnOnce(&mut NodeCache) -> Result<T, i32>,
) -> Result<T, i32> {
    let mut cache = NodeCache::new(Arc::clone(&engine.bm));
    match body(&mut cache) {
        Ok(value) => match cache.release_all() {
            Ok(()) => Ok(value),
            Err(error) => {
                // Bm cannot roll back a partially completed release. Retain the
                // old root for diagnostics but make this handle unusable until
                // BufferMgr recovery and table reopen.
                engine.commit_failed = true;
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
            set_err(&message, kind);
            Err(error)
        }
    }
}

fn record_length(engine: &Engine) -> Result<usize, i32> {
    engine
        .fixed_length
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(|| internal("fixed-length records required for node reads"))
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
        let mut cache = NodeCache::new(Arc::clone(&bm));
        let result = (|| {
            let node = cache.get(root_buffer_id)?;
            validate_root(&node, length)
        })();
        let release = cache.release_all();
        result?;
        release?;
    }
    let _ = fixed_length;
    let mut handles = lock(&HANDLES);
    let handle = new_handle(&mut handles);
    handles.tables.insert(
        handle,
        TableState {
            engine: Arc::new(Mutex::new(Engine {
                bm,
                bmgr,
                root: root_buffer_id,
                commit_failed: false,
                fixed_length,
                schema_version,
                field_types: field_types.to_vec(),
            })),
            closed: false,
        },
    );
    Ok(handle)
}

pub(crate) fn close_table(table: u64) -> Result<(), i32> {
    let (cell, _) = known_table_cell(table)?;
    validate_bm(&lock(&cell))?;
    let cursor_cells = {
        let mut handles = lock(&HANDLES);
        let slot = handles
            .tables
            .get_mut(&table)
            .ok_or_else(bad_handle)?;
        slot.closed = true;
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
    let mut handles = lock(&HANDLES);
    handles.tables.remove(&table);
    handles
        .cursors
        .retain(|_, cursor| cursor.table != table);
    Ok(())
}

/// Propagate a changed minimum up only the left spine (Java keyChanged).
fn change_minimum(cache: &mut NodeCache, path: &[(i32, usize)], new_key: i64) -> Result<(), i32> {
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
fn change_minimum_from_root(cache: &mut NodeCache, root: i32, key: i64) -> Result<(), i32> {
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
    cache: &mut NodeCache,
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
    cache: &mut NodeCache,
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
    if engine.fixed_length.is_none() {
        return lookup_variable_body(engine, key);
    }
    let length = record_length(engine)?;
    let root = engine.root;
    with_node_cache(engine, |cache| {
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
    with_node_cache(engine, |cache| {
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
    with_engine_mut(table, |engine| {
        if engine.fixed_length.is_none() {
            return put_variable_body(engine, key, body);
        }
        let length = record_length(engine)?;
        if body.len() != length {
            return Err(internal("record body does not match fixed record length"));
        }
        let root = engine.root;
        let result = with_node_cache(engine, |cache| {
            if root < 0 {
                let leaf = cache.create(2, -1, -1)?;
                leaf.as_fixed_leaf(length).unwrap().insert(0, key, body);
                leaf.write(cache, true)?;
                return Ok((leaf.buffer_id(), true));
            }

            // Descend without pins; retain only the route for separator changes
            // and bottom-up split propagation.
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
                let leaf = node;
                let mut leaf = leaf
                    .as_fixed_leaf(length)
                    .ok_or_else(|| internal("invalid fixed leaf or record length"))?;
                let index = leaf.key_index(key);
                if index >= 0 {
                    leaf.update(index as usize, body);
                    leaf.node.write(cache, true)?;
                    return Ok((root, false));
                }
                let index = -(index + 1) as usize;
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
    })
}

fn put_variable_body(engine: &mut Engine, key: i64, body: &[u8]) -> Result<(i32, bool), i32> {
    let root = engine.root;
    let result = with_node_cache(engine, |cache| {
        if root < 0 {
            let leaf = cache.create(1, -1, -1)?;
            let mut leaf = leaf.as_var_leaf(cache).unwrap();
            if !leaf.insert(0, key, body)? {
                return Err(internal("record does not fit in an empty variable leaf"));
            }
            leaf.node.write(cache, true)?;
            return Ok((leaf.node.buffer_id(), true));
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
                .as_var_leaf(cache)
                .ok_or_else(|| internal("invalid variable leaf"))?;
            let mut inserted = true;
            let mut index = leaf.key_index(key);
            if index >= 0 {
                if leaf.update(index as usize, body)? {
                    leaf.node.write(cache, true)?;
                    return Ok((root, false));
                }
                // Java updateRecord removes and re-adds a record which cannot
                // grow in place. Reuse its entry space before considering split.
                leaf.remove(index as usize)?;
                inserted = false;
                index = leaf.key_index(key);
            }
            let mut index = -(index + 1) as usize;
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
            let root = if path.is_empty() {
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
            let target = cache.get(target_id)?;
            let mut target = target
                .as_var_leaf(cache)
                .ok_or_else(|| internal("invalid split variable leaf"))?;
            if !target.insert(index, key, body)? {
                return Err(internal("record does not fit after variable leaf split"));
            }
            target.node.write(cache, true)?;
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
    with_engine_mut(table, |engine| {
        if engine.root < 0 {
            return Ok(false);
        }
        let root = engine.root;
        let length = engine
            .fixed_length
            .is_some()
            .then(|| record_length(engine))
            .transpose()?;
        with_node_cache(engine, |cache| {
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
    cache: &mut NodeCache,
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
    cache: &mut NodeCache,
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
    with_engine_mut(table, |engine| {
        if engine.fixed_length.is_none() {
            return delete_variable_key(engine, key);
        }
        let length = record_length(engine)?;
        let root = engine.root;
        let result = with_node_cache(engine, |cache| {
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
    })
}

fn delete_variable_key(engine: &mut Engine, key: i64) -> Result<(i32, bool), i32> {
    let root = engine.root;
    if root < 0 {
        // Preserve the pre-variable-leaf ABI contract for rootless variable
        // tables (the existing FFI contract asserts this error).
        return record_length(engine).map(|_| (root, false));
    }
    let result = with_node_cache(engine, |cache| {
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
    });
    let (root, deleted) = result?;
    engine.root = root;
    Ok((root, deleted))
}

pub(crate) fn open_cursor(table: u64, bounds: Bounds) -> Result<u64, i32> {
    let cell = table_cell(table)?;
    let engine = lock(&cell);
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

pub(crate) fn next_page(cursor: u64, direction: Direction, cap: usize) -> Result<Page, i32> {
    Ok(next_page_result(cursor, direction, cap)?.page)
}

/// Advance the cursor and retain the advisory leaf hint only on success. The
/// hint holds ids and a direction; the root descent stays authoritative.
fn next_page_result(
    cursor: u64,
    direction: Direction,
    cap: usize,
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
        cursor::next_page(engine, bounds, last_key, direction, cap, hint)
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
    let result = next_page_result(cursor, direction, cap)?;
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
        _ => Err(bad_handle()),
    }
}

pub(crate) fn statistics(table: u64) -> Result<Stats, i32> {
    with_engine_mut(table, super::stats::statistics)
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
