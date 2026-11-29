//! Persistent table engine shell and handle lifecycle (DA60 §5.3).
//!
//! Every table owns a strong `Arc` to its buffer manager, but keeps its opaque
//! handle as well: persistence must not turn a disposed/replaced manager into a
//! usable table. Every operation resolves that handle again and checks the cell
//! identity and disposed state before touching engine state.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use super::super::bmgr::Bm;
use super::super::ffi_bmgr::{lock_bm, lookup_cell};
use super::super::table::{Bounds, Direction, Page, Stats, GN_E_BAD_HANDLE, GN_E_CLOSED};
use crate::{set_err, GN_E_INTERNAL};

/// Owned persistent table state. No node bytes exist yet.
pub(crate) struct Engine {
    pub bm: Arc<Mutex<Bm>>,
    /// Opaque manager handle used to detect disposal/replacement on every call.
    pub bmgr: u64,
    pub root: i32,
    #[allow(dead_code)] // Retained schema metadata for Tasks 2–10.
    pub schema_version: u8,
    #[allow(dead_code)] // Retained schema metadata for Tasks 2–10.
    pub field_types: Vec<u8>,
}

struct TableState {
    engine: Arc<Mutex<Engine>>,
    closed: bool,
}

#[derive(Default)]
struct Handles {
    next: u64,
    tables: HashMap<u64, TableState>,
}

static HANDLES: LazyLock<Mutex<Handles>> = LazyLock::new(|| Mutex::new(Handles::default()));

fn lock<T>(cell: &Mutex<T>) -> MutexGuard<'_, T> {
    cell.lock().unwrap_or_else(|error| error.into_inner())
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

fn node_codec_missing<T>() -> Result<T, i32> {
    Err(internal("node codec not implemented"))
}

fn mutation_missing<T>() -> Result<T, i32> {
    Err(internal("node mutation not implemented"))
}

/// Clone the table cell, rejecting unknown handles regardless of closed state.
fn known_table_cell(table: u64) -> Result<(Arc<Mutex<Engine>>, bool), i32> {
    let handles = lock(&HANDLES);
    match handles.tables.get(&table) {
        Some(slot) => Ok((Arc::clone(&slot.engine), slot.closed)),
        None => Err(bad_handle()),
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

fn with_engine<T>(table: u64, body: impl FnOnce(&Engine) -> Result<T, i32>) -> Result<T, i32> {
    let cell = table_cell(table)?;
    let engine = lock(&cell);
    validate_bm(&engine)?;
    body(&engine)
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
        return node_codec_missing();
    }
    // Task 1 validates fixed lengths at the ABI boundary; the engine retains
    // the schema for later codecs and mutations.
    let _ = fixed_length;
    let mut handles = lock(&HANDLES);
    let slot = handles.next;
    handles.next = handles.next.wrapping_add(1);
    let handle = (slot << 32) | 1;
    handles.tables.insert(
        handle,
        TableState {
            engine: Arc::new(Mutex::new(Engine {
                bm,
                bmgr,
                root: root_buffer_id,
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
    let mut handles = lock(&HANDLES);
    match handles.tables.get_mut(&table) {
        Some(slot) => {
            slot.closed = true;
            Ok(())
        }
        None => Err(bad_handle()),
    }
}

pub(crate) fn dispose_table(table: u64) -> Result<(), i32> {
    lock(&HANDLES).tables.remove(&table);
    Ok(())
}

pub(crate) fn get_body(table: u64, _key: i64) -> Result<Option<Vec<u8>>, i32> {
    with_engine(table, |engine| {
        if engine.root < 0 {
            Ok(None)
        } else {
            node_codec_missing()
        }
    })
}

pub(crate) fn put_body(table: u64, _key: i64, _body: &[u8]) -> Result<(i32, bool), i32> {
    with_engine(table, |_| mutation_missing())
}

pub(crate) fn has_key(table: u64, _key: i64) -> Result<bool, i32> {
    with_engine(table, |engine| {
        if engine.root < 0 {
            Ok(false)
        } else {
            node_codec_missing()
        }
    })
}

pub(crate) fn delete_key(table: u64, _key: i64) -> Result<(i32, bool), i32> {
    with_engine(table, |_| mutation_missing())
}

pub(crate) fn open_cursor(table: u64, _bounds: Bounds) -> Result<u64, i32> {
    with_engine(table, |_| Err(internal("node cursor not implemented")))
}

pub(crate) fn next_page(_cursor: u64, _direction: Direction, _cap: usize) -> Result<Page, i32> {
    Err(bad_handle())
}

pub(crate) fn close_cursor(_cursor: u64) -> Result<(), i32> {
    Err(bad_handle())
}

pub(crate) fn statistics(table: u64) -> Result<Stats, i32> {
    with_engine(table, |engine| {
        if engine.root < 0 {
            Ok(Stats::default())
        } else {
            node_codec_missing()
        }
    })
}

pub(crate) fn is_consistent(table: u64) -> Result<bool, i32> {
    with_engine(table, |engine| {
        if engine.root < 0 {
            Ok(true)
        } else {
            node_codec_missing()
        }
    })
}
