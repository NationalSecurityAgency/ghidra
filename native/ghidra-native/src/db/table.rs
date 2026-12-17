//! Table engine behind the `gn_table_*` C ABI.
//!
//! Production builds use the persistent [`crate::db::btree::engine`], which owns
//! its buffer manager and revalidates the manager handle on every operation.
//! The process-local `BTreeMap` engine is retained only for ABI/FFM contract
//! tests under `cfg(test)` / the `test-table-engine` feature.
//!
//! The ABI-shaped types below ([`Direction`], [`Bounds`], [`Page`], [`Stats`])
//! are shared by both builds so `ffi_table.rs` needs no `cfg` of its own.

#![allow(dead_code)]

// Codes repeated here, as every `gn_*` module does, so the engine does not
// depend on the ABI layer. `GN_E_ILLEGAL_ARG` comes from the crate root.
pub(crate) const GN_E_CLOSED: i32 = -3;
pub(crate) const GN_E_ILLEGAL_STATE: i32 = -7;
pub(crate) const GN_E_BUFFER_TOO_SMALL: i32 = -9;
pub(crate) const GN_E_BAD_HANDLE: i32 = -100;

/// Iterator direction: `0 = forward`, `1 = reverse` on the wire (§7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Forward,
    Reverse,
}

/// Range and initial position of a cursor. `min_key`/`max_key` are inclusive;
/// `start_inclusive` selects whether the first page may return `start_key`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    pub min_key: i64,
    pub max_key: i64,
    pub start_key: i64,
    pub start_inclusive: bool,
}

/// Order a key family is stored and compared in.
///
/// The Java `BTree` orders entries with the indexed field's own comparator, so a
/// signed integer column runs `-50, -7, 0, 40`. Plain unsigned byte order instead
/// sorts every negative value above every non-negative one, so comparing signed
/// keys bytewise would find the wrong leaf and the wrong first entry.
///
/// An index key is `[indexed value][primary key]`, and each component keeps its
/// own Java semantics: `IndexField(Long, Long)` sorts twice as a signed `long`
/// while `IndexField(Boolean, Long)` sorts an unsigned flag byte followed by a
/// signed `long`. Sign-flipping only the first byte therefore got every component
/// after the first wrong (DA103 item D8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyOrder {
    /// `(width, signed)` of each leading component, in key order. Bytes past the
    /// last component compare unsigned, which is how a variable-length string
    /// component and any trailing byte behave.
    components: &'static [(usize, bool)],
    /// Variable-length string index keys (`0x34`/`0x84`, DA130): the value
    /// compares by Java `String.compareTo`, then the trailing primary key
    /// (`(width, signed)`) -- a shape the component list cannot express,
    /// because the string part has no fixed width.
    var_pk: Option<(usize, bool)>,
    /// True when the variable-length value is a `BinaryField` (`0x35`). Its
    /// Java order is unsigned bytes (`db/BinaryField.java:145-171`), not the
    /// UTF-16 string order of `StringField`.
    var_binary: bool,
}

impl KeyOrder {
    /// Plain byte order, for keys with no integer component.
    pub(crate) const fn unsigned() -> Self {
        Self {
            components: &[],
            var_pk: None,
            var_binary: false,
        }
    }

    /// Whether this order is a variable-width family (DA130: string, DBK-1:
    /// binary), whose bounds the engine admits alongside fixed-width shapes.
    pub(crate) const fn is_var_string(self) -> bool {
        self.var_pk.is_some()
    }

    /// The variable-width family's trailing primary-key shape
    /// `(width, signed)`, when this order is that family.
    pub(crate) const fn var_pk(self) -> Option<(usize, bool)> {
        self.var_pk
    }

    /// Whether this order declares fixed-width integer components the
    /// fixed-key write path can trust for descent (DA135).
    pub(crate) const fn supports_fixed(self) -> bool {
        !self.components.is_empty()
    }

    /// The order of an encoded key type (§7.3).
    pub(crate) const fn for_key_type(key_type: u8) -> Self {
        match key_type {
            // ByteField: one unsigned byte.
            0x00 => Self {
                components: &[(1, false)],
                var_pk: None,
                var_binary: false,
            },
            // LongField: one signed long.
            0x03 => Self {
                components: &[(8, true)],
                var_pk: None,
                var_binary: false,
            },
            // IndexField(Long, Long): signed value, signed record id.
            0x33 => Self {
                components: &[(8, true), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            // IndexField(Byte, Long): unsigned byte value, signed record id.
            0x30 => Self {
                components: &[(1, false), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            // IndexField(Short, Long): signed short value, signed record id.
            0x31 => Self {
                components: &[(2, true), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            // IndexField(Int, Long): signed int value, signed record id
            // (the Symbols locator-hash index, DA140).
            0x32 => Self {
                components: &[(4, true), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            // LegacyIndexField(Byte/Short/Int): same orders, implicit long id.
            0x80 => Self {
                components: &[(1, false), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            0x81 => Self {
                components: &[(2, true), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            0x82 => Self {
                components: &[(4, true), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            // IndexField(Boolean, Long): unsigned flag, signed record id.
            0x36 => Self {
                components: &[(1, false), (8, true)],
                var_pk: None,
                var_binary: false,
            },
            // IndexField(String, Long) and LegacyIndexField(String): Java
            // string order, then the signed long record id (DA130).
            0x34 | 0x84 => Self {
                components: &[],
                var_pk: Some((8, true)),
                var_binary: false,
            },
            // IndexField(Binary, Long) (DBK-1): `[i32 len][bytes]` like a
            // string, but the value compares as unsigned bytes
            // (`db/BinaryField.java:145-171`), then the signed record id.
            0x35 => Self {
                components: &[],
                var_pk: Some((8, true)),
                var_binary: true,
            },
            _ => Self::unsigned(),
        }
    }
}

/// Compare two encoded keys the way the b-tree orders them.
///
/// Each leading component compares with its own signedness; anything after the
/// last declared component (a string tail, a terminator) compares unsigned.
pub(crate) fn compare_keys(left: &[u8], right: &[u8], order: KeyOrder) -> std::cmp::Ordering {
    if let Some((pk_len, pk_signed)) = order.var_pk {
        return super::btree::fieldkey::compare_var_keys(
            left,
            right,
            pk_len,
            pk_signed,
            order.var_binary,
        );
    }
    let mut offset = 0;
    for &(width, signed) in order.components {
        let end = offset + width;
        let (left_part, right_part) = match (left.get(offset..end), right.get(offset..end)) {
            (Some(left_part), Some(right_part)) => (left_part, right_part),
            // A key too short for the declared layout falls back to byte order.
            _ => break,
        };
        let ordering = compare_component(left_part, right_part, signed);
        if ordering != std::cmp::Ordering::Equal {
            return ordering;
        }
        offset = end;
    }
    left.get(offset..)
        .unwrap_or(&[])
        .cmp(right.get(offset..).unwrap_or(&[]))
}

/// Compare one key component: unsigned bytes, or two's-complement order by
/// sign-flipping the component's first byte.
fn compare_component(left: &[u8], right: &[u8], signed: bool) -> std::cmp::Ordering {
    if !signed {
        return left.cmp(right);
    }
    match (left.first(), right.first()) {
        (Some(left_first), Some(right_first)) => (left_first ^ 0x80)
            .cmp(&(right_first ^ 0x80))
            .then_with(|| {
                left.get(1..)
                    .unwrap_or(&[])
                    .cmp(right.get(1..).unwrap_or(&[]))
            }),
        _ => left.cmp(right),
    }
}

/// One side of a raw-key range: `inclusive` decides whether a key equal to `key`
/// is inside. `order` is the table's key order, so a signed column compares
/// numerically rather than bytewise.
#[derive(Clone, Debug)]
pub(crate) struct KeyBound {
    pub(crate) key: Vec<u8>,
    pub(crate) inclusive: bool,
}

impl KeyBound {
    /// Whether `key` is at or above this lower bound.
    pub(crate) fn admits_lower(&self, key: &[u8], order: KeyOrder) -> bool {
        let ordering = compare_keys(key, &self.key, order);
        if self.inclusive {
            ordering != std::cmp::Ordering::Less
        } else {
            ordering == std::cmp::Ordering::Greater
        }
    }

    /// Whether `key` is at or below this upper bound.
    pub(crate) fn admits_upper(&self, key: &[u8], order: KeyOrder) -> bool {
        let ordering = compare_keys(key, &self.key, order);
        if self.inclusive {
            ordering != std::cmp::Ordering::Greater
        } else {
            ordering == std::cmp::Ordering::Less
        }
    }
}

/// One encoded page: `[key:i64be][bodyLen:i32be][body]` per entry (§7.4).
///
/// `required` is `Some(n)` when the page is empty only because the next entry
/// does not fit; the caller returns `GN_E_BUFFER_TOO_SMALL` with `n` required
/// bytes, writes nothing, and retries without the cursor having moved.
#[derive(Debug)]
pub(crate) struct Page {
    pub bytes: Vec<u8>,
    pub count: i32,
    pub has_more: bool,
    pub required: Option<i32>,
}

/// One anchored window (DA61): a leaf in ascending key order plus the position
/// of the anchor predicate inside it. `has_prev`/`has_more` describe the window
/// boundaries; `last_key` is where a forward page continues.
#[derive(Debug)]
pub(crate) struct AnchoredPage {
    pub(crate) page: Page,
    /// Index in `page` of the first entry matching the anchor predicate;
    /// equal to the window length when no entry matches.
    pub(crate) anchor_index: i32,
    /// True when entries before the window may still be inside the range.
    pub(crate) has_prev: bool,
    /// Last key written into the window, if any.
    pub(crate) last_key: Option<i64>,
}

/// Value of `gn_table_statistics` (§7.2), mirroring `TableStatistics`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Stats {
    pub buffer_count: i32,
    pub size: i32,
    pub interior_node_count: i32,
    pub record_node_count: i32,
    pub chained_buffer_count: i32,
}

#[cfg(any(test, feature = "test-table-engine"))]
mod memory {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

    use super::{AnchoredPage, Bounds, Direction, Page, Stats, GN_E_BAD_HANDLE, GN_E_CLOSED};
    use crate::{set_err, GN_E_ILLEGAL_ARG};

    /// The flat engine has no node families: only long keys exist, so the ABI
    /// layer's raw-key path is never reached here.
    pub(crate) fn check_key_type(key_type: u8) -> Result<bool, i32> {
        if key_type == 3 {
            Ok(true)
        } else {
            Err(crate::GN_E_ILLEGAL_ARG)
        }
    }

    /// Raw-key iteration is a persistent-engine feature: the flat engine has no
    /// node bytes to hand out.
    pub(crate) fn raw_iter_open(_table: u64) -> Result<u64, i32> {
        Err(crate::GN_E_ILLEGAL_ARG)
    }

    pub(crate) fn raw_iter_open_reverse(_table: u64) -> Result<u64, i32> {
        Err(crate::GN_E_ILLEGAL_ARG)
    }

    pub(crate) fn raw_iter_open_range(
        _table: u64,
        _lower: Option<super::KeyBound>,
        _upper: Option<super::KeyBound>,
        _reverse: bool,
    ) -> Result<u64, i32> {
        Err(crate::GN_E_ILLEGAL_ARG)
    }

    pub(crate) fn raw_iter_direction(_cursor: u64) -> Result<bool, i32> {
        Err(crate::GN_E_ILLEGAL_ARG)
    }

    pub(crate) fn raw_iter_next_page(
        _cursor: u64,
        _cap: usize,
    ) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, Option<i32>), i32> {
        Err(crate::GN_E_ILLEGAL_ARG)
    }

    /// Root buffer id the flat engine reports while a table is non-empty
    /// (`-1` for an empty table, like the real engine).
    const TEST_ROOT_BUFFER_ID: i32 = 7;

    /// Per-table rows. The flat engine has no nodes: one conceptual record node
    /// holds every body, so `interior_node_count` is always 0.
    struct TableData {
        rows: BTreeMap<i64, Vec<u8>>,
        /// `Some(n)` for a fixed-length schema: every body must be exactly `n`
        /// bytes. `None` (variable length or sparse) accepts any length.
        fixed_length: Option<i32>,
        /// Manager handle this table is bound to; part of the root snapshot key.
        bmgr: u64,
        /// Root id this table currently reports, so mutations can move the
        /// stored snapshot when the table becomes empty.
        root: i32,
        /// High-water mark of the keys ever stored (G1). The flat engine has no
        /// master record, so the mark lives only in this `TableData` and is lost
        /// with it - the persistent engine is the one that persists it.
        max_key: i64,
    }

    struct TableSlot {
        generation: u32,
        closed: bool,
        data: Arc<Mutex<TableData>>,
        /// Kernel write count for `gn_table_mod_count` (§7.6). Lives on the
        /// slot, not in `TableData`, so it survives `close_table` and is not
        /// reset when a root snapshot is restored on reopen — mirroring the
        /// production engine, whose epoch lives in `Engine` beside the tree.
        kernel_mod_count: u64,
    }

    struct CursorState {
        closed: bool,
        table: u64,
        bounds: Bounds,
        /// Last key this cursor returned; the next page in either direction
        /// resumes strictly beyond it. `None` until the first page is emitted.
        last_key: Option<i64>,
    }

    struct CursorSlot {
        generation: u32,
        state: Arc<Mutex<CursorState>>,
    }

    /// Handles are `slot << 32 | generation`; slot ids are never reused, so a
    /// stale handle always misses the table and reports `GN_E_BAD_HANDLE`.
    static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
    static TABLES: LazyLock<Mutex<HashMap<u64, TableSlot>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static CURSORS: LazyLock<Mutex<HashMap<u64, CursorSlot>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    /// Last rows written for a `(buffer manager, root buffer id)` pair.
    ///
    /// Unlike the production B+ tree, the flat engine stores rows only in the
    /// handle's `TableData`.  The Java record-view contract closes the first
    /// table and reopens the same `root_buffer_id` on the same manager; without
    /// this snapshot the second table starts empty and every lookup returns
    /// null.  Keying by the manager handle keeps independent managers separate.
    static ROOT_ROWS: LazyLock<Mutex<HashMap<(u64, i32), BTreeMap<i64, Vec<u8>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    fn remember_root_rows(bmgr: u64, root: i32, rows: &BTreeMap<i64, Vec<u8>>) {
        let mut roots = lock(&ROOT_ROWS);
        let key = (bmgr, root);
        if root < 0 {
            roots.remove(&key);
        } else {
            roots.insert(key, rows.clone());
        }
    }

    fn refresh_root_snapshot(data: &mut TableData) {
        let next = root_of(data);
        if next != data.root {
            remember_root_rows(data.bmgr, data.root, &BTreeMap::new());
            data.root = next;
        }
        remember_root_rows(data.bmgr, data.root, &data.rows);
    }

    fn lock<T>(cell: &Mutex<T>) -> MutexGuard<'_, T> {
        cell.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn generation(handle: u64) -> u32 {
        handle as u32
    }

    fn new_handle() -> u64 {
        let slot = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed) & 0xFFFF_FFFF;
        (slot << 32) | 1
    }

    fn closed() -> i32 {
        set_err("table is closed", GN_E_CLOSED);
        GN_E_CLOSED
    }

    fn bad_handle() -> i32 {
        set_err("bad handle", GN_E_BAD_HANDLE);
        GN_E_BAD_HANDLE
    }

    fn illegal(message: &str) -> i32 {
        set_err(message, GN_E_ILLEGAL_ARG);
        GN_E_ILLEGAL_ARG
    }

    fn root_of_rows(rows: &BTreeMap<i64, Vec<u8>>) -> i32 {
        if rows.is_empty() {
            -1
        } else {
            TEST_ROOT_BUFFER_ID
        }
    }

    fn root_of(data: &TableData) -> i32 {
        root_of_rows(&data.rows)
    }

    fn table_cell(table: u64) -> Result<Arc<Mutex<TableData>>, i32> {
        let tables = lock(&TABLES);
        match tables.get(&table) {
            Some(slot) if slot.generation == generation(table) => {
                if slot.closed {
                    Err(closed())
                } else {
                    Ok(Arc::clone(&slot.data))
                }
            }
            _ => Err(bad_handle()),
        }
    }

    fn with_table<T>(
        table: u64,
        body: impl FnOnce(&mut TableData) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let cell = table_cell(table)?;
        let mut data = lock(&cell);
        body(&mut data)
    }

    fn cursor_cell(cursor: u64) -> Result<Arc<Mutex<CursorState>>, i32> {
        let cursors = lock(&CURSORS);
        match cursors.get(&cursor) {
            Some(slot) if slot.generation == generation(cursor) => Ok(Arc::clone(&slot.state)),
            _ => Err(bad_handle()),
        }
    }

    pub(crate) fn ensure_linked() -> Result<(), i32> {
        Ok(())
    }

    pub(crate) fn open_table(
        bmgr: u64,
        root_buffer_id: i32,
        _schema_version: u8,
        _field_types: &[u8],
        fixed_length: Option<i32>,
    ) -> Result<u64, i32> {
        // The table binds the live native buffer manager and never closes it.
        if let Err(code) = crate::db::ffi_bmgr::lookup_cell(bmgr) {
            return Err(code);
        }
        // Restore rows for an existing root so the Java record-view contract can
        // close and reopen the same `root_buffer_id` on this manager. A missing
        // root (including `root_buffer_id < 0`) still opens an empty table.
        let rows = lock(&ROOT_ROWS)
            .get(&(bmgr, root_buffer_id))
            .cloned()
            .unwrap_or_default();
        let handle = new_handle();
        let root = root_of_rows(&rows);
        let data = Arc::new(Mutex::new(TableData {
            rows,
            fixed_length,
            bmgr,
            root,
            max_key: i64::MIN,
        }));
        lock(&TABLES).insert(
            handle,
            TableSlot {
                generation: generation(handle),
                closed: false,
                data,
                kernel_mod_count: 0,
            },
        );
        Ok(handle)
    }

    /// The memory engine holds `i64` keys, so only a long-key table can be
    /// opened through it; a foreign key type has no node families here.
    pub(crate) fn open_table_typed(
        bmgr: u64,
        root_buffer_id: i32,
        schema_version: u8,
        field_types: &[u8],
        fixed_length: Option<i32>,
        key_type: u8,
    ) -> Result<u64, i32> {
        if !check_key_type(key_type)? {
            return Err(crate::GN_E_ILLEGAL_ARG);
        }
        open_table(
            bmgr,
            root_buffer_id,
            schema_version,
            field_types,
            fixed_length,
        )
    }

    pub(crate) fn close_table(table: u64) -> Result<(), i32> {
        {
            let mut tables = lock(&TABLES);
            match tables.get_mut(&table) {
                Some(slot) if slot.generation == generation(table) => {
                    if slot.closed {
                        return Ok(());
                    }
                    slot.closed = true;
                }
                _ => return Err(bad_handle()),
            }
        }
        // Closing a table closes every cursor built on it (§7.3).
        let cursors = lock(&CURSORS);
        for slot in cursors.values() {
            let mut state = lock(&slot.state);
            if state.table == table {
                state.closed = true;
            }
        }
        Ok(())
    }

    pub(crate) fn dispose_table(table: u64) -> Result<(), i32> {
        lock(&TABLES).remove(&table);
        lock(&CURSORS).retain(|_, slot| lock(&slot.state).table != table);
        Ok(())
    }

    pub(crate) fn get_body(table: u64, key: i64) -> Result<Option<Vec<u8>>, i32> {
        with_table(table, |data| Ok(data.rows.get(&key).cloned()))
    }

    pub(crate) fn put_body(table: u64, key: i64, body: &[u8]) -> Result<(i32, bool), i32> {
        put_body_observed(table, key, body, &mut |_| Ok(()))
    }

    /// Flat-engine stub (DA132): field-key tables exist only on the
    /// persistent engine; the memory engine is long-key only.
    pub(crate) fn put_fieldkey_body(
        _table: u64,
        _key: &[u8],
        _body: &[u8],
    ) -> Result<(i32, bool), i32> {
        Err(illegal("field-key tables need the persistent engine"))
    }

    pub(crate) fn delete_fieldkey_body(_table: u64, _key: &[u8]) -> Result<(i32, bool), i32> {
        Err(illegal("field-key tables need the persistent engine"))
    }

    pub(crate) fn put_body_observed(
        table: u64,
        key: i64,
        body: &[u8],
        observer: &mut dyn FnMut(Option<&[u8]>) -> Result<(), i32>,
    ) -> Result<(i32, bool), i32> {
        bump_kernel_mod_count(table)?;
        with_table(table, |data| {
            if let Some(fixed) = data.fixed_length {
                if body.len() != fixed as usize {
                    return Err(illegal(
                        "body length does not match the fixed-length schema",
                    ));
                }
            }
            let old = data.rows.get(&key).cloned();
            observer(old.as_deref())?;
            let inserted = data.rows.insert(key, body.to_vec()).is_none();
            // G1: a successful put raises the mark, insert or replace alike, and
            // nothing here ever lowers it (`db/Table.java:1372-1375`).
            if key > data.max_key {
                data.max_key = key;
            }
            refresh_root_snapshot(data);
            Ok((root_of(data), inserted))
        })
    }

    /// Current high-water mark and the key `getKey()` would hand out (G1).
    pub(crate) fn key_state(table: u64) -> Result<(i64, i64), i32> {
        with_table(table, |data| {
            Ok((data.max_key, next_key_after(data.max_key)))
        })
    }

    /// Flat-engine copy of `Table.getKey()` (`db/Table.java:862-869`): a pure
    /// read, so it reserves nothing.
    pub(crate) fn alloc_key(table: u64) -> Result<i64, i32> {
        with_table(table, |data| Ok(next_key_after(data.max_key)))
    }

    /// Reset the mark to `i64::MIN` (LS-2 #10): the flat engine never binds a
    /// master record, so - like `note_key_used`'s cache-only raise - only the
    /// in-memory mark moves and the next `alloc_key` is 0 again.
    pub(crate) fn clear_keys(table: u64) -> Result<(), i32> {
        with_table(table, |data| {
            data.max_key = i64::MIN;
            Ok(())
        })
    }

    /// There is no master table in the flat engine, so there is no persisted
    /// mark to load; only the persistent engine can bind one.
    pub(crate) fn bind_master(_table: u64, _master_root: i32, _table_num: i64) -> Result<(), i32> {
        Err(illegal("the in-memory engine has no master table to bind"))
    }

    /// The flat engine has no master record, so there is no stored schema
    /// version to report (G5, DA175).
    pub(crate) fn schema_version(_table: u64) -> Result<i32, i32> {
        Err(illegal("the in-memory engine has no master table to bind"))
    }

    fn next_key_after(max_key: i64) -> i64 {
        if max_key == i64::MIN {
            0
        } else {
            max_key.wrapping_add(1)
        }
    }

    /// One bump per write entry, mirroring the production engine's
    /// `view_epoch`: `put` and `delete` each bump once however many rows the
    /// call touches, and a write that goes on to fail validation has already
    /// bumped (the epoch already means "something may have moved"). Reads
    /// never bump. A closed table rejects the write with `GN_E_CLOSED`
    /// before any bump; an unknown handle is `GN_E_BAD_HANDLE`.
    fn bump_kernel_mod_count(table: u64) -> Result<(), i32> {
        let mut tables = lock(&TABLES);
        match tables.get_mut(&table) {
            Some(slot) if slot.generation == generation(table) => {
                if slot.closed {
                    return Err(closed());
                }
                slot.kernel_mod_count = slot.kernel_mod_count.wrapping_add(1);
                Ok(())
            }
            _ => Err(bad_handle()),
        }
    }

    /// The flat engine has no page cache, but the Java tests that run against
    /// `test-table-engine` (e.g. `kernelModCountMovesOnWritesAndHoldsOnReads`)
    /// exercise this call, and a stub that always returns 0 silently skipped
    /// them. Report the real count, with the production engine's semantics:
    /// readable on a closed table, `GN_E_BAD_HANDLE` on an unknown handle.
    pub(crate) fn table_mod_count(table: u64) -> Result<u64, i32> {
        let tables = lock(&TABLES);
        match tables.get(&table) {
            Some(slot) if slot.generation == generation(table) => Ok(slot.kernel_mod_count),
            _ => Err(bad_handle()),
        }
    }

    pub(crate) fn has_key(table: u64, key: i64) -> Result<bool, i32> {
        with_table(table, |data| Ok(data.rows.contains_key(&key)))
    }

    pub(crate) fn delete_key(table: u64, key: i64) -> Result<(i32, bool), i32> {
        bump_kernel_mod_count(table)?;
        with_table(table, |data| {
            let deleted = data.rows.remove(&key).is_some();
            refresh_root_snapshot(data);
            Ok((root_of(data), deleted))
        })
    }

    pub(crate) fn open_cursor(table: u64, bounds: Bounds) -> Result<u64, i32> {
        table_cell(table)?;
        let handle = new_handle();
        let state = Arc::new(Mutex::new(CursorState {
            closed: false,
            table,
            bounds,
            last_key: None,
        }));
        lock(&CURSORS).insert(
            handle,
            CursorSlot {
                generation: generation(handle),
                state,
            },
        );
        Ok(handle)
    }

    pub(crate) fn next_page(cursor: u64, direction: Direction, cap: usize) -> Result<Page, i32> {
        next_page_limited(cursor, direction, cap, usize::MAX)
    }

    pub(crate) fn next_page_limited(
        cursor: u64,
        direction: Direction,
        cap: usize,
        max_records: usize,
    ) -> Result<Page, i32> {
        let state_cell = cursor_cell(cursor)?;
        let mut state = lock(&state_cell);
        if state.closed {
            return Err(closed());
        }
        let bounds = state.bounds;
        let data_cell = table_cell(state.table)?;
        let data = lock(&data_cell);
        let page = build_page(&data, bounds, direction, state.last_key, cap, max_records);
        if let Some(key) = page.last_key {
            state.last_key = Some(key);
        }
        Ok(page.page)
    }

    /// Positioned read without a cursor slot (P5 one-shot read).
    pub(crate) fn read_at(
        table: u64,
        bounds: Bounds,
        direction: Direction,
        cap: usize,
        max_records: usize,
    ) -> Result<Page, i32> {
        with_table(table, |data| {
            Ok(build_page(data, bounds, direction, None, cap, max_records).page)
        })
    }

    struct BuiltPage {
        page: Page,
        last_key: Option<i64>,
    }

    fn build_page(
        data: &TableData,
        bounds: Bounds,
        direction: Direction,
        last_key: Option<i64>,
        cap: usize,
        max_records: usize,
    ) -> BuiltPage {
        // Resume strictly beyond the last returned key; the first page starts
        // at `start_key`, honouring `start_inclusive`. A `None` here means the
        // resume point fell off the i64 range, i.e. no entry is left.
        let start = match last_key {
            Some(key) => match direction {
                Direction::Forward => key.checked_add(1),
                Direction::Reverse => key.checked_sub(1),
            },
            None => match direction {
                Direction::Forward if bounds.start_inclusive => Some(bounds.start_key),
                Direction::Forward => bounds.start_key.checked_add(1),
                Direction::Reverse if bounds.start_inclusive => Some(bounds.start_key),
                Direction::Reverse => bounds.start_key.checked_sub(1),
            },
        };

        let selection: Box<dyn Iterator<Item = (&i64, &Vec<u8>)> + '_> = match (start, direction) {
            (None, _) => Box::new(std::iter::empty()),
            (Some(from), Direction::Forward) => {
                let from = from.max(bounds.min_key);
                if from > bounds.max_key {
                    Box::new(std::iter::empty())
                } else {
                    Box::new(data.rows.range(from..=bounds.max_key))
                }
            }
            (Some(to), Direction::Reverse) => {
                let to = to.min(bounds.max_key);
                if to < bounds.min_key {
                    Box::new(std::iter::empty())
                } else {
                    Box::new(data.rows.range(bounds.min_key..=to).rev())
                }
            }
        };

        let mut bytes = Vec::new();
        let mut count = 0i32;
        let mut last = None;
        let mut required = None;
        let mut has_more = false;
        for (key, body) in selection {
            let entry_len = 12 + body.len();
            if bytes.len() + entry_len > cap {
                // Nothing was emitted: report the exact size of the entry that
                // does not fit and leave the cursor where it is.
                if count == 0 {
                    required = Some(entry_len.min(i32::MAX as usize) as i32);
                }
                has_more = true;
                break;
            }
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(&(body.len() as i32).to_be_bytes());
            bytes.extend_from_slice(body);
            count += 1;
            last = Some(*key);
            if count as usize >= max_records {
                has_more = true;
                break;
            }
        }
        BuiltPage {
            page: Page {
                bytes,
                count,
                has_more,
                required,
            },
            last_key: last,
        }
    }

    /// Smallest key in the inclusive range (test engine: a `BTreeMap` range).
    pub(crate) fn first_key_in_range(
        table: u64,
        min_key: i64,
        max_key: i64,
    ) -> Result<Option<i64>, i32> {
        if min_key > max_key {
            return Ok(None);
        }
        with_table(table, |data| {
            Ok(data
                .rows
                .range(min_key..=max_key)
                .next()
                .map(|(key, _)| *key))
        })
    }

    /// Largest key in the inclusive range (test engine: a `BTreeMap` range).
    pub(crate) fn last_key_in_range(
        table: u64,
        min_key: i64,
        max_key: i64,
    ) -> Result<Option<i64>, i32> {
        if min_key > max_key {
            return Ok(None);
        }
        with_table(table, |data| {
            Ok(data
                .rows
                .range(min_key..=max_key)
                .next_back()
                .map(|(key, _)| *key))
        })
    }

    /// Anchored window for the flat test engine: the whole in-range key set is
    /// one conceptual leaf, so the window is `[min,max]` in ascending order.
    pub(crate) fn open_cursor_anchored(
        table: u64,
        bounds: Bounds,
        anchor: i64,
        anchor_inclusive: bool,
        cap: usize,
    ) -> Result<(u64, AnchoredPage), i32> {
        let handle = open_cursor(table, bounds)?;
        let data_cell = table_cell(table)?;
        let data = lock(&data_cell);
        let rows: Vec<(i64, Vec<u8>)> = if bounds.min_key > bounds.max_key {
            Vec::new()
        } else {
            data.rows
                .range(bounds.min_key..=bounds.max_key)
                .map(|(key, body)| (*key, body.clone()))
                .collect()
        };
        drop(data);

        let anchor_at = rows
            .iter()
            .position(|(key, _)| {
                if anchor_inclusive {
                    *key >= anchor
                } else {
                    *key > anchor
                }
            })
            .unwrap_or(rows.len());

        let mut bytes = Vec::new();
        let mut last_key = None;
        let mut overflow = false;
        for (key, body) in &rows {
            let entry = 12 + body.len();
            if bytes.len() + entry > cap {
                overflow = true;
                break;
            }
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(&(body.len() as i32).to_be_bytes());
            bytes.extend_from_slice(body);
            last_key = Some(*key);
        }
        let page = if overflow {
            let total: usize = rows.iter().map(|(_, body)| 12 + body.len()).sum();
            Page {
                bytes: Vec::new(),
                count: 0,
                has_more: false,
                required: Some(total.min(i32::MAX as usize) as i32),
            }
        } else {
            Page {
                bytes,
                count: rows.len() as i32,
                has_more: false,
                required: None,
            }
        };
        let anchor_index = if overflow { 0 } else { anchor_at as i32 };
        if !overflow {
            if let Ok(state_cell) = cursor_cell(handle) {
                let mut state = lock(&state_cell);
                state.last_key = last_key;
            }
        }
        Ok((
            handle,
            AnchoredPage {
                page,
                anchor_index,
                has_prev: false,
                last_key: if overflow { None } else { last_key },
            },
        ))
    }

    pub(crate) fn close_cursor(cursor: u64) -> Result<(), i32> {
        // Releasing the slot (rather than only flagging it) means a released
        // cursor reports `GN_E_BAD_HANDLE` while a table close reports
        // `GN_E_CLOSED` without destroying the cursor.
        let mut cursors = lock(&CURSORS);
        match cursors.get(&cursor) {
            Some(slot) if slot.generation == generation(cursor) => {
                cursors.remove(&cursor);
                Ok(())
            }
            _ => Err(bad_handle()),
        }
    }

    pub(crate) fn statistics(table: u64) -> Result<Stats, i32> {
        with_table(table, |data| {
            let non_empty = i32::from(!data.rows.is_empty());
            let size: usize = data
                .rows
                .values()
                .map(|body| 12 + body.len())
                .sum::<usize>()
                .min(i32::MAX as usize);
            Ok(Stats {
                buffer_count: non_empty,
                size: size as i32,
                interior_node_count: 0,
                record_node_count: non_empty,
                chained_buffer_count: 0,
            })
        })
    }

    pub(crate) fn is_consistent(table: u64) -> Result<bool, i32> {
        // A `BTreeMap` cannot be inconsistent; the real engine will walk nodes.
        with_table(table, |_| Ok(true))
    }

    /// Stats plus the row count. The flat engine has the rows in hand, so the
    /// row count is `len()`; the persistent engine walks the leaves instead.
    pub(crate) fn shape(table: u64) -> Result<(Stats, i64), i32> {
        let stats = statistics(table)?;
        let rows = with_table(table, |data| Ok(data.rows.len() as i64))?;
        Ok((stats, rows))
    }

    /* ==================== L1′ prototype sessions ==================== */

    /// Flat-engine session: keeps the table handle and forwards to the same
    /// map, so the ABI surface is exercised without the persistent tree.
    pub(crate) struct Session {
        magic: u64,
        table: u64,
    }

    const SESSION_MAGIC: u64 = 0x4c31_5052_4f54_4f31;

    fn session_table(session: u64) -> Result<u64, i32> {
        if session == 0 {
            return Err(bad_handle());
        }
        // Safety: the token comes from `session_open` and is freed once by
        // `session_close`; the caller owns it exclusively.
        let session_ref = unsafe { &*(session as *const Session) };
        if session_ref.magic != SESSION_MAGIC {
            return Err(bad_handle());
        }
        Ok(session_ref.table)
    }

    pub(crate) fn session_open(table: u64) -> Result<u64, i32> {
        table_cell(table)?;
        let session = Box::new(Session {
            magic: SESSION_MAGIC,
            table,
        });
        Ok(Box::into_raw(session) as u64)
    }

    pub(crate) fn session_close(session: u64) -> Result<(), i32> {
        if session == 0 {
            return Err(bad_handle());
        }
        // Safety: same ownership contract as `session_open`.
        unsafe {
            let pointer = session as *mut Session;
            if (*pointer).magic != SESSION_MAGIC {
                return Err(bad_handle());
            }
            drop(Box::from_raw(pointer));
        }
        Ok(())
    }

    pub(crate) fn session_get_body(session: u64, key: i64) -> Result<Option<Vec<u8>>, i32> {
        get_body(session_table(session)?, key)
    }

    pub(crate) fn session_put_body(
        session: u64,
        key: i64,
        body: &[u8],
    ) -> Result<(i32, bool), i32> {
        put_body(session_table(session)?, key, body)
    }

    pub(crate) fn session_put_body_observed(
        session: u64,
        key: i64,
        body: &[u8],
        observer: &mut dyn FnMut(Option<&[u8]>) -> Result<(), i32>,
    ) -> Result<(i32, bool), i32> {
        put_body_observed(session_table(session)?, key, body, observer)
    }

    pub(crate) fn session_has_key(session: u64, key: i64) -> Result<bool, i32> {
        has_key(session_table(session)?, key)
    }

    pub(crate) fn session_delete_key(session: u64, key: i64) -> Result<(i32, bool), i32> {
        delete_key(session_table(session)?, key)
    }

    pub(crate) fn session_open_cursor(session: u64, bounds: Bounds) -> Result<u64, i32> {
        open_cursor(session_table(session)?, bounds)
    }

    pub(crate) fn session_read_at(
        session: u64,
        bounds: Bounds,
        direction: Direction,
        cap: usize,
        max_records: usize,
    ) -> Result<Page, i32> {
        read_at(session_table(session)?, bounds, direction, cap, max_records)
    }

    /// The flat map has no page images to lend, so the record-view prototype
    /// reports "not representable" and the caller keeps the copying read.
    pub(crate) fn session_lookup_view(
        session: u64,
        _key: i64,
        _inclusive: bool,
        _direction: Direction,
    ) -> Result<Option<(u64, u64, u64, i64)>, i32> {
        session_table(session)?;
        Err(super::GN_E_ILLEGAL_STATE)
    }

    pub(crate) fn session_view(session: u64, _view: u64) -> Result<Option<(u64, u64, i64)>, i32> {
        session_table(session)?;
        Err(super::GN_E_ILLEGAL_STATE)
    }

    pub(crate) fn session_view_release(session: u64, _view: u64) -> Result<(), i32> {
        session_table(session)?;
        Ok(())
    }

    pub(crate) fn session_invalidate_views(session: u64) -> Result<(), i32> {
        session_table(session)?;
        Ok(())
    }

    /// G2 (A10) counterpart of the persistent engine's hook: the flat test
    /// engine keeps rows outside the page plane (`ROOT_ROWS`), so an undo in
    /// the manager moves nothing it could follow. Present so `ffi_bmgr` can
    /// call one name in both builds.
    pub(crate) fn reset_tables_on_bmgr(_bmgr: u64) {}

    /// G2 (A10): the flat engine has no page generation; cursors anchor on
    /// constant zero and are never stale.
    pub(crate) fn table_generation(table: u64) -> Result<u64, i32> {
        table_cell(table).map(|_| 0)
    }

    pub(crate) fn cursor_generation(_cursor: u64) -> Result<u64, i32> {
        Ok(0)
    }

    pub(crate) fn cursor_is_stale(_cursor: u64) -> Result<bool, i32> {
        Ok(false)
    }
}

#[cfg(any(test, feature = "test-table-engine"))]
pub(crate) use memory::*;

#[cfg(not(any(test, feature = "test-table-engine")))]
pub(crate) use crate::db::btree::engine::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    fn long(value: i64) -> Vec<u8> {
        value.to_be_bytes().to_vec()
    }

    fn index_key(indexed: i64, primary: i64) -> Vec<u8> {
        let mut key = long(indexed);
        key.extend(long(primary));
        key
    }

    /// DA103 D8: the primary-key suffix of an `IndexField(Long, Long)` key orders
    /// numerically too, so a negative record id sorts below a positive one.
    #[test]
    fn index_key_orders_both_components_signed() {
        let order = KeyOrder::for_key_type(0x33);
        assert_eq!(
            compare_keys(&index_key(5, -2), &index_key(5, 1), order),
            Ordering::Less
        );
        assert_eq!(
            compare_keys(&index_key(-9, 0), &index_key(5, 0), order),
            Ordering::Less
        );
        assert_eq!(
            compare_keys(&index_key(5, -2), &index_key(5, -2), order),
            Ordering::Equal
        );
    }

    /// `IndexField(Boolean, Long)` keys are one unsigned flag byte followed by a
    /// signed record id: the flag must not be sign-flipped and the id must be.
    #[test]
    fn boolean_index_key_orders_flag_unsigned_and_id_signed() {
        let order = KeyOrder::for_key_type(0x36);
        let flag = |value: u8, primary: i64| {
            let mut key = vec![value];
            key.extend(long(primary));
            key
        };
        assert_eq!(
            compare_keys(&flag(0, 7), &flag(1, -7), order),
            Ordering::Less
        );
        assert_eq!(
            compare_keys(&flag(1, -3), &flag(0, 4), order),
            Ordering::Greater
        );
        assert_eq!(
            compare_keys(&flag(1, -7), &flag(1, 0), order),
            Ordering::Less
        );
    }

    /// A `LongField` key is a single signed component.
    #[test]
    fn long_key_orders_signed() {
        let order = KeyOrder::for_key_type(0x03);
        assert_eq!(compare_keys(&long(-1), &long(0), order), Ordering::Less);
        assert_eq!(
            compare_keys(&long(i64::MIN), &long(i64::MAX), order),
            Ordering::Less
        );
    }

    /// Families without integer components keep plain byte order.
    #[test]
    fn string_key_orders_unsigned() {
        let order = KeyOrder::for_key_type(0x04);
        assert_eq!(compare_keys(b"abc", b"abd", order), Ordering::Less);
        assert_eq!(compare_keys(b"ab", b"abc", order), Ordering::Less);
    }
}
