//! LS-2 #10 (UC-C2 residual, DA181): whole-table key reset.
//!
//! Java `Table.deleteAll` resets the high-water mark to `Long.MIN_VALUE`, so the
//! next `getKey()` is 0. The native engine owns the persisted mark (master
//! column 7, G1), so the reset must reach the kernel: `gn_table_clear_keys`
//! clears the engine cache and, for a bound table, rewrites column 7 to
//! `i64::MIN` through the same `persist_max_key` path a put uses. These tests
//! pin that join, plus the surrounding ledger rules the clear must not break:
//! undo/redo re-reads column 7, an aborted clear rolls back, `i64::MAX`
//! wraps to `i64::MIN`, and field-key/bad handles keep the existing codes.

use std::ffi::CStr;

use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_close, gn_bmgr_open, gn_bmgr_redo, gn_bmgr_undo, gn_txn_abort, gn_txn_begin,
    gn_txn_commit,
};
use ghidra_native::db::ffi_table::{
    gn_table_alloc_key, gn_table_bind_master, gn_table_clear_keys, gn_table_close, gn_table_get,
    gn_table_key_state, gn_table_open, gn_table_put, GnKeyState,
};

const GN_OK: i32 = 0;
const GN_E_CLOSED: i32 = -3;
const GN_E_ILLEGAL_ARG: i32 = -4;
const GN_E_BAD_HANDLE: i32 = -100;
/// The master table's own nine-column schema (`db/TableRecord.java:39-49`).
const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];
const TABLE_NUM: i64 = 1;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn master_body(max_key: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&4i32.to_be_bytes());
    body.extend_from_slice(b"Data");
    body.extend_from_slice(&0i32.to_be_bytes());
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.push(3);
    body.extend_from_slice(&1i32.to_be_bytes());
    body.extend_from_slice(&2u8.to_be_bytes());
    body.extend_from_slice(&5i32.to_be_bytes());
    body.extend_from_slice(b"Value");
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.extend_from_slice(&max_key.to_be_bytes());
    body.extend_from_slice(&0i32.to_be_bytes());
    body
}

fn ok(rc: i32, what: &str) {
    assert_eq!(rc, GN_OK, "{what}: {}", last_error());
}

fn open_bmgr() -> u64 {
    let mut bm = 0u64;
    ok(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        "bmgr open",
    );
    bm
}

/// Open the master table, seed the master record for `TABLE_NUM`, and return
/// the handle and the master root a data table binds to.
fn open_master(bm: u64, max_key: i64) -> (u64, i32) {
    let mut master = 0u64;
    ok(
        gn_table_open(
            bm,
            -1,
            3,
            0,
            MASTER_FIELDS.as_ptr(),
            MASTER_FIELDS.len() as i32,
            &mut master,
        ),
        "master open",
    );
    let mut master_root = -1i32;
    let mut inserted = 0u8;
    let body = master_body(max_key);
    ok(
        gn_table_put(
            master,
            TABLE_NUM,
            body.as_ptr(),
            body.len() as i32,
            &mut master_root,
            &mut inserted,
        ),
        "seed master record",
    );
    assert!(master_root >= 0);
    (master, master_root)
}

fn open_data(bm: u64) -> u64 {
    let mut data = 0u64;
    ok(
        gn_table_open(bm, -1, 3, 0, [2u8].as_ptr(), 1, &mut data),
        "data open",
    );
    data
}

fn bind(data: u64, master_root: i32) {
    ok(
        gn_table_bind_master(data, master_root, TABLE_NUM),
        "bind master",
    );
}

fn put(table: u64, key: i64, body: &[u8]) {
    let mut root = 0i32;
    let mut inserted = 0u8;
    ok(
        gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted,
        ),
        &format!("put {key}"),
    );
}

fn key_state(table: u64) -> (i64, i64) {
    let mut state = GnKeyState::default();
    ok(gn_table_key_state(table, &mut state), "key_state");
    (state.max_key, state.next_key)
}

fn alloc_key(table: u64) -> i64 {
    let mut next = 0i64;
    ok(gn_table_alloc_key(table, &mut next), "alloc_key");
    next
}

fn clear_keys(table: u64) {
    ok(gn_table_clear_keys(table), "clear_keys");
}

fn begin(bm: u64) {
    ok(gn_txn_begin(bm, &mut 0i64), "txn begin");
}

fn commit(bm: u64) {
    let mut committed = 0u8;
    ok(gn_txn_commit(bm, &mut committed), "txn commit");
    assert_eq!(committed, 1);
}

/// Column 7 of the seeded master record, read back through the master table.
/// The offset follows `master_body`'s layout: name(8) + version(4) + root(4) +
/// key type(1) + field types(5) + field names(9) + indexed(4) = 35.
fn master_col7(master: u64) -> i64 {
    let mut buf = vec![0u8; 256];
    let mut len = 0i32;
    let mut found = 0u8;
    ok(
        gn_table_get(
            master,
            TABLE_NUM,
            buf.as_mut_ptr(),
            buf.len() as i32,
            &mut len,
            &mut found,
        ),
        "get master record",
    );
    assert_eq!(found, 1);
    let len = len as usize;
    assert!(len >= 43, "master body too short: {len}");
    i64::from_be_bytes(buf[35..43].try_into().expect("column 7 slice"))
}

fn close_all(data: u64, master: Option<u64>, bm: u64) {
    ok(gn_table_close(data), "close data");
    if let Some(master) = master {
        ok(gn_table_close(master), "close master");
    }
    ok(gn_bmgr_close(bm), "close bmgr");
}

#[test]
fn clear_unbound_table_resets_only_the_cache() {
    let bm = open_bmgr();
    let data = open_data(bm);

    put(data, 5, b"aaaa");
    assert_eq!(key_state(data), (5, 6));

    clear_keys(data);
    assert_eq!(key_state(data), (i64::MIN, 0), "clear resets the mark");
    assert_eq!(alloc_key(data), 0, "next key after clear is 0");
    assert_eq!(alloc_key(data), 0, "alloc stays a peek");

    // The cleared mark is a normal mark again: a put at 0 raises it to 0.
    put(data, alloc_key(data), b"bbbb");
    assert_eq!(key_state(data), (0, 1));
    assert_eq!(alloc_key(data), 1);

    close_all(data, None, bm);
}

#[test]
fn clear_bound_table_persists_min_and_rebind_sees_it() {
    let bm = open_bmgr();
    let (master, master_root) = open_master(bm, 42);
    let data = open_data(bm);
    bind(data, master_root);
    assert_eq!(key_state(data), (42, 43));
    assert_eq!(master_col7(master), 42);

    put(data, 50, b"aaaa");
    assert_eq!(master_col7(master), 50, "put persists the raised mark");

    begin(bm);
    clear_keys(data);
    assert_eq!(key_state(data), (i64::MIN, 0));
    commit(bm);
    assert_eq!(
        master_col7(master),
        i64::MIN,
        "clear rewrites master column 7 to INT64_MIN"
    );

    // A fresh handle bound to the same master record hands out 0 again: the
    // reset is persisted state, not just this engine's cache.
    ok(gn_table_close(data), "close data");
    let data = open_data(bm);
    bind(data, master_root);
    assert_eq!(
        key_state(data),
        (i64::MIN, 0),
        "rebind reloads the cleared mark"
    );
    assert_eq!(alloc_key(data), 0);

    close_all(data, Some(master), bm);
}

#[test]
fn clear_rejects_field_key_bad_and_closed_handles() {
    let bm = open_bmgr();

    // A field-key (raw-key family 0x34) table has no numeric key space.
    let mut field = 0u64;
    ok(
        gn_table_open(bm, -1, 0x34, 0, std::ptr::null(), 0, &mut field),
        "field-key open",
    );
    assert_eq!(
        gn_table_clear_keys(field),
        GN_E_ILLEGAL_ARG,
        "field-key clear: {}",
        last_error()
    );
    ok(gn_table_close(field), "close field-key table");

    assert_eq!(
        gn_table_clear_keys(0xDEAD_BEEF),
        GN_E_BAD_HANDLE,
        "bogus handle: {}",
        last_error()
    );
    assert_eq!(gn_table_clear_keys(0), GN_E_BAD_HANDLE, "zero handle");

    let data = open_data(bm);
    ok(gn_table_close(data), "close data");
    assert_eq!(
        gn_table_clear_keys(data),
        GN_E_CLOSED,
        "closed handle: {}",
        last_error()
    );

    ok(gn_bmgr_close(bm), "close bmgr");
}

#[test]
fn max_key_wraps_to_min_and_clear_still_resets() {
    let bm = open_bmgr();
    let (master, master_root) = open_master(bm, i64::MAX);
    let data = open_data(bm);
    bind(data, master_root);

    // Java's `maximum + 1` wraps at Long.MAX_VALUE (Table.java:911); the
    // kernel's peek does the same instead of saturating.
    assert_eq!(key_state(data), (i64::MAX, i64::MIN));
    assert_eq!(alloc_key(data), i64::MIN);

    clear_keys(data);
    assert_eq!(key_state(data), (i64::MIN, 0));
    assert_eq!(alloc_key(data), 0);
    assert_eq!(master_col7(master), i64::MIN);

    close_all(data, Some(master), bm);
}

#[test]
fn undo_and_redo_restore_the_mark_from_column_7() {
    let bm = open_bmgr();
    let (master, master_root) = open_master(bm, 42);
    let data = open_data(bm);
    bind(data, master_root);

    begin(bm);
    put(data, 43, b"aaaa");
    commit(bm);
    begin(bm);
    put(data, 44, b"bbbb");
    commit(bm);
    assert_eq!(key_state(data), (44, 45));

    let mut moved = 0u8;
    ok(gn_bmgr_undo(bm, 1, &mut moved), "undo");
    assert_eq!(moved, 1);
    assert_eq!(key_state(data), (43, 44), "undo re-reads column 7");
    assert_eq!(alloc_key(data), 44);

    ok(gn_bmgr_redo(bm, &mut moved), "redo");
    assert_eq!(moved, 1);
    assert_eq!(key_state(data), (44, 45), "redo restores the raised mark");
    assert_eq!(master_col7(master), 44);

    close_all(data, Some(master), bm);
}

#[test]
fn aborted_clear_rolls_the_mark_back() {
    let bm = open_bmgr();
    let (master, master_root) = open_master(bm, 42);
    let data = open_data(bm);
    bind(data, master_root);

    begin(bm);
    put(data, 43, b"aaaa");
    commit(bm);

    // The clear writes column 7 through the same journal as any put, so an
    // abort restores both the record and the mark Java reloads from it.
    begin(bm);
    clear_keys(data);
    assert_eq!(key_state(data), (i64::MIN, 0));
    let mut undone = 0u8;
    ok(gn_txn_abort(bm, &mut undone), "txn abort");
    assert_eq!(undone, 1);
    assert_eq!(key_state(data), (43, 44), "abort rolls the clear back");
    assert_eq!(master_col7(master), 43);
    assert_eq!(alloc_key(data), 44);

    close_all(data, Some(master), bm);
}
