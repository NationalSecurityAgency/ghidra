//! G3 (A11): a key handed out inside an aborted transaction is available again.
//!
//! The engine owns the high-water mark (G1) and the undo plane (G2). G3 pins the
//! join: after `gn_txn_abort` (or a direct undo) the mark the table reports must
//! be the one the master record carries again, not the raised value the aborted
//! write left in memory. Java reloads column 7 whenever the master record
//! changes (`db/Table.java:292-308`), so the same sequence there hands the key
//! out a second time.

use std::ffi::CStr;

use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_close, gn_bmgr_get_undo_count, gn_bmgr_open, gn_txn_abort, gn_txn_begin, gn_txn_commit,
};
use ghidra_native::db::ffi_table::{
    gn_table_alloc_key, gn_table_bind_master, gn_table_close, gn_table_key_state, gn_table_open,
    gn_table_put, GnKeyState,
};

const GN_OK: i32 = 0;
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
    body.push(2);
    body.extend_from_slice(&5i32.to_be_bytes());
    body.extend_from_slice(b"Value");
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.extend_from_slice(&max_key.to_be_bytes());
    body.extend_from_slice(&0i32.to_be_bytes());
    body
}

fn key_state(table: u64) -> (i64, i64) {
    let mut state = GnKeyState::default();
    assert_eq!(
        gn_table_key_state(table, &mut state),
        GN_OK,
        "key_state failed: {}",
        last_error()
    );
    (state.max_key, state.next_key)
}

fn put(table: u64, key: i64, body: &[u8]) {
    let mut root = 0i32;
    let mut inserted = 0u8;
    assert_eq!(
        gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted
        ),
        GN_OK,
        "put {key}: {}",
        last_error()
    );
}

#[test]
fn aborted_transaction_hands_the_same_key_out_again() {
    let mut bm = 0u64;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK,
        "bmgr open: {}",
        last_error()
    );

    let mut master = 0u64;
    assert_eq!(
        gn_table_open(
            bm,
            -1,
            3,
            0,
            MASTER_FIELDS.as_ptr(),
            MASTER_FIELDS.len() as i32,
            &mut master,
        ),
        GN_OK,
        "master open: {}",
        last_error()
    );
    let mut master_root = -1i32;
    let mut inserted = 0u8;
    let body = master_body(42);
    assert_eq!(
        gn_table_put(
            master,
            TABLE_NUM,
            body.as_ptr(),
            body.len() as i32,
            &mut master_root,
            &mut inserted,
        ),
        GN_OK,
        "seed master record: {}",
        last_error()
    );
    assert!(master_root >= 0);

    let mut data = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 3, 0, [2u8].as_ptr(), 1, &mut data),
        GN_OK,
        "data open: {}",
        last_error()
    );
    assert_eq!(
        gn_table_bind_master(data, master_root, TABLE_NUM),
        GN_OK,
        "bind: {}",
        last_error()
    );
    assert_eq!(key_state(data), (42, 43));

    // A committed transaction raises the mark and persists it. (Committing
    // matters: `undo` returns to the previous checkpoint, so a write that was
    // never committed is undone together with everything before it.)
    assert_eq!(gn_txn_begin(bm, &mut 0i64), GN_OK);
    put(data, 43, b"aaaa");
    assert_eq!(key_state(data), (43, 44));
    let mut committed = 0u8;
    assert_eq!(
        gn_txn_commit(bm, &mut committed),
        GN_OK,
        "commit: {}",
        last_error()
    );
    assert_eq!(committed, 1);

    // A key handed out inside an aborted transaction comes back: the abort
    // restores the master record's column 7 and the engine re-reads it.
    assert_eq!(gn_txn_begin(bm, &mut 0i64), GN_OK);
    put(data, 44, b"bbbb");
    assert_eq!(key_state(data), (44, 45));
    let mut undone = 0u8;
    assert_eq!(
        gn_txn_abort(bm, &mut undone),
        GN_OK,
        "abort: {}",
        last_error()
    );
    assert_eq!(undone, 1);
    assert_eq!(key_state(data), (43, 44), "abort must roll the mark back");
    let mut next = 0i64;
    assert_eq!(
        gn_table_alloc_key(data, &mut next),
        GN_OK,
        "alloc: {}",
        last_error()
    );
    assert_eq!(
        next, 44,
        "the aborted transaction's key is handed out again"
    );

    // Reusing it in a committed transaction raises the mark once, not twice.
    assert_eq!(gn_txn_begin(bm, &mut 0i64), GN_OK);
    put(data, 44, b"cccc");
    let mut committed = 0u8;
    assert_eq!(
        gn_txn_commit(bm, &mut committed),
        GN_OK,
        "commit: {}",
        last_error()
    );
    assert_eq!(committed, 1);
    assert_eq!(key_state(data), (44, 45));

    let mut undos = 0i32;
    assert_eq!(gn_bmgr_get_undo_count(bm, &mut undos), GN_OK);
    assert_eq!(gn_table_close(data), GN_OK);
    assert_eq!(gn_table_close(master), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}
