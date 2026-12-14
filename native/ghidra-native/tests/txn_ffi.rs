//! G2 (A04): the engine-owned transaction boundary over the C ABI.
//!
//! The page-level checkpoint/undo plane already exists (`Bm::checkpoint`,
//! `Bm::undo`); these tests pin the boundary built on it — nesting depth,
//! commit/abort at the outermost level only, and the `isChanged`/`canUndo`
//! state Java's `DBHandle` reports at the same points.

use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_at_checkpoint, gn_bmgr_close, gn_bmgr_get_mod_count, gn_bmgr_get_undo_count,
    gn_bmgr_open, gn_txn_abort, gn_txn_begin, gn_txn_can_undo, gn_txn_commit, gn_txn_depth,
    gn_txn_is_active, gn_txn_is_changed,
};
use ghidra_native::db::ffi_table::{
    gn_table_close, gn_table_generation, gn_table_get, gn_table_iter_close,
    gn_table_iter_generation, gn_table_iter_is_stale, gn_table_iter_next_page, gn_table_iter_open,
    gn_table_open, gn_table_put, gn_table_raw_iter_open,
};

const GN_OK: i32 = 0;
/// `GN_E_ILLEGAL_STATE` (`lib.rs`).
const GN_E_ILLEGAL_STATE: i32 = -7;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn open_bmgr() -> u64 {
    let mut handle = 0u64;
    let rc = gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut handle);
    assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
    handle
}

fn open_table(bm: u64) -> u64 {
    let mut table = 0u64;
    let rc = gn_table_open(bm, -1, 3, 0, [2u8].as_ptr(), 1, &mut table);
    assert_eq!(rc, GN_OK, "table open failed: {}", last_error());
    table
}

fn put(table: u64, key: i64, body: &[u8]) -> i32 {
    let mut root = 0i32;
    let mut inserted = 0u8;
    gn_table_put(
        table,
        key,
        body.as_ptr(),
        body.len() as i32,
        &mut root,
        &mut inserted,
    )
}

fn get(table: u64, key: i64) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    let mut len = 0i32;
    let mut found = 0u8;
    let rc = gn_table_get(
        table,
        key,
        buf.as_mut_ptr(),
        buf.len() as i32,
        &mut len,
        &mut found,
    );
    assert_eq!(rc, GN_OK, "get failed: {}", last_error());
    if found == 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(buf)
}

fn begin(bm: u64) -> i64 {
    let mut depth = 0i64;
    assert_eq!(
        gn_txn_begin(bm, &mut depth),
        GN_OK,
        "begin failed: {}",
        last_error()
    );
    depth
}

fn commit(bm: u64) -> u8 {
    let mut committed = 0u8;
    assert_eq!(
        gn_txn_commit(bm, &mut committed),
        GN_OK,
        "commit failed: {}",
        last_error()
    );
    committed
}

fn abort(bm: u64) -> u8 {
    let mut undone = 0u8;
    assert_eq!(
        gn_txn_abort(bm, &mut undone),
        GN_OK,
        "abort failed: {}",
        last_error()
    );
    undone
}

fn depth(bm: u64) -> i64 {
    let mut depth = 0i64;
    assert_eq!(gn_txn_depth(bm, &mut depth), GN_OK);
    depth
}

fn active(bm: u64) -> bool {
    let mut active = 0u8;
    assert_eq!(gn_txn_is_active(bm, &mut active), GN_OK);
    active != 0
}

fn changed(bm: u64) -> bool {
    let mut changed = 0u8;
    assert_eq!(gn_txn_is_changed(bm, &mut changed), GN_OK);
    changed != 0
}

fn can_undo(bm: u64) -> bool {
    let mut value = 0u8;
    assert_eq!(gn_txn_can_undo(bm, &mut value), GN_OK);
    value != 0
}

fn at_checkpoint(bm: u64) -> bool {
    let mut value = 0u8;
    assert_eq!(gn_bmgr_at_checkpoint(bm, &mut value), GN_OK);
    value != 0
}

fn undo_count(bm: u64) -> i32 {
    let mut value = 0i32;
    assert_eq!(gn_bmgr_get_undo_count(bm, &mut value), GN_OK);
    value
}

fn mod_count(bm: u64) -> i64 {
    let mut value = 0i64;
    assert_eq!(gn_bmgr_get_mod_count(bm, &mut value), GN_OK);
    value
}

/// G2-R1: begin inside begin only raises the depth; no checkpoint, no undo.
#[test]
fn begin_nests_without_touching_the_checkpoint_plane() {
    let bm = open_bmgr();
    assert_eq!(begin(bm), 1);
    assert_eq!(begin(bm), 2);
    assert_eq!(depth(bm), 2);
    assert!(active(bm));
    assert!(at_checkpoint(bm), "begin must not open a checkpoint");
    assert_eq!(undo_count(bm), 0);
    gn_bmgr_close(bm);
}

/// G2-R2: an inner commit only lowers the depth — the write stays pending.
#[test]
fn inner_commit_only_lowers_the_depth() {
    let bm = open_bmgr();
    let table = open_table(bm);
    begin(bm);
    begin(bm);
    assert_eq!(put(table, 1, b"aaa\0"), GN_OK);
    assert!(!at_checkpoint(bm), "the write opened a checkpoint");

    assert_eq!(commit(bm), 0, "an inner commit must not commit");
    assert_eq!(depth(bm), 1);
    assert!(!at_checkpoint(bm), "the inner commit closed the checkpoint");
    // The write itself opened one undo step (`start_checkpoint` on the first
    // dirty release), and the inner commit must not close it.
    assert_eq!(undo_count(bm), 1);
    gn_table_close(table);
    gn_bmgr_close(bm);
}

/// G2-R3: the outermost commit closes the checkpoint and caches the state.
#[test]
fn outer_commit_closes_the_checkpoint_and_clears_is_changed() {
    let bm = open_bmgr();
    let table = open_table(bm);
    assert!(!changed(bm), "a fresh manager reports no change");
    begin(bm);
    assert_eq!(put(table, 1, b"aaa\0"), GN_OK);
    assert!(changed(bm), "a write inside the transaction is a change");
    let writes = mod_count(bm);
    assert_eq!(commit(bm), 1);
    assert_eq!(depth(bm), 0);
    assert!(!active(bm));
    assert!(at_checkpoint(bm));
    // Java `DBHandle.isChanged` answers from the cached state once the
    // transaction closed, and the cached state is the manager's `isChanged`:
    // a committed write is still unsaved (`DBHandle.java:566-569`,
    // `JavaBufferMgr.isChanged` = `currentCheckpoint != 0 || ...`).
    assert!(changed(bm), "the commit left unsaved changes");
    assert!(can_undo(bm), "the commit left one undo step");
    assert_eq!(undo_count(bm), 1);
    assert!(
        mod_count(bm) >= writes,
        "commit must not lower the write count"
    );
    gn_table_close(table);
    gn_bmgr_close(bm);
}

/// G2-R4: an empty transaction commits nothing and a commit with no open
/// transaction is `GN_E_ILLEGAL_STATE` (`DBHandle.java:417-424`).
#[test]
fn empty_transaction_and_missing_transaction() {
    let bm = open_bmgr();
    begin(bm);
    assert_eq!(commit(bm), 0, "nothing was written, so nothing committed");
    assert_eq!(undo_count(bm), 0);

    let mut committed = 0u8;
    assert_eq!(
        gn_txn_commit(bm, &mut committed),
        GN_E_ILLEGAL_STATE,
        "commit with no open transaction must be refused"
    );
    let mut undone = 0u8;
    assert_eq!(
        gn_txn_abort(bm, &mut undone),
        GN_E_ILLEGAL_STATE,
        "abort with no open transaction must be refused"
    );
    assert_eq!(depth(bm), 0);
    gn_bmgr_close(bm);
}

/// G2-R5: aborting at depth 0 undoes the pages; nested aborts undo once.
#[test]
fn outer_abort_restores_the_bytes_and_clears_the_redo_stack() {
    let bm = open_bmgr();
    let table = open_table(bm);
    begin(bm);
    assert_eq!(put(table, 1, b"orig"), GN_OK);
    assert_eq!(commit(bm), 1);
    let baseline = mod_count(bm);

    begin(bm);
    begin(bm);
    assert_eq!(put(table, 1, b"chan"), GN_OK);
    assert_eq!(abort(bm), 0, "an inner abort must not undo");
    assert_eq!(depth(bm), 1);
    assert_eq!(get(table, 1).as_deref(), Some(b"chan".as_slice()));

    assert_eq!(abort(bm), 1, "the outermost abort must undo");
    assert_eq!(depth(bm), 0);
    assert!(!active(bm));
    assert_eq!(get(table, 1).as_deref(), Some(b"orig".as_slice()));
    // The first commit's checkpoint is still unsaved, so Java reports the
    // database as changed after the abort; what the abort proves is that the
    // pending checkpoint closed and the write count did not move.
    assert!(changed(bm), "the earlier commit is still unsaved");
    assert!(at_checkpoint(bm));
    // Every write bumps the count on entry (DA114: a write that is later undone
    // still counted as "may have moved"), and the undo itself moves pages.
    assert!(
        mod_count(bm) > baseline,
        "the aborted write counted at entry"
    );

    let mut has_redo = 0u8;
    assert_eq!(
        ghidra_native::db::ffi_bmgr::gn_bmgr_has_redo(bm, &mut has_redo),
        GN_OK
    );
    assert_eq!(has_redo, 0, "undo(false) clears the redo stack");
    gn_table_close(table);
    gn_bmgr_close(bm);
}

/// G2-R6: `canUndo` is false inside a transaction and true after a commit;
/// `hasUncommittedChanges` is `!atCheckpoint`.
#[test]
fn can_undo_and_uncommitted_state_across_the_boundary() {
    let bm = open_bmgr();
    let table = open_table(bm);
    assert!(!can_undo(bm));
    begin(bm);
    assert_eq!(put(table, 1, b"aaa\0"), GN_OK);
    assert!(!at_checkpoint(bm), "hasUncommittedChanges");
    assert!(
        !can_undo(bm),
        "canUndo is false while a transaction is open"
    );
    assert_eq!(commit(bm), 1);
    assert!(at_checkpoint(bm));
    assert!(can_undo(bm));

    let mut undone = 0u8;
    assert_eq!(
        ghidra_native::db::ffi_bmgr::gn_bmgr_undo(bm, 0, &mut undone),
        GN_OK
    );
    assert_eq!(undone, 1);
    assert!(!can_undo(bm), "undo consumed the only checkpoint");
    assert!(!changed(bm), "undo returns to the clean baseline");
    assert_eq!(get(table, 1), None);
    gn_table_close(table);
    gn_bmgr_close(bm);
}

#[test]
fn cursor_generations_report_staleness_without_failing() {
    let bm = open_bmgr();
    let table = open_table(bm);
    assert_eq!(put(table, 1, b"aaaa"), GN_OK);

    let mut table_gen = 0i64;
    assert_eq!(gn_table_generation(table, &mut table_gen), GN_OK);

    // A record cursor anchors on the generation it opened at.
    let mut page = vec![0u8; 4096];
    let mut cursor = 0u64;
    let mut bytes = 0i32;
    let mut count = 0i32;
    let mut more = 0u8;
    assert_eq!(
        gn_table_iter_open(
            table,
            i64::MIN,
            i64::MAX,
            i64::MIN,
            1,
            0,
            page.as_mut_ptr(),
            page.len() as i32,
            &mut bytes,
            &mut count,
            &mut more,
            &mut cursor,
        ),
        GN_OK,
        "record cursor open failed: {}",
        last_error()
    );
    let mut cursor_gen = 0i64;
    assert_eq!(gn_table_iter_generation(cursor, &mut cursor_gen), GN_OK);
    assert_eq!(cursor_gen, table_gen);
    let mut stale = 1u8;
    assert_eq!(gn_table_iter_is_stale(cursor, &mut stale), GN_OK);
    assert_eq!(stale, 0);

    // A write moves the table generation; the cursor reports it and keeps
    // stepping (Java re-anchors, it never throws).
    assert_eq!(put(table, 2, b"bbbb"), GN_OK);
    let mut moved = 0i64;
    assert_eq!(gn_table_generation(table, &mut moved), GN_OK);
    assert!(moved > table_gen);
    assert_eq!(gn_table_iter_is_stale(cursor, &mut stale), GN_OK);
    assert_eq!(stale, 1);
    let (mut after_bytes, mut after_count, mut after_more) = (0i32, 0i32, 0u8);
    assert_eq!(
        gn_table_iter_next_page(
            cursor,
            0,
            page.as_mut_ptr(),
            page.len() as i32,
            &mut after_bytes,
            &mut after_count,
            &mut after_more,
        ),
        GN_OK,
        "a stale cursor must still step: {}",
        last_error()
    );

    // The raw-key iterator reports the same counter for the same table.
    let mut raw = 0u64;
    assert_eq!(gn_table_raw_iter_open(table, &mut raw), GN_OK);
    assert_eq!(gn_table_iter_generation(raw, &mut cursor_gen), GN_OK);
    assert_eq!(cursor_gen, moved);
    assert_eq!(gn_table_iter_is_stale(raw, &mut stale), GN_OK);
    assert_eq!(stale, 0);
    assert_eq!(put(table, 3, b"cccc"), GN_OK);
    assert_eq!(gn_table_iter_is_stale(raw, &mut stale), GN_OK);
    assert_eq!(stale, 1);
    // A raw iterator does not re-anchor itself: its page state belongs to the
    // leaf layout it opened on, so the caller re-opens it instead (Java's
    // `FieldIterator` is reset the same way). What the ABI guarantees is the
    // report, not that a stale raw iterator can keep decoding.

    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    assert_eq!(gn_table_iter_close(raw), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

// ---------------------------------------------------------------------------
// G2-R7 / G2-R8: the shell-side orchestration the CONTRACT left open.
// ---------------------------------------------------------------------------

/// G2-R7: undo moves the page plane, so every session view anchored on it is
/// stale and the table generation moves with it. The session shares the table's
/// engine cell, so `reset_tables_on_bmgr` bumps the same `view_epoch` the view
/// tokens were stamped with - the shell does not have to remember to invalidate
/// (but `gn_session_invalidate_views` does it explicitly too).
#[test]
fn session_views_go_stale_when_undo_moves_the_plane() {
    let bm = open_bmgr();
    let table = open_table(bm);
    assert_eq!(put(table, 1, b"aaaa"), GN_OK);
    assert_eq!(put(table, 2, b"bbbb"), GN_OK);
    assert_eq!(begin(bm), 1);
    assert_eq!(commit(bm), 1);

    let mut generation = 0i64;
    assert_eq!(gn_table_generation(table, &mut generation), GN_OK);

    let mut session = 0u64;
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_open(table, &mut session),
        GN_OK,
        "session open: {}",
        last_error()
    );
    let mut view = 0u64;
    let (mut offset, mut length, mut key, mut found) = (0u64, 0u64, 0i64, 0u8);
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_lookup_view(
            session,
            1,
            1,
            1,
            &mut view,
            &mut offset,
            &mut length,
            &mut key,
            &mut found,
        ),
        GN_OK,
        "lookup view: {}",
        last_error()
    );
    assert_eq!((found, key), (1, 1));
    let mut address = 0u64;
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_view(
            session,
            view,
            &mut address,
            &mut length,
            &mut key,
        ),
        GN_OK,
        "view must resolve before the plane moves: {}",
        last_error()
    );
    assert_ne!(address, 0);

    // Undo returns to the checkpoint the commit closed; the rows are gone and
    // the generation the view was stamped with no longer matches.
    let mut undone = 0u8;
    assert_eq!(
        ghidra_native::db::ffi_bmgr::gn_bmgr_undo(bm, 0, &mut undone),
        GN_OK,
        "undo: {}",
        last_error()
    );
    assert_eq!(undone, 1);
    assert_eq!(get(table, 1), None);
    let mut moved = 0i64;
    assert_eq!(gn_table_generation(table, &mut moved), GN_OK);
    assert!(moved > generation, "undo must move the generation");
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_view(
            session,
            view,
            &mut address,
            &mut length,
            &mut key,
        ),
        GN_E_ILLEGAL_STATE,
        "the view must be stale after undo"
    );

    // A fresh write moves the plane again; the explicit hook invalidates what
    // the automatic path already did, and both leave the token unusable.
    assert_eq!(put(table, 1, b"cccc"), GN_OK);
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_lookup_view(
            session,
            1,
            1,
            1,
            &mut view,
            &mut offset,
            &mut length,
            &mut key,
            &mut found,
        ),
        GN_OK
    );
    assert_eq!(found, 1);
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_invalidate_views(session),
        GN_OK
    );
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_view(
            session,
            view,
            &mut address,
            &mut length,
            &mut key,
        ),
        GN_E_ILLEGAL_STATE,
        "invalidate_views must drop every outstanding token"
    );
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_close(session),
        GN_OK
    );
    gn_table_close(table);
    gn_bmgr_close(bm);
}

/// G2-R8: a saved database reopens in a fresh manager with no transaction open
/// and no undo history, and the boundary still works on the reopened handle.
#[test]
fn save_close_and_reopen_keeps_the_transaction_boundary() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let source =
        std::env::temp_dir().join(format!("gn_txn_reopen_{}_{nanos}.gbf", std::process::id()));
    let saved = source.with_extension("saved.gbf");
    ghidra_native::db::bfile::BufferFile::create(&source, 1024)
        .unwrap()
        .close()
        .unwrap();

    let open_at = |path: &PathBuf| -> u64 {
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bm = 0u64;
        assert_eq!(
            gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bm),
            GN_OK,
            "bmgr open: {}",
            last_error()
        );
        bm
    };

    let bm = open_at(&source);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 3, 0, [2u8].as_ptr(), 1, &mut table),
        GN_OK
    );
    let mut root = -1i32;
    assert_eq!(begin(bm), 1);
    for key in 0..64i64 {
        let mut inserted = 0u8;
        assert_eq!(
            gn_table_put(table, key, b"abcd".as_ptr(), 4, &mut root, &mut inserted),
            GN_OK
        );
        assert_eq!(inserted, 1);
    }
    assert_eq!(commit(bm), 1);
    assert_eq!(gn_table_close(table), GN_OK);

    let saved_c = CString::new(saved.to_string_lossy().into_owned()).unwrap();
    assert_eq!(
        ghidra_native::db::ffi_bmgr::gn_bmgr_save(bm, saved_c.as_ptr(), std::ptr::null()),
        GN_OK,
        "save: {}",
        last_error()
    );
    assert_eq!(gn_bmgr_close(bm), GN_OK);

    // Reopen the saved file in a fresh manager: the undo history is gone, so
    // the boundary starts clean and the rows come from the file alone.
    let reopened = open_at(&saved);
    let mut table2 = 0u64;
    assert_eq!(
        gn_table_open(reopened, root, 3, 0, [2u8].as_ptr(), 1, &mut table2),
        GN_OK,
        "reopen table: {}",
        last_error()
    );
    assert_eq!(depth(reopened), 0);
    assert!(!active(reopened));
    assert!(!can_undo(reopened));
    assert!(at_checkpoint(reopened));
    assert!(!changed(reopened), "a freshly opened database is clean");
    assert_eq!(get(table2, 7).as_deref(), Some(b"abcd".as_slice()));

    // The boundary still works on the reopened handle.
    assert_eq!(begin(reopened), 1);
    assert_eq!(put(table2, 1000, b"new!"), GN_OK);
    assert_eq!(commit(reopened), 1);
    assert!(can_undo(reopened));
    assert_eq!(get(table2, 1000).as_deref(), Some(b"new!".as_slice()));
    let mut undone = 0u8;
    assert_eq!(
        ghidra_native::db::ffi_bmgr::gn_bmgr_undo(reopened, 0, &mut undone),
        GN_OK
    );
    assert_eq!(undone, 1);
    assert_eq!(get(table2, 1000), None, "undo removed the new row");
    assert_eq!(get(table2, 7).as_deref(), Some(b"abcd".as_slice()));

    gn_table_close(table2);
    gn_bmgr_close(reopened);
    let _ = std::fs::remove_file(&source);
    let _ = std::fs::remove_file(&saved);
}
