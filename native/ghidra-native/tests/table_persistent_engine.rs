#![cfg(not(feature = "test-table-engine"))]

//! Default-feature production-engine smoke tests through the frozen C ABI.
//!
//! The library dependency is built without `cfg(test)`, unlike unit tests in
//! `ffi_table.rs`, so this exercises the default persistent engine.

use ghidra_native::db::ffi_bfile::GnMonitor;
use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_checkpoint, gn_bmgr_close, gn_bmgr_dispose, gn_bmgr_get_lock_count, gn_bmgr_open,
    gn_bmgr_set_pin_limit, gn_bmgr_unpin_all,
};
use ghidra_native::db::ffi_table::{
    gn_session_close, gn_session_lookup_view, gn_session_open, gn_session_view,
    gn_session_view_release, gn_table_close, gn_table_delete, gn_table_dispose, gn_table_get,
    gn_table_is_consistent, gn_table_open, gn_table_put,
};
use ghidra_native::gn_last_error;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const GN_OK: i32 = 0;
const GN_E_INTERNAL: i32 = -101;
const GN_E_BAD_HANDLE: i32 = -100;
const GN_E_CLOSED: i32 = -3;
const GN_E_CANCELLED: i32 = -6;
const LONG_TYPE: u8 = 3;

struct Fixture {
    path: PathBuf,
    bmgr: u64,
}

impl Fixture {
    fn open() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gn_persistent_engine_{}_{nanos}.gbf",
            std::process::id()
        ));
        // `gn_bmgr_open` attaches to an existing buffer file, unlike saveAs.
        ghidra_native::db::bfile::BufferFile::create(&path, 1024)
            .expect("create temporary .gbf")
            .close()
            .expect("close temporary .gbf");
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bmgr = 0;
        let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bmgr);
        assert_eq!(rc, GN_OK, "bmgr open: {}", last_error());
        assert_ne!(bmgr, 0);
        Self { path, bmgr }
    }

    fn open_table(&self, root: i32) -> u64 {
        // LONG key, STRING field (variable length).
        self.open_table_fields(root, &[4u8])
    }

    fn open_table_fields(&self, root: i32, fields: &[u8]) -> u64 {
        let mut table = 0;
        let rc = gn_table_open(
            self.bmgr,
            root,
            LONG_TYPE,
            7,
            fields.as_ptr(),
            fields.len() as i32,
            &mut table,
        );
        assert_eq!(rc, GN_OK, "table open: {}", last_error());
        assert_ne!(table, 0);
        table
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        gn_bmgr_dispose(self.bmgr);
        let _ = std::fs::remove_file(&self.path);
    }
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

#[test]
#[test]
fn default_build_opens_real_empty_table_and_rejects_disposed_bmgr() {
    let fixture = Fixture::open();
    let table = fixture.open_table(-1);

    let mut len = -1;
    let mut found = 9;
    assert_eq!(
        gn_table_get(table, 42, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_OK,
        "empty-table get: {}",
        last_error()
    );
    assert_eq!((len, found), (0, 0));

    // A closed manager is not a licence to keep using its tables.
    assert_eq!(gn_bmgr_close(fixture.bmgr), GN_OK);
    assert_eq!(
        gn_table_get(table, 42, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_E_CLOSED,
        "a table on a closed manager must report CLOSED"
    );

    // Teardown is unconditional: closing a table whose manager is already
    // closed (or disposed, below) succeeds. Anything else would force every
    // caller to track the manager's lifetime just to leave a `finally` block.
    assert_eq!(gn_table_close(table), GN_OK, "close after the manager closed");

    assert_eq!(gn_bmgr_dispose(fixture.bmgr), GN_OK);

    // The handle still resolves, so the table says CLOSED rather than the
    // BAD_HANDLE a removed handle gets: "not usable" and "no longer exists"
    // have to stay distinguishable (decision log DA80).
    assert_eq!(
        gn_table_get(table, 42, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_E_CLOSED
    );
    let mut root = 0;
    let mut changed = 0;
    assert_eq!(
        gn_table_put(table, 1, b"x".as_ptr(), 1, &mut root, &mut changed),
        GN_E_CLOSED
    );

    // Idempotent teardown, in any order, however often.
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);

    // Once disposed the handle is gone for good.
    assert_eq!(
        gn_table_get(table, 42, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_E_BAD_HANDLE
    );
    assert_eq!(gn_table_close(table), GN_E_BAD_HANDLE);
    assert_eq!(gn_table_dispose(table), GN_OK);
}


#[test]
fn persistent_open_and_mutations_support_variable_table() {
    let fixture = Fixture::open();
    let mut table = 0;
    let fields = [4u8];
    assert_eq!(
        gn_table_open(
            fixture.bmgr,
            0,
            LONG_TYPE,
            7,
            fields.as_ptr(),
            fields.len() as i32,
            &mut table,
        ),
        GN_E_INTERNAL,
        "invalid root open: {}",
        last_error()
    );
    assert_eq!(table, 0);

    let table = fixture.open_table(-1);
    let mut root = -1;
    let mut inserted = 0;
    assert_eq!(
        gn_table_put(table, 1, b"x".as_ptr(), 1, &mut root, &mut inserted),
        GN_OK,
        "persistent put: {}",
        last_error()
    );
    assert_eq!(inserted, 1);
    assert!(root >= 0);

    let mut body = [0u8; 1];
    let mut len = 0;
    let mut found = 0;
    assert_eq!(
        gn_table_get(
            table,
            1,
            body.as_mut_ptr(),
            body.len() as i32,
            &mut len,
            &mut found,
        ),
        GN_OK,
        "persistent get: {}",
        last_error()
    );
    assert_eq!((len, found), (1, 1));
    assert_eq!(body, [b'x']);

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK, "close is idempotent");
    assert_eq!(
        gn_table_get(table, 1, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_E_CLOSED
    );
    assert_eq!(gn_table_dispose(table), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK, "dispose is idempotent");
    assert_eq!(
        gn_table_get(table, 1, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_E_BAD_HANDLE
    );
}

unsafe extern "C" fn always_cancelled(_ctx: *mut std::ffi::c_void) -> i32 {
    1
}

unsafe extern "C" fn cancel_on_sixteenth_check(ctx: *mut std::ffi::c_void) -> i32 {
    // Safety: the caller keeps `checks` alive for the entire FFI call.
    let checks = unsafe { &*ctx.cast::<std::cell::Cell<u32>>() };
    let count = checks.get() + 1;
    checks.set(count);
    i32::from(count == 16)
}

#[test]
fn persistent_consistency_honors_null_pre_cancelled_and_mid_check_monitors() {
    let fixture = Fixture::open();
    let table = fixture.open_table(-1);
    let body = vec![0x5a; 512];
    let mut root = -1;
    for key in 0..128i64 {
        let mut inserted = 9;
        assert_eq!(
            gn_table_put(
                table,
                key,
                body.as_ptr(),
                body.len() as i32,
                &mut root,
                &mut inserted,
            ),
            GN_OK,
            "persistent put {key}: {}",
            last_error()
        );
        assert_eq!(inserted, 1);
    }
    assert!(root >= 0, "128 indirect records must create a real tree");

    let mut consistent = 9;
    assert_eq!(
        gn_table_is_consistent(table, std::ptr::null(), &mut consistent),
        GN_OK,
        "persistent consistency: {}",
        last_error()
    );
    assert_eq!(consistent, 1);

    let monitor = GnMonitor {
        is_cancelled: Some(always_cancelled),
        ctx: std::ptr::null_mut(),
    };
    consistent = 9;
    assert_eq!(
        gn_table_is_consistent(table, &monitor, &mut consistent),
        GN_E_CANCELLED
    );
    assert_eq!(consistent, 9, "pre-cancellation writes no verdict");

    let checks = std::cell::Cell::new(0u32);
    let monitor = GnMonitor {
        is_cancelled: Some(cancel_on_sixteenth_check),
        ctx: std::ptr::addr_of!(checks).cast_mut().cast(),
    };
    consistent = 9;
    assert_eq!(
        gn_table_is_consistent(table, &monitor, &mut consistent),
        GN_E_CANCELLED,
        "mid-check cancellation: {}",
        last_error()
    );
    assert_eq!(checks.get(), 16, "cancellation must occur during traversal");
    assert_eq!(consistent, 9, "mid-check cancellation writes no verdict");

    // Cancellation must release every pin and leave the table usable.
    consistent = 9;
    assert_eq!(
        gn_table_is_consistent(table, std::ptr::null(), &mut consistent),
        GN_OK,
        "consistency after cancellation: {}",
        last_error()
    );
    assert_eq!(consistent, 1);
    assert_eq!(gn_table_dispose(table), GN_OK);
}

/* ==================== L1′ record views (step 2) ==================== */

const GN_E_ILLEGAL_STATE: i32 = -7;

fn put_record(table: u64, key: i64, body: &[u8]) {
    let mut root = -1;
    let mut inserted = 0;
    assert_eq!(
        gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted,
        ),
        GN_OK,
        "put {key}: {}",
        last_error()
    );
}

fn get_record(table: u64, key: i64, cap: usize) -> Option<Vec<u8>> {
    let mut body = vec![0u8; cap];
    let mut len = 0;
    let mut found = 0;
    assert_eq!(
        gn_table_get(
            table,
            key,
            body.as_mut_ptr(),
            cap as i32,
            &mut len,
            &mut found,
        ),
        GN_OK,
        "get {key}: {}",
        last_error()
    );
    if found == 0 {
        return None;
    }
    body.truncate(len as usize);
    Some(body)
}

fn open_session(table: u64) -> u64 {
    let mut session = 0u64;
    assert_eq!(
        gn_session_open(table, &mut session),
        GN_OK,
        "session open: {}",
        last_error()
    );
    assert_ne!(session, 0);
    session
}

/// `(token, offset, length, key)` of the first record at/after (forward) or
/// at/before (reverse) `start`.
fn lookup(
    session: u64,
    start: i64,
    inclusive: bool,
    forward: bool,
) -> Option<(u64, usize, usize, i64)> {
    let mut view = 0u64;
    let mut offset = 0u64;
    let mut length = 0u64;
    let mut key = 0i64;
    let mut found = 0u8;
    assert_eq!(
        gn_session_lookup_view(
            session,
            start,
            u8::from(inclusive),
            u8::from(!forward),
            &mut view,
            &mut offset,
            &mut length,
            &mut key,
            &mut found,
        ),
        GN_OK,
        "lookup {start}: {}",
        last_error()
    );
    (found != 0).then_some((view, offset as usize, length as usize, key))
}

fn read_view(session: u64, token: u64) -> (i64, Vec<u8>) {
    let mut address = 0u64;
    let mut length = 0u64;
    let mut key = 0i64;
    assert_eq!(
        gn_session_view(session, token, &mut address, &mut length, &mut key),
        GN_OK,
        "session view: {}",
        last_error()
    );
    let bytes = unsafe { std::slice::from_raw_parts(address as *const u8, length as usize) };
    (key, bytes.to_vec())
}

#[test]
fn record_view_returns_the_same_bytes_as_get_across_directions() {
    let fixture = Fixture::open();
    let table = fixture.open_table_fields(-1, &[3u8]);
    for key in 0..300i64 {
        put_record(table, key, &key.to_be_bytes());
    }
    let session = open_session(table);

    for (start, inclusive, forward, expected) in [
        (150i64, true, true, Some(150i64)),
        (150, false, true, Some(151)),
        (150, true, false, Some(150)),
        (150, false, false, Some(149)),
        (0, true, true, Some(0)),
        (299, true, true, Some(299)),
        (0, false, false, None),
        (10_000, true, true, None),
    ] {
        let found = lookup(session, start, inclusive, forward);
        assert_eq!(
            found.map(|(_, _, _, key)| key),
            expected,
            "lookup start={start} inclusive={inclusive} forward={forward}"
        );
        if let Some((token, _offset, length, key)) = found {
            let expected_body = get_record(table, key, 64).expect("get");
            let (view_key, view_body) = read_view(session, token);
            assert_eq!(view_key, key);
            assert_eq!(view_body, expected_body, "view body for {key}");
            assert_eq!(length, expected_body.len());
            assert_eq!(gn_session_view_release(session, token), GN_OK);
        }
    }
    assert_eq!(gn_session_close(session), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);
}

#[test]
fn record_view_handles_inline_variable_records() {
    let fixture = Fixture::open();
    let table = fixture.open_table_fields(-1, &[4u8]);
    for key in 0..64i64 {
        let body: Vec<u8> = (0..100).map(|at| (key as u8).wrapping_add(at as u8)).collect();
        put_record(table, key, &body);
    }
    let session = open_session(table);

    for key in [0i64, 1, 31, 63] {
        let (token, _, length, found_key) = lookup(session, key, true, true).expect("view");
        assert_eq!(found_key, key);
        let (view_key, body) = read_view(session, token);
        assert_eq!(view_key, key);
        assert_eq!(length, 100);
        assert_eq!(Some(body), get_record(table, key, 256));
        assert_eq!(gn_session_view_release(session, token), GN_OK);
    }

    assert_eq!(gn_session_close(session), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);
}

#[test]
fn views_are_invalidated_by_session_write_table_write_delete_and_close() {
    let fixture = Fixture::open();
    let table = fixture.open_table_fields(-1, &[3u8]);
    for key in 0..32i64 {
        put_record(table, key, &key.to_be_bytes());
    }
    let session = open_session(table);

    let token = lookup(session, 10, true, true).expect("view").0;
    put_record(table, 10, &999i64.to_be_bytes());
    assert_eq!(
        gn_session_view(session, token, &mut 0, &mut 0, &mut 0),
        GN_E_ILLEGAL_STATE,
        "a write through the table handle invalidates the view"
    );
    assert_eq!(gn_session_view_release(session, token), GN_OK);

    let token = lookup(session, 10, true, true).expect("view").0;
    // The session write path bumps the same epoch.
    let mut root = -1;
    let mut inserted = 0;
    let replacement = 888i64.to_be_bytes();
    assert_eq!(
        ghidra_native::db::ffi_table::gn_session_put(
            session,
            10,
            replacement.as_ptr(),
            replacement.len() as i32,
            &mut root,
            &mut inserted,
        ),
        GN_OK
    );
    assert_eq!(
        gn_session_view(session, token, &mut 0, &mut 0, &mut 0),
        GN_E_ILLEGAL_STATE,
        "a write through the session invalidates the view"
    );

    let token = lookup(session, 10, true, true).expect("view").0;
    let mut deleted = 0;
    assert_eq!(
        gn_table_delete(table, 11, &mut root, &mut deleted),
        GN_OK
    );
    assert_eq!(
        gn_session_view(session, token, &mut 0, &mut 0, &mut 0),
        GN_E_ILLEGAL_STATE,
        "a delete invalidates the view"
    );

    let token = lookup(session, 10, true, true).expect("view").0;
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(
        gn_session_view(session, token, &mut 0, &mut 0, &mut 0),
        GN_E_ILLEGAL_STATE,
        "closing the table invalidates the view"
    );

    assert_eq!(gn_session_close(session), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);
}

#[test]
fn transaction_pins_reach_zero_at_checkpoint_and_on_write() {
    let fixture = Fixture::open();
    let table = fixture.open_table(-1);
    for key in 0..200i64 {
        put_record(table, key, &[0x33; 32]);
    }
    assert_eq!(gn_bmgr_set_pin_limit(fixture.bmgr, 64), GN_OK);

    let mut locks = 0i32;
    let mut pinned = 0i32;
    let mut epoch = 0u64;
    for key in 0..50i64 {
        assert!(get_record(table, key, 256).is_some());
    }
    assert_eq!(gn_bmgr_get_lock_count(fixture.bmgr, &mut locks), GN_OK);
    assert!(locks > 0, "a read should pin the pages it touched");
    assert_eq!(
        ghidra_native::db::ffi_bmgr::gn_bmgr_get_pin_stats(
            fixture.bmgr,
            &mut pinned,
            &mut epoch
        ),
        GN_OK
    );
    assert!(pinned > 0);

    // Checkpoint is a transaction boundary: it flushes pins, then succeeds.
    let mut ok = 0u8;
    assert_eq!(
        gn_bmgr_checkpoint(fixture.bmgr, &mut ok),
        GN_OK,
        "checkpoint: {}",
        last_error()
    );
    assert_eq!(gn_bmgr_get_lock_count(fixture.bmgr, &mut locks), GN_OK);
    assert_eq!(locks, 0, "checkpoint must leave no locked buffer");

    // Reads pin again; a write releases the pins before taking a plane.
    for key in 0..20i64 {
        let _ = get_record(table, key, 256);
    }
    assert_eq!(gn_bmgr_get_lock_count(fixture.bmgr, &mut locks), GN_OK);
    assert!(locks > 0);
    put_record(table, 1000, &[0x44; 32]);
    assert_eq!(gn_bmgr_get_lock_count(fixture.bmgr, &mut locks), GN_OK);
    assert_eq!(locks, 0, "a write flushes transaction pins first");

    // Explicit DBHandle-style flush is idempotent and reaches zero.
    for key in 0..20i64 {
        let _ = get_record(table, key, 256);
    }
    assert_eq!(gn_bmgr_unpin_all(fixture.bmgr), GN_OK);
    assert_eq!(gn_bmgr_get_lock_count(fixture.bmgr, &mut locks), GN_OK);
    assert_eq!(locks, 0);
    assert_eq!(gn_bmgr_set_pin_limit(fixture.bmgr, 0), GN_OK);

    assert_eq!(gn_table_dispose(table), GN_OK);
}

#[test]
fn indirect_variable_records_are_not_representable_as_views() {
    let fixture = Fixture::open();
    let table = fixture.open_table_fields(-1, &[4u8]);
    // The fixture page is 1 KiB; a 512-byte body becomes an indirect record.
    put_record(table, 1, &vec![0x5a; 512]);
    let session = open_session(table);

    let mut view = 0u64;
    let mut offset = 0u64;
    let mut length = 0u64;
    let mut key = 0i64;
    let mut found = 0u8;
    assert_eq!(
        gn_session_lookup_view(
            session,
            1,
            u8::from(true),
            0,
            &mut view,
            &mut offset,
            &mut length,
            &mut key,
            &mut found,
        ),
        GN_E_ILLEGAL_STATE,
        "indirect bodies live in a ChainedBuffer, not the page image"
    );
    assert_eq!(found, 0);

    assert_eq!(gn_session_close(session), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);
}
