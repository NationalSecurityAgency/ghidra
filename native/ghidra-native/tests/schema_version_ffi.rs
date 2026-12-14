//! G5 (A09, DA175): the schema version stored in the master record's column 1
//! is exposed read-only by `gn_table_schema_version`.
//!
//! Java stores the table's schema version in master-record column 1
//! (`db/TableRecord.java:29`, `VERSION_COLUMN=1`), reads it back with
//! `parseSchema` (`:172-178`) and fails fast in the adapter constructor when it
//! differs (`data/CompositeDBAdapterV1.java:58-68`). DA175 moved that judgement
//! out of the kernel: binding never compares the stored version with the
//! version passed to `gn_table_open`, never rewrites the record, and only
//! reports the stored value. The adapter/shell decides about an upgrade
//! (`OpenMode.UPGRADE`) and may report `GN_E_SCHEMA_VERSION` itself.

use std::ffi::CStr;

use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open};
use ghidra_native::db::ffi_table::{
    gn_table_bind_master, gn_table_close, gn_table_key_state, gn_table_open,
    gn_table_schema_version, GnKeyState,
};

const GN_OK: i32 = 0;
const GN_E_ILLEGAL_ARG: i32 = -4;
const GN_E_ILLEGAL_STATE: i32 = -7;
/// The master table's own nine-column schema (`db/TableRecord.java:39-49`).
const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];
const TABLE_NUM: i64 = 1;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

/// A v1 master record body with `version` in column 1 (`db/TableRecord.java:39-49`).
fn master_body(version: i32, max_key: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&4i32.to_be_bytes());
    body.extend_from_slice(b"Data");
    body.extend_from_slice(&version.to_be_bytes());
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

fn open_table(bm: u64, schema_version: i32) -> u64 {
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 3, schema_version, [2u8].as_ptr(), 1, &mut table),
        GN_OK,
        "open table: {}",
        last_error()
    );
    table
}

#[test]
fn bind_reports_the_stored_schema_version_without_judging() {
    let mut bm = 0u64;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK,
        "bmgr open: {}",
        last_error()
    );

    // Seed the master record with schema version 2 and the mark at 42.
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
    let body = master_body(2, 42);
    let mut master_root = -1i32;
    let mut inserted = 0u8;
    assert_eq!(
        ghidra_native::db::ffi_table::gn_table_put(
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

    // Opened with the stored version: binding succeeds, the stored version is
    // reported and the mark loads.
    let data = open_table(bm, 2);
    assert_eq!(
        gn_table_bind_master(data, master_root, TABLE_NUM),
        GN_OK,
        "bind at the stored version: {}",
        last_error()
    );
    let mut version = 0i32;
    assert_eq!(gn_table_schema_version(data, &mut version), GN_OK);
    assert_eq!(version, 2);
    let mut state = GnKeyState::default();
    assert_eq!(gn_table_key_state(data, &mut state), GN_OK);
    assert_eq!((state.max_key, state.next_key), (42, 43));
    assert_eq!(gn_table_close(data), GN_OK);

    // Opened with a different version: the bind still succeeds (the kernel does
    // not judge), the stored version is reported, and the record is untouched.
    let data2 = open_table(bm, 3);
    assert_eq!(
        gn_table_bind_master(data2, master_root, TABLE_NUM),
        GN_OK,
        "a version difference must not fail the bind (DA175): {}",
        last_error()
    );
    assert_eq!(gn_table_schema_version(data2, &mut version), GN_OK);
    assert_eq!(
        version, 2,
        "the report names the stored version, not the open parameter"
    );
    assert_eq!(gn_table_key_state(data2, &mut state), GN_OK);
    assert_eq!((state.max_key, state.next_key), (42, 43));
    assert_eq!(
        gn_table_schema_version(data2, std::ptr::null_mut()),
        GN_E_ILLEGAL_ARG
    );

    // An unbound table has no stored version to report.
    let unbound = open_table(bm, 2);
    assert_eq!(
        gn_table_schema_version(unbound, &mut version),
        GN_E_ILLEGAL_STATE,
        "an unbound table must not invent a stored version: {}",
        last_error()
    );
    assert_eq!(gn_table_close(unbound), GN_OK);

    // The record itself is unchanged: a fresh table opened with the stored
    // version still binds and reads the same mark.
    let data3 = open_table(bm, 2);
    assert_eq!(
        gn_table_bind_master(data3, master_root, TABLE_NUM),
        GN_OK,
        "the earlier bind must not rewrite the record: {}",
        last_error()
    );
    assert_eq!(gn_table_key_state(data3, &mut state), GN_OK);
    assert_eq!((state.max_key, state.next_key), (42, 43));

    assert_eq!(gn_table_close(data3), GN_OK);
    assert_eq!(gn_table_close(data2), GN_OK);
    assert_eq!(gn_table_close(master), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}
