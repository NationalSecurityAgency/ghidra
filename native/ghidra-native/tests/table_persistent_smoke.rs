//! Default-feature release-engine persistence smoke through the frozen C ABI.
//!
//! The separate `table_persistent_engine` regression predates Tasks 1-4. This
//! smoke exercises the actual persistent fixed-record tree: empty open, enough
//! puts to split, delete, buffer-manager save, close, reopen and root assertions.

use ghidra_native::db::bfile::BufferFile;
use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_dispose, gn_bmgr_open, gn_bmgr_save};
use ghidra_native::db::ffi_table::{
    gn_table_close, gn_table_delete, gn_table_dispose, gn_table_get, gn_table_has, gn_table_open,
    gn_table_put,
};
use ghidra_native::gn_last_error;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const GN_OK: i32 = 0;
const LONG_TYPE: u8 = 3;
const INT_TYPE: u8 = 2;
const FIXED_FIELDS: [u8; 1] = [INT_TYPE];
const RECORDS: i64 = 2_000;

struct Fixture {
    path: PathBuf,
    bmgr: u64,
}

impl Fixture {
    fn create() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gn_production_smoke_{}_{nanos}.gbf",
            std::process::id()
        ));
        BufferFile::create(&path, 1024).unwrap().close().unwrap();
        Self::open(path)
    }

    fn open(path: PathBuf) -> Self {
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bmgr = 0;
        let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bmgr);
        assert_eq!(rc, GN_OK, "bmgr open: {}", last_error());
        assert_ne!(bmgr, 0);
        Self { path, bmgr }
    }

    fn table(&self, root: i32) -> u64 {
        let mut table = 0;
        let rc = gn_table_open(
            self.bmgr,
            root,
            LONG_TYPE,
            7,
            FIXED_FIELDS.as_ptr(),
            FIXED_FIELDS.len() as i32,
            &mut table,
        );
        assert_eq!(rc, GN_OK, "table open: {}", last_error());
        assert_ne!(table, 0);
        table
    }

    fn save_and_close(&self) -> PathBuf {
        let target = self.path.with_extension("saved.gbf");
        let target_c = CString::new(target.to_string_lossy().into_owned()).unwrap();
        assert_eq!(
            gn_bmgr_save(self.bmgr, target_c.as_ptr(), std::ptr::null()),
            GN_OK,
            "save: {}",
            last_error()
        );
        assert_eq!(gn_bmgr_close(self.bmgr), GN_OK, "close: {}", last_error());
        target
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        gn_bmgr_dispose(self.bmgr);
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("saved.gbf"));
    }
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn assert_record(table: u64, key: i64, expected: i32) {
    let mut body = [0u8; 4];
    let mut len = 0;
    let mut found = 0;
    let rc = gn_table_get(table, key, body.as_mut_ptr(), 4, &mut len, &mut found);
    assert_eq!(rc, GN_OK, "get {key}: {}", last_error());
    assert_eq!((len, found), (4, 1), "get {key} result");
    assert_eq!(i32::from_be_bytes(body), expected, "get {key} body");
}

#[test]
fn default_fixed_tree_survives_split_delete_save_and_reopen() {
    let fixture = Fixture::create();
    let mut table = fixture.table(-1);

    let mut len = -1;
    let mut found = 9;
    assert_eq!(
        gn_table_get(table, 0, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_OK
    );
    assert_eq!((len, found), (0, 0), "empty table must contain no records");

    let mut root = -1;
    for key in 0..RECORDS {
        let mut inserted = 0;
        let value = (key as i32).wrapping_mul(31);
        let rc = gn_table_put(
            table,
            key,
            value.to_be_bytes().as_ptr(),
            4,
            &mut root,
            &mut inserted,
        );
        assert_eq!(rc, GN_OK, "put {key}: {}", last_error());
        assert_eq!(inserted, 1);
    }
    assert!(root >= 0, "inserted records must publish a root");

    // A root split changes the root buffer id; deleting also changes separator
    // minima and exercises the persisted delete path before save.
    for key in (0..RECORDS).step_by(7) {
        let mut deleted = 0;
        let mut deleted_root = root;
        let rc = gn_table_delete(table, key, &mut deleted_root, &mut deleted);
        assert_eq!(rc, GN_OK, "delete {key}: {}", last_error());
        assert_eq!(deleted, 1);
        root = deleted_root;
    }

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);
    let saved = fixture.save_and_close();

    // Reopen from the saved .gbf in a fresh manager and table handle. No
    // process-local map can supply the values or root here.
    let reopened = Fixture::open(saved.clone());
    table = reopened.table(root);
    assert!(root >= 0);
    for key in 0..RECORDS {
        let mut present = 0u8;
        let rc = gn_table_has(table, key, &mut present);
        assert_eq!(rc, GN_OK, "has {key}: {}", last_error());
        let deleted = key % 7 == 0;
        assert_eq!(present, u8::from(!deleted), "has {key}");
        if !deleted {
            assert_record(table, key, (key as i32).wrapping_mul(31));
        }
    }

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_table_dispose(table), GN_OK);
}
