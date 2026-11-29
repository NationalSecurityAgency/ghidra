#![cfg(not(feature = "test-table-engine"))]

//! Default-feature production-engine smoke tests through the frozen C ABI.
//!
//! The library dependency is built without `cfg(test)`, unlike unit tests in
//! `ffi_table.rs`, so this exercises the default persistent engine.

use ghidra_native::db::ffi_bfile::GnMonitor;
use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_dispose, gn_bmgr_open};
use ghidra_native::db::ffi_table::{
    gn_table_close, gn_table_dispose, gn_table_get, gn_table_is_consistent, gn_table_open,
    gn_table_put,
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
        let fields = [4u8];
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

    assert_eq!(gn_bmgr_close(fixture.bmgr), GN_OK);
    assert!(matches!(
        gn_table_get(table, 42, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_E_BAD_HANDLE | GN_E_CLOSED
    ));

    assert_eq!(gn_bmgr_dispose(fixture.bmgr), GN_OK);
    assert!(matches!(
        gn_table_get(table, 42, std::ptr::null_mut(), 0, &mut len, &mut found),
        GN_E_BAD_HANDLE | GN_E_CLOSED
    ));

    // Every table operation revalidates the manager instead of retaining a raw
    // pointer to disposed state. None may panic across the ABI boundary.
    let mut root = 0;
    let mut changed = 0;
    assert!(matches!(
        gn_table_put(table, 1, b"x".as_ptr(), 1, &mut root, &mut changed),
        GN_E_BAD_HANDLE | GN_E_CLOSED
    ));
    assert!(matches!(
        gn_table_close(table),
        GN_E_BAD_HANDLE | GN_E_CLOSED
    ));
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
