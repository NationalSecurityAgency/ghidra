//! G4 (A05): Rust-owned A/B snapshot selection and restore over the C ABI.
//!
//! `gn_recovery_restore` probes `snapshotA.grf` / `snapshotB.grf` beside a
//! source file, picks the newer valid snapshot (embedded `~RF.Timestamp`,
//! never the file mtime), optionally enforces the change-set gate, and applies
//! it through the existing `Bm::apply_recovery` path.  The oracle is
//! `RecoveryMgr.java:270-304` (selection), `:79-89` (change-set gate) and
//! `:91-106` (selected snapshot kept, loser best-effort removed).
//!
//! Snapshots are produced with the existing `RecoveryFile` write exports, so
//! the on-disk bytes stay exactly what the rest of the kernel already writes.

use std::ffi::{c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ghidra_native::db::ffi_bfile::{GnBuf, GnMonitor};
use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_dispose, gn_bmgr_get_allocated_count, gn_bmgr_get_buffer, gn_bmgr_get_free_indexes,
    gn_bmgr_is_corrupted, gn_bmgr_open, gn_bmgr_release_buffer,
};
use ghidra_native::db::ffi_recovery::{
    gn_recovery_close, gn_recovery_create_write, gn_recovery_dispose, gn_recovery_get_timestamp,
    gn_recovery_open_read, gn_recovery_put_buffer, gn_recovery_restore,
    gn_recovery_set_free_index_list, gn_recovery_set_index_count,
};

const GN_OK: i32 = 0;
const GN_E_IO: i32 = -1;
/// `GN_E_ILLEGAL_ARG` (`lib.rs`).
const GN_E_ILLEGAL_ARG: i32 = -4;
/// `GN_E_CANCELLED` (`lib.rs`).
const GN_E_CANCELLED: i32 = -6;
/// `GN_E_ILLEGAL_STATE` (`lib.rs`).
const GN_E_ILLEGAL_STATE: i32 = -7;
/// `GN_E_BAD_HANDLE` (`lib.rs`).
const GN_E_BAD_HANDLE: i32 = -100;

const SOURCE_ID: i64 = 0x1122_3344_5566_7788;
const BS: usize = 1019;
const INDEX_COUNT: i32 = 6;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "gn_g4_restore_{}_{}_{}",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn c_string(&self) -> CString {
        CString::new(self.0.to_string_lossy().as_bytes()).expect("dir path is UTF-8")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn c_path(path: &Path) -> CString {
    CString::new(path.to_string_lossy().as_bytes()).expect("path is UTF-8")
}

/// Create a snapshot whose page 1 and page 5 are filled with the given bytes.
fn write_snapshot(path: &Path, page1: u8, page5: u8) {
    let c = c_path(path);
    let mut handle = 0u64;
    assert_eq!(
        gn_recovery_create_write(&mut handle, c.as_ptr(), SOURCE_ID, INDEX_COUNT, BS as i32),
        GN_OK,
        "create {}: {}",
        path.display(),
        last_error()
    );
    let payload = vec![page5; BS];
    assert_eq!(
        gn_recovery_put_buffer(handle, 5, payload.as_ptr(), BS as u32),
        GN_OK
    );
    let payload = vec![page1; BS];
    assert_eq!(
        gn_recovery_put_buffer(handle, 1, payload.as_ptr(), BS as u32),
        GN_OK
    );
    let free = [0, 3];
    assert_eq!(
        gn_recovery_set_free_index_list(handle, free.as_ptr(), free.len() as u32),
        GN_OK
    );
    assert_eq!(gn_recovery_set_index_count(handle, INDEX_COUNT), GN_OK);
    assert_eq!(
        gn_recovery_close(handle, std::ptr::null()),
        GN_OK,
        "close {}: {}",
        path.display(),
        last_error()
    );
    assert_eq!(gn_recovery_dispose(handle), GN_OK);
}

fn snapshot_timestamp(path: &Path) -> i64 {
    let c = c_path(path);
    let mut handle = 0u64;
    assert_eq!(
        gn_recovery_open_read(&mut handle, c.as_ptr()),
        GN_OK,
        "{}",
        last_error()
    );
    let mut timestamp = 0i64;
    assert_eq!(
        gn_recovery_get_timestamp(handle, &mut timestamp),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(gn_recovery_dispose(handle), GN_OK);
    timestamp
}

fn open_bm() -> u64 {
    let mut handle = 0u64;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut handle),
        GN_OK,
        "{}",
        last_error()
    );
    handle
}

/// `gn_recovery_restore` with a NULL monitor.
fn restore(bm: u64, dir: &TempDir, require_change_set: bool) -> (i32, u8, i64) {
    let c = dir.c_string();
    let mut slot = 0xEEu8;
    let mut timestamp = -123i64;
    let rc = gn_recovery_restore(
        bm,
        c.as_ptr(),
        SOURCE_ID,
        u8::from(require_change_set),
        &mut slot,
        &mut timestamp,
        std::ptr::null(),
    );
    (rc, slot, timestamp)
}

fn page_byte(bm: u64, id: i32) -> u8 {
    let mut data = vec![0u8; BS];
    let mut buf = GnBuf {
        id: 0,
        empty: 0,
        dirty: 0,
        _pad: [0; 2],
        data: data.as_mut_ptr(),
        data_len: BS as u32,
    };
    let mut out_id = -1;
    let mut empty = 0u8;
    let mut dirty = 0u8;
    assert_eq!(
        gn_bmgr_get_buffer(bm, id, &mut buf, &mut out_id, &mut empty, &mut dirty),
        GN_OK,
        "get buffer {}: {}",
        id,
        last_error()
    );
    assert_eq!(out_id, id);
    assert_eq!(
        gn_bmgr_release_buffer(bm, id, &buf, 0, 0),
        GN_OK,
        "{}",
        last_error()
    );
    data[0]
}

fn free_indexes(bm: u64) -> Vec<i32> {
    let mut len = 0u32;
    assert_eq!(
        gn_bmgr_get_free_indexes(bm, std::ptr::null_mut(), 0, &mut len),
        GN_OK,
        "{}",
        last_error()
    );
    let mut out = vec![0i32; len as usize];
    assert_eq!(
        gn_bmgr_get_free_indexes(bm, out.as_mut_ptr(), len, &mut len),
        GN_OK,
        "{}",
        last_error()
    );
    out
}

fn allocated(bm: u64) -> i32 {
    let mut count = -1;
    assert_eq!(
        gn_bmgr_get_allocated_count(bm, &mut count),
        GN_OK,
        "{}",
        last_error()
    );
    count
}

fn is_corrupted(bm: u64) -> bool {
    let mut out = 0xFFu8;
    assert_eq!(gn_bmgr_is_corrupted(bm, &mut out), GN_OK);
    out != 0
}

#[test]
fn equal_timestamps_recover_nothing_and_remove_both_pairs() {
    let dir = TempDir::new("ambiguous");
    let a = dir.path("snapshotA.grf");
    let b = dir.path("snapshotB.grf");
    write_snapshot(&a, 0xA1, 0xA5);
    // Same embedded timestamp and same validity: a byte copy is exactly the
    // state a crashed double-write leaves behind.
    std::fs::copy(&a, &b).expect("copy A to B");
    let expected = snapshot_timestamp(&a);
    let change_a = dir.path("changeA.grf");
    let change_b = dir.path("changeB.grf");
    std::fs::write(&change_a, b"change-a").unwrap();
    std::fs::write(&change_b, b"change-b").unwrap();

    let bm = open_bm();
    let (rc, slot, timestamp) = restore(bm, &dir, false);
    assert_eq!(
        rc,
        GN_OK,
        "equal timestamps must not fail the restore: {}",
        last_error()
    );
    assert_eq!(slot, 2, "no snapshot was applied");
    assert_eq!(timestamp, expected);
    assert_eq!(allocated(bm), 0, "no pages may be applied");
    assert!(
        !is_corrupted(bm),
        "selection alone must not poison the manager"
    );
    // Java deletes both pairs and continues with the file on disk
    // (RecoveryMgr.java:274-284 + :99-106).
    assert!(!a.exists(), "snapshot A must be removed");
    assert!(!b.exists(), "snapshot B must be removed");
    assert!(!change_a.exists(), "change set A must be removed");
    assert!(!change_b.exists(), "change set B must be removed");
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn newer_b_is_selected_and_a_is_dropped() {
    let dir = TempDir::new("b-newer");
    let a = dir.path("snapshotA.grf");
    let b = dir.path("snapshotB.grf");
    write_snapshot(&a, 0xA1, 0xA5);
    std::thread::sleep(Duration::from_millis(10));
    write_snapshot(&b, 0xB1, 0xB5);
    let expected = snapshot_timestamp(&b);

    let bm = open_bm();
    let (rc, slot, timestamp) = restore(bm, &dir, false);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(slot, 1, "B is the newer snapshot");
    assert_eq!(timestamp, expected);
    assert_eq!(page_byte(bm, 1), 0xB1);
    assert_eq!(page_byte(bm, 5), 0xB5);
    assert_eq!(free_indexes(bm), vec![0, 3]);
    // Allocated cache blocks: two mapped pages (1, 5) plus two free (0, 3).
    assert_eq!(allocated(bm), 4);
    assert!(!is_corrupted(bm));
    // Java keeps the selected snapshot and best-effort removes the loser.
    assert!(b.exists(), "selected snapshot must be kept");
    assert!(!a.exists(), "loser snapshot must be removed");
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn newer_a_is_selected_and_b_is_dropped() {
    let dir = TempDir::new("a-newer");
    let a = dir.path("snapshotA.grf");
    let b = dir.path("snapshotB.grf");
    write_snapshot(&b, 0xB1, 0xB5);
    std::thread::sleep(Duration::from_millis(10));
    write_snapshot(&a, 0xA1, 0xA5);
    let expected = snapshot_timestamp(&a);

    let bm = open_bm();
    let (rc, slot, timestamp) = restore(bm, &dir, false);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(slot, 0, "A is the newer snapshot");
    assert_eq!(timestamp, expected);
    assert_eq!(page_byte(bm, 1), 0xA1);
    assert_eq!(page_byte(bm, 5), 0xA5);
    assert!(a.exists());
    assert!(!b.exists(), "loser snapshot must be removed");
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn single_valid_candidate_wins_regardless_of_slot() {
    let dir = TempDir::new("single");
    let a = dir.path("snapshotA.grf");
    write_snapshot(&a, 0xA1, 0xA5);
    let expected = snapshot_timestamp(&a);

    let bm = open_bm();
    let (rc, slot, timestamp) = restore(bm, &dir, false);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(slot, 0);
    assert_eq!(timestamp, expected);
    assert_eq!(page_byte(bm, 1), 0xA1);
    assert!(a.exists());
    assert!(!dir.path("snapshotB.grf").exists());
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn neither_candidate_present_is_io_error_and_touches_nothing() {
    let dir = TempDir::new("none");
    let bm = open_bm();
    let (rc, slot, timestamp) = restore(bm, &dir, false);
    assert_eq!(rc, GN_E_IO, "{}", last_error());
    assert_eq!(slot, 0xEE);
    assert_eq!(timestamp, -123);
    assert_eq!(allocated(bm), 0);
    assert!(!is_corrupted(bm));
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn corrupt_candidate_is_skipped_and_both_invalid_is_io_error() {
    let dir = TempDir::new("corrupt");
    let a = dir.path("snapshotA.grf");
    let b = dir.path("snapshotB.grf");
    write_snapshot(&a, 0xA1, 0xA5);
    std::thread::sleep(Duration::from_millis(10));
    write_snapshot(&b, 0xB1, 0xB5);
    // A is newer but truncated; the header no longer parses.
    std::fs::write(&a, b"truncated").expect("truncate A");

    let bm = open_bm();
    let (rc, slot, _) = restore(bm, &dir, false);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(slot, 1, "the surviving valid snapshot wins");
    assert_eq!(page_byte(bm, 1), 0xB1);
    assert!(!a.exists(), "invalid loser is removed best effort");
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);

    // Now B is junk too: no candidate at all.
    std::fs::write(&b, b"junk").expect("corrupt B");
    let bm = open_bm();
    let (rc, slot, timestamp) = restore(bm, &dir, false);
    assert_eq!(rc, GN_E_IO, "{}", last_error());
    assert_eq!(slot, 0xEE);
    assert_eq!(timestamp, -123);
    assert_eq!(allocated(bm), 0);
    assert!(!is_corrupted(bm));
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn require_change_set_gate_rejects_missing_change_file() {
    let dir = TempDir::new("change-set");
    let a = dir.path("snapshotA.grf");
    write_snapshot(&a, 0xA1, 0xA5);

    let bm = open_bm();
    let (rc, slot, _) = restore(bm, &dir, true);
    assert_eq!(rc, GN_E_IO, "missing changeA.grf must block recovery");
    assert_eq!(slot, 0xEE);
    assert!(
        last_error().contains("changeA.grf"),
        "last_error must name the missing change set: {}",
        last_error()
    );
    assert_eq!(allocated(bm), 0);
    assert!(!is_corrupted(bm));
    assert!(a.exists(), "nothing may be removed when the gate trips");

    // Presence is what Java checks (`changeFiles[snapshotIndex].exists()`).
    std::fs::write(dir.path("changeA.grf"), b"").expect("empty change set");
    let (rc, slot, _) = restore(bm, &dir, true);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(slot, 0);
    assert_eq!(page_byte(bm, 1), 0xA1);
    assert!(dir.path("changeA.grf").exists(), "selected change set kept");
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn cancelled_monitor_is_reported_before_any_page_is_published() {
    let dir = TempDir::new("cancelled");
    write_snapshot(&dir.path("snapshotA.grf"), 0xA1, 0xA5);

    unsafe extern "C" fn cancel_now(_ctx: *mut c_void) -> i32 {
        1
    }
    let monitor = GnMonitor {
        is_cancelled: Some(cancel_now),
        ctx: std::ptr::null_mut(),
    };

    let bm = open_bm();
    let c = dir.c_string();
    let mut slot = 0xEEu8;
    let mut timestamp = -123i64;
    let rc = gn_recovery_restore(
        bm,
        c.as_ptr(),
        SOURCE_ID,
        0,
        &mut slot,
        &mut timestamp,
        &monitor,
    );
    assert_eq!(rc, GN_E_CANCELLED, "{}", last_error());
    assert_eq!(slot, 0xEE);
    assert_eq!(timestamp, -123);
    assert_eq!(allocated(bm), 0);
    assert!(!is_corrupted(bm));
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}

#[test]
fn apply_failure_poisons_and_disposes_the_manager() {
    // The snapshot declares a different buffer size, so staging rejects it
    // before publication; the manager is poisoned and its handle disposed
    // exactly like `gn_recovery_apply`.
    let dir = TempDir::new("apply-failure");
    let path = dir.path("snapshotA.grf");
    let c = c_path(&path);
    let mut handle = 0u64;
    assert_eq!(
        gn_recovery_create_write(&mut handle, c.as_ptr(), SOURCE_ID, INDEX_COUNT, 1000),
        GN_OK,
        "{}",
        last_error()
    );
    let payload = vec![0xA5; 1000];
    assert_eq!(
        gn_recovery_put_buffer(handle, 5, payload.as_ptr(), 1000),
        GN_OK
    );
    assert_eq!(gn_recovery_set_index_count(handle, INDEX_COUNT), GN_OK);
    assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_OK);
    assert_eq!(gn_recovery_dispose(handle), GN_OK);

    let bm = open_bm();
    let (rc, slot, _) = restore(bm, &dir, false);
    assert_eq!(rc, GN_E_ILLEGAL_ARG, "{}", last_error());
    assert_eq!(slot, 0xEE);
    let mut corrupted = 0xFFu8;
    assert_eq!(
        ghidra_native::db::ffi_bmgr::gn_bmgr_is_corrupted(bm, &mut corrupted),
        GN_E_BAD_HANDLE,
        "a failed apply disposes the Bm handle"
    );
}

#[test]
fn argument_and_handle_errors_are_reused() {
    let dir = TempDir::new("args");
    write_snapshot(&dir.path("snapshotA.grf"), 0xA1, 0xA5);
    let c = dir.c_string();
    let bm = open_bm();
    let mut timestamp = 0i64;

    let rc = gn_recovery_restore(
        bm,
        c.as_ptr(),
        SOURCE_ID,
        0,
        std::ptr::null_mut(),
        &mut timestamp,
        std::ptr::null(),
    );
    assert_eq!(rc, GN_E_ILLEGAL_ARG);
    let mut slot = 0u8;
    let rc = gn_recovery_restore(
        bm,
        c.as_ptr(),
        SOURCE_ID,
        0,
        &mut slot,
        std::ptr::null_mut(),
        std::ptr::null(),
    );
    assert_eq!(rc, GN_E_ILLEGAL_ARG);
    let rc = gn_recovery_restore(
        0xDEAD_BEEF,
        c.as_ptr(),
        SOURCE_ID,
        0,
        &mut slot,
        &mut timestamp,
        std::ptr::null(),
    );
    assert_eq!(rc, GN_E_BAD_HANDLE);
    assert_eq!(gn_bmgr_dispose(bm), GN_OK);
}
