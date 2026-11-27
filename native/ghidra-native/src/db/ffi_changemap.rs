//! `gn_changemap_*` C ABI for the B1 modification-map file.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::changemap::{ChangeMapFile, CmError, CmErrorKind};
use super::ffi_bfile::{monitor_cancelled, GnMonitor};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

const GN_E_IO: i32 = -1;
const GN_E_CLOSED: i32 = -3;
const GN_E_NO_SUCH_ELEMENT: i32 = -5;
const GN_E_CANCELLED: i32 = -6;
const GN_E_ILLEGAL_STATE: i32 = -7;
const GN_E_BAD_HANDLE: i32 = -100;

macro_rules! ffi_body {
    ($body:block) => {
        match catch_unwind(AssertUnwindSafe(|| $body)) {
            Ok(value) => value,
            Err(_) => {
                set_err("panic", GN_E_INTERNAL);
                GN_E_INTERNAL
            }
        }
    };
}

fn illegal(message: &str) -> i32 {
    set_err(message, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

fn require_out<T>(pointer: *mut T) -> Result<*mut T, i32> {
    if pointer.is_null() {
        Err(illegal("null out pointer"))
    } else {
        Ok(pointer)
    }
}

fn cpath(pointer: *const c_char) -> Result<String, i32> {
    if pointer.is_null() {
        return Err(illegal("null path"));
    }
    match unsafe { CStr::from_ptr(pointer) }.to_str() {
        Ok(path) => Ok(path.to_owned()),
        Err(_) => Err(illegal("Invalid UTF-8")),
    }
}

fn map_cm(error: CmError) -> i32 {
    let code = match error.kind() {
        CmErrorKind::Io => GN_E_IO,
        CmErrorKind::IllegalArg => GN_E_ILLEGAL_ARG,
        CmErrorKind::NoSuchElement => GN_E_NO_SUCH_ELEMENT,
        CmErrorKind::IllegalState => GN_E_ILLEGAL_STATE,
        CmErrorKind::Closed => GN_E_CLOSED,
        CmErrorKind::Cancelled => GN_E_CANCELLED,
    };
    set_err(error.message(), code);
    code
}

struct Slot {
    gen: u32,
    map: Option<Arc<Mutex<ChangeMapFile>>>,
    closed: bool,
}

#[derive(Default)]
struct Table {
    next_index: u32,
    slots: Vec<Slot>,
}

static HANDLES: LazyLock<RwLock<Table>> = LazyLock::new(|| RwLock::new(Table::default()));

fn read_handles() -> RwLockReadGuard<'static, Table> {
    HANDLES.read().unwrap_or_else(|error| error.into_inner())
}

fn write_handles() -> RwLockWriteGuard<'static, Table> {
    HANDLES.write().unwrap_or_else(|error| error.into_inner())
}

fn lock_map(cell: &Mutex<ChangeMapFile>) -> MutexGuard<'_, ChangeMapFile> {
    cell.lock().unwrap_or_else(|error| error.into_inner())
}

fn slot_index(handle: u64) -> u32 {
    (handle >> 32) as u32
}

fn handle_gen(handle: u64) -> u32 {
    handle as u32
}

fn encode(index: u32, gen: u32) -> u64 {
    ((index as u64) << 32) | gen as u64
}

fn bad_handle() -> i32 {
    set_err("bad handle", GN_E_BAD_HANDLE);
    GN_E_BAD_HANDLE
}

fn closed() -> i32 {
    set_err("change map is closed", GN_E_CLOSED);
    GN_E_CLOSED
}

fn insert_map(map: ChangeMapFile) -> u64 {
    let mut table = write_handles();
    let index = table.next_index;
    table.next_index = table.next_index.wrapping_add(1);
    let slot = Slot {
        gen: 1,
        map: Some(Arc::new(Mutex::new(map))),
        closed: false,
    };
    let at = index as usize;
    if at < table.slots.len() {
        table.slots[at] = slot;
    } else {
        debug_assert_eq!(at, table.slots.len(), "handle table index out of sync");
        table.slots.push(slot);
    }
    encode(index, 1)
}

fn lookup_cell(handle: u64) -> Result<Arc<Mutex<ChangeMapFile>>, i32> {
    let table = read_handles();
    match table.slots.get(slot_index(handle) as usize) {
        Some(slot) if slot.gen == handle_gen(handle) => match &slot.map {
            Some(cell) if !slot.closed => Ok(Arc::clone(cell)),
            Some(_) => Err(closed()),
            None => Err(bad_handle()),
        },
        _ => Err(bad_handle()),
    }
}

fn with_map<T>(
    handle: u64,
    function: impl FnOnce(&mut ChangeMapFile) -> Result<T, CmError>,
) -> Result<T, i32> {
    let cell = lookup_cell(handle)?;
    let mut map = lock_map(&cell);
    function(&mut map).map_err(map_cm)
}

/// Create or update a modification map (`ChangeMapFile.java:60-141`).
#[no_mangle]
pub extern "C" fn gn_changemap_create_write(
    out_handle: *mut u64,
    file_path: *const c_char,
    old_file_id: i64,
    old_index_cnt: i64,
    old_version: i32,
    new_file_id: i64,
    new_index_cnt: i64,
) -> i32 {
    ffi_body!({
        let out_handle = match require_out(out_handle) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let path = match cpath(file_path) {
            Ok(path) => path,
            Err(code) => return code,
        };
        let old_index_cnt = match i32::try_from(old_index_cnt) {
            Ok(value) => value,
            Err(_) => return illegal("old index count out of range"),
        };
        let new_index_cnt = match i32::try_from(new_index_cnt) {
            Ok(value) => value,
            Err(_) => return illegal("new index count out of range"),
        };
        let old = super::changemap::TargetInfo {
            file_id: old_file_id,
            index_count: old_index_cnt,
            version: old_version,
        };
        let new = super::changemap::TargetInfo {
            file_id: new_file_id,
            index_count: new_index_cnt,
            version: 0,
        };
        match ChangeMapFile::create(std::path::Path::new(&path), &old, &new) {
            Ok(map) => {
                unsafe { *out_handle = insert_map(map) };
                GN_OK
            }
            Err(error) => map_cm(error),
        }
    })
}

/// Open an existing modification map read-only (`ChangeMapFile.java:148-191`).
#[no_mangle]
pub extern "C" fn gn_changemap_open_read(
    out_handle: *mut u64,
    file_path: *const c_char,
    target_file_id: i64,
    target_index_cnt: i64,
) -> i32 {
    ffi_body!({
        let out_handle = match require_out(out_handle) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let path = match cpath(file_path) {
            Ok(path) => path,
            Err(code) => return code,
        };
        let target_index_cnt = match i32::try_from(target_index_cnt) {
            Ok(value) => value,
            Err(_) => return illegal("target index count out of range"),
        };
        let target = super::changemap::TargetInfo {
            file_id: target_file_id,
            index_count: target_index_cnt,
            version: 0,
        };
        match ChangeMapFile::open_read(std::path::Path::new(&path), &target) {
            Ok(map) => {
                unsafe { *out_handle = insert_map(map) };
                GN_OK
            }
            Err(error) => map_cm(error),
        }
    })
}

/// Set the explicit header parameter order supplied by the Java facade.
#[no_mangle]
pub extern "C" fn gn_changemap_set_param_order(
    handle: u64,
    names: *const c_char,
    count: u32,
) -> i32 {
    ffi_body!({
        if names.is_null() && count > 0 {
            return illegal("null out pointer");
        }
        let mut ordered: Vec<String> = Vec::with_capacity(count as usize);
        let mut p = names;
        for _ in 0..count {
            // Safety: `names` is `count` consecutive NUL-terminated blobs.
            let raw = unsafe { CStr::from_ptr(p) };
            match raw.to_str() {
                Ok(s) => ordered.push(s.to_owned()),
                Err(_) => return illegal("Invalid UTF-8"),
            }
            p = unsafe { p.add(raw.to_bytes_with_nul().len()) };
        }
        match with_map(handle, |map| {
            let names: Vec<&str> = ordered.iter().map(String::as_str).collect();
            map.set_param_order(&names)
        }) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Mark a buffer changed or unchanged (`ChangeMapFile.java:258-275`).
#[no_mangle]
pub extern "C" fn gn_changemap_buffer_changed(handle: u64, index: i64, empty: i32) -> i32 {
    ffi_body!({
        match with_map(handle, |map| map.buffer_changed(index, empty != 0)) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Two-phase modification-bitmap output (`ChangeMapFile.java:282-284`).
#[no_mangle]
pub extern "C" fn gn_changemap_get_mod_data(
    handle: u64,
    out_data: *mut u8,
    out_cap: i64,
    out_len: *mut i64,
) -> i32 {
    ffi_body!({
        let out_len = match require_out(out_len) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if out_cap < 0 {
            return illegal("negative output capacity");
        }
        let data = match with_map(handle, |map| map.get_mod_data()) {
            Ok(data) => data,
            Err(code) => return code,
        };
        unsafe { *out_len = data.len() as i64 };
        if !out_data.is_null() && out_cap as u64 >= data.len() as u64 {
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out_data, data.len()) };
        }
        GN_OK
    })
}

/// Test the target file id stored in the map (`ChangeMapFile.java:197-201`).
#[no_mangle]
pub extern "C" fn gn_changemap_is_valid_for(
    handle: u64,
    target_file_id: i64,
    out_valid: *mut i32,
) -> i32 {
    ffi_body!({
        let out_valid = match require_out(out_valid) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let target = super::changemap::TargetInfo {
            file_id: target_file_id,
            index_count: 0,
            version: 0,
        };
        match with_map(handle, |map| map.try_is_valid_for(&target)) {
            Ok(valid) => {
                unsafe { *out_valid = i32::from(valid) };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Close through the Java tmp+rename dance. Cancellation is swallowed.
#[no_mangle]
pub extern "C" fn gn_changemap_close(handle: u64, monitor: *const GnMonitor) -> i32 {
    ffi_body!({
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(handle) as usize) {
                Some(slot) if slot.gen == handle_gen(handle) => {
                    if slot.closed {
                        return closed();
                    }
                    match &slot.map {
                        Some(cell) => {
                            slot.closed = true;
                            Arc::clone(cell)
                        }
                        None => return bad_handle(),
                    }
                }
                _ => return bad_handle(),
            }
        };
        let mut map = lock_map(&cell);
        match map.close_with_cancel(&|| unsafe { monitor_cancelled(monitor) }) {
            Ok(()) => GN_OK,
            Err(error) => map_cm(error),
        }
    })
}

/// Abort publication and close the handle without renaming the temporary file.
#[no_mangle]
pub extern "C" fn gn_changemap_abort(handle: u64) -> i32 {
    ffi_body!({
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(handle) as usize) {
                Some(slot) if slot.gen == handle_gen(handle) => {
                    if slot.closed {
                        return closed();
                    }
                    match &slot.map {
                        Some(cell) => {
                            slot.closed = true;
                            Arc::clone(cell)
                        }
                        None => return bad_handle(),
                    }
                }
                _ => return bad_handle(),
            }
        };
        lock_map(&cell).abort();
        GN_OK
    })
}

/// Release a handle. Idempotent, including for unknown or stale handles.
#[no_mangle]
pub extern "C" fn gn_changemap_dispose(handle: u64) -> i32 {
    ffi_body!({
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(handle) as usize) {
                Some(slot) if slot.gen == handle_gen(handle) => {
                    slot.closed = true;
                    slot.map.take()
                }
                _ => None,
            }
        };
        drop(cell);
        GN_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn new(tag: &str) -> Self {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            Self(std::env::temp_dir().join(format!(
                "gn_changemap_ffi_{}_{}_{}_{}.gbf",
                tag,
                std::process::id(),
                nanos,
                n
            )))
        }

        fn c_string(&self) -> CString {
            CString::new(self.0.to_string_lossy().as_bytes()).expect("path C string")
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let mut tmp = self.0.as_os_str().to_os_string();
            tmp.push(".tmp");
            let _ = std::fs::remove_file(std::path::PathBuf::from(tmp));
        }
    }

    fn last_error() -> String {
        unsafe { CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    fn packed_param_order() -> Vec<u8> {
        [
            super::super::changemap::CHANGEMAP_TARGET_ID_LOW_PARM,
            super::super::changemap::CHANGEMAP_MAGIC_PARM,
            super::super::changemap::CHANGEMAP_BUFFER_ID_PARM,
            super::super::changemap::CHANGEMAP_TARGET_ID_HI_PARM,
            super::super::changemap::CHANGEMAP_INITIAL_VERSION_PARM,
            super::super::changemap::CHANGEMAP_INDEX_CNT_PARM,
        ]
        .into_iter()
        .flat_map(|name| name.bytes().chain(std::iter::once(0)))
        .collect()
    }

    unsafe extern "C" fn cancel(_ctx: *mut std::ffi::c_void) -> i32 {
        1
    }

    #[test]
    fn ffi_create_two_phase_read_update_validate_and_close() {
        let file = TempFile::new("roundtrip");
        let mut handle = 0u64;
        let rc = gn_changemap_create_write(
            &mut handle,
            file.c_string().as_ptr(),
            0x1122_3344_5566_7788,
            10,
            4,
            -1i64,
            12,
        );
        assert_eq!(rc, GN_OK);
        assert_ne!(handle, 0);

        let mut len = -1i64;
        assert_eq!(
            gn_changemap_get_mod_data(handle, std::ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        assert_eq!(len, 2);
        let mut tiny = [0u8; 1];
        assert_eq!(
            gn_changemap_get_mod_data(handle, tiny.as_mut_ptr(), 1, &mut len),
            GN_OK
        );
        assert_eq!(len, 2);
        assert_eq!(tiny, [0]);

        let mut data = [0u8; 2];
        assert_eq!(
            gn_changemap_get_mod_data(handle, data.as_mut_ptr(), 2, &mut len),
            GN_OK
        );
        assert_eq!(data, [0x00, 0xfc]);
        assert_eq!(gn_changemap_buffer_changed(handle, 3, 0), GN_OK);
        assert_eq!(gn_changemap_buffer_changed(handle, 4, 1), GN_OK);
        assert_eq!(
            gn_changemap_get_mod_data(handle, data.as_mut_ptr(), 2, &mut len),
            GN_OK
        );
        assert_eq!(data, [0x08, 0xfc]);

        let mut valid = -1;
        assert_eq!(gn_changemap_is_valid_for(handle, -1i64, &mut valid), GN_OK);
        assert_eq!(valid, 1);
        assert_eq!(gn_changemap_is_valid_for(handle, 0, &mut valid), GN_OK);
        assert_eq!(valid, 0);
        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_changemap_buffer_changed(handle, 0, 0), GN_E_CLOSED);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
        assert_eq!(gn_changemap_buffer_changed(handle, 0, 0), GN_E_BAD_HANDLE);
    }

    #[test]
    fn ffi_set_param_order_controls_saved_header_and_validates_arguments() {
        use crate::db::bfile::BufferFile;
        use crate::db::changemap::{
            CHANGEMAP_BUFFER_ID_PARM, CHANGEMAP_INDEX_CNT_PARM, CHANGEMAP_INITIAL_VERSION_PARM,
            CHANGEMAP_MAGIC_PARM, CHANGEMAP_TARGET_ID_HI_PARM, CHANGEMAP_TARGET_ID_LOW_PARM,
        };

        let file = TempFile::new("param_order");
        let mut handle = 0u64;
        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 8, 0, 2, 8),
            GN_OK
        );

        let packed = packed_param_order();
        assert_eq!(
            gn_changemap_set_param_order(handle, packed.as_ptr() as *const c_char, 6),
            GN_OK
        );
        assert_eq!(
            gn_changemap_set_param_order(handle, std::ptr::null(), 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "null out pointer");
        let invalid_utf8 = [0xffu8, 0];
        assert_eq!(
            gn_changemap_set_param_order(handle, invalid_utf8.as_ptr() as *const c_char, 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "Invalid UTF-8");
        assert_eq!(
            gn_changemap_set_param_order(0, std::ptr::null(), 0),
            GN_E_BAD_HANDLE
        );

        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_OK);
        let map_file = BufferFile::open(&file.0, true).expect("open saved map");
        assert_eq!(
            map_file.param_names(),
            vec![
                CHANGEMAP_TARGET_ID_LOW_PARM,
                CHANGEMAP_MAGIC_PARM,
                CHANGEMAP_BUFFER_ID_PARM,
                CHANGEMAP_TARGET_ID_HI_PARM,
                CHANGEMAP_INITIAL_VERSION_PARM,
                CHANGEMAP_INDEX_CNT_PARM,
            ]
        );
        assert_eq!(
            gn_changemap_set_param_order(handle, packed.as_ptr() as *const c_char, 6),
            GN_E_CLOSED
        );
        assert_eq!(gn_changemap_dispose(handle), GN_OK);

        assert_eq!(
            gn_changemap_open_read(&mut handle, file.c_string().as_ptr(), 2, 8),
            GN_OK
        );
        assert_eq!(
            gn_changemap_set_param_order(handle, packed.as_ptr() as *const c_char, 6),
            GN_OK
        );
        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_open_read_and_abort_have_distinct_publication_behavior() {
        let file = TempFile::new("open");
        let mut handle = 0u64;
        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 8, 0, 2, 8),
            GN_OK
        );
        assert_eq!(gn_changemap_abort(handle), GN_OK);
        assert!(!file.0.exists());
        assert_eq!(gn_changemap_dispose(handle), GN_OK);

        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 8, 0, 2, 8),
            GN_OK
        );
        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);

        assert_eq!(
            gn_changemap_open_read(&mut handle, file.c_string().as_ptr(), 2, 8),
            GN_OK
        );
        let mut data = [0u8; 1];
        let mut len = 0;
        assert_eq!(
            gn_changemap_get_mod_data(handle, data.as_mut_ptr(), 1, &mut len),
            GN_OK
        );
        assert_eq!(data, [0]);
        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_cancelled_close_is_swallowed_and_leaves_no_file() {
        let file = TempFile::new("cancel");
        let mut handle = 0u64;
        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 8, 0, 2, 8),
            GN_OK
        );
        let monitor = GnMonitor {
            is_cancelled: Some(cancel),
            ctx: std::ptr::null_mut(),
        };
        assert_eq!(gn_changemap_close(handle, &monitor), GN_OK);
        assert!(!file.0.exists());
        assert_eq!(
            gn_changemap_get_mod_data(handle, std::ptr::null_mut(), 0, &mut 0),
            GN_E_CLOSED
        );
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_rejects_bad_handles_and_null_outputs() {
        assert_eq!(GN_E_BAD_HANDLE, -100);
        assert_eq!(GN_E_CLOSED, -3);
        assert_eq!(gn_changemap_buffer_changed(0, 0, 0), GN_E_BAD_HANDLE);
        assert_eq!(gn_changemap_abort(0), GN_E_BAD_HANDLE);
        assert_eq!(gn_changemap_dispose(0), GN_OK);
        assert_eq!(
            gn_changemap_get_mod_data(0, std::ptr::null_mut(), 0, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        let file = TempFile::new("args");
        let mut handle = 0u64;
        assert_eq!(
            gn_changemap_create_write(
                std::ptr::null_mut(),
                file.c_string().as_ptr(),
                1,
                8,
                0,
                2,
                8
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_changemap_create_write(&mut handle, std::ptr::null(), 1, 8, 0, 2, 8),
            GN_E_ILLEGAL_ARG
        );

        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 8, 0, 2, 8),
            GN_OK
        );
        let stale = encode(slot_index(handle), handle_gen(handle).wrapping_add(1));
        let unknown = encode(slot_index(handle).wrapping_add(1000), handle_gen(handle));
        let mut valid = 0;
        assert_eq!(
            gn_changemap_is_valid_for(stale, 2, &mut valid),
            GN_E_BAD_HANDLE
        );
        assert_eq!(
            gn_changemap_is_valid_for(unknown, 2, &mut valid),
            GN_E_BAD_HANDLE
        );
        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(
            gn_changemap_is_valid_for(handle, 2, &mut valid),
            GN_E_CLOSED
        );
        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_E_CLOSED);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
        assert_eq!(
            gn_changemap_is_valid_for(handle, 2, &mut valid),
            GN_E_BAD_HANDLE
        );
    }

    #[test]
    fn ffi_constructor_errors_keep_java_codes_and_messages() {
        use crate::db::bfile::BufferFile;
        use crate::db::changemap::{CHANGEMAP_MAGIC_PARM, CHANGEMAP_TARGET_ID_HI_PARM};

        let file = TempFile::new("errors");
        let mut handle = 0u64;
        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 16, 0, 2, 16),
            GN_OK
        );
        assert_eq!(gn_changemap_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);

        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 2, 16, 0, 3, 15),
            GN_E_ILLEGAL_STATE
        );
        assert_eq!(last_error(), "");

        let mut map_file = BufferFile::open(&file.0, false).expect("open map");
        map_file.clear_params();
        map_file
            .set_param(CHANGEMAP_MAGIC_PARM, crate::db::changemap::CHANGEMAP_MAGIC)
            .expect("magic");
        map_file.close().expect("close map");
        assert_eq!(
            gn_changemap_open_read(&mut handle, file.c_string().as_ptr(), 2, 16),
            GN_E_NO_SUCH_ELEMENT
        );
        assert_eq!(
            last_error(),
            format!(
                "Required modification map paramater ({}) not found: {}",
                CHANGEMAP_TARGET_ID_HI_PARM,
                file.0.display()
            )
        );
    }

    #[test]
    fn ffi_second_call_on_one_handle_waits_for_the_first() {
        let file = TempFile::new("queue");
        let mut handle = 0u64;
        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 8, 0, 2, 8),
            GN_OK
        );

        let cell = lookup_cell(handle).expect("live handle");
        let guard = lock_map(&cell);
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_in_thread = Arc::clone(&finished);
        let queued = std::thread::spawn(move || {
            let rc = gn_changemap_buffer_changed(handle, 0, 0);
            finished_in_thread.store(true, Ordering::SeqCst);
            rc
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !finished.load(Ordering::SeqCst),
            "a call on a busy handle must queue on its mutex"
        );
        drop(guard);
        assert_eq!(queued.join().expect("queued call"), GN_OK);
        assert!(finished.load(Ordering::SeqCst));
        assert_eq!(gn_changemap_abort(handle), GN_OK);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_serializes_concurrent_calls_on_one_handle() {
        let file = TempFile::new("threads");
        let mut handle = 0u64;
        assert_eq!(
            gn_changemap_create_write(&mut handle, file.c_string().as_ptr(), 1, 64, 0, 2, 64),
            GN_OK
        );
        let mut threads = Vec::new();
        for thread in 0..8i64 {
            let handle = handle;
            threads.push(std::thread::spawn(move || {
                for repetition in 0..128i64 {
                    let index = (thread * 8 + repetition % 8) % 64;
                    assert_eq!(gn_changemap_buffer_changed(handle, index, 0), GN_OK);
                }
            }));
        }
        for thread in threads {
            thread.join().expect("worker");
        }
        let mut data = [0u8; 8];
        let mut len = 0;
        assert_eq!(
            gn_changemap_get_mod_data(handle, data.as_mut_ptr(), 8, &mut len),
            GN_OK
        );
        assert_eq!(data, [0xff; 8]);
        assert_eq!(gn_changemap_abort(handle), GN_OK);
        assert_eq!(gn_changemap_dispose(handle), GN_OK);
    }
}
