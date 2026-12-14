//! `gn_recovery_*` C ABI for L1 B2 recovery snapshots.
//!
//! Handles, errors, panic guards and two-phase outputs follow `ffi_changemap`.
//! `gn_recovery_apply` is the only two-handle operation: it always locks the
//! recovery handle first and the Bm handle second. No path acquires them in the
//! reverse order.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::bmgr::BmError;
use super::ffi_bfile::{monitor_cancelled, GnMonitor};
use super::gbf::GbfError;
use super::recovery::RecoveryFile;
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

const GN_E_IO: i32 = -1;
const GN_E_EOF: i32 = -2;
const GN_E_CLOSED: i32 = -3;
const GN_E_NO_SUCH_ELEMENT: i32 = -5;
const GN_E_CANCELLED: i32 = -6;
const GN_E_BAD_HANDLE: i32 = -100;
const BAD_MAP: &str = "Recovery file is corrupt - bad buffer map";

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

fn map_recovery(error: GbfError) -> i32 {
    let code = match error {
        GbfError::Eof(_) => GN_E_EOF,
        GbfError::IllegalArg(_) => GN_E_ILLEGAL_ARG,
        GbfError::Io(_) | GbfError::Corrupt(_) => GN_E_IO,
        GbfError::Cancelled => GN_E_CANCELLED,
    };
    set_err(error.message(), code);
    code
}

fn map_bm(error: BmError) -> i32 {
    super::ffi_bmgr::map_bm(error)
}

struct Slot {
    gen: u32,
    recovery: Option<Arc<Mutex<RecoveryFile>>>,
    closed: bool,
}

#[derive(Default)]
struct Table {
    next_index: u32,
    slots: Vec<Slot>,
}

impl Table {
    fn insert(&mut self, index: u32, recovery: RecoveryFile) -> u64 {
        let gen = self
            .slots
            .get(index as usize)
            .map_or(0, |slot| slot.gen)
            .wrapping_add(1);
        let gen = if gen == 0 { 1 } else { gen };
        let slot = Slot {
            gen,
            recovery: Some(Arc::new(Mutex::new(recovery))),
            closed: false,
        };
        let at = index as usize;
        if at < self.slots.len() {
            self.slots[at] = slot;
        } else {
            debug_assert_eq!(at, self.slots.len(), "handle table index out of sync");
            self.slots.push(slot);
        }
        encode(index, gen)
    }

    fn lookup(&self, handle: u64) -> Result<Arc<Mutex<RecoveryFile>>, i32> {
        match self.slots.get(slot_index(handle) as usize) {
            Some(slot) if slot.gen == handle_gen(handle) => match &slot.recovery {
                Some(cell) if !slot.closed => Ok(Arc::clone(cell)),
                Some(_) => Err(closed()),
                None => Err(bad_handle()),
            },
            _ => Err(bad_handle()),
        }
    }
}

static HANDLES: LazyLock<RwLock<Table>> = LazyLock::new(|| RwLock::new(Table::default()));

fn read_handles() -> RwLockReadGuard<'static, Table> {
    HANDLES.read().unwrap_or_else(|error| error.into_inner())
}

fn write_handles() -> RwLockWriteGuard<'static, Table> {
    HANDLES.write().unwrap_or_else(|error| error.into_inner())
}

fn lock_recovery(cell: &Mutex<RecoveryFile>) -> MutexGuard<'_, RecoveryFile> {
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
    set_err("recovery file is closed", GN_E_CLOSED);
    GN_E_CLOSED
}

fn insert_recovery(recovery: RecoveryFile) -> u64 {
    let mut table = write_handles();
    let index = table.next_index;
    table.next_index = table.next_index.wrapping_add(1);
    table.insert(index, recovery)
}

fn lookup_cell(handle: u64) -> Result<Arc<Mutex<RecoveryFile>>, i32> {
    let table = read_handles();
    let cell = table.lookup(handle)?;
    drop(table);
    #[cfg(test)]
    tests::pause_at_recovery_lookup();
    Ok(cell)
}

fn revalidate_recovery(handle: u64) -> Result<(), i32> {
    let table = read_handles();
    table.lookup(handle)?;
    Ok(())
}

fn with_recovery<T>(
    handle: u64,
    function: impl FnOnce(&mut RecoveryFile) -> Result<T, GbfError>,
) -> Result<T, i32> {
    let cell = lookup_cell(handle)?;
    let mut recovery = lock_recovery(&cell);
    revalidate_recovery(handle)?;
    function(&mut recovery).map_err(map_recovery)
}

fn packed_names(names: *const c_char, count: u32) -> Result<Vec<String>, i32> {
    if names.is_null() && count > 0 {
        return Err(illegal("null out pointer"));
    }
    let mut ordered = Vec::with_capacity(count as usize);
    let mut pointer = names;
    for _ in 0..count {
        let raw = unsafe { CStr::from_ptr(pointer) };
        match raw.to_str() {
            Ok(name) => ordered.push(name.to_owned()),
            Err(_) => return Err(illegal("Invalid UTF-8")),
        }
        pointer = unsafe { pointer.add(raw.to_bytes_with_nul().len()) };
    }
    Ok(ordered)
}

/// Create an invalid snapshot associated with the source file.
#[no_mangle]
pub extern "C" fn gn_recovery_create_write(
    out_handle: *mut u64,
    file_path: *const c_char,
    source_file_id: i64,
    index_count: i32,
    buffer_size: i32,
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
        match RecoveryFile::create(
            std::path::Path::new(&path),
            source_file_id,
            index_count,
            buffer_size,
            Vec::new(),
        ) {
            Ok(recovery) => {
                unsafe { *out_handle = insert_recovery(recovery) };
                GN_OK
            }
            Err(error) => map_recovery(error),
        }
    })
}

/// Replace a snapshot with a durably invalid file and never publish valid=1.
#[no_mangle]
pub extern "C" fn gn_recovery_invalidate(
    file_path: *const c_char,
    source_file_id: i64,
    index_count: i32,
    buffer_size: i32,
) -> i32 {
    ffi_body!({
        let path = match cpath(file_path) {
            Ok(path) => path,
            Err(code) => return code,
        };
        match RecoveryFile::invalidate_snapshot(
            std::path::Path::new(&path),
            source_file_id,
            index_count,
            buffer_size,
            Vec::new(),
        ) {
            Ok(()) => GN_OK,
            Err(error) => map_recovery(error),
        }
    })
}

/// Open a valid snapshot for update after checking its source identity.
#[no_mangle]
pub extern "C" fn gn_recovery_open_write(
    out_handle: *mut u64,
    file_path: *const c_char,
    source_file_id: i64,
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
        match RecoveryFile::open_write(std::path::Path::new(&path), source_file_id, Vec::new()) {
            Ok(recovery) => {
                unsafe { *out_handle = insert_recovery(recovery) };
                GN_OK
            }
            Err(error) => map_recovery(error),
        }
    })
}

/// Open a snapshot read-only, whether its valid flag is set or clear.
#[no_mangle]
pub extern "C" fn gn_recovery_open_read(out_handle: *mut u64, file_path: *const c_char) -> i32 {
    ffi_body!({
        let out_handle = match require_out(out_handle) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let path = match cpath(file_path) {
            Ok(path) => path,
            Err(code) => return code,
        };
        match RecoveryFile::open_read(std::path::Path::new(&path)) {
            Ok(recovery) => {
                unsafe { *out_handle = insert_recovery(recovery) };
                GN_OK
            }
            Err(error) => map_recovery(error),
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_is_valid_for(
    handle: u64,
    source_file_id: i64,
    out_valid: *mut i32,
) -> i32 {
    ffi_body!({
        let out_valid = match require_out(out_valid) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        match with_recovery(handle, |recovery| {
            Ok(i32::from(recovery.is_valid_for(source_file_id)))
        }) {
            Ok(valid) => {
                unsafe { *out_valid = valid };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_get_timestamp(handle: u64, out_timestamp: *mut i64) -> i32 {
    ffi_body!({
        let out_timestamp = match require_out(out_timestamp) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        match with_recovery(handle, |recovery| Ok(recovery.timestamp())) {
            Ok(timestamp) => {
                unsafe { *out_timestamp = timestamp };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_get_source_id(handle: u64, out_source_id: *mut i64) -> i32 {
    ffi_body!({
        let out_source_id = match require_out(out_source_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        match with_recovery(handle, |recovery| Ok(recovery.source_file_id())) {
            Ok(source_id) => {
                unsafe { *out_source_id = source_id };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_get_index_count(handle: u64, out_count: *mut i32) -> i32 {
    ffi_body!({
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        match with_recovery(handle, |recovery| Ok(recovery.index_count())) {
            Ok(count) => {
                unsafe { *out_count = count };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_set_index_count(handle: u64, count: i32) -> i32 {
    ffi_body!({
        match with_recovery(handle, |recovery| recovery.set_index_count(count)) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_set_free_index_list(
    handle: u64,
    indexes: *const i32,
    len: u32,
) -> i32 {
    ffi_body!({
        if indexes.is_null() && len > 0 {
            return illegal("null out pointer");
        }
        let values: Vec<i32> = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(indexes, len as usize) }.to_vec()
        };
        match with_recovery(handle, |recovery| recovery.set_free_index_list(&values)) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_put_buffer(
    handle: u64,
    id: i32,
    data: *const u8,
    data_len: u32,
) -> i32 {
    ffi_body!({
        if data.is_null() && data_len > 0 {
            return illegal("null out pointer");
        }
        let data = if data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data, data_len as usize) }
        };
        match with_recovery(handle, |recovery| recovery.put_buffer(id, data)) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Two-phase modified-buffer output. `out_found` is always written on success;
/// absent buffers report length zero. A NULL/too-small buffer leaves it untouched.
#[no_mangle]
pub extern "C" fn gn_recovery_get_buffer(
    handle: u64,
    id: i32,
    out_data: *mut u8,
    out_cap: u32,
    out_len: *mut u32,
    out_found: *mut u8,
) -> i32 {
    ffi_body!({
        let out_len = match require_out(out_len) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_found = match require_out(out_found) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if id < 0 {
            return illegal("Bad buffer index");
        }
        let read = with_recovery(handle, |recovery| {
            let mut data = vec![0u8; recovery.buffer_size()];
            let found = recovery.get_buffer(id, &mut data)?;
            Ok((found, data))
        });
        let (found, data) = match read {
            Ok(value) => value,
            Err(code) => return code,
        };
        match found {
            None => unsafe {
                *out_len = 0;
                *out_found = 0;
            },
            Some(stored_id) if stored_id != id => {
                set_err(BAD_MAP, GN_E_IO);
                return GN_E_IO;
            }
            Some(_) => {
                unsafe {
                    *out_len = data.len() as u32;
                    *out_found = 1;
                }
                if !out_data.is_null() && out_cap as usize >= data.len() {
                    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out_data, data.len()) };
                }
            }
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_remove_buffer(handle: u64, id: i32) -> i32 {
    ffi_body!({
        match with_recovery(handle, |recovery| recovery.remove_buffer(id)) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

/// Two-phase source buffer ids in native IntIntHashtable bucket order.
#[no_mangle]
pub extern "C" fn gn_recovery_get_buffer_indexes(
    handle: u64,
    out_indexes: *mut i32,
    out_cap: u32,
    out_count: *mut u32,
) -> i32 {
    ffi_body!({
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let indexes = match with_recovery(handle, |recovery| recovery.buffer_indexes()) {
            Ok(indexes) => indexes,
            Err(code) => return code,
        };
        unsafe { *out_count = indexes.len() as u32 };
        if out_indexes.is_null() || (out_cap as usize) < indexes.len() {
            return GN_OK;
        }
        unsafe { std::ptr::copy_nonoverlapping(indexes.as_ptr(), out_indexes, indexes.len()) };
        GN_OK
    })
}

/// Two-phase source free-index list in stored order.
#[no_mangle]
pub extern "C" fn gn_recovery_get_free_index_list(
    handle: u64,
    out_indexes: *mut i32,
    out_cap: u32,
    out_count: *mut u32,
) -> i32 {
    ffi_body!({
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let indexes = match with_recovery(handle, |recovery| recovery.free_index_list()) {
            Ok(indexes) => indexes,
            Err(code) => return code,
        };
        unsafe { *out_count = indexes.len() as u32 };
        if out_indexes.is_null() || (out_cap as usize) < indexes.len() {
            return GN_OK;
        }
        unsafe { std::ptr::copy_nonoverlapping(indexes.as_ptr(), out_indexes, indexes.len()) };
        GN_OK
    })
}

/// Two-phase packed NUL-terminated user-parameter names, excluding `~RF.` keys.
#[no_mangle]
pub extern "C" fn gn_recovery_get_user_params(
    handle: u64,
    out_names: *mut c_char,
    out_cap: u32,
    out_bytes: *mut u32,
    out_count: *mut u32,
) -> i32 {
    ffi_body!({
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let names = match with_recovery(handle, |recovery| recovery.user_parameter_names()) {
            Ok(names) => names,
            Err(code) => return code,
        };
        let total: usize = names.iter().map(|name| name.len() + 1).sum();
        unsafe {
            *out_bytes = total as u32;
            *out_count = names.len() as u32;
        }
        if out_names.is_null() || (out_cap as usize) < total {
            return GN_OK;
        }
        let mut offset = 0usize;
        for name in &names {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    out_names.add(offset) as *mut u8,
                    name.len(),
                );
                *out_names.add(offset + name.len()) = 0;
            }
            offset += name.len() + 1;
        }
        GN_OK
    })
}

/// Two-phase packed NUL-terminated names of every parameter, including reserved keys.
#[no_mangle]
pub extern "C" fn gn_recovery_get_parameter_names(
    handle: u64,
    out_names: *mut c_char,
    out_cap: u32,
    out_bytes: *mut u32,
    out_count: *mut u32,
) -> i32 {
    ffi_body!({
        let out_bytes = match require_out(out_bytes) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_count = match require_out(out_count) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let names = match with_recovery(handle, |recovery| recovery.parameter_names()) {
            Ok(names) => names,
            Err(code) => return code,
        };
        let total: usize = names.iter().map(|name| name.len() + 1).sum();
        unsafe {
            *out_bytes = total as u32;
            *out_count = names.len() as u32;
        }
        if out_names.is_null() || (out_cap as usize) < total {
            return GN_OK;
        }
        let mut offset = 0usize;
        for name in &names {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    out_names.add(offset) as *mut u8,
                    name.len(),
                );
                *out_names.add(offset + name.len()) = 0;
            }
            offset += name.len() + 1;
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_get_user_param(
    handle: u64,
    name: *const c_char,
    out_value: *mut i32,
) -> i32 {
    ffi_body!({
        let out_value = match require_out(out_value) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let name = match cpath(name) {
            Ok(name) => name,
            Err(code) => return code,
        };
        match with_recovery(handle, |recovery| recovery.get_user_parameter(&name)) {
            Ok(Some(value)) => {
                unsafe { *out_value = value };
                GN_OK
            }
            Ok(None) => {
                set_err("No such element", GN_E_NO_SUCH_ELEMENT);
                GN_E_NO_SUCH_ELEMENT
            }
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_set_user_param(handle: u64, name: *const c_char, value: i32) -> i32 {
    ffi_body!({
        let name = match cpath(name) {
            Ok(name) => name,
            Err(code) => return code,
        };
        match with_recovery(handle, |recovery| recovery.set_user_parameter(&name, value)) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_clear_user_params(handle: u64) -> i32 {
    ffi_body!({
        match with_recovery(handle, |recovery| recovery.clear_user_parameters()) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

#[no_mangle]
pub extern "C" fn gn_recovery_set_parameter_order(
    handle: u64,
    names: *const c_char,
    count: u32,
) -> i32 {
    ffi_body!({
        let names = match packed_names(names, count) {
            Ok(names) => names,
            Err(code) => return code,
        };
        match with_recovery(handle, |recovery| {
            recovery.set_parameter_order(names);
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(code) => code,
        }
    })
}

fn close_recovery(handle: u64, monitor: *const GnMonitor, cancellable: bool) -> i32 {
    ffi_body!({
        if let Err(code) = lookup_cell(handle) {
            return code;
        }
        if unsafe { monitor_cancelled(monitor) } {
            set_err("cancelled", GN_E_CANCELLED);
            return GN_E_CANCELLED;
        }
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(handle) as usize) {
                Some(slot) if slot.gen == handle_gen(handle) && !slot.closed => {
                    slot.closed = true;
                    slot.recovery.as_ref().map(Arc::clone)
                }
                Some(slot) if slot.gen == handle_gen(handle) => None,
                _ => return bad_handle(),
            }
        };
        let cell = match cell {
            Some(cell) => cell,
            None => return closed(),
        };
        let mut recovery = lock_recovery(&cell);
        let result = if cancellable {
            recovery.close_with_cancel(&|| unsafe { monitor_cancelled(monitor) })
        } else {
            recovery.close()
        };
        let code = match result {
            Ok(()) => GN_OK,
            Err(error) => map_recovery(error),
        };
        drop(recovery);
        if code != GN_OK {
            // A failed/uncertain publication must remain retryable on the same
            // RecoveryFile, whose invalidation protocol owns the retry.
            let mut table = write_handles();
            if let Some(slot) = table.slots.get_mut(slot_index(handle) as usize) {
                if slot.gen == handle_gen(handle) {
                    slot.closed = false;
                }
            }
        }
        code
    })
}

/// Persist and publish the snapshot. Cancellation is checked before close only.
#[no_mangle]
pub extern "C" fn gn_recovery_close(handle: u64, monitor: *const GnMonitor) -> i32 {
    close_recovery(handle, monitor, false)
}

/// Persist and publish while checking cancellation during map/free finalization.
#[no_mangle]
pub extern "C" fn gn_recovery_close_cancellable(handle: u64, monitor: *const GnMonitor) -> i32 {
    close_recovery(handle, monitor, true)
}

/// Idempotently release a recovery handle.
#[no_mangle]
pub extern "C" fn gn_recovery_dispose(handle: u64) -> i32 {
    ffi_body!({
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(handle) as usize) {
                Some(slot) if slot.gen == handle_gen(handle) => {
                    slot.closed = true;
                    slot.recovery.take()
                }
                _ => None,
            }
        };
        drop(cell);
        GN_OK
    })
}

/// Validate/stage the snapshot and apply it to `bm`.
///
/// Lock order is fixed: recovery handle -> Bm handle. The Bm handle is resolved
/// only after the recovery lock is held; no Bm entry point calls back into the
/// recovery table. Any panic after publication starts also poisons the Bm.
#[no_mangle]
pub extern "C" fn gn_recovery_apply(
    recovery_handle: u64,
    bm_handle: u64,
    monitor: *const GnMonitor,
) -> i32 {
    ffi_body!({
        let recovery_cell = match lookup_cell(recovery_handle) {
            Ok(cell) => cell,
            Err(code) => return code,
        };
        let mut recovery = lock_recovery(&recovery_cell);
        if let Err(code) = revalidate_recovery(recovery_handle) {
            return code;
        }
        let bm_cell = match super::ffi_bmgr::lookup_cell(bm_handle) {
            Ok(cell) => cell,
            Err(code) => return code,
        };
        let mut bm = super::ffi_bmgr::lock_bm(&bm_cell);
        if bm.is_disposed() {
            set_err("buffer manager is closed", GN_E_CLOSED);
            return GN_E_CLOSED;
        }
        let cancel = || unsafe { monitor_cancelled(monitor) };
        let code = match catch_unwind(AssertUnwindSafe(|| recovery.apply_to_bm(&mut bm, &cancel))) {
            Ok(result) => match result {
                Ok(()) => GN_OK,
                Err(error) => map_bm(error),
            },
            Err(_) => {
                bm.set_corrupted_state();
                set_err("panic", GN_E_INTERNAL);
                GN_E_INTERNAL
            }
        };
        // Design §7: a failed FFI apply disposes the Bm handle. Drop both
        // per-handle guards first; dispose reacquires the Bm handle lock.
        drop(bm);
        drop(recovery);
        if code != GN_OK {
            super::ffi_bmgr::gn_bmgr_dispose(bm_handle);
        }
        code
    })
}

/// Select and apply the newest valid snapshot beside a source buffer file.
///
/// Probes `snapshotA.grf` / `snapshotB.grf` in `directory`, compares their
/// embedded `~RF.Timestamp` values (never the file mtime) and applies the
/// winner through the same staging/publication path as `gn_recovery_apply`.
/// The selected snapshot and its change set are kept; the loser pair is
/// removed best effort (a cleanup failure is reported through `gn_last_error`
/// while the call still returns `GN_OK`). When both valid snapshots carry the
/// same timestamp nothing is applied: both pairs are removed best effort and
/// the call succeeds with `out_slot = 2`, mirroring
/// `RecoveryMgr.getRecoveryFile:274-284` + `RecoveryMgr.java:99-106`.
///
/// `require_change_set != 0` requires `changeA.grf` / `changeB.grf` for the
/// selected slot to exist; the change-set *content* stays Java-owned.
///
/// Errors: `GN_E_ILLEGAL_ARG` for NULL out pointers / path, `GN_E_BAD_HANDLE`
/// for an unknown Bm handle, `GN_E_CLOSED` for a disposed manager,
/// `GN_E_ILLEGAL_STATE` for an open transaction,
/// `GN_E_IO` when no valid candidate exists or a required change set is
/// missing, `GN_E_CANCELLED` for a cancelled monitor. An apply failure poisons
/// and disposes the Bm handle exactly like `gn_recovery_apply`.
#[no_mangle]
pub extern "C" fn gn_recovery_restore(
    bm_handle: u64,
    directory: *const c_char,
    source_file_id: i64,
    require_change_set: u8,
    out_slot: *mut u8,
    out_timestamp: *mut i64,
    monitor: *const GnMonitor,
) -> i32 {
    ffi_body!({
        let out_slot = match require_out(out_slot) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_timestamp = match require_out(out_timestamp) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let directory = match cpath(directory) {
            Ok(path) => path,
            Err(code) => return code,
        };
        // Only the Bm handle is locked here; this call never touches the
        // global recovery handle table, so no second lock can deadlock.
        let bm_cell = match super::ffi_bmgr::lookup_cell(bm_handle) {
            Ok(cell) => cell,
            Err(code) => return code,
        };
        let mut bm = super::ffi_bmgr::lock_bm(&bm_cell);
        if bm.is_disposed() {
            set_err("buffer manager is closed", GN_E_CLOSED);
            return GN_E_CLOSED;
        }
        let cancel = || unsafe { monitor_cancelled(monitor) };
        let result = catch_unwind(AssertUnwindSafe(|| {
            super::recovery::restore_from_pair(
                &mut bm,
                std::path::Path::new(&directory),
                source_file_id,
                require_change_set != 0,
                &cancel,
            )
        }));
        let code = match result {
            Ok(Ok(report)) => {
                unsafe {
                    *out_slot = report.selected as u8;
                    *out_timestamp = report.timestamp;
                }
                if let Some(message) = report.cleanup_error {
                    set_err(
                        &format!("Recovered {} pages, but {message}", report.pages_applied),
                        GN_OK,
                    );
                }
                GN_OK
            }
            Ok(Err(error)) => map_bm(error),
            Err(_) => {
                bm.set_corrupted_state();
                set_err("panic", GN_E_INTERNAL);
                GN_E_INTERNAL
            }
        };
        // Selection/gate failures leave the manager usable; only a poisoned
        // manager (failed apply or panic) is disposed, as in `gn_recovery_apply`.
        let corrupted = bm.is_corrupted();
        drop(bm);
        if code != GN_OK && corrupted {
            super::ffi_bmgr::gn_bmgr_dispose(bm_handle);
        }
        code
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ffi_bfile::{GnBuf, GnMonitor};
    use crate::db::ffi_bmgr::{
        gn_bmgr_dispose, gn_bmgr_get_allocated_count, gn_bmgr_get_buffer, gn_bmgr_get_buffer_size,
        gn_bmgr_get_free_count, gn_bmgr_get_free_indexes, gn_bmgr_is_corrupted,
        gn_bmgr_modified_since_snapshot, gn_bmgr_open, gn_bmgr_release_buffer,
    };
    use crate::{GN_E_ILLEGAL_ARG, GN_OK};
    use std::ffi::{c_void, CStr, CString};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    thread_local! {
        static LOOKUP_GATE: std::cell::RefCell<Option<Arc<(Mutex<u8>, Condvar)>>> =
            const { std::cell::RefCell::new(None) };
    }

    type LookupGate = (Mutex<u8>, Condvar);

    pub(super) fn pause_at_recovery_lookup() {
        LOOKUP_GATE.with(|slot| {
            if let Some(gate) = slot.borrow().as_ref() {
                let (lock, cv) = &**gate;
                let mut state = lock.lock().unwrap();
                *state = 1;
                cv.notify_all();
                while *state != 2 {
                    state = cv.wait(state).unwrap();
                }
            }
        });
    }

    fn lookup_gate() -> Arc<LookupGate> {
        let gate = Arc::new((Mutex::new(0), Condvar::new()));
        LOOKUP_GATE.with(|slot| *slot.borrow_mut() = Some(Arc::clone(&gate)));
        gate
    }

    fn await_lookup(gate: &LookupGate) {
        let (lock, cv) = gate;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while *state == 0 {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                left > Duration::ZERO,
                "worker did not reach recovery lookup"
            );
            let (next, _) = cv.wait_timeout(state, left).unwrap();
            state = next;
        }
        assert_eq!(*state, 1);
    }

    fn release_lookup(gate: &LookupGate) {
        let (lock, cv) = gate;
        *lock.lock().unwrap() = 2;
        cv.notify_all();
        LOOKUP_GATE.with(|slot| *slot.borrow_mut() = None);
    }

    const SOURCE_ID: i64 = 0x1122_3344_5566_7788;
    const BS: usize = 1019;
    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn new(tag: &str) -> Self {
            Self(std::env::temp_dir().join(format!(
                "gn_recovery_ffi_{}_{}_{}_{}.grf",
                tag,
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }

        fn c_string(&self) -> CString {
            CString::new(self.0.to_string_lossy().as_bytes()).unwrap()
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn last_error() -> String {
        unsafe { CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    fn write_snapshot(file: &TempFile) -> u64 {
        let mut handle = 0;
        assert_eq!(
            gn_recovery_create_write(
                &mut handle,
                file.c_string().as_ptr(),
                SOURCE_ID,
                6,
                BS as i32,
            ),
            GN_OK,
            "{}",
            last_error()
        );
        assert_ne!(handle, 0);
        let payload = vec![0x55; BS];
        assert_eq!(
            gn_recovery_put_buffer(handle, 5, payload.as_ptr(), BS as u32),
            GN_OK
        );
        let payload = vec![0x11; BS];
        assert_eq!(
            gn_recovery_put_buffer(handle, 1, payload.as_ptr(), BS as u32),
            GN_OK
        );
        let free = [0, 3];
        assert_eq!(
            gn_recovery_set_free_index_list(handle, free.as_ptr(), free.len() as u32),
            GN_OK
        );
        assert_eq!(gn_recovery_set_index_count(handle, 6), GN_OK);
        let alpha = CString::new("alpha").unwrap();
        let zeta = CString::new("zeta").unwrap();
        assert_eq!(gn_recovery_set_user_param(handle, alpha.as_ptr(), 7), GN_OK);
        assert_eq!(gn_recovery_set_user_param(handle, zeta.as_ptr(), 9), GN_OK);
        assert_eq!(
            gn_recovery_set_parameter_order(handle, b"zeta\0alpha\0".as_ptr().cast(), 2),
            GN_OK
        );
        handle
    }

    fn create_snapshot(file: &TempFile) -> u64 {
        let handle = write_snapshot(file);
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_OK);
        handle
    }

    #[test]
    fn invalidate_export_replaces_valid_snapshot_with_durable_invalid_file() {
        let file = TempFile::new("invalidate-export");
        let handle = create_snapshot(&file);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
        assert_eq!(
            gn_recovery_invalidate(file.c_string().as_ptr(), SOURCE_ID, 3, BS as i32),
            GN_OK
        );
        let mut invalid = 0;
        assert_eq!(
            gn_recovery_open_read(&mut invalid, file.c_string().as_ptr()),
            GN_OK
        );
        let mut valid = 1;
        assert_eq!(
            gn_recovery_is_valid_for(invalid, SOURCE_ID, &mut valid),
            GN_OK
        );
        assert_eq!(valid, 0);
        let mut count = -1;
        assert_eq!(gn_recovery_get_index_count(invalid, &mut count), GN_OK);
        assert_eq!(count, 3);
        assert_eq!(gn_recovery_close(invalid, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_dispose(invalid), GN_OK);
    }

    fn open_bm(buffer_size: i32) -> u64 {
        let mut handle = 0;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), buffer_size, 64 * 1024, 10, &mut handle,),
            GN_OK
        );
        handle
    }

    fn prepare_populated_bm(bm: u64) {
        for expected in 0..6 {
            let mut data = vec![0xa0 + expected as u8; BS];
            let mut buf = GnBuf {
                id: 0,
                empty: 0,
                dirty: 1,
                _pad: [0; 2],
                data: data.as_mut_ptr(),
                data_len: BS as u32,
            };
            let mut id = -1;
            assert_eq!(
                crate::db::ffi_bmgr::gn_bmgr_create_buffer(bm, &mut buf, &mut id),
                GN_OK
            );
            assert_eq!(id, expected);
            data.fill(0xa0 + expected as u8);
            assert_eq!(gn_bmgr_release_buffer(bm, id, &buf, 1, 0), GN_OK);
        }
        let mut checkpointed = 0;
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_checkpoint(bm, &mut checkpointed),
            GN_OK
        );
        assert_eq!(checkpointed, 1);
    }

    fn bm_observable_state(bm: u64) -> String {
        let mut allocated = -1;
        let mut free_count = -1;
        let mut mods = -1;
        let mut changed = 255u8;
        let mut modified = 255u8;
        let mut undo = -1;
        let mut redo = -1;
        let mut checkpointed = 255u8;
        let mut free_len = 0;
        assert_eq!(gn_bmgr_get_allocated_count(bm, &mut allocated), GN_OK);
        assert_eq!(gn_bmgr_get_free_count(bm, &mut free_count), GN_OK);
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_get_mod_count(bm, &mut mods),
            GN_OK
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_is_changed(bm, &mut changed),
            GN_OK
        );
        assert_eq!(gn_bmgr_modified_since_snapshot(bm, &mut modified), GN_OK);
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_get_undo_count(bm, &mut undo),
            GN_OK
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_get_redo_count(bm, &mut redo),
            GN_OK
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_at_checkpoint(bm, &mut checkpointed),
            GN_OK
        );
        assert_eq!(
            gn_bmgr_get_free_indexes(bm, std::ptr::null_mut(), 0, &mut free_len),
            GN_OK
        );
        let mut free = vec![0i32; free_len as usize];
        assert_eq!(
            gn_bmgr_get_free_indexes(bm, free.as_mut_ptr(), free_len, &mut free_len),
            GN_OK
        );
        let mut buffers = Vec::new();
        for id in 0..8 {
            let mut data = vec![0u8; BS];
            let mut out_id = -1;
            let mut empty = 1;
            let mut dirty = 0;
            let mut buf = GnBuf {
                id,
                empty: 0,
                dirty: 0,
                _pad: [0; 2],
                data: data.as_mut_ptr(),
                data_len: BS as u32,
            };
            let rc = gn_bmgr_get_buffer(bm, id, &mut buf, &mut out_id, &mut empty, &mut dirty);
            if rc == GN_OK {
                assert_eq!(gn_bmgr_release_buffer(bm, out_id, &buf, 0, 0), GN_OK);
            }
            buffers.push((id, rc, data));
        }
        format!("allocated={allocated} free_count={free_count} free={free:?} mods={mods} changed={changed} modified={modified} undo={undo} redo={redo} checkpointed={checkpointed} buffers={buffers:?}")
    }

    fn assert_bm_buffer(bm: u64, id: i32, expected: u8) {
        let mut data = vec![0u8; BS];
        let mut out_id = -1;
        let mut empty = 1;
        let mut dirty = 0;
        let mut buf = GnBuf {
            id,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: BS as u32,
        };
        assert_eq!(
            gn_bmgr_get_buffer(bm, id, &mut buf, &mut out_id, &mut empty, &mut dirty),
            GN_OK
        );
        assert_eq!(data, vec![expected; BS]);
        assert_eq!(gn_bmgr_release_buffer(bm, out_id, &buf, 0, 0), GN_OK);
    }

    #[test]
    fn ffi_create_read_update_params_close_and_reopen_roundtrip() {
        let file = TempFile::new("roundtrip");
        let write = create_snapshot(&file);
        assert_eq!(gn_recovery_dispose(write), GN_OK);

        let mut read = 0;
        assert_eq!(
            gn_recovery_open_read(&mut read, file.c_string().as_ptr()),
            GN_OK
        );
        let mut valid = 0;
        assert_eq!(gn_recovery_is_valid_for(read, SOURCE_ID, &mut valid), GN_OK);
        assert_eq!(valid, 1);
        assert_eq!(
            gn_recovery_is_valid_for(read, SOURCE_ID + 1, &mut valid),
            GN_OK
        );
        assert_eq!(valid, 0);
        let mut source = 0;
        let mut count = 0;
        let mut timestamp = 0;
        assert_eq!(gn_recovery_get_source_id(read, &mut source), GN_OK);
        assert_eq!(source, SOURCE_ID);
        assert_eq!(gn_recovery_get_index_count(read, &mut count), GN_OK);
        assert_eq!(count, 6);
        assert_eq!(gn_recovery_get_timestamp(read, &mut timestamp), GN_OK);
        assert!(timestamp > 0);

        let mut len = u32::MAX;
        let mut found = 0;
        assert_eq!(
            gn_recovery_get_buffer(read, 5, std::ptr::null_mut(), 0, &mut len, &mut found,),
            GN_OK
        );
        assert_eq!((len, found), (BS as u32, 1));
        let mut tiny = [0u8; 1];
        assert_eq!(
            gn_recovery_get_buffer(read, 5, tiny.as_mut_ptr(), 1, &mut len, &mut found),
            GN_OK
        );
        assert_eq!((len, found, tiny), (BS as u32, 1, [0]));
        let mut data = [0u8; BS];
        assert_eq!(
            gn_recovery_get_buffer(read, 5, data.as_mut_ptr(), BS as u32, &mut len, &mut found),
            GN_OK
        );
        assert_eq!((len, found), (BS as u32, 1));
        assert_eq!(data, [0x55; BS]);
        assert_eq!(
            gn_recovery_get_buffer(read, 2, data.as_mut_ptr(), BS as u32, &mut len, &mut found),
            GN_OK
        );
        assert_eq!((len, found), (0, 0));

        let mut bytes = 0;
        let mut names = 0;
        assert_eq!(
            gn_recovery_get_user_params(read, std::ptr::null_mut(), 0, &mut bytes, &mut names),
            GN_OK
        );
        assert_eq!((bytes, names), (11, 2));
        let mut packed = vec![0u8; bytes as usize];
        assert_eq!(
            gn_recovery_get_user_params(
                read,
                packed.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
                &mut names,
            ),
            GN_OK
        );
        assert_eq!(packed, b"zeta\0alpha\0");
        let mut value = 0;
        assert_eq!(
            gn_recovery_get_user_param(read, b"alpha\0".as_ptr().cast(), &mut value),
            GN_OK
        );
        assert_eq!(value, 7);
        assert_eq!(
            gn_recovery_get_user_param(read, b"missing\0".as_ptr().cast(), &mut value),
            GN_E_NO_SUCH_ELEMENT
        );
        assert_eq!(gn_recovery_remove_buffer(read, 5), GN_E_IO);
        assert_eq!(last_error(), "Version file is read-only");
        assert_eq!(gn_recovery_close(read, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_close(read, std::ptr::null()), GN_E_CLOSED);
        assert_eq!(gn_recovery_dispose(read), GN_OK);
        assert_eq!(
            gn_recovery_get_index_count(read, &mut count),
            GN_E_BAD_HANDLE
        );

        let mut update = 0;
        assert_eq!(
            gn_recovery_open_write(&mut update, file.c_string().as_ptr(), SOURCE_ID),
            GN_OK
        );
        assert_eq!(gn_recovery_remove_buffer(update, 5), GN_OK);
        let payload = vec![0x33; BS];
        assert_eq!(
            gn_recovery_put_buffer(update, 2, payload.as_ptr(), BS as u32),
            GN_OK
        );
        assert_eq!(gn_recovery_clear_user_params(update), GN_OK);
        assert_eq!(gn_recovery_close(update, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_dispose(update), GN_OK);

        let mut verify = 0;
        assert_eq!(
            gn_recovery_open_read(&mut verify, file.c_string().as_ptr()),
            GN_OK
        );
        assert_eq!(
            gn_recovery_get_buffer(
                verify,
                2,
                data.as_mut_ptr(),
                BS as u32,
                &mut len,
                &mut found
            ),
            GN_OK
        );
        assert_eq!(data, [0x33; BS]);
        assert_eq!(
            gn_recovery_get_buffer(
                verify,
                5,
                data.as_mut_ptr(),
                BS as u32,
                &mut len,
                &mut found
            ),
            GN_OK
        );
        assert_eq!((len, found), (0, 0));
        assert_eq!(
            gn_recovery_get_user_params(verify, std::ptr::null_mut(), 0, &mut bytes, &mut names),
            GN_OK
        );
        assert_eq!((bytes, names), (0, 0));
        assert_eq!(gn_recovery_dispose(verify), GN_OK);
    }

    fn packed_parameter_names(names: &[&str]) -> Vec<u8> {
        let mut packed = Vec::new();
        for name in names {
            packed.extend_from_slice(name.as_bytes());
            packed.push(0);
        }
        packed
    }

    #[test]
    fn ffi_two_phase_enumeration_preserves_map_free_and_all_parameter_names() {
        let file = TempFile::new("enumerate");
        let handle = write_snapshot(&file);
        let reserved = CString::new("~RF.CustomReserved").unwrap();
        assert_eq!(
            gn_recovery_set_user_param(handle, reserved.as_ptr(), 42),
            GN_OK
        );
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
        let mut handle = 0;
        assert_eq!(
            gn_recovery_open_read(&mut handle, file.c_string().as_ptr()),
            GN_OK
        );

        let mut count = u32::MAX;
        assert_eq!(
            gn_recovery_get_buffer_indexes(handle, std::ptr::null_mut(), 0, &mut count),
            GN_OK
        );
        assert_eq!(count, 2);
        let mut indexes = [0i32; 2];
        assert_eq!(
            gn_recovery_get_buffer_indexes(
                handle,
                indexes.as_mut_ptr(),
                indexes.len() as u32,
                &mut count
            ),
            GN_OK
        );
        assert_eq!(indexes, [1, 5], "map keys use Rust/Java bucket order");

        assert_eq!(
            gn_recovery_get_free_index_list(handle, std::ptr::null_mut(), 0, &mut count),
            GN_OK
        );
        assert_eq!(count, 2);
        let mut free = [0i32; 2];
        assert_eq!(
            gn_recovery_get_free_index_list(
                handle,
                free.as_mut_ptr(),
                free.len() as u32,
                &mut count
            ),
            GN_OK
        );
        assert_eq!(free, [0, 3], "free list retains stored order");

        let mut bytes = 0;
        assert_eq!(
            gn_recovery_get_parameter_names(
                handle,
                std::ptr::null_mut(),
                0,
                &mut bytes,
                &mut count
            ),
            GN_OK
        );
        let expected = [
            "zeta",
            "alpha",
            "~RF.VersionFile",
            "~RF.OrigBufCnt",
            "~RF.SrcIdHi",
            "~RF.SrcIdLow",
            "~RF.BufferCount",
            "~RF.CustomReserved",
            "~RF.FreeListSize",
            "~RF.FreeListIndex",
            "~RF.MapIndex",
            "~RF.TimestampHi",
            "~RF.TimestampLow",
        ];
        assert_eq!(count, expected.len() as u32);
        assert_eq!(bytes, packed_parameter_names(&expected).len() as u32);
        let mut names = vec![0u8; bytes as usize];
        assert_eq!(
            gn_recovery_get_parameter_names(
                handle,
                names.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
                &mut count
            ),
            GN_OK
        );
        assert_eq!(names, packed_parameter_names(&expected));
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_rejects_bad_closed_stale_handles_and_null_outputs() {
        let mut out = 0;
        assert_eq!(gn_recovery_get_index_count(0, &mut out), GN_E_BAD_HANDLE);
        assert_eq!(last_error(), "bad handle");
        assert_eq!(gn_recovery_dispose(0), GN_OK);
        let cancelled_monitor = GnMonitor {
            is_cancelled: Some(cancel_immediately),
            ctx: std::ptr::null_mut(),
        };
        assert_eq!(
            gn_recovery_close(0, &cancelled_monitor),
            GN_E_BAD_HANDLE,
            "handle errors take precedence over monitor cancellation"
        );
        assert_eq!(
            gn_recovery_get_index_count(0, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "null out pointer");

        let file = TempFile::new("handles");
        let handle = write_snapshot(&file);
        let stale = ((handle >> 32) << 32) | ((handle as u32).wrapping_add(1) as u64);
        assert_eq!(
            gn_recovery_get_index_count(stale, &mut out),
            GN_E_BAD_HANDLE
        );
        assert_eq!(
            gn_recovery_get_index_count(handle, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_recovery_put_buffer(handle, 0, std::ptr::null(), BS as u32),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_recovery_put_buffer(handle, 0, [0u8; BS].as_ptr(), (BS - 1) as u32),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "Bad buffer size");
        assert_eq!(
            gn_recovery_set_free_index_list(handle, std::ptr::null(), 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_recovery_set_parameter_order(handle, std::ptr::null(), 1),
            GN_E_ILLEGAL_ARG
        );
        let monitor = GnMonitor {
            is_cancelled: Some(cancel_immediately),
            ctx: std::ptr::null_mut(),
        };
        assert_eq!(gn_recovery_close(handle, &monitor), GN_E_CANCELLED);
        assert_eq!(gn_recovery_get_index_count(handle, &mut out), GN_OK);
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_get_index_count(handle, &mut out), GN_E_CLOSED);
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_E_CLOSED);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
        assert_eq!(
            gn_recovery_get_index_count(handle, &mut out),
            GN_E_BAD_HANDLE
        );
    }

    #[test]
    fn ffi_second_call_on_recovery_handle_waits_for_the_first() {
        let file = TempFile::new("queue");
        let handle = write_snapshot(&file);
        let cell = lookup_cell(handle).unwrap();
        let guard = lock_recovery(&cell);
        let finished = Arc::new(AtomicBool::new(false));
        let finished_in_thread = Arc::clone(&finished);
        let queued = std::thread::spawn(move || {
            let mut count = 0;
            let rc = gn_recovery_get_index_count(handle, &mut count);
            finished_in_thread.store(true, Ordering::SeqCst);
            rc
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!finished.load(Ordering::SeqCst));
        drop(guard);
        assert_eq!(queued.join().unwrap(), GN_OK);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_apply_success_reconciles_complete_populated_target_state() {
        let file = TempFile::new("apply-success");
        let snapshot = create_snapshot(&file);
        assert_eq!(gn_recovery_dispose(snapshot), GN_OK);
        let mut recovery = 0;
        assert_eq!(
            gn_recovery_open_read(&mut recovery, file.c_string().as_ptr()),
            GN_OK
        );
        let bm = open_bm(1024);
        prepare_populated_bm(bm);
        let mut modified = 1;
        assert_eq!(gn_bmgr_modified_since_snapshot(bm, &mut modified), GN_OK);
        assert_eq!(modified, 1);
        assert_eq!(gn_recovery_apply(recovery, bm, std::ptr::null()), GN_OK);
        assert_bm_buffer(bm, 1, 0x11);
        assert_bm_buffer(bm, 5, 0x55);
        assert_bm_buffer(bm, 2, 0xa2);
        let mut free_len = 0;
        assert_eq!(
            gn_bmgr_get_free_indexes(bm, std::ptr::null_mut(), 0, &mut free_len),
            GN_OK
        );
        assert_eq!(free_len, 2);
        let mut free = [0i32; 2];
        assert_eq!(
            gn_bmgr_get_free_indexes(bm, free.as_mut_ptr(), 2, &mut free_len),
            GN_OK
        );
        assert_eq!(free, [0, 3]);
        let mut allocated = -1;
        let mut corrupted = 255u8;
        let mut changed = 255u8;
        let mut checkpointed = 255u8;
        let mut undo = -1;
        let mut redo = -1;
        assert_eq!(gn_bmgr_get_allocated_count(bm, &mut allocated), GN_OK);
        assert_eq!(allocated, 4);
        assert_eq!(gn_bmgr_modified_since_snapshot(bm, &mut modified), GN_OK);
        assert_eq!(modified, 0);
        assert_eq!(gn_bmgr_is_corrupted(bm, &mut corrupted), GN_OK);
        assert_eq!(corrupted, 0);
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_is_changed(bm, &mut changed),
            GN_OK
        );
        assert_eq!(changed, 0);
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_at_checkpoint(bm, &mut checkpointed),
            GN_OK
        );
        assert_eq!(checkpointed, 1);
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_get_undo_count(bm, &mut undo),
            GN_OK
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_get_redo_count(bm, &mut redo),
            GN_OK
        );
        assert_eq!((undo, redo), (0, 0));
        let mut data = vec![0u8; BS];
        let mut buf = GnBuf {
            id: 0,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: BS as u32,
        };
        let mut id = -1;
        let mut empty = 1;
        let mut dirty = 0;
        assert_eq!(
            gn_bmgr_get_buffer(bm, 0, &mut buf, &mut id, &mut empty, &mut dirty),
            GN_E_IO
        );
        assert_eq!(gn_bmgr_dispose(bm), GN_OK);
        assert_eq!(gn_recovery_dispose(recovery), GN_OK);
    }

    #[test]
    fn ffi_failed_apply_disposes_bm_after_releasing_locks() {
        let mut corrupted = 255u8;
        let file = TempFile::new("cancel");
        let snapshot = create_snapshot(&file);
        assert_eq!(gn_recovery_dispose(snapshot), GN_OK);
        let mut recovery = 0;
        assert_eq!(
            gn_recovery_open_read(&mut recovery, file.c_string().as_ptr()),
            GN_OK
        );
        let bm = open_bm(1024);
        let monitor = GnMonitor {
            is_cancelled: Some(cancel_immediately),
            ctx: std::ptr::null_mut(),
        };
        assert_eq!(gn_recovery_apply(recovery, bm, &monitor), GN_E_CANCELLED);
        assert_eq!(last_error(), "cancelled");
        assert_eq!(gn_bmgr_is_corrupted(bm, &mut corrupted), GN_E_BAD_HANDLE);
        assert_eq!(gn_bmgr_dispose(bm), GN_OK);
        assert_eq!(gn_recovery_dispose(recovery), GN_OK);

        let file = TempFile::new("mismatch");
        let mut handle = 0;
        assert_eq!(
            gn_recovery_create_write(
                &mut handle,
                file.c_string().as_ptr(),
                SOURCE_ID,
                1,
                (BS - 1) as i32,
            ),
            GN_OK
        );
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
        assert_eq!(
            gn_recovery_open_read(&mut recovery, file.c_string().as_ptr()),
            GN_OK
        );
        let bm = open_bm(1024);
        let mut size = 0;
        assert_eq!(gn_bmgr_get_buffer_size(bm, &mut size), GN_OK);
        assert_eq!(size, BS as i32);
        assert_eq!(
            gn_recovery_apply(recovery, bm, std::ptr::null()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(last_error(), "Bad buffer size");
        assert_eq!(gn_bmgr_is_corrupted(bm, &mut corrupted), GN_E_BAD_HANDLE);
        assert_eq!(gn_bmgr_dispose(bm), GN_OK);
        assert_eq!(gn_recovery_dispose(recovery), GN_OK);
    }

    #[test]
    fn ffi_apply_independently_rejects_java_parseable_bad_free_entry() {
        use crate::db::bfile::BufferFile;

        let file = TempFile::new("bad-free");
        let mut snapshot = 0;
        assert_eq!(
            gn_recovery_create_write(
                &mut snapshot,
                file.c_string().as_ptr(),
                SOURCE_ID,
                1,
                BS as i32,
            ),
            GN_OK
        );
        let free = [0];
        assert_eq!(
            gn_recovery_set_free_index_list(snapshot, free.as_ptr(), 1),
            GN_OK
        );
        assert_eq!(gn_recovery_close(snapshot, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_dispose(snapshot), GN_OK);
        {
            let mut raw = BufferFile::open(&file.0, false).unwrap();
            let node = raw.get_param("~RF.FreeListIndex").unwrap();
            let mut payload = vec![0u8; raw.buffer_size()];
            raw.get_buffer(node, &mut payload).unwrap();
            payload[4..8].copy_from_slice(&999i32.to_be_bytes());
            raw.put_buffer(node, node, false, Some(&payload)).unwrap();
            raw.close().unwrap();
        }
        let mut recovery = 0;
        assert_eq!(
            gn_recovery_open_read(&mut recovery, file.c_string().as_ptr()),
            GN_OK,
            "the Java-compatible parser accepts the historical entry value"
        );
        let bm = open_bm(1024);
        prepare_populated_bm(bm);
        let before = bm_observable_state(bm);
        assert_eq!(gn_recovery_apply(recovery, bm, std::ptr::null()), GN_E_IO);
        assert_eq!(last_error(), "Recovery file is corrupt - bad free list");
        let mut allocated = -1;
        assert_eq!(
            gn_bmgr_get_allocated_count(bm, &mut allocated),
            GN_E_BAD_HANDLE
        );
        let mut data = vec![0u8; BS];
        let mut buf = GnBuf {
            id: 0,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: BS as u32,
        };
        let mut ok = 0u8;
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_create_buffer(bm, &mut buf, &mut allocated),
            GN_E_BAD_HANDLE
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_undo(bm, 1, &mut ok),
            GN_E_BAD_HANDLE
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_redo(bm, &mut ok),
            GN_E_BAD_HANDLE
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_set_max_undos(bm, 1),
            GN_E_BAD_HANDLE
        );
        assert_eq!(
            crate::db::ffi_bmgr::gn_bmgr_clear_checkpoints(bm),
            GN_E_BAD_HANDLE
        );
        assert!(before.contains("allocated=6"));
        assert!(before.contains("modified=1"));
        assert_eq!(gn_bmgr_dispose(bm), GN_OK);
        assert_eq!(gn_recovery_dispose(recovery), GN_OK);
    }

    #[test]
    fn ffi_apply_rejects_bad_map_without_publishing_bm_state() {
        use crate::db::bfile::BufferFile;

        let file = TempFile::new("bad-map");
        let snapshot = create_snapshot(&file);
        assert_eq!(gn_recovery_dispose(snapshot), GN_OK);
        {
            let mut raw = BufferFile::open(&file.0, false).unwrap();
            let map = raw.get_param("~RF.MapIndex").unwrap();
            let mut payload = vec![0u8; raw.buffer_size()];
            raw.get_buffer(map, &mut payload).unwrap();
            // Keep the map structurally valid but make its source id disagree
            // with the stored buffer prefix. The parser must accept it; apply
            // independently rejects it before publishing any Bm state.
            payload[4..8].copy_from_slice(&2i32.to_be_bytes());
            raw.put_buffer(map, map, false, Some(&payload)).unwrap();
            raw.close().unwrap();
        }
        let mut recovery = 0;
        assert_eq!(
            gn_recovery_open_read(&mut recovery, file.c_string().as_ptr()),
            GN_OK
        );
        let bm = open_bm(1024);
        prepare_populated_bm(bm);
        let before = bm_observable_state(bm);
        assert_eq!(gn_recovery_apply(recovery, bm, std::ptr::null()), GN_E_IO);
        assert_eq!(last_error(), "Recovery file is corrupt - bad buffer map");
        let mut allocated = -1;
        assert_eq!(
            gn_bmgr_get_allocated_count(bm, &mut allocated),
            GN_E_BAD_HANDLE
        );
        assert!(before.contains("allocated=6"));
        assert!(before.contains("checkpointed=1"));
        assert_eq!(gn_bmgr_dispose(bm), GN_OK);
        assert_eq!(gn_recovery_dispose(recovery), GN_OK);
    }

    #[test]
    fn ffi_reused_slot_and_wraparound_never_alias_old_handles() {
        use crate::db::recovery::RecoveryFile;

        let file = TempFile::new("slot-reuse");
        let path = std::path::Path::new(&file.0);
        let mut table = Table::default();
        let old = table.insert(
            0,
            RecoveryFile::create(path, SOURCE_ID, 6, BS as i32, Vec::new()).unwrap(),
        );
        table.next_index = 1;
        table.slots[0].recovery = None;
        let new = table.insert(
            0,
            RecoveryFile::create(path, SOURCE_ID, 7, BS as i32, Vec::new()).unwrap(),
        );
        assert_ne!(new, old);
        assert_eq!(handle_gen(new), 2);
        assert_eq!(table.lookup(old).unwrap_err(), GN_E_BAD_HANDLE);
        let cell = table.lookup(new).unwrap();
        assert_eq!(lock_recovery(&cell).index_count(), 7);
        drop(table);

        table = Table::default();
        table.insert(
            0,
            RecoveryFile::create(path, SOURCE_ID, 6, BS as i32, Vec::new()).unwrap(),
        );
        table.slots[0].gen = u32::MAX;
        let wrapping_old = encode(0, u32::MAX);
        assert!(table.lookup(wrapping_old).is_ok());
        table.slots[0].recovery = None;
        let new = table.insert(
            0,
            RecoveryFile::create(path, SOURCE_ID, 8, BS as i32, Vec::new()).unwrap(),
        );
        assert_eq!(new, encode(0, 1));
        assert_eq!(table.lookup(wrapping_old).unwrap_err(), GN_E_BAD_HANDLE);
        assert_eq!(lock_recovery(&table.lookup(new).unwrap()).index_count(), 8);
    }

    #[test]
    fn ffi_constructor_validity_and_failed_constructors_publish_no_handle() {
        use crate::db::bfile::BufferFile;

        let file = TempFile::new("validity");
        let mut handle = u64::MAX;
        assert_eq!(
            gn_recovery_create_write(
                &mut handle,
                file.c_string().as_ptr(),
                SOURCE_ID,
                6,
                BS as i32
            ),
            GN_OK
        );
        let mut valid = -1;
        assert_eq!(
            gn_recovery_is_valid_for(handle, SOURCE_ID, &mut valid),
            GN_OK
        );
        assert_eq!(valid, 0);
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
        let mut read = 0;
        assert_eq!(
            gn_recovery_open_read(&mut read, file.c_string().as_ptr()),
            GN_OK
        );
        assert_eq!(gn_recovery_is_valid_for(read, SOURCE_ID, &mut valid), GN_OK);
        assert_eq!(valid, 1);
        assert_eq!(gn_recovery_dispose(read), GN_OK);

        // Produce a structurally complete but explicitly invalid snapshot.
        {
            let mut raw = BufferFile::open(&file.0, false).unwrap();
            raw.set_param("~RF.OrigBufCnt", 0).unwrap();
            raw.close().unwrap();
        }
        assert_eq!(
            gn_recovery_open_read(&mut read, file.c_string().as_ptr()),
            GN_OK
        );
        assert_eq!(gn_recovery_is_valid_for(read, SOURCE_ID, &mut valid), GN_OK);
        assert_eq!(valid, 0);
        assert_eq!(gn_recovery_dispose(read), GN_OK);
        let mut rejected = u64::MAX;
        assert_eq!(
            gn_recovery_open_write(&mut rejected, file.c_string().as_ptr(), SOURCE_ID),
            GN_E_IO
        );
        assert_eq!(rejected, u64::MAX);
        assert_eq!(
            gn_recovery_get_index_count(rejected, &mut valid),
            GN_E_BAD_HANDLE
        );

        {
            let mut raw = BufferFile::open(&file.0, false).unwrap();
            raw.set_param("~RF.OrigBufCnt", 1).unwrap();
            raw.close().unwrap();
        }
        let mut update = 0;
        assert_eq!(
            gn_recovery_open_write(&mut update, file.c_string().as_ptr(), SOURCE_ID),
            GN_OK
        );
        assert_eq!(gn_recovery_dispose(update), GN_OK);
        rejected = u64::MAX;
        assert_eq!(
            gn_recovery_open_write(&mut rejected, file.c_string().as_ptr(), SOURCE_ID + 1),
            GN_E_IO
        );
        assert_eq!(rejected, u64::MAX);
        assert_eq!(
            gn_recovery_get_index_count(rejected, &mut valid),
            GN_E_BAD_HANDLE
        );
        let mut verify = 0;
        assert_eq!(
            gn_recovery_open_read(&mut verify, file.c_string().as_ptr()),
            GN_OK
        );
        assert_eq!(
            gn_recovery_is_valid_for(verify, SOURCE_ID, &mut valid),
            GN_OK
        );
        assert_eq!(valid, 1);
        assert_eq!(gn_recovery_dispose(verify), GN_OK);
    }

    #[test]
    fn ffi_failed_constructors_never_publish_their_sentinel_output() {
        let file = TempFile::new("constructor-failures");
        let path = file.c_string();
        let missing = CString::new(format!("{}.missing", file.0.display())).unwrap();
        let mut out = u64::MAX;
        assert_eq!(
            gn_recovery_create_write(&mut out, path.as_ptr(), SOURCE_ID, -1, BS as i32),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(out, u64::MAX);
        let mut count = 0;
        assert_eq!(
            gn_recovery_get_index_count(out, &mut count),
            GN_E_BAD_HANDLE
        );
        assert_eq!(
            gn_recovery_create_write(&mut out, path.as_ptr(), SOURCE_ID, 6, 0),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(out, u64::MAX);
        assert_eq!(gn_recovery_open_read(&mut out, missing.as_ptr()), GN_E_IO);
        assert_eq!(out, u64::MAX);
        let mut source = 0;
        assert_eq!(gn_recovery_get_source_id(out, &mut source), GN_E_BAD_HANDLE);
        assert_eq!(gn_recovery_open_read(&mut out, path.as_ptr()), GN_E_IO);
        assert_eq!(out, u64::MAX);
        assert_eq!(gn_recovery_dispose(out), GN_OK);
    }

    #[test]
    fn ffi_queued_getter_and_apply_revalidate_after_concurrent_close() {
        for apply in [false, true] {
            let file = TempFile::new(if apply {
                "queued-apply"
            } else {
                "queued-getter"
            });
            let snapshot = create_snapshot(&file);
            assert_eq!(gn_recovery_dispose(snapshot), GN_OK);
            let mut recovery = 0;
            assert_eq!(
                gn_recovery_open_read(&mut recovery, file.c_string().as_ptr()),
                GN_OK
            );
            let bm = open_bm(1024);
            let cell = lookup_cell(recovery).unwrap();
            let guard = lock_recovery(&cell);
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let gate = lookup_gate();
                tx.send(Arc::clone(&gate)).unwrap();
                let mut out = -1;
                let rc = if apply {
                    gn_recovery_apply(recovery, bm, std::ptr::null())
                } else {
                    gn_recovery_get_index_count(recovery, &mut out)
                };
                (rc, out)
            });
            let gate = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            await_lookup(&gate);
            let closer = std::thread::spawn(move || gn_recovery_close(recovery, std::ptr::null()));
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !read_handles().slots[slot_index(recovery) as usize].closed {
                assert!(
                    std::time::Instant::now() < deadline,
                    "close did not mark the slot"
                );
                std::thread::yield_now();
            }
            release_lookup(&gate);
            drop(guard);
            assert_eq!(closer.join().unwrap(), GN_OK);
            let (rc, out) = worker.join().unwrap();
            assert_eq!(rc, GN_E_CLOSED);
            if !apply {
                assert_eq!(out, -1);
            }
            let mut corrupted = 255u8;
            assert_eq!(gn_bmgr_is_corrupted(bm, &mut corrupted), GN_OK);
            assert_eq!(
                corrupted, 0,
                "source close must not poison a healthy target"
            );
            assert_eq!(gn_bmgr_dispose(bm), GN_OK);
            assert_eq!(gn_recovery_dispose(recovery), GN_OK);
        }
    }

    #[test]
    fn ffi_cancellable_close_checks_during_map_finalization_and_remains_retryable() {
        let file = TempFile::new("close-cancel-finalization");
        let handle = write_snapshot(&file);
        let checks = AtomicUsize::new(0);
        let monitor = GnMonitor {
            is_cancelled: Some(cancel_on_second_check),
            ctx: &checks as *const AtomicUsize as *mut c_void,
        };
        assert_eq!(
            gn_recovery_close_cancellable(handle, &monitor),
            GN_E_CANCELLED
        );
        assert_eq!(last_error(), "cancelled");
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        let mut count = -1;
        assert_eq!(gn_recovery_get_index_count(handle, &mut count), GN_OK);
        assert_eq!(count, 6);
        assert_eq!(
            gn_recovery_close_cancellable(handle, std::ptr::null()),
            GN_OK
        );
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_failed_close_sync_remains_retryable_and_handle_errors_precede_cancellation() {
        let file = TempFile::new("close-sync");
        let handle = write_snapshot(&file);
        lookup_cell(handle)
            .unwrap()
            .lock()
            .unwrap()
            .fail_close_sync_at(2);
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_E_IO);
        assert_eq!(last_error(), "injected sync failure");
        let mut count = -1;
        assert_eq!(gn_recovery_get_index_count(handle, &mut count), GN_OK);
        assert_eq!(count, 6);
        assert_eq!(gn_recovery_close(handle, std::ptr::null()), GN_OK);
        let monitor = GnMonitor {
            is_cancelled: Some(cancel_immediately),
            ctx: std::ptr::null_mut(),
        };
        assert_eq!(gn_recovery_close(handle, &monitor), GN_E_CLOSED);
        let stale = encode(slot_index(handle), handle_gen(handle).wrapping_add(1));
        assert_eq!(gn_recovery_close(stale, &monitor), GN_E_BAD_HANDLE);
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
        let mut verify = 0;
        assert_eq!(
            gn_recovery_open_read(&mut verify, file.c_string().as_ptr()),
            GN_OK
        );
        let mut valid = 0;
        assert_eq!(
            gn_recovery_is_valid_for(verify, SOURCE_ID, &mut valid),
            GN_OK
        );
        assert_eq!(valid, 1);
        assert_eq!(gn_recovery_dispose(verify), GN_OK);
    }

    #[test]
    fn ffi_argument_table_checks_every_export_and_thread_local_error() {
        let file = TempFile::new("arguments");
        let path = file.c_string();
        let handle = write_snapshot(&file);
        let payload = [0x55u8; BS];
        let oversized = [0x55u8; BS + 1];
        let alpha = CString::new("alpha").unwrap();
        let mut cases: Vec<(&str, i32, Box<dyn FnOnce() -> i32>)> = vec![
            (
                "create null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    gn_recovery_create_write(
                        std::ptr::null_mut(),
                        path.as_ptr(),
                        SOURCE_ID,
                        6,
                        BS as i32,
                    )
                }),
            ),
            (
                "create null path",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut h = 0;
                    gn_recovery_create_write(&mut h, std::ptr::null(), SOURCE_ID, 6, BS as i32)
                }),
            ),
            (
                "create negative count",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut h = 0;
                    gn_recovery_create_write(&mut h, path.as_ptr(), SOURCE_ID, -1, BS as i32)
                }),
            ),
            (
                "create zero size",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut h = 0;
                    gn_recovery_create_write(&mut h, path.as_ptr(), SOURCE_ID, 6, 0)
                }),
            ),
            (
                "create small size",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut h = 0;
                    gn_recovery_create_write(&mut h, path.as_ptr(), SOURCE_ID, 6, 506)
                }),
            ),
            (
                "create huge size",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut h = 0;
                    gn_recovery_create_write(&mut h, path.as_ptr(), SOURCE_ID, 6, i32::MAX)
                }),
            ),
            (
                "open write null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_open_write(std::ptr::null_mut(), path.as_ptr(), SOURCE_ID)),
            ),
            (
                "open write null path",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut h = 0;
                    gn_recovery_open_write(&mut h, std::ptr::null(), SOURCE_ID)
                }),
            ),
            (
                "open read null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_open_read(std::ptr::null_mut(), path.as_ptr())),
            ),
            (
                "open read null path",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut h = 0;
                    gn_recovery_open_read(&mut h, std::ptr::null())
                }),
            ),
            (
                "valid null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_is_valid_for(handle, SOURCE_ID, std::ptr::null_mut())),
            ),
            (
                "timestamp null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_get_timestamp(handle, std::ptr::null_mut())),
            ),
            (
                "source null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_get_source_id(handle, std::ptr::null_mut())),
            ),
            (
                "count null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_get_index_count(handle, std::ptr::null_mut())),
            ),
            (
                "negative index count",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_set_index_count(handle, -1)),
            ),
            (
                "free null list",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_set_free_index_list(handle, std::ptr::null(), 1)),
            ),
            (
                "free negative id",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_set_free_index_list(handle, [-1].as_ptr(), 1)),
            ),
            (
                "free empty null list",
                GN_OK,
                Box::new(|| gn_recovery_set_free_index_list(handle, std::ptr::null(), 0)),
            ),
            (
                "put null data",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_put_buffer(handle, 1, std::ptr::null(), BS as u32)),
            ),
            (
                "put negative id",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_put_buffer(handle, -1, payload.as_ptr(), BS as u32)),
            ),
            (
                "put under size",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_put_buffer(handle, 1, payload.as_ptr(), (BS - 1) as u32)),
            ),
            (
                "put exact size",
                GN_OK,
                Box::new(|| gn_recovery_put_buffer(handle, 1, payload.as_ptr(), BS as u32)),
            ),
            (
                "put over size",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_put_buffer(handle, 1, oversized.as_ptr(), (BS + 1) as u32)),
            ),
            (
                "get null len",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    gn_recovery_get_buffer(
                        handle,
                        1,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                }),
            ),
            (
                "get null found",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut len = 0;
                    gn_recovery_get_buffer(
                        handle,
                        1,
                        std::ptr::null_mut(),
                        0,
                        &mut len,
                        std::ptr::null_mut(),
                    )
                }),
            ),
            (
                "get negative id",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut len = 0;
                    let mut found = 0;
                    gn_recovery_get_buffer(
                        handle,
                        -1,
                        std::ptr::null_mut(),
                        0,
                        &mut len,
                        &mut found,
                    )
                }),
            ),
            (
                "remove negative id",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_remove_buffer(handle, -1)),
            ),
            (
                "params null bytes",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    gn_recovery_get_user_params(
                        handle,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                }),
            ),
            (
                "params null count",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut bytes = 0;
                    gn_recovery_get_user_params(
                        handle,
                        std::ptr::null_mut(),
                        0,
                        &mut bytes,
                        std::ptr::null_mut(),
                    )
                }),
            ),
            (
                "param null name",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    let mut value = 0;
                    gn_recovery_get_user_param(handle, std::ptr::null(), &mut value)
                }),
            ),
            (
                "param null out",
                GN_E_ILLEGAL_ARG,
                Box::new(|| {
                    gn_recovery_get_user_param(handle, alpha.as_ptr(), std::ptr::null_mut())
                }),
            ),
            (
                "set param null name",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_set_user_param(handle, std::ptr::null(), 1)),
            ),
            (
                "order null list",
                GN_E_ILLEGAL_ARG,
                Box::new(|| gn_recovery_set_parameter_order(handle, std::ptr::null(), 1)),
            ),
            (
                "order empty null list",
                GN_OK,
                Box::new(|| gn_recovery_set_parameter_order(handle, std::ptr::null(), 0)),
            ),
            (
                "apply bad recovery",
                GN_E_BAD_HANDLE,
                Box::new(|| gn_recovery_apply(0, 0, std::ptr::null())),
            ),
            (
                "apply bad bm",
                GN_E_BAD_HANDLE,
                Box::new(|| gn_recovery_apply(handle, 0, std::ptr::null())),
            ),
        ];
        for (name, expected, call) in cases.drain(..) {
            assert_eq!(call(), expected, "{name}");
            assert!(
                !last_error().is_empty(),
                "{name} must set thread-local error"
            );
        }
        assert_eq!(gn_recovery_dispose(handle), GN_OK);
    }

    #[test]
    fn ffi_user_params_undersized_probe_is_no_touch_and_empty_result_is_exact() {
        let file = TempFile::new("param-probe");
        let snapshot = create_snapshot(&file);
        assert_eq!(gn_recovery_dispose(snapshot), GN_OK);
        let mut read = 0;
        assert_eq!(
            gn_recovery_open_read(&mut read, file.c_string().as_ptr()),
            GN_OK
        );
        let mut bytes = 0;
        let mut count = 0;
        let mut packed = [0xa5u8; 12];
        assert_eq!(
            gn_recovery_get_user_params(
                read,
                packed.as_mut_ptr().cast(),
                10,
                &mut bytes,
                &mut count
            ),
            GN_OK
        );
        assert_eq!((bytes, count), (11, 2));
        assert_eq!(packed, [0xa5; 12]);
        assert_eq!(gn_recovery_clear_user_params(read), GN_E_IO);
        assert_eq!(gn_recovery_dispose(read), GN_OK);
        let mut update = 0;
        assert_eq!(
            gn_recovery_open_write(&mut update, file.c_string().as_ptr(), SOURCE_ID),
            GN_OK
        );
        assert_eq!(gn_recovery_clear_user_params(update), GN_OK);
        assert_eq!(gn_recovery_close(update, std::ptr::null()), GN_OK);
        assert_eq!(gn_recovery_dispose(update), GN_OK);
        assert_eq!(
            gn_recovery_open_read(&mut read, file.c_string().as_ptr()),
            GN_OK
        );
        assert_eq!(
            gn_recovery_get_user_params(
                read,
                packed.as_mut_ptr().cast(),
                0,
                &mut bytes,
                &mut count
            ),
            GN_OK
        );
        assert_eq!((bytes, count), (0, 0));
        assert_eq!(packed, [0xa5; 12]);
        assert_eq!(gn_recovery_dispose(read), GN_OK);
    }

    unsafe extern "C" fn cancel_immediately(_ctx: *mut c_void) -> i32 {
        1
    }

    unsafe extern "C" fn cancel_on_second_check(ctx: *mut c_void) -> i32 {
        let checks = &*(ctx as *const AtomicUsize);
        i32::from(checks.fetch_add(1, Ordering::SeqCst) >= 1)
    }
}
