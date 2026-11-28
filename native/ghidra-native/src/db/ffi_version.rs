//! `gn_version_handler_*` C ABI for the read-only `.ver.N.gbf` chain.
//!
//! Handles, errors, panic guards and two-phase outputs follow `ffi_recovery`:
//! one generation-numbered slot per handler, one mutex per slot and a
//! thread-local last error. [`VersionHandler`] keeps the logic; this module
//! converts arguments, maps errors and packs outputs. A NULL or too-small
//! output buffer is a size/count query and copies nothing.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::version_file::{OldBuffer, VersionError, VersionHandler};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

const GN_E_IO: i32 = -1;
const GN_E_CLOSED: i32 = -3;
const GN_E_NO_SUCH_ELEMENT: i32 = -5;
const GN_E_FILE_NOT_FOUND: i32 = -8;
const GN_E_BAD_HANDLE: i32 = -100;
const NO_SUCH_ELEMENT: &str = "No such element";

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

/// Map a kernel failure onto the ABI code and publish its verbatim text.
///
/// The four corruption variants carry the §8.6 texts; `CorruptFile` therefore
/// reports `GN_E_IO` with "Corrupt version file". The mapping is total over
/// `VersionError`, so no variant degrades to `GN_E_INTERNAL`.
fn map_version(error: VersionError) -> i32 {
    let code = match &error {
        VersionError::FileNotFound(_) => GN_E_FILE_NOT_FOUND,
        VersionError::Io(_)
        | VersionError::CorruptFile
        | VersionError::BadBufferMap
        | VersionError::BadFreeList
        | VersionError::WrongFileId => GN_E_IO,
        VersionError::IllegalArg(_) | VersionError::BadBufferSize(_) => GN_E_ILLEGAL_ARG,
        VersionError::NoSuchElement(_) => GN_E_NO_SUCH_ELEMENT,
        VersionError::Closed => GN_E_CLOSED,
    };
    set_err(&error.to_string(), code);
    code
}

struct Slot {
    gen: u32,
    handler: Option<Arc<Mutex<VersionHandler>>>,
    closed: bool,
}

#[derive(Default)]
struct Table {
    next_index: u32,
    slots: Vec<Slot>,
}

impl Table {
    fn insert(&mut self, index: u32, handler: VersionHandler) -> u64 {
        let gen = self
            .slots
            .get(index as usize)
            .map_or(0, |slot| slot.gen)
            .wrapping_add(1);
        let gen = if gen == 0 { 1 } else { gen };
        let slot = Slot {
            gen,
            handler: Some(Arc::new(Mutex::new(handler))),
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

    fn lookup(&self, handle: u64) -> Result<Arc<Mutex<VersionHandler>>, i32> {
        match self.slots.get(slot_index(handle) as usize) {
            Some(slot) if slot.gen == handle_gen(handle) => match &slot.handler {
                Some(cell) if !slot.closed => Ok(Arc::clone(cell)),
                Some(_) => Err(closed_error()),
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

fn lock_handler(cell: &Mutex<VersionHandler>) -> MutexGuard<'_, VersionHandler> {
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

fn closed_error() -> i32 {
    set_err("version file is closed", GN_E_CLOSED);
    GN_E_CLOSED
}

fn no_such_element() -> i32 {
    set_err(NO_SUCH_ELEMENT, GN_E_NO_SUCH_ELEMENT);
    GN_E_NO_SUCH_ELEMENT
}

fn insert_handler(handler: VersionHandler) -> u64 {
    let mut table = write_handles();
    let index = table.next_index;
    table.next_index = table.next_index.wrapping_add(1);
    table.insert(index, handler)
}

fn lookup_cell(handle: u64) -> Result<Arc<Mutex<VersionHandler>>, i32> {
    let table = read_handles();
    table.lookup(handle)
}

fn revalidate(handle: u64) -> Result<(), i32> {
    let table = read_handles();
    table.lookup(handle)?;
    Ok(())
}

/// Run `function` under the handle's mutex, re-checking the slot afterwards so a
/// caller queued behind a concurrent `close` never observes a closed handler.
fn with_handler<T>(
    handle: u64,
    function: impl FnOnce(&mut VersionHandler) -> Result<T, VersionError>,
) -> Result<T, i32> {
    let cell = lookup_cell(handle)?;
    let mut handler = lock_handler(&cell);
    revalidate(handle)?;
    function(&mut handler).map_err(map_version)
}

/// Open the version-file chain serving `target_file_id`.
///
/// `paths` holds `count == target_ver - orig_ver` UTF-8 paths in ascending
/// version order. The range and path count are rejected before any file is
/// touched; the chain must be contiguous and end at `target_file_id`.
#[no_mangle]
pub extern "C" fn gn_version_handler_open(
    out_handle: *mut u64,
    paths: *const *const c_char,
    count: u32,
    target_file_id: i64,
    target_ver: i32,
    orig_ver: i32,
) -> i32 {
    ffi_body!({
        let out_handle = match require_out(out_handle) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        if paths.is_null() {
            return illegal("null path");
        }
        // Caller errors come first: no version file may be opened for a range
        // that cannot be satisfied.
        let expected = target_ver.saturating_sub(orig_ver);
        if target_ver <= orig_ver || expected as u32 != count {
            return illegal(&format!(
                "Illegal version range: {} version file(s) for versions {}..{}",
                count, orig_ver, target_ver
            ));
        }
        let raw = unsafe { std::slice::from_raw_parts(paths, count as usize) };
        let mut converted: Vec<PathBuf> = Vec::with_capacity(count as usize);
        for pointer in raw {
            match cpath(*pointer) {
                Ok(path) => converted.push(PathBuf::from(path)),
                Err(code) => return code,
            }
        }
        match VersionHandler::open(&converted, target_file_id, target_ver, orig_ver) {
            Ok(handler) => {
                unsafe { *out_handle = insert_handler(handler) };
                GN_OK
            }
            Err(error) => map_version(error),
        }
    })
}

/// File id of the original buffer file (from the first version file).
#[no_mangle]
pub extern "C" fn gn_version_handler_get_original_file_id(handle: u64, out: *mut i64) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        match with_handler(handle, |handler| Ok(handler.original_file_id())) {
            Ok(file_id) => {
                unsafe { *out = file_id };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Original buffer count (from the first version file).
#[no_mangle]
pub extern "C" fn gn_version_handler_get_original_buffer_count(handle: u64, out: *mut i32) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        match with_handler(handle, |handler| Ok(handler.original_buffer_count())) {
            Ok(count) => {
                unsafe { *out = count };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Two-phase original free-index list in ascending order.
#[no_mangle]
pub extern "C" fn gn_version_handler_get_free_indexes(
    handle: u64,
    buf: *mut i32,
    cap: u32,
    out_len: *mut u32,
) -> i32 {
    ffi_body!({
        let out_len = match require_out(out_len) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let indexes = match with_handler(handle, |handler| Ok(handler.free_indexes().to_vec())) {
            Ok(indexes) => indexes,
            Err(code) => return code,
        };
        unsafe { *out_len = indexes.len() as u32 };
        if buf.is_null() || (cap as usize) < indexes.len() {
            return GN_OK;
        }
        unsafe { std::ptr::copy_nonoverlapping(indexes.as_ptr(), buf, indexes.len()) };
        GN_OK
    })
}

/// Two-phase packed NUL-terminated first-file parameter names in storage order.
#[no_mangle]
pub extern "C" fn gn_version_handler_get_old_parameter_names(
    handle: u64,
    buf: *mut c_char,
    cap: u32,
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
        let names = match with_handler(handle, |handler| Ok(handler.old_parameter_names())) {
            Ok(names) => names,
            Err(code) => return code,
        };
        let total: usize = names.iter().map(|name| name.len() + 1).sum();
        unsafe {
            *out_bytes = total as u32;
            *out_count = names.len() as u32;
        }
        if buf.is_null() || (cap as usize) < total {
            return GN_OK;
        }
        let mut offset = 0usize;
        for name in &names {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    buf.add(offset) as *mut u8,
                    name.len(),
                );
                *buf.add(offset + name.len()) = 0;
            }
            offset += name.len() + 1;
        }
        GN_OK
    })
}

/// Value of a first-file parameter; absent names report `GN_E_NO_SUCH_ELEMENT`.
#[no_mangle]
pub extern "C" fn gn_version_handler_get_old_parameter(
    handle: u64,
    name_utf8: *const c_char,
    out: *mut i32,
) -> i32 {
    ffi_body!({
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let name = match cpath(name_utf8) {
            Ok(name) => name,
            Err(code) => return code,
        };
        match with_handler(handle, |handler| Ok(handler.old_parameter(&name))) {
            Ok(Some(value)) => {
                unsafe { *out = value };
                GN_OK
            }
            Ok(None) => no_such_element(),
            Err(code) => code,
        }
    })
}

/// Two-phase original buffer lookup.
///
/// The metadata is always written on success: a free/mapped-empty buffer
/// reports `*out_empty = 1, *out_id = -1, *out_size = 0` and no payload is
/// read; a stored buffer reports its id and size. A NULL or too-small `data`
/// stops there. An index the chain never modified reports
/// `GN_E_NO_SUCH_ELEMENT`.
#[no_mangle]
pub extern "C" fn gn_version_handler_get_old_buffer(
    handle: u64,
    index: i32,
    data: *mut u8,
    cap: u32,
    out_size: *mut u32,
    out_id: *mut i32,
    out_empty: *mut i32,
) -> i32 {
    ffi_body!({
        let out_size = match require_out(out_size) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_id = match require_out(out_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let out_empty = match require_out(out_empty) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let meta = match with_handler(handle, |handler| handler.get_old_buffer(index, None)) {
            Ok(meta) => meta,
            Err(code) => return code,
        };
        let (id, size) = match meta {
            OldBuffer::Missing => return no_such_element(),
            OldBuffer::Empty => {
                unsafe {
                    *out_size = 0;
                    *out_id = -1;
                    *out_empty = 1;
                }
                return GN_OK;
            }
            OldBuffer::Found { id: _, size } if size < 0 => {
                // A stored negative buffer size is a file defect, not an index
                // answer; report it instead of publishing a bogus capacity.
                set_err("negative version buffer size", GN_E_INTERNAL);
                return GN_E_INTERNAL;
            }
            OldBuffer::Found { id, size } => (id, size),
        };
        unsafe {
            *out_size = size as u32;
            *out_id = id;
            *out_empty = 0;
        }
        if data.is_null() || cap < size as u32 {
            return GN_OK;
        }
        // `cap` is only a caller promise: copy exactly `size` bytes.
        let buffer = unsafe { std::slice::from_raw_parts_mut(data, size as usize) };
        match with_handler(handle, |handler| {
            handler.get_old_buffer(index, Some(buffer))
        }) {
            Ok(OldBuffer::Found {
                id: read_id,
                size: read_size,
            }) if read_id == id && read_size == size => GN_OK,
            Ok(_) => {
                set_err("version file changed during read", GN_E_INTERNAL);
                GN_E_INTERNAL
            }
            Err(code) => code,
        }
    })
}

/// Two-phase forward modified-buffer bit map of the original buffer file.
#[no_mangle]
pub extern "C" fn gn_version_handler_get_forward_mod_map(
    handle: u64,
    buf: *mut u8,
    cap: u32,
    out_len: *mut u32,
) -> i32 {
    ffi_body!({
        let out_len = match require_out(out_len) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let map = match with_handler(handle, |handler| Ok(handler.forward_mod_map())) {
            Ok(map) => map,
            Err(code) => return code,
        };
        unsafe { *out_len = map.len() as u32 };
        if buf.is_null() || (cap as usize) < map.len() {
            return GN_OK;
        }
        unsafe { std::ptr::copy_nonoverlapping(map.as_ptr(), buf, map.len()) };
        GN_OK
    })
}

/// Close the open version file and mark the handle closed. Idempotent: a second
/// close returns `GN_OK`, every other call returns `GN_E_CLOSED`.
#[no_mangle]
pub extern "C" fn gn_version_handler_close(handle: u64) -> i32 {
    ffi_body!({
        let cell = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(handle) as usize) {
                Some(slot) if slot.gen == handle_gen(handle) && !slot.closed => {
                    slot.closed = true;
                    slot.handler.as_ref().map(Arc::clone)
                }
                Some(slot) if slot.gen == handle_gen(handle) => return GN_OK,
                _ => return bad_handle(),
            }
        };
        let cell = match cell {
            Some(cell) => cell,
            None => return closed_error(),
        };
        let mut handler = lock_handler(&cell);
        let code = match handler.close() {
            Ok(()) => GN_OK,
            Err(error) => map_version(error),
        };
        drop(handler);
        if code != GN_OK {
            // A failed close leaves the handle open so the caller can retry.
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

/// Idempotently release a handler; later calls report `GN_E_BAD_HANDLE`.
#[no_mangle]
pub extern "C" fn gn_version_handler_dispose(handle: u64) -> i32 {
    ffi_body!({
        let handler = {
            let mut table = write_handles();
            match table.slots.get_mut(slot_index(handle) as usize) {
                Some(slot) if slot.gen == handle_gen(handle) => {
                    slot.closed = true;
                    slot.handler.take()
                }
                _ => None,
            }
        };
        // Dropping the handler releases the open version file.
        drop(handler);
        GN_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::version_file::tests::{cleanup, edit, temp_path, write_vf, VfSpec};
    use crate::{GN_E_ILLEGAL_ARG, GN_OK};
    use std::ffi::{c_char, CStr, CString};
    use std::path::{Path, PathBuf};

    const ORIGINAL_ID: i64 = 0x1122_3344_5566_7788;
    const TARGET_ID: i64 = 0x7766_5544_3322_1100;
    const BUFFER_SIZE: usize = 1024;

    const GN_E_IO: i32 = -1;
    const GN_E_CLOSED: i32 = -3;
    const GN_E_NO_SUCH_ELEMENT: i32 = -5;
    const GN_E_FILE_NOT_FOUND: i32 = -8;
    const GN_E_BAD_HANDLE: i32 = -100;

    /// A version file path that is removed again when the test ends.
    struct Fixture {
        path: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let path = temp_path(tag);
            cleanup(&path);
            Self { path }
        }

        fn c_string(&self) -> CString {
            CString::new(self.path.to_string_lossy().as_bytes()).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            cleanup(&self.path);
        }
    }

    fn last_error() -> String {
        unsafe { CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    /// Paths array backed by owned C strings, valid for the lifetime of the value.
    struct Paths(Vec<CString>);

    impl Paths {
        fn new(paths: &[&Path]) -> Self {
            Self(
                paths
                    .iter()
                    .map(|path| CString::new(path.to_string_lossy().as_bytes()).unwrap())
                    .collect(),
            )
        }

        fn pointers(&self) -> Vec<*const c_char> {
            self.0.iter().map(|path| path.as_ptr()).collect()
        }
    }

    fn open(paths: &[&Path], target_id: i64, target_ver: i32, orig_ver: i32) -> (i32, u64) {
        let raw = Paths::new(paths);
        let pointers = raw.pointers();
        let mut handle = 0u64;
        let code = gn_version_handler_open(
            &mut handle,
            pointers.as_ptr(),
            pointers.len() as u32,
            target_id,
            target_ver,
            orig_ver,
        );
        (code, handle)
    }

    fn write_fixture(fixture: &Fixture) {
        write_vf(
            &fixture.path,
            &VfSpec::new(ORIGINAL_ID, TARGET_ID)
                .with_map(&[(3, 30), (7, 70)])
                .with_free(&[1, 9])
                .with_params(&[("Alpha", 11), ("Beta", 22)]),
        );
    }

    fn packed(names: &[&str]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for name in names {
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
        }
        bytes
    }

    #[test]
    fn open_getters_and_two_phase_metadata_match_the_handler() {
        let fixture = Fixture::new("ffi-metadata");
        write_fixture(&fixture);

        let (code, handle) = open(&[&fixture.path], TARGET_ID, 2, 1);
        assert_eq!(code, GN_OK, "{}", last_error());
        assert_ne!(handle, 0);

        let mut file_id = 0i64;
        assert_eq!(
            gn_version_handler_get_original_file_id(handle, &mut file_id),
            GN_OK
        );
        assert_eq!(file_id, ORIGINAL_ID);
        let mut count = -1i32;
        assert_eq!(
            gn_version_handler_get_original_buffer_count(handle, &mut count),
            GN_OK
        );
        assert_eq!(count, 10);

        let mut len = u32::MAX;
        assert_eq!(
            gn_version_handler_get_free_indexes(handle, std::ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        assert_eq!(len, 2);
        let mut free = [0i32; 2];
        assert_eq!(
            gn_version_handler_get_free_indexes(handle, free.as_mut_ptr(), 2, &mut len),
            GN_OK
        );
        assert_eq!(free, [1, 9]);
        // A too-small capacity reports the length but leaves the buffer alone.
        let mut tiny = [-1i32; 1];
        assert_eq!(
            gn_version_handler_get_free_indexes(handle, tiny.as_mut_ptr(), 1, &mut len),
            GN_OK
        );
        assert_eq!((tiny, len), ([-1], 2));

        let expected = [
            "~VF.VersionFile",
            "~VF.OriginalIdHi",
            "~VF.OriginalIdLow",
            "~VF.OrigBufCnt",
            "~VF.MapIndex",
            "~VF.FreeListIndex",
            "~VF.FreeListSize",
            "~VF.TargetIdHi",
            "~VF.TargetIdLow",
            "Alpha",
            "Beta",
        ];
        let packed_names = packed(&expected);
        let mut bytes = u32::MAX;
        let mut names = u32::MAX;
        assert_eq!(
            gn_version_handler_get_old_parameter_names(
                handle,
                std::ptr::null_mut(),
                0,
                &mut bytes,
                &mut names,
            ),
            GN_OK
        );
        assert_eq!((bytes, names), (packed_names.len() as u32, 11));
        let mut buffer = vec![0u8; bytes as usize];
        assert_eq!(
            gn_version_handler_get_old_parameter_names(
                handle,
                buffer.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
                &mut names,
            ),
            GN_OK
        );
        assert_eq!(buffer, packed_names, "first-file storage order, ~VF.* kept");

        let mut len = u32::MAX;
        assert_eq!(
            gn_version_handler_get_forward_mod_map(handle, std::ptr::null_mut(), 0, &mut len),
            GN_OK
        );
        assert_eq!(len, 2);
        let mut map = [0u8; 2];
        assert_eq!(
            gn_version_handler_get_forward_mod_map(handle, map.as_mut_ptr(), 2, &mut len),
            GN_OK
        );
        // Indexes 3 and 7 are bits 3 and 7 of the first byte; count 10 sets the
        // two excess high bits of the last byte.
        assert_eq!(map, [0x88, 0xfc]);

        let mut value = 0i32;
        assert_eq!(
            gn_version_handler_get_old_parameter(handle, b"Alpha\0".as_ptr().cast(), &mut value),
            GN_OK
        );
        assert_eq!(value, 11);
        assert_eq!(
            gn_version_handler_get_old_parameter(
                handle,
                b"~VF.OrigBufCnt\0".as_ptr().cast(),
                &mut value,
            ),
            GN_OK
        );
        assert_eq!(value, 10);
        assert_eq!(
            gn_version_handler_get_old_parameter(handle, b"Missing\0".as_ptr().cast(), &mut value),
            GN_E_NO_SUCH_ELEMENT
        );
        assert_eq!(last_error(), "No such element");

        assert_eq!(gn_version_handler_close(handle), GN_OK);
        let mut count = -1i32;
        assert_eq!(
            gn_version_handler_get_original_buffer_count(handle, &mut count),
            GN_E_CLOSED
        );
        assert_eq!(
            gn_version_handler_close(handle),
            GN_OK,
            "close is idempotent"
        );
        assert_eq!(gn_version_handler_dispose(handle), GN_OK);
        assert_eq!(gn_version_handler_dispose(handle), GN_OK);
        assert_eq!(
            gn_version_handler_get_original_file_id(handle, &mut file_id),
            GN_E_BAD_HANDLE
        );
    }

    #[test]
    fn old_buffer_two_phase_found_free_and_missing() {
        let fixture = Fixture::new("ffi-old-buffer");
        write_fixture(&fixture);
        let (code, handle) = open(&[&fixture.path], TARGET_ID, 2, 1);
        assert_eq!(code, GN_OK, "{}", last_error());

        let mut size = u32::MAX;
        let mut id = -7i32;
        let mut empty = -1i32;
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                3,
                std::ptr::null_mut(),
                0,
                &mut size,
                &mut id,
                &mut empty,
            ),
            GN_OK
        );
        assert_eq!((size, id, empty), (BUFFER_SIZE as u32, 30, 0));

        let mut data = [0u8; BUFFER_SIZE];
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                3,
                data.as_mut_ptr(),
                BUFFER_SIZE as u32,
                &mut size,
                &mut id,
                &mut empty,
            ),
            GN_OK
        );
        assert_eq!((size, id, empty), (BUFFER_SIZE as u32, 30, 0));
        assert!(
            data.iter().all(|&byte| byte == 30),
            "payload of block id 30"
        );

        // Capacity is honoured exactly: only `size` bytes are written.
        let mut roomy = [0xa5u8; BUFFER_SIZE + 64];
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                3,
                roomy.as_mut_ptr(),
                roomy.len() as u32,
                &mut size,
                &mut id,
                &mut empty,
            ),
            GN_OK
        );
        assert!(roomy[..BUFFER_SIZE].iter().all(|&byte| byte == 30));
        assert!(roomy[BUFFER_SIZE..].iter().all(|&byte| byte == 0xa5));

        // A too-small buffer reports metadata only and writes no payload.
        let mut tiny = [0xa5u8; 8];
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                3,
                tiny.as_mut_ptr(),
                tiny.len() as u32,
                &mut size,
                &mut id,
                &mut empty,
            ),
            GN_OK
        );
        assert_eq!((size, id, empty), (BUFFER_SIZE as u32, 30, 0));
        assert_eq!(tiny, [0xa5; 8]);

        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                1,
                std::ptr::null_mut(),
                0,
                &mut size,
                &mut id,
                &mut empty,
            ),
            GN_OK
        );
        assert_eq!((size, id, empty), (0, -1, 1), "free index is empty");

        size = u32::MAX;
        id = -7;
        empty = -1;
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                4,
                std::ptr::null_mut(),
                0,
                &mut size,
                &mut id,
                &mut empty,
            ),
            GN_E_NO_SUCH_ELEMENT
        );
        assert_eq!((size, id, empty), (u32::MAX, -7, -1), "outs stay untouched");
        assert_eq!(last_error(), "No such element");
        assert_eq!(gn_version_handler_dispose(handle), GN_OK);
    }

    #[test]
    fn corruption_reports_gn_e_io_with_the_verbatim_design_texts() {
        // §8.6: "Corrupt version file" — every parameter is gone.
        let corrupt = Fixture::new("ffi-corrupt-file");
        write_vf(&corrupt.path, &VfSpec::new(ORIGINAL_ID, TARGET_ID));
        edit(&corrupt.path, |file| file.clear_params());
        let (code, handle) = open(&[&corrupt.path], TARGET_ID, 2, 1);
        assert_eq!(code, GN_E_IO);
        assert_eq!(handle, 0);
        assert_eq!(last_error(), "Corrupt version file");

        // §8.6: "Version file is corrupt - bad buffer map" — empty map block.
        let bad_map = Fixture::new("ffi-corrupt-map");
        let layout = write_vf(
            &bad_map.path,
            &VfSpec::new(ORIGINAL_ID, TARGET_ID).with_map(&[(3, 30)]),
        );
        let map_index = layout.map_index;
        edit(&bad_map.path, |file| {
            file.put_buffer(map_index, -1, true, None).unwrap();
        });
        let (code, handle) = open(&[&bad_map.path], TARGET_ID, 2, 1);
        assert_eq!(code, GN_E_IO);
        assert_eq!(handle, 0);
        assert_eq!(last_error(), "Version file is corrupt - bad buffer map");

        // §8.6: "Version file is corrupt - bad free list" — empty free block.
        let bad_free = Fixture::new("ffi-corrupt-free");
        let layout = write_vf(
            &bad_free.path,
            &VfSpec::new(ORIGINAL_ID, TARGET_ID).with_free(&[1, 9]),
        );
        let free_index = layout.free_index;
        edit(&bad_free.path, |file| {
            file.put_buffer(free_index, -1, true, None).unwrap();
        });
        let (code, handle) = open(&[&bad_free.path], TARGET_ID, 2, 1);
        assert_eq!(code, GN_E_IO);
        assert_eq!(handle, 0);
        assert_eq!(last_error(), "Version file is corrupt - bad free list");

        // §8.6: "Incorrect version file - wrong file ID" — target id mismatch.
        let wrong_id = Fixture::new("ffi-corrupt-id");
        write_vf(
            &wrong_id.path,
            &VfSpec::new(ORIGINAL_ID, 0x0aaa_bbbb_cccc_dddd),
        );
        let (code, handle) = open(&[&wrong_id.path], TARGET_ID, 2, 1);
        assert_eq!(code, GN_E_IO);
        assert_eq!(handle, 0);
        assert_eq!(last_error(), "Incorrect version file - wrong file ID");
    }

    #[test]
    fn missing_version_file_reports_file_not_found() {
        let fixture = Fixture::new("ffi-missing");
        let raw = fixture.c_string();
        let pointers = [raw.as_ptr()];
        let mut handle = u64::MAX;
        assert_eq!(
            gn_version_handler_open(&mut handle, pointers.as_ptr(), 1, TARGET_ID, 2, 1),
            GN_E_FILE_NOT_FOUND
        );
        assert_eq!(handle, u64::MAX, "no handle is published on failure");
        assert_eq!(last_error(), fixture.path.display().to_string());
        assert_eq!(
            gn_version_handler_get_original_buffer_count(handle, &mut 0i32),
            GN_E_BAD_HANDLE
        );
    }

    #[test]
    fn illegal_arguments_are_rejected_before_any_file_access() {
        let fixture = Fixture::new("ffi-illegal");
        write_fixture(&fixture);
        let raw = Paths::new(&[&fixture.path]);
        let pointers = raw.pointers();

        // paths == NULL.
        let mut handle = u64::MAX;
        assert_eq!(
            gn_version_handler_open(&mut handle, std::ptr::null(), 1, TARGET_ID, 2, 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(handle, u64::MAX);

        // count != target_ver - orig_ver. The two-entry array keeps the array
        // itself in bounds even though the call must reject the count.
        let two = [pointers[0], pointers[0]];
        assert_eq!(
            gn_version_handler_open(&mut handle, pointers.as_ptr(), 0, TARGET_ID, 2, 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_open(&mut handle, two.as_ptr(), 2, TARGET_ID, 2, 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(handle, u64::MAX);

        // target_ver <= orig_ver.
        assert_eq!(
            gn_version_handler_open(&mut handle, pointers.as_ptr(), 0, TARGET_ID, 2, 2),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_open(&mut handle, pointers.as_ptr(), 1, TARGET_ID, 1, 2),
            GN_E_ILLEGAL_ARG
        );

        // NULL out_handle and NULL path entries.
        assert_eq!(
            gn_version_handler_open(std::ptr::null_mut(), pointers.as_ptr(), 1, TARGET_ID, 2, 1,),
            GN_E_ILLEGAL_ARG
        );
        let no_paths: [*const c_char; 1] = [std::ptr::null()];
        assert_eq!(
            gn_version_handler_open(&mut handle, no_paths.as_ptr(), 1, TARGET_ID, 2, 1),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(handle, u64::MAX);

        // Every out parameter is mandatory.
        let (code, handle) = open(&[&fixture.path], TARGET_ID, 2, 1);
        assert_eq!(code, GN_OK, "{}", last_error());
        assert_eq!(
            gn_version_handler_get_original_file_id(handle, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_original_buffer_count(handle, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_free_indexes(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut()
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_old_parameter_names(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut 0u32,
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_old_parameter_names(
                handle,
                std::ptr::null_mut(),
                0,
                &mut 0u32,
                std::ptr::null_mut(),
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_old_parameter(handle, std::ptr::null(), &mut 0i32),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_old_parameter(
                handle,
                b"Alpha\0".as_ptr().cast(),
                std::ptr::null_mut()
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                3,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut 0i32,
                &mut 0i32,
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                3,
                std::ptr::null_mut(),
                0,
                &mut 0u32,
                std::ptr::null_mut(),
                &mut 0i32,
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_old_buffer(
                handle,
                3,
                std::ptr::null_mut(),
                0,
                &mut 0u32,
                &mut 0i32,
                std::ptr::null_mut(),
            ),
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(
            gn_version_handler_get_forward_mod_map(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
            ),
            GN_E_ILLEGAL_ARG
        );

        // Stale generation numbers never alias a live handle.
        let stale = ((handle >> 32) << 32) | ((handle as u32).wrapping_add(1) as u64);
        let mut file_id = 0i64;
        assert_eq!(
            gn_version_handler_get_original_file_id(stale, &mut file_id),
            GN_E_BAD_HANDLE
        );
        assert_eq!(gn_version_handler_close(stale), GN_E_BAD_HANDLE);
        assert_eq!(
            gn_version_handler_dispose(stale),
            GN_OK,
            "dispose is idempotent"
        );
        assert_eq!(gn_version_handler_dispose(handle), GN_OK);
    }
}
