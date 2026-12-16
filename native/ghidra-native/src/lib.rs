//! `ghidra_native` — unified Rust native kernel, step 0 skeleton (ABI v1).
//!
//! Exports exactly the four functions frozen in
//! `docs/programdb/design/step0-unified-native-kernel.md` §4:
//!
//! ```c
//! GN_API uint32_t    gn_abi_version(void);     // 0x00010005 (major<<16|minor)
//! GN_API const char *gn_last_error(void);      // thread_local UTF-8, never NULL
//! GN_API int32_t     gn_last_error_kind(void); // thread_local, 0 = no error
//! GN_API int32_t     gn_native_ping(int32_t seed, int32_t *out_echo);
//! ```
//!
//! ABI minor 2 appended the U1 memory-row codec / sub-block helper exports in
//! `db/row_codec_memory.rs`; minor 3 appended the LS-2 E1 code-domain event
//! exports in `db/ffi_events.rs` (`gn_code_commit_*`, `gn_code_event_detail`,
//! `GnCodeEventDetail`); minor 4 appended the wire-only FileBytes-live sub
//! kind 6 (C2d: a written FileBytes layer served from its layered chain);
//! minor 5 appended the cross-block write loop `gn_mem_put_bytes_at` (C2e) and
//! its `GN_CROSS_WRITE_*` status vocabulary. All existing structs and exports
//! are unchanged.
//!
//! Rules (l0-abi-draft.md §0): every body runs inside `catch_unwind` — no Rust
//! panic may cross the FFI boundary; a panic maps to `GN_E_INTERNAL` (-101).
//! Return 0/positive = success, negative = error. Zero third-party crates.

pub mod db;

use std::cell::RefCell;
use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// ABI version: major 1, minor 3.
///
/// Minor 1 widened the memory-block image entry (`GnMemSub`) from 24 to 32 bytes
/// by adding `chain_base` and folding the `kind` padding into a `u32` — a
/// same-major, incompatible-with-1.0 layout change, which is exactly what a minor
/// bump of a single-crate ABI can say. Every consumer checks the version it was
/// built against and refuses to run on a mismatch, so a stale DLL is a startup
/// failure rather than a shifted struct read.
///
/// Minor 2 (T1 LS-1 U1) appends only: `gn_mem_encode_block_row_v3`,
/// `gn_mem_decode_block_row_v3`, `gn_mem_encode_sub_row_v3`,
/// `gn_mem_decode_sub_row_v3`, `gn_mem_sub_block_plan`,
/// `gn_mem_sub_block_commit`, `gn_mem_sub_block_update_columns` and their
/// `GnMemBlockRowV3` / `GnMemSubRowV3` / `GnMemSubBlockSpec` structs. Error
/// codes `GN_MEM_BAD_ROW = -14` and `GN_MEM_BAD_SUB_KEY = -15` are new; no
/// existing value, struct layout or export changes.
/// minor 2 (LS-2 E1, DA182) appends only: event types 18/19/20 join
/// `gn_event_type`, and `gn_code_commit_block_added`,
/// `gn_code_commit_range_removed`, `gn_code_commit_row_replaced`,
/// `gn_code_event_detail` plus `GnCodeEventDetail` (48 bytes, align 8) sit at
/// the end of the header. `gn_event`, `GnMemEventDetail` and 1..17 keep their
/// exact layouts and values. The lead bumped the version to minor 3 once E0/E1
/// closed out (DA182 §一.2); minor 4 (C2d) adds only the wire-only sub kind 6
/// for a written FileBytes layer — no struct, export or persisted value changes.
/// Minor 5 (C2e) appends only: the cross-block write loop `gn_mem_put_bytes_at`
/// and the `GN_CROSS_WRITE_*` status constants (values aligned with the read
/// side's, prefix distinct) — no struct layout, error-code value or existing
/// export changes.
/// Minor 6 (C5a) appends only: the `gn_mem_mapped_*` entry points, the
/// `GnMemMappedSub` record (64 bytes, align 8) and the mapped sub-code
/// constants -20..-23 — no existing export, struct layout or value changes.
pub const GN_ABI_VERSION: u32 = 0x0001_0006;

// Error kinds — mirror the enum in include/ghidra_native.h.
pub(crate) const GN_OK: i32 = 0;
pub(crate) const GN_E_ILLEGAL_ARG: i32 = -4;
/// G5 (A09): the table's schema version does not match the version the caller
/// asked to open it with. The kernel reports the fact and leaves the upgrade
/// decision to the shell, exactly as Java's adapters do.
pub(crate) const GN_E_SCHEMA_VERSION: i32 = -11;
pub(crate) const GN_E_INTERNAL: i32 = -101;

thread_local! {
    /// Last error message for this thread (UTF-8, NUL-terminated).
    /// Initialised to the empty string so `gn_last_error` never yields NULL.
    static LAST_ERR: RefCell<CString> = RefCell::new(CString::new("").unwrap());

    /// Last error kind for this thread; 0 = no error yet.
    static LAST_KIND: RefCell<i32> = const { RefCell::new(0) };
}

/// Degenerate-case fallback (TLS already destroyed): static empty string.
static EMPTY_MSG: [u8; 1] = [0];

/// Record a thread-local error message + kind. Never panics on our inputs.
pub(crate) fn set_err(msg: &str, kind: i32) {
    LAST_ERR.with(|e| {
        *e.borrow_mut() = CString::new(msg).unwrap_or_else(|_| CString::new("error").unwrap());
    });
    LAST_KIND.with(|k| *k.borrow_mut() = kind);
}

#[no_mangle]
pub extern "C" fn gn_abi_version() -> u32 {
    catch_unwind(|| GN_ABI_VERSION).unwrap_or_else(|_| {
        set_err("panic", GN_E_INTERNAL);
        GN_E_INTERNAL as u32 // 0xFFFFFF9B; main-version check on the Java side fails -> fallback
    })
}

#[no_mangle]
pub extern "C" fn gn_last_error() -> *const c_char {
    match catch_unwind(AssertUnwindSafe(|| LAST_ERR.with(|e| e.borrow().as_ptr()))) {
        Ok(p) => p,
        Err(_) => EMPTY_MSG.as_ptr() as *const c_char, // never NULL, never re-panic
    }
}

#[no_mangle]
pub extern "C" fn gn_last_error_kind() -> i32 {
    match catch_unwind(AssertUnwindSafe(|| LAST_KIND.with(|k| *k.borrow()))) {
        Ok(v) => v,
        Err(_) => GN_E_INTERNAL,
    }
}

/// Link canary: `*out_echo = seed ^ 0x5A5A`, returns GN_OK.
/// NULL `out_echo` -> last_error("null out pointer", GN_E_ILLEGAL_ARG), returns -4.
#[no_mangle]
pub extern "C" fn gn_native_ping(seed: i32, out_echo: *mut i32) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| {
        if out_echo.is_null() {
            set_err("null out pointer", GN_E_ILLEGAL_ARG);
            return GN_E_ILLEGAL_ARG;
        }
        // Safety: null-checked above; i32 is trivially aligned for i32 arg type.
        unsafe { *out_echo = seed ^ 0x5A5A };
        GN_OK
    })) {
        Ok(v) => v,
        Err(_) => {
            set_err("panic", GN_E_INTERNAL);
            GN_E_INTERNAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_v1_6() {
        assert_eq!(gn_abi_version(), 0x0001_0006);
    }

    #[test]
    fn ping_echo_canary() {
        let mut out = 0i32;
        assert_eq!(gn_native_ping(0x1234, &mut out), GN_OK);
        assert_eq!(out, 0x486E);
    }

    #[test]
    fn ping_null_sets_illegal_arg() {
        assert_eq!(gn_native_ping(0, std::ptr::null_mut()), GN_E_ILLEGAL_ARG);
        assert_eq!(gn_last_error_kind(), GN_E_ILLEGAL_ARG);
        assert!(!gn_last_error().is_null());
    }
}
