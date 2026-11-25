//! Rust process shell for Stage 1 decompiler.
//! Owns `main` and process lifetime; the C++ FFI owns stdin/stdout for the run.
//! Rust writes diagnostics to stderr only and never writes protocol bytes to stdout.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::process;

#[repr(C)]
pub struct GhidraDecompSession {
    _private: [u8; 0],
}

extern "C" {
    fn ghidra_decomp_init(
        argc: i32,
        argv: *const *const c_char,
        out: *mut *mut GhidraDecompSession,
    ) -> i32;
    fn ghidra_decomp_run(s: *mut GhidraDecompSession) -> i32;
    fn ghidra_decomp_shutdown(s: *mut GhidraDecompSession);
    fn ghidra_decomp_last_error(s: *mut GhidraDecompSession) -> *const c_char;
}

/// Convert argv to CString. NUL bytes cannot be represented in C strings;
/// on such an argument we report a diagnostic to stderr and abort non-zero.
/// Non-UTF8 bytes are converted lossily via `to_string_lossy()` (Windows argv
/// is UTF-16 internally; lossy conversion is acceptable for CLI arguments).
fn build_argv() -> Result<(Vec<CString>, Vec<*const c_char>), String> {
    let mut owned = Vec::new();
    for arg in std::env::args_os() {
        let s = arg.to_string_lossy();
        match CString::new(s.as_bytes()) {
            Ok(c) => owned.push(c),
            Err(e) => return Err(format!("argument contains NUL byte: {}", e)),
        }
    }
    let mut ptrs: Vec<*const c_char> = owned.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    Ok((owned, ptrs))
}

fn main() {
    let (owned, argv) = match build_argv() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rust-decompile: {}", e);
            process::exit(2);
        }
    };
    // Keep `owned` alive until after the run so argv pointers remain valid.
    // The C++ side must not retain argv pointers beyond init unless it copies.
    let argc = (argv.len() - 1) as i32;
    let mut session: *mut GhidraDecompSession = std::ptr::null_mut();

    let rc = unsafe { ghidra_decomp_init(argc, argv.as_ptr(), &mut session) };
    if rc != 0 || session.is_null() {
        let msg = unsafe {
            let p = ghidra_decomp_last_error(session);
            if p.is_null() {
                "unknown init error".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        if !session.is_null() {
            unsafe { ghidra_decomp_shutdown(session) };
        }
        eprintln!("rust-decompile: init failed (rc={}): {}", rc, msg);
        process::exit(2);
    }

    let run_rc = unsafe { ghidra_decomp_run(session) };
    unsafe { ghidra_decomp_shutdown(session) };
    drop(owned);
    process::exit(run_rc);
}
