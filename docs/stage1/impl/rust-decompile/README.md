# Rust Process Shell — `rust-decompile.exe` (Stage 1)

Rust side of the Stage 1 Ghidra refactor. Owns `main` and process lifetime,
calls the C++ FFI (`ghidra_decomp_*`), and **never** writes protocol bytes to
stdout. The C++ engine inside owns stdin/stdout for the whole run; all Rust
diagnostics go to stderr only.

Implements the frozen ABI from `docs/stage1/decision-log.md` D1.

## Layout

- `Cargo.toml` — no external crates (std only), edition 2021
- `build.rs` — links `static=ghidra_decomp_ffi`, search dir from `GHIDRA_FFI_LIB_DIR`
- `src/main.rs` — init → run → shutdown, exit codes, stderr-only diagnostics
- `stub/stub.cc` — trivial C++ implementation of the 4 functions (self-test only)
- `stub/build_stub.bat` — builds `stub/ghidra_decomp_ffi.lib` via `cl.exe` + `lib.exe` (`/MD`)

## ABI Binding Notes

FROZEN ABI bound via `extern "C"` (no changes from D1):

```c
typedef struct GhidraDecompSession GhidraDecompSession;
int  ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out);
int  ghidra_decomp_run(GhidraDecompSession *s);   // blocking
void ghidra_decomp_shutdown(GhidraDecompSession *s);
const char *ghidra_decomp_last_error(GhidraDecompSession *s);
```

Rust side:

- `GhidraDecompSession` is an opaque zero-sized `#[repr(C)]` struct — Rust only
  holds a pointer to it and never dereferences.
- `argv` is built from `std::env::args_os()` → `to_string_lossy()` → `CString`.
  **Non-UTF8 / non-Windows args are converted lossily** (Windows argv is UTF-16;
  lossy conversion is acceptable for CLI arguments). A NUL byte in any argument
  cannot be represented in a C string; in that case Rust prints a diagnostic to
  stderr and exits non-zero (code 2) before calling init.
- `argc`/`argv` ownership: the `Vec<CString>` is kept alive until after `run`
  returns, so the argv pointer array stays valid for the entire C++ lifetime.
  The C++ side must copy argv if it retains pointers beyond `init`.
- `run`'s return value is propagated as the process exit code.
- On `init` failure (rc != 0 or null session) the error string from
  `ghidra_decomp_last_error` is printed to stderr and the process exits non-zero (2).

Linker (`build.rs`):

- Default lib dir: `<crate>/../cpp-ffi/out` (relative to manifest dir).
- Override: env var `GHIDRA_FFI_LIB_DIR` (absolute or relative-to-manifest).
- Always passes `/LTCG` to the MSVC linker (required when the C++ lib was built
  with `/GL` per Gradle flags; harmless otherwise).
- `cargo:rerun-if-env-changed=GHIDRA_FFI_LIB_DIR` so switching the dir re-links.

CRT: stub C++ is compiled with `/MD` to match the Rust MSVC target, avoiding
the `LNK4098` LIBCMT-vs-MSVCRT warning seen in the toolchain spike. If the real
C++ lib is built with `/MT`, add `-C link-arg=/NODEFAULTLIB:LIBCMT` to RUSTFLAGS
or adjust the C++ CRT; the spike notes this warning is non-fatal.

## Self-Test

All commands run from this directory (adjust paths to your checkout root).

### 1. Build the stub static library

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cd /d D:\prog\github\ghidra\docs\stage1\impl\rust-decompile\stub
cl /nologo /EHsc /O2 /MD /c stub.cc /Fo:stub.obj
lib /nologo /OUT:ghidra_decomp_ffi.lib stub.obj
```
(`build_stub.bat` does the same in one step; it calls vcvars64 itself.)

Result: `STUB_LIB_OK`, exit 0, `ghidra_decomp_ffi.lib` = 1794 bytes.

### 2. Build the Rust exe against the stub

```powershell
$env:GHIDRA_FFI_LIB_DIR = "D:\prog\github\ghidra\docs\stage1\impl\rust-decompile\stub"
& "C:\Users\qiang\.cargo\bin\cargo.exe" build `
    --manifest-path "D:\prog\github\ghidra\docs\stage1\impl\rust-decompile\Cargo.toml"
```

Result: `CARGO_EXIT=0`, no warnings.

### 3. Run and verify exit code 0 and empty stdout

```powershell
& "D:\prog\github\ghidra\docs\stage1\impl\rust-decompile\target\debug\rust-decompile.exe"
# $LASTEXITCODE = 0
```

Result: **exit 0**, **stdout empty** (stub `run` writes nothing and Rust writes
nothing to stdout). `rust-decompile.exe` is a native PE, 169984 bytes.

## Pointing at the real library later

When `docs/stage1/impl/cpp-ffi/out/ghidra_decomp_ffi.lib` exists, either:

- **Default path (no env var):** leave `GHIDRA_FFI_LIB_DIR` unset — `build.rs`
  resolves `<crate>/../cpp-ffi/out` automatically.
- **Explicit override:**
  ```powershell
  $env:GHIDRA_FFI_LIB_DIR = "D:\prog\github\ghidra\docs\stage1\impl\cpp-ffi\out"
  cargo build --release --manifest-path Cargo.toml
  # -> target\release\rust-decompile.exe
  ```
- Release exe path (per D1): `docs/stage1/impl/rust-decompile/target/release/rust-decompile.exe`.

The C++ side must be built with `/MD` (or the CRT warning handled) and with
`/GL` if Gradle flags are used (then `/LTCG` is already passed by `build.rs`).
Ensure `ghidra_process.cc`'s `main()` was compiled with
`/Dmain=ghidra_original_main` to avoid a `main` symbol clash with the Rust
binary (per D1).