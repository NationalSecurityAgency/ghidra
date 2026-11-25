# Stage 1 W2-C Integration Report

Status: COMPLETE — build succeeded; replay acceptance NOT met (diagnosis below).

## Scope / write boundary
- Only `docs/stage1/impl/integration/**` written (this report). No changes to `docs/stage1/impl/cpp-ffi/**`, `docs/stage1/impl/rust-decompile/**`, `Ghidra/**`, or `docs/stage0/**`.
- All work done from repo root `D:\prog\github\ghidra`.

## Build (real C++ static lib + Rust exe)
Command:
```
$env:GHIDRA_FFI_LIB_DIR = "D:\prog\github\ghidra\docs\stage1\impl\cpp-ffi\out"
C:\Users\qiang\.cargo\bin\cargo.exe build --release --manifest-path docs\stage1\impl\rust-decompile\Cargo.toml
```
Result: **SUCCESS**. `Compiling rust-decompile v0.1.0`, `Finished release profile [optimized] target(s) in 20.22s`, `$LASTEXITCODE=0`.
Artifact: `docs/stage1/impl/rust-decompile\target\release\rust-decompile.exe` — **2,310,656 bytes**, 2026-11-24 19:17:35 local. No missing-symbol / LTCG / CRT errors. `build.rs` emitted `/LTCG` and the 590,293,016-byte `/GL` `/MD` lib linked cleanly via Rust's `link.exe`.
(PowerShell rendered cargo's normal stderr progress as a `NativeCommandError` block; cosmetic only — exit 0 and a runnable exe confirm success.)

## Replay smoke validation
Harness: `docs/stage0/tools/validate-replay.ps1 -Backend <rust-exe> -CaptureDir <dir> -Session <stamp> -TimeoutMs <ms>`.
Rust exe absolute path: `D:\prog\github\ghidra\docs\stage1\impl\rust-decompile\target\release\rust-decompile.exe`.

| Case | CaptureDir | Stamp | Gold bytes / SHA256 | Got bytes / SHA256 | Verdict |
|------|-----------|-------|---------------------|--------------------|---------|
| deterministic x86 | `$env:TEMP\cp-stage0-captures` | 1795512564477 | 54,916 / `DFCEA14B2FFC5734D0B586DE1DA1E180E5F7A7FA4FCB30D91363AF7379E31852` | 577 / `1AC71C071A1A09E8232EEEDEE0D1F0F2D3AB0AD5DCD17D97E0054F88AED993E9` | **FAIL** (no timeout, stderr 0 B) |
| ARM | `$env:TEMP\cp-stage0-captures-arm` | 1795513957939 | 12,604 / `F5B24399622CF566EC6F80D11787D2567A306502EBC192790FBFC7FEC749B205` | 977 / `663B8C8E98974C77A2FCDDF6D53AEED3C823942A17CC9174AA71CCAC0374385F` | **FAIL** (no timeout, stderr 0 B) |

Both summaries: `PASS=0 KNOWN-ND=0 FAIL=1 TIMEOUT=0 TOTAL=1`. Selected x86 stamp 1795512574121 was deliberately avoided — `docs/stage0/tools/golden-manifest.json:14-19` marks it intrinsically nondeterministic.

Control experiment (golden/harness sanity): same harness and same x86 stamp with default C++ backend `D:\prog\github\ghidra\Ghidra\Features\Decompiler\build\os\win_x86_64\decompile.exe` → `PASS 1795512564477 (54916 bytes)`. Goldens and harness are valid; the original C++ exe reproduces byte-for-byte.

## Errors / root cause analysis
Decoded Rust stdout (both sessions) is a stream of well-formed wire-protocol error frames: response header `\0\0\1\6`, tag `\0\0\1\16` ("decompiler"), text **`No architecture registered with decompiler`**, closer `\0\0\1\7`; repeated once per command. No garbage, no truncated frame, no crash, exit status 0 from the process, stderr empty.

That literal text is thrown at `Ghidra/Features/Decompiler/src/decompile/cpp/ghidra_process.cc:100-101` (also :220-221), in `GhidraCommand::loadParameters`, when the arch id carried by a command resolves to `archlist[id] == null`. `RegisterProgram::rawAction` (`ghidra_process.cc:170-195`) is the only place that fills `archlist`: it does `new ArchitectureGhidra(pspec,cspec,tspec,corespec,sin,sout)` then `ghidra->init(store)`. A null entry therefore means **registerProgram failed to install an ArchitectureGhidra in the FFI-linked process**; all subsequent commands then return this error. The 577/977-byte outputs are just the accumulated error frames.

Ruled out by evidence:
- **Linker / symbols / LTCG / CRT**: link succeeded with the real 590 MB lib, exe launches and executes C++ protocol code. Not a missing `extern "C"` symbol.
- **stdin/stdout ownership / binary mode**: the C++ shim sets `_O_BINARY` on both handles (`docs/stage1/impl/cpp-ffi/ffi_shim.cc:50-53`) and emits structurally correct frames, so the harness's redirected binary stdin/stdout reach the engine intact.
- **Rust argv / init order / shutdown**: `docs/stage1/impl/rust-decompile/src/main.rs:43-76` calls init → run → shutdown exactly once, keeps `CString` storage alive, and never writes to stdout.
- **Working directory / sleigh spec discovery**: re-running the Rust exe with `WorkingDirectory` set to the original `decompile.exe` directory produced the identical 577-byte output — not a cwd issue.
- **Nondeterminism**: both failures are deterministic in size/content and far from the known-ND session.

Most likely root cause (FFI component, not Rust): `docs/stage1/impl/cpp-ffi/ffi_shim.cc:48-59` reproduces only `AttributeId::initialize()`, `ElementId::initialize()`, `CapabilityPoint::initializeAll()`. The library's source inventory (`docs/stage1/impl/cpp-ffi/build.bat:29`) deliberately excludes `libdecomp.cc`, `consolemain.cc`, `interface.cc`, `bfd_arch.cc`, `raw_arch.cc`, `xml_arch.cc`. `Ghidra/Features/Decompiler/src/decompile/cpp/libdecomp.cc:20-30` shows the full library startup additionally needs `ArchitectureCapability::sortCapabilities()` and `SleighArchitecture::scanForSleighDirectories()`, which the shim omits. A second plausible mechanism is linker GC of capability singleton objects: `link.exe` pulls `.obj` files from a static lib only to satisfy unresolved externals, and Rust references only the four shim entry points, so namespace-scope registration objects in otherwise-unreferenced objects may never be constructed in the Rust-linked image even though they are in the original exe. Both hypotheses are consistent with "commands are recognized (commandmap is live) but no architecture can be installed."

These are **hypotheses**, not proven facts: I did not trace the exact throw inside `ArchitectureGhidra::init` because that would require instrumenting/rebuilding the FFI lib, which is outside my write boundary.

## W2-C acceptance verdict
- Real C++ lib + Rust exe link into a runnable exe: **PASS** (2,310,656 bytes).
- ≥1 deterministic x86 golden byte-identical: **FAIL** (0/1 tested; got 577 B vs 54,916 B).
- ARM session byte-identical 1/1: **FAIL** (got 977 B vs 12,604 B).
- Honest success/failure/blocked reporting: **PASS**.
Overall: **W2-C NOT met** — blocked entirely on FFI-side architecture registration, not on the Rust integration/link step.

## Next steps for coordinator (recommendations only — no files outside integration/** were touched)
1. Ask the cpp-ffi owner to diagnose `registerProgram` inside the FFI-linked image: add a diagnostic on `ghidra_decomp_last_error` after `ghidra->init(store)` (or a temporary stderr trace) and report the actual thrown exception; the current shim clears `g_last_error` at run start and the Rust side writes nothing to stderr, which is why we only see protocol-level errors.
2. Compare link.exe object retention: link the Rust exe with `/VERBOSE:LIB` and diff the pulled objects against the original `decompile.exe` build inventory; specifically check whether capability/architecture registration translation units are dropped.
3. Trial fix in the cpp-ffi component (do not patch in integration): either call the library's full `startDecompilerLibrary()` path (`libdecomp.cc`, adding it to `build.bat`'s source inventory) inside `ghidra_decomp_init`, or add `ArchitectureCapability::sortCapabilities()` and the required `scanForSleighDirectories()` call, then rebuild the lib and re-link. Re-run `validate-replay.ps1` for stamp 1795512564477 and ARM 1795513957939.
4. Once one x86 + ARM pass, expand to all 31 deterministic x86 sessions; treat 1795512574121 as semantic-only per the manifest.
