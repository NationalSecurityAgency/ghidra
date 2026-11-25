# Toolchain Feasibility Spike: Rust (MSVC) + C++ (MSVC) Mixed Link

Status: COMPLETE — **VERDICT: VIABLE (with caveats)**

## 1. Goal

Prove or disprove that a Rust binary (MSVC target) can link against the existing
C++ decompiler engine (MSVC toolchain) in this checkout, and record exact
reproducible commands.

**Conclusion:** Viable. A Rust binary built with `cargo` (default `x86_64-pc-windows-msvc`
target) successfully linked to a C++ static library compiled with `cl.exe` from VS 2022,
and calling the exported `extern "C"` function worked at runtime. A real decompiler
source file (`marshal.cc`) also compiled cleanly with the Gradle-derived MSVC flags,
confirming the include paths and defines are reproducible outside Gradle.

## 2. Environment (verified)

- Repo root: `D:\prog\github\ghidra`
- Rust: `cargo 1.100.0 (3acc79c0c 2026-11-05)`, `rustc 1.100.0 (0ef1bc386 2026-11-09)`,
  host target `x86_64-pc-windows-msvc`, LLVM 23.1.5 (`C:\Users\qiang\.cargo\bin\`)
- Java: JDK 25 (`C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot`)
- Visual Studio 2022 Community: MSVC `14.44.35207`, `cl.exe` at
  `C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe`
- Windows SDK: `10.0.26100.0` (`C:\Program Files (x86)\Windows Kits\10`)
- `vcvars64.bat`: `C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat`
- VS 2022 Community ATL is missing, but this does not affect the decompiler.

## 3. C++ Source Inventory (compiled into `decompile.exe`)

Source of truth: `Ghidra/Features/Decompiler/buildNatives.gradle`, `decompile` component,
`targetPlatform "win_x86_64"`, lines 35–148. Source directory:
`Ghidra/Features/Decompiler/src/decompile/cpp/`.

Note: `buildNatives.gradle` defines two native components — `decompile` (the executable,
the target of this spike) and `sleigh` (a separate compiler tool). The `main()` used by
`decompile.exe` is in `ghidra_process.cc` (line 511); `consolemain.cc`, `sleighexample.cc`,
`slgh_compile.cc`, `test.cc` also contain `main()` but are NOT in the `decompile` include
list.

The 80 `.cc` files compiled into `decompile.exe` (all from `src/decompile/cpp/`,
in Gradle declaration order):

```
marshal.cc, space.cc, float.cc, address.cc, pcoderaw.cc, translate.cc, opcodes.cc,
metatype.cc, globalcontext.cc, capability.cc, architecture.cc, options.cc, graph.cc,
cover.cc, block.cc, cast.cc, typeop.cc, database.cc, cpool.cc, comment.cc,
stringmanage.cc, modelrules.cc, fspec.cc, action.cc, loadimage.cc, varnode.cc, op.cc,
type.cc, variable.cc, varmap.cc, jumptable.cc, emulate.cc, emulateutil.cc, flow.cc,
userop.cc, expression.cc, multiprecision.cc, funcdata.cc, funcdata_block.cc,
funcdata_varnode.cc, unionresolve.cc, funcdata_op.cc, pcodeinject.cc, heritage.cc,
prefersplit.cc, rangeutil.cc, ruleaction.cc, subflow.cc, transform.cc, blockaction.cc,
merge.cc, double.cc, constseq.cc, bitfield.cc, coreaction.cc, condexe.cc, override.cc,
dynamic.cc, crc32.cc, prettyprint.cc, printlanguage.cc, printc.cc, printjava.cc,
memstate.cc, opbehavior.cc, paramid.cc, ghidra_arch.cc, inject_ghidra.cc,
ghidra_translate.cc, loadimage_ghidra.cc, typegrp_ghidra.cc, database_ghidra.cc,
ghidra_context.cc, cpool_ghidra.cc, ghidra_process.cc, comment_ghidra.cc,
string_ghidra.cc, signature.cc, signature_ghidra.cc, xml.cc
```

(That is 79 explicitly listed files plus the generated `xml.cc`; 80 total in the include
block.) Files `callgraph.cc`, `ifacedecomp.cc`, `ifaceterm.cc`, `interface.cc`, and
`grammar.cc` are commented out in the Gradle file — excluded from the release build.)

MSVC flags/defines for `win_x86_64` (from `buildNatives.gradle` lines 243–271):
- Compiler: `/EHsc /W3 /O2 /Oy /GL`
- Defines: `_SECURE_SCL=0`, `_HAS_ITERATOR_DEBUGGING=0`, `WINDOWS`, `_WINDOWS`, `WIN32`,
  `_WIN32`, `WIN64`, `_WIN64`
- C compiler: `/W3 /O2 /Oy /GL`, defines `_CRT_SECURE_NO_DEPRECATE`,
  `_CRT_NONSTDC_NO_DEPRECATE`, `ZLIB_WINAPI`
- Linker: `/LTCG` (required because of `/GL`)

## 4. Minimal Mixed-Link Experiment — SUCCESS

Scratch directory: `docs/stage1/spikes/mixed-link/`. Files created:
- `add.cc` — `extern "C" int add(int a, int b) { return a + b; }`
- `add_main.cpp` — C++ smoke-test main (not needed for the Rust path)
- `Cargo.toml` — package `mixed-link-spike`, edition 2021
- `src/main.rs` — Rust `extern "C" { fn add(...) }` calling `add(2,3)`, asserts result 5
- `build_cpp.bat`, `build_marshal.bat` — generated command wrappers

### Step 1 — Compile C++ static lib with MSVC

```
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cd /d D:\prog\github\ghidra\docs\stage1\spikes\mixed-link
cl /nologo /EHsc /O2 /c add.cc /Fo:add.obj
lib /nologo /OUT:add.lib add.obj
```
Output: `add.obj` (623 bytes), `add.lib` (842 bytes), `CXX_LIB_OK`, exit 0.

### Step 2 — Build + run Rust binary linking to the C++ lib

PowerShell (run from the scratch dir; `cl`/`lib` already ran under vcvars64 above):

```powershell
$root = "D:\prog\github\ghidra\docs\stage1\spikes\mixed-link"
$env:CARGO_TARGET_DIR = "$root\target"
$env:RUSTFLAGS = "-L native=$root -l static=add"
& "C:\Users\qiang\.cargo\bin\cargo.exe" build --manifest-path "$root\Cargo.toml"
& "$root\target\debug\mixed-link-spike.exe"
```
Result: `cargo exit=0`; program printed `add(2,3) = 5`; `run exit=0`.
Warning emitted (non-fatal): `LINK : warning LNK4098: 默认库"LIBCMT"与其他库的使用冲突；请使用 /NODEFAULTLIB:library`
— CRT mismatch between Rust's CRT choice and `cl.exe` default `/MD`. Can be resolved by
compiling the C++ with `/MD` explicitly (matching Rust) or adding
`-C link-arg=/NODEFAULTLIB:LIBCMT` to `RUSTFLAGS` when the C++ is compiled with `/MT`.

### Step 3 — Link variant using a build.rs (recommended for the real project)

For the production refactor, add to the Rust crate's `build.rs`:
```rust
fn main() {
    println!("cargo:rustc-link-search=native=<path-to-cpp-lib-dir>");
    println!("cargo:rustc-link-lib=static=<cpp-lib-name>");
}
```
This avoids global `RUSTFLAGS` and is the standard way to express native dependencies.

## 5. Existing-Source Compile Check (`marshal.cc`) — SUCCESS

Command (using the exact Gradle MSVC flags/defines for `decompile`, plus the source dir as
include path; no other include dirs were needed):

```
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cd /d D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp
cl /nologo /c /EHsc /W3 /O2 /Oy /GL /D_SECURE_SCL=0 /D_HAS_ITERATOR_DEBUGGING=0 /DWINDOWS /D_WINDOWS /DWIN32 /D_WIN32 /DWIN64 /D_WIN64 /I"D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp" marshal.cc /Fo:D:\prog\github\ghidra\docs\stage1\spikes\mixed-link\marshal.obj
```
Result: `MARSHAL_OK`, exit 0, `marshal.obj` = 2,954,322 bytes (large because of `/GL`
LTCG). Include paths and defines work outside Gradle; no additional SDK/JNI headers were
needed for this file.

## 6. Caveats

1. **CRT / LNK4098**: Rust's MSVC target links a different CRT default than `cl.exe`'s
   default `/MD`. The spike worked despite the warning, but the real project should
   standardize CRT selection (`/MD` on the C++ side) or explicitly exclude the unwanted
   default library. Mismatched CRTs across DLL boundaries can cause heap corruption if
   allocations cross the boundary.
2. **`extern "C"` ABI boundary**: Rust can only safely call C-ABI functions. The engine's
   public API must be wrapped in `extern "C"` shims (plain structs, no C++ classes,
   exceptions, or STL types across the boundary) — the same boundary `decompile.exe`'s
   callers would need.
3. **`/GL` + `/LTCG`**: Gradle compiles with `/GL`; a C++ static lib built with `/GL`
   must be linked with `/LTCG` (via `link.exe` or by Rust's linker with an explicit
   flag). Rust's default linker is `link.exe` from the MSVC toolchain when targeting
   `x86_64-pc-windows-msvc`, so this is satisfiable, but the flag must be passed.
4. **Only a single file was compiled**: `marshal.cc` compiled, but this does NOT prove
   all 80 `.cc` files compile or that the full engine links into a Rust binary. A full
   engine build is out of scope for this spike; integration risk remains in whole-program
   link order, symbol visibility, and any platform-specific sources.
5. **Gradle still owns the C++ build (for now)**: The repro above uses raw `cl.exe`/`lib.exe`.
   The production design can either keep Gradle producing a `.lib` and have Rust link to
   it, or replace Gradle's compile step with a `cc`/`cmake` crate — both are viable.
6. **ATL missing**: Not relevant to the decompiler (only PDB native support).

## 7. Exact Commands Summary (copy-paste reproducible)

```bat
:: 1. C++ lib
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cd /d D:\prog\github\ghidra\docs\stage1\spikes\mixed-link
cl /nologo /EHsc /O2 /c add.cc /Fo:add.obj
lib /nologo /OUT:add.lib add.obj

:: 2. Rust link+run (PowerShell)
$env:CARGO_TARGET_DIR = "D:\prog\github\ghidra\docs\stage1\spikes\mixed-link\target"
$env:RUSTFLAGS = "-L native=D:\prog\github\ghidra\docs\stage1\spikes\mixed-link -l static=add"
& "C:\Users\qiang\.cargo\bin\cargo.exe" build --manifest-path "D:\prog\github\ghidra\docs\stage1\spikes\mixed-link\Cargo.toml"
& "D:\prog\github\ghidra\docs\stage1\spikes\mixed-link\target\debug\mixed-link-spike.exe"
:: expected: add(2,3) = 5

:: 3. Real source compile
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cd /d D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp
cl /nologo /c /EHsc /W3 /O2 /Oy /GL /D_SECURE_SCL=0 /D_HAS_ITERATOR_DEBUGGING=0 /DWINDOWS /D_WINDOWS /DWIN32 /D_WIN32 /DWIN64 /D_WIN64 /I"D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp" marshal.cc /Fo:D:\prog\github\ghidra\docs\stage1\spikes\mixed-link\marshal.obj
```

## 8. Verdict

**VIABLE (with caveats).** Rust(MSVC) + C++(MSVC) mixed linking works in this checkout:
the hello-world mixed link ran successfully, and a real decompiler source file compiled
with the exact Gradle-derived flags. The path is clear for a Rust `decompile.exe`
replacement that links to a C++ static library of the engine, provided the C++ API is
exposed through `extern "C"` shims, CRT selection is standardized (`/MD`), and `/LTCG`
is passed when `/GL`-built objects are linked.
