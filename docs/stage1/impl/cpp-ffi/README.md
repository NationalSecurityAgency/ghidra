# Stage 1 C++ FFI static library (ghidra_decomp_ffi)

## Purpose

Produce `out/ghidra_decomp_ffi.lib` exposing the frozen `extern "C"` ABI
(D1) for the Rust side, by compiling the Ghidra decompiler C++ engine
(80 `.cc` sources) into objects with the original `main` renamed via
`/Dmain=ghidra_original_main`, then linking a single static library.

Option B: the C++ engine keeps **all** wire-protocol behavior.
`ghidra_decomp_run` runs the engine's own `readCommand` loop on
`std::cin`/`std::cout`; no protocol data crosses the ABI boundary.

## Frozen ABI (D1)

```c
typedef struct GhidraDecompSession GhidraDecompSession;
int  ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out);
int  ghidra_decomp_run(GhidraDecompSession *s);
void ghidra_decomp_shutdown(GhidraDecompSession *s);
const char *ghidra_decomp_last_error(GhidraDecompSession *s);
```

Names, signatures, and order are frozen per `docs/stage1/decision-log.md` D1.

## Deliverables in this directory

| File | Role |
|------|------|
| `ffi_shim.cc` | New shim `.cc` implementing the four `extern "C"` entry points, mirroring `ghidra_process.cc:511-530` initialization order. |
| `build.bat` | Reproducible MSVC build script (compiles all 80 engine sources + shim, links `out/ghidra_decomp_ffi.lib`, runs symbol check). |
| `out/ghidra_decomp_ffi.lib` | Produced static library (x64, MSVC 14.44.35207, `/MD` CRT). |
| `obj/` | Intermediates (81 `.obj` files: 80 engine + 1 shim). |
| `README.md` | This file. |

## Build

Run from any directory; `build.bat` calls `vcvars64.bat` itself.

```bat
D:\prog\github\ghidra\docs\stage1\impl\cpp-ffi\build.bat
```

### Compiler invocation (per source)

```
cl /nologo /EHsc /W3 /O2 /Oy /GL /MD ^
   /D_SECURE_SCL=0 /D_HAS_ITERATOR_DEBUGGING=0 ^
   /DWINDOWS /D_WINDOWS /DWIN32 /D_WIN32 /DWIN64 /D_WIN64 ^
   /Dmain=ghidra_original_main ^
   /I"D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp" ^
   /c "<src>.cc" /Fo:"<obj>\<name>.obj"
```

Flags are the Gradle-derived set for `decompile` `win_x86_64` from
`buildNatives.gradle` (documented in `docs/stage1/design/toolchain-spike.md`
§3), plus:
- `/MD` — CRT parity with the Rust `x86_64-pc-windows-msvc` target (avoids
  LNK4098 CRT-mismatch heap-corruption risk noted in the spike §6.1).
- `/Dmain=ghidra_original_main` — renames the engine's original `main`
  (`ghidra_process.cc:511`) so it does not conflict with Rust's `main`.

### Link

```
lib /nologo /OUT:"out\ghidra_decomp_ffi.lib" "obj\*.obj"
```

`/LTCG` is **not** applied here: it is a link-time flag and the final
link is performed by Rust's `link.exe` (MSVC toolchain). The `/GL` objects
are `LTCG`-ready; the Rust `build.rs` must pass `-C link-arg=/LTCG` when
it links this `.lib`.

## Shim design

`ffi_shim.cc` reproduces `ghidra_process.cc:503-530` exactly, in order:

1. `std::signal(SIGSEGV, ffi_segv_handler)` — local copy of the original
   `segvHandler` (`_Exit(1)`, no cleanup, suppresses the OS crash dialog).
2. `_setmode(_fileno(stdin), _O_BINARY)` + same for `stdout` (Windows only).
3. `ghidra::AttributeId::initialize()`.
4. `ghidra::ElementId::initialize()`.
5. `ghidra::CapabilityPoint::initializeAll()`.
6. `ghidra_decomp_run` loops
   `while (status == 0) status = ghidra::GhidraCapability::readCommand(std::cin, std::cout);`
   — identical to the original loop at `ghidra_process.cc:526-528`.
7. `ghidra_decomp_shutdown` calls `ghidra::GhidraCapability::shutDown()`
   (`ghidra_process.cc:481-487`) then frees the handle.

`GhidraDecompSession` is an opaque token struct; the engine holds no
per-session C++ state today, so the handle exists only to satisfy the ABI.
All entry points are wrapped in `try/catch(...)` (and `catch(const std::exception&)`
for `run`); failures store a string in a static `g_last_error` retrievable
via `ghidra_decomp_last_error`. No C++ exception or STL type ever crosses
the ABI boundary.

## Source inventory: 80 files (xml.cc present)

The Gradle inventory (`buildNatives.gradle`, `decompile` component,
`win_x86_64`) is 79 explicitly-listed sources plus the generated `xml.cc`
= 80 total. In this checkout `xml.cc` **is present** at
`Ghidra/Features/Decompiler/src/decompile/cpp/xml.cc` (confirmed by glob),
so all 80 sources were compiled — the "79/80" caveat from the spike does
**not** apply here. Files commented out in Gradle (`callgraph.cc`,
`ifacedecomp.cc`, `ifaceterm.cc`, `interface.cc`, `grammar.cc`) are
correctly excluded, as are the non-`decompile` `main()`-bearing files
(`consolemain.cc`, `sleighexample.cc`, `slgh_compile.cc`, `test.cc`).

Build output reported `[lib] ghidra_decomp_ffi.lib from 80 engine objects + shim`
and 81 `.obj` files exist under `obj/`.

## Symbol verification

`build.bat` runs:

```
dumpbin /linkermember out\ghidra_decomp_ffi.lib | findstr /C:"ghidra_decomp_init" /C:"ghidra_decomp_run" /C:"ghidra_decomp_shutdown" /C:"ghidra_decomp_last_error"
```

Output (undecorated, as expected for `extern "C"`):

```
 1882DFCE ghidra_decomp_init
 1882DFCE ghidra_decomp_last_error
 1882DFCE ghidra_decomp_run
 1882DFCE ghidra_decomp_shutdown
```

The remaining lines are decorated C++ string literals
(`??_C@_0BE@MCCHAPKL@ghidra_decomp_run?3?5@`, etc.) — the `ghidra_decomp_run`
substring inside those is the message text, not a function symbol. All four
real symbols appear bare.

## Blockers

None for this stage.

Known follow-ups (outside Stage 1 C++ scope):
- The 590 MB `.lib` is large because of `/GL` (LTCG) objects; this is expected
  and the final Rust link must pass `/LTCG`. Consider `/Gy` or archiving without
  `/GL` if size becomes a concern.
- `ghidra_decomp_run` blocks on `std::cin` until Java disconnects (by design,
  D1). The Rust caller owns the stream plumbing.
- CRT: built `/MD`; Rust target must match (default for `x86_64-pc-windows-msvc`).