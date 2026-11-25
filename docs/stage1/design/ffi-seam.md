# FFI Seam Design — Rust binary driving the existing C++ decompiler

Status: design investigation (document-only). No production source modified.
Scope: smallest viable C ABI that lets a Rust `main()` own process/pipe/args while all
decompilation logic stays in `Ghidra/Features/Decompiler/src/decompile/cpp/`, preserving
byte-for-byte stdout output.

## 1. Options compared: (A) Rust implements protocol, C++ exposed as individual engine ops vs (B) Rust owns process and calls a thin C++ entry point running `GhidraCapability::readCommand`

### Option A — Rust implements protocol, C++ exposed as individual engine ops

Rust would parse the Java framing (`00 00 01 xx` sentinels), PackedFormat varints, verb
strings, XML parameters, callbacks from C++ (`getPcode`/`getBytes`/`getPcodeInject`), and
then call one exported C++ function per operation (`registerProgram`, `decompileAt`, ...).
This should be rejected for byte-for-byte fidelity. The framing and command layer are not
separable in practice: `GhidraCapability::readCommand` (`ghidra_process.cc:457-479`) aligns
to sentinel type 2, reads the verb, dispatches through `commandmap` (`:492-499`), and each
`GhidraCommand::doit()` (`ghidra_process.hh:97`) runs `loadParameters()` → `rawAction()` →
`sendResult()`. Even the "bad command" response writes four separate `out.write()` calls
including sentinel 6/16/17/7 (`:470-474`). Reimplementing that in Rust would duplicate
`PackedEncode/PackedDecode` (`marshal.hh:503-701`), all 7 verbs, and the reverse-callback
byte sequences — a huge surface where any rounding, varint, or write-order difference
changes bytes. This is a port, not a seam, and contradicts the phase-1 plan that Rust do
protocol/lifecycle while C++ keeps the logic.

### Option B — Rust owns process/pipe I/O, C++ runs the existing command loop

Rust's `main()` handles the process-level shell: command-line args, signal/pipe setup,
binary-mode setup, and calling exactly one C++ entry point that performs
`AttributeId::initialize()`, `ElementId::initialize()`, `CapabilityPoint::initializeAll()`,
then `while(status==0) status = GhidraCapability::readCommand(cin,cout);`, then
`GhidraCapability::shutDown()` (all in the current `main`, `ghidra_process.cc:511-530`).
The C++ engine continues to own the wire protocol, dispatch, callbacks, and all output
formatting, so stdout bytes are produced by the same code path as the original exe. The
FFI seam is one init call, one blocking run-loop call, one shutdown call, plus an opaque
handle; no verb, sentinel, PackedFormat, or callback semantics cross the boundary.

If Rust must be more than a launcher, the only safe division is at the byte stream: make
Rust pass `stdin`/`stdout` file descriptors (or C `FILE*`/`istream`/`ostream` wrappers) into
the C++ loop and let C++ keep the readCommand/dispatch/response code. Any attempt to move
framing into Rust reintroduces Option A's byte-fidelity risk.

### Recommendation and risk comparison

**Recommend Option B.** It is strictly smaller-risk for byte-for-byte output: the code that
writes the wire bytes stays unchanged, and the ABI surface is constant (not per-command).
Option A has a materially larger protocol surface (7 verbs, 10+ sentinels, 19 Java
callbacks, varint/header encoding) and any divergence in write order or buffer boundary
breaks compatibility. Option B's only new risk is lifetime/ownership of the process and
streams, which is manageable with one opaque handle and an explicit shutdown.

## 2. One-time global/static state that must be initialized exactly once

All references below are under `Ghidra/Features/Decompiler/src/decompile/cpp/`.

- `signal(SIGSEGV, &segvHandler)` — `ghidra_process.cc:516`, handler at `:503-507`. Must be
  installed exactly once on Windows to suppress the OS crash dialog. The handler calls
  `_Exit(1)`; no cleanup. A Rust panic hook or second `signal()` call must not override it.
- `_setmode(_fileno(stdin), _O_BINARY)` and `_setmode(_fileno(stdout), _O_BINARY)` —
  `ghidra_process.cc:519-520` (under `#ifdef _WINDOWS`, `:517-521`). Must happen before any
  C++ stream I/O, otherwise Java's binary frames are corrupted by CRLF translation or 0x1A
  handling.
- `AttributeId::initialize()` — `ghidra_process.cc:522` (also `libdecomp.cc:23,35,47`).
- `ElementId::initialize()` — `ghidra_process.cc:523` (also `libdecomp.cc:24,36,48`).
- `CapabilityPoint::initializeAll()` — `ghidra_process.cc:524` (also `libdecomp.cc:25,37,49`;
  implementation `capability.cc:40-46`, which calls each registered capability's
  `initialize()`). This populates `GhidraDecompCapability::initialize()` → `commandmap`
  (`:492-499`); without it `readCommand` finds no verbs.
- `GhidraCapability::commandmap` — static map declared `ghidra_process.hh:47`; populated by
  the singleton `GhidraDecompCapability` (`ghidra_process.hh:59-65`) during
  `initializeAll()`. Owned/freed by `shutDown()` (`ghidra_process.cc:481-487`).
- `GhidraCommand` objects hold `istream &sin` / `ostream &sout` bound to global `cin`/`cout`
  at construction (`ghidra_process.hh:80-89`). They must be constructed only after the
  streams are in binary mode and must remain bound to the same streams for the process
  lifetime (`main` uses `cin,cout` at `:527`).
- The `ArchitectureGhidra` instances created by `registerProgram` are managed by the C++
  backend for the session and cleaned up by `deregisterProgram`/`flushNative`; no Rust-side
  equivalent state should be created.

Initialization order in the original `main` is significant: signal/mode → AttributeId →
ElementId → CapabilityPoint → loop → shutDown. Mirror it exactly in the C++ entry-point
function; Rust should not interleave its own initialization between those steps.

## 3. Recommended option: sketch of the C ABI (text only)

One opaque handle hides all C++ types (no STL, no classes, no exceptions in the ABI).
Suggested signatures (names illustrative; text only, no source file produced):

- `typedef struct GhidraDecompSession GhidraDecompSession;` (opaque pointer type).
- `int ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out_session)`
  — performs the one-time initialization from §2 in the exact original order; returns 0
  on success, non-zero on failure; stores a heap-allocated handle. Rust calls this once.
- `int ghidra_decomp_run(GhidraDecompSession *session)` — blocking; runs the existing
  `while(status == 0) status = GhidraCapability::readCommand(cin, cout);` loop
  (`ghidra_process.cc:526-528`) and returns the terminal status. No protocol data crosses
  this boundary.
- `void ghidra_decomp_shutdown(GhidraDecompSession *session)` — calls
  `GhidraCapability::shutDown()` (`ghidra_process.cc:481-487`), frees the handle, and
  invalidates the pointer. Never called twice.
- `const char *ghidra_decomp_last_error(GhidraDecompSession *session)` — optional, only for
  reporting init/run failures to Rust's stderr; must not be written to stdout.

Notes:
- The C++ side of these functions must live in a small `extern "C"` shim compiled with the
  same MSVC runtime as the engine; it catches all C++ exceptions and converts them to
  integer return codes, so nothing unwinds into Rust.
- The shim links the existing decompiler objects unchanged; it does **not** copy or
  reimplement `ghidra_process.cc`'s command bodies. At most the `main()` wrapper is
  replaced by the exported init/run/shutdown trio.
- If pipe ownership must move to Rust, add an init variant taking two CRT file descriptors
  (or `FILE*`) and constructing C++ `istream`/`ostream` over them inside the shim; Rust
  must then relinquish those fds to C++ for the session lifetime.

## 4. Risks and mitigations

- **Global static initialization**: `AttributeId`, `ElementId`, `CapabilityPoint`, `commandmap`,
  and the `GhidraCommand` stream bindings are process-global. Mitigation: init exactly once
  in `ghidra_decomp_init`, never re-init after shutdown, and keep one session per process.
- **MSVC ABI / C++ mangling**: Rust cannot call C++ mangled names or pass STL types across
  FFI. Mitigation: `extern "C"` shim with only POD (integers, pointers, `char*`), opaque
  handle, and the same MSVC toolchain/runtime as the engine.
- **Exception propagation**: C++ exceptions (e.g. from malformed protocol) unwinding into
  Rust is undefined behavior. Mitigation: wrap the whole shim body in `try/catch(...)`,
  map to return codes, and ensure `readCommand`'s error responses are still written by
  C++ before returning.
- **stdin/stdout ownership & buffering**: original exe sets binary mode and uses global
  `cin`/`cout` (`:519-520`, `:527`). Mitigation: set binary mode once in the shim before
  first stream use; do not let Rust read from stdin or write to stdout while the run loop
  is active; if Rust logs, use stderr only; flush semantics remain with C++.
- **SIGSEGV handler**: `_Exit(1)` bypasses Rust cleanup. Mitigation: document that a native
  crash terminates the process immediately, matching original behavior; do not install a
  competing Rust signal handler.
- **Build/link risk**: if Rust links the C++ static lib, ensure the CRT and runtime library
  match the decompiler build (`/MD` vs `/MDd`) to avoid heap/allocator mismatch; keep all
  allocation/deallocation inside the shim.
- **Byte-for-byte verification**: the stage-0 proxy captures at
  `docs/stage0/crosscheck.md` §6 (e.g. `$env:TEMP\cp-stage0-captures\stdin-1795512564477.bin`
  / `stdout-1795512564477.bin`) can be replayed against the FFI binary; compare stdout
  bytes exactly.

## 5. Open questions

- Exact build mechanism for the shim (separate static lib linked by Rust via `build.rs`, or
  a C-compatible DLL loaded at runtime) depends on how the C++ engine is currently built;
  not resolved here.
- Whether Rust must own the event loop for any reason beyond process lifecycle (e.g. wanting
  to intercept `flushNative` from Java side) is out of scope; if so, see Option A caveat.
- Callback queries (`getPcode`, `getBytes`, `getPcodeInject`) remain entirely in C++ and need
  no FFI surface under Option B; confirm no future requirement routes them through Rust.
