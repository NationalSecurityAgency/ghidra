# Ghidra Disassembly FFI — Native DLL (Wave 3)

## 1. Overview

This directory holds the Windows native DLL that exposes Ghidra's SLEIGH
disassembler through the frozen 5-function C ABI declared in
`ghidra_disasm.h` (copied verbatim from
`docs/disassembly/design/batch-abi-freeze.md` §4.1). It is the C++ counterpart
to the stage-1 decompiler FFI (`docs/stage1/impl/cpp-ffi/`) and the Java FFI
(`docs/disassembly/impl/java-ffi/`).

One session (`GhidraDisasmSession`) owns a lazy map of `LanguageRuntime`
objects keyed by resolved `.sla` path. Each runtime wraps a
`DocumentStorage` (tag→path map), a `ContextInternal`, and a reusable `Sleigh`
engine. Every `batch_decode` call supplies a per-batch `SnapshotLoadImage`
backed by the caller's byte buffer; the engine is swapped onto it via
`Sleigh::reset(loader, context)`.

## 2. Build method

Prerequisites: Visual Studio 2022 Community with x64 native tools
(`vcvars64.bat`), `dumpbin.exe` on the MSVC tool path. Run from any directory:

```
docs\disassembly\impl\cpp-dll\build.bat
```

`build.bat`:
1. Calls `vcvars64.bat`.
2. Compiles the stage-1 80-source decompiler inventory, plus 10 SLEIGH
   sources (`sleigh.cc`, `sleighbase.cc`, `slghsymbol.cc`, `slghpattern.cc`,
   `slghpatexpress.cc`, `semantics.cc`, `context.cc`, `slaformat.cc`,
   `compression.cc`, `filemanage.cc`), plus 7 local zlib C sources
   (`adler32.c`, `deflate.c`, `inffast.c`, `inflate.c`, `inftrees.c`,
   `trees.c`, `zutil.c`), plus `ghidra_disasm_shim.cc`.
   Compiler flags: `/nologo /EHsc /W3 /O2 /Oy /GL /MD` plus
   `/DLOCAL_ZLIB /DNO_GZIP /DGHIDRA_DISASM_EXPORTS` and
   `/Dmain=ghidra_original_main`.
3. Links all 98 objects into a DLL with `cl /nologo /LD /Fe:out\ghidra_disasm.dll`.
4. Runs `dumpbin /exports` filtered to the five ABI symbols.

Output: `out/ghidra_disasm.dll` (and its `.lib` / `.exp` side files).

> Note: `build.bat` uses CRLF line endings because `cmd.exe` mis-parses
> LF-only batch files (it silently drops the first character of each line).

## 3. Measured results (actual run, 2026-11-24)

- **Compile**: SUCCESS — all 98 translation units compiled; only benign
  `C4267` size_t→int warnings in `filemanage.cc` lines 330/379/396 (matching
  upstream code, not our shim).
- **Link**: SUCCESS — `out/ghidra_disasm.dll` produced via LTCG (`/GL`), 98
  objects.
- **DLL size**: 2,554,368 bytes (2,494.5 KB).
- **Exports (5/5 present**, verified by `dumpbin /exports` in build.bat):

  | Ordinal | RVA      | Symbol |
  |---------|----------|--------|
  | 1       | 000F0C70 | `ghidra_disasm_batch_decode` |
  | 2       | 000F2220 | `ghidra_disasm_batch_free` |
  | 3       | 000F09D0 | `ghidra_disasm_init` |
  | 4       | 000F2420 | `ghidra_disasm_last_error` |
  | 5       | 000F2240 | `ghidra_disasm_shutdown` |

- **History of build fixes** (all within the 3-round shim-fix budget — in
  fact zero shim source changes were needed after the initial API correction):
  1. Round 1: `link.exe` used with `cl.exe` flags (`/LD /GL /MD`) →
     `LNK4044` + `LNK1561 (must define entry point)`. Fixed by linking with
     `cl /LD` instead.
  2. Round 2: `LNK2001` unresolved `PatternEquation::release`,
     `TokenPattern::getMinimumLength`, `PatternExpression::decodeExpression`,
     `OperandValue::decode`, `ConstantValue::decode`, etc. (26 symbols from
     `slghsymbol.cc`). Fixed by adding `slghpatexpress.cc` to `SLEIGH_SRCS`.
  3. Round 3: build succeeded; no source-level errors.
  No listed `.cc` or zlib source required a source edit; all were compiled
  as-is. The only compile diagnostics were the upstream `filemanage.cc`
  `C4267` warnings noted above.

## 4. ABI implementation notes

- `ghidra_disasm_init`: idempotent `std::once_flag` guard around
  `AttributeId::initialize()` / `ElementId::initialize()`. `argv[1..argc-1]`
  are stored as `.sla` search-path hints (unused if `sla_path` is passed
  directly in every request).
- `ghidra_disasm_batch_decode`:
  - Validates `session`, `request`, `end >= start`,
    `bytes_len >= end - start`, and non-null `bytes`.
  - Resolves the `.sla` path from `request->sla_path`, else treats
    `request->arch_id` as a path and probes `search_path\arch_id.sla`.
  - Lazily creates the `LanguageRuntime`: builds a minimal XML document
    `<sleigh>PATH</sleigh>` in a `DocumentStorage`, calls `registerTag`, then
    `new Sleigh(nullptr, context)` + `sleigh->initialize(*docstore)` (which
    opens and parses the `.sla`). Cached per path for reuse.
  - Per batch: constructs `SnapshotLoadImage(bytes, bytes_base_addr,
    bytes_len)` and calls `sleigh->reset(&loader, context)`.
  - Applies `initial_context_words` via `ContextInternal::setContextChangePoint`
    at the batch start address (full mask per word). See simplification S2.
  - Walk `[start, end)`: `Sleigh::instructionLength(Address)` gives the length;
    `printAssembly` yields the mnemonic token; `oneInstruction` emits flat
    p-code. Status mapping:
    - `0` OK — normal decode.
    - `1` Unknown — `instructionLength <= 0` (undecodable).
    - `2` Insufficient — `addr + len > end`.
    - `3` NestedDelaySlot — reserved, not produced in v1 (see S3).
    - `4` Other — a C++ exception escaped from `instructionLength` /
      `printAssembly` / `oneInstruction`.
  - Result ownership: one `malloc`'d block per batch laid out as
    `[BatchBlockHeader][DecodedInstruction[]][VarnodeFlat pool]
     [PcodeOpRawFlat[]][mnemonic strings]`. All pointers are patched into
    that block before return, so the result is self-contained.
- `ghidra_disasm_batch_free`: locates the header immediately before
  `results`, checks magic `'GDIS'`, and `free`s the whole block. `NULL` safe.
- `ghidra_disasm_shutdown`: deletes all runtimes (Sleigh, ContextInternal,
  DocumentStorage), clears paths, deletes the session, clears the error.
- `ghidra_disasm_last_error`: thread-local `std::string` buffer; returns
  `c_str()`. The session argument is ignored by design (ABI compatibility).

## 5. Known simplifications / unimplemented fields

- **S1 — flow_type / flows / flow_count**: all left at `0` / `NULL` / `0`.
  No control-flow classification is extracted from the p-code in v1.
- **S2 — initial context words**: the packed `uint4[]` is installed as
  per-word full-mask change points at the batch start address, rather than
  decoding the per-language context-bit layout (`ContextCache.java:25-83`).
  The Java side currently passes a single placeholder word (value 0), so
  this is behaviorally equivalent for the present integration. A future
  revision should map words to registered `ContextBitRange` variables.
- **S3 — delay slots**: `has_delay_slots`, `delay_slot_depth`,
  `delay_slot_byte_count` are always `0`. `is_in_delay_slot` mirrors
  `request->flags & 1`; nested-delay-slot status (`3`) is never produced.
- **S4 — context deltas**: `context_deltas` / `context_delta_count` are
  always `NULL` / `0`; no `ContextInternal` commit is exported in v1.
- **S5 — mnemonic text**: only the mnemonic token from
  `AssemblyEmit::dump(..., mnem, body)` is stored; the operand `body` string
  is discarded. `fall_through` = `address + length` (redundant, per the ABI).
- **S6 — Sleigh reuse / loader lifetime**: the per-batch
  `SnapshotLoadImage` lives on `batch_decode`'s stack; `Sleigh` retains a
  raw pointer to it after return. It is never dereferenced until the next
  call's `reset()` replaces it. A future revision may heap-own the loader
  inside the runtime for extra safety.
- **S7 — over-read margin**: the caller supplies `bytes_len` including the
  over-read margin (`batch-abi-freeze.md` §2); the shim does not add its own
  16-byte pad — it relies on the caller's buffer as specified by the ABI.

## 6. Deviations from design docs

1. **Source inventory** (`cpp-host-design.md` §构建增量): the doc lists 9
   SLEIGH `.cc` files, but linking fails with 26 unresolved symbols without
   `slghpatexpress.cc`. The build script compiles **10** SLEIGH `.cc` files
   (the original 9 + `slghpatexpress.cc`). This is the minimal addition that
   links cleanly.
2. **Runtime map key**: design doc says "per `arch_id`" (int). The frozen ABI
   (`ghidra_disasm.h`) declares `arch_id` as `const char*` and also allows a
   separate `sla_path`; the shim therefore keys the map by the resolved
   `.sla` path string. Functionally equivalent for one-language-per-.sla.
3. **Sleigh ownership**: design doc describes `LanguageRuntime` as holding
   `Sleigh+ContextInternal+DocumentStorage`; the shim does (it keeps one
   reusable `Sleigh`), swapping its loader per batch via `reset()` — exactly
   the described per-batch `SnapshotLoadImage` pattern.
4. **Link method**: design doc says "link with `/LD /Fe:ghidra_disasm.dll`";
   implemented via `cl /LD` (not `link.exe`) because `/LD` is a `cl.exe`
   option and LTCG (`/GL`) objects require the compiler-driver link.

## 7. Tool / round log

- Initial tool call created `ghidra_disasm_shim.cc` skeleton (discipline rule).
- Header + design + stage1 build.bat + Ghidra reference sources were read
  (all read-only, ≤100 lines per call).
- Shim fully corrected to the **actual** `ghidra_disasm.h` field names/signatures
  and the real Ghidra API (`LoadImage::loadFill`, 3-arg `AssemblyEmit::dump`,
  array-form `PcodeEmit::dump`, `Sleigh(loader, ctx)` + `initialize`, etc.).
- `build.bat` written from scratch; fixed LF→CRLF (`cmd.exe` parse issue),
  `link.exe`→`cl /LD`, and added `slghpatexpress.cc`.
- Final run: exit code 0, 5/5 exports, DLL size as reported above.
