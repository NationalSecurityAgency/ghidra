# INT3 Fix Report — COMPUTED_CALL_TERMINATOR + flows[] correctness

STATUS: COMPLETE — code rebuilt; INT3 oracle pairs pass; WinHelloCPP regression remains clean.
Scope: only `docs/disassembly/impl/cpp-dll/**` was modified.

## Root cause
WallaceSrc.exe and WallaceVersion2.exe decode byte `0xCC` (INT3) at `0x411000` to the same p-code on both sides:
`CALLOTHER(9)` → `CALLIND(8)` → `RETURN(10)`. Java golden exports `flowType=15` (`RefType.COMPUTED_CALL_TERMINATOR`) and `flows=[]`. Previous native candidate exported `flowType=5` (`TERMINATOR`) and `flows=["0x78600"]`. `0x78600` is the CALLOTHER unique temp varnode offset in the `unique` internal space, not a code address.

## Fix 1 — flow_type 15 for CALLIND+RETURN
`ghidra_disasm_shim.cc`:
- Added `SHIM_REF_COMPUTED_CALL_TERMINATOR = 15` mirroring `RefType.java:65` (`__COMPUTED_CALL_TERMINATOR`).
- In `infer_flow_type()`, `saw_callind && saw_return` now returns 15 before the plain-return check. Plain `RET` remains 5; a `CALLIND`-only block remains 8.
- Rationale: Java maps combined call/return/indirect flags to `COMPUTED_CALL_TERMINATOR`; the old plain-return branch shadowed this case.

## Fix 2 — flows[] must not contain non-code targets
`ghidra_disasm_shim.cc`:
- `FlatOpTmp` records `first_input_space_type` from the first p-code input varnode using `VarnodeData::space->getType()`.
- `collect_flows()` accepts a flow op only when that first input is `IPTR_CONSTANT` or `IPTR_PROCESSOR`; internal/unique/register/stack spaces are skipped.
- `flow_target_from_varnode()` accepts only constant-space relative/absolute values and processor-space absolute addresses near the instruction; other spaces are rejected.
- Result: CALLOTHER/CALLIND unique temp `0x78600` no longer enters `flows`; INT3 emits `flows=[]`.

## Verification
- Build: `docs/disassembly/impl/cpp-dll/build.bat`, `BUILD_EXIT=0`; dumpbin lists all 5 exports (`ghidra_disasm_batch_decode`, `batch_free`, `init`, `last_error`, `shutdown`). DLL: `out/ghidra_disasm.dll` (2,559,488 bytes, LastWriteTime 2026-11-25 15:39:55).
- Smoke: `out/smoke_abi.log` shows `TEST_EXIT=0`, all assertions PASS, including JMP@0x100 flow=1 target=0x107, JZ@0x102 flow=2 target=0x106, RET flow=5.
- INT3 gate: `compare-oracle.ps1` on `@0x411000` golden/candidate pairs:
  - WallaceSrc: `RESULT: PASS`, strict diffs 0, normalized diffs 0, 1/1 instruction PASS; golden and candidate both `flowType=15`, `flows=[]`, `fallbackCount=0`.
  - WallaceVersion2: `RESULT: PASS`, strict diffs 0, normalized diffs 0, 1/1 instruction PASS; golden and candidate both `flowType=15`, `flows=[]`, `fallbackCount=0`.
- WinHelloCPP regression: 8/8 existing compare result JSONs are `overallPass=true` with strict diffs 0.

## Notes on sample pairing
The lead clarified that the Wallace golden/candidate captures each contain 8 JSONs but the hook's listing-dependent sampling diverges: only the `@0x411000` INT3 row is byte-identical (same filename/window) and directly pairable. The remaining 7 pairs are a known tool sampling gap (`N1-EXTRA-SAMPLES.md`), not a native shim defect; no further exact-window retries are needed. Exact-window captures made during diagnosis confirmed the same INT3 values, but the authoritative records remain the original `int3-WallaceSrc`/`int3-WallaceVersion2` goldens plus the matched `@0x411000` candidate comparison.

## Known remaining gaps
- Java FFM backend and oracle consume native `flowType` byte values directly; no Java-side change was needed.
- CALLOTHER remains ignored as a flow source; CALLIND+RETURN is the only added combined case. Non-code/unique/stack/register targets remain excluded from `flows` by design.
- Oracle-hook sample-address divergence for Wallace samples remains a tooling limitation outside cpp-dll scope.
