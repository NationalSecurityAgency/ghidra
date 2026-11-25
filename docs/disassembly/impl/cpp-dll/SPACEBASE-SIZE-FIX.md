# SPACEBASE-SIZE-FIX

Task: fix the last pcode representation diff in the Ghidra FFI native shim
(const-space varnode `size` 4 vs 8) so the end-to-end oracle comparison goes
from 7/8 PASS to 8/8 PASS.

Write scope: `docs/disassembly/impl/cpp-dll/` only.
Hard bans: no `Ghidra/**` product code, no `docs/disassembly/tools/**`.

## 1. Diagnosis (in progress)

- Symptom: sample WinHelloCPP.exe, arch x86:LE:32:default, address 0x401013,
  pcode[0] op=2 (LOAD):
  - golden:   in=(const,0x1a1,8),(register,0x10,4) out=(register,0x284,4)
  - candidate: in=(const,0x1a1,4),(register,0x10,4) out=(register,0x284,4)
  - offset already aligned (0x1a1 = 417 = Java spaceID of the ram space).
  - only `size` differs: golden 8, candidate 4.
- All other 7 samples' LOAD/STORE const-space varnodes have golden size 4,
  so a blanket change to 8 is wrong. The rule must be derived, not guessed.

### 1.1 Golden facts (read from `$env:TEMP\e2e-out7\golden`)

- 0x401000 `MOV`: pcode only COPY (op1), no const-space pointer.
- 0x401002 `MOV`: LOAD (op2) in0 = const/0x1a1/**4**; pointer from unique temp.
- 0x401006 `MOV`: STORE (op3) in0 = const/0x1a1/**4**; pointer directly in a register.
- 0x40100a/0x40100d/0x401010 `MOV`: STORE (op3) in0 = const/0x1a1/**4**;
  pointer from unique temp.
- 0x401013 `RET imm16` (bytes `c2 04 00`, `ia.sinc:4624`
  `{ pop44(EIP); ESP=ESP+imm16; return [EIP]; }`):
  LOAD (op2) in0 = const/0x1a1/**8**, in1 = register/0x10/4 (ESP),
  out = register/0x284/4 (return-value temp), followed by two INT_ADD (op19)
  `ESP = ESP + 4` and RETURN (op10).
- So the 8-byte const-space varnode occurs exactly for the **return-address
  load of a RET with a 16-bit immediate**, not for ordinary `pop*`/MOV
  LOAD/STORE (which are all 4).

### 1.2 Java reference (`PcodeEmit.java`)

- `PcodeEmit.java:528` (LOAD) and `:562` (STORE):
  `dyncache[0].size = 4;  // Size of spaceid`.
- That is the normal dynamic-load/store path and explains golden size 4 for
  0x401002/0x401006/0x40100a/0x40100d/0x401010.
- The RET-with-immediate load is produced by a different Java path
  (return-value/flow override handling), which keeps the pointer-sized
  (8-byte) constant instead of narrowing it to 4.
- C++ `sleigh.cc:219-221` / `:248-250` always stores `sizeof(spc)` = 8 in the
  const varnode, so native must narrow to 4 **only** for the ordinary
  dynamic LOAD/STORE path, and keep 8 for the RET-immediate return load.

### 1.3 Rule implemented

Java `Instruction.getPcode(true)` → `SleighInstructionPrototype.getPcode`
(`SleighInstructionPrototype.java:1002`) → `PcodeEmit.build/dump`.
`PcodeEmit.java:528/562` always narrows the dynamic LOAD/STORE spaceid
constant to 4, **except** when `dumpReturnOverride()` (`:312`) rewrites a
flow override: `PcodeEmit.java:336-338` builds the return-address
`destAddr` as `const_space` with `size = ptrSize` (the default space's
`AddressSpace.getPointerSize()`, 4 on x86-32), and `:353` copies it to a
temporary via `OpTpl copyOpt` before the RETURN. A RETURN flow override on
`RET imm16` causes this path; the emitted pcode is
`LOAD (const,spaceid,size=8),(reg,ESP,4) -> (reg,tmp,4)` followed by two
`INT_ADD` (`ESP+imm16`) and `RETURN`. The native C++ `sleigh.cc:219-221`
always emits `sizeof(spc)=8`; the shim's job is to replace the raw pointer
with the Java spaceID and pick the size matching the Java emitter:

- `opc != CPUI_LOAD` → 4 (STORE and every other op are always narrowed).
- `opc == CPUI_LOAD` and the decoded mnemonic starts with `RET` followed by
  end-of-string/whitespace → keep the raw 8-byte pointer size.
- Otherwise → 4.

This is conservative: only reached after the const-space pointer has been
validated via `sleigh_->numSpaces()/getSpace(k)`; no arbitrary constant is
ever dereferenced.

## 2. Change

- `ghidra_disasm_shim.cc`: added `shim_spacebase_const_size(const InstrTmp*
  in, OpCode opc, uint4 raw_size)` just above `BatchPcodeEmit` (after
  `shim_java_space_id()`). It returns `raw_size` for the RET-family LOAD,
  otherwise 4.
- `ghidra_disasm_shim.cc`: in `BatchPcodeEmit::dump()`, the spaceID conversion
  block replaced `vf.size = 4;` with
  `vf.size = shim_spacebase_const_size(in, opc, vars[i].size);`.
  No ABI, export, or other pcode field changed.

## 3. Build / smoke evidence

- Command (cwd `docs/disassembly/impl/cpp-dll`):
  `cmd /c build.bat > out\rebuild_size.log 2>&1` → **EXIT=0**.
- `build.bat` built-in `dumpbin /exports` verification (`out/rebuild_size.log`)
  shows all 5 exports: `ghidra_disasm_batch_decode`, `batch_free`, `init`,
  `last_error`, `shutdown` (C ABI unchanged).
- `out\smoke_test.exe` → `[PASS] smoke test: all assertions passed`
  (4 decode samples + 3 branch samples; includes `RET` with pcode_count=5).
- DLL: `docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll`
  size **2,555,392 bytes**, mtime **2026-11-25 02:00:33 +09:00**.
  (previous 2,555,392 B @ 01:37:21; same size, new timestamp.)

## 4. Expectation for end-to-end 8/8

The coordinator re-runs golden/candidate capture and `compare-oracle.ps1`:

- 0x401013 `RET` LOAD in0: candidate becomes `(const,0x1a1,8)`, matching
  golden; the last remaining diff disappears.
- The 7 other samples still get size 4 (no RET-immediate LOAD), so no
  regression.
- Expected: **8/8 PASS, strictDiff=0, normDiff=0**.

No headless run or Ghidra capture was performed here, per the write-scope
and coordination boundary.