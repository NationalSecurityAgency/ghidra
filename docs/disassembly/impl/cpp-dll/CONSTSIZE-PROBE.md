# CONSTSIZE Probe — C++ const varnode raw_size

STATUS: ROLLED BACK — scheme 1 (unconditional raw_size) failed regression; RET-only baseline restored; probe removed.

## Purpose
Determine the C++-side raw `size` of constant-space input varnodes (POP / stmdb: 4 vs 8) and remove the shim's incorrect narrowing.

## G0 result
Native C++ SLEIGH const-space input varnodes carry `raw_size = 8` (ptrSize) for x86 `POP` / `stmdb` base constants, even when the constant is not a known `AddrSpace*`. The earlier candidate value of 4 was caused by the shim narrowing ordinary `LOAD`/`STORE` spaceID constants, not by the native decoder. Byte constants with `size=1` were already correct and are unaffected.

## Final fix
- File: `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`
- `shim_spacebase_const_size(const InstrTmp*, OpCode, uint4 raw_size)` now returns `raw_size` unconditionally for the const-space `LOAD`/`STORE` path. The old "known AddrSpace pointer" / return-variant narrowing is gone. `RET`/`RETF`/IRET behavior is unchanged because it also preserved native `raw_size`; the only behavioral change is that non-return `LOAD`/`STORE` constants no longer get truncated to 4.
- Task 1's `[CSPROBE]` / `CONSTSIZE_PROBE` probe block was removed. `grep -n 'CSPROBE\|CONSTSIZE_PROBE' ghidra_disasm_shim.cc` has no matches.

## Build
- `BUILD_EXIT=0`.
- `dumpbin /exports out/ghidra_disasm.dll`: 5 exports present — `ghidra_disasm_batch_decode` (000F1100), `ghidra_disasm_batch_free` (000F2C80), `ghidra_disasm_init` (000F0D60), `ghidra_disasm_last_error` (000F2E90), `ghidra_disasm_shutdown` (000F2CA0).
- Log: `out/build_constsize_fix.log`.

## 回退收尾
- 方案1（无条件 `return raw_size`）判定失败：x86-32 回归 pass=1/fail=7。结论：const 宽度是架构相关语义，x86-32 是 4，而 x86-64 与 ARM 路线的部分基础常量是 8；不能把 G0 的 8/ptrSize 观察无脑推广到所有架构。
- `shim_spacebase_const_size()` 已回退到方案1前的 RET-only 基线：只有 `opc == CPUI_LOAD && shim_mnemonic_is_return_variant(in->mnemonic)` 保留 `raw_size`，其余普通动态 LOAD/STORE spacebase 常量收窄为 4；known-AddrSpace 指针校验逻辑保持不动。
- 重建：`BUILD_EXIT=0`，链接 0 error；`out\ghidra_disasm.dll` 字节数 2559488，mtime 2026-11-25 20:57:56 +09:00。
- 导出：`dumpbin /exports` 5 个齐全 —— ghidra_disasm_batch_decode (000F14C0)、batch_free (000F3040)、init (000F1120)、last_error (000F3250)、shutdown (000F3060)。
- 探针清理：`ghidra_disasm_shim.cc` 中 `CSPROBE|CONSTSIZE_PROBE|constsize` grep 命中数 0。
- 本任务未跑 headless；x86-32 复验由协调者执行。

## Conclusion
Superseded by the rollback section below: the unconditional raw-size approach failed x86-32 regression, so the shipped baseline narrows ordinary LOAD/STORE spacebase constants to 4 while preserving RET-family pointer-width loads. The G0 measurements above remain a record of the probe investigation, not the final implementation.