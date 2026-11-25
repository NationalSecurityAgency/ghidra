# Const-Size Task 1 — Step 0 G0 探针结论

日期：2026-11-25
采集：`$env:TEMP\constsize-x64-probe2\probe-x86-64.log`（x86-64，样本 `x86-64.bin`，CONSTSIZE_PROBE=1，FFI 后端 enabled=true）
分析：`docs/disassembly/tools/analyze-constsize-probe.ps1`

## 探针

`ghidra_disasm_shim.cc:269-274`，在 `BatchPcodeEmit::dump` 输入循环 `in->vpool.push_back(vf)` 之前，
`CONSTSIZE_PROBE` 环境变量存在时打印 **原始** `vars[i]`（C++ SLEIGH 原生发射的 p-code 输入）：

```
[CSPROBE] opc=%u mnem=%s i=%d spaceIdx=%u offset=0x%llx size=%u
```

不改 ABI/行为/Java/compare。重建 `BUILD_EXIT=0`，DLL 5 导出齐全。

## 实测（117 条 CSPROBE 行）

const-space（`spaceIdx=0`）输入的原生 `size` 分布：

| size | 计数 |
|---|---|
| 8 | 45 |
| 1 | 6 |

样本行：
```
[CSPROBE] opc=1  mnem=POP RBP    i=0 spaceIdx=0 offset=0x0           size=8
[CSPROBE] opc=2  mnem=POP RBP    i=0 spaceIdx=0 offset=0x2b40135afa0 size=8
[CSPROBE] opc=19 mnem=POP RBP    i=1 spaceIdx=0 offset=0x8           size=8
[CSPROBE] opc=15 mnem=SUB RSP,0x8 i=1 spaceIdx=0 offset=0x8          size=8
```
唯一 size=1 的几行是字节/布尔常量（如 `offset=0xff size=1`），与 POP/stmdb 的 spacebase 无关。

## G0 结论

**C++ SLEIGH 原生对 POP/stmdb 这类 spacebase const 输入发射的 `vars[i].size` = 8（ptrSize）。**
candidate JSON 里的 `size=4` 是 **shim 主动收窄**（`shim_spacebase_const_size` 对非 RET 一律返回 4）造成的，
不是 C++ 引擎发射 4。

→ **修复方向 = 放宽 shim 收窄**：`shim_spacebase_const_size` 对普通 LOAD/STORE 的 const-space 输入
不应一律返回 4，而应保持 C++ 原生的 ptrSize（8 on x64/ARM）。设计 §3/§4 的「C++ raw_size=8 → 放宽」分支成立。

## 修复范围提示（Task 2 输入）

- 修改点：`ghidra_disasm_shim.cc` 的 `shim_spacebase_const_size`（:186-199）及其调用（:243-267）。
- 判据不能只用「是否已知 AddrSpace 指针」——POP 的 0x1b1/0x1a1 非指针，但 golden=8。
  应以「C++ 原生 size 已是 ptrSize」为准，即放宽收窄、保留原生 size。
- 必须保持 RET/RETF 现有 8 行为不变；size=1 的字节常量不受影响。
- 验收：x86-64 3 对全 PASS（const-size diff 归零）、x86-32 8/8 不回归；ARM 0x1a1 归零后 5 对全 PASS。

## 产物

- 探针代码：`docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc:269-274`
- 采集脚本：`docs/disassembly/tools/run-constsize-probe.ps1`、`docs/disassembly/tools/analyze-constsize-probe.ps1`
- 日志：`$env:TEMP\constsize-x64-probe2\probe-x86-64.log`