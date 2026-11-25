# 最小默认开启验证 — 计划

## 目标

把 x86:LE:32:default 的反汇编 FFI 后端从"显式白名单启用"推进到"默认开启"前的最终验证：
1. **扩充样本回归**：在既有 8 条 headless 证据（WinHelloCPP.exe）之外，增加更多 x86-32 样本，用字段级 oracle 证明 native 与 Java 等价。
2. **GUI F5 验证**：默认开启下，GUI 里对二进制按 F5（反汇编）正常、无 crash。
3. **保留 fallback 安全网**：native 失败/不匹配/白名单外一律回退 Java，默认开启不破坏非 x86-32。
4. **固化交付**：决策日志、验收报告、FOLLOW-UPS 更新；p-code 阶段2 / 跨架构 const-size / MIPS delay-slot 明确留作未来。

## 非目标（本轮不做）

- p-code 落地（阶段 2）。
- 跨架构默认（x86-64/ARM/MIPS const-size 8vs4、MIPS delay-slot 未修）。
- ProgramDB。
- 改 DLL / C++ shim / ghidra_disasm.h / compare-oracle.ps1 规则。

## 样本清单（x86-32 PE）

- `GhidraDocs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe`（既有 8 条基线）
- `GhidraDocs/GhidraClass/ExerciseFiles/VersionTracking/WallaceSrc.exe`
- `GhidraDocs/GhidraClass/ExerciseFiles/VersionTracking/WallaceVersion2.exe`

## 约束

- 产品代码改动一律由 subagent 落地（在原 subagent 上 send_message 续跑，不新派、不接手）。
- 协调者只写文档/派发/核验。
- 主仓库 Ghidra/** 产品源码除 subagent 改动外零改动。
- 灰度开关与白名单逻辑保留；默认开启的"默认值"改动本身是产品代码，须 subagent 做并留 fallback。

## 验收门禁

- G-A 扩充样本：每个样本 golden/candidate 采集 + compare-oracle.ps1 全 PASS、fallbackCount=0、无 crash。
- G-B GUI F5：默认开启下 GUI 反汇编正常（截图或日志证据），无 hs_err。
- G-C 白名单外不受影响：非 x86-32（如 ARM）仍走 Java、无回归。
- G-D 探针清零、主仓库产品源码受控、jar 注入一致。