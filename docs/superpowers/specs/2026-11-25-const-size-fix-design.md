# const-size 单点修复 + 分架构梯度开启（方案1）设计

- 日期：2026-11-25
- 状态：设计（待 builder check → 用户批准 → writing-plans）
- 范围：`docs/disassembly/impl/cpp-dll/**`（shim 修复）+ `docs/disassembly/**`（验证/门禁/交付文档）。产品代码改动由原 subagent 落地；协调者只写文档/派发/核验。
- 关联：MULTI-ARCH-VALIDATION.md（B1 四架构差距）、FOLLOW-UPS.md §2.5、DA11（const-size 修复只覆盖 x86-32 RET）、DA22（N1 阶段2 p-code 已 native）。

## 1. 问题

B1 多架构验证（DA16 版 DLL + N1 阶段2 前口径）显示：x86-64 / ARM / MIPS 的 pcode 比较全部命中同一条 normalized 差异——**const varnode size：golden=8 vs candidate=4**。x86-32 因 DA11 的 `shim_spacebase_const_size` 只修了 RET 变体而 8/8 全等。

这是当前唯一阻断"把 x86-64/ARM 加入默认白名单"的跨架构硬问题（MIPS delay-slot 是另一条，本方案不做）。

## 2. 实证（B1 golden vs candidate 逐 op）

- x86-64 pair1（0x0 `48 89 e5 5d c3`）：唯一差异在 0x3 POP 的 LOAD（op=2）`in=(const,0x1b1,8)` golden vs `(s0,0x1b1,4)` candidate；RET 的 LOAD 两侧均 8（已被 DA11 修）。
- ARM pair1（0x0 起 20B）：0x8 stmdb、0x10 ldmia 的 op#1 `in=(const,0x1a1,8)` golden vs `(s0,0x1a1,4)` candidate。
- MIPS pair1：无 const-size 差异（strictDiff=1 来自 delaySlot，不在本方案）。

## 3. 根因（builder check 已确认 Java 侧，C++ 侧 raw_size 待 step 0 探针）

builder check 结论（详见 `docs/superpowers/specs/2026-11-25-const-size-fix-review.md`）：

- Java 侧 const varnode 的 size 来自 **SLEIGH 模板声明**（`PcodeEmit.java:438` `vn.size = (int) vntpl.getSize().fix(walker)`），不是写死 4；写死 4 只出现在**动态 spacebase 路径**（`:528`/`:562`，需 `vn.isDynamic(walker)` 为真，`:516`）。
- golden=8 说明 POP/stmdb/ldmia 的 const 是**非动态模板、声明宽度=ptrSize(8)**，根本不走 `:520-533` 动态分支。
- 0x1b1/0x1a1 不是 AddrSpace 指针 → shim 的 `known==false` → **不改写** → 保留 C++ 原生 raw_size。
- 因此 candidate=4 **最可能源于 C++ SLEIGH 原生发射 size=4（引擎语义分歧），而非 shim 收窄**。判别器不能用「是否已知 space 指针」区分（两者都不是）。

**核心待解问题（step 0 探针必须先钉死）**：C++ 侧 `vars[i].size` 实测到底是 4 还是 8？
- 若 C++ raw_size=8 而输出 4 → 修复点在 shim 的 `shim_spacebase_const_size` 收窄逻辑（放宽保留 8）。
- 若 C++ raw_size 本就是 4 → 修复点在 shim 按架构 ptrSize **加宽** const（非收窄），判别器为「非动态 + 模板 ptrSize 宽的地址/返回常量」。
两种情况的修复方向相反，所以 step 0 探针是硬前提。

## 4. 做法（分步，每步有门禁）

0. **step 0 探针钉死 C++ raw_size（硬前提）**：builder 在 `ghidra_disasm_shim.cc` 的 `BatchPcodeEmit::dump` 加临时探针（`-Dconstsize.probe=true` 门控），对 x86-64 POP / ARM stmdb 打印 `vars[i].space->getIndex()`、`vars[i].offset`、`vars[i].size`、`opc`、`mnemonic`；重建 DLL，跑 B1 样本读日志，确认 C++ raw_size 是 4 还是 8。据结果选 §3 的修复方向（加宽 or 放宽收窄）。探针在正式修复后清理（同 G7/N1 门禁惯例）。
1. **修 shim**（builder，写 `ghidra_disasm_shim.cc`）：按 step 0 结论改——若 raw_size=8 则放宽 `shim_spacebase_const_size` 保留 8；若 raw_size=4 则对「非动态 ptrSize 宽地址常量」加宽。不碰 ABI、不碰 compare 规则、不碰 Java。
3. **重建 DLL**（builder）：`build.bat` → `ghidra_disasm.dll`，dumpbin 验 5 导出，smoke 全 PASS。
4. **回归 B1 x86-64 + ARM**（builder 或协调者核验）：用 B1 现成 golden 重采 candidate，`compare-oracle.ps1` 逐对——**门禁：x86-64 3 对全 PASS/strictDiff=0、ARM 5 对全 PASS/strictDiff=0**（MIPS delaySlot 不要求）。
5. **梯度开启**（builder）：x86-64 达标后把 `x86:LE:64:default` 加入 `FfiDisassemblerBackend` 默认 archList；ARM 达标后加 `ARM:LE:32:v8`。每次只加一个架构，改后重跑该架构 8/8 + 原 x86-32 8/8 不回归 + ARM fallback（白名单外）仍 0 diff。
6. **固化交付**（协调者写文档）：MULTI-ARCH-VALIDATION.md 更新、FOLLOW-UPS §2.5 勾掉 const-size、decision-log 加 DA、验收报告。

## 5. 验收门禁

- G0 step 0 探针明确回答 C++ raw_size=4 还是 8，并据此锁定修复方向（加宽 or 放宽收窄）。
- G1 x86-64 3 对全 PASS、strictDiff=0、fallback=0、无 crash。
- G2 ARM 5 对全 PASS、strictDiff=0、fallback=0、无 crash（delay-slot 未覆盖如实记录，不判失败）。
- G3 x86-32 原 8/8 不回归。
- G4 白名单外架构（如 MIPS）仍走 Java fallback、0 diff。
- G5 `git diff -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件（产品源码由 subagent 改，协调者零改动）。

## 6. 非目标 / 反目标

- 不做 MIPS delay-slot（需 C++ ParserContext 私有字段，DA11 已判无公开 getter，另立）。
- 不做 4096/64KiB 上限、flow 判据、N4 双射（稳健性/鉴别力，不阻塞默认开启）。
- 不改 ABI（ghidra_disasm.h）、不改 compare-oracle.ps1 规则、不改 Java 产品代码语义。
- 不把已知错误结果写进 listing（方案3 已排除）。

## 7. 留给 builder 的判断

- ~~判别器的最终信号~~ → 已由 builder check 确认 Java 侧机制（size 来自模板声明、动态路径写死 4、0x1b1/0x1a1 非指针）；**剩 step 0 探针确认 C++ raw_size**。
- 若 raw_size=4：是否按「非动态 + 模板 ptrSize 宽」加宽，还是引入 opcode/mnemonic 白名单（builder check 建议避免白名单，脆弱）。
- 梯度开启的 commit 切分（每架构一个 commit 便于回退）。