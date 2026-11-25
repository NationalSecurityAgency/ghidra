# 多架构验证结果（B1 方向，2026-11-25）

## 目标与范围

验证反汇编 FFI 侧（C++ SLEIGH 经 `ghidra_disasm.dll`）在 x86-32、x86-64、ARM、MIPS 四种架构下与 Java 基线（`SleighInstructionPrototype`) 的逐字段一致程度，作为「单一架构证据不能外推」风险的收口动作。

本轮只做验证与工具修正，不改 native 解码器、不改 Ghidra 产品代码（`git diff -- 'Ghidra/**'` 全程为空）。DLL 冻结为 DA16 版本：`docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll`（2,559,488 B，5 导出）。

x86-32 的 8/8 通过见 `E2E-VALIDATION.md` §9（DA16 复验）。本文件新增 x86-64 / ARM / MIPS 三架构。

## 采集方法

- 脚本：`tools/run-multiarch.ps1 -Arch ... -Sample ... -OutDir ...`
- 基线侧：`-Dghidra.disassembly.ffiBackend.enabled=false`，Java `listing` 指令字段
- 候选侧：`-Dghidra.disassembly.ffiBackend.enabled=true`，FFM 调 `decodeManyWithContext`
- 同一 hook、同一 `archId`、同一 `slaPath`（由 `resolveSla()` 前缀分派）、同一执行块字节快照；两侧都先用 `DisassembleCommand` 预解码 raw `.bin`
- 比对：`tools/compare-oracle.ps1 -Golden <f> -Candidate <f> -OutJson <f>`

## 结果总表

| 架构 | archId | 样本 | golden/candidate 配对 | 每对字段一致率 | strictDiff | PASS/FAIL | 主要剩余差异 |
|---|---|---|---|---|---|---|---|
| x86-32 | `x86:LE:32:default` | WinHelloCPP.exe 8 处 | 8/8 | 100% (全部 18–144 字段槽) | 0 | 8/0 | 无（DA16 已冻结） |
| x86-64 | `x86:LE:64:default` | `x86-64.bin` 13 B（mov rbp,rsp; pop rbp; ret; sub rsp,8; mov rax,[rbp]) | 3/3 | 98.15% / 97.22% / 100% | 0 | 2/1 + 1/1 + 1/0（按对） | pcode const varnode size: golden 8 vs candidate 4 |
| ARM | `ARM:LE:32:v8` | `arm-delay.bin` 20 B（add/bx/push/bl/pop） | 5/5 | 94.44%–97.78% | 0 | 每对 0–3 PASS / 1–2 FAIL | pcode const varnode size 8 vs 4；无真实 delay-slot 指令（如实未覆盖） |
| MIPS | `MIPS:LE:32:default` | `mips-delay.bin` 20 B（j+nop / addi / j+nop） | 2/2 | 94.44% / 88.89% | 1（每对同因） | 1/1 + 0/1 | ① pcode const size 8 vs 4；② `delaySlot.isInDelaySlot` golden=true cand=false（`nop` 在延迟槽）；③ `_nop` vs `nop` 命名 |

## 差异归因与建议（不改 native）

1. **pcode const varnode size 8 (golden) vs 4 (candidate)** — 跨三架构共同出现，是 native/shim 的真实差距。DA14 的 `shim_spacebase_const_size()` 只修了 x86-32 的 LOAD/RET 特例；通用 const 字段宽度仍需按架构/spacebase 规则推导。建议后续作为 P1 正确性项，在 `--` 授权下修 shim，并用本套多架构采集回归。
2. **MIPS `delaySlot.isInDelaySlot`** — golden 对延迟槽 `nop` 置 true，candidate 恒 false。根因是 DA11 明确的 delay_slot 保守 0/NULL（C++ `ParserContext` 私有字段无公开 getter）。建议作为 P1 正确性项：从 p-code 分支后的排布或 `SleighParserContext` 公共 API 推导，或显式文档化为已知偏差。不应在比对工具侧掩盖。
3. **MIPS `_nop` vs `nop`** — 命名差异（Ghidra 的 `_nop` 前缀 vs C++ `printAssembly()` 输出 `nop`）。属归一化 N1 可处理范围，但本轮按计划不改 compare-oracle.ps1 规则；记录为工具侧后续可选项。
4. **ARM delay-slot 未覆盖** — 20B 样例没有「分支 + 延迟槽」结构，golden 侧 `delaySlot.*` 全 false。覆盖率缺口如实记录，不判 FAIL；MIPS 样例补上了这个覆盖（暴露 native 不产 delay-slot 字段）。

## 前期工具修正（本方向内）

- `resolveSla()`：从硬编码 ARM→ARM8_le.sla / 其他→x86.sla，改为按 archId 前缀分派四个架构，未匹配抛异常（防静默回退到 32 位 x86.sla）。
- raw `.bin` 样本：hook 在 `Memory` 获取后调用 `DisassembleCommand` 预解码 execute block，否则 listing 空、无 JSON。
- `GHIDRA_INSTALL_DIR`：`run-multiarch.ps1` 固定为主仓库路径，避免 hook 从 worktree 解析到无 `.sla` 的目录。
- spaceMap：ARM golden p-code 用 `ram`、C++ 用 `s3`，映射补 `s1:s3 -> ram`。

## 最终复审（fresh-context reviewer，2026-11-25）

独立复审员对 `b1/multi-arch` 分支 4 个提交做只读复审（5 次工具调用、未改文件），六项逐条 PASS：

1. 产品代码零改动 — PASS（4 commit diff 仅 9 个 `docs/**` 路径，`Ghidra/**` 为空）
2. `resolveSla()` 四前缀分派 + 未匹配抛异常 — PASS（无静默 fallback）
3. 报告 archId / 样本字节 / x86-64 13B、ARM 20B、MIPS 20B / 一致率数字与 DA18 互洽 — PASS
4. 四条差距（pcode const size、MIPS delaySlot、`_nop` 命名、ARM delay-slot 未覆盖）如实记录且未修 — PASS
5. `compare-oracle.ps1` / `ghidra_disasm.h` / DLL 二进制未改 — PASS
6. `docs/FOLLOW-UPS.md` §2.3/§2.5 旧断言已更正、无冲突 — PASS

**总判定：PASS — 可交付「B1 多架构验证完成」。**

## 结论

B1 目标达成：四架构中 x86-32 保持 8/8 全等；其余三架构采集与逐字段比对链路稳定（strictDiff 基本为 0），并把「单架构 8/8 不能外推」的风险具体化为两条可见差距：pcode const size（跨架构）和 MIPS delay-slot 字段（native 未产）。按计划不改 native，差距记录进 `FOLLOW-UPS.md` 供后续 P1 修复。
