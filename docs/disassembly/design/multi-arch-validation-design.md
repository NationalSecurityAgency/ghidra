# 设计：反汇编 FFI 后端 — 多架构验证覆盖（方向 B1）

日期：2026-11-25（Asia/Tokyo）
状态：**设计已审阅（builder check 无重大遗留问题），待用户批准**（用户 m05859 选方向 B，m05881 选 B1）
范围：仅 `docs/disassembly/`（hook 脚本 + 样本 + 采集脚本 + 报告），**产品代码零改动**，协调者 docs-only 约束（m02449）持续。

---

## 1. 意图与为什么

反汇编 FFI 后端目前有"8/8 PASS、逐字段等价"的结论，但**全部 8 个样本来自 x86:LE:32:default 一个架构**（`e2e-out9`）。独立评审明确写过："字段级等价的一般性外推不可信"（`code-review.md:270`）。在只有单架构证据时，任何"Rust 后端等价于 Java"的判断都是窄地基。

本次目标：**把验证从单架构扩到多架构**，让等价性结论有可信的外推基础；不修 native、不动产品代码——先拿到原始数据，再决定是否需要修。

## 2. 目标 / 非目标 / 反目标

**目标：**
- G1 修 hook 的 `.sla` 映射 bug，使 x86-64 / ARM / MIPS 都能正确解析 `.sla`。
- G2 准备三架构样本：x86-64（raw，强制语言）、ARM（复用现有 20B 样本）、MIPS（手工装配含 delay-slot 分支）。
- G3 对三架构各跑 golden/candidate 采集 + `compare-oracle.ps1` 逐对比对，产出真实一致率。
- G4 出一份多架构验证报告，如实记录哪些字段一致、哪些架构暴露问题。

**非目标：**
- 不修 native shim（flow 判据、4096 上限、N4 双射等）——发现问题只记录。
- 不改 `Ghidra/**` 任何产品代码；不落地 `applyFfiFields`。
- 不做 ProgramDB 或反编译器切片的新工作。

**反目标（做了就算失败）：**
- 为了让测试通过而放宽 oracle 比对规则（strict 字段、N1–N5 归一化不得改）。
- 把"x86-64 解不出"归咎于工具而非如实记录为 native 缺口。

## 3. 约束与 recon 事实

| 事实 | 证据 | 影响 |
|---|---|---|
| hook `resolveSla()` 只认 ARM 和 x86，其他 archId fallback 到 32 位 `x86.sla` | `DisasmOracleCaptureScript.java:441-452` | **必须先修**：`slaPath` 只在 candidate 分支传给 `ffi.decodeManyWithContext`（:167-168），golden 走 `emitJava`（:163）不用它；两侧 JSON 都记录同一个（错的）slaPath 字符串故元数据仍匹配，但 candidate 用错 .sla 解码 → 字段真 FAIL。是 candidate-only 修复，不影响 golden 基线 |
| `.sla` 全现成可读 | x86-64.sla 501092B / ARM8_le.sla 276354B / mips32le.sla 均在 `Ghidra/Processors/*/data/languages/` | 无需产品代码改动 |
| ARM 样本已存在 | `$env:TEMP\arm-golden.bin` 20B | 直接复用（临时文件，若被清理则按 HARDENING-REPORT §采集命令重建） |
| MIPS 无现成样本，但有 delay-slot 架构 | `mips32le.sla` 存在 | 需手工装配"分支+延迟槽"字节流 |
| x86-64 无现成 64 位样本 | WinHelloCPP.exe 是 PE32（machine=0x014C） | 用 raw binary + `analyzeHeadless -processor x86:LE:64:default` 强制语言导入 |
| native flow 判据是启发式（`NEAR_MAX=0x40`） | `HARDENING-REPORT.md` M-2「遗留风险」 | **预期可能在 x86-64/MIPS 暴露**——这正是 B1 要发现的，不预修 |
| oracle 比对规则固定 | `compare-oracle.ps1` strict 字段 :19-26、N1–N5 :28-40 | 不得放宽 |
| `archId` 两侧同源 | hook `:132` 用脚本参数 `arg(args,"-archId")`，golden/candidate 各写同一个字符串 | 无需担心 strict 元数据失配（builder Q2 已核） |
| ARM 20B 样本可能不真有 delay slot | builder Q3 | 采样前先在 golden 侧看 `isInDelaySlot` 是否有 true；没有则标注"该样本不覆盖 delay slot"，不假装验证过 |
| MIPS golden 可能不建模 delay-slot flag | builder Q4 | 若 golden 全 false，记录为"工具/语言缺口"，归入 2.2 的已知差距而非 native 失败 |

## 3.1 Builder 审阅答复（已合并，无需用户拍板）

- **Q1 `.sla` 路径影响哪侧**：只影响 candidate（`slaPath` 只在 `ffi.decodeManyWithContext` 用），golden 不用；两侧都写同一个 slaPath 元数据所以 strict 比对不会因路径失配，但 candidate 解码会真错 → G1 是 candidate-only 正确性修复，非"两侧同错假 PASS"。
- **Q2 `archId` strict 匹配**：两侧同源（同一脚本参数），无失配风险。
- **Q3 ARM 样本 delay slot**：执行时先在 golden 侧确认 `isInDelaySlot=true` 是否出现；若无，报告里如实标注"ARM 样本未覆盖 delay slot"，不把它算作验证成功。
- **Q4 MIPS delay-slot flag 未被 golden 建模**：若 MIPS golden 全 false，归为工具/语言缺口（记入 2.2 已知差距），不判 native FAIL。

## 4. Approaches（已选 B1）

- **B1 纯验证覆盖（已选）**：修 hook 映射 + 造样本 + 三架构采集比对，发现 native 问题只记录。最快拿到多架构可信证据，且保留"未修饰的原始数据"。
- B2 验证+拆弹：B1 + 就地修 native 问题。工作量大，且修复与验证混在一起会看不到原始失败长什么样。
- B3 只做 x86-64：最快但只是一个信号，不完整。

选 B1 的理由：目标是"把验证做扎实"，B1 直击目标；沿用项目一贯的"先证伪再动手"，避免在窄地基上预修。

## 5. 做法（本次决定的 how）

1. **修 hook 映射**（`DisasmOracleCaptureScript.java:441-452`）：`resolveSla()` 按 `archId` 前缀映射——`x86:LE:64` → `x86-64.sla`、`x86:LE:32` → `x86.sla`、`ARM` → `ARM8_le.sla`（保持）、`MIPS` → `mips32le.sla`；找不到时报错而非静默 fallback。不改任何 oracle 字段。
2. **造样本**（放 `docs/disassembly/impl/samples/`，纳入仓库可复现，不依赖 `$env:TEMP`）：
   - `arm-delay.bin`：复用现有 20B ARM 字节（含 B/BL）。
   - `mips-delay.bin`：手工装配 MIPS32 LE 的 `beq`/`b` + 延迟槽指令（如 `addu`），约 8–16 字节；延迟槽里的指令必须能被反汇编出 `isInDelaySlot=true`。
   - `x86-64.bin`：手工装配几条 64 位指令（含一条带 REX.W 的指令，如 `48 89 e5` = MOV RBP,RSP，用于验证 64 位 p-code 的 varnode size=8）。
3. **采集与比对**：对三架构各跑 golden（`enabled=false`）/candidate（`enabled=true` + DLL + archList），`analyzeHeadless` 用 `-processor` 强制语言导入 raw 样本；`compare-oracle.ps1` 逐对 `-Golden/-Candidate`，记录 PASS/FAIL + 字段一致率 + strictDiff。
4. **报告**：写 `docs/disassembly/MULTI-ARCH-VALIDATION.md`，每架构一张表；如实列出失败字段；对暴露的 native 问题给"记录+建议"，不修改 native。
5. **收尾**：更新 `FOLLOW-UPS.md`（把新发现的问题加入开放清单）、`decision-log.md`（新增 DA18），产品代码零改动核验。

## 6. 留给执行者（builder）的判断

- MIPS/x86-64 的 raw 样本字节序列具体取值——以"能被 Ghidra 对应语言反汇编出合法指令"为准；装配后先用 headless 快速验证 golden 侧能解出预期指令，再做完整比对。
- `analyzeHeadless -processor` 对 raw binary 的基址默认值——按当前 hook 的 `bytesBaseAddr` 处理，若 golden/candidate 文件名配对不上，统一用同一 hook 重采。
- ARM 样本若在 `$env:TEMP` 已被清理，按 `HARDENING-REPORT.md` 里的字节重建并纳入 `impl/samples/`。
- 三架构采集失败时的归因顺序：先排除工具/映射问题（hook、文件名配对），再判为 native 缺口。

---

**待用户批准此设计后，再用 writing-plans 生成执行计划。**