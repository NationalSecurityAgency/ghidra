# 多架构验证覆盖（B1）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把反汇编 FFI 后端 E2E 验证从 x86-32 一个架构扩到 x86-64 / ARM / MIPS 三架构，让"逐字段等价"成为可信外推结论。

**Architecture:** 沿用现有 FFI 后端与 hook（`DisasmOracleCaptureScript.java`）与 `compare-oracle.ps1`；只改 hook 的 `.sla` 解析映射、新增三个 raw 样本、对每架构跑 golden/candidate 采集与逐对比对，产出报告。零产品代码改动。

**Tech Stack:** Java（GhidraScript）、PowerShell、`analyzeHeadless.bat`、C++ 预编译 DLL、Ghidra SLEIGH（.sla）。

**Spec:** `docs/disassembly/design/multi-arch-validation-design.md`

## Global Constraints

- 只允许写 `docs/disassembly/**`；**禁止改 `Ghidra/**` 任何文件**（产品代码零改动）。
- 禁止修改 `docs/disassembly/tools/compare-oracle.ps1` 的严格比对规则（strict 字段 :19-26、N1–N5 :28-40）与 `ghidra_disasm.h` ABI。
- 不改 native shim（`docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`）。
- DLL 固定为 `docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll`；采集用主仓库 headless（`Ghidra/RuntimeScripts/support/analyzeHeadless.bat`），**不用 worktree launcher**。
- archId 精确值：`x86:LE:64:default`、`ARM:LE:32:v8`、`MIPS:LE:32:default`。
- 每个任务结束前 `git diff --name-only -- 'Ghidra/**'` 必须为空。
- 采集/比对后更新 `docs/disassembly/FOLLOW-UPS.md` 与 `decision-log.md` 的 `docs/disassembly/decision-log.md`。

## Review Focus

- **archId 两侧同源**：golden/candidate 用同一 `-archId` 脚本参数；若不同则 strict 元数据立即 FAIL，掩盖字段等价。→ Task 2 的采集步骤校验两侧 JSON `archId` 相同。
- **slaPath 映射错会假 PASS**：`.sla` 只在 candidate 用；映射错只让 candidate 解错，golden 不受影响，必须靠字段比对暴露而非元数据。→ Task 1 用 x86-64 采集证明映射已生效（candidate 解出 64 位指令）。
- **ARM 样本可能不覆盖 delay slot**：需先在 golden 侧确认 `isInDelaySlot=true`；否则如实标注"未覆盖"。→ Task 3 golden 采集步骤校验。
- **MIPS delay-slot flag 可能未被 golden 建模**：若 golden 全 false，记为工具/语言缺口而非 native FAIL。→ Task 4 记录。
- **文件名配对**：golden/candidate 必须同 start/end/sha 才配对；hook 变更后两侧须用同一 hook 重采。→ 每个采集任务都重采两侧。

---

### Task 1: 修 hook 的 .sla 映射（candidate-only）

**Files:**
- Modify: `docs/disassembly/tools/DisasmOracleCaptureScript.java:441-452`（`resolveSla`）
- Modify: `docs/disassembly/tools/ORACLE-HOOK.md`（参数表补 x86-64/MIPS 映射说明）

**Interfaces:**
- Consumes: 无（改动现有方法）。
- Produces: `resolveSla(archId)` 对 `x86:LE:64`→`x86-64.sla`、`x86:LE:32`→`x86.sla`、`ARM`→`ARM8_le.sla`、`MIPS:LE:32`→`mips32le.sla`；无匹配则抛 `IllegalArgumentException`（不静默 fallback）。

- [ ] **Step 1: 改 `resolveSla` 为前缀分派 + 显式报错**

在 `DisasmOracleCaptureScript.java:441-452` 用如下规则替换（保持 `GHIDRA_INSTALL_DIR` 解析逻辑不变）：
```
String root = System.getenv("GHIDRA_INSTALL_DIR");
if (root == null || root.isBlank()) root = new File(".").getAbsolutePath();
String langs = Paths.get(root, "Ghidra","Processors","...","data","languages").toString();
if (archId.startsWith("x86:LE:64")) return <langs/x86/x86-64.sla>;
if (archId.startsWith("x86:LE:32")) return <langs/x86/x86.sla>;
if (archId.startsWith("ARM")) return <langs/ARM/ARM8_le.sla>;
if (archId.startsWith("MIPS:LE:32")) return <langs/MIPS/mips32le.sla>;
throw new IllegalArgumentException("unsupported archId: " + archId);
```
（各 `<langs/...>` 用对应处理器目录拼接。）

- [ ] **Step 2: 同步 ORACLE-HOOK.md 参数表**

在 `docs/disassembly/tools/ORACLE-HOOK.md` 参数表 `-archId` 行补映射表（x86:LE:64→x86-64.sla / ARM→ARM8_le.sla / MIPS:LE:32→mips32le.sla），并注明"不支持的 archId 直接报错"。

- [ ] **Step 3: 验证映射生效（x86-64 冒烟）**

用 Task 2 的 x86-64 样本跑一次 golden/candidate 采集（见 Task 2 命令），断言 candidate JSON 的 `slaPath` 以 `x86-64.sla` 结尾、且首条指令 `length` 合理（非 0）、`status.code=0`。若 candidate 全 FAIL 且 `slaPath` 正确 → 是 native 问题，记入报告，不回退映射。

- [ ] **Step 4: 提交**

```bash
git add docs/disassembly/tools/DisasmOracleCaptureScript.java docs/disassembly/tools/ORACLE-HOOK.md
git commit -m "fix(disasm): resolveSla 支持 x86-64/ARM/MIPS，未支持架构显式报错"
```

---

### Task 2: x86-64 样本 + 三架构采集脚本

**Files:**
- Create: `docs/disassembly/impl/samples/x86-64.bin`（raw 字节：`48 89 e5` MOV RBP,RSP + `5d c3` POP RBP/RET 等，≥8 字节）
- Create: `docs/disassembly/tools/run-multiarch.ps1`（采集编排脚本）

**Interfaces:**
- Consumes: Task 1 的 `resolveSla`；`DisasmOracleCaptureScript.java` 的 `-archId/-jsonDir/-count`；`compare-oracle.ps1`。
- Produces: `docs/disassembly/impl/samples/{x86-64,arm-delay,mips-delay}.bin`；`run-multiarch.ps1 -Arch x86-64|ARM|MIPS -Sample <bin> -OutDir <dir>` 产出 `<OutDir>/golden/*.json` 与 `<OutDir>/candidate/*.json`。

- [ ] **Step 1: 造 x86-64 样本字节**

用 PowerShell `[IO.File]::WriteAllBytes` 写 `docs/disassembly/impl/samples/x86-64.bin`：
```
[byte[]](0x48,0x89,0xE5, 0x5D,0xC3, 0x48,0x83,0xEC,0x08, 0x48,0x8B,0x45,0x00)
```
（MOV RBP,RSP；POP RBP；RET；SUB RSP,8；MOV RAX,[RBP]。最后一条 `48 8b 45 00` 用 ModRM disp8 验证 64 位寻址。）

- [ ] **Step 2: 写 `run-multiarch.ps1` 骨架**

脚本接受 `-Arch`（映射到 archId 与样本路径）、`-Sample`、`-OutDir`；内部：
1. `New-Item -ItemType Directory -Force` 建 `$OutDir/golden`、`$OutDir/candidate`、`$OutDir/results`；建临时 proj 目录。
2. golden：`GHIDRA_HEADLESS_JAVA_OPTIONS='-Dghidra.disassembly.ffiBackend.enabled=false -Xmx4G'`，`analyzeHeadless.bat <proj> Golden_<Arch> -import <Sample> -processor <archId> -scriptPath docs/disassembly/tools -postScript DisasmOracleCaptureScript.java -archId <archId> -jsonDir <OutDir/golden> -count 8 -analysisTimeoutPerFile 180`。
3. candidate：同命令，`enabled=true` + `-Dghidra.disassembly.ffiBackend.dll=<docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll>` + `-Dghidra.disassembly.ffiBackend.archList=<archId>`。
4. 打印两侧 JSON 数量与首个文件名。

- [ ] **Step 3: 跑 x86-64 采集，确认两侧文件配对**

Run: `pwsh -File docs/disassembly/tools/run-multiarch.ps1 -Arch x86-64 -OutDir $env:TEMP/march-x64`
Expected: golden/candidate 各 ≥1 个 json；文件名（start/end/sha）一致；`compare-oracle.ps1` 首对能跑通。

- [ ] **Step 4: 提交**

```bash
git add docs/disassembly/impl/samples/x86-64.bin docs/disassembly/tools/run-multiarch.ps1
git commit -m "feat(disasm): x86-64 样本 + 多架构采集脚本"
```

---

### Task 3: ARM 样本（复用 + delay-slot 确认）

**Files:**
- Create: `docs/disassembly/impl/samples/arm-delay.bin`（复用现有 20B ARM 字节）
- Modify: `docs/disassembly/tools/run-multiarch.ps1`（加 ARM 分支映射）

**Interfaces:**
- Consumes: `run-multiarch.ps1`；现有 `$env:TEMP\arm-golden.bin` 或按 HARDENING-REPORT §采集命令重建。
- Produces: `arm-delay.bin`；`-Arch ARM` 走 `ARM:LE:32:v8`。

- [ ] **Step 1: 落盘 ARM 样本**

从 `$env:TEMP\arm-golden.bin` 复制到 `docs/disassembly/impl/samples/arm-delay.bin`（若不存在，用 HARDENING-REPORT §采集命令里的 20 字节重建：`00 00 00 EA FE FF FF EB ...`）。

- [ ] **Step 2: run-multiarch 加 ARM 映射**

在脚本 arch 映射表加 `-Arch ARM` → `ARM:LE:32:v8` + `arm-delay.bin`。

- [ ] **Step 3: 跑 ARM 采集并查 delay slot**

Run: `pwsh -File docs/disassembly/tools/run-multiarch.ps1 -Arch ARM -OutDir $env:TEMP/march-arm`
Expected: 两侧 json 配对；读 golden 首文件，检查 `instructions[].delaySlot.isInDelaySlot` 是否存在 true——有则记录"已覆盖"，无则记录"未覆盖"（不判失败）。

- [ ] **Step 4: 提交**

```bash
git add docs/disassembly/impl/samples/arm-delay.bin docs/disassembly/tools/run-multiarch.ps1
git commit -m "feat(disasm): ARM 样本 + delay-slot 覆盖确认"
```

---

### Task 4: MIPS 样本（delay-slot）+ 三架构比对 + 报告

**Files:**
- Create: `docs/disassembly/impl/samples/mips-delay.bin`（手工装配 MIPS32 LE：`b`/`beq` + 延迟槽 `addu`）
- Modify: `docs/disassembly/tools/run-multiarch.ps1`（加 MIPS 分支）
- Create: `docs/disassembly/MULTI-ARCH-VALIDATION.md`

**Interfaces:**
- Consumes: `run-multiarch.ps1`；`compare-oracle.ps1`。
- Produces: `mips-delay.bin`；`-Arch MIPS` 走 `MIPS:LE:32:default` + `mips32le.sla`；最终报告。

- [ ] **Step 1: 造 MIPS delay-slot 样本字节**

`mips-delay.bin` 字节（MIPS32 LE，分支 + 延迟槽）：
```
[byte[]](0x00,0x00,0x00,0x08,   # j 0x0        (instr0)
         0x00,0x00,0x00,0x00,   # nop          (delay slot, instr1)
         0x21,0x10,0x00,0x00,   # addi s0,zero,0
         0x00,0x00,0x00,0x08,   # j 0x0
         0x00,0x00,0x00,0x00)   # nop
```
（`j` 后紧跟 `nop` 作为 delay slot；若 Ghidra mips32le 不建模 delay-slot flag，记录为工具缺口。）

- [ ] **Step 2: run-multiarch 加 MIPS 映射**

加 `-Arch MIPS` → `MIPS:LE:32:default` + `mips-delay.bin`。

- [ ] **Step 3: 三架构全量采集 + 比对**

依次：
```
pwsh -File docs/disassembly/tools/run-multiarch.ps1 -Arch x86-64 -OutDir $env:TEMP/march-x64
pwsh -File docs/disassembly/tools/run-multiarch.ps1 -Arch ARM    -OutDir $env:TEMP/march-arm
pwsh -File docs/disassembly/tools/run-multiarch.ps1 -Arch MIPS   -OutDir $env:TEMP/march-mips
```
对每个 OutDir 逐对跑 `compare-oracle.ps1 -Golden <g> -Candidate <c> -OutJson <results/rN.json>`，汇总 PASS/FAIL/ERR 与字段一致率。

- [ ] **Step 4: 写报告 `MULTI-ARCH-VALIDATION.md`**

每架构一张表（样本数、指令数、一致率、strictDiff、PASS/FAIL）；如实列失败字段；对暴露的 native 问题给"记录+建议"，不改 native。

- [ ] **Step 5: 更新遗留清单与决策日志**

在 `docs/disassembly/FOLLOW-UPS.md` §2.3 记录新覆盖架构与暴露问题；在 `docs/disassembly/decision-log.md` 追加 `DA18`（多架构验证结果，状态段前）。

- [ ] **Step 6: 提交**

```bash
git add docs/disassembly/impl/samples/mips-delay.bin docs/disassembly/tools/run-multiarch.ps1 docs/disassembly/MULTI-ARCH-VALIDATION.md docs/disassembly/FOLLOW-UPS.md docs/disassembly/decision-log.md
git commit -m "feat(disasm): MIPS 样本 + 三架构验证报告 + DA18"
```

---

## 收尾（所有任务后）

- [ ] 全仓 `git diff --name-only -- 'Ghidra/**'` 输出为空（仅 2 个既有 CP 插桩文件属历史，不在本计划范围）。
- [ ] 若 mips/arm 的 `-processor` 导入基址与 hook 默认 `bytesBaseAddr` 不一致导致文件名配对失败，统一用同一 hook 重采两侧（不手改文件名）。