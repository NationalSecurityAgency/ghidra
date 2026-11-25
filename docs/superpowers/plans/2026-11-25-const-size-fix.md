# const-size 单点修复 + 分架构梯度开启 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 C++/Java SLEIGH 的 const varnode size 对齐，使 x86-64 / ARM 的 p-code 逐字段等于 Java golden，从而把这两个架构加入反汇编默认白名单。

**Architecture:** 先用只读探针钉死 C++ 侧 const 的 raw_size，再据此在 `ghidra_disasm_shim.cc` 做单点修复（加宽或放宽收窄），重建 DLL，用 B1 现成 golden 回归 x86-64/ARM，达标后按架构逐个加入 `FfiDisassemblerBackend` 默认 archList，每架构一个 commit。

**Tech Stack:** C++ (MSVC, `/LD` DLL)、Java 25 (FFM)、PowerShell 采集脚本、Ghidra headless (analyzeHeadless)、compare-oracle.ps1。

**Spec:** `docs/superpowers/specs/2026-11-25-const-size-fix-design.md`

## Global Constraints

- 产品代码改动只允许发生在 worktree `D:\prog\github\ghidra-e2e-b1`（分支 b1/multi-arch）；主仓库 `D:\prog\github\ghidra` 产品源码零改动（`git diff --name-only -- 'Ghidra/**'` 必须仅含 2 个既有 CP 插桩文件 ConstantPropagationAnalyzer.java、SymbolicPropogator.java）。
- 不改 ABI（`docs/disassembly/impl/cpp-dll/ghidra_disasm.h`）、不改 `docs/disassembly/tools/compare-oracle.ps1` 规则、不改 Java 产品代码语义。
- DLL 固定输出 `docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll`，构建用 `docs/disassembly/impl/cpp-dll/build.bat`（vcvars64 + `/LD /Fe:ghidra_disasm.dll`），必须 dumpbin 验 5 导出（init/batch_decode/batch_free/shutdown/last_error）。
- headless 用主仓库 `D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat`（worktree launcher 缺编译产物不可用）；JAVA_HOME=`C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot`。
- archId 精确值：x86-64=`x86:LE:64:default`，ARM=`ARM:LE:32:v8`，x86-32=`x86:LE:32:default`。
- 探针必须门控（`-Dconstsize.probe=true`）并在正式修复后清理，清理后 `git diff -- 'Ghidra/**'` 仍仅 2 个 CP 插桩文件。
- 产品代码由 subagent 落地；协调者只写文档/派发/核验。subagent 耗尽只在原 agent 续，不新派、不接手。

## Review Focus

- C++ raw_size 实测为 4 而非 8（修复方向相反：需加宽而非放宽收窄）——step 0 探针必须在改 shim 前回答，Task 1 的探针步骤覆盖。
- 修复后 x86-32 回归（原 8/8 不能退化）——Task 3 的 G3 步骤覆盖。
- 白名单外架构（MIPS）仍走 Java fallback 不被误开启——Task 4 的 G4 步骤覆盖。
- 探针清理后残留 token 或 jar 未同步——Task 3 的清理核验步骤覆盖。
- 梯度开启只加一个架构时另一架构不回归——Task 3/4 各自的交叉核验步骤覆盖。

---

### Task 1: step 0 探针钉死 C++ raw_size

**Files:**
- Modify: `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`（`BatchPcodeEmit::dump` :210-272 加门控探针）
- Create: `docs/disassembly/impl/cpp-dll/CONSTSIZE-PROBE.md`

**Interfaces:**
- Consumes: B1 现成 golden/candidate JSON（`$env:TEMP\march-x64e`、`$env:TEMP\march-arm2`）；样本 `docs/disassembly/impl/samples/x86-64.bin`（13B）、`arm-delay.bin`（20B）。
- Produces: 结论「C++ raw_size=4 或 8」写入 CONSTSIZE-PROBE.md，供 Task 2 选修复方向。

- [ ] **Step 1: 写失败探针（门控）**

在 `ghidra_disasm_shim.cc` 的 `BatchPcodeEmit::dump` 输入循环（:237-270）内加：
```cpp
if (std::getenv("CONSTSIZE_PROBE") != nullptr) {
  fprintf(stderr, "[CSPROBE] opc=%u mnem=%s i=%d spaceIdx=%u offset=0x%llx size=%u\n",
          (unsigned)opc, in->mnemonic.c_str(), i,
          (unsigned)vars[i].space->getIndex(),
          (unsigned long long)vars[i].offset, (unsigned)vars[i].size);
}
```
- [ ] **Step 2: 重建 DLL 并确认探针生效**

Run: `cmd /c "cd /d D:\prog\github\ghidra-e2e-b1\docs\disassembly\impl\cpp-dll && build.bat"`（或主仓库等价路径），再 `dumpbin /exports out\ghidra_disasm.dll | findstr /C:"ghidra_disasm"`。
Expected: BUILD_EXIT=0，5 导出齐全。

- [ ] **Step 3: 跑 B1 x86-64 + ARM 采集并抓探针日志**

Run: 设 `CONSTSIZE_PROBE=1`，用 `docs/disassembly/tools/run-multiarch.ps1 -Arch x86-64` 与 `-Arch ARM`（或手工 headless candidate 采集），把 stderr 重定向到文件。
Expected: 日志含 `[CSPROBE]` 行，能读到 POP/stmdb 的 const 输入 `size=` 值。

- [ ] **Step 4: 写结论**

把「C++ raw_size 实测值 + 修复方向（加宽 or 放宽收窄）」写入 `CONSTSIZE-PROBE.md`，closing message 报告。
Expected: 文件明确回答 4 还是 8，不留"待填"。

- [ ] **Step 5: Commit**

```bash
git add docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc docs/disassembly/impl/cpp-dll/CONSTSIZE-PROBE.md
git commit -m "feat(disasm): step0 probe for C++ const raw_size"
```

---

### Task 2: 按结论修 shim 的 const size

**Files:**
- Modify: `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`（`shim_spacebase_const_size` :186-199 或 :243-267 收窄逻辑）
- Modify: `docs/disassembly/impl/cpp-dll/CONSTSIZE-PROBE.md`（记录最终修复）

**Interfaces:**
- Consumes: Task 1 的 CONSTSIZE-PROBE.md 结论。
- Produces: 修复后的 `ghidra_disasm.dll`，供 Task 3 回归。

- [ ] **Step 1: 写失败回归（x86-64 3 对）**

用 B1 golden 重采 candidate（修复前），`compare-oracle.ps1` 逐对。
Expected: x86-64 有 strictDiff>0（const size 8vs4），证明待修。

- [ ] **Step 2: 改 shim**

按 CONSTSIZE-PROBE.md 结论二选一：
- 若 raw_size=8：放宽 `shim_spacebase_const_size`，对非 RET 的 ptrSize 宽 const 也返回 raw_size。
- 若 raw_size=4：对「非动态 + 模板 ptrSize 宽地址常量」按架构 ptrSize 加宽 `vf.size`。
不碰 ABI/compare/Java。

- [ ] **Step 3: 清理探针**

删除 Task 1 的 `[CSPROBE]` 块与 `CONSTSIZE_PROBE` 门控。
Expected: `grep -n CSPROBE ghidra_disasm_shim.cc` 无命中。

- [ ] **Step 4: 重建 DLL 并验 5 导出**

Run: build.bat + dumpbin。
Expected: BUILD_EXIT=0，5 导出齐全。

- [ ] **Step 5: Commit**

```bash
git add docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc docs/disassembly/impl/cpp-dll/CONSTSIZE-PROBE.md
git commit -m "fix(disasm): align const varnode size with Java golden"
```

---

### Task 3: x86-64 达标 + 加入默认白名单

**Files:**
- Modify: `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`（默认 archList）
- Create: `docs/disassembly/CONSTSIZE-X64-VALIDATION.md`

**Interfaces:**
- Consumes: Task 2 的 DLL；B1 x86-64 golden（`$env:TEMP\march-x64e\golden`）；x86-32 基线（`$env:TEMP\n1-stage2-p2-final` 或重采）。
- Produces: x86-64 加入默认 archList 后的 class/jar，供 Task 4 交叉核验。

- [ ] **Step 1: 写失败回归（x86-64 修复后全 PASS）**

修复后重采 x86-64 candidate，`compare-oracle.ps1` 逐对。
Expected: x86-64 3 对全 PASS、strictDiff=0、fallback=0、无 crash（G1）。

- [ ] **Step 2: 改默认 archList 加 x86-64**

`FfiDisassemblerBackend.java` 默认 `ARCH_LIST_PROP` 从 `x86:LE:32:default` 改为 `x86:LE:32:default,x86:LE:64:default`；编译注入 build/classes + 两个 SoftwareModeling.jar。

- [ ] **Step 3: x86-32 不回归**

重采 x86-32 8 对（WinHelloCPP.exe），`compare-oracle.ps1`。
Expected: 8/8 PASS、strictDiff=0（G3）。

- [ ] **Step 4: 写验证文档 + Commit**

写 `CONSTSIZE-X64-VALIDATION.md`，commit。

---

### Task 4: ARM 达标 + 加入默认白名单 + 交叉核验

**Files:**
- Modify: `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`（默认 archList 加 ARM）
- Create: `docs/disassembly/CONSTSIZE-ARM-VALIDATION.md`

**Interfaces:**
- Consumes: Task 2 的 DLL；B1 ARM golden（`$env:TEMP\march-arm2\golden`）；MIPS 样本（白名单外）。
- Produces: ARM 加入默认 archList 后的最终状态。

- [ ] **Step 1: 写失败回归（ARM 修复后全 PASS）**

重采 ARM candidate，`compare-oracle.ps1` 逐对。
Expected: ARM 5 对全 PASS、strictDiff=0、fallback=0、无 crash（G2，delay-slot 未覆盖如实记录不判失败）。

- [ ] **Step 2: 改默认 archList 加 ARM**

默认 archList 改为 `x86:LE:32:default,x86:LE:64:default,ARM:LE:32:v8`；编译注入。

- [ ] **Step 3: 白名单外 fallback（MIPS 不回归）**

用 MIPS 样本跑 A(enabled=false) vs B(enabled=true) listing dump（G7ProbeScript -g7out）。
Expected: 两侧 0 diff（G4）。

- [ ] **Step 4: 写验证文档 + Commit**

写 `CONSTSIZE-ARM-VALIDATION.md`，commit。

---

### Task 5: 固化交付

**Files:**
- Modify: `docs/disassembly/MULTI-ARCH-VALIDATION.md`、`docs/FOLLOW-UPS.md`、`docs/disassembly/decision-log.md`
- Create: `docs/disassembly/const-size-acceptance.md`

**Interfaces:**
- Consumes: Task 3/4 验证文档。
- Produces: 最终验收报告 + DA 收口。

- [ ] **Step 1: 更新 MULTI-ARCH-VALIDATION.md / FOLLOW-UPS §2.5**

勾掉 const-size 差距，记录 x86-64/ARM 已默认开启。

- [ ] **Step 2: 写 const-size-acceptance.md + decision-log DA**

四门禁 G0-G4 表 + 结论。

- [ ] **Step 3: 核验 + Commit**

`git diff --name-only -- 'Ghidra/**'` 仅 2 个 CP 插桩；commit 文档。