# N1 混合落地阶段 1 —— 结果报告

## 1. 实现说明

目标：让 native 解码结果真正写入 `InstructionPrototype`（不再是 no-op），限定 `x86:LE:32:default`。仅修改 worktree 产品代码，主仓库 `Ghidra/**` 产品源码零改动。

### 1.1 改动文件（worktree `D:\prog\github\ghidra-e2e-b1`）

1. 新增：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiBackedInstructionPrototype.java`
   - `extends SleighInstructionPrototype`（非 final，设计冻结事实）。
   - 构造函数 `FfiBackedInstructionPrototype(SleighLanguage lang, MemBuffer buf, ProcessorContextView context, ContextCache cache, boolean inDelaySlot, SleighDebugLogger debug, FfiDecodedResult nativeResult)`，第一行调用 `super(lang, buf, context, cache, inDelaySlot, debug)`，因此 Java 树计算的 hashCode 与纯 Java 路径完全一致，`instructProtoMap` 的 key 不变；不覆写 `hashCode`/`equals`。
   - 覆写 4 个 native 归属 getter：
     - `getLength()` → `nativeResult.length`
     - `getMnemonic(InstructionContext)` → `nativeResult.mnemonic`
     - `getFlowType(InstructionContext)` → DA12 RefType byte → `RefType` 常量映射（0=FALL_THROUGH、1=UNCONDITIONAL_JUMP、2=CONDITIONAL_JUMP、3=UNCONDITIONAL_CALL、4=CONDITIONAL_CALL、5=TERMINATOR、6=COMPUTED_JUMP、7=COMPUTED_CALL_TERMINATOR、8=COMPUTED_CALL、9=CONDITIONAL_TERMINATOR、10=CALL_TERMINATOR、11=CONDITIONAL_CALL_TERMINATOR、12=CONDITIONAL_COMPUTED_CALL、13=CONDITIONAL_COMPUTED_JUMP、14=JUMP_TERMINATOR；未知→`RefType.INVALID`，让错误值可见）。
     - `getFlows(InstructionContext)` → 用 `buf.getAddress().getAddressSpace().getAddress(long)` 将 native 绝对偏移构造为 `Address[]`；空 flows 返回共享空数组。
   - **不覆写 `getPcode`**：阶段 1 p-code 仍由 Java/Sleigh 生成（已知限制）。
   - 操作数渲染也仍走 Java `super` 路径。

2. 修改：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`（FFI 分支 ~:441）
   - 原来是 `new SleighInstructionPrototype(...)`，现在 native 成功时 `new FfiBackedInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null, r)`。
   - 其余顺序原样保留：`applyFfiFields(newProto, r, inDelaySlot)`（throw-only 校验）→ `hashCode()` → `instructProtoMap.computeIfAbsent`（内部 `cacheInfo(buf, context, true)`）→ `getParserContext`/`applyCommits` → 返回。
   - native 失败/不匹配（`r == null`、`!r.isOk()`、`length<=0`）以及异常路径仍 fallback 到原 Java `new SleighInstructionPrototype(...)` 路径。
   - 灰度开关 `ghidra.disassembly.ffiBackend.enabled` 默认 false 未改。
   - s13/s14 既有逻辑（slaPath、`exportContextWords`、`matchesArch` 修复 :341、`applyFfiFields` 校验）未改。

3. 未改动：DLL、`compare-oracle.ps1`、`ghidra_disasm.h`、主仓库任何 `Ghidra/**` 产品源码。

### 1.2 编译与部署

- JDK25（`C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot\bin\javac.exe`），`-proc:none -encoding UTF-8`。
- classpath 261 项：91 个 `build/classes/java/main` 目录 + 170 个匹配 `\lib\` 或 `\flatRepo\` 的 jar（见 `D:\prog\github\ghidra-e2e\E2E-BUILD.md`）。
- 编译 3 个源文件（`FfiDisassemblerBackend.java`、`FfiBackedInstructionPrototype.java`、`SleighLanguage.java`）→ `JAVAC_EXIT=0`，产出 9 个 class。
- 部署：9 个 class 复制到主仓库 `D:\prog\github\ghidra\Ghidra\Framework\SoftwareModeling\build\classes\java\main\...`，并通过 PowerShell 5.1 `CreateEntry` + 删除旧 entry 注入两个运行时 jar：
  - `D:\prog\github\ghidra\Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar`
  - `D:\prog\github\ghidra\build\dist\ghidra_12.3_DEV\Ghidra\Framework\SoftwareModeling\lib\SoftwareModeling.jar`
- 最终干净版本已重编译并重新部署（`JAVAC_EXIT=0`）。

## 2. 三条门禁实测输出

统一 headless 环境：`analyzeHeadless.bat`（主仓库），`JAVA_HOME=JDK25`，样本 `D:\prog\github\ghidra\GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`，`-processor x86:LE:32:default`，FFI 选项：
`-Dghidra.disassembly.ffiBackend.enabled=true -Dghidra.disassembly.ffiBackend.dll="D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll" -Dghidra.disassembly.ffiBackend.archList=x86:LE:32:default -Xmx4G`。

### P1' 写入证明（PASS）

临时在 `FfiBackedInstructionPrototype` 构造函数插桩 `System.setProperty("n1.native_applied_calls", ...)`，临时 `N1ProbeScript.java`（`-postScript`）打印该 property。实测输出：

```
INFO  N1ProbeScript.java> [N1-PROBE] native_applied_calls=10458 ffiEnabled=true instructions=30
EXIT=0
```

`native_applied_calls=10458 > 0` ⇒ native 结果实际写入 proto 的次数非零。

### P1'' 路径证明 / 负向扰动（PASS）

临时把 `nativeMnemonic` 改为 `"ZZZ_" + nativeResult.mnemonic`，同样 headless 重跑。实测输出：

```
INFO  N1ProbeScript.java> [N1-PROBE] native_applied_calls=10457 ffiEnabled=true instructions=30
EXIT=0
ZZZ_LINES=30/30
00401130|ZZZ_PUSH 0x0|2|ZZZ_PUSH 0x0 -0x1
00401132|ZZZ_PUSH 0x40aeab|5|ZZZ_PUSH 0x40aeab 0x40aeab
00401137|ZZZ_MOV EAX,FS:[0x0]|6|ZZZ_MOV EAX,FS:[0x0] EAX,FS:[0x0]
```

listing dump 30/30 行出现可辨识错误前缀 ⇒ dump 确实由 native 写入的 proto 字段驱动，不是 Java 路径巧合。扰动随后删除。

### P2' 正确性（PASS）

撤销全部扰动、重新编译部署干净版本后，用 `DisasmOracleCaptureScript.java`（`-postScript`）在 `x86:LE:32:default` 上采集 golden（`enabled=false`）与 candidate（`enabled=true` + DLL_PATH_PROP + archList）各 8 个 JSON，再用 `docs/disassembly/tools/compare-oracle.ps1` 逐对比对。实测输出摘要：

```
GOLD_EXIT=0   CAND_EXIT=0
GOLD=8 CAND=8
golden[0]: "backend": "java", "archId": "x86:LE:32:default", "fallbackCount": 0

pair 401000: Instructions compared=8, Field slots=144, agree=100%, strictDiff=0, normDiff=0, PASS/KNOWN-ND/FAIL=8/0/0, RESULT: PASS
pair 401002: 7 instr / 126 slots / 100% / 0 / 0 → 7/0/0, RESULT: PASS
pair 401006: 6 instr / 108 slots / 100% / 0 / 0 → 6/0/0, RESULT: PASS
pair 401008: 5 instr / 90  slots / 100% / 0 / 0 → 5/0/0, RESULT: PASS
pair 40100a: 4 instr / 72  slots / 100% / 0 / 0 → 4/0/0, RESULT: PASS
pair 40100d: 3 instr / 54  slots / 100% / 0 / 0 → 3/0/0, RESULT: PASS
pair 401010: 2 instr / 36  slots / 100% / 0 / 0 → 2/0/0, RESULT: PASS
pair 401013: 1 instr / 18  slots / 100% / 0 / 0 → 1/0/0, RESULT: PASS
RESULT PASS=8 FAIL=0 ERR=0
CANDIDATE_TOTAL_FALLBACK=0
```

无 crash（两次 headless 均 exit 0，无 hs_err），`fallbackCount=0`，8/8 全 PASS。产物目录：`$env:TEMP\n1-p2-x32\{golden,candidate}`。

## 3. 清理与产物状态

- 临时探针 `n1.native_applied_calls` 插桩已从源码移除；临时 `docs/disassembly/tools/N1ProbeScript.java` 已删除；`ZZZ_` 扰动已撤销。
- 对 worktree 产品源码与 tools 目录扫描 `n1.native_applied_calls|ZZZ_|N1ProbeScript`：0 命中；`N1ProbeScript.java` 不存在。
- 干净版本 `javac -proc:none` exit 0，9 个 class 已部署到两个 jar 与 build/classes 目录。
- worktree `git status`：`SleighLanguage.java` 已修改，`FfiBackedInstructionPrototype.java` 新增；无其他本任务改动。
- 主仓库 `Ghidra/**` 产品源码在本任务中零改动（`git status` 显示的两个 `Ghidra/Features/Base/...` 文件是前置阶段已有的 CP instrumentation，非本任务引入，未触碰）。
- DLL、`compare-oracle.ps1`、`ghidra_disasm.h` 未改。

## 4. 已知限制

- **p-code 仍 Java**：阶段 1 不覆写 `getPcode`，p-code 操作序列由 Java/Sleigh 生成；native 的 `pcode` 字段尚未接入 prototype。native 与 Java 的 p-code 一致性由现有 oracle 8/8 PASS 间接覆盖，但并非由 native 字段驱动。
- **操作数渲染仍 Java**：`toString()`/operand 字段走 `super` 路径，阶段 1 只覆盖 length/mnemonic/flowType/flows 四个 getter。
- **架构范围**：默认关闭；仅通过 `archList=x86:LE:32:default` 显式启用时，native 结果写入 proto；其他架构继续走 Java 路径。
- **flowType 未知值**：native 返回未知 RefType byte 时映射为 `RefType.INVALID`，会在 listing 中显式暴露，而不是静默降级。
