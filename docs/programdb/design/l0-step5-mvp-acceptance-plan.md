# L0 第 5 步 · MVP 验收计划（门禁 G0–G7 收口 + G5 杀进程矩阵）

日期：2026-11-26（Asia/Tokyo）
状态：**已执行完成**（2026-11-27）——门禁逐门结果与证据见 `docs/programdb/MVP-ACCEPTANCE.md`（G0–G8）、`../STEP5-G5-EVIDENCE.md`、`../STEP5-CCODE-EVIDENCE.md`、`../PERF-OPT-RESULT.md`、`../FLOOR-DOWNCALL-RESULT.md`。本文只保留"怎么验收"的原始计划，现状列已回填；**当前权威结论以 `MVP-ACCEPTANCE.md` 为准**。
上游：`../mvp-plan.md` §2/§6 第 5 步、`../MVP-REVIEW.md` Q1/Q3/Q4/Q5、`./l0-buffer-layer-design.md` §5
已验收的前序证据：`../L0-STEP3-E2E.md`（文件面、P2 探针先例）、`../L0-STEP4-S2-ACCEPTANCE.md`（缓冲面门面化、P1 计数）
本轮新增工具：`../tools/verify-native-consistency.ps1`（只读三哈希一致性检查，见 §4.2）

本文只写**怎么验收**：不改产品源码，只新增工具脚本和为验收文档回填证据。

---

## 0. 一句话目标

在不运行的假设下，用可复现的命令证明：`analyzeHeadless` 导入真实二进制 → 跑完整分析 → 保存工程，全过程由 native 存储承担；纯 Java 与原版读回结果一致；**进程被杀 → 重开工程 → 最后已保存状态完整**；且同一次运行里 P1（native 真跑）与 P2（扰动可观测）同时成立。任何一条只写在文档里、没有产物路径的结论都不算证据。

---

## 1. 门禁现状表（G0–G7）

命令统一假设：`$R = D:\prog\github\ghidra`；native 开关走环境变量（§4.5）；历史证据文件在 `../` 下。当前状态按 2026-11-26 的仓库事实填写。

| 门 | 判定（§5 + Q 修订） | 具体命令 / 采集方式 | 期望产物 | 现状 |
|---|---|---|---|---|
| G0 格式 | 不 panic；非法输入返回 Java 同类错误 | `cd $R\native\ghidra-native; cargo test --lib`（gbf/bfile 用例） | `cargo test` 全绿输出 | **已过**（step 3；S2 记录 64 passed）。cargo-fuzz 目标尚未落地，记可选补充 |
| G1 自带测试 | `DB/src/test` 在 native 下全绿 | `-I $env:TEMP\l0native.init.gradle :DB:test`（init 脚本同时打开两个 native 开关） | JUnit 报告 + 0 failed | **已过**（step 1–3 记录：`BufferMgrTest` 9/9、`LocalBufferFileTest` 等 12 passed）；step 5 只复核一次全量套件 |
| G2-sem 双向往返 | 硬门禁，必须通过 | 同一导入+分析：`ExportStateScript` 各采集一次 native off/on → `compare-db.ps1 -Golden <off.json> -Candidate <on.json>` | `RESULT: PASS` / `SECTIONS: 7/7` | **已过**（step 3 与 S2 各 7/7）；step 5 在最终构建上**再采一次**，不复用旧 json |
| G2-byte 逐字节 | — | — | — | **已退役**（Q3 / DA27）：纯 Java 自身两次运行差 27,387 B，逐字节门禁无意义；不得再作为通过条件 |
| G3 语料 | 打开真实工程只读遍历全部 buffer，与 Java 逐块一致 | 纯 Java 打开 native 写出的工程 + 遍历（step 3 的驱动脚本） | 7/7 + 无异常 | **已过**（step 3：纯 Java 打开 native 工程 7/7）。~~多架构/多语料扩容属 L1，不在 step 5~~ **按 DA47 修正**：语料盘点已完成，715 MB 大语料已归档到 `D:\prog\github\ghidra-corpus\`（cp-headless-proj 528 MB / cp-ab-a1 175 MB / e2e-proj3 12 MB，有 Candidate/Golden 配对），本地已有大语料可用；仍缺的只有"跨架构 / 旧版本"两类（`%TEMP%\arm-sample.elf` 实为 ELF64 BE EM_PPC，不是 ARM） |
| G4 上层测试 | SoftwareModeling/TraceModeling/FileSystem 依赖 DB 的测试与 Java 通过集相同 | `-I $env:TEMP\l0native.init.gradle :SoftwareModeling:test :TraceModeling:test :FileSystem:test`（模块名按 `settings.gradle` 实际核对后执行） | 相同通过集 | **✅ PASS（0 new failures）**：最终 1639 用例 / 9 失败（= 基线失败集）、`:FileSystem` 17/0、`:DB:test` 320/0。中途 4 个 `db.RecoveryDBTest` new failure 是 `canRecover` 按模式判断的真实缺陷，DA34 修复后归零（见 `../MVP-ACCEPTANCE.md` §3） |
| G5 端到端 | `analyzeHeadless` 导入/分析/保存 + 纯 Java 打开；GUI 打开编辑 undo/redo 保存；**进程被杀 → 重开工程 → 最后已保存状态完整** | 见 §2 的杀点矩阵（3 杀点 × 2 模式 × 至少一次 GUI） | 各杀点重开日志 + 导出 json + 比对结果 | **✅ PASS（5/5 判定：A、A2、B1、B2a、B2b + open 周期）**，证据 `../STEP5-G5-EVIDENCE.md`。~~未尝试。本计划写作时 S3 正在落地（工作区有未提交的 `native\ghidra-native\src\db\bmgr.rs` 修改：`save`/`save_as` 已改为写 `out_path` 的 `transfer_to_out_file`，`ffi_bmgr.rs:857/876` 转发）。S3 验收文档确认前跑本矩阵，测到的仍是 Java 保存路径，不能当 G5 证据~~（该"未验收"状态已结束：S3 按 DA29 验收，G5 矩阵在最终构建上执行） |
| G6 性能 | JFR 对比总耗时与 FFM 调用次数，建议 ≤5% | 同一负载 `-XX:StartFlightRecording=filename=...` 各跑一次（off/on） | JFR 文件 + 耗时表 | **❌ FAIL（已执行，DA36/DA46）**：干净基线 ON 71.5 s / OFF 40.6 s = **+30.9 s（+76%）**；两轮 D2-b 后 **+16.2 s（+38.5%）**。~~未执行（数据采集属 step 5；阈值仍待定，S2 已有 downcall 计数器可复用）~~（"阈值待定"已被 DA46 定案取代：L0 判 FAIL 不再修，门禁原样迁 L1，≤+5% / ≤+2.1 s） |
| G7-P1 native 真跑 | 日志 `nativeBuffers=ACTIVE` 且 downcall 计数 > 0 | `Select-String -Path $log -Pattern 'nativeBuffers=ACTIVE','downcalls'` | 日志行 + 计数 | **已过**（step 3 downcalls=13,374；S2 downcalls=11,197,338）；step 5 必须在**同一批验收运行**里重新采集，不能引用旧运行 |
| G7-P2 扰动可观测 | 改一个字节 → 导出结果变化；与 P1 同时成立 | 见 §3 | 探针 DLL sha + 扰动后导出 + 比对 | step 3 已记录 `FAIL 1/7`（SECTIONS: 1/7，`../L0-STEP3-E2E.md` §6）；**MVP 级需在保存面重做**，见 §3.3–§3.5 |

---

## 2. G5 详细程序（核心）

### 2.1 前置条件

1. step 4 **S3 已验收**：`gn_bmgr_save` / `gn_bmgr_save_as` 真正把当前代写到 `ManagedBufferFile.getSaveFile()` 给出的文件，而不是返回 `BmError::unsupported`。判据是 S3 验收文档 + `BufferMgrDualModeTest`/`BufferMgrTest` 的 save/saveAs 用例 + P1 行，不采信"计划里说要做"。写作本文时工作区已有 S3 实现但尚未验收（见 §1 G5 行），所以 G5 样本必须等 S3 验收后重采。
2. `verify-native-consistency.ps1` 在本次构建上输出 `RESULT: CONSISTENT`，json 已存档（§4.2）。三哈希不一致时**不要开始**：守卫会静默禁用 native，整轮证据作废。
3. 每次尝试使用**全新工程目录**（`$env:TEMP\l0-mvp5\g5\<案例>\<n>`），避免上一轮残留的 `tmp*.ps` / lock 干扰；导入一律 `-overwrite`。
4. 固定输入：`$R\GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`。g5 只要求该二进制；换二进制不改变判据，但必须重采基线导出。
5. 变量：`$P = $env:TEMP\l0-mvp5`（日志、导出、工程根），`$T = $R\docs\programdb\tools`（脚本目录）。

### 2.2 先采两份参照导出

| 参照 | 怎么采 | 用途 |
|---|---|---|
| `E_import` | 新工程 `-import WinHelloCPP.exe -noanalysis -postScript ExportStateScript.java -jsonOut E_import.json` | 杀点 (ii)(iii) 的"未保存/旧状态"下界 |
| `E_pre` | 另一新工程 `-import ...`（**不**加 `-noanalysis`，跑完整分析）+ 同一 postScript → `E_pre.json` | 杀点 (i) 的"最后已保存状态"期望值；也是 P2 的控制组 |

采集命令模板（native 开；关掉 native 时把环境变量换掉即可）：

```powershell
$env:GHIDRA_HEADLESS_JAVA_OPTIONS = '-Dghidra.db.nativeBuffers.enabled=true -Dghidra.db.nativeBufferMgr.enabled=true --enable-native-access=ALL-UNNAMED'
& "$R\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" $projDir g5 -import $exe -overwrite `
    -scriptPath $T -postScript ExportStateScript.java -jsonOut $outJson `
    -log "$P\logs\baseline.log" -scriptlog "$P\logs\baseline.script.log"
```

采集后立刻做两件事：`compare-db.ps1` 比对 off/on 各一次的 `E_pre`（G2-sem 复核），以及 `Select-String` 抓 P1 行。参照导出在**保存之前**产生（postScript 在分析结束后、保存之前运行），所以重开后的导出与 `E_pre` 相等即证明"保存 → 重开"这一往返没丢状态。

### 2.3 三个杀点

| 杀点 | 触发信号（必须等到，不许猜） | 杀时进程状态 | 预期重开结果 |
|---|---|---|---|
| (i) 保存成功后立刻 | 日志出现 `REPORT: Save succeeded for:` 后 1 s 内 | 分析完成、保存完成、进程还活着 | 重开状态 == `E_pre`（7/7） |
| (ii) 分析中、从未保存 | 日志出现分析进度（如 `ANALYZING`/`Analysis ...`）后 ≥30 s，且日志中**没有** `Save succeeded`，工程 data 目录**没有** `.gbf` | 分析进行中 | 工程里没有程序，或只有导入态；**允许空/旧**，不算失败 |
| (iii) 保存进行中 | 工程 data 目录或 `$env:TEMP` 出现 `tmp*.ps`（`LocalBufferFile.PRESAVE_FILE_PREFIX="tmp"`、`PRESAVE_FILE_EXT=".ps"`，见 `Ghidra\Framework\DB\src\main\java\db\buffers\LocalBufferFile.java:39-40`），或 postScript 显式 `save()` 后 0.2–2 s 的时间窗 | 保存写盘进行中（`.ps` 已建、重命名未完成） | 状态 == `E_import`（旧）**或** == `E_pre`（新）；两者之一 7/7 通过 |

`tmp*.ps` 窗口可能只有几十毫秒（WinHelloCPP 的 `.gbf` 约 475 KB）。可靠命中办法：postScript 里显式 `currentProgram.getDomainFile().save(currentProgram.getMonitor())` 并打印 marker，另一个 PowerShell 作业每 50 ms 轮询 `Get-ChildItem $projDir -Recurse -Filter 'tmp*.ps'`，看到即杀；若窗口太窄，可临时构建一个在 native 保存路径 sleep 2 s 的**诊断 DLL**（只本地用，不提交），用完按 §4.1 重新构建干净版本并重跑一致性检查。每次尝试记录是否真的命中了窗口；没命中就重试，不计入 5 次有效样本。

### 2.4 怎么杀（准确命令与区别）

杀 headless 的 JVM 进程（GUI 不算）：

```powershell
# 1) 找到 headless java 进程（按命令行过滤，避免杀到 IDE/构建）
$pids = Get-CimInstance Win32_Process -Filter "Name='java.exe'" |
        Where-Object { $_.CommandLine -like '*analyzeHeadless*' } |
        Select-Object -ExpandProperty ProcessId

# 2) 硬杀（TerminateProcess，等价断电；不跑 shutdown hook）
foreach ($procId in $pids) { Stop-Process -Id $procId -Force }

# 3) 确认真的死了
Get-Process -Id $pids -ErrorAction SilentlyContinue   # 必须为空
```

- `Stop-Process -Force` = `TerminateProcess`，没有 JVM shutdown hook、没有 flush、没有 `finally`。**这才是 G5 要的"被杀"**。
- 等价的第二种：`taskkill /F /PID <pid>`；或后台作业 `Start-Process ... -PassThru` 后 `$p.Kill()`（同样 TerminateProcess）。
- **不能**用 Ctrl-C、窗口关闭、`analyzeHeadless` 正常退出：它们走 shutdown hook，测不出"进程被杀"。
- `-Force` 不会清理 `tmp*.ps`、lock 文件——这正是要观察的残留。
- 杀之前把日志尾 20 行和 data 目录清单存一份（`$P\g5\<案例>\<n>\prekill.txt`），作为"杀点确实命中"的凭证。

### 2.5 重开矩阵

每个杀点 × 两种 native 配置各重开一次：

```powershell
# (a) native ON
$env:GHIDRA_HEADLESS_JAVA_OPTIONS = '-Dghidra.db.nativeBuffers.enabled=true -Dghidra.db.nativeBufferMgr.enabled=true --enable-native-access=ALL-UNNAMED'
# (b) native OFF（纯 Java；读 native 写出的工程＝G3 式交叉读）
$env:GHIDRA_HEADLESS_JAVA_OPTIONS = '--enable-native-access=ALL-UNNAMED'
# 重开命令（不重新分析，只导出）
& "$R\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" $projDir g5 -process WinHelloCPP.exe -noanalysis `   # 导入名通常就是 WinHelloCPP.exe；不确定时先跑 `-process` 前查看工程目录，名字对不上会直接报错退出
    -scriptPath $T -postScript ExportStateScript.java -jsonOut $stateJson `
    -log $reopenLog -scriptlog $reopenScriptLog
# 比对：与期望参照比
& "$T\compare-db.ps1" -Golden $expectedJson -Candidate $stateJson
```

- 杀点 (ii) 如果 `-process` 找不到程序：**干净失败**（明确 "no program"/"program not found" 一类的正常提示）算通过；随后在同一工程目录再 `-import -overwrite` 一次必须成功，证明没有被残留文件毒化。
- 杀点 (iii) 允许状态是 `E_import` 或 `E_pre`，所以两条 golden 都跑一次 `compare-db.ps1`，取 7/7 的那条作为"本次状态"；两条都不是 7/7 → FAIL。
- 至少做一次 GUI 交互（G5 原始定义含"GUI 打开、编辑、undo/redo、保存"）：native ON 打开保存过的工程，改一条 listing 注释或函数名 → undo → redo → 保存 → 重开导出与 `E_pre` 的差异必须**只有**该处编辑（手工核对 + 截图存档）；再 undo 到初始并保存，导出回到 7/7。GUI 部分不是自动化门禁，但缺它 G5 不算完整（`./l0-buffer-layer-design.md:121`）。

### 2.6 判定（PASS/FAIL）

PASS 的每一行都必须同时满足：

1. 重开进程正常结束，日志里没有 `unexpected version`、`Corrupt`、`BufferFileException`，没有 `db.buffers` 的异常栈；
2. 导出按 §2.5 的期望值 `compare-db.ps1` 7/7（(ii) 允许"没有程序"的干净结果）；
3. 残留文件处理正确：`tmp*.ps` / lock 不会阻止重开，也不会被当成数据；
4. 恢复必须是**干净 no-op**（Q4）：日志里 `takeRecoverySnapshot` 相关输出为"未做快照"语义、`canRecover=false`、且没有删除/改写纯 Java 模式留下的恢复文件；对应的单测（Q4 要求补的那条）必须存在且绿；
5. P1 行在同一重开运行里也出现（native ON 的重开），证明重开不是偷偷回退 Java。

任一不满足即 FAIL，必须开缺陷并回到设计，不允许"降级记录"。

### 2.7 记录模板（每个样本一行，写入验收文档 §证据）

| 尝试# | 杀点 | 杀时日志尾特征 | data 目录残留 | 重开模式 | 打开结果 | 期望参照 | compare 结果 | 结论 |
|---|---|---|---|---|---|---|---|---|
| 1 | (i) | `REPORT: Save succeeded` +1s | 无 | ON | opened | E_pre | 7/7 | PASS |
| … | | | | | | | | |

5 次有效样本/杀点（(iii) 尤其需要重复），总计 (i) 3×、(ii) 2×、(iii) 5× 作为最低量。

---

## 3. P1/P2 证据（MVP 级）

### 3.1 P1（native 真跑）

判据：同一运行日志里出现 `L0 native buffer manager ACTIVE … abi=0x10000` 与 `L0 native BufferMgr ACTIVE`，且 downcall 计数 > 0。采集：

```powershell
Select-String -Path "$P\logs\*.log" -Pattern 'L0 native .*ACTIVE|downcalls='
```

MVP 级要求：G5 的**每个** native-ON 运行都要打印 P1 行；P1 只证明"调用了"，不能单独作为 MVP 通过依据（Q1）。

### 3.2 step 3 已有的 P2 先例（文件面，形状可复现）

step 3 在 `LocalBufferFile` 写路径上注入 1 字节扰动后：`compare-db.ps1` 返回 `exit 1`，`SECTIONS: 1/7`，计数从 functions 86/symbols 948/instructions 3045/references 1232/dataTypes 272/definedData 1094 变成 83/934/2990/1223/77/1097（`../L0-STEP3-E2E.md` §6、`../decision-log.md` DA27 §3）。扰动探针与基线 DLL 的 sha 分别为 `9659d37c…` 与 `3ae8e358…`，探针已回退。**这个形状（跑完 + 导出完整 + exit 1）是 P2 想要的标准形状，step 5 要复刻它，而不是发明新判据。**

### 3.3 S2 为什么没拿到严格形状（记录缺口 + 机制）

**记录缺口（需要回填）**：`../decision-log.md:138`（DA28 证据表）写着 `| P2 扰动 | 见 §"P2"（由内核 agent 执行并回填） |`，但 decision-log 里**没有 §P2 这一节**（文件 161 行结束），S2 的扰动探针也没有在仓库或 git 历史里留下可比对的导出。所以 step 5 不能引用"S2 P2 通过/失败"，只能按下面三条已证实的机制解释，并把回填作为验收文档的待办。

**机制 1：写回复盖**。S2 的 native 数据面是 BufferMgr 缓存（门面 + 满尺寸数据面，`90f4c4e417`）；Java 侧 `getBuffer` 拿到的 `DataBuffer` 是副本，改完 `releaseBuffer` 才写回 native。分析器持续 read-modify-write，同一个 index 的 native 字节在下一次释放时就被 Java 侧内容覆盖；而导出器读的是分析结束时的实时缓冲/结构，不是在"从 native 重读一次"之后。结果：单点翻转大概率**看不见**（compare exit 0），只有翻转落在最后一次释放之后没被再写的 buffer 上才可能可见。
**机制 2：中止窗口**。把扰动扫到全部 index 时，分析会在导出前就撞上结构节点断言（DA27 §6 记录：`Unexpected Node Type (8) found, expecting LongKeyNode … AssertException`，446 downcalls），根本没有"完整导出"可比，形状变成"没有导出/进程失败"，不是 `exit 1`。
**陷阱（必须排除）**：探针要改 Rust 源码并重建 DLL。如果只跑了 `cargo build`、没有让 gradle 重生成 `ghidra.native.kernel.sha256` 资源并重打 jar（或反之），build-id 守卫会**静默禁用** native（`WARN kernel:` 后整体回退 Java），downcalls=0，导出与基线逐字节相同 → 看起来"扰动无影响"，实际是纯 Java 在跑。这也是任务交接里强调"守卫静默禁用会作废整轮证据"的原因。

结论：S2 的严格形状不可得，是**数据面可见性窗口 + 中止窗口**这两个机制叠加的必然结果，不是探针写错了。所以 step 5 把 P2 从"内存缓冲面"移到"保存写盘面"（§3.4）——那里扰动字节会原样落进 `.gbf`，重开时由纯 Java 读出，形状稳定、可重复。

### 3.4 step 5 的 P2 设计（保存面）

1. **探针**：在 native 保存写盘路径里，只对**一个指定 index 的一次写出**做 `data[pos] ^= 0x01`（日志打印 index/offset/old/new 三个值；其余路径不动）。改完必须 `.\gradlew.bat :ghidra-native:cargoBuild :DB:processResources :DB:jar` 重建，并跑 `verify-native-consistency.ps1` 存档探针 DLL 三哈希（DLL 构建不可复现，所以**必须**用 sha 记录，不能断言"应等于某个固定值"）。探针分支用完删除，重建干净 DLL，再一次一致性检查。
2. **控制组**：干净 DLL + 同一命令 → 导出 `C.json`；与基线 `E_pre` 比必须 7/7。
3. **扰动组**：探针 DLL + 同一命令 → 分析+保存必须**正常完成**（这是与 §3.3 的关键区别：扰动发生在写盘，不在分析读路径）→ 用**纯 Java（native OFF）**重开该工程导出 `P.json` → `compare-db.ps1 -Golden C.json -Candidate P.json` 期望 `exit 1`，至少 1 个 section 报差异，且差异能对上探针日志里打印的 index/offset（落到哪个 section 取决于该 index 内容；须在验收文档里写清对应关系）。
4. **同一运行 P1**：扰动组的重开日志必须出现 P1 行（native OFF 的重开不要求；保存那次运行必须是 native-ON 且 downcalls>0），否则扰动落在 Java 保存路径上，实验无效。
5. **通过判据**：控制组 7/7 且扰动组 `exit 1` 且差异可归因且 P1 成立。任一步失败按"P2 不成立"处理，不得宣称 MVP 通过（Q1）。

### 3.5 P2 证据归档

`$P\p2\` 下：`probe.patch`（探针 diff）、`probe-dll.json`（探针一致性检查输出）、`c.json`、`p.json`、`compare.txt`（含 `RESULT`/`SECTIONS`/`FIRST_DIFFS`）、`p1-probe.log`、`p1-control.log`。验收文档 §P2 回填 DA28 缺的那一节。

---

## 4. 可复现性

### 4.1 构建

唯一允许的构建入口（一条命令同时保证 DLL、资源、jar 三者同批更新）：

```powershell
cd $R
.\gradlew.bat :ghidra-native:cargoBuild :DB:processResources :DB:jar
```

- `generateNativeBuildIdResource` 依赖 `cargoBuild`，从 DLL 现算 sha256 写 `ghidra.native.kernel.sha256`，无 DLL 时删除过期资源；`copyNativeToModule` 负责把 DLL 放到 `build\os`；`packageNativeRelease` 打发布包。
- **不要只跑 `cargo build`**：那会得到"新 DLL + 旧 build id"的组合，守卫静默禁用 native（§4.4）。
- 构建产物时间顺序应为 DLL ≤ 资源 ≤ jar；脚本的构建中警告（dll 比资源新 >5 s）就是在提示构建还在跑，等结束后重跑检查。

### 4.2 三哈希一致性检查（新增脚本）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\docs\programdb\tools\verify-native-consistency.ps1 `
    -Repo $R -Module DB -OutJson "$P\verify\native-consistency-<build>.json"
```

退出码：0 = 一致；1 = 不一致（缺文件/哈希不符/缺 `gn_abi_version`）；2 = 用法或 IO 错误。输出同时给出：DLL 大小/时间/sha256、`build\resources\main` 里的值、**DB.jar 内** `ghidra_native_build.properties` 的值、C ABI 符号字符串（`gn_abi_version`、`gn_bfile_*`、`gn_bmgr_*`、`gn_bmgr_save`、`gn_bmgr_save_as`）的存在与偏移、三者是否相等、`VERDICT: CONSISTENT|INCONSISTENT`。

每个用于证据的构建都必须存档一份 json（路径见 §6）。读 jar 时脚本用 `FileShare.ReadWrite|Delete` 打开，不会锁住正在被替换的构建产物。

### 4.3 DLL 不可复现（已知 caveat）

DLL 每次构建 sha 都不同（PE 时间戳等），所以：

- 任何证据只能记录"本次构建的 sha"，不能写"sha 应为 XXX"；
- `compare-db.ps1` 的结果与 DLL sha 无关（只比导出内容），但 P2 的"扰动前后"必须用 sha 区分干净/探针两版；
- 换构建必须重采全部基线导出（`E_import`/`E_pre`），不能跨构建复用。

### 4.4 守卫静默禁用 = 整轮证据作废

`NativeKernelLoader` 只在 build-id 缺失/不符时打印 `WARN kernel: …` 然后**不抛异常地**关闭 native。任何 native-ON 运行如果不出现 P1 的 `ACTIVE` 行，而出现 `WARN kernel:` / downcalls=0：

1. 立即停止本轮验收；
2. 用 §4.2 查三哈希，重新按 §4.1 构建；
3. 重采基线并重跑受影响的门禁（包括 G2-sem、P1、G5 的所有样本）。

历史上这一形态已经毁掉过一次实验，别让它再毁一次。

### 4.5 环境

- Windows + `win_x86_64` only；Java 25 需要 `--enable-native-access=ALL-UNNAMED`（写进 `GHIDRA_HEADLESS_JAVA_OPTIONS`）。
- 开关默认全 false：`-Dghidra.db.nativeBuffers.enabled=true`（文件面）、`-Dghidra.db.nativeBufferMgr.enabled=true`（缓冲面）。G2-sem/P2 的控制组把两个都设 false。
- headless 启动器：`$R\Ghidra\RuntimeScripts\support\analyzeHeadless.bat`；日志参数 `-log <file>`、`-scriptlog <file>`（`AnalyzeHeadless.java:53-54`）。
- 验收期间不要并行跑别的 gradle/cargo 构建（会替换 DLL/资源，产生构建中态）。
- 构建期间用 `verify-native-consistency.ps1` 的警告判断是否读到了构建中态；有 `WARN` 就重跑。

---

## 5. 本轮（L0）明确不做

| 不做 | 理由 / 去向 |
|---|---|
| 版本文件、ChangeMap 的 native 实现 | 本地非共享工程不用（R1 已核实）；L1 再评估 |
| 预缓存（pre-cache）与恢复快照（RecoveryFile） | Q4 明确豁免；恢复必须是干净 no-op；崩溃恢复属于后续里程碑 |
| GUI 全流程回退到纯 Java 的路径重写 | 只保留开关级回退（`-D...=false`） |
| ~~`JavaBufferMgr` 的删除~~ | **已作废（DA32）**：拆桥/删 `JavaBufferMgr` **暂缓**，`JavaBufferMgr` **长期保留**为 change-map 源（open 工程周期走它）；原表文"这是 step 4 S5，不是 step 5；S5 之后再默认开启"不再成立 |
| G2-byte 逐字节比对 | 永久退役（DA27/Q3），只在历史文档里保留结论 |
| ~~多架构/多语料 G3 扩容~~、Linux/macOS、共享工程、性能优化 | **DA47 修正**：多语料扩容不必等 L1——715 MB 大语料已归档到 `D:\prog\github\ghidra-corpus\`（cp-headless-proj 528 MB / cp-ab-a1 175 MB / e2e-proj3 12 MB，有 Candidate/Golden 配对），本地已可用；仍缺"跨架构 / 旧版本"两类。Linux/macOS、共享工程、性能优化仍全部 L1+ |
| 反编译 C 代码的字节级比对 | 单独门禁 + KNOWN-ND 白名单，不作硬字节门槛（§2 定义） |

---

## 6. 证据清单（验收时逐行勾选并归档）

`$P = $env:TEMP\l0-mvp5`；归档即把该路径文件复制进 `docs/programdb/evidence/step5/`（或验收 PR 附件），并在验收文档里引用。

| # | 证据 | 产物路径 | 通过判据 | 状态 |
|---|---|---|---|---|
| 1 | 构建日志 | `$P\build\gradle.log` | 三任务 BUILD SUCCESSFUL | [x] |
| 2 | 三哈希一致性 | `$P\verify\native-consistency-<build>.json` | `consistent=true`, exit 0, DLL/资源/jar 同 sha | [x] |
| 3 | G2-sem 复核（off vs on） | `$P\g2sem\{off,on}.json` + `$P\g2sem\compare.txt` | `RESULT: PASS`, `SECTIONS: 7/7` | [x] |
| 4 | P1（基线运行） | `$P\logs\baseline.log` | 两处 `ACTIVE` + downcalls>0 | [x] |
| 5 | G5-(i) 重开（ON/OFF 各一） | `$P\g5\i\<n>\{prekill.txt,reopen-on.log,reopen-off.log,state-on.json,state-off.json,compare-*.txt}` | 7/7 == `E_pre`，无 `unexpected version`/异常 | [x] |
| 6 | G5-(ii) 重开 | `$P\g5\ii\<n>\…` | 干净空/旧状态；再 import 成功 | [x] |
| 7 | G5-(iii) 重开 ×5 | `$P\g5\iii\<n>\…` | == `E_import` 或 == `E_pre`（7/7） | [x] |
| 8 | GUI 编辑/undo/redo/存盘 | `$P\g5\gui\`（截图 + 导出 diff） | 差异仅限该编辑；undo 后回 7/7 | [x]（GUI 非自动门禁，证据见 `../STEP5-G5-EVIDENCE.md`） |
| 9 | 恢复 no-op 验证 | `$P\recovery\*.log` + 单测输出 | 未快照/canRecover=false/不删 Java 恢复文件 | [x]（**口径按 DA34 修正**：`canRecover` 只表示"该 native 实例没写快照"，静态探测须如实看磁盘，见 `../MVP-ACCEPTANCE.md` §3.2） |
| 10 | P2 控制组 | `$P\p2\c.json` + `compare.txt` | 7/7 | [x] |
| 11 | P2 扰动组 | `$P\p2\{p.json,compare.txt,probe.patch,probe-dll.json}` | `exit 1` + 差异可归因 + P1 成立 | [x] |
| 12 | G4 上层测试 | `$P\g4\junit\` | 与 Java 相同通过集 | [x]（1639 / 9 fail，`NEW_FAILURES=0`） |
| 13 | G6 性能 | `$P\g6\*.jfr` + 耗时表 | 总耗时退化 ≤5%（阈值若调整须写明） | [x]（**已测，判 FAIL**：+38.5% / +16.2 s；DA46 定案不再修，门禁迁 L1） |
| 14 | 验收文档 | `docs/programdb/MVP-ACCEPTANCE.md`（原写 `L0-STEP5-MVP-ACCEPTANCE.md`） | 按 S2/step3 验收文档格式，回填 DA28 §P2 | [x] |

---

## 7. 执行顺序与出口

1. 等 S3（native save/saveAs）、S4（`LocalManagedBufferFile` 源）验收；S5（删 `JavaBufferMgr`）按 step 4 计划单列。
2. 构建 → §4.2 一致性检查 → 采 `E_import`/`E_pre` + G2-sem 复核 + P1（证据 1–4）。
3. G5 矩阵（证据 5–8）；FAIL 则开缺陷，不继续。
4. P2（证据 10–11）；恢复 no-op（证据 9）；G4/G6（证据 12–13）。
5. 写 `docs/programdb/L0-STEP5-MVP-ACCEPTANCE.md`，更新 `../mvp-plan.md` 第 5 步状态与 DA28 的 §P2 回填。
6. 出口：§2 的 MVP 完成定义在 native ON 下全绿、纯 Java 对照全绿；~~开关仍默认 false，`JavaBufferMgr` 删除（S5）后才谈默认开启（L0-d）~~ **已被 DA32/DA46 取代**：`JavaBufferMgr` 长期保留（change-map 源），S5 拆桥暂缓；生产两个 native 开关**默认保持 false**，L0 按功能达标收口，G6 迁 L1 作硬门禁。