# STEP5 · G5 进行状态（实时追加，防止上下文丢失）

日期：2026-11-27（Asia/Tokyo）
任务：为门禁 G5（进程被杀 → 重开工程 → 最后保存状态完整）与 **open-from-project 周期** 采集验收证据。
HEAD：`27c7ba7d20`（未重建 DLL / DB.jar）
判据来源：`docs/programdb/mvp-plan.md:58`（G5 重定义）、`docs/programdb/design/l0-step5-mvp-acceptance-plan.md` §2（杀点矩阵、判定、记录模板）
证据根目录：`$env:TEMP\l0-mvp5`（`logs/`、`exports/`、`g5/`、`verify/`）
场景驱动：`$env:TEMP\l0-mvp5\g5\driver\`（`lib.ps1`、`monitor.ps1`、`run-import.ps1`、后续 kill/reopen 脚本）

## 步骤清单

| # | 步骤 | 状态 |
|---|---|---|
| 0 | 建本状态文件 + 读判据文档 | DONE |
| 1 | 预检：三哈希一致性（不重建） | DONE（CONSISTENT，见下） |
| 2 | 干净参照：native ON 导入+全分析，采集 `E_pre` 导出、P1 行、耗时、downcalls、`.gbf` 体积 | DONE |
| 3 | 干净参照重开：同一工程 `-process -noanalysis` 导出 `E_ref`，证明 save→reopen 无损 | DONE（8/8 PASS） |
| 4 | G5-A：分析中硬杀 → 重开导出 → 四项断言 + 比对 | DONE（A1 退化形态 PASS + A2 8/8 PASS） |
| 5 | G5-B：保存中硬杀 → 重开导出 → 四项断言 + 比对 | DONE（B1 撕裂 PASS + B2a 8/8 + B2b 7/8 数据段无损） |
| 6 | open-cycle：ON 打开+处理+保存 → OFF 重开导出 → 对比 + fallback WARN 引文 | DONE（8/8 PASS） |
| 7 | 性能 smoke：ON/OFF 各一次导入+分析的耗时/downcalls/`.gbf`/峰值 WS | DONE（ON 62.9/63.0 s，OFF 33.9/34.4 s） |
| 8 | 写 `STEP5-G5-EVIDENCE.md` + 提交 | DONE（见同目录 EVIDENCE 文件） |

## 关键判据（先记下来，避免中途跑偏）

- 每个 native-ON 运行必须出现 `L0 native buffers ACTIVE` / `L0 native buffer manager ACTIVE` 且 `[L0] ... downcalls=` > 0；否则整轮证据作废（`l0-step5-mvp-acceptance-plan.md:217-225`）。
- OFF 运行必须**零**这些标记。
- 判定（`l0-step5-mvp-acceptance-plan.md:120-130`）：进程正常结束；日志无 `unexpected version`/`Corrupt`/`BufferFileException`/`db.buffers` 异常栈；导出比对 7/7 或（分析杀点）干净的空/旧状态；残留 `tmp*.ps`/lock 不阻止重开；恢复是干净 no-op。
- `compare-db.ps1 -Golden <ref> -Candidate <killed>`，exit 0/1/2。
- 绝不用 Ctrl-C / 正常退出代替 `Stop-Process -Force`（那会走 shutdown hook）。

## 进展记录

### 步骤 0（首轮）
- 已读：`mvp-plan.md`（§3.2 G5 行、§4.1 砍掉 RecoveryFile）、`design/l0-step5-mvp-acceptance-plan.md`（§2.1-§2.7 杀点/判定/模板、§3.1 P1、§4.1-§4.5 构建与环境）、`tools/compare-db.ps1`（380 行，7 段）、`tools/ExportStateScript.java`（`-jsonOut`、`EXPORT_DONE <path>`、cap 20000）。
- 源码确认（写证据时引用）：
  - `Ghidra\Framework\DB\src\main\java\db\buffers\BufferMgr.java:305-308` 的 fallback WARN 文案：`LocalManagedBufferFile sources are not supported by the S1 native kernel (no change-map support) - this instance falls back to Java BufferMgr`。
  - `NativeBufferBackend.java:227` `L0 native buffers ACTIVE dll=`、`:408` `[L0] nativeBuffers downcalls=`；`NativeBufferMgrBackend.java:325` `L0 native buffer manager ACTIVE dll=`、`:481` `[L0] nativeBufferMgr downcalls=`。
  - `HeadlessAnalyzer.java:1607` 分析 → `:1632-1653` 保存（`REPORT: Save succeeded for: <loaded> (<domainFile>)`）→ `:1665` `REPORT: Import succeeded`。**save 在 postScript 之后**，所以参照导出是"保存前的内存态"。
- 环境：`$env:JAVA_HOME` 在非交互 pwsh 里**没有**预设，每个脚本自行设置（`C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot`，Temurin 25.0.5+8）。
- 样本 `GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe` = 110592 B，存在。

### 步骤 1（预检：三哈希一致性）DONE
- 命令：`powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-native-consistency.ps1 -Repo . -Module DB -OutJson $env:TEMP\l0-mvp5\verify\native-consistency-preflight.json`
- 结果：`VERDICT: CONSISTENT  dll=0ebd2b5a5751a290885d967fc8bfaf407b6f0b2365b8ae1c8bdfd05e822f716b props=<same> jar=<same>`，`SUMMARY: 12 pass, 0 fail, 1 warn`，exit 0。
- 唯一 WARN 是 `dll is newer than the build resource by >5 s: build may be mid-flight`（DLL mtime 00:45:37）；三哈希**相等**，guard 会 ACCEPT，不构成禁用风险。DLL 367616 B。
- 未重建任何东西（遵交接要求）。
### 步骤 2（干净参照 native ON 导入+全分析）DONE
- 命令（`run-import.ps1`）：`analyzeHeadless.bat <parent> g5ref -import <WinHelloCPP.exe> -processor "x86:LE:32:default" -scriptPath <pinned tools> -postScript ExportStateScript.java -jsonOut E_pre.json -overwrite`，`GHIDRA_HEADLESS_JAVA_OPTIONS=-Dghidra.db.nativeBuffers.enabled=true -Dghidra.db.nativeBufferMgr.enabled=true --enable-native-access=ALL-UNNAMED`。
- 结果：EXIT 0、WALL 71.2 s、java 峰值 WS 904.3 MB；`EXPORT_DONE ...\E_pre.json` = 629646 B；counts functions 86 / symbols 948 / instructions 3045 / references 1232 / dataTypes 272 / definedData 1094 / decompiled 86。
- 保存：`INFO (LocalFileSystem) /WinHelloCPP.exe: file created` → `REPORT: Save succeeded for: /WinHelloCPP.exe (g5ref:/WinHelloCPP.exe)` → `REPORT: Import succeeded`；生成唯一 `idata\00\~00000000.db\db.1.gbf` = 2195456 B。
- P1 行（逐字）：`L0 native buffer manager ACTIVE dll=...\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000`、`L0 native BufferMgr ACTIVE (Java-side planes: parameters, pre-cache, recovery, change-map sources stay in Java)`、`L0 native buffers ACTIVE dll=... abi=0x10000`。
- ~~**重要修正任务前提**：导入周期并非"全native"……导入周期的 DB 也是 native 文件面 + Java BufferMgr，与 open-from-project 相同~~ → **此段是我的误读，已撤回**（lead 于 m00296 纠正，并经自证）：导入周期里 program DB 与 3 个库程序的 DB **都是 native**（瞬态实例，`sourceClass=null`）；日志里那唯一一条 `sources are not supported` WARN 属于 **packed `.gdt` 数据类型归档**（`windows_vs12_32` → `packed-db-cache\pdb6C3D73C4`，Java BufferMgr，0 handle 调用）。自证方式：每个 ON 运行 WARN 恰好 1 条（26 份日志逐一统计），`[L0] nativeBufferMgr downcalls=11,489,867` 与探针 11,140,827 同量级。正确表述：**导入周期 = program DB 与库 DB 均 native（transient），仅 `.gdt` 归档实例为 Java；open-from-project 周期 = program DB 本身为 Java（`LocalManagedBufferFile`）而文件面仍 native**。依据 `docs/programdb/L0-NATIVE-SCOPE-FINDING.md` §3/§4 与 DA32。

### 步骤 3（干净参照重开 + save→reopen 无损）DONE
- `reopen-export.ps1 ... -process WinHelloCPP.exe -noanalysis -postScript ExportStateScript.java`：EXIT 0、WALL 18.0 s、`EXPORT_DONE E_ref.json`（629646 B）、`REPORT: Save succeeded for processed file: /WinHelloCPP.exe` → 新增 `db.2.gbf` 2195456 B。
- `compare-db.ps1 -Golden E_pre.json -Candidate E_ref.json` → `RESULT: PASS`、`SECTIONS: 8/8`、`FIRST_DIFFS: none`、exit 0 ⇒ save→reopen 字节级状态无损（此结果也是交付 4(a)：ON 打开+处理+headless 保存）。

### 三个改变测试设计的事实发现
1. **downcalls 计数器只由 JVM shutdown hook 打印**（`NativeBufferBackend.java:400-416`、`NativeBufferMgrBackend.java:481`），写 System.err+out，**不进 `-log`**，且**被杀进程永远不会打印**。⇒ 干净运行必须重定向 stdout/stderr（驱动已改），被杀运行只能靠 ACTIVE 行证明 native 生效。
2. **导入周期在保存前磁盘上什么都没有**：全分析期间监视 `.rep` 递归 150 ms 采样，`db.*.gbf`/`tmp*.ps` 一个都没出现；t=71017 ms 时 `db.1.gbf=2195456` 直接以完整大小出现。杀点前快照显示整个工程目录**不存在**（连 `.gpr`/`.rep` 都没有）。⇒ 任务里"轮询 .rep 直到 db.*.gbf 出现并在增长"在导入周期不可实现，已改为：日志 `ANALYZING all memory and code` 标记 + ≥3 s + java WS ≥300 MB，并记录"目录为空"作为证据。
3. **既有工程的保存是 rename**：重开运行监控到 t=6300 ms 出现 `tmp7926768646214775851.ps`、t=17671 ms `db.2.gbf` 以完整大小出现（tmp 消失）⇒ 崩溃安全窗口对既有工程是 presave+rename；对**首次导入**没有 presave（`canSave()==false`），首次保存直接写 `db.1.gbf`，撕裂窗口只在那里。

### 步骤 4a（G5-A：导入+全分析中被硬杀）DONE — 见下方四项断言
- 杀点：`analysis_marker_plus_3s_java_WS_730.3MB`，t=51511 ms（`ANALYZING` 标记 +51 s 后 3 s）；`Stop-Process -Force` 杀 java 21864 + cmd 18592 + 全部子进程，事后 `remaining java=0`。
- 杀前快照（`logs\kill-g5a1-kill-analysis.prekill.txt`）：`.rep` 递归列表**空**、工程目录递归列表**空**、`pid=21864 WS=732.1MB PeakWS=742.2MB`。native 行在杀前已全部出现（buffer mgr ACTIVE 00:59:52、BufferMgr ACTIVE 00:59:58、buffers ACTIVE 01:00:39、fallback WARN 01:00:39）。
- 断言 (a) 进程起得来：✔ `Headless startup complete (4480 ms)`。
- 断言 (b) 无 `Corrupt`/`AssertException`/`os error`：✔ 只有干净的 `ERROR Abort due to error: Requested project program file(s) not found: WinHelloCPP.exe (AnalyzeHeadless.java:216)`。
- 断言 (c) EXPORT_DONE：✘ **构造上不可能**——杀点工程目录为空，没有工程可开（重开时才由 headless 创建空工程骨架 `.gpr`/`.rep`）。
- 断言 (d) 与干净参照比对：改为**污染检查**——同一路径重新导入+全分析（`-KeepExisting -overwrite`）EXIT 0、WALL 80.9 s、`db.1.gbf` 2195456 B、`EXPORT_DONE A1-reimport.json` 629646 B；`compare-db.ps1 -Golden E_pre.json -Candidate A1-reimport.json` → `RESULT: PASS`、`SECTIONS: 8/8`、exit 0、counts 全同 ⇒ 被杀没有留下任何阻挡重新导入的残留，且结果与未被打断的运行逐项一致。
- 该运行的 downcalls：`[L0] nativeBufferMgr downcalls=11489867`、`[L0] nativeBuffers downcalls=11933`（stdout+stderr 各一份）。

### 工具固定（并发编辑防护）
- 另一 agent 正在改 `docs\programdb\tools\`：`ExportStateScript.java` sha256 `5814DDC1...DE1C6`（23370 B，8 段含 decompiled）、`compare-db.ps1` 已从 `E34F9298...` 变为 `BA790F8F...`。
- 已把驱动 `-scriptPath` 指向固定副本 `%TEMP%\l0-mvp5\tools-pinned\`（与 E_pre/E_ref 产出时一致），比对时两种版本都跑并记录哈希。
- 收尾时提交版 `compare-db.ps1` = sha256 `D08D2985015D09BEEC00851624C40FB74B979C82B5A6FD73D590516BC4963516`（HEAD `b845e55a57`），**所有结论性比对已用该版本重跑**（`logs\compare-suite.txt`）。

### 步骤 4b（G5-A2：既有工程重分析中硬杀）DONE
- 工程副本 `g5\a2\g5ref`（db.1+db.2）。杀点 t=11084 ms（`MinSeconds` 当时误从进程启动计时，实为分析起点 +0.35 s）；杀后 db.1/db.2 完好，新增完整 presave `tmp*.ps` 2195456 B + 陈旧 `g5ref.lock` 233 B。
- 重开 ON：EXIT 0 / WALL 14.9 s / `EXPORT_DONE A2-reopen-on.json` 629646 B / `Save succeeded for processed file`（db.3 生成）/ 无损坏串；陈旧 lock 未阻塞；`[L0] nativeBuffers=919, nativeBufferMgr=1997`。
- `compare-db.ps1 -Golden E_ref.json -Candidate A2-reopen-on.json` → `RESULT: PASS`、`SECTIONS: 8/8`、exit 0 ⇒ **最后保存状态完整**（这才是 G5 的正面证据）。

### 步骤 5a（G5-B1：首次保存被撕裂）DONE
- 杀点：`db.1.gbf` 以 16384 B 出现即杀（完整 2195456 B），杀后仍 16384 B。杀后目录：`g5b1.gpr` 0 B、`g5b1.lock` 233 B、`lock~` 0 B、`.rep\project.prp` 164 B、`~index.dat` 63 B、`~journal.dat` 81 B、`idata\00\00000000.prp` 502 B、撕裂 `db.1.gbf` 16384 B。
- ON 重开：`ERROR ... Unexpected end of file java.io.EOFException: Unexpected end of file`，栈顶 `db.buffers.NativeBufferBackend.check(NativeBufferBackend.java:1004)`；OFF 重开（恢复快照，含陈旧 lock）：同样的 `EOFException`，栈顶 `java.io.RandomAccessFile.readUnsignedByte(RandomAccessFile.java:824)`、`db.buffers.LocalBufferFile.get(LocalBufferFile.java:1045)` ⇒ 两个后端都**大声拒绝**，无静默错误数据。
- 恢复：`-import ... -overwrite` EXIT 0 / 63.6 s / 新 `idata\00\~00000001.db\db.1.gbf` 2195456 B / 导出 629646 B → 对 `E_pre` **8/8 PASS**。

### 步骤 5b（G5-B2：re-save 期间硬杀）DONE
- B2a（presave 窗口）：`tmp*.ps` 212992 B 时杀 → 杀后 1048576 B；重开 ON EXIT 0 / 14.6 s / 半写 presave 被删除 / 读出上次保存（db.2）/ save 出 db.3 / `E_ref` **8/8 PASS**。
- B2b（rename 提交瞬间）：`db.3.gbf` 2228224 B 出现即杀，杀后无 `tmp*.ps`、陈旧 lock 残留、工程索引 mtime 未刷新；重开 ON EXIT 0 / 14.7 s / 导出 635988 B（87 函数）/ save 出 db.4；数据 7 段与干净孪生**逐字节相同**，仅 `decompiled` 段 4/87 函数参数类型不同。
- 对照链：twin1/twin2/twin3（三次干净运行）彼此 **8/8**；ctrlB（内存 vs 重开）**8/8**；ctrlE（原地重分析）**8/8**；而 **被杀进程杀之前的内存导出**就已与 twins 差那 4 个函数 ⇒ 差异与崩溃/半写保存无关。详见 EVIDENCE §6.3。

### 步骤 6（open-cycle）DONE
- ON 打开 `perf\on\perfon` + 处理 + 保存：EXIT 0 / 14.9 s / `Save succeeded for processed file` / 新增 `db.2.gbf` 2195456 B / 导出 629646 B。
- 引文：`WARN (BufferMgr) L0 native BufferMgr: LocalManagedBufferFile sources are not supported by the S1 native kernel (no change-map support) - this instance falls back to Java BufferMgr` + `INFO (BufferMgr) L0 native BufferMgr ACTIVE (Java-side planes: parameters, pre-cache, recovery, change-map sources stay in Java)` + `L0 native buffers ACTIVE dll=...\ghidra_native.dll abi=0x10000` ⇒ 程序库 BufferMgr=Java、文件面=native。
- OFF 重开同一保存结果（副本改名 `perfoff_oc`）：EXIT 0 / 15.0 s / 零 native 标记 / 导出 629646 B；`opencycle-on` vs `opencycle-off` → **8/8 PASS**。

### 步骤 7（性能 smoke）DONE
| 运行 | 墙钟 | nativeBuffers | nativeBufferMgr | `.gbf` | 工程总计 | 采样 WS 峰值 |
|---|---|---|---|---|---|---|
| ON #1 | 62.9 s | 11945 | 11447156 | 2195456 B | 2196571 B | 865.9 MB |
| ON #2 | 63.0 s | 11933 | 11441952 | 2195456 B | 2196571 B | 910.2 MB |
| OFF #1 | 33.9 s | — | — | 2195456 B | 2196571 B | 993.6 MB |
| OFF #2 | 34.4 s | — | — | 2195456 B | 2196571 B | 722.4 MB |
- ON ≈1.85× 挂钟；两模式导出 **8/8 一致**；`.gbf` 体积与格式不变。冒烟数字，非基准。

### 判定（收口）
- `G5-A: PASS（退化形态）`、`G5-A2: PASS`、`G5-B1: PASS`、`G5-B2: PASS`、`open-cycle: PASS`。
- 整体 **G5 PASS**：被杀后重开得到最后成功提交的完整保存状态（或明确的"无有效保存"+ 响亮拒绝），无静默错误数据；同一磁盘产物在 native-ON 与纯 Java 后端读出相同内容。不含崩溃时未提交修改（RecoveryFile 已在 MVP 外）与 B2b 那 4 个反编译参数类型差异。
