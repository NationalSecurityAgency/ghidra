# STEP5 · G5 验收证据（进程被杀 → 重开工程 → 最后保存状态完整）

日期：2026-11-27（Asia/Tokyo）
样本：`GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`（110592 B，`-processor "x86:LE:32:default"`）
判据：`docs/programdb/mvp-plan.md:58`（G5 重定义，逐字：**"进程被杀 → 重开工程 → 最后保存状态完整"**）、`docs/programdb/design/l0-step5-mvp-acceptance-plan.md` §2（杀点矩阵 / 判定 / 记录模板）
本次证据的构建状态：
- 仓库 HEAD `b845e55a57`（测试期间另一 agent 提交了 tools 更新；**DLL / DB.jar 未重建**）。
- 预检 `verify-native-consistency.ps1 -Module DB`：`VERDICT: CONSISTENT dll=0ebd2b5a5751a290885d967fc8bfaf407b6f0b2365b8ae1c8bdfd05e822f716b props=<same> jar=<same>`，`12 pass / 0 fail / 1 warn`（唯一 WARN 为 "dll is newer than the build resource by >5 s"，三哈希相等，guard 会 ACCEPT）。全程**没有**出现 `WARN native-db: build-id mismatch ... backend disabled`。
- 比对工具：`docs\programdb\tools\compare-db.ps1`（8 段，含 `decompiled`），本次全部比对用 sha256 `D08D2985015D09BEEC00851624C40FB74B979C82B5A6FD73D590516BC4963516` 重跑；导出脚本 `ExportStateScript.java` sha256 `5814DDC15BD40EFD43F81415ED3D97CA4253B6B9083C996E81298F5E917DE1C6`（未变）。驱动脚本运行时 `-scriptPath` 指向固定副本 `%TEMP%\l0-mvp5\tools-pinned\`，避免并发编辑漂移。
- 证据根目录：`%TEMP%\l0-mvp5\`（`g5\driver\`、`logs\`、`exports\`、`verify\`）。所有工程都在 `%TEMP%`，未接触任何真实工程。
- Java 选项：ON = `-Dghidra.db.nativeBuffers.enabled=true -Dghidra.db.nativeBufferMgr.enabled=true --enable-native-access=ALL-UNNAMED`；OFF = 仅 `--enable-native-access=ALL-UNNAMED`。经 `GHIDRA_HEADLESS_JAVA_OPTIONS` 注入。

## 1. 场景总表（test − command − expected − observed）

| # | 场景 | 命令骨架 | 预期 | 实测 | 判定 |
|---|---|---|---|---|---|
| A1 | 首次导入 + 全分析中硬杀 | `analyzeHeadless <p>\g5\a1 g5a1 -import WinHelloCPP.exe -processor x86:LE:32:default`（ON），t=51.5 s 杀 | 重开能起、无损坏串、导出完成、与参照一致 | 重开起得来、无损坏串；工程目录在杀点**为空**，重开报 `Requested project program file(s) not found`；改为污染检查：同路径重导入结果与 `E_pre` **8/8 PASS** | **PASS（退化形态）** |
| A2 | 既有工程重新分析中硬杀 | 工程副本 `g5a2\g5ref`（db.1+db.2）`-process WinHelloCPP.exe`（ON，全分析），t=11.08 s 杀（分析起点 +0.35 s） | 重开 → 导出 = 被杀前的最后保存态 | 重开 ON EXIT 0 / 14.9 s / `EXPORT_DONE`、save 成功（db.3）、无损坏串；对 `E_ref` **8/8 PASS** | **PASS** |
| B1 | 首次保存（写 `db.1.gbf`）中硬杀 | `-import ...`（ON），FSW 侦测 `db.1.gbf` 出现（16384 B）即杀 | 半写文件「大声拒绝」，工程可恢复，不出现静默错误数据 | ON 重开 → `java.io.EOFException`（`NativeBufferBackend.check`）；OFF 重开 → 同样 `EOFException`（纯 Java `RandomAccessFile`）；`-overwrite` 重导入后与 `E_pre` **8/8 PASS**，新数据目录 `~00000001.db\db.1.gbf` 2195456 B | **PASS** |
| B2a | 既有工程 presave 写入中硬杀 | 工程副本 `g5b2`（db.1+db.2）`-process ...`（ON），轮询 `tmp*.ps` 到 212992 B 即杀（杀后文件 1048576 B） | 重开 → 状态 = 上次保存（db.2），presave 残留被清理，无损坏 | 重开 ON EXIT 0 / 14.6 s / 导出 629646 B / save 成功（db.3）/ 残留 `tmp*.ps` 被重开进程删除 / 对 `E_ref` **8/8 PASS** | **PASS** |
| B2b | 既有工程 re-save 提交瞬间（rename 后）硬杀 | 工程副本 `g5b2`（db.1+db.2）`-process ...`（ON + 全分析），FSW 侦测 `db.3.gbf`（2228224 B，rename 完成）即杀 | 重开 → 保存态完整；要么等于新态，要么等于上次保存态 | 重开 ON EXIT 0 / 14.7 s / 导出 635988 B（87 函数，与重分析后的干净态函数数一致）/ save → db.4；7 个数据段与干净孪生运行**逐项相同**（`compare-db.ps1` 对每段做 count+条目逐项比较）；仅 `decompiled` 段 4/87 函数参数类型不同，且该差异在**杀之前**的内存导出里已存在（见 §6） | **PASS（数据完整；decompiled 差异与杀无关）** |
| C1 | open-cycle a：ON 打开 + 处理 + 保存 | `-process WinHelloCPP.exe -noanalysis`（ON） | 保存成功、出现新 `db.*.gbf` | EXIT 0 / 14.9 s / `REPORT: Save succeeded for processed file: /WinHelloCPP.exe` / **新增 `db.2.gbf` 2195456 B** | **PASS** |
| C2 | open-cycle b：OFF 重开该工程并导出 | 同一工程副本 `-process ... -noanalysis`（OFF） | 能开、导出、零 native 标记 | EXIT 0 / 15.0 s / `EXPORT_DONE` 629646 B / 零 `L0` 行 | **PASS** |
| C3 | open-cycle c：ON 周期导出 vs OFF 周期导出 | `compare-db.ps1 -Golden opencycle-on.json -Candidate opencycle-off.json` | 全段一致 | `RESULT: PASS`、`SECTIONS: 8/8`、exit 0 | **PASS** |
| D | 性能 smoke：ON / OFF 各一次导入+全分析 | `-import ... -processor ...`（各 2 次） | 记录即可 | ON 62.9 / 63.0 s，OFF 33.9 / 34.4 s；downcalls ON 见 §8；`.gbf` 与工程体积两模式相同 | 记录 |

`compare-db.ps1` 完整结果（全部用上面那个 sha 的当前版本重跑，原始输出 `%TEMP%\l0-mvp5\logs\compare-suite.txt`，逐对 JSON 在 `exports\*.cmp.json`）：

```
A1-reimport-vs-E_pre             exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=86 KNOWN-ND=0 FAIL=0
B1-recovery-vs-E_pre             exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=86 KNOWN-ND=0 FAIL=0
A2-reopen-vs-E_ref               exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=86 KNOWN-ND=0 FAIL=0
B2a-reopen-vs-E_ref              exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=86 KNOWN-ND=0 FAIL=0
open-cycle-ON-vs-OFF             exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=86 KNOWN-ND=0 FAIL=0
perf-on-vs-perf-off              exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=86 KNOWN-ND=0 FAIL=0
B2b-reopen-vs-twin1              exit=1 RESULT: FAIL SECTIONS: 7/8  decompiled FAIL 48 diff line(s) exact=83/87 FAIL=4
ctrlA-twin1reopen-vs-killed      exit=1 RESULT: FAIL SECTIONS: 7/8  decompiled FAIL 48 diff line(s) exact=83/87 FAIL=4
ctrlB-twin1mem-vs-twin1reopen    exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=87 KNOWN-ND=0 FAIL=0
ctrlC-twin1-vs-twin2             exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=87 KNOWN-ND=0 FAIL=0
ctrlD-twin2-vs-killed            exit=1 RESULT: FAIL SECTIONS: 7/8  decompiled FAIL 48 diff line(s) exact=83/87 FAIL=4
ctrlE-healed-vs-twin2            exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=87 KNOWN-ND=0 FAIL=0
B2b-killed-inmemory-vs-twin1     exit=1 RESULT: FAIL SECTIONS: 7/8  decompiled FAIL 48 diff line(s) exact=83/87 FAIL=4
B2b-killed-inmemory-vs-twin2     exit=1 RESULT: FAIL SECTIONS: 7/8  decompiled FAIL 48 diff line(s) exact=83/87 FAIL=4
B2b-reopen-OFF-vs-twin1          exit=1 RESULT: FAIL SECTIONS: 7/8  decompiled FAIL 48 diff line(s) exact=83/87 FAIL=4
B2b-reopen-ON-vs-OFF             exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=87 KNOWN-ND=0 FAIL=0
twin3-vs-twin1                   exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=87 KNOWN-ND=0 FAIL=0
twin3-vs-twin2                   exit=0 RESULT: PASS SECTIONS: 8/8  decompiled PASS exact=87 KNOWN-ND=0 FAIL=0
twin3-vs-killed-inmemory         exit=1 RESULT: FAIL SECTIONS: 7/8  decompiled FAIL 48 diff line(s) exact=83/87 FAIL=4
```

（`ctrlA`/`ctrlD`/`twin3` 是同一结论的三重独立复现；`ctrlB`/`ctrlC`/`ctrlE` 证明保存本身无损、干净运行之间确定、重分析可收敛。详见 §6。）

## 2. 轮询 / 触发条件（实际做了什么）

任务书假设「轮询 `.rep` 直到 `db.*.gbf` 存在并在增长」。实测该假设在**导入周期不成立**，因此每个杀点用的是"日志标记 + 文件系统事件"的组合。逐条如实记录：

| 场景 | 侦测对象 | 实现 | 实测命中 |
|---|---|---|---|
| A1 | 日志 `ANALYZING all memory and code`，再等 3 s 且 java WS ≥ 300 MB | `kill-test.ps1 -Trigger analysis`（读 `-log` 文件） | `analysis_marker_plus_3s_java_WS_730.3MB`，t=51511 ms |
| A1 副作用观察 | 递归轮询 `.rep` 里 `db.*.gbf` / `tmp*.ps` / `*.lock` / `~index.dat`（150 ms，`monitor.ps1`） | `Get-RealDataDir()` 递归 | 0–51 s **一个都没有**；杀点工程目录递归列表为**空**（连 `.gpr`/`.rep` 都还没创建）。干净参照里也是 t=71017 ms（= 运行结束）才出现 `db.1.gbf=2195456`，直接是完整大小 |
| A2 | 日志 `REPORT: Processing project file`，再等 8 s | 同上 | 标记在 +11 s；`MinSeconds` 当时从进程启动计时（现已修为从标记计时），故实际只等了 0.35 s ⇒ A2 是"分析起点杀" |
| B1 | `FileSystemWatcher`（含子目录）侦测 `db*.gbf` 的 `Created`，事件里立即 `Process.Kill()` | `kill-test.ps1 -Trigger save`，C# 类 `GbfWatcher` + 20 ms 兜底轮询 | `db.1.gbf` 出现时 **16384 B**（完整应为 2195456 B），杀后仍 16384 B ⇒ 撕裂点确定 |
| B2a | 20 ms 轮询 `tmp*.ps`（presave 写入文件），长度 ≥ 65536 或存在时间 ≥ 3 s 即杀 | `-Trigger presave` | `presave_ps_len_212992_age_0s`，杀后文件长到 1048576 B |
| B2b | 同上 FSW，但补了 `Renamed` 事件（既有工程的 re-save 是 `tmp*.ps` → `db.N.gbf` 同目录 rename，只发 `Renamed`，不发 `Created`） | `-Trigger save` | `db.3.gbf` 2228224 B 出现瞬间杀（`KillUtc` 与文件 mtime 相差 0.2 s） |
| C1/C2 | 无需触发（正常跑完） | `reopen-export.ps1` | — |

**杀法**：`[System.Diagnostics.Process]::GetProcessById(<java pid>).Kill()`（= TerminateProcess，不触发 shutdown hook），随后对 `cmd.exe` 包装进程与残留 java 补刀，直到 `PostKillJavaRemaining` 为空。包装进程退出码在杀点运行里记录为 `-1`（见 §9），干净运行为 `0`。

## 3. G5-A1：导入 + 全分析中被硬杀

杀点：t=51511 ms，`analysis_marker_plus_3s_java_WS_730.3MB`；杀前快照 `logs\kill-g5a1-kill-analysis.prekill.txt` 显示 `.rep` 列表空、工程目录列表空、`pid=21864 WS=732.1MB PeakWS=742.2MB`。杀前 native 行已全部出现（`L0 native buffer manager ACTIVE` 00:59:52、`L0 native BufferMgr ACTIVE (...)` 00:59:58、`L0 native buffers ACTIVE` 01:00:39、fallback WARN 01:00:39）。

重开（ON）：`analyzeHeadless <p>\g5\a1 g5a1 -process WinHelloCPP.exe -noanalysis -scriptPath <pinned> -postScript ExportStateScript.java -jsonOut A1-reopen.json`

- 断言 (a) 进程起得来 → **通过**
  ```
  2026-11-27 01:01:13 INFO  (AnalyzeHeadless) Headless startup complete (4480 ms)
  2026-11-27 01:01:14 INFO  (HeadlessProject) Opening project: C:\Users\qiang\AppData\Local\Temp\l0-mvp5\g5\a1\g5a1
  ```
- 断言 (b) 日志无 `Corrupt` / `AssertException` / `os error` → **通过**（全日志 0 命中；只有业务性提示）
  ```
  2026-11-27 01:01:14 ERROR (HeadlessAnalyzer) Abort due to error: Requested project program file(s) not found: WinHelloCPP.exe   (AnalyzeHeadless.java:216)
  ```
- 断言 (c) 导出完成 `EXPORT_DONE` → **不适用（构造上不可能）**：杀点在分析中途，而导入周期的磁盘写入发生在**分析结束后的保存**阶段（§2 表第 2 行），所以被杀时磁盘上没有任何工程；重开时 headless 才创建了空工程骨架（`g5a1.gpr` 0 B、`.rep\project.prp` 164 B、`idata\~index.dat` 63 B 等）。没有可导出的程序。
- 断言 (d) 与干净参照比对 → 改为**污染检查**：同路径重新导入（`-KeepExisting -overwrite`，ON）EXIT 0、WALL 80.9 s、`db.1.gbf` 2195456 B、`EXPORT_DONE A1-reimport.json` 629646 B，`[L0] nativeBufferMgr downcalls=11489867` / `[L0] nativeBuffers downcalls=11933`；`compare-db.ps1 -Golden E_pre.json -Candidate A1-reimport.json` → `RESULT: PASS`、`SECTIONS: 8/8`、`FIRST_DIFFS: none`、exit 0 ⇒ 被杀没有留下任何阻挡重新导入的残留，重导入结果与未被打断的运行逐项一致。

## 4. G5-A2：既有工程重新分析中被硬杀（"最后保存状态"的真正考点）

工程：`g5\a2\g5ref`（`g5ref.gpr` + `g5ref.rep`，内含 `db.1.gbf` 2195456 B、`db.2.gbf` 2195456 B）。杀点 t=11084 ms（分析起点 +0.35 s，见 §2）。杀后磁盘：`db.1`/`db.2` 完好，新增完整 presave 文件 `tmp12623644817265029364.ps` 2195456 B，以及陈旧 `g5ref.lock` 233 B / `g5ref.lock~` 0 B。

重开（ON）`-process WinHelloCPP.exe -noanalysis ... -jsonOut A2-reopen-on.json`：
- (a) 起得来 → **通过**：`EXIT 0`、WALL 14.9 s；
  ```
  2026-11-27 01:15:26 INFO  (HeadlessAnalyzer) Opening existing project: ...\g5\a2\g5ref
  2026-11-27 01:15:29 INFO  (HeadlessAnalyzer) REPORT: Processing project file: /WinHelloCPP.exe
  ```
- (b) 无损坏串 → **通过**（0 命中）；陈旧 lock **没有**阻塞打开，日志里没有任何 lock/journal 相关告警。
- (c) `EXPORT_DONE ...\A2-reopen-on.json` 629646 B → **通过**；随后 headless 保存成功：
  ```
  2026-11-27 01:15:34 INFO  (HeadlessAnalyzer) REPORT: Save succeeded for processed file: /WinHelloCPP.exe
  ```
  新数据目录为 `db.2.gbf` + `db.3.gbf`（各 2195456 B），presave 的 `tmp*.ps` 已被清理。
- (d) `compare-db.ps1 -Golden E_ref.json -Candidate A2-reopen-on.json` → `RESULT: PASS`、`SECTIONS: 8/8`、exit 0 ⇒ 被杀后重开读到的是**被杀前的最后一次保存状态**，与未被杀的干净参照逐项相同。native 证据：`L0 native buffers ACTIVE` 01:15:24、fallback WARN 01:15:26、`L0 native BufferMgr ACTIVE (...)` 01:15:29；`[L0] nativeBuffers downcalls=919`、`[L0] nativeBufferMgr downcalls=1997`。

## 5. G5-B1：首次保存（写 `db.1.gbf`）中被硬杀 —— 撕裂文件

杀点：`db.1.gbf` 以 **16384 B** 出现在 FSW 事件里，就地杀；杀后仍 16384 B（完整 2195456 B 的 4 个 block）。杀后工程状态（枚举，非快照猜测）：

```
g5b1.gpr                                  0 B
g5b1.lock                               233 B      g5b1.lock~   0 B
.rep\project.prp                        164 B
.rep\idata\~index.dat                    63 B
.rep\idata\~journal.dat                  81 B
.rep\idata\00\00000000.prp              502 B
.rep\idata\00\~00000000.db\db.1.gbf   16384 B   <-- 撕裂
.rep\user\~index.dat                     63 B
.rep\versioned\~index.dat                63 B
```

### 5.1 重开（natives ON）

WALL 6.7 s，native 行齐全（`L0 native buffers ACTIVE` 01:07:09、fallback WARN 01:07:09），程序**打不开**，逐字报错：

```
2026-11-27 01:07:09 ERROR (HeadlessAnalyzer) /WinHelloCPP.exe Error during analysis: Unexpected end of file java.io.EOFException: Unexpected end of file
	at db.buffers.NativeBufferBackend.check(NativeBufferBackend.java:1004)
	at db.buffers.NativeBufferBackend.get(NativeBufferBackend.java:543)
	at db.buffers.LocalBufferFile.getNative(LocalBufferFile.java:407)
	at db.buffers.LocalBufferFile.get(LocalBufferFile.java:1039)
	at db.buffers.LocalManagedBufferFile.get(LocalManagedBufferFile.java:311)
	at db.buffers.JavaBufferMgr.getBufferNode(JavaBufferMgr.java:832)
	at db.buffers.JavaBufferMgr.getBuffer(JavaBufferMgr.java:986)
	at db.buffers.BufferMgr.getBuffer(BufferMgr.java:664)
	at db.DBParms.refresh(DBParms.java:182)
	at db.DBParms.<init>(DBParms.java:85)
	at db.DBHandle.<init>(DBHandle.java:135)
	at ghidra.program.database.ProgramContentHandler.getDomainObject(ProgramContentHandler.java:185)
	at ghidra.framework.data.GhidraFileData.getDomainObject(GhidraFileData.java:674)
	at ghidra.app.util.headless.HeadlessAnalyzer.processFileNoImport(HeadlessAnalyzer.java:1199)
```

- 断言 (a) 进程起得来 → **通过**。
- 断言 (b) 无 `Corrupt`/`AssertException`/`os error` → **通过**（0 命中）。这里没有 `Corrupt file` 文案——文件长度恰好是 blockSize 的整数倍（16384 = 4×4096），所以绕过 `LocalBufferFile.readHeader` 的取模检查，改为在首次读块时由 native 侧的 `check()` 抛 `EOFException`。**这是"大声拒绝"，不是静默错误数据。**
- 断言 (c) 导出 → **失败（预期）**：程序打不开就没有导出，`export MISSING`。downcalls `nativeBuffers=32` / `nativeBufferMgr=1`（失败路径只碰了几个块）。
- 断言 (d) → 见 5.3 恢复测试。

### 5.2 同一撕裂工程用 natives OFF 重开（证明它是普通 Java 工程）

恢复杀后快照（含陈旧 lock / lock~）后 OFF 重开，WALL 6.2 s，**零** `L0` 标记，同样拒绝打开：

```
2026-11-27 01:07:30 ERROR (HeadlessAnalyzer) /WinHelloCPP.exe Error during analysis: null java.io.EOFException
	at java.base/java.io.RandomAccessFile.readUnsignedByte(RandomAccessFile.java:824)
	at java.base/java.io.RandomAccessFile.readByte(RandomAccessFile.java:805)
	at db.buffers.LocalBufferFile.get(LocalBufferFile.java:1045)
	at db.buffers.LocalManagedBufferFile.get(LocalManagedBufferFile.java:311)
	at db.buffers.JavaBufferMgr.getBufferNode(JavaBufferMgr.java:832)
	at db.DBParms.refresh(DBParms.java:182)
	...
```

⇒ 同一个撕裂文件在**纯 Java 路径**上也被同样拒绝（`RandomAccessFile` 读到 EOF），native 后端只是把同一事实报成 `NativeBufferBackend.check`。磁盘产物是普通 Java 兼容工程，不是 native 私有格式。

### 5.3 恢复（覆盖式重导入）

对撕裂工程执行 `-import ... -overwrite`（ON）：EXIT 0、WALL 63.6 s、`IMPORTING: Loaded 0 additional files`、`REPORT: Save succeeded for: /WinHelloCPP.exe (g5b1:/WinHelloCPP.exe)`、`REPORT: Import succeeded`、`EXPORT_DONE B1-recovery.json` 629646 B；数据目录变成 `idata\00\~00000001.db\db.1.gbf` = 2195456 B（撕裂的 `~00000000.db` 与陈旧 lock 都被清掉），`[L0] nativeBufferMgr downcalls=11435875` / `[L0] nativeBuffers downcalls=11933`。`compare-db.ps1 -Golden E_pre.json -Candidate B1-recovery.json` → `RESULT: PASS`、`SECTIONS: 8/8`、exit 0。

⇒ 撕裂的首次保存**不会**静默给出错误数据，也不会永久毁掉工程：项目拒绝打开、给出可读原因、覆盖式重导入即恢复，且恢复结果与干净参照逐项一致。

## 6. G5-B2：既有工程 re-save 期间硬杀

既有工程的保存路径与首次导入不同：`LocalManagedBufferFile` 打开时带版本更新，后台 `PreSaveTask` 持续写 `tmp*.ps`，`saveCompleted(commit=true)` 做 `tmp*.ps` → `db.(version+1).gbf` 的**同目录 rename**（近原子）。因此这里有两个杀点。

### 6.1 B2a：presave 写入窗口内杀

杀点 `presave_ps_len_212992_age_0s`（t=9531 ms），杀后 `tmp18295863157920437117.ps` = 1048576 B。杀前/杀后快照（`logs\kill-b2a-kill-presave.prekill.txt`）：

```
idata\00\~00000000.db\db.1.gbf = 2195456 B
idata\00\~00000000.db\db.2.gbf = 2195456 B
idata\00\~00000000.db\tmp18295863157920437117.ps = 1048576 B   <-- 半写的 presave
g5b2.lock = 233 B      g5b2.lock~ = 0 B
```

重开（ON）：
- (a) 起得来 → **通过**：EXIT 0、WALL 14.6 s。
- (b) 无损坏串 → **通过**；native 行 `L0 native buffers ACTIVE` 01:12:15、fallback WARN 01:12:15、`L0 native BufferMgr ACTIVE (...)` 01:12:18。
- (c) 导出完成 → **通过**：`EXPORT_DONE B2a-reopen-on.json` 629646 B；随后 `REPORT: Save succeeded for processed file: /WinHelloCPP.exe`（01:12:23），新 `db.3.gbf`，半写的 `tmp*.ps` 被重开进程删除，`db.1` 被剪掉（保留两代：db.2+db.3）。`[L0] nativeBufferMgr downcalls=1997` / `[L0] nativeBuffers downcalls=919`。
- (d) `compare-db.ps1 -Golden E_ref.json -Candidate B2a-reopen-on.json` → `RESULT: PASS`、`SECTIONS: 8/8`、exit 0 ⇒ 半写的 presave 被丢弃，重开读到的是上次完整保存（db.2）。

### 6.2 B2b：rename 提交瞬间杀

杀点 `db_gbf_created_len_2228224`（`db.3.gbf` 出现，`KillUtc` 16:15:00.0678Z，db.3 mtime 16:14:59.8416Z，t=24623 ms）。被杀进程的日志尾部（证明杀在保存阶段、分析与脚本都已完成）：

```
2026-11-27 01:14:59 INFO  (HeadlessAnalyzer) REPORT: Analysis succeeded
2026-11-27 01:14:59 INFO  (GhidraScript) ExportStateScript.java> EXPORT decompiled 87
2026-11-27 01:14:59 INFO  (GhidraScript) ExportStateScript.java> EXPORT_DONE ...\B2b-killed.json
2026-11-27 01:14:59 INFO  (HeadlessAnalyzer) ANALYZING changes made by post scripts
2026-11-27 01:14:59 INFO  (HeadlessAnalyzer) REPORT: Post-analysis succeeded
```

杀后磁盘：`db.1` 2195456 + `db.2` 2195456 + **`db.3` 2228224**，无 `tmp*.ps`，陈旧 `g5b2.lock` 233 B / `lock~` 0 B；工程索引 mtime 仍停在 00:56:49（rename 已提交，索引未刷新）。快照保留在 `%TEMP%\l0-mvp5\g5\b2b-snapshot\`。

重开（ON）：
- (a) **通过**：EXIT 0、WALL 14.7 s（native 行 01:15:46/48/51）。
- (b) **通过**：无 `Corrupt`/`AssertException`/`os error`；陈旧 lock 未阻塞。
- (c) **通过**：`EXPORT_DONE B2b-reopen-on.json` 635988 B（87 functions / 954 symbols / 3079 instructions / 1256 references），随后 `REPORT: Save succeeded for processed file: /WinHelloCPP.exe`（01:15:56）→ db.4。`[L0] nativeBufferMgr downcalls=1997` / `[L0] nativeBuffers downcalls=927`。
- (d) 同源 OFF 重开（`b2b-off\g5b6`，零 native 标记）导出 635988 B，`B2b-reopen-ON-vs-OFF` → `RESULT: PASS`、8/8 ⇒ 两种后端读到的是同一份内容。
- (d') 与干净参照比对：**7/8**，唯 `decompiled` 段 4/87 函数不同：

  ```
  golden   = undefined4 __cdecl FUN_00401801(int *param_1,int param_2,undefined4 param_3,undefined4 param_4)
  candidate= undefined4 __cdecl
             FUN_00401801(int *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)
  ```

  即仅 `param_2` 的参数类型（`int` vs `undefined4`）与随之换行不同；其余 7 段（program/functions/symbols/instructions/references/dataTypes/definedData）**条目逐项相同**（counts and entries match），83/87 个函数反编译文本相同。

### 6.3 B2b 的四条对照实验（把"是不是杀出来的差异"钉死）

| 对照 | 做法 | 结果 | 结论 |
|---|---|---|---|
| twin1 / twin2 | 同一工程副本、同一命令、ON + 全分析，**不杀** | 25.0 s / 25.5 s，各自 `db.3.gbf` = 2228224 B（与被杀那次同尺寸） | 干净基线存在，且两次干净运行 db.3 尺寸相同 |
| twin3 | 同一配方第三次干净运行（带 monitor 负载） | 25 s 级，`twin3-vs-twin1` / `twin3-vs-twin2` 均 **8/8 PASS** | 干净运行之间**确定一致**（不是随机抖动） |
| ctrlB | twin1 内存导出 vs twin1 重开后的导出 | **8/8 PASS** | 保存→重载本身无损 |
| ctrlC | twin1 vs twin2 | **8/8 PASS**（decompiled 87/87） | 干净运行可复现 |
| ctrlA / ctrlD / twin3 | twin1 重开、twin2、twin3 分别 vs 被杀工程的导出 | 三次都是 **7/8，同 4 个函数** | 差异稳定归属于**被杀那一次运行** |
| **B2b-killed.json（杀之前的内存导出） vs twin1 / twin2 / twin3** | 被杀进程自己在 t=01:14:59（杀发生在 01:15:00）导出的 JSON | **7/8，同样 4 个函数，逐字相同的 48 行 diff** | **差异在杀之前就已存在** ⇒ 既不是杀、也不是撕裂保存造成的 |
| ctrlE | 把被杀工程原地重新分析一遍（`b2b-heal`）对比 twin2 | **8/8 PASS** | 差异不持久，正常重分析即收敛到干净态 |

诚实结论：4 个函数的参数类型差异**存在于被杀运行被杀之前的内存导出里**，所以它不是崩溃/半写保存造成的；同时三次干净运行彼此完全一致，所以它也不是简单的逐次随机抖动。根因（疑与分析阶段某一环节的时序/超时有关）**没有继续追**，见 §9。就 G5 判据而言：**7 个数据段完整无损**，重开可读、可保存、可再分析，ON/OFF 两种后端读到的内容一致。

## 7. open-from-project 周期

工程：`g5\perf\on\perfon` —— 由 native-ON 干净导入生成（`db.1.gbf` 2195456 B）。

### 7.1 (a) ON 打开 + 处理 + headless 保存

`analyzeHeadless ... -process WinHelloCPP.exe -noanalysis -scriptPath <pinned> -postScript ExportStateScript.java -jsonOut opencycle-on.json`

```
2026-11-27 01:23:15 INFO  (NativeBufferMgrBackend) L0 native buffer manager ACTIVE dll=D:\prog\github\ghidra\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000
2026-11-27 01:23:16 INFO  (HeadlessAnalyzer) Opening existing project: C:\Users\qiang\AppData\Local\Temp\l0-mvp5\g5\perf\on\perfon
2026-11-27 01:23:17 INFO  (NativeBufferBackend) L0 native buffers ACTIVE dll=D:\prog\github\ghidra\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000
2026-11-27 01:23:17 WARN  (BufferMgr) L0 native BufferMgr: LocalManagedBufferFile sources are not supported by the S1 native kernel (no change-map support) - this instance falls back to Java BufferMgr
2026-11-27 01:23:20 INFO  (BufferMgr) L0 native BufferMgr ACTIVE (Java-side planes: parameters, pre-cache, recovery, change-map sources stay in Java)
2026-11-27 01:23:20 INFO  (HeadlessAnalyzer) REPORT: Processing project file: /WinHelloCPP.exe
2026-11-27 01:23:25 INFO  (HeadlessAnalyzer) REPORT: Save succeeded for processed file: /WinHelloCPP.exe
```

- 保存结果：**成功**，数据目录由 `db.1.gbf` 变为 `db.1.gbf` + **`db.2.gbf` 2195456 B**；导出 629646 B；`[L0] nativeBufferMgr downcalls=1997`、`[L0] nativeBuffers downcalls=919`。
- 证明 Java BufferMgr 回退的逐字两行（引文同上）：`L0 native BufferMgr: LocalManagedBufferFile sources are not supported by the S1 native kernel (no change-map support) - this instance falls back to Java BufferMgr`（唯一一条 WARN）与 `L0 native BufferMgr ACTIVE (Java-side planes: parameters, pre-cache, recovery, change-map sources stay in Java)`。同时 `L0 native buffers ACTIVE` 证明文件面仍是 native ⇒ **打开自工程的程序库：BufferMgr 走 Java、文件面走 native**（与 `docs/programdb/L0-NATIVE-SCOPE-FINDING.md` §4 的探针结论一致）。

### 7.2 (b) 同一工程 natives OFF 重开并导出

工程副本 `g5\perf\on-off`（改名 `perfoff_oc`），`-process ... -noanalysis`（OFF）：EXIT 0、WALL 15.0 s、导出 `opencycle-off.json` 629646 B、**零** `L0` 标记、`REPORT: Save succeeded for processed file: /WinHelloCPP.exe`（→ db.3）。

### 7.3 (c) ON 周期导出 vs OFF 周期导出

`compare-db.ps1 -Golden opencycle-on.json -Candidate opencycle-off.json` → `RESULT: PASS`、`SECTIONS: 8/8`、`FIRST_DIFFS: none`、exit 0（86 functions / exact=86 / KNOWN-ND=0 / FAIL=0）⇒ native-ON 保存出来的工程，Java-only 环境能完整读取，内容与 ON 环境读到的逐项一致。

## 8. native 生效性与纯度核查

`grep` 全部 26 份主日志（`logs\*.log`）：

- **natives ON 的每个运行**（含被杀运行）：`sources are not supported` 恰好 **1** 条，`L0 native buffers ACTIVE` + `L0 native buffer manager ACTIVE` 共 **2** 条（例外：`a1-reopen-on` 是 WARN=0 / ACTIVE=1，因为它在 BufferMgr 构造前就中止了）。
- **natives OFF 的每个运行**（`b1-reopen-off`、`b2b-reopen-off`、`opencycle-off`、`perf-off`、`perf-off2`）：WARN=0、ACTIVE=0、且 stdout/stderr 里没有任何 `[L0] ... downcalls=` 行 ⇒ OFF 基线纯净。
- `Corrupt` / `AssertException` / `os error` / `BufferFileException` / `unexpected version` 在所有日志中 **0** 命中（B1 的撕裂文件拒绝是 `java.io.EOFException`，不含这些串）。
- 全程 0 次出现 `WARN native-db: build-id mismatch ... backend disabled`。

关键 downcall 计数（stdout/stderr 的 shutdown hook 输出，`logs\*.out.log`）：

| 运行 | nativeBuffers | nativeBufferMgr |
|---|---|---|
| `perf-on`（导入+全分析） | 11945 | 11447156 |
| `perf-on2` | 11933 | 11441952 |
| `a1-reimport-on`（杀后重导入） | 11933 | 11489867 |
| `b1-recovery-reimport` | 11933 | 11435875 |
| `b2b-ref-analysis`（打开后全重分析） | 12767 | 1997 |
| `opencycle-on` / `a2-reopen-on` / `b2a-reopen-on` / `b2b-reopen-on`（打开+处理） | 919 / 919 / 919 / 927 | 1997 / 1997 / 1997 / 1997 |
| `b1-reopen-on`（撕裂文件拒绝） | 32 | 1 |
| 所有 OFF 运行 | —（无） | —（无） |

## 9. 性能 smoke（一次运行 = 冒烟数字，不是 benchmark）

同一配方：`-import WinHelloCPP.exe -processor x86:LE:32:default -postScript ExportStateScript.java`，各跑 2 次，java WS 150 ms 采样。

| 运行 | 墙钟 | `[L0] nativeBuffers downcalls` | `[L0] nativeBufferMgr downcalls` | 工程 `.gbf` 总计 | 工程目录总计 | 采样 java WS 峰值 |
|---|---|---|---|---|---|---|
| ON #1 | 62.9 s | 11945 | 11447156 | 2195456 B（2.09 MB） | 2196571 B | 865.9 MB |
| ON #2 | 63.0 s | 11933 | 11441952 | 2195456 B | 2196571 B | 910.2 MB |
| OFF #1 | 33.9 s | 无 | 无 | 2195456 B | 2196571 B | 993.6 MB |
| OFF #2 | 34.4 s | 无 | 无 | 2195456 B | 2196571 B | 722.4 MB |

- 四个运行的导出比对：`perf-on-vs-perf-off` → 8/8 PASS（内容等价）。
- **ON 约 1.85× 挂钟**（62.9/63.0 s vs 33.9/34.4 s），小样本、单机、JDK 25 + 全分段器分析；`nativeBufferMgr` 每次运行千万级 downcall 与 Java BufferMgr 的调用次数同量级，说明热路径确实走到了 native（`NativeBufferMgrBackend` 侧一次 Java→native 调用对应一个 handle 操作）。**这是冒烟数字，不能当基准或性能结论。**
- `.gbf` 体积与工程总体积两模式完全一致（2195456 / 2196571 B），native 不改变磁盘格式。
- 首次导入的 `db.1.gbf` 只在运行结束（保存阶段）出现，与 §2 的发现一致。

## 10. 范围事实（引用既有结论，不在本文件重测）

- **导入周期**：program DB 与 3 个库程序的 DB 都是 **native**（`sourceClass=null` 的瞬态实例），`sources are not supported` 这唯一一条 WARN 属于 **packed `.gdt` 数据类型归档**（`windows_vs12_32` → `packed-db-cache\pdb6C3D73C4`，`LocalManagedBufferFile`，0 handle 调用）。见 `docs/programdb/L0-NATIVE-SCOPE-FINDING.md` §3（10 个 BufferMgr 实例 = 9 native + 1 Java；主 program DB 704,669 次 handle 调用；3 个库程序 1,038,018 / 1,853,611 / 1,973,037 ≈ 87%；总计 11,140,827）与 DA32。
- **open-from-project 周期**：program DB 本身是 Java（`db.buffers.LocalManagedBufferFile`，`idata\00\~00000000.db\db.N.gbf`），文件面仍是 native；同一周期 `NativeBufferBackend downcalls=874` 与 Java BufferMgr 共存。见同文件 §4 的 `[SCOPEPROBE]` 行。
- 本文件 §7.1 的日志正是上述 §4 结构在 headless 场景下的逐字复现。

## 11. 判定

- **G5-A：PASS（退化形态）** —— 首次导入的分析阶段磁盘上没有任何工程数据可保护（§2/§3），所以"重开得到最后保存状态"退化成"重开/重导入不受污染"：杀后同路径重导入 EXIT 0，与未被打断参照 `E_pre` **8/8 逐项一致**。断言 (c) 在该杀点构造上不适用，已如实记录，不算失败。
- **G5-A2：PASS** —— 真正的 G5 考点：既有工程在重新分析中被硬杀（含完整 presave 残留 + 陈旧 lock），重开 ON 后起得来、无损坏串、导出完成、保存成功，导出与被杀前最后一次保存状态（`E_ref`）**8/8 逐项一致**。陈旧 lock 未阻塞。
- **G5-B1：PASS** —— 首次保存被撕裂成 16384 B（完整 2195456 B）后，工程**大声拒绝打开**：ON 报 `NativeBufferBackend.check` 的 `EOFException`，OFF（纯 Java）报同一事实的 `RandomAccessFile` `EOFException`；不产生静默错误数据；`-overwrite` 重导入即恢复，恢复结果与干净参照 **8/8 一致**。代价是：该项目在被覆盖前不可用（首次保存没有 presave 版本可回退），这是已知设计边界，不违反 G5 定义（G5 只要求"最后保存状态"完整；此处最后一次保存本身就没完成，工程正确表现为"无有效保存"）。
- **G5-B2：PASS** —— presave 窗口杀（B2a）：半写 `tmp*.ps` 被丢弃，重开读到上次完整保存（db.2），与 `E_ref` **8/8**。rename 提交瞬间杀（B2b）：新代 `db.3.gbf` 完整落盘，重开读到完整新状态，7 个数据段与干净孪生运行**逐项相同**（`compare-db.ps1` 对每段做 count+条目逐项比较），ON/OFF 两后端一致；唯一差异是 4/87 个函数的反编译参数类型，且该差异**在杀之前的内存导出里就已存在**（§6.3），不属于崩溃/半写保存的损害，正常重分析即收敛。⇒ 半写的 `.gbf` **没有**腐坏工程。
- **open-from-project 周期：PASS** —— ON 打开+处理+保存成功并生成新的 `db.*.gbf`；OFF 重开该保存结果能读、能导出、能再保存；两周期导出 **8/8 一致**；Java BufferMgr 回退与 native 文件面共存的证据逐字引用在 §7.1。
- **G5 整体（MVP 口径）：PASS**。含义精确表述为：**"进程被硬杀后，重开工程得到的是最后成功提交的完整保存状态（或明确的'无有效保存'并伴随响亮的拒绝打开），不存在静默的错误数据；同一份磁盘产物在 native-ON 与纯 Java 两种后端上读出相同内容。"** 不包含：崩溃时未提交的修改（RecoveryFile 恢复已明确出 MVP 范围）、以及 B2b 那 4 个反编译参数类型差异（既非崩溃所致，也不影响数据段）。

## 12. 发现但**没有追**的异常

1. **headless 在程序打不开时仍返回 0**：`b1-reopen-on` / `b1-reopen-off` 的日志有 `ERROR ... EOFException`，但两份 `*.exit.txt` 都是 `0`（被杀运行是 `-1`，干净运行是 `0`）。自动化若要靠退出码判定必须改为扫描日志。（驱动里的 `Get-HeadlessExit` 在脚本内返回 `$null`，未查原因；证据采集改为直接读 `*.exit.txt`。）
2. **`Win32_Process.PeakWorkingSetSize` 不可信**：monitor 采到的 `PeakWorkingSetMB` 打印成 0.8/0.9 MB（明显错误），故峰值一律取 `WorkingSetMB` 的采样最大值。
3. **B2b 的 4 函数反编译差异根因未定位**（§6.3/§9 已给出它不属于崩溃损害的证据链：杀前内存导出里就有、三次干净运行彼此一致、重分析收敛）。怀疑与某分析器时序/超时相关，未深挖。
4. **`a1-reopen-on` 的副作用**：重开一个不存在的程序会把空工程骨架写到磁盘（`.gpr` + `.rep\project.prp` + 索引文件），之后再导入会复用该骨架——不影响结论，但重开失败不是完全只读的操作。
5. **A1/A2 早期的 prekill 快照为空是驱动 bug**：`kill-test.ps1` 曾把 `.rep` 路径拼成 `<parent>\<name>\<name>.rep`（Ghidra 实际布局是 `<parent>\<name>.rep`），导致快照列表为空。已修复；B1/B2a/B2b 的快照是修复后采集的，A1/A2 的数据目录改由事后枚举补证（`PostkillListing` 仍为空，属同一 bug 的残留产物，已在 §3/§4 用枚举结果替代）。
6. **比对工具在会话期间被并发修改**：`compare-db.ps1` 的 sha256 从 `E34F9298...` → `BA790F8F...` → 当前提交版 `D08D2985...`（多了 `decompiled` 段）。所有结论性比对已用当前提交版本**重跑**，输出见 §1 代码块。本地固定副本 `%TEMP%\l0-mvp5\tools-pinned\` 保留的是 `E34F9298...`，仅作为导出脚本 `-scriptPath` 用。
7. **杀进程范围**：机器上同时有别的 agent 的 11 个 `java.exe`，杀进程只按 pid/命令行里的工程名匹配，未做任何全局 kill。

## 13. 复现材料

- 驱动：`%TEMP%\l0-mvp5\g5\driver\`（`lib.ps1`、`monitor.ps1`、`run-import.ps1`、`reopen-export.ps1`、`kill-test.ps1`、`perf-run.ps1`）。
- 日志：`%TEMP%\l0-mvp5\logs\`（每运行 `*.log`、`*.script.log`、`*.out.log`、`*.err.log`、`*.exit.txt`、`*.cmd` 包装脚本、kill 的 `*.prekill.txt` / `*.postkill.txt` / `*.json`）。
- 导出：`%TEMP%\l0-mvp5\exports\`（`E_pre.json`、`E_ref.json`、`A1-reimport.json`、`A2-reopen-on.json`、`B1-recovery.json`、`B2a-reopen-on.json`、`B2b-ref.json`、`B2b-ref2.json`、`B2b-twin3.json`、`B2b-killed.json`、`B2b-reopen-on.json`、`B2b-reopen-off.json`、`B2b-heal.json`、`opencycle-on.json`、`opencycle-off.json`、`perf-on*.json`、`perf-off*.json`、各自 `*.cmp.json`）。
- 工程快照：`%TEMP%\l0-mvp5\g5\b1-snapshot\`（撕裂的首次保存）、`%TEMP%\l0-mvp5\g5\b2b-snapshot\`（rename 后被杀）；`b2b-off\`（OFF 重开）、`b2b-heal\`（重分析收敛对照）。
- 决定性命令（全部在本文件内引用）：
  - `analyzeHeadless.bat <parent> <name> -import <sample> -processor "x86:LE:32:default" -scriptPath <pinned> -postScript ExportStateScript.java -jsonOut <out>`
  - `analyzeHeadless.bat <parent> <name> -process WinHelloCPP.exe [-noanalysis] -scriptPath <pinned> -postScript ExportStateScript.java -jsonOut <out>`
  - `powershell -File docs\programdb\tools\compare-db.ps1 -Golden <ref> -Candidate <cand> -OutJson <cmp.json>`