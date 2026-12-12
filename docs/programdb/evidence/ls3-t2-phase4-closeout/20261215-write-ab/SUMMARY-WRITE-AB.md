# LS-3 T2 写路径正式 A/B + 单线程判据腿（2026-12-12，DA148 证据）

语料：`GhidraDocs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe`，
每腿全新工程导入 + 全分析，`SymbolTraceDriver` digest + `SymbolsDump` +
`AuditCounters.java`（进程内审计计数，`NativeIndexFieldIterator.java:76-112`）。
唯一变量：`-Dghidra.db.nativeL2IndexRow.enabled=true`（ON）与否。
DLL sha256（全腿一致）：`356187c7dfc8a2ea1f9355d3322bb910445285b557e4819e5d91fda5df15a2e5`。
协议：`AB-PROTOCOL-DRAFT.md` 扩展到写路径（只读半边见 DA146）；
判据口径沿用 DA147（行数/digest + 分段多重集，fnv 逐跑不同不作判据）。
12 腿均 exit=0、无 SCRIPT ERROR。

## 写路径正式 A/B（6 腿交替 OFF-1,ON-1,OFF-2,ON-2,OFF-3,ON-3）

| leg | mode | wall(s) | Symbols digest | Label History digest | Locked buffer | scriptErrors |
|---|---|---|---|---|---|---|
| off-1 | OFF | 36.6 | 1674/b2b2848ac970c339 | 1881/72c011d945f393f6 | 0 | 0 |
| on-1 | ON | 41.0 | 1247/5c613dd8a6d65fdc | 1452/a491a8256b8b6c56 | 3 | 0 |
| off-2 | OFF | 36.3 | 1674/f4a5e1cb07c06e50 | 1881/e902b7adadc5c940 | 0 | 0 |
| on-2 | ON | 41.8 | 1302/9202c321c09a1028 | 1508/c62a36e651c9ee6f | 0 | 0 |
| off-3 | OFF | 36.2 | 1674/285214627f46f6c4 | 1881/92e882eb5aa6dc42 | 0 | 0 |
| on-3 | ON | 41.6 | 1231/34182863bc05202b | 1436/9bb4ce686d83b527 | 7 | 0 |

中位数：wall OFF 36.3s / ON 41.6s（ON 慢 ~15%，n=3 仅登记不作判据）；
Symbols 行数 OFF 三跑恒 1674、ON 三跑 1247/1302/1231（系统性偏少 372-443 行，与 DA140/DA147 基线一致）。
审计计数（单线程腿实测，见下）：ON `servedRows=40752 pointQueries=42921
maintenanceWrites=164299 fallbackWarnings=0 unsupportedIterators=7522`——真服务、零回退；
`unsupportedIterators=7522` 为变长扫描拒绝 parity 项（与 DA140 的 7522 一致），单列不入回退。
READBACK 闸门（on-1 日志）：`A2=1 A1=0 atRemovedAddress=0 primaryName=SYMTRACE_A2` 与基线一致。

## 单线程判据腿（-max-cpu 1，判据：分歧在串行分析下是否塌缩）

| leg | mode | wall(s) | Symbols digest | Locked buffer | AUDIT |
|---|---|---|---|---|---|
| on-1cpu | ON | 60.1 | 1540/8472848fa1d36f29 | 4 | servedRows=40752 pointQueries=42921 maintenanceWrites=164299 fallbackWarnings=0 unsupportedIterators=7522 |
| off-1cpu | OFF | 32.7 | 1674/a4def3597b245fe7 | 0 | 全 0（开关关，计数器不记账） |

判据结果（预登记判据：单线程塌缩 ⇒ 并发时序机理；保持 ⇒ 与并行无关的读视图滞后机理）：
- 行数分歧**未塌缩**：ON 单线 1540 vs OFF 单线 1674，仍少 134 行（并行 ON 少 372-443 行，单线时序更少分歧但非零）。
- Locked buffer（`gn_table_open failed: error -101: Locked buffer: 68`）在 ON 单线腿复现 4 次，
  与并行腿（on-stackoff=8、on-decompidoff=3、on-both-off=4、on-1=3、on-3=7；on-2=0）同型；
  OFF 腿（含单线）恒 0。⇒ 该异常**不是跨线程借出冲突**，与单线程可达的游标借出/重入路径相关，
  纯并发时序假说被否证（残余并发放大项：并行腿缺失量大于单线腿，时序仍有贡献）。
- 触发栈两型（均经 `NativeRawKeyCursor.open` → `FieldIndexTable.nativePrimaryKeyIterator`
  → `NativePrimaryKeyIterator.position/advance` → `SymbolDatabaseAdapterV6.getPrimarySymbol`）：
  ① `ConstantPropagationAnalyzer.analyzeLocation:524`（SymbolicPropogator.flowConstants）；
  ② `NewFunctionStackAnalysisCmd.createStackPointerVariables:362`（Stack pass 本身）——
  与 DA147 双 pass 定位（Stack + Decompiler PID）同源：异常发生在两 pass 的读路径上。

## 结论与限制

- 写路径 A/B：正确性闸门全过（READBACK、零回退、计数真服务），但 ON 仍系统性少行（机制 B 未闭）；
  性能面 ON 中位数更慢（n=3，仅登记）。**不满足 DA140 解禁条件，默认不翻继续有效。**
- 机理推进：单线程判据否证「纯 ConcurrentQ 并行时序」假说；Locked buffer 单线可达 ⇒
  NativePrimaryKeyIterator 游标借出未释放/同线程重入借出为首要嫌疑机理
  （`nativePrimaryKeyIterator` 在 `SymbolManager.getPrimarySymbol` 热路径上，
  游标生命周期跨 `hasNext/advance` 多次调用，借出粒度与 OFF 腿 Java 短借不同）。
  该机理的逐行代码链（哪条 close 路径漏放、或重入时是否应复用）未闭合，登记为下一轮首要项；
  子代理机理追踪本轮中断无回传（透明登记），以本节一手证据为准。
- 下一步（登记，未执行）：① NativePrimaryKeyIterator 游标生命周期审计（open/close/异常路径/重入）；
  ② 修复后双 pass 分段复跑（DA147 配方）验证塌缩；③ 复测写路径 A/B 中位数后再议翻默认。

脚本/日志留存：`run-write-ab.ps1`、`run-single-thread-leg.ps1`、`AuditCounters.java`、
`legresults.txt`、`leg-*.log`、`symbols-*.txt`、`labelhistory-*.txt`；`build/` 工程目录为本地产物不提交。
