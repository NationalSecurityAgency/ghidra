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


## DA150 补遗（2026-12-12）：构造期急切 prime 后复验

见决策日志 DA150 条。摘要：

- 修复：`NativeIndexFieldIterator.prime()`（:321）/`NativePrimaryKeyIterator.prime()`（:144）构造期开游标取首行后复位；`FieldIndexTable` 三构造点（:376/:656/:774）构造→prime，catch 扩 `IOException | RuntimeException` 回退 Java。
- 单线 ON（`-da150b`，有效腿）分歧完全塌缩：Symbols 1674、Label 1881，与 OFF 内容键多重集相等，`gn_table_open` 失败 0，审计 `fallbackWarnings=0`。首跑 `-da150`（1526 行/Locked 10）系旧 `DB.jar` 无效腿，透明登记。
- 并行 ON 第 1 轮仍少行（Symbols 约 1413，内容键 excessLeft=313/excessRight=52，type06/07 Flags02 簇），无异常静默少行；`gn_table_raw_iter_open` Locked 残余（Sleigh 栈）独立待定。
- 订正 DA149「纯时序否证」判读：主因为构造期失败延迟暴露。默认不翻继续有效。


## DA151 补遗（2026-12-12）：消费期回退修复后机理闭合、行数缺口塌缩

见决策日志 DA151 条。摘要：

- 机理：DA150 prime 开-关后首次真实 advance 在 position() 重开游标，Locked buffer: 68 在首行消费期抛出 → dbError/fatal 整批中断 Stack pass（腿B 决定性栈 leg-on-da151b.log）。非静默：必留 caught exception 栈；探针并行腿的静默是上层 catch 后记 ERROR 并继续 Save 的外观。
- 修复：新增 NativeFallbackFieldIterator.java，FieldIndexTable 三构造点包装；仅拦 IOException，首次失败整流放弃、Java 重建并按已发事件回放校验 Field.equals，不一致抛回原始错；RuntimeException 原样上抛，dbError/fatal 语义不变。NativeIndexRowStreamTest 新增两条 wrapper 用例 + managed 开关自足修复，裸调用 33/33 全绿。
- 复验（DB.jar 已重建，DLL sha256 356187c7... 不变）：并行 ON 腿c/d/f（on-da151c 48s / on-da151d 47.3s / on-da151f 59.3s）Symbols 1674、Label 1881 全部复原，maintenanceWrites=164844；腿d/f allbackWarnings=4 且日志留 wrapper WARN×4 真实回退续行，腿c fallbackWarnings=0；三腿均无 ExecutionException/DomainObjectException。单线 ON on-1cpu-da151e 1674/1881、fallbackWarnings=0。并行 OFF off-da151b（44.9s）1674/1881。
- 差分判读：ON vs OFF 内容键多重集对称差 113–217，不超 OFF-OFF 基线（symbols-off-da151 vs symbols-off-da151b 各 183），残差为 switchD/caseD 地址与 type07 offset 的分析非确定性漂移；DA149/DA150 的并行行数缺口（少 372-443 行 / 约 1413 行）完全塌缩。解禁条件第一项达成；第二项正式 A/B 性能中位数待补，默认续关。

## DA152 补遗（2026-12-12）：正式 A/B 六腿定论——ON 中位慢 29.4%，裁决不翻默认

见决策日志 DA152 条。摘要：

- 六腿交错（每腿全新工程）：OFF 墙钟 45.8/45.6/45.0s（中位 45.6），ON 59.1/59.0/58.7s（中位 59.0）；成对差 +13.3/+13.4/+13.7s，中位 ON 慢 +29.4%，ON 极差 0.4s。全部 exit=0、scriptErrors=0，Symbols 1674 / Label History 1881 行数全等。
- ON 审计：maintenanceWrites=164844 恒定、pointQueries=44026-44027、servedRows=55151-63065、unsupportedIterators=7522；fallbackWarnings=2/4/1 与 lockedBuffer=2/4/1 逐腿同值，wrapper WARN 条数一致，ExecutionException/DomainObjectException 命中 0。OFF 审计全 0。
- 多重集：OFF-ON 对称差 195/176/147（各边相等），OFF-OFF 基线 off1-off2 28/28、off1-off3 212/212；残差为分析非确定性漂移，非系统性缺行。
- 裁決：解禁条件第二项数据补齐但为负收益，``nativeL2IndexRow`` 与 ``nativeCodeRowCodec`` 默认续关、不翻（待慢速归因与优化后另议）；DA149 旧批（慢约 15% 且缺行）仅作历史对照，与现行机理（DA150/DA151 修复后）不可直接比。订正：DA149 §三末句行首开关名残字已在决策日志修复。

## Perfopt 第三刀补遗（2026-12-13）：修 WrongThreadException 后两腿复测，ON 中位 +28.3%——收益小于噪声、性能未达标

见决策日志 DA154 条。摘要：

- 第三刀两项改动：① `NativeFieldKeyTable.put/delete` 复用共享 Arena scratch（替代每写 `Arena.ofConfined()`）；② `findPrimaryKeysNative` 复用表句柄（`openTableHandle`+`openForTable`，省每点查 open+close+dispose）。
- 首跑作废：`Arena.ofConfined()` 的 confined 语义与跨线程维护矛盾，on 腿出现 719-1056 次 `WrongThreadException` 回退、墙钟 60.3/59.2/59.3s（OFF 中位 45.3），`legresults-invalid-confinedarena.txt` 留证。改为 `Arena.ofShared()` 后复测（单测 33/33 绿、零 `native point query unavailable`/`native index maintenance unavailable` 警告）。
- 复测六腿（DLL sha256 `be7f8bade6f9018ad7dad92499bf61083adf65aa403cdbacaa4d2ef4b81e25cd`，与第二刀同 DLL）：OFF 45.7/45.3/45.3（中位 45.3），ON 58.7/58.2/58.5（中位 58.5）；成对差 +13.0/+12.9/+13.2s，**ON 慢 +28.3%**，与第二刀 +19.2% 相比无可分辨改善（ON 极差 0.5s、OFF 极差 0.4s，方向一致但量级未动）。六腿 exit=0、scriptErrors=0、lockedBuffer=0、fallbackWarnings=0，Symbols 1674 / Label History 1881 行数全等；ON 审计 maintenanceWrites=164844 恒定、pointQueries=44026-44027、servedRows=60756-61749、unsupportedIterators=7522。
- 判读：第三刀两项每调用节省（165k 写 × Arena 分配、44k 点查 × 3 FFI）经同口径 A/B 证明**被噪声淹没**——per-call 开销不是 +19% 的大头；剩余缺口（ON 中位约 +13s）须在别处（wrapper 回退成本已测为 0，构造/prime 开销、FFI 往返频次、Rust 侧 validate_bm/open 路径）。**≤+10% OFF 目标未达，`nativeL2IndexRow`/`nativeCodeRowCodec` 默认续关。**
- 限制：n=3 交错中位数，ON-OFF 差方向一致性强但量级判读受 ±1s 级噪声限制；本补遗未做逐项归因拆分（per-row vs per-call），下一步登记见 DA154。

## Perfopt 第四/五刀补遗（2026-12-13）：共享句柄懒打开删 prime + field-key 事务零拷贝借用，ON 中位 +3.48% 达标、默认续关

见决策日志 DA155/DA156 条。摘要：

- 第四刀改动：① `FieldIndexTable.sharedCursorOpener()` 首次推进时经 `nativePointQueryTable()`（根键控）取共享句柄再 `openForTable`，省每扫描 `gn_table_open` 与 close/dispose，失败弃句柄重抛；② 三构造点删构造期 `prime()`，catch 收窄为 `RuntimeException`，Locked buffer 改首次推进时经 wrapper 暴露，测试口径同步订正。
- 第五刀改动（Rust）：`FieldkeyTxn::load` 改借用镜像 `TxnImage::Borrowed`，就地改写后 `stage_image` 记脏，替代 `load`/`stage` 整页双克隆（稳态写约 `2d+1` 次整页拷贝）；commit/abort 经 `release_buffer_owned` 移交。
- 复测六腿（合并复测，DLL sha256=`3418651b9aae95defdbae9967b73f1f65957e05a809c5d044c25fdac923b7707`，结果 `legresults-da155-da156.txt`）：OFF 46.0/46.1/45.5s（中位 46.0），ON 47.7/47.2/47.6s（中位 47.6）；成对差 +1.7/+1.1/+2.1s，**中位 ON 慢 +1.6s（+3.48%，比值 1.0348）**，达 ≤+10% OFF（阈值 50.6s）。六腿 exit=0、scriptErrors=0、lockedBuffer=0、fallbackWarnings=0，Symbols 1674 / Label History 1881 行数全等；ON 审计 maintenanceWrites=164844、pointQueries=44026-44027、servedRows=61273-63644、unsupportedIterators=7522。
- 归因收束：DA152 +29.4% 的大头为构造冷路径（DA155 消除）与 Rust 整页克隆（DA156 消除）；per-call Arena/句柄开销（DA154）已被证被噪声淹没，wrapper 回退成本为 0。**≤+10% OFF 达标**，但 `nativeL2IndexRow`/`nativeCodeRowCodec` **默认续关、不翻**（翻默认须另立单）。
