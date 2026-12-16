# T1 LS-1 C2f：薄壳门禁收口 + 开关关逐字节回归 + 出口证据

日期：2026-12-16
仓库：`D:\prog\github\ghidra`，HEAD `533b9ff22f`
范围：C2f（薄壳门禁复核、豁免表收口、开关关回归、出口证据）。未翻任何开关默认
（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java:278`
`ghidra.db.nativeMem.enabled` 默认仍为 `false`）。

## 0. 结论摘要

| 项 | 结果 |
| --- | --- |
| 门禁（`check-thin-shell.ps1`） | **FAIL**，`SUMMARY total=793 exempted=191 unexempted=602 files=4 registerEntries=9 staleEntries=0`，exit 1 |
| 门禁工具 | 修一处 owner 边界缺陷（嵌套类括号计数），脚本命中口径由 704 归真为 664（修复后、豁免表更新前），豁免表更新后为 602（见 §1） |
| 豁免表 | 删除 2 个随 C2e 消失的 stale 符号；C2-01..C2-05 行号/落点随 C2b–C2e 符号漂移修正；新增 C2-06..C2-09（DA187 D-4 白名单：lastBlock 身份缓存、镜像预挂载、代际记账、句柄映射） |
| 四元组 | MemBlockDBTest 37/0/0/0；MemoryBlockNativeReadTest 14/0/0/0；FileBytesWritePathTest 7/0/0/0；MappedBlockExplicitFailureTest（开关关对照）5/0/0/0；gradle exit 0 |
| D4 开关关对拍 | **已由 C2g（DA188）关闭**：见 §4.3 C2g 关闭注记与 `c2/C2g/CONTRACT.md`。C2f 当时：原两腿工作负载在 C2b 后无法跑完（split/join 无产品 Java oracle，显式失败）；改用去掉 split/join 的减负工作负载重跑两腿：off vs on `identical=5 differing=5`（差异仅已知非确定字段）；对该减负负载，新关腿与旧关腿基线掩码后一致，但**发现开关关导入形态变化**（见 §4.3/§6） |
| 未关闭项 | 门禁 602 未豁免命中按类别保留在 FAIL（C2g 后为 604，见 `c2/C2g/CONTRACT.md`）；~~开关关导入 `.data` 块形态相对 D4 基线变化~~ 已由 C2g 关闭 |

本轮改动文件：
- `docs/programdb/tools/check-thin-shell.ps1`（16 行修复，未提交）
- `docs/programdb/tools/thin-shell-exemptions.md`（豁免表，未提交）
- `docs/programdb/evidence/rust-core/c2/C2f/**`（本证据目录，新增）

并发说明：同一时间另一子代理正在改 `docs/programdb/tools/ls1-d4-mask-check.ps1`、
`docs/programdb/tools/run-ls1-d4-bytecompare.ps1` 并新增 `docs/programdb/tools/MemD4ReducedWorkload.java`
（工作树中可见其未提交改动，非本单元所改）；本单元的 D4 证据使用 `%TEMP%\c2f-d4-scripts` 下的
工作副本 + 由 `git` HEAD 版本工具/自建命令生成，不依赖那些并发改动。两者落地方案需 lead 合并取舍。

## 1. 门禁命令与前后读数

### 1.1 基线（C2 CONTRACT 已记录）

`docs/programdb/evidence/rust-core/c2/CONTRACT.md`：`total=743 exempted=157 unexempted=586`，exit 1 FAIL。

### 1.2 C2f 开始前（lead 复跑，旧工具口径）

`RESULT FAIL 704 unexempted`（5 条登记行）。其中相当部分为工具把嵌套类第一个 `{` 之后的最外层
owner 误判为 `<class>` 所致（`docs/programdb/tools/check-thin-shell.ps1` 原第 275–291 行在闭合
大括号处 `continue`，跳过同一行的计数）。

### 1.3 工具修复（`check-thin-shell.ps1` 16 行）

把 owner 扫描的“跨行头部”处理改为 `skipHeaderLine` 标志：跳过 Class/interface/enum 声明行本身的
符号判定，但仍正常计大括号，使嵌套类后回到外层 owner。修复后（未改豁免表）：
`total=793 exempted=129 unexempted=664`。793 比基线 743 多 50 行命中，来自 C2a–C2e/C5d 新代码行
以及 owner 归真后新暴露的命中；豁免匹配 129（C2-01..C2-05 行号漂移后重匹配）。

### 1.4 豁免表更新后（本单元最终读数）

命令（任选其一，建议固定命令）：

```
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\check-thin-shell.ps1 -ReportPath docs\programdb\evidence\rust-core\c2\C2f\thin-shell-after.log
```

读数（`docs/programdb/evidence/rust-core/c2/C2f/thin-shell-after.log` 头部）：

```
SUMMARY total=793 exempted=191 unexempted=602 files=4 registerEntries=9 staleEntries=0
BY_RULE R1=276 R2=85 R3=109 R4=44 R5=48 R7=231
BY_FILE MemoryBlockDB.java=225 MemoryMapDB.java=308 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=214
RESULT FAIL: 602 unexempted thin-shell hit(s); C2 baseline remains open (no silent exemption).   (exit 1)
```

- 191 = C2-01..C2-05 匹配 129 + C2-06..C2-09 白名单匹配 62。
- `staleEntries=0`（删除 2 个 stale 符号后无登记行失效）。
- exit 1 保留：602 条未豁免命中属于真实残留（§3），不做宽泛符号豁免、不做整文件豁免。

### 1.5 未豁免 602 构成复核（全量明细）

为分类，曾用本脚本的同一逻辑临时副本（`%TEMP%\check-thin-shell-allhits.ps1`，仅将
`Select-Object -First 250` 改为 `-First 10000`，不入库）生成 602 条全量明细，再按文件×规则汇总：

| 文件 | 角色 | 命中 | R1 | R2 | R3 | R4 | R5 | R7 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| MemoryMapDB.java | shell-proxy | 183 | 103 | 42 | 16 | 0 | 14 | 8 |
| MemoryBlockDB.java | shell-proxy | 159 | 66 | 12 | 36 | 0 | 10 | 35 |
| MemoryMapDBAdapterV3.java | shell-proxy | 46 | 11 | 6 | 1 | 21 | 7 | 0 |
| NativeMemoryView.java | marshalling-tool | 214 | 39 | 17 | 0 | 23 | 4 | 131 |

旧豁免行 stale 检查：C2-05 的 `canRouteWriteToNative`、`putNative` 在源码已不存在（C2e 删除），
从登记行移除；C2-01..C2-04 符号仍在，行号已按当前源码修正。脚本 `staleEntries=0` 即证据。
没有为“i 旧行符号变更/删除”新增任何豁免。

## 2. 豁免表改动清单（逐行，`docs/programdb/tools/thin-shell-exemptions.md`）

| 行 | 动作 | 内容 |
| --- | --- | --- |
| C2-01 | 修正行号 | `1821/1840/1911;:81` → `1934-2049;2130-2136;:83`（getBytes/getBytesJava/latchNativeCrossReadUnusable/field:nativeCrossReadUnusable） |
| C2-02 | 修正行号+落点文本 | `499-551;579-589;:88;:65;:64` → `648-700;738-748;:98;:67;:66`；落点改为「不可用分支以显式失败结束，C2b 后不再交回 Java oracle」 |
| C2-03 | 修正行号+落点文本 | `809/843-876;:73` → `997-1048;1055-1120;:75`；落点表述改 USE_JAVA/未找到/代际不一致分支 |
| C2-04 | 修正行号+落点文本 | `1273/1309/1354/1389/1425` → `1441/1473/1483/1493/1503`；落点更正为「五个结构操作只在测试树 oracle（C2b 已迁），产品仅保留同名子块记录操作」 |
| C2-05 | 删符号+修正 | 删 `canRouteWriteToNative`、`putNative`（C2e 已删）；保留 `putByte;putBytes;field:nativeUnusable;field:nativeFaultCode`；行号 `1187/1216/835/869;:54;:55` → `1273-1294;1296-1340;:54;:55`；落点更正为 C2e 后写路径与开关关默认 Java oracle 说明 |
| C2-06 | 新增 | MemoryMapDB.java `lastBlock`，规则 R5，行 `:168`；落点 DA187 D-4 白名单 1（身份缓存）；终态保留；解除条件「getBlockDB 移除身份缓存、改由内核索引直接给出 Java 对象」 |
| C2-07 | 新增 | MemoryMapDB.java `ensureNativeReadImages;ensureMappedSourceImages`，行 `2061-2123`；白名单 2（跨块读前镜像预挂载、mapped 源块递归预挂载、visited 防环）；终态保留；解除条件「内核一次调用内自行 attach 所需镜像」 |
| C2-08 | 新增 | MemoryMapDB.java `pushNativeAddrIndex;invalidateNativeAddrIndex;getNativeBufferMgrHandle;getNativeViewHandle;nativeView;nativeViewResolved`，行 `:66;:67;310-333;500-515;597-636`；白名单 3/4（地址索引代际记账、DBHandle→manager/view 句柄映射与视图懒加载） |
| C2-09 | 新增 | MemoryBlockDB.java `ensureNativeImage;pushNativeImage;buildNativeImage;releaseNativeImage;markNativeImageDirty;nativeImageAttached;nativeImageHandle;nativeImageStale;nativeView;nativeViewResolved`，行 `:51-:57;962-970;986-1015;1076-1093;1212-1217;1243-1253`；白名单 2/4（块镜像预挂载与镜像句柄记账） |
| 表尾 | 注释 | 说明 C2-06..C2-09 为 DA187 D-4 白名单四项，符号级登记，不整文件豁免；C2f 复核说明（删除 2 个 stale 符号、C2-04 终态更正为 C2b 已迁测试树）；保留「`ghidra.db.nativeMem.enabled` 默认值 `false` 不列入豁免」的既有口径 |

每行均保持「C2 通道落点 / 终态归属 / 解除条件」三列；未用宽泛符号圈入真实语义分支。
未豁免命中中的开关采样/测试注入字段（`nativeMemSwitchText`/`nativeMemSwitchOn`/`sampleNativeMemSwitch`/
`isNativeMemSwitchOn`/`isNativeMemEnabled`/`structureOracle`/`mappedOracleForTests` 等）保持不豁免。

## 3. 剩余 602 未豁免分类（(iii) 真正残留）与后续归属

1. **产品壳读写/结构/查询/事件语义残留（MemoryMapDB 183 + MemoryBlockDB 159 = 342）**
   - 构成：R1 语义分支 169、R2 循环 54、R3 db.* 引用 52、R5 可变状态 24、R7 Java 回退 43。
   - 主要 owner：`storeSingleBlockNative` 22、`setBytes` 15、`readNative` 13、`findBytes` 12、
     `pushNativeFileBytesChains` 16、`pushNativeMappedSubs` 11、`isNativeReadAvailable` 9、
     `canRouteToNative` 8、`refreshFileBytesAfterNativeWrite` 8、`prepareNativeWrite` 5、
     `getBytes` 6、`latchNativeUnusable` 4、结构操作薄包装 `join`/`delete` 等；
     另有开关采样/测试注入字段及构造器/工具字段（R5 24）。
   - 归属：后续单元（建议 C2 后续读写/结构收口片，如 C2g；`join` 还被导入器直接调用，见 §4.3）
     继续把读写回退与结构记录下沉内核；其中 `join` 在 `PeLoader.java:670` 导入路径上的失败是
     §4.3 所记回归的直接原因。
2. **MemoryMapDBAdapterV3 行编解码/表结构（46）**
   - 构成：R1 11、R2 6、R3 1、R4 21（V3_*_COL 列号、TABLE_NAME 等）、R5 7。
   - 归属：V3 适配器/表记录层（schema oracle）单元；需 lead 判定 schema 常量与行校验是否属于
     允许保留的 schema oracle，或在后续单元下沉原生编解码，当前保持 FAIL 不豁免。
3. **NativeMemoryView 编组工具（214，角色 marshalling-tool）**
   - 构成：R7 131（多为 `gn_mem_*` 返回码常量比较与 `failLocally(...)`，属 wire 编组/错误码
     而非 Java 回退语义）、R1 39、R2 17、R4 23（wire 布局/表偏移常量）、R5 4。
   - 归属：门禁工具口径（marshalling-tool 规则细化/工具角色登记政策）+ 后续单元。本轮未豁免；
     若 lead 认为编组工具的 `gn_mem_*` 常量/错误码不应计入 R7，应在工具规则层评审修订并在
     下一版 C2 证据中重读数，而不是以宽泛符号豁免。

## 4. 开关关逐字节回归（DA186 Q4=a 掩码口径）

### 4.1 指定回归测试四元组（XML 判定，不信 Gradle 退出码）

命令：

```
gradle --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test \
  --tests ghidra.program.database.mem.MemBlockDBTest \
  --tests ghidra.program.database.mem.MemoryBlockNativeReadTest \
  --tests ghidra.program.database.mem.FileBytesWritePathTest \
  --tests ghidra.program.database.mem.MappedBlockExplicitFailureTest
```

XML：`Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-ghidra.program.database.mem.*.xml`
（副本在 `tests/`；日志 `tests/gradle-test.log`，gradle exit 0）。

| 测试 | tests | failures | errors | skipped |
| --- | ---: | ---: | ---: | ---: |
| MemBlockDBTest | 37 | 0 | 0 | 0 |
| MemoryBlockNativeReadTest | 14 | 0 | 0 | 0 |
| FileBytesWritePathTest | 7 | 0 | 0 | 0 |
| MappedBlockExplicitFailureTest（开关关对照，测试内 clearProperty） | 5 | 0 | 0 | 0 |

### 4.2 原 D4 两腿对拍（开关 false vs true）在 C2b 后不可跑完

用 `docs/programdb/tools/run-ls1-d4-bytecompare.ps1 -EvidenceDir docs\programdb\evidence\rust-core\c2\C2f\d4-switchoff -WorkDir build\ls1-d4-c2f`
（HEAD 版本工具）跑开关关腿：导入成功，mutate 失败：

```
ERROR REPORT SCRIPT ERROR: java.lang.UnsupportedOperationException: T1: native structure runtime is unavailable
and no Java oracle is installed
  at ghidra.program.database.mem.MemoryMapDB.requireStructureOracle(MemoryMapDB.java:150)
  at ghidra.program.database.mem.MemoryBlockDB.split(MemoryBlockDB.java:1480)
  at ghidra.program.database.mem.MemoryMapDB.split(MemoryMapDB.java:1580)
  at MemD4Workload.run(MemD4Workload.java:78)
```

原因：C2b 已移除产品侧 Java 结构 oracle（仅测试树可安装 `MemoryMapDB.setStructureOracleForTests`），
D4 工作负载的 U4 split/join 步骤依赖它。证据：`d4-switchoff/false-import.txt`、`d4-switchoff/false-mutate.txt`。
（`createUninitializedBlock`/`putBytes` 不需要该 oracle。）

### 4.3 减负工作负载两腿对拍 + 旧基线对照（本轮实际执行的开关关回归）

做法：复制 D4 工作负载到 `%TEMP%\c2f-d4-scripts\MemD4Workload.java`，仅删除 U4 split/join 段
（替换为 `MEMD4_OP split/join skipped (C2b: no product Java structure oracle)`），其余公开 API 序列
两腿完全相同；以 `build\ls1-d4-c2f-reduced` 全新项目重跑 false/true 两腿
（`%TEMP%\c2f-run-reduced.ps1`），证据 `d4-switchoff-workload/{false,true}-{import,mutate}.txt`。
两腿 marker：target `.data start=140045000 size=0x1c000 fileBytes=false`、putBytes 64 readback=ok、
createUninitializedBlock d4_gap @14006f000 size 0x800、`MEMD4_DONE blocks=11 bytesChanged=64`、`MEMD4_FILEBYTES true`。

- **off（默认）vs on 两腿**：`docs/programdb/evidence/rust-core/c2/C2f/d4-switchoff-workload/bytecompare.txt`
  `RESULT identical=5 differing=5`；差异文件 `~index.bak/~index.dat/db.1.gbf/db.2.gbf/00000000.prp`，
  首差偏移 0x8/0x28/0xff（随机 fileId/程序 id/日期文本）；`byte-ranges-off-vs-on.txt` 给出字节区间。
- **旧关腿基线 vs 新关腿**（`bytecompare-vs-baseline-off.txt`）：`identical=5 differing=5`；
  旧基线取 `docs/programdb/evidence/rust-core/ls1/d4/full-db-bytecompare/false|true`（HEAD
  `feae61c345` 时期 01:33–01:40 生成，早于 C2 系列），新关腿为本次减负工作负载 false 腿。
- **掩码归因（DA186 Q4=a）**：`mask-check.txt`（7 张已知非确定表）差异全部落在已知字段
  （Comment/Label History、Data Type Archive IDs 尾 8 字节；Composite Data Types UnID+时间；Enumeration Data Types 尾 24；
  Property Table 的日期值串；Metadata Date Created 值，1 行 lenDiff=1 属日期文本长度）。
  但原始字节对照 `byte-ranges-vs-baseline-off.txt` 显示超随机字段规模差异
  （db.1 diffBytes=11034/2518 ranges、db.2 16464/4736），`digest-compare-vs-baseline-off.txt`
  98 表中 11 行 digest 不同：Memory Blocks（count 9→10）、Sub Memory Blocks、Comment History、
  Label History、Composite Data Types(+#8)、Enumeration Data Types(+#5)、Data Type Archive IDs、
  Property Table、Metadata。

**根因定位（本轮发现，需 lead 裁定）**：旧基线单块
`Memory Blocks key=4 name=.data start=0x44000 size=0x1d000 fileBytes=true`；
当前 HEAD 开关关导入（不含任何 mutate，见 `build\ls1-d4-c2f-probe` 及
`d4-switchoff-workload/raw-probe-false-Memory_Blocks.txt`、`import-probe-false.log`）为两块同名：
`key=4 .data @0x44000 size=0x1000` + `key=5 .data @0x45000 size=0x1c000`（合计仍 0x1d000）。
机制：`Ghidra/Features/Base/src/main/java/ghidra/app/util/opinion/PeLoader.java:647-675` 先为
section 原始数据建 `createInitializedBlock`（FileBytes），再为 virtual padding 建同名块，随后调用
`prog.getMemory().join(block, paddingBlock)`（`PeLoader.java:670`），异常被 catch 后仅
`log.appendMsg`（:671-674）。C2b 去掉产品 Java 结构 oracle 后 `join` 显式失败
（`MemoryMapDB.java:150 requireStructureOracle`），padding 块不再合并，导入结果出现两个同名
`.data` 块，且 `.data` 的 size/源与旧基线不同。该差异与 nativeMem 开关无关（off/on 两腿同样
出现），是 **C2b 对开关关导入路径的可观察回归**（D4 旧基线因此无法与新导入逐字节一致）；
在开关关下属于 “开关关行为应与旧版一致” 的违背。归属建议：C2b 后续单元（结构操作/导入器调用方：
`join` 在测试树 oracle 之外需有产品侧等价路径或 PeLoader/其他调用方改走内核）或 lead 裁定
是否接受该结构变化并更新 D4 基线（但按 C2f 口径不应静默）。

**C2g 关闭注记（2026-12-16，DA188）**：owner 裁定恢复开关关产品 Java 结构路径。C2g 新增
`JavaMemBlockStructureOracle`（产品码）、`MemoryMapDB.requireStructureOracle()` 开关关返回产品 Java 实现、
`tryNativeStructure` 开关关返回 false；开关开纯内核、显式失败、无 Java 回退不变。C2g 重跑原
`MemD4Workload.java` 全负载的开关关腿：`MEMD4_OP target name=.data start=140044000 size=0x1d000 fileBytes=true`、
`split at=+1000 second=.data.split size=0x1c000`、`join name=.data size=0x1d000`、`MEMD4_DONE blocks=10 bytesChanged=64`、
`MEMD4_FILEBYTES true`，与旧基线形态一致；PE 导入探针（开关关）`Memory Blocks` 单块 `.data key=4 ... size=0x1d000`
（`dataRows=1`）。相对旧基线（HEAD `feae61c345`）：文件级 `identical=5 differing=5`；db.1 全表 digest
`identical=89 differing=9`，9 行全部属 7 张已知非确定表（Comment/Label History、Composite/Enumeration Data Types
及 #8/#5、Data Type Archive IDs、Property Table、Metadata），Memory Blocks/Sub Memory Blocks digest 相同；
`mask-check-baseline.txt` 为 `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`。
本项回归已由 C2g 关闭，不再待裁定。详见 `docs/programdb/evidence/rust-core/c2/C2g/CONTRACT.md`。

另有并发观察：旧 D4 基线中 `.data` 目标 `fileBytes=true`、新减负腿 `fileBytes=false`，与上述
同名双块/合并失败一致。

## 5. 改动文件清单（本单元）

- `docs/programdb/tools/check-thin-shell.ps1`：owner 括号计数修复（未提交）。
- `docs/programdb/tools/thin-shell-exemptions.md`：§2 所列逐行改动（未提交）。
- `docs/programdb/evidence/rust-core/c2/C2f/thin-shell-after.log`（最终门禁报告）
- `docs/programdb/evidence/rust-core/c2/C2f/thin-shell-after-full.log`（602 全量明细 + summary）
- `docs/programdb/evidence/rust-core/c2/C2f/tests/`（四元组 XML ×4 + `gradle-test.log`）
- `docs/programdb/evidence/rust-core/c2/C2f/d4-switchoff/`（原两腿工具失败日志：import/mutate）
- `docs/programdb/evidence/rust-core/c2/C2f/d4-switchoff-workload/`：减负工作负载两腿 import/mutate、
  `bytecompare.txt`、`bytecompare-vs-baseline-off.txt`、`byte-ranges-off-vs-on.txt`、
  `byte-ranges-vs-baseline-off.txt`、`digest-compare-vs-baseline-off.txt`、`mask-check.txt`、
  `rawall-{false,true}-*.txt`（7 表）、`raw-old-off-*`/`raw-new-off-*`、`raw-probe-false-Memory_Blocks.txt`、
  `import-probe-false.log`。
- 未改开关默认；未 git commit。

## 6. 待 lead 裁定项

1. **~~C2b 开关关导入回归~~（已关闭，C2g/DA188）**：owner 裁定恢复开关关产品 Java 结构路径，C2g 已修复并
   验证单块 `.data @0x44000 size 0x1d000`、`split/join` 成功、相对旧基线仅随机字段差异；见
   `docs/programdb/evidence/rust-core/c2/C2g/CONTRACT.md`。
2. **门禁 602 未豁免的处置口径**：三类（产品壳 342 / V3 适配器 46 / NativeMemoryView 编组 214）
   分别由哪些后续单元关闭；NativeMemoryView 的 `gn_mem_*` 常量/`failLocally` 是否在工具规则
   层做 marshalling-tool 口径修订（而非豁免）。
3. **D4 减负工作负载**：正式化 `MemD4ReducedWorkload.java`/工具参数（并发子代理已在做
   `run-ls1-d4-bytecompare.ps1 -Workload`、`mask-check` 掩码参数）后，D4 开关关回归应使用正式
   工具重跑并复核本证据；两腿对拍口径是否继续要求 split/join 覆盖（需先解决第 1 项）。
4. **豁免表 C2-06..C2-09** 是否符合 DA187 D-4 四类白名单粒度（lastBlock/预挂载/代际/句柄映射），
   以及是否允许 C2-07 的 `ensureMappedSourceImages`（递归 visited）以符号登记方式保留。

## 7. 证据索引

| 路径 | 内容 |
| --- | --- |
| `c2/C2f/thin-shell-after.log` | 门禁最终读数 SUMMARY/BY_RULE/BY_FILE/RESULT（FAIL 602） |
| `c2/C2f/thin-shell-after-full.log` | 602 未豁免全量 profile 明细（分类复核依据） |
| `c2/C2f/tests/` | 四元组 XML + gradle 日志 |
| `c2/C2f/d4-switchoff/` | 原 D4 两腿工具开关关腿失败（requireStructureOracle） |
| `c2/C2f/d4-switchoff-workload/` | 减负负载两腿、对拍、字节区间、掩码归因、raw 行 |
| `c2/C2f/d4-switchoff-workload/raw-probe-false-Memory_Blocks.txt` | 当前 HEAD 开关关纯导入的 Memory Blocks 行（双 .data） |
| `c2/C2f/d4-switchoff-workload/raw-old-off-Memory_Blocks-full.txt` | 旧基线开关关 Memory Blocks 行（单 .data 0x1d000） |

