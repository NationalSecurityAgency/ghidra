# LS-3 T2 Phase 4 — 段标记摘要探针（机制 B 定位）

日期：2026-12-14（目录名按任务约定；内容基于 20261212/20261213 证据）

## 1. 选定的分段键 + 理由（file:line）

**主分段键 = Symbols 列3 SymbolType(Byte) × 列4 Flags(Byte)**，从原始 DBRecord 行解码。

- Symbols V6 schema：col0 Name(String)、col1 Address(Long)、col2 Namespace(Long)、
  col3 Symbol Type(Byte)、col4 Flags(Byte) —— `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/symbol/SymbolDatabaseAdapterV6.java:40-44,69-76`。
  探针以 `DBRecord.getByteValue(col)` 读取 —— `Ghidra/Framework/DB/src/main/java/db/DBRecord.java:345-347`（与 SymbolsDump 同一 raw-Table 路径，`20261212-digest-repro/SymbolsDump.java:37`）。
- SymbolType id 对照：0=Label、1=Library、3=Namespace、4=Class、5=Function、6=Parameter、7=LocalVar、8=GlobalVar —— `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/symbol/SymbolType.java:28,62,80,105,134,168,188,213`。
- 列级证据直接指向该键：OFF-1 vs ON-2 缺失 328 行中 SymbolType 06=159、07=167、05=2，Flags 02=325（`20261212-column-diff/ANALYSIS-2.md:22`；`multiset-diff.txt:10-11`）；OFF-1 vs ON-1 另含 type00=88、flags00=103（`multiset-diff.txt:18-19`）。即缺失行精确聚在 (type,flags) 段：参数/局部变量簇 (06/07, flags02) 与 LABEL 簇 (00, flags00)。
- Flags 的 SourceType 编码镜像：lo bits 0-1 移位 0、hi bit 移位 3、mask 0x8 —— `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/symbol/SymbolDatabaseAdapter.java:65-72,266-275`。PATH 路径用公开 `SourceType.getStorageId()` 重编码至同一 flags 空间，故 RAW 与 PATH 可逐段对拍。

被否决的候选键：
- **地址空间/键运行批（address space/run）**：col1 存空间标签编码地址而非裸偏移（`20261213-formal-ab/AbReopenTraversal.java:78-81`），且记录 key 是逐跑漂移的槽位编号（`20261212-column-diff/ANALYSIS-2.md:8`）。以地址或 key 分段会把槽位漂移与真行缺失混在一起。
- **Label History 配对**：Label History 带墙钟时间戳与当前用户，不可直接比对（`Ghidra/Framework/DB/ghidra_scripts/SymbolTraceDriver.java:77-79`），且该表无 SymbolType 列，无法定位到产生缺失的分析器族。

## 2. 探针做了什么（SegmentDigest.java）

只读、无事务、无写（`20261214-segment/SegmentDigest.java`）。三条路径同跑：

| 路径 | 机制 | 输出前缀 |
|---|---|---|
| RAW | `Table.iterator()` 原始行（SymbolsDump.java:37 模式）；按 (col3,col4) 计数 | `SEGMENTRAW tag=… type=… flags=… count=…` |
| PATH | `SymbolTable.getAllSymbols(true)` API 视图；type 取 `SymbolType.getID()`，flags 由 SourceType storage id 重编码 | `SEGMENTPATH …` |
| INDEX | `Table.indexFieldIterator(1)` 全扫（col1 定宽 Long；col0 varlen 被拒 —— `Ghidra/Framework/DB/src/main/java/db/FieldIndexTable.java:414-417`）。迭代器按索引值去重且只返回索引字段（`FieldIndexTable.java:499-510,553`），故报告 distinct 地址数，并以 RAW 按编码 col1 分组的直方图作 join 替代（每段 distinctAddr） | `SEGMENTIDX … distinctAddr=…`，总行 `SEGMENT … idxDistinctAddr=…` |

注：INDEX 段级计数不是逐行 join——公开 API 不暴露 primaryKey（迭代器只返回 getIndexedField()）。RAW 组直方图是等价的静态替代：给定同一已落盘字节，distinctAddr 与 RAW 行数之差即为该段在同地址上的多重性。

## 3. 如何运行（ON vs OFF）

从仓库根（需已有工程；默认指向 formal-ab 的 OFF 基线 `20261213-formal-ab/build/proj-base`/`p`/`WinHelloCPP.exe`，见 `20261213-formal-ab/command.txt:1-3`；该 build 目录未入库、当前不存在时脚本报错退出，不会新建工程）：

    .\docs\programdb\evidence\ls3-t2-phase4-closeout\20261214-segment\run-segment.ps1 -Mode OFF
    .\docs\programdb\evidence\ls3-t2-phase4-closeout\20261214-segment\run-segment.ps1 -Mode ON

- 唯一开关差异：`-Dghidra.db.nativeL2IndexRow.enabled=true`（仅 ON 加入），其余 `-D…dll=` 路径与 `--enable-native-access=ALL-UNNAMED`、`-Xmx6g` 逐字复用 `20261213-formal-ab/command.txt:6-7` / `run-formal-ab.ps1:22-33,68`。
- 入口：`analyzeHeadless.bat <projDir> <projName> -process <program> -noanalysis -readOnly -scriptPath <本目录> -postScript SegmentDigest.java <tag>`。
- 每腿输出：`SEGRESULT mode=… tag=… exit=… wallSeconds=…` + 全部 SEGMENT 行；完整日志落 `leg-<tag>.log`，命令与 DLL 哈希落 `command.txt`。
- 对任意已有工程：`-ProjectDir … -ProjectName … -ProgramName … -Tag …`。

## 4. 一次 OFF 冒烟腿（实测，原始 STDOUT 摘录）

正式基线 `build/proj-base` 当前不存在（`Test-Path …/p.gpr` = False），按任务约束不新建。故冒烟用仓库内另一现成只读工程 `build/b1-merged-open-java/project`（proj1 / WinHelloCPP.exe）：

    & .\docs\programdb\evidence\ls3-t2-phase4-closeout\20261214-segment\run-segment.ps1 -Mode OFF -ProjectDir 'D:\prog\github\ghidra\build\b1-merged-open-java\project' -ProjectName 'proj1' -ProgramName 'WinHelloCPP.exe' -Tag 'off-smoke'

结果：`SEGRESULT mode=OFF tag=off-smoke exit=0 wallSeconds=14.0`（exit code 0，wall 14.0s）。关键行逐字：

    SEGMENT-INFO tag=off-smoke schemaFields=15 version=6   (SegmentDigest.java:91)
    SEGMENTRAW tag=off-smoke type=0 flags=0 count=86   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=0 flags=3 count=51   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=1 flags=3 count=3   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=3 flags=3 count=1   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=4 flags=0 count=3   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=4 flags=3 count=1   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=5 flags=0 count=6   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=5 flags=2 count=79   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=5 flags=3 count=93   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=6 flags=1 count=200   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=6 flags=2 count=222   (SegmentDigest.java:180)
    SEGMENTRAW tag=off-smoke type=7 flags=2 count=3   (SegmentDigest.java:180)
    SEGMENTPATH tag=off-smoke type=0 flags=0 count=86   (SegmentDigest.java:184)
    SEGMENTPATH tag=off-smoke type=0 flags=2 count=633   (SegmentDigest.java:184)
    SEGMENTPATH tag=off-smoke type=0 flags=3 count=51   (SegmentDigest.java:184)
    SEGMENTPATH tag=off-smoke type=5 flags=0 count=6   (SegmentDigest.java:184)
    SEGMENTPATH tag=off-smoke type=5 flags=2 count=79   (SegmentDigest.java:184)
    SEGMENTPATH tag=off-smoke type=5 flags=3 count=93   (SegmentDigest.java:184)
    SEGMENTIDX tag=off-smoke type=0 flags=0 distinctAddr=86   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=0 flags=3 distinctAddr=51   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=1 flags=3 distinctAddr=1   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=3 flags=3 distinctAddr=1   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=4 flags=0 distinctAddr=1   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=4 flags=3 distinctAddr=1   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=5 flags=0 distinctAddr=6   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=5 flags=2 distinctAddr=79   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=5 flags=3 distinctAddr=93   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=6 flags=1 distinctAddr=1   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=6 flags=2 distinctAddr=4   (SegmentDigest.java:189)
    SEGMENTIDX tag=off-smoke type=7 flags=2 distinctAddr=3   (SegmentDigest.java:189)
    SEGMENT tag=off-smoke totalRaw=748 totalPath=948 idxDistinctAddr=323 millis=93   (SegmentDigest.java:199)

冒烟暴露的预期内差异（记录在案，非缺陷）：PATH 视图与 RAW 不一致（748 raw vs 948 path，净 +200 = 新增 633 个 type0/flags2 行、未包含 433 个 RAW 行：type6 共 422、type7 3、type1 3、type3 1、type4 4）。这正是 RAW 优先的理由：落盘字节是唯一可与 digest 对拍的真值，API 视图会合成/隐藏行。

失败史（透明登记，逐字）：
1. 首跑脚本编译失败：`SegmentDigest.java:65: error: a type with the same simple name is already defined by the single-type-import of java.lang.reflect.Field`（与 `db.Field` 冲突）。已改全限定名并删除该 import。
2. 第二跑 INDEX 路径失败：`SEGMENT-WARN INDEX-FAIL java.lang.IllegalArgumentException: Can not get db.Field field db.IndexField.primaryKey on db.LongField` —— 迭代器返回的是已解包的 LongField 而非 IndexField。已按 `FieldIndexTable.java:499-510,553` 的去重语义改写 INDEX 路径（distinct 计数 + RAW 组直方图），第三跑全绿。

## 5. 段计数分歧能证明什么（机制 B）

把同一工程在 OFF/ON 下各跑一腿（只读重开、-noanalysis），逐段对拍 RAW 计数：

- **若分歧集中在 (06,flags) / (07,flags02) 段**：证明 ON 在完整分析期改变了参数/局部符号的**创建决策**（机制 B 的上游时序/决策面），而非落盘后丢行——因为只读重开时 RAW/PATH/IDX 三路计数都是落盘字节的函数，DA146 已证同字节重开计数相等。
- **若分歧同时出现在 (00,flags00)**：LABEL 簇亦受影响，与 ON-1 的 type00=88 一致，指向更早的通用时序扰动（非参数专用路径）。
- **若 RAW 三路全等、仅某段在全分析 digest 中缺失**：则分歧在写路径的创建期，需在分析中途打段标（本探针是事后定位器，不替代中途打标）。
- **零分歧**（同字节重开）：与 DA146 一致，排除读路径；分歧只能来自创建期——此时段直方图给出"哪类符号少被创建"的归因，指导下一步对对应分析器做 interleave 压力。

## 6. 已知限制

- INDEX 段计数是 distinct-address 语义（迭代器去重之故），不是逐行计数；与 RAW 对拍时看 distinctAddr 而非行数。
- PATH 的 flags 由 `SourceType.getStorageId()` 重编码，与 RAW 的存储字节仅在 SourceType 维度等价；pinned 等非 SourceType flags 位不在 API 重编码内（PATH 段仅作参照，承重路径是 RAW）。
- 冒烟工程（b1-merged-open-java）非 formal-ab 基线（行数 748 vs 基线 1671）；段分布的 ON/OFF 对照必须在同一工程上跑，基线缺失时先按 `20261213-formal-ab/run-base.ps1` 重建。
- 探针只计数、不比对内容键多重性；与 `20261212-column-diff/multiset-diff.txt` 的内容键差分互补。
