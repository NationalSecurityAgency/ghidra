# LS-4 M1 收益测量：内核索引流在真实分析周期里被服务 0 行（2026-12-10）

> **2026-12-10 复测（`DA104`，`M2` 第一项）**：下文的「服务 0 行」与 `+2.9 %` 已被文末「`M2` 复测」一节取代 —— `backward_start` 现由内核服务（`servedRows=29,664`、`unsupported=0`），端到端 `−0.68 %`。原记录保留以便对照。

## 问题

`LS-4` 的授权前提是性能分桶里的「`AddressIndexKeyIterator` 初始化 13.51 s」与「索引扫描 4.94 s」
（`docs/programdb/design/l2-planning-assessment.md`）。`M1` 已证明逐行结果正确，但开关默认关，
**产品路径上是否因此变快**没有任何证据。本记录回答两件事：

1. 内核行流在同一个 program 上比 Java B-tree 快多少（微基准）；
2. 在完整 `-import` + 分析周期里，它是否真的被调用、周期是否因此缩短（端到端）。

## 方法

| 工具 | 做什么 |
| --- | --- |
| `docs/programdb/tools/run-index-stream-timing.ps1` | 同进程交替切 `ghidra.db.nativeL2IndexRow.enabled`，量构造与排空；每列每模式取中位 |
| `docs/programdb/tools/run-index-stream-cycle.ps1` | 每条腿全新项目 + 完整 import/分析，交替 OFF/ON，判据 DA65（`≤6.0 s` 且 `≤10 %`）且要求 `servedOn > 0` |
| `Ghidra/Framework/DB/ghidra_scripts/IndexStreamTiming.java` | 微基准主体（只测可建迭代器的列，跳过变长与非 `LongField`） |
| `Ghidra/Framework/DB/ghidra_scripts/IndexStreamCounters.java` | 同 JVM 末尾打印四个计数与 `REFUSAL` 明细 |

语料：`C:\Program Files\Notepad++\notepad++.exe`；`-Xmx6g`；native DLL sha256
`983BB608…CD695A`（cycle `probe2` 为 `3B066EDC…9F2F7F`）。

## 微基准：内核确实更快，但绝对量很小

`npp` 基线项目、37 个可建迭代器的索引列、5 轮交替、中位合计（`npp/timing.txt`）：

| 模式 | 构造中位 | 扫描中位 | 行数 |
| --- | --- | --- | --- |
| OFF（Java） | 1.365 ms | 102.436 ms | 51,854 |
| ON（内核） | 0.955 ms | 45.570 ms | 51,854 |

`VERDICT rowsEqual=true columns=37 servedOn=311124 fallbackOn=0 unsupportedOn=0`。
即扫描快 **2.25×**、构造快 1.4×，但一次全量扫过全部 37 列只省约 **57 ms**。

## 端到端：内核一次未被调用

`npp` 完整 import + 分析，每模式 2 轮（`cycle/npp/cycles.txt`）：

| 模式 | 第 1 轮 | 第 2 轮 | 中位 |
| --- | --- | --- | --- |
| OFF | 267.591 s | 265.781 s | 266.686 s |
| ON | 277.927 s | 270.916 s | 274.422 s |

`delta=+7.736 s / +2.9 %`，但决定性的是计数：`servedRows=0`、`fallbackWarnings=0`、
`unsupportedIterators=14832`。拒绝明细（`cycle/probe2/headless-on-r1.txt`）：

```
REFUSAL REASON backward_start count=14832
REFUSAL COLUMN Symbols#1 reason=backward_start count=14832
```

即整个分析周期只构造过 14,832 次索引行迭代器，**全部**是 `Symbols#1` 的反向扫描
（`startField == null && before == false`），内核一次未接手。`13.51 s ÷ 14,832 ≈ 0.91 ms/次`，
量级吻合：13.51 s 的载体是**反向扫描**，不是原先假设的变长键（端到端零出现）。

## 判定

- **`M1` 的产品收益为零**：它服务的无界前向扫描在真实分析周期里不是热点；微基准的 2.25×
  摊到 266 s 周期里不到 0.03 %。
- **载体已定位**：`Symbols#1` 的 `backward_start`。`M2` 应先接线这一条，再用本记录同一套
  工具复测 Go/No-Go，而不是先扩变长键。
- **`D8` 仍是正确性欠账**：`compare_keys` 只翻转首个键字节，复合键主键分量仍按无符号序；
  两语料未暴露，但反向扫描一上线就会进入复合键比较路径，必须先修。

## 复现

```powershell
& .\docs\programdb\tools\run-index-stream-timing.ps1 `
    -Project 'D:\prog\github\ghidra-l2mem\build\l2-baseline\baseline-java\project' `
    -Program notepad++.exe -Rounds 5

& .\docs\programdb\tools\run-index-stream-cycle.ps1 -Corpus 'C:\Program Files\Notepad++\notepad++.exe' `
    -Rounds 2 -Modes BOTH -Label npp
```

`headless*.txt` 与 `timing.txt` 是可由上述命令重放的采集，按 `docs/programdb/evidence/README.md`
不随本记录提交；本文件与各 `verdict.txt`/`cycles.txt` 是判定产物。

## `M2` 复测（2026-12-10，`DA104`）

`M2` 第一项接线后，同一套工具、同一语料、同一 DLL（sha256
`E393163F3BF28BC30D6125ADA3CCA35F82FAEA7A4E246B525766343EB3A1FFBB`）复测：

| 口径 | OFF | ON | 差 | 行数 |
| --- | --- | --- | --- | --- |
| 微基准（37 列，3 轮中位） | 199.607 ms | 73.972 ms | **2.70×** | 51,854 / 51,854 |
| 端到端（2 轮中位） | 232.1775 s | 230.5935 s | **−1.584 s / −0.68 %**（`PASS`，限 6 s / 10 %） | — |

计数：端到端 `servedRows=14,832/轮`、`unsupportedIterators=0`、`fallbackWarnings=0`（`cycle/npp/cycles.txt`）；
微基准 `servedOn=207,416`、`rowsEqual=true`（`bench-npp/verdict.txt`）。
`servedRows` 远大于行数，是因为 Java 侧换向用「以最后发出的键为排他锚点重开游标」实现，换向会重发中间行
（契约 §10.1 第四轮追加）。

结论：`M1`/`M2` 的**逐行正确性**已闭环，但端到端收益仍是噪声量级（−0.68 %），与 `DA103` 的判断一致 ——
性能分桶里的 13.51 s 载体是 `Symbols#1` 反向扫描这一**结构**，而不是单列扫描的常数因子。
`M2` 剩余项（`startField`、变长索引）按 `DA103` 的口径不做。
