# LS-3 T2 Phase 4 digest 分歧复现与差分归因（2026-12-12）

语料：WinHelloCPP.exe（110,592 B）导入 + 全分析，每腿全新工程，`SymbolTraceDriver` 收尾。
ON 腿经 `GHIDRA_HEADLESS_JAVA_OPTIONS` 加 `-Dghidra.db.nativeL2IndexRow.enabled=true`
（`command.txt`）。日志原文 `off-1.log` / `off-2.log` / `on-1.log` / `on-2.log`，
逐行 dump `symbols-off-1.txt` / `symbols-on-2.txt`（Symbols 表 key + 各列 hex，
`SymbolsDump.java`），差分 `diff-symbols-off1-on2.txt`（`diff-symbols.ps1`）。

## 四腿 DIGEST

| 腿 | Symbols rows | fnv | Label History rows |
|---|---|---|---|
| OFF-1 | 1674 | f4c9d74ba81d954f | 1881 |
| OFF-2 | 1674 | fb1b...（逐跑不同） | 1881 |
| ON-1 | 1150 | — | — |
| ON-2 | 1397 | — | — |

结论 1：OFF 行数稳定 1674（内容逐跑不同——分析本身非确定，与 DA140 一致 );
ON 两跑 1150/1397 系统性偏少（各少 524/277 行），且 ON 腿间跨度（247 行）远大于
OFF 腿间跨度（0 行）——分歧在 ON 侧引入，随分析交错的时序/缓存窗口而变。

## 差分（OFF-1 vs ON-2，按 key）

rows=1671 vs 1394（dump 口径，含 SymbolTraceDriver 后续写入，与 DIGEST 口径差 3 行）；common=1391，
leftOnly=280、rightOnly=3、contentDifferent=906。

- **整段缺失**：leftOnly 集中在 key 尾段 1494–1770（连续整段）+ 748/751/755 三个零散点；
  rightOnly 仅 749/752/756（与零散缺失点相邻，疑似序号错位而非真新增）。
  即 ON 侧尾段整段未产生（或未落盘）：约 277 行的「整段缺失」。
- **同 key 内容不同占大头**：contentDifferent=906 行，ranges 覆盖 422–1493 大部分区间。
  需注意 OFF 两跑之间 fnv 也逐跑不同，内容差异中有分析非确定性成分（键分配顺序、
  时间戳类列），不能全部归因于 ON；但整段缺失是 OFF 两跑不存在的现象。

## 归因判断

两条证据同时成立：

1. **尾段整段缺失（1494–1770）**：这批行是全分析后段（尾段分析器）产生的符号。
   ON 腿该段整体消失、且缺失量在 ON 两跑间大幅波动（524 vs 277），指向
   「交错读写期间索引缓存/游标一致性窗口」——分析后段仍在写符号表时，
   ON 侧的读路径（按地址/按名点查、扫描）命中了尚未回写或已失效的缓存，
   使后段分析器基于不完整视图做决策（误判已有标签等），尾段符号因此未被创建。
   这与 DA140 嫌疑（交错缓存一致性或分析时序）一致，且比「尾段未落盘」更弱的
   「读视图滞后导致后续写入决策变化」能同时解释波动性。
2. **906 行同 key 内容不同**：大部分应为分析非确定性（OFF 双跑 fnv 不同已证），
   不能直接判为 ON 引入的错误；须按列拆分（地址列 vs 名称列 vs 时间戳列）才能定性。

## 最小验证实验（下一步）

1. **列级拆分**：对共同 key 做逐列差分，区分「地址/名称等语义列不同」与
   「时间戳/序号列不同」；OFF-1 vs OFF-2 先做同口径对照，得到非确定性基线，
   超出基线的部分才归 ON。
2. **分析器分段打标**：在 `AutoAnalyzer` 各 pass 后记录符号创建数（或对
   `SymbolTable.createLabel` 计数），ON/OFF 对照，定位第一个计数偏离的 pass；
   结合尾段缺失区间可直接锁定到具体分析器。
3. **同 JVM 交错读写压力实验**（DA140 建议的第二案）：单 JVM 内对同一库
   交替开关 `nativeL2IndexRow` 做读-写-读序列，检验读缓存一致性窗口。
   若窗口存在，可在单元层复现，不依赖全分析语料。

在三项完成前，DA140 的「默认不翻」继续有效；本证据不构成翻默认依据。
正式 A/B 性能数据仍缺（本轮仅复现，未计时多跑）。
