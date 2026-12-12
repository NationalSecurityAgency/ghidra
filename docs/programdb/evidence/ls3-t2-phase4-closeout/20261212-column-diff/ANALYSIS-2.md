# LS-3 T2 Phase 4 — 列级归因（第二轮）

日期：2026-12-12
前置：`ANALYSIS.md`（第一轮，DA142）；四腿 dump 齐备（OFF-1/OFF-2/ON-1/ON-2）。

## 1. 方法与两个陷阱

- **陷阱一：key 是槽位编号，不是符号身份。** 整行 key 差分下 OFF-OFF 基线本身就有大额漂移（Name 172/1671、Namespace 343、Datatype 184 行列差、Flags 仅 2）——key 分配顺序逐跑漂移。这解释了第一轮「common=1391 却 contentDifferent=906」的不对称：key 齐套时内容仍大面积不同，主要是槽位漂移而非宿主损坏。
- **陷阱二：`Name\|Address` 是行级键仍不足。** OFF dump 1671 行只有 931 个唯一 (Name,Address)，740 行是重复内容键（空名参数/局部符号在此聚集）。首胜匹配低估缺失，故改用多重集差分（逐内容键比对行数多重性）。

## 2. 裁决性结果（内容键+多重集）

| 配对 | 左多余行 | 右多余行 | 键数 | 判读 |
|---|---|---|---|---|
| OFF-1 vs OFF-2（基线） | 42 | 42 | 4 | 双边均衡 = 同内容键计数漂移，无系统缺失 |
| OFF-1 vs ON-2 | 328 | 51 | 58 | 单边大额消失 |
| OFF-1 vs ON-1 | 416 | 52 | 112 | 单边大额消失，含 type00=88、flags00=103 |
| ON-1 vs ON-2 | 16 | 103 | 15 | ON 内部亦大幅漂移，标签=参数/局部符号 |

**核心归因：差分是「系统性行缺失 + 少量 ID 漂移」，不是「存量列值大面积损坏」。**
- 存量行仍在的列：除 Namespace/LocatorHash/Datatype（系 ID 引用，逐跑漂移——OFF-OFF 基线本身 Namespace 124、LocatorHash 117、Datatype 6）与 ON-2 的 Datatype 70/ON-1 的 72（超出基线 6，属尾段缺失连带）外，SymbolType/Flags/VariableOffset/Primary 逐列为 0。**没有发现 idx 错位取列、编解码越界、部分写读残缺等宿主通路铁证。**
- 缺失行刻画（OFF-1 vs ON-2 的 328 行）：SymbolType 06=159、07=167、05=2；Flags 02=325。样本均为 Name 为空的 type07 行（`600000000000003c|addr`，Namespace=0、Datatype=0x78、VariableOffset=0）——即函数参数/局部变量符号簇。OFF-1 vs ON-1 额外带 type00=88/flags00=103（LABEL 主符号簇，亦大批集聚在尾段）。
- Label History 同向：OFF 1874 行 vs ON 1595 行（ON-2），差 279。

## 3. 与既有假设的对账

第一轮假设（DA142）：「digest 差异来自 interleave 读视图滞后 → 后半段 analyzer 在不完整视图上决策 → 尾段符号从未创建」。本轮结果**与该假设相容但未证实其机制**：
- 行缺失集中在分析尾段创建的参数/局部符号簇，与「后半程 analyzer 决策时视图不全」相容；
- 但也同样相容于「native 索引迭代漏行 → analyzer 浴缸里就读不到已建符号」（两种滞后机制在本数据下不可区分）。
- **翻默认解禁条件（归因闭合）尚未满足**：需要能区分两种滞后机制的实验，即「分析器分段打标 / interleave 压力测试」（同 JVM 交错读写 + 读回校验），两者均未执行（本轮 Task B 侦察因子代理中断未交付）。

## 4. 数据完备性问题（必须记录）

ON-1 vs ON-2 五组整行列差中 `ExtProgAddr`/`LibraryId` 各 125 行不同、OFF-OFF 基线为 0——这一对列的差异**不可归因于槽位漂移以外的机制，但本轮内容键差分里两列均为 0**（内容键匹配后 ExtProgAddr/LibraryId diff=0），故系 key 槽位漂移连带，非宿主损坏。整行列差只可作基线对照，不可单独引用。

## 5. 本轮已补腿与脚本

- 新增 dump：`symbols-off-2.txt`、`symbols-on-1.txt`、`labelhistory-off-2.txt`、`labelhistory-on-1.txt`；日志 `off-2.log`/`on-1.log`（DIGEST：OFF-2 Symbols rows=1674 fnv=197b12a518631121 / Label History rows=1881 fnv=f4129857c8b19ce8；ON-1 Symbols rows=1310 fnv=5d3d609ad6d361cd / Label History rows=1515 fnv=c4db211f2ae87e91）。
- 脚本：`diff-columns.ps1`（整行列差）、`multiset-diff.ps1`+`multiset-diff.txt`（本结论的承重证据）、`run-one-leg.ps1`。
- 未提交：`build/` 下两腿 `.gbf` 工程（本地产物，收口时删除）；raw `*.log` 依第一轮惯例不提交（关键 DIGEST 行已摘录于本文件）。

## 6. 承重结论（一句话）

ON 造成的是 277–364 行的系统性行缺失（集中于参数/局部符号与尾段 LABEL 簇），存量行列值完好；缺失机制（读视图滞后 vs 索引迭代漏行）待 interleave 压力实验区分，归因未闭合，翻默认维持解禁前置条件不变。
