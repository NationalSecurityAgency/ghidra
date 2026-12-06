# L1 取页方向无关化（锚点页打开）设计方案

状态：**待评审，未实现**（原文；2026-12-01 已实现并测量，见下方标注）
基线：`0f1893d6a08d94dee0b46011f5ee22489dbdcc18`
依据：Phase 0 / 0b / 0d（task14c、task14d）实测；`docs/programdb/db-api-surface.md`（DA45/DA46）
关联：task14d F1（页内双向步进，已实现、默认关闭）

> **后续标注（2026-12-01，用户批准）**：本文档已按 DA61 实现并逐项测量。§5 的收益估算
> （1.98 s “上限”、ON 53.0–54.5 s、ON−OFF 12–14 s）**已撤回**：实测锚点 open
> 32.7 µs/次（不是 5.33 µs），相对探针点的槽位净 **+5.84 s**，且 16 KB 窗口在 2 GB
> 堆下 OOM。本文档保留为设计记录，不再作为收益依据。
> 审计：`docs/programdb/evidence/l1-btree/g6/task14f-methodology-audit/report.md`
> §2.9 / §3.1；实测：`docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md` §3.2。

---

## 1. 问题陈述

### 1.1 实测事实

wave4 导入（ON，910,313 次 `iter_open`，三次运行一致）的槽位计数：

| 指标 | 实测 |
| --- | --- |
| `iter_open` 次数 | 910,313 / run |
| 单次 `iter_open` | 5.25–5.39 µs（均值 5.33 µs） |
| `iter_open` 总时长 | 4.78–4.90 s |
| `iter_next_page` | 10,145 次 × 15.9–18.2 µs ≈ 0.17 s |
| 迭代器页字节 | 770 MB/run，≈847 B/open |
| 墙钟 ON / OFF | 57.5–58.5 s / 40.3–41.3 s |

open 来源（三次分类运行均值）：

| 来源 | 次数 | 占比 |
| --- | --- | --- |
| init（构造首屏） | 537,861 | 59.1% |
| flipAfterExhaust（某一方向耗尽后反向） | 255,746 | 28.1% |
| flipLive（游标尚在、`position=-1` 时反向） | 115,860 | 12.7% |
| reopen（modCount 变化重锚） | 89 | 0.01% |
| boundary（页内走完再跨页） | 0 | 0% |

关键判据：

- **`inPageFlips = 0`**：F1 的页内反向路径一次都没有命中。
- **93.7% 的耗尽发生在空页**（`exEmpty = 574,695` vs `exFull = 38,781`），且这些空页全部来自 `openAt`（`kept = 0`，没有一次来自末页之后的空 fetch）。
- 371,606 次 open（40.8%）是**同一次逻辑查询的方向翻转**：先按一个方向打开，随即请求另一个方向。

### 1.2 根因

当前 `gn_table_iter_open(table, min, max, start, inclusive, direction, ...)` 的语义是：

1. `resume_key(bounds, last_key=None, direction)` 按方向算出起点（forward 为 `start`/`start+1`，reverse 为 `start`/`start-1`）；
2. `read_page` 从该起点开始**只朝该方向**产出条目；
3. 该方向没有条目时返回空页——即使锚点所在的叶子在另一方向上有大量记录。

于是“向前定位某条记录”与“向后定位同一条记录”是两个 API 调用、两次从根下降。Phase 0 测到的 3.7× 放大主要来自这里，而不是 F1 假设的页内回退。

### 1.3 Java 侧为什么没有这个问题

`db.Table.LongKeyRecordIterator` 的构造只做一次叶子定位（`getRecordLeaf`），随后把 `recordIndex` 设在锚点位置；`next()`/`previous()` 只是在同一个叶子内移动索引，只有越过叶子边界时才读相邻叶。因此：

- 一次逻辑查询 = 一次下降；
- 方向翻转不产生新的下降，翻转天然是页内操作；
- 空结果只在范围/表边界出现，不会因为“方向”而出现。

native 适配层目前没有这个能力：页窗口是按方向裁出来的，而不是“锚点所在叶”。

---

## 2. 提议的改动：锚点页打开（anchored open）

### 2.1 核心语义

新增“取回锚点所在页”的打开方式：**页的选择与方向无关**，先把锚点所在的叶子取回并按升序返回窗口，同时报告锚点在窗口中的索引；方向只决定后续步进方向。只有范围/表边界才返回空页。

定义（窗口内条目升序为 `e[0..n-1]`）：

- `anchor_index a`：窗口内第一个满足锚点谓词的条目下标——`inclusive=true` 时取 `e[i].key >= anchor`，`false` 时取 `e[i].key > anchor`；若窗口内没有满足者则 `a = n`。
- 窗口起点：**该叶子的第一条目**（受 `min_key` 约束），而不是锚点。因为反向步进需要锚点之前的条目。
- 空页条件：`[min_key, max_key]` 与表无交集，或表为空。锚点落在范围外时仍返回“夹到范围内”的非空叶子窗口（`a` 取 0 或 n），由 `has_prev`/`has_more` 表达边界。
- 结果附带 `has_more`（窗口之后是否还有条目）与 `has_prev`（窗口之前是否还有条目），使两端边界都能在不发新调用的情况下判定耗尽。

### 2.2 Java 游标如何接

把 F1 的页内步进作为**唯一**的步进方式：

- 新打开后统一设 `pageDirection = FORWARD`（窗口升序），`position = a - 1`。
- forward 步进 `position + 1` 得到 `e[a]`；reverse 步进 `position - 1` 得到 `e[a-1]`。两者都在页内，F1 的 `step = pageDirection == direction ? +1 : -1` 正好覆盖。
- 窗口尾部：forward 用 `has_more`，reverse 用 `has_prev`；需要下一页时仍用现有 `gn_table_iter_next_page`（同方向），需要“上一页”时按 §3 的边界策略处理。
- “next() 后 previous() 返回同一条”仍由 Java 的 `hasNextFlag/hasPrevFlag` 负责，不受影响。

### 2.3 与 F1 的关系

F1 的页内反向代码本身是正确的，但在当前取页语义下永远没有可用的页内邻居（新建页 `position=-1`、空页无条目），所以实测收益为 0。**锚点页打开让 F1 第一次真正生效**：翻转不再命中 `openAt`，而是直接在已取回的锚点页内步进。

两者保持独立开关：

- `ghidra.db.nativeCursor.inplaceReverse`（F1，已有，默认 false）
- `ghidra.db.nativeCursor.anchoredOpen`（本方案，默认 false）

四种组合都要能跑，回退路径是现有 `gn_table_iter_open`。

---

## 3. 接口与层次

### 3.1 落点

| 层 | 改动 |
| --- | --- |
| Rust B+ 树游标（`native/ghidra-native/src/db/btree/cursor.rs`） | 新增“定位锚点叶 + 从叶首产出升序窗口 + 计算 anchor_index/has_prev/has_more”的读页路径；`CursorState` 增加锚点信息用于边界重锚 |
| Rust FFI（`native/ghidra-native/src/db/ffi_table.rs`） | **新增导出** `gn_table_iter_open_anchored(...)`；现有 `gn_table_iter_open`/`gn_table_iter_next_page` 不改 |
| Java 适配层（`NativeTableStorage.NativeRecordIterator`） | `openAt` 在开关打开时走新导出；把 `anchor_index` 转成 `position`；边界按 §3.3 |
| Java 上层（`Table`/helper） | 不需要改签名；helper 现有的 `before` 语义与之一致 |

### 3.2 ABI 签名（提案）

```c
i32 gn_table_iter_open_anchored(
    u64 table,
    i64 min_key, i64 max_key,
    i64 anchor, u8 anchor_inclusive,
    u8* out_page, i32 out_cap,
    i32* out_bytes, i32* out_count,
    u8* out_has_more, u8* out_has_prev,
    i32* out_anchor_index,     /* [0,count]，count 表示"窗口内没有满足锚点谓词的条目" */
    u64* out_cursor);
```

- 不传 `direction`：页选择与方向无关，方向只影响 Java 侧步进。
- 容量协议沿用现有规则：整窗口放不下时按 `GN_E_BUFFER_TOO_SMALL` 返回所需字节并由 Java 扩容重试；`anchor_index` 相对于**本次返回的窗口**，避免“索引指向窗口外”的歧义。
- 新增导出而不是改旧签名：旧函数与旧 Java 路径原样保留，便于 A/B 与回退，也避免已有调用方被静默改变语义。

### 3.3 边界策略

- **窗口尾部（forward）**：`has_more=1` 时用现有 `gn_table_iter_next_page(cursor, forward)`，从 `last_key` 继续；不需要新 ABI。
- **窗口头部（reverse）**：现有 `next_page(reverse)` 从 `last_key`（窗口最后一条）继续，会重复当前窗口，不能用。两个选项：
  - **A（推荐，先做）**：在窗口头部反向时按当前 key 重新调用 `gn_table_iter_open_anchored(anchor=current, inclusive=false)`，一次下降。实测该路径 `boundary=0`，成本可忽略，且不新增 ABI。
  - **B（后续可选）**：新增 `gn_table_iter_prev_page(cursor, ...)`，从窗口首 key−1 继续，省掉这次下降。等 A 的测量证明边界确实出现后再做。

### 3.4 治理边界（DA45 / DA46）

- **DA45** 定案的是“逐条记录级 + 迭代器创建时带回第一页；不做批量 ABI；不上移 manager/adapter”。本方案仍然是**一次创建带回一页**、逐条访问、无批量 ABI，不推翻 DA45 的结论；但它**扩大了 FFI 表面**（新增一个导出）并改变了“首页由谁裁剪”的语义，属于对 DA45 的**增量修订**，需要一条新的决策记录（DA）确认，不能当作实现细节静默落地。
- **DA46** 的门禁（同配方端到端 ≤+2.1 s、导入与打开双周期）不变，评测口径不变；本方案只是候选优化项之一。
- L0 的 `gn_bmgr_*`、记录级 `gn_table_get/put/delete`、`DBRecord` 的 Java 值对象形态**都不动**。

> **更新（DA65）**：本节第 2 条（`:144`）「**DA46** 的门禁（同配方端到端 ≤+2.1 s、导入与打开双周期）不变」
> 已不再是现行口径。门禁自 2026-12-06 起按 DA65 **放宽为 cycle ≤6.0 s / ≤10 %**（权威：
> `docs/programdb/L1-G6-PERF-RECORD.md` 附录 D）；旧 ≤+2.1 s / ≤5 % / 1.745 s 由 DA65 作废。
> 该条「评测口径不变（导入与打开双周期、同配方配对）」的部分继续有效，**只有门禁数值改以 DA65 为准**。
> 原文保留以便取证。

---

## 4. 语义边界逐条

| 语义 | 改动后的保证 | 验证 |
| --- | --- | --- |
| exclusive 锚点 | `anchor_index` 按 `>` 而非 `>=` 计算；反向首步取 `a-1`，不会重复锚点本身 | 单元：存在/不存在锚点 × inclusive 两值；集成：`testFlipAcrossPageStartUsesExclusiveAnchor` 的等价断言 |
| 空表与边界 | 仅当 `[min,max]` 与表无交集时返回空页；锚点越界时返回夹到范围内的非空窗口，边界由 `has_prev/has_more` 表达 | 空表、单行、锚点小于最小/大于最大、`min=max`、`inclusive=false` |
| 耗尽后反向 | 页在耗尽时保留（F1），反向在页内完成；只有 `has_prev=false` 才判定耗尽，不再发调用 | 已有 `testDirectionFlipAfterExhaustionStaysInPage` + 新增锚点页版本 |
| `modCount` 重锚 | `tableChanged()` 仍先于 done 标志；重锚用同一锚点 API，按当前 key 排他取页 | 已有页中间插入/删除测试（两种开关组合） |
| stale 页 | 同上；页只在 `openAt`/`next_page` 时刷新，索引与页同代 | 与现有 stale 测试对拍 |
| `openIteratorCountForTest()==0` | 耗尽仍释放 native 槽并 `forget`；只保留 Java 页数组 | 现有资源契约测试在开关打开时同样通过 |
| `next()` 后 `previous()` 同条 | Java 标志位不动 | 全位置交替测试 |
| 不重复/不遗漏 | 窗口升序、`a` 唯一定义、步进只 ±1 | 与 Java `LongKeyRecordIterator` 全序列对拍（§6） |

---

## 5. 收益估算

### 5.1 可计算部分（实测 × 实测）

- 被消除的 open：`flipLive 115,860 + flipAfterExhaust 255,746 = 371,606` 次/run。
- 单次成本：实测 5.33 µs（`iter_open` 的 native 调用段）。
- **上限收益 ≈ 371,606 × 5.33 µs ≈ 1.98 s/run**，同时少搬约 315 MB 的页字节（371,606 × 847 B）。

  > **撤回（2026-12-01，用户批准）**：这不是 “上限”，而是 “替代免费” 假设下的点估计。
  > 它把全体 open 的均值 5.33 µs 乘到被消除的 open 上，且未计锚点调用的成本；
  > 实测锚点 open 32.7 µs/次、净 +5.84 s。审计 §2.9 / §3.1。
- 下限：若少数翻转后的查询本身为空（范围/表边界），这部分不会发生翻转，收益按比例减少；实测 `flipAfterExhaust` 全部跟在“空页 open”之后，而锚点页打开会把“锚点越过表尾”变成非空末叶，所以这部分基本都能吃到。

### 5.2 组合后的 ON 区间

> **撤回（2026-12-01，用户批准）**：下表的推算链整条作废——“本方案 −1.7…−2.0 s”
> 与 “预计 ON 53.0–54.5 s / ON−OFF 12–14 s” 均未发生（实测 +5.84 s）。
> 零拷贝原型的 −2.56 s 是槽位测量、仍可用；但两项不可相加（替代成本与配置叠加）。
> 审计 §2.9 / §3.1 / §3.2。

| 项 | 数值 | 来源 |
| --- | --- | --- |
| 当前 ON 墙钟 | 57.5–58.5 s | 实测 |
| 零拷贝 release（原型 A） | −2.56 s | 实测（release 槽 3.523→0.963 s） |
| 本方案 | −1.7…−2.0 s | 估算（实测次数 × 实测单价） |
| 预计 ON | **53.0–54.5 s** | 推算 |
| OFF | 40.3–41.3 s | 实测 |
| 预计 ON−OFF | **12–14 s** | 推算 |
| 门禁 | 1.745 s（本次口径）/ DA46 的 +2.1 s | 既有 |

> **更新（DA65）**：上表末行「门禁 | 1.745 s（本次口径）/ DA46 的 +2.1 s」的取值是**旧门禁**，作历史引述保留。
> 现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。表中其余行（57.5–58.5 s、12–14 s 等）是测量/推算值，不受影响；
> 下面「距门禁约 7–8 倍」的倍数按旧门禁算，按新口径 12–14 s 与 6.0 s 的比值需重算，本表不代算。

结论：两项相加仍距门禁约 7–8 倍。**本方案不是达标项，而是把“方向双下降”这个 40% 的 open 结构性问题消掉**，为后续优化清账。

### 5.3 下一个最有价值的候选

按 open 结构，剩余大头是 **init 537,861 次（59.1%）**：每次构造迭代器仍要一次下降，且 Phase 0b 记录其中 82.6% 产出 0 条。下一步应在“单记录查询”上做**一次探针**（`getBefore/getAfter` 直接返回记录，不创建迭代器）或让 helper 跨 keyRange 复用一个游标；这与本方案的锚点 API 是同一族原语，可以复用。跨调用页缓存（原型 A item 2）是另一条独立的大杠杆，但受 checkpoint/`!Send` 约束，优先级低于单记录探针。

---

## 6. 风险与失败模式

| 失败模式 | 现象 | 如何测出 |
| --- | --- | --- |
| 锚点索引算错（差 1） | 翻转时重复或跳过一条 | 全位置 `next/previous` 交替；与 Java 全序列对拍 |
| 窗口起点不是叶首 | 反向缺条目 | 反向全量 dump 对拍；多页数据 |
| 容量不足时索引越界 | 大记录/小缓冲下返回错误位置 | 小容量模糊测试：`cap` 从 1 递增，断言 `GN_E_BUFFER_TOO_SMALL` 与最终结果一致 |
| `has_prev`/`has_more` 误报 | 多一次下降（性能）或漏页（正确性） | 多页双向走查；边界计数 |
| 空页误判 | 表尾/表头丢记录 | 空表、单行、锚点越界、`inclusive` 两值 |
| 边界重锚位置漂移 | 反复跨界后重复/丢失 | 跨页 N 次往返序列对拍 |
| 新旧 DLL/JAR 错配 | `UnsatisfiedLinkError` 或静默走旧路径 | 启动时探测新符号；开关 + 显式回退日志 |
| 开关组合漏测 | F1×anchored 四组合行为不一致 | 四组合各跑语义套件与对拍 |

---

## 7. 测试计划

### 7.1 Rust 单元

- 锚点谓词（存在/不存在 × inclusive）在叶首、叶中、叶尾的 `anchor_index`。
- 单叶、多叶、空表、`min/max` 裁剪、i64 边界。
- 容量从 1 递增的重试协议：每次返回的 `anchor_index` 与最终窗口一致。
- `has_prev/has_more` 在首叶/末叶/中间叶的取值。

### 7.2 Java 集成

- `NativeTableStorageTest` 新增（锚点开关打开）：锚点页打开后的 `next/previous/交替/耗尽反向/边界` 断言。
- **与 Java 实现逐记录对拍**：对随机键集（含空洞）、随机 `[min,max]`、随机锚点（存在/不存在、inclusive 两值），分别用新建的 native 迭代器与 `Table.LongKeyRecordIterator`：
  - 正向全量、反向全量、每个位置 `next→previous→next`；
  - 断言记录 key 序列与 body 完全一致。
- `AddressKey*` helper 测试在四种开关组合下重跑（现有 4 条已就位）。
- 交叉打开 / G2-sem 门禁在开关打开时跑一遍（8/8、16/16）。

### 7.3 性能验收

- 槽位计数：`flipLive`、`flipAfterExhaust` 应趋近 0；`init` 不变；总 open 从 910k 降到约 538k。
- 页字节、单次 µs、墙钟（注明噪声）三组数据；与 F1-only、OFF 对比。
- 回归：`cargo test`、`:DB:test`（区分 9 条既有失败）、helper 四组合。

---

## 8. 与已有工作的组合

- **零拷贝 release（原型 A，已实测 −2.56 s）**：与本方案正交；两项相加的 ON 估算见 §5.2。
- **F1（页内反向）**：本方案的前置；F1 单独为 0，组合后 F1 的代码路径才成为常态。
- **下一步候选**：单记录探针 / helper 游标复用（针对 59.1% 的 init），其次跨调用页缓存（原型 A item 2）。

---

## 9. 决策点（需拍板）

1. **ABI 形态**：新增 `gn_table_iter_open_anchored`（推荐，旧函数保留）还是扩展现有 `gn_table_iter_open` 的输出参数？（推荐前者：可回退、无静默语义变化。）
2. **窗口形状**：返回“从叶首开始的整叶窗口 + anchor_index”（推荐，反向可用）还是“以锚点为中心、双向各取一段”的窗口？（后者索引与容量协议更复杂，收益相同。）
3. **`has_prev` 是否本期加**：推荐加。否则反向边界要去“探一次空页”，又把省下的下降还回去一半。
4. **边界反向策略**：先做 A（按当前 key 重锚，零新增 ABI，实测 boundary=0）还是直接做 B（新增 `prev_page` 导出）？（推荐 A，B 留作测量后的可选项。）
5. **DA45 增量修订**：是否批准“新增一个锚点打开导出、改变首页裁剪语义”，并保持“逐条 + 创建带回首页、不做批量 ABI”的结论不变？
6. **上线方式**：新开关默认关闭、与 F1 独立；门禁通过后再讨论是否把锚点打开设为默认。
7. **验收口径**：本方案以“消除 371,606 次方向双下降、ON 降到 53–54.5 s 区间”为验收；不以单独达 1.745 s 门禁为验收（它做不到，需与后续候选叠加）。

> **更新（DA65）**：第 7 条里的「1.745 s 门禁」是**旧门禁**，作历史引述保留。现行口径为
> **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。本条「验收以结构指标（消除双下降、ON 区间）为准、
> 不以单独达标为验收」的**结构判断继续有效**；但「它做不到」的依据是旧门禁，不再据此推断新口径下的达标与否。
