# 数据面/控制面边界改造方案：窗口 ABI（只设计，不改代码）

日期：2026-12-02。口径：门禁不放宽（ON−OFF ≤ 1.745 s），L2 默认不动，不用补丁/阈值掩盖。
依据：DA62（撤销 DA45 的"不做批量 ABI"结论）、`endgame-storage-record-access-plan.md`、
本会话 JFR 慢配对（Δwall 12.082 s）、P0 槽位测量、B 页池与 clean 内部页镜像两次落地。

> **作废（DA66）**：前提失效——G6 已于 2026-12-06 按 6.0 s / 10 % 口径记 PASS；L2 定义见 `STAGE-INDEX.md` 与 DA64。原文保留以便取证。
> 具体到 `:3`：该行的两个前提都已变更——① 「门禁不放宽（ON−OFF ≤1.745 s）」→ 2026-12-06 起为
> cycle ≤6.0 s / ≤10 %（DA65）；② 「L2 默认不动」→ L2 已由用户 2026-12-06 裁定为业务域纵向迁移（DA64）。
> 本文的 **ABI 设计与 §2.5 的 L2 约束不受影响**（见下方「保持（DA66）」标注）。

## 裁决重述（DA65，2026-12-06）

> 本文件所述一切 `1.745 s` 判据（含 P0/P1/P2/P3 的启动与停车条件、以及「全局停止条件」）**自 DA65 起作废**；
> 现行判据是 **cycle ≤6.0 s / ≤10 %**——2026-12-06 由 DA65 自 `≤2.1 s / ≤5 %` 放宽，
> 权威说明见 `docs/programdb/L1-G6-PERF-RECORD.md` 附录 D（脚本参数 `-CycleDeltaLimitSeconds` / `-CycleDeltaLimitPercent`）。
> 本文件保留原判据文字**仅作历史推演**，不得再作为启动、停车或授权的依据；
> 下文原判据行尾的 `→ 见 §裁决重述` 指回本节。L2 相关条目的前提另见上方 `:9`（DA64）。

---

## 0. 结论摘要

1. 现在慢的不是"单次调用单价"，而是三件事：每条记录一次 crossing、每次查询重建游标、
   每条记录在 Java 侧物化并解码。窗口 ABI 能同时去掉前两件，第三件要等控制面搬进 Rust。
2. 按已测单价，这条方向最多可去掉 9.18 s（native 4.08 + Java 主线程 4.27 + GC 0.83），
   Δ 的下限是 **2.90 s**，仍高于 1.745 s；剩下的 1.16 s 只能来自未定价的 6.85 s 残差。
   **结论：以现有证据，1.745 s 不可达；不要为凑门禁继续加阶段。** → 见 §裁决重述
3. 第一期必须是可证伪的小改动：只做"Rust 持有只读游标 + 64 KiB 可复用窗口"，
   若同轮配对下不足以越过噪声/1.745 s，即停。→ 见 §裁决重述

## 1. 现状边界：每条记录、每个迭代步各过一次什么

### 1.1 逐条写（put）

| 步骤 | 发生什么 | 性质 |
|---|---|---|
| Java 编码 | `DBRecordCodec.encode` → 线程复用堆 `byte[]` | 代码实证；单次成本未单列（假设 <0.5 µs） |
| Java 拷贝 | `MemorySegment.copy` 堆数组 → 线程复用 native scratch | 代码实证；每条一次拷贝（假设 0.3–0.6 µs） |
| crossing | 每条记录 1 次 `gn_session_put` downcall | 代码实证 |
| Rust | 引擎锁 → 逐级定位（内部页 pin 已在上一轮镜像化去掉 0.61 次/put）→ 叶 COW → journal → release/commit | 代码实证 |
| 返回 | 每条 `PutResult` 新对象 | 代码实证 |
| undo 路径 | `put_observed` 每条一次 Java upcall 取旧值 | 代码实证；导入主路径是否走它需 P0 确认（假设不走） |
| 实测 | 254,165 次 put/导入；native put 桶 +1.94 s（慢配对），≈7.6 µs/put；本轮带探针全跨度 18.7 µs/put | 实测（两个不同机器状态，不可混用） |

### 1.2 逐条读（get / has）

| 步骤 | 发生什么 | 性质 |
|---|---|---|
| crossing | 每次 `gn_session_get` / `gn_session_has` 1 次 downcall | 代码实证 |
| 返回 | 拷进线程 scratch `byte[]` → `DBRecordCodec.decode` → `schema.createRecord` + 逐字段读 | 代码实证 |
| 物化 | 每条一个 `DBRecord` 对象及其字段存储；可变长字段还有 `byte[]` | 代码实证（`DBRecordCodec` 290–305 行） |
| 零拷贝入口 | `gn_session_lookup_view` + `gn_session_view` 存在，`getRecordAt` 用；但默认 `windowRead=true` 时迭代走窗口路径 | 代码实证 |
| 实测 | native get 桶 +0.46 s；调用次数未插桩 | 实测+假设 |

### 1.3 迭代器（每次查询、每页、每条）

| 步骤 | 发生什么 | 性质 |
|---|---|---|
| 每次查询 | 新建 `NativeRecordIterator` + 1 次 `iter_open`（一次下降）+ 关闭 | 代码实证 |
| 打开次数 | 912,690 次 / 4.751 s（P0 槽位）；next 0.159 s；页字节 772.4 MB | 实测（P0，另一轮负载） |
| 对象数 | 53 万个迭代器/导入 | 实测（B 轮） |
| 每迭代器 | 4 KiB `pageBytes`（B 后池化）、`pageKeys/pageBodyOffsets/pageBodyLengths` 三个数组（`Arrays.copyOf` 扩容）、scratch segment | 代码实证 |
| 每窗口 | 1 次 `gn_table_read_window`（默认窗口≈4 KiB，一叶量级）；整窗拷进迭代器自有 `byte[]` | 代码实证 |
| 每条记录 | `decode(position)` → 新 `DBRecord` | 代码实证 |
| 分配量 | 总分配 5,689→4,330 MB；页缓冲 1,715→649 MB（B 后）；剩余 649 MB 被未关闭迭代器强引用 | 实测（B 轮） |

### 1.4 能搬走 / 能省掉的

| 项 | 处置 | 依据 |
|---|---|---|
| put 的"编码到堆数组再拷进 native" | 编码直接写 native scratch（省一次拷贝），或把编码搬进 Rust | 拷贝是纯冗余 |
| put 的逐条 crossing | 批量写窗口，一次 crossing 多条 | 结构性 |
| put 的 `PutResult` 每条约一个对象 | 复用/基本型返回（门面需要时再物化） | 分配 |
| 迭代器的每次查询 open | 游标归 Rust，跨窗口保位置；同一逻辑扫描不重建 | 结构性（4.751 s 的主体） |
| 每窗口 4 KiB | 64 KiB 复用窗口（租约池），窗口数降一个量级 | 结构性 |
| 每迭代器三个并行数组 | 窗口自带 `[key][len][body]` 自描述，无需 Java 侧索引数组 | 分配 |
| 每条记录 `DBRecord` | 门面边界才物化；内部消费者读窗口切片 | 结构性（P3） |

## 2. 新边界的形状

### 2.1 ABI

```c
/* 只读游标：Rust 持有位置，跨窗口连续前进 */
i32 gn_cursor_open(u64 session, i64 min_key, i64 max_key, i64 start_key,
                   u8 direction, u64* out_cursor);
i32 gn_cursor_next(u64 cursor, u8* out_buf, i32 cap,
                   i32* out_used, i32* out_count, u8* out_flags, u64* out_seq);
i32 gn_cursor_close(u64 cursor);

/* 批量写：旧值随结果带回，不用 upcall */
i32 gn_put_batch(u64 session, const u8* in, i32 in_len, i32 count,
                 u8* out_old, i32 old_cap, i32* old_used,
                 i32* out_failed_index, i32* out_failed_code);
```

窗口包络（小端）：

```
header : [seq u64][generation u64][count u32][flags u8][reserved 3B]
entry  : [key i64][body_len u32][body body_len]
```

- 记录不跨窗口切分；`cap` 只是预算，单条超长返回 `GN_E_BUFFER_TOO_SMALL` + 所需字节（与现有 `get` 的扩容重试一致）。
- `flags`：`has_more`、`direction`、`stale`。

### 2.2 谁持有页、租约怎么给

- 页归 Rust；窗口字节**拷贝**进调用者提供的缓冲，native 页指针不出调用。
  这避免 DA45 时代"零拷贝视图 + 写失效"的寿命耦合：窗口没有跨调用的借用。
- Java 侧每线程一个 64 KiB direct 缓冲的**租约池**（上限如 8 个租约）。
  迭代器持有一个租约直到关闭；池耗尽回退 4 KiB 或退化为逐页路径。
  这样既拿到大窗口，又不会重演"每个迭代器 16 KiB × 53 万 = OOM"。

### 2.3 跨页与位置

- `gn_cursor_next` 在 Rust 内跨叶继续打包，直到 `cap` 用尽或范围结束；
  `out_count` 是本窗记录数，`out_used` 是实际字节。
- 游标内部保存：叶 id、叶内槽位、该叶 page_version、树 generation、最后交付 key。
- 单条记录大于 cap 时，游标位置不前进（可安全重试）。

### 2.4 失效与版本对齐

- 窗口是"快照租约"：任何写（本表或本 session 的写）都会 bump 树 generation / view_epoch。
  下一次 `gn_cursor_next` 若发现 generation 不符，返回 `GN_E_STALE_CURSOR` + 最后交付 key。
- Java 侧协议：从最后交付 key 重新 `cursor_open`（`start_key` 用 last+1 或 last，按 inclusive 规则），
  不允许跳过或重复交付；这是可测的不变量。
- 读不 bump；同一只读扫描内窗口连续。
- 与现有 `gn_session_view` 的关系：两者不共用生命周期。视图用于"单条零拷贝读"，窗口用于"成批读"；
  窗口不注册 view，不占 view 表。

### 2.5 与 undo / COW 的关系

- 批里的每一条仍是**逻辑上的一次 put**：键值语义、旧值回调、L2 undo 记录粒度不变。
- COW 粒度仍是页：Rust 可在同一次 `put_batch` 内对同一叶的连续键只 pin 一次、只 dirty-release 一次，
  L2 看到的是逐条 old-value（按输入顺序写入 `out_old`），不看到页。
- 批不承诺原子性：失败在第 i 条停下，前 i 条已生效，返回 `failed_index`；调用方按现状回滚/重试。
  需要原子的调用方继续用逐条 `put_observed`。
- 现有 `put_body_observed`（upcall）保留为兼容路径，不被批量路径替代。

> **保持（DA66）**：本节 `:120`（L2 undo 记录粒度不变）、`:122`（L2 只看到逐条 old-value，不看到页）
> 与 `:192`（L2 文件格式与 API 不变）**继续有效**——它们是 L2 的边界约束，与「L2 = 业务域纵向迁移」
> （DA64）不冲突：纵向切片只改变**迁移的切法**，不改变 undo 粒度、old-value 可见性与文件格式。
> 原文保留以便取证。

### 2.6 与 DA45 被撤销那套形状的差别

DA45 的错不在"逐条 ABI"本身，而在用**孤立单次调用成本**（124–135 ns/call）推出循环级结论；
被撤销的锚点窗口原型（task14d）又给**每个迭代器**分配 16 KiB 窗口、仍逐条解码，
结果 +5.84 s、16 KB 窗口 2 GB 堆 OOM。DA62 已明确撤销"不做批量 ABI"。

这次不同点，逐条对应当时的失败：

| 当时 | 这次 |
|---|---|
| 窗口按迭代器分配、16 KiB/个 → OOM | 每线程 64 KiB 租约池，有上限、可回退 |
| 仍逐条解码、逐条物化 | 窗口自描述，内部消费者读切片；门面才物化 |
| 每次查询重建游标 | 游标归 Rust，跨窗口保位置 |
| 用单次成本推算总收益 | 先 P0 给 Java 侧逐项定价，再按实测单价算 |
| 只改读、写仍逐条 | 写也按窗口批量，旧值随带回，无 upcall |

另外，这次不以"更快的 open 单价"为目标（探针 +0.267 s、锚点 +5.840 s 已证明是负收益）。

## 3. 收益算术

### 3.1 输入（全部为已测）

| 项 | 值 | 性质 |
|---|---:|---|
| JFR 慢配对 Δwall | 12.082 s | 实测 |
| native 主线程桶（put 1.94 + iter 2.08 + get 0.46 + javaBm 0.18 + commit 0.02 = 4.68） | 4.08 s | 实测（JFR native 总桶） |
| Java 主线程 CPU Δ | 8.35 s | 实测（ThreadCPULoad） |
| GC 暂停 Δ | 0.83 s | 实测（JFR） |
| 未归因（=12.082−0.32−4.08−0.83） | 6.85 s | 减法残差，未定价 |
| 本轮 clean 内部页镜像已省 put 路径 | 0.372 s | 实测（同二进制 A/B） |

### 3.2 可去掉的上限

1. 只改数据面（窗口/批量），Java 仍驱动循环：
   去掉 native 侧 crossing 与页往返 → ≤ **4.08 s**；Δ ≥ 8.00 s，距 1.745 s 差 6.26 s。
2. 再把热循环搬进 Rust（控制面），Java 只在门面物化：
   去掉 Java 主线程里除 native 之外的 4.27 s（=8.35−4.08）→ 累计 8.35 s；Δ ≥ 3.73 s。
3. 再把分配驱动的 GC 增量去掉（窗口不需要 53 万个 4 KiB 页缓冲）：
   累计 9.18 s；Δ ≥ **2.90 s**，仍差 **1.16 s**。

### 3.3 结论

- 以已测单价，任何"窗口 + 搬循环 + 消分配"的组合最多把 Δ 压到 **2.90 s**，**够不到 1.745 s**。
- 剩下的 1.16 s 只能出自 6.85 s 未归因（JIT 编译竞争/调度），而它没有可测的可去除份额；
  按"不凑数"的口径：**不可达**。
- 本轮 put 镜像改动已把 Δ 从 12.08 压到约 11.71 s，离门禁更远的是结构性残差，不是 put 单价。

## 4. 正确性边界与验证口径

### 4.1 现有门禁（不变）

- 四项指纹：`instructions/functions/symbols/references` 四个 hash 全等。
- 项目字节：`.gbf` 合计 4,390,912，project 合计 4,392,002。
- B1 功能：readWrite / undo / redo 三项 true，`B1_NATIVE_TABLES` OK。
- 同轮交替配对，每模式 ≥5 次，阈值取当轮 OFF 极差。

### 4.2 新增回归

1. **窗口等价**：随机树（含空树、单叶、跨叶、多级）上，窗口迭代（升/降、含/不含边界）
   与逐条迭代输出逐字节一致；窗口容量取 1 条、恰好一页、跨页三种。
2. **游标失效协议**：两次窗口之间插入写 → 下一次必须 `GN_E_STALE_CURSOR` + 正确 last key；
   Java 重开后不重不漏（在窗口边界键上构造用例）。
3. **批量写语义**：批内重复键（后写生效、旧值流顺序正确）、空批、超长记录、
   第 i 条失败（前 i−1 条保留、`failed_index` 正确）、与逐条 `put_observed` 的旧值流对拍。
4. **undo/redo 与 checkpoint**：批量路径开启后 B1 三项与 checkpoint/restore 全过；
   L2 文件格式与 API 不变。
5. **分配与内存**：JFR 分配直方图显示迭代路径不再按记录分配 `byte[]`；
   窗口租约池上限生效（并发迭代器超过上限时回退且不 OOM）。
6. **并发/隔离**：两个 session 各自游标、互相写不串窗；单线程导入下与现状一致。

## 5. 分期

### P0 — 给 Java 侧逐记录成本定价（2–3 天，不改产品语义）

- 临时槽位：`encode`、堆→native 拷贝、`decode`+`DBRecord`、迭代器数组管理、FFM 进出。
- 出口：覆盖主线程 CPU ≥95%，子项之和与父项差 <5%；否则显式列未归因，不写秒数。
- **证伪**：若 Java 侧逐记录合计 <1.0 s，方向收益不足，停止。

### P1 — 只读游标 + 64 KiB 租约窗口（最小可证伪）

- 只改读：`gn_cursor_open/next/close`；Java 迭代器改用窗口，仍逐条 decode。
- 验收：每 1k 条记录的 crossing 降 ≥8×；分配下降；四项指纹/字节不变；
  同轮配对里 Δ 的下降要超过当轮 OFF 极差，且按 3.2 的实测单价可外推到 ≥1.745 s。→ 见 §裁决重述
- **停下条件**：Δ 下降落在噪声内，或 P0+P1 实测外推仍 >1.745 s → 记录"不可达"，不进 P2。→ 见 §裁决重述

### P2 — 批量写 + 叶内合并（仅在 P1 通过后）

- `gn_put_batch`，旧值随带回；同叶连续键一次 pin、一次 dirty-release。
- 验收：put 阶段 −50%，undo/redo 与指纹全过；累计 Δ 的外推下限仍 >1.745 s 则停。→ 见 §裁决重述

### P3 — 搬一个热消费者循环进 Rust（不为门禁）

- 选一个高频消费者（地址键扫描/listing），循环、键比较、解码在 Rust，Java 一次调用。
- 只有在 P0–P2 的实测显示残差可压到 1.745 s 以下才启动；否则不启动，避免"为凑数加阶段"。→ 见 §裁决重述

### 全局停止条件

- 四项指纹或项目字节任一变化；
- 需要改 L2 才能继续；
- 同轮配对无法分辨（MDE > 1.745 s）且无法通过增加配对降到可判定；→ 见 §裁决重述
- 实测外推下限 > 1.745 s（当前已成立：2.90 s）。→ 见 §裁决重述
