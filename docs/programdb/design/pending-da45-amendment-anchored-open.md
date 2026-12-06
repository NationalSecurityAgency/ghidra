# 待批决策请求：DA45 增量修订（锚点窗口入口）

状态：**已批准（2026-12-01），归档为 decision-log DA61**（裁决与范围见该条；实现按批准范围进行）
编号：**DA-PENDING-01**
提出时间：2026-12-01
提出依据：`docs/programdb/design/l1-direction-agnostic-open-design.md`、task14d 实测
请求类型：**增量修订**，不是推翻 DA45

> **后续标注（2026-12-01，用户批准）**：批准记录保留；本文档 §2、§4、§6 中的收益数字
> （5.33 µs 单价、ON 57.5–58.5 s、接受区间 53.0–54.5 s）**已撤回**。实测锚点窗口
> 32.7 µs/次、槽位净 +5.84 s，16 KB 窗口 OOM。
> 审计：`docs/programdb/evidence/l1-btree/g6/task14f-methodology-audit/report.md` §2.9。

---

## 1. 要修订哪一条

**DA45**（`docs/programdb/db-api-surface.md` §89、`docs/programdb/archive/L0-PERF-ARCHIVE.md` 顶部横幅）：

> L1 定案：**逐条记录级 + 迭代器创建时带回第一页**；不做批量 ABI；不上移 manager/adapter。

本次请求只对该定案中的**“迭代器创建时带回哪一页”**做增量修订，其余三条结论保持：

| DA45 结论 | 本次是否改动 |
| --- | --- |
| 逐条记录级 | 不变 |
| 迭代器创建时带回第一页 | **保留“创建即带回一页”**，但页的选择从“按请求方向裁剪”改为“锚点所在叶的升序窗口” |
| 不做批量 ABI | 不变 |
| 不上移 manager/adapter | 不变 |

具体新增一个 FFI 导出：

```c
i32 gn_table_iter_open_anchored(
    u64 table, i64 min_key, i64 max_key,
    i64 anchor, u8 anchor_inclusive,
    u8* out_page, i32 out_cap,
    i32* out_bytes, i32* out_count,
    u8* out_has_more, u8* out_has_prev,
    i32* out_anchor_index, u64* out_cursor);
```

现有 `gn_table_iter_open` / `gn_table_iter_next_page` **不改签名、不改语义**，保留为回退路径。

## 2. 为什么现在必须改

task14d 在 wave4 导入上的直接测量（单次 ON，910,313 次 `iter_open`）：

| 事实 | 数值 |
| --- | --- |
| 同一次逻辑查询的方向双下降 | 371,606 次 = **40.8%** |
| —— 空页耗尽后反向（flipAfterExhaust） | 255,746 |
| —— 新建页 `position=-1` 时反向（flipLive） | 115,860 |
| 单次 `iter_open` | 5.25–5.39 µs |
| `iter_open` 总时长 | 4.78–4.90 s |
| F1 页内反向命中次数 | **0** |

> 口径注（2026-12-01）：上表的 5.25–5.39 µs 是**全体 `iter_open` 的均值**，不能乘
> “零产出 open” 的数量来做收益预测；空 open 实测 1.29 µs，探针 2.33 µs，锚点 32.7 µs。
> 审计 §3.1 / §3.3。

现有取页语义是“按方向裁剪”：`resume_key` 先按 `direction` 算起点，`read_page` 只朝该方向产出；另一侧即使有整叶数据也返回空页。因此：

- F1 已经实现且测试通过，但页内反向路径在这份负载上一次都走不到（`inPageFlips=0`）；
- 不改变“创建时带回哪一页”，任何迭代器内部的步进优化都绕不开这 40.8% 的双下降；
- 这 40.8% 是结构性成本，不是常数因子调优能消掉的。

## 3. 修订范围

**只涉及迭代器创建入口**：

- 新增 `gn_table_iter_open_anchored` 一个导出；
- Rust B+ 树游标新增“锚点叶定位 + 升序窗口 + `anchor_index`/`has_prev`/`has_more`”读页路径；
- Java `NativeTableStorage.NativeRecordIterator.openAt` 在开关打开时走新入口。

**不涉及**：

- L0 `gn_bmgr_*` 全部接口；
- 记录级 `gn_table_get/put/delete`、`gn_table_has`；
- `DBRecord` 的 Java 值对象形态；
- 批量 ABI、manager/adapter 上移；
- DA46 的门禁配方与阈值。

## 4. 不批准的后果

1. `iter_open` 的 4.78–4.90 s 与 40.8% 的双下降原样保留，ON 维持 57.5–58.5 s；

   > **撤回（2026-12-01，用户批准）**：本条把 “不改入口” 的后果写成固定的
   > ON 57.5–58.5 s；该值含插桩与噪声，不能作为收益基准。第 3 条的定性判断仍成立。
2. F1（已实现、默认关闭）继续是“正确但无效”的代码，页内反向能力无法兑现；
3. 后续候选只能转向外围（单记录探针、跨调用缓存），无法消除迭代器创建路径本身的结构性开销；
4. 若最终放弃本修订，应在 decision-log 中明确“迭代器首页按方向裁剪是有意保留的约束”，避免后续重复提出。

## 5. 需要谁批

- **裁决人**：用户（DA46 的原始裁决人）。
- **归档**：批准后在 `docs/programdb/decision-log.md` 追加一条 DA（建议编号顺延），并回填 `db-api-surface.md` 与 `L0-PERF-ARCHIVE.md` 的 DA45 注记；未批准则记为“已评估、暂不采纳”，同样归档。
- **实现前置**：未获批准前不写 Rust/FFI/Java 代码（当前仅有设计方案）。

## 6. 批准后的约束

- 新入口默认关闭（`ghidra.db.nativeCursor.anchoredOpen=false`），旧入口保留；
- 与 F1（`ghidra.db.nativeCursor.inplaceReverse`）独立开关，四组合可回退；
- 验收口径：消除 371,606 次方向双下降、ON 进入 53.0–54.5 s 区间；**不以单独达 1.745 s 门禁为验收**；

  > **撤回（2026-12-01，用户批准）**：53.0–54.5 s 来自 §2 的 1.98 s 估算；实测未达到
  > （槽位净 +5.84 s），不应再作为验收口径。审计 §2.9。
- 语义门禁与回归照旧（交叉打开 8/8、`:DB:test` 既有失败集合不变）。

## 7. 风险提示（供裁决参考）

- FFI 表面增加一个导出，DLL 与 JAR 必须成对发布；适配层需在启动时探测符号并回退；
- “首页由锚点叶决定”是一次可观察的语义变化（页边界与页内条目数会变），必须用与 Java `LongKeyRecordIterator` 的逐记录对拍证明等价；
- DA45 的“逐条 + 创建带回首页”不被推翻，但若治理层认为“新增导出”本身即越界，则本请求应被否决，并记录为已知上限。
