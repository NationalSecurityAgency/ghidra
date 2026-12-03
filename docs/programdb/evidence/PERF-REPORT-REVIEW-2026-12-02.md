# 性能报告回查结果（2026-12-02）

## 1. 范围与方法

### 1.1 审查对象

`docs/programdb/evidence/` 与 `.superpowers/sdd/` 下含性能数字的报告与台账：

| # | 报告 | 类型 |
|---|---|---|
| 1 | [task14e-route1-matrix/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md) | 槽位/墙钟收益 |
| 2 | [task14f-methodology-audit/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14f-methodology-audit/report.md) | 口径审计 |
| 3 | [task14f-phase0-residual/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14f-phase0-residual/report.md) | 残差分解 |
| 4 | [task15-phase1-image-store/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task15-phase1-image-store/report.md) | P1/P2 |
| 5 | [task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md) | ON/OFF 工作差 |
| 6 | [task-14-readpath-wave1-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-report.md) | JFR 诊断 |
| 7 | [task-14-readpath-wave2-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-report.md) | JFR 诊断 |
| 8 | [task-14-wave3-diagnostic-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3-diagnostic-report.md) | 单轮插桩诊断 |
| 9 | [task-14-wave3B-fixes-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3B-fixes-report.md) | 修复记录 |
| 10 | [task-14-alloc-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-alloc-report.md) | 分配诊断 |
| 11 | [task-14-plane-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-plane-report.md) | 平面池 |
| 12 | [progress.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/progress.md) | 阶段台账中的性能条目 |

未纳入：`task-13-report.md`、`task-11/…`、`task-14-fix-root-separator-report.md` 等功能性报告；它们不含性能结论。

### 1.2 核验只认原始数据与计数

复核使用以下原始产物：

- `build/wave3/on3/import.log`、`build/wave3/off3/import.log`
- `build/wave4/phase0e-on1|off1/import.log`、`build/wave4/phase0b-*/import.log`
- `build/wave4/runs/p0-on|p1-on|p2-on2|p3-on|p2-anchor-only2|3|4/import.log`
- `build/q1-wave/diag-on/import.log`、`build/q1-measure.log`、`build/q1-wave/*.txt`
- `.superpowers/sdd/.../task-14-*g6/round-*/metrics.json`
- `.superpowers/sdd/.../task-14-readpath-wave1|wave2-profile/profile-summary.json`

所有求和、百分比、µs/op 均从原始字段重算；未采用被审报告中的结论句。未修改任何已有报告正文，本文件为新增。

## 2. 结论概览

图例：过 = 通过；否 = 不通过；— = 不适用或无该项。

| 报告 | C1 出处 | C2 归属 | C3 跨配置 | C4 体积≠时间 | C5 分母 | C6 扰动 | C7 单次 | C8 闭环 | C9 上限 | 问题数 |
|---|---|---|---|---|---|---|---|---|---|---|
| task14e | 否 | — | 否 | — | 否 | — | 否 | 否 | — | 6 |
| task14f-audit | 过 | 过 | 过 | 过 | 过 | 过 | 过 | 过 | 过 | 0 |
| task14f-phase0 | 否 | 过 | 过 | — | 否 | — | 过 | 否 | — | 3 |
| task15 | 否 | 过 | 过 | 否 | 否 | 过 | 过 | 过 | 过 | 4 |
| task16 | 否 | 过 | 否 | 否 | 否 | 过 | 过 | 过 | 过 | 6 |
| wave1 | 过 | — | 过 | 过 | 过 | 过 | 过 | — | 过 | 0 |
| wave2 | 过 | — | 过 | 过 | 过 | 过 | 过 | — | 过 | 0 |
| wave3 | 否 | 否 | 否 | 否 | 否 | 过 | 过 | 否 | 否 | 6 |
| wave3B | 过 | — | — | — | — | — | 过 | — | 过 | 0 |
| alloc | 过 | — | 过 | 过 | 过 | — | 过 | — | — | 0 |
| plane | 过 | — | — | — | 过 | — | 过 | — | — | 0 |
| progress | 否 | — | 否 | — | — | — | — | 否 | 否 | 3 |

共 28 条：高 7 条、中 17 条、低 4 条。

## 3. 逐条问题

### R-01 摘要中的锚点 open 单价与决策表不一致

- 文件：[task14e-route1-matrix/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md#L15)
- 行号：L15
- 原文：`锚点窗口 | 每次 open 14–30 µs，槽位 CPU +5.8 s`
- 问题类型：未标注出处；C1 / C5
- 原始数据与复算：
  - 决策配置 P2：[p2-on2/import.log L227](file:///D:/prog/github/ghidra-l1btree/build/wave4/runs/p2-on2/import.log#L227) `anchor_ns=7239464200 anchor_calls=221386` → 32.70 µs。
  - P3：[p3-on/import.log L237](file:///D:/prog/github/ghidra-l1btree/build/wave4/runs/p3-on/import.log#L237) `6612891200 / 220566` → 29.98 µs。
  - `14–30 µs` 只对应 anchor-only 探针轮：anchor-only2 L106 为 29.83 µs，anchor-only3 L106 为 22.89 µs，anchor-only4 L227 为 14.51 µs。
- 建议处理：摘要改为「anchor-only 探针轮 14.5–29.8 µs；P2 决策配置 32.70 µs；P3 29.98 µs」，并给三条 run 路径。不得把两类轮次写成同一个区间。
- 严重度：中

### R-02 摘要剩余差距与明细不一致，且把墙钟净差与槽位差直接相加

- 文件：[task14e-route1-matrix/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md#L17)
- 行号：L17、L132-L140
- 原文：`基线 ON−OFF ≈ 15.1 s；最好估计仍剩 ~12–13 s`；`ON−OFF ≈ 15.1 − 1.6 ≈ 13.5 s，距 1.745 s 门限仍差 ~11.8 s`；`即使 open 归零仍差 6–8 s`
- 问题类型：未标注口径；C3 / C5
- 原始数据与复算：
  - L132-L133 自己给出 `13.5 − 1.745 = 11.755 s ≈ 11.8 s`，L17 却写 `12–13 s`。
  - L139 的 `6–8 s` 没有公式：`13.5 − 4.9 = 8.6 s`；若再减门限 `8.6 − 1.745 = 6.86 s`。两个口径都未写。
  - `15.1 − 1.6` 是墙钟净差减槽位增量，属于跨口径；L132 标了「假设墙钟与槽位同比例」，但 L17 摘要只剩「最好估计」。
- 建议处理：摘要统一为 `13.5 s`、`距门限 11.8 s`；`6–8 s` 写出公式并标 `[推算]`；`15.1 − 1.6` 标 `[假设]`，不得进入门禁。
- 严重度：中

### R-03 单记录探针增量与父子差相差 3 ms

- 文件：[task14e-route1-matrix/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md#L45)
- 行号：L45
- 原文：`探针 **+0.267 s**`
- 问题类型：子槽不闭环；C8
- 原始数据与复算：增量表为 `−0.706 + 0 + 0.973 − 0.003 = +0.264 s`；父槽 `5,174.2 − 4,910.2 = 264.0 ms`。报告写 `+0.267 s`。
- 建议处理：改为 `+0.264 s`，或直接给未取整的 ns 三元组，避免 3 ms 的口径差。
- 严重度：低

### R-04 基线 15.06 s 是单个 ON 配最慢 OFF，且墙钟只有控制台记录

- 文件：[task14e-route1-matrix/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md#L129)
- 行号：L26-L30、L129
- 原文：`本次 OFF 三次实测 34.38 / 37.36 / 41.54 s`；`基线（P0）ON−OFF 配对：56.60 − 41.54 = 15.06 s`
- 问题类型：单次点估计；C7 / C1
- 原始数据与复算：15.06 用的是 `ON 56.60` 单次减 `OFF 41.54`（三次 OFF 的最大值），不是配对中位，也不是 OFF 均值 37.76。`build/wave4/runs/p0-on|p0-off` 只有 `import.log` 与 `run.cmd`，`import.log` 中没有 `wall_seconds`；墙钟来自 `run-import.ps1` 的 `WAVE3` 控制台输出。
- 建议处理：标为「单对、取最慢 OFF、控制台转录，仅作参考」；基线结论只用 `GN_SLOT_DIAG` 槽位值。若要保留墙钟，需把 harness stdout 落到 run 目录。
- 严重度：中

### R-05 「518k 次 open」实际是 open_at_calls，不是 open_calls

- 文件：[task14e-route1-matrix/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md#L85)
- 行号：L85-L86
- 原文：`16 KB 窗口上限时，wave4 在 2 GB 堆下 OutOfMemoryError（518k 次 open、1.55 GB 页字节、550k 次锚点调用）`
- 问题类型：分母与名词混用；C5
- 原始数据与复算：[p2-anchor-only3/import.log L106](file:///D:/prog/github/ghidra-l1btree/build/wave4/runs/p2-anchor-only3/import.log#L106)：`open_calls=73820`、`open_at_calls=518501`、`anchor_calls=550276`、`bytes=1552493210`。`518k` 对应 `open_at_calls`（Java 侧方向性打开/重锚），不是 `open_calls`。
- 建议处理：改为「open_calls 73,820；open_at_calls 518,501；anchor_calls 550,276」。
- 严重度：中

### R-06 task14e 的墙钟数字没有落盘为原始产物

- 文件：[task14e-route1-matrix/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14e-route1-matrix/report.md#L26)
- 行号：L26-L28、L129
- 原文：`墙钟：build/wave4/run-import.ps1 -Mode on|off 的 WAVE3 秒数，只作参考`
- 问题类型：测量出处丢失；C1
- 原始数据与核验：`build/wave4/runs/p0-on`、`p0-off`、`p1-on`、`p2-on2`、`p3-on` 等目录只有 `import.log`、`run.cmd`。`import.log` 的 `Total Time 18/19 secs` 是分析阶段时间，不是 `WAVE3` 墙钟；目录内没有 `wall_seconds`。本轮唯一保存了 `WAVE3` 行的是 `build/q1-measure.log`，不覆盖 wave4 手工轮。
- 建议处理：在每个 run 目录保存 harness stdout（至少 `WAVE3 ... wall_seconds`），或写 `metrics.json`。在补存之前，所有 wave4 墙钟数字只能标「控制台转录，不可复核」。
- 严重度：中

### R-07 phase0 §9 三个中位列不是可相减口径

- 文件：[task14f-phase0-residual/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14f-phase0-residual/report.md#L183)
- 行号：L183-L198
- 原文：表头 `ON 中位总时长 | OFF 中位总时长 | Δ 中位`
- 问题类型：未标注口径；C5 / C8
- 原始数据与复算：
  - `table.has`：`1,302.972 − 292.943 = 1,010.029`，表列 `1,078.948`。
  - `table.put`：`4,817.958 − 817.686 = 4,000.272`，表列 `3,958.030`。
  - `table.delete`：`168.668 − 31.491 = 137.177`，表列 `129.624`。
  - 原因是 `Δ` 列是「逐对差的中位数」，不是「两个中位数之差」；表头没有说明。
- 建议处理：列名改为 `ON 各对中位 / OFF 各对中位 / 配对差中位`，并加一句「三列不可相减」。
- 严重度：中

### R-08 phase0 §11 的「中位数」行混用求和与中位，且不闭环

- 文件：[task14f-phase0-residual/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14f-phase0-residual/report.md#L242)
- 行号：L242
- 原文：`中位数：可归因 14,478.8 ms，墙钟差 21,201 ms，未归因 6,670.8 ms`
- 问题类型：子槽不闭环 / 口径混用；C5 / C8
- 原始数据与复算：
  - 三对「可归因」为 10,501.9 / 14,853.2 / 14,530.2 ms；其中位数是 **14,530.2**，不是 14,478.8。
  - 14,478.8 是 §9 逐项 `Δ 中位` 的和（已复算为 14,478.806）。
  - `14,478.8 + 6,670.8 = 21,149.6`，与 `21,201` 差 **51.4 ms**；未说明。
- 建议处理：若用逐项和，行名改为「逐项配对差中位之和」，并单列 `51.4 ms` 未归因；若用三对中位，改为 `14,530.2`。
- 严重度：中

### R-09 phase0 的墙钟数字没有落盘为原始产物

- 文件：[task14f-phase0-residual/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task14f-phase0-residual/report.md#L170)
- 行号：L170-L173、L296-L299
- 原文：`49.237 / 60.482 / 55.516 s`、`35.315 / 38.331 / 34.315 s` 等
- 问题类型：测量出处丢失；C1
- 原始数据与核验：`build/wave4/phase0b-*`、`phase0d-*` 等目录只有 `import.log` 与 `run.cmd`；`import.log` 中没有 `wall_seconds`。这些墙钟目前只存在于报告正文。
- 建议处理：与 R-06 同一处理；补存 harness stdout / metrics.json，或把墙钟表标注为不可复核。
- 严重度：中

### R-10 task15 表格「中位数」与正文「Δ中位数」是两个量

- 文件：[task15-phase1-image-store/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task15-phase1-image-store/report.md#L149)
- 行号：L149、L153；L267、L270
- 原文：表格配对差中位 `−0.052`，正文 `|Δ中位数| = 0.008 s`；P2 表格 `−0.001`，正文 `0.014 s`
- 问题类型：未标注口径；C5
- 原始数据与复算：
  - P1：表列 `−0.052` 是三轮配对差 `(−0.034, +2.079, −0.052)` 的中位；`0.008 = 48.371 − 48.379` 是两个中位数之差。
  - P2：表列 `−0.001` 是 `(−1.051, −0.001, +0.023)` 的中位；`0.014 = 47.367 − 47.353`。
- 建议处理：分别命名「配对差中位」与「两个中位数之差」，不要都叫 `Δ中位数`。
- 严重度：中

### R-11 task15 的 0.405/0.377/121,745 没有在报告内可追溯

- 文件：[task15-phase1-image-store/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task15-phase1-image-store/report.md#L155)
- 行号：L155-L157、L253-L254
- 原文：`Phase 0 量到的可移除工作只有 parse 0.405 s + 节点路径 Bm::get_buffer 0.377 s = 0.782 s`；`小于 OFF 组自身极差 121,745 页次`
- 问题类型：未标注出处；C1
- 原始数据与核验：0.405 s、0.377 s 不在本报告的任何表里，也没有指向 task14f 的节号或原始字段；`121,745` 也未给出 OFF 三轮的 `body_copies` 原值。
- 建议处理：补「转引自 task14f-phase0-residual §16/§18 + 具体 import.log 字段」，或把 OFF 三轮 body_copies 列出来。
- 严重度：低

### R-12 把 44.97 GB 的 memcpy 写成「秒级」并宣称与 0.782 s 抵消

- 文件：[task15-phase1-image-store/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task15-phase1-image-store/report.md#L176)
- 行号：L176-L178
- 原文：`P1 用整页 memcpy 换掉了 parse + BufferMgr get/release 记账，两边都是秒级，互相抵消`
- 问题类型：体积当时间 / 未标注假设；C4 / C1
- 原始数据与复算：`image_copy_bytes=44.97 GB` 是字节数（16,384 × 2,744,966），报告没有同路径 memcpy 带宽测量；「秒级」和「互相抵消」都不是实测。与该报告同时承认的 `0.782 s` 相比，若带宽取 10–20 GB/s，44.97 GB 对应 2.2–4.5 s，未必抵消。
- 建议处理：改为「44.97 GB 字节量；本轮未测该路径带宽，不能定价；与 0.782 s 是否抵消未验证」，或删除该判断。若保留，标 `[假设]`。
- 严重度：高

### R-13 task15 的墙钟表没有落盘为原始产物

- 文件：[task15-phase1-image-store/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task15-phase1-image-store/report.md#L144)
- 行号：L144-L149、L262-L267
- 原文：`48.379 / 48.345 …`、`48.418 / 47.367 …`
- 问题类型：测量出处丢失；C1
- 原始数据与核验：`build/wave4/phase1-c-*`、`phase1-w-*` 等 run 目录中有 `import.log`，但没有 `wall_seconds`；`build/q1-measure.log` 只覆盖 q1 轮，不是这两张表。
- 建议处理：同 R-06；或把 P1/P2 墙钟表标为「控制台转录，未落盘」。
- 严重度：中

### R-14 同一 +23.15 CPU 秒先配 2.60 M 再配 3.07 M「engine 调用」

- 文件：[task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md#L202)
- 行号：L202-L203、L491-L492
- 原文：`合计 ≈2.60 M`、`23.15 CPU 秒 ≈ 8.9 µs/次`；`+23.15 CPU 秒，3.07 M 次 engine 调用`
- 问题类型：分母/跨轮混用；C5 / C3
- 原始数据与复算：
  - [diag-on/import.log L230](file:///D:/prog/github/ghidra-l1btree/build/q1-wave/diag-on/import.log#L230)：`engine.open count=908951`。
  - [diag-on/import.log L255](file:///D:/prog/github/ghidra-l1btree/build/q1-wave/diag-on/import.log#L255)：`iter.first count=532733`。
  - §4.1 的 `open≈532,733` 是 `iter.first`，不是 `engine.open`。本轮真实 engine 调用为 `908,951 + 576,150 + 254,165 + 393,359 + 7,703 + 834,767 = 2,975,095 ≈ 2.98 M`。
  - `2.60 M` 是本轮「逻辑操作数」；`3.07 M` 来自 phase0e 另一轮（`build/wave4/phase0e-on1/import.log`，engine.open 914,272）。`23.15 / 2.60 = 8.9`、`/2.98 = 7.8`、`/3.07 = 7.5`。
- 建议处理：把 §4.1 改成「逻辑操作 2.60 M，8.9 µs/逻辑操作；本轮 engine 调用 2.98 M，7.8 µs/engine 调用」；§7 不得用 phase0e 的 3.07 M 配本轮 CPU 秒。
- 严重度：高

### R-15 task16 §4.1 的进程 CPU/IO 数字没有原始轮询产物

- 文件：[task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md#L188)
- 行号：L188-L200
- 原文：`Win32_Process 200 ms 轮询取峰值。1 对，单次。`
- 问题类型：测量出处丢失；C1
- 原始数据与核验：`build/q1-io/iooff1`、`ioon1` 只有 `import.log` 与 `run.cmd`；`build/q1-wave` 下有 `alloc2-*`、`exec-*`、`tcpu-*`，其中 `tcpu-*` 是 JFR `jdk.ThreadCPULoad`，不是进程总 CPU；没有任何 `Win32_Process` 轮询 CSV/JSON。`58.91/82.06`、`148.7→91.4 MB`、`102,711→90,141` 等值无法从现有文件复算。
- 建议处理：补存 200 ms 轮询样本（时间、UserModeTime、KernelModeTime、ReadTransferCount、WriteTransferCount），并在报告里写字段名；在补存前，该表只能标「不可复核」。
- 严重度：高

### R-16 358 MB memcpy 被直接写成「亚秒级」

- 文件：[task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md#L351)
- 行号：L351-L352
- 原文：`按 358 MB 的 memcpy 量级，这部分本身是亚秒级`
- 问题类型：体积当时间；C4
- 原始数据与复算：358.5 MB 是 `body_bytes` 计数；报告没有该路径的 memcpy 带宽。`358.5 MB / 10 GB/s = 35.9 ms`，`/ 1 GB/s = 358 ms`，都「亚秒」，但带宽是假设，未标注。
- 建议处理：改成「358.5 MB 字节量；按 [假设] 1–10 GB/s 估算为 36–359 ms，未实测」，或删除「亚秒级」。
- 严重度：中

### R-17 「慢 7.6 倍」与同报告 2.43/0.16 不符

- 文件：[task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md#L448)
- 行号：L400、L448-L449
- 原文：`全轮 Java BufferMgr 单次 get 是 2.43 µs vs 0.16 µs`；`为什么比 OFF 慢 7.6 倍`
- 问题类型：分母不一致；C5
- 原始数据与复算：`2.43 / 0.16 = 15.2`。若 7.6 的分母是 get+release（约 0.32 µs），报告没有写；两者不能同时成立。
- 建议处理：改为 `15.2 倍（get 对 get）`，或明确写 `7.6 倍 = 2.43 ÷ 0.32（get+release 合计）`。
- 严重度：中

### R-18 task16 分配速率的分母不是表中任何一轮墙钟

- 文件：[task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md#L237)
- 行号：L237
- 原文：`分配速率：OFF 102 MB/s、ON 147 MB/s（按各自墙钟）`
- 问题类型：未标注口径；C5
- 原始数据与复算：`6.997 GB / 47.466 s = 147.4 MB/s`（用的是 CPU/IO 轮），但同报告 §2 的 clean ON 中位是 46.279 s（→151.2 MB/s）。`3.380 GB / 35.245 s = 95.9 MB/s`，`/33.299 s = 101.5 MB/s`；`102 MB/s` 需要约 33.14 s，不在表中。
- 建议处理：写明「ON 用 47.466 s、OFF 用 33.14 s」并给该轮来源；否则按 §2 的 clean 墙钟重算。
- 严重度：低

### R-19 task16 的插桩扰动大小来自未配对的两组运行

- 文件：[task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md#L164)
- 行号：L164-L165
- 原文：`插桩本身对 ON 的抬高（+1.05 s）大于对 OFF（−0.94 s）`
- 问题类型：单次/跨轮推断；C7 / C1
- 原始数据与复算：`+1.05` 是 diag ON 47.325 减 clean ON 中位 46.279；`−0.94` 是 diag OFF 34.310 减 clean OFF 中位 35.245。两组不是配对轮，且 clean 是 3 对中位、diag 是单次。
- 建议处理：标「跨轮非配对推断」，或补一轮 OFF–diag–OFF 对照。不要用它作为精确的插桩成本。
- 严重度：低

### R-20 wave3 的调用分母 2.65 M 不可由任何声明排除集得到，且调用列不闭合

- 文件：[task-14-wave3-diagnostic-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3-diagnostic-report.md#L104)
- 行号：L90-L100、L104
- 原文：`Excluding close/dispose, the other 2.65 M calls carry 861.3 ms of glue (325 ns/call)`
- 问题类型：未标注分母 / 子槽不闭环；C5 / C8
- 原始数据与复算：
  - 表内 calls 列为 `910,921 + 580,408 + 240 + 254,165 + 395,714 + 240 + 910,921 + 10,145 + 7,703 + 255 = 3,070,712`，表内 total 写 `3,070,512`，差 200。
  - 只排除 `close/dispose`（各 240）后是 `3,070,032`；再排除 `iter_close`（910,921）后是 `2,159,111`。两者都不是 `2.65 M`。
  - `861.3 ms / 2.65 M = 325 ns`；若分母是 `2.159 M`，则是 `399 ns`。
- 建议处理：写出「other」的完整排除集并重算分母；同时把 total 与 calls 列的 200 差修平。325 ns 需随分母更新。
- 严重度：高

### R-21 Buffermgr 分解有 394.9 ms 未归因，却被「remaining」表述成闭环

- 文件：[task-14-wave3-diagnostic-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3-diagnostic-report.md#L117)
- 行号：L108-L117
- 原文：`1,067.4 ms (23 %) versus 1,565.1 ms of Rust body (34 %); the remaining 1,630.2 ms are the 172 close/dispose/open downcalls`
- 问题类型：子槽不闭环 / 残余未单列；C8
- 原始数据与复算：`4,657.6 − 1,565.1 − 1,067.4 − 1,630.2 = 394.9 ms`，占 `4,657.6` 的 **8.5%**。`1,630.2` 不是「remaining」，而是 `bm_other_incl` 行；剩下的 394.9 ms 没有被命名。
- 建议处理：加一行 `unattributed (FFI/wrapper) 394.9 ms (8.5%)`，或把 `java_ms − rust_ms − glue` 逐行列出；不得把 `1,630.2` 写成 remaining。
- 严重度：高

### R-22 wave3 的线程 rollup 与 Java 分区表不是同一总体

- 文件：[task-14-wave3-diagnostic-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3-diagnostic-report.md#L121)
- 行号：L121-L123
- 原文：`main thread tablestore 8,244,292 calls / 19.76 s and buffermgr 4,404,388 calls / 4.52 s`
- 问题类型：分母/总体不一致；C5 / C1
- 原始数据与复算：
  - [on3/import.log L237](file:///D:/prog/github/ghidra-l1btree/build/wave3/on3/import.log#L237)：main tablestore `calls=8244292 total_ns=19755170300`（19.755 s），但 Java 分区表 total 是 `19,165.6 ms`；报告又说 analysis 线程再加 0.97 s。`19.755 + 0.97 = 20.725 s`，与 19.166 s 对不上。
  - [on3/import.log L3879](file:///D:/prog/github/ghidra-l1btree/build/wave3/on3/import.log#L3879)：buffermgr main `calls=4407388 total_ns=4524931100`（4.525 s），报告写 `4,404,388`，与原始差 3,000；表 total 4,657.6 ms 也高于 rollup 4,524.9 ms。
  - 结论：分区表是按 slot 取最大值的合成和，不是某个时刻的闭合快照；其 total、19.76 s 和 4.52 s 不能混用为同一父总体。
- 建议处理：明确「表是 max-per-slot 合成值，total 非实测父槽」；补存单次快照；修正 `4,404,388 → 4,407,388`。所有以 19.166 s 为分母的百分比需重算或标为合成分母。
- 严重度：高

### R-23 wave3 把净差与毛时相加，并把 3.1 s 缺口命名为插桩成本

- 文件：[task-14-wave3-diagnostic-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3-diagnostic-report.md#L182)
- 行号：L182
- 原文：`ON−OFF delta 27.215 s versus measured ON-only table+buffermgr time 23.83 s + GC delta 0.30 s = 24.13 s leaves ~3.1 s`
- 问题类型：跨配置相加 / 残余改名；C3 / C8
- 原始数据与复算：
  - `27.215 = 64.529 − 37.314`，是 ON−OFF 净差。
  - `23.83 = 19.166 + 4.658`，是 ON-only 毛时。
  - GC：on3 L219 `gc_time_ms=1144`，off3 L205 `gc_time_ms=847`，差 297 ms。
  - `23.824 + 0.297 = 24.121`，`27.215 − 24.121 = 3.094 s`。
  - 毛时与净差不是同一口径；3.094 s 是「未归因缺口」，不是实测的 instrumentation 成本。
- 建议处理：删除该等式；改为「净差 27.215 s，可对账 24.121 s，未归因 3.094 s；候选：插桩、间接争用、OFF 自身表成本，未拆分」。不得把 3.1 s 写成 instrumentation/contention 的实测值。
- 严重度：高

### R-24 wave3 的 6.47 s 百分比分母写错

- 文件：[task-14-wave3-diagnostic-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3-diagnostic-report.md#L186)
- 行号：L186
- 原文：`≈ 6.47 s (34% of Rust handler time)`
- 问题类型：百分比分母错误；C5 / C9
- 原始数据与复算：`6.47 / 15.829 = 40.9%`；`6.47 / 19.166 = 33.8%`。34% 的分母是 Java 表路径 19.17 s，不是 Rust handler 15.83 s。
- 建议处理：改为 `34% of table path (19.17 s)`，或 `41% of Rust handler time`。
- 严重度：中

### R-25 wave3 的 4.6 s 是 10 ns/次的假设换算

- 文件：[task-14-wave3-diagnostic-report.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-wave3-diagnostic-report.md#L190)
- 行号：L190
- 原文：`At a conservative 10 ns per comparison that is ~4.6 s`
- 问题类型：未标注假设；C1 / C9
- 原始数据与复算：`465 M × 10 ns = 4.65 s`；10 ns 没有实测来源。后续 wave3B 实测 `−3.60 s`，说明该换算只应作为候选。
- 建议处理：标 `[假设] 10 ns/次，未实测`，并补「wave3B 实测 −3.60 s」。不得把 4.6 s 当预测。
- 严重度：中

### R-26 progress 台账转抄了 3.1 s「插桩成本」结论

- 文件：[progress.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/progress.md#L154)
- 行号：L154
- 原文：`Residual ~3.1 s is instrumentation/indirect contention.`
- 问题类型：结论转抄 / 残余改名；C1 / C3 / C8
- 原始数据与复算：与 R-23 同一等式；`3.094 s` 是净差减毛时后的未归因缺口，不是实测插桩成本。该行上方的撤回标注只覆盖 `57.64 GB` 与 `88%`，没有覆盖 3.1 s。
- 建议处理：加注「3.1 s 未归因，由 27.215 − 24.121 得到；不是插桩实测」，并回指 R-23。
- 严重度：中

### R-27 progress 台账保留了已撤回的「一半到三分之二」预测

- 文件：[progress.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/progress.md#L157)
- 行号：L157
- 原文：`Expect roughly half to two-thirds of the 13.76 s`
- 问题类型：单次/假设预测未撤回；C9 / C1
- 原始数据与复算：task14f-methodology-audit §2.6 已撤回该区间；wave3B 实测 import delta 从 `15.675 s` 降到 `12.077 s`，即 `−3.598 s`，占 13.76 s 的 **26.1%**，不是 50–67%。
- 建议处理：加一行「已撤回：实测约 26%（−3.60 s），见 audit §2.6 与 wave3B」。
- 严重度：中

### R-28 progress 台账把非可加的 floor components 并列

- 文件：[progress.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/progress.md#L161)
- 行号：L161
- 原文：`Java glue excluding close/dispose 861 ms, lock waits 1.20 s, Rust release copy 0.69 s`
- 问题类型：跨配置/非可加并列；C3 / C8
- 原始数据与复算：861 ms 是 Java 表路径 glue 扣除 close/dispose 后的值；1.20 s 是锁等待，报告另一处说明它「included in handler totals above」；0.69 s 是 Rust release body。三者来自不同槽层级，不能相加成 floor。
- 建议处理：改成「三项均为非可加事实，各自口径如下」，并引用 audit §3；不要用它们合成一个下限。
- 严重度：中

## 4. 已抽查且未发现新问题的报告

以下报告的原始数据与算术一致，且对单次/诊断性质有明确标注，本轮回查不新增问题：

- **wave1**：G6 `metrics.json` 的 `33.245/33.271`、`18.146/17.168` 与报告一致；JFR `52.427/33.233`、`53.502/33.247` 与 `profile-summary.json` 一致。报告明确 `diagnosticOnly=true`、`jfrUsedForAcceptance=false`，并说明单次前后不能建立因果。
- **wave2**：`metrics.json` 的 `39.314/39.281`、`20.193/17.138` 与报告一致；JFR `51.533/47.376`、`34.318/32.301` 与 summary 一致。报告主动指出 OFF 对照漂移 2.017 s，单次 2 轮不能分离噪声。
- **wave3B**：报告没有把预期收益写成实测收益；明确「diagnostic report remains justification for expected gain, not measured one」。
- **alloc**：`31.222/32.247`、`49.359/54.416`、`17.163/17.153`、`18.143/18.173` 与 metrics 一致；历史基线比较标为「仅为描述，不构成因果结论」。
- **plane**：`32.255/32.742`、`17.165/17.169` 与 metrics 一致；报告明确 G6 仍为 RED，且未做 post-change JFR，不宣称分配下降。
- **task14f-methodology-audit**：对「体积不能定价」「单次不能作结论」「残余不改名」等给出了明确标注；本轮回查未发现新的口径问题，可作为本清单的参考实现。

## 5. 系统性问题与建议

1. **墙钟落盘缺失（R-06/R-09/R-13）**：wave4 的手工轮把 `WAVE3` 只打到控制台，run 目录只有 `import.log`/`run.cmd`。建议统一在每个 run 目录保存 `harness.stdout`，或在 `metrics.json` 增加 `wall_seconds`。在此之前，所有 wave4 墙钟数字只能作「转录值」。
2. **合成 total 被当成父槽（R-20/R-22）**：wave3 的 per-slot 最大值表与线程 rollup 不是同一总体，却共用「total」这个词。建议区分 `snapshot_total` 与 `max_per_slot_sum`，所有百分比绑定到明确分母。
3. **CPU/IO 轮询未落盘（R-15）**：task16 把该表称为「最硬的一条事实」，但 `build/q1-io` 没有轮询样本。建议补存后重发该节。
4. **「残余」仍被命名（R-21/R-23/R-26）**：wave3 的 394.9 ms 与 3.1 s 都还没有独立测量，却已进入 `progress.md` 的结论句。建议在清单层面执行 C8 红线：残余只能叫「未归因」。

## 6. 复核记录

- 本文件只新增，未修改任何已有报告正文。
- 所有行号基于 2026-12-02 当前工作区文件；若报告作者随后编辑，行号可能漂移。
- 建议处理由报告作者执行；本文件不代替修复。
