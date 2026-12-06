# 消费者迁移设计：把 Java 侧最热循环搬进 Rust 能拿走多少秒

日期：2026-12-02  
性质：**只写文档，不改代码**。回答“搬消费者能拿走多少秒、要动哪里、最小可证伪原型是什么”。  
定位：本稿是 `window-abi-plan.md` §5 **P3（搬一个热消费者循环进 Rust）** 的消费者侧展开。P3 在窗口方案里是“**不为门禁**”的条件项。  
治理：本稿直接复用 `evidence/PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md` 的 C1–C9 与数字标签，不另立清单。

> **与窗口 ABI 方案的冲突（必须先裁决）**：窗口方案 §3.3 的结论是 **1.745 s 不可达**——把 native 4.08 + Java 非 native 4.27 + GC 0.83 共 9.18 s 全去掉，Δ 仍 ≥ **2.90 s**，差 **1.16 s**；§5 P3 明确“只有 P0–P2 实测能把残差压到 1.745 s 以下才启动，否则不启动”。  
> 因此本稿不能把 P3 无条件写成主线：  
> - **若门禁仍是 1.745 s**：P3 不授权，本稿只作设计与原型预案；  
> - **若门禁被显式重定义/豁免**：P3 可作为“绝对秒数/架构”主线，但它**不产生新收益**——本稿的 2.3–4.2 s 已包含在窗口方案的 9.18 s 内，不是额外 2.3–4.2 s。  
> 本稿不替用户做这个裁决；裁决前按“P3 不启动”执行。

> **更新（DA65）**：本块的数值前提已作废。G6 门禁自 2026-12-06 起为 **cycle ≤6.0 s / ≤10 %**
> （DA65；权威说明见 `docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），不再是 1.745 s / ≤+2.1 s / ≤5 %；
> DA65 同时作废旧门限与据此下的「本轮 G6 认证：未通过」判定。因此上面「**1.745 s 不可达**」（`:8`）
> 与「**若门禁仍是 1.745 s**：P3 不授权」（`:10`）只作**历史引述**保留，不能再当现行授权条件：
> 按新口径 2.90 s 的外推残差本身落在 6.0 s 之内，旧门禁不再是 P3 的否决依据。
> **P3 是否启动不由 DA65 裁决**——DA65 只改门禁数值，未授权 P3；本稿「P3 不启动」的结论此处不改，另行裁决。
> 原文保留以便取证。

---

## 0. 报告封面（C1 必填）

| 字段 | 内容 |
|---|---|
| 报告路径 | `docs/programdb/design/consumer-migration-plan.md` |
| 测量日期与时间窗口 | 未新增测量。引用产物：窗口方案 §3.1 的 JFR 慢配对（12.082）；task16（2026-12-01 三对，仅取每 op 单价）；task14f 审计（仅用于 12.08 对账） |
| 代码版本 | 当前 worktree `ghidra-l1btree`，HEAD `0f1893d6a0`；源码行号以本 worktree 为准 |
| 配置开关 | 当前默认：`nativeTable/nativeBufferMgr/nativeManaged=true`、`windowRead=true`、`session=false`、`recordView=false`、`txnPin=false`、`inplaceReverse/anchoredOpen/rangeProbe=false` |
| harness 与命令 | 引用 `docs/programdb/tools/run-l1-btree-g6.ps1`；语料 WinHelloCPP.exe，110,592 B，SHA256 `7A98…8202` |
| 进程/JVM 参数 | task16：`-Xmx2g`，无 JFR；窗口方案 §3.1：JFR 慢配对（原始产物不在本 worktree） |
| 每对原始值 | 引用 task16 三对 + 窗口方案 §3.1 的 JFR 慢配对；不新增 |
| OFF–OFF 离散度 | 1.980 s（task16 §0 第 3 条，`[直接]`） |
| 作者/复核人 | 设计稿作者；**待复核**，本稿不代替评审 |

数字标签：`[直接]` 原始计数器/日志直接读出；`[推算]` 由原始值经公式得到；`[假设]` 含未实测单价、比例或替代成本。`[假设]` 不进入收益或门禁。

---

## 0.1 C1–C9 检查表（先判可用性）

| 检查项 | 结果 | 证据定位 | 影响 |
|---|---|---|---|
| C1 测量出处可追溯 | **部分通过** | `window-abi-plan.md` 已落仓库，§3.1 给出 12.082 的闭式（4.08+0.83+0.32+6.85）；但原始 JFR/ThreadCPULoad 产物仍不在本 worktree | 12.08 分解以窗口方案为准；per-op 单价仍用 task16 |
| C2 插桩槽名与调用路径归属 | **不通过** | 4.08 native / 4.27 Java 的归属在窗口方案里是汇总值，未按 Java→FFI→Rust 路径逐项复核；task16 槽位有路径，但属于另一配置 | 同上 |
| C3 跨配置、跨轮不可相加 | **部分通过** | 窗口方案闭式 `4.08+0.83+0.32+6.85=12.08`；`4.27` 已包含在 `6.85` 内，**不能再加一次**；task16 槽位属于 13.015 s 的 diag 对 | 禁止 `4.08+4.27+0.83+6.85` 相加 |
| C4 体积、字节、计数不是时间 | **通过** | 本稿不把 358 MB / 3.6 GB / 44.97 GB 换算成秒；只作体积引用 | — |
| C5 分母与单位一致 | **部分通过** | 12.08 是 JFR 慢配对墙钟差；4.27 是 Java 主线程非 native，含在 6.85 内；task16 计数与 12.08 不是同一轮 | 所有 per-op 单价只用于量级，不用于门禁 |
| C6 热路径内联计时扰动 | **通过** | 本稿不新增插桩；task16 diag 轮的绝对值明确不作收益依据 | — |
| C7 单次、单对点估计 | **不通过** | 12.08 来自一轮 JFR 慢配对，不是 3×OFF/3×ON；窗口方案 §4.1 要求同轮交替 ≥5 次，本轮未做 | 12.08 只作现象 |
| C8 子槽闭环与残余不改名 | **部分通过** | 6.85 在窗口方案里已闭式为 `12.082−0.32−4.08−0.83`；但其中 2.58 仍未定价 | 6.85 中 4.27 是已测 Java CPU，2.58 才是真未归因 |
| C9 百分比、上限与替代成本 | **不通过** | 部分行只算 remove，未算 add；key-window 的 add 是 `[假设]` | 排序只用“可去掉区间”，不写成达标承诺 |

**结论行：窗口方案已闭合 12.08 的算术；本稿仍有 C2/C7/C9 不通过（路径归属、配对次数、add 未测），所以收益只作候选，不作门禁。**  
本稿给出的是“设计 + 量级模型 + 可证伪原型”，不是“已经能省 N 秒”的实测收益。

---

## 1. 输入与口径对账（必须先解决）

### 1.1 当前归因（窗口方案 §3.1）

| 项 | 数值 | 标签 | 说明 |
|---|---:|---|---|
| ON−OFF 墙钟差 | 12.082 s | `[直接]` | 窗口方案 §3.1（JFR 慢配对），与 task14f 审计 `Δ≈12.08 s` 对得上 |
| native | 4.08 s | `[直接]` | 窗口方案 §3.1（JFR native 总桶） |
| Java 主线程 CPU Δ | 8.35 s | `[直接]` | 窗口方案 §3.1（ThreadCPULoad）；其中 native 4.08，非 native 4.27 |
| Java 主线程非 native | 4.27 s | `[推算]` | `=8.35−4.08`；**含在 6.85 内，不是与 6.85 并列的第四项** |
| GC | 0.83 s | `[直接]` | 窗口方案 §3.1；task16 旧值 +0.39 s 是另一轮 |
| 其它命名项 | 0.32 s | `[直接]` | 窗口方案 §3.1 的闭式项；该表未单列名称 |
| 未归因 | 6.85 s | `[推算]` 的残差 | `=12.082−0.32−4.08−0.83`；其中 4.27 Java 非 native + 2.58 真未定价 |

### 1.2 闭式：四项不能相加，4.27 已含在 6.85 里

窗口方案 §3.1 给出的闭式（本稿以此为准）：

```
native            4.08
GC                0.83
其它命名          0.32
残差              6.85   = 12.082 − 0.32 − 4.08 − 0.83
--------------------------
合计             12.082
残差 6.85 内部  = Java 非 native 4.27 + 真未定价 2.58
```

所以：

- `4.08 + 4.27 + 0.83 + 6.85 = 16.03` 是**重复计入了 4.27**；4.27 已经在 6.85 内。
- 窗口方案 §3.2 把 `4.08 + 4.27 + 0.83 = 9.18` 全部去掉后，剩余 **2.90 s** `= 0.32 + 2.58`；门禁 1.745 s 还差 **1.16 s**。
- 窗口方案 §3.3 把这 1.16 s 归到“6.85 残差”；精确地说，去掉 4.27 之后剩下的可动项是 **2.90 s（0.32 + 2.58）**，1.16 s 必须从这 2.90 s 里出，不是从整个 6.85 里出。
- 2.58 s 是**真未定价**；本稿不把它拆成 JIT、调度等真实类别（C8），只把它当“候选池上限”。

> **更新（DA65）**：上面「门禁 1.745 s 还差 **1.16 s**」（`:84`）是旧门禁下的算式，作历史引述保留。
> 现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。2.90 s 与 1.16 s 作为**测量/外推事实**仍然有效，
> 但不再表示「距门禁的缺口」。

### 1.3 12.082 以窗口方案 §3.1 为准；task16 只提供每 op 单价

12.082 的分解以窗口方案 §3.1 为准；task16 的 diag 对（墙钟 13.015 s，槽位 10,671 ms；干净对 11.034 s，覆盖 97%）只用来取**每 op 单价**，且属于另一配置。因此：

- 用 task16 的 **每 op 单价 × 计数** 做量级模型：允许，标 `[推算]`。
- 用 task16 的槽位总和直接当 12.082 的分解：**不允许**（C3）。
- 用窗口方案 §3.2 的 9.18 s / 2.90 s 做收益边界：允许，标 `[直接]`（窗口方案自述为“已测”）。

P0 的具体计数器、插点、输出格式、8.35/12.082 双父数对账与键迭代占比算法，见 **`p0-slot-tree-measurement-plan.md`**；本稿不重复。该方案已就绪，等窗口方案 P1 配对测量结束后执行。

### 1.4 与 `window-abi-plan.md` 的 Phase 对齐

`window-abi-plan.md` 已落仓库，Phase 定义如下（本稿不再自造编号）：

| Phase | 内容 | 出口/停车 |
|---|---|---|
| **P0** | 给 Java 侧逐记录成本定价（encode、堆→native 拷贝、decode+DBRecord、迭代器数组、FFM 进出） | 覆盖主线程 CPU ≥95%，子项之和与父项差 <5%；**若 Java 侧逐记录合计 <1.0 s → 停** |
| **P1** | 只读游标 + 64 KiB 租约窗口；Java 迭代器改用窗口，仍逐条 decode | 每 1k 条 crossing 降 ≥8×；指纹/字节不变；同轮配对 Δ 下降 > OFF 极差，且按 §3.2 单价外推 ≥1.745 s；否则停 |
| **P2** | 批量写 + 叶内合并（`gn_put_batch`，旧值随带回） | put 阶段 −50%；undo/redo/指纹全过；外推下限仍 >1.745 s 则停 |
| **P3** | 搬一个热消费者循环进 Rust（**不为门禁**） | **只有 P0–P2 实测能把残差压到 1.745 s 以下才启动**；否则不启动 |

> **更新（DA65）**：上表 P1/P2/P3 三行里的 `1.745 s` 都是**旧门禁**数值，作历史引述保留：
> `:105`「按 §3.2 单价外推 ≥1.745 s」、`:106`「外推下限仍 >1.745 s 则停」、
> `:107`「**只有 P0–P2 实测能把残差压到 1.745 s 以下才启动**；否则不启动」。
> 现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。这三行的**数值门槛**按 6.0 s / 10 % 重读；
> 但 **P3 的授权与否不由 DA65 给出**（DA65 只改门禁数值），见下一条「更新（DA65）」注。

**本稿的原型 = 窗口方案 P3 的第一个消费者。** 因此：P0 是前置定价，P1 是键窗口的载体，P2 不是键只读的硬前置（但仍在窗口方案主线上），P3 的启动权取决于 P0–P2 的外推结果——当前窗口方案 §3.3 已给出 **2.90 s > 1.745 s**，所以按原文 P3 **不启动**。

> **更新（DA65）**：上段句尾「当前窗口方案 §3.3 已给出 **2.90 s > 1.745 s**，所以按原文 P3 **不启动**」的比较基准是旧门禁。
> 现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。按新口径 2.90 s 不再越界，故「不启动」已不能由门禁数值推出；
> 该结论未被 DA65 授权变更，原文保留、待单独裁决（见 §7 第 4 条）。

窗口方案与 `endgame-storage-record-access-plan.md`、`g6-target-engine-budget.md`、DA62/DA63 的关系保持不变；本稿只做 P3 的消费者侧展开。

---

## 2. 候选消费者排序（按可去掉秒数）

### 2.1 口径

- **现状每条成本**：优先用 task16 的 ON gross 与 Δ（`[直接]` 槽位 ÷ `[直接]` 计数 = `[推算]` 单价）；不是当前 12.08 的实测。
- **搬走后还剩什么**：Rust 侧仍要做的树下降、页解析、窗口拼装；Java 侧仍要保留的公开 API 物化。
- **可去掉**：`N × c_remove − M × c_add`；`c_add` 未实测时标 `[假设]`。
- **不重复计数**：`每查询重建游标` 是 `迭代器 open` 的子项；`buffer.get+release` 是 put/索引的 manager 项。三者不得相加。

### 2.2 总表（task16 槽位，`[直接]` 总量；单价 `[推算]`）

| # | 消费者 | 现状每条成本 | 计数 | 现状 Δ 总量 | 搬走后 Rust 保留 | 搬走后 Java 保留 | 可去掉（净，含 add） | 依赖 | 语义风险 |
|---|---|---|---:|---:|---|---|---|---|---|
| R1 | **键迭代** `NativeLongKeyIterator` → `AddressKeyIterator` | open 3.06 µs + step 2.35 µs + self/decode 0.19 µs | 532,733 open / 834,767 step | **3,472.5 ms** | 树下降、叶内定位、键窗口填充 | `long[]` 窗口循环；`Address` 构造 | **1.4–2.9 s**（按键迭代占比 50–100%，`[推算]`） | 需要一个键窗口游标入口；不需要 manager | **低**（只返回 long，无 DBRecord） |
| R2 | **记录迭代** `NativeRecordIterator` → `AddressKeyRecordIterator` | 同上（含 body 组装 + decodePage） | 同上（与 R1 共享计数） | 同上（与 R1 不独立） | 树下降、body 拷贝、窗口拼装 | `DBRecord` 物化（API 要求）；可变记录 | **0.25–0.60 s**（self/decode/页数组，`[推算]`） | 窗口 ABI；不能去掉 DBRecord | **中**（可变记录、iterator.delete） |
| R3 | **put 编码与落地拷贝** `Table.putRecord` → `putNativeRecord` | 14.90 µs gross / 11.66 µs Δ per root put | 254,165 root put | **2,963.6 ms** | engine 5.68 µs（下降/节点变更/脏还）+ COW 0.3 µs | 索引回调 `inserted/updated/deletedRecord` | **0.40–0.60 s**（边界税 0.31 s + upcall 批量化 0.1–0.3 s，`[推算]`） | 批量化 put；索引 manager 另算 | **高**（旧记录是 Rust→Java upcall；索引表是 Java Table） |
| R4 | **get 解码与 createRecord** `Table.getRecord` → `storage.get` | 4.46 µs gross / 2.79 µs Δ per get | 462,428 | **1,291.2 ms** | 下降、body 拷贝 | `DBRecordCodec.decode` + `schema.createRecord` | **0.15–0.38 s**（decode 0.146 s + glue `[假设]` 0.23 s）；只读标量消费者可达 **1.1 s** | 需要标量/字段级入口 | **中**（可写记录不能降级为标量） |
| R5 | **has** `Table.hasRecord` → `storage.has` | 2.09 µs gross / 1.43 µs Δ | 393,359 | **561.7 ms** | 下降、存在性判断 | boolean 返回 | **0.36 s**（Rust 存在性 ~0.5 µs，`[假设]`） | 无 | **低** |
| R6 | **每查询重建游标**（open） | 3.06 µs gross / 2.90 µs Δ | 532,733 | **1,543 ms** | 游标句柄、跨窗口位置 | 查询级循环 | **1.3–1.5 s**（仅当会话游标常驻） | 窗口方案 P1；**是 R1 的子项，不另加** | **低** |
| R7 | **索引/非 native 表 Java BufferMgr** | 2.40 µs/op | ≈811k | **1,947.0 ms** | Rust Bm 取还 ~0.16 µs/op（OFF 实测） | 索引维护 | **0.89–1.06 s**（换 Bm + 事务 pin，`[推算]`） | 必须 manager/adapter 一起搬 | **高** |
| R8 | **getRecordAt 记录视图** | 3 次 crossing/记录 | 少量 | **134.8 ms** | 视图定位、借出地址 | `DBRecordCodec.decode` | **<0.1 s** | 会话 + 视图 | 中 |
| R9 | **delete/close/misc** | — | 7,703 delete | **≈300 ms** | — | — | <0.1 s | — | 低 |

### 2.3 排序结果（两个口径分开）

**口径 A：只加“消费者级窄入口”，不做完整会话/事务 pin、不动 manager、不改公开语义**

| 排名 | 消费者 | 可去掉（净） | 标签 |
|---:|---|---:|---|
| 1 | R1 键迭代（键窗口游标） | **1.4–2.9 s**（键迭代占比 50–100%） | `[推算]` + 占比 `[假设]` |
| 2 | R3 put 边界税 + upcall 批量化 | **0.40–0.60 s** | `[推算]` |
| 3 | R5 has | **0.36 s** | `[假设]` 的 Rust 单价 |
| 4 | R4 get decode/glue | **0.15–0.38 s** | `[推算]` |
| — | R2 记录迭代（仅 self/decode/页数组） | 0.25–0.60 s | 与 R1 共享计数，**不另加** |

口径 A 合计：**2.3–4.2 s**。  
其中“键迭代”是最大单项，也是最安全的（只返回 long）；它的区间宽度完全由“键迭代占全部 iterator open 的比例”决定，该比例**未实测**。R1 的 1.0 µs 打开残差、0.15 µs step 残差、0.1 µs/key 的 Java 窗口消费均为 `[假设]`，不是实测单价。

**口径 B：放进窗口方案 §3.2 的 9.18 s 里看（不是新增）**

| 窗口方案项 | 值 | 与本稿的关系 |
|---|---:|---|
| native | 4.08 s | R1 的 iterator/get native 桶、R3 的 put native 桶都在里面 |
| Java 非 native | 4.27 s | R1/R2 的 decode/iterator 帧、R3/R4/R5 的 Java 胶水都在里面 |
| GC | 0.83 s | 迭代器/DBRecord 分配驱动的增量 |
| **合计可去上限** | **9.18 s** | 口径 A 的 2.3–4.2 s 是这 9.18 s 的**消费者侧子集** |

- 不能把口径 A 的 2.3–4.2 s 再加到 9.18 s 上：R1 的 1.4–2.9 s、R3 的 0.4–0.6 s、R4/R5 的 0.5–0.7 s 都是 9.18 s 里的同一批 native/Java 时间。
- 窗口方案 §3.2 的结论：9.18 s 全去掉后 Δ ≥ **2.90 s**；门禁 1.745 s 还差 **1.16 s**。
- phase0 的 L1′ / DA63 的 0.68–1.20 s 是另一个预算模型；本稿不再把它当“L1′ 之外的净增”，也不与窗口方案的 9.18 s 相加。

> **更新（DA65）**：上面「门禁 1.745 s 还差 **1.16 s**」（`:163`）中的 1.745 s 是旧门禁。
> 现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。2.90 s 仍作测量/外推事实保留，但不再表示距门禁的缺口。

### 2.4 结论：能拿走多少秒

1. **绝对秒数**：消费者侧可去掉 **2.3–4.2 s** `[推算]`；但它是窗口方案 9.18 s 的**子集**，不是额外收益。主变量是键迭代占比：50% 时约 2.3–2.8 s，100% 时约 3.8–4.2 s。
2. **门禁**：即使把 9.18 s 全去掉，Δ 仍 ≥ **2.90 s**；差 **1.16 s**。消费者迁移不能单独把 1.745 s 做成。
3. **1.16 s 的来源**：只能从剩余 2.90 s（其它命名 0.32 + 真未定价 2.58）里出；2.58 没有可测的可去除份额；本稿的可信 JIT 份额只有 0.2–0.5 s（见 §3），缺口 **0.66–0.96 s** → 按窗口方案 §3.3：**不可达**。
4. **裁决**：门禁仍是 1.745 s → P3 不启动；门禁被显式重定义/豁免 → P3 可作绝对秒数/架构主线，但仍不算新收益。
5. 实测锚点：窗口方案 §3.1 的 12.082 / 4.08 / 0.83 / 6.85（JFR 慢配对）；task16 的 Java codec/glue **0.95 s**（另一轮，仅约束 Java 侧可被拿掉的总量）。

> **更新（DA65）**：本节第 2 条（`:169`「消费者迁移不能单独把 1.745 s 做成」）与第 4 条
> （`:171`「门禁仍是 1.745 s → P3 不启动；门禁被显式重定义/豁免 → P3 可作绝对秒数/架构主线」）
> 引用的 1.745 s 是旧门禁，作历史引述保留。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；
> 权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。
> 按新口径 2.90 s 的外推残差已落在 6.0 s 内，第 2 条不再构成否证；第 4 条的分支条件按 6.0 s / 10 % 重读，
> 且 **P3 授权未由 DA65 裁决**——DA65 只改门禁数值，不改 P3 的启动权。

---

## 3. 6.85 s 为什么会随 Java 代码变小（JIT 增量）

### 3.1 机理

当前 ON 侧多出来的 Java 代码，不只是“多做一点业务”，而是**多出一整层适配代码**：

- `NativeRecordIterator.hasNext/next/advance/openAt/fetchPage/decodePage/decode`（`NativeTableStorage.java:2017-2795`）；
- `NativeLongKeyIterator.next`：为了返回一个 long，先物化一个 `DBRecord` 再丢掉 body（`Table.java:3261-3267`）；
- `DBRecordCodec.decode` → `schema.createRecord(key)` + `record.read(buf)`（`DBRecordCodec.java:143-161`）；
- FFM 的 `MethodHandle` 适配器、`MemorySegment.copy`、`Arena`/scratch 访问；
- put 的 Rust→Java upcall：`oldRecordStub`（`NativeTableStorage.java:911-933`）与每次 indexed put 新建的 `Arena.ofConfined()` + `upcallStub`（`:1306-1315`）。

**先拆 6.85，它不是一个纯 JIT 池。** 窗口方案 §3.1 的闭式是 `6.85 = 12.082 − 0.32 − 4.08 − 0.83`；而 Java 主线程 CPU Δ 是 8.35，其中 native 4.08，非 native 4.27。这个 **4.27 就在 6.85 里**。所以：

```
6.85 = 4.27 已测 Java 非 native + 2.58 真未定价
```

这些 Java 方法会被 JIT 在测量窗口内编译；编译线程的 CPU 计入进程，却不落在任何命名槽位里。采样落在“JIT 之后的 Java 帧”和 `jvm.dll`（FFM 适配器/跳板）上，正是这部分。

**减少 Java 代码时，6.85 会变小**，因为：

1. **4.27 这部分**（已测 Java CPU）会随每记录 Java 帧、decode、DBRecord 物化一起缩小——但它在窗口方案 §3.2 里已经计入 9.18 s，**不是额外收益**；
2. **2.58 里的 JIT 增量**会随方法数、内联点、FFM 适配器类型减少而缩小；
3. 分配点减少（DBRecord、字段对象、页 `byte[]`），GC 的并发线程与 promotion 压力下降；
4. 去优化/重编译的概率下降。

### 3.2 为什么它不是可任意切分的池子

1. **6.85 里 4.27 是已测 Java CPU，不是未归因**（C8）。真正可动的只有 2.58；把 6.85 整体当 JIT 池会高估 2.6 倍。
2. **4.27 不能再与 6.85 相加**（C3/C5）。`4.08+4.27+0.83+6.85=16.03` 的错误就在这里。
3. **JIT 成本主要是固定/预热成本**，不随记录数线性增长；前 N 条记录付掉，后面不再付。用“每记录单价”去乘记录数会高估。
4. **一部分只是搬家，不是消失**。Rust 仍要下降、解析、拼窗口；crossing 仍在，只是变粗。
5. **去优化会让它非单调**：代码变少不保证编译 CPU 单调下降。

### 3.3 可信的可去掉份额

| 口径 | 数值 | 标签 | 依据 |
|---|---:|---|---|
| 6.85 内部的 Java 非 native | **4.27 s** | `[推算]` | `8.35−4.08`；已计入窗口方案 9.18 s |
| 6.85 内部真未定价 | **2.58 s** | `[推算]` | `6.85−4.27`；唯一可动池 |
| task16 可归因的 Java codec/glue 里可拿掉 | 0.29–0.48 s | `[推算]` | task16 0.95 s × 30–50%；**已含在 9.18 s 内**；4.27 的其余部分在 task16 里没有逐项定价（C1/C2 不通过），本稿不估 |
| JIT 增量可从 2.58 里拿掉 | **0.2–0.5 s** | `[假设/推算]` | 方法数/适配器数减少；**本仓库未测 `jdk.CompilerStatistics`** |
| 门禁还差 | **1.16 s** | `[直接]` | `2.90−1.745` |
| 可信 JIT 份额与门禁缺口 | **0.66–0.96 s** | `[推算]` | `1.16 − (0.2–0.5)` |

> **更新（DA65）**：上表「门禁还差 / `2.90−1.745`」（`:219`）与「可信 JIT 份额与门禁缺口」（`:220`）
> 两行的「门禁」都指旧门禁 1.745 s，作历史引述保留。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；
> 权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。
> 按新口径 2.90 s < 6.0 s，旧口径的 1.16 s「缺口」不再存在；1.16 s 与 0.66–0.96 s 只作旧口径下的历史算式。

**结论**：6.85 会随 Java 代码减少而变小，但其中 4.27 已在 9.18 s 里；真正额外的 JIT 份额只有 0.2–0.5 s，补不上 1.16 s 的缺口。

**不能接受的写法**：`6.85 × 50% = 3.4 s`（把 4.27 再算一次，并把 2.58 当纯 JIT）；也不能用 `0.95 × 100%` 当“6.85 可去掉”，因为 0.95 是 task16 另一轮的 Java codec/glue，不是 6.85 的子集。

---

## 4. 语义风险：哪些必须连 manager/adapter 一起动

### 4.1 可以在不改公开语义的前提下搬（A 类）

| 消费者 | 为什么安全 | 需要的新入口 |
|---|---|---|
| 键迭代 `AddressKeyIterator` → `longKeyIterator` | 只返回 `long`，不暴露 `DBRecord`；调用方本来就是 `DBLongIterator` | 键窗口/键游标 |
| `hasRecord` 存在性判断 | 只返回 boolean | 粗粒度存在性入口 |
| 只读标量 get（调用方只读一个字段，不 put 回去） | 可以用 `get_field(key)` 返回标量；不物化 `DBRecord` | 标量/字段入口 |
| 只读范围扫描（只要 key 集合/区间） | 可以用键窗口或区间压缩 | 键窗口/区间入口 |

### 4.2 必须连 manager/adapter 一起动（B 类）

| 项 | 为什么不能只搬循环 | 必须一起动的东西 |
|---|---|---|
| `put` + 二级索引 | `insertedRecord/updatedRecord/deletedRecord`（`Table.java:418/434/454`）更新 Java `IndexTable`；旧记录观察者是 Rust→Java upcall（`NativeTableStorage.java:911-933`） | 索引表维护、`IndexTable`、旧记录回调、`BufferMgr`；否则索引会与主表不一致 |
| 索引/非 native 表 `BufferMgr` | 1.95 s 的 Java Bm 是 manager 成本，不是消费者循环 | `JavaBufferMgr`/`BufferMgr`、页缓存、事务 pin；单独搬循环不会让它消失 |
| 通用 `RecordIterator` | 返回可变 `DBRecord`，支持 `delete()`；调用方可能改字段再 put | `DBRecord` 语义、事务边界、iterator 注册/释放 |
| `getRecordAt` 记录视图 | 视图生命周期绑定会话 epoch；写/undo/redo 会使视图失效 | 会话句柄、视图释放、invalidate 语义 |

### 4.3 不能搬 / 只能留门面（C 类）

- 公开 `Table` / `DBRecord` / `Field` / `RecordIterator` 的 API 形状；
- undo/redo/checkpoint/save 的语义（消费者迁移不能绕过 before-image 与版本盖章）；
- 任何“Rust 逐条回调 Java 业务逻辑”的设计（会把 upcall 加回来，违背窗口 ABI 的“每窗口一次 crossing”）。

### 4.4 关键代码位置（要动的地方）

**Rust**

- `native/ghidra-native/include/ghidra_native_db.h`：按窗口方案 §2.1 落 `gn_cursor_open/next/close`；键模式作为同一族的一个 mode，**不新立 `gn_session_key_cursor_*`**；
- `native/ghidra-native/src/db/ffi_table.rs`：实现 `gn_cursor_*`，复用现有 `gn_table_read_window` / `gn_session_read_at` 的页解析；
- `native/ghidra-native/src/db/btree/cursor.rs`：窗口方案 §2.3 的游标状态（叶 id、槽位、page_version、generation、last key）；键模式只取 key，不拼 body；
- `native/ghidra-native/src/db/btree/engine.rs`：叶内键推进、跨叶续游标。

**Java**

- `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java`：新增 `keyIterator`/键窗口包装；`NativeRecordIterator` 保持原路径作为回退；
- `Ghidra/Framework/DB/src/main/java/db/TableStorage.java`：新增默认方法（或抽象方法）；
- `Ghidra/Framework/DB/src/main/java/db/Table.java`：`longKeyIterator`（L2458-2512）在 native 时走键入口；`NativeLongKeyIterator`（L3222-3270）不再 `DBRecord` 物化；
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressKeyIterator.java`：不改构造语义，只在底层换键迭代器；`hasNext/next`（L258-323）保持；
- 首个调用点（见 §5.3）。

**构建/开关**

- DLL 与 JAR 成对发布；新符号缺失时回退 HEAD；
- 新开关默认 `false`，与 `windowRead/session/recordView/txnPin` 独立可回退；
- 不改页格式、记录编码、公开 API；
- `gn_put_batch` 属窗口方案 P2，不在本原型范围。

---

## 5. 最小可证伪原型：键迭代（R1）

### 5.1 为什么选它

- 它是排序第一的单项（R1），且是**语义最安全**的：只返回 `long`，不碰 `DBRecord`。
- 当前实现有一个明确的浪费：`NativeLongKeyIterator.next()` 为了返回 key，先物化完整 `DBRecord` 再丢掉 body（`Table.java:3261-3267`）；`AddressKeyIterator` 的每个 `longKeyIterator` 都走这条路径。
- 收益可以被精确证伪：键序列必须逐字节相同；分配必须为 0；crossing 必须从 O(记录) 降到 O(窗口)。

### 5.2 形态

**新 C ABI：直接复用窗口方案 §2.1 的 `gn_cursor_*`，键模式作为其一个 mode**

```c
/* 窗口方案 §2.1；键模式复用同一族，不另立 gn_session_key_cursor_*。 */
i32 gn_cursor_open(u64 session, i64 min_key, i64 max_key, i64 start_key,
                   u8 direction, u64* out_cursor);
i32 gn_cursor_next(u64 cursor, u8* out_buf, i32 cap,
                   i32* out_used, i32* out_count, u8* out_flags, u64* out_seq);
i32 gn_cursor_close(u64 cursor);
```

- 键模式：同一窗口包络（`header` + `entry = [key i64][body_len u32][body]`），令 `body_len=0`；**不复制 body、不组装 body 索引**。
- **范围注意**：窗口方案 P1 只做通用只读游标 + 64 KiB 窗口，**仍逐条 decode**；本节的“键模式（body_len=0、不物化 DBRecord）”属于 P3 的消费者改造。若把它提前到 P1，是扩大 P1 范围，需单独授权。
- 边界语义：`inclusive`/before-after 四态按窗口方案 §2.3 的 `start_key` + `direction` 规则实现；若 `AddressKeyIterator` 的四态无法用现有 `direction` 字节表达，在 P1 评审时确认编码，不先加第二套参数。
- 窗口容量：用窗口方案 §2.2 的 **64 KiB 每线程租约池**（上限 8 个，耗尽回退 4 KiB 或逐页），不按迭代器分配 16 KiB（那是 task14d 的 OOM 来源）。
- 游标状态：按窗口方案 §2.3 保存叶 id、槽位、page_version、树 generation、last key；`gn_cursor_next` 在 Rust 内跨叶续包。
- 失效：按窗口方案 §2.4，写 bump generation → `GN_E_STALE_CURSOR` + last key；Java 从 last key 重开，不重不漏。
- Java 侧：`NativeTableStorage.keyIterator(...)` 返回 `DBLongIterator`，消费 `int64[]` 键窗口；`hasNext/next/previous` 只消费窗口；耗尽/关闭时释放租约。
- **零 upcall**：Rust 从不回调 Java；Java 只按窗口取键。
- 回退：开关关闭或符号缺失时，`Table.longKeyIterator` 仍走 `NativeLongKeyIterator` + `storage.iterator`。
- 如需给 `gn_cursor_open` 加 `flags`（键模式位），在窗口方案 P1 评审时一并定；本稿不先造第二套导出名。

### 5.3 首个调用点（按现有代码，优先选一个）

| 调用点 | 位置 | 说明 |
|---|---|---|
| `PropertyMapDB` 的地址键枚举 | `properties/PropertyMapDB.java:268-269/286-287/360/380/400/420/456/458/475/495/497/533/550/568/571/589` | 只消费 key；**第一原型首选** |
| `ToAdapterV1` / `FromAdapterV0` 引用枚举 | `references/ToAdapterV1.java:118/124/130`；`references/FromAdapterV0.java:101/108/115` | 只消费 key；引用表是热点 |
| `AddressRangeMapDB` 范围枚举 | `util/AddressRangeMapDB.java:723/842/853/864` | 用 `AddressKeyRecordIterator`，**属 R2，不作第一原型** |
| `InstDBAdapterV1` 指令枚举 | `code/InstDBAdapterV1.java:86/111/120/129/175/177/186/188` | 记录 + key 混合；**属 R2，不作第一原型** |

**第一原型建议选 `PropertyMapDB` 或 `ToAdapterV1/FromAdapterV0` 中的一个**，理由：只消费 key、调用路径短、可用 `AddressSet` 做精确对拍。具体选哪个，用一个**计数前置步骤**决定（见 5.4 第 0 项），不靠猜。

### 5.4 验收指标（可证伪）

| # | 指标 | 通过线 | 证据 |
|---|---|---|---|
| 0 | **P0 定价门槛**（窗口方案 P0） | Java 侧逐记录合计覆盖主线程 CPU ≥95%，子项和与父项差 <5%；**若 Java 侧逐记录合计 <1.0 s → 停** | 窗口方案 P0 临时槽位 |
| 0b | 键迭代占比前置计数 | 目标调用点的 `longKeyIterator` 次数 ≥ 全部 iterator open 的 20%；否则换调用点或停 | 新增粗计数（非热路径内联计时） |
| 1 | 键序列等价 | 与 HEAD 的 `AddressKeyIterator` 序列逐项相同；含 before/after、跨 key range、空范围、边界 key、反向 | 序列化 key 到文件，逐字节 diff；0 mismatch |
| 2 | 每键 Java 分配 | 新路径 `db.DBRecord` 分配 = 0；每键新增 `byte[]` = 0（窗口租约复用） | JFR `jdk.ObjectAllocationSample`，同一语料 |
| 3 | crossing 数 | 相对现状 **≥8× 下降**（窗口方案 P1 验收）；窗口用 64 KiB 租约池，不按迭代器分配 16 KiB | 计数器 + 租约池水位 |
| 4 | 消费者墙钟 | 同轮交替配对 ≥5 次；目标调用点槽位时间下降 ≥ 该调用点模型可去值的 50% | G6 harness；OFF 极差作阈值 |
| 5 | 总墙钟（次级） | 同轮配对 Δ 下降 > OFF 极差，且按窗口方案 §3.2 单价外推的 Δ 下限 ≤1.745 s（可达门禁）才继续；否则写“不可达/未分辨” | 配对原始值落盘 |
| 6 | 语义回归 | 四项指纹、项目字节（`.gbf` 4,390,912 / project 4,392,002）、8/8 导出、双向交叉打开、B1 readWrite/undo/redo、`fallbackWarnings=0`、`knownNd=0`、`truncatedSections=0` 全部不变 | 窗口方案 §4.1 + 现有 G6 证据 |

> **更新（DA65）**：上表第 5 行（`:333`）「按窗口方案 §3.2 单价外推的 Δ 下限 ≤1.745 s（可达门禁）才继续」
> 里的 1.745 s 是旧门禁，作历史引述保留。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；
> 权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。
> 该行的外推下限判据按 6.0 s 重读；同行的「Δ 下降 > OFF 极差」判据不受门禁口径变更影响，继续有效。

### 5.5 停车条件（任一命中即停，不带病推进）

1. **P0–P2 外推下限 >1.745 s**（窗口方案 §3.3 当前为 2.90 s）→ **P3 不启动**；本稿只作设计。
2. **键序列不等价**（任何边界/方向/跨 range 用例）→ 停；先修语义，不得扩到第二个消费者。
3. **需要任何 Rust→Java upcall** → 停；设计不允许逐记录回call。
4. **键迭代占比 <20%** → 停；收益上限太低，换调用点需重新授权。
5. **调用点级墙钟未达模型值的 50%，且总墙钟无法分辨、结构指标也未达** → 停；写“未分辨”。
6. **四项指纹或项目字节任一变化** → 停（窗口方案 §5 全局停止）。
7. **需要改 L2 才能继续** → 停（窗口方案 §5 全局停止）。
8. **索引/manager 语义被牵动**（例如为了键窗口必须改 `IndexTable`）→ 停；回到 B 类，单独设计。

> **更新（DA65）**：本节第 1 条（`:338`「**P0–P2 外推下限 >1.745 s**（窗口方案 §3.3 当前为 2.90 s）
> → **P3 不启动**」）的数值门槛是旧门禁，作历史引述保留。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；
> 权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。
> 按新口径 2.90 s 未越 6.0 s，第 1 条不再命中；**P3 的启动/停车结论未由 DA65 裁决**，此条不自行改判。
> 第 2–8 条与本口径变更无关，继续有效。

---

## 6. 实施顺序（建议，不授权）

| 阶段 | 内容 | 出口 |
|---|---|---|
| **C0 = 窗口方案 P0** | 给 Java 侧逐记录成本定价 + 统计键迭代占全部 iterator open 的比例（执行方案见 `p0-slot-tree-measurement-plan.md`） | 覆盖 ≥95%、子项和差 <5%；Java 逐记录合计 <1.0 s → 停；键占比 <20% → 换调用点或停 |
| **C1 = 窗口方案 P1** | 只读游标 + 64 KiB 租约窗口；**仍逐条 decode**；键模式不在这里 | crossing 相对现状 ≥8× 下降；指纹/字节不变；同轮配对 Δ 下降 > OFF 极差 |
| **C2 = 窗口方案 P2** | 批量写 + 叶内合并（键只读原型不依赖它，但它在窗口方案主线上） | put 阶段 −50%；undo/redo/指纹全过 |
| **C3 = 窗口方案 P3** | 第一个消费者接入（键模式 `body_len=0`，不物化 DBRecord） | **只有 C0–C2 外推下限 ≤1.745 s 才启动**；当前 2.90 s → 不启动 |
| **C4** | 第二个消费者（R3/R4/R5） | 只有 C3 通过且重测后仍 ≤1.745 s 才考虑；每步重新测量，不合并结论 |

> **更新（DA65）**：上表 C3/C4 两行里的启动条件用的是旧门禁，作历史引述保留：
> `:356`「**只有 C0–C2 外推下限 ≤1.745 s 才启动**；当前 2.90 s → 不启动」、
> `:357`「只有 C3 通过且重测后仍 ≤1.745 s 才考虑」。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；
> 权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废。
> 两行的门槛按 6.0 s / 10 % 重读；**C3/C4 是否启动未由 DA65 裁决**，本表结论不改。

---

## 7. 不做 / 未决

1. **不做**：把 6.85 当纯 JIT/可切分池子；它的 4.27 是已测 Java 非 native，只有 2.58 真未定价。
2. **不做**：只做批量 ABI 而不搬消费者；Java 仍逐条解码，残差不自动消失（窗口方案 §0 第 1 条）。
3. **不做**：为了搬 put 循环而先改索引语义；B 类必须 manager/adapter 一起设计。
4. **未决（必须先裁决）**：窗口方案 §3.3 的结论是 1.745 s 不可达、P3 不启动；本稿的“P3→主线”只有在门禁被显式重定义/豁免后才成立，否则 P3 不授权。
5. **未决**：窗口方案 §3.1 的“其它命名项 0.32 s”未单列名称；它对 1.16 s 缺口的影响需确认（若 0.32 不可动，可动池只剩 2.58）。
6. **未决**：原始 JFR/ThreadCPULoad 产物不在本 worktree；本稿的 12.082/4.08/4.27/0.83/6.85 均转引自窗口方案 §3.1。
7. **未决**：键迭代占全部 iterator open 的比例；这是 R1 从 1.4 s 到 2.9 s 的唯一开关，必须实测。

> **更新（DA65）**：本节第 4 条（`:366`「窗口方案 §3.3 的结论是 1.745 s 不可达、P3 不启动；
> 本稿的「P3→主线」只有在门禁被显式重定义/豁免后才成立，否则 P3 不授权」）的前提是旧门禁，
> 作历史引述保留。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 已由 DA65 作废，「1.745 s 不可达」不再成立。
> 但 **DA65 只改门禁数值，不是对 P3 的显式重定义/豁免**，故本条仍未由任何决定解开：
> 「P3 不授权」的现行状态需要单独裁决，不能用本注推成「已授权」。

---

## 8. 依据

- `docs/programdb/design/p0-slot-tree-measurement-plan.md`（P0 计数器、插点、输出格式、8.35/12.082 双父数对账、键迭代占比算法；等 P1 结束后执行）。
- `docs/programdb/design/window-abi-plan.md` §0/§2.1–2.5/§3.1–3.3/§4/§5（12.082 闭式、9.18/2.90/1.16、P0–P3、窗口/游标/批量语义、全局停车）。
- `docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md` §0/§3/§4/§5（每 op 单价、计数、CPU/GC/分配、Java 侧 0.95 s；另一配置，仅作单价）。
- `docs/programdb/evidence/l1-btree/g6/phase0-narrowing/report.md` §4/§5（收窄后的 L1′ 上下限；另一预算模型，不与 9.18 s 相加）。
- `docs/programdb/evidence/l1-btree/g6/phase0-narrowing/l1-complete-recompute.md` §1/§2（会话复用、事务 pin、游标窗口）。
- `docs/programdb/design/g6-target-engine-budget.md` §3.1（L2：中位 ≈0.68 s、上限 ≈1.20 s；另一模型）。
- `docs/programdb/design/endgame-storage-record-access-plan.md` §3、§5。
- `docs/programdb/decision-log.md` DA62/DA63。
- `docs/programdb/evidence/PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md`（C1–C9 与数字标签）。
- 代码：`NativeTableStorage.java:956-994/1228-1246/1254-1333/1441-1446/2017-2795`；`Table.java:418-458/969-1020/1255-1316/2344-2400/2458-2512/3222-3270`；`DBRecordCodec.java:99-198`；`AddressKeyIterator.java:142-323`；`ffi_table.rs` 的 `gn_table_read_window`/`gn_session_read_at`。
