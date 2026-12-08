# L2 规划评估：会碰到什么，现在是否并行

日期：2026-12-03  
仓库：`D:\prog\github\ghidra-l1btree`  
性质：规划评估。**只读**；不改代码、不做测量、不产出 ABI。  
输入：`l1-design`、`l1-bplus-tree-design`、`decision-log`（DA45/DA62/DA63）、
`endgame-storage-record-access-plan`、`L1-G6-PERF-RECORD`、
`window-abi-plan`、`consumer-migration-plan`、`p0-slot-tree-measurement-plan`、
`semantic-boundary`、`db-api-surface`，以及本轮 `npp-*`、`P4`、`P5` 证据。

---

## 0. 结论先行

1. **不建议现在并行启动 L2 的接口与迁移设计。**
   L1 的形状没有冻结：DA63 明确允许改 **L0 buffer ABI**、**重写存储引擎**；
   Phase 0 收窄后 L1′ 上限 **2.11 s > 1.745 s**，已按硬停规则停在建模；
   下一步的「常驻叶 / undo 日志」还在查。在这之上写 L2 契约，等于对着一个会变的 ABI 定接口。

   > **更新（DA65）**：本条（`:17`）「Phase 0 收窄后 L1′ 上限 **2.11 s > 1.745 s**，已按硬停规则停在建模」的依据是
   > 当时的门禁 **1.745 s**（2.11 s > 1.745 s）。① 该门禁已于 2026-12-06 由 DA65 放宽为 **cycle ≤6.0 s / ≤10 %**
   > （权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 1.745 s / ≤+2.1 s / ≤5 % 作废；
   > ② 故「停在建模」这一**决定的前提不再成立**——按新口径 2.11 s 并未越 6.0 s；
   > ③ 但 L2 的范围此后已由 **DA64** 另裁为「业务域纵向迁移」（当前状态：摸底中、代码零改动），
   > 因此本记录**不作为现行约束**，仅存档当时判断。**前提失效不等于「应恢复建模」**，结论归裁决层。
   > 本条其余理由（L1 形状未冻结、DA63 允许改 L0 buffer ABI / 重写存储引擎）不依赖门禁数值，仍然成立。

2. **建议现在只并行一条窄的、只读的「L2 前置轨道」**，只做三件与 L1 结局无关、且不会返工的事：
   大语料正确性判据重建、L2 依赖面/调用点盘点、候选切片的语义可行性筛选。
   这条轨道**不产出 ABI、不写迁移代码**。

3. **L2 的三个前提已经被现有证据打穿**：
   - **窗口不降页取**：P5 实测 `buffer.get` root 从 902 到 906 次/1k，body copy −64%，页取不降；
     L1-G6 记录的 P1 窗口实验墙钟 **+0.973 s** 后被回退。窗口 ABI 的「≥8× 降 crossing」判据未过。
   - **大语料指纹不是单值**：npp 上 ON 2/8 偏离、OFF 0/4，根因是分析顺序竞态，不是数据损坏。
   - **L2 收益模型不可用**：`2.3–4.2 s` 是旧 12.08 分桶的子集，`0.68–1.20 s` 是另一配置的推算；
     L1-G6 原话是「L2 无实测值」。

4. **治理冲突尚未裁决**：`semantic-boundary.md` §5 判「Rust 重写语义层不可行」，
   `l1-design.md` §8 又写「按业务域纵切，manager 随存储进 Rust」，
   `endgame-storage-record-access-plan.md` §4 主张「取消 L1/L2 分层」，
   DA63 说「L2 默认不动」，`l1-design` §9 的 **A6 至今未勾**。
   不先裁决这一条，L2 的范围无法定义。

5. **并行的返工风险集中在四处**：游标/失效语义、undo/事务边界、索引表归属、L0 ABI。
   这四处恰好都是 L1 结构改造会直接改写的地方。

6. **启动 L2 的判据**：L1 结构选择落成 DA 且 ABI/失效模型冻结；门禁有明确结论
   （PASS，或用户显式重定义/授权）；大语料判据可用于验收；A6 与治理冲突已裁决；
   L1′ 的删 Java 顺序已定（否则 L2 只会让 Java 变多）。

> **作废（DA66）**：前提失效——G6 已于 2026-12-06 按 6.0 s / 10 % 口径记 PASS；L2 定义见 `STAGE-INDEX.md` 与 DA64。原文保留以便取证。
> 逐条边界：结论 1（`:15-18`「不建议现在并行启动 L2」）与结论 4（`:31-35`「治理冲突尚未裁决」）的前提已由
> DA64（A6 裁定 = 业务域纵向迁移）+ DA65（G6 有结论）取代；结论 6（`:40-42` 启动判据）收编为
> `STAGE-INDEX.md` §3。结论 3（`:24-29`「L2 收益模型不可用」）**仍然成立并保持**——
> L2 的收益数字依旧不得作为授权依据，与「L2 是否开始」是两个问题。

---

## 1. 判断：并行什么、不并行什么

### 1.1 三条路线

| 路线 | 内容 | 返工风险 | 成立前提 |
|---|---|---|---|
| **A：等门禁 PASS 再启动 L2** | 先让 L1 闭合，再按冻结的 ABI 做 L2 | 最低 | L1 能在不改结构的前提下过门禁；当前 Δ 33–101 s 对 2.1 s，证据不支持 |
| **B：门禁未过但结构定型后启动 L2** | 接受「L2 不为门禁服务」，只做架构纵切 | 中 | 用户明确把 L2 与 G6 解耦；接受 Java 先变多 |
| **C：现在并行 L2 设计** | 边压 L1 边定 L2 契约 | **最高** | 无；建立在已被 P5/P1 证伪的窗口假设上 |

> **更新（DA65）**：上表 A 行「当前 Δ 33–101 s 对 2.1 s，证据不支持」（`:58`）里的 2.1 s 是**旧门禁**，
> 作历史引述保留。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65，2026-12-06；权威：
> `docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 2.1 s / 1.745 s / ≤5 % 已由 DA65 作废。
> 按新口径 33–101 s 仍远超 6.0 s，A 行「证据不支持」的判断**不变**；本表 A/B/C 的取舍另受 DA64 影响（见 `:44` 横幅）。

**建议：现在走「窄并行前置轨道」，完整 L2 设计按 B 的条件排队；不选 C。**

### 1.2 现在可以并行（只读、无返工）

1. **大语料正确性判据重建**（详见 §2.7）。
   这不是为 L2 专做，L1 自己的大语料验收也需要；它不依赖 L1 的 ABI 形状。
   产出是一套能区分「实现回归」与「分析顺序竞态」的判据，而不是四指纹相等。

2. **L2 依赖面与调用点盘点**（`l1-design` §8 明说「尚未盘点」）。
   只做静态统计：manager/adapter 的文件数、行数、`db.*` 依赖点、`Table`/`DBRecord` 调用点、
   版本化适配器矩阵。`semantic-boundary.md` 已有粗盘（382 文件 / 108,301 行；
   6 个核心管理器全「重」），需要的是可复核的细目，不是重做。

3. **候选切片的语义可行性筛选**（输入是 P5 §9.5 的既成事实）。
   P5 已测出：dominant 模式是「一次性 `iterator(...)+next()`」，窗口批量不能降低它的页取；
   能动的只有两条——改消费者语义，或让叶镜像跨无关表写存活。前者是产品语义决策，
   后者是 L1 结构决策。现在只需要把「哪些消费者能改成范围扫描/定位读」列成清单，
   这不需要 L1 的新接口。

### 1.3 必须等 L1 定型（现在做必返工）

| 项 | 为什么必须等 | 会被哪个 L1 选择改写 |
|---|---|---|
| 窗口/游标 ABI（`gn_cursor_*`）、租约、失效协议 | 依赖页归谁、pin 边界、generation 粒度 | 常驻叶、L0 ABI 改动、NodeImageStore 替换 |
| undo/事务边界 | `l1-bplus-tree-design` §2 硬约束 4 禁止第二套日志 | undo 日志级改造会直接改这条约束 |
| 索引表归属与 var-key 引擎 | 索引表是 Java `Table` + var-key 组合键，引擎主键是 i64 | 引擎主键扩成变长组合键 / 索引表并入 Rust Bm |
| L0 ABI | DA63 允许改；现有一切 `gn_bmgr_*`/`gn_table_*` 都建立其上 | L0 重写 |
| 删 Java 的顺序 | L2 先做只会让 Java 变多（`l1-design` §3.1） | L1′ 删除范围与远程例外（DA51 b） |

### 1.4 并行轨道的停止条件

任一命中即停，不带病推进：

1. 盘点需要跑基准/编辑器，与 L1 的测量机抢资源（P0 方案已有并发禁令）；
2. L1 落成 DA 选择「常驻叶 / undo 日志 / L0 ABI 改动」——前置轨道里任何接口性内容作废，
   只保留依赖清单与判据；
3. 门禁被显式改为结构指标（DA63 目前不允许放宽）——L2 的性能论证前提改变；
4. 大语料判据仍无法把 L2 回归与分析竞态分开——L2 没有验收口径，不得进入代码。

---

## 2. L2 会碰到的问题（按类型）

> 判定口径：`[已知]` 有实测/代码/文档一手证据；`[可推断]` 由一手事实按现有约束推出；
> `[未知]` 没有证据，必须测或必须拍板。

### 2.1 目标与范围：L2 到底是什么（`[已知]` 冲突）

- `l1-design.md` §8 的 L2 = 「表 + manager + 频繁调用它的分析逻辑一起迁」，
  第一个切片候选是**指令流水线**（C++ SLEIGH 解码 → Rust CodeManager/InstructionDB → Rust 表），
  并注明「Java 中间层的代码量和依赖面尚未盘点」。
- `semantic-boundary.md` §5 的结论相反：**语义层重写不可行**——
  `Program` 接口约 50 个直接方法 + 3 个父接口；`program/database` 382 文件 / 108,301 行；
  `program/model` 695 文件 / 124,229 行；事件、undo/ChangeSet、Address/DataType 编码都绑死 Java。
- `endgame-storage-record-access-plan.md` §4 又说「取消 L1/L2 这条内部记账线，按业务域纵切」。
- 影响：L2 至少有两种互斥解释——
  **L2-a**（把消费循环搬进 Rust，保留 Java manager/`DBRecord`）与
  **L2-b**（把 manager/adapter 搬进 Rust）。两者的依赖面、风险、验收口径完全不同。
  不先选一个，后面的问题清单无法收敛。

### 2.2 存储层契约够不够（`[已知]` 不够；`[未知]` 差多少）

- 现在 `TableStorage` 的 Java 契约已有：`put(record, observer)`、`tracksOwnRoot`、
  `supportsKeyRangeProbe`、`firstKeyInRange`/`lastKeyInRange`、`getRecordAt`、`invalidateViews`。
- `window-abi-plan.md` §2.1 提出 `gn_cursor_open/next/close`、`gn_put_batch`，
  但**未获批准**；其 P1 实测（同构建 A/B）墙钟 **+0.973 s**、crossing 仅 **1.008×**，已回退。
- P5 的真实数据面是另一个形状：`gn_table_read_at`（n=1 不建游标）+ 64 条窗口；
  结构指标只降 body copy（−64%），`buffer.get` root 902→906 次/1k **不降**。
- `[可推断]` L2-a 需要四种入口：键窗口、标量字段读、范围扫描、带旧值的批量写。
  现有契约只覆盖点读/存在性；后三种没有，且「加了也不一定降页取」已被 P5 证明。
- `[未知]` 每个消费者的 crossing/页取比；P0 槽位树未执行，键迭代占比未测
  （它决定 R1 的 1.4–2.9 s 区间宽度）。

### 2.3 旧值观察者与索引维护归属（`[已知]` 高耦合）

- 写入的 `insertedRecord`/`updatedRecord`/`deletedRecord` 在
  [Table.java](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/Table.java#L420-L456)；
  旧值回调在 `NativeTableStorage.oldRecordStub`。
- npp 实测：observed put 外层 **32.2 µs**，其中回调（含旧值 get）**24 µs**；
  plain put **8.6 µs**。回调不是可白拿的。
- 索引写 `addEntry`：ON **7.595 µs/次** vs OFF **1.251 µs/次**，1,533,543 次合计 **+9.729 s**，
  其中 bmgr 边界解释 6.131 s（63%）；索引读路径另计（bmgr 入口外 29.58 s 中，
  索引迭代器初始化 13.51 s、索引写 5.82 s、索引扫描 4.94 s）。
- 索引表是 **Java B+ 树 + var-key 组合键**，主表引擎主键是 **i64**。
  `consumer-migration-plan.md` §4.2 明确：put + 二级索引必须 **manager/adapter 一起动**，
  否则索引与主表不一致。
- `[可推断]` 只搬 put 循环而不搬索引，拿到的只是边界税（0.40–0.60 s）；
  索引的真实成本要么随 manager 进 Rust（需要 var-key 引擎，工程量最大），
  要么留在 Java 继续付 bmgr 跨界成本。
- `[未知]` 索引表能否在不改 `IndexTable` 语义、不改 V7 schema 的前提下迁入 Rust；
  这是 L1-G6 §1.3 标为「工程量最大」的项。

### 2.4 窗口 ABI 与游标语义边界（`[已知]` 三条硬约束互相拉扯）

- **pin 边界**：`l1-bplus-tree-design.md` §15 说 checkpoint/undo/redo/save 时 `lock_count == 0`
  是硬约束，不是「任何时刻不能持 pin」；§16 又允许跨操作 pin/租约。
- **失效粒度**：§16.3 的 `NodeImageStore` 在**任何** `mod_count` 变化时清空整店
  （G6 语料 `clears_begin=325510`；P5 轮 `326,039`）。这是「宁可清空也不返回旧页」的正确性守卫。
- **一次性读是主模式**：P5 §9.5 实测 `iter.first ≈ 530,784` 而 `record.decode ≈ 541,165`，
  绝大多数迭代器只取 1 条；一次性随机键读每次至少触达 1 个叶页。
- **租约已有失败先例**：P4 的读租约正确性修好了，但 `buffer_gets` 仍 **+13.3%**，无净收益；
  预算是按缓存容量推导（默认 192 页），跨操作 pin 满会让 `get_buffer` 失败。
- `[可推断]` 要让一次性读真正省页取，只能做「叶镜像跨无关表写存活」——
  这要求把失效键从「整 Bm 的 mod_count」细化到表/缓冲级别；
  而这正好推翻 §16.3「任何绕开引擎的写都要清空」的保守守卫，属于 L1 结构改造。
- `[未知]` 细粒度 generation 的精确性与成本；单 handle 约束（§16.1）能否放宽。

### 2.5 undo/redo 与事务边界（`[已知]` 两套日志的冲突是结构性的）

- `l1-bplus-tree-design.md` §2 硬约束 4：物理 undo/redo 由 `BufferMgr` 负责，
  **树引擎不得增加第二套日志**；§8 又说操作失败不隐式回滚，由 `DBHandle` 事务/undo 恢复物理状态。
- `window-abi-plan.md` §2.5 的前提是：批内每一条仍是逻辑一次 put，
  L2 undo 记录粒度不变；批不承诺原子性（`failed_index`），原子调用方继续用 `put_observed`。
- 但语义层的 undo 不是页级快照：`semantic-boundary.md` §3 明确它是
  `ProgramChangeSet` + `*AdapterV0..V3` 的语义级反向操作，必须留 Java；
  `DBHandle.startTransaction` 是 `synchronized` 单活事务，嵌套靠同线程重入
  （[DBHandle.java](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/DBHandle.java#L467-L499)）；
  `db.Transaction` 对语义层可见（`ArchiveDataTypeManagerDB` 直接 import）。
- `[可推断]` 若 L1 走「undo 日志级结构改造」，会直接改硬约束 4，
  并让 §2.5 的「L2 粒度不变」失效；L2 的事务边界要重写。
  若 L2 搬 manager 的 put 循环，旧值回调/before-image 仍要逐条在 Java 或 Rust 执行，
  错误语义与事务延迟都会变。
- `[未知]` `ProgramChangeSet` 与 Rust 侧日志如何共存；事务原语能否真正下沉。

### 2.6 清理 Java 双实现的顺序依赖（`[已知]` 反向作用）

- `l1-design.md` §1/§5：删 Java 存储双实现要满足 6 条前提；§3.1 明确
  「保留双实现的话，每迁一层 Java 反而更多」。
- A2 限定删除范围 = 存储层双实现，门面保留；DA51 (b) 远程客户端源继续走 `JavaBufferMgr`。
- L2-a 若把消费循环搬进 Rust，Java 侧仍要保留 `Table`/`DBRecord` 门面与 manager；
  L2-b 若搬 manager，则会新增 Rust↔Java 适配层——在 L1′ 删除之前，这两者都是净增 Java。
- `[可推断]` 正确顺序是 **先完成 L1′ 删存储层 Java，再做 L2**；
  反过来做，L2 的每一片都会先增加 Java 代码，再等 L1′ 删。
- `[未知]` 灰度稳定期 N 周（A5）、`.gbf` fsck 标准（C1）、远程打开周期读次数（研究项，未定价）。

> **作废（DA66）**：前提失效——G6 已于 2026-12-06 按 6.0 s / 10 % 口径记 PASS；L2 定义见 `STAGE-INDEX.md` 与 DA64。原文保留以便取证。
> 本节（`:187-188`）的顺序主张「先完成 L1′ 删存储层 Java，再做 L2」已被
> `endgame-storage-record-access-plan.md:166`「**允许并行/纵切**，L1′ 不再是前置阶段」与 DA64 取代；
> 「反过来做会先增加 Java」这一工程风险描述**作为单片成本提示保留**，但不再构成阶段排序约束。

### 2.7 正确性判据在大语料上的失效（`[已知]` 已实测失效）

- npp 复测：主导指纹 B 在 10/12 轮复现；ON 8 轮里 2 轮偏离（A：多 10,515 条指令；
  C：少 403 条），OFF 4/4 稳定；functions 恒为 8,811；偏离只在 instructions/symbols/references。
- 根因不是数据损坏：`-noanalysis` 导入的未分析基线 ON/OFF 逐项相同；
  偏离全部落在 `DecompilerSwitchAnalyzer` 的「计算跳转 → switch 恢复」，
  它依赖当前 listing 状态（已有 computed 引用就跳过；只解析出 1 个常量目标就不做 switch 恢复）。
  ON 只是通过改变时序把竞态放大成偶发。Fisher 精确检验 2/8 vs 0/8 不显著（双侧约 0.47）。
- 受控实验：同基线单独跑自动分析，ON 4/4、OFF 4/4 全部回到 B；把 decompiler 超时从 60 s 提到 600 s 仍是 B。
- `[可推断]` L2 比 L1 更会改分析时序（搬循环、改对象生命周期、改线程），
  四指纹相等会产生大量**假失败**，且无法区分「L2 实现错误」与「分析顺序竞态」。
  现有 `window-abi-plan.md` §4.1 与 L1-G6 §4.6 的四指纹门禁，**不能直接用于 L2 验收**。
- `[未知]` 竞态能否通过分析调度消除；有多少语料会出现；L2 改动是否必然触发它。
  目前只有 npp 一个大语料证据，WinHelloCPP 小语料四指纹稳定。

### 2.8 L1 结构改造如何反噬 L2 接口（`[已知]` 形状未定）

- DA63：目标「不惜代价」，允许反汇编级优化、架构重构、完整重写；可改 L0 buffer ABI、可重写存储引擎。
- Phase 0 收窄：L1′ 下界 0.90 s / 中位 1.38 s / **上限 2.11 s > 1.745 s**，按硬停规则停止；
  完整形态重算上限 1.77 s，仍未认证。也就是说 **L1 的最终形状还没选**。
- 当前在查的两条结构路线——**常驻叶**与 **undo 日志**——分别改写：
  - 常驻叶：页归谁、`lock_count` 边界、`NodeImageStore` 的角色、单 handle 约束、租约模型；
  - undo 日志：`l1-bplus-tree-design.md` §2 硬约束 4、事务边界、恢复格式、`DBHandle` 语义。
- `[可推断]` L2 若现在按 §16.3 的 generation/清空语义设计游标失效，L1 一旦换常驻叶，
  这套语义整体作废；若按「物理页 undo + 逐条逻辑 put」设计批量写，L1 一旦上 undo 日志，
  §2.5 的粒度假设作废；若按现有 `gn_bmgr_*`/`gn_table_*` 设计数据面，L1 一旦改 L0 ABI，签名作废。
- `[未知]` L1 最终选哪条；新 ABI 是否保留兼容壳；常驻叶是否用 mmap/共享内存。

> **更新（DA65）**：本节的「Phase 0 收窄：… **上限 2.11 s > 1.745 s**，按硬停规则停止」（`:220`）与
> 「完整形态重算上限 1.77 s，仍未认证」（`:221`）都以**旧门禁 1.745 s** 为比较基准。
> ① 该门禁已于 2026-12-06 由 DA65 放宽为 **cycle ≤6.0 s / ≤10 %**（权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），
> 旧 1.745 s / ≤+2.1 s / ≤5 % 作废；② 故「按硬停规则停止」的**前提不再成立**——2.11 s 与 1.77 s 都未越 6.0 s；
> ③ L2 的范围此后已由 **DA64** 另裁为「业务域纵向迁移」（摸底中、代码零改动），本记录**不作为现行约束**。
> 前提失效不等于「应恢复建模」；「**L1 的最终形状还没选**」这一判断与本门禁无关，仍然成立。

### 2.9 打开周期与远程路径（`[已知]` 未复测 + 明确例外）

- `L1-G6-PERF-RECORD.md` §5.6：打开周期**未在新代码上复测**；旧值 −0.009 ~ +2.521 s 跨轮不可用。
- DA51 (b)：客户端远程源 `ManagedBufferFileAdapter` 继续走 `JavaBufferMgr`，是明确例外。
- `[可推断]` L2 的 manager 在打开已有工程时也会被调用；远程源下必须保留 Java 回退，
  因此 L2 的双路径会比 L1′ 活得更久。
- `[未知]` 新代码下打开周期的 ON/OFF 真值；远程打开周期「从源文件读 buffer」的次数（研究项）。

### 2.10 性能账本：L2 没有可用收益（`[已知]` 账本作废/未定价）

- L1-G6：L2 行写的是「无实测值；旧模型 2.3–4.2 s（已含在旧 9.18 s 内，不是额外收益）；
  未授权；旧模型基于已作废的 12.08 分桶」。
- `window-abi-plan.md` §3.3：把 native 4.08 + Java 非 native 4.27 + GC 0.83 共 9.18 s 全去掉，
  Δ 仍 ≥ **2.90 s**，够不到 1.745 s；剩下 1.16 s 只能从 2.58 s 未定价残差里出。
- 大语料账本：Δ 32.76 / 101.71 / 100.65 / 128.28 s（中位 101.18），门禁 2.1 s；
  最大项是 native buffer manager 35.45 s，其中 **29.58 s 落在所有 Table 入口之外**，
  且按调用者分桶是 FileBytes/MemoryBlockDB 字节读 18.50 s、索引迭代器初始化 13.51 s、
  索引写 5.82 s、索引扫描 4.94 s。

> **更新（DA65）**：本节「够不到 1.745 s」（`:243`）与「门禁 2.1 s」（`:244`）都指**旧门禁**，
> 作历史引述保留。现行口径 **cycle ≤6.0 s / ≤10 %**（DA65，2026-12-06；权威：
> `docs/programdb/L1-G6-PERF-RECORD.md` 附录 D），旧 1.745 s / 2.1 s / ≤5 % 已由 DA65 作废。
> 大语料账本 32.76–128.28 s（中位 101.18 s）按新口径仍远超 6.0 s，故「L2 收益不可用」的判断**不变**；
> 2.90 s / 1.16 s / 2.58 s 作为**测量与外推事实**保留，但不再表示「距门禁的缺口」。
- `[可推断]` 大语料上真正的大头是 **索引表 + FileBytes 的 bmgr 路径**，不是「消费循环」。
  这属于 L2-b（manager/索引迁移），而 L2-b 正是 `semantic-boundary.md` 判「不可行」的那一侧。
  L2-a（消费循环）的天花板因此更小，且 P5 已证明它降不了页取。
- `[未知]` 0.611 s / 2.58 s 残差定价；键迭代占比；P0 槽位树未跑。

### 2.11 第一个切片的选择：指令流水线是下策（`[可推断]`）

- `l1-design.md` §8 的候选是指令流水线（C++ SLEIGH → Rust CodeManager/InstructionDB → Rust 表）。
- 但 `semantic-boundary.md` §4 把 `Listing`/`CodeManager` 列为**重**依赖（`db.*` + `DBRecord` 直写），
  且它的 Java 中间层代码量/依赖面「尚未盘点」。
  注（2026-12-08）：`db.*` 与 `DBRecord` 直写这部分已实测为**包级最轻之一**（`import db.*` 14 处、
  `putRecord` 19 次，均少于 `symbol` 包）；本条「重」的实质是**对象图中心性**而非存储依赖，
  见 `design/l2-code-scope-survey.md` §三。
- 更关键：指令流水线正是 `DecompilerSwitchAnalyzer` 竞态的作用面，
  用它做第一片，等于在**最不可靠的判据**上做**最重的契约迁移**。
- P5 的实测指向另一个方向：dominant 模式是一次性 `iterator(...)+next()`
  （[AddressKeyRecordIterator.java](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressKeyRecordIterator.java#L240-L245)），
  但改它是**消费者语义决策**（改走定位读/范围扫描），不是存储迁移。
- `[未知]` CodeManager 的实际代码量/依赖面；指令流水线是否会稳定触发指纹竞态（很可能，但未测）。
  - **更新（2026-12-08，前项已勘定）**：`database/code` 32 文件/9,488 行、`import db.*` **14** 处、
    `putRecord` 19 / `getRecord` 27 —— 包级依赖**比已完成的 `symbol` 包更轻**（45 文件/10,958 行、23 处）。
    真正的未知在包外：`ListingDB` 63 处 `codeMgr.` 委托、`Listing` 接口 57 个方法名/75 个声明
    （被 **932** 个文件经 `getListing()` 消费）、`CodeManager` 被 **18** 个文件引用且是
    `CodeUnitDB`/`DataDB`/`InstructionDB`/`DataComponent`/三个 iterator 的构造入参。
    详见 `design/l2-code-scope-survey.md`（证据 `evidence/l2-code/20261208-scope/`）。
    **后项（竞态）仍未测**，不受本次勘定影响。

### 2.12 构建与运行时约束（`[已知]`）

- Rust 工具链在删除后是所有开发者/CI 的硬门槛（`l1-design.md` §6）；
  DLL 与 JAR 成对发布；三个生产开关默认 false；单 handle 约束（§16.1）；std-only、无第三方依赖；
  panic 必须 `catch_unwind`，不得 unwind 进 JVM。
- `[可推断]` L2 每增加一个切片，就多一组开关、多一层 FFM 面、多一套回退；
  在门禁通过前生产不能默认打开，L2 的收益只能停留在基准语料上。
- `[未知]` 无重大未知。

---

## 3. 启动 L2 的状态判据

全部满足再启动 L2 的接口/迁移设计：

1. **L1 结构定型**：常驻叶 / undo 日志 / 重写引擎 / 不改结构，四选一落成 DA，
   并写明 ABI（含是否改 L0）、pin 边界、失效模型、单 handle 约束是否保留。
2. **门禁有结论**：PASS，或用户**显式**重定义门禁/授权 L2（DA63 目前是「L2 默认不动」，
   需要新 DA 才能放开，不能由文档自行解释）。
3. **大语料判据可用**：至少两个大语料（npp + 另一个）上，能把「确定性核心」
   （函数数、memory blocks、项目字节、`-noanalysis` 基线）与「顺序敏感项」
   （instructions/symbols/references）分开；有 diff 分类与 n≥8 的容忍口径。
4. **治理冲突裁决**：A6 明确 L2 方向；`semantic-boundary.md` 与 `l1-design.md` §8 的冲突
   收敛为 **L2-a 或 L2-b**，并写清不做什么。
5. **删 Java 顺序已定**：L1′ 删除范围、远程例外、灰度期；或用户明确接受
   「L2 先做、Java 暂时变多」。
6. **P0 槽位树已执行并对账**（覆盖主线程 CPU ≥95%），键迭代占比已测；
   否则 L2 的收益仍是无依据的推算。

若用户的目标是「架构完整性优先、不绑定 G6」，则第 2 条可放宽为
「L1 结构定型 + 明确宣布 L2 与门禁解耦」，但第 1、3、4、5 条不能省。
即使如此，`window-abi-plan.md` §3.3 的 2.90 s 下界仍成立：
**L2 不会让 G6 达标，只能让架构更接近终局。**

> **收编（DA66 → DA64/DA65）**：G6 已于 2026-12-06 按 6.0 s / 10 % 口径记 PASS；L2 定义见 `STAGE-INDEX.md` 与 DA64。原文保留以便取证。
> 本节启动判据第 2 条（`:271-272`「门禁有结论 … DA63 目前是『L2 默认不动』，需要新 DA 才能放开」）已满足：
> 门禁有结论 = DA65 的 PASS，L2 授权 = DA64（新 DA 已存在）。**但 `:285-286` 这句判断本身保持有效**——
> DA65 的 PASS 是门禁口径放宽后的结论，与 L2 收益无关；L2 仍不得被写成「让 G6 达标」的手段。
> 其余判据（L1 结构定型、语料判据、三类清单）保持，见 `STAGE-INDEX.md` §3。

---

## 4. 证据索引

- [l1-design.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/l1-design.md) §1/§3.1/§5/§6/§8/§9
- [l1-bplus-tree-design.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/l1-bplus-tree-design.md) §2/§8/§15/§16.1/§16.3
- [decision-log.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/decision-log.md) DA45/DA51/DA62/DA63
- [endgame-storage-record-access-plan.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/endgame-storage-record-access-plan.md) §0/§3/§4
- [L1-G6-PERF-RECORD.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/L1-G6-PERF-RECORD.md) §1/§2.2/§3/§5.6/§6
- [window-abi-plan.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/window-abi-plan.md) §2.1–2.5/§3.2–3.3/§4/§5
- [consumer-migration-plan.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/consumer-migration-plan.md) §2.2/§4.2/§5.5
- [p0-slot-tree-measurement-plan.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/p0-slot-tree-measurement-plan.md)
- [semantic-boundary.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/semantic-boundary.md) §1/§3/§4/§5
- [db-api-surface.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/db-api-surface.md) §3/§4
- 本轮证据：`npp-g6-remeasure-result.md`、`npp-on-fingerprint-rootcause.md`、
  `npp-delta-101-decomposition.md`、`npp-bmgr-outside-attribution.md`、
  `npp-native-unit-cost-why.md`、`npp-index-paths-on-off.md`、`P4-lease-handoff.md`、`P5-hotloop-design.md`
  （`C:\Users\qiang\Documents\Trae-CN\temp_20261201_01`）。
- 代码：[Table.java](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/Table.java#L420-L456)、
  [DBHandle.java](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/DBHandle.java#L467-L499)、
  [AddressKeyRecordIterator.java](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressKeyRecordIterator.java#L240-L245)。
