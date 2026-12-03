# G6 目标引擎形态与每次操作预算（设计评审稿）

日期：2026-12-02
性质：设计，不含实现。对应决策 `decision-log` DA63。
门禁：不变。干净基线 5% ⇒ ≤1.745 s（DA46 另写 ≤+2.1 s；本稿两个数都算，结论按更严的
1.745 s 判）。导入与打开两个周期都测。性能判定只用 3×OFF / 3×ON 配对，
阈值取当轮 OFF 极差；差值小于阈值写“未分辨”，不用结构指标替代墙钟结论。

本稿的数据来源只有一个：`evidence/l1-btree/g6/task16-on-vs-off-work/report.md`
（下称 task16），加 DA38/DA42 的空 downcall 与拷贝微基准。**凡不是 task16 直接测到的，
下面逐项标“推算”或“假设”，不写成实测。**

---

## 0. 结论先行（供评审）

1. **只做存储层 Rust 化（页缓存 + 解析视图 + 事务级 pin + 游标窗口）不够稳。**
   Phase 0 收窄后：下界 **≈0.90 s**、中位 **≈1.38 s**、上限 **≈2.11 s**；
   中位过 1.745 s 门禁，但**上限 2.11 s > 1.745 s（也 ≥2.1 s）**。
   按用户硬停规则，这个形态**不能宣称达标**，已停下报数（见
   `evidence/l1-btree/g6/phase0-narrowing/report.md`）。
   **按三项机制（会话复用、事务 pin、会话游标）完整重算**：
   下界 **≈0.92 s**、中位 **≈1.26 s**、上限 **≈1.77 s**；上限仍 >1.745 s，
   见 `evidence/l1-btree/g6/phase0-narrowing/l1-complete-recompute.md`。
2. 三个待测项已收窄（Phase 0，只测不改产品代码）：
   - API downcall：纯 FFM 跳板 **14.70 ns/次**（实测），但句柄/锁/marshaling 使真实
     crossing 下限仍为 **0.25–0.34 µs**（实测槽位）——本项已钉死，不是 20 ns。
   - 节点变更净差：隔离微基准 put **2.158 µs**、get **1.118 µs**，写−读 **1.040 µs**（实测）；
     对 OFF 的 1.54 µs（推算）净差约 **−0.5 µs**，收窄为 **0–0.5 µs/put**。
   - 索引表 1.95 s：只“换 Rust Bm、保持每操作取还”约省 **1.06 s**，余 **0.89 s**；
     要靠事务级 pin 才消掉。残余按 **150/300 ms（中位/上限）** 计（推算/假设）。
3. 若把 `iter.next`、高频 `get/put/has` 的消费者循环搬进 Rust（文档口径的 L2），
   预算上限可压到 **≈1.2 s**，可认证。但按用户规则，L2 需要过硬证据；本稿只把
   “L1′ 上限超门禁”作为证据缺口，**不在评审前自行选择 L2**。Phase 0 用实测收窄。
4. **硬停条件**：Phase 0 实测后，若最短路径（L1′ 或经批准的 L2）理论上限仍 > 1.745 s，
   立即停下报数，不进入实现。

---

## 1. 目标引擎形态

### 1.1 所有权与控制流

| 维度 | 目标形态 | 现状（task16） |
|---|---|---|
| buffer / 页缓存 | Rust 独占；一种 `BufferMgr` 实现，导入与打开同源 | 导入周期 native，打开已有工程回退 Java，两套并存 |
| 节点解析 | 页加载时解析一次，形成 Rust 持有的视图（key/offset/length 数组随页缓存） | 每次操作 `get → parse → 改 → dirty release` |
| 记录视图 | Rust 返回**页视图 + 记录切片**；Java 门面按需物化 | 每页把 body 逐条抄进打包页，再整页拷给 Java |
| 游标 | Rust 持有游标与位置，跨窗口连续前进 | Java 每次查询 `open`，共 912,690 / 532,733 次 |
| 事务 | Rust 事务句柄持有 pin；一次事务内不逐操作取还页 | 一次操作 = 一取一还 |
| 写入 | 字段直写页缓冲；跨事务的 before-image 进 undo 日志 | 整条 encode + 整块 copy + 逐操作 dirty release |
| 边界 | 每个工作单元/窗口一次 crossing | 每条记录、每次 open 一次 crossing |
| Java 角色 | 兼容门面（`DBRecord`/`Field`/`Table`/迭代器接口）+ GUI 壳 | 仍是存储与迭代的实际宿主 |

**本稿的“目标形态”只到存储层（L1′）**：Rust 拥有 buffer、B+ 树、解析视图、游标、事务；
Java 仍按公开 API 驱动记录循环。L2（把消费者循环搬进 Rust）不在本稿授权内，只在预算里
作为“上限收窄方案”给出数字，等 Phase 0 的实测证据。

### 1.2 为什么是“视图”而不是“更快的打包页”

task16 §5.2 的硬事实：ON 侧同一份字节被处理多次——
点 get：Rust `leaf.body()` 复制进 `Vec` → FFI `MemorySegment.copy` → Java decode 再读；
迭代：Rust 把页内每条 body 复制进打包页（35,377,252 次 / 358.5 MB）→ 整页拷给 Java →
Java `decodePage` 再逐条校验 + decode。**每交付一条记录，多做 25.9 次 / 263 B 的复制。**
这 358 MB 的 memcpy 本身是亚秒级，但它是“打包页”这个形状的必然产物。要消掉它，
只能让 Java 直接在 Rust 拥有的页上读（视图），而不是把页搬过去。

---

## 2. 现测成本台账（task16，直接测量）

| 槽位 | ON 增量 (ms) | 占可归因 10,671 ms | 内部构成 |
|---|---:|---:|---|
| `iter.next` | 3,472.5 | 32.5% | open 1,630.0（532,733×3.06µs）+ step 1,961.0（834,767×2.35µs）+ self 145.8 + decode 115.2 + buffer 6.6 |
| `table.put` root | 2,963.6 | 27.8% | ffi.put 1,533.7 + index BufferMgr 1,178.3 + ffi.get 421.5 + self 403.9 + encode 56.0 + native 193.9 |
| `buffer.get+release` root | 1,947.0 | 18.2% | Java BufferMgr 2.4 µs vs OFF 0.16 µs |
| `table.get` | 1,291.2 | 12.1% | ffi.get 3.51 µs/次 + self 183.4 + decode 146.2 + native 108.4 |
| `table.has` | 561.7 | 5.3% | — |
| `db.close` / `native.get` / `delete` / 其他 | 435.0 | 3.9% | 195.4 / 134.8 / 97.4 / 7.4 |

`table.put` 的 engine 内部（5.68 µs/put，临时插桩，只用组内比例）：
节点变更 2.74（48.3%）｜`release_all` 1.56（27.5%，其中 BufferMgr 还页 0.99）｜
下降 `cache.get` 1.11（19.5%）｜新建 0.06｜入口 0.20。

调用量（实测）：get 576,150｜put 254,165｜has 393,359｜delete 7,703｜
open 532,733｜next 834,767，合计 **2.60 M**（task16 §4.1；§7 另写 3.07 M，
差额来自边界/辅助调用，预算按 2.60 M 的明细算，3.07 M 用于上限校验）。

---

## 3. 每次操作预算表

口径：只算“新 ON 相对 Java OFF 的**净增**”。OFF 也要做的工作（节点变更、`DBRecord`
物化）不计入净增，除非新形态让它更慢。每个残余项标性质：**实测 / 推算 / 假设**。

| 桶 | 现测净增 | 新形态处置 | 残余 µs/操作 | 操作数 | 残余 (ms) | 性质 |
|---|---:|---|---:|---:|---:|---|
| 逐记录 open/step（含页取用、页组装） | 3,472.5 | 游标归 Rust；open 变句柄创建，step 变窗口内索引推进 | open 0.05 µs；窗口 0.25 µs/64 条 | 533k open；553k 窗口 | 170 | 推算 |
| 页取还（每操作） | ≈2,600（engine 2.67 µs/put + Java Bm 1,947） | 事务级 pin；Rust 单一 Bm | 0.02–0.08 µs/op | 2.6 M | 100 | 假设 |
| 整页复制 + 页组装 | ≈1,300–1,600 | 零拷贝视图，不打包、不整页 copy | 0 | 35.4 M | 10 | 推算 |
| parse（结构解析） | ≈500–900 | 页加载解析一次，视图随缓存 | ≈0 | 0.82 M 页加载 | 50 | 推算 |
| Java 物化（decode/encode/胶水） | 950 | 门面仍物化 API 返回的记录；内部消费者不再二次解码；encode 改字段直写 | 仅门面 0.55 µs × 537k | 537k | 150 | 推算 |
| 回滚副本（COW） | 80（0.3 µs/put×115k） | 保留（undo 需要 before-image） | 0.3 µs/写 | 115k | 80 | 实测推算 |
| 节点变更净差 | 现测只有 ON 侧 2.74 µs/put | 原地写应与 OFF 同量；净差取决于 journal/版本盖章 | 0.2–2.0 µs/put | 254k | 200 | **假设** |
| 索引旧记录点查 | 447（ffi.get 421.5+decode 7.3+native 18） | 叶内就地回调（已实现并过指纹） | 0 | 254k | 0 | 实测 |
| 索引/非 native 表 Java Bm | 1,947 | 全部并入 Rust Bm；同一页缓存 | ≈0 | — | 100 | 假设 |
| API 级 downcall 固定税 | ≈1,050（0.34 µs×2.6M + 胶水） | crossing 从 O(记录) 降到 O(窗口)+O(API) | 0.25–0.34 µs/次 | 1.78 M | 450 | 推算 |
| has/delete/close/native.get | 997 | 单次 crossing + 视图 | 0.25 µs/次 | 393k+ | 150 | 推算 |
| **合计** | **≈11,000** | | | | **1,460（中位）** | |

区间：

| | 下界 | 中位 | 上限 |
|---|---:|---:|---:|
| 存储层 Rust 化（L1′）净增（Phase 0 收窄后） | **≈0.90 s** | **≈1.38 s** | **≈2.11 s** |
| 对照门禁 1.745 s | 通过 | 通过 | **不通过** |

上限的三块来源：API downcall 0.60 s、节点变更净差 0.50 s、页取还 0.20 s；
再加 Java Bm 0.15 s、物化 0.20 s、has/delete 0.20 s、misc 0.08 s。

### 3.1 L2 上限收窄（仅作数字对照，不授权）

若把 `iter.next` 与高频 `get/put/has` 的消费者循环搬进 Rust：crossing 只剩外层工作单元
（≈0.1 M 次），Java 门面物化只剩 API 返回值，页取还归事务。同一张表的残余变成
≈0.10 + 0.05 + 0.10 + 0.05 + 0.08 + 0.20 + 0.10 ≈ **0.68 s（中位）、≈1.20 s（上限）**。
这是“L2 能大幅提升性能”的**推算证据**；按用户规则，仍需 Phase 0 实测才能作为授权依据。

---

## 4. 门禁判定与硬停

判定顺序（每一阶段都执行，不跳步）：

1. 以 Phase 0 实测替换上表的“假设”项，重算 L1′ 的**上限**。
2. 若 L1′ 上限 ≤ 1.745 s：按 L1′ 分阶段实现，逐阶段验四项指纹 + 项目字节，
   性能用 3×OFF / 3×ON、阈值取当轮 OFF 极差。
3. 若 L1′ 上限 > 1.745 s：**停下报数**，不得用“结构指标变好”替代墙钟结论。
   此时才把 L2 的实测证据摆上桌，由用户决定是否放开 L2；放开后同样以 L2 上限
   与 3×OFF/3×ON 判定。
4. 任何阶段若重算理论上限 > 门禁，立即停，不继续投入。

Phase 0 必须测掉的三个数（隔离微基准 + 计数，热路径不内联计时）：

| 待测项 | 方法 | 通过线 |
|---|---|---|
| API 级 downcall 单价 | 空 downcall（DA38 口径）+ 真实 get/put/has 计数 | ≤0.34 µs/次 |
| 节点变更净差 | 同一页集上 OFF 原地写 vs 新引擎写，隔离计时 | ≤1.0 µs/put |
| 索引表 Bm 是否可并入 Rust | 把索引表切到 Rust Bm 的对照实验，看 1.95 s 是否消失 | 差值 ≥1.0 s |

**Phase 0 结果（2026-12-02，见 `evidence/l1-btree/g6/phase0-narrowing/report.md`）**：
三项已测/已收窄；L1′ 上限 **≈2.11 s > 1.745 s**。按本稿第 4 条第 3 款
**停下报数，不进入实现**。要把上限压下去，只能进一步降低 crossing（会话/窗口/热循环
进 Rust），属于需要另行决策的 L2 范围，不在本稿授权内。

---

## 5. 边界保真

### 5.1 Java 兼容

- 公开面不变：`db.Table`、`db.DBRecord`、`db.Field`、迭代器接口、异常类型、可继承性。
- `TableStorage` 仍是 `NativeTableStorage` 的实现面；视图只存在于 native 内部，
  Java 看到的是同样的 `DBRecord`。
- 页格式不变：16 KiB plane、Java 兼容节点布局；Rust 只改“谁持有、怎么读”，不改字节布局。

### 5.2 双向交叉打开

- Rust 写出的 `.gbf` 必须能被纯 Java 打开并读到同一逻辑内容；Java 写出的必须能被
  Rust 打开。验收沿用现有双向交叉打开用例 + 四项指纹（指令/函数/符号/引用）与项目字节。
- 游标/窗口是进程内视图，不落盘，不影响交叉打开。

### 5.3 undo / redo

- 事务内第一次写某页时保存 before-image（现 `snapshot_original_once` 的语义），
  直到 commit/abort。事务级 pin 不能把 before-image 提前释放。
- 视图只读；写仍走“COW → 改页缓冲 → 标脏”，避免 Java 通过视图直接改到未提交页。
- abort 必须把 pin 与 before-image 一起回滚；commit 后 before-image 交 undo 日志。

### 5.4 checkpoint / save

- 脏页按 buffer id / 版本顺序回写；版本盖章仍在第一次标脏时完成，不能因为页被 pin
  跨越多个操作而漏盖。
- checkpoint 不得丢失未回写页；save 序列化出的页字节必须与 Java 路径逐字节一致
  （用项目字节 + 四项指纹判）。
- 打开周期的 change-map / versioned / recovery 源若仍回退 Java，L1′ 只对导入周期成立；
  这部分在 Phase 3（buffer 源收进 Rust）解决，不阻塞 Phase 1。

### 5.5 root 搬迁

- put/delete 返回 root buffer id；分裂/新建 root 时语义不变。事务结束时把最终 root
  写回表头，Java 的 change-map 观察到的仍是同一个 id。
- 游标在 root 搬迁后必须失效或重定位；窗口数据在搬迁前已交付的部分不受影响。

---

## 6. 阶段与验收

| 阶段 | 内容 | 验收 |
|---|---|---|
| Phase 0 | 三个待测项的隔离微基准 + 计数；重算上下限 | 四项指纹不变；上限判定表；不写产品逻辑 |
| Phase 1 | Rust 页缓存 + 解析视图 + 事务 pin + 游标窗口 + 单一 Bm | 四项指纹 + 项目字节逐项一致；3×OFF/3×ON，阈值=OFF 极差 |
| Phase 2 | （仅在 Phase 0/1 证明必要时）热消费者循环进 Rust | 同上；并加“每记录 Java 分配=0、每记录 crossing=0”的结构验证 |
| Phase 3 | 打开周期 buffer 源收进 Rust | 打开周期按实例判据全绿；交叉打开；3×OFF/3×ON |

每一阶段的停止条件：四项指纹任一不一致立即停；理论上限仍高于门禁立即停并报数。

---

## 7. 明确不做 / 风险

- 不继续压单次 open 单价（探针 +0.267 s、锚点 +5.84 s 已实测为负）。
- 不用“批量 ABI 单独”替代循环迁移：它只覆盖 open/next，残差仍在。
- 不拿结构指标（crossing 数、分配数、缓存命中率）替代墙钟结论。
- 最大风险是“节点变更净差”与“API downcall 单价”两个假设；Phase 0 之前不给达标承诺。
- 索引表 Java BufferMgr 为什么比 OFF 慢 7.6 倍，task16 明确写“测不出来”；
  若 Phase 0 仍测不出，按“测不出来”记录，不用比例顶替。

---

## 8. 依据

- `docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md` §0–§6（全部现测）。
- `docs/programdb/evidence/l1-btree/g6/phase0-narrowing/report.md`（Phase 0 三个待测项）。
- `docs/programdb/design/endgame-storage-record-access-plan.md`（Phase 0–4 方向）。
- `docs/programdb/decision-log.md` DA38（空 downcall 20 ns 下限）、DA42（归因）、
  DA45（已由 DA62 撤销架构结论）、DA46（门禁口径）、DA62（撤销逐条定案）、DA63（本稿）。
