# G6「事件产生与引擎自证」设计草案

日期：2026-12-14（Asia/Tokyo）
状态：**草案**（仅设计，不改源码、不改测试、不写证据文件）
适用范围：`native/ghidra-native` 存储内核；Java 侧只作为 oracle 引用，不作为产品能力

依据与硬约束：
- `docs/programdb/design/t1-foundation-spec.md:62` G6 = A13 + A12；`:70` G6 → O6；`:71` `.gbf` 布局不变、ABI append-only；`:72` 无 JVM 证据；`:74` 不翻任何开关默认；`:75` 证据落 `docs/programdb/evidence/rust-core/g6/CONTRACT.md`（**本代理不写该文件**）。
- `docs/programdb/design/t1-foundation-spec.md:93` DA174：O6 事件粒度 = **严格逐事件顺序**；批边界合并只作后续性能优化，不得改变可观察事件序列；批量禁事件沿用 Java `setEventsEnabled` 语义。
- `docs/programdb/design/t1-target-spec.md:216` 事件**产生规则与顺序归 Rust**、派发到 Java 监听器归壳；`:261` O6 = 事件类型、顺序、参数、批量禁事件行为相同。
- `docs/programdb/design/t1-target-spec.md:101-102` Rust 引擎不得做 Java 监听器派发；Java 薄壳不得做事件产生判断。

---

## 0 背景：为什么要定义两层事件

调研发现 Java 侧存在**两个不同的事件层**，G6 必须同时对齐，但不能混为一谈：

| 层 | Java 载体 | 作用 | 与 `eventsEnabled` 的关系 |
|---|---|---|---|
| **存储层（row-level trace）** | `TraceSink`（`Ghidra/Framework/DB/src/main/java/db/TraceSink.java:26-42`） | 存储引擎 swap 的等价性仪器；记录 record numbering / deletion policy / transaction bracketing | **不受** `eventsEnabled` 控制（静态 trace，只要 property 打开就记） |
| **域对象层（listener event）** | `DomainObjectAdapter.fireEvent`（`Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectAdapter.java:320-328`） | 向 `DomainObjectListener` 派发变更 | **受** `eventsEnabled` 门控（`:322`） |

结论（设计基线）：
- **O6 判据的"事件类型/顺序/参数"以存储层 `TraceSink` 序列为基准**——它是无 JVM 可自证的、逐事件的、带事务边界的序列，且正是 T1 swap 原本用于对拍的仪器（`TraceSink.java:29-34`）。
- **O6 判据的"批量禁事件行为"以域对象层 `setEventsEnabled` 为基准**——它有明确的抑制/恢复语义（`DomainObjectAdapter.java:331-343`），并被 `ProgramDB.setLanguage` 用作"批量操作期间禁事件、结束后统一 fire"的实操模式（`ProgramDB.java:2055`、`:2160-2162`）。
- 两层通过统一事件队列合流：每条事件携带 `visible` 批标志；存储层事件永远入队（保证严格顺序可自证），域对象层门控只决定 `poll` 的可见视图。

---

## 1 事件模型

### 1.1 Rust 侧事件类型枚举

`gn_event_type` 与 Java `TraceSink` 的事件名逐项对应，另加域对象层恢复事件：

| 值 | 符号 | Java 对应 | 触发点 |
|---:|---|---|---|
| 1 | `GN_EV_GET_KEY` | `TraceSink.event("getKey", ...)`（`Table.java:865-866`） | `alloc_key` |
| 2 | `GN_EV_PUT` | `TraceSink.event("put", ...)`（`Table.java:1319-1321`） | `put_body_observed`（长键表） |
| 3 | `GN_EV_DELETE` | `TraceSink.event("delete", ...)`（`Table.java:1487-1488`） | `delete_key_in`（长键表） |
| 4 | `GN_EV_PUT_FIELDKEY` | `TraceSink "put"`，key=null（`Table.java:871-879`） | `fieldkey_write(Some(..))` |
| 5 | `GN_EV_DELETE_FIELDKEY` | Java 非 `LongField` 删除**无 trace**（`Table.java:1670-1685`）；此类型为 Rust 自证扩展 | `fieldkey_write(None)` |
| 6 | `GN_EV_TXN_BEGIN` | `TraceSink "txnBegin"`（`TraceSink.java:121-124`） | `gn_txn_begin`，depth 0→1 |
| 7 | `GN_EV_TXN_END` | `TraceSink "txnEnd"`（`TraceSink.java:130-131`） | `gn_txn_commit`，depth→0 |
| 8 | `GN_EV_ROLLBACK` | `TraceSink "rollback"`（`TraceSink.java:130-131`） | `gn_txn_abort`，depth→0 |
| 9 | `GN_EV_RESTORED` | `DomainObjectEvent.RESTORED`（`DomainObjectAdapter.java:334-340`） | `gn_events_set_enabled(false→true)` |
| 10 | `GN_EV_REBUILD` | `TraceSink "rebuild"`（`Table.java:510-517`） | **预留**：Rust 无 rebuild 导出，当前不产生（见 §6） |

对拍映射（O6 判据归一化）：`GN_EV_PUT_FIELDKEY` ↔ Java `"put"`（key=null）；`GN_EV_DELETE_FIELDKEY` 为 Java 无对应项的扩展事件，**不进入默认 O6 对拍序列**，仅用于自证覆盖；`GN_EV_RESTORED` ↔ Java `DomainObjectEvent.RESTORED`（域对象层）。

### 1.2 事件结构与字段

新类型（append-only，不改任何既有结构）：

```c
typedef struct gn_event {
    int64_t  seq;        /* 每 bm 单调序号，clear 不重置 */
    int32_t  type;       /* gn_event_type 之一 */
    int32_t  len;        /* payload 字节数；不适用为 0 */
    int64_t  table_num;  /* master record key 作表标识；句柄级事件为 0 */
    int64_t  key;        /* 行键；无单键值 GN_EVENT_NO_KEY = INT64_MIN */
    int64_t  txn;        /* 事务序号，对应 TraceSink.txn */
    int32_t  depth;      /* 事件产生时的 G2 事务深度 */
    uint8_t  visible;    /* events_enabled 门控结果：1 可派发，0 被抑制 */
    uint8_t  reserved[3];
} gn_event;               /* 48 bytes, align 8 */
```

字段来源均可逐项回溯到 Java oracle：
- `type` / `table` / `key` / `len` / `txn` 是 `TraceSink.event(String,String,long,int)` 写出的五个字段（`TraceSink.java:77-109`）；`table` 在 Rust 侧用 `table_num` 代替表名（表名映射是壳的职责，见 §6 风险）。
- `key = INT64_MIN` 对齐 `TraceSink.NO_KEY = Long.MIN_VALUE`（`TraceSink.java:50`）。field-keyed record 取 key 会抛异常并被吞成 `NO_KEY`（`Table.java:871-879`）。
- `depth` 取自 G2 的 `txn_depth`（`bmgr.rs:2414`；FFI `gn_txn_depth`，头文件 `:1831`），使"嵌套事务内事件"可自证而不改变事件顺序。
- `visible` 是域对象层 `eventsEnabled`（`DomainObjectAdapter.java:57`、`:322`）在事件产生瞬间的快照，不事后改写。

**顺序保证**：`seq` 在事件**产生点**分配，严格单调；DA174 禁止任何批边界合并改变 `seq` 的顺序。批合并只能作为不改变可观察序列的性能优化（例如把连续 `PUT` 的派发打包），不得重排/丢弃 `seq`。

### 1.3 事件队列 vs 回调注册：取舍

本 checkout **没有统一 db handle**：`gn_table_*` 以 `gn_handle table` 为句柄，`gn_txn_*` 以 `gn_handle bm`（bmgr）为句柄（`include/ghidra_native_db.h:1828-1834`）。事件源必须附着到某个既有句柄。

**选定：append-only 导出 `gn_event_poll`（拉取）**，队列挂在 `gn_handle bm` 上，与 G2 事务复用**同一个 bmgr handle 与同一 per-handle 锁语义**（`ffi_bmgr.rs:1-15`：每 slot 存 `Arc<Mutex<Bm>>`，多线程在 per-handle lock 上排队）。理由：

1. **句柄复用**：`bm` 是唯一跨 table 的 handle，且 G2 已用它承载事务真相；回调注册要么新增 registration handle，要么把回调表硬塞进 table handle，皆破坏"与 G2 同口径"。
2. **重入/异常安全**：现成 `put_observed` 的 observer 已明确"可重入本 ABI 操作另一张表"（`ffi_table.rs:780`）。通用事件回调在 Rust 持锁期间跨 FFI 调 Java，会把 Java→Rust→Java 链叠进 `catch_unwind` 边界，异常与锁序都不可控；poll 把派发时机交给壳，符合 `t1-target-spec.md:216`"派发到 Java 监听器归壳"。
3. **无 JVM 自证**：A12 要求不经 Java 的读取/执行用例（`t1-foundation-spec.md:72`）。poll 可在纯 Rust 测试里直接断言事件序列；回调注册无 JVM 时无从验证。
4. **append-only 纪律**：poll 只新增符号与新增 struct，不改 `gn_table_*` / `gn_txn_*` 任何签名（对照 `include/ghidra_native_db.h:1742-1763` 的 `gn_table_shape` 扩展范例）。

未选方案（记录备查）：`gn_event_register(callback, ctx)`。若未来需要低延迟派发，可作为**新增符号**追加，仍不改既有导出；但当前不作为 O6 判据载体。

### 1.4 新增导出（append-only）

```c
#define GN_EVENT_NO_KEY  INT64_MIN

int32_t gn_event_count(gn_handle bm, int32_t *out_count, uint8_t visible_only);
int32_t gn_event_poll(gn_handle bm, gn_event *dst, int32_t cap,
                      int32_t *out_len, uint8_t visible_only);
int32_t gn_event_clear(gn_handle bm);
int32_t gn_events_set_enabled(gn_handle bm, uint8_t enabled);
int32_t gn_events_enabled(gn_handle bm, uint8_t *out_enabled);
int32_t gn_event_suppressed_count(gn_handle bm, int64_t *out_count);
```

纪律：
- 沿用 `ffi_table.rs:1-12`：body 在 `catch_unwind` 内；NULL out 指针 → `GN_E_ILLEGAL_ARG`（`ffi_table.rs:39-45`）；**调用者分配并拥有所有 buffer，无 Rust-owned allocation escapes export**。
- `poll` 为消费式：从队头取最多 `cap` 条、`*out_len` 返回实取数；`visible_only=1` 时只返回 `visible=1` 的事件（模拟 listener 派发视图），`0` 返回全量（自证视图）。`clear` 只清队列不清 `seq`。
- **不改** `native/ghidra-native/src/lib.rs:32` 的 `GN_ABI_VERSION`（新增符号不属破坏性变更，与 G1/G2 追加时相同；对照 `include/ghidra_native_db.h:678-687` 那次扩结构才升版）。
- `native/ghidra-native/tests/abi_declarations.rs` 的实现阶段需纳入新符号一致性检查（本设计只记录，不改测试）。

---

## 2 产生点（严格逐事件顺序）

### 2.1 注入点表

所有注入点位于 `native/ghidra-native/src/db/btree/engine.rs` 与事务 FFI，而非仅在 FFI 层——因为 session 路径也复用同一底层函数（`engine.rs:3140-3149 session_put_body_observed`、`:3155-3157 session_delete_key`），只在 FFI 注入会漏掉 session 写入。

| 事件 | 函数（file:line） | 注入位置 | 参数 |
|---|---|---|---|
| `GET_KEY` | `alloc_key`（`engine.rs:2929-2934`） | `refresh_max_key` 之后、`return next_key_after(...)` 之前；对齐 `Table.getKey` 在返回前 trace（`Table.java:862-868`） | `key=返回值`, `len=0`, `table_num=当前表` |
| `PUT` | `put_body_observed`（`engine.rs:1023-1035`） | **进入** `put_body_observed_in` **之前**（`:1030` 前），在 observer 之前；对齐 Java `putRecord` 的 trace 在 `storage.put(observer)` 之前（`Table.java:1319-1321` vs `:1355`） | `key`, `len=body.len()`, `table_num` |
| `DELETE` | `delete_key_in`（`engine.rs:2521-2534`） | 进入函数时、`view_epoch++`（`:2524`）之前；对齐 Java `deleteRecord(long)` 写入前 trace（`Table.java:1484-1489`） | `key`, `len=0`, `table_num` |
| `PUT_FIELDKEY` | `fieldkey_write`（`engine.rs:1257-1265`） | 确认 `body=Some` 且进入阶段提交**之前**（未找到/拒绝时 Java 也不产生事件，见 `engine.rs:2012 txn.abort()`）；`key=NO_KEY`（field-key 无 long key，`Table.java:871-879`） | `len=body.len()`, `table_num` |
| `DELETE_FIELDKEY` | `fieldkey_write`（同上） | `body=None` 且确实删除成功之后（扩展事件，见 §6） | `key=NO_KEY`, `len=0`, `table_num` |
| `TXN_BEGIN` | `gn_txn_begin`（`ffi_bmgr.rs:1027`） | `txn_begin()`（`bmgr.rs:2404`）返回 depth 0→1 时 | `table_num=0`, `txn=++seq_txn` |
| `TXN_END` | `gn_txn_commit`（`ffi_bmgr.rs:1046`） | `txn_commit()`（`bmgr.rs:2430`）返回 depth→0 且 `out_committed=1` 时 | `table_num=0` |
| `ROLLBACK` | `gn_txn_abort`（`ffi_bmgr.rs:1063`） | `txn_abort()`（`bmgr.rs:2456`）返回 depth→0 时，**无论 `out_undone`**；对齐 Java `endTransaction` 在 `doEndTransaction` 之后（含 rollback 异常路径）仍发 trace（`DBHandle.java:507-519`） | `table_num=0` |
| `RESTORED` | `gn_events_set_enabled`（新增） | `enabled` 由 0→1 时 | `table_num=0`, `len=0` |

补充顺序事实：
- Java `putRecord` 的 trace 在 `++modCount` 与 `storage.put`/observer **之前**（`Table.java:1319-1321` → `:1346-1362`）；因此即使后续写失败，trace 事件已记录。Rust 的 PUT 事件也必须在 `:1030` 之前 emit，不依赖 `Result`。
- Java `deleteRecord(long)` 的 trace 在 `rootBufferId < 0` 的早退判断**之前**（`Table.java:1487-1488` vs `:1492-1494`），Rust DELETE 也不应在早退后 emit。
- Java `startTransaction` 在 `TraceSink.beginTransaction()` **之后**才 `++lastTransactionID`（`DBHandle.java:490-493`），Rust `txn` 序号只需单调递增，不要求等于 G2 depth。

### 2.2 不产生事件的操作（含判断依据）

| 操作 | 是否产生对外事件 | 依据 |
|---|---|---|
| `note_key_used` / `persist_max_key`（`engine.rs:2988-3008`、`:3044-3054`）高水位回写 master | **不产生** | Java 侧 `TableRecord.setMaxKey` 只改 master record 字段（`TableRecord.java:244-246`），**不调** `TraceSink.event`；`TraceSink` 只在 `Table`/`DBHandle` 显式埋点（`grep TraceSink` 仅命中 `Table.java:515,865,1319,1487`、`DBHandle.java:490,510`）。这是**内部 master 回写**，不是用户表写。 |
| `bind_master`（`engine.rs:2940-2969`）、`refresh_max_key`（`:2976-2988`） | **不产生** | 纯读/绑定，Java 无对应 trace 点。 |
| `put_body` 的 no-op observer 包装（`engine.rs:1015-1017`） | 不重复产生 | 它是同一 `put_body_observed` 路径，事件只在 `put_body_observed` 统一 emit。 |
| `deleteRecord(Field)` 非 `LongField` 分支（`Table.java:1670-1685`） | Java **无** `delete` 事件 | `Table.java:1678-1680` 只有 `LongField` 才转 `deleteRecord(long)`（那里才 trace）；其它字段键删除静默。Rust 的 `DELETE_FIELDKEY` 是标注过的自证扩展，**不得**混入默认 O6 对拍序列。 |
| 二级索引回调 `insertedRecord`/`updatedRecord`（`Table.java:1355-1362`） | 不额外产生 | Java 的 `put` 事件在回调之前，回调是索引表自身的 `putRecord`，会产生**属于索引表**的 `PUT` 事件；Rust 侧若由壳维护索引，同样由各自表的 put 路径产生，不在 G6 重复埋点。 |
| schema 校验失败 / `GN_E_SCHEMA_VERSION`（`engine.rs:2946-2962`） | 不产生 | 无成功写操作，对齐 Java 失败即抛、无 trace。 |

### 2.3 严格顺序的实现约束

- 注入必须是"进入写路径时 emit，再执行写"，而非"写成功后 emit"；因为 Java trace 也是请求级而非生效级（`Table.java:1319-1321`）。
- abort 不回滚已 emit 的操作事件：`DBHandle.endTransaction` 先 `doEndTransaction`（undo）再 `TraceSink.endTransaction(false)`（`DBHandle.java:507-519`），所以 `PUT`/`DELETE` 保留，队尾追加 `ROLLBACK`。
- 嵌套事务只在外层 0→1 / →0 发边界事件；Java `DBHandle.startTransaction` 在已开启时直接抛 `IllegalStateException`（`DBHandle.java:484-486`），不存在嵌套 `txnBegin`；G2 的嵌套 depth 只是引擎重入计数，不应产生额外边界事件。

---

## 3 批量禁事件

### 3.1 Java 语义（精确）

`DomainObjectAdapter.java:320-343`：
- `fireEvent(ev)` **总是** `modificationNumber++`（`:321`），但只有 `eventsEnabled` 为真才 `docs.fireEvent(ev)` 并遍历 `changeSupportMap` 派发（`:322-327`）。即：抑制期间事件对象在方法层"产生"、计数前进，但**监听器观察不到、也不排队**。
- `setEventsEnabled(false)`：仅翻转标志，**不补发、不排队**。
- `setEventsEnabled(true)`（false→true）：构造**一条** `new DomainObjectChangeRecord(DomainObjectEvent.RESTORED)` 并派发（`:334-340`），**不补发**被抑制的逐条事件。
- 批合并只发生在 `DomainObjectChangeSupport`：把 `recordsQueue` 全部合成一个 `DomainObjectChangedEvent` 后清空（`DomainObjectChangeSupport.java:75-85`），**只改封装，不丢记录、不重排记录**（`fireEvent` 按入队顺序 `:170-179`）。这印证 DA174"批边界合并不得改变可观察事件序列"。

### 3.2 Rust 等价：`gn_events_set_enabled`

决断：**抑制期间"产生但标记"**——事件仍入队并分配 `seq`，但 `visible=0`；`poll(visible_only=1)` 不返回它们（= Java 监听器观察不到），`poll(visible_only=0)` 可返回全量用于自证（= Java `modificationNumber` 仍前进的可观测代理）。理由：
- 忠实于 Java `fireEvent` 的"计数前进、派发门控"（`DomainObjectAdapter.java:321-327`）；
- 保住 DA174 的严格逐事件顺序：抑制期不打断 `seq`，恢复后序号连续；
- 自证用例可以在无 JVM 条件下同时断言"全量序列"和"派发视图"。

具体语义：
1. `gn_events_set_enabled(bm, 0)`：此后新事件 `visible=0`；已入队事件的 `visible` **不回改**（对应 Java 已派发的事件不会撤回）。
2. `gn_events_set_enabled(bm, 1)`：翻转；**仅当**上一状态为 0 时追加一条 `GN_EV_RESTORED`（`visible=1`），不重放被抑制事件（`DomainObjectAdapter.java:334-340`）。
3. 重复设置同一值：无操作、无事件（`DomainObjectAdapter.java:332` 的 `if (eventsEnabled != v)`）。
4. `gn_event_suppressed_count` 返回 `visible=0` 事件累计数，模拟 `modificationNumber` 的单调性，供自证断言。

### 3.3 与事务 commit/abort 的交互

- `eventsEnabled` 是**域对象层**状态，`txn` 是 **DBHandle/引擎层**状态，二者正交：Java `setEventsEnabled` 不触碰 `TraceSink`，`DBHandle.startTransaction/endTransaction` 也不检查 `eventsEnabled`（`DBHandle.java:480-519`）。Rust 侧同样：`gn_events_set_enabled` 不影响 `GN_EV_TXN_BEGIN/TXN_END/ROLLBACK` 的产生与顺序，只影响其 `visible` 标志。
- 因此一个"批量禁事件的事务"自证序列为：`TXN_BEGIN(v=1)` …禁事件… `PUT(v=0)` …恢复… `RESTORED(v=1)` `PUT(v=1)` `TXN_END(v=1)`。派发视图 = 去掉 `v=0` 项；全量视图 = 原序列。
- abort 与禁事件叠加时：`ROLLBACK` **仍入队**（对齐 Java rollback trace 不受 `eventsEnabled` 影响），其 `visible` 按当时状态标记；已入队的 `PUT`/`DELETE` 不因 abort 删除（§2.3）。

---

## 4 自证用例集（无 oracle 时）

判据形态：纯 Rust/FFI 用例调用 `gn_event_poll(..., visible_only=0)` 取全量序列，断言"事件类型序列"；必要时再取 `visible_only=1` 断言派发视图。每个用例先红（缺事件 ABI 时编译/断言失败）后绿（实现后转绿），符合 `t1-foundation-spec.md:69`。

记法：`GET_KEY / PUT / DELETE / PUT_FIELDKEY / DELETE_FIELDKEY / TXN_BEGIN / TXN_END / ROLLBACK / RESTORED`，括号内为关键参数；`[…]` 为一个事务段。

1. **单 put（insert）**：`alloc_key` → `put_body(k)`。
   期望：`GET_KEY(k=N) → PUT(k=N, len=L)`。
   要点：`GET_KEY` 不占键；PUT 在 observer 之前（§2.1）。

2. **update 同一键**：`put_body(k=7,bodyA)` → `put_body(k=7,bodyB)`（不调 alloc_key）。
   期望：`PUT(k=7,len=lenA) → PUT(k=7,len=lenB)`。
   要点：update 与 insert 事件类型相同，靠 `len`/old-body observer 区分（Java 同为 `"put"`，`Table.java:1319-1321`）。

3. **delete（长键）**：`delete_key(k=7)`（存在）→ 再一次（不存在）。
   期望：`DELETE(k=7) → DELETE(k=7)`。
   要点：Java `deleteRecord(long)` 无论早退与否都先 trace（`Table.java:1487-1494`）；Rust 同样在进入 `delete_key_in` 时 emit。

4. **fieldkey 写**：`put_fieldkey(body)` → `delete_fieldkey`。
   期望（全量视图）：`PUT_FIELDKEY(key=NO_KEY,len=L) → DELETE_FIELDKEY(key=NO_KEY)`。
   期望（O6 对拍视图，映射后）：`PUT(key=null,len=L)`，第二项剔除（Java 非 LongField 删除无 trace，`Table.java:1670-1685`）。
   要点：覆盖 §2.2 的不对称，避免把扩展事件误计入 O6 对拍。

5. **键分配**：连续两次 `alloc_key`（无 put）→ `put_body(k=N)` → 再次 `alloc_key`。
   期望：`GET_KEY(k=N) → PUT(k=N) → GET_KEY(k=N+1)`。
   要点：alloc 是 peek、不改高水位（`engine.rs:2925-2934`），与 Java `Table.getKey()`（`Table.java:862-868`）一致；键分配事件必须独立于 put 事件。

6. **事务内多事件顺序**：`gn_txn_begin` → `alloc_key` → `put_body` → `delete_key` → `gn_txn_commit`。
   期望：`TXN_BEGIN → GET_KEY → PUT → DELETE → TXN_END`。
   要点：严格逐事件顺序、无合并；边界事件由 G2 handle 产生，操作事件由 table handle 产生，按 `seq` 合流。

7. **批量禁事件**：`gn_events_set_enabled(false)` → `put_body` → `gn_events_set_enabled(true)` → `put_body`。
   期望（全量）：`PUT(v=0) → RESTORED(v=1) → PUT(v=1)`。
   期望（派发视图）：`RESTORED → PUT`。
   要点：不补发被抑制事件（`DomainObjectAdapter.java:334-340`）；重复 `set_enabled(false)` 不产生 RESTORED。

8. **abort 后事件序列**：`gn_txn_begin` → `put_body(k=1)` → `put_body(k=2)` → `gn_txn_abort` → `alloc_key`。
   期望：`TXN_BEGIN → PUT(k=1) → PUT(k=2) → ROLLBACK → GET_KEY(k=1)`。
   要点：操作事件不随 undo 撤销（`DBHandle.java:507-519`）；`GET_KEY` 回到 1 证明 G1 高水位在 abort 后复用（G3 交界，`engine.rs:2972-2987`）。

覆盖矩阵：单 put/update/delete（1–3）、fieldkey 写（4）、键分配（5）、事务内多事件顺序（6）、批量禁事件（7）、abort（8）——满足至少 6 个、覆盖任务列举的全部类别。

---

## 5 与既有单元的边界

| 单元 | 交界 | 本设计的作用 |
|---|---|---|
| **G1 键分配** | `alloc_key`（`engine.rs:2929-2934`）产生 `GET_KEY`；`note_key_used`/`persist_max_key`（`:2988-3008`、`:3044-3054`）**不产生**事件 | 事件模型不改 G1 的高水位算法，只在 peek 与成功 put 后加观测点；用例 5/8 复用 G1 的 `key_state` 断言 |
| **G7 fieldkey 写** | `fieldkey_write`（`engine.rs:1257`）注入 `PUT_FIELDKEY`/`DELETE_FIELDKEY` | 不改 G7 的 staged commit / chained 体写形态；事件在阶段提交成功路径注入，失败/未找到不产生 |
| **G2 事务** | `gn_txn_begin/commit/abort`（`ffi_bmgr.rs:1027/1046/1063`）注入边界事件；复用 `gn_handle bm` 与 per-handle 锁 | 不改 `txn_depth`/`txn_commit`/`txn_abort` 语义（`bmgr.rs:2414/2430/2456`）；只新增 `gn_event_*` 符号 |
| **G3 回滚键复用** | 用例 8 的 abort 序列同时验证键复用 | 事件序列作为 G6 后增强判据（`t1-foundation-spec.md:96`），不替代 G3 的页级 undo 判据 |

`.gbf` 布局不变 / ABI append-only 落点：
- 事件仅写入**进程内队列**，不落盘、不改任何页格式或 master record 列；`persist_max_key` 仍走既有长键写路径（`engine.rs:3041-3054`），因此 `.gbf` 字节布局零改动。
- ABI 只**新增** `gn_event` 结构和 6 个 `gn_event_*` 导出；`gn_table_*`、`gn_txn_*` 的签名与 `gn_table_shape`/`gn_key_state` 的布局逐字节不变（对照 `include/ghidra_native_db.h:1742-1763`、`:1765-1806` 的既有 append-only 范例）。
- 不改 `GN_ABI_VERSION`（`lib.rs:32`）；证据文件 `docs/programdb/evidence/rust-core/g6/CONTRACT.md` 由后续实现代理写，本设计不创建。

---

## 6 未覆盖 / 风险

1. **表名 vs `table_num`**：Java `TraceSink` 记录 `getName()` 字符串（`TraceSink.java:94-101`），Rust 事件只有 `table_num`（master record key）。O6 对拍需壳侧建立 `name ↔ table_num` 映射或测试侧归一化；这是已知差异，不是等价性缺口，但必须在证据中显式钉住。
2. **`DELETE_FIELDKEY` 的扩展身份**：Java 非 `LongField` 删除无 trace（`Table.java:1670-1685`），该事件类型不进入默认 O6 对拍序列。若 owner 要求 O6 覆盖 field-key delete，需要裁决"以 Rust 扩展为准还是以 Java 无事件为准"。
3. **锁序风险**：事件 emit 从 table engine 锁内调用（`engine.rs:1029 with_engine_mut`），而队列挂在 bm slot（per-handle `Mutex<Bm>`，`ffi_bmgr.rs:1-15`）。必须固定锁序 **table → bm**，并禁止反向获取；实现时需评审 `gn_txn_*`（直接持 bm 锁）与 table 写路径是否交错。备选：独立全局 `Mutex<EventQueues>` 按 `bm` keyed，但要额外论证跨 handle 的 `seq` 顺序。
4. **索引表事件的归属**：Java 二级索引回调会触发索引表的 `putRecord`/`deleteRecord`（`Table.java:1355-1362`），产生属于索引表的事件。若壳侧索引维护顺序与 Java 不同，事件序列会分叉；这属于 G7/壳的边界，G6 只保证"已发生的表写各产生一条事件"。
5. **`GN_EV_REBUILD` 预留未实现**：Java `Table.rebuild` 有 trace（`Table.java:510-517`），Rust 无 rebuild 导出，当前不产生该事件；若后续补 rebuild ABI，须同步加入事件。
6. **批边界合并的性能优化**：DA174 允许后续做合并优化，但任何实现必须证明 `poll` 返回的事件序列（类型/顺序/参数/`seq`）逐项不变；合并只能作用于"派发给监听器的封装层"，不能作用于 Rust 队列。
7. **`eventsEnabled` 初值**：Java 初值为 `true`（`DomainObjectAdapter.java:57`）。Rust 侧每 bm 队列必须默认 enabled=1；若从 Java 传入不同初值，需壳侧在打开时显式同步，否则 RESTORED 序列会错位。
8. **证据文件与测试**：本设计不写 `docs/programdb/evidence/rust-core/g6/CONTRACT.md`、不改 `native/ghidra-native/tests/abi_declarations.rs`；这两项是实现阶段的出口动作，需在契约中逐条核销（先红后绿、O6 全绿、无 JVM 证据、append-only 声明检查）。

---

## 附录：关键 file:line 事实清单

1. `Ghidra/Framework/DB/src/main/java/db/TraceSink.java:26-42` — trace 是 storage-engine swap 的等价性仪器，写失败静默禁用；`:47` property、`:50` `NO_KEY=Long.MIN_VALUE`、`:77-109` 五字段 JSON。
2. `Ghidra/Framework/DB/src/main/java/db/TraceSink.java:121-124` / `:130-131` — `txnBegin`（txn++）/ `txnEnd`|`rollback`。
3. `Ghidra/Framework/DB/src/main/java/db/Table.java:862-868` — `getKey()` 在返回前 `TraceSink.event("getKey", ...)`。
4. `Ghidra/Framework/DB/src/main/java/db/Table.java:871-879` — field-key record 取 key 抛异常被吞成 `NO_KEY`。
5. `Ghidra/Framework/DB/src/main/java/db/Table.java:1316-1334` / `:1319-1321` — `putRecord` 写入前 trace `"put"`；`:1355-1362` 索引 observer 在其后。
6. `Ghidra/Framework/DB/src/main/java/db/Table.java:1484-1489` — `deleteRecord(long)` 写入前 trace `"delete"`；`:1670-1685` `deleteRecord(Field)` 仅 `LongField` 转发、其余无 trace。
7. `Ghidra/Framework/DB/src/main/java/db/Table.java:510-517` — `rebuild` trace（Rust 无对应导出）。
8. `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:480-494` / `:507-519` / `:532-564` — 事务 begin/end trace 位置；rollback 分支 undo + reload + 抛异常后仍发 trace。
9. `Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectAdapter.java:320-328` — `fireEvent` 先 `modificationNumber++`，仅 `eventsEnabled` 时派发。
10. `Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectAdapter.java:331-343` — `setEventsEnabled(false→true)` 发一条 `RESTORED`，不补发；`:57` 初值 true。
11. `Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectChangeSupport.java:75-85` — 队列合并只改封装、不丢不重排；`:170-179` 按序入队。
12. `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDB.java:2055` / `:2160-2162` — 批量操作禁事件、结束统一 fire 的实操模式。
13. `native/ghidra-native/src/db/btree/engine.rs:1023-1035` — `put_body_observed`；`:1030` 写路径、`:1032` `note_key_used`。
14. `native/ghidra-native/src/db/btree/engine.rs:1047-1055` / `:1257` — field-key put/delete 与 `fieldkey_write` 单一入口。
15. `native/ghidra-native/src/db/btree/engine.rs:2517-2534` — `delete_key`/`delete_key_in`（`:2524` view_epoch++）。
16. `native/ghidra-native/src/db/btree/engine.rs:2929-2934` — `alloc_key`（peek，不改高水位）。
17. `native/ghidra-native/src/db/btree/engine.rs:2940-2969` / `:2988-3008` / `:3044-3054` — `bind_master` / `note_key_used` / `persist_max_key`（内部 master 回写，不产生对外事件）。
18. `native/ghidra-native/src/db/bmgr.rs:2404/2414/2430/2456/2477` — `txn_begin`/`txn_depth`/`txn_commit`/`txn_abort`/`txn_is_changed`。
19. `native/ghidra-native/src/db/ffi_bmgr.rs:1027/1046/1063` — 已有事务 FFI 导出（复用 bm handle）。
20. `native/ghidra-native/src/db/ffi_table.rs:1-12` / `:39-45` / `:679-707` / `:780` — 导出纪律（catch_unwind、out 指针校验、调用者拥有 buffer）与 per-put observer 可重入。
21. `native/ghidra-native/include/ghidra_native_db.h:1742-1763` / `:1765-1806` / `:1808-1834` — append-only 声明范例、G1/G2 新增符号范例。
22. `native/ghidra-native/src/lib.rs:32` — `GN_ABI_VERSION = 0x0001_0001`（新增符号不改版本）。

（调研结论：Java `db` 包内**不存在** `DBChangeEvent` 类，`grep DBChangeEvent` 全仓零命中；`Ghidra/Framework/DB/src/main/java/db/` 下 `TraceSink` 是唯一的 row-level 事件埋点，域对象层事件由 `DomainObjectAdapter` 承载。Rust `src/db/` 内除 per-put `observer` 与 `gn_monitor` 取消回调外，**无**事件队列/发布机制；头文件无 `gn_event_*` 导出。）
