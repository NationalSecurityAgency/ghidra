# G6 事件生产 + 引擎自证（A13 + A12）— 单元完成记录

日期：2026-12-14　裁决：DA174（设计稿 `docs/programdb/design/g6-event-design.md`）　状态：**已落地并转绿（DA175 收口：队列按需扩容，不丢事件）**

> **修订（2026-12-14，DA175 收口）**：按 DA175 `Q1` 补句「事件队列不得丢事件，溢出须显式失败或扩容」，本单元选择**扩容**路径——删除 `EVENT_QUEUE_CAP`、`dropped` 计数与丢最旧分支，`VecDeque` 按需增长；`push` 永远保留事件，`seq` 不受影响。无 ABI/导出变化。证据见 `docs/programdb/evidence/rust-core/da175/`。

## 搬运了什么

- 新增 `native/ghidra-native/src/db/events.rs`（344 行）：
  - `GN_EVENT_NO_KEY = i64::MIN`，对齐 `TraceSink.NO_KEY = Long.MIN_VALUE`
    （`Ghidra/Framework/DB/src/main/java/db/TraceSink.java:50`）；
  - `GN_EV_GET_KEY=1 … GN_EV_REBUILD=10` 十个事件类型（`GN_EV_REBUILD` 为预留，当前不产生）；
  - `GnEvent`：48 字节 / align 8，字段顺序 `seq, kind, len, table_num, key, txn, depth, visible, reserved[3]`；
    Rust 侧字段名 `kind` 对应 C 头 `type`（`type` 是 Rust 关键字）；
  - `EventQueue`：`VecDeque`，按需扩容、不丢事件（DA175），
    `seq` 单调不减、`clear` 不重置；`txn` 在 `TXN_BEGIN` 时自增；`enabled` 门控 + 累计 `suppressed`；
  - `emit(bm, kind, table_num, key, len)`：把事件交给 `Bm::record_event`。
- `native/ghidra-native/src/db/bmgr.rs`：`Bm` 新增 `pub(crate) events: EventQueue`，并提供
  `record_event(kind, table_num, key, len)`（取当前 `txn_depth` 记进 `depth`）与
  `record_txn_boundary(kind)`。队列挂在 bm 句柄上，跨所有 table 句柄可见，与 G2 共用同一 per-handle 锁。
- `native/ghidra-native/src/db/btree/engine.rs`（只在既有注入点加一行 emit）：
  - `alloc_key`（`:2984`）→ `GN_EV_GET_KEY`
    （Java `Table.getKey()` 的 trace，`Ghidra/Framework/DB/src/main/java/db/Table.java:862-868`）；
  - `put_body_observed`（`:1023-1035` 区段）→ `GN_EV_PUT`，`len = body.len()`
    （Java `Table.java:1319-1321`）；
  - `delete_key_in`（`:2517-2534`）→ `GN_EV_DELETE`（进入函数即发，早退前，`key` 带被删键、`len=0`）
    （Java `Table.java:1487-1488`，早退判断在其后 `:1492-1494`）；
  - `fieldkey_write`（`:1257`）→ 拆出 `fieldkey_write_in`，成功路径按 `body = Some/None` 发
    `GN_EV_PUT_FIELDKEY` / `GN_EV_DELETE_FIELDKEY`（`key = GN_EVENT_NO_KEY`）
    （Java `Table.java:871-879`；非 `LongField` 删除 Java 无 trace，`Table.java:1670-1685`，Rust 侧为自证扩展）；
  - master 记录第 7 列（maxKey）的高水位重写走 `put_body_observed_in` 与内部 seed 写入，**不发事件**（设计 §2.2）。
- `native/ghidra-native/src/db/ffi_bmgr.rs`：`gn_txn_begin`（depth 0→1）发 `GN_EV_TXN_BEGIN`；
  `gn_txn_commit`（depth→0 且确实提交）发 `GN_EV_TXN_END`；`gn_txn_abort`（depth→0）发 `GN_EV_ROLLBACK`
  （Java `TraceSink.java:121-131`、`DBHandle.java:507-519`：先 undo 再 endTransaction(false)）。
- 新增 `native/ghidra-native/src/db/ffi_events.rs`（157 行）：6 个导出
  `gn_event_count / gn_event_poll / gn_event_clear / gn_events_set_enabled / gn_events_enabled /
  gn_event_suppressed_count`，沿用 `ffi_body!` / `require_out` / `with_bm` / `set_err` 既有约定。
- `native/ghidra-native/include/ghidra_native_db.h` 尾部追加（append-only，+226 行，行 1863-1967）：
  `GN_EVENT_NO_KEY`、`gn_event_type` 枚举、`gn_event` 结构、6 条 `GN_API` 声明与文档注释。
- `native/ghidra-native/src/db/mod.rs`：登记 `pub mod events;` 与 `pub mod ffi_events;`。
- 新增 `native/ghidra-native/tests/events_ffi.rs`（617 行）：只走 C ABI 的 8 个用例。

## 钉住的不变量

- **严格逐事件顺序**：`seq` 在**产生点**（引擎写路径，不是 FFI 边缘）分配，每 bm 严格递增，
  `clear` 不重置序号；事务边界由 bm 句柄产生、操作事件由 table 句柄产生，按 `seq` 合流，无合批、无重排、无丢弃。
- **抑制语义（§3.2）**：门关闭期间新事件**照样入队、照样编号**，只把 `visible` 记 0；
  0→1 时追加**一条** `GN_EV_RESTORED`（`visible=1`），**不补发**被抑制的事件
  （`DomainObjectAdapter.java:334-340`）；重复 `set_enabled(false)` 不产生 RESTORED；
  `gn_event_suppressed_count` 是累计值，`gn_event_clear` 不清它。
- **abort 不回撤已发事件**：`PUT`/`DELETE` 保留，队尾追加 `ROLLBACK`；`GET_KEY` 在 abort 后回到 1（G1/G3 高水位复用）。
- **master 高水位重写 / 内部 seed 写入不产生事件**（设计 §2.2），因此 `.gbf` 布局、日志计数不变；
  本单元不写任何新页格式。
- **ABI append-only**：`GN_ABI_VERSION` 不变；6 个新导出加到既有头文件末尾，不改任何既有声明/结构。
- **队列不丢事件**：按需扩容（DA175 Q1），每次 `push` 都保留；无容量上限、无 `dropped` 计数。
- **无 JVM**：全部用例只用内存 bmgr + 引擎，不加载 JVM、不依赖 Java oracle。
- 未新增错误码：未知句柄 `GN_E_BAD_HANDLE`、已 dispose `GN_E_CLOSED`、空出参/负容量 `GN_E_ILLEGAL_ARG`；
  `cap < count` 不算错——写 `min(cap, count)` 并在 `out_written` 报告条数。

## 取证

- 先红：`tests/events_ffi.rs` 先落盘再跑（`logs/red-events-ffi.txt`）——
  `error[E0432]: unresolved import ghidra_native::db::events`、`unresolved import ghidra_native::db::ffi_events`，
  `could not compile ghidra_native (test "events_ffi") due to 2 previous errors`，exit 101。
- 再绿：`cargo test --offline --test events_ffi` → **8 passed; 0 failed**（`logs/green-events-ffi.txt`）。
  8 个用例名：
  1. `single_put_records_get_key_then_put`
  2. `update_of_one_key_records_two_puts_with_their_lengths`
  3. `delete_records_even_when_the_key_is_already_gone`
  4. `fieldkey_writes_record_put_and_delete_with_no_long_key`
  5. `alloc_key_is_a_peek_and_each_call_records_get_key`
  6. `transaction_boundaries_keep_strict_per_event_order`
  7. `batch_suppression_marks_events_invisible_and_appends_one_restored`
  8. `abort_keeps_the_operation_events_and_the_key_comes_back`
- 转绿过程中交过两次红灯（记录在案）：
  - `transaction_boundaries_…` 里 DELETE 事件的 key 断言写成 `NO_KEY`，实测带被删键 `1`，按设计
    （g6 设计 §2.2 表：DELETE 记 `key, len=0`）改正断言；
  - `abort_keeps_…` 在 abort 后首次 `alloc_key` 报 `Buffer index out of range`（−101）：`undo` 回到上一个
    checkpoint，fixture 里未提交的 master seed 被一并 undo。补 `gn_bmgr_checkpoint` 建立基线后转绿
    （与 `tests/key_reuse_ffi.rs` 的「提交基线」同因）。
- 全量：`cargo test --offline --lib` → **615 passed; 0 failed**（含新增 `db::events::tests` 6 例）
  （`logs/lib-test.txt`）。
- 全量：`cargo test --offline` → 全 target 绿（lib 615、abi_declarations 1、code_row_codec 38、
  dbdump_verify 2、events_ffi 8、key_reuse_ffi 1、mem_rows_no_jvm 1、oracle_verify 11、raw_key_ffi 10、
  recovery_restore_ffi 10、schema_version_ffi 1、table_persistent_engine 9、table_persistent_smoke 1、
  txn_ffi 9，全 0 failed）（`logs/all-tests.txt`）。
- `cargo fmt` / `cargo fmt --check`：exit 0，无格式差异（`logs/fmt.txt`）。
- `docs/programdb/tools/check-header-exports.ps1` → `declarations=272 exports=272`、
  `RESULT PASS: every export is declared and every declaration is exported`（`logs/header-check.txt`）。
- **无 JVM 证据（规格 §4 第 4 条）**：8 个用例全程只走内存 bmgr + 引擎，不加载 JVM；另跑一次共享的
  `docs/programdb/tools/verify-nojvm-read.ps1 -Database <java baseline db.1.gbf> -Tables 'Comment History#0'
  -Oracle docs/programdb/evidence/rust-core/g7/logs/java-to-rust-oracle.txt
  -Evidence docs/programdb/evidence/rust-core/g7/logs/verify-nojvm-read`
  → `VERIFY Comment History#0 PASS count=4399`、`RESULT: PASS`、exit 0
  （证据 `docs/programdb/evidence/rust-core/g7/logs/verify-nojvm-read/{oracle.txt,verify.txt}`）。

## O 判据映射

- **O6（事件序列对拍）**：设计稿 §1.1 的对拍映射已落进事件模型——`GN_EV_PUT_FIELDKEY` ↔ Java `"put"`(key=null)；
  `GN_EV_DELETE_FIELDKEY` 为 Java 无对应项的扩展，**不进默认 O6 比对序列**；`GN_EV_RESTORED` ↔
  `DomainObjectEvent.RESTORED`（域对象层）。本单元给出的是**序列自证**（8 个用例按 §4 的期望序列逐项断言，
  含 `seq` 严格递增），与 Java 逐条 trace 的比对在壳侧/域对象层（见「未覆盖」）。
- **O4（错误语义）**：未知句柄 / 已 dispose / 空出参 / 负容量四类错误码由 `ffi_events` 复用既有 `GN_E_*`，
  未新增错误码；`cap < count` 明确不报错（截断并在 `out_written` 报告）。
- **O1（`.gbf` 字节）**：本单元不加页格式、不改 journal 记账；事件只在内存队列里。
- **A12 / A13**：事件产生点是引擎级（session 路径复用同一底层函数），不是仅 FFI 层自证。

## 复核修复：同键更新也产生事件（2026-12-14）

- 缺陷：`engine.rs` 的 `fieldkey_write` 只在 `outcome == Ok((_, true))`（真正插入一行）时发事件，而 `inserted = 0` 的同键更新也走成功路径，于是 `update_fieldkey` 成功后事件流里没有 `GN_EV_PUT_FIELDKEY`，与 DA174「严格逐事件顺序」冲突。
- 修复：事件条件改为 `if outcome.is_ok()` —— 一次成功的字段键写（插入或同键更新）各产生一条 `PUT_FIELDKEY` / `DELETE_FIELDKEY` 事件，被拒绝的写不产生事件（与 Java `db/Table.java:1319-1321`、`:871-879` 只在成功后 trace 一致）。
- 新增用例 `fieldkey_update_records_a_put_event`（`tests/events_ffi.rs`）：首次 put `inserted == 1`；清空队列后同键 put `inserted == 0`，队列恰为一条 `GN_EV_PUT_FIELDKEY`，`(key, len) == (GN_EVENT_NO_KEY, 新体长 6)`，`seq` 严格递增。
- 复核后测试状态：`cargo test --offline --test events_ffi` → `9 passed; 0 failed`；全量 `cargo test --offline` 全 target 绿（lib 623）；`cargo fmt -- --check` exit 0；`check-header-exports.ps1` → `declarations=272 exports=272`、`RESULT PASS`。

## 复核修复：队列溢出不再丢弃（2026-12-14，DA175）

- 缺陷：`EventQueue::push` 在达到 `EVENT_QUEUE_CAP = 65_536` 时 `pop_front` 丢最旧并累加 `dropped`，违反 DA175 Q1「事件队列不得丢事件，溢出须显式失败或扩容」。
- 修复（选择"扩容"）：删除 `EVENT_QUEUE_CAP`、`dropped` 字段/`dropped()` 与丢弃分支——`VecDeque` 按需增长，`push` 永远保留该事件；未新增错误码、未改任何 ABI 与导出。
- 测试：`the_queue_grows_instead_of_dropping_events`（lib，`native/ghidra-native/src/db/events.rs`）入队 65_538 条后断言全量保留、首条仍为 key 0、末条为 key 65537。
- 头文件同步：G6 段注释「bounded (65536)… dropped」改为「never drops an event (DA175, Q1): grows on demand」。
- 复核后测试状态（`docs/programdb/evidence/rust-core/da175/`）：`events-lib.txt`（lib db::events::tests 6 passed）、`events-ffi.txt`（9 passed）、`full-test.txt`（lib 623 passed; 0 failed，全 target ok，exit 0）、`fmt.txt`（exit 0）、`header-check.txt`（declarations=273 exports=273，PASS）。

## 未覆盖 / 已知偏差

- **域对象层派发**（`DomainObjectAdapter` 的监听器回调、`DomainObjectChangeRecord` 的派发）仍属 Java；
  Rust 侧只给「队列 + 拉取」，不做回调注册。
- **批量合并封装**（Java `DBChangeEvent` 的批合并）未搬运：Rust 侧只有可见性门控（`visible`），
  不做把连续 `PUT` 打包成一次派发的合成层。
- **`DBChangeEvent` 仍属 Java**：本单元不产出该类型，也不模拟它的合并语义。
- **表名映射**：事件用 `table_num`（master record 的 key）代替 Java trace 里的表名；名字映射是壳的职责。
- **索引表事件归属**：`Table` 的二级索引回调触发的索引表写也会各自成事件；索引维护顺序与 Java 是否一致
  属 G7/壳的边界，G6 只保证「已发生的表写各产生一条事件」。
- **`GN_EV_REBUILD` 只预留不产生**：Rust 尚无 rebuild 导出（设计 §6）。
- **队列无上限**：按 DA175 Q1 选择"扩容"路径，`EventQueue` 随事件增长（挂在 bm 句柄生命周期内，`poll`/`clear` 释放）；无 `dropped` 计数，也无 FFI 读取口（6 个导出不变）。
- 竞态/并发派发顺序不在模型内（单写者 per-bm 锁），与 G1/G2 同口径。
