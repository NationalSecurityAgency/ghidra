# G2 片设计：引擎自持事务与游标代际（A04 / A10）

> **设计草案，未落地**。只读勘察，未改任何源文件或测试文件。

> **片编号**：G2（阻塞项 A04 / A10）　**状态**：设计草案，未落地（2026-12-14）。
> **依据**：`docs/programdb/design/t1-foundation-spec.md:25-26`（A04/A10 归入 G2）、`:58`（依赖 A14 已关账、无 owner 前置裁决）、`:70`（出口 O4/O5）、`:71`（不改 `.gbf` 布局、ABI append-only）、`:72`（无 JVM 证据）、`:74`（不翻开关默认）、`:75`（证据落盘 `docs/programdb/evidence/rust-core/g2/CONTRACT.md`）、`docs/programdb/rust-core-boundary-contract.md:21-22`（O4/O5 定义）、`:28`（先红后绿）。
> **引用格式**：仓库根相对 `文件:行号`；未读到的符号一律写「未找到，需实现阶段确认」，不编造行号。

**本文不做的事**：不实现任何导出、不改 `BufferMgr`/`DBHandle` Java 代码、不改既有 ABI 导出或结构、不定义 G3 的回滚键复用顺序（`t1-foundation-spec.md:59`）、不接 G4 的 `.grf` 崩溃恢复（`:60`）、不产生 G6 事件（`:62`）、不引入 WAL（DA174，`t1-foundation-spec.md:94`）。

---

## 1. 现状与缺口

### 1.1 内核已经有的（不要重写）

- **页级 undo/redo 与 checkpoint 平面已完整存在**：`Bm` 侧 `at_checkpoint()`（`native/ghidra-native/src/db/bmgr.rs:2321-2323`）、`checkpoint()`（`:2329-2345`）、`has_undo()`/`:2348-2350`、`has_redo()`/`:2353-2355`、`undo_count()`/`:2358`、`redo_count()`/`:2363`、`undo(bool)`/`:2460-2561`、`redo()`/`:2565-2633`、`start_checkpoint()`/`:2371-2382`、`is_changed()`/`:1346-1350`。其中 `is_changed()` 精确复刻 JavaBufferMgr `:1237`：`current_checkpoint != 0 || current_checkpoint_head.is_some() || has_non_undoable_changes`，基线 `current_checkpoint == 0` 时报告 false（A14 关账证据见 `bmgr.rs:3182-3213 fresh_manager_is_not_changed`）。
- **FFI 已暴露上述平面**：`native/ghidra-native/src/db/ffi_bmgr.rs` 已有 `gn_bmgr_open:253`、`gn_bmgr_at_checkpoint:802`、`gn_bmgr_checkpoint:818`、`gn_bmgr_undo:834`、`gn_bmgr_redo:850`、`gn_bmgr_clear_checkpoints:866`、`gn_bmgr_set_max_undos:876`、`gn_bmgr_get_max_undos:886`、`gn_bmgr_has_undo:902`、`gn_bmgr_has_redo:918`、`gn_bmgr_get_undo_count:934`、`gn_bmgr_get_redo_count:950`、`gn_bmgr_get_mod_count:966`、`gn_bmgr_is_changed:982`、`gn_bmgr_save:1151`、`gn_bmgr_save_as:1175`。**没有任何 `gn_txn_*` 导出**（`grep 'gn_txn'` 为 0 命中），也没有统一的 `gn_db_open`（`grep 'pub extern "C" fn gn_db_'` 为 0 命中）；不存在 `struct DbHandle`（`grep 'DB_HANDLE|struct DbHandle'` 为 0 命中）。因此 A04 的“自持事务”当前**完全缺位**，但它的底座（checkpoint/undo/redo）已在。
- **每表内核写计数已存在**：生产引擎 `Engine.view_epoch`（`native/ghidra-native/src/db/btree/engine.rs:63`），写入口自增：`put_body_observed_in` `:1933`、`delete_key_in` `:2427`、`fieldkey_write` `:1247`、`close_table` `:644`、`dispose_table` `:681`、`session_invalidate_views` `:3118`；语义明确“一次写调用算一次，失败也算”（`:1930-1932`、`:375-382 table_mod_count`）。测试/内存引擎对应 `TableSlot.kernel_mod_count`（`native/ghidra-native/src/db/table.rs:337-346`、`:648-660`、`:667-671`），经 `gn_table_mod_count`（`native/ghidra-native/src/db/ffi_table.rs:2132-2149`，头文件 `:962`）对外可读。（注：任务描述称 `gn_table_mod_count` 在 `ffi_table.rs:2036-2054`，实际该区间是 `bound_from`/`gn_table_raw_iter_next_page`；真实导出在 `:2132`。）

### 1.2 G2 仍缺的

1. **引擎自持事务（A04）**：没有 begin/commit/abort/depth/is_active 导出；重入计数无落点。Java 侧 `DBHandle.startTransaction()` 是**单层**的（`DBHandle.java:484-486`：已开启即 `IllegalStateException("Transaction already started")`），真正的同线程嵌套计数在上层 `DomainObjectDBTransaction.activeEntries`（`Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectDBTransaction.java:37`、`:129-137 addEntry`、`:139-158 endEntry`），由 `DomainObjectTransactionManager.startTransaction()` 在 `transaction == null` 时才调 `dbh.startTransaction()`（同文件 `:106-118`），其余进入 `addEntry`（`:129`）。所以：**本 checkout 里没有 DBHandle 层的重入计数**；A04 要新增的 depth 是把上层语义下沉，不是搬运既有 DBHandle 行为。
2. **游标代际可被无 JVM 调用者观察（A10）**：生产 `Engine.view_epoch` 是内部字段，无导出；游标 `CursorSlot.generation`（`engine.rs:86-90`）是**句柄代际**（防 dispose 后复用），不是写代际。`next_page_result`（`engine.rs:2678-2709`）只按 `last_key` 续页（`native/ghidra-native/src/db/btree/cursor.rs:94-117 resume_key`），不核对写代际；页缓存一致性靠 `NodeImageStore.finish_write`（`engine.rs:287`）与 `engine.root_image`（`cursor.rs:301`），而 `view_epoch` 只喂给 zero-copy view 校验（`engine.rs:3057/3088`）。Java 侧 `Table.modCount`（`Table.java:76`）与 kernelModCount（`NativeTableStorage.java:871-884`）驱动游标**重锚**，不是异常。

### 1.3 关键可观察缺口汇总

| 能力 | 内核内部 | 外部可观察（FFI） | 结论 |
|---|---|---|---|
| checkpoint/undo/redo | 有（`bmgr.rs:2329/2460/2565`） | 有（`ffi_bmgr.rs:818/834/850`） | 不重写 |
| `isChanged`/`hasUndo`/`atCheckpoint`/modCount | 有 | 有（`ffi_bmgr.rs:802/966/982/902`） | 不重写 |
| 事务 begin/commit/abort + depth | 无 | 无 | A04 新增 |
| 每表写代际 | 有（`view_epoch`/`kernel_mod_count`） | 有计数但**无游标锚点/陈旧判定** | A10 补齐 |

---

## 2. Java oracle 事实表

| 行为 | Java 证据（`文件:行号`） | Rust  counterparts（现状） |
|---|---|---|
| 单层事务：`txStarted` 已真即抛 `IllegalStateException("Transaction already started")`，记 `txStartingModCount`，返回 `++lastTransactionID` | `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:480-494`（`:484-486` 抛错、`:489` 记数、`:493` 返回） | **MISSING**（无事务导出）；`txStartingModCount` 语义需 engine 自己持有 |
| 同线程重入计数在**上层**，不在 DBHandle | `DomainObjectDBTransaction.java:37 activeEntries`、`:129-137`、`:139-158`；`DomainObjectTransactionManager.java:106-118`、`:129` | **MISSING**（需新增 depth） |
| `checkTransaction` 未开启时抛 `NoTransactionException` / `TerminatedTransactionException` | `DBHandle.java:417-424`（`:420`/`:422`） | 无对应导出；commit/abort 无事务应返回错误码（见 §3） |
| `endTransaction` 捕获 `DBRollbackException` → `notifyDbRestored()`，返回 false | `DBHandle.java:507-519` | 无事务导出；native 侧以返回码/出参表达，不抛 Java 异常 |
| 提交边界：`flushNativePins` → `if (!atCheckpoint())` → `masterTable.flush()` → `checkpoint()` → `cachedChangedState = isChanged()`、`++checkpointNum` | `DBHandle.java:532-551`（`:541`/`:543`/`:545`/`:546`/`:547`/`:548`） | `ffi_bmgr.rs:412 gn_bmgr_unpin_all`、`bmgr.rs:2329 checkpoint`、`ffi_bmgr.rs:982 is_changed` 已存在；**编排缺失**；master flush 由 G1 处理 |
| 回滚边界：`bufferMgr.undo(false)` → `reloadTables()` → `DBRollbackException`；`finally txStarted=false` | `DBHandle.java:554-557`、`:560-562` | `gn_bmgr_undo(bm,0,&ok)` 已存在（`ffi_bmgr.rs:834`）；`reloadTables()` 的 Java 语义是 `t.resetNativeStorage()`（`DBHandle.java:1142-1147`）或 `invalidateViews()`（`Table.java:292-302`）；native 侧有 `gn_session_invalidate_views`（`ffi_table.rs:476`、`engine.rs:3126-3132`），但**无统一“所有表/会话失效”编排** |
| `canUndo = !txStarted && hasUndoCheckpoints()` | `DBHandle.java:653-655`；`BufferMgr.java:1312-1323` | `gn_bmgr_has_undo:902` 有；**`!txStarted` 条件缺失** |
| `undo/redo` 后 `++checkpointNum`、`reloadTables()`、`cacheChangedState()` | `DBHandle.java:664-678`、`:710-724` | `gn_bmgr_undo/redo` 有；cache/reload 编排缺失 |
| `hasUncommittedChanges = bufferMgr != null && !atCheckpoint()` | `DBHandle.java:588-590` | `gn_bmgr_at_checkpoint:802` 有；组合语义由调用方做 |
| `isChanged` 事务内 = `cachedChangedState || txStartingModCount != getModCount()`，事务外 = `cachedChangedState` | `DBHandle.java:790-795`；`getModCount:577-582` | `gn_bmgr_is_changed:982`、`gn_bmgr_get_mod_count:966` 有；**cached 状态与起始计数缺失** |
| `Table.modCount` 每表一个，写入口递增 | `Table.java:76`、`:307`、`:324`、`:1347`、`:1395`、`:1444`、`:1503`、`:1546`、`:1682`、`:1755`、`:1882` | `view_epoch`（`engine.rs:63/1933/2427/1247`）、`kernel_mod_count`（`table.rs:345/648-660`）存在，语义等价 |
| kernel 写不移动 Java `Table.modCount`，靠 `kernelModCount()` 补信号；失败写也计 | `NativeTableStorage.java:860-884`（`:864`/`:865`/`:871-878`） | `gn_table_mod_count`（`ffi_table.rs:2132`、头文件 `:958-962`）存在 |
| `tableChanged` 双计数判定，陈旧页**重锚**而非抛异常 | `NativeTableStorage.java:2306-2311`、`:2313-2324` | **MISSING**（无 cursor generation 锚点）；`Table.java:2785-2821`（`getRecordLeaf` 按 key 重定位）、`:3477-3479`（长生命周期迭代器 `reset()`）、`:4618/4671` 等同类分支 |
| Java 中**没有** `ConcurrentModificationException` | `grep 'ConcurrentModificationException' Ghidra/Framework/DB` = 0 命中 | 无；故 A10 应采用重锚语义（见 §4.4） |
| `clearCheckpoints` 的 `+1` 漂移 | `BufferMgr.java:1198-1213`；`bmgr.rs:2651-2663 clear_checkpoints` 注释「every call raises the undo cap by one. That is the upstream behaviour」 | 已存在，G2 不碰（见 §6） |

---

## 3. ABI 提案（append-only）

**强制纪律**：不修改任何既有导出签名、既有 `typedef`、`gn_handle`、`gn_table_shape`（`include/ghidra_native_db.h:1726-1735`）或 G1 的 `gn_key_state`（`:1768-1776`）的字节布局；只追加声明。`GN_ABI_VERSION`（`native/ghidra-native/src/lib.rs:32`）**本片不改**（新增符号不破坏旧调用者，沿用 `ghidra_native_db.h:1714-1725` 的固定布局理由）。实现放 `native/ghidra-native/src/db/ffi_bmgr.rs`（事务）与 `ffi_table.rs`（代际），测试同步登记到 `native/ghidra-native/tests/abi_declarations.rs:1-17` 的双向枚举（当前该文件 `PREFIX = "gn_code_"`，`:23`，需把新前缀纳入或另立一致性测试；这是实现阶段动作，不是本设计改代码）。

**handle 语义决定**：本 checkout 没有统一 db handle；checkpoint/undo/redo 都挂在 `bm: u64`（`ffi_bmgr.rs:802-850`）。因此事务 ABI 直接以 **bmgr handle 作为 `handle`**，事务状态（depth、tx_starting_mod_count、cached_changed_state）挂在该 handle 的 `Bm` 旁，**不引入 `gn_db_open`**。若后续出现统一 db handle，可包裹同一 bmgr handle，ABI 保持可用。

### 3.1 A04：事务导出（5 个，签名固定）

```c
GN_API int32_t gn_txn_begin(gn_handle bm, int64_t *out_depth);
GN_API int32_t gn_txn_commit(gn_handle bm, uint8_t *out_committed);
GN_API int32_t gn_txn_abort(gn_handle bm);
GN_API int32_t gn_txn_depth(gn_handle bm, int64_t *out_depth);
GN_API int32_t gn_txn_is_active(gn_handle bm, uint8_t *out_active);
```

- `gn_txn_begin`：depth 0→1 时记 `tx_starting_mod_count = gn_bmgr_get_mod_count(bm)`（映射 `DBHandle.java:489`），不建新 checkpoint；depth>0 时 depth++、不记新基准。出参 `out_depth` 为本次 begin 后的深度。
- `gn_txn_commit`：depth>0 时 depth--；depth 减到 0 时执行 §4.2 的提交边界并写 `out_committed`；depth 仍>0 时 `out_committed = 0` 且不碰 checkpoint。
- `gn_txn_abort`：depth>0 时 depth--；减到 0 时执行 §4.3 回滚边界。swap 内 `finally txStarted=false`（`DBHandle.java:560-562`）对应“无论成功失败 depth 归零”。
- `gn_txn_depth` / `gn_txn_is_active`：只读，映射 `DBHandle.java:439-441 isTransactionActive` 与上层 depth。

### 3.2 A10：游标代际导出（3 个）

```c
GN_API int32_t gn_table_generation(gn_handle table, int64_t *out_generation);
GN_API int32_t gn_table_iter_generation(gn_handle cursor, int64_t *out_generation);
GN_API int32_t gn_table_iter_is_stale(gn_handle cursor, uint8_t *out_stale);
```

- `gn_table_generation`：返回 `engine.view_epoch`（生产）或 `TableSlot.kernel_mod_count`（`test-table-engine`），即 `gn_table_mod_count` 的同一计数；**不新造第二个计数器**（避免两处口径分叉）。
- `gn_table_iter_generation`：返回该游标 `open` 时锚定的代际；现有游标槽无此字段，需在 `CursorSlot`（`engine.rs:86-90`）/ `CursorState`（`table.rs:348-355`）追加 `open_generation`（append-only 内部结构，非 ABI 结构）。
- `gn_table_iter_is_stale`：`out_stale = (current_generation != open_generation)`；**只报告，不迫使游标失效**，重锚由调用方/Java 侧做（§4.4）。

### 3.3 状态组合导出（2 个，为 O4 服务）

```c
GN_API int32_t gn_txn_is_changed(gn_handle bm, uint8_t *out_changed);
GN_API int32_t gn_txn_can_undo(gn_handle bm, uint8_t *out_can_undo);
```

映射 `DBHandle.java:790-795` 与 `:653-655`。语义见 §4.5。既有 `gn_bmgr_is_changed`/`gn_bmgr_has_undo` 不变。

### 3.4 返回码词表（全部复用既有 `GN_E_*`，不新增数值）

来自 `native/ghidra-native/src/lib.rs:35-37`、`include/ghidra_native_db.h:65-115`：

| 场景 | 返回码 | 依据/理由 |
|---|---|---|
| 成功 | `GN_OK` = 0 | `lib.rs:35` |
| out 指针为 NULL | `GN_E_ILLEGAL_ARG` = -4 | `lib.rs:36`；沿用 `ffi_bmgr.rs:804 require_out` |
| 未知/陈旧 bm 或 table/cursor handle | `GN_E_BAD_HANDLE` | `ffi_bmgr.rs:209-221 lookup_cell`、`engine.rs:389-395 known_cursor_cell` |
| 已关闭的 bm/table | `GN_E_CLOSED` | `ffi_bmgr.rs:215`、`table.rs:412-413` |
| **“no transaction”（commit/abort 时 depth==0）** | **`GN_E_ILLEGAL_STATE`** = -7 | 映射 `DBHandle.java:534-536 "Transaction id is not active"` / `:417-424` |
| **“transaction already active”** | **`GN_E_ILLEGAL_STATE`** = -7 | 映射 `DBHandle.java:484-486`。**但本片按 A04「同线程重入计数」采取深度重入：begin 遇 active 时 depth++ 并返回 `GN_OK`，不报此错误。** 该错误仅保留给“显式事务 ID 重载且 ID 不匹配”或未来 no-reentry 模式；实现若启用严格模式须在 CONTRACT 标注与 Java 单层规则一致。 |
| checkpoint/undo 遇锁页 | `GN_E_ILLEGAL_STATE` | `bmgr.rs:2337-2341`、`:2466` 的 `Can't ... with locked buffers` |
| commit 阶段 Bm release 失败（handle 变不可用） | `GN_E_INTERNAL` = -101 | `engine.rs:298-304 commit_failed` / `:442-449 ensure_usable` |

---

## 4. 语义规则

### 4.1 重入计数（A04）

- 一个 bmgr handle 上维护 `depth: i64`，初始 0。`gn_txn_begin` 使 `depth += 1`；只在 **0→1** 这一次记录 `tx_starting_mod_count` 和 `cached_changed_state`（后者映射 `DBHandle.java:566-569 cacheChangedState` 在事务启动前的语义；Java 在事务外读 `isChanged()` 返回 cached 值，`:790-795`）。
- begin 内 begin：depth++，**不新建 checkpoint、不改 `txStartingModCount`、不发新事务 ID**。这与 Java `DBHandle` 严格单层不同（`:484-486`），但对应 `DomainObjectDBTransaction.activeEntries`（`:37/:129-137/:139-158`）的嵌套语义，正是 A04 要求“下沉”的东西。
- commit：`depth -= 1`。仅当减到 0 时进入提交边界；depth>0 时仅减计数，`out_committed = 0`，不动 checkpoint。
- abort：`depth -= 1`。仅当减到 0 时进入回滚边界；depth>0 时只减计数，不撤销任何页。
- 任何边界异常后仍保证 depth 归零（`DBHandle.java:560-562 finally`），并把 handle 状态置为可诊断（`engine.rs:298-304 commit_failed` 先例）。

### 4.2 提交边界（depth==0）

严格对齐 `DBHandle.java:543-551`：

1. `gn_bmgr_unpin_all(bm)`（映射 `:541 flushNativePins`，`BufferMgr.java:1238-1249`）。内部 `Bm::checkpoint()` 也已 `unpin_all()`（`bmgr.rs:2331-2333`）；保留显式 hook 是为了 O5 的时机可断言。
2. `if (gn_bmgr_at_checkpoint(bm))` → 不建 checkpoint，`out_committed = 0`，直接成功（Java `:543` 的 `!atCheckpoint()` 守卫为假）。
3. 否则：master 表 flush 属于 G1（`t1-foundation-spec.md:23`）；本片只调 `gn_bmgr_checkpoint(bm, &ok)`（映射 `:546`）。`ok==1` 时刷新 `cached_changed_state = gn_bmgr_is_changed(bm)`（`:547`），`out_committed = 1`；`ok==0` 时 `out_committed = 0`（`:551`）。
4. `checkpointNum++`（`:548`）若引擎侧需要对外暴露，本片**不新增**导出（O4 只要求状态相同，不要求编号相同）。

**注意**：`Bm::checkpoint()` 在 `current_checkpoint_head == None` 时返回 false（`bmgr.rs:2334-2335`），这与 Java `JavaBufferMgr.checkpoint()` 的 no-op 基线一致（`bmgr.rs:3207-3210` 测试）；提交路径必须先过 `at_checkpoint()` 守卫，不能把返回值 false 当错误。

### 4.3 回滚边界（depth==0）

对齐 `DBHandle.java:554-557`：

1. `gn_bmgr_unpin_all(bm)`（同 §4.2 第 1 步）。
2. 若 `at_checkpoint()` 为真 → 无可撤销内容，`out_committed = 0` 语义下不执行 undo（Java `:543` 的外层守卫）。
3. 否则调 `gn_bmgr_undo(bm, 0, &ok)`：`redoable = 0` 映射 `bufferMgr.undo(false)`（`:555`），`bmgr.rs:2544-2546` 会 `dispose_redo_checkpoints()` 清空 redo 栈 —— 与 Java `undo(false)` 一致（`bmgr.rs:3402 undo_false_clears_the_redo_stack`）。
4. `reloadTables()`（`:556`）：Java 对存活表 `t.resetNativeStorage()`（`DBHandle.java:1142-1147`），底层根变化触发 `resetNativeStorage()`，否则 `invalidateViews()`（`Table.java:292-302`）。Rust 侧对应 `gn_session_invalidate_views`（`ffi_table.rs:476`，`engine.rs:3126-3132` 会 bump `view_epoch` 并清 views）。**本片缺口**：没有一个按 bmgr handle 枚举并失效所有 table/session 的入口；实现阶段必须补一个内部编排（append-only 导出或 handle 表遍历），否则 undo 后 `view_epoch` 未动、`gn_table_iter_is_stale` 无法发现陈旧游标。这是 G2 的主要实现风险（见 §6）。
5. 不向 Java 抛异常；native 以 `out_ok`/返回码表达。`DBHandle.java:557` 的 `DBRollbackException` 是 Java 层控制流，不是 ABI 语义。
6. depth 归零；`cached_changed_state = gn_bmgr_is_changed(bm)`（映射 undo 后 `cacheChangedState()`，`DBHandle.java:670`）。

### 4.4 游标失效代际（A10）

**判定：重锚（re-anchor），不是 fail-fast。** Java 全文没有 `ConcurrentModificationException`（`grep` 0 命中）：`LongKeyRecordIterator.getRecordLeaf()` 在 `expectedModCount == modCount` 时走缓存叶子，否则按 `curKey` 重新定位并回写 `expectedModCount = modCount`（`Table.java:2785-2821`）；长生命周期迭代器在 `modCount != expectedModCount` 时 `reset()`（`:3477-3479`，同类分支 `:3643`、`:3691`、`:3901`、`:3956`、`:4175`、`:4339`、`:4389`、`:4618`、`:4671`）；native page 的 `tableChanged()` 双计数（Java `Table.modCount` 与 `kernelModCount`）触发 `reopen()`（`NativeTableStorage.java:2306-2324`）。

因此 A10 的规则是：

- 游标在 `open` 时锚定 `open_generation = gn_table_generation(table)`；代际就是 `view_epoch`/`kernel_mod_count` 的同一值。
- `gn_table_iter_is_stale` 为真表示“这一次 `next_page` 不应复用叶子/页缓存位置”，调用方必须按当前 `last_key`（`cursor.rs:94-117 resume_key`）重新下降定位，**不返回错误、不强制关闭游标**。这与 Java 的 re-anchor 一致。
- “一次写调用算一代，失败也算”（`engine.rs:1930-1933`、`:375-382`）保留：宁可多重锚，不可漏。
- **kernelModCount 的替代边界**：它替代的是“Java 侧 `Table.modCount` 看不到的内核写”这一路信号（`NativeTableStorage.java:864`）；它**看不到**以下情况，不能当通用事务代际用：
  - Java B+ 树路径自己的写（走 `Table.java:1347/1395/1444/1503/1546/1682/1755/1882` 的 `++modCount`，但不经过内核，kernel 计数不动）；
  - 同一 `.gbf` 上**另一个 buffer manager** 的写（每个 manager 独立 `mod_count`，`bmgr.rs:381-387` 明确两 manager 不共享 mod_count，`is_shared()` `:1167-1173`）；
  - 表外状态变化（schema/master 写、checkpoint id 变化）——这些靠 `Table.tableRecordChanged()` 的 `++modCount`（`Table.java:292-308`）和 `resetNativeStorage()`（`:295-296`）处理，不属于 kernelModCount。
  - 它也**不表示事务边界**：begin/commit/abort 本身不 bump（Java `startTransaction` 只记 `txStartingModCount`，`DBHandle.java:489`），只有事务内实际写才 bump。

### 4.5 O4 状态矩阵（必须与 Java 同值）

| 状态 | 定义 | 证据 |
|---|---|---|
| `hasUncommittedChanges` | `!atCheckpoint()` | `DBHandle.java:588-590` |
| `canUndo` | `depth == 0 && hasUndoCheckpoints()` | `DBHandle.java:653-655` |
| `isChanged` | `depth > 0`：`cachedChangedState \|\| (txStartingModCount != getModCount())`；否则 `cachedChangedState` | `DBHandle.java:790-795` |
| `cachedChangedState` | commit 成功后刷新（`:547`）、undo/redo 后刷新（`:566-569`、`:670`） | 同上 |

`gn_txn_is_changed` / `gn_txn_can_undo` 必须实现上述两条，`gn_bmgr_is_changed`、`gn_bmgr_has_undo` 保持原义不变。O4 判据（`rust-core-boundary-contract.md:21`）：checkpoint 边界、undo/redo 可见结果、`isChanged`/`hasUndo` 状态全部一致。

### 4.6 O5 惰性 I/O 时机

- `Bm::checkpoint()` 只丢 `current_checkpoint_head`，不强制写盘（`bmgr.rs:2329-2345`）；`save()`/`save_as()` 才写盘（`bmgr.rs:2993/3012`）。提交边界不得偷偷调 save。
- `release_dirty_buffer` 自增 `mod_count` 并 `start_checkpoint()`（`bmgr.rs:2229/2233-2235`），即“写才建 checkpoint”。begin/abort 本身不得触发 buffer 分配/读盘。
- 游标重锚按 `resume_key` 重新下降（`cursor.rs:1323-1357`），但页缓存失效由 `finish_write`/`root_image` 完成（`engine.rs:287`、`cursor.rs:301`）；重锚不得演变成“每页强制读盘”。断言用 `gn_bmgr_get_cache_stats`（`ffi_bmgr.rs:1028`）的命中/未命中差值。

---

## 5. 先红后绿用例清单（FFI 级，8 条）

约定：所有用例先写红测、确认以“导出不存在/返回 `GN_E_BAD_HANDLE` 或缺失符号”失败，再实现转绿（`t1-foundation-spec.md:69`、契约 `:28`）。每条都给出 setup → action → expected → pin gate。

1. **G2-R1 begin/depth 重入**
   - setup：`gn_bmgr_open(NULL, 1024, 0, 10, &bm)`（`ffi_bmgr.rs:253`），空库、`bmgr_get_mod_count == 0`。
   - action：`gn_txn_begin(bm, &d1)`；`gn_txn_begin(bm, &d2)`；`gn_txn_depth(bm, &d3)`；`gn_txn_is_active(bm, &a)`。
   - expected：三调用均 `GN_OK`；`d1=1,d2=2,d3=2,a=1`；`gn_bmgr_at_checkpoint(bm)==1`（begin 不建 checkpoint）；`gn_bmgr_get_undo_count(bm)` 不变。
   - 现状为何失败：无 `gn_txn_*` 符号。
   - gate：O4。

2. **G2-R2 内层 commit 只减计数**
   - setup：R1 的 depth=2，随后 `gn_table_put` 产生一次写（modCount 增）。
   - action：`gn_txn_commit(bm, &c1)`；读 `c1, depth, at_checkpoint, undo_count`。
   - expected：`c1=0`，`depth=1`，`at_checkpoint`（在写之后）仍为 0，`undo_count` 不变——无新 checkpoint 建立。
   - 现状为何失败：无 ABI，且 Java 单层模型会直接抛错（`DBHandle.java:484-486`），必须显式验证新 depth 语义。
   - gate：O4。

3. **G2-R3 最外层 commit 建 checkpoint 并刷新 cached 状态**
   - setup：R2 之后仍有未提交写（writes 后 `at_checkpoint==0`、`mod_count > tx_starting_mod_count`）。
   - action：`gn_txn_commit(bm, &c2)` → depth 0；随后读 `gn_txn_depth`、`gn_bmgr_at_checkpoint`、`gn_txn_is_changed`、`gn_bmgr_get_mod_count`。
   - expected：depth=0、`is_active=0`、`c2 == 1`、`at_checkpoint == 1`、`isChanged == 0`（提交后 cached 刷新，`DBHandle.java:547`）；`mod_count` 单调不回退（`bmgr.rs:2229` 只增）。undo count 比提交前 +1。
   - 现状为何失败：无 `gn_txn_commit`；`gn_bmgr_checkpoint` 存在但无边界编排。
   - gate：O4（checkpoint 边界 + isChanged 状态）。

4. **G2-R4 commit 幂等（空事务）**
   - setup：事务内无任何写，`at_checkpoint()==1`。
   - action：`gn_txn_begin` → `gn_txn_commit(&c)`；再 `gn_txn_commit(&c2)`。
   - expected：第一次 `c=0`（映射 `DBHandle.java:543` 守卫为假 → `:563 return false`），第二次返回 `GN_E_ILLEGAL_STATE`（no transaction，`DBHandle.java:534-536`）。`undo_count` 不变。
   - gate：O4。

5. **G2-R5 abort 到 depth 0：undo(false) 与字节恢复**
   - setup：事务前 put key=1 body=A（字节 B0）；begin；put key=1 body=B；记录 `gn_bmgr_get_mod_count` 前后值。
   - action：`gn_txn_abort(bm)`。
   - expected：`ok` 语义下 undo 生效，`gn_table_get(table,1)` 返回 A（字节与 B0 对齐，`bmgr.rs:2460-2561` 的页级 undo 已关账）；`gn_bmgr_has_redo == 0`（`:2544-2546` undo(false) 清 redo）；`depth == 0`；`gn_txn_is_active == 0`；`gn_txn_is_changed ==` 事务前值。`undo(false)` 后 redo 栈空（`bmgr.rs:3402` 测试）。
   - 现状为何失败：无 `gn_txn_abort`，`gn_bmgr_undo` 是裸调用，无 depth/失效编排。
   - gate：O4（undo 可见结果 + 状态）。

2 层 reentry 用例可附在 R1 内：begin→begin→abort→abort 只撤销一次且 depth 归零（pin O4）。

6. **G2-R6 canUndo / hasUncommittedChanges 在事务内外**
   - setup：新 bm，baseline `at_checkpoint == 1`、`has_undo == 0`。
   - action：事务内写一条 → 读 `gn_txn_can_undo` / `gn_bmgr_at_checkpoint`；commit；再读；undo 后再读。
   - expected：事务内 `hasUncommittedChanges=1`、`canUndo=0`（depth>0）；commit 后 `canUndo=1`、`atCheckpoint=1`、`isChanged=0`；undo 后 `canUndo=0`、`isChanged=0`（回归基线，`bmgr.rs:3260-3262`）。
   - gate：O4。

7. **G2-R7 代际重锚（A10）**
   - setup：建长键表（`gn_table_open`），put keys 0/1/2；`gn_table_iter_open` 取 cursor，`gn_table_iter_generation == g0`；取第一页。
   - action：`gn_table_put(key=1, body=new)`（bump `view_epoch`）→ `gn_table_iter_is_stale(cursor)`；再 `gn_table_iter_next_page`。
   - expected：`stale == 1`；`gn_table_generation == g0 + 1`（一次写一代）；`next_page` 返回 `GN_OK` 且后续页按当前 key 重锚，无 `GN_E_*`、无游标关闭（对齐 `Table.java:2785-2821`、`:3477-3479`）；新增一项“另一个 bm open 同一路径写 → 本 bm 的 generation 不动”的负例（`bmgr.rs:381-387`）。
   - 现状为何失败：`gn_table_iter_generation` / `gn_table_iter_is_stale` 不存在；`next_page_result` 不锚代际（`engine.rs:2678-2709`）。
   - gate：O4 + O5（页缓存命中数在重锚前后按 `gn_bmgr_get_cache_stats` 比对）。

8. **G2-R8 无 JVM 证据 + 状态可重开**
   - setup：R2/R3 用例跑完后 `gn_bmgr_save`（`ffi_bmgr.rs:1151`，源文件不改），关闭 bm。
   - action：`dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`（`t1-foundation-spec.md:72`）重开读回；同时只读调用 `gn_txn_depth`/`gn_txn_is_active`。
   - expected：无需 JVM 读到与提交后相同的行；depth==0、is_active==0（新 handle 或重开 handle 无残留事务状态）。
   - gate：无 JVM 硬要求（`t1-foundation-spec.md:72`）+ O4 状态。

**红→绿取证**：RED 日志（导出缺失导致符号未定义或 `GN_E_BAD_HANDLE`）与 GREEN 日志、O4/O5 状态逐项对拍表、Java oracle trace（关开关测试树，`t1-foundation-spec.md:73`）统一写入 `docs/programdb/evidence/rust-core/g2/CONTRACT.md`。

---

## 6. 风险与未覆盖

- **本片明确不做**：跨线程事务安全（Java `DBHandle.startTransaction` 是 `synchronized`，`DBHandle.java:480`，且 bmgr 句柄已有 per-handle mutex `ffi_bmgr.rs:224-229`；G2 的 depth 是**同线程/同 handle** 计数，不承诺跨线程可见）；G4 的 `.grf` A/B 崩溃恢复（DA174，`t1-foundation-spec.md:94`，G2 不引入 WAL）；G6 事件序列（`:62`、DA174 `:93`）；G3 回滚键复用顺序（`:59`，本片只保证 undo 后状态可读）；G1 的 master 高水位与键分配（`:57`）；`clear_checkpoints()` 的 `+1` 漂移（`bmgr.rs:2651-2663`，保持原样，G2 不改也不纳入 oracle diff）。
- **最大实现风险**：回滚边界第 4 步的“失效所有表/会话视图”没有现成的 bmgr→table 枚举入口。`gn_session_invalidate_views(session)` 只按 session handle 工作（`ffi_table.rs:476`、`engine.rs:3126-3132`），而 `Table` 的 `resetNativeStorage()`（`Table.java:295-296`）在 Java 侧。若实现只做 `gn_bmgr_undo` 而不 bump 任何 `view_epoch`，`gn_table_iter_is_stale` 会漏报，O4/O5 均不成立。实现阶段必须在 handle 表侧补编排，**保持 append-only**。
- **语义偏差风险**：A04 的重入计数与 Java `DBHandle` 单层规则不同（`:484-486`）。必须把“下沉的是上层 `DomainObjectDBTransaction.activeEntries`（`:37/:129-158`）”写进 CONTRACT，否则 O3（异常类型与时机）对拍会误报。
- **代际双计数器风险**：`gn_table_generation` 必须与 `gn_table_mod_count` 同源（`engine.rs:375-382 table_mod_count` 直接返回 `view_epoch`）；若另造计数器，Java `NativeTableStorage.tableChanged()` 的双计数判定（`NativeTableStorage.java:2306-2311`）无法对拍。
- **fail-fast 误实现风险**：任何把 `gn_table_iter_is_stale` 变成返回 `GN_E_*` 错误的实现都违背 Java 事实（0 处 `ConcurrentModificationException`）。必须只报告、由调用方重锚。
- **无默认翻转**：以上均为新导出，不打开任何 Java/native 开关（`t1-foundation-spec.md:74`）。Java 关开关回退只用于测试树对拍，不计完成度（`:73`）。

---

## 7. 与既有文档的接口

- **G3（回滚键复用，`t1-foundation-spec.md:59`）**：消费 `gn_txn_abort` 的 depth 归零语义与 `gn_bmgr_undo(bm, 0, &ok)` 的页级恢复；本片保证“undo 后 `gn_table_generation`、`gn_table_key_state`（G1 的 `:1773-1776`）均回到可复用状态”，复用**顺序**仍归 G3，事件 trace 归 G6（DA174 `:96`）。
- **G4（崩溃恢复，`:60`）**：消费 §4.2/§4.3 的 checkpoint/undo 边界与 O5 惰性 I/O 时机（`bmgr.rs:2329-2345/2460-2561`，`save/save_as :2993/3012`）；A/B `.grf` 选取由 G4 追加，不复用 G2 的提交边界（G2 不写盘）。
- **契约更新**：`docs/programdb/rust-core-boundary-contract.md` §5 单元表需新增“事务编排单元 / 游标失效 C6”行，O4/O5 判据（`:21-22`）不改；本设计不改契约正文。
- **证据落盘**：`docs/programdb/evidence/rust-core/g2/CONTRACT.md`，格式参照 `docs/programdb/evidence/rust-core/g1/CONTRACT.md`（若存在）与 `uc-c3/CONTRACT.md:1-29`：记录搬运了什么（重入 depth、游标代际）、钉住的不变量（§4 各规则 + §5 用例 ID）、未覆盖（§6）、RED/GREEN 与无 JVM 输出。

---

## 8. 实现落点（2026-12-14 追加，A04+A10 已落地）

- `Bm`：`txn_depth`/`txn_starting_mod_count`/`txn_cached_changed` 三字段 + `txn_begin|commit|abort|depth|is_active|is_changed|can_undo|cache_changed`；`has_buffer(id)` 供 root 校验。
- `engine.rs`：`reset_tables_on_bmgr(bmgr)`（`Table.resetNativeStorage` 的对应物）、`table_generation`（= `table_mod_count` = `view_epoch`）、`cursor_generation`、`cursor_is_stale`；`CursorSlot`/`RawIterSlot` 增 `epoch`。
- `ffi_bmgr.rs`：`gn_txn_*` 七个导出；`gn_bmgr_undo`/`redo` 在移动后刷缓存态并 `reset_tables_on_bmgr`。
- `ffi_table.rs`：`gn_table_generation`、`gn_table_iter_generation`、`gn_table_iter_is_stale`。
- 用例：`native/ghidra-native/tests/txn_ffi.rs` 7 个（含 A10 的 `cursor_generations_report_staleness_without_failing`）。
- 实测两点偏差（写进 CONTRACT）：① 首个未保存 commit 之后 `isChanged` 恒 true（`Bm::is_changed` 三条件），abort 回 checkpoint 0 才 false；② 原始键迭代器跨写不自愈（翻页可能报布局错误），只报告 stale、由调用方重开——记录游标可继续。
- 证据：`docs/programdb/evidence/rust-core/g2/CONTRACT.md` 与同目录 `logs/`。
