# G2 引擎自持事务与游标代际（A04 + A10）— 单元完成记录

日期：2026-12-14　裁决：DA174　状态：**已完成**（A04 + A10 + R7 会话级失效 + R8 save→关闭→无 JVM 重开，全部转绿）。

## 搬运了什么（A04：引擎自持事务）

- `native/ghidra-native/src/db/bmgr.rs`：
  - `Bm` 新增 `txn_depth: i64`、`txn_starting_mod_count: i64`、`txn_cached_changed: bool`；
  - 新方法区（`redo_count()` 之后）：`txn_begin`、`txn_depth`、`txn_is_active`、`txn_commit`、`txn_abort`、`txn_is_changed`、`txn_can_undo`、`txn_cache_changed`；
  - `has_buffer(id)`（在 `table_get` 之后）：让引擎能判断一个 root id 是否还在用。
- `native/ghidra-native/src/db/ffi_bmgr.rs`：新增 `gn_txn_begin/commit/abort/depth/is_active/is_changed/can_undo`（append-only）；`gn_bmgr_undo`/`gn_bmgr_redo` 在执行后刷新 `txn_cached_changed`（对齐 `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:664-678`、`:710-724`），并在真的移动了页平面时调用 `reset_tables_on_bmgr`。
- `native/ghidra-native/src/db/btree/engine.rs`：`reset_tables_on_bmgr(bmgr)`——按 `engine.bmgr` 过滤，root 已被 undo 释放则置 `-1`（表从此读空，等 shell 重绑），否则保留并复用恢复后的字节；恒 `root_image = None`、`view_epoch += 1`（对齐 `Ghidra/Framework/DB/src/main/java/db/Table.java:292-308` 的 `resetNativeStorage`）。
- `native/ghidra-native/src/db/table.rs`：memory 引擎侧同名 stub（`cfg(test)` 构建需要同名符号）与 `table_generation/cursor_generation/cursor_is_stale` 常量实现。

## 搬运了什么（A10：游标代际）

- `CursorSlot`/`RawIterSlot` 各增 `epoch: u64`（开游标时 `engine.view_epoch` 的快照）；
- `table_generation`（= `table_mod_count`，一个计数器一个含义，避免与 `NativeTableStorage.tableChanged` 的双计数漂移）、`cursor_generation`、`cursor_is_stale`（只报告，不注入 `ConcurrentModificationException`）；
- `native/ghidra-native/src/db/ffi_table.rs`：`gn_table_generation`、`gn_table_iter_generation`、`gn_table_iter_is_stale`（append-only，接在 `gn_table_iter_close` 之后）；
- `native/ghidra-native/include/ghidra_native_db.h`：11 个新导出的声明（txn 7 + generation 3 + 说明），append-only。

## 钉住的不变量

- **重入计数**：depth 0→1 记 `txn_starting_mod_count` 与 `txn_cached_changed`；内层 begin/commit/abort 只动 depth，不碰 checkpoint 平面；无事务的 commit/abort 返回 `GN_E_ILLEGAL_STATE`。
- **空提交不开 checkpoint**（Java `DBHandle.endTransaction` 在 `modCount == transactionModCount` 时跳过），因此空事务后 `has_undo` 不变。
- **abort 回到开启时的 checkpoint**：页字节恢复、redo 栈按 `undo(false)` 规则清空；`is_changed` 只有在回退到 `current_checkpoint == 0` 且无挂起 head 时才转 false——因此**首个未保存 commit 之后 `isChanged` 恒为 true**（Java `Bm::is_changed` 的三个条件）。
- **undo/redo/abort 之后表 root 重新校验**：root 被释放则表读空、epoch 增长；游标只报告 stale，不因 stale 失败（Java 全程 0 次 `ConcurrentModificationException`，`Table.java:2775-2824` 是按键重锚）。
- **`.gbf` 布局不变**：只用既有 checkpoint/undo 页平面，无节点格式改动。

## 取证

- 先红后绿：`native/ghidra-native/tests/txn_ffi.rs` 新文件 7 个用例。红灯两处实测并修复：① `outer_abort…` 首次断言 `!changed` 失败（`Bm::is_changed` 三条件：首个 commit 的 checkpoint 仍挂起，Java 同样报 true）→ 注释与断言改按 Java 语义；② `can_undo…` 在 undo 后 `get` 返回 `GN_E_INTERNAL`（root 被释放仍被跟随）→ 新增 `reset_tables_on_bmgr` 后转绿。
  红灯落盘：`logs/red-txn-undo.txt` —— 临时关掉 undo/redo 后的 `reset_tables_on_bmgr` 调用，
  `cargo test --offline --test txn_ffi` → `can_undo_and_uncommitted_state_across_the_boundary ... FAILED`
  与 `session_views_go_stale_when_undo_moves_the_plane ... FAILED`（均 `left: -101` / `right: 0`），
  其余 7 例 ok；还原后 9 passed。
- 绿：`cargo test --offline` 全绿（lib `606 passed; 0 failed`；集成 `1/38/2/1/11/10/9/1/7` 全 ok，其中 `txn_ffi` 7 个、`raw_key_ffi` 38 个）。
- ABI 复核：`powershell -NoProfile -File docs/programdb/tools/check-header-exports.ps1` → `declarations=265 exports=265`、`RESULT PASS`。
- 无 JVM 证据（布局未变）：`dbdump --identity` / `--list` 读 Java 侧产出的 `build/l2-baseline/run-20261214-004328-7636/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf`：`IDENTITY basename=db.1.gbf bytes=19922944 fnv=36640c567f3aae72`，`--list` 报 `100 tables … usable page bytes 16379` 且逐表 `reader=ok`（含 Data 45905 行、Comments 4399 行）。

## 未覆盖 / 已知偏差

- **对 Java `DBHandle` 的刻意偏差**：Java `startTransaction` 单层严格（`DBHandle.java:480-494` 已开启即抛 `IllegalStateException`）；本实现按 A04 下沉为可重入计数，已在设计文档与本节显式记录。
- **陈旧原始迭代器不能自愈**：`gn_table_iter_is_stale` 会如实报 1，但原始键迭代器跨写后继续翻页可能报布局类错误（测试实测 `record exceeds node buffer`），调用方应重新开游标（Java 的 `FieldIterator` 同样被 reset）。记录迭代器（`CursorSlot`）跨写仍可继续。
- **shell 编排未接**：`reset_tables_on_bmgr` 已提供，但 `Ghidra/Framework/Project` 侧 `DomainObjectDBTransaction`/`DomainObjectTransactionManager` 的调用点（本 checkout 无统一 db handle）尚未纳入；R7/R8 已在引擎层用 FFI 用例钉住，壳侧接线另案。
- 事件（`A13`）与引擎自证（`A12`）属 G6，不在本单元。

## 待办（本单收口时）

- ~~R7：会话级失效（`gn_session_invalidate_views` 与游标代际联动）用例。~~ 已补：`txn_ffi.rs::session_views_go_stale_when_undo_moves_the_plane`（undo 后 session view 自动陈旧、代际前移、显式 invalidate 生效）。
- ~~R8：save → 关闭 → 无 JVM 重开 → 事务边界与代际仍一致。~~ 已补：`txn_ffi.rs::save_close_and_reopen_keeps_the_transaction_boundary`（重开后 depth 0/无 undo/at_checkpoint/clean，且 begin→put→commit→undo 仍工作）。
- 已落：`logs/cargo-test-20261214.txt`（9 个 txn 用例 + 全量）、`logs/check-header-exports.txt`、`logs/dbdump-list-java-gbf.txt`。
