# G3 回滚键复用语义（A11）— 单元完成记录

日期：2026-12-14　裁决：DA174　状态：**已落地并转绿**

## 搬运了什么

- `native/ghidra-native/src/db/btree/engine.rs`：
  - `Engine` 新增 `max_key_dirty: bool`（两个生产字面量与 `db/btree/tests.rs` 的 4 个测试字面量都补 `false`）；
  - 新增 `refresh_max_key(engine)`：在表已绑 master 时按需重读 master 记录（`read_master_body` → `decode_max_key`）刷新 `max_key`，无绑定则只清脏位——对应 Java `Table.tableRecordChanged` 在 master 记录变化时重载 column 7（`Ghidra/Framework/DB/src/main/java/db/Table.java:292-308`）；
  - `refresh_max_key` 接入 `note_key_used`、`key_state`、`alloc_key` 三个入口；
  - `reset_tables_on_bmgr`：页平面被 undo/redo/abort 移动后，凡绑定了 master 的引擎置 `max_key_dirty = true`。
- 键分配语义本身（`maximumKey` 只在成功 put 后抬升并随 master 记录持久化，`Table.java:1372-1375`）沿用 G1 的实现，本单元不改。

## 钉住的不变量

- **页级 undo 已关账 + 引擎自证**（规格 `docs/programdb/design/t1-foundation-spec.md:96` §6 裁定）：undo 把 master 记录第 7 列恢复回旧值，引擎下一次读/分配前重读该列，于是**回滚事务里发出去的 key 会被再次发出**（Java 同语义）；提交后的 key 不会二次发出。
- **失败不回滚计数器**：`note_key_used` 落盘失败只报错、保留已抬升的内存标记，避免同一 key 被发两次。
- **未绑定的表**：内存标记自持，manifest 落盘后绑定即可恢复。
- **`.gbf` 布局不变**：只动 master 记录里既有的 maxKey 列与引擎内存，无节点格式改动；ABI 无新增导出。

## 取证

- 先红后绿：`native/ghidra-native/tests/key_reuse_ffi.rs`（`aborted_transaction_hands_the_same_key_out_again`）。
  红灯落盘 `logs/red-key-reuse.txt`：临时关掉 `reset_tables_on_bmgr()` 里的 `max_key_dirty = true`
  （`engine.rs:432-435`），`cargo test --offline --test key_reuse_ffi` →
  `aborted_transaction_hands_the_same_key_out_again ... FAILED`，`left: (44, 45)` / `right: (43, 44)`
  （键没有回到 abort 前的 43/44）；还原后 1 passed。
  - 红灯：首次运行在 abort 后 `key_state` 报 `GN_E_INTERNAL`（`Buffer index out of range`，实测 master root=0 已随未提交的 seed 一起被 undo）。原因是 `undo` 回到上一个 checkpoint，测试未先提交基线；按 Java 的提交语义补 `begin → put 43 → commit` 基线后转绿。
- 绿：`cargo test --offline` 全绿（lib `606 passed; 0 failed`；集成 1/38/2/1/11/10/9/1/7 全 ok），日志 `logs/cargo-test-20261214.txt`。
- `cargo fmt` 无格式差异；`check-header-exports.ps1` → `declarations=265 exports=265`、`RESULT PASS`（`logs/check-header-exports.txt`）。
- 无新增编译告警（16 条为既有 dead-code 告警）。
- 无 JVM 证据：`key_reuse_ffi` 全程不加载 JVM（内存 bmgr + 引擎自证）；`dbdump --list`（Rust release 二进制读 Java 产出的 `db.1.gbf`）退出 0，`100 tables … usable page bytes 16379`，`reader=ok` 100/100（`logs/dbdump-list-java-gbf.txt`）。
- O 判据映射（规格 §4 第 2 条）：**O4** 由 abort 后 `key_state`/`alloc_key` 断言覆盖；**O1** 不适用新字节（本单元不写新页格式，`.gbf` 布局不变，既有的 dbdump 读取复核通过）；**O6** 按 §6 裁定列为 G6 后的增强判据，不作本单元前置。

## 未覆盖 / 已知偏差

- master 记录在事务内被别处并发改写的竞态不在本引擎模型内（单写者），与 G1/G2 同口径。
- 只验了 abort；redo 路径复用同一 `reset_tables_on_bmgr` 脏位，未单独造 redo 用例。
- 判据形式按 §6 裁定改为「引擎自证用例」而非与 Java 逐字节对拍（页级 undo 已由 G2/既有 undo 用例关账）。
