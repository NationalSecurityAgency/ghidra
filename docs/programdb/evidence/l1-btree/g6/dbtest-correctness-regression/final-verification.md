# 验证结案：native 表生命周期回归独立复验后补修

本文件记录对 `docs/programdb/evidence/l1-btree/g6/dbtest-correctness-regression/report.md`
中原始缺陷的独立复验与四项后续处理。前次修复（`self.share = None`）已由使用者独立复验通过；
本次处理其列出的四项遗留问题。

## 1 四项处理结论

1. **`gn_table_close: bad handle`**：确认为独立缺陷，不是 `SHARED_PATHS` 计数根因的另一面。
   原因为 `BufferMgr.doSetSourceFile` 先替换/释放旧管理器句柄，而 `DBHandle.save/saveAs`
   的 `finally` 中 `resetNativeStoragesIfHandleChanged` 之后才关闭仍绑定旧管理器的表；
   `engine::close_table` 此时用 `validate_bm` 查询旧句柄，拿到 dispose 后的 tombstone，
   返回 `GN_E_BAD_HANDLE`。Java 侧只记录 `Msg.debug`，`gn_table_dispose` 仍会移除表槽。
   已修复：close 不再要求 `validate_bm` 成功，仅在成功时释放 pins；新增 Rust 回归测试
   `close_table_tolerates_a_disposed_manager_handle()`。
2. **整体门禁 RED**：`java-contract` 阶段的
   `db.NativeTableStorageTest#testRecordViewFallsBackToWindowReadWithoutPageImages`
   失败源于 test-only flat engine 忽略 `root_buffer_id`，第二次打开得到空表，而 Java 用例
   期望恢复第一次写入的 6 条记录。已修复：test-only engine 按 `(buffer manager, root buffer id)`
   保存/恢复行快照，生产 L1 B+ tree 引擎未改；新增 Rust 测试
   `reopen_same_root_restores_rows_on_same_manager()`。最终完整门禁 GREEN。
3. **发布 DLL / build-id 不一致**：重新运行 `:DB:processResources` 后，发布 DLL 与
   `ghidra_native_build.properties` 均为 `75bd2c1c51a9ebe4a6c0abbbb6c28b8b2b9a4e9261d7865ac82ef7bace05bcfd`。
   直接 `:DB:test` 不再打印 build-id mismatch；门禁脚本仍按原口径移开发布 DLL，
   使用 `target-l1table` 与 `target-l1table-test` 中的真实 DLL。
4. **summary.json 准确性**：`dll.sha256` 保留历史原 DLL 并明确标注为历史字段；
   新增 `fix.finalDllSha256`、`finalContractDllSha256`；`suspectCommit` 改为
   `suspectCommits` 数组（含 `538abc2ae1…` 与 `c43ee16e7d…`）；`gateIntegrityIssue`
   明确“裸 gradle 退出码是空门禁”，而脚本本身检查 JUnit XML。

## 2 最终验证

| 验证 | 结果 |
|---|---|
| `cargo test --lib` | 381 passed / 0 failed |
| 生产 DLL sha256 | `6e04447e59b78e31d72f918e8b6a6e1d228876e115ef637978326801a64c50ea` |
| test-engine DLL sha256 | `d10a5d053299415da240032ae2ef342509029cce6998ac111d9c131db36baeea` |
| 隔离 contract 用例 | `db.NativeTableStorageTest` 20 tests / 0 failures / 0 errors / 0 skipped |
| 完整门禁 | `java-default` GREEN 166/0/20；`java-real` GREEN 5/0/0；`java-contract` GREEN 20/0/0 |
| `gn_table_close: bad handle` | 门禁各阶段 0 次 |
| 发布 DLL build-id | 与资源文件一致 |

完整的门禁证据在 `D:\prog\github\ghidra-l1btree\build\l1-btree-gate`：
`*-junit.txt`、`gate-summary.txt`、`release-dll.sha256`、`contract-dll.sha256`、
`published-dll-before.sha256`、`published-dll-after.sha256`。同一份控制台输出归档为本目录
`gate-final.log`。

## 3 代码变更

- `native/ghidra-native/src/db/bmgr.rs`
- `native/ghidra-native/src/db/btree/engine.rs`
- `native/ghidra-native/src/db/btree/tests.rs`
- `native/ghidra-native/src/db/ffi_table.rs`
- `native/ghidra-native/src/db/table.rs`
