# 第二轮复核修复证据（2026-12-14）

scope：用户第二轮复核提出的 5 项（fieldnode `from == 0` 下溢、G7 辅助函数缺单测、`refresh_max_key` 静默归零、G4 等时间戳与 Java 不一致、字段键同键更新不发事件）。

## 修复清单

| # | 位置 | 修复 |
|---:|---|---|
| 1 | `native/ghidra-native/src/db/btree/fieldnode.rs` | `var_leaf_move_records(bytes, count, from, delta)`：`from > count` → `Corrupt`；`from == 0` → `end = bytes.len()`；`delta != 0` 时 `copy_within` 并改写 `from..count` 的条目 offset，返回 `end + delta`。`insert_var_key_indirect` 用其返回值做插入位（旧 `data_end - total` 在 `index == 0` 时覆盖被下移记录）。对齐 Java `VarKeyRecordNode.moveRecords:543-568`、`insertRecord:736-780`。 |
| 2 | 同上 mod tests | 新增 `var_leaf_inline_max_matches_the_java_formula`、`var_leaf_entry_state_reports_inline_and_indirect`、`update_var_key_inline_grows_shrinks_and_refuses`、`update_var_key_to_indirect_and_back_roundtrip`、`update_var_key_to_inline_refuses_growth_that_does_not_fit`、`update_fixed_key_overwrites_the_body_in_place`，覆盖 6 个 G7 新辅助函数。 |
| 3 | `native/ghidra-native/src/db/btree/engine.rs` | `refresh_max_key` 用 `decode_max_key(&body).ok_or_else(illegal(...))?`，不再 `unwrap_or(i64::MIN)`；与 `bind_master` 同口径，undo/redo 后 master 解码失败报错而不是把高水位归零。 |
| 4 | `native/ghidra-native/src/db/recovery.rs`、`ffi_recovery.rs`、`include/ghidra_native_db.h` | 等时间戳改为 Java 对齐：不应用任何快照，两对 `snapshotX.grf`/`changeX.grf` best-effort 删除，`out_slot = 2`，返回 `GN_OK`（`RecoveryMgr.getRecoveryFile:274-284`、`RecoveryMgr.java:99-106`）。`ApplyReport.selected` 文档扩展为 0=A / 1=B / 2=未应用。 |
| 5 | `native/ghidra-native/src/db/btree/engine.rs` | `fieldkey_write` 事件条件 `if outcome.is_ok()`：成功插入与同键更新都发 `GN_EV_PUT_FIELDKEY`（删除发 `GN_EV_DELETE_FIELDKEY`），被拒写不发；与 DA174 严格逐事件顺序一致。 |

## 日志

- `cargo-test-lib.txt` — `cargo test --offline --lib`：`623 passed; 0 failed`（较早一轮 191/3 红：新单测按 17 字节键算内联上限，实际 `idx_key` 是 13 字节、上限 42，已在测试里改用 `var_leaf_inline_max(256, key.len())` 计算）。
- `cargo-test-all.txt` — `cargo test --offline`：全 target 绿（lib 623、abi_declarations 1、code_row_codec 38、dbdump_verify 2、events_ffi 9、key_reuse_ffi 1、mem_rows_no_jvm 1、oracle_verify 11、raw_key_ffi 10、recovery_restore_ffi 10、schema_version_ffi 1、table_persistent_engine 9、table_persistent_smoke 1、txn_ffi 9）。
- `fieldnode-tests.txt` — `cargo test --offline --lib fieldnode::tests`：`24 passed; 0 failed`。
- `affected-ffi-tests.txt` — `events_ffi` 9 / `recovery_restore_ffi` 10 / `raw_key_ffi` 10，0 failed。
- `cargo-fmt-check.txt` — exit 0。
- `check-header-exports.txt` — `declarations=272 exports=272`、`RESULT PASS`。
