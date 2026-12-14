# G7 字段键写形态补齐（A02）— 单元完成记录

日期：2026-12-14　裁决：DA173　状态：**实现已落地，O2 已由测试钉住，O1（与 Java 逐字节对拍）已补齐**——规格 §3 给 G7 的交付行是「更新就地改写与 chained 体写形态 + 与 Java 对拍」。O1 双向对拍覆盖 0x33 定长字段键的 4399 行键序与同键就地更新（Java→Rust、Rust→Java 均 PASS）；chained 体因 Java `Table` 侧没有可表达“带体字段键表”的入口（索引 backing 表字段数为 0，`IndexFieldIterator` 又拒绝变长索引列）无法进入 Java 对拍，仍由 FFI 测试钉住，边界见「取证」。

## 搬运了什么

- `native/ghidra-native/src/db/btree/fieldnode.rs`：
  - `var_leaf_inline_max`(:530)、`var_leaf_entry_state`(:568)、`var_leaf_chain_id`(:594)；
  - `update_var_key_inline`(:673)、`update_var_key_to_indirect`(:708)、`update_var_key_to_inline`(:735)、`insert_var_key_indirect`(:770)、`update_fixed_key`(:809)；
  - 辅助 `var_leaf_free`、`var_leaf_move_records`、`var_leaf_write_record`；
  - `delete_var_key` 不再拒绝 `Indirect` 条目（释放链的责任上移到引擎）。
- `native/ghidra-native/src/db/btree/engine.rs`：
  - `FieldkeyTxn` 增 `chains` 账目，`abort()` 释放全部链、`commit()` 清空；
  - `FieldkeyTxn::create_chain`(:1104)、`rewrite_chain`(:1121)、`release_chain`(:1136)；
  - `ensure_chain`(:1145 附近)：链**按需**创建、id 缓存在 `chain_id: Option<i32>` 里，分裂重试复用同一条链；已带链的行更新时不再白建备用链（对齐 Java `VarKeyRecordNode.updateRecord:690-693` 复用现有链）；
  - `fieldkey_write` 的 `Exists` 分支改为同键更新（Fixed 就地覆盖；Var 就地/回退 `delete+insert`/转间接交换，四分支见 `update_entry`）；
  - 删除路径先取链 id、删行、再释放链；
  - 空表建根时超内联上限直接建链再插 `Indirect` 条目。
- `native/ghidra-native/src/db/chained.rs`：`ChainedBuffer::buffer_id()`（叶内间接记录要存链的 `getId`）。
- 读侧缺陷修复（本轮红测暴露）：`FieldLeaf::record()` 的 var-key 间接记录曾从**记录起点**取链 id，而 Java 写在 `offset + keyLen`（`Ghidra/Framework/DB/src/main/java/db/VarKeyRecordNode.java:771`），导致把键首 4 字节当链 id 读出 `Buffer index out of range`；现已按 `offset + key_length` 读。定长 var-record 族（节点类型 6）键在条目表里、链 id 就在记录起点，读法不变（`fieldnode.rs:186-231` 三族分支）。
- 文档/注释同步：`ffi_table.rs` 的 `gn_table_put_fieldkey` 注释（原写 "splits, updates and chained bodies refuse for now"）、`fieldnode.rs:21-23` 与 `fieldkey.rs:23-24` 的「写路径未实现」注释已按现状改写。

## 钉住的不变量（契约 §5 / 规格 §4）

- **同键 put 是更新**：`inserted = 0`，不返回 `GN_E_ILLEGAL_ARG`；行为对齐 `Ghidra/Framework/DB/src/main/java/db/Table.java:1330`（`putFieldKeyRecord`）→ `VarKeyRecordNode.updateRecord:708-720`/`:723-725`、`FixedKeyFixedRecNode.updateRecord:146-150`。
- **内联上限**：var-key 叶内联体上限 `((bufferSize - 14) >> 2) - 5 - keyLen`（Java `VarKeyRecordNode.maxRecordLength`）；超限转链、缩回内联。
- **链账目**：链**按需**创建（`ensure_chain`），分裂重试复用同一条链、已带链的行更新不建备用链；提交后叶内 `[id]` 条目与 `ChainedBuffer` 一致；回滚（`abort`）释放步骤内新建的链，不泄漏；删除行释放其链。
- **`.gbf` 布局不变**：仅使用既有节点/链格式，无字节布局改动；ABI 未新增导出（G7 不需要）。

## 取证

- 先红后绿：新增 FFI 测试 `native/ghidra-native/tests/raw_key_ffi.rs` 的 `fieldkey_update_and_chained_bodies_roundtrip` 首次运行红（step 3 读链式体失败，`GN_E_INTERNAL`），修 `FieldLeaf::record()` 后转绿。
  红灯落盘 `logs/red-fieldkey-chain-record.txt`：把 var-key 间接体的 chain id 读回 `offset`（而非 `offset + key_len`），
  `cargo test --offline --test raw_key_ffi fieldkey_update_and_chained_bodies_roundtrip` →
  `... FAILED`、`assertion left == right failed: page: Buffer index out of range`、`left: -101` / `right: 0`；
  还原后 10 passed。
- 绿：`cargo test --offline --lib btree::` → `186 passed; 0 failed`；`cargo test --offline --test raw_key_ffi fieldkey` → `3 passed`（`fieldkey_put_delete_roundtrip_survives_reopen`、`fieldkey_tree_grows_across_splits_and_survives_save_reopen`、`fieldkey_update_and_chained_bodies_roundtrip`）。
- O1/O2：同键更新、链式体、删除、save/reopen 全链路在测试中逐字节校验；与 Java 语义对齐点为上列行号。
- O1（与 Java 逐字节对拍，2026-12-14）：
  - **Java → Rust PASS**：Java oracle `Ghidra/Framework/DB/ghidra_scripts/TableRawDigest.java` 读 `Comment History#0`（key type 0x33，4399 行；运行时 `-Dghidra.db.nativeL2IndexRow.enabled=false` 强制走 Java B-tree 而非 native 索引游标）得 `DIGEST Comment History#0 count=4399 keyfnv=fef9306c3bc31886 bodyfnv=cbf29ce484222325`；`dbdump.exe <db.1.gbf> --verify <oracle>` 输出 `VERIFY Comment History#0 PASS count=4399`、`RESULT: PASS`、exit 0。见 `logs/java-to-rust-oracle.txt`、`logs/java-to-rust-dbdump.txt`、`logs/java-to-rust-headless.txt`。`TableDigest.java` 无法按名打开索引 backing 表（对 `Comment History#0` 只输出 `missing=1`，见 `logs/table-digest-refuses-indexed.txt`），因此用同目录的 `TableRawDigest.java` 经 `getIndexedColumns()+indexIterator` 取同一棵字段键 B-tree。
  - **Rust → Java PASS**：`native/ghidra-native/examples/g7_rewrite_fieldkeys.rs` 用 `gn_table_put_fieldkey` 把 4399 个已有键逐个同键 put（`updates=4399 inserted=0`，root 602 未动，证明是就地更新而非重建）后 `gn_bmgr_save`；Java 对改写副本重算同一 DIGEST，与 oracle 逐字节相同。见 `logs/rust-to-java-rewrite.txt`、`logs/rust-to-java-rust-readback.txt`、`logs/rust-to-java-headless.txt`。
  - **边界**：`Comment History#0` 是空体（键-only）索引表，本轮对拍覆盖键序、同键就地更新与 Java 读回；chained body 的编码仍只由 `fieldkey_update_and_chained_bodies_roundtrip` 钉住，未纳入 Java 对拍（该库无带体的 0x34 表，Java `IndexFieldIterator` 也拒绝变长索引列）。复现命令见 `logs/commands.txt`。
- 无 JVM 证据：测试全程走 `gn_*` 导出，无 JVM 启动；`dbdump --verify` 已随 O1 对拍执行（见上）。`docs/programdb/tools/verify-nojvm-read.ps1 -Database <baseline db.1.gbf> -Tables 'Comment History#0' -Oracle logs/java-to-rust-oracle.txt -Evidence logs/verify-nojvm-read` 实跑 → `VERIFY Comment History#0 PASS count=4399` / `RESULT: PASS` / exit 0（证据 `logs/verify-nojvm-read/{oracle.txt,verify.txt}`）；完整命令与等价 analyzeHeadless + `TableDigest.java` 调用记录见 `logs/commands.txt`。

## 第二轮复核修复（2026-12-14）

- **`var_leaf_move_records` 的 `index == 0` 缺陷**：`insert_var_key_indirect` 原先用 `var_leaf_move_records(bytes, count, index - 1, ...)`，在 `index == 0` 时 `from - 1` 下溢（debug panic / release 静默 `Corrupt`），且插入位移用 `data_end - total` 计算，导致新记录覆盖被下移的旧记录。已重写为 `var_leaf_move_records(bytes, count, from, delta)`（`from > count` 报 `Corrupt`，`from == 0` 按 `end == bytes.len()` 处理，`delta == 0` 只返回 `end`），`insert_var_key_indirect` 改用其返回值作为 `insert_offset`；对齐 Java `VarKeyRecordNode.moveRecords:543-568`（返回 `end + offset`）与 `insertRecord:736-780`（`:755` 调 `moveRecords(index, -(len + keyLen))`、`:763` 写 `offset`、`:771` 间接体链 id 写 `offset + keyLen`）。新增 `var_leaf_indirect_insert_at_front_moves_records_to_the_leaf_tail`、`var_leaf_indirect_insert_in_the_middle_and_at_the_tail`。
- **新辅助函数单测补齐**：`fieldnode.rs` mod tests 新增 `var_leaf_inline_max_matches_the_java_formula`、`var_leaf_entry_state_reports_inline_and_indirect`、`update_var_key_inline_grows_shrinks_and_refuses`、`update_var_key_to_indirect_and_back_roundtrip`、`update_var_key_to_inline_refuses_growth_that_does_not_fit`、`update_fixed_key_overwrites_the_body_in_place`，覆盖 `var_leaf_inline_max`、`var_leaf_entry_state`、`var_leaf_chain_id`、`update_var_key_inline`、`update_var_key_to_indirect`、`update_var_key_to_inline`、`update_fixed_key`、`insert_var_key_indirect`（含 NotFound / Indirect / Corrupt / TooLarge / 空间不足各分支）。
- **复核后测试状态**：`cargo test --offline --lib` → `623 passed; 0 failed`；全量 `cargo test --offline` 全 target 绿（lib 623、abi_declarations 1、code_row_codec 38、dbdump_verify 2、events_ffi 9、key_reuse_ffi 1、mem_rows_no_jvm 1、oracle_verify 11、raw_key_ffi 10、recovery_restore_ffi 10、schema_version_ffi 1、table_persistent_engine 9、table_persistent_smoke 1、txn_ffi 9，均 0 failed）；`cargo fmt -- --check` exit 0；`check-header-exports.ps1` → `declarations=272 exports=272`、`RESULT PASS`。
- **注意**：单测里 `idx_key(value, pk)` 是 13 字节（4 字节长度 + value + 8 字节 pk），内联上限须按 `var_leaf_inline_max(256, key.len())` 计算（= 42），不要沿用 17 字节键的 38。

## 未覆盖

- `Q1` 事件（`G6`）不在本单元；同键更新产生的 trace 事件顺序属 `G6` 范围。
- 定长 var-record 族（节点类型 6）的**写**路径仍未开（读正确性已由 `fixed_var_rec_leaf_reports_indirect_records` 钉住）；0x33 定长键索引 backing 表写入已由 O1 对拍覆盖，0x34 变长键索引 backing 表写入仍另案。
- `removeFirstAvailableKey` 风格的键回收（Java `Table` 无此方法，`removeFirstAvailableKey` 见 `CallingConventionDBAdapterV0`）不在 G7。
- master 表 `recordCount` 列（`TableRecord.RECORD_COUNT_COLUMN = 8`）的维护不在 G7：本单元只动表内页，master 记录回写面由 G1 的 `gn_table_bind_master` 负责（且只覆盖 `maxKey`）。

## 待办（本单收口时）

- ~~跑 `dbdump --verify` 与 `verify-nojvm-read.ps1` 并把输出落到本目录。~~ 已完成：O1 双向对拍输出见 `logs/`，命令见 `logs/commands.txt`。
- ~~与 Java 对拍同键更新后的 `.gbf` 字节（可选：`fieldkey` 表 save 后由 Java 侧读回）。~~ 已完成（Rust → Java，`logs/rust-to-java-headless.txt`）。
