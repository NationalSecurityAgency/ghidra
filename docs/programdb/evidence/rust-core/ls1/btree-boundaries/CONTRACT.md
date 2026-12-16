# LS-1 收口残余债务：变长 B-tree 边界（叶合并 / 根收缩 / 连续分裂）证据契约

- 日期：2026-12-16（Asia/Tokyo）
- 范围：`native/ghidra-native/src/db/btree/engine.rs` 的 `put_variable_body`（变长 B-tree 插入/更新）及其调用的变长树删除、父键修复、根收缩、内部分裂传播路径；只读参照 Java `db/VarRecNode.java`、`db/LongKeyRecordNode.java`、`db/LongKeyInteriorNode.java`、`db/LongKeyNode.java`。不改 Java 产品码、不改 `.gbf` 布局、不改开关默认、不改 ABI/导出。
- 对应债务：`ls1/CONTRACT.md` §4.2 残余口径「变长 B-tree 其它边界（叶合并/根收缩/连续分裂）未穷尽」。
- 行为准则：以 Java 源码行为为准（下列行号均为仓库当前 `Ghidra/Framework/DB/src/main/java/db/` 下的行号）。

## 1. Java 语义对照表

| 边界 | Java 参照（源码行为） | Rust 对照 | 结论 |
|---|---|---|---|
| 变长叶删除 | `LongKeyRecordNode.deleteRecord`（`LongKeyRecordNode.java:376-403`）：键不存在 → 返回根不变；`keyCount == 1` → `removeLeaf()`（叶删除并通知父）；否则 `remove(index)`，仅 `index == 0 && parent != null` 时 `parent.keyChanged(key, getKey(0))`。**不变长叶合并非空叶**。 | `engine.rs` `delete_variable_in_cache`（`:2723-2788`）：`leaf.key_count() == 1` → `delete_chains()` + 相邻叶 prev/next 指针重连 + `delete_buffer` + `delete_child`；否则 `leaf.remove(index)` 且 `index == 0` → `change_minimum`。 | 已核对一致；测试 1 钉住「非空叶不合并、空叶才 unlink、父分隔键更新」。 |
| 内部节点删除 / 下溢平衡 | `LongKeyInteriorNode.deleteChild`（`LongKeyInteriorNode.java:427-450`）+ `balanceChild`（`:459-512`）：根且 `keyCount == 2` → 根收缩为仅存子节点并删本节点；否则 `deleteEntry(index)`、`index == 0` 时 `parent.keyChanged(key, getKey(0))`；有父时 `parent.balanceChild(this)`：`node.keyCount > maxKeyCount / 2` 不动；非最右节点配右兄弟、最右节点配左兄弟；`left + right <= maxKeyCount` → 全并到左、删右节点、对 `rightKey` 递归 `deleteChild`；否则重分配到 `(left + right) / 2` 并 `keyChanged(rightKey, rightNode.getKey(0))`。 | `engine.rs` `delete_child`（`:2517-2558`）+ `balance_child`（`:2562-2623`）：逐项对应，含右兄弟优先、最右用左兄弟、先合并后重分配、递归 `delete_child`，以及 `right_index = if node_is_rightmost { index } else { index + 1 }` 对应 Java `keyChanged(rightKey, rightNode.getKey(0))`（右孩子分隔键，而不是选择兄弟时的节点下标）。 | 已核对一致；测试 2 钉住重分配、合并、根收缩。 |
| 根收缩 | `LongKeyInteriorNode.deleteChild`（`:433-441`）：`keyCount == 2` 的根删除时 `survivor = getBufferId(1 - index)`，`rootNode.parent = null`，`nodeMgr.deleteNode(this)`。 | `engine.rs` `delete_child`（`:2536-2540`）：`key_count() == 2 && is_root` → `survivor = child(1 - index)`，`delete_buffer(parent)`，返回 survivor。 | 已核对一致；测试 2 钉住高度 3 → 2 与 buffer 数下降。 |
| 连续分裂 / 分裂传播 | 叶：`LongKeyRecordNode.putRecord`（`:329-354`）：放得下 → `insertRecord`；`index == keyCount` → `appendNewLeaf`；否则 `split().getLeafNode(key)` **递归 `putRecord(record, table)`**（目标叶仍满时可再次分裂，直至成功）。内部：`LongKeyInteriorNode.insert`（`:358-376`）满则 `split`（`:386-410`）：`moveKeysRight(this, newNode, keyCount / 2)`，新键按 `newKey < rightKey` 插入左侧或新节点，父存在 → `parent.insert(newNode.id, rightKey)` 递归，父为空 → 新根。 | `engine.rs` `append_child`（`:888-941`）与 `put_variable_body`（`:2237+`）：满则 `split_data`、新孩子按 `key < right_key` 插入左/右、递归 `append_child` 或 `new_root`。**发现不一致**：叶分裂后的插入只尝试一次，目标叶仍放不下时返回 `Err(internal("record does not fit after variable leaf split"))`（-101）；Java 是递归重试。 | 已修复（§3）；测试 3（目标叶重复分裂）+ 测试 4（满内部节点多级分裂到新根）。 |
| 父分隔键修复 | `keyChanged`（`:339-350`）：`putKey(index, newKey)`，仅 `index == 0 && parent != null` 时向父递归；叶插入 `index == 0` 且父存在时 `parent.keyChanged(getKey(1), key)`（`:332-333`）；叶删除 `index == 0` 时 `parent.keyChanged(key, getKey(0))`（`:398-400`）；内部删孩子 `index == 0` 时 `parent.keyChanged(key, getKey(0))`（`:445-447`）。 | `engine.rs` `change_minimum`（`:829-843`）沿 path 向上、`index != 0` 即停；`change_minimum_from_root`（`:848-868`）在分裂产生新根后从根重走；`put_variable_body` 插入 `index == 0` 时分三支（根直接 `set_key(0, key)` / 新根走 `change_minimum_from_root` / 原 path 走 `change_minimum`）；删除与 `delete_child` 同 Java。 | 已核对一致；测试 1、2、5 覆盖。 |
| 删除后重下降（更新溢出） | `VarRecNode.updateRecord`（`VarRecNode.java:280-330`）：删除含 unlink/根收缩/父键修复 → `deleteRecord(key, null).getLeafNode(key)` → 在新叶重插（`index = getKeyIndex` 等）。 | `put_variable_body` 更新分支：`observer(Some(old))` 后 `delete_variable_in_cache`，再从根重下降插入（`notify_insert = false`）。上一轮修复由测试 `oversized_update_redescends_into_the_previous_leaf` 钉住。 | 已核对一致；测试 5 扩展为最左键更新 → 删除使叶变空、父链/根分隔键推进、重下降分裂、`change_minimum` 修复祖先并插回最左键。 |
| observer / notify 时机 | 更新：`LongKeyRecordNode.putRecord` 先 `table.updatedRecord(old, new)` 再 `updateRecord`；新插入：成功后 `table.insertedRecord(record)`（appendNewLeaf 分支同）；分裂递归后只在成功那次通知；删除：`deleteRecord` 开头 `table.deletedRecord`（键不存在也在通知之后才 return）。 | `put_variable_body`：更新 `observer(Some(old))` 一次；新键在首次尝试前 `observer(None)`，分裂重试/删除后重下降置 `notify_insert = false` 保证只通知一次；`delete_key_in`（`:2629-2638`）在进入时发出删除事件（键不存在也发）。 | 代码核对一致；**本轮测试未直接断言 observer 次数**（btree 测试模块无 observer 夹具），列入 §5 未覆盖面。 |

## 2. 变更文件与关键行

- `native/ghidra-native/src/db/btree/engine.rs`
  - `put_variable_body` 叶分裂分支：`let root = ...` → `root = ...`（`:2379`），使分裂产生新根时重试路径可使用新根。
  - 叶分裂后的插入改为 `inserted_after_split` 块（`:2394-2405`）：目标叶放不下时不报错；`:2406-2418` 置 `notify_insert = false`，`id = root; path.clear(); continue;`，从当前根重下降重新走查找/追加/分裂分支（与 `LongKeyRecordNode.java:353-354` 的递归 `putRecord` 语义一致）。
- `native/ghidra-native/src/db/btree/tests.rs`
  - 新辅助：`tree_height`（`:2106`）、`entry_keys`（`:2118`，叶用）、`child_keys`（`:2122`，内部节点用）、`build_leaf_chain`（`:2126`）。
  - 新测试（`mod variable_leaf` 内）：
    1. `variable_leaf_delete_only_removes_empty_leaves_and_repairs_separators`（`:2144`）
    2. `variable_interior_redistributes_merges_and_collapses_the_root`（`:2176`）
    3. `variable_leaf_split_retries_when_the_target_leaf_still_cannot_fit`（`:2260`）
    4. `variable_leaf_split_cascades_through_full_interiors_to_a_new_root`（`:2319`）
    5. `variable_oversized_leftmost_update_redescends_splits_and_repairs_ancestors`（`:2399`）

## 3. 红 → 绿

- 红（修复前，`logs/red-variable-boundaries.log`；运行 `cargo test --offline --lib btree::tests::variable_leaf`）：`test result: FAILED. 25 passed; 1 failed`，唯一失败：
  `thread 'db::btree::tests::variable_leaf::variable_leaf_split_retries_when_the_target_leaf_still_cannot_fit' panicked at src\db\btree\tests.rs:2288:9: put after variable leaf split failed: Err(-101)`。
  其余 4 个新测试修复前即通过（钉住已一致的边界）。另有早期探索日志 `logs/red-variable-leaf.log`（测试夹具尚在修正时的 `Err(-101)` 与中间断言失败，仅作历史记录，判据以 `red-variable-boundaries.log` 为准）。
- 绿（修复后）：
  - `cargo test --offline --lib btree::tests::variable_leaf` → `26 passed; 0 failed`，exit 0（`logs/green-variable-leaf.log`）。
  - `cargo test --offline --lib` → **641 passed; 0 failed**，exit 0（`logs/cargo-test-lib.log`；基线 636 + 5 个新测试）。
  - `cargo fmt --check` → exit 0（`logs/fmt-check.log`）。

## 4. 测试设计要点（会区分 Rust 当前行为的用例）

- 测试 1：两叶（[10,11] / [20]）+ 根内部节点。删 10 后仍两叶、父键 `[11,20]`、左叶 `[11]`；删 11 后叶空被删、根收缩为右叶、高度 1。区分「非空叶被合并」与「空叶才删」。
- 测试 2：I1（43 孩子，键 0..42）、I2（44 孩子，键 1000..1043）、叶 2000、根 3 孩子，91 buffers。删 0 → I1=42 触发重分配，从 I2 移 1000 到 I1，根 `[1,1001,2000]`；删 1 → 无动作（42+43=85）；删 2 → 合并（41+43=84），根 `[3,2000]`、I1 `[3..42,1000,1001..1043]`、高度 3、87 buffers；删 2000 → 根收缩为 I1、高度 2、85 buffers。区分「重分配方向/阈值」「先合并不重分配」「根收缩」。
- 测试 3：叶先放 1 个间接 239B 记录（键 0，占 1 个 ChainedBuffer）+ 键 1..29、31..77 的空体记录共 77 条（占 1018B，剩 1B）；插键 30 的 238B 记录：第一次按载荷中点分裂只把 0 分到左叶，右叶 76 条空记录无空间，必须再分裂右叶（38/38）后插入。修复前 `Err(-101)`；修复后 4 个树节点 + 1 个链 buffer = 5、根孩子 `[0,1,40]`、三叶分别为 `[0]`、`[1..29,30,31..39]`、`[40..77]`。
- 测试 4：目标叶（0,2..140，71 条 1B 体）+ 满内部节点 P（84 孩子）+ 满根（84 孩子），169 buffers、高度 3 → 插入键 71 触发叶分裂 → P 分裂 → 根分裂产生新根（173 buffers、高度 4）；逐项断言新根孩子 `[0,3041]`、左根 `[0,1041,3000..3040]`、P 分裂两侧、目标叶两侧与右根 `[3041..3082]`，并过 `check_model`/一致性。
- 测试 5：最左键 0 的 1B 更新为 238B：删除键 0 后原叶仍非空（70 条），但 I1 首键与根首键先推进到 1；从根重新下降仍落到最左叶，因放不下在 index 34 分裂（左右为键 1..34 与 35..70），插回键 0（index 0）得到叶 `[0..34]`、`[35..70]`；`change_minimum(path)` 把 P 首键与根首键都恢复为 0（最终根孩子 `[0,2000]`、P 孩子 `[0,35,1000..1041]`），`inserted == false`，高度仍 3。

## 5. 剩余风险 / 未覆盖面

- **observer/notify 次数**：仅按 `put_variable_body`/`delete_key_in` 代码路径核对（`notify_insert` 标志保证分裂重试、删除后重下降各只通知一次）；btree 测试模块没有 observer 计数夹具，本轮未加直接断言。
- **多级连续分裂叠加删除重下降**：测试 5 的重下降分支内部节点有空间；重下降过程中若触发内部节点连续分裂到新根，再修复祖先分隔键的分支组合未单独构造用例（代码路径与测试 4 共用 `append_child`/`change_minimum_from_root`）。
- **非空叶回缩/合并**：Java 本身不合并非空叶，Rust 一致；测试 1 钉住的是「不合并」。若下游有对叶子数量的额外假设（如页数压缩），不属于 Java 语义范围。
- **随机模型对拍**：现有 `deterministic_random_variable_operations_match_model_and_reopen` 覆盖随机增删改模型一致性与 reopen；本轮未扩展其操作规模。
- 本轮只改了 `engine.rs`、`tests.rs` 与证据目录；未 `git add/commit`（lead 统一提交）。

## 6. 日志索引

- `logs/red-variable-boundaries.log`：修复回退后的红跑（25 passed / 1 failed，`Err(-101)`）。
- `logs/green-variable-leaf.log`：修复后变量树测试（26 passed / 0 failed）。
- `logs/cargo-test-lib.log`：全量 lib 测试（641 passed / 0 failed，exit 0）。
- `logs/fmt-check.log`：`cargo fmt --check`（exit 0）。
- `logs/red-variable-leaf.log`：早期探索红跑（历史，非判据）。
