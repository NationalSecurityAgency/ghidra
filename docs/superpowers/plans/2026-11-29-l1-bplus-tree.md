# L1 原生 B+ 树持久化引擎 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 按 DA60 用 Rust 实现与 Java 磁盘格式兼容的 long-key B+ 树持久化引擎，替换 `gn_table_*` 的测试内存后端，并通过双向交叉后端、真实恢复与 G6 门禁。

**Architecture:** 新 `db::btree` 模块复刻 Java type 0/1/2 节点与 type 8/9 ChainedBuffer；操作级 node cache 经现有 `Bm` 读写，物理 undo/redo 完全复用 BufferMgr。默认生产构建编译真实引擎，`cfg(test)`/`test-table-engine` 仅保留内存 ABI 合约引擎。

**Tech Stack:** Rust 2021（std-only）、C ABI/FFM、Java 25、Gradle/JUnit、PowerShell。

**Spec:** `docs/programdb/design/l1-bplus-tree-design.md`（DA60）。

## Global Constraints

- 实施 worktree：`D:\prog\github\ghidra-l1btree`，分支 `l1/btree`，base `39db7eeeef`；主仓库产品代码零改动。
- 协调者只写文档/派发/核验；产品代码由 subagent 落地。
- 三个 native 开关默认 false；真实门禁通过前不得默认打开。
- 磁盘格式不变；Java/native 必须双向交叉打开、修改、保存。
- 所有节点/链字节只经 native `Bm`；禁止第二套事务日志或树感知回滚。
- 第一阶段只实现 long-key 主表；排除 Field key、Master/index backing、128 sparse、未知 field type。
- 默认 `cargo build --release` 编译真实引擎；`test-table-engine` 仅用于 ABI/FFM 合约测试。
- 不新增第三方依赖；不提交 DLL、`target-l1table/` 或其他构建产物。
- `$GRADLE` = `C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat`；Rust 命令在 `native/ghidra-native` 执行。
- 不推送、不合并新分支；每任务独立评审，最终全分支评审。

## Review Focus

- Java 节点字节兼容：header 偏移、子树最小键、sibling link、variable payload 反向增长、ChainedBuffer type 8/9；Task 2/6/7 的 golden vectors 覆盖。
- 分裂/删除边界：最右追加单 leaf、fixed/variable split、叶子不合并、interior 半满合并/重分配、两 child 根坍缩；Task 3/4/7 覆盖。
- 事务边界：操作级 pin 全释放、dirty release、undo/redo/save/reload 后 root/链/handle 一致；Task 1/11 覆盖。
- 变长/间接记录：direct↔indirect 阈值、懒数据节点、XOR、零填充、sparse body；Task 6/7/8 覆盖。
- 真门禁可信度：双向 Java/native 修改保存、物理节点/root/count/max/索引对拍、无回退、G6 双周期多轮；Task 5/8/12/13/14 覆盖。

---

### Task 1: 持久引擎骨架、feature 切换与 handle 生命周期

**Files:**
- Create: `native/ghidra-native/src/db/btree/mod.rs`
- Create: `native/ghidra-native/src/db/btree/engine.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`
- Modify: `native/ghidra-native/src/db/table.rs`
- Modify: `native/ghidra-native/src/db/ffi_table.rs`（production gate 测试）
- Test: `native/ghidra-native/tests/table_persistent_engine.rs`

**Interfaces:**
- Consumes: `Bm::{open,create_buffer,get_buffer,release_buffer,delete_buffer,dispose}`、`ffi_bmgr::{lookup_cell,lock_bm}`、现有 `gn_table_*` 签名。
- Produces: `btree::engine::{ensure_linked,open_table,close_table,dispose_table,get_body,put_body,has_key,delete_key,open_cursor,next_page,close_cursor,statistics,is_consistent}`；`Engine { bm: Arc<Mutex<Bm>>, root: i32, schema_version: u8, field_types: Vec<u8> }`。

- [ ] **Step 1: 写失败测试**：integration test 用临时 `.gbf` 打开真实 `Bm`，调用默认 feature 下的 `gn_table_open(bmgr,-1,LONG,...)` 期望成功且返回非零 table handle；dispose bmgr 后对 table 操作期望 `GN_E_BAD_HANDLE`/`GN_E_CLOSED`，不得 panic。
- [ ] **Step 2: 运行测试确认 RED**：`cargo test --test table_persistent_engine`，预期默认构建仍返回 `GN_E_ILLEGAL_STATE` 而失败。
- [ ] **Step 3: 实现骨架**：新增 `btree::engine`，保留 bmgr 强引用/代际；`root<0` 可开空表，`root>=0` 暂返回 `GN_E_INTERNAL "node codec not implemented"`；未实现 Mutation 同样返回明确错误。
- [ ] **Step 4: 切换 feature**：`table.rs` 在 `cfg(any(test,feature="test-table-engine"))` 下导出 memory，否则导出 `btree::engine`；删除生产 not-linked 占位。
- [ ] **Step 5: 更新 gate 测试**：把 `production_build_reports_the_engine_gate` 改为 `persistent_engine_is_linked_by_default`，断言默认 feature 可 open 空表且 stale bmgr 被拒绝。
- [ ] **Step 6: 运行测试**：`cargo test --lib` 与 `cargo test --test table_persistent_engine` 全绿；现有 memory ABI 测试不回归。
- [ ] **Step 7: 提交**：`feat(native): scaffold persistent table engine and default feature`。

### Task 2: 节点 codec、fixed leaf/interior 与读取路径

**Files:**
- Create: `native/ghidra-native/src/db/btree/node.rs`
- Create: `native/ghidra-native/src/db/btree/leaf_fixed.rs`
- Create: `native/ghidra-native/src/db/btree/interior.rs`
- Modify: `native/ghidra-native/src/db/btree/engine.rs`
- Test: `native/ghidra-native/src/db/btree/tests.rs`

**Interfaces:**
- Consumes: Task 1 `Engine`、`Bm` buffer API。
- Produces: `NodeCache`（pin 去重、dirty 标记、`release_all`）、`Node::{read,write,buffer_id,references}`、`FixedLeaf::{key_count,key,body,insert_space}`、`Interior::{key_count,key,child,find_child}`。

- [ ] **Step 1: 写 golden tests**：从 Java 常量手构造 type 0/2 节点字节，断言 header=5/13、entry=12/`8+R`、big-endian、separator 为 child 最小键；损坏 type/keyCount/offset 返回错误。
- [ ] **Step 2: 运行确认 RED**：`cargo test --lib db::btree::tests::node_codec`，预期模块/类型不存在。
- [ ] **Step 3: 实现 codec 与 NodeCache**：所有 get/create 在操作结束 `finally` 释放；同 id 只 dirty release 一次；checkpoint 前锁数为 0。
- [ ] **Step 4: 实现读取路径**：`open_table(root>=0)` 校验节点；`get_body/has_key` 从 root 下降，interior 选最后一个 `separator<=key`，fixed leaf 二分并复制 body。
- [ ] **Step 5: 运行测试**：codec、get/has、miss、损坏 root、pin 释放测试全绿；`cargo test --lib`。
- [ ] **Step 6: 提交**：`feat(native): add Java-compatible fixed node codecs and reads`。

### Task 3: fixed leaf put、分裂与 root 传播

**Files:**
- Create: `native/ghidra-native/src/db/btree/leaf_fixed.rs`（扩展）
- Create: `native/ghidra-native/src/db/btree/interior.rs`（扩展）
- Modify: `native/ghidra-native/src/db/btree/engine.rs`
- Test: `native/ghidra-native/src/db/btree/tests.rs`

**Interfaces:**
- Consumes: Task 2 `NodeCache`/`FixedLeaf`/`Interior`。
- Produces: `Engine::put_body(table,key,body) -> (root,inserted)`；fixed leaf split 与 interior split/new-root。

- [ ] **Step 1: 写失败测试**：空表插入/更新；fixed leaf 满时最右追加生成单记录右 leaf；非最右分裂 `keyCount/2`；interior 满分裂并创建两 child 新 root；断言 sibling link、separator、root 与 Java 黄金序列一致。
- [ ] **Step 2: 运行确认 RED**：`cargo test --lib db::btree::tests::fixed_put`。
- [ ] **Step 3: 实现 fixed put**：叶内二分插入/更新；index 0 递归改 ancestor separator；空间不足先尝试最右追加，否则 split。
- [ ] **Step 4: 实现 split 传播**：leaf 链接 sibling；parent 插入右 leaf 最小键；interior 满按 `keyCount/2` split；无 parent 时创建 type 0 两 child root。
- [ ] **Step 5: 运行测试**：`cargo test --lib db::btree::tests::fixed_put` 与 `cargo test --lib` 全绿。
- [ ] **Step 6: 提交**：`feat(native): implement fixed leaf insert split and root propagation`。

### Task 4: fixed delete、interior 重平衡与根坍缩

**Files:**
- Modify: `native/ghidra-native/src/db/btree/leaf_fixed.rs`
- Modify: `native/ghidra-native/src/db/btree/interior.rs`
- Modify: `native/ghidra-native/src/db/btree/engine.rs`
- Test: `native/ghidra-native/src/db/btree/tests.rs`

**Interfaces:**
- Consumes: Task 3 fixed tree。
- Produces: `Engine::delete_key(table,key) -> (root,deleted)`；空树 root=`-1`。

- [ ] **Step 1: 写失败测试**：删除首/中/尾 key；删除导致 leaf 空时摘除 sibling link 并删除 buffer；首 key 变化更新祖先 separator；interior `<=max/2` 时合并/重分配；两 child 根坍缩；删空后 root=-1。
- [ ] **Step 2: 运行确认 RED**：`cargo test --lib db::btree::tests::fixed_delete`。
- [ ] **Step 3: 实现 leaf delete**：前移 entry/body；空 leaf 从链表摘除并 `delete_buffer`；非空首 key 变化递归更新 separator。
- [ ] **Step 4: 实现 interior delete/rebalance**：复刻右兄弟优先、合并优先、否则中点重分配；根两 child 时提升 surviving child。
- [ ] **Step 5: 运行测试**：fixed delete 序列、随机 put/delete 模型对拍、`cargo test --lib` 全绿。
- [ ] **Step 6: 提交**：`feat(native): implement fixed delete and interior rebalance`。

### Task 5: B+1 production smoke 与 Java fixed-schema 交叉打开

**Files:**
- Create: `native/ghidra-native/tests/table_persistent_smoke.rs`
- Create: `Ghidra/Framework/DB/src/test/java/db/NativeTablePersistenceTest.java`
- Create: `docs/programdb/tools/BTreeCrossOpenDriver.java`
- Create: `docs/programdb/tools/native-table-real.init.gradle`
- Create: `docs/programdb/tools/run-l1-btree-gate.ps1`
- Test: 上述 Rust/Java/脚本。

**Interfaces:**
- Consumes: Task 1–4 固定记录引擎。
- Produces: 默认 release DLL 的真实持久化门禁；后续 B+2/B+3 复用的 real-mode runner。

- [ ] **Step 1: 写 Rust smoke RED**：临时 `.gbf` → open 空表 → 插入足量记录触发 split → delete → save → close → reopen → get/has/root 断言；默认 feature 运行。
- [ ] **Step 2: 写 Java 交叉打开 RED**：`BTreeCrossOpenDriver` 分 phase 运行（每 phase 独立 JVM，避免进程级开关/loader 缓存串扰）：fixed schema（LongField key + IntField/StringField 组合）先 Java 写 10k 记录并保存，再 native open 修改/追加/删除并保存，再 Java reopen 校验；反向 native 写→Java 改→native 校验。
- [ ] **Step 3: 实现 real-mode runner**：`cargo build --release --target-dir target-l1table`；runner 在 Gradle 测试期间临时移开 `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` 以避免 `Application.getOSFile` 优先级遮蔽测试 DLL，并用 `finally` 恢复；生成匹配 sha256 的 build-id resource。
- [ ] **Step 4: 运行确认 RED→GREEN**：先运行 smoke/Java 测试记录缺失功能，再实现到全绿。
- [ ] **Step 5: 回归**：`cargo test --lib`、`cargo test --test table_persistent_smoke`、默认 Java scoped（`DBRecordCodecTest`/`TableStorageRoutingTest`/`DBLongKeyTableTest`/`DBIndexedTableTest`/`DBTest`/`TableConcurrencyTest`/`TableTest`/`NativeTableStorageTest`）。
- [ ] **Step 6: 提交**：`test(native): add real fixed-tree smoke and Java cross-open gate`。

### Task 6: 完整 ChainedBuffer 多节点格式

**Files:**
- Modify: `native/ghidra-native/src/db/chained.rs`
- Test: `native/ghidra-native/src/db/chained.rs`（内嵌 tests）

**Interfaces:**
- Consumes: `Bm` buffer/create/delete API。
- Produces: `ChainedBuffer::{create,open,get,put,delete,buffer_count}`，支持多 index node、懒 data node、XOR、零填充。

- [ ] **Step 1: 写失败测试**：size 超过单节点容量；index node 数 >1；首次 put 才分配 data node；未分配 data id 读取零填充；XOR 每节点偏移复位；delete 释放全部 data/index buffer；损坏 length/next/id 返回错误。
- [ ] **Step 2: 运行确认 RED**：`cargo test --lib db::chained`，预期多节点/懒分配用例失败。
- [ ] **Step 3: 实现 index 分配/遍历**：复刻 `indexCount=ceil(size/dataSpace)`、`indexesPerBuffer=floor((B-9)/4)`、index node 链表与 `-1` data id。
- [ ] **Step 4: 实现懒数据节点与 XOR**：写入时按 index 创建/初始化 data node；读取按节点偏移应用 128 字节 mask；未分配节点零填充。
- [ ] **Step 5: 实现 delete**：删除全部 data node 与 index node（含首 node），保持 BufferMgr free-list/undo 语义。
- [ ] **Step 6: 运行测试**：`cargo test --lib db::chained` 与 `cargo test --lib` 全绿。
- [ ] **Step 7: 提交**：`feat(native): complete multi-node ChainedBuffer storage`。

### Task 7: variable leaf、间接记录与分裂

**Files:**
- Create: `native/ghidra-native/src/db/btree/leaf_var.rs`
- Modify: `native/ghidra-native/src/db/btree/engine.rs`
- Modify: `native/ghidra-native/src/db/btree/node.rs`
- Test: `native/ghidra-native/src/db/btree/tests.rs`

**Interfaces:**
- Consumes: Task 2 node codec、Task 6 ChainedBuffer。
- Produces: `VarLeaf::{key_count,key,body,insert,update,remove,split}`；`Engine` 支持 variable body。

- [ ] **Step 1: 写失败测试**：variable leaf 黄金字节（entry=13、payload 反向）；间接阈值边界；direct→indirect、indirect→direct、indirect→indirect 更新并删除旧链；sparse body 原样往返；payload 中点 split。
- [ ] **Step 2: 运行确认 RED**：`cargo test --lib db::btree::tests::variable_leaf`。
- [ ] **Step 3: 实现 codec/CRUD**：offset/length 推断、entry 前移、payload 移动、间接 flag 与链 id；所有链操作经 Task 6。
- [ ] **Step 4: 实现 split**：复刻 `getSplitIndex` 中点选择、右 leaf offset 修正、sibling/parent 传播。
- [ ] **Step 5: 运行测试**：variable leaf 单测、随机模型对拍、`cargo test --lib` 全绿。
- [ ] **Step 6: 提交**：`feat(native): add variable leaves and indirect record storage`。

### Task 8: B+2 Java variable-schema 交叉打开

**Files:**
- Modify: `Ghidra/Framework/DB/src/test/java/db/NativeTablePersistenceTest.java`
- Modify: `docs/programdb/tools/run-l1-btree-gate.ps1`
- Test: Java variable-schema cross-open。

**Interfaces:**
- Consumes: Task 5 real-mode runner、Task 6/7 variable/ChainedBuffer。
- Produces: variable/sparse/大记录双向交叉后端证据。

- [ ] **Step 1: 写失败测试**：schema 含 StringField/BinaryField 与 sparse 列；记录覆盖 null/empty、普通变长、超过间接阈值的大 body；Java 写→native 改/删/追加→Java 验，反向再跑。
- [ ] **Step 2: 运行确认 RED**：real-mode runner 执行 variable cross-open，预期 native 不支持或字节不兼容。
- [ ] **Step 3: 修复到 GREEN**：只修 engine/ChainedBuffer 兼容缺口，不放宽断言。
- [ ] **Step 4: 回归**：`cargo test --lib`、real-mode Java variable gate、默认 Java scoped。
- [ ] **Step 5: 提交**：`test(native): add variable and sparse cross-open gate`。

### Task 9: 持久化双向游标与分页

**Files:**
- Create: `native/ghidra-native/src/db/btree/cursor.rs`
- Modify: `native/ghidra-native/src/db/btree/engine.rs`
- Modify: `native/ghidra-native/src/db/ffi_table.rs`（仅接真实 engine 公共接口）
- Test: `native/ghidra-native/src/db/btree/tests.rs`

**Interfaces:**
- Consumes: Task 2–7 persistent tree。
- Produces: `Cursor::{open,next_page,close}`；页格式 `[key:i64be][bodyLen:i32be][body]`。

- [ ] **Step 1: 写失败测试**：inclusive/exclusive start、min/max、forward/reverse、方向切换、跨 leaf、单条超页精确 required、重试位置不变、close 非幂等与 table-close 联动。
- [ ] **Step 2: 运行确认 RED**：`cargo test --lib db::btree::tests::cursor`。
- [ ] **Step 3: 实现 cursor**：open 定位首条；页尽沿 sibling；方向切换从 last key 严格邻位重开；不跨调用持 pin。
- [ ] **Step 4: 实现分页错误语义**：部分页 `GN_OK+has_more`；首条放不下 `GN_E_BUFFER_TOO_SMALL` 且不移动位置；NULL page + cap 0 probe。
- [ ] **Step 5: 运行测试**：cursor 单测、`cargo test --lib`、现有 ABI memory tests 不回归。
- [ ] **Step 6: 提交**：`feat(native): implement persistent bidirectional table cursors`。

### Task 10: 统计、一致性与取消

**Files:**
- Create: `native/ghidra-native/src/db/btree/stats.rs`
- Modify: `native/ghidra-native/src/db/btree/engine.rs`
- Test: `native/ghidra-native/src/db/btree/tests.rs`

**Interfaces:**
- Consumes: persistent tree、`GnMonitor`。
- Produces: `Engine::{statistics,is_consistent}`，五字段 `Stats` 与 boolean 一致性结果。

- [ ] **Step 1: 写失败测试**：空树/单 leaf/多 leaf/间接记录统计；leaf key 严格递增、separator=child min、sibling 双向链接；损坏 type/offset/环链返回 false；monitor 取消返回 `GN_E_CANCELLED`。
- [ ] **Step 2: 运行确认 RED**：`cargo test --lib db::btree::tests::statistics`。
- [ ] **Step 3: 实现统计遍历**：`bufferCount` 含 tree node 与链底层 buffer；`size=bufferCount*bufferSize`；interior/record 分类。
- [ ] **Step 4: 实现一致性遍历**：复刻 Java 检查并增加安全结构校验；所有 pin 在取消/异常路径释放。
- [ ] **Step 5: 运行测试**：统计/一致性/取消测试与 `cargo test --lib` 全绿。
- [ ] **Step 6: 提交**：`feat(native): add tree statistics and consistency checks`。

### Task 11: 真实事务、恢复、save/saveAs/reload 集成

**Files:**
- Modify: `Ghidra/Framework/DB/src/test/java/db/NativeTablePersistenceTest.java`
- Create: `docs/programdb/tools/run-l1-btree-recovery.ps1`
- Test: Java transaction/recovery matrix。

**Interfaces:**
- Consumes: Task 5 real-mode runner、Task 9/10 tree。
- Produces: 真实 undo/redo/save/reload 证据与可复用恢复 runner。

- [ ] **Step 1: 写失败测试**：put/split/delete/merge/间接记录后 undo/redo，验证 root/count/max/body/索引；saveAs(associate=true/false)、reload、旧 cursor 失效；复用 B2 crash matrix  ten cases。
- [ ] **Step 2: 运行确认 RED**：real-mode recovery runner，预期事务/生命周期缺口。
- [ ] **Step 3: 修复到 GREEN**：确保操作零 pin、root 与 TableRecord 同事务、旧 storage/cursor 关闭；不改 BufferMgr 日志格式。
- [ ] **Step 4: 回归**：`cargo test --lib`、recovery matrix、默认 Java scoped、native gate。
- [ ] **Step 5: 提交**：`test(native): verify persistent tree transactions and recovery`。

### Task 12: 双向交叉后端与物理节点硬门禁

**Files:**
- Create: `Ghidra/Framework/DB/src/test/java/db/BTreePhysicalDump.java`
- Create: `docs/programdb/tools/run-l1-btree-cross-open.ps1`
- Modify: `Ghidra/Framework/DB/src/test/java/db/NativeTablePersistenceTest.java`

**Interfaces:**
- Consumes: Task 5/8 cross-open runner、Task 11 生命周期。
- Produces: 两方向 cross-open 文本/JSON 证据与物理节点 canonical dump。

- [ ] **Step 1: 写失败测试/工具**：Java 写→native 改/保存→Java 开；native 写→Java 改/保存→native 开；dump type/keyCount/entries/separator/sibling/chain id/root/count/max/index，禁止只看 body。
- [ ] **Step 2: 运行确认 RED**：cross-open runner，预期物理差异或语义缺口。
- [ ] **Step 3: 修复到 GREEN**：保证 Java 能继续修改 native 写的树，且 native 能继续修改 Java 写的树；树形状可不同但所有不变量与 metadata 必须正确。
- [ ] **Step 4: 回归**：`cargo test --lib`、real-mode Java gate、默认 Java scoped。
- [ ] **Step 5: 提交**：`test(native): enforce bidirectional cross-backend physical gate`。

### Task 13: ProgramDB 对拍与崩溃恢复矩阵

**Files:**
- Create: `docs/programdb/tools/run-l1-btree-programdb.ps1`
- Create: `docs/programdb/evidence/l1-btree/`（文本/JSON）
- Modify: `docs/programdb/tools/run-l1-btree-recovery.ps1`

**Interfaces:**
- Consumes: Task 11 recovery runner、Task 12 cross-open、现有 `compare-db.ps1`/exporter/B2 driver。
- Produces: ProgramDB native candidate、8/8 section compare、崩溃矩阵证据。

- [ ] **Step 1: 写失败门禁**：固定语料 WinHelloCPP；native table 三开导入/打开，导出与 Java golden 对拍；任何截断、known difference、fallback WARN 均失败。
- [ ] **Step 2: 运行确认 RED**：ProgramDB runner，预期真实引擎缺口。
- [ ] **Step 3: 修复到 GREEN**：只修 engine/接线；不得修改 comparator 白名单或跳过 section。
- [ ] **Step 4: 运行恢复矩阵**：B2 十项 crash/recovery 场景在 persistent tree 上全绿。
- [ ] **Step 5: 提交**：`test(native): add ProgramDB compare and crash recovery evidence`。

### Task 14: G6 双周期基准与最终验收

**Files:**
- Create: `docs/programdb/tools/run-l1-btree-g6.ps1`
- Create: `docs/programdb/L1-BTREE-ACCEPTANCE.md`
- Modify: `docs/programdb/design/l1-bplus-tree-design.md`（状态/验收记录）
- Modify: `docs/programdb/design/l1-design.md`（状态）

**Interfaces:**
- Consumes: Task 1–13 全部实现与证据。
- Produces: G6 双周期多轮证据、最终验收记录、生产开关仍 false 的结论。

- [ ] **Step 1: 写失败基准脚本**：同一 workload/config、无 JFR、OFF/ON 交替多轮；分别记录 import/open 墙钟、handleCalls、fallback WARN、exporter 截断拒绝；阈值 ≤+2.1 s 且 ≤5%。
- [ ] **Step 2: 运行确认 RED**：G6 runner，预期未达标或证据不完整。
- [ ] **Step 3: 优化到 GREEN**：只允许减少复制/分配、改进 node cache/页编码；不得降低兼容性或关闭检查。
- [ ] **Step 4: 全量复跑**：Rust 全量、默认 Java scoped、real-mode Java、cross-open、ProgramDB、recovery、G6；记录每条命令与结果。
- [ ] **Step 5: 写验收文档**：明确已交付/已验证/未验证；真实 B+ 树、交叉后端、undo/redo、ProgramDB、G6 逐项结论；三个生产开关仍默认 false。
- [ ] **Step 6: 提交**：`docs(programdb): record L1 B+ tree acceptance and G6 evidence`。

---

## 执行与评审口径

- 每任务按 RED→GREEN→回归→提交执行；产品代码只由 implementer subagent 修改。
- 每任务生成 brief/report/review package；Critical/Important 进入 fix loop，Minor 入 ledger。
- B+1/B+2/B+3/B+4 阶段结束各做一次 scoped acceptance；阶段未过不得用后阶段结果补票。
- 最终全分支评审后只做一轮 fix wave；残留 load-bearing 问题必须上升给用户，不得静默跳过。
- 任何阶段都不得把 `test-table-engine` 的内存结果当作持久化或 G6 证据。
