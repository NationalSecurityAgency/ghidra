# G1 record-key allocator — 单元完成记录

日期：2026-12-14　裁决：A06 / A07（`docs/programdb/design/t1-foundation-spec.md:23-24`）　状态：已落地（FFI 层功能/语义已钉住；壳侧白名单收窄、G3 复用顺序、G6 事件不在本单元）

## 搬运了什么

- 「每表高水位」（Java `maximumKey`，`Ghidra/Framework/DB/src/main/java/db/Table.java:46`）从 Java 搬进 Rust 引擎：
  `Engine.max_key: i64`（`native/ghidra-native/src/db/btree/engine.rs:74`）与 `Engine.master: Option<(i32, i64)>`（`:78`，
  master 根 + 本表在 master 表中的记录号，`gn_table_bind_master` 写入）。
- `Table.getKey()` 的语义（`db/Table.java:862-869`：`maximumKey == Long.MIN_VALUE ? 0 : maximumKey + 1`）搬成
  `btree::engine::next_key_after`（`:2810`）/ `key_state`（`:2820`）/ `alloc_key`（`:2830`）/ `bind_master`（`:2838`），并导出 `gn_table_alloc_key`
  （`native/ghidra-native/src/db/ffi_table.rs:1822`）——**peek 语义，不预留**。
- 读取：`gn_table_key_state`（`ffi_table.rs:1792`）返回 `gn_key_state { max_key, next_key }`
  （`ffi_table.rs:1781`，头文件 `include/ghidra_native_db.h:1768-1771`）。
- 初始化：`gn_table_bind_master(table, master_root, table_num)`（`ffi_table.rs:1857`）把 master 表位置交给引擎，
  引擎用 `native_reader::MASTER_FIELDS`（`native/ghidra-native/src/db/native_reader.rs:40-41`，`pub(crate)`）解码
  master 行体并取第 7 列（`btree/engine.rs` 的 `read_master_body` / `decode_max_key`）。
- 抬升点：两条长期写入口在写入成功后调用 `note_key_used`（`btree/engine.rs:2861`）——
  `put_body_observed`（`engine.rs:926-938`，抬升在 `:935`；`put_body` 在 `:918` 委托它）与
  `session_put_body_observed`（L1′ 原型会话路径，`engine.rs:2987-3000`，抬升在 `:2997`）。
  抬升不放进 `put_body_observed_in`，因为 G1 自己的 master 行体重写也直接调它（经 `master_engine`），
  放进去会自递归。
- 持久化：`persist_max_key`（`btree/engine.rs:2905`）把当前 maxKey 以**同键同长度**重写到 master 记录第 7 列
  （`max_key_offset` / `patch_max_key`，`:2937` 起），走既有 long-key 写路径 `put_body_observed_in`（经
  `master_engine` 构造的临时 master 表视图，`Arc::clone` 共享 `bm` 与页镜像 `images`），master 表名用
  `native_reader::MASTER_TABLE_NAME`；重写后根变了直接报 `internal`（同键替换不应移动 root）；行体不是 9 列 v1 表记录
  （`max_key_offset` 返回 `None`）时 `bind_master` 报 `GN_E_ILLEGAL_ARG`、落盘时同样报 `internal`——不改 `.gbf` 布局、
  不改行体长度。
- 内存测试引擎（`native/ghidra-native/src/db/table.rs`，`cfg(test)` 时遮蔽生产引擎）：`TableData.max_key: i64`
  （`:334`，字面量 `:499` 初始化为 `i64::MIN`），`put_body_observed`（`:587` 起）成功插入后抬升（`:608`
  `data.max_key = key;`），`session_put_body_observed`（`:1054`）共用同一条内存路径，并补齐
  `key_state`/`alloc_key`/`bind_master` 三个同签名函数（`:616`/`:624`/`:630`），`bind_master` 显式报 illegal。

## 钉住的不变量（契约 §1.4 第 1 条「记录号分配由引擎自足」）

1. **高水位持久位置唯一**：值只存在于 master 表记录第 7 列（`db/TableRecord.java:35` `MAX_KEY_COLUMN = 7`，
   字段类型 `Long` 见 `:47`，初始值 `Long.MIN_VALUE` 见 `:77`，行体编码顺序见 `:236-246` / `:28-49`）。
   内存里的 `Engine.max_key` 是缓存，重开必须从行体重读（`gn_table_bind_master`）。未 bind 的表
   `gn_table_key_state` 报 `(INT64_MIN, 0)`，成功的 put 仍会抬升内存计数但**不落盘**
   （`note_key_used` 的 `master: None` 分支，`btree/engine.rs:2866-2869`），所以「打开表后立刻 bind」是壳侧编排
   责任（G2 面）；本单元只钉「未 bind 时不静默伪造持久状态」这条底线。
2. **不用负号做哨兵**：`max_key == i64::MIN` 表示「从未分配」，对外 `next_key == 0`
   （`db/Table.java:862-869`）；`max_key == i64::MAX` 时 `next_key` 饱和在 `i64::MAX`（`wrapping_add`）。
3. **peek 不改状态**：`gn_table_alloc_key` 连续调用返回同一值（Java `getKey()` 是纯查询，`db/Table.java:862-869`；
   真正抬升高水位的只有 `putNativeRecord` 的长键写路径，`:1372-1375`、`:1415-1417`）。
4. **put 只抬不降**：任何成功的 put 只要 `key > max_key` 就抬升（`db/Table.java:1372-1375`、`:1415-1417`
   的更新路径抬升语义；表本身允许「插入已存在键的更新」时不改成新键，故抬升按「成功写入的键」而非「新插入」）；
   小于等于当前值的键不动，也不落盘。
5. **删除从不回退**：`delete_key_in`（`btree/engine.rs:2424` 起，`delete_key` 在 `:2420` 委托它）完全不碰 `max_key`
   （`db/Table.java:1484-1531`、`:1545-1566` 的 `deleteRecord`/`deleteRecordInternal` 均不修改 `maximumKey`）。
6. **整表清空才重置**（Java `deleteAll` → `resetTable` 设 `Long.MIN_VALUE`，`db/Table.java:778`、`:1588`）：
   Rust ABI 里没有等价的 `gn_table_clear`/`gn_table_delete_all` 导出（核实方式：`ffi_table.rs` 全部导出清单），
   因此 G1 不提供重置入口，`reset` 语义留到 G3/G4 的复用顺序里定；重置后不回退的行为不影响本单元契约
   （「只抬不降」是本单元最严格的形态）。
7. **master 行是同键同长度重写**：`patch_max_key` 只改第 7 列 8 字节且拒绝长度变化，
   保证 `.gbf` 页字节布局不变（DA173：不改 `.gbf` 布局）。
8. **字段键表不接管数字键分配**：`gn_table_key_state`/`gn_table_alloc_key` 对 `keystore == FieldKeyStore`
   经 `ensure_long_keys` 返回 `illegal`。Java 的 `getKey()` 注释本身就写明只对长键表有效
   （`db/Table.java:857-861` "only valid for those tables which employ a long key"）；字段键的键字节由壳侧
   按 `field_keys.rs` 语义拼装，G1 不去发明第二套分配器（见 `btree/engine.rs` G1 段注释与
   `ffi_table.rs:1822` 的文档注释）。
9. **失败不降级、也不静默**：put 成功后 `note_key_used` 若落盘失败，内存里的 `max_key` 已经抬高
   （`note_key_used` 先 `engine.max_key = key` 再 `persist_max_key`），函数返回错误码而不回退——
   宁可让调用方看到失败（数据已经进树），也不让状态落后于树。
10. **内存引擎也要能编**：`cfg(test)` 下 `btree::engine` 的持久实现不可达，故 `db::table` 提供同签名桩，
    `db::table` 单元测试与 FFI 测试都用同一套 `table::key_state` 分派（`ffi_table.rs` 只调 `table::*`）。

## 取证

- 新增 FFI 测试：`native/ghidra-native/tests/raw_key_ffi.rs:1006` `key_state_tracks_max_key_and_survives_save_reopen`
  （1 个测试覆盖：未绑定 → `(INT64_MIN, 0)`；绑定种子 42 → `(42, 43)`；`gn_table_alloc_key` 两次都是 43 且状态不变；
  写 7 不抬升；写 50 → `(50, 51)` 且 master 行体长度不变、第 7 列为 50；删 50 两次仍 `(50, 51)`；
  `gn_bmgr_save` + 关闭 + 重开新 manager 后 `bind_master` 再读仍是 `(50, 51)`、`alloc` 为 51）。
  该测试用独立的 `max_key_of` 解码器逐字节复核 master 行第 7 列，并与 `gn_table_get_shape`/迭代器读到的键共存。
- 红 → 绿：
  - RED（实现前跑测试，代码未就位）：`error[E0432]: unresolved imports
    ghidra_native::db::ffi_table::{gn_table_alloc_key, gn_table_bind_master, gn_table_key_state, GnKeyState}`，
    `error: could not compile ghidra_native (test "raw_key_ffi") due to 1 previous error`，退出码 1。
  - RED（行为级复现，落盘 `logs/red-key-allocation.txt`）：临时让 `note_key_used()` 不抬高高水位
    （`if true { return Ok(()) }`），`cargo test --offline --test raw_key_ffi` →
    `key_state_tracks_max_key_and_survives_save_reopen ... FAILED`（`tests\raw_key_ffi.rs:1186`），
    其余 9 例仍 ok；还原该探针后 10 passed。红灯为此前已观察到的同一失败，探针只是把它可复现地落盘。
  - GREEN：`cargo test --offline --test raw_key_ffi` → `running 10 tests`（含新测试 + 9 个既有 raw-key 测试），
    `test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s`，退出码 0。
  - 回归：`cargo test --offline --lib` → `test result: ok. 606 passed; 0 failed; …`，退出码 0；
    `cargo test --offline`（全目标）另含 `abi_declarations` 1、`code_row_codec` 38、`dbdump_verify` 2、
    `mem_rows_no_jvm` 1、`oracle_verify` 11、`table_persistent_engine` 9、`table_persistent_smoke` 1，全部 ok。
- APPEND-ONLY 检查：`include/ghidra_native_db.h` 只在 `#ifdef __cplusplus` 之前插入 `gn_key_state`
  （`:1768-1771`）与三条 `GN_API` 原型（`:1773-1775`）；`git diff --numstat include/ghidra_native_db.h` 为 `41 0`
  （纯新增）；所有既有 struct 布局与导出签名未动；`cargo clippy --offline --all-targets` 逐条核对 `-->` 落点：**没有一条诊断指向 G1 新增行**
  （`ffi_table.rs:1887`/`:1895` 是既有 `gn_table_is_consistent` 因插入而位移的旧发现；`engine.rs` 只剩
  6 个持久化辅助函数本来会报的 dead_code，已用 `cfg_attr(any(test, feature = "test-table-engine"), allow(dead_code))`
  与相邻 `session_*` 写法对齐）。crate 合计 `(lib) 115 warnings`、`(lib test) 330 warnings (103 duplicates)`；
  clippy 仍以 101 退出，原因是既有的 deny 级错误 `not_unsafe_ptr_arg_deref` 共 128 条（全部在未触碰模块，
  数量与改动前一致）。
- 代码落点：`btree/engine.rs:2778` 起为 G1 区段（`next_key_after`/`key_state`/`alloc_key`/`bind_master`/`note_key_used`/
  `master_engine`/`read_master_body`/`persist_max_key`/`max_key_offset`/`decode_max_key`/`patch_max_key`）；
  `ffi_table.rs:1781-1880` 为三个导出；`table.rs:616/624/630` 为内存引擎桩；
  `btree/tests.rs` 四处 `Engine { … }` 字面量补了 `max_key: i64::MIN, master: None,`（结构体新增字段，仅测试内构造点）。

## 未覆盖

- **壳侧 master 表白名单收窄不在本单元**：Java `NativeTableStorage.java:502-530`/`:557-576` 的
  「master 表不进 native 路径」谓词仍按原样运行；Rust 侧只提供 `gn_table_bind_master` 这个「事实交接」入口，
  `master_root`/`table_num` 由壳侧只读读出。收窄白名单属于壳侧改动（G2/G4 面），本单元不动。
- **G3 ERR 复用顺序**：撤销/重做会直接改页字节、不经过引擎写路径，内存里的 `Engine.max_key` 不会自动回退或重读。
  Java 的做法是在 `tableRecordChanged`（`db/Table.java:292-308`）里重新 `maximumKey = tableRecord.getMaxKey()`
  （`:306`），并且无论 root 是否变化都 `nativeStorage.invalidateViews()`（`:294-303`，注释明确写
  "An undo/redo can restore page bytes without a write through the native engine"）。Rust 侧目前只在
  `gn_table_bind_master` 和下一次 put 抬升时同步，**没有** `invalidateViews` 等价物；要由 G3 补
  「undo 后重新 bind/重读」或事件驱动的 reload。
- **put 与 maxKey 不在同一事务**：`put_body_observed_in` 每次自己从线程池取 `OpJournal`，所以「记录写入」与「master 第 7 列
  重写」是两次独立 journal/提交（共享的是 `bm` 与页镜像，不是事务）；Java 的 `maximumKey` 更新与记录写同在一个
  DBHandle 锁区间内。若 G3 要求 put 整体回滚（含计数器），需把 `note_key_used` 挪进 put 的 cache 闭包，
  本单元按「先保记录、再补状态」的顺序实现并如实记录。
- **G6 事件粒度**：Java 抬升后经 `tableRecordChanged`（`db/Table.java:292-308`）让 native 视图失效、`++modCount`，
  监听者（undo/记录缓冲）也由此看到变化；Rust 引擎不发射任何事件，`gn_table_bind_master` 也不通知壳侧——
  事件留给 G6。
- **整表清空重置**：Rust ABI 无 deleteAll 等价导出（见不变量 6），所以「重置到 `INT64_MIN` 并落盘」的路径
  只有内存引擎里理论上可达（`TableData.max_key` 可被清），没有导出面能触发；等 G3/G4 明确「清空 + 复用」顺序再补。
- **字段键表的高水位**：明确不接管（不变量 8）；若将来壳侧要求字段键也持久分配，需要在字段键命名空间里
  另立列/另立记录，那是新片。
- **多表共享 master 的并发写**：`persist_max_key` 是「读-改-写同一条 master 记录」，没有跨表锁；
  Java 侧靠 Table 锁（`db/Table.java:1330` `synchronized` 区段）。Rust 侧沿用 `Engine` 的 per-handle 独占，
  多 handle 同时写同一条 master 记录会以后写者为准；本单元不做跨 handle 串行化（卖给 G2 事务编排）。
- **性能护栏**：每次抬升都重写一次 master 记录（约 60-80 字节页内写）；没有合并/批量写优化，
  也没有和 Java 做吞吐对拍（设计 §6 的对拍方案尚未执行，只做了字段级字节比较）。
- **owner 未裁决点**：设计 §3.2 候选 A–D、§8 五个不确定点里，实现选了「A + 引擎侧持久化」：
  peek 而非预留、不提供 deleteAll 重置、内存引擎桩、master 表名/列号硬编码到 `native_reader` 的同一份常量。
  若 owner 改判预留语义，§5-1 与 `gn_table_alloc_key` 的文档注释需要重写。
