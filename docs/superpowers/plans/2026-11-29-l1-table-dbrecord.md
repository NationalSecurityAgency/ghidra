# L1 Table 门面与 DBRecord 编解码 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 按已批准的 `l1-table-dbrecord-design.md`（DA58/DA59）落地 Table 门面、DBRecord 编解码与 `gn_table_*` native 行字节 ABI；B+ 树持久化引擎留后续设计，本计划只交付可独立验收的门面/编解码/ABI 契约。

**Architecture:** Java 新增 `DBRecordCodec` 与窄接口 `TableStorage`；`Table` 保留现有 Java B+ 树路径，只在选中 native 时路由 CRUD/迭代/统计/一致性检查。Rust 新增 `table.rs` 与 `ffi_table.rs`，生产构建只导出 ABI 占位，测试构建通过 `test-table-engine` feature 启用进程内引擎，用于 ABI/FFM 合约验收。

**Tech Stack:** Rust、C ABI、Java 25 FFM、Gradle/JUnit、PowerShell。

**Spec:** `docs/programdb/design/l1-table-dbrecord-design.md`（DA58/DA59）；依据 DA45、DA46、DA57、`l1-design.md` §2/§3。

## Global Constraints

- 实施 worktree：`D:\prog\github\ghidra-l1table`，分支 `l1/table`，起点 `8f0a09e4a9`；主仓库产品代码零改动。
- 协调者只写文档、派发、核验、决策；产品代码由 subagent 落地。
- native table 必须三个开关全开：`ghidra.db.nativeBufferMgr.enabled`、`ghidra.db.nativeManaged.enabled`、`ghidra.db.nativeTable.enabled`；默认 false。
- 本计划不实现 B+ 树持久化；测试引擎只用于 ABI/FFM 合约，不得进入生产开关路径，不得声称 L1 完成。
- 不改 `.gbf` 格式；record body 严格复用 `DBRecord.write/read`；transport envelope 不落盘。
- 第一阶段只开放 long-key 主表；Master、index backing table、Field key、128 sparse columns、未知 field type 回退 Java。
- native 选中后失败直接抛出，不按方法/按记录回退。
- `DBRecord`、`Table` 公开签名/异常/可继承性保持兼容；只允许新增包内接口与 package-private 测试钩子。
- 不新增第三方依赖；不提交构建产物。
- `$GRADLE` = `C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat`；Rust 命令在 `native/ghidra-native` 执行。
- 测试 DLL：`cargo build --release --features test-table-engine --target-dir target-l1table`，产物 `native/ghidra-native/target-l1table/release/ghidra_native.dll`。
- 实施 subagent 串行派发；每个任务独立 reviewer 检查 spec compliance 与 code quality。

## Baseline

- master `8f0a09e4a9`；Rust `cargo test --lib` 212 passed / 0 failed。
- DB 默认（native off）基线测试可运行；本计划不重跑 ProgramDB/G6。
- 参考实现：`NativeVersionBackend`（FFM/build-id/错误映射）、`L1RecordCodec`（原型，仅作对照，不直接复用）。

## Review Focus

- record body 边界：null vs empty、变长长度、sparse 全空/部分 present、128 sparse 回退；Task 1 覆盖。
- buffer-too-small：返回精确 required bytes、不写部分输出、重试位置不变；Task 2/3 覆盖。
- 双向迭代：inclusive/exclusive、forward/reverse 切换、单条超页、delete 委托；Task 2/3/4 覆盖。
- 整表回退 vs native 选中失败：选型阶段回退 Java，选中后失败必须抛出；Task 3/4 覆盖。
- 生命周期：undo/redo/reload、addIndex、source switch 后 storage/cursor 不悬挂；Task 4 覆盖。

---

### Task 1: DBRecordCodec 与字节级测试

**Files:**
- Create: `Ghidra/Framework/DB/src/main/java/db/DBRecordCodec.java`
- Test: `Ghidra/Framework/DB/src/test/java/db/DBRecordCodecTest.java`

**Interfaces:**
- Consumes: `DBRecord.write/read`（`DBRecord.java:458-477`）、`Schema.createRecord`、`Schema.getFixedLength`、`Schema.isSparseColumn`、`Schema.useLongKeyNodes`。
- Produces:
  - `static byte[] encode(Schema schema, DBRecord record) throws IOException`
  - `static DBRecord decode(Schema schema, long key, byte[] body) throws IOException`
  - `static boolean isSupported(Schema schema)`
  - 私有嵌套 `ByteArrayBuffer implements Buffer`，记录读/写消费位置。

- [ ] **Step 1: 写失败测试**

在 `DBRecordCodecTest` 中建立 fixture schema：

```java
private static final Schema ALL_FIELDS = new Schema(0, LongField.INSTANCE, "Key",
    new Field[] { ByteField.INSTANCE, ShortField.INSTANCE, IntField.INSTANCE,
        LongField.INSTANCE, StringField.INSTANCE, BinaryField.INSTANCE,
        BooleanField.INSTANCE, FixedField10.INSTANCE },
    new String[] { "b", "s", "i", "l", "str", "bin", "bool", "fixed" }, null);
```

必须存在的测试与断言：

```java
@Test public void testAllFieldTypesRoundtrip() // 每个字段非默认值，decode 后逐字段 equals
@Test public void testNullVsEmptyStringAndBinary() // null 与 empty 往返后仍可区分
@Test public void testSparseRoundtrip() // sparse 列 1/3：全 null、部分 present、present->null
@Test public void testBinaryCodedFieldOpaque() // type-5 内 BinaryCodedField payload 原样往返
@Test public void testBodyMatchesRecordWrite() // codec.encode == 用 TestBuffer 调 record.write
@Test public void testDirtyCleared() // encode/decode 后 record.isDirty()==false
@Test public void testSparse128Unsupported() // 128 个 sparse 列 -> isSupported==false
@Test public void testFieldKeyUnsupported() // IntField key -> isSupported==false
@Test public void testUnknownFieldTypeUnsupported() // type 8/15 -> isSupported==false
@Test(expected = IOException.class) public void testTruncatedBodyRejected()
```

`testBodyMatchesRecordWrite` 用测试文件内的 `TestBuffer implements Buffer`，不要用生产 `DataBuffer` 的 protected 构造器。

- [ ] **Step 2: 运行测试确认失败**

Run: `$GRADLE --configure-on-demand :DB:test --tests db.DBRecordCodecTest --rerun-tasks -x :DB:processResources`

Expected: 编译失败，`DBRecordCodec` 不存在。

- [ ] **Step 3: 实现 `DBRecordCodec`**

- `encode`：`byte[] out = new byte[record.length()]`；`ByteArrayBuffer`；`record.write(buf, 0)`；消费位置必须等于 `out.length`，否则抛 `IOException("DBRecord length mismatch")`。
- `decode`：`DBRecord r = schema.createRecord(key)`；`r.read(buf, 0)`；消费位置必须等于 `body.length`。
- `isSupported`：`schema.useLongKeyNodes()`；`getEncodedFieldTypes()` 中扩展前的每个 type 必须在 0..7；sparse column 数必须 `< 128`。
- `ByteArrayBuffer` 只实现 `Buffer` 的读/写原语，大端与 `DataBuffer` 一致。

- [ ] **Step 4: 运行 focused 测试**

Run: `$GRADLE --configure-on-demand :DB:test --tests db.DBRecordCodecTest --rerun-tasks -x :DB:processResources`

Expected: 10/10 PASS，0 failures。

- [ ] **Step 5: 运行 DB 默认回归并提交**

Run: `$GRADLE --configure-on-demand :DB:test --tests db.DBLongKeyTableTest --tests db.DBIndexedTableTest --rerun-tasks -x :DB:processResources`

Expected: 现有用例 0 failure。

```bash
git add Ghidra/Framework/DB/src/main/java/db/DBRecordCodec.java \
        Ghidra/Framework/DB/src/test/java/db/DBRecordCodecTest.java
git commit -m "feat(db): add DBRecord flat codec"
```

---

### Task 2: Rust `gn_table_*` ABI 与 test-only 引擎

**Files:**
- Create: `native/ghidra-native/src/db/table.rs`
- Create: `native/ghidra-native/src/db/ffi_table.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`
- Modify: `native/ghidra-native/include/ghidra_native_db.h`
- Modify: `native/ghidra-native/Cargo.toml`
- Test: `native/ghidra-native/src/db/ffi_table.rs`（`#[cfg(test)] mod tests`）

**Interfaces:**
- Consumes: 现有 `GN_E_*`、`gn_handle`、`catch_unwind`、thread_local last error。
- Produces:
  - `GN_E_BUFFER_TOO_SMALL = -9`
  - `struct gn_table_statistics`（`buffer_count/size/interior_node_count/record_node_count/chained_buffer_count`）
  - `gn_table_open/close/dispose/get/put/has/delete/iter_open/iter_next_page/iter_close/get_statistics/is_consistent`
  - `#[cfg(any(test, feature = "test-table-engine"))]` 进程内 `BTreeMap<i64, Vec<u8>>` 引擎；生产构建的导出返回 `GN_E_ILLEGAL_STATE`，文案 `"native table engine not linked"`。

- [ ] **Step 1: 写失败测试**

在 `ffi_table.rs` 写直接调用 C ABI 的测试：

```rust
#[test] fn open_get_put_has_delete_roundtrip()
#[test] fn put_delete_return_root_and_flags()
#[test] fn buffer_too_small_reports_required_bytes()
#[test] fn iterator_forward_reverse_and_bounds()
#[test] fn iterator_page_too_small_retries_without_position_change()
#[test] fn statistics_and_consistency()
#[test] fn close_dispose_and_bad_handle()
```

断言至少包括：

- `open` 后 `get` 未找到：`GN_OK`、`found=0`、`len=0`。
- `put` 新 key：`inserted=1`，`root_buffer_id` 可回传（测试引擎可用固定值 7）；重复 put：`inserted=0`。
- `get` cap 不足：`GN_E_BUFFER_TOO_SMALL`，`out_len` 为 body 精确长度，输出 buffer 不被部分写。
- 迭代：min/max inclusive、start_inclusive=0/1、forward/reverse、页满、单条超页。
- `close` 后 table 调用 `GN_E_CLOSED`；`dispose` 后 `GN_E_BAD_HANDLE`。
- `statistics` 五个字段可读；`is_consistent` 返回 1。

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test --lib db::ffi_table`

Expected: 编译失败，模块/导出不存在。

- [ ] **Step 3: 实现 ABI 与 test engine**

- `table.rs`：句柄表 `Mutex<HashMap<u64, Arc<Mutex<TableData>>>>`；cursor 表；`TableData{rows:BTreeMap<i64, Vec<u8>>}`；`iter` 保存 min/max/start/direction/last_key。
- `ffi_table.rs`：所有导出 `catch_unwind`；NULL 必需 out 指针返回 `GN_E_ILLEGAL_ARG`；校验 key_type==3、field_types 解析 0..7 + sparse extension。
- 页 entry：`[key:i64be][bodyLen:i32be][body]`；单条超页返回 `GN_E_BUFFER_TOO_SMALL`，`out_bytes=required`，`out_count=0`。
- 生产构建（feature off）的 `gn_table_open` 返回 `GN_E_ILLEGAL_STATE`，不得创建进程内表。
- `Cargo.toml` 增加 `[features] test-table-engine = []`；不增加依赖。
- 头文件按设计 §7.2 增加声明与 `GN_E_BUFFER_TOO_SMALL`。

- [ ] **Step 4: 运行 focused 与全量 Rust**

Run: `cargo test --lib db::ffi_table`

Expected: 7/7 PASS。

Run: `cargo test --lib`

Expected: 212 基线 + 新增全部 PASS，0 failed。

- [ ] **Step 5: 提交**

```bash
git add native/ghidra-native/src/db/table.rs \
        native/ghidra-native/src/db/ffi_table.rs \
        native/ghidra-native/src/db/mod.rs \
        native/ghidra-native/include/ghidra_native_db.h \
        native/ghidra-native/Cargo.toml
git commit -m "feat(native): add gn_table ABI and test table engine"
```

---

### Task 3: Java `TableStorage` 与 `NativeTableStorage` FFM

**Files:**
- Create: `Ghidra/Framework/DB/src/main/java/db/TableStorage.java`
- Create: `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java`
- Create: `docs/programdb/tools/native-table.init.gradle`
- Test: `Ghidra/Framework/DB/src/test/java/db/NativeTableStorageTest.java`

**Interfaces:**
- Consumes: Task 1 `DBRecordCodec`；Task 2 `gn_table_*`。
- Produces:
  - `interface TableStorage extends AutoCloseable`，方法按设计 §5.1；嵌套 `PutResult{int rootBufferId; boolean inserted;}`、`DeleteResult{int rootBufferId; boolean deleted;}`。
  - `final class NativeTableStorage implements TableStorage`：
    - `static NativeTableStorage tryOpen(Table table, BufferMgr bmgr, int rootBufferId, Schema schema) throws IOException`
    - `static boolean isRequested()`
    - `static NativeTableStorage openWithHandleForTest(long bmgrHandle, int rootBufferId, Schema schema)`
    - `String impl()`、`long nativeCalls()`、`get/has/put/delete/iterator/getStatistics/isConsistent/close`
  - `BufferMgr.public long getNativeHandle()`：返回 native handle，Java 模式返回 0。

- [ ] **Step 1: 写失败测试**

`NativeTableStorageTest` 通过 `openWithHandleForTest(1L, -1, schema)` 调用测试 DLL：

```java
@Test public void testCrudRoundtripThroughFfm()
@Test public void testStringAndBinaryFieldsRoundtrip()
@Test public void testIteratorForwardReverse()
@Test public void testBufferTooSmallRetries()
@Test public void testCloseDisposesHandle()
@Test public void testTryOpenRequiresThreeSwitches()
```

断言：put/get/has/delete 返回值；大 String 触发 buffer-too-small 后仍完整返回；forward/reverse 顺序；三个开关任一关闭 `tryOpen` 返回 null；`close` 后调用抛 `ClosedException`/`IllegalStateException`（按设计 §7.5）。

- [ ] **Step 2: 运行测试确认失败**

先构建测试 DLL：

Run: `cargo build --release --features test-table-engine --target-dir target-l1table`

Run: `$GRADLE --configure-on-demand -I docs/programdb/tools/native-table.init.gradle :DB:test --tests db.NativeTableStorageTest --rerun-tasks -x :DB:processResources`

Expected: 编译失败，`NativeTableStorage` 不存在。

- [ ] **Step 3: 实现接口、FFM 后端与开关**

- `NativeTableStorage.tryLoad()`：三属性全 true；DLL/build-id 校验；绑定全部 `gn_table_*` 与 `gn_last_error`。
- `tryOpen`：`bmgr.getNativeHandle()==0` 返回 null；表不满足白名单返回 null；native open 失败抛 IOException。
- FFM 描述符严格按设计 §7.2；输入/输出使用调用方 `byte[]` 的 `MemorySegment.ofArray`；不使用每调用 Arena。
- 错误映射按设计 §7.5；`GN_E_BUFFER_TOO_SMALL` 内部扩容重试。
- `BufferMgr.getNativeHandle()` 返回 `nativeHandle` 或 0；javadoc 注明调用方不得关闭。
- `native-table.init.gradle` 设置三个开关和 `ghidra.db.nativeBufferMgr.dll` 指向 `target-l1table/release/ghidra_native.dll`。

- [ ] **Step 4: 运行 focused 测试**

Run: `$GRADLE --configure-on-demand -I docs/programdb/tools/native-table.init.gradle :DB:test --tests db.NativeTableStorageTest --rerun-tasks -x :DB:processResources`

Expected: 6/6 PASS，0 skip。

- [ ] **Step 5: 提交**

```bash
git add Ghidra/Framework/DB/src/main/java/db/TableStorage.java \
        Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java \
        Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java \
        Ghidra/Framework/DB/src/test/java/db/NativeTableStorageTest.java \
        docs/programdb/tools/native-table.init.gradle
git commit -m "feat(db): add native table storage facade"
```

---

### Task 4: Table 路由、生命周期与 fake storage 测试

**Files:**
- Modify: `Ghidra/Framework/DB/src/main/java/db/Table.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/DBHandle.java`
- Test: `Ghidra/Framework/DB/src/test/java/db/TableStorageRoutingTest.java`

**Interfaces:**
- Consumes: Task 3 `TableStorage`、`NativeTableStorage`。
- Produces:
  - `Table` 字段 `private TableStorage nativeStorage`；
  - package-private `void setStorageForTest(TableStorage storage)`、`void resetNativeStorage()`、`boolean hasNativeStorageForTest()`、`int getRootBufferIdForTest()`；
  - `private void selectNativeStorage()`。
  - `DBHandle.reloadTables()` 对存活表调用 `resetNativeStorage()`。

- [ ] **Step 1: 写失败测试**

在 `TableStorageRoutingTest` 内实现 `FakeTableStorage`（内存 `Map<Long, DBRecord>`、调用日志、可配置失败）。测试：

```java
@Test public void testGetAndHasRouteToStorage()
@Test public void testPutUpdatesCountMaxAndRoot()
@Test public void testDeleteUpdatesCountAndRoot()
@Test public void testPositionedReadsUseIterator()
@Test public void testRangeDeleteAndDeleteAll()
@Test public void testIndexHooksBeforeStorageMutation()
@Test public void testStatisticsAndConsistencyRouteToStorage()
@Test public void testRebuildIteratesNativeStorage()
@Test public void testNativeFailureDoesNotFallBack()
@Test public void testReloadResetsStorage()
@Test public void testAddIndexKeepsNativeStorage()
@Test public void testUnsupportedSchemaFallsBack()
```

`testPositionedReadsUseIterator`：fake 记录 key 10/20/30，断言 `getRecordBefore(20)->10`、`getRecordAfter(20)->30`、`getRecordAtOrBefore(20)->20`、`getRecordAtOrAfter(20)->20`。
`testRangeDeleteAndDeleteAll`：`deleteRecords(15,25)` 只删 20；`deleteAll()` 清空剩余。
`testStatisticsAndConsistencyRouteToStorage`：断言 `getStatistics` 五个字段与 `isConsistent` 结果来自 fake。
`testRebuildIteratesNativeStorage`：fake 提供 2 条记录，断言 rebuild 通过迭代器遍历并更新 count/max。

`testIndexHooksBeforeStorageMutation` 用测试内 `SpyTable extends Table` 覆盖 `insertedRecord/updatedRecord/deletedRecord`，断言钩子先于 `FakeTableStorage.put/delete` 记录。
`testReloadResetsStorage` 通过 `DBHandle` 事务回滚触发 `reloadTables()`，断言 fake `close()` 被调用且后续操作重新选型。

- [ ] **Step 2: 运行测试确认失败**

Run: `$GRADLE --configure-on-demand :DB:test --tests db.TableStorageRoutingTest --rerun-tasks -x :DB:processResources`

Expected: 编译失败，路由/测试钩子不存在。

- [ ] **Step 3: 实现 Table 路由与生命周期**

- 构造末尾调用 `selectNativeStorage()`；条件按设计 §5.2。
- 方法路由按设计 §5.4；put/delete 用 `PutResult/DeleteResult` 更新 root/count/max。
- `putRecord` 索引钩子先于 `storage.put`；delete 同理。
- `invalidate` 关闭 storage；`tableRecordChanged` 不重置；`DBHandle.reloadTables` 重置。
- `addIndex` 不重置 native storage。
- 所有 native 失败抛映射异常，不回退 Java。
- 不改变现有 Java B+ 树方法体。

- [ ] **Step 4: 运行 focused 与默认回归**

Run: `$GRADLE --configure-on-demand :DB:test --tests db.TableStorageRoutingTest --rerun-tasks -x :DB:processResources`

Expected: 12/12 PASS。

Run: `$GRADLE --configure-on-demand :DB:test --tests db.DBLongKeyTableTest --tests db.DBIndexedTableTest --tests db.TableTest --tests db.TableConcurrencyTest --tests db.DBTest --rerun-tasks -x :DB:processResources`

Expected: 全部 0 failure（native off，验证 Java 回退未回归）。

- [ ] **Step 5: 提交**

```bash
git add Ghidra/Framework/DB/src/main/java/db/Table.java \
        Ghidra/Framework/DB/src/main/java/db/DBHandle.java \
        Ghidra/Framework/DB/src/test/java/db/TableStorageRoutingTest.java
git commit -m "feat(db): route Table CRUD to native storage"
```

---

### Task 5: 双模式门面验收与 scoped 记录

**Files:**
- Create: `docs/programdb/L1-TABLE-FACADE-ACCEPTANCE.md`
- Modify: `docs/programdb/design/l1-table-dbrecord-design.md`（状态/验收记录）
- Evidence: `docs/programdb/evidence/l1-table/`（只提交文本日志/JSON，不提交 DLL/build）

**Interfaces:**
- Consumes: Task 1–4 的实现与测试。
- Produces: scoped 验收记录，明确本计划未完成 B+ 树持久化/L1 总门禁。

- [ ] **Step 1: 全量 Rust 与默认 Java 回归**

Run: `cargo test --lib`

Expected: 212 基线 + 新增全部 PASS，0 failed。

Run: `$GRADLE --configure-on-demand :DB:test --tests db.DBRecordCodecTest --tests db.TableStorageRoutingTest --tests db.DBLongKeyTableTest --tests db.DBIndexedTableTest --tests db.TableTest --tests db.TableConcurrencyTest --tests db.DBTest --rerun-tasks -x :DB:processResources`

Expected: 0 failure，0 skip（native off）。

- [ ] **Step 2: native table 模式 scoped 测试**

Run: `cargo build --release --features test-table-engine --target-dir target-l1table`

Run: `$GRADLE --configure-on-demand -I docs/programdb/tools/native-table.init.gradle :DB:test --tests db.NativeTableStorageTest --tests db.DBRecordCodecTest --rerun-tasks -x :DB:processResources`

Expected: 16/16 PASS，0 skip。

- [ ] **Step 3: 默认关闭与失败不回退探针**

- 不带 init script、不带三属性跑 `NativeTableStorageTest` 的默认探针：`isRequested()==false`，`tryOpen` 返回 null。
- 人为关闭 `ghidra.db.nativeManaged.enabled`：`tryOpen` 返回 null（整表回退）。
- 打开一个 fake/native table 后让 `NativeTableStorage` 返回错误：`Table.getRecord` 抛异常，不重试 Java。

- [ ] **Step 4: 写 scoped 验收记录**

`L1-TABLE-FACADE-ACCEPTANCE.md` 必须写明：

- 本计划交付：codec、TableStorage、`gn_table_*` ABI、Table 路由、三开关门控。
- 已验证：codec 10/10、ABI 7/7、FFM 6/6、路由 12/12；默认 Java 回归 0 failure。
- **未完成/未验证**：真实 B+ 树持久化、跨后端 Java/native 互开、undo/redo 真实数据、ProgramDB export compare、G6。
- 生产 `ghidra.db.nativeTable.enabled` 仍默认 false；生产 DLL 的 `gn_table_open` 返回 `GN_E_ILLEGAL_STATE`，不会启用进程内测试引擎。

- [ ] **Step 5: 提交**

```bash
git add docs/programdb/L1-TABLE-FACADE-ACCEPTANCE.md \
        docs/programdb/design/l1-table-dbrecord-design.md \
        docs/programdb/evidence/l1-table
git commit -m "docs(programdb): record L1 table facade acceptance"
```