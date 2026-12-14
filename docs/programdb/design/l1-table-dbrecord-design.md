# L1 主体详细设计：Table 门面、DBRecord 编解码与 native 行字节 ABI

日期：2026-11-29（Asia/Tokyo）  
状态：**已批准（DA58/DA59）**。范围 A 已由用户确认：先定 Table 门面、DBRecord 编解码与 native 行字节 ABI；B+ 树节点、分裂/合并、二级索引持久化与 `DBBuffer`/`ChainedBuffer` 另立设计。scoped acceptance recorded: docs/programdb/L1-TABLE-FACADE-ACCEPTANCE.md（门面/编解码/ABI 契约验收；B+ 树持久化与 L1 总门禁未完成）。  
依据：DA45、DA46、DA57、`l1-design.md` §2/§3/§4/§7、`l1-scope-audit.md`、`db-api-surface.md`、L1 原型 `L1PROTO-PLAN.md`。

## 0. 证据与口径

- Java 路径默认前缀：`Ghidra/Framework/DB/src/main/java/`。
- Rust 路径默认前缀：`native/ghidra-native/src/db/`；头文件：`native/ghidra-native/include/ghidra_native_db.h`。
- 本文所有现状判断附 `file:line`；行号以 2026-11-29 的 master（`448686521b`）为准。
- 「权威」= DA / `l1-design.md`；「设计决定」= 本文提出的工程裁决；「依赖」= 必须由后续 B+ 树设计解决。
- 本文不含产品代码改动，不宣布 L1 主体完成；生产开关仍默认关闭。

## 1. 意图与边界

### 1.1 背景

DA57 已宣布 L1 第 1 步 B1/B2/B3 全部完工，L1 主体开始。主体最终要把 B+ 树、Table、`DBBuffer`/`ChainedBuffer` 迁到 Rust，但第一份详细设计只解决最容易失控的边界：

1. `Table` 是永久保留的 Java 门面，公开方法 104 个，内部直接操作 `NodeMgr`/B+ 树节点（`db/Table.java:34-73,941-952,1056-1146`）。
2. `DBRecord` 是 Java 值对象，字段读写使用面最大，明确留 Java；跨边界只能传记录字节（`db/DBRecord.java:30-37,458-477`）。
3. DA45 已定 ABI 形状：逐条记录级调用 + 迭代器创建带回首页，不做批量 get；原型在 Data 表实测含编解码 124–135 ns/call。
4. 原型只覆盖 i64 主键、Long/Int/Byte 三种字段，且 get 会静默截断、迭代页格式不含 key，不能直接作为生产实现（`ghidra-l1proto/.../L1RecordCodec.java:17-61`、`ffi_l1.rs:52-67,79-104`）。

### 1.2 目标

1. 定义 `Table` 到 native 存储的最小门面接缝 `TableStorage`，现有 Java B+ 树路径原样保留为回退。
2. 定义 `DBRecordCodec`，复用 `DBRecord.write/read` 的现有字段语义，不另造一套 Java 字段编码。
3. 冻结 `gn_table_*` C ABI：点查、写、删、迭代、统计、一致性检查；Rust 只接收/返回调用方内存。
4. 明确整表选择、生命周期、undo/redo 重建、二级索引钩子顺序、迭代器双向语义与错误映射。
5. 给出可独立验收的 codec/ABI/门面测试边界，为下一份 B+ 树设计提供稳定契约。

### 1.3 非目标

- 不设计 B+ 树磁盘节点布局、节点分裂/合并、根节点迁移、二级索引持久化算法。
- 不迁 `DBBuffer`/`ChainedBuffer`；它们由后续设计覆盖。
- 不迁 `DBHandle`、`Transaction`、`DBChangeSet`、`MasterTable` 编目语义。
- 不改 `.gbf` 格式，不引入新磁盘格式、checksum 或独立事务日志。
- 不在本设计内开启生产 native table；本设计落地后仍需 B+ 树持久化引擎与 L1 总门禁。

### 1.4 第一阶段能力边界

为避免把键型、索引和主表同时迁进 native，第一阶段采用**整表白名单**：

- 只接受 `schema.useLongKeyNodes() == true` 的主表（`Schema.java:358-360`），包括已经或后来添加二级索引的主表。
- 不接受 `MasterTable`、`IndexTable` 的 backing table（`tableRecord.getIndexedColumn() >= 0`）。
- 不接受 Field key / variable key 表；它们继续走 Java B+ 树。
- 不接受含 128 个 sparse column 的 schema（现有 signed-byte count 无法往返，见 §6.4）。
- 含未知/保留 field type（非 0..7）的 schema 回退 Java。
- 二级索引第一阶段全部留 Java；主表 native 写入仍调用现有 `insertedRecord/updatedRecord/deletedRecord` 钩子。`addIndex()` 不改变主表后端；已有主表 native 时，新建索引通过现有迭代/钩子流程填充。

这是**阶段性限制**，不是 L1 最终范围；后续 B+ 树/键型设计再扩大白名单。

## 2. 方案选择

### 方案 A：最小 `TableStorage` 门面 + 现有 Java 回退（采纳）

- `Table` 保留所有公开方法 and 现有 Java 实现，只增加一个可选 `TableStorage nativeStorage` 分支。
- `TableStorage` 是包内窄接口，只描述 native 能替代的操作；不把现有 Java B+ 树整体搬进 `JavaTableStorage`。
- `DBRecordCodec` 复用 `DBRecord.write/read`；native 层只存不透明 body。
- 优点：diff 小、Java 回退路径零行为变化、可注入 fake storage 做门面测试、ABI 可与 B+ 树实现解耦。
- 代价：`Table` 内会有 native/Java 分支；后续扩大 native 能力时需同步维护路由表。

### 方案 B：完整 `TableBackend` 抽象，Java/native 都实现（不采纳）

把现有 Java B+ 树也搬进 `JavaTableBackend`，`Table` 只做委托。接口更对称，但会重排大量现有方法、节点释放和异常路径，超出本设计范围，回归风险高。

### 方案 C：只做 codec/ABI，不接 Table（不采纳）

无法验证门面路由、迭代器和回退，DA45 的「Table 门面」承诺落空；且容易再次形成只供原型使用的平行接口。

## 3. 硬约束

1. `DBRecord` 留 Java；`Table` 公开类、方法签名、可继承性、异常类型保持兼容。
2. ABI 沿用 DA45：逐条 get/put/has/delete；迭代器创建返回第一页；不做批量 get，不把边界上升到 manager。
3. native table 必须绑定 native `BufferMgr`，禁止「Rust B+ 树 + Java BufferMgr」组合（`l1-design.md` §3-1）。
4. native table 的每次写必须进入同一 `BufferMgr` 的 checkpoint/undo 体系；不得独立写文件或维护第二套事务日志。
5. 整表选择后端；native 一旦选中，后续失败直接抛出，禁止按方法/按记录静默回退 Java。
6. 磁盘格式不变；native B+ 树必须沿用现有 Java 节点/键前缀/record body 布局，Java 与 native 两个后端仅靠开关即可交叉打开、读取、修改对方写的数据库。transport envelope 不得进入 B+ 树 record body，也不得落盘。
7. Java 侧继续使用 `synchronized(db)` 串行化；Rust 侧加 `Mutex` 防误用，不承诺 iterator 线程安全。
8. 生产开关默认 false；本设计新增的 table 开关也默认 false。
9. 异常文案：既有 Java 路径原文不变；native 路径通过 `gn_last_error()` 返回可读文案，新增错误不得伪装成数据未找到。
10. 不新增第三方依赖；句柄、错误码、panic 捕获、build-id 校验沿用 L0/B1/B2/B3 约定。

## 4. 现状与接缝

### 4.1 Table 生命周期

- 构造：`Table(DBHandle, TableRecord)` 保存 db/tableRecord/schema，复制 root/count/max，并创建 `NodeMgr`（`Table.java:61-73`）。
- 刷新：`tableRecordChanged()` 刷新 root/count/max 并递增 `modCount`（`Table.java:103-108`）；`TableRecord.setRecord()` 会回调它（`TableRecord.java:118-123`）。
- 失效：`invalidate()` 清 tableRecord、root=-1、nodeMgr=null（`Table.java:114-119`）；当前没有 `Table.close()`，这是 native 句柄释放的天然接缝。
- reload：`DBHandle.reloadTables()` 保留存活 `Table` 对象身份并刷新 `TableRecord`（`DBHandle.java:1043-1077`）。native handle 必须在 reload 后重建，不能复用旧根/旧 BufferMgr 代际。

### 4.2 写路径与索引顺序

- `Table.putRecord` 在 `synchronized(db)` 内 `checkTransaction()`，按 long/Field key 分路（`Table.java:941-949`）。
- long-key put 递增 `modCount`，取 root/leaf，调用 `leaf.putRecord`，更新 root/max，finally 用 `nodeMgr.releaseNodes()` 的 delta 更新 count（`Table.java:959-1000`）。
- leaf 在 primary 写之前调用 `updatedRecord(old,new)` 或 `insertedRecord(new)`（`LongKeyRecordNode.java:314-354`）。
- delete 在 primary 删之前调用 `deletedRecord(old)`（`LongKeyRecordNode.java:376-402`）。
- 因此 native 门面必须保持「索引钩子先于 primary 变更」的顺序；不得为了减少一次 get 而改变它。

### 4.3 事务与回滚

- 所有 mutating 入口调用 `db.checkTransaction()`：put、delete、range delete、deleteAll、rebuild（`Table.java:297,502,943,1058,1107,1157,1284`）。
- rollback 由 `DBHandle` 调 `bufferMgr.undo(false)` 后 `reloadTables()`（`DBHandle.java:512-537`）；undo/redo 也 reload（`DBHandle.java:639-691`）。
- native table 不自己实现 transaction；它依赖同一 BufferMgr 的物理 undo。reload 时关闭旧 native table/cursor，并按新 root 重新 open。

### 4.4 迭代器

- 公开 `RecordIterator`/`DBFieldIterator`/`DBLongIterator` 支持双向遍历；`RecordIterator.delete()` 删除当前项（`RecordIterator.java:24-55`）。
- 现有 Table 迭代器保存 range、当前 key/record、`expectedModCount`，修改后按 key 重定位；不是快照（`Table.java:2032-2201,2334-2526`）。
- native 迭代器必须保留：inclusive min/max、before/after 的排他起点、双向切换、空结果语义、delete 委托、modCount 变化后的重定位。

### 4.5 DBRecord 与字段

- `DBRecord` 状态：final schema、key、fieldValues、length cache、dirty（`DBRecord.java:30-37`）。
- `write/read` 只是按 schema 顺序调用每个 `Field.write/read`，并在成功后清 dirty（`DBRecord.java:458-477`）。
- key 不属于 `DBRecord.length()`；long-key 固定记录把 key 存在 body 前 8 字节（`FixedRecNode.java:142-173`）。
- sparse body 布局：非稀疏字段 -> present count:u8 -> 每个 present sparse 的 `(index:u8, field bytes)`（`SparseRecord.java:48-93`）。

### 4.6 原型可复用与不可复用

可复用：逐条调用、首页带回、调用方内存、`catch_unwind`、进程内句柄表、FFM MethodHandle。

不可直接复用：

- 原型 get 用 `min(row.len, out.len)` 静默截断（`l1tree.rs:52-61`），生产必须改为 buffer-too-small + 精确重试。
- 原型页格式 `[i32 len][row]` 不含 key、len 用小端（`l1tree.rs:79-104`），无法支持 Java 双向/变长/边界语义。
- 原型 codec 手工支持 Long/Int/Byte，未覆盖 String/Binary/Boolean/Fixed10/Sparse（`L1RecordCodec.java:17-61`）。
- 原型 `BTreeMap` 是进程内参考引擎，不是持久化 B+ 树。

## 5. Table 门面设计

### 5.1 `TableStorage` 最小接口

包内新增接口，只描述 native 可替代的操作；Java fallback 仍是 `Table` 现有代码，不搬进 `JavaTableStorage`。

```java
interface TableStorage extends AutoCloseable {
    String impl();                       // "NATIVE" 或测试实现标识
    long nativeCalls();

    DBRecord get(long key) throws IOException;
    boolean has(long key) throws IOException;
    PutResult put(DBRecord record) throws IOException;
    DeleteResult delete(long key) throws IOException;
    RecordIterator iterator(long minKey, long maxKey,
                            long startKey, boolean startInclusive, boolean forward)
        throws IOException;
    TableStatistics getStatistics() throws IOException;
    boolean isConsistent(TaskMonitor monitor) throws IOException, CancelledException;

    @Override void close();

    final class PutResult {
        final int rootBufferId;
        final boolean inserted;
        // ...
    }
    final class DeleteResult {
        final int rootBufferId;
        final boolean deleted;
        // ...
    }
}
```

设计决定：接口返回 `DBRecord` 而不是 byte[]，让 codec 只存在于 `NativeTableStorage` 一处；Rust ABI 仍是字节。测试可注入 fake `TableStorage` 验证 `Table` 路由，不需要加载 DLL。

### 5.2 后端选择

`Table` 构造完成、schema/tableRecord 可用后调用 `selectNativeStorage()`：

1. `ghidra.db.nativeTable.enabled` 为 true；
2. `NativeTableStorage.tryLoad()` 成功（DLL/build-id/必需符号齐全）；
3. `db.getBufferMgr().getNativeHandle() != 0`；
4. 不是 `MasterTable`，不是 index backing table（`tableRecord.getIndexedColumn() < 0`）；
5. `schema.useLongKeyNodes()`；
6. `DBRecordCodec.isSupported(schema)`。

全部满足才 `open`。任一项不满足记 debug 级 reason，`nativeStorage = null`，走现有 Java 路径。

`open` 本身失败（例如 native 已选中但树损坏）直接抛 `IOException`，不回退。回退只发生在「后端不可用/表不支持」的选型阶段。

### 5.3 生命周期

- `Table.invalidate()`：关闭 `nativeStorage` 及其所有 cursor，然后执行现有失效逻辑。
- `addIndex()`：不重置主表 native storage；现有流程把 `isIndexed` 置 true 并通过主表迭代器填充 Java 索引。此后 put/delete 开始执行索引钩子。native 主表与 Java 索引共同参与同一 BufferMgr 事务。
- `Table.tableRecordChanged()`：只刷新元数据；**不**关闭 native storage。native put/delete 更新 root 时也会走这里，不能误重置。
- `DBHandle.reloadTables()`：存活表刷新后调用包内 `Table.resetNativeStorage()`；下一次操作按新 root/BufferMgr 代际惰性重建。
- `setDBVersionedSourceFile` 已经通过 `reloadTables()` 收口（`DBHandle.java:576-591`），因此自动覆盖 merge/换源。
- save 未替换 BufferMgr handle 时无需重建；若未来 saveAs 替换 handle，必须在同一路径显式 reset。
- cursor 注册在当前 storage 上；storage close 时全部关闭，Java iterator 后续按 modCount 重定位。

### 5.4 方法路由

| Table 方法 | native 路由 |
|---|---|
| `getRecord(long/Field)` | `storage.get(key)`；Field 仅接受 LongField |
| `hasRecord(long/Field)` | `storage.has(key)` |
| `putRecord` | encode -> 索引钩子 -> `storage.put` -> 更新 root/count/max |
| `deleteRecord(long/Field)` | get old（有索引时）-> `deletedRecord` -> `storage.delete` -> 更新 root/count |
| `deleteRecords(start,end)` | native 迭代收集 key -> 逐 key `deleteRecord`；保持 inclusive 与 IllegalArgumentException |
| `deleteAll()` | native 迭代收集 key -> 逐 key `deleteRecord` |
| `iterator/longKeyIterator/fieldKeyIterator` | `storage.iterator(...)`；Field 仅接受 LongField |
| `getRecordBefore/After/AtOrBefore/AtOrAfter` | 用反向/正向、inclusive/exclusive 迭代器取第一项，不新增 ABI |
| `findRecords`、index iterators | 二级索引仍 Java；最终主表 get/has 自然走 native |
| `getStatistics` | `storage.getStatistics()` |
| `getAllStatistics` | native 主表统计 + Java 索引表统计 |
| `isConsistent` | native 主树检查 + 现有 Java 索引检查 |
| `rebuild` | Java 编排不变：native 主树一致性检查 -> 清 Java 索引 -> 遍历 native 主表重建索引 -> 更新 count/max -> 再检查 |
| `setName`、`getSchema`、`getTableNum`、`getDBHandle` 等 | Java 元数据，不路由 |

### 5.5 写路径细节

native `putRecord`：

1. `synchronized(db)` + `db.checkTransaction()`。
2. `++modCount`。
3. 若 `isIndexed`，先 `getRecord(key)`；存在则 `updatedRecord(old,new)`，否则 `insertedRecord(new)`。顺序与现有 leaf 一致。
4. `DBRecordCodec.encode(schema, record)`。
5. `storage.put(record)` 返回 `{rootBufferId, inserted}`。
6. root 变化则更新 `rootBufferId`/`tableRecord`；inserted 则 `recordCount++` 并写 `tableRecord`；max 单调更新。
7. 任何一步失败都不回退 Java；事务回滚仍由 BufferMgr + reload 处理。

native `deleteRecord`：

1. `checkTransaction()`、`++modCount`。
2. root < 0 直接 false（与 Java 一致）。
3. 若 `isIndexed` 且记录存在，先取 old 并 `deletedRecord(old)`。
4. `storage.delete(key)` 返回 `{rootBufferId, deleted}`。
5. 更新 root/count，返回 deleted。

### 5.6 迭代器适配

`NativeRecordIterator` 负责：

- 创建时调用 `gn_table_iter_open`，直接拿到第一页。
- 页内 `hasNext/next`、`hasPrevious/previous` 零 downcall。
- 跨页调用 `gn_table_iter_next_page(cursor, direction, ...)`。
- direction 切换时从「最后返回 key 的排他边界」继续，符合 Java 双向语义。
- `next/previous` 越界：record/field 迭代器返回 null；long-key 迭代器抛 `NoSuchElementException`，与现有接口一致。
- `delete()` 委托 `table.deleteRecord(currentKey)`，不直接调 Rust，确保事务与索引钩子不绕过。
- 保存 `expectedModCount`；发现变化后关闭旧 cursor，以当前 key 为边界重开，复刻现有重定位行为。
- buffer-too-small 时按 native 返回的 required bytes 扩容重试；不得截断记录。

### 5.7 统计、一致性与重建

- `gn_table_get_statistics` 返回 `bufferCount/size/interiorNodeCnt/recordNodeCnt/chainedBufferCnt`，对应 `TableStatistics.java:35-59`。name/indexColumn 仍由 Java 填。
- `isConsistent` 的 native 主树检查失败时沿用 Java 行为：记录 debug 并返回 false，不把根读取失败吞掉成 true（`Table.java:391-395`）。
- `rebuild` 不新增 native rebuild ABI；Java 继续负责清索引、遍历、重建索引、修正 count/max。这样索引编排不被复制进 Rust。

### 5.8 观测与错误

- `TableStorage.impl()` / `nativeCalls()` 供测试与 debug 使用；`Table` 记录 fallback reason。
- 正常回退不打 WARN，避免噪声；native 选中后失败抛异常并保留 `gn_last_error()` 文案。
- 不在生产路径逐条打日志；统计通过现有 DB 统计/测试探针读取。

## 6. DBRecord 编解码

### 6.1 原则

新增包内 `DBRecordCodec`：

- `encode(Schema, DBRecord)`：`byte[] out = new byte[record.length()]`；用私有 `ByteArrayBuffer` 调 `record.write(buf, 0)`；校验消费长度等于 out.length。
- `decode(Schema, long key, byte[] body)`：`schema.createRecord(key)`；用 `ByteArrayBuffer` 调 `record.read(buf, 0)`；校验消费长度等于 body.length。
- 不手工 switch Field 类型；这样 `BinaryCodedField`、null、UTF-8、dirty 清理、custom Field 的既有 write/read 行为全部由 Java 原实现决定。

`ByteArrayBuffer` 实现 `db.Buffer`，只覆盖 codec 需要的 get/put 原语；不新增公开 API。

### 6.2 record body 格式

body 严格等于现有 `DBRecord.write()` / `SparseRecord.write()` 的输出：

```text
recordBody := nonSparseField* [sparseCount:u8 (sparseIndex:u8 sparseField)*]
field      := primitiveWidth | fixed10 | (length:i32be data*)
length     := -1 表示 null；否则为非负 UTF-8/raw 字节数
```

- 不在 body 中加 key、record length、field count、type tag 或 magic。
- key 由点查参数或迭代页 entry 单独携带。
- transport length 只存在于 ABI 参数/页 entry，不进入 B+ 树持久格式。

### 6.3 字段编码

| Field | type | body 编码 | null/默认 |
|---|---:|---|---|
| ByteField | 0 | i8 | 0；ordinary record 不持久化 null bit |
| ShortField | 1 | i16be | 0 |
| IntField | 2 | i32be | 0 |
| LongField | 3 | i64be | 0 |
| StringField | 4 | i32be byteLen + UTF-8 | length=-1；空串不同于 null |
| BinaryField | 5 | i32be byteLen + raw | length=-1；空数组不同于 null |
| BooleanField | 6 | u8 | false；读取时非 0 为 true |
| FixedField10 | 7 | 10 bytes | 全 0 |

`BinaryCodedField` 的 schema type 仍是 5；codec 不解析其 tag/payload，只透传 `BinaryField.write/read`（`BinaryCodedField.java:24-33,38-83`）。

### 6.4 sparse 与边界

- 非稀疏字段按 schema 顺序写；随后写 present sparse count；present sparse 按列升序写 `(index, field)`（`SparseRecord.java:48-73`）。
- 读先把所有 sparse 列置 null，再读 present entries（`SparseRecord.java:77-93`）。
- 现有 count/index 使用 signed Java byte；128 个 present sparse 会写成 `-128`，读循环执行 0 次（`SparseRecord.java:62,88-91`）。
- 设计决定：`DBRecordCodec.isSupported(schema)` 对 sparse column 数达到 128 的 schema 返回 false，整表回退 Java；native 不复制这条静默丢数据路径。Java 原行为不变。

### 6.5 transport envelope

点查：key 作为 `i64be` 参数，body 作为独立 buffer，长度由参数给出。

迭代页 entry：

```text
[key:i64be][bodyLen:i32be][body bytes]
```

- 页内 entry 按遍历顺序排列。
- `bodyLen` 必须非负；0 长度合法（零字段 schema）。
- 页格式是 ABI transport，不是磁盘格式；后续 B+ 树实现不得直接把它当 record payload 落盘。

### 6.6 schema descriptor

`gn_table_open` 接收：

- `key_type:u8`：第一阶段只允许 `Field.LONG_TYPE == 3`。
- `schema_version:i32`：用于诊断/缓存校验，不参与 body 编解码。
- `field_types`：直接传 `Schema.getEncodedFieldTypes()`（`Schema.java:472-488`），即列 type 字节，后接可选 `0xFF 0x01 sparseIndex...`。
- Rust 解析 0..7 与 sparse extension；未知 type/extension 返回 `GN_E_ILLEGAL_ARG`，Java 选型阶段应提前回退。

### 6.7 必须保留的 Java quirks

- primitive/fixed 的 null bit 不写进 ordinary record；读出不保证保留调用方 null 状态。
- String/Binary 的任意负 length 在读侧都按 null；空值 distinct。
- Boolean 读非 0 为 true。
- String 比较是 Java UTF-16 `String.compareTo`，不是 UTF-8 byte lexicographic；第一阶段 long-key 主表不涉及 key 比较，但字段索引仍留 Java。
- `DBRecord.setField` 不设 dirty；`write/read` 成功会清 dirty（`DBRecord.java:179-185,458-477`）。codec 复用原方法，行为自然一致。
- `StringField.hashCode()` 对 null 抛异常等既有 Java 行为不在 Rust 重写。

## 7. C ABI

### 7.1 通用约定

- 句柄 `gn_handle`，0 无效；slot + generation，stale handle 返回 `GN_E_BAD_HANDLE`。
- 所有导出 `catch_unwind`；panic -> `GN_E_INTERNAL`。
- 输入/输出 buffer 均由 Java 调用方分配；Rust 不返回自有堆内存。
- 错误详情 `gn_last_error()`，thread_local，UTF-8。
- table handle 绑定创建时的 `gn_handle bmgr`；不得自行关闭 bmgr。
- 新增 `GN_E_BUFFER_TOO_SMALL (-9)`，只用于 Java 内部扩容重试，不暴露为业务异常。

### 7.2 头文件草案

```c
typedef struct gn_table_statistics {
    int32_t buffer_count;
    int32_t size;
    int32_t interior_node_count;
    int32_t record_node_count;
    int32_t chained_buffer_count;
} gn_table_statistics;

GN_API int32_t gn_table_open(gn_handle bmgr, int32_t root_buffer_id,
                             uint8_t key_type, int32_t schema_version,
                             const uint8_t *field_types, int32_t field_types_len,
                             gn_handle *out_table);

GN_API int32_t gn_table_close(gn_handle table);
GN_API int32_t gn_table_dispose(gn_handle table);

GN_API int32_t gn_table_get(gn_handle table, int64_t key,
                            uint8_t *out_body, int32_t out_cap,
                            int32_t *out_len, uint8_t *out_found);

GN_API int32_t gn_table_put(gn_handle table, int64_t key,
                            const uint8_t *body, int32_t body_len,
                            int32_t *out_root_buffer_id, uint8_t *out_inserted);

GN_API int32_t gn_table_has(gn_handle table, int64_t key, uint8_t *out_found);

GN_API int32_t gn_table_delete(gn_handle table, int64_t key,
                               int32_t *out_root_buffer_id, uint8_t *out_deleted);

GN_API int32_t gn_table_iter_open(gn_handle table,
                                  int64_t min_key, int64_t max_key,
                                  int64_t start_key, uint8_t start_inclusive,
                                  uint8_t direction,
                                  uint8_t *out_page, int32_t out_page_cap,
                                  int32_t *out_bytes, int32_t *out_count,
                                  uint8_t *out_has_more, gn_handle *out_cursor);

GN_API int32_t gn_table_iter_next_page(gn_handle cursor, uint8_t direction,
                                       uint8_t *out_page, int32_t out_page_cap,
                                       int32_t *out_bytes, int32_t *out_count,
                                       uint8_t *out_has_more);

GN_API int32_t gn_table_iter_close(gn_handle cursor);

GN_API int32_t gn_table_get_statistics(gn_handle table,
                                       gn_table_statistics *out_stats);

GN_API int32_t gn_table_is_consistent(gn_handle table, const gn_monitor *monitor,
                                      uint8_t *out_consistent);
```

### 7.3 调用语义

- `gn_table_open`：`root_buffer_id < 0` 表示空表；失败时 `*out_table = 0`。`bmgr` 必须有效且为 native。
- `gn_table_get`：未找到 -> `GN_OK + out_found=0 + out_len=0`；找到但 cap 不足 -> `GN_E_BUFFER_TOO_SMALL + out_len=required`，不写部分 body；成功 -> `out_len=actual`。
- `gn_table_put`：固定长度 schema 校验 `body_len == fixedLength`；变长 schema 由 B+ 树引擎按 schema 解析。返回可能变化的新 root 与 inserted。
- `gn_table_delete`：返回可能变化的新 root 与 deleted；未找到不改变 root。
- `gn_table_close`：幂等关闭 table 与全部 cursor。**拆卸（close/dispose）无条件成功**，不看 buffer manager 是否还活着：
  调用方必须能在 `finally`/`Drop` 里无条件拆卸，否则任何一门语言都得自己记管理器的生死才能安全退栈。
  而**使用**（get/put/delete/iterate/statistics/is_consistent）在死表上必须报错，且两种死法必须可区分
  （DA80）：

  | 表状态 | 使用类调用 | `gn_table_close` | `gn_table_dispose` |
  |---|---|---|---|
  | 打开 | 正常 | `GN_OK` | `GN_OK` |
  | 已 close | `GN_E_CLOSED` | `GN_OK`（幂等） | `GN_OK` |
  | 管理器已 close | `GN_E_CLOSED` | `GN_OK` | `GN_OK` |
  | 管理器已 dispose（表被隐式关闭） | `GN_E_CLOSED` | `GN_OK` | `GN_OK` |
  | 已 dispose（句柄已被移除） | `GN_E_BAD_HANDLE` | `GN_E_BAD_HANDLE` | `GN_OK`（幂等） |

  `GN_E_CLOSED` 与 `GN_E_BAD_HANDLE` 的区别是「不可用」与「不存在」：能解析到的句柄报前者，
  已从槽表移除的报后者。管理器被释放时表被隐式关闭而不是被删除，所以仍报 `GN_E_CLOSED`。
- `gn_table_is_consistent`：monitor 取消 -> `GN_E_CANCELLED`；检查失败 -> `GN_OK + out_consistent=0`，与 Java `isConsistent` 返回 false 一致。

### 7.4 迭代页

- `direction`：0=forward，1=reverse；其他值 `GN_E_ILLEGAL_ARG`。
- `min_key/max_key` 为 inclusive；无界用 `Long.MIN_VALUE/Long.MAX_VALUE`。
- `start_inclusive=0` 表示从 start 的排他边界开始；用于 before/after。
- page entry 为 §6.5 格式；`out_bytes` 为实际写入字节数，`out_count` 为 entry 数。
- 若下一条 entry 超过 cap：返回 `GN_E_BUFFER_TOO_SMALL`，`out_count=0`，`out_bytes=required`；Java 扩容后重试同一方向，cursor 位置不变。
- 若一条都放不下且 required 仍超过 Java 设定的上限，沿用现有大记录/ChainedBuffer 路径的边界处理；不得静默截断。
- `out_has_more` 表示返回页之后、该方向是否还有 entry。

### 7.5 错误映射

| native code | Java 处理 |
|---|---|
| `GN_OK` | 正常 |
| `GN_E_IO` | `IOException(gn_last_error)` |
| `GN_E_EOF` | `IOException(gn_last_error)` |
| `GN_E_CLOSED` | `ClosedException` |
| `GN_E_ILLEGAL_ARG` | `IllegalArgumentException(gn_last_error)` |
| `GN_E_NO_SUCH_ELEMENT` | `NoSuchElementException` |
| `GN_E_CANCELLED` | `CancelledException` |
| `GN_E_ILLEGAL_STATE` | `IllegalStateException(gn_last_error)` |
| `GN_E_BAD_HANDLE` | `IllegalStateException("Invalid native table handle")` |
| `GN_E_INTERNAL` / `GN_E_ABI` | `IllegalStateException(gn_last_error)` |
| `GN_E_BUFFER_TOO_SMALL` | Java 内部重试，最终失败才抛 `IOException("Native table record exceeds buffer limit")` |
| `GN_E_SCHEMA_VERSION`（G5/A09，`-11`） | `VersionException(gn_last_error)`；`isUpgradable` 由壳按 `OpenMode` 判定，native 不改写 master 版本列（`docs/programdb/evidence/rust-core/g5/CONTRACT.md`） |

## 8. 开关与回退

建议新增临时开关 `-Dghidra.db.nativeTable.enabled`，默认 false。启用 native table 必须同时满足：

- `ghidra.db.nativeBufferMgr.enabled=true`
- `ghidra.db.nativeManaged.enabled=true`
- `ghidra.db.nativeTable.enabled=true`
- 当前 `BufferMgr.getNativeHandle() != 0`

理由：table 位于 managed buffer 之上；若下层是 Java BufferMgr，native table 会重新制造 DA32 的「Rust B+ 树回调 Java buffer」问题。独立 table 开关用于按表资格批量灰度，不替代下层双开关。

灰度口径：该属性是 JVM 级开关；开启后所有通过白名单的表一起进入 native。本阶段**不提供**逐表 allowlist/denylist，也不新增表名配置。需要单表灰阶时，在后续键型/索引扩展阶段另立配置设计。

回退矩阵：

| 情况 | 行为 |
|---|---|
| 任一开关关闭 | Java，无 WARN |
| DLL/build-id/符号缺失 | Java，debug reason |
| BufferMgr 为 Java | Java，debug reason |
| 表不在白名单 | Java，debug reason |
| native open 时发现损坏 | 抛异常，不回退 |
| native 操作中途失败 | 抛异常，不回退 |
| iterator 创建后后端失效 | iterator 按 modCount 重开；失败抛出 |

## 9. 验证与验收

### 9.1 Codec 单测

- 全部 0..7 field type 的固定/变长 roundtrip；String/Binary null vs empty；Boolean 非 0；Fixed10 高位。
- sparse：全 null、部分 present、列升序、null -> value -> null 长度变化。
- `BinaryCodedField` 作为 type-5 不透明 payload 往返。
- body 与现有 `DBRecord.write/DataBuffer` 逐字节相等；decode 与现有 `read` 值相等。
- dirty：encode/decode 后 false；`setField` 不设 dirty 的既有行为不变。
- 128 sparse columns：`isSupported=false`，Table 选 Java。
- 损坏 body（截断、非法 sparse index、固定长度不符）抛 IOException/IndexOutOfBoundsException 中与现有路径一致的类别，不返回部分记录。

### 9.2 Rust ABI 合约测试

- open/close/dispose 代际；bad handle；panic 捕获。
- get/put/has/delete；inserted/deleted；root 变化回传。
- buffer-too-small 精确重试，确认不写部分输出。
- 迭代器 forward/reverse、inclusive/exclusive、空页、跨页、direction 切换、单条超页。
- statistics 五个字段；consistency true/false/cancel。
- 所有导出无 Rust -owned 内存逃逸。

### 9.3 Java 门面测试

- fake `TableStorage` 注入，验证方法路由、root/count/max 更新、索引钩子顺序、异常传播。
- `Table.invalidate` / `DBHandle.reloadTables` 关闭并重建 storage；cursor 失效。
- 白名单回退：Master/index backing/Field key/128 sparse/未知 type/Java BufferMgr。
- native 主表已选中后 `addIndex()`：主表仍 native，索引由 Java 构建，后续 put/delete 钩子顺序正确。
- native 选中后失败不回退 Java。
- 双向 iterator、delete、modCount 重定位、range delete/deleteAll。

### 9.4 双模式与真实门禁

本设计的 codec/门面可用 test-only ABI 引擎验收；**真实持久化与 ProgramDB 语义门禁必须等 B+ 树引擎落地后执行**，不得用进程内 `BTreeMap` 冒充 L1 完成。

B+ 树引擎落地后的硬门禁：

- DB 自带 `DBLongKeyTableTest`、`DBIndexedTableTest`、`TableTest`、`TableConcurrencyTest`、`DBTest` 双模式全绿。
- FileSystem `VersionedDatabase` 旧版本、merge、undo/redo、saveAs。
- **交叉后端硬门禁**：Java 写 -> native 打开/修改/保存 -> Java 再打开；native 写 -> Java 打开/修改/保存 -> native 再打开。仅比较 record body 不算通过，必须覆盖 B+ 树节点、键前缀、root/count/max 与索引。
- 真实 ProgramDB 导入/打开双周期 export compare 8/8、decompiled exact、KNOWN-ND=0。
- G6 导入与打开均 ≤+5%（基线 42.7 s，≤+2.1 s）。
- 默认关闭、单开关、native 选中失败不回退、损坏负向。

> **更新（DA65）**：上面「G6 导入与打开均 ≤+5%（基线 42.7 s，≤+2.1 s）」（`:505`）是**旧门禁**，
> 作历史引述保留。现行口径为 **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md`
> 附录 D）；旧 ≤+5 % / ≤+2.1 s / 1.745 s 由 DA65 作废。该条「G6 属于 B+ 树引擎落地后的硬门禁、
> 导入与打开双周期都测」的结构结论继续有效，只有门槛数值改以 DA65 为准。

## 10. 与 B+ 树设计的接口

后续 B+ 树设计必须实现并保证：

1. `gn_table_open` 绑定的 `bmgr` 是唯一数据通道；所有节点读写经 L0 BufferMgr，参与 checkpoint/undo/redo。
2. record body 按 §6 原样持久化；transport envelope 不落盘。native 必须复刻现有 Java B+ 树节点布局、键前缀、leaf/interior 语义，保证两个后端可仅靠开关交叉打开和修改。
3. put/delete 返回正确 root；分裂/合并/空树行为与 Java 一致。
4. 迭代器范围、方向、inclusive/exclusive、双向切换与页语义符合 §7.4。
5. statistics 与 consistency 的定义对齐 `TableStatistics` 和现有 Java 检查。
6. 不引入第二套事务日志；reload 后旧 handle/cursor 全部失效。
7. 第一阶段仍只开放 long-key 主表；扩大键型/索引时另行评审。

## 11. 已批准的设计决定

以下决定随本设计一并批准（DA58；开关门控另记 DA59）：

1. 新增 `ghidra.db.nativeTable.enabled`，默认 false，并要求下层两个 native 开关同时开启；JVM 级开关按白名单批量启用，不做逐表配置。
2. 第一阶段只开放 long-key 主表，允许主表带 Java 二级索引；不含 Master 与 index backing table。
3. 128 sparse columns 的 schema 回退 Java，不在 native 复制静默丢数据路径。
4. 为 `BufferMgr` 增加 public `getNativeHandle()` 桥方法：返回 0 表示 Java；调用方不得关闭。这是跨包可见性所需的 API 增量，不改变既有签名。
5. `TableStorage` 只包 native 替代操作，Java B+ 树不搬进 `JavaTableStorage`，以控制 diff 与回归面。

## 12. 实施顺序建议

1. `DBRecordCodec` + 字节级/字段级单测。
2. `TableStorage` 接口 + Rust `gn_table_*` ABI 合约测试 + test-only 内存引擎。
3. `NativeTableStorage` FFM 门面 + `Table` 路由/生命周期 + fake storage 单测。
4. 双模式 codec/门面验收；生产 table 开关保持 false。
5. 单独起草 B+ 树持久化设计，实现真实引擎后再跑 §9.4 真实门禁与 G6。
