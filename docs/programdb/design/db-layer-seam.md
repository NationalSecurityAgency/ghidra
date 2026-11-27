# Ghidra `db` 存储层接口边界调研（面向 Rust 存储引擎）

> 调研对象：`Ghidra/Framework/DB/src/main/java/db`（97 文件 / 31,606 行）
> 目标：找出可独立成 Rust 存储引擎的接口边界；区分纯存储与上层语义耦合。
> 方法：只读源码；对 97 个文件逐一检查 `^import` 语句与关键类 API。

## 概览

**结论：部分可行（Partial）。** `db` 包是一个异常干净的、与 Program 语义解耦的存储层：全包 **零** `import ghidra.program.*` / `ghidra.app.*` / `ghidra.program.model.*`（对 97 文件逐一正则扫描，命中 0）。全部 `ghidra.*` 依赖都是工具类：`ghidra.util.*`（Msg、TaskMonitor、AssertException、CancelledException、BigEndianDataConverter、datastruct.IntSet/IntIntHashtable/IntArrayList/IntObjectHashtable/WeakSet/NoValueException）与 `ghidra.framework.Application`（`buffers/LocalBufferFile.java:21`）。因此**纯存储部分（缓冲文件、页缓存、checkpoint/恢复、字段编码、B+ 树节点）可由 Rust 实现同接口替换**；`DBHandle` + `Table` + `Transaction` 是编排层，需要保留 Java 外壳或做薄封装。耦合点在 `db` 之外：`program/database` 用 `db.*` 表达 Program/Address/DataType 语义，Rust 层必须回避或用字节 ID 代替。

## 1 db 包结构

按职责分组（核心类 + file:line）：

- **缓冲 / IO（最底层）**：`Buffer`（接口，`db/Buffer.java:24`，`getId()` :30 / `length()` :37 / `get(...)` :48,:61,:75）；`DataBuffer` 实现（`db/buffers/DataBuffer.java:28`，`MAX_BUFFER_SIZE=65536` :50，`byte[] data` :61，`get(...)` :158）；`BufferFile`（接口，`db/buffers/BufferFile.java:26`，参数/索引管理 :38-:109）；`LocalBufferFile`（`buffers/LocalBufferFile.java:21` 引入 `ghidra.framework.Application`）；`BlockStream`/`InputBlockStream`/`OutputBlockStream`（`buffers/BlockStream.java:1` 仅 `java.io.Closeable`）；`VersionFile`/`RecoveryFile`/`ChangeMapFile`（版本与增量恢复）。
- **页缓存 / checkpoint / 恢复（核心引擎状态）**：`BufferMgr`（`db/buffers/BufferMgr.java:31-35` 类注释：“low-level buffer management and caching…checkpointing and buffer versioning…undo/redo”；常量 `db.always.precache` :38、`DEFAULT_BUFFER_SIZE=16*1024` :43、`DEFAULT_CHECKPOINT_COUNT=10` :44、`DEFAULT_CACHE_SIZE=4*1024*1024` :45；缓存 LRU 链表 :80-84、脏块统计 :92-94）；`RecoveryMgr`（`buffers/RecoveryMgr.java:23-29`）、`BufferNode`（LRU 节点）；`ManagedBufferFile`/`LocalManagedBufferFile`（`buffers/ManagedBufferFile.java:1` 仅 `java.io.IOException`）。
- **事务**：`Transaction`（`db/Transaction.java:43` 抽象，`endTransaction(boolean)` :60，子事务 :72，`abort()` :100 / `commit()` :110 / `close()` :124）；`DBHandle.startTransaction()`（`:467`，单活事务 `:471`，`txStartingModCount=getModCount()` :476，递增 ID :477）；`DBHandle.endTransaction(id, commit)`（`:491`，提交/回滚 :512-518）；`DBChangeSet`、异常类 `DBRollbackException`/`NoTransactionException`/`TerminatedTransactionException`。
- **锁**：`db` 包本身**没有 import `ghidra.util.Lock`**（扫描 0 命中），而是用 `synchronized(dbh)`（例 `Table.java:942`）+ `DBHandle` 的 synchronized 方法；上层 `Lock` 在 `Ghidra/Framework/Project/src/main/java/ghidra/util/Lock.java:52`，`extends ReentrantReadWriteLock`，提供 `read()` :75 / `write()` :89 / `withRead` :111 / `withWrite` :126。
- **表 / 记录 / 模式**：`Table`（`db/Table.java:3671` 行；`getRecord` :695,:717、`putRecord` :941、`deleteRecord` :1056,:1105、`getSchema` :559、`getRecordCount` :585）；`DBRecord`（`db/DBRecord.java:28`，`Schema schema` :30、`Field key` :32、`Field[] fieldValues` :33、`dirty` :37、构造 :44、`setKey(long)` :74）；`MasterTable`（`db/MasterTable.java:28`，表注册表，`createTableRecord` :84）；`Schema`（`db/Schema.java`）；`TableRecord`（表元数据根 buffer id）；`TableStatistics`。
- **索引 / B+ 树**：`IndexTable`（`db/IndexTable.java:29` 抽象；`getIndexTable` :86、`createIndexTable` :108、`findPrimaryKeys` :179、`addEntry` :196、`deleteEntry` :203、`indexIterator` :218,:230,:245）；`BTreeNode`（`db/BTreeNode.java:33` 接口：`getBufferId()` :38、`getBuffer()` :43、`getKeyField` :62、`getBufferReferences()` :87、`isConsistent` :97）；`FieldIndexTable` 及 `*Node` 族（`LongKey*`/`FixedKey*`/`VarKey*`/`FieldKey*`/`InteriorNode`/`RecordNode`）；`NodeMgr`（`db/NodeMgr.java:52`，节点页管理 :144-192）。
- **字段编码**：`Field`（`db/Field.java:55` 抽象，`getLongValue()` :170、`getBinaryData()` :269、`setBinaryData()` :279、`isVariableLength()` :313、`copyField()` :330）；子类 `LongField`/`IntField`/`ShortField`/`ByteField`/`BooleanField`/`StringField`/`BinaryField`/`BinaryCodedField`/`PrimitiveField`/`FixedField`/`FixedField10`/`IndexField`/`LegacyIndexField`。
- **ID / 版本分配**：`DBHandle.lastTransactionID`（`:477` 递增）；`MasterTable.nextTableNum`（`:39`）；`Database` 版本（`db/Database.java:160,:418`）；`BufferMgr` 的 `bufferSize`/checkpoint 计数（`:44,:73`）。
- **迭代器 / 辅助**：`RecordIterator`、`DBFieldIterator`、`DBLongIterator`、`KeyToRecordIterator`、`ConvertedRecordIterator`、`TranslatedRecordIterator`、`RecordTranslator`、`SparseRecord`、`ObjectStorageAdapterDB`、`DatabaseUtils`、`DBInitializer`、`util/ErrorHandler`。

## 2 纯存储组件

判据：不引用 `ghidra.program.*`/`Address`/`DataType`/`Language`，或仅引用 `java.*` / `ghidra.util` 工具类。

**可替换清单（Rust 可实现同语义接口）：**

| 层 | 组件 | 纯度证据 |
| --- | --- | --- |
| 页缓冲 | `Buffer` / `DataBuffer` / `BufferFile` / `ManagedBufferFile` / `BlockStream` | `db/Buffer.java:24` 只依赖 `java.io.IOException`；`buffers/BufferFile.java:26` 仅 java.io/java.util；`buffers/ManagedBufferFile.java` 仅 `java.io.IOException`；`buffers/BlockStream.java` 仅 `java.io.Closeable` |
| 页缓存 + checkpoint + 恢复 | `BufferMgr` / `BufferNode` / `RecoveryMgr` / `RecoveryFile` / `VersionFile` / `ChangeMapFile` | `buffers/BufferMgr.java:31-35,38-45,80-99`；只依赖 `ghidra.util.Msg/SystemUtilities/ObjectArray/TaskMonitor/exception` 与 `db.DBHandle`/`DBChangeSet`） |
| 文件/参数管理 | `BufferFileManager` / `BufferFileHandle` / `LocalBufferFile` / `RemoteBufferFileHandle` | `buffers/BufferFileHandle.java:21` 仅 TaskMonitor；`LocalBufferFile.java:21` 的 `Application` 是唯一框架依赖（路径解析，可注入替代） |
| 字段编码 | `Field` 及全部 `*Field` | `db/Field.java:55,170,269,279,313,330`；仅 `java.io.IOException` + `db.buffers.DataBuffer` |
| 记录容器 | `DBRecord` / `SparseRecord` | `db/DBRecord.java:28-44`；仅 3 个 import（`java.io.IOException`, `java.util.Arrays`, `ghidra.util.exception.AssertException`） |
| 表注册 | `MasterTable` / `TableRecord` | `db/MasterTable.java:28-39`；零 ghidra import |
| B+ 树节点/分配器 | `BTreeNode` 及 `*Node` / `NodeMgr` | `db/BTreeNode.java:33-97`；`db/NodeMgr.java:52,144,152,160,170,192`；仅 `ghidra.util.exception.AssertException` |
| 索引逻辑 | `IndexTable` / `FieldIndexTable` | `db/IndexTable.java:29,86,108,179,196,203,218-274`；仅 util 工具类 |
| 表 API（薄包装） | `Table` 的 CR(U)D | `db/Table.java:941-952`：`synchronized(db)` → `db.checkTransaction()` → B+ 树 `putRecord`；无语义类型 |
| 事务状态机 | `Transaction` + `DBHandle.start/endTransaction` | `db/Transaction.java:43-124`；`db/DBHandle.java:467-477,491-518` |

**换言之**：整个 `db` 包（除 `Application`/`Msg`/`TaskMonitor` 这几个可 shim 的工具依赖外）都是纯存储。Rust 可以替换从 `BufferFile` 到 `IndexTable` 的全部实现；Java 侧只需保留 `DBHandle`/`Table`/`DBRecord`/`Field` 的接口形状。

## 3 事务与锁

- **单活事务**：`DBHandle.startTransaction()`（`:467`）在 `txStarted`（`:471`）为真时抛 `IllegalStateException`；`txStartingModCount=getModCount()`（`:476`），`lastTransactionID++`（`:477`）。
- **提交/回滚**：`DBHandle.endTransaction(id, commit)`（`:491`）→ `doEndTransaction`（`:512`），检查 `id != lastTransactionID`（`:514`）与 `!bufferMgr.atCheckpoint()`（`:518`），异常回滚路径 `DBRollbackException` → `notifyDbRestored`（`:496`）。`Transaction`（`db/Transaction.java:43`）支持子事务（`:72`）、`abortOnClose`（`:82`）、`commitOnClose`（`:93`）。
- **checkpoint / undo**：`BufferMgr` 维护 `currentCheckpoint`（`:60`）、`checkpointHeads`（`:99`）、`modCount`（`:71`），DataFrame 版本与 `RecoveryMgr` 配合。
- **并发**：`db` 包使用对象监视器锁（`Table.java:942` 的 `synchronized(db)`），不是 `ReentrantReadWriteLock`。`ghidra.util.Lock`（`Ghidra/Framework/Project/src/main/java/ghidra/util/Lock.java:52`）服务上层（Program/DomainObject），Rust 层若替代需要提供等价的 `begin/commit` 串行化保证——单活事务模型天然映射到 Rust 的 `&mut` 独占语义。
- **性能钩子**：`DBHandle.enablePreCache()`（`:388`，注释 `:386` “WARNING! EXPERIMENTAL !!!”）→ `bufferMgr.enablePreCache()`（`:389`）；统计 `getCacheHits()`（`:1194`）/`getCacheMisses()`（`:1204`）委托 `BufferMgr`（`:92-93`）。Rust 引擎应保留这些计数器以便 Java 侧观测不变。

## 4 与上层耦合点

`db` 包内部**没有** Program 语义耦合（零 `import ghidra.program.*`，全包验证）。耦合发生在边界上：

1. **`Application` 路径服务**：`buffers/LocalBufferFile.java:21` `import ghidra.framework.Application`——Rust 层需用注入的根目录/文件句柄替代，不能自己调 Ghidra 框架。
2. **`TaskMonitor` 取消/进度**：`db/Table.java:9`（import）、`Table.rebuild(monitor)` :294、`Table.isConsistent(monitor)` :372、`buffers/BufferMgr.java:29`、`buffers/LocalBufferFile.java:27`、`db/IndexTable.java:5-6`——FFI 需要 progress/cancel 回调或显式忽略。
3. **`ghidra.util` 数据结构**：`IntSet`/`IntIntHashtable`/`IntArrayList`/`IntObjectHashtable`/`WeakSet`/`NoValueException`（`buffers/RecoveryMgr.java:26`、`db/DBHandle.java:26-27`、`db/Table.java:23`）——这些是纯 Java 容器，Java 侧保留即可，Rust 侧用 `HashMap`/`Vec` 对应。
4. **上层 `program/database`**：`Ghidra/Features/Base/src/main/java/ghidra/program/database` 及其子包用 `db.*` 类型承载 `Program`/`Address`/`DataType`/`Language` 语义（例：同目录 `ProgramBuilder.java:41-42` 引入 `ghidra.program.model.address.*` / `data.*`）。注意：用户给的“387 处 import db.*”在当前 checkout 的 `Ghidra/Features/Base` 全树只精确匹配到 31 处 `^import db.`（`GhidraThreadGroup.java:18`、`AbstractAssemblePatchDialog.java:27` 等），387 更可能是 `db.` 全词引用数；结论不受影响：**耦合在 Java 语义层，Rust 层绝不能引入这些类型**。
5. **键/值语义替代**：上层用 `long`/`Field` 编码地址、数据类型的持久 ID（如 `Field.getLongValue()` `db/Field.java:170`、`getBinaryData()` :269）。Rust 引擎应把这些当作不透明的 `i64`/`&[u8]`，不得解析其含义。
6. **序列化格式**：`DataBuffer` 的 `Externalizable`（`buffers/DataBuffer.java:28,30`）与 `COMPRESSED_SERIAL_OUTPUT_PROPERTY`（`:32`）决定磁盘布局兼容；Rust 重写必须逐字节复刻，否则旧 Program 文件不可读。（**澄清**：此处「逐字节复刻」指 `DataBuffer` Externalizable 的**磁盘布局契约**，与已废弃的 **G2-byte 门禁**（两实现导出逐字节相等，DA27 永久废弃）是两回事，勿混。）

## 5 Rust 存储引擎接口建议

最小 FFI/JNI sketch（Java 保留 `DBHandle`/`Table`/`DBRecord`/`Field` 门面，Rust 实现后端；句柄均为 `i64` 不透明 ID）：

```c
// 生命周期 / 文件
int64_t gdb_open(const char* path, int read_only, int buffer_size, int cache_size);
int     gdb_close(int64_t db);
int     gdb_flush(int64_t db);
// 事务（单活）
int64_t gdb_txn_begin(int64_t db);
int     gdb_txn_end(int64_t db, int64_t txn, int commit);
// 缓冲页（Buffer/DataBuffer 对等）
int     gdb_buf_get(int64_t db, int32_t id, uint8_t* out, int32_t* len);  // 返回长度
int     gdb_buf_put(int64_t db, int32_t id, const uint8_t* data, int32_t len);
// BufferFile 参数
int     gdb_param_get(int64_t db, const char* name, int32_t* out);
int     gdb_param_set(int64_t db, const char* name, int32_t value);
// 表 CRUD（键为 i64 或变长字节，值不透明字节）
int     gdb_table_put(int64_t db, int64_t table_id, const uint8_t* key, int32_t klen,
                      const uint8_t* val, int32_t vlen);
int     gdb_table_get(int64_t db, int64_t table_id, const uint8_t* key, int32_t klen,
                      uint8_t* out, int32_t* vlen);
int     gdb_table_delete(int64_t db, int64_t table_id, const uint8_t* key, int32_t klen);
// 索引迭代器
int64_t gdb_index_cursor(int64_t db, int64_t index_id, const uint8_t* lo, int32_t llen,
                         const uint8_t* hi, int32_t hlen);
int     gdb_cursor_next(int64_t cur, uint8_t* key, int32_t* klen, uint8_t* val, int32_t* vlen);
void    gdb_cursor_close(int64_t cur);
// 观测 / 取消
int64_t gdb_cache_hits(int64_t db), gdb_cache_misses(int64_t db);  // 对应 DBHandle.java:1194,1204
int     gdb_set_progress_cb(int64_t db, void (*cb)(int pct, void*), void* ctx);
```

**切入点选择**：
- **方案 A（推荐先做）**：在 `BufferMgr`/`BufferFile` 层替换——Java 的 `DBHandle`/`Table`/`IndexTable`/`Field` 全部不动，仅把 `db.buffers` 的页缓存与磁盘 IO 交给 Rust。风险最低，收益是缓存/checkpoint/恢复性能。对应 `buffers/BufferMgr.java:31-35`、`buffers/BufferFile.java:26`。
- **方案 B**：连 B+ 树/索引一起替换（`BTreeNode`/`NodeMgr`/`IndexTable`），Java 侧保留 `Table`/`DBRecord` 门面。工作量显著增加，需复刻 `db/IndexTable.java:179-274`、`db/Table.java:941-952` 的分裂/索引维护语义。
- **方案 C（不推荐）**：整包替换到 `DBHandle` 以上，会碰到 `Transaction`/`TaskMonitor`/`DBListener` 通知等编排逻辑，收益/风险比差。

## 6 file:line 证据表

| 结论 | 证据 |
| --- | --- |
| db 包与 Program 语义零耦合 | 全 97 文件 `^import (ghidra\.program\|ghidra\.app\|ghidra\.framework\.model\|ghidra\.util\.data)` = 0 命中；`db/DBRecord.java:1-3`、`db/MasterTable.java:1-3` 仅 java.io/java.util |
| Buffer 是纯字节接口 | `db/Buffer.java:24,30,37,48,61,75` |
| BufferFile 是纯文件/参数接口 | `db/buffers/BufferFile.java:26,38,47,56,64,70,76,84,94,102` |
| 缓冲层唯一框架依赖是 Application | `db/buffers/LocalBufferFile.java:21` |
| BufferMgr 参数与缓存统计 | `db/buffers/BufferMgr.java:38,43-45,80-84,92-94,99` |
| 单活事务 | `db/DBHandle.java:467,471,476,477` |
| 提交/回滚/checkpoint | `db/DBHandle.java:491,496,512,514,518` |
| 事务门面与子事务 | `db/Transaction.java:43,60,72,82,93,100,110,124` |
| 表 CRUD 与 B+ 树写入 | `db/Table.java:695,717,941-952,1056,1105` |
| 记录容器 | `db/DBRecord.java:28,30,32,33,37,44,74,85` |
| 索引抽象 API | `db/IndexTable.java:29,66,86,108,122,156,179,196,203,218,230,253` |
| B+ 树节点 API | `db/BTreeNode.java:33,38,43,48,62,74,80,87,97` |
| 节点管理 | `db/NodeMgr.java:52,144,152,160,170,192` |
| 字段编码 | `db/Field.java:55,170,269,279,313,330` |
| 预取实验性 | `db/DBHandle.java:386,388,389` |
| 缓存统计委托 | `db/DBHandle.java:1194,1198,1204,1208` |
| Lock 在框架层、db 不用它 | `Ghidra/Framework/Project/src/main/java/ghidra/util/Lock.java:52,75,89,111,126`；`db` 包 `import ghidra.util.Lock` 命中 0 |
| TaskMonitor 取消钩子 | `db/Table.java:294,372`；`db/IndexTable.java:5-6`；`db/buffers/BufferMgr.java:29` |
| 上层语义在 db 之外 | `Ghidra/Features/Base/src/main/java/ghidra/program/database/ProgramBuilder.java:41-42`；Features/Base `^import db.` 精确匹配 31 处（如 `GhidraThreadGroup.java:18`） |

**工作量量级**：方案 A（缓冲/Rust 替换）约 **2–4 人月**；方案 B（含 B+ 树/索引）约 **6–12 人月**，且必须逐字节验证旧数据库格式兼容（`buffers/DataBuffer.java:28,30,32`）。不建议一次性替换 `DBHandle` 以上。