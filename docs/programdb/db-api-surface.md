# db.* Java API 兼容面盘点

日期：2026-11-25（Asia/Tokyo）
目的：为"ProgramDB 存储层迁移到 Rust、Java API 保持兼容"的第 1 步设计提供输入。
最终目标约束：CLI 兼容、Java API 兼容、保留 C++ 部分、其余转成 Rust（ProgramDB **在**迁移范围内）。

> 统计口径：正则扫描 `Ghidra/**/*.java`。公开方法数 = 类体内 `public ...(` 的出现次数（近似值）。继承/实现点为初筛，含同名误报（如 docking 的 `Field`、XML 的 `ErrorHandler`），需要人工复核。

---

## 1. 规模

| 包 | 文件 | 行数 | 说明 |
|---|---|---|---|
| `db` | 70 | 22,282 | Table / DBHandle / DBRecord / Field 体系 / Schema / B+ 树节点（节点类多为包内私有） |
| `db.buffers` | 26 | 9,291 | BufferMgr、LocalBufferFile、版本文件、恢复（Recovery）、远程句柄 |
| `db.util` | 1 | 33 | ErrorHandler |
| DB 自带测试 | 22 | 13,406 | 可直接作为 oracle |

### 1.1 公开方法数（按类）

**db**：Table 104、DBHandle 56、DBRecord 35、ObjectStorageAdapterDB 33、ChainedBuffer 28、Field 23（abstract）、Schema 23、BinaryCodedField 20、Buffer 15（interface）、Database 14（abstract）、DBBuffer 14、StringField 14、BinaryField 13、ByteField / IntField / ShortField 13、BooleanField 12、FixedField10 11、LongField 11、FieldIndexTable 10、SparseRecord 10、ConstrainedForwardRecordIterator / KeyToRecordIterator / TranslatedRecordIterator / Transaction 6、ConvertedRecordIterator 5、DBFieldIterator / DBLongIterator / RecordIterator 5（interface）、TerminatedTransactionException 2、DBInitializer 2、DatabaseUtils 1、DBFileListener 1；DBChangeSet / DBListener / RecordTranslator / NoTransactionException / IllegalFieldAccessException / TableStatistics 为纯类型。

包内私有（可以整体替换）：VarKeyRecordNode、FixedKeyRecordNode、IndexField、VarKeyInteriorNode、VarKeyNode、BTreeNode、FixedKeyInteriorNode、FixedKeyVarRecNode、FixedKeyFixedRecNode、LongKeyInteriorNode、VarRecNode、FixedKeyNode、FixedRecNode、LongKeyNode、FixedField、LongKeyRecordNode、FieldKeyNode、LegacyIndexField、PrimitiveField、TableRecord、BinaryDataBuffer、DBParms、DBRollbackException、FieldKeyRecordNode、IndexTable、MasterTable、NodeMgr。

**db.buffers**：LocalBufferFile 51、BufferMgr 47、RemoteManagedBufferFileHandle 29、LocalManagedBufferFile 27、DataBuffer 26、BufferFileHandle 19、RemoteBufferFileHandle 19、BufferFileAdapter 17、ManagedBufferFileHandle 10、ManagedBufferFileAdapter 9、BufferFileBlock 6、ChangeMap 4、BufferFile 2、VersionFileHandler 1；BlockStream / BufferFileManager / InputBlockStream / OutputBlockStream / ManagedBufferFile / ChangeMapFile 为接口或纯类型；包内私有：VersionFile、BufferNode、IndexProvider、RecoveryFile、RecoveryMgr。

---

## 2. 使用方（不含 Framework/DB 自身）

共 **762 个文件** import `db.*`：生产代码 606 个，测试 156 个。

| 模块 | 文件数 |
|---|---|
| Framework/SoftwareModeling（ProgramDB） | 308 |
| Debug/Framework-TraceModeling（Trace DB） | 91 |
| Debug/Debugger | 73 |
| Features/Base | 45 |
| Test/DebuggerIntegrationTest | 44 |
| Debug/ProposedUtils（注解式 ORM：DBCachedObjectStore、SchemaBuilder） | 39 |
| Features/VersionTracking | 25 |
| Framework/FileSystem（PackedDatabase / VersionedDatabase / PrivateDatabase） | 19 |
| Framework/Project | 13 |
| Features/GhidraServer | 11 |
| Features/FunctionID | 9 |
| Features/SystemEmulation | 8 |
| Debug/Debugger-rmi-trace | 6 |
| 其他（Z3、TaintAnalysis、BSim、Lisa、PDB、Sarif、Jython……） | 各 1–4 |

### 2.1 导入频次

全部：`db.*` 242、Transaction 199、DBRecord 134、DBHandle 100、util.ErrorHandler 68、buffers.DataBuffer 31、Field 25、buffers.* 24、RecordIterator 17、buffers.BufferFile 15、Table 12、DBLongIterator 7、DBBuffer 7、ManagedBufferFile 6、LocalManagedBufferFile 6、TerminatedTransactionException 5、DBChangeSet 4、BufferMgr 4……

仅生产代码：`db.*` 224、DBRecord 134、Transaction 93、DBHandle 83、ErrorHandler 59、DataBuffer 29、Field 24、RecordIterator 17、buffers.* 15、DBLongIterator 7、BufferFile 7、Table 6、DBBuffer 6、LocalManagedBufferFile 6。

> `db.*` 通配导入有 242 处，实际用到的类要靠编译器级分析（例如 jdeps 或 javac 的依赖输出）才能精确统计，这是后续待办。

---

## 3. 继承 / 实现点（初筛，需复核）

| 被扩展类型 | 外部扩展者（示例） |
|---|---|
| `DBHandle` | `PackedDBHandle`（FileSystem） |
| `Database` | `PackedDatabase`、`VersionedDatabase`、`PrivateDatabase`（FileSystem） |
| `RecordIterator` / `DBLongIterator` | `AddressKeyRecordIterator`、`AddressKeyIterator`、`AddressIndexKeyIterator`、`QueryRecordIterator`、`EmptyRecordIterator`（SoftwareModeling） |
| `DBChangeSet` | `DomainObjectDBChangeSet`（Project） |
| `Field` / `Schema` | ProposedUtils `SchemaBuilder`、`DBAnnotatedField`、`DBCachedObjectStore(Factory)` |
| `ErrorHandler` | 各类 Adapter / Manager（CodeManager、DataTypeManagerDB、DomainObjectAdapterDB、VTSession、DBTraceManager……；与 XML ErrorHandler 同名，有误报） |
| `BufferFile` 系 | FileSystem / GhidraServer 的版本与远程实现 |

**含义**：`DBHandle`、`Database`、迭代器接口、`DBChangeSet`、`ErrorHandler` 必须保留为**可继承的 Java 类型**，不能改成 final 门面。

---

## 4. 关键发现

1. **ProgramDB 只是用户之一**：Trace / Debugger / ProposedUtils 约 200 个文件，用量和 ProgramDB 相当。换掉存储引擎会同时影响调试器和 VersionTracking；只要 API 保持兼容，它们也能一起获得 Rust 存储。
2. **`db.buffers` 承载共享工程**：版本文件、恢复文件、`RemoteManagedBufferFileHandle`（GhidraServer RMI）都在这一层。
3. **`Transaction` 是使用面最广的 API**：嵌套、终止、`TerminatedTransactionException` 的语义必须完全一致。
4. **`DBRecord` 按字段读写、使用面最大**：适合留在 Java 侧作为值对象，避免每次字段访问都穿过 FFM。

---

## 5. 对第 1 步设计的建议

- **L0：`db.buffers` 块存储 + `.gbf` 读写 → Rust**。接口最窄（块读写、checkpoint、undo、恢复）。Java 保留 `BufferFile` / `BufferMgr` 签名作门面，上层 70 个 `db` 类不动。
- **L1：B+ 树 / Table 引擎 → Rust**。**`change-map` 源留 Java**（DA32：open 周期程序库走 Java）；`Table` 公开 API 做门面，**`DBRecord` 留 Java 侧做值对象**（按字段读写、使用面最大，避免每次字段访问穿 FFM）；边界形状 = **逐条记录级 + 迭代器创建时带回第一页**（DA45 原型实测 124–135 ns/次；**不做批量 ABI**）。
- **远程 / RMI 暂留 Java**，只把其下层的本地文件换成 Rust。
- **验收门禁**：
  1. DB 自带 22 个测试（13.4k 行）全绿；
  2. SoftwareModeling + TraceModeling 中依赖 DB 的测试集全绿；
  3. `.gbf` 双向往返测试（Java 写 / Rust 读，Rust 写 / Java 读）+ 真实工程语料；
  4. 打开真实工程跑 `analyzeHeadless`，导出结果比对；
  5. **无 JFR** 交替跑性能对比，不得出现明显退化（干净基线 42.7 s；**门槛已定：≤+5% ⇒ ≤+2.1 s，导入与打开两周期都测**，见 `MVP-ACCEPTANCE.md` §9 / DA46）。

> **更新（DA65）**：上面第 5 条（`:96`）「**门槛已定：≤+5% ⇒ ≤+2.1 s，导入与打开两周期都测**，
> 见 `MVP-ACCEPTANCE.md` §9 / DA46」中的门槛数值是**旧门禁**，作历史引述保留。现行口径为
> **cycle ≤6.0 s / ≤10 %**（DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D）；
> 旧 ≤+5 % / ≤+2.1 s / 1.745 s 已由 DA65 作废。本条其余要求（**无 JFR** 交替跑、干净基线 42.7 s、
> 导入与打开两周期都测）继续有效，只有门槛数值改以 DA65 为准。

## 6. 待办

- [ ] 用 jdeps / javac 依赖输出，精确统计 `db.*` 通配导入实际用到的类
- [ ] 人工复核第 3 节的继承 / 实现点，剔除同名误报
- [ ] 盘点 Ghidra 仓库外部的扩展（社区插件）对 `db.*` 的依赖，决定兼容等级
- [ ] 列出 `.gbf` 必须读写兼容的结构（头、空闲列表、版本 / 恢复文件、ChangeMap）
