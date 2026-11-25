# Ghidra ProgramDB .gpr 磁盘格式调研（DB_VERSION=34）

> 调研范围：`D:\prog\github\ghidra` 源码只读；目标：评估用 Rust 字节级复刻的可行性。

## 概览

- `.gpr` 是 Ghidra 项目导出的 Program 容器；内容本质为 Ghidra 自定义 database 的 buffer file（`.gbf`）经打包后的文件。底层文件布局由 `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java` 定义；ProgramDB 自身版本是单独的语义层属性值，不是物理文件头版本。
- 物理层文件头魔数 `0x2f30312c34292c2aL`，另有块级 `DataBuffer.FORMAT_VERSION=0xEA`；语义层 `ProgramDB.DB_VERSION=34` 存在属性表键 `DB Version` 中。
- 结论：读取固定布局（头、块、参数、表/记录页）可行，但写入需要重现 BTree/索引/参数与 Java `DataOutput` 的细节，难度显著更高。

## 1 文件格式入口

- 术语澄清：`ProjectLocator.java:35-36` 中 `.gpr` 是 **Ghidra project marker file**（项目定位标记），`.rep` 是项目数据目录；导出的 Program 内容存放在 `<proj>.rep/idata/.../~00000000.db/db.1.gbf` 这样的 buffer file 中（真实样本：`C:\Users\qiang\AppData\Local\Temp\e2e-proj9\Golden9.rep\idata\00\~00000000.db\db.1.gbf`，3,080,192 字节）。样本前 64 字节 `2f 30 31 2c 34 29 2c 2a a9 df c2 d7 75 06 2c 90 00 00 00 01 00 00 40 00 ff ff ff ff...`，与源码常量/头布局吻合：magic(8) + fileId(8) + formatVersion=1 + blockSize=0x4000(16384) + firstFree=-1。
- 物理魔数源码唯一入口：`LocalBufferFile.java:36` `MAGIC_NUMBER = 0x2f30312c34292c2aL`；Java big-endian 写为 `/01,4),*`，与样本一致；写点 `LocalBufferFile.java:518` `raf.writeLong(MAGIC_NUMBER)`，校验读点 `LocalBufferFile.java:458-461`。
- `LocalBufferFile.java:38` `.gbf` 是 buffer file 扩展名；打包/归档由项目存储层负责，ProgramDB 直接持有 `DBHandle` 而非单个 `.gpr` 文件。
- `BufferMgr.java:38-46`（用户给定锚点）默认 buffer=16 KiB / cache=4 MiB；样本 blockSize=0x4000 与默认一致。

## 2 文件头与版本

- `LocalBufferFile.java:36`：`MAGIC_NUMBER = 0x2f30312c34292c2aL`；`:38` 扩展名 `.gbf`；`:45-46` 块大小范围 512–`DataBuffer.MAX_BUFFER_SIZE`。
- `LocalBufferFile.java:62-87` 文件头 v1 布局：offset 0 起依次 magic(8)、fileId(8)、headerFormatVersion(4)=1、blockSize(4)、firstFreeBufferIndex(4)、user parm count(4)，随后参数（nameLen:4，UTF-8 name，value:4）；第 0 块保留给头，用户 buffer 从第 1 块起；每个用户块前缀 1 byte flags + 4 byte DataBuffer ID/next-free，buffer 数据容量 = blockSize-5。
- `LocalBufferFile.java:453-495` 读取头时校验 magic/headerFormatVersion/blockSize，并要求 file length % blockSize==0；`bufferCount = len/blockSize - 1`；参数区逐一读取。
- `LocalBufferFile.java:502-519` 写头与读头对称：先输出 free list，再写 magic/fileId 等。

（§2 完）

- 块内布局沿用 §2：`DataBuffer` 的字节体是 `byte[] data`（`DataBuffer.java:61`），另有 `id`（`:59`）、`dirty`（`:62`）、`empty`（`:63`）三个元状态；读取入口 `DataBuffer.java:158` `get(...)` 按块内偏移取字节。块首 5 字节（flags:1 + ID/next-free:4）由 `LocalBufferFile` 维护，数据区容量 `blockSize-5`。
- 字段编码由抽象基类 `db/Field.java:55` 定义，关键 API：`:170` `getLongValue`、`:269` `getBinaryData`、`:279` `setBinaryData`、`:313` `isVariableLength`（变长字段需长度前缀，前缀宽度未完全核实）。
- 字段子类（定长/变长二分）：`FixedField.java:29`（abstract，定长）、`PrimitiveField.java:25`（abstract，基本类型）、`BinaryField.java:27`、`BinaryCodedField.java:33`、`StringField.java:28`（final，变长字符串）、`IndexField.java:28`（B+ 树键引用字段）。
- 记录结构 `db/DBRecord.java:28`：`(schema, key, fieldValues)` 三元组 + `:37` `dirty`；即"模式 + 键 + 按 schema 顺序排列的 Field 数组"，记录本身不自带长度，由 schema 推导（变长字段除外）。

## 4 索引与 BTree

- 索引即 **B+ 树，节点就是一个 buffer**：`db/BTreeNode.java:33` 定义接口，`:38` `getBufferId`、`:43` `getBuffer`（节点内容与 buffer 一一对应）、`:62` `getKeyField`（键是 `Field` 对象而非裸字节）、`:87` `getBufferReferences`（子节点引用）、`:97` `isConsistent`（一致性自检）。
- 节点分配/读写由 `db/NodeMgr.java:52` 统一管理，`:144-192` 为节点申请、读取与释放路径；节点分裂/合并的具体实现落在 `NodeMgr`/`IndexTable`（未完全核实到行）。
- 索引表类型：`db/FieldIndexTable.java:27` `extends IndexTable`，即"按字段建索引"的通用实现；主键索引与二级索引共用同一 B+ 树机制。
- 写入路径 `db/Table.java:941-952` `putRecord`：`synchronized(db)` → `checkTransaction` → 委托 B+ 树插入，说明并发与事务在表级别串行化，B+ 树本身不做锁。

## 5 压缩与校验

- 压缩在 **Java 序列化层**，不在文件格式层：`DataBuffer.java:28` `implements Buffer, Externalizable`，`:32-33` `COMPRESSED_SERIAL_OUTPUT_PROPERTY = "db.buffers.DataBuffer.compressedOutput"`，`:35-36` 默认 `true`，`:38-45` 可运行时开关；`:56` 注释明确"custom serialization methods at bottom which implement compression"。即压缩只影响 `DataBuffer` 被 Java 序列化（如版本文件/归档传输）时的字节流，`.gbf` 块内数据是原始字节。
- 相关容量约束：`:47` `FORMAT_VERSION = 0xEA`、`:50` `MAX_BUFFER_SIZE = 65536`、`:53` `MAX_COMPRESSED_BUFFER_SIZE = MAX_BUFFER_SIZE + 1024`（压缩后上限 66560）。
- **文件头无 checksum**：`LocalBufferFile.java:453-495` 读头只校验 magic / headerFormatVersion / blockSize / `file length % blockSize == 0`，`:458-461` 为校验读点；全文件无 CRC/哈希字段。
- 容错/恢复不靠校验和，而靠 `db/buffers/RecoveryMgr.java:31`（恢复管理器）+ `db/buffers/VersionFile.java:32` / `VersionFileHandler.java:33`（版本文件），即"事务日志式"恢复而非"校验和式"检测（未完全核实 VersionFile 的具体记录格式）。

## 6 可复刻难度

- **读取（只读复刻）：可行。** 布局固定且全 big-endian：头（§2，`LocalBufferFile.java:62-87`）+ 块（5 字节前缀 + `blockSize-5` 数据）+ 参数区 + 记录页；字段解码靠 schema 顺序 + `Field` 子类（§3），无需理解 B+ 树即可顺序扫描。**量级估计：约 1,000–1,800 行 Rust**（含头/块/参数/字段/记录解码与错误处理），此为粗估。
- **写入（读写复刻）：难。** 必须复刻三块：① B+ 树分裂/合并与 `NodeMgr` 节点分配（`NodeMgr.java:52`、`:144-192`）；② Java `DataOutput` 字节级编码（`writeLong`/`writeInt` 定长 + UTF 风格字符串 + 变长 `Field` 长度前缀，`Field.java:269/279/313`）；③ 事务/恢复语义（`Table.java:941-952` `synchronized(db)` + `checkTransaction`，`RecoveryMgr.java:31`）。**量级估计：约 6,000–10,000 行 Rust**，且需大量样本对拍验证；此为粗估。
- 主要不确定性：变长字段长度前缀宽度、`IndexField` 键编码、B+ 树节点分裂阈值——三者均"未完全核实"，是写入复刻的前置调研项。

## 7 file:line 证据表

| 结论 | 证据（file:line） |
|---|---|
| 物理魔数 `0x2f30312c34292c2aL` | `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java:36`；写 `:518`；校验读 `:458-461` |
| `.gbf` 扩展名 / 块大小范围 512–65536 | `LocalBufferFile.java:38`、`:45-46` |
| 文件头 v1 布局（magic8+fileId8+ver4+blockSize4+firstFree4+parmCnt4+参数区） | `LocalBufferFile.java:62-87`；读 `:453-495`；写 `:502-519` |
| 块前缀 1B flags + 4B ID/next-free，数据容量 `blockSize-5` | `LocalBufferFile.java:62-87`（§2 已述） |
| `DataBuffer` 为 `Externalizable`，负载 `byte[] data`，`get(...)` 按偏移读 | `db/buffers/DataBuffer.java:28`、`:61`、`:158` |
| 压缩属 Java 序列化层（属性默认开） | `DataBuffer.java:32-36`、`:38-45`、`:56` 注释 |
| 容量常量 `0xEA` / 65536 / 压缩上限 66560 | `DataBuffer.java:47`、`:50`、`:53` |
| 字段抽象基类与变长判定 | `db/Field.java:55`、`:170`、`:269`、`:279`、`:313` |
| 字段子类（定长/变长） | `db/FixedField.java:29`、`db/PrimitiveField.java:25`、`db/BinaryField.java:27`、`db/BinaryCodedField.java:33`、`db/StringField.java:28`、`db/IndexField.java:28` |
| 记录 = (schema, key, fieldValues) + dirty | `db/DBRecord.java:28`、`:37` |
| B+ 树节点即 buffer | `db/BTreeNode.java:33`、`:38`、`:43`、`:62`、`:87`、`:97` |
| 节点分配/读写 | `db/NodeMgr.java:52`、`:144-192` |
| 字段索引表 | `db/FieldIndexTable.java:27`（`extends IndexTable`） |
| 记录插入串行化 + 事务检查 | `db/Table.java:941-952` |
| 无 checksum，靠 RecoveryMgr/VersionFile 恢复 | `LocalBufferFile.java:453-495`；`db/buffers/RecoveryMgr.java:31`；`db/buffers/VersionFile.java:32`；`VersionFileHandler.java:33` |
