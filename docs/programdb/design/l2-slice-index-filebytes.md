# `LS-4` 片设计：索引表 + `FileBytes` 行的迁移

**状态**：提案（2026-12-08），**2026-12-09 复核更新**。**未立项** —— 卡在 `STAGE-INDEX.md` §3 六条的
**第 1 条（存储侧先就位）**：本片要读的两类存储对象里，**索引 backing table（key 类型 `0x33`/`0x34`）
内核根本打不开**（见 §8）。2026-12-08 版曾把第 1 条标为 ✔ 并引 `rust-core-boundary-contract.md:132-133`，
**该引证错位**（那两行是 D1 降级与 build-id 文字，不是 `UC-C1` 的完成证据），已在本版改正。
第 5 条（两个大语料 + n≥8 容忍口径）**本轮已满足**，见 §6 与 §9。

**编号**：`LS-4`（`LS-1` = 内存块/mem、`LS-2` = `Listing`/`CodeManager`、`LS-3` = 符号表）。
对应 `STAGE-INDEX.md` §4 第 1 行（索引表 + `FileBytes` 行的迁移）。

**本文不做的事**：不给收益预测。`STAGE-INDEX.md:119` 列的四个分桶（`FileBytes`/`MemoryBlockDB`
字节读 18.50 s、索引迭代器初始化 13.51 s、索引写 5.82 s、索引扫描 4.94 s）与载体槽 1.947 s
是**待验证的候选成本**，不是本片的收益主张；任何收益数字须先过 `GR-C1`/`GR-C3`/`GR-C7`。

---

## 1. 范围（表 + manager/adapter + 调用点）

行数为实测（`Get-Content` 计数，`l2/mem` 工作树）；「本片处置」列已按 2026-12-09 的只读勘定改写
（勘定结论见 §1.1，与 2026-12-08 版的三处差异在此一并改正）。

| 对象 | 位置（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/`） | 行数 | 本片处置 |
|---|---|---|---|
| `Address Map` 表（V1） | `map/AddressMapDBAdapterV1.java` | 191 | 行编解码下沉；Java 只留 `AddressFactory` 语义 |
| `AddressMapDB` | `map/AddressMapDB.java` | 930 | **只下沉「取行 + `recordCount` 观测」**；键算术（`encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/`getKeyRanges`）**整段留 Java**（§3④） |
| `AddressMapDBAdapter` / `V0` / `NoTable` | `map/` | 123 / 136 / 188 | 版本分派留 Java（读旧库时无法回避） |
| `AddressIndexKeyIterator` | `map/AddressIndexKeyIterator.java` | 253 | **M1 主体**：读**调用方表的二级索引 backing table**（key 类型 `0x33`）的索引字段流 |
| `AddressIndexPrimaryKeyIterator` | `map/AddressIndexPrimaryKeyIterator.java` | 231 | **M1 主体**：同一 backing table 的「索引值 → 主键」流 |
| `AddressKeyRecordIterator` | `map/AddressKeyRecordIterator.java` | 413 | **M1 主体**：主表（key 类型 `0x03`）长键范围流 + `firstKeyInRange`/`lastKeyInRange` 探针 |
| `AddressKeyIterator` | `map/AddressKeyIterator.java` | 317 | 同上，但只返回 long 键 |
| `AddressKeyAddressIterator` | `map/AddressKeyAddressIterator.java` | 94 | **不下沉**：纯包装，`next()` = `addrMap.decodeAddress(keyIter.next())`（实测确认不访问 DB） |
| `File Bytes` 表（V0） | `mem/FileBytesAdapterV0.java` | 192 | 行编解码下沉（5 列，实测类型码 `4,3,3,5,5`） |
| `FileBytesAdapter` / `NoTable` | `mem/` | 120 / 51 | 版本分派留 Java |
| `FileBytes` | `mem/FileBytes.java` | 385 | 语义对象留 Java（对外 API 不变） |
| `FileBytesSubMemoryBlock` | `mem/FileBytesSubMemoryBlock.java` | 161 | 读路径已由 `LS-1` `M1b` 覆盖，本片不动 |
| `db.IndexTable` / `db.IndexField` / `db.LegacyIndexField` | `Ghidra/Framework/DB/src/main/java/db/` | — | **读侧不得改语义**；本片只经过 `Table.indexFieldIterator`/`indexKeyIterator` 的既有面（§8-①） |

包级基数（实测，`evidence/l2-code/20261208-scope/` 同源口径）：`program/database/map` 13 文件/3,663 行；
`program/database/mem` 22 文件/7,039 行（其中 `LS-1` 已收口 `MemoryBlockDB` 一侧）。

### 1.1 只读勘定结论（2026-12-09，`l2/mem` @ `f8d496bb73`，未改产品代码）

**① 四个地址迭代器读的不是同一张表。** 这是 2026-12-08 版设计里最容易误读的一点，已逐行核对：

- `AddressIndexKeyIterator`：`table.indexFieldIterator(new LongField(min), new LongField(max), before, indexCol)`
  （`:113-122`，范围来自 `addrMap.getKeyRanges(set, absolute, false)` `:105`），`next()` 返回
  `((LongField) it.next()).getLongValue()`（`:246-249`）⇒ 读**调用方表的二级索引列表值**，
  **不读** `ADDRESS MAP`，**不读**主表记录。
- `AddressIndexPrimaryKeyIterator`：`table.indexKeyIterator(indexCol, new LongField(min), new LongField(max), before)`
  （`:114-121`），`next()`/`previous()` 直接透传（`:232-245`）⇒ 同一 backing table 的**主键流**。
- `AddressKeyRecordIterator` / `AddressKeyIterator`：`table.iterator(min, max, key)`（`:239-246`）/
  `table.longKeyIterator(min, max, key)`（`:167`）⇒ 读**主表**长键范围；空段判定用
  `table.firstKeyInRange/lastKeyInRange`（`:306-327` 等），而这两者由 `supportsKeyRangeProbe()` 门控。
- `AddressKeyAddressIterator`：字段仅 `DBLongIterator keyIter` + `AddressMap addrMap`（`:32-35`），
  `next()` 为 `addrMap.decodeAddress(...)`（`:78`）⇒ 无 DB 访问。

**② `AddressMapDB` 自身不持有 `addresses[]`。** 数组在 adapter 里；`AddressMapDBAdapterV1.readAddresses()`
按 `new Address[table.getRecordCount()]` 建数组（`:65`）后**全表枚举** `table.iterator()`（`:66-87`），
行键即 base index；`getBaseAddresses(forceRead)` 仅在 `forceRead || table.getRecordCount() != addresses.length`
时重读（`:94-99`）。⇒ §4 判据 4 的「缓存语义」实际只需要两个内核能力：**全表行流** + **可观测的
`recordCount`**，不需要把 `addrToIndexMap`/`allKeyRanges` 下沉。

**③ 物理表构成（实测 `dbdump --list`，npp `-noanalysis` 工程，共 100 张表）。**

| key 类型（十进制 / 十六进制，`db/Field.java:63-115` 定义：低半字节=索引列类型，高半字节=主键类型） | 表数 | 内核 reader |
|---|---|---|
| `3` = `0x03` LONG 主键（普通表，含 `ADDRESS MAP`=535、`File Bytes`=534） | 49 | `ok` |
| `51` = `0x33`（LONG 索引列 + LONG 主键） | 37 | **`unsupported`** |
| `52` = `0x34`（STRING 索引列 + LONG 主键） | 8 | **`unsupported`** |
| `54` = `0x36`（BOOLEAN 索引列 + LONG 主键） | 1 | **`unsupported`** |
| `4`（STRING 主键，含 `Program` 本身） | 4 | `unsupported` |
| `0`（`Calling Conventions`） | 1 | `unsupported` |

`reader=unsupported` 的判据是 `native/ghidra-native/src/db/native_reader.rs:125-129`
（`reader_can_open` 要求 `key_type == LONG_TYPE(3)` 且列类型全 ≤ 7）。**51 张表内核打不开，
其中 46 张正是本片 M1 要读的索引 backing table**（`0x33`×37、`0x34`×8、`0x36`×1；后者是
`Range Map - AddressSet - CodeMap`，`fields=` 为空表。举例：`Symbols` 4×`0x33`+2×`0x34`、
`Label History` 1×`0x33`、`Comment History` 1×`0x33`、`Built-in datatypes` 1×`0x33` …）。
另外 5 张打不开的表不是索引表：`Program`/`DataTypeManager`/`Properties`/`Property Table`（`key=4`，
STRING 主键）与 `Calling Conventions`（`key=0`，`root=-1` 未实体化）。**实测对账**：
`reader=ok` 49 张 = `key=3` 全部 49 张；`reader=unsupported` 51 张 = 46 + 5。

**第二语料对账（`shell32.dll`，108 张表，更强）**：`key=3` 53（`ok`）、`0x33` 41、`0x34` 8、`0x36` 1、
`key=4` 4、`key=0` 1 ⇒ `unsupported` **55 张，其中索引表 50 张**。两个语料一致地证明：
**索引 backing table 是打不开的主体**，且随表数增长（`20261209-n8/shell32-n1/tables.txt`）。

**④ 调用点规模（只读统计，`new <迭代器>(` 直写计数）**：全仓（`Ghidra/`+`GPL/`）**172 处 / 33 文件**；
其中 `SoftwareModeling` 内 **150 处 / 31 文件**（main 144、test 6）。Top（`SoftwareModeling` 内）：
`properties/PropertyMapDB.java`（22）、`code/InstDBAdapterV0.java`（12）、`code/InstDBAdapterV1.java`（11）、
`code/DataDBAdapterV0.java`（11）、`code/CommentsDBAdapterV1.java` / `V0.java`（各 8）、
`symbol/SymbolDatabaseAdapterV6.java`（7）、`references/FromAdapterSharedTable.java` /
`ToAdapterSharedTable.java`（各 6）。

## 2. 与 `LS-1` 的边界（避免重复劳动）

- `LS-1` 已收口：`MemoryBlockDB` 的块字节平面、`Memory Blocks`/`Sub Memory Blocks` 两表、
  **`FileBytes` 子块读**（`M1b`，走 original 链）。
- 本片收口：**索引侧**（地址→记录键的扫描与迭代器初始化，含上表 45 张 `0x33`/`0x34`
  backing table 的**读**）与 **`File Bytes` 行**（表的行编解码与 buffer id 链的解析），
  不重复块字节平面。
- 判据不重叠：`LS-1` 的 `served/nativeBytes/覆盖率` 量的是字节读；本片量的是**行数 × 扫描次数**
  与**行摘要**（见 §4）。
- **与 `LS-3` 的边界（新增，勘定后必须写明）**：`LS-3` 的六表摘要只覆盖 **主表**（`key=3`），
  不含任何索引 backing table ⇒ 本片补的 `0x33`/`0x34` reader 对 `LS-3` 同样成立，
  但 `LS-3` 已按「原生索引」登记为 `T2` 前置债务（DA82）。本片**不接管** `LS-3` 的债务，
  只声明：**索引 reader 是两片共用的前置**，谁先做谁登记 ABI，另一方合并时按清单复核。

## 3. 三类清单（按 `STAGE-INDEX.md` §3 第 4 条，字段级）

### ① 必须同片迁的 manager/adapter（B 类）

| 文件 | 本片动作 | 不可拆的理由 |
|---|---|---|
| `map/AddressMapDBAdapterV1.java` | 行编解码（3 列）下沉；`getBaseAddresses`/`setEntries`/`addBaseAddress` 语义留 Java | 与 `AddressMapDB.init` 共享 base index 口径 |
| `map/AddressMapDB.java` | 取行 + `recordCount` 观测下沉 | 与四个迭代器共享**同一份键编码**，拆开会出现两套地址语义 |
| `map/AddressIndexKeyIterator.java` | 范围扫描改 Rust 侧索引字段流 | 原先登记为 `M1` 的性能主体（13.51 s 分桶） |
| `map/AddressIndexPrimaryKeyIterator.java` | 同上（主键流） | 与上一个共享同一 backing table 与 `keyRangeList` 合成 |
| `map/AddressKeyRecordIterator.java` | 取记录下沉，外壳留 Java | 外壳的 `defer/resolve` 与空段判定依赖探针语义 |
| `map/AddressKeyIterator.java` | 键流下沉，外壳留 Java | 同上 |
| `mem/FileBytesAdapterV0.java` | 行编解码（5 列）下沉；`createFileBytes`/`deleteFileBytes`/`refresh` 留 `M2` | 与 `FileBytes` 的 `DBBuffer[]` 视图共享 id 链解析 |
| `db/IndexTable.java`、`db/IndexField.java`、`db/LegacyIndexField.java` | **只读**：内核读索引 backing table 必须与其列/键编码逐字节一致 | 改语义即 P0（新增第二真相） |

**明确不迁**：`AddressKeyAddressIterator`（纯包装）、`AddressMapDBAdapterNoTable`（无物理表）、
`FileBytesAdapterNoTable`（无物理表）。

> **Amended on 2026-12-10**（`DA103`）：上表 `AddressIndexKeyIterator` 行原写「它是 `M1` 的性能主体
> （13.51 s 分桶）」。端到端测量（`evidence/ls4-m1/20261210-index-timing/RESULT.md`）表明 13.51 s 的载体是
> `Symbols#1` 的**反向扫描**（`before=false`），`M1` 服务的无界前向扫描在完整 import/分析周期里
> `servedRows=0`。该行改为「原先登记」，本片范围不变，`M2` 第一项改为接线反向起点。

### ② 事件 / undo 语义面（复用 `LS-1`，不重复取证）

- **复用声明**：`LS-1` 片设计已把事件扇出与记录级回滚取证完（`l2-slice-memory-design.md` §9、
  `l2-slice-memory.md:55`：`program.getCodeManager().memoryChanged` + `setChanged(MEMORY_BYTES_CHANGED)`）。
  本片**直接引用，不另起用例**；新增的只有「本片两表**不发**事件」这条否定断言。
- `FileBytes` 的建/删**不直接 fire 事件**：`FileBytesAdapterV0.createFileBytes/deleteFileBytes` 只改表
  （实测：`createFileBytes` `:76-79`、`deleteFileBytes` 只有 `table.deleteRecord(fileBytes.getId())` `:132-134`）。
- 真正的事件面在 `MemoryMapDB`：`ProgramEvent.MEMORY_BLOCK_ADDED`（`:511`）、`MEMORY_BLOCK_SPLIT`（`:517`）、
  `MEMORY_BLOCK_REMOVED`（`:522`）、`MEMORY_BLOCKS_JOINED`（`:527`/`:539`）、`MEMORY_BLOCK_CHANGED`（`:544`）、
  `MEMORY_BYTES_CHANGED`（`:556`），每条后接 `DomainObjectEvent.RESTORED`。
- **约束**：本片**不改事件面** —— 事件仍由 Java `MemoryMapDB` 发；Rust 侧只回「改了什么」，
  不得自己 fire。这条与 `UC-C3`（checkpoint/undo）已关闭的 DoD 一致（DA84）。
- undo：`File Bytes` 的写入在事务内，回滚后行必须消失（headless 回滚不生效的现象属 host 层，
  `LS-1` 的 D6 用例已覆盖记录级回滚）。

### ③ 记录编码面（`Address`/`DataType` 编进 `db.Record` 的部分）

**`Address Map`（V1，key = "Key"，实测列类型码 `4,2,6`——**只有三列，没有 offset 列**）**

| 列 | 类型 | 语义 | 编码注意 |
|---|---|---|---|
| `Space Name` | `StringField`（4） | 地址空间名 | 已删除空间写成 `Deleted_<name>`，`segment != 0` 时再拼 `_<segment>`；空间对象由 `factory.getAddressSpace(name)` 取 |
| `Segment` | `IntField`（2） | 段号（**不是** offset） | 基址 = `space.getAddressInThisSpaceOnly(((long) segment) << AddressMapDB.ADDR_OFFSET_SIZE)`（`AddressMapDBAdapterV1.java:84-86`） |
| `Deleted` | `BooleanField`（6） | 空间是否已删 | 为真时构造 `TYPE_DELETED` 的 `GenericAddressSpace`（名字 `Deleted_<space>[_<segment>]`），并强制 `segment = 0`（`:73-83`） |

> **行 = 一个基址条目（space+segment），不是一块一行**（2026-12-09 勘定）：`readAddresses()` 按
> `addresses[(int) rec.getKey()] = addr` 填数组（`:86`），`getEntries()` 也按行给 `AddressMapEntry(i, spaceName, segment, deleted)`（`:105-114`）。
> 实测 npp 工程 3 行 = `ram:segment 0`、`ram:0xFFFFFFFE`、`ram:0x7FFFFFFE`，而 `Memory Blocks` 有 8 块 ——
> 二者**不是 1:1**，块地址是按「所属基址条目 + 相对偏移」编码的。

**`File Bytes`（V0，key = "Key"，实测列类型码 `4,3,3,5,5`）**

| 列 | 类型 | 语义 | 编码注意 |
|---|---|---|---|
| `Filename` | `StringField`（4） | 源文件名 | 仅展示用，不参与寻址 |
| `Offset` | `LongField`（3） | 文件内起始偏移 | 与 `Size` 一起界定有效区间 |
| `Size` | `LongField`（3） | 字节数 | 决定链的分块数：`ceil(Size / maxBufSize)` |
| `Chain Buffer IDs` | `BinaryField`（5，`BinaryCodedField(int[])`） | `int[]` 缓冲区 id 链 | 顺序即字节顺序 |
| `Layered Chain Buffer IDs` | `BinaryField`（5，同上） | `int[]` 层化副本 id 链 | 顺序即层号顺序 |

> **改正（2026-12-09，上一版此段结论是错的）**：上一版写「同一份字节写两遍，导入期 `File Bytes`
> 字节写入量 ×2」。**不成立**。`createLayeredBuffers` 逐块调 `handle.createBuffer(buffers[i])`
> （`FileBytesAdapterV0.java:149-153`），而 `createBuffer(DBBuffer)` 建的是**稀疏影子缓冲**
> （`db/DBHandle.java:1046-1050`），并且 `FileBytes.isShadowSparse` 正是用
> `countAllocatedDataNodes() == 0` 判定的（`FileBytes.java:141-149`）；`LS-1` 的实测也确认语料上
> layered 链**已分配数据槽 0/522**（`l2-slice-memory-design.md:113`）。
> 因此层化副本的真实成本是**元数据与节点分配**（每块一个 shadow buffer 的页/表节点），
> **不是字节翻倍**。`M2` 仍要单列这条，但口径改为「节点数与 `dataBufferIdTable` 增长」，不得再写「字节 ×2」。

**本片新增的一条债务（勘定发现，2026-12-09）**：`deleteFileBytes` 只 `table.deleteRecord`
（`:132-139`），**不释放 original 与 layered 两条链的 buffer**（`FileBytes` 侧也没有对偶的
`release`）。这是上游既有行为，不是本片引入；但 `M2` 若把删除下沉到内核，就会把这个泄漏
一并固化进内核语义。记入 `M2` 债务并要求上游取证（`FileBytes.deleteFileBytes` 是否另有
`handle.releaseBuffer` 路径）。在取证前，`M2` 的删除路径**不得下沉**。

## 4. L2 条款四要素（供契约 §10.1 与 `STAGE-INDEX.md` §4 引用）

| 要素 | 本片内容 |
|---|---|
| **范围** | `ADDRESS MAP`（V1）行 + `File Bytes`（V0）行 + 45 张 `0x33`/`0x34` 索引 backing table 的**读**；四个地址迭代器的取数路径。**不含**：块字节平面（`LS-1`）、`Materialize`/`Address` 构造、`addrToIndexMap`/`allKeyRanges` 合成、事件面 |
| **不变量** | ①同一语料双引擎两表摘要逐字节相同；②索引字段流与主键流的**顺序**与 Java `IndexTable` 一致（含 `before/after` 方向与跨 range 切换）；③`getBaseAddresses(forceRead=false)` 的「`recordCount` 变了才重读」语义不变；④两 id 数组保序；⑤索引 backing table 的**行编码零改动**（只读形态） |
| **证据口径** | `-noanalysis` 双引擎 `dbdump --digest`（两语料 × n≥8，本轮已跑）+ 索引流差分 trace（键序列逐条比对，形态同 `consumer-migration-plan.md:334-340` 的 `gn_cursor_*`）+ `servedRows>0` 且 `fallbackWarnings=0` + G6 回归护栏（DA65：cycle ON−OFF ≤6.0 s 且 ≤10 %） |
| **停车条件** | 见 §5（三条，任一命中即停并报数） |

### 4.1 `M1` 只读路径

沿用 `DA67` 的阶段划分（`M1` 只读 → `M2` 写 → `M3` 表所有权）。

- 内容：`AddressIndexKeyIterator`/`AddressIndexPrimaryKeyIterator` 的范围扫描改 Rust 侧索引流；
  `AddressKeyRecordIterator`/`AddressKeyIterator` 的取记录下沉（探针已原生）；
  `AddressMapDB.readAddresses()` 的整表装载改按需；`File Bytes` 行读改 Rust 侧行视图。
- 判据（全部要）：
  1. 开关关 = 纯 Java（同一 jars，只差开关），开关开时 `servedRows > 0` 且 `fallbackWarnings = 0`；
  2. 同一语料双引擎（Java / native）`dbdump --digest` 对 `ADDRESS MAP`、`File Bytes` 两表摘要一致；
  3. G6 回归护栏不退化（DA65 口径：cycle ON−OFF ≤ 6.0 s 且 ≤ 10 %）；
  4. `getBaseAddresses(forceRead=false)` 的缓存语义保持：`recordCount` 变化时必须重读；
  5. **索引流差分**：同一 `AddressSetView` 下，索引字段序列与主键序列逐条相同（新判据，
     因 §1.1 证明 `M1` 的真实成本在索引 backing table，不在两表行读）。
  6. **证据同库**：`dbdump --verify` 的 oracle 首行须记 `bytes`/`fnv`/`sha256`，且与被核库一致；
- 进度（2026-12-10 收口，`LS-4` `M1`）：
  - **判据 1 / 5**：双语料行流差分门禁 `PASS` —— `notepad++.exe` 54 表 / 46 列 / 65,371 行、
    `shell32.dll` 72 表 / 64 列 / 327,515 行，`fallback=0`、`mismatch=0`、`servedRows>0`
    （`evidence/ls4-m1/20261210-index-stream/{npp-m2,shell32-m2}/`）。有界区间（`min`/`max`）与反向起点
    已由内核服务，`D8`（复合键主键分量符号翻转）已兑现（`DA104`）。
  - **判据 2**：双引擎 `dbdump --digest` 两表摘要 17/17 `SAME`（`evidence/l2-mem/20261209-n8/SUMMARY.md`）。
  - **判据 3**：G6 护栏 `PASS` —— 端到端 −1.584 s / −0.68 %（限 6 s / 10 %）。
  - **判据 4**：✅ 2026-12-11 闭（`DA112`）—— `AddressMapBaseAddressCacheTest` 直接驱动生产谓词
    `AddressMapDBAdapterV1.getBaseAddresses`：`recordCount` 0→1→2 每次重读、同数改值不重读、`forceRead=true` 才重读、删除 2→1 重读；
    Java 表层 3 过 1 skip（守卫跳过），内核表层 4/4 过（`BufferMgr.getNativeHandle()!=0` 且 `Table.nativeProjectionHandle()!=0`，
    模块 DLL sha256 `e393163f…`），证据 `evidence/ls4-m1/20261211-criterion4-cache/`。夹具：单 64 位空间 + `DBHandle` 表，未跑导入/分析。
  - **判据 6**：`dbdump --verify` oracle 首行 `bytes`/`fnv`/`sha256` 与被核库同库（`DA102` 第五节）。
  - **不迁移（2026-12-10 定）**：
    - `startField` 位置起点：带 `startField` 的 `Table.indexFieldIterator(min,max,startField,before,col)`
      重载（`Table.java:2084`）**全仓无调用点**（`AddressIndexKeyIterator` 7 处全为 4 参；`Features` 用的是
      `indexFieldIterator(min,max,before,col)` 与 `indexIterator(col,start,end,atStart)`）。保留 Java 回退即可。
    - 变长索引键（`0x34`）：**两侧同拒** —— `FieldIndexTable.java:252-254` 与 `:301-303` 自身抛
      `UnsupportedOperationException("Due to potential truncation issues…")`，`IndexField.java:206-207`
      对变长 `setBinaryData` 也抛。内核若支持即超出 Java 语义，会破坏「两侧同拒」的等价，故不迁。
      门禁里的 8 / 10 列就是这批（`refused=8/10`、`mismatch=0`）。
     跨库对拍一律无效 —— 键含墙钟值的表（`Composite Data Types#8`、`Enumeration Data Types#5`）
     两次导入之间必然不同，`dbdump` 会拒绝而不是报 `FAIL`（`LS-4` M1 Task 8，2026-12-10）。

### 4.2 `M2` 写路径

- 内容：`createFileBytes`/`deleteFileBytes`/`refresh` 的写路径下沉；`ADDRESS MAP` 的新增/删除段。
  **删除路径在 §3③ 的举证完成前不下沉。**
- 判据：写后读回（建 → 读 → 删 → 读，四步双引擎逐字相同）；事件面零改动（§3②）；
  `refresh()` 的「属性变了就 invalidate」语义保持（`FileBytesAdapterV0.refresh` `:100-113`，
  `FileBytes.refresh(record)` 返回 false 的路径）；层化副本成本按**节点分配**记账（§3③）。

### 4.3 `M3` 表所有权

- 内容：两表行归内核，Java 只留语义 manager；`Address` 的构造仍归 Java（`AddressFactory` 依赖）。
- 判据：无 JVM 读库（`dbdump --verify`，DA83 工具）能列出 `ADDRESS MAP`/`File Bytes` 且行数与 Java 一致；
  所有权审计证明无第二写者（沿用 `LS-1` `M3` 口径）。

### 4.3 进度（2026-12-11：`M3` 读侧收口）

- **证据**：`ADDRESS MAP` 17 行、`File Bytes` 1 行，`dbdump --verify` 对 Java oracle `RESULT: PASS`
  （`evidence/ls4-m1/20261211-m3-nojvm/`，oracle 首行记 `bytes`/`fnv`/`sha256`，判据 6 同库）。
- **写者盘点**：两表的写者全部在初始化期（`AddressMapDBAdapterV1.setEntries/addBaseAddress`、
  `FileBytesAdapterV0.createFileBytes/refresh`），`deleteFileBytes` 无生产调用点；运行期只有 `refresh`
  的只读对账（66 次、0 次失效）。表见 `evidence/ls4-m1/20261211-m3-nojvm/report.md` §四。
- **口径裁定**：读归内核 + 写留 Java 且仅初始化期 = `M3` 达标；运行期写路径单列债务（`DA110`）。
- **已闭（2026-12-11）**：`M1` 判据 4 已由 `AddressMapBaseAddressCacheTest` 在内核表层复测通过（`DA112`，
  证据 `evidence/ls4-m1/20261211-criterion4-cache/`）；`M3` 侧只剩运行期写路径一笔债务（`DA109`/`DA110`）。

## 5. 停车条件与回滚开关

- **开关**：`-Dghidra.db.nativeL2IndexRow.enabled`（默认 `false`）。关掉即回纯 Java 语义 + Rust 存储，
  `.gbf` 字节布局不变 —— 这是 DA85 §三第 3 条要求的「关哪个开关回到纯 Java 语义」。
- **停车条件（三条，任一触发即停并报数）**：
  1. `M1` 在两个大语料上都让 G6 回归护栏退化 > 10 % → 停，回滚开关，保留结论。
  2. `ADDRESS MAP` 的 `addresses[]` 缓存语义无法在不改 Java 调用方的前提下保住 → 停，先做缓存面决策。
  3. **索引 backing table 的 reader 无法在不开第二写者的前提下打开（>0 张 `0x33`/`0x34` 表仍
     `unsupported`）→ 停**，先补内核 reader（§8-①）。这是 2026-12-09 替换上一版第 3 条的新条件：
     上一版第 3 条以「层化副本双写」为前提，而该前提已被证伪（§3③）。
     **加注（2026-12-10）**：`0x33`/`0x36` 已是 0 张 `unsupported`（46/46、72/72 表 `reader=ok`）；
     `0x34` 的 8 / 10 列是 **Java 自身拒绝**（`FieldIndexTable.java:252-254`），属「两侧同拒」，
     **不触发**本条 —— 否则本条会把「与 Java 等价」误判成「内核缺口」。
- **不带病推进**：`M1` 判据 2 不成立（摘要不一致）时不得进入 `M2`。

## 6. 前置状态（按 `STAGE-INDEX.md` §3 六条）

| # | 判据 | 状态（2026-12-09） |
|---|---|---|
| 1 | 存储侧先就位（`UC-C1`：`AddressMapDB` + 索引页已在 Rust） | **✘ 不满足**：`l2/mem` 与 master 树上**没有** `native/ghidra-native/src/db/address_map.rs`（只有 `l2/code` 的未合并提交 `b2dae21786`/`f2c5e714f3`）；且 46 张索引 backing table 内核 `reader=unsupported`（§1.1③、§8-①）。上一版引 `rust-core-boundary-contract.md:132-133` 为 ✔ 的依据**错位**——那两行是 D1 降级与 build-id；`AddressMapDB` 在契约里只是 **C1 第二阶段**的条目（`:147-150`），且 §5 表明确 `UC-*` 与 `LS-*` 不可互替（`:167-169`） |
| 2 | L1′ 删除前提 | ✔ 就本片而言 —— 本片**不删** L1 存储层实现，按 DA85 只需「可关开关回退 + `.gbf` 布局不变」 |
| 3 | 门禁有结论（DA65 的 G6 PASS） | ✔，但注意其**不覆盖 import** |
| 4 | 片内三类清单 | ✔ 本文 §3 已按字段级写出（含复用 `LS-1` 事件面与 `LS-3` 边界） |
| 5 | 大语料判据可用（两语料 + n≥8 容忍口径） | **✔ 本轮满足**：`notepad++.exe`（8,546,288 B，n=9）与 `shell32.dll`（8,306,176 B，n=8）双引擎 `-noanalysis` 基线，**17/17 PASS**、两表摘要全 SAME 且零方差，见 §9 与 `evidence/l2-mem/20261209-n8/SUMMARY.md` |
| 6 | 回滚与停车条件 | ✔ 本文 §5（第 3 条本轮已按证伪结果替换） |

**结论**：六条里 **第 1 条 ✘**，按 §3「缺一条就停下报数」本片**不立项**。缺口的补法不是本片自己写
键算术（那是 `UC-C1` 的活，且在另一棵树上），而是**先补两个内核 reader**（§8）——这一步可以
独立立项、独立验收，与本片的业务语义无关。

## 7. 未测 / 未定（不掩盖）

- 四个分桶的归属未验证（是否真落在本片范围，需 `GR-C2` 的「插桩槽名与调用路径归属」检查）。
- **第二个大语料已定**：`shell32.dll`（8,306,176 B，sha256 `896f4aeb5b662316c27d1cbbe11af16fd9d7cbb8b0c92047dd90e9f20e986ce3`）；
  上一版列的 `8,189,472 B` 旧副本作废。
- `refresh()` 在多视图/多事务下的行为未测。
- **索引 backing table 的行编码未做逐字节比对**：目前只知道 46 张索引表「打不开」，不知道打开后
  与 Java `IndexTable` 的列序/键编码是否逐字节一致。这是 §8-① 的验收内容，不是本片的判据。
- **`deleteFileBytes` 是否泄漏 buffer 未取证**（§3③ 债务）。
- **`ADDRESS MAP` 的行数与内存块数不是 1:1（已勘定，2026-12-09）**：npp `-noanalysis` 工程
  `Memory Blocks` 8 行（record key 有空洞，说明有建/删历史），`ADDRESS MAP` **只有 3 行**
  （`ram`、segment `0`/`0xFFFFFFFE`/`0x7FFFFFFE`）。原因见 §3③：v1 表**一块不一行**，
  行是「基址条目（space+segment）」，块地址按基址条目 + 相对偏移编码。
  ⇒ 本片 §4 判据 4 的缓存语义按**基址条目数**（`table.getRecordCount()`）成立，不按块数；
  `getBaseAddresses(forceRead=false)` 重读条件是「条目数变了」，与块数无关。
- **基线摘要覆盖的规模要如实标注**：npp/`shell32` 的 `-noanalysis` 工程里 `ADDRESS MAP` 3 行、
  `File Bytes` 1 行（整份文件一条记录，`size=0x8267f0` = 8,546,288 B），所以「两表摘要 SAME」
  只证明**行编码与大字段（`BinaryCodedField` id 链）的往返一致**，不证明索引扫描规模。
  2026-12-08 的基线覆盖的是更大的表（npp `Data` 45,905 行、`Comments` 4,399 行）。

## 8. 内核缺口（存储侧，供立项 DA 与契约 §10.1 引用）

只列**接口义务**，不写实现方案（契约 §10 的口径）。

| # | 缺口 | 现状（实测） | 最小义务 |
|---|---|---|---|
| ① | **索引 backing table reader**（key 类型 `0x33`/`0x34`/`0x36`） | `native_reader.rs:125-129` 要求 `key_type == 3` ⇒ npp 工程 100 张表里 51 张打不开（其中 46 张是索引表：`0x33`×37、`0x34`×8、`0x36`×1） | 能打开并读这些表：`(indexValue, primaryKey)` 二元组的**双向**有序流；列序与 `db.IndexField`/`LegacyIndexField` 编码逐字节一致 |
| ② | **`recordCount` 观测信号** | `gn_table_get_statistics`（`ghidra_native_db.h:958`）只给 node/buffer 计数，无行数（`record_node_count` 数是叶子数：同一叶子内加/删一行，五个字段全不变）。**✔ 2026-12-09 已补**：新增结构 `gn_table_shape` + 导出 `gn_table_get_shape`（`gn_table_statistics` 逐字节不变，append-only）；行数由**一次叶子全遍历**与既有统计同时给出（`btree/stats.rs` 的 `walk`），每次调用反映已提交状态 | `ADDRESS MAP` 的行数查询，且跨事务可见（`getBaseAddresses(false)` 依赖它）—— 内核侧已满足；Java 侧绑定留到本片 `M1` 立项后（当前无人消费，故不在本提交里加 Java 面） |
| ③ | **已实现但未声明的导出**（原记 3 条） | ~~`gn_table_first_key_in_range`（`ffi_table.rs:1381`）、`gn_table_last_key_in_range`（`:1420`）、`gn_table_iter_open_anchored`（`:1468`）~~ **✔ 2026-12-09 已补**：逐条对账发现共 **12 条**漏声明（上述 3 条 + `gn_bmgr_{get_shared_handles,create_buffer_view,pin_buffer,unpin_buffer}` + `gn_chained_{append,set_size,split,shape,tables}` + `gn_native_ping`），已声明进 `ghidra_native_db.h`（`c4f84e1935`，158→170 条），对账脚本 `docs/programdb/tools/check-header-exports.ps1` 实测 170=170 `RESULT PASS` | 声明进 `ghidra_native_db.h`（否则 Java 侧不能合法使用，`M1` 判据 5 的前置）—— 已满足 |
| ④ | **`ADDRESS MAP` / `File Bytes` 的行原语** | 通用 `gn_table_*` 已够用（read_at/read_window/iter_*），两表 key 类型都是 `0x03` | 无需新增；本片只需按 §3③ 的列编码复用既有面 |

**内核不得**（与契约 §10.1 一致，此处只重申本片新增的两条）：①不得在 Rust 侧复制
`encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/`getKeyRanges` 的地址算术；
②不得为索引流新增「第二写者」形态（索引表仍只由 Java 写，本片只读）。

## 9. 证据索引

| 用途 | 路径 |
|---|---|
| 两语料 × n≥8 双引擎基线（本轮） | `docs/programdb/evidence/l2-mem/20261209-n8/`（`{npp-n1..n9,shell32-n1..n8}/summary.txt`；汇总见同目录 `SUMMARY.md`） |
| 语料实体（本地固定副本，**不入库**） | `docs/programdb/evidence/l2-mem/corpus/notepad++.exe`（8,546,288 B，sha256 `c52c9ed2ec6d0b5b3f243b29f2124f98db56b6ba92bb42a9af2665709464b3cf`）、`docs/programdb/evidence/l2-mem/corpus/shell32.dll`（8,306,176 B，sha256 `896f4aeb5b662316c27d1cbbe11af16fd9d7cbb8b0c92047dd90e9f20e986ce3`）。按 `docs/programdb/evidence/README.md` 的政策，语料是可再生 capture，只提交判断产物；按上面两个 sha256 取回同版本文件即可复现本文件全部数字（实测 2026-12-09：两条 sha256 与 §6 实测一致）。 |
| 表构成（key 类型分布） | `dbdump --list` 原始输出：`20261209-n8/npp-n9/tables.txt`（100 张）、`20261209-n8/shell32-n1/tables.txt`（108 张）；分布见 §1.1③ |
| 迭代器/`AddressMapDB` 只读勘定 | 本文件 §1.1（行号即证据；只读，未改产品代码） |
| 片范围同源基数 | `docs/programdb/evidence/l2-code/20261208-scope/` |
| `LS-4` M1 oracle（已绑定库指纹） | `docs/programdb/evidence/ls4-m1/20261210-rawkey-oracle-provenance/` |
| `LS-4` M1 oracle（首轮，未绑指纹，仅对该库有效） | `docs/programdb/evidence/ls4-m1/20261209-rawkey-oracle/` |
