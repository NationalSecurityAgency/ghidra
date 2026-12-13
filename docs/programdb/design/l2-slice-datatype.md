# `LS-5` 切片提案：DataType 域（`program.database.data`）——摸底定稿

> **状态：摸底定稿（2026-12-13），未立项、未开工。** 本文是立项前的摸底底稿，不是片设计。
> 立项时须据本文补齐：契约 §10.x 条款定稿、逐表 digest 差分对、停车条件数值化。
> 摸底事实来源：两路只读子代理盘点（对象面 + 边界面）+ 本文件 §8 的三处补核实测；
> 下文行号为 2026-12-13 当前工作树实测。标注约定同 LS-2 设计稿：`[事实]` / `[推断]` / `[未定]`。
> 登记源头：`docs/programdb/STAGE-INDEX.md:130` 第 4 行（`LS-5` 提案态候选）；
> 补齐路径见 `docs/programdb/decision-log-da120-152-slices.md:1010`（DA148 第四节第一项）。
> 若立项，本文整体转入 `design/l2-slice-datatype-design.md`（命名对齐 `l2-slice-symbol-design.md`），摸底稿保留在原位作证据链。

## 0. 一句话

DataType 域的行**已经在内核表引擎里服务**（长键主表语料中全部 `reader=ok`），所以本片和 LS-3 同型：
不是「把行搬进内核」，而是证明逐表行等价、盘清 datatype_id 边界与 native 行编解码接线、
并为立项定范围（子拆分 a/b/c）。行「已在内核」不等于「行编解码已归内核」——后者须逐表对拍。

## 1. 范围（摸底后口径）

登记口径（`STAGE-INDEX.md:130`）：`program.database.data`（含 `dtarchive` 归属），15 基础 adapter → 18 张 `.gbf` 表；
子拆分：a 脊梁（Composite/Component/`DT_PARENT_CHILD`/Categories/Archive IDs/版本表）、
b 叶类型（Typedef/Pointer/Array/Enum(+Values)/Built-in）、c 签名簇（FuncDef/FuncParam/Calling Conventions），
Settings 待定入 a 或单列；merge/Transformer/IDConverter/Utilities 出片。

**摸底修正一**：物理表实测 19 张（见 §2），不是 18。登记的「18」把哪一张伴随表并入主表未写明，
立项定稿时须改口径或说明合并项。**范围划分不因 19 而变**，只是表计数须更正。

**摸底修正二**：`DataTypeManager`（字符串键版本表，**不是 adapter 直管**，由 `DataTypeManagerDB` 的
`DBStringMap` 管理，`DataTypeManagerDB.java:98-102,477-519`）在登记里归入 a 脊梁「版本表」。
其键型（StringField）决定它不能沿长键行编解码路线走，须单列处置（见 §4）。**[推断] 可与
key=0 的 `Calling Conventions` 一起作为「非长键两表」前置任务**，或出片单立项——立项时裁定。

**代码面** `[事实]`：`database/data/*.java` glob 92 个主源文件 / 28,845 行（登记口径，`STAGE-INDEX.md:130`），
为 LS-2（10,502 行）的 2.3×。dtarchive 归属文件 glob 11 个（`database/dtarchive/`）。
关键类：抽象基类 `DataTypeManagerDB.java:67`；`ProgramBasedDataTypeManagerDB.java:41` → 子类
`ProgramDataTypeManager.java:44`；`ArchiveDataTypeManagerDB.java:42` → `BuiltInDataTypeManagerDB.java:39`、
`FileDataTypeManagerDB.java:33`、`ProjectDataTypeManagerDB.java:38`、`TransientDataTypeManager.java:40`。

## 2. 表清单（语料实测，npp `-noanalysis` 基线）

证据：`docs/programdb/evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39-76`。
主表键除注明外均为 LongField（key=3，8 字节）；字段数 = 最新版 adapter Schema 列数（不含主键列）。
子拆分归属按登记口径；Settings 归属 `[未定]`（a 或单列）。

| 表 | 行数（npp） | 字段 | 归属 | adapter（最新版） |
|---|---:|---|---|---|
| `Built-in datatypes` | 17 | 3（Name, ClassName, CatID） | b | `BuiltinDBAdapterV0.java:35-37` |
| `Categories` | 2 | 2（Name, Parent） | a | `CategoryDBAdapterV0.java:31-33` |
| `Arrays` | 13 | 4（DtId, Dim, ElemLen, Cat） | b | `ArrayDBAdapterV1.java:40-44` |
| `Typedefs` | **0** | 8（DtId, Flags, Name, CatID, SourceArchiveID, UniversalDTID, SourceSyncTime, LastChangeTime） | b | `TypedefDBAdapterV2.java:34-48` |
| `Composite Data Types` | 26 | 13（Name, Comment, Is Union, Category ID, Length, Alignment, Number Of Components, Source Archive ID, Source Data Type ID, Source Sync Time, Last Change Time, Pack, MinAlign） | a | `CompositeDBAdapterV5V6.java:58-65`（ver 6） |
| `Component Data Types` | 197 | 7（ParentId, Offset, DtId, FieldName, Comment, Size, Ordinal） | a | `ComponentDBAdapterV0.java:33-41` |
| `Function Definitions` | **0** | 10（Name, Comment, Category ID, Return Type ID, Flags, Call Conv ID, Source Archive ID, Source Data Type ID, Source Sync Time, Last Change Time） | c | `FunctionDefinitionDBAdapterV2.java:41-46` |
| `Function Parameters` | **0** | 6（ParentId, DtId, Name, Comment, Ordinal, DtLength） | c | `FunctionParameterAdapterV1.java:39-43` |
| `Default Settings` | **0** | 4（AssociationID:long, NameIndex:short, LongValue, StringValue） | `[未定]` | `SettingsDBAdapterV1.java:38-53` |
| `Default Settings Names` | **0** | 1（String，键 Long=序号） | `[未定]` | `SettingsDBAdapterV1.java:70-71` |
| `Pointers` | 3 | 3（DtId, CatID, Length:byte） | b | `PointerDBAdapter.java:33-39`（Schema 在抽象类） |
| `Enumeration Data Types` | 2 | 8（Name, Comment, Category ID, Size, Source Archive ID, Source Data Type ID, Source Sync Time, Last Change Time） | b | `EnumDBAdapterV1.java:43-48` |
| `Enumeration Values` | 53 | 4（Name, Value, EnumID, Comment） | b | `EnumValueDBAdapterV1.java:32-34` |
| `DT_PARENT_CHILD` | 59 | 2（Parent, Child，均 Long） | a | `ParentChildDBAdapterV0.java:36-38,56` |
| `Data Type Archive IDs` | 1 | 5（DomainFileId, Name, Type:byte, LastSync, Dirty:boolean） | a | `SourceArchiveAdapterV0.java:40-43` |
| `Instance Settings` | **0** | 4（同 Default Settings 形状） | `[未定]` | `SettingsDBAdapterV1` 第二实例，`ProgramBasedDataTypeManagerDB.java:44,70-77` |
| `Instance Settings Names` | **0** | 1（同上） | `[未定]` | 同上 |
| `Calling Conventions` | —（普通 reader 不开） | 1（Name:String，Schema 定义 1 列；语料实测 `fields=4` 为含主键列在内的行编码串） | c | `CallingConventionDBAdapterV0.java:43-44`；**键 ByteField（key=0）** |
| `DataTypeManager` | —（普通 reader 不开） | 1（String 值，键名含 `DB Version`/`GHIDRA Version`） | a「版本表」 | `DataTypeManagerDB.java:98-102,477-519`；**键 StringField（key=4），非 adapter 直管** |

- 计数：上表 19 张物理主表（15 adapter 管其中 18 张——Settings 一 adapter 管 4 张主表（含两个 `* Names`
  伴随表），其余 14 个 adapter 各管 1 张；`DataTypeManager` 版本表由 `DBStringMap` 管理、不属 adapter）。
  登记「18 张」与此差 1 张伴随表的口径未写明，立项时更正。
- `reader=unsupported` 两处（登记口径，见 §4）：`Calling Conventions`（key=0，ByteField 单字节键）、
  `DataTypeManager`（key=4，StringField 变长字符串键）。其余 17 张主表 `reader=ok`。
  语料中每表另有一至三张索引 backing table（`key=51`，`reader=unsupported` 快照）；
  LS-4 M1 后 0x33 索引可读（`rust-core-boundary-contract.md:269-272`），但本片判据须以复跑 dbdump 为准（§7）。
- 零行表 6 张：`Typedefs` / `Function Definitions` / `Function Parameters` /
  `Default Settings` / `Default Settings Names` / `Instance Settings` / `Instance Settings Names`
  （实为 7 张，其中三类表两套实例）。空表形状：`root=-1 rows=0`，是空 BTree，不是缺表——
  CREATE 时 `initializeAdapters`（`DataTypeManagerDB.java:279-402`）即为每 adapter 建表，
  写入是惰性的（首次 create 时分配，§5）。

## 3. 代码面（对象面摸底）

15 个基础 adapter（抽象类，均在 `database/data/`，初始化顺序 `DataTypeManagerDB.java:279-402`
`initializeAdapters`，字段声明 `:111-126`）：`CallingConventionDBAdapter`、`BuiltinDBAdapter`、
`CategoryDBAdapter`、`ArrayDBAdapter`、`TypedefDBAdapter`、`CompositeDBAdapter`、`ComponentDBAdapter`、
`FunctionDefinitionDBAdapter`、`FunctionParameterAdapter`、`SettingsDBAdapter`、`PointerDBAdapter`、
`EnumDBAdapter`、`EnumValueDBAdapter`、`ParentChildAdapter`、`SourceArchiveAdapter`。
每类均有版本实现（`ArrayDBAdapterV0/V1`、`CompositeDBAdapterV0/V1/V2V4/V5V6`、`TypedefDBAdapterV0/V1/V2`）
与部分 `NoTable` 只读变体。出片对应文件存在但不在 15 之内：`DataTypeIDConverter.java`、
`DataTypeArchiveTransformer.java`、`DataTypeUtilities.java`、`merge/`（`DataTypeMerger/EnumMerger/StructureMerger/UnionMerger`）。

各 adapter 最新版编解码方法定位（方法起始行号，实测）：

| adapter | create | get | update | remove | 备注 |
|---|---|---|---|---|---|
| `CallingConventionDBAdapterV0` | — | `:171`（名）/`:183`（名册） | — | — | ID 分配与 put 在 `getCallingConventionId:140-168`（put `:162`）；缓存填充 `populateCache:111`；**无 update/delete**（注释 `:51-53`） |
| `BuiltinDBAdapterV0` | `:89` | `:69` | `:79` | `:84` | `getRecords:107` |
| `CategoryDBAdapterV0` | `:92`（createRecord） | `:64` | `:74` | `:102` | 根类别固定 0（见 §6） |
| `ArrayDBAdapterV1` | `:76` | `:91` | `:106` | `:101` | `getRecords:96` |
| `TypedefDBAdapterV2` | `:86` | `:103` | `:113` | `:122` | `getRecords:108` |
| `CompositeDBAdapterV5V6` | `:111` | `:145` | `:155` | `:167` | `getRecords:150` |
| `ComponentDBAdapterV0` | `:77` | `:99` | `:104` | `:109` | 抽象声明 `ComponentDBAdapter.java:71-107` |
| `FunctionDefinitionDBAdapterV2` | `:84` | `:113` | `:118` | `:132` | `getRecords:127` |
| `FunctionParameterAdapterV1` | `:76` | `:91` | `:101` | `:106` | `getRecords:96` |
| `PointerDBAdapterV2` | `:61` | `:72` | `:87` | `:82` | `getRecords:77`；抽象声明 `PointerDBAdapter.java:124-154` |
| `EnumDBAdapterV1` | `:81` | `:99` | `:109` | `:117` | `getRecords:104` |
| `EnumValueDBAdapterV1` | `:66` | `:77` | `:87` | `:82` | `getRecords:97` |
| `ParentChildDBAdapterV0` | `:70` | — | — | `:79`（扫描删） | 无单条 update/getRecord 语义 |
| `SourceArchiveAdapterV0` | `:85` | `:103`（getRecord） | `:118` | `:123`（removeRecord） | `deleteRecord:98`；本地管理器记录 `:78-79`，键 `LOCAL_ARCHIVE_KEY` |
| `SettingsDBAdapterV1` | `createSettingsRecord:96-106` | 按 AssociationID 索引查询 | `updateSettingsRecord:270` 一带 | 按 AssociationID 删 | 名表写 `:187-211`；抽象 API `SettingsDBAdapter.java:161-311`（含 `getRecords(range)`/`delete(range)`） |

## 4. reader 前置（两张非长键表）

`[事实]` LS-4 M1 后 `reader_can_open` 改由 `fieldkey::key_shape` 判定，0x00 与 0x04 已能按原始字节打开
（`rust-core-boundary-contract.md:269-272`），但契约明说「没有进对拍，能读不等于读对了」；
长键行文本解码（`native_reader.rs` dump/rows(long) 路径）仍拒绝非 Long 键。故两表在 LS-5 域行编解码
意义上仍属未接线。**处置建议** `[推断]`：立项前把两表作为内核前置任务（对得上 DA148 第 1010 行
「Calling Conventions/DataTypeManager 两表 reader 支持为内核前置任务」）：
- `Calling Conventions`：ByteField 键（key=0，主键为调用约定 ID，`UNKNOWN=0/DEFAULT=1/FIRST=2`，
  `CallingConventionDBAdapter.java:34-36`），单字节键表读路径 + 无 delete 语义须原样保留；
- `DataTypeManager`：StringField 键（key=4），由 `DBStringMap` 管理、非 adapter 直管——
  是否进本片行编解码、还是仅做 `DB Version`/`GHIDRA Version` 两条记录的读回对拍，须在契约条款里钉死，
  不能默认随脊梁子片「顺带」进来。

## 5. 零行表风险（判据⑤的实质缺口）

`[事实]` 两语料（npp、shell32）`-noanalysis` 基线中 Typedefs/FuncDef/FuncParam/Settings 四类表均为 0 行
且 `root=-1`：Typedefs（`tables.txt:46 rows=0`）、Function Definitions（`:54 root=-1 rows=0`）、
Function Parameters（`:57 root=-1 rows=0`）、Default Settings / Default Settings Names /
Instance Settings / Instance Settings Names（`:59,61,73,75 rows=0`）。同语料中 Built-in(17)/
Categories(2)/Arrays(13)/Composite(26)/Component(197)/Pointers(3)/Enum(2)/Values(53)/ParentChild(59)
均有行，唯四类为 0。

`[推断]`（依据代码，与登记一致）：
1. 非惰性建表、惰性写行——CREATE 时 `initializeAdapters` 即建表，空表 `root=-1 rows=0` 是空 BTree 形状；
2. 导入期不写这四类——基线为 `-noanalysis` 导入；Typedef/FunctionDefinition 数据类型行仅在用户显式
   定义 typedef/函数签名数据类型（及分析期创建签名）时写入，普通程序导入不产生；
   FunctionParameter 行依附于 FunctionDefinition 数据类型而非每函数，故其为 0 与 FuncDef 为 0 同源；
3. Settings 按需写——行与名表索引均在首次 `createSettingsRecord` 时分配写入
   （`SettingsDBAdapterV1.java:96-106,187-211`）；无自定义数据类型设置即零行。
   Instance Settings 仅 ProgramBased 管理器附加创建（`ProgramBasedDataTypeManagerDB.java:70-77`）。

**判据后果（立项必须接受）**：判据⑤「两语料 `-noanalysis` 基线等价」对四类表只能验「空表形状等价
（ver/root=-1/rows=0）」，**不能验行编解码往返**；立项须补含这四类非空行的差分语料或单元级对拍
（合成负载，登记亦要求补逐表 digest 差分对，`decision-log-da120-152-slices.md:1010`）。
分析全开语料下是否仍为 0 `[未知]`，须另跑基线确认（全分析口径按 LS-2 裁定不可判，本片同此）。

## 6. datatype_id 边界（摸底核心裁定）

### 6.1 分配与解析（归 LS-5 内核）

`[事实]` datatype_id 是「种类高位 + 表内记录键」合成的 long，非独立序列：

- 合成：`DataTypeManagerDB.java:3337-3340` `createKey(tableID, tableKey)` = `(long)tableID << 56 | tableKey`；
  种类常量 `:85-94`（`BUILT_IN=0, COMPOSITE=1, COMPONENT=2, ARRAY=3, POINTER=4, TYPEDEF=5,
  FUNCTION_DEF=6, PARAMETER=7, ENUM=8, BITFIELD=9`；BITFIELD 仅编码无表）。
- 解码：同文件 `:2597-2598` `getTableID(dataID) = dataID >> 56`（`DATA_TYPE_KIND_SHIFT=56`，`:96`）。
- 记录键分配 = `Table.getKey()` = maxKey+1（`Ghidra/Framework/DB/src/main/java/db/Table.java:862-869`，
  空表返回 0；键单调递增、删除不回收）。各子表适配器建记录前调用 `createKey(种类, table.getKey())`
  （Array `ArrayDBAdapterV1.java:79`；Builtin `:92,96`；Component `:80`；Composite `:124`；
  Enum `:83-84`；FunctionDefinition `:94-95`；Pointer `:62`；Typedef `:88`）。
  升级路径沿用旧记录键重建（`createRecord(oldRec.getKey())`），不重新分配。
- 哨兵（`DataTypeManager.java:52,57,62`）：`DEFAULT_DATATYPE_ID=0`、`NULL_DATATYPE_ID=-1`、
  `BAD_DATATYPE_ID=-2`。解析端 `DataTypeManagerDB.java:2038-2055` `getDataType(long)`：
  -1→null、0→`DataType.DEFAULT`、-2→`BadDataType`，余者按高位种类分发（BUILT_IN 走 builtin 表、
  BITFIELD 走位域合成、`dtCache` 兜底）。
- 删除/替换对保留键的拒绝：`DataTypeManagerDB.java:2111-2114,2130-2133` 删除时 `id<=0` 直接拒绝
  （BAD 除外 `:2105-2108` 特殊删除）；替换队列 `:1741-1745` `replacedId<=0` 记错误跳过。
- 双向映射：`getID(DataType)`（`:2006-2035`）——位域走 `createKey(BITFIELD,…)`（`:2017`）、
  DB 类型直接返回行键 `dtDb.getKey()`（`:2019-2027`，注释 `:2020-2022` 自认不校验归属）、
  builtin 查 `builtIn2IdMap`（`:2030`）；`getResolvedID`（`:1978-1990`）先 resolve 再取 ID。
- 与 category 两套 ID 空间：Category 用本表裸键、不加种类偏移
  （`CategoryDBAdapterV0.java:88` `table.getKey()`；根类别固定 0，`DataTypeManagerDB.java:83`
  `ROOT_CATEGORY_ID=0`，`:272` 建根）。事件里类别 ID 与 datatype_id 分开发（§6.4）。注意 0 三处同值异义
  （DEFAULT datatype_id / ROOT_CATEGORY_ID / LOCAL_ARCHIVE_KEY），靠上下文区分。
- 潜在碰撞 `[未知]`：BUILT_IN 种类=0 时 `createKey(0, tableKey)=tableKey`，空表首键=0 将与
  DEFAULT(0) 重合——代码上成立，实际 builtin 表是否恒非空未核。立项时须登记或举证排除。

### 6.2 引用面（谁持有 datatype_id 外键，跨片列留原片）

| 持有方 | 列 | 位置 | 处置 |
|---|---|---|---|
| LS-2 `Data` 表 | `DATA_TYPE_ID_COL=0` | `DataDBAdapter.java:40`；读 `CodeManager.java:2640,3055,3390,3678`、写 `DataDBAdapterV0.java:164` | 物理列留 LS-2，只存 long |
| LS-3 `Symbols` 表（稀疏第 7 列） | `V6_SYMBOL_DATATYPE_COL=7` | `SymbolDatabaseAdapterV6.java:50`（V5 同 7、V4 同 7、V3 为 8）；读 `SymbolManager.java:304,352,357,2286`、写 `SymbolDB.java:545,560` | 物理列留 LS-3，只存 long；Function 参数/变量不单独存列、即 Symbols 行 |
| LS-4/Functions 表（返回类型） | `RETURN_DATA_TYPE_ID_COL=0` | `FunctionAdapter.java:37`；读写 `FunctionDB.java:388,395`，替换扫描 `FunctionManagerDB.java:1147,1150` | 物理列留 Functions 表，只存 long |
| LS-5 内部 | Pointer→base `PointerDBAdapter.java:37`；Array→element `ArrayDBAdapter.java:33`；Component→成员 `ComponentDBAdapter.java:35`；Typedef→base `TypedefDBAdapter.java:35`；FunctionDefinition→返回 `FunctionDefinitionDBAdapter.java:51` 一带 | LS-5 本片内引用，归内核 |

- `Instructions` 表的 `proto_id`（`InstDBAdapter.java:41` `PROTO_ID_COL=0`，int 型）指向 `Prototypes`
  表行键（`ProtoDBAdapterV1.java:32,71-75,82-84`），**不是 datatype_id**，留 LS-2 闭环，LS-5 不接管；
  NativeCodeView 平面 proto_id 布局本轮未复核 `[未知]`。
- 遗留面（旧 schema 仍持列，非现行主路径）：`OldFunctionDBAdapter.java:30`、
  `OldStackVariableDBAdapter.java:35-36`、`OldRegisterVariableDBAdapter.java:34-35`（grep 证据）。

### 6.3 替换/删除传播

**替换 = 级联改写外键（全表扫描）+ 删旧建新号流转：**
- 入口 `DataTypeManagerDB.java:1649-1711` `replaceDataType`：目标先克隆（resolve）进管理器
  （`:1663-1676`），再 `replace()`（`:1713-1727`）；替换类型若 `dependsOn` 被替换类型则**拒绝**
  抛 `DataTypeDependencyException`（`:1720-1723`）。
- `replaceQueuedDataTypes`（`:1729-1779`）：先 `replaceUsesInOtherDataTypes`（`:1752`）通知 LS-5 内父类型，
  再建 `Map<Long,Long> 旧ID→新ID`（`:1755`）调抽象钩子 `replaceDataTypesUsed(map)`（`:1759`，声明 `:1785`），
  最后删旧记录（`notify=false`，`:1769`）+ 发替换通知（`:1777`）。
- Program 侧钩子三方委托：`ProgramDataTypeManager.java:255-259` → `CodeManager.replaceDataTypes` +
  `SymbolTable.replaceDataTypes` + `FunctionManager.replaceDataTypes`。Archive 侧为空实现
  （`ArchiveDataTypeManagerDB.java:381-388` 两钩均 no-op，独立 archive 无外部持有方）。
- 三方实现均为全表扫描匹配改写：CodeManager（`CodeManager.java:3385-3405`，逐条发 `CODE_REPLACED`
  `:3396`，两路径均 `cache.invalidate()`）；SymbolManager（`SymbolManager.java:2259-2299`，仅改变量类与
  外部 LABEL 符号 `:2268-2291`；**异常路径不失效** `:2296-2298`）；FunctionManager
  （`FunctionManagerDB.java:1137-1163`，仅改返回类型列、跳 thunk、发 `RETURN_TYPE_CHANGED`、finally 失效）。

**删除 = LS-2 清数据、LS-3/Functions 只失效缓存（悬空列留存）+ LS-5 内级联删父：**
- 队列化删除 `DataTypeManagerDB.java:2142-2167`：先 `notifyDeleted` 级联（`:2149`；实现 `:2332-2355`，
  指针/数组等父类型连带排队、非 DB 类型全量广播 `dataTypeDeleted`），再 `deleteDataTypesUsed(deletedIds)`
  （`:2154`，先于删记录），最后逐 id `deleteDataType(id,true)`（`:2164`）；位域阻塞保留的类型跳删
  （`:2158-2163`）。
- 记录删除 `deleteDataType`（`:2357-2385`）→ `deleteDataTypeRecord`（`:2387-2433`）：按种类删行，
  COMPOSITE 连删组件（`:2401`）、FUNCTION_DEF 连删参数（`:2418`）、统一清 settings（`:2428`），并清
  dtCache/收藏（`:2376-2377`）。
- Program 侧钩子 `ProgramDataTypeManager.java:262-279`：**只有 CodeManager 真处理**——
  `clearData(deletedIds)`（`:272`）全表扫描清命中 Data 记录（`CodeManager.java:2633-2654`，
  逐地址 `clearCodeUnits`；注释 `:267` 自认「应使用替换类型而非清除」TODO 未做）；
  **Symbols 与 Functions 不改列**，仅 `invalidateCache(false)`（`:277-278`，注释 `:263-265` 明说靠
  「检测已删除类型」间接处理、旧 ID 残留可能是问题）→ 删除后两列留悬空 datatype_id，靠读时解析失败兜底
  （兜底表现本轮未追 `[未知]`）。
- LS-5 自有缓存整表失效：`DataTypeManagerDB.java:3279-3299`（清 dtCache/sourceArchive 缓存/builtin
  双向映射/类别缓存/settings/`lazySortedDataTypes`/`enumValueMap`/UniversalID 索引），末尾
  `fireInvalidated()`（`:3295`，实现 `:2068-2072`）。

### 6.4 事件面

事件枚举 13 种（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/util/ProgramEvent.java:96-108`）：
`DATA_TYPE_CATEGORY_ADDED/REMOVED/RENAMED/MOVED`、`DATA_TYPE_ADDED/REMOVED/RENAMED/MOVED/CHANGED/
SETTING_CHANGED/REPLACED`、`SOURCE_ARCHIVE_ADDED/CHANGED`。
Program 侧发出点全在翻译层 `ProgramDataTypeManager.java`：
`DATA_TYPE_SETTING_CHANGED`（`:89` 按地址、`:178-184` 按类型）、`SOURCE_ARCHIVE_CHANGED/ADDED`（`:157-166`）、
`DATA_TYPE_CHANGED`（`:169-175`）、`DATA_TYPE_ADDED`（`:187-190`）、`DATA_TYPE_REPLACED`（`:193-198`）、
`DATA_TYPE_REMOVED`（`:201-207`）、`DATA_TYPE_MOVED`（`:210-214`）、`DATA_TYPE_RENAMED`（`:217-220`）、
类别四事件（`:223-247`）。载荷均为 datatype_id 本地长整型；替换事件额外带旧路径与替换类型对象。
Archive 侧镜像发出点 `ArchiveDataTypeManagerDB.java:310,318,325,333,341,348` 与类别 `:355,362,369,376`
（发往 archive 自身 change 通道）。
非 ProgramEvent 的内部面：`InvalidatedListener`（接口 `InvalidatedListener.java:27`，注册
`DataTypeManagerDB.java:2059-2066`，触发 `:2068-2072`）、`DataTypeManagerChangeListener`
（注册 `DataTypeManager.java:307,313`，实现转发 `DataTypeManagerDB.java:3480-3486`，适配器
`DataTypeManagerChangeListenerHandler.java:34,43,51`）、对象级回调 `dt.notifyDeleted()`（`:2341`）、
`dataTypeDeleted`（`:2351`）、`dataTypeReplaced`（`:1777`）——不经 ProgramEvent，供 LS-5 内父类型联动。

### 6.5 裁定建议（立项时写入契约 §10.x 草案）

1. **datatype_id 的分配与解析归 LS-5 内核；Java 壳只留对象映射与事件翻译。**
   依据：种类偏移编码（`DataTypeManagerDB.java:3337-3340`）与解析分发（`:2038-2055,2597-2598`）是
   LS-5 表结构私有知识；跨片持有方仅作整值比较与搬运（`CodeManager.java:3390-3393`、
   `SymbolManager.java:2286-2289`、`FunctionManagerDB.java:1147-1150` 均不解码高位）。
   接口 `getID/getDataType`（`DataTypeManager.java:276,285`）的对象↔id 映射、缓存（dtCache）与事件发出
   都在 Java 子类，属壳层职责，不必下沉。
2. **跨片引用列留各片物理表，LS-5 只发行值并定义替换契约；编排留 Java 壳的 Program 层。**
   依据：列定义分散在 LS-2/LS-3/Functions 三片，且现行形态已是「LS-5 建映射（`:1755`）→ 钩子
   （`:1785`）→ 壳编排三方（`ProgramDataTypeManager.java:255-259`）→ 各片自扫自改并自失效缓存」。
   若列收口 LS-5，等于把 LS-2/3/4 三表写权吸入 LS-5，破坏既有片界。
3. **删除语义须在 LS-5 设计中新增显式契约，不能沿袭现状的非对称处理。**
   依据：删除时仅 LS-2 清除（`ProgramDataTypeManager.java:272`）、LS-3/Functions 只失效不改列
   （`:277-278`），悬空 id 为代码自认隐患（`:263-265`）。建议钉死：各片删除策略三选一并登记
   （清除 / 置 DEFAULT(0) / 拒绝删除），替换保留全表扫描改写语义，但 SymbolManager 异常路径不失效
   缓存的瑕疵（`SymbolManager.java:2296-2298`）应统一为 finally 失效。
4. **缓存失效分工**：LS-5 内核管自有缓存整表失效（`DataTypeManagerDB.java:3279-3299`）并广播
   `InvalidatedListener`（`:2068-2072`）；跨片缓存各片自理，失效时机由替换/删除契约钉死
   （对齐三方现有 `cache.invalidate()` 位置）。
5. **事件翻译留壳，内核只产结构化变更记录。** 依据：13 类 ProgramEvent 的全部发出点都在两个 Java 子类，
   内核侧只有 `dataTypeAdded/Deleted/Replaced` 回调与两个内部监听器面。建议 LS-5 内核输出
   (kind, datatype_id, 旧id→新id 映射) 变更流，壳翻译为 ProgramEvent；映射形状沿用 `Map<Long,Long>`。
6. **本地 datatype_id 与 UniversalID 双轨并存，跨片列只许存本地 id。**
   本地 archive 键 `LOCAL_ARCHIVE_KEY=0`、`BUILT_IN_ARCHIVE_KEY=1`（`DataTypeManager.java:69-72`）；
   本管理器 UniversalID 取自 DB 数据库 ID（`DataTypeManagerDB.java:853,861`，0→null 表示未升级）；
   创建分发 `createDataType`（`:2695-2754`）：新本地类型 `sourceArchiveIdValue=LOCAL_ARCHIVE_KEY(0)`（`:2705`）、
   无源 archive 时 `UniversalIdGenerator.nextID()` 配新 UniversalID（`:2709`）、外来 archive 时存其
   `SourceArchiveID` 值（`:2711-2713`），写入各子表源列（Enum `:41`、Typedef `:41`、FuncDef `:51` 一带）；
   跨 archive 按 UniversalID 解析（`:3650` `getDataType(SourceArchive, UniversalID)`、`:3656`
   `findDataTypeForID`、`:4551` 双键缓存）。库版本 `DB_VERSION=3`（`:81`）。**禁止跨片列存 UniversalID**；
   内核双轨持有，跨 archive 场景才走 UniversalID。
7. **附带收紧项**：`getID` 对外来 `DataTypeDB` 不校验归属（`DataTypeManagerDB.java:2019-2027`，
   注释 `:2020-2022` 自认存疑）——LS-5 设计宜明确是否保留该宽容语义，并登记 BUILT_IN 种类 0 与
   DEFAULT=0 的合成碰撞风险（`createKey(0,0)=0`）。

### 6.6 消费者面（量级）

`[事实]` 无登记的运行期调用次数数字：`docs/programdb` 内 grep `getDataType(` 与调用计数，未找到
DataTypeManager 查询次数的文档登记（658 命中均为无关噪声）——运行期量级 `[未知]`，立项后若需量化须
运行时插桩。仅两处文档化计量设施：创建侧 trace 钩子
`docs/programdb/evidence/l2-baseline/dtm-trace-hook.patch`（`-Dghidra.dtm.trace`，决策日志
`docs/programdb/decision-log-da064-091-l2-definition.md:891,955` 登记其用于 createStructure 计数）——
量的是**创建**次数，非查询次数。静态入口量级（调用点计数，非运行期频率）：接口面仅
`DataTypeManager.java:276` `getID`、`285` `getDataType(long)`；高频内部消费者实例：
`CodeManager.java:3055,3678`（Data 读路径取类型）、`SymbolManager.java:1479-1480`（符号读路径封装）、
`PcodeDataTypeManager.java:74,850,948,1029,1042,1254`（反编译/pcode 侧大量 `getID` 往返）。
宽泛 grep `getID(` 共 667 命中含大量非 DT 噪声，不可引用为 DTM 量级。

## 7. 验收口径输入（立项定稿前须补）

登记验收口径来源（`STAGE-INDEX.md:130`）：G6 回归护栏（DA65）+ 两语料 `-noanalysis` 基线等价 +
片级停车条件（立项时定稿；§5 前置⑥「未写」）。

摸底补充的判据输入：
- **逐表 digest 差分对**：DA148 要求为 LS-5 补齐（`decision-log-da120-152-slices.md:1010`）；
  19 张主表须逐表建差分对，含两张非长键表（见 §4 前置）与 6 张零行表（须合成负载，见 §5）。
- **复跑 dbdump 取证**：LS-4 M1 后索引 reader 状态已变，登记快照（2026-12-09 `-noanalysis` 基线）须
  以复跑为准（同 LS-8 的处置形态，`STAGE-INDEX.md:133`）。
- **行等价口径**：沿 LS-2 裁定——`.gbf` 逐字节不可判，改语义视图等价（DA27 §4）；
  Data 表引用 datatype 记录键按名字级比较（DA86 口径，契约 §10.2 证据口径第 1 条）。
- **开关与回退**：若行编解码下沉，须独立开关（形态对齐 LS-2 的 `nativeCodeRowCodec`）；
  回退路径自证 = 关开关重跑 `-noanalysis` 基线等价（契约 §10.2 回退条）。
- **停车条件草案**（立项时数值化）：基线任一表行数/内容不等 ⇒ 停；记录键编号随引擎变化 ⇒ 停并按
  DA88 查法定位（`HashMap` 迭代序泄漏）；合成语料出现四类表非空行而差分失败 ⇒ 停；两表非长键 reader
  未就绪 ⇒ 不得扩片。数值阈值的定稿归立项。

## 8. 本次补核实测（证据链）

1. **语料行数原文**：`docs/programdb/evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39-76` 逐行读得
   （§2 表中行数即此）；旧长键 reader 对 `Calling Conventions`（key=0）与 `DataTypeManager`（key=4）
   报 `rows=- reader=unsupported`。
2. **`CompositeDataTypeRow` 全仓零命中**：对 `native/` grep `CompositeDataTypeRow` → No matches found；
   对 `native/ghidra-native/src` 搜 `(?i)composite.*row|datatype.*row|DataTypeRow|gn_.*data_?type`
   → No matches found；全仓仅文档登记命中（`STAGE-INDEX.md:130,203`、
   `decision-log-da120-152-slices.md:992`）。**登记与代码不一致** `[未知]`：登记称「native 仅
   `CompositeDataTypeRow` 接线（`rust-core-boundary-contract.md:271`）」，但当前契约文件第 271 行附近
   为 LS-4 M1 索引表 reader 条款（§10.1 第 6 条），无该符号。
   **结论：以当前代码树为准，Rust 侧未找到 `CompositeDataTypeRow` 任何定义或接线`**；
   立项前须以代码搜索/导出符号清单重新举证（如核查是否存在改名符号或仅在未合并分支）。
3. **三表 schema 原文**（侦察只给字段数，列名本文件补）：
   `CompositeDBAdapterV5V6.java:58-65`（13 列）、`EnumDBAdapterV1.java:43-48`（8 列）、
   `FunctionDefinitionDBAdapterV2.java:41-46`（10 列）——列名见 §2 表。

## 9. 立项前置清单（对登记 §4 第 4 行逐项复核）

| 登记前置 | 现状（摸底后） | 立项动作 |
|---|---|---|
| ① 部分（两表 reader 不支持） | 部分成立：原始字节可打开（LS-4 M1 后），行编解码未接线（§4） | 内核前置任务：两表读路径；或出片单立项裁定 |
| ② DA85 可满足 | 可满足（登记评估） | 立项时复核 |
| ③ DA65 PASS | PASS（登记） | — |
| ④ 部分 | 部分：片设计三类清单 = 本文 §3/§6（本摸底稿）；契约 §10.x 条款**未写**（草案见 §6.5） | 立项时把 §6.5 七条转成契约 §10.3 草案并登记 |
| ⑤ 部分（多数小表 ok，4 类表 0 行） | 属实（§5）：17 张主表 ok（含 6 张零行空表），2 张非长键不可开 | 补逐表 digest 差分对（19 表）+ 四类表合成非空语料 |
| ⑥ 未写 | 未写停车条件（§7 给草案） | 立项时定稿数值化 |

另须处理：登记「18 张表」口径更正为 19（§1 摸底修正一）；「native 仅 `CompositeDataTypeRow` 接线」
登记与代码树不一致（§8-2），立项登记须更正或以导出符号清单举证。

## 10. 明确缺口（摸底未覆盖，立项后须补）

- DataTypeManager 查询的运行期调用次数：无文档登记，本轮未做运行期插桩（§6.6）。
- LS-5 内部 ParentChild 表、位域参数表的精确列行号：前段摘要有计数但本轮未逐行复核 `[未知]`。
- NativeCodeView 平面 proto_id/datatype 布局与 Java 侧一致性：本轮未复核 `[未知]`。
- 删除后悬空 id 在 Symbols/Functions 读路径上的实际兜底表现：未追读 `[未知]`（契约设计须钉，见 §6.5-3）。
- 分析全开语料下四类表行数：未测 `[未知]`（§5）。
- BUILT_IN 种类 0 与 DEFAULT=0 碰撞：实际 builtin 表是否恒非空未核 `[未知]`（§6.1）。
