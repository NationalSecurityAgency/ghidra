# LS-3 片设计：`SymbolTable` / `SymbolManager`（立项提案）

> 依据：DA64（L2 = 业务域纵向迁移）、DA67（LS 编号与片内 M1/M2/M3）、DA79（`LS-1` 完成）、DA81（全领域表清单与选片）。
> 前置实测见 `docs/programdb/evidence/l1-tables/20261208-0148-table-report-analysis/analysis.md`。
> **状态：提案**。`M1` 未开工；本文的「待勘定」§8 六项回答完之前不得写代码。

## 0 一句话

符号域的存储表**已经由内核服务**（实测 `Symbols` 27,044 行、`Label History` 29,313 行等全部 `engine=native`），
所以本片不是「把行搬进内核」，而是：证明这些行与 Java 逐行等价、把 `SymbolManager` 的**对象身份缓存**（`DbCache`）这条所有权边角收口、并留下「无 JVM 可读」的证据。

## 1 范围

**表**（行数取自 2026-12-08 全分析清单）：

| 表 | 行数 | 字段 | 归属代码 |
|---|---|---|---|
| `Symbols` | 27,044 | 15 | `SymbolDatabaseAdapterV6`（`SYMBOL_TABLE_NAME`，`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/symbol/SymbolDatabaseAdapter.java:38`） |
| `Label History` | 29,313 | 5 | `LabelHistoryAdapter`（`LABEL_HISTORY_TABLE_NAME`，`.../LabelHistoryAdapter.java:34`） |
| `Range Map - SCOPE ADDRESSES` | 9,037 | 2 | `NamespaceManager` 的 `RangeMap`（`NAMESPACE_MAP_NAME = "SCOPE ADDRESSES"`，`.../NamespaceManager.java:43`） |
| `Variable Storage` | 162 | 2 | `VariableStorageDBAdapter`（`VARIABLE_STORAGE_TABLE_NAME`，`.../VariableStorageDBAdapter.java:28`） |
| `Equates` | 0 | 2 | 均衡表（语料中为空，需合成负载） |
| `Equate References` | 0 | 4 | `EquateRefDBAdapter`（`EQUATE_REFS_TABLE_NAME`，`.../EquateRefDBAdapter.java:36`） |

**代码面**（本片要碰的 Java 边角）：

- `SymbolManager`：`DbCache<SymbolDB> cache`（`SymbolManager.java:68`，容量 100，`:106` `new DbCache<>(new SymbolFactory(), lock, 100)`）、
  `SymbolDatabaseAdapter adapter`（`:65`）、`LabelHistoryAdapter historyAdapter`（`:66`）、`List<LibrarySymbol> libSymbolList`（`:75`）。
  缓存入口/出口：`:679 cache.delete(id)`、`:720 getCachedInstance(symbolID)`、`:730`/`:748 cache.add`、`:740 getRaw(symbolID)`、`:848`/`:946 getCachedInstance(record)`。
- `NamespaceManager` / `NamespaceDB`：命名空间树，挂在 `db.RangeMap` 上。
- `VariableStorageManager` / `VariableStorageDBAdapter`：函数变量的存储描述（与函数域交界，**本片只读不迁**）。
- `EquateManager` / `EquateDBAdapter`。

**消费者**：待勘定（§8 第 1 项）。

## 2 为什么是它，而不是 `Listing`（`LS-2`）或 data 域

- `STAGE-INDEX.md` §4 第 3 行已把「指令流水线 / `Listing` + `CodeManager`」判为**下策**：重依赖、`CodeManager`/`InstructionDB` 的代码量与依赖面「尚未盘点」，且它正是 `DecompilerSwitchAnalyzer` 竞态的作用面——在最不可靠的判据上做最重的迁移。
- data 域的 datatype 图与四指纹（instructions / functions / symbols / references）耦合最深，改动会同时踩多个域的指纹判据，回滚成本最高。
- 符号域按 §4 第 2 行「`program/database` 域纵向片」的标准看，边界相对可界定：**一张主表 + 一张历史表 + 一个名字空间 RangeMap**，
  且 `LS-1` 留下的两件工具（D7 trace、无 JVM reader）可以直接复用——这正是「先做已经盘点得清、且能复用证据工具的片」这条规则的落点。

## 3 前置（逐条判定）

| # | 前置 | 状态 |
|---|---|---|
| 1 | `LS-1` 的 `M3` 完成（表行等价判据的方法已跑通） | ✔ DA79 |
| 2 | `UC-C3`（checkpoint/undo）/`UC-C4`（恢复）已在 Rust | ✔ DoD 已关闭（DA84，2026-12-08；功能/语义/一致性，性能护栏未单独取证） |
| 3 | D7 事件 trace 可用，且抓点在两引擎共用层（`db/Table`） | ✔ DA76（`3f59f73d11`） |
| 4 | 「无 JVM 读库」工具可复用 | ✔ DA81（`native_reader` + `dbdump`） |
| 5 | **消费者契约面清单**（谁调用 `SymbolManager` 的哪些方法、各多少次） | ✔ 2026-12-08 实测（§9.7） |
| 6 | 契约里的 L2 条款（本文 §7 提出一行 LS-3 登记） | ✘ 立项时写入 |
| 7 | **记录编码面清单**（`Symbols` 15 个字段里哪些是稀疏列、`RBTree`/`RangeMap` 节点的编码） | ✘ M1 第一件事 |

## 4 三个阶段（2026-12-08 收缩后）

原计划把本片写成「`M1` 取数下沉 → `M2` 写路径 → `M3` 所有权」。实测推翻了这个前提：
`Symbols` / `Label History` 的行**本来已由内核表引擎服务**（ON 腿 `engine=native`，两引擎行摘要逐字节相同，§9.9），
而符号路径只占已采样 CPU 的 **8.1%**、其中索引 **4.1%**（§9.11）。所以本片收缩成「证据收口 + 债务记账」。

**`M1` 证据（完成，2026-12-08）**
- 消费者清单（§9.7）、表结构/稀疏编码（§9.1、§9.8）、缓存失效面（§9.3）、历史写入点（§9.4）、区间表（§9.5）。
- 两引擎行等价骨架（§9.9，`SymbolTraceDriver` + 摘要）。
- 跨引擎读回**已完成**（证据 `evidence/l1-mem/20261208-symbol-xread/analysis.md`）：
  Java 引擎写出的库与 Native 引擎写出的库，分别被 Java 引擎、Native 引擎、无 JVM 的 `dbdump` 读回，
  `Symbols` 五次观测的行数与 `keyfnv`/`bodyfnv` 全部相同（11484 / `cf857e6e0f3ff0ed` / `ad6b9c7ab1379089`，双向）；
  `Label History` 只在两个库之间因 `Date`/`User` 列不同而不同（§9.9 已登记的口径）。
- 热查询覆盖：由消费者清单（§9.7）与 JFR 采样（§9.11）共同给出——前三条入口合计占符号调用的 84%，没有未被计数的热路径。
- 方法学限制（本片的高级证据都受它约束）：headless 跑脚本**不会**把改动落盘，
  脚本里调用 `currentProgram.save(...)` 抛 `ghidra.util.ReadOnlyException: File is read-only`
  （`Ghidra/Framework/Project/src/main/java/ghidra/framework/model/DomainObject.java:155`），
  所以跨引擎读回只能用「导入本身就落盘」的库。

**`M2` 写语义与口径（薄，已完成 2026-12-08）**
- 符号写入本就落在 `db.Table.putRecord`/`deleteRecord`（内核），不新增写 FFI。
- 写后读回已钉住（证据 `evidence/l1-mem/20261208-symbol-raw/README.md`）：`SymbolTraceDriver` 加了四条读回断言
  （改名后新名命中 1、旧名命中 0、被删符号的地址上 0 个符号、主符号名是改后的），
  两引擎输出逐字相同，`Symbols` 摘要同为 11487 / `655ed9c8e4bb3fe9`。
- `Label History` 的 `User`/`Date` 两列已在摘要里排除（只取前 3 列），跨运行比较可用。
- 顺带查清一条 harness 事实：headless 脚本里 `program.endTransaction(id, false)` 的写入**在脚本内仍可见**，
  因为脚本自己的事务是内层，外层由 `GhidraScript.executeNormal()` 的 `start()`/`finally end(true)` 持有
  （`Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java:457-466`），
  真正的回滚按 `DomainObject` 契约延迟到最外层事务结束。已用两份证据钉死：
  JUnit `Ghidra/Features/Base/src/test/java/ghidra/program/model/symbol/SymbolTransactionRollbackTest.java`
  两引擎各 2/0（单事务回滚后标签消失；嵌套事务外层仍开时暂留、外层结束后消失），
  以及 headless 两个连续脚本（`evidence/l1-mem/20261208-symbol-raw/rollback-probe-two-scripts.txt`，
  native 复跑 `rollback-probe-native-two-scripts.txt`：
  `afterAbort=1 total=11485` → `afterScriptEnd byName=0 total=11484`）。
  所以本片证据不依赖脚本回滚，`SymbolTraceDriver` 里那个「回滚事务」两边同样留下 1 条。

**`M3` 债务收口（不再做原生索引）**
- 原生索引**不作为性能项**，登记为 `T2` 前置（§9.10、§9.11）；本片只记账、不实现。
- 同样登记为 `T2` 前置：`C2-b` 记录号计数器（`master` 表迁移 + 计数器下沉）、`UC-C5` 复合键。
- 本片出口不再要求「无 JVM 读库」之外的引擎改动——那条证据已由 `dbdump` 给出（§9.8）。

**`M3` 收口记录（2026-12-11，`DA111`）**
- 债务登记完成，无代码改动：原生索引 / `C2-b` 记录号计数器 / `UC-C5` 复合键 三笔均挂 `T2` 前置。
- 出口按 `DA110` 口径（读归内核）成立；判据 1–5 的证据见本文件 §8/§9 与 `DA82`，本轮未重测。
- 剩余：三笔 `T2` 前置，在阶段 B 门槛清单里统一复核。

## 5 退出判据（沿用 `LS-1` 的五条，主语换成本片）

1. D7 trace 在 `Symbols` / `Label History` 上有确定性驱动，两引擎 116 行级别的 trace 逐字节相同。
2. 记录级差分 JUnit 全绿，含删除不复用键号、迭代器失效、回滚后可复用键号三条。
3. 两引擎存盘文件互相读回相等（`LS-1` 的 `testEitherEngineReadsTheOthersFile` 同款）。
4. **无 JVM 读 `Symbols` 与 `Label History` 的行**与 Java oracle 逐字节相同。
5. `:SoftwareModeling:test` 与 `:DB:test` 非退化（当前基线：`1077 / 3 failures / 3 skipped` 与 `494 / 0 / 10`，三条失败是既有 Sleigh 三连）。

## 6 已知风险（都要在 M1 里先量出来，不许边写边发现）

1. **`DbCache` 的对象同一性**：Java 侧到处按 `Symbol` 对象引用比较（`getSymbol(id)` 返回**同一个实例**）。
   若行由内核读、实例由 Java 缓存造，身份仍归 Java——与 `MemoryMapDB.nameBlockMap`（`LS-1` §11.7 审计结论）同类。
   本片必须在 M1 写清「谁依赖同一性」（`SymbolDB.equals/hashCode`、`SymbolTable` 的索引、`Listing` 的 label 查询），再决定 M3 的收口方式。
2. ~~**`Range Map - SCOPE ADDRESSES` 不是普通表**~~ **已纠正（§9.5）**：它是一张普通长键表（`Range Map - <name>`，`[To, Value]` 两个 `LongField`）+ **Java 侧 Value 索引**；风险不在行格式，在画区间算法与那条索引。
3. **符号与引用/代码交界**：符号地址存在 `AddressMap`（`AddressMapDB`），改名会写信 `Label History`，删符号会牵动引用。
   本片**不扩到引用域**（那是 `LS-2` 的邻居），交界处只钉「符号侧该写什么」。
4. **`Equates` / `Equate References` 在语料里是 0 行**：差分必须靠合成负载，不能靠语料——0 行对 0 行的比较是假通过（`LS-1` 第 4 项踩过这个坑）。

## 7 本提案要求的三处登记

1. `STAGE-INDEX.md` §4.1：`LS-3` 由「候选，未立项」改为「**立项（提案）**」，并补范围、前置、验收口径来源三列。
2. `rust-core-boundary-contract.md` §5：新增 `LS-3` 一行（状态：提案；不变量：符号 id ↔ 行 key 的对应、`DbCache` 失效时机、`Label History` 的写入时机）。
3. `design/rust-engine-roadmap.md` 阶段 A 行：下一片 = `LS-3`（`LS-2` 保持候选，理由见 §2）。

## 8 待勘定（M1 开工前必须回答，按此顺序）

0. **（2026-12-08 由第 6 项前置，理由见 DA82）稀疏列「空值」的线上形状**：`Symbols` 的 10 个稀疏列（5–14）在行体里只写有值的项（`db/DBRecordCodec.java:88-110`），而 Java 侧 `getBinaryData(i)` 对空稀疏列返回零值/null 形态；两边摘要因此不同。先对照 `db/DBRecordCodec.java` 与 `db/SparseRecord` 钉死编码，否则符号域的行差分永远差一口气。
1. ~~谁调用 `SymbolManager` 的哪些方法、各多少次~~ **已答（§9.7，2026-12-08 实测）**：合计 1,201,477 次，
   热路径是 `getSymbol(long)` 42.8 万、`getPrimarySymbol(Address)` 39.4 万、`getSymbols(Namespace)` 19.8 万。
2. ~~`Symbols` 表的 15 个字段清单与稀疏列分布；`RBTree`/`RangeMap` 节点编码~~ **已答（§9.1 + §9.5）**：字段/稀疏分布见 §9.1；符号包不使用 RBTree（grep 0 命中），RangeMap 是普通长键表（§9.5）。
3. ~~`DbCache` 的失效路径全清单~~ **已答（§9.3）**：29 处 `cache.*` 站点、失效触发与事件扇出顺序已列表。
4. ~~`LabelHistoryAdapter` 在哪些操作里被写入、写什么~~ **已答（§9.4）**：唯一写入点 `createLabelHistoryRecord`，改名时写「old to new」。
5. ~~`NamespaceDB` 的 RangeMap 表结构与缓存~~ **已答（§9.5）**：普通长键表 `[To, Value]` + Java Value 索引。
6. ~~测试面：symbol 包现有测试只有 `LibraryUpdaterTest` 一个文件，M1 必须同时补符号域的差分测试骨架~~ **已答（§9.9）**：headless 驱动 + 两引擎摘要比对已跑通；`M3` 再补「互相读回」与热查询。
## 9 侦察结果（2026-12-08，只读；M1 开工前的静态部分）

### 9.1 `Symbols` 表的真实编码

`SymbolDatabaseAdapterV6.java:69-77` 的 `V6_SYMBOL_SCHEMA`：version **6**、键列 `"Key"`（`LongField`）、**15 个字段**：

| 列 | 名字 | 字段类 | 稀疏 |
|---|---|---|---|
| 0 | Name | `StringField` | |
| 1 | Address | `LongField` | |
| 2 | Namespace | `LongField` | |
| 3 | Symbol Type | `ByteField` | |
| 4 | Flags | `ByteField` | |
| 5 | Locator Hash | `LongField` | ✔ |
| 6 | Primary | `LongField` | ✔ |
| 7 | Datatype | `LongField` | ✔ |
| 8 | Variable Offset | `IntField` | ✔ |
| 9 | ExtOrigImportName | `StringField` | ✔ |
| 10 | ExtProgAddr | `StringField` | ✔ |
| 11 | Comment | `StringField` | ✔ |
| 12 | LibPath | `StringField` | ✔ |
| 13 | LibOrdinal | `IntField` | ✔ |
| 14 | LIBRARY_ID | `LongField` | ✔ |

**10 个稀疏列**（5–14）：`DBRecordCodec` 的稀疏上限（<128）满足，但内核必须正确解码稀疏位图的行体——这是本片最早的验证点。

创建时同时建 **8 个二级索引**：`{1 Address, 0 Name, 2 Namespace, 5 Hash, 6 Primary, 9 ExtOrigImportName, 10 ExtProgAddr, 13 LIBRARY_ID}`（`SymbolDatabaseAdapterV6.java:94-97` 的 `createTable(..., new int[]{...})`）。

记录号规则：`symbolTable.getKey()`，且**0 号键保留给全局命名空间**——`SymbolDatabaseAdapterV6.java:104-110`：`long nextID = symbolTable.getKey(); if (nextID == 0) { nextID++; }`。这是 `UC-C2` 的 D1/D2 之外的**域内**规则，`D1`（Java 独占分配）本轮仍然成立，但若将来内核自持分配，必须知道这条。

### 9.2 二级索引是 Java 私有实现，天然不在内核白名单（本片最重要的发现）

- `db/Table.java:48` `private IntObjectHashtable<IndexTable> secondaryIndexes;`、`:49 indexedColumns`；写入/删除时**在 Java 侧维护**（`:422-424 indexTable.addEntry(record)`、`:438-444 delete+add`、`:458-460 delete`）。
- 索引表本体是 `db.IndexTable` / `db.FieldIndexTable`，键列是 `db.IndexField` → 变长键类，`DBRecordCodec` 的 `useLongKeyNodes()` 为假 → **不在白名单**；`db/NativeTableStorage.java:543-546` 的注释明写这一点（索引背衬表被同一谓词排除）。
- 推论：**按名字 / 地址 / 父命名空间查符号走的是 Java 索引表，不是 `Symbols` 主表的有序扫描**。所以「`Symbols` 行归内核」**不等于**「符号查询可以脱离 JVM」。终态（T2）必须重新设计索引（Rust 侧 B 树或受控扫描），那是阶段 B 的硬债；本片只负责写清边界并留下判据，**不得**在退出判据里宣称「符号域已脱离 JVM」。

### 9.3 对象同一性与缓存失效（`M1` 第 3 项）

**同一性其实由 `equals` 兜底，不是引用同一性**：`SymbolDB.equals`（`SymbolDB.java:440-467`）先比 `hasSameId`
（同 id 且同 `getProgram()`，`:469-474`），否则退回「名字＋地址＋类型＋父符号」的值比较；
`hashCode` 就是 `(int) key`（`:477-479`）。所以「两个实例代表同一个符号」在语义上是成立的。

真正依赖**引用**同一性的地方只有两处，都是「这个符号是不是那个命名空间自己的符号」：
`GhidraClassDB.java:122` `return symbol == gc.symbol;`、`LibraryDB.java:69` `return symbol == lib.symbol;`。
`M1` 的判据：只要 `getCachedInstance` 的语义不变（同一个 key 交出同一个实例），这两处不受影响；
若将来由内核直读行、每次新造实例，这两处必须先改成 id 比较。

**缓存与失效的完整清单**（`DbCache<T>` 在 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/DbCache.java`：
`add` `:75`、`getCachedInstance(Long)` `:93`、`getIfValid` `:117`、`getRaw` `:133`、`getCachedInstance(DBRecord)` `:151`、
`delete(long)` `:216`、`delete(List<KeyRange>)` `:185`、`keyChanged` `:228`、`invalidate()` `:201`、
`getModificationCount()` `:243`；有效性 = `lastValidModificationCount` vs `getModificationCount()`，`DbObject.java:40`）：

| 触发 | 代码位置 | 对缓存做什么 |
|---|---|---|
| 事务/undo 边界统一失效 | `ProgramDB.java:885-887`、`:1872` → `SymbolManager.invalidateCache`（`SymbolManager.java:1429`，内部 `:1433 cache.invalidate()`） | 全部清空（`all=true`）；`all=false` 只转给 `variableStorageMgr` |
| 移动符号 | `:1450 invalidateCache(true)`（`moveSymbolsAt`） | 全部清空 |
| 换语言 | `:2216`（`setLanguage`） | 全部清空 |
| 搬地址区间 / 删地址区间 | `:2313`、`:2483` | 全部清空 |
| 替换数据类型 | `:2294 cache.invalidate()`（`replaceDataTypes`，`:2291` 先 `symbolDataChanged`） | 全部清空 |
| 找非主符号时清掉 | `:679 cache.delete(id)`（`findFirstNonPrimarySymbol`） | 删单条 |
| 删动态符号 | `:3408 cache.delete(key)`（`deleteDynamicSymbol`） | 删单条 |
| 新建（11 处） | `:730`/`:748`/`:2651`/`:2801`/`:2971`/`:3005`/`:3126`/`:3200`/`:3256`/`:3319` 等 `cache.add` | 插入 |

**事件扇出**（写操作对外可见的顺序，`M2` 的确定性驱动要按这个顺序断言）：
新建走 `symbolAdded(Symbol)`（`:1590`）→ `refManager.symbolAdded`（`:1597`）→ `program.symbolAdded(…SYMBOL_ADDED…)`（`:1600`）；
删除走 `symbolRemoved(…)`（`:1603`）→ `program.symbolChanged(…SYMBOL_REMOVED…)`（`:1613`），
同时在 `:618`/`:676` 先调 `refManager.symbolRemoved`；改名/换域/主符号状态/源/锚点/数据各自走
`program.symbolChanged(…SYMBOL_RENAMED / SYMBOL_SCOPE_CHANGED / SYMBOL_PRIMARY_STATE_CHANGED / SYMBOL_SOURCE_CHANGED / SYMBOL_ANCHOR_FLAG_CHANGED / SYMBOL_DATA_CHANGED…)`（`:1535`、`:1539`、`:1545`、`:1550`、`:1555`、`:1560`）。

**判据**：T1 现状下写仍经 `db.Table`，事务边界的失效链是完整的；若将来内核直写页面（绕过 `db.Table`），
必须显式驱动这条链，否则 `getCachedInstance` 会交出陈旧对象（与 `LS-1` 的 D12 同类）。

### 9.4 `Label History` 编码与写入时机（`M1` 第 4 项）

编码：`LabelHistoryAdapter.java:36-39` 的 `LABEL_HISTORY_SCHEMA`：version **0**、长键、5 字段
`[Address Long, Action Byte, Labels String, User String, Date Long]`，**无稀疏列、无二级索引**；
写入入口 `createRecord(long addr, byte actionID, String labelStr)`（`:90`，实现 `LabelHistoryAdapterV0.java:116-124`）。

写入只有一条路上的一个调用点：`SymbolManager.createLabelHistoryRecord(Address address, String oldName, String name, byte actionID)`
（`SymbolManager.java:1620-1636`）→ `historyAdapter.createRecord(addr, actionID, labelStr)`（`:1630`）。
要点：地址用 `addrMap.getKey(address, true)` 编成 long 键；`actionID == LabelHistory.RENAME` 时
`labelStr` 写成 `oldName + " to " + name`（`:1624-1626`）；`User` 列在 `LabelHistoryAdapter` 内部取当前用户名，
不是在 `SymbolManager` 里拼。结构性动作另有三个入口：`moveSymbolsAt` 的 `historyAdapter.moveAddress`（`:1452`）、
`deleteAddressRange` 的 `historyAdapter.deleteAddressRange`（`:2485`）、`moveAddressRange` 的
`historyAdapter.moveAddressRange`（`:2605`）。`M2` 的确定性驱动必须覆盖「改名 → 历史行内容与 Java 逐字节相同」。

### 9.5 `Range Map - SCOPE ADDRESSES` 是普通表 + Java 索引（`M1` 第 5 项，**纠正 §6.2 的猜测**）

`NamespaceManager.java:43` `NAMESPACE_MAP_NAME = "SCOPE ADDRESSES"`、`:44 namespaceMap`、
`:73 new AddressRangeMapDB(handle, addrMap, lock, NAMESPACE_MAP_NAME, errHandler, …)`。
底层并不是「区间树节点表」，而是 `AddressRangeMapDB`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/util/AddressRangeMapDB.java`）
里的**一张普通长键表**：`Range Map - <name>`（`RANGE_MAP_TABLE_PREFIX`，`:74`），
schema = `new Schema(0, "From", [LongField, valueField], ["To", "Value"])`（`:183-190` 附近），
且默认**在 Value 列建二级索引**（`INDEXED_COLUMNS = { VALUE_COL }`，`:78`；`getAddressSet(field)` 走
`rangeMapTable.indexIterator(VALUE_COL, value, value, true)`，`:344`）。
行语义：键 = 区间起址的编码，`To` = 区间止址的编码，`Value` = 命名空间 id（`NamespaceManager` 传的是 `LongField`）。

结论：行格式不复杂（两个长键列），复杂度全在**画区间算法**（paint/clear/合并）与 Value 索引；
索引仍留 Java（同 §9.2），所以 `M1` 只下沉「按区间扫描行」这一层，`getAddressSet(namespaceID)` 仍走 Java 索引。

### 9.6 测试面

符号包测试只有 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/symbol/LibraryUpdaterTest.java` 一个文件。`M1` 必须同时补符号域的差分骨架，否则 `M3` 没有可复跑的判据。

### 9.7 消费者清单（已量：只打开 vs 全分析）

用临时计数器（插在 `SymbolManager` 13 个入口的第一行，跑完即回退，代码见证据 README）在
`notepad++.exe` 上量了两种工作负载：

| 方法 | 只打开 | 全分析 |
|---|---|---|
| `getSymbol(long)` | 0 | **428,276** |
| `getPrimarySymbol(Address)` | 0 | **394,027** |
| `getSymbols(Namespace)` | 0 | **197,585** |
| `createMemoryFunctionSymbol` | 0 | 87,049 |
| `getSymbols(Address)` | 0 | 46,357 |
| `createLabel(Address, String, Namespace, SourceType)` | 0 | 28,809 |
| `getSymbols(String)` | 1 | 14,980 |
| `getSymbolsAsIterator(Address)` | 0 | 4,394 |
| `getSymbolIterator()` / `getNumSymbols` / `removeSymbolSpecial` / `getUserSymbols` / `getDefinedSymbols` | 0 | 0 |
| **合计** | **1** | **1,201,477** |

三条判读：

1. **打开路径几乎不碰符号查询**（1 次）⇒ 符号域的收益面只在**分析**，别指望「打开更快」。
2. 热路径三条（按 id 42.8 万、按地址取主符号 39.4 万、按命名空间列举 19.8 万）合计占 **84%**，
   且三条都要过 §9.2 说的 Java 私有二级索引 ⇒ `M1` 的「取数路径下沉」必须明确它只消除
   **取行**这一次跨界，索引仍在 Java；退出判据不得宣称「符号域已脱离 JVM」。
3. 写路径可观（`createMemoryFunctionSymbol` 8.7 万 + `createLabel` 2.9 万 ≈ 11.6 万次分配/写入），
   每次都要 `getKey()` 分配记录号（`UC-C2` 的 `D1`），所以 `M2` 的确定性驱动负载要按这个量级设计。

证据：`docs/programdb/evidence/l1-mem/20261208-symbol-consumers/`（`open.txt`、`analysis.txt`、`README.md`）。
### 9.8 无 JVM 读取器在真实程序库上的放大验证（2026-12-08，只读）

把 `LS-1` 的「无 JVM 可读」证据从合成库（324 行）放大到一个**全分析真实工程**
（`notepad++.exe`，118 张 master 表、768,624 行、45,072,384 B 库），并用一对摘要工具做内容级比对：

- **行数**：57 张 long-key 表（覆盖本片要迁移的 `Symbols` 27,044 行、`Label History` 29,313 行、
  `Symbolic References` 等）在无 JVM 进程里读出的行数与 Java 侧 `tables.json` **全部一致**。
- **内容**：`--digest`（Rust，无 JVM）与 `TableDigest.java`（同一工程）对 10 张表比对，
  **9 张的 key/body 摘要逐位相同**——含 `Instructions` 363,996 行、`FROM REFS` 128,286 行。
- **缺口（已解决）**：初版 `Symbols` 的 `bodyfnv` 与 Java 不同，追查后是**读取器自己的两个缺陷**：
  ① `sparse_columns()` 把扩展段里的**扩展类型字节 `1`**（`Schema.SPARSE_FIELD_LIST_EXTENSION`）
  当成了第一个稀疏列号，于是列 1 被误判为稀疏、整行错位；② 行里没写的**固定宽度**稀疏列，
  Java 的 `getBinaryData` 报的是该字段的零值（1/2/4/8/10 字节），只有变长类型保持 null，
  而读取器原来报「无值」。两处修在 `native/ghidra-native/src/db/native_reader.rs` 后，
  `Symbols` 的 `keyfnv`/`bodyfnv` 与 Java 逐位相同（`4286ccb8672be8e6` / `e0d744d178eaeea8`）。
- **`M1` 第 0 项的结论（可直接写进实现）**：稀疏列的线上规则是
  「`[全部列类型][255][扩展类型 1][稀疏列号…]`；行体先写非稀疏列、再写 1 字节有值个数、
  再按列号升序写 (列号, 值)；行里没写的固定宽度列 == 该字段零值，变长列 == null」。
  因此符号域的记录级差分可以直接用「摘要相同」这一条判据，不再需要逐列对照工具。
- 同时把本片 `M3` 的出口证据口径升级为「**同一工程、两边摘要相同**」（`dbdump --digest` +
  `TableDigest.java`），比导出几十万行文本更可靠，也更容易复跑。
- 证据：`docs/programdb/evidence/l1-tables/20261208-0224-table-report-scale/`。
### 9.9 两引擎符号行等价（`M1` 第 6 项的骨架，2026-12-08）

`Ghidra/Framework/DB/ghidra_scripts/SymbolTraceDriver.java` 在导入后的程序上跑固定序列
（建 `SYMTRACE_A` → 改名两次 → 建 `SYMTRACE_B` 并删 → 建 `SYMTRACE_C` → 回滚一个建符号事务），
然后对 `Symbols` 与 `Label History` 全表按 key 升序做 FNV-1a 64 摘要：

| 表 | 行数 | OFF `fnv` | ON `fnv` |
|---|---|---|---|
| `Symbols` | 11,487 | `655ed9c8e4bb3fe9` | `655ed9c8e4bb3fe9` |
| `Label History`（`Address`/`Action`/`Labels` 三列） | 11,502 | `361edc942f37ea37` | `361edc942f37ea37` |

ON 腿四个后端均原生（`L0`/`L1 table`/`L1 chained`/`L1 memory view`，`abi=0x10001`）。

**口径（必须写进 `M3` 判据）**：`Label History` 的 `User` 与 `Date` 两列是当前用户与墙钟时间，
任何跨运行比较都要把它们排除；第一次用全 5 列比较时两引擎 `fnv` 不同，纯粹是这两列造成的。

**这个骨架还不是 `M3` 判据**：它没有「两引擎各自存盘后互相读回」，也没有覆盖
`getPrimarySymbol` / `getSymbols(namespace)` 这两条热查询（§9.7）。`M3` 补上这两条即可复用 `LS-1` 的
`testEitherEngineReadsTheOthersFile` 形状。
证据：`docs/programdb/evidence/l1-mem/20261208-symbol-trace/`。
### 9.10 本片范围的修正（2026-12-08，需要一次裁决）

§4 把 `M1` 写成「`SymbolManager` 的取数路径下沉到内核行」。但实测已经说明：
`Symbols` / `Label History` 这两张表在 ON 腿上**本来就是内核在服务**（`engine=native`），
所以「取行」这一步早在 `LS-1` 的表引擎里兑现了，`M1` 再下沉一次没有新增的跨界可消除。

真正剩下的三件事是：

1. **索引**（§9.2）：`getPrimarySymbol(Address)`（39.4 万次）、`getSymbols(Namespace)`（19.8 万次）、
   `getSymbols(String)`（1.5 万次）全走 Java 私有二级索引表（`db.IndexTable`，变长键，不在白名单）。
   这是「符号查询能不能离开 JVM」的唯一实质障碍，也是阶段 B 的硬债。
2. **缓存与同一性**（§9.3）：29 处 `cache.*`、6 类失效触发、两处引用同一性比较。
3. **证据**：行等价已证（§9.9）；还差「两引擎互相读回」与热查询覆盖。

**建议（未采纳前不改 §4 的计划表）**：把 `M3` 的第一件事从「记录级差分」改成
**「索引代价测量」**——在真实工程上量 `indexIterator` 的调用次数与耗时占比，
数据出来后再决定是「在本片内保留 Java 索引」还是「在阶段 B 前先做一个原生索引原型」。
理由：行已经等价了，本片后续所有风险都集中在索引与缓存上，先量它比再补一层差分更有信息量。
**补记（2026-12-08 03:50，静态阅读）**：`SymbolManager.invalidateCache(boolean all)`（`SymbolManager.java:1429-1436`）
**不看 `all`**——无论传 `true` 还是 `false` 都执行 `cache.invalidate()`，把整个 `DbCache` 清空。调用方只有
`ProgramDB.java:885-887`（事务结束时对 SYMBOL/FUNCTION/CODE 三个 manager 强制 `true`）与 `ProgramDB.java:1872`
（`managers[i].invalidateCache(all)`）。对所有权的影响：**「外部写了符号表」这件事在 Java 侧没有任何增量失效手段，
只能全清**——这也是 §9.10 说本片值不值得做的一个反证材料：只要 Rust 侧能直写 `Symbols`，Java 每事务结束都会
丢光整个符号缓存，代价与 `all` 无关。
### 9.11 索引代价实测（2026-12-08，JFR 采样）

按 §9.10 的建议，做了一次 JFR 采样（`settings=profile`，10 ms，全分析导入语义语料，native 四档全开，墙钟 249.6 s：

| 指标 | 样本 | 占全部样本 |
|---|---|---|
| 全部 | 5,484 | 100% |
| 栈含 `SymbolManager.*` | 443 | **8.1%** |
| 其中含索引帧（`IndexTable`/`IndexField`/`FixedKeyRecordNode`/`IndexRecordIterator`） | 227 | 4.1% |
| 其中含 `DbCache`/`DbObject.isValid`/`needsRefreshing` | 55 | 1.0% |
| 其中含 `jdk.internal.foreign` | 57 | 1.0% |
| 其中含 Listing/Instruction 写入 | 69 | 1.3% |

符号样本内的热点：`createMemoryFunctionSymbol` 144、`createLabel` 129、`getPrimarySymbol` 99、`getSymbols` 53、
`getSymbol` 48；栈顶以 `MemorySessionImpl.checkValidStateRaw`、`HashMap.put`、`SegmentBulkOperations.copy`、
`IndexField.<init>`、`FixedKeyRecordNode.getKeyIndex` 为主。全局栈顶热点是 `HashMap.getNode` 223、
`String.charAt` 150、`RedBlackTree.fixAfterInsertion` 80——都不是符号域特有。

**结论**：符号路径只占已采样 CPU 的 8.1%，索引约 4.1% ⇒ **原生索引不是性能项**，
它是终态 `T2` 的语义债（「符号查询能不能离开 JVM」）。而符号**写入**（≈273 个样本）比查询更重，
与消费者计数（写 ≈11.6 万次）一致 ⇒ 本片主要工作量在 `M2` 的写语义。

**局限**：采样只覆盖 RUNNABLE 的 Java 线程（合计约 54.8 s），不能把 8.1% 换算成秒；单语料单次；
索引表两引擎都是 Java B 树，故未做 OFF 对照。证据 `docs/programdb/evidence/l1-mem/20261208-symbol-index-jfr/`。