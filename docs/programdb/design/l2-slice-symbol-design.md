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
| 2 | `UC-C3`（checkpoint/undo）/`UC-C4`（恢复）已在 Rust | ✔ 已批准并实现 |
| 3 | D7 事件 trace 可用，且抓点在两引擎共用层（`db/Table`） | ✔ DA76（`3f59f73d11`） |
| 4 | 「无 JVM 读库」工具可复用 | ✔ DA81（`native_reader` + `dbdump`） |
| 5 | **消费者契约面清单**（谁调用 `SymbolManager` 的哪些方法、各多少次） | ✘ M1 第一件事 |
| 6 | 契约里的 L2 条款（本文 §7 提出一行 LS-3 登记） | ✘ 立项时写入 |
| 7 | **记录编码面清单**（`Symbols` 15 个字段里哪些是稀疏列、`RBTree`/`RangeMap` 节点的编码） | ✘ M1 第一件事 |

## 4 三个阶段（与 `LS-1` 同构）

**M1 只读路径 + 证据**
- `SymbolManager` 的取数路径下沉到内核行：按 id（`getSymbol(id)`）、按地址（`getSymbols(Address)`）、按名字（`getSymbols(String)`）。
- 开关 `ghidra.db.nativeSymbol.enabled`（与 `nativeBufferMgr`/`nativeManaged`/`nativeTable`/`nativeMem` 同一命名与默认关闭约定），带回退计数。
- 语料闸门：全分析程序上把 `Symbols` 全量遍历一遍，与 Java 逐行相同（用 D7 trace 的 `[TBL]` + 行事件双口径）。

**M2 写路径**
- 符号的创建 / 改名 / 删除 / 移动都落在 `db.Table.putRecord`/`deleteRecord`，**已经在内核**，故 M2 与 `LS-1` 的 `M2-lite` 同形：
  不新增写 FFI，只钉「写后语义」——`DbCache` 必须在写完成后失效（对应 `LS-1` 的 D12：`countAllocatedDataNodes()` 写完才变，镜像留旧窗口会读到写前字节）。
- 用 D7 驱动风格（`MemTableTraceDriver` 同款）建确定性序列：建符号 → 改名 → 移址 → 删符号 → 回滚，两引擎 trace 逐字节相同。

**M3 表所有权 + 证据**
- 记录级差分（JUnit）：两引擎同一确定性负载各自存盘重开，按 key 比对 `Symbols` / `Label History` 行。
- `DbCache` 身份语义审计：谁依赖「同一个 `SymbolDB` 实例」——这是本片的核心风险（见 §6）。
- `Label History` 写入差分：改名/删除必须产生与 Java 相同的历史行（含 `LabelHistoryAdapter` 的时间戳与 `UserID` 列）。
- 无 JVM 证据：`dbdump --tables Symbols` 的输出版与 Java oracle 逐字节相同（工具已就绪，只需一句比对）。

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
2. **`Range Map - SCOPE ADDRESSES` 不是普通表**：它是 `db.RangeMap`（`RangeMapDB`/`RangeMapAdapter`）的节点表 + 内存树，自带缓存与 `invalidate` 路径；不能按「一张普通长键表」处理。
3. **符号与引用/代码交界**：符号地址存在 `AddressMap`（`AddressMapDB`），改名会写信 `Label History`，删符号会牵动引用。
   本片**不扩到引用域**（那是 `LS-2` 的邻居），交界处只钉「符号侧该写什么」。
4. **`Equates` / `Equate References` 在语料里是 0 行**：差分必须靠合成负载，不能靠语料——0 行对 0 行的比较是假通过（`LS-1` 第 4 项踩过这个坑）。

## 7 本提案要求的三处登记

1. `STAGE-INDEX.md` §4.1：`LS-3` 由「候选，未立项」改为「**立项（提案）**」，并补范围、前置、验收口径来源三列。
2. `rust-core-boundary-contract.md` §5：新增 `LS-3` 一行（状态：提案；不变量：符号 id ↔ 行 key 的对应、`DbCache` 失效时机、`Label History` 的写入时机）。
3. `design/rust-engine-roadmap.md` 阶段 A 行：下一片 = `LS-3`（`LS-2` 保持候选，理由见 §2）。

## 8 待勘定（M1 开工前必须回答，按此顺序）

1. 谁调用 `SymbolManager` 的哪些方法、各多少次（在 notepad++ 全分析语料上用计数器量）。
2. `Symbols` 表的 15 个字段清单与稀疏列分布；`RBTree`/`RangeMap` 节点编码。
3. `DbCache` 的失效路径全清单（`symbolAdded`/`symbolChanged`/`symbolRemoved` 事件、`invalidateCaches`、`removeSymbolSpecial` 里的 `cache.delete`）。
4. `LabelHistoryAdapter` 在哪些操作里被写入、写什么。
5. `NamespaceDB` 的 RangeMap 表结构与缓存。
6. 测试面：symbol 包现有测试只有 `LibraryUpdaterTest` 一个文件（`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/symbol/`），M1 必须同时补符号域的差分测试骨架。
