# LS-code 摸底：`ghidra.program.database` code 侧现状与 native 接缝

状态：**只读调查，产品代码零改动**。本文只登记事实、判断与前置依赖，不构成开工决定。
日期：2026-12-07。分支 `l2/code`，基线 `master@459cd0dfc5`。

> **2026-12-07 口径更新（重要）**：L2 的目标已改为「让 Java 逐步退化为兼容壳」，按业务域纵向切片迁移，判据是「能否整块搬走 + Java 留什么 + 等价性怎么证明」，**不再是性能收益**。本文 §5.3、§6.1 中「先测量、按占比决定是否立项」以及任何以「省多少秒」为目的的结论，**保留为附录/历史记录，不再作为立项依据**。现行方案见 `docs/programdb/design/l2-slice-code-design.md`。

路径约定：

- `code/X.java` = `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/X.java`
- `mem/X.java` = `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/X.java`
- `db/X.java` = `Ghidra/Framework/DB/src/main/java/db/X.java`
- `native/...` = `native/ghidra-native/...`

---

## 1. 工作区与基线

| 项 | 值 |
|---|---|
| worktree | `d:\prog\github\ghidra-l2code`（主仓 `d:\prog\github\ghidra` 的同级目录） |
| 分支 | `l2/code`（从 `master` 新建，未 push、未提交） |
| HEAD | `459cd0dfc59fd11f27bdcc9a83d7f57c1e76cf2c`（`docs(superpowers): plan the LS-1 mem M1 read path`） |
| 主仓状态 | 仅 `docs/programdb/evidence/**` 等未跟踪文件；`master` 工作树无产品代码改动 |

构建方式与实测：

1. `dependencies/` 在 `.gitignore:6` 中被忽略，worktree 未带出。首次直接构建会在 [build.gradle:89-107](file:///D:/prog/github/ghidra-l2code/build.gradle#L89-L107) 报 `Unable to find the local maven repo`。
2. 已把主仓的 `d:\prog\github\ghidra\dependencies` 以 junction 链接到 worktree 的 `dependencies/`（该目录被忽略，不进入 git 状态）。这是本 worktree 构建的本地前置。
3. Java 编译：
   `.\gradlew.bat --offline --configure-on-demand :SoftwareModeling:compileJava`
   结果：**BUILD SUCCESSFUL in 1m 14s**，11 tasks executed（Gradle 9.9.1 / JVM 25.0.5）。
4. Rust 检查：
   `cd native/ghidra-native && cargo check --offline --lib`
   结果：**Finished `dev` profile in 2.52s**，仅原生既有 warning（`chained.rs` 未用函数等）。

测试入口：

- code 域主用例在 Features/Base（不在 SoftwareModeling）：
  - `:Base:test --tests ghidra.program.database.code.CodeManagerTest`
  - `:Base:test --tests ghidra.program.database.code.CodeManager64Test`
  - `:Base:test --tests ghidra.program.database.code.ListingTest`
  - 用例基类与构造方式见 [CodeManagerTest.java:51-91](file:///D:/prog/github/ghidra-l2code/Ghidra/Features/Base/src/test/java/ghidra/program/database/code/CodeManagerTest.java#L51-L91)。
- Table / native 表回到 `:DB:test`（如 `db.TableStorageRoutingTest`、`db.NativeTableStorageTest`）。
- **退出码不可信**：`gradle/javaTestProject.gradle:160` 与 `gradle/root/test.gradle:302` 设置了 `ignoreFailures = true`，测试失败仍可能 `BUILD SUCCESSFUL`。结论必须按 JUnit XML 的 `tests/failures/errors/skipped` 聚合（该缺陷已记录在 `docs/programdb/evidence/l1-btree/merge/20261206-l1-and-c1-into-master/RESULT.md` §4）。

---

## 2. code 侧现状

### 2.1 入口与类结构

- **本树不存在 `CodeManagerDB`**（全仓非 docs 搜索零命中）。公开门面是 [ListingDB.java:39](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ListingDB.java#L39)，它把调用直接转给 [CodeManager.java:50](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L50)（`ListingDB.java:54-56`、`:105-107`）。
- `CodeManager` 是 code 域的唯一 manager，持有 4 个表适配器 + 1 个历史适配器、`PrototypeManager`、`CodeUnitCache`、`IntPropertyMapDB`（[CodeManager.java:52-68](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L52-L68)），构造时创建（[CodeManager.java:90-104](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L90-L104)）。
- 对象层：`CodeUnitDB`（抽象基类，[CodeUnitDB.java:47](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeUnitDB.java#L47)）→ `InstructionDB` / `DataDB`。对象缓存 `CodeUnitCache` 的硬缓存大小为 **1000**（[CodeManager.java:98](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L98)）。

### 2.2 表与 schema（全部是 long-key 主表）

| 表名 | 适配器 / schema | 列 | 版本 | 引用 |
|---|---|---|---|---|
| `Instructions` | `InstDBAdapter.INSTRUCTION_SCHEMA` | `Proto ID`(Int)、`Flags`(Byte) | 1 | [InstDBAdapter.java:35-42](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/InstDBAdapter.java#L35-L42) |
| `Data` | `DataDBAdapter.DATA_SCHEMA` | `Data Type ID`(Long) | 0 | [DataDBAdapter.java:35-40](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/DataDBAdapter.java#L35-L40) |
| `Comments` | `CommentsDBAdapter.COMMENTS_SCHEMA` | 5 × String（EOL/Pre/Post/Plate/Repeatable） | 1 | [CommentsDBAdapter.java:38,65-67](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CommentsDBAdapter.java#L38-L67) |
| `Prototypes` | `PrototypeManager.PROTO_SCHEMA` | `Bytes`(Binary)、`Address`(Long)、`InDelaySlot`(Boolean) | 1 | [PrototypeManager.java:62-75](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/PrototypeManager.java#L62-L75) |
| `ContextTable` | `PrototypeManager.REGISTER_SCHEMA` | `Register Context`(String) | 1 | [PrototypeManager.java:78-81](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/PrototypeManager.java#L78-L81) |
| `Property Map - Lengths` | `IntPropertyMapDB`（通用属性表） | `Value`(Int) | — | [PropertyMapDB.java:44-50,64](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/properties/PropertyMapDB.java#L44-L64)；创建点 [CodeManager.java:100-101](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L100-L101) |

`Schema(int version, String keyName, ...)` 使用 `LongField.INSTANCE` 作主键（[Schema.java:117-119](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/Schema.java#L117-L119)），因此上表全部是 **long-key 主表**；Comments/Prototypes 的字段类型都在 codec 支持范围 0..7 内。

### 2.3 地址 → code unit 映射

- 地址先由 `AddressMap` 编码为 long 主键：`getCodeUnitAt(Address)` → `addrMap.getKey(address,false)` → `cache.getCachedInstance(addr)`（[CodeManager.java:825-836](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L825-L836)）。
- “包含某地址”的路径分别取 `Data`/`Instructions` 的 `getRecordBefore(Address)`，再比较两条记录的解码地址（[CodeManager.java:960-1001](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L960-L1001)）。
- 精确查找/前后查找则走 `instAdapter.getRecord / getRecordBefore / getRecordAfter`（[CodeManager.java:1231-1245](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L1231-L1245)、`:1285-1312`、`:1258-1275`）。
- 对象重建在 `CodeUnitFactory`：用主键取 `DBRecord`，解 `Proto ID`/`Flags` 或 `Data Type ID`，再 `addrMap.decodeAddress(key)`（[CodeManager.java:3340-3386](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L3340-L3386)）。
- 指令刷新会重新读取记录并校验 prototype：`InstructionDB.hasBeenDeleted()` 取 `PROTO_ID_COL`、从 `PrototypeManager` 拿 prototype、比较后刷新 flags/length（[InstructionDB.java:124-153](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/InstructionDB.java#L124-L153)）。`PrototypeManager` 在打开时一次性载入全部 prototype 到 `protoArray`（[PrototypeManager.java:309-333](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/PrototypeManager.java#L309-L333)），之后按 ID 数组访问（`:301-305`）。

### 2.4 迭代与查找路径

- `Instructions`/`Data` 的范围与全集迭代：`AddressKeyRecordIterator` 包 `Table` 迭代器（[InstDBAdapterV1.java:136-138](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/InstDBAdapterV1.java#L136-L138)、[DataDBAdapterV0.java:124-125](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/DataDBAdapterV0.java#L124-L125)）。
- 仅要主键的迭代：`AddressKeyIterator` 用 `Table.longKeyIterator`，并对“边界存在性”走 `Table.firstKeyInRange/lastKeyInRange` 的 probe 短路（[AddressKeyIterator.java:142-211](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressKeyIterator.java#L142-L211)、`:257-312`）。
- 上层 `getInstructions`/`getDefinedData` 把记录迭代器包成 `InstructionRecordIterator`/`DataRecordIterator`，每条记录经 `CodeUnitCache` 转对象（[CodeManager.java:2274-2303](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L2274-L2303)、[InstructionRecordIterator.java:72-81](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/InstructionRecordIterator.java#L72-L81)）。
- `getCodeUnits(...)` 把 instruction 迭代器、data 迭代器、内存地址集三者归并成 `CodeUnitRecordIterator`（[CodeManager.java:2221-2263](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L2221-L2263)、[CodeUnitRecordIterator.java:47-134](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeUnitRecordIterator.java#L47-L134)）。**一次遍历最多压三套游标**，这是 code 侧特有的成本形状。

### 2.5 写/删路径

- 建指令：`createCodeUnit` → `addInstruction`，先 `protoMgr.getID(...)`（可能写入 `Prototypes`），再 `instAdapter.createInstruction(...)` 写 `Instructions`，然后清 cache、建对象、加引用（[CodeManager.java:615-682](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L615-L682)）。
- 建数据：`createCodeUnit(Address, DataType, int)` → `dataAdapter.createData(...)`（[CodeManager.java:1819-1900](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L1819-L1900)）。
- 删范围：`instAdapter.deleteRecords`、`dataAdapter.deleteRecords`、`lengthMgr.removeRange`、comments/history 删除，最后清 cache（[CodeManager.java:754-783](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L754-L783)）。
- 事务/事件不在本层：适配器没有自己的日志；语义级 undo 由 `ProgramChangeSet`/适配器承担（见 `design/semantic-boundary.md` §3，及 `STAGE-INDEX.md` 的 L2 范围）。

### 2.6 与 `Table`/`DBRecord` 的耦合点

- code 包内**没有直接 import native**；只通过 `db.Table`/`db.DBRecord`/`db.RecordIterator`（全集搜索仅命中文档注释里的 “native cursor”）。
- 每个查找结果都是 `DBRecord`，字段按列号读取；对象构造与刷新也以 `DBRecord` 为参数（`InstructionDB.hasBeenDeleted`、`CodeUnitDB.refresh`）。
- 因此 code 与存储的耦合面是：**long 主键 + 列号 + schema 版本 + `RecordIterator` 双向语义**，而不是某套 native API。

---

## 3. 与 mem 的并行边界

### 3.1 mem 侧当前范围与状态

- mem 切片编号 `LS-1`，范围是 `MemoryMapDB` + `MemoryBlockDB` 字节平面与三张 mem 表（`STAGE-INDEX.md` §4.1；`design/l2-slice-memory.md`）。
- 计划（master 上有文档，实现未并入 master）：`docs/superpowers/plans/2026-12-07-ls1-mem-m1.md`。M1 只读，计划改动的文件：
  - 新建 `native/ghidra-native/src/db/mem.rs`、`native/ghidra-native/src/db/ffi_mem.rs`；
  - 修改 `native/ghidra-native/src/db/mod.rs`；
  - 新建 `db/NativeMemoryView.java`；
  - 修改 `mem/MemoryBlockDB.java`、`mem/MemoryMapDBAdapter.java`；
  - 新增 mem/DB 测试（计划 [2026-12-07-ls1-mem-m1.md:35-42, 119-133, 218-256, 241-256](file:///D:/prog/github/ghidra-l2code/docs/superpowers/plans/2026-12-07-ls1-mem-m1.md#L35-L42)）。
- 实际并行工作区：`d:\prog\github\ghidra-l1mem`，分支 `l1/mem`。相对 master 的差异只有 4 个文件：`native/.../mem.rs`、`native/.../ffi_mem.rs`、`native/.../mod.rs`、mem 计划文档；当前工作树还有未提交的 `ffi_mem.rs` 修改。
- **master 上没有 `mem.rs`/`ffi_mem.rs`**（本 worktree 实测 `Test-Path` 为 False），所以当前不存在已合并的 mem 实现，只有文档。

### 3.2 写冲突面（必须避开）

| 类型 | 文件/目录 | 说明 |
|---|---|---|
| 独占目录 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/**` | mem M1/M2 的主战场，code 侧不要改 |
| 独占新文件 | `native/ghidra-native/src/db/mem.rs`、`ffi_mem.rs` | 已在 `l1/mem` 创建 |
| 独占新文件（计划） | `db/NativeMemoryView.java` | mem M1 Task 4 计划创建 |
| 共享注册点 | `native/ghidra-native/src/db/mod.rs` | 双方都要 `pub mod`；**同一时刻只允许一方编辑**，另一方合并后 rebase |
| 共享头文件 | `native/ghidra-native/include/ghidra_native_db.h` | 新增 C ABI 通常要加声明；mem 当前 diff 未改头文件，但后续可能改 |
| 共享 L1 门面 | `db/Table.java`、`db/TableStorage.java`、`db/NativeTableStorage.java`、`db/DBRecordCodec.java` | mem M1 不改；mem M2/M3（写路径/表所有权）可能触碰，code 若要扩展需先对齐 |
| 共享文档 | `docs/programdb/**`、`docs/superpowers/**` | 各自新增文件可以，改同一索引/决策文件要串行 |
| 运行时资源 | 同一 `.gbf` 源文件的 native 句柄 | `NativeTableStorage` 对共享源文件直接回退 Java（[NativeTableStorage.java:495-506](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L495-L506)）；并行进程不要同时写同一工程 |

### 3.3 非文件冲突：运行时耦合

- mem 写字节会调用 `program.getCodeManager().memoryChanged(addr,end)`（[MemoryMapDB.java:471-476](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java#L471-L476)），而 code 侧 `memoryChanged` 直接 `cache.invalidate()`（[CodeManager.java:2875-2877](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L2875-L2877)）。
- mem M1 是只读，不触发；mem M2 写路径若扩大写字节次数，会放大 code 缓存抖动。这是**性能交互**，不是文件冲突，但做 code 性能判断时必须把这条计入分母。

### 3.4 code 侧的安全落点

- 只改 `ghidra/program/database/code/**`，以及 code 自己的测试；新增 native 代码放独立的 `native/.../src/db/code.rs` / `ffi_code.rs`。
- 不新增/不修改 mem 任何文件；不主动改 `Table`/`TableStorage`/`DBRecordCodec`，除非先与 mem M2/M3 及 L1 负责人对齐。
- 动手前先 `git rebase master`（或从最新 master 重建 worktree），避免在 `mod.rs` 上叠加未合并的 mem 注册行。

---

## 4. L1 成果在 master 上的现状

### 4.1 已合并

- `l1/btree`（原生 B+ 树）与 `l1/zerocopy`（跨页零拷贝 + ChainedBuffer 原生路径）已合并入 master：
  - `6f87861d1e`（626 files，0 冲突）
  - `06aab3cc09`（38 files，1 处批注冲突）
  见 `docs/programdb/evidence/l1-btree/merge/20261206-l1-and-c1-into-master/RESULT.md` §1。
- 合并后修复：`22ef858e39`（init 脚本补 `nativeTable` 开关）、`8eec61f1b2`（测试自带开关链）、`459ad6fe0a`（BufferMgr plane 复用回归）。

### 4.2 `l1/btree-next` 已废弃，`long_btree` 不在 master

- `l1/btree-next` 顶端 `d3e90a09a3` **只被该分支包含**，master 不包含；其 `native/ghidra-native/src/db/long_btree.rs`、`fixed_btree.rs`、`table_engine.rs`、`page_cache.rs`、`transaction.rs` 等均未合入。
- 废弃依据：`docs/programdb/evidence/l1-btree/g6/20261206-notepadpp-oldengine-b/.../RESULT.md:28` 记录 btree-next 的 import 为 550.269 s，是 OFF 105.863 s 的 5.20×。
- master 上 `long_btree`/`LongBTree` 在非 docs 文件中**零命中**；只有旧证据 JSON 的路径字段提到它。

### 4.3 master 上的 native 表栈

| 层 | 位置 | 状态 |
|---|---|---|
| C ABI | `native/ghidra-native/include/ghidra_native_db.h:688-858`（`gn_table_open/get/put/delete/iter/read_*/statistics/...`） | 存在 |
| FFI 实现 | `native/ghidra-native/src/db/ffi_table.rs`（2373 行） | 存在 |
| 表选择 | `native/ghidra-native/src/db/table.rs`（694 行），`mod.rs:11-13` 说明默认走持久 B+ 树，内存引擎仅测试用 | 存在 |
| B+ 树 | `native/ghidra-native/src/db/btree/{engine,cursor,node,leaf_fixed,leaf_var,interior,stats}.rs` | 存在 |
| Java 接缝 | `db/TableStorage.java:42`（包内窄接口）、`db/NativeTableStorage.java:96` | 存在 |
| 路由 | `db/Table.java:57,117-132` 选型；CRUD/迭代/范围删除/统计均按 `nativeStorage != null` 分支 | 存在 |

门控与限制（与 L1 验收文档一致）：

- 三开关必须全开：`ghidra.db.nativeTable.enabled`、`ghidra.db.nativeBufferMgr.enabled`、`ghidra.db.nativeManaged.enabled`（[NativeTableStorage.java:100-104,451-453](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L100-L104)）。默认均未设置。
- 必须绑定 native `BufferMgr`；Java BufferMgr 时返回 null 静默回退（`NativeTableStorage.java:491-494`）。按 DA32，打开已有工程走 Java BufferMgr，native 表只在 import/托管 native 周期生效。
- 白名单只看 schema：long key + 字段类型 0..7 + sparse < 128，且排除 master/index backing（`NativeTableStorage.java:548-552`、[DBRecordCodec.java:242-265](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/DBRecordCodec.java#L242-L265)）。
- **code 的四张表全部满足白名单**（§2.2），所以在 native BufferMgr 周期内，`Instructions`/`Data`/`Comments`/`Prototypes` 的 `Table` 读写已经在走 native B+ 树，无需 code 侧任何改动。
- 生产构建的 table 引擎是持久引擎；`Cargo.toml:12-16` 的 `test-table-engine` 只切换成内存 `BTreeMap` 供 ABI/FFM 契约测试。`L1-TABLE-FACADE-ACCEPTANCE.md:11` 说“生产构建只导出占位”是 L1 merge 之前的旧状态，**不要再据此判断当前 master**。

### 4.4 code 侧是否依赖 L1

- **没有直接依赖**：code 包不引用 `gn_table_*`、`NativeTableStorage`、`TableStorage`。
- **有间接依赖**：所有 code 表都经由 `db.Table`，当 native 表被选中时自动走 native；反之自动走 Java。即 code 的存储后端选择权完全在 `Table`，不在 code。

---

## 5. 如果要让 code “走 native”，真实接缝在哪

### 5.1 先厘清：存储层已经是 native

在 native BufferMgr 周期内，code 的表 I/O 已经由 `Table` 路由到 native B+ 树（§4.3）。因此“让 code 走 native”若指**替换表存储**，这件事在 L1 已完成，L2 code 片再做同一件事是重复劳动。

真正剩下的工作量在 **Table 之上的 code 语义/对象层**：

### 5.2 code 侧每条调用链的成本形状

| 链 | 现状（含行号） | 能否靠 native 存储直接消除 |
|---|---|---|
| 单点取指令 | `addrMap.getKey` → `cache.getIfValid` → `instAdapter.getRecord` → `DBRecordCodec.decode` → `cache.getInstruction` → 构造/刷新 `InstructionDB`（[CodeManager.java:1227-1245](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L1227-L1245)、`:3340-3386`） | 表访问已 native；剩余是 **DBRecord 分配 + 对象缓存 + prototype 数组查** |
| 取包含指令 | `getInstructionBefore` → `Table.getRecordBefore`；再解地址比较（[CodeManager.java:960-1001](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L960-L1001)、`:1337-1358`） | 表访问已 native；剩余是地址解码与长度/override 判断 |
| 范围遍历 | `AddressKeyRecordIterator` → `Table` 迭代器 → 每记录 decode → `CodeUnitCache`（[AddressKeyIterator.java:142-211](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressKeyIterator.java#L142-L211)、[InstructionRecordIterator.java:72-81](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/InstructionRecordIterator.java#L72-L81)） | 表迭代已 native；剩余是 **每条记录一个 DBRecord + 一个 Java 对象** |
| 全量 code unit | 指令树 + 数据树 + 内存地址集三方归并（[CodeUnitRecordIterator.java:47-134](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeUnitRecordIterator.java#L47-L134)） | 仍是两棵树 + 地址集；native 无法自动合并 |
| 建指令 | prototype 表写入 + instructions 表写入 + context + cache（[CodeManager.java:650-682](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L650-L682)） | 单条 put 已 native；剩余是多次独立表操作与锁内对象工作 |
| 删范围 | 多表 range delete + cache 失效（[CodeManager.java:754-783](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L754-L783)） | range delete 已 native；剩余是多表事务顺序 |
| 内容变更扇出 | 任何字节写入 → `CodeManager.memoryChanged` → 全 cache 失效（[MemoryMapDB.java:471-476](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java#L471-L476)、[CodeManager.java:2875-2877](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java#L2875-L2877)） | 与存储无关，是 code 侧缓存策略 |

### 5.3 可行的切入点（按代价从低到高）

1. **测量优先（不改产品代码）**
   - 用现有探针体例（`docs/programdb/tools/L1TableProbe.java` 等）在 notepad++ 全量分析上统计：
     code 侧总时间里，`Table` 调用（已 native）占多少、`DBRecordCodec.decode` 占多少、`CodeUnitFactory` 对象构造占多少、`AddressMap.getKey/decodeAddress` 占多少、`CodeUnitRecordIterator` 归并占多少。
   - 判据：若 `Table` 之外的 code 层占比很低，则 **L2 code 片没有可证明的收益，应停**；这与 `design/l2-planning-assessment.md:242-252` 把指令流水线列为“下策”一致。

2. **只读批量投影游标（最像 M1 的形态）**
   - 在 `TableStorage` 之外新增一个 code 专用只读 FFI：按地址范围返回 `(key, protoID, flags)` 或 `(key, datatypeID)` 的**原语元组页**，避免每条记录构造成 `DBRecord`。
   - 复用现有 native B+ 树游标，不新增磁盘结构；开关独立（例如 `ghidra.db.nativeCode.enabled`）。
   - 差分对象：`CodeManager.getInstructions/getDefinedData` 的 Java 路径，逐条比较 key/字段。
   - 前置：确认 `DBRecordCodec.decode` + `DBRecord` 分配确实是热点；否则收益接近 0。

3. **code unit 归并下移（代价高，需单独立项）**
   - 把 `Instructions` + `Data` 两个迭代器 + 地址集的归并改成一次 native 扫描。
   - 需要新的“code unit 视图”或辅助索引；会引入双写/重建/一致性问题，且磁盘格式与 Java 交叉打开是硬约束，不建议在没有测量证据时做。

### 5.4 明显不可行或代价过高的方向

| 方向 | 结论 | 原因 |
|---|---|---|
| 把 `CodeManager` 整体下沉 Rust | **不可行** | 依赖 `DataTypeManager`、`ProgramContext`、`ReferenceManager`、`SymbolManager`、属性表、事件、`ProgramChangeSet` 语义；`semantic-boundary.md` §5 已判“Rust 重写语义层不可行” |
| 新增统一 code-unit 持久 B+ 树并双写 | **代价过高** | 破坏 `.gbf` 表布局兼容（Java/native 必须交叉打开，`l1-table-dbrecord-design.md` §3.6）；每次指令/数据写都要维护第二结构；恢复/undo 要重写 |
| 批量 put ABI 直接替换逐条 put | **暂不采纳** | DA45 冻结“逐条记录级调用、不做批量 get”；批量写还会改变失败原子性与 `failed_index` 语义；收益未测 |
| 用 native 替代 `DBRecord` 公开对象 | **不可行** | `DBRecord` 是 `db.*` 公开值对象，被大量消费者直接使用；跨边界只能传记录字节（`l1-table-dbrecord-design.md` §1.1、§3.1） |
| 让 native 表脱离 native BufferMgr 单独跑 | **禁止** | 硬约束：不得“Rust B+ 树 + Java BufferMgr”，否则第二套日志/页缓存（`l1-table-dbrecord-design.md` §3.3、§3.4） |

### 5.5 硬约束清单（code 片必须全部满足）

1. **磁盘格式不变**：表名、列序、schema 版本、键编码都不变；Java 与 native 两端可交叉打开、读、写。
2. **单一事务/日志**：所有写进入同一 `BufferMgr` 的 checkpoint/undo，不新增第二套日志。
3. **整表选后端**：native 一旦选中，失败直接抛，不允许按方法/按记录回退。
4. **公开面不变**：`Listing`/`CodeManager`/`Instruction`/`Data`/迭代器契约与异常类型保持。
5. **事件与语义层留 Java**：`ProgramEvent`、`ProgramChangeSet`、`Transaction` 语义不能下沉。
6. **地址键固定为 long**：`AddressMap` 编码/解码保持在 Java；native 只接收 long 键。
7. **单 handle 约束**：同一源文件第二个 native 句柄会让表回退 Java。
8. **门禁**：G6 回归护栏（cycle ON−OFF ≤ 6.0 s 且 ≤ 10%）；测试结论按 JUnit XML 四元组。
9. **无第三方依赖**：Rust std-only；panic 必须 `catch_unwind`。

---

## 6. 建议的切入点与前置依赖

### 6.1 建议

1. **先测量，再决定是否立项 LS-code**。测量项见 §5.3-1；产物应是分桶表（Table 内 / decode / 对象构造 / 地址映射 / 归并）。
2. 若测量显示 code 层的 `DBRecord`/对象构造是显著项，再做 **M1 式只读投影游标**（§5.3-2），不要一开始就动写路径或统一索引。
3. 切片编号沿用治理规则：在 `STAGE-INDEX.md` §4.1 增加 `LS-code`（或复用的 `LS-2`），补“范围 + 前置 + 验收口径来源”，并记 DA。`LS-2` 目前只是占编号、未立项（`STAGE-INDEX.md` §4.1）。
4. 测试：code 域用 `:Base:test` 的 `CodeManagerTest`/`CodeManager64Test`/`ListingTest`；存储投影追加 `:DB:test` 的差分用例；所有结论按 JUnit XML 聚合。

### 6.2 前置依赖

- [ ] 在 native BufferMgr + 三开关下复跑一次 G6，确认 `Instructions`/`Data` 的 native 路由真实生效（日志/统计有 native 调用计数）。
- [ ] 建立 code 侧调用分桶探针（不改产品代码），拿到 §5.3-1 的数字。
- [ ] 与 mem owner 对齐 `native/.../src/db/mod.rs`、`ghidra_native_db.h`、`Table/TableStorage/DBRecordCodec` 的编辑窗口。
- [ ] 明确 code 片只读/写路径的阶段划分（类比 mem 的 M1/M2/M3），以及每阶段回退开关。
- [ ] 明确验收语料与差分判据：至少两个大语料；指令/数据 key 与字段逐条比较；`.gbf` 逐文件 sha256 兜底。

### 6.3 不建议现在做的事

- 不要在 code 包内直接引入 `gn_table_*` 或 `NativeTableStorage`。
- 不要为 code 新增独立持久表/索引。
- 不要把 code 迁移作为 L2 的第一片（治理文档已将其排后：`STAGE-INDEX.md` §4 第 3 行）。
- 不要修改 mem 包或 `l1/mem` 正在编辑的 native 文件。

---

## 7. 结论摘要

1. **没有 `CodeManagerDB`**；code 域入口是 `ListingDB` → `CodeManager`，四张 long-key 表 + 原型/长度辅助表。
2. **code 的存储已经能走 native**：`Table`/`TableStorage`/`NativeTableStorage` 在 master 上完整存在，code 的 schema 全部在白名单内；native 只在三开关 + native BufferMgr 下生效。
3. **L1 的 `long_btree` 不在 master**：`l1/btree-next` 已废弃且未合并；master 用的是 `btree/*` + `table.rs` 的持久引擎。code 不直接依赖任何 native 符号。
4. **mem 并行是文件级隔离的**：mem 独占 `mem/**`、`mem.rs`/`ffi_mem.rs`、计划的 `NativeMemoryView.java`；共享点是 `db/mod.rs`、C ABI 头文件、以及未来的 `Table/TableStorage` 扩展。code 片只改 `code/**` + 独立新文件即可无写冲突。
5. **真正的 code native 接缝在 Table 之上**：DBRecord 分配、对象缓存/构造、prototype 数组查、地址映射、三路归并迭代；其中最可行的是“只读投影游标”，最不可行的是整体下沉 manager 或新增统一 code-unit 持久树。
6. **基线可用**：worktree `d:\prog\github\ghidra-l2code`（`l2/code@459cd0dfc5`）Java 编译通过（1m14s），Rust `cargo check` 通过（2.52s）；构建需本地 `dependencies/`（已链接主仓的 ignored 目录）。
