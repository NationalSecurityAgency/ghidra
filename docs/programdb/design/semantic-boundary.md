# Ghidra ProgramDB 语义层 / db 存储层耦合面调研

> 状态：调研完成（2026-11-25）。范围：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database` 与 `.../program/model`。
> 目标：判断"Rust 重写存储引擎、保留 Java 语义层"的可行边界。
>
> **修订（2026-12-14，DA171）**：§5 的判定「Rust 重写语义层不可行」被 T1 目标规格改写为「可行，但属重写级工程」——路线是**签名留 Java、语义归 Rust**（`t1-target-spec.md` §3/§4），§5 的三条障碍转为每域必须逐条处置的清单。原文保留以便取证。

# 概览

- ProgramDB（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDB.java`）是 `ghidra.program.model.Program` 接口的**唯一生产实现**，同时对下把 `ghidra.framework.db`（`DBHandle`/`Table`/`Record`）包装成"有语义的对象图"（Program / Listing / Memory / SymbolTable / Reference / DataType / Function）。
- 因此它是**语义化门面（semantic facade）**：上层只认 `program.model.*` 接口，`db.*` 的 `import` 全部收敛在 `program/database` 一侧；据另一份报告 `docs/programdb/design/db-layer-seam.md`，`db` 包对 `ghidra.program.*` 零 import，语义与存储在源码级完全解耦，耦合只出现在边界（Application/TaskMonitor/上层 `program/database`）。
- 结论（本文件 §5 展开）：**Rust 重写"存储层"可行**（`db` 包是自洽的表/记录/事务/锁内核，无语义依赖）；**重写"语义层"不可行**（`Program` 契约规模、事件/undo 语义、Address/DataType 编码均绑死 Java 对象模型）。
- 规模锚点：`program/database` 382 文件 / 108,301 行；`program/model` 695 文件 / 124,229 行。

## 1 Program 契约规模

- 接口位置：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/listing/Program.java:59`
  `public interface Program extends DomainObject, ProgramArchitecture, DataTypeStore`（文件共 648 行）。
- **直接方法数 ≈ 52**（grep `^\t(public |default |[A-Za-z])[^(]*\([^;{]*\);$` 命中 51 行，其中 1 行是字段 `JANUARY_1_1970`（:85），扣除后 50 个抽象方法；另有 2 个 `default` 方法 `getProgramArchitecture()`（:95）、`getProgramArchitectureSummary()`（:100）带方法体，未被该 grep 计入）。
- 量级判定：**几十（约 50）个直接方法**，加上 3 个父接口（`DomainObject` / `ProgramArchitecture` / `DataTypeStore`）继承来的成员，实际要实现/代理的契约面达到**上百个成员**；且返回类型全是语义类型（`Listing`/`Memory`/`SymbolTable`/`ReferenceManager`/`ProgramBasedDataTypeManager`/`FunctionManager`/`AddressMap`/`ProgramContext`/`AddressFactory`/`RelocationTable`/`EquateTable`/`BookmarkManager`/`PropertyMapManager`/`ProgramChangeSet`/`Namespace`…），每个都又是一个大接口。
- 结论：这是**契约规模**问题而非单个方法难度问题——任何"保留 Java 语义层"的方案都必须原样实现这 50+ 方法并委托给下层，无法回避。
- （未完全核实）未逐一展开 3 个父接口的成员数，"上百"为粗估。

## 2 import db.* 分布

- **口径分歧（如实标注）**：本文件实测 `^import db\.`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database`，**387 处命中**，与 coordinator 转述的 "387 处" 一致）；而 coordinator 同时转述"`^import db.` 精确匹配只 31 处"。二者不可能同时成立，**本文件采信 387**（工具实测，250 条已列出、完整清单溢出到 spill 文件），"31" 未能复现，标为**未核实/口径不明**（可能是某子目录或某更严格模式的计数）。
- 分布形态：两种风格并存——`import db.*;`（通配，占多数，如 `code/CodeManager.java:21`、`function/FunctionManagerDB.java:26`、`symbol/EquateManager.java:21`、`references/ReferenceDBManager.java:23`、`module/ModuleManager.java:22`、`data/CompositeDBAdapter.java:20`）与精确单类导入（`ProgramDB.java:25` 仅 `import db.DBHandle;`、`code/CodeUnitDB.java:24` 仅 `import db.DBRecord;`、`map/AddressMapDB.java:21` 仅 `import db.DBHandle;`）。
- 主要使用 `db` 的管理器类（file:line）：
  - `program/database/ProgramDB.java:25`（`import db.DBHandle;`）——门面自身，只持 `DBHandle`。
  - `program/database/code/CodeManager.java:21-22`（`db.*` + `db.util.ErrorHandler`）——指令/代码单元，**重**。
  - `program/database/function/FunctionManagerDB.java:26`（`db.*`）——函数表，**重**。
  - `program/database/references/ReferenceDBManager.java:23-24`、`symbol/EquateManager.java:21-22`、`module/ModuleManager.java:22-23`、`properties/PropertyMapDB.java:21-22`、`util/SharedRangeMapDB.java:21-22`、`data/ArchiveDataTypeManagerDB.java:21-23`（含 `db.Transaction`）——均 `db.*` + `ErrorHandler`。
- 判读：`db` 的类型（`DBHandle`/`DBRecord`/`Table`/`Field`/`Schema`/`Transaction`/`RecordIterator`/`DBLongIterator`/`buffers.*`）几乎出现在每个子包，说明 `program/database` 是**整体贴着 db API 写的**，不存在"只在一小撮适配器里用 db"的薄边界。
- 与 `db-layer-seam.md` 的关系：那边结论是 `db` 包零 `import ghidra.program.*`（反向无依赖）；本节的 387 是**正向**依赖计数，两者不矛盾，合起来即"单向依赖、边界在 `program/database`"。

## 3 事件·事务·锁·undo

- **事件（必须留 Java）**：`Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectAdapter.java:320-343` 的 `fireEvent` 受 `eventsEnabled` 开关控制；`program/database/ProgramDB.java:2054-2162` 在批量操作（如批量反汇编/批量创建）期间**禁用事件**，结束后再统一 fire。事件类型是 `DomainObjectEvent`/`ProgramEvent`（含 `DOME_` 常量），消费者是 UI/插件/分析器——**语义与 UI 耦合，无法下沉到 Rust 存储层**。
- **事务（可下沉，但模型极简）**：`Ghidra/Framework/DB/src/main/java/db/DBHandle.java:467-478` `startTransaction` 是 `synchronized` 的**单活事务**（同一 handle 同时只允许一个写事务，嵌套由同线程重入计数处理）；`:491-499` `endTransaction` 提交/回滚。原语简单（互斥 + 回滚点），**可下沉**；但注意 `db.Transaction` 是语义层可见类型（`data/ArchiveDataTypeManagerDB.java:22` 直接 import），下沉需保留等价句柄。
- **锁（可下沉）**：`Ghidra/Framework/Project/src/main/java/ghidra/util/Lock.java:23-30` `public class Lock extends ReentrantReadWriteLock`——纯 JDK 原语包装，语义为零，**可直接下沉/替换**。
- **undo（必须留 Java）**：undo 由 `ProgramChangeSet`（`Program.java:384` `getChanges()`）+ `program/database/ProgramDBChangeSet.java:21`（`import db.*`）+ 各 `*AdapterV0/V1/V2/V3` 版本化适配器实现，记录的是**语义级反向操作**（加/删函数、改类型、改注释），不是页/记录级快照。**与语义层同生共死**。
- 判定汇总：留 Java = 事件（监听/UI）、undo/ChangeSet、以及所有 `*Adapter` 版本迁移逻辑；可下沉 = 事务互斥原语、读写锁、页缓存（`program/database/DbCache.java:27-35` 无锁缓存 + `DbObject.java:118-138` modification count 刷新属存储层关注点，可下沉但需注意 `DbObject` 是语义对象基类）。

## 4 管理器清单

`ProgramDB.java` 的 getter 即门面暴露的管理器入口（行号据锚点）：

| 管理器 | getter | 对 db 依赖深度（粗判） | 依据 |
|---|---|---|---|
| `Listing` | `getListing():571` | **重** | 下挂 `code/CodeManager`（`db.*`）、`CodeUnitDB`、`InstructionDB`、`DataDB`，全部 `DBRecord` 直写 |
| `SymbolTable` | `getSymbolTable():576` | **重** | `symbol/*`（`EquateManager.java:21`、`LabelHistoryAdapter.java:21`、`FunctionSymbol.java:22`）均 `db.*`/`DBRecord` |
| `Memory` | `getMemory():591` | **中** | `mem/*` 多用 `DBRecord`（`UninitializedSubMemoryBlock.java:20`），但块数据走 `db.buffers.*`，边界较清晰 |
| `ReferenceManager` | `getReferenceManager():600` | **重** | `references/ReferenceDBManager.java:23-24`、`ToAdapter.java:26-27`、`FromAdapter.java:20-21` 全 `db.*` + `ErrorHandler` |
| `ProgramBasedDataTypeManager` | `getDataTypeManager():613` | **重** | `data/*` 版本化适配器成堆（`CompositeDBAdapterV0..V5V6`、`ArrayDBAdapterV0/V1`…），`ArchiveDataTypeManagerDB.java:21-23` 含 `db.Transaction` |
| `FunctionManager` | `getFunctionManager():618` | **重** | `function/FunctionManagerDB.java:26`、`FunctionDB.java:25`、`FunctionAdapterV0..V3` 全 `db.*` |

- 另有 `ExternalManager`（`external/ExternalManagerDB.java:23`）、`BookmarkManager`（`bookmark/BookmarkDBManager.java:26-27`）、`ModuleManager`（`module/ModuleManager.java:22-23`）、`EquateTable`、`RelocationTable`、`PropertyMapManager`（`properties/PropertyMapDB.java:21-22`）等，同为 `db.*` 重度用户。
- 粗判结论：**6 个核心管理器全部"重"或"中"**，没有一个是可以只靠薄适配就脱开 `db` 的；`Memory` 相对最轻（buffers 边界较清）。
- （未完全核实）深度分级为按 import 形态 + 子包文件密度的粗判，未逐一统计每个管理器对 `DBRecord`/`Table` 的调用次数。

## 5 迁移判定

**判定：Rust 只承担"存储"，Java 保留"语义"——方向可行；但"Rust 重写语义层"不可行。** 三大障碍：

1. **`Program` 契约规模**（§1）：`program/model/listing/Program.java:59` 约 50 个直接方法 + 3 个父接口，返回类型全是语义大接口（`Listing`/`Memory`/`SymbolTable`/`DataTypeManager`/`FunctionManager`…）。语义层是**接口树**而不是一层薄壳，重写等于重写整个 `program/model`（695 文件 / 124,229 行）。
2. **事件 / undo 语义**（§3）：`DomainObjectAdapter.java:320-343` + `ProgramDB.java:2054-2162` 的批量禁事件、`ProgramChangeSet` + 各 `*AdapterV0..V3` 的语义级反向操作，消费者是 UI/分析器。undo 记录的是"删了一个函数/改了类型"这类语义动作，存储层无法代劳。
3. **Address / DataType 编码在 db 记录里**（§2、§4）：`db.Record`/`Field`/`Schema` 的字段布局把 `Address`（`AddressMapDB`/`map/*`）、`DataType`（`data/CompositeDBAdapter*`、`ArrayDB`/`EnumDB`/`CategoryDB`）直接编码进记录；`ProgramContentHandler.java:22-24`（`db.DBHandle`+`db.Field`+`db.buffers.*`）是这种耦合的最集中处。Rust 若改记录编码，就必须同时改 Java 侧全部 `*Adapter` 的读写，等于重写语义层。

> **收编（DA66 → DA64）**：本节的判定（「Rust 重写语义层不可行」）**不是** L2 的否决依据，而是
> **L2 的范围收窄依据**——L2 由「语义层整体重写」收窄为「业务域纵向切片：表 + manager + 频繁调用它的
> 分析逻辑同片迁移」，三条障碍正是每片必须列出的清单（`STAGE-INDEX.md` §3-4）。
> 另 `:70` 的「`program/database` 与 `program/model` 原样保留 Java」是 **L1 阶段的立场**（换引擎不换语义），
> 与 L2 的纵向切片不矛盾：L1 不改它们，L2 按业务域逐片改。L2 定义见 `STAGE-INDEX.md` 与 DA64。原文保留以便取证。

**工作量量级估计（粗估，未做代码行级核算）**：
- 存储层（`Ghidra/Framework/DB`，`DBHandle`/`Table`/`Record`/`buffers`）Rust 重写：**中—大**（内核集中、无语义依赖，是 3 个障碍里唯一"干净"的一块）。
- 语义层（`program/model` + `program/database` 的 387 处 `db.` 依赖点）：**不可行/极大**（10 万行量级 + 版本化适配器矩阵 + 事件/undo 契约）。
- 推荐路线：Rust 实现存储内核并以 FFI/进程边界暴露 `DBHandle` 等价句柄，`program/database` 与 `program/model` **原样保留 Java**；即"换引擎不换语义"。

## 6 file:line 证据表

| # | 证据 | 位置 | 用途 |
|---|---|---|---|
| 1 | `DB_VERSION = 34` | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDB.java:129` | 存储格式版本，Rust 侧必须兼容 |
| 2 | `getListing()` | `.../program/database/ProgramDB.java:571` | 管理器入口 |
| 3 | `getSymbolTable()` | `.../program/database/ProgramDB.java:576` | 管理器入口 |
| 4 | `getMemory()` | `.../program/database/ProgramDB.java:591` | 管理器入口 |
| 5 | `getReferenceManager()` | `.../program/database/ProgramDB.java:600` | 管理器入口 |
| 6 | `getDataTypeManager()` | `.../program/database/ProgramDB.java:613` | 管理器入口 |
| 7 | `getFunctionManager()` | `.../program/database/ProgramDB.java:618` | 管理器入口 |
| 8 | 批量操作禁用事件 | `.../program/database/ProgramDB.java:2054-2162` | 事件语义留 Java |
| 9 | 无锁缓存 | `.../program/database/DbCache.java:27-35` | 存储层关注点 |
| 10 | modification count 刷新 | `.../program/database/DbObject.java:118-138` | 存储/语义交界 |
| 11 | `fireEvent` 受 `eventsEnabled` 控制 | `Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectAdapter.java:320-343` | 事件/UI 耦合 |
| 12 | `startTransaction` synchronized 单活 | `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:467-478` | 事务原语可下沉 |
| 13 | `endTransaction` | `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:491-499` | 提交/回滚 |
| 14 | `Lock extends ReentrantReadWriteLock` | `Ghidra/Framework/Project/src/main/java/ghidra/util/Lock.java:23-30` | 锁原语可下沉 |
| 15 | `public interface Program extends DomainObject, ProgramArchitecture, DataTypeStore` | `.../program/model/listing/Program.java:59` | 契约规模（约 50 直接方法） |
| 16 | `import db.DBHandle;` | `.../program/database/ProgramDB.java:25` | 门面仅持 handle |
| 17 | `import db.*;` + `db.util.ErrorHandler` | `.../program/database/code/CodeManager.java:21-22` | db 重度使用 |
| 18 | `import db.*;` | `.../program/database/function/FunctionManagerDB.java:26` | db 重度使用 |
| 19 | `import db.*;` + `ErrorHandler` | `.../program/database/references/ReferenceDBManager.java:23-24` | db 重度使用 |
| 20 | `import db.*;` + `ErrorHandler` | `.../program/database/symbol/EquateManager.java:21-22` | db 重度使用 |
| 21 | `import db.*;` + `ErrorHandler` | `.../program/database/module/ModuleManager.java:22-23` | db 重度使用 |
| 22 | `import db.DBHandle;` + `db.Transaction` + `ErrorHandler` | `.../program/database/data/ArchiveDataTypeManagerDB.java:21-23` | 事务类型对语义层可见 |
| 23 | `import db.DBHandle;` + `db.Field;` + `db.buffers.*;` | `.../program/database/ProgramContentHandler.java:22-24` | Address/DataType 编码耦合最集中处 |
| 24 | `import db.*;` | `.../program/database/ProgramDBChangeSet.java:21` | undo 与 db 记录同层 |
| 25 | 规模 382 文件 / 108,301 行 | `.../program/database` | 语义层体量 |
| 26 | 规模 695 文件 / 124,229 行 | `.../program/model` | 契约树体量 |
| 27 | `^import db\.` = 387 处 | `.../program/database`（实测） | 正向依赖计数（"31"未复现，见 §2） |
| 28 | db 包零 `import ghidra.program.*` | `docs/programdb/design/db-layer-seam.md`（引用，未改） | 反向无依赖，单向耦合 |

> 注：第 25–27 行为本次实测/转述锚点；第 1–24 行中标注"..."者为 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/` 前缀省略。第 28 行引自另一份报告，本文件未修改该报告。