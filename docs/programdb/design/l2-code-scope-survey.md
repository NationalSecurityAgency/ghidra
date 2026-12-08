# L2 code 片范围勘定（`LS-2`）

**目的**：把 `l2-planning-assessment.md:283`／`:289` 的「代码量/依赖面尚未盘点」转成**可复跑的数字**，
使 §3 第 4 条「三类清单」与 §3 第 6 条「回滚与停车条件」有可写的输入。

**证据目录**：`docs/programdb/evidence/l2-code/20261208-scope/`
（`raw.txt` = 脚本原始输出；`extended.txt` = 包外三个数及取样命令）。

**口径**：本勘定只测**静态规模与耦合点**，不含性能 —— 性能归 `LS-1` 收口后实测，
`l2-planning-assessment.md:229-230` 的收益数字仍然作废，本文不复活任何收益主张。
**行数口径**：`Get-Content | Measure-Object -Line` 得到的**非空行**（空行不计），
故同一个文件里本文的行数会小于编辑器显示的总行数（例如 `FileBytesAdapterV0.java` 本文计 192、含空行 219）。
凡与代码定位相关的引用一律给 `文件:行号`，不靠行数推算。

---

## 一、包级范围表

| 包（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/…`） | 文件数 | 行数 | `import db.*` | 精确 `db.X` 导入 | `putRecord` | `getRecord` |
|---|---|---|---|---|---|---|
| `database/code`（**本片主体**） | 32 | 9,488 | 14 | 15 | 19 | 27 |
| `database/symbol`（`LS-3` 已完成） | 45 | 10,958 | 23 | 28 | 13 | 17 |
| `database/mem`（`LS-1` 已完成） | 22 | 7,039 | 6 | 16 | 11 | 0 |
| `database/map`（`UC-C1`） | 13 | 3,663 | 6 | 7 | 4 | 1 |
| `model/listing`（接口层） | 71 | 12,042 | **0** | 1 | **0** | **0** |
| `database`（顶层，含 `ListingDB`） | 23 | 7,488 | — | — | — | — |

复跑：`& .\docs\programdb\tools\l2-code-scope.ps1`（输出列见脚本头注释）。

## 二、两个反直觉的数（先纠三个印象）

1. **「`CodeManager` 重依赖 `db.*`」在包级不成立**：`database/code` 只有 **14** 处 `import db.*`，
   比已完成的 `symbol` 包（**23** 处）还少；`putRecord` 19 次/`getRecord` 27 次，与 `symbol`（13/17）、
   `mem`（11/0）同量级。**`LS-3` 是在更重的 `db.*` 依赖下完成的功能等价性证明**，机制可复制。
2. **接口层不碰存储**：`model/listing` 71 文件/12,042 行，`import db.*` = **0**、`putRecord`/`getRecord` = **0**。
   `Listing` 是纯语义接口，它本身不是迁移对象 —— 迁移对象是实现它的 `ListingDB`。
3. **`CodeManager` 不是 `Listing` 的实现**：`ListingDB.java:39` 才是 `implements Listing`；
   `CodeManager.java:50` 是 `public class CodeManager implements ErrorHandler, ProgramDBModule {`，
   `@Override` 仅 9 处。这一条决定片边界：**改 `CodeManager` 不改接口签名**。

## 三、为什么 `LS-2` 不等于「code 包」

三块包外依赖，任一块漏掉都会让片边界失效：

| 包外耦合 | 量 | 位置 | 对片边界的影响 |
|---|---|---|---|
| `ListingDB` 的委托 | **63** 处 `codeMgr.`；文件 453 行 | `program/database/ListingDB.java` | `Listing` 的每个 code-unit 方法都经 `ListingDB` 转发，改 `CodeManager` 必须同步改这 63 处转发 |
| `Listing` 接口面 | 945 行、**57** 个方法名／**75** 个声明（含重载） | `program/model/listing/Listing.java` | 接口方法一旦签名不变，932 个消费文件全部无需改动 → **这是必须钉住的不变量** |
| 对象图中心性 | **18** 个文件引用 `CodeManager` | 含 `FunctionManagerDB:68`、`MemoryMapDB`、`ProgramRegisterContextDB`、`SymbolManager`、`BookmarkDBManager`、`InstructionBlock`、`CommentHistoryAdapter`、`CodeUnitCache` | `CodeUnitDB`/`DataDB`/`InstructionDB`/`DataComponent`/三个 iterator 的构造函数都以 `CodeManager` 为参数；下移它就得处理这 6 类子对象 |

消费面：`getListing()` 出现在 **932** 个文件（`Ghidra/Features/Base` 594、`SoftwareModeling` 50、
`FileFormats` 46、`Decompiler` 32、`VersionTracking` 31…，共 15,877 个 java 文件中被扫到）。
⇒ **`Listing` 接口 + 932 个消费文件 = 本片的不改边界**；可改边界 = `CodeManager` + `code` 包 32 文件
+ `ListingDB` 的 63 处委托 + 6 类子对象的构造参数传递。

## 四、判断（三条，可直接进 §3 第 4/6 条）

1. **技术可行**：功能等价性已有可复制的手段 —— D7 trace（`MemTableTraceDriver` 口径）、
   两引擎双向互读、无 JVM 读库（`native_reader.rs`）。`LS-3` 用同一套证明过 45 文件/10,958 行的片。
2. **工程量在「对象图解耦」，不在「改 db 调用」**：`db.*` 面比 `LS-3` 小；真正的成本是
   `CodeManager` 作为 6 类子对象构造入参的中心性 —— 需要先定「子对象持句柄还是持 manager」。
3. **范围建议**：`LS-2` 片 = `CodeManager` + `code` 包 + `ListingDB` 的 code 委托；
   `Listing` 接口与 932 个消费者冻结；`FunctionManagerDB`/`MemoryMapDB`/`SymbolManager` 等 18 个引用点
   只允许改「构造参数怎么传」，不允许改它们的行为。

## 五、仍未测（不掩盖）

- **竞态是否稳定触发**：未测，是独立任务（计划 Task 3），本勘定不能代替。
- **本片功能等价性**：未测 —— 按 DA16 判据在实现后跑，不存在预支结论。
- **性能**：不在本勘定范围；`l2-planning-assessment.md:229-230` 的收益数字仍作废，
  本文任何数字都不得被引作 L2 收益或 G6 达标依据。
