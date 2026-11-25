# Ghidra 老 CLI / Headless 兼容面盘点（阶段 2）

> 状态：草稿骨架，随查随补。
> 作者：s3-cli（阶段 2 CLI/Headless 兼容面调查员）
> 范围：仅调查与文档，不改产品代码。这些事实用于 D8 决策。

## 一句话结论

老 CLI 兼容面分三条独立路径：`analyzeHeadless` 参数面（含脚本钩子）、`GhidraScript` + `DecompInterface` 调用面、`ifacedecomp/consolemain` 文本 CLI；阶段 1 的 Rust 进程壳只覆盖 ghidra_process.cc 管道协议，**未覆盖**后两条，冻结接口时必须显式取舍。

## 1. analyzeHeadless 命令面

入口：`Ghidra/Features/Base/src/main/java/ghidra/app/util/headless/AnalyzeHeadless.java:118`（`launch(...)`），参数枚举在同文件 `:45-78`（`private enum Arg`），解析循环约 `:260-360`。启动脚本 `Ghidra/RuntimeScripts/support/analyzeHeadless.bat` 以 dev 模式启动。

| 分组 | 参数（定义行） | 语义与备注 |
|---|---|---|
| 输入/工程 | `-import` :47 | `[<directory>|<file>]+`，可重复；解析 :307-324，校验路径存在、`HeadlessAnalyzer.checkValidFilename` |
| 输入/工程 | `-process` :48 | `[<project_file>]`，已有工程中处理 |
| 输入/工程 | `-overwrite` :55 | 覆盖已有导入文件 |
| 输入/工程 | `-recursive` :57 | 目录递归导入 |
| 输入/工程 | `-readOnly` :58 | 只读模式 |
| 输入/工程 | `-deleteProject` :59 | 完成后删除工程 |
| 脚本钩子 | `-preScript` :49 | `<ScriptName>`，解析 :289-294：`Pair<scriptName, scriptArgs>`，`getSubArguments` 收集子参数 |
| 脚本钩子 | `-postScript` :50 | `<ScriptName>`，解析 :295-300，同样支持子参数；**反编译触发常用钩子** |
| 脚本钩子 | `-scriptPath` :51 | `"<path1>[;<path2>...]"`，解析 :301-303 → `options.setScriptDirectories(...)` |
| 脚本钩子 | `-propertiesPath` :52 | `"<path1>[;<path2>...]"`，解析 :304-306 → `setPropertiesFileDirectories(...)` |
| 脚本钩子 | `-scriptlog` :53 | 脚本日志路径 |
| 日志 | `-log` :54 | 日志路径 |
| 分析控制 | `-noanalysis` :60 | **反编译相关**：跳过分析，用于自定义/脚本驱动分析流程 |
| 分析控制 | `-analysisTimeoutPerFile` :63 | `<timeout in seconds>`，每文件分析超时；冻结时需保留 |
| 分析控制 | `-processor` :61 | `<languageID>`；`-cspec` :62 `<compilerSpecID>` 指定语言/编译器 |
| 分析控制 | `-max-cpu` :70 | 最大 CPU 核数 |
| 连接器 | `-connect` :65 / `-p` :66 | `[<userID>]` 连接共享工程 / 密码 |
| 连接器 | `-commit` :67 | `["<comment>"]` 提交变更 |
| 连接器 | `-keystore` :64 / `-okToDelete` :68 / `-allowAllAccess` :69 | 证书库、删除确认、全访问 |
| 加载器 | `-loader` :72 / `-loader-*` :73-78 | `Loader.COMMAND_LINE_ARG_PREFIX`，透传给加载器；`LOADER_ARGS.matches` 用 `startsWith` |
| 库搜索 | `-librarySearchPaths` :71 | `<path1>[;<path2>...]` |
| 镜像 | `-mirror` :56 | 导入时镜像文件 |

参数名大小写不敏感（`Arg.matches` 用 `equalsIgnoreCase`，:99-101）。参数名变更需同步 `analyzeHeadlessREADME.html`（:43 注释）。

**反编译相关重点**：`-noanalysis` 关闭自动分析，常与 `-postScript` 搭配让脚本自行控制反编译时机；`-postScript`/`-scriptPath` 是用户注入反编译逻辑的稳定扩展点；`-analysisTimeoutPerFile` 与脚本内 `decompileFunction(..., timeoutSecs, ...)` 的超时是两个独立旋钮，兼容壳需分别透传/尊重。

## 2. 脚本 API 调用模式（GhidraScript + DecompInterface）

典型调用序列（官方 javadoc，`Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompInterface.java:50-74`）：

```java
DecompInterface ifc = new DecompInterface();
ifc.setOptions(options);                 // 全局选项
// ifc.toggleSyntaxTree(false);          // 关闭语法树
// ifc.toggleCCode(false);               // 关闭 C 代码
// ifc.setSimplificationStyle("normalize");
ifc.openProgram(program);                // 绑定程序，启动 decompiler 进程
DecompileResults res = ifc.decompileFunction(func, 0, taskmonitor);
if (!res.decompileCompleted()) { ... }
ClangTokenGroup tokgroup = res.getCCodeMarkup();
```

阶段 0 真实例子 `docs/stage0/tools/Stage0DecompileTrigger.java:15-36`（GhidraScript 子类）：`new DecompInterface()` → `openProgram(currentProgram)` :17 → `toggleSyntaxTree(true)` :21 → `decompileFunction(f, 120, TaskMonitor.DUMMY)` :26 → `r.getDecompiledFunction().getC()` :27-28 → `dispose()` :35（finally 块）。

其他调用模式（供覆盖面参考）：
- `Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/component/Decompiler.java:68-84`：缓存 `DecompInterface`，按 program 复用，`openProgram` :79、`decompileFunction(..., timeout, monitor)` :57。
- `Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/flatapi/FlatDecompilerAPI.java:85-86`：`decompiler = new DecompInterface(); decompiler.openProgram(...)`，flat API 封装。
- `Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/parallel/DecompilerCallback.java:101-123`：对象池 + 工厂 `new DecompInterface().openProgram(program)`，并行反编译。
- `Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/util/FillOutStructureHelper.java:334-340`：`toggleCCode(true)` + `setSimplificationStyle("decompile")` + `openProgram`。

**冻结要点**：调用面核心是 `new DecompInterface() → [setOptions/toggle*/setSimplificationStyle] → openProgram(Program) → decompileFunction(Function, int timeoutSecs, TaskMonitor) → DecompileResults.{decompileCompleted(),getDecompiledFunction().getC(),getCCodeMarkup()} → dispose()`。Rust 兼容壳要保留这些类/方法签名与语义，脚本才能不改代码运行。

## 3. decompile.exe 的独立 CLI 面（text 控制台，独立于管道协议）

这一族是 **decompiler 进程的可选"文本命令控制台"入口**，与阶段 1 使用的 `ghidra_process.cc` 管道协议是两条不同路径：

| 文件 | 角色 | 关键行 |
|---|---|---|
| `consolemain.cc` | 控制台程序 `main()`：解析 `-i <initscript>`、`-s <path>`(可多次，追加 sleigh 搜索路径)，`startDecompilerLibrary(ghidraroot, extrapaths)` :194-206；构造 `IfaceTerm("[decomp]> ", cin, cout)` :211；`IfaceCapability::registerAllCommands` :212；注册控制台专属命令 `load`/`addpath`/`save`/`restore` :215-218；`pushScript(initscript,"init> ")` :220-227；`mainloop(status)` :230 | 接受 `-i`、`-s` 两种命令行参数 |
| `ifaceterm.cc` | `IfaceTerm`（`IfaceStatus` 子类）终端/流控制：提示符、行读取、密码回显关闭（`__TERMINAL__` termios :24-45）、脚本流栈 `pushScript`/`popScript` | 无独立 `main()`，仅控制台前端实现 |
| `ifacedecomp.cc` | `IfaceDecompCapability::registerCommands` :34 注册全部反编译相关文本命令；`mainloop` :3730-3744 反复 `writePrompt`+`execute` 直到 `done` 或流结束；`IfcSource::execute` :3751 执行 `source <file>` 脚本 | 命令注册表 :34-~100 |

**文本命令面**（`registerCom(命令, 首词[, 子词])`，:37 起）：
- 会话/文件：`quit` :40、`history` :41、`openfile [write|append]` :42-43、`closefile` :44、`echo` :45、`source <file>` :47。
- 选项/解析：`option` :48、`parse file` :49、`parse line` :50、`adjust vma` :51。
- 加载：`load function` :52、`load addr` :53、`read symbols` :54、`clear architecture` :55。
- 映射：`map address|hash|param|return|function|externalref|label|convert|unionfacet` :56-64。
- 反汇编/反编译：`disassemble` :65、`decompile` :66、`dump` :67、`binary` :68。
- 强制/覆盖：`force goto|varnode|datatype` :69-71、`override prototype|jumptable|flow|destination` :72-75。
- 全局/死代码：`deadcode delay` :76、`global add|remove` :77-78。
- 打印/分析：`print*(...)` 系列、`print tree/high/...`、`graph dataflow/controlflow/dom`、`callgraph *`、`produce c/prototypes`、`analyze range` 等（ifacedecomp.cc 各处 `IfcPrint*`/`IfcGraph*`/`IfcCallGraph*`/`IfcProduce*`）。

**与管道协议的关系**：
- 管道协议（`ghidra_process.cc`）：`main` :511 起，走 socket/`nc -l -U` :41，按 `commandmap` :492-498 接收 `registerProgram`/`deregisterProgram`/`flushNative`/`decompileAt`/`structureGraph`/`setAction`/`setOptions` 等命令，是 **Java 端 `DecompInterface` 实际走的通道**（见第 2 节）。
- 文本控制台（`consolemain.cc` + `ifaceterm.cc` + `ifacedecomp.cc`）：`main` 起本地 `IfaceTerm` 循环，人/脚本从 stdin 或 `source` 文件逐行输入命令，不经过 socket 管道协议。`ghidra_process.cc` 也有自己的 `main` :511，二者**互斥**——一个 decompiler 进程要么是管道服务端，要么是文本控制台，取决于构建/启动方式。
- 结论：阶段 1 的 Rust 进程壳只复刻了 `ghidra_process.cc` 的 `commandmap` 管道协议；`consolemain`/`ifaceterm`/`ifacedecomp` 的文本 CLI（含 `-i`/`-s` 参数、`source` 脚本、~100 个 `Ifc*` 命令）是**未覆盖的独立兼容面**，主要面向开发者调试与自动化测试，非典型用户路径。

## 4. 兼容性范围建议

| 兼容面 | 是否必须保持 | 理由 / 演进方向 |
|---|---|---|
| `analyzeHeadless` 全参数（含 `-import`/`-process`/`-postScript`/`-scriptPath`/`-readOnly`/`-noanalysis`/`-analysisTimeoutPerFile`/`-processor`/`-cspec`） | **必须冻结**，大小写不敏感 | 用户脚本与 CI 直接依赖；参数名是事实标准，变更即破坏 |
| `-preScript`/`-postScript` + 子参数 | **必须保持** | 反编译触发的主入口；`getSubArguments` 语义要保留 |
| `DecompInterface` 调用序列（第 2 节） | **必须冻结**类/方法签名与语义 | 脚本无需改代码即可运行的前提；`GhidraScript` 子类直接 `new DecompInterface()` |
| `DecompileResults` 结果面（`decompileCompleted`/`getDecompiledFunction().getC()`/`getCCodeMarkup`） | **必须保持** | 脚本读取反编译产物的唯一稳定接口 |
| `consolemain`/`ifaceterm`/`ifacedecomp` 文本 CLI（`-i`/`-s`、`source`、~100 `Ifc*` 命令） | **可演进**，文档标注为开发者面 | 非典型用户路径；Rust 内核可暂不实现，或提供等价 `decompile` 子命令覆盖核心命令（`decompile`/`dump`/`print`/`disassemble`）即可 |
| `ghidra_process.cc` 管道协议 `commandmap` | **保持**（阶段 1 已覆盖） | `DecompInterface` 底层依赖；Rust 壳已实现 |

## 5. 供 D8 的决策输入（这些事实用于 D8 决策）

1. **CLI 兼容形态**：Rust 内核应优先提供 `analyzeHeadless` 等价子命令/参数转发层，复用现有参数名（大小写不敏感）；不建议另起一套 CLI 语法。这样用户脚本与 CI 切换代价最小。
2. **反编译脚本兼容**：Rust 内核需暴露与 `DecompInterface` 同名同签名的绑定（`new/toggleSyntaxTree/toggleCCode/setSimplificationStyle/openProgram/decompileFunction/dispose`），并在结果侧提供 `DecompileResults` 等价物；否则 GhidraScript 存量脚本全部失效。
3. **文本 CLI 取舍**：`consolemain`/`ifaceterm`/`ifacedecomp` 的文本命令面（~100 命令）优先级低——建议 D8 将其定为"Rust 内核可选适配层"，先实现核心 `decompile`/`dump`/`print`/`disassemble` + `source`/`-i` 脚本，其余按需补齐，文档明确其为开发者/测试面而非用户依赖。
4. **参数双旋钮**：`-analysisTimeoutPerFile`（分析级）与 `decompileFunction(...,timeoutSecs,...)`（函数级）是独立超时，兼容壳需分别透传，不可合并。

## 遗留问题

- `ifacedecomp.cc` 完整命令表（~100 个 `Ifc*`）未逐一列举，仅按 `registerCommands` 行号 + 分类概述；D8 如需精确命令集可重跑 grep 完整清单。
- `ghidra_process.cc` 管道协议细节（`commandmap` 全部命令、消息格式）未展开——属阶段 1 范围，本报告仅标注其与文本 CLI 的互斥关系。
- `AnalyzeHeadless.java` 解析循环其余参数（`-loader-*` 透传、`-librarySearchPaths` 等）语义未逐一展开，建议 D8 冻结前对照 `analyzeHeadlessREADME.html` 补全。