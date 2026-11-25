# Ghidra 反编译器 Java API 面盘点（阶段 2 · Java 兼容壳接口冻结）

> 用途声明：**本报告记录的所有事实用于 D7 决策**（Java 兼容壳接口冻结设计决议）。阶段 2 只冻结接口设计，不改产品代码、不替换协议。

## 一句话结论

Java 调用方真正依赖的 SDK 门面是 `DecompInterface` + `DecompileResults`（及其返回的 `DecompiledFunction`/`ClangTokenGroup`），应逐字冻结；`DecompileCallback` 是与 Rust 后端对齐的查询契约，随协议冻结；`DecompileProcess`/`DecompileProcessFactory` 是进程管理内部实现，不属于 SDK 门面，可自由演进——阶段 1 已用 Rust 进程壳替换 decompile.exe 且 Java 侧零改动，正是这一分层的实证。

## 1. 公开门面类 `DecompInterface`

文件：`Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompInterface.java`

### 1.1 生命周期与程序绑定

| 方法签名 | file:line | SDK 契约？ |
|---|---|---|
| `public DecompInterface()` | `DecompInterface.java:158` | 是：构造入口 |
| `public synchronized boolean openProgram(Program prog)` | `DecompInterface.java:373` | 是：绑定程序、初始化后端 |
| `public synchronized void closeProgram()` | `DecompInterface.java:424` | 是：解绑程序 |
| `public void dispose()` | `DecompInterface.java:863` | 是：释放资源 |
| `public void stopProcess()` | `DecompInterface.java:843` | 是（可演进实现细节上的公共入口） |
| `public void resetDecompiler()` | `DecompInterface.java:853` | 同 stopProcess |

`openProgram` 主体（`:373-402`）检查语言是否支持 Pcode / 编译器是否为 `BasicCompilerSpec`，创建 `PcodeDataTypeManager`、`DecompileCallback`（`:393-394`），再 `initializeProcess()` 并 `decompProcess.isReady()` 校验后端可读——这是 Java→进程壳的启动接缝。

### 1.2 选项与配置

| 方法签名 | file:line |
|---|---|
| `public synchronized boolean setOptions(DecompileOptions options)` | `DecompInterface.java:661` |
| `public synchronized DecompileOptions getOptions()` | `DecompInterface.java:695` |
| `public synchronized boolean setSimplificationStyle(String actionstring)` | `DecompInterface.java:484` |
| `public String getSimplificationStyle()` | `DecompInterface.java:199` |
| `public synchronized short getMajorVersion()` / `getMinorVersion()` | `DecompInterface.java:956` / `:966` |
| `public synchronized int getSignatureSettings()` / `public boolean setSignatureSettings(int value)` | `DecompInterface.java:976` / `:988` |

### 1.3 反编译调用（核心重载）

| 方法签名 | file:line | 说明 |
|---|---|---|
| `public synchronized DecompileResults decompileFunction(Function func, int timeoutSecs, TaskMonitor monitor)` | `DecompInterface.java:769` | 主入口。`:776-777` 在 program null / monitor cancelled 时返回 `DecompileResults(..., DisposedState.DISPOSED_ON_CANCEL)` |
| `public synchronized BlockGraph structureGraph(BlockGraph ingraph, int timeoutSecs, ...)` | `DecompInterface.java:727` | 图结构化辅助 API |
| `public synchronized int flushCache()` | `DecompInterface.java:709` | 缓存刷新 |
| `public synchronized SignatureResult generateSignatures(Function func, boolean keepcalllist, ...)` | `DecompInterface.java:1019` | 签名生成 |
| `public synchronized ArrayList<DebugSignature> debugSignatures(Function func, int timeoutSecs, ...)` | `DecompInterface.java:1072` | 调试用 |

> 注：grep 只显示一个 `decompileFunction` 声明（3 参数版本）。历史调用中常见的 2 参数重载 `decompileFunction(Function, int)` 未在本文件中找到声明（可能由历史版本提供），**冻结时须核实调用方是否依赖该重载**（见遗留问题）。

### 1.4 toggle 系列

| 方法签名 | file:line |
|---|---|
| `public synchronized boolean toggleSyntaxTree(boolean val)` | `DecompInterface.java:520` |
| `public synchronized boolean toggleCCode(boolean val)` | `DecompInterface.java:558` |
| `public synchronized boolean toggleParamMeasures(boolean val)` | `DecompInterface.java:595` |
| `public synchronized boolean toggleJumpLoads(boolean val)` | `DecompInterface.java:625` |

### 1.5 其他 getter

`getProgram()` (`:203`)、`getLanguage()` (`:207`)、`getDataTypeManager()` (`:211`)、`getCompilerSpec()` (`:879`)、`getLastMessage()` (`:222`)、`enableDebug(File)` (`:184`)、`debugEnabled()` (`:191`)、`public boolean debugErrorOccurred()`（内部状态，需核实）。

## 2. 返回类型 `DecompileResults`

文件：`Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompileResults.java`

| 公开 getter | file:line | SDK 契约？ |
|---|---|---|
| `public Function getFunction()` | `DecompileResults.java:111` | 是：取回被反编译的函数 |
| `public HighFunction getHighFunction()` | `DecompileResults.java:171` | 是：Pcode 高级模型 |
| `public HighParamID getHighParamID()` | `DecompileResults.java:181` | 是 |
| `public ClangTokenGroup getCCodeMarkup()` | `DecompileResults.java:191` | 是：带 token 标记的 C 表示 |
| `public DecompiledFunction getDecompiledFunction()` | `DecompileResults.java:202` | 是：C 文本 + 签名 |
| `public String getErrorMessage()` | `DecompileResults.java:161` | 是 |
| `public boolean decompileCompleted()` | `DecompileResults.java:107` | 是 |
| `public boolean isTimedOut()` / `isCancelled()` / `failedToStart()` / `isValid()` | `:123` / `:134` / `:144` / `:152` | 是：结果状态判定 |

`DecompiledFunction`（`DecompiledFunction.java`）的 getter：`getSignature()` (`:40`)、`getC()` (`:48`)——这是 `getDecompiledCode()` 语义所在（当前 API 以 `getC()` 暴露 C 文本，**没有** `getDecompiledCode()`/`getDecompileTimeout()` 方法名；调用方若期待这些名字需以壳层适配）。`isTimedOut()` 承担了 `getDecompileTimeout()` 的语义。

## 3. 回调接口 `DecompileCallback`（Java→后端查询契约）

文件：`Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompileCallback.java`

`DecompileCallback` 并非 Java `interface`，而是具体类，由 `DecompInterface.openProgram()` 实例化（`:393-394`）并注册到 `DecompileProcess.registerProgram()`。它实现约 19–21 个后端查询方法，是 **Java→Rust 后端的查询契约**，方法面须随协议一起冻结。核心查询（节选，均带 file:line）：

| 查询方法 | file:line | 用途 |
|---|---|---|
| `public void setFunction(Function func, Address entry, DecompileDebug dbg)` | `:110` | 绑定当前函数 |
| `public byte[] getBytes(Address addr, int size)` | `:152` | 读字节 |
| `public void getComments(Address addr, int types, Encoder resultEncoder)` | `:194` | 注释 |
| `public void getPcode(Address addr, PatchEncoder resultEncoder)` | `:214` | Pcode 指令 |
| `public void getPcodeInject(String nm, Decoder paramDecoder, int type, Encoder resultEncoder)` | `:290` | 注入(sleigh)pcode |
| `public void getCPoolRef(long[] refs, Encoder resultEncoder)` | `:349` | 常量池 |
| `public String getCodeLabel(Address addr)` | `:429` | 符号标签 |
| `public void getNamespacePath(long id, Encoder resultEncoder)` | `:540` | 命名空间路径 |
| `public void getMappedSymbols(Address addr, Encoder resultEncoder)` | `:651` | 映射符号 |
| `public void getExternalRef(Address addr, Encoder resultEncoder)` | `:683` | 外部引用 |
| `public void getDataType(String name, long id, Encoder resultEncoder)` | `:738` | 数据类型 |
| `public void getRegister(String name, Encoder resultEncoder)` | `:755` | 寄存器 |
| `public String getRegisterName(Address addr, int size)` | `:770` | 寄存器名 |
| `public void getTrackedRegisters(Address addr, Encoder resultEncoder)` | `:785` | 跟踪寄存器 |
| `public String getUserOpName(int index)` | `:804` | 用户自定义操作名 |
| `public StringData getStringData(Address addr, int maxChars, String dtName, long dtId)` | `:1147` | 字符串数据 |

查询区间大致为 `DecompileCallback.java:152-1147`（阶段 1 已知接缝）。这些方法由后端通过注册时的通信句柄反向调用；Rust 进程壳必须逐字实现这些查询的编解码。

## 4. 进程边界类 `DecompileProcessFactory` / `DecompileProcess`（内部实现细节）

### 4.1 `DecompileProcessFactory`

文件：`Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompileProcessFactory.java`

- `public class DecompileProcessFactory` (`:26`)
- `public synchronized static DecompileProcess get()` (`:42`) — 获取/启动进程
- `public synchronized static void release(DecompileProcess dp)` (`:48`) — 归还进程
- 可执行文件常量：`EXECNAME = "decompile"` (`:29`)、`WIN32_EXECNAME = "decompile.exe"` (`:30`)；路径探测 `getExePath()` (`:52`)。

**定性**：`get()`/`release()` 虽是 public，但服务对象是 `DecompInterface` 内部，不是面向外部 Java 调用方的 SDK 门面；exe 名与路径探测属进程壳实现细节——阶段 1 的 Rust 替换正是改这一层而 Java 侧零改动。

### 4.2 `DecompileProcess`

文件：`Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompileProcess.java`

| public 方法 | file:line | 定性 |
|---|---|---|
| `public DecompileProcess(String path)` | `:95` | 内部 |
| `public void dispose()` / `getDisposeState()` | `:118` / `:130` | 内部 |
| `public synchronized void registerProgram(DecompileCallback cback, String pspecxml, ...)` | `:478` | 内部（注册回调+语言规格给后端） |
| `public synchronized int deregisterProgram()` | `:515` | 内部 |
| `public synchronized void sendCommand(String command, ByteIngest response)` | `:545` | 内部 |
| `public synchronized boolean isReady()` | `:565` | 内部 |
| `public synchronized void sendCommandTimeout(String command, int timeoutSecs, ...)` | `:578` | 内部 |
| `public synchronized void sendCommand2Params(String command, ...)` | `:627` | 内部 |
| `public void setMaxResultSize(int maxResultSizeMBytes)` | `:654` | 内部 |
| `public synchronized void sendCommand1Param(String command, CachedEncoder param1, ...)` | `:666` | 内部 |
| `public synchronized void sendCommand1Param(String command, String param1, ByteIngest response)` | `:695` | 内部 |

plus 帧哨兵逻辑 `:54-63`（阶段 1 已知接缝）。**定性**：整个 `DecompileProcess` 是 Java↔后端进程的传输实现，public 是包内/内部协作所需，**不属于 SDK 门面**，协议或进程形态变化时可演进。

## 5. 兼容性分层建议

| 层 | 包含 | 兼容要求 | 理由 |
|---|---|---|---|
| **L1 必须逐字兼容的 public SDK** | `DecompInterface`（§1 全部 public 方法）、`DecompileResults`（§2 getter）、`DecompiledFunction.getC()/getSignature()`、`ClangTokenGroup` | 方法名、参数类型、返回类型、throws、语义均冻结；新增只能叠加不能改签名 | 这是 Java 脚本/插件/GUI 直接依赖的门面，二进制兼容是硬约束 |
| **L2 可演进的内部实现** | `DecompileProcess`、`DecompileProcessFactory`（§4）、exe 名与帧哨兵 | 可重构、可替换进程形态；仅保证同仓库内 Java 调用点同步 | 阶段 1 已证明替换 decompile.exe 为 Rust 进程壳时本层零 Java SDK 影响 |
| **L3 回调契约（随协议冻结）** | `DecompileCallback`（§3）的查询方法集及其编码 | 方法名/编码与 Rust 后端逐字对齐；协议版本变更时同步演进，不对外暴露为通用 SDK | 它是 Java→后端查询协议，不是给外部调用方的 API；但 Rust 壳必须实现同一套 |

### 源码兼容 vs 二进制兼容取舍

- **L1 目标 = 二进制兼容**：Java 兼容壳应保持这些类的全限定名、方法描述符（JVM descriptor）与可访问性不变，使既有编译好的插件/脚本无需重编译即可运行。为此不删除、不改签名、不改返回类型；`getDecompiledCode`/`getDecompileTimeout` 之类"期待名"若需提供，只以**新增默认方法/包装方法**形式叠加，不替换 `getC()`/`isTimedOut()`。
- **L2 目标 = 源码兼容即可**：内部实现只需随 Ghidra 源码一起重编译；允许改签名、改类名、拆包。Rust 进程壳替换属于此层，阶段 1 已验证可行。
- **L3 目标 = 协议级兼容（与 Rust 壳同版本冻结）**：Java 侧与 Rust 侧共用同一份查询方法清单/编码表；任一新增查询需两侧同步发版。对 Java 调用方不承诺稳定，但对进程壳实现者承诺契约稳定。
- **取舍结论**：将兼容性预算集中在 L1 的二进制兼容；L2 自由演进是 Rust 替换能落地的前提；L3 用协议版本号而非 Java 类型系统来治理。

## 6. 供 D7 的决策输入

以下事实直接作为 D7「Java 兼容壳接口冻结」决策的依据：

1. **门面边界清晰**：Java 调用方公开面 = `DecompInterface` + `DecompileResults`/`DecompiledFunction` + `ClangTokenGroup`（L1），可完整冻结。
2. **进程层已证可替换**：阶段 1 用 Rust 进程壳替换 decompile.exe，Java 侧零改动、31+1 golden 字节一致、GUI F5 正常——证明 L2 演进不需动 L1。
3. **接缝已定位**：`DecompileProcessFactory.java:29-30`（exe 名）、`DecompileProcess.java:54-63`（帧哨兵）、`:478`（registerProgram）、`:545/578/627/666/695`（sendCommand*）、`DecompileCallback.java:152-1147`（查询）、`DecompInterface.java:661/769`（setOptions/decompileFunction）。冻结时这些位置是版本对齐锚点。
4. **回调随协议冻结**：`DecompileCallback` 的 ~19-21 个查询必须与 Rust 进程壳实现保持一致，D7 应指定协议版本治理方式。
5. **二进制兼容建议**：L1 承诺二进制兼容，L2 仅源码兼容，L3 协议级兼容。D7 需正式采纳该分层。

## 7. 遗留问题

- `decompileFunction(Function, int)` 两参数重载在 `DecompInterface.java` 中未找到（仅 `:769` 三参数版）；需核实历史调用方/脚本是否依赖，决定是否在壳层补重载。
- `getDecompiledCode()` / `getDecompileTimeout()` 在当前 `DecompileResults`/`DecompiledFunction` 中不存在（实际为 `getC()` / `isTimedOut()`）；若外部期望这些名字，需明确是文档误记还是兼容壳需新增包装方法。
- `DecompileCallback` 的精确查询方法总数（阶段 1 估 19–21）需在冻结前逐条核对完整清单并登记编码表。
- `DecompInterface` 的 `debugErrorOccurred()` 等方法是否为稳定公共面需二次确认（本次 grep 未逐条穷尽所有 public 布尔/内部状态方法）。
