# 阶段 2 接口冻结基线

> 用途：本文件是阶段 2 对外接口形状的单点、自包含冻结基线；集中记录已决策的 D6（对外内核 API）、D7（Java 兼容壳）、D8（CLI/Headless 兼容面）及其共同的版本与遗留约束。
> 状态：D6/D7/D8 已在 `docs/stage2/decision-log.md` 中决策。冻结条目只允许经协调者审批后变更，任何单方改动均属违规。
> 边界：阶段 2 只冻结“接口形状”，不冻结实现细节；库名、产物路径等按阶段 1 既有事实记录，不构成对外承诺。三份设计报告与决策日志冲突时，以 `docs/stage2/decision-log.md` 为准，并在文中标注。

## 1. 冻结范围总览

- **治理**：D6/D7/D8 已决策（`docs/stage2/decision-log.md` D6 `:13-20`、D7 `:22-27`、D8 `:29-34`）；冻结条目沿用 D1 的“协调者审批、禁止单方改动”原则（`docs/stage1/decision-log.md:20`）。三报告与决策日志冲突时以决策日志为准并标注。
- **块一：对外内核 API（C 形态管道契约）**。阶段 2 冻结 C 基线：把阶段 1 已字节一致的管道字节协议文档化为跨语言契约，CLI/Java/GUI 在契约层平等消费；A（gRPC/protobuf）、B（扩展 extern "C" FFI）只预留演进接缝，不实现、不替换协议（`docs/stage2/design/rust-kernel-api.md:25-57`）。
- **块二：Java 兼容壳（L1/L2/L3 分层）**。L1 必须二进制兼容、L2 仅源码兼容可演进、L3 随协议冻结；依据 `docs/stage2/design/java-api-surface.md:5-7` 及 §5 分层。
- **块三：CLI/Headless 兼容面**。`analyzeHeadless` 参数与脚本钩子、GhidraScript 调用序列/结果面为必须冻结；文本 CLI 为开发者面、可演进（`docs/stage2/design/cli-compat-surface.md:7-9`）。
- **五类冻结要素**（`docs/stage2/design/rust-kernel-api.md:59-80`）：① 函数/消息签名 ② 数据格式 ③ 错误模型 ④ 生命周期 ⑤ 版本策略。任一要素变更须经协调者更新本文档。

## 2. 对外内核 API（C 基线）

### 2.1 决策与边界

- D6 决策：冻结 C 形态为阶段 2 对外 API 基线；CLI/Java/GUI 各自实现管道客户端，不经 Java（`docs/stage2/decision-log.md:15-17`）。C 基线是唯一满足“只冻结接口设计 / 不实现 / 不替换协议 / 不改产品代码 + Java 零改动”的形态；A/B 均需改 Java，本阶段不实现（`:16`，`docs/stage2/design/rust-kernel-api.md:33-43`）。
- 阶段 1 事实记录（非对外承诺）：Rust 进程壳 `docs/stage1/impl/rust-decompile/target/release/rust-decompile.exe` 拥有 `main`/参数/退出码，经单一 `extern "C"` 接缝调用静态库产物 `docs/stage1/impl/cpp-ffi/out/`（`docs/stage2/design/rust-kernel-api.md:12`）。四函数接缝是 Rust→C++ **内部 ABI**，不是对外 API（`:22`）。

### 2.2 消息签名：7 动词与命令帧

- 命令帧为文本动词 + 参数，管道字节流承载；`ghidra_process.cc` 的 `readCommand` 主循环分发 7 个动词：`registerProgram`、`deregisterProgram`、`flushNative`、`decompileAt`、`structureGraph`、`setAction`、`setOptions`（`ghidra_process.cc:492-499`；`docs/stage0/protocol-cpp.md:14-16`；`docs/stage2/design/rust-kernel-api.md:21`）。
- 冲突标注：`docs/stage2/design/rust-kernel-api.md:64` 写“当前 6 个明文动词”，而 D6 决策日志 `:15` 明确为“commandmap 7 动词”；按决策日志冻结为 **7 动词**，报告表述不作为冻结依据。
- 反向回调（query）与全部 stdout 格式化由 C++ 侧 `ghidra_process.cc` 承担（`docs/stage2/design/rust-kernel-api.md:21`）；ElementId→回调映射为遗留前置（见 §6）。

### 2.3 数据格式

- 帧哨兵字面值 `00 00 01 02..0F`：command_start/end、query_response_start/end、exception、byte、string 各哨兵及奇/偶 type 分帧语义（`docs/stage0/protocol-java.md:9-45`；`docs/stage2/design/rust-kernel-api.md:20,68`）。
- 多字节整数小端编码、无长度前缀（`docs/stage2/design/rust-kernel-api.md:20`）；字符串/字节块/异常包编码由 `PatchPackedEncode`/`PackedFormat` 承担（`:69`）。PackedFormat 负数编码为遗留前置 #5（见 §6）。

### 2.4 内部 ABI：4 函数接缝

冻结签名（不透明句柄 `GhidraDecompSession`，`docs/stage1/decision-log.md:20-27`；`main.rs:10,15-22`）：

| 函数 | 签名 | 来源 |
|---|---|---|
| 初始化 | `int ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out)` | `docs/stage1/decision-log.md:22`；`main.rs:15-19,56` |
| 运行 | `int ghidra_decomp_run(GhidraDecompSession *)` | `:23`；`main.rs:20,73` |
| 关闭 | `void ghidra_decomp_shutdown(GhidraDecompSession *)` | `:24`；`main.rs:21,74` |
| 错误 | `const char *ghidra_decomp_last_error(GhidraDecompSession *)` | `:25`；`main.rs:22,59` |

- 本阶段仅冻结上述 4 函数签名与句柄；B 路线未来按能力扩展的原生函数只预留命名/参数/返回约定位置，不冻结具体函数（`docs/stage2/design/rust-kernel-api.md:66`）。

### 2.5 错误模型

- ABI 层：`init`/`run` 非零返回码语义、`last_error()` 字符串指针的所有权与生命周期由内核持有、调用方不得释放（`docs/stage2/design/rust-kernel-api.md:72`）。
- 协议层：异常包 `exception_start/end`（type 10/11）的结构与 Java `generateException` 映射（`:73`）；Rust 只写 stderr、绝不写 stdout，错误不上协议 stdout（`docs/stage1/decision-log.md:28`；`main.rs:73-76`）。

### 2.6 生命周期

- ABI 调用序列严格 `init → run → shutdown` 各一次，`run` 阻塞至 Java 断开；`argv` 指针仅在 `init` 调用期内有效（`docs/stage1/decision-log.md:23-28`；`main.rs:51-52,73-76`）。
- 静态库全局初始化顺序由 `/WHOLEARCHIVE` 修复解决（D4，`docs/stage2/decision-log.md:49-52` 引用；`docs/stage2/design/rust-kernel-api.md:75`）。
- 协议会话边界：`registerProgram` / `deregisterProgram` / `flushNative` 建立与终止会话（`:76`）。

### 2.7 演进接缝（不实现）

- B 预留：4 函数 `extern "C"` 接缝保持为内核内部稳定 ABI，未来按能力新增原生函数从该接缝扩展；Java JNI 适配是 B 的必付代价（`docs/stage2/design/rust-kernel-api.md:51`）。
- A 预留：契约以版本化、可抽取为 IDL 的结构描述消息（动词/哨兵/字段），为未来映射 protobuf 留语义对应；本阶段不引入 gRPC 依赖（`:52`）。具体升级路径与触发条件见 §5。

## 3. Java 兼容壳分层

> D7 决策（决策日志 `:22-27`）：按 L1/L2/L3 三层冻结，兼容性预算集中在 L1 二进制兼容。

| 层 | 包含 | 兼容要求 | 依据 |
|---|---|---|---|
| **L1 — 必须二进制兼容的 public SDK** | `DecompInterface` 全部 public 方法、`DecompileResults` getter、`DecompiledFunction.getC()/getSignature()`、`ClangTokenGroup` | 方法名、参数类型、返回类型、throws、语义全冻结；**只允许叠加，不改签名** | `java-api-surface.md:143`、D7 |
| **L2 — 仅源码兼容、可自由演进的内部实现** | `DecompileProcess`、`DecompileProcessFactory`、exe 名与帧哨兵 | 可重构、可替换进程形态；只保证同仓库 Java 调用点同步重编译 | `java-api-surface.md:144`、D7；阶段 1 Rust 替换零 Java 改动即实证 |
| **L3 — 随协议冻结的回调契约** | `DecompileCallback` 的 ~19–21 个查询方法及其编码 | 方法名/编码与 Rust 后端逐字对齐；协议版本变更时两侧同步；不对外暴露为通用 SDK | `java-api-surface.md:145`、D7 |

**L1 关键方法锚点**（file:line 来自 `java-api-surface.md`）：
- `DecompInterface`：构造 `:158`、`openProgram(Program)` `:373`、`closeProgram` `:424`、`dispose` `:863`、`setOptions(DecompileOptions)` `:661`、`decompileFunction(Function,int,TaskMonitor)` `:769`、`toggleSyntaxTree` `:520`、`toggleCCode` `:558`、`setSimplificationStyle` `:484`（getter `:199`）、版本 `:956/966`、签名 `:976/988/1019/1072`。
- `DecompileResults`：`getFunction` `:111`、`getErrorMessage` `:161`、`getHighFunction` `:171`、`getCCodeMarkup` `:191`、`getDecompiledFunction` `:202`、状态方法 `:107/123/134/144/152`（含 `isTimedOut`）。
- 取舍结论：L1 目标 = **二进制兼容**（既有编译好的插件/脚本无需重编译）；L2 目标 = **源码兼容**（阶段 1 可行性前提）；L3 = **协议级兼容**（用协议版本而非 Java 类型系统治理）。见 `java-api-surface.md:147-152`。

**L1 遗留待核实**（不阻塞冻结，见 §6）：两参数重载 `decompileFunction(Function,int)` 在源文件未找到；`getDecompiledCode()`/`getDecompileTimeout()` 不存在（实际为 `getC()`/`isTimedOut()`）。壳层若需提供这些名字，**只能新增包装方法，不得替换既有方法**。

## 4. CLI/Headless 兼容面

> D8 决策（决策日志 `:29-34`）：参数面 + 调用序列必须冻结；文本 CLI 定为开发者面、可演进。

**必须冻结**：
- `analyzeHeadless` 全参数面（`AnalyzeHeadless.java:45-78` Arg 枚举、`:118` launch、`:260-360` 解析）：`-import` `:47`、`-process` `:48`、`-preScript` `:49`、`-postScript` `:50`、`-scriptPath` `:51`、`-readOnly` `:58`、`-noanalysis` `:60`、`-processor` `:61`、`-cspec` `:62`、`-analysisTimeoutPerFile` `:63` 等。参数名**大小写不敏感**（`:99-101`），变更须同步 `analyzeHeadlessREADME.html`。
- `-preScript`/`-postScript` 子参数语义（`getSubArguments` 收集）——反编译触发主入口。
- `DecompInterface` 调用序列 + `DecompileResults` 结果面：`new DecompInterface() → [setOptions/toggle*/setSimplificationStyle] → openProgram → decompileFunction(Function,int,TaskMonitor) → DecompileResults.{decompileCompleted(),getDecompiledFunction().getC(),getCCodeMarkup()} → dispose()`（`cli-compat-surface.md:68`；阶段 0 真实例子 `Stage0DecompileTrigger.java:15-36`）。这是存量 GhidraScript 零改动运行的前提。
- **双旋钮独立**：`-analysisTimeoutPerFile`（分析级）与 `decompileFunction(...,timeoutSecs,...)`（函数级）须分别透传，不可合并（D8、`cli-compat-surface.md:111`）。

**开发者面、可演进**：`consolemain.cc`（`-i`/`-s`，`:194-230`）、`ifaceterm.cc`（终端流）、`ifacedecomp.cc`（~100 个 `Ifc*` 文本命令、`source` 脚本，命令注册表 `:34` 起）。这条文本 CLI 与 `ghidra_process.cc` 管道协议**互斥**，阶段 1 Rust 壳未覆盖，主要面向开发者调试/自动化测试，非典型用户路径。Rust 内核可暂不实现，或仅覆盖核心 `decompile`/`dump`/`print`/`disassemble` + `source`/`-i`；其余按需补齐（D8、`cli-compat-surface.md:103,110`）。

## 5. 版本策略

- **契约当前无版本字段**。约定：新增动词/哨兵/可选字段 = 前向兼容（旧客户端忽略即可）；改动既有帧的字面值、参数顺序或语义 = **破坏性变更，须升主版本**（`rust-kernel-api.md:78`、D6）。
- **A/B 演进路径**：C 契约以可抽取为 IDL 的结构描述消息（动词/哨兵/字段），为未来映射 protobuf（A）留语义对应；4 函数 `extern "C"` 接缝保持为内核内部稳定 ABI，为扩展原生函数（B）留位置。触发条件：当管道表达力/跨语言需求超过 C 上限时，由协调者立项升版；本阶段只冻结接缝边界与升级路径，**不实现 A/B**（§2.7、D6）。
- **治理**：冻结条目只允许经协调者审批变更后更新本文档，禁止单方改动（沿用 D1 原则，`docs/stage1/decision-log.md:20`）；三份设计报告与决策日志冲突时以决策日志为准并标注（如 §2.2 的 7 动词 vs 6 动词冲突）。
- **冻结粒度边界**：阶段 2 只冻结「接口形状」，不冻结实现细节——库名、产物路径（`rust-decompile.exe`、`ghidra_decomp_ffi.lib`）仅作阶段 1 既有事实记录，不构成对外承诺（D5、D6）。

## 6. 遗留与前置

- **#3 ElementId→回调映射**：query `ElementId` 到 Java 方法的映射不在帧字节内（`rust-protocol-spec.md:71`；`rust-kernel-api.md:95`）。C 契约要「完全可复现」需补一次强制 `getPcodeInject`/`getDataType`/`getRegister` 的抓包解码。
- **#5 PackedFormat 负数编码**：`BUFFER_SIZE` 与负整数编码未决（`rust-kernel-api.md:96`），影响数据格式条目完整性。
- **#6 L1 待核实方法**：`decompileFunction(Function,int)` 两参数重载、`getDecompiledCode()`/`getDecompileTimeout()` 在当前源码不存在（`java-api-surface.md:166-167`）；需核实历史调用方是否依赖。
- **#7 DecompileCallback 精确查询清单**：阶段 1 估 ~19–21 个，冻结前需逐条核对完整清单并登记编码表（`java-api-surface.md:168`）。
- 上述均列为「契约完全可复现」的前置，但**不阻塞阶段 2 冻结**——阶段 1 已实证字节一致工作，本阶段只冻结接口形状。

## 7. 验收对照

阶段 2 验收（协调者执行，只读 + 文档）：
1. 三份调查报告（§1–§4 输入）已落盘、内容交叉一致、无未标注的矛盾；
2. D6/D7/D8 已决策并写入 `docs/stage2/decision-log.md`；
3. 本文档 `interface-freeze.md` 自包含、§1–§8 无残留占位符、可执行；
4. `git diff -- 'Ghidra/**'` 为空（或仅含阶段 0 之前既有的 2 个常量传播插桩文件），确认本阶段未改任何产品代码；
5. 写 `docs/stage2/acceptance-report.md` 记录上述结论。

## 8. 供协调者验收

- **覆盖**：D6 对外内核 API（C 基线，§2：7 动词、帧哨兵、PackedFormat、4 函数 ABI、错误模型、生命周期、A/B 演进接缝）；D7 Java 三层兼容（§3）；D8 CLI/Headless 兼容面（§4）；版本策略（§5）；遗留前置（§6）；验收对照（§7）。
- **未覆盖**：A/B 的具体 API 定义（本阶段只预留路径，不实现）；文本 CLI 完整 ~100 命令清单（开发者面可演进）；#3/#5/#6/#7 的逐条解码/核实（列为前置，不阻塞）。
- **与三份报告的对应关系**：§2 ← `rust-kernel-api.md`（+ 决策日志 D6）；§3 ← `java-api-surface.md`（+ D7）；§4 ← `cli-compat-surface.md`（+ D8）；§5–§6 ← 三报告公共要素 + 决策日志治理原则。
- 冲突处理：§2.2 的「7 动词 vs 6 动词」已按决策日志冻结为 7 动词并标注；其余以 `docs/stage2/decision-log.md` 为准。
