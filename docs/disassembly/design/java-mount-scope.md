# Java 反汇编挂载点范围测量（FFI 后端 + fallback 开关）

> **口径修正注记（2026-11-24，协调者 grep 核实）**：本文 §1 初测将 `parse(...,true)` 记为 8 处，实测为 **7 处**（`Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`）；`Disassembler.java:1132` 与 `ReDisassembler.java:255` 实为 `false`（另有 `AssemblyBuffer.java:193`、`AbstractAssemblyTreeResolver.java:266` 两处 false，共 4 处 false）。下文凡「8 处 `true`」均应以 7 处为准；此为历史测量报告，不改动任何调用点。详见 `batch-abi-freeze.md` §6.1。

## 用途声明
本文档用于**阶段 1 Java 挂载点设计范围界定**：量清楚「在 Java 反汇编路径挂接 FFI 后端 + fallback 开关」需要改动哪些类/方法、改动量多大。**不做详细设计、不写实现。**

## 一句话结论
**范围很小：只需改 `SleighLanguage` 一个类、约 25~60 行 Java，挂载点收敛在 `parse`（:379-418）一处；`Language` 注册体系（Provider/Service）、`instructProtoMap` 缓存、全部 `language.parse` 调用点均零改动。**

## §1 parse 调用点清单

`Language.parse(MemBuffer, ProcessorContext, boolean)` 的**全部调用点**（grep `language.parse|getLanguage().parse`，排除注释/无关 `*.parse` 重载）：

### 生产代码（main / 非 test）
| # | 位置 | 说明 | 第三参数 |
|---|------|------|----------|
| 1 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/disassemble/Disassembler.java:1132` | **核心挂载点**（主指令反汇编） | `false` |
| 2 | `.../disassemble/Disassembler.java:998` | 主反汇编路径另一分支 | `true` |
| 3 | `.../disassemble/Disassembler.java:1052` | 主反汇编路径另一分支 | `true` |
| 4 | `.../disassemble/Disassembler.java:1376` | **delay slot 反汇编** | `true` |
| 5 | `.../disassemble/ReDisassembler.java:255` | 重反汇编 | `false` |
| 6 | `.../program/database/code/PrototypeManager.java:386` | **数据库 code 单元原型生成**（实际执行 delayer 标志从 DB 读取） | `record.getBooleanValue(DELAY_COL)` |
| 7 | `.../app/plugin/processors/sleigh/SleighParserContext.java:241` | 解析上下文取近邻指令 | `true` |
| 8 | `.../app/plugin/processors/sleigh/SleighInstructionPrototype.java:479` | delay slot 解析 | `true` |
| 9 | `.../SleighInstructionPrototype.java:587` | delay slot 解析 | `true` |
| 10 | `.../SleighInstructionPrototype.java:1601` | 近邻指令 | `true` |
| 11 | `.../assembler/sleigh/sem/AbstractAssemblyTreeResolver.java:266` | 汇编器树解析 | `false` |
| 12 | `.../assembler/AssemblyBuffer.java:193` | 汇编缓冲 | `false` |
| 13 | `Ghidra/Debug/Framework-TraceModeling/src/main/java/ghidra/trace/database/listing/DBTraceCodeManager.java:273` | Trace code 单元 | `delaySlot` 变量 |
| 14 | `Ghidra/Debug/Debugger/src/main/java/ghidra/app/plugin/core/debug/gui/time/SnapshotRow.java:297` | 调试快照行 | `false` |
| 15 | `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/clear/ClearFlowAndRepairCmd.java:369` | 清流程修复命令 | `instr.isInDelaySlot()` |
| 16 | `.../clear/ClearFlowAndRepairCmd.java:400` | 同上 | `instr.isInDelaySlot()` |
| 17 | `.../plugin/core/assembler/completion/InstructionAssemblyCompletion.java:55` | 汇编补全 | `false` |
| 18 | `Ghidra/Features/Base/src/main/java/ghidra/test/processors/support/ProcessorEmulatorTestAdapter.java:1377` | 测试适配器（生产目录下的 test 支撑） | `false` |
| 19 | `Ghidra/Features/Base/ghidra_scripts/AssemblyThrasherDevScript.java:168` | 开发脚本 | `false` |

### 测试代码（design 阶段不挂，但需保证 fallback 路径行为不变）
- `AssemblyTestCase.java:131`、`AbstractAssemblyTest.java:106`、`DataTypeMarkupItemTest.java:592`、
  `SymbolUtilities2Test.java:99`、`SymbolUtilities1Test.java:101`、`CodeUnitIteratorTest.java:1582`、
  `SymbolUtilities1/2Test`、`CodeManagerTest.java:1050`、`AbstractListingMergeManagerTest.java:95`。

### 结论
挂接 FFI 后端**不需要改全部 19 个生产调用点**——只要 `SleighLanguage.parse`（或派发的 FFI Language 实现）对全部调用者语义透明，调用点零改动即可被覆盖。
关键点：调用点 #1（Disassembler:1132，主反汇编）、#4（delay slot，1376）、#6（PrototypeManager:386）三条是性能热路径，必须被 FFI 覆盖；
其余调用点（汇编器/调试器/清流程）走同一 `language.parse`，只要实现透明即自动受益。
**唯一需明确排除的**：若 FFI 后端只覆盖 `false`（非 delay-slot）路径，则 8 处 `true`（delay slot）调用点需明确声明走 fallback——这是阶段 1 设计要拍板的决策点。

## §2 Language 实现/注册体系

### `Language` 接口实现类（全仓仅 2 个）
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/lang/Language.java` — 接口（`parse` 声明 :157）。
- `.../app/plugin/processors/sleigh/SleighLanguage.java:58` — `public class SleighLanguage implements Language`，**唯一现代实现**。
- `.../program/util/OldLanguage.java:37` — `class OldLanguage implements Language`（包私有，仅用于旧格式语言 XML 兼容；非反汇编热路径，可忽略）。

**结论：不存在其他 `Language` 实现；新增 FFI-enabled Language 实现无先例可借，也无现有子类。**

### 加载/注册链路
1. `LanguageProvider.java:28` — `interface LanguageProvider extends ExtensionPoint`，`getLanguage(LanguageID, TaskMonitor)` 定义于 :49。
2. `.../app/plugin/processors/sleigh/SleighLanguageProvider.java:40` — `implements LanguageProvider`，单例 `getSleighLanguageProvider()` :46；`getLanguage(LanguageID, TaskMonitor)` :125；实际 `new SleighLanguage(langDesc, monitor)` 在 :414。
3. `.../program/util/DefaultLanguageService.java:45` — 单例 `getLanguageService()`；构造 :52-53 硬编码 `addLanguages(SleighLanguageProvider.getSleighLanguageProvider())`。
4. `.../model/lang/LanguageCompilerSpecPair.java:96-97` — `getLanguage()` 走 `DefaultLanguageService.getLanguageService().getLanguage(languageID)`（编译器/列表/程序广泛使用）。

### 改动量对比：新增 FFI-enabled Language 实现 vs 在 `SleighLanguage` 内加分支

| 方案 | 需改动的注册点 | 改动量判断 |
|------|---------------|-----------|
| **A 新增 FFI Language 类**（如 `FfiSleighLanguage implements Language`） | 需改 `SleighLanguageProvider` 令 `getLanguage` 按开关返回新类（:125/:414 两处）；或新增 `LanguageProvider` 扩展点并在 `DefaultLanguageService:52-53` 注册；且新类需完整实现 `Language` 全部方法（接口约 30+ 方法：地址工厂/寄存器/编译器规格/上下文等），还需复制 `SleighInstructionPrototype` 的解析路径依赖 | **大**：新类骨架数百行；`Language` 接口全实现 + 注册链至少 3 文件。**不推荐** |
| **B 在 `SleighLanguage` 内加 parse 分派分支**（DA1 已选方向） | **零注册点改动**；仅改 `SleighLanguage.parse`（:379-418）内部，把纯计算委派给 FFI 后端，异常/不支持回退到现有 Java 代码 | **小**：1 个类、1 个方法为主 + 少量字段/初始化（见 §3）。与既有 `SleighLanguageProvider`/`DefaultLanguageService` 注册体系完全兼容，语言实例来源、hashCode 缓存、并发语义都不变。**推荐** |

**范围结论**：走方案 B 时，**注册体系（Provider/Service/接口）零改动**；只需确认开关来源可在 `SleighLanguage` 构造时读到（见 §4）。

## §3 SleighLanguage 结构改动点

`SleighLanguage.java`（1523 行）与挂载相关的结构：

### 需新增的字段（建议，位置在字段区 :80-104）
- FFI backend 句柄（如 `private FfiDisassemblerBackend backend;`）：1 行
- 启用标志（如 `private boolean ffiEnabled;`）：1 行
- （可选）架构白名单判定缓存：1 行
- **粗估 +2~3 行**

### 需改的方法
| 方法 | 位置 | 改动内容 | 粗估行数 |
|------|------|---------|----------|
| 构造函数 `SleighLanguage(description, monitor)` | :110-114 | 在 `initialize(...)` 前后读取开关、初始化 backend（失败时置 disabled 走 fallback） | +5~15 行 |
| `parse(MemBuffer, ProcessorContext, boolean)` | :379-418 | 在对齐检查（:381-386）之后、`new SleighInstructionPrototype`（:391-392）之前插入 FFI 分派：`if (ffiEnabled && backend.supports(...)) { try FFI 路径 ... catch → fallback }`；FFI 成功时构造/取得等价 `SleighInstructionPrototype` 走 :397-400 缓存、:411-412 applyCommits；失败/不支持走原 Java 代码 | +15~30 行（分派+异常桥接） |
| （可选）`initialize(...)` | :123-... | 若 backend 配置需从描述文件/系统属性读，可在此读一次 | +0~5 行 |
| **不改** | `instructProtoMap`（:95）、`getRootDecisionNode()`（:420）、其余 1490 行 | 走 §5 结论，缓存逻辑不动 | 0 |

### 改动量小结
- **1 个类、2~3 个方法、约 +22~50 行 Java**（含字段、构造初始化、parse 分派）。
- 净改动很小；风险集中在 parse 分派的异常语义（FFI 失败必须无缝回退，不能改变对外 `UnknownInstructionException` / `InsufficientBytesException` / `NestedDelaySlotException` 契约）。

## §4 fallback 开关先例

Ghidra 仓库已有两类开关模式：

### 先例 A：系统属性 `Boolean.getBoolean`（静态 final，进程级）
- `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/ConstantPropagationAnalyzer.java:116-117`
  `private static final boolean CP_INSTRUMENT = Boolean.getBoolean("cp.instrument");`
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/pcode/PcodeDataTypeManager.java:114`
  `Boolean.getBoolean("ghidra.decompiler.typeReplacement")`
- `Ghidra/Features/PDB/src/main/java/ghidra/app/util/pdb/pdbapplicator/PdbApplicatorOptions.java:35`
  `private static final boolean DEVELOPER_MODE = Boolean.getBoolean("ghidra.pdb.developerMode");`
- `Ghidra/Framework/Utility/src/main/java/ghidra/GhidraLauncher.java:240` — `Boolean.getBoolean(GhidraClassLoader.ENABLE_RESTRICTED_EXTENSIONS_PROPERTY)`
- 特点：类加载时读一次、无 UI、进程级、可通过 `-D` 启动参数设置；命名惯例 `ghidra.<模块>.<开关>`。

### 先例 B：Analyzer `Options` / `setOptions`（程序级、有 UI）
- `.../core/analysis/AbstractDemanglerAnalyzer.java:82,228` — `getOptions()` / `optionsChanged`
- `.../core/analysis/ConstantPropagationAnalyzer.java` — analyzer 生命周期内 `setOptions`/选项注册（:110 附近字段、构造器）
- `AnalysisScheduler.java:132`、`AutoAnalysisManager.java:231-232` — `options.getOptions(analyzer.getName())` 传入
- 特点：绑定 analyzer + program，有 GUI 配置面板，需要插件生命周期；**与 Language 构造时机不匹配**（Language 由 `DefaultLanguageService` 单例构造，不持有 program/analyzer 上下文）。

### 判断（最适合 FFI 后端启用开关 + 架构白名单）
**先例 A（系统属性）最适合**：
- `SleighLanguage` 由 `SleighLanguageProvider.getLanguage` 在 `DefaultLanguageService` 初始化时构造（§2），此时无 program/analyzer 上下文，无法用 B 的 Options 体系。
- A 是静态 final、进程级，契合「FFI 后端全局启用 + 白名单」这种不随单个程序变化、开发工具/启动参数控制的开关；与 `ghidra.decompiler.typeReplacement`（同类「计算后端替换」开关）语义最接近。
- 落地形态（设计阶段只定方向）：如 `-Dghidra.disassembly.ffiBackend.enabled=true` + `-Dghidra.disassembly.ffiBackend.architectures=x86:LE:64,...`（白名单），在 `SleighLanguage` 字段/构造处读取一次（§3）。
- 改动量：仅 `SleighLanguage.java` 内读取（已计入 §3），**零新增配置文件/插件**。

## §5 instructProtoMap 对齐

### 现有语义（已核实）
- `SleighLanguage.java:95` — `private ConcurrentHashMap<Integer, SleighInstructionPrototype> instructProtoMap;`
- `SleighLanguage.java:193` — `instructProtoMap = new ConcurrentHashMap<>();`（构造时初始化一次，语言实例全局共享）
- `SleighLanguage.java:397-400` — `res = instructProtoMap.computeIfAbsent(hashcode, h -> { newProto.cacheInfo(buf, context, true); return newProto; });` — 按 hashCode 缓存，`computeIfAbsent` 保证线程安全与唯一实例。
- `SleighInstructionPrototype.java:417-419` — `hashCode()` 返回预计算 `hashcode` 字段；**:422-427 `equals()` 仅比较 hashCode（"Trust entirely in hash"）**。

### FFI 结果如何融入
- FFI 后端返回的是**纯计算结果**（指令长度、mask、语义/pcode 等）。Java 侧必须把它**包装成等价 `SleighInstructionPrototype`**（含正确的 `hashcode`，使 hashCode 与 Java 路径对同一指令一致），然后仍走原 :397-400 `computeIfAbsent` 与 :411-412 `applyCommits`。
- 关键约束（设计阶段需声明，本文档不定实现）：
  1. **hashCode 语义必须一致**：FFI 结果与 Java 结果对同一 `(buf, context, inDelaySlot)` 必须算出相同 `hashcode`，否则缓存分裂、同一指令出现两个原型。
  2. **线程安全不动**：继续用 `computeIfAbsent`，不自行加锁；FFI 调用若在 mapping 函数内，需注意其耗时/阻塞（这是性能/设计权衡，非缓存机制改动）。
  3. **`cacheInfo` 仍需调用**：FFI 原型入缓存前须调用 `cacheInfo(buf, context, true)`（:398），否则 mask 未计算。

### 改动量判断
- **Java 侧缓存逻辑：零改动**（`instructProtoMap` 字段、初始化、`computeIfAbsent`、`equals/hashCode` 全不动）。
- 改动仅在 §3 的 `parse` 分派内部：把 FFI 结果构造成 `SleighInstructionPrototype`（可能需新增一个包私有构造/工厂，约 +5~15 行，计入 §3 估算上界）。
- 风险点：hashCode 一致性若做不到，会破坏 `equals()` 的 "Trust entirely in hash" 前提——这是阶段 1 设计必须给出方案的核心问题（列入遗留问题）。

## §6 改动量锚点

### 汇总
| 维度 | 数量 |
|------|------|
| 需要改动的**生产文件** | **1 个**：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java` |
| 需要改动的**类** | **1 个**：`SleighLanguage`（字段/构造/parse） |
| 需要改动的**方法** | **2 个**（构造函数 :110-114、`parse` :379-418），可选 `initialize` :123 |
| 注册体系改动 | **0**（`SleighLanguageProvider` / `DefaultLanguageService` / `Language` 接口均不改） |
| 缓存逻辑改动 | **0**（`instructProtoMap` / `computeIfAbsent` / `equals/hashCode` 不改） |
| 调用点改动 | **0**（19 处 `language.parse` 调用点靠 `SleighLanguage.parse` 语义透明自动覆盖；delay-slot 排除策略需设计拍板，见遗留问题） |
| 粗估 Java 改动量 | **约 +25~60 行**（字段 2~3、构造初始化 5~15、parse 分派 15~30、FFI 原型构造/工厂 5~15；含容错桥接） |

### 一句话结论
**范围很小：只需改 `SleighLanguage` 一个类、约 25~60 行 Java，挂载点收敛在 `parse`（:379-418）一处；注册、缓存、全部调用点均零改动。**

## 遗留问题（阶段 1 设计需拍板/明确）
1. **delay-slot 策略**：FFI 后端是否覆盖 `inDelaySlot=true` 路径？若否，需明确列出 §1 中 8 处 `true` 调用点走 fallback（性能与复杂度权衡）。
2. **hashCode 一致性**：FFI 结果包装成 `SleighInstructionPrototype` 时如何保证与 Java 路径相同 hashCode（§5）——这是缓存正确性的前置条件，`equals()` "Trust entirely in hash" 不容破坏。
3. **FFI 后端失败语义**：FFI 异常/不支持架构必须无缝回退 Java，且对外异常契约（`UnknownInstructionException` / `InsufficientBytesException` / `NestedDelaySlotException`）不变（§3）。
4. **开关形态**：系统属性具体 key 名与白名单格式（§4 方向已定，取值待设计）；进程级静态读一次是否满足「运行时可切换」需求（当前判断不需要）。