# C++ Sleigh 类的 FFI 可行性评估（阶段 0）

> **用途声明**：本文档供 **DA1（Design Analysis 1 / 架构决策阶段 1）** 使用，作为"C++ `Sleigh` 类能否脱离 decompile 进程、被 Rust/Java 独立复用来解码指令"这一问题的可行性证据。所有 file:line 均为调查时（2026-11-24）基于 `D:\prog\github\ghidra` 仓库实测，未改任何代码。

## 一句话结论

**技术上可行但工程上有条件**：`Sleigh(LoadImage*, ContextDatabase*)` 的构造只依赖两个接口指针（`sleigh.cc:490-498`），不强制依赖 decompiler 进程；`initialize(DocumentStorage&)` 从 `.sla` 文档装载_decode_规范（`sleigh.cc:531-555`），所以"脱离 decompile 进程"在对象生命周期层面成立。但真正的代价是：(a) 必须自行提供 `LoadImage`、`ContextDatabase` 的具体实现与 `.sla` 文档装载逻辑；(b) 反汇编是**逐指令高频**调用，`printAssembly`/`oneInstruction` 每次都跨 FFI/JNI 的粒度不可接受，应在 native 侧按地址区间批量解码；(c) Java 侧 `SleighInstructionPrototype` 与 C++ `Sleigh` 不完全等价（p-code / context / 输出对象不同），FFI 后端只能作为"机器码→助记符+长度+p-code"的**底层引擎**，不能无缝替换 Java 原型对象。复用阶段 1 的静态库 + /WHOLEARCHIVE 工具链可行。

## §1 Sleigh 类依赖分析

- 类定义：`Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.hh:167-189`，继承 `SleighBase`（:167）。关键成员：
  - `LoadImage *loader`（:168）：程序字节来源。
  - `ContextDatabase *context_db`（:169）：引导反汇编的 context 变量库。
  - `ContextCache *cache`（:170）：最近使用的 context 值缓存。
  - `mutable DisassemblyCache *discache`（:171）+ `mutable PcodeCacher pcode_cache`（:172）：按地址缓存 ParserContext（:112-127）与 p-code。
- 公共 API：`instructionLength(const Address&)`（`sleigh.hh:186`）、`oneInstruction(PcodeEmit&,const Address&)`（:187）、`printAssembly(AssemblyEmit&,const Address&)`（:188）；构造 `Sleigh(LoadImage*,ContextDatabase*)`（:179）；`initialize(DocumentStorage&)`（:182）。
- 构造函数 `Sleigh::Sleigh(LoadImage *ld,ContextDatabase *c_db)`（`sleigh.cc:490-498`）：只赋值 `loader`、`context_db`，`new ContextCache(c_db)`，`discache=0`。**不引用 decompiler 专属对象**（无 `Architecture`/`DecompInterface`/进程全局单例）。
- `Sleigh::initialize(DocumentStorage &store)`（`sleigh.cc:531-555`）：从 `store.getTag("sleigh")`（:535）取 `.sla` 文件路径，`sla::FormatDecode decoder(this)`（:538）读入并 `decode(decoder)`（:544），最后 `discache = new DisassemblyCache(this, cache, getConstantSpace(), ...)`（:554）。这要求 `.sla` 已由外部生成并可通过 `DocumentStorage` 喂入——这个装载步骤正是 decompile 进程（DecompInterface）当前替我们做的。
- **判断**：`Sleigh` 本体可独立实例化；"能否脱离 decompile 进程"的答案是**可以**，条件是宿主提供 `LoadImage`、`ContextDatabase`、`DocumentStorage`（含 `.sla` 文件路径）以及 SLEIGH 全局 `AttributeId`/`ElementId` 初始化（见 §5）。

## §2 独立解码最小上下文

要让 `oneInstruction`/`printAssembly` 工作，宿主必须提供下列输入（file:line 为证据）：

- **`.sla` 解码规范**（必需）：`Sleigh::initialize` 从 `DocumentStorage::getTag("sleigh")` 取 `.sla` 路径（`sleigh.cc:535-544`），由 `sla::FormatDecode` 装载（:538）并 `decode()`（:544）。没有 `.sla`，`discache` 不会被创建（:554），后续任何解码调用都会空指针崩溃。
- **`LoadImage` 字节读取回调**（必需）：`Sleigh::Sleigh(LoadImage *ld, ...)` 保存 `loader`（`sleigh.cc:494`）；`Translate`/`Sleigh` 在解析指令时经它取字节。`LoadImage` 是抽象接口（`loadimage.hh:73`），可用自己的实现（例如从内存/mmap 读）替代 decompile 进程的 `LoadImageGhidra`（`loadimage_ghidra.hh:31`）。
- **`ContextDatabase`**（必需）：构造时传入（`sleigh.cc:495`）并被 `ContextCache` 包装（:496）；`Sleigh::registerContext`/`setContextDefault`（`sleigh.hh:183-184`）让 `.sla` 声明的 context 变量注册进库（initialize → decode 过程内部触发）。context 值影响变长/模式切换指令的解码；最小场景可用一个返回全 0 默认值的简单实现起步。
- **`AssemblyEmit` / `PcodeEmit` 接收器**（每次调用必需）：`printAssembly` 把 mnemonic/body 经 `emit.dump(baseaddr,mons.str(),body.str())` 交付（`sleigh.cc:712`）；`oneInstruction` 把 p-code 经 `pcode_cache.emit(baseaddr,&emit)` 交付（`sleigh.cc:752`）。FFI 层要把这两个回调映射成 Rust trait/函数指针。
- **全局 `AttributeId`/`ElementId` 初始化**（进程级必需）：`AttributeId::initialize()` 与 `ElementId::initialize()` 在 decompile 进程由 `ghidra_process.cc:522-523` 和 `libdecomp.cc:23-24` 调用；实现在 `marshal.cc:54` / `:96`。独立进程必须显式调用一次，否则 XML/文档解析无全局 ID。
- **`.cspec`/`.pspec`**：对纯反汇编（长度 + mnemonic + p-code）**不是** `Sleigh` 构造的直接输入；它们由 decompiler 处理器模型装载流程消费（编译器规范/调用约定等），不影响 `Sleigh` 类本身的解码。若 Rust 侧只要反汇编，可先不装载。

## §3 与 Java 解码等价性

- Java `SleighInstructionPrototype`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighInstructionPrototype.java:44`）实现 `InstructionPrototype`：构造器签名 `SleighInstructionPrototype(SleighLanguage lang, MemBuffer buf, ...)`（:103），核心能力 `getLength()`（:118）、`getMnemonic(InstructionContext)`（:1335）、`getPcode(InstructionContext,PcodeOverride)`（:1002）及 packed 变体（:1041）、flow/opcode/operand 相关方法（:443/:498/:701 等）。其解析经 `SleighParserContext getParserContext(MemBuffer buf, ...)`（:1581）。
- C++ `Sleigh` 走同一套 SLEIGH 语义规范（`.sla` 由同一 sleigh 编译器生成），`printAssembly` 产出助记符 + body（`sleigh.cc:707-712`）、`instructionLength` 返回长度（:691-696）、`oneInstruction` 生成 p-code（:717-752）。**核心解码结果（机器码 → 长度/助记符/p-code）在语义层面等价**：两者都是同一 SLEIGH 规范的不同语言实现（Java vs C++）。
- **不等价的部分（FFI 后端需适配）**：
  - 返回类型/对象模型不同：Java 返回 `PcodeOp[]`、InstructionContext、FlowType 等丰富对象；C++ 经 `PcodeEmit`/`AssemblyEmit` 回调输出原始记录（`sleigh.cc:712/:752`）。FFI 层必须把 C++ emitter 数据映射回 Java/Rust 侧数据结构。
  - Java 原型还携带 flow summary、operand representation、fall-through 等上层信息（:443-882），C++ `Sleigh` 只提供底层解码；这些需要 Rust/Java 侧基于 p-code 自行推导或另找接口。
  - 上下文来源不同：Java 用 `InstructionContext`（含 `FlowOverride`），C++ 用 `ContextDatabase`（`sleigh.cc:495`）。context 值必须由调用方保持同步，否则同一字节可能解出不同指令。
- **判断**：C++ `Sleigh` **可以**作为 Java 解码的 FFI 后端（底层引擎），但只覆盖长度/助记符/p-code 三件事；上层指令语义（operand 分类、flow、fall-through）需要额外工作，不能当作 Java `SleighInstructionPrototype` 的 drop-in 替代。

## §4 per-instruction FFI 成本

- **调用频率对比**：反编译器块是"单函数批量"调用（一次 `decompile` 处理整个函数，`docs/3.1-rust-decompiler-plan.md:74` 明确"FFI 开销相对可忽略"）；反汇编是**逐指令**循环——一条典型 x86 函数 20–200 条指令，单个程序可达数万到数百万条。若每条指令都做一次 JNI/FFI（Rust→C++ 或 Java→JNI→Rust→C++），每次调用的固定开销（栈切换、参数封送、emitter 回调封送、错误处理）会乘以指令数。
- **量化判断依据**：
  - 单次 `printAssembly`/`oneInstruction` 本身涉及的 C++ 工作包括 `obtainContext` 查缓存（`sleigh.cc:566-569`）、`DisassemblyCache::getParserContext` 哈希查找（:471-485）、`ParserWalker` 遍历、`SleighBuilder::build`（:748-750）——这是微秒级操作。
  - 一次跨 FFI/JNI 边界调用的成本（参数封送 + 字符串/POD 结果拷贝 + 一次 EMIT 回调）在原生层约几十到几百纳秒；跨 JNI 则更高（Java 对象分配、`GetByteArrayRegion` 等）。**如果**每条指令都跨边界且每次还要从 Java 封送 `MemBuffer` 读字节，开销可与解码计算同量级甚至更高（经验值 5–20 倍）。
  - 缓存可行性：`DisassemblyCache` 按地址缓存 ParserContext（`sleigh.hh:112-127`；`sleigh.cc:471-485`），`minimumreuse`/`windowsize` 默认 2/32，含 delay slot 时 8/256（`sleigh.cc:548-553`）。其设计前提是**同一进程内顺序调用**；若每次 FFI 调用穿过边界但 native 对象保持存活，缓存仍然有效，不会因 FFI 失效。
- **判断**：
  - **不可接受**：每条指令做一次 FFI/JNI + 回传 AssemblyEmit/PcodeEmit 数据。
  - **可接受**：把 FFI 粒度提升到**地址区间批量解码**——native 侧一次调用解码 `[start,end)` 或 N 条指令，填充一段连续的结果缓冲区（长度、mnemonic、body、p-code）后一次返回；FFI 调用频率降低 10–1000 倍，与反编译块调用同数量级。
  - 若采用"Rust 内核 + C++ 静态库在同一进程"的阶段 1 复用模式（§5），Rust→C++ 的 FFI 比 Java→JNI 便宜得多，但仍应避免逐指令回调，优先批量。

## §5 复用阶段 1 工具链

- **可行**：`Sleigh` 不是 decompile 进程的专属对象，其构成 `.cc` 子集已在 `buildNatives.gradle:156-225` 的 `sleigh` 组件中明确列出（含 `sleigh.cc`、`sleighbase.cc`、`translate.cc`、`slghsymbol.cc`、`slghpatexpress.cc`、`slghpattern.cc`、`semantics.cc`、`context.cc`、`slaformat.cc`、`pcodecompile.cc`、`globalcontext.cc`、`space.cc`、`address.cc`、`float.cc`、`pcoderaw.cc`、`opcodes.cc`、`metatype.cc`、`compression.cc`、`filemanage.cc`、`marshal.cc`、`slgh_compile.cc` 及 bison/flex 生成物 `xml.cc`、`pcodeparse.cc`、`slghparse.cc`、`slghscan.cc`，`:177-204`），另带 `src/decompile/zlib/*.c`（:211-216）。这是一套可独立编译的 sleigh 解码引擎源清单。
- **与阶段 1 的差异**：阶段 1 的 `ghidra_decomp_ffi` 把**整个 decompile 引擎 80 个 .cc** 打成一个大静态库（`docs/stage1/impl/cpp-ffi/README.md:5-8`、`:44-52`），再让 Rust 链接。若复用该库，则 sleigh 子集已被包含在内，无需额外编译；若只想要 sleigh，可以按上面清单裁出一个小得多的静态库（不必含 `architecture.cc`/`funcdata.cc`/`heritage.cc` 等反编译专属 .cc）。
- **全局初始化**：`AttributeId::initialize()` 与 `ElementId::initialize()`（实现 `marshal.cc:54` / `:96`）是 XML/文档解析的进程级前提；阶段 1 的 `ffi_shim.cc:54-56` 已在 init 中调用二者并加 `CapabilityPoint::initializeAll()`。若新裁 sleigh 库，可沿用同一初始化序列（或最小化为 AttributeId/ElementId 两步，视是否走 capability 注册路径）。
- **/WHOLEARCHIVE 必要性**：阶段 1 因静态库中"仅贡献全局构造器、无被引用符号"的 object（如 capability 单例注册）在 `link.exe` 按需抽取时被丢弃，最终 `/WHOLEARCHIVE` 修复（`docs/stage1/acceptance-report.md:22-23`、`docs/stage2/decision-log.md:49-52`）。**sleigh 静态库同样需要 /WHOLEARCHIVE**：`sleigh` 组件依赖 `Architecture`/`SleighBase` 的全局注册对象（如 capability 列表、上下文默认值注册），只靠"被符号引用"的 obj 抽取可能漏掉注册，导致 `Sleigh::initialize` 或架构解析不完整。

## §6 供 DA1 的决策输入

**这些事实用于 DA1 决策**。基于以上调查，为 DA1（Rust 介入反汇编的可行路径 + 阶段 1 是否启动）提供如下结构化输入：

| 决策维度 | 事实依据 | 对 DA1 的含义 |
|---|---|---|
| 能否脱离 decompile 进程 | 构造只依赖 `LoadImage*`+`ContextDatabase*`（`sleigh.cc:490-498`）；`.sla` 经 `DocumentStorage` 喂入（:531-544）；全局 ID 显式初始化（`ghidra_process.cc:522-523`） | **可以**独立实例化，但需要宿主补齐 3 类输入，不是零成本复用 |
| 与 Java 解码等价性 | 同一 SLEIGH 规范；但 Java 有 flow/operand/InstructionContext（`SleighInstructionPrototype.java:443-882`），C++ 只出 length/mnemonic/p-code（`sleigh.cc:691-752`） | 可作为**底层引擎**，不可直接替换 Java `SleighInstructionPrototype`；上层语义需额外工作 |
| per-instruction FFI 成本 | 反编译是单函数批量（`docs/3.1-rust-decompiler-plan.md:74`）；反汇编是高频逐指令；`DisassemblyCache` 仅进程内有效（`sleigh.hh:112-127`） | 若走 FFI，**必须批量**（地址区间一次调用）；逐指令跨 JNI/FFI 不可接受 |
| 阶段 1 工具链复用 | 静态库 + 4 函数 ABI + /WHOLEARCHIVE 已验证（`docs/stage1/acceptance-report.md:12,22-23`）；sleigh 源清单明确（`buildNatives.gradle:156-225`） | 可复用同一 MSVC 工具链；若复用现有大库零额外编译，若裁小库需单独 /WHOLEARCHIVE 验证 |
| 与 Java 路径的关系 | Java 反汇编是进程内纯计算（`docs/disassembly/design/java-disassembly-seam.md:11`）；C++ 复用会引入 JNI/FFI 成本 | 除非 DA1 明确要求"Rust 内核承担反汇编"，否则 Java 进程内路径更自然；C++ FFI 是备选而非首选 |

**DA1 建议（供决策，不代替决策）**：若 DA1 目标是"Rust 介入反汇编"，优先评估 Java 侧 `SleighLanguage.parse` 纯计算层外移（见 `docs/disassembly/design/java-disassembly-seam.md`）；C++ `Sleigh` FFI 适合作为**需要 p-code 语义复用**时的备选后端，且必须批量 FFI 粒度。阶段 1 的 FFI 工具链可直接复用，但须以 /WHOLEARCHIVE 方式链接 sleigh 静态库并验证全局初始化。

## 遗留问题

- **未实测**：本报告是静态源码调查，未实际编译 sleigh 子集静态库、未跑通独立实例化 `Sleigh` 并输出反汇编的端到端验证。这是 DA1 若选 C++ FFI 路径时的第一优先级验证项。
- **`.pspec`/`.cspec` 实际依赖范围**：本报告判断纯反汇编不需要它们，但未追踪 decompiler 装载流程中是否隐式用到其中的 context 默认值。若 Rust 侧只做反汇编仍需现象验证。
- **`DocumentStorage` 的替代**：阶段 1 FFI shim 当前只暴露 4 个 decompile 函数，没有装载 `.sla` 的入口；需设计新的 init API 或复用命令管道把 `.sla` 路径送进 native 侧。
- **批量 FFI 的具体 ABI**：建议 DA1 若选此路，定义 `decodeRange(addr, byteCount, outBuffer) -> count` 形态的 C ABI 及 emitter 数据结构映射；本报告未冻结该 ABI。
- **Java FFI 后端调用方式**：若要把 C++ `Sleigh` 作为 Java 解码后端，需决定 JNI 直接调 C++（Java→JNI→C++）还是 Java→Rust 内核→C++（双跳），后者延迟更高，需实测。