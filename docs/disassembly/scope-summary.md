# 反汇编块 阶段 1 前置范围汇总（ABI + 挂载点）

> 日期：2026-11-24
> 范围：用户 m02964「先把abi和挂载点的范围量清楚」——三路范围测量汇总，**只界定范围、不做设计、不改产品代码**。
> 输入：`design/java-mount-scope.md`（160 行）、`design/abi-scope.md`（101 行）、`design/cpp-host-scope.md`（142 行），三份零占位符、交叉一致。

## 1. 一句话结论

反汇编 FFI 后端的改动面**很小且集中**：Java 侧只改 `SleighLanguage` 1 个类约 **+25~60 行**；C++ 宿主实现 **1 个接口（3 纯虚）+ 2 个 emit 回调 + 2 个全局初始化**，编译 **19 个 .cc / 13,268 行**（可裁 6 个编译器专属 .cc / 15,276 行），手写胶水 **~100~200 行**；ABI 定义 **1 batch 输入结构 + 1 指令输出结构（含 p-code/context delta 子结构）+ 3~4 个 extern "C" 函数**，字段量级 **30~40 个**。三路合计是**中等偏小的工程**，不是大规模重写。

## 2. 三路范围一览

| 维度 | 要动什么 | 改动量锚点 | 关键约束 |
|---|---|---|---|
| **Java 挂载点** | `SleighLanguage` 1 个类（字段/构造/parse） | +25~60 行 Java；注册体系/缓存/parse 调用点**零改动** | FFI 结果必须包装成等价 `SleighInstructionPrototype`（同 hashCode）走原缓存；grep 核实 7 处 delay-slot `true` 调用是否走 FFI 待拍板 |
| **ABI 契约** | 1 batch 输入 + 1 指令输出（含 p-code/context delta 子结构）+ 3~4 extern "C" 函数 | 字段 30~40 个 | 头号未决 = 取字节归属（Java MemBuffer vs C++ LoadImage callback）；输出须覆盖 length/mnemonic/flowType/flows/pcode/delaySlot/contextCommitDelta/status |
| **C++ 宿主** | LoadImage 1 接口（3 纯虚）+ 2 Emit 回调 + 2 全局初始化 + DocumentStorage 装配 | 19~25 .cc / 13,268~28,544 行；胶水 100~200 行；ContextDatabase 复用现成实现 = 0 | `Emit` 回调在 `translate.hh`（非 sleigh.hh）；`AttributeId`/`ElementId` 初始化必需，CapabilityPoint/SIGSEGV/_setmode 可省 |

## 3. Java 挂载点细节（SleighLanguage.java）

- **唯一挂载类**：`SleighLanguage.java:58`（`Language` 实现）；旧格式 `OldLanguage.java:37` 不相关。语言注册链 `SleighLanguageProvider.java:40/125/414` → `DefaultLanguageService.java:52-53` 零改动。
- **方案 B（SleighLanguage 内分派）** 完胜方案 A（新增 Language 类）：后者要改 ≥3 文件、数百行、动注册点；前者零注册改动。
- **改动点**：字段区 `:80-104` +2~3 行；构造 `:110-114` +5~15 行；`parse` `:379-418` +15~30 行；异常契约不变。
- **fallback 开关**：系统属性 `Boolean.getBoolean`（先例 `ConstantPropagationAnalyzer.java:116-117`、`PcodeDataTypeManager.java:114`、`PdbApplicatorOptions.java:35`、`GhidraLauncher.java:240`）——Language 构造时无 Program/Analyzer 上下文，Analyzer Options 不匹配。方向：`-Dghidra.disassembly.ffiBackend.enabled` + 架构白名单。
- **缓存对齐**：`instructProtoMap`（`SleighLanguage.java:95/193/397-400`）+ `SleighInstructionPrototype.equals`（`:417-427`，"Trust entirely in hash"）零改动；FFI 结果包装成等价 proto 走原 `computeIfAbsent`/`cacheInfo`/`applyCommits`。
- **19 处 parse 调用点**（生产，范围初测口径）：核心 `Disassembler.java:998/1052/1132/1376`、`ReDisassembler.java:255`、`PrototypeManager.java:386` 等——语义透明则零改动。**2026-11-24 grep 核实修正**：在本 checkout 的 `SoftwareModeling/src/main/java` 内实际是 `parse(...,true)` **7 处**（`Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`）+ `parse(...,false)` 4 处（`Disassembler.java:1132`、`ReDisassembler.java:255`、`AssemblyBuffer.java:193`、`AbstractAssemblyTreeResolver.java:266`）= 11 处带显式布尔参数；其余调用点用省略或变量参数，不在本次布尔口径内。delay-slot 覆盖以 7 处 true 为准（详见 `batch-abi-freeze.md` §6.1）。

## 4. ABI 契约细节

- **输入**：`[start,end)` 地址区间 + 架构标识（哪个 .sla/language id）+ 每地址初始 context words。**最大未决 = 取字节归属**：Java 传 `MemBuffer`（`SleighLanguage.java:379`）还是 C++ `LoadImage*` 回调（`sleigh.hh:168,181`）。
- **输出最小字段集**（对齐 Java 消费端 getter）：`length` (`InstructionPrototype.java:95`)、`mnemonic` (:90)、`flowType` (:118)、`flows` (:183)、`pcode` (:290)、`delaySlotByteCount` (:135)、delaySlot (:70/:130/:140)、fall-through（可由 length 推导）(:161/:172) + `contextCommitDelta` + 逐指令 status。操作数渲染 getter (:145-279) 不需跨 FFI。
- **p-code 形状**：C++ `PcodeOpRaw`（`pcoderaw.hh:123-127`）= opcode + SeqNum + out + inputs；Varnode=(space,offset,size) (:35-38)；Java `PcodeOp` 同构（`PcodeOp.java:142-145`），`PCODE_MAX=75` (:138)；可参照 `getPcodePacked`（`InstructionPrototype.java:302`）。首版是否纳入 p-code 列为遗留。
- **context delta**：`(addr.space, addr.offset, num, mask, value)` 五元组，`value = ctx[num] & mask`（`SleighParserContext.java:130-138`），回写由 `setContext` (:165) 执行。
- **与 stage-1 ABI 对比**：复用生命周期三函数（init/shutdown/last_error）+ 句柄 + `/WHOLEARCHIVE`；新增 batch 函数、结构定义、context 回写、逐指令 status、可能的取字节 callback。无管道/帧协议/反向 query（进程内 FFI）。

## 5. C++ 宿主细节

- **最大化复用原则（DA2，用户 m03020）**：不重写已有 C++。直接复用 C++ `Sleigh` 引擎 19~25 个 .cc；**优先增量扩展 stage-1 已编译的 `ghidra_decomp_ffi.lib`**（`cpp-host-scope.md` §8 核实）。
- **stage-1 库复用核实**：stage-1 build.bat 的 80 源与 sleigh 组件 25 源交集 = 10 个已编译（marshal/space/float/address/pcoderaw/translate/opcodes/metatype/globalcontext/xml）；缺 9 个解码必需（sleigh/sleighbase/slghsymbol/slghpattern/semantics/context/slaformat/compression/filemanage）→ 追加这 9 个 + `/DLOCAL_ZLIB /DNO_GZIP` + zlib 源到 build.bat 的 SRCS，**复用全部 80 个已编译 object、Rust 侧零改动**（否决独立 sleigh lib 方案 B，因跨 lib 的 CRT/link-arg 耦合且复用度低）。
- **LoadImage**（`loadimage.hh:73`）：3 纯虚 `loadFill` (:80) / `getArchType` (:88) / `adjustVma` (:89)；Java byte buffer 可喂（`sleighexample.cc:85-99` 的 `MyLoadImage` 范例）。
- **ContextDatabase**：纯虚接口（`globalcontext.hh:118`，~16 方法），但 `ContextInternal`（:264）现成实现 → 实现量 **0**。
- **DocumentStorage/.sla**：`sleigh.cc:531-555`：`store.getTag("sleigh")` (:535) → `el->getContent()` 作 `.sla` 路径 `ifstream` (:539)；`DocumentStorage` API `xml.hh:258-291`；装配范例 `sleighexample.cc:318-325`。
- **Emit 回调**：在 `translate.hh`（非 sleigh.hh）：`PcodeEmit::dump` (:110)、`AssemblyEmit::dump` (:133)；入口 `sleigh.cc:698/717`。
- **全局初始化**：必需 `AttributeId::initialize()`（`marshal.cc:54`）+ `ElementId::initialize()` (:96)；可省 `CapabilityPoint::initializeAll()`、`_setmode`、SIGSEGV（依据 `sleighexample.cc:306-307` 纯解码不调）。
- **.cc 编译集**：完整 25 .cc = 28,544 行 + zlib 5,311；裁 6 个编译器专属 .cc（`slgh_compile.cc` 3723 / `slghparse.cc` 3235 / `slghscan.cc` 3162 / `pcodeparse.cc` 2905 / `slghpatexpress.cc` 1391 / `pcodecompile.cc` 860 = 15,276 行）→ 保留 19 个 = **13,268 行**。注意 `slghpattern.cc`（运行期，保留）vs `slghpatexpress.cc`（编译期，可裁）。
- **参考实现**：仓库自带 `sleighexample.cc:72-99/107-163/293-334` 完整范例。

## 6. 阶段 1 设计清单（待启动后逐项拍板）

按依赖顺序，阶段 1 设计阶段必须先解决：
1. **取字节归属**（ABI 头号未决）：Java 预传字节缓冲区 vs C++ LoadImage 回调——影响整个 ABI 形状。
2. **复用优先的 C++ 构建路径已定（DA2/§8）**：直接扩展 stage-1 `build.bat` 的 SRCS（+9 .cc + zlib + `/DLOCAL_ZLIB /DNO_GZIP`），复用 80 已编译 object；不另建 sleigh lib。
3. **批量 ABI 冻结**：输入输出结构字段、batch 函数签名、p-code 是否首版纳入、逐指令 status 语义。
3. **Java 挂载方案 B 落地**：SleighLanguage 内分派 + fallback 开关 key + 架构白名单格式。
4. **FFI 结果→SleighInstructionPrototype 包装**：hashCode 一致性（缓存正确性前置条件）。
5. **C++ 宿主骨架**：LoadImage + Emit 回调 + DocumentStorage 装配 + 19 .cc 裁剪链接（验证 `/WHOLEARCHIVE` 是否必需）。
6. **proto 字段级 oracle**：精确 schema + x86-64/ARM golden 采集（对齐 stage-1 口径）。
7. **delay-slot（grep 核实 7 处 `true`）覆盖策略**：首版是否纳入。

## 7. 产品代码零改动核验

`git diff --name-only -- 'Ghidra/**'` 仍仅含 2 个既有常量分析插桩文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`），本轮范围测量零产品代码改动。✅

## 8. 状态

范围测量完成，DA2「最大化复用 C++ 源码」已落定（扩展 stage-1 静态库，复用 80 已编译 object）。**阶段 1 尚未启动**（延续 DA1-Q5「暂缓待用户确认」）；本汇总只界定范围，未做详细设计。启动阶段 1 的入口 = 第 6 节设计清单第 1 项（取字节归属）。
