# Java 反汇编路径可拆分点调查（Rust 化阶段 0）

> 用途：本文件为 DA1（Disassembly Architecture decision #1）提供决策输入。仅记录调查事实，不含实现。

## 一句话结论

反汇编路径中最适合 Rust 介入的接缝是 **`SleighLanguage.parse` / `parseInstructionPrototype` 这一「字节 + context → InstructionPrototype」纯计算层**：它输出稳定的 proto 对象，且已有 `instructProtoMap` 缓存、150 个 `.sla` 解码表可复用；队列/Listing/DB 写入层强依赖 Program，不宜首阶段外移。（待补充 C++ 可复用度与风险细化）

## §1 职责分层表

| 层 | 职责 | 文件:行 |
|---|---|---|
| Disassembler 类注释 | 负责 follow instruction flows 以继续反汇编；2012 重构为 bulk add 避免 context 冲突 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/disassemble/Disassembler.java:44-50` |
| `disassemble` 入口 | 建立 `DisassemblerQueue(startAddr, restrictedSet)`；建 `DumbMemBufferImpl(program.getMemory())`；应用 seed/initial context；循环取 block→解析 instructionSet→写 Listing | `Disassembler.java:559-671`；queue `:586`；memBuffer `:588`；seed context `:590-603`；取 block `:608-609`；`listing.addInstructions` `:639`；清临时 context `:651`；`instructionSetAddedToProgram` `:654-655` |
| `disassembleNextInstructionSet` | 从 queue 串联多个 block，维护 fallThrough，flowStart/flowEnd，调用 `disassembleInstructionBlock`；`instructionSetSizeLimit=2048` 截断 | `Disassembler.java:673-734`；flowStart `:699-700`；setPosition `:703`；块解析 `:704-706`；flowEnd `:716/:723`；abort `:731-732` |
| `disassembleInstructionBlock` | 逐地址循环：检查 restricted/initialized 地址、offcut/prototype 冲突、重复字节模式；`flowToAddress` 传播 context；`WrappedMemBuffer` 取字节；`parseInstructionPrototype` 调解码；构造 `PseudoInstruction`；处理 delay slot 与 flow，加入 InstructionBlock | `Disassembler.java:907-1108`；addr/初始化检查 `:911-917`；已有指令冲突 `:919-943`；`flowToAddress(addr)` `:953`；`WrappedMemBuffer` `:955-957`；`parseInstructionPrototype` `:959`；取 contextValue `:961-964`；已有 proto 冲突 `:968-1022`；构造 inst `:1025-1026`；intersect 冲突 `:1029-1066`；重复模式 `:1068` |
| `parseInstructionPrototype` | 唯一解码入口：`language.parse(instrMemBuffer, disassemblerContext, false)` | `Disassembler.java:1130-1133` |
| `processInstruction` | 处理 delay slot 列表、flow、把 inst 加入 block；返回 fallthrough | `Disassembler.java:1244-1271`；`parseDelaySlots` `:1249`；`processInstructionFlows` `:1252`；`block.addInstruction` `:1255`/`:1259` |
| `processInstructionFlows` | 遍历 `inst.getFlows()`，对齐检查、no-return 检测、`copyToFutureFlowState(flowAddr)` 写未来 flow context；call/branch 分别入 block flow 或 queue | `Disassembler.java:1273-1319`；`copyToFutureFlowState` `:1301`；CALL `:1302-1307`；BRANCH `:1309-1315` |
| `getPseudoInstruction` | 把 prototype + contextValue + MemBuffer 包装成 `PseudoInstruction`（可挂 program 或 addrFactory） | `Disassembler.java:1179-1197`；`getProcessorContext` `:1184-1185` |
| `SleighLanguage.parse` | 解码调解器：对齐检查→`new SleighInstructionPrototype(...)`→hashCode→`instructProtoMap.computeIfAbsent` 复用→`getParserContext.applyCommits(context)` 写回 context commits | `SleighLanguage.java:379-418`；new proto `:391-392`；缓存 `:397-400`；applyCommits `:411-412` |
| `SleighLanguage` 缓存字段 | `contextcache`、`instructProtoMap` (ConcurrentHashMap) | `SleighLanguage.java:91/:95`；初始化 `:143/:193` |
| `SleighInstructionPrototype` | 真正解码器：构造时 `resolve(lang.getRootDecisionNode(), protoContext, debug)` 构建决策树状态；缓存 mnemonic/operand masks、flowType、delaySlotByteCnt、pcode | `SleighInstructionPrototype.java:103-115`；字段 `:78-101`；`getLength` `:117-120` |
| `InstructionPrototype` 接口 | 抽象解码产物契约：`getParserContext`/`getPseudoParserContext`、`hasDelaySlots`/`hasCrossBuildDependency`/`hasNext2Dependency`、`getMnemonic`/`getLength`/`getFlowType`/`getFlows`/`getPcode` | `InstructionPrototype.java:35-94, 118, 183, 290` |

## §2 解码调用链与热点

完整链（机器码 → `Instruction`）：
`disassemble(startAddr,...)` (`Disassembler.java:559`) → `DisassemblerQueue.getNextBlockToBeDisassembled` (`:608-609`) → `DumbMemBufferImpl(program.getMemory(), startAddr)` (`:588`) → `disassembleNextInstructionSet` (`:630-631` → `:673`) → `programMemBuffer.setPosition(blockAddr)` (`:703`) → `disassembleInstructionBlock` (`:704-706`, `:907`) → `WrappedMemBuffer(blockMemBuffer, 8, offset)` (`:955-957`) → `parseInstructionPrototype(instrMemBuffer, block)` (`:959`, 定义 `:1130-1133`) → `language.parse(instrMemBuffer, disassemblerContext, false)` (`SleighLanguage.java:379`) → `new SleighInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null)` (`SleighLanguage.java:391-392`) → `resolve(lang.getRootDecisionNode(), protoContext, debug)` (`SleighInstructionPrototype.java:114`) → `instructProtoMap.computeIfAbsent(hashcode, ...)` (`SleighLanguage.java:397-400`) → `getParserContext(buf, context).applyCommits(context)` (`SleighLanguage.java:411-412`) → `getPseudoInstruction` (`Disassembler.java:1025-1026`, `:1179`) → `parseDelaySlots` → `processInstruction` (`:1244`) → `block.addInstruction` (`:1255`) → `listing.addInstructions(instructionSet, false)` (`:639`)。

纯计算 / 状态回写分解：
- **纯计算（相对可外移）**：WrappedMemBuffer 取字节缓存（`:955-957`）；`SleighInstructionPrototype` 构造/resolve/决策树遍历（`SleighInstructionPrototype.java:103-115`）；hashCode 缓存查找（`SleighLanguage.java:393-400`）；mnemonic/operand mask、flowType、delaySlotByteCnt、pcode 的生成（字段 `:78-101`）。
- **强依赖 Program/Listing/DB（不可直接外移）**：`DumbMemBufferImpl(program.getMemory())` (`:588`)；`listing.getCodeUnitAt/getCodeUnitContaining` (`:614/:622`)；`listing.addInstructions` (`:639`)；`instructionSetAddedToProgram` (`:654-655`)；`clearTemporaryContext` (`:651`)；`markUnimplementedPcode` (`:642`)；冲突检测用 `listing.getInstructionAt` (`:992`)、`InstructionError.dumpInstructionDifference` (`:1018/:1058`)。
- **关键观察**：真正的指令解码在 `Language.parse` 抽象之后是**无进程边界、无 native 调用**的纯 Java；`sleigh.exe` 是构建期编译器（`slgh_compile.cc:3926`），150 个 `.sla` 是运行时解码表。缓存 `instructProtoMap` 是 `ConcurrentHashMap<Integer, SleighInstructionPrototype>`（`SleighLanguage.java:95/:193`），key 为 proto hashCode（`:393-397`）——这是天然的批量化边界：同一语言全局共享。

## §3 state/context 依赖

Rust 介入必须复制/同步的状态：

1. **ProcessorContext / DisassemblerContextImpl**：`flowToAddress(addr)`（`Disassembler.java:953`、`DisassemblerContextImpl.java:328-397`）把当前 flow 的 context 寄存器 + 其它 register state 按地址推进；`contextRegisterValue`、`delayedContextRegisterValue`、`registerStateMap` 是核心可变状态（`DisassemblerContextImpl.java:44/:50/:68`）；`copyToFutureFlowState`（`:123-151`）把当前状态保存到 branch/fallthrough 目标地址；`flowStart`/`flowEnd`（`:216/:557`）。
2. **context commits**：`SleighLanguage.parse` 最后 `protoContext.applyCommits(context)`（`SleighLanguage.java:411-412`；实现 `SleighParserContext.java:140-164`）——解码动作本身会**回写** processor context（例如 branch-delay 模式位），故 Rust 解码不能是只读函数，必须把 commit 结果（context 位增量）回传给 Java 应用。
3. **ContextCache**：`SleighLanguage.contextcache`（`SleighLanguage.java:91/:143`；`ContextCache.java:25-83`）把 context base register 打包成 `int[] words`（`ContextCache.java:43-57`），带 lastValue 单元素缓存（`:59-80`）；必须与 Rust 侧的 context 位表示保持一致。
4. **delay slot**：`parseDelaySlots`（`Disassembler.java:1340-1394`）逐 slot 再调 `language.parse(..., true)`（`:1376`）；`inst_next` 在 delay slot 下需按 `SleighParserContext(SleighParserContext origContext, int delayByteCount)`（`SleighParserContext.java:104-121`）重新计算；嵌套 delay slot 抛 `NestedDelaySlotException`（`SleighLanguage.java:402-404`、`Disassembler.java:1348-1350`）。
5. **seed / initial context**：`disassemble` 起始把 `seedContext` 或 `initialContextValue` 写入 `setFutureRegisterValue(startAddr,...)`（`Disassembler.java:590-603`）；`seedContext`/`initializedAddressSet`/`restrictedAddressSet` 影响解析前置条件。
6. **递归/流队列**：`DisassemblerQueue`（`:586`、`:605-609`、`:1171-1173`、`:1311-1313`）由 Java 维护 flow 排序与去重；native 若批量解码，需要 Java 保留队列与冲突裁决。
7. **instructProtoMap 缓存同步**：若 Rust 侧也维护 proto 缓存/解码结果缓存，需与 `computeIfAbsent` 语义对齐（同一 hashCode 复用 proto，见 `SleighLanguage.java:393-400`）。

## §4 候选接缝对比表

（下面为四家接缝的横向对比，用于 DA1 决策。每行都标注「首阶段要不要动」。）

| # | 接缝位置 | 需改 Java 量 | 可复用 C++ | 风险 | 首阶段外移？ |
|---|---|---|---|---|---|
| S1 | `SleighLanguage.parse`（`SleighLanguage.java:379-418`）/ `parseInstructionPrototype`（`Disassembler.java:1130-1133`）——字节+context→proto 纯计算 | **小**：新增一个后端实现 `Language.parse` 的可选分支或包一层 `SleighLanguage` 的 native 子类；不改调用点 | 高：C++ `Sleigh::oneInstruction/printAssembly`（`sleigh.hh:187-188`）语义同构（见 `cpp-sleigh-ffi.md`） | 中：context commit 必须回传（§3.2）；proto 缓存在 HashMap 的 hashCode 语义要一致（§3.7）；per-instruction FFI 开销需实测 | **是（首选）** |
| S2 | `Disassembler` 递归队列 + Listing 写入（`Disassembler.java:559-671`）整体外移 | **大**：整个引擎重写，队列/冲突裁决/DB 写入全部搬到 native 再回写 | 低：无等价组件，且 `copyToFutureFlowState`/Listing/DB 强耦合 | 高：一次改动跨越 Disassembler + Program + DB，回归面巨大 | 否 |
| S3 | native 预扫描候选代码地址（在 Java 之前先扫字节找指令/分支边界），把候选地址回传 Java 再走原生反汇编 | **中**：新增一个 pre-pass 钩子，但主反汇编仍走 Java；收益有限 | 中：可用 Rust/C++ 做快速扫描 | 中：与现有 flow 跟随逻辑重复，正确性依赖不重复发现 | 否（收益不明，先评估） |
| S4 | `SleighInstructionPrototype` 决策树 resolve（`SleighInstructionPrototype.java:103-115`）内部的 `.sla` 决策树遍历 | **中**：同 S1，但粒度更细（在 proto 构造内部） | 高：C++ `sleigh.cc` 已有决策树求值 | 中：与 S1 高度重叠，S1 已能覆盖；单独做收益不增 | 否（并入 S1） |

**关键判断**：S1 是唯一「改动小、可复用、风险可控」的接缝；S2 是最终目标但应放块 A 后期或块 B；S3 收益不明；S4 并入 S1。

## §5 供 DA1 的决策输入

### 5.1 事实汇总（可直接引用）

1. 主反汇编是**纯 Java、进程内**、无进程边界：`Disassembler.java:559` → `SleighLanguage.java:379 parse` → `SleighInstructionPrototype`（`SleighLanguage.java:391-392`），读 150 个 `.sla`。
2. `sleigh.exe`（`slgh_compile.cc:3926` main）是**构建期** `.slaspec→.sla` 编译器，**不是运行时进程**。
3. `instructProtoMap`（`SleighLanguage.java:95/:193`）是 `ConcurrentHashMap<Integer, SleighInstructionPrototype>`，按 proto hashCode 缓存，**同一语言全局共享** → 天然批量化边界。
4. `Language.parse` 之后是**无 native、无进程**的纯 Java；可外移的是「字节+context→proto」这一段。
5. context 是可变状态且解码会**回写**（`SleighLanguage.java:411-412` applyCommits；`SleighParserContext.java:140-164`）→ Rust 解码不能是只读函数，必须回传 commit 增量。

### 5.2 DA1 需要拍板的 3 个问题

- **DA1-Q1 接缝选择**：采用 S1（仅替换 `SleighLanguage.parse` 为 FFI 后端）作为块 A 阶段 1 的切入点？还是直接上 S2（整体重写 Disassembler）？
  - 协调者建议：**S1 先行**。理由：改动小、可复用 C++ Sleigh、有 `instructProtoMap` 缓存做批量边界、与块 A「顺位正确、能复用、Java 改动小」的判断一致；S2 留到块 A 后期或块 B。
- **DA1-Q2 是否保留 Java 解码作为回退**：S1 落地后，保留 Java `SleighLanguage` 作为 fallback（配置开关），还是硬替换？
  - 协调者建议：**保留 Java fallback**，Rust 后端异常/不支持架构时自动回退，降低回归风险。
- **DA1-Q3 阶段 1 的验收口径**：用「同一输入下 Rust 后端 vs Java 后端的 proto 逐条一致」作为 byte/semantic gate，还是沿用 stage-1 的「重放 golden stdout 逐字节一致」？
  - 注意：反汇编没有 `decompile.exe` 那种 stdout 协议可重放；验收应以 **proto 字段级对比**（length/mnemonic/flowType/pcode）为准，而非字节流重放。这一点需要 DA1 明确，否则阶段 1 无法定义 oracle。

### 5.3 与 stage-1 工具链的复用关系

- 块 A 不需要新进程壳（不像反编译器有 `decompile.exe`）；S1 是**进程内 FFI**（Java 直接调 Rust 静态库），比 stage-1 的「Rust 进程 + C++ 静态库」更简单。
- 但 S1 需要 Rust 侧持有 `.sla` 解码能力 → 依赖 `cpp-sleigh-ffi.md` 的结论（C++ Sleigh 能否被 Rust 链接复用）与 `sla-format-feasibility.md` 的结论（还是直接在 Rust 里解析 `.sla`）。
- 三条路线的组合空间由 DA1 统一拍板，不在本文件单独决定。

## 遗留问题

1. **proto 字段级 oracle 的具体 schema**：阶段 1 验收要比对哪些字段（length / mnemonic / flowType / pcode / delaySlotByteCnt / contextCommitDelta）？需 DA1 或阶段 1 设计明确。
2. **context commit 回传的编码格式**：Rust→Java 的 context 位增量用什么表示（沿用 `ContextCache` 的 `int[] words`？还是自定义）？见 §3.2/§3.3。
3. **架构覆盖优先级**：150 个 `.sla` 对应架构，阶段 1 先支持哪几个（x86-64 + ARM，对齐 stage-1 golden）？其余架构走 Java fallback。
4. **S1 的 Java 侧挂载点**：是新增 `Language` 实现，还是在 `SleighLanguage` 内加分支？需读 `Language` 的注册/工厂逻辑后定（本文件未展开）。