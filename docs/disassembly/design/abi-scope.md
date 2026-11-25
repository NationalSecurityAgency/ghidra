# ABI 范围测量：按地址区间批量解码的契约界定

## 用途声明

**这些事实用于阶段 1 ABI 设计范围界定**：回答「按地址区间批量解码需要定义哪些数据契约、字段有哪些、大致工作量多大」。只测范围，不做详细设计、不写实现、不修改代码。

依据：`docs/disassembly/decision-log.md`（DA1 决策）、`docs/stage1/decision-log.md`、`docs/stage2/interface-freeze.md`，以及 C++/Java 源码中的实际接口。

## 一句话结论

批量解码 ABI 至少需 **1 个 batch 输入结构 + 1 条指令输出结构（含 p-code 与 context delta 两个子结构）+ 约 3~4 个 extern "C" 函数**；字段量级约 30~40 个，可直接复用 stage-1 的 init/shutdown/last_error 生命周期骨架，但 `run` 必须替换为「一次调用解码整个 `[start,end)`」。

### 事实锚点（已核实）

- DA1 接缝 S1 = `SleighLanguage.parse` / `parseInstructionPrototype` 纯计算层；后端 FFI 复用 C++ Sleigh；头号风险是逐指令 FFI 不可接受，必须按 `[start,end)` 一次返回 N 条（`docs/disassembly/decision-log.md:12-13,17,24`）。
- Java 消费端 `SleighLanguage.parse(MemBuffer buf, ProcessorContext context, boolean inDelaySlot)` 位于 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java:379`（任务给出的 `.../lang/SleighLanguage.java` 路径不存在，此为真实位置）。构造新原型 `:391-392`，`instructProtoMap` 按 hashCode 缓存 `:397-400`，`getParserContext` `:411` 与 `applyCommits` `:412` 回写 context。
- C++ 侧：`Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.hh:167 class Sleigh`；成员 `LoadImage *loader` `:168`、`ContextDatabase *context_db` `:169`、`ContextCache *cache` `:170`、`DisassemblyCache *discache` `:171`、`PcodeCacher pcode_cache` `:172`；构造 `Sleigh(LoadImage*,ContextDatabase*)` `:179`、`reset` `:181`、`initialize(DocumentStorage&)` `:182`；`instructionLength(const Address&)` `:186`、`oneInstruction(PcodeEmit&,const Address&)` `:187`、`printAssembly(AssemblyEmit&,const Address&)` `:188`；`DisassemblyCache` 声明 `:112-127`。

## §1 输入契约字段

批量入口需要描述「在哪个架构、哪段地址、用什么 context 起点、从哪取字节」：

| 字段 | 量级/类型 | 依据 |
|---|---|---|
| `start`、`end`（`[start,end)` 半开区间） | 2 × 地址（space id + offset，offset 通常 64-bit） | DA1 要求 `docs/disassembly/decision-log.md:13,24`；C++ API 以 `const Address&` 为入口 `sleigh.hh:186-188` |
| 架构标识（language id / `.sla` 路径 + 默认 context 名值对） | 1 个字符串/id + N 个 (name,value) | `Sleigh::initialize(DocumentStorage&)` `sleigh.hh:182`；`registerContext(name,sbit,ebit)` `:183`、`setContextDefault(nm,val)` `:184`；stage-1 以 `registerProgram` 带 arch id（`docs/stage2/interface-freeze.md:24`），缺表时字面错误 `No architecture registered with decompiler`（`docs/stage1/decision-log.md:48`） |
| 初始 context（每个地址的 context words） | Java `int[] words`（`ContextCache.java:25-83` 打包）；按地址段给出，非每字节一份 | `SleighLanguage.parse(..., ProcessorContext context, ...)` `SleighLanguage.java:379`；C++ 对应 `ContextDatabase *context_db` `sleigh.hh:169` |
| 字节来源 | **二选一待定**（这是输入契约最大的未决字段）：① Java 预传 `[start,end)` 连续字节块，C++ 侧用内存型 `LoadImage`；② C++ 通过回调向 Java 取字节（进程内也需额外 callback ABI） | Java 侧 `parse(MemBuffer buf, ...)` `SleighLanguage.java:379` 的 `MemBuffer` 就是字节来源抽象；C++ 侧 `Sleigh` 持有 `LoadImage *loader` `sleigh.hh:168`、`reset(LoadImage*, ContextDatabase*)` `:181`，说明 C++ 默认自己管字节读取 |
| 解码标志 | `boolean inDelaySlot`（以及是否 pseudo-parse） | `SleighLanguage.java:379` 的 `inDelaySlot` 参数；`InstructionPrototype.getPseudoParserContext(...)` `InstructionPrototype.java:62` |

**测量结论**：输入契约约 **5 个顶层字段 + 1 个变长字节块 + N 个 context words**；取字节归属是唯一需要架构决策的输入项。

## §2 输出契约字段（对齐 InstructionPrototype getter）

`InstructionPrototype` 接口 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/lang/InstructionPrototype.java:35`。逐 getter 过一遍，标出「Java 消费端实际会读、因此 ABI 最小字段集必须覆盖」的项：

| getter（file:line） | 是否在最小输出集 | 说明 |
|---|---|---|
| `getLength()` `:95` | **是** | 指令长度；批量推进地址游标必需 |
| `getMnemonic(InstructionContext)` `:90` | **是** | C++ `printAssembly` `sleigh.hh:188` 产出 |
| `getFlowType(InstructionContext)` `:118` | **是** | 流类型（分析用） |
| `getFlows(InstructionContext)` `:183` | **是** | 非落空流地址数组；可为 null/空（`:175-179`） |
| `getPcode(context, override)` `:290` / `getPcodePacked(...)` `:302` | **是（视阶段）** | 见 §3；`getPcodePacked` `:292-303` 注释明确「为跨进程传输优化」，是天然 ABI 形状参考 |
| `getDelaySlotByteCount()` `:135` | **是** | 延迟槽字节数，影响 fall-through |
| `getDelaySlotDepth(InstructionContext)` `:130`、`hasDelaySlots()` `:70`、`isInDelaySlot()` `:140` | **是** | 延迟槽相关；`SleighLanguage.java:402-404` 还会对嵌套延迟槽抛 `NestedDelaySlotException`，ABI 需能表达该错误 |
| `getFallThrough(InstructionContext)` `:161`、`getFallThroughOffset(InstructionContext)` `:172` | **是（可由 length + delaySlot 推导）** | `:164-168` 说明通常即 length（含延迟槽长度） |
| `getInstructionMask()` `:101`、`getOperandValueMask(int)` `:109` | 视需求 | 掩码；C++ Sleigh 不直接产出，属 Java 原型缓存信息 |
| `getNumOperands()` `:145`、`getOpType(...)` `:153`、`getSeparator(int)` `:194`、`getOpRepresentationList(...)` `:206`、`getAddress/getRegister/getScalar/getOpObjects(...)` `:215/:224/:233/:244`、`getOperandRefType(...)` `:253`、`hasDelimeter()` `:261` | 否（渲染层） | 操作数表示/渲染，属 Java 原型侧；C++ 只给 length/mnemonic/p-code（`docs/disassembly/decision-log.md:13`） |
| `getInputObjects(...)` `:270`、`getResultObjects(...)` `:279` | 否（可由 p-code 推导） | — |
| `getParserContext(...)` `:46`、`getPseudoParserContext(...)` `:62` | 特殊 | context 回写载体，见 §4 |
| `hasCrossBuildDependency()` `:76`、`hasNext2Dependency()` `:81` | 视需求 | 依赖标志；`getFlows` 注释 `:178-179` 提到 `inst_next2` 无法求值时返回 `NO_ADDRESS` |
| `getLanguage()` `:317` | 否 | 语言对象引用，不跨 FFI |

**最小逐指令输出结构**（按 Java 消费端实际读取裁剪）：`address`（回带，便于定位错误）+ `length` + `mnemonic` + `bodyBytes`（变长，长度=length）+ `flowType` + `flows[]`（变长地址数组）+ `pcode[]`（见 §3）+ `delaySlotByteCnt` + `delaySlotDepth`/`hasDelaySlots` + `contextCommitDelta[]`（见 §4）+ `status/error`（`UnknownInstructionException` 等，`SleighLanguage.java:406-408,414-416`）。

**测量结论**：输出字段量级 **10~12 个顶层字段 + 2 个变长数组（flows、context deltas）+ 1 个可选 p-code 数组**。

## §3 p-code 表示范围

- C++ 产出：`Sleigh::oneInstruction(PcodeEmit&, const Address&)` `sleigh.hh:187`；`PcodeEmit` 是纯虚 emitter，Sleigh 通过它逐 op 回调。原始表示 `Ghidra/Features/Decompiler/src/decompile/cpp/pcoderaw.hh:123 class PcodeOpRaw`：`OpBehavior *behave`（opcode）`:124`、`SeqNum seq`（地址+序号）`:125`、`VarnodeData *out` `:126`、`vector<VarnodeData*> in` `:127`；`getOpcode()` `:131`、`setSeqNum(addr,b)` `:132`。
- Varnode 三元组：`pcoderaw.hh:35-38 struct VarnodeData { AddrSpace *space; uintb offset; uint4 size; }`——即 **(space, offset, size)**；ABI 需把 `AddrSpace*` 换成可序列化的 space id（整数）。
- Java 消费：`PcodeOp[] getPcode(InstructionContext, PcodeOverride)` `InstructionPrototype.java:290`。Java `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/pcode/PcodeOp.java:41` 内部字段：`int opcode` `:142`、`SequenceNumber seqnum` `:143`、`Varnode[] input` `:144`、`Varnode output` `:145`；getter `getOpcode()` `:219`、`getInput(int)` `:244`、`getOutput()` `:254`、`getSeqnum()` `:309`。opcode 上限 `PCODE_MAX = 75` `PcodeOp.java:138`（值域 0~74，1 byte 足够）。
- 每条 op ABI 字段量级：**opcode(1B) + seq offset/index(2×8B) + output varnode(space+offset+size) + N inputs varnode**，约 **6~8 个标量 + 变长 inputs**（多数 op 输入 0~3 个）。每条机器指令的 p-code op 数量通常个位数到十几条（量级 1~20），所以一条指令的 p-code 负载约 **数十~数百字节**；`[start,end)` 批次的 p-code 总量随 N 线性增长，是 batch ABI 的主要体积来源。
- 是否需要：`docs/disassembly/decision-log.md:13` 指出 C++ 只给 length/mnemonic/p-code，Java 原型 richer；`InstructionPrototype.java:302-303` 已有面向跨进程传输的 `getPcodePacked(PatchEncoder, ...)`，建议作为 p-code ABI 形状的量级参照（本测量不设计编码）。**结论：需要传，但可选择「首版不传 p-code」以缩小 ABI，作为遗留问题留给阶段 1 决策。**

## §4 context commit 编码范围

- Java 侧 context 打包：`ContextCache.java:25-83` 将 context 表示为 `int[] words`；word 数由 context 寄存器位宽决定（维度 = 寄存器总位数 / 32，向上取整）。
- 回写路径：`SleighParserContext.java:130-138 addCommit(ConstructState point, TripleSymbol sym, int num, int mask)` 生成 `ContextSet{sym, point, num, mask, value}`，其中 `value = context[num] & mask`（`:136`）；`applyCommits(ProcessorContext ctx)` `:140-168` 遍历每个 `ContextSet`，经 `getFixedHandle` 计算目标 `Address`（`:148-164`），最终调用 `contextCache.setContext(ctx, address, set.num, set.mask, set.value)` `:165`，完成 `clear()` `:167`。
- **ABI 需回传的最小信息**：(address, wordIndex `num`, bitMask `mask`, `value`)。其中 `value` 已是 `context[num] & mask`，故 ABI 可只传 `(addr.space, addr.offset, num, mask, value)` 五元组；`sym`/`point` 只用于 Java 内部求地址，C++ 侧已在 commit 时算出地址，无需传。
- 量级：每条指令 commit 数通常 0~1（少数多条）；单次 batch 的 delta 数 ≤ 指令数 N × 小常数。相比传整个 `int[] words` 快照，增量编码节省显著，但要求 Java 按 `(addr, num, mask, value)` 逐条 setContext。

## §5 与 stage-1 ABI 对比

| 维度 | stage-1（反编译器块） | 反汇编批量解码（本 ABI） |
|---|---|---|
| 进程形态 | Rust 进程 + C++ 静态库，Rust 拥有 `main`；`ghidra_decomp_run` 阻塞至 Java 断开（`docs/stage1/decision-log.md:13,23`；`docs/stage2/interface-freeze.md:20`） | **进程内 FFI**：Java → Rust → C++，无进程边界、无管道/帧协议（`docs/disassembly/decision-log.md:24`） |
| 函数集 | 4 函数：`ghidra_decomp_init(int argc,char**argv,GhidraDecompSession**out)` / `run(session)` / `shutdown(session)` / `last_error(session)`（`docs/stage1/decision-log.md:22-25`；`docs/stage2/interface-freeze.md:39-42`） | **可复用** init/shutdown/last_error 三件套（同样需不透明句柄 + 全局初始化 + 错误字符串）；**`run` 变成 batch decode**（入参 = §1 结构，出参 = §2 结构数组 + count） |
| 静态库/工具链 | 静态库名 `ghidra_decomp_ffi`（`docs/stage1/decision-log.md:26`）；全局初始化顺序在 init 内完成 `:28`；`/WHOLEARCHIVE` 修复 capability 静态初始化缺失 `:49-52`；`/Dmain=ghidra_original_main`、`/LTCG`、`/MD` `:29` | **直接复用** `/WHOLEARCHIVE` 经验（Sleigh 也依赖全局 AttributeId/ElementId/架构注册，`docs/disassembly/decision-log.md:13`）；但静态库可另名，且无 `main()` 冲突（不链接 `ghidra_process.cc`） |
| 数据通道 | 字节流帧协议、7 动词、反向 query 回调（`docs/stage2/interface-freeze.md:22-31`） | **无帧协议、无反向 query**；数据是 C 结构体数组，一次调用返回全部；取字节若在 C++ 侧回调 Java，则是**新增的 callback ABI**（非 stage-1 所有） |
| 错误模型 | `init`/`run` 返回码 + `last_error()` 字符串（内核持有）（`docs/stage2/interface-freeze.md:48`） | 可复用；另需每条指令的软错误（UnknownInstruction/InsufficientBytes/NestedDelaySlot，`SleighLanguage.java:402-408,414-416`）走输出结构 status 字段，而非全局 last_error |

**新增 vs 复用清单**：复用 = 生命周期三函数 + 句柄 + 错误字符串 + `/WHOLEARCHIVE` 工具链经验；新增 = batch decode 函数、输入/输出结构定义、context delta 回写、按指令 status、可能的取字节 callback。

## §6 工作量锚点

阶段 1 ABI 设计工作量的粗略量级：

- **函数**：3~4 个 extern "C" 函数（init / batch_decode / shutdown / last_error；取字节 callback 若走方案②则 +1）。
- **结构**：约 **4~5 个**（BatchRequest、DecodedInstruction、PcodeOpRaw/Varnode、ContextCommit、Error/Status）。
- **字段**：约 **30~40 个**（输入 ~5+context words；单指令输出 ~10~12；p-code op ~6~8；context delta 5）。
- **语言绑定**：1 个不透明会话句柄类型 + 1 个 C 头文件；Java 侧 1 个 FFI 适配层（`SleighLanguage.parse` 调用点改为 batch，`SleighLanguage.java:379`）。
- **定位**：这是**范围锚点**，不是详细设计；实际编码量与「是否首版传 p-code」「取字节归属」两个决策强相关。

## 遗留问题

1. **取字节归属**：Java 预传字节块，还是 C++ `LoadImage` 回调 Java？决定输入契约是否新增 callback ABI（`SleighLanguage.java:379` 的 `MemBuffer` vs `sleigh.hh:168,181` 的 `LoadImage*`）。
2. **p-code 是否首版纳入**：`getPcodePacked`（`InstructionPrototype.java:302`）可作参照，但可能显著增大 batch 负载；需阶段 1 决策。
3. **context words 维度**：需从具体 `.sla` 的 context 寄存器总位数确认 `int[] words` 长度（`ContextCache.java:25-83` 仅给打包形式，未给具体语言位宽）。
4. **原型缓存边界**：`instructProtoMap` 按 hashCode 缓存（`SleighLanguage.java:397-400`）；批量 ABI 是否返回去重后的原型 + 每条指令引用 hash，还是逐条返回完整字段，影响输出体积，属详细设计阶段议题。
5. **文件路径差异**：任务给出的 `SleighLanguage.java` 路径（`.../model/lang/`）在仓库中不存在，实际为 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`；后续引用请用实际路径。
