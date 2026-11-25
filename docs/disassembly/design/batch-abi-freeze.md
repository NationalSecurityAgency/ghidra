# Batch ABI 冻结（阶段1 实现前后对照与验收）

> 状态：设计冻结草案，供阶段1实现前后对照与验收。本文自包含，不要求读者回翻 `abi-scope.md`。

## 1. 目标与边界

**目标**：冻结阶段 1「批量 ABI」的精确契约——输入/输出结构、4 个 `extern "C"` 函数签名、批量协议语义、delay-slot 覆盖——作为实现前后的对照与字段级 oracle 验收依据（DA1-Q4：`docs/disassembly/decision-log.md:20`）。本文供 docs-only 设计验收，不含任何实现代码。

**借鉴但不重做**：字段集来自 `docs/disassembly/design/abi-scope.md`（§1 输入、§2 输出、§3 p-code、§4 context delta）和 `docs/disassembly/scope-summary.md` §4/§6 的范围清单；本文只消费其结论，不再测量范围。取字节归属已被 DA3 冻结为方案 1（`docs/disassembly/decision-log.md:39-46`），不再列为开放问题。

**硬边界（已冻结，不重开讨论）**：
- 架构：Java 同步单指令 `parse` 调用面保持；native 侧按**地址区间 `[start,end)` 批量解码**；FFI 是**进程内静态库**，非管道协议（DA1 `decision-log.md:24-25`）。
- 取字节：DA3 方案 1——Java 一次 batch 预传连续字节快照 + 按连续 memory block 分批；native `LoadImage` 从 `const uint8_t*` 读（复用 `sleighexample.cc:85-99` 的 `MyLoadImage`）；**首版不做 native→Java 回调**（`decision-log.md:41-46`）。
- 函数集：复用 stage-1 的 init/shutdown/last_error 三函数 + 新增 batch decode 函数 = **4 个 `extern "C"` 函数**；句柄 opaque（`abi-scope.md:78,83`；DA2 `decision-log.md:28-37`）。

**本文约定**：「已冻结」= 上游 DA1/DA2/DA3 或本文强制约束，实现必须遵守；「建议」= 本文给出的首版取舍与理由，仍可由阶段 1 决策板拍板变更。

## 2. Batch 输入结构设计

一次 batch 调用描述「在哪个架构、哪段地址、从哪取字节、用什么 context 起点」。字段依据 `abi-scope.md:19-31`（§1）与 `scope-summary.md:30`；连续字节快照与分批策略由 DA3（`docs/disassembly/decision-log.md:41-46`）冻结。

### 2.1 BatchRequest 字段表（顶层）

| 字段名 | 类型 | 语义 | 谁填 | owner / free 规则 |
|---|---|---|---|---|
| `address_space_id` | `uint4` | 起始地址 space 的可序列化 id（C++ `AddrSpace*` 换 id，`pcoderaw.hh:35-38`） | Java（从 `Address` 取） | 值类型，无分配 |
| `start` | `uintb`（64-bit offset） | 解码区间起点（含）`[start,end)`（`abi-scope.md:25`） | Java | 值类型 |
| `end` | `uintb`（64-bit offset） | 解码区间终点（不含）；必须 `end >= start`（§5 校验） | Java | 值类型 |
| `arch_id` | `const char*` NUL 结尾 | language id / `.sla` 定位标识（`abi-scope.md:26`；`sleigh.hh:182` `initialize(DocumentStorage&)`） | Java | Java 所有；native 仅在调用期内只读借用，不得缓存 |
| `sla_path` | `const char*` NUL 结尾 | `.sla` 文件路径（`sleigh.cc:539` `ifstream` 加载）；可由 `arch_id` 推导时二者择一，字段保留 | Java | 同上，`arch_id`/`sla_path` 至少提供其一 |
| `bytes` | `const uint8_t*` | 连续字节快照首指针；native `LoadImage::loadFill` 直接从中读（DA3 方案 1，`decision-log.md:41`） | Java（一次 memcpy/segment 拷贝） | **Java 分配并拥有**；native 只读借用，batch 调用返回后失效 |
| `bytes_len` | `uint8` / `size_t` | `bytes` 有效字节数（含 over-read 余量，见 2.3） | Java | 值类型 |
| `bytes_base_addr` | `uintb` | `bytes[0]` 对应的地址 offset；`loadFill` 用它把 `[start,end)` 内读请求映射到 `bytes` 下标 | Java | 值类型；通常 == `start` |
| `initial_context_words` | `const uint4*` | 初始 context `int[] words` 打包（`ContextCache.java:25-83`；每地址段一份而非每字节） | Java | Java 所有，native 调用期只读借用 |
| `context_word_count` | `uint4` | words 长度；维度 = context 寄存器总位数 / 32 向上取整（`abi-scope.md:99`） | Java | 值类型 |
| `flags` | `uint4` | 解码标志位：bit0 = `inDelaySlot`（`SleighLanguage.java:379`）；其余保留 0 | Java | 值类型；首版仅 bit0 有意义（见 §6） |

### 2.2 连续字节快照与 memory block 分批（DA3）

- Java 侧在调用前把每个连续 memory block 的 `[start,end)` 区间字节拷入一段连续 `uint8_t` 缓冲区，`bytes_base_addr` 记录基址；native `LoadImage` 从该快照读，**不访问 Program/DB、不做反向回调**（`decision-log.md:41-45`）。
- 跨 block / overlay / 分段地址才拆成多个 batch 调用；绝大多数解码在连续实地址空间内，切块罕见（`decision-log.md:42`）。若请求区间内有空洞/不可读段，Java 必须切块或用 0 填充并在 status 中体现（§5）。

### 2.3 over-read 余量策略

- DA3 已接受代价：一次 batch 一次 memcpy（远便宜于数千次 JNI 回调），但需 over-read 足够字节覆盖变长指令 + delay slot（`decision-log.md:46`）。
- **建议（非冻结）**：`bytes_len >= (end - start) + MAX_INSN_BYTES`，其中 `MAX_INSN_BYTES` 首版取 **16**（覆盖常见变长指令 + 一个 delay-slot 指令）；超出快照的请求由 `LoadImage::loadFill` 返回 0 填充并置软错误 `InsufficientBytes`（§3 status）。该常量为阶段 1 可调参数，需在验收时按 x86-64/ARM golden 复核（DA1-Q4 `decision-log.md:20`）。

## 3. Batch 输出结构设计

逐指令结果对齐 Java `InstructionPrototype` getter（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/lang/InstructionPrototype.java:35`），字段清单来自 `abi-scope.md:33-56`（§2）、`scope-summary.md:31-33`。答案为**逐条返回完整字段**（不做去重 hash 引用），以对齐 Java 端 `instructProtoMap` hashCode 缓存语义（`SleighLanguage.java:397-400`；`abi-scope.md:100` 遗留问题 4），去重留待后续优化。

### 3.1 DecodedInstruction 字段表（逐指令）

| 字段名 | 类型 | 语义 / getter 锚点 | owner / free 规则 |
|---|---|---|---|
| `address` | `uintb` | 指令起始 offset（回带定位错误；§5） | native 填充 |
| `length` | `uint4` | 指令长度；游标推进必需（`InstructionPrototype.java:95`） | native 填充 |
| `mnemonic` | `const char*` | 汇编助记符（`InstructionPrototype.java:90`；C++ `printAssembly` `sleigh.hh:188`） | native 所有（batch 输出缓冲区内），Java 不释放 |
| `flow_type` | `uint4` | 流类型（`InstructionPrototype.java:118`） | native 填充 |
| `flows` | `const uintb*` + `flow_count` | 非落空流地址数组（`InstructionPrototype.java:183`；可为空，`:175-179`） | native 所有，随输出缓冲区释放 |
| `delay_slot_byte_count` | `uint4` | 延迟槽字节数（`InstructionPrototype.java:135`） | native 填充 |
| `delay_slot_depth` | `uint4` | `getDelaySlotDepth`（`:130`） | native 填充 |
| `has_delay_slots` / `is_in_delay_slot` | `uint1`/`uint1` | `hasDelaySlots` `:70` / `isInDelaySlot` `:140` | native 填充 |
| `fall_through` | `uintb` | 可由 `address + length` 推导（`InstructionPrototype.java:161/:172`；**冗余回带便于 oracle 校验**） | native 填充 |
| `pcode_ops` | `const PcodeOpRawFlat*` + `pcode_count` | p-code 数组（见 3.2；首版建议纳入，见 3.4） | native 所有，随输出缓冲区释放 |
| `context_deltas` | `const ContextDelta*` + `context_delta_count` | context commit 增量（见 3.3；`SleighParserContext.java:130-138`） | native 所有，随输出缓冲区释放 |
| `status` | `uint4` | 逐指令软错误码（见 3.5） | native 填充 |

### 3.2 p-code 子结构（PcodeOpRawFlat）

- C++ `PcodeOpRaw`（`Ghidra/Features/Decompiler/src/decompile/cpp/pcoderaw.hh:123-127`）= `OpBehavior* behave`（opcode）`:124`、`SeqNum seq`（地址+序号）`:125`、`VarnodeData* out` `:126`、`vector<VarnodeData*> in` `:127`；`getOpcode()` `:131`。
- Varnode 三元组 `(space, offset, size)`（`pcoderaw.hh:35-38` `struct VarnodeData { AddrSpace *space; uintb offset; uint4 size; }`）；ABI 中 `AddrSpace*` 换 `uint4 space_id`（§2.1）。
- 字段：`opcode`（`uint4`，`PCODE_MAX = 75`，值域 0~74，`PcodeOp.java:138`）、`seq_offset`（`uintb`）、`seq_index`（`uint4`）、`output`（VarnodeFlat 或 null）、`inputs_count`（`uint4`）、`inputs`（`const VarnodeFlat*`）。Java `PcodeOp` 同构（`PcodeOp.java:142-145` `opcode`/`seqnum`/`input`/`output`），故为 1:1 映射（`abi-scope.md:62-64`）。
- 可参照 Java `getPcodePacked(PatchEncoder,...)`（`InstructionPrototype.java:302-303`）作为跨进程形状量级参照，但本文冻结为**扁平结构数组**而非 packed 编码（进程内 FFI 无帧传输需求）。

### 3.3 context delta 子结构（ContextDelta）

- 五元组 `(addr_space, addr_offset, num, mask, value)`（`abi-scope.md:70`；`SleighParserContext.java:130-138` `addCommit` 生成 `ContextSet{sym,point,num,mask,value}`，`value = context[num] & mask` `:136`）。
- `sym`/`point` 只用于 Java 内部求地址，C++ 在 commit 时已算出地址，**无需跨 FFI 传**（`abi-scope.md:70`）。
- 类型：`addr_space:uint4`、`addr_offset:uintb`、`num:uint4`、`mask:uint4`、`value:uint4`。每条 delta 数通常 0~1，batch 总量 ≤ N×小常数（`abi-scope.md:71`）。Java 回写由 `setContext(ctx, addr, num, mask, value)`（`SleighParserContext.java:165`）逐条执行。

### 3.4 首版 p-code 策略（建议，非冻结）

- **建议：首版纳入 p-code**。理由：① DA1-Q4 已冻结 proto 字段级 oracle 含 `pcode`（`decision-log.md:20`），若首版不传则 oracle 的 pcode 维度无法在阶段 1 验证，等于把最大字段族留到后期；② C++ `Sleigh::oneInstruction(PcodeEmit&, const Address&)`（`sleigh.hh:187`）原生产出，2 个 emit 回调之一即 p-code（`scope-summary.md:43`），边际成本低；③ 体积虽是 batch 主要来源（每条机器指令 p-code 量级 1~20 ops、数十~数百字节，`abi-scope.md:63-64`），但进程内零拷贝共享输出缓冲区可承受。
- 若决策板改为「首版不传 p-code」，则 `pcode_count=0` 且 `pcode_ops=NULL`，Java 端 FFI 分支对 `getPcode` 走 fallback 到 Java `SleighLanguage`（DA1-Q3 `decision-log.md:19`），oracle 的 pcode 维度标为「阶段 1 不验收」。此为**需拍板项**（§7）。

### 3.5 数组/容量契约与 status 语义

- 输出由 native 分配：1 个 `DecodedInstruction[N]` 连续数组 + 每条指令的 flows/pcode/deltas 子数组统一放在同一 batch 输出块（避免多次 free）；Java 调 `batch_decode_free`（§4）释放整块，禁止单独 free 子指针。
- `result_count` = 实际解码指令条数，≤ 输入容量上限（建议 `MAX_INSN_PER_BATCH = 4096`，超出由 §5 拆批）。
- status 码：`0=OK`；`1=UnknownInstruction`；`2=InsufficientBytes`（over-read 不足，`SleighLanguage.java:406-408`）；`3=NestedDelaySlot`（`SleighLanguage.java:402-404`）；`4=OtherDecodeError`。软错误只置本条 status 并继续解码下条，**不触发全局 last_error**（`abi-scope.md:81`）——全局 last_error 仅用于 batch 级失败（§4）。

## 4. 函数签名冻结

4 个 `extern "C"` 函数 = stage-1 生命周期三件套（init/shutdown/last_error，`abi-scope.md:78`） + 新增 batch decode。句柄 opaque（`typedef struct GhidraDisasmSession GhidraDisasmSession;`）。阶段 1 ABI 复用 stage-1 的 `/WHOLEARCHIVE` 全局初始化经验（DA2：`decision-log.md:33`）。

### 4.1 精确 C 签名

```c
typedef struct GhidraDisasmSession GhidraDisasmSession;

/* 返回 0 成功；非 0 失败，错误细节见 last_error。 */
int ghidra_disasm_init(int argc, char **argv, GhidraDisasmSession **out_session);

/* 一次解码 [start,end)；成功返回 0，结果经 out_results/out_count 交付。 */
int ghidra_disasm_batch_decode(
    GhidraDisasmSession *session,
    const BatchRequest *request,
    DecodedInstruction **out_results,
    uint4 *out_count);

/* 释放 batch_decode 分配的输出块；NULL 安全。 */
void ghidra_disasm_batch_free(GhidraDisasmSession *session, DecodedInstruction *results);

void ghidra_disasm_shutdown(GhidraDisasmSession *session);
const char *ghidra_disasm_last_error(GhidraDisasmSession *session);
```

> 说明：上述 5 个入口中 `batch_free` 是 `batch_decode` 的配对释放器，生命周期三件套 + batch decode 仍属「4 个核心函数」口径（`abi-scope.md:89` 的 3~4 函数估计）；free 器单列仅为内存契约清晰，**不改变函数集冻结结论**（DA1/DA3 未禁止显式 free）。若决策板要求严格 4 入口，可将 free 合并进 `batch_decode` 的下一次调用（复用输出缓冲），列为 §7 未决项。

### 4.2 返回码 / 错误契约

- 所有 `int` 返回：`0 = 成功`；非 0 = batch 级失败（如 session 无效、request 校验失败、`.sla` 加载失败、native 内部异常）。错误字符串由 `last_error(session)` 返回，内核持有、下次调用覆盖（`abi-scope.md:78`；stage-1 `interface-freeze.md:48`）。
- 逐指令软错误走 `DecodedInstruction.status`（§3.5），不写全局 `last_error`（`abi-scope.md:81`）。
- `batch_decode` 成功但部分指令 status≠0 时仍返回 0，Java 必须逐条检查 status（§5.4）。

### 4.3 内存生命周期

| 内存 | 分配方 | 释放方 | 有效区间 |
|---|---|---|---|
| `BatchRequest.bytes` / `initial_context_words` / `arch_id` / `sla_path` | Java | Java（native 不 free） | `batch_decode` 调用期内只读借用 |
| `out_results` 指向的输出块（含 flows/pcode/deltas 子数组） | native（`batch_decode` 内） | native（`batch_free`） | 调用返回后至 `batch_free` 前 |
| `last_error` 字符串 | native（session 内） | `shutdown` 时 session 一并释放 | 到下一次 `last_error`/batch 调用覆盖 |
| `GhidraDisasmSession` | `init` 内 native | `shutdown` | init 成功至 shutdown |

- Java 绝不释放 native 输出内存；native 绝不持有 Java 指针超出单次调用（`page 2.1` owner 列与 DA3「native 持不可变快照、不碰 Program/DB」一致，`decision-log.md:45`）。

## 5. 批量协议语义

### 5.1 一次 batch 的完整生命周期

1. **输入校验**（native 入口）：`session != NULL`；`request != NULL`；`end >= start`；`bytes_len >= (end - start)`；`bytes != NULL` 当 `bytes_len > 0`；`arch_id` 或 `sla_path` 至少其一；`context_word_count` 与 `.sla` 期望一致。任一失败 → 返回非 0 + `last_error`，不分配输出（`abi-scope.md:25-29`）。
2. **装配引擎**（每次 batch 或 session 内缓存）：`LoadImage` 绑定 `const uint8_t* bytes` + `bytes_base_addr`（DA3 方案 1，`decision-log.md:41`）；`ContextDatabase` 用 `ContextInternal`（`globalcontext.hh:264`，实现量 0，`scope-summary.md:41`）；`DocumentStorage` 从 `sla_path` 加载（装配范式 `sleighexample.cc:318-325`）；`Sleigh(loader, context_db)`（`sleigh.hh:179`）。全局 `AttributeId::initialize()` / `ElementId::initialize()` 在 `init` 内完成（`scope-summary.md:44`）。
3. **解码循环**：`addr = start`；反复 `oneInstruction(pcodeEmit, addr)`（`sleigh.hh:187`）+ `printAssembly(assemblyEmit, addr)`（`:188`）+ `instructionLength(addr)`（`:186`）；emit 回调分别填 p-code 与 mnemonic（`translate.hh:110/:133`，`scope-summary.md:43`）；每条推进 `addr += length`。循环至 `addr >= end` 或达到容量上限（建议 4096，§3.5）或连续多次失败（避免死循环；建议上限 8 条连续 status≠0 则终止并置 batch 级警告）。
4. **fill 输出**：为每条指令写 `DecodedInstruction`（§3.1），flows/pcode/deltas 子数组写入同一输出块；`fall_through = address + length`（`InstructionPrototype.java:161/:172`）；`mnemonic` 写入块内字符串池。
5. **context delta**：`PcodeEmit`/解析上下文在 commit 点收集 `(addr.space, addr.offset, num, mask, value)`（`SleighParserContext.java:130-138`；`value = ctx[num] & mask` `:136`），写入该条 `context_deltas`。**注意**：C++ 侧须模拟 Java `SleighParserContext.addCommit` 的地址计算（`getFixedHandle` `:148-164`），确保 delta 的 `addr` 与 Java 回写目标一致（DA1 正确性约束，`decision-log.md:26`）。
6. **返回**：写 `*out_results` / `*out_count`，返回 0；Java 逐条检查 status，按 delta 调用 `contextCache.setContext`（`:165`），包装成等价 `SleighInstructionPrototype` 走原 `instructProtoMap` 缓存（`SleighLanguage.java:397-400`；`scope-summary.md:25`）。

### 5.2 错误部分成功表达

- batch 返回 0 表示「协议层成功」；逐条 `status` 表达软错误（§3.5）。Java 对 status≠0 的指令：用 `InstructionError` 原型包装（对齐 Java `SleighLanguage.java:406-408,414-416` 的异常路径），不中断整批。
- 若某条 `status=1`（UnknownInstruction）且无法确定 length，建议回退 `length = 1`（最小推进），并置 status 让 Java 端标为错误指令；避免游标卡死。此为**建议**，实现时需按 golden 复核（DA1-Q4）。

### 5.3 可重入 / 线程约定

- 单个 session **不保证可重入**：一次 `batch_decode` 未完成前不得对同一 session 再次调用（C++ `Sleigh`/`ContextDatabase` 持有可变状态）。不同 session 可并发（每个 session 独立 `Sleigh` 实例）。
- Java 侧调用须在 `SleighLanguage.parse` 的同步路径内串行化（`SleighLanguage.java:379` 为实例方法，调用面保持同步单指令语义）；native 不改 Java 任何对象、不回调（DA3 `decision-log.md:45`），故无 JNI 死锁面。
- `last_error` 非线程安全（per-session 缓冲区）；仅在 batch 返回非 0 后立即读取。

### 5.4 空区间 / 超长区间处理

- **空区间**（`start == end`）：返回 0、`*out_count = 0`、`*out_results = NULL`（或指向零长度块）；Java 视为合法 no-op。
- **超长区间**：native 不无限扩张输出。若 `end - start` 超过容量上限（建议 4096 条）或字节快照超过实现上限，返回非 0 + `last_error("range too large")`；Java 负责按 memory block 或固定窗口拆成多次 batch（DA3 辅助策略，`decision-log.md:42`）。建议 Java 侧窗口上限先取 **64 KiB** 地址跨度，按 golden 调参（§7）。
- 输入 `flags.bit0 = 1`（inDelaySlot）时，`start` 指向的是延迟槽内的指令；over-read 需额外覆盖后续字节（§2.3），且嵌套延迟槽须能置 `status=3`（§3.5）。

## 6. delay-slot 覆盖策略

### 6.1 调用点清单（7 处 `true`，2026-11-24 grep 核实修正）

> **修正说明**：初稿把 `Disassembler.java:1132` 与 `ReDisassembler.java:255` 误列为 `true`；实测二者为 `false`。以本表为准。

Java 侧生产代码中 `language.parse(..., true)`（第 4 参 `inDelaySlot = true`，`SleighLanguage.java:379`）经 grep 核实共 **7 处**：

| # | 文件:行 | 上下文 |
|---|---|---|
| 1 | `.../program/disassemble/Disassembler.java:998` | 主反汇编延迟槽解析 |
| 2 | `.../program/disassemble/Disassembler.java:1052` | 主反汇编延迟槽解析 |
| 3 | `.../program/disassemble/Disassembler.java:1376` | 主反汇编延迟槽解析 |
| 4 | `.../app/plugin/processors/sleigh/SleighInstructionPrototype.java:479` | 原型内延迟槽长度计算 |
| 5 | `.../app/plugin/processors/sleigh/SleighInstructionPrototype.java:587` | 原型内延迟槽长度计算 |
| 6 | `.../app/plugin/processors/sleigh/SleighInstructionPrototype.java:1601` | 原型内邻近指令解析 |
| 7 | `.../app/plugin/processors/sleigh/SleighParserContext.java:241` | context commit 求邻近指令 |

对照：`parse(..., false)` 共 4 处（`Disassembler.java:1132`、`ReDisassembler.java:255`、`AssemblyBuffer.java:193`、`AbstractAssemblyTreeResolver.java:266`），总计 11 处。

### 6.2 已冻结事实

- `inDelaySlot` 是 `SleighLanguage.parse(MemBuffer, ProcessorContext, boolean)` 的既有参数（`SleighLanguage.java:379`），语义透明是「Java 调用面保持」硬约束的一部分（DA1 `decision-log.md:24`）。
- 嵌套延迟槽在 Java 侧抛 `NestedDelaySlotException`（`SleighLanguage.java:402-404`）；未知指令/字节不足走 `:406-408,414-416` 异常路径。ABI 必须能表达这些软错误（§3.5 status 3/1/2）。
- `getDelaySlotByteCount()`（`:135`）、`getDelaySlotDepth()`（`:130`）、`hasDelaySlots()`（`:70`）、`isInDelaySlot()`（`:140`）均属最小输出集（`abi-scope.md:45-46`）。

### 6.3 首版覆盖建议（建议，非冻结）

**建议：首版纳入 delay-slot，但采用「flags 标记 + fallback 到 Java」混合策略**：

- batch 输入 `flags.bit0 = inDelaySlot`（§2.1）传给 native，native 在 `Sleigh` 解析时按 `inDelaySlot` 上下文解码该条指令，并填 `delay_slot_byte_count` / `delay_slot_depth` / `has_delay_slots` / `is_in_delay_slot`。
- **纳入的理由**：7 处 `true` 调用点分布在反汇编热路径与原型内部（`Disassembler.java` 3 处 + `SleighInstructionPrototype.java` 3 处 + `SleighParserContext.java` 1 处），若首版一律 fallback 到 Java，则这些路径无法受益于 FFI，且 oracle 的 delaySlot 维度（DA1-Q4 `decision-log.md:20`）在高频场景无法验证。成本仅为 1 个 flag + 输出字段，边际极低。
- **保守边界**：若某条 `flags.bit0=1` 解析产生 `status=3`（NestedDelaySlot）或 `status=1`（UnknownInstruction），Java 端**不信任** native 结果，回退到原 `SleighLanguage.parse(..., true)` 获取权威结果（DA1-Q3 fallback 精神，`decision-log.md:19`）；此 fallback 按条触发，不影响同批其他指令。
- **若不纳入的 fallback**：`flags.bit0=1` 的调用点完全不走 FFI，Java 保留原 `SleighLanguage.parse` 路径；FFI 仅覆盖 `inDelaySlot=false` 的 4 处调用（`Disassembler.java:1132`、`ReDisassembler.java:255`、`AssemblyBuffer.java:193`、`AbstractAssemblyTreeResolver.java:266`，grep 核实）。此时 oracle 的 delaySlot 维度标记为「仅 Java 基线，阶段 1 不验收 native」。
- 无论哪种策略，over-read 余量须覆盖延迟槽后续指令字节（§2.3 的 16 字节建议即为此预留）。

### 6.4 需拍板项

- 首版 `inDelaySlot=true` 走 FFI 还是全部 fallback（本文建议走 FFI + 错误回退）？
- 嵌套延迟槽由 native 置 status 后 Java 回退，还是 native 直接拒绝（`status=3`）且不返回部分结果？
- 决策记入 `docs/disassembly/decision-log.md` 新 DA 条目后再改本文状态为「已冻结」。

## 7. 未决项与验收检查点

### 7.1 需决策项（need-decision，非本文可冻结）

| # | 未决项 | 影响 | 本文倾向（建议） |
|---|---|---|---|
| D1 | 首版是否纳入 p-code（§3.4） | oracle 的 `pcode` 维度能否阶段 1 验收；batch 体积 | **纳入**（oracle 已冻结含 pcode，DA1-Q4） |
| D2 | 首版 delay-slot `true` 调用点走 FFI 还是全 fallback（§6.3） | 7 处热路径覆盖、oracle delaySlot 维度 | **走 FFI + 错误时按条 fallback** |
| D3 | `batch_free` 是否作为第 5 个独立入口，或合并进下一次 decode（§4.1） | 函数集口径「4 个」的严格解释 | 单列 free 入口，仍属 4 核心函数口径 |
| D4 | over-read 余量常量 `MAX_INSN_BYTES`、batch 容量上限、Java 窗口上限（§2.3/§3.5/§5.4） | 内存/性能调参 | 16 字节 / 4096 条 / 64 KiB，golden 调参 |
| D5 | `arch_id` 与 `sla_path` 二选一还是都必填（§2.1） | 输入校验严格度 | 至少其一，优先 `arch_id` 推导 |
| D6 | context words 维度来源（每语言位宽，`abi-scope.md:99`） | `initial_context_words` 长度正确性 | 从 `.sla` context 寄存器位宽算，运行时校验 |
| D7 | proto 去重 vs 逐条完整返回（`abi-scope.md:100`） | 输出体积与 hashCode 缓存对齐 | 逐条完整返回，去重留后续 |

### 7.2 字段级 oracle 所需字段（DA1-Q4，`decision-log.md:20`）

阶段 1 字段级对比（FFI 结果 vs 现有 Java `SleighLanguage` 基线）必须覆盖以下字段，缺一则对应维度不可验收：

- `length`（`InstructionPrototype.java:95`）— 必须逐条相等，否则地址游标错位。
- `mnemonic`（`:90`）— C++ `printAssembly` 与 Java 渲染字符串逐条比对。
- `flowType`（`:118`）— 逐条相等。
- `flows`（`:183`）— 地址数组逐项相等（含空数组语义）。
- `pcode`（`:290`）— opcode/seq/out/inputs 逐 op 比对（若 D1=不纳入则此维度标「不验收」）。
- `delaySlotByteCount`（`:135`）、`delaySlotDepth`（`:130`）、`hasDelaySlots`（`:70`）、`isInDelaySlot`（`:140`）— 逐条相等（若 D2=全 fallback 则仅 Java 基线）。
- `fallThrough`（`:161/:172`）— 由 `address + length` 校验。
- `contextCommitDelta` 五元组（`SleighParserContext.java:130-138`，`addr.space/addr.offset/num/mask/value`）— 与 Java `addCommit` 序列逐条相等（`value = ctx[num] & mask`）。
- 逐指令 `status` — 与 Java 异常路径（`SleighLanguage.java:402-408,414-416`）映射一致：OK / UnknownInstruction / InsufficientBytes / NestedDelaySlot。
- 优先级语言：x86-64 + ARM golden（DA1-Q4 `decision-log.md:20`，对齐 stage-1 口径）。

### 7.3 验收检查点

1. **签名冻结核对**：实现后 `extern "C"` 入口与 §4.1 逐字符一致；opaque 句柄不被 Java 直接解引用。
2. **内存契约**：`batch_free` 后输出块不可再访问；Java 指针不跨调用持有；无 native→Java 回调符号（`DA3`，`decision-log.md:43`）。
3. **连续 block 分批**：跨 block/overlay 场景拆成多次 batch，且每次 `bytes_len` 含 over-read 余量（§2.3）。
4. **context 回写等价**：FFI delta 经 `setContext`（`SleighParserContext.java:165`）应用后，后续指令解码与纯 Java 路径一致（DA1 正确性约束 `decision-log.md:26`）。
5. **hashCode 缓存对齐**：FFI 包装的 `SleighInstructionPrototype` 与 Java 原版 equals/hashCode 一致（`SleighLanguage.java:417-427`，"Trust entirely in hash"），`instructProtoMap` 命中行为不变（`:397-400`）。
6. **partial success**：一批内含 status≠0 的指令时，batch 返回 0、其余指令结果完整、Java 按 status 逐条处理（§5.2）。
7. **fallback 开关**：架构不支持/FFI 错误时自动回退 Java（DA1-Q3 `decision-log.md:19`），灰开关可关停 FFI。
8. **docs-only 核验**：本轮仅写 `docs/disassembly/design/batch-abi-freeze.md`，未改 `Ghidra/**`、`docs/stage1/**` 或其它 design 文件；任何越界需求（如 native 反向回调、Rust 直读 `.sla`）只记入本文风险，不动手。

### 7.4 风险与越界备注

- **最大未决项 = D1（p-code 是否首版纳入）**：它直接决定阶段 1 oracle 的最大字段族能否验收，且与 batch 体积/内存契约耦合；建议尽早由决策板拍板。
- 若后续出现「需 native 回调 Java 读字节」（DA3 方案 2）或「Rust 直读 `.sla`」（DA1 路径 A）需求，均超出本文冻结边界，**只记录不实施**，须先重开 DA 决策（`decision-log.md:14,43`）。
- context delta 的 C++ 地址计算须复刻 Java `getFixedHandle` 语义（`SleighParserContext.java:148-164`），是正确性高风险点；oracle 必须逐字段比对 delta 五元组。