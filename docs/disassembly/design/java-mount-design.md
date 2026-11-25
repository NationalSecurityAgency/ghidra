# Ghidra 反汇编 FFI 后端：Java 挂载与缓存设计（阶段1）

> 状态：设计稿（docs-only）。本文只覆盖 Java 侧挂载与缓存一致性，不重做范围测量、不覆盖 native 侧内部设计。
> 决策引用：DA1 / DA2 / DA3（见 `docs/disassembly/decision-log.md`）；范围与挂载点测量见 `docs/disassembly/design/java-mount-scope.md` 与 `docs/disassembly/scope-summary.md` §3/§6。

## 1. 目标与边界

**目标**：为阶段1实现与验收定义 Java 侧挂载与缓存设计——在 `SleighLanguage.parse`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java:379-418`）内部把纯解码工作分派给 FFI 后端，同时保持对外 API、缓存语义、异常契约完全不变。

**借鉴但不重做**：本文直接引用 `docs/disassembly/design/java-mount-scope.md` 的既有测量结论（19 处 parse 调用点清单、方案A/B 对比、fallback 开关先例、`instructProtoMap` 机制）与 `docs/disassembly/scope-summary.md` §3/§6 的挂载点细节；**不重新测量调用点、不重新评估方案选型、不重新设计缓存结构**。

**已冻结上游决策（不重开讨论）**：
- DA1-Q1/Q2：接缝 = S1（`SleighLanguage.parse` 纯计算层）；后端 = 路径 B（FFI 复用 C++ Sleigh）。
- DA1-Q3：保留 Java fallback；DA1-Q4：oracle = proto 字段级（length / mnemonic / flowType / pcode / delaySlotByteCnt / contextCommitDelta），不用字节流重放。
- DA2：最大化复用 C++ 源码，仅新增必要 ABI 胶水。
- DA3：取字节 = 方案1（Java push 快照 + 按连续 memory block 分批），native 不做反向回调；方案2（native 自行取字节）后期 fallback，首版不做。

**范围内（首版）**：方案 B 内分派（唯一挂载类 `SleighLanguage`）、系统属性开关 + 架构白名单、FFI 结果包装成等价 `SleighInstructionPrototype`、Java 批量切块与字节快照供给、delay-slot 策略首版建议。
**范围外（首版）**：不改任何 Language 注册点 / 19 处 parse 调用点 / `instructProtoMap` 结构；不实现 native 侧内部设计；不实现方案2 反向回调；不写实现代码（本文为 docs-only）。任何越界需求写入第 7 节「未决项与验收检查点」。

## 2. SleighLanguage 内分派设计

**已冻结（DA1-Q1 + 方案 B）**：唯一挂载类 = `SleighLanguage`（`SleighLanguage.java:58`）；不改 `SleighLanguageProvider`/`DefaultLanguageService`/`Language` 注册点，不改 19 处 `language.parse` 调用点，不改 `instructProtoMap` 结构。以下字段/构造/parse 三处改动量与 `java-mount-scope.md` §3 一致；标注「**建议**」的部分是留给实现的具体形态。

### 2.1 字段区（+2~3 行，位置在 `SleighLanguage.java:80-104`）
- **建议** `private FfiDisassemblerBackend ffiBackend;`（FFI 后端句柄，未加载/不支持时保持 `null`）。
- **建议** `private boolean ffiEnabled;`（进程级开关 + 架构白名单判定结果，构造时确定）。
- 可选 `private String ffiArchId;`（缓存本语言实例的白名单键，便于日志/判定）。
- **不改** `instructProtoMap`（`:95`）及其初始化（`:193`）。

### 2.2 构造函数（+5~15 行，`SleighLanguage.java:110-114`）
- 在 `initialize(false, monitor)`（`:113`）**之后**读取系统属性（开关 key 见 §3）并用 `description` 的 language id 匹配白名单；仅当开关为 true 且命中白名单时尝试 native load/init。
- load/init 失败（库缺失、符号缺失、init 返回错误）时**只记录一次警告日志并置 `ffiEnabled=false`**，构造照常完成、走 Java fallback（DA1-Q3）。
- **建议**把开关判定抽成静态辅助（如 `shouldEnableFfi(description)`），便于单测；不改变 `SleighLanguage(SleighLanguageDescription)`（`:106-108`）委托构造的语义。

### 2.3 parse 分派（+15~30 行，`SleighLanguage.java:379-418`）
- 插入位置：对齐检查（`:381-386`）**之后**、Java `new SleighInstructionPrototype`（`:391-392`）**之前**。
- FFI 成功路径必须复用现有缓存段（`:397-400` 的 `computeIfAbsent`/`cacheInfo`）与 context 段（`:410-412` 的 `getParserContext`/`applyCommits`）；FFI 原型只在 cache miss 的 mapping 函数内构造，避免无谓分配。
- **建议**用一个包私有工厂（如 `SleighInstructionPrototype.fromFfiBatch(...)`，+5~15 行，可在 `SleighLanguage` 内以静态辅助容纳）把 native batch 结果装成等价 proto；构造细节见 §4。
- 对外异常契约不变：`InsufficientBytesException` / `UnknownInstructionException`（含 `NestedDelaySlotException`，`:402-404`）语义与 Java 路径一致。

### 2.4 调用前 / 调用后伪代码对照（示意，非实现代码）

```
// 调用前（现状，SleighLanguage.java:388-417 简化）
res = null;
try {
  newProto = new SleighInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null);
  hash = newProto.hashCode();
  res = instructProtoMap.computeIfAbsent(hash, h -> { newProto.cacheInfo(buf, context, true); return newProto; });
  if (inDelaySlot && res.hasDelaySlots()) throw new NestedDelaySlotException();
} catch (MemoryAccessException e) { throw new InsufficientBytesException(...); }
try {
  protoContext = res.getParserContext(buf, context);
  protoContext.applyCommits(context);
} catch (Exception e) { throw new UnknownInstructionException(); }
return res;

// 调用后（方案 B 内分派；[...] 为新增）
[if (ffiEnabled && ffiBackend != null)] {
[  try {
[    FfiInstruction r = ffiBackend.decodeOne(buf, context, inDelaySlot); // 内部按区间批量缓存
[    if (r != null) {
[      newProto = SleighInstructionPrototype.fromFfiBatch(this, r, contextcache); // hash 等价（§4）
[      hash = newProto.hashCode();
[      res = instructProtoMap.computeIfAbsent(hash, h -> { newProto.cacheInfo(buf, context, true); return newProto; });
[      if (inDelaySlot && res.hasDelaySlots()) throw new NestedDelaySlotException();
[      protoContext = res.getParserContext(buf, context);
[      protoContext.applyCommits(context);
[      return res;
[    }
[  } catch (FfiUnavailableException | FfiDecodeException e) { /* 记日志（可采样），落入下方 Java 路径 */ } [}]
// 原 Java 路径原样保留...
```

### 2.5 异常与 fallback 触发条件（建议清单）
- 构造期：开关关闭 / 白名单未命中 / native 库 load 失败 / init 失败 → `ffiEnabled=false`，全程 Java。
- 运行期：批量 ABI 未就绪、native 返回 status = unsupported / decode error、native 抛异常或返回无效结果（长度/mask/hash 越界）、FFI 原型无法保证与 Java 等价（§4 校验失败）→ **逐次回退** Java 原生路径。
- 架构不支持、地址空间形态无法 push 快照（跨 block/overlay，DA3 方案2 首版不做）→ 该次调用回退 Java，且不改变缓存与异常行为。
- **关键约束**：fallback 不得污染 `instructProtoMap`、不得部分 applyCommits；FFI 路径在缓存/提交之前失败时必须像未调用过 FFI 一样继续。

## 3. FFI 后端生命周期与配置

### 3.1 加载与初始化时机（建议）

- **load + init 放在 `SleighLanguage` 构造期**：与 `.sla` 解码表装载同生命周期，避免「首次 parse 懒加载」把一次性成本压在热路径上。构造期失败只记日志并置后端不可用，不抛异常——构造器失败会级联影响 Language 注册。
- **多实例共享单例后端**：native 侧按 `languageId` 缓存 `LanguageRuntime`（`Sleigh` + `ContextInternal` + 解码表），进程内单例（`cpp-host-design.md:75`）。Java 侧 `SleighLanguage` 实例可能有多个（每 Program / 每 Language），共享单例可避免重复装载约 150 个 `.sla`。
- **shutdown 放在 JVM shutdown hook**：hook 内对单例执行 `shutdown(session)`，释放 cache 与 runtime。hook 执行顺序不确定，故 shutdown 必须幂等、对已释放句柄返回成功。先例：`ConstantPropagationAnalyzer.java:121-125`（静态块内 `addShutdownHook`）。
- **线程约束**：单个 native session 不保证可重入（`batch-abi-freeze.md` §5.3，C++ `Sleigh`/`ContextDatabase` 持可变状态）。首版建议「每语言一个 session + 锁」；能否按线程分 session 见 §7 D7。
- **失败降级**：init 失败 → 该语言标记 `ffiBackendAvailable=false`，`parse` 走纯 Java 路径，异常不传播到 19 处调用点（DA1-Q3 保留 Java fallback）。

### 3.2 系统属性（建议命名，需 §7 D5 拍板）

| 属性 | 读取方式 | 语义 | 默认 |
|---|---|---|---|
| `-Dghidra.disassembly.ffiBackend.enabled` | `Boolean.getBoolean(...)` | 总开关；`false` 即全 Java | `false`（灰度期） |
| `-Dghidra.disassembly.ffiBackend.archList` | 逗号分隔 `LANG:ENDIAN:SIZE:VAR` | 架构白名单，如 `AMD64:LE:64:default,ARM:LE:32:v8` | 空 = 不启用 |

- `archList` 与 §2.2 的构造期判定呼应：拆出 `(processor, endian, size, variant)` 四元组，与 `LanguageDescription` 逐字段比对；不匹配即该语言走 Java。
- 两项在构造期读入 final 字段，运行期不再读，避免热路径反复访问系统属性。

### 3.3 灰度与回滚（建议）

1. **关闭**：不设置 `enabled`（或设 `false`）→ 全 Java，零行为差异；
2. **灰度**：开 `enabled`，`archList` 只填 1~2 个架构（如仅 `AMD64:LE:64:default`），其余架构自动走 Java；
3. **按架构回滚**：从 `archList` 删条目即可，无需改代码；沿用 `ConstantPropagationAnalyzer.java:115-117` 的 `Boolean.getBoolean` 静态开关先例；
4. **回滚判据**：同一输入下 FFI 开/关两条路径 proto 全字段一致（§7.3）；任一字段不一致即触发回滚。

## 4. 结果对象包装与缓存一致性

### 4.1 native batch 输出 → `SleighInstructionPrototype` 字段映射

对照 `InstructionPrototype.java:90/95/118/135/161/172/183/290` 的接口契约与 `SleighInstructionPrototype.java:103-115` 的构造/字段：

| proto 字段 / 方法 | Java 来源 | native 来源 | 必须逐值相等 |
|---|---|---|---|
| `length`（`InstructionPrototype.java:95`） | 字节消费数 | `instructionLength(addr)`（`sleigh.hh:186`） | **是**（决定后续地址与 fall-through） |
| `mnemonic`（`:90`） | `printAssembly` 文本 | `AssemblyEmit` 交付的 mons/body | **是**（字符串完全相同） |
| `flowType`（`:118`） | 决策树 + context | native 解析结果 | **是** |
| `flows[]`（`:183`） | `getFlows` | native flow 数组（含 `NO_ADDRESS` 语义） | **是**（顺序与地址集合） |
| `pcode[]`（`:290`） | `getPcode` | `PcodeEmit::dump` 回调序列（opcode/seq/out/inputs） | **是逐 op**；若首版不纳入见 §7 D1 |
| `delaySlotByteCount`（`:135`） | `cacheInfo` 缓存 | native `delay_slot_byte_count` | **是** |
| `fallThrough`（`:161`）/ `fallThroughOffset`（`:172`） | `addr + length` | `address + length` | **是**（含 delay slot 长度） |
| `contextCommitDelta`（`SleighParserContext.java:130-138`） | `addCommit(sym,point,num,mask)` | native `(addr_space,offset,num,mask,value)` | **是**（num/mask/value 逐条相等） |
| `status` | 异常路径（`SleighLanguage.java:402-408,414-416`） | 0=OK / 1=Unknown / 2=InsufficientBytes / 3=NestedDelaySlot / 4=Other | **是**（决定逐条 fallback） |
| `isInDelaySlot`（`:140`） | 构造入参 `inDelaySlot`（`SleighInstructionPrototype.java:104-108`） | `flags.bit0` 回带 | 是 |

### 4.2 hashCode 一致性（关键约束）

- `hashCode()` 直接返回缓存字段 `hashcode`（`SleighInstructionPrototype.java:417-419`），`equals` 完全信任 hash（`:421-427` 注释 "Trust entirely in hash"）。因此 **FFI 与 Java 路径对同一输入必须得到同一个 hashcode**，否则 `instructProtoMap`（`SleighLanguage.java:95/:397-400`）会把同一指令缓存两份，语义与内存双输。
- **建议做法**：保留 Java 侧的 hashcode 计算入参——在 `parse` 内仍执行 `new SleighInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null)`（`:391-392`），让 `cacheInfo(buf, context, true)`（`:398`）使用**与 Java 路径完全相同的 `buf` + `context` 快照**计算；native 只提供字段值用于填充/校验。这样 hashcode 天然一致，不依赖「从 native 结果反推 hashcode」。
- 若将来为省开销彻底绕过 Java 构造，必须保证 native 侧 hashcode 使用与 `cacheInfo` 一致的字节序列与 context words，并把「同输入双路径 hashcode 相等」列为强制验收（§7.3）。
- FFI 结果不得绕过 `computeIfAbsent`（`:397-400`）；FFI 失败不得留下半构造的 proto，也不得污染 map。

### 4.3 context commit delta 回写顺序

1. `computeIfAbsent` 完成（新 proto 已 `cacheInfo`，或复用既有 proto）；
2. 若 `inDelaySlot && res.hasDelaySlots()` → 抛 `NestedDelaySlotException`（`SleighLanguage.java:402-404`），**不得** applyCommits；
3. `res.getParserContext(buf, context)`（`:411`）取上下文；
4. `protoContext.applyCommits(context)`（`:412`）按 delta 顺序逐条回写，实现见 `SleighParserContext.java:140-164`。

顺序不可交换：先 apply 再判 `NestedDelaySlot` 会污染 processor context。`applyCommits` 内部抛异常时按 `UnknownInstructionException` 处理（`:414-416`）；验收时须确认异常场景下无半应用 delta（§7.3）。

## 5. 批量切分与地址/字节供给

### 5.1 按连续 memory block 切批（建议）

- 用 `program.getMemory().getBlocks()` 取全部 block，对每个 block 与请求区间求交（`AddressSetView` / `block.getStartAddress()`–`block.getEndAddress()`）；一次 batch 的 `[start, end)` 必须落在**同一 block 的同一 overlay 视图内**。
- 切批触发条件：① 跨 block 边界；② 区间内有未映射/不可读空洞；③ overlay（同一物理字节多个地址视图）；④ 分段/稀疏 block 无法表达为连续 `const uint8_t*`；⑤ 单批超上限（§7 D4 建议 64 KiB / 4096 条）。
- 切批后多次 `batch_decode` 顺序执行、按地址升序拼接结果；**context 必须串行传递**——前一批的 `contextCommitDelta` 作为后一批的 context 起点，否则会静默错译。
- `bytes` 快照由 Java 侧一次拷贝（DA3 方案 1，`decision-log.md:41`）；跨 block 时各自构造独立 `SnapshotLoadImage` 视图（`cpp-host-design.md:46`）。

### 5.2 over-read 余量（建议 16 字节起）

- 快照长度 = `end - start + overRead`，`overRead` 首版取 **16 字节**：覆盖变长指令（x86 最长 15 字节）+ 单条 delay slot。超出 block 尾部时按 0 填充（`cpp-host-design.md:47` 的既有 `MyLoadImage` 语义），并在该批 status/警告中体现。
- 余量不足表现为 `InsufficientBytes`（status=2，对齐 `SleighLanguage.java:406-408`）；Java 侧据此逐条 fallback Java 路径，或加大余量重试一次（避免无限循环）。
- 与 s6-abi 建议保持一致（`abi-scope.md:99`、`batch-abi-freeze.md` §2.3、D4 的 16 字节）。

### 5.3 方案 2（native 回调读 Java）的后期触发条件

- **首版不实现** native→Java 反向回调（DA3 已冻结：`decision-log.md:43`；`batch-abi-freeze.md` §2.1）。
- 仅在下列情形才评估方案 2：① 跨大量 block/overlay，切批数量使调用开销超过解码本身；② 存在无法用连续 `const uint8_t*` 表达的地址视图（overlay 拼接、稀疏分段）；③ over-read 从 16 加到 64 字节仍频繁 `InsufficientBytes`（需按指令懒取）。
- 这些均属**后期优化**，不改变本设计；当前切批方案已覆盖全部现状，与 DA3 完全一致。

## 6. delay-slot 覆盖策略

### 6.1 现状与口径核对（2026-11-24 grep 核实）

- `inDelaySlot=true` 的调用点经 grep 核实为 **7 处**：`Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`（详见 `batch-abi-freeze.md` §6.1）。
- **口径修正**：任务简报与 `java-mount-scope.md:16/:20` 曾把 `Disassembler.java:1132` 与 `ReDisassembler.java:255` 列入 `true` 或误报 8 处；实测二者为 `false`（重反汇编/主路径常规解码）。本文以 grep 实证的 7 处为准，不据此改动任何调用点。
- `Disassembler.java:1132`（`false`）是主路径性能热路径；`PrototypeManager.java:386` 的 delayer 标志从 DB 的 `DELAY_COL` 读取，不在本设计范围。

### 6.2 首版建议（与 s6-abi 冻结口径一致）

- **`inDelaySlot` 标志随 FFI 传入**（ABI `flags.bit0`）；native 按 delay-slot 上下文解码，并在每条输出填 `delay_slot_byte_count` / `delay_slot_depth` / `has_delay_slots` / `is_in_delay_slot`（`batch-abi-freeze.md` §6.2）。
- **错误逐条 fallback**：对嵌套 delay slot 返回 `status=3`（`NestedDelaySlot`，对齐 `SleighLanguage.java:402-404`），无法解码返回 `status=1`（`UnknownInstruction`，对齐 `:414-416`）；Java 侧仅对这些条目单独回退 `parse(..., true)`，同一批其余结果保留。
- 理由：① 7 处 `true` 调用点分布在 delay slot 反汇编与原型内部（`Disassembler.java:1376`、`SleighInstructionPrototype.java:479/:587` 等），若全留 Java，这些路径拿不到 FFI 收益；② 逐条 fallback 把语义风险局部化到单条指令；③ 与 `batch-abi-freeze.md` §6.2 已冻结口径一致。

### 6.3 oracle 的 delaySlot 维度

- 对比字段：`delaySlotByteCnt`（`InstructionPrototype.java:135`）、`isInDelaySlot`（`:140`）、`delaySlotDepth`（`:130`）、`flows` / `fallThroughOffset`（`:183/:172`，fall-through 偏移含槽长）。
- 验法：对每条 `inDelaySlot=true` 的输入，分别用 Java 与 FFI 解析，断言上述字段 + `pcode` 完全一致；嵌套 delay slot 两侧必须都抛 `NestedDelaySlot`（同为异常即视为一致）。

### 6.4 若不纳入 delay-slot FFI 的影响

- 7 处 `true` 调用点全部保持 Java `parse(..., true)`，需在文档与测试中显式声明「FFI 后端只覆盖 `false` 路径」；`parse(...,false)` 的 4 处（`Disassembler.java:1132`、`ReDisassembler.java:255`、`AssemblyBuffer.java:193`、`AbstractAssemblyTreeResolver.java:266`）继续 FFI。
- 性能：`Disassembler.java:1376` 的 delay slot 反汇编、`SleighInstructionPrototype.java:479/:587` 的内部 delay-slot 解析仍走 Java，收益仅限主路径（`java-mount-scope.md:43-45` 已将其列为阶段 1 拍板项）。
- 好处：首版无需在 ABI 内表达嵌套 delay slot 语义，oracle 的 delaySlot 维度可标「阶段 1 不验收」，但会在阶段 2 补债。

## 7. 未决项与验收检查点

### 7.1 need-decision 列表

| 编号 | 未决项 | 影响 | 建议 |
|---|---|---|---|
| D1 | p-code 是否首版纳入（`abi-scope.md:98`、`batch-abi-freeze.md` D1） | oracle 最大字段族（`InstructionPrototype.java:290`）能否阶段 1 验收；batch 体积 | **纳入**（DA1-Q4 已冻结 oracle 含 pcode） |
| D2 | delay-slot 是否走 FFI（§6） | grep 核实 7 处 `true` 调用点的性能与 ABI 复杂度 | 标志走 FFI + 错误逐条 fallback |
| D3 | hashCode 等价的验证方法（§4.2） | 缓存命中与语义一致性 | 同输入双路径比 hashcode + map identity（§7.3） |
| D4 | batch 窗口大小 / over-read 常量 | 内存与性能 | 64 KiB / 4096 条 / 16 字节起，golden 调参 |
| D5 | 系统属性键名是否最终采用 §3.2 命名 | 灰度与运维接口 | 采用，进入实现前锁定 |
| D6 | `batch_free` 是否作为独立入口 | ABI 函数集口径 | 保留（`batch-abi-freeze.md` D3） |
| D7 | 单例 session 加锁 vs 每线程 session | 并发吞吐 | 首版每语言一 session + 锁，实测后再定 |

### 7.2 proto 字段级 oracle 对 Java 侧的要求

- Java 侧必须能 **dump 每次 parse 的完整输入与输出**：
  - 输入：起始地址、`buf` 字节快照（含长度）、`context` words 快照、`inDelaySlot` 标志；
  - 输出：§4.1 表中全部字段 + `hashcode` + `contextCommitDelta` 明细 + 是否命中 `instructProtoMap`。
- 采集钩子应放在**测试源集**（不进产品代码），输出为可逐行 diff 的结构化记录。
- 比对按地址逐条对齐；任一字段不等即失败，并打印两侧完整输入以便区分「解码差异」与「context 传播差异」。
- 覆盖矩阵：≥2 个架构（含 1 个 delay-slot 架构）、`inDelaySlot` 两种取值、含 status≠0 的样本、含 context commit 的样本。

### 7.3 验收检查点

1. **fallback 路径等价**：同一输入，FFI 开/关两条路径 proto 全字段（含 hashcode、`delaySlotByteCnt`、`contextCommitDelta`、`pcode`）完全一致；FFI 失败条目回退 Java 后与纯 Java 结果一致。
2. **缓存命中行为一致**：同一指令连续两次解析，第二次命中 `instructProtoMap`（`SleighLanguage.java:397-400`）并返回同一对象；FFI 路径不新增重复条目（用 map size + identity 断言）。
3. **19 处调用点零改动**：`git diff` 确认 `Ghidra/**` 无改动，尤其 `Disassembler.java`、`ReDisassembler.java`、`PrototypeManager.java`、`SleighParserContext.java` 的签名与调用点不变。
4. **产品代码零改动核验**：本轮仅写 `docs/disassembly/design/java-mount-design.md`；后续阶段 1 同样仅限 `docs/disassembly/**`，任何 `Ghidra/**` 改动视为越界（`batch-abi-freeze.md` §8.8）。
5. **内存与生命周期**：`batch_free` 后 Java 不持有 native 指针；无 native→Java 回调符号（DA3）。
6. **partial success**：一批内含 status≠0 时 batch 返回 0、其余结果完整（`batch-abi-freeze.md` §6.5）。
7. **异常原子性**：`NestedDelaySlotException` / `UnknownInstructionException` 路径无半应用 delta（§4.3）。
8. **性能**：主路径（`Disassembler.java:1132`）单次 batch 相对纯 Java 有可测收益，否则按 §3.3 回滚 `archList`。

> 本节只列未决项与检查点，不含实现代码。D1（p-code 是否首版纳入）与 D2（delay-slot 覆盖口径）是进入实现前必须先拍板的两项。