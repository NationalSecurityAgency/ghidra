# Proto 字段级 Oracle Schema（阶段 1 反汇编 FFI 验收）

> 状态：设计定稿（供阶段 1 反汇编块验收 FFI 解码结果 vs Java 基线）。本文件是本次子任务唯一允许写入的文件；`Ghidra/**` 产品代码与其它设计文档均只读。

## 1. 目的与边界

**目的**：为阶段 1 反汇编 FFI 后端定义可机械执行的验收口径——用 Java 基线（FFI 关闭）导出的 golden 记录，逐字段比对 FFI 后端（FFI 开启）导出的 candidate 记录，判定「native 解码结果与 Java 基线等价」。DA1-Q4 已冻结该口径为 **proto 字段级对比**（`length / mnemonic / flowType / pcode / delaySlotByteCnt / contextCommitDelta`），x86 + ARM 优先（x86 口径已由 DA8 更正为 `x86:LE:32:default`，见 §8 未决项 1）。

**为什么不是字节流重放**：反编译器块的 oracle 是进程级 stdin/stdout 字节流回放（`docs/stage0/tools/validate-replay.ps1:3-5` 按 SHA256 + 长度比对 `stdin-*.bin`/`stdout-*.bin`，`:70-80`），因为它存在 `decompile.exe` 进程边界。反汇编路径相反——主反汇编是**纯 Java、进程内**的（`Ghidra/Features/Decompiler/src/decompile/cpp/slgh_compile.cc:3926` 证明 `sleigh.exe` 是构建期编译器，非运行时进程；`docs/disassembly/stage0-goals.md:11-17`），阶段 1 形态是**进程内 FFI**（`decision-log.md:24`），**没有 stdout 协议可重放**（`docs/disassembly/design/java-disassembly-seam.md:78`）。因此 oracle 只能是「同输入 → 同结构化输出对象」的字段级比对，而不是字节流比对。stage-1 的做法仅作为**方法论借用**：保留「确定性 golden 优先、非确定性样本显式标注并走语义比对」的二分法（`docs/stage1/acceptance-report.md:30`、`docs/stage0/tools/validate-replay.ps1:52`），但比较对象换成 proto 字段。

**范围内**：schema 定义、golden 采集流程、candidate 导出流程、字段比对与规范化规则、失败分类、追溯矩阵。
**范围外**：不定义 native 内部实现（`cpp-host-design.md`）、不改 Java 挂载设计（`java-mount-design.md`）、不改 `Ghidra/**` 任何文件、不生成采集代码（采集钩子只进测试源集，`java-mount-design.md:209`）、不重新拍板已冻结决策（DA1–DA6）。

**术语**：`golden` = Java 基线导出的记录（`backend=java`）；`candidate` = FFI 开启导出的记录（`backend=ffi`）；`record` = 一条 JSON 文档（一个 batch + 其全部指令）；`维度` = 一个被独立比对的 oracle 字段族（length / mnemonic / flowType / flows / pcode / delaySlot / fallThrough / contextCommitDelta / status / cache）。

## 2. Oracle 数据模型

数据模型分三层：batch 级元数据（决定解码输入，必须记录以便复现）、逐指令字段（比对主体）、状态/缓存观测（区分解码差异与上下文传播差异）。

### 2.1 batch 级元数据（每 record 一份）

| 字段 | 类型 | 语义 | 来源锚点 |
|---|---|---|---|
| `schemaVersion` | string | 固定 `disasm-oracle/1`；schema 变更须升版并重录 golden | 本文件 |
| `recordKind` | `golden` \| `candidate` | 记录角色 | `java-mount-design.md:206-209` |
| `backend` | `java` \| `ffi` | 产生该记录的后端 | `decision-log.md:19-20` |
| `archId` | string | language id，如 `x86:LE:64:default`、`ARM:LE:32:v8` | `batch-abi-freeze.md:29`（`BatchRequest.arch_id`） |
| `slaPath` | string \| null | `.sla` 路径；`arch_id` 优先推导（DA6） | `batch-abi-freeze.md:30`、`decision-log.md:67` |
| `addressSpaceId` | string | 起始地址所在 space 的可序列化 id | `batch-abi-freeze.md:26` |
| `start` / `end` | hex string | 解码区间 `[start,end)`，半开 | `batch-abi-freeze.md:27-28` |
| `bytesBaseAddr` | hex string | `bytes[0]` 对应地址，通常 == `start` | `batch-abi-freeze.md:33` |
| `bytesLen` | int | 快照有效字节数（含 over-read 余量） | `batch-abi-freeze.md:32`、`:46` |
| `bytesHex` | string \| null | 快照全文（短样本）；长样本改为 `bytesFile` 指向独立 `.bin` + `bytesSha256` | `batch-abi-freeze.md:31` |
| `bytesSha256` | string | 快照摘要，**比对前必须先校验相等** | 借用 `validate-replay.ps1:70-71` 思路 |
| `initialContextWords` | uint32[] | 初始 context words（打包） | `batch-abi-freeze.md:34-35` |
| `contextWordCount` | int | words 长度 = context 位宽/32 向上取整 | `batch-abi-freeze.md:35`、`decision-log.md:68` |
| `flags` | int | bit0 = `inDelaySlot`；首版仅此位有效 | `batch-abi-freeze.md:36`、`decision-log.md:59` |
| `sourceLabel` | string | 样本来源（如 `WinHelloCPP.exe@0x00401000`、`ARM:LE:32:v8 raw @0x8000`） | `decision-log.md:20` |
| `determinism` | `deterministic` \| `known-nondeterministic` \| `unverified` | 见 §4.4 | `validate-replay.ps1:52` |
| `spaceMap` | object | native space id → 名称 的映射表快照（pcode 比对必需，见 §5.3） | `batch-abi-freeze.md:72` |
| `opcodeMap` | object | native opcode 数值 → `OpCode` 名称（版本化，见 §8 未决项 6） | `pcoderaw.hh:138`、`PcodeOp.java:138` |

### 2.2 逐指令字段（比对主体）

字段清单与 Java 消费端 getter 对齐，来源 `batch-abi-freeze.md:222-235`（§7.2 字段级 oracle 所需字段）：

| JSON 字段 | 对应 ABI 字段 | Java 锚点 | 比对要求 |
|---|---|---|---|
| `index` | —（输出顺序） | — | 仅定位，不参与语义比对 |
| `address` | `address` | — | 严格相等（`batch-abi-freeze.md:56`） |
| `length` | `length` | `InstructionPrototype.java:95` | 严格相等；不等即游标错位（`batch-abi-freeze.md:226`） |
| `mnemonic` | `mnemonic` | `:90` | 规范化后严格相等（§5.2） |
| `flowType` | `flow_type` | `:118` | 严格相等（`batch-abi-freeze.md:228`） |
| `flows` | `flows[]` + `flow_count` | `:183` | 有序数组严格相等，含空数组语义（`batch-abi-freeze.md:229`） |
| `delaySlot.byteCount` | `delay_slot_byte_count` | `:135` | 严格相等（`batch-abi-freeze.md:231`） |
| `delaySlot.depth` | `delay_slot_depth` | `:130` | 严格相等 |
| `delaySlot.hasDelaySlots` | `has_delay_slots` | `:70` | 严格相等 |
| `delaySlot.isInDelaySlot` | `is_in_delay_slot` | `:140` | 严格相等 |
| `fallThrough` | `fall_through` | `:161/:172` | 严格相等；并校验 == `address + length`（含槽长，`java-mount-design.md:123`） |
| `pcode[]` | `pcode_ops[]` + `pcode_count` | `:290` | 逐 op 比对，见 §2.3（`batch-abi-freeze.md:230`） |
| `pcode[].opcode` | `opcode` | `PcodeOp.java:138` | 严格（值域 0~74） |
| `pcode[].seqnum` | `seq_offset` + `seq_index` | — | `seq_offset` 严格；`seq_index` 归一为序号（§5.2） |
| `pcode[].output` | `output` (VarnodeFlat 或 null) | — | null / 三元组严格（`batch-abi-freeze.md:72-73`） |
| `pcode[].inputs[]` | `inputs[]` + `inputs_count` | — | 三元组逐项严格（有序，§5.2） |
| `contextCommitDelta[]` | `context_deltas[]` + `context_delta_count` | `SleighParserContext.java:130-138` | 五元组逐条相等（§2.4） |
| `status.code` | `status` | `SleighLanguage.java:402-408,414-416` | 严格（§6.2） |
| `status.name` | —（由 code 映射） | 同上 | 严格（映射表固定） |
| `status.message` | — | — | **记录但不比对**（诊断用） |

### 2.3 pcode 逐 op 结构（`PcodeOpRawFlat` 投影）

来源 `batch-abi-freeze.md:69-74`：C++ `PcodeOpRaw`（`Ghidra/Features/Decompiler/src/decompile/cpp/pcoderaw.hh:123-127`）= `OpBehavior* behave`、`SeqNum seq`、`VarnodeData* out`、`vector<VarnodeData*> in`；Varnode 三元组 `(space, offset, size)`（`pcoderaw.hh:35-38`）。ABI 中 `AddrSpace*` 换 `space_id`（`batch-abi-freeze.md:26,:72`）。

```json
{
  "seqnum": { "offset": "0x00401000", "index": 0 },
  "opcode": 46,
  "output": { "space": "unique", "offset": "0x10", "size": 8 },
  "inputs": [
    { "space": "register", "offset": "0x2b0", "size": 8 },
    { "space": "const", "offset": "0x8", "size": 8 }
  ]
}
```

单条指令 p-code 条数上限按 `PCODE_MAX = 75`（`pcoderaw.hh:138`，`decision-log.md:53`）校验；超出视为 status 异常而非静默截断（`cpp-host-design.md:65`）。

### 2.4 context commit delta 五元组

来源 `batch-abi-freeze.md:76-80`：`(addr_space, addr_offset, num, mask, value)`，其中 `value = context[num] & mask`（`SleighParserContext.java:136`）。`sym`/`point` 仅用于 Java 内部求地址，C++ 侧已在 commit 时算出地址，**不跨 FFI 传递**（`batch-abi-freeze.md:79`）。Java 回写路径为 `setContext(ctx, addr, num, mask, value)`（`SleighParserContext.java:165`）。

### 2.5 状态与缓存观测（batch 级 / 跨 record）

- `cacheObservation`（可选但推荐）：`mapSizeAfterFirstParse`、`mapSizeAfterSecondParse`、`secondParseIdentityEqual`（同输入二次解析是否返回同一 `SleighInstructionPrototype` 实例）。用途：验证 `instructProtoMap` 命中行为不变（`java-mount-design.md:216`、`batch-abi-freeze.md:243`）。
- `fallbackCount`：本次运行中因 FFI 失败逐条回退 Java 的次数（DA5 要求记录并纳入验收报告，`decision-log.md:61`）。
- `hashcode`：可选，写入首条指令的 `hashcode` 供缓存等价核对（`java-mount-design.md:132,:243`）。

## 3. 序列化格式

**格式选择 = JSON（UTF-8）**。理由：字段级 oracle 的比对对象是结构化对象，JSON 可读、可 `git diff`、可按字段精确比较，且与「反汇编不用字节流重放」的边界一致（§1）。字节快照本身不是 JSON 主体：`bytesLen <= 4096`（`MAX_INSN_PER_BATCH`，`decision-log.md:66`）或 64 KiB 窗口内可直接写 `bytesHex`；更长样本落独立 `.bin` 并由 `bytesSha256` 绑定（`batch-abi-freeze.md:31-32`）。数值约定：地址/offset 一律 `0x` 前缀十六进制字符串（Java `uintb` 64-bit，`batch-abi-freeze.md:27`）；枚举/计数用 JSON number；`null` 表示 pcode `output` 为空（`cpp-host-design.md:63`）。

### 3.1 示例 A — x86-64 单条指令（无 pcode 展开、无 delay slot）

```json
{
  "schemaVersion": "disasm-oracle/1",
  "recordKind": "golden",
  "backend": "java",
  "archId": "x86:LE:64:default",
  "slaPath": null,
  "addressSpaceId": "ram",
  "start": "0x00401000",
  "end": "0x0040100f",
  "bytesBaseAddr": "0x00401000",
  "bytesLen": 31,
  "bytesHex": "4883ec28e8...",
  "bytesSha256": "9f2c...e31852",
  "initialContextWords": [0, 0, 0],
  "contextWordCount": 3,
  "flags": 0,
  "sourceLabel": "WinHelloCPP.exe@0x00401000",
  "determinism": "deterministic",
  "spaceMap": { "0": "ram", "1": "register", "2": "const", "3": "unique" },
  "opcodeMap": { "46": "COPY", "16": "LOAD" },
  "instructions": [
    {
      "index": 0,
      "address": "0x00401000",
      "length": 3,
      "mnemonic": "SUB",
      "flowType": 1,
      "flows": [],
      "delaySlot": { "byteCount": 0, "depth": 0, "hasDelaySlots": false, "isInDelaySlot": false },
      "fallThrough": "0x00401003",
      "pcode": [],
      "contextCommitDelta": [],
      "status": { "code": 0, "name": "OK", "message": "" }
    }
  ],
  "fallbackCount": 0
}
```

### 3.2 示例 B — 带 pcode 与 context commit delta 的 x86-64 指令

```json
{
  "index": 1,
  "address": "0x00401003",
  "length": 5,
  "mnemonic": "CALL",
  "flowType": 4,
  "flows": ["0x00401230"],
  "delaySlot": { "byteCount": 0, "depth": 0, "hasDelaySlots": false, "isInDelaySlot": false },
  "fallThrough": "0x00401008",
  "pcode": [
    {
      "seqnum": { "offset": "0x00401003", "index": 0 },
      "opcode": 46,
      "output": { "space": "unique", "offset": "0x10", "size": 8 },
      "inputs": [ { "space": "const", "offset": "0xfffffffffffffff8", "size": 8 } ]
    },
    {
      "seqnum": { "offset": "0x00401003", "index": 1 },
      "opcode": 16,
      "output": { "space": "unique", "offset": "0x18", "size": 8 },
      "inputs": [
        { "space": "register", "offset": "0x20", "size": 8 },
        { "space": "unique", "offset": "0x10", "size": 8 }
      ]
    }
  ],
  "contextCommitDelta": [
    { "addrSpace": "ram", "addrOffset": "0x00401008", "num": 2, "mask": 3, "value": 1 }
  ],
  "status": { "code": 0, "name": "OK", "message": "" }
}
```

`contextCommitDelta` 每条为五元组 `(addr_space, addr_offset, num, mask, value)`（`batch-abi-freeze.md:76-80`），`value = ctx[num] & mask`（`SleighParserContext.java:136`）；`addr_space` 用名称而 ABI 用 `uint4`（`batch-abi-freeze.md:78`），比对时按记录头部 `spaceMap` 映射（`batch-abi-freeze.md:72`）。

### 3.3 示例 C — ARM:LE:32:v8 delay-slot 指令

```json
{
  "index": 7,
  "address": "0x00008020",
  "length": 4,
  "mnemonic": "JALR",
  "flowType": 4,
  "flows": ["0x00008400"],
  "delaySlot": { "byteCount": 4, "depth": 0, "hasDelaySlots": true, "isInDelaySlot": false },
  "fallThrough": "0x00008028",
  "pcode": [],
  "contextCommitDelta": [],
  "status": { "code": 0, "name": "OK", "message": "" }
}
```

`delaySlot.byteCount=4` 且 `fallThrough = 0x00008020 + 4 + 4 = 0x00008028`（**含槽长**，`java-mount-design.md:123`）。ARM 分支及其 delay slot 应落在同一连续快照内（over-read 余量 `MAX_INSN_BYTES=16`，`batch-abi-freeze.md:46`、`decision-log.md:66`）；`flags.bit0=1` 时该条为 inDelaySlot 调用，由 DA5 的逐条 fallback 处理（`decision-log.md:59-61`）。

### 3.4 命名与兼容性约定

- 键名用 lowerCamelCase，与 §2 表格逐字一致；未知字段一律忽略（向后兼容），缺字段视为 schema 违规（报错而非静默跳过）。
- 枚举集合固定：`recordKind ∈ {golden,candidate}`、`backend ∈ {java,ffi}`、`determinism ∈ {deterministic,known-nondeterministic,unverified}`、`status.code ∈ {0,1,2,3,4}`（`decision-log.md:71`）。
- golden 与 candidate 的 `schemaVersion`、`archId`、`start/end`、`bytesSha256`、`initialContextWords`、`flags` 必须完全一致；采集器写入前先断言，否则比较器拒绝执行（§5.1）。

## 4. 采集流程

### 4.1 前置条件与样本优先级

1. **x86 样本优先复用 stage-1 的 `WinHelloCPP.exe`**：阶段 0 以 headless 自动分析跑该程序捕获 32 个会话（`docs/stage0/crosscheck.md:56`），阶段 1 报告中 31 个 x86 golden 确定性通过、1 个会话为已知 C++ 自身非确定性（`docs/stage1/acceptance-report.md:30`）。注意 `docs/stage0/tools/golden-manifest.json:4` 记录的语言 id 是 `x86:LE:32`（与「x86-64」口头称呼不一致）；采集器必须以 `language.getLanguageID()` 实际值写 `archId`，该差异列入 §8 未决项。
2. **ARM 样本 = 手写 `ARM:LE:32:v8` raw binary**：DA1-Q4 指定 x86-64 + ARM 优先（`decision-log.md:20`），`archList` 示例也含 `ARM:LE:32:v8`（`java-mount-design.md:97`）。手写 raw binary 可精确控制 delay slot 字节与 context commit 样本，避免依赖大程序分析。
3. **覆盖矩阵**（`java-mount-design.md:211`）：≥2 架构（含 1 个 delay-slot 架构）、`inDelaySlot`（flags bit0）两种取值、至少 1 条 `status≠0`、至少 1 条含 `contextCommitDelta`。每条矩阵单元至少 1 个 golden 文件；每个文件以 `sourceLabel + start + end + bytesSha256` 首 12 位命名，避免覆盖。

### 4.2 Java 基线（golden）导出

1. 设置 `-Dghidra.disassembly.ffiBackend.enabled=false`（默认也是 false，`java-mount-design.md:96`、`decision-log.md:70`），`archList` 留空。此时 `SleighLanguage.parse` 走纯 Java 路径，`ffiBackend` 为 null（`java-mount-design.md:26-27,:77`）。
2. 在**测试源集**挂采集钩子（不进产品代码，`java-mount-design.md:209`），对每次 `parse` 记录完整输入（起始地址、`buf` 字节快照含长度、`context` words、`inDelaySlot`）与输出（§2.2 全部字段 + `hashcode` + `contextCommitDelta` 明细 + 是否命中 `instructProtoMap`），来源 `java-mount-design.md:206-208`。
3. 样本字节按连续 memory block 取 `[start,end)` 快照，另加 `MAX_INSN_BYTES=16` over-read（`batch-abi-freeze.md:40,:46`、`decision-log.md:66`）；跨 block / overlay 拆成多个 record，禁止把非连续地址拼成一段 `bytesHex`（`batch-abi-freeze.md:41`）。
4. 写入 golden 文件，`recordKind=golden`、`backend=java`、`determinism` 按 §4.4 判定；每条 record 落盘后计算并记录 `bytesSha256`。

### 4.3 FFI candidate 导出

1. 对**完全相同的样本**（同 `sourceLabel`、`start/end`、`bytesHex`、`initialContextWords`、`flags`），改设 `-Dghidra.disassembly.ffiBackend.enabled=true` 并把 `archId` 加入 `-Dghidra.disassembly.ffiBackend.archList`（`java-mount-design.md:96-97`、`decision-log.md:70`）。
2. 同样用测试源集钩子导出 Section 2 全部字段；额外记录 `fallbackCount`（`decision-log.md:61`）与 `cacheObservation`（`java-mount-design.md:216`）。
3. 若初始化失败/架构未命中白名单导致 `ffiEnabled=false`（`java-mount-design.md:77`），本次 candidate 无效，比较器应报「环境未生效」而非字段失败。

### 4.4 确定性与非确定性标注

- 沿用 stage-1 的二分法：确定性 golden 做严格比对；已知非确定性样本显式标注并改走语义比对（`docs/stage1/acceptance-report.md:30,:45`、`docs/stage0/tools/validate-replay.ps1:52,:76-78`）。
- 判定方法：同一后端、同一输入连跑两次，若所有字段完全一致 → `deterministic`；若Stage-1 已登记的 ND 会话（`1795512574121`，`validate-replay.ps1:52`）或复跑出现差异 → `known-nondeterministic`，并在 `notes` 写明差异字段白名单；未验证 → `unverified`，**不得计入验收通过数**。
- `known-nondeterministic` 样本的语义比对仅放宽 §5.2 列出的规范化项，数值字段仍须相等；禁止用它掩盖 `length`/`flowType`/`status` 差异。

## 5. 比对流程

### 5.1 对齐与前置断言

按 `record` 配对（同 `schemaVersion`/`archId`/`start`/`end`/`bytesSha256`/`initialContextWords`/`flags`），再按 `instructions[].index` 与 `address` 逐条对齐（`java-mount-design.md:210`）。前置断言失败（快照不同、架构不同、条数不同）直接判 `PRECONDITION_FAIL`，不做字段 diff。每条 diff 输出完整 JSON path（如 `instructions[3].pcode[2].inputs[1].offset`）+ 两侧值 + 所属维度。

### 5.2 严格相等字段与规范化规则

**严格相等（无容差）**：`address`、`length`、`flowType`、`flows`（有序数组，含空数组）、`delaySlot` 四字段、`fallThrough`（且必须 == `address + length`）、`pcode[].opcode`、`pcode[].seqnum.offset`、`pcode[].output` 与 `pcode[].inputs[]` 的 `(space,offset,size)` 三元组（有序）、`contextCommitDelta` 五元组（有序）、`status.code`/`status.name`。整数是精确值，**无任何数值容差**（无浮点字段可放宽）；`length`/`flowType` 不等即失败（`batch-abi-freeze.md:226,:228`），delta 五元组逐字段比对是正确性高风险点（`batch-abi-freeze.md:252`）。

**允许的规范化（仅此五项，比较器必须显式实现）**：

| # | 字段 | 规则 | 理由 |
|---|---|---|---|
| N1 | `mnemonic` | `trim` + 将连续空白折叠为单个空格；**不**做大小写折叠 | C++ `printAssembly` 与 Java 渲染可能空白不同（`batch-abi-freeze.md:227`），大小写可能承载语义 |
| N2 | 十六进制字符串（`address`/`offset`/`start`/`end` 等） | 解析为 `uintb` 后按数值比较；忽略前导零与大小写 | Java/C++ 格式化差异 |
| N3 | `pcode[].seqnum.index` | 按同一 `seqnum.offset` 内出现顺序重编号为 0..n-1 | seq 序号在两侧生成策略可能不同（`batch-abi-freeze.md:73`）；序号语义由顺序承载 |
| N4 | pcode 临时变量编号（`space='unique'` 的 `offset`） | 按每条指令内首次出现顺序建立双射映射为 `T0..Tn`；两侧映射必须都是双射且 size 相同，否则失败 | 临时变量编号是分配细节（`pcoderaw.hh:35-38`），但同一编号的复用关系必须一致；细节列 §8 未决 |
| N5 | `space` 名称 | 通过 record 头部 `spaceMap` 把 ABI `space_id` 统一映射为名称后比较（`batch-abi-freeze.md:26,:72`） | ABI 用 uint4 id，JSON 用可读名 |

**禁止的放宽**：不得对 `flows` 排序、不得忽略 `contextCommitDelta` 顺序（`setContext` 逐条执行，顺序影响 context，`SleighParserContext.java:165`）、不得忽略 status 差异、不得因一条失败跳过同 record 其余指令（partial success 语义，`batch-abi-freeze.md:244`）。

### 5.3 pcode 比对细节

逐 op 按下标比对 `opcode → seqnum → output → inputs`（`decision-log.md:53`）。`output=null` 必须与 `output=null` 对齐（`cpp-host-design.md:63`）；`inputs` 长度必须相等。单条指令 pcode 数 ≤ `PCODE_MAX=75`（`pcoderaw.hh:138`、`decision-log.md:53`），超出按失败处理。`opcode` 数值一致性依赖两侧 `opcodeMap` 相同（`PcodeOp.java:138`）；不同版本需换 `schemaVersion`（§8）。

### 5.4 缓存与 fallback 验收

- `cacheObservation`：`secondParseIdentityEqual=true` 且两次 `mapSize` 相等方为通过（`java-mount-design.md:216`、`batch-abi-freeze.md:243`，`SleighLanguage.java:417-427` "Trust entirely in hash"）。
- `fallbackCount>0` 不自动失败，但每条回退指令的字段必须与纯 Java golden 逐字段相等（`java-mount-design.md:215`、`decision-log.md:61`）；报告须列出回退条数与地址。
- 所有维度通过且前置断言通过 → `PASS`；任一必须严格字段失败 → `FAIL`；仅 `known-nondeterministic` 记录在规范化后的差异 → `KNOWN-ND`，单列统计不计入 PASS（`validate-replay.ps1:50,:76-78`）。

## 6. 失败分类与排查顺序

### 6.1 字段不一致（length / mnemonic / flowType / flows / pcode）

1. 先核对前置断言与 `bytesSha256`、`initialContextWords`、`flags`、`spaceMap`/`opcodeMap` 是否一致（§5.1）；排除输入与映射差异。
2. 查 `length`：不等优先查 over-read 余量与 memory block 切块（`batch-abi-freeze.md:40-46`）、`.sla` 是否同一文件（`batch-abi-freeze.md:30`）。
3. 查 `mnemonic`/`flowType`/`flows`：确认是 `printAssembly` 输出与 Java getter（`InstructionPrototype.java:90/:118/:183`）的渲染差异还是解码差异（`batch-abi-freeze.md:227-229`）；先应用 N1/N2 再判失败。
4. 查 `pcode`：按 §5.3 逐 op 定位，确认 `opcodeMap`、Varnode 空间映射与 N3/N4 归一化；仍不一致再查 `PcodeEmit::dump` 收集逻辑（`cpp-host-design.md:57-65`）。

### 6.2 status 映射不一致

1. 核对 `status.code` 是否落在冻结集合 `0=OK / 1=UnknownInstruction / 2=InsufficientBytes / 3=NestedDelaySlot / 4=Other`（`decision-log.md:71`、`batch-abi-freeze.md:91`）。
2. 若 FFI 报 `InsufficientBytes`：查 over-read `MAX_INSN_BYTES` 与 `bytes_len`（`batch-abi-freeze.md:46,:32`），对照 Java `InsufficientBytesException`（`SleighLanguage.java:406-408`）。
3. 若报 `NestedDelaySlot`：核对 `flags.bit0` 与 7 处 `parse(...,true)` 调用点（`decision-log.md:58-59`），确认逐条 fallback 是否生效。
4. 若 Java 异常而 FFI `OK`（或反之）：对照 `SleighLanguage.java:402-408,414-416` 的异常路径，检查是否漏记 `status.message` 对应的 Java 异常类型。
5. 禁止把 status 不一致归类为「确定性差异」（§4.4）。

### 6.3 context delta 不一致

1. 先确认两侧 `initialContextWords` 与 `contextWordCount` 相同（`batch-abi-freeze.md:34-35`），排除初值差异。
2. 逐条比对五元组 `(addr_space, addr_offset, num, mask, value)`（`batch-abi-freeze.md:76-80`），确认 `value = ctx[num] & mask`（`SleighParserContext.java:136`）。
3. 若仅 `addr_offset` 不同：查 C++ 地址计算是否复刻 Java `getFixedHandle` 语义（`SleighParserContext.java:148-164`、`batch-abi-freeze.md:252`）。
4. 若 delta 顺序/条数不同：检查是否对 `sym`/`point` 做了不应做的跨 FFI 传参（`batch-abi-freeze.md:79`）以及 `addCommit` 调用序列（`SleighParserContext.java:130-138`）。
5. 若仅后续指令受影响而 delta 相同：查回写路径 `setContext`（`SleighParserContext.java:165`）与 context commit 正确性约束（`decision-log.md:26`）。

### 6.4 缓存命中行为不一致

1. 确认 `ffiEnabled=true` 且目标 `archId` 命中 `archList`（`java-mount-design.md:77`、`decision-log.md:70`），否则 candidate 无效（§4.3）。
2. 核对 FFI 原型是否复用了 `instructProtoMap.computeIfAbsent` 与 `cacheInfo`（`java-mount-design.md:38,:64-67`，`SleighLanguage.java:397-400`）。
3. 核对 FFI 包装的 `SleighInstructionPrototype` 与 Java 原版 equals/hashCode 一致（`batch-abi-freeze.md:243`、`SleighLanguage.java:417-427`）。
4. 若二次解析返回不同对象或 map size 增长：判 FAIL，按 `java-mount-design.md:216` 的 identity + size 断言输出诊断。
5. 与 native 侧「每语言一个 `Sleigh` 实例缓存」区分：`cpp-host-design.md:77` 明确两者不同层、不互相替代，不要混为一条故障。

## 7. 需求追溯

| 决策 | 决策内容（锚点） | oracle 对应维度 / 章节 |
|---|---|---|
| DA1-Q4 | proto 字段级 oracle，不用字节流重放；x86-64 + ARM 优先（`decision-log.md:20`） | 全文目的（§1）；数据模型（§2）；样本优先级（§4.1）；JSON 而非字节流（§3） |
| DA1-Q3 | Java fallback 保留（`decision-log.md:19`） | `backend`/`fallbackCount`（§2.1/:2.5）；candidate 有效性（§4.3）；回退验收（§5.4） |
| DA4 | 首版纳入 p-code（`decision-log.md:48-53`） | `pcode[]` 逐 op 比对（§2.2/:2.3/:5.3）；`PCODE_MAX=75` 校验 |
| DA5 | delay-slot 走 FFI + 错误按条 fallback（`decision-log.md:55-61`） | `delaySlot` 四字段 + `fallThrough` 含槽长（§2.2/:3.3）；`flags.bit0` 采集（§4.1）；status 3 的排查（§6.2） |
| DA6 | ABI 常量与灰度开关、status 码、arch_id 优先（`decision-log.md:63-71`） | `archId`/`slaPath`/`bytesLen`（§2.1）；over-read 16（§4.1）；`status.code` 集合（§3.4/:6.2）；开关用法（§4.2/:4.3） |
| §7.2 字段清单 | 字段级 oracle 必需字段（`batch-abi-freeze.md:222-235`） | §2.2 逐指令字段表逐项落地 |
| §7.3 检查点 | context 回写 / hashCode / partial success / fallback（`batch-abi-freeze.md:237-245`） | §5.4 缓存与 fallback、§6.3 context、§5.2 禁止跳过 partial success |
| stage-1 方法论 | 确定性 golden + 语义比对二分（`docs/stage1/acceptance-report.md:30,:45`、`validate-replay.ps1:52`） | §4.4 标注规则与 §5.4 判定口径 |

## 8. 未决项

以下项不阻塞本 schema 定稿，但需在阶段 1 验收执行前由实现方/决策板确认；确认后应升 `schemaVersion` 或补 §5.2 规范化表。

1. ~~**golden 覆盖架构的具体 language id**~~ **【已由 DA8 关闭，2026-11-24】**：协调者 PE 头实证 `WinHelloCPP.exe` 为 `machine=0x014C / OptionalMagic=0x010B` → x86 32-bit (i386)，故 golden 架构口径统一为 **`x86:LE:32:default`**（原 decision-log.md:20「x86-64」为笔误，作废）；ARM golden = `ARM:LE:32:v8`（20 字节手工汇编 raw binary）。`tools/golden-manifest-disasm.json` 与 `tools/capture-golden.ps1` 的 `archId` 默认值均已改为 `x86:LE:32:default`。采集器必须用 `language.getLanguageID()` 实际值写 `archId`，两种架构的 record 不可混用。
2. **是否纳入跨 block 非连续地址场景**：DA3 规定跨 block/overlay 才拆批（`decision-log.md:42`、`batch-abi-freeze.md:41`），本 schema 只定义单连续快照 record（§4.1）。跨 block 是否列入阶段 1 验收（多 record 串联 + context 跨批传播）尚未拍板；若纳入需增加 `batchSequenceId` 与跨批 context 断言。
3. **pcode 临时变量编号规范化细节**：N4（§5.2）规定按首次出现顺序建双射；但 unique space 偏移量可能本身携带语义（如大小/槽位编码），需在首个 ARM + x86 golden 上验证「双射是否总是存在」。若出现不可双射样本，改为严格比对或引入带 size 的复合键。
4. **opcodeMap / spaceMap 版本化**：`PcodeOp.java:138` 的 `PCODE_MAX=75` 与 `pcoderaw.hh:138` 的枚举值需绑定 Ghidra 版本；跨版本 golden 是否复用、如何标注版本，未定。
5. **`known-nondeterministic` 白名单范围**：stage-1 只登记了反编译器会话 `1795512574121`（`validate-replay.ps1:52`）；反汇编侧哪些字段允许进入 ND 白名单需实测后确定，当前只允许 §5.2 的 N1–N5。
6. **hashcode 是否强制验收**：`java-mount-design.md:132,:243` 要求 hashcode 等价，但本 schema 将其列为可选字段（§2.5）。阶段 1 若要求强制比对，需在比较器中加入并升级为严格字段。
7. **采集脚本形态**：本文件只定 schema 与流程（DA1 未决项 `decision-log.md:81` 要求明确「golden 生成/比对脚本形态」）；脚本是 PowerShell 还是 Java 测试钩子命令行入口，由实现方定，但必须落测试源集、不进产品代码（`java-mount-design.md:209`）。
