# Java 侧 FFM 挂载（Wave 3 / s7-java-ffi2）

本目录是 **Ghidra 反汇编 FFI 改造 Wave 3** 中 Java 侧的交付物，只包含「待集成源码副本 + 补丁说明 + 设计说明」，**不改任何产品代码**。

## 文件清单

| 文件 | 作用 |
|---|---|
| `FfiDisassemblerBackend.java` | FFM 后端实现（源码副本，待集成进 `ghidra.app.plugin.processors.sleigh` 包）。Java 25 FFM（JEP 454）后端，封装 5 个 `extern "C"` downcall、`decodeOne`、context delta / pcode 读取、幂等 shutdown。 |
| `SleighLanguage.patch.md` | 真实 `SleighLanguage.java` 的补丁说明（精确到行号，不直接改产品代码）。 |
| `README.md` | 本文件：设计要点、FunctionDescriptor 表、ABI 对照、已知简化、集成步骤、未决问题。 |

## 状态

- [x] 后端实现写完（`FfiDisassemblerBackend.java`）
- [x] 补丁说明写完（`SleighLanguage.patch.md`）
- [x] README 写完（ABI 对照 + 未决）

## 1. FFM FunctionDescriptor 表（5 个签名 ↔ batch-abi-freeze.md §4.1 对照）

加载链：`SymbolLookup.libraryLookup(dllPath, arena)` → `lib.find("ghidra_disasm_*")` → `Linker.nativeLinker().downcallHandle(...)`。**无需 JVM flag**（仅一条「restricted method / 未来版本将阻断」warning）；**必须显式 `libraryLookup`**（`defaultLookup()` 在 Windows 查不到 `kernel32`）。

| # | Java MethodHandle 字段 | C 符号（batch-abi-freeze.md §4.1） | C 返回类型 | Java `FunctionDescriptor`（逐字符对齐） | Java 调用约定 |
|---|---|---|---|---|---|
| 1 | `init` | `int ghidra_disasm_init(int argc, char **argv, GhidraDisasmSession **out_session)` | `int` | `FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS)` | `invoke(0, MemorySegment.NULL, outSession)` |
| 2 | `batchDecode` | `int ghidra_disasm_batch_decode(GhidraDisasmSession*, const BatchRequest*, DecodedInstruction**, uint4*)` | `int` | `FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS)` | `invoke(session, request, outResults, outCount)` |
| 3 | `batchFree` | `void ghidra_disasm_batch_free(GhidraDisasmSession*, DecodedInstruction*)` | `void` | `FunctionDescriptor.ofVoid(ADDRESS, ADDRESS)` | `invoke(session, resultsBase)` |
| 4 | `shutdown` | `void ghidra_disasm_shutdown(GhidraDisasmSession*)` | `void` | `FunctionDescriptor.ofVoid(ADDRESS)` | `invoke(session)` |
| 5 | `lastError` | `const char *ghidra_disasm_last_error(GhidraDisasmSession*)` | `const char*` | `FunctionDescriptor.of(ADDRESS)` | `invoke(session)` → `getString(0)` |

### 1.1 结构体指针 / 标量参数口径（Windows x64 ABI）

- 所有**结构体指针**（`const BatchRequest*`、`DecodedInstruction**`、`uint4*`）用 `ValueLayout.ADDRESS` 作为参数类型。
- 标量 `int`（`argc`、返回码、`uint4` 内容）用 `ValueLayout.JAVA_INT`；`uintb` / `size_t` 用 `ValueLayout.JAVA_LONG`（64-bit）。
- `ghidra_disasm_last_error` 返回 `const char*` → `ValueLayout.ADDRESS` 返回类型，调用后须 `.reinterpret(N).getString(0)` 转 C 字符串。
- `ghidra_disasm_init` 的 `out_session` 是 `GhidraDisasmSession**`，先 `arena.allocate(ADDRESS)` 清零（`*out_session = NULL`），调用后 `get(ADDRESS, 0)` 取回不透明句柄。
- session 句柄是 opaque `MemorySegment`，不解析内部布局；`batch_free` 后 Java 不再持有任何 native 输出指针。

## 2. 灰度开关与加载时机

### 2.1 系统属性（java-mount-design.md §3.2）

| 属性 key（常量） | 读取 | 语义 | 默认 |
|---|---|---|---|
| `ghidra.disassembly.ffiBackend.enabled`（`ENABLE_PROP`） | `Boolean.getBoolean` | 总开关；`false` 即全 Java | `false`（灰度期） |
| `ghidra.disassembly.ffiBackend.archList`（`ARCH_LIST_PROP`） | `System.getProperty` | 逗号分隔 `LANG:ENDIAN:SIZE:VAR` 白名单 | 空 = 不启用 |
| `ghidra.disassembly.ffiBackend.dll`（`DLL_PATH_PROP`） | `System.getProperty` | `Application.getOSFile` 失败时的绝对路径兜底 | 空 |

### 2.2 加载时机（java-mount-design.md §3.1）

- `FfiDisassemblerBackend.load(null)` 在 `SleighLanguage` **构造期**调用（不是首次 parse 懒加载），避免一次性成本压在热路径。
- `load` 永不抛异常：开关关 / 库缺失 / 符号缺失 / `init` 返回非 0 时，只置 `available=false` + 记录 `lastError`，构造照常完成，走 Java fallback。
- `SleighLanguage` 多实例（每 Program / 每 Language）共享单例后端：native 侧按 `languageId` 缓存 `LanguageRuntime`（`Sleigh` + `ContextInternal` + 解码表），避免重复装载约 150 个 `.sla`。
- **线程约束**：单 session 不保证可重入（`batch-abi-freeze.md` §5.3）。首版「每语言一 session + 锁」；`SleighLanguage.parse` 同步路径内串行调用。
- **shutdown 幂等**：JVM shutdown hook 内调 `shutdown(session)`；`AtomicBoolean shutDown` 保证多次调用安全；对已释放句柄返回成功。

## 3. struct 内存布局须与 C++ 端逐字段对齐

后端源码中的 `StructLayout` / 偏移常量是**显式假设**，C++ 端落地后必须逐字段复核（见源码 `FfiDisassemblerBackend.java` 注释）。关键对齐点：

### 3.1 BatchRequest（batch-abi-freeze.md §2.1，11 字段）

| 偏移 | 类型 | 字段 | Java 写法 |
|---|---|---|---|
| 0 | `uint4` | `address_space_id`（0=ram） | `JAVA_INT` |
| 8 | `uintb` | `start`（含） | `JAVA_LONG` |
| 16 | `uintb` | `end`（不含） | `JAVA_LONG` |
| 24 | `const char*` | `arch_id`（NUL 结尾） | `ADDRESS` → `allocateFrom` |
| 32 | `const char*` | `sla_path` | `ADDRESS` → `allocateFrom` |
| 40 | `const uint8_t*` | `bytes` | `ADDRESS` |
| 48 | `size_t` | `bytes_len` | `JAVA_LONG` |
| 56 | `uintb` | `bytes_base_addr` | `JAVA_LONG` |
| 64 | `const uint4*` | `initial_context_words` | `ADDRESS` |
| 72 | `uint4` | `context_word_count` | `JAVA_INT` |
| 76 | `uint4` | `flags`（bit0=inDelaySlot） | `JAVA_INT` |

> 注意：x64 自然对齐下 `uint4 address_space_id` 后会插 4 字节 padding 到 `start`（8 字节对齐）。源码 `BATCH_REQUEST` 布局假设此 padding 存在；C++ 端若用 `#pragma pack` 须同步。

### 3.2 DecodedInstruction（batch-abi-freeze.md §3.1，12 字段 + 3 子数组）

固定前缀 96 字节（与 `docs/disassembly/impl/cpp-dll/ghidra_disasm.h` 的 `sizeof(DecodedInstruction)` 一致；对齐 padding 已列在字段间），子数组指针 + count 内联：

| 偏移 | 类型 | 字段 |
|---|---|---|
| 0 | `uintb` | `address` |
| 8 | `uint4` | `length` |
| 12 | — | padding (4) |
| 16 | `const char*` | `mnemonic` |
| 24 | `uint4` | `flow_type` |
| 28 | — | padding (4) |
| 32 | `const uintb*` | `flows` |
| 40 | `uint4` | `flow_count` |
| 44 | `uint4` | `delay_slot_byte_count` |
| 48 | `uint4` | `delay_slot_depth` |
| 52 | `uint1` | `has_delay_slots` |
| 53 | `uint1` | `is_in_delay_slot` |
| 54 | — | padding (2) |
| 56 | `uintb` | `fall_through`（= address+length） |
| 64 | `const PcodeOpRawFlat*` | `pcode_ops` |
| 72 | `uint4` | `pcode_count` |
| 76 | — | padding (4) |
| 80 | `const ContextDelta*` | `context_deltas` |
| 88 | `uint4` | `context_delta_count` |
| 92 | `uint4` | `status`（0=OK/1=Unknown/2=Insufficient/3=NestedDelaySlot/4=Other） |

### 3.3 ContextDelta（batch-abi-freeze.md §3.3，五元组 28 字节）

| 偏移 | 类型 | 字段 |
|---|---|---|
| 0 | `uint4` | `addr_space`（+4 pad） |
| 8 | `uintb` | `addr_offset` |
| 16 | `uint4` | `num` |
| 20 | `uint4` | `mask` |
| 24 | `uint4` | `value`（= `ctx[num] & mask`） |

### 3.4 PcodeOpRawFlat / VarnodeFlat（batch-abi-freeze.md §3.2）

- `PcodeOpRawFlat`：48 字节；`opcode`(0,4) `seq_offset`(8,8) `seq_index`(16,4) `output`(24,8=ptr) `inputs_count`(32,4) `inputs`(40,8=ptr)。
- `VarnodeFlat`：24 字节；`space_id`(0,4) `offset`(8,8) `size`(16,4)。

### 3.5 内存所有权（batch-abi-freeze.md §4.3）

| 内存 | 分配方 | 释放方 |
|---|---|---|
| `bytes` / `initial_context_words` / `arch_id` / `sla_path` | Java（arena） | Java（arena 生命周期） |
| `out_results` 输出块（含子数组） | native（`batch_decode`） | native（`batch_free`） |
| `last_error` 字符串 | native（session 内） | `shutdown` 时随 session 释放 |
| `GhidraDisasmSession` | `init` | `shutdown` |

## 4. 已知简化（首版 TODO）

| 项 | 现状 | 后续 |
|---|---|---|
| **struct 布局** | 偏移常量已按已落地的 `docs/disassembly/impl/cpp-dll/ghidra_disasm.h` 对齐（`BATCH_REQUEST` 80B、`DecodedInstruction` 96B、`CD` 28B、`PO` 48B、`VN` 24B） | 后续若 C++ 端改动头文件须同步 `BATCH_REQUEST` / `DI_*` / `CD_*` / `PO_*` / `VN_*` |
| **跨 block 切批** | `decodeOne` 只处理单一连续区间（`buf.getLength()` 起连续字节） | 用 `program.getMemory().getBlocks()` 求交，按 block 切批、按地址升序拼接、context 串行传递（java-mount-design.md §5.1） |
| **context words** | 首版传单个 `context_word_count=1`、值 0 的占位 | 按 `.sla` 期望维度（context 寄存器总位数 / 32 向上取整）打包 `ProcessorContext` words（`ContextCache.java:25-83`） |
| **over-read** | `OVER_READ_BYTES=16` 已声明但首版 `decodeOne` 未按 `bytes_len = end-start+16` 扩张快照（按 buf 长度拷贝） | 按 §2.3 扩张 + 0 填充 |
| **hashcode 等价** | FFI 只提供字段值；hashcode 仍由 Java `new SleighInstructionPrototype` + `cacheInfo` 计算 | 保留 Java 构造（见 patch §4）使 hash 天然一致；彻底绕过 Java 构造须列入强制验收 |
| **单条 fallback** | `decodeOne` 返回 `status≠0` 时仍回带结果，由上层判定是否回退 | 上层对 `status=1/3` 逐条 fallback 到 Java `parse(..., true)`（java-mount-design.md §6.2） |

## 5. delay-slot 覆盖（java-mount-design.md §6 / batch-abi-freeze.md §6）

- `flags.bit0 = inDelaySlot` 随 BatchRequest 传入，native 按 delay-slot 上下文解码并填 `delay_slot_byte_count` / `delay_slot_depth` / `has_delay_slots` / `is_in_delay_slot`。
- 嵌套延迟槽返回 `status=3`（NestedDelaySlot），未知指令返回 `status=1`（UnknownInstruction）；Java 侧**仅对这些条目**回退 `parse(..., true)`，同批其余结果保留。
- 7 处 `inDelaySlot=true` 调用点（grep 核实）：`Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`。
- 4 处 `inDelaySlot=false` 调用点：`Disassembler.java:1132`、`ReDisassembler.java:255`、`AssemblyBuffer.java:193`、`AbstractAssemblyTreeResolver.java:266`。

## 6. 集成步骤（后续集成任务）

本目录**只出 patch 说明**，不直接改产品代码。集成任务按下列顺序把 patch 应用到 `Ghidra/**`：

1. 将 `FfiDisassemblerBackend.java` 移入 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/`，包名保持 `ghidra.app.plugin.processors.sleigh`。
2. 按 `SleighLanguage.patch.md` 修改 `SleighLanguage.java`：
   - 类字段区（:110-114 附近）加 `private FfiDisassemblerBackend ffiBackend;` + `private boolean ffiEnabled;`。
   - 构造函数（:113 之后）调 `FfiDisassemblerBackend.load(null)`，按 `getLanguageID()` 匹配白名单，置 `ffiEnabled`。
   - `parse`（:381 对齐检查之后、:391 `new SleighInstructionPrototype` 之前）插入 FFI 分派；FFI 成功复用 :397-400 的 `computeIfAbsent`/`cacheInfo` 与 :411-412 的 `getParserContext`/`applyCommits`。
   - :391-392 与 :397-400 **原样保留**（保证 hashcode 天然一致，§4.2）。
3. 构建 `ghidra_disasm.dll`（C++ 侧），放到 `Application.getOSFile("ghidra_disasm.dll")` 能定位的路径，或用 `-Dghidra.disassembly.ffiBackend.dll=<绝对路径>` 兜底。
4. 灰度验证：`-Dghidra.disassembly.ffiBackend.enabled=true` + `archList` 填 1~2 个架构；跑 §7.3 验收（同输入 FFI 开/关 proto 全字段一致、缓存命中一致、19 处调用点零改动、异常原子性）。

## 7. 未决问题

- **D1 p-code 是否首版纳入**：当前源码**已纳入**（读 `pcode_ops`）；若决策板改「不纳入」，需置 `pcode_count=0` 并对 `getPcode` 走 Java fallback（java-mount-design.md §7 D1）。
- **D2 delay-slot 是否走 FFI**：当前源码**走 FFI + 逐条 fallback**；若改「不纳入」，`flags.bit0=1` 的 7 处调用点不走 FFI（java-mount-design.md §6.4）。
- **D3 hashCode 等价验证方法**：当前保留 Java 构造；彻底绕过须列强制验收（java-mount-design.md §7.3）。
- **D4 batch 窗口 / over-read**：`MAX_INSN_PER_BATCH=4096`、`OVER_READ_BYTES=16` 为建议值，需按 x86-64/ARM golden 调参。
- **D5 系统属性键名**：采用 §2.1 命名，进入实现前锁定。
- **D6 `batch_free` 是否独立入口**：当前**保留**为独立入口（§4.1 共 5 函数）；若决策板要求严格 4 入口，可合并进下一次 `batch_decode`（复用输出缓冲）。
- **D7 单例 session 加锁 vs 每线程 session**：首版「每语言一 session + 锁」，实测后再定。
- **DLL 加载**：`Application.getOSFile` 失败时用 `-D...dll` 绝对路径兜底；`defaultLookup()` 在 Windows 查不到 `kernel32`（da7 实测），仅作最后兜底。
- **`--enable-native-access=ALL-UNNAMED`**：首版可不用（只 warning）；是否写进 `analyzeHeadless.bat` vmargs 待定（da7 未决项②）。
- **`DllMain`**：建议最小化（不做任何工作，仅 `TRUE` 返回）；da7 未决项①。