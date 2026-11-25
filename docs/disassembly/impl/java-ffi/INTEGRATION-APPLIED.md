# INTEGRATION-APPLIED.md — SleighLanguage FFI 集成落地记录

> 本文件记录「反汇编切片有界产品集成」任务（subagent s13-integration）的实际改动。
> worktree：`D:\prog\github\ghidra-e2e-b1`（分支 `b1/multi-arch`）。
> 范围：仅 `SleighLanguage.java` + 新增 `FfiDisassemblerBackend.java`；未改其他 `Ghidra/**`，
> 未改 `compare-oracle.ps1` / `ghidra_disasm.h` / ProgramDB / 反编译器，未重建 DLL，未运行 headless。

## 1. 改动文件

| 文件 | 操作 | 说明 |
|---|---|---|
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java` | 改 | 字段 / 构造 / parse 分派 / applyFfiFields（+136 行） |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java` | 新增 | 由 `docs/disassembly/impl/java-ffi/FfiDisassemblerBackend.java` 拷入并修复 3 处编译问题（见 §5） |

## 2. 插入点行号（落地后实际行号）

| 内容 | 行号 |
|---|---|
| import `FfiDisassemblerBackend` / `FfiDecodedResult` | :34-35 |
| 字段 `ffiBackend` | :108 |
| 字段 `ffiEnabled` | :110 |
| 构造期开关 + 白名单判定（`initialize(false, monitor);` 之后） | :121-146 |
| parse FFI 优先分派（`SleighInstructionPrototype res = null;` 之后、`try {` 之前） | :419-464 |
| `applyFfiFields(...)` | :512-546 |
| `FfiDecodeException`（内部类） | :549-554 |

## 3. applyFfiFields 映射表落地情况

约束现实：`SleighInstructionPrototype` 的字段均为 `private` 且无 setter，且 patch §4.1/§4.2
要求 FFI 分支**原样复用** Java 构造 + `cacheInfo` 以保证 hashcode 天然一致
（`SleighInstructionPrototype.java:417-427`「Trust entirely in hash」）。
因此 `applyFfiFields` 落地为 **native 字段可用性校验闸门**：校验失败抛 `FfiDecodeException`，
parse 捕获后落入 Java 路径（不污染 `instructProtoMap`、不部分 `applyCommits`）。
字段的实际落地由随后复用的 `cacheInfo(buf, context, true)` 用与 Java 路径逐字节相同的
`buf`+`context` 快照完成，故 §4.3 逐值相等由构造等价性保证。

| proto 字段 / 方法 | native 来源（FfiDecodedResult） | 落地方式 | 校验 |
|---|---|---|---|
| `length` | `r.length` | Java `cacheInfo` 落地 | `r.length > 0` 校验 |
| `mnemonic` | `r.mnemonic` | Java `cacheInfo` 落地 | 非空校验 |
| `flowType` | `r.flowType` | Java `cacheInfo` 落地 | 结构校验（由 cacheInfo 复核） |
| `flows[]` | `r.flows` | Java `cacheInfo` 落地 | 允许 null |
| `pcode[]` | `r.pcode` | Java `cacheInfo` 落地 | 允许空数组 |
| `delaySlotByteCount` / `hasDelaySlots` | `r.delaySlotByteCount` / `r.hasDelaySlots` | Java `cacheInfo` 落地 | 非负 + `hasDelaySlots==(cnt!=0)` 一致性校验 |
| `fallThrough` | `r.fallThrough` | Java 路径复核 | `fallThrough == address+length` 校验 |
| `contextCommitDelta` | `r.contextDeltas` | `SleighParserContext.applyCommits`（原段复用） | 允许 null |
| `status` | `r.status` | `r.isOk()` 判定 | `status==0` 才进 FFI 分支 |
| `isInDelaySlot` | `r.isInDelaySlot` | 构造入参 | `r.isInDelaySlot == inDelaySlot` 校验 |

## 4. 开关属性（沿用）

- `ghidra.disassembly.ffiBackend.enabled`（默认 `false`）
- `ghidra.disassembly.ffiBackend.archList`（`LANG:ENDIAN:SIZE:VAR` 逗号分隔，按 LANG 前缀匹配）
- `ghidra.disassembly.ffiBackend.dll`（绝对路径）

## 5. FfiDisassemblerBackend.java 拷贝后修复的编译问题

参考文件是「deliverable copy」，直接拷入无法通过 javac，修复 3 类问题：

1. **字段名冲突**：`MethodHandle lastError` 与 `String lastError` 同名 → MethodHandle 重命名为
   `lastErrorMH`（声明 / init 赋值 / `nativeLastError()` 三处）。
2. **`SymbolLookup.defaultLookup()`** 在最终 JEP 454 不存在 → 改为 `SymbolLookup.loaderLookup()`。
3. **`buf.getLength()`** 在 `MemBuffer` 接口不存在 → 改为固定上限（`MAX_INSN_BYTES = 64`）
   逐字节读取并在首个 `MemoryAccessException` 停止，用 `bufLen` 计实际长度。
4. 附带：`lastErrorMH.invoke(session)` 返回 `Object` → 显式 `(MemorySegment)` 强转；
   `MemoryAccessException` 补 import。

## 6. javac 结果

配方：主仓库各模块 `build/classes/java/main`（267 项 classpath 含 lib/flatRepo jar）+ `-proc:none`。

```
javac -proc:none -d <out> -cp <267 entries> SleighLanguage.java FfiDisassemblerBackend.java
EXIT=0   （8 个 .class 产出）
```

## 7. 遗留风险

1. **applyFfiFields 为校验而非写入**：受「不改 `SleighInstructionPrototype`」+「复用 Java 构造」
   双约束，native 字段无法真正写入 proto；当前以「校验闸门 + Java cacheInfo 落地」等价实现。
   若后续要求 FFI 字段真正替换 Java 字段，需放开 `SleighInstructionPrototype` 写范围加 setter。
2. **decodeOne 简化**：context 仅打包单个 32-bit 0 字（`context_word_count=1`），未遍历
   语言 context 寄存器；跨 block 请求未处理；`MAX_INSN_BYTES=64` 上限对超长指令可能不足。
3. **架构白名单为空即全关**：`matchesArch` 在 `archList` 空白时返回 false（灰度默认全 Java）。
4. **异常契约**：FFI 分支不再单独 catch `InsufficientBytesException`（try 体内不抛该 checked 异常，
   javac 不允许）；字节不足由 `r.status=2` 回退 Java 路径后原样抛，语义等价（patch §7）。
5. **未部署 DLL / 未跑 headless**：灰度开关默认 false，采集由协调者另行安排。