# INTEGRATION-FIX.md — s14 返工记录

worktree：`D:\prog\github\ghidra-e2e-b1`（分支 `b1/multi-arch`）。
范围：仅修改
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`

## 1. 三类致命缺陷根因

1. **`decodeOne` 残缺旧版**：原 `FfiDisassemblerBackend.java:392-505` 手搓 `BatchRequest`，用 `setAtIndex` 按元素索引写字段，导致 bytes 指针被覆盖；context 写死单个 0 字；没有从 `slaPath` 正确初始化 native decoder。修复：删除整段旧实现，改为薄委派 `decodeManyImpl(buf, null, inDelaySlot, archId, slaPath, 16)`；同文件已存在修正版的 `decodeOneWithContext` / `decodeManyImpl`（字节偏移写字段、支持 contextWords、slaPath、`maxBytes=16`）。
2. **`slaPath` 传 null**：`SleighLanguage.parse` 原传 `null /* slaPath derived later */`，native 因空路径无法加载 `.sla`，FFI 100% fallback。修复：在 `private boolean ffiEnabled` 旁新增 `private String slaPath`，在 `initialize` 拿到 `SleighLanguageFile langFile` 后立即捕获 `langFile.getSlaFile().getAbsolutePath()`（null 安全），parse 的 FFI 调用传该字段。
3. **context 写死 0 字**：`decodeOne(buf, context, ...)` 的 legacy 入口忽略 `ProcessorContext`，x86-32 被当作 16-bit 默认解码（DA13 已证实）。修复：在 `SleighLanguage` 新增 `exportContextWords(Address, ProcessorContext, boolean)`，算法与 `DisasmOracleCaptureScript.exportContextWords(Address)` / `ContextCache.getWords` 一致：取 `getContextBaseRegister()`，`pc.getRegisterValue(base, addr)`（地址作用域重载不可见时反射调用，再回退 `getRegisterValue(base)`），`getUnsignedValueIgnoreMask()`，按 `context_size=(base.getMinimumByteSize()+3)/4` 大端拆 uint32 words（示例 x86 首字 `0x05000000`）。FFI dispatch 改调 `ffiBackend.decodeOneWithContext(buf, words, inDelaySlot, archId, slaPath)`。
4. **fallThrough 误判**：原 `applyFfiFields` 无条件要求 `r.fallThrough == r.address + r.length`，非 ram 空间或 NO_ADDRESS 会误 fallback。修复：仅当 `r.fallThrough > 0 && r.address > 0` 时校验差值，其余跳过，交给 Java `cacheInfo` 复核。

## 2. 修复后的调用链

`SleighLanguage.parse`
→ `exportContextWords(addr, context, inDelaySlot)`（同一 `ProcessorContext`，真实 base-register words）
→ `FfiDisassemblerBackend.decodeOneWithContext(buf, words, inDelaySlot, archId, slaPath)`
→ `decodeManyImpl(buf, words, inDelaySlot, archId, slaPath, 16)`
→ native `ghidra_disasm_batch_decode`（真实 `slaPath` + 真实 context words，按字节偏移写 `BatchRequest` 字段）

## 3. javac 验收

配方：主仓库 `D:\prog\github\ghidra` 各模块 `build/classes/java/main` + `build/dist/.../Ghidra/*/lib` 与 flatRepo jars（共 261 项 classpath），`-proc:none`。

```
javac -proc:none -cp <261 entries> -d <out> SleighLanguage.java FfiDisassemblerBackend.java
EXIT=0
```

首次编译因 `ProcessorContext` 接口没有 `getRegisterValue(Register, Address)` 重载失败（2 errors）；已改为反射优先调用地址作用域重载、接口方法回退，第二次编译 EXIT=0。

## 4. 遗留风险

- 未跑 headless（协调者验收）；正确性依据 javac 与 oracle hook 已验证算法的一致性。
- `decodeManyImpl` 仍假设单段连续内存；超长指令超过 16 字节窗口时需后续扩展 `maxBytes`。
- 灰度开关 `ghidra.disassembly.ffiBackend.enabled` 默认 false，且 archList 为空即全关；本次不改开关策略。
- `applyFfiFields` 仍是校验闸门 + Java `cacheInfo` 落地的等价实现，未真正写入 native 字段到 `SleighInstructionPrototype`（受既有写范围约束）。
- 若某个 `ProcessorContext` 实现完全不暴露 base context 值，仍会退化为单个 0 word；此时 FFI 可能错误解码，但 Java cacheInfo 的字段校验会阻止错误 proto 进入缓存。
