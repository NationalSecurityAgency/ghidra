# 独立代码评审：Ghidra 反汇编块 FFI 实现（路线3 第②步）

- 评审者：rev-disasm（独立评审者，未参与实现）
- 评审日期：2026-11-25
- 评审方式：只读静态评审（不跑 headless、不重建、不改代码）
- 评审对象：见 §0

## §0 评审范围与方法

### 0.1 评审对象（实际行数，与任务书标注的差异已核实）

| # | 文件 | 任务书标注 | 实际 | 备注 |
|---|---|---|---|---|
| 1 | `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc` | 668 | **729** | 行数不符，已按 729 行全量读 |
| 2 | `docs/disassembly/impl/cpp-dll/ghidra_disasm.h` | 99 | **117** | 行数不符 |
| 3 | `docs/disassembly/impl/cpp-dll/build.bat` | 88 | **101** | 行数不符 |
| 4 | `docs/disassembly/tools/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java` | 674 | **744** | 行数不符 |
| 5 | `docs/disassembly/tools/DisasmOracleCaptureScript.java` | 517 | **564** | 行数不符（E2E-VALIDATION.md:80 也写 446 行，三处互不一致） |
| 6 | `docs/disassembly/tools/compare-oracle.ps1` | 617 | **684** | 行数不符 |
| 7 | `docs/disassembly/design/batch-abi-freeze.md` | 180 | 253+ | 行数不符 |
| 8 | `docs/disassembly/E2E-VALIDATION.md` | 76 | **102** | 行数不符 |

> 任务书给出的行数系统性偏小（约 -10%~-15%），说明任务书依据的是旧版本快照。**评审以磁盘实际内容为准**。

### 0.2 方法

- 只读静态评审；未运行 headless、未重建 DLL、未修改任何被评审文件。
- 逐行通读 5 个实现文件 + 2 个契约/结论文件；对 Java 副本与 worktree 原件做 SHA-256 比对。
- 手工核算 x64 MSVC 下的 struct 布局与 Java `StructLayout` 偏移（逐字段）。
- 所有结论给出 `file:line` 证据；无法证实的以「未验证」标注，不臆断。

### 0.3 已执行的机械校验

- `FfiDisassemblerBackend.java` 副本 vs worktree 原件：
  SHA-256 均为 `32315E94…6495`，**744 行逐字节一致，无漂移**（E 维度该项通过）。
- struct 尺寸手工核算（x64，MSVC 默认 8 字节对齐）：
  `BatchRequest`=4+4+8+8+8+8+8+8+8+8+4+4=**80** ✅
  `DecodedInstruction`=**96** ✅（0/8/16/24/32/40/44/48/52/53/56/64/72/80/88/92）
  `VarnodeFlat`=4+4+8+4+4=**24** ✅
  `PcodeOpRawFlat`=4+4+8+4+4+8+4+4+8=**48** ✅
  `ContextDelta`=4+4+8+4+4+4=**28** ✅
  与 `.h` 及 Java 常量 `PO_BYTES=48 / VN_BYTES=24 / CD_BYTES=28` 全部吻合。
- Java `BATCH_REQUEST` 各字段字节偏移核算：context_word_count@72、flags@76，与 C++ 一致 ✅
- Java `readDecodedInstruction` 全部 `getAtIndex(layout, OFF/size)` 索引换算逐项核对，**无错位** ✅
  （含 `DI_HAS_DS_OFF=52`/`DI_IS_IN_DS_OFF=53` 用 `JAVA_BYTE` 直接按字节索引）

## §1 结论

**有条件 GO（Conditional GO）** —— 架构链路与 ABI 布局正确、无阻断级内存安全缺陷，但存在 1 处会静默丢弃数据的高危缺陷（多 flow 指令）、1 处并发/生命周期高危隐患，且「8/8 PASS」的前提不成立（参考文档最新结论是 7/8）。修复 §5 的 P1/P2 项后可转 GO。

## §2 缺陷清单

### 阻断（Blocker）

**无。** 未发现必然崩溃、必然越界写、或 ABI 不兼容的缺陷。

### 高（High）

**H-1　多 flow 指令的 flows 数组被静默截断（缺 `reinterpret`）**
- 证据：`docs/disassembly/tools/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java:541-545`
  ```java
  MemorySegment flowsPtr = di.getAtIndex(ValueLayout.ADDRESS, DI_FLOWS_OFF / 8);
  if (flowCount > 0 && flowsPtr != null && !flowsPtr.equals(MemorySegment.NULL)) {
      for (int i = 0; i < flowCount; i++) {
          flows.add(flowsPtr.getAtIndex(ValueLayout.JAVA_LONG, i));   // ← 越界
      }
  }
  ```
- 问题：`MemorySegment.getAtIndex(layout, i)` 返回的是**长度 = layout.byteSize()（此处 8 字节）的受限段**，不是原缓冲区视图。因此 `i=0` 成功、`i>=1` 抛 `IndexOutOfBoundsException`，被外层 `catch (Throwable ignore)`（:548）吞掉。
- 对比：同文件 pcode(:558)、inputs(:570)、deltas(:604) **都调用了 `reinterpret(...)`**，唯独 flows 漏了 —— 属遗漏而非设计。
- 影响：任何 `flow_count >= 2` 的指令（条件跳转、跳转表、`CALL`+fall-through 组合）只会保留第 1 个 flow，且**不报错、不计入 lastError**。这是「静默错误」，比崩溃更危险。
- 建议：`flowsPtr.reinterpret(flowCount * 8)` 后再 `getAtIndex`；并把 `catch (Throwable ignore)` 改为至少 `lastError += ...`，禁止静默吞异常。

**H-2　session 与 SnapshotLoadImage 无任何并发保护，且 batch 间共享可变快照**
- 证据：`ghidra_disasm_shim.cc:374-377`（`GhidraDisasmSession` 无锁）、`:506-507`（`rt->loader->setSnapshot(...)` 原地改快照）、`:449`（`s->runtimes[key] = rt` 无锁写 map）。
- 问题：同一 session 上两个线程同时 `batch_decode` → (a) `std::map` 并发插入/查找为 UB；(b) 两个 batch 互相覆盖 `data_/base_/len_`，后写入者胜出，前一个 batch 读到错快照；(c) `rt->context` 的 change point 并发累积。
- 影响：FFI 后端在 `SleighLanguage.parse` 下可能被并发调用（多线程反汇编/并行插件），属**难以复现的内存/数据竞争**。
- 建议：给 session 加 `std::mutex`，`batch_decode` 全程持锁；或在 Java 侧保证单线程（当前代码无此保证，:74 `Arena.ofShared()` 反而暗示可跨线程）。

**H-3　`ghidra_disasm_batch_decode` 存在 C++ 异常穿越 `extern "C"` 的路径**
- 证据：`ghidra_disasm_shim.cc:529` `std::vector<InstrTmp> decoded;`、`:602` `decoded.push_back(it);`、`:198/:239` `in->vpool.push_back(vf);`、`:241` `in->ops.push_back(op);` —— 均**不在任何 try/catch 内**。
- 问题：`push_back` 抛 `std::bad_alloc`（或 `std::length_error`）时会穿过 `extern "C"` 边界 → 未定义行为（MSVC 下通常 `std::terminate`）。
- 影响：超大 batch / 内存紧张时进程直接终止，且 `last_error` 为空，Java 侧只能看到 JVM 崩溃。
- 建议：在 `ghidra_disasm_batch_decode` 函数体外层加 `try { ... } catch (const std::exception& e) { set_error(...); return 1; } catch (...) { ... }`。

**H-4　「8/8 PASS」不成立：参考文档最新结论是 7/8 PASS + 1 FAIL**
- 证据：`docs/disassembly/E2E-VALIDATION.md:5`（「最终复验 **7/8 PASS、1/8 FAIL**」）、`:96`（「PASS=7 FAIL=1 ERR=0 TOTAL=8」）、`:98`（唯一 FAIL 在 `0x401013`，`pcode[0] op=2(LOAD)` golden `in=(const,0x1a1,8)` vs candidate `in=(const,0x1a1,4)`）。
- 问题：任务书以「8/8 PASS 是否可信」提问，但仓库内**不存在 8/8 PASS 的记录**；若上游声称 8/8，则该声称与文档冲突，需给出 `e2e-out8` 类产物与日志方可采信。
- 影响：评审基线错误会导致「已达标」的误判。
- 建议：以 7/8 为当前事实基线；补齐第 8 个样本的证据后再谈 8/8。

### 中（Medium）

**M-1　`shim_spacebase_const_size` 的 RET/RETF 判定与注释自相矛盾，且大小写/变体不全**
- 证据：`ghidra_disasm_shim.cc:162-171`
  ```cpp
  if (opc != CPUI_LOAD || in == nullptr) return 4;
  const std::string& m = in->mnemonic;
  if (m.compare(0, 3, "RET") != 0) return 4;
  if (m.size() > 3 && m[3] != ' ' && m[3] != '\t') return 4;
  return raw_size;
  ```
- 问题：(a) 注释 `:165` 写「RET/RETF-with-immediate 保持指针大小 8」，但 `RETF`/`RETN` 因 `m[3]=='F'/'N'` 直接 `return 4`，与注释相反；(b) `m.compare(0,3,"RET")` **大小写敏感**，`ret`/`Ret` 不命中；(c) 不识别 `IRET`/`IRETD`/`IRETQ`、`RET F`/`RETF` 等变体；(d) 前导空格（`m[0]==' '`）不命中；(e) `m.size()==3`（裸 `RET`）会 `return raw_size`，而裸 RET 在 x86-64 同样弹 8 字节返回地址 —— 恰好对，但属巧合而非判定。
- 影响：这正是 E2E 唯一 FAIL（`0x401013`）的根因；当前实现只是把 4 改成「有条件 8」，并未真正复刻 Java `PcodeEmit.java:528/562` 的语义。
- 建议：改为按「该 LOAD 的 spacebase 常量是否由返回地址产生」判定（例如在 `BatchPcodeEmit::dump` 里看 `vars[0].offset` 是否等于 `inst_next` 附近的返回地址），或直接对齐 Java 的 `PcodeEmit` 源码条件，不要用助记符字符串猜测。

**M-2　`flow_target_from_varnode` 的「相对/绝对」判别实际恒为绝对，相对分支为死代码**
- 证据：`ghidra_disasm_shim.cc:318-324`
  ```cpp
  const uintb delta = (off > next) ? (off - next) : (next - off);
  if (dst.space_id == IPTR_CONSTANT) {
    if (delta < 0x80000000ULL) { out_target = off; return true; }   // 恒真
    if (off < 0x80000000ULL)   { out_target = next + off; ... }
  ```
- 问题：任何现实地址下 `delta < 0x80000000` 恒成立 → 永远返回 `off` 本身；`:321-322` 两支不可达。注释 `:316-317` 声称「prefer absolute when the delta fits in 31 bits」，但该条件对**相对位移**（小数值）同样成立，逻辑写反。
- 影响：x86 上 SLEIGH 恰好发射绝对常量所以 E2E 通过；一旦换用发射相对位移的 SLEIGH（ARM/其它 .sla），所有相对跳转目标会变成小整数（如 `0x5`），flows 全错且不报错。
- 建议：用「`off` 是否落在 `[base_, base_+len_)` 快照区间内」作为绝对/相对判据，或让 C++ 侧直接复用 Java `getFlows()` 的 `inst_next + displacement` 语义。

**M-3　context change point 跨 batch 累积，永不清理**
- 证据：`ghidra_disasm_shim.cc:355-356` 注释自认「Context change points may accumulate across batches; ... known limitation」；`:511-520` 每次 batch 都在 `start_addr` 处 `setContextChangePoint`。
- 问题：`ContextInternal` 的 change point 列表单调增长；同一地址反复 set 会叠加。长会话（多次 parse）下内存增长 + 上下文可能被历史点污染。
- 影响：长时间运行的 GUI 会话中行为不可预测（属慢性泄漏 + 潜在错解）。
- 建议：batch 开始时清空该地址的 change point（`ContextInternal` 有 `clearChangePoint`/`restore` 类接口），或每次 batch 新建 `ContextInternal`。

**M-4　`MAX_INSN_PER_BATCH`(4096) 与「range too large」在 C++ 侧完全未实现**
- 证据：`ghidra_disasm_shim.cc:490-498` 仅校验 `end>=start`、`bytes_len>=(end-start)`、`bytes!=null`；无 4096 上限、无 64 KiB 窗口上限。契约要求见 `batch-abi-freeze.md:163`（「返回非 0 + last_error("range too large")」）、`:90`。
- 影响：超大 `[start,end)` 会让 C++ 无界 `push_back` 直到 OOM（并触发 H-3 的异常穿越）；Java 侧 `MAX_INSN_PER_BATCH` 只是事后丢弃（:471-476），**已经发生的 OOM/崩溃无法回滚**。
- 建议：C++ 侧在解码循环中计数，超过 4096 立即返回非 0 + `set_error("range too large")`。

**M-5　Java 侧 `setAtIndex` 仍在用（历史 bug 的同形写法），当前偏移正确但极易再次踩坑**
- 证据：`FfiDisassemblerBackend.java:437-447`
  ```java
  request.setAtIndex(ValueLayout.JAVA_INT, 0, 0);   // byte 0
  request.setAtIndex(ValueLayout.JAVA_LONG, 1, addrOffset);  // byte 8
  ...
  request.setAtIndex(ValueLayout.ADDRESS, 8, contextWordsSeg); // byte 64
  ```
- 问题：`setAtIndex` 的步长是**元素大小**，因此 `ADDRESS` 用索引 3/4/5/8、`JAVA_LONG` 用 1/2/6/7 时恰好等于字节偏移；但这与 `:448-449` 已改用的 `set(layout, 72/76)` 风格不一致。E2E-VALIDATION.md:22 记录的原始 bug 正是 `setAtIndex(INT, 9/10)` 把 `bytes` 指针低 32 位清零。
- 影响：当前**无 bug**，但任何人在中间插入一个 `uint4` 字段或调整顺序，都会重演「指针被 4 字节步长写坏」的崩溃，且不会有编译错误。
- 建议：全部改为 `request.set(layout, <byteOffset>, value)`，与 `:448-449` 统一。

**M-6　N4 双射校验是死代码，非双射映射可静默通过**
- 证据：`compare-oracle.ps1:214` `$isBijection = $true`、`:290-294` 返回 `IsBijection = $isBijection`，但**全函数无任何 `$isBijection = $false` 赋值**；`:215` 的 `$seenTokens` 也只写不读。
- 问题：N4 声称「biject unique offsets to T0..Tn」，实际只做了「golden 与 candidate 各自第一次出现顺序编号」。若 golden 的 2 个不同 unique offset 映射到 candidate 的**同一个** offset，编号后仍可能对齐，校验失效。
- 影响：`pcode.uniqueCount`（:460）虽作为 normalized diff 比较，但双射失败这一更强的判据从未生效 → 可能放过真实的 temp 分配差异。
- 建议：实现 `$isBijection = $false`（重复 offset 映射到不同 T 时置否），并在 `IsBijection=$false` 时判 FAIL。

**M-7　`KnownNd` 白名单把归一化差异整体降级为 KNOWN-ND，可掩盖真实差异**
- 证据：`compare-oracle.ps1:581-591`
  ```powershell
  $isKnownNd = ($KnownNd -contains $candArch)
  ... elseif ($normByInstr.ContainsKey($i)) { $st = $(if ($isKnownNd) { 'KNOWN-ND' } else { 'FAIL' }) }
  ```
- 问题：只要 `archId` 在白名单内，**所有** N1–N5 归一化差异（含 mnemonic、address、pcode 全维度）一律变 KNOWN-ND，不区分「已文档化的表示差异」与「新出现的回归」。
- 影响：白名单一旦加入某架构，该架构的 pcode 回归将永远不再 FAIL。
- 建议：KNOWN-ND 需按「字段名 + 差异内容」白名单化，而非按 archId 一刀切。

**M-8　8 样本代表性不足，且只校验 batch 的第 1 条指令**
- 证据：`DisasmOracleCaptureScript.java:60` `SNAPSHOT_LEN = 64`、`:69` `count` 默认 8、`:355-377` `sampleAddresses` 只取 `getInstructions(true)` 的前 N 条 execute 内存指令；`:154` 调 `decodeOneWithContext`（Java 侧 `:485-488` 明确「consume only the FIRST decoded instruction」）。
- 问题：(a) 全部样本来自同一程序的 `.text` 前 8 条指令 → 无 delay slot、无 64 位、无 ARM、无 unknown/insufficient、无跨 block；(b) batch 的第 2..N 条指令从未被读取，多指令 batch 的指针数组/切片逻辑**完全未被测试**。
- 影响：`8/8 PASS` 无法支撑「FFI 后端等价」的一般性结论。
- 建议：样本覆盖 x86-32/x86-64/ARM、含 delay-slot 与未知字节；并新增「读第 k 条」的批量校验模式。

**M-9　`CTXDBG` 调试输出残留**
- 证据：`DisasmOracleCaptureScript.java:460-461`
  ```java
  println("CTXDBG addr=" + addr + " value=" + value.toString(16) + " words=" + intArrayJson(words));
  ```
- 问题：每次采样都向 headless 日志打印 context 转储，属调试残留。
- 影响：日志噪声；若 context 含敏感地址信息则属信息泄漏（轻微）。
- 建议：删除，或降级为 `if (Boolean.getBoolean("ghidra.disasm.debug"))`。

### 低（Low）

**L-1　`ghidra_disasm_last_error` 的 session 参数被丢弃**
- 证据：`ghidra_disasm_shim.cc:725-729` `(void)session; return g_last_error.c_str();`，且 `:46` 为 `thread_local`。
- 问题：ABI 注释（`.h:110`）暗示 per-session，实现是 per-thread 全局；跨线程读 `last_error` 永远为空。`:43-45` 已注释承认，但未在 `.h` 标注。
- 建议：`.h` 明确「last_error 是线程局部的，跨线程不可读」。

**L-2　`nativeLastError()` / mnemonic 用固定 `reinterpret` 长度猜测**
- 证据：`FfiDisassemblerBackend.java:530` `p.reinterpret(1 << 20).getString(0)`、`:642` `p.reinterpret(4096).getString(0)`。
- 问题：长度是魔法数；若 native 返回的指针无效或字符串超长，会越界读（`getString` 遇 NUL 停，但段边界检查仍可能抛）。
- 建议：由 native 侧在 ABI 中给出长度，或统一用一个足够大的常量并注明依据。

**L-3　`build.bat` 硬编码绝对路径与 VS 版本**
- 证据：`build.bat:11` `C:\Program Files\Microsoft Visual Studio\2022\Community\...`、`:19-20` `D:\prog\github\ghidra\...`。
- 问题：不可复现构建（换机器/换盘符即失败）；`vcvars64.bat` 失败仅 `exit /b 1` 未清理。
- 建议：改为 `%VSINSTALLDIR%`/`vswhere` 探测 + 相对路径。

**L-4　`build.bat` 的 5 导出校验是「打印」而非「断言」**
- 证据：`build.bat:97-98` `dumpbin /exports ... | findstr ...` 后无 `if errorlevel 1 exit /b 1`。
- 问题：导出缺失时构建仍返回成功。
- 建议：`findstr` 后加 `if errorlevel 1 (echo [ERROR] missing export & exit /b 1)`。

**L-5　`DecodedInstruction.fall_through` 在 status≠0 分支被设为 `addr`（非 `addr+len`）**
- 证据：`ghidra_disasm_shim.cc:558`（status=4 异常）、`:568`（status=1 len=0）。
- 问题：契约（`.h:82`）写 `fall_through = address + length`；`length=0` 时二者相等，但 status=2 分支 `:577` 用 `addr+len`、status=4 用 `addr+len`，**不一致**（`:558` 用 `addr`）。
- 影响：`compare-oracle.ps1:332-351` 有 `fallThrough==address+length` 严格不变量校验，status=4 且 len>0 时会自相矛盾（当前 `:558` 分支 len=0 所以侥幸通过）。
- 建议：统一为 `addr + (uintb)len`。

**L-6　`infer_flow_type` 忽略 `CALLOTHER` 是已知取舍，但 `RefType` 枚举值硬编码**
- 证据：`ghidra_disasm_shim.cc:111-120` 硬编码 `RefType` 字节常量并注释「Values are unchanged across upgrades」。
- 问题：升级 Ghidra 时若 `RefType` 常量变化，无编译期保护。
- 建议：加 `static_assert` 或在契约文档中登记为「升级检查项」。

## §3 各维度小结（A–F）

### A. ABI / 内存安全 —— **通过（有保留）**

- **struct 布局一致性：通过。** 5 个 struct 的 x64 尺寸手工核算全部吻合任务书给定值（80/96/24/48/28），且 `.h` 字段顺序与 Java `StructLayout`/`paddingLayout(4)` 逐字段对齐（`FfiDisassemblerBackend.java:109-121`）。`readDecodedInstruction` 的 20 余处 `getAtIndex(layout, OFF/size)` 索引换算逐项核对无误。
- **历史 `setAtIndex` bug：未复发，但同形写法仍在**（M-5）。`:448-449` 已改字节偏移，`:437-447` 未改。
- **native 输出指针 `reinterpret + asSlice`：无越界。** `pcodePtr.reinterpret(count*48)`、`inputsPtr.reinterpret(n*24)`、`deltaPtr.reinterpret(n*28)` 都先 `reinterpret` 成完整区间再 `asSlice`，边界正确。**唯一例外是 flows（H-1）**。
- **C++ `reinterpret_cast<AddrSpace*>`：有校验。** `ghidra_disasm_shim.cc:221-229` 用 `sleigh_->numSpaces()`/`getSpace(k)` 线性比对，只有命中才解引用；未命中则保留原常量。安全。
- **对齐：通过。** `off_di=16`、`off_vn=16+96n`、`off_op` 为 8 的倍数、`off_fl`/`off_st` 亦为 8 的倍数，`malloc` 保证 16 字节基址 → 含指针的 `DecodedInstruction`/`PcodeOpRawFlat` 均 8 字节对齐。
- **arena 生命周期：通过。** `Arena.ofShared()` 随对象/进程释放；`batch_free` 在 `finally` 中调用（:494-508），NULL 安全。
- 保留项：`p.reinterpret(1<<20)` 的魔法长度（L-2）。

### B. 资源 / 生命周期 —— **不通过**

- **构造/析构顺序：通过。** `~LanguageRuntime`（:366-371）按 `sleigh → loader → context → docstore` 逆序 delete，与 `:435-438` 构造顺序严格相反，且注释说明 Sleigh 持 loader 裸指针。
- **DLL unload / shutdown：基本通过。** `ghidra_disasm_shutdown`（:712-720）释放全部 runtime 再 delete session；Java 侧 `shutdown()` 幂等（`AtomicBoolean`）+ shutdown hook（:299）。
- **session 单例/并发：不通过（H-2）。** 无锁、快照原地可变。
- **错误路径 last_error：部分通过。** `clear_error()` 在 init/batch_decode 入口调用；但 `last_error` 是 `thread_local`（L-1），跨线程读为空。
- **异常跨边界：不通过（H-3）。** `push_back` 路径无保护。
- 另：`get_runtime` 的 catch 块（:439-447）正确 `delete rt` 并返回 nullptr，无泄漏。

### C. 正确性 —— **部分通过**

- **`shim_java_space_id` 公式：通过。** `(uniq<<7)|(logsize<<4)|type`（:159）与 `AbstractAddressSpace.java:117` 一致；`logsize` 由 `getAddrSize()` 循环右移计算（:157-158，`logsize<7` 上限）；`uniq = (idx>0)?idx:0`（:155）处理了 uniq=0；type 映射表（:144-153）覆盖 `IPTR_CONSTANT/PROCESSOR/SPACEBASE/INTERNAL/FSPEC/IOP/JOIN` 并有 default 兜底。**保留**：`IPTR_PROCESSOR→JTYPE_RAM` 使 RAM/CODE 不可区分（:146 注释承认），Java 侧 `CODE` 空间会退化。
- **`shim_spacebase_const_size`：不通过（M-1）。** 与注释矛盾、大小写敏感、IRET 等变体缺失，正是当前唯一 FAIL 的根因。
- **`collect_flows` 的 `in_base` 用法：通过。** `:206` 在 output push 之后取 `in_base`，`:340-342` 用 `op.in_base` 索引 `vpool`，与 `:200-205` 的历史修复说明一致；`in_count==0 || idx>=size` 有越界保护。
- **context words 字序：未验证（风险）。** Java 侧 `exportContextWords`（:421-470）按 `ContextCache` 大端拆 word；C++ 侧 `setContextChangePoint(start_addr, (int4)i, 0xffffffffu, word[i])`（:516）把 `i` 直接当 word index。**两侧都用同一个 `i`，因此 oracle 自洽**；但「C++ `ContextInternal` 的 word i 是否对应 Java `ContextCache` 的 word i」没有独立证据。x86 上 E2E 通过说明至少小端 32 位情形对齐；**ARM / 64 位 / 多 word 情形未验证**。
- **`flow_target_from_varnode`：不通过（M-2）。**

### D. 健壮性 / 边界 —— **部分通过**

- 空指针：`session/request/out_results/out_count/bytes` 均有校验（:483-498）；`vars==nullptr` 有 break（:208）；`sink_->instr` 空检查（:185、:253）。
- 空 mnemonic：`:643-650` 置 `nullptr`；Java `:528-535` 兜底空串。
- 空 pcode：`pcode_ops=nullptr, pcode_count=0`（:686-689）。
- `size=0` / `len<=0`：`:564-572` 记 status=1 并 `++addr` 前进，无死循环。
- 超大 batch：**不通过（M-4）**，C++ 无上限。
- over-read 16 字节：`OVER_READ_BYTES=16`（:183）定义但**在 `decodeOneImpl` 中未被使用**（:407 硬编码 `new byte[16]`，魔法数重复）。契约 `batch-abi-freeze.md:217` 要求 16 字节余量，语义上满足但常量未生效。
- 非连续 memory block / 跨 block：**未实现**（:404-405 注释「cross-block requests are a TODO」）；`buf.getByte(i)` 抛 `MemoryAccessException` 时整批回退 Java。
- delay-slot：`flags&1` → `is_in_delay_slot`（:523、:543）；但 `has_delay_slots`/`delay_slot_byte_count`/`delay_slot_depth` **恒为 0**（:540-542），即 delay slot 只透传「是否在延迟槽」而不做「本指令是否有延迟槽」的判定，与契约 §3.1 不符（`DecodedInstruction.delay_slot_*` 三字段目前是死字段）。
- unknown instruction / fallback：status=1/4 + Java 侧 `r == null → fallbackCount++`（:155-157），路径完整。

### E. 可维护性 / 一致性 —— **部分通过**

- **两份 FfiDisassemblerBackend.java：无漂移。** SHA-256 相同、744 行逐字节一致（机械校验，见 §0.3）。
- **CTXDBG：残留（M-9）。**
- 死代码/魔法数：`flow_target_from_varnode` 的 `:321-322` 不可达（M-2）；`OVER_READ_BYTES` 未使用；`1<<20`/`4096`/`new byte[16]` 魔法数（L-2）；`$isBijection`/`$seenTokens` 只写不读（M-6）。
- 错误处理吞异常：Java 侧 4 处 `catch (Throwable ignore)`（:533、:548、:593、:616）全部静默；其中 :548 直接造成 H-1 的静默数据丢失。

### F. 测试有效性 —— **不通过**

- **oracle 是否自证：否，但独立性成立。** golden 走 `Listing.getInstructionAt()`（:177）+ `insn.getPcode(true)`（:198），candidate 走 `ffi.decodeOneWithContext()`（:154）+ C++ Sleigh；两者是**不同实现**（Java Sleigh vs C++ Sleigh），不是同一份代码跑两遍。`bytesSha256` 同源（:105）只用于配对，不参与判定。**但** context words 由 golden 侧导出后喂给 candidate（:112→:154），这是必要的输入对齐，不构成自证。
- **N1–N5 是否掩盖差异：部分会（M-6、M-7）。** N1（空白折叠）无害；N2（hex 规范化）无害；N3（同 offset 内 index 重排）会掩盖同地址内 op 顺序差异；N4 双射校验失效；N5 依赖 fixture 硬编码 `spaceMap`（:140-146），若 C++ `getIndex()` 与假设不符则整列 mismatch 而非静默通过（属 fail-loud，可接受）。
- **8 样本是否足够：否（M-8）。**

## §4 对「8/8 PASS 是否可信」的独立判断

**不可信 —— 因为「8/8 PASS」这个前提本身在仓库里不存在。**

1. **事实层**：`E2E-VALIDATION.md:5` 与 `:96` 明确写「7/8 PASS、1/8 FAIL」，`:98` 给出唯一 FAIL 的具体字段差异（`0x401013`，LOAD 常量 size 8 vs 4）。若上游声称 8/8，必须出示对应的 `e2e-out8` 产物与 `e2e-gold8/cand8` 日志；否则应以 7/8 为基线。
2. **即使 8/8 成立，也不足以支撑等价性结论**，原因有三：
   - **样本覆盖不足**（M-8）：单架构、单程序、`.text` 前 8 条、无 delay slot、无 64 位、无 ARM、无未知/不足字节。
   - **batch 语义未被测试**：Java 侧只消费第 1 条（:485-488），多指令 batch 的指针数组、`asSlice` 边界、`batch_free` 的整块释放**从未执行到第 2 条**。
   - **比较器有盲区**（M-6/M-7）：N4 双射校验是死代码；`KnownNd` 白名单按 archId 一刀切降级。
3. **已知的 1 个 FAIL 是真实缺陷而非表示差异**：`shim_spacebase_const_size`（M-1）用助记符字符串猜语义，注释与代码矛盾。`E2E-VALIDATION.md:98` 称其为「表示差异，非语义差异」，但契约 `batch-abi-freeze.md` 把 `size` 列为严格字段，`compare-oracle.ps1:540-545` 也把 `pcode` 列入严格槽位 —— **按契约它就是 FAIL，不是 KNOWN-ND**。
4. **未发现任何 blocker**，因此「链路打通」这部分结论可信；不可信的是「字段级等价」的一般性外推。

**结论：8/8 PASS 不可信；当前可信的表述是「7/8 逐字段一致，1/8 存在 spacebase 常量 size 的契约级差异」。**

## §5 建议的后续动作（排序）

| 优先级 | 动作 | 对应缺陷 | 理由 |
|---|---|---|---|
| **P0-1** | 修 `flowsPtr.reinterpret(flowCount * 8)`，并把 4 处 `catch (Throwable ignore)` 改为记录 `lastError` | H-1 | 静默数据错误，且无测试能发现（样本 flow_count 均 ≤1） |
| **P0-2** | 给 `GhidraDisasmSession` 加 `std::mutex`，`batch_decode` 全程持锁（或文档化「单线程 only」并在 Java 侧强制） | H-2 | 数据竞争，难复现 |
| **P0-3** | `ghidra_disasm_batch_decode` 外层加 `try/catch(...)` 兜底 | H-3 | 防 `std::terminate` |
| **P1-1** | 统一 `fall_through = addr + len`（含 `:558` 分支） | L-5 | 契约不变量自洽 |
| **P1-2** | C++ 侧实现 4096 条 / 64 KiB 上限 + `set_error("range too large")` | M-4 | 契约要求，防 OOM |
| **P1-3** | 重写 `shim_spacebase_const_size`：按「返回地址 LOAD」判定而非助记符；补 IRET/大小写/前导空格 | M-1 | 当前唯一 FAIL 的根因 |
| **P1-4** | 修 `flow_target_from_varnode` 的绝对/相对判据（用快照区间判定），删除死代码 | M-2 | 换架构即全错 |
| **P1-5** | 修正任务书/文档的行数与「8/8」表述，以 7/8 为基线并归档 `e2e-out7` 证据 | H-4 | 评审基线错误 |
| **P2-1** | Java 侧全部改 `set(layout, byteOffset, v)` | M-5 | 防历史 bug 复发 |
| **P2-2** | 实现 N4 双射校验；`KnownNd` 改为字段级白名单 | M-6, M-7 | 恢复比较器鉴别力 |
| **P2-3** | 扩展样本：x86-64/ARM、delay-slot、未知字节；新增「读第 k 条」批量模式 | M-8 | 让 PASS 有意义 |
| **P2-4** | batch 起始清理 context change point；`OVER_READ_BYTES` 生效；补 delay_slot 三字段 | M-3, D 维度 | 长期会话正确性 |
| **P3-1** | 删 `CTXDBG`；`build.bat` 去硬编码路径 + 导出断言；`.h` 标注 `last_error` 线程局部 | M-9, L-1, L-3, L-4 | 可维护性 |

**复审门槛建议**：P0 全部关闭 + P1-1..P1-4 关闭后重跑 E2E，要求「严格差异 = 0 且 KNOWN-ND 仅含已登记字段」，方可将结论从「有条件 GO」改为「GO」。