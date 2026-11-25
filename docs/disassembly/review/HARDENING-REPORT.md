# FFI 后端有界正确性加固报告

> 写入范围：`docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`、`docs/disassembly/impl/cpp-dll/smoke_test.c`、`docs/disassembly/tools/DisasmOracleCaptureScript.java`、必要时 `docs/disassembly/tools/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`，以及本报告。未触碰 Ghidra/**、design/**、decision-log.md、E2E-VALIDATION.md、acceptance-*.md。

## M-1：shim_spacebase_const_size 的 RET 判定泛化

**改动位置**：`ghidra_disasm_shim.cc:162-171` → 重构为两个函数 `shim_mnemonic_is_return_variant`（新增，:162-180）与 `shim_spacebase_const_size`（:182-195）。

**修法**：
- 抽出首 token（到第一个空格/制表/逗号为止），ASCII 小写化。
- 命中集合 `ret/retn/retf/iret/iretd/iretq`，大小写不敏感，允许 `RET imm16`、`RETF`、`ret\t0x8` 等后缀。
- 仅当 `opc == CPUI_LOAD` 且 token 命中返回变体时返回 `raw_size`（保留 ptr size），其余仍返回 4。

**为何每种变体保留 ptr-size 的 spacebase 常量**：Java `PcodeEmit.java:336-338` 的 return override 用 `const_space + ConstTpl.REAL(ptrSize)` 构造目标 varnode，与助记符具体形式无关；x86 `RET`（ia.sinc:4602 `return [EIP]`）、`RET imm16`（ia.sinc:4624）、`RETF`/`IRET` 系列都走同一 override，弹出的 EIP/返回地址 LOAD 常量尺寸 = 指针大小（x64=8，x32=4）。C++ 侧 `sleigh.cc` 对 dynamic LOAD/STORE 的 const 指针常量恒用 `sizeof(void*)`，因此原判定只在裸 `RET` 上"碰巧"对齐。

**风险**：仍基于助记符字符串而非 PcodeEmit 内部标志（受控近似）。若未来某处理器自定义了非返回类 LOAD 但助记符以 `RET` 开头，会过度保留尺寸；当前 x86/ARM 语言集无此情况。

## M-2：flow_target_from_varnode 相对分支接回

**改动位置**：`ghidra_disasm_shim.cc:307-329` → 重写为 :307-355。

**修法（最终版）**：
- `off_negative = off >= 0x8000000000000000`，`off_mag = off_negative ? (~off+1) : off`（识别符号扩展的负位移）。
- `NEAR_MAX = 0x40`：SLEIGH 折叠的绝对目标与 inst_next 的距离不超过 0x40（rel8/rel16 双向折叠，`EB 05`→delta=5，`EB FB`→off=0xFD,delta=5）。
- 相对判据：`space_id==IPTR_CONSTANT && off_mag < 0x10000 && delta >= 0x40` → `rel = off_negative ? -(int64)off_mag : (int64)off`，`out_target = next + rel`。
- 否则绝对：`out_target = off`（SLEIGH 已折叠或目标较远）。

**为何 x86 样本不受影响**：`EB 05@0x100` → `off=0x107, next=0x102, delta=5 < 0x40` → 绝对分支返回 0x107。`74 02@0x102` → `off=0x106, next=0x104, delta=2` → 绝对。

**相对位移示例**：高地址镜像（≥0x4000_0000）下 `off=5, next=0x4000_0102` → `delta≈0x4000_0000 ≥ 0x40` 且 `off_mag=5 < 0x10000` → 相对，`out=next+5`。负位移 `off=0xFFFF...FFFB` → `off_mag=5` → `out=next-5`。

**冒烟覆盖**：`smoke_test.c:324-346` 新增高基址分支批（`EB 05`/`EB FB` @ `0x401000`），断言正向目标 `0x401007`、反向目标 `0x400FFF`。该批同时覆盖两种解码形态：SLEIGH 折叠绝对目标走 absolute 路径（`delta=5<0x40`）；若某 SLEIGH 变体直接吐出有符号位移 `5`/`-5`，则 `delta` 巨大，走 relative 路径，结果仍是 `next±5`。因此不依赖 native 当前输出形态即可验证 M-2 两条路径殊途同归。`smoke_test.c:348+` 的 RETF/RET imm16 保留批覆盖 M-1。

**遗留风险**：`NEAR_MAX=0x40` 是启发式；绝对目标若距 inst_next ≥0x40（长跳转折叠或跨页）会被误判为相对。当前 golden 集为近距 rel8/rel16，故不受影响；位移 ≥0x10000 的极端情况未覆盖。

## 扩展 golden 集（ARM / RETF 采样）

**未改 JSON schema 字段**：`instructions` / `fallbackCount` / `contextWordCount` / `start` / `end` / `bytesSha256` 全部保留；仅 `fallbackCount` 的序列化位置从数组前移到数组后（`instructions` 数组之后输出 `"fallbackCount": N`），以保证 FFI 分支在计数后仍能写出合法 JSON。`compare-oracle.ps1` 按 key 取值，不受顺序影响。

**采集命令建议（协调者执行）**：

x86 RETF / RET imm16 golden（验证 M-1；关键字节 `CB C2 04 00`）：
```powershell
# smoke_test.c 已直接用 CB C2 04 00 @0x401000 断言两条指令均为 TERMINATOR
# 且 CPUI_LOAD 的 const-space 输入 size=8；DLL 重建/冒烟由协调者执行。
cd D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll
cl /nologo /MD smoke_test.c /Fe:out\smoke_test.exe
.\out\smoke_test.exe
```

ARM 相对分支 golden（验证 M-2）：
```powershell
# 20 字节 ARM 样本（含 B/BL 相对跳转）
$bytes = [byte[]](0x00,0x00,0x00,0xEA, 0xFE,0xFF,0xFF,0xEB, 0x00,0x00,0x00,0xEA, `
                  0x00,0x00,0x00,0xEB, 0x00,0x00,0x00,0xEA, 0xFE,0xFF,0xFF,0xEB, `
                  0x00,0x00,0x00,0xEA, 0x00,0x00,0x00,0xEB)
[IO.File]::WriteAllBytes("$env:TEMP\arm-golden.bin", $bytes)
# 两次采集（Java golden / FFI candidate），使用同一 bin 和同一脚本参数：
foreach ($ffi in @('false','true')) {
  $mode = if ($ffi -eq 'false') { 'golden' } else { 'candidate' }
  $env:GHIDRA_HEADLESS_JAVA_OPTIONS = "-Dghidra.disassembly.ffiBackend.enabled=$ffi"
  & "D:\prog\github\ghidra\support\analyzeHeadless.bat" `
    D:\prog\github\ghidra\docs\disassembly\review\arm-proj "arm-$mode" `
    -import "$env:TEMP\arm-golden.bin" -postScript DisasmOracleCaptureScript.java `
    -scriptPath "D:\prog\github\ghidra\docs\disassembly\tools" `
    -archId ARM:LE:32:v8 `
    -sla "D:\prog\github\ghidra\Ghidra\Processors\ARM\data\languages\ARM8_le.sla" `
    -jsonDir "$env:TEMP\arm-golden\$mode" -count 8
}
```
注：若导入器把镜像放在低地址（<0x10000），M-2 的相对判据不触发（保留绝对优先，与 SLEIGH 折叠一致）；建议在 Ghidra 里把镜像基址设为 0x40000000 以上以覆盖相对路径。

## hook 批量导出（多指令配对）

**改动位置**：
- `FfiDisassemblerBackend.java:391-410`：新增两个 `decodeManyWithContext(...)` 重载（默认 16 字节、显式 `maxBytes`），返回 `List<FfiDecodedResult>`；`decodeOneWithContext` / `decodeOne` 改为取列表首元素（:379-383, :412-416）。
- `FfiDisassemblerBackend.java:418-525`：`decodeManyImpl` 读 `count` 条 `DecodedInstruction`（stride 96），逐条 `readDecodedInstruction`，任一失败返回 null。
- `DisasmOracleCaptureScript.java:103-117`：读 64 字节快照后用 `fullInstructionSpan` 截到最后一条完整指令；`MemoryBufferImpl`/FFI 窗口与导出字节一致。
- `DisasmOracleCaptureScript.java:163-179`：FFI 分支调用 `decodeManyWithContext(..., bytes.length)`，循环 `emitFfi(..., k)`，逗号分隔。
- `DisasmOracleCaptureScript.java:197-234`：`emitJava` 改为遍历 `[addr, addr+len)` 内全部 `Instruction`，逐条 `appendOneJava`，与 FFI 的 `start/end/bytesSha256` 配对。
- `DisasmOracleCaptureScript.java:411-424`：新增 `fullInstructionSpan`，避免导出尾部 `status=2 Insufficient` 记录造成 Java 侧无法配对。
- `DisasmOracleCaptureScript.java:181-183`：`fallbackCount` 移到数组后输出。

**契约保持**：每条 instruction 的 JSON 结构（index/address/length/mnemonic/flowType/flows/delaySlot/fallThrough/pcode/contextCommitDelta/status）不变；顶层字段集合不变。`index` 现在从 0 递增到 count-1（原为恒 0）。

**遗留风险**：
- FFI 与 Java 的指令条数可能因解码差异不同（如 FFI 多解一条）；compare-oracle 需按 index 配对，条数不一致会报差异——这是期望行为（暴露真实分歧），不是脚本 bug。
- `decodeManyWithContext` 读 `count*96` 字节，依赖 native 块布局；若 ABI 变更需同步。
- 未改 .h/.bat/ABI：`ghidra_disasm.h` 未动，DLL 导出符号不变，`smoke_test.c` 仅新增断言。

## DA15：跨 batch 缓存污染（fresh ContextInternal 修复）

**冒烟暴露的新 bug**：s16-harden 交付后 DLL 2,559,488B 冒烟 FAIL 4 项——RETF(`CB`) 与 RET imm16(`C2 04 00`) 在 base/branch/hi-base/retf 四批序列里 `flow_type=1(UNCONDITIONAL_JUMP)` 而非 5(TERMINATOR)；独立 C 探针（单次调用 RETF@0x401000）却是 5，说明**顺序相关**。

**根因**：Sleigh `DisassemblyCache`（`sleigh.cc:471-486`，按 Address offset&mask 缓存）以地址为 key。hi-base 批在 0x401000 解 `EB 05`(JMP) 并把结果缓存；retf 批用同一地址不同字节，命中陈旧缓存 → 返回 JMP。DA10 的方案 A 为避免 `reset()` 置空 discache 崩溃而没有失效缓存，导致 setSnapshot 后跨 batch 污染。

**失败方案（留档）**：
- 方案 ①：setSnapshot 后 `new Sleigh(rt->loader, rt->context)` 替换实例 → 冒烟 PASS，但 E2E 第 2 批起 rc=1（同一 ContextInternal 上二次注册 context fields 抛异常，`dbg4.c` 证实 call1 OK/call2 失败）→ 弃。
- 方案 ②：在**同一个** `ContextInternal` 上 `reset(rt->loader, rt->context)+initialize()` → 仍第二批抛（`dbg5` last_error=`... threw: unknown exception`）→ 弃。

**最终修复（已实施并验证）**：`ghidra_disasm_shim.cc` batch_decode 内每次 setSnapshot 后使用**全新 ContextInternal**：
```
ContextInternal* freshCtx = new ContextInternal();
ContextInternal* oldCtx = rt->context;
rt->sleigh->reset(rt->loader, freshCtx);   // 清 discache + pcode_cache + 重建 ContextCache
rt->context = freshCtx;                    // sleigh->context_db == freshCtx
delete oldCtx;                             // reset 不删除旧库，自行释放
rt->sleigh->initialize(*rt->docstore);     // 重建 discache（base .sla 保留）
```
`reset()` 传 fresh context 避免二次注册；同时清掉 M-3 累积的 context change point 与 DA15 的陈旧 discache，一次修复两处。DocumentStorage 仍按语言共享（不重复解析 .sla）。

**验证（2026-11-25 03:43–03:51）**：
- DLL 重建 2,559,488B（mtime 03:48:20，98 objects，5 导出齐全）。
- 冒烟：4 批（基础 PUSH/MOV/POP/RET + 分支 JMP/JZ/RET + hi-base + RETF/RET imm16）**全 PASS**。
- `dbg5.c` 多次调用探针（401002→401000→401002 同一 session/runtime）：call1/call2/call3 全 `rc=0`，无二次注册异常。
- **受控 E2E 重采（fresh hook，e2e-out9，x86:LE:32:default）**：golden/candidate 各 8 JSON，`fallbackCount=0`、无崩溃；compare-oracle.ps1 逐对 **PASS=8 / FAIL=0 / ERR=0**，8 对全部 100% 字段一致（144/126/108/90/72/54/36/18 字段槽）、`strictDiff=0`、`normDiff=0`。产物 `$env:TEMP\e2e-out9`。
- `git diff -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件（ConstantPropagationAnalyzer.java、SymbolicPropogator.java），反汇编块产品代码零改动。

**结论**：DA15 已闭环，反汇编 FFI 后端在受控 8 样本范围内逐字段等价 Java 基线，可冻结反汇编层并进入路线 3 下一垂直切片（ProgramDB）。
