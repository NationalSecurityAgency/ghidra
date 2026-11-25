# 反汇编 FFI 后端 — 受控端到端验证报告

日期：2026-11-24 23:55（Asia/Tokyo）
授权：用户 m03804「授权受控端到端验证（推荐）」，覆盖 m02449 docs-only，仅限 worktree / 构建产物范围。
> **状态更新（2026-11-25 02:00）**：经 context 导出、in_base、spaceMap、spaceID、spacebase size 五项修复后，最终复验 **8/8 PASS、strictDiff=0**（见 §8）。以下 §2–§7 是历史诊断过程，保留作为证据；§8 为最终结论。
>
> 结论（最初，2026-11-24 23:55）：**NO-GO for 等价性声明**。架构链路全部打通，但字段级等价性不成立。

## 1. 验证了什么（成功部分）

| 环节 | 结果 | 证据 |
|---|---|---|
| worktree 隔离 | ✅ 建立 `D:\prog\github\ghidra-e2e`（branch e2e/ffi-disassembly），docs/build/dependencies 用 junction 共享 | — |
| Java FFM 后端编译 | ✅ javac 单文件成功（5 个 class），绕开 gradle gson 版本区间问题 | `E2E-BUILD.md` |
| DLL 加载与导出 | ✅ `ghidra_disasm.dll` 2,555,392B，5 导出齐全，dumpbin 验证 | `ABI-FIX-REPORT.md` |
| FFM 直调零崩溃 | ✅ candidate JVM 无 hs_err，`backend=ffi`，`fallbackCount=0` | `e2e-candidate4.log` |
| 脚本 classpath | ✅ 用 sourcepath 方案（`docs/disassembly/tools/ghidra/.../FfiDisassemblerBackend.java`）让 GhidraScript 编译器找到后端类 | `GhidraSourceBundle.java:1037-1051` |
| golden/candidate 采集 | ✅ 各 8 个 JSON，`bytesSha256` 相同可配对，backend 标记正确 | `$env:TEMP\e2e-out2\{golden,candidate}` |
| 比对工具 | ✅ compare-oracle.ps1 修复 3 个健壮性 bug 后跑通全部 8 对 | 下节 |

**两个在验证中发现并修复的 bug**（都已落入文档/脚本）：
1. FFM 指针破坏：Java `setAtIndex(INT, 9/10)` 按 4 字节步长写到 offset 36/40，把 bytes 指针低 32 位清零 → native 崩溃。改为字节偏移 `set(INT, 72/76)`。
2. compare-oracle.ps1 三处 StrictMode 健壮性：`contextCommitDelta=[]` 当数组、`spaceMap={}` 空属性查找、`delaySlot=[]` 当全零对象。

## 2. 比对结果（失败部分）

**8/8 样本 FAIL，字段一致率 118/144 = 81.9%，严格差异 19。**

| 地址 | 一致率 | 严格差异 |
|---|---|---|
| 0x401000 | 16/18 | 0（仅 2 个归一化差异：mnemonic + pcode） |
| 0x401010 | 17/18 | pcode.count 3→5 |
| 0x401020 | 17/18 | pcode.count 12→14 |
| 0x401030 | 13/18 | length 0→2, status UNKNOWN→OK, pcode.count 0→9 |
| 0x401040 | 15/18 | length 4→3, pcode.count 3→4 |
| 0x401050 | 13/18 | length 0→2, status UNKNOWN→OK, pcode.count 0→18 |
| 0x401060 | 13/18 | length 0→3, status UNKNOWN→OK, pcode.count 0→4 |
| 0x401070 | 14/18 | length 6→2, flows 缺失, pcode.count 4→11 |

## 3. 失败归因（三类，不要混为一谈）

### A. 测试夹具伪失败 —— 3/8（401030/401050/401060）
`sampleAddresses()` 用固定 `+0x10` 步长采样，3 个地址落在指令中间而非边界。Java 基线 `getInstructionAt()` 返回 null → 记录为 `length=0 / UNKNOWN`；FFI 从原始字节解码出一条**合法**指令。这不是 FFI 的错误——它其实是 FFI 在 Java 没有指令定义的地方也能解码。修法：采样改为从 `Function.getBody()` 取真实指令边界，而非等距地址。

### B. 助记符语义差异 —— 全部 8/8（系统性 N1）
- Java：`getMnemonicString()` 返回**助记符 token**（`MOV` / `CMP` / `CALL` / `ADD`）。
- FFI：C++ `printAssembly()` 走 `AssemblyEmit::dump`，返回**完整汇编体**（`MOV AX,CX` / `CMP byte ptr [BX+DI+0x8],0x0` / `CALL word ptr [DI]`）。
- 这不是解码错误，而是对 "mnemonic" 字段的两种不同定义。oracle schema §2.2 未明确该字段应是 token 还是 operands；N1 归一化只做大小写/空白，无法弥合。修法：FFI 侧拆分 token 与 operands（C++ Sleigh 的 `printAssembly` 输出可解析，或用 `getMnemonic` 之类只给 token 的接口），或 oracle 明确改为比较完整汇编体并让 Java 侧导出带 operands 的版本。

### C. 真实实质缺口 —— context 未导出（根因）
hook 脚本写死：
```java
appendKV(json, "contextWordCount", 0);   // :117
appendRaw(json, "initialContextWords", "[]");  // :116
ffi.decodeOne(buf, null, false, archId, slaPath);  // :129  ← context = null
```
而 Java 基线用的是程序里已解码的 Instruction，其操作数大小、地址模式来自真实的 `ProcessorContext`（x86-64 vs x86-32、opsize、addrSize 等）。FFI 侧传 null context，走的是 C++ Sleigh 的**默认 context**，直接后果：
- `0x401040`：Java 解 4 字节（MOV r32,r/m32），FFI 解 3 字节（MOV AX, word ptr...）→ length 4→3、fallThrough 0x401044→0x401043。
- pcode varnode size：Java size4（32 位寄存器），FFI size2（16 位 AX/CX）。这与 B 类 mnemonic 差异同源——**x86 默认 context 落在 16 位模式**。
- `0x401070`：CALL 间接目标，Java 有 flows `0x11`、length 6，FFI 走 16 位模式解成 2 字节 → flows 缺失。

这正是设计文档（`java-mount-scope.md`、`cpp-host-scope.md`）里明确推迟到"后期"的 context 导出，也是 DA11 把 `context_deltas` 保守置 0/NULL 承认的缺口。它从"已知取舍"变成了"端到端等价性的硬阻断"。

## 4. 结论与建议

**不能直接全量集成**。三类问题里：
- A 是测试脚本 bug，容易修；
- B 是字段定义分歧，需要产品决策（mnemonic = token 还是 full asm）；
- C 是真正的技术缺口，需要把设计里推迟的 context 导出提前实现（Java 侧从 `Instruction.getProcessorContext()` / `ContextCache` 取初始 context 值，按 batch-abi-freeze.md 的 context_words 布局传给 native；native 侧 `ContextInternal` 初始化时 setContext）。

建议下一步（按优先级）：
1. **补 context 导出**（C，硬阻断）：让 FFI 解码使用与 Java 相同的初始 context；这是让 x86 甚至能对齐的前提。
2. **修 sampleAddresses**（A）：走真实指令边界，消除伪失败。
3. **决策 mnemonic 语义**（B）：确定 oracle 比较 token 还是 full asm，两侧统一导出。

完成 1-3 后重跑 E2E；只有当严格差异归零（或仅剩 KNOWN-ND）才能声明等价。

## 5. 产物清单

- 脚本 hook：`docs/disassembly/tools/DisasmOracleCaptureScript.java`（446 行，协调者自写，含 4 处 API 修正）
- 后端 sourcepath 副本：`docs/disassembly/tools/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`（FFM 字节偏移已修）
- worktree 后端原件：`D:\prog\github\ghidra-e2e\...\FfiDisassemblerBackend.java`（同步修复）
- 比对工具：`docs/disassembly/tools/compare-oracle.ps1`（3 处健壮性修复）
- 采集输出：`$env:TEMP\e2e-out2\{golden,candidate,results}\`
- 日志：`$env:TEMP\e2e-golden4.log`、`$env:TEMP\e2e-candidate4.log`
- 决策：`docs/disassembly/decision-log.md` DA13

## 6. 产品代码状态

`git diff --name-only -- 'Ghidra/**'` 仅含 2 个既有的 CP 插桩文件（ConstantPropagationAnalyzer.java、SymbolicPropogator.java），与本阶段无关。反汇编验证**未修改任何产品源码**：FFI class 仅部署到 ignored 的 build/classes 与 tools 的 sourcepath 目录；worktree 的后端改动未 apply 到主仓库产品树。

## 7. 最终复验（2026-11-25 01:40，spaceID 修复后）

修复链（四项）：① context 导出（hook 用纯公开 API `pc.getRegisterValue(base,addr).getUnsignedValueIgnoreMask()` 复刻 `ContextCache.getWords()` 大端拆 word；FFM 后端 `decodeOneWithContext`）→ strictDiff 7→0；② `in_base` 时机（`ghidra_disasm_shim.cc:157` 移到 output push 之后）；③ spaceMap（hook 固定 `{"s0":"const","s2":"unique","s4":"register","s-1":""}`）；④ spaceID（`ghidra_disasm_shim.cc:127-160` `shim_java_space_id()`，LOAD/STORE 第 0 输入 const-space 指针→Java spaceID+size4，指针用 `sleigh_->numSpaces()/getSpace(k)` 校验）。

结果：**PASS=7 FAIL=1 ERR=0 TOTAL=8**，7 个样本字段一致率 100%、strictDiff=0/normDiff=0。

唯一 FAIL（0x401013）：`pcode[0] op=2(LOAD)` golden `in=(const,0x1a1,8)` vs candidate `in=(const,0x1a1,4)` —— **offset 已对齐（都是 ram spaceID 417），仅 size 字段 golden=8 / candidate=4**。即 spaceID 转换正确，但 native 硬编码 size=4 过度修正：Java 该样本 spacebase 常量 size 为 8（其余样本为 4）。属表示差异，非语义差异；所有结构字段（length/flowType/fallThrough/flows/status/contextCommitDelta）仍 100% 一致。

产物：`$env:TEMP\e2e-out7\{golden,candidate,results}`；日志 `$env:TEMP\e2e-gold7.log` / `e2e-cand7.log`；DLL 2,555,392B（mtime 2026-11-25 01:37:21，5 导出齐全）；`git diff -- 'Ghidra/**'` 仍仅 2 个既有 CP 插桩文件。

结论更新：从 NO-GO 提升为 **条件性 GO**——8 个样本中 7 个逐字段完全一致，唯一差异是 spacebase 常量 size 的表示差异（4 vs 8），不影响反汇编语义。

## 8. 最终验收（2026-11-25 02:00，spacebase size 修复后）

修复：新增 `shim_spacebase_const_size(const InstrTmp*, OpCode, uint4 raw_size)`（`docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc:162-171`），`dump` 处 :235 用它替换硬编码 `4`。根因：0x401013 是 `RET imm16`（`c2 04 00`，ia.sinc:4624），Java 普通动态 LOAD/STORE 走 `PcodeEmit.java:528/562` 收窄 size=4，而 RET 返回地址 load 走 RETURN flow-override `PcodeEmit.java:336-338`（size=ptrSize=8）；C++ `sleigh.cc:219-221` 恒 sizeof(void*)=8。修复规则：非 `CPUI_LOAD`→4；mnemonic 前 3 字符 != "RET"→4；`m[3]` 非空格/制表→4；否则返回 raw_size。

**结果：PASS=8 FAIL=0 ERR=0 TOTAL=8，全部 strictDiff=0 / normDiff=0。**

| 项 | 值 |
|---|---|
| 采集工程 | `$env:TEMP\e2e-proj8`（主仓库 headless，worktree launcher 缺完整编译产物不可用） |
| golden 命令 | `GHIDRA_HEADLESS_JAVA_OPTIONS='-Dghidra.disassembly.ffiBackend.enabled=false -Xmx4G'` + `analyzeHeadless.bat <e2e-proj8> E2EGolden8 -import <WinHelloCPP.exe> -scriptPath docs/disassembly/tools -postScript DisasmOracleCaptureScript.java -archId x86:LE:32:default -jsonDir <e2e-out8\golden> -count 8 -analysisTimeoutPerFile 180` |
| candidate 命令 | 同上，`enabled=true` + `-Dghidra.disassembly.ffiBackend.dll=<docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll>` + `-Dghidra.disassembly.ffiBackend.archList=x86:LE:32:default` |
| 比对 | `compare-oracle.ps1` 逐文件 `-Golden <f> -Candidate <f>` → PASS=8 / FAIL=0 / ERR=0 |
| DLL | `docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll` 2,555,392B，mtime 2026-11-25T02:00:33，5 导出齐全 |
| 日志 | `$env:TEMP\e2e-gold8.log` / `$env:TEMP\e2e-cand8.log` |
| 决策 | `docs/disassembly/decision-log.md` DA14 |

> 注：`$env:TEMP\e2e-out8` 为临时目录，后续可能被系统清理；本节记录的是当时的实测命令与结果。仓库内可复现的产物是 DLL、hook 脚本、shim 源码与 `decision-log.md` DA14。

结论：**全面 GO**——8/8 样本逐字段等价（strictDiff=0）。

## 9. 复验（2026-11-25 03:51，DA16 跨 batch 缓存污染修复后）

DA16 用 fresh ContextInternal（每批 reset+initialize）修复 Sleigh DisassemblyCache 跨批陈旧缓存后，重建 DLL 2,559,488B（mtime 03:48:20），以**当前 hook**（含批量导出 + `getInstructionAfter(insn.getMaxAddress())` 修正）重采 golden/candidate：

| 项 | 值 |
|---|---|
| 采集工程 | `$env:TEMP\e2e-proj9`（主仓库 headless），golden/candidate 各 8 JSON |
| golden | `enabled=false`，8 文件，JSON_VALID=True |
| candidate | `enabled=true` + DLL_PATH_PROP + archList，`fallbackCount=0`，`instrCount`（首对）=8，无 hs_err/崩溃 |
| 比对 | `compare-oracle.ps1` 逐对：8 对全 PASS（8/7/6/5/4/3/2/1 条指令，字段槽 144/126/108/90/72/54/36/18），每对 100% 字段一致，`strictDiff=0`、`normDiff=0` |
| 汇总 | **PASS=8 FAIL=0 ERR=0 / 8** |
| 产物 | `$env:TEMP\e2e-out9\{golden,candidate,results}` |
| DLL | `docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll` 2,559,488B，5 导出齐全 |
| 决策 | `docs/disassembly/decision-log.md` DA16；详见 `review/HARDENING-REPORT.md` §DA15 |

> 本次同时验证了冒烟 4 批（含 hi-base JMP 后立即同址 RETF）全 PASS 与 dbg5 多次调用无二次注册异常，证明 freshCtx 修复既解决跨批缓存污染，又避免 context 二次注册。`git diff -- 'Ghidra/**'` 仍仅 2 个既有 CP 插桩文件，产品代码零改动。

结论：**最终 GO**——DA16 后 8/8 逐字段等价仍成立，反汇编 FFI 后端可冻结。
