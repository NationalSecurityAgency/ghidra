# FIELD-IMPROVEMENT 记录

本次只在 `docs/disassembly/impl/cpp-dll/` 内改动：重建 `out/ghidra_disasm.dll`，修改 `ghidra_disasm_shim.cc`、`smoke_test.c`，新增本报告。未改 `SMOKE-RESULT.md`，未改任何产品代码或其它目录。

## 1. 可行性判断：Java flow 不能精确移植，但可做 p-code 近似

调研到的关键源码事实：

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/lang/InstructionPrototype.java:118` 定义 `getFlowType(InstructionContext context)`；`:183` 定义 `getFlows(InstructionContext context)`。后者返回非 fall-through 的流目标，可为空。
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighInstructionPrototype.java:303-317` 的 `cacheTreeInfo()` 通过 `OpTplWalker` 遍历 Constructor 树，收集 `FlowRecord`/`flowFlags` 和 delay 指令，才得到 `flowType` 与 `delaySlotByteCnt`。
- 同文件 `:46-54` 定义 `RETURN/CALL_INDIRECT/BRANCH_INDIRECT/CALL/JUMPOUT/NO_FALLTHRU/BRANCH_TO_END/CROSSBUILD/LABEL` 等 flowFlags；`:287-297` `flowListToFlowType()` OR 这些标志；`:332-346` `convertFlowFlags()` 把组合转成 Java `RefType`。
- 同文件 `:657-697` `gatherFlows()` 依赖已缓存的 `FlowRecord`，再经 `getFixedHandle`/`getN2addr`/cross-build 解析目标地址。
- C++ 侧只有 `Sleigh::oneInstruction(PcodeEmit&)` 产出的 p-code 与 `printAssembly()` 产出的文本；`PcodeEmit::dump` 能看到 `OpCode`（`Ghidra/Features/Decompiler/src/decompile/cpp/opcodes.hh:42-49`：`CPUI_BRANCH=4`、`CPUI_CBRANCH=5`、`CPUI_BRANCHIND=6`、`CPUI_CALL=7`、`CPUI_CALLIND=8`、`CPUI_CALLOTHER=9`、`CPUI_RETURN=10`），但没有 Java 的 Constructor-tree flowFlags / cross-build / NO_FALLTHRU 元数据。

结论：精确复刻 Java `getFlowType()/getFlows()` 需要移植 Java 的整条静态语义分析路径，不现实；本实现采用题目允许的 p-code opcode 近似，并在下方明确列出差距。

## 2. 已补字段

### 2.1 mnemonic 完整化（成功）

`BatchAsmEmit::dump(Address, const string& mnem, const string& body)` 现在把 `body` 拼到 `mnemonic` 字段中：非空 token 与 body 以单个空格连接。

实测变化：

- 旧：`PUSH`、`MOV`、`POP`、`RET`
- 新：`PUSH BP`、`MOV BP,SP`、`POP BP`、`RET`

### 2.2 flow_type（近似成功）

`InstrTmp` 增加 `std::vector<uintb> flows`。`infer_flow_type()` 从 `oneInstruction()` 产出的 p-code opcode 分类；此编码是本 shim 自定义编码，**不是 Java `RefType` 的序号**：

| 值 | 名称 | 触发 p-code |
|---:|---|---|
| 0 | FALL_THROUGH | 无可识别控制流 |
| 1 | UNCONDITIONAL_BRANCH | `CPUI_BRANCH` |
| 2 | CONDITIONAL_BRANCH | `CPUI_CBRANCH` |
| 3 | COMPUTED_BRANCH | `CPUI_BRANCHIND` |
| 4 | UNCONDITIONAL_CALL | `CPUI_CALL` |
| 5 | COMPUTED_CALL | `CPUI_CALLIND` |
| 6 | CALLOTHER | 仅 `CPUI_CALLOTHER`（保留枚举但当前不作为真实调用返回） |
| 7 | RETURN | `CPUI_RETURN` |

优先级：`RETURN > CALLIND > CALL > BRANCHIND > CBRANCH > BRANCH > FALL_THROUGH`。`CPUI_CALLOTHER` 被有意忽略：x86 `PUSH/POP` 会用 `CALLOTHER` 建模栈副作用，若当作真实调用会误分类；Java 的 flowFlags 能区分，C++ p-code 单独看不出来。

### 2.3 flows / flow_count（基础设施已补，当前测试样本为 0）

`collect_flows()` 从 `BRANCH/CBRANCH/CALL/CALLIND` 的首个输入 varnode 读取 constant-space 目标，写入 batch 输出块内的新 `uintb` 数组；`flow_count` 同步写入。本批 x86 样本中 `flow_count` 均为 0：x86 `EB 05`/`74 02` 虽分类为分支，但其 p-code 目标输入未被本实现识别为 constant-space varnode，因此不伪造目标地址。这是与 Java `getFlows()` 的已知差距，见第 4 节。

输出块布局相应变为：`BatchBlockHeader | DecodedInstruction[n] | varnode pool | pcode array | flows array | mnemonic string pool`，仍是一次 malloc、由 `ghidra_disasm_batch_free()` 整块释放。

## 3. 未补字段及原因

### 3.1 delay slot / has_delay_slots（保守保持 0）

`Ghidra/Features/Decompiler/src/decompile/cpp/context.hh:126` 中 `ParserContext` 有私有 `int4 delayslot`；公开的 `getLength()`/`getNaddr()` 等接口不暴露该值。`Sleigh::printAssembly()`/`oneInstruction()` 也不提供 delay-slot 长度或深度。仅凭多个不同 `Address` 的 p-code dump 推断不可靠（普通指令也有多 p-code），因此不硬编：

- `delay_slot_byte_count = 0`
- `delay_slot_depth = 0`
- `has_delay_slots = 0`
- `is_in_delay_slot` 仍只映射输入 `flags.bit0`

### 3.2 context_deltas（保守保持 NULL/0）

`context.hh:118` 中 `contextcommit` 是私有 `vector<ContextSet>`；`:139` 只有 `addCommit()`，`:140` 只有 `clearCommits()`，没有公开 getter。`obtainContext()` 为 protected；公开 API 拿不到 `(addr, num, mask, value)` 五元组。按题目要求不通过非公开方式硬取，保持：

- `context_deltas = NULL`
- `context_delta_count = 0`

## 4. 与 Java 精确语义的主要差距

1. **依据不同**：Java 从 Constructor 树静态 flowFlags 推导；本实现从单条指令实际发出的 p-code opcode 推导。没有 cross-build、LABEL、BRANCH_TO_END、JUMPOUT、NO_FALLTHRU、NEXT2 等语义。
2. **fall-through 细节缺失**：Java 会区分 unconditional jump（无 fall-through）、conditional call/jump（有 fall-through）与 terminal/call terminator；本实现不修改 `fall_through`，始终写 `address + length`。
3. **间接调用/多目标**：`CALLIND` 被归为 COMPUTED_CALL；无法像 Java 那样结合符号/上下文判断具体目标或 `Address.NO_ADDRESS`。`BRANCHIND` 归为 COMPUTED_BRANCH。
4. **CALLOTHER 差异**：Java 可根据模板的 flowFlags 判断 `CALLOTHER` 是否真为流；本实现为避免 x86 栈操作误报而忽略它。
5. **flows 目标**：本实现只保守收集 constant-space varnode；寄存器/计算目标、NEXT2、cross-build 与 `Address.NO_ADDRESS` 均不支持。当前 x86 分支样本 `flow_count=0`。
6. **delay slot**：多 p-code 地址不能可靠代表 delay slot，故保持 0；Java 的 `summary.delay` 无法从公开 C++ API 读取。

## 5. 真实重建与测试

工作目录：`D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll`

重建命令（PowerShell 调用 `build.bat`）：

```powershell
cmd /c "D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\build.bat > out\build_fields.log 2>&1"
```

最终 `BUILD_EXIT=0`。日志尾部真实输出：

```text
[link] ghidra_disasm.dll from 98 objects
action.obj : 找到 MSIL .netmodule 或使用 /GL 编译的模块；正在使用 /LTCG 重新启动链接；将 /LTCG 添加到链接命令行以改进链接器性能
  正在创建库 D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.lib 和对象 D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.exp
  正在生成代码
已完成代码的生成
[verify] exports:
          1    0 000F0E00 ghidra_disasm_batch_decode
          2    1 000F2600 ghidra_disasm_batch_free
          3    2 000F0B60 ghidra_disasm_init
          4    3 000F2820 ghidra_disasm_last_error
          5    4 000F2620 ghidra_disasm_shutdown
[OK] built D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll
```

中途有一次编译失败已修复，真实错误为：

```text
ghidra_disasm_shim.cc(478): error C2039: "flow_count": 不是 "InstrTmp" 的成员
```

该处误写 `it.flow_count`，已改为 `it.di.flow_count`。

冒烟测试构建+运行命令：

```powershell
cmd /c "call vcvars64.bat >nul 2>&1 && cd /d docs\disassembly\impl\cpp-dll && cl /nologo /MD smoke_test.c /Fe:out\smoke_test.exe > out\smoke_build_fields.log 2>&1 && out\smoke_test.exe > out\smoke_run_fields.log 2>&1"
```

最终 `TEST_EXIT=0`，真实输出：

```text
[OK] LoadLibraryA + 5 GetProcAddress succeeded
[OK] ghidra_disasm_init rc=0 session=0000015702C8AA40
[OK] ghidra_disasm_batch_decode rc=0 count=4
--- decoded instructions ---
  [0] address=0 length=1 mnemonic=PUSH BP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=4 status=0
  [1] address=1 length=2 mnemonic=MOV BP,SP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=1 status=0
  [2] address=3 length=1 mnemonic=POP BP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=5 status=0
  [3] address=4 length=1 mnemonic=RET flow_type=7(RETURN) flow_count=0 pcode_count=5 status=0
--- end instructions ---
[OK] branch batch rc=0 count=3
--- branch instructions ---
  [0] address=256 length=2 mnemonic=JMP 0x107 flow_type=1(UNCONDITIONAL_BRANCH) flow_count=0 pcode_count=1 status=0
  [1] address=258 length=2 mnemonic=JZ 0x106 flow_type=2(CONDITIONAL_BRANCH) flow_count=0 pcode_count=1 status=0
  [2] address=260 length=1 mnemonic=RET flow_type=7(RETURN) flow_count=0 pcode_count=5 status=0
--- end branch instructions ---
[PASS] smoke test: all assertions passed
```

断言覆盖：

- 基础批 `55 89 e5 5d c3`：4 条 status=0；前 3 条 flow_type=0；`RET` flow_type=7(RETURN)；mnemonic 含 body；长度仍为 1/2/1/1。
- 分支批 `EB 05 74 02 C3`（基址 0x100）：3 条 status=0；`JMP` flow_type=1、`JZ` flow_type=2、`RET` flow_type=7；flow_type 分类断言通过。
- 两批均调用 `ghidra_disasm_batch_free()`。

产物：`out/ghidra_disasm.dll` 重建后大小 **2,554,880 bytes**，mtime `2026-11-24T22:51:05.4725768+09:00`。
