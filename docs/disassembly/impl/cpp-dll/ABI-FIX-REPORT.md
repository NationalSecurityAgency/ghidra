# ABI Fix Report — flow_type / flow_count

## 改动范围

仅修改允许目录内文件：

- `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`
- `docs/disassembly/impl/cpp-dll/smoke_test.c`
- `docs/disassembly/impl/cpp-dll/ABI-FIX-REPORT.md`（本文件）

未修改 `Ghidra/**`、`docs/disassembly/design/**`、`decision-log.md`、
`FfiDisassemblerBackend.java` 或 `java-ffi/README.md`。Java FFM 后端 `:501`
已把 `flow_type` 当 `RefType` 字节直读；shim 现在输出同样的字节值，因此
**Java 侧无需改动**，README 也无需追加说明。

---

## 缺口 1 — flow_type 编码错位

### 根因

上一版 shim 使用自定义枚举：

| 旧值 | 旧含义 | Java RefType 实际值 | 是否一致 |
|---:|---|---:|---|
| 0 | FALL_THROUGH | 0 | 一致 |
| 1 | UNCONDITIONAL_BRANCH | 1 | 一致 |
| 2 | CONDITIONAL_BRANCH | 2 | 一致 |
| 3 | COMPUTED_BRANCH | 6 | **错位** |
| 4 | UNCONDITIONAL_CALL | 3 | **错位** |
| 5 | COMPUTED_CALL | 8 | **错位** |
| 6 | CALLOTHER（未返回） | — | 无对应 |
| 7 | RETURN | 5 | **错位** |

Java FFM 后端 `FfiDisassemblerBackend.java:501` 直接读取该字节，不做映射，
所以从 index 3 起全部错位。

### 修法

在 `ghidra_disasm_shim.cc` 定义 Java `RefType` 字节值的镜像常量，注释标明来源
`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/symbol/RefType.java:42-71`
的 `__xxx` 静态 byte 常量；`infer_flow_type()` 改为返回这些值：

| p-code / 情形 | 新 flow_type | RefType 名称 |
|---|---:|---|
| 默认（无可识别控制流） | 0 | FALL_THROUGH |
| `CPUI_BRANCH` | 1 | UNCONDITIONAL_JUMP |
| `CPUI_CBRANCH` | 2 | CONDITIONAL_JUMP |
| `CPUI_CALL` | 3 | UNCONDITIONAL_CALL |
| `CPUI_RETURN` | 5 | TERMINATOR |
| `CPUI_BRANCHIND` | 6 | COMPUTED_JUMP |
| `CPUI_CALLIND` | 8 | COMPUTED_CALL |

`CPUI_CALLOTHER` 继续忽略（保留原逻辑），不映射为真实调用：x86 PUSH/POP
用 `CALLOTHER` 建模栈副作用，误判为调用比漏判更糟。

### RET → RefType 的核实依据

1. `Ghidra/Processors/x86/data/languages/ia.sinc:4602` 中 x86 `C3` 的 RET
   语义为 `{ pop24(EIP); return [EIP]; }`，即只发出 RETURN 与栈 LOAD，
   没有 CALL。
2. `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighInstructionPrototype.java:263-264`
   对 `PcodeOp.RETURN` 调用 `addExplicitFlow(null, res.lastop, RETURN | NO_FALLTHRU, res)`。
3. 同文件 `convertFlowFlags()` `:332-346`：`case RETURN | NO_FALLTHRU:
   return RefType.TERMINATOR;`（`:366-367`）。`CALL_TERMINATOR`（10）要求
   额外的 `CALL | NO_FALLTHRU | RETURN` 组合（`:345-346`），RET 自身没有
   CALL flag，故 **RET = 5（TERMINATOR），不是 10**。
4. `RefType.java:51` 定义 `__TERMINATOR = 5`；`:58` 定义 `__CALL_TERMINATOR = 10`。

`smoke_test.c` 中的旧断言（RET==7、旧自定义名称）已同步改为 RefType 值
（RET==5、JMP==1、JZ==2）。

---

## 缺口 2 — flow_count 恒为 0

### 根因调查

旧 `collect_flows()` 只接受 `dst.space_id == IPTR_CONSTANT`（`space.hh:31`
中 `IPTR_CONSTANT = 0`）的 varnode。但 x86 SLEIGH 的相对跳转目标并不是
constant-space 偏移量，而是解析后的绝对地址：

- `ia.sinc:1150`：`rel8: reloc is simm8 [ reloc=inst_next+simm8; ] { export *[ram]:$(SIZE) reloc; }`
- `ia.sinc:1151-1152`：`rel16/rel32` 同样先算 `inst_next + simm` 再导出。
- `ia.sinc:3768`：`JMP rel8` 为 `{ goto rel8; }`；Jcc 的 `jccRel8` 在
  `ia.sinc:3742` 导出同一个 `rel8`。

因此 `EB 05 @0x100` 的 BRANCH 输入是 RAM 地址空间中的 `0x107`，
`74 02 @0x102` 的 CBRANCH 输入是 `0x106`；旧检查因 space_id 不是 0 而丢弃，
导致 `flow_count=0`。

### 修法

`collect_flows()` 现在通过一个目标解析辅助函数：

- 接受 constant-space varnode：若偏移看起来是相对位移（远离 `inst_next`
  的小值），按 `inst_next + signed_offset` 换算；否则视为绝对/其它宽度。
- 接受非 constant-space varnode：只要其 offset 是本指令地址附近的绝对
  地址（差值 < 2^31），就收集为目标地址。
- 寄存器/栈等无法静态解析的目标仍保持不收集，`flow_count=0` 是可接受的
  computed flow 行为（见“已知剩余差距”）。

目标地址按 SLEIGH 语义计算：

- `EB 05` @ `0x100`：len=2 → `inst_next=0x102`，`0x102+5=0x107`
- `74 02` @ `0x102`：len=2 → `inst_next=0x104`，`0x104+2=0x106`

冒烟输出确认两条分支的 `flow_count=1`（此前均为 0）。flows 数组的 batch
内存布局（`:537-543` 的拷贝逻辑）未改动，源数据现在非空。

---

## 真实构建与测试证据

### 重建 DLL

命令：

```powershell
cmd /c "D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\build.bat > D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\build_abi.log 2>&1"
```

结果：`BUILD_EXIT=0`。

`dumpbin /exports out\ghidra_disasm.dll` 实测 5 个符号齐全：

```text
           1 ordinal base
           5 number of functions
           5 number of names

          1    0 000F0E00 ghidra_disasm_batch_decode
          2    1 000F2680 ghidra_disasm_batch_free
          3    2 000F0B60 ghidra_disasm_init
          4    3 000F28A0 ghidra_disasm_last_error
          5    4 000F26A0 ghidra_disasm_shutdown
```

### 冒烟测试

命令：

```cmd
cmd /c "call vcvars64.bat >nul 2>&1 && cd /d docs\disassembly\impl\cpp-dll && cl /nologo /MD smoke_test.c /Fe:out\smoke_test.exe > out\smoke_abi.log 2>&1 && out\smoke_test.exe >> out\smoke_abi.log 2>&1"
```

结果：`TEST_EXIT=0`。`out\smoke_abi.log` 关键输出：

```text
[OK] LoadLibraryA + 5 GetProcAddress succeeded
[OK] ghidra_disasm_init rc=0 session=000001DA55F9AAD0
[OK] ghidra_disasm_batch_decode rc=0 count=4
--- decoded instructions ---
  [0] address=0 length=1 mnemonic=PUSH BP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=4 status=0
  [1] address=1 length=2 mnemonic=MOV BP,SP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=1 status=0
  [2] address=3 length=1 mnemonic=POP BP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=5 status=0
  [3] address=4 length=1 mnemonic=RET flow_type=5(TERMINATOR) flow_count=0 pcode_count=5 status=0
--- end instructions ---
[OK] branch batch rc=0 count=3
--- branch instructions ---
  [0] address=256 length=2 mnemonic=JMP 0x107 flow_type=1(UNCONDITIONAL_JUMP) flow_count=1 flow_target=263(0x107) pcode_count=1 status=0
  [1] address=258 length=2 mnemonic=JZ 0x106 flow_type=2(CONDITIONAL_JUMP) flow_count=1 flow_target=262(0x106) pcode_count=1 status=0
  [2] address=260 length=1 mnemonic=RET flow_type=5(TERMINATOR) flow_count=0 pcode_count=5 status=0
--- end branch instructions ---
[PASS] smoke test: all assertions passed
```

---

## 已知剩余差距

1. 依据仍是 p-code opcode 近似，不是 Java Constructor-tree 的 flowFlags /
   cross-build / NO_FALLTHRU / BRANCH_TO_END 静态分析；复杂模板可能与 Java
   不完全一致。
2. `fall_through` 未随 flow type 调整（无条件跳转仍写 `address+length`）。
3. `CPUI_CALLOTHER` 仍忽略；Java 可凭模板 flag 区分真实调用，shim 不能。
4. 寄存器/间接/跨构造目标仍无静态目标，`flow_count=0`；只修复了常量/绝对
   地址形式的分支/调用目标。
5. delay slot 与 context_deltas 仍保持保守 0/NULL（原因见 FIELD-IMPROVEMENT.md）。
6. 上一轮构建日志保留在 `out/build_abi.log`；冒烟测试在加入 flow_target
   打印与精确断言后再次执行，`TEST_EXIT=0` 且全部 PASS（上方输出采用更新后的
   格式；`263 = 0x107`、`262 = 0x106` 即断言检查的实际目标值）。
