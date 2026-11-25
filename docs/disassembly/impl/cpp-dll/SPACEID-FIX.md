# SPACEID-FIX — 动态 LOAD/STORE spacebase 常量表示修复

## 目标
消除反汇编 FFI 后端最后一道 pcode 差异：动态 LOAD/STORE 第 0 输入 varnode 的
spacebase 常量表示。

- golden (Java)：`(const, 0x1a1, 4)`，`0x1a1 = 417` 为 ram 空间的 Java spaceID
- candidate (native, 修复前)：`(const, 0x1a2aaa375b0, 8)`，是原始 `AddrSpace*` 堆指针，随 ASLR 变化

## Java spaceID 公式
`spaceID = (unique << 7) | (logsize << 4) | type`

- unique = C++ `AddrSpace::getIndex()`（`space.hh:138`）
- logsize = log2(`getAddrSize()` 字节数)：4→2，8→3
- type 用 Java 常量（`AddressSpace.java:30-38`）：
  `TYPE_CONSTANT=0 TYPE_RAM=1 TYPE_CODE=2 TYPE_UNIQUE=3 TYPE_REGISTER=4 TYPE_STACK=5 TYPE_JOIN=6`
- C++ spacetype（`space.hh:30-38`）需显式映射，至少
  `IPTR_SPACEBASE(2) → TYPE_STACK(5)`、`IPTR_INTERNAL(3) → TYPE_UNIQUE(3)`
- 目标校验：ram → `417 = (3<<7)|(2<<4)|1`

## 检测条件（保守）
仅当全部满足才转换：
1. `opc == CPUI_LOAD` 或 `opc == CPUI_STORE`
2. `vars[0].space == const_space`
3. `vars[0].size == sizeof(void*)`
4. offset 可确认为已知合法 `AddrSpace*`（不解引用任意常量指针）

不改动其他 pcode 字段，不改 flow/context/mnemonic 逻辑。

## 验证计划
1. `cmd /c build.bat` 重建 DLL，exit 0
2. `dumpbin /exports` 5 个导出齐全
3. `out\smoke_test.exe` 全 PASS（防回归）
4. 待协调者重采集 golden/candidate + compare 验收 8/8

## 构建与冒烟实测输出

构建命令（cwd = `docs/disassembly/impl/cpp-dll`）：`cmd /c build.bat`，**exit 0**。
完整构建日志（真实输出）：`docs/disassembly/impl/cpp-dll/build.log`（命令 `cmd /c build.bat > build.log 2>&1; echo EXIT=$LASTEXITCODE` → `EXIT=0`）。

关键输出（原样节选）：

```text
[compile] ghidra_disasm_shim.cc
ghidra_disasm_shim.cc
[link] ghidra_disasm.dll from 98 objects
action.obj : 找到 MSIL .netmodule 或使用 /GL 编译的模块；正在使用 /LTCG 重新启动链接；将 /LTCG 添加到链接命令行以改进链接器性能
  正在创建库 D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.lib 和对象 D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.exp
正在生成代码
已完成代码的生成
[verify] exports:
          1    0 000F0F70 ghidra_disasm_batch_decode
          2    1 000F2800 ghidra_disasm_batch_free
          3    2 000F0CD0 ghidra_disasm_init
          4    3 000F2A20 ghidra_disasm_last_error
          5    4 000F2820 ghidra_disasm_shutdown
[OK] built D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll
```

DLL 元数据：

```text
PATH=D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll
SIZE=2555904
MTIME=2026-11-25T01:37:21.1675991+09:00
```

冒烟命令：`out\smoke_test.exe`，**全 PASS**：

```text
[OK] LoadLibraryA + 5 GetProcAddress succeeded
[OK] ghidra_disasm_init rc=0 session=0000011C4C572990
[OK] ghidra_disasm_batch_decode rc=0 count=4
--- decoded instructions ---
  [0] address=0 length=1 mnemonic=PUSH BP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=4 status=0
  [1] address=1 length=2 mnemonic=MOV BP,SP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=1 status=0
  [2] address=3 length=1 mnemonic=POP BP flow_type=0(FALL_THROUGH) flow_count=0 pcode_count=5 status=0
  [3] address=4 length=1 mnemonic=RET flow_type=5(TERMINATOR) flow_count=0 pcode_count=5 status=0
--- end instructions ---
[OK] branch batch rc=0 count=3
--- branch instructions ---
  [0] address=256 length=2 mnemonic=JMP 0x107 flow_type=1(UNCONDITIONAL_JUMP) flow_count=1 flow_target=263 pcode_count=1 status=0
  [1] address=258 length=2 mnemonic=JZ 0x106 flow_type=2(CONDITIONAL_JUMP) flow_count=1 flow_target=262 pcode_count=1 status=0
  [2] address=260 length=1 mnemonic=RET flow_type=5(TERMINATOR) flow_count=0 flow_target=0 pcode_count=5 status=0
--- end branch instructions ---
[PASS] smoke test: all assertions passed
```

注：`dumpbin` 不在本会话 PATH 中，导出校验采用 `build.bat` 内置的 `[verify] exports:` 输出（5/5 齐全）。

## 代码改动位置
- `ghidra_disasm_shim.cc`：新增 `#include "opcodes.hh"`
- `ghidra_disasm_shim.cc`：新增 `ShimJavaSpaceType` 枚举与 `shim_java_space_id()`
- `ghidra_disasm_shim.cc`：`BatchPcodeEmit` 增加 `const Sleigh* sleigh_` 成员与构造参数
- `ghidra_disasm_shim.cc`：`dump()` 输入循环内新增动态 LOAD/STORE 第 0 输入转换
- `ghidra_disasm_shim.cc`：`BatchPcodeEmit pcode_emit(&sink, rt->sleigh);`

## 下一步
需要协调者重采集 golden/candidate 并 compare，验收 8/8 全 PASS（本目录不跑 headless、不改 tools/）。