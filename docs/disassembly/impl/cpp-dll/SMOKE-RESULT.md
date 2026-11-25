# SMOKE-RESULT — ghidra_disasm.dll batch_decode 独立冒烟测试

## 修复后重跑结果（方案 A，2026-11-24 22:31，协调者实测）— **PASS**

s8-fix 按方案 A 修复了 shim 生命周期（持久 loader 成员 + 去掉 `Sleigh::reset()`），重建 DLL 后由协调者在本机重跑同一冒烟驱动。以下是真实输出：

```
[OK] LoadLibraryA + 5 GetProcAddress succeeded
[OK] ghidra_disasm_init rc=0 session=000001DE4D933550
[OK] ghidra_disasm_batch_decode rc=0 count=4
--- decoded instructions ---
  [0] address=0 length=1 mnemonic=PUSH pcode_count=4 status=0
  [1] address=1 length=2 mnemonic=MOV pcode_count=1 status=0
  [2] address=3 length=1 mnemonic=POP pcode_count=5 status=0
  [3] address=4 length=1 mnemonic=RET pcode_count=5 status=0
--- end instructions ---
[PASS] smoke test: all assertions passed
EXITCODE=0
```

- 重建后的 DLL：`out/ghidra_disasm.dll`，2,553,856 字节（2026-11-24 22:28:56）。
- 修复内容（`ghidra_disasm_shim.cc`）：`SnapshotLoadImage::setSnapshot()` setter（:64-68）；`LanguageRuntime::loader` 成员 + 析构顺序（`delete sleigh` 先于 `delete loader`，:173-181）；`get_runtime()` 构造 `new SnapshotLoadImage(nullptr,0,0)` 并 `new Sleigh(rt->loader, rt->context)`（:245-248）；`batch_decode()` 去掉 per-batch `reset()`，改 `rt->loader->setSnapshot(...)`（:313-317）。
- 结论：**go/no-go 问题得到肯定答案**——native DLL 的 `batch_decode` 能真实解码 x86-32 指令（PUSH/MOV/POP/RET，全部 status=0），Sleigh 初始化、`.sla` 装载、p-code 收集链路全部打通。
- 已知局限（不影响本冒烟）：context change point 跨 batch 累积、flow/context_delta 字段首版仍简化，`Sleigh` 跨 batch 复用未做多 batch 验证。

以下为修复前的 FAIL 原始记录（保留对照）：

## 结论（修复前）

**FAIL**。测试驱动在 `ghidra_disasm_init` 成功后调用 `ghidra_disasm_batch_decode`，进程在 DLL 内部发生访问违规并崩溃；未拿到任何解码结果，也没有机会读到有效的 `last_error`。

- 最终运行 exit code：`-1073741819`（PowerShell 显示的有符号值），即 `0xC0000005 / 3221225477`（Access Violation）。
- 断言：未通过（没有进入逐指令断言阶段；`count` 未返回）。
- 崩溃定位：Windows Application 事件日志报告 faulting module = `ghidra_disasm.dll`，异常代码 `0xc0000005`，错误偏移 `0x000000000017a900`。
- `dumpbin /disasm` 显示该偏移处的指令为 `movsxd r8,dword ptr [rcx+1Ch]`（DLL 基址 `0x180000000`，地址 `0x18017A900`）。

## 交付物

- 测试驱动源码：`docs/disassembly/impl/cpp-dll/smoke_test.c`
- 编译产物：`docs/disassembly/impl/cpp-dll/out/smoke_test.exe`
- 本报告：`docs/disassembly/impl/cpp-dll/SMOKE-RESULT.md`

## 编译命令与结果

工作目录：`D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll`

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /MD smoke_test.c /Fe:out\smoke_test.exe
```

实际使用的是等价绝对路径命令（将 stdout/stderr 重定向到 `out\smoke_build.log`）：

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cl /nologo /MD "D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\smoke_test.c" /Fe:"D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\smoke_test.exe" > "D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\smoke_build.log" 2>&1
```

编译结果：`BUILD_EXIT=0`（成功）。`smoke_test.exe` 与 `ghidra_disasm.dll` 同在 `out\` 目录，`LoadLibraryA("ghidra_disasm.dll")` 成功。

## 运行命令与真实输出

运行命令：

```bat
"D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\smoke_test.exe" > "D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\smoke_run_final.log" 2>&1
```

捕获到的 stdout：

```text
(empty)
```

捕获到的 stderr：

```text
(empty)
```

exit code：`-1073741819`（`0xC0000005`）。

说明：最终版驱动的 `[OK] LoadLibraryA...` / `[OK] ghidra_disasm_init...` 等进度信息写到 stdout；由于 stdout 被重定向且进程崩溃，缓冲区未刷新，所以日志文件为空。为定位崩溃位置，曾在源码中临时插入 stderr trace；诊断版真实输出如下（该临时 trace 已从交付源码中移除）：

```text
[TRACE] main entered
[TRACE] after LoadLibraryA: 00007FFE145C0000
[OK] LoadLibraryA + 5 GetProcAddress succeeded
[OK] ghidra_disasm_init rc=0 session=000001CA42E69760
[TRACE] before batch_decode
```

随后进程直接崩溃，未出现 `[OK] ghidra_disasm_batch_decode ...`，也没有任何 `[PASS]` / `[FAIL] ... assertion` 行。

## 断言状态

按交付源码的断言设计：

| 断言 | 期望 | 实际 |
|---|---|---|
| `LoadLibraryA` + 5 个 `GetProcAddress` 成功 | 成功 | PASS（诊断 trace 确认） |
| `ghidra_disasm_init` 返回 0 且 session 非空 | 成功 | PASS（诊断 trace 确认） |
| `ghidra_disasm_batch_decode` 返回 0 | 成功 | FAIL：未返回，进程崩溃 |
| `count == 4` | 4 | 未执行 |
| 每条 `status == 0` | 0 | 未执行 |
| 每条 `mnemonic` 非空 | 非空 | 未执行 |
| 每条 `length` 为 `1/2/1/1` | PUSH/MOV/POP/RET | 未执行 |
| 每条 `pcode_count > 0` | >0 | 未执行 |

**实际解码出的指令：无**（崩溃发生在 `batch_decode` 内部，未返回 `DecodedInstruction` 数组）。

## last_error 与错误定位

有效 `.sla` 的正式运行中，**没有拿到 `last_error`**：因为 `batch_decode` 没有返回，进程在 DLL 内部崩溃，`report_error()` 那条路径从未执行。

为区分“Sleigh 初始化失败”与“解码阶段崩溃”，做过一次可控诊断：临时通过环境变量把 `req.sla_path` 覆盖成不存在的 `D:\no-such.sla`。该诊断运行的真实输出为：

```text
[TRACE] main entered
[TRACE] after LoadLibraryA: 00007FFE145C0000
[OK] LoadLibraryA + 5 GetProcAddress succeeded
[OK] ghidra_disasm_init rc=0 session=000001D0F2D2A2E0
[TRACE] SMOKE_BAD_SLA override: D:\no-such.sla 
[TRACE] req.sla_path=D:\no-such.sla 
[TRACE] before batch_decode
[TRACE] after batch_decode rc=1 count=0
[FAIL] ghidra_disasm_batch_decode: Sleigh init failed (unknown exception)
[PASS] smoke test: all assertions passed
```

诊断运行 exit code：`0`（驱动按设计报告错误并正常退出；末尾 `[PASS]` 是当时临时版未把 decode 非零 rc 计入 failures 的脚本缺陷，交付源码已修正为 `failures++`，但正式运行仍先崩溃，未走到该分支）。

该对照说明：

1. DLL 加载、导出符号解析、ABI 结构体填充均不是问题；错误 `.sla` 能正常走 `last_error` 返回路径。
2. 使用真实存在的 `D:\prog\github\ghidra\Ghidra\Processors\x86\data\languages\x86.sla` 时没有产生 `last_error`，而是在 `batch_decode` 内部崩溃；因此本次 FAIL 不是加载/ABI 问题，也不是“文件打不开”的 Sleigh 初始化错误，而是 **Sleigh 处理有效 x86.sla 时，在 batch_decode 内部的 DLL 代码（偏移 `0x17a900`）发生访问违规**。
3. Windows 事件日志原文关键字段：

```text
出错应用程序名称： smoke_test.exe
出错模块名称： ghidra_disasm.dll
异常代码： 0xc0000005
错误偏移： 0x000000000017a900
Faulting 模块路径： D:\prog\github\ghidra\docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll
```

`dumpbin /headers` 显示 DLL image base = `0x180000000`；`dumpbin /disasm` 中对应地址 `0x18017A900` 的反汇编为：

```text
000000018017A900: 4C 63 41 1C        movsxd      r8,dword ptr [rcx+1Ch]
000000018017A904: 4C 8B C9           mov         r9,rcx
000000018017A907: 48 63 42 08        movsxd      rax,dword ptr [rdx+8]
```

该处为 DLL 内部辅助函数（从调用点 `0x18017B814` 等进入），不是驱动代码。

## 结论性判断

- 冒烟结论：**FAIL**。
- 失败类别：**DLL 内部崩溃（Access Violation）**，发生在 `ghidra_disasm_batch_decode` 执行期间。
- 不是：DLL 加载失败、导出符号缺失、头文件 ABI 字段顺序错误（已按 `ghidra_disasm.h` 逐字段镜像，且错误 `.sla` 能正常返回 last_error）。
- 不是：`.sla` 文件不存在或打不开（文件存在，大小 439,217 字节；错误路径才返回 `Sleigh init failed (unknown exception)`）。
- 是否可以说 Sleigh 初始化成功：可以确认 `.sla` 已成功加载并进入解码阶段。对照错误路径能正常返回 `Sleigh init failed`，而正式路径没有走初始化失败分支；崩溃发生在 `batch_decode` 后续解码调用中。
- 实际解码指令：无。需要 DLL 实现方修复下述 `Sleigh::reset` 后 `discache` 为空的问题后重跑本驱动。

## 根因定位（基于源码与崩溃反汇编）

崩溃不是 ABI 填错或加载失败，而是 shim 的生命周期调用顺序缺陷：

1. `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc:234` 在首次构建 runtime 时调用 `rt->sleigh->initialize(*rt->docstore)`，该函数会创建 `discache`（见 `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.cc:531-555`）。
2. 每次 `batch_decode` 时，`docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc:301` 调用 `rt->sleigh->reset(&loader, rt->context);`。
3. `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.cc:518-527` 的 `Sleigh::reset` 会 `clearForDelete()`（删除 `discache`），然后只重建 `cache = new ContextCache(c_db)`，却把 `discache` 置为 `(DisassemblyCache *)0` 后**不再重建**。
4. 紧接着 shim 在 `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc:348` 调用 `rt->sleigh->instructionLength(gh_addr)`；其实现 `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.cc:691-696` → `obtainContext()`（`sleigh.cc:566-569`）直接执行 `discache->getParserContext(addr)`。
5. 空 `discache` 导致访问违规。Windows 事件日志的 fault offset `0x17a900` 对应 `dumpbin` 中的 `000000018017A900: movsxd r8,dword ptr [rcx+1Ch]`，即 `DisassemblyCache::getParserContext` 读取成员（`minimumreuse`，结构体偏移 `0x1C`）时 `rcx == nullptr`。这与上述源码路径完全吻合。

最小修复方向（不在本任务范围内实施）：在 `Sleigh::reset` 之后重新创建 `DisassemblyCache`，或让 shim 不调用会清空 `discache` 的 `reset`（改用仅替换 loader/context 的安全接口），再重建本冒烟测试验证 4 条指令。
