# Java 客户端反编译器管道协议规格（stage0）

> 状态：草稿（stage0，定点取证）。所有事实以 `文件:行号` 标注；未核实项集中列在 §5。
> 取证对象：`Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/`
> 说明：本文只描述 **Java 侧（Ghidra 进程内）** 与 **decompile 可执行文件** 之间的管道协议，不含 decompiler C++ 侧实现。

## 1. 帧字节布局

底层是**单向字节流**（stdin → decompiler，stdout ← decompiler），没有长度前缀，全部靠哨兵字节序列分帧。所有多字节整数为小端。

### 1.1 帧哨兵（4 字节，均带 `0x00 0x00 0x01` 前缀）

| 名称 | 字面值 | 用途 | 位置 |
|---|---|---|---|
| `command_start` | `00 00 01 02` | 客户端→服务端命令开始 | DecompileProcess.java:54 |
| `command_end` | `00 00 01 03` | 客户端→服务端命令结束 | DecompileProcess.java:55 |
| `query_response_start` | `00 00 01 08` | 服务端→客户端回查请求开始 | DecompileProcess.java:56 |
| `query_response_end` | `00 00 01 09` | 回查请求结束 | DecompileProcess.java:57 |
| `exception_start` | `00 00 01 0A` (10) | 异常包开始 | DecompileProcess.java:60 |
| `exception_end` | `00 00 01 0B` (11) | 异常包结束 | DecompileProcess.java:61 |
| `byte_start` | `00 00 01 0C` (12) | 原始字节块开始 | DecompileProcess.java:62 |
| `byte_end` | `00 00 01 0D` (13) | 原始字节块结束 | DecompileProcess.java:63 |
| `string_start` | `00 00 01 0E` (14) | 字符串包开始 | DecompileProcess.java:58 |
| `string_end` | `00 00 01 0F` (15) | 字符串包结束 | DecompileProcess.java:59 |

### 1.2 字节读取语义（奇数/偶数 type 是关键）

`readToBurst()`（DecompileProcess.java:196-228）不是"读一帧"，而是**扫到 `0x01` 后的下一个非零字节当作 type**：

1. 先 `while (cur > 0)` 吃掉所有正字节（载荷普通字节），DecompileProcess.java:205-208
2. 再 `while (cur == 0)` 跳过填充的 0，DecompileProcess.java:212-215
3. 遇到 `1` 则再读一字节作为 type 返回，DecompileProcess.java:216-221

`readToResponse()`（DecompileProcess.java:230-244）据此判定包类型：

- `do { type = readToBurst(); } while ((type & 1) == 1);` —— **type 为奇数表示"还有后续帧"（中间包），循环到偶数为止**，DecompileProcess.java:233-236
- 偶数 `10` = exception → `generateException()`，DecompileProcess.java:237-239
- 偶数 `6` = 正常响应 → `return`，DecompileProcess.java:240-242
- 其他偶数 → `throw new IOException("Ghidra/decompiler alignment error")`，DecompileProcess.java:243

> 与任务提示的 "1=burst、6=response、10=exception" 对照：代码里**没有把 `1` 当成一个独立的包类型**，而是"任何奇数 type 都表示帧未结束"；`6` 与 `10` 是唯二被显式识别的偶数。type 值域 1..15 被上述 4 字节哨兵覆盖。

### 1.3 发送侧

`sendCommand` / `sendCommand2Params` / `sendCommand1Param` 把字符串参数经 `PatchPackedEncode` / `CachedEncoder` 编码后，包进 `command_start`…`command_end`（DecompileProcess.java:545, 578, 627, 666, 695），随后调用 `readToResponse()` 阻塞等待。发送前 `nativeOut.flush()` 保证 decompiler 看到完整请求（DecompileProcess.java:231）。

`readToBuffer(ByteIngest)`（DecompileProcess.java:246-264）用于读原始字节载荷：`ingestStreamToNextTerminator` 吸到下一个分隔符，再 `while (cur == 0)` 跳零，遇 `1` 再读类型/长度字节。

## 2. 命令表

`DecompileProcess` 的公开命令入口。命令是**以字符串形式传给 decompiler 的可执行名**，后跟 `sendCommand*` 的参数编码器。

| Java 方法 | 行号 | 语义 | 返回 |
|---|---|---|---|
| `DecompileProcess(String path)` | 95 | 构造，绑定 exe 路径；**不启动进程** | — |
| `registerProgram(DecompileCallback cback, String pspecxml, ...)` | 478 | 注册 Program，初始化该 program 的 decompile 进程；`statusGood` 由它置位（注释 :40-46） | void |
| `deregisterProgram()` | 515 | 注销 program | int |
| `sendCommand(String command, ByteIngest response)` | 545 | 无参命令 | void |
| `sendCommandTimeout(String command, int timeoutSecs, ByteIngest response)` | 578 | 带超时（秒）的命令 | void |
| `sendCommand2Params(String command, String p1, String p2, ByteIngest response)` | 627 | 双字符串参数 | void |
| `sendCommand1Param(String command, CachedEncoder param1, ...)` | 666 | 单参数（预编码 CachedEncoder） | void |
| `sendCommand1Param(String command, String param1, ByteIngest response)` | 695 | 单字符串参数 | void |
| `setMaxResultSize(int maxResultSizeMBytes)` | 654 | 结果上限，默认 50 MB（`maxResultSizeMBYtes = 50`，:80） | void |
| `isReady()` | 565 | 查 `statusGood`；未 ready 时只能重发 registerProgram（:41-46） | boolean |
| `dispose()` | 118 | 销毁进程 | void |
| `getDisposeState()` | 130 | 取 `DisposeState` | enum |

### 2.1 命令名（decompiler 侧 verb）

Java 侧把 verb 作为**字符串**传给 `sendCommand*`；本文件**没有集中常量表**，实际 verb 字面值需另找（见 §5）。因此"命令表"在此只能给出**传输层入口**，verb 级清单待补。

### 2.2 退出/状态枚举

`DisposeState`（DecompileProcess.java:86-91）：`NOT_DISPOSED` / `DISPOSED_ON_TIMEOUT` / `DISPOSED_ON_CANCEL` / `DISPOSED_ON_STARTUP_FAILURE`。超时 Runnable 会 `dispose()` 后置 `DISPOSED_ON_TIMEOUT`（:100-106）。

## 3. 回调查问清单

`DecompileCallback`（DecompileCallback.java）由 decompiler 进程反向调用，用于回查客户端侧数据/符号/类型。构造签名 :89 `DecompileCallback(Program prog, Language language, CompilerSpec compilerSpec, ...)`。

| 方法 | 行号 | 回查内容 |
|---|---|---|
| `setFunction(Function func, Address entry, DecompileDebug dbg)` | 110 | 设置当前函数上下文 |
| `getErrorMessage()` | 131 | 取错误串 |
| `getBytes(Address addr, int size)` | 152 | **读原始内存字节**（核心回查） |
| `getComments(Address addr, int types, Encoder resultEncoder)` | 194 | 取注释 |
| `getPcode(Address addr, PatchEncoder resultEncoder)` | 214 | 取 Pcode 指令 |
| `encodeInstruction(Encoder, Address, PcodeOp[], ...)` | 258 | 编码指令（static 工具） |
| `getPcodeInject(String nm, Decoder, int type, Encoder)` | 290 | Pcode 注入（用户自定义 pcode） |
| `getCPoolRef(long[] refs, Encoder resultEncoder)` | 349 | 常量池引用 |
| `getCodeLabel(Address addr)` | 429 | 代码标签名 |
| `isNameUsed(String name, long startId, long stopId)` | 490 | 名字是否被占用 |
| `getNamespacePath(long id, Encoder resultEncoder)` | 540 | 命名空间路径 |
| `getMappedSymbols(Address addr, Encoder resultEncoder)` | 651 | 映射符号 |
| `getExternalRef(Address addr, Encoder resultEncoder)` | 683 | 外部引用 |
| `getDataType(String name, long id, Encoder resultEncoder)` | 738 | 数据类型 |
| `getRegister(String name, Encoder resultEncoder)` | 755 | 寄存器 |
| `getRegisterName(Address addr, int size)` | 770 | 地址 → 寄存器名 |
| `getTrackedRegisters(Address addr, Encoder resultEncoder)` | 785 | 跟踪寄存器 |
| `getUserOpName(int index)` | 804 | 用户 pcode op 名 |
| `getStringData(Address addr, int maxChars, String dtName, long dtId)` | 1147 | 字符串数据 |

> 计数：19 个方法（含 1 个 static 编码器 `encodeInstruction`）。grep 上限 250 未触发截断。

## 4. 生命周期

1. **取进程**：`DecompileProcessFactory.get()` → `new DecompileProcess(exepath)`（DecompileProcessFactory.java:42-46）；构造仅记路径，不 fork（DecompileProcess.java:95-108）。
2. **可执行文件名**：非 Windows = `"decompile"`（`EXECNAME`，DecompileProcessFactory.java:29）；Windows = `"decompile.exe"`（`WIN32_EXECNAME`，:30，分支在 :58-59）。释放走 `release()` → `dp.dispose()`（:48-50）。
3. **注册**：`registerProgram(callback, pspecxml, ...)`（DecompileProcess.java:478）拉起/绑定该 Program 的进程并初始化架构；成功即 `statusGood = true`。
4. **就绪检查**：调用任何公开方法前必须 `isReady()`（DecompileProcess.java:565；注释 :41-46）。未 ready 的唯一恢复路径是重发 `registerProgram` 及其必要初始化。
5. **命令往返**：`sendCommand*` → 编码参数 → `command_start`…`command_end` → `flush()` → `readToResponse()` 阻塞读。
6. **反向回查**：decompiler 发 `query_response_start` 帧，Java 侧按回调方法查表应答（§3）。
7. **结束**：`dispose()`（:118）销毁 `nativeProcess`。`runtime` 与 `nativeProcess` / `nativeIn` / `nativeOut` / `statusGood` 均为 `volatile`，可从不同线程 shutdown（:71-75）。超时/取消/启动失败分别记 `DISPOSED_ON_TIMEOUT` / `DISPOSED_ON_CANCEL` / `DISPOSED_ON_STARTUP_FAILURE`（:86-91, :100-106）。启动失败抛 `IOException("Decompiler process failed to launch (see log for details)")`（:189）。

## 5. 待核实清单

| # | 疑点 | 现状 | 建议取证点 |
|---|---|---|---|
| 1 | **verb 字面值缺失**：`registerProgram` 等命令的字符串实参未核实 | 本文 §2 只有传输层入口 | 搜 `sendCommand("` 的调用点，或 decompiler C++ 侧命令分发 |
| 2 | `type == 6` 的语义仅由 `readToResponse` 反推为"响应"，未与 C++ 侧 `6` 定义对照 | 推断 | decompiler 侧 burst 类型枚举 |
| 3 | 奇数 type 是否都等价"继续"，还是具体值（1/3/5…）各有含义 | 代码只做奇偶判断（:233-236） | 同上 |
| 4 | `readToBuffer` 中"1 后读一字节"该字节是长度还是类型，未区分 | :254-258 未加注释 | 同上 |
| 5 | 未找到 `MAXIMUM_RESULT_SIZE` 的使用（:65 已注释掉），改由 `setMaxResultSize`/`:80` 控制 | 待确认 | `maxResultSizeMBYtes` 的消费点 |
| 6 | 回调分发表（query id → `DecompileCallback` 方法）未定位 | §3 仅列方法 | `PackedDecode` / `paramDecoder` 使用处 |
| 7 | 架构/语言/编译器规格如何编入 pspecxml | 仅知参数名 `pspecxml`（:478） | `registerProgram` 方法体 |
| 8 | 单进程 vs 多进程：`get()` 每次 new 一个，是否为每 Program 一进程未证 | 注释 :39 "controls decompilation for a single Program" 支持单 program 一进程 | 调用方（`DecompInterface`） |
| 9 | `errorDisplayed` 在两个类里各有一份（DecompileProcess.java:51, DecompileProcessFactory.java:32），可能重复 | 观察到 | 是否有意为之 |
| 10 | 协议是否含校验和/序号 | 4 字节哨兵 + 奇偶 type，无显式校验 | 全文件扫 `checksum` / `seq` |