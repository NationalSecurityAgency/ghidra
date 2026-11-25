# 阶段 0 交叉验证报告（Java ↔ C++ 协议规格）

> 目的：比对 `protocol-java.md` 与 `protocol-cpp.md`，定位矛盾/缺口，确定阶段 0 后续取证路径。
> 结论先行：**两份规格不是矛盾，是"分层差异 + C++ 侧分析对象错位"**。

## 1. 表面矛盾与实际解释

| 表面矛盾 | 实际解释 |
|---|---|
| Java 侧："数值帧哨兵 2/3/8/9/10-15 + 回调查询" | **传输/分帧层**：`00 00 01 xx` 哨兵，Java 与 C++ 双方一致（C++ 对齐到 type=2，见 `ghidra_process.cc:464-465`） |
| C++ 侧："无数值命令码、命令是文本 verb、无回调" | C++ subagent 分析的是**通用交互式 shell** `ifacedecomp.cc`（给人用的 `decompile`/`print C` 等命令），**不是**对接 Java 的后端 |
| Java 回调 19 个方法 vs C++ "不回拨" | 真正的 Java 后端 `ArchitectureGhidra` 实现了这些回调的服务端（`getPcode`/`getBytes`/`getPcodeInject`…），C++ 规格因分析对象错位而遗漏 |

**两层协议栈（正确模型）**：
```
Java DecompileProcess
  └─ 分帧层：00 00 01 [type] 哨兵（2/3 命令，8/9 查询，10-15 异常/字节/字符串）
       └─ 命令层：文本 verb（registerProgram/decompileAt/...）—— GhidraCapability
            └─ 数据层：PackedFormat 变长整数 + header 0x40/0x80/0xc0（marshal.hh）
                 └─ 回调：C++ 通过 ArchitectureGhidra::getPcode/getBytes 反向查 Java DecompileCallback
```

## 2. 真正的 Java 对接文件（本次新发现，两份原规格均遗漏）

| 职责 | 文件:行号 | 说明 |
|---|---|---|
| 进程 main | `Ghidra/Features/Decompiler/src/decompile/cpp/ghidra_process.cc:511-530` | 二进制模式 stdin/stdout（:517-521）、initialize（:522-524）、readCommand 循环（:526-528） |
| 命令分发 | `.../ghidra_process.cc:457-479` | `readCommand()` 对齐 type=2、读 verb 字符串、查 commandmap 分发；错误响应写 6/16/17/7 哨兵（:470-474） |
| **命令表（真实）** | `.../ghidra_process.cc:492-499` | **7 个**：`registerProgram`、`deregisterProgram`、`flushNative`、`decompileAt`、`structureGraph`、`setAction`、`setOptions` |
| 命令类层级 | `.../ghidra_process.hh:45-98` | `GhidraCapability` / `GhidraDecompCapability` / `GhidraCommand`（`doit()` = loadParameters+rawAction+sendResult） |
| registerProgram 契约 | `.../ghidra_process.hh:100-119` | 4 个 XML 参数（pspec/cspec/tspec/corespec），返回 `archid`——与 Java `DecompileProcess.java:478` 对应 |
| **回调服务端** | `.../ghidra_arch.cc:538` (`getPcode`)、`:723` (`getBytes`)、`:833` (`getPcodeInject`) | Java `DecompileCallback` 的服务端对端；C++ 规格遗漏 |
| p-code 拉取 | `.../ghidra_translate.cc:127`、`inject_ghidra.cc:55,129`、`loadimage_ghidra.cc:40` | 消费上述回调 |

## 3. 已确认一致的锚点

| 项 | Java | C++ | 结论 |
|---|---|---|---|
| 命令起始哨兵 | `command_start = {0,0,1,2}` (`DecompileProcess.java:54`) | 对齐 `type != 2` 循环 (`ghidra_process.cc:464-465`) | ✅ 一致 |
| 正常响应类型 | `readToResponse` 认偶数 6 (`DecompileProcess.java:240`) | 错误响应头写 `\000\000\001\006` (`ghidra_process.cc:470`) | ✅ 一致 |
| exe 名称 | `decompile.exe` (`DecompileProcessFactory.java:30`) | `main` in `ghidra_process.cc:511`（编译产物即该 exe） | ✅ 一致 |
| Windows 二进制管道 | `runtime.exec` + 字节流 (`DecompileProcess.java:151,164-165`) | `_setmode(_O_BINARY)` (`ghidra_process.cc:517-521`) | ✅ 一致 |
| PackedFormat 编码 | Java `PatchPackedEncode`/`PackedDecode`（`DecompInterface.java:84-100`） | `marshal.hh:503-701` header 0x40/0x80/0xc0、7-bit 变长整数 | ✅ 双方同一套编码器 |

## 4. 待解决疑点（进入实跑录制阶段取证）

1. **C++ 错误响应里的哨兵 16/17**（`ghidra_process.cc:471,473` 写 `\020`/`\021`）不在 Java 常量表的 2/3/8/9/10-15 内——需实跑确认它是字符串载荷类型还是 Java 未列的响应子类型。
2. **verb 字面值全表**：Java `sendCommand("...")` 的实参（如 `decompileAt`/`setOptions`）需与 C++ commandmap 7 项逐一比对；Java 侧 subagent 未定位到集中常量表。
3. **回调查询 id → Java 方法映射表**：Java 的 19 个 `DecompileCallback` 方法与 C++ 的查询发送点之间的 id 对应未取证。
4. **`GhidraCapability::readCommand` 分帧细节**：是否只读一条命令、多行/EOF 处理。
5. **PackedFormat 的 `BUFFER_SIZE` 与负数编码**（C++ 规格 §5.6/§5.9 遗留）。

## 6. 真实录制取证结果（G2/G4 实物已完成）

录制方式：`docs/stage0/tools/cp-proxy`（std-only Rust 同名替换代理，`decompile.exe`→`decompile_real.exe`），
headless 跑 `WinHelloCPP.exe`（x86-64 模式的 x86:LE:32 程序），捕获 32 个完整会话（stdin/stdout 原始字节）。
样本：`$env:TEMP\cp-stage0-captures\stdin-1795512564477.bin`（147,668 B）/ `stdout-1795512564477.bin`（54,916 B）。
分析脚本：`docs/stage0/tools/analyze-capture.ps1`、`analyze-callbacks.ps1`。

### 6.1 分帧哨兵 — 真实字节确认
首个命令原始字节：
```
00 00 01 02                    command_start
00 00 01 0e "registerProgram" 00 00 01 0f   string_start + verb + string_end
00 00 01 0e <pspec XML>        00 00 01 0f
00 00 01 0e <cspec XML>        00 00 01 0f
00 00 01 0e <sleigh XML>       00 00 01 0f
00 00 01 0e <coretypes XML>    00 00 01 0f
```
10 个 Java 常量（`DecompileProcess.java:54-63`）全部与真实字节吻合。

### 6.2 命令 verb 全表（真实使用值，疑点 #2 已解）
跨全部 stdin 统计：
| verb | 次数 | 说明 |
|---|---|---|
| `flushNative` | 321 | 每个 decompileAt 前刷新 |
| `decompileAt` | 321 | 实际反编译命令 |
| `setAction` | 83 | 设置反编译 action |
| `registerProgram` | 32 | 每会话 1 次，4 个 XML 参数 |
| `deregisterProgram` | 32 | 每会话 1 次 |
| `setOptions` | 32 | 每会话 1 次 |

共 **6/7** 个 C++ commandmap verb 被观察到；仅 `structureGraph` 未触发（本样本未请求图形结构）。
证实：verb 是**明文 ASCII**，无数值命令码；`readCommand` 每次只读一条命令（疑点 #4 已解）。

### 6.3 回调查询帧 — 疑点 #3 部分解决
Java→C++ 的查询响应帧结构确认为：
```
00 00 01 08   query_response_start
00 00 01 0e   string_start
<ASCII value>  (如 "segment"/"in"/"out"/"sysenter"/"syscall"…)
00 00 01 0f   string_end
00 00 01 09   query_response_end
```
首会话统计：query_response_start/end 各 2063 次，string_start/end 各 2020 次，byte_start/end 各 70 次。
说明：响应值既用 string 帧也用 byte 帧承载；**查询 id 本身不在这层字节里明文出现**，
它是分帧层之下的 PackedFormat 流里的 `ElementId`（见 §1）；id→Java 方法映射仍需从 PackedFormat 解码或源码读取确认（保留为半开放）。

### 6.4 0x10/0x11/0x07 哨兵语义 — 疑点 #1 已解
stdout 中每个都是 7 次，紧邻出现且后跟 `00 00 01 06`：
```
00 00 01 0e <text> 00 00 01 0f 00 00 01 10 00 00 01 11 00 00 01 07 00 00 01 06 ...
```
对应 C++ `ghidra_process.cc:470-474` 的错误/通知响应构造：
`6`=响应头，`16(0x10)`/`17(0x11)`=错误文本的起止包装，`7`=响应结束，
其后 `6` 是下一条正常响应头。Java `readToResponse()` 只认偶数 `6`，`10` 为异常；
**16/17/7 是 C++ 错误响应内部的子哨兵，Java 侧常量表未列出，靠分帧层跳过**。
在本样本中它们是良性的（每个 decompileAt 后 1 次，deregisterProgram 附近），不是致命异常。

### 6.5 疑点状态更新
| # | 疑点 | 状态 |
|---|---|---|
| 1 | 16/17 哨兵语义 | ✅ 已解 = C++ 错误/通知响应子哨兵，见 §6.4 |
| 2 | verb 字面值全表 | ✅ 已解 = 6 个明文 verb，见 §6.2 |
| 3 | 回调 id → Java 方法映射 | ⚠️ 半开放：帧结构已确认，id 在 PackedFormat 子层，需源码/解码确认 |
| 4 | readCommand 分帧 | ✅ 已解 = 一条命令一条 verb，见 §6.2 |
| 5 | PackedFormat BUFFER_SIZE / 负数编码 | ⚠️ 未触及（属数据编码子层，非分帧层，留待阶段 1） |

### 6.6 阶段 0 完成度更新
- G1 契约冻结 ✅；G2 录制代理 ✅（实跑成功）；G3 回放夹具（脚本已建，回放验证待做）；G4 goldens（x86-64 会话已录，ARM 待补）。
- 产物位置：`docs/stage0/tools/cp-proxy/`（Rust 代理源码 + 二进制）、`docs/stage0/tools/analyze-*.ps1`、`$env:TEMP\cp-stage0-captures\`（32 会话原始字节）。
- **恢复动作**：录制后已把 `decompile.exe` 还原为原始 C++ 二进制，`decompile_real.exe` 备份保留；避免代理残留影响后续分析。

### 6.7 G3 回放验证（2026-11-24 完成）
- 工具：`docs/stage0/tools/validate-replay.ps1`（默认后端 = 原始 C++ `decompile.exe`，可换成未来的 Rust 后端）。
- 方法：把录制的 `stdin-<stamp>.bin` 喂给后端，对 `stdout` 与 golden 做 SHA256 + 长度双重比对。
- 结果：**31/32 会话逐字节一致；1 个会话（stamp `1795512574121`）失败**。
- 关键发现：该失败不是代理引入的。把同一 stdin 用 C++ 后端连续跑 4 次，得到 **4 个不同的 SHA256**（长度都 113288 B，任意两次相差 242–290 字节，集中在偏移 ~49140–101240 的二进制 PackedFormat 区）。说明 **C++ 后端自身在该会话上不确定**（疑似的 unordered-map 迭代顺序影响 p-code/查询字节）。
- 结论：该会话的 golden **不能作为逐字节 oracle**；已在 `docs/stage0/tools/golden-manifest.json` 标记为 `nondeterministic`，回放夹具把它归为 `KNOWN-ND`。未来 Rust 后端需对 31 个确定性会话逐字节匹配，对这个会话改用语义比较（C 文本 / p-code 结构）。
- 阶段 0 完成度终态：G1 ✅ G2 ✅ G3 ✅（含 1 个已知 ND 例外） G4：x86-64 ✅ / ARM ⚠️（本机无 ARM 样例二进制与交叉编译器，未录；属环境限制而非协议缺口）。

### 6.8 ARM golden 补录（2026-11-24 完成）
- 无现成 ARM ELF / 交叉编译器，改为**手写 20 字节 ARM:LE:32:v8 raw 二进制**（`add r0,r0,#1; bx lr; push {lr}; bl 0; pop {pc}`），用 `analyzeHeadless -processor ARM:LE:32:v8` 导入。
- 修正了 `Stage0DecompileTrigger.java` 的 `toggleSyntaxTree(true,false)` → `toggleSyntaxTree(true)`（API 实际只接一个 boolean，见 `DecompInterface.java:520`）；脚本成功触发 5 个函数反编译。
- 捕获 1 个 ARM 会话（stamp `1795513957939`，stdin 35,369 B / stdout 12,604 B），verb：`registerProgram`×2、`deregisterProgram`×1、`flushNative`×5、`decompileAt`×5、`setAction`×1，pspec/cspec XML 含 ARM 标识。
- 回放验证 **PASS（1/1 逐字节一致）**。ARM golden 补录完成，G4 双架构齐备。
- **阶段 0 全部目标完成**：G1 ✅ G2 ✅ G3 ✅（1 已知 ND 例外） G4 x86-64 ✅ + ARM ✅。可进入阶段 1（Rust 协议壳）。

