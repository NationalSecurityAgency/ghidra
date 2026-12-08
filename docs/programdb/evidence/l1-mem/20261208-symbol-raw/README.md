# 写后读回：两引擎答案相同；headless「回滚不回滚」已查明是延迟回滚

- 日期：2026-12-08（Asia/Tokyo）
- 脚本：`Ghidra/Framework/DB/ghidra_scripts/SymbolTraceDriver.java`（确定性符号工作负载 + 行摘要 + **写后读回**四条断言）
- 语料：`C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B，sha256 `C52C9ED2…B3CF`）
- 目的：`LS-3` `M2` 的口径——写完之后，API 必须立刻看见新状态、看不见被删掉的状态

## 1 结果：两引擎逐行相同

| | OFF（纯 Java 引擎） | ON（native 四档） |
|---|---|---|
| `READBACK A2=1 A1=0 atRemovedAddress=0 rolledBack=1 primaryName=SYMTRACE_A2` | 相同 | 相同 |
| `DIGEST Symbols rows=11487 fnv=655ed9c8e4bb3fe9` | | 相同 |
| `DIGEST Label History rows=11502 fnv=361edc942f37ea37` | | 相同 |

四条读回断言的语义：改名后 `SYMTRACE_A2` 命中 1 次、旧名 `SYMTRACE_A1` 命中 0 次；
被删除的符号地址上 0 个符号；主符号名是改后的 `SYMTRACE_A2`。
`Label History` 按前 3 列（`Address`/`Action`/`Labels`）摘要，排除 `User`/`Date`（§9.9 口径）。

## 2 headless 里「回滚不回滚」的真相：回滚被延迟到脚本外层事务结束

`RollbackProbe.java`（一次性脚本，跑完即删）在同一个库、同一个脚本里试了三件事：

| 步骤 | 符号行数 | 首个内存块名 | 按名查 `ROLLBACK_PROBE` |
|---|---|---|---|
| 之前 | 11484 | `Headers` | 0 |
| 事务内（建标签 + 改块名） | 11485 | `RENAMED_BY_ROLLBACK` | 1 |
| `endTransaction(txn, false)` 之后 | 11485 | `RENAMED_BY_ROLLBACK` | 1 |

一度以为「回滚没有撤销任何写入」。最终判定：**不是产品缺陷，也不是回滚失效，而是回滚按
`DomainObject` 契约被延迟到最外层事务结束**。证据有两份：

1. **JUnit（`SymbolTransactionRollbackTest`，两引擎各 2/0 PASS）**：单事务里建标签再 `endTransaction(false)`
   后标签消失；嵌套事务里内层 `false` 返回 false、外层仍开时标签仍可见（契约规定的延迟），
   外层 `endTransaction(true)` 同样返回 false 后两个标签都消失。违约定在
   `DomainObject.java:40-43/508-523` 与 `DomainObjectDBTransaction.endEntry`（`:139-158`）：
   任一子事务 `false` 会把整个事务污染成 `ABORTED`，回滚在最后一个事务结束时一次性发生。
2. **headless 两个脚本探针**：脚本 A 建标签后 abort，读回
   `PROBEA before=0 inside=1 afterAbort=1 total=11485`（外层事务未结束，延迟回滚可见）；
   脚本 B 在 A 的外层事务结束**之后**再查，`PROBEB afterScriptEnd byName=0 byAddress=0 total=11484`
   ——符号确实被回滚掉了。纯 Java 与 native 四档各跑一次，逐字相同
   （`rollback-probe-two-scripts.txt`、`rollback-probe-native-two-scripts.txt`，后者含三条 `ACTIVE … abi=0x10001`）。

`GhidraScript.executeNormal()`（`Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java:457-466`）
用 `start()`/`finally end(true)` 包住整个脚本，`FlatProgramAPI.start()`（`:140-147`）开的就是这个外层事务；
脚本自己的 `endTransaction(false)` 是内层。所以脚本内读回看到「还没回滚」是契约内的中间态。

本片证据因此仍然成立：`SymbolTraceDriver` 的「回滚事务」只是工作负载的一部分，其写入在两个引擎上
同样留下（两边都多 1 条），不依赖脚本回滚。JUnit 用例把「真正回滚后表里没有」钉在产品侧，两引擎一致。

## 3 原始输出

- `run-off.txt` / `run-on.txt`：两条腿的完整日志（含 `L1 native … ACTIVE` 四行与 `READBACK`/`DIGEST`）
- `rollback-probe-java.txt`：同脚本内回滚探针（含 `BEFORE`/`INSIDE`/`AFTER` 三行，对应 §2 的第一张表）
- `rollback-probe-two-scripts.txt`：跨脚本回滚探针（纯 Java 引擎，`-postScript RollbackProbeA.java -postScript RollbackProbeB.java`），
  含 `PROBEA before=0 inside=1 afterAbort=1 total=11485` 与 `PROBEB afterScriptEnd byName=0 byAddress=0 total=11484`
- `rollback-probe-native-two-scripts.txt`：同一条探针在 native 四档下（三条 `ACTIVE … abi=0x10001`），输出逐字相同
- 复跑命令（工程目录必须先建好，否则 headless 报 `Directory not found`）：

```
D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat ^
  D:\prog\github\ghidra\build\probe-rollback-20261208b probe ^
  -import "C:\Program Files\Notepad++\notepad++.exe" -noanalysis ^
  -scriptPath D:\prog\github\ghidra\Ghidra\Framework\DB\ghidra_scripts ^
  -postScript RollbackProbeA.java -postScript RollbackProbeB.java
```

两个探针脚本是一次性的，跑完即删；产品侧的钉子是
`Ghidra/Features/Base/src/test/java/ghidra/program/model/symbol/SymbolTransactionRollbackTest.java`。
