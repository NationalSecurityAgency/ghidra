# 写后读回：两引擎答案相同；顺带发现 headless 里「回滚不回滚」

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

## 2 顺带发现：headless 脚本里 `endTransaction(id, false)` 不回滚

`RollbackProbe.java`（一次性脚本，跑完即删）在同一个库上试了三件事：

| 步骤 | 符号行数 | 首个内存块名 | 按名查 `ROLLBACK_PROBE` |
|---|---|---|---|
| 之前 | 11484 | `Headers` | 0 |
| 事务内（建标签 + 改块名） | 11485 | `RENAMED_BY_ROLLBACK` | 1 |
| `endTransaction(txn, false)` 之后 | **11485** | **`RENAMED_BY_ROLLBACK`** | **1** |

也就是说，在这个 harness（`-process`/`-import` + `-noanalysis` + 脚本）下**回滚没有撤销任何写入**，
符号与内存块都一样 ⇒ 这是 harness 层的行为，不是符号域与内核的分歧。

JUnit 里的回滚是正常的（`MemoryBlockRecordDiffTest.testRolledBackCreateFreesItsKey`，M3 D6 用例通过），
所以本片证据**不依赖**脚本里的回滚；`SymbolTraceDriver` 里那个「回滚事务」只是工作负载的一部分，
它的写入在两个引擎上同样留下，因此仍然可以用来比较（两边都多 1 条）。

待查（不在本片范围）：`db.Table.recordCount` 是否在回滚后仍持有旧值，或 headless 是否根本不保存 undo 数据。

## 3 原始输出

- `run-off.txt` / `run-on.txt`：两条腿的完整日志（含 `L1 native … ACTIVE` 四行与 `READBACK`/`DIGEST`）
- `rollback-probe-java.txt`：回滚探针（最后一次运行，含 `BEFORE`/`INSIDE`/`AFTER` 三行）
