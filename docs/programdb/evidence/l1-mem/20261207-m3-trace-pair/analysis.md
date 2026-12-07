# 行级 trace：仪器本体，以及它测到的第一件事

## 结论先说

1. `import` 工作负载**不是行级确定的**：同一引擎跑两遍，2,969,339 行事件里有 6,988 行不同（0.24%），首次差异出现在 `Data` 表的 `put` 键上。所以「trace 逐行相同」不能直接拿来当门禁判据。
2. 换成**确定性驱动**（固定顺序的内存表操作）后，两种引擎的 trace **逐字节相同**：116 行，sha256 前 16 位均为 `5BEE42627EE20A18`。

## 仪器

- `Ghidra/Framework/DB/src/main/java/db/TraceSink.java`：JSONL，一行一事件，`{"t":…,"table":…,"key":…,"len":…,"txn":…}`；由 `-Dghidra.db.trace=<path>` 打开，未打开时热路径只读一个静态布尔。
- 抓点放在两引擎共用的那一层：`Table.getKey()`（键分配）、`Table.putRecord(DBRecord)`、`Table.deleteRecord(long)`、`Table.rebuild(TaskMonitor)`、`DBHandle.startTransaction()`、`DBHandle.endTransaction(long,boolean)`。
- 单元测试 `Ghidra/Framework/DB/src/test/java/db/TraceSinkTest.java`（3 例：关闭时不写文件、事件格式与转义、目标不可写时不抛异常）。`:DB:test` 全量 483 tests / 0 failed / 0 errors / 28 skipped。

## 实验一：import 级 trace（失败，但有用）

四次 import（`notepad++.exe`，8,546,288 B，`-noanalysis`），off/on 各两次：

| 运行 | 墙钟 | 事件行数 |
|---|---|---|
| off-a | 63.29 s | 2,969,339 |
| on-a | 69.33 s | 2,969,339 |
| off-b | 64.13 s | 2,969,339 |
| on-b | 68.24 s | 2,969,339 |

- `off-a` vs `off-b`（同一引擎）：6,988 行不同（0.24%），首次差异在 379,321 行：`put Data key=2305843009214348202` vs `…348638`。
- `on-a` vs `on-b`（同一引擎）：7,139 行不同（0.24%）。
- `off-a` vs `on-a`（跨引擎）：6,791 行不同（0.23%）——**不比同引擎的噪声更大**。
- 把 key 按首次出现重编号后，`off-a` vs `off-b` 仍差 6,296 行，事件多重集也不相等。

判读：这些差异来自 loader 的交错（例如 `Data`/`Composite Data Types` 的写入顺序），不是引擎差异；跨引擎差异量级与同引擎噪声相同，说明**没有引擎特有的行级偏差**，但这份证据也不能证明等价。四个 192 MB 的 trace 已删除（可用下面的命令重生），只保留运行日志。

## 实验二：确定性驱动（通过）

`Ghidra/Framework/DB/ghidra_scripts/MemTableTraceDriver.java` 做固定序列：建 `TRACE_A`(4096) → 写 4 字节@+0x10 → 写 1 字节@+0x20 → 改名 `TRACE_A1` → 改注释 → 建 `TRACE_B`(1024) → 改名 `TRACE_B1` → `split(A, +0x800)` → 读回 → 删 `TRACE_B` → 提交；随后开一个事务建 `TRACE_C` 并**回滚**。脚本开头 `db.TraceSink.close()` 把 import 那 2.97M 行截断，只留脚本自己的事件。

| 引擎 | 行数 | sha256（前 16） |
|---|---|---|
| java（`nativeTable=false`） | 116 | `5BEE42627EE20A18` |
| kernel（`nativeTable=true`） | 116 | `5BEE42627EE20A18` |

逐字节相同，且包含 `txnBegin`/`txnEnd`/`rollback` 的配平。

## 证明与未证明

证明：`Memory Blocks` / `Sub Memory Blocks` 的建块、改名、改注释、split、删除、回滚，在两种引擎下产生**同一串行级事件**（键、长度、顺序、事务括号都一致）。与 `20261207-m3-table-baseline/` 的基线合起来，坐实了「这三张表本来就由内核服务」。

未证明：① import 级（2.97M 事件）等价——需先让工作负载确定化，或只比确定性前段；② 大语料与真实分析下的行等价；③ 「Rust 侧无 JVM 读库」（片设计 §11.4 第 4 条）。

## 复现

```powershell
# 确定性驱动（两档各一次，比较两文件即可）
$env:GHIDRA_JAVA_OPTIONS = "-Xmx4g -Dghidra.db.nativeBufferMgr.dll=<repo>\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll -Dghidra.native.kernel.dll=<同> --enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true -Dghidra.db.nativeMem.enabled=true -Dghidra.db.trace=<repo>\docs\programdb\evidence\l1-mem\20261207-m3-trace-pair\driver-on.jsonl"
Ghidra\RuntimeScripts\support\analyzeHeadless.bat D:\temp\m3trace drvon -import "C:\Program Files\Notepad++\notepad++.exe" -noanalysis -scriptPath <repo>\Ghidra\Framework\DB\ghidra_scripts -postScript MemTableTraceDriver.java -deleteProject
```