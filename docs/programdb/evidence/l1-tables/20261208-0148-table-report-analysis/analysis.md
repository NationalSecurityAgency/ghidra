# 全领域表清单（阶段 A 选片依据）

> 证据目录 `docs/programdb/evidence/l1-tables/20261208-0148-table-report-analysis/`（`tables.json`、`tables.txt`、`headless.log`）。
> 语料 `C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B，sha256 `C52C9ED2…B3CF`），master `4bd99a58df`，**全分析**导入，三个原生开关全开。
> 目的：`STAGE-INDEX.md` §4 的切片顺序规则要求「存储结构已在 Rust」是选片前提，而这个前提只能实测。

## 1 总数

| 指标 | 值 |
|---|---|
| 表总数 | **62** |
| 由内核服务（`engine=native`） | **57** |
| 仍由 Java 服务（`engine=java`） | **5** |
| 内核服务表的总行数 | **768,624** |

## 2 仍是 Java 的 5 张（都不是长键，故被白名单拦下）

| 表 | 键类型 | 行数 | 字段 |
|---|---|---|---|
| `Calling Conventions` | `ByteField` | 2 | 1 |
| `DataTypeManager` | `StringField` | 10 | 1 |
| `Program` | `StringField` | 7 | 1 |
| `Properties` | `StringField` | 1 | 3 |
| `Property Table` | `StringField` | 24 | 2 |

这 5 张正好是 `DBRecordCodec.isSupported` 拒绝的那一类（非 `LongField` 键，`db/NativeTableStorage.java:548-553` + `db/Schema.java:358`）。
它们不是「还没迁」，而是**当前内核的键类型表达不了**（复合/字符串键要 UC-C5），属于 `l2-slice-memory-design.md` §11.10 已登记的债务 D3。

## 3 结论（对选片的影响）

1. **「把行搬进内核」这件事在业务域里已经完成**：内存、代码、数据、符号、引用、函数六个域的存储表**全部**在 `engine=native`，
   包括最大的 `Instructions`（363,996 行）、`FROM REFS`（128,286）、`Data`（66,895）、`TO REFS`（55,199）、`Label History`（29,313）、`Symbols`（27,044）。
2. 因此后续每一片（`LS-n`）的 `M3` 与 `LS-1` 同形：**证明行等价 + 收口 Java 侧的所有权边角 + 留下无 JVM 可读证据**，不涉及存储迁移。
3. 选片的判据随之从「谁的表还在 Java」变成「**谁的 manager 与 Java 侧缓存最危险**」——即「按错了最难回滚」的那一侧。
   `STAGE-INDEX.md` §4 的顺序规则（硬依赖 + 可回滚性，不看收益）因此仍然适用，只是「存储结构已在 Rust」这一前置对所有片都已成立。
4. §4 第 3 行已把「指令流水线 / `Listing`+`CodeManager`」判为**下策**（重依赖、代码量与依赖面未盘点、且是 `DecompilerSwitchAnalyzer` 竞态的作用面），
   故下一个立项的应是 §4 第 2 行的「`program/database` 域纵向片」——`LS-3`（`SymbolTable` / `SymbolManager`）。

## 4 复现

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-l1-table-report.ps1
```

脚本自带三道有效性闸门：出现 `build-id mismatch`、出现「native backend disabled」、或没有 `[TBLSUM]` 行，都会**直接失败**，
不会产出一份「其实全是 Java」的假报告。

## 5 两次失败的记录（同样的坑不要再踩）

1. **第一次**：`C:\Program Files\Notepad++\notepad++.exe` 未加引号传给 `analyzeHeadless.bat`，
   它按空格切分 → `InvalidInputException: C:\Program is not a valid directory or file`。
2. **第二次**：项目目录没有预先创建 → `ERROR Abort due to error: Directory not found: …\proj-xxxx`；
   `analyzeHeadless` 自己会打印「Creating temporary project」但**不建父目录**。

两次失败都留在 `20261208-0146` / `-0147` 目录里取证；可用脚本已修好，`0148` 是成功那一次。
