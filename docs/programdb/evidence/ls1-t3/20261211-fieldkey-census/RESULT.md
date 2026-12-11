# LS-1 T3：字段键点查计数（npp import+open 一轮）

- **日期**：2026-12-11
- **语料**：`docs/programdb/evidence/l2-mem/corpus/notepad++.exe`（8.5 MB）
- **入口**：`docs/programdb/tools/run-index-stream-cycle.ps1 -Rounds 1 -Modes ON`（`wallSeconds=448.078`、`exit=0`、`servedRows=14832`）
- **探针**：`db.Table` 的五个字段键点查入口（`getRecord(Field)`、`getRecordBefore/After/AtOrBefore/AtOrAfter(Field)`）各计一次，`db.FieldKeyCalls` 按点查键的类名分组，JVM 退出时写 `fieldkey.txt`。
- **前置坑**：`gradle :DB:compileJava` 只更新 `build/classes`，headless 读的是 `Ghidra/Framework/DB/build/libs/DB.jar`；不重建 jar 时探针类不会被加载（本项测量前两次失败即此因）。

## 读数

| 键类 | 点查次数 | 占比 |
| --- | ---: | ---: |
| `LongField` | 5,173,139 | 99.965% |
| `StringField` | 1,827 | 0.035% |
| `ByteField` | 0 | 0 |
| **合计** | **5,174,966** | 100% |

## 判读

- 字段键点查确实发生，但只有 1,827 次（0.035%）；`ByteField`（`Calling Conventions` 表）一次都没有。
- 字段键**索引**（`0x34`×8、`0x36`×1）在本树没有迭代消费者（见计划 §T3 勘察）。
- 因此把 `0x34/0x36` 节点族搬进内核，收益上限约为全部点查的 0.035%，而成本是一整个节点族的读写面。按收益判据停车：连点查 ABI 一并停（2026-12-11 复核勘误：原文「只补点查 ABI」未落地），等有第二消费者再议（与 T1 同一处置）。
