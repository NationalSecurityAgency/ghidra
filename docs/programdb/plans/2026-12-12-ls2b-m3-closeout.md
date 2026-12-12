# `LS-2b` M3 收口计划：非表所有权收口（2026-12-12）

主分支 `master`（`2e105bb4c4` 起）。依据：`DA-待定-ls2b`（`decision-log.md:3775-3805`）、
`design/l2-slice-code-design.md:135-137` 的 owner 裁决（M3-9 `CommentHistory` 本片不做）、
`STAGE-INDEX.md:109-112` 的通用 M1/M2/M3 口径与本计划的收窄说明。

## 0. 为什么 LS-2b 的 M3 不是「表所有权」

通用口径（`STAGE-INDEX.md:109-112`）：M1 只读 → M2 写 → M3 表所有权，「片不算完成直到 M3 落地」。
但 LS-2 的 M3-9 已裁决（`l2-slice-code-design.md:135-137`）：`CommentHistory` 与事务、edit 日志
共享同一份真相，迁出会产生第二真相，本片不做。LS-2b 自 LS-2 切出时继承的正是这张表；
把表所有权下沉 Rust 必须先推翻 M3-9 的第二真相裁决，本轮不做该推翻。故 LS-2b 的 M3
收窄定义为下列可关闭集合，逐项关闭即收口，表所有权明确**不做**（与 LS-4 M3「读归内核、
写留 Java」同款停车口径）。

## 1. M3 收窄范围（做 / 不做）

| 做 | 不做 |
|---|---|
| `FieldIndexTable` 四重载 `keyIteratorBefore/After` 接内核原生迭代（M1 遗留，`decision-log.md:3792`），开关复用 `nativeL2IndexRow` 同源开关，失败计数回退 Java | `CommentHistoryAdapter`/`CodeManager` 表所有权下沉（M3-9 第二真相裁决继续有效） |
| 运行期写路径收益论证收口：`createRecord → putRecord`（52,563 次/轮，`decision-log.md:3797`）的编解码面已由 M2 归内核，写编排/索引维护留在 `Table.putRecord` 账目内，不另建 `gn_code_history_put` | `update`/`delete` 面归内核（量测 0 调用，M2 已按 0 调用关闭，M3 不重开） |
| 台账收口：`DA-待定-ls2b` 正式发号、补 M3 结果段；STAGE-INDEX §4.1 LS-2b 行状态更新为 M3 收口并修正「唯一写入者在 UserDB 域」失真（写入者在本包 `CodeManager.sendNotification → createCommentHistoryRecord → historyAdapter.createRecord`，见 `CodeManager.java:3270-3298` 与 M1 计划勘察） | 新造 LS-2b 独立开关（读主键流复用 `nativeL2IndexRow`、行编解码复用 `nativeCodeRowCodec`，M1/M2 计划已定） |
| 订正开关名笔误：`decision-log.md:3802` 的 `ghidra.db.nativeCodeRow.enabled` → `ghidra.db.nativeCodeRowCodec.enabled`（代码实证 `NativeCodeRowCodec.java:43`） | 翻默认（归 LS-3 T2 解禁条件统一裁决，见 DA140 §三；LS-2b 无独立翻默认动作） |

`key_type != 3` 走 Java 的债务归 LS-1 四笔债务处置线（`decision-log.md:3805`），不阻塞 LS-2b M3
收口，但须在 M3 结果段显式登记为已知限制，与 LS-2 的 DA126 §三限制登记同款。

## 2. 任务

- **T1 重载接线**：`FieldIndexTable.java:619-636` 四重载 + `:705-712` 的 `keyIterator(min,max,start,before)`
  在开关开且非变量长时返回 `NativePrimaryKeyIterator`，语义映射以 Java `PrimaryKeyIterator` 现行行为为准
  （开/闭边界、null、极值逐条对齐）；失败走 `recordFallback` 回退 Java，与 `:695-702` 同款。
- **T2 测试**：DB 单元测试覆盖四重载 + 五参重载开关 ON 下与 Java 语义逐项相等；真跑并记录 RED/GREEN 与计数。
- **T3 台账**：本计划落盘；`decision-log.md` 的 `DA-待定-ls2b` 补 M3 结果段并正式发号（合入 master 时
  依 `STAGE-INDEX.md` §6.1 规则 1 统一发号）；STAGE-INDEX §4.1 LS-2b 行更新；开关名笔误订正。

## 3. 退出判据

1. 四/五重载开关 ON 语义与 Java 逐项相等（测试全绿，无跳过），开关关行为与现行逐字节不变。
2. 写路径收益论证有书面结论（M2 编解码面即收益面，52,563 次/轮在 `putRecord` 单点收敛，无新写路径）。
3. 台账三处（decision-log M3 结果段与发号、STAGE-INDEX §4.1 行、开关名订正）全部落地且与代码实证一致。
4. 相关门禁复跑绿（DB 相关测试套件 + `check-header-exports.ps1` 导出数不变）。
