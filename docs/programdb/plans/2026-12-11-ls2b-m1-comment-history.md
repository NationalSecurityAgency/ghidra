# `LS-2b`（`Comment History`）M1 计划：读归内核（2026-12-11）

分支 `l2/ls2b`，worktree `D:\prog\github\ghidra-l2ls2b`。底本 = `l2/mem` HEAD `b8ff7592a2`（含 `LS-4` `M1` 的 `0x33` 索引 reader 与 `M1-Java` 接线）。
依据：`DA-待定-ls2b`（`decision-log.md` 末条）、片设计 `design/l2-slice-code.md` §0、出口评审 `L2-STAGE-A-EXIT-REVIEW.md` §5 第 4 条的同源口径。

## 0. 前置与量测（已齐，不再重复论证）

- 前置①：索引页 reader（`key=0x33` backing table 可读）——`LS-4` `M1` 已补齐（DA101，`evidence/ls4-m1/20261210-rawkey-oracle-provenance/report.md`：`Comment History#0` 4,399 键在 `0x33 IndexField(Long,Long)` 族内，90,007 键全 PASS）。
- 量测：2026-12-11 npp `import+analysis` 一轮，`CommentHistoryAdapterV0.createRecord` 56,512 次（行数），`CodeManager.createCommentHistoryRecord` 56,512 次（操作数）——写入在真实路径上发生，M1 的真实路径验证有流量可测。
- 写入者据勘察在 `database/code`（`CodeManager.sendNotification` → `createCommentHistoryRecord` → `historyAdapter.createRecord`），DA90 记的「UserDB 域」按勘察结论更正为本包（仅本计划内登记，不回改 DA90 原文）。

## 1. 范围

M1 只做**读归内核**（与 `LS-4` `M3` 的 DA110 口径同款）：

| 做 | 不做 |
|---|---|
| `Comment History` 主表行读走内核服务（经已有 `gn_table_*` / `native_reader` 面，若已接线则只补开关与验证） | 运行期写路径（`createRecord → putRecord`）仍留 Java；写侧另行量测后立项 |
| 索引查询（按地址取历史，`getRecordsByAddress` 走 `0x33` 索引）接线现状摸清：已由 `NativeIndexFieldIterator` 服务则只做验证，未接线则补绑定 | 不改 `StringDiff` 语义、不改 `CodeManager` 的事件面 |
| 差分验证：内核读 vs Java 读逐行一致（oracle 摘要见 §3） | 不默认开启（开关沿用 `ghidra.db.nativeL2IndexRow.enabled` 默认关口径） |

## 2. 任务

- **T1 勘察（先行）**：确认当前 HEAD 上 `Comment History` 读路径的接线现状——`CommentHistoryAdapterV0.getRecordsByAddress` 的 `table.indexIterator(...)` 是否已被 `FieldIndexTable` 的原生钩子服务（`nativeIndexIterator`）；主表行读（`getRecord`）是否已有内核面；缺口清单与文件:行号。
- **T2 接线**：按 T1 缺口补最小接线（只动读面；写面不动）。若已全接线，T2 = 只补开关状态核对与无 JVM 证据。
- **T3 证据**：(a) 差分脚本双腿（开关 ON/OFF）逐行一致，npp + shell32 两语料；(b) 无 JVM 读库证据（`dbdump --verify` + oracle，`Comment History` 主表与 `#0` 索引各一份）；(c) 头部/导出门禁与单测全绿。
- **T4 台账**：片设计 §0 现行态、STAGE-INDEX 状态行（分支内只写证据路径，状态单元格按 §6.1 规则 2 不动）、`DA-待定-ls2b` 补结果段；提交。

## 3. 验收口径

1. 差分：两语料逐行一致（行数按证据原文：npp 基线库 `Comment History#0` 4,399 键；主表行数以当场 oracle 为准，不引用 2026-12-09 的旧行数）。
2. 无 JVM：`verify-nojvm-read.ps1` 的 PASS/FAIL + exit code；空表/缺表不许假 PASS。
3. 门禁：`check-header-exports.ps1` PASS；`cargo test --offline` 与相关 Java 单测全绿。
4. 回退：开关关 = Java 路径，行为与开工前逐字节相同。

## 4. 停车条件

- 勘察发现读面已有完整接线且差分既有证据覆盖（`LS-4` 的 90,007 键含 `Comment History#0`）→ M1 降级为「验证收口」：只跑 T3、写台账，不为接线而接线。
- 发现需要改 `stringdiff` 语义或事件面 → 停，记 DA 回 master 裁决。
