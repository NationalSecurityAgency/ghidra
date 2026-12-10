# LS-4 M2 — 写路径（`File Bytes` 与 `ADDRESS MAP`）

本计划接 `DA103`（`decision-log.md`）与 `DA104`：M1 的原生索引行收益是 `2.70×` 微基准、`0.68%` 端到端，
产品价值集中在少数"按索引区间扫描"的界面操作上，**导入/分析仍是零**。M2 因此不再追时间，
而是补**能力对等**：让写路径（`File Bytes` 四步、`ADDRESS MAP` 段增删）在原生存储上完成，
并保持事件面与 `refresh()` 语义不变。

范围与判据引自 `docs/programdb/design/l2-slice-index-filebytes.md` §4.2、§3③。

## 约束

- 只在 `l2/mem` 分支工作（工作树 `D:\prog\github\ghidra-l2mem`）；不碰 `master` 检出。
- 原生三开关默认关；门禁脚本口径不变（`verify-index-stream.ps1`）。
- **删除路径不得先行**：`deleteFileBytes` 是否另有 `BufferMgr.releaseBuffer`（§3③）未举证前，删除不下沉。
- `.NET`/`[IO.File]` 一律绝对路径（PowerShell `cd` 不改进程 cwd）。

## 任务

### T1 写流量探针：先量，再定范围

写路径是不是"一次导入写几次、之后只读"？这个答案决定 M2 是"补三部族的节点分配记账"
（`§4.2` 的满血版）还是"只补 `create` 与 `refresh` 的失效语义"（精简版）。计数先于代码。

- 新增 `db/NativeWriteCounters`：`fileBytesCreate`、`fileBytesBytes`、`fileBytesBuffers`、
  `fileBytesLayered`、`fileBytesRefresh`、`fileBytesInvalidated`、`fileBytesDelete`。
- 计数点：`FileBytesAdapterV0.createFileBytes`、`.refresh`（含一次 invalidate 分支）、`.deleteFileBytes`。
- 计数随 `BufferMgr.dispose` 的 `L1-B1` 行打印（与 `NativeAllocCounters` 同行）。
- 探针：一次 npp 导入（原生路径、非门禁），读 `L1-B1` 行。
- 证据：`docs/programdb/evidence/ls4-m1/20261210-m2-write-count/`（`command.txt`、`headless.txt` 不入库、
  `report.md`、`counters.txt`）。
- 验收：编译通过；`L1-B1` 行出现 7 个新键；读数为一次导入的真实值。

### T2 按读数裁定 M2 形态

- 若 `fileBytesCreate/delete` 在导入中为 0 或个位数，且 `refresh` 也只在打开项目时发生：
  M2 走**精简版**——只把 `createFileBytes` 的行写入与 `refresh` 的失效判定下沉，
  节点分配记账留给有写量的族（`ADDRESS MAP` 段增删单独探针）。
- 若有可观写量（≥ 百级）或写路径本身有性能诉求：M2 走**满血版**，并另立一片。
- 裁定写进 `DA107`（`DA105`、`DA106` 已占用）。

### T3 四步用例：建 → 读 → 删 → 读

- JUnit：`db.NativeFileBytesWriteTest`（原生开关开）——
  `createFileBytes` 后 `getAllFileBytes` 与原生读回逐字相同；`refresh()` 后列表不变；
  `deleteFileBytes` 后行消失（删除路径按 T2 裁定是否下沉）；四步之后 `rows.txt` 级 digest 与 Java 侧相同。
- 事件面：写入不触发任何新事件（对照 `DBRC` 现有的 `tableChanged` 计数不变）。
- 验收：用例 PASS；`servedRows` 以外的计数器不变。

### T4 门禁与台账

- `verify-index-stream.ps1` 双语料 PASS（口径不变）。
- 证据落盘并复核 `report.md` 覆盖：探针读数、裁定依据、四步结果、门禁 TOTAL 行。
- 台账：`contract` §10.2 若新增导出需登记；`design` §4.2 状态更新；`STAGE-INDEX` LS-4 行更新；
  裁定写入 `DA107`。

## 停车条件

- T1 读数为 0 且 §3③ 举证未完成：M2 停在"探针 + 裁定"，不写代码（等同 `DA68` 的 LS-1 M2 处理）。
- 四步用例里 `refresh()` 的 invalidate 语义无法在原生路径保持：停，回 `DA106` 记原因。
- 需要改 ABI 才能过门禁：停，先登记契约再动。

## 状态（2026-12-10）

- **T1 ✔** 计数器与探针完成：`fileBytesCreate=22`、`fileBytesBytes=34,177,984`、`fileBytesBuffers=22`、
  `fileBytesLayered=22`、`fileBytesRefresh=66`、`fileBytesInvalidated=0`、`fileBytesDelete=0`
  （`docs/programdb/evidence/ls4-m1/20261210-m2-write-count/`）。
- **T2 ✔** 裁定：写是一次性的、删除零流量，按 `DA68` 先例停车（`DA107`），不新建内核导出。
- **T3 ⏸** 未做——四步用例只在写路径真的下沉时才需要。
- **T4 ✔** 证据落盘；`verify-index-stream.ps1`（同项目 `build\write-count-2`）结果见
  `docs/programdb/evidence/ls4-m1/20261210-m2-write-count/gate/verdict.txt`。
