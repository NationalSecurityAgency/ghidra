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

- **T1 勘察（已完成，2026-12-11）**：结论 **补最小接线，不需扩 ABI**。
  - 主表行读代码已全接线（`NativeTableStorage.tryOpen` 三开关 `:481-483` + 白名单；CH schema `Long,Byte,Int,Int,String,String,Long` 全在 0..7 内、无稀疏，满足 `DBRecordCodec.isSupported`）；差的只是一轮打开三开关。
  - 按地址取历史的查询走 `Table.indexIterator` → `keyIterator` → `PrimaryKeyIterator` 主键流，**未**碰到已接线的 `nativeIndexIterator` 钩子（那条是「唯一索引值流」，CH 不用）。CH 索引键形 `IndexField(Long,Long)` = `0x33` 定长，无障碍，纯路径未接。
  - 缺口只有一处（Java 侧）：`FieldIndexTable.keyIterator(Field,Field,boolean)` 加原生分支 + 新增 `db/NativePrimaryKeyIterator.java`（镜像 `NativeIndexFieldIterator`，但逐主键产出、不去重——同一地址多条历史须逐条返回）；需复用的符号 `gn_table_open`/`gn_table_raw_iter_open_range`/`gn_table_raw_iter_next_page`/`gn_table_iter_close`/`gn_table_get_shape` 均已导出且头文件已声明。
  - StringField 两列（`String Data` diff 文本 + `User`）：主表行读走「内核搬扁平 body + Java `DBRecordCodec.decode` 解码」，逐行判读须比解码后字符串（含 null/空串之分），五列定长可字节直比。
  - 坑：raw cursor 打开惰性、原生 BufferMgr 缺席时抛 `IOException` 而非回退（`NativeRawKeyCursor.java:138-144`）；T3 证据环境须保证原生 BufferMgr 在场或显式定回退策略。`servedRows` 只在 `NativeIndexFieldIterator.take` 自增，接线前后对比它可证 CH 查询是否真走内核。
- **T2 接线（已完成，2026-12-11）**：`FieldIndexTable.keyIterator(Field,Field,boolean)` 加 `nativePrimaryKeyIterator` 试探分支（开关开且非变长索引键时走内核流，否则记不支持回退 Java；`keyIteratorBefore/After` 先留 Java 并记 `recordUnsupported`）+ 新增 `db/NativePrimaryKeyIterator.java`；界限翻译复用 `NativeIndexFieldIterator.bounds`，字节解码复用 `newField()+setBinaryData` 模式；`delete()` 委托 `primaryTable.deleteRecord(lastPrimaryKey)` 保留现语义。写面与 `StringDiff` 语义不动。
  - 落地偏差（据实记）：`NativeIndexFieldIterator` 仅增两个包私有计数包装 `recordServed()`/`recordTurnaround()`（共享计数器供 T3 的 `servedRows` 判据），既有逻辑零改动；`keyIteratorBefore/After` 未补 `recordUnsupported`（本任务只授权单重载接线，留待后续里程碑裁决）；开关复用 `ghidra.db.nativeL2IndexRow.enabled` 同源开关（不另加新开关）。
- **T3 证据（已完成，2026-12-11）**：(a) 同 JVM 对拍：`NativeIndexRowStreamTest` 同模式加主键流用例（开关 OFF/ON 两轮主键序列逐项一致 + `servedRows` 增量 == 总行数（不去重）+ fallback 增量 == 0），原生 BufferMgr 夹具（`ChainedBufferNativeTest.findNativeDll()`）；(b) 差分脚本双腿（开关 ON/OFF）逐行一致，npp + shell32 两语料；(c) 无 JVM 读库证据（`dbdump --verify` + oracle，`Comment History` 主表与 `#0` 索引各一份）；(d) 头部/导出门禁与单测全绿。
  - 拆分：T3a = (a) 先行（与接线同树、同 JVM）；T3b = (b)+(c) 随后。
  - 结果：T3a 16/16 PASS（`TEST-db.NativeIndexRowStreamTest.xml`，运行时 `tools/...` 同文件模式；新增两用例前向/反向主键序列逐项一致、`servedRows` 增量 == 查询行数、`fallbackWarnings`/`unsupportedIterators` 增量 == 0）；T3b 两语料各两表 VERIFY PASS、exit 0（npp 主表/#0 count=4399、shell32 两表 count=8564，均为当场同文件 oracle；证据 `evidence/ls2b-m1/20261211-nojvm-{npp,shell32}/`，脚本 `tools/verify-ls2b-nojvm-read.ps1`）；门禁 `check-header-exports.ps1` 211=211 PASS。CH 主表每行写墙钟 `Date`，故 T3b 严禁跨文件比 bodyfnv（同文件对拍，provenance 绑定 sha256）。
- **T4 台账**：片设计 §0 现行态、STAGE-INDEX 状态行（分支内只写证据路径，状态单元格按 §6.1 规则 2 不动）、`DA-待定-ls2b` 补结果段；提交。

## 3. 验收口径

> 口径注（2026-12-11 收口）：第 1 项「逐行一致」在 T3 的实际落地是 (i) 同 JVM 两轮主键序列逐项 `assertEquals`（T3a）与 (ii) 无 JVM digest 三项逐值一致（count/keyfnv/bodyfnv + provenance，T3b），不是逐行文本 diff；后者在 CH 主表不可行（行含墙钟 `Date`，跨文件 bodyfnv 必漂移）。StringField 两列的 null（-1）/空串（0）之分在线上字节上可区分，digest 口径已覆盖。

1. 差分：两语料逐行一致（行数按证据原文：npp 基线库 `Comment History#0` 4,399 键；主表行数以当场 oracle 为准，不引用 2026-12-09 的旧行数）。
2. 无 JVM：`verify-nojvm-read.ps1` 的 PASS/FAIL + exit code；空表/缺表不许假 PASS。
3. 门禁：`check-header-exports.ps1` PASS；`cargo test --offline` 与相关 Java 单测全绿。
4. 回退：开关关 = Java 路径，行为与开工前逐字节相同。

## 4. M2 前置量测（2026-12-11，分支同步后）

- 方法：`CommentHistoryAdapterV0` 五方法静态计数探针（临时注入、量毕回滚），npp `import+analysis` 一轮（真实分析路径，Java 引擎腿）。
- 读数：`create=52563 update=0 delete=0 byAddress=0 all=0 dataLen=0`（证据 `evidence/ls2b-m2/20261211-write-census/`）。
- 结论：写面只有 `createRecord → putRecord` 在真实负载下被调用（52,563 次/轮，与 §0 的 56,512 同量级）；`update`/`delete` 为 0，M2 若立项范围只能是 CH 行编解码归内核，不做 update/delete 面。`dataLen=0` 为删除型 diff 主导（`addCommentHistoryRecord` 旧注释→空，`textDeleted` 的 text=null），单列不入裁定。
- 停车口径：CH 写发生在分析期（非 LS-4 M3 的「仅初始化期」），M2 立项须单独论证 `putRecord` 占比收益再做；本轮只落量测与裁定。

## 5. 停车条件

- 勘察发现读面已有完整接线且差分既有证据覆盖（`LS-4` 的 90,007 键含 `Comment History#0`）→ M1 降级为「验证收口」：只跑 T3、写台账，不为接线而接线。
- 发现需要改 `stringdiff` 语义或事件面 → 停，记 DA 回 master 裁决。
