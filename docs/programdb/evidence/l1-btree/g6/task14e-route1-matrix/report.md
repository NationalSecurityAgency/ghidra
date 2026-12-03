# 路线 1：三项实现 + 逐项测量（task14e）

日期：2026-12-01
基线 commit：`0f1893d6a08d94dee0b46011f5ee22489dbdcc18`
开关（均默认关闭，关=HEAD 行为）：
- `-Dghidra.db.nativeCursor.rangeProbe=true`（单记录探针）
- `-Dghidra.db.nativeCursor.anchoredOpen=true`（方向无关锚点窗口，DA61）
- `ENV GN_BTREE_ZC_RELEASE=1`（零拷贝 release）

## 0. 结论（先看这里）

| 项 | 结果 | 结论 |
|---|---|---|
| 单记录探针 | 打开次数 −60.4%，但槽位 CPU 净 **+0.27 s** | 不划算：被消除的“空 open”只花 ~1.3 µs，探针本身 ~2.3 µs |
| 锚点窗口 | 每次 open 14–30 µs，槽位 CPU **+5.8 s**；16 KB 窗口会把 2 GB 堆打爆 | 拒绝：整叶窗口对定长/链式记录都过重 |
| 零拷贝 release | 槽位 CPU **−1.56 s**，页字节 −3.5 MB，墙钟 −3.1 s（噪声内） | 唯一正收益项，建议保留（默认关） |
| 距 1.745 s 门限 | 基线 ON−OFF ≈ 15.1 s；最好估计仍剩 **~12–13 s** | 三项叠加进不了门禁；批量 ABI 单独也不够 |

## 1. 测量口径

- 进程内槽位计时：`-Dghidra.db.nativeCursor.slotDiag=true`，统计
  `gn_table_iter_open` / `gn_table_iter_open_anchored` / `gn_table_iter_next_page` /
  `first|last_key_in_range` 的调用次数与周围墙钟纳秒，以及返回页字节数；
  `open_at_calls` 为 Java 侧每次方向性打开/重锚的次数。JVM 退出时打印
  `GN_SLOT_DIAG ...`。
- 墙钟：`build/wave4/run-import.ps1 -Mode on|off` 的 `WAVE3` 秒数，只作参考。
  **本次 OFF 三次实测 34.38 / 37.36 / 41.54 s**，漂移 ±4 s，远大于任何单项增量，
  因此墙钟不能用于四点的增减判断；下表以槽位 CPU 为准。
- 每个测量点只跑一对 OFF/ON（用户要求“逐项、各测一次”），未做多点平均；
  零拷贝的墙钟差在噪声内，需要更多重复才能确认。

## 2. 四点增量表（ON 侧，槽位实测）

| 点 | 开关 | open 次数 | open µs/op | open ns | anchor 次数 | anchor µs/op | anchor ns | probe 次数 | probe ns | next ns | 页字节 | 槽位 CPU 合计 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| P0 基线 | 全关 | 912,690 | 5.20 | 4.751 s | 0 | – | 0 | 0 | 0 | 0.159 s | 772.4 MB | **4.910 s** |
| P1 +探针 | probe | 361,048 | 11.20 | 4.044 s | 0 | – | 0 | 417,667 | 0.973 s | 0.157 s | 768.8 MB | **5.174 s** |
| P2 +锚点 | probe+anchor | 288,535 | 9.80 | 2.828 s | 221,386 | 32.7 | 7.239 s | 423,329 | 0.832 s | 0.114 s | 763.6 MB | **11.013 s** |
| P3 +零拷贝 | 全部 | 287,039 | 7.89 | 2.265 s | 220,566 | 30.0 | 6.613 s | 421,847 | 0.481 s | 0.097 s | 760.1 MB | **9.456 s** |

增量（后点 − 前点）：

| 增量 | open ns | anchor ns | probe ns | next ns | 槽位 CPU Δ | 墙钟 ON |
|---|---|---|---|---|---|---|
| 探针 | −0.706 s | 0 | +0.973 s | −0.003 s | **+0.267 s** | 56.60 → 56.52 |
| 锚点窗口 | −1.216 s | +7.239 s | −0.141 s | −0.043 s | **+5.840 s** | 56.52 → 55.66 |
| 零拷贝 | −0.563 s | −0.626 s | −0.351 s | −0.017 s | **−1.557 s** | 55.66 → 52.56 |

P0/P1 的 `open µs/op` 差异不是回归：探针消掉的是“空 open”（约 1.3 µs/次），
留下的是真正要编码整页的 open（约 11 µs/次），所以剩余 open 的均值升高、
总 open 时间只降 0.71 s。

## 3. 逐项说明

### 3.1 单记录探针（`first/lastKeyInRange`）

- 实现：Rust `cursor::first_key_in_range / last_key_in_range`（一次下降 + 兄弟链短走，
  不建游标、不编码页、不解码 body）；`engine.rs` / `ffi_table.rs` 导出
  `gn_table_first_key_in_range / gn_table_last_key_in_range`（`found` 标志）。
- Java 接入点：`AddressKeyRecordIterator` / `AddressKeyIterator` 的构造函数在
  “锚点记录不存在”时**延迟打开**，`hasNext/hasPrevious` 用探针判空；跨 keyRange
  回退也用探针判空。因此覆盖了 `checkValidAddressRange`、`getRecordAfter/Before`、
  `checkPseudoBody`（`AddressKeyIterator`）。语义等价：探针只回答“该方向有没有 key”，
  真正取记录仍走原 iterator/getRecord 路径；`AddressKeyRecordIterator` 的
  `hasPrevious` 跨 range 回退（占零产出 48.6%）也一并覆盖。
- 实测：零产出构造从 912,690 次 open 降到 361,048（−60.4%）。但探针 417,667 次、
  0.973 s（2.33 µs/次），而消除的空 open 合计只有 0.706 s（1.29 µs/次）。
  **净 −0.27 s（更差）**。原报告 1.6–2.1 s 的估算基于“所有 open 5.3 µs”，
  实测空 open 便宜得多，估算不成立。

  > 撤回已落实：该 1.6–2.1 s 估算在原始设计/估算文档与相关台账中已就地标注撤回；
  > 口径分析见 `../task14f-methodology-audit/report.md` §2.8 / §3.3。
- 可行性结论：需要更便宜的 key-only 叶扫描（避免 `Leaf::new` 全量解码）才可能转正；
  当前实现不值得默认开启。

### 3.2 方向无关锚点打开（DA61）

- 实现：`gn_table_iter_open_anchored` 返回锚点叶升序窗口 + `anchor_index` +
  `has_prev`/`has_more`；Java `openAt` 在开关下统一 `pageDirection=FORWARD`，
  页内步进纯 Java，反向越过窗口头用 `anchor-1, exclusive` 重锚（避免同叶死循环）。
- 正确性：`NativeTableStorageTest.testAnchoredOpenMatchesDirectionalIteration` 与
  HEAD 的四种序列逐键相等；跨开回归 8/8 通过。
- 实测：221,386 次锚点打开、7.24 s（32.7 µs/次），页字节 763.6 MB；相对 P1
  **槽位 CPU +5.84 s**。整叶窗口要解码叶内全部 body，是 HEAD 单页的 4 倍字节量。
- 内存：16 KB 窗口上限时，wave4 在 2 GB 堆下 `OutOfMemoryError`（518k 次 open、
  1.55 GB 页字节、550k 次锚点调用）。现已把上限压到 `INITIAL_PAGE_BUFFER`（4 KB），
  超出即回退 HEAD，才跑完（57.55 s）。
- 结论：整叶窗口方案不成立。继续做需要“锚点感知的叶内分页”（新 ABI），
  超出本次范围；建议 DA61 入口保留但默认关闭，不进入批量 ABI 的下一步。
- 实现前的 1.98 s “上限收益” 估算（设计文档 §5.1）已在原文档就地撤回；
  本节的 32.7 µs/次与 +5.84 s 是实测。见 `../task14f-methodology-audit/report.md` §2.9。

### 3.3 零拷贝 release

- 按 `task14c-prototype-a/prototype-a.patch` 正式化：`ReleaseData::{Borrowed,Owned}`、
  `plane_for`、`release_buffer_owned`、`release_all` 的 `Rc::try_unwrap` 所有权交接，
  env `GN_BTREE_ZC_RELEASE` 默认关。
- 实测：槽位 CPU −1.56 s（open −0.56、anchor −0.63、probe −0.35），页字节 −3.5 MB；
  墙钟 55.66 → 52.56 s（−3.1 s，但 OFF 漂移 ±4 s，不能单独归因）。
- 这是三项里唯一在槽位口径上明确为正的项。

## 4. 回归

- `cargo test --lib`：**359 passed / 0 failed**。
- `NativeTableStorageTest`（native DLL，`-I native-table-real.init.gradle`）：
  新增探针对拍、锚点对拍均通过；F1 的迭代器语义用例（前向/反向/页内翻向/跨页翻向/
  触底回弹/陈旧页/游标释放/删除最后一条）全部通过；仅既有
  `testCrudRoundtripThroughFfm` 失败（`gn_table_delete: fixed-length records
  required for node reads`，与本次改动无关）。
- 跨开：`BTREE_CROSS_OPEN PASS directions=2/2 physicalDumps=16/16 semanticViews=8/8
  productionFfmCursor=1/1 nativeFallbacks=0`。
- G2-sem：`round-1/2 × java/native` 四份 `compare.log` 均 `RESULT: PASS / SECTIONS: 8/8 /
  KNOWN-ND=0`。G6 周期门禁按预期失败：`OFF=34.319 ON=48.344 delta=14.025`
  （门限 2.1 s / 5%），这是本次要缩小的差距本身，不是新回归。
- 全量 `:DB:test`（native 初始化脚本）：**434 tests completed / 9 failed**，
  失败名单（与既有 9 条一致，均为删除/路由/并发类，非本次新增）：
  `RecoveryFileNativeTest.javaFallbackOwnerUsesJavaEvenWhenSourceIsNativeFileBacked`、
  `NativeTableStorageTest.testCrudRoundtripThroughFfm`、
  `TableConcurrencyTest.testLongKeyRecordIterator`、
  `TableConcurrencyTest.testLongKeyRecordIteratorReverse`、
  `TableStorageRoutingTest.testResetNativeStoragesOnlyWhenHandleChanges`、
  `TableStorageRoutingTest.testSaveAsKeepsStorageWhenNativeHandleIsUnchanged`、
  `TableStorageRoutingTest.testUnsupportedSchemaFallsBack`、
  `TableTest.testFixedSizeDeleteRecords`、`TableTest.testVariableSizeDeleteRecords`。
  `NEW_FAILURES=0`。

## 5. 门限差距与批量 ABI 的输入

- 基线（P0）ON−OFF 配对：56.60 − 41.54 = **15.06 s**（历史口径 16.83 s）。
- 三项叠加后，槽位 CPU 只比基线少 1.56 s（全部来自零拷贝）；探针 +0.27 s、
  锚点 +5.84 s，**叠加后反而比基线慢 4.55 s**。因此“三项全开”不是可发布配置。
- 最乐观估计（只取零拷贝、且假设墙钟与槽位同比例）：ON−OFF ≈ 15.1 − 1.6 ≈
  **13.5 s**，距 1.745 s 门限仍差 **~11.8 s**。
- 差距构成（实测 + 推断）：
  - Rust 表 ABI 槽位合计（P0）4.91 s，其中空 open 约 0.71 s；即使批量 ABI 把
    open/next 全部消掉，上限也只有 ~4.9 s。
  - 其余 ~10 s 不在当前槽位里：`hasRecord`/`get_body`/`put`/页缓存与
    BufferMgr 往返、Java 迭代器管理与记录适配、JNI 外围。**未插桩，属推断**。
  - 结论：批量 ABI 单独进不了门禁；必须先解释并削减那 ~10 s 的非 open 开销，
    否则即使 open 归零仍差 6–8 s。

## 6. 产物与还原

- 基线 commit：`0f1893d6a08d94dee0b46011f5ee22489dbdcc18`。
- 空转诊断（SlotDiag）已从源码移除并重建；最终产物（worktree）：
  - `DB.jar` `047A9356E73E3FE5B717F562E3EA50B1644D586A0301B9AFBA1432A09D654812`
  - `SoftwareModeling.jar` `78F7C9E2EF1026CC86DBB31E7B55BC750F6184708A30DD8E4305F649950783A8`
  - `ghidra_native.dll` `57C1FFD9BB8BFD04827355809B95DE2629BCF9C3A7A135579CB544A66C4526E0`
- 测量时带 SlotDiag 的 `DB.jar` 为
  `5CD331083CB79613FC5763B0C0BEC944ED502D2B7B9F6658D156F6253945608D`（仅供复现对照）。
- 主仓运行时 `D:\prog\github\ghidra` 已按 `build/wave4/runtime-backup` 还原：
  - `DB.jar` `C345E8A10CA71EF6A9EC95533ECCEFECF8EAAAC25F85C0FB28B04D51505E8489`
  - `ghidra_native.dll` `4FC2B2802C456D9744C566957794D8FA744E6CDF116C6C6A1E435A90AC6A0C3D`
  - `SoftwareModeling.jar` `2E1C75B40F29496E8CEBBB042805F673F53DA2145EBC640CD00913A67ABA9DFC`
