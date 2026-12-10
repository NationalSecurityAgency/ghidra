# LS-4 后续 A 片 — 原生胶水分配（计数器 → 修热点 → 复测）

本计划接 `docs/programdb/evidence/ls4-m1/20261210-attribution/import-npp-alloc/report.md`
（`a5bebe7f0a`）：分配压力里 `14.6%` 落在 kh 模型对象、`7.4%` 落在 FFM 段、`4.06%` 落在每次取页的
`DataBuffer`。本片的目标不是"把分配都砍掉"，而是**先证明哪一处真的在发生**，只修测得出来的那一处，
再用同一把尺子复测。没有任何 accel 声明：墙钟在这些跑次里是 ±15% 噪声。

## 约束

- 只在 `l2/mem` 分支工作（工作树 `D:\prog\github\ghidra-l2mem`）；不碰 `master` 检出。
- 不改 ABI、不改读写语义；原生三开关与门禁脚本口径不变。
- 分配压力（`jfr view allocation-by-class/-site`）是主读数；墙钟只记录，不比较。

## 任务

### T1 计数器：把"谁在造对象"变成可断言的事实

- `db/buffers/NativeBufferMgrBackend`：`pinBuffer`/`createBufferView` 各计一次 `segmentViews`。
- `db/buffers/BufferMgr`：原生 `getBuffer`/`createBuffer` 各计一次 `nativeBufferWrappers`。
- `db/NodeMgr`：`getLongKeyNode` 计一次 `nodeObjects`（原生引擎走到的分支）。
- 三处计数在 `BufferMgr.dispose` 的 `L1-B1` 行里一起打印（沿用 `handleCalls=` 的位置）。
- 测试：`db.buffers.BufferMgrNativeViewLifecycleTest`（或同包新用例）断言——取页 N 次后
  `nativeBufferWrappers` 增加 N、`segmentViews` 增加 N，且 dispose 日志包含这三个数。
- 验收：`cargo`/gradle 编译通过，用例 PASS。

**状态：✔ 已实现（2026-12-10）。** 新增 `db/NativeAllocCounters.java`（三个 `AtomicLong` +
`summary()`），三处计数点：`NativeBufferMgrBackend` 的 `pinBuffer`/`createBufferView`、
`BufferMgr` 的原生 `getBuffer`/`createBuffer`、`NodeMgr.getLongKeyNode` 的缓存未命中分支；
`BufferMgr.dispose` 的 `L1-B1` 行末尾追加 ` segmentViews= bufferWrappers= nodeObjects=`。
用例：新 `db/NativeAllocCountersTest`（计数互不串、`summary()` 三个键）+ 
`BufferMgrNativeViewLifecycleTest.countersMoveOnEveryPinnedPage`（create 与 re-fetch 各推进两个计数）。
实测：`:DB:test -I native-mem.init.gradle` 两侧共 15 个用例全 PASS。

### T2 复测：让计数器告诉我们哪一处是热的

- 同一语料、同一开关跑一次门禁导入（`verify-index-stream.ps1`，process 模式），读 `L1-B1` 行。
- 只修计数最大的那一处；若三个数都远小于分配视图的份额，则本片到此为止（记录"分配视图的份额
  不等于我们的调用次数"，把结论写进证据，不硬修）。

**状态：✔ 已复测（2026-12-10）。** 一次 npp 导入（306.9 s，EXIT=0）终值：
`segmentViews=46,424,386`、`bufferWrappers=46,424,386`、`nodeObjects=38,828,668`；
单 manager `handleCalls=58,937,802`、`viewReleases=29,468,878`。三个数都**不是**"偶发热点"，
而是与借阅次数一比一。

### T3 修热点（按 T2 结果二选一）

- 若 `segmentViews` 大：`PinnedPage` 的段按 `(id, address, len)` 复用，`unpinBuffer` 时失效；
  不改变"不得跨 unpin 持有"的既有契约。
- 若 `nativeBufferWrappers` 大：`DataBuffer` 包装对象改为按 manager 复用（重置 `id`/`generation`/
  `dirty` 后再 `attachView`），同时保持 `outstandingViews` 的泄漏检测语义。
- 任一改动都要有"不改变行为"的用例：同一页二次取用得到同内容的视图、写后读一致、泄漏检测仍会报。

**状态：⛔ 按停车条件停（2026-12-10）。** 段与包装对象**一比一于借阅次数**，池化会让"release 后视图死亡"
这条契约失效（四条生命周期用例直接钉住它）；段对象绑地址、页逐出后地址复用，不可缓存。要消掉这 11.5%
只能改借阅模型（按 id 共享视图缓存），属设计变更。裁决见 `DA107`，证据见
`docs/programdb/evidence/ls4-m1/20261210-attribution/glue-counters/report.md`。本片没有改读写路径。

### T4 证据与台账

- `docs/programdb/evidence/ls4-m1/20261210-attribution/glue-counters/`：`command.txt`、`verdict.txt`、
  `report.md`（计数器读数 + 改前/改后分配视图的关键行）。
- 计划本文档回填各任务状态；`docs/programdb/decision-log.md` 发一条 DA（本片立项与结论；
  若 T2 判定"不值得修"，这条就记录否定结论）。
- 门禁：`verify-index-stream.ps1` PASS、`Native*Test` 全绿、`check-header-exports.ps1` 通过。

**状态：✔ 已落（2026-12-10）。** 证据 `docs/programdb/evidence/ls4-m1/20261210-attribution/glue-counters/`（`counters.txt`、`command.txt`、`report.md`、`gate/verdict.txt`）；裁决 `DA107`。门禁：`verify-index-stream.ps1`（process，npp）**RESULT: PASS**，`TOTAL tables=63 columns=55 served=124503 unsupported=10 fallback=0 mismatch=0`；`Native*` 相关用例（含新增计数用例）15 个全 PASS。

## 停车条件

- T2 三个计数合计 < 分配视图份额的一半 ⇒ 停，写否定结论。
- 修热点需要改 ABI 或改共享语义 ⇒ 停，升级为设计变更（新 DA），不在本片内做。
