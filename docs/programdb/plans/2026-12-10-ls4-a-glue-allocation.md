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

### T3 修热点（按 T2 结果二选一）

- 若 `segmentViews` 大：`PinnedPage` 的段按 `(id, address, len)` 复用，`unpinBuffer` 时失效；
  不改变"不得跨 unpin 持有"的既有契约。
- 若 `nativeBufferWrappers` 大：`DataBuffer` 包装对象改为按 manager 复用（重置 `id`/`generation`/
  `dirty` 后再 `attachView`），同时保持 `outstandingViews` 的泄漏检测语义。
- 任一改动都要有"不改变行为"的用例：同一页二次取用得到同内容的视图、写后读一致、泄漏检测仍会报。

### T4 证据与台账

- `docs/programdb/evidence/ls4-m1/20261210-attribution/glue-counters/`：`command.txt`、`verdict.txt`、
  `report.md`（计数器读数 + 改前/改后分配视图的关键行）。
- 计划本文档回填各任务状态；`docs/programdb/decision-log.md` 发一条 DA（本片立项与结论；
  若 T2 判定"不值得修"，这条就记录否定结论）。
- 门禁：`verify-index-stream.ps1` PASS、`Native*Test` 全绿、`check-header-exports.ps1` 通过。

## 停车条件

- T2 三个计数合计 < 分配视图份额的一半 ⇒ 停，写否定结论。
- 修热点需要改 ABI 或改共享语义 ⇒ 停，升级为设计变更（新 DA），不在本片内做。
