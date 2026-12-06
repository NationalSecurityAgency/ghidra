# Task 14 phase A：安全分配消除报告

## 状态

- 实现与回归测试已完成并提交：`f94f8c4958 perf(db): reuse record and iterator decode buffers`。
- 所有指定功能测试通过；完整未改 G6 两轮仍为 **RED**，未修改 runner 或阈值。
- 因 G6 未通过，按任务要求未运行 `-SelfTest`。

## 实现

### A. `DBRecordCodec`

- 新增 `decode(Schema, long, byte[], int offset, int length)`，严格检查 null、负 offset/length、溢出安全的数组范围、截断和最终 consumed 长度。
- 新增 `encode(Schema, DBRecord, byte[] out)`，写入前检查 null/容量，返回精确记录长度；原全数组 `encode` 保持委托路径。
- 私有 `ByteArrayBuffer` 增加 base offset 与 logical length；所有 get/put 的 range check 与 big-endian 行为保持不变。

### B. `NativeTableStorage.get/put`

- per-thread `Scratch` 增加按容量增长的 `byte[]` 及其缓存 `MemorySegment` 视图。
- `get` 将 native segment 复制到 scratch 后立即 slice decode；`put` 直接编码到 scratch 后复制到 native segment。
- 保留 `MAX_BUFFER`、`nextCapacity`、buffer-too-small 重试与原有错误映射。

### C. `NativeRecordIterator`

- 移除 `List<Entry>`、每页 `Entry` 与每项 body `byte[]`。
- 每个 iterator 持有可增长 `pageBytes`，配合 `long[] pageKeys`、`int[] pageBodyOffsets`、`int[] pageBodyLengths`。
- 每页只从 native plane 整页复制一次；记录解码使用 slice codec。
- 页存储不复用 per-thread Scratch，避免同线程其它 table 操作覆盖。
- `close`/exhaustion 释放 page 字节数组和元数据；refresh 复用；反向重新锚定可重新分配并继续。
- forward/reverse、方向切换、stale page、delete-current、overflow retry、close/exhaustion 语义由现有与新增回归覆盖。

## TDD RED/GREEN

### RED

命令：

```text
gradle -p . :DB:test --tests db.DBRecordCodecTest --configure-on-demand --console=plain
```

观测：预期 RED。`compileTestJava` 失败，12 个调用点报告新 slice decode / caller-buffer encode API 不存在。

### GREEN

命令：

```text
gradle -p . -I docs/programdb/tools/native-table.init.gradle :DB:test \
  --tests db.NativeTableStorageTest \
  --tests db.DBRecordCodecTest \
  --tests db.TableStorageRoutingTest.testNativeIteratorRelocatesAfterSameTableWrite \
  --configure-on-demand --console=plain
```

观测：**26 tests / 0 failures / 0 errors / 0 skipped**。

| 套件 | tests | failures | errors | skipped |
|---|---:|---:|---:|---:|
| `db.DBRecordCodecTest` | 14 | 0 | 0 | 0 |
| `db.NativeTableStorageTest` | 11 | 0 | 0 | 0 |
| `db.TableStorageRoutingTest` | 1 | 0 | 0 | 0 |

新增回归包括：

- slice 非零 offset、严格范围、截断、trailing bytes、null。
- caller buffer 精确长度、oversized output 尾部不被覆盖、short/null output 拒绝且不部分写入。
- 变长 get/put 与 forward/reverse iterator 交错，验证 scratch/page 不串数据且已返回记录不保留复用数组。
- exhaustion 释放页后反向重新锚定并继续。

## 其它验证

| 验证 | 结果 |
|---|---|
| `NativeTablePersistenceTest` real mode | **5/5 PASS**，0 skipped |
| `run-l1-btree-cross-open.ps1` | **PASS**：directions 2/2、physicalDumps 16/16、semanticViews 8/8、productionFfmCursor 1/1、nativeFallbacks 0、indexedVariableChains 4/4 |
| `cargo test --lib` | **336 passed / 0 failed** |

## G6（完整未改，2 轮）

从干净提交 HEAD `f94f8c4958fc544fc5b63d2abb68161bf7090dfc` 运行：

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass \
  -File docs/programdb/tools/run-l1-btree-g6.ps1 \
  -Worktree D:/prog/github/ghidra-l1btree \
  -Evidence D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-alloc-g6 \
  -Rounds 2
```

Runner SHA-256：`25CAA8B8B72F4C21ADBC34A47271335C75B4AC63E531E34F17F5B2B1620999FB`。

### 原始轮次（秒）

| round | import OFF | import ON | open OFF | open ON |
|---:|---:|---:|---:|---:|
| 1 | 31.222 | 49.359 | 17.163 | 18.143 |
| 2 | 32.247 | 54.416 | 17.153 | 18.173 |

### 均值与门槛

| cycle | OFF mean | ON mean | delta | delta % | 门槛 | 结果 |
|---|---:|---:|---:|---:|---|---|
| import | 31.7345 | 51.8875 | 20.153 | 63.5050% | ≤2.1s 且 ≤5% | **RED** |
| open | 17.1580 | 18.1580 | 1.000 | 5.8282% | ≤2.1s 且 ≤5% | **RED** |

四个功能 run 的 metrics 均为 PASS，语义比较 8/8、knownNd=0、fallbackWarnings=0、truncatedSections=0、JFR=false；整体门禁由上述性能阈值判定为 RED。

历史 profiling/性能基线为 import OFF/ON `32.742/53.428s`、open `17.170/18.1745s`。本次 ON import 均值 `51.8875s` 较历史 ON 低 `1.5405s`，但 OFF 同时更低，且 import 仍远高于门槛；open 均值仅低 `0.0165s`，仍略高于 5% 相对门槛。该对比仅为描述，不构成因果结论。

## Concerns

- G6 仍为 RED：import 是主要差距，open 也略超相对阈值。本任务按范围未改 `openAt` 或 Rust 算法，不能据此宣称端到端性能达标。
- real-mode 日志仍出现 `gn_table_close ... bad handle` debug 信息，但 cross-open 的全部断言通过；未在本任务中调查该既有噪音。
- 构建输出包含既有 Rust dead-code/unused-import 与 Gradle deprecation 警告；无测试失败。未提交 build、JFR 或 native 产物。

## 证据

- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-alloc-evidence.json`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-alloc-g6/source-hashes.json`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-alloc-g6/runtime-hashes.json`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-alloc-g6/round-{1,2}-{java,native}/metrics.json`
