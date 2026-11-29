# L1 Table 门面与 DBRecord 编解码 scoped 验收记录

日期：2026-11-29（Asia/Tokyo）
依据：`design/l1-table-dbrecord-design.md`（DA58/DA59）、实施计划 `docs/superpowers/plans/2026-11-29-l1-table-dbrecord.md`。
结论：**本计划范围内的门面/编解码/ABI 契约验收通过；L1 主体未完成**。真实 B+ 树持久化、跨后端互开、真实 undo/redo 与 G6 不在本计划内，生产开关仍默认关闭。

## 1. 本计划交付

- **`DBRecordCodec`**（`Ghidra/Framework/DB/src/main/java/db/DBRecordCodec.java`）：flat record body 的 `encode/decode/isSupported`，严格复用 `DBRecord.write/read`；null/empty、变长、sparse、unknown field type、128 sparse 拒绝等边界按设计 §6 处理。
- **`TableStorage` 窄接口 + `NativeTableStorage`**（`TableStorage.java`、`NativeTableStorage.java`）：CRUD、双向迭代、统计、一致性检查、`closeIterator`、root/count 观测；FFM 下调用 `gn_table_*`，buffer-too-small 精确重试，错误按设计 §7.5 映射。
- **`gn_table_*` C ABI + 仅测试引擎**（`native/ghidra-native/include/ghidra_native_db.h`、`src/db/ffi_table.rs`、`src/db/table.rs`）：生产构建只导出返回 `GN_E_ILLEGAL_STATE` 的占位；`--features test-table-engine` 才链接进程内引擎，用于 ABI/FFM 合约验收。
- **`Table` 路由**（`Table.java`）：仅在选中 native 时路由 long-key 主表的 get/has/put/delete/范围删除/迭代/统计/一致性/rebuild 迭代；Master、index backing table、Field key、128 sparse、未知 field type 仍走 Java。**「选型阶段失败回退 Java」只对一种情形成立**，另一种必须区别对待（`Table.java:105-135`）：
  - **返回 null = 静默的 Java 回退**：`NativeTableStorage.tryOpen` 返回 null（三开关未全开 / DLL 不可用 / BufferMgr 是 Java / schema 不在白名单）时保留 Java B+ 树，不报错。
  - **抛出 = 不是回退**：`tryOpen` 抛 `IOException` 的选型失败不回退——`storageSelected` 未置位，后端保持未决，后续每次操作都会重试并再次抛出；native 已选中之后的失败同样直接抛出，绝不退回 Java（一张表不得半 native 半 Java，设计 §5.2、§8）。
- **三开关门控**（设计 §8）：`ghidra.db.nativeBufferMgr.enabled`、`ghidra.db.nativeManaged.enabled`、`ghidra.db.nativeTable.enabled` 必须全开；三者默认均未设置（等价 false）。
- 生命周期：`Table.closeStorage()` 在 `DBHandle` 关闭时先释放 native storage/cursor，再 dispose BufferMgr；reload 后按新 root 重开，**addIndex 不重置 storage**；`save`/`saveAs` 换源导致 BufferMgr native 句柄变化时，`DBHandle` 重置全部表 storage（`DBHandle.resetNativeStoragesIfHandleChanged`）。
- 非目标（本计划不做）：B+ 树节点格式与分裂/合并、二级索引持久化、`DBBuffer`/`ChainedBuffer` native 化、L1 总门禁。

## 2. 环境与提交

- worktree：`D:\prog\github\ghidra-l1table`，分支 `l1/table`，产品 head `2f2d9b3b40`。
- 本计划产品提交：`ec072fa965..2f2d9b3b40`（8 次提交，首个为 `a8e4ed028f`；`ec072fa965` 为计划文档 cherry-pick 后的起点）。
- 工具链：Gradle 9.9.1 / JVM 25.0.5；cargo 1.100.0 / rustc 1.100.0；Windows 11 x86_64。
- 测试 DLL：`native/ghidra-native/target-l1table/release/ghidra_native.dll`，`sha256 12c449d1c117d24e28b0cdd5a42a5f281f71467ac753a08e3e9bf8776559f159`（构建产物与 `target-l1table/` 不入库）。
- 所有数字均为本轮实际观测，原始日志在 `docs/programdb/evidence/l1-table/`。

## 3. 本次运行观测

### 3.1 Rust 全量库测试（Step 1）

命令（`native/ghidra-native`）：`cargo test --lib`
观测：`test result: ok. 220 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.75s`，退出码 0。
构成：master `8f0a09e4a9` 基线 212 + 本计划 8 项 `db::ffi_table::tests::*`。

### 3.2 Rust `gn_table_*` ABI 合约（Step 1，同上一次运行）

`db::ffi_table::tests` 8/8 通过：
`production_build_reports_the_engine_gate`、`open_get_put_has_delete_roundtrip`、`put_delete_return_root_and_flags`、`buffer_too_small_reports_required_bytes`、`iterator_forward_reverse_and_bounds`、`iterator_page_too_small_retries_without_position_change`、`statistics_and_consistency`、`close_dispose_and_bad_handle`。
其中 `production_build_reports_the_engine_gate` 逐字覆盖生产构建下 12 个 `gn_table_*` 导出（含 `gn_table_open`）以及内部 `ensure_linked` 入口全部返回 `GN_E_ILLEGAL_STATE`，并校验冻结的 `last_error` 文案。

### 3.3 默认模式 scoped Java 回归（Step 1）

命令（worktree 根）：

```
$GRADLE --configure-on-demand :DB:test --tests db.DBRecordCodecTest \
  --tests db.TableStorageRoutingTest --tests db.DBLongKeyTableTest \
  --tests db.DBIndexedTableTest --tests db.TableTest --tests db.TableConcurrencyTest \
  --tests db.DBTest --rerun-tasks -x :DB:processResources
```

观测：`BUILD SUCCESSFUL in 1m 1s`，退出码 0；三项开关均未设置。JUnit XML 汇总 **134 tests / 0 failures / 0 errors / 0 skipped**：

| 套件 | tests | failures | skipped |
|---|---|---|---|
| `db.DBRecordCodecTest` | 10 | 0 | 0 |
| `db.TableStorageRoutingTest` | 15 | 0 | 0 |
| `db.DBLongKeyTableTest` | 50 | 0 | 0 |
| `db.DBIndexedTableTest` | 24 | 0 | 0 |
| `db.TableTest` | 2 | 0 | 0 |
| `db.TableConcurrencyTest` | 11 | 0 | 0 |
| `db.DBTest` | 22 | 0 | 0 |

### 3.4 测试引擎构建 + native 模式 scoped 运行（Step 2）

构建命令（`native/ghidra-native`）：`cargo build --release --features test-table-engine --target-dir target-l1table` → 退出码 0（仅 4 条既有 dead-code/unused-import 警告），DLL 存在且 `sha256` 如上。

运行命令（worktree 根，先确认 DLL 存在再执行）：

```
$GRADLE --configure-on-demand -I docs/programdb/tools/native-table.init.gradle :DB:test \
  --tests db.NativeTableStorageTest --tests db.DBRecordCodecTest \
  --rerun-tasks -x :DB:processResources
```

观测：`BUILD SUCCESSFUL in 17s`，退出码 0；JUnit XML 汇总 **17 tests / 0 failures / 0 errors / 0 skipped**：`db.NativeTableStorageTest` 7（FFM 门面：CRUD、String/Binary、双向迭代、cursor 释放、buffer-too-small 重试、close dispose、三开关门控）+ `db.DBRecordCodecTest` 10（codec）。

### 3.5 默认关闭与失败不回退探针（Step 3）

| 探针 | 做法 | 观测 | 结论 |
|---|---|---|---|
| 默认（无 init script、无三属性） | `db.L1TableProbe default`（包内探针，编译于已构建 DB classes） | 三属性 `null`；`BufferMgr.getNativeHandle()=0`；`NativeTableStorage.isRequested()=false`；`tryOpen(...)=null` | PASS |
| 默认模式测试类 | `:DB:test --tests db.NativeTableStorageTest`（无 init script/无属性） | 7 tests：1 passed（`testTryOpenRequiresThreeSwitches`，对各关闭组合断言 `tryOpen==null`）、6 assume-skipped（1 passed、0 failed；`Assume` 因 `getNativeHandle()==0` 跳过 FFM 用例） | PASS |
| 关闭 managed 开关 | `db.L1TableProbe managed-off` + 测试 DLL（bufferMgr=true、managed=false、table=true） | `BufferMgr.getNativeHandle()=1`；`isRequested()=false`；`tryOpen(...)=null` | PASS（整表回退 Java） |
| 对照：三开 | `db.L1TableProbe all-on` + 同一 DLL | `isRequested()=true`；`tryOpen(...)=NATIVE` | PASS（证明上一条的 null 来自 managed 开关） |
| 选中后失败不回退 | 引用 `TableStorageRoutingTest.testNativeFailureDoesNotFallBack` 与 `testFailedSelectionDoesNotFallBack`（不重复写探针） | 两者在 3.3 运行中 PASSED：native get/put 失败按 `IOException` 抛出、storage 保持选中、Java 树未被使用；选型失败后再次操作仍失败，不清洗为 Java | PASS |

探针源码为一次性驱动，原文按文本入库：`docs/programdb/evidence/l1-table/probe/L1TableProbe.java.txt`（`.superpowers/sdd/.../probe/db/L1TableProbe.java` 的逐字副本）。三条探针的原始输出与实际 `java -cp` 命令行分别在 `probe-default-switches.txt`、`probe-managed-switch-off.txt`、`probe-all-switches-on-positive-control.txt`。复现时把该 `.txt` 复制为 `db/L1TableProbe.java`，用同样的 `-cp` 加 `-d <out>` 编译，再把 `<out>` 放到上面 `-cp` 中 probe out 的位置。

### 3.6 最终评审修复波复跑（2026-11-29，最终评审后）

本节数字是最终评审修复波（迭代器 modCount 迁移、`save`/`saveAs` 换源后的 storage 重置、rebuild 的 `maximumKey` 同步、`deleteAll` 根清理、白名单/生命周期测试）落地后的最新观测；§3.1–§3.5 保留 Task 5 当时的观测与其证据文件。

默认模式（无 init script，命令同 §3.3 并增加 `--tests db.NativeTableStorageTest`）：`BUILD SUCCESSFUL in 1m 6s`，退出码 0；JUnit XML 汇总 **150 tests / 0 failures / 0 errors / 9 skipped**：

| 套件 | tests | failures | skipped |
|---|---|---|---|
| `db.DBRecordCodecTest` | 10 | 0 | 0 |
| `db.TableStorageRoutingTest` | 22 | 0 | 1 |
| `db.DBLongKeyTableTest` | 50 | 0 | 0 |
| `db.DBIndexedTableTest` | 24 | 0 | 0 |
| `db.TableTest` | 2 | 0 | 0 |
| `db.TableConcurrencyTest` | 11 | 0 | 0 |
| `db.DBTest` | 22 | 0 | 0 |
| `db.NativeTableStorageTest` | 9 | 0 | 8 |

9 skipped = `NativeTableStorageTest` 的 8 项 native 用例（`Assume`：`getNativeHandle()==0`）加 `TableStorageRoutingTest.testNativeIteratorRelocatesAfterSameTableWrite`（同样需要 native 门）。

native 模式（`-I docs/programdb/tools/native-table.init.gradle`，`--tests db.NativeTableStorageTest --tests db.DBRecordCodecTest --tests db.TableStorageRoutingTest.testNativeIteratorRelocatesAfterSameTableWrite`）：`BUILD SUCCESSFUL in 19s`，**20 tests / 0 failures / 0 errors / 0 skipped**（9 + 10 + 1）。

Rust：`cargo test --lib` → **220 passed / 0 failed**（与 §3.1 相同；本次只在既有 ABI 用例内追加 `out_page == NULL && cap == 0` probe 断言，未新增用例）。

## 4. 与 brief 期望值的差异（已被本轮实测取代）

brief 的期望数字相对已落地代码是陈旧的，本记录只采用本轮观测值：

| 项 | brief 期望 | 本轮实测 | 原因 |
|---|---|---|---|
| `TableStorageRoutingTest` | 12 | 15 | Task 4 修复轮新增 3 项（含 `testFailedSelectionDoesNotFallBack`） |
| `NativeTableStorageTest`（FFM） | 6 | 7 | Task 3/4 修复轮补齐 close/iterator 用例 |
| Rust `db::ffi_table` ABI | 7 | 8 | Task 2 修复轮补 `production_build_reports_the_engine_gate` |
| Rust `cargo test --lib` | 212 + 未指明 | 220 | 212 基线 + 8 项 ABI 测试 |
| Step 2 合并计数 | 16 | 17 | 7 + 10 |

## 5. 未完成 / 未验证

- 真实 B+ 树持久化：本计划的 native 引擎是进程内测试引擎，不落盘、不实现节点分裂/合并；`.gbf` 中仍无原生主树。
- 跨后端 Java/native 互开：同一数据库被 Java 写过再由 native 打开（或反向）未验证；测试引擎不写持久树，无法做该对拍。
- 真实 undo/redo 数据：native 路由只依赖同一 BufferMgr 的物理 undo，未在真实库上验证 undo/redo 后主表数据与 root/count 的一致性。
- ProgramDB export compare（`compare-db.ps1` 8/8 exact）与 G6 门禁：本计划不重跑，也未在 native table 路由下取证。
- 生产开关：`ghidra.db.nativeTable.enabled` 仍默认 false（连同另两项），生产 DLL 的 `gn_table_open` 返回 `GN_E_ILLEGAL_STATE`，不会启用进程内测试引擎。
- **全量 `:DB:test` 不是全绿（1 项既有失败，与本分支无关）**：全量 400 tests 中 `db.buffers.RecoveryFileNativeTest.l0OnWithB1OffStillUsesJavaRecovery` 失败，原因是该用例需要 native managed 恢复环境（`-I docs/programdb/tools/native-managed.init.gradle`）才具备前提；已在 `83a6c19558`（本计划 Table 路由提交之前）复现同一失败。复现：`$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :DB:test --tests db.buffers.RecoveryFileNativeTest`。Task 5 的 scoped 验收 134/134 与 §3.6 的复跑 150 tests 均不含该用例。
- 因此**不得**把本记录解读为 L1 主体完成或 L1 G6 通过。

## 6. 评审遗留的已知限制（本计划未修）

- **`Table.rebuild()` 的 maxKey 扫描方向写反（既有缺陷，非本分支引入）**：遍历时用 `maxKey.compareTo(rec.getKeyField()) > 0` 保留的是**最小**长键（`Table.java:514-517`），随后的"只升不降"保护只在该最小值大于 `tableRecord.getMaxKey()` 时写回（`Table.java:525-527`），于是重建把最小值当作最大值上抬。`putLongKeyRecord` 用的是同一套 `maximumKey < recKey` 判断（`Table.java:1274-1277`），**该风险不是 native 路由特有**，Java 主表路径同样存在。后果不止观测值：`Table.getKey()` 为 `getMaxKey()+1`（`Table.java:800-806`）并被当作键分配器使用（如 `BigRefListV0.java:199` 直接 `getMaxKey()+1`），低估的 maxKey 会让分配器发出一个已存在的键，造成主键碰撞。可变字段 `maximumKey` 已在本轮修复中随 recordCount 一起同步（`Table.java:529-533`）；扫描方向按上游修复，本计划不改。
- **native 迭代器不持有 DBHandle 监视器**：路由迭代在 `synchronized(db)` 内创建，但跨线程读取不全程持锁；Task 4 评审记录为设计允许的偏差，待真实 B+ 树引擎落地时重新评估。
- 其余 Task 1–4 评审 Minor（错误文案一致性、少数分支未单测、per-thread scratch 未释放等）不阻塞本次 scoped 验收，随 B+ 树设计一并处理。

## 7. 证据清单（`docs/programdb/evidence/l1-table/`）

| 文件 | 内容 |
|---|---|
| `rust-cargo-test-lib.txt` / `rust-cargo-test-lib-counts.json` | `cargo test --lib` 全量日志与计数（220/0） |
| `rust-build-test-table-engine.txt` | `test-table-engine` release 构建、DLL 存在性与 sha256 |
| `java-default-scoped.txt` / `java-default-scoped-counts.json` | 默认模式 scoped Java 运行日志、命令、时间戳、XML 套件计数（134/0/0/0） |
| `java-native-scoped.txt` / `java-native-scoped-counts.json` | 三开 native 模式 scoped 运行日志与计数（17/0/0/0） |
| `probe-default-switches.txt` | 默认探针：`isRequested=false`、`tryOpen=null` |
| `probe-native-table-test-default-mode.txt` | 默认模式 `NativeTableStorageTest`：1 passed / 6 skipped |
| `probe-managed-switch-off.txt` | managed 关闭（其余两开、native bmgr 在）：`tryOpen=null` |
| `probe-all-switches-on-positive-control.txt` | 三开对照：`tryOpen=NATIVE` |
| `probe-no-fallback-tests.txt` | 选中后失败不回退的两项路由测试与日志行号 |
| `probe-summary.json` | 全部探针的结构化结论 |
| `probe/L1TableProbe.java.txt` | 探针驱动源码逐字文本（一次性驱动，供复现三条探针） |
| `final-review-fix-wave.md` | 最终评审修复波的逐项变更、RED/GREEN 证据与复跑计数（对应 §3.6） |
| `verification-summary.txt` | 上述命令/计数/边界的汇总 |

## 8. 结论

本计划交付的 `DBRecordCodec`、`TableStorage`/`NativeTableStorage` FFM 门面、`gn_table_*` ABI 与测试引擎、`Table` native 路由与三开关门控，均有可复现的 scoped 证据：Task 5 默认模式 134/134、native 模式 17/17，最终修复波复跑默认模式 150 tests（0 failed，9 skipped）、native 模式 20/20（§3.6），Rust 220/220，默认关闭、managed 关闭、选中后失败不回退三条门控探针均 PASS。真实 B+ 树持久化、跨后端互开、真实 undo/redo、ProgramDB 对拍与 G6 仍未验证，生产开关保持默认 false。
