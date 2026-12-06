# `:DB:test` 正确性回归：native 表生命周期缺陷

记录一次完整 `:DB:test` 门禁运行的结果。**当时的结论是门禁未通过**（§0–§7 为原始观测）；
根因定位、修复与最终全绿证据见 §8，修复后整体门禁为 GREEN。

## 0 结论

| 运行 | 用例 | 失败 | 错误 | 跳过 |
|---|---:|---:|---:|---:|
| native（`native-table-real.init.gradle`，三开关 true） | 437 | **2** | 0 | 3 |
| java 基线（DLL 可用，三开关 false） | 437 | **2** | 0 | 21 |
| native 隔离复现（仅 `db.NativeTablePersistenceTest`） | 5 | **2** | 0 | 0 |

- 两个失败用例在三种配置下完全相同，且隔离运行可确定性复现，不是偶发或测试间污染。
- 这两条失败已定位并修复，修复与最终全绿验证见 §8。历史运行中的 `java-contract` 失败
  也已定位并修复，见 §8.4.2。
- java 基线无法用于隔离：两个用例的驱动 `LifecycleDriver.main()` 自己把三个开关硬编码为
  `true`（`NativeTablePersistenceTest.java:684-686`），只要 DLL 可用就一定走 native 路径。
- 当时被测 DLL `349e02c3…` 不同于上次全绿记录的 `db185a84…`（434 tests / 0 failed / 26 skipped，
  见 `../task15-phase1-image-store/report.md`）。该 DLL 构建于 `c43ee16e7d` 和
  `538abc2ae1` 之后；最终生产 DLL 为 `6e04447e…`，见 §8.3。
- 两次完整运行的 gradle 都打印 `BUILD SUCCESSFUL`、退出码 0，同时存在失败用例（见 §5）。

## 1 运行配置与产物

全部在 worktree `D:\prog\github\ghidra-l1btree` 内，未触碰主仓库。

```
native      gradlew.bat -p . --configure-on-demand --console=plain \
              -I docs/programdb/tools/native-table-real.init.gradle :DB:cleanTest :DB:test
java 基线    gradlew.bat -p . --configure-on-demand --console=plain \
              -I build/l1-btree-dbtest/java-baseline.init.gradle :DB:cleanTest :DB:test
隔离复现     同 native，追加 --tests db.NativeTablePersistenceTest
```

`java-baseline.init.gradle` 是本次新增的 `native-table-real.init.gradle` 变体：保留 DLL 路径
与 build-id 资源写入，只把 `ghidra.db.nativeBufferMgr.enabled` / `nativeManaged.enabled` /
`nativeTable.enabled` 改为 `false`。已归档到本目录。

被测产物：`native/ghidra-native/target-l1table/release/ghidra_native.dll`
sha256 `349e02c33242a806b7cf11b7fc2861a3288f2d19a601cf6a66ad84ceaca630a3`
（构建时间 2026-12-04 13:23，晚于 Rust 源码最新修改 12:46）。Java 侧由本次 gradle 重新编译。

本目录归档：

| 文件 | 内容 |
|---|---|
| `native.log` / `java-baseline.log` / `java.log` / `repro-native.log` | 四次运行的完整 gradle 输出 |
| `native-results/` / `java-baseline-results/` | JUnit XML 报告 |
| `java-baseline.init.gradle` | 本次新增的基线配置 |
| `summary.json` | 机器可读汇总（计数、失败用例名、DLL 哈希、嫌疑提交） |
| `repro-native-fixed.log` / `gate-fixed.log` | 修复后的隔离复现与完整门禁输出（见 §8.3） |

## 2 失败用例与失败点

两个用例失败在**同一处**：

- `db.NativeTablePersistenceTest#nativeTransactionsUndoRedoSaveAndSaveAsInvalidateCursors`
- `db.NativeTablePersistenceTest#nativeReloadReopensStorageWithoutPins`（在第 161 行
  `runDriver(classes, store, "transaction")` 处失败，即同一个 `transaction` 阶段）

失败栈：

```
java.lang.AssertionError: production native table required for LifecycleVariable
  at LifecycleDriver.verify(NativeTablePersistenceTest.java:786)
  at LifecycleDriver.transaction(NativeTablePersistenceTest.java:962)
  at LifecycleDriver.main(NativeTablePersistenceTest.java:688)
```

`transaction()` 在第 961 行打开**第二个**会话（`Session.openManaged(store)`），第 962 行
`verify(session.db, 2)` 断言 `table.hasNativeStorageForTest()` 为真。

## 3 观测到的子进程事件序列

驱动运行在子进程里，其输出被捕获进 JUnit 失败消息。顺序如下：

```
L0 native buffer manager ACTIVE dll=... abi=0x10000
L0 native BufferMgr ACTIVE (Java-side planes: parameters, pre-cache and recovery; ...)
L1 native table ACTIVE dll=... abi=0x10000
gn_table_close failed: gn_table_close: bad handle
gn_table_close failed: gn_table_close: bad handle
L1-B1 BufferMgr dispose impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=18642
L1 native tables fall back to Java: another native buffer manager has the same source file open (LifecycleFixed)
L1-B1 BufferMgr dispose impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=16
Exception in thread "main" java.lang.AssertionError: production native table required for LifecycleVariable
```

三点值得注意：

1. 两次 `gn_table_close: bad handle` 出现在 Java 的**正常**关闭路径上
   （`NativeTableStorage.java:1384-1388`），说明表槽在 Java 关闭之前就已从 native 注册表移除。
2. 回退告警出现在第一个会话 `dispose`（`handleCalls=18642`）**之后**、第二个会话打开之时。
3. 告警文本既可能来自"共享计数 > 1"，也可能来自"探测本身抛异常"
   （`NativeTableStorage.java:526-531` 把探测失败按共享处理）。日志中**没有**出现
   `L1 native shared-file probe failed` 这一 `Msg.debug` 行，而同一次运行里其它 `Msg.debug`
   行（如 `L1-B1 BufferMgr dispose`）是可见的，因此推断探测成功且返回计数 > 1。
   这一步是从"日志缺失"推出的，未直接观测计数。

## 4 已核实的代码事实

| 事实 | 位置 |
|---|---|
| 三个开关同时开启才请求 native 表 | `NativeTableStorage.java:451-454` |
| 共享源文件时整体退回 Java 路径 | `NativeTableStorage.java:495-506` |
| 共享判定 = `gn_bmgr_get_shared_handles > 1`；探测异常按共享处理 | `NativeTableStorage.java:517-532` |
| `SHARED_PATHS` 注册表；`PathShare` 随 `Bm` 析构才递减并清理 | `bmgr.rs:377-428` |
| 注册发生在 `Bm::open` | `bmgr.rs:570` |
| `shared_handle_count` / `is_shared` | `bmgr.rs:772-781` |
| `gn_bmgr_dispose` 取走槽位 `Arc`，最后一个引用消失时才真正析构 `Bm` | `ffi_bmgr.rs:314-334` |
| `gn_bmgr_close` 只标记 `closed`，**不**取走 `Arc` | `ffi_bmgr.rs:278-309` |
| `Engine` 持有 `Arc<Mutex<Bm>>` | `engine.rs:23` |
| `Session` 持有 `Arc<Mutex<Engine>>` | `engine.rs:378`、`engine.rs:574-579` |
| `dispose_table` 只清 `tables` 与 `cursors`，**不**清 sessions | `engine.rs:547-562` |
| `close_table` 先要求 `known_table_cell`，槽位不在即 `bad_handle` | `engine.rs:512-513` |
| `session_close` 正常 `drop(Box<Session>)` | `engine.rs:584-597` |
| Java `BufferMgr.dispose()` 确实调用 `nativeMgr.dispose(nativeHandle)` | `BufferMgr.java:671-679` |

### 推论（未直接观测）

有 `Engine` 或 `Session` 的 `Arc` 在 `gn_bmgr_dispose` 之后仍然存活，`Bm` 因此没有析构，
`SHARED_PATHS` 中该路径的计数停在 1；下一个会话在同一文件上再注册一次变成 2，触发
`isSharedSourceFile` 为真，L1 native 表整体退回 Java，`verify()` 的
`hasNativeStorageForTest()` 断言失败。

这条链同时解释了 §3 中的现象 1（表槽被提前移除，导致后续 `gn_table_close` 拿到坏句柄）
和现象 2（回退发生在第一个会话 dispose 之后）。**尚未定位到具体是哪一个 `Arc` 泄漏**，
也未排除"表槽被提前移除"与"计数泄漏"是两个独立缺陷。

## 5 门禁完整性问题

`gradle/root/test.gradle:302` 设置了 `task.ignoreFailures true`，作用于所有 test 任务
（`gradle/javaTestProject.gradle:160` 同样设置）。因此：

- 本次两次完整运行都打印 `BUILD SUCCESSFUL`，gradle 退出码 0，同时分别有 2 个失败用例。
- 任何以 gradle 退出码或 `BUILD SUCCESSFUL` 判定通过的门禁脚本，对测试失败是**空门禁**。
- 必须从 JUnit XML（`build/test-results/test/*.xml`）统计 `failures` / `errors` / `skipped`，
  或显式关闭 `ignoreFailures`。

另有一个统计陷阱：按 `*-results/*.xml` 这类跨目录 glob 汇总会把多个模式的结果叠加
（本次曾出现 native 被计成 56 suites / 874 tests，即 java 的 28 / 437 的两倍）。统计必须
按模式目录分别进行。

## 6 与 G6 性能工作的关系

- 嫌疑提交 `c43ee16e7d` "perf(db): cut native table import delta from 12.08s to ~4.0s"，
  改动覆盖 `NativeTableStorage.java`（+1261）、`Table.java`（+350）、`BufferMgr.java`、
  `NativeBufferMgrBackend.java`、`bmgr.rs`（+292）、`engine.rs`、`cursor.rs`（+1022）。
- 此前独立测得的导入回归（native 相对 java 约 +2.0 s，全部落在 import 阶段）与本文件的
  正确性失败都指向这同一个提交之后的产物。
- 按 DA63「不惜代价达成 G6 门禁」，当前代价已经越过正确性这条腿：在 G6 性能门禁通过之前，
  `:DB:test` 存在可复现失败。

## 7 未验证项（原始记录）

以下为当时运行后的未验证项；其中“具体 Arc 泄漏”和“未运行 cargo test”已在 §8 中
更新（前者证明不是必要前提，后者已执行）。并发门禁、崩溃恢复门禁仍未运行。

- 未运行 `cargo test`（native 侧单元测试）。
- 未运行并发门禁、崩溃恢复门禁。
- 未定位 `Engine` / `Session` 的具体泄漏点，未排除"表槽提前移除"是独立缺陷。
- 未验证该失败在 `c43ee16e7d` 之前的产物上是否通过（本机无 `db185a84…` 那份 DLL）。
- 语料覆盖仅有 `WinHelloCPP.exe`（110,592 B，86 个函数），未做多语料回归。
- `java.log` 那次运行（437 / 1 failed / 57 skipped）**已作废**：未带 init gradle，native 不可用，
  57 个用例被 `Assume` 跳过，唯一未写 `Assume` 的
  `RecoveryFileNativeTest#l0OnWithB1OffStillUsesJavaRecovery` 因此失败。在
  `java-baseline.log`（DLL 可用）中该用例通过，确认是运行配置问题而非产品缺陷。

## 8 根因定位与修复（2026-12-04 补记）

### 8.1 根因

`Bm::dispose()` 只清空缓冲区/检查点/固定页等状态（`bmgr.rs:691-723`），**没有释放
`Bm.share`（`SHARED_PATHS` 注册）**。该注册此前只在 `Bm` 整体析构时由
`PathShare::drop` 递减（`bmgr.rs:377-428`），但 `Bm` 常被其它所有者保活：

- `Engine` 持有 `Arc<Mutex<Bm>>`（`engine.rs:23`），`Session` 持有
  `Arc<Mutex<Engine>>`（`engine.rs:378`、`engine.rs:574-579`）；
- native 操作使用的线程本地 `OpJournal` 池（`engine.rs:116-137`）会保留最近一次
  使用的管理器的强引用 `Arc<Mutex<Bm>>`（`node.rs:815-837` 的 `OpJournal.bm`，
  `node.rs:887-893` 的 `reset`）；
- `gn_bmgr_dispose` 只取走 `ffi_bmgr` 槽位中的 `Arc`，无法回收其它所有者的引用
  （`ffi_bmgr.rs:314-334`）。

因此第一个会话 `dispose` 后，`Bm` 未必析构，`SHARED_PATHS` 对该路径的计数仍停在 1。
`transaction()` 第 961 行第二个 `Session.openManaged(store)` 在同一路径再注册一次，
计数变成 2；`NativeTableStorage.tryOpen` 的 `isSharedSourceFile` 读到
`gn_bmgr_get_shared_handles > 1`（`NativeTableStorage.java:517-532`），于是整体退回
Java 表，`verify()` 第 786 行的 `hasNativeStorageForTest()` 断言失败。这解释了 §3 的
现象 2，也说明 §4 的“具体 Arc 泄漏”不是必要前提：**不需要任何 `Arc` 真正泄漏，只要
`Bm` 在 dispose 后仍被线程本地池短暂保活，注册残留就足以触发回退**。
`gn_table_close: bad handle` 是**另一个独立缺陷**，不是本条根因的另一面：它由
`BufferMgr.doSetSourceFile` 先替换管理器句柄、`DBHandle.resetNativeStorages` 之后才关闭
旧表造成，与 `SHARED_PATHS` 计数无关，详见 §8.4。

### 8.2 修复

- `native/ghidra-native/src/db/bmgr.rs`：`Bm::dispose()` 在 `self.disposed = true;`
  之后新增 `self.share = None;`，释放 `SHARED_PATHS` 注册，并更新相关文档注释。
  理由：一个已 dispose 的管理器不再是“打开”的源文件用户，共享计数应描述活着的
  管理器，而不是偶然存活的 `Arc<Mutex<Bm>>`。这是无条件的，不依赖清理发生在
  哪个线程（线程本地 journal 池无法跨线程保证清理）。
- `native/ghidra-native/src/db/btree/tests.rs`：新增 Rust 回归测试
  `a_disposed_manager_no_longer_counts_as_open()`。它显式保留一个
  `Arc::clone(&bm1)` 模拟 journal 池的强引用，dispose 后断言
  `shared_handle_count() == 0`，再在同一路径打开第二个管理器并断言计数为 1、
  `!is_shared()`。

- `native/ghidra-native/src/db/btree/engine.rs`：`close_table()` 不再把
  `validate_bm` 失败当作关闭失败。管理器已在 `gn_bmgr_dispose` 中被注销时，表仍可安全
  关闭（`Bm::dispose` 已释放 pins，`dispose_table` 仍会移除句柄）。新增 Rust 测试
  `close_table_tolerates_a_disposed_manager_handle()`。
- `native/ghidra-native/src/db/table.rs` + `ffi_table.rs`：test-only flat engine
  新增按 `(buffer manager, root buffer id)` 保存行快照的逻辑，`open_table(root >= 0)`
  会恢复上一次写入的行；put/delete 会同步更新快照。新增 Rust 测试
  `reopen_same_root_restores_rows_on_same_manager()`，并更新
  `persistent_engine_is_linked_by_default()` 对先 dispose 管理器再 close 表的预期为 OK。

### 8.3 验证（修复后）

| 验证 | 结果 |
|---|---|
| 新增 Rust 回归测试（修复前） | 失败：`assertion left == right failed: a disposed manager must release its path registration / left: 1 / right: 0`（`tests.rs:4576`） |
| 新增 Rust 回归测试（修复后） | 通过：`a_disposed_manager_no_longer_counts_as_open ... ok` |
| `cargo test --lib`（最终） | `381 passed; 0 failed`；含上述三个新回归测试 |
| `cargo build --release --target-dir target-l1table` | 成功；新 DLL sha256 `6e04447e59b78e31d72f918e8b6a6e1d228876e115ef637978326801a64c50ea`（旧 DLL 为 `349e02c3…`） |
| 隔离复现 `:DB:cleanTest :DB:test --tests db.NativeTablePersistenceTest`（`native-table-real.init.gradle`，日志 `repro-native-fixed.log`） | Gradle BUILD SUCCESSFUL；JUnit XML `tests=5 failures=0 errors=0 skipped=0`，5 个用例全部 PASSED；子进程输出 `BTREE_LIFECYCLE_PHASE PASS phase=transaction impl=NATIVE pins=0`，原来的 `L1 native tables fall back to Java: another native buffer manager has the same source file open (LifecycleFixed)` 消失 |
| 完整门禁 `run-l1-btree-gate.ps1`（最终 `build/l1-btree-gate`） | **整体 GREEN**：`java-default` 166 tests / 0 failures / 20 skipped，`java-real` 5 / 0 / 0，`java-contract` 20 / 0 / 0；三个阶段的 `*-junit.txt` 都是 `GREEN`，`gate-summary.txt` 为 `PASS: real fixed-tree smoke plus fixed and variable/sparse Java/native cross-open and transaction lifecycle`。`java-real` 中 `nativeTransactions…`、`nativeReload…` 均 PASSED，并出现 `BTREE_LIFECYCLE_PHASE PASS phase=transaction/reopen/reload impl=NATIVE pins=0`。 |
| `gn_table_close: bad handle` | 最终门禁日志中 0 次（早期 `gate-fixed.log` 为 8 次、隔离复现为 15 次）；根因见 §8.4，已由 `close_table` 容忍已 dispose 的管理器修复。 |
| 发布 DLL / build-id | 现在 `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` 与 `build/resources/main/ghidra_native_build.properties` 同为 `75bd2c1c51a9ebe4a6c0abbbb6c28b8b2b9a4e9261d7865ac82ef7bace05bcfd`，直接跑 `:DB:test` 不再出现 build-id mismatch。真正 real-mode 仍以门禁脚本移开该 DLL 后的 `target-l1table` DLL 为准。 |

### 8.4 独立缺陷与遗留项的处理

#### 8.4.1 `gn_table_close: bad handle`（已修复，独立于 §8.1）

原因是调用顺序：`BufferMgr.doSetSourceFile`（`BufferMgr.java:1461-1471`）先 dispose 旧
管理器句柄，`DBHandle.save/saveAs` 的 `finally` 再通过
`resetNativeStoragesIfHandleChanged` 关闭绑定到旧管理器的表
（`DBHandle.java:839-853`、`868-905`、`795-814`）。此时 `engine::close_table` 里的
`validate_bm` 向 `ffi_bmgr::lookup_cell(oldHandle)` 查询旧句柄，只拿到 dispose 后的
tombstone，于是返回 `GN_E_BAD_HANDLE`；Java 侧 `NativeTableStorage.close()` 只把该错误
记入 `Msg.debug`，`gn_table_dispose` 仍然正常释放表槽，所以此前不影响功能。
修复为 `close_table` 不再要求 `validate_bm` 成功；该管理器已经被 dispose，pins 已由
`Bm::dispose` 释放，关闭表仍可正确推进 view_epoch、标记游标并由 `dispose_table` 移除
句柄。新增 `close_table_tolerates_a_disposed_manager_handle()`，最终门禁日志中该告警
为 0 次。

#### 8.4.2 `java-contract` 阶段失败（test-engine 语义不一致，已修复）

此前 `db.NativeTableStorageTest#testRecordViewFallsBackToWindowReadWithoutPageImages`
失败于 `expected:<10> but was:<-1>`，原因不是 §8.1 的修复，而是 test-only flat engine
的 `table.rs:196-224` 在 `open_table` 中忽略 `root_buffer_id`，第二次打开时创建空表；
Java 用例（`NativeTableStorageTest.java:163-198`）却期望通过同一 `rootBufferId` 恢复
第一次写入的 6 条记录。修复为 test-only engine 按 `(buffer manager, root buffer id)`
保存行快照；put/delete 同步更新，重新打开已有 root 时恢复行。生产 L1 B+ tree 引擎未
改动。新增 `reopen_same_root_restores_rows_on_same_manager()` 回归测试。最终
`java-contract` 阶段为 20 tests / 0 failures / 0 errors / 0 skipped，整体门禁 GREEN。

保留的历史证据：该失败最初在 `git stash push -- native/ghidra-native/src/db/bmgr.rs`
后的基线 DLL 上也以同样断言复现，证明它与共享计数修复无关。

### 8.5 门禁口径修正

`run-l1-btree-gate.ps1` 的 `Assert-JunitGreen`（`docs/programdb/tools/run-l1-btree-gate.ps1:44-78`）
从 JUnit XML 汇总 tests/skipped/failures/errors，发现 `java-contract` 的 `failures=1`
时会主动抛异常，因此**门禁脚本本身不是空门禁**。空门禁只针对裸 gradle 调用：
`gradle/root/test.gradle:302` 与 `gradle/javaTestProject.gradle:160` 设置
`task.ignoreFailures true`，会把失败测试也打印成 `BUILD SUCCESSFUL`；因此判断测试
结果必须读 XML，或以该脚本的 XML 汇总为准。
