# LS-2 #10 记录键账目收口（UC-C2 残差，DA181）实现报告

日期：2026-12-15。设计稿：`docs/programdb/design/t1-ls2-10-key-accounting-design.md`。
未 commit（由 lead 提交）。范围：仅 native 白名单长键表；`getMaxKey()` 归属、
peek 语义、多 handle 并发、双事件源 `GN_EV_GET_KEY`/TraceSink 全部不动。

## 1 改动清单（文件:行号）

### U10a 内核
- `native/ghidra-native/src/db/btree/engine.rs:3043-3052` 新增
  `pub(crate) fn clear_keys(table: u64) -> Result<(), i32>`：已绑定 master 时先
  `persist_max_key(engine, master_root, table_num, i64::MIN)?` 成功后才把
  `engine.max_key = i64::MIN; engine.max_key_dirty = false;`（持久化失败不降内存镜像，
  与 abort 用例一致）；未绑定表只清缓存。过期注释同步订正（约 :2952-2955 段）。
- `native/ghidra-native/src/db/table.rs:631-636` 内存引擎对应 `clear_keys`
  （`data.max_key = i64::MIN`，扁平引擎不绑 master），与 `note_key_used` 的 cache-only 口径一致。
- `native/ghidra-native/src/db/ffi_table.rs` 新增
  `#[no_mangle] pub extern "C" fn gn_table_clear_keys(table: u64) -> i32`
  （照 `gn_table_alloc_key` 的 `ffi_body!` + `table::ensure_linked()` 模式）。
- `native/ghidra-native/include/ghidra_native_db.h:2456` append-only 追加
  `GN_API int32_t gn_table_clear_keys(gn_handle table);` + 注释块；
  `GN_ABI_VERSION` 仍 `0x0001_0002`，既有声明/结构体布局未动。
- `native/ghidra-native/tests/key_clear_ffi.rs` 新增 6 用例：clear 后
  `key_state == (i64::MIN, 0)` 且 `alloc_key == 0`；已绑定 master 时 col7 读回 MIN、
  reopen/rebind 后 alloc 仍 0；未绑定只清缓存不报错；字段键表/坏 handle 走既有错误码；
  write-`i64::MAX` 回绕（wrapping）；abort 的 clear 不降标（rolled-back clear）。
  undo/redo 键复用在 Rust harness 无 undo/redo 驱动，缺口登记在 §5（Java 侧已覆盖）。

### U10b Java
- `Ghidra/Framework/DB/src/main/java/db/TableStorage.java:65-77` 接口默认
  `clearKeys()` no-op（Java 后端镜像即全部工作，其 doc 链到 DA181）。
- `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java` 绑定
  `gn_table_clear_keys`（字段句柄 + `FunctionDescriptor.of(i32, i64)`），
  `void clearKeys() throws IOException` = `ensureOpen()` + `invokeExact` +
  `check(lib, rc, "gn_table_clear_keys")`（仿 `allocKeyH`）。
- `Ghidra/Framework/DB/src/main/java/db/Table.java:1637-1641` `deleteNativeAll`：
  删行循环后 `storage.clearKeys()`；`maximumKey = Long.MIN_VALUE` 与
  `tableRecord.setMaxKey(Long.MIN_VALUE)` 镜像保留（`setMaxKey` 只改内存
  `DBRecord`，见 `db/TableRecord.java:244-246`；无后续 flush 覆盖错值——
  reload 绿用例已证 col7=MIN 落盘）。`Table.java:901-911` `getKey()` native
  分支 `storage.allocKey()`、else 分支 `maximum + 1`（既存口径，未动）。
- `Ghidra/Framework/DB/src/test/java/db/NativeTableKeyAccountingTest.java` 新增 4 用例：
  `testDeleteAllResetsNativeKeyAndPeekStaysStable`（deleteAll 后 getKey==0 两次 peek；
  写入后 getKey==max+1；首条插入键 0）、`testDeleteAllResetSurvivesReload`、
  `testSingleDeleteNeverLowersTheMark`、`testUndoRestoresMarkAndRedoRestoresReset`。
- `Ghidra/Framework/DB/src/test/java/db/TableStorageRoutingTest.java`（既有测试文件，
  仅补 fake 行为、不改任何断言）：`FakeTableStorage` 补 `allocKey()`（peek=maxKey+1，
  空→0）+ `maxKey` 跟踪（put 抬升、clearKeys 重置），修既存缺口——
  `testRebuildKeepsMaxKeyForRoutedWrites:512` 此前走接口默认抛
  `UnsupportedOperationException("key allocation is native-only")`（G1 落 native
  `allocKey` 分支后 fake 未跟，非本单元引入的产品回归，但与本单元同文件需一并说明）。
  其 `clearKeys` 记录调用供 `testRangeDeleteAndDeleteAll:361` 断言路由。
- `docs/programdb/tools/verify-code-m1.ps1:217-249` check12
  `rowcodec-key-allocation-single` 重定义为新判据 (a)-(e)。

### DLL
- `cargo build --release`（`native/ghidra-native`）→ `target/release/ghidra_native.dll`
  已复制到 `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`
  （Java 测试 init 以该模块副本哈希/build-id 校验；真实 DLL 跑法见 §3 注）。

## 2 红 → 绿

- U10a 红：把 `engine.rs` 的 `clear_keys` 临时 stub 为 no-op →
  `cargo test --test key_clear_ffi` 2 passed / 4 failed：
  `clear_unbound` 期望 `(i64::MIN, 0)` 得 `(5, 6)`（:200）；
  `clear_bound` 期望 `(50, 51)` 实际路径不一致（:226）；
  `max_key_wraps` write-MAX 回绕断言失败（:300）；
  `aborted_clear` 期望 `(43, 44)`（:351）。日志：`unit10a-red.log`。
  恢复实现后 6 passed，日志 `unit10a-green.log`。
- U10b 红：临时注释 `Table.java:1641 storage.clearKeys();` →
  `NativeTableKeyAccountingTest` tests=4 failures=2：
  `:178 "deleteAll resets the kernel mark too expected:<0> but was:<21>"`、
  `:242 expected:<0> but was:<21>`（undo/redo 用例 redo 后）。
  日志：`unit10b-red.log`。恢复后全绿（见 §3）。
- 门禁变异红：临时把 `getKey()` native 分支改成 `key = getMaxKey() + 1;`
  → `FAIL rowcodec-key-allocation-single: native allocKey=False
  arithmetic-in-else-only=False col7-writes(...)=3 deleteAll-clears=True
  no-gn_code-key=True`，`RESULT FAIL (1)`。日志：`gate-red.log`。
  恢复后 `gate-green.log` 全 PASS（15 checks）。

## 3 命令与结果摘要（命令原文见各日志首行附近）

Rust（`native/ghidra-native`，以 `--manifest-path` 绝对路径经 `cmd /c` 运行，
pwsh 前台直跑 cargo 不可靠）：
- `cargo build --release` → 成功（`EXIT=0`），`build-release.log`（含
  `test-table-engine` 特性 DLL 的重编 `build-l1table-rebuild.log`，耗时 3s 增量）。
- `cargo test`（全量）→ 全绿（含 `key_clear_ffi` 6 用例；见 `unit10a-green.log`）。
- `cargo fmt --check` → 干净（无输出）。

Java（DB 模块）——重要运行注记：`-I docs/programdb/tools/native-table.init.gradle`
指向 `target-l1table` 的 flat 内存引擎 DLL，其 `gn_table_bind_master` 按设计
拒绝（`table.rs:640` "the in-memory engine has no master table to bind"），
该口径下 `TableStorageRoutingTest` 22 例全部在 setUp 失败（既存环境问题，
与本单元无关：我未改 `bind_master`/`tryOpen`）。故最终判据用**真实 DLL**
（`build/os/win_x86_64/ghidra_native.dll`，即 `cargo build --release` 产物）跑：
`gradlew.bat --offline --console=plain :DB:test --tests db.NativeTableKeyAccountingTest --tests db.TableStorageRoutingTest`
（`unit10b-green3.log`）。gradle `ignoreFailures` 下只看 XML 四元组：

| 类 | tests | skipped | failures | errors |
|---|---|---|---|---|
| `db.NativeTableKeyAccountingTest` | 4 | 0 | 0 | 0 |
| `db.TableStorageRoutingTest` | 22 | 1 | 0 | 0 |
| `db.DBLongKeyTableTest`（回归，单独跑） | 50 | 0 | 0 | 0 |

- `NativeTableKeyAccountingTest` 4 例名：`testDeleteAllResetsNativeKeyAndPeekStaysStable`、
  `testDeleteAllResetSurvivesReload`、`testSingleDeleteNeverLowersTheMark`、
  `testUndoRestoresMarkAndRedoRestoresReset`。
- `TableStorageRoutingTest` 1 skipped 为既存 Assume 跳过（非本单元引入）。
- 回归日志：`regression.log`（`db.DBLongKeyTableTest` 50 例，含
  `testDeleteAllLongKeyRecords`）。

门禁：`verify-code-m1.ps1 -Repo D:\prog\github\ghidra`（脚本默认 Repo 指向
`ghidra-l2code` 副本，故显式传参）→ `RESULT PASS`（`gate-green.log`，
`header-export-count: 37 declarations = 37 exports`、`abi-append-only` 均 PASS）。

## 4 门禁变异证据
见 §2：`gate-red.log`（变异 `getMaxKey() + 1` → FAIL 且定位到 native 分支）
与 `gate-green.log`（恢复后全 PASS）。U10b 的 clearKeys 变异红见 `unit10b-red.log`
（2 failures，expected 0 got 21）。两个变异均已恢复，`grep MUTATION-RED-PROBE`
在 `db/` 下零命中。

## 5 遗留风险 / 缺口
- Rust 侧 undo/redo 键复用无 harness 驱动（`key_reuse_ffi.rs` 只有 abort 复用）：
  本单元在 Rust 补了 abort-clear 与 MAX 回绕；undo/redo 的键复用由 Java
  `testUndoRestoresMarkAndRedoRestoresReset` 覆盖（undo 恢复标、redo 恢复重置均过）。
- `native-table.init.gradle` + `test-table-engine` flat DLL 与真实
  `bind_master` 路径不兼容（既存）：带 `-I` 时 RoutingTest 全红属环境口径问题，
  非产品回归；如 lead 后续要以 init 口径跑 Java 门禁，需先让内存引擎支持
  `bind_master` 或 init 指向真实 DLL（不在本单元范围，未扩大语义）。
- 未动项确认清单：`.gbf` 格式、`GN_ABI_VERSION`（仍 `0x0001_0002`）、1–17 事件
  类型与结构体布局、默认开关、既有测试断言（仅给 fake 补行为）、`getMaxKey()`、
  peek 语义、`GN_EV_GET_KEY`/TraceSink 双源均未改；未 commit。
