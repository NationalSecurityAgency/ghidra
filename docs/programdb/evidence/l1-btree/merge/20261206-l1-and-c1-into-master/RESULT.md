# L1 与 C1 合并入 master：事实台账

- 仓库：`D:\prog\github\ghidra`（主工作树，分支 `master`）
- 事项：`l1/btree`（L1 原生 B+ 树，G6 按放宽口径记为 PASS）与 `l1/zerocopy`（跨页零拷贝视图 + chained buffer 原生路径，C1）两段合并进入 `master`
- 记录时间：2026-12-06
- 口径：本文件只记录判断产物（见 `docs/programdb/evidence/README.md`），全部数字取自当轮真实输出，不含估算
- 同目录 `VERIFY.md`：C1 M2 的独立复核记录（418/0、478/0、600 步差分、净删 75 行的逐行归类），本文件不复述其推导

## 1 合并提交

| 提交 | 摘要 | 规模 | 冲突 |
| --- | --- | --- | --- |
| `6f87861d1e` | `Merge branch 'l1/btree': L1 native B+ tree with the relaxed G6 gate recorded as pass` | 626 files changed, 196962 insertions(+), 881 deletions(-) | 0 |
| `06aab3cc09` | `Merge branch 'l1/zerocopy': cross-page zero-copy views and the chained buffer native path (C1)` | 38 files changed, 9300 insertions(+), 88 deletions(-) | 1 处（批注文本） |

- `6f87861d1e8377e9e2f8c001af9404ee432e59a1`，父 `337a42be` + `44be3cf711`（`l1/btree` 顶端）。
  **0 冲突**的判据不是"没看到冲突提示"，而是 `git diff --stat 6f87861d1e 44be3cf711` 输出 0 行：
  合并结果树与 `l1/btree` 顶端逐字节一致，即这次合并没有产生任何解决产物。
- `06aab3cc09d1d02703ed3233eeb7e2f5b6f9b221`，父 `8eec61f1b2` + `ebc5d873e2`（`l1/zerocopy` 顶端）。
  唯一冲突文件 `docs/programdb/L1-G6-PERF-RECORD.md`：两侧对同一批 G6 数字各写了一套批注，
  合成一套后相对左侧父为 `31 insertions(+), 10 deletions(-)`、相对右侧父为 `27 insertions(+), 8 deletions(-)`。
- 合成后的唯一权威：`docs/programdb/L1-G6-PERF-RECORD.md:479` 起附录 D
  （「全文关于门禁口径与 PASS 的说明**只此一处**」）；§1–§6 的旧判定一律指回附录 D，
  不再各自复述口径。作废旧口径与被收编条目的对应关系见 `docs/programdb/decision-log.md` 的 DA66。

## 2 合并之后的三个修复提交

| 提交 | 文件 | 规模 | 为什么必须修 |
| --- | --- | --- | --- |
| `22ef858e39` | `docs/programdb/tools/native-managed.init.gradle` | 1 行新增 | 合并后的托管脚手架 |
| `8eec61f1b2` | `Ghidra/Framework/DB/src/test/java/db/NativeTableStorageTest.java` | 6 行新增 | 让用例自带开关链，失败不再被误读 |
| `459ad6fe0a` | `BufferMgr.java` + `DataBuffer.java` | 84 insertions(+), 13 deletions(-) | 修 2 条 `BufferMgrPlaneReuseTest` 回归 |

### `22ef858e39` — init script 补 `ghidra.db.nativeTable.enabled`

新增一行 `systemProperty 'ghidra.db.nativeTable.enabled', 'true'`。
理由：该 init script 打开了 `nativeBufferMgr` / `nativeManaged`，却没有打开 `nativeTable`，
于是 `NativeTableStorageTest#testWhitelistExcludesMasterAndIndexSchemas` 报
`an ordinary long-key schema is whitelisted` —— `tryOpen()` 看到开关关就返回 `null`，
用例把"开关没开"读成了"白名单错了"。
修后：`NativeTableStorageTest` 20 tests / 0 failed / 0 skipped，`:DB:test` 437 tests / 0 failures。

### `8eec61f1b2` — 该用例自带开关链 + `assertTrue(NativeTableStorage.isRequested())`

新增 `setSwitches(true, true, true);` 与
`assertTrue("the three-switch native gate is open", NativeTableStorage.isRequested());`。
理由：`tryOpen()` 对"开关链关闭"和"schema 不在白名单"**都**返回 `null`，两者不可区分；
上一行修复只是把开关补上，用例本身仍在依赖外部脚手架。自带开关链后，门关会以用例自己的名义失败，
且在修复前的两开关脚手架下也能通过。产品侧 `tryOpen()` 五路 `null` 不可区分仍属已记录债务，本轮未改产品代码。

### `459ad6fe0a` — 视图物化改为复用 plane 数组

背景：零拷贝合并（`b20b28706f`）之后 `getBuffer` / `createBuffer` 直接签发 pinned 页视图，
`acquireBufferPlane()` 从 get/create 路径上消失，`DataBuffer.getData()` 改成 `new byte[len]` 物化，
`releaseNativeView()` 又永不归还数组 —— 下一页因此拿到全新数组，页数组的身份没了
（Java 模式靠 `JavaBufferMgr.freeBuffers` 复用整个 `DataBuffer` 维持这一身份，`BufferMgrPlaneReuseTest` 钉的正是 native 侧同一契约）。
修法：`getData()` 把自己的视图物化进自己的 plane；owner 可达时交还一个长度精确相等的池化 plane
（新增 `materialisationPlane(int len)`），`releaseNativeView()` 成功后 `recyclePlane()` 还池，删掉死代码 `acquireBufferPlane()`；
两条回收路径共用一个 `recyclePlane()`；`planePool` 改由叶子锁 `planeLock` 保护（`getData()` 可在任意线程调用，
不得拿 manager 监视器）。`getData()` 的可见行为不变：长度、字节、字节序、`isZeroCopy()` 仍为 `false`、`viewMaterialised` 仍标记。
**没有改任何断言**（拒绝把断言放宽成 `assertNotSame`，那会掩盖真实的分配回归）。无 Rust 源码改动。

## 3 合并后的复跑数字

| 项 | 结果 | 来源 |
| --- | --- | --- |
| 内核 | 418 passed / 0 failed（`running 418 tests`，1.48 s） | `cargo test --release --offline --lib`（`native/ghidra-native`） |
| `:DB:test` | **479 tests / 0 failures / 0 errors / 8 skipped**（31 个 JUnit XML 文件聚合） | `Ghidra/Framework/DB/build/test-results/test/TEST-*.xml` |
| `ChainedBufferNativeTest` | 28 / 0 / 0 / 0（4.601 s） | 同上，`TEST-db.ChainedBufferNativeTest.xml` |
| `ChainedBufferNativeDifferentialTest` | 3 / 0 / 0 / 0（1.427 s，600 步随机） | 同上，`TEST-db.ChainedBufferNativeDifferentialTest.xml` |
| `BufferMgrNativeViewLifecycleTest` | 11 / 0 / 0 / 0（2.326 s） | 同上 |
| `BufferMgrPlaneReuseTest` | 2 / 0 / 0 / 0 | 同上 |
| `NativeTableStorageTest` | 20 / 0 / 0 / 0 | 同上 |
| native 生效 | `L1 native ... ACTIVE` 12 行（table 8 + chained buffer 4），`build-id mismatch` **0** 行 | 本轮 `:DB:test` 窗口 23:00:17–23:03:49 的 23 个 `application.log` |

- `:DB:test` 相对合并前基线 478 → **479**（净 +1）：新增的用例是 `testKnownDivergenceOnZeroLengthSetSize`
  （`ebc5d873e2` 把 `setSize(0)` 的两实现分歧钉成用例，不再让随机测去撞）。
- 600 步 = `RANDOM_SEEDS` 3 个种子 × `RANDOM_STEPS = 200`（`ChainedBufferNativeDifferentialTest.java:293`、`:298`）；
  三个用例是 `testScriptedOperationsMatchTheJavaEngine`、`testRandomOperationSequencesMatchTheJavaEngine`、
  `testKnownDivergenceOnZeroLengthSetSize`。
- 8 个 skip 全部是 `AssumptionViolatedException`：`db.NativeTablePersistenceTest` 5 条（`real-mode runner supplies driver/classpath`）、
  `db.TableStorageRoutingTest` 3 条（`requires a Java BufferMgr fixture`）。合并前基线记的是 28 skip，
  28 → 8 的逐条归因本轮**没有**核对，故不在此下结论；本表只断言"当下这 8 条 skip 是 Assumption，不是失败"。
- native 生效的判据是日志行而不是"测试没报错"：`--configure-on-demand` 一类事故会让原生后端静默禁用，
  测试全部 Assume 跳过且 BUILD SUCCESSFUL（见 §6）。

## 4 门禁完整性缺陷（必须记住）

`gradle/javaTestProject.gradle:160`:

```groovy
	task.ignoreFailures = true
```

（同一设置另见 `gradle/root/test.gradle:302` 的 `task.ignoreFailures true`。）
后果：任何 test 任务即使有用例失败，`:DB:test` 仍然 **exit 0** 并打印 `BUILD SUCCESSFUL` ——
本轮就出现过「2 条失败但 BUILD SUCCESSFUL」。

因此：**此后一切测试结论以 JUnit XML 聚合为准**（`<module>/build/test-results/test/TEST-*.xml` 里
`tests` / `failures` / `errors` / `skipped` 逐 suite 求和），不看退出码、不看 `BUILD SUCCESSFUL`、
不看控制台尾部的 `N tests completed` 一类摘要。既有指引同见 `docs/programdb/G4-STATUS.md:36`。

## 5 已知未覆盖

- 合并后**没有**在 `master` 上重跑 G6 单对。附录 D 引用的 `97.978 s → 159.292 s`（import）与
  `419.322 s → 407.222 s`（cycle）都是合并前在 `8d5541be86` 上测的单对记录，是放宽门禁的依据，不是 master 的复测。
- C1 的零拷贝 import 比值 **0.899**（≈ −10 %）来自合并前的受控重测
  （`docs/programdb/evidence/l1-btree/zerocopy/20261206-zerocopy-retime/`），同样不是合并后的数字。
- 因此本台账不能用来宣称"master 上的 G6 与零拷贝收益已被重新测量"；它只宣称"判据与复跑在合并后的树上是自洽的"。

## 6 环境注记（踩过一次，会静默放过）

`--configure-on-demand` 下 `:ghidra-native` 不参与配置 ⇒ `processResources` 变成 `NO-SOURCE`
⇒ 不生成 `ghidra_native_build.properties`、不配 DLL ⇒ build-id 守卫静默禁用原生后端：
测试全部 Assume 跳过，`BUILD SUCCESSFUL`，但这一轮对原生路径什么都没验证。

正确的跑法：先用**不带**该参数的方式生成 `ghidra_native_build.properties` 并把 DLL 配对好，再跑测试；
跑完按 §3 的做法回看 `L1 native ... ACTIVE` 的行数与 `build-id mismatch` 是否出现。
守卫实现：`Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferBackend.java:290` / `:300`、
`NativeBufferMgrBackend.java:432` / `:442`、`db/buffers/NativeChangeMapBackend.java:292`。

## 7 复现命令

```powershell
# 内核
cd D:\prog\github\ghidra\native\ghidra-native
cargo test --release --offline --lib          # 期望 running 418 tests / 418 passed

# DB 结果（先按 §6 备好原生产物，再跑）
cd D:\prog\github\ghidra
.\gradlew.bat :DB:test
$dir = 'Ghidra\Framework\DB\build\test-results\test'
$t = 0; $f = 0; $e = 0; $s = 0
foreach ($x in Get-ChildItem "$dir\TEST-*.xml") {
  [xml]$d = Get-Content $x.FullName
  $t += [int]$d.testsuite.tests; $f += [int]$d.testsuite.failures
  $e += [int]$d.testsuite.errors; $s += [int]$d.testsuite.skipped
}
"tests=$t failures=$f errors=$e skipped=$s"   # 期望 tests=479 failures=0 errors=0 skipped=8

# native 是否真的生效
Get-ChildItem 'Ghidra\Framework\DB\build\qiang-ghidra\*\temp.data\application.log' |
  Select-String 'L1 native'
```
