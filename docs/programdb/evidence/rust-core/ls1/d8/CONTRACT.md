# LS-1 D8 — A18 `rebuild` 产品内显式失败（证据与结论）

日期：2026-12-16（Asia/Tokyo）
范围：LS-1 D8 / DA176 已裁 A18 终态；接管工作树在制改动并复核、TDD 取证。
依据：`docs/programdb/design/t1-ls1-memory-spec.md` §1.3（A18 rebuild 行）、`docs/programdb/rust-core-boundary-contract.md` §10.6、`docs/programdb/evidence/rust-core/ls1/CONTRACT.md` §4 D8、`docs/programdb/design/t1-ls1-closeout-spec.md` §3 C1。

## 1. 范围与终态口径

- 产品发行路径中 `Table.rebuild` / `DBHandle.rebuild` 一律显式抛 `UnsupportedOperationException`，**不回退**到 Java rebuild；ConsistencyCheck 不一致时只报告「本构建不支持 rebuild」并停止，**无 rebuild 分支**。`isConsistent` 仍走内核 `gn_table_is_consistent`，未改。
- Java 引擎 rebuild 仅以**测试树 oracle** 存在：由 `Table.setRebuildOracleForTests(boolean)`（默认 false，产品路径无任何调用点）开启；oracle 用例在 `@After` / `finally` 复位。
- 不登记「终态留 Java」；不写 Java 算法替代产品能力；未改 `.gbf` 布局、未 bump `GN_ABI_VERSION`、未翻 `ghidra.db.nativeMem.enabled` 默认；未 git commit（lead 统一提交）。
- 未改动 owner 在制文档（12 份 `docs/programdb/**`）；本单元仅改下列文件与 `d8/` 证据目录，并在 `ls1/CONTRACT.md` §4 D8 追加一条日期注记。

## 2. 变更文件与落点（工作树，未提交）

| 文件 | 行号 | 变更 |
|---|---|---|
| `Ghidra/Framework/DB/src/main/java/db/Table.java` | 80–96 | `rebuildOracleForTests` 测试位（volatile，默认 false）+ public setter + package-private getter + `rejectRebuildInProduct()`（抛 `UnsupportedOperationException("T1: rebuild is not supported in the product runtime (A18/D8)")`） |
| 同上 | 570–571 | `rebuild(TaskMonitor)` 首行守卫；先于 synchronized/checkTransaction/rootless 早退；其余 oracle 体未动 |
| `Ghidra/Framework/DB/src/main/java/db/DBHandle.java` | 194–215 javadoc，207–215 方法 | `rebuild` 首表即抛时原样上抛 `UnsupportedOperationException`（新增 catch-and-rethrow，先于 IOException catch）；无 Msg.error、无 return false 静默回退；oracle 下 IOException 分支不变 |
| `Ghidra/Features/Base/developer_scripts/ConsistencyCheck.java` | 49–62 | `isConsistent(monitor)` 仍先执行；consistent → 原弹窗；inconsistent → 弹窗 `"Program database is NOT consistent!\nThis build does not support rebuild."` 并 return；删除全部 rebuild 分支（exclusive/askYesNo/close/reopen/transaction/`dbh.rebuild`/save/finally）；删除因此不再使用的 `DomainFile` import 与局部变量 |
| `Ghidra/Framework/DB/src/test/java/db/RebuildExplicitFailureTest.java` | 1–157（新增） | 6 例：产品 Table/DBHandle 显式失败（消息含 rebuild + product runtime，计数/最大键不变）；oracle 仍可 rebuild；`isConsistent` 不受守卫影响；空表产品也抛、oracle 仍 no-op；`@Before`/`@After` 双向复位开关 |
| `Ghidra/Framework/DB/src/test/java/db/TableStorageRoutingTest.java` | 449–470、476–502、508–531 | 3 例 rebuild 路由测试以 try/finally 开关 oracle（断言未改，`@After` 不依赖） |
| `Ghidra/Framework/DB/src/test/java/db/TableTest.java` | 309、329 | `testRebuildRestaleMaxKey`（DA128）try/finally 开关 oracle（断言未改） |
| `Ghidra/Framework/DB/src/test/java/db/DBIndexedTableTest.java` | 1227、1237 | `testConsistencyAndIndexRebuild` try/finally 开关 oracle（断言未改） |

## 3. TDD 红 → 绿

- **红（2026-12-16 01:12）**：命令 `gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :DB:test --tests db.RebuildExplicitFailureTest`（测试先写、产品守卫未落地）。日志 `logs/red-rebuild-explicit-failure.log`：`:DB:compileTestJava FAILED`，`RebuildExplicitFailureTest.java:51` 等报 `cannot find symbol: method setRebuildOracleForTests(boolean)`。无 XML（编译未生成）；按契约 §1.2 先红成立（测试要求产品提供显式失败与 oracle 开关，HEAD 两者皆无）。
- **绿 1（01:29）**：同一命令，`BUILD SUCCESSFUL`（Gradle exit 0，仅辅助信息）；XML `db.RebuildExplicitFailureTest: tests=6 failures=0 errors=0 skipped=0`。
- **绿 2（01:29）**：`:DB:test --tests db.TableStorageRoutingTest --tests db.TableTest`，XML `tests=22 failures=0 errors=0 skipped=4`、`tests=3 failures=0 errors=0 skipped=0`。
- **绿 3（01:32）**：`:Base:compileScripts`，`BUILD SUCCESSFUL`（首轮失败是遗留 `DomainFile df` 变量与已删 import 不一致，修正后重跑通过；日志保留同名的最终成功版本）。
- **异常项（非 D8）**：`DBIndexedTableTest` 在本机 native-mem 测试期开关下 24 例有 22 例失败（`gn_table_open failed: error -4: unsupported key type`，索引列全类型 key 与 native 表键类型不兼容）。已用 `git stash push --keep-index` + 重跑做**无 D8 基线**：`tests=24 failures=22 errors=0 skipped=0`，逐例集合与 D8 后完全一致；`testConsistencyAndIndexRebuild` 在基线亦失败（`isConsistent` 处 `dbh.isConsistent` 因同一 key-type 错误返回 false），D8 未新增失败。基线日志 `logs/baseline-dbindexedtabletest.log`，四元组 `logs/baseline-dbindexedtabletest-quadruple.txt`。stash 已 `pop`；期间工作树 12 份 owner 在制文档保持 modified 状态，未回退/覆盖。
- 测试期 XML 会被后续 run 覆盖；四元组摘录见 `logs/final-xml-quadruples.txt`。Gradle 退出码不作判据（本仓库 `ignoreFailures=true`，`DBIndexedTableTest` 22 失败时 `:DB:test` 仍 exit 0）。

## 4. 复核四点（C1）

1. **测试位无产品调用点且复位**：`grep setRebuildOracleForTests` 全仓命中仅在 `Table.java`（定义）、四个 `:DB` 测试类；`Ghidra/**/src/main/**` 无调用（除 `Table.java` 自身定义）。`RebuildExplicitFailureTest` 的 `@Before`/`@After` 与其余 3 个测试类的 `finally` 均复位 false；默认 false，产品路径无法经公开 API 误开（需测试类显式调用）。
2. **逐表首表即抛**：`DBHandle.rebuild` 的 catch-and-rethrow 在 `table.rebuild` 外层、IOException catch 之前；新用例 `testProductDBHandleRebuildThrowsUnsupported` 验证直接上抛且计数不变；无部分重建、无 `Msg.error`、无 `return false`。空表用例验证守卫先于根早退触发。
3. **ConsistencyCheck 无 rebuild 分支**：diff 显示原 `:57–105` 全段删除；`grep` 确认脚本中无 `dbh.rebuild`、无 `askYesNo`/`openProgram`/交易/保存分支；`isConsistent` 原样保留且脚本编译通过（`:Base:compileScripts`）。
4. **测试纳入与取证**：新增测试文件为未跟踪新文件（等待 lead 统一 `git add`/commit；本单元不执行 git add）；四元组与日志见 §3/§6。

## 5. 偏差 / 开放点

- 无功能偏差：终态按 DA176 显式失败，未登记 Java 终态。
- `DBIndexedTableTest` 22 例失败为已存在 native 键类型不兼容（基线一致），属 D1/内核键覆盖问题；本单元仅把其中 rebuild 用例改为 oracle 启用以免产品守卫误伤，未在基线失败集合外新增失败，也未掩盖其它失败。该用例本身在基线与 D8 后均因 `isConsistent` 的 key-type 错误失败，非本单元可修复，留给后续单元。
- `ConsistencyCheck` 的弹窗文案用两行拼接，含 `This build does not support rebuild.`（英文口径与任务一致）；脚本源码可用 `:Base:compileScripts` 编译，脚本类不在 `:Base:test` 类路径，故未加脚本级单元测试，改由 DB 侧用例证明产品 rebuild 行为 + 源码结构/编译检查脚本分支。
- owner 在制 12 份文档不在本单元范围，未改；`stash` 已 pop，当前仅有一条历史 stash `stash@{0}: On (no branch): pre-89e-sync-backup`（与本单元无关，保留）。

## 6. 证据文件

- `logs/red-rebuild-explicit-failure.log`（红：编译失败，oracle 位不存在）
- `logs/green-rebuild-explicit-failure.log`（绿：6 例全过）
- `logs/green-oracle-rebuild-tests.log`、`logs/green-rebuild-tests.log`（绿：oracle 路由/表测试）
- `logs/green-consistencycheck-compile.log`（`:Base:compileScripts` 成功）
- `logs/baseline-dbindexedtabletest.log`、`logs/baseline-dbindexedtabletest-quadruple.txt`、`logs/post-d8-dbindexedtabletest.log`、`logs/post-d8-dbindexedtable-consistency-rebuild.log`、`logs/post-d8-dbindexedtable-failing-cases.txt`（非 D8 基线对照）
- `logs/final-xml-quadruples.txt`（XML 四元组摘录）
