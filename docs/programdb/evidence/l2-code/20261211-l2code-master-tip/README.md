# l2/code 更新到 master 尖端后的全量重跑（2026-12-11）

## 1. 分支更新

- 工作区：`D:\prog\github\ghidra-l2code`，分支 `l2/code`
- 更新前 HEAD：`77f11426d5`，工作区干净
- 操作：`git merge master`
- 结果：快进 `77f11426d5 → 8458e8f31c`，无冲突，未产生新提交
- 更新后 HEAD：`8458e8f31c`（master 的合并提交：LS-2 code 切片 + DA106 事务边界 rebind；同时带入 `c1128eede5` 的 "C++ Sleigh FFI opt-in by default"）
- 更新后工作区：干净
- 本目录所有 XML/日志均产生于上述更新之后

## 2. 三套结果（按 JUnit XML）

| 套件 | 命令 | tests | failed | errors | skipped | 预期 |
|---|---|---:|---:|---:|---:|---|
| `:Base:test` | `.\gradlew --console=plain :Base:test -I docs\programdb\tools\native-code.init.gradle` | 1957 | 1 | 0 | 1 | 1957 / 10 / 1 |
| `:DB:test` | `.\gradlew --console=plain :DB:test -I docs\programdb\tools\native-code.init.gradle` | 518 | 0 | 0 | 8 | 518 / 0 / 8 |
| Rust | `cargo test --offline` | 557 | 0 | — | — | 557 / 0 |

Base 用时 21m57s，DB（native 开）用时 6m14s。

## 3. Base 差异：10 failed → 1 failed

唯一失败：`ghidra.app.util.cparser.PreProcessorTest :: testHeaderParsed`，断言 `multi line string macro args failed`（PreProcessorTest.java:125）。

- 不是本次合并引入：2026-12-10 22:01 的 master 基线全量（1956 / 56 failed，见 `../20261210-merge-baseline/base-full-run-master.log`）中同名用例同样失败；修复分支上 47 条定向复跑里也失败。
- 少掉的 9 条：
  - 8 条是 x86 反汇编/函数分析用例：`CreateFunctionCmdTest`×2、`FunctionStackAnalysisCmdTest`×2、`ConstantPropogationReferenceTest`×2、`SymbolicPropogatorTest`×2。它们在 `8458e8f31c` 上通过，原因是 master 新增 `c1128eede5` 把 C++ Sleigh FFI 改为默认关闭（opt-in）；修复分支此前基于 `0fac92f87d`，不含该提交。
  - `SearchAndReplaceDialogTest :: testBasicEnablementAndStatus` 上次是 Swing 模态时序抖动（单跑通过），本次全量通过。
- `native code table is closed` 在 162 个 XML 中出现 **0 次**。
- 1 skipped 为 `ghidra.app.util.html.HTMLDataTypeRepresentationTest` 的既有 `@Ignore`。

## 4. DB 差异：先跑了一次未开 native 的

先按字面 `:DB:test` 跑：**508 / 0 / 48**（`db-full-run-switches-off.log`）。差异来源：

- 48 skipped 全部是开关关闭/环境假设：`NativeAddressMapTest` 11、`NativeCodeViewTest` 8、`NativeTableStorageTest` 18、`NativeTablePersistenceTest` 5、`BufferMgrPlaneReuseTest` 2、`VersionFileNativeTest` 1、`NativeMemoryViewTest` 1、`TableStorageRoutingTest` 1、`NativeCodeViewIsolationTest` 1。
- tests 518 → 508 的 10 条差额全部来自 `db.NativeMemoryViewTest`：开关关闭时 `@BeforeClass` assumption 直接跳过，JUnit 只记 1 条类级 skipped 而非 11 条逐条计数（本类 on=11 / off=1，差额 10；其余类逐类计数一致）。
- 按 `-I docs\programdb\tools\native-code.init.gradle` 重跑（`db-full-run-native.log`）得到 **518 / 0 / 8**，与预期一致。
- 剩余 8 skipped 是测试夹具约束，不是功能跳过：5 条 `NativeTablePersistenceTest`（"real-mode runner supplies driver/classpath"）+ 3 条 `TableStorageRoutingTest`（"requires a Java BufferMgr fixture"）。

## 5. Rust

`cargo test --offline`：lib 522，另 1+8+2+1+11+2+9+1，合计 **557 passed / 0 failed**；doc-tests 0。

## 6. 本目录文件

- `base-xml/`：162 个 JUnit XML
- `db-xml/`：38 个 JUnit XML（native 开启那次）
- `base-full-run.log`、`db-full-run-native.log`、`db-full-run-switches-off.log`、`cargo-test-full.log`
- `cargo-test-summary.txt`、`summary.txt`
