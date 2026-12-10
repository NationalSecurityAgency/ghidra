# 2026-12-10 合并基线对照：`:Base:test` 57 失败定性

树/分支：`D:\prog\github\ghidra-l2code` / `l2/code`（合并已 staged，HEAD `c654b2e19b`）
基线：`master` @ `0fac92f87db91f22e18759428b3545e10ee4d4e0`（临时 worktree `D:\prog\github\ghidra-baseline-tmp`，`dependencies` 为指向主仓的 junction）

## 命令

两边相同：

    .\gradlew.bat -I docs\programdb\tools\native-code.init.gradle :Base:test --offline --no-daemon

`l2/code` 侧原始跑批为 `:DB:test :Base:test`（同参数）；本对照只取 `:Base:test` 的 XML。
测试任务 `forkEvery = 1`，且 `:Base` 不依赖 `:DB` 的测试执行，两腿可比。

## 四元组

| 腿 | 文件 | tests | failures | errors | skipped |
|---|---|---|---|---|---|
| master `0fac92f8` | 162 | 1956 | 56 | 0 | 1 |
| `l2/code` 合并树 | 162 | 1956 | 57 | 0 | 1 |

## 失败集合比对

- `common = 56`
- `only_baseline = 0`
- `only_l2code = 1`

即：**基线的 56 条全部出现在 `l2/code` 的 57 条中**；`l2/code` 仅多出 1 条：

`ghidra.features.base.replace.SearchAndReplaceDialogTest#testApplyResultsToJustSelectedItem`

首行消息：

    java.lang.AssertionError: Exception in Swing thread via runSwingAndWait():
    NullPointerException: Cannot invoke "docking.action.ActionContextProvider.getActionContext(java.awt.event.MouseEvent)" because "provider" is null

堆栈落在 `SearchAndReplaceDialogTest.setUp(:60)` → `AbstractDockingTest.createActionContext(:2179)`：GUI 测试夹具在 `tool.getActiveComponentProvider()` 返回 null 时抛 NPE，失败发生在 `@Before`，不在被测逻辑。

**该条不是确定性差异**：在 `l2/code` 上单独重跑同一套件（同 `-I`、同参数、`forkEvery=1`）5/5 PASS，含该用例；见 `rerun-SearchAndReplaceDialogTest-l2code.log`。

**结构上也排除了合并引入**：合并树相对 master 的源码差异为零——`git diff --cached master` 只有 10 个文件（`CodeMutationDriver.java` + 文档/工具/脚本），`Ghidra/Features/Base/src`、`Ghidra/Framework/DB/src`、`native/` 均无差异；见 `source-equality.txt`。测试类与产品代码都等同于 master，唯一变量是 JVM/GUI 时序。

## 判读

- 56 条（含 47 条 `native code table is closed`）在 master 上原样复现 ⇒ 既有失败，与 2026-12-09 已登记的句柄关闭缺陷一致（`decision-log.md:2688`）。
- 第 57 条是 GUI 夹具的时序性 NPE；基线同套件在同一次全量运行中通过，`l2/code` 重跑也通过，判定为**非确定性既有噪声**，不是合并引入。
- 因此 `:Base:test` 的 57 条不构成合并阻塞项。

## 归档内容

| 文件 | 内容 |
|---|---|
| `base-xml-master-56/` | master 基线 162 个 JUnit XML |
| `base-xml-l2code-57/` | `l2/code` 合并树 162 个 JUnit XML |
| `summary.txt` | 四元组 + 集合差 + 56 条共同失败的首行消息 |
| `base-full-run-master.log` | 基线 `:Base:test` 完整日志 |
| `rerun-SearchAndReplaceDialogTest-l2code.log` | 第 57 条在同树的复跑（5/5 PASS） |
| `source-equality.txt` | 合并树 vs master 的文件差异清单 |
| `cargo-test-summary.txt` / `cargo-test-full.log` | `cargo test --release`：557 passed / 0 failed |
| `verify-code-m1.txt` | 10 项门禁 RESULT PASS |
| `check-header-exports.txt` | 206 declarations = 206 exports |

注：`gradle/javaTestProject.gradle:160` 的 `ignoreFailures = true` 使测试任务即使失败也退出 0；本目录结论一律以 XML 聚合为准，不看 Gradle 退出码。
