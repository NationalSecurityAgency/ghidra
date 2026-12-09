# `NativeCodeViewIsolationTest` — RED → GREEN（2026-12-09）

判据只有一条：**一个进程里两个数据库各绑一份 view 时，后绑的不得接管先绑的，先绑的数据库关掉后也不得连带失效。**

## 文件

- `red-test.log` — 用 `NativeCodeView.get()`（进程级单例）时跑同一个测试类。
- `green-test.log` — 把 `NativeCodeAdapter` 改成 `NativeCodeView.create()` 后跑同一个测试类。

两条命令相同，仅被测代码不同：

```
gradlew.bat :DB:test --tests db.NativeCodeViewIsolationTest --offline --no-daemon
```

## 结果

| 日志 | 判定行 | 说明 |
|---|---|---|
| `red-test.log:77` | `NativeCodeViewIsolationTest > aSecondBindingDoesNotTakeOverTheFirstView FAILED` | `java.lang.AssertionError at NativeCodeViewIsolationTest.java:170`（`:78`）；`1 test completed, 1 failed`（`:80`） |
| `green-test.log:71` | `NativeCodeViewIsolationTest > aSecondBindingDoesNotTakeOverTheFirstView PASSED` | `✓ PASSED`（`:69`） |

断言位置 `NativeCodeViewIsolationTest.java:170` 是「第二个数据库绑定后，第一个 view 仍须读到自己的 proto id 7」——红的时候它读到 99，即第二个数据库的行。

**行号口径**：`:170` 是**红的那一版**文件的行号，与提交版不同。红版里没有 `assertNotSame`——单例下 `first == second` 恒成立，这条断言修好后才补上；也正因为它不在，失败才落在下一条「第一个 view 仍须读到自己的 proto id 7」上（若 `assertNotSame` 在场，失败行号会是它而不是 `:170`）。同一个 `assertEquals` 在提交版的 `NativeCodeViewIsolationTest.java:171`。

## 为什么必须留这两份

`gradlew :DB:test` 的 `ignoreFailures = true`（`gradle/javaTestProject.gradle:160`）让失败也 `BUILD SUCCESSFUL`。所以**只有日志里的 `FAILED` 行能证明这个测试真的红过**，退出码不能。`red-test.log:77` 的 `FAILED` 与 `:93` 的 `BUILD SUCCESSFUL in 29s` 在同一份日志里并存，正是这条陷阱的实证。

## 与其它证据的关系

- 缺陷与修复的完整叙述见 `docs/programdb/decision-log.md` 的 `DA-待定 l2/code：code 投影跨程序句柄污染`。
- 端到端（headless 单腿）见 `../20261209-postfix-on/`；OFF/ON 交替 A/B 见 `../20261209-1918-ab/`；崩溃现场见 `../20261209-0827-ab/`。
- 本目录的两份日志是**源码级**证据，证明修复的必要性来自一个可复现的最小用例，而不只是「全量跑绿了」。
