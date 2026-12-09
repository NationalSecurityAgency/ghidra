# LS-2 `code` 端到端 A/B 首跑 — **RED（作废，保留为崩溃证据）**

分支 `l2/code`，2026-12-09 08:27 起跑，语料 `shell32.dll`。
**本目录的 ON 腿没有跑完，不能作为任何性能结论的依据**，只作为「code 投影在
多程序 JVM 里句柄被关」这一缺陷的现场记录。

## 结论

- `r1-off-run.txt`（178 B counters）：OFF 腿正常，`javaPointReads=6,599,730`，
  `nativePointReads=0`。OFF 腿本身可用。
- `r1-on-run.txt`：**失败**。`REPORT: Analysis succeeded` 之后出现 **12 次**
  `ClosedException`，最终 `ERROR REPORT: Import failed`。
- 没有 `summary.txt`：脚本在 ON 腿抛错即中止，未生成判读摘要。

## 失败形态

首批调用栈（`r1-on-run.txt:363-375`）：

```
ClosedException: native code table
  at db.NativeCodeView.check(NativeCodeView.java:1172)
  ...
  at ghidra.program.database.code.CodeManager.getComment(CodeManager.java:3049)
  at ghidra.program.database.function.FunctionDB.getComment(FunctionDB.java:240)
  at ghidra.program.model.data.FunctionDefinitionDataType.<init>(FunctionDefinitionDataType.java:96)
  at ghidra.program.database.function.FunctionDB.getSignature(FunctionDB.java:438)
  at ghidra.program.analysis.DecompilerCallConventionAnalyzer.hasDefinedParameterTypes(:234)
```

第二处在 `HeadlessAnalyzer.getInitialProgramState(:993)`。

## 根因（当日 18:57 由插桩确认，不在本目录）

`db.NativeCodeView` 是**进程级单例**，`bind()` 把**一个程序**的五张 code 表
句柄写进共享实例。shell32 导入时最后 bind 的是 loader 侧临时 `ProgramDB`；
`Loaded.close()` → `ProgramDB.close()` → `DBHandle.close()` → 每表
`Table.closeStorage()` 关掉这些句柄，正在分析的程序继续读 ⇒ Rust 返回
`rc=-100 bad handle` ⇒ `ClosedException`。

插桩实测（`-Dghidra.db.nativeCode.trace=true`）：`NativeCodeView.bind` 105 次、
`DBHandle.close` 213、`Table.closeStorage` 5813、`NativeCodeView.closed` 525；
`DBHandle.reloadTables` / `resetNativeStorages` / `Table.resetNativeStorage` 均为 **0**
（因此 undo/回滚假设被推翻）。

## 修后重跑

见同目录 `../20261209-1918-ab/`（`verdict` 通过）与 `../20261209-postfix-on/`（单腿证据）。
