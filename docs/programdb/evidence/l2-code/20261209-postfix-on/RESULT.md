# 修后单腿证据：code 投影在 shell32 全分析中不再被关闭（2026-12-09 19:03）

这是 `NativeCodeView.create()` 修复后的**第一条通过证据**，跑的是与首跑失败
（`../20261209-0827-ab/`）**完全相同的命令**（`build/l2-code-ab/trace-on/run-on.cmd`），
只多了 `-Dghidra.db.nativeCode.trace=true` 插桩。

## 结论

- `REPORT: Analysis succeeded`（`r1-on-signals.txt`）→ **`REPORT: Import succeeded`**。
- `ClosedException` 计数 **0**（修前 12 次）。
- `LC-TRACE NativeCodeView.closed` **0**（修前 525 次），`NativeCodeView.bind` 仍 **105** 次
  ⇒ 105 个程序各自绑定，互不干扰，且没有任何一个被别的程序的关闭连带作废。
- `LC-TRACE DBHandle.resetNativeStorages` 2 次、`Table.resetNativeStorage` 72 次，
  全部来自 `DBHandle.saveAs(DBHandle.java:928)` ← `Loaded.save` ←
  `HeadlessAnalyzer.processFileWithImport(:1635)`，与崩溃路径无关（修前这些计数为 0，
  因为程序在到达 save 之前就已因 ClosedException 中止）。

## counters

```
COUNTERS program=shell32.dll requested=true fallbackWarnings=0 javaPointReads=0 javaIterationReads=0 nativePointReads=7376691 nativeIterationBatches=168792 nativeIterationRows=4170772
```

`fallbackWarnings=0`、`javaPointReads=0` ⇒ 全部 code 点读由投影服务。

## 与 A/B 那次的差别

本次 `nativePointReads=7,376,691`，A/B 两次 ON 腿为 `7,267,102` / `7,240,715`
（差约 1.5%）。全分析本身有顺序敏感（`docs/programdb/design/l2-slice-code.md` §4.1），
读量随分析路径微变，属已知现象，不影响「投影是否接管」这一判据。

## 产物

- `r1-on-signals.txt` — 只保留判定信号（`REPORT:`、六条 `ACTIVE`、`LC-TRACE` 事件行），
  18,807 B。完整 9 MB 日志留在 `build/l2-code-ab/trace-on/run.txt`（git 忽略）。
- `r1-on-counters.txt` — 一行 counters。
