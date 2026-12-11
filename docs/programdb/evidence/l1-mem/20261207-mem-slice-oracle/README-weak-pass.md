# 20261207-mem-slice-oracle：弱 PASS（旧判据）标注

本目录的 `run-summary.json` 记录 2026-12-07 的一次内存切片 Oracle 运行，`gate=PASS`。
**此 PASS 是弱 PASS：它按当时的判据（`on.servedReads > 0`、`on.nativeBytes > 0`、
`fallbackWarnings == 0`、归一化导出相同）判定，从不要求 `nativeBytes == bytesRead`。**

| 项 | 数值 |
|---|---|
| on 档 bytesRead | 8,566,392 B |
| on 档 nativeBytes | **280 B** |
| on 档覆盖率（nativeBytes/bytesRead） | **0.003 %** |
| on 档 servedReads / fallbackWarnings | 21 / 0 |

即：这次运行只有 280 B 真的经内核服务，其余 8,566,112 B 走 Java 子块读，
而当时的闸门脚本 `run-l1-mem-slice.ps1` 在这一形态下同样会 PASS——这正是评审
T-M2（`ls1-mem-rust-review-2026-12-11.md`）指出的判据盲区。

后续修复（均已落地）：

- `run-l1-mem-slice.ps1` 增加两条硬门：开档 `nativeBytes == bytesRead` 且
  `fileBytesSkipped == 0`，任一不满足即 throw（DA137 / B2，原 DA134 编号）。
- `MemSliceOracleTest.testExportIsStableAndIgnoresTheNativeSwitch` 增加等式断言
  `bytesRead == nativeServedBytes` 与 `fileBytesSkipped == 0`（T-M2，2026-12-11）。
- 新增 `docs/programdb/tools/run-l1-mem-gate.ps1`（T-M1）：六类 Java 套件逐套件
  断言 `skipped == 0` 且 `tests >= 基线`（MemoryBlockNativeRead 10 / WriteEquivalence 3 /
  MemoryBlockNativeDifferential 3 / FileBytesWritePath 3 / MemSliceOracle 5 /
  NativeMemoryView 13），即「Assume 跳过无人看守」的修复。

本标注不回改 `run-summary.json`——原文件是当次运行的不可变记录；这份 README 只
记录其判据口径，以免后来者把 280 B 的 PASS 读成 100 % 覆盖的证据。
