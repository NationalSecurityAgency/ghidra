# G6 双周期复跑结果（2026-12-12/13，master ffa577ccbb）

语料：notepad++.exe（8546288 B，SHA256 `C52C9ED2EC6D0B5B3F243B29F2124F98DB56B6BA92BB42A9AF2665709464B3CF`，x86:LE:64:default；完整值见同目录 corpus.json / gate-command.txt）
ExportCaps：155959 / 1097204 / 504316 / 1195（当前真实总量，探针验证不截断）
ExpectedDecompiled：9576（DA65 时 8811 已漂移，见下）
门限：每周期 OFF→ON 差 ≤6.0 s 且 ≤10%（DA65 口径）

## 逐腿（runner 墙钟，秒）

| round | mode | import | open | 语义 |
|---|---|---|---|---|
| 1 | java (OFF) | 399.515 | 705.462 | 8/8 PASS |
| 1 | native (ON) | 394.560 | 622.977 | 8/8 PASS |
| 2 | java (OFF) | 371.351 | 673.204 | 8/8 PASS |
| 2 | native (ON) | 388.524 | 628.021 | 8/8 PASS |

五份 state.json SHA256 完全一致：C4EAEC4A56285B4AF3FD105687AF3B24A4C306162524A1C12AE98C1F4DAF2732
（golden / r1java / r1native / r2java / r2native 均同值）；KNOWN-ND=0，fallbackWarnings=0。
native 流量：import handleCalls≈26.6M、tableCalls≈33.9M、61/61 表；open handleCalls=1004、62/62 表。

## 门限判定（runner Assert-CycleGate 逐周期 + 均值）

| 周期 | OFF | ON | 差 | % | 判定 |
|---|---|---|---|---|---|
| r1 import | 399.515 | 394.560 | -4.955 | -1.24% | PASS |
| r1 open | 705.462 | 622.977 | -82.485 | -11.69% | PASS |
| r2 import | 371.351 | 388.524 | +17.173 | +4.62% | **FAIL**（绝对值 17.2s > 6.0s） |
| r2 open | 673.204 | 628.021 | -45.183 | -6.71% | PASS |
| 均值 import | 385.433 | 391.542 | +6.109 | +1.58% | **FAIL**（绝对值 6.1s > 6.0s，临界） |
| 均值 open | 689.333 | 625.499 | -63.834 | -9.26% | PASS |

runner 因 r2 import 门限失败未写 summary.json；finally 阶段另因主仓
decision-log.md 重构未提交改动触发 Assert-MainTrackedClean 报错（非本跑产物）。
主 runtime 已恢复（哈希与 runtime-backup/original-hashes.json 一致，见 source-hashes/runtime-hashes）。

## 噪声参照

同为 OFF，import 两轮差 28.164s（399.515 vs 371.351，7.1%）、open 两轮差 32.258s；
ON 两轮 import 差 5.964s、open 差 5.044s。OFF-OFF 漂移远大于 6.0s 绝对门限，
故 r2 import 的 +17.2s 不能单独读作 L1 回归证据，与 DA65「MDE 5.8s、门限须可分辨」同源问题。
open 两轮 native 均显著更快（-11.7% / -6.7%）。

## 口径漂移（相对 DA65 记录）

- decompiled 8811 → 9576，symbols 61647→155959，instructions 363996→1097204，
  references 138277→504316（2026-12-06 master-g6-pair golden 计数对照）。
- 旧 ExportCaps 81647/400396/158277/21192 按旧总量定制，现必然截断；已改为真实总量。
- DA65 时 import OFF 97.978s / ON 159.292s（1.63×，旧引擎）；本次 import 约 385s 均值、
  ON/OFF 基本持平（+1.6% 均值），量级与构成已不同，不可直接比。

## 归档说明

state.json 五份各 186,513,610 B，不入 git（先例见 20261206-notepadpp-oldengine-b/MANIFEST.md）；
其 SHA256 同值已记于上。DA153 台账待 decision-log 分片重构落定后补记。
