# LS-3 T2 Phase 4 正式 A/B（2026-12-13 目录；同字节只读重开）

承 AB-PROTOCOL-DRAFT.md：同一 OFF 基线工程（WinHelloCPP.exe，一次完整分析 49.6s）以 -noanalysis -readOnly 重开，ON/OFF 交替 3+3 腿，仅开关 -Dghidra.db.nativeL2IndexRow.enabled 不同（DLL sha256=356187c7...e5，见 command.txt）。

## 探针

- AbReopenTraversal.java：枚举全部符号、Symbols 列1（Address 定宽 Long）全量索引去重、有界索引扫、反向索引扫（区间取自全量迭代的真实编码字段值中段，不用裸数值）、地址+名点查；输出 NativeIndexFieldIterator 五计数增量。
- 迭代失败史（透明登记）：子代理 ls3-formal-ab 中途死亡后由 lead 接管。run1/run2 的有界/反向为 0（裸数值窗/猜测窗不命中编码地址），run3 数据驱动裸偏移窗仍 0（Symbols 列1 存空间标签编码地址非裸偏移），run4 改真实字段值后命中。本节为正式 run4 结果；EMPTY 旧结果留档 legresults-run1-empty-bounds.txt。

## 结果（legresults.txt，run4）

六腿 exit=0，无 SCRIPT ERROR。计数六腿全等：allSymbols=2654、fullIndexDistinct=763、rangeIndex=383、reverseIndex=383、pointLookups=16。

| 腿 | wall(s) | scriptMillis | servedDelta | pointDelta | maintDelta | fallbackDelta | unsupportedDelta |
|---|---|---|---|---|---|---|---|
| OFF-1 | 13.1 | 160 | 0 | 0 | 0 | 0 | 0 |
| ON-1 | 10.4 | 181 | 2666 | 8 | 0 | 0 | 0 |
| OFF-2 | 10.1 | 149 | 0 | 0 | 0 | 0 | 0 |
| ON-2 | 10.3 | 205 | 2666 | 8 | 0 | 0 | 0 |
| OFF-3 | 10.2 | 147 | 0 | 0 | 0 | 0 | 0 |
| ON-3 | 10.3 | 233 | 2666 | 8 | 0 | 0 | 0 |

中位数：wall OFF 10.2s / ON 10.3s（差 +0.1s，噪声级）；script OFF 149ms / ON 205ms（+56ms，JVM 冷启后占比小、n=3 不作判据）。
独立对拍：symbols-base.txt 1671 行唯一编码地址=763，与六腿 fullIndexDistinct 一致；DLL hash 与 command.txt 一致（lead 复算）。

## 判读

- 同字节只读重开：ON/OFF 五面计数全等、ON 真服务（2666 行）、零回退零不支持——宿主读通路在真实工程上等价（与 DA145 交错实验互证）。
- 本 A/B 是只读重开遍历，不覆盖 import+analysis 写路径；DA142 的全分析 digest 系统性分歧仍归因于机制 B（上层时序），定位待做。
- 默认不翻结论不变（DA140 解禁条件）：须归因闭合（B 定位）+ 正式 A/B 写路径数据。本正式 A/B 满足「只读遍历」一半判读，性能无回归信号（噪声级）。

## 复现命令（从仓库根）

    .\docs\programdb\evidence\ls3-t2-phase4-closeout\20261213-formal-ab\run-formal-ab.ps1  # 需先存在 build/proj-base（run-base.ps1 生成，已删不入库）
