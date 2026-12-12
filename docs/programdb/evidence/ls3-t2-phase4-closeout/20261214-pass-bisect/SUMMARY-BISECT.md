# LS-3 T2 机制 B 首偏离 pass 二分（2026-12-12，DA147 证据）

语料：`GhidraDocs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe`，
每腿全新工程导入 + 全分析，`SymbolTraceDriver` digest + `SymbolsDump` 落盘。
DLL sha256（全腿一致）：`356187c7dfc8a2ea1f9355d3322bb910445285b557e4819e5d91fda5df15a2e5`。
开/关仅差 `-Dghidra.db.nativeL2IndexRow.enabled=true`；分析器开关经
`-preScript SetAnalyzer.java "<name>" false`（写 `Program.ANALYSIS_PROPERTIES`
后 `initializeOptions()`，机制见 `SetAnalyzer.java:17-20` 注释）。
分段键 = (SymbolType col4, Flags col5)，内容键 = Name|Address 多重集
（`segment-diff.ps1` / `segment-diff.txt`，与 `20261212-column-diff/multiset-diff.ps1` 同口径）。
SymbolType：0=LABEL、5=FUNCTION、6=PARAMETER、7=LOCAL_VAR；Flags 02=非静态本地变量类。

## 腿结果（Symbols 行数 = dump 行数互证）

| tag | 模式 | 关闭的分析器 | digest 行数 | dump 行数 | wall(s) | exit |
|---|---|---|---|---|---|---|
| off1 | OFF | — | 1674 | 1671 | — | 0 |
| off2 | OFF | — | — | 1671 | — | 0 |
| on1 | ON | — | — | 1307 | — | 0 |
| on2 | ON | — | — | 1394 | — | 0 |
| on-stackoff | ON | Stack | 1175 | 1172 | 51.1 | 0 |
| off-stackoff | OFF | Stack | 1343 | 1340 | 36.4 | 0 |
| on-decompidoff | ON | Decompiler Parameter ID | 1197 | 1194 | 47.1 | 0 |
| off-decompidoff | OFF | Decompiler Parameter ID | 1301 | 1298 | 40.5 | 0 |
| on-both-off | ON | Stack + Decompiler Parameter ID | 969 | 966 | 46.4 | 0 |
| off-both-off | OFF | Stack + Decompiler Parameter ID | 970 | 967 | 39.9 | 0 |
| on-both-off2 | ON | Stack + Decompiler Parameter ID | 969 | 966 | 40.6 | 0 |
| off-both-off2 | OFF | Stack + Decompiler Parameter ID | 970 | 967 | 30.9 | 0 |

（digest 行数与 dump 行数差 3 为基线口径差，两侧同口径比较不受影响。）

## 分段多重集对比（Excess-Report，左对右）

| 对比 | excess(L) | excess(R) | 分段构成（左 excess） |
|---|---|---|---|
| off1 vs off2（OFF-OFF 基线） | 42 | 42 | 07/02=42（对称 4 键，栈变量并发抖动） |
| off1 vs on2（全量基线） | 328 | 51 | 06/02=156, 07/02=167, 05/02=2, 06/01=3 |
| off-stackoff vs on-stackoff | 168 | 0 | 06/02=155, 00/00=8, 05/02=2, 06/01=3（07 段消失） |
| off-decompidoff vs on-decompidoff | 156 | 52 | 07/02=155, 05/02=1（06 段消失） |
| off-both-off vs on-both-off | 1 | 0 | 05/02=1 |
| off-both-off2 vs on-both-off2（复跑） | 1 | 0 | 05/02=1 |
| off-both-off2 vs off-both-off（OFF-OFF 同条件） | 0 | 0 | —（多重集全等） |

## 结论

单关分离：关 `Stack`（`StackVariableAnalyzer.java:33` NAME="Stack"，
FUNCTION_ANALYZER，priority DATA_TYPE_PROPOGATION 之后）只塌 07/02 LOCAL_VAR 段；
关 `Decompiler Parameter ID`（`DecompilerFunctionAnalyzer.java:30` NAME="Decompiler Parameter ID"）
只塌 06/02 PARAMETER 段。双关后 ON/OFF 分化塌缩至 1 行（05/02=1，低于 OFF-OFF
基线 42），复跑一致；同条件 OFF-OFF 双跑多重集 0 分化。
∴ 机制 B 首偏离 pass = {Stack, Decompiler Parameter ID} 双 pass：
分歧不在其他分析器——两 pass 关后全语料 ON/OFF 等价至基线内噪声。
残余 05/02=1 为单行 FUNCTION 段，与 LOCAL_VAR/PARAMETER 段分化无关，属基线噪声量级。
注意：此定位只说明「在哪两个 pass 的创建决策处分化」，不说明机理
（时序/缓存窗口何以使两 pass 的读视图滞后），机理与「可接受性」裁决仍待后续；
Locked buffer 异常见下条，不改变本定位的塌缩判读。

## 附带观察：Locked buffer 异常仅出现在 ON 腿

各腿日志 `Locked buffer` 计数：off-stackoff=0、off-decompidoff=0、off-both-off=0；
on-stackoff=8、on-decompidoff=3、on-both-off=4（on-both-off2 日志含
`gn_table_open failed: error -101: Locked buffer: 68`，见 `leg-on-both-off.log` 同类栈）。
全部为分析期可恢复 ERROR（Pcode/ConstantPropagation 路径），各腿 exit=0、无 SCRIPT ERROR。
该异常与 -101 错误码在 OFF 腿零出现、ON 腿多腿复现，提示 nativeL2IndexRow 开启与
buffer 锁定等待/重试路径相关，但 POSITIVE 结论（是否可接受、上游根因）不在本轮裁决内，
登记为残余项，建议在翻默认前单独追踪（与 DA147 §三残余项一致）。

脚本/日志留存：`run-bisect-leg.ps1`、`SetAnalyzer.java`、`segment-diff.ps1`、
`segment-diff.txt`、`leg-*.log`、`symbols-*.txt`；`build/` 工程目录为本地产物不提交。
