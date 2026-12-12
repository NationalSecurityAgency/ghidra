# LS-3 T2 Phase 4 正式 A/B 性能协议（2026-12-12 草稿）

状态：草稿，待归因闭合后执行。承 DA140 §三解禁条件第二项（正式 A/B 数据）。

## 1. 目的

给出 `nativeL2IndexRow`（及打包时的 `nativeCodeRowCodec`）翻默认裁决所需的正式性能证据：
在已分析工程 reopen + 全量读遍历口径下，ON 与 OFF 的耗时/计数量对比，并附正确性闸门。

## 2. 环境与语料

- 语料：WinHelloCPP.exe（110,592 B）导入 + 全分析（与 digest 复现同语料，同 `run-digest-repro.ps1` 口径）。
- 每 A/B 腿新建工程，`-noanalysis` reopen 后只读遍历（不重分析，避免分析时序方差污染性能面）。
- DLL：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`，开跑前记录 SHA256 与 build-id；ON/OFF 共用同一 DLL 构建（OFF 腿仅关开关，不换 DLL）。
- JVM 选项其余与复现脚本一致（nativeBufferMgr/Managed/Mem 开、L2IndexRow 开/关为唯一变量）。

## 3. 腿次与顺序

- 正式 A/B：ON×3、OFF×3，交替顺序（OFF,ON,OFF,ON,OFF,ON）抵消机器热漂移。
- 每腿记录：总墙钟、SymbolTraceDriver/AuditPrint 读遍历段耗时（以日志时间戳差或脚本 START/END 行划界）、`NativeIndexFieldIterator` 计数（servedRows/pointQueries/maintenanceWrites/fallbackWarnings/unsupportedIterators）。
- 正确性闸门（先过闸再比性能）：每腿 `READBACK` 行必须与基线一致（A2=1 A1=0 atRemovedAddress=0 primaryName=SYMTRACE_A2）；且 ON 腿审计计数 fallbackWarnings 应为 0（变长扫描拒绝为 parity 项，单列报告）。

## 4. 统计口径

- 报告中位数与范围，不只报最好一次；ON/OFF 行数分歧在归因闭合前单独登记，不混入性能结论。
- 单跑耗时（DA140 的 ON 45.8s vs OFF 47.3s）仅作参考，不作裁决依据——本协议以 3 腿中位数为准。

## 5. 裁决门槛（提议，待归因闭合时确认）

翻默认须同时满足：归因闭合（DA140 §三第一项）+ 本协议正式 A/B 完成 + 中位数无显著回退（或回退有可接受理由登记在案）+ 既有门禁全绿（DB 561 套件、Rust db::code、native-code 硬门 skipped=0）。

## 6. 执行入口（草稿）

沿用 `20261212-column-diff/run-one-leg.ps1` 的单腿配方（新建工程、导入+全分析腿），A/B 段改用 reopen 只读遍历腿：需新增一个 reopen 遍历脚本（`run-dump.ps1` 模式：`-noanalysis -readOnly` + 遍历 postScript 计时），本协议执行时补齐。
