# MANIFEST — 20261206-notepadpp-oldengine-b 入库清单（2026-12-06 补录）

本目录是 G6 门禁放宽（DA65）所依据的**单对 ON/OFF 证据**。DA65 按仓库相对路径引用了这里的
`20261206-notepadpp-oldengine-b/RESULT.md`，所以本目录必须入库，否则合并 `l1/btree` 后证据链断。
入库时刻意**只收可核查的文本产物**，重跑即可再生的大体积中间状态不入 git。

## 1. 目录结构

```
20261206-notepadpp-oldengine-b/
├── MANIFEST.md                       ← 本文件（补录说明，非运行产物）
├── DISPERSION-SKIPPED.md             ← 本次跑对上位脚本 G6 协议的偏离说明（外层，1 份）
└── 20261206-notepadpp-oldengine-b/   ← 会话产物（DA65 引用的路径即此层）
    ├── RESULT.md                     ← 结论正文：OFF 419.322 s / ON 407.222 s，−12.100 s
    ├── summary.json / stats.json     ← 统计与判定结构（overall = UNDECIDED，n=1）
    ├── gate-summary.txt / gate-command.txt
    ├── corpus.json / predispersion.json
    ├── source-hashes.json / runtime-hashes.json
    ├── cargo-build.txt / gradle-jars.txt / jar-build-id.txt
    ├── java-golden/    {import,open-export,self-compare}.log + {import,open-export}.log.cmd + self-compare.json
    ├── round-1-java/   {import,open-export,compare}.log + {import,open-export}.log.cmd + compare.json + metrics.json
    └── round-1-native/ {import,open-export,compare}.log + {import,open-export}.log.cmd + compare.json + metrics.json
```

6 条 `*.log.cmd` 是同一个文件名去掉 `.cmd` 那条 `*.log` 的完整 `analyzeHeadless` 调用行
（含 `-maxSymbols` 等上限值）；`*.log` 是那次的 stdout/stderr；`compare.log` / `self-compare.log`
是 `compare-db.ps1` 的逐 section 输出，`compare.json` / `self-compare.json` 是同一次比对的机器可读结果
（`RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、`decompiled exact=8811`）。

## 2. 已入库：34 个文件，约 221 KB（运行产物 33 个 = 212,163 B，本文件约 9.1 KB）

| 组 | 文件数 | 字节 | 说明 |
|---|---:|---:|---|
| 顶层说明 | 1 | 1,692 | `DISPERSION-SKIPPED.md` |
| 本文件 | 1 | ≈9.1 K | `MANIFEST.md` |
| 结论与统计 | 3 | 14,856 | `RESULT.md`（2,041）、`stats.json`（2,735）、`summary.json`（10,080） |
| 门禁行与调用 | 2 | 838 | `gate-summary.txt`（173）、`gate-command.txt`（665） |
| 语料与分辨率 | 2 | 443 | `corpus.json`（208）、`predispersion.json`（235） |
| 哈希清单 | 2 | 19,419 | `source-hashes.json`（18,674，65 个源文件）、`runtime-hashes.json`（745，3 个二进制） |
| 构建/环境 | 3 | 5,514 | `cargo-build.txt`（3,207）、`gradle-jars.txt`（2,307）、`jar-build-id.txt`（0，空文件=未取到 build id） |
| `java-golden/` | 6 | 45,295 | 3 条 log + 2 条 cmd + `self-compare.json` |
| `round-1-java/` | 7 | 55,895 | 3 条 log + 2 条 cmd + `compare.json` + `metrics.json` |
| `round-1-native/` | 7 | 68,211 | 同上（native leg） |

（本表按组汇总；逐文件字节数见 `git show --stat HEAD`。）

## 3. 排除：3 个文件，248,448,288 字节（236.94 MiB / 248.45 MB）

| 文件 | 字节 | 为什么排除 |
|---|---:|---|
| `20261206-notepadpp-oldengine-b/java-golden/state.json` | 82,816,096 | 导出快照，可重跑再生 |
| `20261206-notepadpp-oldengine-b/round-1-java/state.json` | 82,816,096 | 同上 |
| `20261206-notepadpp-oldengine-b/round-1-native/state.json` | 82,816,096 | 同上 |

- 三份**内容完全相同**（SHA256 均为
  `12174C8039B55A790C531A3083D229CBD207A97667C576D170EBAECEDA44C0C8`，581,565 行 JSON），
  即同一次导出内容的三个落点；即便保留也只是三份同 blob。
- 单份 78.98 MiB，是既有已入库 `g6/*/state.json` 的 131 倍（那些为 629,646 B，语料远小的历史轮次）。
- 它们只承载「8 个 section 计数一致」这一结论，而该结论已由入库的
  `compare.json` / `compare.log` / `self-compare.json` / `self-compare.log`
  （`RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、`decompiled exact=8811`）直接给出，并可随时重跑核对。
- 无 1–5 MB 区间的文件需要逐项裁决（最大文本文件为 `import.log` 36,290 B）。

## 4. 排除项如何复现（`state.json`）

复现等价于重跑「打开 + 导出」leg，命令已逐字记录在入库的 `*.log.cmd` 里，直接执行即可：

```bat
:: native leg（ON）—— off/on 只差 B1OpenCycleScript 的 -expectNative / -expectNativeTable
docs\programdb\evidence\l1-btree\g6\20261206-notepadpp-oldengine-b\20261206-notepadpp-oldengine-b\round-1-native\open-export.log.cmd
:: java leg（OFF）
...\round-1-java\open-export.log.cmd
:: golden
...\java-golden\open-export.log.cmd
```

导出后重跑比对（`compare-db.ps1`，哈希见 `source-hashes.json`）得到 `compare.json`：
`docs/programdb/tools/compare-db.ps1`。

整条流水线也可由上位脚本一次跑出（含 predispersion、重复轮次、门禁行）：

```powershell
docs/programdb/tools/run-l1-btree-g6.ps1 -Worktree D:\prog\github\ghidra-l1btree -MainRepo D:\prog\github\ghidra `
  -Evidence <本目录> -SessionId 20261206-notepadpp-oldengine-b -Rounds 1 -RecordOnly `
  -CorpusPath "C:\Program Files\Notepad++\notepad++.exe" `
  -ExpectedCorpusSha256 C52C9ED2EC6D0B5B3F243B29F2124F98DB56B6BA92BB42A9AF2665709464B3CF `
  -ExpectedCorpusLength 8546288 -ExpectedDecompiled 8811 -Processor x86:LE:64:default -ProcessName notepad++.exe
```

（本次实际用的是其 `-Rounds 1` 单对变体 `%TEMP%\g6-run\run-l1-btree-g6-single.ps1`——已随 %TEMP% 消失；
变体与母本的差别就是「不跑 6 轮 OFF-OFF 色散」，见 `DISPERSION-SKIPPED.md` 第 1 条。完整原样调用见 `gate-command.txt`。）

**复跑前必读的三条偏差**（`DISPERSION-SKIPPED.md`）：

1. 导出脚本的 `-maxSymbols/-maxInstructions/-maxReferences/-maxDataTypes` 参数解析只在
   `l1/btree-next` 版 `Ghidra/Framework/DB/ghidra_scripts/ExportStateScript.java` 里有；
   `l1/btree` HEAD 版把 `CAP_SYMBOLS/CAP_INSTRUCTIONS` 硬编码在 20000，会截断导出并使
   `Assert-Export` 失败（首跑即如此，见 §7）。复跑请用 `l1/btree-next` 版导出脚本。
2. `source-hashes.json` 记录的是**跑当时**的源文件哈希（含被临时调过 caps 的导出脚本
   24,569 B / `3BD1433E…`），不是 `l1/btree` HEAD 上的版本；`run-l1-btree-g6.ps1` 记录的也是
   31,907 B / `AF64EE22…`，而 HEAD 上该脚本已被 DA65 改成 6.0 s / 10 % 门限。核对顺序：
   先比 `source-hashes.json`，不要假设工作树当前版本就是跑的那版。
3. 逐 leg 的上限值以 `*.log.cmd` 为准（`-maxSymbols 81647 -maxInstructions 400396
   -maxReferences 158277 -maxDataTypes 21192`）；`DISPERSION-SKIPPED.md` 第 2 条正文里写的
   「1,000,000 / 1,000,000 / 1,000,000 / 100,000」与这些记录值不一致，以 `*.log.cmd` 为准。

复算成本：三个导出 leg 各约 7 min（打开 + 反编译 8,811 + 导出），加 import 约 98 s / 159 s。

## 5. 复算前先核对这三个锚点

- 语料：`corpus.json` — `C:\Program Files\Notepad++\notepad++.exe`，8,546,288 B，
  SHA256 `C52C9ED2EC6D0B5B3F243B29F2124F98DB56B6BA92BB42A9AF2665709464B3CF`。
- 代码：`stats.json.commit` — `8d5541be86123be7eb6b08cb78a8a80b051eb6e5`。
- 二进制产物：`runtime-hashes.json` — `DB.jar`（466,144 B）、`SoftwareModeling.jar`（4,954,551 B）、
  `ghidra_native.dll`（1,095,680 B）三项 SHA256；三者不符则墙钟数字不可比。

## 6. 判定口径

**本目录结论的判定口径见 DA65**（`docs/programdb/decision-log.md` → `DA65 — G6 门禁口径变更`）。

需要与数字同时引用的边界：`stats.json` / `summary.json` 的 `overall` 是 **UNDECIDED**，
`reason = n<3`、`resolution = low`——这是**测量**的自评，不是门禁裁决；DA65 用这一对的
cycle 数字（−12.100 s / −2.9 %，在放宽后 6.0 s / 10 % 之内）记 G6 PASS，并要求 PASS 只能与
DA65「PASS 的含义边界」五条一起引用（n=1、只作门禁判定不作幅度证据、不覆盖 import 的 1.63×、放宽≠达标、MDE 仍 5.80 s）。

## 7. 未入库的同批目录（不在本次提交范围）

`../20261206-notepadpp-oldengine/`（12 个文件，36.21 MB / 37,973,548 B，其中
`java-golden/state.json` 37,905,998 B）是**首跑失败的现场**：导出被 HEAD 版导出脚本的
20000 上限截断，`Assert-Export` 报 `truncated sections in ...java-golden/state.json`。
本次未提交该目录（避免再引入一份 36 MB；其失败原因已在 `DISPERSION-SKIPPED.md` 第 2 条与本节记录）。
如需一并入库，按同样口径只提交其 11 个文本文件（约 66 KB），排除其 `state.json`。

## 8. 入库方式备注

`*.log` 被 `.gitignore` 第 83 行（`*.log`）忽略；本次与仓库既有做法一致（`docs/programdb/evidence/`
下已有 90 个 `*.log` 入库），用显式路径 `git add -f` 加入，未改动 `.gitignore`。
