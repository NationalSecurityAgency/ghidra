# LS-5a M3 取证单 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development.

**Goal:** 为 LS-5a M3 出口判据 #1–#4 补齐取证证据（#5 已由 DA164 新鲜绿关账），使 M3 门控可逐条判定；翻默认另立单，不在本单内。

**Architecture:** 四腿并行、互不写同一文件：腿 A 改 `run-l2-baseline-pair.ps1` 钉第三开关并双语料复跑（#2）；腿 B 新加 `DataTypeRecordDiffTest`（#3，仿 LS-1 `MemoryBlockRecordDiffTest:197`）；腿 C 新写 DT 确定性 trace 驱动双引擎各跑（#1）；腿 D 同库 `verify-nojvm-read.ps1` 五长键表（#4）。证据统一落 `docs/programdb/evidence/ls5a-spine-digest/20261213-m3/`（子目录按腿分）。

**Tech Stack:** PowerShell、JUnit4（`AbstractGenericTest`）、Gradle `:SoftwareModeling:test` / `:DB:test`、headless `-noanalysis` import、`dbdump --digest/--verify/--identity`（Rust）。

**Spec:** `docs/programdb/design/l2-slice-datatype-design.md` §5（:122-129 五条退出判据）；取证评估回执（2026-12-13 m3-criteria-audit，HEAD=`64cd56696a`）。

## Global Constraints

- 只取证、不翻默认：`ghidra.db.nativeDataTypeRowCodec.enabled` 默认值不得改；腿 A 双腿显式钉死 `-Dghidra.db.nativeDataTypeRowCodec.enabled=false/true`。
- 不改生产语义：腿 B/C 仅新增测试文件（及为 trace 驱动必需的最小测试脚手架）；腿 A 仅改工具脚本的开关钉死与摘要判读（活性断言全检不豁免）。
- 判读口径如实：baseline-pair verdict 仍要求 count+keyfnv+bodyfnv 全同（`:275`）——BODY 墙钟/UnID 异须以 rowdiff 掩码另行归因登记，不得在脚本里放宽为 PASS；本单结论以「证据落盘 + 归因登记」为准。
- 键分配仍归 `Table.getKey()` 单一分配器（不引第二个分配器）。
- Component Offset quirk 原样保留（`setLongValue` 入 Int 列），任何新测不得改写该 quirk。
- 证据落盘目录 `docs/programdb/evidence/ls5a-spine-digest/20261213-m3/<leg>/`；每腿回报证据文件清单 + 关键 verdict/计数 + 与 #expect 的偏离（如有）。
- DLL 以现行 sha `81925d85…` 为准（`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`）；脚本内路径不一致处（`verify-nojvm-read.ps1:27` `target\release` vs `run-l2-baseline-pair.ps1:53` `build\rust-target\release`）以实际 dbdump.exe 所在路径为准，须在回报中钉死。
- 不暂存/不提交（各腿只落盘，收口由主控统一登记 DA165 并提交）。

## Review Focus

- 两腿都退化成 Java 时摘要必然相同（假绿）——活性断言（native 腿 `datatype-M2 native row codec ACTIVE` 自报行 + java 腿零 ACTIVE）必须命中，否则本腿判废重跑。
- 墙钟/UnID 字段（Composite col7/col9/col10）使 BODY 逐字节比较必异——trace/digest 须按 DA159 掩码口径归因，不能误判为编解码红，也不能掩盖真红（掩码后仍须字段级一致）。
- 空表假绿（LS-1 评审教训）：#3/#4 须有非空行数下限断言（npp 五长键表行数 26/197/59/2/1，shell32 131/427/63/4/1）。
- 版本表（key=4 StringField）整表等价不得宣称：#4 只认两键对拍，`TableDigest.java:70` 对 StringField 键取 `getLongValue()` 与原生原始字节 hash 不可对齐，禁用 digest 对齐冒充。
- DT-ON 腿若出现记录键编号置换（DA86），引用列须改按名字级比较，不得用掩码字节蒙混。

---

### Task 1: 腿 A — baseline-pair 第三开关双腿双语料复跑（判据 #2）

**Files:**
- Modify: `docs/programdb/tools/run-l2-baseline-pair.ps1`（`engineOptions :119-126` 两腿各加 `-Dghidra.db.nativeDataTypeRowCodec.enabled=false/true`；活性断言 `:185-232` 增检 DT ACTIVE 自报行）
- Evidence: `docs/programdb/evidence/ls5a-spine-digest/20261213-m3/legA-<corpus>/`

**Interfaces:**
- Consumes: 现行 DLL（sha `81925d85…`）、两语料（`notepad++.exe`、`shell32.dll` 的 `-noanalysis` 路径，按 DA159 证据目录定位）。
- Produces: `summary.txt`（五长键表逐表 verdict）+ 掩码归因（BODY 异时须附 rowdiff 文件）；版本表两键另以 headless 同库读回 `DB Version`/`GHIDRA Version` 佐证（不进 digest 表清单）。

- [ ] **Step 1:** 改 `$engineOptions`：java 腿 append `-Dghidra.db.nativeDataTypeRowCodec.enabled=false`，native 腿 append `=true`；注释块 `:117-118` 补 DA164 后第三开关口径。
- [ ] **Step 2:** 活性增检：native 腿日志须含 `datatype-M2 native row codec ACTIVE`（`NativeTableStorage` 构造器自报，DA163 `:452-456` 口径），java 腿不得出现；未命中按现有 `$livenessFailures` 口径记 FAIL。
- [ ] **Step 3:** 双语料各跑一次（`-Tables` 取脊梁五长键表：`Composite Data Types`、`Component Data Types`、`DT_PARENT_CHILD`、`Categories`、`Data Type Archive IDs`——以片设计 §1 表名为准，命令里先核对）：
  `& .\docs\programdb\tools\run-l2-baseline-pair.ps1 -Corpus <语料> -Evidence <legA 目录> -Tables <五表>`
- [ ] **Step 4:** 判读：`COUNT+KEYFN` 两腿全同为硬门；BODY 异逐表做 rowdiff 掩码归因（墙钟 col9/col10、UnID col7），掩码后仍异即红点回报（不改脚本放宽）。version 两键：headless 同库读回两键值各一条落盘。
- [ ] **Step 5:** 回报：改动 diff 摘要、两语料 summary 关键行（表/verdict/count/keyfnv/bodyfnv）、活性命中数、BODY 异归因结论。

### Task 2: 腿 B — `DataTypeRecordDiffTest` 跨引擎文件互读（判据 #3）

**Files:**
- Create: `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeRecordDiffTest.java`
- Reference: `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryBlockRecordDiffTest.java:51`（SWITCH 口径）、`:197-212`（四路 dump 断言）、`:225-239`（saveWith 形状）

**Interfaces:**
- Consumes: `ghidra.db.nativeDataTypeRowCodec.enabled` 开关（DA160 `DataTypeNativeRowSwitch` 同口径）；五长键表 adapter 常量（测试内逐字复制 Comparator 口径，照 `NativeDataTypeRowCodecTest` 的 COMPOSITE_SCHEMA/COMPONENT_SCHEMA 形状）。
- Produces: `testEitherEngineReadsTheOthersFile`（#3 本体）+ 行级 dump 工具方法（表名|键|字段值，墙钟/UnID 掩码）。

- [ ] **Step 1:** 写测试骨架：`SWITCH="ghidra.db.nativeDataTypeRowCodec.enabled"`；`open(boolean nativeOn)`/`saveWith`/`dumpWith` 三方法仿 LS-1 形状（开关须在建 handle 前设、teardown 清）；`assumeTrue` 门控 native 腿（句柄非 0，照 `NativeDataTypeRowCodecTest` 的 `nativeProjectionHandle()!=0` 口径防 Java 路径假绿）。
- [ ] **Step 2:** workload：五长键表各建 ≥2 行实际行（Composite 含 isUnion 两值、Component 含 Offset quirk 行、ParentChild 边、Category、Archive），标量极值至少一列，commit 后 `saveAs` 落盘（java/native 各一份，临时文件 `deleteOnExit`）。
- [ ] **Step 3:** 四路 dump 断言（照 LS-1 `:206-211` 三断言）：java 文件×(java/native 引擎)、native 文件×(java/native 引擎) 全等；dump 含非空行数下限断言（每表 ≥2 行，防空表假绿）。
- [ ] **Step 4:** 跑测：`.\gradlew.bat :SoftwareModeling:test --tests "ghidra.program.database.data.DataTypeRecordDiffTest" --offline --no-daemon`；期望 `testEitherEngineReadsTheOthersFile` PASS、skipped=0（native 真实加载）。
- [ ] **Step 5:** 回报：新测文件行数、每路 dump 行数、测试结果（Tests run / failures / skipped）。

### Task 3: 腿 C — DT 确定性 trace 驱动（判据 #1）

**Files:**
- Create: 确定性驱动（仿 `MemTableTraceDriver`/`SymbolTraceDriver` 定位后同包新建，如 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeTraceDriver.java` 或既有 trace 驱动类追加 DT 段——以定位结果为准，两选一须在回报中说明）
- Evidence: `docs/programdb/evidence/ls5a-spine-digest/20261213-m3/legC-trace/`

**Interfaces:**
- Consumes: DT 开关 OFF/ON 双引擎（同原生存储栈，仅 DT 开关翻）、固定操作序列。
- Produces: 两份 trace（`(表,事件,键,字段值)`，逐行全同为判据；墙钟/UnID 字段掩码后比较）+ `Compare-Object` 差异行数=0 证据。

- [ ] **Step 1:** 定位既有 trace 驱动形状（`MemTableTraceDriver`/`SymbolTraceDriver` 文件与 hook 形态），确定本腿落点（新类或追加段），回报定位结论。
- [ ] **Step 2:** 写固定操作序列：五长键表 create/update/delete（Categories 增删、ParentChild 边增删、Composite/Component 建行改行删行各 ≥1），每步输出一行 `(table|event|key|fields)`，墙钟/UnID 列输出占位 `MASKED`。
- [ ] **Step 3:** 双引擎各跑（DT OFF/ON），trace 各落盘一份；`Compare-Object` 比对，差异须为 0（掩码后）。
- [ ] **Step 4:** 回报：落点类名/文件、两 trace 行数与字节数、差异行数、掩码列清单。

### Task 4: 腿 D — 同库 verify-nojvm 五长键表（判据 #4）

**Files:**
- Evidence only: `docs/programdb/evidence/ls5a-spine-digest/20261213-m3/legD-verify-<corpus>/`（`oracle.txt` + `verify.txt`）
- Tool: `docs/programdb/tools/verify-nojvm-read.ps1`（不改；如需改 dbdump 路径默认值另行报告，不在本腿改）

**Interfaces:**
- Consumes: 两语料单库 `.gbf`（与腿 A 的 java 腿产物或重新 import 均可，须同库：oracle 与 verify 同一文件、含库身份 sha256/bytes/fnv 戳）。
- Produces: 五长键表 `dbdump --verify` 退出码 + 每表行数（npp 26/197/59/2/1、shell32 131/427/63/4/1 对照）。

- [ ] **Step 1:** 钉死 dbdump.exe 实际路径并记录 sha（`verify-nojvm-read.ps1:27` 默认 `target\release`，若不存在则显式传 `-Dbdump <实际路径>`，在回报中写明）。
- [ ] **Step 2:** 两语料各跑：`& .\docs\programdb\tools\verify-nojvm-read.ps1 -Database <.gbf> -Tables "<五长键表逗号串>" -Project <同库工程> -Program <程序名> -Evidence <legD 目录>`。
- [ ] **Step 3:** 判读：退出码 0 且 stdout 含 oracle sha256 戳（脚本 `:100-105` 自检）；每表行数与 DA159 基线对照，偏离即红点。版本表不进 `--verify` 清单（仅两键边界，腿 A 已佐证）。
- [ ] **Step 4:** 回报：两语料 exit code、每表行数、证据文件清单、dbdump 路径与 sha。

---

## 收口（主控）

- 四腿回执齐后汇总判据 #1–#4 逐条结论（全绿/部分/红点归因），登记 DA165 并提交（脚本改动 + 新测 + 证据目录）；#5 以 DA164 证据引用。
- 若任一腿红点为真编解码缺陷（非掩码归因），停并另立修复单，不在本单内顺带改生产。
- 翻默认单（DT 开关默认开）不在本单，待四条取证结论后由用户裁定。
