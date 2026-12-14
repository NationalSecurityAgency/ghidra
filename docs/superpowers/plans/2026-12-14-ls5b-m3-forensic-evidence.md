# LS-5b M3 取证单 Implementation Plan

> 形态对齐 LS-5a M3 取证单（`2026-12-13-ls5a-m3-forensic-evidence.md`），主语换叶类型六表。

**Goal:** 为 LS-5b M3 出口判据 #1–#4 补齐取证证据（#5 已由本轮全量 :DB:test 586/0 与 :SoftwareModeling:test 1089/3既有失败集钉死），使 M3 门控可逐条判定；翻默认另立单，不在本单内。

**Architecture:** 四腿串行（主控直跑，腿 B/C 测试类需新建）：
腿 A 复跑 `run-l2-baseline-pair.ps1`（已增第四开关钉法）双语料五表（判据 #2）；
腿 B 新建叶类型互读测（判据 #3，仿 `DataTypeRecordDiffTest`）；
腿 C 叶类型确定性 trace 双引擎（判据 #1，仿 `DataTypeOperationTraceTest`）；
腿 D 同库 `verify-nojvm-read.ps1` 五表（判据 #4）。
证据统一落 `docs/programdb/evidence/ls5b-leaf-digest/20261214-m3/`（子目录按腿分）。

**Tech Stack:** PowerShell、JUnit4（`AbstractGenericTest`）、Gradle `:SoftwareModeling:test` / `:DB:test`、headless `-noanalysis` import、`dbdump --digest/--verify/--identity`（Rust）。

**Spec:** `docs/programdb/design/l2-slice-datatype-leaf-design.md` §5（:136-143 五条退出判据）；§8 第 1/2 项兜底口径（DA168）。

## Global Constraints

- 只取证、不翻默认：`ghidra.db.nativeDataTypeLeafRowCodec.enabled` 与 DT spine 开关默认值均不得改；腿 A 双腿显式钉死四开关 false/true。
- 不改生产语义：腿 B/C 仅新增测试文件；腿 A/D 仅跑工具。
- Typedefs 两语料零行不变：digest 对只验「同空」，逐行等价由 `DataTypeLeafAdapterOracleTest#testTypedefFallbackRowsRoundTripExactly` 双引擎复跑兜底（开/关两态已跑：各 4/4 全绿，2026-12-14）；腿 B/C/D 的 Typedef 覆盖以构造行补足，不得以零行冒充通过。
- 判读口径：baseline-pair verdict 要求 count+keyfnv+bodyfnv 全同。叶表墙钟列：
  Typedef col6/col7（SourceSyncTime/LastChangeTime）、Enum col6/col7 同名列；
  EnumValue/Pointer/Array/Built-in 无墙钟列，BODY 须直同；异时以 raw rowdiff 掩码归因登记，不在脚本里放宽。
- Enum Values 行键裸分配、Enum 行键种类合成：跨引擎键序以插入序为准，腿 B/C 须按同插入序构造且断言非空行数下限（防空表假绿）。
- DLL 以现行 sha `8fe47176…` 为准（`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`）。
- 证据落盘目录 `docs/programdb/evidence/ls5b-leaf-digest/20261214-m3/<leg>/`；每腿回报证据文件清单 + 关键 verdict/计数 + 与期望的偏离（如有）。

## Review Focus

- 两腿退化成 Java 则摘要必然同（假绿）——活性断言（native 腿 `datatype-leaf-M2 native row codec ACTIVE` 自报行 + java 腿零 ACTIVE）须命中六表构造器行。
- Built-in 播种 17 行键钳制（`tableKey>=100`）双引擎一致性：digest 对的 keyfnv 须同。
- 叶子开关与 spine 开关独立：腿 A native 腿四开关同开，spine 五表的既有判读不回归（可附带核 summary 的 spine 表清单不在本次 Tables 内，不判读）。
- EnumValue 的 `Enum ID` 列回指 Enum 行键：键若随引擎置换（DA86），按名字级比较登记。

---

### Task 1: 腿 A — baseline-pair 第四开关双语料五表复跑（判据 #2）

**Files:**
- Tool: `docs/programdb/tools/run-l2-baseline-pair.ps1`（第四开关钉法已落，commit 待收口）
- Evidence: `docs/programdb/evidence/ls5b-leaf-digest/20261214-m3/legA-<corpus>/`

**Interfaces:**
- Consumes: DLL sha `8fe47176…`、两语料（`C:\Program Files\Notepad++\notepad++.exe`、`C:\Windows\System32\shell32.dll`）。
- Produces: 每语料 `summary.txt`（五表逐表 verdict）+ import 日志 + digest 双腿；BODY 异附 rowdiff 掩码文件。

- [ ] **Step 1:** 双语料各跑一次（`-Tables` 取叶类型五表非零行：
  `Pointers`、`Arrays`、`Enumeration Data Types`、`Enumeration Values`、`Built-in datatypes`；
  Typedefs 按 §8 第 1 项不入清单，另以 dbdump 对 Typedefs 单表验同空附证）：
  `& .\docs\programdb\tools\run-l2-baseline-pair.ps1 -Corpus <语料> -Evidence <legA 目录> -Tables <五表>`
- [ ] **Step 2:** 判读：`COUNT+KEYFN` 两腿全同为硬门；BODY 异逐表 rowdiff 掩码归因（仅 Typedef/Enum 墙钟列可掩码），掩码后仍异即红点回报（不改脚本放宽）。
- [ ] **Step 3:** Typedefs 同空附证：对两腿 .gbf 各跑 `dbdump --digest Typedefs`，同为 count=0 落盘。

### Task 2: 腿 B — 叶互读测 `DataTypeLeafRecordDiffTest`（判据 #3）

**Files:**
- Create: `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeLeafRecordDiffTest.java`
- Reference: 同包 `DataTypeRecordDiffTest`（SWITCH/saveWith/dumpWith 形状、反射 `resetNativeStorage()`/`nativeProjectionHandle()`）

**Interfaces:**
- Consumes: `ghidra.db.nativeDataTypeLeafRowCodec.enabled` 开关；六叶表 adapter 常量（逐字复制 schema 口径，照 DB 层 `NativeDataTypeLeafRowCodecTest` 的六 SCHEMA 形状）。

- [ ] **Step 1:** 写测试：`SWITCH="ghidra.db.nativeDataTypeLeafRowCodec.enabled"`；`open(boolean nativeOn)`/`saveWith`/`dumpWith` 仿 `DataTypeRecordDiffTest`（开关须在建 handle 前设）；native 腿以 `nativeProjectionHandle()!=0` + `NativeDataTypeLeafRowCodec.forSchema` 非空双断言防假绿，Java 腿反断。
- [ ] **Step 2:** workload：六表各建 ≥2 行（Typedef 含 Flags 三态、Pointer 含 length ±128 界、Array 极值、Enum 含 size 界、EnumValue 含空/超长串、Built-in 含 null 名行），键以 `createKey(种类, n)` 显式合成使两引擎同键序；commit 后 `saveAs` 落盘（java/native 各一份临时文件）。
- [ ] **Step 3:** 四路 dump 断言：java 文件×(java/native 引擎)、native 文件×(java/native 引擎) 全等；dump 含非空行数下限（每表 ≥2 行）；墙钟列（Typedef col6/col7、Enum col6/col7）以固定构造值消除（同行构造确定性时间戳），不掩码。
- [ ] **Step 4:** 跑测（`:SoftwareModeling:test`，期望 1 test 全绿、skipped=0；needs build-id 闸——native 断言前以 `resetNativeStorage` 回读投影句柄）。

### Task 3: 腿 C — 叶确定性 trace（判据 #1）

**Files:**
- Create: `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeLeafOperationTraceTest.java`
- Reference: 同包 `DataTypeOperationTraceTest`（双引擎各建临时 DB、`表|事件|键|字段值序列`、墙钟/UnID 以 MASKED 占位）

- [ ] **Step 1:** 固定操作序列：六表 create/update/delete 各 ≥1；每步输出一行 `(table|event|key|fields)`，墙钟列输出占位 `MASKED`。
- [ ] **Step 2:** 双引擎各跑（叶开关 OFF/ON、nativeTable 等前置门同开），trace 逐行比对差异 0。
- [ ] **Step 3:** 跑测期望 1 test 全绿、skipped=0。

### Task 4: 腿 D — 同库 verify-nojvm 五表（判据 #4）

**Files:**
- Evidence only: `docs/programdb/evidence/ls5b-leaf-digest/20261214-m3/legD-verify-<corpus>/`（`oracle.txt` + `verify.txt`）
- Tool: `docs/programdb/tools/verify-nojvm-read.ps1`（不改）

- [ ] **Step 1:** 钉死 dbdump.exe 路径与 sha（脚本默认 `native\ghidra-native\target\release\dbdump.exe`；LS-5a 已实测该路径可用，sha `4AF39A4A…`，登记时复核现值）。
- [ ] **Step 2:** 两语料各取腿 A 单库 .gbf（同库：oracle 与 verify 同一文件、含库身份 sha256/bytes/fnv 戳）：
  `& .\docs\programdb\tools\verify-nojvm-read.ps1 -Database <.gbf> -Tables "<五表逗号串>" -Project <同库工程> -Program <程序名> -Evidence <legD 目录>`
- [ ] **Step 3:** 判读：退出码 0 且 stdout 含 oracle sha256 戳；每表行数与 DA159/DA167 基线对照（npp 17/13/3/2/53、shell32 以腿 A 实测为准），偏离即红点。Typedefs 以构造口径（腿 B 文件 + dbdump verify 同空/构造行）佐证，不宣称两语料基线等价。

---

## 收口（主控）

- 四腿回执齐后汇总判据 #1–#4 逐条结论（全绿/部分/红点归因），#5 以本轮全量证据引用；登记 DA169+ 并提交（脚本改动 + 新测 + 证据目录 + DA 条与 STAGE-INDEX/契约 §10.4 回填）。
- 若任一腿红点为真编解码缺陷（非掩码归因），停并另立修复单，不在本单内顺带改生产。
- 叶开关翻默认另立单，不在本单。
