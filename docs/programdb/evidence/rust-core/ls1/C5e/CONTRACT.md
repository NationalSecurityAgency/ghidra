# T1 LS-1 C5e 证据合同（mapped 终态下沉：对拍、闸门改判、无 JVM 证据）

- 单元：C5e（设计 `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md` §4 单元表、§4.1 T1–T12、§4.2、§4.4）
- 基线 HEAD：`533b9ff22f`（C5a–C5d 已提交）。本单元未 `git commit`，未改产品 Java/Rust 语义、未改 `.gbf` 布局、未翻 `ghidra.db.nativeMem.enabled` / `mappedOracleForTests` 默认值。
- 闸门改判：owner 已签字（`docs/programdb/decision-log-da153-slices.md` **DA188**，C5 M-DEC-4），`docs/programdb/tools/check-l1-mem-mapped-zero.ps1` 已按 `gate-rewrite-proposal.md` 重写并执行，读数与退出码见 §3；提案原文保留在同目录作为签字依据（已执行）。
- 本单元新增文件：`docs/programdb/tools/C5eMappedCorpusScript.java`（测试树/证据造语料驱动，非产品代码）与本目录。

## 1. 任务 1：mapped `test.slow` 套件

命令（仓库根）：

```
.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :Base:integrationTest --tests ghidra.program.database.mem.ByteMappedMemoryBlockTest --tests ghidra.program.database.mem.BitMappedMemoryBlockTest
```

判据（Gradle 退出码不作判据）：`Ghidra/Features/Base/build/test-results/integrationTest/`

| 测试类 | XML | tests | failures | errors | skipped |
|---|---|---|---:|---:|---:|
| `ghidra.program.database.mem.BitMappedMemoryBlockTest` | `TEST-ghidra.program.database.mem.BitMappedMemoryBlockTest.xml`（7045 B） | 4 | 0 | 0 | 0 |
| `ghidra.program.database.mem.ByteMappedMemoryBlockTest` | `TEST-ghidra.program.database.mem.ByteMappedMemoryBlockTest.xml`（8349 B） | 5 | 0 | 0 | 0 |

日志：`logs/c5e-integrationTest.log`（构建期日志已随 `logs/` 留在工作树，未提交）。结论：9/9 绿，无差异。

口径说明（必须随结论一起报）：这两个类在 `@Before` 调 `MemoryMapDB.setMappedOracleForTests(true)`，oracle 测试位为真时壳侧强制走 Java oracle 路径（C5d 事实：`MemoryBlockDB.java:533,667,1356`、`MemoryMapDBAdapterV3.java:213,325`、`MemoryMapDB.java:111,115`）。因此本套件证明的是「Java 语义 oracle 本身全绿、开关打开不破坏 oracle」，**不构成 native mapped 路径的读写对拍**；native mapped 读写语义由 C5c/C5d 单测与 §3 内核套件覆盖。

## 2. 任务 2：mapped 语料与无 JVM 对拍（T12 完成 / T11 缺口）

### 2.1 语料（`schema.json`）

驱动：`docs/programdb/tools/C5eMappedCorpusScript.java`（`@category ProgramDB.C5e`）。在 headless JVM 里翻转测试位 `MemoryMapDB.setMappedOracleForTests(true)`（仅脚本事务内，退出置 false），用 `currentProgram.getMemory()` 公共 API 建块，并写 `schema.json`（块行、子块行、Java oracle 读字节）。产品开关在 headless JVM 内保持默认 false，所以 `javaReads` 是 Java 路径输出，且**绝不当作无 JVM 证据**（DA83）。

```
Ghidra/RuntimeScripts/support/analyzeHeadless.bat docs/programdb/evidence/rust-core/ls1/C5e/project c5e-mapped ^
  -import docs/programdb/evidence/rust-core/ls1/C5e/corpus-raw.bin -processor x86:LE:64:default ^
  -loader BinaryLoader -loader-baseAddr 0 -scriptPath docs/programdb/tools ^
  -postScript C5eMappedCorpusScript.java docs/programdb/evidence/rust-core/ls1/C5e/schema.json
```

语料内容（x86:LE:64:default，默认空间 `ram`；源块 `C5E_SRC` @0x1000 长 0x100，字节 `i*7+1`，`[0x80]=0x81`）：

| 块 | 地址/长 | 行（subType / data1=scheme / data2=源 AddressMap key） | 语料目的 |
|---|---|---|---|
| C5E_SRC | 0x1000 / 0x100 | subType 2（buffer） | 源 |
| C5E_BM_1_1 | 0x2000 / 0x40 | 1 / **129** / key(ram:1000) | enc 129（非规范 1:1） |
| C5E_BM_1_2 | 0x2040 / 0x20 | 1 / 130 / key(ram:1000) | 1:2 |
| C5E_BM_2_4 | 0x2080 / 0x20 | 1 / 260 / key(ram:1000) | 2:4 |
| C5E_BM_127_127 | 0x20C0 / 0x40 | 1 / 16383 / key(ram:1000) | 127:127 |
| C5E_BIT | 0x2100 / 8 | 0 / 0 / key(ram:1080) | bit-mapped `0x81` 位型 |
| C5E_SELF | 0x2200 / 0x20 | 1 / 0 / key(ram:2200) | 自映射环 |
| C5E_NOSRC | 0x2300 / 0x20 | 1 / 0 / key(ram:3000) | 源缺失 |
| C5E_MUT_A / C5E_MUT_B | 0x2400 / 0x2420 各 0x20 | 1 / 0 / 互相指向 | 互映射环 |

实证（`schema.json`）：`patchedEnc129Rows: 1`；子块表共 11 行（含导入的 File Bytes 行），`C5E_BM_1_1` 行 `data1=129`，其余 scheme 为 0/130/260/16383，bit 行 `subType=0,data1=0`。
- enc=0 的 1:1 无法保留：`ByteMappingScheme` 的 1:1 归一化到 0（构造函数/`getEncodedMappingScheme` 归一化），所以「enc 129」由脚本直接改写 `C5E_BM_1_1` 的持久化行得到（只改 `Sub Memory Blocks` 行 `data1` 0→129，未改布局）；规范「enc 0」在语料中由 `C5E_SELF` / `C5E_NOSRC` / `C5E_MUT_A` / `C5E_MUT_B` 四条 scheme=0 的 byte-mapped 行承担（环与缺源块），无独立健康 1:1 enc=0 块（1:1 语义由 `C5E_BM_1_1`（enc 129）与内核 `c5c_scheme_129_behaves_as_one_to_one_end_to_end` 覆盖）。
- Java oracle 读（`javaReads`）：1:2 取源每隔 2 字节（`[1,15,29,...]`）、2:4 取源每 4 字节偶位（`[1,8,29,36,...]`）、127:127 等于 1:1（`[1,8,15,...]`）、BIT 8 位 = `[1,0,0,0,0,0,0,1]`（LSB-first）、NOSRC 抛 `MemoryAccessException: Unable to read bytes at ram:00003000`。环块未在 Java 侧读（oracle 递归；native `-21`，登记 O3 差异，见 §4）。
- 该 raw 导入的程序名为 `corpus-raw.bin`，工程 `docs/programdb/evidence/rust-core/ls1/C5e/project/c5e-mapped.gpr`。

### 2.2 T12：`verify-nojvm-read.ps1` + `dbdump --verify`（PASS）

```
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/verify-nojvm-read.ps1 ^
  -Database docs/programdb/evidence/rust-core/ls1/C5e/project/c5e-mapped.rep/idata/00/~00000000.db/db.1.gbf ^
  -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" ^
  -Project docs/programdb/evidence/rust-core/ls1/C5e/project -ProjectName c5e-mapped ^
  -Program corpus-raw.bin -ReadOnly -Evidence docs/programdb/evidence/rust-core/ls1/C5e/nojvm
```

结果（`nojvm/oracle.txt`、`nojvm/verify.txt`）：

```
ORACLE db=db.1.gbf bytes=425984 fnv=9afe8934a2f18436 sha256=508B888386429DE69EE8D47A899EB7042AFC7D94179FFD5DDBBF1292F68595DE
DIGEST Memory Blocks count=11 keyfnv=6b9c05f2de07c124 bodyfnv=be3f53c899bf2759
DIGEST Sub Memory Blocks count=11 keyfnv=6b9c05f2de07c124 bodyfnv=9eb35e2743dbabd7
DIGEST File Bytes count=1 keyfnv=a8c7f832281a39c5 bodyfnv=77f96ad71150e59c
VERIFY Memory Blocks PASS count=11
VERIFY Sub Memory Blocks PASS count=11
VERIFY File Bytes PASS count=1
RESULT: PASS
```

- `-ReadOnly` 生效：Java 腿前后 `.gbf` sha256 未变（`verify.txt` 的 `db-sha256` 与脚本守卫通过）。
- 无 JVM 侧 = `native/ghidra-native/target/release/dbdump.exe --verify`，不含 JVM。
- 覆盖的 mapped 行：`Sub Memory Blocks` 11 行中含 subType 0/1、scheme 0/129/130/260/16383、环与缺源行，全部按 key+body 双 digest 相等。

### 2.3 T11：全库 `.gbf/.prp` 逐字节对拍（**已完成（2026-12-16），掩码口径通过；整文件字节差异属既有容器随机性**）

- 语料与方法：用最新 `run-ls1-d4-bytecompare.ps1`（c3-impl 已加表投影前提，本单元未改）+ 新 workload
  `docs/programdb/tools/MemMappedWorkload.java`，对 `C:\Windows\System32\cmd.exe` 导入后的程序用公开
  `Memory` API 建 12 个块：`C5E_SRC` + `C5E_BM_1_1`(enc 0)、`C5E_BM_129`(反射改 data1=129)、
  `C5E_BM_1_2`、`C5E_BM_2_4`、`C5E_BM_127_127`(0x7F，整模式 127 字节写)、`C5E_BIT`(位型 0x81)、
  `C5E_SELF`(自环)、`C5E_MUT_A/B`(互环)、`C5E_NOSRC`、`C5E_UNINIT`；开关关（Java）与开关开
  （`nativeMem=true -Dghidra.db.nativeTable.enabled=true`）两腿同一 workload 各跑一次，headless
  日志各含 `MEMD4_DONE blocks=22 bytesChanged=144`、`MEMD4_MAPPEDBLOCKS 11`，`MEMD4_SWITCH` 分别
  `nativeMem=false onMap=false` / `nativeMem=true onMap=true`。
- 命令：

  ```powershell
  .\docs\programdb\tools\run-ls1-d4-bytecompare.ps1 -Workload MemMappedWorkload.java `
    -EvidenceDir docs\programdb\evidence\rust-core\ls1\C5e\full-db-bytecompare-mapped `
    -WorkDir build\ls1-d4-bytecompare-c5e-mapped
  .\docs\programdb\tools\ls1-d4-mask-check.ps1 -WorkDir build\ls1-d4-bytecompare-c5e-mapped `
    -EvidenceDir docs\programdb\evidence\rust-core\ls1\C5e\full-db-bytecompare-mapped
  .\docs\programdb\tools\ls1-d4-mask-check.ps1 -WorkDir build\ls1-d4-bytecompare-c5e-mapped `
    -EvidenceDir docs\programdb\evidence\rust-core\ls1\C5e\full-db-bytecompare-mapped `
    -DbRel 'project/d4proj.rep/idata/00/~00000000.db/db.2.gbf' -Tag 'db2'
  ```

- 读数（证据在 `full-db-bytecompare-mapped/`，说明见其 `README.md`）：
  - 逐字节 `bytecompare.txt`：`RESULT: DIFF identical=5 differing=5`（`db.1.gbf`、`db.2.gbf`、
    `00000000.prp`、`~index.dat`、`~index.bak`），与 D4 无 mapped 基线
    `../d4/full-db-bytecompare/bytecompare.txt`（`identical=5 differing=5`）同形态。
  - 全表 digest `digestcompare.txt`：`RESULT: DIFF differingDigestLines=9`，9 行全部是 7 张随机字段表
    （Comment/Label History、Composite/Enumeration Data Types 及其 #8/#5 子 digest、Data Type Archive IDs、
    Property Table、Metadata）；**mapped 三表 SAME**：`Memory Blocks` count=9 keyfnv=`5e380761ba674b79`
    bodyfnv=`f6427c9993e3fc0f`；`Sub Memory Blocks` count=10 keyfnv=`de4656ffb2d8acb2` bodyfnv=`50318aa826ca4836`；
    `File Bytes` count=1 keyfnv=`a8c7f832281a39c5` bodyfnv=`a8a9c67ae6ad7baf`。
  - 掩码（DA186 Q4=a）db.1 `mask-check.txt` 与 db.2 `mask-check-db2.txt`：均
    `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`。
  - 操作语义 `operand-diff.txt`：两腿 `MEMD4_OP` 各 43 条，`result=ok` 34 条逐字节相同；仅 3 条错误类差异
    （`C5E_NOSRC` Java `MemoryAccessException: Unable to read bytes at ram:140073800` vs native `-13`；
    `C5E_SELF`/`C5E_MUT_A` Java `StackOverflowError` vs native `-21`），即 §4 D3/D4 已登记项。
- 结论：T11 以「掩码判定 + 表 digest + 操作语义」通过；整文件字节一致在既有口径下不可达（D4 基线同样
  DIFF），未引入归一化；新发现 D10（Java oracle 127:127 短写越界）见 §4。未改产品码，未 commit。

### 2.4 内核无 JVM 套件复跑（独立于语料）

`native/ghidra-native`，`$env:CARGO_TERM_COLOR='never'`：

| 命令 | 读四元组 |
|---|---|
| `cargo test --offline --lib` | 635 passed / 0 failed / 0 ignored / 0 measured / 0 filtered（1.20s） |
| `cargo test --offline --test mem_mapped_read_write_no_jvm` | 17 passed / 0 failed / 0 ignored（0.01s），含 `c5c_scheme_129_behaves_as_one_to_one_end_to_end`、`c5c_ratio_127_to_127_is_readable`、`c5c_bit_mapped_segment_reads_source_bits_lsb_first`、`c5c_bit_mapped_segment_write_sets_bits_in_source`、`c5c_self_mapping_cycle_is_minus_21`、`c5c_cross_read_cycle_is_no_bytes_not_internal`、`c5c_source_overflow_is_minus_23`、`c5c_bad_ratio_at_registration_is_minus_22`、`c5c_registered_source_missing_single_block_is_minus_13`、`c5c_unregistered_mapped_single_block_stays_minus_12`、`c5c_cross_read_registered_source_missing_is_no_bytes_with_prefix` 等 |
| `cargo test --offline --test mem_mapped_no_jvm` | 24 passed / 0 failed / 0 ignored（0.01s） |
| `cargo test --offline --test mem_mapped_real_gbf_no_jvm -- --nocapture` | 1 passed / 0 failed / 0 ignored（0.01s）；真实 `db.1.gbf` 读表 → 注册 → `gn_mem_mapped_get`，见 `realdb-native/` 与 §2.5 |

日志：`kernel-cargo-lib.log`、`kernel-cargo-mapped.log`、`kernel-cargo-mapped-no-jvm.log`、`realdb-native/cargo-test.log`。
这组是 O2/O3 的 native 侧语义证据（1:1/129/1:2/2:4/127:127、bit LSB-first、环 `-21`、源缺失 `-13`/`-12`、溢出 `-23`、非法比例 `-22`），与 `schema.json` 的 Java oracle 读值一一对应（1:2→`[1,15,...]`，2:4→`[1,8,29,36,...]`，BIT→`[1,0,0,0,0,0,0,1]`）。

### 2.5 O2/O5 覆盖状态

| 判据 | 状态 | 依据 |
|---|---|---|
| O2（mapped 读写语义=oracle） | 内核套件绿 + test.slow 绿；**真实 `.gbf` 语料 native 读字节已补**（D6 关闭）：5 个正例与 `schema.json#javaReads` 逐字节相等，缺源 `-23`、环 `-21` | §1、§2.4、`schema.json#javaReads`、`realdb-native/README.md` |
| O3（异常类型/时机） | 内核套件绿（`-12/-13/-20/-21/-22/-23`）；`testNoUnderlyingMemory` 绿；环差异登记 | §2.4、§4 |
| O5（无 JVM 写出字节一致） | T12 PASS；T11 已跑（掩码通过，整文件字节 DIFF 同 D4 基线） | §2.2、§2.3、`full-db-bytecompare-mapped/` |

## 3. 任务 5：闸门改判（已执行，owner 签字 DA188）

### 3.1 改判前读数（保留，改判前脚本只记录未改）

```
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1 -OutJson docs/programdb/evidence/rust-core/ls1/C5e/gate/mapped-gate.json
RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4   (exit 0)
```

`gate/mapped-gate.json`：旧语料（`mem-slice-on.json`）`blocks=8, mappedSubBlocks=0, observedSubTypes=[2,4], unknownSubTypes=[]` 为改判前脚本产物（无 `mode` 字段）。

### 3.2 改判依据与脚本改动

- Owner 签字：`docs/programdb/decision-log-da153-slices.md` **DA188**（2026-12-16，C5 M-DEC-4）：批准按 `gate-rewrite-proposal.md` 改判 `check-l1-mem-mapped-zero.ps1`；mapped 出现时须有对拍证据（`-CrossCheck`）才 PASS。
- 重写 `docs/programdb/tools/check-l1-mem-mapped-zero.ps1`（参数向后兼容：`-Root`、`-EvidenceJson`、`-OutJson`、`-SelfTest` 不变，新增 `-CrossCheck <path>`）：
  1. **保留硬判定**：`unknownSubTypes ∉ {0,1,2,3,4}` 或 `blocks <= 0` 任何情况 FAIL（两种 mode 都查）。
  2. **负向能力闸门**：语料无 mapped 子块（`subType∈{0,1}` 计数 0）→ `mode=negative`，无其它 reason 即 PASS（旧语料路径）。
  3. **正向能力闸门**：`mappedSubBlocks>0` → `mode=positive`，必须 `-CrossCheck` 且以下全满足才 PASS：`corpus` 同一（规范化路径相等或 `corpusSha256` 等于证据文件 sha256）、`mappedSubBlocks` 计数相等、`schemes` 排序去重集合相等（取自证据行/source 的 `scheme` 字段）、`compared=true`、`result=PASS`（大小写不敏感）、`dbSha256` 为 `[0-9a-fA-F]{16,}`。缺 `-CrossCheck` 或任一不满足 → FAIL（exit 1），reason 写入 JSON。
  4. **`-SelfTest` 保留并扩充**：原有 clean（负向 PASS）/dirty 无证据（正向 FAIL）/mapped+好证据（PASS）/mapped+坏证据（FAIL）四例，新增断言消息为「mapped without evidence fails」「mapped with matching evidence passes」。
  5. **`mapped-gate.json` 新增字段**：`mode`（`negative|positive`）、`crossCheck`、`crossCheckPass`；保留 `corpus/blocks/mappedSubBlocks/observedSubTypes/observedSchemes/unknownSubTypes/gatePass/reasons/timestamp`，并新增 `observedSchemes`。

### 3.3 改判后读数（命令、输出、退出码）

SelfTest（全部 PASS，exit 0）：

```
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1 -SelfTest
SELF-TEST: clean.corpus=True clean.mode=negative dirty(no-evidence)=False dirty.mode=positive mapped+good-evidence=True mapped+bad-evidence=False mappedCount=2
SELF-TEST PASS: clean passes(negative), mapped without evidence fails, mapped with matching evidence passes, mismatched evidence fails   (exit 0)
```

负向（旧语料 mapped=0）→ PASS mode=negative（exit 0）：

```
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1 -OutJson docs/programdb/evidence/rust-core/ls1/C5e/gate/mapped-gate-negative.json
RESULT PASS: mode=negative mappedSubBlocks=0 blocks=8 observedSubTypes=2,4   (exit 0)
```

正向（C5e 语料 mapped=9 + 对拍证据 + `-CrossCheck`）→ PASS mode=positive（exit 0）：

```
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1 -EvidenceJson docs/programdb/evidence/rust-core/ls1/C5e/gate/corpus-mapped-slice.json -CrossCheck docs/programdb/evidence/rust-core/ls1/C5e/gate/crosscheck-mapped.json -OutJson docs/programdb/evidence/rust-core/ls1/C5e/gate/mapped-gate-positive.json
RESULT PASS: mode=positive mappedSubBlocks=9 blocks=10 observedSubTypes=0,1,2 observedSchemes=0,129,130,260,16383 crossCheckPass=True   (exit 0)
```

正向无证据负控（同语料不给 `-CrossCheck`）→ FAIL（exit 1）：

```
... -EvidenceJson docs/.../gate/corpus-mapped-slice.json -OutJson docs/.../gate/mapped-gate-positive-nocrosscheck.json
RESULT FAIL: mode=positive mappedSubBlocks=9 blocks=10 observedSubTypes=0,1,2 reasons=mapped subtype present but no -CrossCheck evidence supplied   (exit 1)
```

（正向证据 `crosscheck-mapped.json` 的 `dbSha256` 取自语料库 `db.1.gbf` sha256，`mappedSubBlocks=9`、`schemes=[0,129,130,260,16383]`、`oracle=TableDigest (Java)`、`noujvm=dbdump --verify`（T12，见 §2.2）、`compared=true`、`result=PASS`。）

## 4. 差异与未完成项

| # | 项 | 分类 | 说明 / 去向 |
|---|---|---|---|
| D1 | test.slow mapped 套件 oracle 测试位为真 → 走 Java 路径 | 口径限制，非缺陷 | §1 说明；native mapped 路径由 C5c/C5d 单测与 §2.4 内核套件覆盖。不修测试，不改测试位默认值 |
| D2 | Java API 无法构造 enc=129（1:1 归一化为 0） | 语料构造限制 | 通过反射改写 `Sub Memory Blocks` 行 `data1` 0→129 实现（`patchedEnc129Rows=1`）；内核套件证明 129 行为等价 1:1。不改 Java 产品代码 |
| D3 | 环（自映射/互映射）：Java oracle 构造未抛、读取递归，native `-21` | O3 已登记差异 | 语料只落行不读；内核 `c5c_self_mapping_cycle_is_minus_21` 等覆盖；不改 oracle 源码 |
| D4 | 源缺失：Java 读抛 `MemoryAccessException`，单块内核 `-13`（未注册 `-12`）、跨块 `NO_BYTES` 带前缀；真实 `.gbf` 上 standalone `gn_mem_mapped_get` 缺源返回 `-23`（消息含 `outside every source block`） | 语义对齐说明 | 内核套件覆盖；语料行已落，无 JVM 表 digest 相等；真实库读数见 `realdb-native/README.md` |
| D5 | T11 全库 `.gbf/.prp` 逐字节对拍 | **已完成（2026-12-16，掩码口径通过；整文件字节差异同 D4 基线）** | §2.3；证据 `full-db-bytecompare-mapped/`：mapped 三表 digest SAME，7 张随机字段表 `MASKED-IDENTICAL unmaskedRows=0 lenDiff=0`（db.1+db.2），34 条 ok 操作逐字节相同；整文件 `identical=5 differing=5` 与 `../d4/full-db-bytecompare/bytecompare.txt` 同形态 |
| D6 | 真实 `.gbf` 语料上的 native 字节读（O2 实库腿） | **已完成（2026-12-16 关闭）** | `native/ghidra-native/tests/mem_mapped_real_gbf_no_jvm.rs`：`Database::open` 读真实 `db.1.gbf` 的 Memory Blocks / Sub Memory Blocks / ADDRESS MAP 行 → 按壳侧 `pushNativeImage`/`pushNativeMappedSubs` 语义注册（`gn_mem_attach`/`gn_mem_set_block_addr`/`gn_mem_set_addr_index`/`gn_mem_mapped_register`）→ `gn_mem_mapped_get`；5 个正例（129/130/260/16383/BIT）逐字节等于 `schema.json#javaReads`，NO SRC `-23`、SELF/MUT_A/MUT_B `-21`；证据 `realdb-native/README.md` + `cargo-test.log`。唯一生产侧改动：`native_reader.rs` 增只读访问器 `Database::bmgr()`（测试把真实 buffer-manager 句柄交给 `gn_mem_attach`，无所有权转移）；未改 Java、未 commit。边界：`ram` 的 FileBytes 层未 attach（无 mapped 源依赖它），`space_id=1` 按 Ghidra 默认 RAM 空间（行不存 space id） |
| D7 | `gn_mem_sub_block_plan_mapped` 未绑到壳侧 | C5d 遗留，已知 | 与本单元无关，见 C5d CONTRACT；本单元未动 |
| D8 | Adapter 创建闸门仍只认 `mappedOracleForTests` | C5d 遗留，已知 | 语料正是靠测试位建块；产品路径创建 mapped 的开关仍关闭，属后续 C5 收口 |
| D9 | T12 只验 3 张表（Memory Blocks / Sub Memory Blocks / File Bytes） | 覆盖范围 | 与 C3 真库口径一致；mapped 行所在表均覆盖 |
| D10 | Java oracle 在 127:127（及任何「剩余长度 < 整模式」）短写抛 `IndexOutOfBoundsException`（`ByteMappingScheme.java:290-296` `i = mappedByteCount - partialByteCount` 未截到 `len-cnt`），源未改；native 写端成功 | 2026-12-16 新发现，登记差异（oracle 限制，非 C5 接线缺陷；未改产品码） | 第一次运行证据 `full-db-bytecompare-mapped/attempt1-partial-127-write/`：false 腿 2 字节写报错 `bytesChanged=17`，true 腿成功 `bytesChanged=19`，状态分叉。当前 workload 改用 127 字节整模式写后两腿一致。**裁定（2026-12-16，owner，DA189）：登记为已知 Java oracle 缺陷，native 保持更宽松口径，不改 Java/产品码。** |

## 5. 证据文件索引

| 文件 | 内容 |
|---|---|
| `docs/programdb/tools/C5eMappedCorpusScript.java` | 造语料 + 写 `schema.json` 的 headless 脚本（测试树驱动，非产品） |
| `corpus-raw.bin` | 64 字节 raw 输入（导入用） |
| `build-corpus.log` | 造语料 headless 日志（exit 0，`C5E corpus written`） |
| `schema.json` | 语料 schema（blocks 10 个 `C5E_*`、subBlocks 11 行含导入口 File Bytes 行、javaReads、patchedEnc129Rows=1） |
| `project/` | 保存的 Ghidra 工程 `c5e-mapped.gpr/.rep`（程序 `corpus-raw.bin`，库 `idata/00/~00000000.db/db.1.gbf`） |
| `nojvm/oracle.txt` | Java TableDigest oracle 三表摘要 + 库指纹 |
| `nojvm/verify.txt` | `dbdump --verify` 全输出、sha256 守卫与 headless 日志 |
| `gate/gate-run.txt`、`gate/mapped-gate.json` | 改判前闸门输出与 JSON（旧语料 mapped=0 PASS，无 `mode` 字段，保留作改判前基线） |
| `gate/selftest.txt` | 改判后 `-SelfTest` 输出（exit 0，新增两例 PASS） |
| `gate/mapped-gate-negative.json`、`gate/negative-run.txt` | 改判后负向场景（旧语料 mapped=0）→ PASS `mode=negative`，exit 0 |
| `gate/corpus-mapped-slice.json` | 从 `schema.json` 派生的 mem-slice 形证据（10 块，`subType`+`scheme` 字段，供 `-CrossCheck` 计数与 schemes 核对） |
| `gate/crosscheck-mapped.json` | 对拍证据（corpus/sha256/schema/schemaSha256/dbSha256/mappedSubBlocks=9/schemes/tables/oracle/noujvm/compared=true/result=PASS） |
| `gate/mapped-gate-positive.json`、`gate/positive-run.txt` | 改判后正向场景（mapped=9 + `-CrossCheck`）→ PASS `mode=positive`，exit 0 |
| `gate/mapped-gate-positive-nocrosscheck.json`、`gate/positive-nocrosscheck-run.txt` | 正向无证据负控 → FAIL，exit 1（reason: no -CrossCheck evidence supplied） |
| `kernel-cargo-lib.log` | `cargo test --offline --lib` 全量输出 |
| `kernel-cargo-mapped.log` | `mem_mapped_read_write_no_jvm` 17 例输出 |
| `kernel-cargo-mapped-no-jvm.log` | `mem_mapped_no_jvm` 24 例输出 |
| `realdb-native/README.md` | D6：真实 `.gbf` 上的 native mapped 字节读证据说明、路径选择理由、native vs Java oracle 对照表 |
| `realdb-native/cargo-test.log` | `mem_mapped_real_gbf_no_jvm` 1 例全输出（5 正例 MATCH、缺源 `-23`、环 `-21`） |
| `gate-rewrite-proposal.md` | §4.4 改判提案原文（owner 已签字 DA188，**已执行**，保留为签字依据） |
| `docs/programdb/tools/MemMappedWorkload.java` | T11 workload：公开 Memory API 建/读写/分裂 mapped 块（12 块、43 条操作、两腿同一脚本；非产品） |
| `full-db-bytecompare-mapped/README.md` | T11 证据说明：方法、命令、读数、D10 与口径解释 |
| `full-db-bytecompare-mapped/bytecompare.txt`、`digestcompare.txt` | 两腿全工程逐字节对比（DIFF identical=5 differing=5）与全表 digest（mapped 三表 SAME，9 行 DIFF 均为掩码表） |
| `full-db-bytecompare-mapped/false-import.txt`、`true-import.txt`、`false-mutate.txt`、`true-mutate.txt` | 两腿导入与 workload 全日志（含 `MEMD4_SWITCH/CREATE/PATCH/ORACLE/OP/SAVE/DONE`） |
| `full-db-bytecompare-mapped/operand-diff.txt` | 两腿操作结果归一化对比（34 条 ok 相同，3 条既定错误类差异） |
| `full-db-bytecompare-mapped/mask-check.txt`、`mask-check-db2.txt`（及 `-run.txt`） | db.1 与 db.2 的 DA186 Q4=a 掩码判定（均 `MASKED-IDENTICAL unmaskedRows=0 lenDiff=0`） |
| `full-db-bytecompare-mapped/rawall-*.txt` | 7 张随机字段表 raw 行（两腿 × db.1/db.2） |
| `full-db-bytecompare-mapped/attempt1-partial-127-write/` | 第一次运行证据：Java 127:127 短写 `IndexOutOfBoundsException`、native 成功（D10） |
| `full-db-bytecompare-mapped/runner-console.txt` | T11 工具控制台输出（第二次运行） |

### 5.1 `-CrossCheck` 证据 schema 调整说明

- 提案原要求 `-CrossCheck` 证据含 `corpus`、`corpusSha256`、`schema` 及 `compared/result/dbSha256/mappedSubBlocks/schemes`。执行时因语料 schema.json 不是 mem-slice 形（blocks 无 `subType`），新增派生文件 `gate/corpus-mapped-slice.json`（每块 `{blockId,name,subType,scheme,sources:[]}`，`scheme` 仅对 `subType∈{0,1}` 填 `data1`）；`-EvidenceJson` 指向该派生文件，`corpus` 字段即派生文件路径。`schema`/`schemaSha256`（指向 `schema.json`，hash `b1e75b69…`）作为附加溯源字段保留，脚本不校验 schema.json 本体。
- `schemes` 集合由脚本从证据 JSON 的 `subType∈{0,1}` 块/source 的 `scheme` 字段收集（旧语料无 `scheme` 且无 mapped 行 → 空集，不影响负向判定）。`dbSha256` 只需 16+ 位 hex 形式（实际值取自 T12 的 `db.1.gbf` sha256）；`tables/oracle/noujvm` 为自由记录字段，脚本不校验。
- `mapped-gate-positive.json` 中 `crossCheck` 记录为规范化绝对路径（正斜杠）；`crossCheckPass` 为 `true` 表示跨证据核对通过（与 `gatePass` 同时为 true 才整体 PASS）。

## 6. 指纹（sha256）

- `corpus-raw.bin`: `56C7BD716AFE07BD031383060F00587DFA7550390A3B5A9E4CB391067AAA02FC`
- `schema.json`: `B1E75B69EAEA73703D5F46CF016B4515CA35941B0C558BDAF90294E988633B4B`
- 库 `project/c5e-mapped.rep/idata/00/~00000000.db/db.1.gbf`: `508B888386429DE69EE8D47A899EB7042AFC7D94179FFD5DDBBF1292F68595DE`（`bytes=425984 fnv=9afe8934a2f18436`）
- `gate/corpus-mapped-slice.json`: `8CE8874310E61CBBCA68407CED0D948CDDA5284F739F524DFD81363AC64C2780`
- `gate/crosscheck-mapped.json`: `DA64F36DA388AA0CDE93A5BF64C133886566E840535FA399AAE80E9DA8DB927E`（对拍记录：`corpusSha256=8ce88743…`、`schemaSha256=b1e75b69…`、`dbSha256=508B8883…`、`mappedSubBlocks=9`、`schemes=[0,129,130,260,16383]`）

## 7. 需 lead 裁定/跟进

1. ~~报 owner 对 `gate-rewrite-proposal.md` 签字（M-DEC-4）~~ **已完成**：owner 签字 `docs/programdb/decision-log-da153-slices.md` DA188，闸门脚本已改并执行（§3），待 lead 复核后统一提交；改判前旧读数在 `gate/mapped-gate.json`，改判后两 mode 读数在 `gate/mapped-gate-negative.json`、`gate/mapped-gate-positive.json`。
2. ~~O2 实库腿（D6）~~ **已补（2026-12-16，`realdb-native/`）**：真实 `.gbf` 的 native mapped 读字节 = Java oracle（5 正例），缺源/环按登记错误码。~~T11（D5）~~ **已补（2026-12-16，`full-db-bytecompare-mapped/`）**：mapped 三表 digest SAME、掩码 `unmaskedRows=0 lenDiff=0`、34 条 ok 操作相同；整文件字节 DIFF 与 D4 基线同形态，未做归一化。
3. D1/D2/D3 口径差异是否接受为登记差异（不改 oracle 源码、不改 Java 产品 API）。**新 D10**：Java `ByteMappingScheme.setBytes` 对 127:127 短写越界而非 native 成功——**已裁（2026-12-16，owner，DA189）：按既有口径登记为已知 Java oracle 缺陷，native 保持更宽松，不改产品码。**
4. 未 `git commit`：本目录（含 `full-db-bytecompare-mapped/`）与 `C5eMappedCorpusScript.java`、`MemMappedWorkload.java`、`check-l1-mem-mapped-zero.ps1` 的改动待 lead 统一提交；`logs/` 等既有未跟踪项非本单元产物（`check-thin-shell.ps1`/`thin-shell-exemptions.md` 的改动亦非本单元所为）。
