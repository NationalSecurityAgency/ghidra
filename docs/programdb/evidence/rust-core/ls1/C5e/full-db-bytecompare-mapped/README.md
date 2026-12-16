# C5e T11：全库 `.gbf/.prp/~index` 逐字节对拍（含 mapped 语料）

任务：lead 消息（2026-12-16 20:33，T11 续作）。范围：在 `cmd.exe` 导入后的程序上，用公开
`Memory` API 创建并操作 mapped 块（`MemMappedWorkload.java`），开关关（Java 腿）与开关开
（native 腿，`nativeMem` + 表投影 `nativeTable`）各跑一次同一 workload，比较整个工程目录的
全部文件字节、全表 digest，按 DA186 Q4=a 掩码口径判定差异只来自随机字段。

- 语料：`C:\Windows\System32\cmd.exe`（与 D4 同语料，便于对照）
- 工具：`docs/programdb/tools/run-ls1-d4-bytecompare.ps1`（c3-impl 最新版，未改动）
  + 新 workload `docs/programdb/tools/MemMappedWorkload.java`
  + 既有掩码脚本 `docs/programdb/tools/ls1-d4-mask-check.ps1`（未改动）
- 驱动命令（两腿）：

  ```powershell
  .\docs\programdb\tools\run-ls1-d4-bytecompare.ps1 `
    -Workload MemMappedWorkload.java `
    -EvidenceDir docs\programdb\evidence\rust-core\ls1\C5e\full-db-bytecompare-mapped `
    -WorkDir build\ls1-d4-bytecompare-c5e-mapped
  ```

  脚本对 `false` 腿设 `GHIDRA_JAVA_OPTIONS="… -Dghidra.db.nativeMem.enabled=false"`，对 `true`
  腿设 `… -Dghidra.db.nativeMem.enabled=true -Dghidra.db.nativeTable.enabled=true`；两腿都用同一
  DLL、同一 `-import`/`-postScript`，日志须出现 `MEMD4_DONE` 且 `MEMD4_SWITCH` 与腿一致。
  控制台输出见 `runner-console.txt`（本次运行的 `Tee-Object` 在 `build/ls1-d4-c5e-mapped-run2.txt`）。

## workload 做了什么（两腿相同）

`MemMappedWorkload.java`（headless postScript，default 包）在 `MEMD4_SWITCH` 后于程序最高块之上
取一段 0x140070000 起（`MEMD4_REGION`）的默认空间：

- `C5E_SRC` 0x100 初始化块（数据 `i*7+1`，`[0x80]=0x81`）。
- `C5E_BM_1_1`（enc 0）、`C5E_BM_129`（反射把 `data1` 0→129）、`C5E_BM_1_2`、`C5E_BM_2_4`、
  `C5E_BM_127_127`（0x7F 长，整模式 127 字节写）、`C5E_BIT`（8 字节位映射，源 `0x80`）、
  `C5E_SELF`（自环）、`C5E_MUT_A/B`（互环）、`C5E_NOSRC`（源缺失）、`C5E_UNINIT`。
- mapped 创建期间短暂置 `MemoryMapDB.setMappedOracleForTests(true)`，之后清位
  （`MEMD4_ORACLE creation=true post=cleared`）。
- 操作（每步 `MEMD4_OP …` 记录 result/class/hex）：各块读；源块写后读映射视图；映射块写后读
  源块（1:1、129、1:2、2:4、127:127 整模式、BIT）；1:1 split → 读两半 → join（显式失败）；
  非 1:1 uninit / init（显式失败）；uninit→init→uninit 往返；环与缺源读（错误登记）。
- 结束保存：`MEMD4_SAVE ok=true`，`MEMD4_DONE blocks=22 bytesChanged=144`，
  `MEMD4_FILEBYTES true`，`MEMD4_MAPPEDBLOCKS 11`。

## 结果

| 检查 | 结果 |
|---|---|
| 腿标记 | `false-mutate.txt`: `MEMD4_SWITCH nativeMem=false onMap=false`；`true-mutate.txt`: `MEMD4_SWITCH nativeMem=true onMap=true` |
| 操作语义（`operand-diff.txt`） | 两腿各 43 条 `MEMD4_OP`，其中 `result=ok` 34 条逐字节相同；仅 3 条错误类差异（见下） |
| 逐字节（`bytecompare.txt`） | `RESULT: DIFF identical=5 differing=5`（`db.1.gbf`、`db.2.gbf`、`00000000.prp`、`~index.dat`、`~index.bak`）——与 D4 无 mapped 基线（`../d4/full-db-bytecompare/bytecompare.txt`：`identical=5 differing=5`）同一形态 |
| 全表 digest（`digestcompare.txt`） | `RESULT: DIFF differingDigestLines=9`：Comment History、Label History、Composite Data Types、Composite Data Types#8、Enumeration Data Types、Enumeration Data Types#5、Data Type Archive IDs、Property Table、Metadata；**mapped 三表 SAME**：`Memory Blocks` count=9 keyfnv=`5e380761ba674b79` bodyfnv=`f6427c9993e3fc0f`；`Sub Memory Blocks` count=10 keyfnv=`de4656ffb2d8acb2` bodyfnv=`50318aa826ca4836`；`File Bytes` count=1 keyfnv=`a8c7f832281a39c5` bodyfnv=`a8a9c67ae6ad7baf` |
| 掩码 db.1（`mask-check.txt`） | `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0` |
| 掩码 db.2（`mask-check-db2.txt`，写后当前版本） | `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0` |

### 期望的 3 条错误类差异（登记差异，非缺陷）

| 操作 | false 腿（Java oracle） | true 腿（native） |
|---|---|---|
| `C5E_NOSRC` 读 | `MemoryAccessException: Unable to read bytes at ram:140073800` | `MemoryAccessException: T1: … gn_mem code -13` |
| `C5E_SELF` 读 | `StackOverflowError` | `MemoryAccessException: … gn_mem code -21` |
| `C5E_MUT_A` 读 | `StackOverflowError` | `MemoryAccessException: … gn_mem code -21` |

与 C5e CONTRACT §4 D3/D4 已登记一致（环与缺源的异常类/时机差异）。

### 本次发现：Java oracle 在 127:127 的短写有越界 bug（D10）

第一次运行（`attempt1-partial-127-write/`）在 127:127 块（0x40 长）上写了 2 字节：

- true 腿（native）：`write … C5E_BM_127_127 offset=0x0 len=2 result=ok written=2`，随后可读回；
- false 腿（Java oracle）：`write … result=error class=java.lang.IndexOutOfBoundsException message=null`，
  源块字节未变（`21 22 12 16 …`），此后两腿状态分叉（`bytesChanged=17` vs `19`）。

根因（仅阅读，未改产品码）：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/ByteMappingScheme.java:290-296`
的 `setBytes` 里 `i = mappedByteCount - partialByteCount`，随后无条件 `memory.setBytes(destAddr, b, index, i)`，
从未把 `i` 截到剩余 `len-cnt`；对 127:127 的 2 字节写即 `setBytes(dest, b, 0, 127)`，数组越界。
这是 Java oracle 的既有实现限制（对短于整模式的写不成立），不是 C5 接线缺陷。当前 workload 改为
127 字节整模式写后两腿语义一致（上表），并保留第一次运行的完整证据在 `attempt1-partial-127-write/`。
后续若要求 native 与 Java 在短写上逐字节同行为，需要 owner 决定以哪边为准（建议保持 native 更宽松，
登记为差异，不改 Java 产品代码）。

### 关于逐字节 DIFF

整个 `.gbf/.prp` 文件包含页面头/空闲链与带时间戳/UUID 的行；D4 无 mapped 基线同样是
`identical=5 differing=5`，且掩码判定（DA186 Q4=a）`unmaskedRows=0 lenDiff=0`。mapped 三表的
key+body digest 在本次两腿完全相等，说明 mapped 行与映射关系一致；`.gbf` 的字节差异属于既有
容器随机性与页面分配，不归因于 mapped。D4 基线同样未做整文件归一化，因此 T11 的「差异仅随机字段」
在本口径下以掩码判定为准，整文件字节一致不在本单元可达范围内（未引入归一化）。

## 证据文件索引（本目录）

| 文件 | 内容 |
|---|---|
| `README.md` | 本说明 |
| `bytecompare.txt` | 两腿工程目录全部文件的字节对比（RESULT: DIFF identical=5 differing=5） |
| `digestcompare.txt` | `dbdump --digest` 全表 digest 对比（mapped 三表 SAME，9 行 DIFF 均为掩码表） |
| `false-import.txt` / `true-import.txt` | 两腿 headless 导入日志 |
| `false-mutate.txt` / `true-mutate.txt` | 两腿 workload 全输出（`MEMD4_SWITCH/CREATE/PATCH/ORACLE/OP/SAVE/DONE/FILEBYTES/MAPPEDBLOCKS`） |
| `operand-diff.txt` | 两腿 `MEMD4_OP` 归一化对比（ok 行相同；3 条错误类差异） |
| `mask-check.txt` / `mask-check-run.txt` | db.1 掩码判定与运行输出（MASKED-IDENTICAL） |
| `mask-check-db2.txt` / `mask-check-db2-run.txt` | db.2（写后当前版本）掩码判定与运行输出（MASKED-IDENTICAL） |
| `rawall-db2-*`、`rawall-*` | 掩码脚本落盘的 7 张随机字段表 raw 行（两腿各一份） |
| `attempt1-partial-127-write/` | 第一次运行（2 字节短写 127:127）的全部证据：false 腿 `IndexOutOfBoundsException`、true 腿成功，两腿状态分叉（D10 证据） |
| `runner-console.txt` | 第二次运行（整模式写）工具控制台输出 |

## 结论

- T11 在「掩码口径 + 表 digest + 操作语义」上通过：mapped 三表两腿 digest 相等，7 张随机字段表
  `MASKED-IDENTICAL unmaskedRows=0 lenDiff=0`（db.1 与 db.2），34 条 ok 操作逐字节相同，仅 3 条
  已登记的错误类差异（环/缺源）。
- 整文件字节未一致，且与 D4 基线同形态，属既有口径限制，非 mapped 引入。
- 新发现 D10：Java oracle 在 127:127 短写越界（已保留证据，未改产品码）。
- 未 commit。
