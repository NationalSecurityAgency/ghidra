# T1 LS-1 C3 真库无 JVM 读取证据（CONTRACT）

依据：`docs/programdb/design/t1-ls1-closeout-spec.md` §1.2 C 类 D4、§3 C3 行、§4.1/4.2 判据、§7 复用工具；`docs/programdb/evidence/rust-core/ls1/CONTRACT.md` §4 D4/D6；`docs/programdb/evidence/rust-core/ls1/d4/CONTRACT.md`。
日期：2026-12-16（Asia/Tokyo）。状态：**C3 全部子项已产出（含 C2 定形后复验 + U5 R8）**——shell32 真库上 U1/U5 相关三表经 Java oracle → Rust `dbdump --verify` 全 PASS；C2a–C2e/C5d 落地后（ABI 0x0001_0006）在**未改动的真库**上复跑同三表仍全 PASS（`nojvm-realdb-post-c2/`）；U7 事件表在本库不存在（见下）。U5 R8「写后样本库无 JVM 读回」已在第二语料写后当前版本库（npp `db.2.gbf`）PASS（`nojvm-postwrite-npp/`）。全库 `.gbf`/`.prp` 逐字节对拍与第二语料证据在 `ls1/d4/CONTRACT.md`（已补 notepad++.exe 第二语料）。C2g（DA188）后 D4 两语料用完整 `MemD4Workload.java` 复跑（`ls1/d4/CONTRACT.md` 结果 5、本文件 §6），Rust 侧 reader/dbdump 未变，C3 verify 读数仍有效。

## 1. 选库与覆盖表

- 真库（同库对拍，oracle 与 verify 共用同一 `.gbf`）：
  `build/l2-baseline/run-20261214-124540-3408/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf`
  （shell32.dll 语料，35028992 B，108 表；`00000000.prp` 的 `NAME=shell32.dll`）。
- `dbdump --identity`：`IDENTITY basename=db.1.gbf bytes=35028992 fnv=6f9cf916bf24c0e2`；
  sha256 `81028946CE57C0C298E2660162A85E7714B3DE764881E95D24B328A17E64559C`。
- `dbdump --list`（reader=ok）：`Memory Blocks` ver=3 rows=10、`Sub Memory Blocks` ver=3 rows=11、`File Bytes` ver=0 rows=1。

| 单元 | 表（真库口径） | 读数（Java oracle = Rust reader） | 结果 |
|---|---|---:|---|
| U1（A02 块表行与列义：`row_codec_memory.rs`） | `Memory Blocks` | count=10, keyfnv=`c856ff1e1318becb`, bodyfnv=`7312b1e4a5ffd0ee` | PASS |
| U1 | `Sub Memory Blocks` | count=11, keyfnv=`6b9c05f2de07c124`, bodyfnv=`3ec05c67dd41d67b` | PASS |
| U5（A09 FileBytes 链：`File Bytes` 表 + 子块 FILE_BYTES 映射） | `File Bytes` | count=1, keyfnv=`a8c7f832281a39c5`, bodyfnv=`90ed54bf0b4dd588` | PASS |
| U7（A14/A15 事件 `GN_EV_MEM_*` 11–17） | —（无事件历史表） | 108 表中 `event` 匹配=0；只有 `Comment History`(8564)/`Label History`(37529) 历史表，属注释/标签域、非内存事件 | **该库无事件表，未覆盖（已记录）** |

说明：U5 的分层链记录（original/layered 双链）不在 `.gbf` 表内持久化，而是壳在 attach/reload 时推送的内存镜像（`u5/CONTRACT.md` §2、§6.2）；真库静态可验的 FileBytes 链面即 `File Bytes` 表行 + `Sub Memory Blocks` 的 FILE_BYTES 子段映射，本次三表同库 PASS 覆盖该面。U5 R8「写后库再无 JVM 读回」已在第二语料写后样本库上产出（`nojvm-postwrite-npp/README.md`：npp native 腿 `db.2.gbf`，16/16/1，PASS）。

## 1.1 C2 定形后复验（`nojvm-realdb-post-c2/`）

C2a–C2e 与 C5d 落地（跨块读写、结构操作、FileBytes-live、mapped 走内核，ABI 0x0001_0006；产品壳回退通道按 DA187 Q1=a 处置）后，用同一命令在**同一真库**（未改动，sha256 仍 `81028946…64559C`、35028992 B）复跑同三表：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/verify-nojvm-read.ps1 `
  -Database build/l2-baseline/run-20261214-124540-3408/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf `
  -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" `
  -Project build/l2-baseline/run-20261214-124540-3408/baseline-java/project `
  -ProjectName p -Program shell32.dll -ReadOnly `
  -Evidence docs/programdb/evidence/rust-core/c3/nojvm-realdb-post-c2 `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
```

读数（`nojvm-realdb-post-c2/oracle.txt`、`verify.txt`、`commands.txt`）：`VERIFY Memory Blocks PASS count=10` / `Sub Memory Blocks PASS count=11` / `File Bytes PASS count=1` / `RESULT: PASS`，exit 0；三表 DIGEST（count/keyfnv/bodyfnv）与 pre-C2 旧证据逐项相同（count=10/11/1，keyfnv=`c856ff1e1318becb`/`6b9c05f2de07c124`/`a8c7f832281a39c5`，bodyfnv=`7312b1e4a5ffd0ee`/`3ec05c67dd41d67b`/`90ed54bf0b4dd588`）。旧证据 `nojvm-realdb/` 保留不动。两次运行（默认 `target\release\dbdump.exe` 与本轮 `build\rust-target\release\dbdump.exe`，二者 sha256 不同但读数相同）均 PASS；最终证据 `verify.txt` 记录 `build\rust-target` 那个（与本轮 U5 R8/mask-check 同一二进制）。

## 1.2 U5 R8 写后库无 JVM 读回（`nojvm-postwrite-npp/`）

- 样本库：LS-1 D4 第二语料（notepad++.exe）native 腿（开关 true，Rust/内核写路径）产物 `build\ls1-d4-bytecompare-npp\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf`（20283392 B，sha256 `BFC661E5…00BCF0EA`），由 `MemD4ReducedWorkload.java`（C2b 后精简变体：两腿一致去掉 U4 split/join，保留 FileBytes-backed `putBytes` 64B@+20 与 `createUninitializedBlock("d4_gap", 0x800)`）写负载产生——即**写后样本库**。
- 同库对拍（`-ReadOnly -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe`）：`VERIFY Memory Blocks PASS count=16` / `Sub Memory Blocks PASS count=16` / `File Bytes PASS count=1` / `RESULT: PASS`，exit 0；DIGEST：Memory Blocks count=16 keyfnv=`aee6957eaf4bfd25` bodyfnv=`6f40cfcf48c39b91`，Sub Memory Blocks count=16 keyfnv=`aee6957eaf4bfd25` bodyfnv=`f66bc62b747ae55f`，File Bytes count=1 keyfnv=`a8c7f832281a39c5` bodyfnv=`e0203eb8eeb655fd`。
- 版本语义注意：`db.1.gbf` 是写前旧版本（15/15 行），Java headless 打开工程读的是当前版本（db.2，16/16），对 db.1 做 `--verify` 会 FAIL（`db1-previous-version/` 记录现场）；因此 verifier 只应指向库的当前版本文件。
- U7 事件表在同库不可验（本库/本语料均无事件历史表），仍按上表记录。

## 2. 执行命令与结果

正式跑（Java `TableDigest.java` 生成 oracle → Rust `dbdump --verify`，脚本透传退出码）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/verify-nojvm-read.ps1 `
  -Database build/l2-baseline/run-20261214-124540-3408/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf `
  -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" `
  -Project build/l2-baseline/run-20261214-124540-3408/baseline-java/project `
  -ProjectName p -Program shell32.dll -ReadOnly `
  -Evidence docs/programdb/evidence/rust-core/c3/nojvm-realdb
```

读数（`nojvm-realdb/oracle.txt`、`nojvm-realdb/verify.txt`、`nojvm-realdb/commands.txt`）：

- `ORACLE db=db.1.gbf bytes=35028992 fnv=6f9cf916bf24c0e2 sha256=81028946CE57C0C298E2660162A85E7714B3DE764881E95D24B328A17E64559C`
- `VERIFY Memory Blocks PASS count=10` / `VERIFY Sub Memory Blocks PASS count=11` / `VERIFY File Bytes PASS count=1` / `RESULT: PASS`，exit **0**。
- sha256 前后不变：跑前＝跑后＝`81028946…64559C`（脚本内 `-ReadOnly` + 前后哈希守卫亦通过；独立复跑同库同 oracle 亦 exit 0）。
- headless 日志含 `Processing read-only project file: /shell32.dll` 与三条 `TableDigest.java> DIGEST …`（count/keyfnv/bodyfnv 与 Rust reader 逐项一致）。

## 3. 脚本缺陷与最小修正（仅 `docs/programdb/tools/`）

原 `verify-nojvm-read.ps1` 在真实库（非自建 `verify-nojvm` 工程）上不可用，实测两处：

1. **工程名写死**：脚本 `:47` 硬编码 `'verify-nojvm'`，而 shell32 基线工程名为 `p`（`p.gpr`/`p.rep`），原样调用会找不到工程（decision-log DA160 一节已登记此怪癖；此前 LS-5a/LS-5b 腿 D 均改走 `-Oracle` 路径绕开）。修正：新增 `-ProjectName` 参数（默认仍 `'verify-nojvm'`，向后兼容），headless 调用改用 `(Quote $ProjectName)`。
2. **DIGEST 行锚定行首**：脚本 `:62` 用 `^DIGEST ` 过滤，而本机 log4j 输出为 `INFO  TableDigest.java> DIGEST …  (TableDigest.java:83)`，原样会过滤为空并抛「produced no DIGEST line」。修正：与 `verify-rawkey-read.ps1:77-78` 同口径——先剥 `(TableDigest.java:<line>)` 后缀再取 `DIGEST …`。
3. **只读与同库守卫（新增可选）**：新增 `-ReadOnly` 开关（默认关，行为不变）透传 headless `-readOnly`，并在 Java 腿前后比较 `.gbf` sha256，变化即抛错（防「Java 存盘改库后两边 digest 测的不是同一字节」假绿），口径与 `verify-rawkey-read.ps1:53-75` 一致。本次正式跑带 `-ReadOnly`。

未改：产品 Java/Rust 语义、`.gbf` 布局、开关默认、dbdump/reader 实现。`git diff` 仅 `docs/programdb/tools/verify-nojvm-read.ps1`（+3 处）与本证据目录。

## 4. 未覆盖项

- U7 事件相关表：shell32 真库无独立事件历史表（108 表无 `event` 命名表，内存事件 11–17 是内核队列事件、非持久化表）；本库无事件可验，已如实记录，不以 `Comment/Label History` 冒充。事件序/派发的真库证据仍归 C6（D5）与 `MemoryEventDispatchNativeTest` 壳级对拍。
- U2/U3/U4 无独立持久化表：其真库面即 `Memory Blocks`/`Sub Memory Blocks` 行（地址索引、跨块读、结构计划均由这两表镜像驱动），本次三表 PASS 为其真库读取证据；结构操作/事件的写后对拍见 D1 批次 `MemoryMapStructureNativeTest`，不在本子项重复。
- U5 R8（写后样本库无 JVM 读回）已产出：`nojvm-postwrite-npp/`（npp `db.2.gbf` PASS）。全库 `.gbf`/`.prp` 逐字节对拍与第二语料已产出：`ls1/d4/CONTRACT.md`（cmd.exe + notepad++.exe，DA186 Q4=a 掩码口径）。C2 定形后真库复验：`nojvm-realdb-post-c2/`（同库同三表 PASS）。
- U5 R8 C2g 复跑（本轮追加）：`nojvm-postwrite-npp-c2g/`——C2g 后 npp native 腿写后当前版本 `db.2.gbf`（20267008 B，sha256 `0E3B2E2F…7FD055`），`verify-nojvm-read.ps1 -ReadOnly` 同库对拍 **PASS**（`Memory Blocks count=9` / `Sub Memory Blocks count=16` / `File Bytes count=1`，exit 0）。旧 `nojvm-postwrite-npp/` 为 C2g 前（C2b 期工作树）样本，保留；该旧样本每节块在导入时被拆成两块（Memory Blocks 15 行 db.1 / 16 行 db.2），C2g 重跑为干净单节块（8 / 9 行），不是 C3 reader 差异。
- 仍未覆盖：第三/更多真库、U7 事件表（本库/本语料无事件历史表）、C2 后其它语料写后库（如有要求再追加）。

## 5. 证据索引

- `docs/programdb/evidence/rust-core/c3/nojvm-realdb/oracle.txt`（Java oracle，三表 DIGEST + 同库 provenance 首行）
- `docs/programdb/evidence/rust-core/c3/nojvm-realdb/verify.txt`（db/sha256/命令/exit + stdout/stderr + headless 全日志）
- `docs/programdb/evidence/rust-core/c3/nojvm-realdb/commands.txt`（identity/list 过滤、正式命令、独立复跑）
- `docs/programdb/evidence/rust-core/c3/nojvm-realdb-post-c2/{oracle.txt,verify.txt,commands.txt}`（C2 定形后同库复验，PASS）
- `docs/programdb/evidence/rust-core/c3/nojvm-postwrite-npp/{README.md,oracle.txt,verify.txt}` 及 `db1-previous-version/{oracle.txt,verify.txt}`（U5 R8：写后 db.2 PASS；db.1 旧版本 FAIL 现场）
- `docs/programdb/evidence/rust-core/c3/nojvm-postwrite-npp-c2g/{README.md,oracle.txt,verify.txt}`（U5 R8 C2g 复跑：C2g 后写后 db.2 PASS，Memory Blocks 9 / Sub 16）
- `docs/programdb/evidence/rust-core/c3/nojvm-postwrite-npp-pagefix/{README.md,oracle.txt,verify.txt}`（U5 R8 页差修复后复跑：写后 db.2 20283392 B PASS，三表 DIGEST 同 c2g）
- 本文件：`docs/programdb/evidence/rust-core/c3/CONTRACT.md`
- 工具修正：`docs/programdb/tools/verify-nojvm-read.ps1`（`-ProjectName`/`-ReadOnly`/DIGEST 剥行，上一轮）；`docs/programdb/tools/ls1-d4-mask-check.ps1`（`-Tag` 与参数/掩码两处修复，本轮）

上一轮已提交 `2bb566b3b9`（lead）；本轮改动（d4/c3 证据与 CONTRACT、mask-check 最小扩展、d4 第二语料工作树产物）未改 `.gbf` 原基线、未翻开关默认，等 lead 提交。

## 6. C2g（DA188）后复跑与本轮工具改动

- C2g 内容：开关关恢复产品 Java 结构路径（`JavaMemBlockStructureOracle`）、JOIN/split 恢复。C3 的 Rust reader（`dbdump`/内核 reader）在本轮页差修复中未改；页差修复只改了内核写路径 `engine.rs` 的变长 B-tree 更新重下降（`DB.jar` 因新 DLL sha256 资源在 21:12:04 重建，Java 码未改）。C3 的 verify 读数不受读侧影响：修复后 native 腿写后 db.2 复验 `nojvm-postwrite-npp-pagefix/` 仍 PASS，三表 DIGEST 与 `nojvm-postwrite-npp-c2g/` 逐字相同；`nojvm-realdb-post-c2/` 未重跑（reader 未变）。
- 表引擎前提（C2b 起，写入 D4 runner）：开关开腿 `GHIDRA_JAVA_OPTIONS` 需 `-Dghidra.db.nativeMem.enabled=true` **且** `-Dghidra.db.nativeTable.enabled=true`（`NativeTableStorage` 要求 `nativeBufferMgr`+`nativeManaged`+`nativeTable` 三开关同开，默认均 false；否则不装表投影）。该参数属开关开腿运行前提，非测量变量；两腿差异仍只有 `nativeMem.enabled`。
- 两语料四元组/掩码读数（完整 `MemD4Workload.java`，详见 `ls1/d4/CONTRACT.md`「结果 5」）：
  - cmd.exe（`ls1/d4/full-db-bytecompare-c2g/`）：bytecompare `DIFF identical=5 differing=5`（两腿字节数相等）；digestcompare db.1 101 行/腿 92 SAME 9 DIFF；db.2 98 行/腿 9 DIFF；mask-check db.1/db.2 均 `MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`。
  - notepad++.exe（`ls1/d4/full-db-bytecompare-npp-c2g/`、复跑 `-repeat/`）：bytecompare `DIFF identical=5 differing=5`；digestcompare db.1 103 行/腿 94 SAME 9 DIFF；db.2 100 行/腿 9 DIFF；mask-check db.1/db.2 均 `MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`。
  - 注（已定位修复，本轮）：npp 开关开腿 `.gbf` 比开关关腿少 4 页（16384 B）——成因在内核 Rust `engine.rs` `put_variable_body` 更新放不下时同叶重插，未按 Java `VarRecNode.updateRecord` 删除后从根重下降；已修复并复跑（`ls1/d4/npp-page-diff/`：db.1 20267008=20267008、db.2 20283392=20283392，mask PASS，digest 仍 9 张已知表；`npp-page-diff-repeat/` 确定性同）。不涉及 C3 Rust reader；修复后 verify 见下 `nojvm-postwrite-npp-pagefix/`。
- U5 R8 C2g 复跑：`nojvm-postwrite-npp-c2g/`（`verify-nojvm-read.ps1 -ReadOnly`，exit 0，`RESULT: PASS`）：
  - `ORACLE db=db.2.gbf bytes=20267008 fnv=d35be55e7823f25a sha256=0E3B2E2FF3B959C029821B37EA3B8775E10395976B20F58D40F399C3BF7FD055`
  - `DIGEST Memory Blocks count=9 keyfnv=1d9a261caa258a28 bodyfnv=974cda41c694a912`；`Sub Memory Blocks count=16 keyfnv=aee6a67eaf4c1a08 bodyfnv=a3f8287821f21824`；`File Bytes count=1 keyfnv=a8c7f832281a39c5 bodyfnv=e0203eb8eeb655fd`
  - `VERIFY Memory Blocks PASS count=9` / `VERIFY Sub Memory Blocks PASS count=16` / `VERIFY File Bytes PASS count=1` / `RESULT: PASS`
  - 命令：`verify-nojvm-read.ps1 -Database build\ls1-d4-bytecompare-npp-c2g\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" -Project build\ls1-d4-bytecompare-npp-c2g\true\project -ProjectName d4proj -Program notepad++.exe -ReadOnly -Evidence docs\programdb\evidence\rust-core\c3\nojvm-postwrite-npp-c2g -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe`
  - 旧样本 `nojvm-postwrite-npp/`（C2g 前）读数 Memory Blocks 16 / Sub 16，对应旧导入把每节拆成两块（db.1 15 行）；C2g 后 npp 导入恢复干净单节块（db.1 8 行 → 写后 9 行），旧 npp 目录保留并在其 README 注明。
- U5 R8 页差修复后复跑：`nojvm-postwrite-npp-pagefix/`（`verify-nojvm-read.ps1 -ReadOnly`，exit 0，`RESULT: PASS`）——修复后 npp native 腿写后 db.2 20283392 B，sha256 `DBC26DA8…0032`；`DIGEST Memory Blocks count=9 keyfnv=1d9a261caa258a28 bodyfnv=974cda41c694a912`、`Sub Memory Blocks count=16 keyfnv=aee6a67eaf4c1a08 bodyfnv=a3f8287821f21824`、`File Bytes count=1 keyfnv=a8c7f832281a39c5 bodyfnv=e0203eb8eeb655fd`（与 `-c2g` 逐字相同）；`VERIFY … PASS` 三表。命令同 c2g 段仅换 `-Database build\ls1-d4-bytecompare-npp-page-diff\true\...\db.2.gbf`、`-Project build\ls1-d4-bytecompare-npp-page-diff\true\project`、`-Evidence docs\programdb\evidence\rust-core\c3\nojvm-postwrite-npp-pagefix`。
- 工具改动清单（未提交，仅 `docs/programdb/tools/`）：`run-ls1-d4-bytecompare.ps1`（开关开腿加 `-Dghidra.db.nativeTable.enabled=true` + 头注释写明前提；此前已有 `-Workload`/`-Dbdump` 扩展）、`ls1-d4-mask-check.ps1`（`-Tag` 与两处修复，上轮）、`verify-nojvm-read.ps1`（`-ProjectName`/`-ReadOnly`/DIGEST 剥行，上轮）、`MemD4ReducedWorkload.java`（上轮新增，C2g 后仅为旧证据历史说明）。
