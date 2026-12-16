# LS-1 D4 文件字节级证据（CONTRACT）

- 归属：收口单 `docs/programdb/design/t1-ls1-closeout-spec.md` §2 D4 / §3 C3。
- 状态：**第二语料已补；C2 定形后的对拍条件已满足**——cmd.exe（构造语料）+ notepad++.exe（真实镜像语料，见 `full-db-bytecompare-npp/README.md`）两语料全库 `.gbf`/`.prp` 逐字节对拍与 DA186 Q4=a 掩码口径比较均已跑出；真库 `dbdump --verify` 复验见 `c3/nojvm-realdb-post-c2`，U5 R8 见 `c3/nojvm-postwrite-npp`（C2g 前样本）、`c3/nojvm-postwrite-npp-c2g`（C2g 后复跑）与 `c3/nojvm-postwrite-npp-pagefix`（页差修复后）。C5d 落地后对拍为当前 C2 产物（ABI 0x0001_0006）。npp 页差已定位修复（结果 6、`npp-page-diff/README.md`）。
- **C2g（DA188）后复跑**：开关关恢复产品 Java 结构路径、JOIN/split 恢复，两语料用完整 `MemD4Workload.java` 重跑 → `full-db-bytecompare-c2g/`（cmd）、`full-db-bytecompare-npp-c2g/`（npp）、确定性复跑 `full-db-bytecompare-npp-c2g-repeat/`；读数见下「结果 5」。旧证据目录全部保留。
- **npp `.gbf` 页差定位与修复（本轮）**：成因在内核 Rust 变长 B-tree 更新路径（`engine.rs` `put_variable_body` 更新放不下时同叶重插，未按 Java `VarRecNode.updateRecord` 删除后从根重下降），已最小修复 + 回归测试红→绿 + 两腿复跑（db.1/db.2 尺寸相等）+ 确定性复跑 + cmd 回归 + U5 R8 复验；见「结果 6」与 `npp-page-diff/README.md`、`c3/nojvm-postwrite-npp-pagefix/README.md`。

## 工具

- `docs/programdb/tools/MemD4Workload.java`：工作负载（split/join 内存块；FileBytes-backed block 分层 putBytes 64B@+20；`createUninitializedBlock(blocks=10, bytesChanged=64, fileBytes=true)`）。cmd.exe 语料用此（C2b 之前）。**C2g 后两语料统一用此完整负载**（开关关腿恢复 Java 结构路径，split/join 两腿都可跑）。
- `docs/programdb/tools/MemD4ReducedWorkload.java`：**上一轮新增**（第二语料用）C2b 后精简变体——switch=false 腿的产品壳不再安装 Java 结构 oracle（`MemoryMapDB.requireStructureOracle()` 抛 `T1: native structure runtime is unavailable and no Java oracle is installed`），MemD4Workload 的 U4 split/join 在 false 腿失败；本变体两腿一致去掉 split/join，保留 FileBytes-backed `putBytes`(64B@+20) 与 `createUninitializedBlock("d4_gap", 0x800)`。C2g 后仅保留于旧 npp 证据的历史说明（`full-db-bytecompare-npp/`）。U4 覆盖留在测试级（`MemoryMapStructureNativeTest`、C2/C5 oracle 对拍）与 C2f 证据（switch-off 显式失败）。
- `docs/programdb/tools/run-ls1-d4-bytecompare.ps1`：两腿导入语料并执行工作负载，比较全部文件字节；`normalization: none`；DIFF 退出码 1。**工作树未提交扩展**：新增 `-Workload`（默认 `MemD4Workload.java`）、`-Dbdump` 参数，`dbdump` 调用段 `$ErrorActionPreference='Continue'`（PowerShell 5.1 下 dbdump 的 stderr 诊断会成 NativeCommandError），digest 空输出显式报错。**C2g 补充（未提交）**：开关开腿 `GHIDRA_JAVA_OPTIONS` 在 `-Dghidra.db.nativeMem.enabled=true` 外同时加 `-Dghidra.db.nativeTable.enabled=true`（C2b 后纯内核内存路径需要原生表投影，`NativeTableStorage` 要求 nativeBufferMgr/nativeManaged/nativeTable 三开关同开，默认 false；这是开关开腿运行前提而非测量变量）；两腿差异仍仅 `nativeMem.enabled`；脚本头注释写明该前提。`-Workload` 默认仍 `MemD4Workload.java`。
- `docs/programdb/tools/ls1-d4-byte-ranges.ps1`：差异字节范围（`-MaxRanges`）。
- `docs/programdb/tools/ls1-d4-mask-check.ps1`：逐表 raw 行体差异偏移分类，产出 `mask-check.txt`。**本轮最小扩展**（仅此工具）：新增 `-Tag`（输出 `mask-check-<tag>.txt` 与 `rawall-<tag>-{false,true}-*.txt`，用于 db.2）；修复 `$Tables` 参数被 `$tables` 同名覆盖（PowerShell 大小写不敏感）导致表名串成单表；修复 `Get-MaskRanges` 返回二维数组被函数输出展开导致掩码未生效（Metadata 曾报 unmaskedRows=1）。掩码窗口不变：末尾 8 字节时间戳 / Composite 末尾 32..8 / Enumeration 末尾 24 / Property 4..end / Metadata 20..end。

## 结果 1：全库逐字节对拍（cmd.exe 语料）

`full-db-bytecompare/bytecompare.txt`：`RESULT: DIFF identical=5 differing=5`。

- 相同：`d4proj.gpr`（0 B）、`d4proj.rep/project.prp`（164 B，sha 5702C25D…）、`user/~index.dat`、`versioned/~index.bak`、`versioned/~index.dat`（各 63 B，sha AFED071B…）。
- 不同（两腿字节数相等）：
  - `idata/~index.bak`、`~index.dat` 109 B，首差 0x27——程序 id（两腿不同）；
  - `idata/00/~00000000.db/db.1.gbf` 2457600 B、`db.2.gbf` 2473984 B，首差 0x8——`LocalBufferFile.java:899-901` 写在 magic 后的随机 fileId；
  - `idata/00/00000000.prp` 495 B，首差 0xfe——日期文本。
- `full-db-bytecompare/repeat/bytecompare.txt`（另一工作目录重跑）：同样 `DIFF identical=5 differing=5`；sha 与首跑不同、首差字节位置不同（如 java=0xca/native=0x26），说明差异来自墙钟/随机，非开关引入。
- `byte-ranges.txt`：db.1/db.2 各 diffBytes=5057 / diffRanges=2365，首差 0x8-0xf。

## 结果 2：dbdump --digest 摘要（`digestcompare.txt`，db.1 写前版本）

101 表：94 表 SAME（含 memory 域 `Memory Blocks`(9)、`Sub Memory Blocks`(10)、`File Bytes`(1)、`Instructions`(0)、`Data`(3005)、`Comments`(1022)、`Program`(7)、`ADDRESS MAP`(2)、`Symbols`(1116) 等）；7 表 DIFF：`Comment History`(1022)、`Label History`(1122)、`Composite Data Types`(50)、`Enumeration Data Types`(3)、`Data Type Archive IDs`(1)、`Property Table`(24 行中 1 行)、`Metadata`(43 行中 1 行)。

## 结果 3：raw 行体差异归因（`mask-check.txt` / `mask-check-db2.txt`）

| 表 | rows | diffRows | diffByteOffsets | tail8Only | 归因 |
|---|---|---|---|---|---|
| Comment History | 1022 | 1022 | [36,37] | true | 行体末尾 8 字节时间戳 |
| Label History | 1122 | 1122 | [34..76] | true | 行体末尾 8 字节时间戳 |
| Composite Data Types | 50 | 50 | [43..106]（含 49/95/103 缺口） | false | created / lastModified 两个 8 字节 time 字段 |
| Enumeration Data Types | 3 | 3 | [36..65] | false | col6/col7 墙钟（Source Sync Time / Last Change Time） |
| Data Type Archive IDs | 1 | 1 | [15,16] | true | 末尾 8 字节时间戳 |
| Property Table | 24 | 1 | [11..16] | true | 仅 `Program Information.Date Created`：`1797352627389` vs `1797352595231` |
| Metadata | 43 | 1 | [35,37,38] | false | 仅 key=20 `Date Created`：`Wed Dec 16 01:37:07 JST 2026` vs `Wed Dec 16 01:36:35 JST 2026` |

结论：所有差异落在墙钟时间戳、随机 fileId、程序 id、日期文本字段；内存域及数据域语义摘要一致。db.2（写后当前版本）掩码结果同 PASS（`mask-check-db2.txt`，MASKED-IDENTICAL tables=7 unmaskedRows=0）。

## 结果 4：第二语料 notepad++.exe（`full-db-bytecompare-npp/`）

详见 `full-db-bytecompare-npp/README.md`。摘要：

- 语料：`C:\Program Files\Notepad++\notepad++.exe`（真实 PE，非构造），工作目录 `build\ls1-d4-bytecompare-npp`，工作负载 `MemD4ReducedWorkload.java`（C2b 后变体，两腿同公共 API 序列；`MEMD4_OP target .data start=140568000 size=0x12400 fileBytes=true`，`putBytes 64B@+20 readback=ok`，`createUninitializedBlock d4_gap start=14082c000 size=0x800`，`MEMD4_DONE blocks=16 bytesChanged=64`）。
- `bytecompare.txt`：`RESULT: DIFF identical=5 differing=5`，两腿字节数相等；DIFF 文件：idata `~index.dat`/`~index.bak`（115 B，首差 0x2d，程序 id）、`db.1.gbf` 20267008 B 与 `db.2.gbf` 20283392 B（首差 0x8-0xf，随机 fileId）、`00/00000000.prp` 501 B（首差 0xfe，日期文本）。
- `byte-ranges.txt`：db.1/db.2 各 diffBytes=139275 / diffRanges=26851；`~index.*` 与 `.prp` 各 diffBytes=12 / diffRanges=3。
- `digestcompare.txt`（db.1，103 行/腿）：**94 SAME、9 DIFF**——7 张父表同上 + 2 张二级索引表 `Composite Data Types#8`(26)、`Enumeration Data Types#5`(2)（`FieldIndexTable.getName()` = 表名 + `#` + 索引列号；索引 key = 8 字节索引字段 + 主键，key 差异来自同一个被掩码字段，行体为空，无新增语义差异）。
- `mask-check.txt` 与 `mask-check-db2.txt`（-Limit 20000，覆盖 Label History 11495 行）：**均 `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`**；7 表差异偏移：Comment History [35,36,37]、Label History [32..67]、Composite Data Types [42..47,49..93,95..101,103..106]、Enumeration Data Types [39..48,50,51,52,55..60,63,64,65]、Data Type Archive IDs [14,15,16]、Property Table [11..16]、Metadata [35,37,38]——全部落在掩码窗口内。
- 内存域三表（Memory Blocks/Sub Memory Blocks/File Bytes）与其余 92 表摘要 SAME。

## 结果 5：C2g（DA188）后两语料复跑（完整 `MemD4Workload.java`）

前置：HEAD `533b9ff22f` + C2g 工作树改动（`MemoryMapDB.java`/`MemoryBlockDB.java`/`JavaMemBlockStructureOracle.java`/`MemBlockStructureOracle.java`，`SoftwareModeling.jar` 20:22:57 重建；`DB.jar` 19:19:09 未变——C2g 复跑当时状态；本轮页差修复重建 `DB.jar` 见结果 6）。开关前提：开关关腿仅 `-Dghidra.db.nativeMem.enabled=false`；开关开腿 `-Dghidra.db.nativeMem.enabled=true -Dghidra.db.nativeTable.enabled=true`（C2b/C2g 后纯内核腿需要原生表投影，属运行前提非测量变量；脚本头注释已写明）。两腿均跑完整 `MemD4Workload.java`（split/join、FileBytes-backed `putBytes` 64B@+20、`createUninitializedBlock("d4_gap", 0x800)`），标记 `MEMD4_SWITCH nativeMem=false|true`、`MEMD4_DONE blocks=10|9 bytesChanged=64`、`MEMD4_FILEBYTES true`。

| 语料 | 目录 | bytecompare | digestcompare(db.1) | digestcompare-db2 | mask-check(db.1/db.2) |
|---|---|---|---|---|---|
| cmd.exe | `full-db-bytecompare-c2g/` | DIFF identical=5 differing=5 | 101 行/腿，92 SAME 9 DIFF | 98 行/腿，9 DIFF | 均 MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0 |
| notepad++.exe | `full-db-bytecompare-npp-c2g/` | DIFF identical=5 differing=5 | 103 行/腿，94 SAME 9 DIFF | 100 行/腿，9 DIFF | 均 MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0 |

- 两语料 DIGEST DIFF 表集与上轮相同（cmd：Comment/Label History、Composite/Enumeration Data Types 及 `#8`/`#5` 索引、Data Type Archive IDs、Property Table、Metadata 共 9 表；npp 同 9 表）；DIFF 全在墙钟/随机 fileId/程序 id/日期文本口径内。
- cmd.exe：两腿字节数相等；`~index.*` 109 B firstDiff 0x27；db.1 2457600 B（java sha `5AEB0E11…`/native `6531C35F…`）、db.2 2473984 B（java `7505251A…`/native `E4A53CE9…`）firstDiff 0x8；`00000000.prp` 495 B firstDiff 0xfe。
- **notepad++.exe 页差（已定位并修复，见「结果 6」与 `npp-page-diff/README.md`）**：C2g 后复跑时开关开（native）腿 `.gbf` 比开关关（java）腿**少 16384 B（1 个 16 KiB DB buffer = 4×4096 B 页）**——db.1 java 20267008 / native 20250624，db.2 java 20283392 / native 20267008（确定性复现）。成因：内核 Rust `put_variable_body` 在变长记录更新放不下时只在同一叶 `remove`+重插/分裂，而 Java `VarRecNode.updateRecord`（`db/VarRecNode.java:328-329`）是 `deleteRecord(key,null).getLeafNode(key)` `putRecord(record,null)`——删除后从根**重新下降**；当被删键是叶最小键时，删除会更新父分隔键到新 min，重下降落到**前一个叶**并按该叶的 `putRecord` 路径（`index==keyCount` → `appendNewLeaf`，否则 `split()`）插入/分裂。两腿叶布局/分裂位置不同 → buffer 数不同。修复：`engine.rs` `put_variable_body` update 分支改为 `drop(leaf)` → `delete_variable_in_cache`（从 `delete_variable_key` 抽出的 `LongKeyRecordNode.deleteRecord` 语义）→ 从返回根重下降；新增测试 `tests.rs:2044-2104` `oversized_update_redescends_into_the_previous_leaf`（HEAD 引擎红：children 键 `[0,1000,1035]` vs Java `[0,1000,1001]`；修复后绿；`cargo test --lib` 636 passed）。修复后复跑（`npp-page-diff/`、`npp-page-diff-repeat/`）：db.1 20267008=20267008、db.2 20283392=20283392；`bytecompare` 仍 `DIFF identical=5 differing=5`（仅随机/墙钟字段）；`digestcompare` db.1 103 行 9 DIFF、db.2 100 行 9 DIFF（同一 9 张已知表）；mask-check db.1/db.2 均 `MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`。cmd 回归 `full-db-bytecompare-cmd-pagefix/` 尺寸相等（2457600/2473984）、mask PASS、digest 9 DIFF；U5 R8 复验 `c3/nojvm-postwrite-npp-pagefix/` PASS（三表 DIGEST 与修复前逐字相同）。修复仅内核 `engine.rs`（+116/−67）+ `tests.rs`（+69）；无新错误码、`.gbf` 布局/ABI 未变、默认开关未变；`DB.jar` 因新 DLL sha256 资源由 `gradlew :DB:jar` 重建（21:12:04，Java 码未改）。
- 复跑：`full-db-bytecompare-npp-c2g-repeat/`（同命令，`-WorkDir build\ls1-d4-bytecompare-npp-c2g-repeat`）bytecompare `DIFF identical=5 differing=5`，digestcompare `differingDigestLines=9`。
- db.2 digest 对拍由临时脚本 `logs/c3-impl-digestcompare-db2.ps1` 产出（`--list` 枚举表名后 `dbdump --digest <names>`；注意 `--digest all` 不是有效关键字，输出 0 行）；该脚本不是证据工具（不入 `docs/programdb/tools/`）。

## 结果 6：npp `.gbf` 页差定位与修复（`npp-page-diff/`，本轮）

- 修复：`native/ghidra-native/src/db/btree/engine.rs` `put_variable_body`（:2237 起）update 放不下（`leaf.update` false）时，原实现只在同叶 `leaf.remove(index)` 后重插；改为 `drop(leaf)` → `delete_variable_in_cache(cache, root, key)`（:2706-2772，从 `delete_variable_key` 闭包体抽出的 `LongKeyRecordNode.deleteRecord` 语义）→ `root=after_delete`（空树建新叶）→ `id=root; path.clear(); continue;` 从根重新下降走统一 `insert`/`appendNewLeaf`/`split` 路径（重插不触发 `observer(None)`，`notify_insert` 守卫）。`delete_variable_key`（:2773）改为委托 helper，行为不变。不改 ABI/错误码/`.gbf` 布局/默认开关。
- Java 基准：`db/VarRecNode.java:280-330`（`updateRecord` 放不下 → `deleteRecord(key,null).getLeafNode(key)` → `putRecord(record,null)`）、`db/LongKeyRecordNode.java:314-355,376-403`（`putRecord` 的 `insertRecord`/`appendNewLeaf`/`split`、`deleteRecord` 的 `keyChanged`）、`db/LongKeyInteriorNode.java:193-212,413-416`（按子最小键选路）。
- 测试：`tests.rs:2044-2104` `oversized_update_redescends_into_the_previous_leaf`（左叶 keys 0..67 / 右叶 1000..1069 / 根 children `[(0,left),(1000,right)]`；`put(1000, 50 B 体)` 放不下 → Java 语义重下降落到左叶 → `appendNewLeaf` → 根 children 键 `[0,1000,1001]`）。RED（HEAD `engine.rs`，`red-test.log`）：`tests.rs:2067` `left: [0, 1000, 1035] right: [0, 1000, 1001]`，0 passed 1 failed；GREEN（`green-test.log`）：1 passed；全量 `cargo test --lib`：636 passed 0 failed（`cargo-test-summary.txt`）。
- 构建：`cargo build --release`（`CARGO_TARGET_DIR=build\rust-target`）→ `gradlew :DB:jar`（刷新 DLL sha256 资源；Java 码未改）→ `ghidra_native.dll` 1932288 B sha256 `A5A2587C…6A90`（21:12），`DB.jar` 653395 B（21:12:04），`SoftwareModeling.jar` 20:22:57 未变。
- 读数（`npp-page-diff/`）：db.1 java **20267008** = native **20267008**；db.2 java **20283392** = native **20283392**；`bytecompare` `DIFF identical=5 differing=5`；`digestcompare`（db.1）103 行 9 DIFF、`digestcompare-db2` 100 行 9 DIFF；`mask-check`/`mask-check-db2` 均 `MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`；两腿 `MEMD4_DONE blocks=9 bytesChanged=64`、`MEMD4_FILEBYTES true`。
- 复跑 `npp-page-diff-repeat/`：db.1 20267008=20267008、db.2 20283392=20283392；`identical=5 differing=5`；digest db.1 9 DIFF（确定性）。
- 回归 `full-db-bytecompare-cmd-pagefix/`：db.1 2457600=2457600、db.2 2473984=2473984；`identical=5 differing=5`；digest db.1 101 行 9 DIFF、db.2 98 行 9 DIFF；mask db.1/db.2 均 PASS。
- U5 R8 复验 `c3/nojvm-postwrite-npp-pagefix/`：修复后 native 腿 db.2（20283392 B，sha `DBC26DA8…0032`）`verify-nojvm-read.ps1 -ReadOnly` exit 0 `RESULT: PASS`；三表 DIGEST 与修复前 `c3/nojvm-postwrite-npp-c2g/` 逐字相同（Memory Blocks 9 / Sub 16 / File Bytes 1）。
- 剩余风险：变长 B-tree 其它边界（合并/unlink/连续分裂/根收缩）未穷尽；覆盖本轮 636 测试 + npp/cmd 两语料 + 真库 post-c2 证据（本轮内核改动未触及固定长度/长键路径与 reader）。

## 版本文件与读法（实测事实）



- dbdump 二进制：bytecompare/digestcompare 用 runner 默认 `native\ghidra-native\target\release\dbdump.exe`；mask-check 默认 `native\ghidra-native\build\rust-target\release\dbdump.exe`。两构建在 npp `db.2.gbf` 上 `--digest` 三表输出逐字相同（已核，sha256 `A3B5B788…` vs `136E0D56…`，同 559104 B）。

- Ghidra 版本化数据库目录含 `db.<n>.gbf`；`db.1.gbf` 为旧版本快照、`db.2.gbf` 为当前版本（Ghidra `Database` 打开当前版本）。写负载后目录出现 db.2（npp：db.1 20267008 B / db.2 20283392 B；cmd：db.1 2457600 B / db.2 2473984 B）。
- `run-ls1-d4-bytecompare.ps1` 的 `digestcompare.txt` 与 `mask-check` 默认读 `db.1.gbf`（**写前版本**）：cmd 语料 Memory Blocks count=9（db.1 写前 9 行 / db.2 写后 10 行、Sub Memory Blocks 10→11）；npp 语料**旧证据（C2g 前）** count=15（db.1 15 行 / db.2 16 行、Sub 15→16；导入把每个 PE 节块拆成两块，C2b 期工作树行为），**C2g 复跑** count=8（db.1 8 行 / db.2 9 行、Sub 15→16；干净单节块，与 cmd 一致按节各一块）；写后当前版本的语义对拍由 U5 R8（`c3/nojvm-postwrite-npp(-c2g)`，db.2，均 PASS）覆盖。真库 shell32 只有 db.1（无后续版本）且已由 `c3/nojvm-realdb(-post-c2)` PASS 覆盖。
- 全库字节对拍同时覆盖了 db.1 与 db.2 两文件（见结果 1/4）。

## 与既有裁定的口径冲突（已裁）

- DA27（`docs/programdb/design/l0-buffer-layer-design.md:119`、`L0-STEP3-E2E.md:80-84`）：整文件 sha 相等永久废弃，不作门禁（fileId 随机等）。
- 收口单 §4.2 第 4 条写「两语料全库 `.gbf`/`.prp` 逐字节对拍」——实测原样不可能相等。
- **DA186 Q4=a**：掩码已知非确定字段（墙钟 / 随机 fileId / 程序 id / 日期文本）后逐字节比较。两语料均按此口径执行并 PASS（表级 `MASKED-IDENTICAL unmaskedRows=0`；字节级差异全部可归因，diffRanges 仅为时间戳行 + 0x8-0xf fileId + 索引/日期文本）。

## 未完成 / 待裁定

- 无本子项未完成项：第二语料、两语料全库逐字节对拍 + 掩码（db.1 与 db.2）、真库复验（`c3/nojvm-realdb-post-c2`）、U5 R8（`c3/nojvm-postwrite-npp`，C2g 后复跑 `c3/nojvm-postwrite-npp-c2g`）均已产出；C2g 后（DA188）两语料以完整 `MemD4Workload.java` 复跑完成（`full-db-bytecompare-c2g/`、`full-db-bytecompare-npp-c2g/`、`-repeat/`）。
- 待 owner 裁定（1，上轮）：`digestcompare.txt`/掩码默认读 `${db.1}` 是否需要在 runner 中改为显式参数或自动选当前版本（现以 README 注明 + db.2 掩码单独产出覆盖；不改工具默认行为）。
- 已定位修复（2，本轮，owner 裁定要求定位/修复）：npp 两腿 `.gbf` 少 4 页（16384 B）成因 = 内核 `engine.rs` `put_variable_body` 更新放不下时同叶重插、未按 Java `VarRecNode.updateRecord` 删除后从根重下降；已最小修复并复跑两腿等长（db.1 20267008 / db.2 20283392），证据 `npp-page-diff/`（见「结果 6」）。
- 归属保留：第三语料或其它真库复验如收口单另有要求，另行追加。

## 证据索引（本轮新增）

- `full-db-bytecompare-c2g/`：`README.md`、`bytecompare.txt`、`digestcompare.txt`、`digestcompare-db2.txt`、`mask-check.txt`、`mask-check-db2.txt`、`dbdump-{false,true}.txt`、`{false,true}-import.txt`、`{false,true}-mutate.txt`、`rawall[-db2]-{false,true}-*.txt`（cmd.exe，C2g 后复跑）
- `full-db-bytecompare-npp-c2g/`：同文件集（notepad++.exe，C2g 后复跑，完整负载）
- `full-db-bytecompare-npp-c2g-repeat/`：确定性复跑（`bytecompare.txt` 等）
- `npp-page-diff/`：`README.md`、`commands.txt`、`bytecompare.txt`、`digestcompare.txt`、`digestcompare-db2.txt`、`mask-check.txt`、`mask-check-db2.txt`、`dbdump-{false,true}.txt`、`{false,true}-import.txt`、`{false,true}-mutate.txt`、`rawall[-db2]-{false,true}-*.txt`、`run.log`、`red-test.log`、`green-test.log`、`cargo-test-summary.txt`、`build.log`、`gradle-db.log`（npp 页差修复后）
- `npp-page-diff-repeat/`：修复后确定性复跑（`README.md`、`bytecompare.txt`、`digestcompare.txt` 等、`run.log`）
- `full-db-bytecompare-cmd-pagefix/`：cmd.exe 语料修复后回归（`README.md`、`bytecompare.txt`、`digestcompare*.txt`、`mask-check*.txt`、`run.log`、`mask-check*.log`）
- `full-db-bytecompare-npp/`：`README.md`、`bytecompare.txt`、`byte-ranges.txt`、`digestcompare.txt`、`dbdump-{false,true}.txt`、`{false,true}-import.txt`、`{false,true}-mutate.txt`、`mask-check.txt`、`mask-check-db2.txt`、`rawall-{false,true}-*.txt`、`rawall-db2-{false,true}-*.txt`（C2g 前旧证据，保留）
- `full-db-bytecompare/`：新增 `mask-check-db2.txt`、`rawall-db2-{false,true}-*.txt`（db.2 掩码；旧证据保留）
- `c3/nojvm-realdb-post-c2/`：`oracle.txt`、`verify.txt`、`commands.txt`（shell32 真库，post-C2，PASS）
- `c3/nojvm-postwrite-npp/`：`README.md`、`oracle.txt`、`verify.txt`（db.2，PASS）、`db1-previous-version/{oracle,verify}.txt`（db.1 旧版本 FAIL，版本语义记录）
- `c3/nojvm-postwrite-npp-c2g/`：`README.md`、`oracle.txt`、`verify.txt`（C2g 后写后 db.2，PASS；Memory Blocks 9 / Sub 16 / File Bytes 1）
- `c3/nojvm-postwrite-npp-pagefix/`：`README.md`、`oracle.txt`、`verify.txt`（页差修复后写后 db.2，PASS；三表 DIGEST 同上）
