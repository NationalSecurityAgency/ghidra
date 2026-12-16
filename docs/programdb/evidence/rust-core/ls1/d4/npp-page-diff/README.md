# LS-1 D4 notepad++.exe `.gbf` 页差定位与修复（C2g 后 npp 两腿差 4 页）

- 日期：2026-12-16（Asia/Tokyo）。前置：HEAD `533b9ff22f` + C2g 工作树改动 + **本轮内核修复**（`native/ghidra-native/src/db/btree/engine.rs`、`tests.rs`，未提交）。
- 语料：`C:\Program Files\Notepad++\notepad++.exe`（8546288 B，真实 PE），工作负载 `docs/programdb/tools/MemD4Workload.java`。
- 起因：`../full-db-bytecompare-npp-c2g/`（与 `-repeat/`）两腿行级内容一致（mask-check PASS，digest 仅 9 张已知随机字段表 DIFF），但 `.gbf` 尺寸确定性不等：开关开（native）腿比开关关（java）腿少 16384 B（4×4096 B 页 = 1 个 16 KiB DB buffer）——db.1 java 20267008 / native 20250624，db.2 java 20283392 / native 20267008。cmd.exe 语料两腿相等。owner 裁定：定位并修复后再收口。

## 命令

```powershell
# 1) 内核修复（Rust）→ 重建 DLL；再重建 DB.jar（更新 ghidra_native_build.properties 的 DLL sha，Java 码未改）
$env:CARGO_TARGET_DIR='D:\prog\github\ghidra\build\rust-target'
cargo build --release                         # 在 native\ghidra-native
.\gradlew.bat :DB:jar                         # logs\c3-gradle-db.log
# 产物：ghidra_native.dll 21:12:03 1932288 B sha256 A5A2587C…6A90（rust-target 与 Ghidra\Framework\DB\build\os\win_x86_64 同哈希）
#       DB.jar 21:12:04 653395 B；SoftwareModeling.jar 未变（20:22:57）

# 2) 回归测试（红→绿；RED 用 HEAD 的 engine.rs 临时替换，GREEN 恢复修复后版本）
#    logs\c3-npp-page-diff-red.log / green-test.log / cargo-test-summary.txt 即下两段输出
cargo test --lib oversized_update_redescends_into_the_previous_leaf   # RED: 0 passed 1 failed（tests.rs:2067）
cargo test --lib oversized_update_redescends_into_the_previous_leaf   # GREEN: 1 passed
cargo test --lib                                                      # 636 passed; 0 failed

# 3) 两腿复跑（修复后）
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-ls1-d4-bytecompare.ps1 `
  -Corpus 'C:\Program Files\Notepad++\notepad++.exe' `
  -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\npp-page-diff `
  -WorkDir build\ls1-d4-bytecompare-npp-page-diff `
  -Workload MemD4Workload.java `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
# exit 1（预期：内容 DIFF）
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp-page-diff -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\npp-page-diff -Limit 20000
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp-page-diff -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\npp-page-diff `
  -Limit 20000 -DbRel 'project/d4proj.rep/idata/00/~00000000.db/db.2.gbf' -Tag db2
powershell -NoProfile -ExecutionPolicy Bypass -File logs\c3-impl-digestcompare-db2.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp-page-diff -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\npp-page-diff
# 确定性复跑（-WorkDir build\ls1-d4-bytecompare-npp-page-diff-repeat -EvidenceDir .../npp-page-diff-repeat）
# 回归：cmd.exe 语料同命令 → .../full-db-bytecompare-cmd-pagefix（-Corpus 'C:\Windows\System32\cmd.exe'）
```

## 结论：偏离在 native 腿（Rust 内核变长 B-tree 写路径），不在 Java C2g 路径

DB 是 B-tree 表引擎；表数据以变长记录叶（`VarRecNode`/Rust `var_leaf`）存放时，按 **页（4096 B）→ buffer（16 KiB，`DEFAULT_BUFFER_SIZE`）** 分配，`.gbf` 文件大小 = 已分配 buffer 数 × 16384 + 头。行级内容一致而 `.gbf` 少 1 个 buffer，说明两腿写出的 **B-tree 结点布局/分裂位置不同**。

### 语义差异（Java 基准 vs 旧 Rust）

- Java：`Ghidra/Framework/DB/src/main/java/db/VarRecNode.java:280-330`（`updateRecord`）——变长记录原地更新放不下（`len > getFreeSpace()+oldLen` 且不转 indirect）时：
  - `:328-329` `LongKeyRecordNode leaf = deleteRecord(key, null).getLeafNode(key); return leaf.putRecord(record, null);`
  - 即：**先从根删除该记录**（`LongKeyRecordNode.deleteRecord`：`db/LongKeyRecordNode.java:376-403`，可能 unlink 叶、`deleteChild` 收缩/合并、`parent.keyChanged(key, getKey(0))` 更新父分隔键，删除后叶的 `min` 变为该叶下一个键），**再从删除返回的根重新下降**找到「此刻含 key 的叶」（`LongKeyInteriorNode.getLeafNode/getIdIndex`，`db/LongKeyInteriorNode.java:193-212,413-416`，按子结点最小键选路），在新叶里重插（`putRecord` `db/LongKeyRecordNode.java:314-355`：放不下且 `index==keyCount` → `appendNewLeaf`；放不下且中间 → `split()` 按载荷中点分裂（`db/LongKeyRecordNode.java` split））。
  - 关键：当 `key` 恰是其叶的**最小键**时，删除后该叶最小键 > key，父分隔键改为新 min，重下降会落到**前一个叶**（若那里能容纳/在末尾追加，或触发前叶的 appendNewLeaf/split）——而不是回到原叶。
- 旧 Rust（HEAD `native/ghidra-native/src/db/btree/engine.rs` `put_variable_body`）：update 原地放不下时只做 `leaf.remove(index); inserted = false; index = leaf.key_index(key);` ——在**同一叶**重新插入并可能在该叶内分裂，**没有「删除（含叶 unlink/根收缩/父子链修复）→ 从根重下降」这一步**。两腿因此对「删最小键后重插」选择了不同叶/不同分裂点，B-tree 形状不同 → buffer 数不同。

### 回归测试（红→绿）

`native/ghidra-native/src/db/btree/tests.rs:2045-2104`（`#[test]` 在 :2044）：`oversized_update_redescends_into_the_previous_leaf`（`mod variable_leaf`）：
- 构造：左叶 keys `0..67`（1 B 体）、右叶 keys `1000..1069`（1 B 体），内部根 children `[(0,left),(1000,right)]`；`put(1000, patterned(50,9), false)`（右叶 `can_update(0,50)==false`；左叶放不下 13+50=63 B 的变长记录）。
- Java 期望：右叶删 `1000` 后 min=1001，父分隔键 1000→1001，重下降 key=1000 落到左叶；左叶 `index==keyCount` 且不 fit → `appendNewLeaf`，最终叶序 `[0..67]`、`[1000]`、`[1001..1069]`，根 children 键 `[0, 1000, 1001]`。
- 旧 Rust 行为：同叶重插 → 右叶内分裂（中点 35/35 → `[1000..1034]/[1035..1069]`），根 children 键 `[0, 1000, 1035]`。
- **RED**（HEAD `engine.rs`，`red-test.log`）：`tests.rs:2067` `assertion left == right failed  left: [0, 1000, 1035]  right: [0, 1000, 1001]`；`test result: FAILED. 0 passed; 1 failed`。
- **GREEN**（修复后，`green-test.log`）：该测试 `ok`；`cargo test --lib` **636 passed; 0 failed**。
- 注：测试也断言 `is_consistent()`、`get_body(1000)==replacement`、`check_model(&model)`。

### 修复（最小、仅内核 `engine.rs`）

`native/ghidra-native/src/db/btree/engine.rs`（+116/−67，全部为本次修复，未提交）：
- `put_variable_body`（:2237 起；update 分支 :2288-2334）：原地 `leaf.update` 失败后 `drop(leaf)` → `delete_variable_in_cache(cache, root, key)`（:2302）→ `root = after_delete`（:2306）→ root<0 时建新叶（:2309-2319）→ `id = root; path.clear(); continue;` 从根**重新下降**到统一 insert/append/split 路径（:2320-2322）。重插不触发 `observer(None)`（Java 重插 `table=null`；`notify_insert` 守卫 :2308/2325-2327）；`inserted=false`（:2307）使返回值/插入语义同原路径。
- `delete_variable_in_cache`（:2706-2772）：从原 `delete_variable_key` 闭包体抽出的 Java `LongKeyRecordNode.deleteRecord` 语义（1 记录叶 unlink+删 buffer / 非首记录移除 / 首记录改 `change_minimum` / 空树返回 -1），与原 `delete_variable_key`（:2773-2779，改为委托）行为逐字一致（纯抽取，无逻辑改动）。
- 不涉及：新错误码（否）、`.gbf` 布局/字段/ABI（否）、DB.jar Java 码（否；`DB.jar` 重建只为刷新 `ghidra_native_build.properties` 的 DLL sha256，`DB.jar` 19:19:09 → 21:12:04）、默认开关（否）、C2g Java 路径（否）。

## 修复后读数

| 项 | 结果 |
|---|---|
| `.gbf` 尺寸 db.1 | java **20267008** = native **20267008**（修复前 native 20250624） |
| `.gbf` 尺寸 db.2 | java **20283392** = native **20283392**（修复前 native 20267008） |
| `bytecompare.txt` | `RESULT: DIFF identical=5 differing=5`（差异仅 db.1/db.2 的 0x8 fileId 区间、`~index.dat/bak` 115 B、`.prp` 501 B 日期文本；两腿等长） |
| `digestcompare.txt`（db.1） | 103 行/腿，`RESULT: DIFF differingDigestLines=9`（与 C2g 同一 9 表；全为已知随机/墙钟字段） |
| `digestcompare-db2.txt`（db.2） | 100 行/腿，`RESULT: DIFF differingDigestLines=9` |
| `mask-check.txt`（db.1） | `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0` |
| `mask-check-db2.txt`（db.2） | `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0` |
| 两腿负载标记 | `MEMD4_SWITCH nativeMem=false/true`、`MEMD4_DONE blocks=9 bytesChanged=64`、`MEMD4_FILEBYTES true`（相同命令序列） |
| 复跑 `npp-page-diff-repeat/` | db.1 20267008=20267008，db.2 20283392=20283392；`identical=5 differing=5`；digest db.1 `differingDigestLines=9`（确定性） |
| cmd.exe 回归 `full-db-bytecompare-cmd-pagefix/` | db.1 2457600=2457600，db.2 2473984=2473984；`identical=5 differing=5`；digest db.1 101 行 `9 DIFF`、db.2 98 行 `9 DIFF`；mask db.1/db.2 均 `MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0` |

## 证据文件

- 本目录：`README.md`、`bytecompare.txt`、`digestcompare.txt`、`digestcompare-db2.txt`、`mask-check.txt`、`mask-check-db2.txt`、`dbdump-{false,true}.txt`、`{false,true}-import.txt`、`{false,true}-mutate.txt`、`rawall[-db2]-{false,true}-*.txt`；
- 日志：`run.log`、`red-test.log`、`green-test.log`、`cargo-test-summary.txt`、`build.log`、`gradle-db.log`、`commands.txt`；
- 复跑：`../npp-page-diff-repeat/`（`bytecompare.txt`、`digestcompare.txt` 等 + `run.log`）；
- cmd 回归：`../full-db-bytecompare-cmd-pagefix/`（`README.md`、`bytecompare.txt`、`digestcompare*.txt`、`mask-check*.txt`、`run.log`、`mask-check*.log`）；
- 修复前证据保留：`../full-db-bytecompare-npp-c2g/`（native 少 4 页）、`../full-db-bytecompare-npp-c2g-repeat/`。

## 剩余风险

- 覆盖范围：npp（真实 PE）+ cmd（构造）两语料；内核改动仅在变长记录 B-tree（`VarRecNode`）更新放不下的路径；固定长度/长键表路径未改。
- 变长 B-tree 其它边界（删除合并/根收缩、连续多次分裂、删除叶 unlink 后重下降）存在与 Java 语义的其它潜在差异，本轮未穷尽；现有 636 个内核测试 + 两语料掩码口径通过与文件尺寸一致是本轮证据。
- `.gbf` 逐字节不可能相等（随机 fileId/墙钟/程序 id），口径仍为 DA186 Q4=a。
- 工作树未提交（`engine.rs`/`tests.rs` 与 C2g 改动同在工作树）；`DB.jar` 已按新 DLL 重建。
