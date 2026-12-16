# U5 R8：写后样本库无 JVM 读回——C2g 后复跑（README）

日期：2026-12-16（Asia/Tokyo）。状态：**PASS**（C2g 后 notepad++ 语料 native 腿写后当前版本 `db.2.gbf`）。

## 样本库

- 产生方式：`docs/programdb/tools/run-ls1-d4-bytecompare.ps1`（`-Corpus 'C:\Program Files\Notepad++\notepad++.exe'`、`-Workload MemD4Workload.java`、`-WorkDir build\ls1-d4-bytecompare-npp-c2g`、`-EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp-c2g`），开关关腿 `nativeMem=false`、开关开腿 `nativeMem=true`（+ 运行前提 `nativeTable=true`）；C2g（DA188）后两腿均跑完整负载（split/join、FileBytes-backed `putBytes` 64B@+20、`createUninitializedBlock("d4_gap", 0x800)`）。
- 本证据取 **native 腿**（开关 true，Rust/内核写路径）当前版本产物：
  `build\ls1-d4-bytecompare-npp-c2g\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf`
  20267008 B，sha256 `0E3B2E2FF3B959C029821B37EA3B8775E10395976B20F58D40F399C3BF7FD055`，fnv `d35be55e7823f25a`。
- `db.1.gbf`（写前，8 行 Memory Blocks）与 `db.2.gbf`（写后，9 行）同库两版本；Ghidra `Database` 打开当前版本（db.2）。
- 与旧样本 `../nojvm-postwrite-npp/`（C2g 前、`MemD4ReducedWorkload.java`、db.2 20283392 B、Memory Blocks 16 / Sub 16）不同：C2g 前那次导入把每个 PE 节块拆成两块（db.1 15 行 / db.2 16 行），C2g 后导入为干净单节块（db.1 8 行 / db.2 9 行）。旧目录保留作为该阶段记录。

## 结果：Java oracle（TableDigest）= Rust dbdump --verify

`verify-nojvm-read.ps1`（`-ReadOnly`）同库对拍，exit **0**，`RESULT: PASS`：

```
ORACLE db=db.2.gbf bytes=20267008 fnv=d35be55e7823f25a sha256=0E3B2E2FF3B959C029821B37EA3B8775E10395976B20F58D40F399C3BF7FD055
DIGEST Memory Blocks count=9 keyfnv=1d9a261caa258a28 bodyfnv=974cda41c694a912
DIGEST Sub Memory Blocks count=16 keyfnv=aee6a67eaf4c1a08 bodyfnv=a3f8287821f21824
DIGEST File Bytes count=1 keyfnv=a8c7f832281a39c5 bodyfnv=e0203eb8eeb655fd
VERIFY Memory Blocks PASS count=9
VERIFY Sub Memory Blocks PASS count=16
VERIFY File Bytes PASS count=1
RESULT: PASS
```

- 证据：`oracle.txt`、`verify.txt`（db/sha256/命令/exit + stdout/stderr + headless 日志）；dbdump = `native\ghidra-native\build\rust-target\release\dbdump.exe`（559104 B）。
- 实测踩坑（旧目录 `../nojvm-postwrite-npp/db1-previous-version/` 记录）：verify 的 Java oracle 总是反映当前版本；对 `db.1.gbf` 旧版本验证会 FAIL（count oracle=16 reader=15）。本证据只验证当前版本 `db.2.gbf`。

## 命令

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-nojvm-read.ps1 `
  -Database build\ls1-d4-bytecompare-npp-c2g\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf `
  -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" `
  -Project build\ls1-d4-bytecompare-npp-c2g\true\project -ProjectName d4proj `
  -Program notepad++.exe -ReadOnly `
  -Evidence docs\programdb\evidence\rust-core\c3\nojvm-postwrite-npp-c2g `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
```

## 证据索引

- `oracle.txt`（Java oracle 三表 DIGEST + 同库 provenance 首行）
- `verify.txt`（命令/exit + stdout/stderr + headless 日志）
- 本 README
