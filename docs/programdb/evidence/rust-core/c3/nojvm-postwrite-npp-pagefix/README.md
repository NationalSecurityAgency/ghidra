# U5 R8：写后样本库无 JVM 读回——npp 页差修复后复跑（README）

日期：2026-12-16（Asia/Tokyo）。状态：**PASS**（内核变长 B-tree 更新路径修复后，notepad++.exe 语料 native 腿写后当前版本 `db.2.gbf`）。

## 样本库

- 由 `docs/programdb/tools/run-ls1-d4-bytecompare.ps1` 产生（`-Corpus 'C:\Program Files\Notepad++\notepad++.exe'`、`-Workload MemD4Workload.java`、`-WorkDir build\ls1-d4-bytecompare-npp-page-diff`、`-EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\npp-page-diff`），取 **native 腿**（开关 true，Rust/内核写路径）当前版本产物：
  `build\ls1-d4-bytecompare-npp-page-diff\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf`
  20283392 B，sha256 `DBC26DA869A7FA9FDC453F77BE22AADF5AA572E763AE3F088209EBE0CC490032`。
- 与修复前 `../nojvm-postwrite-npp-c2g/`（C2g 后、修复前 native 腿 db.2 20267008 B、sha `0E3B2E2F…7FD055`）内容语义相同；修复后 native 腿 `.gbf` 尺寸与 Java 腿一致（20283392 B，见 `../ls1/d4/npp-page-diff/README.md`）。

## 命令与结果

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-nojvm-read.ps1 `
  -Database build\ls1-d4-bytecompare-npp-page-diff\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf `
  -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" `
  -Project build\ls1-d4-bytecompare-npp-page-diff\true\project -ProjectName d4proj `
  -Program notepad++.exe -ReadOnly `
  -Evidence docs\programdb\evidence\rust-core\c3\nojvm-postwrite-npp-pagefix `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
```

exit **0**，`RESULT: PASS`：

```
DIGEST Memory Blocks count=9 keyfnv=1d9a261caa258a28 bodyfnv=974cda41c694a912
DIGEST Sub Memory Blocks count=16 keyfnv=aee6a67eaf4c1a08 bodyfnv=a3f8287821f21824
DIGEST File Bytes count=1 keyfnv=a8c7f832281a39c5 bodyfnv=e0203eb8eeb655fd
```

（DIGEST 三表键/体摘要与修复前 `nojvm-postwrite-npp-c2g` 逐字相同。）

证据：`oracle.txt`、`verify.txt`、本 README。
