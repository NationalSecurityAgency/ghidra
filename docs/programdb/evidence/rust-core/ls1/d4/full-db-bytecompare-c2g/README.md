# LS-1 D4 全库逐字节对拍（cmd.exe 语料，C2g 后复跑）

- 日期：2026-12-16（Asia/Tokyo）。HEAD `533b9ff22f`（工作树含 C2g 未提交改动：`MemoryMapDB.java`/`MemoryBlockDB.java`/`JavaMemBlockStructureOracle.java`/`MemBlockStructureOracle.java`；`SoftwareModeling.jar` 20:22:57 重建，`DB.jar` 19:19:09）。
- 依据：DA186 Q4=a（掩码已知非确定字段后逐字节比较）；DA188（C2g：开关关恢复产品 Java 结构路径、JOIN/split 恢复）。
- 语料：`C:\Windows\System32\cmd.exe`（构造语料，同 `../full-db-bytecompare/`）。保留旧证据 `../full-db-bytecompare/`（C5d 后、C2g 前）不动；本轮新目录。

## 命令

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-ls1-d4-bytecompare.ps1 `
  -Corpus 'C:\Windows\System32\cmd.exe' `
  -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-c2g `
  -WorkDir build\ls1-d4-bytecompare-c2g `
  -Workload MemD4Workload.java `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
# exit 1（预期：两腿内容 DIFF）
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-c2g -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-c2g
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-c2g -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-c2g `
  -DbRel 'project/d4proj.rep/idata/00/~00000000.db/db.2.gbf' -Tag db2
# db.2 digest 对拍（临时脚本 logs/c3-impl-digestcompare-db2.ps1）：
powershell -NoProfile -ExecutionPolicy Bypass -File logs\c3-impl-digestcompare-db2.ps1 `
  -WorkDir build\ls1-d4-bytecompare-c2g -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-c2g `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
```

## 两腿与开关前提

- 开关关腿 `GHIDRA_JAVA_OPTIONS = <common> -Dghidra.db.nativeMem.enabled=false`；开关开腿 `<common> -Dghidra.db.nativeMem.enabled=true -Dghidra.db.nativeTable.enabled=true`。
- C2b/C2g 后开关开腿是纯内核内存路径，需要原生表投影（`NativeTableStorage` 要求 `nativeBufferMgr+nativeManaged+nativeTable` 三开关同开，`ghidra.db.nativeTable.enabled` 默认 false）；该参数是开关开腿的**运行前提**，不是被测量的变量。两腿差异仍只有 `nativeMem.enabled`。
- 工作负载：完整 `docs/programdb/tools/MemD4Workload.java`（C2g 后开关关恢复产品 Java 结构路径，split/join 两腿都可跑；不再使用 `MemD4ReducedWorkload`）。
- 两腿标记（`{false,true}-mutate.txt`）：`MEMD4_SWITCH nativeMem=false|true onMap=true`；`MEMD4_OP target name=.data start=140044000 size=0x1d000 fileBytes=true`；`split at=+1000 second=.data.split size=0x1c000 fileBytes=false`；`join name=.data size=0x1d000`；`putBytes bytes=64 at=+20 readback=ok`；`createUninitializedBlock d4_gap start=14006f000 size=0x800`；`MEMD4_DONE blocks=10 bytesChanged=64`；`MEMD4_FILEBYTES true`。

## 读数

### bytecompare.txt

`RESULT: DIFF identical=5 differing=5`（与旧证据同型）。

- IDENTICAL（5）：`d4proj.gpr`（0 B，sha E3B0C442…）、`d4proj.rep\project.prp`（164 B，sha 5702C25D…）、`user\~index.dat`、`versioned\~index.bak`、`versioned\~index.dat`（各 63 B，sha AFED071B…）。
- DIFF（5，两腿字节数相等）：`idata\~index.bak`/`~index.dat` 109 B firstDiff 0x27（程序 id，java 0x64/native 0x66）；`db.1.gbf` 2457600 B（sha java `5AEB0E11…` / native `6531C35F…`）firstDiff 0x8（随机 fileId）；`db.2.gbf` 2473984 B（sha java `7505251A…` / native `E4A53CE9…`）firstDiff 0x8；`idata\00\00000000.prp` 495 B firstDiff 0xfe（日期文本）。

### digestcompare（db.1 写前版本；`digestcompare.txt`）

101 行/腿：92 SAME、9 DIFF（`RESULT: DIFF differingDigestLines=9`，旧证据 9 DIFF 表集相同）：`Comment History`(1022)、`Label History`(1122)、`Composite Data Types`(50)、`Composite Data Types#8`(50, keyfnv 随索引 key 中随机/程序 id 变化，bodyfnv 恒 `cbf29ce4…`)、`Enumeration Data Types`(3)、`Enumeration Data Types#5`(3)、`Data Type Archive IDs`(1)、`Property Table`(24)、`Metadata`(43)。差异仍全在墙钟/随机 fileId/程序 id/日期文本口径内。

### digestcompare-db2.txt（db.2 当前版本）

98 行/腿：89 SAME、9 DIFF——同一 9 张表（Comment/Label History、Composite/Enumeration Data Types 及其 `#8`/`#5` 索引表、Data Type Archive IDs、Property Table、Metadata）。`RESULT: DIFF differingDigestLines=9`（工具写入，`logs/c3-impl-digestcompare-db2.ps1`；仅比较 `--digest` 行，非产品判据）。

### mask-check（DA186 Q4=a）

- `mask-check.txt`（db.1）与 `mask-check-db2.txt`（db.2）：**均 `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`**；7 表差异偏移全在掩码窗口内（Comment History [35,36,37]、Label History 等同上轮口径），未掩码行 0、行长度差异 0。

## 与旧证据的关系

旧 `../full-db-bytecompare/` 是 C5d 落地后（ABI 0x0001_0006）第一次跑；本轮是 C2g 后重跑，两腿均使用完整负载，读数同型（identical=5/differing=5、digest 9 DIFF、db.1/db.2 掩码 PASS），未改原目录。
