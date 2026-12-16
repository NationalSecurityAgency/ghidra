# LS-1 D4 全库逐字节对拍（notepad++.exe 第二语料，C2g 后复跑）

- 日期：2026-12-16（Asia/Tokyo）。HEAD `533b9ff22f` + C2g 工作树改动（同 `../full-db-bytecompare-c2g/README.md`）。
- 依据：DA186 Q4=a（掩码已知非确定字段后逐字节比较）；DA188（C2g：开关关恢复产品 Java 结构路径、JOIN/split 恢复）。
- 语料：`C:\Program Files\Notepad++\notepad++.exe`（真实镜像语料，8546288 B；同 `../full-db-bytecompare-npp/`）。旧证据 `../full-db-bytecompare-npp/`（C2b 后、C2g 前，使用 `MemD4ReducedWorkload.java`）保留不动。

## 命令

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-ls1-d4-bytecompare.ps1 `
  -Corpus 'C:\Program Files\Notepad++\notepad++.exe' `
  -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp-c2g `
  -WorkDir build\ls1-d4-bytecompare-npp-c2g `
  -Workload MemD4Workload.java `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
# exit 1（预期：两腿内容 DIFF）
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp-c2g -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp-c2g -Limit 20000
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp-c2g -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp-c2g `
  -Limit 20000 -DbRel 'project/d4proj.rep/idata/00/~00000000.db/db.2.gbf' -Tag db2
powershell -NoProfile -ExecutionPolicy Bypass -File logs\c3-impl-digestcompare-db2.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp-c2g -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp-c2g `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
```

复跑（确定性核验）：同命令换 `-EvidenceDir .../full-db-bytecompare-npp-c2g-repeat -WorkDir build\ls1-d4-bytecompare-npp-c2g-repeat`。

## 开关前提

同 `../full-db-bytecompare-c2g/README.md`：开关关腿 `-Dghidra.db.nativeMem.enabled=false`；开关开腿 `-Dghidra.db.nativeMem.enabled=true -Dghidra.db.nativeTable.enabled=true`（C2b/C2g 后纯内核腿需要原生表投影，属运行前提非测量变量）。工作负载：完整 `docs/programdb/tools/MemD4Workload.java`（C2g 后两腿均可 split/join；旧 `MemD4ReducedWorkload.java` 仅保留于旧证据说明）。

两腿标记（`{false,true}-mutate.txt`）：`MEMD4_OP target name=.data start=140568000 size=0x17000 fileBytes=true`；`split at=+1000 second=.data.split size=0x16000 fileBytes=true`；`join name=.data size=0x17000`；`putBytes bytes=64 at=+20 readback=ok`；`createUninitializedBlock d4_gap start=14082c000 size=0x800`；`MEMD4_DONE blocks=9 bytesChanged=64`；`MEMD4_FILEBYTES true`。

## 读数

### bytecompare.txt

`RESULT: DIFF identical=5 differing=5`；两腿均跑成功（exit 1 为预期内容 DIFF）。

- IDENTICAL（5）：`d4proj.gpr`（0 B，E3B0C442…）、`d4proj.rep\project.prp`（164 B，5702C25D…）、`user\~index.dat`、`versioned\~index.bak`、`versioned\~index.dat`（各 63 B，AFED071B…）。
- DIFF（5）：`idata\~index.bak`/`~index.dat` 115 B（java `0699933B…` / native `9C77688F…`）firstDiff 0x2d（程序 id，java 0x64/native 0x66）；`idata\00\~00000000.db\db.1.gbf` javaBytes=20267008 nativeBytes=20250624 firstDiff 0x8；`db.2.gbf` javaBytes=20283392 nativeBytes=20267008 firstDiff 0x8；`idata\00\00000000.prp` 501 B firstDiff 0xfe（日期文本）。
- sha256（db.1/db.2）：java `315AF186…`/`AF30532F…`；native `3A5024DE…`/`0E3B2E2F…`。

**与旧证据/其它语料的差别（需 lead 裁定）**：本语料开关开（native）腿的 `.gbf` 字节数比开关关（java）腿**少 16384 B（4 个 4096 B 页）**，db.1 与 db.2 都少 4 页（java db.1→db.2 +4 页；native db.1→db.2 同样 +4 页）；而 cmd.exe 语料两腿相等（2457600/2473984），旧 npp 证据（reduced workload，C2g 前）两腿也相等（20267008/20283392）。复跑 `full-db-bytecompare-npp-c2g-repeat/bytecompare.txt` 得**完全相同**的尺寸（java 20267008/20283392，native 20250624/20267008）→ 差异是确定性的，不是墙钟/随机噪声。行级内容（mask-check/digest）一致；差异只在 DB 文件页分配（native 写路径少 4 页），具体成因未定位（`DB.jar` 未变，疑在 C2g `MemoryBlockDB`/`MemoryMapDB` 写路径或原生 writer 的页复用）。**未改动产品码**；由 lead 判定是否接受/是否需修。

**附带观察（行集差异，与字节数差异分开看）**：旧 npp 证据（C2b 期工作树）导入时每个 PE 节块出现两次——Memory Blocks db.1 15 行（Headers ×1、`.text`/`.rdata`/`.data`/`.pdata`/`.fptable`/`.rsrc`/`.reloc` 各 ×2）、写后 db.2 16 行（+`d4_gap`）；C2g 复跑为干净单节块，db.1 8 行、db.2 9 行、Sub Memory Blocks 15→16（两腿 digest counts 相同：8/15/1 与 9/16/1，两腿 SAME）。cmd.exe 语料 C2g 后 db.1 9 行 / db.2 10 行（与旧证据一致）。旧 U5 R8 样本 `c3/nojvm-postwrite-npp` 的 count=16 即来自该旧导入行为；C2g 后 U5 R8 复跑 `c3/nojvm-postwrite-npp-c2g` 为 9/16/1 PASS。

### digestcompare（db.1 写前版本；`digestcompare.txt`）

103 行/腿：94 SAME、9 DIFF（`RESULT: DIFF differingDigestLines=9`，与旧 npp 证据同一 9 表集）：`Comment History`(4399)、`Label History`(11495)、`Composite Data Types`(26)、`Composite Data Types#8`(26, bodyfnv `cbf29ce4…` 空)、`Enumeration Data Types`(2)、`Enumeration Data Types#5`(2, 空体)、`Data Type Archive IDs`(1)、`Property Table`(20)、`Metadata`(39)。父表 7 差异同上轮归因（墙钟/随机 fileId/程序 id/日期文本）；`#8`/`#5` 为二级索引表，key 差异源自被掩码字段，无新增语义差异。

### digestcompare-db2.txt（db.2 当前版本）

100 行/腿：91 SAME、9 DIFF——同一 9 表（Comment/Label History、Composite/Enumeration Data Types 及 `#8`/`#5`、Data Type Archive IDs、Property Table、Metadata）。

### mask-check（DA186 Q4=a）

- `mask-check.txt`（db.1，-Limit 20000，覆盖 Label History 11495 行）与 `mask-check-db2.txt`（db.2）：**均 `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`**；7 表差异偏移与上轮同型，全落在掩码窗口内。

## 证据文件

`bytecompare.txt`、`digestcompare.txt`、`digestcompare-db2.txt`、`mask-check.txt`、`mask-check-db2.txt`、`dbdump-{false,true}.txt`、`{false,true}-import.txt`、`{false,true}-mutate.txt`、`rawall[-db2]-{false,true}-*.txt`；复跑：`../full-db-bytecompare-npp-c2g-repeat/`。
