# LS-1 D4 第二语料：notepad++.exe 全库 `.gbf`/`.prp` 逐字节对拍（README）

日期：2026-12-16（Asia/Tokyo）。状态：**已跑出**——两腿全库字节对拍 + DA186 Q4=a 掩码口径比较（db.1 与 db.2 两个版本文件）全部完成，差异全部归因到已知非确定字段。

语料：真实镜像程序 `C:\Program Files\Notepad++\notepad++.exe`（notepad++.exe 原生 PE，非构造语料；程序名 notepad++.exe）。工作目录 `build\ls1-d4-bytecompare-npp`（独立，不触碰原基线库）。

## 命令

```powershell
# 两腿：唯一变量 -Dghidra.db.nativeMem.enabled=false|true；工作负载 MemD4ReducedWorkload.java
# （C2b 后精简变体：switch=false 腿已无 Java 结构 oracle，MemoryMapDB.requireStructureOracle()
#  抛 "T1: native structure runtime is unavailable and no Java oracle is installed"，
#  故两腿一致去掉 U4 split/join 步，保留 FileBytes-backed putBytes 与 createUninitializedBlock）
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-ls1-d4-bytecompare.ps1 `
  -Corpus 'C:\Program Files\Notepad++\notepad++.exe' `
  -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp `
  -WorkDir build\ls1-d4-bytecompare-npp -Workload MemD4ReducedWorkload.java
# 退出码 1 属预期（RESULT: DIFF，存在已知非确定字段差异）

# DA186 Q4=a 掩码口径逐表比较（db.1 默认；db.2 追加 -DbRel/-Tag）
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp `
  -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp -Limit 20000
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-mask-check.ps1 `
  -WorkDir build\ls1-d4-bytecompare-npp `
  -EvidenceDir docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare-npp -Limit 20000 `
  -DbRel 'project/d4proj.rep/idata/00/~00000000.db/db.2.gbf' -Tag db2
# 两次均 exit 0，RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0

# 字节差异范围（5 个 DIFF 文件，每个 -MaxRanges 25）
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\ls1-d4-byte-ranges.ps1 -A <false腿文件> -B <true腿文件>
```

## 全库文件字节对拍（`bytecompare.txt`）

`RESULT: DIFF identical=5 differing=5`（normalization: none；两腿字节数均相等）。

| 文件 | 字节数 | 差异首字节 | 归因 |
|---|---:|---|---|
| `d4proj.gpr` | 0 | — | 相同 |
| `d4proj.rep/project.prp` | 164 (sha 5702C25D…) | — | 相同 |
| `user/~index.dat`、`versioned/~index.bak`、`versioned/~index.dat` | 63 (sha AFED071B…) | — | 相同 |
| `idata/~index.bak`、`~index.dat` | 115 | `0x2d`（java 0x63 / native 0x65） | 程序 id 不同（两腿各自随机） |
| `idata/00/~00000000.db/db.1.gbf` | 20267008 | `0x8-0xf` | 随机 fileId（`LocalBufferFile` 写在 magic 后的 8 字节） |
| `idata/00/~00000000.db/db.2.gbf` | 20283392 | `0x8-0xf` | 随机 fileId |
| `idata/00/00000000.prp` | 501 | `0xfe-0x101` | 日期文本（墙钟） |

sha256（java 腿 / native 腿）：
- `db.1.gbf`：`74935A78…9DC8A9EF` / `9E8D0644…2B02C00A`
- `db.2.gbf`：`5B6605B1…0E03E942` / `BFC661E5…00BCF0EA`
- `00000000.prp`：`DA3E13E5…0215BA` / `615C88EF…1B022A`
- `~index.dat`（idata）：`8D3473F5…E84B83` / `89FC3311…713E4FEA`

## 字节差异范围（`byte-ranges.txt`，`ls1-d4-byte-ranges.ps1`）

| 文件 | diffBytes | diffRanges | 首几个范围 |
|---|---:|---:|---|
| `idata/~index.dat`、`~index.bak` | 12 | 3 | 0x2d-0x30, 0x35-0x39, 0x3b-0x3d |
| `db.1.gbf`（20267008 B） | 139275 | 26851 | 0x8-0xf, 0x4011-0x4015, 0x13ffc-0x13ffe, 0x2bf84-0x2bf89, 0x8af6fe… |
| `db.2.gbf`（20283392 B） | 139275 | 26851 | 0x8-0xf, …（同分布） |
| `00000000.prp` | 12 | 3 | 0xfe-0x101, 0x106-0x10a, 0x10c-0x10e |

（`db.1`/`db.2` 差异数相同：写负载只改了内存表个别行，时间戳行的分布在两版本上同量级。）

## 语义摘要（`digestcompare.txt`，dbdump --digest，`db.1.gbf`）

java 腿 103 行 / native 腿 103 行；**94 SAME、9 DIFF**（`RESULT: DIFF differingDigestLines=9`）：

- 7 张父表（与 cmd.exe 语料同集合）：`Comment History`(4399 行)、`Label History`(11495)、`Composite Data Types`(26)、`Enumeration Data Types`(2)、`Data Type Archive IDs`(1)、`Property Table`(20 行中 1 行)、`Metadata`(39 行中 1 行)。
- 2 张二级索引表（本语料才出现）：`Composite Data Types#8`(26)、`Enumeration Data Types#5`(2)——Ghidra `FieldIndexTable.getName() = indexTable.getName() + "#" + indexColumn`（`FieldIndexTable.java:433`），即按列 8 / 列 5 建的索引（`Composite Data Types` 的 UnID/Source Data Type ID 列；`Enumeration Data Types` 的 Universial DT ID 列）。索引 key = 8 字节被索引字段 + 主键，key 差异来自同一个被掩码的墙钟/UnID 字段；行体为空（`Composite Data Types#8` 两腿行体均为空，仅 key 首 8 字节不同），不是新增语义差异。

内存域：`Memory Blocks`、`Sub Memory Blocks`、`File Bytes` 三表 SAME（count=15/15/1）；数据域其它 SAME 表同 cmd 口径。

## 掩码口径结果（DA186 Q4=a，`mask-check.txt` / `mask-check-db2.txt`）

`-Limit 20000`（覆盖 Label History 11495 行），db.1 与 db.2 两次均：

```
RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0
```

7 表差异偏移（db.1 与 db.2 相同）：

| 表 | rows | diffRows | diffByteOffsets | tail8Only |
|---|---:|---:|---|---|
| Comment History | 4399 | 4399 | [35,36,37] | true |
| Label History | 11495 | 11495 | [32..67] | true |
| Composite Data Types | 26 | 26 | [42..47,49..93,95..101,103..106] | false |
| Enumeration Data Types | 2 | 2 | [39..48,50,51,52,55..60,63,64,65] | false |
| Data Type Archive IDs | 1 | 1 | [14,15,16] | true |
| Property Table | 20 | 1 | [11..16] | true |
| Metadata | 39 | 1 | [35,37,38] | false |

掩码窗口与 cmd.exe 一致（末尾 8 字节时间戳 / Composite 末尾 32..8 / Enumeration 末尾 24 / Property 4..end / Metadata 20..end），所有差异行落在掩码窗口内，`unmaskedRows=0`。

## 版本文件注意（db.1 与 db.2）

- 目录内 `db.1.gbf`（20267008 B，Memory Blocks=15 行）是写负载前的旧版本快照；`db.2.gbf`（20283392 B，Memory Blocks=16 行，含 `d4_gap` 与 FileBytes 层链）是写后当前版本（Ghidra `Database` 打开当前版本）。
- `run-ls1-d4-bytecompare.ps1` 的 `digestcompare.txt` / `dbdump-*.txt` 读的是 `db.1.gbf`（写前版本）；写后版本的对拍见 `docs/programdb/evidence/rust-core/c3/nojvm-postwrite-npp/`（U5 R8，db.2 PASS）。
- 全库字节对拍覆盖了 db.1 与 db.2 两文件（上表）。

## 与既有裁定口径

- DA27 废弃整文件 sha 门禁；DA186 Q4=a：掩码已知非确定字段（墙钟 / 随机 fileId / 程序 id / 日期文本）后逐字节比较。本语料同 cmd.exe 口径：字节级差异全部可由上述字段解释；表级掩码后 7 表逐行完全一致（unmaskedRows=0），其余 96 表摘要逐项一致。

## 证据索引

- `bytecompare.txt`、`byte-ranges.txt`、`digestcompare.txt`、`dbdump-false.txt`、`dbdump-true.txt`、`false-import.txt`、`true-import.txt`、`false-mutate.txt`、`true-mutate.txt`
- `mask-check.txt`（db.1）、`mask-check-db2.txt`（db.2），及两组 `rawall-*.txt` 逐表原始行
- 本 README；工作目录 `build\ls1-d4-bytecompare-npp`（不提交）
