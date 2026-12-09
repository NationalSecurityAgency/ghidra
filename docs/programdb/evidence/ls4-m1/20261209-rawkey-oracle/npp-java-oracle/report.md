# LS-4 M1 索引表（原始键）读取等价证据 — npp 基线库

口径：内核 `dbdump --verify` 读出的索引键摘要，必须与 Java `TableRawDigest.java` 从同一份
数据库读出的索引键摘要逐字节一致；两侧读的是同一个文件（Java 一侧 `-readOnly`，前后 SHA256
核对未变）。

## 输入

| 项 | 值 |
| --- | --- |
| 语料 | `notepad++.exe`（8,546,288 字节，L2 基线 pair 的 Java 引擎库） |
| 数据库 | `build/l2-baseline/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf` |
| 库 SHA256 | `15B1C41AD0F7313FA3AD9CFADFD54632485D405A30BC6B825232BBDAE687CEB2`（Java 跑前跑后一致） |
| 表总数 | 100（`dbdump --list`），其中索引 backing table 46 张 |
| 判定工具 | `native/ghidra-native/target/release/dbdump.exe --verify` |
| 复现 | `docs/programdb/tools/verify-rawkey-read.ps1 -Database <gbf> -Tables <31 个主表名> -Project <p.rep 所在目录> -Program notepad++.exe -Evidence <目录>` |

## 方法与两侧口径

- Java：`Table.getIndexedColumns()` + `Table.indexIterator(column)` 取索引序记录，
  每键字节 = `DBRecord.getFieldValue(column).getBinaryData()`（索引列值）
  接 `DBRecord.getKeyField().getBinaryData()`（主键）。这正是 `db.IndexField` 的键布局，
  也是 backing table 页上的键字节。
  - 不走 `Table.indexKeyIterator()`：它转发到 `IndexTable.keyIterator()`，返回**主键**（实测 8 字节）；
  - 不走 `IndexTable.indexIterator()`：它返回**索引列值**（非复合键）。
- 内核：`dbdump --verify` 对 `reader_can_open()` 为真的表调 `Database::digest`，
  非 long 键走 `rows_raw`（原始页键字节）、`keyfnv` = FNV-1a 64 over 键字节，
  `bodyfnv` = FNV 基值（索引表无列）。
- Java 一侧不写库：`analyzeHeadless -readOnly`；`verify-rawkey-read.ps1` 另做 SHA256 前后核对，
  库被改写就报错退出（这套核对是本轮加的，此前一次 Java 保存把 `db.1.gbf` 顶替成 `db.2/db.3.gbf`，
  已从 `db.3.gbf` 复原）。

## 结果

`RESULT: PASS`，34 张非空索引表全部 PASS，共 **90,007 个索引键**逐字节一致；
空表 12 张（`count=0`）被 `verify-rawkey-read.ps1` 丢弃——空表证明不了读取正确。

键族覆盖：`0x33 IndexField(Long,…)` 26 张、`0x34 IndexField(String,…)` 7 张、`0x36 IndexField(Boolean,…)` 1 张。

| 表标签 | 行数 | Java = 内核 keyfnv |
| --- | --- | --- |
| Arrays#3 | 13 | `ef9149f909d9fd24` |
| BigRefList_20000000003fcfa0#0 | 1707 | `6476220ee579ac80` |
| Bookmarks0#0 | 8 | `c788b1236380f1f` |
| Bookmarks0#1 | 8 | `4088ceb6ebd3ab85` |
| Built-in datatypes#2 | 17 | `5d8e71ff15cf2de9` |
| Categories#1 | 2 | `bdaaca7fe0b2bbcc` |
| Comment History#0 | 4399 | `fef9306c3bc31886` |
| Component Data Types#0 | 197 | `7365164963aea50b` |
| Composite Data Types#3 | 26 | `3a4d4b25507b0acf` |
| Composite Data Types#8 | 26 | `760024fe5a204b92` |
| DT_PARENT_CHILD#0 | 59 | `9159c858dc2fee7` |
| DT_PARENT_CHILD#1 | 59 | `84bfd58de6dc241e` |
| Enumeration Data Types#2 | 2 | `d4a555077e04b662` |
| Enumeration Data Types#5 | 2 | `943461ac0264f8ca` |
| Enumeration Values#2 | 53 | `50251314a7448921` |
| Fragment Table0#0 | 9 | `9d4fe87a79f529ed` |
| Label History#0 | 11495 | `9d8fb6bd98ce46a9` |
| Module Table0#0 | 1 | `7ec2224b74fe6f7e` |
| Parent/Child Relationships0#0 | 9 | `dc73158030e38ffd` |
| Parent/Child Relationships0#1 | 9 | `f93696209416d61d` |
| Pointers#1 | 3 | `eddfec4b061b0490` |
| Range Map - AddressSet - CodeMap#1 | 1 | `26e132bb073cf508` |
| Range Map - Fragment Addresses0#1 | 10 | `ad183db823075620` |
| Range Map - SCOPE ADDRESSES#1 | 8351 | `2c4e8af40f441ab` |
| Relocations#0 | 13234 | `28b61b734d36fe2d` |
| Symbols#0 | 11484 | `ce731588b80d34f9` |
| Symbols#1 | 11484 | `be5e3d9ba4d74612` |
| Symbols#2 | 11484 | `f39bea15ac90a30d` |
| Symbols#5 | 3136 | `5e2c3efeae034419` |
| Symbols#6 | 11463 | `29e2abb421e1898b` |
| Symbols#9 | 7 | `c9feab7264f3e9a5` |
| Symbols#10 | 624 | `d3fb595156fd05da` |
| Symbols#14 | 624 | `695b62b170c7a668` |
| Trees#0 | 1 | `adbddaa227313949` |

逐表原始行见同目录 `rawkey-oracle.txt`（Java 侧）与 `verify.txt` 的 stdout 段（内核侧）。

## 覆盖与未覆盖

- 覆盖：定宽键族 `0x33`/`0x36`（`FixedKey*Node`）与变长键族 `0x34`（`VarKey*Node`），
  多叶与单叶、内部节点、空索引值（`Symbols#0` 的键只剩主键 8 字节）。
- 未覆盖：`shell32.dll` 语料（本片只跑 npp；shell32 的基线库在本机尚未按同一套 pair 重生成）；
  索引写入路径（本片只读）；`getName()` 之外的 `Range Map` 变体只按现有 31 张主表取样。
- 判定边界：本证据只说明「内核读出的键字节与 Java 一致」，不说明索引在写路径上的正确性。
## 后注（2026-12-10）

- 本文件的数字（34 表 / 90,007 键 / 全 PASS）在生成时成立：当时库 SHA256 为 `15B1C41A…`。
- 2026-12-09 23:54 的 L2 基线重建把该库换成了 `A432278C…`（同语料、同长度、不同内容）。
  用本目录的 oracle 去核新库会出现 2 行 `FAIL`（`Composite Data Types#8`、`Enumeration Data Types#5`，
  键含墙钟值）——那是跨库对拍，不是读者缺陷。本目录的 oracle 只对 `15B1C41A…` 那份文件有效。
- 自 2026-12-10 起，oracle 首行记录 `bytes`/`fnv`/`sha256`，`dbdump --verify` 先核对再比对，
  拿错库直接拒绝。新证据：`docs/programdb/evidence/ls4-m1/20261210-rawkey-oracle-provenance/`。
