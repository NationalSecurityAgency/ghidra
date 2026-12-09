# `LS-4` M1 索引表（原始键）读取等价证据 — npp 基线库（oracle 已绑定库指纹）

口径：内核 `dbdump --verify` 从**同一个库文件**读出的索引键摘要，必须与 Java `TableRawDigest.java`
从该文件读出的摘要逐字节一致。本轮的 oracle 首行记下库的身份（`bytes` + 全文件 FNV-1a 64 +
SHA256），`dbdump --verify` 在比对摘要之前先核对它 —— 拿另一份库来核这份 oracle 会被直接拒绝，
而不是产出看着像「读错了行」的 `FAIL`。

## 输入

| 项 | 值 |
| --- | --- |
| 语料 | `notepad++.exe`（8,546,288 B，L2 基线 pair 的 Java 引擎库） |
| 数据库 | `build/l2-baseline/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf` |
| 库 SHA256 | `A432278C8E74B93C146DC91F552324ED03AB2DB7CA90AEB3A6F31E8E09A8A4EF` |
| 库指纹 | `bytes=19922944`、`fnv=f6c7a05c990238c5` |
| 表总数 | 100（`dbdump --list`），其中索引 backing table 46 张 |
| 非空索引表 | 34（`count=0` 的 12 张按既有规则不是证据，脚本丢弃并记入 `verify.txt`） |

## 结果

`RESULT: PASS`，`exit: 0`，34 张非空索引表全 PASS，**90,007 个索引键逐字节一致**，
体摘要全部等于空体 FNV 基值（`cbf29ce484222325`，索引表无列）。

| 键族 | 表 | 行数 |
| --- | --- | --- |
| `0x00` `ByteField` 原始键 | `Categories#1` | 2 |
| `0x33` `IndexField(Long,Long)` 16 B 定长 | `Symbols#0/#1/#2`（各 11,484）、`#5` 3,136、`#6` 11,463、`Symbols#9` 7、`#10` 624、`#14` 624、`Label History#0` 11,495、`Comment History#0` 4,399、`Relocations#0` 13,234、`Range Map - SCOPE ADDRESSES#1` 8,351、`BigRefList_20000000003fcfa0#0` 1,707、`Parent/Child Relationships0#0/#1` 各 9、`Component Data Types#0` 197、`Composite Data Types#3/#8` 各 26、`DT_PARENT_CHILD#0/#1` 各 59、`Fragment Table0#0` 9、`Pointers#1` 3、`Range Map - Fragment Addresses0#1` 10、`Range Map - AddressSet - CodeMap#1` 1、`Module Table0#0` 1、`Trees#0` 1、`Arrays#3` 13 | 90,007 |
| `0x34` `IndexField(String,Long)` 变长 | `Bookmarks0#0/#1` 各 8、`Built-in datatypes#2` 17、`Enumeration Data Types#2/#5` 各 2、`Enumeration Values#2` 53 | — |

（表中行数为该表计数；`90,007` 是全部 34 表的合计。）

## 与首轮证据的关系

- 首轮：`docs/programdb/evidence/ls4-m1/20261209-rawkey-oracle/`，库 SHA256 `15B1C41A…`，oracle 无指纹。
- 2026-12-09 23:54 的 L2 基线重建把该库换成了 `A432278C…`（同语料、同长度、不同内容）。
  用首轮 oracle 核新库会得到 2 行 `FAIL`：`Composite Data Types#8`、`Enumeration Data Types#5` ——
  这两张表的键含墙钟值，两次导入之间必然不同。那是**跨库对拍**，不是读者缺陷。
- 本轮把这条规则做成工具行为（`LS-4` M1 Task 8）：oracle 记库指纹，`dbdump` 先核对再比对。

## 复现

```powershell
$repo = 'D:\prog\github\ghidra'
$tables = 'Arrays,BigRefList_20000000003fcfa0,Bookmarks0,Built-in datatypes,Categories,Comment History,' +
    'Component Data Types,Composite Data Types,DT_PARENT_CHILD,Enumeration Data Types,Enumeration Values,' +
    'Fragment Table0,Label History,Module Table0,Parent/Child Relationships0,Pointers,' +
    'Range Map - AddressSet - CodeMap,Range Map - Fragment Addresses0,Range Map - SCOPE ADDRESSES,' +
    'Relocations,Symbols,Trees'
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-rawkey-read.ps1 `
    -Database build\l2-baseline\baseline-java\project\p.rep\idata\00\~00000000.db\db.1.gbf `
    -Tables $tables -Project build\l2-baseline\baseline-java\project -Program notepad++.exe `
    -Evidence docs\programdb\evidence\ls4-m1\<新目录>
```

负向复现（应当拒绝，而不是 PASS/FAIL）：

```powershell
# 同长度、内容差一个字节的副本
Copy-Item <db> .scratch\tampered.gbf
# 翻转第 100000 字节后：
dbdump.exe .scratch\tampered.gbf --verify <本目录>\rawkey-oracle.txt
# → dbdump: oracle … was produced from a different database (19922944 bytes, …), but … is 19922944 bytes …
```

## 未覆盖

- `shell32.dll` 语料：本机尚无按 L2 pair 重生成的 shell32 基线库，未对拍；`T5` 计划里的
  `shell32` 轮待其基线库可用后补。
- 索引表由 Java 侧写入（`Table.java:117-119` 让索引 backing table 永不走原生存储），本片只证明**读**等价。
