# LS-4 盘点残留 A18：4 张 0x04 非长键表原始 key/body 逐字节对拍 — baseline 库（shell32）

口径：内核 `dbdump --verify` 从**同一个库文件**读出的 4 张 `0x04`（StringField 键）表摘要，必须与
Java `TableRawRowDigest.java` 从该文件读出的摘要逐字节一致。本轮 oracle 首行记库身份（`bytes` +
全文件 FNV-1a 64 + SHA256），`dbdump --verify` 先核对指纹再比对摘要。

## 背景：oracle 修正

`TableRawRowDigest.java` 原先对所有非 Long 键用 `Field.getBinaryData()` 直取字节。对 StringField 键，
`getBinaryData()` 返回**不带长度前缀**的 UTF-8 字节（`StringField.java:175-177`），而 Rust
`native_reader.rs` 的 `digest()`（:443-467）对非长键哈希 `rows_raw` 的**落盘键字节**——对 StringField
是 BE4 长度前缀 + UTF-8（`StringField.write`，`StringField.java:108-114`）。因此 0x04 四表必然对不上，
本轮把 oracle 改为：StringField 键按「BE4 长度（null 为 -1）+ UTF-8 字节」入 hash（:59-70），
ByteField 键保持 `getBinaryData()` 原样。修复在本机回归：npp 语料 `Calling Conventions`（0x00，
3 行，键 `ff/02/03`）仍 PASS，digest 与既有 `evidence/ls5c-prereq/20261214-rawtable/npp/` 完全一致
（`keyfnv=f91a401be4107d65 bodyfnv=7eddb2c8812a9911`），见 `../npp-regression/verify.txt`、
`../npp-regression/calling-conventions-oracle.txt`。注意：baseline 的 shell32 库中
`Calling Conventions` 0 行、无构建行，回归用的是 ls5c-prereq 的 npp 副本库（同一 oracle、同一代码）。

## 输入

| 项 | 值 |
| --- | --- |
| 语料 | `shell32.dll`（L2 基线 pair 的 Java 引擎库） |
| 数据库 | `build/l2-baseline/run-20261214-124540-3408/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf` |
| 库 SHA256 | `81028946CE57C0C298E2660162A85E7714B3DE764881E95D24B328A17E64559C` |
| 库指纹 | `bytes=35028992`、`fnv=6f9cf916bf24c0e2` |
| 表总数 | 108（`dbdump --list`） |
| 目标表 | `Program`（key=0x04，7 行）、`DataTypeManager`（0x04，10 行）、`Properties`（0x04，0 行）、`Property Table`（0x04，24 行） |

## 结果

`RESULT: PASS`，`exit: 0`，非空 3 张 0x04 表全 PASS，41 行逐字节一致，总 keyfnv/bodyfnv 四元组：

| 表 | 行数 | keyfnv | bodyfnv |
| --- | --- | --- | --- |
| `Program` | 7 | `dfd6f4364d2c9679` | `7945f7cfa9a4b438` |
| `DataTypeManager` | 10 | `98a4204ebd0746b7` | `d9713395c212fdcb` |
| `Property Table` | 24 | `fa7f0bc0fdc8d506` | `37566088b9f5563c` |

`Properties`（0 行）按既有规则被丢弃，不构成正证据：其 count=0 digest 两侧均为 FNV 基值
（`cbf29ce484222325`），只能说明两侧都看到空表。报告如实记为「Properties 无行，
无法构成正证据；其余 3 张非空 0x04 表 PASS」，不伪造。

## 复现

```powershell
$repo = 'D:\prog\github\ghidra'
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-rawkey-read.ps1 `
    -Database 'build\l2-baseline\run-20261214-124540-3408\baseline-java\project\p.rep\idata\00\~00000000.db\db.1.gbf' `
    -Tables 'Program,DataTypeManager,Properties,Property Table' `
    -Project 'build\l2-baseline\run-20261214-124540-3408\baseline-java\project' -Program 'shell32.dll' `
    -TableScript 'TableRawRowDigest.java' -OracleName 'rawtable-oracle.txt' `
    -Evidence 'docs\programdb\evidence\ls4-a18\20261215-rawtable'
```

## 未覆盖 / 剩余限制

- `Properties` 0 行，无正证据（见上）。
- 本轮只对同一库文件的 Java/Rust 读等价成立；不证明写侧、不改 .gbf 布局、不翻开关默认。
- `0x05`（BinaryField 键）仍拒开（契约 §10.1 第 5 条），不在本轮范围。
