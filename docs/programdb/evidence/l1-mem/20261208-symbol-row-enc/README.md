# 符号表稀疏列的逐列对照（2026-12-08 03:00）

目的：`Symbols` 的摘要与 Java 不同，先拿到两边「同一行、同一列」的样子再决定改哪边。

## 素材

全分析 `notepad++.exe` 工程 `build\l1-table-report\proj-6cf99d0a`（`l1tables`），
程序库 `idata\00\~00000000.db\db.N.gbf`（**每次用 Java 打开再关闭都会滚动版本号**，取编号最大的那个）。

## 命令

```powershell
# Java 侧：这一行 Java 解码出来是什么
Ghidra\RuntimeScripts\support\analyzeHeadless.bat build\l1-table-report\proj-6cf99d0a l1tables `
  -process notepad++.exe -noanalysis -scriptPath Ghidra\Framework\DB\ghidra_scripts `
  -postScript SymbolRowDump.java Symbols 6

# Rust 侧（无 JVM）：同一行在库里是什么样
native\ghidra-native\target\release\dbdump.exe <db.N.gbf> --raw Symbols --limit 6
native\ghidra-native\target\release\dbdump.exe <db.N.gbf> --tables Symbols
native\ghidra-native\target\release\dbdump.exe <db.N.gbf> --digest Symbols
```

## 结论

- Java 报 `SCHEMA Symbols cols=15 sparse=5,6,7,8,9,10,11,12,13,14`；master 里该表的
  `fields` 是 `4,3,3,0,0,3,3,3,2,4,4,4,4,2,3,255,1,5,6,7,8,9,10,11,12,13,14` ——
  `255` 后面第一个 `1` 是**扩展类型**（`Schema.SPARSE_FIELD_LIST_EXTENSION`），不是列号。
- 行体规则：先按列序写非稀疏列的值（定长写定长、变长写「4 字节长度 + 字节」），
  再写 1 字节「有值稀疏列个数」，再按列号升序写 `(列号, 值)`。
- **行里没写的固定宽度稀疏列，Java 报该字段的零值**（`c7=0000000000000000`、`c13=00000000`），
  变长类型仍报 null（`c9..c12=null`）。读取器原来把这两种情况都报成「无值」。
- 修好这两点后 `Symbols` 的 `keyfnv`/`bodyfnv` 与 Java 逐位相同
  （`4286ccb8672be8e6` / `e0d744d178eaeea8`）。