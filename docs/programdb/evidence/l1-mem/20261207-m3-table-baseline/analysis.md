# M3 基线：内存表的所有权在谁手里

## 这一测回答什么

`l2-slice-memory-design.md:83` 把 `M3` 写成「行所有权下行」，隐含前提是内存的三张表还在 Java 手里。这个前提**从未被测量过**——`M1`/`M1b`/`M1c`/`M2-lite` 全部测的是字节平面。所以先测，再谈要不要写代码。

## 方法

- 探针 `Ghidra/Framework/DB/ghidra_scripts/TableReport.java`（只读）：遍历程序数据库的表注册表，逐表打印版本、字段数、键类型、行数与**实际后端**。
- `DBHandle.tables`、`Table.schema`、`Table.nativeStorage`、`Schema.keyType` 都是私有字段，故探针走反射——为了观测而给产品加 API 是不划算的改动。
- 语料 `C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B，sha256 `C52C9ED2…B3CF`），`-import … -noanalysis -deleteProject`，两档只差运行时开关，其余（`nativeBufferMgr`、`nativeManaged`）两档相同。
- `on.txt` / `off.txt` 是 headless 的完整控制台输出，本文件只摘 `[TBL]` / `[TBLSUM]` 行。

## 结果

| 档位 | 表数 | 内核 | Java |
|---|---|---|---|
| `nativeTable=false` | 53 | 0 | 53 |
| `nativeTable=true` | 53 | **48** | 5 |

内存相关的三张表**已经在内核**：

```
name="File Bytes"          ver=0 fields=5 key=LongField rows=1   engine=native
name="Memory Blocks"       ver=3 fields=7 key=LongField rows=8   engine=native
name="Sub Memory Blocks"   ver=3 fields=6 key=LongField rows=15  engine=native
```

仍留在 Java 的 5 张，恰好都是非长键 schema：

```
name="Calling Conventions" ver=0 fields=1 key=ByteField   rows=0  engine=java
name="DataTypeManager"     ver=0 fields=1 key=StringField rows=10 engine=java
name="Program"             ver=0 fields=1 key=StringField rows=7  engine=java
name="Properties"          ver=0 fields=3 key=StringField rows=0  engine=java
name="Property Table"      ver=0 fields=2 key=StringField rows=20 engine=java
```

## 判读

原因是判定谓词本身，而不是漏配白名单：`NativeTableStorage.java:548-553` 的 `isWhitelisted` 只排除 `TableRecord` 自己的 schema，其余交给 `DBRecordCodec.isSupported`（长键 + 字段类型 0–7 + 稀疏列 <128）；而 `MemoryMapDBAdapterV3.java:60-71` 的两个 schema 都以 `LongField` 作键、字段是 String/Byte/Long/Int。也就是说**从白名单落地那天起，内存表就是 native 的**，与 `M1` 的开关无关。

这条结论改变了 `M3` 的内容，已记入 `l2-slice-memory-design.md` §11 与 `decision-log.md` DA75：`M3` 不是「把行搬进内核」，而是「证明行等价并收口所有权边角」。

## 复现

```powershell
$env:GHIDRA_JAVA_OPTIONS = "-Xmx4g -Dghidra.db.nativeBufferMgr.dll=<repo>\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll -Dghidra.native.kernel.dll=<同> --enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true -Dghidra.db.nativeMem.enabled=true"
Ghidra\RuntimeScripts\support\analyzeHeadless.bat D:\temp\m3report m3on -import "C:\Program Files\Notepad++\notepad++.exe" -noanalysis -scriptPath <repo>\Ghidra\Framework\DB\ghidra_scripts -postScript TableReport.java -deleteProject
```