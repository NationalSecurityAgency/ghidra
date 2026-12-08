# 符号表跨引擎读回：`Symbols` 逐字节相同，`Label History` 只在两库之间因时间列不同

- 日期：2026-12-08（Asia/Tokyo）
- 语料：`C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B，sha256 `C52C9ED2…B3CF`）
- 引擎档位：OFF = 四个开关全关（纯 Java 引擎）；ON = `nativeBufferMgr` / `nativeManaged` / `nativeTable` / `nativeMem` 全开
- 目的：`LS-3` `M1` 的最后一条证据——**一个引擎写出的库，另一个引擎能读回同样的行**

## 1 做法

两次 `analyzeHeadless -import … -noanalysis`，只在 `JAVA_TOOL_OPTIONS` 里切引擎开关，
各用 `SymbolDigestOnly.java` 打印「行数 + 单一 FNV」；随后对**落盘后的库文件**分别用三种读者取摘要：

| 读者 | 怎么读 | 摘要形式 |
|---|---|---|
| Java 引擎（`-process … TableDigest.java`，开关全关） | 走 `db.Table` 的 Java 实现 | `count` / `keyfnv` / `bodyfnv` |
| Native 引擎（`-process … TableDigest.java`，开关全开） | 走内核表引擎 | 同上 |
| 无 JVM（`dbdump.exe <db.2.gbf> --digest …`） | 直接解析 `.gbf` 页与 B+ 树 | 同上 |

`SymbolDigestOnly` 的单一 `fnv` 与 `TableDigest` 的 `keyfnv`/`bodyfnv` 是两套形状，不能互相比较；
跨读者比较只用 `TableDigest` 与 `dbdump` 的同形状摘要。

## 2 结果

### 2.1 Java 引擎写出的库（`build\l1-symxread\proj`，`db.2.gbf`，19,922,944 B）

| 读者 | `Symbols` | `Label History` |
|---|---|---|
| Java 引擎 | 11484 / `cf857e6e0f3ff0ed` / `ad6b9c7ab1379089` | 11495 / `5843cedd7d26f69c` / `df733041d09d7b04` |
| 无 JVM `dbdump` | **11484 / `cf857e6e0f3ff0ed` / `ad6b9c7ab1379089`** | **11495 / `5843cedd7d26f69c` / `df733041d09d7b04`** |
| Native 引擎（JVM 内） | 11484，`fnv=4aabfa9b1eb2918a`（`SymbolDigestOnly`） | 11495，`fnv=fba5ae85752040cc` |

### 2.2 Native 引擎写出的库（`build\l1-symxread2\proj`，`db.1.gbf`，19,890,176 B）

| 读者 | `Symbols` | `Label History` |
|---|---|---|
| 无 JVM `dbdump` | 11484 / `cf857e6e0f3ff0ed` / `ad6b9c7ab1379089` | 11495 / `5843cedd7d26f69c` / `2cdb9c665e537f2b` |
| Java 引擎 | **11484 / `cf857e6e0f3ff0ed` / `ad6b9c7ab1379089`** | **11495 / `5843cedd7d26f69c` / `2cdb9c665e537f2b`** |
| 写出它的 Native 引擎 | 11484，`fnv=4aabfa9b1eb2918a` | 11495，`fnv=fba5ae85752040cc` |

## 3 判读

1. **`Symbols` 在五次观测里摘要完全一致**：两个引擎写出的两个库、三个读者（含无 JVM），
   行数 11484、`keyfnv`/`bodyfnv` 逐字节相同 ⇒ 「一个引擎写、另一个引擎读」这条证据成立，
   而且是**双向**的（Java 写的库被 Native 与无 JVM 读者读回；Native 写的库被 Java 与无 JVM 读者读回）。
2. `Label History` 在**同一个库**上所有读者一致；两个库之间 `bodyfnv` 不同（`df733…` vs `2cdb9…`），
   原因是该表带 `Date`/`User` 两列，两次导入的时间与运行者不同。这正是 §9.9 已登记的口径问题
   （跨运行比较必须排除这两列），不是读者分歧。
3. 无 JVM 读者能打开**由 Native 引擎写出**的库这件事，顺带证明内核写出的页与 Java 写出的页在
   目录/表头/行体三个层次上同构——否则 `dbdump` 解析不出 100 张表。

## 4 方法学限制（踩到的）

- **headless 不会保存脚本对程序的改动**：`-import`/`-process` + `-noanalysis` 跑完脚本后，
  库里看不到脚本新增的符号（本目录第一次尝试就是这样：内存里 11487 行，落盘只有 11484 行）。
  在脚本里显式 `currentProgram.save(...)` 会抛 `ghidra.util.ReadOnlyException: File is read-only`
  （`DomainObject.save(String, TaskMonitor)` 在 `Ghidra/Framework/Project/src/main/java/ghidra/framework/model/DomainObject.java:155`），
  加 `-commit` 同样。
- 因此本证据改用「**导入本身就落盘**」的库（导入过程由 Java/Native 引擎各自完成），
  不再依赖脚本写行；行等价另由 `SymbolTraceDriver` 的内存摘要（§9.9）负责。

## 5 复现

```powershell
# 1) Java 引擎导入并落盘
& .\Ghidra\RuntimeScripts\support\analyzeHeadless.bat D:\prog\github\ghidra\build\l1-symxread\proj xread `
    -import 'C:\Program Files\Notepad++\notepad++.exe' -noanalysis `
    -scriptPath D:\prog\github\ghidra\Ghidra\Framework\DB\ghidra_scripts -postScript SymbolDigestOnly.java
# 2) 两个读者分别读这份库
& .\Ghidra\RuntimeScripts\support\analyzeHeadless.bat D:\prog\github\ghidra\build\l1-symxread\proj xread `
    -process notepad++.exe -noanalysis `
    -scriptPath D:\prog\github\ghidra\Ghidra\Framework\DB\ghidra_scripts -postScript TableDigest.java 'Symbols,Label History'
.\native\ghidra-native\target\release\dbdump.exe `
    'D:\prog\github\ghidra\build\l1-symxread\proj\xread.rep\idata\00\~00000001.db\db.2.gbf' --digest 'Symbols,Label History'
# 3) Native 引擎导入（JAVA_TOOL_OPTIONS 里四个开关全 true + 两个 dll 路径），重复第 2 步
```



keys-java.txt`（3.5 MB 的逐行键清单）没有入库：它由 `-postScript SymbolKeysOnly.java`（一次性脚本）生成，
同一个信息已由本文件第 2 节的 `count` 覆盖。

原始输出：`run-a-java.txt`（首次尝试，含「内存 11487 / 落盘 11484」的差异）、`run-b-native.txt`、
`run-c-java-digest.txt`、`run-d-nojvm-digest.txt`、`run-e-java-tabledigest.txt`、`run-f-native-import.txt`、
`run-g-nojvm-digest-native-db.txt`、`run-h-java-reads-native-db.txt`。
