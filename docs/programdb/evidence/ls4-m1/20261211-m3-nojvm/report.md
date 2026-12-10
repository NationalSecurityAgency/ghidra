# `LS-4` `M3` 读侧所有权：两表无 JVM 读出与 Java 逐位相同

**生成**：2026-12-11　**用途**：`LS-4` `M3` 判据「无 JVM 读库能列出 `ADDRESS MAP` / `File Bytes` 且行数与 Java 一致」；
口径裁定见 `DA108`。

## 一、做法

1. **Java oracle**（有 JVM，只读）：`analyzeHeadless.bat build\write-count-2 p -process notepad++.exe -readOnly -noanalysis
   -scriptPath Ghidra\Framework\DB\ghidra_scripts -postScript TableDigest.java "ADDRESS MAP,File Bytes"`。
   取 `DIGEST <表> count=… keyfnv=… bodyfnv=…` 三行，写入 `oracle.txt`，并在首行记库身份
   `bytes` / `fnv` / `sha256`（判据 6「证据同库」）。
2. **Rust 侧**（无 JVM）：`dbdump.exe <db.1.gbf> --verify oracle.txt`；另跑 `--tables 'ADDRESS MAP,File Bytes'`
   留逐行转储 `rows-rust.txt`（键 + 每列十六进制）。
3. 库：`build\write-count-2` 的 `notepad++.exe` 程序库（全分析导入，118 张 master 表）。

## 二、结果

    ORACLE db=db.1.gbf bytes=45023232 fnv=80baa16f6291af03 sha256=9F047CA0D352FB0285FB1C710C76E4A45F3730044075A5EE50640B81811287E2
    VERIFY ADDRESS MAP PASS count=17
    VERIFY File Bytes PASS count=1
    RESULT: PASS

- `ADDRESS MAP`：17 行（`ram` 空间 + 16 个段基址），Rust 与 Java 的 `count` / `keyfnv` / `bodyfnv` 全等。
- `File Bytes`：1 行（`notepad++.exe`，offset 0，size `0x8267F0` = 8,546,288 B，2 个平铺 + 2 个层化 buffer id），全等。
- 进程内无 JVM、无 classpath、无 Ghidra 目录布局：`dbdump` 是独立 Rust 二进制。

## 三、与 `DA107` 读数的一处口径更正（勘误）

`DA107` 记 `fileBytesCreate=22`、`fileBytesBytes=34,177,984` 时把它读成了「22 行」。以本库实测：
**落盘的 `File Bytes` 只有 1 行**，字节 8,546,288（整文件）。22 次调用（累计 34 MB ≈ 4×整文件）是导入管线内部
的多次尝试/临时库调用，只有最后一次的 1 行进了最终库。结论方向不变（写是一次性、删除零流量），
但「22 行」应读作「22 次调用、1 行落盘」。

## 四、写者盘点（所有权审计）

| 表 | 写者 | 位置 | 时机 | 运行期 |
|---|---|---|---|---|
| `ADDRESS MAP` | `AddressMapDBAdapterV1.setEntries` | `map/AddressMapDBAdapterV1.java:121-133` | `AddressMapDB.setEntries`（`:1305`）：地址空间集合重建（程序建立/空间增删） | 无 |
|  | `AddressMapDBAdapterV1.addBaseAddress` | `:142-151` | `AddressMapDB.addBaseAddress`（`:771`）：新基址 | 无 |
|  | `AddressMapDBAdapterV1` 改名/置删除标志 | `:188`、`:201-202` | 空间改名 / 标记删除 | 无 |
| `File Bytes` | `FileBytesAdapterV0.createFileBytes` | `mem/FileBytesAdapterV0.java:76-89` | loader 期（`BinaryLoader:309`、`PeLoader:183`、`MachoLoader:122`、`ElfProgramBuilder:203`、`MemoryBlockUtils:336/354`、`ProgramBuilder:1203` 等） | 无 |
|  | `FileBytesAdapterV0.deleteFileBytes` | `:135-137` | **无生产调用点**（仅适配器自身；`DA107` 计数 `delete=0` 与之相符） | 无 |
|  | `FileBytesAdapterV0.refresh` → `FileBytes.refresh` | `:100-113` | 每次打开/取 `FileBytes` 时对账 | 66 次调用、**0 次失效**（`DA107`） |

结论：两张表的写者全部在**初始化期**（程序建立 / 导入），运行期只有 `refresh` 的只读对账；
按 `DA108` 的口径，这与「读归内核」不冲突。
