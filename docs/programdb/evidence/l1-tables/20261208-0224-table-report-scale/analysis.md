# 无 JVM 读库在真实程序上的放大验证（2026-12-08 02:24 起）

目的：`M3` 的「无 JVM 可读」证据此前只在合成库（324 行）上成立。这里用一个**完整分析的
真实程序库**（45,072,384 B，118 张 master 表、768,624 行）检验同一个读取器，并把内容
（不只是行数）与 Java 侧逐表比对。

## 1. 素材与命令

- 语料 `C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B，sha256 `C52C9ED2…B3CF`），
  全分析，head `c79493e56d63cfc18a4d87bd438bc28172ff6464`（master）。
- 程序库 `build\l1-table-report\proj-6cf99d0a\l1tables.rep\idata\00\~00000000.db\db.1.gbf`
  ——**注意版本文件会滚动**：用 Java 打开再关闭后目录里只剩 `db.3.gbf`、`db.4.gbf`（各 45,072,384 B），
  本文两轮摘要（先 `db.1`、后 `db.4`）逐位相同，说明滚动只加版本不改内容。
  最终留证的命令一律用目录里**编号最大**的那个文件。
- 清单：`dbdump <db.1.gbf> --list` → `dbdump-list.txt`（118 行，用时 1.0 s）。
- 内容摘要：`dbdump <db.1.gbf> --digest <表名,表名,…>` → `dbdump-digest.txt`；
  Java 侧 `TableDigest.java`（同一工程，`-process notepad++.exe -noanalysis`）→ `java-digest.txt`。
  两边都是「每行 key 的 8 字节大端」+「每列 4 字节大端长度（-1 表示无值）+ 列值字节」的
  FNV-1a 64，因此摘要相等即表示**行集合与列内容都相同**。

## 2. 结果

| 表 | 行数 | Java keyfnv / bodyfnv | Rust keyfnv / bodyfnv |
|---|---|---|---|
| `Instructions` | 363,996 | `42d072d9402a86d4` / `f2f3f9e67b10a462` | 同左 ✔ |
| `Data` | 66,895 | `85aa053fbd02f199` / `22a384dd03190cbc` | 同左 ✔ |
| `Comments` | 8,348 | `903878bea0c8faaa` / `723d607a8a57d64d` | 同左 ✔ |
| `Function Data` | 9,423 | `85e5d615f7c91aae` / `e4d32a3c767b325d` | 同左 ✔ |
| `Memory Blocks` | 9 | `1d9a151caa256d45` / `abff020e3cfbe347` | 同左 ✔ |
| `Prototypes` | 2,238 | `ea494373dc471932` / `52f65a60c20ecbf8` | 同左 ✔ |
| `Label History` | 29,313 | `731124e2936e8927` / `fd821e35c936993c` | 同左 ✔ |
| `Relocations` | 13,234 | `d4a33e7b33752052` / `88430f44443028d6` | 同左 ✔ |
| `FROM REFS` | 128,286 | `6b35b2dad826c172` / `be2ee3ab555a5dfb` | 同左 ✔ |
| `Symbols`（稀疏） | 27,044 | `4286ccb8672be8e6` / `e0d744d178eaeea8` | 同左 ✔（修复见 §3） |

- **行数**：57 张 long-key 表全部一致（`768,624` 行，见 `dbdump-list.txt` 与 `tables.json` 的逐表比对）。
- **内容**：9 张表（含 363,996 行的 `Instructions`、128,286 行的 `FROM REFS`）摘要逐位相同。
- **`Symbols`**：初版读出的 body 摘要与 Java 不同（`388c49e307c03133` vs `e0d744d178eaeea8`），
  追查后确认是**读取器自己的两个缺陷**而不是 Java 的语义差别（见 §3）；修好后 10 张表全部一致。

## 3. 稀疏列（本轮新发现，需要写进契约）

- master 表里 `Symbols` 的 `fields` 是
  `4,3,3,0,0,3,3,3,2,4,4,4,4,2,3,255,1,5,6,7,8,9,10,11,12,13,14`，编码是三段：
  **15 个全部列的类型码** → `255`（`Schema.FIELD_EXTENSION_INDICATOR`）→ **扩展类型 `1`**
  （`Schema.SPARSE_FIELD_LIST_EXTENSION`）→ **10 个稀疏列号 `5..14`**。
  （早先以为列 1 也在稀疏列表里，正是把扩展类型字节当成了列号；`Schema.initializeFields`
  在 `db/Schema.java:236-260` 里是先读扩展类型再读扩展数据。）
- 两个读取器缺陷，都已修在 `native/ghidra-native/src/db/native_reader.rs`：
  ① `sparse_columns()` 把扩展类型字节 `1` 当成了第一个稀疏列，于是列 1 被当成稀疏列跳过、
  其后整行错位（`Symbols` 的 c1 为 null、c2 顶到了 c1 的位置）；现在按
  「`255` → 扩展类型必须 `1` → 列号列表」解析。
  ② 行里没写的固定宽度稀疏列，Java 的 `DBRecord.getBinaryData` 会报**该字段的零值**
  （1/2/4/8/10 字节），只有变长类型（String/Binary）保持 null；读取器原来把它们报成「无值」。
  现在 `decode_columns` 用 `zero_fill(类型)` 补齐，变长类型仍返回 null。
- 修好后的结果：`Symbols` 的 `keyfnv`/`bodyfnv` 与 Java **逐位相同**
  （`4286ccb8672be8e6` / `e0d744d178eaeea8`，27,044 行），10 张抽样表全部一致。
- 顺带确认了两件事：①master 表里同名条目会重复（`Symbols` 出现 9 次 = 1 张表 + 8 个二级索引），
  索引表的键类型是 `51`/`52`（`db.IndexField` 之类），读取器正确地判为 `unsupported`；
  ②61 张 `unsupported` 里绝大部分就是这些索引表，不是数据表。

## 4. 判读

1. 读取器**能**在没有 JVM 的进程里走完真实工程的全部数据表（57/57 行数一致），
   118 张表的目录枚举 1.0 s，`Instructions` 36 万行走完也是秒级。
2. 内容层面拿到 **10 张表的逐位证明**（含稀疏表 `Symbols` 的 27,044 行）。曾经出现的
   「`Symbols` 摘要不同」已查明是读取器自己的两个缺陷（扩展类型字节被当成列号；
   未给空稀疏列补零值），不是 Java 的语义差别——`LS-3` `M1` 的第 0 项因此有了确定答案：
   稀疏列的线上规则是「没写的固定宽度列 = 该字段零值，变长列为 null」。
3. `dbdump --digest` 与 `TableDigest.java` 这一对工具是可复用的：以后每一片的 `M3` 出口证据
   都可以用「同一工程、两边摘要相同」来表达，不必再导出几十万行文本。

## 5. 复现

```powershell
# Rust 侧（无 JVM）
native\ghidra-native\target\release\dbdump.exe `
  build\l1-table-report\proj-6cf99d0a\l1tables.rep\idata\00\~00000000.db\db.1.gbf `
  --list > dbdump-list.txt
native\ghidra-native\target\release\dbdump.exe <同一个 db.1.gbf> `
  --digest 'Instructions,Data,Comments,Symbols' > dbdump-digest.txt

# Java 侧（同一工程，不重新分析）
Ghidra\RuntimeScripts\support\analyzeHeadless.bat `
  build\l1-table-report\proj-6cf99d0a l1tables -process notepad++.exe -noanalysis `
  -scriptPath Ghidra\Framework\DB\ghidra_scripts `
  -postScript TableDigest.java '"Instructions,Data,Comments,Symbols"'
```

注意：表名里有空格，`analyzeHeadless` 会拆命令行，所以传参时必须整体加引号并用逗号分隔。
