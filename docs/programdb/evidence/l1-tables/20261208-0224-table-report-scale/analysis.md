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
| `Symbols`（稀疏） | 27,044 | `4286ccb8672be8e6` / **`e0d744d178eaeea8`** | `4286ccb8672be8e6` / **`388c49e307c03133`** ✘ |

- **行数**：57 张 long-key 表全部一致（`768,624` 行，见 `dbdump-list.txt` 与 `tables.json` 的逐表比对）。
- **内容**：9 张表（含 363,996 行的 `Instructions`、128,286 行的 `FROM REFS`）摘要逐位相同。
- **`Symbols`**：行数与 key 摘要相同，**body 摘要不同** —— 稀疏列的取值编码还没对上
  （见 §3）。这是目前唯一的缺口，而且正好落在下一片 `LS-3` 的第一张表上。

## 3. 稀疏列（本轮新发现，需要写进契约）

- master 表里 `Symbols` 的 `fields` 是
  `4,3,3,0,0,3,3,3,2,4,4,4,4,2,3,255,1,5,6,7,8,9,10,11,12,13,14`：
  先 15 个**全部列的**类型码，`255`（`Schema.FIELD_EXTENSION_INDICATOR`）之后是 **11 个稀疏列号**
  （注意列 1 `Address` 也在里面，与 `SymbolDatabaseAdapterV6.java:48-58` 的列号常量不冲突）。
- 结论：**列的编码类型是齐全的**（稀疏列也有类型码，按列号可取），因此「无 JVM 读稀疏表」
  在原理上是可行的；但每行里稀疏列**只写有值的那些**（`db/DBRecordCodec.java:28-31` 描述的顺序是
  「先非稀疏列，再稀疏列个数与按列号升序的条目」），而 Java 侧 `getBinaryData(i)` 对空稀疏列
  返回的是**该字段的零值/null 形态**，不是「缺失」。两边语义不同，摘要因此不同。
- 顺带确认了两件事：①master 表里同名条目会重复（`Symbols` 出现 9 次 = 1 张表 + 8 个二级索引），
  索引表的键类型是 `51`/`52`（`db.IndexField` 之类），读取器正确地判为 `unsupported`；
  ②61 张 `unsupported` 里绝大部分就是这些索引表，不是数据表。

## 4. 判读

1. 读取器**能**在没有 JVM 的进程里走完真实工程的全部数据表（57/57 行数一致），
   118 张表的目录枚举 1.0 s，`Instructions` 36 万行走完也是秒级。
2. 内容层面已经拿到 9 张表的逐位证明；剩余差异集中在**稀疏列的编码约定**，
   属于 `LS-3` `M1` 必须先钉死的一条（`Symbols` 的 27,044 行必须能逐列对上，才谈得上符号域）。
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
