# `LS-4` 前置⑤证据汇总：两语料 × n≥8 双引擎 `-noanalysis` 两表摘要

**生成**：2026-12-09（`l2/mem` @ `f8d496bb73` + 本轮文档改动）　**用途**：`STAGE-INDEX.md` §3 第 5 条
「两个大语料 + n≥8 容忍口径」的满足证据；对应 `decision-log.md`「DA-待定 mem-row1」§五。

## 一、做法

- 脚本：`docs/programdb/tools/run-l2-baseline-pair.ps1`（`-SkipBuild`，每对一个独立证据目录）
- 引擎：`engine=java`（JVM + 文件存储）与 `engine=native`（Rust 存储/reader），同一语料各导入一次
- 参数：`-import -noanalysis`，取表 `-Tables 'ADDRESS MAP,File Bytes'`
- 判据：`dbdump --digest` 的 `count`/`keyfnv`/`bodyfnv` 逐表比对（FNV-1a 64，行键 8 字节 + 每列长度/值）
- 语料：`notepad++.exe` 8,546,288 B（9 对）、`shell32.dll` 8,306,176 B（8 对）

## 二、结果（17/17 PASS，语料内零方差）

| 语料 | 对数 | `verdict` | `ADDRESS MAP` | `File Bytes` |
|---|---|---|---|---|
| `notepad++.exe` | 9（`npp-n1..n9`） | **9/9 PASS** | count=3，`keyfnv`=`ee67e8796ba1298c`、`bodyfnv`=`0901aa04e9ed22ad`，Java/native 逐位相同、9 次全同 | count=1，`keyfnv`=`a8c7f832281a39c5`、`bodyfnv`=`e0203eb8eeb655fd`，Java/native 逐位相同、9 次全同 |
| `shell32.dll` | 8（`shell32-n1..n8`） | **8/8 PASS** | count=3，`keyfnv`/`bodyfnv` 与 npp **完全相同**（同一组基址条目：`ram` segment 0 / `0xFFFFFFFE` / `0x7FFFFFFE`） | count=1，`keyfnv`=`a8c7f832281a39c5`、`bodyfnv`=`90ed54bf0b4dd588`（文件名/大小不同故 body 不同） |

⇒ **容忍口径结论**：两引擎在每语料上逐位一致，且同语料 n=8/9 反复运行 **零方差**，
即该判据可以直接用作通过/失败门（不需要额外容差）。

## 三、覆盖规模（必须如实标注）

`-noanalysis` 工程里这两张表都很小：`ADDRESS MAP` **3 行**、`File Bytes` **1 行**
（整份文件一条记录，`Offset=0`、`Size`=文件长度）。所以「摘要 SAME」证明的是：

- ✅ 两表的**行编码**（`Space Name`/`Segment`/`Deleted`；`Filename`/`Offset`/`Size`/两条
  `BinaryCodedField` id 链）在 Java 与 Rust 两侧往返一致；
- ❌ **不**证明索引扫描规模或索引 backing table 的可读性（后者仍 100 % `reader=unsupported`，
  见 §四）。规模面要靠 `M1` 判据 5 的差分 trace。

## 四、同批采集的存储侧事实

| 目录 | 内容 |
|---|---|
| `npp-n9/tables.txt` | npp 工程 `dbdump --list` 全量（100 张表；`key=3` 49 张 `reader=ok`；`0x33`×37、`0x34`×8、`0x36`×1、`key=4`×4、`key=0`×1 共 51 张 `unsupported`） |
| `shell32-n1/tables.txt` | shell32 工程全量（108 张表；`key=3` 53 张 `reader=ok`；索引表 50 张 `0x33`×41/`0x34`×8/`0x36`×1，另 `key=4`×4、`key=0`×1，共 55 张 `unsupported`） |

## 五、证据目录结构（每对一致）

```
<corpus>-n<i>/
  import-java.txt     Java 引擎 headless 导入日志
  import-native.txt   native 引擎 headless 导入日志
  digest-java.txt     Java 侧两表摘要
  digest-native.txt   native 侧两表摘要
  summary.txt         逐表 verdict（SAME/MISSING/DIFF）+ 汇总行
  tables.txt          （仅 npp-n9 / shell32-n1）dbdump --list 全量
  run-<corpus>-n<i>.log（在上级目录）脚本整体输出
```

## 六、可复现命令

```powershell
$repo='D:\prog\github\ghidra-l2mem'
$script=Join-Path $repo 'docs\programdb\tools\run-l2-baseline-pair.ps1'
$base=Join-Path $repo 'docs\programdb\evidence\l2-mem\20261209-n8'
$corpora=@{
  npp     = 'docs\programdb\evidence\l2-mem\corpus\notepad++.exe'
  shell32 = 'docs\programdb\evidence\l2-mem\corpus\shell32.dll'
}
foreach($name in @('npp','shell32')){
  $corpus=Join-Path $repo $corpora[$name]
  1..8 | % { $ev=Join-Path $base ("{0}-n{1}" -f $name,$_)
             & $script -Corpus $corpus -Repo $repo -Evidence $ev -Tables 'ADDRESS MAP,File Bytes' -SkipBuild }
}
```
