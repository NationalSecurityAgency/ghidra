# T1 LS-1 C3 真库无 JVM 读取证据（CONTRACT）

依据：`docs/programdb/design/t1-ls1-closeout-spec.md` §1.2 C 类 D4、§3 C3 行、§4.1/4.2 判据、§7 复用工具；`docs/programdb/evidence/rust-core/ls1/CONTRACT.md` §4 D4/D6；`docs/programdb/evidence/rust-core/ls1/d4/CONTRACT.md`。
日期：2026-12-16（Asia/Tokyo）。状态：**C3 真库无 JVM 读取这一子项已产出**——shell32 真库上 U1/U5 相关三表经 Java oracle → Rust `dbdump --verify` 全 PASS；U7 事件表在本库不存在（见下）。全库 `.gbf`/`.prp` 逐字节对拍、U5 R8 写后读回、第二语料不在本子项范围，仍按 `ls1/d4/CONTRACT.md` 与 `ls1/CONTRACT.md` §4 D4 登记。

## 1. 选库与覆盖表

- 真库（同库对拍，oracle 与 verify 共用同一 `.gbf`）：
  `build/l2-baseline/run-20261214-124540-3408/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf`
  （shell32.dll 语料，35028992 B，108 表；`00000000.prp` 的 `NAME=shell32.dll`）。
- `dbdump --identity`：`IDENTITY basename=db.1.gbf bytes=35028992 fnv=6f9cf916bf24c0e2`；
  sha256 `81028946CE57C0C298E2660162A85E7714B3DE764881E95D24B328A17E64559C`。
- `dbdump --list`（reader=ok）：`Memory Blocks` ver=3 rows=10、`Sub Memory Blocks` ver=3 rows=11、`File Bytes` ver=0 rows=1。

| 单元 | 表（真库口径） | 读数（Java oracle = Rust reader） | 结果 |
|---|---|---:|---|
| U1（A02 块表行与列义：`row_codec_memory.rs`） | `Memory Blocks` | count=10, keyfnv=`c856ff1e1318becb`, bodyfnv=`7312b1e4a5ffd0ee` | PASS |
| U1 | `Sub Memory Blocks` | count=11, keyfnv=`6b9c05f2de07c124`, bodyfnv=`3ec05c67dd41d67b` | PASS |
| U5（A09 FileBytes 链：`File Bytes` 表 + 子块 FILE_BYTES 映射） | `File Bytes` | count=1, keyfnv=`a8c7f832281a39c5`, bodyfnv=`90ed54bf0b4dd588` | PASS |
| U7（A14/A15 事件 `GN_EV_MEM_*` 11–17） | —（无事件历史表） | 108 表中 `event` 匹配=0；只有 `Comment History`(8564)/`Label History`(37529) 历史表，属注释/标签域、非内存事件 | **该库无事件表，未覆盖（已记录）** |

说明：U5 的分层链记录（original/layered 双链）不在 `.gbf` 表内持久化，而是壳在 attach/reload 时推送的内存镜像（`u5/CONTRACT.md` §2、§6.2）；真库静态可验的 FileBytes 链面即 `File Bytes` 表行 + `Sub Memory Blocks` 的 FILE_BYTES 子段映射，本次三表同库 PASS 覆盖该面。U5 R8「写后库再无 JVM 读回」仍未产出（需先有 R5 写后样本库），不在本次范围。

## 2. 执行命令与结果

正式跑（Java `TableDigest.java` 生成 oracle → Rust `dbdump --verify`，脚本透传退出码）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/verify-nojvm-read.ps1 `
  -Database build/l2-baseline/run-20261214-124540-3408/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf `
  -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" `
  -Project build/l2-baseline/run-20261214-124540-3408/baseline-java/project `
  -ProjectName p -Program shell32.dll -ReadOnly `
  -Evidence docs/programdb/evidence/rust-core/c3/nojvm-realdb
```

读数（`nojvm-realdb/oracle.txt`、`nojvm-realdb/verify.txt`、`nojvm-realdb/commands.txt`）：

- `ORACLE db=db.1.gbf bytes=35028992 fnv=6f9cf916bf24c0e2 sha256=81028946CE57C0C298E2660162A85E7714B3DE764881E95D24B328A17E64559C`
- `VERIFY Memory Blocks PASS count=10` / `VERIFY Sub Memory Blocks PASS count=11` / `VERIFY File Bytes PASS count=1` / `RESULT: PASS`，exit **0**。
- sha256 前后不变：跑前＝跑后＝`81028946…64559C`（脚本内 `-ReadOnly` + 前后哈希守卫亦通过；独立复跑同库同 oracle 亦 exit 0）。
- headless 日志含 `Processing read-only project file: /shell32.dll` 与三条 `TableDigest.java> DIGEST …`（count/keyfnv/bodyfnv 与 Rust reader 逐项一致）。

## 3. 脚本缺陷与最小修正（仅 `docs/programdb/tools/`）

原 `verify-nojvm-read.ps1` 在真实库（非自建 `verify-nojvm` 工程）上不可用，实测两处：

1. **工程名写死**：脚本 `:47` 硬编码 `'verify-nojvm'`，而 shell32 基线工程名为 `p`（`p.gpr`/`p.rep`），原样调用会找不到工程（decision-log DA160 一节已登记此怪癖；此前 LS-5a/LS-5b 腿 D 均改走 `-Oracle` 路径绕开）。修正：新增 `-ProjectName` 参数（默认仍 `'verify-nojvm'`，向后兼容），headless 调用改用 `(Quote $ProjectName)`。
2. **DIGEST 行锚定行首**：脚本 `:62` 用 `^DIGEST ` 过滤，而本机 log4j 输出为 `INFO  TableDigest.java> DIGEST …  (TableDigest.java:83)`，原样会过滤为空并抛「produced no DIGEST line」。修正：与 `verify-rawkey-read.ps1:77-78` 同口径——先剥 `(TableDigest.java:<line>)` 后缀再取 `DIGEST …`。
3. **只读与同库守卫（新增可选）**：新增 `-ReadOnly` 开关（默认关，行为不变）透传 headless `-readOnly`，并在 Java 腿前后比较 `.gbf` sha256，变化即抛错（防「Java 存盘改库后两边 digest 测的不是同一字节」假绿），口径与 `verify-rawkey-read.ps1:53-75` 一致。本次正式跑带 `-ReadOnly`。

未改：产品 Java/Rust 语义、`.gbf` 布局、开关默认、dbdump/reader 实现。`git diff` 仅 `docs/programdb/tools/verify-nojvm-read.ps1`（+3 处）与本证据目录。

## 4. 未覆盖项

- U7 事件相关表：shell32 真库无独立事件历史表（108 表无 `event` 命名表，内存事件 11–17 是内核队列事件、非持久化表）；本库无事件可验，已如实记录，不以 `Comment/Label History` 冒充。事件序/派发的真库证据仍归 C6（D5）与 `MemoryEventDispatchNativeTest` 壳级对拍。
- U2/U3/U4 无独立持久化表：其真库面即 `Memory Blocks`/`Sub Memory Blocks` 行（地址索引、跨块读、结构计划均由这两表镜像驱动），本次三表 PASS 为其真库读取证据；结构操作/事件的写后对拍见 D1 批次 `MemoryMapStructureNativeTest`，不在本子项重复。
- U5 R8（写后样本库无 JVM 读回）、全库 `.gbf`/`.prp` 逐字节对拍、第二语料：未完成，最终对拍对象待 C2 定形后重跑（`ls1/d4/CONTRACT.md` 未完成节、收口单 §3 C3 依赖）。

## 5. 证据索引

- `docs/programdb/evidence/rust-core/c3/nojvm-realdb/oracle.txt`（Java oracle，三表 DIGEST + 同库 provenance 首行）
- `docs/programdb/evidence/rust-core/c3/nojvm-realdb/verify.txt`（db/sha256/命令/exit + stdout/stderr + headless 全日志）
- `docs/programdb/evidence/rust-core/c3/nojvm-realdb/commands.txt`（identity/list 过滤、正式命令、独立复跑）
- 本文件：`docs/programdb/evidence/rust-core/c3/CONTRACT.md`
- 工具修正：`docs/programdb/tools/verify-nojvm-read.ps1`（`-ProjectName`/`-ReadOnly`/DIGEST 剥行）

已提交 git `2bb566b3b9`（lead）；未改 `.gbf`、未翻开关默认。
