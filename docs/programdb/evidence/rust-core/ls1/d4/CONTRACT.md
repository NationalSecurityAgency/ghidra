# LS-1 D4 文件字节级证据（CONTRACT）

- 归属：收口单 `docs/programdb/design/t1-ls1-closeout-spec.md` §2 D4 / §3 C3。
- 状态：**部分（进行中）**——cmd.exe 构造语料的全库 `.gbf`/`.prp` 逐字节对拍已跑出并完成差异归因；第二语料、真库 `dbdump --verify`（U1–U5/U7）、U5 R8 未完成；最终对拍对象须待 C2（Q1 裁决）定形后重跑。

## 工具

- `docs/programdb/tools/MemD4Workload.java`：工作负载（split/join 内存块；FileBytes-backed block 分层 putBytes 64B@+20；`createUninitializedBlock(blocks=10, bytesChanged=64, fileBytes=true)`）。
- `docs/programdb/tools/run-ls1-d4-bytecompare.ps1`：两腿导入 `cmd.exe` 并执行工作负载（仅 `-Dghidra.db.nativeMem.enabled=false|true` 不同），比较全部文件字节；`normalization: none`；DIFF 退出码 1。
- `docs/programdb/tools/ls1-d4-byte-ranges.ps1`：差异字节范围。
- `docs/programdb/tools/ls1-d4-mask-check.ps1`：逐表 raw 行体差异偏移分类，产出 `mask-check.txt`。

## 结果 1：全库逐字节对拍（cmd.exe 语料）

`full-db-bytecompare/bytecompare.txt`：`RESULT: DIFF identical=5 differing=5`。

- 相同：`d4proj.gpr`（0 B）、`d4proj.rep/project.prp`（164 B，sha 5702C25D…）、`user/~index.dat`、`versioned/~index.bak`、`versioned/~index.dat`（各 63 B，sha AFED071B…）。
- 不同（两腿字节数相等）：
  - `idata/~index.bak`、`~index.dat` 109 B，首差 0x27——程序 id（两腿不同）；
  - `idata/00/~00000000.db/db.1.gbf` 2457600 B、`db.2.gbf` 2473984 B，首差 0x8——`LocalBufferFile.java:899-901` 写在 magic 后的随机 fileId；
  - `idata/00/00000000.prp` 495 B，首差 0xfe——日期文本。
- `full-db-bytecompare/repeat/bytecompare.txt`（另一工作目录重跑）：同样 `DIFF identical=5 differing=5`；sha 与首跑不同、首差字节位置不同（如 java=0xca/native=0x26），说明差异来自墙钟/随机，非开关引入。

## 结果 2：dbdump --digest 摘要（`digestcompare.txt`）

101 表：94 表 SAME（含 memory 域 `Memory Blocks`(9)、`Sub Memory Blocks`(10)、`File Bytes`(1)、`Instructions`(0)、`Data`(3005)、`Comments`(1022)、`Program`(7)、`ADDRESS MAP`(2)、`Symbols`(1116) 等）；7 表 DIFF：`Comment History`(1022)、`Label History`(1122)、`Composite Data Types`(50)、`Enumeration Data Types`(3)、`Data Type Archive IDs`(1)、`Property Table`(24 行中 1 行)、`Metadata`(43 行中 1 行)。

## 结果 3：raw 行体差异归因（`mask-check.txt`）

| 表 | rows | diffRows | diffByteOffsets | tail8Only | 归因 |
|---|---|---|---|---|---|
| Comment History | 1022 | 1022 | [36,37] | true | 行体末尾 8 字节时间戳 |
| Label History | 1122 | 1122 | [34..76] | true | 行体末尾 8 字节时间戳 |
| Composite Data Types | 50 | 50 | [43..106]（含 49/95/103 缺口） | false | created / lastModified 两个 8 字节 time 字段 |
| Enumeration Data Types | 3 | 3 | [36..65] | false | col6/col7 墙钟（Source Sync Time / Last Change Time） |
| Data Type Archive IDs | 1 | 1 | [15,16] | true | 末尾 8 字节时间戳 |
| Property Table | 24 | 1 | [11..16] | true | 仅 `Program Information.Date Created`：`1797352627389` vs `1797352595231` |
| Metadata | 43 | 1 | [35,37,38] | false | 仅 key=20 `Date Created`：`Wed Dec 16 01:37:07 JST 2026` vs `Wed Dec 16 01:36:35 JST 2026` |

结论：所有差异落在墙钟时间戳、随机 fileId、程序 id、日期文本字段；内存域及数据域语义摘要一致。

## 与既有裁定的口径冲突（待 owner 裁定）

- DA27（`docs/programdb/design/l0-buffer-layer-design.md:119`、`L0-STEP3-E2E.md:80-84`）：整文件 sha 相等永久废弃，不作门禁（fileId 随机等）。
- 收口单 §4.2 第 4 条写「两语料全库 `.gbf`/`.prp` 逐字节对拍」，原样逐字节在实测中不可能相等。
- 建议口径：掩码墙钟 / 随机 fileId / 程序 id / 日期文本后逐字节比较（LS-5b 已有掩码归因先例），或按 DA27 改判为「语义摘要 + 已知非确定字段掩码」；须 owner 裁定。

## 未完成

- 第二语料全库逐字节对拍（当前仅 cmd.exe 构造语料）。
- 真库 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1` 覆盖 U1–U5/U7（现仅 `realdb/{java,native}/dbdump-identity-list.txt`；shell32 基线库 java 35028992 B / native 36667392 B，sha 不同）。
- U5 R8 未产出。
- 最终对拍须在 C2（Q1）定形后重跑（收口单 §3 C3 依赖）。
