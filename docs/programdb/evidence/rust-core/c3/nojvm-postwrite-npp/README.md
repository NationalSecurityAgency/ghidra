# U5 R8：写后样本库无 JVM 读回（README）

日期：2026-12-16（Asia/Tokyo）。状态：**PASS**（写后样本库 = LS-1 D4 第二语料 notepad++ 的 native 腿 `db.2.gbf`，真实经 C2 写路径产生）。

> C2g（DA188）后复跑：`../nojvm-postwrite-npp-c2g/`（同法在 C2g 写后样本上 PASS，Memory Blocks 9 / Sub Memory Blocks 16 / File Bytes 1）。本目录为 C2g 前（C2b 期）产物，保留；该次导入把每个 PE 节块拆成两块（db.1 15 行 / db.2 16 行，故本目录读数为 16/16），C2g 后导入恢复为干净单节块（db.1 8 行 / db.2 9 行）。

## 样本库

- 产生方式：`docs/programdb/tools/run-ls1-d4-bytecompare.ps1`（-Corpus `C:\Program Files\Notepad++\notepad++.exe`，两腿仅 `-Dghidra.db.nativeMem.enabled=false|true` 不同，`-Workload MemD4ReducedWorkload.java`），执行 `MemD4ReducedWorkload.java` 的写负载（FileBytes-backed block 分层 `putBytes` 64B@+20、`createUninitializedBlock("d4_gap", 0x800)`；C2b 后 switch=false 腿无 Java 结构 oracle，两腿一致去掉 U4 split/join，保留的写步骤在真镜像 .data 块上真实走 FileBytes 层链）。
- 本证据取 **native 腿**（开关 true，Rust/内核写路径）产物：
  `build\ls1-d4-bytecompare-npp\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf`
  20283392 B，sha256 `BFC661E5308D30C38E89AEA3AFEFA8F629009E5E780DAB146544223800BCF0EA`，fnv `482b14be90a4acea`。
- `db.1.gbf` 是同一版本化数据库的**旧版本快照**（写负载前，Memory Blocks/Sub Memory Blocks 各 15 行）；`db.2.gbf` 是**当前版本**（写后，各 16 行，含写入的 `d4_gap` 块与 FileBytes）。Ghidra `Database` 打开目录时读当前版本（db.2）。

## 结果：Java oracle（TableDigest）= Rust dbdump --verify

`verify-nojvm-read.ps1`（-ReadOnly）同库对拍，exit **0**，`RESULT: PASS`：

```
ORACLE db=db.2.gbf bytes=20283392 fnv=482b14be90a4acea sha256=BFC661E5308D30C38E89AEA3AFEFA8F629009E5E780DAB146544223800BCF0EA
DIGEST Memory Blocks count=16 keyfnv=aee6957eaf4bfd25 bodyfnv=6f40cfcf48c39b91
DIGEST Sub Memory Blocks count=16 keyfnv=aee6957eaf4bfd25 bodyfnv=f66bc62b747ae55f
DIGEST File Bytes count=1 keyfnv=a8c7f832281a39c5 bodyfnv=e0203eb8eeb655fd
VERIFY Memory Blocks PASS count=16
VERIFY Sub Memory Blocks PASS count=16
VERIFY File Bytes PASS count=1
RESULT: PASS
```

- 证据：`oracle.txt`、`verify.txt`（db/sha256/命令/exit + stdout/stderr + headless 日志）。

## 命令

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/verify-nojvm-read.ps1 `
  -Database build\ls1-d4-bytecompare-npp\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf `
  -Tables "Memory Blocks,Sub Memory Blocks,File Bytes" `
  -Project build\ls1-d4-bytecompare-npp\true\project -ProjectName d4proj `
  -Program notepad++.exe -ReadOnly `
  -Evidence docs\programdb\evidence\rust-core\c3\nojvm-postwrite-npp `
  -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe
```

`-Dbdump` 指向 C2 工作树构建的 `dbdump`（`native\ghidra-native\build\rust-target\release\dbdump.exe`）。

独立复跑（同一 oracle 文件，exit 0）：

```
native\ghidra-native\build\rust-target\release\dbdump.exe build\ls1-d4-bytecompare-npp\true\project\d4proj.rep\idata\00\~00000000.db\db.2.gbf --verify docs\programdb\evidence\rust-core\c3\nojvm-postwrite-npp\oracle.txt
ORACLE db=db.2.gbf bytes=20283392 fnv=482b14be90a4acea sha256=BFC661E5308D30C38E89AEA3AFEFA8F629009E5E780DAB146544223800BCF0EA
VERIFY Memory Blocks PASS count=16 / Sub Memory Blocks PASS count=16 / File Bytes PASS count=1 / RESULT: PASS / DBDUMP_EXIT=0
sha256 after: BFC661E5…00BCF0EA (unchanged)
```

## 版本快照注意（实测踩坑，非缺陷）

`db1-previous-version/` 保留了第一次误用 `db.1.gbf` 的读数：Java 腿以 headless 打开工程读到的是**当前版本**（16 行），对 `db.1.gbf`（旧版本，15 行）做 `--verify` 得 `VERIFY … FAIL count oracle=16 reader=15`、exit 1。

- 结论：`verify-nojvm-read.ps1` 的 Java oracle 总是反映当前版本；要验证某个 `.gbf` 必须是该库的当前版本文件（或把它放到一个只有该版本的新库目录）。
- 同一现象也解释了 `run-ls1-d4-bytecompare.ps1` 的 `digestcompare.txt`/`dbdump-*.txt` 只覆盖 `db.1.gbf`（写前版本），写后内容须另读 `db.2.gbf`（本次 R8 即补上该面）。

## 证据索引

- `oracle.txt`、`verify.txt`（db.2 当前版本，PASS）
- `db1-previous-version/oracle.txt`、`db1-previous-version/verify.txt`（db.1 旧版本，FAIL，作为版本语义现场记录）
- 本 README
