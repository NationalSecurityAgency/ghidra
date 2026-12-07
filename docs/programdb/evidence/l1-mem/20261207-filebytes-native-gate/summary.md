# M1b 语料闸门：`FileBytes` 子块读的实测覆盖率（2026-12-07）

## 一句话结论

M1b 交付后闸门通过：在这条受测读路径上（`l1/mem-m1b` + notepad++ + `-noanalysis` + MemSliceOracle 导出读），内核服务字节从 **280 B → 8,566,392 B**，`served=61` 读、`MEMSLICE_FALLBACK 0`、off/on 两档 8 块 sha256 归一后**零差异**——即 `FileBytes` 子块读在这条读路径上由内核从 original 链完整服务，且与 Java 路径字节等价。

**边界**：这 100 % 只覆盖受测读路径。它不证明写路径（`putBytes`/`putByte`）、mapped/`Uninitialized` 子块、≤16,379 B 的小层（非索引链永不稀疏），也不证明进程内所有 Java 读取为零——`nativeBytes` 只统计完全命中内核的块读，未命中的读回退 Java 却不计 warning（`MemoryBlockDB.java:542-554`、`:678-682`）。本证据**未采样** `MemoryBlockDB.getFileBytesSkipped()` 与 `NativeMemoryView.fileBytesHits()`：「写过即不路由」这条护栏由 `docs/programdb/evidence/l1-mem/20261207-filebytes-native/` 的单测证明（54 gated reads、0 fallback warnings），语料闸门不覆盖它。

## 四元组（`served` / `nativeBytes` / `fallbackWarnings` / `blocks`）

| 档 | served | nativeBytes | fallbackWarnings | blocks | bytesRead |
|---|---|---|---|---|---|
| off（`-Dghidra.db.nativeMem.enabled=false`） | 0 | 0 | 0 | 8 | 8,566,392 B |
| on（`-Dghidra.db.nativeMem.enabled=true`） | **61** | **8,566,392** | **0** | 8 | 8,566,392 B |

- **受测读路径覆盖率 = nativeBytes / bytesRead = 8,566,392 / 8,566,392 = 100.00 %**（on 档）：`nativeBytes` 取 `MemoryBlockDB.getNativeServedBytes()` 的差（`MemSliceOracle.java:212-215`、`:243-245`），`bytesRead` 是导出过程实际请求的字节数，两者相等说明 export 内**所有实际读取**都被内核完整服务。
- **不要写成 `nativeBytes / 块总长`**：8 块 distinct 字节总和是 `sumLength = summaryBytes = 8,565,760`（`mem-slice-on.json` 的 `summary`），`bytesRead` 比它多 **632 B = 64×8**，因为 `MemSliceOracle.appendBlock` 对每块额外做 head/tail 各 32 B 采样并计入 `bytesRead`（`MemSliceOracle.java:277-281` → `:340`）。故 `nativeBytes == bytesRead` 证明的是「所有实际读取（含重复采样）都被完整服务」，不是「每块字节恰好读一次」。
- 相对 M1 的 280 B：**×30,594**。
- 归一差异：`MEMSLICE_DIFF identical=yes blocksOff=8 blocksOn=8`，`diffLines=0`。
- 8 个块的 `subType` 全为 `4`（`SUB_TYPE_FILE_BYTES`）：语料上读到的每个块都是 `FileBytes` 载体，因此受测读量全部落在 M1b 改动的路径上，不是被别处顺带服务的。
- 块字节比语料文件大 20,104 B（8,566,392 − 8,546,288，头部/对齐区间），off/on 的块摘要同样覆盖了这部分。

## 三件前提的核对

1. **运行期来自 m1b 工作树，不是 master 的 `build/`**：`source-hashes.json` 记录的是工作树里三件产物的长度与 sha256（`DB.jar` 496,114 B `419BE912…A1E2E15`、`SoftwareModeling.jar` 4,967,649 B `75A49571…8937A6A`、`ghidra_native.dll` 1,266,688 B `DA0A0B3A…A62AA8B7`），脚本在两次运行前把它们拷进 `D:\prog\github\ghidra` 并在 `finally` 里逐件校验哈希还原（`run-l1-mem-slice.ps1:106-118`、`:127-129`）。
2. **native 的启用方式与「真的加载」的凭据**：这个闸门**不用** init script，而是在 `gate-command.txt` 记录的两个 `cmd` 命令里，用 **`GHIDRA_JAVA_OPTIONS` 环境变量**（`-Dghidra.db.nativeBufferMgr.dll=…`、`-Dghidra.db.nativeMem.enabled` 两档唯一变量）+ **把工作树产物拷进 headless 运行时**（`run-l1-mem-slice.ps1:120-129`）来打开内核。DLL 真加载的凭据是 `console-on.txt:3-5` 的三条 `ACTIVE … abi=0x10001`（`L0 native buffer manager`、`L1 native chained buffer`、`L1 native memory view`）；`MEMSLICE_NATIVE on served=61 nativeBytes=8566392` 与 `MEMSLICE_FALLBACK 0` 由导出脚本打印（`MemSliceExport.java:65-68`）。没有这三条 `ACTIVE`，同一份 `MEMSLICE_*` 只可能是 Java 假绿。
3. **语料**：`C:\Program Files\Notepad++\notepad++.exe`，8,546,288 B，`sha256 C52C9ED2…64B3CF`（`source-hashes.json`）。

## 文件清单

| 文件 | 内容 |
|---|---|
| `gate-command.txt` | 两条实际命令 + 环境变量 + 出处（worktree/branch/head/corpus/runtime） |
| `run-summary.json` | 闸门判定与两档四元组、归一差异行数 |
| `mem-slice-off.json` / `mem-slice-on.json` | 两档的块级导出（脚本原始输出） |
| `normalized-off.json` / `normalized-on.json` / `normalized-diff.txt` | 归一化后的块摘要与差异结论 |
| `off-run.txt` / `on-run.txt` | 两档 headless 全量日志 |
| `console-on.txt` | on 档 ACTIVE/MEMSLICE/PASS 行摘录 |
| `block-sha256.txt` | 8 个块的 start/name/length/subType/sha256 |
| `source-hashes.json` | 工作树、分支、HEAD `40eda55829`、语料与三件运行期产物的哈希 |

## 复现

```powershell
powershell -NoProfile -File docs\programdb\tools\run-l1-mem-slice.ps1 `
  -Worktree D:\prog\github\ghidra-m1b `
  -Evidence D:\prog\github\ghidra-m1b\docs\programdb\evidence\l1-mem\20261207-filebytes-native-gate
```

（脚本自己拷入/还原运行期产物，并把 `-Dghidra.db.nativeMem.enabled` 作为两档唯一变量；判定读 JSON 与 `MEMSLICE_*` 标记，不读 gradle 退出码。）
