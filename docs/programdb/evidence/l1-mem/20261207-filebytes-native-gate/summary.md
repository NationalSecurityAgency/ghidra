# M1b 语料闸门：`FileBytes` 子块读的实测覆盖率（2026-12-07）

## 一句话结论

M1b 交付后闸门通过：notepad++ 语料上内核服务字节从 **280 B → 8,566,392 B**（8 个块的全部 initialized 字节），`served=61` 读、`MEMSLICE_FALLBACK 0`、off/on 两档 8 块 sha256 归一后**零差异**——即 `FileBytes` 子块读现在真的由内核从 original 链服务，且与 Java 路径逐字节一致。

## 四元组（`served` / `nativeBytes` / `fallbackWarnings` / `blocks`）

| 档 | served | nativeBytes | fallbackWarnings | blocks（bytesRead） | 判据 |
|---|---|---|---|---|---|
| off（`-Dghidra.db.nativeMem.enabled=false`） | 0 | 0 | 0 | 8（8,566,392 B） | 开关关，内核一次未被请求 |
| on（`-Dghidra.db.nativeMem.enabled=true`） | **61** | **8,566,392** | **0** | 8（8,566,392 B） | 每字节都由内核服务 |

- **实测覆盖率 = nativeBytes / 8,566,392 = 100.00 %**（nativeBytes 与 bytesRead 相等，只有内核服务的读才计入 nativeBytes，故相等即「无一字节走 Java」）。
- 相对 M1 的 280 B：**×30,594**。
- 归一差异：`MEMSLICE_DIFF identical=yes blocksOff=8 blocksOn=8`，`diffLines=0`。
- 8 个块的 `subType` 全为 `4`（`SUB_TYPE_FILE_BYTES`）：语料上读到的每个块都是 `FileBytes` 载体，因此这 8,566,392 B 全部落在 M1b 改动的路径上，不是被别处顺带服务的。
- 块字节比语料文件大 20,104 B（8,566,392 − 8,546,288，头部/对齐区间），off/on 的块摘要同样覆盖了这部分。

## 三件前提的核对

1. **运行期来自 m1b 工作树，不是 master 的 `build/`**：`source-hashes.json` 记录的是工作树里三件产物的长度与 sha256（`DB.jar` 496,114 B `419BE912…A1E2E15`、`SoftwareModeling.jar` 4,967,649 B `75A49571…8937A6A`、`ghidra_native.dll` 1,266,688 B `DA0A0B3A…A62AA8B7`），脚本在两次运行前把它们拷进 `D:\prog\github\ghidra` 并在 `finally` 里逐件校验哈希还原（`run-l1-mem-slice.ps1:106-118`、`:127-129`）。
2. **ABI 0x10001 且内存视图真的加载**：`console-on.txt` 里三条 `ACTIVE` 行都是 `abi=0x10001`（含 `L1 native memory view ACTIVE`）；`MEMSLICE_NATIVE on served=61 nativeBytes=8566392` 与 `MEMSLICE_FALLBACK 0` 由脚本/脚本化导出打印（`MemSliceExport.java:65-68`）。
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
