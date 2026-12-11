# LS-1 T5：镜像写量（npp import+analysis 一轮）

- **日期**：2026-12-11
- **语料**：`docs/programdb/evidence/l2-mem/corpus/notepad++.exe`（8.5 MB）
- **入口**：`run-index-stream-cycle.ps1 -Rounds 1 -Modes ON`（`wallSeconds=457.153`、`exit=0`、`servedRows=14832`）
- **探针**：`native/ghidra-native/src/db/bfile.rs` 的 `fn write_all`（GBF 文件唯一落盘点）计数，每 2 万次向 stderr 打一行 `[PROBE5] file_writes=… file_bytes=…`。
- **探针坑（两次才跑通）**：① `static` 不能放在 `impl` 内（`associated static items are not allowed`），必须放到模块级；② Gradle 的 `cargoBuild` 失败时不给 rustc 诊断，直接 `cargo build` 才看得见。

## 读数

| 指标 | 值 |
| --- | ---: |
| 至少写入次数 | 140,000 |
| 至少写入字节 | 1,147,551,784（1.15 GB） |
| 平均每次写入 | ≈ 8,197 B |

- 行文件 `probe-lines.txt` 是进程输出里 `PROBE5` 的原文（6 条，每 2 万次一条；末条即上表）。
- 反照：`npp` 的 `db.1.gbf` 最终体积远小于 1.15 GB（LS-4 基线约 3 MB 量级），**同一页被反复镜像的次数是几十倍量级**——T5 的重复率不是 0，收益面存在。

## 下一步

- 需要补两个数才能定性：① 最终 `.gbf` 体积（本轮 run 目录下未找到，须从项目 rep 路径抓）；② 上述写入里有多少是「同一页同一字节」的重复（按 `(buffer_id, offset/页)` 去重），这才是增量镜像真正能省掉的部分。
