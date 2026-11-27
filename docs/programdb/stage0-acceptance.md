# ProgramDB 阶段0 — 验收记录

日期：2026-11-25（Asia/Tokyo）
授权：用户选择「进入 ③ ProgramDB 阶段0 调研（推荐）」（m05722）；协调者 docs-only 约束（m02449）持续。

## 1. 目标达成

| 目标 | 交付物 | 状态 |
|---|---|---|
| G1 `.gpr`/`.gbf` 磁盘格式摸底 | `design/gpr-format-survey.md`（72 行） | ✅ |
| G2 db 层可拆分点 | `design/db-layer-seam.md`（128 行） | ✅ |
| G3 语义层耦合面 | `design/semantic-boundary.md`（105 行） | ✅ |
| G4 决策输入汇总 | `design/decision-input.md` | ✅ |
| — 目标与任务板 | `stage0-goals.md` / `task-board.md` | ✅ |

## 2. 关键发现（一句话）

- **存储层干净**：`db` 包（97 文件）零 `import ghidra.program.*`，与 Program 语义完全解耦；可独立成 Rust 存储引擎。
- **语义层焊死**：Program 约 50 直接方法 + 3 父接口、事件/undo 语义、Address/DataType 编码进 db 记录；Rust 重写语义层不可行。
- **磁盘格式可复刻但读写代价高**：物理魔数 `0x2f30312c34292c2aL`、块大小 16384、无 checksum；只读 1k–1.8k 行粗估，读写 6k–10k 行 + B+树。
- **ROI 差**：JFR 归因 DB 时间 65% 内部维护，重写性能收益≈0；完整读写复刻 6–12 人月换纯架构完整性。
- **DA17 建议**：暂缓完整 (A)；给用户三选项（收尾 / 只读探针 / 转 (C) 旁路计算），见 `design/decision-input.md` §3。

## 3. 过程说明（subagent 纪律）

- p5-gpr / p5-semantic 首轮耗尽上下文但落盘部分骨架；按既定教训**先查磁盘落盘、只补缺口、不整篇重派**。
- 补缺 agent p5-gpr2 / p5-semantic2 用 write-first 骨架 + 增量 edit + ≤14 工具调用完成；协调者读回核验并清理残留占位（gpr §2 的"（待补充）"→"（§2 完）"、semantic 状态行改"调研完成"）。
- 三份报告交叉一致，无矛盾（正向 387 处 import db.* vs 反向零 import 是单向依赖，不冲突；"31 处"口径未复现，semantic §2 已如实标注）。

## 4. 产品代码零改动核验

`git diff --name-only -- 'Ghidra/**'` 输出仍仅 2 个既有 CP 插桩文件：
- `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/ConstantPropagationAnalyzer.java`
- `Ghidra/Features/Base/src/main/java/ghidra/program/util/SymbolicPropogator.java`

ProgramDB 阶段0 未触碰任何产品代码（全部写入 `docs/programdb/`）。

## 5. ~~待用户决策（DA17）~~ **已裁决（DA25 / DA32）**

见 `design/decision-input.md` §3：选项1 收尾项目（推荐）/ 选项2 只读探针 / 选项3 转 (C) 旁路计算。

> **已裁决（2026-11-27）**：DA17 的"待用户决策"**已关闭**。
> - **DA25**：采纳 **A 模式过渡期** —— native 与 Java 两套实现并存，按模式切换，不做一次性拆桥；本阶段的"（C）旁路计算"与"立即收尾"两个选项均不采纳。
> - **DA32**：**`JavaBufferMgr` 长期保留**（change-map 源），打开工程周期走 `JavaBufferMgr`，native BufferMgr 只服务 import 周期；"拆桥/删 `JavaBufferMgr`"**暂缓**。
>
> 后续实际执行与验收结论见 `docs/programdb/MVP-ACCEPTANCE.md`。