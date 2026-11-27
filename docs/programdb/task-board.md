# ProgramDB 阶段0 任务板

协调者 docs-only；三路调研写入范围互斥，write-first 骨架 + 增量 edit + read≤80 行 + 工具调用上限（避免 subagent 上下文耗尽）。

## Wave 1 — 三路调研（并行）

| 任务 | owner | 写入范围（互斥） | 交付物 | 状态 |
|---|---|---|---|---|
| P5.1 `.gpr` 磁盘格式摸底 | `p5-gpr` → `p5-gpr2`（补缺） | `docs/programdb/design/gpr-format-survey.md` | G1 事实清单 + 可复刻难度 | completed |
| P5.2 db 层可拆分点 | `p5-dbseam` | `docs/programdb/design/db-layer-seam.md` | G2 存储引擎接口清单 + 边界 | completed |
| P5.3 语义层耦合面 | `p5-semantic` → `p5-semantic2`（补缺） | `docs/programdb/design/semantic-boundary.md` | G3 耦合面 + 迁移判定 | completed |

## Wave 2 — 汇总与验收（协调者）

| 任务 | owner | 交付物 | 状态 |
|---|---|---|---|
| P5.4 汇总决策输入 | 协调者 | `docs/programdb/design/decision-input.md` | completed |
| P5.5 阶段0 验收 | 协调者 | `docs/programdb/stage0-acceptance.md` + task-board 全绿 + 产品代码零改动核验 | completed |

## 决策

- DA17（是否做 (A) Rust 存储引擎 / (C) 旁路计算 / 暂缓）：已汇总到 `design/decision-input.md` §3，~~**待用户决策**（选项1 收尾 / 选项2 只读探针 / 选项3 转 C）。~~ **已裁决（2026-11-27）**：**DA25** 采纳 **A 模式过渡期**（native 与 Java 并存、按模式切换，不做一次性拆桥）；**DA32** 定 `JavaBufferMgr` **长期保留**（change-map 源），打开工程周期走 `JavaBufferMgr`，native BufferMgr 只服务 import 周期，"拆桥/删 `JavaBufferMgr`"暂缓。选项 2（只读探针）/ 选项 3（转 C 旁路）**均不采纳**。后续执行与验收见 `docs/programdb/MVP-ACCEPTANCE.md`。

## 经验约束（subagent）

- subagent 耗尽上下文先查磁盘落盘、只补缺口，不整篇重派。
- 跨语言/跨模块契约必须字段级对照，不能只核函数签名。
- 日志 UTF-16/UTF-8 混淆需 `-Encoding UTF8`/`Unicode` 分辨。
