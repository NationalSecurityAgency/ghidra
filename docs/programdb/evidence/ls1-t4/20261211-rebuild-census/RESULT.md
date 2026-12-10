# LS-1 T4：`Table.rebuild` 调用计数（npp import+analysis 一轮）

- **日期**：2026-12-11
- **语料**：`docs/programdb/evidence/l2-mem/corpus/notepad++.exe`（8.5 MB）
- **入口**：`docs/programdb/tools/run-index-stream-cycle.ps1 -Rounds 1 -Modes ON`（`wallSeconds=436.355`、`exit=0`、`servedRows=14832`）
- **探针**：`db.Table.rebuild(TaskMonitor)`（`Table.java:496`）入口计数，`db.RebuildCalls` 在首次命中时挂 JVM 退出钩子并写 `.scratch/t4-probe/rebuild.txt`；该文件**不存在**，即整个周期内 `rebuild` 一次未发生。
- **注意**：钩子只在首次命中时注册，因此「无文件」与「0 调用」等价；探针本身已验证可加载（同一套 `:DB:jar` 流程在 T3 的 `FIELDKEY` 计数上成功出数）。

## 读数

| 入口 | 调用次数 |
| --- | ---: |
| `Table.rebuild(TaskMonitor)` | **0** |

## 判读

- `import+analysis` 整轮（含分析阶段）没有任何一次表重建；T4 的「`rebuild` 归内核」在真实路径上没有消费者。
- 按停车条件 1（0 调用 + 无第二消费者）停车：不实现内核 `rebuild`，Java 侧保持现状。
- 与 T1/T3 同源结论的第三次复现：**先量调用次数，再决定搬不搬**——三笔里两笔的量都是 0，一笔是 0.035%。
