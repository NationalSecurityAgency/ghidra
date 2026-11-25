# 反汇编块 阶段 1 前置 — ABI 与挂载点范围测量任务板

> 日期：2026-11-24。协调者 docs-only，全程不改产品代码。
> 前置：阶段 0 已完成（见 `stage0-acceptance.md`），DA1 决策 = S1 接缝 + FFI 复用 C++ Sleigh（路径 B）+ 保留 Java fallback + proto 字段级 oracle。
> 本次目标：**量清楚阶段 1 的 ABI 范围与 Java 挂载点范围**（scope 测量：要定义哪些结构/函数/字段、要改哪些类/方法、工作量锚点），**不做详细设计、不写实现**。

## Wave 1 — 三路并行范围测量（写入范围互斥）

| ID | 任务 | Owner | 写入范围（仅此文件） | 供决策 | 状态 |
|---|---|---|---|---|---|
| S5.1 | 批量解码 ABI 的数据契约范围：输入输出结构、context commit 编码、p-code 表示、结果缓冲区布局、与 stage-1 4 函数 ABI 对比 | `s5-abi-contract` | `docs/disassembly/design/abi-scope.md` | 阶段1设计 | ✅ done (101 行) |
| S5.2 | C++ Sleigh 宿主上下文的最小实现范围：LoadImage / ContextDatabase / DocumentStorage 各要实现哪些接口、.sla 装载、全局初始化、需要的 .cc 清单 | `s5-cpp-host` | `docs/disassembly/design/cpp-host-scope.md` | 阶段1设计 | ✅ done (142 行) |
| S5.3 | Java 挂载点范围：`Language.parse` 调用点、`SleighLanguage` 结构、语言注册工厂、fallback 开关位置、`instructProtoMap` 对齐 | `s5-java-mount` | `docs/disassembly/design/java-mount-scope.md` | 阶段1设计 | ✅ done (160 行) |

## Wave 2 — 汇总

- [x] 三份范围报告验收、交叉一致
- [x] 写 `docs/disassembly/scope-summary.md`（ABI 范围 + 挂载点范围 + 工作量锚点 + 阶段1设计清单）
- [x] 未改产品代码核验（`git diff --name-only -- 'Ghidra/**'` 仅含 2 个既有 CP 插桩）

## 变更记录

- 2026-11-24：建立本板；派发 Wave 1 三路范围测量。
- 2026-11-24：三份报告落盘验收（101/142/160 行、零占位符、交叉一致）；`scope-summary.md` 汇总完成；阶段 1 仍未启动（待用户确认）。
- 2026-11-24：用户 m03020「尽量保留和复用c++源码」→ `decision-log.md` DA2 落定；`cpp-host-scope.md` §8 追加复用核实（扩展 stage-1 静态库、复用 80 object）；`scope-summary.md` 同步更新。
