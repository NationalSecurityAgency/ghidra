# 反汇编块 阶段 0 任务板

> 协调者 docs-only；写范围互斥。目标见 `stage0-goals.md`。
> 前置纠正：`sleigh.exe` 是构建期编译器（`slgh_compile.cc:3926`），主反汇编路径纯 Java 进程内——无进程边界可套壳，与反编译器块结构不同。

## Wave 1 — 三路并行接缝调查（写入范围互斥）

| ID | 任务 | Owner | 写入范围（仅此文件） | 供决策 | 状态 |
|---|---|---|---|---|---|
| DA1.1 | Java 反汇编引擎可拆分点：Disassembler/SleighLanguage/SleighInstructionPrototype 职责、热点、state/context 依赖、哪层适合 Rust 介入 | `s4-java-seam` | `docs/disassembly/design/java-disassembly-seam.md` | DA1 | ✅ done (91 行) |
| DA1.2 | C++ Sleigh 类经 FFI 复用可行性：能否脱离 decompile 进程独立解码、全局初始化需求、per-instruction JNI 成本 | `s4-cpp-sleigh` | `docs/disassembly/design/cpp-sleigh-ffi.md` | DA1 | ✅ done (81 行) |
| DA1.3 | `.sla` 二进制格式 + SLEIGH 解码语义在 Rust 复刻的可行性：保留 150 `.sla`/35 万行 DSL、只重写解码器的工作量与风险 | `s4-sla-format` | `docs/disassembly/design/sla-format-feasibility.md` | DA1 | ✅ done (140 行) |

## Wave 2 — 决策与验收

- [x] DA1 决策（Rust 介入反汇编的可行路径 + 阶段 1 是否启动）→ `docs/disassembly/decision-log.md`（Q1=S1 / Q2=FFI复用C++路径B / Q3=保留Java fallback / Q4=proto字段级oracle / Q5=阶段1暂缓待用户确认）
- [x] 三份报告交叉一致、无未标注矛盾
- [x] 未改产品代码（`git diff --name-only -- 'Ghidra/**'` 仅含 2 个既有 CP 插桩）
- [x] 写 `docs/disassembly/stage0-acceptance.md`

## 变更记录

- 2026-11-24：建立本板；派发 Wave 1 三路调查。关键前置纠正已写入 `stage0-goals.md` §0。
- 2026-11-24：三份报告全部落盘验收（91/81/140 行，零占位符）；DA1 决策落定；阶段 0 完成。
