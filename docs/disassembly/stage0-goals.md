# 反汇编块（路线 3 第②步）阶段 0 目标

> 建立日期：2026-11-24
> 范围：路线 3 第②步「反汇编 / SLEIGH」的**阶段 0 = 接缝调查与可行路径评估**。本阶段只调查 + 写文档，不改任何产品代码（用户 m02449 协调者 docs-only 约束）。
> 前置纠正：上一轮曾建议「照搬反编译器三段式（进程壳 + 管道协议 + 内嵌 C++ 引擎）」。经核实该假设不成立——详见 §0。

## 0. 关键事实纠正（启动前核实）

| 事实 | 证据 |
|---|---|
| `sleigh.exe` 是**构建期编译器**（`.slaspec` → `.sla`），非运行时反汇编进程 | `main` 在 `Ghidra/Features/Decompiler/src/decompile/cpp/slgh_compile.cc:3926`；`buildNatives.gradle:156-225` sleigh 组件含 `slgh_compile.cc`/`slghparse.cc`/`slghscan.cc` |
| 主反汇编路径是**纯 Java、进程内**，无进程边界 | `Disassembler.java:559 disassemble` → `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java:379 parse` → `SleighInstructionPrototype`（`SleighLanguage.java:391-392`），读 `.sla` 解码表 |
| C++ `Sleigh` 类运行在 decompile 进程内供 p-code，非独立反汇编服务 | `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.hh:167 class Sleigh`；`instructionLength`/`oneInstruction`/`printAssembly` (:186-188) |
| `.sla` 解码表已存在（150 个），无需重写 DSL | `Ghidra/Processors` 下 `.sla` 150 个；`.slaspec/.sinc/...` DSL 606 文件/350,961 行 |
| 有外部反汇编 `gdis.exe`，但在可选 SleighDevTools 扩展、非主路径 | `Ghidra/Extensions/SleighDevTools/src/main/java/ghidra/app/util/disassemble/GNUExternalDisassembler.java:54-56` |

**结论**：块 A 与反编译器块结构不同——反编译器有清晰进程边界（`decompile.exe` + 管道协议）可套壳；反汇编没有。因此阶段 0 必须先摸清真实可拆分点，再决定路径。

## 1. 阶段 0 目标

- **G1**：摸清 Java 反汇编引擎的可拆分点——`Disassembler` / `SleighLanguage` / `SleighInstructionPrototype` 的职责边界、热点、state/context 依赖，判断哪一层适合 Rust 介入。
- **G2**：评估 C++ `Sleigh` 类经 FFI 复用的可行性——它能否脱离 decompile 进程独立解码指令、需要哪些全局初始化、JNI per-instruction 热路径的成本。
- **G3**：评估 `.sla` 二进制格式 + SLEIGH 解码语义在 Rust 中复刻的可行性——保留 150 个 `.sla` / 35 万行 DSL 生态、只重写解码器的工作量与风险。
- **G4**：把 G1–G3 汇成「块 A Rust 化可行路径」决策输入，供 DA1 决策（不做实现）。

## 2. 交付物（Writeset 互斥）

| ID | 交付物 | Owner | 写入范围 |
|---|---|---|---|
| D1 | `design/java-disassembly-seam.md` | s4-java-seam | 仅此文件 |
| D2 | `design/cpp-sleigh-ffi.md` | s4-cpp-sleigh | 仅此文件 |
| D3 | `design/sla-format-feasibility.md` | s4-sla-format | 仅此文件 |
| D4 | `decision-log.md` DA1 决策 + `task-board.md` 验收 | 协调者 | 这两个文件 |

## 3. 完成判据

- [ ] D1/D2/D3 三份调查报告落盘、带 file:line、结论互不矛盾
- [ ] DA1 决策落定（Rust 介入反汇编的可行路径 + 阶段 1 是否启动）
- [ ] 未改任何产品代码（`git diff --name-only -- 'Ghidra/**'` 仍仅含 2 个既有 CP 插桩文件）
- [ ] 写 `docs/disassembly/stage0-acceptance.md`

## 4. 明确不做

- 不改产品代码、不写 Rust/C++ 实现（本阶段只调查 + 文档）
- 不重写 35 万行 SLEIGH DSL（`.slaspec/.sinc/.cspec/.pspec/.ldefs`）
- 不动 Program DB（路线 3 第③步，最后一块）
