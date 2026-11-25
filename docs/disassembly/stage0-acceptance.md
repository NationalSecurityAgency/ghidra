# 反汇编块 阶段 0 验收报告

> 日期：2026-11-24
> 范围：路线 3 第②步「反汇编 / SLEIGH」阶段 0 = 接缝调查与可行路径评估。
> 协调者 docs-only，全程未改产品代码。

## 1. 目标达成（对照 stage0-goals.md）

| 目标 | 状态 | 证据 |
|---|---|---|
| G1 摸清 Java 反汇编可拆分点 | ✅ | `design/java-disassembly-seam.md`（91 行）：S1 接缝 = `SleighLanguage.parse`/`parseInstructionPrototype` 纯计算层 |
| G2 评估 C++ Sleigh FFI 复用 | ✅ | `design/cpp-sleigh-ffi.md`（81 行）：`Sleigh(LoadImage*,ContextDatabase*)` 可脱离 decompile 进程；逐指令 FFI 不可接受、须批量 |
| G3 评估 .sla 格式 + Rust 复刻 | ✅ | `design/sla-format-feasibility.md`（140 行）：Rust 直读需 2万–3万行、无现成实现；第三方库路径排除 |
| G4 汇成 DA1 决策输入 | ✅ | `decision-log.md` DA1 决策落定 |

## 2. 交付物验收

- 三份报告全部落盘、**零占位符**（脚本检查 `待填`/`SECTION_`/`TODO` = 0），全部带 file:line。
- 三份报告交叉一致、无矛盾：java-seam 推荐 S1 接缝 + C++ 可复用；cpp-sleigh 证实 C++ Sleigh 可独立但须批量 FFI；sla-format 证实纯 Rust 直读工作量巨大、生态无现成实现 → 三者共同指向「S1 接缝 + FFI 复用 C++ 路径 B」。

## 3. DA1 决策摘要

| 问题 | 决策 |
|---|---|
| Q1 接缝 | **S1**：`SleighLanguage.parse` 纯计算层（否决整体重写 S2 / 预扫描 S3 / 并入 S4） |
| Q2 后端 | **路径 B**：FFI 复用 C++ Sleigh + 现有 150 `.sla`；路径 A（Rust 直读 .sla）长期备选；路径 C（第三方库）排除 |
| Q3 fallback | **保留 Java `SleighLanguage`** 作为异常/不支持架构的回退 |
| Q4 oracle | **proto 字段级对比**（length/mnemonic/flowType/pcode/delaySlotByteCnt/contextCommitDelta），不用字节流重放；x86-64 + ARM 优先 |
| Q5 阶段 1 启动 | **暂缓，待用户确认**（需先冻结批量 ABI 与 Java 挂载点设计） |

## 4. 产品代码零改动核验

```
git diff --name-only -- 'Ghidra/**'
```
仅返回 2 个既有文件（常量分析插桩，非本阶段引入）：
- `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/ConstantPropagationAnalyzer.java`
- `Ghidra/Features/Base/src/main/java/ghidra/program/util/SymbolicPropogator.java`

阶段 0 新增/修改全部在 `docs/disassembly/` 下，无产品代码改动。✅

## 5. 关键结论（一句话）

反汇编块**不能照搬反编译器的进程壳模式**（无进程边界）；可行路径 = 进程内 FFI，切入点 = `SleighLanguage.parse` 纯计算层，后端 = 复用 C++ Sleigh + 现有 `.sla`，头号风险 = per-instruction FFI 成本（须按地址区间批量），阶段 1 启动前需先冻结批量 ABI 与 Java 挂载点。

## 6. 下一步（待用户确认）

若启动阶段 1，第一个设计任务：
1. 冻结批量 ABI：`[start,end)` 批量解码 + 结果缓冲区（length/mnemonic/body/p-code）+ context commit 增量回传编码。
2. 定 Java 挂载点：新增 `Language` 实现 vs `SleighLanguage` 内分支。
3. 定义 proto 字段级 oracle 的精确 schema 与 x86-64/ARM golden 采集方式。

在此之前，阶段 0 交付完成，不再自动推进。
