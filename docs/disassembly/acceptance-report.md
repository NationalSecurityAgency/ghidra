# 反汇编切片②（SLEIGH/反汇编）最终验收报告

日期：2026-11-25 · 目标：goal-c2f79d1f · 关联决策：DA19–DA21

## 结论

**通过并冻结。** 路线 3 第 ② 片（反汇编/SLEIGH）的有界产品集成完成：native（C++ SLEIGH，经 FFM 调用 `ghidra_disasm.dll`）的解码结果**真正进入 Ghidra 执行路径**，不再是从前的 no-op；x86:LE:32:default 默认开启、逐字段等价 Java 基线、白名单外安全 fallback、GUI 反汇编正常。

对照整体目标（m01857 选 B：Ghidra→Rust-native 为主、Java 退兼容壳）：切片① 反编译器已完成进程替换，本切片② 完成 x86-32 有界 native 集成；切片③ ProgramDB 经 DA17 调研判定不值得完整复刻。

## 验收门禁（default-on-validation-plan.md G-A…G-D）

| 门禁 | 内容 | 证据 | 结果 |
|---|---|---|---|
| G-A | 扩充样本回归：INT3 语义修复 + 三样本 | `impl/cpp-dll/INT3-FIX-REPORT.md`、`N1-EXTRA-SAMPLES.md`：WallaceSrc/WallaceVersion2 INT3@0x411000 flowType=15/flows=[]、compare PASS、fallback=0；WinHelloCPP 8 对全 PASS/strictDiff=0；DLL 2,559,488B / 5 导出 | PASS |
| G-B | GUI F5 默认开启 | `impl/java-ffi/DEFAULT-ON-ENABLE.md`：干净 JVM x86 `nativeDecoded=58260`、ARM 走 Java；GUI 默认开启启动后用户确认 F5 正常、无崩溃、0 hs_err | PASS |
| G-C | 白名单外不受影响 | ARM dump A(enabled=false) vs B(enabled=true + archList 仅 x86-32)：147B / SHA256 全等 / 0 diff，无 crash | PASS |
| G-D | 探针清零 / 产物受控 | 产品源码探针 token=0；jar 内 class 19521B 含新默认、无探针；`git diff -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件 | PASS |

## 阶段 1 三门禁（N1，DA20，历史）

- P1' `native_applied_calls=10458`（native 写入路径活着）；
- P1'' 临时 `ZZZ_` 扰动 30/30 行驱动 listing（证明 dump 由 native 字段驱动，扰动已删除）；
- P2' 撤销扰动后 x86-32 golden/candidate 8 对全 PASS、字段 100% 一致、strictDiff=0、无 crash/fallback。

## 关键实现与产物

- 产品代码（worktree `D:/prog/github/ghidra-e2e-b1`）：
  - `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`：FFI 后端加载（构造）、parse 优先分派、native 失败 fallback、slaPath/context 导出。
  - 同包 `FfiDisassemblerBackend.java`：Java 25 FFM（JEP 454）直调 DLL 5 导出；默认 enable=true、默认 archList=`x86:LE:32:default`、DLL 路径属性/系统发现；含 context 大端拆分导出。
  - 同包 `FfiBackedInstructionPrototype.java`：extends SleighInstructionPrototype，super 构造保 hashCode，覆写 getLength/getMnemonic/getFlowType/getFlows 四个 native getter；p-code 仍 Java。
  - 产物（ignored）：主仓库两个 `SoftwareModeling.jar` 注入 9 个 class；`ghidra_disasm.dll` 在 `docs/disassembly/impl/cpp-dll/out/`（2,559,488B、5 导出）。
- 文档：`docs/disassembly/` 下 G7-GATE-RESULT / CLEANUP-REPORT / N1-HYBRID-RESULT / n1-feasibility-report / N1-EXTRA-SAMPLES / INT3-FIX-REPORT / DEFAULT-ON-ENABLE / E2E-VALIDATION / MULTI-ARCH-VALIDATION / decision-log（DA1–DA21）；`docs/FOLLOW-UPS.md`。

## 已知限制（明确留作未来，非本轮缺陷）

1. p-code / operand 渲染仍由 Java Sleigh 生成（N1 阶段 2 未做）。
2. 跨架构：x86-64/ARM/MIPS 的 pcode const-size 8vs4、MIPS delay-slot 未产、`_nop` 命名差异未修（B1 记录，白名单挡在 x86-32 外）。
3. native flow 为 p-code 近似（非 Java Constructor-tree 精确 flowFlags）；CALLOTHER/间接寄存器目标无静态 flows；delay_slot/context_deltas 保守 0/NULL。
4. 生产发布需把 `ghidra_disasm.dll` 放进 `Application.getOSFile` 可发现路径或设置 `-Dghidra.disassembly.ffiBackend.dll=<绝对路径>`；否则安全回退 Java。
5. 上限 4096 指令 / 64KiB 快照窗口、N4 偏移双射等 code-review 遗留项见 `docs/FOLLOW-UPS.md`。

## 产品代码边界

主仓库 `Ghidra/**` 全程仅两个既有常量传播插桩文件有改动（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`，属更早任务），本切片所有产品代码改动在工作树 `ghidra-e2e-b1`，编译产物与 jar 注入只在 ignored 的 build 目录。
