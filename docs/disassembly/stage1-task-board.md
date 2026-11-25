# 反汇编块 阶段 1 任务板

> 协调者 docs-only（用户 m02449：只分配/跟踪/辅助决策/验收，禁止直接改代码，只能操作文档）。
> 前置决策已冻结：`docs/disassembly/decision-log.md` DA0/DA1/DA2/DA3。
> 范围基线：`docs/disassembly/scope-summary.md` + `design/{java-mount-scope,abi-scope,cpp-host-scope}.md`。
> 阶段 1 性质 = **进程内 FFI**（非反编译器块的进程壳/管道协议），Java 同步单指令 `parse` 调用面保持不变。

## Wave 1 — 设计冻结（已完成，协调者读回验收 2026-11-24）

| 任务 | owner | 唯一写入范围 | 输入 | 状态 |
|---|---|---|---|---|
| S6.1 批量 ABI 冻结 | `s6-abi` | `design/batch-abi-freeze.md` | `abi-scope.md`、`scope-summary.md` §4/§6、DA3 | **completed**（251 行） |
| S6.2 Java 挂载与缓存设计 | `s6-java` | `design/java-mount-design.md` | `java-mount-scope.md`、`scope-summary.md` §3、DA1-Q3/DA3 | **completed**（224 行） |
| S6.3 C++ 宿主/构建设计 | `s6-cpp` | `design/cpp-host-design.md` | `cpp-host-scope.md` §8、`scope-summary.md` §5、DA2/DA3 | **completed**（121 行） |

Wave 1 完成判据：三份文档自包含、无占位符、带 file:line 锚点、明确列出未决项；协调者读回核验后落 DA4/DA5/DA6 决策。→ **全部满足**，DA4/DA5/DA6 已落盘 `decision-log.md`。

## Wave 2 — oracle 与验收设计（已完成，协调者读回验收 2026-11-24）

| 任务 | owner | 唯一写入范围 | 输入 | 状态 |
|---|---|---|---|---|
| S6.4 proto 字段级 oracle 精确 schema + x86-64/ARM golden 采集与对比方案 | `s6-oracle` | `design/oracle-schema.md` | `batch-abi-freeze.md` §7.2/§7.3、`decision-log.md` DA4-DA6 | **completed**（323 行） |
| S6.5 阶段 1 验收清单 | `s6-acceptance`（协调者补齐 §D–H/§3-5） | `acceptance-plan.md` | DA0-DA6、`batch-abi-freeze.md` §7.3、两份既有 acceptance-report | **completed**（含 30 条可执行条目） |

Wave 2 完成判据：oracle schema 自包含、无占位符、字段级比对规则明确、可追溯至 DA 决策；验收清单可逐条执行。→ **均满足**。

Wave 2 遗留（不阻塞设计冻结，属验收执行前确认项）：见 `design/oracle-schema.md` §8 七项 + `acceptance-plan.md` §5——golden 架构 id 口径（x86-64 vs x86:LE:32）、跨 block 是否纳入、pcode 临时编号规范化、opcodeMap 版本化、ND 白名单、hashcode 是否强制、采集脚本形态。这些在实现启动后按实测确定，不阻塞 Wave 3 授权。

## Wave 3 — 实现（用户 m03247「开始」授权，2026-11-24）

| 任务 | owner | 唯一写入范围 | 状态 |
|---|---|---|---|
| S7.1 native DLL（5 导出 + Sleigh batch 解码） | `s7-cpp-dll` → `s7-cpp-dll2`（补缺） | `impl/cpp-dll/` | **completed**（s7-cpp-dll2 交付：ghidra_disasm_shim.cc 17KB + build.bat + `out/ghidra_disasm.dll` 2,554,368 B，dumpbin 实测 5/5 导出齐全、编译链接 0 error；协调者核验通过） |
| S7.2 Java FFM 后端 + SleighLanguage 补丁 | `s7-java-ffi` → `s7-java-ffi2`（补缺） | `impl/java-ffi/` | **completed**（s7-java-ffi2 交付：FfiDisassemblerBackend.java 728 行 / SleighLanguage.patch.md 275 行 / README.md 172 行；5 个 FFM handle 对齐 ABI；交叉核验抓到并修复 DecodedInstruction 偏移 bug，DA9 记录；协调者读回核验通过） |
| S7.3 golden 采集/比对工具 | `s7-tools` → `s7-tools2`（补缺） | `tools/` | **completed**（s7-tools2 交付：compare-oracle.ps1 652 行 + README 149 行 + selftest 三件；自测 PASS/FAIL 分类 + exit code 符合预期） |

前置决策新增 DA7（Java→native 桥 = FFM / native 产物 DLL）已落 `decision-log.md` + `da7-java-native-bridge.md`。

- S7.4 集成（三路产物合并、补丁应用、端到端跑通）→ 三路实现均已验收（见 `impl-acceptance-report.md`）；受控端到端验证已完成（DA13 + DA14）。
- S7.5 验收（按 `acceptance-plan.md` 8 维 30 条）→ **受控子集已执行并 8/8 PASS**（DA14）：结构字段 100% 等价、pcode 逐字段等价；文本 CLI / GUI F5 / 全 30 条清单的完整执行待后续阶段（需产品代码 apply，超出当前授权）。

## 阶段 1 设计清单（来自 scope-summary.md §6，DA3 已关闭第 1 项）

1. ~~取字节归属~~ → **DA3 已定**：push 快照 + 按连续 memory block 分批；无首版反向回调。
2. ~~C++ 构建路径~~ → **DA2 已定**：扩展 stage-1 `build.bat` 的 SRCS（+9 .cc + zlib），复用 80 已编译 object。
3. 批量 ABI 冻结（输入/输出结构、batch 函数签名、p-code 是否首版纳入、逐指令 status）→ S6.1。
4. Java 挂载方案 B 落地（SleighLanguage 内分派、fallback key、白名单格式）→ S6.2。
5. FFI 结果→`SleighInstructionPrototype` 包装与 hashCode 一致性 → S6.2。
6. C++ 宿主骨架（LoadImage + Emit + DocumentStorage + 19 .cc 裁剪链接 + `/WHOLEARCHIVE` 验证）→ S6.3。
7. proto 字段级 oracle schema + golden 采集 → Wave 2 S6.4。
8. delay-slot（grep 核实 **7 处** `true`）覆盖策略 → S6.1/S6.2/S6.3 各自给出，协调者汇总决策。

## 状态

- 阶段 0 完成（三份调查报告 + stage0-acceptance.md + DA1）。
- 前置范围测量完成（三份 scope 报告 + scope-summary.md + DA2）。
- DA3 已落盘（用户 m03066「开工」）。
- **Wave 1 三份设计完成并验收；DA4（p-code 纳入）/ DA5（delay-slot FFI+逐条 fallback）/ DA6（ABI 细节与灰度开关）已落盘。**
- **Wave 2 oracle schema（323 行）+ 验收清单（30 条）完成并验收；阶段 1 设计全部冻结。**
- Wave 3 实现**已由用户 m03247「开始」授权**；三路 S7.1/S7.2/S7.3 已全部交付并验收（见 `impl-acceptance-report.md`，DA9 ABI bug 已修复）；S7.4 集成待派发，协调者继续 docs-only。
- **受控 E2E 验证（m03804 授权 worktree / m04392 授权 context 导出 / m05236 选 1 修最后 size）已完成：最终 8/8 PASS、0 FAIL、strictDiff=0、normDiff=0（DA14）。** 反汇编块阶段 1 结论：条件性 GO → 全面 GO（8 样本逐字段等价）。
