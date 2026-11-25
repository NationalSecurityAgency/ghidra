# N1 混合落地设计（反汇编 FFI 集成）

## 目标与判定

把当前 no-op 的 FFI 集成（native 结果只被校验、仍由 Java `cacheInfo` 填充 `InstructionPrototype`）改成真正的**混合落地**：native 解码成功后，native 结果要进入 Ghidra 的 `Instruction`/Listing 路径；native 不可用/不匹配时保留 Java fallback。

可证伪验收（三条必须同时成立；修正初稿"dump 必须不同"的逻辑错误——正确 native 产出本就应与 Java 等价、dump 应相同）：
1. **P1' 写入证明**：临时插桩统计 `native_applied_calls > 0`（native 结果确实写入 proto，而非 G7 那样仅校验）。
2. **P1'' 路径证明（扰动负向测试）**：验收期内临时注入一个可辨识的错误 native 字段值，确认 listing dump 随之改变 → 证明 dump 字段确实由 native 写入驱动。验收后删除探针。
3. **P2' 正确性**：撤销扰动后，x86-32 E2E oracle golden/candidate 全 PASS（≥既有 8 条样本）、无 crash、fallbackCount=0。

详见 `n1-feasibility-report.md` 的门禁修正。

## 范围

- 架构：仅 `x86:LE:32:default`（唯一已冻结 8/8 strictDiff=0 证据）。
- 产品代码：worktree `D:\prog\github\ghidra-e2e-b1` 内
  - `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`
  - 同包 `FfiDisassemblerBackend.java`
  - 不改 DLL、不改 `compare-oracle.ps1`、不改 `ghidra_disasm.h`。
- 灰度：属性 `-Dghidra.disassembly.ffiBackend.enabled`（默认 false）+ 架构白名单（matchesArch 修复 `:341` 保留）。

## 关键约束（来自 G7 与 DA16）

- 运行时 classpath 是 `SoftwareModeling.jar`，不是 `build/classes`；编译后必须注入 jar：
  - `Ghidra/Framework/SoftwareModeling/build/libs/SoftwareModeling.jar`
  - `build/dist/ghidra_12.3_DEV/Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar`
- `applyFfiFields` 现在是 6 步 throw-only 校验（`:589-625`）。native 结果 `FfiDecodedResult` 字段：address/length/mnemonic/flowType/flows/delaySlotByteCount/delaySlotDepth/hasDelaySlots/isInDelaySlot/fallThrough/pcode/contextDeltas/status。
- Java `InstructionPrototype`（`SleighInstructionPrototype.java:417-427`）的 hashCode 由 `buf` 内容算、"Trust entirely in hash"，`instructProtoMap.computeIfAbsent` 复用 prototype。native 落地不能破坏 proto 的 hashCode 与缓存语义。
- native p-code 是近似（`pcode.uniqueCount`/const size 跨架构有差距），x86-32 已验证等价。

## 待设计的落地机制（交 builder 决策）

N1 的核心矛盾：`SleighInstructionPrototype` 的字段（mnemonic/flow/pcode/operands）由 Java `SleighInstructionPrototype` 构造函数 + `cacheInfo(buf,context,true)` 从 SLEIGH 决策树填充；native 提供的是等价字段的扁平 DTO。要把 native 结果真正写入，有三类可行手段，交 builder 评估后选一：

- **A. 反射/包内 API 覆写**：在 `applyFfiFields` 内通过包内可访问的 setter/字段（若 `InstructionPrototype`/`SleighInstructionPrototype` 提供）把 native 的 length/mnemonic/flow/pcode 写入 newProto，再照常 `computeIfAbsent`。优点改动集中；风险是字段可能 final/私有。
- **B. 用一个 FfiBackedInstructionPrototype 子类**：新增 `InstructionPrototype` 实现，构造时直接吃 `FfiDecodedResult`，实现 `getLength/getMnemonic/getFlowType/getFlows/getPcode/getInstructionMask` 等接口；`computeIfAbsent` 的 key 仍用 Java proto 的 hashCode（或 buf 内容 hash），value 放 FFI proto。优点语义清晰；风险是 `InstructionPrototype` 抽象方法多、delay slot/context 细节多。
- **C. native 结果只覆盖 p-code + flow**：保留 Java mnemonic/operand 渲染，但用 native 的 p-code/flow 覆写 newProto 的相应部分。最小可证伪（G7' dump 会变），但需验证与 Java 等价。

推荐先评估 A 的可行性（改动最小、语义完整），不可行再 B，C 作为快速验证 native 真生效的兜底。

## 执行步骤（交 implementing agent）

1. 写 N1 实现：在 worktree 产品代码中把 native 结果写入 proto，default off 灰度保留，fallback 完整。
2. `javac -proc:none`（261 classpath，见 E2E-BUILD.md）编译 exit 0；部署 8 class 到主仓库 build/classes + 注入两个 jar（PS 5.1 `CreateEntry`+`CopyTo`，先删旧 entry）。
3. G7'：加临时 `g7.forceFallback` 开关 + dump 脚本，跑 headless（`analyzeHeadless.bat` 主仓库，WinHelloCPP.exe，x86），要求 on vs off dump 不同（G7' PASS）且无 crash。
4. E2E oracle：跑 `run-multiarch.ps1 -Arch x86-32` 或等价 golden/candidate，compare-oracle.ps1 全 PASS，fallbackCount=0。
5. 删除 `g7.forceFallback` 等临时探针，重编译部署，确认主仓库产品源码零改动。
6. 写 `docs/disassembly/N1-HYBRID-RESULT.md` + 更新 decision-log（DA20）+ FOLLOW-UPS。

## 不做

- 不改 DLL / C++ shim / ghidra_disasm.h。
- 不扩到 ARM/x86-64/MIPS（B1 已记录 const size 差距未修）。
- 不做 N2 逻辑 port。
- 不把临时探针留在最终代码里。
