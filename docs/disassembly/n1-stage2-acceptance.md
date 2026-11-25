# N1 阶段 2 验收报告（p-code 由 native 提供）

日期：2026-11-25（Asia/Tokyo）
目标：`goal-db3a7018` — 让反汇编器的 p-code 也由 native（C++ SLEIGH，经 FFM 调 `ghidra_disasm.dll`）提供并真正写入 Ghidra 执行路径，不再由 Java 生成。
决策记录：`decision-log.md` DA22。设计：`n1-stage2-design.md`。探针报告：`N1-STAGE2-PROBE.md`。

## 1. 实现

| 项 | 内容 |
|---|---|
| 产品代码 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiBackedInstructionPrototype.java`（worktree `D:\prog\github\ghidra-e2e-b1`，未提交） |
| 机制 | `extends SleighInstructionPrototype`；构造期 `mapPcode(nativeResult.pcode, buf.getAddress(), lang)` 把 native `FfiPcodeOp`/`FfiVarnode` 转成 Ghidra `PcodeOp`/`Varnode` 存入 `nativePcode` 字段；覆写 `getPcode(InstructionContext, PcodeOverride)`（:99-102）直接返回 `nativePcode` |
| 转换规则 | spaceId 0=const / 2=unique / 4=register / 1,3=ram（默认空间），其他抛 `IllegalArgumentException`；操作序号用列表下标；转换异常即回落 Java（不抛给调用方） |
| 缓存一致性 | `super(...)` 构造保留 Java 树计算的 `hashCode`（`SleighInstructionPrototype.java:417-427` "Trust entirely in hash"），`SleighLanguage.parse` 的 `computeIfAbsent` 键不变 |
| 灰度 | 仅 `x86:LE:32:default` 默认开启（DA21）；其余架构 `archList` 不匹配 → 走 Java fallback |
| 探针 | 全部清理（源码 0 token；`FfiBackedInstructionPrototype.class` 7405B / sha256 `6eb1c70f61ac7b30fb321243efdc42ab18e2ca9af95a155a09dc72d3d876f4c3`；两个 `SoftwareModeling.jar` 一致；`tools/N1S2PcodeDumpScript.*` 已删） |

## 2. 五门禁结果（全部通过）

| 门禁 | 判据 | 实测 | 结论 |
|---|---|---|---|
| P1' 写入路径活着 | `pcodeApplied > 0` | 探针版：A（probe off）文件头 `pcodeApplied=12177`、headless 日志 `15222`；B（probe on）`6612` | PASS |
| P1'' 扰动探针证明 listing 由 native 驱动 | 魔数 `0xDEADBEEF` 进入 listing p-code | A `DEADBEEF` 出现 0 次；B 出现 **2846** 次；两侧 dump 各 14237 行，唯一系统性差异 = 魔数 offset 替换（`register:0000000c` vs `register:deadbeef`） | PASS |
| P2' 撤销扰动后等价 | x86-32 golden/candidate 全 PASS、fallback0、无 crash | 干净 jar，`$env:TEMP\n1-stage2-p2-final`：**PASS=8 FAIL=0 ERR=0 TOTAL=8**，每对 field agree 100%、Strict diffs=0、Normalized diffs=0 | PASS |
| G-B GUI F5 | 默认开启下 GUI 反编译正常 | javaw PID 5144（带 `-Dghidra.disassembly.ffiBackend.dll=`、未显式设 enabled → 默认 native 路径），用户确认 **F5 正常、无崩溃** | PASS |
| G-C 白名单外无回归 | ARM A/B dump 全等 | A/B 各 5 行、SHA256 全等 `BF1572E4A4B18A51A2801A00EACE3768167B1A9DAE246D79D58645C0860C6395`、DIFF_LINES=0 | PASS |

## 3. 产品边界

- `git diff --name-only -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`）——本阶段产品改动全在 worktree，主仓库未提交。
- 未改：`ghidra_disasm.h`、`ghidra_disasm_shim.cc`（本轮）、`compare-oracle.ps1` 规则、`ghidra_disasm.dll`（2,559,488B 冻结版）。
- 构建/部署：javac `-proc:none -encoding UTF-8`（258 项 classpath）EXIT=0；class 注入主仓库 `build/classes` + 两个 `SoftwareModeling.jar`（`build/libs`、`build/dist/ghidra_12.3_DEV/.../lib`）。

## 4. 已知限制（留未来，非本轮）

1. **operand 渲染与 `getPcodePacked` 仍走 Java**——阶段 2 只覆写 `getPcode(InstructionContext, PcodeOverride)`；`InstructionPrototype.java:302 getPcodePacked` / `:312 getPcode(context,int operandIndex)` 未覆写。
2. **跨架构 const varnode size 8(golden) vs 4(candidate)** 未修（x86-64/ARM/MIPS 共同，见 `MULTI-ARCH-VALIDATION.md` §2.5）；白名单挡在 x86-32 外。
3. **MIPS delay-slot 字段**未产（native 保守 0/NULL）。
4. **flow 仍为 p-code 近似**（非 Java Constructor-tree flowFlags）；CALLOTHER 忽略、间接/寄存器目标无静态 flows。
5. **生产发布**需把 `ghidra_disasm.dll` 放进 `Application.getOSFile` 可发现路径或设 `DLL_PATH_PROP`。

## 5. 结论

**N1 阶段 2 完成。** 反汇编器的 p-code 现由 native C++ SLEIGH 提供，并经 `FfiBackedInstructionPrototype.getPcode()` 真正进入 Ghidra 执行路径（P1'' 扰动实证）；x86-32 逐字段等价 Java 基线（P2' 8/8、strictDiff=0）；白名单外 ARM 安全 fallback（G-C）；GUI F5 正常（G-B）。至此路线 3 垂直切片②（反汇编/SLEIGH）的 native 化在 x86-32 上达到"length/mnemonic/flowType/flows/p-code 全字段 native"。