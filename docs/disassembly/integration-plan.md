# 反汇编切片产品集成计划（有界 x86-32 落地）

日期：2026-11-25
状态：**待用户授权**（本文件为 docs-only 产物；落地需扩大 m02449 docs-only 约束到指定产品代码路径）

---

## 1. 为什么选这条路

最终目标（m01857 选 B）是「Ghidra 改造成 Rust-native 为主、Java 退为兼容壳」，衡量进展的唯一硬指标是 **native 代码是否真的进入 Ghidra 的执行路径**，而不是旁路 oracle 的分数。

| 切片 | 是否真正在 Ghidra 路径里 | 证据 |
|---|---|---|
| ① 反编译器 | ✅ 是 | Rust 二进制替换 `decompile.exe`，字节一致，GUI F5 用户确认 |
| ② 反汇编器 | ❌ 否 | 只有并排 oracle 验证；`applyFfiFields(...)` 仍是 `throw new UnsupportedOperationException("TODO")` |
| ③ ProgramDB | — | DA17 判定不值得完整复刻，暂存 |

因此：

- **不选 P1 修 native（选项①）**：B1 已证明差距是跨架构的语义近似（Java Constructor-tree flow vs C++ p-code），继续打磨一个**从不运行**的旁路 oracle 收益递减；修 const-size 只是补丁上的补丁，没有真实用户路径反馈。
- **不选 ProgramDB（选项③）**：DA17 已判定完整复刻 ROI 差，且它是最后一片，不该在第二片还没落地时跳过去。
- **选有界产品集成（选项②）**：把已验证的 FFI 解码真正接进 `SleighLanguage.parse`。x86-32 是唯一有 8/8 strictDiff=0 证据的架构（DA16），把落地范围**限定在该架构**，B1 暴露的差距全部留在白名单外，不影响已启用路径。

## 2. 范围

### 2.1 本次落地（in scope）

1. `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`
   - 按 `SleighLanguage.patch.md` 插入字段、构造期后端加载、parse 期 FFI 优先分派；失败/null 原样 fall through 到 Java。
   - 保持 `:391-392` Java 构造 + `:397-400` `computeIfAbsent`/`cacheInfo` + `:411-412` `applyCommits` 的原有调用顺序与参数，确保 hashCode 语义不变。
   - 实现 `applyFfiFields(...)`：把 FFI 解码结果映射到等价 `SleighInstructionPrototype`。
2. 新增 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`（取自 `impl/java-ffi/`，已修 4 处 JDK25/FFM 编译问题与 `setAtIndex` 指针 bug）。
3. DLL 部署：`ghidra_disasm.dll`（DA16 冻结版 2,559,488 B）放到运行时可解析路径，支持 `-Dghidra.disassembly.ffiBackend.dll=<abs path>` 覆盖。
4. 灰度：`-Dghidra.disassembly.ffiBackend.enabled` 默认 **false**；`-Dghidra.disassembly.ffiBackend.archList` 本次仅允许 `x86:LE:32:default`。

### 2.2 明确不做（out of scope）

- x86-64 / ARM / MIPS 不进入白名单，继续走 Java（B1 差距在这三者，不带着已知错误上线）。
- 不改 `compare-oracle.ps1` 规则、不改 `ghidra_disasm.h`、不重建 DLL。
- 不动 ProgramDB、不动反编译器切片。
- 不改 `SleighLanguage` 以外任何 `Ghidra/**` 产品源码。

## 3. 实施步骤

1. **授权后**在 worktree 新分支 `integration/x86-32` 落地上述 3 个产品文件变更；Java 编译用既有 javac 配方（91 个 build/classes + 170 个 jar）。
2. `applyFfiFields` 采用「Java 构造 + FFI 覆盖字段」路径；逐字段对照 `FfiDecodedResult`（length/mnemonic/flowType/flows/fallThrough/pcode/contextDeltas/status）。hashCode 依赖构造 id 而非解码内容（依据 `SleighInstructionPrototype.java:417-427` "Trust entirely in hash"），因此覆盖内部字段不破坏 `instructProtoMap`。
3. 异常契约：FFI 返回 null / status≠0 / 任何 `Exception` → 记 `lastError` 并 fall through 到原 Java 路径；灰度关闭时零行为差异。
4. 编译后先跑 `enabled=false` 全量回归，确认与基线字节一致；再跑 `enabled=true` + archList 白名单。

## 4. 验收门禁（全部必须通过）

| 门禁 | 判据 | 已有资产 |
|---|---|---|
| G1 Java 编译 | javac exit 0，5 个 class 产出 | `E2E-BUILD.md` 配方 |
| G2 灰度关闭零差异 | `enabled=false` 下 headless 导入 WinHelloCPP.exe，行为与未改前一致 | 主仓库 headless + `e2e-proj9` 配方 |
| G3 x86-32 E2E 保持 8/8 | 用现有 hook 重采 golden/candidate，`compare-oracle.ps1` PASS=8 FAIL=0 strictDiff=0 | `e2e-out9` / `DisasmOracleCaptureScript.java` |
| G4 GUI F5 | 用户实按 F5，反编译结果正常（复用阶段1 GUI 验证流程） | `ghidraRun.bat` + 用户确认 |
| G5 白名单外不受影响 | `-D...archList` 不含 ARM 时，ARM 程序走 Java 且结果一致 | ARM 样本 + B1 采集脚本 |
| G6 产品代码 diff 受控 | `git diff --name-only -- 'Ghidra/**'` 只出现本节 §2.1 枚举的 2 个源码文件 + DLL 部署产物（ignored） | git guard |

## 5. 风险与回退

- **主要风险**：`applyFfiFields` 触及 `SleighInstructionPrototype` 私有字段，Java 侧 Instruction/operand 表示可能与 FFI DTO 不完全同构。缓解：所有字段映射都有 Java fallback；任何异常立即回退。
- **回退**：灰度属性默认 false，出问题只需不设属性即可完全恢复 Java 路径；commit 粒度拆成「后端类落地」「SleighLanguage 分派」「applyFfiFields」三步，逐步 bisect。

## 6. 需要的授权

本次要突破 m02449 docs-only 约束，范围**仅限**：

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`
- 同包新增 `FfiDisassemblerBackend.java`
- DLL 部署到构建产物目录（ignored，非产品源码）

除这三项外，docs-only 约束不变。用户明确同意后即可开工。
