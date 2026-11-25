# N1 阶段 2 设计：p-code 由 native 提供并写入执行路径

日期：2026-11-25 · 目标：goal-db3a7018-f326-44c8-886e-2805a76ba17b · 关联：DA20（N1 阶段1）/ DA21（默认开启冻结）

## 1. 目标与范围

让 `FfiBackedInstructionPrototype` 覆写 `getPcode(InstructionContext, PcodeOverride)`，把 native（C++ SLEIGH 经 FFM 调 `ghidra_disasm.dll`）返回的 `PcodeOpRawFlat` 转成 Ghidra `PcodeOp[]`，使 **Ghidra listing / 分析看到的 p-code 来自 native**，而非 Java SLEIGH。

**范围锁定**：仅 `x86:LE:32:default`（唯一 p-code 已 E2E 8/8 等价的架构）；白名单外一律 Java fallback。跨架构 const-size 8vs4、MIPS delay-slot 留未来（DA18/B1）。

**不做**：operand p-code 重载 `getPcode(context, operandIndex)`、`getPcodePacked()`（decompiler 走此路径，仍 Java）、operand 渲染、改 DLL/ABI/compare 规则。

## 2. 已侦察事实（file:line 证据）

| 事实 | 证据 |
|---|---|
| `getPcode(InstructionContext, PcodeOverride)` public 非 final，可覆写 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/lang/InstructionPrototype.java:290` |
| Ghidra p-code 构造范式：`new Varnode(space.getAddress(offset), size)` + `new PcodeOp(instrAddr, oplist.size(), opcode, invn, outvn)` | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/PcodeEmitObjects.java:109-126` |
| `PcodeOp` 构造重载 `(Address, int sequencenumber, int op, Varnode[] in, Varnode out)` | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/pcode/PcodeOp.java:186` |
| native DTO：`FfiPcodeOp{opcode,seqOffset,seqIndex,output,inputs}` / `FfiVarnode{spaceId,offset,size}` | `docs/disassembly/impl/java-ffi/.../FfiDisassemblerBackend.java`（worktree 同包）:735-764 |
| native p-code 已被 FFI 后端完整解析进 `FfiDecodedResult.pcode`（best-effort，含 output/inputs） | 同文件 :590-632 |
| x86-32 已验证的 space 映射（oracle spaceMap）：0=const,1=ram,2=unique,3=ram,4=register | `docs/disassembly/tools/DisasmOracleCaptureScript.java:155-169` |
| Java AddressFactory 提供 `getConstantSpace()/getUniqueSpace()/getRegisterSpace()/getDefaultAddressSpace()/getAddressSpace(int)` | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/address/AddressFactory.java:66,90,139,144,154` |
| 当前 FFI 分支构造 `FfiBackedInstructionPrototype` 并 computeIfAbsent/applyCommits | worktree `SleighLanguage.java:425-473` |

## 3. 实现机制（交 subagent 落地）

### 3.1 构造期转换（一次性，缓存到字段）

在 `FfiBackedInstructionPrototype` 构造时，把 `nativeResult.pcode` 转成 `PcodeOp[] nativePcode` 保存；覆写 `getPcode(InstructionContext, PcodeOverride)` 返回该数组（不要每次重算）。

- **instrAddr**：构造时保存 `buf.getAddress()`，作为 `PcodeOp` 的 Address 参数（与 `PcodeEmitObjects.dump` 的 `instrAddr` 一致）。
- **Varnode 映射**（spaceId → Java AddressSpace，映射失败则整条 native 分支 fallback 到 Java）：
  - `0` → `lang.getAddressFactory().getConstantSpace()`
  - `2` → `getUniqueSpace()`
  - `4` → `getRegisterSpace()`
  - `1`/`3` → `getDefaultAddressSpace()`
  - 其他 → 视为 unsupported，触发 fallback（不要静默映射成 ram）
  - `new Varnode(space.getAddress(v.offset), v.size)`
- **opcode**：`FfiPcodeOp.opcode` 已是 PCODE_* 数值（0..74），直接传给 `PcodeOp`。
- **序号**：用 ordinal `i`（与 Java `PcodeEmitObjects` 的 `oplist.size()` 一致）；native `seqOffset/seqIndex` 仅作诊断，不直接用作 SeqNum（oracle N3 已证明编号方式不同但顺序一致）。
- **output**：null 则 outvn=null。
- **inputs**：按顺序 `new PcodeOp(instrAddr, i, opcode, invn, outvn)`。
- **PcodeOverride 参数**：忽略（native 侧已应用 override）；在 javadoc 注明。
- **失败策略**：转换中任何异常（未知 spaceId、非法 opcode、Varnode 构造失败）→ `FfiBackedInstructionPrototype` 构造失败 → `SleighLanguage.parse` 现有 `catch(Throwable)` 回退纯 Java 路径（:469-472），不污染 `instructProtoMap`。

### 3.2 与 hashCode/缓存的一致性

子类不覆写 `hashCode`/`equals`，super 构造仍算 Java-tree hash → `computeIfAbsent` key 与纯 Java 路径一致（DA20 已验证）。native p-code 与 Java p-code 在 x86-32 已 E2E 8/8 逐字段等价，因此共享缓存条目安全。

## 4. 验收门禁（G7 风格三门禁 + 两项回归）

| 门禁 | 判据 | 证据形态 |
|---|---|---|
| P1' 写入证明 | 临时计数 `native_pcode_applied_calls > 0`（`getPcode()` 被调用且返回 native 数组） | headless 日志 property |
| P1'' 路径证明（扰动探针） | **验收期内临时**注入可辨识错误值到 native p-code（如把第一条 op 的 output offset 改成固定魔数），dump listing 的 `instruction.getPcode(true)` 必须出现该魔数；证明 listing p-code 由 native 驱动 | 探针版本 dump A vs B 不同 |
| P2' 正确性 | 撤销扰动后：x86-32 golden/candidate 8 对全 PASS、strictDiff=0、fallback=0、无 crash；且**新增一项**：listing 的 `instruction.getPcode(true)` 与 native `decodeOneWithContext().pcode` 逐字段一致（防止 oracle 只比了 decode 结果、没比 listing 实际消费） | compare-oracle 结果 + p-code dump 比对 |
| G-B 回归 | GUI 默认开启 F5 正常、无 hs_err（复验） | 用户确认 |
| G-C 回归 | ARM listing dump A(enabled=false) vs B(enabled=true+archList仅x86-32) 仍全等 | dump SHA256 |

**P1'' 探针必须在验收后删除并重新编译注入干净 jar**（沿用 s16-cleanup 流程）。

## 5. 约束

- 只写：worktree `D:/prog/github/ghidra-e2e-b1` 内 `SleighLanguage.java`、同包 `FfiBackedInstructionPrototype.java`/`FfiDisassemblerBackend.java`（如需诊断）、`docs/disassembly/**`。
- 不改：`Ghidra/**` 主仓库源码、DLL/C++ shim、`ghidra_disasm.h`、`compare-oracle.ps1`、ABI 冻结文档。
- 编译部署：javac 单文件（classpath 见 `D:/prog/github/ghidra-e2e/E2E-BUILD.md`，约 261-267 条）+ 注入主仓库两个 `SoftwareModeling.jar`（PS5.1 ZipArchive `CreateEntry`+`CopyTo`，jar 是运行时权威）。
- subagent 由原 `s17-n1-hybrid` 续跑；耗尽只在原 agent send_message 续，不新派、不接手。

## 6. 已知限制（本阶段明确不做）

1. operand p-code 重载仍 Java；`getPcodePacked()`（decompiler 用）仍 Java —— 即 decompiler 看到的 p-code 不变，只 listing/分析变。
2. 跨架构 const-size 8vs4、MIPS delay-slot、`_nop` 命名差异（B1/DA18）不变。
3. p-code 分支目标 label 修复依赖 native 已解析好（C++ `dump` 阶段）；不做 Java 侧二次 label 修复。
4. 若 native p-code 某 op 的 spaceId 无法映射（如新架构的 stack/FSPEC space），整条 fallback Java，不静默降级。
