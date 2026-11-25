# 集成方案定性验收：进程内链路打通 ≠ native 接管解码

日期：2026-11-25
状态：**验收发现关键定性问题**，需用户决策后继续

---

## 1. 我核对到的事实

s13 + s14 落地后，`SleighLanguage.parse` 的 FFI 分支（`SleighLanguage.java:426-472`）实际执行序列是：

1. `exportContextWords(addr, context, inDelaySlot)` — 真实导出 context（已修好）
2. `ffiBackend.decodeOneWithContext(buf, words, archId, slaPath)` — **调用 native 解码**，拿到 `FfiDecodedResult r`（已修好：真实 slaPath、真实 context、字节偏移正确）
3. `applyFfiFields(newProto, r, inDelaySlot)` — **只是校验** r 的字段是否合法（`length>0` / `mnemonic` 非空 / `fallThrough==address+length` / context 一致）
4. **仍然用 Java 的** `new SleighInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null)` 构造 proto
5. **仍然用 Java 的** `newProto.cacheInfo(buf, context, true)` 填充所有指令字段（length/mnemonic/flow/pcode/operands/delaySlot）
6. `computeIfAbsent` + `getParserContext().applyCommits()` 全是 Java

关键代码行（`:589-625`）：`applyFfiFields` 的注释和实现明确写着 "acts as the **native-field availability gate**... The actual field population ... is performed by the reused `cacheInfo`"；s14 的 `INTEGRATION-FIX.md:39` 也承认 "applyFfiFields 仍是校验闸门 + Java cacheInfo 落地的等价实现，**未真正写入 native 字段到 SleighInstructionPrototype**"。

## 2. 由此得出的三个确定性结论

1. **native 解码结果被丢弃**。`r` 只参与校验，从不进入 `InstructionPrototype`。真正决定指令语义（length/mnemonic/flow/pcode/operands）的是第 5 步的 Java `cacheInfo`。
2. **功能恒等（no-op）**。FFI 分支与 Java 分支用完全相同的 `new SleighInstructionPrototype(...)` + `cacheInfo(...)`，且 `hashCode()` 由 buf 内容计算（`SleighInstructionPrototype.java:417-427` "Trust entirely in hash"）。两条分支对同一输入必然产出同一个 `InstructionPrototype` 对象。所以 G2（灰度关零差异）和 G3（E2E 8/8）**必然 PASS，但这不构成 native 生效的证据**——恰恰相反，它们证明的是 native 没改变任何东西。
3. **性能净开销**。每条指令多一次 FFM 调用 + context 导出（含反射）+ 一次 native 解码，结果丢弃。这是负收益。

## 3. 但它不是零价值

从"旁路 oracle"到这一步，确实打通了**真实 Ghidra 进程内**的整条链路：classloader 加载 `FfiDisassemblerBackend`、FFM 定位并调用 `ghidra_disasm.dll`、从 `SleighLanguage` 内部导出真实 context、传入真实 `.sla` 路径。这些在 headless 脚本里是验证不到的——只有放进产品代码路径才能证明"能在 Ghidra 里跑起来"。

所以准确定性是：**这是"进程内 FFI 链路打通 + 生产环境差分校验"，不是"native 接管解码"**。它实现了 m01857 目标的一半（native 代码真的在 Ghidra 进程里执行了），但没有实现另一半（native 产出成为权威）。

## 4. 为什么不能直接让 native 产出权威

核心矛盾（DA1-Q2 当时已记录，B1 再次证实）：**C++ Sleigh 只给 p-code；Java `SleighInstructionPrototype` 的完整语义（operands 渲染、精确 flow、delay slots）来自 Constructor 树的静态分析，native 无法等价提供**。

- B1 已证明：跨架构 p-code const size 8 vs 4；MIPS delay-slot 字段 native 不产；flow 是 p-code 近似（DA11）。
- 若强行用 native 字段构造 proto，会破坏 hashCode 语义与 operand/flow 正确性，8/8 等价立刻失守。

要让 native 成为权威，只有三条路：

| 方案 | 做法 | 代价 | 与最终目标一致性 |
|---|---|---|---|
| N1 混合模式 | native 只提供 p-code，operands/flow/delay 仍用 Java Constructor 树 | 中：需新增 native-backed proto 类 + p-code 桥 | 部分（p-code 是 native，其余 Java） |
| N2 逻辑 port | 把 Java Constructor-tree 语义分析移植到 native | 极大：等价于重写 SleighInstructionPrototype 核心（DA1 明确否决） | 完全，但成本不可接受 |
| N3 保持校验模式 | native 作为生产环境差分校验器，产出仍归 Java | 已落地 | 否（方向相反），但零风险 |

## 5. 我的建议

**不要带着"集成已完成"的错觉继续。** 建议先做一次**实证验收门禁**，把"native 是否真的生效"变成可证伪的命题：

- **门禁 G7（native 生效证明）**：故意在 native 结果里注入一个可观测差异（如让 `applyFfiFields` 对某条指令放宽校验后，强制 native 的 length 替换 Java 的 length），跑 headless 观察输出是否变化。若不变 → 证实 no-op；若变 → 证实 native 真正介入。
- 在此之前，**不要**把当前分支标为"集成完成"。

然后由用户选 N1 / N3：
- 若目标是"尽快让 native 真正产出部分字段" → N1 混合模式（我推荐，p-code 是 SLEIGH 最自然的 native 输出）
- 若目标是"零风险先打通进程内链路，接受它是校验器" → N3，把当前成果如实定名为"生产差分校验"并收尾

## 6. 当前状态

- s13 + s14 的产品代码改动在 worktree `D:\prog\github\ghidra-e2e-b1`（分支 `b1/multi-arch`），**未提交**（s13/s14 均未 commit），javac EXIT=0。
- 主仓库产品代码零改动。
- DLL 仍为 DA16 冻结版，未重建。
- 未跑 headless。
- 待用户决策：N1 / N3 / 先做 G7 实证门禁。
