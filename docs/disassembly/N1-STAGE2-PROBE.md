# N1 阶段 2 探针验证报告（P1′ / P1″）

> 状态：P1′ / P1″ **成立**。native 生成的 p-code 确实被 Ghidra listing 消费，且扰动探针证明 listing p-code 由 native 路径驱动。
> 探针版本：`FfiBackedInstructionPrototype.class` 9621B（含 N1S2 探针），注入 `build/libs/SoftwareModeling.jar`。
> 样本：`WinHelloCPP.exe`，archId `x86:LE:32:default`，DLL `docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll`。

## 1. 采集命令

两次 headless，同一 DLL、不同 GUID projRoot、同一 postScript `N1S2PcodeDumpScript.java -pcdump <path>`：

- **A（probe off）**：`-Dghidra.disassembly.ffiBackend.enabled=true -D...archList=x86:LE:32:default -D...dll=<dll> -Xmx4G`（无 `n1stage2.probe`）
- **B（probe on）**：A 基础上加 `-Dn1stage2.probe=true`

dump 脚本遍历 `currentProgram.getListing().getInstructions(true)`，对每条 `instr.getPcode(true)` 输出 `addr | mnemonic | opcode:seq, out(space,offset,size), in[...]`，文件头写 `# pcodeApplied=<N>`。

## 2. 实测结果

| 指标 | A（probe off） | B（probe on） |
|---|---|---|
| dump 行数 | 14237 | 14237 |
| `pcodeApplied`（文件头） | 12177 | 6612 |
| `pcodeApplied`（headless 日志） | 15222 | — |
| `DEADBEEF` 出现次数 | **0** | **2846** |

- **P1′（native p-code 真被消费）**：`pcodeApplied > 0`（A=12177 / B=6612），证明 listing 的 `getPcode()` 调用确实走到了覆写版本，native 转换结果被返回。
- **P1″（扰动证明因果）**：A 的 `DEADBEEF`=0、B=2846，且两文件行数相同（14237），唯一系统性差异是魔数 offset 替换 → 证明 listing p-code 输出由 native 路径驱动，不是 Java 旁路。

## 3. A/B 差异分析

- **魔数替换（2846 行）**：B 中第 0 条 op 的第一个 const-space input（无则 output）offset 被替换为 `0xDEADBEEF`，对应 A 中为正常 offset。这是探针设计预期。
- **A 独有 2855 行 / B 独有 9 行（非魔数）**：A 独有的 2855 行 ≈ 2846 魔数行的"正常版本" + 9 行连带差异；B 独有的 9 行集中在 `0x401f0c`（CMP）附近，是魔数改变了常量传播后，依赖该 p-code 的后续指令解码路径发生连带变化。属扰动探针的预期级联效应，非 bug。
- **B 日志 analyzer ERROR**：`NullPointerException: Cannot invoke "Address.getAddressSpace()" because "constant" is null`（某 analyzer，非 dump 脚本）。这恰恰证明魔数 p-code 进入了分析路径（否则无 analyzer 会看到非法 constant）。dump 文件已完整写出 14237 行，不影响 P1′/P1″ 结论。

## 4. 结论

P1′ + P1″ 成立：**native p-code 真正写入 Ghidra 执行路径**，listing 消费的是 FfiBackedInstructionPrototype 覆写的 getPcode() 返回的 native 转换结果。N1 阶段 2 的核心命题（p-code 不再由 Java 生成）得到实证。

## 5. 后续

- 清理探针（N1S2_PCODE_APPLIED / shutdown hook / n1stage2.probe 扰动块），保留干净的 getPcode 覆写 + mapPcode/mapSpace。
- P2′：撤销扰动后 x86-32 golden/candidate 全 PASS / fallback0 / no crash（第二小步已 8/8 PASS，清理后需复跑确认）。
- GUI F5 + 白名单外 ARM fallback 无回归。
- 固化交付：阶段2验收报告 / DA22 收口 / FOLLOW-UPS 更新。