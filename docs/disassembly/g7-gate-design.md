# G7 实证门禁：native 是否真的介入 Ghidra 解码路径

日期：2026-11-25
状态：设计冻结，待执行
背景：s13+s14 的 FFI 集成编译通过，但 `SleighLanguage.parse` 的 FFI 分支中 native 结果 `r` 只在 `applyFfiFields` 被校验，指令字段仍全部由 Java `cacheInfo` 填充——结构性 no-op。G2/G3 必然 PASS 但不构成 native 生效证据。

---

## 1. 要回答的可证伪命题

| 命题 | 证伪方式 | 判据 |
|---|---|---|
| P1：native 解码真的在 Ghidra 进程内被调用且成功 | 计数器为 0 | `G7_OK > 0` → 成立；=0 → FFI 100% fallback |
| P2：`SleighLanguage.parse` 的 FFI 分支对最终指令产出有可观测影响 | 关闭该分支后输出不变 | 输出有差异 → 有贡献；输出完全一致 → **no-op 确认** |

两个命题独立。P1 成立只证明"native 跑了"，P2 成立才证明"native 生效"。

## 2. 探针设计（临时代码，验收后必须回退）

### 2.1 探针 A — 可达性计数器（FfiDisassemblerBackend.java）

- 增加 `static final java.util.concurrent.atomic.AtomicLong G7_OK_CALLS`。
- 在 `decodeOneWithContext` / `decodeManyImpl` 返回 OK 结果的路径上 `G7_OK_CALLS.incrementAndGet()`。
- 用静态 initializer 注册 JVM shutdown hook，退出时 `System.err.println("[G7] native_ok_calls=" + G7_OK_CALLS.get())`。
- 该探针**不影响功能**，只观测。

### 2.2 探针 B — 分支旁路开关（SleighLanguage.java）

- 在 `parse` 的 FFI 分支入口 `if (ffiEnabled && ffiBackend != null)` 改为：
  `if (ffiEnabled && ffiBackend != null && !Boolean.getBoolean("g7.forceFallback"))`
- 语义：`-Dg7.forceFallback=true` 时完全跳过 FFI 分支（等价于未集成），但 DLL 仍加载、计数器仍工作（计数来自 A 的 decode 路径，旁路时不增）。
- 该探针**只加一个条件**，不改任何字段写入逻辑。

### 2.3 观测脚本 — G7ProbeScript.java（docs/disassembly/tools/，sourcepath 编译）

- GhidraScript，`-postScript` 运行。
- 遍历 `currentProgram.getListing().getInstructions(true)`，把每条指令的 `getAddressAsString() | getMnemonicString() | getLength() | toString()` 逐行写到一个文件，路径从 `getScriptArgs()` 读（`-g7out <path>`）。
- **关键**：这条路径读的是真实 listing 指令，即经过 `SleighLanguage.parse` 的产物（与 oracle hook 的 `emitJava` 同源；不同于 candidate 分支的直接 `decodeManyWithContext`）——只有它才能反映 FFI 分支是否改变产出。
- 输出顺序按地址排序，保证两次可比。

## 3. 执行步骤

1. 在 worktree `D:\prog\github\ghidra-e2e-b1` 应用探针 A/B（subagent 改产品代码），编译（javac 配方见 E2E-BUILD.md，261~267 classpath）。
2. 部署编译产物到主仓库 `Ghidra/Framework/SoftwareModeling/build/classes/java/main/...`（ignored 构建产物）。
3. `G7ProbeScript.java` + sourcepath 副本放到 `docs/disassembly/tools/ghidra/...`（若需 import 任何新类）。
4. 主仓库 headless 两次采集，同一导入样本 WinHelloCPP.exe（x86:LE:32:default），同一 project 模板（不同 project 名避免冲突）：
   - **Run A**：`GHIDRA_HEADLESS_JAVA_OPTIONS='-Dghidra.disassembly.ffiBackend.enabled=true -Dghidra.disassembly.ffiBackend.archList=x86:LE:32:default -Dghidra.disassembly.ffiBackend.dll=<abs dll> -Xmx4G'`（无 g7.forceFallback）→ dump_A + stderr 日志（含 `[G7] native_ok_calls=`）
   - **Run B**：同上 + `-Dg7.forceFallback=true` → dump_B + stderr 日志
5. 判定：
   - `G7_OK_A`：从 Run A 日志读；>0 → P1 成立
   - `fc.exe dump_A dump_B`（或 Compare-Object）：完全一致 → P2 不成立 → **no-op 确认**；有差异 → 逐行列出差异并解释
6. 结果写入 `docs/disassembly/G7-GATE-RESULT.md`（含计数、dump 文件哈希、diff 摘要、结论）。
7. **回退**：删除探针 A/B 代码（恢复 s14 版本），重新编译部署，确认 `-Dg7.forceFallback` 不再存在；保留 `G7ProbeScript.java` 与结果文档作为证据。

## 4. 约束

- 所有产品代码改动只在 worktree，主仓库产品源码零改动（仅 ignored build/classes 部署）。
- 不改 DLL、不改 compare-oracle.ps1、不改 ghidra_disasm.h。
- 探针是临时的：G7 结束后产品代码恢复到 s14 状态（no-op 集成原样），不宣称"集成完成"。
- 两个 run 必须同一样本、同一 archId、同一 hook 脚本；唯一变量是 `g7.forceFallback`。

## 5. 预期结论（结构性分析先行）

按读码结论，预期：`G7_OK_A > 0` 且 `dump_A == dump_B` → P1 成立、P2 不成立 → **native 真的在跑，但结果被丢弃，是功能 no-op**。若实测偏离此预期，以实测为准并重新定性。
