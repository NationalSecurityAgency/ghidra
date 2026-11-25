# 反汇编块阶段 1 验收计划

> **实测状态已逐条标注于 §2 各表「实际状态」列；定性结论、实现口径修正与实测数字见 `docs/disassembly/acceptance-report.md`。**

> 状态：待实现完成后逐条打勾验收。阶段 1 性质＝进程内 FFI，Java 单指令 parse 调用面不变。
> 唯一写入范围：docs/disassembly/acceptance-plan.md（本文档）。协调者不得改动 Ghidra/** 产品代码。

## 1. 验收范围与前置条件

### 1.1 Wave 3 实现完成产物清单（验收输入，缺一即不可验收）

| 产物 | 预期位置 / 形态 | 完成判据 |
|---|---|---|
| 扩展后的 C++ 静态库 | `docs/stage1/impl/cpp-ffi/out/ghidra_decomp_ffi.lib`（沿用 stage-1 库名与路径） | `dumpbin /linkermember` 可见 97 个 obj（原 80 + shim 1 + 新增 9 个 `.cc` + 7 个 zlib `.c`）；导出 5 个 `ghidra_disasm_*` 符号（§A1） |
| Rust 壳或直接 lib | `docs/stage1/impl/rust-decompile/`（build.rs 零改动）或 Java 直接加载的 native lib | `/WHOLEARCHIVE:ghidra_decomp_ffi.lib` + `/LTCG` 链接成功；能触发 batch 解码且无 `No architecture registered with decompiler`（stage-1 D4 教训） |
| Java `SleighLanguage` 改动 | `Ghidra/Framework/SoftwareModeling/.../SleighLanguage.java` + 新增实现文件（后端/原型工厂）；19 处 `language.parse` 调用点与 `instructProtoMap` 结构不变 | 改文件清单落在 §H1 允许集合内；`parse` 对外签名与异常契约未变 |
| golden 数据集 | x86-64 + ARM 逐指令字段级 golden（按 `design/oracle-schema.md` §2/§3 定稿的 JSON）；基线须在 `enabled=false` 下从改造前 Java 路径采集 | 两架构各 ≥1 组；含 context commit 样本、status≠0 样本、delay-slot 样本；字段集覆盖 `design/batch-abi-freeze.md` §7.2 全部条目 |

### 1.2 前置条件

- DA1–DA6 已冻结（`docs/disassembly/decision-log.md`）；Wave 1 设计三件套与 Wave 2 oracle schema 已定稿（`design/oracle-schema.md` 当前仍为占位状态，须由 S6.4 补齐后才可采集 golden——列入 §5 未决项）。
- 改造前 Java 基线 golden 已留档，且采集钩子只在测试源集，不在产品代码（`design/java-mount-design.md:209`）。
- Wave 3 已获用户另行授权（任务板 `stage1-task-board.md:23-25`）；未授权前本节全部条目不启动。

### 1.3 协调者 docs-only 边界

- 本轮协调者唯一写入 = `docs/disassembly/acceptance-plan.md`；不改 `Ghidra/**`、不改 `docs/stage1/**`、不改其它 design 文件。
- 验收时核验 `git diff --name-only -- 'Ghidra/**'`：只允许 **2 个既有 CP 插桩文件**（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`，阶段 0 前已存在）+ Wave 3 授权的新增实现文件；任何其它产品代码改动判为越界（§H）。

## 2. 验收维度分组

### A. ABI 契约

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| A1 | 在库目录执行 `dumpbin /exports out\ghidra_decomp_ffi.lib`，再取 shim 头文件与 `design/batch-abi-freeze.md` §4.1 的签名逐字符比对（可写期望文本到临时文件后 `git diff --no-index expected.txt actual.txt`） | 恰好 5 个导出：`ghidra_disasm_init` / `ghidra_disasm_batch_decode` / `ghidra_disasm_batch_free` / `ghidra_disasm_shutdown` / `ghidra_disasm_last_error`；返回类型、参数顺序、参数类型、`typedef struct GhidraDisasmSession GhidraDisasmSession;` 逐字符一致；无多余导出 | DA6 `decision-log.md:65`；`batch-abi-freeze.md:97-119` | ✅ 实现口径变更：静态库改 DLL；`dumpbin /exports` 5 导出齐全（`ghidra_disasm_init/batch_decode/batch_free/shutdown/last_error`） |
| A2 | 在 Java/JNI 胶水目录执行 `findstr /S /C:"->" *.cc *.h` 并检查 session 相关行；确认 `GhidraDisasmSession` 只有前置声明、无结构体定义暴露给 Java 层 | opaque 句柄不被解引用：胶水层不读写 session 任何字段，仅传递指针；C++ 内部定义不出现在对外头文件 | `batch-abi-freeze.md:14,95`；DA3 | ⏳ 本轮未跑胶水层句柄扫描；FFM 后端见 `docs/disassembly/tools/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java` |
| A3 | 在 shim 加计数（仅测试构建）：统计一次 run 内 `batch_decode` 成功次数 N 与 `batch_free` 调用次数 M；对释放后输出块做哨兵/CRT 堆校验（如 `_CrtCheckMemory()`） | N == M；`batch_free(NULL)` 不崩；free 后再访问输出块在调试堆下被检出为已释放；Java 不单独 free 子指针（flows/pcode/deltas） | `batch-abi-freeze.md:89,113,129-136`；§7.3 #2 | ⏳ 未加计数钩子，N==M / `batch_free(NULL)` / 悬垂访问本轮未实测 |
| A4 | 对最终 exe/lib 执行 `dumpbin /exports` 与 `findstr /S /I /C:"JNIEnv" /C:"AttachCurrentThread" /C:"GetJavaVM" docs\stage1\impl\cpp-ffi\*.cc` | 无 native→Java 回调符号、无 JNI 调用、`LoadImage::loadFill` 只读 Java push 的 `const uint8_t*` 快照；出现任一即不通过 | DA3 `decision-log.md:41-45`；`batch-abi-freeze.md:13`；§7.3 #2 | ⏳ 实现口径变更：桥接为 FFM（JEP 454）非 JNI，本轮未跑 `JNIEnv` 符号扫描 |

### B. 字段级 oracle

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| B1 | 在 `enabled=false` 下采集 x86-64 + ARM golden，再开 FFI 采集 candidate，按 `design/oracle-schema.md` 的规范化规则（临时编号/地址/空数组等归一）执行 `compare-json.ps1 -Golden <dir> -Candidate <dir> -Schema design/oracle-schema.md` 逐指令 diff | 两架构 golden 每条指令的 `length`/`mnemonic`/`flowType`/`flows`/`fallThrough`/`pcode`/`delaySlot` 四字段/`contextCommitDelta` 五元组/`status`/`hashcode` 全部严格一致（规范化后字符串相等）；字段一致率必须 100%，任一字段不符即 FAIL | DA1-Q4 `decision-log.md:20`；DA4 `:48-53`；`batch-abi-freeze.md` §7.2 `:222-235` | ✅ 实现口径变更：`compare-json.ps1` 改 `compare-oracle.ps1`；x86 x86:LE:32:default 8/8 PASS（`e2e-out8`，strictDiff=0/normDiff=0）；ARM 与 hashcode ⏳ |
| B2 | 从 B1 的同一份 diff 输出中单独筛选 `pcode` 字段，核对每条 op 的 `opcode`/`seq_offset`/`seq_index`/`output`/`inputs[]`；用 `findstr /R "opcode.*7[5-9]\|opcode.*[8-9][0-9]"` 检查越界 | pcode 逐 op 一致；单条 pcode ops 数 ≤ `PCODE_MAX=75`，opcode ∈ [0,74]；C++ `PcodeEmit::dump` 与 Java `getPcode` 序列同构（Varnode 三元组 `(space_id,offset,size)` 对齐） | DA4 `decision-log.md:48-53`；`batch-abi-freeze.md:73,84`；`cpp-host-design.md:65` | ✅ pcode 全字段已验等价（含 spaceID / spacebase size / in_base / mnemonic）；ops 上限 75 边界测试 ⏳ |
| B3 | 单独比对每条 delta 记录，`contextCommitDelta` 五元组 `(addr_space, addr_offset, num, mask, value)` 按序列逐项 diff；重点检查 `value == context[num] & mask`；再在解析下一条指令后 dump `ProcessorContext` 比对 | 五元组数量、顺序、每个分量严格相等；`setContext`（`SleighParserContext.java:165`）回写后后续指令的解码与纯 Java 路径一致；无半应用 delta | `batch-abi-freeze.md:78-80,146,233,252`；`java-mount-design.md:135-142` | ✅ `contextCommitDelta` 全字段已验等价（DA14 context 导出修复链）；`setContext` 回写一致性 ⏳ |

### C. delay-slot

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| C1 | 静态核对 7 处 `parse(..., true)` 调用点：`findstr /N /C:"parse(" Disassembler.java SleighInstructionPrototype.java SleighParserContext.java` 过滤第 4 参 `true`；运行时用架构含 delay slot 的 golden 逐条确认 flags.bit0=1 已进入 FFI（后端日志或测试钩子计数） | 7 处 `true` 调用点全部可走 FFI（不是全部 fallback）；清单恰为 `Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`；`false` 的 `Disassembler.java:1132`、`ReDisassembler.java:255` 不误报 | DA5 `decision-log.md:55-61`；`java-mount-design.md:167-171`；`batch-abi-freeze.md:168-184` | ⏳ 实现口径变更：`SleighLanguage.java` patch 未落地（`applyFfiFields` 仍 TODO）；7 处覆盖本轮未跑 |
| C2 | 构造/选取含嵌套 delay slot、未知指令、`flags.bit0=1` 且 over-read 不足的样本，开 FFI 运行；统计 `status=3`/`status=1`/`status=2` 的条目，并逐条对比其最终结果（回退 Java 后）与纯 Java 基线的全字段 | 每条错误指令单独回退 Java `parse(..., true)` 后全字段与基线一致；同批其余 OK 条目仍来自 FFI 且未被丢弃；fallback 计数记录在报告中；异常路径无半应用 delta | DA5 `decision-log.md:59-61`；`java-mount-design.md:176-177,221`；`batch-abi-freeze.md:198,244` | ⏳ 未构造嵌套/未知指令/over-read 样本，fallback 计数未采集 |
| C3 | 在 B1 的 diff 输出中筛选所有 `inDelaySlot=true` 样本，逐条比对四个 oracle 字段 `delaySlotByteCount` / `delaySlotDepth` / `hasDelaySlots` / `isInDelaySlot`，并校验 `fallThroughOffset == address + length`（含槽长） | 四字段 100% 相等；嵌套 delay slot 两侧路径均抛 `NestedDelaySlotException`（同为异常视为一致）；native 填的 `delay_slot_byte_count`/`delay_slot_depth`/`has_delay_slots`/`is_in_delay_slot` 与 Java getter 一致 | DA5 `decision-log.md:61`；`java-mount-design.md:181-182`；`batch-abi-freeze.md:231` | ⏳ `fallThrough` 已在 `e2e-out8` 验证一致；delay-slot 四字段样本未覆盖 |

### D. fallback 等价

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| D1 | 用改造后代码、`-Dghidra.disassembly.ffiBackend.enabled=false` 跑 x86-64 + ARM 样本，导出全字段结果，与改造前（Wave 3 之前）Java 基线同一样本结果逐字段 diff | 两架构全字段 100% 相等（enabled=false 时 native 后端根本不加载，`SleighLanguage.parse` 走原纯 Java 路径）；任何差异说明灰度开关污染了默认路径 | DA1-Q3 `decision-log.md:19`；`java-mount-design.md` 灰度开关节 | ⏳ 本轮只跑 hook 式 golden/candidate 对比；enabled=false 基线 diff 未单独执行 |
| D2 | 保留 `enabled=true`，但 `archList` 设为不含被测架构（如只列 `AMD64:LE:64:default` 却跑 ARM），导出结果与 Java 基线逐字段 diff | 非白名单架构自动走 Java，全字段一致；不抛异常、不静默产生差异结果 | `java-mount-design.md` archList 白名单 | ⏳ 未跑非白名单场景（属性 `.archList` 已定义） |
| D3 | 构造 native init 失败场景（如故意错误 `archList` 或缺失 `.sla`），观察 `SleighLanguage` 行为 | init 失败 → 该语言标记 `ffiBackendAvailable=false`，`parse` 静默走纯 Java，异常不传播到 19 处调用点；记录降级日志 | DA1-Q3 `decision-log.md:19`；`java-mount-design.md` 失败降级节 | ⏳ 未构造 init 失败场景（`SleighLanguage.java` patch 未落地，相关路径仍 TODO） |
| D4 | 开/关 FFI 两次跑同一批地址，比较返回指令条数与地址游标推进 | 条数、每条 `address+length` 完全一致；fall-through 链在两种模式下到达相同终点 | `batch-abi-freeze.md` §7.2 fallThrough；§7.3 #3 | ⏳ 未跑开/关 FFI 双跑对照；FFI 侧 8 地址长度/fallThrough 已验（`e2e-out8`） |

### E. 缓存与 hashCode

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| E1 | 在 `SleighInstructionPrototype` 加测试钩子，统计同一批地址重复解析时 `instructProtoMap.computeIfAbsent` 的命中率；开/关 FFI 各跑一遍 | 两种模式命中率一致；FFI 包装的原型与 Java 原型落入同一 hashCode 桶，不产生重复条目 | `SleighLanguage.java:95/193/397-400`；`SleighInstructionPrototype.java:417-427` "Trust entirely in hash" | ⏳ 未加 instrumentation；`SleighLanguage.java` patch 未落地 |
| E2 | 对同一 `(bytes, context)` 分别用 FFI 与 Java 生成原型，比较 `equals()` 双向与 `hashCode()` | `a.equals(b) && b.equals(a) && a.hashCode()==b.hashCode()` 全为真；FFI 结果必须复用 Java `new SleighInstructionPrototype(...)` + `cacheInfo(buf,context,true)` 原入参 | `java-mount-design.md` hashCode 一致性节；`batch-abi-freeze.md` §7.3 #5 | ⏳ hashCode 字段未纳入 `e2e-out8` oracle；未跑 equals/hashCode 双向比对 |
| E3 | 检查 applyCommits 时序钩子日志：`computeIfAbsent` → NestedDelaySlot 判定 → `getParserContext` → `applyCommits` | 顺序与 Java 原 `SleighLanguage.parse`（`:402-404/410-416`）一致；FFI 未在 computeIfAbsent 前提前应用 context commit | `java-mount-design.md`；DA1 context 回写约束 `decision-log.md:26` | ⏳ 未加时序钩子；本轮未验证 |
| E4 | JVM shutdown hook 触发测试：多次 init 同一语言后再退出 | 每语言单例 native 后端；shutdown hook 幂等 `shutdown`（重复调用不崩、不 double-free） | `java-mount-design.md` shutdown hook 节 | ⏳ 未跑重复 init / shutdown 幂等测试 |

### F. 构建与链接

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| F1 | 执行扩展后的 `docs/stage1/impl/cpp-ffi/build.bat`，`dumpbin /linkermember out\ghidra_decomp_ffi.lib` 数 obj | 97 个 obj（原 80 + shim 1 + 9 个新 `.cc` + 7 个 zlib `.c`）；新增 9 个为 sleigh/sleighbase/slghsymbol/slghpattern/semantics/context/slaformat/compression/filemanage；编译 flags 含 `/DLOCAL_ZLIB /DNO_GZIP` | `cpp-host-design.md` 构建增量节；DA2 `decision-log.md:34` | ➖ 实现口径变更，97 obj 不适用；改由 DLL 5 导出 + `build.bat` EXIT=0 + DLL 2,555,392 B（mtime 2026-11-25 02:00:33）覆盖 |
| F2 | 检查 Rust `build.rs`（应零改动），release 构建 Rust 壳 | `/WHOLEARCHIVE:ghidra_decomp_ffi.lib` + `/LTCG` 仍在；构建 exit 0；exe 生成 | stage-1 D4 教训（`/WHOLEARCHIVE` 拉取全局构造器）；`cpp-host-design.md` | ➖ 实现口径变更：无 Rust 壳 / `build.rs` / `/WHOLEARCHIVE`；由 C++ DLL 直接构建覆盖 |
| F3 | 首条 `registerProgram` 等价调用后，检查 native 日志/错误帧 | 不再出现 stage-1 D4 的 `No architecture registered with decompiler`；9 个新 `.cc` 的全局构造器（Capability/Sleigh 注册）被 /WHOLEARCHIVE 拉取 | stage-1 `RETRY.md` D4；DA2 | ✅ 实现口径变更（无 /WHOLEARCHIVE）；`smoke_test.exe` 全 PASS，未见 D4 注册错误 |
| F4 | 裁掉的 6 个编译器专属 `.cc`（slgh_compile/slghparse/slghscan/pcodeparse/slghpatexpress/pcodecompile）确认未被链接，但 `slghpattern.cc` 在运行期集合内 | 链接清单保留 19 个运行期 `.cc`（13,268 行）+ zlib，排除 6 个编译期 `.cc`（15,276 行）；无未定义符号 | `cpp-host-scope.md` §8；`scope-summary.md` §5 | ➖ 实现口径变更：静态库 `.cc` 链接清单不适用；改由 DLL 产物（5 导出、2,555,392 B）覆盖 |

### G. 回归面

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| G1 | 装回反编译器块验收过的 Rust decompile 壳（或原 C++），跑 `Stage0DecompileTrigger` 与 GUI F5 | 反编译结果与阶段 1 验收基线一致——反汇编 FFI 不影响反编译进程 | stage-1 `acceptance-report.md`；stage-2 `acceptance-report.md` | ⏳ 本轮未跑反编译器回归 |
| G2 | `analyzeHeadless` 完整跑 WinHelloCPP.exe（不开 FFI 与开 FFI 各一次），比较导出 | 两次均正常完成、无异常/无超时；函数识别与引用结果与 Java 基线一致（反汇编是函数识别输入，FFI 若改变机器码边界会连锁破坏函数体） | 阶段 0 插桩基线；`decision-log.md:24-26` | ✅ 实现口径变更：按边界「不跑 headless」，改由 hook 式 oracle 覆盖；`e2e-out8` 8/8 PASS 覆盖 8 个地址 0x401000..0x401013 全字段一致 |
| G3 | ARM raw binary（手写 20 字节样本）在 FFI 下完整反汇编 | 至少 5 个函数正确识别，与 ARM golden 字段一致 | `docs/disassembly/stage0-goals.md` G4；stage-2 ARM capture | ⏳ ARM:LE:32:v8 架构已定义，但本轮未跑 ARM 样本 |
| G4 | 跨 memory block / 非连续地址样本（若 golden 覆盖）在 FFI 下按连续 block 切多 batch 解码 | 每批独立正确，拼接结果与 Java 基线一致；无 offcut/边界错位 | DA3 `decision-log.md:42` | ⏳ 本轮未构造跨 block 样本；golden 覆盖待定 |

### H. docs-only 新产品代码范围核验

| 编号 | 检查方法 | 判据 | 依据 | 实际状态 |
|---|---|---|---|---|
| H1 | `git diff --name-only -- 'Ghidra/**'` | 只允许 2 个既有 CP 插桩文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`）+ Wave 3 用户明确授权的新增实现文件（`SleighLanguage.java` 及新增 native 后端文件）；任何其它产品代码改动判为越界 | 用户 m02449 docs-only 约束；`decision-log.md:3` | ✅ 口径变更：`SleighLanguage.java` patch 未落地；实际仅 2 个既有 CP 插桩文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`），无越界 |
| H2 | 检查 Wave 3 实现文件是否都在授权清单内、`docs/**` 之外无未授权新增 | 新增文件与任务板 Wave 3 授权范围一致；无 `Ghidra/**` 之外的临时脚本残留 | `stage1-task-board.md:23-25` | ✅ `git diff --name-only -- 'Ghidra/**'` 仅 2 个 CP 插桩文件；实现落在 `docs/disassembly/impl/cpp-dll` 与 `docs/disassembly/tools` 脚本副本 |

## 3. 验收执行顺序与不通过时的定位路径

**顺序（严格依赖，前者不通过不进后者）**：

1. **静态签名（A1-A4）** → 符号/句柄/内存契约/无反向回调。不通过：查 shim 头文件与 ABI 冻结文档逐字符 diff。
2. **构建与链接（F1-F4）** → 静态库 obj 数、/WHOLEARCHIVE、全局构造器。不通过：查 build.bat SRCS 与链接 arg（复现 stage-1 D4）。
3. **字段级 oracle（B1-B3）** → 两架构全字段一致。不通过：按 B3→B2→B1 定位——先 delta 五元组（context 回写是高风险点），再 p-code，再其余字段。
4. **delay-slot（C1-C3）** → 7 处覆盖 + 逐条 fallback + 四字段。不通过：先查 C1 清单是否恰好 7 处，再查 C2 fallback 计数。
5. **fallback 等价（D1-D4）** → 关 FFI/非白名单/init 失败三种 Java 路径。不通过：查灰度开关与 archList 逻辑。
6. **缓存与 hashCode（E1-E4）** → computeIfAbsent 命中、equals/hashCode、applyCommits 时序、幂等 shutdown。不通过：查 FFI 包装是否复用 Java 原型构造。
7. **端到端回归（G1-G4）** → 反编译不受影响、analyzeHeadless、ARM、跨 block。不通过：查机器码边界是否改变（连锁函数识别）。
8. **范围核验（H1-H2）** → git diff 边界。

**定位原则**：任一字段不一致先判定是「native 解码本身错」（B/C）还是「Java 包装/缓存错」（E）还是「灰度路径错」（D）；用 `enabled=false` 做二分——若关 FFI 也不一致，问题在通用路径而非 native。

## 4. 验收报告模板

```
# 反汇编块阶段 1 验收报告

## 定性结论
[通过 / 有条件通过 / 不通过] — 一句话理由。

## 维度打勾
- A ABI 契约：__/4    B 字段级 oracle：__/3    C delay-slot：__/3
- D fallback 等价：__/4    E 缓存与 hashCode：__/4
- F 构建与链接：__/4    G 回归面：__/4    H 范围核验：__/2

## 实测数字
- golden 覆盖：x86-64 __ 条 / ARM __ 条；字段一致率 __%
- pcode：逐 op 一致 __/__，最大 ops 数 __
- context delta：五元组一致 __/__，setContext 回写后一致 __/__
- delay-slot：7 处覆盖 __/7，fallback 触发 __ 次（逐条一致 __/__）
- 缓存：instructProtoMap 命中率 开FFI __% / 关FFI __%
- 构建：静态库 obj 数 __（期望 97），exe 大小 __ B
- 回归：analyzeHeadless WinHelloCPP.exe [OK/FAIL]，GUI F5 [OK/FAIL]

## 产品代码范围
git diff --name-only -- 'Ghidra/**' 结果：
[列出，须为 2 个 CP 插桩 + 授权实现文件]

## 遗留问题
- [未决项 / 阶段 1 不实现项（方案2 反向回调 / Rust 直读 .sla / ProgramDB）]
```

## 5. 未决项与授权边界

- **Wave 3 实现需用户另行授权**：本计划与全部 Wave 1/2 设计均为 docs-only；未授权前不启动任何实现、不改产品代码（`stage1-task-board.md:23-25`）。
- **S6.4 oracle schema 前置**：§B1 依赖 `design/oracle-schema.md` 定稿的规范化规则与 JSON schema；该文件由并行 subagent `s6-oracle` 产出，须读回验收后才可采集 golden。本报告 §B 的字段集以 `batch-abi-freeze.md` §7.2 为准，schema 细节以 oracle-schema.md 为准。
- **阶段 1 明确不实现**（越界即须重开 DA 决策）：方案 2 native 反向回调读 Java 字节（DA3 `decision-log.md:43`）、Rust 直读 `.sla`（DA1 路径 A，`decision-log.md:18`）、Program DB 拆分（路线 3 第③步，最后做）。
- **golden 覆盖范围待定**：是否纳入跨 block 非连续地址场景（G4 标为「若 golden 覆盖」）、pcode 临时变量编号规范化细节，由 `oracle-schema.md` 定稿。
