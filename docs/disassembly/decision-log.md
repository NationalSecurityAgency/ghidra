# 反汇编块 决策日志

> 协调者 docs-only；本文件只记录决策与依据，不改产品代码。

## DA0 — 阶段 0 范围（已定，2026-11-24）
- 块 A（反汇编 / SLEIGH）= 路线 3 第②步，阶段 0 只做接缝调查与可行路径评估，**不做实现、不重写 DSL、不动 Program DB**。
- 前置纠正：反编译器块的「进程壳 + 管道协议」模式**不可照搬**——`sleigh.exe` 是构建期编译器（`slgh_compile.cc:3926`），主反汇编是纯 Java 进程内路径。

## DA1 — Rust 介入反汇编的可行路径（本次决策，2026-11-24）

### 证据（三份调查报告，交叉一致）
- **D1 java-seam**：唯一「改动小、可复用、风险可控」的接缝 = `SleighLanguage.parse` / `parseInstructionPrototype` 的「字节 + context → InstructionPrototype」纯计算层；队列/Listing/DB 写入层强依赖 Program，不宜首阶段外移。`instructProtoMap`（`SleighLanguage.java:95/:193`）是天然批量边界。context 解码会回写（`:411-412`），Rust 解码不能是只读函数。
- **D2 cpp-sleigh**：C++ `Sleigh(LoadImage*, ContextDatabase*)` 可脱离 decompile 进程（`sleigh.cc:490-498`），但需宿主补 `.sla`+LoadImage+ContextDatabase+全局 `AttributeId`/`ElementId`；逐指令 FFI **不可接受**，必须按地址区间批量；Java 原型与 C++ Sleigh 非 drop-in 等价（C++ 只给 length/mnemonic/p-code）。静态库 + /WHOLEARCHIVE 工具链可复用阶段 1。
- **D3 sla-format**：Rust 直读 `.sla`（路径 A）需复刻 C++ 约 6.6k 行 + Java 约 16k 行，估 2万–3万行 Rust、高风险；Rust 生态**无现成 `.sla` 读取实现**（`wazabin-sleigh` 明确 "No .sla interop"，`rsleigh` 生成式，`libsla` 即 FFI 绑定）。第三方库路径（C：iced-x86/capstone）只覆盖少数架构、破坏 35 万行 DSL 的跨架构一致性 → 排除。

### 决策
- **DA1-Q1 接缝选择 = S1（首选）**：以 `SleighLanguage.parse` / `parseInstructionPrototype` 纯计算层为阶段 1 切入点。否决 S2（整体重写 Disassembler——改动跨越队列/Listing/DB，回归面巨大）、S3（native 预扫描——收益不明）、S4（并入 S1）。
- **DA1-Q2 解码后端 = 路径 B（FFI 复用 C++ Sleigh），路径 A（Rust 直读 .sla）为长期备选，路径 C 排除**。理由：B 复用现成 C++ 解码引擎与 150 个 `.sla`、跨架构一致性最好、工作量远小于 A（A 估 2万–3万行 Rust 且无现成实现）；符合块 A「能复用、Java 改动小」的选块理由。A 留到「必须去 C++ 化」时再评估。
- **DA1-Q3 保留 Java fallback = 是**：Rust/C++ FFI 后端异常、架构不支持或批量 ABI 未就绪时，自动回退到现有 Java `SleighLanguage`。降低回归风险，也是阶段 1 的灰度开关。
- **DA1-Q4 阶段 1 oracle = proto 字段级对比**（length / mnemonic / flowType / pcode / delaySlotByteCnt / contextCommitDelta），**不用字节流重放**——反汇编没有 decompile.exe 那样的 stdout 协议。x86-64 + ARM 优先（对齐 stage-1 golden）。
- **DA1-Q5 阶段 1 是否启动 = 暂缓，待用户确认**。阶段 0 交付完成；启动阶段 1 前需给出批量 ABI 设计（native 侧 `[start,end)` 批量解码 + 结果缓冲区 + context commit 回传编码）与 Java 侧挂载点方案（新增 `Language` 实现 vs `SleighLanguage` 内分支），这两项是阶段 1 的第一个设计任务。

### 决策影响
- 阶段 1 不是「Rust 进程壳」（不同于反编译器块），而是**进程内 FFI**：Java 调 Rust 静态库（或经 JNI 直接调 C++），Rust 持 C++ Sleigh 引擎、按地址区间批量解码。比 stage-1 更简单（无进程边界）。
- per-instruction FFI 成本是头号技术风险 → 批量 ABI 是阶段 1 的核心设计约束，必须先冻结。
- context commit 回传（D1 §3.2）与 `instructProtoMap` hashCode 语义对齐（D1 §3.7）是正确性约束。

## DA2 — 最大化复用 C++ 源码（2026-11-24，用户 m03020）

- **原则**：尽量保留并复用现有 C++ 源码，不为「纯 Rust」重写已经正确的 C++ 逻辑。这是对 DA1 路径 B（FFI 复用 C++ Sleigh）的强化：**默认复用现成 `.cc`，只在必须新增 ABI 时写薄胶水**。
- **复用层级**：
  1. 解码引擎：直接复用 C++ `Sleigh`（`sleigh.cc` 等 19~25 个 .cc / 13,268~28,544 行），**不重写** `.sla` 解析/决策树/p-code 语义（DA1 已否决路径 A）。
  2. 生命周期/初始化：复用 stage-1 已验证的 `AttributeId::initialize()`/`ElementId::initialize()` 与 /WHOLEARCHIVE 经验（`docs/stage1/acceptance-report.md`）。
  3. 已编译产物：stage-1 `ghidra_decomp_ffi.lib`（80 object）已含 sleigh 组件 25 源中的 10 个（marshal/space/float/address/pcoderaw/translate/opcodes/metatype/globalcontext/xml）；缺 9 个解码必需 .cc（sleigh/sleighbase/slghsymbol/slghpattern/semantics/context/slaformat/compression/filemanage）。优先**增量扩展 stage-1 静态库**而非另起炉灶重编这 10 个；具体路径由 `cpp-host-scope.md` §8 核实。
  4. 参考实现：直接照搬 `sleighexample.cc:72-99/107-163/293-334` 的 LoadImage/DocumentStorage/装配范式，不重新发明。
- **不触碰**：35 万行 DSL、150 个 `.sla`、Program DB。
- **胶水预算**：新增手写 C++ 仅 ~100~200 行（LoadImage + 2 Emit 回调 + batch 入口 shim），Java ~25~60 行（SleighLanguage 内分派）。

## DA3 — 取字节归属（2026-11-24，用户 m03066 确认开工）

- **决策 = 方案 1（Java 预传字节缓冲区 / push 快照）为主**：一次 batch 把连续字节快照传给 native，LoadImage 从 `const uint8_t*` 内存读（直接复用 `sleighexample.cc:85-99` 的 `MyLoadImage` 范例）。
- **辅助策略**：按连续 memory block 切分 batch 区间；跨 block / overlay / 分段地址才分成多个 batch。绝大多数反汇编在连续实地址空间内，切块罕见。
- **fallback**：保留方案 2（native LoadImage 回调读 Java）作为**阶段 1 后期**应对方案 1 表达不了的地址空间，**首版不实现双向回调**。
- **不做首版混合方案**（主 push + 特殊 pull）：复杂度高、收益不明确。
- **理由**：方案 1 零反向跨边界调用、性能最好、线程安全简单（native 持不可变快照、不碰 Program/DB）、无死锁面、复用现成范例；方案 2 的 `loadFill` 高频跨 JNI 回调 + DB 读会让开销涨 5~20 倍（`cpp-sleigh-ffi.md` §4），且双向跨边界有经典死锁风险（反编译器块的反向 query 需专门 I/O demux 才解决）。
- **代价（接受）**：需 over-read 足够字节覆盖变长指令 + delay slot；一次 batch 一次 memcpy（远便宜于数千次 JNI 回调）。

## DA4 — 首版是否纳入 p-code（2026-11-24）

- **决策 = 纳入**（采纳 `batch-abi-freeze.md` §7.1 D1 建议）。
- **依据**：① DA1-Q4 已冻结字段级 oracle 含 `pcode` 维度，不纳入则该维度阶段 1 无法验收；② C++ `Sleigh::oneInstruction` 原生产出 p-code（`PcodeOpRaw`，`pcoderaw.hh:123-127`），进程内 FFI 零拷贝，边际成本极低；③ Java `PcodeOp`（`PcodeOp.java:142-145`）与 C++ 结构同构，字段级比对可直接落地。
- **代价（接受）**：`DecodedInstruction` 增加 p-code 子结构数组（`PcodeOpRawFlat`），batch 体积增大；按 `MAX_INSN_PER_BATCH` 4096 上限与 Java 64 KiB 窗口控制。
- **验收**：oracle 对每条指令逐 op 比对 opcode/seq/out/inputs；`PCODE_MAX=75`（`pcoderaw.hh:138`）作为单条上限校验。

## DA5 — delay-slot 覆盖策略（2026-11-24）

- **决策 = 走 FFI + 错误时按条 fallback**（采纳三份设计一致建议）。
- **口径修正**：`parse(...,true)` 经 grep 实证为 **7 处**（`Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`），非初稿「8 处」；`Disassembler.java:1132`、`ReDisassembler.java:255` 实为 `false`。已在全部 Wave1 设计文档改正。
- **机制**：`flags.bit0=1` 标记 inDelaySlot 调用；C++ batch 连续覆盖 delay-slot 字节并填 `delaySlotByteCount`/`delaySlot`；单条解码失败（status=NestedDelaySlot 等）仅该条回退 Java 原 `parse`，不影响同批其余指令。
- **依据**：7 处 true 分布在反汇编热路径与原型内部，全留 Java 会让这些路径拿不到 FFI 收益、oracle delaySlot 维度在高频场景无法验证；逐条 fallback 把语义风险局部化。
- **验收**：oracle 逐条比对 `delaySlotByteCount`/`delaySlotDepth`/`hasDelaySlots`/`isInDelaySlot`；fallback 触发时记录计数并纳入验收报告。

## DA6 — ABI 细节与灰度开关（2026-11-24）

- **`batch_free` = 第 5 个独立入口**，语义上仍属「4 核心函数」口径（配对释放器，非核心解码逻辑）：`void ghidra_disasm_batch_free(session, results)`。采纳 `batch-abi-freeze.md` §7.1 D3。
- **常量冻结（初值，golden 可调参）**：over-read 余量 `MAX_INSN_BYTES=16`、`MAX_INSN_PER_BATCH=4096`、Java 解码窗口 64 KiB。采纳 §7.1 D4。
- **输入校验**：`arch_id` 与 `sla_path` **至少填其一，优先 `arch_id` 推导**。采纳 §7.1 D5。
- **context words 来源**：从 `.sla` context 寄存器位宽计算，运行时校验长度。采纳 §7.1 D6。
- **输出去重**：proto **逐条完整返回**，去重留后续优化（与 `instructProtoMap` hashCode 缓存语义对齐）。采纳 §7.1 D7。
- **灰度开关**（采纳 `java-mount-design.md`）：`-Dghidra.disassembly.ffiBackend.enabled`（`Boolean.getBoolean`，默认 false）+ `-Dghidra.disassembly.ffiBackend.archList`（如 `AMD64:LE:64:default,ARM:LE:32:v8`）；`SleighLanguage` 内按语言分派，每语言单例 native 后端 + JVM shutdown hook 幂等 shutdown。
- **status 码**：0=OK / 1=UnknownInstruction / 2=InsufficientBytes / 3=NestedDelaySlot / 4=Other（与 `batch-abi-freeze.md` §4 一致）。

## DA7 — Java→native 调用桥接（2026-11-24，Wave 3 派发前实测决策）

- **实测证据（协调者亲测 FFM 探针）**：Java 25.0.5 的 FFM（JEP 454）可直接调用显式加载的 DLL（`SymbolLookup.libraryLookup("kernel32", arena)` + `Linker.nativeLinker().downcallHandle`），`GetCurrentProcessId` 返回正确 pid、exit 0；**无需 JVM flag 即可运行**（仅一条 restricted-method warning）。Windows 上 `defaultLookup()` 查不到 kernel32 符号，必须显式 `libraryLookup`。
- **决策 = 采用 FFM（JEP 454），不走 JNI、不走 JNA**：Ghidra 全仓无 JNA 依赖（唯一 native 加载先例 `SymZ3.java:25-26` 的 `System.load`），FFM 零三方依赖、零 JNI 头文件/OnLoad 样板，直接调 DLL 导出符号。
- **落地形态变更**：native 产物由静态库 `.lib` 改为 **DLL `ghidra_disasm.dll`**，导出 DA6 冻结的 5 个 `extern "C"` 符号；stage-1 `/WHOLEARCHIVE` 经验移到 DLL 内部链接解决全局构造器拉取。Java 侧 `Application.getOSFile` 定位并 `SymbolLookup.libraryLookup` 加载。
- **Wave 3 实现时确认**：DllMain 最小化；是否加 `--enable-native-access=ALL-UNNAMED`；DLL 部署路径。详见 `da7-java-native-bridge.md`。

## DA8 — Golden 架构口径冲突裁定（2026-11-24，协调者 PE 头实证）

- **冲突**：`decision-log.md:20`（DA1-Q4）写 "x86-64 + ARM 优先"；`docs/stage0/tools/golden-manifest.json:4` 记 target 为 `WinHelloCPP.exe (x86:LE:32, decompiled via headless auto-analysis)`。
- **核实**：协调者读取 WinHelloCPP.exe 的 PE 头 → `PE machine=0x014C / OptionalMagic=0x010B` → **x86 32-bit (i386)**，不是 x86-64。
- **裁定**：以 golden-manifest 为准，架构口径统一为 **`x86:LE:32:default`**；DA1-Q4 的 "x86-64" 属笔误，作废。ARM golden = `ARM:LE:32:v8`（20 字节手工汇编 raw binary）。`oracle-schema.md` §8 未决项 1 据此关闭。
- **落地**：`tools/golden-manifest-disasm.json` 的 `archId` 与 `tools/capture-golden.ps1` 的 `$ArchId` 默认值均由 `x86:LE:64:default` 改为 `x86:LE:32:default`。

## DA9 — Wave3 交叉核验：DecodedInstruction ABI 偏移修复（2026-11-24）

- **发现**：三路产物回收后，协调者交叉核验 native 头文件 `impl/cpp-dll/ghidra_disasm.h`（遵循冻结文档 `batch-abi-freeze.md` §3.1）与 Java FFM 后端 `impl/java-ffi/FfiDisassemblerBackend.java:123-148` 的偏移常量，发现 **`DecodedInstruction` 一处结构性 ABI 不一致**：
  - C++/冻结文档真实顺序：`address@0, length@8, mnemonic@16, flow_type@24, flows@32, flow_count@40, delay_slot_byte_count@44, delay_slot_depth@48, has_delay_slots@52, is_in_delay_slot@53, fall_through@56, pcode_ops@64, pcode_count@72, context_deltas@80, context_delta_count@88, status@92`，`sizeof=96`。
  - Java 初版把 `flow_type@12` 与 `mnemonic@16` 对调，且后续全部字段按 88 字节 record 排布 → 除 mnemonic 起点巧合正确外，`flowType` 读到 padding、`flows` 指针读到 `flow_type` 值，结果乱码/崩溃。
- **影响面界定**：仅 `DecodedInstruction` 一张表；`BatchRequest`(80B)/`VarnodeFlat`(24B)/`PcodeOpRawFlat`(48B)/`ContextDelta`(28B) 与 5 个 FunctionDescriptor 签名均一致，不动。
- **决策 = 修 Java 侧常量表向 native 头文件对齐**（native 头文件是冻结文档 §3.1 的逐字符落地，为权威）：复用 `s7-java-ffi2` 在其写入范围内修 123-148 行偏移注释与常量 + `:471` 的 `reinterpret(88)`→`reinterpret(96)`，不新开 subagent、不碰产品代码。
- **教训**：struct 布局这类"跨语言共享内存契约"必须在三路产物回收后做一次**字段级逐项对照**（不能只核对函数签名）；Java 侧"待 native 头文件落地后复核"的 TODO 是真实风险点，现已闭合。

## DA10 — 冒烟 FAIL + 生命周期修复方向（2026-11-24，s8-smoke 实测）

- **冒烟结论 = FAIL**：`out/smoke_test.exe` 在 `ghidra_disasm_batch_decode` 内崩溃，`0xC0000005` Access Violation，fault offset `0x17a900` → `movsxd r8,dword ptr [rcx+1Ch]`（`rcx==nullptr`）。
- **证据链（协调者独立核验，完全成立）**：
  1. `ghidra_disasm_init rc=0` 成功，DLL 加载/5 导出/ABI 填充均正常（对照实验：不存在的 `.sla` 能正常返回 `last_error="Sleigh init failed"`）。
  2. 真实 `x86.sla` 路径进入解码阶段后崩溃，说明不是加载/ABI/文件问题，是 Sleigh 解码调用内的生命周期缺陷。
  3. 参考实现 `sleighexample.cc:319-336`：`Sleigh trans(&loader,&context)` 构造**直接传 loader** → `initialize()` → 直接 disassemble，**从不调 `reset()`**。
  4. shim 缺陷：`ghidra_disasm_shim.cc:233` 构造传 `nullptr` → `:234 initialize()` 建 `discache` → `:301` 每次 batch 调 `reset()` → `sleigh.cc:518-527` `clearForDelete()` 删 `discache` 且 `:526` 置空**不重建** → `:348 instructionLength` → `:566-569 obtainContext` → `discache->getParserContext()` 空指针崩溃。
- **根因定性**：`Sleigh::reset()` 语义 = "换程序时完全重建"（删 discache 不重建），shim 误用它做"每 batch 换 loader"，导致 discache 丢失。
- **修复方向（待实施）**：
  - **方案 A（推荐）= 持久 loader 成员**：`SnapshotLoadImage` 做成 `LanguageRuntime` 成员（非 per-batch 栈对象），`Sleigh` 构造传 `&rt->snapshot_loader`；batch 只更新 loader 内部 `data_/base_/len_`（加 setter），**不调 reset**。discache 跨 batch 复用（性能更好），最贴近 sleighexample 范式。
  - **方案 B = reset 后重建 discache**：batch 里 reset 后再 `initialize(*rt->docstore)`（走 `isInitialized()` 分支 `:546-547 reregisterContext` + `:554` 重建 discache）；正确但每 batch 重建 discache，性能略差。
  - **方案 C = 手动重建 discache**：需访问 `private mutable discache`，不现实，排除。
- **决策建议 = 方案 A**（最小改动 + 复用范例 + 性能最优）。修复量约几十行 shim 生命周期重构，可派聚焦 subagent 实施并重跑 `smoke_test.c`。
- **协调者约束**：docs-only，不改 shim 源码；修复需 subagent 实施或用户另行授权。

- DA16：已决策（跨 batch 缓存污染 freshCtx 修复 + 反汇编层冻结，2026-11-25 03:51，用户 m05406「同意」有界正确性加固）：s16-harden 交付 M-1（RETF/RET imm16 等返回变体保留 ptr-size spacebase 常量）+ M-2（相对分支解析）+ hook 批量导出多指令后，冒烟暴露**跨 batch 缓存污染**：同一 session 内 hi-base 批在 0x401000 解 `EB 05`(JMP) 被 Sleigh `DisassemblyCache`（`sleigh.cc:471-486` 按 Address 缓存）缓存，retf 批用同址不同字节解码命中陈旧结果 → RETF/RET imm16 `flow_type=1` 而非 5；独立探针单次调用正确 = 顺序相关。根因=DA10 方案 A 为避免 `reset()` 置空 discache 崩溃而未失效缓存。**两次失败尝试**：① 每批 `new Sleigh(rt->loader, rt->context)` → 冒烟 PASS 但 E2E 第 2 批起同 ContextInternal 二次注册抛异常（dbg4）；② 同 ContextInternal 上 `reset+initialize` → 仍二次抛（dbg5）。**最终修复**：batch 内 `new ContextInternal()` freshCtx → `sleigh->reset(loader, freshCtx)` → `rt->context=freshCtx` → `delete oldCtx` → `sleigh->initialize(*docstore)` 重建 discache；fresh context 同时清掉 DA15 的 M-3 context change point 累积。DLL 重建 2,559,488B（mtime 03:48:20，98 objects，5 导出齐全）。**验证**：冒烟 4 批全 PASS；dbg5 多次调用（401002→401000→401002）全 rc=0；受控 E2E 重采（fresh hook + e2e-out9，x86:LE:32:default，golden/candidate 各 8 JSON、fallbackCount=0、无崩溃）→ **PASS=8/FAIL=0/ERR=0，8 对 100% 字段一致（144/126/108/90/72/54/36/18 槽）、strictDiff=0、normDiff=0**。`git diff -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件。**结论：反汇编层（路线 3 垂直切片②）冻结，逐字段等价 Java 基线；进入 ③ ProgramDB（最后、最难，需字节复刻 DB_VERSION=34 .gpr 格式）。** 详见 `review/HARDENING-REPORT.md` §DA15。
- DA18：已决策（B1 多架构验证，2026-11-25，用户 m05859 选 B / m05881 选 B1 / m05940 选 native；详见本节上方完整条目）。四架构采集比对完成：x86-32 8/8 全等、x86-64 3 对 97–100%、ARM 5 对 94–98%、MIPS 2 对 89–94%；strictDiff 除 MIPS delaySlot 外均为 0。**证伪「单架构 8/8 可外推」**，收敛出两条可跟踪 native 差距（pcode const size 8 vs 4 跨架构、MIPS delaySlot 未产）+ 一条工具归一化项（`_nop`）。产品代码零改动。详见 `MULTI-ARCH-VALIDATION.md`、`docs/FOLLOW-UPS.md` §2.3/§2.5。

## DA18 — B1 多架构验证（2026-11-25，用户 m05859 选 B / m05881 选 B1 / m05940 选 native）

用户方向 B（补验证覆盖 + P1 正确性，零产品代码）的 B1 纯验证覆盖子方向，native 逐任务执行 `docs/superpowers/plans/2026-11-25-multi-arch-validation.md`（worktree `D:\prog\github\ghidra-e2e-b1`，分支 `b1/multi-arch`）。目标：把「x86-32 单一架构 8/8」不能外推的风险具体化。

**四项任务全部完成**：T1（commit `3e8a67a0e2`）`resolveSla()` 改为四架构前缀分派（x86:LE:64→x86-64.sla / x86:LE:32→x86.sla / ARM→ARM8_le.sla / MIPS:LE:32→mips32le.sla），未匹配抛异常；T2（commit `42b469ca79`）x86-64 样本 + `run-multiarch.ps1`；T3（commit `bccef6caac`）ARM 样本 + spaceMap `s1/s3→ram` + delay-slot 覆盖确认；T4 MIPS 样本 + `MULTI-ARCH-VALIDATION.md` + `docs/FOLLOW-UPS.md` §2.3/§2.5 更新。

**工具侧三项关键修正**：① raw `.bin` 无自动 entry point → hook 加 `DisassembleCommand` 预解码 execute block；② `resolveSla()` 依赖 `GHIDRA_INSTALL_DIR` → `run-multiarch.ps1` 固定主仓库路径；③ ARM p-code space `ram` vs `s3` → spaceMap 补映射（改 hook 不改 compare 规则）。

**采集与比对结果**（DLL 冻结 DA16 版 2,559,488B）：x86-32 保持 8/8 全等（DA16）；x86-64 3 对一致率 97.22%–100%、strictDiff=0；ARM 5 对 94.44%–97.78%、strictDiff=0；MIPS 2 对 88.89%/94.44%、strictDiff=1（同因）。**三架构共同剩余差异 = pcode const varnode size 8(golden) vs 4(candidate)**（DA14 的 spacebase 修复只覆盖 x86-32 特例，跨架构通用 const 宽度仍需修 shim——本轮按计划不改 native，记录进 FOLLOW-UPS §2.5）；MIPS 额外暴露 `delaySlot.isInDelaySlot`（golden=true cand=false，native 保守 0/NULL）与 `_nop`/`nop` 命名差异（均记录，不改比对规则）。ARM delay-slot 未覆盖如实记录不判 FAIL。

**结论**：B1 目标达成——采集链路在四架构稳定，strictDiff 基本为 0，「单架构 8/8 可外推」被证伪并收敛为两条可跟踪 native 差距（pcode const size、MIPS delay-slot）+ 一条工具归一化项（`_nop`）。`git diff -- 'Ghidra/**'` 全程为空，产品代码零改动。详见 `MULTI-ARCH-VALIDATION.md`。

## DA19 — 反汇编切片有界产品集成启动（2026-11-25，用户 m06213 选「综合选最合适路径」+ m06219 澄清 docs-only 语义）

用户 m06213「综合考虑我们的最终目标和现阶段任务，选择最合适的路径继续推进」。协调者分析后选定**有界 x86-32 产品集成**（`integration-plan.md`），理由：最终目标硬指标是 native 是否真进入 Ghidra 执行路径（反编译器已达标、反汇编器只有旁路 oracle、`applyFfiFields` 仍 TODO）；P1 修 native 是打磨不运行的 oracle、收益递减；ProgramDB 已 DA17 判定 ROI 差且是最后一片。范围限定唯一有 8/8 strictDiff=0 证据的 x86-32，B1 差距架构全部挡在白名单外。

**角色澄清（m06219）**：用户指出 docs-only 约束**只限制协调者本人直接改代码，不限制派 subagent 改代码**。据此本阶段所有产品代码变更由 subagent 落地，协调者只写文档/派发/验收。授权流程取消。

**落地范围**：① `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`（按 `SleighLanguage.patch.md` 插入字段/构造加载/parse 优先分派 + 实现 `applyFfiFields`）；② 同包新增 `FfiDisassemblerBackend.java`；③ DLL 部署产物（ignored）。灰度默认 false、archList 仅 `x86:LE:32:default`。6 道门禁见 `integration-plan.md` §4（G1 编译 / G2 灰度关零差异 / G3 x86-32 E2E 8/8 / G4 GUI F5 / G5 白名单外不受影响 / G6 diff 受控）。除这三项外 docs-only 不变。

## DA20 — N1 混合落地启动（2026-11-25，用户 m06542 选 N1）

G7 已实证当前 FFI 集成是 no-op（native 真跑 96785 次，但 listing dump 与 forceFallback 全等、0 差异）。用户 m06542 选 N1 混合落地：让 native 结果真正写入 InstructionPrototype，而非仅校验。

**机制评估（`n1-feasibility-report.md`，协调者自查，subagent n1-feasibility 两次耗尽上下文未落盘后收回）**：`SleighInstructionPrototype` 非 final（`SleighInstructionPrototype.java:44`），length 私有无 setter（`:95`/`:395-402`），但 getLength/getMnemonic/getFlowType/getFlows/getPcode 全是 public 非 final 可覆写（`:118`/`:1335`/`:443`/`:701`/`:1002`）；hashCode 来自 Java 树（`:417`/`:1425`），可复用保持缓存 key 一致。结论：机制 A（反射写字段）不可行；机制 B（子类覆写 getter）可行；机制 C（只覆写 p-code+flow）是 B 子集。**选 B 分两阶段**：阶段 1 覆写 length/mnemonic/flowType/flows（x86-32 已 8/8 等价、风险低），阶段 2 再覆写 p-code（跨架构 const-size 差距未修，不捆绑）。

**验收门禁重要修正**：`n1-hybrid-design.md` 初稿写"native on/off dump 必须不同"是逻辑错误——正确 native 产出本就应与 Java 等价、dump 应相同。改为三条：P1' 插桩 `native_applied_calls>0`（写入路径活着）；P1'' 临时扰动探针证明 dump 由 native 写入字段驱动（负向测试，验收后删除）；P2' 撤销扰动后 x86-32 E2E 8/8 PASS、无 crash/fallback。三条同时成立才算 native 真生效且正确。

**已完成并独立验收（2026-11-25 15:07）**：s17-n1-hybrid 在 worktree b1 交付 `FfiBackedInstructionPrototype.java`（extends SleighInstructionPrototype，super 构造保 hashCode，覆写 getLength/getMnemonic/getFlowType/getFlows 四个 native getter，不覆写 getPcode），SleighLanguage.parse FFI 成功分支（:442）改为 `new FfiBackedInstructionPrototype(...)`，native 失败/异常仍 fallback、灰度默认 false 不变。**三条门禁实测全过**：P1' `native_applied_calls=10458`（写入路径活着）；P1'' 临时 `ZZZ_` 扰动 30/30 行驱动 listing（证明 dump 由 native 字段驱动，扰动已删）；P2' 撤销扰动后 x86:LE:32:default golden/candidate 8 对全 PASS、字段 100% 一致、strictDiff=0/normDiff=0、fallbackCount=0、无 crash。协调者独立核验：新类实现正确、FFI 分支落地、探针/扰动 grep 清零、主仓库 `Ghidra/**` 零改动（仅 2 个既有 CP 插桩）、两个 SoftwareModeling.jar 均含 FfiBackedInstructionPrototype.class。编译 exit 0、9 class 部署。**阶段 1 结论：native 结果真正进入 Ghidra 执行路径（不再是 no-op），且逐字段等价 Java 基线。** 已知限制：p-code 与 operand 渲染仍走 Java；仅 x86-32 白名单启用。详见 `N1-HYBRID-RESULT.md`。

## DA21 — 反汇编切片 N1 最终收尾：默认开启验证通过、切片冻结（2026-11-25，目标 goal-c2f79d1f）

N1 混合落地后（native 结果经 `FfiBackedInstructionPrototype` 覆写 length/mnemonic/flowType/flows 真正进入 Ghidra 执行路径），按 `default-on-validation-plan.md` 完成"最小默认开启验证"四门禁，全部通过：

- **G-A 扩充样本**：`s10-abi-fix` 在原 subagent 上窄修 native INT3 语义缺口（`impl/cpp-dll/ghidra_disasm_shim.cc`：enum 补 `SHIM_REF_COMPUTED_CALL_TERMINATOR=15`、`infer_flow_type` 的 `saw_callind&&saw_return→15` 保 RET=5/CALLIND=8、`collect_flows` 按 `space.hh:30-38` spacetype 过滤 CALLIND 输入只留 const/processor）。根因：INT3(0xCC) 的 p-code = CALLOTHER(9)+CALLIND(8)+RETURN(10)，Java 判 `COMPUTED_CALL_TERMINATOR=15`，native 误判 TERMINATOR=5 且把 unique 临时 varnode 0x78600 当代码 flows。DLL 重建 2,559,488B / 5 导出齐全。WallaceSrc.exe、WallaceVersion2.exe 的 INT3@0x411000 修复后 flowType=15 / flows=[]、compare 全 PASS、fallback=0；WinHelloCPP.exe 8 对回归全 PASS / strictDiff=0。见 `impl/cpp-dll/INT3-FIX-REPORT.md`、`N1-EXTRA-SAMPLES.md`。
- **G-B GUI F5 默认开启**：`s17-n1-hybrid` 把 `enable` 默认改 true（`System.getProperty(ENABLE_PROP,"true")`，仅显式 `-D...enabled=false` 关闭）、`archList` 默认 `x86:LE:32:default`（未设时只放 x86-32），保留全部 fallback。干净 JVM（无 ffiBackend 属性）自检：x86 `nativeDecoded=58260` 真介入、ARM `match=false` 走 Java。GUI（默认开启 + 显式 DLL 路径）启动后用户确认 F5 反汇编正常、无崩溃，15 分钟内 0 hs_err。见 `impl/java-ffi/DEFAULT-ON-ENABLE.md`。
- **G-C 白名单外不受影响**：ARM（enabled=true、archList 仅 x86-32）用 G7ProbeScript dump 与 enabled=false 完全一致（147B / SHA256 全等 / 0 diff），无 crash。
- **G-D 探针清零与产物受控**：产品源码 3 文件探针 token=0；主 jar `FfiDisassemblerBackend.class`=19521B 含新默认字符串、无探针；`git diff -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件（ConstantPropagationAnalyzer.java、SymbolicPropogator.java）。

**结论**：反汇编切片②（反汇编/SLEIGH）有界产品集成完成并冻结——native FFI 结果真正进入 Ghidra 执行路径、x86-32 默认开启、逐字段等价 Java、白名单外安全 fallback。**已知限制（留未来，非本轮）**：p-code/operand 渲染仍走 Java（N1 阶段2 未做）；跨架构 x86-64/ARM/MIPS 的 const-size 8vs4 与 MIPS delay-slot 差距未修（白名单挡在 x86-32 外）；生产发布需把 `ghidra_disasm.dll` 放进 `Application.getOSFile` 可发现路径或设 `DLL_PATH_PROP`。详见 `E2E-VALIDATION.md`、`MULTI-ARCH-VALIDATION.md`、`FOLLOW-UPS.md`。

## DA23 — const-size 单点修复（方案1）失败与回退（2026-11-25）

用户 m07255 选方向 B（P1 正确性 + 扩白名单）、m07273 选方案1（const-size 单点修 + 梯度启用），计划 `docs/superpowers/plans/2026-11-25-const-size-fix.md`。结论：**方案1 失败并已回退，x86-32 恢复 DA22 全绿基线**。

- 探针钉死：C++ `raw_size` 对 POP/stmdb 的 spacebase const 恒发 8；Java golden 宽度来自 SLEIGH 模板 `PcodeEmit.java:438` `vn.size = (int) vntpl.getSize().fix(walker)`，`raw_size` **不是权威值**。
- T2 把 `shim_spacebase_const_size` 改为无条件 `return raw_size` 后：x86-64 PASS 3/3、ARM const-size 归零但 4 条独立 flows FAIL（BL 目标 golden="0x0" cand 空，**ARM 不能进白名单**）；**x86-32 回归 FAIL 1/8（7 FAIL）**，全为 `pcode in=(const,0x1a1,4)` golden vs 8 candidate。
- 根因：const varnode 宽度**架构/模板相关**（x86-32=4；x86-64/ARM 部分常量=8），无单一正确值。只测目标架构会漏掉已启用架构的回归——**跨架构单点修改必须以全部已启用架构回归为门禁**。
- 回退：s10-abi-fix 把 shim 恢复为 `if (opc == CPUI_LOAD && shim_mnemonic_is_return_variant(in->mnemonic)) return raw_size; return 4;`（`ghidra_disasm_shim.cc:186-194`），known-AddrSpace 校验段 `:241-266` 不动；探针清零；DLL 重建 **2,559,488B / 20:57:56 / 5 导出**。
- 协调者独立复验：主仓库 headless x86-32 golden/candidate 各 8 JSON、EXIT 0、HS_ERR 0，`$env:TEMP\constsize-x86-revert` 逐对 **pass=8 fail=0 err=0**、Strict/Normalized diffs=0、0 FAIL → 全绿基线恢复。
- 详见 `docs/disassembly/CONSTSIZE-CLOSURE.md`。遗留转 P1：const 宽度需按架构+const offset+模板语义推导（全部已启用架构回归为门禁）；ARM BL flows 目标缺失；x86-64 已具白名单条件但本轮未启用。

## 状态
- DA1：已决策（Q1=S1 / Q2=B / Q3=保留 / Q4=proto 字段级 / Q5=暂缓待确认，Q5 已由 m03066 开工解锁；Q4 的 x86-64 已由 DA8 更正为 x86:LE:32）。
- DA2：已决策（最大化复用 C++：19~25 个 .cc 直接复用；stage-1 库增量扩展；胶水最小化）。
- DA3：已决策（取字节 = 方案1 push 快照 + 按连续 block 分批；方案2 后期 fallback，首版不做）。
- DA4：已决策（首版纳入 p-code）。
- DA5：已决策（delay-slot 走 FFI + 错误按条 fallback；口径修正为 7 处 true）。
- DA6：已决策（batch_free 第5入口 / 常量 16-4096-64KiB / arch_id 优先 / context 位宽 / 逐条返回 / 灰度属性名 / status 码）。
- DA7：已决策（Java→native 桥 = FFM / native 产物 = DLL ghidra_disasm.dll / 显式 libraryLookup 加载）。
- DA8：已决策（golden 架构口径 = x86:LE:32:default + ARM:LE:32:v8，PE 头 machine=0x014C 实证；oracle §8 未决项 1 关闭）。
- DA9：已决策（DecodedInstruction ABI 偏移修复向 native 头文件对齐；教训=跨语言 struct 契约须字段级对照）。
- DA10：已决策（冒烟 FAIL 根因 = shim 用 `Sleigh::reset` 每 batch 换 loader 导致 `discache` 置空不重建 → 空指针崩溃；修复方向=方案 A 持久 loader 成员）；**已实施并通过重跑（2026-11-24 22:31）：方案 A 落地，DLL 重建 2,553,856B，冒烟 PASS，解出 PUSH/MOV/POP/RET 四条指令全部 status=0，详见 `impl/cpp-dll/SMOKE-RESULT.md` 顶部**。
- DA11：已决策（字段补全，2026-11-24 22:52）：mnemonic 改为完整汇编体（PUSH BP / MOV BP,SP / JMP 0x107）；flow_type 用 shim 自编码（0=FALL_THROUGH,1=UNCOND_BRANCH,2=COND_BRANCH,3=COMPUTED_BRANCH,4=UNCOND_CALL,5=COMPUTED_CALL,7=RETURN，非 Java RefType 序号，需 Java 侧映射）；delay_slot/context_deltas 保守保持 0/NULL（C++ ParserContext 私有字段无公开 getter）。**已知缺口**：flow_count 恒为 0（x86 分支目标 p-code 输入未识别为 const-space varnode），flow 为 p-code 近似非 Java 精确语义。DLL 重建 2,554,880B / 5 导出齐全，基础批+分支批冒烟 PASS。详见 `impl/cpp-dll/FIELD-IMPROVEMENT.md`。
- DA12：已决策（两 ABI 缺口修复，2026-11-24 23:03）：**均修复，见 `impl/cpp-dll/ABI-FIX-REPORT.md`**。① flow_type 改为 shim 直接输出 Java `RefType` 字节值（`FALL_THROUGH=0, UNCONDITIONAL_JUMP=1, CONDITIONAL_JUMP=2, UNCONDITIONAL_CALL=3, TERMINATOR=5(RET), COMPUTED_JUMP=6, COMPUTED_CALL=8`），Java FFM 后端 `:501` 零改动、oracle 直接对齐；RET=5 依据 `ia.sinc:4602`（return [EIP]）+ `SleighInstructionPrototype.java:263-264`（RETURN|NO_FALLTHRU）+ `convertFlowFlags():366-367`→`RefType.TERMINATOR`（CALL_TERMINATOR=10 需额外 CALL flag）。② flow_count 修复：根因是 x86 相对跳转目标在 RAM 空间为 `inst_next+simm` 的绝对地址（`ia.sinc:1150-1152/3742/3768`），旧代码只收 IPTR_CONSTANT；新 `flow_target_from_varnode()` 接受绝对/相对两种形式。实测 `EB 05@0x100`→target 0x107、`74 02@0x102`→target 0x106，flow_count=1。DLL 重建 2,555,392B / 5 导出齐全，冒烟全 PASS。
- 阶段 1：Wave1 三份设计 + Wave2 oracle/验收清单均完成并验收；Wave3 三路实现已交付并验收（`impl-acceptance-report.md`，DA9 ABI 偏移已修）；最小冒烟曾 FAIL 已按 DA10 方案 A 修复重跑 PASS（4 条 x86-32 指令）；DA11 字段补全后 mnemonic/flow_type 冒烟 PASS；DA12 两 ABI 缺口（flow_type→RefType 编码、flow_count 恒 0）已修复、DLL 2,555,392B、冒烟全 PASS。**剩余已知差距**（非阻塞）：flow 仍为 p-code 近似（非 Java Constructor-tree flowFlags）、CALLOTHER 忽略、间接/寄存器目标无静态 flows、delay_slot/context_deltas 保守 0/NULL。**S7.4 全量集成（含 Java patch 落地需产品代码改动，超出 docs-only 边界，需用户授权）/ S7.5 验收（acceptance-plan.md 8 维 30 条）仍 pending。**
- DA13：已决策（受控端到端验证结果，2026-11-24 23:55，用户 m03804 授权覆盖 docs-only 仅限 worktree）：**首次真实 E2E 比对 = 8/8 FAIL，字段一致率 118/144 (81.9%)，严格差异 19**。链路本身全部打通（DLL 加载 / 5 导出 / FFM 直调 / 无崩溃 / golden+candidate 各 8 JSON / compare-oracle.ps1 跑通），失败归因三类：①**测试夹具伪失败**（3 个地址 401030/401050/401060 Java 基线返回 UNKNOWN=length0、FFI 却解出有效指令——`sampleAddresses` 按固定 +0x10 步长取点，落在指令中间而非边界）；②**助记符语义不一致**（golden `getMnemonicString()` 只给 token「MOV/CMP/CALL」，candidate C++ `printAssembly()` 给完整「MOV AX,CX」——系统性 N1 差异，非解码错误）；③**真实实质缺口 = context 未导出**（hook 写死 `contextWordCount=0`、`decodeOne(buf,null,...)`，x86 操作数大小默认 context 不同：golden 32 位 register size4 / candidate 16 位「MOV AX,CX」size2，直接导致 length/pcode.count/flow 分歧）。结论：**NO-GO for 等价性声明**；架构链路验证通过，但等价性需要先补设计里已明确推迟的 context 导出、对齐 mnemonic 语义、修 sampleAddresses 到真实指令边界。详见 `E2E-VALIDATION.md`。
- 未决（Wave3 验收输入）：s7-cpp-dll 的 DLL 与 5 导出、s7-java-ffi 的 FFM 描述符与 patch、s7-tools 的 compare-oracle.ps1 三路产物待收。
- DA14：已决策（受控 E2E 等价性收敛，2026-11-25 02:04，用户 m04392 授权攻 context 硬阻断 + m05179 回到协调者职责 + m05236 选 1 修最后 size 差异）：**最终 8/8 PASS、0 FAIL、strictDiff=0、normDiff=0**。四项修复链：① context 导出（hook 用纯公开 API `pc.getRegisterValue(base,addr).getUnsignedValueIgnoreMask()` 复刻 `ContextCache.getWords` 大端拆 word → words=[0x05000000,0]，FFM 后端 `decodeOneWithContext`；strictDiff 7→0）；② `in_base` 时机（`ghidra_disasm_shim.cc:157` 移到 output push 之后，修掉 inputs[0]==output）；③ spaceMap（hook 固定 `{"s0":"const","s2":"unique","s4":"register","s-1":""}`）；④ spaceID（`shim_java_space_id()` 复刻 `(unique<<7)|(logsize<<4)|type`，LOAD/STORE const-space 指针→Java spaceID）；⑤ spacebase size（`shim_spacebase_const_size()`：CPUI_LOAD+RET/RETF 保留 raw 8，其余 4，见 `impl/cpp-dll/SPACEBASE-SIZE-FIX.md`）。DLL 2,555,392B（mtime 2026-11-25 02:00:33，5 导出齐全）；`git diff -- 'Ghidra/**'` 仍仅 2 个既有 CP 插桩文件；产物 `$env:TEMP\e2e-out8`。**结论：反汇编块阶段 1 条件性 GO → 全面 GO（8 样本逐字段等价）。**
- DA15：已决策（独立代码评审 P0 三项修复 + 回归验证，2026-11-25 02:42，用户 m05337「1+2」）：独立评审 `review/code-review.md`（292 行，结论有条件 GO / 阻断 0 / 高 4 / 中 9 / 低 6）。**H-4 已修**（`E2E-VALIDATION.md` 文首状态改 8/8、新增 §8 最终验收节，90 行）。**P0 三项已修**（`review/P0-FIX-REPORT.md`）：① **H-1** `FfiDisassemblerBackend.java:541-557` flows 读取前 `reinterpret(flowCount*8)`（与 pcode/inputs/deltas 一致）+ 新增 `catch(IndexOutOfBoundsException)` 记 `lastError`，不再静默截断 flow_count>=2；② **H-2** `ghidra_disasm_shim.cc` 新增 `std::mutex`（:381）、init 持锁（:477）、batch 全程 `lock_guard`（:521）覆盖 map 插入与 `setSnapshot` 原地改（方案①串行，理由=Java 侧已串行）；③ **H-3** 五个 `extern "C"` 导出全部 try/catch（init :463-490、batch :499-722、batch_free :734-741、shutdown :751-762、last_error :771-778，后者用 `thread_local` 保底返回指针生命周期）。**回归验证**：DLL 重建 2,558,464B（mtime 2026-11-25 02:40:00，98 objects，5 导出齐全）；冒烟全 PASS（4 条基础 + 3 条分支）；重跑受控 E2E（`$env:TEMP\p0-e2e-proj` / `p0-e2e-out`，golden enabled=false / candidate enabled=true）→ **PASS=8 FAIL=0 ERR=0**，无回归。**未改** `ghidra_disasm.h` / `build.bat` / `Ghidra/**`。
- DA16：已决策（跨 batch 缓存污染 freshCtx 修复 + 反汇编层冻结，见下方 DA16 完整条目）；E2E 重采 e2e-out9 8/8 PASS。
- DA17：已决策（ProgramDB 判定不值得完整复刻，见 `docs/programdb/design/decision-input.md`）。
- DA18：已决策（B1 多架构验证，见下方 DA18 完整条目）。
- DA19：已决策（有界 x86-32 产品集成启动；m06219 澄清 docs-only 只限协调者本人、subagent 可改产品代码，见上方 DA19 完整条目）。
- DA20：已决策并验收（N1 混合落地，native 结果经 FfiBackedInstructionPrototype 真正写入 InstructionPrototype，三门禁全过，见上方 DA20 完整条目）。
- DA21：已决策并验收（N1 最终收尾，2026-11-25）：默认开启四门禁 G-A/G-B/G-C/G-D 全通过——扩充样本 INT3 修复、GUI F5 默认开启正常、白名单外 ARM 无回归、探针清零产物受控。反汇编切片②有界产品集成完成并冻结，详见上方 DA21 完整条目。
- DA22：已决策并验收（N1 阶段 2，目标 goal-db3a7018，2026-11-25）：p-code 由 native 提供并真正写入 Ghidra listing。设计冻结于 `n1-stage2-design.md`，由原 `s17-n1-hybrid` 落地 `FfiBackedInstructionPrototype` 覆写 `getPcode(InstructionContext,PcodeOverride)`（`Ghidra/Framework/SoftwareModeling/.../sleigh/FfiBackedInstructionPrototype.java:99-102` 返回构造期由 `mapPcode(nativeResult.pcode,...)` 转换好的 `nativePcode`；spaceId 0=const/2=unique/4=register/1,3=ram，序号用列表下标，转换异常即 fallback Java；super 构造保留 Java hashCode）。**五门禁全过**：P1' `pcodeApplied>0`（探针实测 A=12177/B=6612，listing 真调用覆写 getPcode）；P1'' `-Dn1stage2.probe=true` 扰动魔数 `0xDEADBEEF` 进入 listing p-code（A 0 次 / B 2846 次，A/B 各 14237 行，唯一系统性差异为魔数 offset 替换）；P2' 撤销扰动后干净 jar（class 7405B/sha 6eb1c70f…）x86-32 golden/candidate 8 对全 PASS、field agree 100%、strictDiff=0/normDiff=0、fallback0、无 crash；G-B GUI F5 用户确认正常无崩溃（javaw PID 5144 带 DLL 属性、默认开启 native 路径）；G-C ARM（白名单外）A/B dump 各 5 行 SHA256 全等 `BF1572E4…6395`、0 diff 走 Java fallback。**探针已全部清理**（源码 0 token、两 jar 均 7405B、tools 探针文件已删），`git diff -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件。**结论：N1 阶段 2 完成——反汇编器 p-code 现由 native C++ SLEIGH 提供并进入 Ghidra 执行路径，x86-32 逐字段等价 Java。** 已知限制（留未来）：operand pcode 与 `getPcodePacked` 仍 Java；跨架构 const-size 8vs4、MIPS delay-slot 差距未修（白名单挡在 x86-32 外）。详见 `N1-STAGE2-PROBE.md`、`n1-stage2-design.md`。
- DA24：已决策并验收（listing 面端到端门禁 G7′′，2026-11-26）：W4 复验发现默认开启后 listing 面 candidate **8/8 FAIL**（agree 89.6%，strictDiff=0，差异全在 normalized 面：助记符 golden=token vs candidate=printAssembly 全文 + seqnum offset 漂移/操作数面差异）。根因：历史 8/8 基线全是 emitFfi 直连后端面，listing 消费面从未对比；`FfiBackedInstructionPrototype` 直接暴露 native 全文助记符不符 Java `getMnemonicString()` token 语义。修复（subagent s17 续跑，产品代码 1 行改动）：构造里 nativeMnemonic 取首空白 token；重编译 7813B class 注入两处 jar。重跑双采集（golden=enabled=false，candidate=默认路径经 listing）→ **8 对全 PASS、agree 100%、strict/normalized diff 0、fallback sum=0、无 unavailable**。结论：native 产出经 listing 面被 Ghidra 全消费者逐字段等价消费，切片②集成收口实证完成。过程教训：jar 注入须以重编译后 class 的 SHA 与 entry 逐一核对；W3 重建的 dist 不含 SoftwareModeling.jar（运行时走 build/libs）。详见 `G7-LISTING-RESULT.md`、`impl/integration/MNEMONIC-TOKEN-FIX.md`。
- DA23：已决策并收尾（const-size 方案1 失败+回退，2026-11-25）：无条件 `raw_size` 修 x86-64/ARM 却破坏 x86-32（7/8 FAIL），根因 const 宽度架构/模板相关（x86-32=4、x86-64/ARM=8）、`raw_size` 非权威（Java 宽度来自 `PcodeEmit.java:438` 模板）；已回退 RET-only 基线、DLL 2,559,488B/20:57:56、x86-32 复验 8/8 PASS 全绿。遗留转 P1（架构相关宽度需按架构+offset+模板推导、以全部已启用架构回归为门禁；ARM BL flows 目标缺失不能进白名单；x86-64 具备条件但未启用）。详见 `docs/disassembly/CONSTSIZE-CLOSURE.md`。
