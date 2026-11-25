# .sla 格式 / Rust 解码器可行性调查（阶段 0）

> 用途声明：本文档供 **DA1（架构决策 1）** 使用，作为「Rust 化阶段 0 的 .sla 格式 / Rust 解码器可行性」决策输入。仅评估可行性与工作量，不产出代码。

## 一句话结论

**技术上可行但工作量巨大且需谨慎**：Rust 直读 `.sla` 二进制格式（路径 A）无现成实现（现存 Rust SLEIGH 项目均从 `.slaspec` 源码编译、不经 `.sla`），需复刻约 6.6k 行 C++ 解码逻辑 + 约 16k 行 Java 解码语义的等价实现，难度集中在 PackedEncode/Decode 二进制 marshal 层、决策树/模式匹配、context 流与 p-code 语义；35 万行 DSL 必须继续作为「输入源」保留（无论哪条路径都不要求用户重写），这使路径 A 与 (B) FFI 复用成为唯二「保留全部架构 + 跨架构一致性」的选项，而 (C) 第三方库只能覆盖少数架构且会放弃跨架构一致性。**这些事实用于 DA1 决策。**

## §1 .sla 格式复杂度

### 文件头与压缩（已核实）

- `.sla` 是 SLEIGH 编译后的二进制解码表，由构建期 `sleigh.exe` 从 `.slaspec/.sinc` 编译产生（背景已核实，`slgh_compile.cc:3926`）。
- 文件魔数为 3 字节 ASCII `'s','l','a'` + 1 字节格式版本 `FORMAT_VERSION = 4`：`Ghidra/Features/Decompiler/src/decompile/cpp/slaformat.cc:21`（常量定义）、`slaformat.cc:174-186`（`isSlaFormat` 校验）、`slaformat.cc:190-199`（`writeSlaHeader` 写入）。
- 4 字节头之后是**压缩流**：`FormatEncode` 用 `Compress`/`compBuffer` 压缩写出（`slaformat.cc:203-207`）；`FormatDecode::ingestStream` 用 `Decompress` + 4096 字节输入块（`IN_BUFFER_SIZE = 4096`，`slaformat.cc:215`）解压后交给 `PackedDecode`/`Decoder`（`slaformat.cc:230-254`）。即：`.sla` = 4 字节头 + zlib 风格压缩的 span/元素编码流。
- 编解码器基于 `PackedEncode`/`PackedDecode`（`Ghidra/Features/Decompiler/src/decompile/cpp/marshal.hh:535`、`:604`）——一种把 XML 风格 element/attribute 名字映射为整数 ID 的紧凑二进制 encoding（不是文本 XML）。

### 顶层段落结构（已核实）

`SleighBase::encode`/`decode` 是 `.sla` 主体读写入口：

- `SleighBase::encode`：`Ghidra/Features/Decompiler/src/decompile/cpp/sleighbase.cc:226-256`
- `SleighBase::decode`：`Ghidra/Features/Decompiler/src/decompile/cpp/sleighbase.cc:342-379`

根元素 `<sleigh>` 的属性：`version`、`bigendian`、`align`、`uniqbase`、`maxdelay`、`uniqmask`、`numsections`（`sleighbase.cc:229-239` / `:350-366`）。解码时强制校验 `version == sla::FORMAT_VERSION`，否则抛 `.sla file has wrong format`（`sleighbase.cc:368-369`）。

`<sleigh>` 子元素顺序（encode 顺序即 decode 顺序）：
1. `indexer.encode` — 字符串/ID 索引表（`sleighbase.cc:240`；decode `:370`）。
2. `<spaces>` — 地址空间定义，含 `defaultspace` 属性及各 `<space>/<space_unique>/<space_other>`（`sleighbase.cc:241-253`；`encodeSlaSpace` 在 `:200-222`；decode `decodeSlaSpaces` 在 `:371`）。
3. `symtab.encode` — **符号表，含全部决策树/pattern/p-code 模板**（`sleighbase.cc:254`；decode `:372`）。
4. decode 收尾：取全局作用域的 `instruction` 子表作 root，调用 `buildXrefs`（`sleighbase.cc:374-378`）。

### 元素/属性 ID 字典（已核实）

- `FORMAT_SCOPE = 1`，`FORMAT_VERSION = 4`：`slaformat.cc:20-21`。
- 属性 ID 1–55（如 `val=2`, `mask=8`, `ct=17`, `subsym=23`, `version=34`, `scopesize=45`, `symbolsize=46`, `varnode=47`, `section=54`, `labels=55`）：`slaformat.cc:23-78`。
- 元素 ID 1起：`const_real=1`, `varnode_tpl=2`, `op_tpl=5`, `mask_word=6`, `pat_block=7`, `print=8`, `context_pat=10`, `operand_exp=12`, `oper=15`, `decision=16`, `instruct_pat=18` 等：`slaformat.cc:80-97`（列表延续至文件其他行）。

### 决策树 / pattern / p-code 段（基于元素 ID 字典）

`.sla` 的语义内容编码为 XML 风格元素流，按 ID 区分类型（均定义于 `slaformat.cc:80-167`，`FORMAT_SCOPE=1`）：

- **决策树（pattern matching）**：`decision`(16, `slaformat.cc:95`)、`pat_block`(7, `:86`)、`mask_word`(6, `:85`)、`instruct_pat`(18, `:97`)、`combine_pat`(19, `:98`)、`context_pat`(10, `:89`)。决策节点在 `slghpattern.cc`（842 行）中读写。
- **p-code 模板（语义）**：`op_tpl`(5, `:84`)、`varnode_tpl`(2, `:81`)、`construct_tpl`(21, `:100`)、`handle_tpl`(30, `:109`)、`context_op`(32, `:111`)，以及常量类 `const_real`(1)、`const_spaceid`(3)、`const_handle`(4)、`const_relative`(31)、`const_start/next/next2/curspace/flowref/...`(80-87)。表达式树：`and_exp`(47)…`xor_exp`(57)、`intb`(58)、`start_exp`(61)、`next2_exp`(60) 等（`slaformat.cc:127-141`）。p-code 语义读写集中在 `slghpatexpress.cc`（1391 行）与 `semantics.cc`（961 行）。
- **符号表（symbol table）**：`symbol_table`(38, `:118`)、`subtable_sym`(71, `:151`)、`constructor`(20, `:99`)、`valuemap_sym`(73)、`varlist_sym`(76)、`contextfield`(29)、`tokenfield`(27)、`nametab`(66)、`valuetab`(75) 等；符号读写集中在 `slghsymbol.cc`（2152 行，最大单文件）。
- **作用域/寄存器**：`scope`(22)、`var`(28)、`varnode_sym`(23)、`userop`(25)。

> 结论：`.sla` 并非「扁平二进制」，而是一棵带 4 字节头 + zlib 压缩 + 整数-ID 编码的**结构化元素流**，其信息模型 = 地址空间 + 索引/字符串表 + 符号表（决策树 + pattern + p-code 模板）。Rust 复刻此格式本质上是把上述 C++ 的 `encode`/`decode` 对（`sleighbase.cc` + `slghsymbol.cc` + `slghpattern.cc` + `slghpatexpress.cc` + `marshal.hh` 的 `PackedEncode/Decode`）逐段对照翻译。

## §2 解码器规模对比（含量测数据）

### C++ 侧（C++ 解码器读 `.sla` 的实现）

量测命令：`Get-Content | Measure-Object -Line`（C++ 文件）。路径均在 `Ghidra/Features/Decompiler/src/decompile/cpp/`。

| 文件 | 行数 | 角色 |
|---|---:|---|
| `slaformat.cc` | 237 | .sla 头/magic/压缩 + 元素/属性 ID 字典 |
| `sleighbase.cc` | 342 | 顶层 `<sleigh>`/spaces 编解码 |
| `slghsymbol.cc` | 2152 | 符号表/决策树/构造器 |
| `slghpattern.cc` | 842 | pattern/模式匹配读写 |
| `slghpatexpress.cc` | 1391 | p-code 表达式/模板 |
| `semantics.cc` | 961 | p-code 语义/上下文 |
| `sleigh.cc` | 704 | SLEIGH 主对象/子表求解 |
| **合计（7 文件）** | **6629** | — |

> 注：这是「题目点名的 7 个 .cc」的合计；C++ 解码器完整依赖链还包含 `marshal.hh`（`PackedEncode`/`PackedDecode`，`marshal.hh:535`、`:604`）、`opcodes.cc`、`varnode`、`translator` 等，实际规模更大。6629 行应视为**下界锚点**。

### Java 侧（Java 解码器读 `.sla` 的实现）

量测：`[System.IO.File]::ReadAllLines(...).Length` 汇总 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/`。

- **Java sleigh 目录：85 文件，16138 行**（与背景核实一致）。其中顶层 31 文件 9423 行，其余为子包（semantics、condexpr 等）。
- 入口：`SleighLanguage.java:379 parse` → `SleighInstructionPrototype`，经 `DecisionNode`、pattern、context、p-code 生成完成解码。

### Rust 复刻工作量锚点

| 项 | 规模 | 说明 |
|---|---:|---|
| C++ 7 文件解码对（encode+decode） | 6629 行 | 格式的「真相」，Rust 需逐段对照 |
| Java sleigh 解码器 | 16138 行 / 85 文件 | 语义等价实现的参照 |
| DSL 输入总量（.slaspec+.sinc+.cspec+.pspec+.ldefs） | **350961 行 / 606 文件** | 必须继续可用的架构描述（见 §4） |
| .sla 编译产物 | 150 文件 / 90886 行 | 150 个架构的预编译表 |

**解读**：Rust 路径 A 的真实工作量 ≈ 重写 C++ 6629 行 + Java 16138 行的等价功能（二者有大量重叠，因为 Java 与 C++ 实现的是同一套 `.sla` 语义），保守估计 **2万–3万行 Rust**（含测试与一致性校验），且需逐架构做 differential 对齐（150 个 .sla 全量对照）。

## §3 Rust 复刻路径对比表

| 维度 | 路径 A：Rust 直读 `.sla` + 复刻解码算法 | 路径 B：Rust FFI 复用 C++ 解码器 | 路径 C：第三方 Rust 反汇编库（iced-x86 / capstone 绑定） |
|---|---|---|---|
| **保留全部架构（150）** | ✅ 是（只要 .sla 兼容） | ✅ 是（复用 libsla） | ❌ 否（仅库支持的少数：x86/ARM 等） |
| **工作量** | 极大：≈2万–3万行 Rust + 逐架构 differential 对齐 | 小：胶水 + 生命周期管理 + 构建链 | 小：选库 + 绑定，但功能受限 |
| **跨架构一致性** | ✅ 与原 Ghidra 一致（目标即复刻） | ✅ 与原 Ghidra 一致（同一份 C++） | ❌ 仅覆盖所选架构，语义/伪代码与原 SLEIGH 不同 |
| **与现有 `.sla` 兼容** | ✅ 是（路径 A 的定义目标） | ✅ 是（直接读同一 .sla） | ❌ 否（不经 .sla，按所选库解码） |
| **风险** | 高：marshal 层/决策树/context/p-code 任一处偏差即错；格式版本（v4）漂移需跟进；无现成 Rust 实现 | 中：依赖 C++ 工具链、FFI 边界、与 Rust 目标平台交叉编译、LGPL/许可 | 低：库成熟，但放弃跨架构一致性与 SLEIGH 生态 |

> 说明：路径 B 由另一 agent 覆盖，此处仅作对比列出。**只有 A 与 B 能同时满足「保留 150 架构 + 跨架构一致性 + 兼容现有 .sla」。**

## §4 DSL 生态约束

- 无论 A/B/C 哪条路径，**35 万行 DSL（.slaspec/.sinc/.cspec/.pspec/.ldefs，606 文件/350961 行）必须继续作为架构描述来源**，不能要求用户重写（背景已核实）。
- 含义：
  - **路径 A**：DSL 经构建期 `sleigh.exe` 编译为 `.sla` 不变；Rust 只替换「读 .sla 并解码」这一段，DSL → .sla 的构建链原样保留。✅ 满足约束。
  - **路径 B**：同 A，DSL → .sla → C++ libsla 解码。✅ 满足约束。
  - **路径 C**：第三方库（iced-x86/capstone）有自己的指令定义模型，不消费 SLEIGH DSL；要么放弃 150 架构，要么另造 DSL→库定义的转换（等于重写生态）。❌ 基本违背约束。
- 因此 **DSL 约束直接排除路径 C**，把 DA1 的选择收敛到 A vs B。

## §5 Rust 生态现状

web 调研结论：**存在多个 Rust SLEIGH 相关项目，但没有任何一个直接解析 `.sla` 二进制格式**。它们要么从 `.slaspec` 源码在进程内编译，要么 FFI 绑定 C++ libsla：

| 项目 | 语言/许可 | 输入 | 是否读 `.sla` | 说明 |
|---|---|---|---|---|
| **wazabin-sleigh** (Thalium) | Rust / MIT | `.slaspec` 源码 | ❌ **明确不支持** | 纯 Rust 实现，进程内编译；官方文档写明 "No `.sla` interop... cannot read it"；实测 142/149 架构可编译 |
| **rsleigh** (ShaneBreazeale) | Rust / Apache-2.0 | `.slaspec` | ❌ | 用 Rust 解析 SLEIGH 生成 Rust 解码器（生成式，非 .sla 读入）；支持 x86-64/ARM/AArch64/MIPS/RISC-V 等少数架构 |
| **libsla / sleigh-compiler** (mnemonikr) | Rust 绑定 / — | `.sla` | ✅（经 FFI） | Rust 到 Ghidra C++ libsla 的绑定——即路径 B 的现成形态 |
| **sleigh-rs** (rbran) | Rust | SLEIGH/PCode | ❌ | 早期 Rust 解析库，从源解析 |

- **对 DA1 的直接启示**：路径 A 在 Rust 生态中**没有可直接复用的 `.sla` 读取实现**；最接近的 `wazabin-sleigh` 是「源码编译」模型且明确拒绝 `.sla`。若选 A，等于自建 Rust 侧 `.sla` 解析 + 解码器（全新工作）。`libsla` 的存在恰好印证路径 B 的可行性（社区已有 C++ 复用方案）。
- 线索来源：[wazabin-sleigh (docs.rs)](https://docs.rs/wazabin-sleigh)、[rsleigh-gen-x86-32 (lib.rs)](https://lib.rs/crates/rsleigh-gen-x86-32)、[libsla (docs.rs)](https://docs.rs/libsla)、[rbran/sleigh-rs](https://github.com/rbran/sleigh-rs)、[mnemonikr/sleigh-compiler](https://github.com/mnemonikr/sleigh-compiler)。

## §6 供 DA1 的决策输入

1. **可行性**：Rust 直读 `.sla`（路径 A）技术可行——格式本质 = 4 字节头 + zlib 压缩 + 整数-ID 编码的结构化元素流，信息模型清晰（spaces + symbol table + decision + p-code templates）；但**无现成 Rust 实现**，需复刻 C++ 6629 行 + Java 16138 行的等价功能，估计 2万–3万行 Rust。
2. **主要风险**：`PackedEncode/Decode` marshal 层（`marshal.hh:535/604`）、决策树/模式匹配、context 流（ARM/Thumb 切换、x86 longMode）、p-code 语义任一处偏差即产生「看似合理但错误」的解码；格式版本（v4）需持续跟进。
3. **架构覆盖**：只有路径 A 与 B 保留全部 150 架构并兼容现有 `.sla`；路径 C 放弃跨架构一致性，且与 35 万行 DSL 约束冲突，**建议 DA1 排除 C**。
4. **DSL 约束**：DSL 生态（606 文件/350961 行）在 A、B 下均原样保留（DSL→`.sla` 构建链不变），不构成路径 A/B 的障碍。
5. **生态现状**：Rust 侧无 `.sla` 读取实现可复用；`wazabin-sleigh`（源码编译，142/149）与 `rsleigh`（生成式）均不经 `.sla`；`libsla`（C++ 绑定）即路径 B 的现成形态。
6. **A vs B 权衡**：A = 纯 Rust、无 C++ 依赖、长期可控，但工作量/风险最高；B = 复用 C++ libsla、工作量最小、一致性最好，但引入 C++ 工具链与 FFI/许可/交叉编译复杂度。

**一句话给 DA1**：若目标是「纯 Rust 且读 `.sla`」，选 A 并接受 2万–3万行工作量与高风险；若目标是「快速拿到与 Ghidra 一致的 150 架构解码」，选 B；C 应排除。

## 遗留问题

- C++ 6629 行仅为点名 7 文件；完整依赖链（`marshal.hh`、`opcodes.cc`、`varnode`、`translator`、`slghcontext` 等）的真实总规模未量测，Rust 复刻工作量可能上浮。
- Java 16138 行与 C++ 6629 行的功能重叠度未逐模块核实（二者是否完全等价、是否存在 Java 独有逻辑）。
- `.sla` 格式版本 v4 的稳定性 / 是否会随 Ghidra 升级漂移，未查历史 changelog。
- `wazabin-sleigh` 142/149 的缺口（ARMv8 `@if`、hexagon `<<COMMIT>>`、`sdiv`）是否影响路径 A 的可借鉴程度，未深查。
- 路径 B（FFI）的完整对比由另一 agent 覆盖，本文未展开其构建链/许可细节。
- 未做 150 个 `.sla` 的逐架构 differential 测试可行性评估（路径 A 的验证成本）。