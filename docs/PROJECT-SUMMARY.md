# Ghidra → Rust-native 改造项目 — 最终总结报告

日期：2026-11-25（Asia/Tokyo）
状态：**已收尾关闭**（用户 m05817 选择 DA17 选项1）
协调者约束：m02449 docs-only（除 m03804 受控 E2E、m05406 有界加固、m04392 context 导出等明确授权范围外，未改产品代码）

---

## 1. 项目目标与演进

**总目标（m01857 选 B）**：把 Ghidra 改造成 **Rust-native 为主、Java 退为兼容壳**，同时兼容老的 CLI 命令与 Java 调用；不一次性重写，逐模块渐进。

**路线选择（路线 3）**：先冻结 Java↔Rust 接缝契约，再做垂直切片：
1. ① 反编译器（已完成冻结）
2. ② 反汇编 / SLEIGH（已完成冻结）
3. ③ ProgramDB（最后、最难 → 调研后判定不值得完整复刻）

**目标演进**：最初设想"完整重写"，经代码量实测（约 400 万行：Java 325 万 + SLEIGH DSL 35 万 + C/C++ 26 万）后收敛为"冻结接缝 + 垂直切片复用"，再到"最大化复用 C++ 源码"（DA2）。

---

## 2. 三个阶段的成果

### 阶段 0–2：反编译器（路线 3 切片①）— 已完成冻结

| 阶段 | 成果 | 关键决策 |
|---|---|---|
| 阶段0 | 协议捕获/金标准（`docs/stage0/`） | 真实录制 32 个 x86 会话，确认 6/7 commandmap 动词、10 哨兵、PackedFormat 编码 |
| 阶段1 | Rust 协议壳 + 内嵌 C++ 引擎 | D1=B（进程内 FFI，Rust 拥有生命周期，C++ 保留 readCommand/回调/全部 stdout 格式化） |
| 阶段2 | Java 兼容壳接口冻结 | D6=冻结 C 形态（管道字节协议文档化为跨语言契约）；D7=L1/L2/L3 分层；D8=analyzeHeadless+DecompInterface 契约 |

**关键工程**：
- 静态库 `ghidra_decomp_ffi.lib`（80 个 .cc + shim），Rust exe `rust-decompile.exe` 通过 `/WHOLEARCHIVE` 链接（解决静态库全局构造器不被拉入的坑）。
- 金标准回放：x86 31 个字节一致 + 1 个非确定性会话（语义比对）；ARM 1 个字节一致。
- GUI F5 真人验证通过（用户 m02750 确认）。

### 反汇编 / SLEIGH（路线 3 切片②）— 已完成冻结（DA16）

| 决策 | 内容 |
|---|---|
| DA1 | 接缝 = S1（`SleighLanguage.parse` 纯计算层）；后端 = 路径 B（FFI 复用 C++ Sleigh + 150 个 .sla）；保留 Java fallback；oracle = proto 字段级 |
| DA3 | 取字节 = 方案1 push 快照 + 按连续 memory block 分批（方案2 反向回调首版不做） |
| DA7 | Java→native 桥 = FFM（JEP 454）；native 产物 = DLL `ghidra_disasm.dll` 导出 5 符号 |
| DA8 | golden 架构口径 = x86:LE:32:default（PE 头 machine=0x014C 实证）+ ARM:LE:32:v8 |
| DA9 | DecodedInstruction ABI 偏移修复（96 字节布局），教训=跨语言 struct 须字段级对照 |
| DA10 | 冒烟崩溃根因=shim 每 batch 用 `Sleigh::reset` 置空 discache → 方案 A 持久 loader |
| DA11/DA12 | 字段补全（mnemonic 完整化、flow_type→Java RefType 编码、flow_count 修复） |
| DA13/DA14 | 受控 E2E：首次 8/8 FAIL（夹具/mnemonic/context 三类）→ context 导出等五项修复后 8/8 PASS |
| DA15/DA16 | 有界加固 M-1/M-2 + **跨 batch 缓存污染 freshCtx 修复**（每批换新 ContextInternal，一石二鸟清 discache + context change point） |

**最终验证（e2e-out9，2026-11-25 03:51）**：golden/candidate 各 8 JSON，`compare-oracle.ps1` 逐对 **PASS=8/FAIL=0/ERR=0**，8 对 100% 字段一致（144/126/108/90/72/54/36/18 槽），strictDiff=0；DLL 2,559,488B，5 导出齐全；产品代码零改动。

### ProgramDB（路线 3 切片③）— 调研后判定不值得完整复刻

- `db` 包（97 文件）**零 `import ghidra.program.*`**，存储层与语义层完全解耦 → 技术上可独立成 Rust 引擎。
- 但 `Program` 契约约 50 直接方法 + 3 父接口、事件/undo 语义、Address/DataType 编码进 db 记录 → **语义层重写不可行**。
- `.gbf` 磁盘格式：物理魔数 `0x2f30312c34292c2aL`、块 16384、无 checksum；只读复刻 1k–1.8k 行，读写复刻 6–12 人月 + B+树。
- **ROI 差**：JFR 归因 DB 时间 65% 内部维护，重写性能收益≈0；完整复刻换的只是纯架构完整性。
- DA17 结论：暂缓完整 (A)；三选项（收尾 / 只读探针 / 转 C 旁路计算）→ 用户选**收尾**。

---

## 3. 关键数据与锚点

| 项 | 值 |
|---|---|
| 全仓代码量 | 约 400 万行（Java 325 万 / SLEIGH DSL 35 万 / C/C++ 26 万 / 其他） |
| 反编译器 C++ 引擎 | `Ghidra/Features/Decompiler/src/decompile/cpp` 232 文件 / 190,836 行 |
| 反汇编 Java 引擎 | `Ghidra/Framework/SoftwareModeling/.../disassemble` 6 文件 / 3,669 行 |
| SLEIGH DSL | `Ghidra/Processors` 615 文件 / 351,429 行 |
| ProgramDB 存储层 | `Ghidra/Framework/DB/.../db` 97 文件 / 31,606 行 |
| ProgramDB 语义层 | `program/database` 382 文件 / 108,301 行；`program/model` 695 文件 / 124,229 行 |
| 反编译器 DLL/库 | `ghidra_decomp_ffi.lib` 590 MB（80 .cc + shim，含调试信息） |
| 反汇编器 DLL | `ghidra_disasm.dll` 2,559,488 B，5 导出 |
| 金标准 | x86 31 字节一致 + 1 非确定性；ARM 1 字节一致 |
| 反汇编 E2E | 8/8 逐字段等价（strictDiff=0） |
| 产品代码改动 | 仅 2 个既有 CP 插桩文件（ConstantPropagationAnalyzer.java、SymbolicPropogator.java），非本项目产物 |

---

## 4. 交付物索引

| 区域 | 路径 | 内容 |
|---|---|---|
| 总计划 | `docs/3.1-rust-decompiler-plan.md` | 反编译器 Rust 化三阶段计划（无 C++→Rust port） |
| 反编译器阶段0 | `docs/stage0/`（29 文件） | 协议捕获、金标准、replay 工具、crosscheck |
| 反编译器阶段1 | `docs/stage1/`（284 文件） | ffi-seam / toolchain-spike / rust-protocol-spec / 实现 / 验收 |
| 反编译器阶段2 | `docs/stage2/`（7 文件） | java-api / cli-compat / rust-kernel / interface-freeze / acceptance |
| 反汇编 | `docs/disassembly/`（187 文件） | stage0/1 设计、ABI 冻结、实现（cpp-dll/java-ffi/tools）、E2E 验证、决策日志 DA1–DA16、评审 |
| ProgramDB | `docs/programdb/`（7 文件） | stage0 目标/任务板/三报告/decision-input/验收 |
| 最终总结 | `docs/PROJECT-SUMMARY.md` | 本文件 |

---

## 5. 方法论与经验教训

1. **subagent 写大文档必耗尽上下文** → 强制 write-first 骨架 + 增量 edit + 工具调用上限（≤14–25）+ read ≤80–100 行；失败后先查磁盘落盘、只补缺口、不整篇重派。
2. **跨语言 struct 契约必须字段级对照**（DA9）：只核函数签名不够，三路产物回收后要逐字段核偏移。
3. **静态库全局构造器陷阱**：`.lib` 只按需拉 obj，纯全局构造器的 obj 不被拉入 → `/WHOLEARCHIVE`（或 DLL 内链接）。
4. **Sleigh 生命周期**：`reset()` 会删 discache 且置空不重建；跨 batch 换 loader 必须配 fresh ContextInternal（DA16）。
5. **性能不是这类改造的成功标准**：反编译仅占分析样本 0.9%，ProgramDB 重写收益≈0；价值在架构统一，验收用"端到端可用 + 逐字段等价"。
6. **先证伪再优化**：常量分析插桩实测 avgRunsPerFunc≈1.000，直接否决了"重复分析"假设与三个本地优化。

---

## 6. 遗留与后续（若重启）

- 反汇编器已知非阻塞差距：flow 为 p-code 近似（非 Java Constructor-tree flowFlags）、CALLOTHER 忽略、间接/寄存器目标无静态 flows、delay_slot/context_deltas 保守。
- 反编译器遗留：#3 ElementId→回调映射、#5 PackedFormat 负数编码（前置，不阻塞）。
- ProgramDB：若重启，最低成本入口是"只读 `.gbf` 解析器"（1k–1.8k 行）或 (C) 旁路计算原型。
- 构建环境辅助文件（`cp-maven-mirror.gradle`、flatRepo 占位、dbgmodel.tlb 等）为本地构建产物，未纳入产品代码。

---

## 7. 结论

路线 3 的两个高价值垂直切片（① 反编译器、② 反汇编/SLEIGH）已完成并冻结，均以"Java 零改动 + 逐字段/字节等价"验收通过；③ ProgramDB 经调研判定完整复刻 ROI 不足，项目按用户决策收尾关闭。核心资产是可复用的 **Java↔Rust FFI/管道接缝模式**与**字段级 oracle 验证方法**，可在未来任何 Rust 化切片中复用。