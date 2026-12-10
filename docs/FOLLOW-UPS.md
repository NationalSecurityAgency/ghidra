# 遗留项清单（Ghidra → Rust-native 改造项目）

日期：2026-11-25（Asia/Tokyo）
基线：项目已收尾（m05817 选 DA17 选项1）。本清单把 `code-review.md` 的评审项与后续 DA14/DA15/DA16 的修复对账，区分**已关闭**与**仍开放**，供重启时定位。

> 关键判读：`review/code-review.md`（292 行）是**中期评审**，基于当时 7/8 PASS 的基线，列出 High 4 / Medium 9 / Low 6。其后 DA14（context 等五项修复→8/8）、DA15（P0 三项修复）、DA16（跨批缓存 freshCtx）已关闭其中一大部分。**本清单是最新对账，不要再按 code-review.md 的原始优先级施工。**

---

## 1. 反编译器切片（①）遗留

| 项 | 状态 | 证据 / 说明 |
|---|---|---|
| #3 ElementId→Java 回调映射未完全测绘 | **仍开放**（非阻塞） | `docs/stage2/design/rust-kernel-api.md`、stage0 crosscheck；阶段1 已字节一致工作，属"契约完全可复现"前置 |
| #5 PackedFormat 负数编码未核实 | **仍开放**（非阻塞） | 同上；同上 |
| 文本 CLI（consolemain / ifacedecomp / ifaceterm）不在 Rust shell 覆盖内 | 设计上排除（开发者面，可演进） | `docs/stage2/design/cli-compat-surface.md`、D8 |
| Java 侧零改动 | 已验证保持 | `git diff -- 'Ghidra/**'` 仅 2 个 CP 插桩文件 |

## 2. 反汇编器切片（②）遗留

### 2.1 已关闭（DA14/DA15/DA16 后，勿重复施工）

| 评审项 | 关闭于 | 证据 |
|---|---|---|
| H-1 多 flow 静默截断（缺 reinterpret） | DA15 P0-1 | `FfiDisassemblerBackend.java:541-557` flows 读取前 `reinterpret(flowCount*8)` + 异常记 lastError |
| H-2 session 无并发保护 | DA15 P0-2 | `ghidra_disasm_shim.cc` 加 `std::mutex`，batch 全程持锁 |
| H-3 C++ 异常穿越 extern "C" | DA15 P0-3 | 5 个导出全部 try/catch，last_error 用 `thread_local` |
| H-4 「8/8」基线不成立 | DA14 + DA16 | 8/8 PASS 有 `e2e-out8`/`e2e-out9` 产物，DA14/DA16 决策记录 |
| M-1 spacebase RET 判定 | DA14 + s16-harden M-1 | `shim_spacebase_const_size` + `shim_mnemonic_is_return_variant`（ret/retn/retf/iret 集合） |
| M-3 context change point 累积 | DA16 | 每批 fresh `ContextInternal`（reset+initialize 重建 discache） |
| 跨批缓存污染（DA15/DA16 新发现） | DA16 | freshCtx 修复，冒烟 4 批 + dbg5 多次调用全 PASS |

### 2.2 仍开放（重启时从这里挑）

| 项 | 优先级 | 说明 | 证据 |
|---|---|---|---|
| 4096 条 / 64 KiB batch 上限未实现 | P1（防 OOM） | 契约要求，native 侧未做超限返回错误 | code-review M-4；`batch-abi-freeze.md` |
| flow 绝对/相对判据是启发式 | P1（换架构风险） | `NEAR_MAX=0x40` 启发式；绝对目标距 inst_next ≥0x40（长跳转/跨页）会误判为相对；位移 ≥0x10000 未覆盖 | `HARDENING-REPORT.md` M-2「遗留风险」；code-review M-2 |
| flow 为 p-code 近似 | P2（语义差距） | 非 Java `Constructor-tree` flowFlags；精确复刻需移植整套语义分析，已判定不现实 | `FIELD-IMPROVEMENT.md`；DA11 |
| CALLOTHER 忽略、间接/寄存器目标无静态 flows | P2 | 已知语义差距 | DA12 剩余差距 |
| delay_slot / context_deltas 保守 0/NULL | P2 | C++ ParserContext 私有字段无公开 getter；x86 样本无 delay slot，故 8/8 未暴露 | DA11/DA16 |
| compare-oracle N4 双射校验未真正实现 | P2（鉴别力） | `IsBijection=$false` 分支未落地 | code-review M-6；`compare-oracle.ps1` |
| KnownNd 按 archId 一刀切 | P2 | 应改为「字段名 + 差异内容」白名单 | code-review M-7 |
| CTXDBG 调试输出残留 | P3 | 每次采样打印 context 转储；应删或降级为 debug 属性 | code-review M-9 |
| Java 侧部分 `setAtIndex` 未统一为字节偏移 `set` | P3（防历史 bug 复发） | FFM 崩溃处已改，但 M-5 要求"全部改" | code-review M-5 |
| build.bat 硬编码 VS 路径 / 导出断言缺失 | P3 | 应改 vswhere 探测 + findstr 后断言 | code-review L-1/L-2 |

### 2.3 验证覆盖缺口（决定"8/8"能否外推）

- ~~**架构单一**：E2E 8 样本全是 x86:LE:32:default；ARM 只在 stage0 反编译器金标准里有，反汇编器 E2E 未跑。~~ **已由 B1 多架构验证补齐（2026-11-25，见 `disassembly/MULTI-ARCH-VALIDATION.md`）**：新增 x86-64（3 对）/ ARM（5 对）/ MIPS（2 对）golden↔candidate 采集与逐字段比对，采集链路稳定、strictDiff 基本为 0。
- ~~**字节类型单一**：无 x86-64、无 delay-slot 架构（ARM/MIPS）、无未知字节/非法指令样本。~~ 部分补齐：MIPS 样本含真实 delay-slot（`nop` 位于延迟槽，golden `isInDelaySlot=true`），暴露 native 不产 delay-slot 字段；ARM 20B 样本无真实 branch+delay-slot，如实记为未覆盖。
- 评审原话（历史背景）：*"字段级等价的一般性外推不可信"*（`code-review.md:270`）。B1 已把该风险具体化为两条可跟踪差距（见下 2.5）。

### 2.5 B1 多架构验证新暴露的差距（2026-11-25，均**未修**，本轮只记录）

| 差距 | 覆盖架构 | 优先级 | 说明 |
|---|---|---|---|
| pcode const varnode size 8(golden) vs 4(candidate) | x86-64 / ARM / MIPS 全部 | P1 | 跨架构共同；DA14 的 `shim_spacebase_const_size()` 只覆盖 x86-32 的 LOAD/RET 特例，通用 const 宽度仍需按架构/spacebase 规则推导。**DA23 方案1（无条件 raw_size）已试并失败回退**：x86-64/ARM 修好但 x86-32 回归 7/8 FAIL；宽度架构/模板相关（x86-32=4、x86-64/ARM 部分=8），`raw_size` 非权威（Java 来自 `PcodeEmit.java:438` 模板 `vntpl.getSize().fix(walker)`）。须按架构+const offset+模板语义推导，且**以全部已启用架构回归为门禁**。详见 `disassembly/CONSTSIZE-CLOSURE.md` |
| `delaySlot.isInDelaySlot` golden=true cand=false | MIPS 延迟槽 `nop` | P1 | native 保守 0/NULL（DA11 遗留，ParserContext 私有字段无公开 getter）；MIPS 样例首次让它可见 |
| `_nop`(Java) vs `nop`(C++) 命名 | MIPS | P2 | N1 归一化可处理，本轮按计划未改 compare-oracle.ps1 规则 |
| ARM BL 目标 flows 缺失（`flows: golden="0x0" cand=空`） | ARM | P1 | DA23 方案1 中 const-size 归零后暴露的独立 4 FAIL；ARM 因此不能进默认白名单（会把错误引用写进 listing） |
| x86-64 加入白名单 | x86-64 | 记录 | DA23 中 const-size 已归零、3/3 PASS；但需改 Java 默认 archList 并做四门禁回归后才能启用，本轮未改 |
| ARM 真实 delay-slot 未覆盖 | ARM | P2（覆盖缺口） | 20B 样本无 branch+delay-slot 结构，golden 侧全 false，不判 FAIL |

工具侧修正已落地（见 `disassembly/MULTI-ARCH-VALIDATION.md`）：`resolveSla()` 四架构前缀分派、raw `.bin` 预解码、`GHIDRA_INSTALL_DIR` 固定主仓库、spaceMap 补 `s1/s3 -> ram`。

### 2.4 Java 集成层（已落地并冻结，2026-11-25 DA19–DA21）

- ~~`applyFfiFields` 仍是 TODO~~ **已关闭**：s13/s14 落地产品集成；G7 实证首版是 no-op（native 跑 96785 次但 dump 零差异）；N1（DA20）用 `FfiBackedInstructionPrototype`（extends SleighInstructionPrototype，覆写 4 个 native getter、super 构造保 hashCode）让 native 结果**真正写入** InstructionPrototype，三门禁全过（native_applied_calls=10458 / ZZZ_ 扰动 30/30 / 撤销后 8 对全 PASS）。
- **默认开启已生效（DA21）**：`FfiDisassemblerBackend` enable 默认 true、archList 默认仅 `x86:LE:32:default`，保留 fallback；G-A/G-B/G-C/G-D 四门禁全过（INT3 修复 + GUI F5 + ARM fallback + 探针清零）。最终验收见 `disassembly/acceptance-report.md`。
- **状态更新（2026-12-11）：默认开启已撤销，C++ Sleigh FFI 改为默认关闭**。master 全测试矩阵暴露 8 个 FFI 相关失败（另有 47 个 native-code、1 个 Decompiler 模块失败与本开关无关）；且 T1 定位为过渡阶段、T2 才是 Rust 进程为主。因此 `FfiDisassemblerBackend.ENABLE_PROP` 默认值改回 `false`：不设属性时 `available=false`，`SleighLanguage.parse` 走纯 Java；显式 `-Dghidra.disassembly.ffiBackend.enabled=true` + `archList` 才启用 native。DA21 验收记录保留为历史。
- 仍开放的小项：~~p-code/operand 渲染仍走 Java（N1 阶段 2 未做）~~ **p-code 已由 native 提供（DA22，2026-11-25）**：`FfiBackedInstructionPrototype` 覆写 `getPcode()`，native `PcodeOpRawFlat`→Ghidra `PcodeOp/Varnode`，五门禁全过（pcodeApplied>0 / DEADBEEF 扰动进 listing / 干净 jar 8/8 PASS / GUI F5 / ARM fallback）。**operand 渲染与 `getPcodePacked` 仍走 Java**（阶段 2 只做 `getPcode(InstructionContext,PcodeOverride)`）；跨 `MemBuffer` block 首版 TODO；DllMain / native-access 警告 / session 并发锁（Java 侧）未做专门验证（native 侧 std::mutex 已加）；生产发布需把 DLL 放到可发现路径。

## 3. ProgramDB 切片（③）遗留（新项目级选项）

DA17 判定不值得完整复刻，暂存三选项：
- 只读 `.gbf` 解析器（1k–1.8k 行粗估，证明格式理解正确，不改产品代码）；
- (C) 旁路计算原型（Java 快照→Rust 批量算→Java 回写）；
- 或永久搁置。

详见 `docs/programdb/design/decision-input.md` §3。

## 4. 构建环境辅助文件（非产品资产）

- 早期为绕过网络/依赖问题创建：flatRepo 占位 jar、dbgmodel.tlb、z3 占位、`cp-maven-mirror.gradle` 等；部分已清理。
- 这些是本地构建产物，不属项目交付；重启构建时需确认现状（多数已随清理删除）。

---

## 5. 重启优先级建议（供决策，尚未执行）

> 状态更新（2026-11-25，DA21）：原建议 1（验证覆盖）已由 B1 完成（x86-64/ARM/MIPS），原建议 3（产品落地）已由 N1+默认开启完成并冻结（native 真进入执行路径）。以下为更新后的优先级。

1. **P1 正确性**（2.2/2.5）：跨架构 pcode const-size 8vs4、MIPS delay-slot 字段、4096/64KiB 上限、flow 判据用快照区间替代 `NEAR_MAX` 启发式、N4 双射校验。若要把默认开启扩到 x86-32 以外，这些是前置。
2. ~~**N1 阶段 2**：让 p-code / operand 渲染也由 native 提供（当前仍 Java），完成后才是"全字段 native"。~~ **p-code 已完成（DA22）**；剩余 operand 渲染与 `getPcodePacked` 仍 Java，属"全字段 native"的最后一段，可与上面 P1 正确性合并推进。
3. **ProgramDB 切片**（§3）：DA17 原判"不值得完整复刻"已被用户 m07487 四步计划推翻（① 统一 Rust cdylib + Gradle ② Rust 存储引擎替换 db.*，.gbf 双向兼容硬要求 ③ 语义管理器逐个迁 ④ analyzer/Loader 直接用 Rust 模型）。权威战略见 `programdb/strategy-recommendation.md`：先固化前两片 → 钉死模式 A（Java 宿主 FFM downcall Rust）→ 第 1 步按"事务+缓冲+B+树，首开迁移，undo 后置，DataType blob 透明"重范围 → 再谈第 2/3 步。用户 m07560「好」同意，当前进入 ProgramDB 第 0 步（统一 Rust cdylib + Gradle 集成）。
