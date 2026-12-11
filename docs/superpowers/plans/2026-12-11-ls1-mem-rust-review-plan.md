# LS-1 mem 分片转 Rust — 完整评审计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development（分维度并行评审 + 独立复核）或 superpowers:executing-plans（单会话顺序评审）。

**Goal:** 对 LS-1 `mem` 分片（Java→Rust 迁移）的设计文档与实现源码做一次完整、可追溯、带证据的评审，输出按严重度排序的问题清单与放行/整改建议。
**Architecture:** 先冻结评审范围与基线（commit、文件清单、行数），再按 6 个独立维度并行分派子代理（均为 `gpt-load-free` / Free:Auto）深读源码与文档，统一问题上报格式；主代理汇总去重、复核每条关键证据（打开原文行号）、核对设计-实现一致性，最后产出评审报告。子代理只读评审、不改代码（本轮不顺手修，除非用户另行批准）。
**Tech Stack:** Markdown 设计文档、Rust（`native/ghidra-native`）、Java 21 FFM（`java.lang.foreign`）、JUnit 4、Gradle、PowerShell 证据脚本。

**Spec（评审对象 — 设计）：**
- `docs/programdb/design/l2-slice-memory-design.md`（主设计，434 行，含 M1/M1b/M2-lite/M3/LS-4/收口 §11.11）
- `docs/programdb/design/l2-slice-memory.md`（摸底，109 行）
- `docs/programdb/design/l2-slice-memory-inventory.md`（字节路径清点，259 行）
- `docs/programdb/design/mem-slice-export.md`（判据工具，122 行）
- `docs/programdb/design/l2-code-m3-mem-interface.md`（91 行，接口相关需核对是否属本片边界）
- `docs/programdb/rust-core-boundary-contract.md`（全局约束 D1–D4 / O1–O5，313 行）
- `docs/superpowers/plans/2026-12-07-ls1-mem-m1.md`（M1 实施计划 + R1–R5 裁定，294 行）

**Spec（评审对象 — 源码）：**
- Rust：`native/ghidra-native/src/db/mem.rs`（379 行）、`native/ghidra-native/src/db/ffi_mem.rs`（2498 行，含测试）、`native/ghidra-native/src/db/mod.rs`、`native/ghidra-native/src/lib.rs`、`native/ghidra-native/tests/mem_rows_no_jvm.rs`；依赖面 `chained.rs` / `ffi_chained.rs` / `ffi_bmgr.rs` / `table.rs` / `ffi_table.rs` / `bmgr.rs`（只查 mem 调用到的接口，不全量审无关模块）
- Java 桥：`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`（852 行）
- Java 集成：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java`（1067 行，重点 :330-700 字节路径、:878-905 写路径）、`MemoryMapDB.java`（2003 行，只查 mem 边界相关段）、`MemoryMapDBAdapter.java` / `MemoryMapDBAdapterV3.java`（SubSpec 来源、reload 触发点）、`FileBytes.java` / `FileBytesSubMemoryBlock.java`（M1b 护栏）、`MemSliceOracle.java`（判据工具实现）
- 测试：`MemBlockDBTest.java`（916）、`MemoryBlockNativeDifferentialTest.java`（1102）、`MemoryBlockNativeReadTest.java`（530）、`MemoryBlockWriteEquivalenceTest.java`（317）、`MemoryBlockRecordDiffTest.java`（355）、`MemoryBlockNativeOutcomeTest.java`（66）、`MemSliceOracleTest.java`（310）、`FileBytesTest.java`（246）、`FileBytesWritePathTest.java`（353）、`db/NativeMemoryViewTest.java`（460）
- 证据目录：`docs/programdb/evidence/l1-mem/`、`docs/programdb/evidence/ls1-t3|t4|t5/`（抽样核对结论与原始输出是否一致，不重跑全量 Gradle 除非维度需要）

## Global Constraints（评审基线，逐条核对）

- 设计基线 commit：评审开始时记录 `git rev-parse HEAD` 与工作区状态；所有行号引用以当前工作树为准。
- 子代理模型：中低复杂度任务指定 Free:Auto（`gpt-load-free`）；分派时显式写明，回报中注明实际模型。
- 只读评审：子代理不得修改源码/文档/证据；不得放宽断言；不得运行会改写工作树的命令（`cargo test`/`gradle test` 可只读运行并记录结果，若耗时过长则以静态阅读 + 既有证据为准，并注明未运行）。
- 每个问题必须带可定位证据：`文件路径:起止行` + 原文要点（引用关键行代码或原句），禁止无证据断言。
- 严重度口径：**Blocker**（数据错误/静默错读错写/崩溃/安全）、**Major**（语义偏离 Java 既有行为、假绿、覆盖缺口导致结论不可信）、**Minor**（可维护性、文档-代码漂移、低风险边界）、**Nit/观察**（风格、建议，非缺陷）。
- 结论口径：区分「已证实缺陷」「设计-实现不一致」「证据不足/未覆盖」「已验证良好（正面确认）」四类，不把「没发现问题」写成「已证明正确」。

## Review Focus（最容易出问题、且单靠跑通测试看不出来的六类）

1. **静默短读/错读**：`offset >= block_len`、负偏移、零长读、跨子块边界、`Math.min` clamp 在 Rust/Java 两侧是否逐位一致（设计 D6/R3）。
2. **FileBytes 双链混读**：M1b 读 original 链的前提（layered 稀疏）是否在每次读前都成立、写后镜像失效（D12）是否真落地、小层（≤16,379 B）永不服务是否被误判为已覆盖。
3. **镜像一致性**：`attach/reload/detach` 触发点是否全量（结构操作后必 reload）、并发下镜像与 Java `subBlocks` 漂移（读不加锁 vs 写加锁）。
4. **假绿**：开关组合（`nativeMem`/`nativeBufferMgr`/`nativeManaged`/`nativeTable`）缺一时是否静默降级 Java 却报 native；`fallbackWarnings==0` 与 `served>0` 是否真能证明走了内核；oracle 采样（632 B 重复计数）口径是否误读。
5. **FFI 安全**：FFM 下行句柄/Arena 生命周期、裸指针（`out_ptr`/`src_ptr`）长度与对齐校验、panic 跨 FFI、整数溢出（`byte_len: i64` vs Java `int`）、`SubKind` 编码三方一致（Java 持久化值 = Rust `repr(u8)` = FFM 布局 32 B）。
6. **文档-代码-证据漂移**：设计 §11.11 自认的更正、债务清单四笔的最终态、证据目录是否存在、数字（61 次读/8,566,392 B/324 行）能否溯源到原始文件。

---

## 评审维度与任务划分（6 路并行 + 汇总）

### Task A — 设计完整性与边界裁定评审
**Files:** 设计四件套 + 边界契约 + M1 计划（见 Spec 设计清单）
- [ ] A1 逐条核对 D1–D13、R1–R5 的出处、是否被后续章节推翻/修正、最终态以哪节为准，列出矛盾点。
- [ ] A2 核对方案 A/B/C 取舍理由与 DA64「整块搬」判据的自洽性；M1/M1b/M2-lite/M3 分期与放行条件是否可执行、可证伪。
- [ ] A3 核对非目标/反目标（`Memory` 便利方法留 Java、clamp 不抛错、假绿禁止）是否在实现与测试中被守住（与 Task C/D 交叉引用证据）。
- [ ] A4 检查 `l2-code-m3-mem-interface.md` 与本片边界关系：哪些是本片承诺、哪些是越界引用，避免评审范围蔓延或遗漏。

**产出：** 设计问题清单（每条：设计原文出处 + 冲突/缺口说明 + 影响期次 M1/M2/M3）+ 正面确认项。

### Task B — Rust 核心（`mem.rs` + `ffi_mem.rs`）评审
**Files:** `native/ghidra-native/src/db/mem.rs`、`native/ghidra-native/src/db/ffi_mem.rs`（含其调用的 `chained` 读/写接口签名）
- [ ] B1 `BlockImage::new` 不变量（首偏移=0、无空洞/重叠、`byte_len>0`）的校验完整性与错误路径；`resolve` 二分与 Java `findBlock` 同序性、clamp/零长/`offset>=len` 行为。
- [ ] B2 `gn_mem_*` ABI：参数校验（负数、空指针+正计数）、错误码体系与 Java 侧映射、返回 `i64` 字节数语义、panic/溢出/切片越界风险、`unsafe` 块清单与理由。
- [ ] B3 `MemStore` 生命周期：句柄表挂载、attach/reload/detach 幂等与替换语义、并发访问（多线程读写同一块镜像）、`file_bytes_hits` 计数口径（按字节还是按次、溢出回绕）。
- [ ] B4 M1b/M2 落地：`chain_base`（ABI v2 32 B）分派、layered 稀疏判据在 Rust 侧还是 Java 侧执行、`gn_mem_put_into`（DA113）实现完整度与 Java 无调用方的影响、增量镜像（`GHIDRA_MIRROR_DEDUPE`，DA118）开关与记账同关逻辑。
- [ ] B5 测试质量：`ffi_mem.rs` 内测试是否覆盖跨界/clamp/零长/负数/空指针/mapped 返回码/FileBytes 计数；有无 `#[ignore]`、空断言、与生产代码同源的假绿。

**产出：** Rust 问题清单（每条：`mem.rs:行` 或 `ffi_mem.rs:行` + 复现条件 + Java 对照行为）+ `unsafe` 清单 + 正面确认项。

### Task C — Java 桥与集成（`NativeMemoryView` + `MemoryBlockDB` + Adapter/FileBytes）评审
**Files:** `db/NativeMemoryView.java`、`mem/MemoryBlockDB.java`、`mem/MemoryMapDBAdapter(V3).java`、`mem/FileBytes.java`、`mem/FileBytesSubMemoryBlock.java`、`mem/BufferSubMemoryBlock.java`
- [ ] C1 FFM 下行：`FunctionDescriptor` 布局与 Rust `#[repr(C)] GnMemSub`（32 B）逐字段对齐、Arena 生命周期、`MemorySegment.copy` 方向与长度、异常→`lastError`/回退路径。
- [ ] C2 接线点：`isNativeReadAvailable()` 门槛（三开关组合）、`getByte/getBytes`（含 `Monitor` 变体）是否全覆盖、部分命中回退是否计数、`putByte/putBytes` Java 循环是否被误改。
- [ ] C3 `SubSpec` 生成与 `reload` 触发点全集：split/join/convert/initialize/setLength/create/delete 后是否都 reload/detach；`kind` 编码三方一致（持久化值真值源）。
- [ ] C4 FileBytes 护栏：`countAllocatedDataNodes()==0` 判据落点、非稀疏层不路由计数（`memFileBytesSkipped`）、小层恒 1 的文档与代码一致性、写后镜像 detach（D12）。
- [ ] C5 开关与回退：`ghidra.db.nativeMem.enabled` 默认关、`fallbackWarnings` 递增点是否遗漏、关开关一分钟回退路径是否真实存在。

**产出：** Java 侧问题清单（每条：`文件:行` + 触发条件 + 后果）+ 开关组合真值表 + reload 触发点清单 + 正面确认项。

### Task D — 测试与证据评审（差分/等价/闸门是否真绿）
**Files:** 上列 10 个测试类 + `MemSliceOracle.java` + `docs/programdb/evidence/l1-mem/**` 抽样 + `docs/programdb/tools/run-l1-mem-slice.ps1`
- [ ] D1 差分测试有效性：`MemoryBlockNativeDifferentialTest` 种子/轮次/覆盖组合、越界断言口径、native 不可用时是否 `assumeTrue` 跳过冒充通过。
- [ ] D2 双向等价（`MemoryBlockWriteEquivalenceTest`）：Java 写/native 读、native 写/Java 读、split 两半读回三用例是否真走两引擎、存盘随机 id 字段的绕法是否成立。
- [ ] D3 记录级差分与 trace（`MemoryBlockRecordDiffTest`，D2/D5/D6）：行 dump 比对范围、删除不回收/游标失效/回滚复用 key 是否被真实钉住。
- [ ] D4 闸门工具（`MemSliceOracle` + `run-l1-mem-slice.ps1`）：632 B 重复采样口径、`served` 差值口径、DLL 哈希还原 `finally`、关档 `served=0`/开档 `served>0`+`fallback=0` 是否防假绿、小层/mapped/Uninitialized 覆盖边界声明是否与代码一致。
- [ ] D5 无 JVM 证据（`mem_rows_no_jvm.rs` + `verify-nojvm-read.ps1`）：三表至少一行护栏、篡改反证、fixture 可再生性、`MEMROWS_FIXTURE` 未设跳过的 CI 风险。
- [ ] D6 证据溯源：设计 §9.1/§10.4/§11.5-11.9 的关键数字逐个溯源到证据文件原文（61/8,566,392/0、169-267 MB、116 行 sha256、324 行），列出存在/缺失/对不上三类。

**产出：** 测试/证据问题清单（每条：测试文件:行或证据路径 + 缺口说明）+ 数字溯源表 + 正面确认项。

### Task E — 边界矩阵与未覆盖输入评审
**Files:** 跨 Task B/C/D 的交叉面（子代理只读引用，不重复深读，按矩阵查漏）
- [ ] E1 输入矩阵：`offset∈{负,0,块内,=len,>len}` × `len∈{负,0,1,跨界,超块尾}` × 子块类型 `{Buffer,Uninitialized,FileBytes(稀疏/非稀疏/小层),ByteMapped,BitMapped}` × 块形态 `{空块,单子块,多子块,split后单边}`，逐格标「Java 行为 / Rust 行为 / 是否有测试钉住」。
- [ ] E2 并发与生命周期：读无锁路径与镜像并发、`detach` 后在途读、句柄释放后调用、事务回滚后镜像（字节平面不分配 record number 的论证是否成立）。
- [ ] E3 错误与异常：Java `IndexOutOfBoundsException`/`MemoryAccessException` 在 native 路径下由谁合成（R3）、FFI 返回码→Java 异常映射表是否完整、OOM/短读时行为。
- [ ] E4 性能声明核对：探针结论（块级写 0 次、读 99.63% 在 FileBytes、增量镜像命中率 40.3% 无提速、字段键表 0.035%、rebuild 0 次）是否被正确引用为「不做」的理由，还是被扩大为「已证明更快」。

**产出：** 矩阵缺口清单（只列空格与矛盾格）+ 并发/异常问题清单。

### Task F — 文档-代码-证据一致性与债务收口评审
**Files:** 设计 §11.10/§11.11、§9.1 口径段、`decision-log` 相关 DA 条目（按设计引用定位）、`evidence/ls1-t3|t4|t5` 目录存在性
- [ ] F1 债务四笔最终态核对：`gn_mem_put_into`（DA113 已落地/Java 不接线）、增量镜像（DA117/DA118）、rebuild 停车（DA116/DA128）、字段键表停车（DA115）、`modCount` 回灌（DA114）——每笔查「文档声称 / 代码事实 / 证据目录」三方。
- [ ] F2 设计自认更正核对：§11.11 表下更正（`ls1-t1/` 目录不存在）、§11.5「尚未做」与 §11.4「五条现已全部满足」的时序、§10.6 与 §6 原 M2 行的取代关系是否在正文中留痕可追。
- [ ] F3 行号引用抽查：设计与计划中引用的 Java/Rust 行号随机抽 15 处核对是否仍指向声称的代码（漂移即 Minor，指向错误逻辑即 Major）。
- [ ] F4 术语与编号：`LS-1`/`M1`/`M1b`/`M1c`/`M2-lite` 口径、`gn_mem_*` 符号名在文档/代码/导出表三方一致、无幽灵符号。

**产出：** 一致性问题清单 + 债务核对表 + 行号抽查结果（通过/漂移逐条）。

### Task G — 汇总、复核与报告（主代理）
- [ ] G1 收集 A–F 回报，去重合并（同一问题多维命中时保留最全证据、标注交叉引用），按 Blocker/Major/Minor/Nit 排序。
- [ ] G2 复核每条 Blocker/Major：亲自打开原文行号确认，剔除误报；对「证据不足」类逐条决定是补查代码还是降级表述。
- [ ] G3 核对 Review Focus 六类是否全覆盖，给出每类结论（有问题/已良好/未覆盖）。
- [ ] G4 产出评审报告 `docs/programdb/design/ls1-mem-rust-review-2026-12-11.md`：范围与基线、维度结论、问题清单（带证据链接）、正面确认、债务与未覆盖声明、放行/整改建议（按期次给可执行动作，不在本轮改代码）。
- [ ] G5 验证：报告内每个文件引用可达、行号复核记录在案。

## Self-Review（计划对 Spec 的覆盖）

- 设计四件套 + 契约 + M1 计划 → Task A/F；Rust 核心 → B/E；Java 桥与集成 → C/E；测试与证据 → D/F；矩阵/并发/异常 → E；汇总复核 → G。
- Review Focus 六类：静默短读→B1/C2/E1；双链混读→B4/C4/D4；镜像一致→B3/C3/E2；假绿→C5/D1/D4/D5；FFI 安全→B2/C1/E3；漂移→F/A。
- 每个 Task 产出格式统一（问题清单 + 正面确认），便于 G 去重。
- 范围控制：依赖模块（chained/table/bmgr）只查 mem 调用面；`MemoryMapDB.java` 只查边界段；不审 LS-2/LS-3/LS-4 其他分片与反编译器 Rust（`docs/stage1/impl/rust-decompile` 不在本片）。

## Execution Handoff

计划保存至 `docs/programdb/design/ls1-mem-rust-review-plan-2026-12-11.md`（即本文件落盘路径以实际保存为准）。请确认：范围是否含 `l2-code-m3-mem-interface.md`、是否跑测试（`cargo test`/`gradle test` 只读验证）还是纯静态评审、报告落盘位置。默认按本计划执行：静态深读为主，测试只读抽跑（mem 相关 `cargo test` + 既有 JUnit XML 核对），不改代码。
