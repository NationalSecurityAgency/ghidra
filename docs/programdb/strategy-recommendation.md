# ProgramDB 迁移战略建议

> 状态：战略建议（已获用户同意落盘，m07560）。用于校准用户提供的四步迁移计划，作为进入第 0 步前的契约基线。
> 背景：反编译器（切片①）与反汇编/SLEIGH（切片②，DA22）已落地；本文件针对路线 3 的最后一块 ProgramDB。
> 硬约束：协调者只写文档/派发/核验，产品代码由 subagent 落地；subagent 耗尽只在原 agent 续跑。

## 0. 一句话结论

用户提供的四步计划方向正确，但必须先解决一个根本矛盾，否则会做出"带 Rust 存储引擎的 Java 程序"，而不是"Rust 为主、Java 为壳"。

路线：**先固化前两片 → 固定过渡期 A 模式宿主契约 → 第 1 步按"事务+缓冲+B+树，`.gbf` 双向字节兼容（保持 V1 不改格式），buffer 级 checkpoint/undo 必做、Program 级 undo 编排后置，DataType blob 透明"重范围 → 再谈第 2/3 步，最终按条件切到 Rust 宿主终局。**

---

## 1. 必须先固定"宿主"方向（最大歧义）

第 0 步说 cdylib "成为整个 Rust 程序的宿主"——**这在架构上不成立**：cdylib 是被加载的库，不能当宿主。实际只有两种可能：

| 模式 | 定义 | 与已落地切片的一致性 | 代价 |
|---|---|---|---|
| **(A) Java 进程宿主（过渡期）** | Java 是主进程，FFM downcall 调 Rust 内核。Rust 拥有数据+计算，Java 拥有生命周期/事件/GUI/CLI | 反编译器（换 decompile.exe）、反汇编器（FFM downcall）两条已落地切片都是 A | 低，与现状一致 |
| (B) Rust 进程宿主（终局） | Rust 是主程序，CLI 由 Rust 实现，Java 退成 JNI 嵌入的 JVM 或 IPC 客户端 | 推翻前两条切片的宿主位置（但保留 Rust 内核成果） | 到终局才做，当前范围外 |

**建议：选 A 作为过渡期（第 0～2 步）固定契约，不写成永久架构。** 终局是 B（Rust 宿主），触发条件与方向见 `design/step0-unified-native-kernel.md` §2.1；当前不实现。在 A 下，"Rust 为主"的准确含义是——**Rust 拥有全部核心状态与计算（存储、反编译、反汇编、分析内核），Java 退成薄壳（驱动 + 事件门面 + GUI 兼容）**。这个目标可达且与已落地成果一致。

---

## 2. ProgramDB 第 1 步要收窄，不要照原计划全做

原计划第 1 步塞了太多东西，其中三项会翻车：

### 2.1 `.gbf` 格式兼容要分清两层，保持 V1 双向兼容

**事实更正（2026-11-26，用户 m09748 指出、源码核实）**：`.gbf` 块文件格式与 `DataBuffer` 序列化格式是两层，不能混为一谈：

- `.gbf` 块格式在 `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java`：魔数 `MAGIC_NUMBER=0x2f30312c34292c2aL`（:36）+ 文件头 `HEADER_FORMAT_VERSION=1`（:56，V1 固定头 32 字节 :96）+ 每块 5 字节前缀 `BUFFER_PREFIX_SIZE=5`（:93，flags 1 + DataBuffer ID 4）；`put` 直接写原始 data（:727），不经过 `writeExternal`。
- `DataBuffer` 的 `Externalizable` + 压缩 `FORMAT_VERSION=0xEA`（`DataBuffer.java:28/:47/:287-328/:362-395`）是 **DataBuffer 对象的 Java 序列化/传输格式**（GhidraServer/远程传输），不是 `.gbf` 块格式。实现旧 `.gbf` 读侧只需块格式，不需要 Externalizable。

**建议**：**读写均保持 V1 块格式（双向字节兼容）**，Rust 读旧 `.gbf` 逐块一致、写出的 `.gbf` 原版 Java 可直接打开——保 `.gzf` 交换 / GhidraServer 共享仓库 / 混合版本团队兼容。当前**没有定义新格式的需求**，不设升级开关、不写新格式分支（用户 m09822）。G2 门禁保留"Rust 写 → 原版 Java 读"。DataBuffer Externalizable 兼容列为独立可选项，与 `.gbf` 块格式解耦，不阻塞第 1 步。

### 2.2 undo 分两层：buffer 级必须在第 1 步实现，Program 级编排留第 2 步

**事实更正（2026-11-26，用户 m09859 指出、源码核实）**：原写"undo 不在 db 层 / undo 留到第 2 步"是错的，把两层 undo 混为一谈：

- **buffer 级 undo（db 层，第 1 步必做）**：`Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java` 的 `checkpoint()`（:1186）、`undo(boolean redoable)`（:1284）、`redo()`（:1374）、`hasUndoCheckpoints()`（:1251）、`hasRedoCheckpoints()`（:1259）、`checkpointHeads`（:99）/ `redoHeads`（:102）维护版本链。`DBHandle.doEndTransaction`（:512-539）在 `commit=true` 时 `bufferMgr.checkpoint()`（:521）、`commit=false`（事务回滚）时 `bufferMgr.undo(false)`（:530）再 `reloadTables()` + `DBRollbackException`；`DBHandle.undo()`（:639）/`redo()`（:685）也直接调 `bufferMgr.undo(true)`/`bufferMgr.redo()`。分析器中止事务时走的就是这条回滚路径——**Rust 替换 `BufferMgr` 却不实现 checkpoint/undo，事务回滚直接失效，headless 会写出错误数据**（`mvp-plan.md:64` 已写死这条教训）。
- **Program 级 undo 编排（语义层，第 2 步迁）**：`ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDBChangeSet.java`（`undoList`/`redoList`，:504/:508/:514 `setMaxUndos`）记录地址集/数据类型/符号的 diff；`ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectTransactionManager.java:284-299 doUndo()` 先 `domainObj.dbh.undo()`（:288，buffer 级）再 `domainObj.changeSet.undo()`（:290，语义级）；`:266-281 doRedo()` 同理。这部分是变更集编排（地址集、事务名、工具状态恢复），确实在语义层、可后置。

**裁决**：第 1 步迁 "事务 + 缓冲 + **checkpoint/undo/redo（buffer 级物理版本链，含 `maxUndos` 截断、`clearCheckpoints`/`saveAs` 的 re-baseline）** + B+树 + Table/DBRecord/Schema"；第 2 步迁 Program 级 undo 编排（changeSet 适配器 + `DomainObjectTransactionManager` 接 Rust buffer 级 undo 的回调）。`design/l0-buffer-layer-design.md:13/:53/:73/:96/:125` 与 `l0-abi-draft.md:117-122`（`gn_bufmgr_checkpoint`/`gn_bufmgr_at_checkpoint`/`gn_bufmgr_clear_checkpoints`）已把 checkpoint/undo 列进 L0 范围，与本条一致——本次是修正 `strategy-recommendation.md`，L0 设计不动。

### 2.3 "签名不变 ⇒ 23 万行不改"是过度承诺

`Ghidra/Framework/DB/src/main/java/db/DBRecord.java:28,37` 持有可变 `Field` 对象，语义层会就地改它；纯 FFM 替换做不到零改动。

**建议**：目标改为"语义层改动最小化"，并在第 1 步先做一个真实 manager 打通验证，而不是先许诺数字。语义层规模参考（`docs/programdb/design/semantic-boundary.md`）：
- `program/database` 382 文件 / 108301 行
- `program/model` 695 文件 / 124229 行
- `import db.*` 387 处

---

## 3. 一个容易被忽略的硬约束

第 2 步把 DataTypeManager 排最后，但 DataType 数据从第 1 步起就躺在 Rust 存储里——**Rust 存储必须从第一天就把 DataType 序列化 blob 当不透明字节透明存取**，否则第 2 步没法迁。写第 1 步 ABI 时就要预留。

参考 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/Program.java:59`：`public interface Program extends DomainObject, ProgramArchitecture, DataTypeStore`（648 行，约 50 个直接方法 + 2 个 default）。

---

## 4. 动 ProgramDB 之前先固化前两片（强烈建议，**已完成，见 §7**）

> **状态（DA32 之后更新）**：本节写于固化之前，所列三项风险**均已消除**，保留原文以便对照：
> 1. worktree `b1/multi-arch` 的 FFI 集成**已合入主分支并提交**（`64fa393eb3`）；
> 2. DLL **已是构建产物的一部分**（`ghidra-native` 由 Gradle `cargoBuild` 产出 + build-id 资源比对，**无 env 自动加载实测 8/8 PASS**），手动 `GHIDRA_GUI_JAVA_OPTIONS` 依赖已去掉；
> 3. const-size 回退与失败结论已记入遗留（`docs/disassembly/CONSTSIZE-CLOSURE.md`，DA23）。
>
> 逐条证据见本文 §7。

当前状态（**写作时点，已过时**）有真实风险：
- 反汇编切线的产品改动还在 worktree `b1/multi-arch` 未提交；
- DLL 部署还要靠手动设 `GHIDRA_GUI_JAVA_OPTIONS` 的绝对路径；
- 从全新 checkout 无法复现"native 已生效"。

在启动 ProgramDB 这个最大最难模块前，花 1–2 天做：

1. 把 worktree 的 FFI 集成合进主分支并提交；
2. 让 DLL 成为构建产物的一部分（自动加载路径），去掉手动 env 依赖；
3. 把 const-size 回退和失败结论记入遗留（const 宽度架构相关：x86-32=4 / x86-64+ARM=8，golden 为准，native raw_size 非权威）。

**为什么先固化**：const-size 事件就是教训——一个未固化的假设（"raw_size 通用"）差点污染全绿的 x86-32（回退前 x86-32 回归 pass=1 fail=7）。ProgramDB 比 const-size 大几个数量级，如果连"当前哪版 DLL、哪版 Java class 是权威"都要靠记忆，第 1 步会在无法复现的环境里做。

---

## 5. 建议的四步修订

| 步 | 用户原计划 | 修订建议 |
|---|---|---|
| 0 | 统一 Rust 内核 cdylib + Gradle 接入，成为宿主 | 保留 cdylib + 版本化 C ABI + 统一错误所有权 + 托管两份 C++ 库；**明确"过渡期宿主=Java 进程，Rust 被 downcall"（A 模式，第 0～2 步）**，删掉"cdylib 成为宿主"表述；终局（Rust 宿主）与切换条件记录在设计文档 §2.1，当前不实现；一键发布包先修环境（PDB 缺 ATL / yajsw / ghidra-data） |
| 1 | Rust 存储引擎替换 db.*，.gbf 真双向，undo 一起迁，23 万行不改 | 收窄为：事务 + 缓冲 + B+树 + Table/DBRecord/Schema；`.gbf` 读写均保持 V1 块格式、双向字节兼容（保原版 Java 可读，不引入新格式）；**buffer 级 checkpoint/undo/redo 必做**（`BufferMgr` 物理版本链 + `maxUndos` 截断，否则事务回滚失效）；Program 级 undo 编排（changeSet/事务名/工具状态）后置；DataType blob 透明存取；目标"语义层改动最小化"+ 一个真实 manager 打通 |
| 2 | 语义层 manager 逐个迁，Java 变门面，事件留 Java 派发 | 顺序保留 Symbol→Listing/Code→Reference→DataType；**Program 级 undo 编排并入本步**（`ProgramDBChangeSet` 适配器 + `DomainObjectTransactionManager.doUndo/doRedo` 接 Rust buffer 级 undo 回调）；事件门面按 Rust 变更记录派发的机制在第 1 步就预留 |
| 3 | 分析器/Loader 直接用 Rust 数据模型 | 保留；前置条件是第 2 步所有 manager 已迁完 |

---

## 6. 两份 C++ 库同进程的额外风险（第 0 步）

反编译器静态库（stage-1 `ghidra_decomp_ffi.lib`，80 .cc + /WHOLEARCHIVE）与反汇编/SLEIGH 库（cpp-dll，10 SLEIGH .cc + zlib）若在同一进程加载，需注意：
- 全局构造器（CapabilityPoint）与 /WHOLEARCHIVE 的对象拉取；
- `fresh ContextInternal` 生命周期（DA16 已验证的跨批缓存污染修复）；
- CRT 一致性（统一 `/MD`）。

建议在 A 模式下两者仍各自以独立 DLL 存在，Java 分别 FFM downcall，不强求合并进单一 Rust 内核 so/cdylib，避免全局状态互相干扰。

---

## 7. 进入第 0 步的门槛

- [x] const-size 收尾完成（shim 回退全绿基线 + x86-32 8/8 复验 + 遗留记录）— 2026-11-25 DA23：`CONSTSIZE-CLOSURE.md`
- [x] 前两片固化（b1/multi-arch 已 merge `64fa393eb3`；DLL 提交 `28173365bf` 且**无 env 自动加载实测 8/8 PASS**；Rust decompile.exe 已部署 tracked `os/` + A/B 冒烟逐行一致 `3c3cc4c95b`）— 证据：`docs/SOLIDIFICATION.md`
- [x] A 模式契约获用户确认（m07638「A 模式：Java 宿主（推荐）」；goal-9fb6ee53 目标文本已按 A 改写，B 模式表述作废）— 2026-11-26 修订：明确为**过渡期固定**（第 0～2 步），终局 Rust 宿主方向与设计见 `design/step0-unified-native-kernel.md` §2.1，当前不实现
- [x] 第 0 步详细设计按 §5 修订后的范围重写 — `docs/programdb/design/step0-unified-native-kernel.md`（§7 于 2026-11-26 修订：`.gbf` 读写均保持 V1 块格式、双向字节兼容（不设新格式分支），G2 恢复"Rust 写→原版 Java 读"，并更正 DataBuffer Externalizable ≠ `.gbf` 块格式）
- [x] 统一 Rust cdylib + 版本化 C ABI + Gradle 一键发布包完成 — W1/W2/W3（`ghidra_native.dll` ABI v1 ping 骨架 + `NativeKernelLoader` FFM 门面 + `native/ghidra-native` gradle 接入）；S5-full 一键发布包 `build\dist\ghidra_12.3_DEV_20261126.zip`（320,537,751B）含三产物且哈希核验通过；`verify-native.ps1` 全绿 — 2026-11-26 证据：`docs/programdb/S5-FULL-ACCEPTANCE.md`、`docs/programdb/W4-ACCEPTANCE-RESULT.md`、`docs/programdb/impl/w1..w3-kernel-*.md`
- [x] §2.2 于 2026-11-26 更正：undo 分两层——buffer 级 `BufferMgr.checkpoint()/undo()/redo()`（`BufferMgr.java:1186/:1284/:1374`，`DBHandle.java:521/:530/:639/:688`）是事务回滚的物理版本链，**第 1 步必做**；Program 级 `ProgramDBChangeSet` 编排（`DomainObjectTransactionManager.doUndo/doRedo :284-299`）后置到第 2 步
