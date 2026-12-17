# ProgramDB 阶段索引（STAGE-INDEX）

日期：2026-12-06（Asia/Tokyo）
状态：**生效**。本文件是 ProgramDB 路线（反汇编切片③）里 **L0 / L1 / L2 分层与编号的唯一权威索引**；
配套决策条目 DA64（L2 定义）、DA65（G6 口径与 PASS）、DA66（记账作废清单），见 `decision-log.md`。

> **本文档是阶段与编号的唯一权威**；与本文件冲突的表述以本文件 + DA66 标注为准。

本文件不引入任何新的性能数字或收益估算：所有判据只引用既有文档里的硬依赖，出处写到 `路径:行号`。
与旧文冲突时，以本文件 + DA64 为准；旧文按 DA66 加了「作废 / 收编 / 保持」标注，原文保留以便取证。

---

## 1. 阶段表

| 阶段 | 定义（一句话） | 内容范围 | 当前状态 | 验收 / 门禁来源 |
|---|---|---|---|---|
| **L0** | Rust 内核：把存储的字节与页管起来 | 文件格式（`.gbf` / change-map / 版本文件 / 恢复快照）、buffer manager、table storage（B+ 树/页）、字段键表、索引页、`ChainedBuffer`、undo journal、checkpoint、崩溃恢复 | 进行中。表存储/索引页/`ChainedBuffer` 正在按契约单元 UC-C1…UC-C4 下沉；L0 的 G6 已记 FAIL、已知不再修、生产默认关闭（**注（DA172，2026-12-14）：oracle-only 之后产品发行物不含 Java 引擎，「生产默认关闭」只在测试树对拍时成立；开关去留与翻默认另立单**） | G0–G8 定义见 `design/l0-buffer-layer-design.md` §5（索引见 `mvp-plan.md:107`），逐门判定见 `MVP-ACCEPTANCE.md`；L0 G6 处置见 `decision-log.md` DA46 与 `design/l1-design.md:146` |
| **L1** | Java 兼容壳：`db.*` 的公开外观 | `db.*` 公开类与接口、异常外观、参数校验与适配（门面转发到 Rust 内核）；**Java 引擎代码本身保留**，作为差分 oracle 与 G6 OFF 基线——自 2026-12-14（DA172）起**只存在于测试树、不进产品发行物**，「产品内兼容模式」作废 | 进行中（B1/B2/B3 已验收；Table/DBRecord 与原生 B+ 树详细设计已批准） | G1–G5、G7、G8 见 `MVP-ACCEPTANCE.md`；G2-sem 8/8 与 G5 10/10 见 `L1-B2-ACCEPTANCE.md`、`L1-B1-ACCEPTANCE.md`；G6 按 DA65 的 6.0 s / 10 % 口径记 PASS |
| **L2** | **业务域纵向迁移**：按业务域把「表 + manager + 频繁调用它的分析逻辑」作为**一个不可拆的片**一起迁 | 一个切片 = 一个业务域（表结构 + 其 manager/adapter + 该域内频繁调用存储的分析逻辑）。不是「语义层整体重写」，不是「只搬消费循环」，不是「manager 上移」 | **进行中（`LS-1` 已完成：M1 只读 / M1b `FileBytes` 子块读 / M1c 写路径差分 / M2-lite 双向读回 / M3 行等价与所有权收口，五条退出判据全满足，DA79；六笔债务见片设计 §11.10；下一片 `LS-3`（符号域，`M1`/`M2` 已完成，DA82））**（定义已定，判据与顺序见 §3/§4/§4.1） | 每片的验收口径来源见 §4「验收口径来源」列；门禁一律含 G6 回归护栏（DA65 口径，不得退化） |
| **未来（反编译切片）** | `docs/stage2/` 的 Java API 兼容壳与 Rust 进程壳 | 反编译器 API 面（`DecompInterface` / `DecompileCallback` / 返回类型）与 `decompile.exe` 的 Rust 进程壳 | 独立路线，进行中 | `docs/stage2/interface-freeze.md`、`docs/stage2/acceptance-report.md` |

> **更新（DA67 追记）**：§1 L2 行状态原为「**未开工**（定义已定，判据与顺序见 §3/§4）」；
> 用户改口径「L2 先摸底，不着急动手」、实施者已回退骨架（`MemoryBlockDB.java` 已 `git checkout --`、`NativeMemoryBackend.java` 已删除），
> 故记「未开工（LS-1 已立项、摸底中；代码零改动）」，判据与顺序改指 §3/§4/§4.1。原句保留于此以便取证。
>
> **更新（2026-12-08）**：`LS-1` 已全部完成（DA79），上面这条追记里「未开工 / 代码零改动 / M3 未开工」的表述与 §1 L2 行、§4.1 的旧状态一并作废；债务清单见片设计 §11.10。

**层级定义原文**（programdb 分层）：`design/l1-design.md:6`
「L0 = 块存储 buffer；**L1 = 存储层（B+ 树 / Table 引擎）**；L2 = 语义层（manager / adapter）」。
本文件对该原文只做一件事：把 L2 从「语义层」细化为「**按业务域纵向切片**的语义迁移」（DA64），不改 L0/L1 的分层内容。

**与 `docs/stage2/` 的关系**：`stage2` 里的 L1/L2/L3 是**Java API 兼容性分层**（二进制兼容 / 源码兼容 / 协议冻结），
与 programdb 的 L0/L1/L2 **无关**，不要互相换算。见 §2 的消歧表与引用规则。

---

## 2. 命名消歧表（四套 C 编号 + 三套 L 编号 + 一套 LS 片编号 + 一套 T 部署形态编号）

| 编号 | 所属体系 | 含义 | 出处（路径:行号） |
|---|---|---|---|
| `UC-C1` | 契约单元（Rust 内核边界契约 §5） | `ChainedBuffer` 全格式；同单元并含 `AddressMapDB` / 索引页（共享节点格式家族） | `docs/programdb/rust-core-boundary-contract.md:132`、`:133`（D4 顺序见 `:121-124`） |
| `UC-C2` | 契约单元 | 字段键表；record number 分配 / 回收 | `docs/programdb/rust-core-boundary-contract.md:134`、`:135` |
| `UC-C3` | 契约单元 | checkpoint / undo（journal） | `docs/programdb/rust-core-boundary-contract.md:136` |
| `UC-C4` | 契约单元 | 恢复 / 崩溃一致性 | `docs/programdb/rust-core-boundary-contract.md:137` |
| `LS-1` | **L2 业务切片编号**（片表见 §4.1；DA67 立项） | `MemoryManager`（实为 `MemoryMapDB`）/ `ghidra.program.database.mem`：`MemoryBlockDB` 的块字节平面 + `MemoryMapDB` 的地址映射表（`Memory Blocks` / `Sub Memory Blocks`） | 片设计 `docs/programdb/design/l2-slice-memory.md:1`、`:103-128`；`decision-log.md` DA67 |
| `LS-2` | L2 业务切片编号 | `Listing` / `program.database.CodeManager`（**提案 2026-12-08；DA87 立项已作废，2026-12-09 DA89**） | `decision-log.md` DA67；排序理由见 §4 第 3 行 |
| `LS-3` | L2 业务切片编号 | `SymbolTable` / `program.database.SymbolManager`（**提案，2026-12-08，DA81**；范围与前置见片设计 §1/§3） | `decision-log.md` DA81；片设计 `docs/programdb/design/l2-slice-symbol-design.md` |
| `LS-4` | L2 业务切片编号 | 索引表（`Address Map` + 地址迭代器）与 `FileBytes` 行的迁移（**已立项：`DA101`，2026-12-09；`M1` 只读路径 2026-12-10 验收**。本单元格原写「提案，2026-12-08；未立项」且「立项与发号待 master 裁决」，与 §4.1 片表的「已立项（DA101）」自相矛盾，2026-12-10 收口时以 §4.1 为准改正；前置 ①②③④⑤ 均满足，剩余项与「不迁移」清单见片设计 §4.1） | 片设计 `docs/programdb/design/l2-slice-index-filebytes.md`；契约条款 `rust-core-boundary-contract.md` §10.1 |
| `LS-5` | L2 业务切片编号 | DataType 域（`program.database.data`，含 `dtarchive` 归属；**已立项 `LS-5a` 脊梁子片（DA157，2026-12-13）**，**已立项 `LS-5b` 叶类型子片（DA167，2026-12-14）**，**已立项 `LS-5c` 签名簇子片（DA170，2026-12-14，M0 内核前置完成）**，Settings 四表待定；2026-12-12 登记；**七项待勘定已关账（DA159，2026-12-13）：第 1/2 项关账、M1 只读投影开工门满足；第 3/4/6 项代码关账（DA161）+ 跨片只读探针与同命中序落地（DA162，2026-12-13，六测全绿）；M1 代码骨架已落（DA160，2026-12-13，开关默认关 + 两键对拍/悬空 oracle 七测全绿）**） | `decision-log.md` DA148（登记）、DA157（立项）、DA159（七项关账）、DA160（M1 开工）、DA161（第 3/4/6 项关账）、DA162（跨片探针落地）、DA165（M3 关账）、DA167（LS-5b 发号）、DA169（LS-5b M2/M3 关账）、DA170（LS-5c 发号 + 非长键读对前置）；片设计 `docs/programdb/design/l2-slice-datatype-design.md`（a）、`docs/programdb/design/l2-slice-datatype-leaf-design.md`（b）、`docs/programdb/design/l2-slice-datatype-signature-design.md`（c）；契约 `rust-core-boundary-contract.md` §10.3、§10.4、§10.5 |
| `LS-6` | L2 业务切片编号 | Function 域（`program.database.function`；候选，须在 `LS-7` 之前，2026-12-12 登记） | `decision-log.md` DA148 |
| `LS-7` | L2 业务切片编号 | References 域（`program.database.references`；候选，须在 `LS-6` 之后，2026-12-12 登记） | `decision-log.md` DA148 |
| `LS-8` | L2 业务切片编号 | Relocation 域（`program.database.reloc`；已立项，2026-12-12 登记） | `decision-log.md` DA148 |
| `LS-9` | L2 业务切片编号 | Bookmark 域（`program.database.bookmark`；候选，2026-12-12 登记） | `decision-log.md` DA148 |
| `LS-10` | L2 业务切片编号 | Module/Tree 域（`program.database.module`；候选，宜作 `LS-2` 后续扩展，2026-12-12 登记） | `decision-log.md` DA148 |
| `LS-11` | L2 业务切片编号 | SourceMap 域（`program.database.sourcemap`；候选，2026-12-12 登记） | `decision-log.md` DA148 |
| `LS-1-M1` / `LS-1-M2` / `LS-1-M3` | **片内阶段**（只对 LS 片有效；片内文档简写 `M1/M2/M3`） | `M1` = 只读路径 / `M2` = 写路径 / `M3` = 表所有权（待 `UC-C2`）。**片不算完成直到 `M3` 落地**（见 §3 末段） | `docs/programdb/design/l2-slice-memory.md:8`、`:103-128`；`decision-log.md` DA67 |
| `M2` / `M3` / `M4` / `M5` | **Mode B proxy 迁移里程碑**（只对 proxy 壳切换有效；**不与 `LS-1-M1/M2/M3` 片内阶段互替**） | `M2` = `MemoryBlockDB` / `M3` = `MemoryMapDB` / `M4` = `MemoryMapDBAdapterV3` 的 `mode=proxy` 切换；`M5` = **C9 门禁收口**（角色表/棘轮基线、生成物零容忍、CI required、Java mem 回归）。定义、入口/出口与 `C11` 关系见 §4.1 末注与 `decision-log-da153-slices.md` 的 `DA-待定-m5` | `docs/programdb/design/m2-memoryblockdb-mode-b-blockers.md`、`m3-memorymapdb-mode-b-inventory.md`、`m4-memorymapadapterv3-mode-b-inventory.md`；本文件 §4.1 末注 |
| `GR-C1`…`GR-C9` | 证据治理检查项（性能测量治理清单 §2） | C1 测量出处可追溯 / C2 插桩槽名与调用路径归属 / C3 跨配置跨轮不可相加 / C4 体积字节计数不是时间 / C5 分母与单位一致 / C6 热路径内联计时扰动 / C7 单次单对点估计 / C8 子槽闭环与残余不改名 / C9 百分比、上限与替代成本 | `docs/programdb/evidence/PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md:35`、`:44`、`:53`、`:62`、`:71`、`:80`、`:89`、`:98`、`:107`（原文只写 `C1`…`C9`，`GR-` 前缀由本表定义） |
| `CC-C0`…`CC-C4` | 消费侧实施阶段（消费迁移方案 §6） | C0 = 窗口方案 P0 定价与键迭代占比 / C1 = P1 只读游标 + 64 KiB 租约窗口 / C2 = P2 批量写 + 叶内合并 / C3 = P3 第一个消费者接入（键模式）/ C4 = 第二个消费者（R3/R4/R5） | `docs/programdb/design/consumer-migration-plan.md:351-357`（表头 `:351`，C0 `:353`、C1 `:354`、C2 `:355`、C3 `:356`、C4 `:357`） |
| 裸 `C1` / `C2` | **decision-log 待决项**（保留原样，不重编号） | C1 = `.gbf` fsck 工具的验收标准与交付归属；C2 = 仓库外扩展依赖面（改为迁移指南 + 门面兼容，不承诺穷举） | `docs/programdb/design/l1-design.md:174`、`:175`；DA50 §尚未拍板（迁移前单文件 `decision-log.md:1296`，见 `ffa577ccbb`） |
| `L0` / `L1` / `L2` | **programdb 分层**（本文件 §1） | L0 = Rust 内核存储；L1 = Java 兼容壳 + 存储层 Java 实现退场；L2 = 业务域纵向迁移 | `docs/programdb/design/l1-design.md:6` + 本文件 §1 + DA64 |
| `L0` / `L1` | **契约分层**（契约适用范围） | 契约主体覆盖 L0/L1；L2 条款已部分写入（§10.1 `LS-4`、§10.2 `LS-2`，均已在 master），`LS-1`/`LS-3` 仍缺 | `docs/programdb/rust-core-boundary-contract.md:4`（适用范围）、`:132-137`（§5 单元表） |
| `L1` / `L2` / `L3` | **stage2 Java API 兼容分层** | L1 = 必须二进制兼容的 public SDK；L2 = 仅源码兼容、可自由演进的内部实现；L3 = 随协议冻结的回调契约 | `docs/stage2/design/java-api-surface.md:143`、`:144`、`:145`（取舍 `:149-152`）；D7 决策 `docs/stage2/decision-log.md:24`；冻结表 `docs/stage2/interface-freeze.md:68-70` |
| `T1` / `T2` / `T3` | **部署形态编号**（契约 §1.4；DA70/DA72，**DA171 修订 T1**） | T1 = Rust 引擎 + Java 签名级镜像薄壳（过渡；全部非 UI 语义在 Rust）；T2 = Rust 进程 + 内嵌 JVM（终态）；T3 = 纯库（暂缓）。T1→T2 只改进程归属、JVM 生命周期、脚本宿主装载 | `docs/programdb/rust-core-boundary-contract.md` §1.4；DA70/DA72（`docs/programdb/decision-log-da064-091-l2-definition.md:232`、`:301`）；DA171（`docs/programdb/decision-log-da120-152-slices.md`）；规格 `docs/programdb/design/t1-target-spec.md` |

> `GR-C1…C9` 的定义源文件是 `docs/programdb/evidence/PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md`，该文件未改名；
> 正文出现裸 `C1` 时按上下文判定并补前缀（`GR-`）。

### 引用规则（今后正文必须遵守）

1. 提到 **C 编号**必须带前缀：契约单元写 `UC-C1`…`UC-C4`；证据治理检查项写 `GR-C1`…`GR-C9`；
   消费侧实施阶段写 `CC-C0`…`CC-C4`。**裸 `C1`/`C2` 只允许用于 decision-log 的待决项**，
   且写成「待决项 C1（fsck）」「待决项 C2（仓库外扩展）」。
2. 提到 **L1**（以及 L2、L3）必须写清是哪一套分层：
   `programdb L1`（存储层 + 兼容壳）/ `契约 L1`（适用范围）/ `stage2 L1`（二进制兼容 SDK）。
   只写「L1」而不带限定词，在本仓库里是歧义表述。
3. 新增编号体系（例如里程碑 `M*`）之前，必须先在本表登记「编号 / 体系 / 含义 / 出处 路径:行号」，
   否则不得在正文使用。
4. 本表是**消歧**用途，不重新定义任何既有编号的含义；与出处原文冲突时以原文为准，并回头修本表。
5. 提到 **T1 / T2 / T3** 必须写清是**部署形态编号**（契约 §1.4），不得与 programdb `L1`（存储层 + 兼容壳）混用；T1 的语义归属以 DA171 与 `docs/programdb/design/t1-target-spec.md` 为准。

---

## 3. L2 的进入判据（全部来自现有文档的硬依赖，无新数字）

一片 L2 切片**同时满足**以下 6 条才允许开工；缺一条就停下报数，不用结构指标代替。

| # | 判据 | 出处（硬依赖） |
|---|---|---|
| 1 | **存储侧先就位**：该片依赖的存储结构已在 Rust 侧落地并有差分/一致性证据（按契约单元 `UC-C1` / `UC-C3` / `UC-C4` 判；`UC-C1` 先行） | `docs/programdb/rust-core-boundary-contract.md:121-124`、`:132-137` |
| 2 | **L1′ 删除前提**（该片要删的 Java 存储实现必须已可删）：change-map/版本文件/恢复快照在 Rust；远程仅本地源；G6 已判；有 `.gbf` fsck；灰度稳定期 N 周（A5 未决） | `docs/programdb/design/l1-design.md:121-128`（第 1/2/3/5/6 条） |
| 3 | **门禁有结论**：G6 已有结论（当前 = DA65 的 PASS，6.0 s / 10 %，n=1、不覆盖 import），且该片给 G6 回归护栏留出可回滚余量 | DA65（`decision-log.md`）、`evidence/l1-btree/g6/20261206-gate-relaxed/RECORD.md` |
| 4 | **片内三类清单齐备**：① 必须同片迁的 manager/adapter（B 类）；② 事件 / undo 语义面；③ 记录编码面（`Address` / `DataType` 编进 `db.Record` 的部分） | ①`docs/programdb/design/consumer-migration-plan.md:239-247`；②③`docs/programdb/design/semantic-boundary.md:64`、`:65` |
| 5 | **大语料判据可用**：至少两个大语料上能把「确定性核心」与「顺序敏感项」分开，有 diff 分类与 n≥8 的容忍口径 | `docs/programdb/design/l2-planning-assessment.md:273-275` |
| 6 | **回滚与停车条件写明**：该片失败时如何回退到「纯 Java 语义 + Rust 存储」，不带病推进 | 停车条件写法参照 `docs/programdb/design/consumer-migration-plan.md:336`（窗口方案口径，借用时须按本片重述） |

> **更新（DA85）**：上表第 2 条中「有 `.gbf` fsck；灰度稳定期 N 周（A5 未决）」**约束的是「删除 L1 存储层
> Java 双实现」这个全局动作**（`design/l1-design.md:121` 标题原文：「全部满足才做第 4 步」），
> **不构成每片 L2 的入口前置**。L2 单片入口只要求：（a）该片可关开关回退到纯 Java 语义；
> （b）不改变 `.gbf` 字节布局。依据三条：①§5 六条保护的是不可逆的存储层删除（灰度 + fsck 兜底），
> 而 L2 删的是语义层 manager，回退靠功能开关、回退即时且可逆；②`LS-1` 已在 A5/C1 未决期间完成
> `M3` 并关账（DA79），读法若相反则该关账违规；③N 周是墙钟时间，按每片入口解读会把 L2 全部冻结数周，
> 与 DA64「允许并行/纵切」（迁移前单文件 `decision-log.md:1361`，见 `ffa577ccbb`）冲突。
> **A5/C1 本身仍未决、仍约束存储层删除**，见 `design/l1-design.md:181`、`:183`。

**明确不能当判据的东西**：

- **L2 的收益数字**。旧模型 2.3–4.2 s 已标注「未授权；基于已作废的 12.08 分桶」，不得再引用为授权依据
  （`docs/programdb/design/l2-planning-assessment.md:229-230`）。
- **「L2 能让 G6 达标」**。反例仍在有效：`docs/programdb/design/l2-planning-assessment.md:285-286`
  （`window-abi-plan.md` §3.3 的 2.90 s 下界仍成立，L2 只让架构更接近终局）。DA65 的 PASS 与 L2 收益无关。
- **「先完成 L1′ 才能做 L2」的排序主张**（原文 `docs/programdb/design/l2-planning-assessment.md:187-188`）：
  已按 `design/endgame-storage-record-access-plan.md:166` 与 DA64 作废，改为允许纵切/并行。

**顺序规则**（同样是硬依赖，不是收益排序）：先做「存储结构已在 Rust + 消费者契约面已盘点 + 三类清单齐备」的片；
凡「代码量/依赖面尚未盘点」的片一律不准排第一（指令流水线即属此类，见 §4 第 3 行）。

**LS 片的阶段划分与完成判据**（DA67）：一个 LS 片内部按 `M1`（只读路径）→ `M2`（写路径）→ `M3`（表所有权）推进；
阶段划分与每阶段的判据写在该片的**片设计文档**里（`LS-1` 见 `docs/programdb/design/l2-slice-memory.md:103-128`），本索引不复述。
**片不算完成直到 `M3`（表所有权）落地**：`M1`/`M2` 只是片内进度，不得记为该片完成，
也不得用「M1 已合入」替代上表任何一条进入判据。

---

## 4. 切片候选清单（候选 + 前置 + 验收口径来源）

| # | 候选片（业务域） | 范围（表 + manager + 分析逻辑） | 为什么排在这个位置（硬依赖理由） | 前置（缺一不可） | 验收口径来源 |
|---|---|---|---|---|---|
| 1 | **索引表 + `FileBytes` 行的迁移**（`MemoryBlockDB` 已拆出为 §4.1 `LS-1`） | 索引表的读路径（`buffer.get/release` 载体）+ `FileBytes` 行的迁移 + 其 manager 层 | 现有文档里**唯一**给出「秒级载体」且**根因落在存储侧**的候选：载体槽 1.947 s（`L1-G6-PERF-RECORD.md:370`）；大语料分桶里 `FileBytes`/`MemoryBlockDB` 字节读 18.50 s、索引迭代器初始化 13.51 s、索引写 5.82 s、索引扫描 4.94 s（`l2-planning-assessment.md:235`） | ① `L2-b` 的语义裁决必须先做（原文「不能裁决则不再有路径」`L1-G6-PERF-RECORD.md:390-391`，已由 DA64 给出方向，但每片的语义清单要按 §3-4 现写）；② `UC-C1`（`AddressMapDB`/索引页）已在 Rust；③ 契约里该片的 L2 条款（`rust-core-boundary-contract.md` §10.1，2026-12-08 已写入）；④ ~~判据成熟度~~ **已补（2026-12-09）**：两个大语料跑通 `-noanalysis` 基线（npp 9 对 + shell32 8 对，**17/17 PASS**、零方差），n≥8 容忍口径两语料均达标 | G6 回归护栏（DA65 口径：cycle ON−OFF ≤6.0 s 且 ≤10 %，且不得退化）+ G2-sem 8/8（`L1-B2-ACCEPTANCE.md`）+ G5 10/10 + 本片停车条件（按 `consumer-migration-plan.md:336` 形态重述） |
| 2 | **`program/database` 域纵向片**（ProgramDB 表 + 其 manager） | 从 `program/database` 里选一个 manager 闭环：其表/记录 + manager/adapter + 该域内频繁调用存储的分析逻辑 | 该域是 `db.*` 的重度用户且契约面最集中（`semantic-boundary.md:55-56`：6 个核心管理器全部「重」或「中」）；但它**不属 L0/L1 契约范围**（见 §5①），必须先把 L2 条款写出来才能开工 | ① `UC-C3`（checkpoint/undo）与 `UC-C4`（恢复）DoD 已关闭（DA84，证据 `evidence/rust-core/uc-c3/CONTRACT.md`、`evidence/rust-core/uc-c4/CONTRACT.md`）；② 事件/undo 语义面清单（`semantic-boundary.md:64`）；③ 记录编码面清单（`semantic-boundary.md:65`）；④ 契约 L2 条款（尚未写入） | G4 恢复（`docs/programdb/G4-STATUS.md`、`MVP-ACCEPTANCE.md`）+ G1（`MVP-ACCEPTANCE.md`，历史 320/0）+ G2-sem 8/8 + G6 回归护栏 |
| 3 | **指令流水线**（C++ SLEIGH 解码 → `CodeManager`/`InstructionDB` → Rust 表） | 解码 + 指令表 + `CodeManager`/`InstructionDB` 的 Java 中间层 | 它是 `design/l1-design.md:156` 的原始首选，但 `l2-planning-assessment.md:242-252` 判为**下策**：`Listing`/`CodeManager` 是重依赖、Java 中间层代码量与依赖面「尚未盘点」，且该流水线正是 `DecompilerSwitchAnalyzer` 竞态的作用面——在最不可靠的判据上做最重的契约迁移。故排 1、2 之后（**2026-12-08 两项 `[未知]` 都已关闭**：代码量/依赖面已勘定见 `design/l2-slice-code.md` §1，竞态已判为「全分析口径不可判」见 §4） | ① ~~补 `l2-planning-assessment.md:252` 的两个 `[未知]`~~ **已关闭**（见左列括注）；② §3-4 三类清单 → `design/l2-slice-code.md` §3（§3.2 事件枚举已核完：`CodeManager.java` 全文 `ProgramEvent.CODE_*` 共 6 处 = 3 added / 2 removed / 1 replaced）；③ 契约 L2 条款 → `rust-core-boundary-contract.md` §10.2（2026-12-09 写入于 `l2/code` 分支 `d410ab20a2`，master 上尚未合入） | G3 语料双周期（`docs/programdb/MVP-ACCEPTANCE.md`、DA47/DA49）+ `-noanalysis` 基线等价（`design/l2-slice-code.md` §4.2）+ G6 回归护栏 |
| 4 | **`LS-5` DataType 域**（**LS-5a 脊梁子片已立项 DA157，2026-12-13，M3 关账 DA165；LS-5b 叶类型子片已立项 DA167，2026-12-14，M2/M3 关账 DA169；LS-5c 签名簇子片已立项 DA170，2026-12-14，M0 内核前置完成（三表两语料 0 行、非长键读对已验）**） | `program.database.data`（含 `dtarchive` 归属）：15 基础 adapter → 物理主表 19 张 `.gbf` 表（2026-12-13 摸底订正：Settings 一 adapter 管 4 张含两个 `* Names` 伴随表、版本表由 `DBStringMap` 管理不属 adapter，登记旧口径「18 张」差 1 张伴随表合并项；片设计 §1）；子拆分 a 脊梁六表（Composite/Component/`DT_PARENT_CHILD`/Categories/Archive IDs/版本表，**本片**）/ b 叶类型五表（Typedef/Pointer/Array/Enum(+Values)/Built-in）/ c 签名簇三表（FuncDef/FuncParam/Calling Conventions）/ Settings 四表待定单列；merge/Transformer/IDConverter/Utilities 出片 | 整片 92 文件/28,845 行（2.3× `LS-2`，登记口径），用户 2026-12-13 裁定三子片分开立项（脊梁先行）；跨片删除策略取「拒绝删除」 | ① ✔ 本片范围满足（长键五表语料中 `reader=ok`、LS-4 M1 后原始字节可打开；版本表 key=4 不进本片行编解码（DA158 回填契约 §10.3 第 5 条），M1 只做两键读回对拍）；② ✔ DA85 可满足（独立开关、默认关、不改 `.gbf` 布局）；③ ✔ DA65 PASS（G6 回归护栏，基线数 M1 前复跑钉死）；④ ✔ 片设计三类清单齐备（`design/l2-slice-datatype-design.md` §1/§9.1-9.4）+ 契约 §10.3（DA157）；⑤ ✔ 本片范围（六表两语料 `-noanalysis` 基线均有行，零行表 Typedefs/FuncDef/FuncParam/Settings 出本片；逐表 digest 差分对已钉（DA159：npp/shell32 两语料 `COUNT+KEYFN` 全同、Composite/ArchiveIDs 行级掩码归因至墙钟/UnID 轴），作 M1 出口证据口径；M1 骨架已落（DA160，两键对拍/悬空 oracle 七测全绿，实际原生投影读取待 M2 接入开关缝））；⑦ ✔ LS-5b 子片范围（五表/六物理表，五表两语料均有行建差分对、Typedefs 兜底构造双引擎验，M2/M3 关账 DA169，出口判据五条全绿见 §4.1 `LS-5b` 行）；⑧ ✔ LS-5c 子片范围（签名簇三表两语料 `-noanalysis` 基线均 0 行 ⇒ 空表形状等价 M0 实测、行等价须构造负载兜底；非长键读对口径已建并双语料 PASS，DA170，片设计 `design/l2-slice-datatype-signature-design.md` §2/§5/§7）；⑥ ✔ 片设计 §5 数值化停车条件 | G6 回归护栏（DA65）+ 两语料 `-noanalysis` 逐表 digest 差分对 + 无 JVM 读回逐字节相同 + `:SoftwareModeling:test`/`:DB:test` 非退化；停车条件片设计 §5、契约 §10.3（片内 M1/M2/M3 见片设计 §4） |
| 5 | **`LS-6` Function 域**（候选，排 `LS-7` 前） | `program.database.function`：`Function Data`/`Thunk Functions`/`Function Tags`/`Function Tag Map` 四表 + `FunctionManagerDB`/`FunctionTagManagerDB` | 写路径依赖方向：`ReferenceDBManager` 调 FunctionManager（`ReferenceDBManager.java:454,663`），故 function 先行；记录层不依赖 ReferenceManager，可独立闭环；坐已完成的 `LS-3` 上（记录键=symbolID 反查 `FunctionManagerDB.java:492-500`） | ① 部分（主表两语料 ok：8351/32134 行，但无逐表 digest 差分对，同 DA89 缺口）；② DA85 可满足；③ DA65 PASS；④ 部分（无片设计与契约 §10.x，与 `LS-3` 边界待裁定）；⑤ 部分；⑥ 部分 | G6 回归护栏 + 逐表 digest 差分对 + `-noanalysis` 基线等价 |
| 6 | **`LS-7` References 域**（候选，排 `LS-6` 后） | `program.database.references`：`FROM REFS`/`TO REFS`/`BigRefList_*`（动态建表）+ `ReferenceDBManager` | 写路径调 `LS-6` 的 FunctionManager（`ReferenceDBManager.java:454,663,679`），须 function 先行；事件面 9 类最宽、动态表所有权须先裁定 | ① 部分（FROM/TO 两语料 52k/128k 行 ok，无逐表 digest 对）；② DA85 可满足；③ DA65 PASS；④ 部分；⑤ 部分（`-noanalysis` 仅导入期行）；⑥ 部分 | G6 回归护栏 + 逐表 digest 差分对（含 BigRefList 动态表） |
| 7 | **`LS-8` Relocation 域**（已立项） | `program.database.reloc`：单表 `Relocations`（V6 六列）+ `RelocationManager`，单事件 `RELOCATION_ADDED` | 六域中唯一够格直接登记：两语料 13,234/36,700 行 `reader=ok`、写在导入期真实批量落盘（与 DA109 的 1 行正相反）、直接吃 `LS-4` 已交付索引 reader；唯一待补项为索引兄弟表在 LS-4 补齐后的 dbdump 复跑取证 | ① 满足*（*索引兄弟须复跑补证）；② DA85 满足；③ DA65 PASS；④ 满足（单表/单事件一页可写全）；⑤ 满足（>13k 行）；⑥ 满足（census 写明停车判据） | G6 回归护栏 + 两语料基线等价 + 索引 reader 复跑取证 |
| 8 | **`LS-9` Bookmark 域**（候选） | `program.database.bookmark`：`Bookmarks<id>`（按 typeId 分表）+ `Bookmark Types` + `BookmarkDBManager`（事件 5 种） | 闭合干净但写流量≈0（DA109 同型，用户触发）、两语料主表仅 8/10 行，纵向迁移写侧收益≈0，排 reloc 之后 | ① 部分（主表 ok，索引兄弟快照不可读须复跑）；② DA85 满足；③ DA65 PASS；④ 满足；⑤ 部分（行数个位数）；⑥ 可套 LS-4 形态 | G6 回归护栏 + 复跑 dbdump 取证 |
| 9 | **`LS-10` Module/Tree 域**（候选） | `program.database.module`：`Trees`/`Module Table<id>`/`Fragment Table<id>`/`Parent-Child Relationships<id>`/`Range Map - Fragment Addresses<id>` + `TreeManager`/`ModuleManager` | 与 `LS-2` Listing 同对象图（`ListingDB.java:49` 持有 TreeManager），宜作 `LS-2` 收口后的扩展片；写多为导入期根模块+每内存块一 fragment 的自动创建（~10 行级） | ① 部分（五主表 ok ≤14 行/表，索引兄弟快照不可读）；② DA85 可满足；③ DA65 PASS；④ 部分（DbCache 身份对象与区段表升级路径未盘）；⑤ 部分；⑥ 可写 | G6 回归护栏 + `-noanalysis` 基线等价 |
| 10 | **`LS-11` SourceMap 域**（候选） | `program.database.sourcemap`：`SourceFiles`/`SourceMap`（惰性建表）+ `SourceFileManagerDB`（事件 3 种）；几乎全部落在 `LS-4` 已迁能力上（addrMap 长键、`AddressIndexPrimaryKeyIterator`） | 是 `LS-4` 的下游语义消费者，不宜并入存储片；判据⑤硬阻断：两语料 `-noanalysis` 基线中两表不存在（零行零 reader 零差分），`SourceFiles#0` 属两侧同拒的 0x34 变长索引族（`rust-core-boundary-contract.md:314,318`）；另 `deleteAddressRange` 的 `SOURCE_MAP_CHANGED` 为死代码（`SourceFileManagerDB.java:107,164-165`），迁移前须钉住 | ① 部分（`SourceMap#1` 0x33 能力被 LS-4 覆盖，`SourceFiles#0` 两侧同拒）；② 条件满足；③ DA65 PASS；④ 材料满足；⑤ **不满足（硬阻断）**；⑥ 未写 | 先补 DWARF/PDB 导入语料 + DA109 式写流量探针，再定验收口径 |

> 本表**不给每片的收益预测**：DA64 只定「L2 是什么」，切片顺序由硬依赖 + 可回滚性决定；
> 任何收益数字必须先过 `GR-C1`/`GR-C3`/`GR-C7` 才有资格进门禁讨论。
>
> **更新（DA67 追记）**：§4 第 1 行原为「**索引表 + `FileBytes` / `MemoryBlockDB` 字节读路径**」，范围列原含「`FileBytes` / `MemoryBlockDB` 的字节读取」。
> 已裁定：`MemoryBlockDB` **整体归 §4.1 `LS-1`**（含字节读路径），本行只留「索引表 + `FileBytes` 行的迁移」；
> 原文其余字句（排序理由、前置、验收口径来源各列）逐字保留。
>
> **更新（2026-12-08）**：§4 第 1 行已立为 **`LS-4`**（提案，**未立项**，见 §4.1）。（2026-12-10 追记：`LS-4` 已按 `DA101` 立项、`M1` 只读路径已验收；此句的「未立项」作废，以 §2/§4.1 为准。）
> 前置 ①（`L2-b` 语义裁决）按 DA66/DA64 已收编为「范围收窄依据」，不再作否决依据；
> 其要求的「每片语义清单」已按 §3 第 4 条在片设计 `design/l2-slice-index-filebytes.md` §3 现写（字段级）。
> 前置 ③（契约 L2 条款）已写入 `rust-core-boundary-contract.md` §10.1。
> **仍缺前置 ⑤ 的一半**：本片要求两个大语料与 n≥8 容忍口径，目前只有 notepad++.exe 一个语料，
> 故不开工 —— 这条缺口与 `LS-2` 的入口判据缺口是同一个（计划 Task 3/7）。
>
> **更新（2026-12-08，`LS-2` 范围勘定）**：§4 第 3 行的「重依赖 `db.*` + `DBRecord` 直写」
> 在**包级不成立**——`database/code` 32 文件 / 9,488 行（12-09 复测为 33 / 10,502）、`import db.*` 14 处，比已完成的 `symbol`
> 包更轻；真正成本是对象图中心性（18 文件引用 `CodeManager`、`ListingDB` 63 处委托）。
> 范围、六张表与三类清单初版见 `design/l2-slice-code.md`；`LS-2` 的开工门槛只剩**第二个大语料**
> 一项（Task 7，与 `LS-4` 共用）——竞态那一项已判（不可判，见 `design/l2-slice-code.md` §4）。
>
> **更新（2026-12-08，Task 3 结论）**：`LS-2` 的入口判据问题**已关闭**，答案是「全分析口径不可判」：
> 8 轮全分析（npp/native）日志级 CME 0 次、分析器每次真跑 60.6 s；而 G6 复测 ON 2/8 轮出现
> **结果层面**偏离（instructions 多 10,515 / 少 403）⇒ 偏离不走异常路径。故唯一可判的验收是
> **`-noanalysis` 基线等价**，全分析只作失败形态清单。证据
> `docs/programdb/evidence/l2-race/20261208-2028-native/summary.txt`。
>
> **更新（2026-12-09，DA89 入口复核第二轮）**：前置表述按复核结果回填，两片**均仍不立项**。
> - `LS-4`：③ 条款已写入（§10.1）；**⑤ 本轮达成**（两语料 17/17 PASS：npp 9 对、shell32 8 对，语料内零方差，
>   n≥8 两语料均成立）；**① 本轮被推翻**——`Address Map` 的索引 backing table（`key=0x33`）`reader=unsupported`，
>   四个地址迭代器全走索引页。缺 ①，补的人是「索引页读路径」内核任务的承担者。
> - `LS-2`：②③④⑥ 已 ✔（§10.2 已随 `l2/code` 合入 master；三类清单 12-09 复测）；⑤ 同 `LS-4`；
>   **① 判 ✘（部分）**——首里程碑三表 `Instructions`/`Data`/`Comments` 主表 `reader=ok` 且无索引兄弟，
>   但片范围含 `Comment History`，其同名索引 backing table 不可读。**DA87 的「六条全 ✔」已作废**。
>   若用户愿把范围收窄为三表，① 即对该范围成立（减范围选项见 DA89 §四，未替用户选）。
> - 证据：`l2/mem` 分支 `docs/programdb/evidence/l2-mem/20261209-n8/{npp-n9,shell32-n1}/tables.txt`。
>
> **更新（2026-12-09，DA90 收窄立项）**：owner 裁定**收窄范围并立项 `LS-2`**（原话「收窄，开工ls-2」）。
> - 收窄口径：片内 = `Instructions` / `Data` / `Comments` 三张主表（读写）+ `Prototypes` / `ContextTable` 两张**只读解码依赖**表
>   （instruction 行带 `proto_id` 与 `context`，解码必须能读；其创建与写入仍归 Java `PrototypeManager`）。
> - 出片：`Comment History` → 候选 **`LS-2b`**，前置是索引页 reader（`key=0x33` 索引 backing table 可读），
>   属内核任务，不在本片自补范围。
> - 判据后果：DA89 的 ① 在收窄范围下成立；DA87「六条全 ✔」仍作废，但理由改为「原范围含 `Comment History`」。
> - 实现现状：只读投影（M1）已在 `l2/code` 落地（`NativeCodeView` / `NativeCodeAdapter` + 静态门禁 + 等价测试），本轮复核证据见 DA90。
> - 片设计同步：`design/l2-slice-code.md` §0 新增收窄裁定表，§1 注明为原口径。
>
> **更新（2026-12-09，`l2/code` 合入 master）**：`LS-2` 的 L2 条款（四要素 + 回退栏）随本次合并从 `l2/code` 进入 master 的 `rust-core-boundary-contract.md` **§10.2**，§5 的 `LS-2` 行同时到位；三类清单最后一项（`§3.2` 事件枚举）已核完 —— `CodeManager.java` 全文 `ProgramEvent.CODE_*` 计 6 处（3 added / 2 removed / 1 replaced）。分支侧原写的「`LS-2` 应按提案看待」被 master 的 `DA89`（DA87 作废）与 `DA90`（收窄后立项）取代，此处不再重复登记。

### 4.1 LS 编号表（L2 Slice）

（DA67）`LS-n` 是 **L2 业务切片编号**，与契约单元 `UC-C1`…`UC-C4`、证据治理 `GR-C1`…`GR-C9`、消费侧 `CC-C0`…`CC-C4`
**不互替**：`UC-*` 是内核单元（按存储结构切），`LS-*` 是业务切片（按业务域切）。本表只登记编号、范围与当前状态；
每片的前置与验收口径来源仍写在 §4 主表与该片的片设计文档里。

> **阶段 A 出口评审（2026-12-11）**：`docs/programdb/L2-STAGE-A-EXIT-REVIEW.md`。
> 结论（待用户追认）＝通过（有条件）：三片 `M3` 有记录且都有「无 JVM 可读」证据，债务已登记，
> 门禁当场复跑全绿（头部 208=208、内核单测 533、无 JVM 比对 324/11,484+11,495/17+1 行）；
> 五条未闭项进阶段 B 前复核；评审同时修掉 5 处失真文档（契约 §5 两行、roadmap 阶段 A 行、`decision-log` 编号指针、表注「末三行」）。

| 编号 | 片（业务域） | 范围 | 当前状态 | 出处 / 片设计 |
|---|---|---|---|---|
| `LS-1` | **`MemoryManager`**（实为 `MemoryMapDB`）/ `ghidra.program.database.mem` | ① `MemoryBlockDB` 的块字节平面（`getBytes` / `putBytes` / `getByte` / `putByte`）；② `MemoryMapDB` 的地址映射表（`Memory Blocks` / `Sub Memory Blocks` 两张表，含 `MemoryMapDBAdapter` 的块行编解码与地址→字节映射）；③ 子块载体（`Buffer` / `FileBytes` / `Uninitialized` 等）的读写原语 | **已立项；M1 + M1b 已交付（2026-12-07，`l1/mem`）**：M1 = 只读路径 + 开关 + 回退计数；M1b = `FileBytes` 子块读走 original 链（写过的层不路由）。语料闸门实测 **served=61 / nativeBytes=8,566,392 B / 受测读路径覆盖率 100.00 %（nativeBytes ÷ bytesRead）/ fallbackWarnings=0 / 两档 8 块 sha256 零差异**（`docs/programdb/evidence/l1-mem/20261207-filebytes-native-gate/`）；M1c 写路径差分 3 例、M2-lite 双向读回 3 例已合入 master（`c135ceed55` / 合并 `b681987aa8`）；**M3 已完成（2026-12-08，DA79）**：D7 trace（`3f59f73d11`）、记录级差分（`3e3247d064`）、双向读回（`dae1e289aa`）、所有权审计（无第二写者；T2/P 若由 Rust 直写表必须回灌 Java 的 `modCount`）、D1/D2/D5/D6 测试、无 JVM 读库证据（`4bd99a58df`，三张表 324 行与 Java 逐字节相同）；**T1 补片 U0–U7 已完成（DA178），收口实施 C1–C10 已落地（2026-12-17，DA194–DA197）**：C10 测试旁路降包内可见 + 门禁 R8；C8 mapped 建块恢复产品路径；C7 产品默认原生、删除 switch-on Java 回退（`runStructure` 显式失败、开关退休）；C9 双层门禁 + `thin-shell-gate.yml`；A02 建块行写登记 §9.2.1（终态 `gn_mem_struct_add_block`，后续 C11）；**2026-12-17 收口裁定（DA198–DA202）**：多字节读/搜索（33 条 A 桶）裁**迁 Rust**（DA199，新增 append-only 搜索/多字节导出，H1 门禁 `cursor-driver` 角色为前提）；线程模型写死为同步调用方线程/无 Rust worker/FFM 无 JNI（DA200）；`DBIndexedTableTest` 22/24 定性为 Binary indexed key `0x35` 不支持（`-4`），登记修复单元 DBK-1（DA201）；C2 577 接受为登记债务（DA202）。**片级可收口，T1 内存语义未全到位**（详见收口单 §9/§10） | `docs/programdb/design/l2-slice-memory.md`（范围 `:25-43`、阶段 `:103-128`、M2 与探针见 `l2-slice-memory-design.md` §10，**骨架未落地**）；M1b 小节 `l2-slice-memory-design.md:100-133`（含实测 §9.1，`:120-133`）；内核半侧依赖 `UC-C1`（`rust-core-boundary-contract.md:132-133`） |
| `LS-2` | `Listing` / `program.database.CodeManager` | **已勘定（2026-12-08，2026-12-09 复测）**：`database/code` 33 文件 / 10,502 行（`import db.*` 14 处）、`model/listing` 71 文件 / 11,982 行（`db.*` 0 处）；六张表与行数见片设计 §1.2 | **已立项（2026-12-09，DA90；范围收窄为三张主表 + 两张只读依赖表）**：DA87 的立项曾**作废**（DA89——原范围含 `Comment History`，其索引 backing table `reader=unsupported`）；DA90 裁定 `Comment History` 出片、降为候选 `LS-2b`，收窄后 ① 成立，故立项。只读投影（M1）已在 `l2/code` 落地并验证（片设计 §0；验证证据见 DA90）。②–⑥ 均已满足：条款 §10.2（`l2/code` 分支）、三类清单（§3.1–§3.3 逐行指到文件/行号）、两语料判据、停车与回退。硬限定三条不变：不承诺「无 JVM 可解 listing」、判据只用 `-noanalysis` 基线、首个里程碑只下沉三表记录读写不搬缓存与事件。入口判据：全分析口径 ON 2/8 轮偏离 ⇒ **不可判**，只写失败形态 + 停车；**M3 已收口（2026-12-11，合并入 master）**：五表行编解码归内核（DA119/DA120）、交叉打开矩阵 PASS（DA121）、M3-5 取消出片（DA123 选项 B）、M3-7 降级收口（DA124）、只读投影（DA125）与归并消费（DA126）落地，code 片按 DA123 修订后范围完成（限制：反向/多区间走旧合并、内存行不发射单元、mapped span 不进投影，见 DA126 §三） | 片设计 `docs/programdb/design/l2-slice-code.md`（§1 范围/§3 三类清单/§4 判据/§5 停车）；范围证据 `docs/programdb/evidence/l2-code/20261208-scope/`；竞态实验 `docs/programdb/evidence/l2-race/20261208-2028-native/summary.txt`；排序理由见 §4 第 3 行（`l2-planning-assessment.md:242-252`） |
| `LS-2b` | `Comment History`（自 `LS-2` 切出） | `Comment History` 表（8,348 行 / 7 列，地址键 + `StringDiff` 差分文本）+ 其同名索引 backing table | **已立项开工（2026-12-11，分支 `l2/ls2b`，`DA-待定-ls2b`）**：唯一前置（索引页 reader，`key=0x33` 索引 backing table 可读）已由 `LS-4` `M1` 补齐（46/46 索引 backing table `reader=ok`，oracle 34 表 / 90,007 键逐字节一致，`Comment History#0` 4,399 键在 `0x33` 族内 PASS，见 `evidence/ls4-m1/20261210-rawkey-oracle-provenance/report.md`）；2026-12-11 量测：npp `import+analysis` 一轮 `Comment History` 写入 56,512 行（真实路径可达）。另该表唯一写入者在本包 `CodeManager.sendNotification → createCommentHistoryRecord → historyAdapter.createRecord`（`CodeManager.java:3270-3298`；2026-12-12 订正：原文「唯一写入者在 UserDB 域」与代码实证不符，系 DA90 期勘察错述） | 片设计 `docs/programdb/design/l2-slice-code.md` §0；表格证据 `docs/programdb/evidence/l2-mem/20261209-n8/{npp-n9,shell32-n1}/tables.txt`；M1 证据 `docs/programdb/plans/2026-12-11-ls2b-m1-comment-history.md`、`docs/programdb/evidence/ls2b-m1/20261211-nojvm-{npp,shell32}/`、`NativeIndexRowStreamTest`（16/16）；M2 证据 `docs/programdb/plans/2026-12-11-ls2b-m2-history-row-codec.md`、Rust 560 与门禁 228=228（`docs/programdb/tools/check-header-exports.ps1`）、`NativeCodeRowCodecTest` 10/10 含跨路互读，详见决策日志 DA-待定-ls2b「M2 结果」；**M3 已收口（2026-12-12，DA143，非表所有权口径）**：`keyIteratorBefore/After` 四重载 + 五参重载接内核原生迭代（开关复用 `nativeL2IndexRow`、失败计数回退 Java，`NativeIndexRowStreamTest` 新增 3 用例全绿）；写路径 `createRecord → putRecord` 52,563 次/轮编解码面已由 M2 归内核、写编排留 `Table.putRecord` 账目（不建 `gn_code_history_put`）；表所有权依 LS-2 的 M3-9 第二真相裁决不做；`DA-待定-ls2b` 正式发号 DA143（计划 `docs/programdb/plans/2026-12-12-ls2b-m3-closeout.md`）；已知限制 `key_type != 3` 走 Java 归 LS-1 债务线；翻默认受 DA140 解禁条件统一裁决 |
| `LS-3` | `SymbolTable` / `program.database.SymbolManager` | `Symbols`（27,044 行/15 字段）、`Label History`（29,313/5）、`Range Map - SCOPE ADDRESSES`（9,037/2）、`Variable Storage`（162/2）、`Equates`（0/2）、`Equate References`（0/4）六张表；`SymbolManager`（含 `DbCache` 身份缓存）/`NamespaceManager`/`VariableStorageManager`/`EquateManager` | **`M1`/`M2` 已完成（2026-12-08，DA82）**：消费者清单 1,201,477 次、稀疏列编码、缓存面、跨引擎读回（五次观测 `Symbols` 摘要相同）、写后读回（两引擎逐字相同）；`M3` 只剩债务记账（2026-12-11 记账完成，`DA111`）（原生索引、`C2-b`、`UC-C5` 登记为 `T2` 前置）；无 JVM 读证据工具见 `docs/programdb/tools/verify-nojvm-read.ps1`（DA83）；**T2 原生索引 Phase 4 状态（DA140/DA142/DA144/DA145/DA146）**：读/写侧隔离实验全绿；2026-12-12 列级归因完成（四腿 OFF-1/OFF-2/ON-1/ON-2 内容键+多重集差分，证据 `docs/programdb/evidence/ls3-t2-phase4-closeout/20261212-column-diff/`）：OFF-OFF 基线双边均衡（42↔42），OFF-ON 单边大额缺失（328↔51 / 416↔52），缺失集中 type06/07 参数/局部符号簇（Flags02=325）——定性为系统性行缺失、存量行列值完好，无 idx 错位/编解码损坏证据；同 JVM 交错压力实验（DA145，2000 次写后三方对照全绿，证据 `docs/programdb/evidence/ls3-t2-phase4-closeout/20261212-interleave/`）排除「索引迭代写后漏已写行」，剩余机制 B（上层分析时序决策）待按 analyzer pass 分段打标定位首偏离 pass，归因未整体闭合；正式 A/B 只读遍历完成（DA146，六腿计数全等、ON 2666 行真服务零回退、性能噪声级，证据 `docs/programdb/evidence/ls3-t2-phase4-closeout/20261213-formal-ab/`），写路径 A/B 未测；机制 B 首偏离 pass 已定位（DA147，per-analyzer-off 二分：关 Stack 只塌 07/02 LOCAL_VAR、关 Decompiler Parameter ID 只塌 06/02 PARAMETER、双关塌至 1 行，复跑一致，证据 `docs/programdb/evidence/ls3-t2-phase4-closeout/20261214-pass-bisect/`），机理与可接受性未裁决，ON 腿 Locked buffer 异常登记残余；写路径正式 A/B 与单线判据完成（DA149，证据 `docs/programdb/evidence/ls3-t2-phase4-closeout/20261215-write-ab/`）：写闸门全过（READBACK、零回退、写计数 164299）但 ON 仍少 372-443 行、中位数慢约 15%（n=3 登记）；单线分歧未塌缩（1540 vs 1674）否证纯并行时序假说、Locked buffer 单线复现 4 次（非跨线程借出），机理转为游标借出/重入审计未闭；**构造期急切 prime 修复（DA150，2026-12-12）**：三构造点构造后 prime、catch 扩 IOException|RuntimeException 回退 Java，单线 ON 分歧完全塌缩（Symbols 1674/Label 1881 与 OFF 内容键多重集相等、gn_table_open 失败清零，审计 allbackWarnings=0），并行 ON 仍静默少行（约 1413 行，机理未闭、追踪中）且 gn_table_raw_iter_open Locked 残余独立待定；同条订正 DA149「纯时序否证」判读（主因为构造期失败延迟暴露）；**消费期回退修复（DA151，2026-12-12）**：探针腿B 决定性栈证实机理为 prime 开-关-重开窗口二次 open 在 advance 期 Locked → dbError/fatal 整批中断 Stack pass；新增 NativeFallbackFieldIterator 在 FieldIndexTable 三构造点包装、消费期 IOException 整流放弃回退 Java 并回放校验已发事件（不吞错续跑、RuntimeException 与 dbError 语义不变），裸调用套件 33/33 全绿（含既有 managed 开关自足性修复）；DB.jar 重建后机理闭合：并行 ON 三腿（c/d/f）行数缺口完全塌缩（Symbols 1674/Label 1881，审计 maintenanceWrites=164844，d/f 两腿 fallbackWarnings=4 真实回退续行、无 fatal 栈），内容键对称差（113–217）不超 OFF-OFF 基线噪声（183），单线 ON 1674/1881 fallbackWarnings=0；解禁条件第一项达成；**正式 A/B 收口（DA152，2026-12-12）**：交错六腿中位 OFF 45.6s vs ON 59.0s（成对差 +13.3/+13.4/+13.7s，ON 中位慢 +29.4%），行数全等 1674/1881、ON 审计 maintenanceWrites=164844 恒定、fallbackWarnings/lockedBuffer 逐腿同值真实回退续行、无 ExecutionException/DomainObjectException，内容键对称差不超 OFF-OFF 基线——解禁条件第二项数据补齐但为负收益，故 `nativeL2IndexRow`/`nativeCodeRowCodec` 两开关当时**默认续关、不翻**（DA149 旧批慢约 15% 仅作历史对照，与现行机理不可直接比），见 DA152；**后续更正（DA154/DA155/DA156，2026-12-13）**：三刀优化后最终六腿中位 ON 47.6 s / OFF 46.0 s = **+3.48%，≤+10% 达标**（DLL `3418651b…`，行数全等、fallbackWarnings=0、maintenanceWrites=164844 恒定，见 `L2-PERF-RECORD.md` 附录 C）；**达标 ≠ 翻默认**（DA156 时点两开关源码缺省仍为 false，翻默认须另立单跑全门禁——turnaround 故意分歧口径、`releaseNativeHandles()` 无调用点处置、codec 无独立写路径 A/B 须在单内钉清）；**翻默认已由 DA158 落地（2026-12-13：两开关默认改 `"true"`，六腿中位 0.0%、DB 565 全绿，现行代码 `NativeIndexFieldIterator.java:74`/`NativeCodeRowCodec.java:60`），见 DA158 与 `L2-PERF-RECORD.md` §6 | 片设计 `docs/programdb/design/l2-slice-symbol-design.md`；行数与 `engine` 实测见 `docs/programdb/evidence/l1-tables/20261208-0148-table-report-analysis/`；选片依据 §4 第 2 行 |
| `LS-4` | **索引表 + `FileBytes` 行**（对应 §4 第 1 行） | `Address Map` 表（V1：`Space Name`/`Segment`/`Deleted`）+ `AddressMapDB` 读路径 + 四个地址迭代器（`AddressIndexKeyIterator`/`AddressIndexPrimaryKeyIterator`/`AddressKeyRecordIterator`/`AddressKeyIterator`）；`File Bytes` 表（V0：`Filename`/`Offset`/`Size`/`Chain Buffer IDs`/`Layered Chain Buffer IDs`）+ `FileBytesAdapterV0` 行编解码。`MemoryBlockDB` 的块字节平面与 `FileBytes` **子块读**不属本片（已由 `LS-1` `M1b` 覆盖） | **已立项（2026-12-10，DA101）**：六条前置全满足 —— ① 由 `LS-4` `M1` 补齐（46/46 索引 backing table `reader=ok`，oracle 34 表 / 90,007 键逐字节一致，证据同库判据见 2026-12-10 补注）；② `gn_table_get_shape`；③ 12 条声明补齐（门禁 206=206）；⑤ 两语料 17/17。当前里程碑 **`M1-Java`**：Java 侧绑定 `gn_table_raw_iter_*`/`gn_table_get_shape`，`AddressIndex*Iterator` 取值流改内核索引流，开关 `-Dghidra.db.nativeL2IndexRow.enabled` 默认关（**2026-12-15 回填**：DA158 2026-12-13 已翻默认 true，现行默认开，`NativeIndexFieldIterator.java:74`）；`M2` 有界区间与反向起点 2026-12-10 落地（DA104，端到端 −0.68% 属噪声）；写侧 2026-12-11 停车（DA109：一次导入 22 次调用、1 行落盘、`refresh` 零失效、删除零调用；`DA110` 勘误）；`M3` 读侧 2026-12-11 收口（DA110：无 JVM 读出 `ADDRESS MAP` 17 行 / `File Bytes` 1 行与 Java 逐位相同，写留 Java 且仅初始化期；证据 `evidence/ls4-m1/20261211-m3-nojvm/`）；判据为片设计 §4.1（含第 6 条「证据同库」），停车条件 §5 + DA101 新增一条；`M1` 判据 4 2026-12-11 闭合（`DA112`，`evidence/ls4-m1/20261211-criterion4-cache/`） | 片设计 `docs/programdb/design/l2-slice-index-filebytes.md`（范围 §1、边界 §2、三类清单 §3、判据 §4、停车条件 §5、前置状态 §6）；契约条款 `rust-core-boundary-contract.md` §10.1；`UC-C1` 的 `AddressMapDB`/索引页已在 Rust（`rust-core-boundary-contract.md:132-133`） |
| `LS-5` | DataType / `program.database.data`（含 `dtarchive` 归属） | 15 基础 adapter → 物理主表 19 张 `.gbf` 表（订正口径见 §4 第 4 行；脊梁/叶类型/签名簇子拆分见片设计 §1）；`ProgramDataTypeManager` 事件 13 种；merge/Transformer/IDConverter/Utilities 出片 | **已立项（`LS-5a` 脊梁子片，2026-12-13，DA157）**：片设计 `design/l2-slice-datatype-design.md` + 契约 §10.3 已落盘；六条判据本片范围全 ✔（§4 第 4 行）；版本表读路径已回填（不进本片，契约 §10.3 第 5 条，DA158）；**七项待勘定已关账（DA159，2026-12-13）：第 1/2 项关账 ⇒ M1 只读投影开工门满足；第 3/4/6 项代码关账（DA161，承接面/同命中顺序/`tableKey>=100` 不变量）+ 跨片只读探针与级联保留闭包落地（DA162，2026-12-13，`DataTypeCrossRefRejectTest` 六测全绿）；M1 代码骨架已落（DA160，2026-12-13：`DataTypeNativeRowSwitch` 默认关 + 两键对拍/悬空 oracle 七测全绿）；M2 脊梁五表行编解码齐备（首腿三表 DA163、第二腿 Composite/Component DA164，开关 `nativeDataTypeRowCodec` 默认关）；**M3 出口判据五条全绿关账（DA165，2026-12-14：#1 trace 双引擎逐行同、#2 双语料 digest 差分对硬门同+BODY 全归因、#3 跨引擎互读相等、#4 无 JVM 同库逐字节、#5 非退化引 DA164），仅 DT 开关翻默认另立单待裁决**；**LS-5b 叶类型子片已立项（DA167，2026-12-14）：片设计 `design/l2-slice-datatype-leaf-design.md` + 契约 §10.4 已落盘（五表/六物理表、三类清单齐备、§3 六条判据对 b 重判：Typedefs 两语料零行须兜底口径——§8 第 1 项 M1 钉死）；M1 开关骨架+基线钉死（DA168）；M2+M3 关账（DA169，2026-12-14）：叶开关 `nativeDataTypeLeafRowCodec` 默认关、六表行编解码下沉内核，出口判据 #1 trace/#2 digest 差分对（五表两语料+Typedef 兜底）/#3 跨引擎互读/#4 无 JVM Java-oracle 逐字节/#5 两套非退化（SM 1091/3、DB 586/0）五条全绿，证据 `evidence/ls5b-leaf-digest/20261214-m3/`；仅叶开关翻默认另立单待裁决**；**LS-5c 签名簇子片已立项（DA170，2026-12-14）：片设计 `design/l2-slice-datatype-signature-design.md` + 契约 §10.5 已落盘；M0 内核前置完成——契约 §10.1 第 5 条悬着的「非长键能读≠读对」由 `Calling Conventions`（key `0x00`）补齐：构造语料 `ls5c_alpha:2,ls5c_beta:3,ls5c_high:255` + `TableRawRowDigest.java` oracle + `dbdump --verify`，两语料 `count=3 keyfnv=f91a401be4107d65 bodyfnv=7eddb2c8812a9911` PASS（证据 `evidence/ls5c-prereq/20261214-rawtable/`）；三表两语料 `-noanalysis` 基线均 0 行 ⇒ 行等价须构造负载兜底（片设计 §7）；M1/M2/M3 未开工；键序有符号/无符号差异已登记为 M1 前置风险（片设计 §2.3）**；Settings 四表归属待定 | 本节 §4 第 4 行；片设计 `docs/programdb/design/l2-slice-datatype-design.md`（a）、`docs/programdb/design/l2-slice-datatype-leaf-design.md`（b）、`docs/programdb/design/l2-slice-datatype-signature-design.md`（c）；摸底底稿 `docs/programdb/design/l2-slice-datatype.md`；契约 `docs/programdb/rust-core-boundary-contract.md` §10.3、§10.4、§10.5；旧登记「native 仅 `CompositeDataTypeRow` 接线」与代码树不符（全仓 grep 零命中），2026-12-13 以代码树为准更正 |
| `LS-6` | Function / `program.database.function` | `Function Data`（键=symbolID）/`Thunk Functions`/`Function Tags`（惰性）/`Function Tag Map` 四表 + `FunctionManagerDB`/`FunctionTagManagerDB` | **候选（2026-12-12 登记，DA148）**：先于 `LS-7`（写路径依赖方向）；待补逐表 digest 差分对、片设计与契约 §10.x、与 `LS-3` 边界裁定（Variable Storage/SCOPE ADDRESSES 归属） | 本节 §4 第 5 行；两语料主表行数见 DA147 |
| `LS-7` | References / `program.database.references` | `FROM REFS`/`TO REFS`（addrMap 键 + RefList blob）/`BigRefList_*`（动态建表，阈值 1700）+ `ReferenceDBManager`（事件 9 类） | **候选（2026-12-12 登记，DA148）**：须在 `LS-6` 之后（写路径调 FunctionManager）；待补逐表 digest 差分对（含 BigRefList）与动态表所有权裁定 | 本节 §4 第 6 行 |
| `LS-8` | Relocation / `program.database.reloc` | 单表 `Relocations`（V6 六列，Address 索引列）+ `RelocationManager`（单事件 `RELOCATION_ADDED`），读原字节依赖 `LS-1` 的 Memory | **已立项登记（2026-12-12，DA148）**：六条中 ②③④⑤⑥满足、①满足*（*唯一待补项：索引兄弟表 LS-4 补齐后复跑 dbdump 取证）；不标 M1/M2/M3 进度（片设计尚未写） | 本节 §4 第 7 行；两语料行数 npp 13,234 / shell32 36,700（DA148） |
| `LS-9` | Bookmark / `program.database.bookmark` | `Bookmarks<id>`（按 typeId 分表，V3 三列）+ `Bookmark Types` + `BookmarkDBManager`（事件 5 种） | **候选（2026-12-12 登记，DA148）**：写流量≈0（DA109 同型），排 `LS-8` 之后；待补索引 reader 复跑取证与旧 properties 升级路径单列 | 本节 §4 第 8 行 |
| `LS-10` | Module/Tree / `program.database.module` | `Trees`/`Module Table<id>`/`Fragment Table<id>`/`Parent-Child Relationships<id>` 五表（含区段表 `Range Map - Fragment Addresses<id>`）+ `TreeManager`/`ModuleManager` | **候选（2026-12-12 登记，DA148）**：与 `LS-2` Listing 同对象图，宜作 `LS-2` 后续扩展片；待盘 DbCache 身份对象与区段表升级路径 | 本节 §4 第 9 行 |
| `LS-11` | SourceMap / `program.database.sourcemap` | `SourceFiles`/`SourceMap`（惰性建表，V0）+ `SourceFileManagerDB`（事件 3 种） | **候选（2026-12-12 登记，DA148）**：判据⑤硬阻断（两语料两表不存在）；`SourceFiles#0` 0x34 两侧同拒；须先补 DWARF/PDB 导入语料与 DA109 式写流量探针 | 本节 §4 第 10 行 |

> 本表**只给编号与状态，不给任何达标结论**：`LS-1` 现已有落地代码（M1 只读 + M1b `FileBytes` 子块读 + M1c 写路径差分钉住 + M2-lite 双向读回），
> 五条退出判据全满足（DA79）；四笔债务已登记（`gn_mem_put_into` 未实现、增量镜像未做、`rebuild` 留 Java、字段键表留 Java，见片设计 §11.10），不阻塞阶段 A 出口但必须在阶段 B 之前复核。`LS-2` 2026-12-08 曾以 DA87 立项、2026-12-09 复核作废（DA89：① 未满足），**同日收窄范围后立项（DA90）**；`code-M2` 2026-12-11 停放（`DA111`，前置 `UC-C2/C3/C4`）；判据脚本 `tools/run-l2-baseline-pair.ps1` 已在 npp/shell32 两语料跑通（后者曾暴露 datatype 记录键编号差异，根因已查明并修复，见 DA86/DA88；修复后两语料六表全 SAME）；`LS-3` 已于 2026-12-08 立为提案（DA81）且 `M1`/`M2` 已完成（DA82），`M3` 只剩债务记账；`LS-4` 于 2026-12-08 立为提案（范围/三类清单/判据/停车条件已写全），2026-12-09 复核：⑤ 已满足、① 未满足（DA89）；2026-12-10 ① 已由 `M1` 补齐，**已立项（DA101）**；「无 JVM 可读」证据已工具化（`dbdump --verify`，DA83）。
> **更新（2026-12-11，DA127）**：上注两处已过时——`LS-1` 四笔债务已按 T1–T5 处置完毕（DA113–DA118，终态见片设计 §11.11）；`code-M2`「停放（DA111，前置 UC-C2/C3/C4）」已由 M2 关账（DA105）与 M3 收口（DA126）取代。阶段 B 复核以 DA126 §三限制登记与片设计 §11.11 为准。
> **更新（2026-12-15，DA177）**：`LS-1` 新增债务 `A11/U6 mapped 子块`（现在＝壳侧显式失败 + `check-l1-mem-mapped-zero.ps1` 闸门；终态＝T1 收口前下沉内核），登记见片设计 §11.10 与 `design/t1-ls1-memory-spec.md` §1.3。
> **更新（2026-12-15，DA178）**：`LS-1` T1 补片实现批次收口——`U0`–`U7` 全部落地（A02/A03/A06/A09/A11/A12/A13/A14/A15），组合复核 lib 633 / 全量 829 passed、`fmt` 0、header 293/293、ABI `0x0001_0002`；汇总证据 `evidence/rust-core/ls1/CONTRACT.md`，残余债务 D1–D7 见其 §4 与片设计 §11.10；`M1`–`M3` 状态不变。
> **更新（2026-12-16，DA185）**：`LS-1` 文档订正（docs-only）——① **D1 壳接线已闭环**（2026-12-15，单元 0–8 全绿并提交 `4d33ec76d3`/`4cd0d66eb0`/`97e2db18c1`/`a0e17d83d4`/`79459f56b1`/`92efb935a1`，证据 `evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md`），上条 DA178 注与契约 §10.6、片设计 §11.10、汇总 §4 的「未接线」表述均已加订正注；② **新增残余 D8**：A18 `rebuild` 的「产品内显式失败」（DA176 裁定）截至 HEAD `feae61c345` 零实施（`Table.java:540`、`DBHandle.java:201`、`ConsistencyCheck.java:82`），终态裁定不变、实施另立单元；③ 现行残余为 **D2–D8**，D4/D5/D7 随 D1 批次部分闭环（全库逐字节对拍与真库 `dbdump --verify` 仍缺）。订正日复核：lib 634 / 全量 843 passed、`fmt` 0、header 298/298、mapped 闸门 PASS（`evidence/rust-core/ls1/recheck-20261216/`）；ABI 现值 `0x0001_0003` 由 LS-2 E1（DA182）bump。`U0`–`U7` 与 `M1`–`M3` 状态不变。
> **更新（2026-12-16，DA186）**：`LS-1` 收口裁决落字——owner 对 `design/t1-ls1-closeout-spec.md` §5 三问与 D4 口径的裁决：**Q1(a) 产品壳内 A 类 Java 回退通道终态＝下沉内核**（不登记 T1 例外，C2 逐条处置）；**Q2(a) D2 ByteMapped 1:1 split＝补 overlay 链编码**（C4）；**Q3(b) O7 与事件 11/14＝登记后续片依赖**（O7 归分析调度/内置分析器片；事件 11 归 addBlock 内核路径；事件 14 现网保真、改判须单独定调），不阻断 LS-1 收口；**Q4(a) D4 全库逐字节对拍＝掩码墙钟/随机 fileId/程序 id/日期文本后比较**。落字见 `design/t1-target-spec.md` §9.2.2、`rust-core-boundary-contract.md` §10.6、片设计 §11.10；落字前现状：C1（D8）已实施（`d80879682e`）、D6 已补（`c1dfbc3297`）、D4 部分（cmd.exe 语料差异归因，`2ee91b48f7`），C2/C4/C5/C3 剩余与 C6 待开工。`LS-1` 收口（C0–C6）进行中。
> **更新（2026-12-16，DA188/DA189）**：`LS-1` 收口复核落字——C2g（开关关恢复 Java 结构路径，产品码新增 `JavaMemBlockStructureOracle`）、C2f（薄壳门禁与豁免登记 C2-10，total=824 exempted=220 unexempted=604，`RESULT FAIL` 为登记债务）、C3（D4 第二语料 notepad++.exe 完整负载掩码一致、真库 `dbdump --verify`、U5 R8 `verify-nojvm-read.ps1` PASS、npp 开关开腿 `.gbf` 少 4 页定位为内核变长 B-tree 更新语义缺陷并修复：`native/ghidra-native/src/db/btree/engine.rs` `put_variable_body` 删除后从根重新下降，回归 `oversized_update_redescends_into_the_previous_leaf`，lib 636 passed，修复后两腿尺寸相等 20267008/20283392）、C5e（闸门改判 `-CrossCheck` + T11 mapped 全库掩码对拍 + D6 实库 native mapped 读腿 + D10 登记 Java oracle 127:127 短写越界为已知缺陷不改产品码）均完成并落证据；残余：C2 未豁免 604、事件 11/14/O7 后续片、mapped 差异 D1–D4/D10 登记、变长 B-tree 边界未穷尽。详见 `evidence/rust-core/ls1/CONTRACT.md` §4.2 与 DA188/DA189。
> **更新（2026-12-16，DA190）**：`LS-1` 残余债务处理轮落字——变长 B-tree 边界**闭合**（`put_variable_body` 叶分裂后目标叶仍满按 Java `LongKeyRecordNode.putRecord` 递归重试再分裂，lib 641 passed，5 新测）；C2 薄壳 604 全量分桶（A 真实语义 280 / B 过度计入 299 / C 开关测试注入 25，第一刀建议 C2h，待 owner 裁决 6 项）；D5 事件 11/14/`fireBlockAdded` 树投影按 DA186 Q3=b 归后续片，对象型 old/new 补 3 测（`MemoryEventDispatchNativeTest` 7/0/0/0）；D6-b `allAddrSet` 身份补证闭合（`MemoryMapAddressSetViewNativeTest` 1/0/0/0），D6-a `getKey` 仍开（需新导出/裁定）；D7-a/D7-b 补证闭合（`mem_file_bytes_layered_no_jvm` 11 passed）。仍开：C2 604、事件 11/14/O7、D6-a。详见 `evidence/rust-core/ls1/CONTRACT.md` §4.3 与 DA190。
> **更新（2026-12-16，DA191）**：`LS-1` 残余债务 owner 裁决落字——①C2 604：先做 **C2h「镜像编组下沉内核」**（`MemoryBlockDB.pushNativeFileBytesChains`+`pushNativeMappedSubs`+`pushNativeProjectionKeys` 下沉内核自解，预期 604→572，无新导出、不 bump ABI、仅 switch-on 路径、开关关逐字节不变），C2 其余 6 项待后续评审；②D6-a `getKey`：**登记为接口终态残余（不改 ABI、不新增导出）**，本项关闭；③D5 事件 11/14/O7：确认按 DA186 Q3=b 归后续片，本轮不开工。详见 `evidence/rust-core/ls1/CONTRACT.md` §4.3 与 DA191。
> **更新（2026-12-16，DA192）**：`C2h` 调查结论——DA191「无新导出、内核自解 32 条→572」**不可实施**（FileBytes 层链只在 File Bytes 表、mapped 源地址/scheme 只在 V3 子行、投影 key 在独立地址图快照句柄族，`evidence/rust-core/c2/C2h/CONTRACT.md`，门禁仍 604）；owner 改判：允许 **additive 新导出**（不改既有结构/签名、不 bump ABI）做方案 A（表句柄+地址图句柄绑定 mem store、内核 File Bytes 行编组/V3 子行/地址图 decode）→ 消减 FileBytes 16 + mapped 11 = **604→577**；`pushNativeProjectionKeys` 5 条留壳登记，后续单独立「地址图 key 创建/持久化下沉」单元（A3）。详见 DA192。
> **M5 登记（2026-12-17，`DA-待定-m5`；分支内编号，master 按既有规则发号）**：`M5` = **C9 门禁收口**（Mode B 迁移里程碑，见 §2；**不与 `LS-1-M1/M2/M3` 片内阶段互替**）。**定义**：把 C9 从「脚本已落地」收口为可复跑、可棘轮、可 CI 强制的稳定门禁；范围＝`check-thin-shell.ps1` 角色表与基线、proxygen `--check`（`t1-target-spec.md` §4.6 第 3 条：重跑生成器 diff 为空）、`thin-shell-gate.yml` 的 required 设置与 Java mem 回归。**入口**：C1–C10 已落地（DA194–DA197）；脚本/基线/workflow 在库；M2–M4 的 Mode B 产品切换完成。**出口**：Scope-A=0；Scope-B `new=0 grown=0 stale=0`（`-RefreshBaseline` 重生成后）；`unclassified=0`；合成红绿各一组（未分类文件、语义分支）exit 1 → 删除后 exit 0；proxygen `--check` 两次一致且 `--verify-classes` `drift=0`；Java mem 21 类 147/0；`thin-shell-gate` 与 `mem-regression` 设为 required。**与 C11 的关系**：M5 只收口门禁，**不替代 C11**；A02 建块行写（终态 `gn_mem_struct_add_block`，§9.2.1 登记）仍归 C11，本里程碑不改其登记与范围。证据 `docs/programdb/evidence/rust-core/m5/CONTRACT.md`。
> **更新（2026-12-17，DA198–DA202）**：`LS-1` 收口裁定落字（只改 docs）——**DA198** 处理 `DA194` 重号（保留 `DA194=C10`，T3 路线改号 `DA198`，T3 文档改号并保留原号注记；`AbiVerifier.java` 注释不改，登记残余）；**DA199** 多字节读/搜索（`findBytes`/`match`/`getShorts`/`getInts`/`getLongs`，C2 A 桶 33 条）裁**迁 Rust**，复用 `gn_mem_get_bytes_at`，新增 append-only `gn_mem_search_open/step/close` 与 `gn_mem_get_multibyte`，端序由壳传布尔值、内核组装；硬阻断 H1（§4.5 proxy 禁循环 vs 取消需步进）以 C9 新增 `cursor-driver` 角色解决，本轮不改门禁脚本；**DA200** 线程模型写死为「同步运行在调用方 Java 线程、T1 无 Rust worker、FFM downcall 无 JNI attach/detach、句柄非线程安全由 Java 锁串行化、锁序 Java→native 单向、无 Rust→Java 回调」；**DA201** `DBIndexedTableTest` 22/24 定性为内核 `key_shape` 不支持 **Binary indexed key `0x35`（primary Long 3 / indexed Binary 5）**，`-4=GN_E_ILLEGAL_ARG`，登记修复单元 **DBK-1**（owner=native field-key，终态=支持 `BINARY_OBJ(5)` Var key，解除=24/24 绿），不声称已修、不阻断 LS-1；**DA202** C2 剩余 **577** 接受为登记债务（owner 6 项逐项给 owner/终态/解除条件；#4 新导出授权由 DA199 解除；#1/#3 门禁口径未校准，阻断「零债务」声明；A 桶剩余归 C2i–C2m/C11/A3）。判定：**`LS-1` 可作为片收口关闭**（六处回退已删/显式失败、门禁与证据、债务登记齐），但**不得宣称 T1 内存域语义全部在 Rust**。详见 `design/t1-ls1-closeout-spec.md` §9/§10、`design/t1-target-spec.md` §9.2.4、契约 §10.6 第 10/11 条与不变量 8。
>
> **更新（2026-12-18，DA203–DA205）**：LS-2 收口落字（只改 docs）——**DA203** C11/A02 建块行写：`Memory Blocks`/`Sub Memory Blocks` 行归内核 `gn_mem_struct_add_block`，`Address Map` base 行创建留壳 `updateAddressMapForAllAddresses`（base 行需 `Space Name`，地址键归 Java，清单第 9 项/DA123）；`createBlockBody` 的 adopt-existing-sub-row 语义留 Java；不改签名、不加 `space_name`、不阻塞 LS-2。**DA204** LS-2b 三缺陷只登记不修（`StringDiffUtils.createDelete` 起点、`CommentHistoryAdapterV0.deleteRecords` 键型、`getAllRecords` 键型存疑）。**DA205** LS-2 code 表范围收口：全量 `:DB:test` 仍 46 条既有失败（FixedKeyIndexed 22 / Indexed 22 / SparseIndexed 1 / NativeCodeRowCodec 1），与重建起点 `827c7dcc` 逐行一致、0 新增，归表引擎/DBK 后续 lane，不阻塞。同条留痕：2026-12-18 沙箱回滚到 `827c7dcc` 快照，重建分支 `ls2/closeout-r2`；W2 的 abort/键序拆分因快照为 squash root 无法追溯重建，登记为历史形状损失。详见 `decision-log-da153-slices.md` DA203–DA205、`design/l2-slice-code.md` §7.1、`evidence/rust-core/m5/db-full/**`。

> **`LS-4` 状态备注（2026-12-10 立项后；上表状态单元格已随 DA101 更新）**：
> 上表 `LS-4` 行的「前置第 5 条未满足」与引用列 `rust-core-boundary-contract.md:132-133` 已过时/错位。
> 实测：**⑤ 已满足**（npp + `shell32` 各 n=8，两表摘要全 SAME，`evidence/l2-mem/20261209-n8/`），
> **① 内核已支持**（`l2/mem`：46 张索引 backing table 全部 `reader=ok`，与 Java 口径
> 90,007 键逐字节一致；`0x05`/`0x3f`/`0x08` 键仍拒绝）。合并入 master 后前置 ①②③④⑤ 均满足，
> 立项与否由 master 裁决；裁定与证据指针见 `decision-log.md`「DA99（原 `DA-待定 mem-row1`）…」。
> 立项须按 §2 引用规则 3 补「范围 + 前置 + 验收口径来源」并记 DA。
> **2026-12-10**：`LS-4` 已立项（DA101），里程碑 `M1-Java` 开工；本轮只改上表状态单元格与本节，
> 不改片设计与契约的既有结论。
> **2026-12-10（第二轮）**：`M1-Java` 实施完成 —— 内核补了原始键反向与区间定位，Java 侧
> `FieldIndexTable` 在 `ghidra.db.nativeL2IndexRow.enabled` 打开时由内核服务**无界前向索引行流**，
> 双语料差分 PASS：`notepad++.exe` 65,371 行、`shell32.dll` 327,515 行，`fallback=0`、`mismatch=0`；
> 判据 1 与判据 5 达成。有界/起点行流与 Java 侧反向遍历留 `M2`（契约 §10.1 第 7/8 条、DA102）。
> **2026-12-10（第三轮）**：有界区间扫描也由内核服务 —— 内核加 `KeyOrder::Signed`（`0x03`/`0x33` 家族
> 翻转首字节符号位 = 二补码数值序），Java 侧 `min`/`max` 由 `NativeIndexFieldIterator.bounds` 译成一条字节边界；
> 门禁复测双语料仍 PASS（行流 65,371 / 327,515 行；地址端点 51,854 / 251,284 行，`fallback=0`、`mismatch=0`）。
> `D3`（M1 只服务无界扫描）作废；仍留 `M2` 的只剩 Java 反向绑定、`startField` 起点、变长键边界，
> 以及复合键里主键分量仍需逐分量符号翻转（`D8`）。
> **2026-12-10（`DA103`）**：收益测量显示 `M1` 端到端 `servedRows=0`，产品收益为零；13.51 s 载体
> 是 `Symbols#1` 反向扫描。`M2` 第一项改为接线 `backward_start` 并先修 `D8`，变长键边界不做；
> 开关继续默认关闭。证据 `evidence/ls4-m1/20261210-index-timing/RESULT.md`。
> **2026-12-10（第四轮，`DA104`）**：`M2` 第一项落地 —— `KeyOrder` 改为逐分量符号感知（`D8` 兑现）；
> `before=false` 的反向起点由内核服务；`NativeIndexFieldIterator` 复刻 `DBFieldIterator` 的起始端语义
> （修复了 `AddressIndexKeyIterator` 的 keyRange 推进惯用法导致的 `rows=0`）。
> 微基准 npp 37 列 OFF 199.607 ms / ON 73.972 ms（2.70×）；端到端 OFF 232.18 s / ON 230.59 s（−0.68%，噪声）；
> 仍留 Java 的只剩 `startField` 与变长索引。换取方向会重发中间行，本迭代器只应单向消费。
> 证据 `evidence/ls4-m1/20261210-index-timing/`。

> **更新（DA67 追记）**：上注原句为「`LS-1` 的 M1 骨架没有可达代码路径，行为与提交前逐字节相同（片设计 `docs/programdb/design/l2-slice-memory.md:161`）」。
> 用户改口径「L2 先摸底，不着急动手」、实施者已回退骨架（`MemoryBlockDB.java` 已 `git checkout --`、`NativeMemoryBackend.java` 已删除），
> 故改为「代码零改动（骨架已回退）」；结论不变（仍不得据此宣称 L2 已开工、已见效或可用于 G6）。

> **与 §4 第 1 行的范围重叠：已裁定（DA67 追记）**：`MemoryBlockDB` 整体归 `LS-1`（含字节读路径），
> `FileBytes` 与索引表留 §4 第 1 行。原文（待裁定）保留如下以便取证：
> 「§4 第 1 行的候选片把「索引表 + `FileBytes` / `MemoryBlockDB` 字节读路径」捆成一片，而 `LS-1` 只登记 `ghidra.program.database.mem` 域（不含索引表、不含 `FileBytes` 行的迁移），两者在 `MemoryBlockDB` 上重叠。重叠部分的归属（`FileBytes` 是否仍留在 §4 第 1 行、`MemoryBlockDB` 是否整体归 `LS-1`）**尚未裁定**；本表只登记事实，不作改判。」

---

## 5. 两处归属空白（只在本文件裁决，不改原文档正文）

### ① `program/database` 与 `program/model` 在契约分层表里无归属 → 判为 **L2 的迁移对象**

- 事实：契约 §5 的单元表只列 L0/L1 的存储结构（`docs/programdb/rust-core-boundary-contract.md:132-137`），
  适用范围也写明只覆盖 L0/L1（`:4`）；`program/database`（382 文件 / 108,301 行）与
  `program/model`（695 文件 / 124,229 行）在这张表里**没有归属**（规模数字出处 `semantic-boundary.md:63`、`:69`）。
- 裁决：二者判为 **L2 的迁移对象**（按业务域切片迁，不整包迁）。
- 边界：契约主体覆盖 L0/L1；**L2 条款截至 2026-12-14 已写 `LS-4`（§10.1）、`LS-2`（§10.2）、`LS-1`（§10.6，DA176 新增）、`LS-5a`（§10.3）、`LS-5b`（§10.4）、`LS-5c`（§10.5），`LS-3` 仍缺**，补写时机由 DA64 的切片评审决定
  （即某片进入 §3 判据评审时补写该片的条款，并按 §2 引用规则 3 先在 §2 登记任何新编号）。
  契约 §5 中的 `LS-*` 行只登记编号与状态，不构成 L2 条款覆盖。
- 与旧文的关系：`semantic-boundary.md:70` 的「`program/database` 与 `program/model` 原样保留 Java」是 **L1 阶段的立场**
  （L1 只换引擎、不换语义），与 L2 的纵向切片不矛盾：L1 不改它们，L2 按业务域逐片改。见 DA64。

### ② `MemoryBlockDB` / `FileBytes` 字节读路径无归属 → 判为 **L2 首个切片的候选组件之一**

- 事实：该路径在 L1-G6 的候选表与切片清单里都没有独立归属；l1/btree 记为 **18.50 s**
  （`docs/programdb/design/l2-planning-assessment.md:235`），其载体槽为 `buffer.get/release` **1.947 s**
  （`docs/programdb/L1-G6-PERF-RECORD.md:370`），且被明确标为「与 `semantic-boundary.md` §5 直接冲突，需单独裁决」（同处）。
- 裁决：`MemoryBlockDB` → §4.1 `LS-1`；`FileBytes` → §4 第 1 行。归属 L2，不属 L0 内核、不属 L1 壳。
- 证据出处：`l2-planning-assessment.md:235`、`:237`；`L1-G6-PERF-RECORD.md:370`、`:390-391`。

> **更新（DA67 追记）**：本②的裁决原为「判为 **L2 首个切片的候选组件之一**（见 §4 第 1 行）」；
> 已裁定按组件拆分归属：`MemoryBlockDB`（含字节读路径）→ §4.1 `LS-1`，`FileBytes` 与索引表 → §4 第 1 行。
> 原句保留于此以便取证。

---

## 6. 生效与维护

- 本文件由 DA64 引入并登记；其中的消歧表与引用规则对**所有** `docs/programdb/**` 正文生效。
- 每次新开一片 L2 切片，必须在 §4 增行（写清前置 + 验收口径来源），不得只写「开始做 X」。
- 每次改动 §2 编号表，必须在 `decision-log.md` 留一条 DA 或注明归入既有的哪一条。

### 6.1 并行开发的场域（worktree / 分支）

L2 各片**并行开发时各占一个 worktree 与一条分支**，不共用工作树：

| 片 | 分支 | worktree |
|---|---|---|
| `LS-2`（code：`Listing` / `CodeManager`） | `l2/code` | `D:\prog\github\ghidra-l2code` |
| mem-row1（`LS-4`：索引表 + `FileBytes` 行） | `l2/mem` | `D:\prog\github\ghidra-l2mem` |
| `LS-2b`（`Comment History` 自 `LS-2` 切出） | `l2/ls2b` | `D:\prog\github\ghidra-l2ls2b` |

理由：两片都会动 `native/ghidra-native/**`、`Ghidra/Framework/DB/**`、`docs/programdb/**`，
共用工作树会互相覆盖未提交改动，`cargo`/Gradle 产物也会互相踩。

**三条配套规则**（避免跨树撞车）：

1. **DA 编号只在 master 上分配**。分支里的决策先写成 `DA-待定`（带标题），合入 master 时
   由主 agent 统一发号。既有教训：`l2/code` 分支占用的 `DA77`/`DA78`/`DA79` 与 master 的
   `DA77`/`DA78`/`DA79` 是不同三条，直接合并会出现两份同号条目。
2. **本文件的状态列只在 master 上改**。分支里只写自己的证据目录路径，不改 §4.1 状态单元格。
3. **`ghidra_native_db.h` 的 ABI 追加各自落在自己小节末尾**，不重排既有小节；合并时按
   小节名而非行号解冲突。

master（`D:\prog\github\ghidra`）只留跨片决策文档，不放任何一片的在制品。

> **`l2/code` 合并记录（2026-12-09，DA94 / DA97）**：`l2/code` 先合入 master 的 `DA85`–`DA88` 与 shell32 基线（`DA94`，方向是 master → 分支），分支自有决策经两次改号定为 `DA91`–`DA93`；`shell32.dll` 的 `-noanalysis` 基线已在分支树复跑通过（六表 `SAME`、`verdict=PASS`），证据 `evidence/l2-baseline/20261209-l2code-shell32/`。随后 `l2/code` 整体合入 master（**`DA97`**，合并提交 `5a8f15a87e`），分支两条原 `DA-待定` 发号为 `DA95`/`DA96`；master 上已复跑同一语料基线，六表摘要与分支证据逐行相同（`evidence/l2-baseline/20261209-master-merge-shell32/`）。§4.1 的状态单元格仍只在 master 上改。

> **LS-1 收口（2026-12-11）**：§11.10 四笔债务已全部收口——`gn_mem_put_into` 落地（DA113）、
> 增量镜像机制就位默认关闭（DA117）、`rebuild` 与字段键表按收益判据停车（DA116/DA115）。
> 见片设计 §11.11。
>
> **LS-1 复核补洞（2026-12-11，DA118）**：镜像记账随开关同关（默认关闭永不跳过、4 单测）、
> test-table-engine 计数接真（端到端用例真跑 PASSED）、八处 `locateDll` 显式属性优先（根因见 DA118）。
>
> **C2h 实施验收（2026-12-17，DA193）**：additive `gn_mem_bind_sources`（表根 buffer id + AMAP v1 快照形态）落地，内核在镜像提交时自派生 FileBytes 层链与 mapped 记录，`MemoryBlockDB` 删除 `pushNativeFileBytesChains`/`pushNativeMappedSubs`；薄壳门禁 `total=797 exempted=220 unexempted=577`（604→577，投影 5 条留 A3）；7 个 Java 测试类 90 测试 0 失败、cargo lib 641 passed。详见 `evidence/rust-core/c2/C2h/CONTRACT.md` 与 DA193。
