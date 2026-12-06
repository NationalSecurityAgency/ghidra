# L1 设计：Rust 完整接管存储层（路线与约束）

日期：2026-11-27（Asia/Tokyo）
状态：**已评审（m12496 裁决）；A1/A2/A3/B1 已回写；B1 已实现并通过功能验收（DA53）；B2 已实现并通过 G5 验收（DA54）；B3 已实现并通过验收（DA56）；L1 主体 Table/DBRecord 详细设计已批准（DA58/DA59）；L1 原生 B+ 树详细设计已批准（DA60）；A4/A5/A6/C1/C2 待决**
最终目标：CLI 兼容、Java API 兼容、保留 C++、其余转成 Rust（ProgramDB 在范围内）；Java 退成兼容壳。
层级定义（`l1-scope-audit.md` §5）：L0 = 块存储 buffer；**L1 = 存储层（B+ 树 / Table 引擎）**；L2 = 语义层（manager / adapter）。

相关文档：
- `design/l1-cost-estimate.md`（记录级调用次数与预算，§7）
- `design/l1-scope-audit.md`（L1 范围审计）
- `decision-log.md` DA32（打开周期走 Java；决定部分已被 DA50 推翻）、DA39–DA45（成本实测、ABI 形状定案）、**DA50（本轮裁决）**
- `MVP-ACCEPTANCE.md`（L0 验收，G6 FAIL）

---

## 1. 核心定位：L1′ 是 L1 的终点，不是另一个阶段

- **L1′** = Rust 完整接管**存储层**，生产代码里不留**存储层** Java 双实现。
- 路线：先做 L1（保留回退开关），验证并灰度通过后删掉 Java **存储层双实现**，即完成 L1′。
- **L1 从第一天就按 L1′ 的终态设计**，否则删 Java 时要返工。
- **删除范围限定（用户 m12496 / A2）**：L1′ 的"删 Java"**仅指存储层双实现**（`JavaBufferMgr`、Java B+ 树、`db.buffers` 的 Java 后端实现）。**门面层保留**（`db.*` 公开签名/可继承性/异常类型、`DBRecord` 值对象、迭代器接口），Java API 兼容不破坏。Java 整体退场属更后续阶段，**不是 L1′ 的目标**。

为什么必须走到 L1′：只有删掉 `JavaBufferMgr` 和 Java B+ 树，Java 代码才真正减少；保留双实现的话，每迁一层 Java 反而更多，和"Java 退成兼容壳"的方向冲突（该方向在 L1′ 只落实存储层部分）。

## 2. 四步路线

| 步 | 内容 | 出口 |
|---|---|---|
| 1 | **补全 buffer 层**（范围 B，DA51）：change-map、恢复快照、版本文件读侧迁到 Rust，分 B1/B2/B3 三个里程碑（§2.2） | ✅ **已完工（DA57）**：B1/B2/B3 均验收通过（`L1-B1/B2/B3-ACCEPTANCE.md`）；打开周期程序库按 §2.1 判据走 native；`RecoveryDBTest` 等在 native 下全绿；生产开关仍默认关闭 |
| 2 | **L1 主体（进行中，DA57 起）**：B+ 树、Table、`DBBuffer` / `ChainedBuffer` 迁到 Rust，保留临时回退开关。Table/DBRecord 门面已落地（DA58/DA59），B+ 树详细设计已批准（DA60），进入分阶段实施 | 功能门禁全绿；G6 在导入、打开两个周期都实测 |
| 3 | **验证与灰度**：默认打开 native，稳定运行 N 周 | §5 的 6 条删除前提全部满足 |
| 4 | **完成 L1′**：生产代码删除**存储层** Java 双实现，挪到测试代码作对照基准（门面层保留，见 §1） | 存储层 Java 代码真正减少；测试仍可双实现对拍 |

**第 1 步必须在 L1 之前**：否则 B+ 树进了 Rust，打开周期却还用 Java 的 BufferMgr，Rust 的 B+ 树只能回调 Java 读 buffer。结果是 L1 只覆盖导入周期，这条路上的工作以后要推倒重做（DA32）。


### 2.1 "打开周期程序库走 native"的判据（可证伪）

"native 调用次数 > 0"**不能**作为判据：DA49 实测打开周期已有 `nativeBuffers downcalls≈99,428`，但这些来自文件层、scratch pad 和内置档案库；程序库本身的 `BufferMgr` 因 change-map 源回退仍是 Java（有 WARN）。总调用次数 > 0 在当前状态下就已满足，证明不了任何事。

判据改为**按实例**判定，三条同时成立：

1. **身份**：打开工程后，程序库（`ProgramDB` 主库，源文件为 `LocalManagedBufferFile` 的那个实例）的 `BufferMgr` 实现为 native；
2. **有流量**：该实例的 native 句柄调用次数 `handleCalls > 0`（只计这个实例，不含 scratch pad、档案库、文件层）；
3. **无回退**：日志中 change-map 回退 WARN（`LocalManagedBufferFile sources are not supported …`）出现次数 = 0。

可观测性要求：
- 这三项必须由**产品代码常驻**的可观测点提供（例如每个 BufferMgr 实例在 dispose 时以 debug 级别输出 `impl / sourceClass / handleCalls`），不能依赖临时 SCOPEPROBE 探针，否则灰度期和删除前无法复验。
- 配一条负向验证：人为让程序库实例回退到 Java，确认判据报 FAIL（证明判据有鉴别力）。


### 2.2 第 1 步的范围与里程碑（DA51）

依据：`design/l1-step1-cost-estimate.md`。范围选 **B（格式层全量）**，编排（`LocalManagedBufferFile` 状态机、PreSaveTask）、`DBChangeSet` 留 Java。

| 里程碑 | 内容 | 约人日 | 出口 |
|---|---|---|---|
| **B1** | ChangeMap + ChangeMapFile + 放开 `isNativeEligible` 资格判断（参数 / freeList 播种、保存换源压平 checkpoint 等价） | 4–5 | §2.1 三条判据通过；**只在测试开关下启用，不得默认开启**（此时 native 程序库没有崩溃恢复） |
| **B2** | RecoveryFile + RecoveryMgr + `recover` 接线 | ≈6 | 打开周期程序库在 native 下崩溃恢复可用（G5 加"打开→编辑→快照→杀进程→重开提示恢复"用例） |
| **B3** | VersionFile + VersionFileHandler 读侧 | ≈3.5 | 打开旧版本、merge 也走 native |

- 格式层合计约 **13 人日（11–15）**；**另加 30–50% 验证预算**（G1/G4/G2-sem/G3/G5/G8 全量重跑与取证），按 L0 经验不可省。**已核定（协调者）**：13 人日含每块对拍（≈3.9 人日）但不含全门禁重跑取证，+30–50% 为追加项，总预算 ≈17–20 人日（cost-estimate §5）。
- **设计细化**：`design/l1-b1-design.md`（DA52 有条件通过）；ChainedBuffer 口径=按全格式设计、B1 只实现 ChangeMapFile exercised 子集 + 全格式骨架，其余节点操作留 L2；`-Dghidra.db.nativeManaged.enabled`（默认 false）为 B1 临时闸门。
- B2 排在 B3 前：崩溃恢复影响每一次打开，旧版本重建只影响少数操作。
- **为什么不选 A（只做 B1）**：native 模式不构造 RecoveryMgr，程序库会失去崩溃恢复，与 DA34 同类回归，也和"默认开启前功能不得倒退"冲突。B1 只作中间点。
- **性能**：程序库一走 native，打开周期会吃到 L0 buffer 级的 +38.5%。性能要等 L1 主体完成才恢复，所以 **第 1 步只设功能门禁**；生产环境 native 开关保持默认关闭，直到 L1 G6 通过。
- **保存路径崩溃注入**：Windows 下 tmp+rename 非原子，并有 `.bak` 回滚舞步（`LocalManagedBufferFile.java:519-552`）。G5 增加"保存 / 签入 / 换源过程中杀进程 → 重开数据完整"用例。
- **语料债**：语料无 ver / changemap / snapshot 样本。字节级 fixture 由 Java 测试生成；G3 至少补一个**真实 checkout 来的版本化工程**，否则 B3 没有真实数据验证。
- **设计约束（cost-estimate §7 全部采纳）**：
  1. Rust ChainedBuffer 按**完整格式**设计（节点类型 8/9 + XOR 标志位），不做 ChangeMapFile 专用子集；
  2. 对拍粒度：语义级做门禁，字节级做 fixture 测试；
  3. DBChangeSet（changeA/B.grf）留 Java；
  4. 编排与 PreSaveTask 留 Java，经门面调 Rust 文件 I/O。
- **作废的旧决定**：选 B 后 native 模式也做恢复快照，MVP-REVIEW Q4 / DA30 的"恢复快照干净 no-op"在 B2 完成时作废。
## 3. 现在就要定的四件事（防返工）

1. **禁止"Rust B+ 树 + Java BufferMgr"组合**。Rust 的 B+ 树只从 Rust 的 BufferMgr 读数据；不满足条件的实例，从 Table 层到 buffer 层**整个回退**到 Java。与现有 BufferMgr 整实例回退的做法一致，不做方法级、层级混用。
2. **回退开关从第一天标成临时的**。文档和代码注释写明删除条件（§5），不再出现"长期实现"的说法。
   - **已按用户裁决（m12496）推翻 DA32 的决定部分**：`JavaBufferMgr` 改为临时回退、L1′ 删除。但**排期前先花 1–2 天把 change-map / 版本化迁 Rust 的成本摸清楚**，再决定是否排进计划（见 §3.1）。
3. **门面层按永久兼容层来写**。`db.*` 的公开签名、可继承性（`DBHandle`、`Database`、迭代器接口、`DBChangeSet`、`ErrorHandler`，见 `db-api-surface.md` §3）、异常类型，都按最终形态实现。L1′ 时只删内部实现，不碰门面。
4. **远程仓库路径先给结论**（可以暂不实现）：GhidraServer 的 `RemoteManagedBufferFileHandle` 是 Java 实现的 RMI。二选一：
   - (a) Rust 通过 upcall 回调 Java 读远程块；
   - (b) 明确划出范围：远程仓库暂不支持 native，并写进文档和删除前提。
   这一项影响 §5 第 2 条，**第 1 步开工前必须定**。
   - **已定（DA51）：(b)，写作"暂缓"而不是"排除"**。客户端远程源 `ManagedBufferFileAdapter` 继续走 `JavaBufferMgr`，这是有限、明确的例外；服务端用本地栈（`RemoteManagedBufferFileImpl` 包 `LocalManagedBufferFile`），以后可单独走 native。
   - **研究项（不阻塞）**：在远程打开周期统计"从源文件读 buffer"的次数。native 缓存命中率 99.999%（DA37）推断它约等于"不同 buffer 的个数"而非访问次数——若在几千次量级，"内核缓存 + 块流批量 upcall"的收窄版 (a) 可行，届时可把 (b) 收回。此为推论，未测。


### 3.1 与 DA32 的关系（用户已裁决：决定部分推翻，成本摸底先行）

DA32 包含两部分，处理方式不同：

| 部分 | 内容 | 处理 |
|---|---|---|
| **事实**（探针实证） | 打开周期程序库源为 `LocalManagedBufferFile`，因 change-map 回退走 Java，native downcall=0 | **保留**，本文 §2 第 1 步正是据此排序 |
| **决定** | `JavaBufferMgr` 定为"change-map 源的长期实现"；拆桥（S5）暂缓。理由是 Rust 支持 change-map / 版本化"成本翻倍"（DA25/DA17） | **已推翻（用户 m12496 / A1）**：改为临时回退，L1′ 删除；DA32 的决定部分作废，事实部分保留 |

推翻的理由：
1. 最终目标是 ProgramDB 转 Rust、Java 退成兼容壳；`JavaBufferMgr` 长期保留意味着打开已有工程永远走 Java 存储，L1/L2 只覆盖导入周期。
2. ~~DA32 的"成本翻倍"判断依然成立。~~ **更正（DA51）**：成本摸底（`l1-step1-cost-estimate.md`）实测四类磁盘结构全是大端裸字节 I/O、无任何 Java 序列化，`.gbf` 容器和参数表 L0 已在 Rust，**"成本翻倍"在第 1 步不成立**；格式层约 13 人日（另加验证预算）。DA32 的成本依据已被否定，推翻理由因此更充分。

**排期前置条件（用户 m12496）**：推翻已背书，但**先花 1–2 天把 change-map / 版本文件 / 恢复快照迁 Rust 的成本摸清楚，再排进计划**。摸底产物是一份成本估算（工作量、风险点、对 G6 的影响），不是实现；摸底完成前 §2 第 1 步不进入执行计划。

推翻后的影响：
- §2 第 1 步（change-map、版本文件、恢复快照迁 Rust）成为 L1 的前置工作，工期增加（先经 1–2 天成本摸底）；
- §5 删除前提成为 `JavaBufferMgr` 的退出条件；
- 远程路径已选 (b)（DA51）：`JavaBufferMgr` 仍作为客户端远程源（`ManagedBufferFileAdapter`）的实现保留，这是 A2"只删存储层双实现"的有限例外，L1′ 删除范围收窄为"本地源全 native"；见 §3 第 4 条的研究项。

**状态：已背书（m12496）。** DA32 决定部分作废、事实部分保留；成本摸底先行。已在 `decision-log.md` 记一条 DA（DA50）。

## 4. L1 的技术形状（已由实测定案）

- **ABI**（DA45）：逐条记录级调用 + 迭代器创建时带回首页；不做批量 ABI，边界不上移到 manager 层。
  - 原型实测：Data 表记录级 124–135 ns/call（含 `DBRecord` 编解码），预算 0.78 µs/call。
  - 以后若要批量，从 64 条/批起步再测，不作为前置条件。
- **`DBRecord` 留在 Java 作值对象**（`l1-scope-audit.md` #1），`Table` 做门面。
- **范围必含 `DBBuffer` / `ChainedBuffer`**：D 组字节级访问约 0.36M 次，无法用记录级 ABI 表达（DA39）。
- **G 组残余 buffer 调用必须清零**：L1 后 Java 不再直接取放 buffer，否则单这一项会吃掉约 36% 预算（DA39）。
- 原型 `l1/proto`（BTreeMap 引擎）保留为参考实现和基准工具，不合并；正式实现用 B+ 树，不改 ABI。

## 5. 删除存储层 Java 双实现的前提（全部满足才做第 4 步）

1. change-map、版本文件、恢复快照全部在 Rust；打开周期程序库满足 §2.1 三条判据（身份 native、该实例 `handleCalls>0`、change-map 回退 WARN = 0）。
2. 远程路径按 §3 第 4 条 (b) 落地：文档写明"客户端远程源暂缓 native"，L1′ 只删除**本地源**的 Java 存储实现。
3. **G6 端到端 ≤+5%**，导入和打开两个周期都实测通过（基线 42.7 s，即 ≤ +2.1 s）。
4. ~~linux_x86_64 和 mac 通过 G1–G5。~~ **已按用户裁决（m12496 / A3）移出 L1 删除前提，拆到后续阶段**：L1 / L1′ 的删除前提只针对当前有 native 内核的 Windows x86-64；linux/mac 的内核、FFM 加载、G1–G5、G6 基线另立后续阶段，不阻塞 L1′。（Windows 之外的平台覆盖仍列 §6 风险表，但阶段性后移。）
5. 有 `.gbf` 一致性检查工具（fsck），能定位到具体哪一块出问题。
6. 默认开启后稳定运行 **N 周**（N 待定），期间无数据损坏报告。

> **收编（DA66 → DA65）**：本节第 3 条（`:125`）的「G6 端到端 ≤+5%（基线 42.7 s，即 ≤+2.1 s）」
> 中，**门禁数值**口径已于 2026-12-06 变更为 cycle ≤6.0 s / ≤10 % 且 G6 记 PASS（DA65）；
> 该条作为「删除前必须有门禁结论」的**结构要求**继续有效，数值以 DA65 为准。原文保留以便取证。

## 6. 风险与防护

| 风险 | 防护 |
|---|---|
| 写坏用户数据且没有退路（`.gbf` 无 checksum） | 灰度期保留应急开关；调试开关下每次写块后回读校验（**仅调试，绝不进生产路径**，否则与 G6 目标冲突）；保存前快速自检（空闲链表、块数、文件头）；§5 第 5 条 fsck。均不改 `.gbf` 格式 |
| 范围翻倍（change-map、版本、恢复、DBBuffer） | 分步验收（§2），第 1 步独立出口 |
| 远程仓库 | §3 第 4 条先定案 |
| 性能没有退路 | G6 必须在删除前通过（§5 第 3 条），不允许"先上线再优化" |
| 平台覆盖 | §5 第 4 条已按 m12496 后移：linux/mac 拆到后续阶段；L1 只覆盖 Windows x86-64 |
| 失去差分对照 | Java 实现挪到测试代码，G2-sem 和双模式对拍继续可用 |
| C ABI 内存错误直接崩 JVM | 保留 `catch_unwind` + 句柄代际校验；G8 并发门禁扩到 save/saveAs |
| 构建门槛（必须装 Rust） | 删除后所有开发者和 CI 都需 Rust 工具链，写进 DevGuide |
| 外部扩展依赖 Java 内部行为 | §3 第 3 条按永久兼容层实现；删除前盘点仓库外扩展的使用面 |

## 7. G6 口径

- **L0**：G6 记为 FAIL，已知、不再修（buffer 级过边界的形状是负收益，+38.5%）；生产环境 native 开关默认关闭。
- **L1**：G6 原样迁过来作为端到端硬门禁，导入和打开两个周期都测。
- **L1 中间检查点**（尽早暴露风险）：
  1. 正式 B+ 树带上 buffer、落盘和 undo 后，先在 Data 表上重测单次成本；
  2. 再迁 2–3 张变长字段热表（如 Instructions、FROM REFS），测端到端墙钟时间；
  3. 中间点趋势超预算，回到 DA45 的备选方案（批量 ABI）。
- 对外表述："L1 的 ABI 形状已由实测定案；性能达标是有实测依据的预测，以 L1 端到端门禁为准。"

## 8. 与 L2 的衔接

存储完全归 Rust 后，L2 按**业务域纵向迁移**（表 + manager + 频繁调用它的分析逻辑一起迁），不再按层横切。第一个切片候选是指令流水线（C++ SLEIGH 解码 → Rust CodeManager/InstructionDB → Rust 表），细节另起文档；其 Java 中间层的代码量和依赖面尚未盘点。

> **收编（DA66 → DA64）**：L2 的定义已由用户 2026-12-06 裁定并由 DA64 固定为「业务域纵向迁移」，
> 判据与切片顺序见 `docs/programdb/STAGE-INDEX.md` §3/§4。本节的「第一个切片候选 = 指令流水线」
> **仍记为候选，但不再排第一**（`design/l2-planning-assessment.md:242-252` 判其为下策：重依赖 + 竞态作用面 +
> 代码量未盘点）。原文保留以便取证。

## 9. 待决 / 待办

**用户 m12496 已裁决（本轮已回写本文）**：
- [x] A1：推翻 DA32 决定部分（§3.1，事实部分保留）；**排期前先做 1–2 天成本摸底**（见下方待办）。
- [x] A2：L1′ 的"删 Java"限定为**存储层双实现**，门面层保留（§1）。
- [x] A3：linux/mac 通过 G1–G5 **移出 L1 删除前提**，拆到后续阶段（§5-4、§6）。
- [x] B1：§2.1 按实例判据已由用户改进落地（身份 native + 该实例 `handleCalls>0` + change-map 回退 WARN=0）。

**后续待办 / 待决（尚未拍板）**：
- [x] **成本摸底（A1 前置）**：已完成，见 `design/l1-step1-cost-estimate.md`；格式层约 13 人日，"成本翻倍"不成立。
- [x] §3 第 4 条 / **A4**：远程路径选 **(b) 暂缓**（DA51）；研究项"远程打开周期源读次数"另记，不阻塞。
- [x] 第 1 步范围选 **B**，拆 B1/B2/B3（§2.2，DA51）；§7 设计建议全部采纳。
- [x] 确认 cost-estimate 的 13 人日是否已含验证：**含每块对拍（≈3.9 人日），不含全门禁重跑取证** → +30–50% 验证预算为追加项，总 ≈17–20 人日（cost-estimate §5，协调者核定）。
- [x] G3（B3）样本标准改为本地 `VersionedDatabase`（DA55，不依赖 Ghidra Server；旧版本 ProgramDB 语义 + merge block 级）。
- [ ] §5 第 6 条：灰度稳定期 N 周取值（**A5**）
- [ ] §8：L2 方向"按业务域纵向迁移 / 第一个切片是指令流水线"是否认可（**A6**）
- [ ] §5 第 5 条：`.gbf` fsck 工具的验收标准与交付归属（**C1**，此前无决策定义）
- [ ] §6：仓库外扩展依赖面——改为"提供迁移指南 + 保留门面兼容"，而非承诺穷举盘点（**C2**）
- [ ] §6：调试回读校验**绝不进生产路径**（B3，写入防护说明）
- [x] 第 1 步 B1 详细设计、实现与功能验收（DA52/DA53；`L1-B1-ACCEPTANCE.md`）
- [x] 第 1 步 B2 详细设计、评审与批准（DA51/DA53；`L1-B2-ACCEPTANCE.md`）
- [x] 第 1 步 B2 实现与 G5 验收（DA54；`L1-B2-ACCEPTANCE.md`，G5 10/10、语义 8/8）
- [x] 第 1 步 B3 详细设计与批准（DA55；`l1-b3-design.md`，方案 A + 范围口径小决策）
- [x] 第 1 步 B3 实现与门禁（本地 VersionedDatabase 旧版本/merge + ProgramDB 旧版本语义；DA56）
- [x] `decision-log.md` 记一条决策（**DA50**）：L1′ 为 L1 终点、删 Java 限定存储层、DA32 决定部分作废（事实保留）、linux/mac 后移、成本摸底先行。

> **收编（DA66 → DA64）**：本节的 **A6**（`:173`「§8：L2 方向『按业务域纵向迁移 / 第一个切片是指令流水线』是否认可」）
> 已由用户 2026-12-06 裁定 = **业务域纵向迁移**，正式答案见 DA64 与 `docs/programdb/STAGE-INDEX.md`；
> 该复选框可与本文头 `:4` 的「A4/A5/A6/C1/C2 待决」一并视为**已收编**（A6 部分关闭；A4/A5/C1/C2 仍待决）。
> 原文保留以便取证。
