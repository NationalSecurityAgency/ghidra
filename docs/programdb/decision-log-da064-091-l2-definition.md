# ProgramDB 决策日志分片 — DA64–DA91（L2 定义与 LS 立项）

> 本片由原 `decision-log.md` 于 2026-12-13 按方案 B 重构拆分（DA 号升序）；条目正文逐字搬运，例外见索引存根的迁移说明。返回索引：[decision-log.md](decision-log.md)

## DA64 — L2 的定义：业务域纵向迁移（用户裁定，A6 正式答案）（2026-12-06）

> **注（2026-12-14，DA172）**：本条「Lead 裁决：契约 §1.3 与终局不矛盾」一行把 Java 引擎的三个角色写作「差分 oracle、兼容模式与 G6 OFF 基线」。其中**「兼容模式」已由 DA172 作废**（owner 裁定 oracle-only：Java 引擎只存在于测试树、不进产品发行物）。其余内容（禁止无替代地删除 Java 引擎）不变，原文保留以便取证。

依据：用户 2026-12-06 裁定；`design/l1-design.md:156`（§8 早已写同一方向）；`design/semantic-boundary.md:59-70`（§5 判定与三条障碍）；
`design/endgame-storage-record-access-plan.md:165-166`（取消 L1/L2 记账线、允许纵切）；本文件 DA63（`:18-19`，被本 DA/DA65 取代）；
阶段索引 `STAGE-INDEX.md`。

### 决定

| 项 | 裁决 |
|---|---|
| **L2 是什么** | **业务域纵向迁移**：按业务域把「表 + manager + 频繁调用它的分析逻辑」作为**一个不可拆的片**一起迁。判据与顺序见 `docs/programdb/STAGE-INDEX.md` §3/§4。 |
| **L2 不是什么** | 不是「语义层整体重写」；不是「只搬消费循环」（L2-a 形态）；不是「按层横切 / manager 上移」。 |
| **A6** | **关闭**。原文 `design/l1-design.md:173`「§8：L2 方向『按业务域纵向迁移 / 第一个切片是指令流水线』是否认可（A6）」→ 认可，L2 方向 = 业务域纵向迁移；「第一个切片 = 指令流水线」降级为**候选之一**，排序见 `STAGE-INDEX.md` §4 第 3 行。 |
| **与 `semantic-boundary.md` §5 的关系** | **范围收窄，不是推翻**。§5 判「Rust 重写语义层不可行」（`:61`）仍然成立；本 DA 只是把 L2 从「语义层整体重写」收窄为「业务域纵向切片」，§5 的三条障碍（`:63`/`:64`/`:65`）改为每片必须列出并消化的清单（`STAGE-INDEX.md` §3-4）。§5 因此是**收窄依据**而非否决依据。 |
| **L1 / L2 记账线** | 采纳 `design/endgame-storage-record-access-plan.md:165`「**取消这条内部记账线**」与 `:166`「**允许并行/纵切**」：**L1′ 不再是 L2 的前置阶段**，L2 不再等 L1′ 完成。 |
| **Lead 裁决：契约 §1.3 与终局不矛盾** | `rust-core-boundary-contract.md:29-37`「删除 Java 引擎不在任何阶段的计划内」（`:37`）禁止的是**删掉 Java 引擎代码**——它仍是差分 oracle、兼容模式与 G6 OFF 基线；终局「Java 退成兼容壳、删存储双实现」删的是**双实现并行路径**。两者可并存，不构成矛盾。 |
| **契约登记（此前 decision-log 无条目）** | 被登记文件：`docs/programdb/rust-core-boundary-contract.md`。版本：该文件无独立版本号字段，按其文件头 `:3`「状态：生效（技术负责人拍板，2026-12-06）」记为**生效版（2026-12-06）**（是否另有版本号约定：**未确认**）。生效范围：`UC-C1`…`UC-C4` 四个内核单元（`:132-137`），分层只覆盖 **L0/L1**（`:4`）。编号写法统一为 `UC-C1…UC-C4`，见 `STAGE-INDEX.md` §2 引用规则。 |
| **两处归属空白** | ① `program/database` 与 `program/model` 在契约分层表里无归属 → 判为 **L2 迁移对象**，契约目前只覆盖 L0/L1、**L2 的对应条款尚未写入本契约**（补写时机由本 DA 的切片评审决定）；② `MemoryBlockDB`/`FileBytes` 字节读路径（18.50 s）无归属 → 判为 **L2 首个切片候选组件之一**。两处只写进 `STAGE-INDEX.md` §5，不改原文档正文。 |

### 状态

- 已落地：本 DA + `docs/programdb/STAGE-INDEX.md`（阶段表 / 命名消歧表 / 引用规则 / L2 判据 / 切片候选）；
  旧文里「L2 默认不动」「L2 押后」「先 L1′ 后 L2」等表述按 DA66 加注，原文一字未删。
- 未做：L2 任何切片未开工；L2 的收益数字仍不许引用（`design/l2-planning-assessment.md:229-230`、`:24-29`）。

---

## DA65 — G6 门禁口径变更：2.1 s / 5 % → 6.0 s / 10 %，G6 记 PASS（2026-12-06）

依据：用户 2026-12-06 决策；`evidence/l1-btree/g6/20261206-gate-relaxed/RECORD.md`（放宽记录：参数、理由、未放宽项）；
单对证据 `evidence/l1-btree/g6/20261206-notepadpp-oldengine-b/20261206-notepadpp-oldengine-b/RESULT.md`；
提案 `design/g6-gate-redefinition-proposal.md`；本文件 DA46、DA63（`:18`）。

### 决定

| 项 | 原口径 | 新口径（2026-12-06 起） |
|---|---|---|
| cycle（打开 + 导出）判定 | ON−OFF ≤ **2.1 s** 且 ≤ **5 %**（DA46 / DA63） | ON−OFF ≤ **6.0 s** 且 ≤ **10 %**（脚本参数 `- CycleDeltaLimitSeconds` 默认 6.0、`- CycleDeltaLimitPercent` 默认 10.0） |
| G6 判定 | FAIL（`L1-G6-PERF-RECORD.md:38-46`「本轮 G6 认证：未通过」） | **PASS（放宽后口径）** |
| 依据单对 | — | cycle OFF **419.322 s** → ON **407.222 s**，**−12.100 s / −2.9 %**（负值，native 更快） |
| 未放宽（全部仍强制） | 语义 `RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、无 whitelist 命中；`truncatedSections` 为空、8 个 section 齐全、`decompiled.count == 8811`；`B1_OPEN impl=NATIVE`、`handleCalls > 0`、`native=57/57`、无 build-id mismatch / backend disabled / fallback 警告；`-SelfTest` 8 负控 + 1 正控全绿 | 不变 |
| import 相位 | 不在门禁内 | **仍不在门禁内**（保持） |

### PASS 的含义边界（必须与 PASS 同时引用，不得单独引用「G6 PASS」）

1. **n=1、无 predispersion，分辨率 = low**：该对记录自标「单对 + 低分辨率」，**只作门禁判定，不作幅度证据**。
2. **cycle 仍是 407.222 s**，目标是 **4 s** cycle 预算：差距是数量级级的工程问题，不是门限问题。
3. **不覆盖 import**：import 仍 **1.63×**（OFF 97.978 s → ON 159.292 s，+61.314 s）；根因是「边界粒度=页且拷贝式跨越」，
   在 `l1/zerocopy` 上用零拷贝页视图处理（该证据目录内实测 import 比值 0.899，即 −10 %）。
4. **放宽 ≠ 性能达标**：只是把门限调到机器可分辨范围之内。若要调回 2.1 s，必须先把 MDE（现为 **5.80 s**）降到 2.1 s 以下。
5. **证据位置（2026-12-06 核实）**：两个目录都在 worktree `D:\prog\github\ghidra-l1btree`（分支 `l1/btree`），本 worktree（`l1/zerocopy`）均不存在；本 DA 按仓库相对路径引用。
   - `evidence/l1-btree/g6/20261206-gate-relaxed/RECORD.md`：**已提交**在 `l1/btree`（`git log --oneline -- …/20261206-gate-relaxed` → `da56a35093 test(g6): widen the cycle gate to what this machine can resolve, mark G6 pass`；
     `git ls-files` 列出该文件）→ **合并 `l1/btree` 时随历史带入，无需手工搬**。
   - `evidence/l1-btree/g6/20261206-notepadpp-oldengine-b/`：**仅在 `l1/btree` 工作树、未被跟踪**（`git log --oneline -- …/20261206-notepadpp-oldengine-b` 输出为空；`git status --short` → `?? docs/programdb/evidence/l1-btree/g6/20261206-notepadpp-oldengine-b/`）
     → **合并前必须先把该目录提交到 `l1/btree`，否则证据链断**（本 DA 的 PASS 依据单对就落在该目录的 `RESULT.md` 里）。

### 状态

- 已落地：`run-l1-btree-g6.ps1` 的两个门限参数默认值改 6.0 / 10.0，G6 记 PASS（证据见上）。
- 旧文里凡写「G6 未通过 / 门禁 1.745 s / ≤+2.1 s / ≤5 %」的**判定结论**按 DA66 加注；**历史数字不改**。

---

## DA66 — 记账作废清单：因「G6 未达预期 ⇒ L2 押后」而写下的全部表述（2026-12-06）

依据：DA64（L2 定义）、DA65（G6 口径与 PASS）；`STAGE-INDEX.md`。
处置术语：**作废** = 该表述的前提已失效，不得再被引用为依据；**收编** = 结论/主张被 DA64 或 DA65 吸收，表述本身改指新 DA；
**保持** = 不受本次裁决影响，仍然有效。**所有原文一字未删，只在原文处追加一行引用式标注。**

| # | 位置（路径:行号） | 原文（一句） | 处置 | 理由 |
|---:|---|---|---|---|
| 1 | `design/l1-design.md:4` | 「…A4/A5/A6/C1/C2 待决」 | **收编 → DA64** | A6 已由用户 2026-12-06 裁定；A4/A5/C1/C2 仍待决 |
| 2 | `design/l1-design.md:125` | 「**G6 端到端 ≤+5%**，导入和打开两个周期都实测通过（基线 42.7 s，即 ≤ +2.1 s）」 | **收编 → DA65** | 门禁数值口径已变为 cycle ≤6.0 s / ≤10 %；该条作为「删除前必须有门禁结论」的结构要求保留 |
| 3 | `design/l1-design.md:156` | 「第一个切片候选是指令流水线…其 Java 中间层的代码量和依赖面尚未盘点」 | **收编 → DA64**（保留为候选，不再排第一） | 顺序由硬依赖判：`design/l2-planning-assessment.md:242-252` 判其为下策（重依赖 + 竞态作用面 + 未盘点） |
| 4 | `design/l1-design.md:173` | 「§8：L2 方向…是否认可（**A6**）」 | **收编 → DA64** | A6 已裁定 = 业务域纵向迁移 |
| 5 | `design/l2-planning-assessment.md:15-18`（§0 结论 1） | 「**不建议现在并行启动 L2 的接口与迁移设计。**」 | **作废** | 前提是「L1 形状未冻结 + 门禁未达 + A6 未裁」；A6 已裁（DA64）、门禁已有结论（DA65） |
| 6 | `design/l2-planning-assessment.md:31-35`（§0 结论 4） | 「**治理冲突尚未裁决**…DA63 说『L2 默认不动』，`l1-design` §9 的 **A6 至今未勾**」 | **作废** | 治理冲突已由 DA64 裁决，A6 已勾 |
| 7 | `design/l2-planning-assessment.md:24-29`（§0 结论 3） | 「L2 的三个前提已经被现有证据打穿」（收益模型不可用） | **保持** | 与「L2 是否开始」是两个问题：L2 已由 DA64 定义，但**收益数字仍不得作为授权依据** |
| 8 | `design/l2-planning-assessment.md:40-42`（§0 结论 6） | 「**启动 L2 的判据**：…门禁有明确结论…A6 与治理冲突已裁决」 | **收编 → DA64/DA65** | 判据本身有效，已逐条落成 `STAGE-INDEX.md` §3 |
| 9 | `design/l2-planning-assessment.md:187-188`（§2.6 顺序主张） | 「正确顺序是 **先完成 L1′ 删存储层 Java，再做 L2**」 | **作废** | 被 `design/endgame-storage-record-access-plan.md:166`「允许并行/纵切」与 DA64 取代；「先增 Java」保留为单片成本提示 |
| 10 | `design/l2-planning-assessment.md:271-272`（§3 启动判据 2） | 「**门禁有结论**：PASS，或用户**显式**重定义门禁/授权 L2（DA63 目前是『L2 默认不动』，需要新 DA 才能放开）」 | **收编 → DA64/DA65** | 两条都已满足：门禁结论 = DA65 PASS；新 DA = DA64 |
| 11 | `design/l2-planning-assessment.md:285-286`（§3 判据 6 附注） | 「**L2 不会让 G6 达标，只能让架构更接近终局。**」 | **保持** | DA65 的 PASS 是口径放宽后的结论，与 L2 收益无关；此句仍是有效的反例约束 |
| 12 | `design/endgame-storage-record-access-plan.md:165` | 「**取消这条内部记账线**。按业务域纵切，存储与消费者同片迁移」 | **收编 → DA64**（本表主张即现口径） | DA64 正式采纳该处置 |
| 13 | `design/endgame-storage-record-access-plan.md:166` | 「**允许并行/纵切**。L1′ 的定义改为…不再是前置阶段」 | **收编 → DA64** | 同上 |
| 14 | `DA139（旧 decision-log.md:19）`（DA63 表 L2 行） | 「**L2** ｜ 默认不动；除非有过硬证据证明 L2 能大幅提升性能」 | **作废** | 与用户 2026-12-06 裁定冲突；L2 已由 DA64 定义，不再等「过硬证据」放行 |
| 15 | `DA139（旧 decision-log.md:18）`（DA63 表 门禁 行） | 「**门禁** ｜ **不放宽**。5% ⇒ ≤1.745 s…」 | **收编 → DA65** | DA65 已放宽 cycle 口径；该行其余限定（双周期）保持 |
| 16 | `DA57（旧 decision-log.md:1296）`（DA50 §尚未拍板） | 「…A6 L2 方向、C1…C2…」 | **收编 → DA64** | A6 关闭；C1/C2 是 decision-log 待决项，仍待决，且必须带前缀引用（`STAGE-INDEX.md` §2） |
| 17 | `DA50（旧 decision-log.md:1331）`（DA50 §全局状态「剩余」行） | 「…**A4/A5/A6/C1/C2 待决**」 | **收编 → DA64** | A6 关闭，其余仍待决 |
| 18 | `L1-G6-PERF-RECORD.md:38-46`（§1.2） | 「本轮 G6 认证：未通过」+ 门禁 1.745 s / 差值 3.47 s | **收编 → DA65** | 判定状态由 DA65 的 PASS 取代；历史数字不改（属 `GR-C7` 的 n=1 点估计，已自标） |
| 19 | `L1-G6-PERF-RECORD.md:58`（§1.3 表 L2-a 行） | 「热消费者循环进 Rust（L2-a…）｜**0（结构不可达）**…已停；原型已回退」 | **作废（作为 L2 判据）** | 该行判的是 **L2-a 形态**（只搬消费循环），其「已停」结论有效；但 L2 现为纵向切片（DA64），此行不再能推出「L2 不可行」 |
| 20 | `L1-G6-PERF-RECORD.md:69-70`（§1.3 尾） | 「唯一剩下的候选是**索引表 + FileBytes 的 bmgr 路径原生**（与 `semantic-boundary.md` §5 冲突，需单独裁决，未做）」 | **收编 → DA64** | 语义裁决方向已给（允许纵向切片）；该片的前置见 `STAGE-INDEX.md` §4 第 1 行 |
| 21 | `L1-G6-PERF-RECORD.md:370`（§6.1 表第 4 行） | 「**L2-b：索引表 + FileBytes 的 bmgr 路径原生**…**需单独裁决**；未做」 | **收编 → DA64** | 同上；「净收益未实测」的限定保留，不得据此宣称收益 |
| 22 | `L1-G6-PERF-RECORD.md:390-391`（§6.3 第 1 条） | 「**L2-b 语义裁决**…不能裁决则不再有路径」 | **收编 → DA64** | 裁决已做：`semantic-boundary.md` §5 是范围收窄依据，不是否决依据 |
| 23 | `design/semantic-boundary.md:61`（§5 判定） | 「**Rust 只承担存储、Java 保留语义**——方向可行；但『Rust 重写语义层』不可行」 | **收编（作为 L2 的**范围收窄依据**，不是否决依据）** | L2 已收窄为业务域纵向切片（DA64），§5 三条障碍变成每片必列清单 |
| 24 | `design/window-abi-plan.md:3` | 「口径：门禁不放宽（ON−OFF ≤ 1.745 s），L2 默认不动」 | **作废** | 两个前提均已变更：门禁按 DA65 放宽；L2 按 DA64 定义。该文档的 ABI 设计与 §2.5 约束不受影响 |
| 25 | `design/window-abi-plan.md:120` | 「…L2 undo 记录粒度不变」 | **保持** | 纵向切片只改迁移切法，不改 undo 粒度 |
| 26 | `design/window-abi-plan.md:122` | 「L2 看到的是逐条 old-value…不看到页」 | **保持** | 同上，边界约束不变 |
| 27 | `design/window-abi-plan.md:192` | 「L2 文件格式与 API 不变」 | **保持** | 同上 |
| 28 | `design/l1-b1-design.md:49-50` | 「`chained.rs` 实现…**完整**磁盘格式（DA51 采纳建议 1，**因 L2 要迁 NodeMgr**…）」 | **收编 → UC-C1** | 技术结论（必须做全格式）不变；但 `NodeMgr`/节点格式属 **L0 存储内核**，归属契约单元 `UC-C1`（`rust-core-boundary-contract.md:132`），不属 L2 |
| 29 | `evidence/l1-btree/g6/da63-wave4/raw/window-abi-plan.md:3` | 与 #24 同文的**取证副本** | **不改（取证原文）** | 该文件是 da63-wave4 轮次落盘的逐字副本，属证据产物，不得回写；引用时以 `design/window-abi-plan.md:3` 的标注为准 |

### 未覆盖 / 说明

- 上述 29 条覆盖 lead 指定的全部位置（`l1-design.md` §8 与 A6、`l2-planning-assessment.md` §0/§3/§2.6、`endgame` `:165-166`、
  `decision-log.md` DA63 与 A6/A4/A5/C1/C2 待决项、`L1-G6-PERF-RECORD.md` §1.2/§1.3/`:58`/`:370-394`、`semantic-boundary.md` §5、
  `window-abi-plan.md` `:120,122,192`、`l1-b1-design.md` `:49-50`），另加两处 lead 清单外的自查发现：#1（`l1-design.md:4` 状态行）、
  #2（`l1-design.md:125` 门禁数值）、#15（`DA139（旧 decision-log.md:18）` DA63 门禁行）、#29（证据副本不改的登记）。
- 行号以 2026-12-06 加注**前**的原文为准；加注只在原文段落之后插入引用块，不移动、不改写原文行。

### 状态

- 已落地：29 条全部在原文处加注（`作废（DA66）` / `收编（DA66 → DA64）` / `收编（DA66 → DA65）` / `保持（DA66）`），
  可用 `grep 'DA66'` 全量定位。
- 契约登记落在 DA64 的「契约登记」行；契约文件头另加一行指向 DA64 与本清单。

---

## DA67 — L2 切片编号体系 `LS-n` 与 LS-1 立项：D2 例外、片完成=到 M3、错误分类债务（2026-12-06）

依据：用户 2026-12-06 裁定（本轮治理口径）；DA64（L2 = 业务域纵向迁移）；`STAGE-INDEX.md` §2/§3/§4.1；
`rust-core-boundary-contract.md` §3.2/§5；片设计 `design/l2-slice-memory.md`（§2 范围、§6.1 阶段、§9 待裁定项、
§10 已落地骨架，**〔已回退，见下方追记〕**）；已落地骨架 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/NativeMemoryBackend.java`（新，**未跟踪**，**〔已删除，见下方追记〕**）、
`…/mem/MemoryBlockDB.java`（改，M1 骨架，`L2_NATIVE_BYTES = false`，**〔已回退，见下方追记〕**）。

> **更新（DA67 追记）**：本段「已落地骨架」的表述已作废——用户改口径「L2 先摸底，不着急动手」，
> 实施者已回退：`MemoryBlockDB.java` 已 `git checkout --`、`NativeMemoryBackend.java` 已删除。
> `LS-1` 现状为「已立项；摸底中；代码零改动」。原句保留于此以便取证。

### 决定

| 项 | 裁决 |
|---|---|
| **LS 编号体系** | 新增一套**不与既有撞名**的编号 **`LS-n`**（L2 Slice），与 `UC-C1…UC-C4`（内核单元）、`GR-C1…GR-C9`（证据治理）、`CC-C0…CC-C4`（消费侧）、裸 `C1`/`C2`（待决项）**不互替**。登记：`LS-1`、`LS-2`、`LS-3`（后两者「候选，未立项」）。编号表落在 `STAGE-INDEX.md` §4.1，消歧行落在 §2。 |
| **`LS-1`** | `MemoryManager`（本树无 `MemoryManager` 类，实现是 `MemoryMapDB implements Memory, ProgramDBModule`）/ `ghidra.program.database.mem`：`MemoryBlockDB` 的块字节平面 + `MemoryMapDB` 的地址映射表（`Memory Blocks` / `Sub Memory Blocks`）。当前状态：**已立项；摸底中（代码零改动，骨架已回退）**。 |
| **`LS-2` / `LS-3`** | `Listing` / `program.database.CodeManager`、`SymbolTable` / `program.database.SymbolManager`：**只占编号，候选未立项**；立项须补「范围 + 前置 + 验收口径来源」并记 DA。 |
| **片完成判据** | **片不算完成直到 `M3`（表所有权）落地**。阶段划分 `M1` 只读 → `M2` 写 → `M3` 表所有权，逐阶段的判据写在**片设计文档**里（`design/l2-slice-memory.md:103-128`），`STAGE-INDEX.md` 只引用不复述。`M1`/`M2` 是片内进度，不得记为该片完成。 |
| **「同片」的解释**（答片设计 §9-1） | `STAGE-INDEX.md` §3 准入第 4 条要求「表 + manager + 分析逻辑同片迁移」，该「同片」= **同一片交付内的 `M1`→`M3` 三个阶段**，不要求在同一个 PR 内把表行也下沉。但代价是：**该片在 `M3` 落地前不算完成**，不得拿 `M1`/`M2` 的合入记完成度，也不得据此通过 §3 判据。 |
| **D2 例外确认**（答片设计 §9-2） | **确认**：C1 已交付的「页/链在 native、块行在 Java」属于 `rust-core-boundary-contract.md` §4-D2（`:112-115`）允许的例外——D2 禁止的是「部分结构 native、部分 Java 但**共享文件写入**」，而本情形中**页与链的所有权已整体归内核**（`UC-C1` 已交付并过契约测试），不存在「同一结构一半一半」。块行（`Memory Blocks` / `Sub Memory Blocks`）整行由 Java 读写，与内核不共享写入面；`M1`/`M2` 期间 native 路径**不得写任何表行**（`design/l2-slice-memory.md:128`）。`M3` 落地后该例外自然消失（表行也归内核）。 |
| **契约 §5 登记**（答片设计 §9-3） | `rust-core-boundary-contract.md` §5 增行：级别 `LS`、单元 `LS-1` `program/database`（内存块字节与地址映射）、状态「已立项、摸底中（代码零改动）」。**该行只登记编号与状态，不构成契约对 L2 的条款覆盖**；L2 条款是否写入契约仍按 `STAGE-INDEX.md` §5① 判定。同时在 §5 表下注明「`UC-*` 是内核单元、`LS-*` 是业务切片，两者不互替」与「任何 LS 片的 O1–O5 解释写在片设计文档里，不在契约里逐片复制」。 |
| **与 DA64 的关系** | **DA64 定义 L2 是什么**（业务域纵向迁移、不可拆的片）；**DA67 定义 L2 怎么切片、怎么记编号**（`LS-n` 体系 + `M1`→`M3` 片内阶段 + 完成判据）。DA67 **不改 DA64 的任何结论**（L2 的定义、A6 关闭、L1′ 不再是前置、收益数字不得引用均不变），也不改 DA65 的门禁口径。 |

### 债务登记（本轮只登记，不改代码）

| # | 位置 | 现状 | 权威口径 | 清偿时机 |
|---|---|---|---|---|
| 1 | `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java:1437-1461` —— `private static void check(Loader lib, int rc, String export) throws IOException` | `GN_E_ILLEGAL_STATE` / `GN_E_INTERNAL` 落入 `default` → `throw new IllegalStateException(text)`（`:1456-1459`）；`GN_E_BAD_HANDLE` → `IllegalStateException("Invalid native table handle")`（`:1449-1450`）；`GN_E_BUFFER_TOO_SMALL` → `IOException`（`:1454-1455`） | 契约 §3.2（`rust-core-boundary-contract.md:69-79`）：`invalid_state` → `AssertException`（可重试）；只有 `io` 允许置粘性 `corruptedState` | **不改代码**。`LS-1` 的 `M3` 打开 `gn_table_*` 之前必须按 §3.2 重写该映射，并补契约 §6.4 的错误码对照用例（先红后绿）。在此之前，新代码一律以 §3.2 为唯一权威（片内 `NativeMemoryBackend.check` 已按 §3.2 写）。 |

### 对片设计文档 §9「需裁定项」的答复范围

- **已答**：§9-1（「同片」= `M1`→`M3`，片完成=到 `M3`）、§9-2（D2 例外确认）、§9-3（契约 §5 增行，只登记不写 O1–O5）、
  §9-4（错误分类：§3.2 是权威，`NativeTableStorage.check` 是待清偿债务）、§9-6（编号：`LS-n` 由治理侧给，落在 `STAGE-INDEX.md` §4.1）。
- **未涉及**：§9-5（`NativeAvailability` 不存在）——本 DA 不裁决，D1 的状态查询面仍按 D1 原文待实现。

### 状态

- 已落地：本 DA + `STAGE-INDEX.md`（§2 消歧行、§3 末段完成判据、§4.1 LS 编号表）+ `rust-core-boundary-contract.md` §5（1 行 + 2 条注）。
- 代码零改动。`LS-1` 现为「已立项；摸底中」：实施者的骨架改动已回退（`MemoryBlockDB.java` 已 `git checkout --`、`NativeMemoryBackend.java` 已删除），
  故不存在任何已落地骨架或接线点，亦不得以骨架作为「L2 已开工」的证据（`STAGE-INDEX.md` §1 L2 行仍记「未开工」）。
- 追记：范围重叠已裁定（见 §4.1 注与 §4 第 1 行指针）——`MemoryBlockDB` 整体归 `LS-1`，`FileBytes` 与索引表留 §4 第 1 行。
- 追记（债务表附注）：债务表第 1 行末的括注「片内 `NativeMemoryBackend.check` 已按 §3.2 写」随骨架回退失效（该文件已删除）；
  债务本身与「§3.2 是唯一权威」不变。

> **更新（DA67 追记）**：上列第 2、3 条原为「代码零改动。`LS-1` 的 M1 骨架来自实施者既有改动，**未提交**，且 `L2_NATIVE_BYTES = false` 使其无可达路径——本 DA 不以它作为「L2 已开工」的证据（`STAGE-INDEX.md` §1 L2 行仍记「未开工」）。」与「未裁定：`STAGE-INDEX.md` §4 第 1 行（索引表 + `FileBytes` / `MemoryBlockDB` 字节读路径）与 `LS-1` 在 `MemoryBlockDB` 上的范围重叠，见 §4.1 的「待裁定」注。」
> 现按用户 2026-12-06 改口径与范围重叠裁定改写；原句保留于此以便取证。

---

## DA68 — LS-1 M2 开工：D8 前置只对 M3 生效、M2 范围按实测收窄（2026-12-07）

依据：用户 2026-12-07 批准「先 B（把 D8 解释为只对 M3 生效）再跑写流量探针」；片设计新增 §10
（`design/l2-slice-memory-design.md:137-176`）；M1c 实测（`FileBytesWritePathTest`，提交 `03bd2f6232`，合并 `4922c4136b`）。

### 决定

| 项 | 裁决 |
|---|---|
| **D8 的解释** | 「M2 开始写之前必须先有 C2 设计文档」**只对 M3 生效**。M2 写的是字节，不分配 record number、不碰三张表的行编码；C2（字段键表 + record number 分配/回收）是 M3 表所有权的前置，不是字节写入的前置。D8 原文不改，解释记在本 DA。 |
| **M2 范围（修正 §6）** | `putByte/putBytes` 的 mem 层批写原语（`gn_mem_put_into`，语义 = Java 的续写 + 块尾静默截断）+ 写后镜像失效（D12）+ 双向等价判据。**「增量镜像」从 M2 移出**（D13）：结构操作仍走全量 `reload`，增量单独立项——理由与 §5-D3「增量是 bug 的主要来源」相同，且结构操作在语料 import 中的频次尚未测。 |
| **第一步** | 写流量探针：notepad++ 语料 import + 打开，统计 `MemoryBlockDB.putByte/putBytes` 的调用次数与字节数并按载体分类。数据决定 M2 是「性能项」还是「正确性项」。 |
| **与 §6 放行条件的关系** | §6 M2 行的「C2/C3 设计已批准」改为「C2 设计批准只作 M3 的门」；其余三项（双向等价、`split/append` 链形状、测试同绿）不变，写在 §10.5。 |

### 状态

- 设计已改：`design/l2-slice-memory-design.md` §10（新，含 §10.4 探针实测与 §10.6 交付记录）。
- 探针已跑（2026-12-07，`l1/mem-m2`，证据 `evidence/l1-mem/20261207-mem-write-probe/`）：语料 import 与打开对 `MemoryBlockDB.putByte/putBytes` 的调用为 **0 次**，写量全部落在链级（169 MB / 267 MB），链级写入已由 C1 在内核完成。据此用户裁定走 **M2-lite**。
- 代码：`gn_mem_put_into` **未实现**（无性能收益，不做）；「写后镜像失效」由 Java 侧的既有 gating 语义覆盖（写后该层非稀疏 ⇒ 不再路由内核），由新测试钉住。M1c 的测试在 `master`（`4922c4136b`），M2-lite 的测试在 `l1/mem-m2`。

---

## DA69 — UC-C2 设计草案提交：记录号与字段键（2026-12-07）

依据：用户 2026-12-07 选择「先量测现状、再写 C2 设计」；契约把 C2 登记为「记录号分配/回收 + 字段键表」，判据「差分 trace + 文件字节」（`rust-core-boundary-contract.md:134-141`）；M3 被 D8 挡着（`design/l2-slice-memory-design.md:154`，DA68）。设计正文：`docs/programdb/design/uc-c2-record-keys.md`。

### 读代码得到的事实（写进设计，不靠推测）

| 事实 | 引用 |
|---|---|
| 记录号由**调用方**算：`getKey() = getMaxKey() + 1`，约 29 处分配点 | `db/Table.java:815-821`；`FileBytesAdapterV0.java:82`、`BookmarkDBAdapterV3.java:209` 等 |
| 高水位持久化在 master record，随事务走 | `db/TableRecord.java:236`；`db/Table.java:1310-1313`、`:266` |
| 删除不回收，内核删除也无墓碑 | `db/Table.java:1422-1467`；`native/db/table.rs:335-341` |
| 内核无计数器、无自由表，只做 `rows.insert(key, body)` | `native/db/table.rs:90-100`、`:309-329` |
| 内核只认 `key_type == 3`（long） | `native/db/ffi_table.rs:94-96` |
| `schema_version` 收到即丢 | `native/db/table.rs:234-239`；`ffi_table.rs:219-222` |
| 行体不含 key（故文件字节看不见 key 行为） | `db/DBRecordCodec.java:36-39` |
| 白名单是 schema 谓词，不是表名清单 | `db/NativeTableStorage.java:548-553`；`DBRecordCodec.java:242-265` |

### 决定

| 项 | 裁决 |
|---|---|
| **D1 记录号归谁** | 仍由 Java 独占分配；内核不加计数器、不加自由表。把计数器搬进内核会造出第二个真相，违反契约 D1。 |
| **D2 回收** | 「删除不回收」写成硬不变量并加测试（删后插入必须严格单调）。将来若要回收（自由表 + 回收顺序 oracle），单独立项。 |
| **D3 字段键表** | 留在 Java，写入契约「不迁移清单」；`key_type != 3` 的拒绝升格为契约行为。 |
| **D4 schema_version** | 现状是死参数；本轮只记账不改行为（改动会引入错误码与旧库兼容问题）。 |
| **D5 游标失效** | 由 Java 的 `modCount` 负全责；内核游标无失效概念，加测试钉住。 |
| **D6 回滚复用** | 回滚后允许复用已发出的 key（现状语义），且必须可观察——文件字节看不见，故判据是事件序列。 |
| **D7 差分 trace** | 记 `(table, event, key, bytesLen, txnId)` 事件流，按事件序排序；文件字节降为二级判据（并排除每次运行都变的 id 字段）。 |
| **D8 rebuild** | 留在 Java；`Table.rebuild` 的 maxKey 扫描方向性偏离（`:529-531`）登记为已知偏离，防止内核照抄。 |

### 状态

- 设计**草案**已落库（`docs/programdb/design/uc-c2-record-keys.md`），代码未动、测试未动。
- **M3 放行条件**：本文被裁决 + D1/D2/D5/D6/D7 各有可执行的测试设计；M3 第一步是让 trace 跑起来，不是换引擎。
- 未决四项（schema_version 校验、记录号回收、rebuild 下沉、`IndexField` 比较下沉）列在设计 §5。

---

## DA70 — 最终目标定稿：Rust 版 Ghidra 引擎的三种部署形态（2026-12-07）

> **修订（2026-12-14，DA171）**：本条的 T1 表述（「引擎 + Java 兼容壳、Java 进程为主」）已被 T1 目标规格修订为「Rust 拥有全部非 UI 语义、Java 保留签名级镜像薄壳」。三种形态与「引擎自足」「格式不得分叉」等硬约束不变。原文保留以便取证；差异登记见 `design/t1-target-spec.md` §8。
>
> **追加（2026-12-14，DA172）**：本条「壳的定位改写」一行里的「理由收窄为 oracle 与 T1 兼容模式」——其中**「T1 兼容模式」已作废**：DA172 裁定 Java 引擎 oracle-only（只进测试树、不进产品发行物），契约 §1.3 / §4-D1 / §4-D2 已同步修订。

### 背景

此前记录的目标是「存储层换成 Rust，同时保留 Java 兼容壳」，据此 UC-C2 的 D1 把记录号分配留给壳，并在 §7 写明「服务 T1、不服务脱壳运行」。用户本轮明确了目标的完整形状，故这条口径需要改写。

### 原话（用户 2026-12-07）

> 我解释一下最终目标，记下来：我要实现一个rust版的ghidra引擎。这个引擎可以与java兼容壳配合，以java进程为主，兼容原版ghidrascript；也可以实现一个rust进程，嵌入jvm来兼容ghidrascript；也可以单纯作为一个逆向库，使用任意其他语言来调用

### 决定

| 项 | 裁决 |
|---|---|
| **目标重述** | 最终交付物是**一个 Rust 版 Ghidra 引擎**，具三种部署形态：**T1** 引擎 + Java 兼容壳（Java 进程为主、兼容原版 `GhidraScript`）；**T2** Rust 进程内嵌 JVM（只为跑 `GhidraScript`/兼容层）；**T3** 纯库（无进程无 JVM，任意语言经 FFI 调用）。 |
| **引擎自足（硬约束）** | 契约新增 §1.4。任何正确性/持久化语义不得以「Java 侧在场」为前提。今天由壳拥有的四件事——记录号分配、游标失效、`schema_version` 校验、复合键比较——在终态都必须能在无 JVM 进程里正确工作。 |
| **壳的定位改写** | Java 层从「兼容宿主的拥有者」改为「适配器 + 永久 oracle」。§1.3「Java 引擎永久保留」不变，但其理由收窄为 oracle 与 T1 兼容模式，**不再是「语义的唯一实现」**。 |
| **UC-C2 的定位** | 降级为**过渡契约**（服务 M3 / T1）。新增 §8 终态差距表，逐条登记 D1–D7 的终态要求与阻塞点；§7 的结论改为「服务 T1，不服务 T2/T3，缺口已登记」。 |
| **新增待立项单元** | **C2-b：master 表 + 记录号计数器迁移**（D1 的终态解，阻塞点是计数器住在 `db/TableRecord.java:236` 而行被白名单排除）。**C5（候选）：内核复合键比较**（D3 的终态解）。**C6（候选）：引擎侧游标失效语义**（D5 的终态解）。三者都只登记编号与触发条件，不排期、不改代码。 |
| **`M3` 是否等它们** | **不等**。`put(key, bytes)` 的 key 是参数，将来加 `next_key` 是增量 API；M3 不返工。顺序仍按 `UC-C2` → `M3`。 |
| **格式分支禁令** | 三种形态读写同一份库文件，不得按形态分叉格式（否则 O1 失效）。写进契约 §1.4 第 4 条。 |

### 与既有裁决的关系

- **不改 DA67**：`LS-n` 编号、`M1`→`M3` 阶段、片完成判据均不变。
- **不改 DA68/DA69** 的 M2 范围与 C2 事实表；只把 C2 的性质从「契约」改为「过渡契约」。
- **DA64「L2 是业务域纵向迁移」** 不变，但新增一层含义：域迁移的终点要满足 §1.4 的引擎自足，不能停在「壳代算」。

### 未决

1. T3 的库形态是否必须能打开 **Ghidra 原生工程库**（决定「格式兼容」是否是引擎级硬要求，还是库自带格式）；
2. T2 内嵌 JVM 的 `GhidraScript` 兼容边界（原版 API 全量，还是脚本常用子集）；
3. T1/T2 是否需要并存于同一二进制（形态裁剪方式：feature flag / 动态库 / 子进程）。

---

## DA71 — T3 必须打开原生库；分阶段推进，当前阶段只做存储（2026-12-07）

### 背景

DA70 把最终目标定为三种部署形态后，留下两个未决：T3 是否要打开 Ghidra 原生工程库；T2 的 `GhidraScript` 兼容边界。用户本轮回答了第一个并给出节奏。

### 原话（用户 2026-12-07）

> 要能打开原生库，分阶段开发，当前阶段的目标是存储。API级桥有什么难点？

### 决定

| 项 | 裁决 |
|---|---|
| **T3 的格式要求** | **必须能打开 Ghidra 原生工程库**。即格式兼容从「库自带格式也可以」变成**引擎级硬要求**：master 表、`TableRecord`、索引表（`IndexField`）、各域 schema、`.gbf`/`.prp` 容器、`schema_version` 语义，终态都要引擎自己解析。 |
| **节奏** | **分阶段**；当前阶段目标 = **存储**。T2/T3 的 API 面不进入本阶段范围。 |
| **C2-b / C5 的定位** | 由「候选」改为**终态必须、当前阶段不做**：C2-b（master 表 + 记录号计数器）、C5（内核复合键比较）。C6（引擎侧游标失效）仍是候选，取决于将来 API 面是否外露游标。 |
| **API 桥盘点** | 落在 `docs/programdb/design/api-bridge-notes.md`：区分 **T2-a 镜像**（Java 保留对象模型，桥 = 现有 FFI，工程量 ≈ 0）与 **T2-b 真桥**（Rust 重写对象模型，8 个难点）。当前阶段只需 T2-a。 |
| **对本阶段的反向约束** | 存储阶段虽不做桥，但 **ABI 不得引入 JVM / 全局单例 / `Application` 依赖**（契约 §1.4 第 3 条），否则 T3 会被这层依赖拖住。 |

### 关键事实（本次实测，供将来引用）

- `ghidra.program.model` 695 文件 ≈ 7,200 条 `public` 方法声明；`ghidra.program.database` 383 文件 ≈ 3,600（粗计，正则数声明行）。
- `Ghidra\RuntimeScripts\support\launch.properties:8`：`VMARGS=-Djava.system.class.loader=ghidra.GhidraClassLoader`。嵌入 JVM 必须在 `JNI_CreateJavaVM` 时带此属性，且一进程一 JVM。
- `Ghidra\Features\Base\src\main\java\ghidra\app\script\GhidraScript.java:143` `protected GhidraState state;`、`:147` `protected Address currentAddress;`。脚本依赖**字段注入**，proxy 必须是真类。

### 未决

1. T2 的 `GhidraScript` 兼容边界（原版 API 全量 / 脚本常用子集），等存储阶段结束后再定；
2. T1/T2 是否需要并存于同一二进制（feature flag / 动态库 / 子进程）。

---

## DA72 — 修正形态的阶段定位：T1 过渡、T2 终态、T3 暂缓（2026-12-07）

> **修订（2026-12-14，DA171）**：阶段定位（T1 过渡 / T2 终态 / T3 暂缓）不变；「T1→T2 是形态切换」被细化为「T1→T2 只改进程归属、JVM 生命周期与脚本宿主装载三项，语义零迁移」。T1 的语义归属见 `design/t1-target-spec.md` §1。原文保留以便取证。

### 原话（用户 2026-12-07）

> 修正一下：以java进程为主是过渡阶段，以rust进程为主是最终目标，作为一个通用逆向库暂缓

### 修正内容

| 项 | DA70 的表述（作废） | 修正后 |
|---|---|---|
| T1（Java 进程为主） | 三种并列形态之一 | **过渡阶段（当前所在的这一段）** |
| T2（Rust 进程为主 + 内嵌 JVM） | 并列形态之一 | **最终目标** |
| T3（纯库） | 并列形态之一 | **暂缓**；其唯一硬要求「能打开 Ghidra 原生工程库」已并入 T2（DA71） |

### 推论

1. **「引擎自足」从远期要求变成终态要求**：T2 的核心进程是 Rust，JVM 只为 `GhidraScript` 兼容而存在。若 JVM 不是**始终在场**，则打开库、读表、分析都必须在无 JVM 时正确工作 ⇒ 契约 §1.4 第 1 条不能打折。
2. **C2-b（记录号）、C5（复合键）仍是终态必须**，不再是「等 T3 才做」；但都排在当前存储阶段之后，M3 不依赖它们。
3. **API 级桥的权重上升**：T2 是终态 ⇒ `api-bridge-notes.md` 的 T2-a/T2-b 之分变成关键路径的判断题，而不是「将来再说」。判据是那一句：**JVM 是否只在跑脚本时存在**。
4. **T3 暂缓不等于格式要求放松**：原生库兼容是 T2 的前提（T2 也要打开原版工程的库）。

### 未决（新增）

1. **JVM 是否可选**（只在跑脚本时加载？还是常驻？）——决定 C2-b/C5/游标失效是否进入关键路径；
2. **反编译器归属**：沿用现有 C++ `decompile.dll`（Rust 经 FFI 调）还是重写——这是 T2 里唯一比存储更大的工程块；
3. T2 的 `GhidraScript` 兼容边界（原版 API 全量 / 脚本常用子集）。

---

## DA73 — 反编译器保持 C++/FFI；JVM 摆放按「对象模型归属」判定（2026-12-07）

### 原话（用户 2026-12-07）

> jvm按需和常驻有什么区别。反编译器保持c++

### 决定

| 项 | 裁决 |
|---|---|
| **反编译器** | **保持现有 C++（`decompile.dll`），Rust 经 FFI 调用，不纳入 Rust 迁移范围**。这是终态里唯一明确不重写的大件；若将来要动，须单独立项并写 ADR。 |
| **JVM 摆放的判据** | 四种摆放（R 常驻 / L 延迟 / S 子进程 / P 代理）见 `design/api-bridge-notes.md` §5。**判据是「对象模型归谁」，不是「JVM 在不在」**。一个进程只能建一次 JVM（`JNI_DestroyJavaVM` 实际不可靠），故「按需」只能表现为 L 或 S。 |
| **当前阶段** | 仍是存储（T1 路线）。JVM 摆放的选择不改变当前工作，只影响 ABI 是否为「引擎自足」留口。 |

### 未决（保持不变）

1. 终态是否承诺「无 JVM 依赖」（= 走 P，或 S 隔离）——决定 C2-b/C5/游标失效是否进关键路径；
2. T2 的 `GhidraScript` 兼容边界（原版 API 全量 / 常用子集）。

---

## DA74 — 路线确认：R/L 为中间态、P 为终态形状；承诺无 JVM 依赖（2026-12-07）

> **注（2026-12-14，DA172）**：本条「契约冲突登记」一行登记的「走到 P 后，契约 §1.3 需改为测试树内的 oracle，可不出现在发行物；本轮不改」**已关闭**：DA172（owner 裁定 oracle-only）已改写契约 §1.3 / §4-D1 / §4-D2。§6 差分矩阵补「自证用例」一项仍未处置。原文保留以便取证。

### 原话（用户 2026-12-07）

> 没错，R/L 是必经的中间态，P 是这条路走到底的形状

### 决定

| 项 | 裁决 |
|---|---|
| **终态承诺** | **承诺「无 JVM 依赖」**：引擎语义（存储、程序模型、分析）最终不依赖 JVM；JVM 只在执行 `GhidraScript`/插件时作为兼容宿主（`api-bridge-notes.md` §5 的 L → 按需）。 |
| **路线** | `docs/programdb/design/rust-engine-roadmap.md`：**A 存储 → B 程序模型 → C 分析 → D 脚本宿主**，逐块下沉，Java 侧缩成 shim；无「重写日」节点。 |
| **阶段 A 的附加约束** | ① ABI 不得写死「壳拥有语义」的形状（记录号将来要能由引擎自持）；② ABI 自足（无 JVM/`Application`/单例依赖）；③ 每个 `M3` 必须留下「无 JVM 可读」的证据；④ oracle 仍是 Java 引擎（§1.3 不变）。 |
| **契约冲突登记** | 走到 P 后，契约 §1.3「Java 引擎不得删除」需改为「测试树内的 oracle，可不出现在发行物」；§6 差分矩阵需补「自证用例」。两者**在 B/C 边界前解决**，本轮不改。 |

### 不动的东西

阶段 A 的当前工作（C2 裁决 → `M3`）不受影响；`LS-n` 编号、`M1`→`M3` 阶段、片完成判据（DA67）不变。

### DA75 M3 的基线：内存表早就在内核里（2026-12-07）

### 证据
`docs/programdb/evidence/l1-mem/20261207-m3-table-baseline/`（`on.txt`、`off.txt`、`analysis.md`），探针 `Ghidra/Framework/DB/ghidra_scripts/TableReport.java`。

### 事实
`Memory Blocks` / `Sub Memory Blocks` / `File Bytes` 在 `nativeTable=true` 下已由内核服务（53 表中 48 张内核，剩下 5 张恰好是非长键 schema）。判定谓词 `NativeTableStorage.isWhitelisted`（`:548-553`）只排除 `TableRecord` 自身，不排除内存表，因此这与 `M1` 的开关无关。

### 决定
1. `M3` 从「把行搬进内核」改为「证明行等价 + 收口所有权边角」（`l2-slice-memory-design.md` §11）。
2. M3 的第一件工程物是 **D7 trace**，不是引擎改动。
3. 退出判据以 §11.4 为准，其中「Rust 侧无 JVM 读库」是 DA74 ③ 的落地。

### 不动
`LS-1` 仍在 `M3` 阶段；§10 的 M2-lite 结论不变；C2 的 D1–D8 不改。
### DA76 行级 trace 的位置、形状与第一份结果（2026-12-07）

### 决定
1. 仪器落在 `db/TraceSink.java`，抓点在 `Table`/`DBHandle`（两引擎共用层），由 `-Dghidra.db.trace=<path>` 打开，默认完全关闭。
2. **import 级 trace 不作判据**：同引擎两遍已差 0.24%（6,988/2,969,339 行），跨引擎 0.23%，两者同量级——工作负载本身行级不确定，无法用它证明等价。
3. M3 的等价判据改为**确定性驱动**（`MemTableTraceDriver.java`）：两引擎 trace 逐字节相同（116 行）。

### 证据
`docs/programdb/evidence/l1-mem/20261207-m3-trace-pair/`；`:DB:test` 483 tests / 0 failed / 28 skipped。

### 不动
§11.4 第 2–4 项（JUnit 化记录级差分、两引擎库互读、无 JVM 读库）仍未做；M3 判定不变。
### DA77 记录级差分通过 + 门禁脚本的假绿来源（2026-12-07）

### 决定
1. M3 的记录级等价判据落在 ghidra.program.database.mem.MemoryBlockRecordDiffTest（4 条用例）：两引擎同一工作负载各自存盘、重开、按 key 顺序 dump Memory Blocks / Sub Memory Blocks / File Bytes 三张表 —— 逐行相同；并把 D2（删除不回收号）、D5（写后旧迭代器必须拒绝或收敛）、D6（回滚后复用被回滚的号）从文档变成可执行测试。
2. 门禁改用 docs/programdb/tools/native-mem.init.gradle：
ative-table.init.gradle 的 -Dghidra.db.native.buffers.dll 从未生效（加载器优先 Application.getOSFile() 的模块副本），build-id 守卫因此拿模块副本比对测试 DLL 的哈希而静默降级 Java —— 用该脚本跑 :SoftwareModeling 用例等于 Java 对 Java。新脚本把模块副本的哈希写进 `build/resources/main`，保证「被比对的 DLL 就是被加载的 DLL」。

### 证据
`ghidra.program.database.mem.*` 80 tests / 0 failed / 0 errors / 0 skipped（native 真的在场）；`:DB:test` 494 tests / 0 failed / 10 skipped。

### 不动
§11.4 第 3 项后半（native 存盘后由 native 侧读回）、第 4 项（Rust 侧无 JVM 读库吐内存行）、第 5 项两条全量非退化仍待做；M3 判定不变。

---

## DA78 M3 第 3 项闭环、所有权审计、第 4 项范围（2026-12-08）

### 事实
1. `MemoryBlockRecordDiffTest.testEitherEngineReadsTheOthersFile` 通过（`dae1e289aa`）：两引擎各存一份库，再用两种引擎各读一遍，四份 dump 逐行一致；`ghidra.program.database.mem.*` 81/0/0/0。
2. 所有权审计：`MemoryMapDB` 仅缓存 `blocks`/`nameBlockMap`（`MemoryMapDB.java:77`、`:264-266`），失效入口 `invalidateCache(boolean all)`（`:197`），所有写经 `db.Table` ⇒ 当前无绕过 Java 的第二写者。
3. Rust 侧无 `MasterTable`/`DBParms`/`Schema` 解码；Java 侧 parms 缓冲是 buffer 0（`DBParms.java:143`、`:182`、创建 `:70`），master root 存在 parm 0（`DBParms.java:36`）。

### 决定
- M3 的 §11.4 第 3 项与 §11.2 第 3 项判定完成，结论写入设计 §11.7。
- 第 4 项（Rust 无 JVM 读库）按「打开 .gbf → 读 buffer 0 → master 表 → 表 root/schema → 解 schema → 吐内存行」推进；schema 字节解码（`Schema.write/read`）是其主体工作量，也是 T2「Rust 独立打开原生库」的第一块砖。

### 状态
M3 剩余：只剩第 4 项（Rust 无 JVM 读库）。第 5 项已复跑：:DB:test 494/0/0/10、:SoftwareModeling:test 1077/3/0/3（三条为既有 Sleigh 三连）。第 3 项、第 5 项与 `MemoryMapDBAdapterV3` 审计均已闭环，结果见设计 §11.7-§11.8。

---

## DA79 M3 第 4 项闭环：无 JVM 读库（2026-12-08）

### 事实
1. 新测试 `native/ghidra-native/tests/mem_rows_no_jvm.rs`：只用生产 ABI（`gn_bmgr_open` → `gn_bmgr_get_buffer(0)` → master 表 → `gn_table_iter_*`）打开 Java 存出的 `.gbf`，解析 `DBParms`（`[type:1][dataLength:4][version:1][parm..:int]`，parm 0 = master 根）与 `TableRecord` 行体（字段按声明顺序首尾相接），再打开 `Memory Blocks`/`Sub Memory Blocks`/`File Bytes` 三张表并逐行打印。
2. 与 Java 侧同一文件读出的 oracle 文本逐行比对：**324 行（3 + 320 + 1）逐字节相同**，0.02 s，进程内无 JVM、无 classpath、无 Ghidra 目录布局。
3. 该 fixture 原先 `File Bytes` 根为 -1、零行，File Bytes 的比较一直是空对空；已在工作负载加 FileBytes 块（`memory.createFileBytes("TRACE_FB", BASE + 3 * STRIDE, 0x280, …)`），File Bytes 现在有真根（326）与一行数据。
4. 读取器要求三张表各至少一行，空表直接失败；把 oracle 首行改一字节后测试立刻失败（比较是活的）。
5. 顺带发现：`cargo test --release` 中 `tests/table_persistent_engine.rs::default_build_opens_real_empty_table_and_rejects_disposed_bmgr` 在 `:128-131` 失败（`gn_table_close` 未被拒），把本片测试文件移走后仍失败 ⇒ 非本片引入；`table::close_table` 对已关闭槽返回 `Ok(())`，与该用例期望冲突。

### 决定
- M3 的 §11.4 五条退出判据**全部满足**，结论写入设计 §11.9；M3 主体收口。
- 无 JVM 读库的能力边界写明：证明「凭文件字节找回三张内存表且行与 Java 相同」，不证明「无 Java 也能写这些表」，也不等于「引擎能独立打开任意 Ghidra 工程」（那是阶段 B 的门槛）。
- `docs/programdb/evidence/**/*.bin` 属于可再生捕获，从索引中摘除并加入忽略；只在 README 留再生命令。

### 状态
M3 完成；`close` 对已释放管理器是否必须被拒，等表引擎负责方给口径（本片不改）。下一步：阶段 A 收尾评审 + 回写 `STAGE-INDEX`/契约中的 LS-1 状态。

---

## DA80 「管理器释放后 close 该不该被拒」的裁定（2026-12-08）

### 问题
`tests/table_persistent_engine.rs::default_build_opens_real_empty_table_and_rejects_disposed_bmgr` 在 master 上失败：它期望「buffer manager 被 dispose 之后 `gn_table_close` 必须返回 `GN_E_BAD_HANDLE`/`GN_E_CLOSED`」，实测返回 `GN_OK`。两种语义只能选一个，本片只能先报上来；用户 m05658「调查一下哪个能对齐到最终目标？技术问题你来定」。

### 事实（实测，临时探针跑完即删）
| 表状态 | get/put | close | dispose |
|---|---|---|---|
| 打开 | `GN_OK` | `GN_OK` | `GN_OK` |
| 已 close | `GN_E_CLOSED` | `GN_OK` | `GN_OK` |
| 管理器已 close | `GN_E_CLOSED`（"buffer manager is closed"） | `GN_OK` | `GN_OK` |
| 管理器已 dispose | `GN_E_CLOSED`（"table is closed"，表被隐式关闭） | `GN_OK` | `GN_OK` |
| 已 dispose | `GN_E_BAD_HANDLE` | `GN_E_BAD_HANDLE` | `GN_OK` |

即：`close`/`dispose` 只在一种情况下失败——句柄已经从槽表移除（`dispose` 之后）；其余状态一律幂等成功。

### 裁定
**选「拆卸无条件成功」这一侧，实现不改，测试与文档改。** 理由（按最终目标排序）：

1. **对齐终态的三形态**（DA70–DA74）：引擎将来要被 Java 壳、Rust 进程、以及任意第三方语言调用。拆卸是每个调用方都必须写的收尾动作；若 `close` 在「管理器先死」时失败，任何语言的调用方都得额外记录管理器的生死才能安全退栈——这正是「ABI 不得要求调用方持有引擎内部状态的影子」的反面。
2. **诚实性并未丢失**：真正的使用错误已经由 `get/put/delete/iterate` 报错（`GN_E_CLOSED`），而且区分「不可用」(`-3`) 与「不存在」(`-100`)。`close` 的返回码不承载正确性信息，它只是收尾确认。
3. **与既有口径一致**：`dispose` 早就被写成幂等（`l0-abi-draft.md:207`，理由是 Java 的 `dispose()` 允许重复调用）。`close` 与 `dispose` 同为拆卸，不该一个幂等一个不幂等。
4. 反过来做（close 必须被拒）的代价是：所有 `finally`-风格拆卸都要按状态分支，等于把引擎生命周期泄漏到每个调用点。

### 落地
- `tests/table_persistent_engine.rs`：该用例改为**逐状态钉死精确返回码**（表见上），顺带删掉了原来 `GN_E_BAD_HANDLE | GN_E_CLOSED` 这种「要么都行」的宽松断言——那正是让这条语义分歧藏了两天的原因。`cargo test --release --offline --test table_persistent_engine` 9/0。
- `docs/programdb/design/l1-table-dbrecord-design.md` §7.3 把 `gn_table_close` 一条换成上面的状态表。
- 内核 `src/` **未改**（实现本来就符合这条语义），所以没有牵动其他测试。

### 状态
已裁定并落库；M3 的全部退出判据不受影响（§11.4 第 5 项的全量非退化现在也干净了）。

---

## DA81 `LS-1` 状态写实、全领域表清单实测与 `LS-3`（符号域）立案

**日期**：2026-12-08　**裁决人**：用户授权自主执行（m05724「好的，开工，按这3步。我睡下了」）　**状态**：已落库

### 一、为什么先做状态写实（步 1）

`LS-1` 的 `M3` 已在 2026-12-08 完成（DA79），但 `STAGE-INDEX.md`、契约 §5 与 roadmap 仍有「M3 未开工 / 代码零改动 / L2 未开工」的旧表述。
治理文档口径不一，会让下一个片的前置判断建立在假状态上，所以先统一，并把已知债务一次性列清。

- 五处状态统一为「`M3` 已完成（DA79）」+ 债务指针：`STAGE-INDEX.md` §1 L2 行、§4.1 `LS-1` 行、§4.1 注解、契约 §5 `LS-1` 行、`design/rust-engine-roadmap.md` 阶段 A 行。
- 债务清单落 `design/l2-slice-memory-design.md` **§11.10**（六行表格）：`gn_mem_put_into` 未实现（探针实测块级写 API 0 次、链级 169–267 MB，对本门禁无收益）；增量镜像未做（D13）；`rebuild` 留 Java（D8，且 `db/Table.java:529-531` 的 maxKey 扫描方向写反、靠 `:540-542` 守卫未出事）；字段键表留 Java（D3，5 张非长键表）；「无 JVM 可读」证据目前是一次性测试；直写表需回灌 Java 的 `modCount`。

### 二、全领域表清单：表中数据早已在内核（步 2）

全分析语料（notepad++.exe）用只读探针 `TableReport.java` 量了一遍，证据目录 `evidence/l1-tables/20261208-0148-table-report-analysis/`（`tables.json` 机器可读、`tables.txt` 可读、`analysis.md` 判读、`source-hashes.json` + `command.txt` + `headless.log` 取证）：

- **62 张表，57 张 `engine=native`，5 张 `engine=java`，内核服务表总行数 768,624。**
- 仍在 Java 的 5 张全是**非长键**（`DBRecordCodec.isSupported` 要求 `useLongKeyNodes()`）：`Calling Conventions`（ByteField，2 行）、`DataTypeManager`（StringField，10）、`Program`（StringField，7）、`Properties`（StringField，1）、`Property Table`（StringField，24）。
- 大表全部在内核：`Instructions` 363,996；`FROM REFS` 128,286；`Data` 66,895；`TO REFS` 55,199；`Label History` 29,313；`Symbols` 27,044；`Function Data` 9,423；`Range Map - SCOPE ADDRESSES` 9,037；`Relocations` 13,234。

**判读三条**（写进 `analysis.md`）：

1. 业务域的「把行搬进内核」这件事**已经完成了**（不是「每个域都要搬一遍」）。`LS-1` 最后把表所有权从 Java 手里拿走的活，在别的域里对应的是「证明行等价 + 收口该域的 manager 边角」，不是新搬数据。
2. 因此选片判据从「谁的表还在 Java」换成「**谁的 manager 与 Java 侧缓存最危险**」——剩下 5 张表的障碍是 `LongField` 编码与内核复合键（`UC-C5`），与业务域无关。
3. 每个后续片的 `M3` 与 `LS-1` 同形：D7 驱动 trace + 记录级差分 + 双向读回 + 无 JVM 读行 + 所有权审计。

### 三、`LS-3` 立案：符号域（步 3）

**为什么不是 `LS-2`（`Listing`/`CodeManager`）**：`STAGE-INDEX.md` §4 第 3 行已把该片判为**下策**（重依赖、`CodeManager`/`InstructionDB` 代码量与依赖面未盘点、且是 `DecompilerSwitchAnalyzer` 竞态的作用面——在最不可靠的判据上做最重的迁移）。顺序规则见 §3 = 硬依赖 + 可回滚性，不看收益。

**为什么不是 data 域**：datatype 图与四指纹（instructions / functions / symbols / references）耦合最深，改动同时踩多个域的指纹判据，回滚成本最高。

**为什么是符号域**：按 §4 第 2 行「`program/database` 域纵向片 = 表 + manager + 频繁调用它的分析逻辑」来看，符号域边界相对可界定（一张主表 + 一张历史表 + 一个名字空间 RangeMap），且 `LS-1` 留下的两件证据工具（D7 trace、无 JVM reader）可以直接复用。

**已落**：`design/l2-slice-symbol-design.md`（提案，含范围/前置/三阶段/退出判据/风险/待勘定六项），并登记三处——`STAGE-INDEX.md` §4.1 `LS-3` 行列改为「立项（提案）」、契约 §5 新增 `LS-3` 行、roadmap 阶段 A 行改为「下一片 `LS-3`」。

**明确不做**：在 `§8` 六项待勘定回答之前不写 `LS-3` 代码；不动 `C2-b`／`UC-C5`（它们是「剩下 5 张非长键表」的债，排在业务域片之后）。

### 四、`dbdump`：无 JVM 读库从一次性测试变成工具

`LS-1` 的无 JVM 证据原本只活在一个测试里（`tests/mem_rows_no_jvm.rs`）。本轮把它提炼成可复用工具：`native/ghidra-native/src/db/native_reader.rs`（`Database::open` / `master()` / `rows()` / `dump()`，打开时缓存 `master_root` 以避开内核的 `locked buffer 0`）+ `src/bin/dbdump.rs`（`--list` / `--tables` / `--all`，输出与 Java oracle 同格式）。测试改为薄壳，复验：对既有 fixture 读 `Memory Blocks`/`Sub Memory Blocks`/`File Bytes` 三表 **324 行与 Java 导出逐字节相同**。

### 五、状态

已落库并提交；`cargo test --release` 453/0。阶段 A 的下一片为 `LS-3`（`M1` 未开工）。

---

## DA82 无 JVM 读取器放大到真实工程：57/57 行数一致、10 张表 9 张内容逐位相同

**日期**：2026-12-08　**裁决人**：用户授权自主决定下一步（m05948「再查一下，综合考虑最终目标和现阶段目标，我睡了，下一步你来定」）　**状态**：已落库

### 一、为什么先做这件事

`LS-1` 的「无 JVM 可读」证据此前只在合成库（三张表 324 行）上成立。按「硬依赖优先」，`LS-3` 的 `M3` 同样要求这条证据，若读取器在真实工程上不工作，正确答案是**先修内核**而不是开新片。所以先用一个全分析真实工程把读取器放大验证。

### 二、测量（只读，未改产品代码的行为）

- 素材：`notepad++.exe` 全分析，118 张 master 表、768,624 行、45,072,384 B 程序库。
- 行数：57 张 long-key 表读出行的数量与 Java `tables.json` **全部一致**（含 `Instructions` 363,996、`FROM REFS` 128,286、`Symbols` 27,044）。
- 内容：新增一对摘要工具（Rust `dbdump --digest`、Java `TableDigest.java`，同为 FNV-1a 64：每行 key 的 8 字节 + 每列「4 字节长度 / -1 表示无值 + 列值」），同一工程两边比对 10 张表，**9 张 key/body 摘要逐位相同**。
- 唯一缺口：`Symbols` 的行数与 `keyfnv` 相同、`bodyfnv` 不同（Java `e0d744d178eaeea8` vs Rust `388c49e307c03133`）。初判原因是稀疏列（列 5–14）在行体里**只写有值的项**，而 Java `getBinaryData(i)` 对空稀疏列返回零值/null 形态——两边「空」的语义不同。（**§六 查明：实际一半是读取器把扩展类型字节当成了稀疏列号，一半是没有给空稀疏列补零值；修复后摘要与 Java 完全一致。**）

### 三、顺带确认的三件事

1. 稀疏列的类型码是**齐全的**：`Schema.getEncodedFieldTypes` 先写全部列的类型，再用 `255`（`FIELD_EXTENSION_INDICATOR`）引出稀疏列号列表，所以「无 JVM 读稀疏表」在原理上可行，只是空值编码要对齐。
2. master 表里同名条目会重复：`Symbols` 出现 9 次 = 1 张主表 + 8 个二级索引，索引表键类型是 `51`/`52`；118 行清单里 60 张 `unsupported` 绝大多数是这些索引表。
3. 用 Java 打开再关闭会**滚动版本文件**（`db.1.gbf` → 只剩 `db.3.gbf`/`db.4.gbf`），内容不变；留证必须取目录里编号最大的那个。

### 四、裁定

1. **不开工新片前先补这一课**：`LS-3` `M1` 的第一件事从「消费者清单」改为「**钉死稀疏列空值的线上形状**」（对照 `db/DBRecordCodec.java:88-110` 与 `db/SparseRecord`），第二件才是消费者清单。`design/l2-slice-symbol-design.md` §8/§9.8 已按此改写。
2. **`M3` 出口证据口径升级**：以后每片用「同一工程、两边摘要相同」表达「内容等价」，比导出几十万行文本更可靠、更容易复跑。
3. `LS-3` 的排序结论不变（仍是符号域），因为缺口恰好落在符号表上——这正是「硬依赖优先」要暴露的东西。

### 五、状态

已落库并提交；`docs/programdb/evidence/l1-tables/20261208-0224-table-report-scale/` 留有清单、摘要、Java 侧输出与判读。
### 六、补充（2026-12-08 03:10）：缺口是读取器自己的错，已修复

`Symbols` 的 body 摘要差异查清了，原因不是「Java 与 Rust 对空稀疏列的语义不同」，而是 `db/native_reader.rs` 的两个缺陷：

1. **扩展段解析错位**：`Schema` 的编码是 `[全部列类型][255][扩展类型][扩展数据]`，扩展类型 `1` 是 `SPARSE_FIELD_LIST_EXTENSION`；读取器把 `1` 当成了第一个稀疏列号，导致列 1 被误判为稀疏、整行错位（`c1` 读成 null、`c2` 顶到 `c1` 的位置）。
2. **空稀疏列没有补零**：行体里没写的**固定宽度**稀疏列，Java 的 `DBRecord.getBinaryData` 返回该字段的零值（1/2/4/8/10 字节），只有变长类型（String/Binary）保持 null；读取器原来一律报「无值」。

修复后 `Symbols`（27,044 行）的 `keyfnv`/`bodyfnv` 与 Java 逐位相同（`4286ccb8672be8e6` / `e0d744d178eaeea8`），抽样 10 张表全部一致。

**结论**：`LS-3` `M1` 的第 0 项（稀疏列空值形状）已有确定答案，规则写进 `design/l2-slice-symbol-design.md` §9.8；符号域的记录级差分可以直接以「摘要相同」为判据，不需要逐列对照工具。
### 七、`M1` 第 1 项：消费者清单实测（2026-12-08 03:05）

在 `SymbolManager` 13 个入口插临时计数器（跑完回退），`notepad++.exe` 全分析一次导入共 **1,201,477 次**：

| 方法 | 次数 | 占比 |
|---|---|---|
| `getSymbol(long)` | 428,276 | 35.6% |
| `getPrimarySymbol(Address)` | 394,027 | 32.8% |
| `getSymbols(Namespace)` | 197,585 | 16.4% |
| `createMemoryFunctionSymbol` | 87,049 | 7.2% |
| `getSymbols(Address)` | 46,357 | 3.9% |
| `createLabel(…, Namespace, …)` | 28,809 | 2.4% |
| `getSymbols(String)` | 14,980 | 1.2% |
| `getSymbolsAsIterator(Address)` | 4,394 | 0.4% |
| 其余五个入口 | 0 | 0 |

同一语料**只打开**时总计 **1 次**调用。

**结论**：（1）符号域收益面只在分析，不在打开；（2）三条热路径全部经过 Java 私有二级索引
（§9.2），`M1` 的「取数下沉」只消除**取行**这一次跨界，索引仍留 Java，退出判据不得宣称
「符号域已脱离 JVM」；（3）写路径约 11.6 万次，`M2` 确定性驱动要按这个量级设计。
### 八、`M1` 第 2–6 项：表结构、缓存失效、历史写入、区间表、骨架（2026-12-08 03:35）

| 项 | 结论 | 位置 |
|---|---|---|
| 2 记录编码 | `Symbols` 15 字段、稀疏列 5–14、8 个二级索引、0 号键保留给全局命名空间；符号包**不使用 RBTree**（grep 0 命中），`Range Map - SCOPE ADDRESSES` 是普通长键表 `[To, Value]` + Java Value 索引 | §9.1 / §9.5 |
| 3 缓存失效 | 29 处 `cache.*`；失效触发 6 类（事务边界、移动符号、换语言、搬/删地址区间、替换数据类型、两条单条删除）；事件扇出顺序已列；`SymbolDB.equals` 是 id 优先的值比较，真正依赖引用同一性的只有 `GhidraClassDB.java:122`、`LibraryDB.java:69` 两处 | §9.3 |
| 4 历史写入 | 唯一写入点 `createLabelHistoryRecord`（改名写「old to new」），另有 move/delete 三个结构性入口 | §9.4 |
| 5 区间表 | 纠正 §6.2 的猜测：普通长键表 + Value 索引，复杂度在画区间算法 | §9.5 |
| 6 测试骨架 | `SymbolTraceDriver` 固定序列 + 两引擎摘要：`Symbols` 11,487 行 / `fnv=655ed9c8e4bb3fe9`、`Label History`（三列）11,502 行 / `fnv=361edc942f37ea37`，两引擎逐字节相同 | §9.9 |

**新增口径**：`Label History` 的 `User`/`Date` 是墙钟与当前用户，跨运行比较必须排除这两列，否则稳定的假红。
**仍未做**：`M3` 的「互相读回」与热查询（`getPrimarySymbol`/`getSymbols(namespace)`）覆盖；`M1` 的取数下沉本身尚未开始。
### 九、范围修正（2026-12-08 03:45，待裁决）

`Symbols` / `Label History` 的行**本来就由内核服务**（ON 腿 `engine=native`），所以片设计 §4 说的
「`M1` 把取数路径下沉到内核行」在 `LS-1` 的表引擎里已经兑现，没有新增跨界可消除。
本片剩余实质内容只有三件：Java 私有二级索引（§9.2）、`DbCache` 与同一性（§9.3）、
以及「互相读回 + 热查询」两项证据缺口（§9.9）。
**建议**：`M3` 第一件事改为「索引代价测量」（真实工程上量 `indexIterator` 的调用次数与耗时占比），
数据出来再决定本片内保留 Java 索引、还是先做原生索引原型。**未裁决前不改 §4 计划表。**
### 十、索引代价实测与「先查再定」的结论（2026-12-08 03:55）

JFR 采样（全分析、native 四档、249.6 s、5,484 样本）：栈含 `SymbolManager.*` 的样本 **8.1%**，
其中含索引帧的 **4.1%**、含 `DbCache`/有效性判定的 1.0%。符号样本内热点是写路径
（`createMemoryFunctionSymbol` 144、`createLabel` 129），查询是 `getPrimarySymbol` 99、`getSymbols` 53。

**结论**：①原生索引不属于性能项，属于 `T2` 语义债（「符号查询离开 JVM」）；②本片主要工作量在写语义，
`M2` 应排在「索引原型」之前；③`M1` 的「取数下沉」已由表引擎兑现（§9.10），不要再重复做。
**据此的下一步建议（等用户拍板）**：直接进 `M2`（写路径语义 + `Label History` 的墙钟/用户列口径），
索引原型与 `C2-b` 一起排到阶段 B 前。
### 十二、跨引擎读回完成，`M1` 证据齐（2026-12-08 04:05）

两次 `analyzeHeadless -import … -noanalysis` 分别在 Java 引擎与 Native 引擎下写出两份库，
再用三种读者（Java 引擎、Native 引擎、无 JVM 的 `dbdump`）各取一次 `keyfnv`/`bodyfnv`：

- `Symbols`：**五次观测全部 11484 行、`keyfnv=cf857e6e0f3ff0ed`、`bodyfnv=ad6b9c7ab1379089`**，
  两个库、三个读者、两个方向都相同；
- `Label History`：同一库内所有读者一致，两个库之间只因 `Date`/`User` 列不同（§9.9 已登记的口径）。

顺带证实：无 JVM 读者能解析**Native 引擎写出**的库（100 张表全部列出），
说明内核产出的页/表头/行体与 Java 产出的同构。证据见
`docs/programdb/evidence/l1-mem/20261208-symbol-xread/analysis.md`（含方法学限制：headless 不保存脚本改动，
脚本内 `currentProgram.save(...)` 抛 `ReadOnlyException`，出处 `DomainObject.java:155`）。

**结论**：`LS-3` `M1` 的全部证据条目完成；本片剩余唯有 `M2` 的写语义口径与 `M3` 的债务记账。

### 十三、写后读回两条腿一致；headless 回滚疑云（2026-12-08 04:10）

> 更正于 2026-12-08 12:08（见 §十四）：当时判为「回滚不回滚」的现象，查明是回滚被延迟到
> 脚本外层事务结束的契约内中间态，不是产品缺陷。标题保留历史措辞，结论以 §十四 为准。

`SymbolTraceDriver` 增加四条写后读回断言（改名后新名命中 1、旧名 0，被删符号地址 0，主符号名为新名），
OFF（纯 Java 引擎）与 ON（native 四档）逐字相同，`Symbols` 摘要同为 11487 / `655ed9c8e4bb3fe9`，
`Label History`（前三列）同为 11502 / `361edc942f37ea37`。证据
`docs/programdb/evidence/l1-mem/20261208-symbol-raw/`。

同一次探针（`RollbackProbe`，一次性）一度显示：**这个 harness 里 `program.endTransaction(id, false)` 后写入仍在**——
符号行数 11484 → 11485 不回落，首个内存块的名字 `Headers` → `RENAMED_BY_ROLLBACK` 也保持。

### 十四、回滚异常查清：延迟回滚，不是产品缺陷（2026-12-08 12:08）

用户要「验」之后，查明脚本内读回看到的是**契约内的中间态**：`GhidraScript.executeNormal()`
（`Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java:457-466`）用
`start()`/`finally end(true)` 包住整个脚本，`FlatProgramAPI.start()`（`:140-147`）开外层事务；
脚本自己的 `endTransaction(false)` 是内层。按 `DomainObject.java:40-43/508-523` 与
`DomainObjectDBTransaction.endEntry`（`Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DomainObjectDBTransaction.java:139-158`），
任一子事务 `false` 污染整个事务为 `ABORTED`，真正的回滚延迟到最外层事务结束。

证据两份：①新 JUnit `Ghidra/Features/Base/src/test/java/ghidra/program/model/symbol/SymbolTransactionRollbackTest.java`
两引擎各 2/0 PASS——单事务回滚后标签消失；嵌套事务里外层仍开时标签暂留、外层 `end(true)` 返回 false 后消失。
②headless 两个连续脚本（证据 `evidence/l1-mem/20261208-symbol-raw/rollback-probe-two-scripts.txt` 与
`rollback-probe-native-two-scripts.txt`，纯 Java 与 native 四档逐字相同）：
脚本 A abort 后读到 `afterAbort=1 total=11485`（外层未结束），脚本 B 在外层结束后读到
`byName=0 byAddress=0 total=11484`（确已回滚）。

**结论**：不是产品缺陷，不是符号域与内核的分歧；headless 脚本内读回看到未回滚是契约内中间态。
附录十三表中「回滚不回滚」的措辞由本节更正；本片所有脚本证据都不依赖脚本回滚。

### 十五、DA83：无 JVM 可读证据工具化（`dbdump --verify`，2026-12-08）

用户批准方案 A（m11630），把阶段 A 每片 `M3` 都要交的「无 JVM 可读」证据从手写比对变成一条命令。

- **工具**：`native/ghidra-native/src/bin/dbdump.rs` 加 `--verify <oracle.txt>`；比对/解析纯函数放
  `native_reader.rs`（`parse_oracle_digest` / `compare_digest` / `VerifyReport`），11 个单测；
  `docs/programdb/tools/verify-nojvm-read.ps1` 是薄包装，可选先用 Java `TableDigest.java` 生成 oracle 再调 `dbdump`，透传 exit code。
- **防假绿**：空 oracle / 文件缺失 / `missing=1` / `error=` / 表重复 / 表不存在或读不了 / **`count=0`** 一律 FAIL；hex 按 `u64` 比（Java `Long.toHexString` 不补零）。历史上有过「`File Bytes` 空对空」的假绿，故把非空表列为硬规则。
- **真实符号域库四场景**（证据 `evidence/l1-mem/20261208-nojvm-verify-tool/`，oracle 来自 §十二的
  `20261208-symbol-xread/run-e-java-tabledigest.txt`）：Java 库 + 两表 oracle → PASS(0)；Native 库 + 仅 `Symbols` → PASS(0)；篡改 bodyfnv 末位 → FAIL(1)；Native 库 + 两表 oracle → `Symbols` PASS / `Label History` FAIL(1)。
  第四项的 FAIL 是**正确行为**：`Label History` 带 `Date`/`User` 两列，跨库 `bodyfnv` 本就不同（§十二已登记口径），工具如实报出而非无脑 PASS。
- **效果**：DA74 ③ / 六笔债务中「无 JVM 可读证据是一次性的」（`l2-slice-memory-design.md` §11.10）收口——
  后续每片 `M3` 只需一条命令 + 一份 oracle，不必重写解析器。

---

## DA84 `UC-C3`/`UC-C4` 证据关账：从「已实现」到「DoD 关闭」（2026-12-08）

**日期**：2026-12-08　**裁决人**：用户核实后授权（m12061「好，执行」）　**状态**：已落库

### 一、问题：实质已落地，形式未关账

用户问「UC-C3/C4 到哪一步了」。核实结论：**实现与验收实质完成，治理文档未正式关闭**——
契约 §5 表（`:162-163`）两行无状态列；DoD §7 第 5 条要求的
`docs/programdb/evidence/rust-core/<unit>/CONTRACT.md` 全仓库不存在；无 UC-C3/C4 专属 DA；
契约 §9 风险 3（`:218`）仍写「迁移 C3 时必须逐字节比对」的未来时。
`STAGE-INDEX.md:80` 与 `design/l2-slice-symbol-design.md:48` 只写「已在 Rust / 已实现」，
不构成 DoD 关闭。

### 二、证据（实测取证，非凭记忆）

| 单元 | 实现落点 | 验收 |
|---|---|---|
| `UC-C3` checkpoint/undo | `native/ghidra-native/src/db/bmgr.rs`：`at_checkpoint`(`:2305`)、`checkpoint`(`:2313`)、`undo(redoable)`(`:2444`)、`redo`(`:2549`)、`clear_checkpoints`(`:2639`)；FFI `gn_bmgr_*` | B1（DA53，`L1-B1-ACCEPTANCE.md`）：`cargo test --lib` 124/0，打开/undo/redo/save/换源/checkpoint 压平与 Java 对拍；红绿自证 `evidence/l1-b1/final-fix/`（final-fix-1/2/3 的 red→green） |
| `UC-C4` 恢复/崩溃一致性 | `native/ghidra-native/src/db/ffi_recovery.rs`：`gn_recovery_*` 共 25 个导出（`create_write`:210 … `apply`:814）；原生 `Bm` 恢复应用；Java `RecoveryMgr` A/B 编排留在门面 | B2（DA54，`L1-B2-ACCEPTANCE.md`）：`cargo test --lib` 192/0；G5 杀进程矩阵 **10/10 attempt 1**；语义对拍 **8/8**、decompiled **86 exact**、KNOWN-ND=0；25 个导出见 `evidence/l1-b2/green/dll-exports.txt` |
| 两者/底座 | B3（DA56，`L1-B3-ACCEPTANCE.md`）：`cargo test --lib` 212/0，G3 真实版本库 8/8 exact 86，`-SelfTestOnly` RED→GREEN；DA57 记第 1 步 B1/B2/B3 全部完工 | G4（`G4-STATUS.md` / `MVP-ACCEPTANCE.md` §3）：native ON 1639 用例 / 9 失败，与 OFF 两侧相同、`NEW_FAILURES=0`；D7 无 JVM 读库工具化（DA83）补上 §7 第 5 条的证据链 |

### 三、裁定

**正式关闭 `UC-C3`/`UC-C4` 的功能/语义/一致性 DoD（契约 §7 第 1–3、5 项）。** 依据上表：
逐字节 golden 含中间 checkpoint/undo、差分 trace、杀进程恢复一致性、异常分类对照四项均先红后绿；
两单元均无 L1 语义新增（Java 公开 API 与错误串逐字不变）。

**诚实记录一个缺口**：§7 第 4 项（性能护栏 §6.5，ON/OFF ≤ 基线 +0.02）**没有为 C3/C4 单独取证**——
B1/B2/B3 验收书均明确「G6 不在范围 / 性能门禁非目标」。因此本次关闭不宣称 C3/C4 单独的性能达标；
G6 的权威口径是 DA65（放宽为 cycle ≤6.0 s / ≤10 %，n=1、不覆盖 import）与
`STAGE-INDEX.md:18` 的历史 FAIL 记录，两者并存、互不覆盖，且生产开关仍默认关闭。
用户最初的 4s→5s 担忧属墙钟口径问题（见前文归因），与本单元关闭无关。

### 四、落地

1. 契约 §5 的 `UC-C3`/`UC-C4` 两行补状态注（指向 DA84 与两份 CONTRACT.md）。
2. 新增 `docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md` 与 `.../uc-c4/CONTRACT.md`，
   按 §7 第 5 条记录「搬运了什么 / 钉住哪些不变量 / 未覆盖什么」。
3. 契约 §9 风险 3 改为过去时（已完成逐字节比对），保留为将来任何 C3 再变更的约束。
4. `design/l2-slice-symbol-design.md:48` 前置表与 `STAGE-INDEX.md:111` 候选清单改引 DA84。

**状态**：已落库；`LS-3` 的前置 2 由「已实现」升级为「DoD 已关闭（DA84）」，
不新增代码改动，不改变任何 L2 进入判据的数字。

---

## DA85 `§3-2` 适用范围裁定：A5/C1 只约束「删 L1 存储层 Java 双实现」，不构成 L2 单片入口前置（2026-12-08）

**日期**：2026-12-08　**裁决人**：用户（m13779「读法A是对的」）　**状态**：已落库

### 一、问题：同一句话有两种读法

`STAGE-INDEX.md:81`（§3 第 2 条「L1′ 删除前提」）把 `design/l1-design.md:121-128`（§5 六条）收进
「每片 L2 开工判据」，并加了限定语「该片要删的 Java 存储实现必须已可删」。由此产生两种读法：

- **读法 A（本裁定）**：A5/C1 约束的是「删除 L1 存储层 Java 双实现」这个**全局动作**
  （§5 标题原文「删除存储层 Java 双实现的前提（全部满足才做第 4 步）」），L2 单片入口不受它们约束。
- **读法 B（不采纳）**：A5/C1 是每片 L2 的入口前置 ⇒ 任何 L2 片都要先等 N 周灰度。

编号原文（`design/l1-design.md:181`、`:183`）：**A5** = §5 第 6 条「默认开启后稳定运行 **N 周**，期间无数据损坏报告」；
**C1** = §5 第 5 条「有 `.gbf` 一致性检查工具（fsck），能定位到具体哪一块出问题」。

### 二、裁定：采纳读法 A

依据三条：

1. **约束对象不同**。§5 保护的是「删掉 `JavaBufferMgr` / `db.Table` 等 L1 存储层实现」——这一步不可逆，
   删完生产就没有 Java 存储可退，只能靠灰度观察与 fsck 兜底，所以需要 N 周与一致性工具。
   L2 切片删的是 `CodeManager` / `SymbolManager` 这一层**语义 manager**，回退手段是功能开关，
   `.gbf` 字节布局不变，回退即时且可逆，与灰度的适用场景不同。
2. **读法 B 会把 `LS-1` 判为违规**。`LS-1` 在 A5/C1 未决期间完成 `M3` 并关账（DA79），五条退出判据全满足。
   两个读法只能取一个；既有事实与读法 A 一致。
3. **读法 B 与 DA64 冲突**。DA64（`DA50（旧 decision-log.md:1361）`，采纳
   `design/endgame-storage-record-access-plan.md:166`）明确允许并行/纵切、L1′ 不再是前置阶段；
   而 N 周是墙钟时间，按每片入口解读事实上把全部 L2 冻结数周。

### 三、本裁定不改变什么（三条不变）

1. **A5 仍是 N 周墙钟**，一天不减；它只是不再挡 L2 开工。
2. **C1 仍必须交付** fsck，且在「删除 L1 存储层」之前必须可用。
3. **每片 L2 的回退条件更严而非更松**：片设计必须写明「关哪个开关回到纯 Java 语义」以及
   「关掉后 `.gbf` 是否仍可被 Java 引擎读」及其依据。

### 四、落地

1. `STAGE-INDEX.md:81` 原文**逐字保留**，在 §3 表后新增 `> **更新（DA85）**` 适用范围注。
2. 本裁定只重新界定适用面，**不关闭 A5/C1**：`design/l1-design.md:181`、`:183` 的两个复选框维持空白，
   `DA57（旧 decision-log.md:1305）`/`DA50（旧 :1343）` 的「A4/A5/C1/C2 仍待决」表述不变。

**状态**：已落库；`LS-2`（code）与 §4 第 1 行（mem-row1：索引表 + `FileBytes` 行）由此解除 A5/C1 的入口约束，
可进入勘定与条款撰写；不新增代码改动，不改变 §3 其余五条判据。

---

## DA86 引擎选择会改变 datatype 记录键编号：`Data.Type ID` 不同、语义相同（2026-12-08）

**日期**：2026-12-08　**裁决人**：本会话（证据裁定）　**状态**：已落库；判据据此改写

### 一、触发：第二语料把「字节相同」打穿了

`Task 7` 用第二语料 `C:\Windows\System32\shell32.dll`（8,189,472 B）跑 `-noanalysis` 基线
（`docs/programdb/tools/run-l2-baseline-pair.ps1`：同一语料两腿各 `-import -noanalysis` 存盘，
再用无 JVM 的 `dbdump --digest` 逐表取摘要）：

| 表 | 行数 | keyfnv | bodyfnv |
| --- | --- | --- | --- |
| `Data` | 79,949（两腿相同） | `a5015025064a4c46`（两腿相同） | java `860935816fb5ea64` / native `ee0b7987590255c9`（**不同**） |
| `Comments` | 8,517 | 相同 | 相同 |
| `Symbols` | 35,953 | 相同 | 相同 |
| `Function Data` | 31,594 | 相同 | 相同 |
| `Instructions` / `Prototypes` | 0 | 相同 | 相同 |

`npp` 同一脚本 `PASS`（`Data` 45,905 行两腿逐字节相同），所以这不是脚本或环境的错，是语料相关。

### 二、定位：差异全部落在「复合类型编号」上

1. `--raw Data --limit 80000` 逐行比较：**1,218 行** body 不同（键/地址相同、`Data Type ID` 不同），
   例：`key=2305843009221163056` java `0100000000000026`（0x26）vs native `0100000000000028`（0x28）。
2. 解码：`Data` 表只有一个 `LongField`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/DataDBAdapter.java:37-40`，
   `"Data Type ID"`）；该值是 `DataTypeManagerDB.createKey(tableID, tableKey)` 的产物
   （`.../database/data/DataTypeManagerDB.java:3337`，`key = tableID << 56 | tableKey`），
   `tableID` 常量见同文件 `:85-93`（`BUILT_IN=0 … COMPOSITE=1 … ENUM=8`）。
   ⇒ 1,218 行全部是 `kind=1`（`COMPOSITE`）。
3. `--raw 'Composite Data Types'`：两腿都是 **131 行**，键区间都是 `0x0100000000000000 … +130`，
   两边导出顺序**都是升序**，连 `Built-in datatypes`（15 行）也逐字节相同。
   但按「键 → 类型名」对齐后有 **73/131 个键指向不同名字**（名字集合本身完全相同）。
4. 反向解析 1,218 行差异：用各自的「键 → 名」映射解析后，**1,218/1,218 解析出同一个类型名**。
5. 重复性：同语料第二次跑（`20261208-2117-shell32-rep`）两腿 bodyfnv 与第一次**完全一致**
   ⇒ 每个引擎各自确定，差异稳定、与引擎相关，**不是运行级噪声**。

### 三、机制：创建顺序变了，不是迭代顺序变了

- 键集合相同、两腿迭代都升序 ⇒ 记录本身没有多也没有少，是「哪个键发给哪个类型」被置换。
- 键是记录创建时分配的（`Table.createRecord` → 记录节点键），所以**复合类型的插入序列在两腿不同**。
- 当时未定位到具体插入点，曾猜是 PE 数据类型归档（`DtArchiveDB`）的遍历/去重顺序或
  `getDataTypesInCategory` 的索引返回顺序 —— **两条猜测都被 DA88 否证**。
- **已结清（DA88）**：真正的插入点是 `DelayImportDataDirectory.markupImportByName`
  对 `HashMap<ThunkData, ImportByName>` 的 `keySet()` 迭代；`ThunkData` 没有覆写
  `hashCode()/equals()`，迭代顺序是身份哈希顺序，**同一引擎两次运行也不同**。
  已改为按 thunk 地址排序，修复后两引擎创建序列逐行相同、`Data` 表两腿逐字节相同。

### 四、裁定（三条）

1. **L2 判据改为「名字级等价 + 编号差异登记」**：凡引用 datatype id 的表（`Data`，可能还有
   `Function Data`、复合成员表），等价判据是「解析后的类型名相同」，不是 `bodyfnv` 相同。
   已写进 `design/l2-slice-code.md` §4.2。
2. **L1 的「逐字节相同」要加限定**：它成立于 `Symbols` / `Memory Blocks` / `Built-in datatypes` 等
   不引用 datatype 记录键的表；**不能**推广成「同一操作在两引擎下产出逐字节相同的库」。
   DA82 的表格与 `STAGE-INDEX.md` 的相关表述按此限定读。
3. **不停 L2**：本条差异在语义面无表现（1,218/1,218 名字相同），且 L2 片的回退是功能开关、
   不改变 `.gbf` 布局；但「datatype 记录键编号依赖引擎」列入债务，作为 L2 之前必须先解释清的一条
   ——因为它说明**至少还有一处 Java 侧的创建序列受存储层影响**，这与 L2 要判的「顺序依赖」是同一类风险。

### 五、证据

- `docs/programdb/evidence/l2-baseline/20261208-2111-shell32/`（digest-java/native、raw-data-java/native、
  raw-composite-java/native、raw-builtin-java/native）
- `docs/programdb/evidence/l2-baseline/20261208-2117-shell32-rep/`（重复性）
- `docs/programdb/evidence/l2-baseline/20261208-2110-npp/`（同脚本 PASS 对照）

---

## DA87 `LS-2` 立项复核：§3 六条逐条打勾（2026-12-08）

**日期**：2026-12-08　**裁决人**：本会话（按 `superpowers/plans/2026-12-08-l2-parallel-readiness.md` Task 7 执行）
**状态**：**已作废（2026-12-09，见 DA89）**。原判定「六条全 ✔ ⇒ `LS-2` 具备立项条件」不成立：
①（存储侧先就位）被 12-09 的存储侧复核推翻，且裁决人栏为「本会话」= agent 自授权、无用户批准。
以下原文保留取证，不得作为立项依据引用。编号说明：原计划把 `LS-4` 条款写 DA86、`LS-2` 条款写 DA87、复核写 DA88；
实际 `LS-4`/`LS-2` 条款落成片设计文档（`8c2fcc9275`、`9d8fa05aa9`）未占 DA 号，
DA86 已被「datatype 记录键编号」裁定占用（`DA84（旧 decision-log.md:2101）`），故复核顺延为 DA87。

### 一、六条逐条表（每条只写「✔/✘ + 证据」，不写「基本满足」）

| # | 条目（`STAGE-INDEX.md:81` §3） | 判定 | 证据 |
|---|---|---|---|
| ① | 存储侧先就位 | **✔** | `LS-1` M1/M2 关账（DA79，五条判据全满足）；`LS-3` 的 M1/M2 关账（`87ad3e97ba`、`0d2efd6ee2`，DA82）；全分析表普查 **62 表 / 57 native / 5 java**（`12132f7147`），5 张 java 表全是非长键 |
| ② | L1′ 删除前提（A5/C1） | **✔** | DA85：读法 A —— A5/C1 只约束「删 L1 存储层 Java 双实现」的全局动作，不构成单片入口前置；单片只需（a）可关开关回退（b）不改 `.gbf` 布局 |
| ③ | 门禁有结论 | **✔** | 门禁完整性缺陷已修（`gradle/javaTestProject.gradle:160` 的 `ignoreFailures`，见 `l2-slice-memory-design.md` §11.10 债务 1）；口径漂移已裁定：G6 墙钟 MDE 5.80 s > 效应量，**墙钟不可判**，以单价级 A/B 为准（`tests/put_curve.rs`，D→A put −551.2 ns / get −1367.7 ns） |
| ④ | 三类清单齐备 | **✔** | §3.1 manager 清单（`CodeManager` 3,065 行 / 18 文件引用 / `ListingDB` 63 处委托；`PrototypeManager` 469 行）；§3.2 事件面**已逐条核**（`CODE_ADDED`×3、`CODE_REMOVED`×2、`CODE_REPLACED`×1，注释走 `ProgramDB:1167` 的 `CODE_UNIT_PROPERTY_CHANGED`）；§3.3 记录编码面（`Proto ID`/`Data Type ID` 是跨管理器整数外键） |
| ⑤ | 大语料判据可用 | **✔（带 DA86 修正）** | 判据 = `-noanalysis` 基线等价（§4.2）；脚本 `tools/run-l2-baseline-pair.ps1` 已在两个语料上跑通：`npp` **PASS**（六表全同）、`shell32.dll` 暴露 datatype 记录键编号差异（DA86），据此把 `Data Type ID`/`Proto ID` 的比较改为**名字级** |
| ⑥ | 回滚与停车条件写明 | **✔** | §5 四条停车（基线条红即停、偏离落在本片表即停、`ContextTable` 出现即停、开关回退后须仍过基线）+ 开关 `-Dghidra.db.nativeTable.enabled=false` |

### 二、裁定

**六条全 ✔ ⇒ `LS-2` 具备立项条件。** 立项范围与三条硬限定（写进片设计，不得省略）：

1. **不承诺「无 JVM 可解 listing」**：`Data Type ID` 指向的 `DataTypeManager` 仍在 Java（§3.3）。
   验收只能写「记录级双向互读 + 地址键/标志位逐字段相等」，且类型比较按名字（DA86）。
2. **判据只用 `-noanalysis` 基线**；全分析口径只作为失败形态清单（k/n 轮偏离 ±N）上报（§4）。
3. **第一个里程碑刻意小**：把 `Instructions`/`Data`/`Comments` 三张表的**记录读写**下沉到 kernel，
   并让 §4.2 的两条判据同时绿；不搬 `CodeManager` 的缓存与事件编排（仍留 Java）。

### 三、本裁定不改变什么

- 不改任何 `.gbf` 字节布局；不删 Java 实现（回退靠开关）。
- 不动 `DecompilerSwitchAnalyzer` 的顺序敏感问题（§4.1 已判定不可判，只写失败形态）。
- 不开 `Prototypes`/`ContextTable` 的迁移（前者 0 行于 `-noanalysis`，后者本语料不存在）。

---

## DA88 `Data.Type ID` 随引擎变化：根因是 PE 延迟导入的哈希序，已修（2026-12-08）

**日期**：2026-12-08　**裁决人**：本会话（证据裁定 + 代码修复）
**状态**：已落库；DA86 §三的债务**结清**，DA86 §一/§二/§四的结论仍然有效

### 一、根因（已证，不是猜测）

用 `-Dghidra.dtm.trace=<file>` 在 `DataTypeManagerDB.createStructure` 打印每次复合类型
创建的 `(记录键, 名字)`，同一语料 `shell32.dll` 跑两腿：

| 观测 | 首个分歧位置 |
|---|---|
| java 引擎 vs native 引擎 | 创建序列 **index 35**（`IMAGE_IMPORT_BY_NAME_39` vs `_24`） |
| java 引擎 vs java 引擎（两次运行） | 创建序列 **index 861**（`_26` vs `_20`） |

两者都落在 `IMAGE_IMPORT_BY_NAME_NN` 这一段，且**同一引擎两次运行就不一致** ⇒ 与存储层无关。
调用栈（追踪输出里带帧）指向：

`PeLoader.load:140` → `DelayImportDataDirectory.markup:155` → `markupImportByName:207`
→ `PeUtils.createData:58` → `ListingDB.createData:268` → `CodeManager.createCodeUnit:1881`
→ `DataTypeManagerDB.getResolvedID:1993` → `resolve:1010` → `doResolve:1050`
→ `resolveDataTypeNoSource:1413` → `resolveNoEquivalentFound:1485` → `createDataType:2735`

关键代码（`Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/DelayImportDataDirectory.java` 原状）：

```java
Map<ThunkData, ImportByName> map = descriptor.getImportByNameMap();
Iterator<ThunkData> thunks = map.keySet().iterator();
while (thunks.hasNext()) { ... PeUtils.createData(program, thunkAddress, ibn.toDataType(), log); }
```

`DelayImportDescriptor.java:66` 声明的是 `HashMap<ThunkData, ImportByName>`，`ThunkData`
（`ThunkData.java:57`）**没有覆写 `hashCode()/equals()`** ⇒ 键是身份哈希，
`keySet()` 的迭代顺序由对象身份哈希决定，逐次运行不同。复合类型是 `getResolvedID`
**按需创建**的，先被创建的类型先拿到记录键，于是 `Composite Data Types` 的「键↔名」映射
被置换，`Data.Data Type ID` 随之不同。DA86 观测到的「键集合相同、名字集合相同、1,218 行
解析后同名」由此得到完整解释。

### 二、修复

`markupImportByName` 改为**按 thunk 地址升序**（同地址再按导入名）遍历：

```java
List<Map.Entry<ThunkData, ImportByName>> entries = new ArrayList<>(map.entrySet());
entries.sort(Comparator.<Map.Entry<ThunkData, ImportByName>>comparingLong(
    e -> e.getKey().getAddressOfData()).thenComparing(e -> e.getValue().getName()));
```

只改遍历顺序，不改任何写库语义；`ImportDataDirectory`（普通导入表）不走这个 map，未改。

### 三、验证（三项，全部通过）

| 验证 | 结果 |
|---|---|
| 创建序列 java vs native | 修复前分歧 @35 → 修复后 **逐行相同（none）** |
| `shell32.dll` `-noanalysis` 基线 | 修复前 `Data` bodyfnv java `860935816fb5ea64` / native `ee0b7987590255c9`（不同）→ 修复后**两腿同为 `8e706a16b61e88db`，六表全 SAME，PASS**；重复运行摘要逐字相同 |
| `notepad++.exe` 基线（回归） | 修复后仍 PASS（六表全 SAME，`Data` bodyfnv 两腿同为 `db99417e7c317db9`） |

### 四、裁定（三条）

1. **DA86 §三的债务结清**：DA86 的判据改写（名字级等价）**保留**——它是更稳的判据，
   不因根因修好就退回字节级；但「必须解释清才能开 L2」这条前置**已满足**。
2. **`LS-2` 不受阻**：本修复只是让创建顺序确定，不改变任何业务语义，也不改 `.gbf` 布局。
3. **新增一条通用约束（进片设计 §4.2 备注）**：凡「按需创建 + 记录键」的路径，
   若上游用 `HashMap<无 hashCode 的对象, …>` 的迭代顺序驱动，就会把身份哈希泄漏成
   持久化编号。L2 之后判断「顺序依赖」时按这条口径查。

### 五、证据

- `docs/programdb/evidence/l2-baseline/20261208-2252-hashorder/`（修复前：两腿分歧 @35、
  java 两次运行分歧 @861、`summary.txt` 读法）
- `docs/programdb/evidence/l2-baseline/20261208-2300-dtm-trace-fixed/`（修复后：两腿逐行相同）
- `docs/programdb/evidence/l2-baseline/dtm-trace-hook.patch`（追踪钩子）
- `docs/programdb/evidence/l2-baseline/20261208-2233-shell32-fixcheck/`、
  `20261208-2239-npp-fixcheck/`、`20261208-2308-shell32-fixrep/`（基线复测）
- 脚本 `docs/programdb/tools/run-dtm-creation-trace.ps1`

---

## DA89 `LS-2` / `LS-4` 入口复核的第二轮：① 被推翻，两片均不立项（2026-12-09）

**日期**：2026-12-09　**裁决人**：本会话（按 `superpowers/plans/2026-12-08-l2-parallel-readiness.md` Task 7 执行）
**状态**：已落库。**作废 DA87**（`DA86（旧 decision-log.md:2168）`，原文保留、状态行已改）；两片仍为提案。
**本裁定的性质**：只做「入口六条逐条复核 + 证据固定」，**不由 agent 立项**——立项须用户在 `l2/code` 分支按
`STAGE-INDEX.md` §2 引用规则 3 批准。DA87 的错不在结论措辞，在**裁决人栏填了「本会话」**。

### 一、为什么有这一轮

DA87 判「六条全 ✔」时，①（存储侧先就位）的证据是「全分析表普查」。12-09 在 `l2/mem` 分支按
`dbdump --list` 对**存储层实际可开情况**逐表复核，发现那张普查把「表在文件里」当成了「行可读」：

- npp（`-noanalysis` 基线库）：100 张表，**49 张 `reader=ok`、51 张 `reader=unsupported`**；
  打不开的 51 张里有 **46 张是索引 backing table**（`key=0x33`×37、`0x34`×8、`0x36`×1），另有 `key=0`×1、`key=4`×4。
- shell32：108 张表，53 ok / 55 unsupported，同样 50 张是索引 backing table。
- 索引 backing table **与宿主表同名**（46/46 全部命中主表名），所以任何「按表名查存在性」的普查都看不见它们。

一句话：**索引页读路径（`LS-4` 要下沉的那一层）在 Rust 侧还没实现，而所有带索引的表因此对内核对半不可读。**

### 二、`LS-4` 六条逐条（`STAGE-INDEX.md` §3）

| # | 条目 | 判定 | 证据 |
|---|---|---|---|
| ① | 存储侧先就位 | **✘** | `Address Map` 主表 `reader=ok`，但其索引 backing table（`key=0x33`）`reader=unsupported`；四个地址迭代器全部走索引页。`l2/mem` 分支 `docs/programdb/evidence/l2-mem/20261209-n8/{npp-n9,shell32-n1}/tables.txt` |
| ② | `L1′` 删除前提（A5/C1） | **✔** | DA85 读法 A：单片只需可回退开关 + 不改 `.gbf`；本片两者都写明 |
| ③ | 门禁有结论 | **✔** | 契约 §10.1 已写入 `rust-core-boundary-contract.md`（`l2/code` 分支 `9d8fa05aa9` 前后） |
| ④ | 三类清单齐备 | **✔** | 片设计 §3 字段级（表/列/编解码/迭代器四处引用） |
| ⑤ | 大语料判据可用 | **✔（本轮新达成）** | 双语料 `-noanalysis` 基线全 SAME：npp 9 对（`npp-n1..n9`）、shell32 8 对（`shell32-n1..n8`），**17/17 PASS、`mismatches=0`、同语料内零方差** ⇒ n≥8 容忍口径两语料均达标，该判据可直接当通过/失败门、不需额外容差；脚本 `tools/run-l2-baseline-pair.ps1`。覆盖规模须如实标注：`ADDRESS MAP` 3 行 / `File Bytes` 1 行，摘要 SAME 证明的是两表**行编码往返一致**，不证明索引扫描规模与索引表可读性 |
| ⑥ | 回滚与停车条件 | **✔** | 片设计 §5 三条停车 + 开关 |

**裁定：不立项。** 缺的是 ①，补的人是「索引页读路径」这一内核任务的承担者——它与 `LS-2` 的缺口是**同一个**。

### 三、`LS-2` 六条逐条

| # | 条目 | 判定 | 证据 |
|---|---|---|---|
| ① | 存储侧先就位 | **✘（部分）** | 首里程碑三表 `Instructions`/`Data`/`Comments` 主表 `reader=ok` 且**无索引兄弟**；但 `Comment History` 有同名索引 backing table `key=0x33` `reader=unsupported`，任何「地址 → 注释历史」查表都走它。片设计范围含该表，故严格判 ✘ |
| ② | `L1′` 删除前提（A5/C1） | **✔** | DA85 读法 A，同上 |
| ③ | 门禁有结论 | **✔** | 契约 §10.2 已写（`l2/code` 分支 `d410ab20a2`）；§4 判据「全分析口径不可判 → 只写失败形态」已由 12-08 竞态实验固定 |
| ④ | 三类清单齐备 | **✔** | 片设计 §3.1/§3.2/§3.3 逐行指到文件与行号；12-09 复测过规模与耦合数（`beb0abdc3c`） |
| ⑤ | 大语料判据可用 | **✔（同 `LS-4`）** | 同上，两语料均可跑判据、npp 达标 |
| ⑥ | 回滚与停车条件 | **✔** | 契约 §10.2 第四条停车 + `-Dghidra.db.nativeTable.enabled=false` 回退 |

**裁定：不立项。** 与 `LS-4` 同因：① 未满足。**首里程碑三表本身不缺**，但片范围含 `Comment History`，
在未获用户裁定「把 `Comment History` 从首里程碑移出」之前，不能按「六条全 ✔」报立项。

### 四、可选的减范围裁定（供用户选，不由本会话代做）

若用户愿意把 `LS-2` 收窄为「`Instructions`/`Data`/`Comments` 三表」，则 ① 对该范围成立，
`LS-2` 可在 ②③④⑤⑥ 已 ✔ 的情况下由用户立项，`Comment History` 拆成后续子片、随索引读路径一起做。
这条**不写进片设计**、也不改 §4.1 状态，只列在这里等裁决。

### 五、证据（跨分支，路径前缀写明）

- `l2/mem` 分支 `docs/programdb/evidence/l2-mem/20261209-n8/`：`npp-n9/tables.txt`（key=3:49 / key=51:37 / key=52:8 / key=54:1）、`shell32-n1/tables.txt`；`SUMMARY.md` 记录 npp 9 对 + shell32 8 对 = **17/17 PASS**、40 个差分、语料内零方差。
- `l2/code` 分支 `docs/programdb/design/l2-slice-code.md`（§3 三类清单、§4 判据、§6 前置表）、`rust-core-boundary-contract.md` §10.2。
- 上一轮普查（被判不充分）：`docs/programdb/evidence/l2-baseline/` 各次 `pairs.tsv` 的 `n-tables` 列。

### 六、本裁定不改变什么

- 不改任何 `.gbf` 布局；不动 `nativeTable` 开关的默认值（仍 `false`）。
- 不改 `LS-1`/`LS-3` 的状态（已完成/已立项，不受本轮影响）。
- 不把「`reader=unsupported`」这条当成 `LS-2` 的技术判死：它是缺一层读路径，不是一个设计缺陷。

---

## DA90 `LS-2` 收窄范围后立项：`Comment History` 出片为 `LS-2b`（2026-12-09）

**日期**：2026-12-09　**裁决人**：**用户**（本会话原话：「收窄，开工ls-2」）
**状态**：生效。承接 DA87（已作废）与 DA89（① 不成立）。本裁定把 DA89 的「减范围」选项之一落地。

### 一、裁定

1. **立项 `LS-2`**，范围收窄为：
   - **片内行（读写）**：`Instructions`、`Data`、`Comments` 三张主表；
   - **片内只读解码依赖**：`Prototypes`、`ContextTable`（instruction 行带 `proto_id` / `context`，解码必须能读；
     二者创建与写入仍归 Java `PrototypeManager`，所有权不下沉）；
   - **出片**：`Comment History` → 候选 **`LS-2b`**（未立项，见 §五）。
2. 判据沿用片设计 §4（`-noanalysis` 基线等价 + 双向读回），**只对收窄后的范围生效**；
   全分析口径继续只作失败形态清单。
3. DA87 的三条硬限定**原文保留**：不承诺「无 JVM 可解 listing」、判据只用 `-noanalysis` 基线、
   首个里程碑不搬 `CodeManager` 的缓存与事件编排。

### 二、为什么收窄（只有一条理由）

DA89 的存储侧复核里，`LS-2` 原范围**只有一个红点**：`Comment History` 的同名索引 backing table
`reader=unsupported`（索引数据在索引页，读路径未实现）。其余三张主表 `reader=ok` 且**无索引兄弟表**。
补充事实：`Comment History` 的唯一写入者在 `UserDB` 域（`StringDiff` 差分），本就不在 `database/code` 包内，
把它留在片外不削弱本片的内聚性。

### 三、收窄后六条重判

| # | 条目 | 判定 | 说明 |
|---|---|---|---|
| ① | 存储侧先就位 | **✔（收窄范围下）** | 三主表 `reader=ok` 且无索引兄弟；`Comment History` 已出片 |
| ② | L1′ 删除前提 | **✔** | 维持 DA85 读法 A |
| ③ | 门禁有结论 | **✔** | 维持 DA89；本 DA 补上 `l2/code` 侧静态门禁 6/6 |
| ④ | 三类清单齐备 | **✔** | 维持 DA89；三类清单按 §0 表口径把 `Comment History` 行移出 |
| ⑤ | 大语料判据可用 | **✔** | 维持 DA89 的 17/17 PASS（npp 9 对 + shell32 8 对） |
| ⑥ | 回滚与停车条件 | **✔** | 维持 DA89 四条停车 + 开关回退 |

**DA87 的「六条全 ✔」仍然作废**，但作废理由改为「原范围含 `Comment History`」，不再是「① 缺」。

### 四、实现现状与本轮复核（2026-12-09 21:16–21:19，`l2/code` @ `beb0abdc3c`）

只读投影（M1）已在该分支**实现并接线**，本轮由独立复核代理在新 HEAD 上重跑，证据如下：

| 项 | 结果 |
|---|---|
| 静态门禁 `tools/verify-code-m1.ps1` | **RESULT PASS**，6/6 项 PASS（`native-adapter-no-record-api`、`native-view-single-adapter`、`header-export-count` 24 声明=24 导出、`abi-append-only`、`design-criteria-present`、`plan-task-index` 12 tasks），2.0 s |
| `:DB:test`（native 投影 + 隔离） | **11 tests, 0 failures, 0 errors, 0 skipped**（`db.NativeCodeViewIsolationTest` 1、`db.NativeCodeViewTest` 10），`BUILD SUCCESSFUL in 16s` |
| `:Base:test`（Java 等价） | **9 tests, 0 failures, 0 errors, 0 skipped**（`CodeProjectionEquivalenceTest` 1、`CodeProjectionRowEquivalenceTest` 8），`BUILD SUCCESSFUL in 27s` |
| native 库 | `ghidra_native.dll` sha256 `29c35db2398bdc9d68afe02c608b94332d6a5c5904fc6bba38ab46de3bc71a22`，ABI `0x10001`；两任务均加载成功，无缺库 |
| 起始状态 | HEAD `beb0abdc3c`，dirty=0；复核前后 HEAD 未变、无文件被改动 |

**未跑、且不算证据的一项**：`tools/run-code-m1-snapshots.ps1` 的快照比对。现有
`build/ls2-code-m1/snapshots/` 是 **2026-12-08 00:19** 的，早于 `b389164eb1`（每程序独立 binding），
不能代表当前 HEAD —— 列为 M1 出口前的待补项，不计入本轮结论。

### 五、本裁定不改变什么

- 不改任何 `.gbf` 字节布局；不动 `-Dghidra.db.nativeTable.enabled` 默认值（仍 `false`）；不删任何 Java 实现（回退靠开关）。
- **不预告 `LS-2b` 的日期**：其唯一前置是索引页 reader（`key=0x33` 索引 backing table 可读），属内核任务，
  不是本片能自补的。
- 不做 M2（写路径）/ M3（表所有权）——它们是本片后续里程碑，按片设计 §3 三类清单执行，不在本裁定内开工。
- 不动全分析顺序敏感问题（§4.1：不可判，只写失败形态 + 停车）。

### 六、遗留（非阻塞）

1. **快照补测**：M1 出口前对新 HEAD 重跑 `run-code-m1-snapshots.ps1` + `compare-code-rows.ps1`（旧快照过期）。
2. **`LS-2b` 立项前置**：索引页 reader 落地后按 §3 六条重新复核。
3. **分支同步**：`l2/code` 上的 `design/l2-slice-code-design.md` 与新片设计 §0 口径需一致（同步方式：merge 或单独 commit）。

---

## DA91 — L2 ABI 扩展裁决：错误码 A 方案、新域 family tag、符号清单前置与共享 FFM 基座（2026-12-07）

> **编号沿革**：本决策原登记为 `DA68`；第一次合并时 master 已占用 DA68–DA76，故改为 `DA77`。
> 第二次合并（2026-12-09，`l2/code` 合 master）时发现 master 的 `DA77`/`DA78`/`DA79` 是**另外三条**
> 不同决策（记录级差分 / M3 第 3 项 / M3 第 4 项），按「DA 编号只在 master 上分配」的规则，
> 本分支三条改为 **`DA89`/`DA90`/`DA91`**（master 当时最大号 DA88）。
> 第三次（2026-12-09 21:34 合入 master）时 master 已占用 `DA89`（`LS-2`/`LS-4` 入口复核第二轮）
> 与 `DA90`（`LS-2` 收窄立项），故最终定为 **`DA91`/`DA92`/`DA93`**（master 当时最大号 `DA90`）。
> 正文、设计稿、计划、清点文档与代码注释已同步。
>
> **编号与合并裁定（本次 `l2/code` 合并 master）**：本次合并另有三条裁定：
> 1. **ABI 版本**：采用 master 的 `0x00010001`（major=1 minor=1；mem 结构从 24 加宽到 32 字节），`gn_abi_version`、公共头与构建清单同步；code 自身不新增次版本语义。
> 2. **句柄族**：以 master 合入后的现状为准——已发布域与 `mem` 合计只占 family `0x00`（`mem` 复用 `gn_bmgr` 句柄、不新建 family）。`addr_map` 保持 `0x01`；原 `0x02` 在本表登记为「下一个立项的 L2 切片」，master 的 `LS-1`（mem）即该片，故 **code 游标族改为 `0x03`**。改号后 code 句柄测试与跨族拒绝测试必须继续成立。
> 3. **DA 编号**：本分支三条最终为 `DA91`/`DA92`/`DA93`；master 的 `DA77`–`DA90` 保持不变。

依据：用户 2026-12-07 对 `design/l2-native-abi-inventory.md` §12「需裁决」的逐项裁定；
清点文档（同日只读调查，`docs/programdb/design/l2-native-abi-inventory.md`）；DA64（L2 = 业务域纵向迁移）；
DA67（`LS-n` 编号与片完成判据）；`design/l0-abi-draft.md` §5（原始版本/构建号策略）。
本 DA 只写文档，不改产品代码、不跑门禁。

### 决定

| 项 | 裁决 |
|---|---|
| **Q4 错误码** | 走 **A 方案**：新域只用通用码 `0/-1/-3/-4/-5/-6/-7/-8/-9/-100/-101`，禁止再引入 `-12/-13` 这类与通用表相邻的私有值。抽出唯一 `native/ghidra-native/src/db/error.rs` 作为常量源，各 `ffi_*.rs` 改为引用它（现状是 8 份复制）；Java 侧恢复统一 `describe(code)`，mem 的按入口翻译保留并在注释说明原因。 |
| **Q3 句柄** | 仅**新域**使用 `(family<<56)\|(slot<<32)\|gen`；**已发布域（bfile/bmgr/chained/changemap/recovery/version/table/cursor/session）编码一律不动**。family 分配见下表；`family=0` 保留给未打标编码（数值等于现有 `(slot<<32)\|gen`）。 |
| **Q2 build-id** | 短期**不改**现有整包 SHA-256 校验语义；新增「导出符号清单哈希」作为 `ghidra_native_build.properties` 的**辅助字段**（建议键 `ghidra.native.exports.sha256`），只供诊断/审计，**不据此宣称兼容**，也不替代现有 build-id 拒绝逻辑。 |
| **Q1 次版本** | 合并后 ABI 采用 master 已发布的 **1.1（`0x00010001`）**；**不拿次版本宣称兼容**，兼容性仍由 build-id 精确锁定，Q2 的辅助字段只作审计。`gn_abi_version` 主版本必须为 1。 |
| **Q5 头文件/符号清单** | 当前 21 个「实现存在、`ghidra_native_db.h` 未声明」的符号**补齐**到公共头；新增**导出/声明一致性测试**；把 `include/ghidra_native_db.h` 纳入 `cargoBuild.inputs` 与 `packageNativeRelease`。清单见清点文档 §2.0；数量随 UC-C1 落地会变化，**以一致性测试为准**。 |
| **Q6 session UAF** | 用 **generation 检查**修复，**公开签名不变**（仍是 `gn_handle`/`u64` token）。session 增加 live-set（token → generation）：所有 session 操作先校验 live-set 中的 token + generation 再解引用；`session_close` 先从 live-set 移除再释放；**重复 close 返回 `GN_E_BAD_HANDLE (-100)`，不得崩溃**。禁止再对未经验证的 token 执行 `Box::from_raw`。 |
| **Q8 observer 重入** | observer 对**同一张表**的重入（upcall 内再调用该表）必须返回 `GN_E_ILLEGAL_STATE (-7)`，**不阻塞、不死锁**；其它表/其它域句柄可重入不变。实现须在进入 observer 前置 per-thread「正在观察该表」标记，重入时在取 engine 锁之前失败。 |
| **Q7 NativeDll** | `NativeDll` 提升为**公共基座**，各后端统一迁移；迁移顺序与首个落地方见下节。 |
| **Q9/Q10 容量** | `gn_mem_get_into` 与 `gn_chained_tables` 的**容量不足**统一返回 `GN_E_BUFFER_TOO_SMALL (-9)`（不再分别用 `-1/-2` 或 `-4`）。`gn_mem_get_into` 维持 `int64` 字节数成功返回；返回类型子问题不在本 DA 改，如需改另立 DA。 |

### family 编号分配（Q3，按 master 合入后现状）

| family（bits 56–63） | 域 | 状态 |
|---:|---|---|
| `0x00` | 已发布域：bfile / bmgr / chained / changemap / recovery / version / table / cursor / session；`mem` 复用 `gn_bmgr` 句柄 | 编码不变；数值同现有 `(slot<<32)\|gen` |
| `0x01` | `addr_map`（UC-C1） | 已按本 family 落地；不得复用 |
| `0x02` | 下一个立项的 L2 切片（master `LS-1`/mem；mem 自身不新建 family） | 已由 master 合入 |
| `0x03` | `code` 游标（code-M1） | 本次合并由 `0x02` 改号 |
| `0x04`–`0x7F` | 后续 L2 切片 | 逐片登记，不得复用 |
| `0x80`–`0xEF` | 保留 | 不得使用 |
| `0xF0`–`0xFF` | 临时/实验 | 不得进入发布包 |

> 说明：`session` 是公开的指针 token（Q6 单独修），不参与 family 分派；`mem` 以整个 `bmgr` 句柄为键，自身不产生句柄，不需要 family。

### UC-C1 `addr_map` 符号登记（Q5/Q3，2026-12-07）

| 项 | 登记值 |
|---|---|
| 域 / 前缀 | `addr_map` / `gn_addr_map_` |
| family | `0x01`；句柄 `(0x01<<56)\|(slot<<32)\|gen`。跨 family、陈旧 gen、已关闭 slot 一律 `-100`，不得静默命中 |
| 错误码范围（A 方案） | `0`、`-4`、`-7`、`-9`、`-100`、`-101`；无 `-12/-13` 等私有邻接值 |
| 句柄域 | 独立 slot 表（Rust 进程内）；`open` 分配/复用 slot 并自增 gen；`close` 置空并自增 gen |
| 容量 / 部分写 | `gn_addr_map_key_range`：`out_pairs==NULL` 为探测（`0`，只写 `*out_count`）；非空但 `pair_cap` 不足 → `-9`，仍写所需 count；成功无部分写 |
| upcall | 无（Java→Rust 单向） |
| 头文件新增符号（9） | `gn_addr_map_open`、`reload`、`encode`、`encode_absolute`、`decode`、`key_range`、`close`、`dispose`、`live_count` |
| 备注 | Java `NativeAddressMap` 的私有 Loader 待 DA91 Q7 步骤 6 折叠为 `NativeDll`，不阻塞 UC-C1；`db/mod.rs` 与头文件为追加式，需与同 worktree 的 code-M1 行解码会话串行合入 |

### code-M1 `code` 符号登记（Q5/Q3，2026-12-07）

| 项 | 登记值 |
|---|---|
| 域 / 前缀 | `code` / `gn_code_` |
| family | `0x03`（`0x01` = `addr_map`，`0x02` 留给 master 已合入的下一个 L2 切片）。游标句柄 `(0x03<<56)\|(slot<<32)\|gen`；表句柄沿用既有 `gn_table_*`（family `0x00`），不重编码 |
| 错误码范围（A 方案） | `0`、`-1`、`-3`、`-4`、`-9`、`-100`、`-101`；无 `-12/-13` 等私有邻接值。行体 `Malformed` 统一映射 `-1`，`last_error` 写清表名/key/失败点 |
| 句柄域 | 游标：进程内 slot 注册表；`open` 分配 slot，`close` 移除并释放已开的 engine 游标；重复 close 幂等返回 `0`；跨 family 返回 `-100` |
| 容量 / 部分写 | 游标：`-9` 时 `*out_bytes=required`、`*out_count=0`、`*out_has_more=1`，不前进、不丢条目；变长点查 `-9` 写 `*out_required`、`*out_used=0`。成功路径无部分写 |
| upcall | 无（Java→Rust 单向） |
| 头文件新增符号（24） | 点查/边界 7：`gn_code_inst_get`、`inst_boundary`、`data_get`、`data_boundary`、`comment_get`、`proto_get`、`context_get`；游标 17：`gn_code_cursor_page`、`gn_code_cursor_close`，以及 `inst`/`data`/`comment`/`proto`/`context` × `iter_open`/`iter_next`/`iter_close`（15） |
| 备注 | 头文件声明与「导出/声明计数一致性」在 Task 5 追加；新增导出会改变整包 build-id SHA-256，Java 侧必须重建 DLL/刷新资源后才走 native |

### 非 code 命名空间历史漂移待清偿登记（Q5，2026-12-07，只登记不修）

来源：`design/l2-native-abi-inventory.md` §2.0「21 个实现存在、头文件无声明」与冲突 `C3`（头文件与实现漂移 21 个符号）。本轮 `code-M1` **只补齐 `gn_code_*`（24 个，见上节），下列 21 个历史漂移不修**，登记待清偿；数量以 `export-vs-header` 一致性测试为准，测试落地后若计数变化按测试修正本表。

| 域 | 未声明数 | 符号清单 |
|---|---:|---|
| `gn_addr_map_*`（UC-C1，未提交） | 9 | `gn_addr_map_open`、`reload`、`encode`、`encode_absolute`、`decode`、`key_range`、`close`、`dispose`、`live_count` |
| `gn_bmgr_*` | 4 | `gn_bmgr_get_shared_handles`、`pin_buffer`、`unpin_buffer`、`create_buffer_view` |
| `gn_chained_*` | 5 | `gn_chained_set_size`、`split`、`append`、`shape`、`tables` |
| `gn_table_*` | 3 | `gn_table_first_key_in_range`、`last_key_in_range`、`iter_open_anchored` |
| **合计** | **21** | 其中 `gn_addr_map_*` 9 个属并行会话未提交，合入时按其登记补齐；其余 12 个属已发布面缺口 |

> 边界：本登记**不改变**「未登记的新符号不得进入 `ghidra_native_db.h` 或发布包」；也不把上述 21 个视为 `code-M1` 交付范围。清偿动作与 `db.h` 纳入 `cargoBuild.inputs`/`packageNativeRelease`、导出/声明一致性测试一并排期（C3）。

### 错误码遗留收编（Q4 的必然结果）

- 既有 mem 的 `-12`（字节不在本块）与 `-13`（native 不可用）属私有邻接值，需在 mem 合入或下次改动时收编：建议 `-12 → -5 (NO_SUCH_ELEMENT)`、`-13 → -7 (ILLEGAL_STATE)`；容量不足按 Q9/Q10 用 `-9`。
- 若 mem 实现方认为该映射丢失必要区分度，**另立 DA**，不得自行恢复 `-12/-13`。

### NativeDll 迁移顺序与首个落地方（Q7）

| 步骤 | 范围 | 首个落地方 | 前置 |
|---:|---|---|---|
| 1 | 公共 `NativeDll`：DLL 定位、build-id 资源校验、ABI 主版本检查、`SymbolLookup`/bind；**不含 Arena、不含业务符号** | `l1/mem`（`b9d54795f2` 已有 `db/NativeDll.java`，作为 canonical）；`l2/code` 合入时原样提升 | 无 |
| 2 | `db.buffers.NativeBufferMgrBackend` 迁移（同时覆盖复用其门控的 `NativeChangeMapBackend` / `NativeRecoveryBackend` / `NativeVersionBackend`） | `l2/code` 公共底座负责人 | 步骤 1 |
| 3 | `NativeBufferBackend` | 同上 | 步骤 1 |
| 4 | `NativeKernelLoader` 改为委托（保留 `gn_native_ping` 与诊断职责） | 同上 | 步骤 1 |
| 5 | `NativeTableStorage` | 同上 | 步骤 1 |
| 6 | `NativeAddressMap`（UC-C1） | UC-C1 实现方（其私有 Loader 折叠为 `NativeDll` 调用） | UC-C1 落地 + 步骤 1 |
| 7 | `NativeMemoryView` / `NativeChainedBackend`（mem） | `l1/mem` 合并时保持 | 步骤 1 |

- **谁先落地**：步骤 1 由协调者先派发，**不依赖任何切片**；步骤 2–5 由 `l2/code` 公共底座负责人按序落地；步骤 6 由 UC-C1 实现方在其合入后迁移，**不阻塞 UC-C1 交付**。
- 每步的完成判据：该后端删除自有的「定位/build-id/主版本」副本，只保留业务符号绑定与自己的 Arena/生命周期。

### 执行顺序（硬顺序）

1. **「符号清单 + 一致性测试」先于 `code-M1`。** 原因：整包 build-id 使每一次新增导出都改变 DLL 哈希、令旧 Java 资源失效；若先开代码后补清单，每片都会重复经历「加导出 → 重建资源 → 旧资源失效」的震荡，且无法用清单证明「只新增」。完成判据：① 21 个符号（含 UC-C1 落地后新增的 9 个，以测试为准）进入 `ghidra_native_db.h`；② 一致性测试可本地/CI 运行（导出表 vs 头文件声明）；③ `db.h` 进入构建输入与 release 包。**完成前，`code-M1` 不得新增任何导出。**
2. **新域追加符号先在本日志登记，再落地实现。** 登记至少包含：域/前缀、family 编号（Q3 表）、错误码使用范围（Q4）、句柄域、容量/部分写约定、是否有 upcall、头文件新增符号清单。**未登记的新符号不得进入 `ghidra_native_db.h` 或发布包。**

### 对清点文档的更新

- `design/l2-native-abi-inventory.md` §12 由「不确定 / 需要裁决」改为「已由 DA91 裁决」，逐项填入本 DA 的结论；§0–§11 的事实与统计不改。
- 清点文档 §12 的 Q5 原表述（「并入头文件还是保持实验性」）按本 DA 收窄为：**21 个已实现符号全部补齐**，addr_map 不保持实验性。

### 状态

- 已落地：本 DA + `design/l2-native-abi-inventory.md` §12 标注。
- 未做（按本 DA 后续落地）：产品代码零改动；未跑门禁；未改 `ghidra_native_db.h`、`build.gradle`、`error.rs`、session、observer、`NativeDll`。
- 合并后：ABI 采用 master 的 `0x00010001`；code 游标族由 `0x02` 改为 `0x03`，`addr_map` 保持 `0x01`。
- 已知例外：UC-C1 当前未提交的 `handle = index+1` 不符合 Q3；按其合入时改为 `family=0x01`，若合入时未改则登记为待清偿，不得作为发布面。
- `-12/-13` 的收编属 mem 实现方动作，本 DA 只给映射方向，不改分支代码。
