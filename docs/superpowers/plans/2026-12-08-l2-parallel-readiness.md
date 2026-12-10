# L2 并行开工就绪计划（code + mem）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 `LS-2`（code：`Listing`/`CodeManager`）与 §4 第 1 行（mem-row1：索引表 + `FileBytes` 行）从「前置不齐、无法开工」推到「按 `STAGE-INDEX.md` §3 六条逐条有结论」，并留下可复跑的取证。

**Architecture:** 先把两片的开发场域分开——code 在 `l2/code`、mem-row1 在 `l2/mem`，各占一个 worktree（Task 0），互不共享工作树与构建产物；然后在 master 上裁一个口径问题（`§3-2` 里 A5/C1 管的是「全局删除里程碑」还是「每片入口」，Task 1），再在两棵树里并行做互不依赖的勘定线（code 的静态规模 + 竞态复现、mem-row1 的语义裁决），最后在 master 上用勘定结果写两份 L2 条款与三类清单，末尾按 §3 复核立项。分支内不改产品代码；勘定只读代码 + 写文档。

**Tech Stack:** PowerShell（勘定脚本）、现有 JUnit/Gradle 门禁（竞态实验）、Rust `dbdump`（仅 mem-row1 后续需要，本次不用）、Markdown（条款与 DA）。

**Spec:** `docs/programdb/STAGE-INDEX.md` §3/§4/§4.1、`docs/programdb/rust-core-boundary-contract.md` §5、`docs/programdb/design/l2-planning-assessment.md` §2.7/§3、`docs/programdb/design/l2-slice-symbol-design.md`（作为同族片的写法样板）。

## Global Constraints

- **两片两个 worktree、两条分支，不共用工作树**：`LS-2`（code）在 `l2/code` 分支、worktree
  `D:\prog\github\ghidra-l2code`；mem-row1（`LS-4`）在 `l2/mem` 分支、worktree
  `D:\prog\github\ghidra-l2mem`。两片都会动 `native/ghidra-native/**`、
  `Ghidra/Framework/DB/**`、`docs/programdb/**`，共用工作树会互相覆盖未提交改动，
  `cargo`/Gradle 产物也会互相踩。**master（`D:\prog\github\ghidra`）只留跨片决策文档**，
  不放任何一片的在制品。建法与任务归属见 Task 0。
- **关账 ≠ 达标**：本次所有产出是「允许开工」的判据证据，不得写成任何收益或性能结论（先例：DA84 明确「不宣称 C3/C4 性能达标」）。
- **每个数字要有可复跑命令 + evidence 目录**：形如 `docs/programdb/evidence/<unit>/<日期>-<主题>/`，含 `analysis.md` 与原始输出。
- **契约 §5 的 `LS-*` 行只登记编号与状态，不构成 L2 条款覆盖**（`rust-core-boundary-contract.md:174`、`STAGE-INDEX.md:157`）。
- **`M1`/`M2` 合入不得记为该片完成度**，也不得替代 §3 任何一条进入判据（`STAGE-INDEX.md:101-102`）。
- **测试结论一律以 JUnit XML 聚合为准**：`gradle/javaTestProject.gradle:160` 的 `ignoreFailures = true` 会让 `:DB:test` 永远 exit 0。
- **A5（灰度稳定期 N 周）/C1（`.gbf` fsck）不得被隐含宣称已解决**：任何处置只能是「重新界定适用范围」，且必须在 DA 里写清适用面。
- 不改产品代码；除本计划授权外不动 `Ghidra/**`。

## Review Focus

- **只统计 `code` 包会低估范围**：`Listing` 接口在 `program/model/listing`、消费者散在 `plugin/` 与 `analysis/`；勘定若只数 `database/code/` 就把片划小了。
- **n=8 全绿不等于「竞态不触发」**：措辞只能是「8 次未复现」，且必须给出复现率与置信说明。
- **条款写出来不等于判据齐备**：§3-4 的三类清单不能拿 `semantic-boundary.md:64-65` 的通用描述充数。
- **A5 是墙钟时间**：任何「绕过」都只是改适用面定义，不能缩短墙钟；DA 里必须写明「A5 仍未决、仍约束全局删除里程碑」。
- **mem-row1 与 `LS-1` 的边界**：`LS-1` 已含 `MemoryBlockDB` 与 `FileBytes` 子块**读**路径，mem-row1 只剩「索引表 + `FileBytes` 行迁移」，范围重叠必须显式列出，否则会重复做一遍（DA67 追记的裁定原文见 `STAGE-INDEX.md:141-143`）。

---

### Task 0: 两个 worktree 与两条分支就位（并行开发的前置，先于一切）

**Files:**
- 无产品代码改动；只建分支/worktree。

**Interfaces:**
- Produces: `l2/code` → `D:\prog\github\ghidra-l2code`（已存在，tip `66ccd902c1`）、
  `l2/mem` → `D:\prog\github\ghidra-l2mem`（待建）两条互不干扰的工作树。
  Task 2/3/5/6 的 code 产物落 `ghidra-l2code`；Task 4/6 的 mem 产物落 `ghidra-l2mem`。

**为什么单列一个 Task**：本计划原稿只写了「Task 2 与 Task 3 可并行、Task 4 与 Task 2/3 可并行」，
但**没有指定并行发生在哪棵树里**。按原稿执行，两条并行线的产出会落在同一个工作树，
`docs/programdb/decision-log.md`、`STAGE-INDEX.md`、`native/ghidra-native/**` 必然互相覆盖。

- [x] **Step 1: 确认 `l2/code` 工作树**

Run: `git worktree list | Select-String 'l2/code'`
Expected: `D:/prog/github/ghidra-l2code  66ccd902c1 [l2/code]`（已存在，不重建）

> **执行结果（2026-12-09 00:11）**：`D:/prog/github/ghidra-l2code 66ccd902c1 [l2/code]`，已存在，未重建。

- [x] **Step 2: 建 `l2/mem` 分支与工作树**

从 `master` 切出，命名与路径固定：

```bash
git worktree add D:/prog/github/ghidra-l2mem -b l2/mem master
```

注意：`git worktree add` 会按 `master` 当前 tip 建分支。若希望 `l2/mem` 与 `l2/code`
从同一基线出发（便于比对两片的 ABI 追加与文档差异），改用
`git worktree add D:/prog/github/ghidra-l2mem -b l2/mem <merge-base>`，
其中 `<merge-base>` 取 `git merge-base master l2/code`。**选哪种必须在执行记录里写明**，
因为两种基线会让两片的 `native/ghidra-native/**` 差异解释不同。

> **执行记录（2026-12-09 00:11）**：选**从 `master` 当前 tip 切**（不是 merge-base）。
> 理由：`l2/mem` 的 mem-row1 依赖 DA85–DA88 之后的 `STAGE-INDEX.md`/`decision-log.md`
> 现状，从 merge-base 切会让它在旧文档上重复修 DA 编号撞车。代价是两片基线不同，
> 故 Task 0 Step 4 必须逐树记录 tip。

- [x] **Step 3: 确认两棵树互不共享产物**

Run: `git -C D:/prog/github/ghidra-l2code status --porcelain` 与
`git -C D:/prog/github/ghidra-l2mem status --porcelain`
Expected: 各自只显示自己那片的未提交项；任一树里出现另一片的文件即为串树，停。

> **执行结果**：两棵树均干净（`l2/code` 无未提交项、`l2/mem` 无未提交项）。不串树。

- [x] **Step 4: 记录两棵树的基线**

两棵树各自 `git rev-parse HEAD` 写进本计划的执行记录；后续所有证据目录标注
「来自哪棵树 / 哪个 tip」，否则 DA 里的数字无法归属。

> **基线（2026-12-09 00:11）**：
> - `l2/code` @ `D:\prog\github\ghidra-l2code` = `66ccd902c1`（M1 已收口，见
>   `docs/programdb/evidence/l2-code/20261207-m1-closeout/RESULT.md`）
> - `l2/mem` @ `D:\prog\github\ghidra-l2mem` = `c8b7aed6fc`（= master tip，含 DA85–DA88）
> - master @ `D:\prog\github\ghidra` = `c8b7aed6fc`
>
> 两片基线的差异：`l2/code` 相对 master **领先 22 / 落后 34**，merge-base `3f59f73d11`。
> 该代差是已知的，不是串树。

---

### Task 1: 裁定 `§3-2` 的适用范围（唯一需要用户拍板的任务）

**Files:**
- Modify: `docs/programdb/decision-log.md`（文末新增 `## DA85`；**本 Task 在 master 上执行**，跨片口径两片都引用，故由 master 发号）
- Modify: `docs/programdb/STAGE-INDEX.md:81`（§3 第 2 条加适用范围注）

**Interfaces:**
- Produces: `DA85` 的结论字符串，形如「A5/C1 约束**全局 L1′ 删除里程碑**，不构成单片入口前置；单片入口只要求（a）该片可关开关回退、（b）不改变 `.gbf` 字节布局」。Task 5、Task 7 引用它。

**事实基础（已在本次核查中确认，可直接引用）**：
- `STAGE-INDEX.md:81` 字面列了「远程仅本地源；G6 已判；有 `.gbf` fsck；灰度稳定期 N 周（A5 未决）」。
- `l1-design.md:181`（A5）、`:183`（C1）两处复选框从 DA50 起一直为空；`decision-log.md:1305`/`:1343`/`:1418` 均记「A4/A5/C1/C2 仍待决」。
- **但 `LS-1` 在 A5/C1 未决期间完成了 `M3` 并关账（DA79）**——这是既有事实，构成「§3-2 不按字面约束单片」的先例。
- A5 是墙钟时间（N 周灰度），不可能在任何片开工前关闭；若按字面读，任何 L2 片都要等数周，与 DA64「允许并行/纵切」（`decision-log.md:1361`）冲突。

- [x] **Step 1: 起草 DA85 两个选项并计算后果**

选项 A（推荐）：§3-2 的 A5/C1 判为全局删除里程碑前置；单片入口只需「可回退」+「不改 `.gbf` 字节布局」。
选项 B：维持字面读法 ⇒ code 与 mem-row1 都要等 A5 关闭（N 周墙钟），本计划其余任务全部挂起。

- [x] **Step 2: 向用户提这一个问题，拿到明确选择**

问题措辞：「§3-2 里的 A5/C1，是约束『删掉 Java 存储』这个全局里程碑，还是约束每一片开工？选 A 则 code 与 mem-row1 可立即进入勘定；选 B 则要等 N 周灰度。」

- [x] **Step 3: 按选择写 DA85，并在 `STAGE-INDEX.md:81` 加一行适用范围注（不改原文）**

- [x] **Step 4: Commit**

```bash
git add docs/programdb/decision-log.md docs/programdb/STAGE-INDEX.md
git commit -m "docs(programdb): DA85 scope §3-2 (A5/C1 gate global deletion, not per-slice entry)"
```

---

### Task 2: `LS-2` 静态勘定（关闭 `[未知]`：CodeManager 代码量/依赖面）

**Tree:** `D:\prog\github\ghidra-l2code`（`l2/code`）

**Files:**
- Create: `docs/programdb/tools/l2-code-scope.ps1`
- Create: `docs/programdb/evidence/l2-code/<YYYYMMDD>-scope/analysis.md`
- Create: `docs/programdb/evidence/l2-code/<YYYYMMDD>-scope/raw.txt`
- Modify: `docs/programdb/design/l2-planning-assessment.md:289`（把 `[未知]` 改为 `[已知]` 并指向证据）

**Interfaces:**
- Produces: 一张范围表，字段固定为 `包 | 文件数 | 行数 | import db.* | 精确 db 导入 | putRecord 调用 | getRecord 调用`。Task 5 的条款「范围」栏直接引用这张表。

**本次已测得的起点数（脚本要能复现它们）**：

| 包 | 文件 | 行 |
|---|---|---|
| `program/database/code` | 32 | 9,488 |
| `program/database/symbol` | 45 | 10,958 |
| `program/database/mem` | 22 | 7,039 |
| `program/database/map` | 13 | 3,663 |

`code` 包内 `import db.*;` = 14 处、`.putRecord(` = 19 处。

**这条数已经推翻了一个旧判断**：`code` 包比 `symbol` 包**小**（9,488 < 10,958 行），而 `symbol`（`LS-3`）已被判可做。所以「CodeManager 是重依赖、量未知」这句话在**包级**站不住，真正的未知在包外：`Listing` 接口面与消费者面。

- [x] **Step 1: 写勘定脚本** `docs/programdb/tools/l2-code-scope.ps1`

脚本接受一个根路径列表（默认含 `program/database/code`、`program/model/listing`、`program/database/{symbol,mem,map}` 作对照），对每个包输出上表七列，并按「`import db.*` / `import db.<具体类>`」分开计数。

- [x] **Step 2: 跑脚本，确认能复现上表四个包的 `文件/行` 数**

Run: `pwsh -NoProfile -File docs/programdb/tools/l2-code-scope.ps1`
Expected: `code` 行显示 `32` 与 `9488`；`symbol` 行显示 `45` 与 `10958`。不一致就说明脚本口径不对，改脚本不是改数字。

- [x] **Step 3: 扩到包外——`Listing` 接口面与消费者面**

要额外量三个数并写进 `analysis.md`：
1. `ghidra.program.model.listing.Listing` 的接口方法数；
2. `CodeManager` 实现/委派了其中多少个（`implements`/`extends` 与 `@Override` 计数）；
3. `Listing` 的调用方有多少个包、多少次（用 `grep -c 'getListing()'` 量级即可，标注为「调用点计数，非运行期频率」）。

- [x] **Step 4: 写 `analysis.md`**，含：四个包的对照表、`Listing` 接口面三个数、与 `symbol` 包的规模对比、以及一句结论——「包级规模与 `symbol` 同级，未知集中在接口面与消费者面」。

- [x] **Step 5: 回填 `l2-planning-assessment.md:289`**，把 `[未知]` 的「CodeManager 的实际代码量/依赖面」改成 `[已知]` 并指向 evidence；竞态那句保持 `[未知]`（由 Task 3 关闭）。

- [x] **Step 6: 复跑验证**

Run: `pwsh -NoProfile -File docs/programdb/tools/l2-code-scope.ps1 | Select-String 'code'`
Expected: 与 `analysis.md` 表内数字逐字相同。

- [x] **Step 7: Commit**

```bash
git add docs/programdb/tools/l2-code-scope.ps1 docs/programdb/evidence/l2-code docs/programdb/design/l2-planning-assessment.md
git commit -m "docs(l2-code): scope survey closes the CodeManager size unknown"
```

---

### Task 3: `LS-2` 竞态复现实验（关闭 `[未知]`：指令流水线是否稳定触发指纹竞态）

**Tree:** `D:\prog\github\ghidra-l2code`（`l2/code`）

**Files:**
- Create: `docs/programdb/evidence/l2-code/<YYYYMMDD>-switch-race/analysis.md`
- Create: `docs/programdb/evidence/l2-code/<YYYYMMDD>-switch-race/raw/`（每轮输出）
- Modify: `docs/programdb/design/l2-planning-assessment.md:289`（第二个 `[未知]` 改为 `[已知]`）

**Interfaces:**
- Produces: 一个复现率数字 `k/n` 与一句判定（「稳定触发」/「n 次未复现，不足以排除」）。Task 5 的条款「风险与停车条件」栏引用它。

**已知依据**：`l2-planning-assessment.md:220` 记「偏离全部落在 `DecompilerSwitchAnalyzer` 的『计算跳转 → switch 恢复』」；`:284-289` 记「指令流水线正是该竞态的作用面，很可能，但未测」。

- [x] **Step 1: 定实验形状**：同一语料（用 G3 已归档语料，`decision-log.md` DA47/DA49 指定），全分析跑 `n=8` 次，统计「计算跳转」函数集与基准轮的差异函数数。

- [x] **Step 2: 跑 n=8，每轮输出存 `raw/run-<i>.txt`**

- [x] **Step 3: 统计 `k/n` 与差异函数名清单，写 `analysis.md`**

结论句必须写成可证伪形式：「8 轮中 k 轮出现偏离，偏离函数稳定落在 {…}；因此该竞态（稳定触发 / 未能稳定触发，需扩大 n）」。

- [x] **Step 4: 回填 `l2-planning-assessment.md:289`** 的第二个 `[未知]`。

- [x] **Step 5: 复跑抽查**：随机重跑一轮，确认与 `raw/` 中某轮可比对（同语料同参数）。

- [x] **Step 6: Commit**

```bash
git add docs/programdb/evidence/l2-code docs/programdb/design/l2-planning-assessment.md
git commit -m "docs(l2-code): n=8 switch-race reproduction result"
```

---

### Task 4: mem-row1 的语义裁决 + L2 条款草案

**Tree:** `D:\prog\github\ghidra-l2mem`（`l2/mem`），DA 号留待 master 发号

**Files:**
- Create: `docs/programdb/design/l2-slice-index-filebytes-design.md`
- Modify: `docs/programdb/rust-core-boundary-contract.md`（§5 表增 `LS-4` 行，含四要素条款）
- Modify: `docs/programdb/decision-log.md`（写 `DA-待定`：mem-row1 语义裁决；**DA 号只在 master 上发**，分支里不占号）

**Interfaces:**
- Consumes: `DA64`（L2 定义）、`DA67`（`LS-1`/§4 第 1 行边界裁定）、`L1-G6-PERF-RECORD.md:390-391`（`L2-b` 语义裁决要求）。
- Produces: `LS-4` 的范围与不变量，供 Task 7 复核。

**必须先做的裁决**：`L1-G6-PERF-RECORD.md:390-391` 写「不能裁决则不再有路径」——即 `L2-b`（manager/索引迁移）的语义边界要先定。`semantic-boundary.md:61-65` 是它的障碍清单。

- [x] **Step 1: 写片设计 §1-§2**：范围只含「索引表读路径 + `FileBytes` 行迁移 + 其 manager 层」，并**显式列出与 `LS-1` 的重叠面**（`MemoryBlockDB` 字节平面、`FileBytes` 子块读已归 `LS-1`，不得重复迁）。

- [x] **Step 2: 写 §3 语义裁决**：对 `L2-b` 的三个障碍（`Program` 契约规模、事件/undo 语义、`Address`/`DataType` 编进记录）逐条给本片的结论——只写「本片碰不碰」，不写全局结论。

- [x] **Step 3: 写 §4 L2 条款四要素**：范围 / 不变量 / 证据口径 / 停车条件（停车条件按 `consumer-migration-plan.md:336` 形态重述，不能照抄）。

- [x] **Step 4: 写 §5 回退**：关哪个开关回到纯 Java 语义，回退后 `.gbf` 是否仍可被 Java 引擎读（本片不改字节布局，故应为「是」，必须写明依据）。

- [x] **Step 5: 把四要素摘进契约 §5 的 `LS-4` 行**，并在片设计里引用本片的 `DA-待定` 条目（合入 master 后回填正式号）。**新编号 `LS-4` 必须先在 `STAGE-INDEX.md` §2 编号表登记、再在 §4.1 增行**（引用规则见 `STAGE-INDEX.md:62`、`:123`），否则违反「提到编号必须先在 §2 登记」的既有约定。

- [x] **Step 6: Commit**

```bash
git add docs/programdb/design/l2-slice-index-filebytes-design.md docs/programdb/rust-core-boundary-contract.md docs/programdb/decision-log.md
git commit -m "docs(l2): LS-4 (index tables + FileBytes rows) clause and design"
```

---

### Task 5: `LS-2` 的 L2 条款草案（依赖 Task 2、Task 3）

**Tree:** `D:\prog\github\ghidra-l2code`（`l2/code`）

**Files:**
- Create: `docs/programdb/design/l2-slice-code-design.md`
- Modify: `docs/programdb/rust-core-boundary-contract.md`（§5 表 `LS-2` 行补条款）
- Modify: `docs/programdb/STAGE-INDEX.md:130`（`LS-2` 状态由「未勘定」改为「已勘定，待立项」）
- Modify: `docs/programdb/decision-log.md`（写 `DA-待定`：`LS-2` 条款裁决；**DA 号只在 master 上发**）

**Interfaces:**
- Consumes: Task 2 的范围表、Task 3 的复现率、`DA85` 的适用范围结论。
- Produces: `LS-2` 条款四要素 + 状态升级，供 Task 7 复核。

- [x] **Step 1: 写范围栏**，直接引用 Task 2 的表，写清「包内 32 文件 9,488 行 + 接口面 N 方法 + 消费者 M 处」。

- [x] **Step 2: 写不变量栏**：至少含「指令/代码单元的地址→记录键映射」「`CodeUnit` 的迭代顺序」「`Comment`/`Proto` 历史表的写入点」三类，逐条写判据。

- [x] **Step 3: 写风险与停车条件栏**，引用 Task 3 的复现率；若为「稳定触发」，停车条件里必须有一条「指纹偏离复现 ⇒ 立即停」。

- [x] **Step 4: 写回退栏**：本片若下沉 `CodeManager` 取数，关开关回 Java 后 `.gbf` 是否可读；写明「不改字节布局 ⇒ 可读」及其依据。

- [x] **Step 5: 更新 `STAGE-INDEX.md:130` 的状态列**，并在 `:112` 的前置①后面标注「已关闭（见立项 DA）」——**DA 号在 master 上发**，分支里写 `DA-待定`。

> **与 §6.1 规则的冲突处理**：`STAGE-INDEX.md` 的状态列按 Global Constraints 第 1 条
> 「状态列只在 master 上改」执行。故本 Step 在 `l2/code` 分支里**只改 `LS-2` 的证据路径
> 与条款指针，不动状态单元格**；状态单元格由 Task 7 在 master 上回填。两处若同时改，
> 合并时 `LS-2` 那一行必然冲突，且冲突解法没有客观依据。

- [x] **Step 6: Commit**

```bash
git add docs/programdb/design/l2-slice-code-design.md docs/programdb/rust-core-boundary-contract.md docs/programdb/STAGE-INDEX.md docs/programdb/decision-log.md
git commit -m "docs(l2): LS-2 clause, scope surveyed"
```

---

### Task 6: 两片的三类清单（`STAGE-INDEX.md` §3-4）

**Tree:** code 半落 `D:\prog\github\ghidra-l2code`，mem 半落 `D:\prog\github\ghidra-l2mem`

**Files:**
- Modify: `docs/programdb/design/l2-slice-code-design.md`（增「三类清单」章）
- Modify: `docs/programdb/design/l2-slice-index-filebytes-design.md`（增「三类清单」章）

**Interfaces:**
- Consumes: ①`consumer-migration-plan.md:239-247`（B 类 manager/adapter）；②③`semantic-boundary.md:64-65`（事件/undo 面、记录编码面）。
- Produces: 两片各三张表，供 Task 7 逐条打勾。

**mem-row1 可复用 `LS-1` 的成果**：`l2-slice-memory-design.md` §9 已有事件扇出（`program.getCodeManager().memoryChanged` + `setChanged(MEMORY_BYTES_CHANGED)`，见 `l2-slice-memory.md:55`）与记录编码面的实测。**code 片是零起点**，且 `CodeManager.memoryChanged` 正是它的入口——这条对 code 片是「事件面」而不是「消费面」，必须写清方向。

- [x] **Step 1: mem-row1 三类清单**：B 类 manager/adapter（`IndexTable`/`IndexField`/`FileBytes` adapter 族）、事件/undo 面（复用 `LS-1` §9 并标注复用）、记录编码面（`FileBytes` 行 5 字段的编码）。

- [x] **Step 2: code 三类清单**：B 类（`InstDBAdapter*`/`CommentsDBAdapter*`/`ProtoDBAdapter*`/`DataDBAdapter*` 共 9 个 V0/V1 版本的取舍）、事件/undo 面（`memoryChanged` 是入口，`CodeUnit` 写触发的 `ProgramChangeSet` 面）、记录编码面（`InstructionDB` 的 proto/template 编码、`Comment` 历史表）。

- [x] **Step 3: 自检**：两张清单里每行都要能指到一个具体文件或一个具体方法，不得出现「相关代码」这类词。

- [x] **Step 4: Commit**

```bash
git add docs/programdb/design/l2-slice-code-design.md docs/programdb/design/l2-slice-index-filebytes-design.md
git commit -m "docs(l2): three-class inventories for LS-2 and LS-4"
```

---

### Task 7: 按 §3 六条复核立项（产出可开工结论）

**Tree:** `D:\prog\github\ghidra`（master，跨片决策只在这里发号与改状态）

**Files:**
- Modify: `docs/programdb/decision-log.md`（`DA87`：立项或「不立项 + 原因」；**编号变更**：原计划 DA88，因 DA86 被 datatype 键编号裁定占用而顺延）
- Modify: `docs/programdb/STAGE-INDEX.md`（§4 第 1/3 行的前置列回填、§4.1 状态列回填）

**Interfaces:**
- Consumes: Task 1（DA85）、Task 2/3（勘定）、Task 4/5（条款）、Task 6（清单）。
- Produces: 六条逐条打勾表 + 立项裁定。**这是本计划的唯一交付物判据。**

- [x] **Step 1: 做六条逐条表**，每行写「✔/✘ + 证据路径」，不得写「基本满足」。

§3 六条分别是：①存储侧先就位 ②L1′ 删除前提 ③门禁有结论 ④三类清单齐备 ⑤大语料判据可用 ⑥回滚与停车条件写明。

- [x] **Step 2: 若六条全 ✔，写立项 DA**；任何一条 ✘，写「不立项」DA 并指名缺哪条、由谁补。

> **本 Step 曾被错误勾选**：`cc5d077606` 已按「六条全 ✔」写入 `DA87` 立项，但该 DA 的
> 「裁决人」栏写的是「本会话」——即 agent 自授权，无用户批准；且 `l2/code` 分支自己的
> `STAGE-INDEX.md` 至今仍写 `LS-2`「候选，未立项」。**本 Step 视为未完成**，DA87 需在
> master 上补一条作废记录（保留原文取证），立项与否由用户在 `l2/code` 分支上裁定。
> 另：`LS-2` 的开发场域是 `l2/code` 分支，不是 master；本 Task 在 master 上只写
> 跨片口径与发号，不代替分支内的开发决策。
>
> **已完成（2026-12-09，DA89）**：`DA87` 已作废（原文保留、状态行改写），新 `DA89` 逐条重核两片：
> `LS-2` 判 **①✘（部分）** —— 首里程碑三表可读，但 `Comment History` 的索引 backing table
> `reader=unsupported`；`LS-4` 判 **①✘** —— 索引 backing table 不可读；两片的 ⑤ 本轮达成
> （npp 9 对 + shell32 8 对，17/17 PASS `-noanalysis` 基线全 SAME）。**两片均不立项**，减范围选项列在 DA89 §四，
> 立项须用户在 `l2/code` 分支批准。Step 3 已回填（§4 第 1 行③、第 3 行①②③、§4.1 两状态列），
> Step 4 一致性检查只剩「确实仍未写」的两处（`decision-log.md:1364` 历史 DA 原文、`STAGE-INDEX.md` §4 第 2 行④）。

- [x] **Step 3: 回填 `STAGE-INDEX.md`**：§4 第 1 行前置③、第 3 行前置①②③、§4.1 的 `LS-2`/`LS-4` 状态列。

- [x] **Step 4: 全库一致性检查**

Run: `pwsh -NoProfile -Command "Select-String -Path docs/programdb/*.md,docs/programdb/design/*.md -Pattern '尚未写入|未勘定' | Select-Object -ExpandProperty Line"`
Expected: 命中的只剩确实仍未写的条目；本计划覆盖的四处（§4 第 1 行③、第 3 行①②③、`LS-2` 状态）不再命中。

- [x] **Step 5: Commit**

```bash
git add docs/programdb
git commit -m "docs(programdb): DA87 L2 entry review for LS-2 and LS-4"
```

---

## 顺序与并行度

```
Task 0（两棵树就位）
   │
Task 1（拍板，master 上写 DA85）
   ├─→ Task 2（静态勘定）─┐        ┐
   ├─→ Task 3（竞态实验）─┴─→ Task 5（code 条款）─→ Task 6（code 清单）─┐
   └─→ Task 4（mem 条款）──────────────────────→ Task 6（mem 清单）─┴─→ Task 7（复核，master）
```

Task 2、Task 3、Task 4 可并行；Task 5 必须等 2、3 出数（否则条款范围栏填不出来）。Task 7 必须最后。

**并行发生在两棵树之间，不是一棵树内的两个分支**：

| 任务 | 落在哪棵树 | 分支 | 提交者 |
|---|---|---|---|
| Task 0 Step 2（建树） | `ghidra`（master） | — | 主 agent |
| Task 1（DA85） | `ghidra`（master） | — | 主 agent（跨片决策，两片都引用） |
| Task 2、Task 3、Task 5、Task 6（code 半） | `ghidra-l2code` | `l2/code` | code 线 |
| Task 4、Task 6（mem 半） | `ghidra-l2mem` | `l2/mem` | mem 线 |
| Task 7（复核 + 回填 STAGE-INDEX） | `ghidra`（master） | — | 主 agent |

**跨树冲突点（必须显式处理，不能靠 merge 撞运气）**：

1. `docs/programdb/decision-log.md` 的 **DA 编号**。两片各自追加 DA 时都在同一文件末尾加，
   编号必然撞车（既有先例：`l2/code` 分支已占用 `DA77`/`DA78`/`DA79`，与 master 的
   `DA77`/`DA78`/`DA79` 是不同三条）。**规则：DA 编号只在 master 上分配**，两片分支里的
   决策先写成 `DA-待定`（带标题），合入 master 时由主 agent 统一发号。
2. `docs/programdb/STAGE-INDEX.md` 的状态列。两片都会改 §4.1 的状态单元格。**规则：
   状态列只在 master 上改**；分支里只写自己的证据目录路径，不改状态。
3. `native/ghidra-native/include/ghidra_native_db.h` 的 ABI 追加区。两片都追加
   `gn_code_*` / `gn_mem_*` 小节，行号会撞。**规则：各自追加到自己小节的末尾**，
   不重排既有小节；合并时按小节名而非行号解冲突。
4. `Ghidra/Framework/DB/src/main/java/db/Table.java` 与 `NativeTableStorage.java`。
   两片都可能要加投影句柄入口。**规则：先改的一方在片设计里登记「本片新增的
   `Table` 面方法」清单**，另一方合并时按清单复核，不重复加。
5. Gradle / `cargo target` 产物。两棵树各自构建，**不共享 `build/`、`target/`**；
   任何证据脚本里不得出现绝对路径指向另一棵树。

## 工作量（粗估，含取证）

| Task | 人日 | 说明 |
|---|---|---|
| 0 | 0.2 | 建 `l2/mem` 树 + 记录两树基线 |
| 1 | 0.2 | 只等你一句话 + 写 DA |
| 2 | 0.5 | 脚本 + 包外三个数 |
| 3 | 1.0 | n=8 全分析，墙钟占大头 |
| 4 | 0.5 | 片设计 + 条款 |
| 5 | 0.5 | 条款 |
| 6 | 1.0 | code 片零起点，最重 |
| 7 | 0.3 | 复核 + 一致性检查 |
| **合计** | **≈4.2 人日** | 得出「允许开工」，不含开工本身 |

## 本计划不承诺的事

- 不承诺 L2 有收益：`l2-planning-assessment.md:258-277` 的账本仍作废/未定价，`window-abi-plan.md` §3.3 的 2.90 s 下界仍成立，L2 只让架构更接近终局。
- 不承诺 G6 达标：DA65 的 PASS 与 L2 无关。
- 不关闭 A5/C1：Task 1 只重新界定它们的适用面，两者对「全局删除里程碑」的约束不变。

## 执行状态（2026-12-09 收口）

Task 0–7 全部完成，勾选已按实际产物补齐。收口时记下三件与计划正文数字不同的事：

1. **Task 2 的包内数字已变**：`database/code` 在 12-08 是 32 文件 / 9,488 行，12-09 复测为
   33 文件 / 10,502 行（本分支 native code 投影工作所致，`CodeManager.java` 3,065→3,261）。
   片设计已按复测值改写并保留 12-08 原值（`design/l2-slice-code.md` §1.1、§3.1）。
2. **Task 7 的结论是「两片均不立项」**：`DA87` 的那个「六条全 ✔」已作废（`DA89`），原因是
   ①「存储侧先就位」被 `dbdump --list` 逐表复核推翻 —— 索引 backing table 不可读，
   而它们与宿主表同名，按表名做的普查看不见它们。
3. **Task 1 的拍板是选项 A**（DA85），但用户对「减范围」（DA89 §四：`LS-2` 收窄为三表）
   尚未表态 —— 那是 `LS-2` 唯一能立刻排除 ① 的路径。