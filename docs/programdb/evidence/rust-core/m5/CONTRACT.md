# M5（C9 门禁收口）实施证据

日期：2026-12-17　状态：**执行中→本地可跑部分全绿；CI 与 required 设置待远端**
范围：登记 `M5`（Mode B 迁移里程碑，非 `LS-1-M1/M2/M3` 片内阶段），收口 C9 双层门禁。
边界：不改产品代码、不改内核、不提交；A02 建块行写仍归 `C11`，本单不改其登记。

## 1. 环境

| 项 | 值 |
|---|---|
| JDK | `/tmp/tools/jdk-25.0.5.1+2`（JDK 25） |
| PowerShell | 7.4.6（`/tmp/tools/pwsh/pwsh`，本机原无 `pwsh`，为实跑门禁临时安装；CI 由 ubuntu-latest 自带 `pwsh`） |
| 扫描集合 | `mem/**/*.java`（32）+ 3 个 DB 桥类 + `db.Table`（仅 R8/Scope-A）= 36 文件 |

## 2. C9 门禁（`docs/programdb/tools/check-thin-shell.ps1`）

| 场景 | 命令 | 结果 |
|---|---|---|
| 改动前 Scope-A | `-Mode ScopeA` | exit 1：`scopeA=0` 但 `unclassified=9` 触发硬失败 |
| 改动前 Ratchet | `-Mode Ratchet -Baseline docs/programdb/tools/thin-shell-baseline.json` | exit 1：`new=257 grown=0 stale=213 unexempted=911 baseline=517` |
| 补角色后 Scope-A | `-Mode ScopeA` | exit 0：`RESULT PASS`，`unclassified=0` |
| 基线重生成 | `-Mode Ratchet -RefreshBaseline -BaselineOwner 'owner（M5=C9 门禁收口裁定）' -BaselineReason 'M2/M3/M4 Mode B 迁移新增 Base/Wire/Handle 9 文件…'` | exit 0：`BASELINE REFRESHED … (561 entries)` |
| 重生成后 Ratchet | `-Mode Ratchet -Baseline docs/programdb/tools/thin-shell-baseline.json` | exit 0：`new=0 grown=0 stale=0 unexempted=911 baseline=561`，`scopeA=0`，`unclassified=0`，`r8=0` |

角色补充（9 个 M2/M3/M4 文件，均为职责对齐而非放宽）：

| 文件 | 角色 | 依据 |
|---|---|---|
| `MemoryBlockDBBase.java` / `MemoryMapDBBase.java` / `MemoryMapDBAdapterV3Base.java` | `l0-guard` | 承接原 `l0-guard` 壳迁移出的语义体 |
| `MemoryBlockDBWire.java` / `MemoryMapDBWire.java` / `MemoryMapDBAdapterV3Wire.java` | `marshalling` | 仅转交 `*Body`，无独立语义 |
| `MemoryBlockHandle.java` / `MemoryMapHandle.java` / `MemoryMapAdapterHandle.java` | `marshalling` | 句柄记账 |

基线元数据：`schema=t1-thin-shell-baseline/1`、`unit=LS-1 C9/M5`、`entryCount=561`、`note` 记录 owner 与增量原因；旧条目的 `terminal`/`releaseCondition` 按 `file|owner|rule` 保留。

## 3. 合成红绿用例（临时 `-Root` 沙盘，未触碰产品树）

沙盘 `/tmp/m5-synth` 用文件级符号链接复刻扫描集合；基线用绝对路径传入。

| 用例 | 操作 | 结果 |
|---|---|---|
| 未分类文件（红） | 新增 `UnclassifiedProbe.java` | exit 1：`unclassified=1`、`[new] …UnclassifiedProbe.java|<file>|ROLE` |
| 未分类文件（绿） | 删除该文件 | exit 0：`RESULT PASS` |
| 语义分支（红） | 在 `MemoryMapDBAdapterV3Base.java` 增加 `if (Integer.toString(mode).isEmpty())` 方法 | exit 1：`[new] MemoryMapDBAdapterV3Base.java|syntheticProbe|R1 x1` |
| 语义分支（绿） | 还原文件 | exit 0：`RESULT PASS` |

注：首次用 `if (mode > 0)` 未变红——`Test-AllowedBranch` 按 §4.5 明确放行纯数值边界检查（非门禁缺陷）；改用含方法调用的条件后按预期变红。

## 4. 生成物零容忍（proxygen）

| 门禁 | 命令 | 结果 |
|---|---|---|
| `--check` ×2 | `run-proxygen.sh --check --manifest … --plan … --type-map … --out … --classes <产品类目录>` | 两次均 `files=3 … determinism=identical drift=0` |
| `--verify-classes` | `--verify-classes --delta … --plan … --type-map … --include 'ghidra.program.database.mem.**,ghidra.program.model.mem.**'` | `entries=26 members=524 drift=0`，`approvedClasses=2 approvedMembers=13 outOfScope=114` |

## 5. CI（`.github/workflows/thin-shell-gate.yml`）

- `thin-shell-gate` 增加：JDK 25 → `fetchDependencies` + `:SoftwareModeling:compileJava` → `proxygen --check`（生成物重跑 diff 为空）。
- `thin-shell-gate` 增加 `check-thin-shell.ps1 -Mode Generated`（生成物零容忍，见 §8）。
- 新增 `mem-regression` job：Rust `cargo build --release` → 按 LS-1 harness 路径放置 `libghidra_native.so` → `:SoftwareModeling:test -I docs/programdb/tools/native-mem.init.gradle --tests 'ghidra.program.database.mem.*'` → 断言 JUnit XML 合计 `tests=147 failures=0 errors=0 skipped=0`（防止 assume 跳过导致假绿）。
- 语法自检：PyYAML 解析通过；`jobs=[thin-shell-gate, mem-regression]`，触发条件保持 `pull_request` + `push(main/master)`。
- **未能本地执行**：CI 实际运行、GitHub required check 勾选。需在 Settings → Branches → protection rules → Require status checks 勾选 `thin-shell-gate` 与 `mem-regression`。

## 6. Java mem 回归

21 类 / 147 tests / 0 failures / 0 errors / 0 skipped（2026-12-17 M4 收口同一产品字节码，每类独立 JVM；M5 未改产品代码，故未重复跑）。CI 侧新增同集合作业与计数断言。

## 7. 残余

- required check 只能在 GitHub 设置，仓内仅注释说明。
- `mem-regression` 依赖 `cargo build --release` 与 `fetchDependencies` 网络；首次上线需观察一轮实际耗时与 flake。
- A02 建块行写（`gn_mem_struct_add_block`）仍在 `§9.2.1` 登记，归 `C11`，M5 不动。

## 8. 生成物零容忍门禁（2026-12-17 追加）

范围：只做治理与门禁，不改产品逻辑、不改生成器、不改 `proxygen --check` 语义。

生成物（3 个，`docs/programdb/proxy/generated/ls1-memory/java/ghidra/program/database/mem/`，均由 `proxygen --emit` 产出、`--check` 守护）：

| 文件 | 角色 |
|---|---|
| `MemoryMapDB.java` | Mode B proxy 壳（`extends MemoryMapDBBase`，方法体只转交 `MemoryMapDBWire`） |
| `MemoryBlockDB.java` | Mode B proxy 壳（`extends MemoryBlockDBBase implements MemoryBlock`） |
| `MemoryMapDBAdapterV3.java` | Mode B proxy 壳（`extends MemoryMapDBAdapterV3Base`） |

改动：

1. `check-thin-shell.ps1` 新增 `-Mode Generated` 与 `-GeneratedDir`（默认 `docs/programdb/proxy/generated`）：对生成物逐行套 R1/R2/R3/R4/R6/R7/R8，**不读豁免登记、不进 Ratchet、无白名单**，任一命中即 exit 1；目录缺失或 0 个 `.java` 视为工具错误 exit 2（拒绝空集假绿）。生成物是签名镜像，故 R3 只对**非声明行**生效（字段/方法头/`package`/`import` 里的 `db.*` 属镜像表面），R5 不作用于这些镜像字段；其余行与产品源码同标准。
2. Ratchet 侧按 `GeneratedDir` 前缀显式过滤（`RATCHET SCOPE` 行会打印排除目录），基线刷新同样排除，并写入 `note`。
3. `.github/workflows/thin-shell-gate.yml` 在 Scope-A 之后加 `Generated artifacts zero tolerance` 步骤；`proxygen --check` 步骤保持原样。

实跑（`/tmp/pwsh/pwsh` 7.5.4；JDK 25 = `/tmp/jdk/jdk-25.0.5.1+2`）：

| 用例 | 命令 | 结果 |
|---|---|---|
| 生成物（绿） | `check-thin-shell.ps1 -Mode Generated` | exit 0：`Files: 3`、`hits=0`、`RESULT PASS` |
| 插入语义分支（红） | 在 `MemoryMapDBAdapterV3.java` 的 `updateSubBlockRecord` 体首加 `if (arg0 != null && arg0.getLongValue(0) > 0) { … }` | exit 1：`BY_RULE R1=1`，`[R1] MemoryMapDBAdapterV3.java:21 :: cond=arg0 != null && arg0.getLongValue(0) > 0` |
| 还原（绿） | `git checkout -- docs/programdb/proxy/generated` | exit 0：`hits=0`、`RESULT PASS` |
| 插入 `db.*` 可执行引用（红） | 在 `updateSubBlockRecord` 体首加 `db.DBRecord probe = arg0;` | exit 1：`BY_RULE R3=1`，`[R3] MemoryMapDBAdapterV3.java:21 :: R3 db.DBRecord` |
| 还原（绿） | `git checkout -- docs/programdb/proxy/generated` | exit 0：`hits=0`、`RESULT PASS` |
| 手改生成物（红，`--check`） | 在 `MemoryBlockDB.java` 末尾追加一行注释 | exit 1：`generated file differs: …/MemoryBlockDB.java (length 7796 != 7763)`、`E_GENERATED_DRIFT` |
| 还原（绿，`--check`） | `git checkout -- docs/programdb/proxy/generated` | exit 0：`files=3 … determinism=identical drift=0` |
| Scope-A（回归） | `-Mode ScopeA` | exit 0：`RESULT PASS` |
| Ratchet（回归） | `-Mode Ratchet -Baseline docs/programdb/tools/thin-shell-baseline.json` | exit 0：`new=0 grown=0 stale=0 unexempted=911 baseline=561 scopeA=0` |

基线变更：**无**。生成物本就不在产品扫描集合（`mem/**/*.java` + 3 个 DB 桥类 + `db.Table`）内，故 `thin-shell-baseline.json` 的 561 条中 0 条来自生成物；本次只是把「排除」从隐含改为显式（前缀过滤 + 独立模式），未重生成基线，`entryCount` 保持 561。


## 2026-12-18 收口重建（沙箱回滚后）门禁读数

沙箱于本轮收口期间回滚到 `827c7dcc` 快照并重新 clone，前序本地提交与证据丢失；以下为重建分支 `ls2/closeout-r2` 的实跑读数（工具链已重装：GCC 14.2 / JDK 25.0.5.1 / Gradle 9.1.0 / pwsh 7.4.6 / 重编 native `.so`）。

| 项 | 读数 |
|---|---|
| `cargo test` | 971 / 0 / 0 / 0 |
| mem 套件 | 22 suites / **151** / 0 / 0 / 0（含 `NativeBlockAddedDispatchTest` 4 例：5/5 内核、scratch 回退、drain 上限） |
| `:DB:test` 定向 | 78 / 0 / 0 / 0（`NativeTableRecordCountTest` 7 例） |
| 全量 `:DB:test` | 626 / 46 / 0 / 19；与基线 `827c7dcc`（619 / 46 / 0 / 19）**失败名单逐行一致**，见 `db-full/` |
| header | PASS（308 = 308） |
| proxygen `--check` | `files=3 manifest=f09cedaf… determinism=identical drift=0` |
| 棘轮 | 首次 `new=11 grown=2` → 刷新 561→**572** → `new=0 grown=0 stale=0 unexempted=927 baseline=572` **PASS** |

棘轮变化原因：C11 建块行写切内核后的壳侧编组面（`NativeMemoryView.addBlockNative`、`MemoryMapDBAdapterV3Base` 的 `bindNativeSources`/`createBlockRowsThroughKernel`/`lastCreateWentThroughKernel`/`ADDRESS_MAP_TABLE_NAME`、`MemoryMapDBBase.fireBlockAddedAfterCreate`）与 E0 drain 修复面（kind 11 handler、`resolveMaxDrainBatches`、`queuedEventCount`、构造器注册、`createInitializedBlock` 内核分支 R2 2→3）。均为同包/包内成员，无 public/protected 新增、不进 manifest/ABI。

红/绿：把 drain 的 `batch.size() < EVENT_POLL_CAP` 断点临时恢复后，`NativeBlockAddedDispatchTest` 报
`creation 1 (buffered): the drain must consume every fact (the pre-fix short-batch break left 13 queued) expected:<0> but was:<13>`；恢复后 151/0/0/0。
