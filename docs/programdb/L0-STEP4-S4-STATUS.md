# L0 第 4 步 · S4 状态（**已完成**；实时追加，防止上下文丢失）

日期：2026-11-26（Asia/Tokyo）
状态：**已完成**（步骤 0–8 全部 DONE；验收记录见 `docs/programdb/L0-STEP4-S4-ACCEPTANCE.md`）
任务：把 L0 明确不做的四条路径"响亮地"收口，产出负面证明。
方案：`docs/programdb/design/l0-step4-s4-s5-plan.md` §1
基线：HEAD `dd7565340a`（**测量时 HEAD，非当前**；当前 HEAD 约 `95bdf83f86`）

## 步骤清单

| # | 步骤 | 状态 |
|---|---|---|
| 0 | 建本状态文件 | DONE |
| 1 | 读代码：BufferMgr 门面 / JavaBufferMgr 恢复+预缓存+缓存文件 / LocalManagedBufferFile | DONE |
| 2 | 修门面缺陷（若存在半 native 实例 / 恢复 no-op 语义不符） | DONE（真实缺陷 2 处，见步骤 2） |
| 3 | 写 `docs/programdb/tools/L0OutOfScopeTest.java` | DONE |
| 4 | 构建 + 一致性检查（必做，否则测的是纯 Java） | DONE |
| 5 | 双模式跑驱动，记录输出 | DONE |
| 6 | 回归门禁：cargo / JUnit 双模式 / consistency | DONE |
| 7 | 写 `L0-STEP4-S4-ACCEPTANCE.md` | DONE |
| 8 | DA30 + mvp-plan 勾选 + 提交 | DONE |

## 进展记录

### 步骤 0-1（首轮）
- 已读：`design/l0-step4-s4-s5-plan.md`（S4 四行表）、`L0-STEP4-S3-ACCEPTANCE.md`（证据风格）、`design/l0-step5-mvp-acceptance-plan.md`（§5 明确不做 + §2.6 判据 4 = 恢复干净 no-op）、`BufferMgr.java`（全文 1542 行）、`tools/BufferMgrDualModeTest.java` 头部 1-150。
- 事实：门面当前 `takeRecoverySnapshot` 在 native 下 **会抛 RuntimeException**（`!(sourceFile instanceof LocalBufferFile)` / `!canSave()`），而 Q4 要求干净 no-op（返回 false、canRecover=false、不抛）。→ 需要改。
- 事实：`isNativeEligible()` 对 `LocalManagedBufferFile` 返回 false，门面整体回退 Java（`this.javaMgr` 非空，`nativeMgr==null`），结构上不可能出现"半 native"实例；需用驱动证明该实例 native downcall 数为 0。
- 待查：JavaBufferMgr 的 takeRecoverySnapshot / enablePreCache / 缓存文件创建逻辑。
### 步骤 2（门面缺陷修复，已提交 26fcfbd965）
- BufferMgr.takeRecovernSnapshot native 分支改为**干净 no-op**：仅 corrupted 时抛 IOException，其余直接 `logRecoveryNoopOnce(); return false;`（去掉两个 RuntimeException），新增固定行常量 `RECOVERY_NOOP_TEXT`：
  `L0 native BufferMgr: takeRecoverySnapshot is a clean no-op (recovery snapshots are Java-only; no snapshot file is written, canRecover() stays false, existing files are left untouched) - MVP-REVIEW Q4`
- `BufferMgr.canRecover(BufferFileManager)` 加模式门：`isNativeRequested() && NativeBufferMgrBackend.tryLoad() != null` → false（Q4）；否则仍委托 `JavaBufferMgr.canRecover`。
  > **已被 DA34 取代（2026-11-27）**：这个"模式门"是真实缺陷（按进程模式而非磁盘判断），现已改为**始终委派 `JavaBufferMgr.canRecover(bfMgr)`（只看磁盘）**，不受模式影响；"native 模式直接 false / 拆桥后自动严格正确"作废。本行保留原文以便追溯。
- 结论：这是 S4 要收口的真实缺陷（旧行为在 native 下会抛 `RuntimeException("Invalid use of recovery manager"/"Recovery snapshot only permitted...")`，违反 Q4"不能抛异常"）。
- 下一步：写 `docs/programdb/tools/L0OutOfScopeTest.java`。

### 步骤 3（驱动已写，待编译/运行）
- 新增 `docs/programdb/tools/L0OutOfScopeTest.java`（默认包，9 个断言点）：
  `1.fallback.managed` / `1.fallback.ctors`（全 public 构造路径形状检查）/ `2.precache.nothread` /
  `2.precache.localSource` / `3.recovery.noop`（native）/ `3.recovery.javaContract`（java 对照）/
  `3.recovery.plainSource` / `3.recovery.untouched` / `4.cachefile.absent` / `4.cachefile.cleanup`。
- 关键技术点：用 `Msg.setErrorLogger` + 动态代理捕获 `ghidra.util.Msg` 精确文本（不依赖 log4j 控制台配置）；
  downcall 计数用反射 `NativeBufferMgrBackend.downcallCount()`；实例形状用反射读 `impl/javaMgr/nativeMgr/nativeHandle`。
- 恢复残留真文件的做法：先用 ScratchBfMgr 建 v1 的 `LocalManagedBufferFile` → dispose → `bfMgr.version=1` →
  用 `(BufferFileManager, true, -1, -1)` 构造（触发 pre-save 让 `canSave()==true`）→ `takeRecoverySnapshot(null,DUMMY)`。
  若该 fixture 拿不到真 snapshot，驱动会打印在 observed 里（自适应分支，跑完后再按实测收紧）。

### 步骤 4（驱动双模式全绿）
- 关键 fixture 发现：`new LocalBufferFile(file, BUFFER)` 只是**空文件**（头部在 close 时才写），
  原生内核 `gn_bmgr_open` 对它报 `Corrupt file`，facade 于是带固定 WARN 回退 Java。所以文件后端
  的 native 实例必须由**已经写过盘的** buffer file 开出来：驱动用 `reopenSaved()`
  （sourceless mgr → create/checkpoint → `saveAs(new LocalBufferFile(f,BUFFER), true, DUMMY)` → dispose
  → `new LocalBufferFile(f,true)` 重开），实测 native 实例 handle 非 0。
- 3c 的"纯 Java 残留"fixture：sourceless/plain mgr `saveAs` 出 v1 内容 → `bfMgr.version=1` →
  `new LocalManagedBufferFile(bfMgr, true, -1, -1)`（versionUpdateEnabled 触发 pre-save ⇒ `canSave()==true`）
  → `takeRecoverySnapshot(null,DUMMY)` 真的写出 `snapshotA.grf`；java 模式 `canRecover==true` 作为对照。
- downcall 窗口修正：`checkpoint()` 是**合法**原生工作，不能算进"越界路径 0 downcall"窗口；
  恢复类调用（takeRecoverySnapshot/clearRecoveryFiles）的窗口单独统计。
- 结果：
  `MODE=java` 9 PASS / 0 FAIL，`SCOPE RESULT: PASS 0`，exit 0（downcalls.atEnd=0，`produced=1` 个 ghidra*.cache）。
  `MODE=native` 10 PASS / 0 FAIL，`SCOPE RESULT: PASS 0`，exit 0（`produced=0` 个 ghidra*.cache，恢复类 downcalls +0）。

### 步骤 5（回归门禁，全部实测）
- 重建（改动后必做）：`.\gradlew.bat :ghidra-native:cargoBuild :DB:processResources :DB:jar` → `BUILD SUCCESSFUL`。
- `cargo test --lib`（`native\ghidra-native`）→ `test result: ok. 74 passed; 0 failed`。
- JUnit native：`-I $env:TEMP\l0native.init.gradle :DB:test --tests db.buffers.BufferMgrTest --rerun-tasks`
  → `BUILD SUCCESSFUL in 3m 31s`，`TEST-db.buffers.BufferMgrTest.xml`：`tests=9 failures=0 errors=0 skipped=0`，
  日志 `INFO L0 native buffer manager ACTIVE … abi=0x10000`。
- JUnit java：`:DB:test --tests db.buffers.LocalBufferFileTest --tests 'db.buffers.*BufferMgr*' --rerun-tasks`
  → `BUILD SUCCESSFUL in 3m 41s`，`BufferMgrTest 9/9` + `LocalBufferFileTest 3/3` = 12 passed / 0 failed。
- `verify-native-consistency.ps1`（重跑消 warn）：`SUMMARY: 12 pass, 0 fail, 0 warn` / `RESULT: CONSISTENT`，
  dll=props=jar=`72ac4d90bb191f7951c474002eca53a03fb28b2b4da728c1de9ea13457c18af3`。
- 既存噪声（两模式都有、非 S4）：`ERROR BufferMgr buffer release failed … AssertException: Unexpected Error`
  （java 侧 `JavaBufferMgr.java:1059`，native 侧 `BufferMgr.java:727`）。

### 步骤 6-8（文档收口，已完成）
- 新增 `docs/programdb/L0-STEP4-S4-ACCEPTANCE.md`：四案例表（断言 / 固定日志文本 / downcall / 两模式行为）、
  逐字双模式输出、回归门禁表、真实缺陷与偏差（含 `canRecover` 静态门的已知取舍）、"仍是 Java by design"清单、
  未证明项（远程 pre-cache 不可驱动；真实工程 DB 端到端属 S5/MVP）。
- `docs/programdb/decision-log.md`：DA30 追加在 `### 状态` 之前，状态区新增 `- DA30：…`，`### 状态` 仍在最后。
- `docs/programdb/mvp-plan.md:103`：步骤 4 行补 `S4 ✅`，~~`未完` 只剩 S5~~（S5 已按 DA32 暂缓，不再"未完待做"）。
- 提交：`feat(db): L0 step4 S4 - native recovery is a clean no-op (Q4) + mode-gated canRecover`（26fcfbd965）、
  `docs(programdb): S4 out-of-scope driver - four negative proofs green in both modes`（394941bd68）、
  本条文档提交 `docs(programdb): S4 acceptance record, DA30 and mvp-plan tick`。
