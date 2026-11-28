# L1 B2 验收报告

日期：2026-11-28（Asia/Tokyo）
分支：`l1/b2`
产品代码基线：`5b8cf853e1dd25ab26d9cc23a0cdeffb24edb580`
结论：**B2 功能验收通过（DA54）。** Rust RecoveryFile、`gn_recovery_*` ABI、原生 `Bm` 恢复应用、Java `RecoveryMgr` A/B 编排与 `BufferMgr` native managed 恢复接线已实现，双模式自动测试全绿，真实 ProgramDB G5 杀进程矩阵 10/10 case 于 attempt 1 通过，语义对拍 8/8、decompiled 86 exact、KNOWN-ND=0。两个 native 开关仍默认关闭；G6 不在 B2 范围。

## 1. 验收范围

- Rust `RecoveryFile` 磁盘格式、map/free 链、参数、durability 与损坏检查。
- `gn_recovery_*` C ABI、Java FFM 门面和原生 `Bm` 恢复应用。
- Java `RecoveryMgr` A/B 编排、changeSet、生命周期与公开门面。
- `BufferMgr` native managed 恢复接线、失败隔离和 save/source-switch cleanup。
- Java/native 双模式回归与真实 ProgramDB G5 崩溃恢复门禁。

不包含 B3 VersionFile/Handler、B+ 树/Table 主体或 G6。

## 2. 环境与产物

- Worktree：`D:\prog\github\ghidra-l1b2`；主仓库：`D:\prog\github\ghidra`。
- Rust：`cargo test --lib`；Java：JDK 25.0.5；Gradle：9.9.1。
- Native DLL：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`。
- 验收运行产物（`green/runtime-hashes.json`）：
  - `DB.jar` 397,433 bytes，SHA-256 `B501D8E0AC635C69B69B8CE34C0CB9C269A205A250A37AAD49AE283748BF7EA7`
  - `ghidra_native.dll` 567,296 bytes，SHA-256 `23CCCEF5A27151ACFE41E4A6220B8D01329FAFE2B57E5E210DA00D2291E23139`
- build-ID properties SHA-256：`3956576a248ce48e34bc986c877a52804784a95eed8d6309fb4f8abd310fcd7d`。
- DLL 导出：`gn_recovery_*` 25 个、`gn_bmgr_*` 37 个（`green/dll-exports.txt`）。
- G5 驱动与 runner：
  - `docs/programdb/tools/B2CrashRecoveryDriver.java`（SHA-256 `181E27E8A4446FD80E9090017A6BAB040678AEF5760CCAE721EEB67713F525FA`）
  - `docs/programdb/tools/run-b2-g5.ps1`
  - `docs/programdb/tools/compare-db.ps1`、`ExportStateScript.java`

Gradle 9.9.1 的 `--configure-on-demand` 未把 native build-id 资源复制到 DB 测试 classpath。验证使用已补齐的本地构建资源 `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties`，并在测试命令中跳过 `:DB:processResources`；未改产品源码。

G5 运行通过 overlay 把 worktree 的 `DB.jar`/DLL 放入主仓库运行时。每次运行结束均按 backup 逐字节还原；`runtime-hashes.json` 记录的是 overlay 内容，运行后主仓库 `DB.jar` 为 `C345E8A1…`、DLL 为 `4FC2B280…`，与 `build/b2-g5/runtime-backup` 一致。

## 3. 自动测试

### 3.1 Rust 全量测试

```text
cd native/ghidra-native
cargo test --lib
```

结果：**192 passed / 0 failed / 0 ignored**（`green/test-gates/cargo-test.log`）。

覆盖位序、GBF V1、RecoveryFile map/free 链、Java quirk、两阶段发布、sync 失败、取消、FFI 句柄与错误路径。

### 3.2 DB 双模式测试

以下命令在 worktree 根目录执行。`$GRADLE` 指向 Gradle 9.9.1 的 `bin/gradle.bat`。

native managed 开启：

```text
$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :DB:test `
  --tests db.buffers.VersionedLocalBufferFileTest `
  --tests db.buffers.VersionFileTest `
  --tests db.buffers.LocalBufferFileTest `
  --tests db.buffers.ChangeMapFileNativeTest `
  --tests db.buffers.BufferMgrTest `
  --rerun-tasks -x :DB:processResources
```

native managed 关闭：

```text
$GRADLE --configure-on-demand :DB:test `
  --tests db.buffers.VersionedLocalBufferFileTest `
  --tests db.buffers.VersionFileTest `
  --tests db.buffers.LocalBufferFileTest `
  --tests db.buffers.ChangeMapFileNativeTest `
  --tests db.buffers.BufferMgrTest `
  --rerun-tasks -x :DB:processResources
```

两模式均为 **41 tests / 0 failures / 0 errors / 0 skipped**。

### 3.3 恢复集成双模式测试

```text
$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :FileSystem:test --tests db.RecoveryDBTest --rerun-tasks -x :DB:processResources
$GRADLE --configure-on-demand :FileSystem:test --tests db.RecoveryDBTest --rerun-tasks -x :DB:processResources

$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :FunctionID:tasks :FileSystem:integrationTest --tests db.buffers.RecoveryFileTest --rerun-tasks -x :DB:processResources
$GRADLE --configure-on-demand :FunctionID:tasks :FileSystem:integrationTest --tests db.buffers.RecoveryFileTest --rerun-tasks -x :DB:processResources
```

最终一跑直接检查 JUnit XML（`green/test-gates/xml-on/`、`xml-off/`）：

| 套件 | native on | native off | failures/errors/skips |
|---|---:|---:|---:|
| `BufferMgrTest` | 9 | 9 | 0/0/0 |
| `ChangeMapFileNativeTest` | 20 | 20 | 0/0/0 |
| `LocalBufferFileTest` | 3 | 3 | 0/0/0 |
| `VersionFileTest` | 1 | 1 | 0/0/0 |
| `VersionedLocalBufferFileTest` | 8 | 8 | 0/0/0 |
| `RecoveryDBTest` | 6 | 6 | 0/0/0 |
| `RecoveryFileTest` | 19 | 19 | 0/0/0 |

DB 五类合计 41/41 × 2 模式；Java 执行总数 66/66 × 2 模式（含 RecoveryDB 与 RecoveryFile），全部 0 failure/error/skip。Gradle 文本 `BUILD SUCCESSFUL` 不作为唯一证据。

### 3.4 durability 修复（Task 4）

- Java 正常 snapshot close 先写数据/非 valid 元数据并严格 sync，再发布 `valid=1` 并再次严格 sync；legacy flush 的 best-effort 行为保留。
- checked invalidation 在 create/truncate 后立即严格 sync invalid baseline，然后才重写 map/free 链。
- Java 与 Rust 均有确定性 sync 失败回归，证明失败不会留下可恢复快照且可重试。
- Scoped re-review：**PASS，0 open findings**。

## 4. G5 真实 ProgramDB 杀进程门禁

状态：**PASS**。`green/gate-summary.txt`：

```text
B2 G5 PASS; B2 excludes G6; production defaults remain off
```

完整矩阵在单一干净运行 `green/run9.log` 完成（`EXIT=0`），10 个 case 全部 attempt 1 通过，逐 case 记录见 `green/attempts.json`：

| 杀点 | run ID | 阶段证据（`stage-proof.txt` / child log） | 重开后语义 |
|---|---|---|---|
| explicit snapshot | `b2g5-snapshot-1-778dba6f…` | `snapshot valid=1 file=snapshotA.grf length=2228224` | recovered=true, v3 |
| A-write | `b2g5-a-write-1-4aeefb43…` | `A-write external proof: file exists, valid=0, length=16384` | recovered=false, v3 |
| B-write | `b2g5-b-write-1-c972f37f…` | `A valid=1, B valid=0, B length=16384` | recovered=true, v3 |
| pre-save | `b2g5-presave-1-5ffd31a2…` | `tmp….ps length=0` | recovered=true, v3 |
| change-data | `b2g5-change-data-1-48716a57…` | `change.data.gbf.tmp length=65536, main db not renamed` | recovered=true, v3 |
| save/check-in rename | `b2g5-save-rename-1-1a67246d…` | `db.2.gbf -> db.3.gbf; driver version 2 -> 3` | recovered=false, v4 |
| source switch | `b2g5-source-switch-1-c18da0e5…` | `valid=1 → valid=0（checked reflected path）→ deleted=true` | recovered=false, v3 |
| Windows lock | `b2g5-lock-fail-1-e281f88f…` | `os error 32`；`B2_SNAPSHOT_AFTER_FAILURE valid=true` | recovered=true, v3 |
| Windows delete | `b2g5-delete-fail-1-75bd7400…` | `Unable to delete recovery file`；`valid=false` | recovered=false, v3 |
| Windows rename | `b2g5-rename-fail-1-538ba4ab…` | `Completing file save...` 阶段注入 `File error during save`；tmp `.ps` 完整落盘 | recovered=false, v3 |

每个 case 的证据目录含：

- `killed-jvm.json`：被硬杀 JVM 的 PID 与完整命令行，含唯一 `-Db2g5.runId=<case>-1-<uuid>`，双开关均为 `true`；
- `files-before.json` / `files-prekill.json`（及 source-switch 的 `files-invalid.json` / `files-deleted.json`、injection 的 `files-after-failure.json`）：杀点前后的外部文件字节视图；
- `stage-proof.txt` / `.stage` 文件：driver 在阶段内写出的可观察标记，外加外部有效性/版本/rename 证明；
- `verify/verify.log`：native ON 重开后 `B2_VERIFY commentOk=true …`、`B2_UNDO_REDO hasUndo=false undoChanged=false redo=true`、`B2_RESULT PASS`；
- `verify/compare.log` 与 `compare.json`：`RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、decompiled `golden=86 candidate=86 exact=86 FAIL=0`。

所有候选来自 fresh copy、由唯一 run ID 硬杀、native ON 重开；无 skip，无超时，无含糊证据。每点仅 attempt 1，未用满 3 次预算。

### 4.1 golden 与默认值闸门

- golden 来自 clean analyzed prepared reopen：`expected-count.txt` 为 `functions=86 exact decompiled count=86 (clean prepared reopen)`；golden self-compare 与每个候选 compare 均为 8/8、exact 86。
- B1-off Java control：`B2_IMPL JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0`，`L0=true B1=false`；Java snapshot 写出有效 `snapshotA.grf`（`B2_SNAPSHOT_DONE`），随后 `B2_PREPARE_SAVED version=3`。
- fresh JVM 双属性均 unset：`B2_SWITCHES L0=null B1=null`、`B2_DEFAULTS L0=false B1=false impl=JAVA nativeHandleCalls=0`、`B2_RESULT PASS defaults`。
- 每个 verify 日志均通过 WARN 闸门：无 change-map fallback WARN（`BufferMgr.logIneligibleOnce` 的活跃文案，harness 逐字匹配）。B1「无崩溃恢复」WARN 已在 Task 4（`4af181bc` 接入恢复时）从产品移除，harness 保留其逐字检查作为回归守卫；该项缺失是结构性的，不是运行期观测结论。

### 4.2 红绿自证

- `-SelfTestOnly` 对最终 driver 通过（`green/self-test-result.txt`）：
  `PASS restored stage enforcement and real crash/reopen verification`；`green-mutation` 走真实 crash/reopen 并通过 verify。
- RED mutation 删除 `B2_STAGE snapshot` 后，runner 因阶段不可证明超时并按预期 FAIL（`red/red-mutation`：`EXPECTED RED: mutation removed B2_STAGE snapshot; harness timed out awaiting stage proof`）。
- 自检结束由 runner 还原 driver，`red-mutation/driver-restored.sha256` 为 `181E27E8A4446FD80E9090017A6BAB040678AEF5760CCAE721EEB67713F525FA`，与当前 driver 一致。

### 4.3 harness 修正

取证期间修正的均为 test-only harness 问题，未改产品语义：

1. lock-fail 外部锁从 `FileShare.None` 改为「拒写允读」（`Read`/`Read`）：`clearChecked` 的 invalidation 必须失败但有效性探针必须可读；原设置使 driver 自身探针报 `FileNotFoundException`，与产品行为无关。
2. Java control 完成判据接受 `B2_SNAPSHOT_DONE`：Java snapshot 模式不打印 `B2_RESULT`/`B2_PREPARE_SAVED`。
3. `defaults-probe` 分支移到 native 期望闸门之前：fresh JVM 双属性 unset 时按探针语义判定，而不是继承 `-expectNative true`。
4. 每个 case 启动前删除全部 3 个 attempt 目录，避免陈旧 PASS/FAIL 证据或项目合并污染新一轮。
5. 首次 import 启用分析、后续打开 `-noanalysis`：金标必须包含 86 个已分析函数。

以上修正已包含在 runner/driver 当前版本，不影响产品代码基线。

### 4.4 终审自审记录

- 复核 10 个 case 的 `result.txt`、`killed-jvm.json`、`verify/state.json`、`verify/compare.log` 一致性：runId 唯一且出现在被杀 JVM 命令行，双开关均为 `true`，`truncatedSections` 全为空，decompiled 全为 86，compare 全为 PASS/8/8/KNOWN-ND=0/FAIL=0。
- 复核 runner PASS 路径：必须依次经过 `Wait-Stage`、case 专属外部证明、`Stop-Child`（要求恰好一个匹配 runId 的 JVM）、`Verify-Candidate`（driver verify + 导出 + compare + WARN 闸门）才会写 `result.txt`；异常路径只在 attempt 3 才向上抛。
- 修正一处表述：B1「无崩溃恢复」WARN 字符串已随 `4af181bc` 从产品移除，因此「无此 WARN」是结构性事实；报告已改为区分活检查（change-map fallback）与回归守卫（B1 文案）。
- 复核 change-data 的 `main db not renamed`：`files-prekill.json` 中确无 `db.3.gbf`，与 stage 断言一致。
- 验收提交 `9dc149c16f` 仅含 docs/tools/evidence，无产品代码、无 `.grf/.gbf/.rep/.dll/.jar` 工程副本。

## 5. 语义对拍与默认开关

状态：**PASS**。

- clean analyzed prepared reopen 为 golden；golden 的 functions/decompiled 均为 86，`expected-count.txt` 由该 analyzed golden 派生。
- native snapshot/kill/reopen 候选全部 `RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、无截断 section、decompiled exact 86。
- B1-off Java snapshot/save control 通过（见 §4.1）。
- fresh JVM 两属性 unset 时 `impl=JAVA`、native handle calls 为 0。
- scoped native 日志无 change-map fallback WARN（活检查）；B1「无崩溃恢复」WARN 已由 `4af181bc` 删除，harness 的逐字守卫作为回归检查保留。
- 生产开关 `ghidra.db.nativeBufferMgr.enabled`、`ghidra.db.nativeManaged.enabled` 仍默认关闭。

## 6. 已知边界与残留风险

1. **G6 未跑**：生产 native managed 开关在 L1 G6 通过前必须继续默认关闭；B2 不包含性能门禁。
2. **native snapshot 写全量非空 buffer**：Bm ABI 不能只枚举 modified IDs；正确性已测，性能不在 B2 门禁内。
3. **原实现链保留**：RecoveryMgr 的 A/B 编排仍在 Java，Rust 拥有 RecoveryFile 格式、buffer 数据面与 Bm 应用。
4. **Windows 注入为外部锁**：lock/delete/rename case 用 `System.IO.File` 共享模式注入失败，验证 checked cleanup 失败即中止；不覆盖 ACL/只读属性等其他失败形态。
5. **证据项目副本不入库**：每个 case 的 105 MB 工程副本由 `evidence/l1-b2/.gitignore` 排除，入库仅日志、字节证明与 JSON。

## 7. 结论

B2 功能验收通过（DA54）：Task 1–4 实现与 durability 修复、Rust 192/192、Java 双模式 41/41 与 66/66、G5 10/10 case、语义 8/8、默认关闭与 WARN/流量闸门全部有 fresh evidence。B3 与 G6 按 DA51 后续推进；生产开关维持默认关闭。