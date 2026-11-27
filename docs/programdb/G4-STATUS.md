# G4 · 上层测试在 native 后端下全绿（已完成）

最后更新：2026-11-27（**已完成**；权威结论见 `docs/programdb/MVP-ACCEPTANCE.md` §3）
执行者：s-g4-tests
HEAD：`8ce79d0ae1`（**测量时 HEAD，非当前**；当前 HEAD 约 `95bdf83f86`）
状态：**已完成 — G4 PASS（0 new failures）**

## 0. 前置校验（已通过）

| 项 | 值 | 结论 |
|---|---|---|
| `native/ghidra-native/build/rust-target/release/ghidra_native.dll` SHA-256 | `0ebd2b5a57...f716b` | 与 build-id 资源一致 |
| `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` SHA-256 | 同上 | 部署副本与 release 同一字节 |
| `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties` | `ghidra.native.kernel.sha256=0ebd2b5a...` | 一致 |
| `DB.jar` 内 `ghidra_native_build.properties` | 同上 | 一致，**不重建 DLL / DB.jar** |

冒烟（native 开）：`:SoftwareModeling:test --tests ghidra.program.database.mem.FileBytesTest` → 10/10 PASS，
日志出现 `INFO L0 native buffer manager ACTIVE`、`INFO L0 native buffers ACTIVE`、
`[L0] native buffers downcalls=474`、`[L0] nativeBufferMgr downcalls=13272`，**无 `build-id mismatch`**。

## 1. 模块选择

| 模块（Gradle 名） | 目录 | 是否碰 db/ProgramDB | 纳入 |
|---|---|---|---|
| `:SoftwareModeling` | `Ghidra/Framework/SoftwareModeling` | 是：`ProgramDB`/`ProgramDatabase`/`BufferMgr`，14 个测试类直接在 `ghidra.program.database.*` | ✅ |
| `:Framework-TraceModeling` | `Ghidra/Debug/Framework-TraceModeling` | 是：`DBTrace`/`DBHandle` 建在 `BufferMgr` 上，49 个测试类全在 `ghidra.trace.database.*` | ✅ |
| `:FileSystem` | `Ghidra/Framework/FileSystem` | 部分：`PackedDatabaseTest` 直接 `new LocalBufferFile`，`RecoveryDBTest`/`VersionFailureRecoveryTest` 走 managed/版本化（预期 Java 回退） | ✅（6 类，跑全量） |
| `:Project` | `Ghidra/Framework/Project` | 否：19 个测试类零引用 `db.buffers`/`ProgramDB`/`BufferMgr` | ❌ 排除 |
| `:Base` | `Ghidra/Framework/Base` | 无测试源码 | ❌ 排除 |

## 2. 运行配置

- 基线：`-I %TEMP%\g4\java.init.gradle`（两个开关显式设 `false`）
- native：`-I %TEMP%\g4\native.init.gradle`（两个开关 `true` + 两个 DLL 属性钉死到部署副本）
- `--enable-native-access=ALL-UNNAMED` 已由 `gradle/javaTestProject.gradle:214` 统一注入，无需另加。
- 结果一律从 `<module>/build/test-results/test/*.xml` 解析（`ignoreFailures=true`，退出码不可信）。

## 3. 运行记录（历史，三行均已完成）

| 阶段 | 命令 | 状态 |
|---|---|---|
| 冒烟 | `:SoftwareModeling:test --tests ghidra.program.database.mem.FileBytesTest`（native） | ✅ 10/10，native 生效 |
| 基线（natives off） | `:SoftwareModeling:test :Framework-TraceModeling:test :FileSystem:test --continue --parallel -I java.init.gradle` | ✅ 完成（历史行里的后台 job `pwsh-61635d26be3540dd` 早已结束；结果见 §4。该 job 的"🔄 后台运行中"是当时的快照，不是现状） |
| native | 三模块逐个跑（每模块独立日志，便于取证） | ✅ 完成（含 DA34/DA35 修复后的最终一轮重取证；历史行里的"⏳ 待基线完成"已作废） |

## 4. 结果（已填；权威版本在 `docs/programdb/MVP-ACCEPTANCE.md` §3）

| 模块 | 基线（native OFF） | native（ON，最终取证） |
|---|---|---|
| `:SoftwareModeling` | tests=1035 fail=3 skip=3 | tests=1035 fail=3 skip=3 |
| `:Framework-TraceModeling` | tests=587 fail=6 skip=18 | tests=587 fail=6 skip=18 |
| `:FileSystem` | tests=17 fail=0 skip=0 | tests=17 **fail=0** skip=0 |
| 合计 | **1639 用例 / 9 失败** | **1639 用例 / 9 失败（`NEW_FAILURES=0`）** |

- 中途出现的 4 个 new failure（全为 `db.RecoveryDBTest.{testRecovery, testRecoveryWithUndo, testRecoveryWithUndoRedo, testRecoveryWithSave}`）是 `BufferMgr.canRecover` 静态探测按"模式"而非"磁盘"判断的**真实缺陷**，按 DA34 修复后归零；**不是** Q4 的预期后果。
- 基线那 9 个既有失败两侧相同，与本工作无关（清单见 `MVP-ACCEPTANCE.md` §3.1）。
- 最终产物：DLL sha256 `9AF5B87FBE8CDA93517852BA0A9C31277EDB0C22767C172C7E9C04DE8122C8C7`（= props = `DB.jar` 内嵌，`RESULT: CONSISTENT`）；`NATIVE_EVIDENCE mgrActive=47 bufActive=16 buildIdMismatch=0`、`nativeBufferMgr downcalls=15,834,586`。

## 5. 判定

**G4 PASS（0 new failures）**。三模块在 native 后端下的通过集与 Java 基线逐用例相同；`:FileSystem` 17/0；`:DB:test` 320/0（G1）。
本文件只保留过程记录，**当前权威结论与证据索引以 `docs/programdb/MVP-ACCEPTANCE.md` §3 为准**。