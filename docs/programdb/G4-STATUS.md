# G4 · 上层测试在 native 后端下全绿（运行状态）

最后更新：2026-11-27（进行中）
执行者：s-g4-tests
HEAD：`8ce79d0ae1`（工作树干净，仅 `.agents/`、`bg_1.pid`、`skills-lock.json` 未跟踪）

## 0. 前置校验（已通过）

| 项 | 值 | 结论 |
|---|---|---|
| `native/ghidra-native/build/rust-target/release/ghidra_native.dll` SHA-256 | `0ebd2b5a57...f716b` | 与 build-id 资源一致 |
| `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` SHA-256 | 同上 | 部署副本与 release 同一字节 |
| `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties` | `ghidra.native.kernel.sha256=0ebd2b5a...` | 一致 |
| `DB.jar` 内 `ghidra_native_build.properties` | 同上 | 一致，**不重建 DLL / DB.jar** |

冒烟（native 开）：`:SoftwareModeling:test --tests ghidra.program.database.mem.FileBytesTest` → 10/10 PASS，
日志出现 `INFO L0 native buffer manager ACTIVE`、`INFO L0 native buffers ACTIVE`、
`[L0] nativeBuffers downcalls=474`、`[L0] nativeBufferMgr downcalls=13272`，**无 `build-id mismatch`**。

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

## 3. 运行记录

| 阶段 | 命令 | 状态 |
|---|---|---|
| 冒烟 | `:SoftwareModeling:test --tests ghidra.program.database.mem.FileBytesTest`（native） | ✅ 10/10，native 生效 |
| 基线（natives off） | `:SoftwareModeling:test :Framework-TraceModeling:test :FileSystem:test --continue --parallel -I java.init.gradle` | 🔄 后台运行中 job `pwsh-61635d26be3540dd` |
| native | 三模块逐个跑（每模块独立日志，便于取证） | ⏳ 待基线完成 |

## 4. 结果

（待填）

## 5. 判定

（待填）