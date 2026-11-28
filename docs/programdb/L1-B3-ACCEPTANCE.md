# L1 B3 验收报告

依据：`design/l1-b3-design.md`（DA55）、实施计划 `docs/superpowers/plans/2026-11-28-l1-b3-implementation.md`。
结论：**B3 功能验收通过（DA56）**；生产开关仍默认关闭。

## 1. 验收范围

- 用 Rust 接管 `.ver.N.gbf` 读格式与旧版本链重建（多版本链、fileID 校验、最早版本优先、free list、参数、旧 buffer、forward mod map），新增 `gn_version_handler_*` ABI。
- Java 新增 `VersionHandler` 接口、`VersionHandlers` 选型门面、`NativeVersionBackend`/`NativeVersionFileHandler`；`VersionFileHandler implements VersionHandler`（行为不变）；`LocalManagedBufferFile` 的旧版本打开与 merge 路径改走门面。
- 不变：`.ver.N.gbf` 磁盘格式、Java 写侧、双开关默认值、失败不回退语义、参数序 quirk。
- 非目标：性能门禁、G6、反向 mod map、Ghidra Server 远程场景。

## 2. 环境与产物

- worktree：`D:\prog\github\ghidra-l1b3`，分支 `l1/b3`。
- 实现提交：`cc96bb1404..0777d4f4c8`（Rust 核心、ABI、Java 门面、版本库测试、门禁工具、BufferMgr 修复）。
- 门禁 runId：`b3gate-20261129002248-1df8c72e`。
- 运行产物 SHA-256（`evidence/l1-b3/green/runtime-hashes.json`）：`DB.jar FFD4C78E…C19F6E22`、`ghidra_native.dll B56C59D9…937E4DCBCE`。
- 样本：`GhidraDocs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe`；版本库为本地 `VersionedDatabase`（v1 构建 + v2 修改），不依赖 Ghidra Server。
- Rust 命令在 `native/ghidra-native` 执行；Gradle 9.9.1（`$GRADLE` 见计划）。

## 3. 自动测试

### 3.1 Rust 全量

`cargo test --lib` → **212 passed / 0 failed**。
其中 `db::version_file` 15 项覆盖 1024/4096 buffer、map/free 链跨块与边界、重复 origIndex、最早版本优先、fileID 链校验、四类损坏逐字文案、参数存储序、free/empty/missing、forward mod map、生命周期与非法参数。

### 3.2 Java 双模式（修复 BufferMgr 后）

命令：`:DB:test`（native on 加 `-I docs/programdb/tools/native-managed.init.gradle`），类集合：
`VersionedLocalBufferFileTest`、`VersionFileTest`、`LocalBufferFileTest`、`ChangeMapFileNativeTest`、`BufferMgrTest`、`VersionFileNativeTest`。

- native off：52 tests / 0 failures / 1 skipped（`testNativeOpenFailureDoesNotFallBack` 为 native-only，见 Ruling 11），实际执行 51/51；其中 B1/B2 五类 42/42。
- native on：52/52，0 skip；五类 42/42，`VersionFileNativeTest` 10/10。
- `VersionFileNativeTest` 覆盖与 Java 对拍：元数据、旧 buffer 全 index、参数哈希碰撞序、forward mod map、四类损坏文案、缺文件、模式断言、幂等 close、native 失败不回退，以及 **§9.6.4 后端不可用回退**（双开但 DLL/构建号不可用 → `impl=JAVA`、`nativeCalls()==0`，旧 buffer 仍可读）。

### 3.3 FileSystem 真实版本库

`VersionedDatabaseVersionFileTest`（`ghidra.framework.store.db`）：native off **2/2**、native on **2/2**，0 skip。
覆盖本地 `VersionedDatabase` 的 v1/v2 旧版本逐 index（id/empty/data/参数/free/count）与 `PrivateDatabase`+`updateFrom` block 级合并（本地位 ∪ 源版本位），并断言旧版本路径 handler 的 `impl()` 与模式一致、native 时 `nativeCalls()>0`。
## 4. G3 真实 ProgramDB 旧版本语义门禁

`docs/programdb/tools/run-b3-gate.ps1`，`gate-summary.txt`：`B3 gate PASS; production defaults remain off`。

- 同一本地版本库（native off 构建，v1 + v2）：
  - golden：`impl=JAVA calls=0`，`functions=86 decompiled=86`；
  - candidate：fresh JVM、双开，`impl=NATIVE calls=15`，`functions=86 decompiled=86`；
  - `compare-db.ps1`：`RESULT: PASS`、`SECTIONS: 8/8`、`[8/8] decompiled PASS exact=86 KNOWN-ND=0 FAIL=0`、`FIRST_DIFFS: none`、无截断 section。
- 默认值：fresh JVM 双属性 unset → `impl=JAVA calls=0`，`B3_DEFAULTS`、`B3_RESULT PASS`。
- 单开关探针：仅 L0 或仅 B1 → `impl=JAVA calls=0`，`B3_RESULT PASS`。
- 负向：改坏 `ver.1.gbf` magic → 逐字 `Corrupt version file`，`B3_IMPL impl=NATIVE calls=0`，无 `B3_EXPORT`/`B3_RESULT PASS`；fixture 逐字节还原。该标记证明 native 在解析前被选中；“未回退 Java”由 `testNativeOpenFailureDoesNotFallBack`（`NativeVersionBackend.nativeOpenAttempts()>0` 且 `VersionFileHandler.constructedCount()` 不变）证明，门禁日志本身无法区分两个后端产生的同文案。
- 红绿自证（`-SelfTestOnly`）：`SELF-TEST PASS: RED (corrupt ver.1.gbf main path) -> GREEN (restored fixture)`；恢复后 compare 仍 8/8、exact 86。
- 主仓库运行时 `DB.jar`/`ghidra_native.dll` 门禁前后 hash 相同、tracked git status 不变（`main-repo-byte-identical.txt`：True）。

## 5. 门禁发现并修复的集成缺陷

双开且旧版本打开时，`BufferMgr` 曾把带 `versionFileHandler` 的 `LocalManagedBufferFile` 判为 native eligible，`getBuffer(id)` 直接读当前文件，绕过旧版本重建，导致真实 ProgramDB 报 `Unexpected Node Type (-77)`。隔离实验（B3-native+L0-Java、L0-native+B3-Java 均 86/86；双开失败）定位后修复：`BufferMgr.isNativeEligible` 对该类旧版本文件返回 false（`LocalManagedBufferFile.hasVersionFileHandler()` 包内可见），并加 `VersionedLocalBufferFileTest.testOldVersionSourceIsNotNativeEligible` 回归；当前版本与普通文件路径不变。修复提交 `29032900dc`。

## 6. 已知边界与残留

- Windows 只读句柄共享模式与 Linux/mac 差异仅记录，不作为 PASS 条件。
- 极端损坏（如负 free size）只覆盖设计 §8.6 四类文案，不做任意损坏的异常类型穷举。
- 真实样本限于本地 WinHelloCPP 版本库（v1/v2）；跨架构、旧 Ghidra 版本语料仍缺（DA49/DA55 已记）。
- `:ghidra-native:cargoBuild` 在本 worktree 不可用（`Debugger-agent-dbgeng` TLB 问题）；DLL 由 `cargo build --release` 直接构建后 staging，构建产物不入库。
- Java 模式 1 个 native-only 测试 skip（Ruling 11），属模式应跑集合 0 skip。
- 双开旧版本打开会触发既有的一次性 WARN，文案仍写 “no change-map support”，实际原因是旧版本 handler；属既有告警文本、本阶段不改，列为后续 Minor。
- 设计 §9.4.4 的“handler 持有时能否删除 v1 文件”未单测；Windows 只读共享/删除语义差异留在边界，不作为 PASS 条件。
- B1/B2 runner 因 `ExportStateScript` 迁移改为双 scriptPath，本阶段未重跑 B1/B2 门禁（仅 B3 门禁运行）；属工具路径调整。
- Task 2+ 评审记录的 Minor 项（死分支、自造守卫文案、观测计数口径等）未在本阶段修复，留后续处理。

## 7. 结论

B3 满足 DA55 的范围与门禁：Rust 读侧与 ABI、Java 选型门面、真实 `VersionedDatabase` 旧版本/merge、真实 ProgramDB 语义 8/8 exact、默认关闭与负向不回退均有可复现证据。生产开关保持默认 false；启用需同时打开 `ghidra.db.nativeBufferMgr.enabled` 与 `ghidra.db.nativeManaged.enabled`。
