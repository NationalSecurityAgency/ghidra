# L1 B2 Native Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 按 DA51/DA53 完成 ProgramDB L1 B2，使 native managed 程序库具备与 Java 等价的崩溃恢复，并通过双模式对拍与 G5 杀进程门禁。

**Architecture:** Rust 新增 RecoveryFile 磁盘格式、精确 IntIntHashtable 桶序、buffer map/free 链和 `apply_to_bm`；Java 将 RecoveryFile 改为门面并新增 NativeRecoveryBackend；RecoveryMgr 的 A/B 编排与 DBChangeSet 留 Java，BufferMgr native 分支接回统一恢复路径。

**Tech Stack:** Rust、C ABI、Java 25 FFM、Gradle/JUnit、Ghidra headless、PowerShell/Java 子进程杀进程工具。

**Spec:** `docs/programdb/design/l1-b2-design.md`；`docs/programdb/design/l1-design.md` §2.2；`docs/programdb/decision-log.md` DA51/DA53。

## Global Constraints

- 实施 worktree：`D:\prog\github\ghidra-l1b2`，分支 `l1/b2`；主仓库产品代码零改动。
- 协调者只写文档、派发、核验、决策；产品代码由 subagent 落地。
- 复用 `ghidra.db.nativeBufferMgr.enabled` 与 `ghidra.db.nativeManaged.enabled` 双开关，均默认 false；不新增 B2 开关。
- 恢复格式与 buffer 数据面归 Rust；RecoveryMgr A/B 编排、PreSaveTask、DBChangeSet、DBHandle 留 Java。
- 保持 `.gbf` V1、Java API/异常类型/文案兼容；逐字保留 `~RF.VersionFile`、`~RF.OrigBufCnt`、空串 changeSet 键等 quirk。
- 参数序由 Java 显式传入；map 桶序移植 Java `IntIntHashtable`，不用排序容器代替。
- `canRecover` 永远只看磁盘；native 恢复失败即 dispose Bm 并保持 corrupted。
- 快照发布顺序为数据 sync → 写 valid → 再 sync；close/sync 失败必须传播。
- 保存/换源前 checked 清理：先使旧快照 invalid 再删除，失败即中止；公开 clear 保持 best-effort + WARN。
- 字节相等只用于受控小文件；大程序库以语义对拍为准。
- B2 只设功能门禁，不设 G6；生产默认开启仍等 L1 G6。
- 实现 subagent 串行派发；每个任务必须独立 reviewer 检查 spec compliance 与 code quality。
- `$GRADLE` = `C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat`；Rust 命令在 `native/ghidra-native` 执行。
- 新 worktree 的 Gradle `--configure-on-demand` 需显式构建 native 并把 `native/ghidra-native/build/generated-resources/ghidra_native_build.properties` 暂存到 `Ghidra/Framework/DB/build/resources/main/`；测试使用 `-x :DB:processResources`，不得提交构建产物。

## Baseline

- Worktree：`D:\prog\github\ghidra-l1b2`，分支 `l1/b2`，起点 `7ad9b6483f`。
- `cargo test --lib`：124 passed / 0 failed。
- native managed DB 基线：41 tests / 0 failures / 0 errors / 0 skipped。
- 本地 `dependencies/flatRepo` 已从主库复制，仅为忽略的构建配置。

## Review Focus

- Windows 快照 durability 与 valid 发布顺序：Task 1/5 用 sync 失败注入和杀进程矩阵验证。
- 损坏 map/free 链的环、负 index、越界和重复 key：Task 1/3 用 corrupt fixture 验证不崩溃、不循环且错误文案可接受。
- A/B 同时间戳、缺 changeSet、Windows delete 锁导致 stale valid 盘：Task 4/5 用双模式 fixture 与 G5 验证。
- 快照/恢复取消与 IO 失败造成半恢复：Task 2/4 验证 Bm 句柄立即销毁、后续 mutator 拒绝。
- Java/native 跨模式字节、参数序、map 桶序和非空 DBChangeSet：Task 3/4/5 用双向对拍与 RecoveryDBTest 验证。

---

### Task 1: Rust RecoveryFile 格式核心与耐久性

**Files:**
- Create: `native/ghidra-native/src/db/recovery.rs`
- Create: `native/ghidra-native/src/db/intint.rs`
- Modify: `native/ghidra-native/src/db/bfile.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`

**Interfaces:**
- Consumes: `BufferFile`、`IndexProvider`、`GbfError`、现有参数序机制。
- Produces:
  - `IntIntHashtable` 的 Rust 移植与 `keys()` 桶序。
  - `RecoveryFile::{create,open_write,open_read,is_valid_for,timestamp,source_file_id,index_count,set_index_count,set_free_index_list,put_buffer,get_buffer,remove_buffer,user_parameter_names,get_user_parameter,set_user_parameter,clear_user_parameters,set_parameter_order,close}`。
  - `BufferFile::sync_data()` 与 close 前 durability 语义。

- [ ] **Step 1: 写 RecoveryFile 失败测试**
  - create 后参数含 magic `0x38DE7654`、valid=0、源 fileId、源 index count。
  - put/remove/update 后 map/free 链扩容、原地复用 next、陈旧尾部保留。
  - open_read 的 valid/srcId 判定；缺 key、坏 free、坏 map、重复 key、负 index、环均不循环/越界。
  - close 后重开可读；timestamp 只取可控值。
- [ ] **Step 2: 写 IntIntHashtable 失败测试**
  - 覆盖容量增长、重排、删除与 `keys()` 桶序；与 Java fixture 给定序列逐项一致。
- [ ] **Step 3: 写耐久性失败测试**
  - `BufferFile::sync_data` 在 close 前调用；sync 失败时 close 返回错误且不伪装成功。
- [ ] **Step 4: 运行测试确认失败**
  - Run: `cargo test --lib db::recovery db::intint`
  - Expected: 编译/测试失败，证明 API 尚不存在。
- [ ] **Step 5: 实现格式核心**
  - 使用 `BufferFile + IndexProvider`；map entry 8B 对齐、free entry 4B 对齐；新节点清零、复用节点保留陈旧尾部。
  - 参数序由调用者传入；用户参数过滤 `~RF.`，保留键可覆盖。
  - 非法链复用既有错误文案；不引入 ChainedBuffer type 8/9 字段。
- [ ] **Step 6: 运行 Rust 全量测试**
  - Run: `cargo test --lib`
  - Expected: 124 基线 + 新增全部通过，0 failed。
- [ ] **Step 7: Commit**
  - `git add native/ghidra-native/src/db/recovery.rs native/ghidra-native/src/db/intint.rs native/ghidra-native/src/db/bfile.rs native/ghidra-native/src/db/mod.rs`
  - `git commit -m "feat(programdb): add Rust recovery file format core"`

### Task 2: Recovery FFI 与原生 Bm 恢复应用

**Files:**
- Create: `native/ghidra-native/src/db/ffi_recovery.rs`
- Modify: `native/ghidra-native/src/db/bmgr.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`
- Modify: `native/ghidra-native/include/ghidra_native_db.h`

**Interfaces:**
- Consumes: Task 1 `RecoveryFile`；现有 handle table、mutex、thread-local error、monitor callback。
- Produces:
  - `Bm::{set_index_count,set_free_index_list,reset_modified_since_snapshot,apply_recovery}`。
  - `gn_recovery_create_write/open_write/open_read/is_valid_for/get_timestamp/get_source_id/get_index_count/set_index_count/set_free_index_list/put_buffer/get_buffer/remove_buffer/get_user_params/get_user_param/set_user_param/clear_user_params/set_parameter_order/close/dispose/apply`。
  - 两段式 `get_buffer/get_user_params`；每句柄 mutex；stale/closed handle 错误码。

- [ ] **Step 1: 写 Bm 恢复失败测试**
  - 扩展 index count、恢复 free list、覆盖 modified buffer、checkpoint、modified-since-snapshot=false。
  - buffer size 不匹配、取消、坏 map 时不发布半恢复状态。
- [ ] **Step 2: 写 FFI 失败测试**
  - create/open/put/get/remove/params/close/dispose；bad/closed/stale handle；两段式输出；同句柄并发排队；apply 的取消传播。
- [ ] **Step 3: 运行测试确认失败**
  - Run: `cargo test --lib db::ffi_recovery db::bmgr`
  - Expected: FAIL，证明 ABI/Bm 入口尚不存在。
- [ ] **Step 4: 实现 FFI 与 Bm 恢复入口**
  - 复用 B1 `gn_changemap_*` 的句柄/错误/monitor 模式；`gn_recovery_apply` 锁序固定 recovery handle → Bm handle。
  - 应用顺序：扩展 index → free list → 升序 modified buffer → checkpoint → reset snapshot flag。
- [ ] **Step 5: 运行 Rust 全量与 release build**
  - Run: `cargo test --lib`
  - Run: `cargo build --release`
  - Expected: 全部通过；header 导出与 `#[no_mangle]` 一致。
- [ ] **Step 6: Commit**
  - `git add native/ghidra-native/src/db/ffi_recovery.rs native/ghidra-native/src/db/bmgr.rs native/ghidra-native/src/db/mod.rs native/ghidra-native/include/ghidra_native_db.h`
  - `git commit -m "feat(programdb): add recovery ABI and native apply"`

### Task 3: Java RecoveryFile 门面与 NativeRecoveryBackend

**Files:**
- Create: `Ghidra/Framework/DB/src/main/java/db/buffers/JavaRecoveryFile.java`
- Create: `Ghidra/Framework/DB/src/main/java/db/buffers/NativeRecoveryBackend.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryFile.java`
- Create: `Ghidra/Framework/DB/src/test/java/db/buffers/RecoveryFileNativeTest.java`

**Interfaces:**
- Consumes: Task 2 `gn_recovery_*`；现有 `NativeChangeMapBackend` FFM 模式。
- Produces:
  - `RecoveryFile` 包内签名不变，内部持有 Java/native backend。
  - `RecoveryFile.nativeHandle()` 供 native BufferMgr apply。
  - backend 按所属 BufferMgr 在打开时绑定；cached backend 重查双开关。

- [ ] **Step 1: 写 Java/native RecoveryFile 失败测试**
  - 默认/B1 关闭走 Java；双开关开启走 native。
  - create/update/read、参数过滤、close 重开、异常文案一致。
  - 受控 GBF 字节比较仅掩 fileId/timestamp；Java 写→native 读、native 写→Java 读。
  - corrupt free/map 不循环；native handle 在 post-open 失败时释放。
- [ ] **Step 2: 运行测试确认失败**
  - Run: `$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :DB:test --tests db.buffers.RecoveryFileNativeTest --rerun-tasks -x :DB:processResources`
  - Expected: FAIL，证明门面/backend 尚不存在。
- [ ] **Step 3: 实现门面与 FFM client**
  - 现有 RecoveryFile 实现移入 `JavaRecoveryFile`；门面保留全部 package 方法与语义。
  - 两段式输出、Arena/scratch、异常映射、句柄 dispose；native close 失败必须传播。
- [ ] **Step 4: 运行 focused 与 DB 回归**
  - Run: native managed 开启的 `RecoveryFileNativeTest` + `ChangeMapFileNativeTest` + `BufferMgrTest`。
  - Expected: 全部通过，0 skip。
- [ ] **Step 5: Commit**
  - `git add Ghidra/Framework/DB/src/main/java/db/buffers/JavaRecoveryFile.java Ghidra/Framework/DB/src/main/java/db/buffers/NativeRecoveryBackend.java Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryFile.java Ghidra/Framework/DB/src/test/java/db/buffers/RecoveryFileNativeTest.java`
  - `git commit -m "feat(programdb): add Java recovery file facade"`

### Task 4: BufferMgr/RecoveryMgr 恢复接线与 Java 缺陷修复

**Files:**
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryMgr.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/JavaBufferMgr.java`
- Modify: `Ghidra/Framework/FileSystem/src/test/java/db/RecoveryDBTest.java`
- Modify: `Ghidra/Framework/FileSystem/src/test.slow/java/db/buffers/RecoveryFileTest.java`

**Interfaces:**
- Consumes: Task 2 `gn_recovery_apply`；Task 3 `RecoveryFile.nativeHandle()`。
- Produces:
  - native `BufferMgr` 懒持有 `RecoveryMgr`，快照/恢复/changeSet/clear 走统一编排。
  - `RecoveryMgr` checked 清理、槽回退、close/sync 传播、abort 清理、delete WARN。
  - native 恢复失败销毁 Bm 并保持 corrupted。

- [ ] **Step 1: 写 native 恢复失败测试**
  - `RecoveryDBTest` 在 native managed 开/关运行基本恢复、undo、undo/redo、save 清恢复。
  - changeSet 空/非空；快照后 modifiedSinceSnapshot=false，修改后 true。
  - 恢复取消/IO 失败后后续 create/get/put/delete/checkpoint 均拒绝。
- [ ] **Step 2: 写 RecoveryMgr 缺陷回归测试**
  - start 失败回退槽；endSnapshot close 失败传播；abort 删 snapshot+change；delete 失败 WARN。
  - A/B 同时间戳双弃、缺 change 不恢复、canRecover 只看磁盘。
- [ ] **Step 3: 运行测试确认失败**
  - Run: native managed 开启的 `:FileSystem:test --tests db.RecoveryDBTest` 与 `:FileSystem:integrationTest --tests db.buffers.RecoveryFileTest`。
  - Expected: native 路径失败，证明 no-op/抛错与编排缺陷存在。
- [ ] **Step 4: 实现统一恢复接线**
  - 移除 native snapshot/recover no-op 与 unsupported 抛错；save/saveAs/换源/dispose 按 Java 规则 clear/dispose。
  - native `recover(RecoveryFile,...)` 调 `gn_recovery_apply`；失败立即 dispose native handle。
  - 修复 RecoveryMgr 槽回退、close IO、abort 清理与 delete WARN；公开 clear 仍 best-effort。
- [ ] **Step 5: 运行双模式集成回归**
  - Run: native managed 开/关两组 `RecoveryDBTest`、`RecoveryFileTest`、B1 的 41 项 DB 套件。
  - Expected: 全绿，0 skip；负向 B1 关闭仍走 Java。
- [ ] **Step 6: Commit**
  - `git add Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryMgr.java Ghidra/Framework/DB/src/main/java/db/buffers/JavaBufferMgr.java Ghidra/Framework/FileSystem/src/test/java/db/RecoveryDBTest.java Ghidra/Framework/FileSystem/src/test.slow/java/db/buffers/RecoveryFileTest.java`
  - `git commit -m "feat(programdb): wire native recovery into managed buffers"`

### Task 5: G5 杀进程门禁、真实 ProgramDB 验收与文档

**Files:**
- Create: `docs/programdb/tools/B2CrashRecoveryDriver.java`
- Create: `docs/programdb/tools/run-b2-g5.ps1`
- Create: `docs/programdb/L1-B2-ACCEPTANCE.md`
- Modify: `docs/programdb/decision-log.md`
- Modify: `docs/programdb/design/l1-b2-design.md`
- Modify: `docs/programdb/design/l1-design.md`

**Interfaces:**
- Consumes: Task 4 完整恢复接线；现有 `B1OpenCycleScript`、`ExportStateScript`、`compare-db.ps1`。
- Produces: B2 captured evidence、G5 杀进程矩阵、DA54 决策记录和最终状态。

- [ ] **Step 1: 写 G5 失败驱动**
  - 子进程打开真实版本化工程、编辑、显式快照、输出阶段标记；父进程杀进程并重开。
  - 杀点：显式快照后、A/B 写入、pre-save、change-data、save/签入 rename、换源；每点最多 3 次重试。
  - Windows 文件锁/delete/rename 失败注入；无法观察目标阶段即 FAIL。
- [ ] **Step 2: 运行驱动确认失败**
  - Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-b2-g5.ps1`
  - Expected: 修复前 native 重开无恢复提示/数据不一致。
- [ ] **Step 3: 实现驱动与阶段观测**
  - 只使用日志/文件/版本号外部标记，不加生产钩子；采集恢复提示、文件状态、导出语义和反编译对拍。
- [ ] **Step 4: 运行完整 B2 门禁**
  - Rust 全量；native on/off DB 41 项；RecoveryDBTest/RecoveryFileTest 双模式；G5 全杀点；真实 ProgramDB 语义 8/8。
  - Expected: 全绿，0 skip；native 无 change-map 回退 WARN，B1 无恢复 WARN 消失；双开关仍默认 false。
- [ ] **Step 5: 写验收报告与 DA54**
  - 记录环境、命令、captured output、已知边界；B2 不含 G6，生产默认开启仍待 L1 G6。
- [ ] **Step 6: Commit**
  - `git add docs/programdb/tools/B2CrashRecoveryDriver.java docs/programdb/tools/run-b2-g5.ps1 docs/programdb/L1-B2-ACCEPTANCE.md docs/programdb/decision-log.md docs/programdb/design/l1-b2-design.md docs/programdb/design/l1-design.md docs/programdb/evidence/l1-b2/`
  - `git commit -m "docs(programdb): record L1 B2 recovery acceptance"`
