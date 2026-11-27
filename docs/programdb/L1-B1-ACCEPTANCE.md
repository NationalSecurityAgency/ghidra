# L1 B1 验收报告

日期：2026-11-28（Asia/Tokyo）
分支：`l1/b1`
产品代码基线：`97c29ea196`
结论：**B1 功能验收通过（DA53）**。生产开关仍默认关闭；B1 native managed 无崩溃恢复，启用时保留响亮 WARN。

## 1. 验收范围

- Rust `ChangeMap` 与 `ChangeMapFile`。
- `ChainedBuffer` 全格式骨架（节点 8/9、XOR、偏移、布局/元数据）及 ChangeMapFile exercised 子集。
- `gn_changemap_*` C ABI 与 Java FFM 门面。
- `BufferMgr` 双开关资格闸门和按实例 `handleCalls`。
- 打开读写、undo/redo、save、版本化更新、换源、checkpoint 压平、参数/freeList 顺序与错误路径。
- 真实 ProgramDB 打开周期的 native/Java 语义对拍。

不包含 B2 RecoveryFile/RecoveryMgr、B3 VersionFile/Handler、B+ 树/Table 主体或 G6。

## 2. 环境与证据索引

- Worktree：`D:\prog\github\ghidra-l1b1`；主仓库：`D:\prog\github\ghidra`。
- Rust：`cargo test --lib`；Java：JDK 25.0.5；Gradle：9.9.1。
- Native DLL：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`。
- DLL SHA256：`a724aef302508d31005fcbec0a598f362b6aa4b3910e4de1f008da0df344f9c6`，与 `ghidra_native_build.properties` 一致。
- 总索引：[evidence/l1-b1/verification-summary.txt](evidence/l1-b1/verification-summary.txt)。

Gradle 9.9.1 的 `--configure-on-demand` 未把 native build-id 资源复制到 DB 测试 classpath。本次使用已补齐的本地构建资源 `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties`，并在测试命令中跳过 `:DB:processResources`；未改产品源码。

## 3. 自动测试

### 3.1 Rust 全量测试

```text
cd native/ghidra-native
cargo test --lib
```

结果：**124 passed / 0 failed / 0 ignored**。证据：[cargo-test.log](evidence/l1-b1/cargo-test.txt)。

覆盖位序、越界与 Java 负索引语义、节点 8/9/XOR/字段编解码、ChangeMapFile 参数/尾 spare bits/关闭、FFI 两段式输出/错误码/句柄互斥。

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

两模式均为 **41 tests / 0 failures / 0 errors / 0 skipped**：

| 套件 | tests | failures | errors | skipped |
|---|---:|---:|---:|---:|
| `BufferMgrTest` | 9 | 0 | 0 | 0 |
| `ChangeMapFileNativeTest` | 20 | 0 | 0 | 0 |
| `LocalBufferFileTest` | 3 | 0 | 0 | 0 |
| `VersionFileTest` | 1 | 0 | 0 | 0 |
| `VersionedLocalBufferFileTest` | 8 | 0 | 0 | 0 |
| **合计** | **41** | **0** | **0** | **0** |

证据：[db-managed-on.log](evidence/l1-b1/db-managed-on.txt)、[db-managed-off.log](evidence/l1-b1/db-managed-off.txt)、[managed-off JUnit XML](evidence/l1-b1/junit-managed-off/)。

新增或强化覆盖：

- `changeMapBytesMatchExceptForNondeterministicGbfFileId`：受控小文件除 `.gbf` fileId 字节 8–14 外逐字节一致。
- `missingIndexCountParameterErrorsMatchInJavaAndNativeModes`：Java/native 异常逐字一致，含 `paramater` quirk。
- `canRecoverReportsDiskSnapshotAfterB1IsReenabled`：`canRecover` 只看磁盘快照。
- 已有 map 使用持久化 `~MF.IndexCnt`；post-open 失败释放 native 句柄；cached backend 遵守 L0 开关。
- `handleCalls` 对 open-only/属性探测为 0，对实际数据调用递增。
- native save 在写盘前捕获 VersionFile 旧块；修改/释放/新增块保存后旧版本内容、free list、参数均可重建。
- 换源后参数集合与顺序替换为新源；失败/损坏换源保留旧参数并报错。
- 真实 checkout/checkin fixture 覆盖未改/修改/释放/新增块，选块为 `[1,4,7,10]`、free list 为 `[8]`，LIFO 首次复用为 `7` 然后 `4`。

最终复审修复波次的三项 RED→GREEN 与 scoped re-review 证据见 [final-fix/](evidence/l1-b1/final-fix/)。

### 3.3 换源与 checkpoint 压平

编译与运行：

```text
$CP = "D:/prog/github/ghidra-l1b1/Ghidra/Framework/DB/build/libs/DB.jar;" +
      "D:/prog/github/ghidra-l1b1/Ghidra/Framework/Generic/build/libs/Generic.jar;" +
      "D:/prog/github/ghidra-l1b1/Ghidra/Framework/Utility/build/libs/Utility.jar"
javac -cp "$CP" -d build/b1-source-switch-classes docs/programdb/tools/B1ManagedSwitchTest.java

$DLL = "D:/prog/github/ghidra-l1b1/Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll"
java --enable-native-access=ALL-UNNAMED `
  -Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true `
  -Dghidra.db.nativeBufferMgr.dll="$DLL" `
  -cp "$CP;D:/prog/github/ghidra-l1b1/build/b1-source-switch-classes" `
  db.buffers.B1ManagedSwitchTest D:/prog/github/ghidra-l1b1/build/b1-source-switch-native

java --enable-native-access=ALL-UNNAMED `
  -Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=false `
  -Dghidra.db.nativeBufferMgr.dll="$DLL" `
  -cp "$CP;D:/prog/github/ghidra-l1b1/build/b1-source-switch-classes" `
  db.buffers.B1ManagedSwitchTest D:/prog/github/ghidra-l1b1/build/b1-source-switch-java
```

两模式均得到 `freeIndexes=[1, 2, 3]`、`atCheckpoint=true`、undo/redo 清空、`isChanged=false`，且 `B1_RESULT PASS`。证据：[source-switch-native.log](evidence/l1-b1/source-switch-native.txt)、[source-switch-java.log](evidence/l1-b1/source-switch-java.txt)。

## 4. 真实 ProgramDB 打开周期

工具：`docs/programdb/tools/run-b1-open-cycle.ps1`。脚本复制真实工程，临时叠加 B1 `DB.jar`/DLL，运行 `B1OpenCycleScript.java` 与 `ExportStateScript.java`，最后恢复并校验主库产物。

### 4.1 可复跑命令

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-b1-open-cycle.ps1 -Native
powershell.exe -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-b1-open-cycle.ps1
```

默认源工程为 `%TEMP%\e2e-db4\on`，可用 `-SourceProject` 指定包含 `proj1` 的工程目录。两轮均输出 `restore=verified`；结束后主库 `DB.jar` 与 DLL 和各自 backup 逐字节一致。

### 4.2 正向：双开关开启

```text
B1_OPEN impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=3534
B1_KERNEL available=true abi=0x10000
B1_FUNCTIONAL readWrite=true undo=true redo=true
B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false
B1_AFTER_SAVE impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=7944
B1_RESULT PASS expectNative=true
```

判定：native 身份、该实例 `handleCalls>0`、change-map 回退 WARN=0、无崩溃恢复 WARN 存在、读写/undo/redo/save 压平均 PASS。证据：[open-cycle-native.log](evidence/l1-b1/open-cycle-native.txt)。

### 4.3 负向：B1 关闭、L0 保持开启

```text
WARN L0 native BufferMgr: LocalManagedBufferFile sources are not supported ... falls back to Java BufferMgr
B1_OPEN impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0
B1_FUNCTIONAL readWrite=true undo=true redo=true
B1_AFTER_SAVE impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0
B1_RESULT PASS expectNative=false
```

判定：Java 身份、该实例零调用、回退 WARN 存在，负向门禁有鉴别力。证据：[open-cycle-java.log](evidence/l1-b1/open-cycle-java.txt)。

### 4.4 双关闭拒绝

L0 与 B1 均为 false 时，同一脚本必须在 PASS 前拒绝：

```text
ERROR Abort due to Headless analyzer error: negative run requires ghidra.db.nativeBufferMgr.enabled=true
EXIT_CODE=1
```

证据：[both-off-rejection.log](evidence/l1-b1/both-off-rejection.txt)。

## 5. 语义对拍

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/compare-db.ps1 `
  -Golden build/b1-open-cycle-java/state.json `
  -Candidate build/b1-open-cycle-native/state.json `
  -OutJson docs/programdb/evidence/l1-b1/state-compare.json
```

结果：**RESULT PASS / SECTIONS 8/8 / FIRST_DIFFS none**；decompiled `golden=86 candidate=86 exact=86 KNOWN-ND=0 FAIL=0`。证据：[state-compare.log](evidence/l1-b1/state-compare.txt)、[state-compare.json](evidence/l1-b1/state-compare.json)。

大程序库不做字节相等断言；受控小文件字节 fixture 是附加格式证据，语义对拍才是主门禁。

## 6. 已知边界与残留风险

1. **无崩溃恢复**：启用时响亮 WARN；B2 补齐 RecoveryFile/RecoveryMgr。
2. **G6 未跑**：B1 只设功能门禁；生产开关在 L1 G6 通过前不得默认开启。
3. **真实工程为普通项目**：本次 `changeMap=null`；ChangeMapFile 创建/更新/读回由 JUnit 与 Rust fixture 覆盖。
4. **ChainedBuffer 范围**：B1 只实现 exercised 子集与全格式骨架；index 链增长、data 节点分配留 L2。

## 7. 结论

B1 按实例三判据、负向验证、双模式回归、换源/checkpoint 等价、受控字节 fixture、错误路径和真实工程语义对拍均有 captured evidence 通过。DA53 记录 B1 功能验收通过；B2/B3 与 L1 主体按既定路线继续。
