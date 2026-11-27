# L1 B1 验收报告

日期：2026-11-28（Asia/Tokyo）
分支：`l1/b1`
验收 HEAD：`c9e0d3b7c8b`
结论：**B1 功能验收通过（DA53）**。生产开关仍默认关闭；B1 阶段 native managed 无崩溃恢复，必须保留响亮 WARN。

## 1. 验收范围

本次验收覆盖 DA51/DA52 锁定的 B1 范围：

- Rust `ChangeMap` bitmap 与 `ChangeMapFile`。
- `ChainedBuffer` 的 ChangeMapFile exercised 子集与全格式骨架（节点 8/9、XOR、布局/元数据）。
- `gn_changemap_*` C ABI 与 Java FFM 门面。
- `BufferMgr` 双开关资格闸门。
- 按实例 `handleCalls` 永久观测点。
- 保存、换源、checkpoint 压平及版本化更新路径的功能等价。

不包含 B2 RecoveryFile/RecoveryMgr、B3 VersionFile/Handler、L1 B+ 树/Table 主体或 G6 性能门禁。

## 2. 环境与产物

- Worktree：`D:\prog\github\ghidra-l1b1`
- Rust：`cargo test --lib`，`ghidra-native` 124 个测试。
- Java：JDK 25 / Gradle 9.9.1。
- Native DLL：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`
- DLL SHA256：`a724aef302508d31005fcbec0a598f362b6aa4b3910e4de1f008da0df344f9c6`
- `ghidra_native_build.properties` 与 DLL 哈希一致。
- `DB.jar` 包含 `NativeChangeMapBackend.class` 与 `ghidra_native_build.properties`。

Gradle 9.9.1 下使用 `--configure-on-demand`；该模式未自动把 native build-id 资源复制到 DB 测试 classpath，验收时仅补齐本地构建产物 `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties`，未改产品源码。

## 3. 自动测试证据

### 3.1 Rust

命令：

```text
cargo test --lib
```

结果：**124 passed / 0 failed**。覆盖 ChangeMap 位序/越界/Java 负索引 quirk、ChainedBuffer 节点格式/XOR/读写、ChangeMapFile 构造/参数/尾位/关闭、FFI 两段式输出/错误码/句柄并发。

### 3.2 DB 功能测试（native managed 开启）

命令（使用本验收目录的 `native-managed.init.gradle`，并跳过已手动补齐资源的 `:DB:processResources`）：

```text
gradle --configure-on-demand -I <sdd>/native-managed.init.gradle :DB:test \
  --tests db.buffers.VersionedLocalBufferFileTest \
  --tests db.buffers.VersionFileTest \
  --tests db.buffers.LocalBufferFileTest \
  --tests db.buffers.ChangeMapFileNativeTest \
  --tests db.buffers.BufferMgrTest \
  --rerun-tasks -x :DB:processResources
```

JUnit XML 实测：

| 套件 | tests | failures | errors | skipped |
|---|---:|---:|---:|---:|
| `BufferMgrTest` | 9 | 0 | 0 | 0 |
| `ChangeMapFileNativeTest` | 10 | 0 | 0 | 0 |
| `LocalBufferFileTest` | 3 | 0 | 0 | 0 |
| `VersionFileTest` | 1 | 0 | 0 | 0 |
| `VersionedLocalBufferFileTest` | 8 | 0 | 0 | 0 |
| **合计** | **31** | **0** | **0** | **0** |

覆盖：

- 默认/B1 开关关闭时 managed 源回 Java。
- 双开关开启时 managed 源为 native，并输出无崩溃恢复 WARN。
- changemap 保存、读回、参数名/数据语义一致。
- 错误文案在 Java/native 两模式一致。
- 已有 map 使用持久化 `~MF.IndexCnt`，truncate/regrow 不回退。
- post-open 失败释放 native 句柄。
- cached backend 仍遵守 L0 开关。
- `handleCalls` 对 open-only/属性探测为 0，对 get/create/release/checkpoint/undo/redo/save 等数据调用递增。
- `VersionedLocalBufferFileTest` 覆盖 quick update、local update、expansion、truncation、old-version open、create/copy 等路径。

### 3.3 换源与 checkpoint 压平

工具：`docs/programdb/tools/B1ManagedSwitchTest.java`

native 模式：

```text
B1_SWITCH impl=NATIVE atCheckpoint=true hasUndo=false hasRedo=false isChanged=false replacementRead=true freeList=true changedId=1
B1_RESULT PASS nativeMode=true
L1-B1 BufferMgr dispose impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=6
```

Java 模式：

```text
B1_SWITCH impl=JAVA atCheckpoint=true hasUndo=false hasRedo=false isChanged=false replacementRead=true freeList=true changedId=1
B1_RESULT PASS nativeMode=false
L1-B1 BufferMgr dispose impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0
```

## 4. 真实 ProgramDB 打开周期

工具：`docs/programdb/tools/B1OpenCycleScript.java`

运行时方式：使用主仓库已编译的 headless 运行时，临时叠加 B1 worktree 的 `DB.jar` 与 native DLL；每次命令结束自动恢复主仓库构建产物。测试工程使用 `%TEMP%\e2e-db4\on\proj1.gpr` 的副本，程序为 `WinHelloCPP.exe`。

### 4.1 正向：双开关开启

关键输出：

```text
B1_OPEN impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=3534
B1_KERNEL available=true abi=0x10000
B1_FUNCTIONAL readWrite=true undo=true redo=true
B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false
B1_AFTER_SAVE impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=7944
B1_RESULT PASS expectNative=true
```

判定：

- 身份 native：PASS。
- 该实例 `handleCalls>0`：PASS。
- change-map 回退 WARN=0：PASS。
- 无崩溃恢复 WARN：存在，符合 DA34/DA52。
- 打开后读/写、undo/redo、save 后 checkpoint 压平：PASS。

### 4.2 负向：B1 开关关闭

关键输出：

```text
WARN L0 native BufferMgr: LocalManagedBufferFile sources are not supported ... falls back to Java BufferMgr
B1_OPEN impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0
B1_FUNCTIONAL readWrite=true undo=true redo=true
B1_AFTER_SAVE impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0
B1_RESULT PASS expectNative=false
```

判定：负向验证有鉴别力，PASS。

## 5. 已知边界与残留风险

1. **无崩溃恢复**：B1 native managed 仍无 RecoveryFile/RecoveryMgr，启用时响亮 WARN；B2 补齐。
2. **G6 未跑**：按 DA51，B1 只设功能门禁；生产开关在 L1 G6 通过前不得默认开启。
3. **真实工程为普通项目**：本次 `changeMap=null`，因为非 checkout 项目没有 cumulative change-map；ChangeMapFile 的创建/更新/读回由 JUnit 与 Rust fixture 覆盖。
4. **字节级证据边界**：Rust 受控 fixture 验证显式参数序与节点格式；Java/native 侧验证参数名、bitmap 数据、异常与语义一致。未对大程序库做字节相等断言（DA27）。
5. **ChainedBuffer 范围**：B1 只实现 ChangeMapFile 子集与全格式骨架；index 链增长、data 节点分配留 L2。

## 6. 结论

B1 的按实例三判据、负向验证、换源/checkpoint 等价、版本化更新和错误路径均有可复跑证据通过。DA53 记录 B1 功能验收通过；B2/B3 与 L1 主体继续按既定路线推进。
