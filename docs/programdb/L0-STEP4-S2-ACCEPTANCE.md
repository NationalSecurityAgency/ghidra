# L0 第 4 步 · S2 验收：`BufferMgr` 门面化（缓冲面/事务面/观察面走 native）

日期：2026-11-26
对应 goal：`goal-4ac8f21d`（L0 MVP）
上游：`docs/programdb/L0-STEP4-S1-ACCEPTANCE.md`（内核 + FFI + Java 客户端）
方案：`docs/programdb/design/l0-step4-s2-plan.md`（冻结契约）
决策：`docs/programdb/decision-log.md` **DA28**

## 1. 交付物

| 文件 | 变化 | 作用 |
|---|---|---|
| `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java` | 重写为门面（1092+/1662−） | 构造时一次性选择实现，`final` 字段冻结；公共/包内 API 签名不变 |
| `Ghidra/Framework/DB/src/main/java/db/buffers/JavaBufferMgr.java` | 新增 2150 行 | 原实现**逐字搬迁**，作为对照与回退路径；S5 才删 |
| `docs/programdb/tools/BufferMgrDualModeTest.java` | 新增 1042 行 | 双模式对拍脚本（java/native 同一组断言） |
| `native/ghidra-native/src/db/bmgr.rs`、`ffi_bmgr.rs` | parity 修正 | checkpoint 原点 0 基、删掉自造的 undo/redo 对账守卫 |

开关：`-Dghidra.db.nativeBufferMgr.enabled`（**默认 false**）。门面构造顺序：开关 → 源文件资格（`source == null` 或普通 `LocalBufferFile`）→ `NativeBufferMgrBackend.tryLoad()` → `gn_bmgr_open` → 缓冲尺寸交叉校验；任一步失败 → `Msg.warn(...)` 整体回退 Java，**永不抛**。

## 2. 面切分

- **native**：`getBufferSize/getLockCount/getSourceFile/getParameter/setParameter/setCorruptedState/isCorrupted/getBuffer/createBuffer/releaseBuffer/deleteBuffer/atCheckpoint/setMaxUndos/clearCheckpoints/getMaxUndos/checkpoint/undo/redo/getModCount/isChanged/hasUndoCheckpoints/hasRedoCheckpoints/getAvailableUndoCount/getAvailableRedoCount/modifiedSinceSnapshot/canSave/getCacheHits/getCacheMisses/getLowBufferCount/resetCacheStatistics/getStatusInfo/getAllocatedBufferCount/getFreeBufferCount/setDBVersionedSourceFile`。
- **Java（S3/S4）**：`save/saveAs`（native 模式下通过门面枚举 id、逐 id 探测、块流写 `.gbf`）、`doSetSourceFile`（native 重开）、预缓存/恢复快照/`recover`（`recover(RecoveryFile,…)` 抛 `IllegalStateException("L0 native BufferMgr: recovery write is not supported (S4)")`）。
- **明确不支持**：`LocalManagedBufferFile` 源（Rust 无 change-map/版本化）→ WARN 回退 Java。

## 3. 门禁证据

| 门禁 | 命令 | 结果 |
|---|---|---|
| 双模式对拍（java） | `BufferMgrDualModeTest`（`enabled=false`） | `DUAL RESULT: PASS 0`，22 pass / 0 fail / 4 skip |
| 双模式对拍（native） | `--enable-native-access=ALL-UNNAMED` + `enabled=true` + dll 路径 | `DUAL RESULT: PASS 0`，23 pass / 0 fail / 3 skip，downcalls=168 |
| 双模式归一化差异 | `Compare-Object`（剥 MODE 前缀、banner） | 仅 1 行合法差异（`7.neg.badBufferSize` 在 native 有真后端时才可测） |
| JUnit（native 开） | `-I %TEMP%\l0native.init.gradle :DB:test --tests db.buffers.BufferMgrTest` | **9/9 PASSED**（testRedo/testSave/testUndo/testUndoAll/testUpdateBuffer/testDeleteBuffer/testRollback/testSaveAs/testCreateBuffer） |
| JUnit（native 关） | `:DB:test --tests db.buffers.LocalBufferFileTest --tests 'db.buffers.*BufferMgr*'` | **12 passed / 0 failed** |
| Rust 单测 | `cargo test --lib` | **64 passed / 0 failed**（58 + 3 parity 回归 + 3 对账/FFI 回归） |
| 真实工程 headless（native 开） | WinHelloCPP.exe 导入+全分析+`ExportStateScript` | `L0 native buffer manager ACTIVE … abi=0x10000`；`L0 native BufferMgr ACTIVE`；`WARN … LocalManagedBufferFile sources are not supported … falls back to Java BufferMgr`；`[L0] nativeBufferMgr downcalls=11197338`；state.json 475,670 B |
| G2-sem（off vs on） | `compare-db.ps1 -Golden off-state.json -Candidate on-state.json` | **7/7 PASS**，`FIRST_DIFFS: none` |

**关键读数**：一次真实分析里 native 缓冲面被调用 **1119 万次**，而工程保存路径因 `LocalManagedBufferFile` 回退 Java——这正是 DA28 决策 4 的预期形态：缓冲面已经进生产路径，保存面在 S3/S4 处理。

## 4. 本轮抓到的 4 个真缺陷（全部修复并回归）

1. **FFM 数据面被当成可选**（`90f4c4e417`）：`createBuffer` 送 `data=NULL,len=0` 探测 → 真 DLL 报 `IOException: gn_bmgr_create_buffer: null out pointer`。契约要求满尺寸数据面（`data != NULL && data_len == getBufferSize()`）。修法：单次调用 + 满尺寸平面；`releaseBuffer` 即使 empty 也给满尺寸零块；`getStatusInfo` 改真两段式。
2. **checkpoint 原点差 1**（`c63e460f86`）：Rust 基线变 1（`current_checkpoint: 0` + 先自增），Java 是 `-1` 起、首个 checkpoint 得 0；导致新管理器 `is_changed()` 恒真，native 模式 `BufferMgrTest` 7/9 失败。
3. **自造的 undo/redo 对账守卫**（`c63e460f86`）：Java 该分支没有前置检查，Rust 加了一个且报错文案与条件相反，在"释放后重新分配"场景直接失败（`testRedo`）。修法是删掉非 Java 守卫。
4. **错误文案漂移**：`"Corrupted JavaBufferMgr state"`、native 前缀未剥（`gn_bmgr_get_buffer: Invalid buffer: 1`）、`releaseBuffer` 未解锁场景异常类型不一致、`getStatusInfo` 数字差 1。

## 5. 遗留（带进 S3/S4）

1. `save`/`saveAs` 仍走 Java：`gn_bmgr_save`/`save_as` 是 stub；S3 落地后才能把保存面切 native。
2. `LocalManagedBufferFile` 源不进 native（无 change-map 支持）→ 版本化工程、恢复、`save()` 在 S4 前仍是 Java。
3. 冻结 ABI 无"空闲索引列表"与"逐 id 修改/checkpoint 标志"，native `doSave` 只能靠逐 id 探测枚举 → S3 若需要精确增量保存，得扩 ABI。
4. 门面里 `isChanged()` 是直通（不做补偿），保持缺陷可见性——这是刻意的。
5. pre-cache 未移植（非版本本地项目用不到；S4 决定是否抛 `UnsupportedOperationException`）。
## 6. P2 扰动实证（native 缓冲面确实是权威状态）

探针位置：`native/ghidra-native/src/db/bmgr.rs` 的 `release_dirty_buffer`（内核真正落字节处），每条注入行带 `P2 PROBE` 标记；共 7 次 headless 运行（WinHelloCPP.exe 全分析 + 导出 + `compare-db.ps1`）。

| # | 扰动目标 | 运行结果 | 导出结果 |
|---|---|---|---|
| 1 | id 0 首次写，byte 0 | 导入失败 `Unexpected DBParms buffer node type`（downcalls=12） | n/a |
| 2 | id 7 byte 0 | 导入失败 `Unexpected Node Type (9) found, expecting LongKeyNode`（downcalls=1309） | n/a |
| 3 | id 7 offset 200 | 正常 | 7/7 PASS（翻转不可见） |
| 4 | id 7 最后非零字节 | 正常 | 7/7 PASS |
| 5 | id 19 offset 16330（存储串 `WinHelloCPP.exe` 内） | 正常 | 7/7 PASS |
| 6 | id 63 最后非零字节 | 正常 | 7/7 PASS |
| 7 | id 63 最长可打印串末字符 | 正常，`downcalls=11251350`，native ACTIVE | **导出中止**：`SCRIPT ERROR: java.lang.IllegalArgumentException: memory or external address required`，无 state 文件，compare exit 2 |

目标定位方法：临时加 `P2_TRACE`/`P2_TRACE_FROM` 环境门控，记录每 id 首读/首写、节点类型字节与可打印串；发现导出尾部反复读写一小撮工作集（id 63/65，约 16 KB 数据记录）。

**判定**：P2 成立——native 写入的字节确实位于导出上游（run 7 决定性改变了产物）。但**6 次单字节扰动都未能造出"有效但分歧"（compare exit 1 / 部分 section FAIL）的形态**：要么不可见（padding / 导出不打印 / 只被保存路径读），要么致命到中止导出。要得到严格 exit 1 形态需要多字节或记录感知扰动，不是单字节翻转能做到的。

**回退**：`git checkout -- native/ghidra-native/src/db/bmgr.rs`；`git status --short -- native/` 空；`native/ghidra-native/src/db/*.rs` 里 `P2 PROBE` 标记计数 0；`cargo test --lib` 64 passed；干净 native-on 重跑 475,670 B、compare 7/7 PASS、`downcalls=11217122`。证据日志 `%TEMP%\p2-evidence-id63-ascii.log`。