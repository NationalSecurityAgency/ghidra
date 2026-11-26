# L0 第 4 步 · S1 验收：BufferMgr 内核迁 Rust（内核 + FFI + Java 客户端）

日期：2026-11-26
对应 goal：`goal-4ac8f21d`（L0 MVP）
提交：`70303d8197`（内核 + FFI + 头 + Java 客户端 + recon/DA27 文档）、`90f4c4e417`（FFM 数据面修正 + 冒烟夹具）

## 1. 范围（S1 只做内核，Java 一行接线不改）

| 层 | 产物 | 说明 |
|---|---|---|
| Rust 内核 | `native/ghidra-native/src/db/bmgr.rs`（新） | 缓存节点、free/allocated 索引、checkpoint/undo/redo、maxUndos 截断、损坏标志、统计 |
| Rust FFI | `native/ghidra-native/src/db/ffi_bmgr.rs`（新） | 34 个 `gn_bmgr_*` 导出，句柄表 + `catch_unwind` |
| C ABI | `include/ghidra_native_db.h:240-344` | 34 条声明（`/* L0 step 4: BufferMgr */`） |
| Java 客户端 | `Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java`（新，1134 行） | 37 个 `MethodHandle`，开关默认 **false** |
| 冒烟夹具 | `docs/programdb/tools/BmgrSmoke.java`（新） | 无源 + 有源两种管理器 |

`BufferMgr.java` 未改动 → 生产路径行为不变（默认关闭、无人调用）。

## 2. 证据

### 2.1 Rust 侧

| 项 | 结果 |
|---|---|
| `cargo test --lib` | **58 passed / 0 failed**（基线 39 + 19 新） |
| `cargo build --release` | EXIT=0，`ghidra_native.dll` **362,496 B** |
| 导出符号 | 34 个 `gn_bmgr_*` 全部在 release DLL 中命中（ASCII 扫描 MISSING=0） |

19 个新测试逐条对应 Java 契约：undo id 复用（`undo_reuses_ids_of_buffers_created_in_the_undone_checkpoint`、`undo_restores_index_when_previous_version_exists`）、`undo(false)` 清 redo（`undo_false_clears_the_redo_stack`）、`packCheckpoints`+`hasNonUndoableChanges`（`pack_checkpoints_marks_non_undoable_changes`）、maxUndos 截断（`max_undos_truncation_packs_history`）、`clearCheckpoints` +1 漂移（`clear_checkpoints_preserves_the_upstream_plus_one_drift`）、损坏 ⇒ `can_save=false`（`corrupted_state_disables_can_save_and_buffer_access`、`ffi_corrupted_manager_refuses_buffers_but_reports_can_save`）、`recommended_buffer_size_matches_java`、`create_release_roundtrip`、`checkpoint_rejects_locked_buffers`、`source_file_backed_manager_reads_buffers_and_free_indexes`、`index_provider_matches_java_semantics`、`status_info_reports_the_java_fields`，另 5 个 FFI 测试。

照抄（不"改进"）的 Java 别扭语义：索引对账失配**报错不修复**（`"Undo index reconciliation failed: buffer N should be free but is not"`，另有 `should be allocated but is free` / `Redo ...` 变体，返回 `GN_E_ILLEGAL_STATE`）；`clear_checkpoints` 保留上游 +1 漂移（源码注释 `// faithful to BufferMgr.clearCheckpoints (DA27-recon §2.4): upstream +1 drift preserved`，测试断言 4 → 5）；`get_max_undos` 返回 `maxCheckpoints`（已含 +1，`maxUndos<0` → 10）；`release_buffer` 的 dirty/empty 由调用方给、native 不重新推导；`get_buffer` 的 `out_dirty` 恒 0、`create_buffer` 置 dirty=1（BM:1015）；错误串逐字：`"Corrupted BufferMgr state"`、`"Invalid buffer: N"`、`"Locked buffer: N"`、`"Out of cache buffer space"`、`"Save not allowed"`、`"Head expected"`、`"Invalid buffer state"`、`"Can't checkpoint/undo/redo with locked buffers (N locks found)"`。

**S1 已知 stub**：`gn_bmgr_save` / `gn_bmgr_save_as` 返回 `GN_E_ILLEGAL_STATE`（`"BufferMgr save is not implemented in the native S1 kernel"`），`can_save` = `!corrupted && source.is_some()`，pre-cache 未移植（recon 已证非版本本地项目用不到）。

### 2.2 Java 侧（真 DLL 冒烟）

构建：`gradlew :ghidra-native:cargoBuild :DB:jar` → BUILD SUCCESSFUL（14s）；`build/os/win_x86_64/ghidra_native.dll` = 362,496 B sha `a3f3b0a0cd05f29dd810ea2b37f400dbf47e38e667a740c18dbaa65e9305f561`，与 `build/resources/main/ghidra_native_build.properties` 一致（build-id 守卫会通过）。

运行（`--enable-native-access=ALL-UNNAMED`，`-Dghidra.db.nativeBufferMgr.enabled=true`，`-Dghidra.db.nativeBufferMgr.dll=<build/os dll>`）：

```
L0 native buffer manager ACTIVE dll=...\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000
INFO bufferSize=507
PASS lockCount/isCorrupted/atCheckpoint/maxUndos/allocatedCount/hasUndo
INFO created id=0
PASS allocatedAfterCreate/isChanged/modCount>0
PASS getBuffer.id/empty/dirty/bytes
PASS lockAfterGet=1 / lockAfterRelease=0
PASS checkpoint / atCheckpointAfter / hasUndoAfterCheckpoint
PASS undo / allocatedAfterUndo=0 / hasRedoAfterUndo / redo / allocatedAfterRedo=1
PASS hasUndoAfterClear=false
INFO cacheStats hits=1 misses=0 lowWater=0 cacheSize=1
PASS cacheStats.nonNull / statsReset=0
INFO statusInfo=Checkpoints: 2| Cache file: ...cache| Buffer size: 507| ...
INFO save stub -> gn_bmgr_save: BufferMgr save is not implemented in the native S1 kernel
PASS saveIsStub / downcalls>0
SMOKE RESULT: PASS        (exit 0, 无源管理器)
```

有源管理器（真实 .gbf：`%TEMP%\autoproj-7138c698\CandAuto.rep\idata\00\~00000000.db\db.1.gbf`，2,195,456 B）：

```
INFO source bufferSize=16379 allocated=133 free=0
PASS source.bufferSize>0 / source.allocated>0 / source.sizesAgree
PASS source.atCheckpoint / source.get0.id=0 / source.get0.empty=false / source.lockAfterRelease=0
SMOKE RESULT: PASS        (exit 0，downcalls=49)
```

`bufferSize=16379` = 16384 块大小减去 5 字节块前缀，与 `LocalBufferFile` 语义一致。

## 3. 验收中抓到的真缺陷（已修，`90f4c4e417`）

**FFM 数据面被当成可选**：Java 首版给 `createBuffer` 造了"两段式探测"（先送 `data=NULL, len=0` 问大小），而冻结契约（`ghidra_native_db.h:267-280`、`ffi_bmgr.rs:392-472`）要求 `data != NULL` 且 `data_len == gn_bmgr_get_buffer_size()`，否则 `"null out pointer"` / `"Bad buffer size"`。冒烟直接暴露：

```
java.io.IOException: gn_bmgr_create_buffer: null out pointer
    at NativeBufferMgrBackend.createBufferPass(NativeBufferMgrBackend.java:986)  (:674 调用)
```

修法（只改 Java）：单次调用、数据面由 `getBufferSize(bm)` 决定；`dst == null` 抛 `IllegalArgumentException("dst is null: gn_bmgr_get_buffer needs a caller-supplied N-byte plane")`；长度不符抛 `"Bad buffer size: X, expected N"`；`release_buffer` 即使 empty 也给满尺寸零块（native 同样校验长度）；`getStatusInfo` 改为真正的两段式（NULL/cap=0 探 `out_len`，含 NUL，再按精确容量取、解码 `out_len-1`）。

教训：**跨语言 ABI 的"可选指针"必须由头文件写明；两侧并行实现时，第一件事是用真 DLL 跑冒烟，而不是等接线后靠集成测试发现。**

## 4. 遗留（带进 S2/S3）

1. `save` / `save_as` 是 stub → S3 必须落地，否则 `BufferMgr.save` 无法切 native。
2. pre-cache 未移植（`enablePreCache()` 在非版本本地项目里不会起线程；S4 决定是否抛 `UnsupportedOperationException`）。
3. `NativeBufferMgrBackend` 的 41 个 public 方法还没有生产调用者（S2 才有）。
4. 冒烟只覆盖单线程；`BufferMgr` 的 `synchronized` 语义（Java 侧 `synchronized(this)`）需在 S2 决定是保留 Java 锁还是下沉到 Rust。