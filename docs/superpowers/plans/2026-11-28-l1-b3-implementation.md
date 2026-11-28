# L1 B3 Native VersionFile Read-Side Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 按 DA55 与 `l1-b3-design.md` 完成 ProgramDB L1 B3，使 native managed 在打开共享库旧版本与 checkout 合并时，由 Rust 读取 `.ver.N.gbf` 并复刻 Java `VersionFileHandler` 的全部读语义。

**Architecture:** Rust 新增 `version_file.rs`（格式解析 + 多版本 Handler）与 `ffi_version.rs`（`gn_version_handler_*`）；Java 新增 `VersionHandler` 接口、`NativeVersionBackend`、`NativeVersionFileHandler`、`VersionHandlers` 工厂，`LocalManagedBufferFile` 两处接线；写侧 `VersionFile` 与 Java 回退实现保留。

**Tech Stack:** Rust、C ABI、Java 25 FFM、Gradle/JUnit、Ghidra headless、PowerShell、compare-db.ps1。

**Spec:** `docs/programdb/design/l1-b3-design.md`；`docs/programdb/decision-log.md` DA55；`docs/programdb/design/l1-design.md` §2.2。

## Global Constraints

- 实施 worktree：`D:\prog\github\ghidra-l1b3`，分支 `l1/b3`，起点 `271a84c37f`；主仓库产品代码零改动。
- 协调者只写文档、派发、核验、决策；产品代码由 subagent 落地。
- 复用 `ghidra.db.nativeBufferMgr.enabled` 与 `ghidra.db.nativeManaged.enabled` 双开关，均默认 false；不新增 B3 开关。
- `.ver.N.gbf` 格式与 Java 写侧不改；Rust 只读。
- 逐字保留 `~VF.` 前缀、magic `0x382D3435`、四条损坏文案；不得新增包装异常。
- 参数枚举序由 Java 用两层 `Hashtable` 重建；Rust 只返回首文件存储顺序参数（含 `~VF.*`）。
- native 选中后打开/读取失败即抛出；只有后端不可用（开关/DLL/构建号）在选型时回退 Java。
- 同时最多打开一个版本文件；构造失败必须关闭/dispose；`close` 保持不抛检查异常。
- 只读，不设性能门禁、不设 G6、不新增产品 WARN；测试用 `impl()`/`nativeCalls()` 观测。
- 实现 subagent 串行派发；每个任务必须独立 reviewer 检查 spec compliance 与 code quality。
- `$GRADLE` = `C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat`；Rust 命令在 `native/ghidra-native` 执行。
- 构建：`$GRADLE --configure-on-demand :ghidra-native:cargoBuild :DB:jar`；若 `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties` 缺失，从 `native/ghidra-native/build/generated-resources/` 复制；测试用 `-x :DB:processResources`；不得提交构建产物。

## Baseline

- 分支起点 `271a84c37f`（含 B1/B2 与 DA55 文档）。
- Rust `cargo test --lib`：192 passed / 0 failed。
- DB 双模式基线：五类 41/41；`VersionedLocalBufferFileTest` 现有 8 项（含 `testOldVersionOpen` 与 4 个 `updateFrom` 场景）。
- 参考实现：B2 `NativeRecoveryBackend` 的 DLL/构建号/双开关/FFM/句柄模式；`VersionFileHandler` 与 `VersionFile` 为唯一语义来源。

## Review Focus

- 参数枚举序：两层 `Hashtable` 重建后必须与 Java `getOldParameterNames()` 顺序逐项一致；Task 3 用碰撞参数 fixture 验证。
- 多块 map/free 链：恰好满块与跨块边界；Task 1 用 1024/4096 buffer size fixture 验证，禁止 off-by-one 与死循环。
- 链 fileID 校验：中间链错与最终 target 不符必须报 `Incorrect version file - wrong file ID`；Task 1/2 覆盖。
- free 命中与 map 未命中：`id=-1/empty` vs null 语义；Task 1/3 覆盖，防止旧版本读到新块。
- native 失败不静默回退与句柄泄漏：损坏/缺失文件抛逐字错误，close/构造失败后句柄归零；Task 3/4 覆盖。

---
### Task 1: Rust VersionFile 读格式与 Handler 核心

**Files:**
- Create: `native/ghidra-native/src/db/version_file.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`
- Test: `native/ghidra-native/src/db/version_file.rs`（`#[cfg(test)] mod tests`）

**Interfaces:**
- Consumes: `db::bfile::BufferFile`（`create/open/get_buffer/param_names/get_param/set_param/set_free_indexes/set_file_id/close`）、`GbfError`。
- Produces:
  - `pub const VF_MAGIC: i32 = 0x382D_3435;`
  - `pub struct VersionMeta { buffer_size: i32, original_count: i32, original_file_id: i64, target_file_id: i64, map: Vec<(i32,i32)>, free_indexes: Vec<i32>, params: Vec<(String,i32)> }`
  - `pub enum VersionError { Io(String), FileNotFound(PathBuf), BadBufferSize(String), CorruptFile, BadBufferMap, BadFreeList, WrongFileId, NoSuchElement(String), Closed }`
  - `pub enum OldBuffer { Missing, Empty, Found { id: i32, size: i32 } }`
  - `pub struct VersionHandler`；`open(paths: &[PathBuf], target_file_id: i64, target_ver: i32, orig_ver: i32) -> Result<VersionHandler, VersionError>`、`original_file_id`、`original_buffer_count`、`free_indexes`、`old_parameter_names`、`old_parameter`、`get_old_buffer(index, data: Option<&mut [u8]>)`、`forward_mod_map`、`close`。

- [ ] **Step 1: 写失败测试（fixture + 断言）**

在 `version_file.rs` 写测试 helper `write_vf`：用 `BufferFile::create(path, buffer_size)` 写一个合法版本文件，参数顺序固定为
`~VF.VersionFile`、`~VF.OriginalIdHi`、`~VF.OriginalIdLow`、`~VF.OrigBufCnt`、`~VF.MapIndex`、`~VF.FreeListIndex`、`~VF.FreeListSize`、`~VF.TargetIdHi`、`~VF.TargetIdLow`，再追加业务参数；map 块偏移 0 写 next、偏移 4 写 8 字节对；free 块偏移 0 写 next、偏移 4 写 4 字节项；末尾 `-1` 终止。

必须存在的测试与断言：

```rust
#[test]
fn metadata_and_params_roundtrip() {
    // 单文件：original_count=10, map=[(3,2),(7,4)], free=[1,9], params=[("Alpha",11),("Beta",22)]
    let h = VersionHandler::open(&[vf], target_id, 2, 1).unwrap();
    assert_eq!(h.original_buffer_count(), 10);
    assert_eq!(h.original_file_id(), orig_id);
    assert_eq!(h.free_indexes(), vec![1, 9]);
    let names = h.old_parameter_names(); // 存储序，含 ~VF.*（Java 负责过滤/重建 Hashtable 序）
    assert_eq!(names.last().map(String::as_str), Some("Beta"));
    assert!(names.contains(&"~VF.VersionFile".to_string()));
    assert_eq!(h.old_parameter("Alpha"), Some(11));
}

#[test]
fn earliest_version_wins_and_chain_ids() {
    // 两个文件都映射 index 5；首个文件的 owner 必须胜出
    let h = VersionHandler::open(&[vf1, vf2], target_id, 3, 1).unwrap();
    assert_eq!(h.get_old_buffer(5, None).unwrap(), OldBuffer::Found { id: 2, size: 1024 });
}
```

其余测试（同样必须存在）：
- `single_block_map_and_free`：map/free 都在单块内，`get_old_buffer` 命中、free 命中 `Empty`、未命中 `Missing`。
- `map_chain_multiple_blocks`：buffer_size=1024、600 个 map 项（>127/块），验证 3+ 块与终止；`forward_mod_map` 长度/位图正确。
- `free_chain_multiple_blocks`：buffer_size=1024、1200 个 free 项（>255/块），验证 2+ 块、升序、精确 size。
- `forward_mod_map_bits`：original_count=10，末字节高 6 位为 1；index ≥ count 的 owner 不置位；`original_count%8==0` 时不置高位。
- `corrupt_cases`：缺 magic、map 空块、free 空块、free size 多/少、链中 fileID 不符、最终 target 不符，分别断言 `CorruptFile/BadBufferMap/BadFreeList/WrongFileId`。
- `lifecycle`：`close` 后再用返回 `Closed`；重复 close 幂等。
- `missing_path`：返回 `FileNotFound`。

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test --lib db::version_file`
Expected: 编译失败（`version_file` 模块/类型不存在），证明测试先行。

- [ ] **Step 3: 实现解析与 Handler**

- `VersionMeta::read(path)`：只读 `BufferFile::open(path,true)`；校验 magic 参数等于 `VF_MAGIC`；读取 5 个 ID/count 参数；按 §4.1/§4.2 走 map/free 链（大端 int32、`> buffer_size-8/4` 换块、终止 `-1`、空块即对应损坏）；`param_names()` 取存储顺序并逐个 `get_param` 记录值；关闭文件。
- `VersionHandler::open`：校验 `count == target_ver-orig_ver` 且 `target_ver>orig_ver`；逐文件解析；`i>0` 校验 `prev.target_file_id == meta.original_file_id`；最后校验 `meta.target_file_id == target_file_id`；owner 用 `HashMap::entry(index).or_insert(i)` 实现最早优先；首文件驱动 id/count/free/params；最后重新打开最后一个文件（最多一个句柄）。
- `get_old_buffer`：`data=None` 只返回元数据；`Some(buf)` 时校验 `buf.len()==owner.buffer_size`，切换 owner 文件并 `get_buffer(vf_index, buf)`，返回 `Found{id,size}`；free 命中返回 `Empty`（不读文件）；否则 `Missing`。
- `forward_mod_map`：按 design §5.3。
- 错误文案常量：`Corrupt version file`、`Version file is corrupt - bad buffer map`、`Version file is corrupt - bad free list`、`Incorrect version file - wrong file ID`。

- [ ] **Step 4: 运行 focused 测试**

Run: `cargo test --lib db::version_file`
Expected: 全部通过，0 failed。

- [ ] **Step 5: 运行 Rust 全量**

Run: `cargo test --lib`
Expected: 192 基线 + 新增全部通过，0 failed。

- [ ] **Step 6: Commit**

```bash
git add native/ghidra-native/src/db/version_file.rs native/ghidra-native/src/db/mod.rs
git commit -m "feat(programdb): add Rust version file read core"
```

### Task 2: `gn_version_handler_*` C ABI

**Files:**
- Create: `native/ghidra-native/src/db/ffi_version.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`
- Modify: `native/ghidra-native/include/ghidra_native_db.h`
- Test: `native/ghidra-native/src/db/ffi_version.rs`（`#[cfg(test)] mod tests`）

**Interfaces:**
- Consumes: Task 1 `VersionHandler`、`VersionError`、`OldBuffer`、`VF_MAGIC`；现有 `ffi_body!`、`with_*` 句柄表、`set_err`、`cpath`、`require_out`、`gn_last_error`。
- Produces（C 原型，逐字）：

```c
int32_t gn_version_handler_open(uint64_t *out_handle, const char *const *paths,
                                uint32_t count, int64_t target_file_id,
                                int32_t target_ver, int32_t orig_ver);
int32_t gn_version_handler_get_original_file_id(uint64_t handle, int64_t *out);
int32_t gn_version_handler_get_original_buffer_count(uint64_t handle, int32_t *out);
int32_t gn_version_handler_get_free_indexes(uint64_t handle, int32_t *buf,
                                            uint32_t cap, uint32_t *out_len);
int32_t gn_version_handler_get_old_parameter_names(uint64_t handle, char *buf,
                                                   uint32_t cap, uint32_t *out_bytes,
                                                   uint32_t *out_count);
int32_t gn_version_handler_get_old_parameter(uint64_t handle, const char *name_utf8,
                                             int32_t *out);
int32_t gn_version_handler_get_old_buffer(uint64_t handle, int32_t index,
                                          uint8_t *data, uint32_t cap,
                                          uint32_t *out_size, int32_t *out_id,
                                          int32_t *out_empty);
int32_t gn_version_handler_get_forward_mod_map(uint64_t handle, uint8_t *buf,
                                               uint32_t cap, uint32_t *out_len);
int32_t gn_version_handler_close(uint64_t handle);
int32_t gn_version_handler_dispose(uint64_t handle);
```

- [ ] **Step 1: 写失败测试**

在 `ffi_version.rs` 测试中复用 Task 1 的 `write_vf`（改为 `pub(crate)` 或复制 helper），断言：
- `open` 成功返回非零 handle；`get_original_*` 与 Task 1 元数据一致。
- `get_free_indexes`、`get_old_parameter_names`、`get_forward_mod_map` 两阶段：`buf=NULL` 时只回长度/count，第二次调用写入内容。
- `get_old_buffer` 两阶段：`data=NULL` 回 `size/id/empty`；第二次调用写入 payload；free 命中 `empty=1,id=-1`；未命中返回 `GN_E_NO_SUCH_ELEMENT`。
- `get_old_parameter("missing")` 返回 `GN_E_NO_SUCH_ELEMENT`。
- 损坏文件：返回 `GN_E_IO`，`gn_last_error()` 文案逐字等于 §8.6 四条之一。
- 缺失文件：`GN_E_FILE_NOT_FOUND`。
- `count` 与 `target_ver-orig_ver` 不符或 `paths=NULL`：`GN_E_ILLEGAL_ARG`。
- `close` 后再调用 `GN_E_CLOSED`；`dispose` 后 `GN_E_BAD_HANDLE`；重复 close/dispose 幂等。

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test --lib db::ffi_version`
Expected: 编译失败（导出/模块不存在）。

- [ ] **Step 3: 实现 ABI 与 header**

- 句柄表沿用 `ffi_recovery` 的世代号模式；每个句柄持有 `Mutex<VersionHandler>`。
- `open`：把 `paths` 指针数组逐个 `cpath` 转 `PathBuf`；调用 `VersionHandler::open`；错误映射见下。
- `get_old_buffer`：先以 `None` 取元数据，`data==NULL || cap<size` 时只写 out 并返回 `GN_OK`；否则 `Some(&mut data[..size])` 读取。
- 两阶段打包字符串沿用 `gn_recovery_get_user_params` 的 NUL 拼接约定。
- 错误映射：`FileNotFound→GN_E_FILE_NOT_FOUND`；`CorruptFile/BadBufferMap/BadFreeList/WrongFileId→GN_E_IO` + 逐字 `last_error`；`BadBufferSize→GN_E_ILLEGAL_ARG "Bad buffer size"`；`NoSuchElement→GN_E_NO_SUCH_ELEMENT`；`Closed→GN_E_CLOSED`；其余 `GN_E_INTERNAL`。
- header 新增本节原型与注释（两阶段、UTF-8、无 Rust 分配、closed/disposed 语义）。

- [ ] **Step 4: 运行 Rust 全量与 release build**

Run: `cargo test --lib`
Run: `cargo build --release`
Expected: 全部通过；header 导出与 `#[no_mangle]` 一一对应。

- [ ] **Step 5: Commit**

```bash
git add native/ghidra-native/src/db/ffi_version.rs native/ghidra-native/src/db/mod.rs native/ghidra-native/include/ghidra_native_db.h
git commit -m "feat(programdb): add version handler ABI"
```

### Task 3: Java 选型门面、Native Backend 与 LocalManagedBufferFile 接线

**Files:**
- Create: `Ghidra/Framework/DB/src/main/java/db/buffers/VersionHandler.java`
- Create: `Ghidra/Framework/DB/src/main/java/db/buffers/VersionHandlers.java`
- Create: `Ghidra/Framework/DB/src/main/java/db/buffers/NativeVersionBackend.java`
- Create: `Ghidra/Framework/DB/src/main/java/db/buffers/NativeVersionFileHandler.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/VersionFileHandler.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/LocalManagedBufferFile.java`
- Create: `Ghidra/Framework/DB/src/test/java/db/buffers/VersionFileNativeTest.java`

**Interfaces:**
- Consumes: Task 2 `gn_version_handler_*`；`BufferFileManager.getVersionFile(int)`；现有 `VersionFileHandler`/`VersionFile`。
- Produces:
  - `interface VersionHandler`：`long getOriginalFileID()`、`int getOriginalBufferCount()`、`int[] getFreeIndexList()`、`String[] getOldParameterNames()`、`int getOldParameter(String)`、`DataBuffer getOldBuffer(DataBuffer, int) throws IOException`、`byte[] getForwardModMapData()`、`void close()`、`String impl()`、`long nativeCalls()`。
  - `VersionHandlers.open(BufferFileManager bfMgr, long targetFileId, int targetVer, int origVer) throws IOException`。
  - `VersionFileHandler implements VersionHandler`（方法可见性放宽，行为不变；`impl()` 返回 `"JAVA"`、`nativeCalls()` 返回 0）。
  - `NativeVersionFileHandler`：`impl()` 返回 `"NATIVE"`；参数序按 §8.5 重建。

- [ ] **Step 1: 写失败测试（`VersionFileNativeTest`）**

测试内自建 `TestMgr implements BufferFileManager`（`getVersionFile(v)` 指向临时 `ver.<v>.gbf`，`getCurrentVersion()` 返回链尾），并用真实 Java 写路径生成 fixture：`LocalBufferFile` 原始/目标文件 → `new VersionFile(original, target, vfile)` → `putOldBuffer` → `close()`；至少生成 3 个版本，含多块 map/free 与 1 个 `~VF.` 冲突参数组。

必须存在的测试：
- `testMetadataMatchesJava`：`impl()` 按属性为 `NATIVE`/`JAVA`；fileID/count/free list 与 `new VersionFileHandler(...)` 完全一致；native 时 `nativeCalls()>0`。
- `testOldBuffersMatchJava`：遍历 `-1..count+2`，map 命中/free 命中/未命中三类的 `DataBuffer.id/empty/data` 与 Java handler 逐字节一致。
- `testParameterOrderMatchesJava`：构造键哈希碰撞的参数集（如 `"Aa"`/`"BB"`），`Arrays.equals(native.getOldParameterNames(), java.getOldParameterNames())`，且值一致。
- `testForwardModMapMatchesJava`：`Arrays.equals`，含末字节高位与越界 index。
- `testCorruptMessagesMatchJava`：四类损坏分别断言异常类型与 `getMessage()` 逐字等于 Java handler。
- `testMissingVersionFile`：断言 `FileNotFoundException`。
- `testImplMatchesSwitches`：按当前系统属性断言 `impl()`（双开→`NATIVE`，否则→`JAVA`）；仅双属性 unset 时额外断言 `nativeCalls()==0`（用 `Assume` 区分模式）。
- `testCloseIsIdempotent`：两次 `close()` 不抛；native 后端打开句柄计数归零。
- `testNativeOpenFailureDoesNotFallBack`：native 模式（`Assume`）下打开损坏文件，断言抛出逐字文案、`NativeVersionBackend.nativeOpenAttempts()>0`，且没有 Java handler 被构造。

- [ ] **Step 2: 运行测试确认失败**

Run: `$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :DB:test --tests db.buffers.VersionFileNativeTest --rerun-tasks -x :DB:processResources`
Expected: 编译失败（门面/backend 不存在）。

- [ ] **Step 3: 实现 Java 门面与接线**

- `NativeVersionBackend`：仿 `NativeRecoveryBackend` 的 DLL/构建号/双开关/FFM/Arena/`lastError`；维护 `openHandles` 计数供测试；`tryLoad()` 失败返回 null。
- `NativeVersionFileHandler`：构造时缓存 id/count/free/参数存储序；用 `Hashtable` 按 §8.5 生成 `getOldParameterNames()`；`getOldBuffer` 两阶段，`buf.data` 为 null 时按 `size` 分配，非 null 且长度不符抛 `IllegalArgumentException("Bad buffer size")`；free 命中设置 `id=-1/empty=true/dirty=false`；未命中返回 null；`close` 尽力释放且不抛检查异常。
- `VersionHandlers.open`：双属性 true 且 `tryLoad()!=null` 时收集 `bfMgr.getVersionFile(v)`（`v=origVer..targetVer-1`），任一为 null 走 Java；native 打开失败直接抛出；否则 Java。
- `VersionFileHandler` 实现接口并放宽上述方法为 `public`；行为不变。
- `LocalManagedBufferFile`：字段改 `VersionHandler`；`:225` 与 `:538` 改走 `VersionHandlers.open`；旧版本构造器在设置 id/count/free/参数失败时关闭 handler 再抛出。

- [ ] **Step 4: 运行 focused 与双模式回归**

Run（native on）: `$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :DB:test --tests db.buffers.VersionFileNativeTest --tests db.buffers.VersionedLocalBufferFileTest --rerun-tasks -x :DB:processResources`
Run（native off）: `$GRADLE --configure-on-demand :DB:test --tests db.buffers.VersionFileNativeTest --tests db.buffers.VersionedLocalBufferFileTest --rerun-tasks -x :DB:processResources`
Expected: 两模式全绿、0 skip；前者 `VersionFileNativeTest` 断言 NATIVE，后者断言 JAVA；`VersionedLocalBufferFileTest` 两模式结果一致。

- [ ] **Step 5: Commit**

```bash
git add Ghidra/Framework/DB/src/main/java/db/buffers/VersionHandler.java Ghidra/Framework/DB/src/main/java/db/buffers/VersionHandlers.java Ghidra/Framework/DB/src/main/java/db/buffers/NativeVersionBackend.java Ghidra/Framework/DB/src/main/java/db/buffers/NativeVersionFileHandler.java Ghidra/Framework/DB/src/main/java/db/buffers/VersionFileHandler.java Ghidra/Framework/DB/src/main/java/db/buffers/LocalManagedBufferFile.java Ghidra/Framework/DB/src/test/java/db/buffers/VersionFileNativeTest.java
git commit -m "feat(programdb): add native version handler facade"
```

### Task 4: 真实版本库/merge 门禁、ProgramDB 语义验收与文档

**Files:**
- Create: `Ghidra/Framework/FileSystem/src/test/java/ghidra/framework/store/db/VersionedDatabaseVersionFileTest.java`
- Create: `docs/programdb/tools/B3VersionedProgramDriver.java`
- Create: `docs/programdb/tools/run-b3-gate.ps1`
- Create: `docs/programdb/L1-B3-ACCEPTANCE.md`
- Modify: `docs/programdb/decision-log.md`
- Modify: `docs/programdb/design/l1-b3-design.md`
- Modify: `docs/programdb/design/l1-design.md`

**Interfaces:**
- Consumes: Task 3 `VersionHandlers.open`、`NativeVersionFileHandler.impl()/nativeCalls()`；`VersionedDatabase`、`PrivateDatabase`、`LocalManagedBufferFile`、`DBHandle`、`ProgramDB`、`ExportStateScript`、`compare-db.ps1`。
- Produces:
  - FileSystem 测试 `VersionedDatabaseVersionFileTest`：本地 `VersionedDatabase` 旧版本打开 + `PrivateDatabase`/`updateFrom` merge，native on/off 同一断言。
  - Driver 日志标记：`B3_BUILD store=<dir> versions=<n>`、`B3_EXPORT version=<v> functions=<n> decompiled=<n>`、`B3_IMPL impl=NATIVE|JAVA calls=<n>`、`B3_RESULT PASS`。
  - `run-b3-gate.ps1`：构建/导出/compare/负向/证据，`gate-summary.txt`。

- [ ] **Step 1: 写 FileSystem 版本库失败测试**

`VersionedDatabaseVersionFileTest`（`ghidra.framework.store.db` 包）：
- `TestListener implements VersionedDBListener`：可变的 `checkoutVersion` 初值 1；`getCheckoutVersion(id)` 返回当前值；`versionCreated` 计数、返回 true，并把 `checkoutVersion` 更新为 `version`（下一次 checkout 基于最新版本）；其余空实现。
- 构造版本库：临时 `LocalBufferFile`（1024，40 个 buffer，参数 `A/B/C`，free `[3,7]`）→ `new VersionedDatabase(dbDir, src, listener, 0, "v1", TaskMonitor.DUMMY)`。
- 产出 v2/v3：`db.openBufferFileForUpdate(0)` → `getSaveFile` → 写 index 2/15 → `saveCompleted(true)` → close；断言 `listener.versions == 2/3`。
- `testOldVersionOpen`：`db.openBufferFile(1,-1)`/`(2,-1)` 逐 index 比较 `id/empty/data` 与预期内容；参数/free/count 一致。
- `testMergeBlocks`：`oldV1 = db.openBufferFile(1,-1)` → `new PrivateDatabase(destDir, oldV1, false, monitor)` → `dest.openBufferFileForUpdate()` 写 index 5 → `updateFrom(db.openBufferFile(3,-1), 1, monitor)` → close；逐 index 断言合并结果（本地位与源版本位并集）。
- 断言 handler 路径：旧版本打开时 `LocalManagedBufferFile` 内部 handler `impl()` 与系统属性一致（反射或包内 getter），native on 时 `nativeCalls()>0`。

- [ ] **Step 2: 运行测试确认失败**

Run（native on）: `$GRADLE --configure-on-demand -I docs/programdb/tools/native-managed.init.gradle :FileSystem:test --tests ghidra.framework.store.db.VersionedDatabaseVersionFileTest --rerun-tasks -x :DB:processResources`
Run（native off）: 同上去掉 `-I`。
Expected: native on 失败/不编译，证明真实版本库路径尚未走通。

- [ ] **Step 3: 实现 FileSystem 测试并转绿**

按 Step 1 断言实现；merge 的预期结果用「本地位 ∪ 源版本位」计算，不依赖另一 JVM 模式。native on/off 使用同一断言与同一 fixture。

- [ ] **Step 4: 实现 ProgramDB 语义 driver 与 runner**

`B3VersionedProgramDriver.java`（test-only GhidraScript）：
- `-mode build`：打开 `WinHelloCPP.exe`（沿用 B2 driver 的打开方式），反射取 `getDBHandle`，`saveAs(new LocalBufferFile(dbFile, bufferSize), false, monitor)`；用 `VersionedDatabase` + 测试 `VersionedDBListener`（`getCheckoutVersion(0)=1`、`versionCreated` 计数返回 true）建 v1；再 `openBufferFileForUpdate(0)` → `getSaveFile` → 写固定 index → `saveCompleted(true)` 建 v2；打印 `B3_BUILD store=... versions=2`。
- `-mode export -version 1 -jsonOut <path>`：`db.openBufferFile(1,-1)` → `new DBHandle(bf)` → `new ProgramDB(dbh, OpenMode.READ_ONLY, monitor, this)`；复用 `ExportStateScript` 的 JSON schema 导出 functions/decompiled/truncatedSections；打印 `B3_EXPORT ...` 与 `B3_IMPL impl=... calls=...`。
- `-mode defaults`：fresh JVM 双属性 unset，断言 `impl=JAVA`、`calls=0`、打印 `B3_DEFAULTS`。
- `-mode probe-one`：仅一个属性 true，断言 JAVA。

`run-b3-gate.ps1`：
- 复用 B2 runner 的 worktree `DB.jar`/DLL overlay、backup/restore 与 runId 作用域；不得改主仓库产品文件。
- 步骤：build store（native off，保证 golden 与候选同一磁盘输入）→ export golden（off）→ export candidate（native on，fresh JVM）→ `compare-db.ps1` 断言 `RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、decompiled exact 等于 golden `expected-count.txt`、无截断 section → defaults/only-one 探针 → corrupt 负向（改坏 `ver.1.gbf` magic，断言逐字 `Corrupt version file` 且仍 `impl=NATIVE`）→ 写 `gate-summary.txt`（`B3 gate PASS; production defaults remain off`）。
- 证据入 `docs/programdb/evidence/l1-b3/`；工程/临时副本用 `.gitignore` 排除。
- `-SelfTestOnly`：先跑一次 on/off 导出对拍；再注入损坏 `ver.1.gbf`，断言 runner 因逐字文案/compare 失败而 RED，随后还原 fixture 并重跑 GREEN；driver/脚本哈希在结束后核对。

- [ ] **Step 5: 运行全部 B3 与回归门禁**

Run: `cargo test --lib`
Run（native on/off）: `VersionFileNativeTest`、`VersionedLocalBufferFileTest`、B1/B2 五类 41/41、`VersionedDatabaseVersionFileTest`
Run: `docs/programdb/tools/run-b3-gate.ps1`（`-SelfTestOnly` 与全量各一次）
Expected: Rust 全绿；DB/FileSystem 两模式全绿 0 skip；gate `EXIT=0`、8/8、exact、默认关闭；主仓库运行时按 backup 逐字节还原。

- [ ] **Step 6: 写验收文档、DA 与提交**

- `L1-B3-ACCEPTANCE.md`：环境/hash、Rust/Java 计数、旧版本打开、merge block 对拍、ProgramDB 语义、默认值/负向、边界（Windows 共享模式、极端损坏、本地样本）。
- `decision-log.md` 记 **DA56**（依据/决定/证据/状态），`l1-b3-design.md` 状态改「已实现并通过验收（DA56）」，`l1-design.md` 状态与 checklist 更新。
- Commit：

```bash
git add Ghidra/Framework/FileSystem/src/test/java/ghidra/framework/store/db/VersionedDatabaseVersionFileTest.java docs/programdb/tools/B3VersionedProgramDriver.java docs/programdb/tools/run-b3-gate.ps1 docs/programdb/L1-B3-ACCEPTANCE.md docs/programdb/decision-log.md docs/programdb/design/l1-b3-design.md docs/programdb/design/l1-design.md docs/programdb/evidence/l1-b3/
git commit -m "docs(programdb): record L1 B3 acceptance"
```

---

## Self-Review

- Spec coverage：§1 边界→Global Constraints/Task 3；§4 格式→Task 1；§5 Rust API→Task 1；§6 ABI→Task 2；§6.3/§7 Java→Task 3；§8 quirk→Task 1/3 fixture；§9.1→Task 1；§9.2→Task 3；§9.3→Task 3 Step 4；§9.4/§9.5→Task 4；§9.6→Task 4 Step 4；§9.7→Task 4 Step 5/6；§10 边界→验收文档。
- 类型一致性：`VersionHandler` 方法名与 `VersionFileHandler`/`NativeVersionFileHandler` 一致；`get_old_buffer` 的 `size` 与 FFI `out_size`、Java 分配一致；`VersionError` 与错误映射表一致。
- Review Focus 的 5 项均已在 Task 1/2/3/4 指定测试。
- 未覆盖：Windows 共享模式差异仅记录，不做测试；极端损坏（负 free size）不做异常类型全覆盖。