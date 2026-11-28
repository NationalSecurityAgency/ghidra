# L1 B3 详细设计：native 版本文件读侧

日期：2026-11-28（Asia/Tokyo）
状态：**已实现并通过验收（DA56）**
依据：`l1-design.md` §2.2（DA51）、DA54、`l1-b1-design.md`、`l1-b2-design.md`。

## 1. 意图与边界

### 1.1 背景（B3 为什么存在）

B1 让程序库主 `BufferMgr` 的 change-map 走 native，B2 让崩溃恢复走 native。但“打开共享库的历史版本”和“checkout 合并”仍由 Java 读 `.ver.N.gbf`：

- `VersionedDatabase.openBufferFile(version < current)` → `new LocalManagedBufferFile(bfMgr, version, minChangeDataVer)` → `new VersionFileHandler(...)`（`LocalManagedBufferFile.java:225`）。
- merge：`PrivateDatabase.updateCheckoutCopy` → `LocalManagedBufferFile.updateFrom` → `source.getForwardModMapData(oldVersion)` → 临时 `VersionFileHandler`（`LocalManagedBufferFile.java:534-543`）。

关键事实：**只有 `VersionedDatabase` 会创建/读取 `.ver.N.gbf`**。普通本地非共享工程的 `DBBufferFileManager.getVersionFile()` 返回 `null`（`Database.java:429`），不会触发 B3。因此 B3 的用户可见收益集中在共享工程/签出库的历史版本与合并。

### 1.2 目标

1. Rust 实现 `VersionFile` 读格式与 `VersionFileHandler` 的完整读语义：多版本链、fileID 校验、最早版本优先、free list/参数/原始计数、`getOldBuffer`、forward mod map。
2. Java 侧只保留门面与写侧 `VersionFile`；相邻 API、异常类型与文案不变。
3. 同一双开关（`ghidra.db.nativeBufferMgr.enabled` + `ghidra.db.nativeManaged.enabled`，默认 false）下，native 与 Java 读结果语义等价、可字节对拍。
4. 门禁：旧版本打开做真实 ProgramDB 语义对拍；merge 做 block 级对拍；默认关闭与回退可验证。

### 1.3 非目标

- 不迁 `VersionFile` 写侧（`new VersionFile(originalBf, targetBf, vfile)`、`putOldBuffer`、close 更新 map、target ID 写入）；`.ver.N.gbf` 格式不变。
- 不迁 `VersionFileHandler.getReverseModMapData()`：全仓无调用（死代码），不实现。
- 不迁版本文件的创建/删除/枚举（`VersionedDatabase.versionCreated/deleteMinimumVersion`、`Database` 版本列表）。
- 不迁 change data 文件（`change.N.gbf`）、`getInputBlockStream` 的 change-map 流。
- 不改本地非共享工程的历史浏览（不经 `VersionFileHandler`）。
- 不设性能门禁；G6 仍不在 B3。

## 2. 方案选择

### 方案 A：VersionFileHandler 整体迁 Rust（采纳）

- Rust 新增 `version_file.rs`：解析单个 `.ver.N.gbf`、维护多文件链、owner 映射、free list、参数、mod map、旧 buffer 读取。
- FFI 新增 `gn_version_handler_*` 一组句柄式导出；Rust 不分配，沿用两阶段 buffer 约定。
- Java 新增 `VersionHandler` 接口、`NativeVersionFileHandler`；现有 `VersionFileHandler` 作为 Java 回退实现保留。`LocalManagedBufferFile` 通过静态工厂选择实现。
- 优点：读侧整体 native 化；Java 只剩生命周期与参数顺序重建；调用面小（打开 1 次 + 每个旧 buffer 1 次）。
- 代价：Java 侧需按原有两层 `Hashtable` 语义重建参数顺序（Rust 只给存储顺序，见 §8.5），并保持“同时最多打开一个版本文件”的文件句柄行为。

### 方案 B：仅单文件 VersionFile 迁 Rust（不采纳）

Java 保留 `VersionFileHandler` 链逻辑，Rust 只解析单个文件。Rust 少约 100 行，但 Handler 读侧仍留 Java，B3 名不副实，后续还要再迁一次。

### 方案 C：仅元数据解析迁 Rust（不采纳）

只迁 map/free/参数解析，buffer 仍由 Java `LocalBufferFile` 读。达不到“读侧整体 native 化”，也无法做单次调用的字节对拍，直接排除。

## 3. 硬约束

1. 复用现有双开关，不新增 B3 开关；二者默认 false，任一关闭即走 Java。
2. `.ver.N.gbf` 磁盘格式与 Java 写侧不改；Rust 只读。native 不得升级格式。
3. Java 公开/包内 API、异常类型与文案保持兼容；四个损坏文案逐字保留（§8.6）。
4. 参数落盘/枚举序不交给 Rust 自行推导：Rust 返回第一版本文件的**存储顺序**参数，Java 按现有两层 `Hashtable` 语义重建枚举序（§8.5）。
5. native 一旦选中，打开/读取失败即抛出（不静默回退 Java）；只有“后端不可用”（开关关、DLL/构建号缺失）在选型时回退 Java。
6. 同时最多打开一个版本文件，语义对齐 `VersionFileHandler.getVersionFile()`；`close` 释放句柄，构造失败必须 dispose。
7. 只读操作，不产生恢复/事务语义；不引入 WARN 噪音，测试用 `impl()`/`nativeCalls()` 观测。
8. 索引、free list、buffer id、空 buffer 语义逐项对齐 Java；越界与损坏走既有异常文案，不新增产品异常类型。

## 4. 磁盘格式（`.ver.N.gbf`）

版本文件本身是标准 `.gbf`（`LocalBufferFile`）：

- 头部：buffer size、buffer count、free list、用户参数（参数名 UTF-8、值 int32）。
- 块：1KB..4KB payload + 块前缀（flags、stored buffer id）；空块 flags 标记、id 读为 -1。
- 链内整数均按 `DataBuffer.putInt/getInt` 的**大端 int32** 读写；`nextIndex`、origIndex、vfIndex、free 项、`~VF.*` 参数值同序。
- 版本文件参数键（逐字）：
  - `~VF.VersionFile` = `0x382D3435`
  - `~VF.OriginalIdHi` / `~VF.OriginalIdLow`
  - `~VF.TargetIdHi` / `~VF.TargetIdLow`
  - `~VF.OrigBufCnt`
  - `~VF.MapIndex`
  - `~VF.FreeListIndex`
  - `~VF.FreeListSize`
- 参数键前缀 `~VF.` 仅版本文件内部使用；`getOldParameterNames` 枚举后过滤该前缀。

### 4.1 buffer map 链

- 链头由 `~VF.MapIndex` 给出；每块偏移 0 存 `nextIndex`，偏移 4 起存 `(origIndex, vfIndex)` 8 字节对。
- 终止项：`origIndex < 0`；块切换条件：`nextEntryOffset > bufferSize - 8`，切换前先读 `nextIndex`。
- 空块 → `"Version file is corrupt - bad buffer map"`；`nextIndex` 越界由底层 `.gbf` 读取按既有 EOF/索引错误抛出，不伪装成 bad map。
- 读取结果写入 `origIndex -> vfIndex` 映射；重复 origIndex 后写覆盖（Java `Hashtable.put` 语义）。

### 4.2 free list 链

- 链头 `~VF.FreeListIndex`，长度 `~VF.FreeListSize`；每块偏移 0 存 `nextIndex`，偏移 4 起每项 4 字节。
- 终止项 `-1`；切换条件 `offset > bufferSize - 4`。
- 必须恰好读出 `size` 项：多一项、少一项、空块 → `"Version file is corrupt - bad free list"`；`nextIndex` 越界由底层 `.gbf` 读取报既有错误。
- 读出后升序排序（Java `Arrays.sort`）。

### 4.3 多文件链

- 打开版本 `origVer`..`targetVer-1` 共 `targetVer-origVer` 个文件。
- 首文件提供：`originalBufCount`、`freeIndexes`、旧参数、`originalFileId`。
- 后续文件必须满足 `prev.targetFileId == next.originalFileId`；最后一个文件的 `targetFileId` 必须等于 `targetFileId` 入参，否则 `"Incorrect version file - wrong file ID"`。
- 同一 origIndex 出现在多个文件时，**最早打开的文件优先**（Java 循环只在 `!bufferMap.contains` 时放入）。
- 原始计数、free list、参数、原始 fileID 只取首文件，不取 max（`maxBufCount` 仅 reverse 使用，B3 不实现）。

## 5. Rust 核心 API

### 5.1 模块布局

- `native/ghidra-native/src/db/version_file.rs`：格式解析与 Handler 状态机。
- `native/ghidra-native/src/db/ffi_version.rs`：C ABI、句柄表、错误文案。
- 复用 `db::bfile::BufferFile`：只读打开、`get_buffer`（返回 `BufInfo{id, empty}`）、`get_free_indexes`、`param_names`（无 `param_order` 时为存储顺序）、`get_param`。
- 版本文件写入仍由 Java `VersionFile`/`LocalBufferFile` 完成，Rust 不新增写 API。

### 5.2 数据结构

```rust
struct VersionMeta {
    buffer_size: i32,
    original_count: i32,
    original_file_id: i64,
    target_file_id: i64,
    map: Vec<(i32, i32)>,        // 保留文件内顺序；查找用 HashMap
    free_indexes: Vec<i32>,      // 已排序
    params_store_order: Vec<(String, i32)>, // 全部参数，含 ~VF.*
}

struct VersionHandler {
    metas: Vec<VersionMeta>,
    owners: HashMap<i32, usize>, // 最早版本优先后的 owner
    first: VersionMeta,          // 首文件的 id/count/free/params
    open_index: Option<usize>,   // 当前打开的文件（最多一个）
    file: Option<BufferFile>,
    target_file_id: i64,
}
```

### 5.3 行为

- `open(paths, target_file_id, target_ver, orig_ver)`：
  1. 校验 `target_ver > orig_ver`、`paths.len() == target_ver - orig_ver`，否则 `IllegalArg`。
  2. 逐文件只读打开、解析、立即关闭；解析时校验 magic 与参数存在性。
  3. 链校验与 owner 合并（§4.3），完成后重新打开最后一个文件，保持 Java“同时最多一个打开”的终态。
  4. 任一失败：关闭已打开文件、释放全部状态，返回错误。
- buffer size：不做打开期一致性校验；`get_old_buffer` 两阶段返回 owner 文件的 buffer size，Java 按该尺寸分配或校验 `DataBuffer.data`，与 `LocalBufferFile.get` 的 `"Bad buffer size"` 行为一致（混合尺寸仅在真正读到时失败，和 Java 相同）。
- `get_original_file_id()`、`get_original_buffer_count()`、`get_free_indexes()`（返回克隆/切片）。
- `get_old_parameter_names_store_order()`：首文件全部参数名，存储顺序，含 `~VF.*`。
- `get_old_parameter(name)`：首文件参数查找；缺失为 `NoSuchElement`。
- `get_old_buffer(index)`：
  - 两阶段：`data=NULL/cap=0` 时只返回 `{size, id, empty}`，供 Java 分配；再以 `cap>=size` 调用读取。
  - `owners` 命中：切换到 owner 文件（如已打开则复用），`get_buffer(vfIndex, data)`，返回 `{id, empty, data}`。
  - 未命中但 `free_indexes` 二分命中：返回 `Empty`（id=-1）。
  - 否则 `NoSuchElement`（Java `getOldBuffer` 返回 null，由调用方走 `super.get`）。
- `get_forward_mod_map()`：`len=(original_count+7)/8`；末字节超出 `original_count` 的位全部置 1；对每个 owner index `< original_count` 置位。
- `close()`/`dispose()`：幂等；关闭当前文件；句柄关闭后再用返回 `GN_E_CLOSED`，已释放返回 `GN_E_BAD_HANDLE`。Java `VersionHandler.close()` 保持现有“不抛检查异常、尽力释放”的语义，native 释放失败只记录，不改变调用方 close 结果。

### 5.4 文件句柄与 Windows 语义

- 对齐 Java：解析期逐个开/关，构造完成后保留最后一个文件打开；`get_old_buffer` 切 owner 时关闭旧文件再开新文件。
- Rust `BufferFile` 只读打开的共享模式与 Java `RandomAccessFile("r")` 可能不同（Windows 删除/重命名阻塞行为）。B3 不依赖并发删除；该差异写入 §10 边界，不新增门控。

## 6. FFI 与 Java 门面

### 6.1 导出面（`gn_version_handler_*`）

| 导出 | 输入 | 输出/语义 |
|---|---|---|
| `gn_version_handler_open` | `paths`（UTF-8 指针数组）、`count`、`target_file_id`、`target_ver`、`orig_ver` | `*out_handle` |
| `..._get_original_file_id` | handle | `int64_t*` |
| `..._get_original_buffer_count` | handle | `int32_t*` |
| `..._get_free_indexes` | handle、`int32_t* buf`、cap | 两阶段：`*out_len`；与 `gn_bfile_get_free_indexes` 同约定 |
| `..._get_old_parameter_names` | handle、`char* buf`、cap | 两阶段打包 NUL 结尾 UTF-8，存储顺序，含 `~VF.*` |
| `..._get_old_parameter` | handle、name | `int32_t*`；缺失 `GN_E_NO_SUCH_ELEMENT` |
| `..._get_old_buffer` | handle、index、`uint8_t* data`、cap | 两阶段：`*out_size`、`*out_id`、`*out_empty`；缺失 `GN_E_NO_SUCH_ELEMENT`；`data=NULL` 或 `cap < *out_size` 只回元数据并返回 `GN_OK`（payload 不写），Java 按 `*out_size` 重新分配后再读；`cap ≥ size` 时只读 size 字节 |
| `..._get_forward_mod_map` | handle、`uint8_t* buf`、cap | 两阶段 `*out_len` |
| `..._close` / `..._dispose` | handle | 幂等；closed/disposed 语义同现有 ABI |

- 所有导出不使用 Rust 分配、不保留调用方指针；路径为 UTF-8；`gn_last_error` 携带文案。
- 句柄注册表与错误路径复用现有 `ffi_body!`/`with_*` 模式，句柄世代号防止陈旧句柄。

### 6.2 错误映射

| 条件 | 返回 | Java 结果 |
|---|---|---|
| 文件不存在 | `GN_E_FILE_NOT_FOUND` | `FileNotFoundException(path)` |
| magic 缺失/错误 | `GN_E_IO` + `"Corrupt version file"` | `IOException` 同文案 |
| map 链损坏 | `GN_E_IO` + `"Version file is corrupt - bad buffer map"` | 同文案 |
| free 链损坏 | `GN_E_IO` + `"Version file is corrupt - bad free list"` | 同文案 |
| 链 fileID 不符 | `GN_E_IO` + `"Incorrect version file - wrong file ID"` | 同文案 |
| 底层 gbf/链范围 I/O 失败 | `GN_E_IO` + 原始文案 | `IOException` 同文案 |
| open 参数非法（路径数组、版本范围、count 不符） | `GN_E_ILLEGAL_ARG` | `IllegalArgumentException` |
| 参数缺失 | `GN_E_NO_SUCH_ELEMENT` | `NoSuchElementException` |
| 旧 buffer 不存在 | `GN_E_NO_SUCH_ELEMENT` | Java 返回 null 路径 |
| 句柄状态 | `GN_E_CLOSED` / `GN_E_BAD_HANDLE` | 既有 `ClosedException`/`IllegalStateException` 映射 |

- Rust 不新增 B3 专用错误码；损坏细节通过 `gn_last_error` 文案区分，Java 不解析文案做逻辑分支。

### 6.3 Java 结构

- `VersionHandler`（包内接口）：`getOriginalFileID`、`getOriginalBufferCount`、`getFreeIndexList`、`getOldParameterNames`、`getOldParameter`、`getOldBuffer`、`getForwardModMapData`、`close`。
- `VersionFileHandler`：现有 Java 实现，改为 `implements VersionHandler`，行为不变；`VersionFile` 的读代码保留，仅供该实现与既有测试使用。
- `NativeVersionFileHandler`：持有 native handle；缓存原始 id/count/free、参数名→值；`getOldBuffer` 先两阶段取 `{size,id,empty}`，再按调用方 `data` 尺寸校验/分配并读取；`close` 调 native close。
- `VersionHandlers.open(bfMgr, targetFileId, targetVer, origVer)` 静态工厂：
  - 双属性均为 `true` 且 `NativeVersionBackend.tryLoad() != null` → native；
  - 任一版本路径为 null → Java（保持当前 `VersionedDatabase` 以外行为）；
  - native 打开抛错 → 直接抛出，不回退；
  - 否则 Java。
- `LocalManagedBufferFile`：字段类型改为 `VersionHandler`；`LocalManagedBufferFile(bfMgr, version, ...)` 与 `getForwardModMapData(oldVersion)` 改走工厂；构造失败时关闭 handler，避免句柄泄漏。
- `BufferMgr.isNativeEligible`：带 `versionFileHandler` 的旧版本 `LocalManagedBufferFile` 一律不判 native eligible（`hasVersionFileHandler()` 守门，`29032900dc`）。否则 L0 的 `getBuffer(id)` 会按 id 读当前 buffer 文件、绕过 B3 版本重建，真实 ProgramDB 旧版本出现 `Unexpected Node Type (-77)`。与开关组合无关：只要 handler 存在即回 Java 内核路径。
- `NativeVersionBackend`：新 FFM 客户端，沿用 DLL 路径/构建号/双开关校验与 `lastError` 约定；不重构现有 B1/B2 backend。
- 观测：包内 `impl()`（`"NATIVE"`/`"JAVA"`）与 `nativeCalls()`，只用于门禁与调试；不新增产品 WARN。

## 7. Java 接线点与生命周期

### 7.1 接线点

| 位置 | 现状 | B3 改法 |
|---|---|---|
| `LocalManagedBufferFile.java:225` | `new VersionFileHandler(bfManager, getFileId(), curVer, version)` | `VersionHandlers.open(...)`，字段类型 `VersionHandler` |
| `LocalManagedBufferFile.java:228-235` | 用 handler 设 fileID/count/free/参数 | 不变（接口同签名） |
| `LocalManagedBufferFile.java:300-303` | `versionFileHandler.getOldBuffer` | 不变 |
| `LocalManagedBufferFile.java:446-448` | close 时 `versionFileHandler.close()` | 不变；native close 释放句柄 |
| `LocalManagedBufferFile.java:534-543` | `new VersionFileHandler(...)` 做 forward mod map | `VersionHandlers.open(...)`，finally close |
| `LocalManagedBufferFile.java:693-699` | 写侧 `new VersionFile(this, saveFile, vfile)` | **不改**（Java 写侧） |
| `BufferMgr.isNativeEligible` | 旧版本 `LocalManagedBufferFile` 可被 L0 判 native eligible | `hasVersionFileHandler()` 为真时返回 false，旧版本 buffer 走 Java 读路径 |

### 7.2 生命周期与失败路径

- 构造 `LocalManagedBufferFile(bfMgr, version, ...)`：先建 handler，再设 fileID/count/free/参数；若后续步骤抛错，必须关闭 handler（native 句柄不泄漏）。这是对现有 Java 路径的小修，行为可见性不变。
- `getBuffer`/`get` 在 `synchronized` 内调用 handler；native 句柄本身不要求 Java 锁，但保留调用方同步。
- `getForwardModMapData(oldVersion)` 的版本范围校验（`oldVersion < 1 || >= version`）继续留在 `LocalManagedBufferFile`，属编排；临时 handler 在 `finally` 关闭，异常路径同样关闭。
- 版本文件提交后不可变；handler 不监听 lastModified（Java 每对象也只解析一次；重新 open 才检查）。

## 8. 必须逐字保留的 quirk

### 8.1 保留键与前缀

`~VF.` 前缀的 9 个键逐字保留；旧参数过滤只按 `startsWith("~VF.")`，不得改为白名单或大小写不敏感。

### 8.2 链边界

- map：`maxOffset = bufferSize - 8`，`offset > maxOffset` 才换块；终止项 `origIndex < 0`。
- free：`maxOffset = bufferSize - 4`，同样先判断再读；终止项 `-1`。
- 块切换读取的 `nextIndex` 由底层 `LocalBufferFile.get` 的既有越界检查判定（`"Buffer index too large"`/EOF），不得另立范围规则。

### 8.3 buffer id 与空 buffer

- 读出的 `DataBuffer.id` 是版本文件块前缀里的 stored id，不是 origIndex。
- free list 命中返回 `id=-1, empty=true, dirty=false`，不读文件；map 未命中且非 free 返回 null 语义（Java 走 `super.get`）。

### 8.4 多版本优先与首文件语义

- 同一 origIndex 最早版本优先。
- 原始 fileID、原始 buffer count、free list、旧参数只取首文件。
- 链 fileID 校验逐字：`prev.targetFileID == next.originalFileID`，最后 `== targetFileID`。

### 8.5 参数枚举序（两层 Hashtable）

Java 现状：

1. `VersionFile.getOldParameterNames()` = 首版本文件 `LocalBufferFile.userParms`（`Hashtable`）的 `keys()` 序，过滤 `~VF.`。
2. `VersionFileHandler.origParms` 再插入这些名字，`getOldParameterNames()` = 第二层 `Hashtable.keys()` 序。

迁移策略：Rust 只返回首文件**存储顺序**的全部参数（含 `~VF.*`）；Java `NativeVersionFileHandler` 用两个真实 `Hashtable` 按原顺序重建，再枚举、过滤、插入第二层，最后按第二层枚举返回。这样不依赖 Rust 复刻 `String.hashCode`/桶序，也与现有 Java 逐位一致。门禁用参数序 fixture 守护。

### 8.6 异常文案（逐字）

- `Corrupt version file`
- `Version file is corrupt - bad buffer map`
- `Version file is corrupt - bad free list`
- `Incorrect version file - wrong file ID`

缺失文件为 `FileNotFoundException(path)`；参数缺失为 `NoSuchElementException`。不得新增文案或包装类型。

### 8.7 文件句柄

同时最多打开一个版本文件；构造完成后保留最后一个打开；`getOldBuffer` 切换 owner 时先关后开；`close` 关闭。Windows 共享模式差异见 §10。

## 9. 测试与验收

### 9.1 Rust 单元与字节 fixture

- `version_file.rs` 单测用内核 `BufferFile` 写出受控 `.ver.N.gbf`：
  - 单块 map/free；多块 map（> (bufferSize-8)/8 项，至少 3 块）；多块 free（> (bufferSize-4)/4 项，至少 2 块）。
  - 参数存储顺序、`~VF.*` 保留键、重复 origIndex 覆盖、最早版本优先。
  - 空块、next 越界、free size 多/少、magic 缺失、链 fileID 错、target 不符 → 逐条错误。
  - forward mod map：`(count+7)/8` 长度、末字节高位、越界 index 忽略。
  - 句柄：close/dispose 幂等、关闭后调用、陈旧句柄。
- Java 生成的 fixture 再喂 Rust（跨实现）：用现有 `VersionFile` 写侧生成，Rust 读出的 map/free/参数/旧 buffer 与 Java 读逐字节一致。

### 9.2 Java 单元（DB 模块）

新增 `VersionFileNativeTest`：

- 双模式构造 handler：native on 断言 `impl=NATIVE`、`nativeCalls>0`；off 断言 `JAVA`、`nativeCalls=0`。
- 元数据对拍：original fileID/count/free list/参数名与值（含两层 Hashtable 顺序）与 Java handler 完全一致。
- 旧 buffer 对拍：map 命中、free 命中、未命中三类；`id/empty/data` 逐项一致。
- forward mod map 逐字节一致。
- 损坏/缺失文案与类型逐字一致。
- 构造失败与 close 后句柄计数归零（无泄漏）。

### 9.3 DB 双模式回归

- 现有 `VersionedLocalBufferFileTest`（含 `testOldVersionOpen` 与 4 个 `updateFrom` merge 场景）native on/off 各跑一遍，0 skip；这是 handler 的 merge 前置门禁。
- `VersionFileTest` 保持 Java 读侧单测，不受影响。

### 9.4 FileSystem 真实版本库门禁（G3，本地）

用 `LocalFileSystem` 版本化模式（参考 `VersionFailureRecoveryTest` 的本地版本化 `LocalFileSystem` 构造）创建真实 `VersionedDatabase`：

1. 从程序数据库快照创建版本 1；checkout/修改/checkin 至少到版本 3。
2. `DatabaseItem.open(1)`、`open(2)` 重建旧版本；native on 与 off 分别打开，比较：
   - 全部 buffer（index、id、empty、payload）、参数、free list、buffer count；
   - 每个旧版本的直接 block 流。
3. merge：从版本 1 checkout，修改若干块，`updateCheckoutCopy`/`updateFrom` 合并到当前版本；native on/off 分别按 index 比较合并结果的 block payload、id/empty、参数、free list 与 buffer count（不做整文件字节比较，避免文件 ID/时间戳等非语义字段）。
4. 删除边界：版本 1 在 handler 打开期间是否可删除，记录实际行为（见 §10），不作为 PASS 条件。

### 9.5 真实 ProgramDB 语义门禁

- 用 9.4 的版本库承载真实程序（WinHelloCPP 导入后的数据库快照），至少 2 个版本。
- native on 打开旧版本，重建 `ProgramDB`，导出状态；与 Java off 的同一旧版本导出对拍：
  - `compare-db.ps1`：`RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、decompiled 数量非零且等于该旧版本 golden 的 `expected-count.txt`、无截断 section。
- 该门禁是 test-only driver，不引入生产钩子；driver 与证据入 `docs/programdb/tools/`、`docs/programdb/evidence/l1-b3/`。

### 9.6 负向与默认值

- fresh JVM 双属性 unset：handler `impl=JAVA`、native calls=0，旧版本打开与 merge 结果与基线一致。
- 仅一个属性为 true：仍为 JAVA（与 B1/B2 一致）。
- native 选中后损坏文件：抛逐字文案，不回退 Java；`impl` 仍为 NATIVE。
- 双属性 true 但 DLL/构建号不可用：选型回退 Java，旧版本打开仍成功（与 B2 选型回退一致）。

### 9.7 B3 出口

1. Rust 单测全绿；9.2/9.3 native on/off 全绿、0 skip。
2. 9.4 本地真实版本库：旧版本打开与 merge 全 block 对拍通过。
3. 9.5 ProgramDB 旧版本语义对拍 8/8、exact decompiled、无截断。
4. 9.6 默认值/负向/回退全部通过。
5. 生产开关仍默认关闭；无性能门禁、无 G6、无新 WARN。
6. 取证完成后写 `L1-B3-ACCEPTANCE.md`、记 DA，并按 B1/B2 格式提交设计/证据/工具。

## 10. 风险与回滚

| 风险 | 处理 |
|---|---|
| 参数 Hashtable 顺序偏差 | Java 侧重建设两层 Hashtable，参数序 fixture 逐位对拍；不交给 Rust 推导 |
| 多块 map/free 链边界 | 1024/4096 buffer size 两组 fixture，覆盖恰好满块与跨块 |
| Windows 文件共享模式差异 | Rust 只读句柄的 share mode 可能允许 Java 不允许的删除/重命名；记录为边界，不做 PASS 条件；上层 DB 锁仍保护 |
| 版本文件损坏/截断 | 逐条错误文案与 Java 对齐；native 不回退 |
| 句柄泄漏 | 构造失败关闭 handler；门禁统计 close 后句柄数为 0 |
| 版本文件并发变更 | 版本提交后不可变；不实现 lastModified 重解析；与 Java 单次解析一致 |
| 混合 buffer size | 不在打开期拒绝；两阶段读取按 owner 尺寸分配/校验，与 Java `LocalBufferFile.get` 同样只在读到时 `Bad buffer size` |
| 极端损坏参数 | 负 `FreeListSize` 等会让 Java 抛运行时异常；native 归为 IOException 文案。只对现实损坏形态承诺类型/文案一致，恶意参数不做异常类型全覆盖 |
| 回滚 | 关闭任一开关即回到 Java `VersionFileHandler`；`.ver.N.gbf` 未改动 |

## 11. 估算与待批准

### 11.1 估算（按 DA51 ≈3.5 人日，不含验证预算）

| 工作 | 人日 |
|---|---:|
| Rust 格式解析 + handler 状态机 + 单测 | 1.0 |
| FFI（`gn_version_handler_*`）+ Java backend/handler/选择 | 1.0 |
| `LocalManagedBufferFile` 接线、异常/生命周期/参数序 | 0.5 |
| Java 对拍测试 + FileSystem 版本库门禁 + ProgramDB 语义 driver | 1.0 |
| 合计 | 3.5 |

验证预算另加 30–50%（全门禁重跑与取证），与 DA51 口径一致。

### 11.2 待批准事项

1. 认可方案 A 的边界：Rust 拥有 `VersionFile` 读 + `VersionFileHandler` 读侧；Java 保留写侧与门面。
2. 认可参数顺序由 Java 重建两层 `Hashtable`（Rust 只给存储顺序），不要求 Rust 复刻 `String.hashCode` 桶序。
3. 认可“native 选中后失败即抛出、不回退”；仅后端不可用（开关/DLL/构建号）在选型时回退 Java。
4. 认可 G3 标准为本地 `VersionedDatabase`（不依赖 Ghidra Server）；merge 门禁 block 级，旧版本门禁 ProgramDB 语义。
5. 认可 Windows 只读句柄共享模式差异作为记录边界，不纳入 PASS 条件。
6. 批准后写 DA（设计评审结论）、生成 TDD 实施计划，产品代码由 subagent 在隔离 worktree 落地。

批准记录：六项已于 2026-11-28 全部确认，记 **DA55**；“方案 A 超出成本摸底范围”作为小决策一并记录（属已知缺口，不改变 3.5 人日代码中位 + 30–50% 验证预算口径）。