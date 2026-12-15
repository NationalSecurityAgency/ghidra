# T1 LS-1 D1 壳接线设计（已落地）

> 状态：**已落地（2026-12-15；2026-12-16 由 DA185 回填状态）**——单元 0–8 全部绿并提交（`4d33ec76d3`、`4cd0d66eb0`、`97e2db18c1`、`a0e17d83d4`、`79459f56b1`、`92efb935a1`）。实施记录、落点与偏差以证据契约 `docs/programdb/evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md` §1/§2 为准（含 `GnMemBlockRowV3` 72B/align8 布局订正、单元 4/5/6/8 偏差）；本文保留设计当时的落点与锚点，不回改。
> 原状态行（设计期）：「**设计草案，未落地**。本文只做设计，不改任何源码/测试/头文件，不 commit，不改 `.gbf` 布局，不翻产品开关默认，ABI 只 append-only。」
> 范围：把已落地的 U1–U5、U7 的 Rust ABI 接到 Java 产品壳；U0（A13）、U6（A11 现在一步）已接，不在本文重复设计。
> 口径：所有 file:line 均以本仓库当前工作树为准（2026-12-15，commit `a083566454` 之后的工作树）。行号是实施时的**锚点**，实施时须重新核实，但不得改变本文确定的落点语义。
> 边界：**Java 壳只做适配**（绑符号、组结构体、转错误码、搬运已有数据、调用既有事件方法）；**不得在 Java 里实现语义/算法**，不得新增 Java 语义作为产品能力。Java 引擎继续只存在于测试树，作为 oracle（`docs/programdb/design/t1-target-spec.md:266-268`）。

---

## §0 结论摘要 + 任务拆分

### 0.1 结论摘要

- LS-1 汇总契约 `docs/programdb/evidence/rust-core/ls1/CONTRACT.md:45` 登记 D1：U1–U5、U7 的 ABI 只在 Rust FFI 测试树可达，Java 产品壳未接线。本设计把 D1 拆成 **9 个可独立实施的单元**（单元 0–8），每个单元有明确的 Java 落点、ABI 面、错误码映射、红测/绿测与 O 判据。
- **前置阻塞（单元 0）**：内核 `GN_ABI_VERSION = 0x0001_0002`（`native/ghidra-native/src/lib.rs:43`），而 `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:98` 的 `EXPECTED_MINOR = 1`，`:272` 用 `minor != EXPECTED_MINOR` 精确比较 → `tryLoad()` 当前返回 `null`，**native memory view 实际不可用**。其余 Java 客户端只比 major，不受影响（`NativeTableStorage.java:731`、`NativeCodeView.java:295`、`NativeAddressMap.java:153`、`NativeChainedBackend.java:186` 等）。单元 0 不修，后续所有红测都会因 `assumeTrue(view != null)` 被跳过而不是失败。
- 契约冲突登记：`docs/programdb/design/t1-ls1-u1-blockrows-design.md:232` 曾写「Java 侧版本检查逻辑不改默认（append-only 纪律）」。该表述在 U1 落地当时成立，但与 `0x0001_0002` 的现网事实冲突；本设计以单元 0 **显式 supersede** 该行（详见 §1.0）。
- 关键边界：U4 的 `gn_mem_struct_plan` 只返回**数据化的变更与事件站点**，不写 Java 事件；U7 的事件派发必须以「poll → detail → 调既有 `fireBlock*`/`fireBytesChanged`」为上限，不得在壳内重建事件语义（详见 §6）。
- 全部接线都在 `ghidra.db.nativeMem.enabled`（`MemoryMapDB.java:56`，默认 `false`，`:184-191`）门内；测试通过已存在的 `docs/programdb/tools/native-mem.init.gradle:36-40` 打开，**不改该默认值**。

### 0.2 任务拆分、依赖顺序与共享文件冲突面

| 单元 | 名称 | 主要 Java 文件 | ABI 面 | 前置依赖 | 共享文件冲突面 |
|---|---|---|---|---|---|
| **0** | ABI 版本前置修复 | `NativeMemoryView.java`（DB） | 无新符号，只改常量 | 无 | 独占 `NativeMemoryView.java:98`；所有后续单元都依赖它，必须先合入 |
| **1** | ABI 绑定骨架 | `NativeMemoryView.java`（DB） | U1–U5/U7 全部新符号的 MethodHandle + 结构体布局常量 | 单元 0 | 与单元 0 同文件；建议 0+1 合并为一个提交序列中的相邻两步，避免并发编辑 `NativeMemoryView.java` |
| **2** | U1 行编解码接线 | `MemoryMapDBAdapterV3.java`、`NativeMemoryView.java` | `gn_mem_{encode,decode}_{block,sub}_row_v3`、`gn_mem_sub_block_{plan,commit,update_columns}` | 1 | 与单元 5/6 共用 `MemoryMapDBAdapterV3.java` 的建表/子块写入路径；2 只碰 `create*Record`/`update*Record`，5 碰结构操作入口，6 碰 FileBytes 建块 |
| **3** | U2 地址索引接线 | `MemoryMapDB.java`、`MemoryBlockDB.java`、`NativeMemoryView.java` | `gn_mem_set_addr_index`/`find_block`/`addr_set_ranges`/`addr_index_generation`/`invalidate_cache` | 1 | 与单元 5 共用 `MemoryMapDB.initializeBlocks()`/`reloadAll()`；与单元 4 共用 `getBlockDB()` |
| **4** | U3 跨块读接线 | `MemoryMapDB.java`、`NativeMemoryView.java` | `gn_mem_get_bytes_at` + `GnCrossReadResult` | 3 | 独占 `MemoryMapDB.getBytes(Address,...) :1371-1398` |
| **5** | U4 结构操作接线 | `MemoryMapDB.java`、`MemoryBlockDB.java`、`NativeMemoryView.java` | `gn_mem_struct_{plan,commit,abort}`、`gn_mem_rebuild_from_tables` | 3、2 | 与 3/6 共用 `initializeBlocks()`；与 8 共用事件派发，须先做 5 再做 8（5 的 commit 会产生事件站点，由 8 消费） |
| **6** | U5 FileBytes 链接线 | `FileBytesAdapterV0.java`、`FileBytes.java`、`MemoryMapDB.java`、`NativeMemoryView.java` | `gn_mem_set_file_bytes_chains`/`gn_mem_has_file_bytes_chains` + `gn_mem_file_bytes_chain` | 1、3 | 与 2 共用 `MemoryMapDBAdapterV3`；与 4 共用读路径（链记录决定 `-12` 路由） |
| **7** | U7 事件详情读取 | `NativeMemoryView.java`（DB） | `gn_mem_event_detail` + `gn_mem_event_detail` 结构；既有 `gn_event_*` 队列 API | 1 | 独占新增方法，不改既有 `gn_event` 绑定 |
| **8** | U7 事件派发接线 | `MemoryMapDB.java`、`NativeMemoryView.java` | 单元 7 的 detail + 既有事件队列 | 5、7 | 与 5 共用结构操作 commit 后的事件窗口；与 3 共用 `fireBytesChanged` |

> 独立实施判定：单元 0→1 必须串行；2、3、6 在 1 之后可并行（但 2 与 6 都碰 `MemoryMapDBAdapterV3`，实施窗口需错开）；4 依赖 3；5 依赖 3+2；7 依赖 1；8 依赖 5+7。冲突面的统一处理原则：**同一文件同一提交序列内集中修改，禁止并行两个单元同时编辑同一 Java 文件**。

---

## §1 每单元精确落点、绑定签名、错误码与适配边界

### 1.0 单元 0：ABI 版本前置修复（必做，先于一切）

**事实（已实读核实）**

- `native/ghidra-native/src/lib.rs:43`：`pub const GN_ABI_VERSION: u32 = 0x0001_0002;`；`:41-42` 明确注释新增 `-14/-15` 与符号，不改已有值/布局/导出。
- `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:91-98`：`EXPECTED_MAJOR = 1`、`EXPECTED_MINOR = 1`，注释（`:94-97`）说明 minor 曾把 `GnMemSub` 从 24 加宽到 32，故精确比较以拒绝陈旧 DLL。
- 同文件 `:267-272`：`int abi = (int) abiH.invokeExact(); int major = abi >>> 16; int minor = abi & 0xffff; if (major != EXPECTED_MAJOR || minor != EXPECTED_MINOR) { ... return null; }`（拒绝分支延续至 `:277`）。
- `docs/programdb/evidence/rust-core/ls1/CONTRACT.md:14`：`GN_ABI_VERSION = 0x0001_0002`，U2–U7 未再 bump。

**决策（二选一，采用前者）**

- **采用：把 `EXPECTED_MINOR` 从 `1` 改为 `2`，保留 `minor != EXPECTED_MINOR` 精确比较。** 理由：U1–U7 的所有符号与结构都定义在 minor 2；精确比较是 `:94-97` 刻意选择的陈旧 DLL 防护，与 build-id 校验（`:260`）构成双保险。改成 `minor >= EXPECTED_MINOR` 会让未来 minor 3（可能改动已绑定布局）被静默接受，破坏「绑定常量与内核布局一一对应」的不变量，且会让本文所有结构体布局常量的有效性失去版本锚点。若将来决定支持前向兼容，应作为独立决策项重新评审，不在 D1 内夹带。
- 必须同步更新 `:94-97` 的注释：从「minor 1 加宽 GnMemSub」改为「minor 2 追加 U1–U7 符号/结构，布局未在 minor 1 基础上再变；精确比较拒绝陈旧 DLL」。
- `docs/programdb/design/t1-ls1-u1-blockrows-design.md:232` 的「Java 侧版本检查逻辑不改默认」与本单元冲突：本文记录该冲突，并以本单元为准（append-only 纪律约束的是**内核 ABI**，不要求 Java 客户端永远停在旧 minor；不 bump 内核、不改布局、不翻默认值依然全部满足）。

**前置影响与测试**

- 修复前：`NativeMemoryViewTest.java:83-87` 的 `assumeTrue(..., view != null)` 使整个类被跳过；`MemoryBlockNativeReadTest`（`src/test/java/ghidra/program/database/mem/MemoryBlockNativeReadTest.java:51`）、`MemoryBlockWriteEquivalenceTest.java:79`、`FileBytesWritePathTest.java:54` 等依赖 `tryLoad() != null` 的类同样红/被跳过。
- 红测：`NativeMemoryViewTest` 新增用例 `testTryLoadAcceptsAbiMinorTwo`（断言 `view.abiVersion() == 0x00010002` 且 `view != null`；修复前 null → 失败/跳过）。绿测：同一用例转绿，且既有 `testSubSpecLayoutMatchesTheKernelStruct :114`、`testProjectionLayoutMatchesTheKernelStructs :159` 保持绿。
- 适配边界：只改一个常量与注释，不改加载流程、不改 `tryLoad()` 缓存语义（`:244-254`）、不改 `describe()`（`:842-860`）。

---

### 1.1 单元 1：ABI 绑定骨架（共享基础设施）

**落点**：`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`

- 常量区 `:91-168`：新增结构体布局常量（见下表）；不改动既有 `SUB_BYTES/SUB_ALIGN/SEG_BYTES/...`（`:135-168`）。
- 字段区 `:178-189`：新增 `private final MethodHandle ...` 成员，紧邻既有 11 个 handle（`:178-188`）。
- 构造器 `:194-230`：在 `lastErrorH` 绑定（`:228-229`）**之前**按符号名追加 `NativeDll.bind(...)`；绑定失败沿用现有 `IllegalStateException` 行为。
- `describe()` `:842-860` 与 `lastError()`/`lastErrorCode()`（`:822-833`）：扩展错误码文本（见 §1.9）。`failFromKernel()`（`:880-884`）保持「描述 + 内核文本」拼接约定。
- **不新增 Java 语义**：本单元只注册句柄与常量，所有新句柄的 public wrapper 方法（若需要）在对应单元内添加，且必须形如「组参数 → invoke → 翻译返回码」，不得包含业务判断。

**新增符号 → FFM `FunctionDescriptor` → 结构体布局（全部来自 `native/ghidra-native/include/ghidra_native_db.h`，实读核实）**

| ABI 符号 | 头文件行 | Java `FunctionDescriptor.of(...)`（返回, 参数…） | 结构体（size/align/字段偏移） |
|---|---|---|---|
| `gn_mem_encode_block_row_v3` | `:2051-2053` | `INT, ADDRESS, ADDRESS, INT, ADDRESS` | `GnMemBlockRowV3` 见下 |
| `gn_mem_decode_block_row_v3` | `:2054-2055` | `INT, ADDRESS, INT, ADDRESS` | 同上 |
| `gn_mem_encode_sub_row_v3` | `:2056-2058` | `INT, ADDRESS, ADDRESS, INT, ADDRESS` | `GnMemSubRowV3` 见下 |
| `gn_mem_decode_sub_row_v3` | `:2059-2060` | `INT, ADDRESS, INT, ADDRESS` | 同上 |
| `gn_mem_sub_block_plan` | `:2061-2064` | `INT, LONG, LONG, BYTE(=INT8), INT, LONG, ADDRESS, INT, ADDRESS` | `GnMemSubBlockSpec` 见下 |
| `gn_mem_sub_block_commit` | `:2065-2068` | `INT, LONG(=gn_handle), LONG, ADDRESS, INT, ADDRESS, ADDRESS` | 同上 |
| `gn_mem_sub_block_update_columns` | `:2069-2071` | `INT, LONG, LONG, ADDRESS, ADDRESS` | 同上 |
| `gn_mem_set_addr_index` | `:2114-2115` | `INT, LONG, ADDRESS, INT(→u32), INT(→u32)` | `GnMemBlockDesc` 32B/8 |
| `gn_mem_find_block` | `:2117-2118` | `INT, LONG, INT(→u32), LONG, ADDRESS` | `GnMemAddrBlock` 48B/8 |
| `gn_mem_addr_set_ranges` | `:2120-2121` | `INT, LONG, ADDRESS, INT(→u32), ADDRESS, ADDRESS` | `GnMemAddrRange` 32B/8 |
| `gn_mem_addr_index_generation` | `:2123` | `INT, LONG, ADDRESS` | — |
| `gn_mem_invalidate_cache` | `:2125` | `INT, LONG, INT(→u32)` | — |
| `gn_mem_get_bytes_at` | `:2169-2171` | `INT, LONG, INT(→u32), LONG, ADDRESS, INT(→u32), ADDRESS` | `GnCrossReadResult` 32B/8 |
| `gn_mem_struct_plan` | `:2350-2352` | `INT, LONG, ADDRESS, ADDRESS` | `GnMemStructPlanRequest` 96B/8、`GnMemStructResult` 48B/8 |
| `gn_mem_struct_commit` | `:2354-2355` | `INT, LONG, LONG(=u64 plan), ADDRESS` | — |
| `gn_mem_struct_abort` | `:2357` | `INT, LONG, LONG(=u64 plan)` | — |
| `gn_mem_rebuild_from_tables` | `:2359-2361` | `INT, LONG, LONG, LONG, ADDRESS` | — |
| `gn_mem_set_file_bytes_chains` | `:2397-2399` | `INT, LONG, INT(→i32), ADDRESS, INT` | `GnMemFileBytesChain` 24B/8 |
| `gn_mem_has_file_bytes_chains` | `:2404` | `INT, LONG, INT(→i32)` | — |
| `gn_mem_event_detail` | `:2438-2439` | `INT, LONG, LONG(=i64 seq), ADDRESS` | `GnMemEventDetail` 48B/8 |

> FFM 类型映射约定：`gn_handle`/`u64`/`i64` → `ValueLayout.JAVA_LONG`；`u32`/`i32` → `JAVA_INT`；`u8` → `JAVA_BYTE`；指针 → `ValueLayout.ADDRESS`；返回 `int32_t` → `JAVA_INT`。所有入/出结构体用 `Arena` 中的 `MemorySegment` 按布局常量读写，布局常量必须与头文件逐字段一致（测试断言，见 §3）。

**结构体布局常量（写入 `NativeMemoryView.java:135-168` 附近）**

- `GnMemBlockRowV3`（头 `:2020-2031`）：`name ptr @0, name_len i32 @8, comments ptr @16, comments_len i32 @24, source ptr @32, source_len i32 @40, flags u8 @44, start_addr i64 @48, length i64 @56, segment i32 @64`；size 72/align 8（指针宽 8；`:2020-2031` 的 C 结构体与 Rust `#[repr(C)]` 实际偏移，`flags` 后 3 字节对齐、`segment` 后 4 字节尾部对齐）。UTF-8 字节长度与 BE4 长度语义见 U1 设计稿 `:190-196`。
- `GnMemSubRowV3` / `GnMemSubBlockSpec`（头 `:2033-2049`）：`parent_id i64 @0, kind u8 @8, length i64 @16, start_offset i64 @24, data1 i32 @32, data2 i64 @40`；size 48/align 8。
- `GnMemBlockDesc`（头 `:2080-2087`）：`block_id i32 @0, space_id u32 @4, base_offset i64 @8, length u64 @16, perm u32 @24, flags u32 @28`；size 32/align 8。
- `GnMemAddrBlock`（头 `:2090-2101`）：`found u8 @0, signed_space u8 @1, reserved0 u16 @2, block_id i32 @4, space_id u32 @8, base_offset i64 @16, length u64 @24, block_offset i64 @32, perm u32 @40, flags u32 @44`；size 48/align 8。
- `GnMemAddrRange`（头 `:2104-2111`）：`space_id u32 @0, reserved i32 @4, lo i64 @8, hi i64 @16, block_count i32 @24, reserved1 i32 @28`；size 32/align 8。
- `GnCrossReadResult`（头 `:2149-2154`）：`count i64 @0, status i32 @8, reserved[2] @12, end_addr i64 @24`；size 32/align 8。
- `GnMemStructOp` 32B/8（头 `:2272-2281`）、`GnMemStructMutation` 48B/8（`:2284-2295`）、`GnMemStructEvent` 32B/8（`:2298-2305`）、`GnMemStructResult` 48B/8（`:2310-2322`）、`GnMemStructBlockReq` 96B/8（`:2326-2332`）、`GnMemStructPlanRequest` 96B/8（`:2336-2347`）——逐字段偏移见 §1.5。
- `GnMemFileBytesChain`（头 `:2380-2385`）：`layer i32 @0, original_chain_id i32 @4, layered_chain_id i32 @8, layer_size i64 @16`（12–16 隐式 padding）；size 24/align 8。
- `GnMemEventDetail`（头 `:2422-2429`）：`seq i64 @0, addr1 i64 @8, addr2 i64 @16, block_id_old i64 @24, block_id_new i64 @32, reserved[8] @40`；size 48/align 8。

**未取证/不可绑定项（明确排除）**

- `struct_image_subs` / `struct_attached_blocks`：汇总契约 `ls1/CONTRACT.md:25` 与 `docs/programdb/evidence/rust-core/u4/CONTRACT.md:14` 提到「FFI 仅加」。实读核实：它们是 `native/ghidra-native/src/db/ffi_mem.rs:3273` 与 `:3297` 的 `pub(crate) fn`，被 `mem_struct.rs:764`、`:2057` 内部调用；**当前公共头文件 `ghidra_native_db.h` 没有这两个 C 导出符号**。结论：**不得从 Java 绑定**；它们是 Rust 内部 helper，不是 ABI。若未来需要，须先 append-only 增加导出与新 minor，另行决策。
- `gn_mem_file_bytes_chain` 是结构体类型名（头 `:2380`），不是独立导出；不要绑定为函数。
- 既有 `gn_event_*` 队列 API（头 `ghidra_native_db.h:1880-1982`）目前在 `db` 包无 Java 绑定，单元 7/8 需新增其 MethodHandle（布局：`gn_event` 48B/8，字段 `seq@0,type@8,len@12,table_num@16,key@24,txn@32,depth@40,visible@44`）。

---

### 1.2 单元 2：U1 行编解码接线

**落点**：`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`（wrapper）+ `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java`

- `MemoryMapDBAdapterV3.java` 列常量 `:39-58`、schema `:60-70` 已定义 V3 七列/六列；**不改 schema、不改字段名、不改列序**。
- 写路径锚点：`createSubBlockRecord(...) :374-387`、`createMemoryBlockRecord(...) :389-398`、`updateBlockRecord(...) :351-353`、`updateSubBlockRecord(...) :356-358`。这些是现有 Java 组织 `DBRecord` body 的位置；接线方式为：壳从既有列值组装 `GnMemBlockRowV3`/`GnMemSubRowV3` → 调 `gn_mem_encode_*_v3` → 把返回 body 作为 `DBRecord` 内容写表（key 仍来自 `Table.allocKey()`，与 U1 设计稿 `:223-225` 一致）。**不得在 Java 复写 BE 编码算法**。
- 读/校验路径锚点：`refreshMemory() :116-...`（从表读回并构造 `MemoryBlockDB`）；`getSubBlockMap()`（同文件）读出子行。解码走 `gn_mem_decode_*_v3`，失败返回 `-14`（`GN_MEM_BAD_ROW`，U1 设计稿 `:228-232`）→ 按 §1.9 映射。
- 边界：Java 仍持有 `DBRecord` 与 `Table` 对象，负责 key 分配与表 I/O；**字节布局的解释权归内核**。Java 侧 `MemoryBlockRecordDiffTest`（`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryBlockRecordDiffTest.java`）继续作为 oracle，**不得删除或改写为产品代码**。

---

### 1.3 单元 3：U2 地址索引接线

**落点**：`MemoryMapDB.java` + `MemoryBlockDB.java` + `NativeMemoryView.java`

- `MemoryMapDB.java`：`initializeBlocks() :287-296`（清空 `blocks`/`lastBlock`/`nameBlockMap`/`addrSetViews`，不重建 `allAddrSet`）；`reloadAll() :277-285`（调用顺序 `fileBytesAdapter.refresh()` `:279`→`adapter.refreshMemory()` `:280`→`initializeBlocks()` `:281`→重建 `allAddrSet` `:282`→`addrMap.memoryMapChanged()` `:284`）；`invalidateCache(boolean) :221-225`（当前总是 `reloadAll()`）；`getBlockDB(Address) :509-530`（当前线性/二分查找）。
- `MemoryBlockDB.java`：`getByte(long) :568-585`、`getBytes(long,...) :587-620`、`isNativeReadAvailable() :630-641`、`canRouteToNative(long,int) :661-682`、`readNative(...) :720-745`、`nativeOutcome(...) :768-782`——读路径已存在，本单元把「地址→块」的解析换成 U2 ABI。
- 接线方式：在 `initializeBlocks()` 之后，用现有 `MemoryBlockDB` 对象的 `getId()`、`getStart()`、`getSize()`、space id、权限与 mapped/initialized 标志组装 `GnMemBlockDesc[]`（注意 `flags` bit2 = signed_space，**由调用方提供，内核不推导**，头 `:2077-2079`），调 `gn_mem_set_addr_index(manager, desc, count, generationHint)`；`getBlockDB(Address)` 在开关打开时先 `gn_mem_addr_index_generation` 取快照、再 `gn_mem_find_block`，不命中（`found=0, block_id=-1`）视为成功并回退 Java 查找。**生成号只用于检测撕裂视图，不得在 Java 里实现索引算法**。
- `gn_mem_addr_set_ranges` 仅用于测试取证（读 `allAddrSet` 快照），产品路径不得用它替换 `allAddrSet` 的身份语义（D6 未取证项，`ls1/CONTRACT.md:50`）。
- `gn_mem_invalidate_cache(manager, 0)` 是唯一失效入口（头 `:2124-2125`），替换/补充 `invalidateCache()` 中的 `reloadAll()` 前调用；`all` 参数被内核忽略。
- 错误码：`-1` → latch（`MemoryBlockDB.latchNativeUnusable() :891-907`）；`-2` → 本地非法参数；其余按 §1.9。

---

### 1.4 单元 4：U3 跨块读接线

**落点**：`MemoryMapDB.getBytes(Address, byte[], int, int) :1371-1398` + `NativeMemoryView.java`

- 现有循环（`:1373-1397`）：`addr.addNoWrap(lastRead)`（`:1377`）→ `getBlock(addr)`（`:1378`）→ 空则 break（`:1379-1381`）→ 仅 initialized/mapped 读（`:1382-1387`）→ 溢出 break（`:1390-1392`）→ `numRead==0 && size>0` 时抛 `new MemoryAccessException("Unable to read bytes at " + addr.toString(true))`（`:1394-1395`）。
- 接线方式：开关打开且 `view != null` 时，一次 `gn_mem_get_bytes_at(manager, spaceId, startOffset, dst, len, &result)` 替代整个循环；壳**只解释** `GnCrossReadResult.status`：
  - `GN_CROSS_READ_OK=0`（头 `:2157-2158`）：返回 `result.count`。
  - `GN_CROSS_READ_NO_BYTES=1`（`:2159-2161`）：`count==0 && len>0` → 抛与 `:1394-1395` **同类型、同消息**的 `MemoryAccessException`，消息用 `result.end_addr` 还原的地址文本（地址构造走既有 `AddressFactory`，不在壳里算偏移）。
  - `GN_CROSS_READ_NOT_SERVED=2`（`:2162-2163`）：下一段是 mapped → 从 `result.end_addr` 继续**既有 Java 循环**处理剩余（这是 oracle 规定的回退，不是新语义）。
  - `GN_CROSS_READ_INTERNAL=3`（`:2164`）：按 `-101` 级失败处理/latch，不得当作短读。
  - `len==0`：内核不触碰 `out`（头 `:2143-2145`），壳返回 0，保持 `:1371` 的既有契约。
- 边界：**不得在 Java 里重写块间遍历**。`getBlockDB()`/`getBlock()` 仍用于 U2 索引的实现细节，但产品壳不自行推进 `addr`。

---

### 1.5 单元 5：U4 结构操作接线（高风险，与 `initializeBlocks()` 强耦合）

**落点**：`MemoryMapDB.java` 的五个结构入口 + `MemoryBlockDB.java` 的五个块级方法 + `NativeMemoryView.java`

**结构入口锚点（已实读核实）**

| 操作 | `MemoryMapDB.java` | 块级方法 | 现有 ritual |
|---|---|---|---|
| split | `:975-1015` | `MemoryBlockDB.split(Address) :1202` | `memBlock.split(addr)` `:1007` → `initializeBlocks()` `:1008` → `fireBlockSplit` `:1009` |
| join | `:1018-1047` | `MemoryBlockDB.join(MemoryBlockDB) :1272` | `memBlock1.join(memBlock2)` `:1038` → `getBlockDB(block1Addr)` `:1039` → `fireBlocksJoined` `:1040` |
| convertToInitialized | `:1087-1117` | `MemoryBlockDB.initializeBlock(byte) :1242` | `:1105` → `initializeBlocks()` `:1106` → `fireBlockChanged` `:1107` → `fireBytesChanged` `:1108` |
| convertToUninitialized | `:1120-1148` | `MemoryBlockDB.uninitializeBlock() :1303` | `:1136` → `initializeBlocks()` `:1137` → `fireBlockChanged` `:1138` → `fireBytesChanged` `:1139` |
| removeBlock | `:1827-1858` | `MemoryBlockDB.delete() :1171` | 禁事件 `:1836` → 删范围 `:1841` → `memBlock.delete()` `:1842` → 移出 `allAddrSet` `:1843` → `initializeBlocks()` `:1844` → 复事件 `:1850` → `fireBlockRemoved` `:1853` |

**接线方式（壳只搬运数据）**

- 用 `GnMemStructOp`（头 `:2272-2281`：`kind@0, block_id@4, other_block_id@8, _pad@12, split_offset@16, initial_value@24, space_flags@25, _pad2[6]@26`；`GN_MEM_STRUCT_*` 常量 1..5 见 `:2229-2234`）和 `GnMemStructBlockReq`（`:2326-2332`）组装 `GnMemStructPlanRequest`（`:2336-2347`：`op@0, blocks_table@32, subs_table@40, main@48, other@56, block_keys@64, block_key_count@72, sub_key_count@76, sub_keys@80, gbyte@88`）→ `gn_mem_struct_plan`。
- `gn_mem_struct_plan` 是纯 planner（头 `:2184-2189`）：不写行、不开链、不碰镜像；`GN_E_BUFFER_TOO_SMALL=-9` 表示 key 池不足（`out.needed_keys` 给出需求，头 `:2195-2197`）；行不 tiling 返回 `-14`（头 `:2193-2195`）。
- `gn_mem_struct_commit(bm, plan, &out_new_block)`（头 `:2354-2355`）一次性完成链操作、行写入/删除、镜像 reload/detach 与链释放；**一个 plan 只能 commit 一次**（第二次 `-1`），commit 后 plan 仍注册直到 `gn_mem_struct_abort`（头 `:2203-2207`）。
- `GnMemStructResult`（头 `:2310-2322`）：`plan@0, mutations@8, events@16, mutation_count@24, event_count@28, mirror_action@32, rebuild@33, state@34, new_block_id@40, needed_keys@44`。

**与 `initializeBlocks()` 的关系（停车级风险）**

- 头 `:2209-2214`：`gn_mem_rebuild_from_tables` 就是 `initializeBlocks()` 的镜像部分——从两表重载所有块镜像、detach 已删块的镜像、返回行数；`rebuild==1`（split/convert/remove）后调用，**join 不 rebuild**；split 的新块 key 由 `out_new_block` 返回。
- Java 侧的 `initializeBlocks()` 还负责清 `blocks`/`nameBlockMap`/`addrSetViews` 与 overlay 缓存失效（`:287-296`）。**两者不能简单二选一**：核函数只重建镜像，Java 对象列表仍需重建。设计取舍：**先 commit → 若 `rebuild==1` 调 `gn_mem_rebuild_from_tables` → 再调既有 `initializeBlocks()` 重建 Java 对象列表**；确保 U2 索引在 `initializeBlocks()` 之后被重新 push（单元 3），否则索引指向旧块。
- **禁止双重事件**：plan 的 `events`（`GnMemStructEvent`，头 `:2298-2305`，`GN_MEM_STRUCT_EVENT_*` 1..5 见 `:2258-2263`）只是站点与顺序的**数据描述**，头 `:2225-2226` 明确「U7 owns the real event ABI and must not be duplicated here」。本单元不得读取这些站点去发事件；事件由单元 8 通过 U7 ABI 消费。本单元保持既有 `fireBlock*` 调用在 commit 成功之后按原顺序发生，**不新增事件语义**。
- `removeBlock` 的禁事件窗口（`:1836-1850`）必须覆盖 commit + rebuild，否则中间事件会泄露给 `Program`。

**已知缺口**：`gn_mem_struct_plan` 对 ByteMapped 1:1 split 返回 `-2`（D2，`ls1/CONTRACT.md:46`）——接线时该路径按 `-2` 拒绝并回退/报错，与 oracle 一致；不得在 Java 补实现。

---

### 1.6 单元 6：U5 FileBytes 链接线

**落点**：`FileBytesAdapterV0.java`、`FileBytes.java`、`MemoryMapDB.java`、`NativeMemoryView.java`

- `FileBytesAdapterV0.java`：`createFileBytes(...) :76-93`（写 buffers `:78`、layered `:79`、计数 `:80`、original IDs `:87`、layered IDs `:88`、`table.putRecord(record)` `:89`）；`refresh() :101-132`；`deleteFileBytes(FileBytes) :135-143`；`getIds :145-151`；`createLayeredBuffers(DBBuffer[]) :153-159`（`handle.createBuffer(buffers[i])` `:156`）。
- `FileBytes.java`：构造器 `:42-49`；`refresh(DBRecord) :51-75`（`originalBuffers[i] = adapter.getBuffer(bufferIds[i])` `:65`，`layeredBuffers[i] = adapter.getBuffer(bufferIds[i], originalBuffers[i])` `:72`）；读 `:160/:172/:187/:202/:221/:240`；写 `putByte :263`（`:278` 落 layered）、`putBytes :292/:309`；底层 `:350-369`。
- 接线方式：在 `MemoryBlockDB.buildNativeImage()`（`:1027-1044`）/`pushNativeImage()`（`:942-966`）之后，为每个 FileBytes 块按现有 `originalBuffers`/`layeredBuffers` 的 chain id 与 `layer_size` 组装 `GnMemFileBytesChain[]`（头 `:2380-2385`，`layer` 严格递增、chain id 非负且不与 original 相同、`layer_size>0`），调 `gn_mem_set_file_bytes_chains(manager, blockId, chains, count)`；探测用 `gn_mem_has_file_bytes_chains(manager, blockId)`。
- **生命周期（D7，`ls1/CONTRACT.md:51`）**：每次 `gn_mem_reload`/`gn_mem_attach` 之后必须重推记录；`count==0` 清空；detach/reload 前内核持有链引用。壳只负责重推，不实现预填算法（头 `:2366-2369` 明确预填归内核）。
- 边界：`FileBytes.putByte/putBytes` 的 Java 写路径保持 oracle 语义；U5 接线只让内核在 native 读路径上正确 shadow/服务写，**不改 FileBytes 表的列义或 `.gbf` 布局**。

---

### 1.7 单元 7：U7 事件详情读取（仅绑定）

**落点**：`NativeMemoryView.java`

- 新增 `gn_event_count`/`gn_event_poll`/`gn_event_clear`/`gn_events_set_enabled`/`gn_events_enabled`/`gn_event_suppressed_count` 的 MethodHandle（头 `:1880-1982`：`gn_event` 48B/8，`seq@0,type@8,len@12,table_num@16,key@24,txn@32,depth@40,visible@44`），以及 `gn_mem_event_detail`（头 `:2438-2439`）。
- 新增 `GnMemEventDetail` 布局常量（头 `:2422-2429`，见 §1.1）。
- 地址解码：头 `:2416-2421` 规定 `addr1/addr2` 是 `(address_space_id << 48) | offset`，bit63 恒 0，`GN_EVENT_NO_KEY = INT64_MIN` 表示无地址。**壳只做表示层解码**（拆出 space id 与 offset 交给既有 `AddressFactory`/`AddressMapDB` 构造 `Address`），**不得自行推算地址或块语义**。
- `gn_mem_event_detail` 返回 `-5`（`GN_E_NO_SUCH_ELEMENT`，头 `:2435`）表示该 seq 无详情（事件 1..10、未产生或已 clear 的 seq）——这是查询语义，不是错误；`-4` 是 NULL out。
- 适配边界：本单元只提供「按 seq 取详情」的能力，不 poll、不派发；队列消费放在单元 8。

---

### 1.8 单元 8：U7 事件派发接线（最高风险，允许停车）

**落点**：`MemoryMapDB.java`（事件方法）+ `NativeMemoryView.java`

- 既有事件方法锚点：`fireBlockAdded :532-538`（树 add + `ProgramEvent.MEMORY_BLOCK_ADDED` + `RESTORED`）、`fireBlockSplit :540-543`、`fireBlockRemoved :545-548`、`fireBlockMoved :550-553`（实际发 `MEMORY_BLOCKS_JOINED`）、`fireBlocksJoined :562-564`、`fireBlockChanged :566-573`、`fireBytesChanged(Address,int) :575-587`（`:579` `program.getCodeManager().memoryChanged(addr,end)`，`:580` `program.setChanged(ProgramEvent.MEMORY_BYTES_CHANGED,addr,end,null,null)`）。
- 接线方式：poll `gn_event` → 对每条 `seq` 取 `gn_mem_event_detail` → 按 `type` 调**上表既有方法**；参数用 detail 的 `addr1/addr2`（经表示层解码）与 `block_id_old/block_id_new`。`visible=0`（抑制事件）不派发（头 `:1897-1904` 抑制语义），重新启用时内核会补一条 `RESTORED`（头 `:1902-1903`），壳照常派发。
- **可行边界（硬约束）**：
  - 壳不得实现 `fireEvent` 语义或新增监听器；只允许调用既有 `fireBlock*` 与 `Program.setChanged`。
  - `ProgramEvent` 枚举/监听器派发仍在 Java（这是既有产品机制，不是新语义）。
  - 事件 11（`MEM_BLOCK_ADDED`）当前**无生产者**（D5，`ls1/CONTRACT.md:49`），需 U6/add-block 路径补产；事件 14（`MEM_BLOCK_MOVED`）保留永不发（D5）。接线时这两类不得伪造事件。
  - `fireBlockAdded` 的树投影与对象型 old/new 还原未取证（D5）；O7（分析产出）未被 U7 覆盖。
- **停车条件**：若在不新增 Java 语义的前提下无法把 detail 的 `block_id_*` 还原成监听器所需的对象型 old/new，单元 8 停车并向 lead 报告，由更高层决策；不得在壳里写还原算法。

---

### 1.9 错误码映射（跨单元统一约定）

| 码 | 内核含义 | Java 壳处理 | 既有约定锚点 |
|---|---|---|---|
| `-1` | `GN_MEM_BAD_HANDLE` / bad handle / 二次 commit / 未知 plan | 读路径 `latchNativeUnusable()`；包装 `describe(-1)` 文本；不重试 | `NativeMemoryView.java:104, :846-847`；`MemoryBlockDB.java:891-907` |
| `-2` | `GN_MEM_ILLEGAL_ARG`（null/未对齐/拒布局/未 attach）/ 结构 plan 前置拒绝 | 本地非法参数 → 与 oracle 同类型、同时机异常；`failLocally(-2)` | `:106, :848-849, :875-878`；头 `:2216-2219` |
| `-12` | `GN_MEM_NOT_IN_BLOCK`（mapped/未路由/超 2GiB 段） | **不是失败**：Java 回退既有路径（`putNative :858-882` 已用此模式），不 latch | `:112, :850-851`；`MemoryBlockDB.java:858-882` |
| `-13` | `GN_MEM_UNAVAILABLE`（manager closed/链过期/读失败） | `failFromKernel(-13)` 文本 + latch；可回退 Java 路径 | `:118, :852-854, :880-884` |
| `-101` | `GN_MEM_INTERNAL` / 内核 panic / 下call 未达 | `failLocally(-101)`；按内部错误处理 | `:120, :855-856` |
| `-9` | `GN_E_BUFFER_TOO_SMALL`（plan key 池不足） | 读取 `needed_keys` 后以更大池重试；不在 Java 计算 key 数 | 头 `:2195-2197` |
| `-14` | `GN_MEM_BAD_ROW`（列义/UTF-8/长度不一致） | 行解码失败 → 与 oracle 同异常；`describe()` 增条目 | U1 设计稿 `:228-232` |
| `-15` | `GN_MEM_BAD_SUB_KEY`（保留，未启用） | `describe()` 增条目；当前不应出现 | 同上 |
| `-5` | `GN_E_NO_SUCH_ELEMENT`（detail 查询无记录） | 视为「无详情」而非失败，不抛 | 头 `:2435-2436` |
| 表级 `-3/-1` 等 | buffer-manager 表命名空间 | **不得复用** mem 命名空间解释；`describe()` 注释 `:835-841` 已明确两者含义不同 | `:835-841` |

- `describe()`（`:842-860`）扩展必须先补 `-9/-14/-15/-5` 的中文/英文文案，所有新 wrapper 统一走 `succeed()`/`failLocally()`/`failFromKernel()`（`:870-884`），`lastError()` 永不为 null（`:822-824`）。
- 所有异常**类型与时机**对照 oracle（O3）；`MemoryAccessException`/`IOException` 等不得因接线改变类型。

---

## §2 开关与默认

- 所有新接线只在 `MemoryMapDB.isNativeMemSwitchOn()`（`:174-176`，读 `MemoryMapDB.java:56` 的 `ghidra.db.nativeMem.enabled`，`:184-191` 默认 `"false"` 且每个 memory map 采样一次）为 `true` 且 `NativeMemoryView.tryLoad() != null` 时启用；否则走既有 Java 路径（oracle）。
- **不翻产品默认**：`sampleNativeMemSwitch()` 的 `"false"`（`:185`）、`docs/programdb/tools/native-mem.init.gradle:39` 的测试期 `"true"` 均不改；init 脚本只服务测试。
- **不改 `.gbf` 布局**：`MemoryMapDBAdapterV3.java:60-70` 的 V3 schema、`:34-58` 的列常量、`FileBytesAdapterV0` 的 FileBytes 表列全部保持原样；接线只改变「谁解释 body 字节」。
- **ABI append-only**：不再 bump `GN_ABI_VERSION`、不新增错误码数值、不修改头文件已有符号/结构体；单元 0 只改 Java 侧期望值。所有新绑定位于 `ghidra_native_db.h` 现有尾部区段（`:2010-2439`）。
- **不以 Java 实现充当产品能力**：Java 引擎继续只存在于测试树；测试树静态开关 `MemoryMapDB.isMappedOracleForTests()`（U6）与新接线互不影响。

---

## §3 测试计划（先红后绿）

### 3.1 运行命令与判据口径

- 运行命令（Windows）：
  - `gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :DB:test --tests <Class>`
  - `gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests <Class>`
  - 多类可用逗号分隔或多次 `--tests`；init 脚本位置见 `docs/programdb/tools/native-mem.init.gradle:1-17`。
- **判据只取 XML 聚合**：`Ghidra/Framework/DB/build/test-results/test/TEST-*.xml` 与 `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-*.xml`；Gradle 退出码不可信（`ls1/CONTRACT.md:15, :37` 记录 `ignoreFailures=true`）。绿 = 目标 XML 中 `failures="0" errors="0"` 且对应用例数 > 0（排除全部 skipped）。
- 红阶段判据：新增/修改的用例在修复/接线前失败（或 `skipped` 因 `assumeTrue(view != null)`）——红日志必须落盘；不能用「测试不存在」冒充红。

### 3.2 每单元用例清单（先红后绿）

| 单元 | 测试类（模块） | 新增/修改用例名 | 红点 / 绿判据 | O |
|---|---|---|---|---|
| 0 | `db.NativeMemoryViewTest`（DB，扩 `:51`） | `testTryLoadAcceptsAbiMinorTwo` | 红：`tryLoad()==null`/`abiVersion()!=0x00010002`；绿：非 null 且现有布局测试 `:114/:159` 仍绿 | O2,O3 |
| 1 | `db.NativeMemoryViewBindingTest`（DB，新建） | `testAllNewSymbolsBindWithoutUnsatisfiedLinkError`、`testStructLayoutConstantsMatchHeader` | 红：符号缺失/常量不匹配；绿：全部 handle 非空、逐字段偏移与 §1.1 一致 | O1,O2 |
| 2 | `ghidra.program.database.mem.MemoryBlockRecordDiffTest`（SoftwareModeling，扩） | `testEncodeDecodeRoundTripMatchesJavaRows`、`testSubRowKeyAndParentColumnUnchanged` | 红：编码 body 与 oracle 逐字节不等；绿：块/子行 dump 一致、key 独立 | O1,O2,O4 |
| 3 | `ghidra.program.database.mem.MemoryMapAddressIndexNativeTest`（新建） | `testFindBlockMatchesJavaBinarySearch`、`testInvalidateCacheForcesRepush`、`testGenerationDetectsTornView` | 红：索引未 push/结果不一致；绿：命中/未命中/生成号语义一致 | O2,O5 |
| 4 | `ghidra.program.database.mem.MemoryBlockNativeReadTest`（扩 `:51`） | `testCrossBlockReadMatchesJavaLoop`、`testNoBytesThrowsSameMemoryAccessException`、`testNotServedResumesFromEndAddr` | 红：仍走 Java 循环/异常消息不同；绿：count/status/end_addr 与 oracle 一致 | O2,O3 |
| 5 | `ghidra.program.database.mem.MemoryMapStructureNativeTest`（新建） | `testSplitPlanCommitRebuildMatchesOracle`、`testJoinDoesNotRebuild`、`testPlanRefusalLeavesRowsUntouched`、`testByteMappedOneToOneSplitRefused` | 红：无 ABI 调用；绿：行/链/镜像与 oracle 逐项一致，O6 事件序列在单元 8 前仅校验站点数据 | O1,O2,O6 |
| 6 | `ghidra.program.database.mem.FileBytesWritePathTest`（扩 `:54`） | `testLayeredChainRecordSurvivesReload`、`testSetChainsRefusesBadLayerOrder`、`testOriginalChainReadsUnchanged` | 红：链记录未推/读回不一致；绿：分层写读回与 Java 路径一致 | O1,O2 |
| 7 | `db.NativeMemoryViewEventDetailTest`（DB，新建） | `testDetailDecodesAddrRepresentation`、`testMissingSeqYieldsNoSuchElement`、`testDetailIsReadOnly` | 红：无绑定/detail 解析错误；绿：addr1/addr2 解码与头 `:2416-2421` 一致、queue 不变 | O6 |
| 8 | `ghidra.program.database.mem.MemoryEventDispatchNativeTest`（新建） | `testBytesChangedFiresOnceWithDecodedAddresses`、`testSuppressedEventsDoNotReachProgram`、`testSplitAndJoinEventOrder` | 红：事件未派发/顺序错；绿：与 `fireBlock*` 既有序列逐条一致 | O4,O6 |

- 既有回归（必须保持绿）：`MemoryBlockWriteEquivalenceTest.java:79`（5 用例）、`NativeMemoryViewTest.java:51`（17 方法）、`MemBlockDBTest`（37/37，`ls1/CONTRACT.md:15`）、`MappedBlockExplicitFailureTest`（4/4，同前）。
- O 判据定义取自 `docs/programdb/design/t1-target-spec.md:256-264`：O1 文件字节、O2 API 返回内容与顺序、O3 异常类型与时机、O4 版本与 undo 可见效果、O5 惰性 I/O 时机、O6 事件序列、O7 分析产出。

---

## §4 证据计划

- 新建 `docs/programdb/evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md`：记录每单元的红/绿命令、目标 XML 路径与 `failures/errors/skipped/tests` 四元组、DLL sha256（由 `native-mem.init.gradle:46-61` 在测试期写入 `build/resources/main/ghidra_native_build.properties`）、`GN_ABI_VERSION` 实测值、O 判据映射、与 `ls1/CONTRACT.md:43-51` 债务条目的对应关系。
- 同目录 `logs/`：`unit0-red.log` / `unit0-green.log` … `unit8-red.log` / `unit8-green.log`，每个至少含命令行、Gradle 摘要、XML 聚合摘录；红阶段必须能看到失败用例名，绿阶段必须能看到用例数。
- 与既有单元证据的关系：D1 引用 `docs/programdb/evidence/rust-core/u1/CONTRACT.md` … `u7/CONTRACT.md` 与 `ls1/CONTRACT.md`，**不覆盖/修改**它们；单元 8 若停车，在 D1 CONTRACT 中登记停车原因与未派发事件清单。
- 本设计文档本身（`docs/programdb/design/t1-ls1-d1-shell-wiring-design.md`）在设计期保持「设计草案，未落地」状态；**实施已按本节第一条走证据契约路线**（`ls1/D1-shell-wiring/CONTRACT.md` 记录落点、偏差与四元组），本文头部状态由 DA185 回填为「已落地」，正文锚点与行号保留设计期口径（实施时须重新核实）。

---

## §5 风险 / 停车条件 / 未取证项

### 5.1 高风险项

1. **U7 事件 Java 派发边界（单元 8）**：`fireBlockAdded` 的树投影、对象型 old/new 还原、事件 11 无生产者、事件 14 永不发（`ls1/CONTRACT.md:49`）；`Program.setChanged`/`fireEvent` 是既有 Java 机制，壳只能调用不能重实现。**若无法在不新增 Java 语义的前提下还原监听器参数 → 停车**。
2. **U4 与 `initializeBlocks()`（单元 5）**：`gn_mem_rebuild_from_tables` 只重建镜像（头 `:2209-2214`），Java 对象列表仍需 `initializeBlocks()`（`:287-296`），二者顺序与 U2 索引重推必须严格定序；`removeBlock` 的禁事件窗口（`:1836-1850`）必须覆盖 commit+rebuild；否则出现双重事件、悬空索引或事件泄露。
3. **ABI 版本前置（单元 0）**：不修则所有 native memory 测试被 `assumeTrue` 静默跳过，形成「假绿」。与 U1 设计稿 `:232` 的冲突必须在证据中显式记录 supersede 关系。

### 5.2 停车条件

- 任何需要修改 `.gbf` schema、`MemoryMapDBAdapterV3.java:60-70` 列定义、`FileBytesAdapterV0` 表列，或 bump `GN_ABI_VERSION` 的需求 → 停车，交 lead 决策。
- 任何需要在 Java 实现算法（行编码、地址索引、预填、事件参数还原）才能通过测试的需求 → 停车；壳只适配。
- 单元 5 的 ByteMapped 1:1 split 返回 `-2`（D2）：按 oracle 拒绝，不补 Java 实现；若产品要求该能力 → 停车。
- 单元 6 的链记录生命周期（D7）若发现 `gn_mem_reload` 后无法在既有 `attach`/`reload` 调用点重推 → 停车。

### 5.3 未取证项（来自 `ls1/CONTRACT.md:46-51`，D1 不试图解决）

- D2：U4 ByteMapped 1:1 split `-2`（`:46`）。
- D3：A11 终态 mapped 语义下沉（`:47`）——U6 只做显式失败壳。
- D4：U1–U5 的全库 `.gbf`/`.prp` 逐字节对拍与无 JVM 真库证据，U4/U7 壳级事件/镜像对拍（`:48`）。
- D5：U7 事件 11 无生产者、14 保留、Java 派发与对象型 old/new、O7（`:49`）。
- D6：U2 有符号 space 负偏移、64 位近顶块、overlay 空间、`allAddrSet` 身份语义、`getKey` 键序可观察面（`:50`）。
- D7：U5 链记录在 reload/attach 后的重推、写非跨节点原子（`-13`）、旧记录 refs 延至 detach/reload 释放（`:51`）。

### 5.4 必须保留的 Java 侧 oracle 测试

- `MemoryBlockRecordDiffTest.java`、`NativeMemoryViewTest.java`、`MemoryBlockNativeReadTest.java`、`MemoryBlockWriteEquivalenceTest.java`、`FileBytesWritePathTest.java`、`MemBlockDBTest`、`MappedBlockExplicitFailureTest` —— 全部保留在测试树，作为对拍基准；**不得删除、不得转入产品包、不得因接线而放宽断言**。
- 任何「Java 侧仍需保留 oracle 测试」的新增点，在 D1 CONTRACT 中逐条登记。

---

## §6 附录：适配边界速查（实施自检清单）

- [ ] 本次改动是否只在 `NativeMemoryView.java`（绑定/常量/错误码）、`MemoryMapDB*.java`/`MemoryBlockDB.java`/`FileBytes*.java`/`SubMemoryBlock.java`（组参数、调 ABI、调既有事件方法）之内？
- [ ] 是否没有在 Java 复写任何 BE 编码、地址索引、跨块循环、链预填、事件参数还原算法？
- [ ] 是否没有改 schema/列义/`.gbf`、没有 bump ABI、没有改默认开关？
- [ ] 新错误码是否统一走 `describe()`/`lastError()`/`lastErrorCode()`（`:822-860`）与 `succeed/failLocally/failFromKernel`（`:870-884`）？
- [ ] `-12` 是否仍作为「Java 回退」而非失败（`:858-882`）？`-1/-13` 是否 latch（`:891-907`）？
- [ ] 单元 5 是否先 commit、再按 `rebuild` 调 `gn_mem_rebuild_from_tables`、再 `initializeBlocks()`、最后重推 U2 索引？
- [ ] 单元 8 是否只 poll/detail/调既有 `fireBlock*` 与 `Program.setChanged`，没有新事件语义？
- [ ] 红/绿判据是否取自 `Ghidra/**/build/test-results/test/TEST-*.xml` 而非 Gradle 退出码？
