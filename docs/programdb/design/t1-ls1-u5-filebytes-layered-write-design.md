# T1 LS-1 U5（A09）`FileBytes` 分层写设计文档

日期：2026-12-14（Asia/Tokyo）
状态：**设计草案（不落地）**——本文仅规定 U5 的语义边界、ABI 扩展方向、先红后绿用例与验收证据；本轮不改任何源码、测试、头文件、开关或 `.gbf`，也不发号、不排期。
依据：`docs/programdb/design/t1-ls1-memory-spec.md`（§1.1 A09、§3 U5、§4）、`docs/programdb/design/t1-foundation-spec.md`（DA173 硬约束与出口判据）、`docs/programdb/design/l2-slice-memory-design.md`（M1b、§11.11 债务）、`docs/programdb/inventory/2026-12-14-ls1-memory.md`（A09 行）、`docs/programdb/design/t1-target-spec.md` §6.1（O1/O2）。
路径约定：`docs/...`、`Ghidra/...`、`native/...` 为仓库根相对；单文件名指 `docs/programdb/design/` 同级文档。

---

## 1 范围与不做的边界

### 1.1 纳入（U5 / A09）

按 `t1-ls1-memory-spec.md:67`，U5 的完整职责是：

> 双链镜像（`original`/`layered`）ABI + `FileBytes` 分层写 + `maxBufferSize` 跨链切分；内核 `plan_write` 对 FileBytes 段的 `-12` 拒写语义保持。

具体交付语义（产品能力必须由 Rust 内核拥有，Java 只做镜像/接线与测试树对拍，DA172；`t1-foundation-spec.md:73`）：

1. 把 `FileBytes` 段的 **`original` 链与 `layered` 链**都通过 append-only ABI 交给内核；`original` 仍是读路径真相，`layered` 是写路径真相。
2. 内核写 `FileBytes` 段时，必须写进 `layered` 链；`original` 链逐字节不变，且写后的读取仍走 `original → layered` 的影子链（见 §2.2）语义，非空写能被读回。
3. 跨 `maxBufferSize` 切分按 Java oracle 的同一规则（层长 = `buffers[0].length()`，按层号/层内偏移切段，见 §2.3）；一次写跨多 buffer 层时，内核在每层对应的 `layered` 链上分别落字节，不触碰 `original`。
4. **保留**内核 `plan_write` 对仅带旧单链镜像的 `FileBytes` 段的 `-12` 拒写语义；不得为了让新路径生效而删除/放宽旧拒写（旧镜像与新语义必须靠新 ABI 区分）。
5. 保持 `t1-ls1-memory-spec.md:78` 的出口判据：U5 映射 **O1/O2**；沿用 §4 的先红后绿、append-only、无 JVM 证据、`CONTRACT.md` 证据落盘要求（`:77-83`）。

### 1.2 不纳入（硬边界）

1. **不改 `.gbf` 字节布局**（`t1-ls1-memory-spec.md:79`、`t1-foundation-spec.md:71`）。不新增表、不新增列、不改 `Sub Memory Blocks` 六列 V3 或 `File Bytes` 五列 V0 的局面；双链信息只经 ABI 传递。
2. **ABI 只 append-only**：既有 `GnMemSub`（32 字节，字段偏移 0/4/8/16/24）、`gn_mem_attach`/`gn_mem_reload`/`gn_mem_get_into`/`gn_mem_put_into` 等导出与 `GN_ABI_VERSION` 的既有含义逐字节不变（现状锚点 `ffi_mem.rs:224-257`、`ghidra_native_db.h:766-816`、`lib.rs:24-32`）。新增结构/导出只能追加，不复用、不改字段类型或偏移。
3. **不翻任何开关默认**（`t1-ls1-memory-spec.md:82`、`t1-foundation-spec.md:74`）；开关去留与翻默认另立单。
4. **不得以 Java 侧实现充当产品能力**；关开关回退只用于测试树对拍（`t1-ls1-memory-spec.md:81`、`t1-foundation-spec.md:73`）。
5. **不重做已判 R 的项**（`t1-ls1-memory-spec.md:35`）：A07（Buffer 段写）、A08（`FileBytes` 子块读）不在 U5 内。
6. **`File Bytes` 表行归 LS-4**，不属于本单元：`STAGE-INDEX.md:204` 明确该表 V0 五行列 + `FileBytesAdapterV0` 行编解码归 LS-4；本单元只消费已落盘的链 ID，不改其写入/编解码。`MemoryBlockDB` 的块字节平面与 `FileBytes` 子块读也明确不属 LS-4（`STAGE-INDEX.md:204`）。
7. **不做 mapped 子块**（A11/U6）、**不做表结构操作**（A12/U4）、**不做事件**（A14/A15/U7）、**不做字段键表**（归 `UC-C2`，`t1-ls1-memory-spec.md:40`）。
8. 本轮**只创建本设计文档**；不改源码/测试/头文件/开关，不生成证据目录（证据是后续落地单元的产出）。

### 1.3 与既有债务的关系

- `l2-slice-memory-design.md:424`：T1 债务 `gn_mem_put_into` 块级写 API 已落地（DA113；Java 接线 DA139），Buffer 段可写、`FileBytes` 段 `-12`；「双链镜像契约未做、亦非接线前置」。U5 正是补这份双链镜像契约。
- `l2-slice-memory-design.md:436-441`：2026-12-12 接线后，FileBytes/Uninitialized/mapped/unrouted 仍由 Java 分发写 layered 链，内核 `plan_write -12` 语义不变；`MemoryBlockWriteEquivalenceTest` tests=5。U5 交付后，FileBytes 段可改由内核服务，其他段的语义保持。
- `docs/programdb/inventory/2026-12-14-ls1-memory.md:19`：A09 的实现归属仍是 `J`，终态归属是「需扩 ABI（双链镜像）」，阻塞原因是「T5 双链镜像契约未立；`-12` 拒写是有意保护而非缺陷」。本设计为扩 ABI 提出具体形态，**不登记「终态留 Java」**，因此不触发 `t1-ls1-memory-spec.md:84` 的终态归属登记门槛（若后续选择 Java-first，必须先补 §1.3 与 `t1-target-spec.md` §9.2 登记）。

---

## 2 Java oracle 事实（逐条写死，精确到 file:line）

### 2.1 `FileBytes` 的双链字段与装载

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytes.java:38` `private DBBuffer[] originalBuffers;`；`:39` `private DBBuffer[] layeredBuffers;`。
- `FileBytes.java:51-75` `synchronized boolean refresh(DBRecord record)`：
  - `:60` 从 `FileBytesAdapter.BUF_IDS_COL` 取 original 链 ID 数组；`:63-66` `originalBuffers[i] = adapter.getBuffer(bufferIds[i]);`。
  - `:68` 从 `FileBytesAdapter.LAYERED_BUF_IDS_COL` 取 layered 链 ID 数组；`:70-73` `layeredBuffers[i] = adapter.getBuffer(bufferIds[i], originalBuffers[i]);`，即 **layered DBBuffer 以 original DBBuffer 为 shadow**：未显式写过的字节回退到 original，写过的字节只在 layered。
- `FileBytesAdapter.java:104-109` `getBuffer(int)` → `handle.getBuffer(bufferID)`；`:119-124` `getBuffer(int,DBBuffer shadowBuffer)` → `handle.getBuffer(bufferID, shadowBuffer)`；后者由 `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:1076-1079` 构造 `new DBBuffer(this, new ChainedBuffer(bufferMgr, id, shadowBuffer.buf, 0))`，是 shadow 链接的真实落点。
- 链元信息：`FileBytes.java:114-116` `getLayerCount()` = `originalBuffers.length`；`:124-126` `getLayerSize()` = `originalBuffers[0].length()`；`:135-137` `getOriginalChainId(int layer)` = `originalBuffers[layer].getId()`（`getId()` 见 `Ghidra/Framework/DB/src/main/java/db/DBBuffer.java:88-92`）；`:147-149` `isShadowSparse(layer)` = `layeredBuffers[layer].countAllocatedDataNodes() == 0`。**现状没有 `getLayeredChainId(int layer)` 的公开方法**（oracle 事实清单见 §8）。

### 2.2 读走 original、写进 layered：逐条钉死

| 语义 | 精确 Oracle |
|---|---|
| 原字节读 | `FileBytes.java:200-203` `getOriginalBytes(...)` → `getBytes(originalBuffers, offset, b, off, length)`；`:238-240` 另一重载同。 |
| 现字节读（修改后） | `FileBytes.java:158-161` `getModifiedByte` → `getByte(layeredBuffers, offset)`；`:185-188` `getModifiedBytes` → `getBytes(layeredBuffers, ...)`。 |
| 单字节写 | `FileBytes.java:263-279` `putByte`：`checkValid()` :265；`offset < 0 || offset >= size` → `IndexOutOfBoundsException` :267-269；`int maxBufferSize = layeredBuffers[0].length();` :274；`dbBufferIndex = offset / maxBufferSize` :276；`localOffset = offset % maxBufferSize` :277；`layeredBuffers[dbBufferIndex].putByte(localOffset, b);` :278。**不写 originalBuffers。** |
| 区间写 | `FileBytes.java:292-294` `putBytes(offset,b)` → `putBytes(offset,b,0,b.length)`；`:309-348` `putBytes(offset,b,off,length)`：`checkValid()` :312；`b == null` → `NullPointerException` :314-316；`off/length` 越界 → `IndexOutOfBoundsException` :317-319；`length == 0` → 返回 0 :320-322；`length = (int)Math.min(length, size - offset)` :325；`:333` `maxBufferSize = layeredBuffers[0].length()`；`:338-346` 循环按层切分，`layeredBuffers[dbBufferIndex].put(localOffset, b, byteArrayOffset, writeLen)` :342，**从不写 originalBuffers**；`:347` 返回请求长度。 |
| 失败时异常 | `FileBytes.java:243-247` `checkValid()` 在 `invalid == true` 时抛 `ConcurrentModificationException`；`:249-251` `invalidate()` 置位。`MemoryBlockDB.java:1104-1107` 的 `putBytes` 捕获 `IOException` 后 `checkValid(); memMap.dbError(e);`，故 Java 的 DB IO 错误走 `memMap.dbError`，不在此 ABI 内新增异常码。 |
| 子块路径 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytesSubMemoryBlock.java:34-36` 构造时读 `fileBytesID`、`fileBytesOffset`，并 `adapter.getMemoryMap().getLayeredFileBytes(fileBytesID)`（取 layered 视图）；`:100-103` `getByte` → `fileBytes.getModifiedByte(fileBytesOffset + offsetInSubBlock)`；`:106-111` `getBytes` 截断后 → `getModifiedBytes(...)`；`:114-117` `putByte` → `fileBytes.putByte(fileBytesOffset + offsetInSubBlock, b)`；`:120-125` `putBytes` 截断后 → `fileBytes.putBytes(fileBytesOffset + offsetInSubBlock, b, off, len)`。因此 `MemoryBlockDB.java:1079-1110` 的 `putBytes` Java 分发（`subBlock.putBytes` :1100）最终落到 `FileBytes.putBytes` 的 layered 链。 |

### 2.3 `maxBufferSize` 与跨链切分规则

- `FileBytesAdapter.java:34` `static final int MAX_BUF_SIZE = 1_000_000_000;`；`:43` 测试可改的 `maxBufSize`；`:126-128` `getMaxBufferSize()`；`:130-133` `setMaxBufferSize(int)`（**仅测试用**）。
- `FileBytesAdapterV0.java:181-198` `createBuffers`：`bufCount = size / maxBufSize` :182；`sizeLastBuf = size % maxBufSize` :183；余数 > 0 则 `bufCount++` :185-188，否则 `sizeLastBuf = maxBufSize` :189-192；前 `bufCount-1` 个 `handle.createBuffer(maxBufSize)` :195-197，末个 `handle.createBuffer(sizeLastBuf)` :198。即 **层 0..n-2 等长 `maxBufferSize`，层 n-1 为余数或恰好满长**。
- `FileBytesAdapterV0.java:153-159` `createLayeredBuffers`：`layeredBuffers[i] = handle.createBuffer(buffers[i]);` :156，逐层等长影子链；`:76-93` `createFileBytes` 的落盘顺序：`createBuffers` :78 → `createLayeredBuffers` :79 → `NativeWriteCounters.recordCreate(size, buffers.length, layeredBuffers.length)` :80 → `BUF_IDS_COL` 写 original ID :87 → `LAYERED_BUF_IDS_COL` 写 layered ID :88 → `table.putRecord(record)` :89。此顺序是 O1 字节相等的锚点。
- 读写共用同一层定位：`FileBytes.java:350-367` `getByte(DBBuffer[] buffers,long)` 以 `buffers[0].length()` 为 `maxBufferSize` :362、`dbBufferIndex = offset / maxBufferSize` :364、`localOffset = offset % maxBufferSize` :365；`:369-394` `getBytes(DBBuffer[] buffers,...)` 同规则 :390-394，并把 `length` 截到 `size - offset` :382。写路径 `:333-342` 与之逐字同构。
- 内核现状的切分锚点：`FileBytesSubMemoryBlock.java:63-97` `getNativeSegments()` 用 `layerCount`/`layerSize` :65-66，任一层 `!isShadowSparse(layer)` → `return null` :74-78（有 layered 覆盖就不给 read image）；逐层 `:83-95`：`layer = offsetInFile / layerSize` :84、`withinLayer = offsetInFile % layerSize` :88、`take = min(remaining, layerSize - withinLayer)` :89，每段 `SubNativeSegment(SUB_TYPE_FILE_BYTES, fileBytes.getOriginalChainId(layer), take, blockOffset, withinLayer)` :90-91。`SubMemoryBlock.java:260-262` record 定义 `(kind, chainId, byteLen, blockOffset, chainBase)`，`:240-244` 基类默认 `chainBase = 0L`。
- 类型编码：`MemoryMapDBAdapterV3.java:56-58` `2=Buffer, 3=Uninitialized, 4=FileBytes`；`MemoryMapDBAdapter.java:75-77` 同常量；内核镜像枚举对应值见 `ffi_mem.rs:236-240`、`mem.rs:24`。

### 2.4 写入时分层链的更新顺序（写死）

1. 壳侧 `putBytes`：`MemoryBlockDB.java:1090-1094` 先试 native（仅 Buffer 段，见 §3.3）；否则 `:1098-1102` 逐子块 `subBlock.putBytes(...)`，在 `FileBytesSubMemoryBlock.java:124` 转到 `FileBytes.putBytes`。
2. `FileBytes.putBytes`：`FileBytes.java:312` `checkValid()` → `:314-322` 参数边界 → `:325` 截到文件大小 → `:333` 取层长 → `:338-346` **按层序**逐段写 layered 链；写请求可跨多个 layer/子块，但只在 `layeredBuffers` 上写；`originalBuffers` 从不更新，仍保留导入原值（`FileBytes.java:253-257` 注释确认「original byte can still be accessed」）。
3. 结果可见性：同一 `FileBytes` 上 `getModifiedByte/getModifiedBytes` 走 layered（`FileBytes.java:158-161`、`:185-188`），`getOriginalBytes` 走 original（`:200-203`）。因此内核写必须同时保持「original 不变 + layered 覆盖生效」，否则 O1/O2 都会偏离。
4. 结构变更（split/join/convert）属 U4，不在本单元；但镜像失效入口已存在：`MemoryBlockDB.java:1035-1040` `markNativeImageDirty()`，U5 需沿用其时机而非另建失效通道。

---

## 3 Rust 现状（精确行号）

### 3.1 `gn_mem_*` 双链镜像的真实形状：目前是**单链镜像**

- `native/ghidra-native/src/db/ffi_mem.rs:224-257`：`#[repr(C)] pub struct GnMemSub { kind:u32, chain_id:i32, byte_len:i64, block_offset:u64, chain_base:u64 }`，size 32 / align 8，偏移 0/4/8/16/24（测试断言 `:1513-1519`）。`:242-248` 注释说明 `chain_base` 是段在链内的窗口起点；`:236-240` `kind` 直接用持久化 `V3_SUB_TYPE_COL` 的值 `0..=4`。
- `native/ghidra-native/src/db/mem.rs:35-69` `SubKind`（`FileBytes = 4`）；`:95-102` `SubBlock { kind, chain_id, byte_len, block_offset, chain_base }`；`:104-116` `Span { kind, chain_id, chain_offset, len }`；`:118-127` `BlockImage`；`:148-193` `new()` 校验（必须覆盖 [0, byte_len)、正长、`chain_base >= 0` 且无溢出；`:141-147` 明确**无法验证 chain 长度边界**，靠 Java 切段时保证）；`:224-268` `resolve()`，`:265` `chain_offset = chain_base + local`，`:267-270` 构造 Span。
- `ffi_mem.rs:385-469` `decode_image`：把 `GnMemSub` 转为 `SubBlock`，`u64→i64` 溢出拒绝（`:442-459`），`kind` 越界拒绝（`:429-439`）。
- `ffi_mem.rs:471-490` `image_chain_ids`：`Buffer` 与 `FileBytes` 都只收 `sub.chain_id` 一个 ID；`:475-477` 注释明说 `FileBytes` 段字节在 `originalBuffers[layer]`，读取需要它；**没有 layered 链 ID 的位置**。
- `ffi_mem.rs:492-529` `open_chains`：每个 distinct chain id 取一个 owner ref；`:620-634` `gn_mem_attach`/`gn_mem_reload` 共用 `put_image`（`:556-601`），`:647-664` `gn_mem_detach` 释放 owner ref。
- Java 镜像：`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:133-149` `SUB_KIND_UNROUTED=5` 与 32 字节布局常量；`:320-334` `record SubSpec(int kind,int chainId,long byteLen,long blockOffset,long chainBase)`（四参兼容构造 :331-333）。**无 layered 字段**。
- 结论：当前 ABI 每段只能命名一条链，且镜像推送的是 `original` 链 ID（`getNativeSegments()`：`FileBytesSubMemoryBlock.java:90-91`）；这正是 `-12` 的根因，也是 A09「存储缺口（File Bytes 双链）」的字面含义。

### 3.2 `-12` 拒写点

- `ffi_mem.rs:186-195` `GN_MEM_NOT_IN_BLOCK = -12`（刻意的策略码，区别于 `-13` GN_MEM_UNAVAILABLE :196-208）与 `:342-345` `not_in_block()`。
- `ffi_mem.rs:805-827` `plan_write`：`plan_spans` 后先拒 `Uninitialized` :807-816，再拒 `FileBytes` :817-825；错误文案「image names the original chain, but the shell writes that segment to its layered chain」:818-823。
- `ffi_mem.rs:841-872` `put_spans`：只写 `span.chain_id` 一条链，`:849` `m.with_chained(span.chain_id, ...)`；`:829-834` 注释确认没有 FileBytes span 能到这里。
- `ffi_mem.rs:874-953` `gn_mem_put_into` 与 `put_into_checked`：参数检查 :917-928、`plan_write` :929-932、零长/越界尾 :933-938、成功返回 `total` :949-951。既有红测 `ffi_mem.rs:2681-2716` `put_into_refuses_file_bytes_bytes` 断言 `-12` + 错误文案 + original 链零改动，必须**继续存在并通过**。
- Java 侧 `NativeMemoryView.java:502-511` 的 `putInto` 文档写明同样语义；`:520-558` `putInto`（参数检查、调用、错误映射），`:569-584` `zeroLengthPut`。

### 3.3 Java 侧 `NativeMemoryView` 与写接线

- ABI 绑定：`NativeMemoryView.java:92/98` 期待 major/minor 1.1；错误码常量 `:104-120`（`-1/-2/-12/-13/-101`）；`:178-188` FFM handles；`:198-229` 方法句柄表（`gn_mem_attach` :198-200、`gn_mem_reload` :201-203、`gn_mem_detach` :204-205、`gn_mem_get_into` :206-208、`gn_mem_put_into` :209-211、`gn_mem_file_bytes_hits` :212-213）；`:244-254` `tryLoad()`、`:256-289` `load()`（版本不匹配 refuse :272-278）。
- 写入接线：`MemoryBlockDB.java:798-817` `canRouteWriteToNative` 只允许 `BufferSubMemoryBlock` :809-811 且有 `getNativeSegments() != null` :812-814；`:832-856` `putNative`（`pushNativeImage` :836、`view.putInto` :841、成功计数 :844-845）；`:916-940` `pushNativeImage`、`:1001-1018` `buildNativeImage`（每段 `new NativeMemoryView.SubSpec(kind, chainId, byteLen, blockOffset, chainBase)` :1013-1014；无 nativeSegments 的段用 `SUB_KIND_UNROUTED` + chain -1 :1008-1010）；`:1035-1040` `markNativeImageDirty`；`:1061-1077` `putByte`、`:1079-1110` `putBytes`。
- 读侧镜像背景（M1b，不重做）：`MemoryBlockDB.java:635-656` `canRouteToNative` 在 FileBytes 无 segments 时 `countFileBytesSkipped()` 返回 false；`l2-slice-memory-design.md:100-133` 是 M1b 的设计/证据。
- 开关：`MemoryMapDB.java:56` `NATIVE_MEM_PROPERTY = "ghidra.db.nativeMem.enabled"`；`:150-151` `isNativeMemSwitchOn()`；`:160-166` `sampleNativeMemSwitch()` 默认 `"false"` :161。U5 不改默认值。

---

## 4 拟新增/改动的 append-only ABI 与实现落点（**设计方向，本轮不落地**）

> 原则：保留现有 `GnMemSub`/`gn_mem_attach`/`gn_mem_reload`/`gn_mem_get_into`/`gn_mem_put_into` 的字节形状与语义；**只追加新结构、新导出、新版本常量**，让新旧镜像可被内核区分，从而同时满足「旧镜像 FileBytes 继续 `-12`」与「新镜像 FileBytes 写 layered」。

### 4.1 ABI 追加（头文件、Rust、Java 三处对应）

1. **新结构 `gn_mem_file_bytes_chain`（append-only 记录）**：`{ int32_t layer; int32_t original_chain_id; int32_t layered_chain_id; int64_t layer_size; }`（字段与长度以最终头文件为准；本设计只固定语义：一个 layer 的两条链 ID + 层长，顺序与 `FileBytesAdapterV0.java:181-198` 的层序一致）。`native/ghidra-native/include/ghidra_native_db.h` 在现有 `gn_mem_sub`（`:766-774`）之后追加定义；不修改既有结构一个字节。
2. **新导出 `gn_mem_set_file_bytes_chains(gn_handle bm, int32_t block_id, const gn_mem_file_bytes_chain *chains, int32_t count)`**：在 `ghidra_native_db.h:816` 之后追加声明；与 `gn_mem_attach`/`gn_mem_reload` 同风格（镜像先 attach 再 set chains；count==0 表示清空；错误码沿用 `-1/-2`）。Rust 落点：`ffi_mem.rs` 在 `put_image`/`gn_mem_attach`（`:556-634`）附近追加解码、校验与 `MemStore` 内的新 map（`block_id → Vec<FileBytesChain>`），并在 `gn_mem_detach`（`:647-664`）清理该 map。
3. **新导出 `gn_mem_has_file_bytes_chains(gn_handle bm, int32_t block_id) -> int32_t`**（或等价 probe）：让 Java 与测试可判定镜像是否带双链，避免只看 ABI 版本误判。
4. **版本处理**：`lib.rs:24-32` `GN_ABI_VERSION = 0x0001_0001` 与 `NativeMemoryView.java:92/98` 的 1.1 期待值**不改**；新能力靠新导出存在性/新结构探测，旧消费者逐字节不变（append-only 纪律，`t1-foundation-spec.md:71`）。若最终选择 bump minor，必须证明旧消费者仍能按 1.1 字节读取且不会被新版拒绝——这是落地前置裁决项（§7）。
5. 不新增任何持久化表/列；`File Bytes` 表的 `BUF_IDS_COL`/`LAYERED_BUF_IDS_COL`（`FileBytesAdapter.java:36-40`）已含两串 ID，只是当前 `getOriginalChainId`（`FileBytes.java:135-137`）只暴露 original，需 Java 侧补 getter（见 4.3）。

### 4.2 内核实现落点

1. `ffi_mem.rs`：追加双链 map 与 setter/probe；`image_chain_ids`（`:483-490`）扩展为「对带双链的 FileBytes 段同时拥有 original 与 layered 链的 owner ref」，沿用 `open_chains`（`:507-529`）的 ref 语义与 detach 归还。
2. `mem.rs`：`SubBlock`（`:95-102`）与 `Span`（`:111-116`）**保持形状不变**；新增一个并行的 `FileBytesChain` 记录与 `BlockImage` 的关联（不把新字段塞进 `GnMemSub`）。`BlockImage::new` 校验扩展为「若镜像含 FileBytes 段但缺对应双链记录，仍可 attach，但写时按旧 `-12` 处理」。
3. `plan_write`（`:805-827`）改为：
   - 旧路径（无双链记录）：原样返回 `-12`，文案与 `put_into_refuses_file_bytes_bytes`（`:2681-2716`）保持兼容；
   - 新路径（有双链记录）：FileBytes 段不再拒写；为每段选择 **layered_chain_id** 作为写目标，写偏移 = `chain_base + (block offset - segment.block_offset)`（与 `resolve` :265 同一规则），原 `original_chain_id` 只用于读路径校验/持有；
   - `Uninitialized` 拒写（`:807-816`）保持。
4. `put_spans`（`:841-872`）按 Span.kind 分派：Buffer 仍写 `span.chain_id`；FileBytes 新路径写 layered 链；段边界切分沿用 `BlockImage::resolve`（`:224-268`），因此跨 `maxBufferSize` 层的切分由 Java 推送的多个 FileBytes 子段自然表达（每段一个 layer 的 `chain_base = withinLayer`，见 §2.3），内核无需知道 `maxBufferSize` 常量本身。
5. 写原子性/部分写语义保持：失败仍返回 `-13`（`:855-868`），不返回短计数；Java 的 `nativeOutcome` 回落整段重写的现有逻辑（`MemoryBlockDB.java:819-824` 注释）继续有效。
6. 错误与计数：`GN_MEM_NOT_IN_BLOCK` 保持 `-12`（不复用/不改义）；`NATIVE_SERVED_WRITES` 计全成功写（`MemoryBlockDB.java:844-845`），FileBytes 段被内核服务后应计入同一计数口径，需在对拍用例中验证（§5）。

### 4.3 Java 接线落点（落地阶段，本轮不改）

1. `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`：在方法句柄表（`:198-229`）追加新导出的 binding；追加 `setFileBytesChains`/`hasFileBytesChains` 封装，沿用 `failLocally`/`failFromKernel` 错误映射（`:520-558` 同款）。`SubSpec`（`:320-334`）与 `SUB_KIND_*`/`SUB_BYTES`（`:133-149`）保持不动。
2. `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytes.java`：追加 `int getLayeredChainId(int layer)`（仿 `:135-137` 的 `getOriginalChainId`）与必要的层长访问；**不改** `putByte`/`putBytes` 的产品语义（它们继续是 oracle 与回退路径）。
3. `MemoryBlockDB.java`：`buildNativeImage`（`:1001-1018`）在推 image 后追加一次 `setFileBytesChains`（数据取自当前 `FileBytes` 视图的 original/layered ID 数组）；`pushNativeImage`（`:916-940`）保持「push + 返回成功」的契约；`canRouteWriteToNative`（`:798-817`）扩展为「FileBytes 段且 probe 返回 true 时允许整段路由」，仍要求 `getNativeSegments() != null`；路由失败仍按 `putNative` → Java 分发的现有回退（`:1090-1102`）。
4. 开关 `NATIVE_MEM_PROPERTY` 默认 `false`（`MemoryMapDB.java:56`、`:160-166`）不动；新路径在同一开关下生效，关开关时对拍仍走 Java。

---

## 5 先红后绿用例清单 + O 判据映射（O1/O2）

> 先红：以下用例在**当前代码**（单链镜像、`plan_write` 对 FileBytes 一律 `-12`）必须失败或记录到空缺；落地后转绿。红测不得用「Java fallback 成功」冒充绿：必须观测到内核计数/链内容变化。

| # | 用例（落地阶段实现） | 红态（当前） | 绿态判据 | O 映射 |
|---|---|---|---|---|
| R1 | ABI append-only 结构守卫：Rust `size_of/offset_of` 断言（现有 `ffi_mem.rs:1513-1519`）+ 新 `gn_mem_file_bytes_chain` 布局断言；Java `SUB_BYTES=32`/偏移断言（`NativeMemoryView.java:136-148`） | 新结构/导出不存在 → 编译或符号查找失败 | 既有 32 字节布局断言逐条仍过；新结构独立通过，旧 `gn_mem_sub` 字节不变 | O1（文件布局） |
| R2 | 旧镜像 FileBytes 写仍 `-12`：`put_into_refuses_file_bytes_bytes`（`ffi_mem.rs:2681-2716`）原样执行 | 已绿（守卫，非红） | 仍绿；错误文案含 `file-bytes`/`layered chain`，original 链零改动 | O1/O2（拒写保真） |
| R3 | 新双链镜像：Rust FFI 用例构造 original+layered 两链（层长人为取小以覆盖跨层），`gn_mem_set_file_bytes_chains` 后 `gn_mem_put_into` 跨 2 层写 | `-12`（`plan_write :817-825`） | 返回完整字节数；用 `gn_chained_get` 查 **layered** 链两段均写入，**original** 链逐字节不变 | O1/O2 |
| R4 | 双链读回一致性：R3 后 `gn_mem_get_into` 读同范围 | 单链镜像下读 original，写被拒，读回旧值 | 读回写值（layered 覆盖生效）；未覆盖的邻字节仍读 original（shadow 语义 `DBHandle.java:1076-1079`） | O2 |
| R5 | Java 端到端差分（测试树对拍）：构造 FileBytes 块，分别用纯 Java 路径与内核路由写同序列；比较 `getModifiedBytes`/`getOriginalBytes` 与保存后 `.gbf`/`.prp` | 内核路由不服务 FileBytes，`getNativeServedWrites()` 增量为 0（守卫显示未服务） | 两条链内容逐字节相同；`.prp`/`.gbf` 逐字节相同；内核写计数增量 > 0（证明 Java 未充当产品能力） | **O1 + O2** |
| R6 | `maxBufferSize` 边界：写范围恰好跨 `layer` 边界（用测试钩子 `FileBytesAdapter.setMaxBufferSize`，`FileBytesAdapter.java:130-133`，仅测试树）；校验每段落在正确 layer 的 layered 链、`chain_base = withinLayer` | 路由被拒/只覆盖单段 | 段边界与 `FileBytes.java:338-346` 的切分逐段一致；写后 `getModifiedBytes` 与 Java oracle 相同 | O1/O2 |
| R7 | 异常与边界保真（O3 只作旁证，本单元出口仍按 O1/O2）：`putByte/putBytes` 的 `IndexOutOfBoundsException`/`NullPointerException`/`ConcurrentModificationException` 路径（`FileBytes.java:243-247`、`:267-269`、`:314-319`） | Java oracle 已有 | 内核路由不改变异常类型/时机；同一非法输入在同一步抛同类异常 | O2（API 返回值/语义保真；O3 旁证不单独出口） |
| R8 | 无 JVM 读证据：按 §6 用 `dbdump --verify` + `verify-nojvm-read.ps1` 读回 R5 写出的库 | 无对应双链镜像 → 无法证明 | 无 JVM 读出写后的 FileBytes 字节与 Java oracle 一致 | O1/O2 |

**O1/O2 判定原文**（`t1-target-spec.md:258-259`）：O1 =「同输入、同操作序列产出的 `.prp`/`.gbf` 逐字节相同」；O2 =「记录/键/行/对象返回值与迭代顺序逐条相同」。U5 的出口映射为 O1/O2（`t1-ls1-memory-spec.md:78`）。R5/R6 是主判据，R2/R3/R4 是内核机理判据，R8 是无 JVM 证据；任一失败即不出口。

---

## 6 无 JVM 证据计划

沿用 `t1-ls1-memory-spec.md:80` 与 `t1-foundation-spec.md:72`：

1. 产出落点：`docs/programdb/evidence/rust-core/u5-filebytes-layered-write/CONTRACT.md`（规格 `:83` 的 `<unit>` 占位；本轮不创建）。
2. 步骤：
   - 用 R5 的 Java 对拍在测试树写出一个含 FileBytes 分层写的 `.gbf/.prp` 样本（记录写序列与两条链 ID）；
   - 调用 `native/ghidra-native/target/release/dbdump.exe <Db> --verify <oracle>`（`docs/programdb/tools/verify-nojvm-read.ps1:27`、`:88`；脚本要求 db 与 oracle 文件存在 :26/:41，headless 启动 :44-47，`TableDigest.java` 产 DIGEST 行 :63）；
   - 脚本比对 FNV digest 与 Java 源（`:69-74`）、回显 sha256 校验（`:101-104`）、写出报告与 `verify.txt`（`:115-124`），退出码 `:130`；
   - 追加一条「无 JVM 读 FileBytes 分层写后的字节」断言：用 Rust FFI 测试直接 attach 双链镜像、写 layered、再读回，与 oracle 文件逐字节比（不启动任何 JVM）。
3. 通过标准：`verify-nojvm-read.ps1` 退出码 0；报告显示表/行 digest 与 Java oracle 相同；FileBytes 分层写后的字节在无 JVM 进程内读回一致；证据目录记录「搬运了什么、钉住哪些不变量、哪些未覆盖」（`t1-ls1-memory-spec.md:83`）。

---

## 7 风险 / 停车条件 / 未取证项

### 7.1 风险

1. **ABI 兼容风险**：`GnMemSub` 已被 Java 与 Rust 双方按 32 字节断言（`ffi_mem.rs:1513-1519`、`NativeMemoryView.java:136-148`）；任何「往里加字段」会破坏既有消费者。停车：若最终方案无法做到纯 append-only，停止并回报 owner，不得改既有结构。
2. **old `-12` 语义回归**：R2 是硬守卫；若新路径导致旧镜像被误判为可写，original 链会被覆盖（数据损坏，`ls1-mem-blocker-adjudication-2026-12-11.md` §2 / `l2-slice-memory-design.md:424` 的 B1 裁定）。停车：R2 失败立即停止。
3. **shadow 链读语义丢失**：写入 layered 后，读必须仍能回退到未覆盖的 original 字节（`DBHandle.java:1076-1079`）。内核目前 `resolve` 只读一条链；若双链写后读路径改为只看 layered，未覆盖字节会读成 0/空。停车：R4 失败即停。
4. **owner ref / 生命周期**：每条链需独立 owner ref（`:483-529`），`gn_mem_detach` 需归还（`:647-664`）；漏归还会导致 ChainedBuffer 泄漏，多归还会导致 `-13`。
5. **层长与 chain_base 的边界**：内核 `BlockImage::new` 明确不校验窗口是否越出链长（`mem.rs:141-147`），完全依赖 Java 按 `FileBytesAdapterV0.java:181-198` 切段；若 Java 推送的 `chain_base/take` 与层长不一致，会写越界或写错层。R6 必须覆盖。
6. **写部分失败的语义**：`-13` 可能留下已写前缀（`ffi_mem.rs:836-840`/`:855-868`），Java 现有整段回退重写是安全的（`MemoryBlockDB.java:819-824`），但 FileBytes 的 layered 覆盖会因此重复写同值——需确认幂等（写同字节到 layered 不改变 original，应安全）。未取证项见 7.3。
7. **开关与产品能力**：默认关（`MemoryMapDB.java:161`）；若只靠打开开关才能过 R5，不计出口（DA172）。R5 要求在现有默认下内核确实服务（或以测试树显式打开但不改默认的方式证明）。

### 7.2 停车条件

- 任何 §1.2 硬边界被触碰（改 `.gbf`、改既有 ABI 字节、翻默认、Java-only 充当能力）→ 停车。
- R2（旧 `-12` 守卫）或 R4（shadow 读回）失败 → 停车。
- `ghidra_native_db.h` 无法以 append-only 方式追加双链结构/导出 → 停车并请 owner 裁决。
- 双链信息无法从已落盘的 `File Bytes` 表行取得（`:87-88` 两列 ID 已存在，但需确认 `FileBytes` 装载时两数组对齐）→ 停车并回退到「需存储侧补 getter」的依赖单。

### 7.3 未取证项（本设计未确认，落地前必须补证）

1. **分层链 ID 的 Java 访问器**：`FileBytes.java` 有 `getOriginalChainId`（`:135-137`）但**未见 `getLayeredChainId`**；`getLayerCount/getLayerSize`（`:114-126`）已有。需在落地前确认是否已有其他访问器或必须新增（本设计按「需新增」规划）。
2. **layered 链 ID 与 original 链 ID 数组的一一对应**：`refresh`（`:60-73`）按同一索引装载，但 `BinaryCodedField` 的实际 ID 序列是否恒等长/同序，需由 R5/R6 的 dump 取证确认。
3. **ABI 版本策略**：是否 bump minor（当前 1.1，`lib.rs:32`、`NativeMemoryView.java:92/98`）还是靠导出存在性探测，需 owner/契约裁决；本设计倾向「不 bump，靠新导出探测」以最小化兼容面。
4. **`-13` 后重复写 layered 的幂等性**：见 7.1.6，需用 R5 的部分失败注入用例取证。
5. **无 JVM 工具对 FileBytes 分层写的覆盖度**：`verify-nojvm-read.ps1` 现只做表 digest 比对（`:63-104`）；读回写后字节的断言需新增脚本/用例（本设计只列计划，不在本轮实现）。
6. **「File Bytes 表行归 LS-4」与 U5 的交接面**：`STAGE-INDEX.md:204` 已界定，但 `FileBytesAdapterV0` 的写侧在 LS-4 是「写留 Java 且仅初始化期」（`STAGE-INDEX.md:204`）；U5 是否需要在初始化期之外更新 `LAYERED_BUF_IDS_COL` 需与 LS-4 债务对齐——本设计按「不改表、不改列值，只用已落盘 ID」处理。

---

## 8 精确行号引用与事实清单

> 以下均为本轮实读核实；行号以仓库当前 HEAD 为准。路径前缀省略时见「路径约定」。

**规格/文档**
- `docs/programdb/design/t1-ls1-memory-spec.md`：`:4` 已采纳/不改代码布局；`:35` A07/A08 不重做；`:67` U5 行；`:71` U0–U7 编号；`:73` 顺序 U1→U5；`:77-84` 出口判据（先红后绿 / U5→O1/O2 / 不改 gbf+append-only / 无 JVM / DA172 / 不翻开关 / CONTRACT.md / 终态登记）。
- `docs/programdb/design/t1-foundation-spec.md`：`:4` 状态；`:57` G1 行含「ABI 须 append-only」；`:69-74` 出口判据；`:106-107` 三条硬要求不写代码。
- `docs/programdb/design/t1-target-spec.md:258-259`：O1/O2 原文。
- `docs/programdb/STAGE-INDEX.md:200` LS-1（M1/M1b/M2-lite/M3 状态）；`:204` LS-4（File Bytes 表归属；MemoryBlockDB 与 FileBytes 子块读不属 LS-4）。
- `docs/programdb/design/l2-slice-memory-design.md:424` T1 债务落地与双链镜像未做；`:436-441` 2026-12-12 Java 接线订正与 FileBytes 继续 `-12`。
- `docs/programdb/inventory/2026-12-14-ls1-memory.md:17` A07；`:18` A08；`:19` A09（J、O1/O2、需扩 ABI、阻塞）；`:38` A09 摘要；`:83` DA176 后计数。
- `docs/programdb/tools/verify-nojvm-read.ps1:26/27/41/44-47/63/69-74/88/101-104/115-124/130`：无 JVM 工具流程。
- `native/ghidra-native/src/db/ffi_mem.rs:709-774` `plan_spans`（`:727-736` FileBytes 计数；`:737-753` mapped/unrouted 拒写；`:754-765` `-13`；`:766-773` 32 位偏移拒写）；`:780` `plan_read`；`:1044` `gn_mem_get_into`。

**Java oracle**
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytes.java`：`:38-39` 双数组；`:51-75` refresh（`:60/:63-66/:68/:70-73`）；`:114-116/:124-126/:135-137/:147-149` 元信息；`:158-161/:185-188` 修改后读；`:200-203/:238-240` 原字节读；`:243-247/:249-251` 失效异常；`:253-257` 注释；`:263-279` putByte；`:292-294/:309-348` putBytes；`:350-367/:369-394` 读 helper 的层切分。
- `FileBytesAdapter.java`：`:34/:43/:104-109/:119-124/:126-133`。
- `FileBytesAdapterV0.java`：`:76-93`（`:78/:79/:80/:87/:88/:89`）；`:153-159`（`:156`）；`:181-198`。
- `FileBytesSubMemoryBlock.java`：`:34-36`；`:63-97`（`:65-66/:67-73/:83-95/:90-91`）；`:100-103/:106-111/:114-117/:120-125`。
- `SubMemoryBlock.java:240-244/:260-262`；`MemoryMapDBAdapterV3.java:56-58`；`MemoryMapDBAdapter.java:75-77`。
- `MemoryBlockDB.java`：`:135-137` 计数；`:635-656` 读路由；`:777-817` 写路由文档+实现；`:819-856` putNative/回退；`:916-940` pushNativeImage；`:1001-1018` buildNativeImage；`:1035-1040` dirty；`:1055-1110` putByte/putBytes。
- `MemoryMapDB.java:56/:63/:150-151/:160-166`（开关默认 `"false"`）。
- `DBHandle.java:1060-1063/:1076-1079`；`DBBuffer.java:88-92/:101-105`；`ChainedBuffer.java:280-289`（shadow native backend）。
- `NativeMemoryView.java:92/98/:104-120/:133-149/:178-188/:194-229/:244-289/:320-334/:502-558/:569-584`。

**Rust**
- `native/ghidra-native/src/db/ffi_mem.rs`：`:9/:82-92` 文件头语义；`:183-208` 错误码；`:218-257` GnMemSub 与布局注释；`:385-469` decode_image；`:471-490` image_chain_ids；`:492-529` open_chains；`:556-634` put_image/attach/reload；`:647-664` detach；`:709-774` plan_spans；`:780` plan_read；`:785-827` plan_write（`:817-825` FileBytes 拒写）；`:829-872` put_spans；`:874-953` gn_mem_put_into；`:1044` gn_mem_get_into；`:1119-1132` hits；`:1513-1519` 布局断言；`:2681-2716` FileBytes 拒写红/守卫测试；`:2718-2742` Uninitialized 拒写；`:2744-2799` 参数守卫。
- `native/ghidra-native/src/db/mem.rs`：`:6/:24/:35-69` 文档/枚举；`:84-102` chain_base 文档/SubBlock；`:104-116` Span；`:118-193` BlockImage 与 new（`:141-147` 不校验链长）；`:205-268` resolve（`:265` 重基）；`:494-609` 窗口测试。
- `native/ghidra-native/include/ghidra_native_db.h:761-816`：既有 kind/结构/导出定义（追加点）。
- `native/ghidra-native/src/lib.rs:24-32`：ABI 1.1 与「minor 1 改过 GnMemSub」的历史说明。
