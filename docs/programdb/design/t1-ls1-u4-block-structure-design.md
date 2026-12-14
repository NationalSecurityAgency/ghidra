# T1 LS-1 U4（A12）块结构操作设计文档

> 状态：设计草案（先红后绿尚未执行）。本轮**只创建本文档**，不改任何源码、测试、头文件、开关或 `.gbf`；Java 源码只作 oracle，不作为产品能力。
> 硬约束：不改 `.gbf` 字节布局；ABI 只 append-only；不翻开关默认；先红后绿；产品语义由 Rust 内核拥有，Java 薄壳只做编排/派发（DA172，`t1-ls1-memory-spec.md:81`）。
> 单元定位：`U4 = A12`（`docs/programdb/design/t1-ls1-memory-spec.md:27`、`:66`、`:71`）；映射判据 **O1/O2/O6**（`t1-ls1-memory-spec.md:78`；定义见 `t1-target-spec.md:258`、`:259`、`:263`）。
> 依据：`t1-ls1-memory-spec.md` §1.1/§3/§4；`t1-foundation-spec.md`（G6 `:62`、Q1 严格逐事件 `:95`、出口 `:69-75`）；`l2-slice-memory-design.md`（D3 `:69`、D13 `:150`、§11.10 `:352-362`）；`../inventory/2026-12-14-ls1-memory.md`（A12 `:22`、阻塞 `:39`）；兄弟单元 `t1-ls1-u1-blockrows-design.md`（U1/A02 行编解码）、`t1-ls1-u7-events-bytes-changed-design.md`（U7/A14-A15 事件 ABI）。

## 0. 结论摘要（给实现者的落点）

U4 不是“把 `MemoryMapDB` 的结构操作改去调 native 的一行替换”，而是把 A12 的**行重映射 + 字节重映射 + 子块合并判定 + 镜像重建 + 事件位点**整体收进 Rust 内核，Java 薄壳只负责编排事务与派发事件。落地时三条事实必须先钉死：

1. **`split`/`join`/`convert`/`remove` 的“算法”在 `MemoryBlockDB` 与 `MemoryMapDB` 两层**（`MemoryBlockDB.java:1176-1288` 管行与子块、`MemoryMapDB.java:944-1117`/`:1796-1827` 管前置校验、全量重建与事件）。内核要搬的是这两层的**组合语义**，不是单点。
2. **子块合并只发生在 join 的单一接缝**（`MemoryBlockDB.java:1246-1275` 只调一次 `possiblyMergeSubBlocks(n-1,n)`，再 `sequenceSubBlocks()`）；`Buffer`/`FileBytes`/`Uninitialized` 各自有合并条件，`ByteMapped`/`BitMapped` 永不合并（`BufferSubMemoryBlock.java:92-104`、`FileBytesSubMemoryBlock.java:128-144`、`UninitializedSubMemoryBlock.java:68-75`、`ByteMappedSubMemoryBlock.java:161-163`、`BitMappedSubMemoryBlock.java:166-168`）。`possiblyMergeSubBlocks` 对多子块场景未取证（inventory `:73`），本设计不臆造链式合并。
3. **镜像更新沿用全量 `gn_mem_reload`**（D3 `l2-slice-memory-design.md:69`、D13 `:150`、A17 拆条后增量仅为性能优化 `t1-ls1-memory-spec.md:37-38`）；`ffi_mem.rs:632-634` 的 `reload` 已是“整块替换、校验失败保留旧镜像”的安全语义（`ffi_mem.rs:565-601`），U4 **不新增增量镜像 ABI**，只需在结构提交后触发 reload/detach。`initializeBlocks()` 是全量重建 Java 侧块缓存与地址映射（`MemoryMapDB.java:263-272`），内核侧对应“重读表 → 重建投影”，不是补丁式更新。

ABI 形态建议（§4 细化）：新增**纯规划入口 + 提交入口 + 中止入口**（plan/commit/abort 两段式，与 U1 `gn_mem_sub_block_plan/commit` 同形），规划阶段产出“块行/子块行变更集 + 链分配/释放请求 + 有序事件描述符”，提交阶段经 U1 行写入 ABI 落盘并调用现有 `gn_mem_reload`/`gn_mem_detach` 更新镜像。全部为**新符号**，不改 `GnMemSub`（32B，`ffi_mem.rs:249-257`）、不改任何既有导出。事件 ABI 归 U7，U4 只提供**事件位点与参数顺序**的事实清单（§2.4），不得自行定义事件结构。

---

## 1. 范围与不做的边界

### 1.1 纳入（U4 / A12）

按 `t1-ls1-memory-spec.md:66`，U4 交付：`split`/`join`/`convertToInitialized`/`convertToUninitialized`/`removeBlock` 的**行与字节重映射、子块合并条件、镜像更新**；`initializeBlocks` 全量重建。具体：

1. 在 Rust 内核实现五种结构操作的**规划与提交**：产出与 Java oracle 逐字节相同的 V3 块行/子块行写入（复用 U1 行编解码），并给出字节/链的搬移规则（哪条链被 split/append/释放、子块偏移如何重基）。
2. 实现 `initializeBlocks()` 等价的**全量缓存重建**：内核重读两表、重建块 id→镜像映射与已初始化地址投影（对应 Java `MemoryMapDB.java:263-272` 的 `blocks/nameBlockMap/addrMap.memoryMapChanged/invalidateOverlayCache`）。
3. 结构提交后的**镜像更新**：Buffer/FileBytes 链变化经 `gn_mem_reload` 全量重建（D3/D13），删除块经 `gn_mem_detach`（`ffi_mem.rs:647-672`）；投影键由 Java 壳在 reload 后重推（`MemoryBlockDB.java:961-983`，内核 `put_image` 会清空旧键，`ffi_mem.rs:589-595`）。
4. 产出五种操作对应的**事件位点与顺序**（§2.4），供 U7 的事件产生 ABI 消费；U4 的红测可先在测试树用 Java 事件 trace 钉住顺序，但事件产生不得留在产品壳里。
5. 满足出口判据：O1/O2/O6 全绿、先红后绿、无 JVM 证据、append-only、不翻开关、证据落盘 `docs/programdb/evidence/rust-core/u4/CONTRACT.md`（`t1-ls1-memory-spec.md:75-83`）。

### 1.2 不纳入（硬边界）

1. **不改 `.gbf` 布局**：`Memory Blocks` 7 列 V3、`Sub Memory Blocks` 6 列 V3 的列号/类型/字节宽保持（`MemoryMapDBAdapterV3.java:35-70`）；不新增表/列，不改 `File Bytes` V0 五行。
2. **ABI 只 append-only**：`GnMemSub`（`ffi_mem.rs:249-257`）、`gn_mem_attach/reload/detach/get_into/put_into/set_block_addr/set_span_keys`（`ffi_mem.rs:621-634`、`:893`、`:1044`、`:1198`、`:1242`；头文件 `ghidra_native_db.h:782-856`）与 `GN_ABI_VERSION`（`lib.rs:32`，当前 `0x0001_0001`）的既有含义逐字节不变；新增只能是新符号/新结构。`GN_MEM_BAD_HANDLE=-1`/`ILLEGAL_ARG=-2`/`NOT_IN_BLOCK=-12`/`UNAVAILABLE=-13`（`ffi_mem.rs:183-208`）不改值不复用。
3. **不翻任何开关默认**：`ghidra.db.nativeMem.enabled`、`GHIDRA_MIRROR_DEDUPE` 等保持（`t1-foundation-spec.md:74`、`l2-slice-memory-design.md:73`）。
4. **不得以 Java 实现充当产品能力**：`MemoryMapDB`/`MemoryBlockDB` 的结构语义只作测试树 oracle（`t1-ls1-memory-spec.md:81`），产品路径必须是 Rust。
5. **不做增量镜像**（A17 拆条后仅为性能优化，`t1-ls1-memory-spec.md:37-38`；D13 `l2-slice-memory-design.md:150`）；不实现 U5 的 FileBytes 双链分层写、U6 的 mapped 映射公式/地址重入、U7 的事件 ABI、U1 的行编解码本体、U0 的键分配器语义、UC-C2 的字段键表。
6. **不改 precondition 口径**：前置校验/异常类型与消息由 oracle 钉死（§2.1），U4 只保证“同一非法输入在同一步给出可还原的失败结果”，不借机“修正”Java 行为（与 U6 对 `Cyclic Access` 遗漏不照抄同一纪律）。
7. 本轮只建本文档，不改源码/测试/头文件/开关，不生成证据目录。

### 1.3 依赖与耦合

- **U1/A02（块表行）**：U4 的提交阶段复用 U1 的 `GnMemBlockRowV3`/`GnMemSubRowV3` 编解码与计划/提交入口（`t1-ls1-u1-blockrows-design.md:8-17`）；U1 尚未落地，本设计以“依赖接口”表述，不宣称已存在。
- **A04/镜像**：全量 `gn_mem_reload` 已就位（`ffi_mem.rs:632`、`inventory:14`），U4 只编排调用时机。
- **A13/U0（键分配）**：新块行（`split` 的 `name+".split"`）与 `convertToInitialized` 的新 Buffer 子行都需要新 key；分配权归 U0/UC-C2（`inventory:23`），本设计只声明“消费已分配 key”，不自造分配器。
- **U7/A14-A15（事件）**：U4 提供事件位点；U7 定义 `GnEvent`(48B) 与 `gn_mem_event_detail`（`t1-ls1-u7-events-bytes-changed-design.md`）。`MEMORY_BLOCK_*` 顺序以 §2.4 为准。
- **U5（FileBytes 双链）**：`split`/`join` 必须原样保留 FileBytes 子块的 `original` 链 id 与偏移（Data1/Data2）；U4 不触碰 layered 链，也不得把 `plan_write` 的 FileBytes `-12` 拒写（`ffi_mem.rs:817-825`）放宽。

---

## 2. Java oracle 事实（逐条源码核实，精确到 file:line）

> 路径前缀 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/` 下文简写为 `…/mem/`。以下均为**测试 oracle**，产品实现在 Rust。

### 2.1 `MemoryMapDB` 五种操作：前置条件、异常与事件触发点

| 操作 | 入口与前置 | 成功序列（行/重建/事件） | 异常类型与消息（精确） |
|---|---|---|---|
| `split` | `…/mem/MemoryMapDB.java:944-984`；写锁 `:945`、`checkExclusiveAccess` `:946`、`checkBlock` `:947`；`!memBlock.contains(addr)` `:949`；起点 `:952`；OTHER overlay `:955`；bit-mapped `:961-964`/`:972-974`；非 1:1 byte-mapped `:965-970` | `memBlock.split(addr)` `:976` → `initializeBlocks()` `:977` → `fireBlockSplit` `:978` | `IllegalArgumentException("Block must contain split address")` `:950`；`"Split cannot be done on block start address"` `:953`；`"Split cannot be done on an OTHER overlay block"` `:957-958`；`"Split cannot be done on a bit-mapped block"` `:962-963`；`"Split cannot be done on a byte-mapped block with " + byteMappingScheme` `:968-969`；`"Split cannot be done on a bit mapped block"` `:973`；非本程序块 `"Blocks do not belong to this program"` `:1046`/`:1050`，失效块 `checkValid()` `:1052`；`IOException` → `program.dbError` `:980-982` |
| `join` | `:987-1016`；先按起点交换 `:991-995` → `checkPreconditionsForJoining` `:997`/`:1018-1042` | `memBlock1.join(memBlock2)` `:1007` → `newBlock=getBlockDB(block1Addr)` `:1008` → `fireBlocksJoined(newBlock, block2Addr)` `:1009`；**注意 join 内没有 `initializeBlocks()`** | `MemoryBlockException("Both blocks must be either initialized or uninitialized")` `:1027-1028`（类型 `:1026`）；`MemoryBlockException("Blocks are not contiguous")` `:1032`（判据 `block1.getEnd().isSuccessor(block2.getStart())` `:1031`）；`IllegalArgumentException("Cannot join mapped blocks")` `:1040`；`checkBlock` 同上 `:1044-1052` |
| `convertToInitialized` | `:1056-1086`；`checkBlock` `:1059`、`checkExclusiveAccess` `:1060`；已初始化 `:1061`；类型非 DEFAULT `:1065`；`size>MAX_BLOCK_SIZE` `:1068-1071` | `memBlock.initializeBlock(initialValue)` `:1074` → `initializeBlocks()` `:1075` → `fireBlockChanged` `:1076` → `fireBytesChanged(start,(int)size)` `:1077` | `IllegalArgumentException("Only an Uninitialized Block may be converted to an Initialized Block")` `:1062-1063`；`"Block is of a type that cannot be initialized"` `:1066`；`MemoryBlockException("Block too large to initialize")` `:1070` |
| `convertToUninitialized` | `:1089-1117`；`checkExclusiveAccess` `:1092`、`checkBlock` `:1093`；未初始化 `:1094`；类型非 DEFAULT `:1098` | `memBlock.uninitializeBlock()` `:1105`（`:1104` 有 FIXME：不清指令/映射块）→ `initializeBlocks()` `:1106` → `fireBlockChanged` `:1107` → `fireBytesChanged` `:1108` | `IllegalArgumentException("Only an Initialized Block may be converted to an Uninitialized Block")` `:1095-1096`；`"Block is of a type that cannot be uninitialized"` `:1099-1100` |
| `removeBlock` | `:1796-1827`；`checkExclusiveAccess` `:1798`、`checkBlock` `:1799`；取 start/end `:1802-1803` | `program.setEventsEnabled(false)` `:1805` → `program.deleteAddressRange` `:1810` → `memBlock.delete()` `:1811` → `removeFromAllAddressSet` `:1812` → `initializeBlocks()` `:1813` → finally `setEventsEnabled(true)` `:1819` → `fireBlockRemoved(startAddress)` `:1822` → overlay 尝试移除 `:1823-1825` | 无自定义消息；`IOException` → `program.dbError` `:1815-1817`；块归属异常同 `checkBlock` |

补充：`checkBlock` 的三条判定（非 `MemoryBlockDB`、非本 `memMap`、`checkValid`）见 `:1044-1052`；`checkRange` 的精确消息见 §2.6；`MAX_BLOCK_SIZE` 相关由 `checkBlockSize` 给出 `IllegalStateException("New memory block NOT added: exceeds the maximum memory block byte size of … GByte(s)")`（`MemoryMapDB.java:2036-2041`）与总量超限消息（`:2043-2049`）。

**事件触发点（源码钉死，供 U7 产生规则）**：`fireBlockAdded` `:508-514`（`MEMORY_BLOCK_ADDED` + `RESTORED` + tree 更新）、`fireBlockSplit` `:516-519`（`MEMORY_BLOCK_SPLIT` + `RESTORED`）、`fireBlockRemoved` `:521-524`（`MEMORY_BLOCK_REMOVED` + `RESTORED`）、`fireBlockMoved` `:526-529`（**实发 `MEMORY_BLOCKS_JOINED`**，无 MOVED 事件，现网保真见 `inventory:24`）、`fireBlocksJoined` `:538-540`（`MEMORY_BLOCKS_JOINED`，无 RESTORED）、`fireBlockChanged` `:542-549`（`MEMORY_BLOCK_CHANGED` + 重建 nameBlockMap）、`fireBytesChanged` `:551-563`（`codeManager.memoryChanged(addr,end)` `:555` + `MEMORY_BYTES_CHANGED` `:556`，溢出 → `AssertException` `:559-562`）。批量禁事件语义：`DomainObjectAdapter` 的 `setEventsEnabled` 由 U7 负责等价（KU `t1-foundation-spec.md:95`）；U4 需保证 `removeBlock` 的 `false→true` 包裹区间与事件相对行变更的顺序（先删行/重建、后 fire）不漂移。

### 2.2 `MemoryBlockDB` 的行与字节重映射

路径前缀 `…/mem/MemoryBlockDB.java`（下文 `:N` 均指该文件）：

- **destroy**：`delete()` `:1145-1152` = `detachNativeImage()` `:1146` → 逐个 `subBlock.delete()` `:1147-1149` → `adapter.deleteMemoryBlock(this)` `:1150` → `invalidate()` `:1151`。`invalidate()` `:1140-1143` 置 `invalid=true` 并再次 detach。
- **split**：`:1176-1205`。`lastSubBlock=null` `:1177`、`markNativeImageDirty()` `:1178`；`offset = addr.subtract(startAddress)` `:1179`，`newLength = length - offset` `:1180`；**本块 `length=offset` 并写回 LENGTH_COL** `:1182-1184`；定位子块 `getIndexOfSubBlockToSplit(offset)` `:1188`/`:1207-1214`（`contains` 判定，找不到抛 `IllegalArgumentException("offset … not in this block")` `:1213`）：若子块起点恰为 offset，整个尾段 `subList(index,size)` 迁走 `:1190-1195`；否则先 `subMemoryBlock.split(offset)` 再迁 `subList(index+1,size)` `:1196-1203`；最后 `adapter.createBlock(getName()+".split", addr, newLength, getFlags(), splitBlocks)` `:1204`（新块名固定后缀 `.split`）。
- **initializeBlock(byte)**：`:1216-1234`。dirty `:1218` → 删光旧子块 `:1219-1222` → 按 `Memory.GBYTE` 切成 `numFullBlocks=(int)(length/GBYTE)` 个满段 + 可选 `lastSubBlockSize` 余段 `:1224-1233`；每段 `adapter.createBuffer(size, initialValue)` 造**新链**并写 BUFFER 子行（parent=id、offset 累加、Data1=buffer.getId()、Data2=0）`:1236-1244`。
- **uninitializeBlock()**：`:1277-1288`。dirty `:1279` → 删光旧子块（连带其链）`:1280-1283` → 写**唯一**一条 UNINITIALIZED 子行（parent=id、offset=0、length=原长、Data1=0、Data2=0）`:1284-1286`。
- **join(MemoryBlockDB)**：`:1246-1259`。dirty `:1248` → `length += memBlock2.length` 并写回 `:1249-1250` → `subBlocks.addAll(memBlock2.subBlocks)` `:1252`（**保持原顺序**）→ **仅一次** `possiblyMergeSubBlocks(n-1, n)` `:1253` → `sequenceSubBlocks()` `:1254` → `memBlock2.detachNativeImage()` `:1255` → `adapter.deleteMemoryBlock(memBlock2)` `:1256` → 更新本块行 `:1257`。`sequenceSubBlocks` `:1261-1267` 从 0 累加 setParentId+offset；`possiblyMergeSubBlocks` `:1269-1275` 只试**一个接缝**并“成功则 remove 第二行”。
- **setStartAddress**：`:1154-1174` 先 `markNativeImageDirty()` `:1158`（注释明确 split/join 同法）→ 写 START_ADDR_COL/SEGMENT_COL → `updateBlockRecord` `:1166-1173`；move 路径（U7）会发 JOINED 而非 MOVED。
- **native 镜像状态**：`markNativeImageDirty` `:1035-1040`（置 stale、`nativeUnusable=false`）；`pushNativeImage` `:916-940` 以 `sameManager ? reload : attach` `:925-926` 推镜像，成功后 `pushNativeProjectionKeys` `:931`；`pushNativeProjectionKeys` `:961-983` 用 `[getKey(firstByte), getKey(lastByte)+1)`（`MemoryBlockDB.java:968-977`）推 block_addr/span_keys；`buildNativeImage` `:1001-1018` 每子块一段，无链的 mapped/unrouted 以 kind/chain=-1 占位；`releaseNativeImage`/`latchNativeUnusable` `:892-900`/`:865-881`（结构性变更使 latch 失效，可重试）。

### 2.3 子块 split / join 的逐类型条件（子块合并条件的核心事实）

| 类型 | `split(offset)` | `join(other)` 条件 |
|---|---|---|
| Buffer | `BufferSubMemoryBlock.java:111-126`：offset 相对子块 `:114`，旧子块截短并写回 `:115-118`，`buf.split(offset)` 得**新链** `:120`，新子行 parent=0、Data1=新链 id `:122-123` | `:92-104`：双方均 Buffer `:93-95`；合计 `>Memory.GBYTE` 拒绝 `:97-99`；否则 `buf.append` `:100`、setLength `:101`、删第二行 `:102` |
| FileBytes | `FileBytesSubMemoryBlock.java:155-168`：截短旧行 `:157-161`，取 Data1 的 fileBytesID `:163`，新子行 parent=0、`fileBytesOffset+offset` 作 Data2 `:164-165` | `:128-144`：同一 `fileBytes` 对象 `:133-135` 且 `other.fileBytesOffset == fileBytesOffset + subBlockLength` `:137-139`；否则不合并。合并不碰链（链归 FileBytes 对象） |
| Uninitialized | `UninitializedSubMemoryBlock.java:78-90`：截短旧行 `:80-85`，新子行 parent=0、offset=0、无链 `:86-89` | `:68-75`：双方均 Uninitialized 即**无条件合并** `:69-75` |
| ByteMapped | `ByteMappedSubMemoryBlock.java:176-203`：非 1:1 抛 `UnsupportedOperationException("split not supported for byte-mapped block with …")` `:181-186`；1:1 时截短并用 `mappedAddress.add(offset)` 重算 encoded 地址 `:188-202` | `:161-163` 恒 `false` |
| BitMapped | `BitMappedSubMemoryBlock.java:181-183` 抛 `UnsupportedOperationException()` | `:166-168` 恒 `false` |

`MemoryMapDB.split` 的上层还把 mapped/bit-mapped 挡在创建前（`:960-974`），故产品在产品路径里只需保证 1:1 ByteMapped 的 `split` 能被 kernel 复刻或显式失败；`join` 对 mapped 直接被 `:1039-1041` 拒绝。**未取证**：`possiblyMergeSubBlocks` 只试一个接缝，多子块连续可合并场景是否真出现、是否期望级联合并（`inventory:73`）无测试证据，U4 不实现级联合并，只复刻单次接缝判定。

### 2.4 创建入口、行写入与 `initializeBlocks` 全量重建

`MemoryMapDB` 的创建入口统一模式：`checkBlockName` → 写锁 → `checkBlockSize` → `checkExclusiveAccess` →（overlay 则建 overlay space，否则）`checkRange` → adapter 写行 → `addToAllAddressSet` → `initializeBlocks()` → `fireBlockAdded`。逐点：

- `createInitializedBlock(name,start,size,initialValue,…)` `:571-586`（非零初值造 fillStream `:575-584`，转 InputStream 重载 `:585`）；InputStream 重载 `:651-691`（`checkBlockSize(length,true)` `:656`、adapter `:671-672`、`IOCancelledException` → `CancelledException` `:678-684`）。
- `createInitializedBlock(FileBytes,offset,length,…)` `:694-724`；`checkFileBytesRange` `:726-740`（`length<=0` → `"Length must be > 0, got …"` `:727-729`；offset 越界/超长 → `IndexOutOfBoundsException` `:730-738`）。
- `createUninitializedBlock` `:743-772`；`createBitMappedBlock` `:775-803`；`createByteMappedBlock` `:806-843`；`createBlock(MemoryBlock,copy)` `:858-888`（`:868-874` 复用 type/scheme/mappedAddr）。
- `checkBlockName` `:851-855`：`IllegalArgumentException("Invalid block name: " + name)`；`addToAllAddressSet`/`removeFromAllAddressSet` `:241-251` 用 `AddressSet` 复制后替换 view。

`MemoryMapDBAdapterV3.java` 行写入落点：`createBlock` 按 type 分发 `:203-219`；`createInitializedBlock` `:222-239`（块行 + 一条 BUFFER 子行 `:230-231`）；`createUninitializedBlock` `:241-256`（一条 UNINIT 子行 `:249`）；**split 专用 reparent 重载** `createBlock(name,start,length,flags,splitBlocks)` `:259-274`（新块 key `:262`，逐个 `setParentIdAndStartingOffset(key,offset)` `:264-268`，**不再新建子行**）；`createFileBytesBlock` `:290-307`；`createMappedBlock` `:309-326`（mapped key 写 Data2 `:318-319`）；`deleteMemoryBlock` `:329-332`、`deleteSubBlock` `:335-337`、`updateBlockRecord` `:340-342`、`updateSubBlockRecord` `:345-347`；`createSubBlockRecord` `:363-376`（**key = `subBlockTable.getKey()`** `:366`，父 id 只是列 0 `:367`）；`createMemoryBlockRecord` `:378-386`（只写 Name/Start/Length/Flags/Segment 五列，Comments/Source 留 null）。

`initializeBlocks()`（`MemoryMapDB.java:263-272`）是全量重建：`blocks = adapter.getMemoryBlocks()` `:264`、`lastBlock=null` `:265`、`nameBlockMap=new HashMap<>()` `:266`、`addrSetViews=null` `:267`、`addrMap.memoryMapChanged(this)` `:268`、`program.getAddressFactory().invalidateOverlayCache()` `:269-271`。**语义要点**：它不写 `.gbf` 行，只重建 Java 侧缓存/地址映射；U4 对应的是内核侧的“重读两表、重建镜像与投影”，不是行写入本身。`reloadAll()` `:253-261` 另含 `fileBytesAdapter.refresh()`/`adapter.refreshMemory()`/`buildFullMemoryAddressSetView()`，属开档路径，不在 U4 内重做。

### 2.5 链 ID 处理（original / layered）

- 子行 Data1/Data2 的语义按类型分列：`Buffer` Data1=buffer chain id、Data2=0（`MemoryMapDBAdapterV3.java:230-231`）；`Uninitialized` 两者 0（`:249`）；`FileBytes` **Data1=fileBytesID、Data2=fileBytesOffset**（`:299-300`，`FileBytesSubMemoryBlock.java:163-165` 的 split 保持同一 fileBytesID、只推偏移）；`Bit/ByteMapped` Data1=scheme、Data2=encoded mapped address key（`:318-319`）。
- 链 id 在 ABI 里是 `GnMemSub.chain_id: i32`（`ffi_mem.rs:253`），`mem.rs` 的 `SubNativeSegment(kind,chainId,byteLen,blockOffset,chainBase)`（`mem.rs:240-244`、`:260-261`）用同一窄类型；FileBytes 读走 **original 链**（`U5 design :60-65`、`FileBytesSubMemoryBlock.java:100-125`），layered 链归 U5，U4 的结构规划**只搬运 original 链 id 与偏移**，不得改写/释放 layered 链。
- 结构操作对链的净效果：split 的 Buffer 段产生新链（`BufferSubMemoryBlock.java:120`）、FileBytes 段共享原链；join 的 Buffer 合并 `buf.append`（存活的是第一块链，第二块链被 `deleteSubBlock` 前 `BufferSubMemoryBlock.delete` `:85-89` 释放），FileBytes 合并只在同对象且连续时发生；convertToInitialized 造一批新 Buffer 链并删光旧子链（`MemoryBlockDB.java:1219-1244`）；convertToUninitialized/remove 删光子链（`MemoryBlockDB.java:1280-1283`/`:1147-1149`）。
- 内核镜像侧：`put_image` 对每条 image 按 distinct chain id 取 owner 引用，先取新链、后放旧链，reload 重叠链不会出现引用数归零窗口（`ffi_mem.rs:559-564`、`:573-599`）；`open_chains` 打不开的链记为 `unavailable`（读 `-13`，`ffi_mem.rs:754-765`），`detach` 释放该块全部 owner 引用（`:647-671`）。U4 提交顺序必须遵此：先规划新链 → 提交行 → reload/detach 镜像 → 再释放旧链，避免读到半更新镜像。

### 2.6 边界与失败 oracle（O3 事实，供 O2/O6 差分固定）

`checkRange`（`MemoryMapDB.java:1844-1871`）：非内存空间 `IllegalArgumentException("Invalid memory address for block: " + start.toString(true))` `:1847-1850`；未识别空间 `"Block may not be created with unrecognized address space"` `:1851-1855`；`size==0` `"Block must have a non-zero length"` `:1856-1858`；跨 image base `MemoryConflictException("Block may not span image base address (" + imageBase + ")")` `:1860-1865`；重叠 `MemoryConflictException("Part of range (" + start + ", " + end + ") already exists in memory.")` `:1867-1870`。`checkBlockSize` `:2036-2050`（消息见 §2.1）。这些是**创建/重映射失败面**，U4 内核规划阶段须在写任何行之前返回等价失败（原子性：不匹配时绝不产生半写 `.gbf`）。

---

## 3. Rust 现状（精确行号与缺口）

### 3.1 `ffi_mem.rs` / `mem.rs` 现有能力

- 错误码：`GN_MEM_BAD_HANDLE=-1`、`GN_MEM_ILLEGAL_ARG=-2`、`GN_MEM_NOT_IN_BLOCK=-12`、`GN_MEM_UNAVAILABLE=-13`（`ffi_mem.rs:183-208`）；`OUT_ALIGN=u64 对齐`（`ffi_mem.rs:216`）、`MAX_SUBS=1<<20`（`ffi_mem.rs:222`）。代码注释明确 `-3..-8` 被 crate 级错误占用，不得复用（`:191-194`）。
- `GnMemSub`（`#[repr(C)]`，32B）：`kind:u32,chain_id:i32,byte_len:i64,block_offset:u64,chain_base:i64→u64`（签名见 `ffi_mem.rs:249-257`；`chain_base` 为 u64 `:256`），`kind` 值为持久化 subtype `0..4`（`:236-240`）；ABI v1.1 已把 `kind` 从 u8+3 pad 扩为 u32 并追加 `chain_base`（`:224-234`）。
- `MemStore`（`ffi_mem.rs:274-297`）：`images: HashMap<i32,BlockImage>`、`file_bytes_hits`、`owned`/`unavailable`（按 block_id 归集 chain id）、`generation`（每次镜像变更 +1，用于 initialized 投影的一致性读）、`block_addr`、`span_keys`（reload 时清空）。
- 生命周期：`put_image` `:565-601`（校验/取链在改 registry 之前；替换镜像、清 `block_addr`/`span_keys`、generation+1）；`gn_mem_attach` `:621-623`、`gn_mem_reload` `:632-634`（均转 `put_image`；`:625-630` 明写“结构变更后全量重建，M1 不打补丁”）、`gn_mem_detach` `:647-672`。
- 读/写规划：`plan_spans` 的 mapped/unrouted → `-12`（`:737-753`）、unavailable 链 → `-13`（`:754-765`）、32 位 chain offset 越界 → `-12`（`:766-774`）；`plan_read` `:780-782`；`plan_write` `:805-827` 对 Uninitialized（结构变更归壳）与 FileBytes（image 指 original、壳写 layered）一律 `-12`（`:807-825`）；`put_spans` `:841-872` 跨链分段写、部分失败返回错误码而非短计数（`:836-840`）。
- 投影：`gn_mem_set_block_addr` `:1198-1234`（`perm>7`/负 base/未 attach → `-2`）、`gn_mem_set_span_keys` `:1242+`（count 必须先与 image 长度比对再读调用方数组，`:1263-1272`）。
- `mem.rs`：`SubKind` `:35`、`SubBlock` `:96`、`Span` `:111`、`BlockImage` `:124`/`new` `:148`（排序+连续性校验：第一偏移 0、无洞无重叠、正长度）、`resolve` `:224`（按 block_offset 二分切段，`:242-244`）、`byte_len` `:196`、`sub_blocks` `:201`。
- ABI 版本：`native/ghidra-native/src/lib.rs:32` `GN_ABI_VERSION=0x0001_0001`；头文件 `ghidra_native_db.h:136`、`ghidra_native_db.h:782-856` 列出现有导出与 reload 语义（`:786` “after a structural change (split, join, convert, initialize)”）。

### 3.2 块表行 ABI 缺口（U4 依赖 U1，不自行补）

当前 Rust **没有**把 `MemoryMapDBAdapterV3` 的 V3 行写入/CRUD 下沉的 ABI：既无块行/子行的 encode/decode 导出，也无“按 split/join 结果生成子行集合”的规划入口。U1（`t1-ls1-u1-blockrows-design.md`）已设计 `GnMemBlockRowV3`/`GnMemSubRowV3`、`gn_mem_sub_block_plan/commit`、`gn_mem_sub_block_update_data_columns`，错误 `GN_MEM_BAD_ROW=-14`/`GN_MEM_BAD_SUB_KEY=-15`，并拟将 minor bump 到 `0x0001_0002`（`t1-ls1-u1-blockrows-design.md:8-17`）——**尚未落地**。U4 的结构提交必须以 U1 为前置；若 U1 未落地，U4 的红测只能停在“规划”层（纯逻辑无落盘），不得用 Java 直接写行冒充产品能力。

同理，U4 需要的“新块 key / 新 Buffer 链 key”依赖 U0（A13）的分配权移交（`inventory:23`）；在 U0 未落地前，规划入口可返回“需要 N 个新 key / M 个新链”的请求清单，由测试树用已知 key 注入，**不得**在产品路径由 Java `getKey()` 代劳。

### 3.3 镜像/事件现状

- 镜像：已有全量 `gn_mem_reload`，但**没有**“结构变更后一次性提交行+镜像+投影”的原子入口；现有 Java 路径靠 `MemoryBlockDB.markNativeImageDirty` + 下次读 `pushNativeImage`（`MemoryBlockDB.java:916-940`、`markNativeImageDirty :1035-1040`）实现惰性重推，属“Java 侧脏标记编排”。U4 要把“何时 reload/detach”的规则移入内核规划的结果，Java 只执行调用。
- 事件：地基 G6 已把事件产生规则/顺序归 Rust（`t1-foundation-spec.md:62`、`:85`、`:95`），但内存块事件 ABI 归 U7；当前 `ffi_mem.rs` 无 `gn_mem_event_*` 内存块事件导出（只有通用轮询相关，头文件 `:940` 的 `gn_mem_event_poll`）。U4 不新增事件结构，只在规划结果里产出有序事件描述，交 U7。

---

## 4. 拟新增/改动的 append-only ABI 与实现落点

> 全部为**新增符号/新增结构**；既有 `GnMemSub`、既有导出、既有错误码、`GN_ABI_VERSION` 的当前含义不变。新增符号须在 `lib.rs` 统一 bump minor（与 U1/U5/U6/U7 的新符号共享**一次** minor bump；具体值由 owner 与 U1 协调，见 §7 未取证项），`gn_abi_version()` 对新调用方返回新值，旧值语义保留。头文件 `ghidra_native_db.h` **本轮不改**，落地单元再追加声明。

### 4.1 新增结构（全部新建，不复用/不改写既有布局）

- `GnMemStructOp`（`#[repr(C)]`）：`kind:u32`（1=SPLIT,2=JOIN,3=TO_INIT,4=TO_UNINIT,5=REMOVE）、`block_id:i32`、`other_block_id:i32`（JOIN 用，否则 -1）、`split_offset:i64`（SPLIT 用）、`initial_value:u8`（TO_INIT 用）+ 显式 pad 到 8 对齐。**不塞进 `GnMemSub`**。
- `GnMemRowMutation`（`#[repr(C)]`）：复用 U1 的 `GnMemBlockRowV3`/`GnMemSubRowV3` 作为行载荷，附 `op:u8`（PUT_BLOCK / PUT_SUB / DELETE_BLOCK / DELETE_SUB / ALLOC_BUFFER_CHAIN / FREE_CHAIN）、`key:i64`、`chain_id:i32`、`fill:u8` 等字段；规划阶段只产出该数组，不改库。
- `GnMemStructResult`（`#[repr(C)]`）：`mutations:*const GnMemRowMutation`、`count:u32`、`event_count:u32`、`mirror_action:u8`（0=NONE,1=RELOAD(main),2=DETACH(main),3=RELOAD_BOTH）、`events:*const …`（事件描述由 U7 定义，U4 只给位点/顺序，见 §4.4）。

### 4.2 新增导出（规划/提交/中止两段式，与 U1 同形）

| 新导出 | 职责 | 关键不变量 |
|---|---|---|
| `gn_mem_struct_plan(bm, op:*const GnMemStructOp, out:*mut GnMemStructResult) -> i32` | **纯规划**：从现有镜像/链状态与调用方提供的 key 清单算出完整行变更集、链分配/释放请求、有序事件描述、镜像动作；**不写任何行、不改镜像** | 失败返回既有 `-2`（参数非法）/新 `-14`（行编码非法，复用 U1 的错误码语义但不复用既有值含义需 owner 定）/专用新码；任何失败都不产生半写。前置校验（§2.1/§2.6）在写前完成 |
| `gn_mem_struct_commit(bm, result_handle:u64) -> i32` | **提交**：按 mutation 顺序经 U1 行写入 ABI 落盘；按 `mirror_action` 调 `gn_mem_reload`/`gn_mem_detach`（`ffi_mem.rs:632`/`:647`）；成功后释放规划中标记为 FREE 的旧链 | 链顺序遵 §2.5：先新链 owner、再替换镜像、最后释放旧链；generation 由 `put_image` 递增；投影键由壳在 reload 后重推（`MemoryBlockDB.java:961-983`） |
| `gn_mem_struct_abort(bm, result_handle:u64) -> i32` | 丢弃规划、释放临时持有的新链引用，不留镜像副作用 | 幂等；用于前置失败/事务回滚 |

实现落点：`native/ghidra-native/src/db/ffi_mem.rs` 末尾新增导出块（不插入既有函数体），内部逻辑放 `native/ghidra-native/src/db/mem.rs`（结构规则纯函数，便于无 JVM 单测）；行序列化调用 U1 模块；镜像调用复用 `put_image`/`release_chains`（`ffi_mem.rs:565-601`/`:540-553`）；链 split/append 复用 C1-M2 已下沉的 `chained_split`/`chained_append`（`l2-slice-memory-design.md:178`），不新造链引擎。

### 4.3 五种操作的规划规则（内核侧，逐条对齐 §2）

1. **SPLIT**：校验 addr 严格在块内且非起点、非 bit-mapped、非 OTHER overlay、非非 1:1 mapped（§2.1）；定位子块（§2.2，找不到即失败）；`length'=offset`，新块行 `name+".split"`/start=addr/length=`L-offset`/flags 同原块；跨缝子块按各类型 `split` 规则产出两行（Buffer 新链、FileBytes 同链偏移+offset、Uninitialized 无链、1:1 ByteMapped 重算 key）；缝后子块整段 parent/offset 改为新块（由新 key 与 `-splitOffset` 重基）；`mirror_action=RELOAD_BOTH`（原块 + 新块 attach），事件 SPLIT（新块 addr）。
2. **JOIN**：校验两块同初始化性、相邻、均非 mapped、均属本程序（§2.1）；按起点排序；`length=L1+L2`；子块序列 `S1++S2`；**只在接缝一次**按 §2.3 合并条件尝试合并（成功删第二行），随后对所有存活子块从 0 累加写 parent/offset；删第二块行、detach 第二块镜像；`mirror_action=RELOAD(main)+DETACH(second)`；事件 JOINED（newBlock + 被消块旧起点）。**不调用 initializeBlocks 语义**（join 无该步，§2.1）。
3. **TO_INIT**：校验源为 DEFAULT 且未初始化、`size<=MAX_BLOCK_SIZE`（§2.1）；删光旧子行与其链（FileBytes 共享链只解除引用、不删 FileBytes 本体）；按 GBYTE 切段造新 Buffer 链并填 `initial_value`，写 N 条 BUFFER 子行；`mirror_action=RELOAD(main)`；事件 CHANGED + BYTES_CHANGED(start,size)（`MemoryMapDB.java:1076-1077`）。
4. **TO_UNINIT**：校验源为 DEFAULT 且已初始化（§2.1）；删光旧子行与其链；写一条 UNINITIALIZED 子行（offset=0、length=原长、无链）；`mirror_action=RELOAD(main)`；事件 CHANGED + BYTES_CHANGED；保留 oracle 的 FIXME（`:1104`）为**未取证项**，U4 不擅自清理指令。
5. **REMOVE**：校验独占/块有效（§2.1）；事件开关关闭区间内：删关联地址范围（由 U0/U1 的地址职责提供，U4 只给范围）→ 删所有子行与其链 → 删块行 → 重建全量视图 → 事件开关恢复；`mirror_action=DETACH(main)`；事件 REMOVED(start)。事件产生与批量禁事件等价由 U7（`setEventsEnabled`，`t1-foundation-spec.md:95`）。

### 4.4 `initializeBlocks` 全量重建的内核落点

新增 `gn_mem_rebuild_from_tables(bm) -> i32`（独立新导出）：重读 `Memory Blocks`/`Sub Memory Blocks` 两表 → 重建 `MemStore.images`/owned/unavailable/generation → 重算已初始化地址投影（供 LS-2 消费）→ 返回重建后的块数。语义对齐 `MemoryMapDB.java:263-272`（清 lastBlock/nameBlockMap/addrSetViews、通知 addrMap、失效 overlay cache 的内核对应面）。该入口在结构提交后由 `commit` 按需调用（等价 Java `initializeBlocks()` 的调用点：split `:977`、convert `:1075`/`:1106`、remove `:1813`、所有 create 入口；**join 不调**）；Java 侧不再持有块缓存真相。

### 4.5 与 U7 的边界

`GnMemStructResult.events` 只描述**位点与顺序**（SPLIT/REMOVED/JOINED/CHANGED/BYTES_CHANGED/ADDED 的枚举与参数），事件结构定义、48B `GnEvent`、`gn_mem_event_detail`、严格逐事件顺序与队列不丢（`t1-foundation-spec.md:95`）全归 U7。U4 不得定义第二套事件 ABI，也不得把事件产生留在 Java 壳。U4 的 O6 责任是“位点/顺序/参数在规划结果里正确”，U7 的责任是“按此产生并可观察”。

---

## 5. 先红后绿用例清单 + O 判据映射（O1/O2/O6）

**红灯（必须先在测试树跑出失败）**：以下用例在“产品路径仍无 Rust 结构能力、Java oracle 作对照”时写，断言 Rust 路径缺失/返回显式失败；落地后同一用例转绿。Java 引擎只在测试树作为 oracle（`t1-ls1-memory-spec.md:81`）。

| # | 用例（构造/输入） | 红阶段断言 | 绿阶段断言 | O |
|---|---|---|---|---|
| R1 | 单 Buffer 块在子块中间 split | 产品缺 `gn_mem_struct_plan` → 失败 | 块行数+1、子行数+1；原块 LENGTH=offset、新块 `name+".split"`/start=splitAddr；两链各自可读、跨缝读取等价 | O1/O2 |
| R2 | split 恰落在子块边界 | 同上失败 | 无新子行、尾段整体 reparent；新子行 parent/offset 与 `setParentIdAndStartingOffset`（`SubMemoryBlock.java:293-298`）一致 | O1/O2 |
| R3 | split 跨 Buffer 子块缝 + FileBytes 段 | 同上失败 | Buffer 新链、FileBytes 同 fileBytesID 且 Data2 偏移累加（`FileBytesSubMemoryBlock.java:163-165`）；读走 original 链不变（`U5 design :60-65`） | O1/O2 |
| R4 | split 失败面（起点、块外、bit-mapped、非 1:1 mapped、OTHER overlay） | 同上失败或错误语义不可观察 | 每例在同一步返回 §2.1 对应消息/类型；**无行写入、无新块、镜像未变** | O2/O3(辅) |
| R5 | 两个 Uninitialized 块 join | 同上失败 | 子行合并为一条、第二块行删除、mirror DETACH(second)；事件 JOINED(newBlock, oldStart) 一次 | O1/O2/O6 |
| R6 | 两个 Buffer 块 join（合计 ≤GBYTE）与（>GBYTE） | 同上失败 | ≤ 时 `buf.append` 合并、第二链释放；> 时**不合并**（`BufferSubMemoryBlock.java:97-99`），两条子行共存且 offset 连续 | O1/O2 |
| R7 | FileBytes join（同对象连续 / 不同对象 / 不连续） | 同上失败 | 仅同对象且 `other.offset==offset+length` 合并（`FileBytesSubMemoryBlock.java:133-139`）；否则保留两行 | O1/O2 |
| R8 | join 失败面（初始化性不一致、不相邻、mapped、归属不符） | 同上失败 | `MemoryBlockException`/`IllegalArgumentException` 与消息同 §2.1；无行写入 | O2/O3(辅) |
| R9 | convertToInitialized（含 GBYTE 边界与余数段） | 同上失败 | 旧子行/链全删；N 条 BUFFER 子行按 GBYTE 切分、fill 值逐字节可读；事件 CHANGED + BYTES_CHANGED(start,size) 顺序 | O1/O2/O6 |
| R10 | convertToUninitialized | 同上失败 | 唯一一条 UNINITIALIZED 子行、无链；旧链释放；事件 CHANGED + BYTES_CHANGED | O1/O2/O6 |
| R11 | removeBlock（含 overlay） | 同上失败 | 子行/块行删除、镜像 detach、地址集移除、`initializeBlocks` 全量重建；`setEventsEnabled(false→true)` 包裹内无事件、之后 REMOVED(start) 一次；overlay space 尝试移除 | O1/O2/O6 |
| R12 | `initializeBlocks` 全量重建（多块/多链） | 同上失败 | `gn_mem_rebuild_from_tables` 后镜像与两表逐行一致；投影键空（待壳重推）且不返回陈旧 span | O1/O2 |
| R13 | 结构后字节读回（split/join/convert 各取跨缝样本） | 同上失败或回退 | `gn_mem_get_into`（`ffi_mem.rs:1044`）读回与 Java oracle 逐字节同；命中/退化计数口径不变（`inventory:26`） | O1/O2 |
| R14 | 结构后 `plan_write` 不变量（Uninitialized/FileBytes 仍 `-12`） | 同上失败 | 不得因 U4 放宽 `ffi_mem.rs:807-825` 的拒写；写回到原链零改动 | O1/O2 |

**O 判据映射**：O1（`.prp`/`.gbf` 逐字节同，`t1-target-spec.md:258`）由 R1-R3/R5-R7/R9-R12 的“两表逐行同 + 落盘字节同”覆盖；O2（返回内容与顺序，`:259`）由 R1-R12 的块行数/子行数/key/name/offset/事件参数覆盖；O6（事件类型/顺序/参数/批量禁事件，`:263`）由 R5/R9-R11 的事件位点与 R11 的禁事件区间覆盖，严格流由 U7 给出。O3 仅在失败面用例中作辅助核对，不计入 U4 出口（规格 `:78` 只列 O1/O2/O6）。

**红→绿的机械判定**：先用测试树 Java 引擎跑出期望 trace 与落盘字节，再将同一输入喂给 Rust 路径；红阶段必须失败（缺符号/显式失败），绿阶段同一断言通过；不得通过“产品路径调 Java `MemoryMapDB`”变绿。

---

## 6. 无 JVM 证据计划

按 `t1-ls1-memory-spec.md:80` 与 `t1-foundation-spec.md:72`：每单元至少一条不经 Java 的读取/执行用例，沿用 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`。U4 计划：

1. **构造语料**：由 Rust 侧（或测试树一次性生成后冻结的 `.gbf`）产出含多块、多 Buffer 链、Uninitialized、FileBytes、1:1 ByteMapped 的基础库；语料中 mapped 保持 0 除非专门构造（与 U6 的“mapped=0 闸门”相容，`t1-ls1-memory-spec.md:100`）。
2. **无 JVM 结构执行**：一个 native-only 测试（放 `native/ghidra-native/tests/`，命名如 `mem_struct_no_jvm.rs`）直接调用 `gn_mem_struct_plan/commit` 五类操作，再用 `gn_mem_get_into`（`ffi_mem.rs:1044`）跨缝读回，断言逐字节值；不启动任何 Java 进程。
3. **落盘与重开**：`dbdump --verify` 对操作后的 `.gbf` 做两表逐行校验（key 不复用、列类型/字节宽正确），再由 `verify-nojvm-read.ps1` 在无 JVM 环境读回并比对 sha256；结构变更后的行号不变与 key 递增由 U0 的分配语义保证。
4. **规则自证（无 oracle）**：对无法用 Java oracle 覆盖的规划分支（如多子块接缝、`possiblyMergeSubBlocks` 单次合并），用内核自证用例（G6 的 D7 自证精神，`t1-foundation-spec.md:62`、`:67-75`）固定“单次合并、不级联”的现状，并在证据中标记未取证项（§7）。
5. **证据落盘**：`docs/programdb/evidence/rust-core/u4/CONTRACT.md` 记录搬运了什么、钉住哪些不变量、哪些未覆盖（`t1-ls1-memory-spec.md:83`）；无 JVM 脚本输出（哈希、`dbdump --verify` 结果、读回计数）随证据归档。

---

## 7. 风险 / 停车条件 / 未取证项

### 7.1 风险

- **原子性**：`plan` 与 `commit` 分离带来“规划后库状态已变”的窗口；须在 commit 重验前置条件（key/链仍有效、块仍存在），否则停车。
- **链所有权顺序**：split/join 涉及新旧链引用交接，顺序错会让读命中 `-13`（`ffi_mem.rs:754-765`）或把 FileBytes original 误释放；必须按 §2.5 顺序，且以 `gn_mem_reload` 的“校验失败保留旧镜像”兜底（`ffi_mem.rs:559-564`）。
- **事件与镜像时序**：`removeBlock` 的“删行→重建→再 fire”顺序（`:1810-1822`）若被改成先 fire 会破坏 O6；事件归 U7，但位点顺序由 U4 规划结果固定，联调时须双方对拍。
- **join 不调 initializeBlocks**：与 split/convert/remove 不同（§2.1），容易误统一；绿测必须单独断言 join 后 Java 侧 `nameBlockMap` 不重建（U4 内核对应面不重建投影）。

### 7.2 停车条件（出现即停止落地、回报 owner）

1. 任何方案要求改 `GnMemSub` 布局、既有导出语义或 `.gbf` 列布局（硬约束 1/2）。
2. 任何方案要求产品路径调用 `MemoryMapDB`/`MemoryBlockDB` 的结构实现，或翻开关默认（硬约束 4、6）。
3. `possiblyMergeSubBlocks` 的真实多子块合并语义被证明与“单次接缝”不符且无 owner 裁定（§7.3）。
4. U1 行写入 ABI 或 U0 键分配未落地，却要求 U4 用 Java 写行/分配 key 变绿。
5. ABI minor bump 值未与 U1/U5/U6/U7 协调即擅自占用（§7.3）。

### 7.3 未取证项（明确诚实列出，不臆造）

1. **`possiblyMergeSubBlocks`/`sequenceSubBlocks` 的多子块合并**：`MemoryBlockDB.java:1269-1275` 只试一个接缝；连续多段可合并场景是否出现、是否应级联合并，无测试证据（`inventory:73`）。本设计按源码现状“单次接缝、不级联”。
2. **`convertToUninitialized` 的 FIXME**（`MemoryMapDB.java:1104`）：不清指令、不清映射块引用，U4 仅复刻现状，不擅自补语义。
3. **FileBytes layered 链在结构操作中的归属**：U4 只保留 original 链 id/偏移；layered 链是否随 sub 行 split/join 同步、是否需释放，需与 U5 联调后定（`U5 design :49-65`）。
4. **新 ABI 错误码取值**：`GN_MEM_BAD_ROW=-14`/`GN_MEM_BAD_SUB_KEY=-15` 是 U1 的拟议值；U4 若需专用码须在 owner 统一错误码表后追加，不得与 `-3..-8`/`-12`/`-13` 冲突（`ffi_mem.rs:183-208`、`:191-194`）。
5. **ABI minor bump 的具体值**：`lib.rs:32` 当前 `0x0001_0001`；U1/U5/U6/U7 均拟 bump minor，需 owner 统一分配一次，避免重复占用 `0x0001_0002`。
6. **1:1 ByteMapped 的 split 在真实语料中是否出现**：`ByteMappedSubMemoryBlock.java:178-179` 注释“GUI 不支持、API 有”，未取证真实调用；U4 按 1:1 可 split、非 1:1 显式失败处理，bit-mapped 恒失败。
7. **事件参数细节**：`fireBlockSplit` 的 start/end 为 `null,null`（`MemoryMapDB.java:517`），`fireBlocksJoined` 无 RESTORED（`:538-540`）；这些参数是 U7 的事件 ABI 输入，最终字段形状待 U7 定，U4 只钉位点与顺序。

---

## 8. 精确行号引用与事实清单

| 事实 | 引用（file:line 或 doc:line） |
|---|---|
| U4=A12、映射 O1/O2/O6 | `docs/programdb/design/t1-ls1-memory-spec.md:27`、`:66`、`:71`、`:78` |
| 出口判据（先红后绿/.gbf/无 JVM/Java 非产品/开关/证据） | `t1-ls1-memory-spec.md:75-83`；`t1-foundation-spec.md:69-75` |
| 依赖顺序 U1→U4→U7 | `t1-ls1-memory-spec.md:73` |
| A17 拆条、增量仅性能 | `t1-ls1-memory-spec.md:36-38`、`:50`；`l2-slice-memory-design.md:69`、`:150`、`:360` |
| A12 现状 J、阻塞、依赖 A02/A04/A13 | `../inventory/2026-12-14-ls1-memory.md:22`、`:39` |
| O1/O2/O6 定义 | `docs/programdb/design/t1-target-spec.md:258`、`:259`、`:263` |
| split 前置/成功/异常/事件 | `…/mem/MemoryMapDB.java:944-984`；事件 `:516-519` |
| join 前置/成功/无 initializeBlocks/事件 | `MemoryMapDB.java:987-1042`；事件 `:538-540` |
| convertToInitialized / convertToUninitialized | `MemoryMapDB.java:1056-1086`、`:1089-1117`（FIXME `:1104`） |
| removeBlock 全序列与禁事件 | `MemoryMapDB.java:1796-1827` |
| checkRange / checkBlockSize 消息 | `MemoryMapDB.java:1844-1871`、`:2036-2050` |
| fireBlockChanged / fireBytesChanged | `MemoryMapDB.java:542-549`、`:551-563` |
| initializeBlocks 全量重建 | `MemoryMapDB.java:263-272` |
| 创建入口（Initialized/Uninit/Mapped/copy） | `MemoryMapDB.java:571-586`、`:651-691`、`:694-724`、`:743-772`、`:775-803`、`:806-843`、`:858-888` |
| MemoryBlockDB delete/split/init/uninit/join | `…/mem/MemoryBlockDB.java:1145-1152`、`:1176-1205`、`:1216-1234`、`:1277-1288`、`:1246-1259` |
| sequenceSubBlocks / possiblyMergeSubBlocks | `MemoryBlockDB.java:1261-1267`、`:1269-1275` |
| native 镜像脏标记与推送 | `MemoryBlockDB.java:916-940`、`:961-983`、`:1001-1018`、`:1035-1040` |
| 五类子块 split/join 条件 | `BufferSubMemoryBlock.java:92-126`；`FileBytesSubMemoryBlock.java:128-168`；`UninitializedSubMemoryBlock.java:68-90`；`ByteMappedSubMemoryBlock.java:161-203`；`BitMappedSubMemoryBlock.java:166-183` |
| 子块 reparent / V3 行写入 | `SubMemoryBlock.java:293-298`；`MemoryMapDBAdapterV3.java:222-274`、`:289-347`、`:363-386` |
| V3 列/subtype 常量 | `MemoryMapDBAdapterV3.java:35-70` |
| 链 id 分列语义（Data1/Data2） | `MemoryMapDBAdapterV3.java:230-231`、`:249`、`:299-300`、`:318-319` |
| Rust 错误码 / GnMemSub / MemStore | `native/ghidra-native/src/db/ffi_mem.rs:183-208`、`:249-257`、`:274-297` |
| `put_image` / attach / reload / detach | `ffi_mem.rs:565-601`、`:621-623`、`:632-634`、`:647-672` |
| `plan_read`/`plan_write` 拒写语义 | `ffi_mem.rs:737-827` |
| 投影 push ABI | `ffi_mem.rs:1198-1234`、`:1242+` |
| `mem.rs` 镜像结构 | `native/ghidra-native/src/db/mem.rs:35-124`、`:148`、`:196-244` |
| ABI 版本 / 头文件导出 | `native/ghidra-native/src/lib.rs:32`；`native/ghidra-native/include/ghidra_native_db.h:136`、`:782-856`、`:786` |
| U1 行 ABI（依赖） | `docs/programdb/design/t1-ls1-u1-blockrows-design.md:8-17` |
| U7 事件 ABI（依赖） | `docs/programdb/design/t1-ls1-u7-events-bytes-changed-design.md`（事件枚举与 `gn_mem_event_detail`） |
| G6 事件归 Rust / 严格顺序 | `t1-foundation-spec.md:62`、`:85`、`:95` |

（完）
