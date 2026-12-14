# T1 LS-1 U2 地址→块解析（A03）设计文档

- 单元：**U2 = A03**（`docs/programdb/design/t1-ls1-memory-spec.md:25`、`:64`、`:71`、`:78`；`docs/programdb/inventory/2026-12-14-ls1-memory.md:13`、`:36`）
- 映射判据：**O2（API 返回内容与顺序）+ O5（惰性 I/O 时机）**；依赖 A04（已完成）
- 日期：2026-12-14　状态：设计稿（先红后绿；本单元只产出本文档，不改源码/测试/头文件/开关）

## 1. 范围与不做的边界

**做（本单元）**：把 `MemoryMapDB.getBlock(Address)` 的命中集、`getKey` 键序的可观察口径、`allAddrSet` 视图、以及 `invalidateCache(boolean all)` 这一**唯一失效入口**的时机，收口为 Rust 内核能力。D1「块查找留 Java」在本单元**作废**（`t1-ls1-memory-spec.md:64`、`rust-core-boundary-contract.md:663`、`inventory/2026-12-14-ls1-memory.md:36`）。

**不做（边界）**：

1. 不改 `.gbf` 字节布局；ABI 仅 append-only；不新增/翻转任何运行时开关默认值；不以 Java 实现充当产品能力（Java oracle 只在测试树用于比对，见 `t1-target-spec.md:268`）。
2. 不做 A05 单块读取与 `Math.min` 静默 clamp（已判 `R`，`t1-ls1-memory-spec.md:35`）；本单元提供「地址→(block_id, block_offset)」结果，块内字节路由仍消费 A04 的 `BlockImage::resolve`（`native/ghidra-native/src/db/mem.rs:205-224`）。
3. 不做 A06 跨块 `getBytes(Address,…)` 循环本体（U3）：本单元只提供逐地址解析入口，U3 在其上叠循环与短读/抛错。
4. 不做 A02 块表行写入与列编码（U1）：本单元消费「块描述符事实」（space、base、length、perm、block_id），不解析 `Memory Blocks` 行体字节。事实可由 Java 壳推送（与 D2 的镜像推送同构，**只推事实、不推算法**），无 JVM 路径由 U1/A01 能力从 `.gbf` 直接重建（见 §6）。
5. 不做 A11 mapped 的映射公式与地址重入（U6）；本单元只固定「mapped 块在地址集合中占区间、在 `getBlock` 中照常命中」这一存在性语义。
6. 不做 A12 结构操作本体（U4）；本单元只定义结构变化后**失效入口**的调用契约，不实现 `split/join/convert/removeBlock` 的行与字节重映射。
7. 不在内核派生地址键：`ghidra_native_db.h:823-829` 明确 `no gn_mem_key_* export`、kernel never derives a key。键序在本单元只做**内核可见性校验**，不改既有地址映射 ABI（`ghidra_native_db.h:1111-1162`）。这不是把键计算留给 Java 产品路径——键计算本来就在 Rust 地址映射内核（`native/ghidra-native/src/db/ffi_address_map.rs`），本单元令内存侧消费/校验其序。

## 2. Java oracle 事实（精确 file:line）

> 以下均为源码核实结果，作为**测试 oracle**；产品实现必须在 Rust。路径前缀省略时见 §8 事实清单。

### 2.1 `getBlock(Address)` 命中集与 `getBlocks()` 顺序

- 入口：`MemoryMapDB.java:456-459` `getBlock(Address addr)` → `getBlockDB(addr)`。
- 命中算法 `:485-506`：`lastBlock != null && lastBlock.contains(addr)` 先命中（`:486-490`，**纯缓存快捷路径，非可观察语义**）；否则在按 start 排序的 `blocks`（`:69 private List<MemoryBlockDB> blocks;// sorted list of blocks`）上 `Collections.binarySearch(tmpBlocks, addr, BLOCK_ADDRESS_COMPARATOR)`（`:491-492`）；`index>=0` 直接命中（`:493-495`）；否则 `index = -index-2`（插入点前移一位）取前驱块，再 `block.contains(addr)` 复核（`:497-504`）；都不成立返回 `null`（`:505`）。
- 比较器 `:82-86`：`BLOCK_ADDRESS_COMPARATOR = (o1,o2) -> ((MemoryBlock)o1).getStart().compareTo((Address)o2)` —— **只比 start，不比 end**；end 的包含判定交给 `contains`。
- 含 end 的区间查询 `:2127-2151` `getBlocks(Address start, Address end)`：对 start 二分、插入点取前驱（`:2131-2134`），前驱 `contains(start)` 才加入（`:2135-2140`），随后 `while (++index < size)` 且 `block.getStart().compareTo(end) > 0` 即 break（`:2142-2147`）——**只以 start 与 end 比较，不对 end 做包含复核**。
- 全量顺序 `:895-898` `getBlocks()` 在写锁内 `blocks.toArray(...)`，顺序即 start 升序；adapter 契约 `MemoryMapDBAdapter.java:175-179` 明确 `getMemoryBlocks()` 返回「sorted on start Address」。
- 排序不变量来源：`MemoryBlockDB` 的 `setSubBlocks/refresh` 调用 `Collections.sort(list)`（`MemoryBlockDB.java:189`），块表按 start 装载（`MemoryMapDB.java:264`）。

### 2.2 Address 与块 start/end 的比较口径（64 位无符号 / 溢出）

- `MemoryBlockDB.contains(Address)` `MemoryBlockDB.java:240-247`：先 `addr.hasSameAddressSpace(startAddress)`（`:242`，`GenericAddress.java:306-308` 定义为 `addrSpace.equals(...)`），再 `long offset = addr.subtract(startAddress)`（`:243`），命中条件 `offset >= 0 && offset < length`（`:244`）——**半开区间 `[start, start+length)`，用有符号 long 差值判断**。
- `getStart() = startAddress`（`:249-252`）；`getEnd() = startAddress.add(length - 1)`（`:254-257`，**可能抛 `AddressOverflowException`**）；`getSize() = length`（`:259-262`）；`getSizeAsBigInteger() = unsignedLongToBigInteger(length)`（`:264-267`，**length 按无符号 64 位解释**）。
- `AbstractAddressSpace.subtract` `AbstractAddressSpace.java:274-289`：不同 space 时允许同 base 的 overlay，否则 `IllegalArgumentException`；同空间直接 `addr1.getOffset() - addr2.getOffset()`（**普通 long 回绕差值**）。所以「同空间 + 回绕后落在 `[0,length)`」是 oracle 的精确口径。
- `GenericAddress.compareTo(Address)` `GenericAddress.java:200-210`：先比 space（`AbstractAddressSpace.java:491-527`：overlay > 非 overlay，非 overlay 按 `getSpaceID()` 差值、同 ID 按类名），同 space 时**有符号空间用 `Long.compare(offset, otherOffset)`，无符号空间用 `Long.compareUnsigned(offset, otherOffset)`**（`:205-209`）。
- 空间符号判定 `AbstractAddressSpace.java:86`：`signed = (type == TYPE_CONSTANT || type == TYPE_STACK)`；`:88-95` 无符号 offset 域 `[0, spaceSize-1]`、有符号域 `[-maxOffset, maxOffset]`；`:78-81` 64 位 space 的 `spaceSize = 0`、`wordAddressMask = -1`。`hasSignedOffset()` `:133`。
- `addNoWrap` `AbstractAddressSpace.java:360-395`：负数走 `subtractNoWrap`；空间溢出检查为**无符号版** `Long.compareUnsigned(max, result) < 0 || Long.compareUnsigned(result, addrOff) < 0 → throw`（`:388-391`）。这决定 U3 的 `AddressOverflowException` 语义，U2 只需保证 end 不以会溢出的 `base+length-1` 形式存储。
- **设计结论**：内核按 `(space_id, base_offset: i64, length: u64, signed: bool)` 存储；命中用 `Long.compareUnsigned` 或 `Long.compare` 按空间符号选择，差值判断复刻 `offset>=0 && offset<length`；**不存 end offset**，从而规避 `getEnd()` 的溢出抛错面。

### 2.3 `getKey` 键序语义

- 常量：`AddressMap.java:32 INVALID_ADDRESS_KEY = -1`；`AddressMapDB.java:54-69` `ADDR_TYPE_SHIFT=60`、`ADDR_OFFSET_SIZE=32`、`MAX_OFFSET=(1L<<32)-1`、`ADDR_OFFSET_MASK`、`BASE_MASK`；`:71-93` 类型标签（ABSOLUTE/RELOCATABLE/REGISTER/STACK/EXTERNAL/VARIABLE/HASH/NO）；`:113 NATIVE_BLOB_MAGIC`。
- 入口 `AddressMapDB.getKey(Address, boolean)` `:546-559`：`nativeActive()` 时走 `nativeGetKey`（`:348-359`：checkAddressSpace → `normalize = isInDefaultAddressSpace` → `nativeHandle.encode(describe, create?OP_CREATE:OP_MATCH)`；`STATUS_NEED_CREATE` 时 `getBaseAddressIndex(...,INDEX_CREATE)` + `reloadNativeSnapshot()` + MATCH 重试）；非 native 时 `encodeRelative(addr,false, create?INDEX_CREATE:INDEX_MATCH)`；`IllegalArgumentException` 统一转 `INVALID_ADDRESS_KEY`。
- `nativeKey` `:374-386`：`STATUS_OK → key`、`STATUS_INVALID → INVALID_ADDRESS_KEY`、`STATUS_ILLEGAL_CLASS → IllegalArgumentException`。`ffi_address_map.rs:33-36` 状态 0/1/2/3。
- `encodeRelative` `:939-982`：HASH → `HASH_ADDR_TYPE_LONG | offset`；RAM/CODE/DELETED/OTHER → checkAddressSpace、`baseIndex=getBaseAddressIndex(...)`、`Integer.MIN_VALUE → INVALID_ADDRESS_KEY`、`MATCH_OR_PREVIOUS → offset=MAX_OFFSET`、`MATCH_OR_NEXT → offset=0`，最终 `RELOCATABLE_ADDR_TYPE_LONG | ((long)baseIndex<<32) | (offset & ADDR_OFFSET_MASK)`；其余走 `encodeAbsolute`。**键序由 type tag(高 4 位) → baseIndex(中 32 位) → offset(低 32 位) 的字典序决定**。
- 范围键 `getKeyRanges` `:1039-1103`：同空间先 `addKeyRanges`，`nativeActive && create` 时 `reloadNativeSnapshot()`；跨空间走 `AddressSetView` 版本；`set==null && create` 抛 `IllegalArgumentException`，`set==null && !absolute` 取缓存的 `allKeyRanges`。`addNormalizedRange` `:1199-1239` 按 `BASE_MASK` 分段。
- 键序的升级期固化点：`MemoryMapDB.java:308-319 domainObjectReady(UPGRADE)` 对每块 `addrMap.getKey(block.getEnd(), true)`（`:315-317`），保证 32 位块内所有地址都有键；块起点变更时 `MemoryBlockDB.java:1154-1174 setStartAddress` 先 `markNativeImageDirty()`（客户端 `:1158`）再 `getKeyRanges(set,true)` 并以 `addrMap.getKey(newStartAddr,true)` 写 `START_ADDR_COL`。
- 投影键序（内核可见的既有形状）：`MemoryBlockDB.pushNativeProjectionKeys` `:942-960` 按 `subs` 的块内偏移顺序推 `[getKey(firstByte), getKey(lastByte)+1)`；`gn_mem_set_span_keys` 校验 `count == image.sub_blocks().len()` 且每对 `key_hi > key_lo`（`ffi_mem.rs:1263-1285`）。**本单元不改键推导，只把「键必须非降序且与块 start 序一致」变成内核可校验不变量**（见 §4 D-U2-3）。

### 2.4 `allAddrSet` 视图与缓存失效点

- 字段与构造：`MemoryMapDB.java:70 private AddressSetView allAddrSet = new AddressSetViewAdapter();`（构造时 `:110-111` 调 `initializeBlocks()` 再 `allAddrSet = buildFullMemoryAddressSetView()`）；`:203-209` 构造为 `AddressSet set`，对每块 `set.add(block.getStart(), block.getEnd())`，最后包成 `AddressSetViewAdapter`。**相邻/重叠区间由 `AddressSet` 合并**，视图不可变（每次更新换新 adapter）。
- 委托面：`:890-893 getSize()=allAddrSet.getNumAddresses()`；`:1690-1792` 的 `contains(Address)`/`contains(start,end)`/`contains(AddressSetView)`/`isEmpty`/`getMinAddress`/`getMaxAddress`/`getNumAddressRanges`/`getAddressRanges`/`getNumAddresses`/`getAddresses`/`intersects`/`intersect`/`union`/`subtract`/`xor`/`hasSameAddresses` 全部委托 `allAddrSet`。
- 增量更新：`:241-245 addToAllAddressSet(min,max)` 先 `new AddressSet(allAddrSet)` 复制再 `add` 再换新 adapter；`:247-251 removeFromAllAddressSet(min,max)` 同构用 `delete`。
- **`allAddrSet` 与 `addrSetViews` 的区别（关键 O5 事实）**：`:211-218` javadoc 原文：`initializeBlocks()` 只失效 `addrSetViews`、**不影响 `allAddrSet`**；`reloadAll()` 才强制全量重建所有地址集。`blockExecuteChanged` `:274-288` 只改 `addrSetViews.execute`（且 `addrSetViews==null` 时直接 return），**不触碰 `allAddrSet`**。`getMemoryAddressSetViews()` `:223-229` 懒构建，`:231-239` 双重检查 synchronized。
- **写路径触发点（逐条核实）**：

| 触发点 | 源码 | 对 `allAddrSet` / 视图的作用 |
|---|---|---|
| 构造 | `:110-111` | 全量 `buildFullMemoryAddressSetView()` |
| create block（6 处） | `:673-674`、`:713-714`、`:762-763`、`:793-794`、`:833-834`、`:877-878` | 各 `addToAllAddressSet(start,end)` + `initializeBlocks()` |
| `moveBlock` | `:927` | `reloadAll()`（全量） |
| `split` / `convert*` | `:977`、`:1075`、`:1106` | 仅 `initializeBlocks()`（`allAddrSet` 保持旧视图） |
| `removeBlock` | `:1812-1813` | `removeFromAllAddressSet(start,end)` + `initializeBlocks()` |
| `setDomainObject` | `:298-306` | `reloadAll()` |
| `invalidateCache(boolean)` | `:197-201` | `reloadAll()`（全量） |

- `allAddrSet` 只在全量路径或显式增删端点时变化；`initializeBlocks()`（`:263-272`）做 `blocks=adapter.getMemoryBlocks()`、`lastBlock=null`、`nameBlockMap=new HashMap<>()`、`addrSetViews=null`、`addrMap.memoryMapChanged(this)`、条件性 `getAddressFactory().invalidateOverlayCache()`（`:269-271`）。

### 2.5 `invalidateCache(boolean all)` 唯一失效入口

- `MemoryMapDB.java:196-201`：`invalidateCache(boolean all)` 在写锁内**无条件** `reloadAll()` —— **`all` 参数被忽略，false 也是全清**。这是唯一公开失效入口（`getBlock`/`getBlocks` 读路径无其它失效口）。
- `reloadAll()` `:253-261`：依次 `fileBytesAdapter.refresh()` → `adapter.refreshMemory()` → `initializeBlocks()` → `allAddrSet = buildFullMemoryAddressSetView()`，出 synchronized 后 `addrMap.memoryMapChanged(this)`。
- 上层级联：`ProgramDB.java:1863-1880 clearCache(boolean all)`：写锁 → `super.clearCache(all)` → 刷新名称/overlay → `addrMap.invalidateCache()` → `refreshImageBase` → 逐 manager `managers[i].invalidateCache(all)`；调用点 `:1269`、`:1298`、`:2115`、`:2152`、`:2270`（`clearCache(true)`）与 `:1953`、`:1994`（`clearCache(false)`）。**注意 `clearCache(false)` 传到本单元仍是全清**（`all` 被忽略）。
- 设计含义：内核的 `all` 参数必须保留以匹配签名，但语义固定为「全量重建」；若将来要引入「只刷视图」语义，`false` 也不得自动变成局部失效（否则与 oracle 不符，见 §7 停车条件）。

### 2.6 镜像缓存（`NativeMemoryView`）相关的 invalidation 语义（D1/D2/D3 原文）

`docs/programdb/design/l2-slice-memory-design.md:67-69` 原文：

> **D1 边界位置**：Rust `mem` 模块位于 `ChainedBuffer` 之上、`MemoryBlockDB` 之下。它**不认识**「地址属于哪一块」，只接受 `(block_id, offset_in_block, len, out_ptr)`；块的查找仍在 Java（`allAddrSet` 留 Java）。

> **D2 子块镜像**：启动时由 Java 把该块的 `subBlocks` 列表（类型、链 id、链内长度、块内偏移）一次性推给 Rust，Rust 存成紧凑数组并按块内偏移排序；查询用二分，与 Java 的 `findBlock` 语义一致（`MemoryBlockDB.java:534-549`）。

> **D3 结构变化**：M1 期任何结构操作（`split/join/convert/initialize`）后调用 `gn_mem_reload(block_id)` 全量重建镜像。M2 才做增量更新（复用已交付的 `chained_split/append` 事件）。**M1 期宁可重建，不做增量**——增量是 bug 的主要来源。

**本单元决定：D1 作废；D2 的事实推送形状保留；D3 的全量重建纪律保留并扩展到地址索引。**

- Java 侧镜像失效链：`MemoryBlockDB.pushNativeImage` `:916-940`，同 manager 且未 stale 则直接返回（`:918-921`），否则 `buildNativeImage()` + `view.reload(...)` 或 `view.attach(...)`（`:922-926`），成功后 `nativeImageAttached=true/nativeImageStale=false` 并推投影键（`:927-932`），失败则置 `attached=false/handle=0/stale=true`（`:933-937`）。`:902-909` javadoc 明确 attach 是**懒**的（J-M6）：未读块没有镜像也没有投影。
- `markNativeImageDirty()` `:1035-1040` 置 `nativeImageStale=true` 且 `nativeUnusable=false`；调用点 `:192`、`:1158`、`:1178`、`:1218`、`:1248`、`:1279`。`detachNativeImage()` `:1028-1033` 释放并置 stale。`releaseNativeImage()` `:883-900`。
- 内核侧镜像失效：`put_image` `ffi_mem.rs:575-601` 在替换镜像时 `store.block_addr.remove(&block_id)`、`store.span_keys.remove(&block_id)`、`generation+=1`（`:593-595`）；`gn_mem_detach` `:647-664` 同样清两项（`:657-658`）。这保证「未重推的块从投影中缺席，而不是拿旧键服务」（注释 `:589-592`）。
- `NativeMemoryView` 类本身：只转发、不持镜像/链（`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:40-46`）；无自身开关，gate 在调用方 `ghidra.db.nativeMem.enabled`（`:73-78`）；ABI 必须精确 `1.1`（`:91-98`）；错误码 -1/-2/-12/-13 与 crate -101 按其命名空间翻译（`:59-71`、`:101-117`）；`lastError` 同线程紧随调用读取、per-thread scratch（`:80-85`）。
- `NativeMemoryView.setStartAddress` `:1001-1017` **不自行 markDirty/detach**（J-M6），由 `MemoryBlockDB.setStartAddress` 负责（`:1154-1158`）——U2 的地址索引失效必须挂在同一处，不能另起第二入口。

## 3. Rust 现状（精确行号）与缺口

**已有（append-only 基线，均逐字节不变）**：

- ABI 版本 `native/ghidra-native/src/lib.rs:24-32 GN_ABI_VERSION = 0x0001_0001`；crate 错误 `GN_OK=0/GN_E_ILLEGAL_ARG=-4/GN_E_SCHEMA_VERSION=-11/GN_E_INTERNAL=-101`（`:34-41`）。
- 投影 ABI `native/ghidra-native/include/ghidra_native_db.h:823-857`：`:830-833 GnMemSpanKey{int64 key_lo;int64 key_hi}`；`:835-844 GnMemInitSeg`（48B，key_lo0/key_hi8/off_lo16/off_hi24/space_id32/perm36/_pad37/block_id40）；`:846-848 gn_mem_set_block_addr(bm,block_id,space_id,base_offset,perm)`；`:849-850 gn_mem_set_span_keys(bm,block_id,keys,count)`；`:851 gn_mem_initialized_generation`；`:855-857 gn_mem_initialized_iter`。注释 `:823-829` 明确 kernel never derives a key、无 `gn_mem_key_*`。
- 地址映射 ABI `ghidra_native_db.h:1111-1162`：family `0x01`，错误 -4/-7/-9/-100/-101；`:1122-1129 gn_addr_map_encode(handle,space_rank,space_type,offset,desc_flags,namespace_id,index_op,out_key,out_status)`（op 0 create/1 match/2 match-or-next/3 match-or-previous；status 0/1/2/3）；`:1132-1136 encode_absolute`；`:1138-1144 decode`；`:1146-1158 gn_addr_map_key_range`；`:1160-1162 close/dispose/live_count`。实现 `native/ghidra-native/src/db/ffi_address_map.rs:1-36`。
- 内核存储 `native/ghidra-native/src/db/ffi_mem.rs:274-297 MemStore { images, file_bytes_hits, owned, unavailable, generation, block_addr: HashMap<i32,BlockAddrInfo>, span_keys: HashMap<i32,Vec<(i64,i64)>> }`；`:302-307 BlockAddrInfo{space_id:u32,base_offset:i64,perm:u8}`；`:309-314` 全局 `STORES: LazyLock<Mutex<HashMap<u64,MemStore>>>`。
- `gn_mem_set_block_addr` `ffi_mem.rs:1191-1234`：`ffi_body!` + `check_handle`（`:1205-1208`）、`perm>7` 非法（`:1209-1211`）、**`base_offset<0` 非法（`:1212-1214`）**、无镜像则非法（`:1220-1222`）、写入后 `generation+=1`（`:1223-1232`）。可重推，last push wins（`:1191-1196`）。
- `gn_mem_set_span_keys` `ffi_mem.rs:1236-1293`：null/对齐校验（`:1252-1257`）、count 与镜像子块数一致且在读数组前检查（`:1263-1272`，R-M1）、`key_hi<=key_lo` 拒绝（`:1281-1285`）、写入并 bump generation（`:1286-1291`）。
- 代际读取 `gn_mem_initialized_generation` `:1295-1304`、`gn_mem_initialized_iter :1383-1420`；布局测试 `:1510-1520`（`GnMemSub` 32B/8）与 `:1525-1539`（`GnMemSpanKey` 16B、`GnMemInitSeg` 48B）。
- 块内定位 `native/ghidra-native/src/db/mem.rs:124 BlockImage`、`:196 byte_len()`、`:201 sub_blocks()`、`:205-224 resolve`（按 `block_offset` 二分、末尾静默 clamp、负 offset/len 返 Err）。

**缺口（本单元要补）**：

1. **没有任何地址→块入口**：导出清单只有 `gn_mem_attach :621`、`gn_mem_reload :632`、`gn_mem_detach :647`、`gn_mem_put_into :893`、`gn_mem_get_into :1044`、`gn_mem_file_bytes_hits :1132`、`gn_mem_set_block_addr :1198`、`gn_mem_set_span_keys :1242`、`gn_mem_initialized_generation :1301`、`gn_mem_initialized_iter :1384`；grep `find_block|address_to_block|all_addr|invalidate` 在 `ffi_mem.rs` 只命中镜像清理。**现有原语只接受 `(block_id, offset_in_block, len, out_ptr)`**，正是 D1 的形状。
2. **没有块长度/区间**：`BlockAddrInfo` 只有 `space_id/base_offset/perm`（`:302-307`），无法判断「地址是否落在块内」，也没有 `allAddrSet` 的区间并集视图。
3. **负 base_offset 被 `gn_mem_set_block_addr` 拒绝**（`:1212-1214`），但 Java 有符号 space（`STACK/CONSTANT`，`AbstractAddressSpace.java:86`）的 `getStart().getOffset()` 可以为负。**不能原地改**（append-only + 旧行为不变），必须新增入口。
4. **没有失效入口**：`reloadAll/initializeBlocks/blockExecuteChanged` 的触发时机只在 Java；内核只有 `put_image` 对单块投影的被动清理（`:593-595`、`:657-658`）。
5. **键序未成为内核不变量**：`gn_mem_set_span_keys` 只校验 `key_hi>key_lo`（`:1281-1285`），不校验跨块/跨子块的非降序，也不与块 start 序对齐。
6. **无 `GnMemAddr*` 结构与错误码**：需新增（见 §4），并保持 `gn_mem_*` 命名空间独立（`-1/-2/-12/-13` 已被占用，见 `NativeMemoryView.java:59-71`）。

## 4. 拟新增/改动的 append-only ABI 与实现落点

**决定 D-U2-1**：D1 作废，地址→块解析下沉 Rust。ABI 版本由 `0x00010001` 追加到 `0x00010002`（`lib.rs:32`、`gn_abi_version()` `ghidra_native_db.h:136`）；**既有结构体、函数签名与导出逐字节不变**，旧版本入口行为不变；新增段只在头文件末尾追加。

**决定 D-U2-2**：内核以「块描述符事实 + 排序区间索引」实现命中集与 `allAddrSet`，Java 只推事实（与 D2 同构），**解析算法在 Rust**。事实源在无 JVM 路径由 U1/A01 从 `.gbf` 直接重建（§6）。

### 4.1 新增结构（`ghidra_native_db.h` 新段，8 字节对齐，`#[repr(C)]`）

```c
/* GnMemBlockDesc: one attached block's address facts, 32 bytes.
   base_offset is the block start offset in its address space; length is u64
   (unsigned 64-bit blocks are legal), so callers must NOT store end = base+len-1. */
typedef struct GnMemBlockDesc {
    int32_t  block_id;      /* 0 */
    uint32_t space_id;      /* 4 */
    int64_t  base_offset;   /* 8, may be negative in signed spaces */
    uint64_t length;        /* 16, > 0 */
    uint32_t perm;          /* 24, read=1|write=2|execute=4, <= 7 */
    uint32_t flags;         /* 28, bit0=mapped, bit1=initialized; reserved=0 */
} GnMemBlockDesc;           /* sizeof 32, alignof 8 */

/* GnMemAddrBlock: result of gn_mem_find_block, 48 bytes. */
typedef struct GnMemAddrBlock {
    uint8_t  found;         /* 0: 1: address is in [base, base+length) */
    uint8_t  signed_space;  /* 1: compare offsets with Long.compare */
    uint16_t reserved0;     /* 0 */
    int32_t  block_id;      /* 4, -1 when found == 0 */
    uint32_t space_id;      /* 8 */
    int64_t  base_offset;   /* 16 */
    uint64_t length;        /* 24 */
    int64_t  block_offset;  /* 32, addr - base (never negative on hit) */
    uint32_t perm;          /* 40 */
    uint32_t flags;         /* 44 */
} GnMemAddrBlock;            /* sizeof 48, alignof 8 */

/* GnMemAddrRange: one coalesced allAddrSet range. */
typedef struct GnMemAddrRange {
    uint32_t space_id;      /* 0 */
    int32_t  reserved;      /* 4 */
    int64_t  lo;            /* 8, inclusive */
    int64_t  hi;            /* 16, inclusive */
    int32_t  block_count;   /* 24 */
    int32_t  reserved1;     /* 28 */
} GnMemAddrRange;            /* sizeof 32, alignof 8 */
```

### 4.2 新增导出（全部返回 `gn_mem_*` 命名空间）

| 函数 | 语义 | 错误码 |
|---|---|---|
| `int32_t gn_mem_set_addr_index(gn_handle bm, const GnMemBlockDesc* blocks, uint32_t count, uint32_t generation_hint)` | **原子替换**内核排序索引 + `allAddrSet` 区间并集；`count==0` 表示清空。校验每块 `length>0`、`perm<=7`、排序键 `(space_id, base_offset)` 严格升序、区间不重叠、无 `base+length` 表示性溢出（按空间符号检查）；任一项失败**整体不写入**。成功后 `generation+=1`。`generation_hint` 仅用于调用方对账，内核不解释。 | `0` / `-1` handle / `-2` illegal（含 null、错位、重复/重叠/无序、坏 length/perm） |
| `int32_t gn_mem_find_block(gn_handle bm, uint32_t space_id, int64_t offset, GnMemAddrBlock* out)` | `getBlock(Address)` 的纯函数等价：按 space 二分定位，命中半开 `[base, base+length)`；`out->found=1` 并填 `block_id/block_offset/perm/flags/signed_space`；未命中 `found=0,block_id=-1`，**这不是错误**（对应 Java 返回 `null`）。`out` 非 null 且 8 对齐。 | `0` / `-1` / `-2` |
| `int32_t gn_mem_addr_set_ranges(gn_handle bm, GnMemAddrRange* out, uint32_t cap, uint32_t* out_total, uint32_t* out_written)` | `allAddrSet` 的只读快照：按 `(space_id, lo)` 升序返回**合并后**的闭区间（对应 `set.add(start,end)` 的 AddressSet 合并），边界为 `lo=base`、`hi=base+length-1`（由内核内部以 `length` 表达，避免调用方溢出）。`cap==0` 时 `out` 必须为 null，仅回总数（形状对齐 `gn_mem_initialized_iter :852-857`）。 | `0` / `-1` / `-2` |
| `int32_t gn_mem_addr_index_generation(gn_handle bm, uint64_t* out_gen)` | 与 `gn_mem_initialized_generation :1295-1304` 同形状；`find_block` + `addr_set_ranges` 的 count/fetch 对前后比较，不一致则重试，防止撕裂视图（O5）。 | `0` / `-1` / `-2` |
| `int32_t gn_mem_invalidate_cache(gn_handle bm, uint32_t all)` | **唯一失效入口**，对应 `MemoryMapDB.invalidateCache(boolean)` `MemoryMapDB.java:197-201`：`all==0` 也执行**全量**重建（参数保留、语义与 oracle 一致）；调用后索引进入「空/过期」状态，`generation+=1`，随后必须由壳或 U1 重新 `gn_mem_set_addr_index`。不做任何 `.gbf` 写、不释放块镜像（镜像失效仍走 `put_image`/`detach` 的 D3 路径）。 | `0` / `-1`（`all>1` 视为 `-2`） |

**决定 D-U2-3（键序内核可见性）**：不新增任何 `gn_mem_key_*` 导出。在 `gn_mem_set_addr_index` 与 `gn_mem_set_span_keys` 的校验中追加「同一 block 的 `span_keys` 必须与地址映射键的非降序一致」的**断言式校验**（测试构建用 `ffi_address_map` 的 encode 复算；发布构建只做非降序与区间不相交检查）。这样键序对内核可见、可测，又不违反 `ghidra_native_db.h:827-828` 的「kernel never derives a key」。

### 4.3 实现落点（本设计只登记，不实施）

- `native/ghidra-native/include/ghidra_native_db.h`：文末追加 §4.1 结构与 §4.2 声明；不改 `:703-857` 与 `:1111-1162` 任何既有行。
- `native/ghidra-native/src/lib.rs:32`：`GN_ABI_VERSION` → `0x00010002`；`native/ghidra-native/src/db/ffi_mem.rs:183-208` 附近追加错误常量（**复用现有 -1/-2，不占用 -12/-13**），`:274-307` 的 `MemStore` 追加 `addr_index`/`addr_ranges` 字段（append，不改既有字段顺序与偏移），新 `ffi_body!` 入口紧随 `:1293` 之后追加。
- 排序与区间合并复用 `BlockImage` 的排序纪律（`mem.rs:189` 同构），命中判定用「按 space 符号选 `Long.compare`/`Long.compareUnsigned` + 半开差值」复刻 `MemoryBlockDB.java:240-247` 与 `GenericAddress.java:200-210`。
- 新增布局测试沿用 `ffi_mem.rs:1510-1540` 风格，断言 `GnMemBlockDesc=32/8`、`GnMemAddrBlock=48/8`、`GnMemAddrRange=32/8` 及字段偏移。
- Java 壳（另一侧实现单元）：`NativeMemoryView.java` 追加绑定/包装与「把块描述符推送 + 失效入口挂到 `MemoryMapDB.initializeBlocks/reloadAll/blockExecuteChanged`、`setStartAddress`」的调用点；**不实现解析算法**。开关默认保持 `false`（`l2-slice-memory-design.md:73` D7）。

**约束核对**：`.gbf` 不动；ABI 全 append；不翻开关默认；内核显式失败（非法输入 `-2`），不以 Java 实现替代产品能力（`rust-core-boundary-contract.md:672-679`）。

## 5. 先红后绿用例清单 + O 判据映射（O2/O5）

> 判据定义：`t1-target-spec.md:259` O2＝返回值与迭代顺序逐条相同；`:262` O5＝何时触发磁盘读写相同。红：先以 Java oracle 固定期望，在未接新 ABI 的基线上失败；绿：Rust 入口产出同值且无 JVM 用例通过。

| ID | 构造 | 期望（Java oracle） | O |
|---|---|---|---|
| U2-R1 | 块首地址精确命中 | `found=1`、`block_id` 对应块、`block_offset=0`（`MemoryMapDB.java:493-495`） | O2 |
| U2-R2 | 块内部命中（模拟 `lastBlock` 已缓存/未缓存两态） | 两种调用序列返回**同一** block_id 与 offset（`:486-490` vs `:491-504` 等价） | O2 |
| U2-R3 | 块末地址命中（`offset==length-1`） | `found=1`（`MemoryBlockDB.java:244` 半开区间） | O2 |
| U2-R4 | 两块间空洞地址 | `found=0`，**不是错误**（`:505` 返回 null） | O2 |
| U2-R5 | 相同 offset、不同 `space_id` | 不跨空间命中（`MemoryBlockDB.java:242`、`GenericAddress.java:306-308`） | O2 |
| U2-R6 | 有符号 space（STACK/CONSTANT）负 offset | `signed_space=1`，用 `Long.compare` 路径（`AbstractAddressSpace.java:86`、`:200-209`） | O2 |
| U2-R7 | 无符号 64 位 space 近 `2^64-1` 的块 | 用 `Long.compareUnsigned`，无回绕误命中；`length` 以 `u64` 表达（`MemoryBlockDB.java:266`、`GenericAddress.java:205-209`） | O2 |
| U2-R8 | 相邻块 A 尾 + B 首（含插入点 `-index-2`） | 各自命中正确块，B 首不被 A 吞（`:497-504`） | O2 |
| U2-R9 | 推送含重叠/无序/零长度描述符 | `-2`，索引完全不变（原子性）；无「静默选一个」 | O2 |
| U2-R10 | `getBlocks()` 顺序 | 内核返回索引顺序与 Java `blocks` 的 start 升序逐项相同（`:895-898`、`MemoryMapDBAdapter.java:175-179`） | O2 |
| U2-R11 | `allAddrSet` 区间并集（相邻/重叠块） | `addr_set_ranges` 合并后的范围与 `AddressSet.add(start,end)` 一致；`getSize()` 同值（`:203-209`、`:890-893`） | O2 |
| U2-R12 | `blockExecuteChanged` 后查 `allAddrSet` | 完全不变（`:274-288` 只改 `addrSetViews.execute`） | O2/O5 |
| U2-R13 | `initializeBlocks()` 语义 | `addrSetViews` 失效但 `allAddrSet` 与地址索引保持（`:211-218`、`:263-272`） | O5 |
| U2-R14 | `invalidateCache(false)` | 仍全量重建（`all` 被忽略，`:196-201`）；`generation` +1、索引清空待重推 | O5 |
| U2-R15 | `invalidateCache(true)` 触发序列 | `fileBytes.refresh → adapter.refreshMemory → initializeBlocks → rebuild allAddrSet → addrMap.memoryMapChanged`（`:253-261`），无额外磁盘 I/O | O5 |
| U2-R16 | 六条 create 路径 + remove + move + split/join/convert | 失效时机逐条对齐 §2.4 表：create/remove 增量更新视图，move 全量，split/join/convert 仅视图失效（`:673-878`、`:927`、`:977/:1075/:1106`、`:1812-1813`） | O5 |
| U2-R17 | `attach/reload/detach` 单块镜像 | `block_addr`/`span_keys` 被清、`generation` +1（`ffi_mem.rs:593-595`、`:657-658`），旧键不再服务 | O5 |
| U2-R18 | 投影键序 | 同块 `span_keys` 非降序且 `key_hi>key_lo`、count==子块数（`:1263-1285`）；跨块顺序与 start 序一致（D-U2-3） | O2 |
| U2-R19 | 非法地址类 / 归一化溢出 | 既有 `gn_addr_map_encode` 返回 status=2/3；`getKey` 侧映射为 `INVALID_ADDRESS_KEY=-1`（`AddressMapDB.java:374-386`、`AddressMap.java:32`） | O2 |
| U2-R20 | 查询期间并发重推索引 | `generation` 前后不一致即重试，无撕裂集合（复用 `:280-285` 的 count/fetch 模式） | O5 |
| U2-R21 | 无 JVM 解析抽样 | `dbdump` 从 `.gbf` 重建索引后解析的地址集合与 oracle 逐条相同（§6） | O2/O5 |

绿灯条件：R1–R21 全绿；`nativeBytes == bytesRead`、`fileBytesSkipped == 0`、`fallbackWarnings == 0`（`l2-slice-memory-design.md:73` D7 三硬门）；无 JVM 证据齐备。

## 6. 无 JVM 证据计划

1. **纯 Rust 单元测试**（`native/ghidra-native/src/db/ffi_mem.rs` 新测试模块）：直接调 `gn_mem_set_addr_index` / `gn_mem_find_block` / `gn_mem_addr_set_ranges` / `gn_mem_invalidate_cache`，覆盖 R1–R20，不启动 JVM。
2. **`dbdump` 只读解析**：扩展 `dbdump`，复用 A01 已交付的无 JVM 表行读取（`docs/programdb/design/l2-slice-memory-design.md:289-310`、`native/ghidra-native/tests/mem_rows_no_jvm.rs`）从 `.gbf` 读出块 start/length，组装 `GnMemBlockDesc[]` 推给内核，导出 N 个抽样地址的 `find_block` 结果与 `allAddrSet` 区间快照。**Oracle 由 headless 生成，比对在 Rust 侧完成**（脚本只传 exit code）。
3. **`dbdump --verify` + 一键闸门**：`docs/programdb/tools/verify-nojvm-read.ps1:13-21` 的编排（生成 oracle → `dbdump --verify` → 原样传播退出码；`:24-28` 默认 `native/ghidra-native/target/release/dbdump.exe`）；证据落 `docs/programdb/evidence/rust-core/u2/CONTRACT.md`（`t1-ls1-memory-spec.md:83`）。
4. **ABI 守卫**：布局测试覆盖 §4.1 三个结构的尺寸/偏移；校验 `gn_abi_version()==0x00010002` 且旧 `0x00010001` 导出逐字节等价（回归 `ffi_mem.rs:1510-1540` 风格）。
5. **静态检索**：确认 Java 侧不再持有 `getBlock` 的解析算法（只保留 oracle 与薄壳推送），确认不存在第二处失效入口；确认 `ghidra_native_db.h:827-828` 的 no-key-export 约束未被破坏。

## 7. 风险 / 停车条件 / 未取证项

- **R-1 负 base_offset**：现有 `gn_mem_set_block_addr` 明确拒绝负数（`ffi_mem.rs:1212-1214`），而 Java 有符号 space 允许负 offset（`AbstractAddressSpace.java:86-95`）。**不能改旧入口**；新入口 `GnMemBlockDesc.base_offset` 允许负值并按 `flags`/space 符号比较。若实现试图复用旧入口并放宽校验 ⇒ 停车（append-only + 旧行为不变）。
- **R-2 64 位溢出**：`getEnd() = start.add(length-1)` 可抛 `AddressOverflowException`（`MemoryBlockDB.java:254-257`）；内核必须以 `length` 表达区间，区间并集快照的 `hi` 只在返回时计算。若空间为无符号且 `base+length` 超过 `u64` ⇒ 推送期 `-2`，不得回绕。
- **R-3 键序导出越界**：若要求内核**派生**键或新增 `gn_mem_key_*`，与 `ghidra_native_db.h:823-829` 冲突 ⇒ 停车，须 owner 裁定并 append-only 另案；本设计只做可见性/校验。
- **R-4 D1 复活**：任何把 `getBlock`/`allAddrSet` 留在 Java 作为**产品能力**的设计 ⇒ 停车（`rust-core-boundary-contract.md:663`、`:693`、线下 D1 作废结论）。D2 的「Java 推事实」是允许的，因为算法在 Rust。
- **R-5 失效双入口**：`clearCache(false)` 仍全清（`ProgramDB.java:1953/:1994` → `MemoryMapDB.java:196-201`）。若实现把 `all==false` 理解为局部失效 ⇒ O5 偏差 ⇒ 停车。
- **R-6 依赖未就绪**：真实无 JVM 事实源依赖 U1（A02 行编解码）；U1 未落地时用 Java 推事实只能用于**测试树对拍**，不得计入完成度（`t1-ls1-memory-spec.md:81`）。
- **R-7 mapped / overlay**：mapped 块存在性依赖 U6（`inventory:21`），本单元只固定存在性语义；overlay 的 `compareTo` 使 overlay > 非 overlay（`AbstractAddressSpace.java:497-509`），且 `subtract` 允许同 base 的 overlay（`:274-289`）——语料是否含 overlay 未取证。
- **R-8 `lastBlock` 缓存可观察性**：`:486-490` 是纯缓存，内核无需复刻其命中时序，只需命中集一致；若出现依赖缓存副作用的上层逻辑，需另行取证。
- **未取证项**：(1) 真实语料是否存在有符号 space 的负 offset 块、或 64 位无符号近顶块；(2) overlay 地址空间是否出现；(3) `allAddrSet` 的 `contains/intersect/...` 是否有外部断言依赖其**对象身份**（每次更新换 adapter 的语义）；(4) `getKey` 键序在产品脚本层的可观察面；(5) `ProgramDB.clearCache(false)` 到 `MemoryMapDB.invalidateCache` 的完整调用链是否另有旁路。以上均需实现单元以 oracle 用例或静态检索补齐，不在设计阶段臆断。

## 8. 精确行号引用与事实清单

| 主题 | 事实 | 位置 |
|---|---|---|
| 单元映射 | U2=A03、O2/O5、依赖 A04 已完成、D1 作废、无 Java 产品能力 | `docs/programdb/design/t1-ls1-memory-spec.md:25,:64,:71,:73,:78-83`；`docs/programdb/inventory/2026-12-14-ls1-memory.md:13-14,:36`；`docs/programdb/rust-core-boundary-contract.md:663,:672-679,:683-687` |
| Java 命中集 | `getBlock`→`getBlockDB`、lastBlock 快捷、二分 + `contains` 复核、null 返回 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java:69,:82-86,:456-459,:485-506` |
| Java 顺序 | `getBlocks()` 数组顺序、带区间查询、adapter 排序契约 | `MemoryMapDB.java:895-898,:2127-2151`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/MemoryMapDBAdapter.java:175-179` |
| 比较口径 | 半开区间、同空间判定、无符号 64 位 length、有/无符号 compare、subtract 回绕、addNoWrap 溢出 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java:240-267`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/address/GenericAddress.java:119-121,:200-210,:306-308`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/address/AbstractAddressSpace.java:78-95,:133,:274-289,:360-395,:491-527` |
| 键序 | INVALID_ADDRESS_KEY、type/base/offset 布局、encodeRelative、native encode/status、getKeyRanges、升级期 end key、投影键推送 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressMap.java:32`；`.../map/AddressMapDB.java:54-93,:113,:348-386,:546-559,:939-982,:1039-1103,:1199-1239`；`MemoryMapDB.java:308-319`；`MemoryBlockDB.java:1154-1174,:942-960` |
| allAddrSet | 字段/构造/委托/增量增删/视图区别/写路径触发表 | `MemoryMapDB.java:70,:110-111,:203-209,:211-218,:223-239,:241-251,:263-288,:298-306,:890-893,:1690-1792,:673-878,:927,:977,:1075,:1106,:1812-1813` |
| 失效入口 | `invalidateCache(all)` 忽略 all、`reloadAll` 顺序、ProgramDB 级联 | `MemoryMapDB.java:196-201,:253-261`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDB.java:1863-1880,:1953,:1994,:2115,:2152,:2270` |
| 镜像失效 | D1/D2/D3 原文、懒 attach、markDirty、put_image/detach 清投影、NativeMemoryView 约束 | `docs/programdb/design/l2-slice-memory-design.md:67-69`（D1 :67、D2 :68、D3 :69），`:28,:73`；`MemoryBlockDB.java:902-940,:942-960,:1028-1040,:1154-1158`；`ffi_mem.rs:575-601,:647-664`；`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:40-46,:59-98,:73-85,:1001-1017` |
| Rust 现状 | ABI 版本/错误、投影 ABI、地址映射 ABI、MemStore/BlockAddrInfo、已导出入口、span-key 校验、块内定位 | `native/ghidra-native/src/lib.rs:24-41`；`native/ghidra-native/include/ghidra_native_db.h:136,:703-857,:823-829,:1111-1162`；`native/ghidra-native/src/db/ffi_mem.rs:183-208,:274-314,:621,:632,:647,:893,:1044,:1132,:1191-1234,:1236-1293,:1295-1304,:1383-1420,:1510-1540`；`native/ghidra-native/src/db/ffi_address_map.rs:1-36`；`native/ghidra-native/src/db/mem.rs:124,:196,:201,:205-224` |
| 判据与证据 | O2/O5 定义、无 JVM 证据、evidence 路径、闸门脚本 | `docs/programdb/design/t1-target-spec.md:256-264,:268,:270-272`；`docs/programdb/tools/verify-nojvm-read.ps1:13-28`；`docs/programdb/design/l2-slice-memory-design.md:289-310` |

**结论**：U2 的产品能力是一组 append-only 的 Rust 地址→块解析/集合视图/失效入口；D1「块查找留 Java」作废，Java 只保留 oracle 与薄壳事实推送。键序保持既有地址映射内核推导，内存侧只做内核可见性校验。真实的无 JVM 事实源依赖 U1，未落地前 Java 推送只用于测试树对拍，不计入完成度。
