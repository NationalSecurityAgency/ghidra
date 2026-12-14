# T1 LS-1 U3 跨块 `getBytes(Address,…)` 短读与抛错时机 设计文档

- 单元：**U3 = A06**（`docs/programdb/design/t1-ls1-memory-spec.md:26`、`:65`、`:71`；`docs/programdb/inventory/2026-12-14-ls1-memory.md:16`、`:37`）
- 映射判据：**O2（返回 count）+ O3（异常类型/时机）**；依赖 A03（地址→块解析）、A05（单块读，已判 R）
- 日期：2026-12-14　状态：设计稿（先红后绿；本单元只产出本文档，不改源码/测试/头文件/开关）

## 1. 范围与不做的边界

**做（本单元）**：把 `MemoryMapDB.getBytes(Address,byte[],int,int)`（`MemoryMapDB.java:1340-1367`）当前的**跨块循环语义**收口到 Rust 内核：逐块定位、逐块调用块读、累加 `numRead`、三类 break、`numRead==0 && size>0` 的抛错时机与 `MemoryAccessException` 类型/消息、返回实际读出字节数。

**不做（边界）**：

1. 不改 `.gbf`；ABI 仅 append-only；不新增/翻转任何运行时开关默认值；不以 Java 实现充当产品能力（Java oracle 只用于测试树比对）。
2. 不做 A05 单块 `getBytes(long,byte[],int,int)` 的边界重判：块内 `Math.min` 静默 clamp（`MemoryBlockDB.java:571`，l2 设计 D6、`l2-slice-memory-design.md:72`）、native 命中/退避（`MemoryBlockDB.java:573-577`、`:604-615`、`:635-656`、`:694-719`、`:742-754`）保持现状，本单元消费其结果而非重写。
3. 不做 A03 块解析本体（U2）；本单元假定内核已有「地址→所属 block_id/blockOffset」能力，跨块循环只在内核内调用它。
4. 不做 A11 mapped 的映射公式与地址重入（U6）；本单元只固化「mapped 块允许进入块读、未初始化且非 mapped 静默 break」的**分派差异**及其与 A11 的耦合点。
5. 不做便利方法（`getByte/getShort/...` 的二次语义，`l2-slice-memory-design.md:76` D10）、不做 `FileBytes` 分层写/事件/结构操作；不改变 `MemoryAccessException` 对外层 `Memory` API 的既有传播路径。
6. 不做 `IOException → dbError` 的吞错替换：那是块读（A05/U5）与 `MemoryMapDB.dbError` 的既有职责，本单元需在设计中保留其可观察行为但不新增吞错点。

## 2. Java oracle 事实（精确 file:line）

> 以下均为源码核实结果，作为**测试 oracle**；产品实现必须在 Rust。

### 2.1 `getBytes(Address,…)` 及重载的循环

- 重载入口：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java:1334-1337`：`getBytes(Address,byte[])` 委托 `getBytes(addr, dest, 0, dest.length)`。
- 主体：`MemoryMapDB.java:1340-1367`；签名 `throws MemoryAccessException`，`numRead=0` `:1342`、`lastRead=0` `:1343`、`while (numRead < size)` `:1344`。
- 步 1 `addr = addr.addNoWrap(lastRead)` `:1346` —— **用 `lastRead`（上一块实际读出的字节数）推进，首次为 0**。
- 步 2 `MemoryBlock block = getBlock(addr)` `:1347`。
- 步 3 块为 null → `break` `:1348-1349`。
- 步 4 `if (block.isInitialized() || block.isMapped())` `:1351`：成立则 `lastRead = block.getBytes(addr, dest, numRead+dIndex, size-numRead)` `:1352`；否则 `break` `:1354-1356`。
- 步 5 `numRead += lastRead` `:1357`；`catch (AddressOverflowException e) { break; }` `:1359-1360`（捕获范围是 `:1345-1358` 整轮）。
- 循环后：`if (numRead == 0 && size > 0) throw new MemoryAccessException("Unable to read bytes at " + addr.toString(true))` `:1363-1364`；`return numRead` `:1366`。
- 对照 `getByte(Address)`：`MemoryMapDB.java:1324-1332`，`getBlockDB` 为 null 时抛 `new MemoryAccessException("Address " + addr.toString(true) + " does not exist in memory")` `:1328-1329`，否则 `block.getByte(addr)` `:1331` —— **单字节路径抛错，与跨块 loop 的「静默 break 后统一判 0」不同**。

### 2.2 break/throw 逐条件真值表（oracle）

| # | 条件（循环内某轮） | 动作 | 源码 |
|---|---|---|---|
| 1 | `numRead >= size`（含 `size==0` 直接不进循环） | 退出循环；因 `numRead==0 && size>0` 为假而**不抛**，返回 0 / 已读 count | `:1344`、`:1363-1366` |
| 2 | `getBlock(addr)==null` | `break`，静默短读（不抛） | `:1347-1349` |
| 3 | `block != null && (isInitialized() \|\| isMapped())` | 调 `block.getBytes(...)`，按返回 `lastRead` 累加；`lastRead==0` 会继续下一轮（地址不变，**存在死循环理论风险**，见 §7） | `:1351-1352`、`:1357` |
| 4 | `block != null && !isInitialized() && !isMapped()` | `break`，静默短读（**A11 耦合：未初始化且非 mapped 是 break，不是抛错**） | `:1351`、`:1354-1356` |
| 5 | 任一轮 `AddressOverflowException`（`addNoWrap` 或块内解析） | `break` 吞掉，**不向上抛** | `:1345-1360` |
| 6 | 循环结束后 `numRead==0 && size>0` | 抛 `MemoryAccessException("Unable to read bytes at " + addr.toString(true))`；注意 `addr` 已被 `:1346` 修改（溢出轮前的值/推进后的值） | `:1363-1364` |
| 7 | 循环结束后 `numRead>0`（哪怕远小于 `size`） | **不抛**，返回 `numRead`（O2 可观察短读） | `:1366` |
| 8 | `block.getBytes` 返回负数或大于所请求 `size-numRead` | Java 侧无防护；`numRead` 直接累加，可能负/超界 —— 内核不得制造这种值，见 §4 | `:1352`、`:1357` |

### 2.3 三类异常的抛出点 / 消息文本

- `AddressOverflowException`：`MemoryMapDB.java:1345-1360` 的 catch 直接 `break`，**永不从本方法抛出**；它是「静默短读」的一个来源，不是 O3 的抛错面。
- `MemoryAccessException`：**唯一显式抛点**是 `MemoryMapDB.java:1363-1364`（全 0 且 `size>0`）；消息文本 `"Unable to read bytes at " + addr.toString(true)`（`toString(true)` 为带空间前缀的显示形式）。该文本是否被外部断言未在本树发现（未取证，§7）；设计上默认**保持可观察一致**，内核错误码须能还原这一消息。另 `MemoryBlockDB.getBlockOffset(Address)` 在地址不属于本块/越界时抛 `MemoryAccessException("Address not contained in block: " + addr)`（`MemoryBlockDB.java:1050-1056`），属于 A05 单块边界，`getBytes(Address,…)` 路径先经 `getBlock(addr)` 选块，正常情况下不应命中此抛点。
- `IOException`：`MemoryBlockDB.getBytes(long,byte[],int,int)` 的块内子块读取 catch `IOException e` → `checkValid(); memMap.dbError(e)`（`MemoryBlockDB.java:588-591`），经 `MemoryMapDB.dbError(IOException)`（`MemoryMapDB.java:321-322`，转 `program.dbError(e)`）向上/记账；**不在跨块循环中直接抛到调用方**。本单元保持该语义：跨块循环不得新增 `IOException` 出口，也不得把内核读失败伪装成 `dbError`。
- 相关边界：`MemoryBlockDB.getBytes(Address,byte[],int,int)`（`:450-456`）先 `getBlockOffset(addr)` 再委托单块 `getBytes(long,…)`；`getBytes(Address,byte[])`（`:445-448`）再委托前者。跨块循环调的是 `MemoryBlock` 接口方法（`:1352`），实际落到 `MemoryBlockDB` 的实现。

### 2.4 mapped / 未初始化路径（与 A11 的耦合点）

- 分派条件原文 `block.isInitialized() || block.isMapped()`（`MemoryMapDB.java:1351`）；两者之**或**为真才进块读，否则 break。
- `MemoryBlockDB.isInitialized()` 返回 `subBlocks.get(0).isInitialized()`（`MemoryBlockDB.java:490-491`）；`isMapped()` 返回 `subBlocks.get(0).isMapped()`（`:495-496`）——即判定挂在首子块上。
- native 侧同样的门：`isNativeReadAvailable()` 中 `!isInitialized() || isMapped() → false`（`MemoryBlockDB.java:611-613`）；`canRouteToNative(offset,len)` 中 `mapped || !subBlock.isInitialized() → false`（`:646-648`）。**关键差异**：Java oracle 允许 mapped 块进入（走 Java `getBytes`，`MemoryMapDB.java:1351-1352`），而 native 路由在 mapped 块上直接退避；本单元必须让内核在 mapped 段返回可区分的「not served」信号，由 Java 壳保持 oracle 分派（U6 落地时替换映射公式与重入，不能在此处偷用 Java 实现，见 §7 停车条件）。
- 契约侧：`docs/programdb/rust-core-boundary-contract.md:664`（LS-1 A06 义务）、`:672-679`（不变量：`.gbf` 不改、append-only、无第二写入者/WAL、事件由 Rust/Java 分派、显式失败不是 Java 降级替代、mapped=0 闸门非许可）、`:683-687`（U3→O2/O3 + 无 JVM 的 `dbdump --verify` 证据）、`:689-690`（停车条件）。

## 3. Rust 现状（精确行号）

- ABI 头：`native/ghidra-native/include/ghidra_native_db.h:136` `gn_abi_version()`（major<<16|minor，L0=`0x00010001`）；`:703-744` L2 M1 块镜像描述，v1.1 把 `GnMemSub` 从 24B 扩到 32B（append `chain_base`、`kind` 由 u8+3pad 改 u32，偏移不变；ABI 不等必须拒绝 `:712-721`），kind 为持久化的 V3_SUB_TYPE（0=BitMapped,1=ByteMapped,2=Buffer,3=Uninitialized,4=FileBytes `:723-725`），`chain_base` 窗口起点 `:727-733`。
- 错误码：`ghidra_native_db.h:735-743`（-1 handle、-2 illegal、**-12 not served：mapped 或深段/32 位 ChainedBuffer 偏移之外**、**-13 manager 暂不可服务**；-1/-2/-12 绝不写 dest，-13 可能留下已写前缀）。`:749-774` `GN_MEM_KIND_*` 与 `gn_mem_sub`（kind0/chain_id4/byte_len8/block_offset16/chain_base24，32B/8 对齐）。`:776-792` attach/reload/detach。`:794-802` `gn_mem_get_into` 文档：返回实读字节数，请求越尾按 `Math.min` 静默 clamp（D6），末尾/越界返回 0，负数为错误；`len>0` 时 out 须 8 字节对齐；FileBytes 自 v1.1 由层链服务；mapped 拒绝 -12。`:803-815` `gn_mem_put_into` 文档。
- 投影 ABI：`ghidra_native_db.h:824-857` —— `GnMemSpanKey{int64 key_lo;int64 key_hi}`（`:830-833`）、`GnMemInitSeg{key_lo,key_hi,off_lo,off_hi,space_id,perm,_pad,block_id}`（`:835-844`，48B）、`gn_mem_set_block_addr(...)`（`:846-848`）、`gn_mem_set_span_keys(...)`（`:849-850`）、`gn_mem_initialized_generation`（`:851`）、`gn_mem_initialized_iter`（`:855-857`）。核内只存/排/比 Java 推入的键，不派生键（`:824-829`）。
- FFI 实现：`native/ghidra-native/src/db/ffi_mem.rs:183-208`（错误常量 `GN_MEM_BAD_HANDLE=-1`、`GN_MEM_ILLEGAL_ARG=-2`、`GN_MEM_NOT_IN_BLOCK=-12`、`GN_MEM_UNAVAILABLE=-13`）、`:216` `OUT_ALIGN`、`:222` `MAX_SUBS`、`:224-244` `GnMemSub #[repr(C)]` 32B。
- `gn_mem_get_into` 签名与包装：`ffi_mem.rs:1044-1050`（`bm:u64, block_id:i32, offset:i64, out:*mut u8, len:i64 -> i64`），`:1056-1064` `catch_unwind` 包装 panic→`set_err("panic",GN_E_INTERNAL)`、返回 `GN_E_INTERNAL as i64`；`get_into_checked` `:1068-1117`：先 `check_handle` `:1071-1073`，`offset<0`/`len<0` illegal `:1074-1078`，`len>0` 空或错位 out illegal `:1080-1088`，`plan_read` `:1089-1092`，`total=sum spans` `:1093`，`total==0 → 0` `:1094-1098`，`debug_assert total<=len` `:1102-1107`，`slice::from_raw_parts_mut(out,total)` `:1112`，`write_spans → total` `:1113-1116`。
- **不存在按地址跨块读的入口**（grep 导出点）：`gn_mem_attach :621`、`gn_mem_reload :632`、`gn_mem_detach :647`、`gn_mem_put_into :893`、`gn_mem_get_into :1044`、`gn_mem_file_bytes_hits :1132`、`gn_mem_set_block_addr :1198`、`gn_mem_set_span_keys :1242`、`gn_mem_initialized_generation :1301`、`gn_mem_initialized_iter :1384`。现有原语只接受 `(block_id, offset_in_block, len, out_ptr)` —— 与 l2 决策 D1（`l2-slice-memory-design.md:67`）一致。
- 投影结构实现：`ffi_mem.rs:1166-1171` `GnMemSpanKey`、`1178-1189` `GnMemInitSeg`；`gn_mem_set_block_addr :1197-1219+`（`ffi_body!`、`check_handle`、perm>7 / base_offset<0 / 块未 attach 均 illegal）、`gn_mem_initialized_iter :1383-1420`（handle/cap/对齐校验 `:1392-1403`，`initialized_segments_snapshot :1404`，写回 total/written `:1405-1412`、`GN_OK :1418`）。布局测试 `ffi_mem.rs:1510-1520`（`GnMemSub` 32B/8、`kind0/chain_id4/byte_len8/block_offset16/chain_base24`）、`:1525-1539`（`GnMemSpanKey` 16B、`GnMemInitSeg` 48B，偏移 `key_lo0/key_hi8/off_lo16/off_hi24/space_id32/perm36/block_id40`）。
- Java 侧调用形状：`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:206` 绑定 `gn_mem_get_into`；`getInto(long manager,int blockId,long offset,byte[] dst,int dstOff,int len)` `:454-500`：bounds `:455-471` → `scratch().outAtLeast(len)` 对齐 `:475` → `callGetInto` `:476` → `count<0 → failFromKernel` `:477-480` → `count>len → GN_MEM_INTERNAL` `:481-488` → `MemorySegment.copy` `:489-491` → `succeed` 返回 count `:492-493`；`catch IllegalStateException → GN_MEM_INTERNAL` `:495-499`。`putInto :520-558`、`lastErrorCode() :831-832`、`tryLoad() :244-285`。投影绑定 `:214`/`:221`/`:224`，包装 `:652-657`（`setBlockAddr`：spaceId=`block.getStartAddress().getAddressSpace().getSpaceID()`、baseOffset=`block.getStartAddress().getOffset()` `:647-648`）、`:730`/`:763`/`:805`。

## 4. 拟新增/改动的 append-only ABI 与实现落点

**决定（D-U3-1）**：新增**单一 append-only 入口**，让 Rust 一次调用完成「地址→块循环→短读/抛错判定」，Java 壳只做结果翻译，**不在 Java 重写循环**。ABI 版本从 `0x00010001` 追加到 `0x00010002`（`gn_abi_version()` 头 `:136`，追加不改既有字段/函数签名；旧版本入口行为不变）。

1. **头文件追加（`ghidra_native_db.h`，新段，不改旧行）**：
   - `GnCrossReadResult`（`#[repr(C)]` 等价布局，8 字节对齐）：`int64 count`（实读，`>=0`）；`int32 status`（`0=OK/SHORT`、`1=NO_BYTES_READ`（oracle `:1363-1364` 的抛错点）、`2=IN_PROGRESS_NOT_SERVED`（mapped/-12，需 Java 分派或 U6 接管）、`3=INTERNAL`）；`int32 reserved[2]`；`int64 end_addr`（循环终止时的地址，供 Java 还原 `addr.toString(true)` 消息文本）。
   - `gn_mem_get_bytes_at(gn_handle bm, uint32 space_id, int64 start_offset, uint8_t* out, uint32 len, GnCrossReadResult* out_result) -> int32`（`GN_OK=0` / `GN_MEM_BAD_HANDLE=-1` / `GN_MEM_ILLEGAL_ARG=-2` / `GN_E_INTERNAL`）；`len==0` 直接 `count=0,status=OK` 且不触 `out`。
2. **内核落点（`native/ghidra-native/src/db/ffi_mem.rs`，追加）**：新入口 `gn_mem_get_bytes_at`（`ffi_body!` + `check_handle` 同 `:1206-1208`），复用 `:183-208` 错误常量；循环结构镜像 `:1344-1366`：
   - `while (num_read<len)`：调 A03 已落地的地址→块解析（space_id+当前 offset → block_id/block_offset；**本单元不实现解析本体**）；
   - 块缺失 → `break`；`!initialized && !mapped`（用块镜像 kind 与 U2 投影判定）→ `break`；mapped → 返回 `NOT_SERVED` 状态，保持 Java oracle 分派（见 §7 停车条件）；
   - 调块内读（复用 `get_into_checked :1068-1117` / `plan_read` 的 clamp 语义，不重复实现 A05 边界）；`-12/-13` 按 §2.3 处理（-12→NOT_SERVED；-13→INTERNAL，不允许静默当短读）；`lastRead<0` 或 `>remaining` → `INTERNAL`（防止 Java 侧 `:1352/:1357` 的无防护累加）；
   - `num_read += last_read`；地址推进用 `last_read`（对应 `addNoWrap`）；溢出/越界 → `break` 且吞 `AddressOverflowException` 语义（不向 Java 抛该异常）；
   - 收尾：`num_read==0 && len>0 → status=NO_BYTES_READ`，否则 `OK`；写 `end_addr`、`count`，返回 `GN_OK`；内核**不持有** `MemoryAccessException` 类型，只给可翻译的状态码。
3. **Java 壳落点（仅声明/包装，不实现循环）**：`NativeMemoryView.java` 追加 `gn_mem_get_bytes_at` 的 MethodHandle/绑定与 `getBytesAt(spaceId,startOffset,byte[],off,len)` 包装（形状参照 `getInto :454-500`：对齐 scratch、错误码→`IllegalStateException`/`GN_MEM_INTERNAL`）；`MemoryMapDB.getBytes(Address,…)` 的 native 分支由后续实现单元把 `:1344-1362` 循环替换为一次该调用 + `if status==NO_BYTES_READ → throw new MemoryAccessException("Unable to read bytes at " + ...)`（`:1363-1364` 文本不变）。**本设计文档不实施该替换**；实现时开关默认保持 `false`（l2 D7、`l2-slice-memory-design.md:73`），无 JVM 路径独立验证。
4. **约束核对**：`.gbf` 不动；ABI 只 append（新函数/新结构/版本号递增，旧 `GnMemSub` 32B 布局与 `:794-802` 语义不变）；不新增/翻转开关默认；内核出错显式失败，不以 Java 循环替代产品能力（`rust-core-boundary-contract.md:672-679`）。

## 5. 先红后绿用例清单 + O 判据映射（O2/O3）

> 红：在开启 native 路径的实现分支前，用 Java oracle 固定期望；所有用例先在**未替换循环**的基线上跑出「循环仍在 Java」的对照证据，再让 Rust 入口产生同值；映射 O2=返回值/顺序，O3=异常类型+时机。

| ID | 构造 | 期望（Java oracle） | O |
|---|---|---|---|
| U3-R1 | `size==0` | 返回 0，不抛（`:1344` 不进循环） | O2/O3 |
| U3-R2 | 起始地址无块（`getBlock==null`）且 `size>0` | `MemoryAccessException`，消息 `"Unable to read bytes at …"`（`:1348-1349`+`:1363-1364`） | O3 |
| U3-R3 | 首块未初始化且非 mapped，`size>0` | 静默 break → 全 0 → 抛同一消息（`:1354-1356`） | O3 |
| U3-R4 | mapped 首块，`size>0` | 允许块读（`:1351-1352`）；若 native 未服务则保持 Java 分派，count 与 oracle 一致 | O2/O3 |
| U3-R5 | 跨 2+ 块：`lastRead` 推进后第二块 null | 返回第一块实读 `lastRead`（短读），**不抛**（`:1357`+`:1366`） | O2/O3 |
| U3-R6 | 跨块中 `addNoWrap` 溢出（如块尾接近地址空间顶） | `AddressOverflowException` 被吞 → break；若此前 `numRead>0` 返回该值不抛；若 0 则抛 `MemoryAccessException`（`:1345-1360`） | O2/O3 |
| U3-R7 | 块内 `Math.min` clamp/末尾请求超长 | 返回块尾可用字节数，静默 clamp（A05 边界 `:571`） | O2 |
| U3-R8 | 混合：第一块部分读 + 第二块未初始化 break | 返回部分 count，不抛 | O2/O3 |
| U3-R9 | 块内 IOException / -13 不可服务 | 不新增 Java 异常出口；保持 `dbError` 既有记账或显式 INTERNAL 失败（不得伪装短读） | O3 |
| U3-R10 | 结果顺序：跨 3 块逐块内容拼接 | 字节顺序/内容与 oracle 逐字节一致 | O2 |
| U3-R11 | 单字节对照 `getByte(Address)` 不存在块 | 抛 `"Address … does not exist in memory"`（`:1328-1329`），区别于跨块消息 | O3 |

绿灯条件：R1–R11 全部通过；`fallbackWarnings==0`、`nativeBytes==bytesRead`、`fileBytesSkipped==0`（l2 D7 三硬门，`l2-slice-memory-design.md:73`）；无 JVM 证据（§6）齐备。

## 6. 无 JVM 证据计划

1. `native/ghidra-native` 侧 C/Rust 单元测试直接调 `gn_mem_get_bytes_at`：构造块镜像/投影，断言 §5 的 count/status/end_addr（R1–R8、R10）；不依赖 JVM。
2. `dbdump --verify`（`rust-core-boundary-contract.md:683-687`）对同一 `.gbf` 只读校验镜像/投影一致性；`.gbf` 不改动。
3. ABI 守卫：扩展 Rust 布局测试（`ffi_mem.rs:1510-1520`、`:1525-1539` 同风格）覆盖新 `GnCrossReadResult` 偏移/尺寸；校验 `gn_abi_version()==0x00010002` 且旧 `gn_abi_version()==0x00010001` 行为不变。
4. 静态检索：确认 `MemoryMapDB.java:1363-1364` 消息文本与 Java oracle 对比用例一致；确认不存在第二处抛 `MemoryAccessException` 的跨块路径。
5. 证据记录进实现单元的 PR/设计附录；本文档阶段只登记计划，不产出证据文件。

## 7. 风险 / 停车条件 / 未取证项

- **R-1（mapped 分派）**：oracle 允许 mapped 进块读（`:1351`），native `-12` 拒绝（头 `:735-743`）；若 U6 的映射公式/重入未先落地，内核不能独立给出 mapped 块字节 → **停车条件**：遇到 mapped 且 U6 未落地，显式返回 NOT_SERVED 并由 Java oracle 分派；不得以 Java 侧实现充当产品能力，也不得把 mapped=0 闸门当通行许可（`rust-core-boundary-contract.md:676-678`）。
- **R-2（A03 依赖）**：地址→块解析属 U2；若 U2 未完成，本入口无法独立推进 → 停车等待 U2 接口定版。
- **R-3（`lastRead==0` 死循环）**：oracle `:1352/:1357` 在块返回 0 时原地打转；内核必须照 `:1344` 语义但加迭代上限（与 A03 块数上限对齐），超限报 INTERNAL 而非静默 —— 这是**新增保护**，需评审是否算行为差异（未取证：真实数据是否出现块内 0 读）。
- **R-4（消息文本可观察性）**：`"Unable to read bytes at " + addr.toString(true)` 是否有外部断言未检索到（oracle 侧保留原文本；内核只传 `end_addr`）。
- **R-5（地址推进语义）**：`:1346` 用 `lastRead` 而非当前块长度；跨块间隙/未对齐块起点下需 U2 的解析结果精确匹配，否则 count 偏差。
- **R-6（IOException/dbError）**：native `-13` 与 Java `dbError` 的记账口径是否等价未取证；设计上选择「显式失败/INTERNAL」，不自动映射为 `dbError`。
- **未取证项**：`(1)` 本树是否存在 mapped 真实用例（l2 D5 `l2-slice-memory-design.md:71` 提到静态检索逆映射无调用方）；`(2)` `end_addr` 在溢出轮后的精确取值（`toString(true)` 输入）——需实现单元以 oracle 用例固定；`(3)` `NativeMemoryView.getInto` 的 `GN_MEM_UNAVAILABLE(-13)` 在 `failFromKernel` 的现有归类（`:477-480`）。

## 8. 精确行号引用与事实清单

| 主题 | 事实 | 位置 |
|---|---|---|
| 单元映射 | U3=A06；O2/O3；依赖 A03/A05 | `docs/programdb/design/t1-ls1-memory-spec.md:26,:56,:65,:71,:73,:78,:104`；`docs/programdb/inventory/2026-12-14-ls1-memory.md:16,:37,:83` |
| Java 主循环 | 重载/循环/break/throw/return | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java:1324-1337,:1340-1367`（关键 :1342,:1343,:1344,:1346,:1347,:1348-1349,:1351-1352,:1354-1356,:1357,:1359-1360,:1363-1364,:1366） |
| Java 异常 | `dbError(IOException)` | `MemoryMapDB.java:321-322`；`fireBytesChanged` `:551-563` |
| 单块 A05 | `getBytes(Address,…)` 委托；`getBytes(long,…)` clamp/native/Java 循环/IOException | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java:438-456,:562-594`（:564-565,:567-568,:571,:573-577,:581-586,:588-591,:593）；native 门 `:604-615,:635-656,:694-719,:742-754`；`getBlockOffset` `:1050-1059`；`isInitialized/isMapped` `:490-496` |
| adapter 分派 | mapped 分支 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapter.java:139`；`MemoryMapDBAdapterV3.java:53-58` |
| ABI 现状 | 版本/sub/kind/error/get_into/put_into/投影 | `native/ghidra-native/include/ghidra_native_db.h:136,:703-744,:735-743,:749-774,:776-792,:794-802,:803-815,:824-857` |
| FFI 现状 | 错误常量/32B/入口清单/get_into_checked/投影结构/布局测试 | `native/ghidra-native/src/db/ffi_mem.rs:183-244,:621,:632,:647,:893,:1044-1117,:1132,:1166-1189,:1197-1219,:1242,:1301,:1383-1420,:1510-1539` |
| Java FFI 调用 | `getInto`/`putInto`/投影包装 | `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:206,:214,:221,:224,:454-500,:520-558,:647-657,:730,:763,:805,:831-832` |
| 既有决策 | D1–D10；O 判据；边界契约 | `docs/programdb/design/l2-slice-memory-design.md:63-76`（D1 :67、D5 :71、D6 :72、D7 :73、D10 :76）；`docs/programdb/design/t1-target-spec.md:256-264,:268`；`docs/programdb/rust-core-boundary-contract.md:656-690`（LS-1 :664、不变量 :672-679、证据 :683-687、停车 :689-690） |

**结论**：U3 的产品能力是一个 append-only 的 Rust 按地址跨块读入口；Java 只保留 oracle 与薄壳翻译，消息文本与 break/throw 真值表按 §2 固定；mapped（A11/U6）与地址解析（A03/U2）是硬依赖，未落地前以 NOT_SERVED/停车处理。
