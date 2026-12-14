# U7 事件与字节变更设计：A14 `MEMORY_BLOCK_*` + A15 `fireBytesChanged`/`MEMORY_BYTES_CHANGED`

日期：2026-12-14（Asia/Tokyo）
状态：**设计草案**（只设计，不改源码/测试/头文件/开关/`.gbf`；不写 `CONTRACT.md`）
单元：`U7`（规格 `t1-ls1-memory-spec.md:69`；编号注 `:71`），覆盖 A14 + A15；依赖 U4（A12 块结构操作）+ A07（`putByte`/`putBytes` 字节段）；出口 O4/O6（`t1-ls1-memory-spec.md:78`）。

依据与硬约束：
- `t1-ls1-memory-spec.md:29-30`（A14/A15 语义）、`:69`（U7 内容）、`:73`（依赖序 U1→U4→U7）、`:75-84`（出口七条）。
- `t1-foundation-spec.md:62`（G6=A13+A12）、`:70`（G6→O6）、`:85`（DA174 订正：产生规则归 Rust）、`:95`（Q1 严格逐事件顺序 + 队列不丢事件）。
- `rust-core-boundary-contract.md:252-253`（§10 前言共同不变量 2 的 DA174 订正：事件产生规则/类型/顺序/参数归 Rust，Java 只派发；内核回报的「改了什么」是派发输入）、`:656-699`（§10.6 LS-1 条款、不变量、证据、停车条件）。
- `evidence/rust-core/g6/CONTRACT.md`（GN_EV_* 1–10、GnEvent 48B/align8、队列不丢事件、注入点、`visible`/`suppressed` 语义）。
- `inventory/2026-12-14-ls1-memory.md:24-25`（A14/A15 行）、`:59`（行号漂移订正）、`:204`（O6/O7 未取证）。
- `t1-target-spec.md:261`（O4）、`:263`（O6）、`:218`（事件产生归 Rust、派发归壳、批量禁事件语义等价）。

---

## 1 范围与不做的边界

### 1.1 纳入本设计
1. **A14**：`MEMORY_BLOCK_*` 六个实际发出的事件（`ADDED`/`REMOVED`/`CHANGED`/`SPLIT`/`JOINED` + 常量 `MOVED` 的现网处理）的**类型、顺序、参数、条件**，下沉为 Rust 产生、Java 派发。
2. **`fireBlockMoved` 实发 `JOINED` 的现网保真**：`MemoryMapDB.java:526-528` 用的是 `ProgramEvent.MEMORY_BLOCKS_JOINED`，从不是 `MEMORY_BLOCK_MOVED`。
3. **A15**：`fireBytesChanged` 的两步副作用——打脏反汇编缓存（`CodeManager.memoryChanged`，`CodeManager.java:3124-3126`）与 `setChanged(MEMORY_BYTES_CHANGED, addr, end, null, null)`（`MemoryMapDB.java:556`）——的时机与顺序。
4. **读路径不加锁**：`MemoryBlockDB.getBytes(Address,…)`（`MemoryBlockDB.java:451-456`）与 `NativeMemoryView` 读路径（`NativeMemoryView.java:83-85`）不得因事件改造引入锁。
5. **批量禁事件**：`setEventsEnabled(false/true)` 抑制/恢复语义（`DomainObjectAdapter.java:331-343`）与 Rust `gn_events_set_enabled`/`GN_EV_RESTORED` 语义等价（G6 契约）。

### 1.2 明确不做
- 不改 `.gbf` 字节布局；不改任何 `GN_ABI_VERSION`；不改既有 `gn_event` 结构与既有导出签名（契约 `:674`、`:695`）。
- 不翻任何开关默认（`ghidra.db.nativeMem.enabled` 等保持现状；契约 `:677`、`:699`）。
- 不实现 Java 侧事件**产生**作为产品能力；测试树内 Java oracle 仅作对拍基准（契约 `:676`、`:693`）。
- 不做批边界事件合并改变可观察序列（DA174：`t1-foundation-spec.md:95`）。
- 不引入第二写者、不引入 WAL（契约 `:675`）。
- 不重做已关账的地基单元（G1–G7）与 LS-1 的 M1/M1b/M1c/M2-lite/M3。
- 不重做 A11 mapped 子块的映射公式本身（归 U6）；本设计只登记 mapped 下事件路径的未取证项（§7）。
- **不写** `docs/programdb/evidence/rust-core/u7/CONTRACT.md`（落地单元另立单写证据）。

---

## 2 Java oracle 事实（精确 file:line，读源码核实）

### 2.1 `ProgramEvent` 内存常量（`ProgramEvent.java:25-32`）
| 行 | 常量 | 备注 |
|---:|---|---|
| 26 | `MEMORY_BLOCK_ADDED` | |
| 27 | `MEMORY_BLOCK_REMOVED` | |
| 28 | `MEMORY_BLOCK_CHANGED` | |
| 29 | `MEMORY_BLOCK_MOVED` | **定义存在但全仓无 fireBlock 调用点使用**，见 §2.3 |
| 30 | `MEMORY_BLOCK_SPLIT` | |
| 31 | `MEMORY_BLOCKS_JOINED` | `fireBlockMoved` 与 `fireBlocksJoined` 共用 |
| 32 | `MEMORY_BYTES_CHANGED` | |

### 2.2 `MemoryMapDB.java` 事件方法体（`:508-563`）——类型/参数/顺序/条件
| 方法 | 定义行 | 语句（行） | 事件类型 | 参数（oldValue/newValue 或 start/end） | 附加派发 |
|---|---:|---|---|---|---|
| `fireBlockAdded` | 508 | `setChanged` `:511-512` | `MEMORY_BLOCK_ADDED` | `start=newBlock.getStart()`, `end=newBlock.getEnd()`, `old=null`, `new=null` | 先 `getTreeManager().addMemoryBlock(name, range)` `:510`，后 `program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED))` `:513` |
| `fireBlockSplit` | 516 | `setChanged` `:517` | `MEMORY_BLOCK_SPLIT` | `start=null`, `end=null`, `old=originalBlock`, `new=newBlock` | `fireEvent(RESTORED)` `:518` |
| `fireBlockRemoved` | 521 | `setChanged` `:522` | `MEMORY_BLOCK_REMOVED` | 2 参重载 `(event, blockStartAddr, null)` ⇒ `old=blockStartAddr`, `new=null` | `fireEvent(RESTORED)` `:523` |
| `fireBlockMoved` | 526 | `setChanged` `:527` | **`MEMORY_BLOCKS_JOINED`** | 2 参重载 `(event, oldStartAddr, block)` ⇒ `old=oldStartAddr`, `new=block`（新块的 start） | `fireEvent(RESTORED)` `:528` |
| `fireBlocksJoined` | 538 | `setChanged` `:539` | `MEMORY_BLOCKS_JOINED` | 2 参重载 `(event, oldBlockStartAddr, newBlock)` ⇒ `old=oldBlockStartAddr`, `new=newBlock` | **无**显式 `RESTORED` |
| `fireBlockChanged` | 542 | `setChanged` `:544` | `MEMORY_BLOCK_CHANGED` | 2 参重载 `(event, block, null)` ⇒ `old=block`, `new=null`；条件 `if (program != null)` `:543` | 无显式 `RESTORED`；随后 `nameBlockMap = new HashMap<>()` `:548`（Java 侧名字缓存失效，非事件） |
| `fireBytesChanged` | 551 | `setChanged` `:556` | `MEMORY_BYTES_CHANGED` | `start=addr`, `end=addr.addNoWrap(count-1)`, `old=null`, `new=null` | **先** `getCodeManager().memoryChanged(addr,end)` `:555`（打脏反汇编缓存），**后** `setChanged`；`AddressOverflowException` → `AssertException` `:559-562` |

`setChanged` 重载：`ProgramDB.java:1109-1110`（2 参→5 参，`start=end=null`）；`ProgramDB.java:1122-1131`（5 参：`updateChangeSet(start,end)` `:1125-1127` → `changed=true` `:1128` → `fireEvent(new ProgramChangeRecord(event,start,end,null,oldValue,newValue))` `:1130`）。`ProgramDB.setChanged(ProgramChangeRecord)` 在 `:1113-1119`。

### 2.3 `fireBlockMoved` 实发 `JOINED` 的现网定调
`MemoryMapDB.java:526-528` 方法体明确调用 `program.setChanged(ProgramEvent.MEMORY_BLOCKS_JOINED, oldStartAddr, block)`，`ProgramEvent.MEMORY_BLOCK_MOVED`（`ProgramEvent.java:29`）**没有任何 fire 调用点**。该方法的调用现场在 `:938`：
- `moveBlock` 先 `program.setEventsEnabled(false)`（`:914`），完成 `setStartAddress`+`reloadAll`（`:926-927`）+ `moveAddressRange`（`:932`），在 `finally` 中 `invalidate()` + `setEventsEnabled(true)`（`:935-936`），**之后**才 `fireBlockMoved(...)`（`:938`）。
- 故可见序列为：`RESTORED`（0→1 恢复，`:936`）在前，`MEMORY_BLOCKS_JOINED`（`:938`）在后；抑制期内由其他路径产生的事件保持 `visible=0`（G6 语义），不重排。
- **结论（现网保真）**：U7 事件面不得发出 `MOVED`；Rust 侧对「块首址变化」必须映射为 `JOINED` 类型，且参数形态与 `fireBlockMoved` 一致（`old=oldStartAddr`, `new=newBlock.start`）。

### 2.4 全部 `fireBlock*` / `fireBytesChanged` 调用点（调用现场顺序）
| 调用点 | 现场 | 触发动作 → 事件顺序 |
|---|---|---|
| `fireBlockAdded` | `:675`, `:715`, `:764`, `:795`, `:835`, `:879` | createInitializedBlock/createFileBytesBlock/createBlock/createBitMappedBlock/createByteMappedBlock/createBlock(copy)：均先 `adapter.create*Block` → `addToAllAddressSet` → `initializeBlocks()` → `fireBlockAdded`。六个入口同构 |
| `fireBlockMoved` | `:938` | moveBlock（见 §2.3） |
| `fireBlockSplit` | `:978` | split：`memBlock.split(addr)` `:976` → `initializeBlocks()` `:977` → `fireBlockSplit` |
| `fireBlocksJoined` | `:1009` | join：`memBlock1.join(memBlock2)` `:1007` → `getBlockDB(block1Addr)` `:1008` → `fireBlocksJoined` |
| `fireBlockChanged` | `:1076`, `:1107` | `convertToInitialized`/`convertToUninitialized`：`initializeBlock`/`uninitializeBlock` → `initializeBlocks()` → **`fireBlockChanged` → `fireBytesChanged`**（`:1076`→`:1077`；`:1107`→`:1108`），同一操作发两个事件且有严格先后 |
| `fireBytesChanged` | `:1077`, `:1108` | 见上一行 |
| `fireBlockRemoved` | `:1822` | removeBlock：`setEventsEnabled(false)` `:1805` → `deleteAddressRange`+`memBlock.delete()`+`initializeBlocks()` `:1810-1813` → `finally setEventsEnabled(true)` `:1819` → **`fireBlockRemoved`** `:1822`（与 move 同构：RESTORED 在前，REMOVED 在后） |

### 2.5 `MemoryBlockDB.java` 的 `fireBlockChanged`/`fireBytesChanged` 调用点
- `fireBlockChanged(this)`：`:304`（`setName`）、`:320`（`setComment`）、`:338`、`:353`、`:369`、`:383`、`:398`、`:413`、`:434`（其余块属性 setter）。这些方法都先 `adapter.updateBlockRecord(record)` 再 fire；**失败路径**（`dbError`）下部分在 `try` 内、部分在 `try` 后（`:304`、`:434` 在 catch 之后仍 fire），属现网条件差异，须对拍。
- `fireBytesChanged(addr, 1)`：`:465`（`putByte(Address,byte)` `:459`，持 `memMap.lock.write()` `:461`，写 `:464` 后 fire）。
- `fireBytesChanged(addr, n)`：`:484`（`putBytes(Address,byte[],int,int)` `:475`，持写锁 `:477`，`checkMemoryWrite` `:479`，`int n = putBytes(offset,b,off,len)` `:482`，**用实际写入 n** fire，`:485` 返回 n）——clamp/短写时事件参数是实际 n，不是请求 len。
- 读路径：`getBytes(Address,byte[],int,int)` `:451-456` 仅 `checkValid()`+`getBlockOffset()`+`getBytes(offset,…)`，**不加锁**；`getByte(Address)` `:439-443` 同。

### 2.6 监听器派发点
- `MemoryMapDB`/`MemoryBlockDB` **没有自己的 listener 列表**；派发链为：`MemoryMapDB.fire*` → `ProgramDB.setChanged`（`ProgramDB.java:1109/1122`）或 `ProgramDB.fireEvent(RESTORED)` → `DomainObjectAdapter.fireEvent`（`DomainObjectAdapter.java:320-328`：`modificationNumber++` `:321`；`if (eventsEnabled)` `:322` → `docs.fireEvent(ev)` `:323` + 遍历 `changeSupportMap` 逐队列 `fireEvent(ev)` `:324-326`）。
- `DomainObjectAdapter.setEventsEnabled`（`:331-343`）：仅在 `false→true` 跃变时构造并**直接**向 `docs`/队列发一个 `DomainObjectEvent.RESTORED`（`:335-340`），不经过 `fireEvent` 的 `eventsEnabled` 判断；`isSendingEvents` `:346-348`。
- `DomainObjectAdapterDB`（`DomainObjectAdapterDB.java:42`）继承上述实现；`setChanged(boolean)` `:466`、`fireEvent(...)` `:482/:553` 为其自身用途，不改变派发归属。
- `ChangeManagerAdapter.java:43/:48` 为 `setChanged` 的空实现缺省，接口签名在 `ChangeManager.java:45/:67`。

### 2.7 oracle 序列样例（供 O6 对拍，全部来自上述源码）
1. `convertToInitialized`（`:1074-1077`）：`[MEMORY_BLOCK_CHANGED(old=block,new=null), MEMORY_BYTES_CHANGED(start,end)]`，两事件间无 RESTORED。
2. `moveBlock`（`:914-938`）：`[…suppressed…, RESTORED, MEMORY_BLOCKS_JOINED(old=oldStartAddr,new=newBlock.start)]`。
3. `putBytes` 跨块短写（`MemoryBlockDB.java:475-485`）：`[MEMORY_BYTES_CHANGED(addr, addr+n-1)]`，`n` 为实际写入量。
4. `createBlock`（`:879`）：`[MEMORY_BLOCK_ADDED(start,end), RESTORED]`。

---

## 3 Rust 现状与 Java `NativeMemoryView` 现状

### 3.1 `native/ghidra-native/src/db/events.rs`（339 行，G6 已落地）
- GN_EV_* 常量：`:32-43`，`GN_EV_GET_KEY=1` … `GN_EV_REBUILD=10`；`GN_EVENT_NO_KEY: i64 = i64::MIN` `:28`。
- `GnEvent`（`:49-69`）：`seq:i64` `:53`、`kind:i32` `:55`、`len:i32` `:57`、`table_num:i64` `:59`、`key:i64` `:61`、`txn:i64` `:63`、`depth:i32` `:65`、`visible:u8` `:67`、`reserved:[u8;3]` `:68`；布局断言 `:224-241`（48B/align8，偏移 0/8/12/16/24/32/40/44/45）。
- `EventQueue`（`:88-100`）：`VecDeque<GnEvent>`，`next_seq`/`txn`/`enabled`/`suppressed`；`push` `:124-141`（产生点打 seq/visible，禁事件仍入队并 `suppressed+=1`）；`begin_txn` `:144`；`len(visible_only)` `:149`；`poll` `:166-183`（visible 视图跳过不可见事件但保留在队）；`clear` `:186`（不清 seq）；`set_enabled` `:193-197`（0→1 返回 true）。
- `emit(bm,kind,table_num,key,len)` `:214-216` → `Bm::record_event`；锁序 table→manager，manager 锁不在表调用期间持有。
- 测试：`:243-338`（产生点序号/可见性、visible 跳过、txn 号、clear 保号、65538 条不丢事件）。
- **缺口**：无任何内存域事件类型；`push` 的 payload 仅 `(kind, table_num, key, len, depth)`，无「第二地址/新旧对象」字段。

### 3.2 `native/ghidra-native/src/db/ffi_events.rs`（157 行）
- 六个导出：`gn_event_count` `:26-40`、`gn_event_poll` `:51-81`、`gn_event_clear` `:85-96`、`gn_events_set_enabled` `:106-119`（0→1 时 `m.record_event(GN_EV_RESTORED, 0, NO_KEY, 0)` `:111`）、`gn_events_enabled` `:122-136`、`gn_event_suppressed_count` `:143-157`。
- 错误语义：`require_out` 空指针→`GN_E_ILLEGAL_ARG`；`cap<0`→`illegal` `:63-65`；`cap>0 && dst==NULL`→illegal `:66-68`；`cap<count` 非错误、写 `min(cap,count)` `:69-79`。
- **缺口**：无按 `seq` 取内存事件完整参数的接口；`poll` 一次性消费（`EventQueue.poll` drain/remove），壳若需要先看 detail 再消费须新增 accessor。

### 3.3 事件注入点（G6 已落地，供 U7 复用注入模式）
- `btree/engine.rs`：`alloc_key`→`GET_KEY`（`:2984`）、`put_body_observed`→`PUT`（`:1023-1035`）、`delete_key_in`→`DELETE`（`:2517-2534`）、`fieldkey_write`→`PUT/DELETE_FIELDKEY`（`:1257`）；master 第 7 列双写无事件。
- `ffi_bmgr.rs`：`gn_txn_begin`→`TXN_BEGIN`、`gn_txn_commit`→`TXN_END`、`gn_txn_abort`→`ROLLBACK`。
- U7 新增注入点应位于 mem 域：`ffi_mem.rs` 的 `gn_mem_put_into`（`:893`）与结构操作/重灌路径（`gn_mem_attach` `:621`、`gn_mem_reload` `:632`、`gn_mem_detach` `:647`、`gn_mem_set_block_addr` `:1198`、`gn_mem_set_span_keys` `:1242`）。**关键**：注入必须在内核写成功之后、返回之前，且与 G6 一致的「产生点打序号与可见性」；不能在 Java 回调里产生。

### 3.4 `gn_event_type` / `gn_event` 头文件现状（`include/ghidra_native_db.h`）
- `GN_EVENT_NO_KEY INT64_MIN` `:1921`；`enum gn_event_type` `:1923-1934`（1–10）；`struct gn_event` `:1936-1946`；导出声明 `:1950`（count）、`:1957`（poll）；错误/不丢事件/布局注记 `:1890-1917`。

### 3.5 Java `NativeMemoryView` 现状（`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`，1017 行）
- FFM 客户端，**只绑定 `gn_mem_*` 字节/镜像面**：`gn_mem_attach` `:198`、`gn_mem_reload` `:201`、`gn_mem_detach` `:204`、`gn_mem_get_into` `:206`、`gn_mem_put_into` `:209`、`gn_mem_file_bytes_hits` `:212`、`gn_mem_set_block_addr` `:214`、`gn_mem_set_span_keys` `:218`、`gn_mem_initialized_generation` `:221`、`gn_mem_initialized_iter` `:224`、`gn_last_error` `:228`。
- ABI 主/次版本校验 `EXPECTED_MAJOR=1` `:92`（minor `:98`）、`tryLoad` `:244`；错误码常量 `GN_MEM_BAD_HANDLE=-1` `:104`、`GN_MEM_ILLEGAL_ARG=-2` `:106`、`GN_MEM_NOT_IN_BLOCK=-12` `:112`、`GN_MEM_UNAVAILABLE=-13` `:118`、`GN_MEM_INTERNAL=-101` `:120`；`getInto` `:454`、`putInto` `:520`、`initializedSegments` `:745`。
- **无任何 `gn_event_*` MethodHandle**（grep `gn_event|fireEvent|setChanged|Event` 零命中）；它是 `Framework/DB` 层类，不依赖 `ProgramDB`，因此事件**派发**不应塞进该类，而应由 `program.database.mem` 壳层消费 `NativeMemoryView` 的事件句柄后交给 `ProgramDB`。
- 读路径不持锁：`NativeMemoryView.java:83-85`（per-thread scratch arena，从不持两把锁）；`MemoryBlockDB` 通过 `getNativeView()` `:1042` / `:1044` 取单例，`getBytes` 读路径 `:697` 走 native。

---

## 4 拟新增/改动的 append-only ABI 与派发设计

### 4.1 新增 `gn_event_type` 值（append-only，仅追加到枚举尾）
沿用 `ProgramEvent.java:26-32` 的顺序以利逐项对拍；**不修改 1–10 的含义与数值**：

| 值 | 符号 | Java oracle | 是否产生 |
|---:|---|---|---|
| 11 | `GN_EV_MEM_BLOCK_ADDED` | `MEMORY_BLOCK_ADDED`（`:26`） | 产生 |
| 12 | `GN_EV_MEM_BLOCK_REMOVED` | `MEMORY_BLOCK_REMOVED`（`:27`） | 产生 |
| 13 | `GN_EV_MEM_BLOCK_CHANGED` | `MEMORY_BLOCK_CHANGED`（`:28`） | 产生 |
| 14 | `GN_EV_MEM_BLOCK_MOVED` | `MEMORY_BLOCK_MOVED`（`:29`） | **reserved，永不产生**；块首址变化按现网发 16（`JOINED`） |
| 15 | `GN_EV_MEM_BLOCK_SPLIT` | `MEMORY_BLOCK_SPLIT`（`:30`） | 产生 |
| 16 | `GN_EV_MEM_BLOCKS_JOINED` | `MEMORY_BLOCKS_JOINED`（`:31`） | 产生（含 `fireBlockMoved` 与 `fireBlocksJoined` 两路） |
| 17 | `GN_EV_MEM_BYTES_CHANGED` | `MEMORY_BYTES_CHANGED`（`:32`） | 产生 |

> 14 的「reserved/never emitted」是对 `ProgramEvent.MEMORY_BLOCK_MOVED` 全仓无 fire 调用点（`ProgramEvent.java:29` vs `MemoryMapDB.java:526-528`）的显式登记，防止实现者「按常量名补一个 MOVED 事件」破坏现网保真。

### 4.2 `gn_event` 字段复用规则（**结构体 48 字节布局与偏移逐字节不变**，`events.rs:224-241`）
新类型不改 `GnEvent` 字段，按下表解释既有字段；`seq`/`txn`/`depth`/`visible`/`reserved` 语义与 G6 完全一致（产生点打标、`clear` 不重置、禁事件入队且 `visible=0`）：

| type | `key` | `len` | `table_num` | 说明 |
|---|---:|---:|---:|---|
| 11 ADDED | 新块起始地址（编码见 §4.3） | 块大小（字节数） | 新块 block_id | 对应 `setChanged(start,end)`；`end` 由 `key+len-1` 还原 |
| 12 REMOVED | 被删块起始地址 | 块大小 | 被删块 block_id | 对应 2 参重载 `old=blockStartAddr` |
| 13 CHANGED | 变更块起始地址 | 0 | 块 block_id | 对应 `old=block,new=null` |
| 15 SPLIT | 原块起始地址 | 原块大小 | 原块 block_id | 新块地址/对象见 detail |
| 16 JOINED | 结果块起始地址（= `fireBlockMoved` 的 `new=block`；`fireBlocksJoined` 的 `newBlock.start`） | 合并后块大小 | 结果块 block_id | `old=oldStartAddr/oldBlockStartAddr` 见 detail；**两路都用 16** |
| 17 BYTES_CHANGED | `addr`（变更起点） | 实际字节数 `n`（对应 `MemoryBlockDB.java:484` 的 clamp 后 n） | 0 | `end=addr+n-1`；`AddressOverflowException` 语义由 Rust 在编码阶段处理（§7） |

- 对 `oldValue/newValue` 两参（SPLIT/JOINED）与 `fireBlockChanged` 的对象参数，`GnEvent` 无第二地址字段——**不改结构**，改用新增的 detail  accessor（§4.3）按 `seq` 取回，Java 按 `seq` 关联、原样填入 `ProgramChangeRecord`，**不重新决定参数**。
- `visible=1` 才可被派发；`visible=0` 的事件保留在队、可被 `poll(visible_only=0)` 自证读出（G6 契约 §3.2）。

### 4.3 新增 append-only 导出（不改任何既有导出签名）
```c
/* 内存域事件完整参数；按产生点 seq 关联，不改 gn_event 布局。 */
typedef struct gn_mem_event_detail {
    int64_t  seq;        /* 对应 gn_event.seq */
    int64_t  addr1;      /* 主地址：start / oldStartAddr */
    int64_t  addr2;      /* 次地址：end / newBlock.start；不适用填 GN_EVENT_NO_KEY */
    int64_t  block_id_old; /* SPLIT 的 originalBlock / JOINED 的旧块；不适用 0 */
    int64_t  block_id_new; /* SPLIT 的 newBlock / JOINED 的结果块；不适用 0 */
    uint8_t  reserved[8];  /* 全 0，预留 */
} gn_mem_event_detail;              /* 48 bytes, align 8 */

GN_API int32_t gn_mem_event_detail(gn_handle bm, int64_t seq,
                                   gn_mem_event_detail *out);
```
- 该导出**按 `seq` 只读查询、不消费队列**：壳可先 `gn_event_poll(visible_only=1)` 拿到可派发事件，再逐条取 detail 后 `fireEvent`；顺序完全由 `seq` 决定。
- 地址编码（addr1/addr2 的 i64 表示）在 Rust 侧定义并固化（§7 列为未定项：需选 `space<<offset_bits | offset` 或独立 `(space,offset)` 对；**禁止** Java 侧重新计算地址）。
- 错误：空 `out`→`GN_E_ILLEGAL_ARG`；未知/已关闭 bm→`GN_E_BAD_HANDLE`/`GN_E_CLOSED`；`seq` 不存在（已被 `clear` 清走或未产生）→`GN_E_NO_SUCH_ELEMENT`；内部异常→`GN_E_INTERNAL`。**不新增错误码**（O4 复用现有码，G6 契约同口径）。

### 4.4 Rust 产生点（严格逐事件顺序）
1. `gn_mem_put_into`（`ffi_mem.rs:893`）等字节写：写成功后在内核内 `emit(bm, GN_EV_MEM_BYTES_CHANGED, 0, addr, n)`，detail 写 `addr1=addr, addr2=addr+n-1`。写在 `memMap.lock.write()` 等价的内核路径内完成，事件产生在写成功之后、返回之前。
2. `gn_mem_attach`/`gn_mem_reload`/结构操作 ABI（U4 落地后）：按 oracle §2.4 的顺序在结构变更成功后 emit 对应 type；`split`/`join`/`convert`/`remove` 分别对应 15/16/13+17/12。
3. `fireBlockMoved` 路径（U4 move）：必须在 `setEventsEnabled(true)` 对应的 `gn_events_set_enabled(false→true)` **之后** emit 16，detail 的 `addr1=oldStartAddr, addr2=newStart`，以复现 `RESTORED` 先于 `JOINED`（§2.3）。
4. `fireBlockAdded` 路径：先驱动树投影所需的块信息（见 §7 风险），再 emit 11；`RESTORED` 由门控导出产生，不由该路径重复发。
5. 所有事件均经 `EventQueue.push`（`events.rs:124`）产生点打 `seq`/`visible`，**绝不丢事件**（DA175），禁事件期仍入队。

### 4.5 派发设计（Rust 产生 → 壳派发，Java 不重新决定类型/顺序/参数）
- 边界：`NativeMemoryView`（`Framework/DB`）新增**事件句柄绑定**（`gn_event_poll`/`gn_mem_event_detail`/`gn_events_set_enabled` 等）但**不调用 `ProgramDB`**；`program.database.mem` 壳层在 native 生效路径下 poll 可派发事件，把 `type` 按 §4.1 静态查表映射到 `ProgramEvent` 常量，把 detail 字段原样填 `ProgramChangeRecord`/`DomainObjectChangeRecord`，然后调用 `DomainObjectAdapter.fireEvent`/`ProgramDB.setChanged`。
- 禁止项：Java 侧不得根据当前块状态「判断」该发哪个事件、不得重排、不得改参数、不得把 suppressed 事件重放。Java 只做「type 值→常量」机械映射 + `fireEvent`。
- **BYTES_CHANGED 的额外副作用**：派发 17 时先调用 `CodeManager.memoryChanged(addr,end)`（`CodeManager.java:3124-3126`，现网忽略 addr/end、全量 `cache.invalidate()` `:3125`——**保真，不得改为范围失效**），再 `setChanged(MEMORY_BYTES_CHANGED, addr, end, null, null)`（`MemoryMapDB.java:555-556` 顺序）。这是 Java 缓存对象打脏，不是事件产生，符合「Java 只派发」。
- **RESTORED 唯一来源**：native 路径下 `gn_events_set_enabled(false→true)` 产生 `GN_EV_RESTORED`（`ffi_events.rs:111`），Java 壳派发；不得再由 `DomainObjectAdapter.setEventsEnabled`（`:331-343`）重复发一次（§7 列为必须验证的重复派发风险）。测试树 oracle 保留 Java 原路径。
- **读路径**：`getBytes`/`getByte`（`MemoryBlockDB.java:439-456`）与 `NativeMemoryView.getInto`（`:454`）不因事件改造加锁；事件锁定在写路径内核内完成。

---

## 5 先红后绿用例清单 + O 判据映射（O4/O6）

### 5.1 RED（契约用例先失败；此时无实现/无新增 ABI，断言必然不成立）
| # | 用例（纯 Rust，不经 JVM） | 断言 | 判据 |
|---:|---|---|---|
| R1 | 对 `gn_mem_put_into` 后 poll 事件 | 队尾出现 type=17，key=addr，len=实际 n，detail.addr2=addr+n-1，seq 单调 | O6 |
| R2 | 对 convertToInitialized 等价内核序列 | 事件序列严格为 `[13, 17]`，无 RESTORED 夹入 | O6 |
| R3 | move 等价内核序列（禁事件→恢复→事件） | 序列为 `[...visible=0..., RESTORED(9), 16]`；16 的 detail.addr1=oldStart、addr2=newStart；无 type=14 | O6 + §2.3 |
| R4 | split/join 等价内核序列 | split→`[15]`，join→`[16]`，detail 的新旧 block_id 与地址正确；顺序与 U4 结构操作一致 | O6 |
| R5 | 65538 条事件溢出压力（复用 G6 模式，改 mem 类型） | 无丢事件、无重排、clear 不重置 seq | O6 + DA175 |
| R6 | `gn_mem_event_detail` 契约 | NULL out→`GN_E_ILLEGAL_ARG`；未知 seq→`GN_E_NO_SUCH_ELEMENT`；不新增错误码 | O4（复用）/O6 |
| R7 | 地址映射全 et / 短写 n | BYTES_CHANGED 参数为 clamp 后 n，不是请求 len（`MemoryBlockDB.java:482-484`） | O6 |
| R8 | 读路径锁不变量 | `getBytes` 路径不获取 mem 域事件锁（静态/插桩断言） | O4（无副作用） |

### 5.2 GREEN（实现落地后同一批用例转绿）
- 在 `events.rs`/`ffi_events.rs`/`ffi_mem.rs`/头文件追加 §4 的 ABI 与注入点；`abi_declarations.rs` 增符号一致性检查（落地单负责，本设计不改）；新增 U7 契约用例全部转绿。
- 对拍层：从 §2.7 oracle 抽取的 Java 序列（静态源码事实）逐项比对 Rust 事件序列；`RESTORED` 唯一来源经 R3 验证。

### 5.3 O 判据映射
- **O6（事件序列，`t1-target-spec.md:263`）**：R1–R7 主判据——类型、顺序、参数、批量禁事件行为相同；与 `t1-ls1-memory-spec.md:78`（U7→O4/O6）、契约 `:683` 一致。
- **O4（版本与 undo 可见效果，`t1-target-spec.md:261`）**：R8 + `ProgramDB.setChanged` 的 `updateChangeSet(start,end)`（`ProgramDB.java:1125-1127`）等价回归——事件参数正确 ⇒ `ProgramChangeSet`/`isChanged`/`hasUndo`/checkpoint 与 Java 一致；错误码复用（R6）属 O4 回归护栏。
- **无 JVM 证据**：见 §6；**薄壳门禁**：Java 侧只做机械映射，grep/评审确认无 Java 事件产生逻辑进入产品路径。

---

## 6 无 JVM 证据计划
1. **纯 Rust 事件自证**：R1–R7 在 `native/ghidra-native` 测试树内运行，不经 JVM，直接 poll 事件队列断言类型/顺序/参数/可见性；沿用 G6 `CONTRACT.md` 的 `EventQueue` 证据形态。
2. **`dbdump --verify` 扩展**：在纯 Rust 读取器（`native_reader.rs`/`src/bin/dbdump.rs`，LS-1 已建）上加事件 dump，输出与 §2.7 oracle 同格式（type/seq/key/len/addr1/addr2/visible）；对合成库执行 mem 操作后 dump，核对序列。
3. **`docs/programdb/tools/verify-nojvm-read.ps1` 复用**：沿用 LS-1/LS-4 的无 JVM 读库脚本框架（`t1-ls1-memory-spec.md:80`），增加事件序列核对项。
4. **`detool` 地址编码固化**：addr1/addr2 的 i64 编码规则在 Rust 单测中给出 golden，Java 派发只做逆向还原，不重新计算。
5. 证据落点：`docs/programdb/evidence/rust-core/u7/CONTRACT.md`（由落地单写，本设计不写），记录搬运了什么、钉住的不变量、未覆盖项。

---

## 7 风险 / 停车条件 / 未取证项

### 7.1 停车条件（触发即停，契约 `:691-695`）
1. 任何改动 `.gbf` 字节布局或翻开关默认 ⇒ 停（`:674`、`:677`）。
2. 任何把事件产生/类型/顺序/参数留在 Java 的设计 ⇒ 停（DA174，`:692`）。
3. 以 Java 侧实现充当产品能力（native 关时回退 Java 作为「交付」）⇒ 停（`:693`）。
4. 把本单元登记为「终态留 Java」或借 A18 名义做 Java 终态 ⇒ 停（`:694`）。
5. 非 append-only 的 ABI 改动（改 `gn_event` 布局/改既有枚举值/改既有导出签名/新增错误码）⇒ 停（`:695`）。

### 7.2 风险
- **RESTORED 双重派发**：Java `setEventsEnabled`（`DomainObjectAdapter.java:334-340`）与 Rust `gn_events_set_enabled`（`ffi_events.rs:111`）都会发 RESTORED；native 路径必须只保留一处，否则 O6 序列多一条（§4.5）。
- **`fireBlockAdded` 的树投影**：`program.getTreeManager().addMemoryBlock(...)`（`MemoryMapDB.java:510`）是 Java 树视图副作用，native 路径如何驱动未定；遗漏将改变可见投影但不产生事件。
- **`fireBlockChanged` 的 nameBlockMap 清空**（`MemoryMapDB.java:548`）是 Java 缓存失效，非事件；native 路径需保留等价失效，否则陈旧对象（类比 LS-3 A11 身份缓存问题）。
- **对象型 old/new 跨 FFI**：SPLIT/JOINED/CHANGED 的 `oldValue/newValue` 是 `MemoryBlockDB` 对象引用（`MemoryMapDB.java:517/527/539/544`），detail 仅能传 block_id + 地址；Java 壳需按 block_id 还原对象引用，映射规则未定（§7.3）。
- **clamp 时机**：BYTES_CHANGED 的参数是实际写入 n（`MemoryBlockDB.java:482-484`），Rust 必须在写成功后取真实 n，不能取请求 len。
- **`AddressOverflowException`**：`fireBytesChanged` 的 `addr.addNoWrap(count-1)`（`:553`）溢出→`AssertException`（`:559-562`）；Rust 编码 addr2 时需等价失败语义。
- **A11 mapped**：mapped 子块的事件路径现网语料 mapped=0（DA176 闸门），未取证（§7.3）。

### 7.3 未取证项
1. `MemoryMapDB.fireEvent(RESTORED)` 在 listen 层的**逐条**可见性（RESTORED 经 `docs.fireEvent` 直发，不走 `eventsEnabled` 判断，`DomainObjectAdapter.java:335-340`）——native 路径派发须逐条验证。
2. 地址 `Address`→i64 编码方案（space/offset 复合）：仓库内未见现成编码常量，需定 golden 后固化（§4.3）。
3. `block_id` ↔ Java `MemoryBlockDB` 对象的还原映射（native image `block_id` 由 `gn_mem_attach`：621 / `buildNativeImage`：1001 分配，跨事件生命周期稳定性未取证）。
4. O6/O7 在本域现无证据（`inventory/2026-12-14-ls1-memory.md:204`）：本设计只补 O4/O6；O7（分析产出等价）不在 U7 出口（`t1-ls1-memory-spec.md:78`）。
5. `fireBlockChanged` 各 setter 在 `dbError` 异常路径下是否仍 fire 的**逐行**条件（`:304/:434` 在 catch 之后 fire，其余在 try 内 `:320/:338/:353/:369/:383/:398/:413`）——需逐项对拍，未取证。
6. `fireBlockMoved` 的 `RESTORED` 与 `JOINED` 之间是否夹其他事件（move 期 `moveAddressRange` `:932` 可能触发 CODE_* 等跨域事件）——跨域事件顺序不在本单元 oracle 内，需与 LS-2 对拍。

---

## 8 精确行号引用与事实清单
**规格/契约/证据**
- `docs/programdb/design/t1-ls1-memory-spec.md:29-30,69,71,73,78,80`
- `docs/programdb/design/t1-foundation-spec.md:62,70,85,95`
- `docs/programdb/design/t1-target-spec.md:218,261,263`
- `docs/programdb/rust-core-boundary-contract.md:252-253,656-699`（尤其 `:668` A14/A15 归 Rust；`:674-677` 不变量；`:683,691-695` 证据与停车）
- `docs/programdb/evidence/rust-core/g6/CONTRACT.md`（G6 事件 ABI 与队列契约）
- `docs/programdb/inventory/2026-12-14-ls1-memory.md:24-25,59,204`

**Java oracle**
- `ProgramEvent.java:25-32`；`ChangeManager.java:45,67`；`ChangeManagerAdapter.java:43,48`
- `MemoryMapDB.java:508-563`（fire 方法体）、`:675/715/764/795/835/879`（Added）、`:914/935-938`（Moved+门控）、`:976-978`（Split）、`:1007-1009`（Joined）、`:1074-1078`（Changed→Bytes）、`:1105-1108`（同）、`:1805-1822`（Removed+门控）
- `MemoryBlockDB.java:304/320/338/353/369/383/398/413/434`（Changed）、`:459-466`（putByte+Bytes）、`:475-486`（putBytes 实际 n）、`:439-456`（读路径无锁）、`:56/697/1042`（native 视图）
- `ProgramDB.java:1109-1131`（setChanged 重载/changeSet/fireEvent）
- `DomainObjectAdapter.java:320-328`（fireEvent）、`:331-348`（setEventsEnabled/isSendingEvents）、`:362`（setChanged(boolean)）；`DomainObjectAdapterDB.java:42`
- `CodeManager.java:3076-3083`（invalidateCache）、`:3124-3126`（memoryChanged，忽略 addr/end 全量失效）

**Rust 现状**
- `native/ghidra-native/src/db/events.rs:28,32-43,49-69,88-100,124-141,166-183,214-216,224-241,243-338`
- `native/ghidra-native/src/db/ffi_events.rs:26-40,51-81,85-96,106-119,122-136,143-157`
- `native/ghidra-native/include/ghidra_native_db.h:1890-1967`（尤其 `:1921`, `:1923-1934`, `:1936-1946`, `:1950`, `:1957`）；错误码 `:66-124`
- `native/ghidra-native/src/db/ffi_mem.rs:621,632,647,893,1044,1198,1242,1301,1384`；`native/ghidra-native/src/db/mem.rs:35,96,124,224`

**Java native 客户端**
- `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:83-85,92,98,104-120,178-188,194-230,244,454,520`；无 `gn_event_*` 绑定（grep 零命中）
