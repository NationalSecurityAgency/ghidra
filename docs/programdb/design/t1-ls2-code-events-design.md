# LS-2 #17/#18 `CODE_*` 与批量禁事件单元设计（设计草案，未落地）

> 状态：**E0/E1/E2/E3 已落地**（证据见 `docs/programdb/evidence/rust-core/e0/CONTRACT.md`、`e1/CONTRACT.md`、`e2/CONTRACT.md`、`e3/CONTRACT.md`；ABI minor 3 与 DLL 重建见 `4d4007063a`）。本文只做设计，不改任何 Java/Rust 源码、测试、头文件、`.gbf`、产品开关默认值，不 commit，不写 `CONTRACT.md`。
> 范围：LS-2 Listing 片 #17（六处 `CODE_*` 发点）与 #18（`setEventsEnabled(false/true)` 批量禁事件）。
> 日期：2026-12-15（Asia/Tokyo）。工作树基线：`c0f4f17a8a` 之后。所有 `file:line` 以本仓库当前工作树为准，实施时须重新核实，但不得改变本文确定的落点语义。
> 依据：DA174-Q1（`docs/programdb/decision-log-da120-152-slices.md:1762`）、DA175（队列不丢事件）、DA180（`docs/programdb/decision-log-da153-slices.md:164-191`；索引 `docs/programdb/decision-log.md:170`）、契约 §10.2 订正（`docs/programdb/rust-core-boundary-contract.md:380-390`）、目标规格 O6/§9.2（`docs/programdb/design/t1-target-spec.md:263,348`）。
> 体例参照：`docs/programdb/design/t1-ls1-d1-shell-wiring-design.md`、`docs/programdb/design/t1-ls1-u7-events-bytes-changed-design.md`。

---

## §0 结论摘要与单元拆分

### 0.1 结论摘要

- **路线已裁（DA180，不再开题）**：#17 采用「壳提交完成事实，内核拥有事件面」。内核新增三个**操作级事实提交导出**（块聚合 `block_added`、区间删除 `range_removed`、逐行替换 `row_replaced`）与三个事件类型 **18/19/20**（分别映射到 Java `CODE_ADDED`/`CODE_REMOVED`/`CODE_REPLACED`），并新增详情导出 `gn_code_event_detail`。Java 壳在六处既有调用点提交「键 + 打包地址」，不改编排语义、不绑定 #9/#10/#15。
- **事件规则归内核、派发归壳**：类型、顺序 `seq`、`visible` 快照、队列、详情与 suppressed 规则在 Rust；Java 只 poll → detail → 调既有 `ProgramDB.setChanged`，不得构造第二套编排。
- **#2239 `oldValue` 按 DA180**：壳在同一写锁内把删前 `cu` 引用带进 `ProgramChangeRecord`（对象身份 `assertSame` 可比），不做 `oldValue=null`，不在壳里重建只读对象；详情 ABI 不传 Java 对象。
- **统一单消费者**：LS-1 U7 已在 `MemoryMapDB.dispatchNativeEvents()`（`MemoryMapDB.java:884-913`）轮询并消费 1–8/10/11–17 型；本片把 poll 上移到 `ProgramDB` 级唯一派发器，`MemoryMapDB` 改成向派发器注册域处理器，**不得起第二个 poll 消费者**。
- **#18 gate 同步按「分流层处理，不动两边闸本体」采纳 lead 的 #16 建议**：内核 gate 与 Java `eventsEnabled` 不同步，`ProgramDB.setEventsEnabled` 可加薄合规检查（可选），真正的可见性/失效分流统一在唯一派发器用 `visible` 位与 `GN_EV_RESTORED` 去重完成；Java 侧 `DomainObjectAdapter.setEventsEnabled` 自带 RESTORED 合成，内核侧关→开也追加 RESTORED，只允许**一个**到达监听器，规则在 §6 钉死。
- **#16 残差并入**：`MemoryBlockDB.putByte/putBytes`（`:1186-1237`）native 写 → 事件 17 → `fireBytesChanged`（`:860`，先 `CodeManager.memoryChanged` 后 `setChanged`）这条主链不改；修的是禁事件期 `visible=0` 事件在 `pollEvents(visibleOnly=true)` 下不可见导致 cache 不失效、以及 `GN_EVENT_NO_KEY`/`detail==null` 被静默丢弃两处缺口。分流器对 `visible=0` 的 BYTES 事件做「失效-only、不发产品事件」；NO_KEY 也走失效-only + 降级计数，不再静默丢。
- ABI：新增声明全部 append-only；`gn_event` 48B、`GnMemEventDetail` 48B、既有类型 1–17 与结构体偏移不动；新增 `GnCodeEventDetail` 48B/align8。**ABI minor bump 到 `0x0001_0003`**（Java `NativeMemoryView.EXPECTED_MINOR=2` 同步，major 不变），理由见 §3.5。
- 新开关仍挂在 `ghidra.db.nativeMem.enabled`（`MemoryMapDB.java:57`，默认 `false`）门内；测试用 `docs/programdb/tools/native-mem.init.gradle:36-40` 打开，**不改默认值**。

### 0.2 任务拆分与依赖

| 单元 | 名称 | 主要落点 | ABI 面 | 前置依赖 | 备注 |
|---|---|---|---|---|---|
| **E0** | 统一单消费者派发器 + gate 同步/分流 | `ProgramDB.java`（新 `NativeEventDispatcher`）、`MemoryMapDB.java`（handler 注册、`dispatchNativeEvents` 改委托）、`DomainObjectAdapter`/`ProgramDB.setEventsEnabled` 薄包装 | 无新 ABI；复用 `gn_event_*` | U7 已落地（D1 单元 8） | 建议先行：否则 #17 接入会形成第二个 poll 消费者并把 #16 残差固化 |
| **E1** | 内核事件面 | `native/ghidra-native/src/db/events.rs`、`ffi_events.rs`、`ffi_code.rs`（新模块）、`include/ghidra_native_db.h` | 类型 18/19/20、3 个事实提交导出、`gn_code_event_detail`、`GnCodeEventDetail` | 无（可与 E0 并行开发，联调需 E0） | 纯 Rust 自证可先行 |
| **E2** | Java 壳接线 | `NativeMemoryView.java`（绑定/常量/布局）、`CodeManager.java` 六处、`ProgramDB.java`（工厂/侧通道）、`MemoryMapDB.java`（handler 去重复） | 消费 E1 | E0 + E1 | 同锁内同步派发、old cu 侧通道、开关二选一禁双发 |
| **E3** | 测试与证据 | Rust 单测、`docs/programdb/evidence/rust-core/` 下 FFI/Java 测试、`docs/programdb/evidence/rust-core/<unit>/CONTRACT.md` | — | E0–E2 | 判据见 §8 |

---

## §1 范围与明确不做

### 1.1 纳入本设计

1. 六处 `CODE_*` 事实提交与派发（类型 18/19/20 → `ProgramEvent.CODE_ADDED`/`CODE_REMOVED`/`CODE_REPLACED`，参数与顺序严格逐事件 O6）。
2. `ProgramDB.setEventsEnabled(false/true)` 期间 `CODE_*` 与 BYTES 事件的抑制/恢复语义等价（批内不发产品事件、恢复只发一条 RESTORED、抑制期事件留队不丢）。
3. LS-1 U7 现有 1–17 事件消费并入统一派发器，消除 `MemoryMapDB` 独占 poll 与 #16 静默丢弃残差。
4. `#2239` oldValue 同锁内壳侧保留；详情只带键/打包地址，不带对象。
5. ABI append-only 与版本 bump 的明确口径。

### 1.2 明确不做

- 不改 `.gbf` 布局、不改五表 schema/列义、不翻任何产品开关默认值。
- 不动 LS-1 已有 1–17 事件编号、`gn_event` 48B、`GnMemEventDetail` 48B 及既有导出签名；不改 `gn_event_poll`/`gn_event_count` 语义。
- 不把 `CodeUnit`/`Instruction`/`Data`/`Address` 的构造、键分配或缓存语义搬进内核（契约 §10.2 不变量 1；#9/#10/#15 分别留 Java/另立单）。
- 不做「全量编排下沉 Rust」；不在 Java 实现第二套事件参数还原算法（注释文本差分 `StringDiff`/`CommentHistory` 留 Java，LS-2b 事项）。
- 不建 `gn_code_invalidate`（DA124 维持：入口留 Java）。
- 不在本片改 `MemoryMapDB` 内存块 fire 方法体的语义（11 仍无生产者、14 保留不发），只改其 poll 消费的归属。

---

## §2 现状锚点（当前工作树）

**Java 六处发点**（全部经 `ProgramDB.setChanged(ProgramEvent,start,end,old,new)` → `ProgramDB.java:1122-1131` fireEvent，记录见 `ProgramChangeRecord.java:24-45`；常量 `ProgramEvent.java:36-38`）：

| # | 位置 | 事件 | 本体现有参数与位置 |
|---|---|---|---|
| 1 | `CodeManager.java:629` | `CODE_ADDED` | 指令块聚合：`(block.getStartAddress(), maxAddr, null, null)`；`maxAddr` 经 delay-slot fall-through 修正（`:618-627`）；仅 `lastInstruction != null` 时发，整块多条指令 1 条事件 |
| 2 | `CodeManager.java:683` | `CODE_ADDED` | `createCodeUnit(InstructionPrototype)` 单条 1:1：`(addr, addr+len-1, null, inst)`；`inst` 在 `addInstruction` 中 `cache.add`（`:726-727`）后于 `:683` 发 |
| 3 | `CodeManager.java:1971` | `CODE_ADDED` | `createCodeUnit(DataType)` 单条 1:1：`(addr, endAddr, null, data)`；`DataType.DEFAULT` 在 `:1948-1953` 提前 return 不发事件 |
| 4 | `CodeManager.java:2127` | `CODE_REMOVED` | `clearComments`：`commentAdapter.deleteRecords(start,end)` 返回 `true` 才发 `(start, end, null, null)`；之前 `cache.invalidate()`（`:2122`） |
| 5 | `CodeManager.java:2239` | `CODE_REMOVED` | `clearCodeUnits`：`(start, end, cu, null)`；`cu` 来自 `adjustStartForDelaySlot` 前的 `getCodeUnitContaining(start)`（`:2211-2222` 区间调整），删除使 cache 失效后原引用仍有效；无条件发 |
| 6 | `CodeManager.java:3423` | `CODE_REPLACED` | `replaceDataTypes(Map<Long,Long>)`：仅 `dataTypeReplacementMap` 命中的替换行发 `(addr, addr, null, null)`，`addr` 来自 `addrMap.decodeAddress(rec.getKey())` |

**内核事件面现状**：`events.rs`（`GnEvent` 48B、`EventQueue` 按 `seq` 排序、`visible` 生产时快照、suppressed 留队、overflow 增长不丢）；`ffi_events.rs`（`gn_event_count/poll/clear`、`gn_events_set_enabled`、`gn_mem_event_detail`、错误码复用 `-5/-4/-1/-3/-100/-101`）；头文件 `:1905-1982`、`:2422-2439`。

**Java native 客户端**：`NativeMemoryView.java:94-102`（ABI major=1/minor=2 精确比对）、`:354-378`（事件/详情偏移）、`:380-392`（事件类型常量与 `EventRecord`）、`:586-603`（绑定）、`:1582-1823`（gate/队列/detail wrapper）。

**LS-1 派发现状**：`MemoryMapDB.dispatchNativeEvents()`（`:884-913`，`EVENT_POLL_CAP=64`，`pollEvents(manager,64,true)`）→ `dispatchNativeEvent`（`:915-980`）→ 各 `fireBlock*` / `fireBytesChanged`（`:860`，先 `memoryChanged` 后 `setChanged`）；`MemoryBlockDB.putByte/putBytes`（`:1186-1237`）native 分支 → `dispatchNativeEvents()`（`:467,:493`）。

---

## §3 ABI 设计

### 3.1 新事件类型（append-only）

| 数值 | 名称 | 映射 Java `ProgramEvent` | 产生点（内核侧事实提交） |
|---|---|---|---|
| 18 | `GN_EV_CODE_BLOCK_ADDED` | `CODE_ADDED` | `gn_code_commit_block_added` |
| 19 | `GN_EV_CODE_RANGE_REMOVED` | `CODE_REMOVED` | `gn_code_commit_range_removed` |
| 20 | `GN_EV_CODE_ROW_REPLACED` | `CODE_REPLACED` | `gn_code_commit_row_replaced` |

`GN_EVENT_NO_KEY`、`(space<<48)|offset` 编码与 `GN_EVENT_ADDR_OFFSET_MASK` 沿用 LS-1（`events.rs:26-28,127-142`），不引第二套编码。

### 3.2 `GnCodeEventDetail`（48B/align8，新结构体）

不与 `GnMemEventDetail` 共享布局（避免给既有详情加字段）：独立结构体，字段顺序为「复用前两槽 + 新增三槽」：

| 偏移 | 字段 | 类型 | 语义 |
|---|---|---|---|
| 0 | `seq` | `i64` | 对应 `gn_event.seq` |
| 8 | `addr1` | `i64` | 事件起始地址（打包）；无地址为 `GN_EVENT_NO_KEY` |
| 16 | `addr2` | `i64` | 事件结束地址（打包，含端点）；无地址为 `GN_EVENT_NO_KEY` |
| 24 | `table_num` | `i64` | 主行所在表号（取 `table.nativeProjectionHandle()`；`Table.java:221`、`NativeMemoryView.java:2285`） |
| 32 | `row_key` | `i64` | 主行 key；无单行为 `GN_EVENT_NO_KEY`。`row_replaced` 必填，`block_added`/`range_removed` 为 `NO_KEY` |
| 40 | `flags` | `u64` | 位 0：`range_removed` 区间预扩展；位 1：`clearComments` 条件布尔（true=确有注释被删）；位 2：`DataType.DEFAULT` 不发标记（仅用于自证，正常不产生事件）；其余为 0 |
| — | total | — | **48 字节，align 8**（6×8 字节，无尾部 padding） |

Java 侧新增 `NativeMemoryView.DETAIL_CODE_BYTES=48`、`DETAIL_CODE_ALIGN=8` 与偏移常量 `0/8/16/24/32/40`。结构体是**新增声明**，不改变 `gn_event`/`GnMemEventDetail` 任何偏移，故不破坏既有解码。

### 3.3 操作级事实提交导出（三个）

统一签名形态（`bm` 为现有 `gn_handle`，`table_num`/`key` 为 Java 已算好的事实，`err` 只用于显式失败）：

```c
int32_t gn_code_commit_block_added(
    gn_handle bm, int64_t table_num, int64_t key,
    int64_t addr1, int64_t addr2, uint64_t flags, int32_t *err);
int32_t gn_code_commit_range_removed(
    gn_handle bm, int64_t table_num, int64_t key,
    int64_t addr1, int64_t addr2, uint64_t flags, int32_t *err);
int32_t gn_code_commit_row_replaced(
    gn_handle bm, int64_t table_num, int64_t key,
    int64_t addr1, int64_t addr2, uint64_t flags, int32_t *err);
```

- 三个导出均：校验 `bm`（`with_bm`，坏句柄 `-100`/关闭 `-3`）、`err` 非空（`-4`）；按 §3.1 的类型调用 `record_event_detailed` 追加 1 条事件；`visible`/`seq`/`txn`/`depth` 由队列统一盖章；详情按 §3.2 组装；成功写 `*err=0` 并返回 `GN_OK`。
- **地址超限**：Java 侧打包前发现 offset 超出 mask 或 space>15bit 时，不调用内核提交，显式 `GN_E_ILLEGAL_ARG` 语义（Java 侧抛/记录，按 #15 既有错误策略），**不得静默退化为无地址事件**。内核侧再校验收到的是否为 `GN_EVENT_NO_KEY` 或越界，非法则 `-4` 且不入队。
- 三个导出只记事实，**不写表、不改 cache、不构造对象**；commit 成功 = 事件已在内核队列，Java 后续派发失败不改变表状态。

### 3.4 详情导出与错误码

```c
int32_t gn_code_event_detail(gn_handle bm, int64_t seq, gn_code_event_detail *out);
```

- 只读，不消费队列；`seq` 不存在、已被 `clear`、或该事件无 code 详情 → `GN_E_NO_SUCH_ELEMENT`(-5)；NULL `out` → `GN_E_ILLEGAL_ARG`(-4)；未对齐 → `-4`；坏/关闭句柄按既有一致口径 `-100/-3/-101`。成功写 48B 并返回 `GN_OK`。
- 现有错误码**全部复用**，不新增错误码（与 U7 同口径）。

### 3.5 ABI 版本 bump 决策

- 现状：`GN_ABI_VERSION = 0x0001_0002`（`native/ghidra-native/src/lib.rs:43`），Java `NativeMemoryView.EXPECTED_MINOR = 2` 精确比较（`:102,649-653`）。
- **本片 bump minor 到 `0x0001_0003`**，同步 Java `EXPECTED_MINOR=3`。理由：Java 侧新增 4 个符号绑定与 1 个 48B 结构体解码，旧 DLL 不含这些符号会导致 `NativeDll.bind` 失败或读到错位详情；精确比较机制存在的目的就是「拒绝陈旧 DLL」，不 bump 会把 ABI 不一致推迟到运行时静默失败。major 不变（无破坏性改动）；既有声明/结构体一字不改，符合 append-only。
- 停车条件：若 lead/owner 裁决「本片必须与既有 0x0001_0002 DLL 共存」，则改为**运行时可选绑定**（符号不存在时本片显式失败且不打开 native 路径），不静默降级；该裁决未出前按 bump 实施。

---

## §4 六处事实提交逐处表与派发时序

### 4.1 事实表

| 发点 | 壳提交的内核事实 | `addr1/addr2` 来源 | `row_key`/`table_num` | `flags` | 派发时 newValue/oldValue（壳侧） |
|---|---|---|---|---|---|
| `CodeManager.java:629` 指令块聚合 | `block_added` 1 条 | `block.getStartAddress()` / `maxAddr`（delay-slot 修正后） | `NO_KEY` / 主表句柄（取 `InstDBAdapter` 表） | 0 | `(null, null)`（与现网一致） |
| `CodeManager.java:683` 单指令 | `block_added` 1 条 | `addr` / `addr+length-1` | 新记录 key（`addrMap.getKey(addr,true)`）/ `Instructions` 表 | 0 | `(null, inst)`；`inst` 为 `:726-727` 缓存中的对象 |
| `CodeManager.java:1971` 单数据 | `block_added` 1 条 | `addr` / `endAddr` | `record.getKey()` / `Data` 表 | 0 | `(null, data)`；`DataType.DEFAULT` 提前 return **不提交** |
| `CodeManager.java:2127` 清注释 | `range_removed` 1 条（仅 `commentRemoved==true`） | `start` / `end` | `NO_KEY` / `Comments` 表 | bit1=1（条件布尔已满足） | `(null, null)` |
| `CodeManager.java:2239` 清 code units | `range_removed` 1 条（无条件） | 经 `adjustStartForDelaySlot` 修正后的 `start`/`end` | `NO_KEY` / 主表句柄 | bit0=1（区间预扩展） | `(cu, null)`；`cu` 是写锁内删除前引用，按 DA180 侧通道带入 |
| `CodeManager.java:3423`  datatype 替换 | `row_replaced` 每条替换行 1 条 | `addr` / `addr`（同址） | `rec.getKey()` / `Data` 表 | 0 | `(null, null)`；仅 map 命中且 `putRecord` 成功后提交 |

### 4.2 派发时序（必须逐事件可比 O6）

1. 六处改造点仍持有 `CodeManager.lock.write()`（`CodeManager.java:1898,2114,2211,3413`）；先完成既有写与 cache 状态变更（`cache.add`/`cache.delete`/`cache.invalidate`）。
2. 在**原 `program.setChanged(...)` 调用的同一位置**改为：`CodeManager` 调 `program.commitCodeFact(kind, tableNum, key, addr1, addr2, flags)`（新方法，仅打包+调内核提交，不构造事件对象）；内核追加事件后，**同一写锁内**立刻经统一派发器 poll 该条（或由 `commitCodeFact` 返回后立即 `dispatchCodeEvents()` 单条消费），调用 `program.setChanged(ProgramEvent.CODE_*, start, end, old, new)` 完成 fireEvent。
3. `oldValue`（第 5 处 `cu`）由 Java 侧在调用点存到 `ProgramDB` 的 `ThreadLocal<ArrayDeque<PendingCodeValue>>`（**LIFO 栈，不按 seq 预键**）：`clearCodeUnits` 在调 `commitCodeFact` 前 `push(cu,null)`；同一写锁内同步派发时，派发器取到 18–20 型事件后 `pop()` 并配给 `ProgramChangeRecord`，消费后立刻移除。侧通道只在同锁同线程生命周期内有效，跨事务/跨线程不得复用；栈空或数量与事件数不符即停车（§9），不得降级为 `null`。
4. 禁止双发：改造后原 `setChanged(CODE_*)` 调用点只允许**一条**派发路径。实施时采用二选一开关（建议 `ghidra.db.nativeCodeEvents.enabled`，默认随 `nativeMem` 门）：开 → 只走内核提交+派发；关 → 保留原直接 `setChanged`。同一调用点不得两条都执行（E2 自检清单强制）。
5. `DataType.DEFAULT`、清注释 `commentRemoved==false`、非命中替换行：与现网一样**不产生事件、不提交事实**；不产生「无地址占位事件」。
6. 派发时 `setChanged` 仍更新 changeSet/`changed` 标志（`ProgramDB.java:1125-1130`），与原路径一致；派发器不改 `fireEvent` 的 `eventsEnabled` 语义（`DomainObjectAdapter.java:320-328`）。

---

## §5 E0 统一单消费者派发器

### 5.1 落点

- 新建 `ghidra.program.database.NativeEventDispatcher`（包私有，`ProgramDB` 持有唯一实例），职责：绑定 `NativeMemoryView`、持有一张 `int kind → DomainEventHandler` 注册表、`dispatchAll()` 唯一 poll 循环、gate/RESTORED 去重、抑制期失效分流、降级计数。
- `ProgramDB` 增加 `dispatcher()` 访问器与 `commitCodeFact(...)` 门面；`MemoryMapDB.dispatchNativeEvents()`（`MemoryMapDB.java:884-913`）**改为一行委托** `program.getNativeEventDispatcher().dispatchAll()`，保留方法签名以兼容 `MemoryBlockDB.java:467,493` 等调用点；原 `dispatchNativeEvent` 的 11–17 型处理逻辑整体迁入 handler（不改 fire 行为）。
- 单消费者不变量：`NativeMemoryView.pollEvents(...)` 在整个产品树中只允许此派发器调用；`MemoryMapDB` 不再直接 poll（委托除外）。测试树 oracle 的独立 poll 不受此约束。

### 5.2 覆盖 LS-1 已有类型（最小化改造）

| kind | 来源 | handler 动作（沿用现网） |
|---|---|---|
| 1–8 | G6 行事件 | 无 domain handler → **丢弃但计数**（现网 `dispatchNativeEvent` default 即丢弃；保留不变量，不做新语义） |
| 9 RESTORED | 内核 gate 打开 | 按 §6 去重：Java 侧 RESTORED 已发则丢弃内核这一条，否则 `program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED))` |
| 11–16 | memory block | 迁 `MemoryMapDB.dispatchNativeEvent` 既有分支，调既有 `fireBlock*`；11 无生产者/14 不发保持不变 |
| 17 MEM_BYTES_CHANGED | memory write | 迁 `:969-975` 分支：有地址 → `fireBytesChanged(addr,len)`（先失效后发事件顺序不变）；无地址/无 detail → 失效-only + 降级计数（见 §6.3） |
| 18–20 CODE_* | #17 | 按 §4 序列调 `setChanged`，按 `seq` 取 oldValue 侧通道 |

- 对 LS-1 现有派发器的改动最小化体现为：`MemoryMapDB.dispatchNativeEvent` 的方法体只做「搬到 handler」与 `dispatchNativeEvents` 委托两件事；`fireBlock*`/`fireBytesChanged`/`decodeNativeEventAddress`/`getBlockById` 全部保留在原类，handler 通过包私有方法调用，不复制算法。
- 若 handler 取不到对象（如 block id 不存在）返回 false：保持 U7 现网「跳过该条 + 计数」口径，不抛新异常；但 **18–20 型不允许因参数缺失静默丢事件**，走停车条件（§9）。

### 5.3 poll 取批与可见性

- 派发器用 `pollEvents(manager, cap, false)`（全量视图，U7 契约明确 suppressed 留队可读，`NativeMemoryView.java:1726-1752`），逐条按 `visible` 分流，取代现网 `pollEvents(..., true)` 导致的「看不见 suppressed 事件」问题；这样 #16 残差① 的失效-only 分流才有输入。
- `cap=64` 沿用 `EVENT_POLL_CAP`；队列不丢事件（DA175），派发器循环直至 `poll` 返回 0，不因单批上限丢事件。

---

## §6 gate 同步、RESTORED 单侧与抑制期清理

### 6.1 gate 同步采纳的路线

采纳 lead 的 #16 建议：**在唯一派发器的分流层处理，不动 `DomainObjectAdapter.setEventsEnabled` 与内核 `gn_events_set_enabled` 本体**。`ProgramDB.setEventsEnabled` 可加"把新状态镜像到内核 gate"的薄合规检查（可选，见开放点 O-A），但即使不做镜像，分流层也必须以 `gn_event.visible` 为唯一派发依据，保证 `visible=0` 的产品事件一条都不发出。

- 内核句柄取法沿用 `MemoryMapDB.getNativeBufferMgrHandle()`（`:190-191`，注释明确每次现取而非缓存，save-as 会换 manager），`ProgramDB` 侧经 `((MemoryMapDB) getMemory()).getNativeBufferMgrHandle()`，当前工作树已有同款先例 `CodeManager.java:2392`。
- 若做薄镜像：`setEventsEnabled(true/false)` 在调用 `super` 前后各调一次 `view.eventsSetEnabled(handle, v)`；失败只记降级计数，不改 Java 状态；**内核 gate 不参与 product RESTORED 的合成**。

### 6.2 RESTORED 单侧派发（不得双发）

事实：Java `DomainObjectAdapter.setEventsEnabled(true)` 自身 fire 一条 `DomainObjectChangeRecord(RESTORED)`（`:331-343`）；内核 gate 关→开也追加一条 `GN_EV_RESTORED`（`ffi_events.rs:102-116`，`visible=1`）。规则：

1. `Java setEventsEnabled(true)` 路径是**产品 RESTORED 的唯一权威来源**，照旧 fire 一条。
2. 派发器消费到 `kind=9` 时，检查该条与最近一次 Java RESTORED 的关联窗口：若 Java 已 fire（正常路径，同步调用），**丢弃内核这条**；若内核 RESTORED 来自测试/其他不经过 `ProgramDB.setEventsEnabled` 的 gate 切换，则派发一条 `program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED))`。
3. 具体实现允许用「`ProgramDB` 内 `pendingJavaRestored` 布尔 + 单次消费」或等价去重；**禁止**靠 `visibleOnly=true` 过滤来避免双发（过滤会把 suppressed 事件也藏掉，破坏 §6.3）。去重只针对 kind=9，不影响 18–20。
4. 旧路径兼容：现网 `MemoryMapDB.fireBlockAdded` 等也会 fire RESTORED（`:818,823` 等），这些是内存块语义保留原样；本规则只处理 gate 合成的 RESTORED，不改这些调用点。

### 6.3 抑制期留队与失效-only 分流（#16 并入）

- **BYTES 事件（17）**：`visible=0` 时仍入队可读；派发器取到后**必须**先做 `program.getCodeManager().memoryChanged(addr,end)`（失效-only，等价于 `fireBytesChanged` 前半段，`CodeManager.java:3124-3126`），但**不调** `setChanged(MEMORY_BYTES_CHANGED)`；`visible=1` 时照常 `fireBytesChanged`。这修复 #16 残差①：Java 写路径在禁事件期仍失效，native 路径也必须失效，且与 `fireBytesChanged` 的「先失效后发事件」顺序一致。
- **无地址/无 detail 的 BYTES 事件**：`decodeNativeEventAddress` 返回 null 或 `gn_mem_event_detail` 返回 `-5` 时（`ffi_mem.rs:1054-1076` 全 `NO_KEY` 场景，`MemoryMapDB.java:982-989` 现网直接 return false 丢弃），派发器走**全量失效-only**（`memoryChanged(null,null)` 语义 = `cache.invalidate()`；`CodeManager.java:3124-3126` 忽略地址参数），并 `nativeEventDegraded.incrementAndGet()`；不再无计数静默丢。
- **18–20 抑制期**：同样留队。`visible=0` 时**不调用 `setChanged`**（#18 语义）；这些事件本身不承载 cache 失效职责（失效已在各写点同步完成），故只保留队列可读性供证据/对拍，不做额外失效。
- 抑制期事件**不因恢复而重放产品事件**：关→开时只 fire 一条 RESTORED；suppressed 事件保留在完整视图里供证据，不转发给监听器。
- 清理协议：`visible=1` 的正常派发自然消费队列；证据路径可显式 `gn_event_clear`（`NativeMemoryView.eventClear`，`:1637-1652`）重置，**不重置 seq**；`suppressed_count` 累积计数不随 clear 清零（U7 契约）。任何「丢弃但计数」的分支必须在测试中断言计数可观察（降级计数/未处理 kind 计数），禁止无声丢。

---

## §7 E2 Java 壳接线细节

### 7.1 NativeMemoryView 绑定（E1 落地后）

- 新增常量：`GN_EV_CODE_BLOCK_ADDED=18`、`GN_EV_CODE_RANGE_REMOVED=19`、`GN_EV_CODE_ROW_REPLACED=20`；`DETAIL_CODE_BYTES=48`、`DETAIL_CODE_ALIGN=8`、偏移 `0/8/16/24/32/40`。
- 新增 `MethodHandle`：`gn_code_commit_block_added`、`gn_code_commit_range_removed`、`gn_code_commit_row_replaced`（三签名同 §3.3，用 `FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, ADDRESS)`），`gn_code_event_detail`（`JAVA_INT, JAVA_LONG, JAVA_LONG, ADDRESS`）。
- 新增 record `CodeEventDetail(seq, addr1, addr2, tableNum, rowKey, flags)` 与 `codeEventDetail(long,long,int[])`（仿 `memEventDetail`，`:1792-1823`）；地址校验复用 `isEventNoAddress`/`decodeEventAddress`。
- ABI 版本：`EXPECTED_MINOR=3`（§3.5）；不改 `EXPECTED_MAJOR=1`。

### 7.2 `ProgramDB` 门面与侧通道

- 新增 Java 门面 `commitCodeFact(kind, tableNum, key, addr1, addr2, flags)`，**返回 `long seq`（成功 ≥0，失败为负错误码）**，供 §4.2 调用点与 §7.3 示例使用。按裁决，内核导出采用 §3.3 的 `err out` 签名（成功写 `*err=0`，**不通过返回值传 seq**）；门面内部在提交成功后由派发器按 `kind` + `tableNum` + `key` 定位刚入队的那条（`gn_event_count` + 单条 `poll`），从 `gn_code_event_detail.seq` 取回 seq 再返回。该「提交→定位→取 seq」在同一写锁内同步完成，O6 顺序不变。（是否让内核导出直接返回 `int64_t seq` 以省一次 FFI，列为开放点 O-B，默认不采用。）
- `ThreadLocal<ArrayDeque<PendingCodeValue>>`：LIFO 栈，值含 `oldValue`/`newValue` 引用；`clearCodeUnits` 在调用 `commitCodeFact` 前 `push(cu,null)`，派发器在同锁同步派发时 `pop()` 并构架 `ProgramChangeRecord`。
- 若开关关闭或 view 不可用（handle==0/`tryLoad()==null`）：`commitCodeFact` 返回 `SEQUENCE_UNAVAILABLE`，调用点走原直接 `setChanged`（二选一禁双发），不产生内核事件。

### 7.3 六处改造的通用形态

```java
// 写与 cache 变更完成后，原来的一行 setChanged 替换为：
long seq = program.commitCodeFact(KIND, tableNum, key, packedStart, packedEnd, flags);
if (seq >= 0) {
    // 同一写锁内同步派发；ProgramDB 负责取 detail/侧通道并 setChanged
    program.dispatchCodeEventNow(seq, ProgramEvent.CODE_*, start, end, oldRef, newRef);
} else {
    // 开关关 / 内核不可用：保留原样，且不走内核路径（禁双发）
    program.setChanged(ProgramEvent.CODE_*, start, end, oldRef, newRef);
}
```

`start`/`end` 仍由壳按现网对象计算（不能从打包地址反推后当新事实；打包地址只用于解码校验），**派发参数与现网逐字段一致**是 O6 判据。

---

## §8 测试、证据与验收判据

### 8.1 Rust 单元测试（`cargo test --offline`）

1. `gn_event` 18/19/20 枚举 append：断言 1–17 数值不变、18/19/20 新增、`GN_ABI_VERSION` minor=3。
2. `GnCodeEventDetail` 布局：`size_of==48`、`align_of==8`、六字段偏移 `0/8/16/24/32/40`；`gn_event` 与 `GnMemEventDetail` 偏移回归断言不变。
3. 三个事实提交各一条：类型/顺序/参数/`visible`/`seq` 严格断言；多次提交 seq 连续；suppressed 期提交 visible=0 且 `gn_event_count(visible_only=1)` 不计、`gn_event_count(0)` 计。
4. detail 存活：poll 后 detail 仍在；`gn_event_clear` 后 `-5`；无详情的 1–10 型 `-5`；NULL/未对齐 `-4`。
5. 队列不丢：批量提交 > cap（如 200 条）循环 poll 取尽，seq 不重不漏；`suppressed_count` clear 后不复位。
6. 地址编码：合法 `(space<<48)|offset` 往返；space>15 或超 mask 时导出返回 `-4` 且队列无新增事件。

### 8.2 FFI 序列断言（Rust 测试树）

- 针对三个导出各写一条「提交→count→poll→detail」链，断言事件字段（kind/seq/visible/tableNum/key）与详情六字段逐项相等；模拟 gate open/close，断言 RESTORED 只追加一条、`visible` 快照不被后续 set_enabled 改写（DA174）。

### 8.3 Java 测试清单

每型一例 `ProgramChangeRecord` 全字段断言（type/start/end/old/new）：

| 型 | 用例 | 关键断言 |
|---|---|---|
| 18 `CODE_ADDED` | 指令块聚合 / 单指令 / 单数据各一 | 块例整块 1 条、`maxAddr` 修正；单条 newValue 身份 `assertSame(inst/data)`；`DataType.DEFAULT` 零事件 |
| 19 `CODE_REMOVED` | `clearComments` 命中/未命中各一 | 命中 1 条、未命中 0 条；`clearCodeUnits` 的 oldValue `assertSame(cu)`（删前引用），事件在 `cache.invalidate()` 之后同锁内 fire |
| 20 `CODE_REPLACED` | `replaceDataTypes` map 命中多行 | 每行 1 条 `(addr,addr)`；非命中行 0 条；顺序与记录迭代一致 |
| #18 gate | `setEventsEnabled(false)` 期间做 18–20 与 BYTES 写 | 监听器零产品事件；恢复后仅 1 条 RESTORED；suppressed 全量视图可读且 count 正确；BYTES 失效-only 后读取新字节不陈旧 |
| #16 残差 | 强制 `GN_EVENT_NO_KEY` BYTES 事件 | 不静默丢：全量失效发生且降级计数 +1；无产品事件 |
| 单消费者 | 统计 `pollEvents` 调用点（静态/测试钩子） | 产品树只有派发器一处 poll；`MemoryMapDB.dispatchNativeEvents` 委托后不再直接 poll |
| oracle 差分 | Java 引擎腿 vs native+薄壳腿逐条比 | `ProgramChangeRecord` 六字段序列逐条相等（含 RESTORED 位置）；不同则输出首个差异序号 |

### 8.4 证据与判据惯例

- 证据落盘：`docs/programdb/evidence/rust-core/e0/CONTRACT.md`（派发器/gate）、`.../e1/CONTRACT.md`（内核事件面）、`.../e2/CONTRACT.md`（壳接线）、`.../e3/CONTRACT.md`（汇总与 oracle），每单元记录红/绿日志路径与绿阶段 XML 四元组。**本文不写 CONTRACT.md**。
- Gradle 判据只取 `Ghidra/Framework/DB/build/test-results/test/TEST-*.xml` 与 `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-*.xml` 的 `tests/failures/errors/skipped` 四元组，**不取退出码**（参照 ls1 D1 CONTRACT `:4`）。
- 测试开关：`docs/programdb/tools/native-mem.init.gradle:36-40`（native buffer/managed/mem 打开），必要新开关在本片内命名但不改默认。
- 无 JVM 证据：Rust 自证（§8.1/8.2）不依赖 JVM；Java 对拍腿只用于 O6 差分，不作为内核事件产生的唯一证据。

---

## §9 风险与停车条件

| 风险 | 表现 | 处理/停车 |
|---|---|---|
| oldValue 身份错配 | 第 5 处 `assertSame` 失败；侧通道配错对象 | 侧通道用同锁同线程 LIFO 栈（配对顺序即派发顺序）；栈空/数量不符即停车，不允许降级为 `null`（DA180） |
| 地址超限/无地址 | 打包超 mask 或 `GN_EVENT_NO_KEY` | 提交前显式失败（`-4`），不得静默发无地址事件；18–20 出现地址缺失即停车，BYTES 走 §6.3 失效-only+降级计数 |
| 双发/漏发 | 同一操作两条 `CODE_*`，或改造后零事件 | 二选一开关强制（§4.2-4）；O6 差分首个差异必须为零，否则停车；单消费者静态检查 |
| RESTORED 双发 | 一次 `setEventsEnabled(true)` 监听器收到 2 条 | §6.2 去重规则；计数断言必须 1，否则停车 |
| 单消费者冲突 | 两处 poll 导致事件被一半消费 | 派发器唯一 poll；`MemoryMapDB` 委托后保留方法签名但无 poll；违反即停车 |
| 事务 abort 后事件仍可见 | 回滚后监听器看到已撤销的 `CODE_*` | 本片不撤事件（与 G6 现网一致）：abort 不 recall 事件；若 O4 “undo 可见效果”差分因事件失败，上报 lead 另立「事件与事务边界」单，不在本片修 |
| comments 耦合 | `clearComments` 条件布尔取错（未删也发） | 严格用 `deleteRecords` 返回值（`:2124-2128`）；注释文本差分留 Java（契约 §10.2 不变量 3） |
| LS-1 派发器改造回归 | 11–17 型 fire 行为漂移 | handler 逐分支搬移不改语义；LS-1 D1 单元 8 的 3 用例与 `NativeMemoryViewEventDetailTest` 必须全绿，红灯即停车 |
| ABI 版本共存 | 旧 DLL 与 bump 后 Java 不匹配 | 按 §3.5 显式拒绝或可选绑定；不得静默降级 |

---

## §10 前置顺序与开工条件

1. **E0 先行**（建议）：统一单消费者与 gate 分流是 #16 残差修复与 #17 接入的共同前置；若先做 E2，会在 `MemoryMapDB` 之外出现第二个 poll 消费者，违反 DA180 技术裁量。
2. **E1 可与 E0 并行开发**：纯 Rust 事件面/布局/导出自证不依赖 Java；但联调（E2）必须等 E0 + E1 均绿。
3. **与 #10/#16/#5 的先后**：
   - #16（`memoryChanged` 失效时机）：主链已通（lead 勘察），其残差修复**并入 E0**，不再单开机制；E0 的 BYTES 分流必须先绿，E2 才接 18–20。
   - #10（DataType 跨片删除/替换编排）：本片只提交「替换行」事实（`#6` 发点），**不绑定 #10 的编排与拒绝逻辑**；若 #10 正在改 `replaceDataTypes` 的控制流，E2 的第 6 处改造须等 #10 当前批次收口后再动，避免同文件冲突。
   - #5（cache 身份语义/CodeUnitCache）：本片仅同锁内保留 `cu` 引用，不改 cache 归属；若 #5 在此期间改变 `cu` 生命周期，需重验 §4.2-3 的 `assertSame`。
4. **前置必须清的项**：DA180 已入账（已满足）；契约 §10.2 订正注与目标规格 §9.2 回填（已满足）；ABI bump 裁决（§3.5 开放点 O-C）未出前 E1 不得定头文件版本常量；U7 D1 单元 8 基线全绿（开工前复核一次）。
5. **不需要的前置**：全量编排下沉 Rust、#9 地址键归属迁移、#15 cache 下沉——三者被 DA180 明确排除，不作为本片开工条件。

---

## §11 开放点（待 lead/owner 确认的少数项）

- **O-A（gate 薄镜像是否做）**：`ProgramDB.setEventsEnabled` 是否同步调 `view.eventsSetEnabled`？本设计默认「不做同步、只在分流层按 visible 处理」即可满足 #18；若 lead 要求镜像，按 §6.1 加薄调用，失败仅计数。
- **O-B（提交导出是否改为直接返回 seq）**：默认按裁决用 §3.3 的 `int32_t + int32_t *err`，seq 由提交后 `poll`/detail 取回；若 lead 希望省一次 FFI，可改为 `int64_t seq`（错误走负值）并同步 §3.3/§7.2，但需 owner 确认这不算重开裁决路线。
- **O-C（ABI minor bump）**：§3.5 取 `0x0001_0003`；若 owner 要求与 `0x0001_0002` DLL 共存，改为可选绑定+显式失败，不静默降级。
- **O-D（1–8 型行事件是否继续丢弃）**：E0 派发器对 G6 行事件维持现网「丢弃但计数」；若后续片要求派发到监听器，另立单，不在 #17 扩大范围。

---

## §12 附：依据与锚点速查

**决策/规格**
- `docs/programdb/decision-log-da120-152-slices.md:1760-1778`（DA174）
- `docs/programdb/decision-log-da153-slices.md:164-191`（DA180）
- `docs/programdb/rust-core-boundary-contract.md:360-404,421-479`（§10.2 订正/不变量/证据）
- `docs/programdb/design/t1-target-spec.md:212-219,252-285,345-352`（O6、§9.2）
- `docs/programdb/inventory/2026-12-14-ls2-listing.md:26-27,51`（#17/#18 回填）

**Java 现状**
- `ProgramEvent.java:25-42,157-164`；`ProgramChangeRecord.java:24-49`；`ProgramDB.java:72,604,1108-1131,2049-2163`
- `DomainObjectAdapter.java:51-57,320-348`
- `CodeManager.java:480-631,664-731,1894-1983,2112-2134,2211-2241,3075-3126,3385-3432`
- `MemoryMapDB.java:53-57,180-192,514-524,813-823,884-989,1345-1385,2367-2404`；`MemoryBlockDB.java:1182-1237`
- `NativeMemoryView.java:91-102,122-132,354-392,465-471,580-603,1582-1652,1663-1823,2285`

**Rust/头文件现状**
- `native/ghidra-native/src/lib.rs:43`（ABI 版本）
- `native/ghidra-native/src/db/events.rs:28-43,49-69,88-100,124-183,214-241`；`ffi_events.rs:23-24,30-199`
- `native/ghidra-native/src/db/bmgr.rs:2424-2448`（`record_event*`/gate 同步点）
- `native/ghidra-native/src/db/ffi_mem.rs:1000-1076`（BYTES 事件产生与 NO_KEY 场景）
- `native/ghidra-native/include/ghidra_native_db.h:1880-1982,2410-2439`（事件 ABI/详情）
