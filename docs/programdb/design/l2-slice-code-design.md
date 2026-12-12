# LS-code（`code` 片）切片设计

> **勘定注记（2026-12-12，LS-2 code 评审修复）**：本文是立项时设计稿；设计结论已被后续实现与
> owner 裁定取代的部分见本节总括，正文保留原始形态便于追溯证据链。M1/M2/M3 均已落地
> （DA105/DA119/DA120/DA124/DA125/DA126），终态口径以契约 `rust-core-boundary-contract.md` §10.2.1
> 与 `design/decision-log.md` 为准。逐项订正：§3.2 归属表第 4 行 `Prototypes`/`ContextTable`
> 已按 DA120 落地（同五表行编解码）；第 5 行 Lengths 已由 owner 移出本片（独立切片，不属 M2+）；
> 第 6 行 CommentHistory 已由 DA119 裁定出片至候选 LS-2b；第 12 行三路归并已按 DA123 C 路线、
> DA126 于 M3-6 落地；第 13 行 `gn_code_invalidate` 在库内无实现（DA124 已核实 0 命中），
> M3-7 失效入口留 Java；§3.4 已确立「.gbf 逐字节判据废弃、改语义视图等价」
> （`CodeManager`/`CodeUnitCache` 归 Java），§3.3 中 M2 行「.gbf 逐字节一致」以 §3.4 为准；
> §5.1 出现两处（:202 与 :244 DA111 停放注）系历史占位重复，停放口径已被 DA127 作废。
> mem Java 接线已随 DA137–DA139 合入主干（下文「尚未提交」表述以此为准）。

状态：**设计稿 → M1 已落地**。范围按 master `DA90`（2026-12-09）**收窄**：片内 = `Instructions` / `Data` / `Comments`
三主表（读写）+ `Prototypes` / `ContextTable`（**只读**解码依赖）；`Comment History` 出片为候选 `LS-2b`。
设计 → 实现对照见 `docs/programdb/plans/2026-12-07-ls2-code-m1.md`。日期：2026-12-07（收窄更新 2026-12-09）。worktree `d:\prog\github\ghidra-l2code`，分支 `l2/code`，基线 `master@459cd0dfc5`。
上游：`docs/programdb/design/l2-slice-code-survey.md`（摸底，代码为准；其中以「省多少秒」为目的的性能结论**不再作为立项依据**，只留作附录）、`l2-slice-memory.md` / `l2-slice-memory-design.md`（mem 模板）、`rust-core-boundary-contract.md`（D1–D4、O1–O5）、`STAGE-INDEX.md` §3–§4.1（LS 编号与 DA64/DA67）。

标注约定：`[事实]` = 代码/文档可核对；`[推断]` = 由事实推出的设计判断；`[未定]` = 需要用户或实现方拍板。

---

## 1. 本片的定位（先说清判据）

DA64 把 L2 从「语义层整体重写」收窄为「业务域纵向切片」：**一片 = 该域的表 + manager + 该域频繁调用的分析逻辑，整块搬走；Java 只留兼容壳**。因此立项/验收判据不是「省了多少秒」，而是三件事：

1. **这一片能不能整体搬走**：表、manager 逻辑、域内分析逻辑是否都在同一侧，还是被别域的对象模型钉死在 Java。
2. **Java 剩下什么**：必须保留的公开面 + 壳内允许的转发/校验/映射，能否列成可核查清单。
3. **等价性怎么证明**：不是耗时比，而是 O1–O5 的逐项内容等价（文件字节、返回与顺序、异常、undo 可见性、惰性 I/O 时机）。

本片编号对应 `STAGE-INDEX.md` §4.1 的 `LS-2`（`Listing` / `program.database.CodeManager`，当前「候选，未立项」）。本文只做边界与方案，不开工。

---

## 2. mem 模板：它到底搬了什么、留了什么

mem 是当前唯一的活样本：`l1/mem@543d9eea56`，M1（只读）已落 Rust 半侧，Java 接线尚未提交（`NativeMemoryView.java`、`NativeDll.java`、`NativeChainedBackend.java` 重构在工作区）。它的形态可直接复用到 code，但**有一处不能照搬**（见 §2.5）。

### 2.1 Rust 侧怎么组织

| 层 | mem 的落点 | 职责 | 对 code 的含义 |
|---|---|---|---|
| 纯逻辑模块 | `native/ghidra-native/src/db/mem.rs`（297 行） | 子块镜像 `BlockImage`、`resolve(offset,len) → Vec<Span>`、静默 clamp、`SubKind` 编解码 | code 的「记录投影 / 迭代 / 归并」应放在同形态的 `code.rs`（纯逻辑，可单测） |
| FFI 模块 | `native/ghidra-native/src/db/ffi_mem.rs`（1603 行） | `gn_mem_*` 导出、按 u64 管理器句柄建 `MemStore`、持有链引用、错误码命名空间、panic→`-101` | code 需要 `ffi_code.rs`：导出 `gn_code_*`、按同一句柄挂 code store |
| 注册 | `db/mod.rs` 加 `pub mod mem; pub mod ffi_mem;` | 唯一共享注册点 | code 同样只加两行；**与 mem 串行合入**（见 §5.3） |
| 依赖 | 复用 `db::chained`、`ffi_bmgr::with_bm`，不新增第三方、std-only | 边界在 `ChainedBuffer` 之上 | code 复用 `ffi_table` 的持久 B+ 树 / `DBRecordCodec` 等价体，不新增磁盘结构 |

关键设计（mem D1–D10）：Rust **不认识**「地址属于哪一块」，只接受 `(block_id, offset, len, out_ptr)`；块的查找留 Java。镜像由 Java 推下去（`attach`/`reload`），结构变化时**全量重建**而非增量（M1 的保守选择）；读写越界按 Java 的 `Math.min` 静默 clamp，不抛；`FileBytes` 子块不覆盖但**必须计数**（`gn_mem_file_bytes_hits`），否则「以为覆盖了」是必然。

### 2.2 Java 壳长什么样

- 入口仍是 `MemoryBlockDB`：地址→块查找、`Memory` 便利方法、锁、事件、`memoryChanged` 扇出**全部留 Java**（mem 设计 §2「非目标」、D10）。
- 新增 `db.NativeMemoryView`（FFM 客户端，**只转发**）：`attach/reload/detach/getInto/fileBytesHits/lastError`。它不持有镜像、不持有链、不缓存，逐字节决策全在内核。
- 开关在**调用方**：`ghidra.db.nativeMem.enabled`，默认 `false`；`NativeMemoryView` 自身无开关，关时根本不被触碰，Java 路径逐位不变。
- 错误码是**本模块自己的命名空间**（`0/-1/-2/-12/-13/-101`），与 crate 通用表冲突（`-1` 也是 `GN_E_IO`），所以 Java 侧**按入口翻译**，不能走通用 `gn_last_error` 映射。

### 2.3 两侧接口怎么定义

- 句柄：内核**完整 u64** 管理器句柄，不投影；两个 Java `ChainedBuffer` 可共享一个内核句柄（可重入）。
- 结构：`#[repr(C)] GnMemSub { kind:u8, pad:[u8;3], chain_id:i32, byte_len:i64, block_offset:i64 }`，24 B / 8 对齐；Java 侧逐字段按偏移写，避免布局漂移，测试断言算术。
- 生命周期：镜像键为 `(manager, block_id)`；`-1/-2/-12` 在第一个字节移动前判完，`-13` 可能写了前缀，Java 侧必须把 `dst` 视为未定义并自读。
- 错误契约：`invalid_argument→IllegalArgumentException`、`invalid_state→AssertException`、`io→IOException`、`closed→ClosedException`、`unsupported→IOException`（`rust-core-boundary-contract.md` §3.2）。

### 2.4 磁盘兼容与测试

- mem M1 **不改任何表**：镜像来自 Java 现有 `subBlocks`，磁盘布局零变化；M3 才接表所有权。
- 语料/差分：字节等价三级（按块 sha256、子块边界抽样、固定种子随机页）；M2 起双向（Java 写→Rust 读、Rust 写→Java 读）。
- 用例：`NativeMemoryViewTest.java`（356 行）钉 ABI 算术、clamp、跨子块、未初始化、拒绝语义；`mem.rs` 的 `#[cfg(test)]` 钉纯逻辑（含 gap/overlap/负数 offset 等）。
- 放行：`fallbackWarnings==0`；测试结论按 JUnit XML 四元组（`ignoreFailures=true` 让退出码不可信）。

### 2.5 不能照搬的一处

mem 的「manager 留 Java、只搬字节平面」是**因为 `Memory` 接口太大**（设计 §4 方案 C 被否）。code 不同：`CodeManager` 并没有一个像 `Memory` 那样必须整体保留的便利接口树，**code 的 manager 逻辑本身是可以部分下沉的**（记录访问、投影、迭代、写原语）。所以 code 片应比 mem 更彻底：mem 留 manager，code 要把 manager 的**存储支撑逻辑**搬走，只留语义编排（见 §3）。

---

## 3. code 片边界

### 3.1 现状事实（摘自摸底，代码为准）

- 无 `CodeManagerDB`；入口 `ListingDB`（`database/ListingDB.java:39`）→ `CodeManager`（`database/code/CodeManager.java:50`）。
- 表：`Instructions`（`Proto ID`int / `Flags`byte）、`Data`（`Data Type ID`long）、`Comments`（5×String）、`Prototypes`（`Bytes`binary / `Address`long / `InDelaySlot`bool）、`ContextTable`（`Register Context`string）、`Property Map - Lengths`（int）；另有 `CommentHistory`。
- 对象层：`CodeUnitDB` → `InstructionDB`/`DataDB`；`CodeUnitCache` 硬缓存 1000（`CodeManager.java:98`）；`CodeUnitFactory` 用主键取记录、解 `protoID/flags` 或 `datatypeID`、`addrMap.decodeAddress`（`:3340-3386`）。
- 原型：`PrototypeManager` 打开时把 `Prototypes` + `ContextTable` 全量载入 `protoArray`（`PrototypeManager.java:309-333`），之后按 ID 数组访问（`:300-305`）。
- 迭代：`AddressKeyRecordIterator` 包 `Table` 迭代器；`InstructionRecordIterator`/`DataRecordIterator` 每条记录经 `CodeUnitCache` 转对象；`CodeUnitRecordIterator` 把指令树、数据树、内存地址集三路归并（`CodeUnitRecordIterator.java:47-134`）。
- 缓存扇出：`MemoryMapDB` 写字节 → `program.getCodeManager().memoryChanged(addr,end)`（`mem/MemoryMapDB.java:471-483`）→ `cache.invalidate()`（`CodeManager.java:2875-2877`）。
- 事件/undo：`program.setChanged(ProgramEvent.CODE_ADDED/REMOVED/REPLACED, ...)` 等（`CodeManager.java:580/634/1896/2052/2164/3009/3129`；`InstructionDB.java:591/691/737`）。
- 存储已能 native：四张 long-key 表全部在 `NativeTableStorage` 白名单内；native 只在三开关 + native BufferMgr 下生效（`NativeTableStorage.java:100-104,451-453`）。code 不直接依赖 native 符号，经 `db.Table` 透明路由。

### 3.2 归属表（整块搬的实际切法）

「Rust」= 该逻辑的所有权与唯一真相在 Rust；「Java 壳」= 只转发/校验/映射/持有语义对象；「分阶段」= M1/M2/M3 逐期移，见 §3.3。

| # | 组件 | Rust | Java 壳 | 依据 / 备注 |
|---|---|---|---|---|
| 1 | `Instructions` 表 schema、行编解码、long 地址键 | ✅ | 只留 `Instruction` 公开对象 | 现有 native 表已能承载；M1 先做投影，M3 接行所有权 |
| 2 | `Data` 表 schema、行编解码 | ✅ | 解析 `datatypeID→DataType` | DataType 属 data 域，不能进 code 片 |
| 3 | `Comments` 表（5 列） | ✅ | 转发 `get/setComment`，发事件 | 纯字符串，无跨域对象 |
| 4 | `Prototypes` / `ContextTable` | ✅ 存储与 `protoID→(bytes,address,inDelaySlot)` 查 | `InstructionPrototype` 构造与缓存、`ProgramContext` 解析 | `InstructionPrototype` 是 `model.lang` 对象，绑定 Sleigh/语言 |
| 5 | `Property Map - Lengths` | 分阶段（M2+） | M1 仍走 `IntPropertyMapDB` | 通用属性表，与其它域共享表名/编码；单独迁会制造第二真相 |
| 6 | `CommentHistory` | 分阶段（建议留 Java） | undo 历史 | 契约：undo/changeSet 留 Java（`semantic-boundary.md:39`） |
| 7 | `CodeManager` 适配器与 CRUD 编排 | 部分 | 部分 | 见下 8–13 与 §3.4 |
| 8 | 地址→long 键映射 | ✅（`AddressMapDB`，UC-C1 二阶段） | 只传 long | 与 mem 共享；code 硬约束「地址键固定 long」（摸底 §5.5-6） |
| 9 | 记录解码 `DBRecordCodec.decode` | ✅ 投影为原语元组 | 不再造 `DBRecord`（native 路径） | M1 的「只读投影游标」 |
| 10 | 对象构造与 `CodeUnitCache` | ❌ | ✅ | `InstructionDB`/`DataDB` 是公开值对象，`DbObject` 带 modification count/锁 |
| 11 | 指令/数据迭代 | ✅ 提供记录投影迭代 | ✅ 包成 `Iterator<Instruction/Data>`，造对象、走缓存 | 迭代顺序是 O2 |
| 12 | 三路归并 `CodeUnitRecordIterator` | ❌（M1/M2）/ [未定]（M3） | ✅ | 需要 mem 的地址集；见 §7.2 循环依赖 |
| 13 | `memoryChanged` 缓存失效 | 提供 `gn_code_invalidate(range)` | ✅ 回调入口与锁 | 禁止 Rust→Java 重入；mem 不用改 |
| 14 | 事件 / undo / `ProgramChangeSet` | ❌ | ✅ | 契约硬约束（`semantic-boundary.md:39/64`） |
| 15 | 跨域对象解析（DataType/Symbol/Reference/Equate） | ❌ | ✅ | Rust 只回原始 ID；跨域决策留壳 |
| 16 | 锁（`Lock` 读写锁） | 可用内核 per-handle 守卫 | ✅ 对外锁语义 | 契约 §3.1；`Lock` 本身是 JDK 包装 |

结论（`[推断]`）：code 片的「整块搬」= **表 + 记录投影/迭代/写原语 + 地址键**整块进 Rust；**对象模型、语义编排、事件/undo、跨域解析、三路归并**留 Java 壳。这不是「搬一半」，而是按契约 §2 的归属规则切：取决于「文件里长什么样/顺序/版本/错误分类」的进 Rust，取决于「Java 调用方看到什么形状」的留壳。

### 3.3 分期（对齐 mem 的 M1/M2/M3）

| 期 | 内容 | 放行条件 |
|---|---|---|
| **code-M1（只读）** | `gn_code_*` 只读投影：按地址范围/全量返回 `(key, kind, protoID\|datatypeID, flags)` 原语元组；单点 `getRecordAt/Before/After`；迭代；`protoID→prototype 行` 查；Java 壳包对象/缓存 | 内容等价（§6.3）全绿；Java 侧 code 表 `Table` 调用计数为 0（native 期）；未迁移项（Comments/Lengths/归并）有覆盖率计数器且解释；`:DB:test`/`:Base:test` 按 JUnit XML 全绿；`fallbackWarnings==0` |
| **code-M2（写）** | 建/删指令与数据、setComment、length 属性的写入原语进 Rust，仍在同一 `DBHandle` 事务内；事务/事件/undo 仍 Java；`memoryChanged` 走 `gn_code_invalidate` | 双向等价（Java 写→Rust 读、Rust 写→Java 读）；操作序列含中间 checkpoint/undo 的 `.gbf` 逐字节一致；异常分类用例通过（**两处已推翻，见 §3.4**） |
| **code-M3（表所有权）** | 四/五张表的行编解码、地址键编码、`Prototypes`/`ContextTable` 行所有权归内核；`Lengths`/`CommentHistory` 视共享属性表方案再定 | M2 全绿 + 旧工程打开/保存/重开一致 + 交叉打开矩阵全绿 + 契约 L2 条款已补 |

**片不算完成直到 code-M3**（沿用 DA67 对 LS 片的裁定）。

> **2026-12-11 进展**：`Instructions`/`Data`/`Comments` 三主表的行编解码已归内核（DA119，
> 开关 `ghidra.db.nativeCodeRowCodec.enabled`，默认关），写仍只有 `gn_table_put`；
> `Prototypes`/`ContextTable` 行编解码也已归内核（DA120，ABI 30 → 34 导出），键分配按裁定留
> `Table.getKey()`（maxKey + 1），只加用例与门禁。地址键编码（M3-5）已由 DA123 裁决**取消出片**
> （选项 B）：键算术留 Java、契约 §10.1-4 不修订。M3-6 已按 DA123 的 C 路线完成（DA125 投影 +
> DA126 归并消费：三路起始行内核合并、地址行走留 Java，反向/多区间整条回退旧合并）；
> M3-7 按 DA124 收口为「回调入口留 Java」。M3-10 交叉打开矩阵与旧工程开/存/重开已完成
> （DA121，DA126 复跑仍 PASS），M3-11 契约条款已补（DA120）。M3 的 14 条已全部收口，
> code 片按 DA123 修订后范围完成（DA126，限制登记见该条 §三）。
> **owner 裁决（2026-12-11）**：M3-9（`CommentHistory`）**本片不做**——它与事务、edit 日志共享同一份
> 真相，迁出会产生第二真相；M3-8（`Property Map - Lengths`）**移出本片范围**，降级为独立切片
> （多消费者共享属性表），不计入 M3 未完成项。

### 3.4 M2 的裁定：写路径早已在 `Table`，本片不新增第二写路径

`§3.3` 的 M2 行是本片 2026-12-08 的设计意图，其中两处放行条件在 2026-12-10 被实测推翻。此处记裁定与依据，
供后来者不必重走。

**一、M2 的真实形态：不是「把写原语搬进 Rust」，而是「证明既有写路由已经够用」。**

`Table.putRecord`（`Ghidra/Framework/DB/src/main/java/db/Table.java:1292-1310`）在 `003895bcc9`
（2026-11-29，master 祖先）起就把写分派到 `putNativeRecord`（`:1322`）→ `NativeTableStorage.put` →
`gn_table_put`；`deleteRecord`（`:1460`）同样分派到 `deleteNativeRecord`（`:1521`）→ `gn_table_delete`。
行体由 Java 侧 `DBRecordCodec.encode` 编好后作为不透明字节传入，**内核从不解释行体**
（`ffi_table.rs` 的 `gn_table_put` 只校验长度/空指针后转 `table::put_body`）。
`rootBufferId` / `recordCount` / `maximumKey` 的账目也由 `putNativeRecord` 在 `:1344-1355` 维护。

因此 M2 原计划的六个 `gn_code_*_put/delete` 导出 + 三个 `encode_*` 行编码器（`40d3a71fe0`、`aa077b36d6`）
是在规划**第二条并行写路径**。照做会造出 §4.3 明令禁止的「native 开启时壳里仍有第二份存储语义」，
且 adapter 侧写完不更新 `Table` 的那三笔账目，Java 侧立即失真。两笔已于 `f3dd33ce96` 整笔回退。

**二、`.gbf` 逐字节一致不可作判据。** DA27 §4 已永久废弃该口径（同一 `db.1.gbf`，纯 Java 两次运行差
27,387 B，首差偏移 8 的 `fileId`；Java vs native 差 19,302 B）。M2 的判据改为**语义视图等价**：
`Instructions` = `(地址, 助记符, 长度, 字节)`、`Data` = `(地址, **类型名**, 长度, 字节)`、`Comments` = 原始行全列。
前两者不比原始键，因 `Proto ID` / `Data Type ID` 是引用键，引擎选择会置换键号（DA86 / DA88）。

**三、判据必须带路径证据。** 「两腿摘要相同」不足以证明任何事——若两腿都静默走了 Java，摘要当然相同。
`CodeManager` 的 `getJavaPointReads` / `getNativePointReads` 计数（`CodeManager.java:2899,2921`）是
必需的第二半：M2 的实测结果为 OFF 腿 `javaPoints=116,957 / nativePoints=0`，ON 腿
`javaPoints=0 / nativePoints=136,203`。凡缺这一行的「等价」结论一律不采信。

**四、静态门禁钉住方向。** `tools/verify-code-m1.ps1` 的四项（`table-put-routes-to-native`、
`table-delete-routes-to-native`、`code-no-write-exports`、`native-adapter-no-write-api`）
从两个方向把上述裁定钉成可执行检查：路由必须仍在，第二写路径不得再现。四项均已用变异体做过红测。

---

## 4. Java 壳的形态与可核查判据

### 4.1 必须保留的公开面

- `Listing` 接口、`ListingDB`（包内）、`Program.getListing()` 语义。
- `CodeManager` 的公开方法与 `ProgramDBModule` 职责（`CodeManager.java:50` 起）；`ProgramDB` 通过它取 code 服务。
- `Instruction`/`Data`/`CodeUnit`/`InstructionIterator`/`DataIterator`/`CodeUnitIterator` 与既有异常（`CodeUnitInsertionException`、`VersionException`、`IOException`）。
- `PrototypeManager` 的包内契约（`getPrototype(int)` 等）与 `InstructionPrototype` 对象。
- 事件/undo 可观察行为：`ProgramEvent.CODE_*`、`CommentChangeRecord`、`ProgramChangeSet`。
- `memoryChanged(Address,Address)` 作为 mem→code 的唯一回调入口（`CodeManager.java:2875`）。

### 4.2 壳内允许留什么

1. **转发**：每个公开方法一次或有限次调用 `NativeCodeView`，不做逐记录 Java 循环。
2. **参数校验**：在跨界前判空/判范围，失败抛既有 Java 异常；校验不得复制 Rust 的语义分支（如 clamp/排序）。
3. **状态映射**：`L0 错误码 → Java 异常`（契约 §3.2，逐入口翻译）；记录投影元组 → `InstructionDB`/`DataDB`；`datatypeID → DataType`；`protoID → InstructionPrototype`。
4. **语义对象与缓存**：`CodeUnitCache`、`InstructionDB`、`DataDB`、`InstructionPrototype`、`DataType` 的持有与刷新（`DbObject` modification count）。
5. **并发与事件**：`Lock`、事务边界、`program.setChanged`、undo/changeSet、`memoryChanged` 扇出。

### 4.3 什么算「业务逻辑残留」（必须清掉）

- native 开启时，壳里仍存在**第二份存储语义**：自走 `RecordIterator`/`Table` 解码、自己算地址键、自己 clamp/排序/合并 code unit。
- native 开启时，code 表仍有 Java `Table` 访问（应由 Rust 记录计数证明为 0）。
- 壳内缓存页/记录/游标（违反契约 §2.1 第 3 条与 D2「无混合模式」）。
- 壳内对记录字节布局做假设（除声明的投影结构外）。
- 按方法/按记录**静默回退** Java（契约：整表选后端，失败直接抛）。
- 以「兼容」为名在壳里复制 Rust 已实现的行为（契约 §8）。

### 4.4 可核查判据（每条都要能变成命令/用例）

1. **覆盖率反证**：native 期对 code 四表统计 `javaTableCalls`，要求 `== 0`；对未迁移部分（`Lengths`/`Comments`/归并/`CommentHistory`）设 `unmigrated*Hits` 计数器，放行条件 `== 0`（notepad++ 语料）或已知且文档化（类比 mem D4 的 `fileBytesHits`）。
2. **静态检查**：`database/code` 包内对 `db.Table`/`RecordIterator`/`DBRecord` 的直接使用只允许出现在唯一投影适配器；`git diff` 禁止新增第二处。
3. **契约测试**：§6 的 O1–O5 用例先红后绿；错误分类对照表是可执行用例（契约 §6-4）。
4. **语义 diff 规则**：diff 中无 L1 语义新增（契约 §2.1-1、§7-2）。
5. **回退可测**：`ghidra.db.nativeCode.enabled=false` 时行为与基线逐字节相同；一分钟内可回退（类比 mem D7）。
6. **门禁**：既有 G6 回归护栏继续跑，但**不作为本片收益判据**；本片判据是内容等价。

---

## 5. 依赖顺序、前置与共享冲突

### 5.1 片间顺序

1. **LS-1 `mem` 先行**：它是地址空间地基，且现在正在做。code 的三路归并/`memoryChanged` 与 mem 直接相交，必须等 mem 的 M1/M2 形态稳定（尤其是写路径事件时机）。
2. **UC-C1 `AddressMapDB`/索引页**：code 的 long 键映射依赖它。契约 D4 已定 `ChainedBuffer` 先行、`AddressMapDB` 二阶段；code 的 M1 可在 Java `AddressMap` 之上先做（只传 long），M3 前必须切到 Rust 地址映射。
3. **UC-C2 字段键表 / UC-C3 checkpoint·undo / UC-C4 恢复**：code 的 M2/M3 写路径与 undo 语义依赖 C3，恢复依赖 C4；没有这些就不做 code-M3。
4. **LS-2 `code` 片**：在 LS-1 之后、与 `LS-3 SymbolTable` 并行或串行均可；`STAGE-INDEX.md` §4 第 3 行把它排后，理由是重依赖 + 竞态，这个理由仍然成立，故本片只做设计、不开工。
5. 其它 `program/database` 域（data types / functions / references / symbols）不先做，但它们的对象解析是 code 壳的跨域依赖（§7.1）。

### 5.2 硬前置清单（code 片开工前）

- [ ] mem M1 形态冻结（镜像/错误码/覆盖率计数器成为模板）。
- [ ] `AddressMapDB` 的 Rust 化（UC-C1）或在壳内明确「只传 long 键」的过渡约定。
- [ ] UC-C3/C4 可用（M2/M3 前）。
- [ ] 契约补 L2 条款（`STAGE-INDEX.md` §5① 明确 L2 条款尚未写入本契约）。
- [ ] 与 mem/L1 owner 约定 `db/mod.rs`、C ABI 头、`Table`/`TableStorage` 的编辑窗口。
- [ ] 代码行快照导出器（§6.3）与交叉打开脚本。

### 5.3 与 mem 的共享冲突点及处理

| 共享点 | 冲突形态 | 处理 |
|---|---|---|
| `native/.../src/db/mod.rs` | 双方都加 `pub mod` | **一次只允许一方编辑**，另一方合入后 rebase（摸底 §3.2）；建议改成集中注册（§5.4） |
| C ABI 头 `include/ghidra_native_db.h` | 新增 `gn_code_*` 声明 | 与 `gn_mem_*` 同文件；按片追加、命名空间隔离；编辑窗口串行 |
| `db/Table.java` / `TableStorage.java` / `DBRecordCodec.java` | code 若需要「记录投影」会触碰；mem M2/M3 也可能碰 | **优先新增独立 `CodeStorage`/`NativeCodeView`，不改公共 Table 面**；确需改则先与 mem M2/M3 + L1 owner 对齐 |
| `memoryChanged` 回调 | mem 写→code 缓存失效；code 若下沉失效会形成回调链 | mem 不改；code 壳保留 `memoryChanged` 入口并调 `gn_code_invalidate`；**禁止 Rust→Java 重入** |
| 同一 `.gbf` 源文件的 native 句柄 | 第二个 native 句柄会让表回退 Java | 并行进程不写同一工程；code 复用同一 native BufferMgr 周期 |
| `docs/programdb/STAGE-INDEX.md` / `decision-log.md` | 双方都加 LS 行/DA | 新增文件可并行；改同一索引串行 |
| `db/mod.rs` 之外的 Rust 依赖 | mem 持有链引用（`chained_ref`），code 用表游标 | 各自独立 store，键为同一 u64 句柄；互不进入对方模块 |

### 5.4 是否需要两片共用的边界层（结论：需要）

`[推断]` 两片都在 `db` 包里重复做同一件事：定位 DLL、校验 build-id/ABI、`Arena` 生命周期、`MethodHandle` 绑定、`gn_last_error` 读取、错误码翻译。mem 已把其中一部分抽成 `NativeDll`（`l1/mem` 工作区新增，`NativeChainedBackend` 已改用）。建议在 code 开工前把这一层固化为共享基座：

- `db.NativeDll`（已存在，未提交）：定位 + build-id + ABI + 绑定。
- 每片一个 `Native*View`（mem 已有 `NativeMemoryView`；code 新增 `NativeCodeView`），只转发、无语义、无开关。
- 错误码：**按入口翻译**，不共用通用映射（mem 的 `-1/-2/-12` 冲突教训）。
- 磁盘/事务：共用同一 `BufferMgr` 与表引擎，不新增第二套日志。

这层不改变契约，只是避免第二份 FFM 样板与第二套错误映射。

---

### 5.1 `code-M2` 停放（2026-12-11，`DA111`）

- **裁定**：`code-M2`（写路径下沉）**停放**，不建内核导出。
- **依据**：本文件 §3.3 已写明 `code-M2` 依赖 `UC-C2`/`UC-C3`/`UC-C4`（写要 undo 语义），三者未就绪；
  并且写路径目前无流量证据（`DA109` 的探针口径：`LS-4` 上一个导入只落 1 行、删除零调用）。
- **不变量**：`M1` 只读路径的结论不受影响（`DA90` 立项范围内已完成）。
- **复查**：阶段 B 门槛清单撰写时，与 `UC-C2/C3/C4` 的就绪状态一并复核。

## 6. 磁盘兼容与等价性验证

### 6.1 格式不变承诺（硬约束）

- 表名、列序、schema 版本、键编码**零变化**；不新增统一 code-unit 表/索引（摸底 §5.4）。
- 所有写进入同一 `BufferMgr` 的 checkpoint/undo，不新增第二套日志（摸底 §5.5-2）。
- 整表选后端；native 选中后失败直接抛，不按方法/记录回退（摸底 §5.5-3）。

### 6.2 交叉打开矩阵

| 写入方 | 读取方 | 阶段 | 判据 |
|---|---|---|---|
| Java | Java | 基线 | 现状 |
| Java | Rust | M1 | 行内容/顺序一致 |
| Rust | Java | M2 | 行内容/顺序一致 |
| Rust | Rust | M2 | 行内容/顺序一致 |
| 旧工程（Java 产出） | Rust | M3 | 打开/保存/重开一致 |
| Rust 产出 | 旧版 Java | M3 | 打开/保存/重开一致 |

### 6.3 内容等价判据（code 专用快照）

现成的 `compare-db.ps1` 是**功能级导出比较**（8 段：functions/instructions/references/…，`RESULT: PASS`/`SECTIONS: 8/8`），适合做「整体没坏」的外层护栏，但定位不到表行。code 片需要补一个**行级快照**（类比 mem 的三表快照）：

- 按表导出：`Instructions`/`Data`/`Comments`/`Prototypes`/`ContextTable`/`Lengths` 的**键 + 全列值**，按键排序；链/二进制列导出 sha256。
- 逐条比较（不是只看总数）：键序列、每列值、迭代顺序（O2）。
- 覆盖：至少两个大语料（notepad++ 全分析 + 一个 64 位语料），外加 WinHelloCPP 小语料做快速回归。
- M2 起加**双向**：Java 写→Rust 读、Rust 写→Java 读，逐条一致。

### 6.4 O1–O5 在本片的落点

| 项 | 判据 | 本片落点 |
|---|---|---|
| O1 文件字节 | 同操作序列（含 checkpoint/undo）产出 `.gbf`/`.prp` 逐字节相同 | M2/M3；行级快照 + 全目录 sha256 兜底 |
| O2 返回与顺序 | 记录/键/迭代顺序逐条相同 | M1 起；行快照 + 迭代器顺序用例 |
| O3 异常类型与时机 | 同非法输入同一步同类异常 | M1 起；错误码对照表可执行 |
| O4 undo/checkpoint 可见性 | 边界、可见结果、`isChanged/hasUndo` 相同 | M2/M3；`ProgramChangeSet` 用例 |
| O5 惰性 I/O 时机 | 何时读/写相同 | M1 起；探针计数（读触发点） |

### 6.5 测试入口

- code 域主用例在 Features/Base：`:Base:test --tests ghidra.program.database.code.CodeManagerTest`、`CodeManager64Test`、`ListingTest`。
- 存储投影/差分：`:DB:test`（新用例）。
- 结论按 JUnit XML 的 `tests/failures/errors/skipped` 聚合（`ignoreFailures=true` 使退出码不可信）。
- 行快照比较器放 `docs/programdb/tools/`，产物落 `docs/programdb/evidence/l2-code/<stage>/`。

---

## 7. 风险与不可行点

### 7.1 跨域逻辑（必须由 Java 壳裁决，不能进 Rust）

- **`DataType`**：`DataDB` 只存 `datatypeID`，解析成 `DataType` 属 data 域（`CodeManager.java:3380-3386`）。
- **`InstructionPrototype`**：`PrototypeManager` 用语言 + `ProgramContext` 构造；Sleigh/语言对象在 `model.lang`（`PrototypeManager.java:309-333`）。
- **`SymbolManager`/`ReferenceManager`/`EquateTable`**：`CodeManager` 直接持有并在建/删/刷新指令时调用（字段 `symbolTable`/`refManager`/`equateTable`）。
- **属性表 `Lengths`**：与其它域共享 `PropertyMapManager` 语义与表编码。
- **undo/事件**：`ProgramChangeSet`、`ProgramEvent`、批量禁事件（`ProgramDB.java:2054-2162`）。
- **三路归并**：需要 mem 的内存地址集（`listing.getCodeUnits` 传 `program.getMemory()`）。

### 7.2 循环依赖（真正的硬点）

`mem` 写字节 → `code.memoryChanged`（mem→code）；`code` 三路归并 → `mem` 地址集（code→mem）。若把归并下沉，会形成**两域互相调用**。处理：

- M1/M2 **归并留在 Java 壳**，Rust 只提供指令/数据两类投影迭代；Java 用现有 `Memory` 地址集做归并。
- M3 若要下沉归并，必须先定义「mem 地址集投影」由谁提供（Rust 侧统一地址空间视图），并禁止任何方向的重入回调；否则不做。
- `memoryChanged` 永远 Java→Rust 单向（mem 调 code 壳，壳调 `gn_code_invalidate`）。

### 7.3 必须阶段性留在 Java 的清单

- `InstructionDB`/`DataDB`/`InstructionPrototype`/`DataType` 对象与 `CodeUnitCache`。
- 事件/undo/changeSet/锁/`memoryChanged` 回调。
- 跨域解析（§7.1）。
- 三路归并（M1/M2）。
- `Lengths`/`CommentHistory`（至少 M1/M2；M3 视共享属性表方案）。
- `Program`/`Listing` 契约面（`semantic-boundary.md` §5：语义层整体重写不可行）。

### 7.4 其它风险

1. **「整块搬」名不副实**：若对象/跨域留在 Java，code 片完成时 Rust 只占存储核心。缓解：§3.2 的归属表就是「整块」的定义，验收按表逐项核；不允许用「manager 已下沉」这种模糊说法。
2. **`Lengths` 是共享属性表**：单独迁会产生第二真相；建议 M3 与属性表整体方案一起做，或明确排除并计数。
3. **归并双域耦合**（§7.2）：不解决就不做 M3 归并。
4. **竞态**：`DecompilerSwitchAnalyzer` 竞态（`l2-planning-assessment.md:242-252`）作用在指令流水线上；本片不碰反编译/分析流水线，只做 Listing/CodeManager 存储逻辑，降低风险。
5. **错误码命名空间冲突**：mem 已踩过（`-1/-2/-12`）；code 的 `gn_code_*` 必须自成一族并按入口翻译。
6. **并行工程冲突**：`db/mod.rs`、C ABI 头、`Table/TableStorage` 是三方共享面；必须串行合入 + rebase（§5.3）。
7. **单 handle/Java BufferMgr/远程源**：打开已有工程与远程源仍是 Java 路径（DA32/DA51），双路径会长期存在；等价性必须在两种路径下都测。
8. **性能不再是立项依据**：本片不以秒数验收；若将来要谈收益，须另行按 `GR-C1/GR-C3/GR-C7` 治理（`STAGE-INDEX.md` §4 注）。

---

## 8. 结论摘要（供汇报）

1. **mem 模板要点**：纯逻辑模块（`mem.rs`）+ FFI 模块（`ffi_mem.rs`）+ 共享 `db/mod.rs` 注册；Java 侧一个只转发的 `NativeMemoryView`，开关在调用方；镜像由 Java 推、Rust 解析；静默 clamp；`FileBytes` 不覆盖但计数；错误码按入口翻译；M1/M2/M3 分期，磁盘零变化。
2. **code 切片边界**：Rust = 五处存储（`Instructions`/`Data`/`Comments`/`Prototypes`/`ContextTable`，`Lengths` 分阶段）+ 记录投影/迭代/写原语 + long 地址键；Java 壳 = `Listing`/`CodeManager` 公开面 + `InstructionDB`/`DataDB`/`InstructionPrototype`/`DataType` 对象与缓存 + 事件/undo/锁 + 跨域解析 + 三路归并（M1/M2）。§3.2 是逐项表。
3. **Java 壳判据**：必须保留清单（§4.1）、允许转发/校验/映射（§4.2）、禁止业务残留（§4.3）、可核查判据（§4.4：Java code 表调用 0、未迁移计数、静态检查、O1–O5 先红后绿、无 L1 语义新增、一分钟回退）。
4. **依赖顺序**：LS-1 mem → UC-C1 AddressMap → code-M1 → UC-C3/C4 → code-M2/M3；code 排在 mem 之后，`LS-3` 可并行。
5. **共享冲突处理**：`db/mod.rs` 串行 + 集中注册；C ABI 头按片追加、命名空间隔离；`Table/TableStorage/DBRecordCodec` 优先不改，确需改先对齐；`memoryChanged` 保持 Java→Rust 单向；需要共享 FFM/错误码边界层（§5.4）。
6. **磁盘兼容/等价性**：格式零变化；交叉打开矩阵（§6.2）；code 行级快照 + `compare-db.ps1` 外层护栏（§6.3）；O1–O5 落点（§6.4）。
7. **主要风险**：跨域对象模型与事件/undo 必须留 Java；三路归并与 mem 形成潜在循环依赖；`Lengths` 共享属性表；错误码命名空间；并行合入冲突；「整块搬」的表述必须按归属表收敛（§7）。
