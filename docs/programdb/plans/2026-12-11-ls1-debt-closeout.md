# `LS-1`（mem 分片）债务收口计划

- 日期：2026-12-11
- 依据：`docs/programdb/design/l2-slice-memory-design.md` §11.10 债务表（六行，其中「一次性证据」已由 `dbdump --verify` 工具化，`DA83`）
- 目标（用户 2026-12-11）：「完成 mem 分片的全部任务」——把 §11.10 里明确记债的条目逐条做完，而不是继续记债
- 分支：`l2/mem`（工作树 `D:\prog\github\ghidra-l2mem`）；`master`、`l2/code` 不动
- 纪律：每一笔都要有**可复跑的证据**（差分 trace / 文件字节 / 无 JVM 比对），台账三处齐（片设计 + `decision-log.md` + `STAGE-INDEX.md`），单笔提交

## 0. 顺序与理由

顺序不是按债务表行号，而是按**依赖**：

| 序 | 任务 | 为什么排在这里 |
|---|---|---|
| T1 | `gn_mem_put_into`（块级批量写） | 自足、最小，且给后续动结构之前先拿到「写字节」的原语；先做它能把 `MemoryBlockDB` 的写路径量清楚 |
| T2 | `modCount` 回灌 | 一旦内核**直接写表**（T3/T4），Java 侧缓存（`MemoryMapDB.blocks`/`nameBlockMap`）就会失同步。它必须在「第二写者」出现之前落地，所以排在表所有权之前 |
| T3 | 字段键表归内核（`key_type != 3`） | 「全库归 Rust」的最后一类结构缺口：`check_key_type` 只放行 `3`（`native/ghidra-native/src/db/table.rs`），Java 侧 `DBRecordCodec.isSupported` 又要 `schema.useLongKeyNodes()` |
| T4 | `rebuild` 归内核 | 依赖 T3：重建要对**所有**表做全表扫描 + 索引重建，字段键表还是 Java 时做不完整 |
| T5 | 增量镜像（`D13`） | 最大的一笔：结构操作（`split`/`setLength`/`attach`）后的增量对账。T1 的批量写在它里面有真实消费者 |

**停车条件（任一条成立就停笔、记 DA、报数）**：
1. 实测表明该能力在当前负载上 0 调用且无第二消费者（沿用 `DA109` 的判据）；
2. 改动会跨越「壳拥有语义」的边界（契约 §2）；
3. 需要改 `master`/`l2/code` 才能验证。

## 1. T1 `gn_mem_put_into`

**现状**：`include/ghidra_native_db.h:729-754` 只有 `gn_mem_attach` / `gn_mem_reload` / `gn_mem_detach` / `gn_mem_get_into` / `gn_mem_file_bytes_hits`；写入只走 `ChainedBuffer` 链级原语。`MemoryBlockDB.putByte`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java:428`）尚无内核路径。

**第一步（量测，不改代码）**：在 npp 导入 + 打开上挂探针，量 `putByte`/`putBytes` 的调用次数与字节数，判定 T1 是否有真实消费者。若仍为 0，则按停车条件 1 记 DA，并把 T1 降级为「有消费者时再做」，直接进 T2。

**可行性勘察（2026-12-11 已完成）**：
- 内核已有链级写原语：`native/ghidra-native/src/db/chained.rs:611 pub fn put(&mut self, mgr: &mut Bm, offset: i32, data: &[u8]) -> Result<(), BmError>`（另有 `:546 put_byte`），会为跨过的惰性数据节点分配并清零。
- 镜像已有地址解算：`native/ghidra-native/src/db/mem.rs:204 pub fn resolve(&self, offset: i64, len: i64) -> Result<Vec<Span>, String>` 返回逐 span 的 `(kind, chain_id, 偏移, 长度)`，与 `gn_mem_get_into` 同源。
- 因此 `gn_mem_put_into` 的实现就是把 `resolve` 的结果逐个 span 交给 `chained::put`：`GN_MEM_KIND_BUFFER` 直接写该链；`GN_MEM_KIND_FILE_BYTES` 写到层链的 `base + 偏移`；其余 kind（BIT_MAPPED/BYTE_MAPPED，`gn_mem_get_into` 从不服务）按 `GN_E_ILLEGAL_ARG` 拒绝。
- Java 侧今天的写路径是「`gn_bmgr_pin_buffer` 取指针 → 写字节 → `gn_bmgr_unpin_buffer(dirty=1)`」（见 `ffi_bmgr.rs` 的 pin/unpin 导出），即字节写已经绕开链解析；`gn_mem_put_into` 的价值只在「块级一次调用」这一层。

**若继续**：ABI `gn_mem_put_into(bm, block_id, offset, src, len)`，语义与 `gn_mem_get_into` 对偶；越界/只读块按 `GN_E_*` 拒绝；Java 侧在 `MemoryBlockDB` 的写入点接上，开关沿用 `ghidra.db.nativeMem.enabled`。

**判据**：写后 `gn_mem_get_into` 读回逐字节一致；Java 侧对照读回一致；差分 dump 与 Java 写入路径同字节。

**落地（2026-12-11，DA113）**：`gn_mem_put_into` 已在 `native/ghidra-native/src/db/ffi_mem.rs` 实现并在
`include/ghidra_native_db.h` 声明。`plan_read` 拆出共用核心 `plan_spans(…, count_file_bytes: bool)`：读路径
保留 `file_bytes_hits` 记账，写路径不记；`plan_write` 额外拒绝 `Uninitialized` span（给块建链是结构性改动）。
写入逐 span 交给 `chained::put`，`FileBytes` 段写到 `chain_base + 偏移`；越界静默截断（Java `Math.min` 口径）。
4 组单测覆盖跨 span 写、`FileBytes` 重定位、拒绝未初始化、参数拒绝与零长合法；门禁 209=209。
**未做**：Java 侧接线（`MemoryBlockDB` 仍是 pin → 写字节 → unpin），因为块级 ABI 今天在任何 Java 路径上
都没有调用点，真正的消费者是 T5 的批量对账——接线与 T5 一起做，见 DA113。

## 2. T2 `modCount` 回灌

**现状**：Java 写表时 `db.Table` 自己维护 `modCount`；内核直写表不会碰它，`MemoryMapDB` 的 `blocks`/`nameBlockMap` 缓存会读到旧值。

**第一步（量测）**：定位 `MemoryMapDB` 的缓存失效点与 `modCount` 的读取者（§11.7 审计说所有写都经 `db.Table`），列出「内核写表后必须同步的最小集合」。

**做法（待量测后定形）**：优先走「内核写完回调 Java 一次」而不是「Java 轮询」——`gn_table_*` 写路径成功后置一个 dirty 计数，Java 适配器在事务边界（或每次操作后）比对并刷新缓存；不引入 Java 轮询线程。

**判据**：内核写表后，Java 侧 `getBlock`/`getBlocks` 立即读到新值；`nameBlockMap` 不会返回已删块。

**勘察（2026-12-11）：谁在读 `modCount`**

- `DBHandle.getModCount()`（`Ghidra/Framework/DB/src/main/java/db/DBHandle.java:577-581`）不自己计数，
  直接转 `bufferMgr.getModCount()`；`hasChangedSince()`（`:792`）用 `cachedChangedState || txStartingModCount != getModCount()` 判定，
  并在事务开始时把 `txStartingModCount` 钉住（`:489`）。也就是说**句柄级的变更检测已经由缓冲管理器供给**，
  内核写缓冲会自然被看见。
- `Table.modCount`（`db/Table.java:76`）是**表级**独立计数器，只在 Java 侧表改动时自增（`:293/:310/:1330/:1378/:1427`）；
  `NativeTableStorage` 用它做页缓存失效判据：`expectedModCount`（`:1773`）在每次锚定页时记下 `table.modCount`（`:2346/:2360/:2412/:2471/:2518`），
  `compareModCount()`（`:2021-2026`）不等就判页过期。
- 因此 T2 的缺口很窄：内核直接写表时 `Table.modCount` 不动 → `NativeTableStorage` 的页缓存不会失效，
  读回的是旧页。`DBHandle` 那一路不需要回灌。

**做法（下一步）**：内核为每张已打开的表维护一个变更计数（表被内核写入时自增），新增
`gn_table_mod_count(table) -> int64`；`NativeTableStorage.compareModCount()` 在比较 Java 计数之外
**再比内核计数**（记下锚定时的内核值，二者任一变化即判过期）。这样不改 `Table.modCount` 的既有语义，
也不引入新的写者可见状态，且只在内核真的开始写表之后才起作用（今天内核不写表，回灌是零风险铺垫）。

**实现面勘察（2026-12-11，第三轮）：计数器不用新建**

- 生产引擎里**已经有一枚每次写都自增的计数**：`Engine.view_epoch`（`db/btree/engine.rs:63`）。
  `put_body_observed_in`（`engine.rs:923-927`）与 `delete_key_in`（`engine.rs:1419-1422`）在**入口**就
  `engine.view_epoch = engine.view_epoch.wrapping_add(1)`，注释写明「一次失败的写也可能已经碰过页」。
- 因此 T2 不需要新字段、也不需要在三个写入口各埋一次自增：`table_mod_count(table)` =
  `known_table_cell(table)`（`engine.rs:359`）→ 锁住 `Engine` → 读 `view_epoch`。一次 `put` 无论内部
  分裂几次都只进一次 `put_body_observed_in`，计数天然是「一次调用一次」，正是 `Table.modCount` 的口径。
- **语义取舍（写进 DA）**：`view_epoch` 在失败写时也自增，所以回灌计数会**偏保守**——失败的写也会
  让 Java 判页过期。方向是安全的（宁可多失效一次，不可漏失效），且与引擎自己的视图失效规则一致；
  若将来要精确，再在 Ok 分支补一枚独立计数，接口不变。
- 落地清单随之收缩为三处：`engine.rs` 加 `pub(crate) fn table_mod_count(table) -> Result<u64, i32>`；
  `ffi_table.rs` 加 `gn_table_mod_count(table, out: *mut i64) -> i32`；`NativeTableStorage.compareModCount()`
  双比。**测试构建里的扁平引擎没有页缓存**，其 `table_mod_count` 返回 `Ok(0)` 即可（集成测试走生产引擎）。
**实现面勘察（2026-12-11，第二轮）**

- `native/ghidra-native/src/db/table.rs` 有两套实现：`#[cfg(test)]` 的扁平引擎（`TableData { rows, fixed_length, bmgr, root }`，见 `:241-251`）与生产侧的 B+ 树引擎。**计数器不能加在扁平引擎的 `TableData` 上**——那只服务单测，生产读写走 `with_table`(`:364`) / `table_cell`(`:350`) 返回的 `Arc<Mutex<TableData>>`，而生产实现的 `TableData` 在 `db/btree/` 下。
- 句柄布局是 `slot << 32 | generation`（`:275`），槽位号不复用；因此计数必须挂在**槽位**（`TableSlot`）而不是 `TableData`，否则表被关闭再打开（Java 侧 `IndexTable` 的 record-view 契约正是这么做的）计数会归零，`NativeTableStorage` 会把旧页当成新页。
- 另一条路是「按 `(bmgr, root)` 记账」——`ROOT_ROWS`(`:288`) 已经这么做了，理由同样是关闭后重开。但 `Table.modCount` 的语义是「这张表的 Java 侧变更数」，跨重开保留更接近它，我选槽位，并在 `gn_table_close` 时不清理（`dispose` 才清）。
**验证口径（待做）**：内核写一行 → `compareModCount()` 必须判过期；Java 写一行 → 仍然判过期（既有用例不回归）；
两者都不写 → 不判过期（缓存仍然生效）。

## 3. T3 字段键表归内核

**现状**：`table.rs::check_key_type` 只认 `3`；`DBRecordCodec.isSupported` 要求 `useLongKeyNodes()`。非长键表 5 张仍在 Java：`Calling Conventions`（`ByteField`）、`DataTypeManager`/`Program`/`Properties`/`Property Table`（`StringField`）。内核**读**侧已有 `FieldNode`/`FieldIter`（`DA102` 的 `gn_table_raw_iter_*` 就用它），缺的是**表级**打开与写。

**第一步（量测）**：在 npp/shell32 两份库上量这 5 张表的行数、写次数（导入期 + 打开期），确认「归内核」的收益面与风险面（行编码、键宽从 `key_type` 推导：`0x00`=1 B、`0x04`/`0x34` 变长、`0x36`=9 B）。

**做法**：`gn_table_open` 接受字段键（键宽/变长由 `key_type` 决定），把 `FieldNode`/`FieldIter` 从「只读 raw-key」提升为表级读写；Java 侧放开 `DBRecordCodec.isSupported` 的 `useLongKeyNodes` 前置，并为这 5 张表提供投影适配器。

**判据**：5 张表在双引擎下逐字节一致（`dbdump --digest` / `--verify`），且无 JVM 可读。

## 4. T4 `rebuild` 归内核

**现状**：`rebuild` 留 Java（`D8`），且已知 `db/Table.java:529-531` 的 maxKey 扫描方向写反（靠 `:540-542` 守卫没出事）。

**做法**：重建 = 全表扫描 + 按序重插；内核已有 `gn_table_put`，字段键表经 T3 后可覆盖。顺手把 maxKey 方向问题在内核实现里写对，并在 Java 侧留对照。

**判据**：重建后行数/键序/摘要与原表一致；`dbdump --digest` 前后 `SAME`。

## 5. T5 增量镜像（`D13`）

**现状**：结构操作后仍走 `gn_mem_reload` 全量重建；`D13` 记「结构操作在 import 里不出现，成本未测量」。

**第一步（量测）**：量 `split`/`setLength`/`attach` 在 npp 导入、打开、以及一次「改块结构」脚本里的次数与全量重建成本，得到「增量 vs 全量」的比值。若比值 < 阈值则按停车条件 1 记 DA（这正是 `DA109` 的做法）。

**做法（若继续）**：结构操作内核化——`gn_mem_split`/`gn_mem_resize` 之类的最小面，只改 mir 的块表与链引用，不做全量 `reload`；与 T1 的批量写合并成一次「结构 + 字节」的对账。

**判据**：结构操作后 `gn_mem_get_into` 与 Java 读取一致；镜像重建次数从 N 降到 1（或 0）。

## 6. 证据与台账

每笔任务完成时：
- 证据落 `docs/programdb/evidence/l1-*/<date>-<topic>/`（命令、原始输出、verdict）；
- 片设计 §11.10 对应行改为「已闭（日期，DA 号，证据路径）」；
- `decision-log.md` 新增 DA；
- `STAGE-INDEX.md` 的 `LS-1` 行同步。

## 7. 进度

| 任务 | 状态 |
|---|---|
| T1 `gn_mem_put_into` | 内核 ABI 已落地（2026-12-11，DA113）：209 导出 / 537+4 单测 / 门禁 PASS；消费者量测沿 DA68 §10.4（`putByte/putBytes` 0 次 / 0 B），Java 不接线 |
| T2 `modCount` 回灌 | **已落地**（2026-12-11）：`gn_table_mod_count` 读 `Engine.view_epoch`（`2261544a1d`） + `NativeTableStorage` 双比（`5cc307461e`）；判据用例 `kernelModCountMovesOnWritesAndHoldsOnReads` 绿 |
| T3 字段键表 | **已量测并按停车条件 1 停车**（2026-12-11）：`StringField` 点查 1,827 次（0.035%），连点查 ABI 一并停（DA115，含 2026-12-11 复核勘误） |
| T4 `rebuild` | **已量测并按停车条件 1 停车**（2026-12-11）：npp `import+analysis` 一轮 `Table.rebuild` 调用 **0** 次（`docs/programdb/evidence/ls1-t4/20261211-rebuild-census/`）；不实现内核 `rebuild`（DA116） |
| T5 增量镜像 | **机制就位、默认关闭**（2026-12-11，DA117）：命中率 40.3% 但无提速，`GHIDRA_MIRROR_DEDUPE` 不开不跳过 |

### T3 勘察：字段键索引的消费面（2026-12-11）

- **没有迭代消费者**：全树 `new IndexFieldKeyIterator` 只出现在 `IndexFieldKeyIterator.java` 自身——字段键索引在本树里**不被迭代**（`AddressIndexKeyIterator` 是 `0x33` 地址索引族，与 T3 无关）。
- 因此 T3 的读面是**按字段键点查**（`IndexFieldTable.getRecord(Field)` 一类），不是范围扫描；内核对表只需`key_type ∈ {0x34, 0x36}` 的点查入口，不需要 `raw_iter_open` 的字段键版本。
- 语料侧规模：npp 与 shell32 各 8 张 `0x34` + 1 张 `0x36`；字段键**基础表**行数为 0，故收益全在点查调用次数上。
- **量测结果（2026-12-11）**：npp `import+open` 一轮共 5,174,966 次点查，其中 `LongField` 5,173,139、`StringField`（字段键表）1,827、`ByteField` 0（`docs/programdb/evidence/ls1-t3/20261211-fieldkey-census/`）。字段键面占 0.035%，**裁定按收益停车**：内核只补 `key_type ∈ {0x34, 0x36}` 的点查 ABI，Java 不接线（DA115）。**台账修正（2026-12-11）**：DA115 原写「只补点查 ABI」，实际**ABI 亦未实现**——按同一逻辑（无消费者）连点查入口也一并停掉；若将来出现按字段键扫描的消费者，T3 连同 ABI 一起重开。
