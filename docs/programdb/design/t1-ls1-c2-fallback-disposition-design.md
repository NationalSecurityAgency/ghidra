# T1 LS-1 C2 产品回退路径处置设计（Q1=a 下沉内核）

日期：2026-12-16（Asia/Tokyo）
状态：**设计稿（owner 已裁，DA187 实施立项）**——按 DA186 Q1=a 给出 C2 逐条处置与单元拆分；§5 待裁点已裁：**D-1 方案 A（append-only + bump 0x0001_0004）、D-2 UnsupportedOperationException、D-3 新增独立 status、D-4 白名单登记四项、D-5 接受显式失败过渡、D-6 -12/-13 按内核错误显式失败**（2026-12-16 owner，见 `decision-log-da153-slices.md` DA187）。

依据：
- `docs/programdb/design/t1-ls1-closeout-spec.md`（§1.2 A 类六处、§2、§3 C2 行、§4.1/4.2 判据、§7 工具）
- `docs/programdb/design/t1-target-spec.md` §4.5（薄壳门禁）、§4.6（未开通签名只能显式失败）、§9.2.2（DA186 Q1=a / Q2=a / Q3=b / Q4=a）
- `docs/programdb/evidence/rust-core/ls1/CONTRACT.md` §2/§4/§4.1、`docs/programdb/evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md` §1/§2（单元 3/4/5/6/8 落点与偏差）
- 源码与内核实证（见本文各条目的文件:行引用）

路径约定：`docs/...`、`Ghidra/...`、`native/...` 为仓库根相对；判据一律取 `TEST-*.xml` 的 `tests/failures/errors/skipped` 四元组，Gradle 退出码不作判据。

---

## 0 一句话

D1 已把 ABI 接到产品壳上，但 A 类六处仍让**内存语义的一部分留在 Java 产品源码里**；Q1=a 要求把它们全部下沉到 Rust。本文给出每条通道的「内核现成能力 / 真实缺口 / 处置与 ABI 代价」、C2 的可并行单元拆分，以及四个必须 owner 裁决的 ABI/异常口径问题。

---

## 1 前置裁决状态与总体约束

| 裁决 | 内容 | 对 C2 的影响 |
|---|---|---|
| DA186 Q1=a | 产品壳内 Java 回退通道终态＝下沉内核；默认 false 开关另立单 | C2 只处理「开关开时不得有 Java 语义回退」；开关关行为逐字节不变（§6） |
| DA186 Q2=a | D2 ByteMapped 1:1 split 补 overlay 链编码（C4） | 与 C2 的结构操作单元共用编码面，须先于/同批于 C2 结构单元定形 |
| DA186 Q3=b | O7、事件 11/14 登记后续片依赖 | C2 不负责补 11/14 生产者，但不得让其退化成 Java 直接 fire |
| DA186 Q4=a | 全库 `.gbf`/`.prp` 掩码后逐字节比较（C3） | C2 的对拍对象须是处置后的产品路径 |

硬口径（来自 `t1-target-spec.md` §4.5/§4.6 与 `t1-ls1-closeout-spec.md` §2）：
1. 开关开时，产品路径不得含语义分支、循环、`db.*` 内部引用、表名/字段名常量或跨方法可变语义状态。
2. 内核不可用时产品必须**显式失败**，不得静默回退到 Java 算法（与 U6/A18 同款）。
3. ABI 只能 append-only；任何新导出/结构体变更须走 minor bump 裁决（现值 `GN_ABI_VERSION = 0x0001_0003`，`native/ghidra-native/src/lib.rs:52`；Java 侧 `NativeMemoryView.EXPECTED_MINOR = 3`，`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:103`，精确比较于 `:692`）。
4. Java oracle 只允许存在于测试树，产品内不得有第二份算法作为能力。

---

## 2 A 类六处通道逐条处置

编号 A1–A6 对应 `t1-ls1-closeout-spec.md` §1.2 表的六行。

### A1 `getBytesJava` 跨块读循环

**现状（文件:行 / Java 语义职责 / 触发）**
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java:1821`（`GN_CROSS_READ_NOT_SERVED` 从 `end_addr` 续跑 Java 循环）、`:1833`（其余一切回退），`:1840-1867`（`getBytesJava` 循环体）。
- 语义：`while (numRead < size) { addr = addr.addNoWrap(lastRead); block = getBlock(addr); if (block == null) break; if (block.isInitialized() || block.isMapped()) lastRead = block.getBytes(...); else break; numRead += lastRead; }`，`numRead==0 && size>0` 抛 `MemoryAccessException("Unable to read bytes at " + addr)`（`:1863-1865`）。**地址推进、空块截断、首字节可读判定、异常时机**全在 Java。
- 触发负载/语料：① 开关关（产品默认）——所有读；② 开关开但 `nativeCrossReadUnusable` latch（`MemoryMapDB.java:1911-1917`）、代际不等、窗口内块未 attach（`ensureNativeReadImages`，`:1879-1904`）、`view==null`/`manager==0`；③ `GN_CROSS_READ_NOT_SERVED`——内核跨块走遇到 mapped 段（含块首 mapped 或块内 mapped span 返回 -12，`ffi_mem.rs:1786-1789`、`:1800-1803`）；④ `GN_CROSS_READ_INTERNAL` 或 wrapper 返回 null（`:1805-1807`、`:1824-1828`）。

**内核已有能力（精确到函数/导出/结构体）**
- `native/ghidra-native/src/db/ffi_mem.rs:1869` `gn_mem_get_bytes_at`（导出；头文件 `include/ghidra_native_db.h:2169`）；结果 `GnCrossReadResult`（`ffi_mem.rs:1604-1614`，32B/align8；头文件 `:2149-2154`）；状态 `GN_CROSS_READ_OK=0 / NO_BYTES=1 / NOT_SERVED=2 / INTERNAL=3`（`:1616-1628`；头文件 `:2156-2164`）。
- 循环体本身已在内核：地址→块用 `crate::db::mem_addr_index::find_block_for_read`（`mem_addr_index.rs:420-430`，内部，非 ABI）；块首类型判定 `image_first_kind`（`ffi_mem.rs:1671-1687`）；块内读取 `read_block_into` → `plan_read` / `write_spans`（`:1714-1738`、`:829-831`、`:1105-1167`）；溢出/推进 `advance_addr`（`:1695-1704`）；零字节异常地址由 `end_addr` 回传（`cross_read_checked`，`:1844-1847`）。

**真实缺口**
1. `NOT_SERVED` 的 remainder **仍由 `getBytesJava` 跑**（`MemoryMapDB.java:1821-1823`），mapped 语义留在 Java；这是 D3/C5（A11 终态）的直接内容。
2. 块内 `Uninitialized` span：内核 `plan_read` 不拒绝，`write_spans` 填零（`ffi_mem.rs:1159`）；Java `UninitializedSubMemoryBlock.getBytes` 抛 `MemoryAccessException`（`UninitializedSubMemoryBlock.java:43-55`）。即「内核短读 vs Java 抛异常」分叉（块首 Uninitialized 已由 `image_first_kind == Uninitialized => break` 处理，`:1784`）。
3. FileBytes 已被写过的层：`FileBytesSubMemoryBlock.getNativeSegments()` 在任一层 `!isShadowSparse(layer)` 时返回 null（`FileBytesSubMemoryBlock.java:64-78`、`FileBytes.java:169-171`），壳把该 span 标成 `SUB_KIND_UNROUTED`（`MemoryBlockDB.java:1042-1049`），内核 `plan_spans` 以 -12 拒绝（`ffi_mem.rs:795-802`）→ `NOT_SERVED` → Java 回退；而 Java 路径能从 `layeredBuffers` 正确读出。U5 的 `read_file_bytes_layer`（`:3586-3661`）只能读「镜像命名 original 链 + 已推 chain record」的形态，无法覆盖此形态。
4. 壳侧 `ensureNativeReadImages` 仍是逐块循环（`MemoryMapDB.java:1879-1904`），属 D1 单元 4 已登记的「镜像预挂载簿记」，不是块间遍历，但近薄壳门禁边界。

**Q1=a 处置**
- 产品侧删掉 `getBytesJava` 调用点与循环体；Java 逐块循环**原样迁到测试树 oracle**（供 C3 对拍）。
- 开关开时：`GN_CROSS_READ_OK/NO_BYTES` 维持现状（一次 downcall + 错误码→异常映射，属薄壳允许范围）；`NOT_SERVED` 在 C2 阶段改为**显式失败**（复用 U6 `MappedBlockExplicitFailureTest` 的固定消息语义），待 C5 把 mapped 下沉后改为内核 mapped 读路径；不得再回 Java 续跑。
- 内核补：跨块读遇到块内 `Uninitialized` span 时返回新的 loop status（建议 `GN_CROSS_READ_UNINITIALIZED=4`，shell 映射为同型 `MemoryAccessException`），或在 `plan_spans` 对 read 增 `-12` 并让 `cross_read_checked` 归一为 `NOT_SERVED`——二选一需 owner 定（见 §5 D-3）。
- 内核补：FileBytes-live 镜像能力（见 A5、§4.1）——让已被写的层由 layered 链作为权威、仍能被 U5 shadow 读覆盖。
- **ABI**：`gn_mem_get_bytes_at` 已导出，循环本身无需新导出；新增 loop status 是宏追加（无结构体变化）；若新增「失败 span 种类/位置」出参则须 append-only 新结构体+导出 → **需 minor bump 裁决**（§5 D-1）。

---

### A2 `tryNativeStructure` 的 false 分支

**现状（文件:行 / 职责 / 触发）**
- `MemoryMapDB.java:498-577`。`return false` 的条件：`:499-500` 开关关/`nativeStructureUnusable`、`:502-505` `manager==0`、`:506-509` `view==null`、`:510-514` 两张表句柄为 0、`:546-548` plan 返回 `GN_MEM_BAD_HANDLE(-1)`（并置 latch）、`:549-551` plan 返回 `GN_MEM_UNAVAILABLE(-13)` 或 `GN_MEM_NOT_IN_BLOCK(-12)`。
- 语义：把「后端不可用/此路不服务」翻译成「调用方继续执行 Java 结构算法」。
- 触发：开关关（默认）为主；开关开时主要是旧 schema（表句柄 0）、DLL 不可用、manager 关闭/句柄失效。

**内核已有能力**
- `native/ghidra-native/src/db/mem_struct.rs:1539` `gn_mem_struct_plan`、`:1800` `gn_mem_struct_commit`、`:1961` `gn_mem_struct_abort`、`:1989` `gn_mem_rebuild_from_tables`（头文件 `:2350-2361`）；五种 op `GN_MEM_STRUCT_SPLIT/JOIN/TO_INITIALIZED/TO_UNINITIALIZED/REMOVE = 1..5`（`mem_struct.rs:81-85`）；结构体 `GnMemStructOp/Result/PlanRequest/BlockReq/Mutation/Event`（`:130-263`，头文件 `:2272-2347`）。
- 规划期错误集合实测：`GN_MEM_ILLEGAL_ARG=-2`（前置条件拒绝，`mem_illegal`，`:293-296`）、`GN_E_BUFFER_TOO_SMALL=-9`（key 池不足，`:1570-1588`）、`GN_MEM_BAD_ROW=-14`（行不合法，`:298-301`，来自 `row_codec_memory`）、`-1`（坏句柄/二次 commit/plan drift）；commit 阶段表/链入口的其他错误码（`ffi_table`/`ffi_chained`）逐路返回。

**真实缺口（关键事实）**
- **`mem_struct.rs` 从不产生 `-12`/`-13`**（全文 grep `GN_MEM_NOT_IN_BLOCK|GN_MEM_UNAVAILABLE|-12|-13` 无匹配）。Java 侧 switch 的这两支是从 mem 读/写命名空间继承来的通用码，对结构路径实际不可达；把它们当成"预期 gap → Java oracle"是语义误置。
- `-1`（BAD_HANDLE）当前被 latch 后 `return false` → Java 算法；按 §4.6 应显式失败。
- 事件地址依赖壳在 plan 前对涉及块重推镜像（`MemoryMapDB.java:522-528` `ensureNativeImage`；D1 单元 8 偏差记录），否则 `gn_mem_event_detail.addr1` 为 `GN_EVENT_NO_KEY`（`mem_struct.rs:1628-1639`）。这是壳侧簿记，不是第二份算法。

**Q1=a 处置**
- `tryNativeStructure` 保留为「plan → commit → rebuild → 刷新 Java 投影」的薄包装，但 `return false` 全部改为**显式失败**：开关开而 kernel/句柄/表句柄不可用时抛 `UnsupportedOperationException`（与 A18 `rebuild` 终态同型，见 `t1-target-spec.md` §9.2.1），不得进入 Java 结构算法。
- `-12/-13` 在结构路径定义为「不该出现；出现即内核/镜像错误」→ 显式失败并记诊断，不再当 gap。owner 需确认异常类型与 O3 时机（§5 D-2）。
- `plan.status()==-2` 的前置条件拒绝已在 D1 单元 5 定为 `IllegalArgumentException`（1:1 ByteMapped split 亦走此路）；C4 补 overlay 编码后改为成功提交，不应重新引入 Java 回退。
- **ABI**：结构五操作与 plan/commit/abort/rebuild 全部已导出，本条单独**不需要新导出、不需要 bump**；C4 若需要新编码 helper 导出则另裁（§5 D-1）。

---

### A3 `getBlockDBNative` 交回 Java

**现状（文件:行 / 职责 / 触发）**
- `MemoryMapDB.java:802-830`（`getBlockDB` 先试 `lastBlock`，开关开试 `getBlockDBNative`，再 `Collections.binarySearch` + `contains`），`:843-876`（`getBlockDBNative`）。
- 返回 null 的分支：`:845-847` 未推索引、`:848-851` `manager==0`、`:852-855` `view==null`、`:856-859` 壳记代际与内核代际不等（过期/外来/撕裂索引）、`:863-865` find 期间代际移动、`:867-869` `found==0`（内核未命中）、`:870-875` 命中 block_id 不在当前 `blocks` 列表。
- 语义：地址→块解析（A03/U2），Java 二分查找是第二解析器。

**内核已有能力**
- `native/ghidra-native/src/db/mem_addr_index.rs:285` `gn_mem_set_addr_index`、`:434` `gn_mem_find_block`、`:503` `gn_mem_addr_index_generation`、`:460` `gn_mem_addr_set_ranges`、`:522` `gn_mem_invalidate_cache`（头文件 `:2113-2125`）；结构 `GnMemBlockDesc` 32B（`:37-46`）、`GnMemAddrBlock` 48B（`:48-62`）、`GnMemAddrRange` 32B（`:81-91`）。
- 代际是单调 u64（`AddrIndex.generation`，`:178-`）；`find_block_for_read`（`:420-430`）已在同一内核内解析，无需 Java 参与；O5 torn-view 的正确模式是「调用前后各读一次代际」。

**真实缺口**
1. `found==0` 被当"交回 Java"，Java 再跑一次二分确认 null —— 内核未命中本身就是确定答案，第二解析器在开关开时是冗余语义。
2. 代际不等/移动被当"交回 Java"，等于用另一份可能同样过期的数据替代内核拒绝；正确处置应是**显式不可服务**（`invalid_state`），而不是静默换源。
3. 内核没有「带 expected_generation 的一致性查找」单一入口：壳必须做两次 `gn_mem_addr_index_generation` + 一次 `gn_mem_find_block`（`MemoryMapDB.java:856-865`），跨调用窗口由壳自己关；属薄壳不该持有的语义同步。
4. `blocks` 里按 id 还原 Java 对象（`MemoryMapDB.java:870-874`）是身份记账，可保留；`lastBlock`（`:803-805`）是既有身份缓存，需在门禁白名单登记（§5 D-4）。

**Q1=a 处置**
- 内核新增（或扩展）**一次调用内闭包代际一致性查找**：调用开始/结束各快照一次 generation，不一致则返回显式 `invalid_state`（可复用 `GnMemAddrBlock.reserved0: u16` 携带 lookup 状态，无布局变化；或新增 append-only 导出 `gn_mem_find_block_consistent`，需 bump——§5 D-1）。
- `found==0` 直接返回 null，不再进入 Java 二分；Java 二分只保留在测试树 oracle。
- 代际不等/移动：产品侧显式失败或「失效→重推→重试一次」（二选一由 owner 定 O5 口径），不得交回 Java。
- **ABI**：若用 `reserved0` 携带状态 → 无新导出、无 bump（但属保留字段语义化，须 owner 确认）；若新增 consistent-find 导出 → append-only 新导出 + **minor bump 裁决**。

---

### A4 结构操作 Java oracle（`MemoryBlockDB` 五处）

**现状（文件:行 / 职责 / 触发）**
- `MemoryBlockDB.java:1273`（`delete`）、`:1309`（`split`）、`:1354`（`initializeBlock`）、`:1389`（`join`）、`:1425`（`uninitializeBlock`）：`memMap.tryNativeStructure(...)` 返回 false 后执行原有 Java 算法。
- Java 算法职责：改 `Memory Blocks` 行（长度/起址/标志）、增删/切分 `Sub Memory Blocks` 行、切/并/建填 DBBuffer 链、重建子块对象、由调用方 `initializeBlocks()` 与 `fireBlock*` 发事件。具体：
  - `split`（`:1314-1341`）切 seam 子块（`subBlock.split`），尾块 `createBlock(name+".split", ...)`；
  - `join`（`:1393-1405`）合并长度、`subBlocks.addAll` + `possiblyMergeSubBlocks`（`:1416-1422`）链合并、`sequenceSubBlocks`；
  - `initializeBlock`（`:1358-1375`）按 `Memory.GBYTE` 切片建 Buffer 子块；
  - `uninitializeBlock`（`:1429-1439`）删全部子块、建单个 `SUB_TYPE_UNINITIALIZED` 行；
  - `delete`（`:1277-1283`）逐子块 `delete` + `adapter.deleteMemoryBlock`。
- 入口侧还有前置检查在 Java：`MemoryMapDB.java:1496-1569`（convert 两向）、`:2346-2384`（removeBlock），与内核 plan 的前置检查重复。

**内核已有能力**
- A2 所列四个导出覆盖全部五操作；plan 从两张表复读行、按 oracle 顺序检查前置条件（`mem_struct.rs:877-913` split、`:1107-1120` join、`:1254-1278` to_initialized、`:1363-1368` to_uninitialized、`:1457-1475` remove），commit 执行链操作/行写入/镜像 reload|detach/事件发布（`:1800-1955`）；`rebuild_from_tables` 承担 `initializeBlocks()` 的镜像部分。
- `GN_MEM_STRUCT_MIRROR_*`（`:102-107`）与 `GN_MEM_STRUCT_EVENT_*`（`:109-114`）描述镜像动作与事件点；U7 事件 ABI 由 `gn_event_poll` + `gn_mem_event_detail` 提供。

**真实缺口**
1. **D2**（`mem_struct.rs:898-913`）：ByteMapped 1:1 split 返回 -2「needs the overlay encoder」，Java oracle 接受 → 产品与 oracle 分叉；按 Q2=a 归 C4。
2. 事件地址依赖壳重推镜像（同 A2）；`addBlock` 路径未接内核，事件 11 无生产者（Q3=b 后续片）。
3. D7 残余：commit 失败 `-13` 时链/行可能已部分写入（`:1825-1886` 顺序执行，无跨链原子）；产品侧不再有 Java 回退，须显式失败并保证 O4/O5 可观察性。
4. Java 侧入口前置检查（`MemoryMapDB.java:1501-1511` 等）与内核 plan 重复——下沉后应由内核独占判定，壳只做参数编组。

**Q1=a 处置**
- 把上述五段 Java 算法**整体迁到测试树 oracle 类**（如 `.../src/test/java/.../MemBlockStructureOracle.java`），产品 `MemoryBlockDB` 五个方法只保留「组 `StructOp` → 调 `tryNativeStructure` → 失败即显式失败 → 返回内核结果标记」，不再有 `subBlocks`/`adapter` 的结构改写。
- `MemoryMapDB` 五个入口的重复前置检查删除或降级为纯参数合法性（null/边界）检查，语义判定归 `gn_mem_struct_plan`。
- 事件只从 `dispatchNativeEvents()` 来；native 提交路径不得再调 `fireBlockSplit/fireBlocksJoined/fireBlockChanged/fireBytesChanged/fireBlockRemoved` 的直接分支。
- **ABI**：五操作已导出，本条无新导出；C4 overlay 编码若只需扩展 plan 内逻辑与既有 `data1/data2` 行字段则无导出、无 bump；若新增 scheme 编解码导出则 append-only + bump（§5 D-1）。

---

### A5 写路由 `canRouteWriteToNative` / Java 分层写分发

**现状（文件:行 / 职责 / 触发）**
- `MemoryBlockDB.java:835-854`（`canRouteWriteToNative`，仅允许 `BufferSubMemoryBlock` 且 `getNativeSegments()!=null` 的段）、`:1186-1203`（`putByte`）、`:1205-1237`（`putBytes`）、`:869-893`（`putNative`）、`:779-793`（`nativeOutcome`，只有 `-12` 算预期 gap）、`:804-812`（`isNativeWriteAvailable`）。
- Java 写层链：`BufferSubMemoryBlock.putBytes` → `DBBuffer.put`；`FileBytesSubMemoryBlock.putBytes`（`FileBytesSubMemoryBlock.java:119-125`）→ `FileBytes.putBytes`（`FileBytes.java:331-370`）按 `maxBufferSize = layeredBuffers[0].length()`（`:355`）切 `dbBufferIndex/localOffset/writeLen`，写 `layeredBuffers[i]`；`UninitializedSubMemoryBlock.putBytes` 抛 `MemoryAccessException`（`:63-65`）；mapped 经 `ByteMappedSubMemoryBlock.putBytes`（`:125-145`）→ `ByteMappingScheme.setBytes`（`ByteMappingScheme.java:273-`）→ `memMap.setBytes(源地址)` 递归；unrouted 段在 Java 侧无 nativeSegments 但仍由具体子块对象处理。
- 跨块写：`MemoryMapDB.setBytes`（`:2139-2179`）先做「能否完成」预扫描循环（`block==null` 抛异常、溢出抛异常），再第二循环逐块 `block.putBytes` 并按 `cnt` 推进地址——**两个语义循环在产品壳内**。

**内核已有能力**
- `gn_mem_put_into`（`ffi_mem.rs:975`，头文件无单独段但在 `ghidra_native_db.h` mem 区）：`plan_write`（`:856-899`）+ `put_spans`（`:914-951`）+ `put_layered`（`:3497-3572`）。
- 分层写语义已下沉：FileBytes 段按 `GnMemFileBytesChain`（`:278-285`，24B；头文件 `:2380-2385`）把写重定向到 layered 链，逐节点从 original 预填未分配节点（`put_layered`，`:3522-3554`）；读侧对称 `read_file_bytes_layer`（`:3586-3661`）。
- 注册入口 `gn_mem_set_file_bytes_chains`（`:3889`，头文件 `:2397`）/ `gn_mem_has_file_bytes_chains`（`:3905`，头文件 `:2404`）；壳在 `pushNativeImage` 后推送（`MemoryBlockDB.java:1060-1120`，D1 单元 6）。
- 拒绝语义：`plan_write` 对 Uninitialized（`:858-867`）、无 chain record 的 FileBytes（`:883-891`）、mapped/Unrouted（`plan_spans`，`:786-802`）返回 -12；链打不开返回 -13（`:909-947`）。
- 事件：`emit_bytes_changed`（`:1043-1076`）在写成功后入队，壳以 `dispatchNativeEvents()` 派发。

**真实缺口**
1. `canRouteWriteToNative` 把 **FileBytes 段整体排除**（`MemoryBlockDB.java:846-848`），内核 U5 分层写能力在产品路径**从未被调用**；主因是已被写的层 `getNativeSegments()==null` → 镜像里是 Unrouted → -12（同 A1 缺口 3）。
2. Unrouted 段无权威链可写：需要内核镜像能表达「此层以 layered 链为准」的新形态（wire kind 扩展或 `GnMemSub` 增标志字段，见 §5 D-1）。
3. `maxBufferSize` 跨链切分的**等价性需证明而非假设**：Java 按 layer size 切（`FileBytes.java:355-368`），内核按 `layer_nodes(start,end,data_space,layer_size)` 切（`ffi_mem.rs:3512`），且 span 由 `getNativeSegments` 按层 cut（`FileBytesSubMemoryBlock.java:83-96`）；三者边界必须逐字节对拍（C2d 红绿矩阵）。
4. 跨块写预扫描与逐块推进是壳的两个语义循环；内核没有对应的 `gn_mem_put_bytes_at`（对比读侧 `gn_mem_get_bytes_at`）。
5. mapped 写仍由 U6 `rejectMappedWrite` 显式失败（`MemoryBlockDB.java:527-532`），C5 下沉后才可移除。

**Q1=a 处置**
- 新增 **append-only 导出 `gn_mem_put_bytes_at(space_id, start_offset, src, len, result)`**（与读侧对偶）：内核内完成跨块可行性预检、逐块 `put_into`/layered 写、事件聚合，返回成功字节数或显式错误；壳只做一次 downcall + 错误→异常映射。
- 删除产品侧 `canRouteWriteToNative`/Java 分层写分发；`putByte/putBytes/setBytes` 变成薄壳。Uninitialized/mapped/unrouted 写统一由内核 -12 → 壳抛同型 `MemoryAccessException`（保持 U6 固定消息，mapped 待 C5）。
- FileBytes-live 镜像：让 `getNativeSegments()` 在层已被写时仍能描述 layered 链（需新 wire kind 或扩展 `GnMemSub`；**需 owner 裁决 D-1**）。
- **ABI**：`gn_mem_put_bytes_at` 为新导出 → append-only + **minor bump 裁决**；FileBytes-live 若改结构体则同属 bump 项；若仅新增 wire 枚举值（不改布局）仍需确认是否按语义变更 bump。

---

### A6 默认开关 `ghidra.db.nativeMem.enabled`

**现状**：`MemoryMapDB.java:277-284` `sampleNativeMemSwitch()` 取 `System.getProperty(NATIVE_MEM_PROPERTY, "false")`，构造时采样一次（`:172`）；D1 单元 0 已把 `EXPECTED_MINOR` 升到 3 并精确比较。

**判定**：这不是可下沉的"Java 语义算法"，而是 A1–A5 成为实际产品路径的**总闸**。DA186 Q1=a 明写「默认 false 开关翻另立单」。

**Q1=a 处置**：C2 不改默认值；测试期继续用 `docs/programdb/tools/native-mem.init.gradle`；C2 出口须同时给出「开关开：Java 语义路径已清零」与「开关关：行为逐字节不变」两组证据。

**ABI**：无。

---

### 逐条处置汇总表

| 通道 | 内核现成能力 | 真实缺口 | 处置 | 新导出 | minor bump |
|---|---|---|---|---|---|
| A1 getBytesJava | `gn_mem_get_bytes_at` + `GnCrossReadResult` | NOT_SERVED 仍跑 Java；块内 Uninitialized 填零 vs 抛异常；FileBytes-live | 删 Java 循环；NOT_SERVED 先显式失败、C5 后走内核；补 status + FileBytes-live | 视 status 出参而定（可选） | 视 D-1 |
| A2 tryNativeStructure false | plan/commit/abort/rebuild 四导出 | `-12/-13` 实际不可达却当 gap；`-1` 静默回退 | 全部改显式失败；`-12/-13` 定义为内核错误 | 否 | 否 |
| A3 getBlockDBNative | set/find/generation/ranges/invalidate 五导出 | found=0 与代际撕裂都交回 Java；无一次性一致性查找 | 新增一致性查找（或复用 `reserved0`）；miss 直接 null | 是（或否，见 D-1） | 是（或否） |
| A4 五结构操作 Java oracle | 五 op + U7 事件 + rebuild | D2 1:1 split；事件地址依赖重推；D7 非原子 | Java 算法迁测试树 oracle；产品只调内核 | C4 可能需要 | 视 D-1 |
| A5 写路由 | `gn_mem_put_into` + `GnMemFileBytesChain` + `put_layered` | FileBytes 被整体排除；Unrouted 无权威链；跨块写两循环 | 新 `gn_mem_put_bytes_at` + FileBytes-live；删 Java 分发 | 是 | 是 |
| A6 默认开关 | — | — | 不动，另立单 | 否 | 否 |

---

## 3 C2 单元拆分建议

### 3.0 依赖图与顺序（依赖序，不排期）

```
C0（裁决已落字 DA186）
 ├─ C2a 地址→块一致性查找（A3）        ─┐
 ├─ C2b 结构操作下沉（A2+A4，C4 前置）  ├─ 可三路并行
 └─ C2c 跨块读下沉（A1）        ←──────┘   （C2c 读 C2a 的一致性语义，但实现可并行）
        │
        ├─ C2d FileBytes-live 镜像（A1/A5 共用内核能力）  ← 需 D-1 裁决
        ├─ C2e 跨块写下沉（A5）  ← C2c + C2d
        └─ C5 mapped 终态（既有单元） ← C3 + C2c；C2c 的 NOT_SERVED 在 C5 后改接内核
                 │
                 └─ C2f 薄壳门禁 + 开关关逐字节回归 + 出口证据（依赖全部）
```

建议顺序：**C2a ∥ C2b ∥ C2c → C2d → C2e →（C5 对接）→ C2f**。
- C2b 与 C4（Q2=a overlay 编码）共用 `mem_struct.rs`，须先对齐编码面再各自取证，避免双写同一处。
- C2d 是 A1/A5 的共同内核前置，必须先定形；若 D-1 裁决为「不改结构体、只加 wire kind」，C2d 可与 C2c 同批评测。
- C2f 必须在 C3 对拍之前完成（C3 的对拍对象须是处置后的产品路径，closeout-spec §3）。

---

### C2a 地址→块一致性查找（A3）

- **范围**：`native/ghidra-native/src/db/mem_addr_index.rs`（新增 consistent-find 语义或 `GnMemAddrBlock.reserved0` 状态语义）、`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`（wrapper）、`MemoryMapDB.getBlockDB/getBlockDBNative`（`:802-876`）。
- **依赖**：C0（已落字）；与 C2b/C2c 可并行。
- **判据**：开关开且代际一致时，`found==0` 直接给出 null（不进 Java 二分）；代际撕裂时显式失败/受控重推，不进 Java 二分；O2/O5 与 oracle 一致；薄壳门禁扫描通过（或 `lastBlock` 已登记白名单）。
- **红绿测试矩阵**：
  - 红：现有 `MemoryMapAddressIndexNativeTest.testGenerationDetectsTornView`（D1 单元 3，3 例）在「删除 Java 二分回退」后应失败（断言仍走 Java）；新增 `testMissDoesNotEnterJavaSearch`（gap 探针）、`testTornReturnsExplicitFailure`。
  - 绿：上述全部绿 + `MemBlockDBTest` 37、`MemoryBlockNativeReadTest` 13 回归四元组 0/0/0。
- **无 JVM 证据**：`native/ghidra-native/tests/mem_addr_index_d6_no_jvm.rs`（8 测）与 `addr_map_key_order_no_jvm.rs`（4 测）保持绿；`dbdump --verify` + `verify-nojvm-read.ps1` 对同库读取（每单元至少一条）。
- **oracle 对拍**：`testFindBlockMatchesJavaBinarySearch` 15 探针（块首/尾/间隙/邻接）+ 3 段 coalesced ranges，native 与测试树 oracle 双环境逐条比对。
- **风险**：`reserved0` 语义化是否绕过 bump 纪律（D-1）；`lastBlock` 身份缓存的门禁例外登记；save-as 换 manager 后代际不连续。

### C2b 结构操作下沉（A2 + A4）

- **范围**：`MemoryMapDB.tryNativeStructure`（`:498-577`）、五个入口的重复前置检查；`MemoryBlockDB` 五处结构方法（`:1273/1309/1354/1389/1425`）→ Java 算法迁测试树 oracle；事件只从 `dispatchNativeEvents()`。
- **依赖**：C0；与 C2a/C2c 并行；**C4（Q2=a）须先对齐** `mem_struct.rs` overlay 编码面。
- **判据**：开关开时五操作全部由 plan/commit/rebuild 完成，`return false` 路径为零；内核不可用显式失败（O3 异常类型/时机固定）；O1/O2/O4/O6 与 oracle 一致；薄壳门禁通过。
- **红绿测试矩阵**：
  - 红：把五方法 Java 算法临时改抛 `AssertionError`，现成 `MemoryMapStructureNativeTest` 4 例（split/join/plan refusal/1:1 ByteMapped refusal，D1 单元 5）应仍绿；新增 `testUnavailableStructureFailsExplicitly`（关闭 manager/表句柄）、`testNoDirectFireOnNativeCommit`（事件计数仅来自内核）。
  - 绿：上述绿 + `MemBlockDBTest` 37、`MemoryEventDispatchNativeTest` 3（双环境）、`MemoryBlockRecordDiffTest` 7 回归。
- **无 JVM 证据**：结构操作后 `dbdump --verify` 读回块行/子块行；`cargo test --offline --lib`（结构套件 `mem_struct_no_jvm` 18 测）保持绿。
- **oracle 对拍**：五操作 × 前置条件（contains/start/OTHER overlay/bit-mapped/byte-mapped/contiguous/length）逐条对比异常文本与表行字节；C4 落地后 1:1 ByteMapped split 由"产品拒绝"改"双方成功"。
- **风险**：D7 非原子提交（-13 部分写）在失去 Java 回退后如何保持 O4；事件地址重推簿记（`ensureNativeImage`）与门禁边界；跨 C4 双写 `mem_struct.rs`。

### C2c 跨块读下沉（A1）

- **范围**：`MemoryMapDB.getBytes`（`:1792-1834`）、删 `getBytesJava`（`:1836-1867`）与 `ensureNativeReadImages` 中的语义判定部分（簿记保留，`MemoryMapDB.java:1879-1904`）；内核 `cross_read_checked`（`ffi_mem.rs:1741-1848`）补 Uninitialized/FileBytes-live 状态。
- **依赖**：C0；读侧语义与 C2a 对齐（实现可并行）；FileBytes-live 部分依赖 C2d。
- **判据**：开关开时 `getBytesJava` 产品调用点为零；`NOT_SERVED` 不再续跑 Java（C5 前显式失败、C5 后内核路径）；`NO_BYTES` 异常地址与 oracle 逐字相同；O2/O3/O5 全绿。
- **红绿测试矩阵**：
  - 红：现成 `MemoryBlockNativeReadTest` 13 例（D1 单元 4，`testCrossBlockReadMatchesJavaLoop`/`testNoBytesThrowsSameMemoryAccessException`/`testNotServedResumesFromEndAddr`）中 `testNotServedResumesFromEndAddr` 必改红并重写为「显式失败/内核续跑」；新增 `testMidBlockUninitializedThrowsSameAsOracle`、`testWrittenFileBytesLayerServedByKernel`。
  - 绿：改后全类绿；`MemBlockDBTest` 37、`NativeMemoryViewTest` 14 回归。
- **无 JVM 证据**：`mem_crossblock_read_no_jvm` 21 测 + `mem_file_bytes_layered_no_jvm` 9 测保持绿；真库 `dbdump --verify` + `verify-nojvm-read.ps1` 覆盖跨块与 FileBytes 读。
- **oracle 对拍**：mapped/NOT_SERVED 用 `setMappedOracleForTests(true)`（`MemoryMapDB.java:99-103`）在测试树跑 Java  oracle，与产品路径逐字节/异常文本对比；Uninitialized 段单独对拍。
- **风险**：目标语料 mapped 触达频次未量测（Q1 选项 (b) 曾要求，Q1=a 已裁但 C5 排期仍受影响）；C2d 未落地前 FileBytes 已写层只能保持显式失败，需 owner 接受中间态（§5 D-5）。

### C2d FileBytes-live 镜像能力（A1/A5 共用内核前置）

- **范围**：`native/ghidra-native/src/db/ffi_mem.rs` 的 `SubKind`（`mem.rs:35-58`）、`GnMemSub`（`:252-260`）、`plan_read/plan_write`（`:829/856`）、`set_file_bytes_chains`（`:3663-`）；壳 `FileBytesSubMemoryBlock.getNativeSegments`（`:64-97`）、`MemoryBlockDB.buildNativeImage/pushNativeFileBytesChains`（`:1039-1120`）。
- **依赖**：C0、D-1 裁决；C2e 依赖本单元；C2c 的 FileBytes 部分依赖本单元。
- **判据**：层已被写（`isShadowSparse==false`）的 FileBytes span 仍能被内核镜像表述为「权威在 layered 链」；读走 `read_file_bytes_layer`、写走 `put_layered`，与 Java `getModifiedBytes`/`putBytes` 逐字节一致；`file_bytes_hits` 计数语义不漂移。
- **红绿测试矩阵**：红=`FileBytesWritePathTest` 新增「先写一层再跨块读/写」用例在现镜像下因 Unrouted -12 失败；绿=该用例通过且原 6 例不变；`MemoryBlockNativeDifferentialTest` 扩展 FileBytes 已写层对拍。
- **无 JVM 证据**：`mem_file_bytes_layered_no_jvm` 9 测扩展已写层路径；`dbdump --verify` 读回被改写的 FileBytes 块。
- **oracle 对拍**：同一 `FileBytes` 对象先写 N 层，再逐层/跨层/跨块读写，native 与 Java oracle 逐字节对拍；重点覆盖 `maxBufferSize` 边界（`FileBytes.java:355-368`）。
- **风险**：ABI 形态选择（新 wire kind=6 vs `GnMemSub` 增字段）直接决定 bump；`set_file_bytes_chains` 现有校验（`:3700-3792`）以 original 链为键，新形态须重定义键与 shadow 源；owner 未裁前不得开工。

### C2e 跨块写下沉（A5）

- **范围**：新增 `gn_mem_put_bytes_at`（`ffi_mem.rs` 紧邻 `gn_mem_get_bytes_at`）；头文件 append-only 段；`NativeMemoryView` wrapper；`MemoryMapDB.setBytes`（`:2139-2179`）、`MemoryBlockDB.putByte/putBytes/putNative/canRouteWriteToNative`（`:1186-1237`、`:869-893`、`:835-854`）。
- **依赖**：C0、C2c、C2d、D-1（bump 裁决）。
- **判据**：开关开时产品侧两个写循环与 `canRouteWriteToNative` 调用点为零；跨块写预检失败在同一步抛同型异常；FileBytes 分层写与 `maxBufferSize` 跨链切分逐字节等于 oracle；O1/O2/O3/O5/O6 全绿。
- **红绿测试矩阵**：红=`FileBytesWritePathTest` 6 例（D1 单元 6）+ 新增跨块写用例（块尾跨界、层边界、Uninitialized 拒绝、mapped 显式失败）在删除 Java 分发后失败；绿=全部绿 + `MemMapDBTest`/`MemBlockDBTest` 回归。
- **无 JVM 证据**：`mem_file_bytes_layered_no_jvm` 9 测扩展跨块写；真库写入后 `dbdump --verify` + 掩码后逐字节对拍（Q4=a）。
- **oracle 对拍**：同一写序列分别走产品薄壳与测试树 Java `setBytes`/`putBytes`，比对 `.gbf`/`.prp` 掩码后字节与事件序列；`maxBufferSize` 边界矩阵（offset=0/1/last、len=1/max/max+1、跨层）。
- **风险**：新导出与 bump 的连锁（Java `EXPECTED_MINOR` 精确比较，`:103/:692` 须同步）；`-13` 部分写后事件已入队的口径；mapped 写在 C5 前仍显式失败。

### C2f 薄壳门禁、开关关回归与出口证据

- **范围**：新增 `docs/programdb/tools/check-thin-shell-mem.ps1`（源码/字节码扫描 + 豁免表，落 `docs/programdb/tools/`；closeout-spec §7 指明为 C2 判据依赖的唯一新门禁）；A1–A5 产品调用点静态断言；C3 对拍前置。
- **依赖**：C2a–C2e 全部；可与 C5 对接并行准备。
- **判据**：开关开时内存域产品源码无语义分支/循环/`db.*` 引用/表名常量/跨方法可变语义状态（白名单仅 `lastBlock` 身份缓存、句柄记账、代际记账、镜像预挂载簿记）；开关关时 `.gbf`/`.prp` 掩码后逐字节不变；header 298=298（或 bump 后新读数）、`cargo fmt --check`、`cargo test --offline` 全绿；O1–O6（O7 按 Q3=b 不阻断）四元组全绿。
- **红绿测试矩阵**：红=门禁脚本对当前 HEAD（A1–A5 未处置）必须报 fail（证明规则有效）；绿=处置后 pass；开关关回归用既有 `MemBlockDBTest` 37/`MemoryBlockNativeReadTest` 13/`FileBytesWritePathTest` 6 四元组。
- **无 JVM 证据**：汇总每单元至少一条真库 `dbdump --verify` + `verify-nojvm-read.ps1`；掩码工具复用 `run-ls1-d4-bytecompare.ps1`/`ls1-d4-mask-check.ps1`/`ls1-d4-byte-ranges.ps1`。
- **oracle 对拍**：C3 在 C2f 之后跑，对象为处置后产品路径；掩码口径 DA186 Q4=a。
- **风险**：白名单过宽使门禁形同虚设；Gradle XML 被后续运行覆盖（D1 contract §0 已警示，须随跑随取）。

---

## 4 特别分析

### 4.1 `getBytesJava` 该由哪条内核读路径替代

| 段类型 | Java 现状语义 | 内核现成路径 | C2 处置 |
|---|---|---|---|
| **Buffer / 已初始化** | `block.getBytes` → `BufferSubMemoryBlock` → `DBBuffer.get`，返回实际拷贝长度；`canRouteToNative` 允许 | `cross_read_checked` → `find_block_for_read` → `image_first_kind(Buffer)` → `read_block_into` → `plan_read`/`write_spans`（`ffi_mem.rs:1790-1815`、`:1110-1158`） | 由 `gn_mem_get_bytes_at` 一次替换；OK/short read 语义已等价 |
| **FileBytes（未写层）** | `FileBytes.getModifiedBytes` → layeredBuffers 读（未分配节点回落 original） | `shadow_source` + `read_file_bytes_layer`（`:1113-1127`、`:3586-3661`），需 `gn_mem_set_file_bytes_chains` 已推 record | 维持；壳的 record 推送是簿记，不是算法 |
| **FileBytes（已写层）** | Java 仍能读 layered 链 | `getNativeSegments()==null` → Unrouted → `plan_spans` -12 → `NOT_SERVED` → 回 Java | **缺口**：C2d 引入 FileBytes-live 镜像，让该形态由内核读；否则中间态显式失败 |
| **Uninitialized** | 块首未初始化 → `getBytesJava` 直接 `break`（静默短读）；块内未初始化段 → `UninitializedSubMemoryBlock.getBytes` 抛 `MemoryAccessException` | 块首 `image_first_kind == Uninitialized => break`（`:1784`）等价；块内 span 在 `write_spans` 填零（`:1159`）**不等价** | 内核补：跨块读遇块内 Uninitialized 返回独立 status（shell 抛同型异常），不得静默填零 |
| **mapped（`BitMapped`/`ByteMapped`，或块内 mapped span）** | `block.isMapped()` 为真 → `block.getBytes` 递归进 `ByteMappingScheme.getBytes` → `memory.getBytes(源地址)`（`ByteMappedSubMemoryBlock.java:83-101`、`ByteMappingScheme.java:221-`） | `image_first_kind` 为 mapped → `READ_NOT_SERVED, count=count`（`:1786-1789`）；块内 mapped span → `plan_spans` -12 → `NOT_SERVED`（`:1800-1803`） | C2 阶段：**不续跑 Java**，按 U6 显式失败；C5 下沉 `ByteMappingScheme` 比例编码/地址重入/bit-mapped 逐位后改接内核路径 |
| **`GN_CROSS_READ_NOT_SERVED` 整体** | 当前 `count + getBytesJava(end_addr, ..., size-count)`（`MemoryMapDB.java:1821-1823`） | 内核已给出 `count` + `end_addr`，即"前 count 字节可靠、余下从 end_addr 起属于另一语义域" | 把 status 变成产品终态（显式失败或内核 mapped/FileBytes-live 续跑），**不再有 Java 第二遍** |
| **空/截断（`getBlock==null`、溢出、`NO_BYTES`）** | `break`；若 `numRead==0` 抛异常（`:1863-1865`） | `NO_BYTES` status + `end_addr`（`:1844-1847`）；短读 `READ_OK`（`:1616-1619`） | 已等价，保持一次 downcall |

结论：**替代 `getBytesJava` 的不是新函数，而是现成的 `gn_mem_get_bytes_at` 的四个 status 语义**；C2 要删的是 shell 对 `NOT_SERVED` 的"第二遍 Java 执行"，C2d/C5 要补的是让 -12 的原因（FileBytes-live / mapped）不再出现在产品路径。

### 4.2 `tryNativeStructure` 的 `-12` / `-13` 语义

- **实测定义**（`ffi_mem.rs:185-211`）：
  - `-12 GN_MEM_NOT_IN_BLOCK`＝「本路径不服务这些字节」：mapped 子块、Unrouted tile、超出 `ChainedBuffer` 32 位偏移的段。**不写任何字节**，是块本身的性质，永不随重试改变。
  - `-13 GN_MEM_UNAVAILABLE`＝「是该块的字节，但此刻内核够不着」：manager 关闭、镜像命名的链不可打开/已失效；**可能已写入前缀**，只能逐 span 发现（`:199-210`）。
  - 读侧 `nativeOutcome`（`MemoryBlockDB.java:779-793`）把 `-12` 归为 `NATIVE_OUTCOME_GAP`（预期缺口，不算 fallback），其余归故障。
- **结构路径的事实**：`mem_struct.rs` **不产生这两个码**（grep 无匹配）。它的拒绝是 `-2`（前置条件/`mem_illegal`）、`-9`（key 池）、`-14`（行非法）、`-1`（句柄/plan drift/二次 commit）以及表/链入口原样上抛的码。因此 `tryNativeStructure` 中 `:549-551` 的 `-12/-13 → return false → Java oracle` 是**继承来的误置**：它把一个"不会发生的内核事实"翻译成"让 Java 重写块结构"。
- **正确处置**：
  1. `-12/-13` 在结构路径统一视为**内核/镜像错误**，显式失败并附 `gn_last_error` 诊断，不回 Java。
  2. `-1`（`GN_MEM_BAD_HANDLE`，`:546-548`）当前 latch + false，同样改显式失败；latch 仅用于避免反复重试，不改变失败语义。
  3. `-2` 前置条件拒绝保持 `IllegalArgumentException`（O3），C4 后 1:1 ByteMapped split 不再是拒绝。
  4. 因 `-13` 可能已写入前缀（commit 顺序 `:1825-1886` 无跨链原子），显式失败必须同时让后续读看到一致状态；D7 残余需在 C2b 判据里以 O4/O5 覆盖，不得靠"回 Java 再写一遍"掩盖。

### 4.3 `getBlockDBNative` 代际不等 / 未命中的正确内核处置

- **未命中（`found==0`, `block_id=-1`）**：`gn_mem_find_block` 的契约明确定义为**成功结果**（`mem_addr_index.rs:432-455`；头文件 `:2116`）。壳应在开关开且索引一致时直接返回 null（`getBlockDB` 的 Java 二分查找只服务开关关/测试树）。把 miss 当"回退信号"会让同一地址被两套解析器各判一次，O2 对拍失去意义。
- **代际不等 / find 期间移动**：`nativeAddrIndexGeneration` 与内核 `gn_mem_addr_index_generation` 比较两次（`MemoryMapDB.java:856-865`），是 O5 torn-view 检测。当前交回 Java 二分 = 用另一份可能过期的数据替代内核的"拒绝回答"。正确语义是：
  - 内核在**一次调用内部**原子地快照开始/结束代际，不一致则返回 `invalid_state`（显式失败）或由壳受控重推索引后**重试一次**（不可无限重试，也不能静默换源）；
  - 实现可复用 `GnMemAddrBlock.reserved0`（偏移 2 的 u16，现恒 0）携带 lookup 状态——无布局变化；或新增 `gn_mem_find_block_consistent(bm, space_id, offset, expected_gen, out)`——append-only 新导出 + bump（§5 D-1）。
- **block_id → Java 对象**：按 `blocks` 的 `getID()` 还原（`MemoryMapDB.java:870-874`）是句柄/身份记账，符合薄壳规则；`lastBlock`（`:803-805`）属既有身份缓存，须在门禁白名单显式登记，不能借 C2 扩大成语义缓存。
- **无效索引的发布方**：`pushNativeAddrIndex` 在 `initializeBlocks()` 末尾原子替换（`MemoryMapDB.java:428-486`），`invalidateCache` 先 `invalidateNativeAddrIndex(all)` 再 `reloadAll()` 重推。C2 不改这条发布链，只改"读到不一致时怎么办"。

### 4.4 写路由 `canRouteWriteToNative` 四类段 + `maxBufferSize` 跨链切分下沉

| 段 | Java 写层链 | 内核现状 | 下沉处置 |
|---|---|---|---|
| **FileBytes** | `FileBytesSubMemoryBlock.putBytes` → `FileBytes.putBytes` → `layeredBuffers[i].put`（`FileBytes.java:331-370`） | `gn_mem_put_into` + `plan_write` 按 `GnMemFileBytesChain` 重定向到 layered 链，未分配节点从 original 预填（`ffi_mem.rs:856-899`、`:3497-3572`）；但壳 `canRouteWriteToNative` 把所有 FileBytes 排除（`:846-848`） | 删除壳的门；让 `plan_write` 决定；层已被写时用 C2d 的 FileBytes-live 镜像表述权威链 |
| **Uninitialized** | 抛 `MemoryAccessException("Attempted to write to an uninitialized block")`（`UninitializedSubMemoryBlock.java:63-65`） | `plan_write` 以 -12 拒绝（`:858-867`），不分配链 | 内核 -12 → 壳抛同型同文异常；不得以 `-12` 当 gap 再走 Java |
| **mapped** | `ByteMappedSubMemoryBlock.putBytes` → `ByteMappingScheme.setBytes` → `memMap.setBytes(源地址)` 递归（`ByteMappedSubMemoryBlock.java:125-145`） | `rejectMappedWrite` 在壳先显式失败（`MemoryBlockDB.java:527-532`）；内核 `plan_spans` 对 mapped -12 | C2 保持显式失败；C5 下沉比例编码/地址重入/bit-mapped 逐位后由内核完成重入写 |
| **unrouted（无 native 窗口）** | 由具体 `SubMemoryBlock` 对象在 Java 侧处理（镜像里是 `SUB_KIND_UNROUTED`，chain=-1，`MemoryBlockDB.java:1042-1049`） | `plan_spans` 对 Unrouted -12（`:795-802`），从不服务 | C2d 让"曾有权威链但被写"的段重新可表述；真正无链的段仍由内核显式拒绝 |

- **`maxBufferSize` 跨链切分的等价性**：
  - Java：`maxBufferSize = layeredBuffers[0].length()`（= layer size，`FileBytes.java:125`、`:355`），`dbBufferIndex = offset / maxBufferSize`、`localOffset = offset % maxBufferSize`、`writeLen = min(maxBufferSize-localOffset, n)`，逐层推进（`:360-368`）。
  - 内核：`getNativeSegments` 已按 layer 把跨层子块切成多个 span（`FileBytesSubMemoryBlock.java:83-96`，每段 `chain_base=withinLayer`）；`put_layered` 再用 `layer_nodes(start, end, data_space, layer_size)`（`:3512`）按数据节点切分，对未分配节点先从 original 预填再写（`:3522-3554`）；`gn_chained.put` 负责链内跨节点。
  - 结论：**语义等价但切分粒度不同**（Java 按 layer size，内核按 data node）；判据必须是逐字节对拍而非代码同构。C2e 的矩阵要覆盖 offset/len 跨 layer 边界、跨 data-node 边界、首末层与单节点层。
- **跨块写循环**：`MemoryMapDB.setBytes` 的预扫描（`:2144-2162`）与逐块写（`:2167-2176`）须由 `gn_mem_put_bytes_at` 在内核内完成（与读侧 `gn_mem_get_bytes_at` 对偶），壳只保留一次 FFI 与错误映射；这是 A5 需要新导出的根因。

---

## 5 需 owner 裁决的点

| # | 问题 | 影响单元 | 选项与代价 |
|---|---|---|---|
| **D-1** | ABI 形态与 minor bump：是否新增 `gn_mem_put_bytes_at` / consistent-find 导出？FileBytes-live 用新 wire kind(=6) 还是改 `GnMemSub` 增字段？`GnMemAddrBlock.reserved0` 可否语义化为 lookup status？ | C2a/C2c/C2d/C2e | (a) 全部 append-only 新导出 + 结构体追加 + bump 到 `0x0001_0004`（同步 `NativeMemoryView.EXPECTED_MINOR=3`、头文件、`check-header-exports.ps1` 基线）——最符合 append-only 纪律，代价是一次全量 ABI 复核；(b) 尽量复用保留字段/wire 枚举、只 bump 一次或不 bump——省事，但"保留字段语义化算不算 ABI 变更"须明文裁定，否则薄壳门禁与 header 工具无法机械判定 |
| **D-2** | 结构路径「内核不可用 / `-1`/`-12`/`-13`」的产品异常类型与时机（O3）：`UnsupportedOperationException`（A18 同型）还是 `IOException`/`MemoryAccessException`？ | C2b | 需固定异常类、消息、抛出点；影响现网可观察行为与 O3 对拍文本 |
| **D-3** | 跨块读遇块内 `Uninitialized` span 的内核表示：新增 status（如 `GN_CROSS_READ_UNINITIALIZED=4`）还是复用 `NOT_SERVED` 由 shell 抛异常？是否允许 -12 出参带 span 种类/位置？ | C2c | 新增 status 是宏追加（无 bump）；新增出参结构体则并入 D-1 bump；复用 `NOT_SERVED` 最省但会与 mapped 的"显式失败"语义混同，O3 难对拍 |
| **D-4** | 薄壳门禁白名单：是否登记 `lastBlock` 身份缓存、`ensureNativeReadImages`/`ensureNativeImage` 镜像预挂载、代际记账、句柄映射为例外？ | C2f | 白名单过宽门禁失效；过窄则现成实现全部判红，须同步重构；落 `docs/programdb/tools/` 豁免表 |
| **D-5** | C2 与 C5 的过渡口径：C5 落地前，mapped 读/写与 FileBytes-live 未覆盖段采用「显式失败」是否可接受（Q3=b 已把事件/O7 登记后续片，但 mapped 是 D3「T1 收口前必做」）？ | C2c/C2e/C5 排期 | 接受则 C2 可先收口、C5 单独取证；不接受则 C2c/C2e 须等 C5，单元拆分改为合批，代价最大 |
| **D-6** |（事实确认，非新建裁决）结构路径 `-12/-13` 实测不可达，是否同意按 §4.2 把它定义为「内核错误→显式失败」而非「预期 gap→Java oracle」？ | C2b | 若 owner 坚持保留 gap 语义，则必须为 `mem_struct.rs` 新增这些码的产生点并给出可触发语料，否则 C2b 判据无法证伪 |

> D-1、D-2、D-4 阻塞 C2f 出口；D-1 另阻塞 C2d/C2e 开工；D-3 阻塞 C2c 的 Uninitialized 对拍；D-5 决定 C2 与 C5 能否分账；D-6 决定 C2b 的判据写法。Q2=a（C4 overlay 编码）与 Q3=b（事件/O7 后续片）已由 DA186 裁决，本文不重开。

---

## 6 不动的边界

- **不改 `.gbf` / `.prp` 字节布局**；不新增 WAL、不引入第二写者（closeout-spec §6、`t1-target-spec.md` §5.1 注）。
- **不翻 `ghidra.db.nativeMem.enabled` 默认**（`MemoryMapDB.java:278` 保持 `"false"`）；测试期仅用 `native-mem.init.gradle`；翻默认另立发行门槛单。
- **不推翻 DA176/DA186 裁定**：A18 产品内显式失败不改为"终态留 Java"；A11 mapped 为 T1 必迁（C5）；Q1=a 不登记 T1 例外；Q2=a 补 overlay 编码而非产品拒绝；Q3=b 事件 11/14 与 O7 登记后续片。
- **不重做**已判 R 的 A01/A04/A05/A07/A08/A10/A16 与已关账的 U0–U7、G1–G7、D1 批次。
- **不改** `LS-n` 编号、`M1`–`M3` 完成状态、ABI 既有导出签名与 `gn_event` 48B 布局；任何变更走 D-1 裁决后的 append-only + bump。
- **不把 Java 实现当产品能力**：A1–A5 的 Java 算法只允许存在于测试树 oracle；产品侧新增代码只能是编组、边界检查、一次 FFI、错误→异常映射、句柄/身份记账与事件派发。
- **不新增第二份事件派发**：native 提交/写路径的事件只经 `dispatchNativeEvents()`；`fireBlockAdded`/`fireBlockMoved` 等 Java 直发路径按 Q3=b 保持现状，不在 C2 扩大。

---

## 7 复用的证据面与工具（不新造）

- 无 JVM：`dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`；掩码/逐字节比较 `run-ls1-d4-bytecompare.ps1` + `ls1-d4-mask-check.ps1` + `ls1-d4-byte-ranges.ps1`（DA186 Q4=a）。
- 门禁：`check-header-exports.ps1`（基线 `declarations=298 exports=298`）、`check-l1-mem-mapped-zero.ps1`（现 PASS）、`cargo fmt --check`、`cargo test --offline`（`recheck-20261216/`：lib 634 / 全量 843 passed）。
- 现成判据测试：`MemoryBlockNativeReadTest` 13、`MemoryMapAddressIndexNativeTest` 3、`MemoryMapStructureNativeTest` 4、`FileBytesWritePathTest` 6、`MemoryEventDispatchNativeTest` 3、`MemBlockDBTest` 37、`MemoryBlockRecordDiffTest` 7、`NativeMemoryViewTest` 14、`MappedBlockExplicitFailureTest` 4、`ByteMappedMemoryBlockTest`（`test.slow`，C5）。
- 新增唯一门禁：`docs/programdb/tools/check-thin-shell-mem.ps1`（closeout-spec §7）；C2f 红跑必须先对 HEAD 报 fail。
- 判据口径：`TEST-*.xml` 四元组；测试期 XML 会被后续运行覆盖，随跑随取（D1 contract §0）。

---

## 8 本文自检

- A 类六处逐条给出文件:行、职责、触发、内核现成能力/真实缺口、Q1=a 处置与 ABI/bump 影响（§2）。
- C2 拆成 C2a–C2f，逐单元给出范围/依赖/判据/红绿矩阵/无 JVM 证据/oracle 对拍/风险并标了并行性（§3）。
- 四个特别分析点逐项落字（§4）。
- owner 裁决点 D-1…D-6 与不动边界分列（§5/§6）。
- 全文只读、无代码改动、无默认开关改动、无 `.gbf` 布局改动、无发号排期、无第二写者/WAL。
