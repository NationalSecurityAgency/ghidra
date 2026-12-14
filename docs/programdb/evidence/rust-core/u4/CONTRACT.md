# T1 LS-1 U4（A12）块结构操作实现契约

范围：`MemoryMapDB.split` / `join` / `convertToInitialized` / `convertToUninitialized` /
`removeBlock` 的 Rust 内核落点（设计 `docs/programdb/design/t1-ls1-u4-block-structure-design.md`）。
只改 Rust 与头文件，未碰 Java / .gbf 布局 / 开关默认 / `GN_ABI_VERSION`（仍是 `0x0001_0002`），未 `git commit`。

## 1. 改动文件

| 文件 | 性质 | 内容 |
|---|---|---|
| `native/ghidra-native/src/db/mem_struct.rs` | 新增（1860 行） | plan/commit/abort、rebuild、操作规则、plan 注册表、2 个单元测试 |
| `native/ghidra-native/tests/mem_struct_no_jvm.rs` | 新增（1629 行） | 18 个无 JVM 测试（r0–r14、r4b、abort、null/未知操作） |
| `native/ghidra-native/src/db/mod.rs` | 追加一行 | `pub mod mem_struct;`（在 `mem_addr_index` 之后） |
| `native/ghidra-native/src/db/ffi_mem.rs` | 尾部追加 | `pub(crate) fn struct_image_subs(bm, block_id)`（:3116）与 `pub(crate) fn struct_attached_blocks(bm)`（:3140），复用既有镜像解码，不改动既有区段 |
| `native/ghidra-native/include/ghidra_native_db.h` | 尾部追加 | 1 段 U4 声明块（:2173–2352），既有区段未动 |

新增导出（4 个，声明与 `#[no_mangle] extern "C"` 一一对应）：

| 导出 | 位置 |
|---|---|
| `int32_t gn_mem_struct_plan(gn_handle bm, const GnMemStructPlanRequest *request, GnMemStructResult *out)` | 头文件 :2339，`mem_struct.rs:1395` |
| `int32_t gn_mem_struct_commit(gn_handle bm, uint64_t plan, int32_t *out_new_block)` | 头文件 :2343，`mem_struct.rs:1569` |
| `int32_t gn_mem_struct_abort(gn_handle bm, uint64_t plan)` | 头文件 :2346，`mem_struct.rs:1719` |
| `int32_t gn_mem_rebuild_from_tables(gn_handle bm, uint64_t blocks_table, uint64_t subs_table, int32_t *out_blocks)` | 头文件 :2348，`mem_struct.rs:1747` |

新增结构体 / 常量（全部新建，未改写既有布局）：

| 名称 | sizeof | 用途 |
|---|---|---|
| `GnMemStructOp` | 32 | 操作种类 + 地址/长度/块 id/flags/mirror 输入 |
| `GnMemStructMutation` | 48 | 一次行写入/删除的描述（表、key、key_kind、block_id、子块三元组） |
| `GnMemStructEvent` | 32 | 有序事件描述（kind、地址、长度、block/second） |
| `GnMemStructResult` | 48 | plan 返回值：`plan` 句柄、mutations/events 数组、块数、`rebuild`（是否需调 `gn_mem_rebuild_from_tables`）、`mirror_action`、`needed_keys` |
| `GnMemStructBlockReq` | 96 | 调用方给出的块快照（`gn_mem_block_row_v3 row` + 子行数组 + key 池） |
| `GnMemStructPlanRequest` | 96 | plan 入参：op、space_flags、gbyte 钩子、block 快照、两张表句柄、key 池 |

宏常量：`GN_MEM_STRUCT_SPLIT/JOIN/TO_INITIALIZED/TO_UNINITIALIZED/REMOVE`、
`GN_MEM_STRUCT_MUT_PUT_BLOCK/PUT_SUB/DELETE_BLOCK/DELETE_SUB`、
`GN_MEM_STRUCT_KEY_EXISTING/FRESH_BLOCK/FRESH_SUB`、`GN_MEM_STRUCT_TABLE_BLOCKS/SUBS`、
`GN_MEM_STRUCT_MIRROR_NONE/RELOAD/DETACH/RELOAD_BOTH/RELOAD_AND_DETACH_SECOND`、
`GN_MEM_STRUCT_EVENT_SPLIT/JOINED/CHANGED/BYTES_CHANGED/REMOVED`、`GN_MEM_STRUCT_NEW_BLOCK (-1)`。

## 2. 实现要点

- **两段式**：`plan` 只读两张表 + 镜像，校验 Java 前置条件（含异常文案与顺序，见 `mem_struct.rs:818-845`、`:1023-1046`、`:1161-1260`），产出 `GnMemStructResult`（mutations / events / mirror_action / needed_keys）与内部 plan 句柄；**不写行、不开链、不改镜像**。`commit` 先逐行重读快照（drift ⇒ `-2`，`plan_drift`），再按固定顺序执行：链操作（create+fill / split / append）→ 重写子行 → 写块行 → 删子行 → 删块行 → 镜像 reload/detach → 释放结构丢弃的链（open+delete+close，仅在镜像释放之后，`mem_struct.rs:1688-1702`）→ 置 `committed`。
- **子行是权威**：planner 从 `Sub Memory Blocks` 表现读子行并校验其按 `block_offset` 铺满 `[0, LENGTH)`（不铺满 ⇒ `-14`），不信任 `GnMemStructBlockReq` 里的子行（`block row/first_key` 只用于定位块）。子行覆盖率有上界 `MAX_SUBS = 1 << 20`。
- **链的顺序**：Buffer split（offset 在子块内）⇒ 原链 `split` 得新链（源链被截断为 offset、新链 1 个 owner），新子行 `data1` 由 commit 回填；Buffer join ⇒ `append` 吸收源链并标记源 handle 过期；to-initialized ⇒ 每条新链 create 后按 0 填充（`gn_chained_put`），to-uninitialized / remove ⇒ 旧链进 `free_chains`。
- **行操作顺序与 Java 一致**：split 改原块行（LENGTH=offset）+ 新块行（`name+".split"`、start=splitAddr、length=L-offset、同 flags、comments/source NULL）；join 先把 newBlock 行写为合并后的长度，再删除被并入块行；to-initialized 先写块行再写子行；remove 先删子行行再删块行。
- **结果占用期**：`plan` 句柄常驻注册表，`GnMemStructResult` 指向的数组在 `abort` 前有效（commit 后仍有效）；commit 成功后可再 `abort` 释放数组；重复 commit ⇒ `-1`；未知/已释放句柄 ⇒ `-1`；句柄属于别的 bm ⇒ `-2`。
- **镜像**：`MIRROR_RELOAD` 用 plan 里的子块数组调 `gn_mem_reload`（由 `put_image` 递增 generation 并清 `block_addr`/`span_keys`，待壳重推投影）；`MIRROR_DETACH` 调 `gn_mem_detach`；join 的 `RELOAD_AND_DETACH_SECOND` 对应 Java `memBlock2.detachNativeImage()`。`gn_mem_rebuild_from_tables` 重读两表重建全部镜像，块行已不存在的镜像被 detach（对齐 `initializeBlocks()`），返回重建块数。
- **key 池**：新块/新子行 key 由调用方经 `gn_table_alloc_key` 预先分配后传入（`fresh_block_keys` / `fresh_sub_keys`）；R4b 断言 key 池不足时 plan 直接拒绝（`-9`），不写任何行。
- **错误码只复用**：`0` 成功；`-2` 参数非法/前置条件拒绝/plan drift；`-9` 数组容量或 key 池不足；`-14` 行或子行编码非法/子行不铺满；`-1` 未知句柄/重复 commit/非法 abort；`-101` 内部错误（panic 捕获）。**未新增错误码**。

## 3. 与设计稿的偏差及理由

| 设计稿 | 实现 | 理由 |
|---|---|---|
| §4.2 `gn_mem_struct_plan(bm, op:*const GnMemStructOp, out)`；`commit(bm, result_handle)` | `plan(bm, request:*const GnMemStructPlanRequest, out)`；`commit(bm, plan, out_new_block)` | 需要把两张表句柄、key 池、调用方块快照与 `space_flags`/`gbyte` 一起送入；`out_new_block` 让 split 的新块 key 可直接使用。plan 句柄即原设计的 result_handle，语义不变。 |
| §4.4 `gn_mem_rebuild_from_tables(bm) -> i32`（返回块数） | `gn_mem_rebuild_from_tables(bm, blocks_table, subs_table, out_blocks) -> i32` | 内核不持有表句柄缓存，表由调用方传入（与 plan 同源）；块数经出参返回以免与错误码 0 混淆。 |
| §4.2 mutation 携带行字节载荷 | `GnMemStructMutation` 只携带描述（表、key、key_kind、block_id、子块三元组） | plan 不持有整行字节；commit 用 plan 内部的行对象重新编码，避免调用方伪造行内容绕过解码校验。 |
| §4.2 abort「幂等」 | 未知/已释放句柄 abort 返回 `-1`；对已 commit 的 plan abort 返回 `0` 并释放数组 | `-1` 是既有码且语义清楚（句柄不存在）；重复 abort 第二次必然落到「未知句柄」，按 `-1` 处理并记录在测试 `abort_releases_a_plan_without_writing`。 |
| §4.3/R4 支持 1:1 byte-mapped split | **拒绝**（`-2`，`"Split of a byte-mapped block with a 1:1 scheme needs the overlay ..."`，`mem_struct.rs:840-844`） | 1:1 映射块的新子行需要 overlay 编码器把新链编进 overlay 地址，该 ABI 尚不在 U2 范围内；见第 5 节未覆盖项。byte-mapped 非 1:1 与 bit-mapped 的拒绝与 Java 原文一致。 |
| §4.5 事件由 U7 消费 | commit 不触发任何 Java 监听器；events 只是有序描述 | U7 边界（设计 §4.5 自己写明）。mirror_action 同样只是描述。 |
| §2.4 remove 包含 `removeFromAllAddressSet` 与 `setEventsEnabled(false)` 窗口 | 只做行/链/镜像删除，不动地址集 | 地址集归 U0/U7；内核无 Java 事件使能窗口。 |
| 无 | `GnMemStructPlanRequest.gbyte`（0 = 真实 `1<<30`） | 测试钩子：R9 需要验证 1 GiB 分段与 16 GiB 上限而不分配 GB 级内存；生产调用传 0。 |
| 无 | FileBytes 子行的链 id 从当前镜像取（V3 子行只带 FileBytes id 与 offset） | `Sub Memory Blocks` 行没有链 id 列；镜像缺失时该子行拒绝（`-2`）。 |

## 4. 钉住的不变量

1. plan 失败（任何非 0 返回）后两张表、链、镜像与 `needed_keys` 之外的所有出参都不变（测试 r4、r4b、r8、r14 逐一断言行数、行字节与镜像读值）。
2. 子行铺满 `[0, LENGTH)` 且不重叠是任何操作的前提；不满足 ⇒ `-14`，不产生写。
3. commit 的链/行/镜像顺序固定：链 → 子行写 → 块行写 → 子行删 → 块行删 → 镜像 → 释放旧链；旧链只在其 owner 镜像释放之后才 `open+delete+close`。
4. `put_image` 递增 generation 并清投影键；commit 后任何读取都从新镜像/链走，跨旧缝读取逐字节等于拼接前的两段（r13）。
5. `GN_ABI_VERSION` 不变、错误码集合不变、既有结构体/导出未改。
6. `mem_addr_index` 的 U3 修复（lookup 抽出、`hi()` 溢出）未被触碰。

## 5. 测试与日志

命令（全部实际执行，日志在 `docs/programdb/evidence/rust-core/u4/logs/`）：

| 步骤 | 命令 | 结果 | 日志 |
|---|---|---|---|
| 红 | `cd native/ghidra-native; cargo test --offline --test mem_struct_no_jvm` | **失败**，`error[E0432]: unresolved import ghidra_native::db::mem_struct`，EXIT=101 | `logs/red.log` |
| 绿（U4） | `cargo test --offline --test mem_struct_no_jvm` | **ok. 18 passed; 0 failed**，GREEN_EXIT=0 | `logs/green.log` |
| lib | `cargo test --offline --lib` | **ok. 629 passed; 0 failed**，LIB_EXIT=0 | `logs/lib.log` |
| 全量 | `cargo test --offline` | **ALL_EXIT=0**（abi_declarations 1 passed；mem_struct_no_jvm 18 passed；其余套件全绿） | `logs/all.log` |
| 格式 | `cargo fmt --check` | 退出码 0 | `logs/fmt.log` |
| 头文件 | `powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-header-exports.ps1` | `declarations=290 exports=290`，`RESULT PASS`，EXIT=0（基线 286/286，+4） | `logs/header-check.log` |

用例 → R/O 判据：

| 用例（`tests/mem_struct_no_jvm.rs`） | 覆盖 | 判据 |
|---|---|---|
| `r0_structure_abi_is_the_wire_format`（:688） | 结构体尺寸/偏移/宏值 | ABI 固定 |
| `r1_split_mid_buffer_makes_two_blocks_two_chains`（:743） | R1 | O1/O2 |
| `r2_split_on_sub_boundary_only_reparents`（:859） | R1 边界（不切链，子行重挂） | O1/O2 |
| `r3_split_keeps_file_bytes_chain_and_advances_the_offset`（:902） | R1 FileBytes | O1/O2 |
| `r4_split_refusals_leave_the_tables_and_images_alone`（:946） | R4 拒绝列表（起点、OTHER overlay、bit-mapped、byte-mapped 非 1:1、超出边界、mapped 拒绝） | O1/O2/O6 |
| `r4b_plan_refuses_a_short_key_pool_before_writing`（:1023） | key 池不足 `-9`，零写 | O2 |
| `r5_join_of_two_uninitialized_blocks_merges_the_rows`（:1041） | R5 | O1/O2 |
| `r6_buffer_join_merges_below_the_limit_and_keeps_two_rows_above_it`（:1093） | R6（`GBYTE` 上限合并/不合并） | O1/O2/O6 |
| `r7_file_bytes_join_merges_only_a_contiguous_same_object_pair`（:1179） | R7 | O1/O2 |
| `r8_join_refusals_match_the_oracle_messages`（:1249） | R8（mapped、初始化性不一致、不连续） | O1/O6 |
| `r9_to_initialized_cuts_gbyte_segments_and_fills_them`（:1302） | R9（GBYTE 分段 + `initial_value` 填充 + 子行重写 + CHANGED/BYTES_CHANGED 事件） | O1/O2 |
| `r10_to_uninitialized_drops_the_rows_and_the_chain`（:1360） | R10（删行/删链；Uninitialized 读回 0） | O1/O2 |
| `r11_remove_deletes_rows_chains_and_the_image`（:1413） | R11（行/链/镜像删除，读回 `-12`） | O1/O2 |
| `r12_rebuild_reloads_every_image_from_the_tables`（:1468） | R12（两表全量重建，含镜像缺失块 detach） | O1/O2/O6 |
| `r13_reads_after_join_cross_the_old_seam_byte_for_byte`（:1513） | R6/R13 跨缝读取 | O1/O2 |
| `r14_structural_plans_never_widen_the_write_refusals`（:1538） | U2/U3 写拒绝不被结构操作放宽 | O2/O6 |
| `abort_releases_a_plan_without_writing`（:1580） | abort 语义（未 commit 释放、二次 `-1`、commit 后释放） | O2 |
| `plan_rejects_a_null_request_and_an_unknown_operation`（:1604） | 入参非法 `-2` | O2 |

## 6. 未覆盖项 / 交接

1. **ByteMapped 1:1 split 未实现**（plan 返回 `-2`）：需要 overlay 链编码（把子行链落到 overlay 地址）的 ABI，属 U2/U5 范围；请 U5/壳层接入时补该分支或由 owner 决定挂牌。
2. **removeBlock 不维护地址集**：`removeFromAllAddressSet` 的等价物留给 U0/U7（设计 §1.2/§4.5）。
3. **状态镜像与 Java 事件的最终落地由壳负责**：commit 只产出 `mirror_action` 与有序 events；split 的 `fireBlockSplit` / convert 的 `fireBlockChanged`+`fireBytesChanged(start, (int)size)` / remove 的 `fireBlockRemoved` / join 的 `fireBlocksJoined` 需要壳按 events 触发。
4. **非事务**：commit 中途若某张表写失败，已完成的写不回滚（与 Java 侧落盘顺序同构，且未引入事务）；恢复路径是 `gn_mem_rebuild_from_tables` 或 JVM 侧按两表重建。drift 检查只覆盖「plan 之后、写之前」。
5. 未取证项（来源设计 §7.3）：`convertToUninitialized` 的 FIXME（清除已初始化块内指令）不在本单元；`MemoryBlockDB.split` 对 `Comments/Source` 置 NULL 已按 oracle 实现但仅按 `memory_block_row` 行编码验证。
6. 锁分层：commit 持有 `PLANS` 锁期间调用表/链/镜像入口（既有模式与 U1–U3 相同），无跨模块新锁，不改动 `ffi_mem`/`ffi_table` 的锁顺序。`mem_struct.rs` 内部 `ffi_body` 捕获 panic 并返回 `-101`，未知句柄/损坏 plan 不会跨 FFI 传播 panic。

## 7. owner 已知的小修（来自红→绿过程，供 review 对照）

- 测试 `r0`：`GnMemStructBlockReq` 实测 96 字节（`gn_mem_block_row_v3` 72 字节），断言按 96/72 修正。
- 测试 `r9` 的 key 池经 `gn_table_alloc_key` 预分配；该入口在行尚未插入时重复返回同一 key，故 key 池在插入测试行后再分配（测试内注释）。
- `r8` 中 gap 块 192 改为 Buffer 行以让「初始化性不一致」先于「不连续」命中（Java 检查顺序如此）。
- 测试 `r10`/`r12` 的 Uninitialized 读回是 `Ok(零)` 而非 `-12`（`plan_read` 对 Uninitialized 不拒绝，写路径才拒绝）。
