# W0 接口冻结：LS-2 多 worktree 并行（2026-12-17）

- 基线：`7a9032e2`（= master `bb2ed437` + LS-1 收口 docs `DA198–DA202`）
- owner：W0（`ls2/core`）；本文只冻结**接口**，不含实现
- 规则（沿用 DA192 先例）：ABI 头 `include/ghidra_native_db.h` **append-only**，只由 W0 落声明；
  `GN_ABI_VERSION` 现值 `0x0001_0006`（`native/ghidra-native/src/lib.rs:64`）**不 bump**；
  不新增错误码（复用 `-1/-2/-4/-9/-14` 与表/链既有码）；不改既有结构体与既有导出签名；不改 `.gbf` 布局。

## 1 冻结结论

| 导出 | lane | 来源 | 处置 |
|---|---|---|---|
| 无新增 | W1（`ls2/rust-code`） | 行/历史编解码、迭代归并、`GN_EV_CODE_*` 事实面均已有导出 | 不新增 |
| 无新增 | W2（`ls2/rust-store`） | DBK-1 是 `key_shape`/Var-key 内部行为（`btree/fieldkey.rs`），键账目已由 `gn_table_alloc_key`/`gn_table_clear_keys` 覆盖 | 不新增 |
| `gn_mem_struct_add_block` | W4（`ls1/c11`） | `t1-target-spec.md` §9.2.1 A02；`t1-ls1-closeout-spec.md` §9.5 | **冻结如下** |

## 2 `gn_mem_struct_add_block` 冻结签名

```c
/* T1 LS-1 C11 (A02): create one block row and its sub rows, register the
 * block's own range in the Address Map table, and produce exactly one
 * GN_EV_MEM_BLOCK_ADDED (11) fact. Append-only; GN_ABI_VERSION unchanged. */
GN_API int32_t gn_mem_struct_add_block(gn_handle bm,
                                       uint64_t blocks_table,
                                       uint64_t subs_table,
                                       uint64_t addr_map_table,
                                       gn_handle addr_map,
                                       const gn_mem_block_row_v3 *row,
                                       int32_t sub_count,
                                       const gn_mem_sub_row_v3 *subs,
                                       int64_t block_key,        /* 0 = 内核分配 */
                                       const int64_t *sub_keys,  /* NULL 或 sub_count 项，0 = 分配 */
                                       int32_t *out_block_id,
                                       int64_t *out_sub_keys);   /* NULL 或 sub_count 项 */
```

| 参数 | 归属 | 约束 |
|---|---|---|
| `bm` | 既有 | 事件队列所属的 `gn_handle`（同 `gn_mem_struct_plan`） |
| `blocks_table` / `subs_table` | 既有 | V3 `Memory Blocks` / `Sub Memory Blocks` 表句柄 |
| `addr_map_table` | 既有 | `Address Map` 表句柄（复刻 `updateAddressMapForAllAddresses`） |
| `addr_map` | 既有 | `gn_addr_map_open` 的地址图快照句柄，用于 `gn_addr_map_key_range` 编码；实现若不需要该句柄，W4 报 W0 删参 |
| `row` | 既有结构 | `gn_mem_block_row_v3`，name/comments/source 为 UTF-8 字节 |
| `subs[sub_count]` | 既有结构 | V3 sub 行；`parent_id` 由内核按最终块键重写 |
| `block_key` | 新增语义 | `0` = 内核分配；非 0 = 使用调用方给的键 |
| `sub_keys` | 新增语义 | 可选池；`NULL` 表示全部内核分配 |
| `out_block_id` / `out_sub_keys` | 新增语义 | 回填实际使用的键 |

**语义顺序**（与 Java `createBlockBody` 逐条对应，失败不得留半写状态）：

1. 参数校验（`row==NULL`、`sub_count<0`、`out_block_id==NULL` → `-4`）；
2. 分配块键与 sub 键（复用 `gn_table_alloc_key`，不自造递增）；
3. 编码并写块行（`row_codec_memory` 的 V3 编码器）、写 sub 行（`parent_id` 重写）；
4. 按 `gn_addr_map_key_range` 计算块范围键并写入 `addr_map_table`；
5. 生产**恰好一条** `GN_EV_MEM_BLOCK_ADDED`，地址走 `(space<<48)|offset` 编码，`visible` 取当前 eventsEnabled 快照；
6. 更新地址集/树投影（`mem_addr_index` 既有原语）。

## 3 W0 的接线点（不属叶 lane）

| 位置 | 变更 |
|---|---|
| `include/ghidra_native_db.h` | 落上述声明（append-only，`GN_ABI_VERSION` 不变） |
| `ghidra/program/database/NativeEventDispatcher.java` | 注册 kind `11` 处理器 → 发产品 `MEMORY_BLOCK_ADDED`（可见才发，不可见计入 suppressed）；删掉「kind 11 无内核生产者」注释 |
| `ghidra/program/database/mem/MemoryMapDBBase.java` | 新增 `public void fireBlockAddedFromNative(MemoryBlock)`（一行转发既有 private `fireBlockAdded`），供 dispatcher 跨包调用 |
| `ghidra/program/database/mem/MemoryMapDBAdapterV3Base.java` | 建块行写切换到 `gn_mem_struct_add_block`（Java 只留对象缓存/事件 old-new）；该文件属 W0 hub，叶 lane 不得改 |
| `db/mod.rs` / `lib.rs` | 只在需要重导出时改；`GN_ABI_VERSION` 不动 |

**生成物边界（实测，2026-12-17）**：`mem/MemoryMapDB.java`、`mem/MemoryMapDBAdapterV3.java`、`mem/MemoryBlockDB.java` 首行带
「生成物，禁止手改。来源：ghidra.proxy.manifest/1 …」，由 `docs/programdb/tools/proxygen/ProxyGen.java` 依
`docs/programdb/proxy/manifest/ls1-memory-v1.json` 生成。因此 W0 的 kind 11 接线**不得**新增生成类成员：
`MemoryMapDBBase` 已是 `MemoryMapDB` 的父类，W0 把 `fireBlockAddedFromNative` 放在 **Base** 上（public，继承可见），
`NativeEventDispatcher` 经 `MemoryMapDB` 实例调用即可，**不改 manifest、不改 proxy/**、不手改生成物**。
`MemoryMapDBWire` 为手写 helper，可按需加转发；`MemoryMapDBAdapterV3Base` 也是手写件。

## 4 非目标

- 不实现 DA199（`findBytes`/`match`/多字节读）与 A3（投影 key 创建下沉）。
- 不改 DA126 登记的反向/多区间归并，不改 DA184 登记的 LS-2b 索引 tie-break。
- 不动 proxy 生成物与 C9 门禁脚本（W5）。
