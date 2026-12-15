# LS-1 D6：U2 遗留未取证项补齐（2026-12-16）

状态：**证据补齐（D6 部分闭环）**——只新增测试与日志，不改生产代码、不改 ABI、不改 `.gbf` 布局、不 commit（由 lead 提交）。
依据：`docs/programdb/design/t1-ls1-u2-address-block-design.md` §7、`ls1/CONTRACT.md` §4 D6、`docs/programdb/design/t1-ls1-closeout-spec.md` §3 C3。

## 1. 新增测试

- `native/ghidra-native/tests/mem_addr_index_d6_no_jvm.rs`（8 测）——仅用既有 ABI：`gn_mem_set_addr_index` / `gn_mem_find_block` / `gn_mem_addr_set_ranges` / `gn_mem_addr_index_generation` / `gn_mem_invalidate_cache`（`GnMemBlockDesc` / `GnMemAddrBlock` / `GnMemAddrRange`）：
  - `d6_signed_negative_offsets_cross_zero_and_coalesce`：有符号 space（flags bit2）负偏移与跨 0 区间、区间合并；
  - `d6_signed_extremes_end_at_i64_max`：有符号近顶块（end 到 `i64::MAX`）不溢出；
  - `d6_unsigned_end_at_u64_max_does_not_wrap_to_zero`：无符号近顶块（end 到 `u64::MAX`）不回绕到 0；
  - `d6_unsigned_space_uses_unsigned_block_order`、`d6_space_ids_order_unsigned`：无符号空间/space id 排序口径；
  - `d6_mixed_signed_and_unsigned_spaces_in_one_index`：同一索引混装有符号/无符号 space；
  - `d6_overlay_like_space_ids_are_independent`：独立 space id 的 overlay 类空间命中互不串；
  - `d6_addr_set_view_snapshot_and_generation_semantics`：`gn_mem_addr_set_ranges` 视图快照与 `gn_mem_addr_index_generation` / `gn_mem_invalidate_cache` 代际语义。
- `native/ghidra-native/tests/addr_map_key_order_no_jvm.rs`（4 测）——走已提交 `gn_addr_map_*` C ABI，AMAP v1 snapshot blob：
  - `d6_get_key_ram_keys_are_monotone_across_base_boundary`：RAM key 跨 base 边界与近顶偏移单调；
  - `d6_get_key_range_pairs_span_bases_in_order`：跨 base 范围键成对有序、探测/小缓冲约定（`-9`）；
  - `d6_get_key_register_and_stack_tags_and_decode_round_trip`：register/stack 类型标签与解码往返（stack 负偏移键序）；
  - `d6_get_key_match_and_create_statuses`：MATCH 未映射 base → `STATUS_INVALID`、CREATE → `STATUS_NEED_CREATE`，absolute 编码同序。

## 2. 取证读数（lead 复跑，日志 `logs/`）

| 套件 | 结果 | 日志 |
|---|---|---|
| `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_addr_index_d6_no_jvm` | `test result: ok. 8 passed; 0 failed; 0 ignored` | `logs/d6-addr-index.log` |
| `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test addr_map_key_order_no_jvm` | `test result: ok. 4 passed; 0 failed; 0 ignored` | `logs/d6-key-order.log` |

过程中修复测试自身一处 blob 编码笔误（`stack_max` 误写 4 字节 i32，AMAP v1 头为 i64 → `gn_addr_map_open` 报 `-4`）；修正后 4/4 通过，未发现生产代码 bug。首跑 8 测中 1 处期望值笔误（signed 块 end 应为 `-0x81`）已修正，8/8 通过。

## 3. 残余（仍登记，不伪造）

- `getKey` 的脚本可见**调用顺序 / 缓存副作用**不经该 ABI 暴露：`getKey` 值级可观察面（编码/范围/解码）已由 `addr_map_key_order_no_jvm.rs` 钉住，调用顺序/缓存语义仍为残余，未申请新导出。
- `allAddrSet` 的 Java 视图身份语义：已通过 `gn_mem_addr_set_ranges` 的快照/代际语义取证；Java `AddressSetViewAdapter` 身份对象层面不在本 ABI 内（属壳侧行为，由既有 Java 测试覆盖）。
- 无生产代码、ABI、`.gbf`、开关默认改动。
