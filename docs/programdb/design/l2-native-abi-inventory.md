# LS 公共底座清点：native ABI 现状与可扩展范围

状态：**只读调查，产品代码零改动**（未提交、未 push）。本文只登记事实、冲突、追加规则建议与阻碍点，不构成开工决定。
日期：2026-12-07。
worktree：`d:\prog\github\ghidra-l2code`；分支 `l2/code`，基线 `master@459cd0dfc5`。
对照分支：`l1/mem@9109e91254`（用户指定），以及该分支当前 HEAD `b9d54795f2`（比 9109 多 5 个提交，见 §8）。

> 本 worktree 工作区当前有另一个会话正在实现的 UC-C1（未跟踪文件：`native/ghidra-native/src/db/address_map.rs`、`ffi_address_map.rs`、`Ghidra/Framework/DB/src/main/java/db/NativeAddressMap.java`、`NativeAddressMapTest.java`，以及 `db/mod.rs` 的两行注册）。本文只读这些文件，未做任何修改。

路径约定：`native/...` = `native/ghidra-native/...`；`DB/...` = `Ghidra/Framework/DB/...`。

标注约定：`[事实]` 代码可核对；`[推断]` 由事实推出的判断；`[裁决]` 需要用户拍板。

---

## 0. 结论摘要

- **[事实] 当前 ABI 是「一个 DLL、多套独立句柄表、多套并行错误命名空间」的拼装体，而不是一个统一 ABI。** 5 个域（bfile/bmgr/table/changemap/recovery/version）各自维护 `static HANDLES`，句柄数值都从 `(slot<<32)|1` 起，数值空间完全重叠；跨域误传句柄不会报错，而会静默命中另一域的对象。
- **[事实] `ghidra_native_db.h` 已落后于实现：170 个 FFI 导出中 21 个没有头文件声明**（9 个 UC-C1 地址映射 + 4 个 bmgr 视图 + 5 个 chained 结构操作 + 3 个 table 定位读）。头文件既不是构建输入，也没有符号一致性测试。
- **[事实] ABI 版本号从未按文档策略递增**：`GN_ABI_VERSION` 仍是 `0x00010000`，而 bfile/bmgr/chained/table 等大量纯新增已经落地。Java 各客户端只校验主版本，次版本事实上没有语义。
- **[事实] build-id 是整个 DLL 的 SHA-256 精确匹配**（`build.gradle` 生成资源，Java 逐类校验）。任何一片新增导出都要求同时重建 Java 资源，不存在「同主版本、不同切片」的兼容窗口。
- **[事实] mem 分支的 `-1/-2` 与 crate 通用表真的冲突，`-12` 不冲突**；`-12` 在 crate 中根本没有定义（mem 注释里「`-12` 也是 `GN_E_NO_SUCH_ELEMENT`」是错的，`-5` 才是）。mem 分支 HEAD 又新增了 `-13`。
- **[推断] 阻碍切片迁移的头号问题不是业务逻辑，而是共享底座缺失**：每个 Java 后端起类都复制一份 DLL 定位 + build-id + `SymbolLink` + 错误映射；`NativeDll` 只在 mem 分支为 `db` 包内两个客户端临时抽出，`db.buffers` 与 UC-C1 仍在复制。

---

## 1. ABI 版本与 build-id 校验机制

### 1.1 版本号

| 事实 | 位置 |
|---|---|
| `GN_ABI_VERSION = 0x0001_0000`，`gn_abi_version()` 直接返回它 | [lib.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/lib.rs#L24-L25)、[lib.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/lib.rs#L53-L59) |
| 版本策略文档：主版本变化 = 破坏性变更；次版本变化 = 只新增函数；Java 启动只校验主版本 | [l0-abi-draft.md](file:///D:/prog/github/ghidra-l2code/docs/programdb/design/l0-abi-draft.md#L281-L287) |
| 所有 Java 客户端都只看 `abi >>> 16`（主版本 == 1） | [NativeKernelLoader.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/buffers/NativeKernelLoader.java#L124-L130)、[NativeBufferMgrBackend.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java#L355-L363) 等 |

**[事实] 次版本从未递增**：`gn_abi_version()` 仍是 `0x00010000`，尽管 L0 bfile、L0 bmgr、C1 chained、L1 table、L1′ session/view 都是在其之后新增的。因此「次版本 = 只新增函数」目前是纸面约定，没有实际能力。

**[裁决] 两种收口方式二选一**：
1. 承认「次版本恒为 0，符号集合由 build-id 精确锁定」——则删除次版本语义，头文件只作声明清单；
2. 恢复次版本语义——每片新增时 `GN_ABI_VERSION` 次版本 +1，并让 Java 的 `tryLoad` 按次版本记录能力位。

按现状（build-id 已精确锁死整包）方案 1 更诚实，但需要在文档中明确「不要再用次版本判断能力」。

### 1.2 build-id

| 环节 | 机制 | 位置 |
|---|---|---|
| 生成 | Gradle 任务对产出的 `ghidra_native.dll` 计算 SHA-256，写成 classpath 资源 `ghidra_native_build.properties`，键 `ghidra.native.kernel.sha256` | [build.gradle](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/build.gradle#L7-L14)、[build.gradle](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/build.gradle#L46-L66) |
| 发布 | 资源目录挂到 `:DB` 的 main resources；`processResources` 依赖生成任务与 DLL 拷贝 | [build.gradle](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/build.gradle#L103-L116) |
| 运行时 | 每个 Java 客户端读资源、对实际 DLL 重新 SHA-256、忽略大小写比较；缺失或不一致 → `WARN` + `available=false`，退回纯 Java | 例：[NativeKernelLoader.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/buffers/NativeKernelLoader.java#L150-L207)；[NativeAddressMap.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/NativeAddressMap.java#L214-L244) |
| 额外自检 | 仅 `NativeKernelLoader` 做 `gn_native_ping(0x1234)`（回显 `0x486E`）；其余客户端只做 `gn_abi_version` 主版本 | [NativeKernelLoader.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/buffers/NativeKernelLoader.java#L132-L140) |

**[事实] 三个结构性问题**：
1. **build-id 是整包哈希，不是切片/符号级**：任一片新增导出都会改变哈希；旧 Java 资源 + 新 DLL 必然被拒。多片并行开发时无法「只合入某片」，只能整包重建。
2. **`ghidra_native_db.h` 不是构建输入**：`cargoBuild` 的 `inputs` 只列了 `ghidra_native.h`（[build.gradle](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/build.gradle#L16-L19)），`packageNativeRelease` 也只拷贝 `ghidra_native.h`（[build.gradle](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/build.gradle#L76-L102)）。
3. **没有 cbindgen、没有导出/声明一致性测试**：头文件手写（[ghidra_native_db.h](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L1-L18) 开头自述），漂移不可被 CI 发现。下面的 21 个未声明导出就是证据。

---

## 2. 导出全集（按域）

### 2.0 统计

| 域 | 当前树实现数 | `ghidra_native_db.h` 声明 | 备注 |
|---|---:|---:|---|
| 诊断（diagnostics） | 4（`lib.rs`） | 3（`gn_native_ping` 只在 `ghidra_native.h`） | `gn_abi_version` / `gn_last_error` / `gn_last_error_kind` / `gn_native_ping` |
| `gn_bfile_*` | 27 | 27 | L0 缓冲区文件 |
| `gn_bmgr_*` | 44 | 40 | 4 个视图/共享计数导出未声明 |
| `gn_chained_*` | 15 | 10 | 5 个结构操作（M2）未声明 |
| `gn_changemap_*` | 9 | 9 | B1 |
| `gn_recovery_*` | 25 | 25 | B2 |
| `gn_version_handler_*` | 10 | 10 | B3 |
| `gn_table_*` | 18 | 15 | 3 个定位/锚定读未声明 |
| `gn_session_*` | 13 | 13 | L1′ 原型 |
| `gn_addr_map_*` | 9（UC-C1 未提交） | 0 | 未提交，属并行会话 |
| `gn_mem_*` | 5（`l1/mem` 分支） | 0 | 头文件完全未登记 |
| **合计（l2/code 当前树）** | **174**（170 FFI + 4 lib） | 约 156 | 21 个实现未声明 |

**[事实] 21 个「实现存在、头文件无声明」符号**：
- `gn_addr_map_open / reload / encode / encode_absolute / decode / key_range / close / dispose / live_count`（9，未提交）
- `gn_bmgr_get_shared_handles / pin_buffer / unpin_buffer / create_buffer_view`（4）
- `gn_chained_set_size / split / append / shape / tables`（5）
- `gn_table_first_key_in_range / last_key_in_range / iter_open_anchored`（3）

### 2.1 诊断与通用约定

| 符号 | 签名 | 返回 / 句柄 |
|---|---|---|
| `gn_abi_version` | `uint32_t gn_abi_version(void)` | `major<<16\|minor`，当前 `0x00010000` |
| `gn_last_error` | `const char *gn_last_error(void)` | thread-local UTF-8，永不 NULL，库持有 |
| `gn_last_error_kind` | `int32_t gn_last_error_kind(void)` | 本线程最后一次错误码，0 = 无 |
| `gn_native_ping` | `int32_t gn_native_ping(int32_t seed, int32_t *out_echo)` | 链接烟测，`*out = seed ^ 0x5A5A` |

公共结构：
- `typedef uint64_t gn_handle`，`GN_NULL_HANDLE == 0`（[ghidra_native_db.h](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L42-L63)）。
- `gn_buf { int32 id; uint8 empty; uint8 dirty; uint8 _pad[2]; uint8 *data; uint32 data_len; }`（[L144-L151](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L144-L151)）。
- `gn_monitor { gn_cancel_fn is_cancelled; void *ctx; }`（[L122-L130](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L122-L130)）。
- `gn_table_statistics { int32 buffer_count, size, interior_node_count, record_node_count, chained_buffer_count; }`（[L680-L686](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L680-L686)）。
- `gn_old_record_fn`：`int32 (*)(void *ctx, int64 key, const uint8 *body, int32 body_len)`（[L781-L782](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L781-L782)）。

### 2.2 `gn_bfile_*`（27，句柄域 = bfile 私有表）

头文件 [§1.3 L153-L238](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L153-L238)；实现 [ffi_bfile.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bfile.rs#L338-L338)。

| 符号 | 签名（省略统一 `int32_t` 返回） | 备注 |
|---|---|---|
| `gn_bfile_create` | `(const char *path_utf8, int32 buffer_size, gn_handle *out)` | 新建；`buffer_size` 受 Java 约束 |
| `gn_bfile_open` | `(const char *path_utf8, uint8 read_only, gn_handle *out)` | 打开 |
| `gn_bfile_close` | `(gn_handle f)` | 关闭文件，槽保留为 closed |
| `gn_bfile_dispose` | `(gn_handle f)` | 幂等释放槽 |
| `gn_bfile_set_path` | `(gn_handle f, const char *path_utf8)` | rename 后重指路径 |
| `gn_bfile_delete` | `(gn_handle f, uint8 *out_ok)` | 删除磁盘文件 |
| `gn_bfile_is_read_only` | `(gn_handle f, uint8 *out)` | |
| `gn_bfile_set_read_only` | `(gn_handle f, uint8 read_only, uint8 *out_changed)` | `out_changed` 可空 |
| `gn_bfile_get_buffer_size` | `(gn_handle f, int32 *out)` | |
| `gn_bfile_get_index_count` | `(gn_handle f, int32 *out)` | |
| `gn_bfile_get_file_id` | `(gn_handle f, int64 *out)` | |
| `gn_bfile_set_file_id` | `(gn_handle f, int64 file_id)` | 内存态，写头时落盘 |
| `gn_bfile_set_buffer_count` | `(gn_handle f, int32 count)` | 内存态 |
| `gn_bfile_get` | `(gn_handle f, int32 index, gn_buf *inout)` | `data` 调用方分配，长度须 == buffer_size |
| `gn_bfile_put` | `(gn_handle f, int32 index, const gn_buf *in)` | 只读 `in->data` |
| `gn_bfile_get_free_indexes` | `(gn_handle f, int32 *buf, uint32 cap, uint32 *out_len)` | 两段式 |
| `gn_bfile_set_free_indexes` | `(gn_handle f, const int32 *idx, uint32 len)` | |
| `gn_bfile_put_free_block` | `(gn_handle f, int32 index, int32 next_index)` | `-1` 结束链 |
| `gn_bfile_truncate` | `(gn_handle f, int32 index_count)` | |
| `gn_bfile_get_param` | `(gn_handle f, const char *name_utf8, int32 *out)` | 缺失 → `-5` |
| `gn_bfile_set_param` | `(gn_handle f, const char *name_utf8, int32 value)` | |
| `gn_bfile_clear_params` | `(gn_handle f)` | |
| `gn_bfile_get_param_names` | `(gn_handle f, char *buf, uint32 cap, uint32 *out_bytes, uint32 *out_count)` | 两段式，packed NUL |
| `gn_bfile_set_param_order` | `(gn_handle f, const char *names, uint32 count)` | Java 传入 Hashtable 顺序 |
| `gn_bfile_clone` | `(gn_handle f, const char *dest_path_utf8, const gn_monitor *mon)` | 可取消 |
| `gn_bfile_peek` | `(const char *path_utf8, int32 index, gn_buf *inout)` | 无句柄 |
| `gn_bfile_poke` | `(const char *path_utf8, int32 index, const gn_buf *in)` | 无句柄 |

### 2.3 `gn_bmgr_*`（44，句柄域 = bmgr 私有表）

头文件 [L240-L431](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L240-L431)；实现 [ffi_bmgr.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bmgr.rs#L270-L431)。

| 符号 | 签名（省略统一 `int32_t` 返回） | 备注 |
|---|---|---|
| `gn_bmgr_open` | `(const char *source_path_utf8, int32 requested_buffer_size, int64 approx_cache_size, int32 max_undos, gn_handle *out)` | path 可 NULL |
| `gn_bmgr_close` | `(gn_handle bm)` | `dispose(false)`，槽保留 closed |
| `gn_bmgr_dispose` | `(gn_handle bm)` | 幂等，tombstone |
| `gn_bmgr_get_buffer_size` | `(gn_handle bm, int32 *out)` | |
| `gn_bmgr_get_lock_count` | `(gn_handle bm, int32 *out)` | |
| `gn_bmgr_get_pin_stats` | `(gn_handle bm, int32 *out_pinned, uint64 *out_epoch)` | |
| `gn_bmgr_get_shared_handles` | `(gn_handle bm, int32 *out)` | **[实现未声明]** |
| `gn_bmgr_is_corrupted` | `(gn_handle bm, uint8 *out)` | 只报粘滞标志 |
| `gn_bmgr_set_corrupted_state` | `(gn_handle bm)` | |
| `gn_bmgr_set_pin_limit` | `(gn_handle bm, int32 limit)` | 0 关闭并冲刷 |
| `gn_bmgr_unpin_all` | `(gn_handle bm)` | |
| `gn_bmgr_get_index_count` | `(gn_handle bm, int32 *out)` | |
| `gn_bmgr_get_allocated_count` | `(gn_handle bm, int32 *out)` | |
| `gn_bmgr_get_free_count` | `(gn_handle bm, int32 *out)` | |
| `gn_bmgr_get_buffer` | `(gn_handle bm, int32 id, gn_buf *inout, int32 *out_id, uint8 *out_empty, uint8 *out_dirty)` | 取回后 dirty 恒 0 |
| `gn_bmgr_create_buffer` | `(gn_handle bm, gn_buf *inout, int32 *out_id)` | |
| `gn_bmgr_release_buffer` | `(gn_handle bm, int32 id, const gn_buf *in, uint8 dirty, uint8 empty)` | dirty/empty 由调用方决策 |
| `gn_bmgr_pin_buffer` | `(gn_handle bm, int32 id, uint8 **out_ptr, int32 *out_len, uint8 *out_empty)` | **[实现未声明]** 返回 native 借出指针 |
| `gn_bmgr_unpin_buffer` | `(gn_handle bm, int32 id, uint8 copied, const gn_buf *input, uint8 dirty, uint8 empty)` | **[实现未声明]** |
| `gn_bmgr_create_buffer_view` | `(gn_handle bm, int32 *out_id, uint8 **out_ptr, int32 *out_len)` | **[实现未声明]** |
| `gn_bmgr_delete_buffer` | `(gn_handle bm, int32 id)` | |
| `gn_bmgr_at_checkpoint` | `(gn_handle bm, uint8 *out)` | |
| `gn_bmgr_checkpoint` | `(gn_handle bm, uint8 *out_ok)` | |
| `gn_bmgr_undo` | `(gn_handle bm, uint8 redoable, uint8 *out_ok)` | |
| `gn_bmgr_redo` | `(gn_handle bm, uint8 *out_ok)` | |
| `gn_bmgr_clear_checkpoints` | `(gn_handle bm)` | |
| `gn_bmgr_set_max_undos` | `(gn_handle bm, int32 max_undos)` | |
| `gn_bmgr_get_max_undos` | `(gn_handle bm, int32 *out)` | 返回 maxCheckpoints（含 +1） |
| `gn_bmgr_has_undo` | `(gn_handle bm, uint8 *out)` | |
| `gn_bmgr_has_redo` | `(gn_handle bm, uint8 *out)` | |
| `gn_bmgr_get_undo_count` | `(gn_handle bm, int32 *out)` | |
| `gn_bmgr_get_redo_count` | `(gn_handle bm, int32 *out)` | |
| `gn_bmgr_get_mod_count` | `(gn_handle bm, int64 *out)` | |
| `gn_bmgr_is_changed` | `(gn_handle bm, uint8 *out)` | |
| `gn_bmgr_modified_since_snapshot` | `(gn_handle bm, uint8 *out)` | |
| `gn_bmgr_reset_modified_since_snapshot` | `(gn_handle bm)` | |
| `gn_bmgr_get_cache_stats` | `(gn_handle bm, int64 *hits, int64 *misses, int32 *low_water, int32 *cache_size, int32 *buffers_on_hand)` | |
| `gn_bmgr_reset_cache_stats` | `(gn_handle bm)` | |
| `gn_bmgr_get_status_info` | `(gn_handle bm, char *buf, uint32 cap, uint32 *out_len)` | 两段式 |
| `gn_bmgr_cleanup_old_cache_files` | `(void)` | 无句柄 |
| `gn_bmgr_can_save` | `(gn_handle bm, uint8 *out)` | 损坏时 0 而非失败 |
| `gn_bmgr_save` | `(gn_handle bm, const char *out_path_utf8, const gn_monitor *mon)` | 传路径，不传目标句柄 |
| `gn_bmgr_save_as` | `(gn_handle bm, const char *out_path_utf8, const gn_monitor *mon)` | |
| `gn_bmgr_get_free_indexes` | `(gn_handle bm, int32 *out, uint32 cap, uint32 *out_len)` | 两段式 |

### 2.4 `gn_chained_*`（15；无独立句柄，键 = bm 句柄 + firstBufferId）

头文件 [L313-L357](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L313-L357) 只声明了 M1 的 10 个；M2 的 5 个只在实现里（[ffi_chained.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_chained.rs#L340-L490)）。

| 符号 | 签名 | 备注 |
|---|---|---|
| `gn_chained_create` | `(gn_handle bm, int32 size, int32 *out_id)` | 注册一条链并返回首节点 id |
| `gn_chained_open` | `(gn_handle bm, int32 buffer_id)` | 可重入，owner +1 |
| `gn_chained_close` | `(gn_handle bm, int32 buffer_id)` | owner −1，最后一次移除 |
| `gn_chained_delete` | `(gn_handle bm, int32 buffer_id)` | 释放所有节点，忽略 owner |
| `gn_chained_length` | `(gn_handle bm, int32 buffer_id, int32 *out_len)` | 不触页 |
| `gn_chained_get` | `(gn_handle bm, int32 buffer_id, int32 offset, uint8 *dst, int32 len)` | |
| `gn_chained_put` | `(gn_handle bm, int32 buffer_id, int32 offset, const uint8 *src, int32 len)` | |
| `gn_chained_get_byte` | `(gn_handle bm, int32 buffer_id, int32 offset, uint8 *out_byte)` | |
| `gn_chained_put_byte` | `(gn_handle bm, int32 buffer_id, int32 offset, uint8 value)` | |
| `gn_chained_get_into` | `(gn_handle bm, int32 buffer_id, int32 offset, int32 dst_plane_id, int32 dst_offset, int32 len)` | 写进调用方已 pin 的页 |
| `gn_chained_set_size` | `(gn_handle bm, int32 buffer_id, int32 new_size, int32 preserve_data)` | **[实现未声明]** |
| `gn_chained_split` | `(gn_handle bm, int32 buffer_id, int32 offset, int32 *out_id)` | **[实现未声明]** |
| `gn_chained_append` | `(gn_handle bm, int32 buffer_id, int32 src_id)` | **[实现未声明]** |
| `gn_chained_shape` | `(gn_handle bm, int32 buffer_id, int32 *out /*6 fields*/)` | **[实现未声明]** |
| `gn_chained_tables` | `(gn_handle bm, int32 buffer_id, int32 *dst, int32 cap, int32 *out_len)` | **[实现未声明]** 容量不足返回 `-4` |

### 2.5 `gn_changemap_*`（9，句柄域 = changemap 私有表）

头文件 [L433-L485](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L433-L485)；实现 [ffi_changemap.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_changemap.rs#L66-L143)。

| 符号 | 签名 | 备注 |
|---|---|---|
| `gn_changemap_create_write` | `(uint64 *out_handle, const char *file_path, int64 old_file_id, int64 old_index_cnt, int32 old_version, int64 new_file_id, int64 new_index_cnt)` | 存在则校验后更新 |
| `gn_changemap_open_read` | `(uint64 *out_handle, const char *file_path, int64 target_file_id, int64 target_index_cnt)` | 校验 magic/id |
| `gn_changemap_set_param_order` | `(uint64 handle, const char *names, uint32 count)` | Java 传入顺序 |
| `gn_changemap_buffer_changed` | `(uint64 handle, int64 index, int32 empty)` | empty≠0 清位 |
| `gn_changemap_get_mod_data` | `(uint64 handle, uint8 *out_data, int64 out_cap, int64 *out_len)` | 两段式 |
| `gn_changemap_is_valid_for` | `(uint64 handle, int64 target_file_id, int32 *out_valid)` | |
| `gn_changemap_close` | `(uint64 handle, const gn_monitor *monitor)` | tmp+rename；取消被吞为 OK |
| `gn_changemap_abort` | `(uint64 handle)` | 不发布 |
| `gn_changemap_dispose` | `(uint64 handle)` | 幂等 |

### 2.6 `gn_recovery_*`（25，句柄域 = recovery 私有表）

头文件 [L487-L576](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L487-L576)；实现 [ffi_recovery.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_recovery.rs#L76-L189)。

| 符号 | 签名 | 备注 |
|---|---|---|
| `gn_recovery_create_write` | `(uint64 *out_handle, const char *file_path, int64 source_file_id, int32 index_count, int32 buffer_size)` | 初始 invalid |
| `gn_recovery_invalidate` | `(const char *file_path, int64 source_file_id, int32 index_count, int32 buffer_size)` | 无句柄 |
| `gn_recovery_open_write` | `(uint64 *out_handle, const char *file_path, int64 source_file_id)` | |
| `gn_recovery_open_read` | `(uint64 *out_handle, const char *file_path)` | |
| `gn_recovery_is_valid_for` | `(uint64 handle, int64 source_file_id, int32 *out_valid)` | |
| `gn_recovery_get_timestamp` | `(uint64 handle, int64 *out_timestamp)` | |
| `gn_recovery_get_source_id` | `(uint64 handle, int64 *out_source_id)` | |
| `gn_recovery_get_index_count` | `(uint64 handle, int32 *out_count)` | |
| `gn_recovery_set_index_count` | `(uint64 handle, int32 count)` | |
| `gn_recovery_set_free_index_list` | `(uint64 handle, const int32 *indexes, uint32 len)` | |
| `gn_recovery_put_buffer` | `(uint64 handle, int32 source_id, const uint8 *data, uint32 data_len)` | len 须 == buffer_size |
| `gn_recovery_get_buffer` | `(uint64 handle, int32 source_id, uint8 *out_data, uint32 out_cap, uint32 *out_len, uint8 *out_found)` | 两段式 |
| `gn_recovery_remove_buffer` | `(uint64 handle, int32 source_id)` | |
| `gn_recovery_get_buffer_indexes` | `(uint64 handle, int32 *out_indexes, uint32 out_cap, uint32 *out_count)` | 两段式，bucket 序 |
| `gn_recovery_get_free_index_list` | `(uint64 handle, int32 *out_indexes, uint32 out_cap, uint32 *out_count)` | 两段式 |
| `gn_recovery_get_user_params` | `(uint64 handle, char *out_names, uint32 out_cap, uint32 *out_bytes, uint32 *out_count)` | packed NUL |
| `gn_recovery_get_user_param` | `(uint64 handle, const char *name_utf8, int32 *out_value)` | 缺失 `-5` |
| `gn_recovery_set_user_param` | `(uint64 handle, const char *name_utf8, int32 value)` | |
| `gn_recovery_clear_user_params` | `(uint64 handle)` | |
| `gn_recovery_get_parameter_names` | `(uint64 handle, char *out_names, uint32 out_cap, uint32 *out_bytes, uint32 *out_count)` | 含保留键 |
| `gn_recovery_set_parameter_order` | `(uint64 handle, const char *names, uint32 count)` | |
| `gn_recovery_close` | `(uint64 handle, const gn_monitor *monitor)` | 取消可重试 |
| `gn_recovery_close_cancellable` | `(uint64 handle, const gn_monitor *monitor)` | 序列化期间也轮询 |
| `gn_recovery_dispose` | `(uint64 handle)` | 幂等 |
| `gn_recovery_apply` | `(uint64 recovery, gn_handle bm, const gn_monitor *monitor)` | 唯一双句柄；锁序 recovery→bm |

### 2.7 `gn_version_handler_*`（10，句柄域 = version 私有表）

头文件 [L578-L648](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L578-L648)；实现 [ffi_version.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_version.rs#L80-L196)。

| 符号 | 签名 | 备注 |
|---|---|---|
| `gn_version_handler_open` | `(uint64 *out_handle, const char *const *paths, uint32 count, int64 target_file_id, int32 target_ver, int32 orig_ver)` | `count == target_ver-orig_ver` |
| `gn_version_handler_get_original_file_id` | `(uint64 handle, int64 *out)` | |
| `gn_version_handler_get_original_buffer_count` | `(uint64 handle, int32 *out)` | |
| `gn_version_handler_get_free_indexes` | `(uint64 handle, int32 *buf, uint32 cap, uint32 *out_len)` | 两段式 |
| `gn_version_handler_get_old_parameter_names` | `(uint64 handle, char *buf, uint32 cap, uint32 *out_bytes, uint32 *out_count)` | 两段式 |
| `gn_version_handler_get_old_parameter` | `(uint64 handle, const char *name_utf8, int32 *out)` | 缺失 `-5` |
| `gn_version_handler_get_old_buffer` | `(uint64 handle, int32 index, uint8 *data, uint32 cap, uint32 *out_size, int32 *out_id, int32 *out_empty)` | 两段式 |
| `gn_version_handler_get_forward_mod_map` | `(uint64 handle, uint8 *buf, uint32 cap, uint32 *out_len)` | 两段式 |
| `gn_version_handler_close` | `(uint64 handle)` | 幂等 |
| `gn_version_handler_dispose` | `(uint64 handle)` | 幂等 |

### 2.8 `gn_table_*`（18，句柄域 = table engine 注册表）

头文件 [L650-L859](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L650-L859)；实现 [ffi_table.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_table.rs#L184-L859)；生产句柄注册表 [btree/engine.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/btree/engine.rs#L56-L88)。

| 符号 | 签名 | 备注 |
|---|---|---|
| `gn_table_open` | `(gn_handle bmgr, int32 root_buffer_id, uint8 key_type, int32 schema_version, const uint8 *field_types, int32 field_types_len, gn_handle *out_table)` | 绑定 bmgr，生命周期内不关闭它 |
| `gn_table_close` | `(gn_handle table)` | 幂等，连带关所有 cursor |
| `gn_table_dispose` | `(gn_handle table)` | 幂等，未知句柄也 OK |
| `gn_table_get` | `(gn_handle table, int64 key, uint8 *out_body, int32 out_cap, int32 *out_len, uint8 *out_found)` | 缺失 → 0/found=0；太小 `-9` |
| `gn_table_put` | `(gn_handle table, int64 key, const uint8 *body, int32 body_len, int32 *out_root_buffer_id, uint8 *out_inserted)` | |
| `gn_table_put_observed` | 同上 + `gn_old_record_fn observer, void *ctx` | upcall，见 §5 |
| `gn_table_has` | `(gn_handle table, int64 key, uint8 *out_found)` | |
| `gn_table_delete` | `(gn_handle table, int64 key, int32 *out_root_buffer_id, uint8 *out_deleted)` | |
| `gn_table_iter_open` | `(gn_handle table, int64 min_key, int64 max_key, int64 start_key, uint8 start_inclusive, uint8 direction, uint8 *out_page, int32 out_page_cap, int32 *out_bytes, int32 *out_count, uint8 *out_has_more, gn_handle *out_cursor)` | 页信封 `[key:i64be][len:i32be][body]` |
| `gn_table_iter_next_page` | `(gn_handle cursor, uint8 direction, uint8 *out_page, int32 out_page_cap, int32 *out_bytes, int32 *out_count, uint8 *out_has_more)` | |
| `gn_table_iter_close` | `(gn_handle cursor)` | 非幂等 |
| `gn_table_read_at` | `(gn_handle table, int64 min_key, int64 max_key, int64 start_key, uint8 start_inclusive, uint8 direction, int32 max_records, uint8 *out_page, int32 out_page_cap, int32 *out_bytes, int32 *out_count, uint8 *out_has_more, gn_handle *out_cursor)` | `max_records==1` 不建 cursor |
| `gn_table_read_window` | `(gn_handle cursor, uint8 direction, int32 max_records, uint8 *out_page, int32 out_page_cap, int32 *out_bytes, int32 *out_count, uint8 *out_has_more)` | |
| `gn_table_first_key_in_range` | `(gn_handle table, int64 min_key, int64 max_key, int64 *out_key, uint8 *out_found)` | **[实现未声明]** |
| `gn_table_last_key_in_range` | `(gn_handle table, int64 min_key, int64 max_key, int64 *out_key, uint8 *out_found)` | **[实现未声明]** |
| `gn_table_iter_open_anchored` | `(gn_handle table, int64 min_key, int64 max_key, int64 anchor, uint8 anchor_inclusive, uint8 *out_page, int32 out_page_cap, int32 *out_bytes, int32 *out_count, uint8 *out_has_more, uint8 *out_has_prev, int32 *out_anchor_index, gn_handle *out_cursor)` | **[实现未声明]** |
| `gn_table_get_statistics` | `(gn_handle table, gn_table_statistics *out_stats)` | |
| `gn_table_is_consistent` | `(gn_handle table, const gn_monitor *monitor, uint8 *out_consistent)` | 失败 = OK + 0，非错误 |

### 2.9 `gn_session_*`（13，句柄域 = 原始 Box 指针 token）

头文件 [L696-L764](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L696-L764)。session 是 L1′ 原型（`ghidra.db.nativeSession.enabled`），语义与对应 `gn_table_*` 相同，省略 cursor 的后续调用由 `gn_table_iter_next_page` / `gn_table_read_window` 继续。

`gn_session_open / close / get / put / put_observed / has / delete / iter_open / read_at / lookup_view / view / view_release / invalidate_views`。

**[事实] session token 不是 slot-map，而是 `Box<Session>` 的裸指针**（[engine.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/btree/engine.rs#L367-L386)；内存引擎同构 [table.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/table.rs#L641-L687)）：`session_open` 返回 `Box::into_raw as u64`，`session_close` 用 `Box::from_raw` 释放；失效只靠 magic 字段。`session_view` 借出的地址在 release/写/失效/close 前有效。

### 2.10 `gn_addr_map_*`（9，UC-C1 未提交，句柄域 = 独立 `Vec<Option<Store>>`）

文件：[ffi_address_map.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_address_map.rs#L1-L419)；Java：[NativeAddressMap.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/NativeAddressMap.java#L47-L107)。**未提交，属并行会话，不在本文修改范围。**

| 符号 | 签名 | 备注 |
|---|---|---|
| `gn_addr_map_open` | `(const uint8 *blob, uint32 len, uint64 *out_handle)` | 句柄 = `index+1`，无 generation |
| `gn_addr_map_reload` | `(uint64 handle, const uint8 *blob, uint32 len)` | 整体替换快照 |
| `gn_addr_map_encode` | `(uint64 handle, int32 rank, int32 type, int64 offset, uint32 flags, int64 namespace, int32 index_op, int64 *out_key, int32 *out_status)` | 相对语义 |
| `gn_addr_map_encode_absolute` | 同上 | 绝对语义 |
| `gn_addr_map_decode` | `(uint64 handle, int64 key, int64 *out_offset, int32 *out_kind, int32 *out_base_index, int64 *out_namespace, uint32 *out_flags)` | |
| `gn_addr_map_key_range` | `(uint64 handle, start 5 字段, end 5 字段, uint8 absolute, int64 *out_pairs, uint32 cap, uint32 *out_count)` | 两段式 |
| `gn_addr_map_close` | `(uint64 handle)` | 置 None |
| `gn_addr_map_dispose` | `(uint64 handle)` | `close` 的别名 |
| `gn_addr_map_live_count` | `(uint32 *out)` | 诊断 |

### 2.11 `gn_mem_*`（`l1/mem` 分支，5）

来源：`git show 9109e91254:native/ghidra-native/src/db/ffi_mem.rs`（该提交尚无 `-13`）；`b9d54795f2` 已扩到 4 个错误值。

| 符号 | 签名 | 返回 |
|---|---|---|
| `gn_mem_attach` | `(uint64 bm, int32 block_id, const GnMemSub *subs, int32 count)` | `int32` 状态 |
| `gn_mem_reload` | 同上 | `int32` 状态 |
| `gn_mem_detach` | `(uint64 bm, int32 block_id)` | `int32` 状态 |
| `gn_mem_get_into` | `(uint64 bm, int32 block_id, int64 offset, uint8 *out, int64 len)` | **`int64` 字节数**（成功），异常负码 |
| `gn_mem_file_bytes_hits` | `(uint64 bm)` | `uint64` 命中计数 |

`GnMemSub` 24 字节：`uint8 kind; uint8 pad[3]; int32 chain_id; int64 byte_len; int64 block_offset;`（对齐 8）。

---

## 3. 句柄与生命周期约定

### 3.1 编码

- **[事实] 主流编码**：`u64 = (slot_index << 32) | generation`，`generation` 从 1 起、0 非法；`0` 永不发出（[ffi_bfile.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bfile.rs#L167-L194)）。
- **[事实] 头文件 §0 的注释与实现一致**（高 32 = slot，低 32 = generation），但设计草案 `l0-abi-draft.md §3.1` 写反了（低 = slot、高 = gen）。句柄对 C 不透明，只在 Rust 内部有影响，但文档口径需统一。
- **[事实] generation 实际恒为 1**：所有域的 slot 索引单调递增、永不复用；recovery/version 虽然写了「复用则递增 gen」的逻辑，但 `next_index` 只增不减，分支永远走不到。**失效检测的真实机制是「slot 不复用 + closed/tombstone」，不是 generation。**
- **[事实] 每域独立注册表**：

| 域 | 注册表 | 结构 | dispose 后 |
|---|---|---|---|
| bfile | `ffi_bfile.rs:140` | `Mutex<HashMap<u32, Slot>>` | 从 map 移除；后续 `-100` |
| bmgr | `ffi_bmgr.rs:136` | `RwLock<Vec<Slot>>` + tombstone | `bm=None` 保留槽；后续 `-100` |
| changemap | `ffi_changemap.rs:78` | `RwLock<Vec<Slot>>` | 同上 |
| recovery | `ffi_recovery.rs:123` | `RwLock<Vec<Slot>>` | 同上 |
| version | `ffi_version.rs:127` | `RwLock<Vec<Slot>>` | 同上 |
| table | `btree/engine.rs:74` | `Mutex<Handles{tables,cursors}>`，键 = 完整 u64 | `remove` |
| session | `btree/engine.rs:378` | `Box<Session>` 裸指针 token | `Box::from_raw` |
| addr_map | `ffi_address_map.rs:33` | `Mutex<Vec<Option<Store>>>` | 置 `None`，索引 = `handle-1`，无 generation |
| mem | `ffi_mem.rs`（分支） | `Mutex<HashMap<u64, MemStore>>`，键 = **整个 bm 句柄** | 无回收（文档承认） |

**[事实] 数值空间完全重叠**：bfile、bmgr、changemap、recovery、version、table 的第一个句柄都是 `1`。因此 `gn_bfile_create` 返回的 `1` 直接传给 `gn_bmgr_close` 会关闭 bmgr 槽 0，而不是报 `-100`。这是当前 ABI 最危险的隐式约定：**句柄只在产生它的域内有意义，跨域传递是未定义行为而非可检测错误。**

### 3.2 close / dispose 语义矩阵

| 域 | close 后 | dispose 后 | dispose 幂等 | close 幂等 |
|---|---|---|---|---|
| bfile | 槽 `closed=true`，文件关闭；`-3` | 槽移除；`-100` | 是 | 二次 close `-3` |
| bmgr | `try_dispose()`，槽 `closed=true`；`-3`（有未归还视图时 `-7`） | tombstone；`-100` | 是 | 二次 close `-3` |
| changemap | 发布/关闭，槽 `closed=true`；`-3` | 释放槽；`-100` | 是 | 二次 close `-3` |
| recovery | 槽 `closed=true`；`-3` | 释放槽；`-100` | 是 | 二次 close `-3`（失败可重试） |
| version | 槽 `closed=true`；`-3` | 释放槽；`-100` | 是 | 二次 close `OK`（幂等） |
| table | 关表 + 关所有 cursor；`-3` | 释放；`-100` | 是（未知句柄也 OK） | 幂等 |
| session | 无独立 close | `session_close` 直接释放 | **否**（二次释放是 UAF） | — |
| addr_map | `close` = 置 None；`-100` | `dispose` = `close` | 对未知句柄返回 `-100`（非幂等） | 对同一句柄二次 close 返回 OK |

### 3.3 错误码命名空间与冲突

| 值 | 通用名 | 通用含义 | 被哪些域使用 | 冲突 |
|---:|---|---|---|---|
| 0 | `GN_OK` | 成功 | 全部 | — |
| 1 | — | bool true（`out_ok` 等） | bmgr/recovery 等 | 语义是「信息」不是错误 |
| -1 | `GN_E_IO` | I/O / 损坏 | bfile/bmgr/changemap/recovery/version | **mem 用 -1 表示 bad handle** |
| -2 | `GN_E_EOF` | 逾界 / 索引过大 | bfile/recovery | **mem 用 -2 表示 illegal arg** |
| -3 | `GN_E_CLOSED` | 已 close 未 dispose | 全部 | — |
| -4 | `GN_E_ILLEGAL_ARG` | 参数非法 | 全部 | — |
| -5 | `GN_E_NO_SUCH_ELEMENT` | 键/参数不存在 | bfile/changemap/recovery/version | — |
| -6 | `GN_E_CANCELLED` | monitor 取消 | bfile/bmgr/changemap/recovery/table | — |
| -7 | `GN_E_ILLEGAL_STATE` | 状态不允许 / 引擎未链接 / 视图过期 | bmgr/changemap/table/addr_map | — |
| -8 | `GN_E_FILE_NOT_FOUND` | 文件不存在 | version | — |
| -9 | `GN_E_BUFFER_TOO_SMALL` | 输出缓冲不足，需重试 | table | 仅 table 族 |
| -12 | （无通用名） | mem：字节不在本块（FileBytes/mapped），不写 | mem（分支） | **crate 中不存在该值；不冲突** |
| -13 | （无通用名） | mem：native 当前不可用（链过期/关闭），可能留下已写前缀 | mem（分支 HEAD） | 不冲突 |
| -100 | `GN_E_BAD_HANDLE` | 未知/已释放句柄 | 全部 | — |
| -101 | `GN_E_INTERNAL` | panic / 内部错误 | 全部 | — |
| -102 | `GN_E_ABI` | 主版本不匹配 | Java 侧使用 | — |

**[事实] 关于 mem 的三点裁决**：
1. `-1`、`-2` **确实冲突**（值相同、含义不同），Java 必须按入口翻译，不能走通用映射。
2. `-12` **不冲突**：crate 里没有 `-12`；mem 代码注释「`-12` is also `GN_E_NO_SUCH_ELEMENT` (`ffi_bmgr.rs:27-31`)」是错误的——`ffi_bmgr.rs:27-31` 只有 `-1/-6/-3/-7`，`GN_E_NO_SUCH_ELEMENT` 是 `-5`（[ffi_bfile.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bfile.rs#L47-L57)）。需要修注释。
3. `-13`（当前分支 HEAD）同样不冲突，但它是「mem 私有命名空间」的第二个值，意味着 mem 已经事实上另起了一套错误表。

**[事实] 错误常量被复制了 8 份**：每个 `ffi_*.rs` 各定义一份 `const GN_E_*`（见 §2 引用），没有共享的 `error.rs`。任何一处改值不会同步。

### 3.4 panic 映射

- **[事实] 每个 `extern "C"` 体都包在 `catch_unwind` 里**，panic → `set_err("panic", GN_E_INTERNAL)` → 返回 `-101`（[ffi_bfile.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bfile.rs#L59-L70)、[ffi_bmgr.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bmgr.rs#L38-L53)）。
- **[事实] 例外**：
  - `gn_last_error` 捕获 panic 后返回静态空串指针，绝不 re-panic（[lib.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/lib.rs#L61-L67)）。
  - `gn_abi_version` panic 时返回 `GN_E_INTERNAL as u32 = 0xFFFFFF9B`，让 Java 主版本检查失败并回退（[lib.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/lib.rs#L53-L59)）。
  - mem 的 `gn_mem_get_into` 成功类型是 `int64`，panic 时把 `-101` 扩宽成 `int64`（分支文件，见其自身注释）。
- **[推断] `-101` 不允许出现在 G1–G5 门禁中**（`l0-abi-draft.md §2`），但当前没有统一测试保证所有导出在 panic 路径上都走 `catch_unwind`；新增切片需自查。

### 3.5 `gn_last_error()` 的线程语义

- **[事实] thread-local**：`LAST_ERR: RefCell<CString>`、`LAST_KIND: RefCell<i32>`（[lib.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/lib.rs#L32-L39)）。
- 永不 NULL；初始为空串；TLS 已销毁时退回静态 `EMPTY_MSG`（[lib.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/lib.rs#L41-L67)）。
- 指针只在「同一线程下一次设置错误的 `gn_*` 调用」之前有效；成功调用不会清空消息。
- **[事实] 只有一份消息，没有错误栈。** 一次调用里如果发生 upcall（monitor/observer），Java 在 upcall 内再调 native，内层失败会覆盖外层的 `last_error`；外层随后返回自己的错误码时，消息可能已不是外层原因。**新增切片如果有「重入/嵌套调用」场景，必须假设 `gn_last_error` 会被内层覆盖。**
- Java 侧读取时把指针 `reinterpret(4096)` 后扫 NUL（[NativeKernelLoader.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/buffers/NativeKernelLoader.java#L277-L296)），超过 4096 字节的消息会被截断。

---

## 4. 内存与所有权

### 4.1 分配/释放

- **[事实] 唯一由 Rust 分配并借出的长期内存是 `gn_last_error()` 的 thread-local 字符串**（`l0-abi-draft.md §3.4`），调用方不能释放。
- **所有输入/输出缓冲区由调用方分配、调用方持有、调用返回后 Rust 不再保留指针**（bfile `gn_buf.data`、recovery `put/get_buffer`、version `data`、table 页、addr_map blob/key_range、mem `out`）。
- **例外：借出型视图**（调用方不拥有、只借用）：
  - `gn_bmgr_pin_buffer` / `gn_bmgr_create_buffer_view` 返回管理器 cache 内的 `uint8*`，页面保持 locked，直到 `gn_bmgr_unpin_buffer`（[ffi_bmgr.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bmgr.rs#L672-L783)）。
  - `gn_session_view` 返回页镜像内记录的地址，受 session epoch 约束（[ghidra_native_db.h](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L744-L764)）。
  - `gn_session_lookup_view` 只返回 offset/length，不返回地址。
- **[事实] `gn_chained_get_into` 写进调用方已 pin 的页平面**，页仍由调用方 release（[ghidra_native_db.h](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L339-L341)）。

### 4.2 `buffer/arena` 约定（Java 侧）

- bfile/bmgr 用 `gn_buf`：`data` 由 Java 分配（常见是 confined `Arena` 的 `MemorySegment`，或 bmgr 的 per-thread scratch），`data_len` 必须等于 `buffer_size`，否则 `-4 "Bad buffer size"`。
- 表/恢复/版本用裸 `uint8* + cap/len`，Java 用 `Arena` 分配后传入，**每次调用内关闭 Arena**（除 bmgr 的 per-thread scratch 复用）。
- `gn_last_error` 指针用 `Arena.global()` 之外的库内存，不能 `Arena.close` 语义处理。

### 4.3 容量不足的返回约定（三种并存）

| 约定 | 语义 | 使用域 | 典型符号 |
|---|---|---|---|
| **两段式探测** | 输出指针 NULL 或 cap 不足 → 返回 `GN_OK`，只写所需长度/数量，不写数据 | bfile 参数名、bmgr 状态/空闲表、recovery 全部枚举、version 全部两段式、table 的 `out_page=NULL,cap=0` 探测、addr_map `key_range` | `gn_bfile_get_param_names`、`gn_bmgr_get_status_info`、`gn_recovery_get_buffer`、`gn_version_handler_get_old_buffer`、`gn_table_iter_next_page` |
| **`-9 GN_E_BUFFER_TOO_SMALL`** | 返回 `-9`，写所需大小，**不写任何数据**、不移动位置 | table 族（get/iterator/read_at/read_window） | `gn_table_get`、`gn_table_iter_open`、`gn_table_read_at` |
| **`-4 GN_E_ILLEGAL_ARG`** | 容量不足当参数错误 | chained 表镜像 | `gn_chained_tables`（`cap < total` → `-4`） |

**[推断] 新切片必须显式选择一种并写进头文件注释；三种约定并存会让 Java 侧无法抽象出统一的「读入缓冲区」helper。**

### 4.4 部分写

- **[事实] bfile/bmgr/table/recovery/version/addr_map 在「容量不足」和「参数错误」路径上都不写输出**（table 的 `write_page` 先判断 `page.required` 再复制，[ffi_table.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_table.rs#L154-L182)）。
- **[事实] 唯一承认的部分写是 mem 的 `-13`**：链在读某个 span 时失败，可能已写入前缀，Java 必须把 `dst` 视为未定义并重读范围（分支 `ffi_mem.rs` 文档与 `543d9eea56` 提交说明）。`-1/-2/-12` 保证不碰目的地。
- **[推断] `gn_chained_put` / `gn_chained_get` 的区间校验在触碰指针前完成**（头文件 L336-L338），因此越界不会部分写；但 `set_size/split/append` 的内部失败是否回滚没有在头文件层面承诺，需按实现核对。

---

## 5. 线程、回调与锁

### 5.1 线程模型

- **[事实] 同一句柄允许跨线程调用**；每句柄一把 `Mutex`，并发调用排队（`l0-abi-draft.md §3.5`，[ffi_bfile.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bfile.rs#L17-L28)）。
- **[事实] 句柄序列不是原子的**；Java 门面保留自己的 `synchronized`，加锁顺序固定为「先 Java 锁，后 Rust 锁」，不允许反向。
- **[事实] 注册表锁与句柄锁分离**：查表时克隆 `Arc`，释放注册表锁后再取句柄锁（bfile `lookup_cell`/`with_bf` [L196-L224](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bfile.rs#L196-L224)；bmgr [L201-L245](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_bmgr.rs#L201-L245)）。不同句柄互不串行化。
- **[事实] 唯一文档化的跨句柄锁序**是 `gn_recovery_apply`：recovery 句柄 → Bm 句柄，禁止反向（[ghidra_native_db.h](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L496-L505)）。
- **[事实] table 的锁序是「table engine 锁 → Bm 锁」**：`with_engine_mut` 先锁 engine，`with_node_cache` 内再锁 `engine.bm`（[engine.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/btree/engine.rs#L347-L356)、[engine.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/btree/engine.rs#L139-L186)）。table 还通过 `Arc::ptr_eq` 校验 bm 句柄仍指向同一个 `Bm`（[engine.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/btree/engine.rs#L335-L345)）。
- **[事实] 注册表锁实现不统一**：bfile 用 `Mutex`，bmgr/changemap/recovery/version 用 `RwLock`，table 用 `Mutex`。均对 poison 做了 `into_inner()` 恢复。

### 5.2 回调（upcall）

| 回调 | 声明 | 调用线程 | 调用位置 |
|---|---|---|---|
| `gn_cancel_fn`（`gn_monitor.is_cancelled`） | `int32 (*)(void *ctx)` | 调用线程（Rust 不建线程） | `gn_bfile_clone`、`gn_bmgr_save/save_as`、`gn_recovery_close/close_cancellable/apply`、`gn_changemap_close`、`gn_table_is_consistent` |
| `gn_old_record_fn`（observer） | `int32 (*)(void *ctx, int64 key, const uint8 *body, int32 body_len)` | 调用线程 | `gn_table_put_observed` / `gn_session_put_observed`（[ffi_table.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_table.rs#L662-L795)） |

- **[事实] monitor 在调用线程执行**，`ctx` 原样回传；NULL 表示不可取消（[ghidra_native_db.h](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/include/ghidra_native_db.h#L122-L130)）。
- **[事实] Java 侧 monitor 桥接用 ThreadLocal**：因为 FFM upcall stub 不能捕获 Java 对象，`NativeBufferMgrBackend` 把当前 `TaskMonitor` 放进 `ThreadLocal`，回调读它（[NativeBufferMgrBackend.java](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java#L155-L163)、[L535-L560](file:///D:/prog/github/ghidra-l2code/Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java#L535-L560)）。
- **[事实] observer 在 table engine 锁内被调用**：`with_engine_mut` 已持有 `Arc<Mutex<Engine>>`，`put_body_observed_in` 在下降过程中调用 `observer(...)`（[engine.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/btree/engine.rs#L805-L881)）。
  - FFI 注释只写了「observer 可能重入本 ABI 的**另一张表**」（[ffi_table.rs](file:///D:/prog/github/ghidra-l2code/native/ghidra-native/src/db/ffi_table.rs#L763-L766)）。
  - **[推断] 对同一张表的 re-entrant 调用会死锁**（Rust `Mutex` 非重入）；对共享同一个 Bm 的另一张表可重入（锁序相同，bm 未在 observer 期间常驻持有）。**这个约束目前只存在于注释，没有 ABI 级文档和测试。**
- **[推断] upcall 内抛 Java 异常无法跨 FFI 传播**；Java 侧必须在回调里捕获并转成非零返回/状态。

---

## 6. 与 `l1/mem` 分支的差异

### 6.1 `9109e91254` 相对 master 的实际改动

`git diff --stat 459cd0dfc5..9109e91254`：

| 文件 | 变化 |
|---|---|
| `native/ghidra-native/src/db/ffi_mem.rs` | 新增（1104 行，5 个导出） |
| `native/ghidra-native/src/db/mem.rs` | 新增（297 行，纯逻辑 `BlockImage`/`Span`/`SubKind`） |
| `native/ghidra-native/src/db/mod.rs` | +2 行注册 |
| `docs/superpowers/plans/2026-12-07-ls1-mem-m1.md` | 计划文档微调 |
| **`include/ghidra_native_db.h`** | **无改动** |

**[事实] 结论：mem 在 `9109e91254` 时完全没有进公共头文件，也没有 Java 客户端提交。** 它只占用了 Rust 符号与私有错误值。

### 6.2 分支 HEAD `b9d54795f2` 追加的内容

`git log --oneline 9109e91254..b9d54795f2` 有 5 个提交，其中 `543d9eea56`「give mem its own chains and split -12 from -13」和 `e36ef257ad`「L1 native memory view on the kernel mem ABI」带来：

| 变化 | 内容 |
|---|---|
| 错误值 | 新增 `-13 GN_MEM_UNAVAILABLE`；`-12` 收窄为「字节不在本块」；`with_bm` 失败归 `-13` |
| 链所有权 | mem 自己 `chained_ref` / `ChainedBuffer::open` / `chained_register` / `chained_close`，按 block 记录 `owned`，detach/reload/dispose 逐个归还 |
| Rust 注册 | 仍是 `mod.rs` 两行 |
| Java 新增 | `db/NativeDll.java`（178 行，共享的 DLL 定位/build-id/bind）、`db/NativeMemoryView.java`（629 行，FFM 客户端）、`NativeMemoryViewTest.java` |
| Java 重构 | `db/NativeChainedBackend.java` 改为调用 `NativeDll.locate/verifyBuildId/bind`，删掉自己那份约 90 行重复代码 |
| 头文件 | **仍未改** |

### 6.3 mem 已占用的符号与命名空间

- 符号：`gn_mem_attach`、`gn_mem_reload`、`gn_mem_detach`、`gn_mem_get_into`、`gn_mem_file_bytes_hits`。
- 错误值：`-1`（bad handle）、`-2`（illegal arg）、`-12`（not in block）、`-13`（unavailable）、`-101`（panic）。
- 注册表键：**整个 `gn_bmgr` u64 句柄**；依赖「bmgr slot 永不复用、generation 恒为 1」。mem 文档明确写了：**如果将来引入 slot 复用，generation 必须在同一次变更里开始递增，否则两个 manager 会共享一个 store。**
- 生命周期：`MemStore` 不回收；进程内随 `gn_bmgr_open` 次数线性增长（mem 文档接受）。
- 结构体：`GnMemSub`（24 字节，对齐 8），以及 `out` 必须 8 字节对齐的额外 ABI 约束。
- 返回类型破坏：`gn_mem_get_into` 返回 `int64` 字节数，而不是 `int32` 状态。

---

## 7. Java 侧桥接现状

### 7.1 组织方式

- 全部使用 JDK FFM：`Linker.nativeLinker()` + `SymbolLookup.libraryLookup(dll, Arena.ofShared/global)` + `MethodHandle.invokeExact`。
- **没有统一基座**：每个客户端各自实现「定位 DLL → 校验 build-id → 查 `gn_abi_version` → 绑定各自的 MethodHandle 列表 → 维护自己的 `Arena` 与 `closed` 标志」。
- `NativeKernelLoader` 不是共享基座：它只绑定 4 个核心符号（`gn_abi_version`/`gn_last_error`/`gn_last_error_kind`/`gn_native_ping`），供自身诊断用；其他后端不通过它取符号。

### 7.2 每片现状

| Java 类 | 包 | 开关属性（默认 false） | 绑定的符号族 | 共享基座 |
|---|---|---|---|---|
| `NativeKernelLoader` | `db.buffers` | `ghidra.native.kernel.enabled` | 4 个核心 | 无（仅自检） |
| `NativeBufferBackend` | `db.buffers` | `ghidra.db.nativeBuffers.enabled`（旧名 `ghidra.db.native.buffers.enabled`） | `gn_bfile_*`（约 24 个，部分 optional） | 无 |
| `NativeBufferMgrBackend` | `db.buffers` | `ghidra.db.nativeBufferMgr.enabled` | `gn_bmgr_*`（约 41 个）+ 视图 3 个 | 无 |
| `NativeChangeMapBackend` | `db.buffers` | 复用 `ghidra.db.nativeBufferMgr.enabled` | `gn_changemap_*` | 无 |
| `NativeRecoveryBackend` | `db.buffers` | 复用 `ghidra.db.nativeBufferMgr.enabled`（需核对） | `gn_recovery_*` | 无 |
| `NativeVersionBackend` + `NativeVersionFileHandler` | `db.buffers` | 复用 `ghidra.db.nativeBufferMgr.enabled`（需核对） | `gn_version_handler_*` | 无 |
| `NativeChainedBackend` | `db` | 复用 `ghidra.db.nativeBufferMgr.enabled` | `gn_chained_*` | **mem 分支改为 `NativeDll`** |
| `NativeTableStorage` | `db` | `ghidra.db.nativeTable.enabled` + `nativeBufferMgr` + `nativeManaged` | `gn_table_*` / `gn_session_*` | 无（mem 分支未改） |
| `NativeAddressMap` | `db` | `ghidra.db.nativeAddressMap.enabled` | `gn_addr_map_*`（未提交） | 无（自己再复制一份 Loader） |
| `NativeMemoryView` | `db` | 调用方 `ghidra.db.nativeMem.enabled`（mem 分支） | `gn_mem_*` | **`NativeDll`**（mem 分支） |

**"Native*View" 现状**：
- 当前 l2/code 树**没有**名为 `Native*View` 的类。
- 零拷贝/视图能力实际分布为三处：
  1. `NativeBufferMgrBackend.PinnedPage` + `gn_bmgr_pin_buffer/unpin_buffer/create_buffer_view`（页级 pin/unpin）；
  2. `NativeTableStorage` 的 `gn_session_lookup_view / gn_session_view / gn_session_view_release`（记录级 epoch 失效）；
  3. mem 分支新增的 `db.NativeMemoryView`（块镜像只读视图）。
- 这三种视图的生命周期模型不同（pin/unpin、epoch、attach/detach），**没有统一的 view 句柄语义**。

### 7.3 `NativeDll` 的边界

mem 分支的 `db.NativeDll` 只解决「定位 + build-id + bind」，**不加载、不缓存、不持有 Arena**（各客户端自己持有 Arena，以决定库映射寿命）。它也只覆盖 `db` 包内的 `NativeChainedBackend` 与 `NativeMemoryView`；`db.buffers` 的 6 个后端仍在各自复制。

---

## 8. 冲突清单

> 编号供后续裁决/跟踪。严重度：H = 会静默出错或阻塞迁移；M = 会显著增加每片成本；L = 文档/一致性债务。

| # | 严重度 | 冲突/问题 | 证据 |
|---|---|---|---|
| C1 | **H** | 各域句柄数值重叠，跨域误传静默命中另一对象，而非 `-100` | §3.1；各域 `next_index=0, gen=1` |
| C2 | **H** | 共享 FFM 基座缺失：每个 Java 后端复制约 90 行 DLL/build-id/bind，10 处漂移风险 | §7.2；`NativeDll` 只覆盖 2 个类 |
| C3 | **H** | 头文件与实现漂移 21 个符号；`db.h` 不是构建输入、不打包、无一致性测试 | §2.0；`build.gradle:16-19, 76-102` |
| C4 | **H** | build-id 是整包哈希，任一片改动都使旧 Java 资源失效；无法灰度/并行兼容 | §1.2 |
| C5 | **H** | session token 是裸 Box 指针；重复 close = use-after-free，magic 检查本身也是 UB | §2.9；`table.rs:674-687`、`engine.rs:367-386` |
| C6 | **M** | mem 的 `-1/-2` 与通用表同值异义；`-12/-13` 是私有扩展；mem 注释把 `-12` 误称 `GN_E_NO_SUCH_ELEMENT` | §3.3 |
| C7 | **M** | 错误常量在 8 个 `ffi_*.rs` 各复制一份，无共享 `error.rs`；改值不同步 | §3.3 |
| C8 | **M** | ABI 次版本恒为 0，与「次版本=新增」策略矛盾；无能力位机制 | §1.1 |
| C9 | **M** | 容量不足三种约定并存（`OK+len` / `-9` / `-4`），Java 无法统一封装 | §4.3 |
| C10 | **M** | `gn_last_error` 单份 TLS 消息，upcall 嵌套会覆盖外层原因；无错误栈 | §3.5 |
| C11 | **M** | observer upcall 在 table engine 锁内执行；同表重入死锁，仅注释说明且未测试 | §5.2 |
| C12 | **M** | 视图生命周期三套模型（pin/unpin、epoch、attach/detach），无统一语义 | §7.2 |
| C13 | **M** | 开关属性碎片化，无清单/注册表；table 还隐式依赖另外两个开关 | §7.2 |
| C14 | **L** | `l0-abi-draft.md §3.1` 的句柄高低位与头文件/实现相反 | §3.1 |
| C15 | **L** | addr_map 的 `close`/`dispose` 语义相同，dispose 对未知句柄返回 `-100`（非幂等），与其余域不一致 | §3.2 |
| C16 | **L** | `gn_handle` typedef 与大量函数直接写 `uint64_t handle` 混用 | 头文件各域 |
| C17 | **L** | mem `MemStore` 不回收，随 open 次数线性增长 | §6.3 |
| C18 | **L** | `gn_addrmap`/`gn_mem` 的符号名前缀与既有 `gn_bmgr`/`gn_table` 风格一致，但前者未进头、后者未进头，发布面不可发现 | §2.0 |

---

## 9. 面向后续切片的追加规则建议

### 9.1 Rust 侧结构

对每个新业务域 `<domain>`：

1. 新增纯逻辑模块 `native/ghidra-native/src/db/<domain>.rs`（可单测，不触 FFI）。
2. 新增 FFI 模块 `native/ghidra-native/src/db/ffi_<domain>.rs`，导出 `gn_<domain>_*`。
3. `db/mod.rs` 只加两行注册（当前唯一共享注册点）。
4. **优先复用 `with_bm` 作为句柄入口**（如果该域是 BufferMgr 之上的视图，如 mem/chained/table）；这样句柄校验、closed/disposed、错误映射与 bmgr 完全一致，且不会假设句柄编码。
5. 若该域有自己的对象生命周期，**必须使用 `(slot<<32)|gen` 的独立注册表**，并保证 slot 永不复用；**不要**再引入新的裸指针 token（C5）。

### 9.2 符号命名与命名空间

- 统一前缀 `gn_<domain>_<verb>`；domain 用单数、无下划线（`addr_map` 是反例，建议后续不要再拆词）。
- 生命周期固定四件套（如适用）：`_open/_create`、`_close`、`_dispose`，以及 read/write。
- 不要复用 `gn_session_*`：它已被 L1′ 原型占用，且语义是「table 的免注册表句柄」。
- 新域若需要「视图」语义，**先决定是 pin/unpin 还是 epoch**，并在头文件写清；建议统一为「token + 显式 release + 版本/epoch 失效」。

### 9.3 错误码分配

建议二选一（需裁决）：

- **方案 A（推荐）：所有新域只用既有通用码** `0/-1/-3/-4/-5/-6/-7/-8/-9/-100/-101`，禁止新增私有值；`-1/-2` 的语义固定为 IO/EOF，任何域都不得改义。这样 Java 可以恢复统一的 `describe(code)`。
- **方案 B：允许域私有码，但必须放进互不重叠的专用段**，例如 `-200..-299` 留给业务域，每域一个十位段；并在 `ghidra_native_db.h` 顶部集中登记宏。禁止继续使用 `-12/-13` 这类与通用表相邻、容易被误读的值。

无论哪种，都需要：
1. 抽出 `src/db/error.rs` 作为唯一常量源（消除 C7）；
2. 在头文件里为每个域的错误表加注释；
3. Java 侧按入口翻译（mem 已证明必须如此），不要假设 `gn_last_error` 的通用映射。

### 9.4 头文件与构建

- 新符号必须同时更新 `include/ghidra_native_db.h`（带参数/返回/所有权/线程注释）。
- 把 `include/ghidra_native_db.h` 加入 `cargoBuild.inputs` 和 `packageNativeRelease`（修复 C3）。
- 增加**符号一致性测试**：从编译产物导出表生成清单，与头文件声明集合比对；或引入 cbindgen 生成头文件。
- 在头文件顶部维护「域 → 符号前缀 → 句柄域 → 错误表」的索引表。

### 9.5 句柄规则

- 在 ABI 文档中写明：**句柄只在产生它的族内有效；跨族传递是未定义行为**。
- 中期建议：在 `u64` 的高 8 位加入 family tag（对 C 不透明，不破坏公开面），或建立全局句柄注册表 `(family, slot, gen)`。**但 mem 以整个 bm 句柄为键，改编码必须同步改 mem。**
- 新增域禁止再使用 `slot` 从 0 起且 `gen=1` 的裸编码而不加 family 区分；至少保留一个「域内魔数/前缀」在调试构建里断言。

### 9.6 Java 侧

- **先把 `db.NativeDll` 从 mem 分支提升为公共基座**（放 `db` 或 `db.buffers`，两者都能用），统一「定位 + build-id + bind + ABI 主版本检查 + 可选符号绑定」；再让 6 个 `db.buffers` 后端与 `NativeTableStorage`、`NativeAddressMap` 迁移过去。这是每片省 90 行重复、并消除 C2 的前提。
- 统一开关清单（如 `NativeFeatures`），或至少在一个类里登记全部 `ghidra.db.native*` 属性及依赖关系。
- 统一错误映射 helper：`mem` 之外用通用 `describe(code)`；`mem` 保持按入口翻译并注明原因。

### 9.7 回调与锁

- 新域的 upcall 必须满足：只在调用线程执行、可在回调内调用**其他**句柄、**不得**重入当前句柄。
- 把这条写进头文件；为 observer 增加「同表重入返回 `-7` 而非死锁」的测试（当前没有）。
- 若新域需要跨句柄操作，显式声明锁序（参照 `gn_recovery_apply`）。

---

## 10. 不可改的硬约束（迁移时必须保留）

1. **磁盘格式**：`.gbf` V1 大端块文件、`.ver.N.gbf` 版本链、`changemap.gbf`、恢复快照、表页信封 `[key:i64be][bodyLen:i32be][body]`。这些是 Java 旧实现与 native 互认的基础，不能改。
2. **公开 Java 面**：`db.Table` / `TableStorage` / `DBHandle` / `BufferMgr` / `ChainedBuffer` / `LocalBufferFile` / `RecoveryFile` / `VersionFileHandler` 的方法语义、异常类型与消息文本（G1/G4 依赖）。
3. **已发布符号**：`ghidra_native_db.h` 与 `ghidra_native.h` 中已有声明的符号名、参数顺序、参数类型、返回类型。只能新增，不能改签名。
4. **已发布错误值**：`GN_E_*` 的数值与 Java 映射（尤其 `-1..-9`、`-100..-102`）；消息文本由 `gn_last_error` 原样进入异常。
5. **句柄 0 = 无效**；`GN_NULL_HANDLE` 只能用于文档允许的位置（如 `gn_bmgr_open` 的 source path）。
6. **所有权**：除 `gn_last_error` 外，Rust 不得让自有堆分配逃出调用；所有输出缓冲由调用方分配；借出型指针必须有明确的归还/失效点。
7. **panic 不得跨 FFI**；一律 `-101`。
8. **`gn_last_error` 的 thread-local 语义**：永不 NULL、库持有、下一次同线程错误前有效。
9. **线程**：同句柄可跨线程；Java 锁先于 Rust 锁；monitor 在调用线程执行。
10. **build-id + ABI 主版本**：`gn_abi_version` 主版本必须为 1；build-id 资源必须与 DLL 一致，否则静默回退 Java。
11. **结构体布局**：`gn_buf`、`gn_monitor`、`gn_table_statistics`、`GnMemSub` 的内存布局与对齐（C 与 Java `MemoryLayout` 都依赖）。
12. **`db/mod.rs` 是唯一注册点**，且新增模块不得改变既有模块的公开导出集合。

---

## 11. 当前 ABI 设计会阻碍切片迁移的地方

按影响排序：

1. **整包 build-id（C4）与「一片一提交」冲突。** 每加一片都要重建 DLL 并刷新 Java 资源；多片并行时无法独立验证、无法灰度、无法让旧 Java 资源继续工作。切片迁移最需要的「片间解耦」在 ABI 层不存在。
2. **句柄无族标识（C1）。** 切片越多、句柄越多，跨族误传的概率越高，且错误是静默的。mem 已经用「整个 bm 句柄作键」绕开编码，但这使任何句柄编码调整都变成跨片破坏性变更。
3. **共享 FFM 基座缺失（C2）。** 每片都要重新实现 DLL 定位、build-id、bind、错误映射；mem 已经证明这会诱发「复制—分叉—漂移」。不先抽基座，每新增一片都在扩大维护面。
4. **头文件不是真源（C3）。** 21 个导出未声明说明「头文件 = 公开面」的约定已经失效；新切片如果照此办理，ABI 文档会持续落后，「已发布符号」硬约束也无法执行。
5. **错误命名空间私有化（C6/C7）。** mem 开了「同值异义 + 私有段」的先例；若每片都这样做，Java 侧的错误映射将无法复用，异常语义也会碎片化。
6. **session 的裸指针 token（C5）。** 这是唯一一个「失效检测依赖 UB」的句柄模型；如果后续切片仿照它做「免注册表句柄」，会把 UAF 风险扩散到更多域。
7. **容量/部分写约定不统一（C9）。** 每片都要 Java 侧单独实现缓冲区协商；迁移到「Java 只留兼容壳」时，这些壳会重复膨胀。
8. **upcall 重入约束未 ABI 化（C11）。** observer 在 engine 锁内执行、同表重入死锁，只写在 Rust 注释里。切片业务（二级索引维护、引用计数）天然会重入，必须在 ABI 层给出可检测的规则（返回 `-7`），否则迁移会遇到「能编译、能单测、生产死锁」。
9. **视图生命周期三套模型（C12）。** 记录视图、页视图、块镜像视图各有 release 语义；切片设计者无法复用一套「view 句柄」抽象。
10. **开关与依赖无清单（C13）。** table 隐式依赖 bmgr+managed；address map 独立；mem 由调用方控制。切片组合测试的成本会随片数组合爆炸。

---

## 12. 需裁决（已由 DA89 裁决）

> 本节原为「不确定 / 需要裁决」。用户 2026-12-07 已逐项裁定，结论落在 [decision-log.md](../decision-log.md) 的 **DA89**；下表「裁决（DA89）」列为权威，原「裁决前现状」列保留为决策前事实。

| # | 问题 | 裁决前现状 | 裁决（DA89） |
|---|---|---|---|
| Q1 | ABI 次版本是否继续存在？ | 恒为 0，策略文档说「新增升次版本」 | **合并 master 后采用已发布的 1.1（`0x00010001`）**；不拿次版本宣称兼容；兼容由 build-id 锁定，主版本必须为 1。 |
| Q2 | build-id 是否改为「主版本 + 符号清单」而非整包哈希？ | 整包 SHA-256 | **短期不改现有校验语义**；新增「导出符号清单哈希」作辅助字段，只供诊断/审计，不据此宣称兼容。 |
| Q3 | 句柄是否加 family tag / 全局注册表？ | 各域独立、数值重叠 | **仅新域**用 `(family<<56)\|(slot<<32)\|gen`；已发布域编码不动；family 分配见 DA89。 |
| Q4 | 新域错误码走方案 A（只用通用码）还是方案 B（专用段）？ | mem 已用私有 `-12/-13` | **A 方案**：新域只用通用码，抽唯一 `error.rs`，禁止再用 `-12/-13` 邻接私有值；mem 的 `-12/-13` 按 DA89 收编。 |
| Q5 | `gn_addr_map_*`（UC-C1）是并入公共头文件，还是保持实验性？ | 未提交、未声明 | **21 个已实现未声明符号全部补齐**公共头；新增导出/声明一致性测试；`db.h` 纳入构建输入与打包；addr_map 不保持实验性。 |
| Q6 | session/view 原型是否继续作为公开 ABI？ | 已在头文件、开关默认 false | **继续公开**；用 generation 检查修 UAF，公开签名不变，重复 close 返回 `-100` 而非崩溃。 |
| Q7 | `NativeDll` 提升为公共基座的范围（仅 `db` 还是也含 `db.buffers`）？ | mem 分支只覆盖 `db` 两客户端 | **提升为公共基座，所有后端统一迁移**；顺序与首个落地方见 DA89（`l1/mem` 先，`db.buffers` 随后）。 |
| Q8 | observer 同表重入应返回 `-7` 还是文档禁止？ | 当前会死锁 | **返回 `-7 (ILLEGAL_STATE)`**，不阻塞、不死锁；其它表可重入不变。 |
| Q9 | `gn_mem_get_into` 的 `int64` 返回是否要统一成 `int32` 状态 + `out_len`？ | 唯一返回字节数的导出 | **容量不足统一为 `-9`**；维持 `int64` 字节数成功返回，返回类型子问题不改（如需改另立 DA）。 |
| Q10 | `gn_chained_tables` 容量不足返回 `-4` 是否改为 `-9`？ | 与 table 约定不一致 | **统一为 `-9`**。 |

> 说明：本文的「事实」均基于 `l2/code@459cd0dfc5` 工作区（含未提交 UC-C1）与 `l1/mem@9109e91254`/`b9d54795f2` 的 `git show`；「21 个未声明符号」在 UC-C1 提交后会变化，需重算。DA89 的执行顺序要求：符号清单 + 一致性测试先于 `code-M1`；新域追加符号先登记 DA 再实现。
