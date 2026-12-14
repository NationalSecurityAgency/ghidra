# T1 LS-1 U2（A03）地址→块解析证据

本记录覆盖 U1 之后串行落地的 `mem_addr_index` 模块（纯 Rust + 头文件追加）。未改 Java 产品代码，未改 `.gbf` 布局，未翻开关默认，未 git commit。
实现者（u2-impl 子代理）在收尾前退出；以下状态由 lead 复核补齐：修复了一处溢出判定与一处单元测试、重跑 fmt 与全量测试并留档。

## 实现要点

- 新模块 `native/ghidra-native/src/db/mem_addr_index.rs:1`：`MemAddrIndex`（排序块表 + 合并区间快照 + 单调 generation），在 `native/ghidra-native/src/db/mod.rs:47` 登记。
- 五个导出（头文件 `native/ghidra-native/include/ghidra_native_db.h:2062-2100` 区段，以实际为准）：`gn_mem_set_addr_index`（原子替换，任一项校验失败整体不写入）、`gn_mem_find_block`（纯函数等价 `MemoryBlockDB.getBlock`）、`gn_mem_addr_set_ranges`（`allAddrSet` 合并闭区间快照，`cap==0` 只回总数）、`gn_mem_addr_index_generation`（撕裂视图检测）、`gn_mem_invalidate_cache`（唯一失效入口，`all` 忽略，0 也全量清空；`all>1` → -2）。
- 结构：`GnMemBlockDesc`(32B)、`GnMemAddrBlock`(48B)、`GnMemAddrRange`(32B)，`#[repr(C)]` 与头文件逐字段对齐，有布局单测。
- 命中口径：不存 end offset；半开区间 `[base, base+length)`；按空间符号选 `Long.compare` / `Long.compareUnsigned` 路径（`offset_cmp`）；差值 `offset - base` 对无符号空间按 u64 运算。
- 键序：不新增 `gn_mem_key_*`；只校验 `(space_id, base_offset)` 严格升序、区间不重叠、`span_keys` 不变量（设计 §4.2 D-U2-3）。

## 与设计 §4.1 的偏差（已裁定）

- `GnMemBlockDesc.flags` bit2 = `signed_space`（调用方事实，内核只消费不派生），bits3..31 仍 reserved=0；`GnMemAddrBlock.signed_space` 回填该位。原因：`space_id` 是不透明 u32，现有 mem ABI 无空间类型，无法从 `space_id` 派生符号。结构为本次新建、未发布，32 字节布局不变，无兼容影响。已在头文件注释里写明。
- 溢出判定按 Java oracle 的「end = base + length − 1 必须可表示」而非「base + length 必须可表示」（`mem_addr_index.rs:118-127` 由 lead 修正）：有符号空间用 `base_offset.checked_add(len-1)`，无符号空间用 `(base as u64).checked_add(length-1)`。证据：`offset_helpers_avoid_end_overflow` 单测覆盖 end==i64::MAX 合法与两种空间溢出非法；FFI 用例 `r9c_overflow_rejected_for_both_space_signs` 仍绿。

## 钉住的不变量

- `gn_mem_set_addr_index` 失败不污染既有索引（`r9_invalid_index_push_is_rejected_atomically`）。
- 间隙未命中 `found=0, block_id=-1` 是成功而非错误（`r4_gap_between_blocks_is_a_miss_not_an_error`）。
- 同 offset 不跨空间命中（`r5`）、相邻块各归其主（`r8`）、半开区间末字节命中（`r3`）。
- 有符号负 `base_offset` 可用（`r6`）、无符号接近 2^64 不回绕误命中（`r7`）。
- `addr_set_ranges` 合并相邻与重叠（`r11`）、`cap` 不足回准确总数（`r11c`）、`cap==0` 只回总数（`r11b`）。
- `invalidate_cache(0)` 与 `(1)` 都清空并抬 generation（`r14/r15`）；`all>1` → -2（`r16b`）；重推后 generation 单调（`r17`）。
- generation 快照夹住 range fetch（`r20`）。
- 非法参数发布 last_error（`illegal_arguments_publish_a_last_error`）；坏句柄 `-1`（`r19`）。

## 测试与日志

| 项 | 结果 | 日志 |
| --- | --- | --- |
| `cargo test --offline --test mem_addr_index_no_jvm` | 27 passed; 0 failed | `logs/u2-green.log`（首次绿）、`logs/u2-green-initial.log` |
| `cargo test --offline --lib` | 627 passed; 0 failed | `logs/u2-lib.log` |
| `cargo test --offline`（全 suite） | 全 `ok`，退出码 0 | `logs/u2-all.log` |
| `cargo fmt --check` | 退出码 0 | `logs/u2-fmt-check.log` |
| `check-header-exports.ps1` | `declarations=285 exports=285`，`RESULT PASS` | `logs/u2-header-check.log` |
| 红跑 | 编译失败（模块不存在，`u2-red.log`） | `logs/u2-red.log` |

## 未覆盖项 / 交接

- Java 壳侧推送点（`NativeMemoryView`/`MemoryMapDB`）与无 JVM 事实源（依赖 U1/A01）归后续单元；本单元只交内核解析与校验。
- 键序与 `span_keys` 的断言式校验仅做非降序/不相交检查（发布构建），resolver 级复算待 Java 壳接线后补。
- 与既有 `gn_mem_set_block_addr`（拒负 `base_offset`，`ffi_mem.rs` 既有校验）并存，旧入口未改动。
