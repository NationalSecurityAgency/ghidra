# T1 LS-1 C5b CONTRACT — mapped 结构操作（`gn_mem_sub_block_plan_mapped`、to_uninitialized 文案、OQ-4 确认）

日期：2026-12-16（Asia/Tokyo）
起点 HEAD：`a9910b3200`（C5a 已合入，ABI minor 6）
范围依据：`docs/programdb/evidence/rust-core/ls1/C5bc/RULINGS.md`（OQ-2/OQ-3/OQ-4/OQ-13 + 补充硬纪律）、`RECON.md`、设计稿 `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md` §2.6/§3.2/§4。
未做任何 `git add/commit/stage`；未改 Java 任何文件；未重建 DLL；未改码值/导出签名/ABI 版本/.gbf 布局。

## 1 变更落点（文件:行，当前工作树）

| 项 | 文件:行 | 内容 |
|---|---|---|
| 新导出实现 | `native/ghidra-native/src/db/row_codec_memory.rs:438-524` | `gn_mem_sub_block_plan_mapped`（doc comment :438-453，签名 :455-464，入口 :465，-22 门 :476-482，data2 计算 :502-511） |
| 旧导出注释 | `native/ghidra-native/src/db/row_codec_memory.rs:374-382` | 只加注释：mapped/FILE_BYTES 的 data2 恒定是存量行为，新函数为 `gn_mem_sub_block_plan_mapped`；签名/行为未改（函数体仍在 :383-437，`data2: if kind == 2 { 0 } else { data2_base }` 原样） |
| import | `native/ghidra-native/src/db/row_codec_memory.rs:19-20` | `GN_MEM_MAPPED_BAD_SCHEME`、`encode_overlay_split_tail`、`is_one_to_one_byte_scheme` |
| 头文件旧声明注释 | `native/ghidra-native/include/ghidra_native_db.h:2080-2084` | 旧 `gn_mem_sub_block_plan` 声明前加注释（legacy 恒定；新函数名），声明本身 :2085-2088 未改 |
| 头文件新声明 | `native/ghidra-native/include/ghidra_native_db.h:2681-2699` | C5b append-only 块：注释 + `gn_mem_sub_block_plan_mapped` 声明（放在 C5a mapped 块尾部、`#ifdef __cplusplus` 之前） |
| to_uninitialized 文案 | `native/ghidra-native/src/db/mem_struct.rs:1442-1448` | 新增 mapped 两 kind 分支，返回 msg1；BUFFER/FILE_BYTES/UNINITIALIZED 分支原样 |
| 设计稿 §2.7 措辞 | `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md:104` | 「C5 目标」格改为「**按 oracle 拒绝**：mapped 的 to_init 给 `Block is of a type that cannot be initialized`、to_uninit 给 `Only an Initialized Block may be converted to an Uninitialized Block`（C5b OQ-2）…」；其他格未动 |
| 测试 | `native/ghidra-native/tests/mem_struct_no_jvm.rs:1764-1972` | 辅助 `plan_specs` :1776，6 个 `c5b_*` 测试（见 §4） |

未触碰（按 RULINGS「补充硬纪律」）：`Plan::split` mapped 门（`mem_struct.rs:952-967`）、尾行臂（`:1103-1123`）、join 拒绝（`:1181-1183`）、`to_initialized`（`:1321` 起）与 `remove`；C5a 的 -20..-23 值、`GnMemMappedSub`、`gn_mem_mapped_*` 签名；`GN_ABI_VERSION`（`lib.rs:64` 仍 `0x0001_0006`）。

## 2 新导出签名与语义（RULINGS OQ-3）

```c
GN_API int32_t gn_mem_sub_block_plan_mapped(int64_t total_len, int64_t max_sub_block_size,
                                            uint8_t kind, int32_t data1, int64_t data2_base,
                                            gn_mem_sub_block_spec *out_specs, int32_t out_cap,
                                            int32_t *out_count);
```

签名参数与旧 `gn_mem_sub_block_plan` 完全一致；分段尺寸沿用旧算法（`total_len / max`，尾段余数），逐段 `start_offset` 累加。逐段 `data2`（`row_codec_memory.rs:502-511`）：

- **BYTE_MAPPED (1)**：`data2 = encode_overlay_split_tail(kind, data1, data2_base, offset).encoded_address`，直接复用 C4 编码器（未重写编码逻辑，M-DEC-6）；1:1 时等于 `data2_base + offset`（编码器内 `saturating_add`）。schema 在出 count 前统一校验（:476-482）：`!is_one_to_one_byte_scheme(data1)`（解不出 `m:s` 或非 1:1，如 130、1）→ `set_err(..., GN_MEM_MAPPED_BAD_SCHEME)` 并返回 **-22**，此时 `*out_count` 保持 0、不写任何 spec。注意：此预检后 `encode_overlay_split_tail` 必为 `Some`，`.expect("1:1 scheme was checked above")` 仅作不变量断言。
- **BIT_MAPPED (0)**：`data2 = data2_base.saturating_add(offset / 8)`（整数除，RECON §1.3 / 设计稿 §3.4）。offset 是段起点（`i * segment_len`），对非 8 整除边界向下取整。
- **BUFFER (2)**：`data2 = 0`（沿用旧行为）；**UNINITIALIZED (3) / FILE_BYTES (4)**：`data2 = data2_base`（存量恒定，FILE_BYTES 为已知缺口，OQ-13 不修）。
- **`data1`**：所有 kind 各段原样透传（含非规范 1:1 的 `129`；BIT_MAPPED 的 0 也透传）。
- 其余失败码与旧函数一致：`out_count` 空或 `out_cap < 0` → -2；`max <= 0 || total_len < 0` → -2；`kind > 4` → -14；`count > MAX_SUBS` → -2；容量不足 → -9（`report_len` 报所需 count）。旧 `gn_mem_sub_block_plan` 完全未改行为（非 1:1 仍返回 GN_OK + 恒定 data2；`Plan::split` 的非 1:1 仍是 -2）。

## 3 ABI 变化

- **无 bump**：`GN_ABI_VERSION` 仍为 `0x0001_0006`（RULINGS 说由 C5d 按先例决定是否 bump；C5b 不 bump）。
- 唯一新增符号：`gn_mem_sub_block_plan_mapped`（头文件声明 + `#[no_mangle]` 实现），按 C5a 头文件约定追加在 mapped append-only 块尾部；旧 `gn_mem_sub_block_plan` 签名、结构体、错误码值全部不变。
- 头文件检查：`declarations=306 exports=306`，`RESULT PASS`（C5a 时 305/305，+1）。

## 4 测试红→绿取证

日志目录：`docs/programdb/evidence/rust-core/ls1/C5b/logs/`（`.gitignore` 忽略 `*.log`，lead 处理提交）。

**红（先写测试、未实现）**
- `red-mem_struct_no_jvm.log`：`cargo test --offline --test mem_struct_no_jvm` 退出 101，`error[E0432]: unresolved import ghidra_native::db::row_codec_memory::gn_mem_sub_block_plan_mapped`（新增测试编译期即红，证明新导出此前不存在）。
- `red-to-uninitialized-message.log`：为实现新导出后、仅把 `mem_struct.rs` 的 mapped 文案分支暂退回旧态再单独跑 `c5b_to_uninitialized_mapped_refuses_with_the_oracle_message`，退出 101：
  `left: "Block is of a type that cannot be uninitialized"` vs `right: "Only an Initialized Block may be converted to an Uninitialized Block"`（该断言在旧代码上真实失败；随后恢复实现）。

**绿（终态）**
- `green-mem_struct_no_jvm.log`：`cargo test --offline --test mem_struct_no_jvm` → **26 passed, 0 failed**（原 20 + 新 6）。
- `green-lib.log`：`cargo test --offline --lib` → **635 passed, 0 failed**。
- `green-mem_row_codec_no_jvm.log`（附加回归）：`cargo test --offline --test mem_row_codec_no_jvm` → **5 passed, 0 failed**（旧 plan 行为未变）。
- `fmt-check.log`：`cargo fmt --check` 退出 0。
- `header-exports.log`：`docs/programdb/tools/check-header-exports.ps1` → `declarations=306 exports=306`，`RESULT PASS`。

新增 6 测试（`tests/mem_struct_no_jvm.rs`）：
1. `c5b_mapped_plan_byte_mapped_one_to_one_advances_data2_through_the_c4_encoder` (:1816)：14B/4B → 4 段（含 2B 尾段），每段 `data2 == encode_overlay_split_tail(...).encoded_address` 且 `== 0x9000+offset`，`data1=0`、`start_offset` 累加。
2. `c5b_mapped_plan_passes_data1_through_unchanged` (:1850)：`data1=129`（非规范 1:1）各段保持 129、`data2` 递进。
3. `c5b_mapped_plan_bit_mapped_advances_data2_by_offset_over_8` (:1863)：24B/8B → `0x7100,+1,+2`；12B/4B（非 8 整除边界）→ `0x7200,0x7200,0x7201`（floors 4/8=0、8/8=1）；`data1=0`。
4. `c5b_mapped_plan_byte_mapped_bad_scheme_is_minus_22_only_in_the_new_export` (:1888)：scheme 130、1 在新函数返回 -22、`count=0`、无 spec；同一输入旧 `gn_mem_sub_block_plan` 仍返回 GN_OK、count=2、`data2` 恒定 `0x9000`（旧行为不动）。
5. `c5b_mapped_plan_file_bytes_and_buffer_keep_the_legacy_constant_data2` (:1918)：FILE_BYTES 与 BUFFER 的新/旧 plan 输出逐 spec 相等（FILE_BYTES 恒 `data2_base`、BUFFER 恒 0）。
6. `c5b_to_uninitialized_mapped_refuses_with_the_oracle_message` (:1941)：BIT_MAPPED 与 BYTE_MAPPED 块 `OP_TO_UNINIT` 均 -2 且 `last_error()` 精确等于 oracle msg1；同块 `OP_TO_INIT` 仍为 -2 且文案 `Block is of a type that cannot be initialized`（未改）。

红→绿复现方式：先只提交测试（§1 测试行）跑 `red-mem_struct_no_jvm.log`；再合入实现跑绿。

## 5 与 RULINGS 的对照 / 偏差

- OQ-3 逐条满足：新增 append-only 导出；旧函数仅注释；BYTE 1:1 复用 C4 编码器；非法 scheme 仅新函数 -22；旧函数与 `Plan::split` 非 1:1 仍 -2；BIT `data2 = base + offset/8`、`data1` 透传；`data1` 各段不变；FILE_BYTES 恒定不修（OQ-13）。
- OQ-2 满足：仅新增 mapped 两 kind 分支，仍拒绝（不放行）；BUFFER/FILE_BYTES/UNINITIALIZED 分支未动；设计稿 §2.7 该格已改。
- OQ-4 仅确认、未新增清表点：`put_image` 内 `store.mapped.remove(&block_id)` 于 `native/ghidra-native/src/db/ffi_mem.rs:662`，紧接着 `store.generation = store.generation.wrapping_add(1)` 于 `:663`（同一锁内）；`gn_mem_detach` 内 `store.mapped.remove(&block_id)` 于 `:728`，`generation` 递增于 `:730`（同一锁内）。均为 C5a 已落地的既有代码，C5b 未改 `ffi_mem.rs`。
- 实现细节偏差（不违 RULINGS，登记备查）：① BIT 递进用 `saturating_add` 而非裸加，避免 i64 溢出 panic（与 C4 `saturating_add` 口径一致）；② -22 校验在 count 计算与 `*out_count = count` 之前，故坏 scheme 时 `*out_count` 为 0；③ 非 1:1 判定复用 C4 `is_one_to_one_byte_scheme`（`s <= 1`），因此 129 视作 1:1 且 `data1` 原样透传（不归一为 0）；④ 无 -22 之外的奇偶特判，BUFFER/UNINITIALIZED/FILE_BYTES 的 `data2` 规则与旧函数一致。
- 无需要 lead 新裁定的点。

## 6 未做 / 残余

- **C5c**：读写路径接线（`plan_read/plan_write/cross_read_checked` 的 mapped span 服务、比例/逐位读写、反映射、环检测）、`write_spans` mapped `unreachable!` 分支与 bytes-changed 目标块视角（OQ-6/OQ-7）；`MEMORY` 写入检查仍留壳（OQ-10）；`read_block_into` 截断存量（OQ-11）不修。
- **C5d**：壳侧接线、注册重推、守卫解除与开关默认（不自行放宽）；ABI bump 决策按先例（C5b 不 bump）。`MemoryMapDB`/`MemoryBlockDB` 的 mapped 产品路径仍在 Java 守卫后。
- **C5e**：Java oracle 对拍、mapped=0 闸门改判、无 JVM 证据。
- **存量缺口（登记不修）**：FILE_BYTES 在 sub-block plan 的 `data2` 恒定（OQ-13）；非 mapped kind 的 `to_uninitialized` 预检文案差异（如 FILE_BYTES，属存量）；split 的 -2 口径不动（C2b 映射表依赖）；`gn_mem_sub_block_plan` 旧函数对 mapped 仍返回恒定 data2。
- `c5b_*` 测试仅覆盖 plan 纯函数与 to_uninitialized 文案，未新增 Java 侧/JVM 证据。
