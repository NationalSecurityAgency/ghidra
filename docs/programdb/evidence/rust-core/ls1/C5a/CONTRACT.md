# T1 LS-1 C5a mapped 内核骨架（语义与 ABI）契约与证据

依据：`docs/programdb/design/t1-ls1-c5-mapped-sink-design.md` §2.1–§2.6 / §3.2 / §4（C5a 行）；owner 裁决 DA187（M-DEC-1(a) 壳侧解码、M-DEC-2 ABI bump、M-DEC-3 LSB-first、M-DEC-7 native `-21`）；RECON `docs/programdb/evidence/rust-core/ls1/C5bc/RECON.md` §3/§6 与裁定 `C5bc/RULINGS.md`（OQ-1/2/8/9）。
日期：2026-12-16（Asia/Tokyo）。状态：**C5a 落地待 lead 提交**（内核骨架与纯函数/独立入口；不改 Java、不改开关默认、不重建 DLL、不改 `.gbf` 布局）。

## 1. 范围

- `-20..-23` mapped 错误码；`GnMemMappedSub`（64B、align 8）；`gn_mem_mapped_scheme_encode` / `_register` / `_resolve` / `_unmap` / `_get` / `_put` 六个 append-only 导出（+6 → 头文件 `declarations=305 exports=305`）。
- `native/ghidra-native/src/db/mem_mapped.rs` 新建：scheme 编解码、正/反映射、位映射逐位生成（LSB-first）、环检测（`-21` 栈）、注册镜像（`MemStore::mapped`）与独立 get/put。
- `GN_ABI_VERSION` `0x0001_0005 → 0x0001_0006`；lib 单测 `abi_version_is_v1_6`。
- 不动：`ffi_mem.rs` 既有 `plan_read/plan_write/cross_read_checked` 对 mapped span 仍 `-12`（C5c 接线）；`mem_struct.rs` 结构操作/编码器逻辑（C5b）；Java 全树；头文件既有声明逐字节不动（仅尾部追加）。

## 2. 实现落点

| 文件 | 改动 |
|---|---|
| `native/ghidra-native/src/db/mem_mapped.rs`（新，≈1128 行） | `GN_MEM_MAPPED_UNSUPPORTED=-20`、`GN_MEM_MAPPED_CYCLE=-21`、`GN_MEM_MAPPED_BAD_SCHEME=-22`、`GN_MEM_MAPPED_OVERFLOW=-23`；`GnMemMappedSub`（字段：kind u32@0、flags u32@4、block_id i32@8、sub_index i32@12、sub_offset i64@16、sub_length i64@24、source_base i64@32、source_space_id u32@40、mapping_scheme u32@44、length_bits i64@48、reserved u64@56；sizeof 64/align 8）；`GN_MEM_MAPPED_FLAG_LENGTH_BITS=1`；`decode_scheme`（0→1:1，129→1:1，其余 `(m<<7)|s`、`1<=m<=s<=127`）、`add_no_wrap`、`map_offset`/`unmap_offset`、`bit_length`；`covering_record`（按 sub_offset 最小覆盖）；`validate_record`（kind 仅 0/1、scheme 合法性、字段交叉使用、负长度、bit 长度等 → `-22`）；`resolve_inner`（栈环检测 `-21`、越界/溢出 `-23`、未注册/无覆盖 `-20`）；`byte_get/byte_put`、`bit_get/bit_put`（LSB-first；读按视图尾截断、写越视图尾 `-23`；经源块 `plan_read/write_spans` 与 `plan_write/put_spans` 预检落盘）；六个 `#[no_mangle] extern "C"` 导出（get/put 用 `catch_unwind` 兜底 → `GN_E_INTERNAL`）；handle 校验统一 `check_handle`（死句柄 `-1`）。 |
| `native/ghidra-native/include/ghidra_native_db.h` | 尾部追加 C5a 区块：四错误码宏、`GN_MEM_MAPPED_FLAG_LENGTH_BITS 0x1u`、`GnMemMappedSub`、六个 `GN_API` 声明（`gn_mem_mapped_scheme_encode(m,s,*out)`、`gn_mem_mapped_register(bm,const GnMemMappedSub*,count)`、`gn_mem_mapped_resolve(bm,block_id,offset,*out_addr,*out_space)`、`gn_mem_mapped_unmap(bm,block_id,src_offset,skip_back,*out_block_offset)`、`gn_mem_mapped_get(bm,block_id,offset,*dst,len)`、`gn_mem_mapped_put(bm,block_id,offset,*src,len)`）。 |
| `native/ghidra-native/src/db/mod.rs` | `pub mod mem_mapped;` + 模块表一行。 |
| `native/ghidra-native/src/lib.rs` | `GN_ABI_VERSION = 0x0001_0006`；`abi_version_is_v1_6`。 |
| `native/ghidra-native/src/db/ffi_mem.rs` | `MemStore.mapped: HashMap<i32, Vec<GnMemMappedSub>>`（put_image 与 gn_mem_detach 清，同 file_bytes_chains 代际规则）；`stores()`/`plan_read`/`plan_write`/`put_spans`/`write_spans`/`WriteTarget` 提为 `pub(crate)`（供 mem_mapped 复用；`WriteTarget.span` pub(crate)，`shadow` 保持私有，`ShadowSource` 私有）。 |
| `native/ghidra-native/src/db/mem_struct.rs` | `decode_byte_scheme` 提为 `pub(crate)`（单行可见性）。 |
| `native/ghidra-native/tests/mem_mapped_no_jvm.rs`（新，≈970 行） | 24 例无 JVM 集成测试（下表）。 |

## 3. 导出语义摘要

- `gn_mem_mapped_scheme_encode`: 先校验 `1<=m<=s<=127`（否则 `-22`），1:1 归一化为 0；再判 `out` NULL（`-2`）；成功写 `*out` 返回 0。
- `gn_mem_mapped_register`: 死句柄 `-1`；`count<0` 或超 `MAX_MAPPED_SUBS(1<<20)` 或 NULL/未对齐数组 `-2`；整批先 `validate_record`（任一坏 → `-22`，旧注册不动）；键 `(block_id, sub_offset)` 替换写；`count==0`（指针可 NULL）清空该句柄全部注册记录。
- `gn_mem_mapped_resolve`: 负 offset `-2`；输出指针 NULL `-2`；未注册/视图外/无覆盖 `-20`；环 `-21`；溢出/越过源块尾 `-23`；成功写 `(out_addr,out_space)`（终态源地址）。
- `gn_mem_mapped_unmap`: 负 src_offset `-2`；输出 NULL `-2`；未注册 `-20`；仅 byte-mapped 记录可反映射（bit-mapped 跳过），`skip_back!=0` 时跳过源字节归前一映射位，跳过尾无归属 → `-20`。
- `gn_mem_mapped_get/put`: 返回实读/写字节数（≥0）或负码；`-12` 不再用于新入口（未注册 `-20`）；get 按视图尾截断返回 0/缩短量，put 越视图尾 `-23` 且不写；环 `-21`；源块越界 `-23`；bit-mapped LSB-first（put 为读-改-写，整段 staging 一次 `put_spans`）；字节级经源块 `plan_read/write_spans` 与 `plan_write/put_spans`（FileBytes layered 链预填/影子逻辑沿用 `ffi_mem`）。

## 4. 测试与证据

| 项 | 结果 | 日志 |
|---|---|---|
| `cargo test --offline --test mem_mapped_no_jvm` | **24 passed; 0 failed**；新增 `mem_mapped_no_jvm` 测试自身无告警 | `logs/cargo-test-green.log` |
| 测试首跑（子代理中途） | **4 failed**：`resolve_add_no_wrap_overflow_is_minus23`、`mutual_mapped_cycle_is_detected_through_the_stack`、`byte_mapped_get_at_view_end_clamps_like_the_oracle`、`resolve_expands_by_ratio`（修后绿；红跑日志保留） | `logs/cargo-test-red.log`、`logs/lead-run1.log` |
| `cargo test --offline --lib` | **635 passed; 0 failed**（含 `abi_version_is_v1_6`） | `logs/cargo-regression.log` |
| `mem_struct_no_jvm` | 20 passed; 0 failed | 同上 |
| `mem_addr_index_no_jvm` | 27 passed; 0 failed | 同上 |
| `mem_crossblock_read_no_jvm` | 24 passed; 0 failed | 同上 |
| `mem_crossblock_write_no_jvm` | 14 passed; 0 failed | 同上 |
| `mem_file_bytes_layered_no_jvm` | 9 passed; 0 failed | 同上 |
| `mem_file_bytes_live_no_jvm` | 9 passed; 0 failed | 同上 |
| `mem_events_no_jvm` | 13 passed; 0 failed | 同上 |
| `cargo fmt --check` | exit 0 | `logs/fmt-check.txt` |
| `docs/programdb/tools/check-header-exports.ps1` | `declarations=305 exports=305` / `RESULT PASS` | `logs/header-check.txt` |

新增测试（`mem_mapped_no_jvm`，24 例）：layout 64/8；scheme 合法打包、1:1 归零、非法比例 `-22`；resolve 1:1（0 与 129）、按比例扩展、2:4 分组、`addNoWrap` 溢出 `-23`、源块越界 `-23` 不部分写；unmap skip/no-owner `-20`、1:1 恒等；bit-mapped get LSB-first、put 置/清位、put 溢出 `-23` 不部分写；byte-mapped 2:4 往返 get/put、get 视图尾截断；自映射环 `-21`、互相映射环 `-21`；register 坏 scheme/kind、负数/NULL/count 规则、幂等替换；未注册 `-20` 非 `-12`；attach/detach 清注册；get 参数边界。

## 5. 偏差、裁定与残余

- 子代理 `c5a-impl` 因 AUTH 403 中途退出；lead 复核 diff 并完成收尾（清理两处新告警：`is_registered` 未用、`FLAG_LENGTH_BITS` 未用、`ShadowSource` 可见性；`_unused` 守卫与未用导入删除；重跑测试/回归/门禁）。
- 设计稿 §3.2/DA187 M-DEC-2 写「bump 到 `0x0001_0004`」，但现行 `GN_ABI_VERSION` 已因 C2d/C2e 升至 `0x0001_0005`，C5a 实际 bump 为 **`0x0001_0006`**（RECON §6 同结论）。
- `gn_mem_mapped_register(count==0)` 清空该句柄的全部 mapped 记录（无 block 参数可命名单块）；头注释已写明，作为 C5a 口径。
- `ffi_mem` 既有读/写计划对 mapped span 仍 `-12`（未接线，C5c）；C5c 将改 `plan_spans/plan_write/cross_read_checked` 走 `mem_mapped`。`MemStore.mapped` 仅有清空点（put_image/detach），写入仅由 `gn_mem_mapped_register`。
- 未评估的 Java 差异（RECON OQ-2）：`to_uninitialized` 对 mapped 的文案与 Java 不一致，归 C5b（`RULINGS.md` OQ-2）。
- 未做：C5b（结构操作/split 1:1、join/delete/remove/init/uninit、`gn_mem_sub_block_plan_mapped`）、C5c（读写服务与重入接线）、C5d（壳接线/守卫解除）、C5e（对拍/闸门改判/无 JVM 证据落盘）；开关默认未改；DLL 未重建；未改 Java 与 `.gbf` 布局。
