# T1 LS-1 U3（A06）跨块读取循环 — Rust 侧契约证据

- 设计稿：`docs/programdb/design/t1-ls1-u3-crossblock-read-design.md`（v1.1）
- 规格：`docs/programdb/design/t1-ls1-memory-spec.md` U3 行与出口判据；`docs/programdb/rust-core-boundary-contract.md` §10.6
- 状态：Rust 侧实现 + 无 JVM 契约测试完成并全绿；Java 接入（MemoryMapDB.getBytes → gn_mem_get_bytes_at）由并行子代理完成，未在本单元改动
- ABI：`GN_ABI_VERSION` 仍为 `0x0001_0002`（不 bump），未新增错误码，未改 `.gbf` 布局、开关默认、Java

## 1. 改动文件

| 文件 | 行数（改后） | 增量 | 内容 |
| --- | --- | --- | --- |
| `native/ghidra-native/src/db/mem_addr_index.rs` | 594 | +51 | `FLAG_MAPPED`/`FLAG_INITIALIZED`、`lookup()` 抽取、`AddrBlockHit`、`find_block_for_read`、`hi()` 溢出修复 |
| `native/ghidra-native/src/db/ffi_mem.rs` | 3102 | +301 | `GnCrossReadResult`、状态常量、`image_first_kind`/`advance_addr`/`read_block_into`/`cross_read_checked`、导出 `gn_mem_get_bytes_at` |
| `native/ghidra-native/tests/mem_crossblock_read_no_jvm.rs` | 604 | 新建 | 21 个 `#[test]`（r0–r11） |
| `native/ghidra-native/include/ghidra_native_db.h` | 2165 | +174（仅尾部） | `GnCrossReadResult` typedef、`GN_CROSS_READ_*` 宏、`gn_mem_get_bytes_at` 声明 |

未触碰：Java 源、`docs` 以外设计稿、其他 Rust 文件（`mod.rs`/`lib.rs` 的 M 状态为本仓库既有未提交改动，非本单元产生）。

## 2. 实现要点

### 2.1 新导出与结构体

```c
typedef struct GnCrossReadResult {
    int64_t count;        /* 0  */
    int32_t status;       /* 8  */
    int32_t reserved[2];  /* 12 */
    int64_t end_addr;     /* 24 */
} GnCrossReadResult;      /* sizeof 32, alignof 8（20 处 4B pad） */

GN_API int32_t gn_mem_get_bytes_at(gn_handle bm, uint32_t space_id,
                                   int64_t start_offset, uint8_t *out,
                                   uint32_t len, GnCrossReadResult *out_result);
#define GN_CROSS_READ_OK          0
#define GN_CROSS_READ_NO_BYTES    1
#define GN_CROSS_READ_NOT_SERVED  2
#define GN_CROSS_READ_INTERNAL    3
```

`status` 是结果字段值，不是 ABI 错误码；错误码只用既有 `-1/-2/-101`（`GN_E_BAD_HANDLE`/`GN_E_ILLEGAL_ARG`/`GN_E_INTERNAL`）。
Rust 侧：`db::ffi_mem::GnCrossReadResult`（`repr(C)`，`Debug/Clone/Copy/PartialEq/Eq`）、`gn_mem_get_bytes_at`。

### 2.2 判定顺序（`cross_read_checked`）

1. `check_handle` → `-1`（不写 `result`）；
2. `out_result` 为 NULL 或未按 `align_of::<GnCrossReadResult>()`（8）对齐 → `-2`；`len == 0` 时到此为止：`count=0, status=OK, end_addr=start_offset, reserved=[0,0]`，不触 `out`；
3. `len > 0` 且 `out` 为 NULL 或未按 8 字节对齐 → `-2`；
4. 循环，最多 `len` 字节。

每次迭代：
- `mem_addr_index::find_block_for_read(bm, space_id, addr)`（U2 索引，signed/unsigned 各一个有序表）未命中 → break（对应 Java `getBlock(addr) == null`，静默短读）；
- 块镜像 `images.get(block_id).sub_blocks().first().kind()`：
  - 无镜像 / 空镜像 → `status=INTERNAL`，返回 `-101`（索引与镜像不一致，属内核不变量破坏）；
  - `Uninitialized` → break，**不计入已读**（oracle `isInitialized()` 为假即停）；
  - `BitMapped | ByteMapped` → `status=NOT_SERVED`，break（oracle 会返回 mapped 块内容，内核不服务 → Java 重跑剩余部分）；
  - `Buffer | FileBytes | Unrouted` → 继续（Unrouted 由下一步的读失败兜底为 NOT_SERVED）；
- `read_block_into(bm, block_id, block_offset, out+count, len-count)`：`plan_read` + `write_spans`（等价 `gn_mem_get_into` 的钳制与 FileBytes 命中计数）；
  - `GN_MEM_NOT_IN_BLOCK(-12)` → `status=NOT_SERVED`，break；
  - 其他负值 → `status=INTERNAL`，返回 `-101`；
  - 返回值 `<= 0` 或 `> remaining` → `status=INTERNAL`，返回 `-101`（零进度若静默会让 Java 死循环，见 R-3）；
- `count += read`；若 `count >= len` → break（**不推进 `addr`**，与 Java 退出时 `addr` 仍指向最后一 chunk 起始一致）；否则 `advance_addr`：
  - signed 空间 `checked_add`，unsigned 空间按 `u64` 回绕 `checked_add`；溢出 → break（吞 `AddressOverflowException`，`addr` 保持旧值）；
- 收尾：仅当 `status == OK && count == 0 && len > 0` 时降级为 `READ_NO_BYTES`（对应 oracle `numRead==0` 抛 `MemoryAccessException("Unable to read bytes at " + end_addr)`）。**该降级必须带 `status == OK` 条件**，否则会覆盖 NOT_SERVED（见 §3-④）。

### 2.3 U2 一侧的配套（仅 `mem_addr_index.rs`）

- `AddrBlockHit { block_id, block_offset, signed_space, initialized, mapped }` 与 `find_block_for_read`：复用 `gn_mem_find_block` 的同一套二分与滑窗收窄；`gn_mem_find_block` 的对外行为与错误文本不变（`lookup()` 抽取只做等价重排，U2 的 27 个契约测试复跑全绿）。
- `hi()` 的溢出修复：`signed` 用 `base + (length as i64 - 1)`、`unsigned` 用 `(base as u64 + (length - 1)) as i64`。原 `base + length as i64 - 1` 在 `base` 靠近 `i64::MAX` 且 `length > 1` 时溢出 panic（被 U3 的 R6 测试暴露于 `mem_addr_index.rs:148`）；`from_desc` 已校验 `base + (len-1)` 不溢出，修复后等价且无 panic。

## 3. 与设计稿的偏差及理由

① **块状态权威 = 块镜像首子块 kind，而非只读 flags。** 设计 §2-②③ 说"用块镜像 kind 与 U2 投影判定"，但未指定镜像与 flags 冲突时的权威。oracle 的 `MemoryBlockDB.isInitialized()/isMapped()` 直接返回 `subBlocks.get(0)` 的状态，`MemoryMapDB.getBytes` 只走 `block.isInitialized()/isMapped()`；镜像首子块是这套判定在 native 侧的唯一直接投影，flags 的 bit0/bit1 是调用方滚动的事实。故判定只认镜像首子块 kind，flags 不参与（`r3b` 用"flags 声称 initialized 但镜像 Uninitialized"钉住这一点）。调用方若事实过期，重启后由镜像重推，不影响判定。
② **内部不复用 `get_into_checked`。** `get_into_checked` 要求 `out % 8 == 0` 且 `offset` 按 8 字节钳制（`GN_E_ILLEGAL_ARG`）；跨块循环的 `dest = out + numRead` 天然不对齐，且 `offset` 已由 U2 索引保证落在块内。故拆出 `plan_read + write_spans` 的内部路径（`read_block_into`），语义与 `gn_mem_get_into` 相同（同样的块内钳制、同样的 FileBytes 命中计数），只去掉调用方对齐前提。
③ **`end_addr` = 最后一 chunk 的起始地址。** 设计称"循环终止时的地址"，Java 原文的 `addr` 在退出时仍指向最后一次读取的 chunk 起始（`addNoWrap` 发生在下一轮迭代顶部）。本实现以"读完 `count >= len` 即 break、不推进"对齐；该值只在 `NO_BYTES` 时被 Java 用于错误消息（`Unable to read bytes at <end_addr>`），与 oracle 的 `<addr>` 一致。
④ **`NO_BYTES` 只在 `status == OK` 时降级。** 首次实现漏了该条件，导致 mapped 首块被改写为 `NO_BYTES`（`r4/r4b` 红）。已修正并保留测试钉住：`NOT_SERVED` 与 `INTERNAL` 不被覆盖。
⑤ **零进度/超窗口 → INTERNAL。** 设计 R-3 预测到"万能全映射块实现可让循环零进度死循环"，选择"显式失败"而不是"静默"。本实现在 `read <= 0`（窗口非空）或 `read > remaining` 时直接 `-101`，不返回 NO_BYTES，避免 Java 侧重启循环后死循环。
⑥ **允许负的 `start_offset`。** `gn_mem_get_into` 拒绝负 offset（`offset must not be negative`），但 U3 的 oracle 在无符号空间里高位地址就是以负 `i64` 出现的（`GnMemBlockDesc.base_offset` 同样如此），A03 的索引也按 unsigned 表处理负值。故 U3 入口不拒绝负值，实际语义由 `space_id` 的有符号性决定；这一点与 U2 一致，与 `get_into` 的入参约束不同，属已知的不对称（见 §5）。
⑦ **U2 的 `hi()` 溢出修复。** 严格说这是 U2 的 bug，但只有 U3 的 R6（signed 空间首块宽度覆盖 `i64::MAX`）才触发，且不修就无法让"溢出静默"的契约成立。修复是等价变换，U2 的 27 个测试复跑全绿。
⑧ **`lookup()` 抽取。** `gn_mem_find_block` 与新入口共用同一查找体，避免两份二分实现漂移；对外错误文本与 `-7` 分支保持不变。
⑨ **状态码 1/2/3 不是新错误码。** 设计 § CREATE_0/§2-⑦ 要求 no-new-codes；本实现的"不服务/内核失败"经 `result.status` 表达，函数返回码仍是 0/`-2`/`-101`，错误码表未动。
⑩ **头文件用 `#define` 而非 enum 定义状态。** 与 U2 `GN_MEM_FIND_*` 风格一致（那些也是 `#define`）；`GN_CROSS_READ_*` 宏不会被 `check-header-exports.ps1` 误计为声明（该脚本只认 `GN_API ... gn_*(`）。

## 4. 钉住的不变量

| 编号 | 不变量 | 测试 |
| --- | --- | --- |
| I1 | 结构体字节布局：count@0/status@8/reserved@12/end_addr@24，size 32，align 8，reserved 归零 | `r0_cross_read_result_is_the_wire_format` |
| I2 | `len==0` 不触 `out`，`count=0,status=OK,end_addr=start` | `r1_zero_length_read_is_ok_and_never_touches_out` |
| I3 | 参数闸门先于解析：坏句柄先于一切、result 指针先于 out、len>0 才检查 out | `r1b_argument_gates_precede_any_resolution` |
| I4 | 地址不在任何块 → `NO_BYTES`，`count=0`，`end_addr=start` | `r2_address_outside_every_block_is_no_bytes_read` |
| I5 | 从未下推索引的句柄 → `NO_BYTES`（getBlock 为 null；oracle 先 NPE，和这里不同，见 §5） | `r2b_handle_without_any_index_is_no_bytes_read` |
| I6 | 首块 `Uninitialized` → 静默 break，`count=0` → `NO_BYTES`；返回码 0 | `r3_uninitialized_first_block_is_a_silent_break` |
| I7 | flags 声称 initialized 但镜像 `Uninitialized` → 以镜像为准（不读） | `r3b_image_kind_outranks_a_contradictory_flag` |
| I8 | 索引称有块但无镜像 → `-101`/INTERNAL，不是短读 | `r3c_index_block_without_an_image_is_internal` |
| I9 | 首块 `BitMapped`/`ByteMapped` → `NOT_SERVED`，`count=0`，返回码 0 | `r4_mapped_first_block_reports_not_served`、`r4b_byte_mapped_first_block_reports_not_served` |
| I10 | 短读：块结束、下一地址无块 → `OK` + 部分字节 | `r5_short_read_stops_at_a_missing_block` |
| I11 | signed 空间 `addr+lastRead` 溢出 → 吞掉、短读、`end_addr` 停在旧值，不 panic | `r6_signed_address_overflow_is_swallowed` |
| I12 | 单块内读按块尾钳制（越界部分不返回、不报错） | `r7_read_is_clamped_at_the_block_end` |
| I13 | 部分读后遇 `Uninitialized` → `OK` + 部分；遇 mapped → `NOT_SERVED` + 部分 | `r8_partial_read_then_uninitialized_block_returns_the_part`、`r8b_partial_read_then_mapped_block_reports_not_served_with_the_part` |
| I14 | 链不可用（镜像里挂了 mger 从未打开的 chain id）→ `-101`/INTERNAL，`-13` 不被压平成短读 | `r9_unavailable_chain_is_internal_not_a_short_read` |
| I15 | 三块连续读按地址序拼装（`"HEAD"` + 16 字节文件块），`count=20`；`gn_mem_file_bytes_hits` 累计 16（每 chunk 的读保持 FileBytes 计数） | `r10_three_blocks_read_in_address_order`、`r11_file_bytes_hits_accumulate_across_blocks` |
| I16 | 起点落在首块内部 → 从块内偏移开始 | `r10b_read_may_start_inside_the_first_block` |
| I17 | 无符号空间高位地址（`>= 0x8000...` 的负 `i64` 表示）可被服务 | `r10c_unsigned_space_high_address_is_served` |
| I18 | 无符号推进跨越 `i64` 符号位回绕不 panic、不截断；signed 首块解决溢出问题 | `r10d_unsigned_advance_wraps_the_signed_representation` |
| I19 | 只写 `count` 字节：短读时 `out[count..]` 保持哨兵值（`r2` 全 0xAA、`r5` 尾部 `0xAA`），`reserved` 恒为 0 | `r2`、`r5`、`r0`、`r1` |

## 5. 测试与日志

所有日志在 `docs/programdb/evidence/rust-core/u3/logs/`。

| 日志 | 命令 | 结果 |
| --- | --- | --- |
| `u3-red.log` | `cargo test --offline --test mem_crossblock_read_no_jvm`（实现前） | EXIT=101，`error[E0432]`：`unresolved imports ... gn_mem_get_bytes_at`、`no GnCrossReadResult in db::ffi_mem` |
| `u3-green-initial.log` | 同上（首版实现） | 16 passed / 5 failed：`r10c`（期望 `b"RAWVALUES"` 9B）、`r1b`（misaligned 测试指针 bug）、`r4`/`r4b`（NO_BYTES 覆盖 NOT_SERVED 真 bug）、`r6`（`mem_addr_index.rs:148` add overflow） |
| `u3-green.log` | 同上（修正后） | `test result: ok. 21 passed; 0 failed; 0 ignored`，EXIT=0 |
| `u3-lib.log` | `cargo test --offline --lib` | `627 passed; 0 failed`，EXIT=0 |
| `u3-all.log` | `cargo test --offline` | EXIT=0；所有套件 0 failed（含 `mem_addr_index_no_jvm` 27、`mem_crossblock_read_no_jvm` 21） |
| `u3-fmt-check.log` | `cargo fmt --check`（`cargo fmt` 后） | EXIT=0 |
| `u3-fmt-check-before-fix.log` | `cargo fmt --check`（格式化前） | 3 处 diff（保留为过程证据） |
| `u3-header-check.log` | `powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-header-exports.ps1` | `declarations=286 exports=286` + `RESULT PASS`，EXIT=0（基线 285/285） |

中间过程细节：r4/r4b 的修复是给 `READ_NO_BYTES` 降级加上 `status == READ_OK` 条件；r6 的修复是 §2.3 的 `hi()`；r1b/r10c 属测试自身错误（misaligned 指针按 32B 步进仍对齐；期望长度把 `RAWVALUES` 多算 1 字节），不改实现。

## 6. 未覆盖项 / 交接

1. **mapped 真实用例**：`r4/r4b` 只覆盖首块 mapped 的判定；块中间出现 mapped、跨块后 mapped 的部分读由 `r8b` 覆盖语义。真实 Java `MappedBlockDB` 的行为与 `MemoryMapDB.getBytes` 在 mapped 块上的早退路径由 Java 侧 + U6 的 mapped 开关收口；Rust 侧承诺"命中 mapped 即以 `NOT_SERVED` 停在块首并保留已读部分"。
2. **`end_addr` 在溢出轮的 Java 侧精确文本**：本实现按 oracle 的 `addr` 变量语义（最后 chunk 起始）实现；`r6` 断言本侧取值，但 Java 抛 `AddressOverflowException` 前的消息文本（`Unable to read bytes at ...`）需 Java 侧用例确认同一值。
3. **R11（`getByte` 单字节）**：设计把消息归到 Java oracle（`getByteAt` 走 `getBytes` 单字节），Rust 侧只需 `len==1` 的通用路径（`r1`/`r2` 已覆盖），单字节错误文本不在本单元。
4. **`-13`（`GN_E_BUFFER_TOO_SMALL`）的归类**：`read_block_into` 视任何非 `-12` 负值一律 INTERNAL；`-13` 由 `plan_read` 的 `-12` 语义保证不会出现（越界以 `-12` 表达），若未来 `plan_read` 增加 `-13` 语义需复核这里的归类。
5. **dbdump `--verify` 交叉**：本单元未新增 `dbdump` 读数路径；U6 的 cross-check（native 读 vs Java 读）应以 `gn_mem_get_bytes_at` 为主入口复核跨块场景。
6. **未并行跑 gradle**：Java 侧接线与用例由 lead 统一调度，本单元未执行 gradle，避免与其他子代理的 Java 改动冲突。
