# U7 契约与证据：A14 `MEMORY_BLOCK_*` + A15 `fireBytesChanged` / `MEMORY_BYTES_CHANGED`

依据：`docs/programdb/design/t1-ls1-u7-events-bytes-changed-design.md`（§4.1–§4.4、§5.1、§7）。
实现语言：Rust（`native/ghidra-native`）。本单元不触碰任何 `Ghidra/` 下 Java 文件，不提交。

## 1. 结论

内核侧（Rust）已按设计产生并排队内存域事件（11–17），新增 append-only ABI（枚举尾 11–17、`gn_mem_event_detail` 结构 48B/align8、导出 `gn_mem_event_detail`），
事件复用 G6 `bmgr` 事件队列的 `seq` / `txn` / `depth` / `visible` / 门控 / `clear` 语义，不另起计数器，不丢事件。
先红后绿完成：13 条 `mem_events_no_jvm` 集成用例全部通过，库单测 633 passed（基线 629，新增 4 条事件队列/布局/编码单测），
全量 829 passed（17 个测试二进制 + 文档测试），`cargo fmt --check` exit 0，头文件导出检查 `declarations=293 exports=293 PASS`。

## 2. 改动文件

| 文件 | 总行数 | U7 改动 |
|---|---:|---|
| `native/ghidra-native/include/ghidra_native_db.h` | 2444 | 枚举 `gn_event_type` 尾部追加 11–17（`:1934-1945`）；尾部追加 U7 声明块 `gn_mem_event_detail` 结构（`:2422-2429`）与导出（`:2438-2439`，位于 `gn_event_suppressed_count` 相关区之后、`#ifdef __cplusplus }` 之前，`:2406-2439`）。`gn_event` 48B 布局未动（`:1947-1957`）。 |
| `native/ghidra-native/src/db/events.rs` | 588 | 新增常量 `GN_EV_MEM_*`（`:51-61`）、地址编码 `encode_mem_address`/`decode_mem_address`（`:73-97`）、`GnMemEventDetail`（`:109-125`）、`EventQueue.details: HashMap<i64, GnMemEventDetail>`（`:186`）、`push_detailed`（`:231-262`，盖章 `seq` 后存 detail）、`detail(seq)` 只读查询（`:267-269`）；`clear` 同时清 detail（`:316-318`）；新增 4 条单测（`:474-588`，枚举、布局、编码 golden、detail 键）。 |
| `native/ghidra-native/src/db/ffi_events.rs` | 199 | 新增导出 `gn_mem_event_detail(bm, seq, out) -> i32`（`:171-199`）：`out == NULL` → `GN_E_ILLEGAL_ARG`；`seq` 不存在/无 detail/已 clear → `GN_E_NO_SUCH_ELEMENT`；坏句柄走 `check_handle`（`GN_E_BAD_HANDLE`/`GN_E_CLOSED`）；不消费队列、不改计数。 |
| `native/ghidra-native/src/db/bmgr.rs` | 5210 | `Bm::record_event_detailed(kind, table_num, key, len, detail)`（`:2437-2448`）：与 `record_event` 相同的事务盖章，调用 `EventQueue::push_detailed`。 |
| `native/ghidra-native/src/db/ffi_mem.rs` | 3922 | `gn_mem_put_into` 成功写完、返回前调用 `emit_bytes_changed(bm, block_id, offset, total)`（`:1036`，定义 `:1054-1072`：`key=start`、`len=total`（clamp 后的实际写入数）、`addr1=start`、`addr2=start+total-1`；`total==0` 不产生）；`mem_event_address`（`:1523-1535`）把 `(space, offset)` 编码为 i64。 |
| `native/ghidra-native/src/db/mem_struct.rs` | 2102 | `PlanMemEvent`（`:185`）与 `Plan::mem_events`（`:659`）；`Plan::mem_event`（`:872`）在 split/join/convert/remove 成功路径推入事件；`resolve_mem_events`（`:1673`）在 commit 中镜像交换**之前**解析 `block_id→key`/地址；`publish_mem_events`（`:1654`）在 commit 末尾、`plan.committed = true`（`:1945`）之前统一入队。 |
| `native/ghidra-native/tests/mem_events_no_jvm.rs` | 948 | 新增 13 条无 JVM 契约/集成用例（见 §6）。 |

未改动：`GN_ABI_VERSION` 仍为 `0x0001_0002`；未新增错误码；未改任何既有导出签名或结构；未翻任何默认开关；未改 `.gbf` 布局；未改 Java。

## 3. ABI 增量（append-only）

### 3.1 `gn_event_type` 尾部追加

| 值 | 符号 | 产生 |
|---:|---|---|
| 11 | `GN_EV_MEM_BLOCK_ADDED` | U7 内无产生点（见 §5 偏差） |
| 12 | `GN_EV_MEM_BLOCK_REMOVED` | `gn_mem_struct_commit` REMOVE |
| 13 | `GN_EV_MEM_BLOCK_CHANGED` | `gn_mem_struct_commit` convert（`len=0`） |
| 14 | `GN_EV_MEM_BLOCK_MOVED` | reserved，**永不产生**（move 发 16） |
| 15 | `GN_EV_MEM_BLOCK_SPLIT` | `gn_mem_struct_commit` SPLIT |
| 16 | `GN_EV_MEM_BLOCKS_JOINED` | `gn_mem_struct_commit` JOIN（含 move 等价路径） |
| 17 | `GN_EV_MEM_BYTES_CHANGED` | `gn_mem_put_into`；convert 的写成功步骤 |

1–10 的数值和含义不变。

### 3.2 `gn_mem_event_detail`（48 bytes, align 8，全部 native-endian）

| 偏移 | 字段 | 含义 |
|---:|---|---|
| 0 | `int64_t seq` | 对应 `gn_event.seq` |
| 8 | `int64_t addr1` | 主地址：start / oldStartAddr；不适用 `GN_EVENT_NO_KEY`（`INT64_MIN`） |
| 16 | `int64_t addr2` | 次地址：end / newBlock.start；不适用 `GN_EVENT_NO_KEY` |
| 24 | `int64_t block_id_old` | SPLIT 原块 / JOINED 被吸收块；0 不适用 |
| 32 | `int64_t block_id_new` | SPLIT 新块 / JOINED 结果块；0 不适用 |
| 40 | `uint8_t reserved[8]` | 恒 0 |

地址编码（Rust 固化，`events.rs:73-97`）：`addr = (space << 48) | offset`，`space ∈ [0, 2^15-1]`（位 48..62），`offset ∈ [0, 2^48-1]`（位 0..47），第 63 位恒 0，因此编码值不为负数、不会与 `GN_EVENT_NO_KEY` 冲突；`space=0, offset=0` 编码为 0。Java 只解码、不重算。

### 3.3 导出

```c
GN_API int32_t gn_mem_event_detail(gn_handle bm, int64_t seq,
                                   gn_mem_event_detail *out);
```

只读、按 `seq` 查询 detail；不消费队列、不改计数。错误复用既有码：NULL out → `GN_E_ILLEGAL_ARG (-4)`；未知 seq/无 detail/已 clear → `GN_E_NO_SUCH_ELEMENT (-5)`；坏句柄 → `GN_E_BAD_HANDLE (-1)` / `GN_E_CLOSED (-3)` / 已关闭仍按 `check_handle`。无新错误码。

## 4. 产生点与顺序

1. `gn_mem_put_into`：内核写成功后、返回前 emit type 17。`table_num=0`，`key=start_addr`，`len=total`（clamp 后的实际写入字节数，不是请求 len），detail `addr1=start`, `addr2=start+total-1`。`total==0` 不发事件。写失败不发。
2. U4 结构操作（`gn_mem_struct_commit`）：
   - SPLIT → `[15]`；`table_num=原块 id`，`key=start`，`len=原块长度`；detail `addr1=start, addr2=start+split_offset, block_id_old=原块, block_id_new=新块 key`。
   - JOIN → `[16]`（绝不发 14）；`table_num=结果块 id`，`key=结果块 start`，`len=合并后长度`；detail `addr1=被吸收块旧 start, addr2=结果块 start, block_id_old=被吸收块, block_id_new=结果块`。
   - convertToInitialized → `[13, 17]`（13 先于 17，中间无 RESTORED/其它事件）；`table_num=块 id`，CHANGED `len=0`、detail `addr1=start, addr2=NO_KEY`；BYTES_CHANGED `table_num=0, len=块长`，detail `addr1=start, addr2=end`。
   - REMOVE → `[12]`；`len=块长`，detail `addr1=start, addr2=end, block_id_old=0, block_id_new=0`（旧块 id 在 `table_num`）。
3. 所有事件都经 `Bm::record_event_detailed → EventQueue::push_detailed`，盖章 `seq`/`txn`/`depth`/`visible`，复用现有事件门控：门关闭时事件仍入队且 `visible=0`，累计 `suppressed`；`gn_events_set_enabled(false→true)` 首条追加 `GN_EV_RESTORED(9)`（既有机制）。不另起计数器，不丢事件。
4. 事件入队时机：U4 commit 在所有行写/删成功后，先解析事件 id/地址（镜像交换前，见 §5），再完成镜像 reload/detach 与释放，最后 `publish_mem_events` 入队，才置 `committed` 并返回成功；任何中途失败都不发事件。

## 5. 偏差、实现解释与未覆盖项

### 偏差 / 实现细节

- **13 ADDED 无生产者**：设计 §4.1 表中 11 标“产生”，但 U4 ABI 无 add-block 操作，本单元按要求只注入 `put_into` 与 split/join/convert/remove；`GN_EV_MEM_BLOCK_ADDED` 仅入枚举，待 shell/U6 addBlock 路径。头文件注释已写明。
- **14 MOVED 永不产生**：按现网 oracle，move 路径发 16。
- **move 等价验证用 JOIN + 门控**：U4 无独立 MOVE 操作码；R3 用例以 JOIN 在 `events_enabled=0` 时提交、恢复后 poll，验证 suppressed 事件先入队、`RESTORED(9)`（visible=1）先于 16、16 的 detail 旧/新地址正确、无 14。
- **地址/ID 解析时机**：`gn_mem_reload`/`gn_mem_detach`（`ffi_mem.rs` 的 `put_image`/detach）会删除 `store.block_addr`/`span_keys` 投影（替换镜像使旧投影失效）。因此 commit 在镜像循环之前调用 `resolve_mem_events` 取地址事实，发布仍在 commit 最末尾；语义仍为“成功路径、返回前入队”。
- **suppressed 计数**：JOIN 提交期间行表自身的 G6 事件（PUT/DELETE）也会被抑制，故 R3 用例断言 `suppressed >= 1`，并单独断言 JOIN 的 16 `visible=0`、`RESTORED` 为可见首条、`visible` 视图只返回 `RESTORED`。
- **测试过滤**：commit 还会产生 G6 行表事件（2/3），测试用 `mem_events()` 过滤 11..17 后断言内存域序列；R2 另断言全队列无 `RESTORED` 夹入。

### 未覆盖 / 未决项（不在 U7 内核单元可完成范围内）

1. Java 壳派发（`NativeMemoryView`/`program.database.mem` 按 seq 取 detail 并 `fireEvent`/`setChanged`）按硬约束不改 Java，未实现未验证；O6 的 Java 对拍不在本证据内。
2. `fireBlockAdded` 的树投影与 ADDED(11) 产生点未覆盖（无对应内核操作码）。
3. `AddressOverflowException` 等价语义：地址编码越界/负偏移时 `encode_mem_address` 返回 `None`，detail 填 `GN_EVENT_NO_KEY`（不产生错误码）；溢出→`AssertException` 的 Java 侧失败语义未在 Rust 复现，列为未决。
4. START 地址 + 长度溢出（`addr2 = start + n - 1` 无法编码）时 addr2 退化为 `GN_EVENT_NO_KEY`，未发错误。
5. NET 对象型 old/new 跨 FFI 的 `block_id ↔ MemoryBlockDB` 对象还原、`nameBlockMap` 缓存失效、RESTORED 双重派发风险：均归 Java 壳，未验证。
6. O7（分析产出等价）不在 U7 出口；mapped 子块事件路径（mapped=0 闸门）未取证。
7. R8 读路径不变量以“`gn_mem_get_into` 后 count=0、无事件、无队列增长”的集成断言覆盖，未做锁级静态插桩。
8. `cargo fmt` 覆盖整个 crate，可能顺带重排了他人未提交文件的格式（无语义变更）。

## 6. 测试清单与结果

`native/ghidra-native/tests/mem_events_no_jvm.rs`（13 条，全部 passed）：

- `r0_layout_and_enum_are_append_only`：枚举 11–17，`GnEvent` 与 `GnMemEventDetail` 尺寸/偏移。
- `r1_put_into_emits_bytes_changed_with_encoded_addresses`：type 17、`key=addr(3,0x1005)`、`len=3`、detail addr1/addr2、seq 单调。
- `r1_sequence_is_the_queues_own_and_strictly_increasing`：seq 由队列盖章且严格递增。
- `r2_convert_to_initialized_emits_changed_then_bytes_changed`：`[13,17]`，无 RESTORED，detail 正确。
- `r3_join_reports_joined_with_old_and_new_ids`：16 非 14，detail 旧/新 id 与地址。
- `r3_join_while_disabled_is_suppressed_then_restored`：门关闭 suppressed，恢复后 RESTORED 先于可见 16。
- `r4_split_reports_original_and_fresh_block`：15，原块/新块 id 与地址。
- `r4_remove_reports_the_removed_range`：12，起止地址与长度。
- `r5_detail_contract`：NULL out→-4，未知/已 clear seq→-5，坏句柄→-100，只读不消费。
- `r5_pressure_keeps_every_event_and_clear_keeps_the_sequence`：65538 条事件无丢无重排，clear 不重置 seq 且丢 detail。
- `r7_clamped_write_reports_the_stored_count_not_the_request`：短写按 clamp 后 n（offset 6、请求 10、余 2 → len 2、addr2=0x3007）。
- `a_zero_length_write_emits_nothing`：0 字节写不发事件。
- `r8_read_path_takes_no_event_nor_queue_growth`：读路径 count=0、无事件。

结果：

- RED（实现前）：`cargo test --offline --test mem_events_no_jvm` 编译失败（E0425/E0432/E0599，缺 `record_event_detailed`、`GnMemEventDetail`、`gn_mem_event_detail` 等 7 处）→ `logs/red-mem_events_no_jvm.log`。
- GREEN：13 passed; 0 failed → `logs/green-mem_events_no_jvm.log`。
- `cargo test --offline --lib`：633 passed（基线 629 + 4 条新增单测）→ `logs/lib-test.txt`。
- `cargo test --offline`：829 passed，0 failed（17 个 `running N tests` 块 + 文档测试）→ `logs/all-tests.txt`。
- `cargo fmt --check`：EXIT 0 → `logs/fmt.txt`。
- `powershell -File docs/programdb/tools/check-header-exports.ps1`：`declarations=293 exports=293`、`RESULT PASS` → `logs/header-check.txt`。

## 7. 证据路径（绝对）

- 红：`D:\prog\github\ghidra\docs\programdb\evidence\rust-core\u7\logs\red-mem_events_no_jvm.log`
- 绿：`D:\prog\github\ghidra\docs\programdb\evidence\rust-core\u7\logs\green-mem_events_no_jvm.log`
- 库单测：`D:\prog\github\ghidra\docs\programdb\evidence\rust-core\u7\logs\lib-test.txt`
- 全量：`D:\prog\github\ghidra\docs\programdb\evidence\rust-core\u7\logs\all-tests.txt`
- fmt：`D:\prog\github\ghidra\docs\programdb\evidence\rust-core\u7\logs\fmt.txt`
- header：`D:\prog\github\ghidra\docs\programdb\evidence\rust-core\u7\logs\header-check.txt`
- 本文件：`D:\prog\github\ghidra\docs\programdb\evidence\rust-core\u7\CONTRACT.md`

## 8. 复现命令

在 `D:\prog\github\ghidra\native\ghidra-native` 下：

```
cargo test --offline --test mem_events_no_jvm
cargo test --offline --lib
cargo test --offline
cargo fmt --check
```

在仓库根 `D:\prog\github\ghidra` 下：

```
powershell -File docs/programdb/tools/check-header-exports.ps1
```
