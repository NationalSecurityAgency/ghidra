# T1 LS-1 C5b/C5c 只读 RECON（mapped 结构操作内核 + mapped 读写服务内核）

> 基准：HEAD=`ac75d915434ac140bb25137716153a4790bb124d`（`programdb(LS-1-C2e-shell)`，ABI minor 5）。行号取自该 HEAD 的当前工作树；`git status --short` 在侦察时点对 `native/ghidra-native/src/db/ffi_mem.rs`、`native/ghidra-native/src/lib.rs`、`native/ghidra-native/include/ghidra_native_db.h` 无输出（c5a 尚未落盘，或落盘后需以其 diff 复核）。标注「c5a 在制」的函数签名/行号均以设计稿 §3.2 草案为准，待 c5a 实现后复核，**C5b/C5c 实现子代理开工前必须重读 c5a 的最终 diff**。
> 依据：`docs/programdb/design/t1-ls1-c5-mapped-sink-design.md`（下称设计稿，§2/§3.3/§3.4/§4/§6/§7 已全读）、`docs/programdb/evidence/rust-core/ls1/C4-overlay/CONTRACT.md`、`docs/programdb/evidence/rust-core/ls1/C2e/CONTRACT.md`、`docs/programdb/evidence/rust-core/ls1/C2b/CONTRACT.md`、`docs/programdb/evidence/rust-core/ls1/C2c/CONTRACT.md`，及下文逐条标注的 Rust/Java 现行源码。
> 本报告只读：除本文件与 `logs/` 外未改任何源码/测试/头文件/文档。所有路径为仓库根相对；Java oracle 行号为当前工作树实测值（设计稿 §7 的部分行号已随 C2b–C2e 壳侧改动位移，见 §6 开放问题 OQ-1）。

---

## 1. C4 overlay 编码器现状（C5b 复用的确切接口）

### 1.1 已落地的编码器（`native/ghidra-native/src/db/mem_struct.rs`）

C4 已在 HEAD 落地（`docs/programdb/evidence/rust-core/ls1/C4-overlay/CONTRACT.md:14-53`），不是待办项。精确面：

| 符号 | file:line | 签名/语义 |
|---|---|---|
| `OverlayTail` 结构体 | `native/ghidra-native/src/db/mem_struct.rs:127-134` | `pub struct OverlayTail { scheme: i32, encoded_address: i64 }`，`#[derive(Clone, Copy, Debug, PartialEq, Eq)]` |
| `decode_byte_scheme`（私有） | `native/ghidra-native/src/db/mem_struct.rs:140-153` | `fn decode_byte_scheme(scheme: i32) -> Option<(i32, i32)>`；`0 -> Some((1,1))`；负数或 `>0x3fff` -> `None`；解包 `m=(scheme>>7)&0x7f, s=scheme&0x7f`；`m<1||s<1||m>s -> None` |
| `is_one_to_one_byte_scheme`（pub） | `native/ghidra-native/src/db/mem_struct.rs:159-161` | `pub fn is_one_to_one_byte_scheme(scheme: i32) -> bool`；判据 `decode(...).map_or(false, \|(_,s)\| s<=1)`。接受规范 `0` 与非规范 `129`（m=1,s=1） |
| `encode_overlay_split_tail`（pub） | `native/ghidra-native/src/db/mem_struct.rs:170-183` | `pub fn encode_overlay_split_tail(kind: u8, scheme: i32, encoded_address: i64, advance_bytes: i64) -> Option<OverlayTail>`。仅 `kind==KIND_BYTE_MAPPED(1)` 且 1:1 时返回 `Some(OverlayTail { scheme: 0, encoded_address: encoded_address.saturating_add(advance_bytes) })`；其余一律 `None` |
| 单元测试 `overlay_encoder_advances_only_the_canonical_one_to_one_byte_mapping` | `native/ghidra-native/src/db/mem_struct.rs:2162-2191` | 钉住 `0` 与 `129` 均归一为 `scheme=0, encoded+4`；`130`（1:2）与 `KIND_BIT_MAPPED` 返回 `None` |

kind 常量在同文件 `native/ghidra-native/src/db/mem_struct.rs:117-121`：`KIND_BIT_MAPPED=0, KIND_BYTE_MAPPED=1, KIND_BUFFER=2, KIND_UNINITIALIZED=3, KIND_FILE_BYTES=4`。

**重要口径（与设计稿 §2.7 的措辞差异）**：`encode_overlay_split_tail` 推进的是**落盘的 `data2`（encodedAddress key）做简单整数加法**（`saturating_add(advance_bytes)`，`mem_struct.rs:181`），不是在地址空间里解码 AddressMap key 再加偏移。C4 CONTRACT 已显式登记该残余风险：`docs/programdb/evidence/rust-core/ls1/C4-overlay/CONTRACT.md:108-113`（“does not decode an arbitrary Java `AddressMap` key … If future C5/oracle parity cases involve address map segments whose keys are not linear in source offset, that mapping needs a separate AddressMap-aware follow-up”）。C5b 复用该编码器即继承此未取证项（见 §6 OQ-5、§5 坑 P-6）。

### 1.2 split 调用链（`Plan::split`）

`Plan::split` 位于 `native/ghidra-native/src/db/mem_struct.rs:935-1161`（`fn split(&mut self, op: &GnMemStructOp) -> i32`，`:935`）。

- **mapped 门（HEAD 已纠正，设计稿的旧行号 `:899` 已失效）**：`:952-967`
  - `let first = &main.subs[0].1;`（`:952`）
  - BIT_MAPPED：`mem_illegal("Split cannot be done on a bit-mapped block")`（`:953-955`）——保持拒绝（M-DEC/DA186 Q2=a 不要求 bit split）。
  - BYTE_MAPPED：`if !is_one_to_one_byte_scheme(first.data1)`（`:957`）才拒绝，消息 `"Split cannot be done on a byte-mapped block with {data1}"`（`:958-961`）。**设计稿 §2.7/§3.4 说的「`:899` 谓词 `first.data1 != 1` 与落盘语义相反」已由 C4 修复**（见 `mem_struct.rs:963-966` 注释）；驳回消息里的 scheme 值现在也是真实的 `data1`。C5b **不要再改此处谓词**，除非 c5a/C4 后续有新裁定——此处已是正解。
- **尾行编码（HEAD 已纠正物理落点，设计稿的 `:1049-1053` 旧描述已失效）**：`:1078-1129`
  - 尾行默认克隆 `data1: row.data1, data2: row.data2`（`:1084-1085`）。
  - `KIND_BUFFER`：`ChainOp::Split`，`tail.data1 = -1`，`chain_slot=Some(slot)`（`:1088-1096`）。
  - `KIND_FILE_BYTES`：`tail.data2 = row.data2.saturating_add(local)`（`:1100`）——仅推进 `data2`，`data1`（layer id）不变。
  - `KIND_BYTE_MAPPED`：调用 `encode_overlay_split_tail(row.kind, row.data1, row.data2, local)`（`:1108-1109`），`Some` 则 `tail.data1 = encoding.scheme`（规范化为 0）、`tail.data2 = encoding.encoded_address`（`:1120-1121`）；`None` 返回 `mem_illegal("Split cannot be done on a byte-mapped block with {row.data1}")`（`:1112-1118`）（缝行与首行 scheme 不一致时的兜底拒绝）。注意：`local = offset - start` 是子块内字节偏移（`:1056`），1:1 时源字节推进量与 `local` 相等。
  - 其余 kind（含 BIT_MAPPED）：`tail.data1 = 0; tail.data2 = 0`（`:1125-1126`，即设计稿所指「抹字段」的现行位置）。BIT_MAPPED 在门处（`:953-955`）已被整块拒绝，故该臂不可达；其余 kind 中只有本臂，但语义应保持 `0/0`，不要误改。
- **边界/移行**：`start >= offset` 整行移入新块、只改 `parent_id/start_offset`，`data1/data2` 原样保留（`:1033-1046`）；`end <= offset` 整行留守、不写回（`:1047-1054`）。这与 Java `ByteMappedSubMemoryBlock.split`（写回规范 scheme 0 + `mappedAddress.add(offset)` 的 wrapping 加、再 `getKey` 重编码，`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/ByteMappedSubMemoryBlock.java:189-200`）的**可观察结果等价**（规范化 0 + data2 推进），但做了「AddressMap key 线性」假设（见 §1.3）。
- **事件/镜像**：split 发 `GN_MEM_STRUCT_EVENT_SPLIT`（`:1147-1153`）与 `GN_EV_MEM_BLOCK_SPLIT`（`:1014-1025`）；`image_targets=[(Existing,RELOAD),(Fresh,RELOAD)]`，`mirror_action=GN_MEM_STRUCT_MIRROR_RELOAD_BOTH`，`rebuild=1`（`:1154-1159`）。

### 1.3 C5b 复用方式与需要扩展的参数

**已满足、无需改动**：`gn_mem_struct_plan` 的 SPLIT 路径（1:1 接受、非 1:1 拒绝、bit 拒绝、尾行推进、边界移行保留）已是终态形态。C5b 在 split 上的剩余工作不是改 `Plan::split` 的编码逻辑，而是两件事：

1. **`gn_mem_sub_block_plan` 的 mapped data2 递进**（`native/ghidra-native/src/db/row_codec_memory.rs:374-428`，详见 §2.2）——这是 C5b 的主要缺口，设计稿 §3.4 已点名。
2. **commit 后的 mapped 侧状态重建**（`native/ghidra-native/src/db/mem_struct.rs:1974-1999` 的 image swap 循环，详见 §2.4）——split 产生的新块、移行行都需在 c5a 的 `gn_mem_mapped_register` 面上同步。

**需要扩展的参数（建议）**：`gn_mem_sub_block_plan` 是已发布的 FFI 签名（`row_codec_memory.rs:374-383`：`total_len, max_sub_block_size, kind, data1, data2_base, out_specs, out_cap, out_count`），按 ABI append-only 规则**不得改旧签名**；必须新增函数或新增不冲突的标志。两种落法（lead 裁决，见 OQ-3）：
- (a) 新导出 `gn_mem_sub_block_plan_mapped(...)`：参数在旧签名上追加 `advance_mode`/`source_stride`，内部对 BYTE_MAPPED 按段 `boundary_offset` 用 `encode_overlay_split_tail` 推进 `data2`，对 BIT_MAPPED 按 `offset/8` 推进（见 §2.2 第 3 点）。旧 `gn_mem_sub_block_plan` 保持恒定行为但加文档注记「mapped kind 的 data2 恒定为 base，不满足 Java 大块切分语义」。
- (b) 不动 `gn_mem_sub_block_plan`，由调用方（壳/C5c）对返回 spec 数组做后处理推进——但这会把编码逻辑复制到壳侧，违反 M-DEC-6「编码器落 C4、C5 复用、禁止双写」（设计稿 §5）。**不推荐**。

**非 1:1 给出 `-22` 而非 `-2` 的问题**：`gn_mem_sub_block_plan` 走 `mem_illegal`（-2，`row_codec_memory.rs:103-106,390`）。设计稿 §2.6 提议非法比例用 `-22 GN_MEM_MAPPED_BAD_SCHEME`。C5b 若新增 `gn_mem_sub_block_plan_mapped`，应在该新函数内对非法 scheme 返回 -22（前提是 c5a 已导出该错误码常量）；旧 `gn_mem_sub_block_plan` 不要改码值（Java 壳侧的 catch 分支已按 -2 登记，见 C2b CONTRACT §1）。split 的非 1:1 拒绝保持现行 `-2`（`mem_struct.rs:957-961`，壳侧映射为 `IllegalArgumentException`，C2b CONTRACT §3 已登记为 O3 口径）——不要顺手改成 -22，否则会打穿已收口的 C2b 映射表（`docs/programdb/evidence/rust-core/ls1/C2b/CONTRACT.md:44`）。

**bit-mapped 的 data1=0/data2 递进缺口**：C4 编码器对 BIT_MAPPED 恒返回 `None`（`mem_struct.rs:176`），`gn_mem_sub_block_plan` 对所有非 BUFFER kind 把 `data2` 恒设为 `data2_base`（`row_codec_memory.rs:422`）。Java 大块切分时 BIT_MAPPED 段的源地址按 `(length-1)/8` 推进（`BitMappedSubMemoryBlock.java:70-73` 的 `getMappedRange` 口径）。若 C5b 要补 `gn_mem_sub_block_plan` 的 mapped 递进，BIT_MAPPED 必须单独处理：`advance = segment_boundary_offset / 8`（整数除，对应 `mappedAddress.addNoWrap(off/8)`，`BitMappedSubMemoryBlock.java:147`）。这条 C4 没有覆盖（C4 只管 1:1 ByteMapped split），是 §5 的坑 P-5。

### 1.4 C4 已验证的证据（C5b 不要重写）

- 集成测试 `c4_one_to_one_byte_mapped_split_advances_the_tail_encoded_address`（`native/ghidra-native/tests/mem_struct_no_jvm.rs:1634-1709`）：三行 1:1 ByteMapped（data2=`0x9000/0x9010/0x9020`），块 `0x7000..0x7018`，split_offset=12 切中第二行（`local=4`）；断言头行 `data1=0,data2=0x9010`（`:1665-1669`）、尾行新块 `data1=0,data2=0x9014`（`:1678-1682`）、移行行 `data2=0x9020` 不变（`:1698-1708`）。
- 集成测试 `c4_non_one_to_one_and_bit_mapped_splits_still_refuse`（`native/ghidra-native/tests/mem_struct_no_jvm.rs:1712-1758`）：BIT_MAPPED（kind 0, data1=1）与 scheme=130（1:2）均返回 `GN_MEM_ILLEGAL_ARG(-2)`，且 `result.plan==u64::MAX`（计划句柄哨兵），错误文本含 `bit-mapped` / `byte-mapped block with 130`。
- 证据日志路径见 `docs/programdb/evidence/rust-core/ls1/C4-overlay/CONTRACT.md:81-90`（本报告未复跑；C5b 实现子代理应复跑上面两个用例确认绿）。

---

## 2. C5b 改动点清单（mapped 结构操作，带 HEAD file:line）

### 2.1 `mem_struct.rs` 侧：已完成 vs 仍需改

| # | 位置 | 现行语义（HEAD） | C5b 动作 |
|---|---|---|---|
| B-1 | `native/ghidra-native/src/db/mem_struct.rs:952-967`（split mapped 门） | 已由 C4 修好：`is_one_to_one_byte_scheme(first.data1)` 判 1:1（含规范 0 与 129），非 1:1/bit 拒绝，消息含真实 scheme | **不改**。设计稿 §3.4/§2.7 的「修正谓词」已由 C4 落地；C5b 只需复跑 C4 两例确认未回归 |
| B-2 | `native/ghidra-native/src/db/mem_struct.rs:1103-1123`（尾行 `KIND_BYTE_MAPPED` 臂） | 调 `encode_overlay_split_tail`，归一 0 + 推进 data2；`None` 时拒绝 | **不改编码逻辑**。唯一可选强化：`None` 时错误文本建议区分「首行与缝行 scheme 不一致」（当前文案与门处相同，易迷惑排障），但不阻塞 |
| B-3 | `native/ghidra-native/src/db/mem_struct.rs:1124-1128`（`_` 臂抹字段） | BIT_MAPPED（不可达）/UNINITIALIZED/FILE_BYTES(unreachable?) 尾行 `data1=0,data2=0` | **不改**。注意 FILE_BYTES 走 `:1097-1102` 臂，UNINITIALIZED 块 split 已由首行 kind 检查覆盖？（查：split 门只显式拒 BIT/非1:1 BYTE 与 OTHER overlay，Uninit/Buffer 允许 split；尾行 UNINITIALIZED 的 `0/0` 与旧行 `data1/data2` 应一致，当前行为保留） |
| B-4 | `native/ghidra-native/src/db/mem_struct.rs:1164-1318`（`join`） | `:1179-1184` 显式拒绝任一首行 mapped：`mem_illegal("Cannot join mapped blocks")`。merge 判定（`:1201-1212`）只认 BUFFER/FILE_BYTES/UNINITIALIZED 同型对，mapped 已在门处挡住 | **保持拒绝**（设计稿 §2.7 join 行：只保证错误类型/时机与 oracle 的 `IllegalArgumentException` 经 `-2` 一致，不新增 join 能力）。仅需确认 join 对 mapped 的 `-2` 文本在 C2b 壳侧映射为 `IllegalArgumentException`（C2b CONTRACT §3） |
| B-5 | `native/ghidra-native/src/db/mem_struct.rs:1321-1428`（`to_initialized`） | 首行非 UNINITIALIZED 直接拒绝：BUFFER 给 `"Only an Uninitialized Block may be converted..."`（`:1328-1332`），其余（含 mapped）给 `"Block is of a type that cannot be initialized"`（`:1333`）。删全部旧子行（`:1356-1359`）、按 GBYTE 切新建 BUFFER 行（`:1362-1389`）、`mirror_action=RELOAD, rebuild=1`（`:1424-1426`） | **不改计划逻辑**。但注意：mapped 块调 TO_INITIALIZED 收到通用文案而非 mapped 专属文案——与 Java `convertToInitialized` 对 mapped 的行为是否同文案，须在 C5b 实现时对拍 oracle（Java `MemoryBlockDB` 的 initialize 路径）；当前内核文案是 C2b 既有口径，不要擅自改（C2b CONTRACT §3 登记为 O3 变更）。**commit 后须配合 mapped 侧状态清空**（见 B-9） |
| B-6 | `native/ghidra-native/src/db/mem_struct.rs:1431-1513`（`to_uninitialized`） | 首行 UNINITIALIZED 拒绝（`:1437-1441`）；首行非 BUFFER 拒绝 `"Block is of a type that cannot be uninitialized"`（`:1442-1444`）——**mapped 的 BYTE_MAPPED/BIT_MAPPED 走此文案**。删子行、释放 BUFFER chain（`:1445-1451`）、单行 UNINITIALIZED（`:1452-1475`）、`mirror_action=RELOAD, rebuild=1`（`:1509-1511`） | 计划逻辑不改；commit 后 mapped 侧状态须随 RELOAD 清空（旧 mapped 事实不得残留到新 UNINITIALIZED 镜像上）。**需裁点**：设计稿 §2.7 说 initialize/uninitialize 的 mapped 转换「须与 oracle 同形（mapped→buffer/uninit）」——但现行内核对 mapped 的 `to_uninitialized` 是**拒绝**（文案 `cannot be uninitialized`），而非删除后重建。若 oracle 允许 mapped→uninitialized，C5b 需放行并按通用删行重建走；若 oracle 也拒绝，保持现行。**在查到 Java 原文前不要改**，列为 OQ-2（见 §6） |
| B-7 | `native/ghidra-native/src/db/mem_struct.rs:1516-1553`（`remove`） | 无 kind 门：遍历子行，BUFFER 释放 chain（`:1522-1524`），统一 `sub_deletes` + `block_deletes`（`:1525-1529`），`mirror_action=DETACH, rebuild=1`（`:1549-1551`），发 `GN_EV_MEM_BLOCK_REMOVED`（`:1539-1548`） | 计划逻辑对 mapped 正确（删行即删映射的持久化行）。commit 的 DETACH 须连带清 mapped 侧状态（见 B-9）。**源块删除时反向索引**（Java `getMappedBlocks()` 反向索引，`MemoryMapDB.java:917-934` 读取、`initializeBlocks` 时构建）——内核侧状态是按 `block_id` 索引的正向表，删源块不删 mapped 块的侧状态；读到已删源时 `find_block_for_read` 返回 None -> C5c 的源缺失路径（见 §3.4）。该行为须在 C5b/C5c 接口处说清，不要在 remove 计划里去级联删除别的块的侧状态 |
| B-8 | `native/ghidra-native/src/db/mem_struct.rs:1556-1601`（`check_coverage`） | 逐行校验子行 tiling（非空、length>0、首行 offset=0、逐行相接、无溢出，`end==length`），映射 kind 无特殊处理 | 不改。映射子行的 length 是块内字节长（bit-mapped 以 bit 计的 length 语义由 c5a 的 `length_bits` 表述，见 §4.1），tiling 校验不受影响 |
| B-9 | `native/ghidra-native/src/db/mem_struct.rs:1974-1999`（commit 的 image swap 循环） | 按 `image_targets` 逐项：`RELOAD` -> `ffi_mem::gn_mem_reload(bm, id, subs, len)`（`:1983-1990`）；`DETACH` -> `ffi_mem::gn_mem_detach(bm, id)`（`:1991-1996`）。当前 `gn_mem_*` 都是 `put_image` 别名（`ffi_mem.rs:678-691`），会清 `block_addr/span_keys/file_bytes_chains`（`:647-651`）并 `generation++`（`:652`） | **C5b 的 commit 侧唯一实质改动点**：c5a 在 `MemStore` 上新增的 mapped 侧状态字段（设计稿 §3.2 的 register/get/put 族）必须在 `put_image` 的清表点（`:647-652`）与 `gn_mem_detach` 的清表点（`ffi_mem.rs:713-719`）**同位置同步清空**，并在 RELOAD 完成后由**壳侧**（或 commit 内、读表推导）重推 mapped 事实。两种实现路线（lead 裁决，OQ-4）：(i) 壳在 commit 返回后按 `mirror_action/rebuild` 重推 `gn_mem_mapped_register`（与 `gn_mem_set_block_addr`/`gn_mem_set_file_bytes_chains` 既有「推完才有数」模式一致，见 §3.1）；(ii) commit 内直接从已落盘的 `GnMemSubRowV3.data1/data2` 推导并 register——但 `data2` 是 AddressMap key，需 c5a 的解码面（M-DEC-1 已裁壳侧解码（a），内核不解 key），故 (ii) 不可行。**结论：走 (i)，C5b 在内核侧只保证 `put_image`/`detach` 清表与 generation 同代际，register 时序归 C5d 壳接线** |
| B-10 | `native/ghidra-native/src/db/mem_struct.rs:1787-1811`（`image_subs`） | 按行 kind 映射为 `GnMemSub`：BUFFER `(data1,0)`，FILE_BYTES `(fb_chain, data2.max(0))`，其余 `(-1, 0)`（mapped 落此臂，`chain_id=-1, chain_base=0`） | C5c 真正动工前须确认：mapped 的 `GnMemSub(chain_id=-1, chain_base=0)` 进 `BlockImage::new`（`mem.rs:165-210`）是合法的（tiling 与 `chain_base+byte_len` 不溢校验通过，`mem.rs:175-186`），且在 `image_chain_ids`（`ffi_mem.rs:532-544`）不收资源——mapped 无链，不需要改。`resolve` 对 mapped 仅产出 kind 标记（`mem.rs:284-289`），byte 位置语义不在此层——**不要试图在这里给 mapped 填 chain_base 做换算**，源地址换算归 `mem_mapped.rs`（c5a） |
| B-11 | `native/ghidra-native/src/db/mem_struct.rs:2064-2143`（`gn_mem_rebuild_from_tables`） | 全表扫描、按 parent 分组、`check_coverage`、`GnMemSub` 映射（同 B-10：`_` -> `(-1,0)`，`:2107-2111`），逐块 `gn_mem_reload`（`:2125-2129`），表缺块 `gn_mem_detach`（`:2132-2139`） | 同 B-9：mapped 镜像经此路径重建后侧状态被清、待壳重推。**注意启动时序**：进程重启 `initializeBlocks` 全量重推时 mapped register 必须紧跟——C5d 须保证 `gn_mem_rebuild_from_tables` 返回后立刻批量 register，否则窗口期映射读返回 -20/-12（分派见 §5.2）。可接受（fail-closed），但须在 CONTRACT 里写明 |

### 2.2 `gn_mem_sub_block_plan` 的 data2 恒定问题（C5b 主缺口）

现行实现 `native/ghidra-native/src/db/row_codec_memory.rs:374-428`：

- 签名 `gn_mem_sub_block_plan(total_len, max_sub_block_size, kind: u8, data1: i32, data2_base: i64, out_specs, out_cap, out_count)`（`:374-383`）。
- 逐段 `data2: if kind == 2 { 0 } else { data2_base }`（`:422`）——**除 BUFFER 外所有 kind 的每段 data2 都等于同一个 `data2_base`**，注释自承「for the other kinds data2_base is the caller-supplied offset / encoded address」（`:420-421`）。对 FILE_BYTES 这在语义上也错（每段 file offset 应递进），但 FILE_BYTES 大块切分走 Java `FileBytesSubMemoryBlock.split`（`mem_struct.rs:1100` 已推进 data2），`gn_mem_sub_block_plan` 的 FILE_BYTES 恒定是存量问题；C5b 只需修 mapped 两类，不要扩大战果。
- 校验：`total_len<0 || max<=0` -> -2（`:389-391`）；`kind>4` -> `-14 GN_MEM_BAD_ROW`（`:392-394`）；`count > MAX_SUBS(1<<20)` -> -2（`:398-400`）；容量不足 -> `GN_E_BUFFER_TOO_SMALL(-9)`（`:403-405`）。
- 调用方：现有集成测试 `data1_data2_per_type_match_java_columns`（`native/ghidra-native/tests/mem_row_codec_no_jvm.rs:226-264`）逐 kind 断言 data1/data2_base 透传（BIT_MAPPED `0x1000`、BYTE_MAPPED `0x2000`，`:228-229`）——**该用例单段（total=10=max）**，碰不到递进语义。Java 侧对大块的切分以 `maxSubBlockSize` 分段并逐段 `encodedAddress` 推进（设计稿 §3.4 引 `MemoryBlockDB.java:1381,1435`，本报告未复核该 Java 行，建议 C5b 实现时现查现行行号）。

**C5b 动作**：新增 append-only 的 mapped 版 plan 或给 plan 加递进语义（须裁，见 OQ-3）。递进公式（设计稿 §3.4 + 本报告核对的 Java）：
- BYTE_MAPPED：段 i 的 `data2 = encode_overlay_split_tail(1, data1, data2_base, i*segment_len).encoded_address`，即 `data2_base + i*segment_len`（1:1 时源字节推进量 = 目标字节推进量）。非 1:1 的大块切分在 Java 端靠 `ByteMappingScheme.getMappedSourceAddress` 的比例公式（见 §3.5），切分点推进量不是 `i*segment_len` 而是正映射偏移——**若产品永远不出现非 1:1 大块切分（`maxSubBlockSize` 触发的大块通常是 Buffer 初始化），可先只支持 1:1 递进、非 1:1 返回 -22**，并把该限制写进 CONTRACT。用 Java 向量验证：`ByteMappingScheme.java:167-168`。
- BIT_MAPPED：段 i 的 `data2 = data2_base + (i*segment_len)/8`（见 §1.3）。`data1` 对 BIT_MAPPED 在落盘记录中为 0（`MemoryMapDBAdapterV3.java:320-341` 构造时 `createSubBlockRecord(key,0,length,type,mappingScheme,encoded)`，bit-mapped 的 scheme 实参为 0——设计稿 §2.2 引 `:333-334`；本报告未直读该 Java 文件的该函数体，C5b 实现前须现查）。
- `data1`（scheme）在各段间保持不变（BYTE_MAPPED 的 scheme 与段无关；归一化 `129 -> 0` 只在 split 尾行发生，见 `mem_struct.rs:1120`）。

### 2.3 `mirror_action` / `GN_EV_*` 在 C5b 的影响面

- `mirror_action` 取值（`native/ghidra-native/src/db/mem_struct.rs:103-107`）：`NONE=0, RELOAD=1, DETACH=2, RELOAD_BOTH=3, RELOAD_AND_DETACH_SECOND=4`。各操作赋值点：split `:1158`（BOTH）、join `:1315`、to_init `:1425`、to_uninit `:1510`、remove `:1550`。
- `rebuild` 标志（`mem_struct.rs:297`）：split/to_init/to_uninit/remove 均为 1（`:1159,1426,1511,1551`），join 为 0（`:1316`，join 只 reload keeper 不需全量 rebuild）。
- memory-domain 事件类型（`native/ghidra-native/src/db/events.rs:51-61`）：`GN_EV_MEM_BLOCK_ADDED=11, REMOVED=12, CHANGED=13, MOVED=14, SPLIT=15, BLOCKS_JOINED=16, BYTES_CHANGED=17`；结构操作发事件位置见 B 表各行（split/join/to_init/to_uninit/remove 均已发对应事件）。**C5b 不新增事件类型**；mapped 块的 split/join/init/uninit/remove 事件与普通块完全同形（事件只带块 id 与地址，不带映射语义）。
- commit 发布顺序（`mem_struct.rs:1968-2019`）：`resolve_mem_events` 在镜像 swap 前解析（`:1972`），`publish_mem_events` 在全部写行/swap/free 成功后最后一刻发布（`:2019`）。**mapped 侧状态重建不得插在 publish 之前改变事件地址解析**——地址事实在 swap 前用 `block_addr` 解析（见 `:1968-1971` 注释），register 若也走壳侧重推，须在 commit 返回后、事件分发前完成。C5d 壳接线的时序：`commit -> (shell) register mapped -> dispatchNativeEvents`。若 c5a 选择内核内在 RELOAD 时同步清表，此点自动满足。

### 2.4 代际/侧状态重建钩子清单（汇总）

| 钩子 | 位置 | 现状 | C5b/C5c 须做的事 |
|---|---|---|---|
| `put_image` 清 block_addr/span_keys/file_bytes_chains + `generation++` | `native/ghidra-native/src/db/ffi_mem.rs:647-652` | 三表同位置 `remove(&block_id)` | 在同一临界区加 `store.mapped.remove(&block_id)`（字段名以 c5a 落盘为准）；**严禁另起一段清表代码**，否则与 `generation++`（`:652`）不在同一原子更新内，读方会读到旧代侧状态 |
| `gn_mem_detach` 清三表（仅 `had_image` 才 bump generation） | `native/ghidra-native/src/db/ffi_mem.rs:713-719` | `images/block_addr/span_keys/file_bytes_chains` remove；`had_image` 时 generation++ | 同上加 mapped remove；注意 detach 未attach块是幂等静默成功（`:717-719`），mapped remove 同样幂等无操作 |
| `gn_mem_rebuild_from_tables` 全量重推 | `mem_struct.rs:2125-2139` | 逐块 reload + 缺块 detach | 无代码改（清表自动跟随 put_image/detach）；壳侧批量 re-register 时序归 C5d（见 B-11） |
| commit 的 RELOAD/DETACH 分发 | `mem_struct.rs:1982-1998` | reload/detach 两臂 | register 走壳侧（决策 OQ-4），commit 内不加 register 调用（避免与 publish 顺序耦合） |
| `image_chain_ids` 只收 Buffer/FileBytes/FileBytesLive | `ffi_mem.rs:532-544` | mapped/Uninitialized 不收 | **不改**。mapped 侧状态不持有 chain 引用（源块的 chain 由源块 image 自己持有，`open_chains` 见 `:561-591`）；C5c 读源时直接走源块的 `plan_read`/`write_spans`，不替源块开链 |

---

## 3. C5c 改动点清单（mapped 读写服务与重入内核，带 HEAD file:line）

前置状态：`native/ghidra-native/src/db/mem_mapped.rs` 与 `GnMemMappedSub`/`gn_mem_mapped_*` 在 HEAD **尚不存在**（c5a 在制，见页首注）。本节以设计稿 §3.2 草案为接口基准，逐条映射到 HEAD 的拦截点；c5a 落地后，C5c 实现子代理须按其实际签名复核（尤其 `source_base/source_space_id` 解码字段与 `register` 幂等语义）。

### 3.1 总图：HEAD 拦截点全表

| # | 位置（HEAD） | 现行行为 | C5c 精确改法 |
|---|---|---|---|
| C-1 | `plan_spans` mapped 拒绝 `native/ghidra-native/src/db/ffi_mem.rs:795-803` | 任一 span 为 Bit/ByteMapped 即 `not_in_block(...)`（-12），清在 FileBytes 计数之后、Unrouted 检查（`:804-811`）之前 | 改为「该 span 的 `(block_id, sub_offset)` 在 mapped 侧状态已注册则放行至 mapped 服务路径，否则仍 -12」。**注意**：`plan_spans` 返回 `Vec<Span>`，mapped span 的 `chain_id/chain_offset` 是无意义占位（`mem.rs:284-289` 的 `chain_base+local` 再基化）；放行判定时不得让随后的 `write_spans`/`put_spans` 按 chain 语义读它（见 C-4/C-8 的 `unreachable!` 分支） |
| C-2 | `plan_read` `ffi_mem.rs:865-867` | `plan_spans(..., true)` 的薄包装 | 无代码改；mapped 的 FileBytes 计数纪律见 C-11 |
| C-3 | `plan_write` `ffi_mem.rs:892-943` | 先 `plan_spans`（含 mapped 的 -12 在内整窗拒绝，`:893`），再 Uninitialized -12（`:894-903`），再逐 span 补 FileBytes 的 ShadowSource 或 -12（`:907-941`） | mapped 拦截前移到 `plan_spans`（C-1）后，`plan_write` 只需在 targets 构建时给 mapped span 留位（或由 `gn_mem_mapped_put` 在 `put_spans` 前拦截，见 C-8）。**单块入口 `gn_mem_put_into`（`:1118-1163`）走 `plan_write` 整窗计划，mapped 窗口的「部分写」语义须与跨块入口的 prefix 语义对齐**（见 C-6 备注） |
| C-4 | `write_spans` mapped `unreachable!` `ffi_mem.rs:1292-1294` | `SubKind::BitMapped \| ByteMapped \| Unrouted => unreachable!("plan_read refuses mapped and unrouted spans")` | C5c 必须把此 `unreachable!` 拆开：Byte/BitMapped 走新服务 arms，Unrouted 保留 unreachable（或改为显式错误臂，见 §6 OQ-6）。**这是一个 panic 引入点**——若 C-1 放行而 C-4 未改，读路径直接 panic（`ffi_body!` 捕获为 -101，壳侧表现为 INTERNAL，静默降级！） |
| C-5 | `put_spans`（经注释 `ffi_mem.rs:1083-1091`） | mapped 经 `plan_write` 在计划期 -12，未到 `put_spans` | `put_spans` 逐 target 写 chain（`:1036-`）；mapped target 须在调用前由 `gn_mem_mapped_put` 接管（C-8），或在 `put_spans` 内加 mapped 臂调 `gn_mem_mapped_put` 并跳过 chain 写。推荐前者（保持 `put_spans` 只管 chain 的单一职责，与 FileBytes 的 shadow 分流同构，见 `plan_write:904-941` 的 `shadow` 标记法） |
| C-6 | `plan_write_prefix` `ffi_mem.rs:967-1021` | `plan_spans` 全窗计划（`:973`），在首个 Uninitialized 处截断（`:974-980`），其余拒绝（含 mapped -12）照 `plan_write` | mapped 窗口在跨块写中的定位语义：整个 mapped **块**由跨块循环的块头判据服务（C-10），块内子块级 mapped span（Buffer+Mapped 混合块）走 prefix 计划。**截断点纪律**：prefix 计划在 Uninitialized 处截断的同一套逻辑不要复制一份给 mapped；mapped span 应像 Buffer span 一样进 kept 集、由写执行期分流，写失败原因经错误码回传，不要在计划期截断（否则 Buffer→Mapped 混合块写会静默短写） |
| C-7 | `read_block_into` `ffi_mem.rs:1912-1943` | `plan_read`（`:1919`），在首个 Uninitialized 处截断 served 集（`:1920-1926`），`write_spans` 拷贝（`:1941`） | mapped span 的独立处理应比照 Uninitialized 的截断标记法：解出 mapped 子窗后调 `gn_mem_mapped_get` 填 dst 对应区间，再在其余 span 上走 `write_spans`。注意 `total` 的求和（`:1927`）与切片长度（`:1940`）断言——mapped 返回字节数须计入 total，否则 `debug_assert` 误报且切片错位 |
| C-8 | `write_block_into` `ffi_mem.rs:2156-2181` | `plan_write_prefix`（`:2163`），`put_spans`（`:2178`），成功后 `emit_bytes_changed(bm, block_id, offset, total)`（`:2179`，按**块相对** offset+total，是目标块视角） | mapped 写入后事件的地址语义是最大坑：Java 发的是**目标（mapped）块**视角的 bytes-changed？还是源块视角？查 Java：`MemoryBlockDB.putBytes` 内含 `checkMemoryWrite` 双向检查后再委托子块 `putBytes` 写源；bytes-changed 由 `MemoryBlockDB` 层统一发（目标块地址）——**但本报告未直读 `MemoryBlockDB.putBytes` 的发事件点**（`Ghidra/Framework/SoftwareModeling/.../mem/MemoryBlockDB.java`），C5c 实现前须现查并对拍 `MemoryEventDispatchNativeTest`（C2b CONTRACT §2 有 4 例该族测试可复用）。若 Java 发目标块事件则现 `emit_bytes_changed` 形状已对；若 Java 发源块事件（因递归写源块而在源块上发），则须在 mapped put 成功后额外给源块发一份——**列 OQ-7，设计稿未点名此点** |
| C-9 | `cross_read_checked` 块头 mapped `ffi_mem.rs:1991-1994` | 首 kind 为 mapped -> `READ_NOT_SERVED` break（`end_addr`=该块起点，不读字节） | 改为：侧状态已注册 -> 调服务路径读本窗（走 `read_block_into` 的 mapped 分流 C-7）；未注册 -> 仍 NOT_SERVED。**注意循环不变式**：`count/read/addr` 推进逻辑（`:2044-2066`）按「read 是本块贡献字节数」编写，mapped 返回数（源短读时 < 窗、源缺失时 0 或错误）进同一不变式——源缺失时 Java `getBytes` 在该块抛 `MemoryAccessException`（整请求失败，非短读），故 **count==0 的 mapped 源缺失不得走 `READ_NO_BYTES` 的「地址不存在」通道**（那是未映射地址的语义），须新增/复用错误通道（见 §5.2 分派） |
| C-10 | `cross_write_checked` 块头 mapped `ffi_mem.rs:2253-2256` | 首 kind 为 mapped -> `WRITE_NOT_SERVED` break | 同 C-9，但写侧更重：mapped 写入是**递归写源块**（见 §3.6）；跨块循环的 `count`（已写前缀）在 mapped 段失败时保持已报语义不变（C2e CONTRACT §4 的单向偏差登记： earlier 落盘不回滚）。注意现行文案注释「Mapped blocks are not this path's to write (C5 owns their sinking)」（`:2251-2252`）须随改更新 |
| C-11 | `plan_spans` 的 FileBytes 计数 `ffi_mem.rs:785-794` | spans 中 FileBytes/FileBytesLive 长度和，`count_file_bytes` 为真时 saturating 累加 | mapped 字节**不得**计入 `file_bytes_hits`（它测的是内核从 FileBytes 链产出字节的覆盖证明，见 `:747-752`）；C5c 新增 mapped 字节计数应走独立计数器或不计数，不要复用 `file_bytes_hits`。混合窗（FileBytes+Mapped 一次请求）现行注释已预言：计数后整窗拒绝（`:753-755`）；C5c 落地后混合窗应两段都服务，计数只算 FileBytes 段。**该注释需随改同步**（:753-755） |

#### 两条已知正确性陷阱（C5c 必须处理，设计稿未展开）

1. **窗口内子块序 vs 源序**：`BlockImage::resolve` 按块内偏移升序产出 spans（`mem.rs:276-292`）。mapped 服务必须按 span 的块内序逐段处理，不得重排；bit-mapped 段内逐位、byte-mapped 段内按比例过滤，都在单 span 内完成，不跨 span 合并源读。
2. **源块的 plan 与目标块的 plan 不是一回事**：源读用源块的 image + `find_block_for_read`（见 §3.3），且源块的 spans 必须再经源块自己的 `plan_read` 校验（Unrouted/FileBytesLive 无记录/`-13` 纪律全部照旧）。**不要**为 mapped 开一条绕过 `plan_spans` 的直连 chain 读通道（`with_chained` 直读，见 `write_spans:1262-1270` 的写法），否则 FileBytesLive 的「写后层」语义与 mapped 叠加时必然错读旧字节。

### 3.2 `find_block_for_read` 与源块解析

- 内核入口：`native/ghidra-native/src/db/mem_addr_index.rs:420-430`，`pub(crate) fn find_block_for_read(bm, space_id, offset) -> Option<AddrBlockHit>`；经 `lookup`（`:360-397`）做 space 匹配、`offset_cmp` 次序、`delta = offset.wrapping_sub(base)`（`:381`）、`delta<0 || delta>=length -> None`（`:382-384`）。
- `AddrBlockHit` 结构（`mem_addr_index.rs:404-414`）：`block_id, block_offset, signed_space, initialized, mapped`（后两者取自 `GnMemBlockDesc.flags` 的 bit1/bit0，`:427-428`）。
- 旗标定义：`FLAG_MAPPED=0x1, FLAG_INITIALIZED=0x2, FLAG_SIGNED=0x4`（`mem_addr_index.rs:28-32`，与测试常量 `native/ghidra-native/tests/mem_crossblock_read_no_jvm.rs:42-44` 一致）。
- Java 对端：`MemoryMapDB.getBlocks(mappedStart, mappedEnd)`（`MemoryMapDB.java:902`，函数体在 `:3076-3085` 一带，逐块相交判定）——C5c 的源段求交应逐块用 `find_block_for_read` 循环（`mappedStart` 起、按 `block_end` 推进），不得假设单块覆盖整段源；设计稿 §2.5 的「对 `getBlocks(...)` 中每个源块求交」即此意。
- **地址推进纪律**：查到源块后，源偏移推进须用源块的 `signed_space` 做 addNoWrap 溢出判定（复用 `advance_addr`，`ffi_mem.rs:1886-1895`：有符号空间 `checked_add`、无符号空间 u64 加）；无符号空间的环绕是合法地址步进，禁止用 signed 溢出误杀（测试 `r10d`/`w10` 已有此纪律的既成用例，见 §4）。

### 3.3 环检测栈应放哪（一21 的落点）

- Java oracle 实情（本报告直读，与设计稿 §2.5 一致性核对）：
  - ByteMapped：`ioPending` 检查在 `getByte:65-67`、`getBytes:89-91`、`putByte:108-110`、`putBytes:132-134`（`ByteMappedSubMemoryBlock.java`），**四处都是 `new MemoryAccessException("Cyclic Access");` 只构造不抛**（无 `throw`），随后仍 `ioPending=true` 进入递归读——自映射时靠栈溢出或无穷递归收场。
  - BitMapped：注意**与设计稿的描述有出入**——`getByte:55-57` 是**真抛** `throw new MemoryAccessException("Cyclic Access")`（`BitMappedSubMemoryBlock.java:55-57`），`getBytes:81-83`/`putByte:103-105`/`putBytes:126-128` 是只构造不抛；另 `putByte` 的溢出分支 `:110-112` 同样只构造不抛。三处不抛、两处（ByteMapped×0 + BitMapped getByte）的口径不完全一致，设计稿 §2.5 已概括为「构造未抛」（大体成立，但「Bit `getByte` 真抛」这一条设计稿未标注——见 OQ-8 的口径分歧风险）。
- 落法（设计稿已裁：native 显式报错并登记差异，M-DEC-7）：
  - 递归入口必须是 mapped 服务函数本身（`gn_mem_mapped_get`/`gn_mem_mapped_put` 的内核实现）持有一个**调用栈集合**（`Vec<(block_id, sub_offset)>` 或等价的「在途 (bm, block_id, sub_index)」集合），每次进入 mapped 段处理前 push、退出 pop、重入命中即返回 `-21`。**栈必须按调用（thread-local 或显式参数传递）维护，禁止用 `MemStore` 上的全局 bool**——oracle 的 per-instance `ioPending` 是单对象布尔，两个不同 mapped 块交叉互指时 Java 的单对象标志能挡住（A 在途读 B、B 在途读 A：A/B 两个对象各有一个 pending，先手 A 的重入读会真正进入递归而最终靠栈溢出——Java 的防护是残缺的，native 的正确行为是 O3 差异中明示的）。
  - 由于 mapped 服务是递归走 `find_block_for_read` + 源块 `plan_read`，若源块本身也是 mapped 块（mapped-over-mapped 或自映射），第二次进入须命中栈检。栈元素粒度取 `(block_id, sub_offset)`（与 `GnMemMappedSub` 的行身份一致），不要取整块 block_id（同块不同子行互指不构成数据环、但属同一对象的 reentry——Java 按对象（子块对象）判，取子行粒度与之对齐）。
  - `resolve`/`unmap` 纯函数（设计稿 §3.2 的 `gn_mem_mapped_resolve`/`gn_mem_mapped_unmap`）不需要环检（不走源读）；环检只在 get/put 执行路径。
  - 位置建议：c5a 的 `mem_mapped.rs` 持有 `MappedIoGuard`（RAII push/pop），`ffi_mem.rs` 的 mapped 服务臂 acquire guard 后再调源读；`plan_spans` 放行判定（C-1）不建 guard。

### 3.4 源缺失时序（建块不验源）

- Java 事实：`createByteMappedBlock` 只做 `byteMappingScheme.getMappedSourceAddress(mappedAddress, length-1)` 的地址空间 fit 检查（`MemoryMapDB.java:1461`），随后 `adapter.createBlock(...)` 落库（`:1469-1470`）；`createBitMappedBlock` 只做 `mappedAddress.addNoWrap((length-1)/8)`（`:1420`）。**两处都不查源块是否存在**，也不查权限。读源缺失时由 `memMap.getByte(sourceAddr)` 抛错（`ByteMappedSubMemoryBlock.java:72`→上抛 `MemoryAccessException`；设计稿引 `ByteMappedMemoryBlockTest.testNoUnderlyingMemory:361-375` 本报告未直读该测试文件，C5c 实现前须核对）。
- 内核落法：c5a 的 `gn_mem_mapped_register` **不得**校验源块存在性（只校验 kind/scheme 合法 → -22，见设计稿 §3.2 表）。`find_block_for_read` 返回 `None` 时，mapped get 返回确定失败码（`design §3.2` 给 mapped get 的失败语义：环 -21、溢出 -23、非法 scheme -22、未注册 -20）。源缺失建议归 -20 还是 -23/现有码——设计稿未明确**，见 §5.2 与 OQ-9。C5c 实现时若源缺失时序与测试 T4 不合（建块即拒导致红），按本节结论回退 register 的源校验。

### 3.5 必须逐项对齐的 Java 语义（C5c  checklist）

以下每条都已在本报告直读核对（不再只信设计稿转述），C5c 实现子代理逐项打勾：

| # | 语义 | Java 证据（直读） | 内核对齐要求 |
|---|---|---|---|
| J-1 | **scheme 归一化 129**：`isOneToOneMapping()` 判 `mappedSourceByteCount<=1`（`ByteMappingScheme.java:125-127`）；受 `m<=s` 约束，1:1 的合法编码只有规范 `0` 与非规范 `129`=(1<<7)\|1 | `ByteMappingScheme.java:113-119,125-127,326-329`（`getEncodedMappingScheme` 1:1 返回 0；静态编码 `(m<<7)\|s`） | 已由 C4 的 `is_one_to_one_byte_scheme`（`mem_struct.rs:159-161`）承接；c5a 的 scheme 解码（`mem_mapped.rs`）必须复用同一判据（`decode_byte_scheme`，`mem_struct.rs:140-153`），禁止在 `mem_mapped.rs` 重写一份 129 判据（数值须一致：`129` 是唯一可达的非规范 1:1 编码，128=(1,0) 非法、0 是兼容态） |
| J-2 | **正映射公式** `sourceOff = s*(off/m) + (off%m)`，`off<0` 抛 `IllegalArgumentException`，尾以 `addNoWrap(sourceOff)` | `ByteMappingScheme.java:159-171`（`getMappedSourceAddress`） | `mem_mapped.rs` 的 `map_offset` 须 1:1 复刻含除/模的边界（`off%m` 的余数段）；负偏移在内核入口已由 `offset<0` 门挡（`get_into_checked:1349-1351`），函数内仍须防御 |
| J-3 | **批量读**：非 1:1 先读 `s*((len/m)+1)` 字节再「留 m 跳 s-m」过滤，含起始部分段 `m-(off%m)`，返回实拷数（源短则短读） | `ByteMappingScheme.java:221-260`（`getBytes`） | 源短读的**短读返回数**语义：`gn_mem_mapped_get` 的 `-> i64` 返回实读数（与 `gn_mem_get_into` 的成功返回口径一致，`ffi_mem.rs:1319-1340`）。跨块循环的 `read<=0` 守卫（`ffi_mem.rs:2044-2054`）须容忍 mapped 段的合法短读（`0<read<remaining` 且源尽），但 `read==0` 且窗非空仍是内部不一致（源零字节成功？）。Java 的短读来自 `memory.getBytes` 返回数；设计稿 §4.1 T2 的 `[1,-2,2,-4]` 向量是对折读出的过滤结果，C5c 须以之为参照实现逐字节对拍 |
| J-4 | **批量写**：按连续段长 `m` 分块写、段间跳 `nonMapped=s-m` | `ByteMappingScheme.java:273-298`（`setBytes`） | 写侧无部分成功返回概念（抛错即全请求失败）；内核 `gn_mem_mapped_put` 的「返回实写数」与 Java 的「抛错不返回」之间，`count` 语义按 C2e 已建立的「prefix 落盘 + count 如实」执行（`docs/programdb/evidence/rust-core/ls1/C2e/CONTRACT.md:85-93` 事件/部分写登记一致） |
| J-5 | **反映射** `getMappedAddress(block, srcOff, skipBack)`：1:1 直通；非 1:1 `mappedOff=m*(srcOff/s)`，`mod=srcOff%s`，`mod<m -> +=mod`；否则 skipBack=false 时 `+=m` 且越界返回 `null`（无归属），skipBack=true 退回上一个映射字节 | `ByteMappingScheme.java:186-207` | `gn_mem_mapped_unmap`（设计稿 §3.2）返回「无归属」非 -23（设计稿 §2.6 补充注记）。注意 javadoc 写「越界返回 null」的判定是 `mappedOffset > offsetLimit`（`offsetLimit=getSize()-1`，`:194,201-203`），非 `>getSize()`——边界差一位，C5c 纯函数测试须钉住 `mappedOffset==offsetLimit` 与 `==offsetLimit+1` 两点 |
| J-6 | **范围反映射入口** `getMappedRange(mappedBlock, sourceRange)`：BIT 时 `startOffset*=8`、末端钳到 `mappedBlock.getEnd()`；BYTE 时 start 用 `skipBack=false`、end 用 `skipBack=true`，`start==null || start>end -> null`（源段落全在 nonMapped 区） | `MemoryMapDB.java:2840-2876`（直读） | 写源块反查映射视图（J-8）与 `getMappedIntersection`（`MemoryMapDB.java:2815-2829`）均建在它上面，是 C5c 写检查的工具函数，须原样复刻（含 `start>end` 返回 null 的判据，`:2867-2869`） |
| J-7 | **LSB-first bit 路径**：读 `(b>>(off%8))&1`（bit0=源字节最低位），写 `mask=1<<(bitIndex%8)`，非 0 置位、0 清位、保留其余位 | `BitMappedSubMemoryBlock.java:145-163`（`getBitOverlayByte`/`doPutByte`，直读） | M-DEC-3 已裁 LSB-first。注意 `doPutByte` 先 `memMap.getByte(addr)` 再 RMW 置/清位（`:154-162`）——内核实现须同形（读回源字节、改一位、写回），禁止只写掩码字节。多位批量写（`putBytes:120-143`）逐位循环重复 RMW，源字节被同字节多位连续触摸时顺序写即可（单线程调用栈） |
| J-8 | **双向写检查递归**：映射写方向 `checkMemoryWriteMappedBlock`（正映射求源段、逐源块 `checkMemoryWrite` 递归）；源写方向 `checkMemoryWriteNonMappedBlock`（遍历 `nonMappedBlock.getMappedBlocks()`、反映射求 mapped 段、`checkRangeForInstructions`） | `MemoryMapDB.java:848-877`（`checkMemoryWrite` 分派）、`:879-907`（Mapped 方向）、`:909-935`（NonMapped 方向）、`:3087-3103`（指令重叠检查），直读 | **权限检查的落层问题（OQ-10）**：Java 的检查分两层——`block.contains(start)` + 指令重叠（`checkRangeForInstructions`）+ 递归分派。注意权限（writable）检查的层级：`MemoryMapDB.java` 本身无 `isWrite` 字样（`:621` 一带的 `block.isWrite()` 是块 flags 构造/推送口径，非写门判定点），写门判定位于 `MemoryBlockDB` 层（本报告未定位 `MemoryBlockDB` 的 `isWrite()`/`setBytes` 确切行，C5c 实现前须现查）。内核的既有纪律是「内核报事实、Java 翻译」（`ffi_mem.rs:1730-1731` 一带的设计注记：cross 循环报 `end_addr` 由壳重演原文）。故 mapped 的双向检查**推荐落点是 Java 壳层**（`put_into`/`put_bytes_at` 的前置链 `prepareNativeWrite`，`MemoryMapDB.java:2498-2542` 已有雏形，直接读到「holdsStart && mapped 时抛 T1 文案」`:2522-2525`），内核只提供 `gn_mem_mapped_resolve/unmap` 纯函数供壳做检查；若 lead 裁定内核内做检查，则 `plan_write` 须先求源段集合并逐段查源块 `perm`（`GnMemBlockDesc`/`BlockAddrInfo.perm`，`ffi_mem.rs:344-352`）——但指令重叠检查需要 CodeManager 在内核无对应数据源（代码域在另一引擎），内核做不全。**据此推荐：检查留壳、内核只给纯函数**（列 OQ-10 请 lead 点头）。另注 `prepareNativeWrite` 现已在 mapped 首块时抛 T1 显式失败文案（`:2522-2525`），C5d 解除守卫时此行同步改 |
| J-9 | **权限检查**：perm 位 `read=1|write=2|execute=4`（`BlockAddrInfo.perm`，`ffi_mem.rs:347-352`；Java push 侧 `MemoryMapDB.java:621` 同口径） | 见上 | 内核 plan 既有纪律：**不查 perm**（`plan_write` 只查 span kind 与 chain 记录，`ffi_mem.rs:892-943`；perm 门在 Java 壳的 `canRouteWriteToNative`）。mapped 的源块 perm 检查若走壳层用 `gn_mem_mapped_resolve` 拿源地址后按块查 perm 即可，不需新内核面 |

### 3.6 mapped 侧状态与 put_image/detach 的 generation 同代际

- 字段落点：`MemStore`（`native/ghidra-native/src/db/ffi_mem.rs:308-342`）当前含 `images, file_bytes_hits, owned, unavailable, generation, block_addr, span_keys, file_bytes_chains`。c5a 须新增 mapped 侧状态字段（设计稿示例签名未给定字段名，C5c 以其最终命名为准）。
- 清表点（与 §2.4 同一清单，本节面向 C5c 视角复述）：
  - `put_image`（`:619-658`）：validate -> open chains -> registry 内 swap image + 三表 remove + `generation++`（`:652`）。注意 open chains 在锁外（`:627-630,655-656` 的 release 在锁外）——mapped register 若也需批量开链（**不应需要**，见 §2.4 末行），须遵守「新引用先拿、旧引用锁外放」的同型纪律。
  - `gn_mem_detach`（`:704-730`）：清表在 `:713-716`，generation 仅 `had_image` 时 bump（`:717-719`）。
  - `gn_mem_set_file_bytes_chains` 的既有同型面（`:4391` 一带文档「count==0 clears the block's records; ... by gn_mem_reload, by gn_mem_detach」）——c5a 的 `gn_mem_mapped_register` 应与之同构：`count==0` 清空该块映射记录；重推幂等替换；坏参（kind/scheme 非法）整批拒绝 -22、不部分生效（设计稿 §3.2）；`generation` 在 register 时是否 bump？既有同型面 `gn_mem_set_block_addr`/`gn_mem_set_file_bytes_chains` 各自的 bump 点在 `ffi_mem.rs:1506,1565,4205,4372` 一带（grep 命中），c5a 须按其自家模式决定，C5c 读方一律以 `generation` 快照比对防撕裂（模式见 `initialized_segments_snapshot`，`:1595-1648`）。
- **撕裂防护**：读方在 `plan_spans` 已持 registry 锁取 spans（`:774`）；mapped 段的 `(block_id, offset)` 查侧状态须在**同一把锁内**完成（或先取 generation 快照、锁外比对重试，同 `count/fetch` 两步模式，`ffi_mem.rs:1672` 注释）。设计稿 §6 风险 5「代际漂移」即指：侧状态按旧 generation 命中 -> 静默错读。实现要点：`plan_spans` 在 registry 锁内一并resolve mapped 注册表，返回 owned 数据（与 spans 同批 owned），后续服务不得再回查全局表。

### 3.7 跨块循环的 mapped 改写点（细粒度）

- `cross_read_checked`（`ffi_mem.rs:1946-2073`）：
  - `find_block_for_read`（`:1980`）的 hit 结构含 `mapped` 位（`mem_addr_index.rs:413,428`）——但现行循环**以镜像首 kind 为权威**（`image_first_kind`，`:1983,1862-1878`），注释明示「image kind is the authority, and a pushed `GnMemBlockDesc.flags` bit can only agree with it」（`:1859-1861`）；测试 `r3b`（`mem_crossblock_read_no_jvm.rs:289-301`）钉住此纪律（flag 与镜像冲突时以镜像为准）。C5c 的服务段判据须用镜像 kind（经 `plan_read` 给出），不得用 `hit.mapped`。
  - 服务窗 `read_block_into`（`:2001-2021`）的 -12 兜底（`:2006-2009`）保留：未注册 mapped span 仍 -> NOT_SERVED，其余 -12 同旧义（Unrouted/无记录 FileBytesLive/超 2GiB）。
  - `Err(code)` 通道（`:2010-2020`）-> `cross_read_internal`：mapped 的 -21/-22/-23 到达此通道后须分流——-21（环）应作为循环正常终止状态回传（带 count 前缀），不能盲目 INTERNAL。**建议**：新增 mapped 错误 -> status 的映射表（见 §5.2），-21/-23 属「mapped 请求失败」类、带已备前缀 count 终止；run 级别的壳侧文案 `gn_last_error` 仍由内核在失败点发布（`set_err`，`lib.rs:85-90`）。
- `cross_write_checked`（`ffi_mem.rs:2203-2341`）：镜像结构。写侧 -13 特殊口径（`:2274-2288`：status INTERNAL + `rc=GN_OK` + 前缀保留）不要被 mapped 的 -21 污染：映射失败带前缀终止时 status 同要区分于 WRITE_INTERNAL（壳需知道是「映射逻辑拒绝」而非「链不可达」），映射表须同时定义 status 侧的值（见 §5.2）。

### 3.8 `decode_image` 对 mapped 的既有容忍（C5c 不必改）

`decode_image`（`ffi_mem.rs:480-514` 一带，含 kind 校验 `:480-484`、`i64` 溢出检查 `:487-504`、`BlockImage::new` 校验 `:513`）对 mapped kind 只要求 `kind∈0..=4` 的 wire 形态（`SubKind::from_u8`，`mem.rs:79-91`），`chain_id` 对 mapped 可为任意值（含 -1）——`BlockImage::new` 不校验 mapped 的 chain 语义。现行壳 push 的 mapped 镜像本就用 `chain_id=-1, chain_base=0`（见 `image_subs` 的 `_` 臂，`mem_struct.rs:1800`）。C5c 不要在 decode 层加重 mapped 字段校验（scheme/source 信息走 c5a 的独立 register 面，镜像保持 32B `GnMemSub` 不动，见 `ffi_mem.rs:252-260` 与头文件同名结构）。

---

## 4. 测试挂点与扩展方式

### 4.1 既有测试套件的 image 构造法（HEAD 实测）

所有 no-JVM 集成测试共用同一形态（`gn_bmgr_open` 新鲜句柄 + `gn_chained_create/put` 建链 + `gn_mem_attach` 推镜像 + `gn_mem_set_addr_index` 推地址索引 + `gn_mem_set_block_addr` 推地址事实；C2e CONTRACT §7 已确认此脚手架）。

#### (a) `native/ghidra-native/tests/mem_struct_no_jvm.rs`（C5b 主挂点）

- 脚手架：`Fixture`（`mem_struct_no_jvm.rs:235-598`）持 `bm/blocks/subs/master` 四句柄；`Blk`（`:160-215`）以 `Blk::new(id,name,start,length).with_sub(key, sub_row(...))` 链式构造块+子行；`sub_row(parent, kind, length, offset, data1, data2)`（`:217-233`）填 `GnMemSubRowV3`；`Fixture::write_block`（`:378-384`）把行写进两表；`plan_op`/`commit` 助手（`:643-683`）统一走 plan->commit 两阶段；`Fixture::attach`（`:557-564`）/`read`（`:567-578`，Dst 64B 8 对齐）供镜像读写探针。
- 表结构：master 表（表号 2 的 `maxKey` 列）、Blocks 表（表号 2）、Subs 表（表号 3）（`:47-57` 注释）；`BLOCK_FIELDS/SUB_FIELDS`（`:51-52`）对齐 Java V3 schema。
- **扩展方式（不改既有断言）**：在文件尾部（C4 用例之后，`:1711-1758` 之后）追加 C5b 用例区，复用 `Blk/sub_row/plan_op/commit`。新用例清单见 §4.3。

#### (b) `native/ghidra-native/tests/mem_crossblock_read_no_jvm.rs`（C5c 读侧挂点）

- 脚手架：`sub(kind, chain_id, byte_len, block_offset)`（`:57-59`，`chain_base=0`）/`sub_at`（`:63-77`）；`attach`（`:79-86`）；`chain(bm, bytes)`（`:90-103`）建链填字节；`desc`+`push_index`（`:105-128`）；`read_at`（`:144-148`）带 sentinel 的 cross-read 包装；`Dst` 8 对齐目标缓冲（`:130-132`）。
- **既有 mapped 用例及其语义**：
  - `r4_mapped_first_block_reports_not_served`（`:320-336`）：kind 0 首块 -> `rc=GN_OK, count=0, status=READ_NOT_SERVED, end_addr=起点`，目标缓冲保持哨兵 `0xAA`；
  - `r4b_byte_mapped_first_block_reports_not_served`（`:339-350`）：kind 1 同型；
  - `r8b_partial_read_then_mapped_block_reports_not_served_with_the_part`（`:496-516`）：Buffer 前缀已读 `count=0x10`，mapped 段 NOT_SERVED 终止、`end_addr=0x1010`。
  - **这三例是 C5c 的 RED 基线**：C5c 服务上线后语义翻转（注册后不再 NOT_SERVED），必须改写期望——但按测试纪律「不改既有断言」的边界须由 lead 裁定：三例的**无注册**形态必须保留为 -20/-12 兜底用例（见 §5.2），把断言从「NOT_SERVED」改为「NOT_SERVED 且未注册」语义不变、或更名为 `*_unregistered_*` 并保留无 register 步骤。这样既留 RED 又不删除覆盖。
- `r11_file_bytes_hits_accumulate_across_blocks`（`:656-680`）是多块计数的范式（跨块循环里 FileBytes 段计数累加），C5c 的混合窗计数纪律（C-11）可仿写。

#### (c) `native/ghidra-native/tests/mem_crossblock_write_no_jvm.rs`（C5c 写侧挂点）

- 同型脚手架（`sub:71`、`attach:93`、`chain:104`、`chain_bytes:120`）；mapped 用例 `w6_mapped_first_block_is_not_served`（`:468-480`）与 `w6b_mapped_second_block_keeps_the_written_prefix`（`:483-512`，C2e CONTRACT §4 偏差证据：prefix 已落盘 + 1 条事件、mapped 段无事件）。C5c 后同样处理：无注册保留 NOT_SERVED，有注册转正服务、w6b 的「prefix 保留」语义保持（单趟循环纪律不变）。

#### (d) `native/ghidra-native/tests/mem_row_codec_no_jvm.rs`（C5b 的 `gn_mem_sub_block_plan` 挂点）

- `data1_data2_per_type_match_java_columns`（`:226-264`）单段透传断言（见 §2.2）；C5b 新增 mapped 递进用例应放在该函数下或新增同族函数（如 `mapped_plan_advances_data2_perSegment`），注意该文件既有用例用 `gb=1<<30` 的 GBYTE 尺度构造多段（`:185,198`），mapped 递进短向量可用小尺寸直接验算。

#### (e) 其余套件（不动）

- `mem_addr_index_no_jvm.rs` / `mem_addr_index_d6_no_jvm.rs`：地址索引与投影；`find_block_for_read` 是 crate 内部面（非 ABI），其行为由 §3.2 表约束，无需新用例。
- `mem_events_no_jvm.rs`：事件队列与 detail 结构；C5b/C5c 只发既有类型事件（见 §2.3），复用即可。mapped 写触发的 bytes-changed 断言可仿 `poll_events`（见 `mem_crossblock_write_no_jvm.rs:509` 一带的用法）。
- `mem_file_bytes_layered_no_jvm.rs` / `mem_file_bytes_live_no_jvm.rs`：FileBytes 分层读写范式（`gn_mem_set_file_bytes_chains` 记录面），是 c5a 的 mapped register 面最接近的同型先例，C5c 源读经 FileBytesLive 时可直接借其脚手架。

### 4.2 测试基础设施缺口（依赖 c5a 提供）

新 mapped 测试需要、且 HEAD 不存在的基础设施（**全部由 c5a 单元提供，C5b/C5c 只消费**）：

1. **`gn_mem_mapped_register` 的 Rust 侧 FFI 符号与 `GnMemMappedSub` 结构**（设计稿 §3.2 表：`kind@0, flags@4, block_id@8, sub_index@12, sub_offset@16, sub_length@24, source_base@32, source_space_id@40, mapping_scheme@44, length_bits@48, reserved@56`，64B/align 8）。测试代码的 `extern` 声明与布局断言（`size_of/offset_of`，仿 `r0` 用例，`mem_crossblock_read_no_jvm.rs:159-169`）照此写。
2. **源地址解码后的 `(space_id, source_base)` 预填方式**：测试不走 Java AddressMap（无 JVM），脚手架直接填解码后标量（对应 M-DEC-1(a) 壳侧解码的内核侧形态）。
3. **码常量**：-20..-23 的 Rust 常量（`mem_mapped.rs` 或 `ffi_mem.rs`，c5a 定名）与头文件宏，测试断言用符号常量，禁止裸数字散写（现有测试有 `const KIND_*: u8` 与 `GN_MEM_*` 常量纪律可循，如 `mem_struct_no_jvm.rs:64-68`）。
4. **注册幂等/清表语义的公开探针**：无 register 时的服务返回码（-20 还是 -12，见 §5.2 裁点）必须由 c5a 在 CONTRACT 里明写，C5c 测试据此断言；同理 `count==0 清空` 语义。

### 4.3 新测试文件与用例清单（对应设计稿 T7–T10 + C5b 补充）

**建议新增两个文件**（不要改既有文件的脚手架；`mem_struct` 的 C5b 用例可追加进 `mem_struct_no_jvm.rs` 尾部，因其 Fixture 已能表达行级 split 语义）：

#### 文件 1：`native/ghidra-native/tests/mem_mapped_read_write_no_jvm.rs`（C5c）

脚手架：复用 (b) 型 `fresh_handle/sub/chain/desc/push_index` + 新 `register_mapped(bm, &GnMemMappedSub)` 助手；源块用真实 chain 填已知字节。

| 用例名（建议） | 对应 | 断言要点 |
|---|---|---|
| `mapped_register_rejects_bad_scheme_and_kind` | 设计稿 §3.2 register 失败语义、T8 | 非法 scheme（`m>s`、越界、负数）与 kind∉{0,1} 注册整批返回 -22 且不部分生效（无注册时的 get 仍 -20/-12）；合法 `0/129/(1<<7)\|2/(127<<7)\|127` 注册成功 |
| `byte_mapped_1to1_get_put_round_trip` | T1 | 1:1（enc=0 与 enc=129 两例）：get 逐字节等于源、put 写入落源链、经源块 get_into 读回一致 |
| `byte_mapped_1to2_filter_and_write_skip` | T2 | 1:2 读过滤（源 `[a,_,b,_,..]` -> 目标 `[a,b,..]`）、写跳 nonMapped 字节（对拍设计稿 T2 的 `put[1,2,3,4]@0x1040 -> [1,-2,2,-4]` 型向量，现算） |
| `byte_mapped_2to4_pattern_read_write` | T2 | 2:4 比例的读过滤与写分段（起始部分段 `m-(off%m)` 覆盖：offset 非零起读） |
| `byte_mapped_127to127_boundary` | T8 | 127:127 合法可读写；`0:0`（scheme 编码非 0 但 m=0 或 s=0）非法 -22（用例内以非法整数 scheme 直接 register） |
| `bit_mapped_lsb_first_get_put` | T5 | 源字节 `0xAA` -> 目标字节序列 `0,1,0,1,..`；put 置位/清位后源字节其余位不变（RMW）；多位同字节连续写 |
| `mapped_without_source_fails_at_read_not_at_register` | T4 | 源地址范围无索引块时 register+attach 成功；get 返回源缺失码（裁定值见 OQ-9）、目标缓冲在单块入口不被触碰（`gn_mem_get_into` 的 -12 前置纪律推广）；跨块入口同理带 count 前缀终止 |
| `mapped_self_cycle_returns_minus21` | T7 | mapped 块源基点指向自身块地址：get 返回 -21、目标缓冲未被部分写入；put 同型（源链不变）。交叉环（A 源在 B、B 源在 A）同样 -21 |
| `mapped_overflow_returns_minus23_without_partial_write` | T9 | 源基点接近空间上界、正映射偏移溢出 -> -23；put 同走，源链逐字节不变（先服务到溢出点的前段是否允许部分写，须与裁定一致——建议与 Java 的 `setBytes` 分段写同形：已写段保留、count 如实，对拍 C2e 前缀纪律） |
| `mapped_unmap_skipback_and_nonmapped` | T9 / J-5/J-6 | 反映射：落在 nonMapped 区且 skipBack=false -> 无归属（非 -23）；skipBack=true -> 上一个映射字节的块内偏移；1:1 直通；块尾边界 `offsetLimit` 与 `offsetLimit+1` 两点钉住（J-5） |
| `mapped_mixed_window_with_buffer_and_filebytes` | C-1/C-11 | 块内 Buffer+Mapped 混合窗：两段都服务、FileBytes 段计数只算其段、事件形状不变；Mapped+Uninitialized 混合窗的截断/拒绝与现行 Uninitialized 纪律一致（设计稿 §6 风险外，C5c 自加） |
| `crossblock_mapped_segment_reads_through` | T7/T9 跨块面 | Buffer 块 + mapped 块 + Buffer 块三段跨块读：status OK、count 全量、end_addr 停在末段起点（现行循环纪律 `ffi_mem.rs:2056-2060`）；mapped 段源跨块（源横跨两源块）时逐源块求交 |
| `crossblock_mapped_write_keeps_prefix_on_cycle` | T7 | 跨块写在 mapped 段成环 -21 终止：前段已落盘、count 为前缀、无 bytes-changed 事件给失败段（同 w6b 形状） |

#### 文件 2：追加到 `native/ghidra-native/tests/mem_struct_no_jvm.rs`（C5b，复用 `Blk/sub_row/plan_op/commit/Fixture`）

| 用例名（建议） | 对应 | 断言要点 |
|---|---|---|
| `c5b_split_1to1_then_get_reads_both_halves` | T10 | C4 式 1:1 split（enc=0）commit 后：新块 mirror 已 attach（`Fixture::attach` 探针或经 `gn_mem_get_into` 读尾行）且 data2 推进值与 §1.4 一致（复用 C4 断言数值）；连带注册后两半读各回源正确子段 |
| `c5b_split_129_normalizes_tail_scheme_to_zero` | T10/§1.1 | 头行 scheme=129（非规范 1:1）split 成功、尾行写回规范 0（补 C4 CONTRACT §Uncovered 明确的未覆盖项：129 端到端，`docs/programdb/evidence/rust-core/ls1/C4-overlay/CONTRACT.md:114-116`） |
| `c5b_non1to1_and_bit_split_still_refuse_minus2` | T10 | 非 1:1（130）与 BIT_MAPPED split 在 C5 落地后仍 -2 拒绝、错误文本与现行一致（C4 用例 `c4_non_one_to_one_and_bit_mapped_splits_still_refuse` 的期望保留，不要翻转） |
| `c5b_join_mapped_still_refuses` | §2.1 B-4 | 两 mapped 块 join -> -2、`"Cannot join mapped blocks"`；mapped+buffer join 同拒 |
| `c5b_remove_mapped_then_source_read_still_works` | §2.1 B-7 | remove mapped 块后：commit 成功、镜像 detach（读回 -2 未 attach）；源块读不受影响；源块再被 remove 后 mapped 残留侧状态读走源缺失路径（若 mapped 块未删）——后者建议为单独用例与 T4 对齐 |
| `c5b_to_uninitialized_on_mapped_current_behavior` | §2.1 B-6 | 按现行拒绝文案 `"Block is of a type that cannot be uninitialized"` 钉住（若 lead 裁定放行则改此用例期望为成功并落行形对拍，须在裁定后改） |
| `c5b_sub_block_plan_mapped_advances_data2`（放 `mem_row_codec_no_jvm.rs` 尾部） | §2.2 | 新 mapped plan 函数：BYTE_MAPPED 多段 data2 逐段 +segment_len；BIT_MAPPED 多段 data2 逐段 +segment_len/8；非 1:1 段推进策略按裁定（支持比例推进或 -22，二选一钉住） |

### 4.4 既有用例的期望翻转处理（需 lead 预批）

C5c 上线必翻转的既有断言（HEAD 位置）：
- `r4_*`（`mem_crossblock_read_no_jvm.rs:320-350`）、`r8b_*`（`:496-516`）：NOT_SERVED 期望。
- `w6_*`/`w6b_*`（`mem_crossblock_write_no_jvm.rs:468-512`）：NOT_SERVED 期望。
- `ffi_mem.rs` 内部单元测试里 mapped -12 的钉子：`attach_image(h, ID1, &[sub(0 /* BitMapped */, ...)])` 后断言 `-12`（`ffi_mem.rs:3160-3166`）与 ByteMapped 同型（`:3184-3190`）——这些是 `gn_mem_get_into` 单块入口的断言，C5c 后须改为「未注册 -> -12（或新码）、已注册 -> 服务」双例，单块入口与跨块入口的码分派见 §5.2。
- `mem_crossblock_read` 的 r3b 纪律用例（`:289-301`）不受影响。

**处理纪律建议**：改写仅限「加 register 步骤 + 改期望为服务成功」，并把原无 register 形态保留为兜底用例（改名或加注），禁止删用例。改写 diff 须在 C5c CONTRACT 里逐例登记（同 C2e CONTRACT §7 的作法）。

---

## 5. 坑与停车点

### 5.1 设计稿 §6 风险的代码落点（逐条对位）

| 设计稿风险 | 代码落点 | 本报告结论 |
|---|---|---|
| 1. C4 未定形则 C5b 不得开工 | `mem_struct.rs:170-183` 编码器 + `:1108-1121` 调用点 | **已定形**。C5b 的 split 部分只剩 §2.1 B 表的「不改」确认与 §2.2 的 `gn_mem_sub_block_plan` 主缺口。停车条件解除（以 C4 的两例复跑绿为准） |
| 2. C2 未定形则对拍失真 | `cross_read_checked` NOT_SERVED 兜底（`ffi_mem.rs:2006-2009`）、`cross_write_checked`（`:2270-2273`） | C2c/C2e 已收口（`docs/programdb/evidence/rust-core/ls1/C2c/CONTRACT.md` §3 壳侧、§2 内核；C2e CONTRACT 同）。停车条件解除；C5c 的任务正是把这两处兜底换成服务路径。注意 C2c CONTRACT §2 尾注登记的残留：`read_block_into` 全窗计划后截断的计数残留（FileBytes 在 Uninitialized 后被计入）——mapped 叠加后该残留放大（mapped 段排在 Uninitialized 后），C5c 实现时须决定是修还是登记（建议登记、勿扩大战果，列 OQ-11） |
| 3. 源缺失时序 | 设计稿 §2.1（`MemoryMapDB.java:1420,1461` 只做 fit check）+ §3.4 本节 | register 禁查源（见 §3.4）；attach 镜像同样不查源（`decode_image`/`BlockImage::new` 无源概念） |
| 4. -12/-20 双重含义 | `plan_spans:795-803`（现行 -12 的落点）、设计稿 M-DEC-5 | 见 §5.2 分派表；分派不清则停车（设计稿 §6.4） |
| 5. 代际漂移 | `put_image:647-652`、`gn_mem_detach:713-719` 清表点；`generation` bump 点 `ffi_mem.rs:652,718`（及 register 侧 `1506,1565,4205,4372` 一带既有 bump 面） | 见 §2.4/§3.6。静默错读是唯一不可接受的失败形态——C5c 的 plan 必须同锁取 spans+侧状态（§3.6 末段） |
| 6. 开关被顺手翻转 | `MemoryMapDB.java` 的 `mappedOracleForTests` / `ghidra.db.nativeMem.enabled`（设计稿 §4.3 第 7 步） | C5b/C5c 是 Rust 内核单元，不碰 Java 开关。回归手段：`cargo test` 全量绿 + 检查两开关默认值未动（`git diff` Java 文件零改） |
| 7. 未取证项 | 设计稿 §6.7 | 现网 mapped `.gbf`、环频次、`test.slow` 四元组输出——均属 C5e 的 crate 级证据，C5b/C5c 以 no-JVM 向量自证，不阻塞内核实现 |

### 5.2 `-12`（旧路径不服务）与 `-20`（新路径能力缺失）分派建议

设计稿 §3.2 末注（`:155`）已定原则：`-12` 保留「此 ABI 本就不服务」，`-20` 作「mapped 能力未注册/未实现」兜底。落到 HEAD 的具体落点，分派建议如下（**待 lead 在 c5a 落码前确认，列 OQ-9**）：

| 情形 | 入口 | 建议码 | 理由 |
|---|---|---|---|
| mapped 镜像已 attach、侧状态**未注册**、走旧路径（`gn_mem_get_into`/`gn_mem_put_into` 单块入口） | `plan_spans`（`ffi_mem.rs:795-803`） | **-12** 保持 | 单块入口的既有契约是「{0,-1,-2,-12,-13} 封闭码集」（`write_spans` 注释 `ffi_mem.rs:1225-1226`）。壳侧单块读的 catch 按 -12 回退 Java 是既成行为；此时 mapped 读靠旧路径回退语义是对的 |
| mapped 镜像已 attach、侧状态未注册、走**新** mapped 入口（`gn_mem_mapped_get`/`gn_mem_mapped_put`/`gn_mem_get_bytes_at` 跨块） | 新 mapped 服务面内部 | **-20** | 新路径的「能力未就绪」是 mapped 子系统事实，与单块入口的「本路径不服务」区分开；壳侧 `describe()` 按 -20 给 mapped 专属文案（设计稿 §3.3 Java 桥要求） |
| 跨块循环里 mapped 段无注册 | `cross_read_checked:1991-1994` / `cross_write_checked:2253-2256` 的块头判据分流 | **仍走 status=NOT_SERVED(2)**（不引入新 status 值） | status 词汇表 `0..4` 已由 C2c/C2e 钉死枚举（`ffi_mem.rs:1754-1804`），新增 status 值要同步壳 `describe()` 与头文件，且 C2e CONTRACT §2 的映射表已登记 NOT_SERVED 为「mapped 等显式失败」。**O3 单一映射**（设计稿 §3.2 末注）要求：未经注册的 mapped 与已知的 Unrouted 等其他 -12 段在跨块面同归 NOT_SERVED |
| 源缺失（注册了、查不到源块） | mapped get/put 内部 `find_block_for_read` None | 建议 **-23 之外单设口径**：读侧归「源缺失」→ 跨块面终止并以 `gn_last_error` 发源地址；单块面给 -23？（待裁，OQ-9） | Java 语义：`memMap.getByte` 抛 `MemoryAccessException`（「Unable to read bytes at …」一类）入 T4 用例。码表里 -23 的定义是溢出（设计稿 §2.6），把源缺失塞进去会污染 O3 映射。备选：复用 -12 并在 message 里写明源地址（单块入口可接受，跨块面 shell 需文案则靠 status+end_addr 组合） |
| 非法 scheme（注册时或读时解出） | register / mapped get | **-22** | 设计稿 §2.6 已定。读时解出非法与注册时拦下是同一码，双保险 |
| 成环重入 | mapped get/put 执行栈 | **-21** | 设计稿 §2.6/M-DEC-7 已裁 |
| 正映射溢出（`addNoWrap` 越界） | mapped get/put/resolve | **-23** | 设计稿 §2.6：对应 `AddressOverflowException` 与 `MemoryAccessException("No memory at address")` 两来源 |
| split 非 1:1 拒绝 | `mem_struct.rs:957-961` | **保持 -2**（不改 -22） | C2b 壳映射已收口为 `IllegalArgumentException`（见 §1.3）。plan 面的 -22 只用于 c5a 面（register/scheme_encode）与新增 `gn_mem_sub_block_plan_mapped` |

**停车条件**：若 c5a 给单块入口的未注册 mapped 返回 -20（而非 -12），则 `gn_mem_get_into` 的封闭码集 `{0,-1,-2,-12,-13}`（`ffi_mem.rs:1225-1226`）被打破，壳侧单块读的 catch 分支会把 -20 当内部失败（-101 附近）——C5c 开工前须确认 c5a 的分派与上表一致，不一致则先修 c5a 再动 C5c。

### 5.3 C4 未覆盖的 mapped 编码面（C5b 注意）

1. **BIT_MAPPED 大块切分 data2 递进**（`gn_mem_sub_block_plan`，见 §1.3/§2.2）——C4 只覆盖 BYTE_MAPPED 1:1 split。
2. **非 1:1 BYTE_MAPPED 的 `gn_mem_sub_block_plan` 大块切分**——比例切分点的 data2 推进量非线性（`s*(off/m)+(off%m)`，`ByteMappingScheme.java:167-168`）。若用例永不触发（大块切分只对初始化块发生），可显式拒绝 -22 并登记限制；若要形成完整面，必须按公式做。
3. **split 移动行/头行时 scheme 的归一化**：`Plan::split` 头行 scheme 不归一（`:1060-1070` 原样复制并改 length），只有尾行被归一为 0（`:1120`）。Java `ByteMappedSubMemoryBlock.split`（`:189-200`）同样只写新尾行为 0、头行 `record.setLongValue(LENGTH)`（`:192`）不触 scheme——两侧一致，无缺口。129 头行残留规范化问题在 C4 CONTRACT 已列为 Uncovered（仅单元层覆盖），C5b 用 §4.3 用例 2 补端到端钉住。
4. **join 的 seam merge 判据**（`mem_struct.rs:1201-1212`）：mapped 已在门 `:1181-1183` 挡住，不涉及编码。但若将来放行 mapped join（设计稿明确不放行），需补 ByteMapped 的 `data2` 连续性判据（同 FileBytes 臂 `:1206-1209` 的形状）。
5. **`gn_mem_sub_block_plan` 对 FILE_BYTES 的 data2 恒定**（`row_codec_memory.rs:422`）：存量问题、不在 C5b 范围，但 C5b 改 plan 面时若选「旧函数保留」路线，须在注释里明说三类 kind 的恒定都是已知不完整，避免误以为只有 mapped 未做。

### 5.4 其他已核实的代码事实（防误判）

- **ABI 版本**：现值 `0x0001_0005`（minor 5，`native/ghidra-native/src/lib.rs:61`，测试 `abi_version_is_v1_5` 于 `:142-144`）。设计稿 §5 M-DEC-2 说「bump 到 `0x0001_0004`」是 C5 立项时以 minor 3 为基的旧表述，**现行基线已是 minor 5，c5a 的 bump 目标应为 `0x0001_0006`**（与设计稿 M-DEC-2 的「升一个 minor」实质一致）。不要照抄设计稿数字在 c5a/C5b 里写死 4。
- **`GnMemSub` 32B 布局**：`native/ghidra-native/src/db/ffi_mem.rs:252-260`；Java 侧由 `NativeMemoryView` 手写布局断言（C2e CONTRACT §7 w0 型）。mapped 镜像的 `chain_id=-1, chain_base=0` 是 `BlockImage::new` 的合法输入（tiling 与溢出校验在 `mem.rs:165-210`，不查 mapped 的 chain 语义）。
- **事件地址掩码 48/15 切分**：`encode_mem_address`（`events.rs:83-97`）空间 >15 位或偏移超出低 48 位返回 `None` -> 事件地址为 `GN_EVENT_NO_KEY`。mapped 源地址过大/负偏移时事件地址降级 NO_KEY 是既成口径（`ffi_mem.rs:1170-1185` 的 bytes-changed 发射同此），C5c 不要为此另立处理。
- **FileBytes 计数不得被 mapped 污染**：`plan_spans` 在 mapped 拒绝前已先计数（`ffi_mem.rs:785-794` 的顺序在 `:795-803` 之前）。C5c 放行 mapped 后该顺序保持（计数仍先行），但注释 `ffi_mem.rs:753-755`（「then refused whole」）必须同步改掉。

---

## 6. 开放问题清单（需要 lead 裁决/确认，附证据与建议）

| # | 问题 | 证据 | 建议 |
|---|---|---|---|
| OQ-1 | 设计稿的 Java/Rust 行号多处已过期（C4/C2b–C2e 落地后），后续子代理若照数字改码会改错位置 | `MemoryMapDB.java` 现行关键行：`rejectMappedSubBlocks` 定义在 `:154`（设计稿写 `:107-112`）、`createBitMappedBlock` 在 `:1410-1440`（设计稿 `:1191-1221`）、`createByteMappedBlock` 在 `:1443-1481`（设计稿 `:1224-1262`）、克隆守卫在 `:1504-1507`（设计稿 `:1286-1288`）；Rust `mem_struct.rs` split 门在 `:952-967`（设计稿 `:899`）、尾行映射臂在 `:1103-1123`（设计稿 `:1049-1053`）；`ffi_mem.rs` 的 plan/cross 位置整体后移（`plan_spans:767`、`cross_read_checked:1946`、`cross_write_checked:2203`） | C5b/C5c 的任务书以本报告行号为准并注明 HEAD；若 c5a 已改 `ffi_mem.rs`，以 c5a 最终 diff 复核后再开工 |
| OQ-2 | `to_uninitialized` 对 mapped 块是拒绝还是放行？现行内核拒绝（`mem_struct.rs:1442-1444` 通用文案），设计稿 §2.7 表格写「mapped→buffer/uninit 同形」易读作放行 | `mem_struct.rs:1431-1451`；Java `convertToUninitialized` 入口 `MemoryMapDB.java:1702-`（本报告只读到入口注释 `:1709` 一行，未深读其 mapped 分支，C5b 实现前现查） | 以 Java 原文为准核对后二选一；未核对前保持现行拒绝、EN 登记为 Uncovered（见 §4.3 用例 6） |
| OQ-3 | `gn_mem_sub_block_plan` 的 mapped 递进走新函数还是在旧函数加代码？ | `row_codec_memory.rs:374-428` 签名与 `:422` 恒定点；ABI append-only 纪律（设计稿 §1.3、M-DEC-6） | 新增 `gn_mem_sub_block_plan_mapped`（append-only），旧函数只加注释；非 1:1 递进策略（线性 vs 比例公式 vs -22）请 lead 定（§2.2） |
| OQ-4 | mapped 侧状态在结构操作 commit 后由谁重推：壳（commit 后调 register）还是内核（commit 内从行反推）？ | `mem_struct.rs:1983-1998` 只做 image reload/detach；`data2` 是 AddressMap key 内核不解（M-DEC-1(a)）；`bridge` 的 push 模式见 `gn_mem_set_block_addr`（`ffi_mem.rs:1473`）与 `gn_mem_set_file_bytes_chains`（`ffi_mem.rs:4391`） | 走壳侧重推；C5b 只保证清表同代际（§2.4 B-9）。若 lead 要内核内重推，须先改 M-DEC-1 为内核解 key（触 DA123 route C，成本高） |
| OQ-5 | `encode_overlay_split_tail` 的 data2 简单加法在 AddressMap 非线性段是否成立？ | `mem_struct.rs:181`（`saturating_add`）；`docs/programdb/evidence/rust-core/ls1/C4-overlay/CONTRACT.md:108-113` 的残余风险声明；Java `ByteMappedSubMemoryBlock.java:195-197`（`mappedAddress.add(offset)` 是 Address 空间加、wrapping） | C5b 按 C4 既有假设推进并在 CONTRACT 继承登记；真实 parity 若出现非线性段，用例 `c5b_split_1to1_then_get_reads_both_halves` 会红，届时另立 AddressMap-aware 跟进（设计稿 §6.7 未取证项） |
| OQ-6 | `write_spans` 的 mapped `unreachable!`（`ffi_mem.rs:1292-1294`）在 C5c 放行后如何安置？ | 同行；`plan_spans` 放行（C-1）与 `write_spans` 配合的时序 | 拆开：Bit/ByteMapped 给新服务臂、Unrouted 保留 `unreachable!` 但附注释说明为何逻辑不可达；禁止把 Unrouted 一起放行（Unrouted 是「壳根本没法命名窗口」的占位，`mem.rs:55-60`） |
| OQ-7 | 写检查里的 bytes-changed 事件发目标块还是源块？ | `emit_bytes_changed` 现只发目标块视角（`ffi_mem.rs:1176-1198`）；Java `MemoryBlockDB.putBytes` 的发事件点本报告未直读 | C5c 实现前现查 `MemoryBlockDB.java`；大概率目标块（壳层 `fireBytesChanged(start, len)` 按目标地址），若查实是源块，双发并注明为 oracle 非对称登记 |
| OQ-8 | BitMapped `getByte` 的 Cyclic Access 是真抛（`BitMappedSubMemoryBlock.java:56`），其余三处只构造不抛——native -21 的文案/码映射是否统一？ | 直读四个点（见 §3.3） | native 统一 -21（M-DEC-7 已裁）；壳侧把 -21 映射为单个确定 `MemoryAccessException("Cyclic Access")`；登记 oracle 内部不一致为差异注记即可，不要试图复刻「只在 getByte 抛」 |
| OQ-9 | 源缺失码与未注册码的最终分派（§5.2 表） | 设计稿 §3.2 末注只给了原则；`plan_spans:795-803` 现行 -12 | 请 lead 逐行确认 §5.2 表（尤其源缺失走 -23 还是新路径 -20 分支）；确认前 C5c 用例里源缺失/未注册断言先写 TODO 占位，不先行把码写死到测试里 |
| OQ-10 | 双向写检查落壳还是落内核？ | 壳的 `prepareNativeWrite` 已含 mapped 首块显式失败与逐块 `checkMemoryWrite`（`MemoryMapDB.java:2511-2541`）；内核无 CodeManager 数据源做指令重叠（`checkRangeForInstructions:3087-3103`） | 推荐检查留壳、内核只供 `resolve/unmap` 纯函数（§3.5 J-8）；请 lead 确认此分工，因为它决定 C5c 里 plan_write 是否要查源块 perm |
| OQ-11 | C2c 登记的 `read_block_into` 全窗截断残留在 mapped 叠加后是否必须修？ | `docs/programdb/evidence/rust-core/ls1/C2c/CONTRACT.md:55-60`；`ffi_mem.rs:1920-1926` | 建议 C5c 只登记不修（保持统计口径与 C2c 一致），除非 mapped 用例直接红 |
| OQ-12 | BIT_MAPPED 的 split：Java API 层 `BitMappedSubMemoryBlock.split:181-183` 抛 `UnsupportedOperationException`（无文案），内核现行 `:954` 给 `"Split cannot be done on a bit-mapped block"` 的 `-2`。C5d 壳映射时文案以哪边为准？ | `BitMappedSubMemoryBlock.java:181-183`；`mem_struct.rs:954` | C5b 不动；C5d 映射时以内核文案为准（C2b §3 口径：`IllegalArgumentException(view.lastError())`），登记 oracle 空文案差异即可 |
| OQ-13 | `gn_mem_sub_block_plan` 对 FILE_BYTES 的 data2 恒定同样不符合 Java 逐段推进，但那是存量、非 C5 范围——C5b 改 plan 面时会不会被要求顺带修？ | `row_codec_memory.rs:422` | 建议明确排除：C5b 只做 mapped 两 kind，FILE_BYTES 恒定单独登记（其大块切分走 `mem_struct.rs:1100` 的 split 路径，不经过此 plan 函数） |

---

## 7. 给 C5b / C5c 实现子代理的开工 prompt 骨架（lead 可直接引用）

### C5b prompt 要点

1. 基线 HEAD `ac75d91543`，ABI 现行 minor 5（`lib.rs:61`）；若 c5a 已 bump 到 minor 6，以其为准复核行号。
2. `Plan::split` 的 mapped 门（`mem_struct.rs:952-967`）与尾行臂（`:1103-1123`）**不许改**（C4 已定形）；`join`（`:1181-1183`）保持拒绝；`to_initialized`/`to_uninitialized`/`remove` 计划逻辑不改（OQ-2 裁定前）。
3. 主活只有两件：(i) 新增 mapped 版 `gn_mem_sub_block_plan`（行号 OQ-3 裁定后决定命名），data2 逐段推进按 §2.2 公式，旧函数只加文档注记；(ii) 确认 `put_image`（`ffi_mem.rs:647-652`）与 `gn_mem_detach`（`:713-719`）与 c5a 的 mapped 字段同位置清表（字段名以 c5a 终版为准），register 重推走壳（OQ-4）。
4. 测试：在 `mem_struct_no_jvm.rs` 尾部追加 §4.3 的 C5b 用例（至少含 129 端到端与 join 拒绝）；在 `mem_row_codec_no_jvm.rs` 尾部追加 plan 递进用例；复跑 C4 两例与全量 `cargo test --offline`。
5. 停车：OQ-2/OQ-3/OQ-4 未裁定前不要动对应点；`to_uninitialized` 的 mapped 口径只写钉现行拒绝的测试，不擅自放行。

### C5c prompt 要点

1. 先读 c5a 终版（`mem_mapped.rs`、`GnMemMappedSub`、`gn_mem_mapped_*` 签名、-20..-23 常量名与落点），再照 §3.1 表逐条改 HEAD 拦截点。
2. 硬纪律：`plan_spans`（`ffi_mem.rs:795-803`）的 mapped 放行必须与同锁取侧状态绑定（§3.6）；`write_spans` 的 `unreachable!`（`:1292-1294`）必须同步拆除臂（OQ-6）；源读必须走源块自己的 `plan_read`（§3.1 陷阱 2）；环检栈按调用持有、元素粒度 `(block_id, sub_offset)`、命中返回 -21（§3.3）。
3. Java 语义逐项对齐 §3.5 表 J-1..J-9（本报告已直读行号）；写检查分工按 OQ-10 裁定执行。
4. 测试：新建 `mem_mapped_read_write_no_jvm.rs`（§4.3 文件 1 清单）；改写既有四例（r4/r4b/r8b、w6/w6b）为「无注兜底保留 + 注册后服务」并逐例登记；OQ-9 未裁定的断言先占位。
5. 停车：-12/-20 分派确认前（§5.2）不写死码到测试断言；事件视角（OQ-7）查实前 bytes-changed 只发目标块既有形状。

---

## 附：侦察命令与未取证项

- 只读命令（输出未落盘，本节为自证清单）：`git rev-parse HEAD`、`git status --short`、`grep`（Rust/Java 关键符号，含设计稿引用行号的现行定位）、`read`（设计稿全文、C4/C2e/C2b/C2c CONTRACT、`mem.rs` 全文、ByteMappingScheme/ByteMapped/BitMapped 全文、`ffi_mem.rs` 计划/跨块/生命周期区段、`mem_struct.rs` split/join/init/remove/commit 区段、`row_codec_memory.rs` plan 区段、`mem_addr_index.rs` lookup 区段、`events.rs` 地址编码区段、相关三份集成测试的脚手架与 mapped 用例）。
- **未取证项**（本报告明示未做，子代理不得凭本报告当已取证）：
  - 未直读 `ByteMappedMemoryBlockTest.java`/`BitMappedMemoryBlockTest.java`/`MemoryWriteCheckTest` 的现行行号与向量细节（§3.4、§3.5 J-3 的向量以设计稿 §4.1 为据，C5c 实现前现查）；
  - 未直读 `MemoryBlockDB.java` 的 `putBytes` 发事件点与写权限门、`MemoryMapDBAdapterV3.java:320-341` 的 sub 行构造体、`MemoryBlockDB.java:1381,1435` 的大块切分点（§2.2 引用处以设计稿为据，C5b 实现前现查）；
  - 未复跑任何 cargo 测试（只读侦察纪律）；C5b/C5c 子代理须先复跑 C4 两例与跨块 r4/w6 基线确认 HEAD 绿；
  - c5a 在制面（`mem_mapped.rs`、`GnMemMappedSub`、`gn_mem_mapped_*`、ABI minor 6）未见其 diff，本报告对这些的描述全部引自设计稿 §3.2 草案。
