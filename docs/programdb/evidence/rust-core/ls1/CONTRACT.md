# T1 LS-1 内存片（U0–U7）汇总契约与证据

依据：`docs/programdb/design/t1-ls1-memory-spec.md`（DA176 已采纳）、`docs/programdb/rust-core-boundary-contract.md` §10.6、单元证据 `docs/programdb/evidence/rust-core/u0..u7/CONTRACT.md`。
日期：2026-12-15（Asia/Tokyo）。状态：**实现批次收口（DA178）**——U0–U7 八个单元已落地，各单元证据在 `u0`–`u7`；本记录只做汇总与残余登记，不改代码、不改开关默认、不改 `.gbf` 布局。

## 1. 结论

- 9 条发行阻塞（A02/A03/A06/A09/A11/A12/A13/A14/A15）→ 8 个单元（U0–U7）**全部落地**：U0（A13 壳侧尾巴）、U1（A02 块表行与列义）、U2（A03 地址→块解析）、U3（A06 跨块读取循环）、U4（A12 块结构操作）、U5（A09 FileBytes 分层写）、U6（A11 mapped 子块「现在」一步）、U7（A14/A15 事件与字节变更）。
- 汇总复核（本文件 `logs/`，2026-12-15）：
  - `cargo test --offline --lib`：**633 passed; 0 failed**（`logs/lib-test.txt`）
  - `cargo test --offline`：**829 passed; 0 failed**，全部 suite 退出码 0（`logs/all-tests.txt`，22 个 `test result` 块）
  - `cargo fmt --check`：exit 0（`logs/fmt-check.txt`）
  - `check-header-exports.ps1`：`declarations=293 exports=293` / `RESULT PASS`（`logs/header-check.txt`）
  - `GN_ABI_VERSION = 0x0001_0002`（U1 一次性 bump；U2–U7 未再 bump），`gn_event` 48B 布局与既有导出签名逐字节未变。
- Java 侧（仅测试树与 U6 显式失败壳）：`NativeTableKeyWiringTest` 2/2 绿、`MappedBlockExplicitFailureTest` 4/4 绿、`MemBlockDBTest` 37/37 绿（oracle 回归）、mapped=0 闸门 `RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`。判据取自 `Ghidra/**/build/test-results/test/TEST-*.xml`（Gradle `ignoreFailures=true` 不作判据）。

## 2. 单元表

| 单元 | 阻塞 | 设计稿 | 代码 / ABI 增量 | 用例与结果 | 证据 |
|---|---|---|---|---|---|
| U0 | A13 | `t1-ls1-u0-g1-shell-tail-design.md` | Java `MasterTable`/`NativeTableStorage`/`Table`/`TableStorage` 接线（壳侧 bind/alloc + master 第 7 列双写定序）；Rust 未改 | Java `NativeTableKeyWiringTest` 2/2 绿；`raw_key_ffi` 10 passed；无 JVM 真库证据 `VERIFY U0Keys PASS count=7`、`verify-nojvm-read.ps1` exit 0 | `u0/CONTRACT.md`、`u0/nojvm/`、`u0/logs/` |
| U1 | A02 | `t1-ls1-u1-blockrows-design.md` | `row_codec_memory.rs`（V3 块行 7 列、子块行 6 列、plan/commit/update）；头文件尾部 +3 结构 +7 导出；`GN_ABI_VERSION` 0x0001_0001→0x0001_0002；错误码 `-14/-15` | `mem_row_codec_no_jvm` 5 passed；lib 625；header 280/280 | `u1/CONTRACT.md`、`u1/logs/` |
| U2 | A03 | `t1-ls1-u2-address-block-design.md` | `mem_addr_index.rs`（`gn_mem_set_addr_index`/`find_block`/`addr_set_ranges`/`addr_index_generation`/`invalidate_cache`）；`GnMemBlockDesc` 32B、`GnMemAddrBlock` 48B、`GnMemAddrRange` 32B；flags bit2 = signed_space；end-based 溢出判定 | `mem_addr_index_no_jvm` 27 passed；lib 627；header 285/285 | `u2/CONTRACT.md`、`u2/logs/` |
| U3 | A06 | `t1-ls1-u3-crossblock-read-design.md` | `ffi_mem.rs` `gn_mem_get_bytes_at` + `GnCrossReadResult`（32B）+ `GN_CROSS_READ_*` 结果码；`mem_addr_index.rs` lookup/hi 修复 | `mem_crossblock_read_no_jvm` 21 passed；header 286/286 | `u3/CONTRACT.md`、`u3/logs/` |
| U4 | A12 | `t1-ls1-u4-block-structure-design.md` | `mem_struct.rs`（plan/commit/abort、`gn_mem_rebuild_from_tables`、6 结构/5 操作）；FFI 仅加 `struct_image_subs`/`struct_attached_blocks` | `mem_struct_no_jvm` 18 passed；lib 629；header 290/290 | `u4/CONTRACT.md`、`u4/logs/` |
| U5 | A09 | `t1-ls1-u5-filebytes-layered-write-design.md` | `ffi_mem.rs` 尾部 `gn_mem_set_file_bytes_chains`/`gn_mem_has_file_bytes_chains` + `gn_mem_file_bytes_chain`（24B）；`MemStore.file_bytes_chains`；读按节点 shadow、写 layered + 预填 original | `mem_file_bytes_layered_no_jvm` 9 passed；lib 629；全量 812 passed；header 292/292 | `u5/CONTRACT.md`、`u5/logs/` |
| U6 | A11（现在一步） | `t1-ls1-u6-mapped-design.md` | Java 壳：`MemoryMapDB` 两个 create 入口 + `createBlock` 克隆 + `MemoryMapDBAdapterV3` 兜底抛 `UnsupportedOperationException`；`MemoryBlockDB` 读写抛 `MemoryAccessException`；测试树静态开关 `setMappedOracleForTests`；闸门脚本 `check-l1-mem-mapped-zero.ps1` | `MappedBlockExplicitFailureTest` 4/4 绿（开关 on/off）；`MemBlockDBTest` 37/37 绿；mapped gate PASS；无 Rust 代码改动 | `u6/CONTRACT.md`、`u6/logs/` |
| U7 | A14/A15 | `t1-ls1-u7-events-bytes-changed-design.md` | `events.rs`（`GN_EV_MEM_*` 11–17、地址编码 `(space<<48)|offset`、`GnMemEventDetail` 48B、detail 存储与查询）；`ffi_events.rs` `gn_mem_event_detail`；`bmgr.rs` `record_event_detailed`；`ffi_mem.rs` put_into 后 `BYTES_CHANGED`；`mem_struct.rs` commit 成功路径事件 12/13/15/16/17 | `mem_events_no_jvm` 13 passed；lib 633；全量 829 passed；header 293/293 | `u7/CONTRACT.md`、`u7/logs/` |

## 3. 出口判据对照（规格 §4）

| # | 判据 | 状态 | 说明 |
|---|---|---|---|
| 1 | 先红后绿 | 满足 | 每单元均有红跑日志（U0 `u0-red-*`；U1–U7 `red*.log` 的 E0432/缺符号；U6 红 XML）与绿跑证据，详见各单元 CONTRACT。 |
| 2 | O 判据映射全绿 | 满足（内核/测试树级） | U0/U1→O1/O2/O4（U1 为行字节 golden + key 状态）、U2→O2/O5、U3→O2/O3、U4→O1/O2/O6（镜像动作 + 事件序列）、U5→O1/O2（链级字节）、U6→O2/O3（显式失败类型/时机）、U7→O4/O6（事件 seq/类型/顺序/detail）。局限见 §4。 |
| 3 | 不改 `.gbf` 布局、ABI append-only | 满足 | 无格式字段/列改动；头文件仅尾部追加（293/293 PASS）；`GN_ABI_VERSION` 仅 U1 一次 bump 到 `0x0001_0002`；`gn_event` 48B 与既有导出签名未变。 |
| 4 | 无 JVM 证据 | 部分（每单元有，口径不一） | U0–U7 各有 Rust FFI 集成套件（不经 Java 执行）；真库 `dbdump --verify` + `verify-nojvm-read.ps1` 只在 U0 产出（`u0/nojvm/`）。U1–U5/U7 的真库 `dbdump` 复验/差分依赖壳接线，未产出（见 §4 D4）。 |
| 5 | 不以 Java 实现充当产品能力 | 满足 | 新增 capability 都在 Rust 内核；Java 只加 U6 显式失败守卫与 U0 接线；U6 测试树静态开关仅 oracle。 |
| 6 | 不翻开关默认 | 满足 | `ghidra.db.nativeMem.*` 默认未变；init 脚本仅测试用。 |
| 7 | 证据落盘 `CONTRACT.md` | 满足 | `u0`–`u7` 各一份 + 本汇总 `ls1/CONTRACT.md`。 |
| 8 | 终态归属登记 | 满足 | A17/A18/A19 已按 DA176 填入规格 §1.3 与 `t1-target-spec.md` §9.2。 |

## 4. 残余缺口 / 债务（不阻塞本次收口；登记于 DA178 与 `l2-slice-memory-design.md` §11.10）

- **D1 壳接线**：U1–U5、U7 的 Rust ABI 已落地，但 Java 产品壳（`NativeMemoryView`/`MemoryMapDB`/`MemoryBlockDB` 等）未接线调用（U3 的 `gn_mem_get_bytes_at`、U5 的 file-bytes 链记录推送、U7 的事件 poll/派发等仍无调用方）；当前只在测试树/Rust FFI 可达。`A13`（U0）与 `A11`（U6 现在一步）已接。
- **D2 U4 ByteMapped 1:1 split**：`gn_mem_struct_plan` 对 ByteMapped 1:1 split 返回 `-2`（需要 overlay 链编码），为 U4 唯一真实功能缺口（`u4/CONTRACT.md` §6.1）。
- **D3 A11 终态**：T1 收口前的 mapped 语义下沉（`ByteMappingScheme`/地址重入/bit-mapped 逐位路径 + `-20..-23` 错误码 + `gn_mem_mapped_*` ABI）未开始（DA177）。
- **D4 文件字节级 O1/O2 与无 JVM 真库证据**：U1–U5 没有全库 `.gbf`/`.prp` 逐字节对拍；U5 R5/R6 的 Java 差分与 R8 `dbdump --verify` 未产出；U4/U7 的壳级事件/镜像对拍未产出。各单元已有内核级 golden/行程断言。
- **D5 U7 事件边界**：事件 11（ADDED）无生产者（需 U6/shell add-block 路径）；14（MOVED）保留永不发；Java 派发、`fireBlockAdded` 树投影、对象型 old/new 还原、O7 未覆盖（`u7/CONTRACT.md`）。
- **D6 U2 遗留未取证项**：有符号 space 负偏移/64 位近顶块/overlay 空间/`allAddrSet` 身份语义/`getKey` 键序可观察面（`t1-ls1-u2-address-block-design.md` §7）。
- **D7 U5 记录生命周期**：`gn_mem_reload`/`gn_mem_attach` 后需壳重推 chain 记录；写非跨节点原子（失败 `-13`）；旧记录 refs 延至 detach/reload 释放（`u5/CONTRACT.md`）。

## 5. 未做 / 禁止项确认

- 未改 `.gbf` 字节布局；未新增 WAL/第二写者；未新增错误码（仅 U1 的 `-14/-15`）；未翻开关默认；未把 Java 实现当产品能力。
- 未提交 git（本批次提交由 lead 统一做，见 DA178）。

## 6. 证据索引

- 单元证据：`docs/programdb/evidence/rust-core/u0/CONTRACT.md` … `u7/CONTRACT.md`（各含 `logs/`）。
- 汇总日志：`docs/programdb/evidence/rust-core/ls1/logs/{lib-test.txt,all-tests.txt,fmt-check.txt,header-check.txt}`。
- 设计稿：`docs/programdb/design/t1-ls1-u0-g1-shell-tail-design.md` … `t1-ls1-u7-events-bytes-changed-design.md`。
- 规格：`docs/programdb/design/t1-ls1-memory-spec.md`；契约：`docs/programdb/rust-core-boundary-contract.md` §10.6；裁决：`docs/programdb/decision-log-da153-slices.md` DA176/DA177/DA178。
