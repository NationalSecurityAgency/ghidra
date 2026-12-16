# T1 LS-1 内存片（U0–U7）汇总契约与证据

依据：`docs/programdb/design/t1-ls1-memory-spec.md`（DA176 已采纳）、`docs/programdb/rust-core-boundary-contract.md` §10.6、单元证据 `docs/programdb/evidence/rust-core/u0..u7/CONTRACT.md`。
日期：2026-12-15（Asia/Tokyo）。状态：**实现批次收口（DA178）**——U0–U7 八个单元已落地，各单元证据在 `u0`–`u7`；本记录只做汇总与残余登记，不改代码、不改开关默认、不改 `.gbf` 布局。

> **订正（2026-12-16，DA185）**：① **D1 壳接线已闭环**（2026-12-15，单元 0–8 全绿并提交，证据 `D1-shell-wiring/CONTRACT.md`），§4 D1 的「未接线」为当时事实、现已过期；② **A18 已裁未做**，补登记为 **D8**（DA176 终态裁定不变）；③ D4/D5/D7 随 D1 批次部分闭环。本文 DA178 正文与历史数字（633/829/293、ABI `0x0001_0002`）保留不回改；2026-12-16 复核读数见 §4.1（日志 `recheck-20261216/`）。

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

## 4. 残余缺口 / 债务（不阻塞本次收口；登记于 DA178 与 `l2-slice-memory-design.md` §11.10；D8 与 D1/D4/D5/D7 订正由 DA185 追加；收口裁决落字见 DA186，2026-12-16）

- **D1 壳接线**：U1–U5、U7 的 Rust ABI 已落地，但 Java 产品壳（`NativeMemoryView`/`MemoryMapDB`/`MemoryBlockDB` 等）未接线调用（U3 的 `gn_mem_get_bytes_at`、U5 的 file-bytes 链记录推送、U7 的事件 poll/派发等仍无调用方）；当前只在测试树/Rust FFI 可达。`A13`（U0）与 `A11`（U6 现在一步）已接。
  - **已闭环（2026-12-15，DA185 回填）**：D1 壳接线批次单元 0–8 全部落地并提交——`4d33ec76d3`（0/1/2/7：ABI minor 前置、绑定骨架、U1 行编解码、U7 事件详情）、`4cd0d66eb0`（3：U2 地址索引）、`97e2db18c1`（4：U3 跨块读）、`a0e17d83d4`（5：U4 结构操作）、`79459f56b1`（6：U5 链记录）、`92efb935a1`（8：U7 事件派发）。证据与落点/偏差见 `D1-shell-wiring/CONTRACT.md` §1/§2 与 `D1-shell-wiring/logs/unit*-green.log`。上句保留为 DA178 当时事实。
- **D2 U4 ByteMapped 1:1 split**：`gn_mem_struct_plan` 对 ByteMapped 1:1 split 返回 `-2`（需要 overlay 链编码），为 U4 唯一真实功能缺口（`u4/CONTRACT.md` §6.1）。
  - **裁决（2026-12-16，DA186 Q2=a）**：补 overlay 链编码使内核接受 1:1 split，产品与 oracle 归一（C4）；不裁「产品拒绝」。
- **D3 A11 终态**：T1 收口前的 mapped 语义下沉（`ByteMappingScheme`/地址重入/bit-mapped 逐位路径 + `-20..-23` 错误码 + `gn_mem_mapped_*` ABI）未开始（DA177）。
  - **裁决（2026-12-16，DA186 Q1=a）**：产品壳内 A 类 Java 回退通道终态＝下沉内核（不登记 T1 例外）；A11 mapped 为其中对应部分（C5）。
- **D4 文件字节级 O1/O2 与无 JVM 真库证据**：U1–U5 没有全库 `.gbf`/`.prp` 逐字节对拍；U5 R5/R6 的 Java 差分与 R8 `dbdump --verify` 未产出；U4/U7 的壳级事件/镜像对拍未产出。各单元已有内核级 golden/行程断言。
  - **部分闭环（DA185 回填）**：U4/U7 的壳级对拍已由 D1 批次产出——`MemoryMapStructureNativeTest` 4 例（split/join/plan 拒绝/1:1 ByteMapped 拒绝，`D1-shell-wiring/logs/unit5-green.log`）、`MemoryEventDispatchNativeTest` 3 例（native 与 oracle 双环境逐条对拍，`logs/unit8-green.log`）；U5 链记录 reload 存活由 `FileBytesWritePathTest` 6 例覆盖（`logs/unit6-green.log`）。**仍缺**：全库 `.gbf`/`.prp` 逐字节对拍、U5 R8 `dbdump --verify`、真库无 JVM 复验（仍只有 U0 的 `u0/nojvm/`）。
  - **裁决（2026-12-16，DA186 Q4=a）**：全库逐字节对拍口径＝掩码墙钟时间戳/随机 fileId/程序 id/日期文本等已知非确定字段后逐字节比较；cmd.exe 语料差异归因已产出（部分，`2ee91b48f7`，见 `d4/CONTRACT.md`）；第二语料与真库 `dbdump --verify`、U5 R8 待做（C3）。
  - **进展（2026-12-16，C3 子项，已提交 `2bb566b3b9`，经 lead 复核）**：shell32 真库（`run-20261214-124540-3408/baseline-java`，35028992 B，sha256 `81028946…64559C`）上 U1/U5 真库无 JVM 读取已产出——`Memory Blocks`(10)/`Sub Memory Blocks`(11)/`File Bytes`(1) 经 Java `TableDigest.java` oracle → Rust `dbdump --verify` 三表 PASS、exit 0、sha256 前后不变，证据 `../c3/CONTRACT.md` 与 `../c3/nojvm-realdb/`；U7 事件无独立持久化表（108 表无 `event` 表），本库未覆盖已记录，归 C6。`verify-nojvm-read.ps1` 补 `-ProjectName`/`-ReadOnly` 与 DIGEST 剥行（仅工具脚本）。全库逐字节对拍、第二语料、U5 R8 仍待做（C2 定形后重跑）。
  - **已闭环（2026-12-16，DA188/DA189）**：见 §4.2（C2g 开关关 Java 结构路径、D4 两语料掩码对拍、C3 真库/U5 R8 复验、npp 4 页差定位修复）。
- **D5 U7 事件边界**：事件 11（ADDED）无生产者（需 U6/shell add-block 路径）；14（MOVED）保留永不发；Java 派发、`fireBlockAdded` 树投影、对象型 old/new 还原、O7 未覆盖（`u7/CONTRACT.md`）。
  - **部分闭环（DA185 回填）**：Java 派发已落地（D1 单元 8：`MemoryMapDB.dispatchNativeEvents` poll → detail → 既有 `fire*`，suppressed 不派发、内核门独立、`NO_KEY` 地址跳过不猜测）。**残余**：11 无生产者、14 永不发、`fireBlockAdded` 树投影、对象型 old/new 还原、O7。
  - **裁决（2026-12-16，DA186 Q3=b）**：事件 11/14 与 O7 登记后续片依赖、不阻断 LS-1 收口——O7 归分析调度/内置分析器片；事件 11 归 `addBlock` 内核路径；事件 14 现网保真、改判须单独定调（事件模型片）。
- **D6 U2 遗留未取证项**：有符号 space 负偏移/64 位近顶块/overlay 空间/`allAddrSet` 身份语义/`getKey` 键序可观察面（`t1-ls1-u2-address-block-design.md` §7）。
  - **部分闭环（2026-12-16，C3）**：新增 `native/ghidra-native/tests/mem_addr_index_d6_no_jvm.rs`（8 测：signed 负偏移跨 0、signed/u64 近顶块、无符号排序、混装 space、overlay 类独立 space、addr-set 快照/代际）与 `native/ghidra-native/tests/addr_map_key_order_no_jvm.rs`（4 测：RAM key 跨 base 单调、范围键有序、register/stack 标签与解码往返、MATCH/CREATE 状态），均过（`d6/logs/d6-addr-index.log` 8 passed、`d6/logs/d6-key-order.log` 4 passed，详见 `d6/CONTRACT.md`）。**残余**：`getKey` 调用顺序/缓存副作用不经该 ABI 暴露（未申请新导出）；Java `allAddrSet` 视图对象身份属壳侧，由既有 Java 测试覆盖。
- **D7 U5 记录生命周期**：`gn_mem_reload`/`gn_mem_attach` 后需壳重推 chain 记录；写非跨节点原子（失败 `-13`）；旧记录 refs 延至 detach/reload 释放（`u5/CONTRACT.md`）。
  - **部分闭环（DA185 回填）**：重推已由 D1 单元 6 落在 `MemoryBlockDB.pushNativeImage()`（attach/reload 的既有唯一推点，reload 自动重推；记录只覆盖镜像实际引用的层）。**残余**：写非跨节点原子、旧记录 refs 延至 detach/reload 释放。
- **D8 A18 `rebuild` 产品内显式失败未实施（DA185 新增，2026-12-16）**：DA176 已裁 A18 终态为「产品内显式失败」（规格 §1.3、`t1-target-spec.md` §9.2、契约 §10.6 内核必须提供第 9 条），但截至 HEAD `feae61c345` 三处产品行为均未落地：
  - `Ghidra/Framework/DB/src/main/java/db/Table.java:540` `rebuild(TaskMonitor)` 无 `UnsupportedOperationException`（native 分支走 `storage.isConsistent(monitor)`）；
  - `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:201` `rebuild(TaskMonitor)` 仍逐表 `table.rebuild(monitor)`（`:204`）；
  - `Ghidra/Features/Base/developer_scripts/ConsistencyCheck.java:82` 仍 `success = dbh.rebuild(monitor);`，未改为「报告本构建不支持 rebuild 并停止、不提供 rebuild 分支」。
  - 口径：终态归属**不改判**（不得登记「终态留 Java」，契约 §10.6 停车 4）；本条只登记「已裁未做」。Java 引擎的 rebuild 仍只在测试树 oracle。实施须另立单元并按契约 §1.2 先红后绿、§10.6 证据口径取证；本条不构成开工授权。
   - **实施进展（2026-12-16，D8/C1 接管在制改动）**：三处产品行为已改（工作树未提交）——`Table.java:570-571` `rebuild` 首行 `rejectRebuildInProduct()` 显式抛 `UnsupportedOperationException`（测试位 `Table.java:80-96` 默认 false，产品无调用点）；`DBHandle.java:207-215` 首表抛时原样上抛、不回退；`ConsistencyCheck.java:49-62` 不一致时报告 `This build does not support rebuild.` 并停止、无 rebuild 分支。Java rebuild 仅测试树 oracle（4 个测试类以 try/finally 复位）；新 `RebuildExplicitFailureTest` 6 例绿、oracle 路由/表用例绿、`:Base:compileScripts` 绿，红→绿日志与四元组见 `d8/CONTRACT.md`。**尚未完成**：lead 统一 git add/commit；`DBIndexedTableTest` 22 例失败为 native 键类型不兼容的既有基线（D8 前后逐例一致），不在本单元修复。
    - **已提交（lead）**：`d80879682e programdb(LS-1-D8): A18 rebuild 产品内显式失败`。

### 4.1 订正日复核（2026-12-16，DA185，日志 `recheck-20261216/`）

| 项 | 读数 | 日志 |
|---|---|---|
| `cargo test --offline --lib` | 634 passed; 0 failed（exit 0） | `recheck-20261216/lib-test.txt` |
| `cargo test --offline` | 843 passed; 0 failed（24 个 `test result` 块，exit 0） | `recheck-20261216/all-tests.txt` |
| `cargo fmt --check` | exit 0 | `recheck-20261216/fmt-check.txt` |
| `check-header-exports.ps1` | `declarations=298 exports=298`、`RESULT PASS` | `recheck-20261216/header-check.txt` |
| `check-l1-mem-mapped-zero.ps1` | `RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4` | `recheck-20261216/mapped-gate.txt` |

- `GN_ABI_VERSION` 现值 `0x0001_0003`（`native/ghidra-native/src/lib.rs:52`，LS-2 E1 按 DA182 bump）；§1/§2 的 `0x0001_0002` 与 633/829/293 是 DA178 当时读数，保留不回改。
- **Gradle 未重跑**：D1 的 Java 四元组取 `D1-shell-wiring/logs/unit*-green.log` 与当时 XML（测试期 XML 会被后续运行覆盖）。

### 4.2 T1 收口复核（2026-12-16，DA188/DA189，日志见各条证据目录）

- **C2g（DA188）开关关恢复 Java 结构路径**：新增产品码 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/JavaMemBlockStructureOracle.java`；`MemoryMapDB.requireStructureOracle()` 在开关关返回 Java oracle、开关开仍显式失败；`MemoryBlockDB` 五结构入口由 `tryNativeStructure` 成败决定走内核或 Java。证据 `../c2/C2g/CONTRACT.md`；`MemBlockDBTest` 37、`MemoryBlockNativeReadTest` 14、`FileBytesWritePathTest` 7、`MappedBlockExplicitFailureTest` 5、`MemoryMapStructureNativeTest` 6、`MemoryEventDispatchNativeTest` 4、`MemoryBlockRecordDiffTest` 7、`MemoryMapAddressIndexNativeTest` 5（Gradle 四元组全 0 失败）。薄壳门禁登记后 total=824 exempted=220 unexempted=604 files=5 registerEntries=10 staleEntries=0（`RESULT FAIL`，登记在 `thin-shell-exemptions.md` C2-10）。
- **D4 闭合（DA186 Q4=a 掩码口径）**：开关关原负载对拍旧基线 `feae61c345` 掩码一致（`ls1/d4/full-db-bytecompare-c2g/`）；第二语料 notepad++.exe 完整负载两腿 `MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`（`ls1/d4/full-db-bytecompare-npp-c2g/`，db.1/db.2 均），DB 容器差已由下一项修复；开关开腿需 `-Dghidra.db.nativeTable.enabled=true`（runner 已带）。C3 真库 `dbdump --verify`（shell32，`../c3/nojvm-realdb-post-c2/`）、U5 R8 写后样本 `verify-nojvm-read.ps1 -ReadOnly` PASS（`../c3/nojvm-postwrite-npp-pagefix/`，Memory Blocks 9 / Sub 16 / File Bytes 1）。整文件 `.gbf/.prp` 字节不等仅为随机 fileId/程序 id/墙钟日期文本（`identical=5 differing=5`，同 D4 基线形态）。
- **npp 容器 4 页差（D11，定位+修复）**：开关开 native 腿 `.gbf` 曾确定性少 16384 B（db.1 20267008 vs 20250624、db.2 20283392 vs 20267008，ok 载荷/掩码一致）。根因＝内核变长 B-tree `put_variable_body` 更新放不下时只做同叶 remove+重插，未按 Java `VarRecNode.updateRecord`（`db/VarRecNode.java:326-330`）「删除（含 unlink/根收缩/父键修复）→ 从根重新下降插入」；叶布局/分裂点不同少 1 个 16 KiB buffer。修复 `native/ghidra-native/src/db/btree/engine.rs`（`put_variable_body` + `delete_variable_in_cache`，`delete_variable_key` 行为不变），回归测试 `oversized_update_redescends_into_the_previous_leaf`（`btree/tests.rs:2044-2104`，红→绿），`cargo test --offline --lib` 636 passed 0 failed。复跑 npp 两腿尺寸相等 20267008/20283392（`ls1/d4/npp-page-diff/`、`npp-page-diff-repeat/`），cmd 回归 `full-db-bytecompare-cmd-pagefix/` 尺寸相等、掩码 PASS；`cargo fmt --check` exit 0；header 306/306 PASS。**lead 复核**：lib 636 passed、npp bytecompare 两腿尺寸相等、mask `MASKED-IDENTICAL`。
- **C5e（DA188/DA189）mapped 收口**：闸门改判（`-CrossCheck`，`-SelfTest` 两新例，负/正 mode 证据 `ls1/C5e/gate/`，lead 复跑 `-SelfTest` PASS）；T11 mapped 全库对拍（`ls1/C5e/full-db-bytecompare-mapped/`）mapped 三表 digest SAME（Memory Blocks 9/Sub 10/File Bytes 1）、7 张随机字段表掩码一致、34 条 ok 操作逐字节相同；D6 实库 native mapped 读腿（`ls1/C5e/realdb-native/`，1 例，5 正例与 `schema.json` oracle 逐字节相等，NOSRC -23、环 -21，`cargo test --offline --test mem_mapped_real_gbf_no_jvm` green）；D10（Java `ByteMappingScheme` 127:127 短写 `IndexOutOfBoundsException`）按 owner 裁登记为已知 Java oracle 缺陷、native 保持宽松、不改产品码。
- **残余口径**：O3/D3/D4（mapped 环/错误表示差异）、D10（上）登记不改；事件 11/14/O7 按 DA186 Q3=b 归后续片；薄壳门禁未豁免 604 处（C2 登记债务，随切片推进消减）；变长 B-tree 其它边界（叶合并/根收缩/连续分裂）未穷尽（本轮 636 内核测试 + npp/cmd 两语料 + post-fix R8 覆盖）。**2026-12-16 债务处理轮更新见 §4.3（DA190）**。

### 4.3 残余债务处理轮（2026-12-16，DA190，证据见各条目录）

- **变长 B-tree 边界：闭合**（`btree-boundaries/CONTRACT.md`）。`native/ghidra-native/src/db/btree/engine.rs:2379-2418` 修复：叶分裂后目标叶仍放不下时，按 Java `LongKeyRecordNode.putRecord`（`Ghidra/Framework/DB/src/main/java/db/LongKeyRecordNode.java:353-354` 分裂后 `getLeafNode(key)` 递归重试）改为 `notify_insert=false; id=root; path.clear(); continue;` 从新根重下降（此前一次性插入失败 `Err(-101)`）。5 新测（`btree/tests.rs:2144/2176/2260/2319/2399`）；红 `25 passed; 1 failed`（`put after variable leaf split failed: Err(-101)`）→ 绿 `26 passed`；`cargo test --offline --lib` **641 passed; 0 failed**，`cargo fmt --check` exit 0。其余边界（非空叶不合并/空叶 unlink 父键修复/内部重分配与合并/根收缩/连续分裂/父键修复/更新溢出重下降）对照 Java 一致并测试钉住。剩余风险：observer 通知次数仅代码核对；「删除重下降中内部连续分裂到新根」组合未单独造例。
- **C2 薄壳门禁未豁免 604：已分桶，待 owner 裁决与后续单元**（`../c2/C2-debt/CONTRACT.md`，全量明细 `thin-shell-allhits.log`；只盘点，未改工具/豁免表/产品码）。读数同 C2g：total=824 exempted=220 unexempted=604。行级桶：A 真实剩余 Java 语义/回退 **280（46.4%）**（MemoryMapDB 146、MemoryBlockDB 88、AdapterV3 46）；B 门禁过度计入壳侧编组/簿记 **299（49.5%）**（NativeMemoryView 214 全为 marshalling-tool 被代理方法规则套用；MemoryBlockDB 65、MemoryMapDB 20 为同宿方法里类型引用/错误码/簿记 token）；C 开关采样/测试注入 **25（4.1%）**（MemoryMapDB 19、MemoryBlockDB 6）。第一刀（无需 owner）：C2h「镜像编组下沉内核」`pushNativeFileBytesChains`(16)+`pushNativeMappedSubs`(11)+`pushNativeProjectionKeys`(5)，预期 604→572，无新导出、不 bump ABI。owner 裁决 6 项：①NativeMemoryView 214 条走工具规则修订还是符号登记；②壳内 B 85 维持随宿主消减；③开关/测试注入 25 是否登记独立白名单类别及开关终态；④findBytes/match/字节序新导出是否 append-only+bump；⑤AdapterV3 schema 常量(21)+字段(7) 能否单一来源登记；⑥新单元完成后豁免表 stale 清理签字。
- **D5 事件边界**（`events-debt/CONTRACT.md`）：事件 11（ADDED）无生产者——内核 `events.rs:51` 仅常量、`mem_struct.rs:81-85` 仅 5 个结构操作、全 crate 无 11 生产点，Java `NativeEventDispatcher.java:95-99` 仅注册 12/13/15/16/17；事件 14（MOVED）`events.rs:54-58` reserved、`fireBlockMoved`（`MemoryMapDB.java:1130-1133`）实发 JOINED、`ProgramEvent.java:29` 无产品 fire 点；`fireBlockAdded` 树投影仅 Java `MemoryMapDB.java:1112-1118`，native 桥只有 364-381 changed/removed/split/joined——三项按 DA186 Q3=b 归后续 addBlock 内核路径/事件模型片（仅方案未实施）；O7 归分析调度/内置分析器片。对象型 old/new 还原现有派发已实现，补测：`MemoryEventDispatchNativeTest.java` 4→7 例（`testConvertEventsCarryBlockObject`、`testRemoveEventCarriesOldStartAddress`、`testSplitAndJoinEventsCarryBlockObjects`）；lead 复跑 XML tests=7 failures=0 errors=0 skipped=0。nameBlockMap 缓存失效断言仍登记为后续小项。
- **D6/D7 残余**（`d6d7-debt/CONTRACT.md`）：D6-b `allAddrSet` 身份——原注「既有 Java 测试覆盖」不成立，新增 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryMapAddressSetViewNativeTest.java:114 testAllAddressSetViewIdentityIsShellOwned`（XML tests=1 failures=0 errors=0 skipped=0），闭合。D6-a `getKey` 调用顺序/缓存副作用：仍开（现有 ABI 无可观察量，需 append-only 新导出如 `gn_addr_map_stats` 计数或 Java 侧取证，方案见 CONTRACT §1.1），归接口 owner。D7-a 写非跨节点原子（失败 -13）与 D7-b 旧记录 refs 延至 detach/reload 释放：补证闭合，`native/ghidra-native/tests/mem_file_bytes_layered_no_jvm.rs:677 d7_failed_write_keeps_earlier_spans_and_reports_unavailable`、`:745 d7_old_layer_record_refs_are_released_only_at_detach`（`cargo test --offline --test mem_file_bytes_layered_no_jvm` 11 passed；lib 641 passed；fmt exit 0）。
- **lead 复核读数**：`cargo test --offline --lib` 641 passed 0 failed；`cargo fmt --check` exit 0；`mem_file_bytes_layered_no_jvm` 11 passed；Gradle `MemoryEventDispatchNativeTest` 7/0/0/0、`MemoryMapAddressSetViewNativeTest` 1/0/0/0。
- **仍开（DA191/DA192 owner 裁决更新）**：C2 604 → **C2h 调查结论：DA191 的"无新导出、内核自解 32 条"不可实施**（FileBytes 层链在 File Bytes 表、mapped 源地址/scheme 在 V3 子行 data1/data2、投影 key 在独立地址图快照句柄族；见 `../c2/C2h/CONTRACT.md`，lead 复核）。**DA192 owner 改判**：允许 **additive 新导出**（不改既有结构/导出签名、不 bump `GN_ABI_VERSION`）做方案 A——新导出把 blocks/subs/file_bytes 表句柄与地址图快照句柄绑定到 bm 的 mem store，内核加 File Bytes 行编组（BinaryCodedField int[]）、V3 子行按块读取、地址图 decode；消减 FileBytes 16 + mapped 11 → **604→577**（mapped 11 条 switch-on 下仅旧库/oracle 测试可达）；`pushNativeProjectionKeys` 5 条**留在壳内并登记**，后续单独立「地址图 key 创建/持久化下沉」单元（A3）。C2 其余桶（NativeMemoryView 214 工具规则修订、壳内 B 85、C 25、AdapterV3 schema 常量 21+字段 7、查询新导出、stale 清理）待后续评审。D6-a `getKey` 调用顺序/缓存副作用按 owner 裁**登记为接口终态残余（不改 ABI，不新增导出）**，本项关闭。D5 事件 11/14/O7 按 DA186 Q3=b 确认归后续片（addBlock 内核路径/事件模型片/分析调度片）。
- **C2h 实施验收（2026-12-17，DA193）**：additive 新导出 `gn_mem_bind_sources` 落地（头文件仅追加声明、ABI 未 bump；绑定形态为**表根 buffer id + AMAP v1 快照字节 + rank→spaceId + 7 specialId**，替代 DA192 文字中的表句柄/地址图句柄，因 native-mem 默认不开 Java 表引擎与原生地址图；lead 复核接受）。`MemoryBlockDB` 删除 `pushNativeFileBytesChains`/`pushNativeMappedSubs` 及两处调用，内核在 `put_image` 提交镜像时自派生 FileBytes 层链与 mapped 记录（unbound/表失效时保留旧拒绝语义 -12/-20，不回退 Java push）；`pushNativeProjectionKeys` 5 条留壳（A3）。lead 复核：薄壳门禁 `total=797 exempted=220 unexempted=577 files=5 registerEntries=10 staleEntries=0`（604→577），7 个 Java 测试类 90 测试全 0 失败，`cargo test --lib` 641 passed，`mem_c2h_derived_no_jvm` 2 passed，`cargo fmt --check` exit 0，`check-header-exports.ps1` PASS。风险：绑定仅在 `pushNativeImage` 刷新，表根变化未 push 镜像时可能滞后（C2h CONTRACT §6）。

## 5. 未做 / 禁止项确认

- 未改 `.gbf` 字节布局；未新增 WAL/第二写者；未新增错误码（仅 U1 的 `-14/-15`）；未翻开关默认；未把 Java 实现当产品能力。
- 未提交 git（本批次提交由 lead 统一做，见 DA178）。

## 6. 证据索引

- 单元证据：`docs/programdb/evidence/rust-core/u0/CONTRACT.md` … `u7/CONTRACT.md`（各含 `logs/`）。
- D1 壳接线证据（DA185 回填）：`docs/programdb/evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md`（单元 0–8 红/绿日志、XML 四元组、落点与偏差）；设计稿 `docs/programdb/design/t1-ls1-d1-shell-wiring-design.md`。
- 汇总日志：`docs/programdb/evidence/rust-core/ls1/logs/{lib-test.txt,all-tests.txt,fmt-check.txt,header-check.txt}`（DA178）；订正日复核 `docs/programdb/evidence/rust-core/ls1/recheck-20261216/{command.txt,lib-test.txt,all-tests.txt,fmt-check.txt,header-check.txt,mapped-gate.txt}`（DA185）。
- 设计稿：`docs/programdb/design/t1-ls1-u0-g1-shell-tail-design.md` … `t1-ls1-u7-events-bytes-changed-design.md`。
- 规格：`docs/programdb/design/t1-ls1-memory-spec.md`；契约：`docs/programdb/rust-core-boundary-contract.md` §10.6；裁决：`docs/programdb/decision-log-da153-slices.md` DA176/DA177/DA178/DA185。
