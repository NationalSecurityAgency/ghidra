# 决策日志分片：DA153 起（`LS-1` 内存片与后续 T1 补片）

本分片自 `DA176` 起（`DA153`–`DA175` 仍留在前一分片 `decision-log-da120-152-slices.md` 尾部，未迁移）。
编号规则与索引见 `decision-log.md`；只追加 `## DAxxx <标题>（YYYY-MM-DD）` 标题。

---

## DA176 T1 补片三项裁决：mapped 入首版、A17/A18/A19 终态登记、A13 壳侧尾巴独立小片（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：owner 裁决已落字；本单不改代码、不改任何开关默认、不改 `.gbf` 布局、不排期。

### 一、背景

`LS-1` 内存域盘点（`inventory/2026-12-14-ls1-memory.md`）给出 8 条发行阻塞与 §3 三项待裁决：A11 mapped 子块是否进 T1 首版；A17/A18/A19 三项「按收益停车」与约束 5 的冲突；A13 记录号分配与删除不回收的跨域先后。owner 于 2026-12-14 逐项裁决，并指示「按顺序推进，直到完成 LS-1 内存片」。

### 二、决定

1. **A11 进 T1 首版，改判「T1 必迁」**（两步）：
   - **现在（便宜）**：壳侧对 mapped 的创建/读写**显式失败**，不留 Java 语义；把「语料 mapped=0」固化成**回归闸门**（现已有实测脚本可用）；债务登记。
   - **T1 收口前**：下沉 `ByteMappingScheme` 比例编码 + 地址重入 + bit-mapped 逐位路径；判据用现成 `ByteMappedMemoryBlockTest`（`test.slow`）+ 构造语料对拍；需扩 ABI；依赖 A03 与 A05。
2. **A17/A18/A19 逐条填进 §9.2「终态归属登记」**（约束 5 自己的要求，原先该登记面是空的）：
   - **A17**：不是约束 5 冲突，且证据错配（DA117 的 40.3% 实为 `BufferFile::write_all` 载荷写入去重命中率、不是内存镜像收益）⇒ **拆条**、**不登记 §9.2**、**不阻塞**。
   - **A18**：真冲突，两条停车理由都不成立；**不能登记「终态留 Java」**⇒ 判「T1 必迁」或「产品内显式失败」，本单选**产品内显式失败**：产品内 `DBHandle.rebuild` 与 `Table.rebuild` 抛 `UnsupportedOperationException`（不降级到 Java 引擎）；`ConsistencyCheck` 脚本的 `isConsistent` 仍走内核 `gn_table_is_consistent`，不一致时报告「本构建不支持 rebuild」并停止、不提供 rebuild 分支；Java 引擎的 rebuild 只保留在测试树 oracle。
   - **A19**：能力已在 Rust，缺的是点查 ABI + 接线、归属错位 ⇒ **移出 LS-1 计数、归 `UC-C2`**；残余与 G7 同片收口。
3. **A13**：按「前两个子语义先解除、第三个挂 G2/G3」处理——壳侧 `bind_master`/`alloc_key` 接线 + master 第 7 列（`maxKey`）双写定序立成**独立小片**（G1 的壳侧尾巴）；判据 = G1 已有 FFI 用例 + 一条 Java 端到端用例（bind → alloc → 写 → 存盘 → 重开 → 再 bind 读到同一 maxKey，且 master 行体长度不变）；同时订正 `design/uc-c2-record-keys.md:3` 状态行与 §8 D1 行阻塞点表述。
4. **§9.2 增设「终态归属登记」类**（`design/t1-target-spec.md` §9.2），三项逐条填（见第 2 条），A17 拆条不入登记。

### 三、落点

1. `docs/programdb/design/t1-ls1-memory-spec.md` 新增（已采纳）：范围、单元 U0–U7、依赖、出口判据、三项裁决表、终态归属登记。
2. `docs/programdb/design/t1-target-spec.md` §9.2 增设「终态归属登记」类并填 A17/A18/A19。
3. `docs/programdb/design/uc-c2-record-keys.md:3` 状态行与 §8 D1 行阻塞点按第 3 条订正。
4. `docs/programdb/rust-core-boundary-contract.md` §10.6 新增 LS-1 条款。
5. `docs/programdb/inventory/2026-12-14-ls1-memory.md` §3 加裁决注记、§6 计数按裁决改为 9 条阻塞（A11 进门）、待裁决 0。
6. `docs/programdb/STAGE-INDEX.md` §5 ① 的「LS-1/LS-3 仍缺条款」注释按 §10.6 落盘后订正（LS-3 仍未写）。
7. 本条追加于新分片 `decision-log-da153-slices.md`；`decision-log.md` 全局索引增行。

### 四、理由

- A11：mapped 是内存语义的一部分，T1 不迁就留 Java 语义；「语料 mapped=0」只能证明不阻塞当下，不能替代迁移。先做显式失败与闸门，是不给壳留 Java 语义的便宜路径。
- A17：增量镜像与全量 `gn_mem_reload` 的语义等价（O1–O6 一致），属性能优化；原停车证据测的是 BufferFile 写入去重，不能支持「镜像增量收益」，且不构成约束 5 的冲突。
- A18：rebuild 是维护/修复路径，不在可观察集；产品内显式失败避免把「终态留 Java」写进登记，同时保持检查能力（`isConsistent` 已走内核）。
- A19：字段键写形态已由 G7 落进内核（DA174/175 收口），剩余缺口是点查 ABI + 接线，属 `UC-C2` 域。
- A13：分配与删除不复用已由 G1 的 ABI 落地，回滚复用 key 由 G2/G3 已关账；壳侧接线与顺序是独立小片，不阻塞 LS-1 其余单元。

### 五、未决

- 规格 §9.2 第 4–9 项仍未决；开关去留与翻默认另立单（DA172 连带待办）。
- `LS-1` 其余 53 条 `LS` 域阻塞项的顺序待本片收口后按盘点 §2.9 依赖链排。

### 六、不动的东西

- 不改代码、不改任何开关默认、不改 `.gbf` 字节布局、不排期；各 `LS` 域阻塞项不在本单（`LS-1` 9 条由 `t1-ls1-memory-spec.md` 承接）。

## DA177 T1 LS-1 实现批次技术裁定：ABI minor 2 与 -14/-15 分配、U2 signed 位、溢出判定、U6 现在一步与 mapped=0 闸门（2026-12-15）

### 一、背景

owner 于 2026-12-15 指示「建立目标，按顺序推进，直到完成 LS-1 内存片」。U0–U7 八个单元的设计文档已于 `2b4a40b9d7` 落盘；实现按 Rust 侧串行（U1→U2→U3→U4→U5→U7）、Java 侧（U0/U6）并行的节奏推进。实现中暴露若干设计稿未定的 ABI 细节，由 lead 在本单一次性裁定。

### 二、决定

1. **ABI 版本**：`GN_ABI_VERSION` 由 U1 一次性 `0x0001_0001` → `0x0001_0002`（`native/ghidra-native/src/lib.rs`）。此后所有单元只追加导出，不再 bump。依据：四个单元设计都提出 minor bump，取"一次只升一次"避免同轮重复改版本与消费者误判；Java 侧只校验 major（`(abi>>>16)`），minor 升级安全。
2. **新错误码只有两个**：`GN_MEM_BAD_ROW=-14`、`GN_MEM_BAD_SUB_KEY=-15`，归 U1 分配；U2/U3/U4/U5/U7 复用既有码（`-2/-4/-7/-9/-12/-100/-101`），不得再新增（需要时停下上报）。
3. **U2 `GnMemBlockDesc.flags` bit2 = `signed_space`**：调用方事实，内核只消费不派生；`space_id` 是不透明 u32、既有 mem ABI 无空间类型，无法派生符号。结构为本次新建、未发布，32 字节布局不变；bits3..31 仍 reserved=0。`gn_mem_find_block` 输出 `GnMemAddrBlock.signed_space` 回填该位。
4. **U2 溢出判定用 Java oracle 的「end = base + length − 1 必须可表示」**（不是 `base + length`）：有符号空间按 `i64` 检查 end，无符号空间按 `u64` 检查 end；因此 end 恰为 `i64::MAX`（或 `u64::MAX`）的块合法，与 `MemoryBlockDB.getBlock`/`GenericAddress` 的 end 语义一致。
5. **U6「现在」一步按 DA176 收口**：壳侧创建点抛 `UnsupportedOperationException("T1: mapped sub-blocks are not supported in the product runtime (A11/U6)")`（`MemoryMapDB` 两个 create 入口、`createBlock` 克隆路径、`MemoryMapDBAdapterV3` 兜底），`MemoryBlockDB` 读写抛 `MemoryAccessException("T1: mapped sub-block read|write is not served by the native memory runtime")`；新闸门脚本 `docs/programdb/tools/check-l1-mem-mapped-zero.ps1`（`-SelfTest` 负控 + 真实语料），基线输出 `mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`；债务登记写入 `l2-slice-memory-design.md` §11.10 与 `t1-ls1-memory-spec.md` §1.3。**测试树 oracle 开关**：产品默认始终拒绝（`mappedOracleForTests=false`），仅在测试树用 `MemoryMapDB.setMappedOracleForTests(boolean)` 打开旧 Java 映射路径（`MemoryMapDB`/`MemoryMapDBAdapterV3`/`MemoryBlockDB` 守卫读同一静态位），Oracle 测试类（`MemBlockDBTest`、`ByteMappedMemoryBlockTest`、`BitMappedMemoryBlockTest`、`MemoryManagerTest`、`MemoryWriteCheckTest`、`AddBlockModelTest`、`MemoryMapProvider1Test`、`AddressKeyIteratorTest`、`AddressIndexPrimaryKeyIteratorTest`、`MemoryMapSarifTest`）在 `setUp/@Before` 打开、`tearDown/@After` 复位；`MemoryMapDBAdapterV3.createBlock` 在开关打开时恢复对 `createMappedBlock` 的旧委托。回归证据：`MemBlockDBTest` 37/37 绿（logs/u6-oracle-memblock-junit.xml）、`MappedBlockExplicitFailureTest` 4/4 绿（logs/u6-green-junit.xml）；构建用 `-x :ghidra-native:cargoBuild` 规避并行 Rust 单元未完成的编译失败（DLL 已有 ABI 0x10002）。

### 三、落点

1. `native/ghidra-native/src/lib.rs`（ABI minor 2）、`native/ghidra-native/include/ghidra_native_db.h` 尾部追加（U1/U2 区段）。
2. `docs/programdb/design/t1-ls1-u2-address-block-design.md` 头文件注释（bit2 语义以头文件为准）。
3. `docs/programdb/design/l2-slice-memory-design.md` §11.10 债务表新增 `A11/U6 mapped 子块` 行；`docs/programdb/design/t1-ls1-memory-spec.md` §1.3 终态归属登记新增 A11 行。
4. `docs/programdb/tools/check-l1-mem-mapped-zero.ps1` 新增。
5. 单元证据：`docs/programdb/evidence/rust-core/u0..u7/CONTRACT.md`。

### 四、理由

- 版本与错误码若每单元各占一份，消费者无法判断哪一版起有哪些符号；一次性分配加 append-only 铁律，比逐单元 bump 更可验证。
- `signed_space` 属「文件/调用方事实」，不是内核可推导量；放进 flags 未用位比新增一个 4 字节字段（打破 32B 布局）便宜，且结构未发布。
- end-based 判定是 Java oracle 的原语义；`base + length` 判定会把 end==max 的合法块误拒，属 O2 偏差。
- U6 现在一步是 DA176 明文「不留 Java 语义」的最便宜落地；闸门只锁现状（mapped=0），不宣称映射正确。

### 五、未决

- U6「T1 收口前」一步（`GnMemMappedSub`、`-20..-23` 错误码、`gn_mem_mapped_*`）仍待排期。
- U3/U4/U5/U7 的 ABI 追加在实现中若出现设计稿外的新错误码或版本需求，另立裁决。

### 六、不动的东西

- 不改 `.gbf` 字节布局、不翻开关默认、不排期；已发布的既有导出与结构体逐字节不变。

## DA178 T1 LS-1 内存片实现批次收口：U0–U7 全部落地，残余债务七项登记（2026-12-15）

### 一、结论

`t1-ls1-memory-spec.md`（DA176）定的 8 个单元 `U0`–`U7` 已**全部落地**，9 条发行阻塞 `A02/A03/A06/A09/A11/A12/A13/A14/A15` 均有对应实现与证据；汇总记录 `docs/programdb/evidence/rust-core/ls1/CONTRACT.md`，各单元证据 `docs/programdb/evidence/rust-core/u0..u7/CONTRACT.md`。本次只收口实现批次并登记残余，不改 `.gbf` 布局、不翻任何开关默认、不把 Java 实现当产品能力。

### 二、组合复核（2026-12-15，lead 亲自运行，日志在 `evidence/rust-core/ls1/logs/`）

- `cargo test --offline --lib` → **633 passed; 0 failed**
- `cargo test --offline` → **829 passed; 0 failed**（22 个 `test result` 块，全部 suite exit 0）
- `cargo fmt --check` → exit 0
- `check-header-exports.ps1` → `declarations=293 exports=293`、`RESULT PASS`
- `GN_ABI_VERSION = 0x0001_0002`（U1 一次性 bump，U2–U7 未再 bump；`gn_event` 48B 与既有导出签名未变）
- Java：`NativeTableKeyWiringTest` 2/2 绿；`MappedBlockExplicitFailureTest` 4/4 绿；`MemBlockDBTest` 37/37 绿；mapped 闸门 `RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`（判据取 `TEST-*.xml`，不取 Gradle 退出码）

### 三、单元落点

- U0（A13）：Java 壳接线 `MasterTable`/`NativeTableStorage`/`Table`/`TableStorage` + `NativeTableKeyWiringTest`；无 JVM 真库证据 `VERIFY U0Keys PASS count=7`、`verify-nojvm-read.ps1` exit 0。
- U1（A02）：`row_codec_memory.rs`（V3 块行 7 列、子块行 6 列、plan/commit/update）+ 头文件尾部 +3 结构 +7 导出；`mem_row_codec_no_jvm` 5。
- U2（A03）：`mem_addr_index.rs`（5 导出、`GnMemBlockDesc` 32B / `GnMemAddrBlock` 48B / `GnMemAddrRange` 32B、flags bit2=signed_space、end-based 溢出判定）；`mem_addr_index_no_jvm` 27。
- U3（A06）：`gn_mem_get_bytes_at` + `GnCrossReadResult`（32B）+ `GN_CROSS_READ_*`；`mem_crossblock_read_no_jvm` 21。
- U4（A12）：`mem_struct.rs`（plan/commit/abort、`gn_mem_rebuild_from_tables`）；`mem_struct_no_jvm` 18。
- U5（A09）：`gn_mem_set_file_bytes_chains`/`has_file_bytes_chains`/`file_bytes_chain`（24B）、`MemStore.file_bytes_chains`；`mem_file_bytes_layered_no_jvm` 9。
- U6（A11 现在一步）：`MemoryMapDB` 两个 create 入口 + `createBlock` 克隆 + `MemoryMapDBAdapterV3` 兜底抛 `UnsupportedOperationException`；`MemoryBlockDB` 读写抛 `MemoryAccessException`；测试树静态开关 `setMappedOracleForTests`；`check-l1-mem-mapped-zero.ps1`。
- U7（A14/A15）：事件类型 11–17、`GnMemEventDetail` 48B、`gn_mem_event_detail`、`record_event_detailed`、put_into 后 `BYTES_CHANGED`、`mem_struct` commit 成功路径事件；`mem_events_no_jvm` 13。

### 四、出口判据对照

规格 §4 八条逐条满足（详见 `ls1/CONTRACT.md` §3）：先红后绿、O 判据映射全绿（内核/测试树级）、`.gbf` 布局不变 + ABI append-only、无 JVM 证据（每单元纯 Rust 套件；真库 `dbdump --verify` 目前只在 U0）、不以 Java 实现充当产品能力、未翻开关默认、证据落盘、终态归属登记已按 DA176 填好（规格 §1.3、`t1-target-spec.md` §9.2）。

### 五、残余债务（不阻塞本次收口，登记于 `ls1/CONTRACT.md` §4 与片设计 §11.10）

- D1 壳接线：U1–U5、U7 的 Rust ABI 已落地，但 Java 产品壳（`NativeMemoryView`/`MemoryMapDB`/`MemoryBlockDB` 等）尚未接线调用，当前只在测试树 / Rust FFI 可达。
- D2 U4 ByteMapped 1:1 split：`gn_mem_struct_plan` 返回 `-2`（需 overlay 链编码），是唯一真实功能缺口。
- D3 A11 终态：T1 收口前的 mapped 语义下沉（`ByteMappingScheme`/地址重入/bit-mapped 逐位路径 + `-20..-23` + `gn_mem_mapped_*`）未开始（DA177 已记）。
- D4 文件字节级 O1/O2 与无 JVM 真库证据：U1–U5 无全库 `.gbf`/`.prp` 逐字节对拍；U5 R5/R6/R8、U4/U7 壳级对拍未产出。
- D5 U7 事件边界：11（ADDED）无生产者、14（MOVED）永不发、Java 派发与对象型还原、O7 未覆盖。
- D6 U2 遗留未取证项（有符号 space 负偏移、64 位近顶块、overlay、`allAddrSet` 身份、`getKey` 可见面）。
- D7 U5 记录生命周期（`reload`/`attach` 后需重推 chain 记录；写非跨节点原子；旧记录 refs 延至 detach/reload 释放）。

### 六、不动的东西

- 不改 `.gbf` 字节布局、不翻开关默认；未新增 WAL/第二写者；未新增错误码（仅 U1 的 `-14/-15`）；未把 Java 实现当产品能力；既有 `LS-n`/`M1`–`M3` 状态不变。

## DA179 LS-4 A13 写侧残余归属裁决：另立下沉单，排在 LS-2 之后（2026-12-15）

### 一、结论

owner 裁定（2026-12-15，选「另立下沉单，排在 LS-2 之后」）：LS-4 `A13` 写侧（`AddressMap.setEntries`/`addBaseAddress`、`FileBytes.createFileBytes`/`deleteFileBytes`，当前仍留在 Java 且仅在初始化期调用）**另立下沉单**把写侧下沉 Rust，**排在 LS-2 之后**；A13 保持「阻塞」判定但不阻断 LS-2 主链推进。

### 二、理由

- A13 在 DA172「产品无 Java 引擎」口径下是产品路径阻塞：写侧仍只在 Java 初始化期可达，产品不承诺该路径即等于未下沉。
- 与 LS-2 残余（#10 记录键分配 → #17/#18 事件 → #16 失效 → #5 版本升级）不共享同一批 ABI 与验证面，单独立项可避免两片的规格/证据账混在一张单里。
- 先推进 LS-2 主链，符合既定排期（用户 2026-12-14 确认的 LS-2 顺序）。

### 三、影响与落账

- `docs/programdb/inventory/2026-12-14-ls4-index-filebytes.md`：A13 行与 §2 阻塞表行、§3 第 4 条加注「2026-12-15 DA179：owner 裁定另立下沉单，排在 LS-2 之后」。
- `docs/programdb/inventory/2026-12-14-SUMMARY.md` §2 对应行同步。
- 下沉单的规格、ABI（是否新增导出/结构/错误码）、证据面与验收判据**尚未立项**，不得据本裁决把 A13 记成「已解」。

### 四、未决

- A13 下沉单排期与规格待立（位于 LS-2 之后）。
- LS-2 顺序推进中仍开放的人裁项：#17/#18 事件粒度（DA174 是否已足）、#7/#8/#9/#12/#14/#15/#19/#21 归属与门槛、阻塞门槛（LS-2 §8-3）、`StringDiff`/`CommentChangeRecord` 终态。

### 五、不动的东西

- 不改代码、不改 `.gbf` 布局、不翻开关默认、不新增 ABI；LS-4 A13 的阻塞状态不改写为已解。
