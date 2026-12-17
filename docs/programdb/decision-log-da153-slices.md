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

> **订正（2026-12-16，DA185）**：本节 D1 已于 2026-12-15 由 D1 壳接线批次闭环（单元 0–8 全绿，证据 `evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md`），上句「尚未接线调用」为当时事实、现已过期；D5 的「Java 派发」与 D4 的「U4/U7 壳级对拍」两项亦随该批次部分闭环。另：本节遗漏 **A18**（DA176 已裁「产品内显式失败」但三处产品行为零实施），现补登记为 **D8**，详见 DA185 与 `ls1/CONTRACT.md` §4。本节其余各条与历史数字不改。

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

## DA180 LS-2 #17/#18 事件路线 owner 裁决：壳提交完成事实、内核拥有事件面；已删对象 oldValue 由壳侧同次调用保留（2026-12-15）

### 一、裁决（owner，2026-12-15）

1. **#17 `CODE_*` 产生路线**：选「**壳提交完成事实，内核拥有事件面**」——内核新增操作级导出（块聚合 `block_added`、区间删除 `range_removed`、逐行替换 `row_replaced` 三个事实提交），类型（18/19/20）、顺序、`visible` 快照、队列、详情归内核；Java 壳在六处既有调用点提交「哪块/哪段/哪行变了」（键 + 打包地址），不新增第二套编排。不选「全量编排下沉 Rust」，不绑定 #9/#10/#15。
2. **#2239 `clearCodeUnits` 的 `CODE_REMOVED` oldValue**：选「**壳侧同次调用内保留旧对象引用**」——派发在同一写锁内同步完成，壳把删前 `CodeUnit` 引用带进 `ProgramChangeRecord`；不选 `oldValue=null` 偏离，不选「壳侧重构只读对象」。

### 二、理由

- 六处发点的操作级语义（块聚合、delay-slot `maxAddr` 修正、条件删除、区间预扩展、逐行替换）无法由行级 PUT/DELETE 事件还原（`CodeManager.java:629/683/1971/2127/2239/3423`）。
- 路线一（壳提交事实）与 DA174「产生规则/类型/顺序/参数归 Rust、Java 只派发」相容的最低成本落法：事件面在 Rust，壳只传自己已经算好的地址键/范围；全量编排下沉会牵动 #9 地址键（DA123 留 Java）、#10 键分配、#15 cache。
- oldValue 身份不可跨 FFI 传递；同一次写锁内同步派发时壳持有 `cu` 引用，`assertSame` 级对拍可实现，且不需要新增 Java 语义。

### 三、技术裁量（lead，待单元设计稿确认）

- 详情载体：两端打包地址（LS-1 同款 `(space<<48)|offset`）+ 主行 key 兜底；超限不得静默变无地址事件。
- `RESTORED` 单侧派发与 `ProgramDB.setEventsEnabled` 双轨 gate 同步点。
- 统一单 poll 消费者落点（现 `MemoryMapDB.dispatchNativeEvents` 已在消费并丢弃 1–8/10/11/14 型）：须在 #17 接入前统一，不得起第二个 poll 消费者。
- 抑制期留队（DA175 不丢）的清理协议与边界。

### 四、未决

- 单元拆法（勘察建议 E1 内核事件面 / E2 壳接线与 gate 同步）与设计单立项待落。
- #18 gate 同步、统一派发器是否先于 E1 先行，由 lead 按排期定。

### 五、不动的东西

- 不改既有 1–17 事件类型编号与 `gn_event` 48B / `GnMemEventDetail` 48B 布局；不改 `.gbf`；不翻开关默认；不把 `CodeUnit` 构造搬进内核。

---

## DA181 · LS-2 #10 记录键账目两项裁决（owner，2026-12-15）

### 一、裁决

1. **`deleteAll` 整表清空后的键高水位**：选「**新增清表重置导出，整表清空后高水位回到 0**」——与 Java `Table.deleteAll()` 口径一致（`db/Table.java:778,1636`：`maximumKey = Long.MIN_VALUE`，下次 `getKey()` 返 0）；只对「整表清空」这样一次显式操作重置，不违反「删除单行不回退」不变量（`db/Table.java:1484-1566`）。选它而不是「内核不回退、Java 也不重置」或「登记冲突暂不动」。
2. **#10 收口范围**：选「**只收 native 白名单表**」——白名单 = `DBRecordCodec.isSupported(schema)` 的长键表且排除 master schema（`Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java:573-578`）；非白名单表（非长键表 / 索引表 / 主表）的记录键分配归各自片（LS-4 / LS-5c 等），在本片证据里登记「范围外」，不阻断 #10。

### 二、理由

- 现行 native `deleteAll`（`db/Table.java:1625-1637`）只把 Java 镜像 `maximumKey` 写成 `Long.MIN_VALUE`，内核 `Engine.max_key` 只有 `max_key_dirty` 标记（`native/ghidra-native/src/db/btree/engine.rs:3060-3077`，仅 undo/redo 路径置脏）才重读 master col7；整表清空后内核缓存仍是旧高水位，两条路径账目分叉。新增内核重置导出让「整表清空 + 高水位归 MIN + master col7 持久化」三步在同一处原子完成。
- #10 的账面义务对象是 LS-2 三张长键表（Listing/Instructions/Data 等都在 native 白名单内）；把非白名单表拉进来会牵出表级 create/delete ABI 与 LS-4/LS-5c 的键形态问题，超出 #10 范围。

### 三、技术裁量（lead，待单元设计稿落定）

- 新导出形态：append-only 增加 `gn_table_clear_keys(table)`（候选名，最终名由设计稿定），语义 = 把该表 `max_key` 置 `i64::MIN` 并在已绑定 master 时把 master col7 写为 MIN（走普通长键写路径，进同一 Bmgr 事务 / journal）；未绑定表只清引擎缓存。错误码沿用既有，不 bump `GN_ABI_VERSION`。
- Java 接线：`Table.deleteNativeAll`（`db/Table.java:1625-1637`）在内核导出接入后走该导出，不再只改 Java 镜像；`Table.getKey()` native 分支继续只调 `storage.allocKey()`。
- 门禁重定义：`docs/programdb/tools/verify-code-m1.ps1:217-234` 的 `rowcodec-key-allocation-single` 判据已过期（现判据查 `gn_code_*key*` 零命中 + `Table.getKey()` 内含 `getMaxKey()`），重定义为：native 分支必须调 `allocKey()`、`maximum+1` 只允许在 `storage == null` 分支、master col7 持久化点唯一（`engine.rs:3087-3097`）、并加变异红测。
- 测试补齐：undo/redo 键复用用例（现只有 abort：`native/ghidra-native/src/tests/key_reuse_ffi.rs`）、`deleteAll` 后 `getKey()==0` 且跨 reload 保持、put 与 col7 在异常路径下的账目一致性用例、`i64::MAX` 回绕用例（`Table.java:911`）。
- 本单元不动：是否切 `getMaxKey()`（保持 U0 裁定 D1 不切）、`alloc_key` 仍是 peek 不预留、多 handle/多线程协调（另立）、双事件源（`alloc_key` 发 `GN_EV_GET_KEY` + Java `TraceSink.event`）留待 #17 统一派发时处理。

---

## DA182 · LS-2 #17/#18 事件片单元设计定稿与 ABI／派发裁量（lead，2026-12-15）

### 一、决定

1. **单元拆分采用设计稿四单元**（`docs/programdb/design/t1-ls2-code-events-design.md`）：E0 统一单消费者派发器 + gate 分流（`ProgramDB` 级 `NativeEventDispatcher`，`MemoryMapDB.dispatchNativeEvents` 改委托）；E1 内核事件面（类型 18/19/20、三个操作级事实提交导出、`gn_code_event_detail` + `GnCodeEventDetail` 48B）；E2 Java 壳接线（`NativeMemoryView` 绑定、`CodeManager` 六处提交事实、old cu 同锁侧通道、二选一开关）；E3 测试与证据。路线仍按 DA180（壳提交完成事实、内核拥有事件面），不开新题。
2. **ABI minor bump**：`GN_ABI_VERSION` 由 `0x0001_0002` bump 到 `0x0001_0003`，Java `NativeMemoryView.EXPECTED_MINOR=3` 同步；major 不变。理由：add-only 新增 4 个符号与 1 个 48B 结构体，精确版本比较本是拒绝陈旧 DLL 的机制；不选「与 0x0001_0002 DLL 共存的可选绑定」路线。既有 `gn_event` 48B / `GnMemEventDetail` 48B / 1–17 类型编号一字不动。
3. **O-A gate 薄镜像：不做**。`DomainObjectAdapter.setEventsEnabled` 与内核 `gn_events_set_enabled` 本体不动；统一派发器以 `gn_event.visible` 为唯一派发依据；RESTORED 以 Java 侧为唯一产品来源，内核 kind=9 去重规则见设计 §6.2（只允许一条到监听器）。#16 残差并入 E0：`visible=0` 的 BYTES 事件走失效-only（`memoryChanged`，不调 `setChanged`），`GN_EVENT_NO_KEY`/无 detail 的 BYTES 也失效-only + 降级计数；派发器以 `pollEvents(...,false)` 全量取批再按 `visible` 自筛（`visibleOnly=true` 会让抑制期 BYTES 不可见）。
4. **O-B 导出签名：保持** `int32_t` 返回 + `int32_t *err`（成功写 `*err=0`），**不改成直接返回 int64 seq**；seq 由提交后同锁内 detail 取回。
5. **O-D 1–8 行事件：维持丢弃但计数**，不在本片扩大到监听器；若后续片需要另立单。
6. **顺序**：E0 先行、E1 可并行；E2 等 E0+E1 绿；E2 第 6 处（`replaceDataTypes`）等 #10 当前批次收口后再动。

### 二、证据与依据

- 设计稿：`docs/programdb/design/t1-ls2-code-events-design.md`（12 节、352 行）。
- 依据：DA174（Q1 严格逐事件顺序）、DA175（队列不丢）、DA180（路线）、契约 §10.2 订正（`docs/programdb/rust-core-boundary-contract.md:360-404`）、#16 勘察（LS-2 盘点 #16 行回填）。
- 测试开关：仍挂 `ghidra.db.nativeMem.enabled`（默认 false），测试经 `docs/programdb/tools/native-mem.init.gradle` 打开；不改默认、不改 `.gbf`。

### 三、未决／留待实现

- E0/E1 实现派发与红绿证据（`docs/programdb/evidence/rust-core/{e0,e1,e2,e3}/CONTRACT.md`）。
- `ProgramDB.commitCodeFact` 的 `ThreadLocal` 侧通道同锁/同线程断言与栈空即停车的实现细节由 E2 落地时钉死。

---

## DA183 · LS-2 #5 `ContextTable` 版本升级 owner 裁决：登记为壳侧编排，暂不迁内核（owner，2026-12-16）

### 一、裁决

- 选「**登记为壳侧编排，暂不迁内核**」：`ContextTable` 是否存在、缺失时按需 `createTable`、schema 版本检查与 `VersionException(upgradable)` 抛出入时机继续归壳侧 adapter（`PrototypeManager`），不作为内核缺口立项；LS-2 本片此条按「登记」收口，盘点表 #5 状态改为「不阻塞（登记）」，依赖登记为 `LS-5` schema 版本语义。

### 二、理由

- DA175 已裁：引擎只暴露存储版本值（只读版本入口），判定与升级留在 adapter/壳侧；`ContextTable` 的版本检查（`PrototypeManager.java:531-534`）本身就是壳侧判定，迁入内核会与 DA175 冲突。
- 契约 §10.2 不变量 4：不替 Java 决定 `ContextTable` 是否存在（按需 `createTable` 是 Java 侧语义）；片设计 §1.2 记本语料（npp/shell32 62 张表）`ContextTable` 不存在，片设计 §5 停车 3 已把「新语料出现 `ContextTable`」列为停车复核条件。
- 现状证据：`PrototypeManager.java:110`（CREATE 建表）、`:525-535`（缺失即建表；UPDATE 且版本≠1 抛 `VersionException(true)`；不可升级抛 false）、`:122-165`（UPGRADE 经 scratch-pad 重建 + `convertString`）。

### 三、不动的东西

- 不改 `PrototypeManager.java` / 内核；Rust 侧不新增建表/版本升级导出、不 bump `GN_ABI_VERSION`；不改 `.gbf`；不把「无 Java 引擎」的壳侧编排问题转成内核工作。

### 四、未决

- 无。若后续语料出现 `ContextTable`，按契约 §10.2 停车 3 停并复核；LS-5 做 schema 版本语义时若需要下沉，另立单。

---

## DA184 · LS-2 残余 8 条 owner 裁决：全部登记为后续依赖、不阻断 LS-2 收口（owner，2026-12-16）

### 一、裁决

- 选「**全部登记为后续依赖、不阻断 LS-2 收口**」：LS-2 现存 8 条发行阻塞（#7/#8/#9/#12/#14/#15/#19/#21）按下列归属登记为后续片/裁决依赖，**不改阻塞判定口径**，但不阻断 LS-2 本片收口；LS-2 本片按登记收口。
- 归属登记：
  - #7 `StringDiff` 差分文本产生/恢复 → 注释历史片/Java 侧真理（契约 §10.2 不变量 3 明留 Java）。
  - #8 `CommentChangeRecord`/undo 可见效果 → 事务/undo 内核单元。
  - #9 地址键→记录键算术 → `LS-4`（`AddressMapDB`）/UC-C2。
  - #12 反向/多区间旧合并 → `LS-4` 反向/有界索引流。
  - #14 内存行/mapped span 排除结果 → `LS-1` Memory mapped span 语义。
  - #15 `CodeUnitCache`/`DbCache` 身份 → `CodeUnitFactory`。
  - #19 `Code Unit Property` 可见效果/事件 → 共享属性表切片。
  - #21 `LS-2b` before/after R? 对拍缺口 → `LS-4` 索引流/`LS-1` 变长键边界（补对拍）。

### 二、理由

- 8 条分别落在其他片或既有 Java 真理口径内，继续由 LS-2 单点推进会撕裂片边界；DA179 已对 LS-4 A13 采用「保持阻塞判定、不阻断 LS-2」同型口径。
- 各条依赖在盘点表内已有明确出处（见 `docs/programdb/inventory/2026-12-14-ls2-listing.md` 主表对应行与 §2 表）；登记不豁免依赖项本身。

### 三、不动的东西

- 不改代码 / ABI / 开关默认 / `.gbf`；不改 #7/#8 的 Java 真理口径；不改 #21 的 R? 判定。

### 四、未决

- 各依赖片按各自立项收口；#7/#8 若进入产品路径，另立裁决/单。

---

## DA185 LS-1 文档订正：D1 壳接线闭环回填、A18 终态未实施登记为 D8（2026-12-16）

### 一、背景

按 T1 目标复核 LS-1 实现（owner 指示「根据 t1 目标，现在检查一下 ls-1 的设计有实现」）时发现两处账实不符，本次只做文档订正，不改代码：

1. **D1 已闭环但四处仍写「未接线」**：D1 壳接线批次（设计 `design/t1-ls1-d1-shell-wiring-design.md`，单元 0–8）已于 2026-12-15 全部落地并提交，而 `ls1/CONTRACT.md` §4、片设计 §11.10 注、契约 §10.6 状态行、DA178 §五仍写「Java 产品壳未接线调用」；`D1-shell-wiring/CONTRACT.md` 头部仍写「进行中（部分单元已绿）」，设计稿头部仍写「设计草案，未落地」。
2. **A18 已裁终态却零实施、且无残余登记**：DA176 判 A18 `rebuild` 为「产品内显式失败」（规格 §1.3、`t1-target-spec.md` §9.2、契约 §10.6 内核必须提供第 9 条），但三处产品行为均未落地，DA178 §五与 `ls1/CONTRACT.md` §4 的残余清单只有 D1–D7，A18 不在其中——既不是「已做」，也没有「待做」的账。

### 二、事实核实（HEAD `feae61c345`，2026-12-16）

**D1 闭环**（九单元全绿，四元组取本批绿日志与当时 XML）：

| 单元 | 内容 | 提交 |
|---|---|---|
| 0/1/2/7 | ABI minor 前置（`EXPECTED_MINOR=2`）、绑定骨架与结构体常量、U1 行编解码、U7 事件详情绑定 | `4d33ec76d3` |
| 3 | U2 地址索引（推索引 / 命中还原 / 失效重推） | `4cd0d66eb0` |
| 4 | U3 跨块读（`gn_mem_get_bytes_at`，`NO_BYTES` 同型同文异常、`NOT_SERVED` 按 `end_addr` 恢复 Java 循环） | `97e2db18c1` |
| 5 | U4 结构操作（`structPlan/Commit/Abort` + `rebuild_from_tables` 接 split/join/convert/remove） | `a0e17d83d4` |
| 6 | U5 FileBytes 链记录（随镜像 attach/reload 重推） | `79459f56b1` |
| 8 | U7 事件派发（poll → detail → 既有 `fire*`，suppressed 不派发、内核门独立） | `92efb935a1` |

证据：`evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md` §1/§2 与 `logs/unit*-green.log`、`logs/unit*-regression.log`。

**A18 未实施**（产品源码三处均无显式失败守卫）：

- `Ghidra/Framework/DB/src/main/java/db/Table.java:540` `rebuild(TaskMonitor)`：无 `UnsupportedOperationException`，native 分支走 `storage.isConsistent(monitor)`。
- `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:201` `rebuild(TaskMonitor)`：仍逐表 `table.rebuild(monitor)`（`:204`）。
- `Ghidra/Features/Base/developer_scripts/ConsistencyCheck.java:82`：仍 `success = dbh.rebuild(monitor);`，未改为「报告本构建不支持 rebuild 并停止」。

### 三、订正项（本次落字）

| # | 文件 | 原表述 | 订正后口径 |
|---|---|---|---|
| 1 | `evidence/rust-core/ls1/CONTRACT.md` §4 D1 | 「Java 产品壳未接线调用…只在测试树/Rust FFI 可达」 | 保留原文 + 订正注：**D1 已闭环**（2026-12-15，单元 0–8，证据与提交见上） |
| 2 | 同上 §4 | 残余只有 D1–D7 | **新增 D8**：A18 产品内显式失败三处未实施（终态归属仍按 DA176，不改判） |
| 3 | 同上 §4 D4/D5 | 「U4/U7 壳级对拍未产出」「Java 派发…未覆盖」 | 部分闭环：`MemoryMapStructureNativeTest` 4 例、`MemoryEventDispatchNativeTest` 3 例（native/oracle 双环境）已产出；**全库 `.gbf`/`.prp` 逐字节对拍仍缺**；D5 残余收窄为 11 无生产者、14 永不发、`fireBlockAdded` 树投影、对象型 old/new 还原、O7 |
| 4 | `evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md:1,3` | 「进行中（部分单元已绿）」 | **已收口**：九单元全绿并提交；Gradle 本次未重跑，四元组以本批绿日志为准 |
| 5 | `design/t1-ls1-d1-shell-wiring-design.md:1,3` | 「设计草案，未落地」 | **已落地**；落点/偏差以证据契约 §2 为准（含 `GnMemBlockRowV3` 72B/align8 订正、单元 4/5/6/8 偏差） |
| 6 | `design/l2-slice-memory-design.md` §11.10 注 + §11.10 `rebuild` 行 + §11.11 | D1「未接线」；`rebuild` 留 Java / 按收益停车 | D1 标已闭环；新增 D8 行；`rebuild` 两处加订正注（DA176 改判产品内显式失败，实施未做） |
| 7 | `rust-core-boundary-contract.md` §10.6 状态行 + 第 9 条 | 残余 D1–D7（含壳接线） | 残余 **D2–D8**（D1 已闭环）；第 9 条 A18 标「截至 2026-12-16 未实施，登记 D8」 |
| 8 | `design/t1-ls1-memory-spec.md` §1.3 A18 行、`design/t1-target-spec.md` §9.2 A18 行 | 只写终态行为 | 各加实施状态注：**未实施**，残余登记 D8（DA185） |
| 9 | `inventory/2026-12-14-ls1-memory.md` A18 行、`inventory/2026-12-14-SUMMARY.md` §2.2 与 §3 第 11 项 | A18「不阻塞（测试树可用即可）」；三项停车仍列待裁决 | 加回填注：DA176 已裁、A18 终态为产品内显式失败且未实施（D8）；LS-1 阻塞 9 条（A11 入列）、U0–U7 已落地、D1 已闭环 |
| 10 | `decision-log-da153-slices.md` DA178 §五、`STAGE-INDEX.md` §4.1 注 | D1 未接线 / 残余 D1–D7 | DA178 加订正注（正文与历史数字不改）；STAGE-INDEX 追加 DA185 更新注 |

### 四、复核证据（2026-12-16，lead 亲自运行，日志 `evidence/rust-core/ls1/recheck-20261216/`）

- `cargo test --offline --lib` → **634 passed; 0 failed**（`lib-test.txt`，exit 0）
- `cargo test --offline` → **843 passed; 0 failed**（24 个 `test result` 块，`all-tests.txt`，exit 0）
- `cargo fmt --check` → exit 0（`fmt-check.txt`）
- `check-header-exports.ps1` → `declarations=298 exports=298`、`RESULT PASS`（`header-check.txt`）
- `check-l1-mem-mapped-zero.ps1` → `RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`（`mapped-gate.txt`）
- `GN_ABI_VERSION` 现值 **`0x0001_0003`**（`native/ghidra-native/src/lib.rs:52`，LS-2 E1 按 DA182 bump）；LS-1 批次当时的 `0x0001_0002` 与 633/829/293 为 DA178 历史读数，不回改。
- **Gradle 未重跑**：D1 的 Java 四元组取本批 `logs/unit*-green.log` 与当时 XML（测试期 XML 会被后续运行覆盖，现盘上仅存 LS-2 事件片与 `MemoryEventDispatchNativeTest` 等最近一次运行的结果）。

### 五、同类滞后（本次未改，登记待裁）

`U0`–`U7` 八份单元设计稿的状态行仍写「设计 / 设计草案 / 先红后绿尚未执行」（`design/t1-ls1-u0-g1-shell-tail-design.md:3`、`u1:3`、`u2:5`、`u3:5`、`u4:3`、`u5:4`、`u6:4`、`u7:4`），而 DA178 已记其全部落地。这与本次订正的 D1 设计稿头部属同一类滞后，但不在 owner 本次指定的两项（A18 漏登记 + D1 四处滞后）范围内，故只登记不改；是否一并回填由 owner 决定。各单元的实施事实与证据以 `evidence/rust-core/u0..u7/CONTRACT.md` 为准，不受设计稿状态行影响。

### 六、不动的东西

- 不改代码、不改 ABI、不翻开关默认、不改 `.gbf` 布局；不改 DA176 对 A18 的终态裁定（仍为产品内显式失败，不得登记「终态留 Java」）。
- 不改 DA178 正文与历史数字、不改 `U0`–`U7`/`M1`–`M3` 的完成状态、不改 `LS-n` 编号。
- D8 只是「已裁未做」的残余登记，**不构成开工授权**：实施仍须按契约 §1.2 先红后绿与 §10.6 证据口径另立单元。

---



## DA186 LS-1 收口裁决落字：Q1 下沉内核、Q2 补 overlay 链编码、Q3 登记后续片依赖、Q4 掩码后逐字节（2026-12-16）

### 一、背景与裁决

owner 就 `design/t1-ls1-closeout-spec.md` §5 三问与 D4 对拍口径作出裁决：

| 问 | 裁决 |
|---|---|
| Q1 产品壳内 Java 回退通道（收口单 §1.2 A 类六处）终态 | **下沉内核（a）**：语义彻底归 Rust；不登记「终态留 Java」T1 例外。C2 逐条处置（`getBytesJava` 循环、`tryNativeStructure` false 分支、`getBlockDBNative` 交回 Java、结构操作 Java oracle、写路由 Java 分发；默认 false 开关翻另立单）。 |
| Q2 D2 语义分叉（`native/ghidra-native/src/db/mem_struct.rs:909-912` ByteMapped 1:1 split 返回 -2） | **补 overlay 链编码（a）**：内核接受 1:1 split，产品与 oracle 归一（C4）。 |
| Q3 O7 与事件 11/14 是否在 LS-1 内覆盖 | **登记后续片依赖（b）**：不阻断 LS-1 收口，按 DA184 同型口径登记（须给依赖片与解除条件）。 |
| Q4 D4 全库逐字节对拍口径（与 DA27 冲突） | **掩码后逐字节比较（a）**：掩码墙钟时间戳、随机 fileId、程序 id、日期文本等已知非确定字段后逐字节比较。 |

### 二、落字位置

- `design/t1-target-spec.md` §9.2.2（新增：Q1–Q4 表 + 约束 5 登记三条）
- `rust-core-boundary-contract.md` §10.6（新增「回退处置与后续片登记」四条）
- `design/l2-slice-memory-design.md` §11.10（追加 DA186 注）
- `STAGE-INDEX.md` §4.1（追加 DA186 更新注）
- `evidence/rust-core/ls1/CONTRACT.md` §4（D2/D3/D4/D5 行加注）

### 三、现状（落字时）

- C1（D8 A18 显式失败）已实施，提交 `d80879682e`；C3 之 D6 已补，提交 `c1dfbc3297`；D4 已产出 cmd.exe 语料差异归因（部分），提交 `2ee91b48f7`（HEAD）。
- 待开工：C2（A 类六处下沉内核）、C4（overlay 链编码）、C5（mapped 下沉）、C3 剩余（D4 第二语料 + 真库 `dbdump --verify` + U5 R8）；C6 按 Q3=b 登记。
- 按约束 5，Q3 登记须给依赖片与解除条件：O7→分析调度/内置分析器片（解除：该片落地 O7 判据并取证）；事件 11→addBlock 内核路径（解除：addBlock 接内核产生 11 并补齐树投影/对象型还原）；事件 14→事件模型片（改判须单独定调）。

### 四、不动的东西

- 本次为 C0 文档落字；不改代码/ABI/默认开关/`.gbf` 布局。
- 不把 Q1 登记为「终态留 Java」；不把 Q2 裁为「产品拒绝」；不把 O7/事件 11/14 纳入 LS-1 收口判据；不沿用 DA27 的永久整文件 sha 门禁口径。

---

## DA187 C2/C5 实施裁决：D-1..D-6 方案 A、M-DEC-1..7 按设计建议（2026-12-16）

### 一、背景与裁决

owner 对 C2 回退处置设计（`design/t1-ls1-c2-fallback-disposition-design.md` §5）与 C5 mapped 下沉设计（`design/t1-ls1-c5-mapped-sink-design.md` §5）的待裁点作出裁决：

| 问 | 裁决 |
|---|---|
| C2 D-1 ABI 形态与 minor bump | **方案 A**：append-only 新导出 + 结构体追加 + `GN_ABI_VERSION` minor bump 到 `0x0001_0004`（同步头文件、`NativeMemoryView.EXPECTED_MINOR=4`、header 基线） |
| C2 D-2 结构路径内核不可用/`-1`/`-12`/`-13` 异常类型 | **UnsupportedOperationException**（A18 同型显式失败） |
| C2 D-3 跨块读块内 Uninitialized span 内核表示 | **新增独立 status**（不复用 NOT_SERVED） |
| C2 D-4 薄壳门禁白名单 | **登记四项**：`lastBlock` 身份缓存、`ensureNativeReadImages`/`ensureNativeImage` 镜像预挂载、代际记账、句柄映射 |
| C2 D-5 C2/C5 过渡口径 | **接受显式失败过渡**（C5 落地前 mapped 读写与 FileBytes-live 未覆盖段显式失败） |
| C2 D-6 结构路径 `-12/-13` 口径 | 确认其在 `mem_struct.rs` 实测不可达，按**内核错误→显式失败**处理 |
| C5 M-DEC-1 mapped 源地址进内核 | **(a) 壳侧解码**传 `(space_id, offset)` |
| C5 M-DEC-2 minor bump | 升到 `0x0001_0004`（与 C2 D-1 同一 bump） |
| C5 M-DEC-3 bit-mapped 位序 | **LSB-first**（以 oracle 源码为准） |
| C5 M-DEC-4 mapped=0 闸门改判 | **owner 签字后**执行，签字前不改脚本/判定结果 |
| C5 M-DEC-5 `-20` 语义边界 | `-12`＝旧路径不服务，`-20`＝新路径能力缺失（单一映射） |
| C5 M-DEC-6 C4/C5 编码面归属 | 编码器落 **C4**，C5 复用，禁止双写 |
| C5 M-DEC-7 环检测差异 | native 显式 `-21` 为准，登记 oracle 构造未抛差异，不改 oracle 源码 |

### 二、落字位置

- `design/t1-ls1-c2-fallback-disposition-design.md` 状态行（owner 已裁，实施立项）
- `design/t1-ls1-c5-mapped-sink-design.md` 状态行（owner 已裁，实施立项）

### 三、现状（落字时）

- C0（DA186）落字 `56f779f3d4`；C1（D8）`d80879682e`；C3 之 D6 `c1dfbc3297`、真库无 JVM 证据 `2bb566b3b9` + 状态回填 `48e6a4b021`（HEAD）；D4 部分 `2ee91b48f7`。
- C2 设计稿、C5 设计稿、薄壳门禁 `check-thin-shell.ps1` 与豁免表、`evidence/rust-core/c2/CONTRACT.md` 随本轮裁决一并提交；门禁基线 FAIL：total=743 exempted=157 unexempted=586（R1=252 R2=81 R3=89 R4=44 R5=51 R7=226）。
- 待开工：C4 overlay 编码先行；C2a/C2b/C2c（可并行）→ C2d → C2e → C5 → C2f；C3 剩余（D4 第二语料 + 真库 `dbdump --verify` + U5 R8）；C6 按 Q3=b 登记后续片。

### 四、不动的东西

- 不改 `.gbf`/`.prp` 布局；不翻 `ghidra.db.nativeMem.enabled` 默认 false；不新增第二写者/WAL。
- 不改 DA176/DA186 裁定；不把 Java oracle 当产品能力。
- 本次落字不改产品代码/ABI 值（ABI 变更随实现单元 append-only + bump）。

---

---

## DA188 LS-1 收口两项 owner 裁决：C2b 开关关结构回归恢复 Java 路径、C5 M-DEC-4 闸门改判签字（2026-12-16）

### 一、背景与裁决

| 问 | 裁决 |
|---|---|
| C2b 开关关结构操作回归（C2f 实测：开关关导入 PE 时 `PeLoader.java:670` 的 join 被 catch 吞掉，.data 拆成两个块，与旧基线全库对拍 db.1/db.2 出现 11034/16464 字节差异；设计 §A6/§6 要求「开关关行为逐字节不变」） | **恢复开关关的 Java 结构路径**：Java 结构算法回到产品码，仅开关关（`ghidra.db.nativeMem.enabled=false`）使用；开关开仍纯内核、不可用即显式失败；重跑 D4 开关关逐字节对拍与 C2b 测试。 |
| C5 M-DEC-4 mapped=0 闸门改判 | **签字，按 `docs/programdb/evidence/rust-core/ls1/C5e/gate-rewrite-proposal.md` 提案执行**：保留 unknown∉{0,1,2,3,4} 与 blocks>0 硬判定；mapped 出现须 `-CrossCheck` 对拍证据一致（corpus 同一、mappedSubBlocks 计数相等、schemes 集合、compared=true/result=PASS/dbSha256）；保留 `-SelfTest` 并新增 mapped 无证据→FAIL 与 mapped 有证据→PASS 两例；mapped-gate.json 增 `mode=negative|positive`。 |

### 二、落字位置

- `decision-log-da153-slices.md`（本条）
- 前置证据：`docs/programdb/evidence/rust-core/c2/C2f/`（C2b 开关关回归证据 d4-switchoff-workload/）、`docs/programdb/evidence/rust-core/ls1/C5e/`（提案与对拍证据）

### 三、现状（落字时）

- HEAD `533b9ff22f`（C5d）；C5e/C2f/C3 证据与工具改动尚未提交。
- C2f 门禁读数（豁免表更新后）：total=793 exempted=191 unexempted=602；R1=276 R2=85 R3=109 R4=44 R5=48 R7=231；RESULT FAIL。
- 待做：C2b 开关关结构修复（新单元 C2g）→ 重跑 D4 开关关逐字节对拍（原负载含 split/join）→ C5e 闸门改判执行与两语料闸门 → C3 剩余（D4 第二语料、真库 `dbdump --verify`、U5 R8）→ 台账回填。

### 四、不动的东西

- 不改 `.gbf`/`.prp` 布局；不翻 `ghidra.db.nativeMem.enabled` 默认 false。
- 不把 Java oracle 当开关开时的产品能力；不推翻 DA176/DA186/DA187。

---

## DA189 LS-1 收口两项 owner 裁决：D10 登记 Java oracle 缺陷、npp 容器 4 页差须定位修复（2026-12-16）

### 一、背景与裁决

| 问 | 裁决 |
|---|---|
| C5e D10：Java oracle `ByteMappingScheme.java:290-296` 对 127:127 块短写（2 字节）抛 `IndexOutOfBoundsException`（未截到 `len-cnt`），源未改；native 写成功且读回正确 | **登记为已知 Java oracle 缺陷，native 保持更宽松，不改 Java/产品码**；workload 以合法 0x7F 整模式写保持两腿一致，差异证据 `ls1/C5e/full-db-bytecompare-mapped/attempt1-partial-127-write/` |
| C3 第二语料 notepad++.exe 开关开腿（内核写）`.gbf` 确定性比开关关腿（Java 写）少 16384 B（4 页）：db.1 20267008 vs 20250624、db.2 20283392 vs 20267008；行内容掩码/digest 全一致，DB.jar 未变，成因未定位 | **要求定位/修复后再收口**（不接受为非语义分配差异） |

### 二、落字位置

- `decision-log-da153-slices.md`（本条）
- 证据：`docs/programdb/evidence/rust-core/ls1/C5e/CONTRACT.md` §4 D10（已注明裁定）；`docs/programdb/evidence/rust-core/ls1/d4/full-db-bytecompare-npp-c2g/`；后续定位证据落 `docs/programdb/evidence/rust-core/ls1/d4/npp-page-diff/`

### 三、现状（落字时）

- HEAD `533b9ff22f`（C5d）；C2g/C5e/C3 证据与工具改动未提交；C5e D6（实库 native mapped 读腿 `realdb-native/`）已补。
- 待做：npp 4 页差定位/修复与复跑 → 台账回填（ls1/CONTRACT.md、STAGE-INDEX、l2-slice-memory-design.md §11.10/§11.11）→ 统一提交 → goal 收口。

### 四、结果（2026-12-16 同日）

- npp 4 页差已定位并修复：根因＝内核变长 B-tree `put_variable_body` 更新放不下时同叶 remove+重插，未按 Java `VarRecNode.updateRecord`（`db/VarRecNode.java:326-330`）删除（含 unlink/根收缩/父键修复）后从根重新下降；修复 `native/ghidra-native/src/db/btree/engine.rs`（`put_variable_body` + `delete_variable_in_cache`），回归 `btree/tests.rs` `oversized_update_redescends_into_the_previous_leaf`，lib 636 passed，修复后 npp 两腿 `.gbf` 尺寸相等 20267008/20283392、cmd 回归一致、掩码 `MASKED-IDENTICAL`、R8 PASS。证据 `ls1/d4/npp-page-diff/`、`full-db-bytecompare-cmd-pagefix/`、`c3/nojvm-postwrite-npp-pagefix/`。
- 台账已回填：`ls1/CONTRACT.md` §4.2、`STAGE-INDEX.md`、`l2-slice-memory-design.md` §11.11；随后统一提交并收口 goal。

### 四、不动的东西

- 不改 `.gbf`/`.prp` 布局；不翻开关默认；不把 Java oracle 当开关开时的产品能力；不推翻 DA176/DA186/DA187/DA188。

---

## DA190 LS-1 收口残余债务处理轮：B-tree 边界修复、C2 604 分桶、D5/D6/D7 取证与登记（2026-12-16）

### 一、处理结果

| 残余项 | 结论 | 证据 |
|---|---|---|
| 变长 B-tree 其它边界（叶合并/根收缩/连续分裂） | **闭合**。反查出 1 处与 Java 不一致：叶分裂后目标叶仍放不下时 Java `LongKeyRecordNode.putRecord`（`db/LongKeyRecordNode.java:353-354`）递归重试并再分裂，Rust 原直接 `Err(-101)`。修 `native/ghidra-native/src/db/btree/engine.rs`（`put_variable_body` 分裂后失败则 `notify_insert=false; id=root; path.clear(); continue;` 从新根重下降）。5 个新测（`btree/tests.rs:2144/2176/2260/2319/2399`），红 25 passed/1 failed（`Err(-101)`）→ 绿 26 passed，lib **641 passed**，fmt exit 0。其余边界对照 Java 一致并测试钉住 | `ls1/btree-boundaries/CONTRACT.md` |
| C2 薄壳门禁未豁免 604 处 | **已全量分桶，待 owner 裁决与后续单元**（只盘点，未改工具/豁免表/产品码）。A 真实剩余 Java 语义/回退 280（46.4%）、B 门禁过度计入壳侧编组/簿记 299（49.5%）、C 开关采样/测试注入 25（4.1%）。第一刀（无需 owner）C2h「镜像编组下沉内核」`pushNativeFileBytesChains`(16)+`pushNativeMappedSubs`(11)+`pushNativeProjectionKeys`(5)，预期 604→572。owner 裁决 6 项见 CONTRACT | `c2/C2-debt/CONTRACT.md`、`thin-shell-allhits.log` |
| D5 事件边界 | 事件 11 无生产者、事件 14 永不发、`fireBlockAdded` native 树投影——按 DA186 Q3=b 归后续 addBlock 内核路径/事件模型片（仅方案未实施）；O7 归分析调度片。对象型 old/new 还原现有派发已实现，补 3 测（`MemoryEventDispatchNativeTest.java` 4→7 例），XML 7/0/0/0 | `ls1/events-debt/CONTRACT.md` |
| D6 残余 | D6-b `allAddrSet` 身份：原注「既有 Java 测试覆盖」不成立，新增 `MemoryMapAddressSetViewNativeTest.java:114`（XML 1/0/0/0），闭合。D6-a `getKey` 调用顺序/缓存副作用：**仍开**，需 append-only 新导出（如 `gn_addr_map_stats` 计数）或 Java 侧取证，方案见 CONTRACT §1.1，归接口 owner | `ls1/d6d7-debt/CONTRACT.md` |
| D7 残余 | D7-a 写非跨节点原子（失败 -13）、D7-b 旧记录 refs 延至 detach/reload 释放：补证闭合，`native/ghidra-native/tests/mem_file_bytes_layered_no_jvm.rs:677/:745`，11 passed | `ls1/d6d7-debt/CONTRACT.md` |

### 二、落字位置

- `ls1/CONTRACT.md` §4.3（新增）、§4.2（指针）；`docs/programdb/STAGE-INDEX.md`；`l2-slice-memory-design.md` §11.11；本条。

### 三、现状（落字时）

- 台账回填后统一提交；不翻开关默认、不改 `.gbf` 布局、无 ABI 变更。
- 仍开：C2 604（待 owner 裁决 + 后续 C2h+ 单元）、事件 11/14/O7（归后续片）、D6-a（需新导出或裁定）。

### 四、不动的东西

- 不改 `.gbf`/`.prp` 布局；不翻开关默认；不把 Java oracle 当开关开时的产品能力；不推翻 DA176/DA186/DA187/DA188/DA189。

## DA191 LS-1 残余债务 owner 裁决：先做 C2h、D6-a 登记接口终态残余、D5 11/14/O7 维持归后续片（2026-12-16）

### 一、裁决表

| 项 | owner 裁决 | 在本轮的含义 |
|---|---|---|
| C2 604 未豁免 | **先做 C2h（镜像编组下沉内核）** | `MemoryBlockDB.pushNativeFileBytesChains`(16)+`pushNativeMappedSubs`(11)+`pushNativeProjectionKeys`(5) 下沉内核按已有 V3 行/chain_id 自解；预期 604→572；无新导出、不 bump ABI、仅 switch-on 镜像路径可达、开关关逐字节不变。C2 其余桶（NativeMemoryView 214 工具规则修订、壳内 B 85、C 25、AdapterV3 schema 常量 21+字段 7、查询新导出、stale 清理）本轮不动，留待后续评审。 |
| D6-a `getKey` 调用顺序/缓存副作用 | **登记为接口终态残余（不改 ABI）** | 现有 ABI 无可观察量，不新增导出（`gn_addr_map_stats` 等不采用）；登记后本项关闭。 |
| D5 事件 11/14/O7 | **确认按 DA186 Q3=b 归后续片** | 事件 11 归 addBlock 内核路径片、14 归事件模型片、O7 归分析调度/内置分析器片；本轮只留登记与方案，不开工。 |

### 二、落字位置

- `ls1/CONTRACT.md` §4.3「仍开」；本条。

### 三、现状（落字时）

- DA190 已提交 `7787414b2e`/`da543e1409`；C2h 待实施（默认模型子代理实施、lead 复核后提交）。
- 不动的东西：不改豁免表/门禁规则；不 bump ABI；不翻开关默认；不推翻 DA176/DA186/DA187/DA188/DA189/DA190。

## DA192 LS-1 C2h 可行性退回与 owner 改判：允许 additive 新导出做方案 A（FileBytes 16 + mapped 11，604→577），投影 5 条留壳后续单独立项（2026-12-16）

### 一、调查结论（`docs/programdb/evidence/rust-core/c2/C2h/CONTRACT.md`，lead 已复核）

- DA191 的"无新导出、内核自解 32 条→572"不可实施：三方法所需数据所有权都在 Java——FileBytes 层链映射与层长只在 File Bytes 表两个 BinaryCodedField 列（`FileBytesAdapterV0.java` `V0_BUF_IDS_COL=3`/`V0_LAYERED_BUF_IDS_COL=4`，`FileBytes.java:60-73`），`GnMemSub` 只有原始链 id（kind 4/6），内核链/缓冲管理器无 shadow/layered 概念（`ChainedBuffer.java:180-192` shadow 链由 Java 拥有），mem store 无表句柄（唯一行入口 `mem_struct.rs:2071 gn_mem_rebuild_from_tables(bm, blocks_table, subs_table, out_blocks)` 由 Java 传句柄）；mapped 源地址/scheme 只在 V3 子行 data1=scheme/data2=地址图编码 key（`MemoryMapDBAdapterV3.java:320-341`），不经过 `GnMemSub`，且 mapped 产品创建被 `MemoryMapDB.isMappedOracleForTests()` 守卫（L325-328，switch-on 下仅旧库或 oracle 测试可达）；投影 key 来自 `AddressMapDB.getKey(...,true)`，地址图是独立句柄族 0x01、不可变快照（`ffi_address_map.rs:2-9/30/46-58`），`create=true` 可能写 ADDRESS MAP 表并 reload，`MemStore.span_keys` 文档明示内核 "never derives a key"（`ffi_mem.rs:323-330`）。
- 实测门禁仍 `total=824 exempted=220 unexempted=604`（`C2h/logs/thin-shell-baseline.log`）；目标 32 条 = R1×11/R2×5/R3×16；无代码改动。

### 二、owner 裁决（2026-12-16）

| 项 | 裁决 |
|---|---|
| C2h 路径 | **允许 additive 新导出，做方案 A**：新导出把 blocks/subs/file_bytes 表句柄与地址图快照句柄绑定到 bm 的 mem store；内核加 File Bytes 行编组（BinaryCodedField int[]）、V3 子行按块读取、地址图 decode；**不改既有结构/既有导出签名、不 bump `GN_ABI_VERSION`**（append-only 惯例）；消减 FileBytes 16 + mapped 11 → **604→577**。工作树/产品仅 switch-on 路径。 |
| mapped 11 条 | 纳入本轮（同方案 A），注明 switch-on 下仅旧库/oracle 测试可达。 |
| 投影 5 条（`pushNativeProjectionKeys`） | **留在壳内、登记**；后续单独立「地址图 key 创建/持久化下沉」单元（A3），不并入 C2h。 |

### 三、落字位置

- 本条；`ls1/CONTRACT.md` §4.3 仍开行；`STAGE-INDEX.md`；`l2-slice-memory-design.md` §11.11；证据 `docs/programdb/evidence/rust-core/c2/C2h/CONTRACT.md`。

### 四、不动的东西

- 不改豁免表/门禁规则；不改既有结构/导出签名；不 bump ABI 版本（仅 additive 追加导出并更新头文件声明）；不翻开关默认；不推翻 DA176/DA186/DA187/DA188/DA189/DA190/DA191；投影 5 条本轮不消减。

## DA193 LS-1 C2h 实施验收：additive `gn_mem_bind_sources` 落地，604→577，投影 5 条留 A3（2026-12-17）

### 一、实施结果（lead 复核，证据 `docs/programdb/evidence/rust-core/c2/C2h/CONTRACT.md`）

- 新导出 `gn_mem_bind_sources(bm, subs_root, file_bytes_root, addr_blob, addr_blob_len, space_ids, space_ids_len, special_ids, special_ids_len)`；头文件仅追加声明，既有导出/结构体零改动，`GN_ABI_VERSION` 未 bump（`check-header-exports.ps1`：`declarations=307 exports=307 RESULT PASS`）；`NativeMemoryView.java` 未改。
- 绑定形态偏差（相对 DA192 文字）：不绑 Java 表句柄/地址图句柄，改为**表根 buffer id + AMAP v1 快照字节 + rank→spaceId 数组 + 7 个 specialId**。原因：native-mem 初始化默认不开 Java 表引擎（`NativeTableStorage.tryOpen` 需 `ghidra.db.nativeTable.enabled` 等），测试默认不启用 `NativeAddressMap`；根 id + 快照在 Java 表后端与原生表后端都可用。lead 复核接受，仍为纯追加 ABI。
- 内核（`native/ghidra-native/src/db/ffi_mem.rs`）：`MemStore.sources: Option<MemSources>`、`image_epoch`/`next_image_epoch`；`put_image` 提交镜像后若含 FileBytes 或 mapped 子块且已绑定源，自行派生 `file_bytes_chains`/`mapped`（读 V3 子表 schema `[3,0,3,3,2,3]` v3、File Bytes 表 `[4,3,3,5,5]` v0；按 `parent_id` 过滤；BinaryCodedField int[] 解码；AMAP decode；epoch 校验防回填已替换镜像）。unbound/表失效/行不可解时退回旧「无记录」语义（读原始链、FileBytes 写 -12、mapped resolve -20），不伪造。
- Java：`MemoryBlockDB.java` 删除 `pushNativeFileBytesChains`/`pushNativeMappedSubs` 两方法及两处调用；`pushNativeImage` 在 attach/reload 前调用 `NativeImageSources.bind(this, mgr)`；保留 `pushNativeProjectionKeys` 与 attach/reload 外壳。新增 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/NativeImageSources.java`、`Ghidra/Framework/DB/src/main/java/db/NativeMemBindings.java`（FFM 绑定，DLL/符号缺失返回 false）；访问器：`Table.getRootBufferIdForNative()`、`AddressMapDB.nativeSnapshotForMem()/nativeSpaceIdsForMem()/nativeSpecialIdsForMem()`、`MemoryMapDB.getMemoryMapAdapterForNativeSources()/getFileBytesAdapterForNativeSources()`、`MemoryMapDBAdapter.nativeSubBlockTableRoot()`、`FileBytesAdapter.getNativeTableRoot()`。
- 新增测试：`native/ghidra-native/tests/mem_c2h_derived_no_jvm.rs`（2 测：FileBytes 层链派生、mapped 记录派生；先钉 unbound 写 -12/解析 -20 再断言绑定后生效）。

### 二、lead 复核读数

- 门禁（脚本/豁免表未改）：`SUMMARY total=797 exempted=220 unexempted=577 files=5 registerEntries=10 staleEntries=0`；BY_RULE `R1=286 R2=87 R3=104 R4=44 R5=48 R7=228`；BY_FILE Oracle 33 / MemoryBlockDB 193 / MemoryMapDB 311 / AdapterV3 46 / NativeMemoryView 214；`RESULT FAIL`（C2 基线本为 FAIL；604→577，-27 = FileBytes 16 + mapped 11）。投影 5 条保留。
- Java XML 四元组（tests/failures/errors/skipped）：FileBytesWritePathTest 7/0/0/0、MemoryBlockNativeReadTest 14/0/0/0、MemoryMapStructureNativeTest 6/0/0/0、db.NativeMemoryViewTest 14/0/0/0、MemoryEventDispatchNativeTest 7/0/0/0、MappedBlockExplicitFailureTest 5/0/0/0、MemBlockDBTest 37/0/0/0（合计 90）。
- Cargo：`--lib` 641 passed/0 failed；`mem_c2h_derived_no_jvm` 2 passed；`cargo fmt --check` exit 0；header check PASS。

### 三、遗留 / 不动

- 投影 5 条留壳（A3 后续单独立项）；C2 未豁免余 577（其余桶待后续评审）；D6-a 登记终态；D5 事件归后续片。不改豁免表/门禁规则/开关默认；不推翻 DA176–DA192。风险：绑定仅在 `pushNativeImage` 刷新，表根变化而未 push 镜像时可能滞后（C2h CONTRACT §6）。

## DA194 LS-1 C10 实施：三个测试旁路降为包内可见，门禁新增 R8（2026-12-17）

### 一、决定

- `Table.setRebuildOracleForTests`、`MemoryMapDB.setMappedOracleForTests`、`MemoryMapDB.setStructureOracleForTests` 去掉 `public`，改为包内可见并注 `test-tree only`（C10）。产品 `src/main` 调用点为零；原先跨包的测试调用（`sarif.MemoryMapSarifTest`、`ghidra.app.plugin.core.memory.*`、`ghidra.program.database.map.*`）删掉这些调用（C8 起 mapped 创建不再需要测试位）。
- 新增测试 `db/RebuildOracleVisibilityTest`、`mem/MemoryOracleVisibilityTest`：`getDeclaredMethod` 存在且非 public/protected/private，`getMethod` 抛 `NoSuchMethodException`。
- 门禁新增 R8：`public static void set\w*Oracle|public void setStructureOracle` 命中即 FAIL，且**不参与豁免匹配**（`ExemptionId` 永不赋值）；`db.Table` 进入扫描集合的「R8-only」部分，防止钩子以 public 形态回潮。

### 二、残余风险（登记，不修）

- 反射 `setAccessible(true)` 仍可绕过包内可见性；本裁决只保证**源码级不可达**。

### 三、落字位置

- 本条；`design/t1-target-spec.md` §9.2.3；`tools/check-thin-shell.ps1`（R8 + `$R8OnlySources`）；`tools/thin-shell-exemptions.md`。

### 四、不动的东西

- 不改业务逻辑、不改 ABI、不改 `.gbf` 布局；不翻任何开关默认；不改既有测试断言语义（仅删去不再需要的测试位调用）。

## DA195 LS-1 C8 实施：mapped 子块创建恢复为产品路径（与上游逐字节对齐）（2026-12-17）

### 一、决定

- 删除 `MemoryMapDBAdapterV3.createBlock`/`createMappedBlock` 两处 `!MemoryMapDB.isMappedOracleForTests()` 守卫；`createBlock` 恢复上游的 `createBitMappedBlock`/`createByteMappedBlock` 委托，`createMappedBlock` 恢复 `updateAddressMapForAllAddresses(startAddress, length)`。两段与上游 `MemoryMapDBAdapterV3.java` 逐行比对（去注释后）一致。
- `mappedOracleForTests` 不再控制创建，只保留「强制 Java 读」含义（C7 后写 Java 路径已删，故写作语义随之收敛为读）。
- 行写保持 Java 原样：`createBlockRecord` → `createSubBlockRecord` → `memBlockTable.putRecord`；该行写登记为 A02（§9.2.1），终态 `gn_mem_struct_add_block`，后续单元 **C11**。
- 验证口径：`check-l1-mem-mapped-zero.ps1 -EvidenceJson <mapped 语料> -CrossCheck <对拍>` 正向默认跑法 PASS（`docs/programdb/evidence/rust-core/ls1/C5e/gate/mapped-gate-positive-c8.json`）。

### 二、镜像绑定复核

- `pushNativeImage` 在 `view.attach/reload`（即 `put_image`）之前调用 `NativeImageSources.bind(this, mgr)`（`MemoryBlockDB.java`），因此新建 mapped 块的首个镜像推送即是一次「创建后刷新」，无需额外 refresh。
- 内核在 `put_image` 提交镜像后自派生 mapped 记录（C2h/DA193），源地址无块时解析给 `-23`（mapped overflow），块缺失给 `-13`（unavailable）：`MappedBlockExplicitFailureTest` 按 -13/-23 断言且不计 served。

### 三、落字位置

- 本条；`design/t1-target-spec.md` §9.2.1（A02）/§9.2.3；`evidence/rust-core/ls1/C5e/gate/`；`MemoryMapDBAdapterV3.java`。

### 四、不动的东西

- 无 ABI 变更、无 `.gbf` 布局变更；不改其它创建/克隆路径的时序与拟合检查；不删除 `mappedOracleForTests`（C10 已降包内可见）。

## DA196 LS-1 C7 实施：产品默认原生，删除 switch-on Java 回退（2026-12-17）

### 一、决定

- 先补显式失败：`MemoryMapDB` 构造与 `init` 末尾 `requireNativeMemRuntime()`；`manager==0 || view==null` 抛 `UnsupportedOperationException("T1: native memory runtime unavailable ...")`。
- 再删回退：`getBlockDB` 删除 `USE_JAVA`/Java 二分查找（`resolveBlockNative` 只给 HIT/MISS/INCONSISTENT，索引缺失抛 `IllegalStateException`）；`MemoryMapDB.getBytes/setBytes` 删除 `isMappedOracleForTests` 与 setup-only 回退，参数窗口错误改在 proxy 内用同型 NPE/`IndexOutOfBoundsException` 检查；`MemoryBlockDB.readNative` 的 push 失败改抛；`canRouteToNative` 删除「无链窗计 `getFileBytesSkipped` 后留 Java」分支，改显式 `IllegalStateException`。
- 结构：`tryNativeStructure` → `runStructure(op)`（void，成功返回/失败抛），`MemoryBlockDB` 五个结构入口同步为 void；`MemoryMapDB.structureOracle`/`requireStructureOracle`/`setStructureOracleForTests`/`StructureOracle` 删除。
- Java 语义迁测试树：`JavaMemBlockStructureOracle` 移到 `src/test/java/ghidra/program/database/mem/`；`getBytesJava`/`setBytesJava`/`putByteJava`/`putBytesJava` 迁入测试树 `JavaMemoryWalk`。
- 开关退休：删除 `sampleNativeMemSwitch`、`nativeMemSwitchText/On`、`nativeMemEnabled` 实例字段；常量名 `NATIVE_MEM_PROPERTY` 保留，显式 `false` 构造期抛 `UnsupportedOperationException("T1: compatibility mode removed ...")`。
- 豁免：删除 C2-01/02/03/04/05/10，`staleEntries=0`；其余未豁免命中进入 C9 棘轮基线。

### 二、证据

- 产品源码 `getBytesJava|setBytesJava|tryNativeStructure|getBlockDBNative|putByteJava|putBytesJava|nativeMemEnabled|JavaMemBlockStructureOracle` = 0（`-Mode ScopeA` 的 `unexempted_A=0`）。
- `getMemFallbackWarnings()` 与 `getFileBytesSkipped()` 不再有自增点（恒 0），两者保留为证据采样接口。

### 三、未决 / 遗留

- 建块行写仍由 Java（A02，§9.2.1，后续 C11）。
- 本沙箱无 JDK/Gradle 发行版可达条件，Java 测试未在此环境执行；`cargo test` 因缺 `cc` 链接器无法运行（见交接报告「未覆盖项」）。

## DA197 LS-1 C9 实施：双层门禁 + CI（2026-12-17）

### 一、决定

- 扫描集合目录级：`mem/**/*.java`（23 个）+ 3 个 DB 桥类（`NativeMemoryView`、`NativeMemBindings`、`NativeEventDispatcher`）+ `db.Table`（仅 R8/Scope-A）；未分类新文件直接 FAIL（`ROLE` 命中不可豁免）。
- 角色：proxy / marshalling / value / evidence / l0-guard。marshalling 放行 R1/R2/R5（GN_* 错误码、wire 偏移、纯编组循环、句柄代际字段）；value 放行 `equals/hashCode/compare` 分支与其字段。
- 双层：Scope-A 符号白名单恒 0（`getBytesJava`、`setBytesJava`、`tryNativeStructure`、`getBlockDBNative`、`putByteJava`、`putBytesJava`、`nativeMemEnabled`、`requireStructureOracle`、`JavaMemBlockStructureOracle`）；Scope-B 棘轮 `-Mode Ratchet -Baseline docs/programdb/tools/thin-shell-baseline.json`（新键/同键增长/条目失效均 FAIL）。
- 新增 `docs/programdb/tools/thin-shell-baseline.json`（517 键 / 842 命中，含 `terminal` 与 `releaseCondition`）；`thin-shell-exemptions.md` 只留 C2-06..09。
- 新增 `.github/workflows/thin-shell-gate.yml`：`cargo fmt --check` → `cargo test --offline --lib` → `check-header-exports.ps1` → `check-thin-shell.ps1 -Mode ScopeA` → `-Mode Ratchet` → C10 R8 grep；文件头注明需设为 required check。
- 跨平台路径：`Join-Path '..\..\..'` 与默认扫描路径改正斜杠，避免 Linux 下扫描集合为空导致假 PASS（现以「扫描集合为空即 `throw`」兜底）。

### 二、实测

- `ScopeA`：`unexempted_A=0`，exit 0。
- `Ratchet`：`new=0 grown=0 stale=0 unexempted=842 baseline=517`，exit 0。
- 合成用例：临时插入语义 `if` → `new=1`、exit 1；删除后 exit 0；新增未分类 `ZzProbe.java` → `[ROLE]` + exit 1。

### 三、不动的东西

- 不改 R1–R7 的判定规则与 `t1-target-spec.md` §4.5 口径；不改业务代码；基线只能收缩（棘轮）。

## DA-待定-m5 M5 登记：C9 门禁收口（2026-12-17）

> 分支内编号（按「新增条目规则」：master 发号，分支用 `DA-待定-<片>`；合入时统一发号）。本条登记 `M5` 这个编号本身，不新造其他编号。

### 一、背景

C9 双层门禁在 DA197 已落地脚本与 CI 文件，但三件事未收口：① 角色表只认 M2/M3/M4 之前的文件，`mem/**` 新增的 9 个 Base/Wire/Handle 会判 `unclassified` 硬失败；② 棘轮基线生成于 Mode B 切换之前，`new=257 / stale=213`；③ CI 不跑生成物重跑 diff，也不跑 Java mem 回归。owner 裁定 `M5 = C9 门禁收口`，并按现有编号规则登记。

### 二、决定

- **定义**：`M5` = C9 门禁收口（Mode B 迁移里程碑，见 `STAGE-INDEX.md` §2；**不与 `LS-1-M1/M2/M3` 片内阶段互替**）。范围＝角色表与棘轮基线、proxygen `--check`（`t1-target-spec.md` §4.6 第 3 条「重跑生成器 diff 为空」）、`thin-shell-gate.yml` 的 required 与 Java mem 回归。
- **入口**：C1–C10 已落地（DA194–DA197）；`check-thin-shell.ps1` / `thin-shell-baseline.json` / `thin-shell-gate.yml` 在库；M2–M4 的 Mode B 产品切换完成。
- **出口**：Scope-A=0；Scope-B `new=0 grown=0 stale=0`（`-RefreshBaseline` 重生成后）；`unclassified=0`；合成红绿各一组 exit 1 → 0；proxygen `--check` 两次一致且 `--verify-classes` `drift=0`；Java mem 21 类 147/0；`thin-shell-gate` 与 `mem-regression` 设为 required。
- **与 C11 的关系**：M5 只收口门禁，**不替代 C11**；A02 建块行写（终态 `gn_mem_struct_add_block`，§9.2.1 登记）仍归 C11，本里程碑不改其登记、范围与终态。

### 三、实施

1. `check-thin-shell.ps1` 角色表补 9 个文件：三个 `*Base`＝`l0-guard`（承接原壳语义体），三个 `*Wire`/三个 `*Handle`＝`marshalling`（只转交/句柄记账）。
2. 新增 `-RefreshBaseline`（含 `-BaselineOwner`/`-BaselineReason`）：仅 `-Mode Ratchet` 可用；存在 Scope-A 命中、未分类文件或 R8 时拒绝重生成；旧条目按 `file|owner|rule` 保留 `terminal`/`releaseCondition`。
3. 用 `-RefreshBaseline` 重生成基线：517 → **561** 键，`note` 记录 owner 与增量原因。
4. `.github/workflows/thin-shell-gate.yml`：`thin-shell-gate` 增加 JDK 25 + 编译 + proxygen `--check`；新增 `mem-regression` job（构建 Rust 内核 → LS-1 harness 路径 → `:SoftwareModeling:test` → 断言 147/0/0/0）。

### 四、证据（实跑）

- 改动前：ScopeA exit 1（`unclassified=9`）；Ratchet exit 1（`new=257 grown=0 stale=213`，baseline 517）。
- 改动后：ScopeA exit 0；Ratchet exit 0（`new=0 grown=0 stale=0`，baseline 561，`unclassified=0`，`r8=0`，`files=36`）。
- 合成：未分类文件 exit 1 → 删除 exit 0；语义分支 exit 1（`[new] MemoryMapDBAdapterV3Base.java|syntheticProbe|R1`）→ 还原 exit 0。
- proxygen：`--check` ×2 均 `determinism=identical drift=0`；`--verify-classes` `entries=26 members=524 drift=0`。
- 详细命令与输出：`docs/programdb/evidence/rust-core/m5/CONTRACT.md`。

### 五、未决

- GitHub 分支保护的 required 勾选与 CI 实跑：仓内无法设置，需在 Settings → Branches → protection rules 勾选 `thin-shell-gate` 与 `mem-regression`。
- `mem-regression` 首次上线需观察网络依赖（`fetchDependencies`）与耗时；`cargo build --release` 失败即红，不用 assume 跳过兜底。

---

## DA198 `DA194` 重号处置：保留 C10=DA194，T3 路线改号 DA198（2026-12-17）

### 一、决定

- `DA194` 已被 LS-1 C10 实施占用并在 `decision-log.md:178`、本条分片 DA194 条、契约 §10.6 不变量 7 登记；T3 路线（现在 D、解冻 C、否决 A）改用 **DA198**。
- T3 设计文档（`design/t1-s1-generative-proxy-design.md`、`design/t1-s1-proxy-predev-ruling.md`）中的 `DA194` 全部改为 `DA198`，并在首次出现处注「原 DA194 因与 C10 重号改号，引用不变」。
- `rust-core-boundary-contract.md` 的 T3 注记若仍有 `DA194` 同步改 `DA198`；master 该注已不在，无需改。
- `tools/proxygen/verify/AbiVerifier.java:9/28` 的注释仍写 `DA194`；该文件是工具源码，本轮只改 docs，**不改**，登记为注释口径残余（解除条件=下次 proxygen 变更同步）。

### 二、证据

- 重号事实：master `decision-log.md:178`（C10）与工作区分支 `decision-log-da153-slices.md:587`、T3 设计文档多行（T3）。
- 保留 C10 的理由：权威索引、契约 §10.6、target-spec §9.2.3、STAGE-INDEX 均已按 `DA194=C10` 落字；改 C10 会牵动四处已生效引用。

### 三、未决

- `AbiVerifier.java` 注释与门禁脚本无关，但属工具源码；本轮不动，列入残余表。

---

## DA199 LS-1 多字节读/搜索迁 Rust：复用 `gn_mem_get_bytes_at` + 新增 append-only 搜索游标/多字节导出（2026-12-17）

### 一、决定

- `MemoryMapDBBase` 的 `findBytes`（两个重载）、`match`、`getShorts/getInts/getLongs`（含显式端序重载）**迁 Rust**，不登记「终态留 Java」。C2 A 桶 33 条（`findBytes` 12、`match` 9、多字节 12）。
- 复用 `gn_mem_get_bytes_at` 取字节；新增 append-only 导出 `gn_mem_search_open/step/close`（预算步进、`out_skipped` 供 `TaskMonitor` 进度、游标绑定线程）与 `gn_mem_get_multibyte`（宽度 2/4/8、`big_endian` 由壳传入、内核组装、短读不补零）。按 DA192 先例只追加、不改既有结构/签名、不 bump `GN_ABI_VERSION`。
- 端序语义：内核不持有语言状态；壳按重载传 `big_endian`（默认 `defaultEndian`，显式重载传 `isBigEndian`）；小端低字节在前、大端高字节在前；符号扩展仍由 Java 拆箱。
- **硬阻断 H1**：`t1-target-spec.md` §4.5 禁止 proxy 体循环，而搜索取消需在步进边界检查 `TaskMonitor`。裁定：C9 角色表新增 `cursor-driver`（仅允许 `step`+`monitor` 的单层预算循环，禁语义分支/`db.*`/常量）。因本轮不改门禁脚本，该角色修订列为 DA199 落地前置；不解决则新代码被 R2 判红。
- 本轮**只裁不做**：未实现、未改产品代码；登记修复单元 `MEM-SEARCH-1`（owner=LS-1 C2 A 桶 + native mem FFI，终态=Rust，解除=导出落地 + Java 体=0 + 对拍/门禁通过）。

### 二、证据

- `mem/MemoryMapDBBase.java:1731/1778/1864/2122/2189`；`mem/MemoryMapDBWire.java:83/167/195/239`；`include/ghidra_native_db.h:2200` `gn_mem_get_bytes_at`。
- 债务计数：`evidence/rust-core/c2/C2-debt/CONTRACT.md` §3.1。
- 完整方案、测试与残余风险：`design/t1-ls1-closeout-spec.md` §9.1；契约 §10.6 第 10 条。

### 三、未决

- `cursor-driver` 角色需 C9 脚本/基线修订（owner 签字），本轮未改。
- `pattern_len` 上限、大语料搜索性能、取消粒度未测。

---

## DA200 LS-1 线程模型写死：同步调用方 Java 线程、无 Rust worker、FFM 无 JNI（2026-12-17）

### 一、决定

1. 所有 `gn_*` 同步运行在**调用方 Java 线程**，downcall 返回即完成；**T1 不引入 Rust worker/线程池/异步队列**。
2. **无 JNI attach/detach**：本工程用 FFM downcall（`NativeBufferMgrBackend.java` 的 `Linker`/`SymbolLookup`），全仓无 `AttachCurrentThread`；`gn_last_error` 为 Rust `thread_local!`，返回值与错误须同线程读取。
3. native handle 非线程安全；同一 `DBHandle`/manager/view 同一时刻只允许一个线程使用，跨线程共享由 Java 锁串行化（`DBHandle` synchronized）；L0 per-handle `Arc<Mutex<_>>` 只保证排队不损坏（DA35）。
4. 锁序 Java→native 单向；T1 无 Rust→Java 回调；事件由 `dispatchNativeEvents` 轮询；`TaskMonitor` 只在壳驱动批/步边界检查。
5. 事务单活、同线程重入；搜索游标与 `close/free` 绑定线程，不得在 cleaner/finalizer 线程调用 native。
6. native panic 必须在 FFI 边界 catch 成错误码，不跨语言 unwind。

### 二、证据

- `db/buffers/NativeBufferMgrBackend.java:26-35/59/183-197`；`native/ghidra-native/src/lib.rs:75`；`db/DBHandle.java:480/507`；`btree/cursor.rs:6-7`；DA35。
- 原 `t1-target-spec.md` §9.2 第 7 项（JNI 表述）与实现（FFM）不符，本条据实写死。

### 三、未决

- T2 若引入 Rust 线程/内嵌 JVM，须另立线程模型；本条只覆盖 T1。
- 虚拟线程用于 DB 事务会因 FFM pinning 退化，调用点需禁用（登记，不在本轮改代码）。

---

## DA201 `DBIndexedTableTest` 22/24 定性：Binary indexed key `0x35` 不支持，登记 DBK-1（2026-12-17）

### 一、决定

- 22/24 失败统一为 `gn_table_open failed: error -4: unsupported key type`；`-4=GN_E_ILLEGAL_ARG`，抛出点 `native/ghidra-native/src/db/btree/fieldkey.rs:93-121` `key_shape`。
- **具体键类型**：`IndexField` 键字节 = `(primary<<4)|indexed`；测试主键 `LongField=3`，`ALL_TYPES`/`SINGLE_BINARY` 索引 `BinaryField=5` ⇒ **`0x35`（53）**。`key_shape` 接受 `STRING(4)` 与 `{0,1,2,3,6,7}`，不接受 `BINARY_OBJ(5)`。
- **失败面**：使用 `DBTestUtils.ALL_TYPES` 与 `SINGLE_BINARY` 的 22 例（迭代器、findRecords、update/delete、consistency）；D8 前后失败集合逐例一致，D8 零新增失败。
- **裁定**：登记修复单元 **DBK-1**（owner=native field-key；终态=`key_shape` 返回 `Var{pk_len:Some(8)}` 且 Var-key family 支持二进制键；解除=`DBIndexedTableTest` 24/24 绿 + 新红绿用例）。**不声称已修、不阻断 LS-1**（LS-1 内存三表为长键）。

### 二、证据

- `evidence/rust-core/ls1/d8/CONTRACT.md` §3/§5；`post-d8-dbindexedtable-failing-cases.txt`（22 例名单）；`baseline-dbindexedtabletest-quadruple.txt`（tests=24 failures=22）。
- `db/Field.java:93/559-567`；`db/IndexField.java:270-280`；`fieldkey.rs:75-121`。

### 三、未决

- 两例通过原因（`testEmptyLongKeyIterator`/`testRecordIteratorExtents`）未逐例核对，标「无法确认」。
- BinaryField 的 null/空值/长度前缀与 Var-key 二进制比较边界需在 DBK-1 内先红后绿。

---

## DA202 LS-1 C2 剩余 577 与 owner 6 项处置：接受为登记债务（2026-12-17）

### 一、决定

- **读数**：C2h 后 `total=797 exempted=220 unexempted=577`（DA193）。**无法确认**：未重新分桶，577 的 A/B/C 构成未复核；604 的 A280/B299/C25 仅作历史对照。
- **owner 6 项处置**（详见收口单 §9.4）：①NativeMemoryView 214→工具规则修订（`marshalling-tool` 允许集）；②壳内 B 85→随宿主消减；③开关/测试注入 25→C7 后重基线，阻断「零债务」声明；④`findBytes/match/多字节`新导出→批准（DA199）；⑤AdapterV3 schema 常量 21+字段 7→归 C11/A02；⑥stale 清理→流程项，owner 签字。
- **真正的阻断项**：#4 的 ABI 授权（已由 DA199 解除）；#1/#3 门禁口径未校准（阻断「零债务」可信度）；A 桶剩余语义必须登记到 C2i–C2m（结构/建块、查询与字节序、读路由、写侧余项、开关终态）或 C11/A3，**无登记项才是阻断**。
- **收口判定**：`LS-1` 可作为**片收口**关闭；不得宣称「T1 内存域语义已全部在 Rust」。若 owner 要求语义一次性到位，则 LS-1 保持开放至 DA199、DBK-1、C2i–C2m 完成。

### 二、证据

- `evidence/rust-core/c2/C2-debt/CONTRACT.md` §2/§7；`evidence/rust-core/ls1/CONTRACT.md` §4.3（DA193）；`design/t1-ls1-closeout-spec.md` §9.4/§10。
- master 静态核验：C7 开关退休、C8 守卫删除、C9 资产/基线在库、D2/C4 与 A11/C5 导出在库（收口单 §3.1）。

### 三、未决

- C7 后 C2 重分桶、M5 GitHub required 勾选、门禁实跑（本沙箱无 `pwsh`/JDK25/Gradle）均未执行/无法确认。

---

## DA203 C11/A02 建块行写：行/子块归内核，`Address Map` base 行创建留壳（2026-12-18，重建版）

> **重建说明**：本条目在沙箱回滚后按对话记录重建（见 DA205 §四）。语义与 2026-12-18 首版一致。

### 一、决定

- **不改** `gn_mem_struct_add_block` 的签名，**不新增** `space_name` 参数；ABI 头 append-only、`GN_ABI_VERSION` 不 bump。
- **归内核**：`Memory Blocks` 行与 `Sub Memory Blocks` 行由 `gn_mem_struct_add_block` 创建（sub 的 `parent_id` 重写为最终块键、键分配、事件 11、地址集投影、失败回滚）。
- **留壳**：`Address Map` 的 **base 行创建**仍由壳侧 `updateAddressMapForAllAddresses`（`MemoryMapDBAdapterV3Base`）在调用内核**之前**完成；内核只校验 base 已存在，缺 base 显式 `-4`，**不新写 base 行**。
- **理由**：base 行体需要 `Space Name`（`AddressMapAdapterV1.SCHEMA`），内核 `addr_map` 快照只给 rank/type/offset；且地址键→记录键算术按 DA123 / 清单第 9 项仍归 Java。
- **性质**：登记残项，不阻塞 LS-2；解除条件＝地址键创建/持久化整体下沉（A3）。

### 二、追加残项：`createBlockBody` 的 adopt-existing-sub-row 语义留 Java

- 决定：`createBlockBody` 中「把**已存在**的 sub 行改 `parent_id`/`start_offset`、键不变」的 adopt 语义继续留 Java，不切内核。
- 理由：冻结导出只写**全新** sub 行（遇已存在 sub key 直接拒绝），无法表达同键原地改父；为它扩参会把拆块时的 sub 行迁移决策倒灌进 ABI，且该路径不产生新块。
- 影响：被拆分块的原有 sub 行仍由 Java `table.putRecord` 更新；内核路径只覆盖新建块；拆块不发 `BLOCK_ADDED`，事件面不受影响。
- 性质：登记残项，不阻塞 LS-2；解除条件＝内核提供 sub 行同键改父/改偏移的更新导出（或拆块路径整体下沉）。

### 三、证据

- 内核实现：`native/ghidra-native/src/db/mem_struct.rs`；头声明 `include/ghidra_native_db.h` 尾部。
- 拒绝路径用例：`tests/c11_add_block_no_jvm.rs::c11_add_block_refuses_a_range_that_needs_a_new_base`。
- 契约/清单：`inventory/2026-12-14-ls2-listing.md` 第 9 项；`design/t1-target-spec.md` §9.2.1 A02。

### 四、未决

- 壳侧 base 行创建与内核行写不在同一事务边界，仅由调用顺序约束（先 base、后内核）。
- base 行体逐字节对拍未做，仅有形状与键范围断言。

---

## DA204 LS-2b 三缺陷登记：文本差分起点、历史删除键型、历史全量键型存疑（2026-12-18，重建版）

### 一、决定

W3 单测发现的三处产品缺陷**只登记、本轮不修**，全部归 `LS-2b`（`Comment History`），**不阻塞 LS-2**。

| # | 位置 | 缺陷 | 影响 | 解除条件 |
|---|---|---|---|---|
| 1 | `code/StringDiffUtils.java:174-179` | `createDelete` 循环里 `start = line.start;` 每轮覆盖，多行删除用**末行**起点而非首行 | 删除组首行文本被保留/重复；CRLF→LF 归一同样多一行 | 起点取首个被删行；`StringDiffTest#testRoundTrip_MultiLineReorder`/`#testRoundTrip_CrlfToLf` 由 `@Ignore` 转绿 |
| 2 | `code/CommentHistoryAdapterV0.java:95-97` | `deleteRecords` 走 `AddressRecordDeleter` 的**主键**区间删除，而本表主键是行号、地址在 0 列（+索引） | 清代码单元删不掉历史，可能误删范围外行 | 改按地址索引列删除；`CommentHistoryAdapterTest#testDeleteRecordsByAddressRange` 转绿 |
| 3 | `code/CommentHistoryAdapterV0.java:86` | `getAllRecords` 用 `AddressKeyRecordIterator` 遍历行号主键表，键型不匹配；升级路径依赖它 | 行为取决于 `AddressMapDB.getKeyRanges` 首段是否从 0 开始，未能实测 | native 运行时下取证后改键型；`CommentHistoryAdapterTest#testGetAllRecordsReturnsRows` 转绿 |

- **测试口径**：W3 单测 `70/0/0/18`，18 skip 全部为 `Assume` 跳过（沙箱无 native runtime），非失败、非覆盖通过。

### 二、证据

- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/code/StringDiffTest.java`（2 个 `@Ignore`）、`CommentHistoryAdapterTest.java`（2 个 `@Ignore` + 7 个 `Assume`）。

### 三、未决

- 缺陷 2/3 的真实影响面无证据（需 native 运行时或真库 oracle）。

---

## DA205 LS-2 code 表范围收口 + 沙箱回滚与重建（2026-12-18）

### 一、决定

- **LS-2 的 code 表范围判定完成**：`Comments` / `Comment History` / `Instructions` / `Protos` / `Data` 五表 + 历史表的行编解码、迭代/归并导出、事件事实面均已落地并有证据；本片不再扩表。
- 全量 `:DB:test` 仍有 **46 条既有失败**，**登记为残项，不阻塞 LS-2，本轮不修**：

| 失败类 | 条数 | 归属 |
|---|---|---|
| `DBFixedKeyIndexedTableTest` | 22 | 表引擎（固定键索引） |
| `DBIndexedTableTest` | 22 | 表引擎（索引键，含 DBK 后续 lane） |
| `DBFixedKeySparseIndexedTableTest` | 1 | 表引擎（稀疏索引） |
| `NativeCodeRowCodecTest` | 1 | code 行编解码与 oracle 口径 |

- **口径**：与重建起点快照 `827c7dcc` 逐行名单一致（0 added / 0 removed）；基线 619/46/0/19 → 收口分支 626/46/0/19，新增 7 例全部通过。
- **名单落盘**：`evidence/rust-core/m5/db-full/failures-baseline-827c7dcc.txt`、`failures-r2-final.txt`、`comparison.txt`。
- **归属**：表引擎 / DBK 后续 lane；不属 `LS-2` 交付面，故不阻塞。

### 二、证据

- 全量 `:DB:test`（真 native `.so`）：基线 619/46/0/19（50 suites），收口分支 626/46/0/19（51 suites），失败名单逐行 diff 为空。
- 同批门禁：`cargo test` 971/0/0/0；mem 22 suites 151/0/0/0；DB 定向 78/0/0/0；header 308=308 PASS；proxygen `drift=0`；棘轮刷新后 `new=0 grown=0 stale=0 unexempted=927 baseline=572` PASS。

### 三、未决

- 46 条失败**未逐条归类到具体缺口**（仅按测试类归组）；DBK 后续 lane 需先做「失败形态 → 缺口」映射再开修。
- `NativeCodeRowCodecTest` 的 1 条可能压在 code 表口径上；若最终判为 LS-2 范围，需回滚本收口结论。

### 四、沙箱回滚与重建事实（必须留痕）

- **事实**：2026-12-18 收口过程中，任务沙箱被重置并重新 clone 仓库；回滚点＝`refs/heads/trae/agent-e7ccc44e5f97a0b8` 的 squash 快照 `827c7dcc`。此前本地产生的 `f07b9a52` 及其之前 12 个提交、8 个 worktree、`/tmp` 证据链、以及已安装工具链（GCC/JDK/Gradle/pwsh/native `.so`）全部丢失。
- **残留搜索**：`/trae/shared`、`/workspace`、`/tmp`、`git stash`、`refs`、worktree 目录均无 `f07b9a52` 或丢失提交的 patch/bundle；`.git` 仅 2 个 root commit、无 dangling 对象。故只能按对话记录重建。
- **重建分支**：`ls2/closeout-r2`（从 `827c7dcc` 建，不覆盖远端 `trae/…`，未 force）。重建提交：DA203/DA204 台账、`recordCount` 采纳 + 镜像夹 0 + 7 例、C11 建块行写切内核、E0 drain 空 poll 修复 + 生产形状 5/5 回归 + drain 上限、门禁与证据。
- **历史形状损失**：快照 `827c7dcc` 本身是 squash root，且**已包含** W2 的 `FieldkeyTxn::abort` 修复与 0x35 键序代码（`engine.rs:1168-1193`、`tests/binary_indexed_key_ffi.rs`）。因此“把 W2 拆成 abort 独立提交 + 键序提交”在不制造回退-重放假提交、或不重写已发布 ref 的前提下**无法重建**；按“不硬凑”原则不做人工回退提交。语义与用例在快照中保留，此处登记为**历史形状损失**。
- **影响**：重建版本与原版本不保证逐字节一致；语义、断言与门禁口径保持一致（重建后四元组见 §二）。
