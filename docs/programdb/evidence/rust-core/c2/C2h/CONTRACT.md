# T1 LS-1 C2h：镜像编组下沉内核 —— 实施记录（DA192）

日期：2026-12-17
仓库：`D:\prog\github\ghidra`，基线 commit `7463f95442`（工作树含其它子代理未提交改动）
范围：DA191 先判「无数据通道、不实施」；owner 随后给出 DA192，允许**追加式新导出**（不改既有导出/结构体、
不 bump ABI），并把投影键 5 处留在 Java 壳。本轮按 DA192 实施：内核在镜像提交时从 V3 行、FileBytes 行和
地址图快照自行派生 FileBytes 层链与 mapped 子块记录，Java 壳不再 push 这两组镜像数据。

## 1. 结果摘要

| 项 | 结果 |
| --- | --- |
| 裁决 | DA192：允许追加新导出；`pushNativeProjectionKeys`（5 处）留在壳，登记为后续 A3 |
| 新导出 | `gn_mem_bind_sources`，仅在头文件追加声明；既有导出签名与结构体零改动，无 ABI bump |
| 内核 | `put_image` 提交镜像时按已绑定源自行派生两类镜像；unbound 时全部旧行为（含 `-12`/`-20`）不变 |
| Java | 删除 `pushNativeFileBytesChains`、`pushNativeMappedSubs` 及两处调用；保留投影与 attach/reload 外壳 |
| 门禁 | unexempted `604 → 577`（-27：FileBytes 16 + mapped 11）；total `824 → 797`；投影 5 按 DA192 保留 |
| Java 测试 | 7 个类共 90 个测试，全部 `0 failures / 0 errors / 0 skipped` |
| Cargo | `--lib` 641 passed；7 个相关集成二进制共 69 passed；`fmt --check` 与头文件/导出对账均通过 |
| 日志 | `logs/thin-shell-baseline.log`、`thin-shell-after-c2h.log`、`header-exports-c2h.log`、`cargo-c2h-final.log`、`cargo-integration-c2h.log`、`gradle-softwaremodeling-c2h.log`、`gradle-db-c2h.log` |

## 2. 目的与实现形态

DA191 的原调查见附录 A（当时证明 Java 侧 FileBytes 层链、mapped source/scheme 无法经既有 ABI 进入内核）。
DA192 允许的新导出解决该缺口，但实现形态有一个需要 owner 知晓的选择：

- **不绑 Java 表句柄，而是绑表根 buffer id 与地址图快照字节。** 原因是 native-mem 初始化脚本默认关闭
  Java table engine（`NativeTableStorage.tryOpen` 需要 `ghidra.db.nativeTable.enabled` 等三个开关），
  而 `FileBytesWritePathTest` 等测试仍在 Java table 后端下运行；绑根 id 后，内核用自己已有的表引擎打开
  同一根 buffer，Java 表后端与原生表后端两条路径都能读到行。地址图同理：测试默认不启用
  `NativeAddressMap`（`nativeHandle` 为 null），因此 Java 侧提供一份 AMAP v1 快照字节，内核解析成自己的
  `address_map::Store`，不依赖 Java 的地址图句柄生命周期。
- 该形态仍是**纯追加 ABI**：没有改任何既有导出/结构体，也没有新增 Java `NativeMemoryView` 既有签名；
  仅新增一个导出和若干未扫描 Java 访问器。

## 3. 改点

### 3.1 内核（`native/ghidra-native/src/db/ffi_mem.rs`）

- 新增 `MemSources { subs_root, file_bytes_root, address_map: Option<Store>, space_ids, special_ids }`
  与 `MemStore.sources`；新增 `image_epoch`/`next_image_epoch` 供提交后派生回填时校验镜像未被替换。
- 新增导出 `gn_mem_bind_sources(bm, subs_root, file_bytes_root, addr_blob, addr_blob_len, space_ids,
  space_ids_len, special_ids, special_ids_len)`（L1059）。根允许 -1；地址快照长度 0 表示不绑定地址图；
  7 个 special id 顺序为 VARIABLE/REGISTER/STACK/EXTERNAL/HASH/NO_ADDRESS/EXT_FROM（-1 表示无此空间）。
- `put_image`（L1126）在镜像提交后，若该镜像含 FileBytes 或 mapped 子块且已绑定源，则：
  - 读取 V3 子表，按 `parent_id` 过滤并保持 Java 行顺序；FileBytes 子块 kind=4 的 `data1` 是 FileBytes id；
  - 读 FileBytes v0 表，解码三字符串/两 long/两个 `BinaryCodedField(int[])`，按「子块首次出现顺序 ×
    命中 original 的层号升序」生成 `GnMemFileBytesChain`（`layer` 为记录序号，`layer_size` 取链长）；
  - mapped 子块 kind=0/1：`data1` 为 byte scheme（bit 固定 0），`data2` 经 AMAP 快照解码并结合
    rank→space id 映射出 `source_base/source_space_id`；`sub_index` 取行序号，bit 的 `length_bits` 取子块长度；
  - 派生结果按镜像 epoch 校验后写入 `file_bytes_chains`/`mapped`；若源未绑定/表读取失败/行不可解，
    不使 attach 失败（与旧 Java push 的尽力语义一致），旧拒绝语义不变。
- `gn_mem_set_file_bytes_chains` 复用内核校验逻辑（内部 `set_file_bytes_chains_at` + epoch 参数，
  L4927），既有导出行为保持；`mem_mapped::validate_record` 改为 `pub(crate)` 供派生复用。
- `ffi_table::parse_schema` 改为 `pub(crate)`：内核按 Java 字段 schema 推断变长/定长行布局，打开 V3 子表
  （key=long，schema `[3,0,3,3,2,3]`，version 3）与 FileBytes 表（`[4,3,3,5,5]`，version 0）。

### 3.2 Java 壳

- `MemoryBlockDB.java`：删除 `pushNativeFileBytesChains`、`pushNativeMappedSubs` 两个方法及 `pushNativeImage`
  中的两处调用；保留 `pushNativeProjectionKeys` 与 attach/reload 外壳。在 attach/reload 之前调用
  `NativeImageSources.bind(this, mgr)`，把表根与地址图快照绑定到该 manager（仅在 switch-on 且 manager 有效时）。
- 新增未扫描助手 `ghidra.program.database.mem.NativeImageSources`（mem 包）与
  `db.NativeMemBindings`（db 包）：前者收集包内表根/地址图快照，后者通过既有 `NativeDll` 动态绑定新导出；
  DLL/符号缺失时返回 false，不抛异常。
- 未扫描访问器：`Table.getRootBufferIdForNative()`、`AddressMapDB.nativeSnapshotForMem()/
  nativeSpaceIdsForMem()/nativeSpecialIdsForMem()`、`MemoryMapDB.getAdapterForNative()/
  getFileBytesAdapterForNative()`、`MemoryMapDBAdapter.nativeSubBlockTableRoot()`、
  `FileBytesAdapter.getNativeTableRoot()/FileBytesAdapterV0.getNativeTableRoot()`。
- `NativeMemoryView.java` 本身未改，既有导出签名/结构体未改。

## 4. 红 → 绿

- 改造前用 DA191 调查确认缺口：内核拿不到 FileBytes 层链与 mapped 源；本轮新增集成测试
  `native/ghidra-native/tests/mem_c2h_derived_no_jvm.rs`（2 个）以新导出为入口，改前该导出不存在，若运行
  会因符号缺失而编译/链接失败（结构性红灯；本轮未单独留存改前运行日志）。实现后两测试通过，且先断言未绑定时
  FileBytes 写仍 `-12`、mapped resolve 仍 `-20`，再断言绑定后内核自行派生（写落 layered 链、mapped 地址
  解析正确）。
- 联调期实际红灯：首次 Java 联调 `MemoryMapStructureNativeTest` 有 5 个失败，内核按定长打开可变长表导致
  读取 V3 行报 `-101 invalid leaf root or record length`；改为按字段 schema 推断 `fixed_length` 后同批转绿
  （最终 6/0/0/0）。临时调试日志已清理，最终日志见 `logs/gradle-softwaremodeling-c2h.log`。
- 新增测试的结构性红证据还由未绑定断言固定：内核绑定入口一旦失效，两测试分别在 `has_file_bytes_chains`
  与 `gn_mem_mapped_resolve` 处失败。

## 5. 验证读数

- 门禁（脚本未改、豁免表未改）：`total=797 exempted=220 unexempted=577 files=5 registerEntries=10
  staleEntries=0`；BY_RULE `R1=286 R2=87 R3=104 R4=44 R5=48 R7=228`；BY_FILE `Oracle=33
  MemoryBlockDB=193 MemoryMapDB=311 AdapterV3=46 NativeMemoryView=214`；RESULT FAIL（预期：豁免表尚未由
  lead 更新，基线也为 FAIL）。相对基线 604 减少 27。
- Java XML 四元组（tests/failures/errors/skipped）：
  - `FileBytesWritePathTest` 7/0/0/0
  - `MemoryBlockNativeReadTest` 14/0/0/0
  - `MemoryMapStructureNativeTest` 6/0/0/0
  - `db.NativeMemoryViewTest` 14/0/0/0（DB 模块）
  - `MemoryEventDispatchNativeTest` 7/0/0/0
  - `MappedBlockExplicitFailureTest` 5/0/0/0
  - `MemBlockDBTest` 37/0/0/0
- Cargo：`test --offline --lib` 641 passed/0 failed/0 ignored；集成
  `mem_c2h_derived_no_jvm` 2、`mem_file_bytes_layered_no_jvm` 11、`mem_file_bytes_live_no_jvm` 9、
  `mem_mapped_no_jvm` 24、`mem_mapped_read_write_no_jvm` 17、`mem_row_codec_no_jvm` 5、
  `mem_rows_no_jvm` 1（合计 69，全部 0 failed）；`cargo fmt --check` 退出 0；头文件/导出对账
  `declarations=307 exports=307 RESULT PASS`。

## 6. 剩余风险

1. **绑定时机**：`NativeImageSources.bind` 在每次 `pushNativeImage` 的 attach/reload 前调用；若管理器或
   表根在 Java 侧被替换（结构变更后），需要下一次 pushNativeImage 才会刷新内核绑定。现有行更新都伴随
   block push，未发现只换根不 push 的路径。
2. **尽力派生失败**：表根失效、行损坏或 AMAP 快照不可解时，内核不写镜像记录，attach 仍成功；行为回退到
   旧「无记录」语义（读原始链、写 `-12`、mapped 显式失败），不会伪造数据。该路径没有新增失败码。
3. **地址图快照成本**：每次 bind 重新生成 AMAP 快照并复制到内核；仅 switch-on 的镜像 push 路径可达，
   规模为地址空间/基址数量，不是逐块成本。
4. **投影键 5 处**按 DA192 保留在 Java 壳，未豁免读数中仍占 5；登记为后续 A3。
5. **未在真实产品 DB 上做持久化兼容回归**：本轮以仓库单测/集成测试与门禁扫描为准；旧导出
   `gn_mem_set_file_bytes_chains`/`gn_mem_mapped_register` 保留，外部调用兼容。

## 7. 不变的东西

- 既有导出签名/结构体、`GN_ABI_VERSION`、`NativeMemoryView` 既有导出声明均未改；只追加
  `gn_mem_bind_sources`。
- switch 关路径逐字节不变；`buildNativeImage`/`canRouteToNative`/`isNativeReadAvailable`/`readNative`
  未动；Java 回退/显式失败语义不变。
- 未改薄壳检查工具、豁免表、decision log、STAGE-INDEX、ls1 CONTRACT；未 git commit。
- 既有旧导出仍工作；`gn_mem_has_file_bytes_chains`、FileBytes 写 `-12`、mapped 显式失败语义保持。

## 8. 需要 owner 关注的偏差

- DA192 的表述是内核从「表句柄/地址图」取源；实际实现改为**表根 buffer id + AMAP 快照字节**，这是为了让
  Java table 后端和未启用 NativeAddressMap 的测试路径也能工作（见 §2）。仍是纯追加 ABI，无既有接口变化；
  若 owner 要求严格表句柄绑定，需要在 Java 侧强制开启原生表/地址图或接受在关闭时失去派生。

---

# 附录 A：DA191 阶段调查原文（未实施；保留作为设计来源）

日期：2026-12-16
仓库：`D:\prog\github\ghidra`，HEAD `a696d880f7`（工作树含其它子代理未提交改动）
范围：owner 裁决 DA191 的 C2h「镜像编组下沉内核」：把 `MemoryBlockDB.java` 的三个镜像编组方法
`pushNativeFileBytesChains`（L1115-1157，16 处命中）、`pushNativeMappedSubs`（L1168-1195，11 处）、
`pushNativeProjectionKeys`（L1036-1058，5 处）下沉内核，前提是**不新增导出、不 bump ABI、不改开关关路径**。
该轮在动代码前先做可行性调查，结论为：**当前数据通道下内核无法自解这三组数据，按任务硬约束第 3 条停在
可行性闸门，不实施、不改任何 Java/Rust/ABI/豁免表，退回设计评审。**

## 0. 结果摘要

| 项 | 结果 |
| --- | --- |
| 代码改动 | **无**。未改 Java、Rust、头文件、ABI、豁免表、check-thin-shell、decision log、ls1 CONTRACT |
| 门禁读数（实测，`logs/thin-shell-baseline.log`） | `SUMMARY total=824 exempted=220 unexempted=604 files=5 registerEntries=10 staleEntries=0`；`BY_RULE R1=296 R2=91 R3=117 R4=44 R5=48 R7=228`；`BY_FILE JavaMemBlockStructureOracle.java=33 MemoryBlockDB.java=220 MemoryMapDB.java=311 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=214`；`RESULT FAIL`（exit 1）——与 C2g 读数一致，未变 |
| 目标 32 条命中的规则分布 | R1=11，R2=5，R3=16（三方法：投影 5 = R1×1/R2×1/R3×3；FileBytes 16 = R1×6/R2×3/R3×7；mapped 11 = R1×4/R2×1/R3×6） |
| 可行性结论 | 三方法各自所需数据（FileBytes 分层链映射与层长、mapped 源地址+ByteMappingScheme、AddressMap 投影 key）**均不在内核现有信息源内**；要么加 additive 新导出/数据，要么连带把表编组与地址图基址分配的所有权迁入内核。无新导出、不 bump ABI 的"内核自解"不可达 |
| 消减数 | 在约束内**无法消减**：604 → 604。即使 owner 批准 additive 新导出做表句柄/地址图绑定，也最多先消 27 条（FileBytes 16 + mapped 11，604 → 577），投影 key 5 条还需地址图所有权迁移 |
| 测试 | 未跑（无实现，红→绿不适用；若 owner 批准方案 A，再按 §6 测试面做红→绿） |
| 是否需 owner | **是**：DA191 "是否需 owner：否"的前提是"内核自解不改变 ABI/行为"；调查证明自解必须改变数据通道，触发 C2-debt CONTRACT §6 的"若内核自解会改变 ABI/行为，则退回设计评审" |

## 1. 三个方法的现状与所需数据

### 1.1 `pushNativeProjectionKeys`（`MemoryBlockDB.java:1036-1058`，5 命中）

每次镜像 attach/reload 成功后执行：

```java
int perm = (isRead() ? 1 : 0) | (isWrite() ? 2 : 0) | (isExecute() ? 4 : 0);
long lo  = addrMap.getKey(start.add(sub.blockOffset()), true);
long hi  = addrMap.getKey(start.add(sub.blockOffset() + sub.byteLen() - 1), true) + 1;
view.setBlockAddr(mgr, blockId, start.getAddressSpace().getSpaceID(), start.getOffset(), perm);
view.setSpanKeys(mgr, blockId, keys);
```

所需数据分两半：

- 块侧事实：spaceId、块基址偏移、perm。内核确有通道：`gn_mem_set_block_addr`
  （`native/ghidra-native/src/db/ffi_mem.rs:1614`）写入 `MemStore.block_addr`，且 `gn_mem_set_addr_index`
  （`mem_addr_index.rs:285`）也载有 per-block space/base/perm（`GnMemBlockDesc`）。这一半可由内核从
  地址索引/既有 push 里取得。
- 投影 key 区间 `[getKey(start+off), getKey(start+off+len-1)+1)`：**唯一来源是地址图**。
  `MemStore.span_keys` 的文档已把所有权写死：`native/ghidra-native/src/db/ffi_mem.rs:323-330`
  "Java computes them with its single `AddressMapDB` implementation; the kernel only stores, sorts
  and compares them, **never derives a key**"。

为什么内核拿不到：

- 地址图存储是**独立句柄族**：`ffi_address_map.rs:46` `static STORES: Mutex<Vec<Slot>>`，
  `make_handle`/`parse_handle` 用 family `0x01`（`ffi_address_map.rs:48-58`），由
  `gn_addr_map_open(blob, len, out_handle)`（`ffi_address_map.rs:120`）从 Java 快照注册；
  `ffi_mem.rs` 的 import 只有 `chained`/`events`/`ffi_bmgr::{ffi_body, with_bm}`/`mem`（`ffi_mem.rs:176-184`），
  全内核除 `db/mod.rs:36 pub mod ffi_address_map;` 外没有任何模块引用地址图存储（`logs/kernel-data-channels.log` §4）。
  内核里不存在 `bm → addr_map handle` 的绑定，也没有"默认地址图"。
- 地址图存储是**不可变快照**：`ffi_address_map.rs:2-9` 注释"handle owns one immutable `Store` snapshot;
  every state change ... is a `reload` from the Java shell"。而这里有 `create=true` 语义：
  `AddressMapDB.java:348-358` 的 `nativeGetKey` 在 `encode(..., OP_CREATE)` 返回 `STATUS_NEED_CREATE` 时调
  `getBaseAddressIndex(checked, normalize, INDEX_CREATE)`（**写 ADDRESS MAP 表**）→ `reloadNativeSnapshot()` →
  再 encode。也就是说投影 key 派生本身可能产生持久化的 ADDRESS MAP 表行；这个副作用只有 Java 侧拥有
  （space rank/normalize 规则、表 schema、快照重载都在 `AddressMapDB`）。内核既没有地址图句柄，也不能
  持久化新基址条目。

结论：5 条无法在"不改 ABI、不加导出"下消减；即便绑定地址图句柄，`create=true` 的基址创建/持久化仍
需另一次地址图所有权迁移（见 §3 方案 A3）。

### 1.2 `pushNativeFileBytesChains`（`MemoryBlockDB.java:1115-1157`，16 命中）

每次 attach/reload 成功后，按"镜像实际用到的原始链"（kind 4/6 且 `chainId>=0`）对每个用到的 FileBytes
对象、每个用到的层，推送 `FileBytesChain(layer=chains.size(), originalChainId, layeredChainId, layerLength)`。

所需数据来自 Java `FileBytes` 对象，而 `FileBytes` 的分层信息**只来自 File Bytes 表行**：

- `FileBytesAdapterV0.java:38-39` 列号 `V0_BUF_IDS_COL=3`、`V0_LAYERED_BUF_IDS_COL=4`；
  `addRecord`（L79-88）用 `BinaryCodedField` 写两个 `int[]`；`createLayeredBuffers`（L161-166）用
  `handle.createBuffer(buffers[i])` 建 shadow 链。
- `FileBytes.java:60-73`：`originalBuffers` 从 `BUF_IDS_COL` 的 `BinaryCodedField.getIntArray()` 读出，
  `layeredBuffers` 从 `LAYERED_BUF_IDS_COL` 读出并用 `adapter.getBuffer(id, originalBuffers[i])` 包成 shadow；
  `getLayerCount()`=L114-116、`getLayerSize()`=L124-126、`getOriginalChainId()`=L135-137、
  `getLayeredChainId()`=L146-148、`getLayerLength()`=L157-159、`isShadowSparse()`=L169-171。
- 因此 original→layered 映射与层长**只存在于 File Bytes 表的两个 BinaryCodedField 列**。

内核侧可得的信息：

- `FileBytesSubMemoryBlock.getNativeSegments()`（`FileBytesSubMemoryBlock.java:67-98`）把 FileBytes 子块切成
  按层的窗口，`kind = isShadowSparse(layer) ? SUB_TYPE_FILE_BYTES(4) : SUB_KIND_FILE_BYTES_LIVE(6)`，
  `chainId = getOriginalChainId(layer)`（L88-92）。所以 attach 时的 `GnMemSub` 数组里**只有原始链 id**、
  kind 4/6、byteLen、blockOffset、chainBase；**没有** layered chain id、没有层长、没有 FileBytes 对象身份
  （V3 子行 data1 的 FileBytes id 不在 `GnMemSub` 里）。
- 内核缺这部分数据是**有意的契约**：`GnMemFileBytesChain` 的记录被文档标为 "mirror state ... pushed after
  `gn_mem_attach`"（`ffi_mem.rs:263-286`），`file_bytes_chains` 字段注释 "pushed by the shell with
  `gn_mem_set_file_bytes_chains` after the image arrives"（`ffi_mem.rs:331-342`）；Cargo 集成测试
  `native/ghidra-native/tests/mem_file_bytes_layered_no_jvm.rs:385` `r2_image_without_records_still_refuses_file_bytes_writes`
  钉住"没有记录就必须 `-12` 拒绝写、不得伪造"。
- 内核 buffer manager / chain store **没有 shadow/layered 概念**：`ffi_bmgr.rs`、`chained.rs`、`ffi_chained.rs`
  里 `shadow|layered` 零命中（`logs/kernel-data-channels.log` §2）；`gn_bmgr_get_buffer`
  （`ffi_bmgr.rs:551`）无 shadow 参数；`gn_chained_*`（`ffi_chained.rs:60-457`）无"层链"API。
  Java 的 layered 链还是 **Java 实现的 ChainedBuffer**：`DBHandle.java:1055-1059`
  `new ChainedBuffer(shadowBuffer.length(), true, shadowBuffer.buf, 0, bufferMgr)`，而
  `ChainedBuffer.java:180-192` 明确 `uninitializedDataSource != null`（shadow 链）不走 native create
  （"chains over an uninitialized data source ... page bytes are Java-owned"），所以内核链页里也没有
  original→layered 的反向指针。
- 内核没有 "File Bytes" 表的编组：全 `native/ghidra-native/src/**.rs` 里
  `File Bytes|BUF_IDS|LAYERED_BUF|layeredBuf|Layered Chain` 39 处命中全部是 `ffi_mem.rs`/`lib.rs` 里
  "layered chain record" 这个运行时概念（`ffi_mem.rs:532/859/878/939/941/981/982/1060/1061`），没有
  `FileBytesAdapterV0` 的 schema/列号/BinaryCodedField 解码。
- 表引擎是句柄式（`ffi_table.rs:209 gn_table_open`），并且 `ffi_mem.rs` 的 store 不持有任何表句柄；
  现有唯一"内核读 V3 行"的入口是 `mem_struct.rs:2071 gn_mem_rebuild_from_tables(bm, blocks_table:u64,
  subs_table:u64, out_blocks)`，表句柄由 Java 传入；即便内核能读 V3 子行，子行 data1 只是 FileBytes id
  （`MemoryMapDBAdapterV3.java:310-311` `createSubBlockRecord(key, 0, length, V3_SUB_TYPE_FILE_BYTES,
  (int) fileBytes.getId(), offset)`），仍然要再读 File Bytes 表才能拿到 layered 链 id 与层长。

结论：16 条无法自解；内核要在镜像提交层自解层链，必须先拿到 File Bytes 表数据（表句柄或等价数据）。

### 1.3 `pushNativeMappedSubs`（`MemoryBlockDB.java:1168-1195`，11 命中）

对 mapped 块按 `subBlocks` 顺序为每个 `ByteMappedSubMemoryBlock`/`BitMappedSubMemoryBlock` 推送
`MappedSub(kind, 0, blockId, index, subOffset, subLen, sourceOffset, sourceSpaceId, scheme/sourceLen, ...)`：

- 源地址来自 Java 子块对象 `byteMapped.getMappedAddress()`（L1177-1181）/`bitMapped.getMappedAddress()`
  （L1184-1188）；scheme 来自 `byteMapped.getEncodedMappingScheme()`（L1181）；bit 映射的 sourceLen
  直接是子块长度（L1187-1188）。
- 这些值持久化在 **V3 Sub Memory Blocks 行**：`MemoryMapDBAdapterV3.java:320-341 createMappedBlock`：
  `long encoded = addrMap.getKey(mappedAddress, true);`（L333）→
  `createSubBlockRecord(key, 0, length, type, mappingScheme, encoded)`（L334），即 data1=ByteMappingScheme、
  data2=地址图编码后的源地址 long（`V3_SUB_INT_DATA1_COL=4`、`V3_SUB_LONG_DATA2_COL=5`，L51-52）；
  `BitMappedSubMemoryBlock`/`ByteMappedSubMemoryBlock` 都不重写 `getNativeSegments`（基类
  `SubMemoryBlock.java:240` 只返回 `(persistedType, nativeChainId, length, startingOffset, 0)`），所以
  mapped 的源地址/scheme **从不经过 `GnMemSub`**。

内核侧可得的信息：

- `GnMemSub` 对 mapped 只有 `kind=0/1`、`chain_id=-1`、`byte_len`、`block_offset`、`chain_base`；
  没有 source address、没有 source space、没有 scheme。`MappedSub` 的 10 个字段目前全部由 Java 壳填。
- 内核 `MemStore.mapped` 字段注释也把来源写死：`ffi_mem.rs:343-350` "the shell pushes with
  `gn_mem_mapped_register` after the image arrives ... This module only stores the records;
  `db::mem_mapped` owns the mapping arithmetic"。
- 要自解，内核需要 (a) 读 V3 子行（表句柄不在 mem store；见 1.2），(b) 把 data2 这个"地址图编码 long"
  解码回 (space, offset)：地址图存储是独立句柄族（见 1.1），mem store 里没有解码句柄；
  (c) 按 Java `subBlocks` 顺序（即 `index` 参数）排子行——`mem_rows_no_jvm`/`row_codec_memory.rs`
  只有块/子行的行编组，mem store 不持有这些行。
- 另有一个范围事实：mapped 创建在产品运行时被守卫拒绝（`MemoryMapDBAdapterV3.java:325-328`
  `if (!MemoryMapDB.isMappedOracleForTests()) throw new UnsupportedOperationException(
  "T1: mapped sub-blocks are not supported in the product runtime (A11/U6)")`）。所以 switch-on 下
  `pushNativeMappedSubs` 只在**旧库已有 mapped 块**或 **oracle 测试树**（`MappedBlockExplicitFailureTest`
  等）可达；为它新增 ABI/内核表读取的收益很低。

结论：11 条无法自解；需要 V3 子行访问 + 地址图解码句柄。

## 2. 为什么"不改 ABI、不新增导出"下没有任何替代通道

逐条核对内核能用的信息源（任务要求）：

| 信息 | 内核能不能拿到 | 依据 |
| --- | --- | --- |
| FileBytes original→layered 链 id、层长 | 不能 | File Bytes 表两个 BinaryCodedField 列；`GnMemSub` 只有原始链 id（kind 4/6）；链页无反向指针（shadow 链是 Java ChainedBuffer）；无 File Bytes 表编组；mem store 无表句柄 |
| mapped 源地址/space 与 ByteMappingScheme | 不能 | V3 子行 data1/data2；不经过 `GnMemSub`；data2 是地址图编码 key，需地址图句柄解码；mem store 无表句柄、无地址图句柄 |
| 投影 span key | 不能 | `AddressMapDB.getKey(..., true)` 唯一定义；地址图是独立句柄族且为不可变快照；`create=true` 可能写 ADDRESS MAP 表并 reload；`MemStore.span_keys` 文档明示 kernel "never derives a key" |
| 块 space/base/perm | 能（部分） | `gn_mem_set_block_addr`（`ffi_mem.rs:1614`）与 addr index（`mem_addr_index.rs`），但离投影 key 还差地址图 |

现有导出里没有任何一个能让 mem store 看到表句柄或地址图句柄，也没有"把域数据存进内核、但不经 Java
编组"的入口——`GnMemFileBytesChain`/`GnMemMappedSub` 两个结构本身就是为了承载 Java 计算好的数据而存在。
因此，"仅改内核内部、Java 侧删除方法"这一形态不存在。

（附：任务提到检查 `row_codec_memory.rs` 的 V3 行编组是否可读——编组代码本身在核心里，但它按调用方传入的
表游标解码行；`ffi_mem.rs` 的 store 不持有表游标/表句柄，`gn_mem_rebuild_from_tables` 的表句柄是参数。
所以"内核有行编组"≠"mem store 能读行"。）

## 3. 可行方案与最小 ABI 变更代价（供设计评审）

### 方案 A（推荐评审）：additive 新导出，把表句柄/地址图句柄绑定到 mem store，内核从行自解

按仓库既有先例，ABI 为 append-only：只新增导出与头文件声明、不改既有结构体时**不 bump `GN_ABI_VERSION`**；
但这仍属"新增导出"，需要 owner 明确批复（违反本任务硬约束 2）。

- 新增（示意，名字与形态由评审定）：
  - `gn_mem_bind_tables(bm, blocks_table, subs_table, file_bytes_table)`：把 V3 三张表句柄绑定到该 bm 的
    mem store（可合并成一个调用；绑定后在 `put_image`/attach/reload 时内核按行读取）。
  - `gn_mem_bind_addr_map(bm, addr_map_handle)`：绑定地址图快照句柄（仅供 mapped data2 解码，
    以及投影 key 的 `OP_MATCH` 路径）。
- 内核工作量：
  - **FileBytes 16 条**：在 `db/` 新增 File Bytes 行编组：`BUF_IDS_COL`/`LAYERED_BUF_IDS_COL` 的
    `BinaryCodedField`（int 数组：长度前缀 + ints，按 `FileBytes.java:60-73` 语义）解码；按镜像用到的
    original chain id（kind 4/6）反查 FileBytes 行/层，layer 编号按 Java `chains.size()` 递增；层长可从
    bm 的链长（`gn_chained_length` 等价内部接口）取，或从 original buffer length 取；缓存 + 以表 mod
    count/bm 代次失效。边界点：Java 的 FileBytes 对象去重按身份（`IdentityHashMap`），跨块/跨 FileBytes
    的层号只要求单块内严格递增（`gn_mem_set_file_bytes_chains` 校验）；内核自解时必须复刻"只描述镜像实际
    命中的层"和"多 FileBytes 时按子块首次出现顺序"这两条，否则与 Java 推送序列不等价。
  - **mapped 11 条**：扩展 `row_codec_memory.rs` 提供"按 block id 取 V3 子行（data1/data2/order）"；
    用绑定地址图 `Store.decode` 解 data2；按子块起始偏移排序得到 `subIndex`；bit mapped 的 sourceLen=子块长。
    仍需注意 Java `subBlocks` 顺序与 V3 子行顺序的一致性（`MemoryMapDBAdapterV3` 读子行按
    `V3_SUB_ORDINAL_COL`/start offset；需在实现前对拍）。
  - 预计消减：**27 条**，604 → 577。（FileBytes 16 + mapped 11；投影 5 不在内。）
  - 代价：1-2 个新导出 + 头文件声明 + `check-header-exports.ps1` 复核；新增文件表编组/BinaryCodedField
    解码；表句柄生命周期（sessions 关闭/重开、表失效、bm 关闭时解绑）；Java 侧删除两方法并保留
    `pushNativeImage`；Cargo 新集成测试（no-JVM 自解用例）+ 7 个 Java 回归类 + 开关关逐字节不变复核
    （两方法仅 switch-on 可达，开关关应无差异）。中等偏大工作量（约 300-500 行内核 + 测试）。

- **方案 A3（投影 5 条）**：在 A 的基础上再迁移"地址图 key 创建/持久化"。需要：
  - 给内核地址图 store 增加可变"创建基址条目"路径（当前 `Store` 是不可变快照，`encode(OP_CREATE)` 只返回
    `STATUS_NEED_CREATE`）；新导出或扩展现有 encode，让内核能创建基址并让 Java 把新行写回 ADDRESS MAP
    表/重载快照（或把 ADDRESS MAP 表句柄也绑定给内核，由内核持久化）。
  - 等价性风险：`AddressMapDB.getKey(addr, true)` 的 normalize/rank/space 类型规则都在 Java
    （`describe()`，`AddressMapDB.java:324-346`），要完整下沉等于把 AddressMapDB 的 key 所有权并入内核，
    工作量明显大于 C2h 本身。
  - 替代：**保留** `pushNativeProjectionKeys`（5 条）在壳里，仅把 `setBlockAddr` 的块事实从地址索引取得
    （不消命中数，但去掉一部分冗余 push）；这 5 条留待"地址图下沉"单元。

### 方案 B：additive 新导出但数据仍由 Java 计算后一次性传入（不推荐）

把三组记录打包成新结构从一个新导出传入，或扩展现有 `gn_mem_set_*` 的入参——Java 仍在做同样的编组，
门禁命中不消减，只是换个名字，不解决债务，且仍需 ABI 变更。否掉。

### 方案 C：扩展 `GnMemSub` / `GnMemFileBytesChain` / `GnMemMappedSub` 结构（拒绝）

- 给 `GnMemSub` 加 layered/scheme/source 字段会破坏既有 `#[repr(C)]` 布局（`ffi_mem.rs:253-261`）和全部
  既有调用/测试，需要 bump ABI + Java 结构体同步；违反硬约束 2。
- 即使扩展也解决不了投影 key（需要地址图句柄/创建语义），且 mapped 的 source 需要 space+offset 两个值，
  塞进既有结构会变成"另一种 ABI"。

### 方案 D：收窄 C2h 或改记 B 桶（需 owner 裁决）

- 若 owner 不接受新导出：C2h 32 条在约束内不可消减，建议把这 32 条按实际性质记入 B 类
  （"Java 持有的域数据编组：File Bytes 表行/地址图 key/映射子块行，内核当前没有读取通道"），保留
  `unexempted=604` 的 FAIL 基线，另立"内核读表/地址图下沉"单元；豁免表/规则变更由 owner 签字，本单元不动。
- 若 owner 接受方案 A：可先做 27 条（FileBytes + mapped）→ 577，投影 5 条待地址图下沉；无论哪种，
  DA191 的"32 条一次消减、604→572、无需 owner"前提都不成立，C2h 需重新设计。

## 4. 证据

| 路径 | 内容 |
| --- | --- |
| `C2h/logs/thin-shell-baseline.log` | 门禁实测基线（`total=824 exempted=220 unexempted=604 files=5 registerEntries=10 staleEntries=0`，含 BY_RULE/BY_FILE 与完整命中清单；exit 1） |
| `C2h/logs/kernel-data-channels.log` | 内核数据通道盘点：mem store 字段与文档、地址图独立句柄族与无 bm 关联、表引擎句柄式与 `gn_mem_rebuild_from_tables` 签名、内核 bmgr/chained 无 shadow/layered、FileBytes 表列与 layered 链来源、V3 子行 data1/data2、`AddressMapDB.nativeGetKey` 的 NEED_CREATE→建基址→reload、三方法调用点与 32 条命中的行号 |
| `C2h/CONTRACT.md` | 本文件 |

说明：

- 本轮**没有代码改动**，因此没有 red→green 证据（红→绿前提是有实现面）；也没有跑 Cargo/Gradle 测试
  （无实现可测；门禁基线已实测并落盘）。
- 三方法 32 条命中的行号/规则以 `logs/thin-shell-baseline.log` 的 UNEXEMPTED HITS 中
  `owner=pushNativeProjectionKeys|pushNativeFileBytesChains|pushNativeMappedSubs` 为准；
  与 `C2-debt/CONTRACT.md` §6 的 16/11/5 一致（该文档记 A 15/B 17 分桶，本轮未重新分桶）。

## 5. 不变的东西（硬约束核对）

1. **无新导出、无 ABI bump**：未改 `native/ghidra-native` 任何文件、未改头文件/ABI 版本/既有导出签名。
2. **Java 壳未改**：`MemoryBlockDB.java` 三个方法与 `pushNativeImage`（L986-1015）均原样保留；
   `NativeMemoryView`、`buildNativeImage`/`canRouteToNative`/`isNativeReadAvailable`/`readNative` 未动。
3. **开关关路径**：未改任何代码，逐字节不变。
4. **门禁/豁免/工具**：未改 `check-thin-shell.ps1`、`thin-shell-exemptions.md`、decision log、STAGE-INDEX、
   `docs/programdb/evidence/rust-core/ls1/CONTRACT.md`。
5. **未 commit**；工作树新增仅本单元证据目录（`docs/programdb/evidence/rust-core/c2/C2h/**`）。
   注：工作树中 `git status` 预存的未跟踪项（`.agents/`、`.trae/`、`ghidra_native_build.properties`、
   `logs/`、`skills-lock.json`）为其它并发工作，与本单元无关，未动。

## 6. 需 owner 裁决 / 给 lead 的回报要点

1. **C2h 在 DA191 给定约束下不可实施**：三方法所需数据均在内核之外，且不是"漏传参数"而是数据所有权在
   Java（File Bytes 表行、V3 子行 mapped data1/data2、地址图 key 及其创建持久化）。按任务硬约束 3 与
   C2-debt §6"若内核自解会改变 ABI/行为，则退回设计评审"，停止实施。
2. **需要的最小 ABI 变更（方案 A）**：additive 新导出把 `blocks/subs/file_bytes` 表句柄与地址图句柄绑定到
   bm 的 mem store（追加导出、不改既有结构、不 bump ABI 版本，按仓库 append-only 惯例）；内核加 File Bytes
   行编组（BinaryCodedField int[]）+ V3 子行按块读取 + 地址图 decode；**收益上限 27 条（604→577）**，
   `pushNativeProjectionKeys` 5 条还需地址图基址创建/持久化下沉（方案 A3，明显更大）。
3. **范围建议**：mapped 11 条仅 oracle 测试/旧库可达（产品创建守卫 `isMappedOracleForTests`），除非 owner
   要保留旧 mapped 库的 switch-on 读路径，可暂不纳入；FileBytes 16 条是主线；投影 5 条建议单列沿用。
4. **若不加导出**：建议把 C2h 32 条改记 B 桶并维持 604 FAIL 基线，C2h 重新立项为"内核读表/地址图下沉"
   设计评审；本轮不动豁免表/工具，由 owner 签字后再动。
5. **偏差申报**：无代码偏差（未实施），但与 DA191 "无需 owner、32 条一次消减"的预期有实质偏差——需要
   owner 对 ABI 约束松绑（至少 additive 导出）或对 C2h 范围/分桶重新裁决。

## 7. 证据索引

| 路径 | 内容 |
| --- | --- |
| `C2h/CONTRACT.md` | 本文件（调查结论 + 方案与代价） |
| `C2h/logs/thin-shell-baseline.log` | 门禁基线（604，BY_FILE 完整） |
| `C2h/logs/kernel-data-channels.log` | 内核数据通道盘点（12 节，行号可复核） |
