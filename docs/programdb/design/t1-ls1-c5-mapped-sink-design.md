# T1 LS-1 C5（A11 mapped 终态下沉）设计文档

日期：2026-12-16（Asia/Tokyo）
状态：**设计稿（owner 已裁，DA187 实施立项）**——不改任何源码、测试、头文件、开关默认、`.gbf` 布局；本文定义 A11 mapped 语义范围、内核 ABI 缺口、C5 单元拆分与判据。§5 待裁点已裁（2026-12-16 owner，见 `decision-log-da153-slices.md` DA187）：**M-DEC-1(a) 壳侧解码、M-DEC-2 bump 0x0001_0004、M-DEC-3 LSB-first、M-DEC-4 签字前不改闸门、M-DEC-5 单一映射、M-DEC-6 编码器落 C4、M-DEC-7 native -21 为准登记 oracle 差异**。
依据：`t1-ls1-closeout-spec.md` §1.2 C 类 D3 / §3 C5 行 / §4.1 / §5 Q1–Q2 / §6；`t1-ls1-memory-spec.md` §1.3 A11 行、§4 L6、§6 Q1（DA176）；`t1-target-spec.md` §9.2.2（DA186 Q1=a / Q2=a）；`t1-ls1-u6-mapped-design.md`（U6「现在一步」设计，§5 收口草案）；`../evidence/rust-core/u6/CONTRACT.md`（现在一步已绿、收口未开始）。
裁定链：DA176（A11 两步：现在＝壳侧显式失败＋mapped=0 闸门；T1 收口前＝语义下沉内核）→ DA177 第 5 条（测试树 oracle 开关登记）→ DA185（D1 闭环、D8 登记）→ **DA186 Q1=a（Java 回退通道下沉内核、不登记例外）／Q2=a（补 overlay 链编码，内核接受 1:1 split）**。
路径约定：`docs/...`、`Ghidra/...`、`native/...` 为仓库根相对；无前缀文件名指 `docs/programdb/design/` 同级。行号以 2026-12-16 工作树实证为准；U6 设计稿中的 `MemoryMapDB.java:398-426`、`createBitMappedBlock:775-803` 等行号**已随代码位移过期**，本文一律用现值并标注差异。

---

## 0 一句话结论

A11 的产品能力现状是「壳侧显式失败 + 内核 mapped span 返回 `-12` + 语料 mapped=0 闸门」，C5 要把它变成「mapped 语义归 Rust 内核、壳侧守卫解除、闸门从负向回归改判为正向对拍」。难点不在公式本身（比例编码/逐位/反映射源码清晰），而在三处：**（a）mapped 源地址以 AddressMap key 落盘、内核需拿到解码后的源基点；（b）结构操作 split/join/init/uninit/delete 的 mapped 分支，且与 C4 的 overlay 编码器共用同一编码面；（c）Java oracle 里 `ioPending` 环检测构造异常却未抛，native 必须显式报错并用 O3 固定差异。** 全部 ABI 走 append-only，`GN_ABI_VERSION` 需 owner 裁 minor bump 到 `0x0001_0004`；mapped 闸门改判与开关默认均**不得自行放宽**，须 owner 裁定。

---

## 1 范围、裁定基线与不动边界

### 1.1 裁定基线（不得推翻）

| 裁定 | 内容 | 对 C5 的约束 |
|---|---|---|
| DA176 | A11「T1 必迁、两步」；现在＝壳侧显式失败＋mapped=0 闸门，收口前＝下沉比例编码/地址重入/逐位路径 | C5 是「收口前」一步；不得把「现在一步」当终态 |
| DA177 第 5 条 | `mappedOracleForTests` 测试位登记（默认 false，产品路径不可达） | C5 解除守卫后，测试树 oracle 位保留用于对拍，不得变成产品开关 |
| DA185 | D1 壳接线闭环，U6 现在一步已绿，残余 D3 登记 | C5 接管 D3，不重做 U6 已验证的显式失败用例 |
| **DA186 Q1=a** | 产品壳内 Java 回退通道下沉内核，不登记「终态留 Java」例外 | `getBytesJava` 的 `NOT_SERVED` mapped 续读（A 类六处之一）必须下沉；C5 与 C2 共用此面 |
| **DA186 Q2=a** | 补 overlay 链编码，内核接受 ByteMapped 1:1 split，产品与 oracle 归一（C4） | C5 的 split/join 单元依赖 C4 的编码器；两单元共用 mapped 编码面，须同批定形 |

### 1.2 C5 起点现状（HEAD 实证）

- 壳侧：`MemoryMapDB.rejectMappedSubBlocks()`（`MemoryMapDB.java:107-112`）在 `createBitMappedBlock`（`:1191-1221`）、`createByteMappedBlock`（`:1224-1262`）、克隆路径（`:1286-1288`）抛 `UnsupportedOperationException("T1: mapped sub-blocks ... (A11/U6)")`；`MemoryBlockDB.rejectMappedRead/Write`（`:516-532`）在 `getByte/getBytes/putByte/putBytes` 入口抛 `MemoryAccessException("... not served by the native memory runtime")`。判读位 `isMapped()`＝`subBlocks.get(0).isMapped()`（`:508-510`）。
- 内核：`ffi_mem.rs` 的 `plan_spans`（`:758-825`）遇任意 Bit/ByteMapped span 返回 `-12`（`GN_MEM_NOT_IN_BLOCK`，`:198`）；`plan_write`、`cross_read_checked`（`:1800-1802`）同款；`GnMemSub`（32B，`ffi_mem.rs:252-260`；头文件 `:769-774`）**无 mapped 字段**，`chain_base` 对 mapped 恒为块自身偏移且未被读路径使用。
- 闸门：`docs/programdb/tools/check-l1-mem-mapped-zero.ps1`（130 行）判 `subType∈{2,3,4}` 才 PASS，出现 `0/1` 即 FAIL；当前 `RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`（`u6/logs/mapped-gate.json`）。
- 落盘：`SUB` 行 37B（`row_codec_memory.rs:9-10,277-297`）：`parent_id BE8, kind u8, length BE8, offset BE8, data1 BE4, data2 BE8`；mapped 的 `data1=mappingScheme(i32)`、`data2=encodedAddressKey(i64)`（`MemoryMapDBAdapterV3.java:333-334`）。`kind>4 → -14 GN_MEM_BAD_ROW`。

### 1.3 不动边界（硬约束）

- **不改 `.gbf` / `.prp` 字节布局、不改 SUB 行 schema 与列义**：V3 `SUB_TYPE_BIT_MAPPED=0`、`BYTE_MAPPED=1` 的 37B 形态原样保留。
- **不推翻 DA176**：A11 两步裁定、A18「产品内显式失败」登记不变；不把 mapped 登记为「终态留 Java」例外（DA186 Q1=a）。
- **不新增第二写者 / WAL**：结构操作的写仍只经 `gn_mem_struct_plan/commit` 单一事务路径；mapped 侧状态随 image 生命周期管理，不另立持久化通道。
- **不翻开关默认**：`ghidra.db.nativeMem.enabled` 默认仍 `false`（`MemoryMapDB.java:278`）；测试期开关仅由 `docs/programdb/tools/native-mem.init.gradle` 注入。
- **ABI append-only**：既有 `GnMemSub`、`gn_mem_attach/reload/detach/get_into/put_into`、`gn_mem_struct_*` 签名与语义不变；新结构/新函数/新错误码独立命名。
- **不改 Java oracle 语义源码**（`ByteMappingScheme`、两个 `SubMemoryBlock`、`MemoryMapDB` 的 mapped 体仅留测试树）；不改 U6 已绿的 `MappedBlockExplicitFailureTest` 与 mapped=0 闸门脚本的**当前内容**（改判另立、须 owner 裁定，见 §4.5）。

---

## 2 A11 mapped 语义范围（oracle 事实，精确 file:line）

### 2.1 创建入口与源适配检查

- `MemoryMapDB.createBitMappedBlock`（`:1191-1221`）：`mappedAddress.addNoWrap((length-1)/8)` 仅做**地址空间适配检查**（`:1201`），随后 `adapter.createBlock(BIT_MAPPED, ..., READ, 0)`（`:1210`）。
- `MemoryMapDB.createByteMappedBlock`（`:1224-1262`）：scheme null→0、1:1→0、否则 `getEncodedMappingScheme()`（`:1229-1239`）；`scheme.getMappedSourceAddress(mappedAddress, length-1)` 做源适配（`:1242`）。
- **关键事实**：创建只校验地址空间 fit，**不要求源地址处已有块**，也不校验权限。`ByteMappedMemoryBlockTest.testNoUnderlyingMemory`（`:361-375`）正是这种情况：无源块也能建 mapped 块，`getByte` 才抛 `MemoryAccessException`。内核实现必须保持「建块即成功、读时才失败」的时序，不得在 attach 时因源块缺失而拒绝。
- 克隆 `createBlock(MemoryBlock,...)`（`:1277-1311`）：`checkRange` 先于 mapped 守卫（`:1283` vs `:1286`），复用 type/scheme/mappedAddr（`:1291-1297`）。
- 持久化（`MemoryMapDBAdapterV3.java:320-341`）：`encoded = addrMap.getKey(mappedAddress, true)`（`:333`），`createSubBlockRecord(key,0,length,type,mappingScheme,encoded)`（`:334`）。即 `data1=scheme`、`data2=AddressMap key`。

### 2.2 ByteMappingScheme 比例编码（`ByteMappingScheme.java`）

- 字段：`mappedByteCount=m`（目标连续字节数），`mappedSourceByteCount=s`（源跨度），`nonMappedByteCount=s-m`（`:32-34`）。
- 编码（`:43-56,113-119,326-329`）：`0`＝1:1 兼容态（m=1,s=1,skip=0）；非零＝`(m<<7)|(s&0x7F)`，14-bit。
- 校验（`:307-314`）：`1<=m<=127`、`1<=s<=127`、`m<=s`，否则 `IllegalArgumentException("invalid byte mapping ratio: m:s")`。**非法比例对应错误码 `-22`**（见 §2.6）。
- 归一化细节：`isOneToOneMapping()` 判 `s<=1`（`:125-127`）；受 `m<=s` 约束，只有 `enc=0` 与非规范 `enc=129`（m=1,s=1，行为 1:1 但重编码为 0）两种。内核需把 `enc∈{0,129}` 都当 1:1 接受，且 split 后写回规范 0。

### 2.3 byte-mapped 正/反映射与批量读写

- 正映射 `getMappedSourceAddress(base,off)`（`:159-171`）：`off<0 → IllegalArgumentException`；1:1 `sourceOff=off`；否则 `sourceOff = s*(off/m) + (off%m)`；返回 `base.addNoWrap(sourceOff)`（`AddressOverflowException`）。这是每字节读写的落点，也是写检查递归的源地址来源。
- 反映射 `getMappedAddress(block,srcOff,skipBack)`（`:186-207`）：1:1 `mappedOff=srcOff`；否则 `mappedOff=m*(srcOff/s)`，`mod=srcOff%s`，`mod<m → +=mod`；否则 `skipBack=false` 时 `+=m` 且越出块尾返回 `null`（表示源字节落在被跳过的 nonMapped 区间），`skipBack=true` 退回上一个映射字节。用于「写源块时反查受影响的 mapped 视图」（`:2463-2499`）与 `getMappedIntersection`（`:2438-2451`）。
- 批量读 `getBytes`（`:221-260`）：1:1 整段 `memory.getBytes`；非 1:1 先读 `s*((len/m)+1)` 字节再按「留 m 跳 s-m」过滤（含起始部分段 `m-(off%m)`），返回实际拷贝数（源短则短读）。批量写 `setBytes`（`:273-298`）：按连续段 `i` 分块写、段间跳 `nonMapped`，段长 `m`。
- 子块实现：`ByteMappedSubMemoryBlock.getByte/putByte`（`:63-123`）逐字节正映射后 `memMap.getByte/setByte`；`getBytes/putBytes`（`:83-145`）委托 `ByteMappingScheme.getBytes/setBytes`，长度先 `min(len, subBlockLength-off)`；`getMappedRange`（`:147-158`）溢出时钳到 space maxAddress。

### 2.4 bit-mapped 逐位路径（`BitMappedSubMemoryBlock.java`）

- 源字节跨度 `(len-1)/8`（`:70-73`，`getMappedRange` 用 wrapping add）。
- 读：`getBitOverlayByte`（`:145-150`）`otherAddr=mappedAddress.addNoWrap(off/8)`，`b=memMap.getByte(otherAddr)`，返回 `(b>>(off%8))&1` —— **LSB-first（bit0 = 源字节最低位）**。`0xAA` 读成 `0,1,0,1,...`（`BitMappedMemoryBlockTest.testGetByte:105-114` 实证）。
- 写：`doPutByte`（`:152-163`）`mask=1<<(bitIndex%8)`，入参非 0 置位、为 0 清位（保留源字节其它位）。
- **口径冲突留痕**：旧任务措辞要求「MSB 先」，但 oracle 源码明确 LSB-first。U6 设计稿 §2.3 已裁定「以源码为准、native 复刻 LSB-first」；若 owner 真实意图是 MSB-first，须先改 oracle 并另立变更单，**不得由 native 单方面纠正**（见 §5 M-DEC-3）。

### 2.5 地址重入与双写检查

- **写 mapped 块 → 递归写源块**：`MemoryMapDB.checkMemoryWriteMappedBlock`（`:715-743`）：`startOffset/endOffset` 相对 `mappedBlock.getStart()`；`sourceInfos.get(0)`（mapped 块恒 1 个 sourceInfo）；BIT：`mappedRangeMin.addNoWrap(off/8)`；BYTE：`scheme.getMappedSourceAddress`；然后对 `getBlocks(mappedStart,mappedEnd)`（`:2684`）中每个源块求交并**递归 `checkMemoryWrite`**（权限、指令范围检查落在源块上）。
- **写源块 → 反查所有 mapped 视图**：`checkMemoryWriteNonMappedBlock`（`:745-771`）遍历 `nonMappedBlock.getMappedBlocks()`（`:753`，反向索引由 `initializeBlocks` 建立，`:2739-2781`），用 `getMappedRange(mappedBlock, mappedRange)` 反查被写的 mapped 地址段并检查指令范围。
- **环检测**：两个 `SubMemoryBlock` 都用 `ioPending` 标志，重入时 `new MemoryAccessException("Cyclic Access")` —— **构造但未 `throw`**（`ByteMappedSubMemoryBlock:65-67,89-91,108-110,132-134`；`BitMappedSubMemoryBlock:81-83,103-105,126-128`；另 BitMapped `putByte` 溢出分支同样只构造不抛，`:110-112`）。native 必须返回确定错误码 `-21` 并在壳侧映射为确定异常；O3 固定 native 的正确行为，同时登记 oracle 差异（不改 oracle 源码）。

### 2.6 错误码 `-20..-23` 语义与来源（对照 Java 异常/校验）

现有 mem 子码空间（`ffi_mem.rs:185-225`）：`-1` bad handle、`-2` illegal arg、`-12` NOT_IN_BLOCK（mapped span／unrouted／深度链偏移）、`-13` UNAVAILABLE（链不可用，可部分写）、`-14` BAD_ROW、`-15` BAD_SUB_KEY（保留未用）。`-3..-8` 被 crate 级 `GN_E_*` 占用，禁止复用。新增 `-20..-23` append-only，须与 `NativeMemoryView.describe()`（`NativeMemoryView.java:2345-2371`）的映射表同步扩充：

| 码 | 名称建议 | 语义 | Java oracle 来源（对照） |
|---|---|---|---|
| `-20` | `GN_MEM_MAPPED_UNSUPPORTED` | 该 mapped 形态/操作在内核尚无能力（如非规范 scheme、未注册 mapped span 的兜底）；区别于 `-12`（此路径不服务任何 mapped） | 壳侧 `UnsupportedOperationException("...A11/U6")` / `MemoryAccessException("...not served...")` |
| `-21` | `GN_MEM_MAPPED_CYCLE` | mapped 重入成环（自映射或交叉映射回自身）；**native 显式报错，不照抄 oracle 的「构造未抛」** | `new MemoryAccessException("Cyclic Access")`（未抛，见 §2.5）——登记为有意差异 |
| `-22` | `GN_MEM_MAPPED_BAD_SCHEME` | 比例非法：`m/s` 越界、`m>s`、kind 非 0/1 却带 scheme | `ByteMappingScheme.validateMappingScheme` 的 `IllegalArgumentException("invalid byte mapping ratio: m:s")`（`:307-314`） |
| `-23` | `GN_MEM_MAPPED_OVERFLOW` | `addNoWrap` 溢出、源偏移越界、覆盖超过块尾且无 skipBack 归属 | `AddressOverflowException`；`ByteMappedSubMemoryBlock:74-75,96-97,116-117,139-140` 的 `MemoryAccessException("No memory at address")`；`MemoryMapDB:2492-2497` 的 `AddressOutOfBoundsException` |

补充：`getMappedRange` 在源段对应 nonMapped 字节时返回 `null`（非异常），反映射路径须用「无归属」而非 `-23`，避免把合法跳过当溢出。

### 2.7 结构操作语义（split / join / delete / init / uninit / 读写）

| 操作 | Java oracle 语义 | 内核现状 | C5 目标 |
|---|---|---|---|
| **split** | BIT_MAPPED → `IllegalArgumentException("Split cannot be done on a bit-mapped block")`（`MemoryMapDB:1383-1387`）；BYTE 非 1:1 → 同类拒绝（`:1388-1393`）；1:1 → `ByteMappedSubMemoryBlock.split`（`:176-203`）：`offset=int(memBlockOffset-subBlockOffset)`、`mappedAddress.add(offset)`（**wrapping**）、新 scheme=0 | `mem_struct.rs:895-913` 拒绝全部 mapped；且 `:899` 谓词 `first.data1 != 1` **与落盘语义相反**（1:1 落盘 `data1=0`，故恒真，返回错误消息里的 scheme 值也是错的），`:1049-1053` 对跨缝尾行 `data1=0/data2=0` 会抹掉 scheme 与编码地址 | 按 **DA186 Q2=a** 补 overlay 编码：1:1 接受并推进尾段 encodedAddress；非 1:1/bit 保持拒绝。修正谓词为 `data1==0` 视作 1:1；尾行对 mapped kind 保留 `data1/data2`（并推进 data2）。与 C4 同批 |
| **join** | `checkBlockForJoining` 对 mapped 抛 `IllegalArgumentException("Cannot join mapped blocks")`（`MemoryMapDB:1477-1481`） | `mem_struct.rs:1104-1109` 已拒绝 mapped join | 保持拒绝；C5 只需保证被 C2 下沉后错误类型/时机一致（O3），不新增 join 能力 |
| **delete/remove** | 删块需同步清 `mappedBlocks` 反向索引、`allAddrSet` | `mem_struct.rs` 的 REMOVE 分支与 addr-index 重建 | 删除 mapped 块或源块时，侧状态与索引须在 `put_image/reload` 一致重建；不得留悬空 mapped 项 |
| **initialize / convertToInitialized / uninitialize** | Java 删掉全部子块再按 Buffer/Uninit 重建（`MemoryBlockDB:1353-1376,1424-1440`） | `mem_struct.rs` 的 TO_INITIALIZED/TO_UNINITIALIZED 走通用子块替换 | **按 oracle 拒绝**：mapped 的 to_init 给 `Block is of a type that cannot be initialized`、to_uninit 给 `Only an Initialized Block may be converted to an Uninitialized Block`（C5b OQ-2）；O1/O2 对拍；语义归内核，不留 Java 分发 |
| **read** | 见 §2.3/§2.4；跨块 `getBytes` 的 `NOT_SERVED` 从 `end_addr` 续 `getBytesJava`（`MemoryMapDB:1819-1823,1840-1867`） | `cross_read_checked:1782-1802` 遇 mapped → status=NOT_SERVED | **DA186 Q1=a**：内核服务 mapped span，跨块循环不再回 Java；`NOT_SERVED` 仅保留给真正的非服务情形 |
| **write** | `putByte/putBytes` 先 `checkMemoryWrite`（含 §2.5 双向递归）再落子块 | `plan_write:856-899` 对 mapped 返回 -12 | 内核按正/逐位公式写回源块，并保留双向权限/指令范围检查的等价语义 |

---

## 3 内核缺口逐项与 ABI 设计

### 3.1 缺口清单

1. **持久化字段无法进读路径**：`GnMemSub`（32B）无 scheme/encodedAddress；内核 attach 后拿到的是 opaque 行数据，`data1/data2` 未解到 mapped 语义。
2. **源地址解码**：落盘 `data2` 是 `addrMap.getKey(mappedAddress,true)` 的 **AddressMap key**，不是可直接当 `(space,offset)` 的打包地址（事件地址另用 `encode_mem_address`，`events.rs:625-626`）。内核要解析源块必须先得到解码后的源基点。
3. **读写服务缺失**：`plan_read/plan_write/cross_read_checked` 对 mapped 返回 `-12`/`NOT_SERVED`；无比例映射、逐位、反映射、环检测实现。
4. **结构操作缺失/错误**：split 拒绝全部 mapped 且谓词错误、尾行抹字段；`gn_mem_sub_block_plan`（`row_codec_memory.rs:374-428`）对非 BUFFER 的 data2 不做递进（`data2=data2_base` 恒定），与 Java `MemoryBlockDB` 大块切分时分段推进 encodedAddress 不一致（详见 §3.6）。
5. **侧状态生命周期**：mapped 运行时状态需像 `file_bytes_chains`（`ffi_mem.rs:278-285,307-342`）一样随 `put_image`（`:610-649`）/`detach`（`:695-721`）清空与重建；`image_chain_ids`（`:528-535`）只收 Buffer/FileBytes，mapped 无链需特殊处理。
6. **错误码与异常映射**：`-20..-23` 未定义、`NativeMemoryView.describe()` 未扩充、壳侧负码→异常映射未登记。
7. **ABI 版本**：现值 `0x0001_0003`（`lib.rs:52`），新增导出需 minor bump（**owner 裁决**，见 §5）。

### 3.2 新增 ABI（append-only，草案）

**错误码**（mem 子码空间追加）：`GN_MEM_MAPPED_UNSUPPORTED=-20`、`GN_MEM_MAPPED_CYCLE=-21`、`GN_MEM_MAPPED_BAD_SCHEME=-22`、`GN_MEM_MAPPED_OVERFLOW=-23`（语义见 §2.6）。

**新结构 `GnMemMappedSub`（`#[repr(C)]`，建议 64B / align 8）**——独立命名，不改 `GnMemSub`：

| 偏移 | 字段 | 说明 |
|---|---|---|
| 0 | `uint32_t kind` | 0=BIT_MAPPED, 1=BYTE_MAPPED（与 `SubKind` 判别式一致） |
| 4 | `uint32_t flags` | 保留 0 |
| 8 | `int32_t block_id` | 所属 Memory Blocks 行 id |
| 12 | `int32_t sub_index` | 块内子块序号 |
| 16 | `int64_t sub_offset` | 子块在块内字节偏移（对应行 `start_offset`） |
| 24 | `int64_t sub_length` | 子块长度（bit-mapped 以 bit 计需另标单位，见 flags） |
| 32 | `int64_t source_base` | **解码后的源基地址 offset**（内核据此调 `find_block_for_read` 解析源块），不使用 AddressMap key 语义 |
| 40 | `uint32_t source_space_id` | 源地址空间 id |
| 44 | `uint32_t mapping_scheme` | byte-mapped packed 14-bit；bit-mapped 为 0 |
| 48 | `int64_t length_bits` | bit-mapped 位数（0 表示按 sub_length 字节×8）；byte-mapped 为 0 |
| 56 | `uint64_t reserved` | 0 |

> **源地址解码的两种方案（需 owner/设计定调，§5 M-DEC-1）**：(a) **壳侧解码**：薄壳把 `(space_id, offset)` 从 Address 对象取出作标量传入，是允许的「编组/拆箱」，不引入语义分支；(b) **内核解码**：新增 `gn_mem_mapped_*` 接受 AddressMap key，内核经 address_map 反查。推荐 **(a)**，因现有 `GnMemBlockDesc` 已带 `space_id/base_offset/flags`（`mem_addr_index.rs:385-396`），且 DA123 route C 明确不新增 `gn_mem_key_*` 导出。

**新函数**（均 append-only）：

| 函数 | 作用 | 失败语义 |
|---|---|---|
| `gn_mem_mapped_register(bm, const GnMemMappedSub*, count) -> i32` | 随 attach/reload 推送 mapped 子块运行时状态（幂等替换，与 `put_image` 同生命周期） | kind/scheme 非法 → `-22`；重复/越界 → `-2` |
| `gn_mem_mapped_get(bm, block_id, offset, dst*, len) -> i64` | 按正/逐位公式产出目标块字节，返回实读数 | 环 `-21`、溢出 `-23`、非法 scheme `-22`、未注册 `-20` |
| `gn_mem_mapped_put(bm, block_id, offset, src*, len) -> i64` | 按公式写回源块，返回实写数 | 同上；源块权限不足用既有 mem 码（不复用 `-3..-8`） |
| `gn_mem_mapped_resolve(bm, block_id, offset, out_addr*, out_space*) -> i32` | 暴露正映射 `(space_id, offset)`，供壳侧写检查/A03 日志 | 溢出 `-23` |
| `gn_mem_mapped_unmap(bm, block_id, src_offset, skip_back, out_block_offset*) -> i32` | 反映射；`skipBack=true` 回退；落在 nonMapped 返回「无归属」（非 `-23`） | 非法 `-2` / 溢出 `-23` |
| `gn_mem_mapped_scheme_encode(m, s, out*) -> i32` | 纯函数：`(m<<7)|(s&0x7F)` + 校验 | 非法比例 `-22` |

> `-20` 的用途需收敛：建议仅作「mapped 能力未注册/未实现」兜底；`-12` 保留给「此 ABI 本就不服务 mapped」的旧语义（未推送侧状态时）。避免与 `-12` 双重含义（O3 判据需要单一映射）。

### 3.3 与 `mem.rs` / `ffi_mem.rs` 读路径的集成点

- `mem.rs`：`SubKind`（`:33-58`）已含 `BitMapped=0/ByteMapped=1`；`BlockImage::resolve`（`:224-277`）已保留 mapped span 类型（纯算术、不改）。新增 `mem_mapped.rs` 模块持有 scheme 解码、`map_offset/unmap_offset`、逐位读写、环检测栈、`add_no_wrap`，不改 `SubBlock`/`resolve` 形态。
- `ffi_mem.rs`：
  - `plan_spans`（`:758-825`）：mapped span 从「直接 `-12`」改为「若已注册 mapped 侧状态则交给新路径，否则仍 `-12`」；保留 `unrouted`/深链偏移的 `-12` 原义。
  - `cross_read_checked`（`:1741-1848`）：首子块为 mapped 时（`:1782-1791`）不再立即 `NOT_SERVED`，改为调用 `gn_mem_mapped_get` 续读；`-12` 兜底逻辑（`:1800-1802`）保留给未注册情形。
  - `put_image`（`:610-649`）：在 `generation++` 与清 `block_addr/span_keys/file_bytes_chains`（`:638-643`）处同步清空/重建 mapped 侧状态。
  - `image_chain_ids`（`:528-535`）：mapped 无链，保持不收集；侧状态随推送而非镜像。
- `mem_addr_index.rs`：`find_block_for_read`（`:420-430`，crate internal）与 `gn_mem_find_block`（`:432-456`）可直接用于源块解析，flags bit0=mapped/bit1=initialized/bit2=signed（`:385-396,:427-429`），**无需新增地址→块 ABI**。
- Java 桥：`NativeMemoryView` 新增 `GN_MEM_MAPPED_*` 常量、`describe()` 增 `-20..-23` 分支（`NativeMemoryView.java:2345-2371`），`GN_CROSS_READ_NOT_SERVED=2`（`:258`）语义不变；`MemoryBlockDB` 的 `rejectMappedRead/Write`（`:516-532`）与 `isNativeReadAvailable/canRouteToNative`（`:641-693`）按 §4.4 顺序解除。

### 3.4 数据结构操作与 C4 的关系（关键交叉点）

- `mem_struct.rs:899` 的错误谓词与 `:1049-1053` 抹字段：按 §2.7 修正；1:1 判据用 `data1==0`（或解出 m=s=1），非 1:1 保持拒绝。新 tail 行的 encodedAddress 由 **C4 的 overlay 编码器**推进，C5 复用同一编码面，禁止两处各写一份编码逻辑。
- `row_codec_memory.rs:414-423` 的 `gn_mem_sub_block_plan` 对非 BUFFER kind 恒定 `data2=data2_base`：Java `MemoryBlockDB`（`:1381,:1435`）把大 mapped 块切成多个子块时，每段 `data2` 需按该段在源上的偏移推进 encodedAddress。C5 需给 planner 增加「mapped kind 的 data2 递进」参数（append-only：新增函数或新标志位，不改旧签名），并与 C4 编码器共用。
- 删除/重建：`TO_INITIALIZED/TO_UNINITIALIZED/REMOVE` 计划提交后须触发 mapped 侧状态重建（`mirror_action=RELOAD*`），保证 `find_block_for_read` 与侧状态同代际，避免读到悬空映射。

---

## 4 单元拆分 C5a / C5b / C5c / C5d / C5e

建议顺序：**C5a（语义与 ABI 骨架）→ C5b（结构操作，依赖 C4）→ C5c（读写服务与重入）→ C5d（壳接线与守卫解除）→ C5e（对拍、闸门改判、无 JVM 证据）**。C5a/C5b 可并行准备但同批评审（共用编码面）。

| 单元 | 范围 | 依赖 | O 判据 | 红绿要点 |
|---|---|---|---|---|
| **C5a** | `-20..-23` 错误码、`GnMemMappedSub`、scheme encode/resolve/unmap 纯函数、`mem_mapped.rs` 骨架、ABI version bump 提案 | C2（回退处置定形）、C4（编码器接口） | O1/O2/O3 | 纯函数先红：非法比例、129 归一化、正/反映射边界逐例红→绿 |
| **C5b** | 结构操作：split（1:1 接受＋data2 递进）、join/delete/remove、init/uninit、sub_block_plan mapped 递进；修 `mem_struct.rs:899` 谓词与 `:1049-1053` | C4（overlay 编码器落地）、C5a | O1/O2/O3/O5 | 1:1 split 红（现返回 -2）→绿；非 1:1/bit 保持拒绝；尾行字段不丢 |
| **C5c** | 读写服务与重入：`plan_read/plan_write/cross_read_checked` 接 mapped、双向写检查、环检测 `-21`、越界 `-23` | C5a、U2/U3（地址→块/跨块读） | O2/O3 | 构造自映射红→`-21`；`test.slow` 读写对拍；`NOT_SERVED` 不再回 Java |
| **C5d** | 壳接线：`NativeMemoryView` 负码映射、`MemoryBlockDB` 路由解除守卫、克隆/创建路径、事件与代际 | C5a–C5c、C2 | O2/O3/O5 | 先红（守卫仍在→失败）后绿（守卫按 §4.4 顺序移除）；开关关行为不变 |
| **C5e** | 对拍、闸门改判、无 JVM 证据、台账回填 | C5a–C5d、C3（证据工具） | O1/O2/O5 | 构造语料＋`test.slow` 全绿；闸门改判须 owner 签字 |

### 4.1 红绿测试矩阵

| # | 用例 | 来源 | 期望（红→绿） | O |
|---|---|---|---|---|
| T1 | `ByteMappedMemoryBlockTest.testCreateNewBlock1to1`（`:69-135`） | test.slow | 绿后 1:1（enc=0 与 129）读写逐字节等于 oracle | O2 |
| T2 | `testCreateNewBlock1to2`（`:138-204`）、`testCreateNewBlock2to4`（`:207-276`） | test.slow | 比例正/反映射、非映射字节归属（`put[1,2,3,4]@0x1040` → `[1,-2,2,-4]`）一致 | O2 |
| T3 | `testCreateNewBlock2to4Overlay`（`:279-358`） | test.slow | overlay 空间 mapped 语义一致（地址空间边界不串） | O2 |
| T4 | `testNoUnderlyingMemory`（`:361-375`） | test.slow | 建块成功；读抛 `MemoryAccessException`（源缺失） | O3 |
| T5 | `BitMappedMemoryBlockTest.testGetByte/testPutByte`（`:105-129`） | test.slow | LSB-first `0xAA→0,1,0,1...`、置位/清位一致 | O2 |
| T6 | `MemoryWriteCheckTest` / `checkMemoryWriteMappedBlock` 双向递归 | test.slow/单测 | 写 mapped 递归源块权限；写源块影响 mapped 视图 | O2/O3 |
| T7 | 自映射 / 交叉成环构造语料 | 新建 | native `-21`、壳侧确定异常（oracle 未抛→登记差异） | O3 |
| T8 | 比例边界 `127:127`、非法 `0:0/128:1/3:2` | 新建 | 合法可读写；非法 `-22` | O2/O3 |
| T9 | `addNoWrap` 溢出、源越界、`skipBack` nonMapped 归属 | 新建 | 溢出 `-23`；nonMapped 返回「无归属」；无部分写 | O2/O3 |
| T10 | 1:1 split（C4 归一后）与非 1:1/bit split | `MemoryMapStructureNativeTest` | 1:1 绿且尾段 encodedAddress 正确；其余拒绝 | O1/O2 |
| T11 | 全库 `.gbf/.prp` 逐字节对拍（DA186 Q4 掩码口径） | C3 工具 | 含 mapped 语料两库掩码后逐字节相等 | O5 |
| T12 | 真库 `dbdump --verify` + `verify-nojvm-read.ps1` | C3 工具 | mapped 语料可无 JVM 读出且等于 oracle | O5 |

判据口径：Gradle 退出码不作判据，取 `TEST-*.xml` 的 `tests/failures/errors/skipped` 四元组（`closeout-spec.md` §7）。先红后绿按 `rust-core-boundary-contract.md` §1.2。

### 4.2 无 JVM 证据

- 工具：复用 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`；**不得用 Java 进程输出冒充无 JVM 证据**（DA83 口径）。
- 造语料：用测试树 `test.slow` 离线生成含 mapped 的小 `.gbf`：byte-mapped enc∈{0,129,1:2,2:4,127:127}、bit-mapped 位型 `0b1000_0001`、自映射环、源缺失；记 `subType/mappingScheme/mappedAddress` 到证据目录 `schema.json`。
- 三方对拍：Java oracle（`MemSliceOracle` / `block.getBytes(long)`）↔ JNI/native 新 ABI ↔ 无 JVM `dbdump --verify`，比 `bytes`、异常类型与时机（O2/O3）。证据落 `docs/programdb/evidence/rust-core/c5/`，含 `run-cmd.txt`、`java.json`、`native.json`、`nojvm.json`、`compare.txt`、`gate.txt`。
- 停车：若 `verify-nojvm-read.ps1` 不支持 mapped schema，先扩工具（仍只读）并单列证据。

### 4.3 壳侧显式失败守卫解除步骤（C5d，严格顺序）

1. 确认 C5a–C5c 内核能力就绪、ABI version 已 bump、`-20..-23` 映射已登记；否则守卫不得动。
2. 先扩 `NativeMemoryView.describe()` 与常量表（纯 append），跑 `MappedBlockExplicitFailureTest` 仍绿（此时守卫在，行为不变）。
3. 解锁 `MemoryBlockDB`：`isNativeReadAvailable/canRouteToNative`（`:641-693`）把 mapped 从「强制 Java」改为「按侧状态可路由」；`rejectMappedRead/Write`（`:516-532`）从无条件抛改为「侧状态缺失或负码时抛」；先跑 oracle 对拍绿，再删守卫体。
4. 解锁 `MemoryMapDB`：`rejectMappedSubBlocks()`（`:107-112`）从 product 路径撤除，仅保留测试位对 `createBitMapped/ByteMapped`（`:1197,1230`）与 clone（`:1286`）的保护语义；创建时序（fit check 先于 DB 写）不变。
5. `canRouteWriteToNative`（`:835-854`）纳入 mapped 写；`MemoryMapDB.getBytes` 的 `NOT_SERVED` 续读分支（`:1819-1823`）改为内核续读，`getBytesJava` 仅测试树可达（DA186 Q1=a）。
6. 每步前后各跑一遍 `check-l1-mem-mapped-zero.ps1`（当前口径）与 `TEST-*.xml` 四元组；步骤 3–5 期间闸门必须仍按旧口径绿，直到 C5e 经 owner 裁定改判。
7. 全程不碰 `mappedOracleForTests` 的默认值（false）、不碰 `ghidra.db.nativeMem.enabled` 默认值（false）。

### 4.4 mapped 闸门改判要点（C5e，须 owner 裁定）

- 现状 `check-l1-mem-mapped-zero.ps1`：判定式 `pass = (mapped.Count==0) && (unknown.Count==0) && (blocks.Count>0)`（`:59`），`subType 0/1 → FAIL`（`:48,54,117-120`）。它是**负向闸门**，只证明「当前语料不依赖 mapped」，不能证明能力。
- 下沉后该脚本会**必然转红**（构造语料含 mapped），因此必须改判，但**不得自行放宽**：
  1. 保留「unknown subtype 不在 {0,1,2,3,4} → FAIL」与「blocks>0」两条硬判定；
  2. 把「mapped 出现即 FAIL」改为「mapped 出现时校验其 mapped 侧状态与 oracle 对拍结果一致」，即把负向闸门升级为正向能力闸门；
  3. 保留 `-SelfTest` 负控，并新增「mapped 存在但无对拍证据 → FAIL」用例；
  4. 旧语料（mapped=0）与新语料（mapped>0）分开记录，`mapped-gate.json` 增 `mode=negative|positive` 字段；
  5. 改判前后须 owner 签字（DA176 两步裁定明写闸门是「现在一步」产物；收口改判属裁定变更）。**在签字前，C5 实现的任何提交都不得修改该脚本或其判定结果。**

---

## 5 需 owner 裁决的点

| # | 裁决点 | 选项 / 影响 | 建议 |
|---|---|---|---|
| **M-DEC-1** | mapped 源地址如何进内核（§3.2 方案 a/b） | (a) 壳侧解码传 `(space_id,offset)`：编组层改动小、不新增 key ABI；(b) 内核解 AddressMap key：需内核 address_map 反查能力、触及 DA123 route C | **(a)**；与 `GnMemBlockDesc` 现有字段一致 |
| **M-DEC-2** | `GN_ABI_VERSION` minor bump 到 `0x0001_0004` | 现值 `0x0001_0003`（DA182）。新增导出/结构/错误码属 add-only，但版本必须升；(2) 不升则 ABI 探测无法区分能力 | **升 minor 到 `0x0001_0004`**，与 DA182 同型 |
| **M-DEC-3** | bit-mapped 位序 | oracle 源码 LSB-first 已定；旧任务措辞「MSB 先」 | 以源码为准 **LSB-first**；若坚持 MSB 须先改 oracle 另立单 |
| **M-DEC-4** | mapped=0 闸门改判（§4.4） | 负向闸门→正向能力闸门，属 DA176「现在一步」口径变更 | **owner 签字后**执行；签字前不改脚本 |
| **M-DEC-5** | `-20` 精确语义边界（与 `-12` 分工） | 统一为「未注册/未实现」兜底 vs 多义 | 单一映射：`-12`＝旧路径不服务，`-20`＝新路径能力缺失 |
| **M-DEC-6** | C4/C5 编码面归属 | DA186 Q2=a 已裁补 overlay 编码；两单元共用，谁持编码器 | 编码器落 C4、C5 复用，禁止双写 |
| **M-DEC-7** | 环检测 O3 差异登记 | oracle 构造未抛 `Cyclic Access`，native 显式 `-21` | native 正确行为为准，登记 oracle 差异，不改 oracle 源码；owner 确认 |

---

## 6 风险与停车条件

1. **C4 未定形则 C5b 不得开工**：split/编码面共用，谓词修正与尾段 data2 递进依赖 C4 的编码器（DA186 Q2=a）。
2. **C2 未定形则对拍对象含回退路径**：`getBytesJava`/`tryNativeStructure` false 分支须先按 DA186 Q1=a 处置，否则 C5 的 O2 结论失真（closeout §2）。
3. **源缺失时序**：建块不校验源存在，内核不得在 register 时因源块缺失拒绝；否则 `testNoUnderlyingMemory` 红。
4. **`-12`/`-20` 双重含义**：若分派不清，O3 无法给出单一异常映射，停车。
5. **代际漂移**：mapped 侧状态必须与 `put_image`/`detach` 的 `generation++` 同代际重建，否则 `find_block_for_read` 命中旧映射，产生静默错读（O2 红）。
6. **开关被顺手翻转**：新 ABI 仅在显式调用/测试注入时生效；回归校验 `nativeMem.enabled` 与 `mappedOracleForTests` 默认值未变。
7. **未取证项**：真实含 mapped 的现网 `.gbf`（当前只有构造语料）；环映射现网频次；`test.slow` 在 Windows/pwsh 下的实际四元组输出（本文只列用例、未跑）。

---

## 7 精确事实清单（file:line，2026-12-16 工作树）

| 主题 | 事实 |
|---|---|
| 裁定 | `t1-ls1-closeout-spec.md:55,80,109,112,118`；`t1-ls1-memory-spec.md:53,69,101`；`t1-target-spec.md:376-379`（DA186 Q1/Q2） |
| 壳侧守卫 | `MemoryMapDB.java:96-112,1191-1262,1277-1311`；`MemoryBlockDB.java:503-532,641-693,835-854`；`MemoryMapDBAdapterV3.java:206-230,320-341` |
| 比例编码 | `ByteMappingScheme.java:32-34,43-56,113-127,159-171,186-207,221-260,273-298,307-314,326-329` |
| 读写/重入 | `ByteMappedSubMemoryBlock.java:37-46,63-145,147-203`；`BitMappedSubMemoryBlock.java:34-40,53-163,166-183`；`MemoryMapDB.java:690-771,2438-2499,2739-2781` |
| 测试 | `ByteMappedMemoryBlockTest.java:69,138,207,279,361`；`BitMappedMemoryBlockTest.java:76,89,105,117` |
| 内核现状 | `ffi_mem.rs:185-225,252-260,278-285,307-342,495-514,528-535,610-649,669-721,758-899,914-951,1604-1628,1714-1848`；`mem.rs:33-73,96-102,148-193,224-277`；`mem_struct.rs:116-141,877-1137`；`mem_addr_index.rs:385-456`；`row_codec_memory.rs:9-10,51-70,277-297,318-370,374-428`；`lib.rs:52` |
| 头文件 | `ghidra_native_db.h:749-774,2229-2359,2462-2463`；`NativeMemoryView.java:117,258,2345-2371` |
| 闸门 | `docs/programdb/tools/check-l1-mem-mapped-zero.ps1:33-69,71-90,93-130`；`u6/logs/mapped-gate.json`；`u6/CONTRACT.md:1-53` |

> 本文只创建 `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md`。文中所有「新增/修改」均为后续实施的设计说明，不代表本文已改动任何源码、测试、头文件、开关、既有文档或门禁判定。
