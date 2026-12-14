# T1 LS-1 U6（A11 mapped 子块）设计文档

日期：2026-12-14（Asia/Tokyo）
状态：**设计草案（只写文档，不改源码/测试/头文件/开关/`.gbf`）**
依据：`t1-ls1-memory-spec.md` §1.1/§1.3/§3/§6 Q1、`t1-foundation-spec.md`、`l2-slice-memory-design.md`、`../inventory/2026-12-14-ls1-memory.md` A11 行与 §5；DA176（`../decision-log-da153-slices.md`）。
路径约定：所有路径均相对仓库根；本文中的“映射/Mapping”特指 `MemoryBlockType.BYTE_MAPPED` 与 `MemoryBlockType.BIT_MAPPED` 子块，不含普通 `FileBytes` 分层缓冲。

---

## 1 范围与不做的边界

### 1.1 两步边界（DA176）

| 步 | 目标 | 本设计允许的改动面 | 判据 |
|---|---|---|---|
| **现在（便宜）** | 把 mapped 从“静默走 Java”变成**显式失败**；把“语料 mapped=0”固化为可重复回归闸门；登记债务 | 壳侧产品路径的失败点（创建点 + 读写点）、绕开这些失败点的回归闸门脚本、债务登记文档 | 产品路径创建 mapped 抛 `UnsupportedOperationException`；读/写 mapped 抛 `MemoryAccessException`（O3）；回归闸门对 mapped>0 报 FAIL（O2） |
| **T1 收口前** | 把 A11 的映射语义下沉为 Rust 内核能力 | append-only ABI（新函数/新结构/新错误码）、内核实现、Java 侧接线、`test.slow` 与构造语料对拍 | `ByteMappedMemoryBlockTest` 相应用例在 Java/JNI/native 三腿一致（O2/O3）；无 JVM 证据脚本可读 mapped 语料 |

两步的**分界线**是“是否已有产品可服务的 mapped 能力”：在收口前，mapped 在壳侧只能失败，不能因回退到 `MemoryBlockDB` 的 Java `SubMemoryBlock` 实现而悄悄工作；收口后，mapped 由内核经新增 ABI 服务，Java 侧不再持有语义实现。任何“先用 Java oracle 顶上产品路径”的方案都违反硬约束，**不得采用**。

### 1.2 不做的边界

- 不改 `.gbf` 布局、不改子块记录 schema/列义；V3 `SUB_TYPE_BIT_MAPPED=0`、`SUB_TYPE_BYTE_MAPPED=1` 的落盘形态保持。
- ABI 只 **append-only**：现有 `gn_mem_attach`/`gn_mem_reload`/`gn_mem_get_into`/`gn_mem_put_into` 及其 `GnMemSub` 形态不变；不翻 `nativeL2*` / `GHIDRA_MIRROR_DEDUPE` 等开关默认。
- 不改 `ByteMappingScheme.java`、两个 `SubMemoryBlock.java`、`MemoryMapDB.java` 的 oracle 语义（它们只保留在测试树，作为对拍基准与源码事实），不在产品路径调用它们。
- 不实现 `A18 rebuild` 的产品路径，不接管 `A17` 增量镜像优化、`A19 key_type≠3` 点查（归 `UC-C2`）。
- 不把“现在”一步的显式失败当作终态；它是**先红**闸门，收口前必须“变绿”。

### 1.3 与 A03 / A05 的耦合

- **A03（地址→块解析）**：mapped 块自身是一个 `MemoryBlockDB`，对读/写点做显式失败必须从 `MemoryMapDB.getBlock(Address)` 结果出发；源地址重入时（`checkMemoryWriteMappedBlock` 递归到源块）依赖 A03 的命中集与键序语义。L2（A03）未完成前，本单元只保证“显式失败/闸门/债务”，不宣称重入语义已迁移。
- **A05（`getByte`/`getBytes(long)`）**：地基已判 `R`，是 mapped 字节流的下游客；本单元在收口前把 mapped 边沿从 A05 的常规 Buffer 路由中切出（返回 -12 或壳侧异常），收口后才让 A05 的 native 路由承接 mapped 语义。
- **A04（镜像 build/reload）**：mapped 子块当前不进镜像（`ffi_mem.rs` 的 `image_chain_ids` 只收 Buffer/FileBytes），新增 ABI 需与镜像的 attach/reload 接口平行扩展，但不得改现有 `GnMemSub`。

---

## 2 Java oracle 事实（源码核实，精确 file:line）

### 2.1 创建入口与持久化形态

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java:775-803` `createBitMappedBlock(String name, Address start, Address mappedAddress, long length, boolean overlay)`：`:783` 用 `mappedAddress.addNoWrap((length - 1) / 8)` 做源适配检查，`:791-792` 调 `adapter.createBlock(MemoryBlockType.BIT_MAPPED, name, start, length, mappedAddress, false, MemoryBlock.READ, 0)`。
- `MemoryMapDB.java:806-843` `createByteMappedBlock(String name, Address start, Address mappedAddress, long length, ByteMappingScheme byteMappingScheme, boolean overlay)`：`:812-818` 编码 scheme（null→0、1:1→0、否则 `getEncodedMappingScheme()`），`:823` 校验源适配，`:831-832` 调 `adapter.createBlock(MemoryBlockType.BYTE_MAPPED, ..., mappingScheme)`。
- `MemoryMapDB.java:858-888` `createBlock(MemoryBlock block, ...)`：`:868-874` 复用已有块的 type/scheme/mappedAddr，说明“mapped 克隆”也必须保持 scheme。
- `MemoryMapDBAdapterV3.java:203-219` `createBlock` 按 `MemoryBlockType` 分发；`:309-326` `createMappedBlock`：`:318` `encoded = addrMap.getKey(mappedAddress, true)`，`:319` `createSubBlockRecord(key, 0, length, type, mappingScheme, encoded)`；`:363-376` 写入 `SUB_INT_DATA1_COL`（scheme）/ `SUB_LONG_DATA2_COL`（mapped address key）。
- `MemoryMapDBAdapterV3.java:39-58` 列与 subtype 常量：`SUB_TYPE_BIT_MAPPED=0`、`SUB_TYPE_BYTE_MAPPED=1`、`SUB_TYPE_BUFFER=2`、`SUB_TYPE_UNINITIALIZED=3`、`SUB_TYPE_FILE_BYTES=4`。对应内核 `SubKind` 完全一致（`mem.rs:33-58`）。

### 2.2 ByteMapped 读写公式与重入保护

- `ByteMappedSubMemoryBlock.java:29-46` 构造：`:42-43` 从记录解出 `mappedAddress`，`:44-45` 从 `SUB_INT_DATA1_COL` 构造 `ByteMappingScheme`。
- 读：`ByteMappedSubMemoryBlock.java:62-80` `getByte`：`:71` `getMappedSourceAddress(mappedAddress, offsetInSubBlock)` → `:72` `memMap.getByte(sourceAddr)`；`:82-102` `getBytes` 委托 `byteMappingScheme.getBytes(memMap, mappedAddress, offsetInSubBlock, b, off, len)`。
- 写：`:104-123` `putByte`：`:113` 同式正映射 → `:114` `memMap.setByte(sourceAddr, b)`；`:125-145` `putBytes` 委托 `byteMappingScheme.setBytes(...)`。
- 比例编码：`ByteMappingScheme.java:26-56`（`0` = 1:1 兼容态）、`:59-70`（`(mappedByteCount, mappedSourceByteCount)`，值域 1..127）、`:79-98` 字符串、`:307-314` `validateMappingScheme`（`1..0x7F`、`mapped<=source`）、`:326-329` `(dest << 7) | (src & 0x7F)`、`:336-355` 逆解包。
- 正映射 `getMappedSourceAddress` (`ByteMappingScheme.java:159-171`)：1:1 时 `srcBase+offset`；非 1:1 时 `src = srcCount * (offset / destCount) + (offset % destCount)`，`addNoWrap` 防溢出。这把“目标块偏移”变成“源内存绝对地址”。
- 反映射 `getMappedAddress` (`ByteMappingScheme.java:186-207`)：`dest = destCount * (srcOffset / srcCount)`；若 `srcOffset % srcCount < destCount` 则 `dest += mod`；否则 `skipBack=false` 时 `dest += destCount`，越出块尾返回 `null`，`skipBack=true` 则退回上一个映射字节。非映射字节的归属由此决定（O2）。
- 批量读/写 `getBytes`/`setBytes`（`ByteMappingScheme.java:221-260`、`:273-298`）：按 `mappedByteCount` 连续段搬运，跳过 `nonMappedByteCount = src-dest` 个字节；`:229-230` 明确“把未映射字节一并批量读后过滤”。
- 地址重入：`ByteMappedSubMemoryBlock.java:65-67`/`:89-91`/`:108-110`/`:132-134` 的 `ioPending` 用于检测同一子块递归访问；`MemoryMapDB.java:398-426` `checkMemoryWriteMappedBlock` 把 mapped 写翻译成对源块的递归 `checkMemoryWrite`（`:421-425`）。mapped 指向自身块形成环时由 `ioPending` 报 `Cyclic Access`；指向其他块时写入的合法性由被指向的块决定（包括它自身是否 mapped），不是对 mapped 块写权限的简单判断。注意源码中 `new MemoryAccessException("Cyclic Access")` 未 `throw`（`ByteMappedSubMemoryBlock.java:66`、`:90`、`:109`、`:133`；`BitMappedSubMemoryBlock.java:82`、`:104`、`:127` 同型），这是**oracle 现状的事实**，设计必须记录“不照抄这个遗漏”：native 侧应显式返回确定的错误码（见 §5），用 O3 用例固定差异。

### 2.3 BitMapped 逐位路径与位序（与任务书措辞的冲突）

- `BitMappedSubMemoryBlock.java:29-40` 构造（`:38-40` 解出 `mappedAddress`）；`:47-50` 持久化 subtype；`:70-73` `getMappedRange` 的源字节跨度是 `(subBlockLength - 1) / 8`。
- 读：`:53-68` `getByte` → `:145-149` `getBitOverlayByte`：源地址 `mappedAddress.addNoWrap(blockOffset / 8)`；返回 `(byte)((b >> (blockOffset % 8)) & 0x01)`。即 **bit 0 = 源字节最低有效位（LSB-first）**。
- `:75-97` `getBytes` 逐字节循环调用 `getBitOverlayByte`。写：`:100-117` `putByte` → `:152-162` `doPutByte`：`mask = 1 << (bitIndex % 8)`，入参非 0 置位、为 0 清位；`:119-143` `putBytes` 逐字节循环。
- 重入：`:55-57`/`:81-83`/`:103-105`/`:126-128` 同 `ioPending` 机制；源码同样存在 `new MemoryAccessException("Cyclic Access")` 未抛出的遗漏（`:82`、`:104`、`:127`）。
- **冲突说明**：任务书要求核“bit-mapped 逐位序（MSB 先）”，但当前 oracle 源码是明确的 LSB-first（`:149`、`:155`）。本设计以可执行的源码为准：native 必须复刻 LSB-first；在 O2 对拍用例中固定源字节 `0b1000_0001` 的 bit0/bit7 输出，若 owner 的真实意图是 MSB-first，则应先改 oracle 并另立变更单，不能用 native 单方面“纠正”。

### 2.4 慢测试位置与用例名

- `Ghidra/Features/Base/src/test.slow/java/ghidra/program/database/mem/ByteMappedMemoryBlockTest.java:31` class；`:39-54` setUp；`:67` `testCreateNewBlock1to1`；`:136` `testCreateNewBlock1to2`；`:205` `testCreateNewBlock2to4`；`:277` `testCreateNewBlock2to4Overlay`；`:359` `testNoUnderlyingMemory`。
- 同目录 `BitMappedMemoryBlockTest.java:33` class；`:74` `testCreateNewBlock`；`:87` `testNoUnderlyingMemory`；`:103` `testGetByte`；`:115` `testPutByte`。本单元验收以 ByteMapped 的五个用例为主，BitMapped 为必补的对拍（任务书只点名前者，但 A11 覆盖两者）。

---

## 3 Rust 现状与 Java `NativeMemoryView` 的 mapped 行为

### 3.1 内核：kind 枚举与“never served”

- `native/ghidra-native/src/db/mem.rs:20-32` 注释列 V3 子块类型；`:33-58` `#[repr(u8)] enum SubKind { BitMapped=0, ByteMapped=1, Buffer=2, Uninitialized=3, FileBytes=4, Unrouted=5 }`；`:60-74` `from_u8`；`:89+` chain_base 语义。
- `native/ghidra-native/src/db/ffi_mem.rs:224-257` `#[repr(C)] GnMemSub { kind:u32, chain_id:i32, byte_len:i64, block_offset:u64, chain_base:u64 }`：`:236-240` kind 只解释为 0..4；`:470-490` `image_chain_ids` 只收 Buffer/FileBytes，注释明确“mapped kinds are never served by this ABI”。
- `ffi_mem.rs:195` `GN_MEM_NOT_IN_BLOCK = -12`；`:342-345` 对应 `not_in_block()`；`:737-745` `plan_read` 遇 BitMapped/ByteMapped 返回 -12；`:1017-1019` `unreachable!("plan_read refuses mapped and unrouted spans")`。写路径 `gn_mem_put_into`（`:893`）同样不服务 mapped span。
- 现有导出：`ffi_mem.rs:621` `gn_mem_attach`、`:632` `gn_mem_reload`、`:647` `gn_mem_detach`、`:893` `gn_mem_put_into`、`:1044` `gn_mem_get_into`、`:1132` `gn_mem_file_bytes_hits`、`:1198` `gn_mem_set_block_addr`、`:1242` `gn_mem_set_span_keys`、`:1301` `gn_mem_initialized_generation`、`:1384` `gn_mem_initialized_iter`。ABI 版本 `native/ghidra-native/src/lib.rs:24-32` 为 `GN_ABI_VERSION=0x0001_0001`（v1.1）。错误码基线见 `native/ghidra-native/include/ghidra_native.h:34-38`：`GN_E_IO=-1`、`GN_E_ILLEGAL_ARG=-4`、`GN_E_BAD_HANDLE=-100`、`GN_E_INTERNAL=-101`、`GN_E_ABI=-102`。

### 3.2 Java 桥：现状是“负码直通”，没有 Java 语义兜底

实际文件是 `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`（不是 `ghidra.program.database.mem` 包）：

- `:108-112` `GN_MEM_NOT_IN_BLOCK=-12`，注释明确用于 mapped sub-block。
- `:310-334` `SubSpec`（`chainBase` 仅 wire 使用）。
- `:438-455` `getInto` 文档：mapped span 返回负码；`:502-520` `putInto` 文档：mapped 被 -12 拒写。
- `:842-859` `describe(-12)` → `"bytes are not served by this image"`。
- 结论：当前 Java 桥对 mapped 的行为是**返回 -12 并由上层决定是否回退**；产品侧若存在回到 `MemoryBlockDB` 的 Java `SubMemoryBlock` 路径，就能“悄悄工作”。“现在”一步必须切断这条回退，在壳侧明确抛异常（§4），而不是依赖 `NativeMemoryView` 的负码。

---

## 4 “现在”一步的实现设计

### 4.1 壳侧显式失败点

| 失败点 | 建议落点（实现时再定最终文件） | 条件判定 | 异常类型 / 消息 |
|---|---|---|---|
| 创建点 | `MemoryMapDB.java:775-803`（`createBitMappedBlock`）、`:806-843`（`createByteMappedBlock`）入口；`MemoryMapDBAdapterV3.java:309-326` `createMappedBlock` 作为兜底 | 入参 type ∈ {BIT_MAPPED, BYTE_MAPPED}，或 adapter 层 `SUB_TYPE_*=0/1` | `UnsupportedOperationException("T1: mapped sub-blocks are not supported in the product runtime (A11/U6)")`；O3 固定异常类型与时机（在任何 DB 写入之前） |
| 单点读 | `MemoryBlockDB.java:544-560` `getByte(long)`、`:562-594` `getBytes(long,...)` 进入 `subBlock.getByte/getBytes` 前 | `subBlock instanceof BitMappedSubMemoryBlock \|\| subBlock instanceof ByteMappedSubMemoryBlock`（或 `isMapped()` 但其子类需要细分） | `MemoryAccessException("T1: mapped sub-block read is not served by the native memory runtime")`（受检异常与 Java oracle 同型，O3） |
| 单点写 | `MemoryBlockDB.java:459-467` `putByte(Address,byte)`、`:474-487` `putBytes(Address,...)`：在 `:463`/`:479` 的 `checkMemoryWrite` 之前/之后判 mapped 并在进入子块写前失败 | 同读判定 | `MemoryAccessException("T1: mapped sub-block write is not served by the native memory runtime")` |
| 重入写 | `MemoryMapDB.java:398-426` `checkMemoryWriteMappedBlock` 是 oracle 语义，只保留测试树；产品路径不调用它 | 源块若也是 mapped，则由源块的壳侧失败点再次拒绝 | 同上；禁止递归回退到 Java `SubMemoryBlock.putByte` |

实现约束：异常要在**写发生之前**抛出（O3：时机也要相同），不能先写一半再失败；消息固定便于日志/闸门断言；不使用 `System.err` 等副作用；不改任何开关默认。壳侧失败后 `fireBytesChanged`（`MemoryBlockDB.java:465`/`:484`）自然不会触发，事件语义与 O6 不冲突。

### 4.2 mapped=0 回归闸门固化

已有工具：`docs/programdb/tools/run-l1-mem-slice.ps1` 调 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemSliceOracle.java`，输出 `docs/programdb/evidence/l1-mem/20261207-filebytes-native-gate/mem-slice-on.json`。该 JSON 的 `block.subType` 只有 4（FileBytes），`source.subType` 只有 2（Buffer）与 4（FileBytes），mapped 的 0/1 **从未出现**，因此是负向闸门：不能证明映射正确，只能证明当前语料不依赖它。

固化方案（不改已有脚本；新脚本只新增）：

1. 新建 `docs/programdb/tools/check-l1-mem-mapped-zero.ps1`（或同目录 `*-mapped-gate.ps1`），复用 `run-l1-mem-slice.ps1` 的 `Read-Normalized`（`:224-255`）读取同一证据 JSON，或直接在脚本内再跑 `MemSliceOracle` 到临时目录（用 `-EvidenceDir` 隔离，避免覆盖 `20261207` 基线）。
2. 判定：收集所有 `blocks[*].subType` 与 `sources[*].subType`，出现 `0` 或 `1` 即 FAIL（消息固定：`mapped subtype present; A11/U6 gate violated`）；全部 ∈ {2,3,4} 且 `gate.pass=true`（原脚本 `:298-300` 的六项条件）才 PASS。
3. 输出追加到 run-summary 旁的新文件 `mapped-gate.json`（字段：`corpus`、`mappedSubBlocks=0`、`observedSubTypes`、`gatePass`、`timestamp`），供后续 CI 轮询；不修改 `run-summary.json`（`:301-330`）与 `gate-command.txt`（`:331-345`）。
4. 触发时机：语料重生成、任何 mem 子块相关改动前后各跑一次（先红后绿契约：`rust-core-boundary-contract.md:26-28`）。
5. 负向自检：脚本构造一条包含虚拟 `subType=0/1` 的最小 JSON 喂给判定函数，必须 FAIL；否则视为闸门失效。

### 4.3 债务登记落点

- 在 `docs/programdb/design/l2-slice-memory-design.md` 的债务表（§11.10，`:352-364` 六列表“债务/现状/当时依据/谁会踩到”）新增一行：`A11/U6 mapped 子块` / 现状“壳侧显式失败、内核 -12，无产品能力” / 依据“DA176 两步裁定 + mapped=0 闸门 PASS” / 谁会踩到“含 mapped 子块的 `.gbf` 与 `createByteMappedBlock`/`createBitMappedBlock` 调用者”。本设计只登记落点，不改该文件。
- 在 `docs/programdb/STAGE-INDEX.md` §4.1 `LS-1` 行（`:214-215`）与 `docs/programdb/design/t1-ls1-memory-spec.md` §9.2 终态归属表补一条“A11 现在=显式失败，终态=T1 收口前下沉内核”，与 A18 的登记形态对齐。
- 在决策日志索引 `docs/programdb/decision-log.md` 的 DA176 行加“U6 债务登记”指针（与 DA113–DA118 的指针写法一致）。

---

## 5 “T1 收口前”一步：append-only ABI 草案与实现落点

### 5.1 设计原则

- 现有 `GnMemSub` 与 `gn_mem_attach/reload/get_into/put_into` 一个字节都不改；新增结构体、新函数与错误码，ABI 版本从 `0x0001_0001` 递增（由实现时按 `gn_abi_version` 规则定稿）。
- Java 侧 oracle 仅作对拍基准；产品能力由 native 路径提供，`plan_read` 不再对 mapped 返回 -12（仅对新的 mapped span 走专门实现），`unreachable!` 分支保留处理非法/unrouted 组合。
- 不做 `.gbf` schema 变更：mapped 的 `mappingScheme` 与 `mappedAddress` 仍来自现有 SUB 行（§2.1），新 ABI 把这两个值作为参数传入。

### 5.2 新增数据结构（草案）

```c
/* append-only：不修改既有 GnMemSub；新增结构独立命名 */
typedef struct GnMemMappedSub {
    uint32_t kind;            /* 0=BIT_MAPPED, 1=BYTE_MAPPED；与 SubKind 数值一致 */
    uint32_t flags;           /* 保留 0 */
    int64_t  block_id;        /* 所属 Memory Blocks 行 id */
    int64_t  sub_index;       /* 块内子块序号 */
    uint64_t sub_offset;      /* 子块在块内字节偏移 */
    uint64_t sub_length;      /* 子块长度（bit-mapped 为位数） */
    uint64_t mapped_base;     /* 源内存地址键（addrMap key），bit/byte 共用 */
    uint32_t mapping_scheme;  /* byte-mapped 的 14-bit packed；bit-mapped 为 0 */
    uint32_t reserved;
} GnMemMappedSub;
```

配套：新增错误码（在 mem 子码空间 append，不与 `GN_E_*` 全局码冲突）：

- `GN_MEM_MAPPED_UNSUPPORTED = -20`：收口前 product 路径显式失败（与 §4.1 对齐；也可由壳侧直接抛 Java 异常）。
- `GN_MEM_MAPPED_CYCLE = -21`：映射重入成环（native 检测，替代 Java 未抛出的 “Cyclic Access”）。
- `GN_MEM_MAPPED_BAD_SCHEME = -22`：比例越界/不合法（对应 `ByteMappingScheme.validateMappingScheme`）。
- `GN_MEM_MAPPED_OVERFLOW = -23`：`addNoWrap` 溢出或源偏移越界。

### 5.3 新增函数（草案）

| 函数 | 作用 | 失败语义 |
|---|---|---|
| `gn_mem_mapped_attach(bm:u64, subs:*const GnMemMappedSub, count:i32) -> i32` | 为已有 block 建立 mapped 子块运行时状态（幂等：重复 attach 更新同一组） | 非法 kind/scheme → `GN_MEM_MAPPED_BAD_SCHEME`；环形映射 → `GN_MEM_MAPPED_CYCLE`；返回负码时置 `gn_last_error` |
| `gn_mem_mapped_get(bm:u64, block_id:i32, offset:u64, dst:*mut u8, len:u64) -> i64` | 按映射公式产出目标块字节；bit-mapped 返回 0/1 字节序列 | mapped span 由新实现服务；环 → `GN_MEM_MAPPED_CYCLE`；溢出 → `GN_MEM_MAPPED_OVERFLOW` |
| `gn_mem_mapped_put(bm:u64, block_id:i32, offset:u64, src:*const u8, len:u64) -> i64` | 按映射公式写回源块；bit-mapped 逐位置位/清位 | 源块不可写 → `MemoryAccessException` 对应的既有 mem 码；环/溢出同 get |
| `gn_mem_mapped_scheme_encode(dest:u32, src:u32, out:*mut u32) -> i32` | 纯函数：实现 `(dest<<7)|(src&0x7F)` 与校验 | 非法比例 → `GN_MEM_MAPPED_BAD_SCHEME` |
| `gn_mem_mapped_resolve(bm:u64, block_id:i32, offset:u64, out_addr:*mut u64) -> i32` | 暴露 `getMappedSourceAddress` 的正映射（供 A03 地址→块校验与日志） | 溢出 → `GN_MEM_MAPPED_OVERFLOW` |

### 5.4 Rust 实现落点

- 新文件 `native/ghidra-native/src/db/mem_mapped.rs`（或 `db/ffi_mem_mapped.rs`）：`ByteMappingScheme` 等价结构（dest/src 1..127、packed 14-bit）、`map_offset`/`unmap_offset`（§2.2 两条公式）、bit-mapped 逐位读写（§2.3 LSB-first）、环检测（访问栈/代际计数）、`add_no_wrap` 边界检查。
- `native/ghidra-native/src/db/ffi_mem.rs` 只新增导出与 `#[repr(C)]` 结构（不改既有函数体）；`plan_read`/`plan_write` 增加“若 span 已由 `mapped_attach` 注册则走新路径”的分派，原 `-12` 保留给未注册的 mapped span。
- `native/ghidra-native/src/lib.rs` 递增 `GN_ABI_VERSION`；`include/ghidra_native.h` append-only 新增声明/错误码注释（本文不改）。
- Java 侧接线落点：`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java` 新增对 `GN_MEM_MAPPED_*` 的 JNI 方法对（`:108-112` 的错误码表 append `-20..-23`、`SubSpec` 不变）；壳侧 `MemoryBlockDB` 的失败点（§4.1）改为调用新 ABI，失败仍保留异常类型（O3）。

---

## 6 先红后绿用例清单 + O 判据映射（O2/O3）

### 6.1 先红（现在一步必须失败/被闸门拦住）

| # | 用例 | 期望“红”结果 | 判据 |
|---|---|---|---|
| R1 | `MemoryMapDB.createByteMappedBlock(...)` 在壳侧调用 | `UnsupportedOperationException`，消息含 `A11/U6`，且 DB 未写入 | O3（异常类型 + 时机） |
| R2 | `MemoryMapDB.createBitMappedBlock(...)` 在壳侧调用 | 同 R1 | O3 |
| R3 | `getBytes(Address, mappedBlockRange)` 经产品路径 | `MemoryAccessException`，消息含 `not served` | O3 |
| R4 | `putBytes(Address, mappedBlockRange)` 经产品路径 | 同 R3，且源块字节未变化 | O3 + O2（无副作用） |
| R5 | `check-l1-mem-mapped-zero.ps1` 喂入含 `subType=0/1` 的构造 JSON | FAIL（`mapped subtype present`） | O2（观测集取值） |
| R6 | 真实 `mem-slice-on.json` 跑闸门 | PASS（mapped=0 基线固化） | O2 |

### 6.2 后绿（T1 收口前）

| # | 用例（基于 `test.slow`） | 内核/Java 对拍点 | 判据 |
|---|---|---|---|
| G1 | `ByteMappedMemoryBlockTest.testCreateNewBlock1to1`（`:67`） | 1:1 packed=0，读写逐字节一致 | O2 |
| G2 | `testCreateNewBlock1to2`（`:136`，含 `:152` scheme 正映射、`:154-157` 读公式） | `1:2` 比例正/逆映射、非映射字节归属一致 | O2 |
| G3 | `testCreateNewBlock2to4`（`:205`） | `2:4` packed 与批量读过滤一致 | O2 |
| G4 | `testCreateNewBlock2to4Overlay`（`:277`） | overlay 块 mapped 语义一致 | O2 |
| G5 | `testNoUnderlyingMemory`（`:359`） | 无源内存时异常类型/时机一致（O3） | O3 |
| G6 | `BitMappedMemoryBlockTest.testGetByte/testPutByte`（`:103`/`:115`） | LSB-first 位序 + 置位/清位结果一致（§2.3） | O2 |
| G7 | 构造语料：mapped 指向自身块 | native 返回 `GN_MEM_MAPPED_CYCLE`，壳侧同类异常 | O3 |
| G8 | 构造语料：byte-mapped 比例 `127:127` / 非法 `0:0`、`128:1`、`3:2` | 边界合法读写 / `GN_MEM_MAPPED_BAD_SCHEME` | O2/O3 |
| G9 | 构造语料：跨链源块 + `addNoWrap` 溢出地址 | `GN_MEM_MAPPED_OVERFLOW`，无部分写入 | O3 + O2 |
| G10 | 无 JVM 证据：构造含 mapped 子块的 `.gbf`，`verify-nojvm-read.ps1` 三方对拍 | 逐字节一致（`dbdump --verify` 风格） | O2 |

O2/O3 定义：`t1-target-spec.md:256-260`（`:259` O2 API 返回内容与顺序；`:260` O3 异常类型与时机）。本单元在规格中的判据入口：`t1-ls1-memory-spec.md:78`（U6→O2/O3）、`../rust-core-boundary-contract.md:683`（§10.6 内存域条款）。先红后绿契约：`rust-core-boundary-contract.md:26-28`。

---

## 7 无 JVM 证据计划

1. **工具**：复用 `docs/programdb/tools/verify-nojvm-read.ps1`（DA83 工具化，`dbdump --verify` 风格）；不新建第二套校验器。
2. **造语料**：用 Java 测试树（`test.slow` 的 `ByteMappedMemoryBlockTest`/`BitMappedMemoryBlockTest`）离线生成两类小 `.gbf`：① byte-mapped 含 1:1、1:2、2:4、127:127；② bit-mapped 含 `0b1000_0001` 位型。生成后记录 `subType`/`mappingScheme`/`mappedAddress` 到证据目录的 `schema.json`。
3. **三方对拍**：同一语料分别由 Java oracle（`MemSliceOracle.java:289`/`:321` 输出 subType，`:371-388` 走 `block.getBytes(long,...)` 主路径）、JNI/native 新 ABI、无 JVM `dbdump --verify` 读取；比较 `bytes`、异常类型与时机（O2/O3）。
4. **证据目录**：`docs/programdb/evidence/t1-u6-mapped/YYYYMMDD-*/`，含 `run-cmd.txt`、`java.json`、`native.json`、`nojvm.json`、`compare.txt`（`RESULT: PASS/FAIL`）、`gate.txt`（mapped=0 闸门仍 PASS）。
5. **停车**：若 `verify-nojvm-read.ps1` 不支持 mapped schema，先扩工具（仍只读）并单列证据；不得用 Java 进程输出冒充“无 JVM 证据”（DA83 口径）。

---

## 8 风险 / 停车条件 / 未取证项

| # | 风险 / 停车条件 | 影响 | 处置 |
|---|---|---|---|
| 1 | Java oracle 的 `ioPending` 环检测是 `new MemoryAccessException("Cyclic Access")` **未 throw**（`ByteMappedSubMemoryBlock.java:66`/`:90`/`:109`/`:133`、`BitMappedSubMemoryBlock.java:82`/`:104`/`:127`） | O3 对拍时 native 若显式报错会与 oracle “无异常但错误结果”不同 | 用 G7 固定 native 的正确行为；在 O3 表登记“oracle 现状差异”，不改 oracle 源码 |
| 2 | 任务书“MSB 先”与 oracle 源码 LSB-first（§2.3）冲突 | 位序若按错误理解实现会全线 O2 失败 | 以源码为准；若 owner 坚持 MSB-first，先改 oracle + 另立变更单 |
| 3 | 语料 mapped=0（`mem-slice-on.json`）无法证明映射正确 | “现在”闸门只防回归，不证明能力 | 必须用 §7 构造语料补 positive 证据，不能以 mapped=0 宣称收口完成 |
| 4 | `checkMemoryWriteMappedBlock`（`MemoryMapDB.java:398-426`）递归依赖 A03 地址→块解析 | L2（A03）未完成时重入语义不可信 | 依赖排序：A03/A05 先收口；本单元收口前只保留显式失败 |
| 5 | ABI 扩展可能触碰 `GnMemSub` 布局 | append-only 硬约束破坏 | 新结构独立命名；`gn_mem_attach` 等既有函数签名/逻辑不变；`gn_abi_version` 递增 |
| 6 | 开关默认被顺手翻转为“修好 mapped” | 违反“不翻开关默认” | 新 ABI 仅在显式调用时生效；无全局开关；回归脚本校验开关值未变 |
| 7 | 收口后 A05 native 路由把 mapped 误当普通 Buffer | 静默错误而非显式失败 | `plan_read` 分派加断言；未注册 mapped span 仍 -12 |
| 8 | Java/JNI/native 三腿异常类型不可一一映射 | O3 不可判 | 用固定消息 + `gn_last_error` 映射表；表外情况停车，不硬做 |

**未取证项**：① `.gbf` 中真实存在 mapped 子块的语料（当前只有构造方案）；② mapped 指向自身/交叉块的现网出现频率；③ `MemoryAccessException("Cyclic Access")` 未抛出是否曾在产品中造成静默错误（无历史日志证据）；④ `gn_mem_mapped_*` 新 ABI 的 ABI 版本递增规则细节（实现时按 `gn_abi_version` 既有演进确认）；⑤ `ByteMappedMemoryBlockTest` 在 Windows/pwsh 下的 `test.slow` 实际执行输出（本文只列用例名，未跑）。

---

## 9 精确行号引用与事实清单

| 主题 | 事实（file:line） |
|---|---|
| DA176 裁定 | `../decision-log-da153-slices.md:19-21`、`:40`；规格 `t1-ls1-memory-spec.md:68`/`:100` |
| 创建入口 | `MemoryMapDB.java:775-803`（bit）、`:806-843`（byte）、`:858-888`（clone）；`MemoryMapDBAdapterV3.java:309-326`、`:363-376` |
| subtype 常量 | `MemoryMapDBAdapterV3.java:39-58`（0/1/2/3/4） |
| ByteMapped 子块读写 | `ByteMappedSubMemoryBlock.java:62-80`、`:82-102`、`:104-123`、`:125-145`；`ByteMappingScheme.java:159-171`、`:186-207`、`:221-260`、`:273-298` |
| 比例编码 | `ByteMappingScheme.java:43-55`、`:113-127`、`:307-314`、`:326-329`、`:336-355` |
| 地址重入 | `ByteMappedSubMemoryBlock.java:65-67`、`:89-91`、`:108-110`、`:132-134`；`MemoryMapDB.java:398-426` |
| BitMapped 逐位（LSB-first） | `BitMappedSubMemoryBlock.java:53-68`、`:70-73`、`:75-97`、`:100-117`、`:119-143`、`:145-149`、`:152-162` |
| 测试 | `ByteMappedMemoryBlockTest.java:31`、`:39-54`、`:67`、`:136`、`:205`、`:277`、`:359`；`BitMappedMemoryBlockTest.java:33`、`:74`、`:87`、`:103`、`:115` |
| Rust kind / -12 | `mem.rs:20-32`、`:33-58`、`:60-74`、`:89+`；`ffi_mem.rs:224-257`、`:236-240`、`:470-490`、`:195`、`:342-345`、`:737-745`、`:1017-1019` |
| 现有 ABI | `ffi_mem.rs:621`、`:632`、`:647`、`:893`、`:1044`、`:1132`、`:1198`、`:1242`、`:1301`、`:1384`；`lib.rs:24-32`；`ghidra_native.h:34-38`、`:43` |
| Java NativeMemoryView | `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:108-112`、`:310-334`、`:438-455`、`:502-520`、`:842-859` |
| 证据与闸门 | `mem-slice-on.json`（blocks.subType=4、sources.subType=2/4，无 0/1）；`MemSliceOracle.java:289`、`:321`、`:371-388`；`run-l1-mem-slice.ps1:224-255`、`:298-300`、`:301-330`、`:331-345`、`docs/programdb/tools/check-l1-mem-mapped-zero.ps1`（拟新增） |
| O2/O3 | `t1-target-spec.md:256-260`（O2 `:259`、O3 `:260`）；`t1-ls1-memory-spec.md:78`；`rust-core-boundary-contract.md:26-28`、`:683` |
| 债务登记落点 | `l2-slice-memory-design.md:352-364`（§11.10 表）；`STAGE-INDEX.md:214-215`；`decision-log.md` DA176 索引行 |

> 本文只创建 `docs/programdb/design/t1-ls1-u6-mapped-design.md`；所有“建议新增/修改”均为后续实施的设计说明，不代表本文已改动任何源码、测试、头文件、开关或既有文档。
