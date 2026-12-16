# LS-1（`mem` 片）详细设计

状态：设计稿，待用户批准后进入计划与实现
日期：2026-12-07
上游：`docs/programdb/design/l2-slice-memory.md`（摸底）、`l2-slice-memory-inventory.md`（字节路径清点，代码为准）
全局约束：`docs/programdb/rust-core-boundary-contract.md`（D1–D4）

---

## 1. 为什么做这一片

L2 的判据是「一片 = 表 + manager + 分析逻辑，整块搬，不搬一半」（DA64）。`mem` 是第一片，理由不是它最简单，而是：

- 它是唯一**前置已就绪**的域——`C1`（`ChainedBuffer` 下沉）已交付，`FileBytes` 那条链已经跨过边界；
- 地址空间是其余五域的地基，它不搬，后续迁移后的语义悬空；
- 它的判据可以自己造，而且**精确**（逐字节等价，比四个指纹更硬）。

## 2. 目标与非目标

**目标（本片 = LS-1 M1 + M2 + M3 全片完成）**
1. `MemoryBlockDB` 的字节读写（`getByte/getBytes/putByte/putBytes`，`Monitor` 变体）在 native 模式下完全不经 Java 侧逐子块循环。
2. `subBlocks` 的解析（哪一段字节落在哪条链的哪个偏移）由 Rust 完成，且与 Java 逐字节一致。
3. `M2` 起：写入、`split/join/convert/initialize` 结构操作、三张表所有权（M3）归内核。

**非目标（明确不做，且必须写进验证清单）**
- `Memory` 接口层的便利方法：标量 `getShort/getInt/getLong`、数组读写、`findBytes`、`setXxx`（`MemoryMapDB.java:1291-1608`、`:1039-1150`）。它们留在 Java，作为 Rust 原语的调用方。
- **`FileBytes` 的 layered/original 两族链**：M1 不覆盖。理由见 §5。
- 「这个地址属于哪一块」的解析与 `allAddrSet`（`MemoryMapDB.java:377-426`）：留 Java。
- 锁、事件、`MemoryChange` 通知：留 Java。
- `ByteMappingScheme` 的映射公式与 mapped 子块的地址重入：留 Java。

**反目标（即使技术上跑通也算失败）**
- 覆盖率看起来是 100%，实际有一类子块偷偷走 Java 而不计数——这正是 `l1-btree-next` 的 `OpJournal` 式假绿。
- 「读对了」但写回时把 `layered` 视图与 `original` 视图混用，静默读到旧字节。
- 为了对齐而放宽既有测试断言。

## 3. 关键约束（来自代码，不是偏好）

| 约束 | 出处 |
|---|---|
| `MemoryBlockDB` 的字节路径无存储旁路，全部落到 `DBBuffer` | `MemoryBlockDB.java:330/337/342/435/447` → `BufferSubMemoryBlock.java:45/:54` → `DBBuffer` → `ChainedBuffer` |
| `FileBytesSubMemoryBlock` 读的是 `FileBytes`，其内部是**另一族** `layeredBuffers`，两族不共享页 | `FileBytesSubMemoryBlock.java:45`、`FileBytes.java:307-324` |
| layered 链**永不接入 native**（`attachNative` 只在 `uninitializedDataSource == null` 分支） | `ChainedBuffer.java:280-289`、`DBHandle.java:1026-1030` |
| `DBBuffer` 之下已经是 native FFM 门面，且缺省关闭 | `ChainedBuffer.java:138`、`BufferMgr.java:284-291` |
| 映射是纯函数、`BitMapped` 不用它（位序硬编码 1:8） | `ByteMappingScheme.java:159-171`、`BitMappedSubMemoryBlock.java:140-145` |
| 批量读的 `Math.min` 是**静默 clamp**（越界不抛） | `MemoryBlockDB.java:456` |
| 21 处 `new byte[]` 无一处因「是数组」需下沉；6 处数组读是**验收条件** | `MemoryMapDB.java:1320/1336/1387/1403/1454/1470` |

## 4. 三个候选方案与选择

**方案 A：Java 侧算偏移，Rust 只做「给定链 id + 偏移 → 字节」（即不新增 Rust 解析）**
- 优点：改动最小，复用已交付的 `gn_chained_*`。
- 缺点：逐子块循环、二分查找、clamp 仍在 Java，M2 之后 `split/join` 的链形状变化也要 Java 跟；`MemoryBlockDB` 无法真正「整块搬」，违反 DA64 的片判据。

**方案 B：在 `DBBuffer` 之上新增 Rust `mem` 模块，负责「块内地址 → (链, 链内偏移)」解析 + 直填调用方缓冲的批量原语（本设计选择）**
- 优点：把「解析」与「搬运」一起搬走，`MemoryBlockDB` 的逐子块循环与二分被替换成一次跨界调用；批量原语用 `get_into` 形态（对照 `ffi_chained.rs:317`），总拷贝量不升反降；M2 的结构操作可以接在同一套 resolver 上做增量。
- 缺点：多一层 Rust 状态（子块表镜像），必须解决「表变了如何重建」，且要与 Java 的 clamp 语义逐位对齐。

**方案 C：把 `MemoryMapDB`/`MemoryBlockDB` 整体下沉（含 `Memory` 接口）**
- 优点：一步到位。
- 缺点：一次吞下 6,780 行 + `Memory` 接口的全部便利方法 + 锁与事件，回退面巨大；与本片「先证明字节平面能搬」的目的相反。

**选择 B。** A 换不到存储收益（解析仍在 Java，M2 后会返工）；C 违背「一片可独立回退」。

## 5. 决定（技术问题由实现方拍板，逐条记录）

- **D1 边界位置**：Rust `mem` 模块位于 `ChainedBuffer` 之上、`MemoryBlockDB` 之下。它**不认识**「地址属于哪一块」，只接受 `(block_id, offset_in_block, len, out_ptr)`；块的查找仍在 Java（`allAddrSet` 留 Java）。
- **D2 子块镜像**：启动时由 Java 把该块的 `subBlocks` 列表（类型、链 id、链内长度、块内偏移）一次性推给 Rust，Rust 存成紧凑数组并按块内偏移排序；查询用二分，与 Java 的 `findBlock` 语义一致（`MemoryBlockDB.java:534-549`）。
- **D3 结构变化**：M1 期任何结构操作（`split/join/convert/initialize`）后调用 `gn_mem_reload(block_id)` 全量重建镜像。M2 才做增量更新（复用已交付的 `chained_split/append` 事件）。**M1 期宁可重建，不做增量**——增量是 bug 的主要来源。
- **D4 `FileBytes` 排除，但必须有覆盖率断言**：M1 只覆盖 `BufferSubMemoryBlock`。凡读落到 `FileBytes` 子块，计 `memFileBytesHits` 并写入 metrics；放行条件是 `memFileBytesHits == 0`（notepad++ 语料）或已知且文档化（其他语料）。**没有这个计数器，「以为覆盖了」就是必然**。
- **D5 mapped 子块**：只实现「分派存在性」——返回「这段字节不在本块」（与 Java 的地址重入区分）。映射公式与地址重入留 Java。若静态检索证明 mapped 块在本树无真实用例（逆映射 `getMappedAddress` 无调用方），M1 只保留断言与文档记录，不实现路径。
- **D6 批量原语形态**：`gn_mem_get_into(handle, block_id, offset, out_ptr, len)` 直填调用方缓冲，返回实际字节数；越界按 Java 的 `Math.min` **静默 clamp**（`MemoryBlockDB.java:456`），不得改为抛异常——这是既有行为，改了就破坏等价。
- **D7 开关与回退**：`ghidra.db.nativeMem.enabled`，默认 `false`；`fallbackWarnings == 0` 是放行条件；回退=关开关，且必须能在一分钟内完成。**2026-12-11 裁定补强**（评审 B2，见 `ls1-mem-blocker-adjudication-2026-12-11.md` §1）：`fallbackWarnings == 0` 结构盲区——未完全命中回退 Java 不产生 warning——故闸门脚本另加两条硬门：开档 `nativeBytes == bytesRead`（受测读路径覆盖率 100%，口径见 §9.1）与开档 `fileBytesSkipped == 0`（`MemSliceOracle` 新增前后差计数 + `MEMSLICE_FILEBYTES_SKIPPED` 标记），两条任一不满足脚本 throw。
- **D8 M1 不依赖 C2/C3**：M1 只读，不需要 record number 分配，也不需要 checkpoint 记账。**M2 开始写之前必须先有 C2 设计文档**，这是计划里的硬前置，不是提醒。
- **D9 判据**：三级字节等价——①按块导出 sha256（`MemoryBlock` 全覆盖）；②子块边界附近抽样（边界两侧各 64 字节）；③随机页抽样（固定种子）。M2 起增加**双向**：Java 写 → Rust 读、Rust 写 → Java 读，逐字节一致。
- **D10 不做 `Memory` 便利方法**，即使下沉后能在同一调用里顺手带上——那会让本片的判据从「字节等价」变成「整个 Memory 接口等价」，范围失控。

## 6. 分期与放行条件

| 期 | 内容 | 放行条件 |
|---|---|---|
| **M1** | 只读：`getByte/getBytes`（含 `Monitor` 变体）+ 子块镜像 + reload | 字节等价三级全绿；`memFileBytesHits` 已计数并解释；`:DB:test`/`:SoftwareModeling:test` 全绿；`fallbackWarnings == 0` |
| **M2** | 写：`putByte/putBytes` + 结构操作 + 增量镜像 | **C2/C3 设计已批准**；双向等价全绿；`split/append` 后链形状与 Java 一致 |
| **M3** | 三张表所有权归内核（`Memory Blocks`/`Sub Memory Blocks`/`File Bytes`） | M2 全绿 + 旧工程打开/保存/重开一致 |

## 7. 留给实现者的判断

- 子块镜像的数据结构（数组 vs 有序 map）与切片策略——只要满足「二分 + 与 Java 同序」。
- `gn_mem_*` 的具体参数表与错误码（沿用现有 `gn_chained_*` 风格）。
- M1 期 reload 的触发点集合（先求全，不求省）。
- 抽样页的选取方式（固定种子即可）。

## 8. 已知风险

1. **`FileBytes` 排除会让「mem 片完成」名不副实**——缓解：D4 计数器 + 文档写死，并在 M3 里作为独立条目追。
2. **clamp 语义**：Java 静默截断，Rust 若抛错就会改变行为——D6 已写死。
3. **mapped 块可能是死码**：若真有用例，D5 的「只做分派」会在 M1 验证期暴露（读到的字节数不符）。
4. **镜像与 Java 表不一致**：D3 的「全量重建」是有意的保守选择，代价是结构操作后的一次性重建成本。

## 9. M1b：`FileBytes` 子块读（2026-12-07 追加，实测驱动）

M1 交付后实测：notepad++ 语料 initialized 字节的 **99.63%**（8,534,016/8,566,392 B）在 `FileBytes` 子块里，内核只服务了 280 B。D4 的「排除」因此不成立为终态，追加 M1b。

现场探针（`docs/programdb/evidence/l1-mem/20261207-filebytes-sparseness/probe.txt`，脚本同目录）在 notepad++ 工程上给出三条事实：

| 事实 | 数值 |
|---|---|
| `FileBytes` 对象数 / 层数 | 1 / 1（8,546,288 B < `MAX_BUF_SIZE` 1 GB） |
| 8 个子块中有几个 `fileBytesOffset != 0` | **7**（Headers 为 0，其余按 `alignedRawPtr` 排布） |
| layered 链已分配数据槽 / 总槽 | **0 / 522**（`layeredId=533`） |
| original 链已分配数据槽 / 总槽 | **522 / 522**（`originalId=10`） |

结论：layered 是**稀疏影子链**，语料上从未被写过 ⇒ `layered ≡ original` 逐字节成立。因此 M1b 采用：

- **读 original 链**（`chain_base = fileBytesOffset`），不读 layered；Rust 不需要影子语义。
- **护栏**：`FileBytes` 增加 `layeredBuffers[i].countAllocatedDataNodes() == 0` 的判据；任一非稀疏层 ⇒ 该子块**不路由**（走 Java），并从 `-12` 计数改为 `memFileBytesSkipped`（显式、可观测）。
- **ABI v2**：`GnMemSub` 24 → 32 B，新增 `chain_base: u64`；`SubBlock` 的 `block_offset` 连续性约束不变，跨层由 Java 按 `layerSize` 切段（每层一个 SubSpec，各自 `chain_base` 起算）。
- 风险：`FileBytes.putBytes` 在某次运行中写入 ⇒ 下一次读前 `countAllocatedDataNodes()` 已非 0 ⇒ 自动不路由；代价是每层一次 `dataBufferIdTable` 扫描（522 个 int），可忽略。

### 9.1 实测（2026-12-07，语料闸门复跑，`40eda55829`）

M1b 代码落地后复跑 `docs/programdb/tools/run-l1-mem-slice.ps1`（证据 `docs/programdb/evidence/l1-mem/20261207-filebytes-native-gate/`）：**闸门 PASS**。

| 档 | served 读 | nativeBytes | fallbackWarnings | blocks |
|---|---|---|---|---|
| off | 0 | 0 | 0 | 8（8,566,392 B） |
| on | **61** | **8,566,392** | **0** | 8（8,566,392 B） |

- **受测读路径覆盖率 100.00 %**：on 档 61 次读共 8,566,392 B 由内核完整服务（`nativeBytes == bytesRead`），与 off 档字节等价、`fallbackWarnings=0`；相对 M1 的 280 B 是 ×30,594。这证明的是**受测读路径**（`l1/mem-m1b` + notepad++ + `-noanalysis` + MemSliceOracle 导出读）100 % native，不证明写路径、mapped/`Uninitialized` 子块、≤16,379 B 小层、或进程内所有 Java 读取为零。
- 口径（两处易误读）：① `bytesRead` 8,566,392 **不是** 8 块 distinct 字节总和（`sumLength = summaryBytes = 8,565,760`），多出的 **632 B = 64×8** 是 `MemSliceOracle.appendBlock` 对每块额外做 head/tail 各 32 B 采样并计入 `bytesRead`（`MemSliceOracle.java:277-281` → `:340`），所以 `nativeBytes == bytesRead` 说明 export 内**所有实际读取（含重复采样）**都被完整服务，而非「每块恰好读一次」；覆盖率一律写 `nativeBytes / bytesRead`，不写 `nativeBytes / 块总长`。② `nativeBytes` 取 `MemoryBlockDB.getNativeServedBytes()` 的差（`MemSliceOracle.java:212-215`、`:243-245`），而未完全命中的块读会回退 Java 子块读却不计 warning（`MemoryBlockDB.java:542-554`、`:678-682`）；本证据未采样 `FILE_BYTES_SKIPPED`/`fileBytesHits`，护栏「写过即不路由」由 `evidence/l1-mem/20261207-filebytes-native/` 的单测证明（54 gated reads、0 fallback warnings）。
- native 的启用方式：`GHIDRA_JAVA_OPTIONS` 环境变量（`-Dghidra.db.nativeMem.enabled` 是两档唯一变量）+ 把工作树 `DB.jar`/`SoftwareModeling.jar`/`ghidra_native.dll` 拷入 headless 运行时（`run-l1-mem-slice.ps1:120-129`），**不是** init script；DLL 真加载的凭据是 `console-on.txt:3-5` 三条 `ACTIVE … abi=0x10001`。
- off/on 两档 8 块 sha256 归一后零差异（`MEMSLICE_DIFF identical=yes`，`diffLines=0`）。
- 语料 8 个块的 `subType` 全为 4（`SUB_TYPE_FILE_BYTES`），因此这 8,566,392 B 全落在 M1b 改动的路径上。
- 语料未写入 ⇒ layered 稀疏判据在整次导入中恒成立；「写过即不路由」这条护栏只能由 `MemoryBlockNativeReadTest` 与差分测试证明，语料闸门不覆盖它。
- 一处与设计预期不同的事实（已写入代码注释）：层大小 ≤ 一个数据库缓冲（16,384 − 5 = 16,379 B）时链是**非索引**链、唯一数据节点在构造时即分配，`countAllocatedDataNodes()` 恒为 1 ⇒ 这类文件永不服务。语料是 8,546,288 B 单层（522 槽索引链，`0/522` 已分配），不受影响。

## 10. M2：字节平面写路径（2026-12-07 追加，用户批准「先 B 再探针」）

### 10.1 M2 真正剩什么（改自实测，不是改自计划）

M1c 查清：链级写入**本来就在内核**——`FileBytes.putByte/putBytes` → `layeredBuffers[i].put*` → `ChainedBuffer`（C1 已把 `put/putByte` 下沉）；`MemoryBlockDB.putByte(long,byte)` / `putBytes(long,byte[],int,int)`（`MemoryBlockDB.java:878-905`）仍只剩 Java 的逐子块分发与续写循环。所以 M2 不新增加任何「链级写 FFI」，要加的是**mem 层的批写原语**，把那段循环换掉：

- `gn_mem_put_into(handle, block_id, offset, src_ptr, len)` → 返回实际写入字节数；语义与 Java 一致：跨子块续写、写到块尾**静默截断**（`MemoryBlockDB.java:888-905` 的 `Math.min` 口径），不新增错误类别。
- 载体不是 `Buffer`/`FileBytes` 的子块（`Uninitialized`、mapped）不归内核：原语返回「不在本块」，由 Java 逐字节兜底——与读侧 `GN_MEM_NOT_IN_BLOCK` 同一套分派。

### 10.2 三条决定

- **D11 写原语的判据是「与 Java 逐字节等价」，不是「更快」**：先钉语义（clamp、跨子块、写到块尾），再谈收益。
- **D12 写后镜像必须立刻失效**（M2 的第一风险点）：M1b 的护栏是「layer 非稀疏 ⇒ 该子块不路由」，而 `countAllocatedDataNodes()` 在写完成之后才变；镜像若留着旧窗口，读会继续走 original 链读到写前的字节。M2 必须在 `putBytes` 成功后把该块镜像 `detach`（或 `reload`），并加用例钉住「写 → 读 → 看到新字节」。M1c 的 `FileBytesWritePathTest` 已钉住 Java 侧这一行为，M2 要钉住**镜像侧**。
- **D13 结构操作仍走全量 `reload`，不在这期做增量**：设计原文（§6）把「增量镜像」放在 M2，但增量是 bug 的主要来源（§5-D3 的同一理由），而结构操作在目标语料 import 中的次数还没测。M2 保留 reload，增量单独立项；这是对 §6 M2 行的一处修正，理由记在此处。

### 10.3 前置的解释（对 §5-D8）

D8 原文「M2 开始写之前必须先有 C2 设计文档」。裁定为**只对 M3 生效**：M2 写的是**字节**，不分配 record number、不碰 `Memory Blocks`/`Sub Memory Blocks`/`File Bytes` 的表行编码；C2（字段键表 + record number）是 M3 表所有权的前置，不是字节写入的前置。裁定记 `decision-log.md` DA68。

### 10.4 第一步：写流量探针（先量，再决定 M2 做多大）

在 notepad++ 语料上走一次 `analyzeHeadless`（`-noanalysis`）import + 打开，统计 `MemoryBlockDB.putByte/putBytes` 的调用次数与字节数，并按载体分类（`Buffer` / `FileBytes` / 其他）。若写量极小（相对 8.5 MB 的读量可忽略），M2 的收益价值就要让位给 C2/M3，这一期只做「正确性 + 双向判据」；若写量可观，M2 的批写原语才有性能上的意义。

**实测结果（2026-12-07，`l1/mem-m2` @ `4922c4136b` + 临时计数器，证据 `docs/programdb/evidence/l1-mem/20261207-mem-write-probe/`）**

| 运行 | 块数 / 字节 | `MemoryBlockDB.putByte/putBytes` | `FileBytes.put*` | 链级 `ChainedBuffer.put/putByte` |
|---|---|---|---|---|
| `-noanalysis` | 8 / 8,565,760 | **0 次 / 0 B** | 0 次 / 0 B | 18,083 次 / 169,692,584 B，13,698 次 `putByte` |
| 全分析 | 9 / 8,571,984 | **0 次 / 0 B** | 0 次 / 0 B | 28,140 次 / 267,491,098 B，23,755 次 `putByte` |

结论：**目标语料的 import（含全分析）与打开，从不经过 mem 的块级写入 API**——8.5 MB 语料是被链级写入上传的（在 169 MB 里），分析再多写约 98 MB 也全部落在链级（表节点/缓冲区），`MemoryBlockDB` 的分发循环执行 0 次。因此：
- M2 的批写原语**对门禁工作负载没有性能收益**，M2 的价值是「语义完整 + 双向判据」；
- 写量的真实大头（169–267 MB）在链级，而链级写入已由 C1 在内核完成，没有新的性能欠账；
- 若目标是缩短 import，杠杆不在写路径，而在 M1b 已交付的读路径之外的部分（C2/M3 的表所有权，或分析期本身的 Java 侧开销）。

口径提醒：计数器是进程内静态累加，脚本在 import 之后同进程执行，所以「import 期间的全部写入」都在计数内；`FileBytes.put*` 为 0 说明上传走的是 `originalChain.put(...)` 而不是 `FileBytes.putBytes`，这不算缺陷，只说明 M2 的 `putBytes` 目标点是**用户/插件写内存**这一类流量，而语料里没有。


### 10.5 放行条件（替换 §6 的 M2 行）

1. 双向等价全绿：Java 写 → 内核读、内核写 → Java 读，逐字节一致（§5-D9 的 M2 追加项）。
2. `split/append` 后链形状与 Java 一致（`ChainedBuffer` 的结构操作已由 C1-M2 下沉，这里验的是 mem 镜像与链形状同步）。
3. `:DB:test` / `:SoftwareModeling:test` 与基线同绿（基线已知 3 条 Sleigh 失败，不计入）。
4. 探针数据已落证据，并说明 M2 的收益边界。

### 10.6 M2-lite 的交付（2026-12-07）

探针数据（§10.4）证明 mem 块级写入在目标语料上**执行 0 次**，因此用户裁定 M2 只做 §10.5 的四条、当时不实现 `gn_mem_put_into`、不做增量镜像（D13），四条的落地方式如下。**2026-12-11 裁定补强**（评审 B1，见 `ls1-mem-blocker-adjudication-2026-12-11.md` §2）：`gn_mem_put_into` 已在 DA113 落地（ABI 就位），但其 `FileBytes` 段拒写 `-12`——镜像契约给 kernel 的是 original 链，Java 却把 `FileBytes` 字节一律写进 layered 链，直接写会腐败 original 字节；Java 侧仍不接线（量测沿 DA68 §10.4 的 0 次/0B），接线待 T5 双链镜像契约。当前可写面是 `Buffer` 段。

| 放行条件 | 落地 |
|---|---|
| 1 双向等价 | 新测试 `MemoryBlockWriteEquivalenceTest`（`:SoftwareModeling:test`）三条用例：Java 写 → 存盘 → 以 native 开关重开读回、native 写 → 存盘 → 关开关重开读回、以及 `split` 之后两半各自被另一模式读回。 |
| 2 split 后一致 | 第三条用例在 save 之前调用 `MemoryMapDB.split(block, seam)`，块在层边界一分为二，两半的字节都要在另一种模式下读回正确。 |
| 3 测试同绿 | `:SoftwareModeling:test` 全量 1072 tests（基线 1069 + 新 3）/ 3 failed（已知 Sleigh 三条）/ 3 skipped；`ghidra.program.database.mem.*` 76 tests 全绿（M1c 时 73）。 |
| 4 探针数据 | §10.4 的表 + `evidence/l1-mem/20261207-mem-write-probe/`。 |

写作过程中确认的一件事实，影响判据的做法：**同一种模式跑两遍，存盘文件也不是逐字节相同**——两次 java 运行在保存文件的固定位置（本次为第 2 个 16 KiB 块的 `+18..+22`，即文件偏移 16,402–16,406）上就有 5 字节不同，那是每次运行都会变的 id 字段。因此「比较两个模式的存盘文件是否逐字节相同」这个判据要么误报、要么需要不断追加豁免偏移；改成**读回比较**（把一方写出的库交给另一方读）既避开了随机字段，也正好是判据 1 想说的话。

未做且明确记在这里的：增量镜像（D13）、`MemoryBlockDB` 分发循环的 Java → 内核迁移（属 M2 原范围，因探针数据而取消）。`gn_mem_put_into` 的 Java 接线已于 2026-12-12 落地（T5，见 §11.11 订正注）：`NativeMemoryView.putInto` + `MemoryBlockDB` 对 Buffer 段整段路由、其余段仍 Java、独立写计数 `getNativeServedWrites()`，无性能收益、价值在删第二套写实现。


## §11 M3（表所有权）：基线实测与收敛后的范围

### 11.1 基线（2026-12-07）

方法：探针 `Ghidra/Framework/DB/ghidra_scripts/TableReport.java`（只读；`DBHandle.tables`、`Table.schema`、`Table.nativeStorage`、`Schema.keyType` 都是私有字段，故走反射而不给产品加 API）+ `notepad++.exe`（8,546,288 B）`-import … -noanalysis`，两档只差运行时开关。证据 `evidence/l1-mem/20261207-m3-table-baseline/`。

| 档位 | 表数 | 内核 | Java |
|---|---|---|---|
| `nativeTable=false` | 53 | 0 | 53 |
| `nativeTable=true`（+`nativeManaged`+`nativeBufferMgr`） | 53 | **48** | 5 |

内存的三张表**已经在内核**：`Memory Blocks`（v3 / 7 字段 / 8 行）、`Sub Memory Blocks`（v3 / 6 字段 / 15 行）、`File Bytes`（v0 / 5 字段 / 1 行）。仍留在 Java 的 5 张恰好是非长键 schema：`Calling Conventions`（`ByteField`）、`DataTypeManager` / `Program` / `Properties` / `Property Table`（`StringField`）。

原因在判定谓词本身：`NativeTableStorage.java:548-553` 的 `isWhitelisted` 只排除 `TableRecord` 自己的 schema，其余交给 `DBRecordCodec.isSupported`（长键 + 字段类型 0–7 + 稀疏列 <128）；`MemoryMapDBAdapterV3.java:60-71` 的两个 schema 以 `LongField` 作键、字段是 String/Byte/Long/Int，**从白名单落地那天起就是 native**。

### 11.2 结论：M3 不是「把行搬进内核」

`:83` 把 M3 写成「行所有权下行」，隐含前提是内存表还在 Java。基线证明该前提不成立。M3 的真实剩余是**证明**与**收口**：

| # | 剩余工作 | 为什么必须做 |
|---|---|---|
| 1 | **事件 trace（D7）** | 行已在内核，但没有仪器能证明「同一脚本在两种引擎下产生同一串行级事件」。这是 M3 唯一可执行的等价判据。 |
| 2 | 内存表的**记录级**差分 | M1/M1b/M1c/M2 测的全是字节平面；行级（`putRecord`/`deleteRecord`/`getRecord`/`getRecordCount`/`maximumKey`）从未被测过。 |
| 3 | **Java 侧所有权假设审计** | `MemoryMapDBAdapterV3.java:79` 自缓存 `memoryBlocks`（`:140` 重建），`MemoryMapDB` 另有内存地址图；这些缓存假定「行是我写的」，内核接管后必须证明不会与内核行漂移。 |
| 4 | D1/D2/D5/D6 的可执行测试 | C2 的五条决定里，D2（删除不回收）、D5（游标失效）、D6（回滚后可复用 key）目前只存在于文档。 |
| 5 | 「无 JVM 可读」证据 | DA74 ③ 要求存储片留下证据：Rust 侧直接读库吐出内存行，不经 JVM。 |

### 11.3 trace 的形状（D7 的落地）

事件行写 JSONL，一行一事件，字段固定：`{"t":"<事件>","table":"<表名>","key":<long|null>,"len":<int>,"txn":<int>}`。

- 事件集：`getKey`（分配）、`put`、`delete`、`get`、`iteratorOpen`、`iteratorInvalidate`、`rebuild`、`txnBegin`、`txnEnd`、`rollback`。
- 开关：`-Dghidra.db.trace=<path>`；未设置时只读一个 `static final boolean`，热路径不分配。
- 抓点必须在 `Table` / `DBHandle` 层（两种引擎共用这段代码），不能在 `NativeTableStorage` 或 `ChainedBuffer`（那样只看得到一侧）。
- 判据：同一脚本在 `nativeTable=false` 与 `=true` 下跑出的 trace **逐行相同**（`txn` 允许重编号，但顺序与配平必须一致）。

### 11.4 退出判据（M3）

1. trace 逐行等价（11.2 第 1 项）；
2. 内存表记录级差分全绿（第 2 项），含 `delete` 后 `getKey` 不复用旧号（D2）、迭代器在写后失效（D5）、事务回滚后 `getKey` 可复用（D6）；
3. `MemoryMapDBAdapterV3` 的三条写路径（建块/改块/删块）与 `MemoryMapDB.split` 在两种引擎下产出的库可互相读回；
4. Rust 侧无 JVM 读库吐出 `Memory Blocks` 行，与 Java 侧导出一致（第 5 项）——**已满足，见 11.9**；
5. `:DB:test`、`:SoftwareModeling:test` 不退化（后者基线 1072 tests / 3 已知 Sleigh 失败）。

1–2 是 M3 的主体完成；3–5 是片的完成判据。**五条现已全部满足**（1、3、4 见 11.5/11.7/11.9，2 见 11.6，5 见 11.8）。
### 11.5 仪器与首测（2026-12-07）

D7 的落地：`Ghidra/Framework/DB/src/main/java/db/TraceSink.java`（一行一事件的 JSONL，`-Dghidra.db.trace=<path>` 打开，未打开时热路径只读一个静态布尔），抓点全部落在**两引擎共用的那一层**——`Table.getKey()`、`Table.putRecord(DBRecord)`、`Table.deleteRecord(long)`、`Table.rebuild(TaskMonitor)`、`DBHandle.startTransaction()`、`DBHandle.endTransaction(long,boolean)`。单元测试 `db/TraceSinkTest`（关闭不写文件 / 格式与转义 / 目标不可写不抛异常）。

§11.4 第 1 条按「先测仪器」执行，结果分两层：

- **import 级（未通过，但给出了噪声基线）**：四次运行（off/on 各两次）各 2,969,339 事件。同一引擎两遍差 6,988 行（0.24%），跨引擎差 6,791 行（0.23%）——跨引擎差异**不比同引擎噪声大**，说明没有引擎特有的行级偏差；但 import 工作负载本身行级不确定（loader 交错），因此 import 级 trace 不能当判据。
- **驱动级（通过）**：`MemTableTraceDriver.java` 的固定序列（建块/写字节/改名/改注释/`split`/删块/回滚事务）在两引擎下产出**逐字节相同**的 trace：116 行，sha256 前 16 位同为 `5BEE42627EE20A18`，含 `txnBegin`/`txnEnd`/`rollback` 配平。

证据 `docs/programdb/evidence/l1-mem/20261207-m3-trace-pair/`（`analysis.md` + 两份 116 行 trace + 四次运行日志）。

尚未做：§11.4 第 3 项（两引擎产出的库互相读回）、第 4 项（Rust 侧无 JVM 读库吐出内存行）。

### 11.6 记录级差分与门禁（2026-12-07 晚）

`ghidra.program.database.mem.MemoryBlockRecordDiffTest`（新增 4 条用例）把 §11.4 第 2 项与 §11.2 第 4 项一起钉住：

- **两引擎同一工作负载**（建块 / 写字节 / 改名 / 改注释 / `split` / 删块 / 回滚事务）各自存盘、各自重开、按 key 顺序 dump `Memory Blocks`、`Sub Memory Blocks`、`File Bytes` 三张表的行 —— **逐行相同**（含行号）。
- **D2**：`split` 出的那一半被删除后，新建块的行号必须大于被删除的行号（删除不回收号）。
- **D5**：写之后旧迭代器要么抛 `ConcurrentModificationException`，要么继续可用但不得骗人（改名结果必须通过新块名可见）。
- **D6**：事务回滚后 `getKey()` 复用被回滚的号，高水位回到回滚前 +1。
- 结果：`ghidra.program.database.mem.*` **80 tests / 0 failures / 0 errors / 0 skipped**（M2-lite 时 76）。

**门禁缺陷（必须记住）**：`native-table.init.gradle` 用 `-Dghidra.db.native.buffers.dll` 指向 `target-l1table` 的测试 DLL，但加载器先走 `Application.getOSFile()` 拿到模块副本 `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`，于是 build-id 守卫拿「模块副本」与「测试 DLL 的哈希」比对 → 不匹配 → 后端**静默降级为 Java**。凡是用该脚本跑 `:SoftwareModeling` 用例，都会变成 Java 对 Java 的空测量（`assumeTrue` 用例表现为 SKIPPED，不表现为失败）。新脚本 `docs/programdb/tools/native-mem.init.gradle` 的做法是：打开三个开关（不含 table 引擎），并把**模块副本**的哈希写进 `build/resources/main`，保证「被比对的 DLL 就是被加载的 DLL」。

尚未做：只剩第 4 项（Rust 侧无 JVM 读库吐内存行）。第 3 项、第 5 项与 §11.2 第 3 项已由 §11.7 闭环，结果见 §11.8。
### 11.7 第 3 项闭环与所有权审计（2026-12-08 00:15）

**第 3 项闭环**（`dae1e289aa`）：`MemoryBlockRecordDiffTest.testEitherEngineReadsTheOthersFile` 让两个引擎各自存盘，再用 Java 与 native 两种读法各读一遍，四份 dump 必须逐行一致。踩到的两个事实值得记：`DBHandle.saveAs` 只能在事务外调用；新建（transient）`DBHandle` 的 `close()` 会把测试临时区清掉，所以存盘文件放在 `java.io.tmpdir` 下（`memrows-<tag>-<uuid>.bin`）才留得住供二次打开。`ghidra.program.database.mem.*` 共 81 tests / 0 failures / 0 errors / 0 skipped。

**所有权审计**（§11.2 第 3 项）：`MemoryMapDB` 只缓存 `blocks` 与 `nameBlockMap`（`MemoryMapDB.java:77`、`:264-266`），唯一失效入口是 `invalidateCache(boolean all)`（`:197`）；所有写都经过 `db.Table`（C1 之后内核实现藏在 `Table` 后面），因此 `modCount` 与 `invalidateCache` 仍由 Java 侧驱动，**当前不存在绕过 Java 的第二写者**，M3 范围内无缺陷。真正的约束在未来：T2/P 形态若由 Rust 直接写表，行变化必须回灌 Java 的 `modCount`，否则 `nameBlockMap` 会交出陈旧对象。这条登记在 `docs/programdb/design/api-bridge-notes.md` 的对象身份/生命周期一节，属于对象模型层（阶段 B）的前置，不在 M3。

**第 4 项（无 JVM 读库）范围勘察**：Rust 侧 `native/ghidra-native/src/db/` 已有 `bfile.rs`（LocalBufferFile 格式）、`bmgr.rs`（`open`/`create_buffer`/缓冲树）、`btree/engine.rs`（`open_table`/`get_body`/`open_cursor`）、`table.rs`（ABI 形状），但**没有任何 `MasterTable`/`DBParms`/`Schema` 解码**：全仓 `schema` 只出现在 `ffi_table.rs`（13 处）与 `table.rs`（3 处），都是 ABI 入参。Java 侧的目录发现链是：parms 缓冲是 **buffer 0**（`DBParms.java:143`、`:182` 读用 `getBuffer(0)`，创建时 `createBuffer()` 在 `:70`）→ master record 在 `MasterTable.java:50-52` → `MASTER_TABLE_ROOT_BUFFER_ID_PARM = 0`（`DBParms.java:36`）。所以第 4 项的最小路径是：Rust 打开 `.gbf` → 读 buffer 0 → 按 parms 里的 master root 打开表 → 读 `TableRecord` 行拿到目标表 root 与 schema 字节 → 解 schema。**当前卡点是 schema 字节解码（`Schema.write/read` 格式）**，这是第 4 项的主要工作量，也是「Rust 独立打开原生库」(T2) 的第一块砖。
### 11.8 第 5 项复跑与第 4 项的输入（2026-12-08 01:05）

**第 5 项（全量非退化）**：`:DB:test` 494 tests / 0 failures / 0 errors / 10 skipped；`:SoftwareModeling:test` 1077 tests / 3 failures / 0 errors / 3 skipped。三条失败是既有的 Sleigh 三连——`ParserTest#testLALRWithEpsilon37`、`ParserTest#testEndsOptionalWhitespaceEpsilon`、`SleighPreprocessorTest#testExternal`——它们在未改动的 master 上同样复现，与本片无关。

**第 4 项的输入已备好**：`MemoryBlockRecordDiffTest` 在 `-PmemrowsFixture=<dir>\db` 时把两个引擎各存一份库（`docs/programdb/evidence/l1-mem/20261208-nojvm-fixture/db-xread-{java,native}.bin`，各 5,324,800 B，可再生、不入库）。

**第 4 项的实现路径已确认可行**：
- 内核侧 ABI 齐全：`gn_bmgr_open`、`gn_bmgr_get_buffer`、`gn_table_open`、`gn_table_iter_open`（`native/ghidra-native/src/db/ffi_bmgr.rs`、`ffi_table.rs`），也就是说「打开别人的库并读表」不需要新增 ABI。
- 目录发现不需要完整的 `Schema` 反序列化：`TableRecord` 的 9 个字段已经带齐 name / SchemaVersion / RootBufferId / KeyType / FieldTypes / FieldNames / IndexColumn / MaxKey / RecordCount（`Ghidra/Framework/DB/src/main/java/db/TableRecord.java:39-55`）。先解出 `TableRecord` 的行体，就同时拿到了任意表的 root 与字段类型；`Schema.write/read` 只在需要「用 Java 的 Schema 对象语义校验」时才用得上。
- 剩下的一步是 `DBRecord` 行体的字段布局（定长字段内联、变长字段在尾部），Rust 侧目前只在 `leaf_var` 里当作不透明 body 处理，需要在读库里自己解。

**第 4 项的完成判据**（沿用 §11.4）：同一个库，Java 读出 `Memory Blocks` 的行与 Rust 读出的一致；Rust 这一侧全程不加载 JVM。

### 11.9 第 4 项闭环：无 JVM 读库（2026-12-08 01:20）

判据原文是「Rust 侧在没有 JVM 的情况下读同一个库，并把 `Memory Blocks` 的行吐出来」。现在它是
一条可重跑的测试：`native/ghidra-native/tests/mem_rows_no_jvm.rs`。

做法（全部走生产 ABI，没有为测试加任何入口）：

1. `gn_bmgr_open` 打开 Java 存出的 `.gbf`；`gn_bmgr_get_buffer(0)` 取 parms 记录，
   `DBParms` 布局是 `[type:1][dataLength:4][version:1][parm 0..:int]`，parm 0 就是 master 表的根 id；
2. `gn_table_open` 打开 master 表（`TableRecord` 的九种字段 `[4,2,2,0,5,4,2,3,2]`），逐行走
   `gn_table_iter_open` / `gn_table_iter_next_page`，从每行里取出表名、schema 版本、根 id、键类型、
   字段类型；`DBRecord.write` 是把字段按声明顺序首尾相接写的，所以这个行体可以顺序解析；
3. 用取到的元数据打开 `Memory Blocks`、`Sub Memory Blocks`、`File Bytes`，把行按 Java 侧的列格式
   （裸字节小写十六进制，空值打印 `StringField: null` / `BinaryField: null`）打印出来；
4. 与 Java 侧同一库读出的 oracle 文本 `<fixture>-xread-java.dump.txt` **逐行比对**。

结果（2026-12-08 01:16，语料即 §11.8 的 fixture）：

| 表 | 库内根 id | 字段类型 | 行数 |
|---|---|---|---|
| `Memory Blocks` | 259 | `[4,4,4,0,3,3,2]` | 3 |
| `Sub Memory Blocks` | 3 | `[3,0,3,3,2,3]` | 320 |
| `File Bytes` | 326 | `[4,3,3,5,5]` | 1 |

**324 行逐字节相同**，用时 0.02 s，进程里没有任何 JVM（没有 classpath、没有 `libjvm`、没有
Ghidra 目录布局，只有一个 `.bin` 文件）。

两个刻意的加固，都是为了防止「空对空」也算通过：

- 该 fixture 原来**没有 `File Bytes` 行**（表在建但从未写入，根 id 是 -1），所以 File Bytes 的比较
  一直是空对空。现已在工作负载里加了一个 FileBytes 块
  （`memory.createFileBytes("TRACE_FB", BASE + 3 * STRIDE, 0x280, …)`），File Bytes 因此有了真根
  （326）和一行数据；
- 读取器**要求三张表各至少一行**，任何一张为空就报错，而不是安静地比出「相等」。

反证：把 oracle 的第一行改掉一个字节，测试立刻在 `assert_eq!` 处失败
（`the no-JVM reader disagrees with Java on the memory rows`），说明比较是活的。

重跑：

```
# 1) 让 Java 写出 fixture 和 oracle（只在 -PmemrowsFixture 存在时写）
./gradlew :SoftwareModeling:test --tests 'ghidra.program.database.mem.MemoryBlockRecordDiffTest.testEitherEngineReadsTheOthersFile' \
    -I docs/programdb/tools/native-mem.init.gradle -PmemrowsFixture='<dir>\db'

# 2) 用纯 Rust 读同一个文件并比对
cd native/ghidra-native
MEMROWS_FIXTURE='<dir>\db' cargo test --release --offline --test mem_rows_no_jvm -- --nocapture
```

`MEMROWS_FIXTURE` 未设置时该测试直接跳过，所以它不会影响普通 `cargo test`。

**这一项证明的与不证明的**：证明「内核能凭文件字节找回三张内存表并读出与 Java 相同的行」；
不证明「没有 Java 也能写这些表」（写入仍由 C1 的链实现承担，M2-lite 只钉了语义），也不证明
「引擎能独立打开任意 Ghidra 工程」（那是 T2 的门槛，见 `rust-engine-roadmap.md` 阶段 B）。

顺带发现（已裁定，见 DA80）：`cargo test --release` 里
`tests/table_persistent_engine.rs::default_build_opens_real_empty_table_and_rejects_disposed_bmgr`
原本期望「管理器释放后 `gn_table_close` 必须被拒」。裁定结果是**拆卸无条件成功、使用必须报错**：
`close`/`dispose` 在句柄仍可解析时一律 `GN_OK`，`get/put/…` 在死表上报 `GN_E_CLOSED`（管理器被释放）
或 `GN_E_BAD_HANDLE`（已被 dispose 移除）。该用例已改为逐状态钉死精确返回码，内核未改；
完整状态表见 `l1-table-dbrecord-design.md` §7.3。

### 11.10 债务清单（不阻塞阶段 A 出口，但必须在阶段 B 之前复核）

`LS-1` 的五个片内阶段都已完成（DA79），下面是这期间**明确决定不做**或**做了但没做全**的事。
每一条都记了当时为什么不做的证据；它们不阻塞「阶段 A 出口」，但都是阶段 B 会踩到的东西。

| 债务 | 现状 | 当时的依据 | 谁会踩到 |
|---|---|---|---|
| `gn_mem_put_into` 未实现 | 没有按块批量写字节的 ABI；写入只走 `ChainedBuffer` 的链级原语 | 探针实测：`MemoryBlockDB.putByte/putBytes` 在 import 与打开中 **0 次 / 0 B**，8.5 MB 语料与全分析多写的 98 MB 全在链级（169–267 MB），故批写原语对门禁与常见负载无收益（DA68 §10.1、§10.4）；2026-12-11 ABI 已落地（`gn_mem_put_into`，DA113），Java 侧仍无调用方 | 任何**非 Java** 调用方想按块写字节时（T2/T3）；届时补一条 ABI 即可，语义已在 `MemoryBlockDB` 里被钉住 |
| 增量镜像未做（D13） | 结构操作后仍走 `gn_mem_reload` 全量重建 | 结构操作在 import 里不出现，成本未测量；先做增量会在没有基线的位置上引入新复杂度 | 带大量 `split`/`setLength` 的工程（阶段 B 的对象模型会频繁改块结构） |
| `rebuild` 留 Java（D8） | 表重建仍由 Java 做 | 重建涉及全表扫描与索引重建，属于「表所有权」深处；M3 只做等价证据 | 迁移字段键表（D3）时；已同时发现其 maxKey 扫描方向写反并登记为已知偏离——该 Java 侧偏离已解耦修复（2026-12-11，DA128：取最大键 + 回归用例红绿验证），本行停车结论（内核 rebuild 不做，DA116）不变。**订正（2026-12-16，DA185）**：DA176 已把 A18 终态改判为「产品内显式失败」（不再登记「留 Java」），但产品侧三处（`Table.java:540`、`DBHandle.java:201`、`ConsistencyCheck.java:82`）截至 HEAD `feae61c345` 均未实施，登记为 LS-1 残余债务 **D8**（LS-1 债务编号，与本行左列的片内决策 `D8` 属不同命名空间）；「内核 rebuild 不做」仍不变 |
| 字段键表留 Java（D3） | 非长键表仍在 Java：`Calling Conventions`（`ByteField`）、`DataTypeManager`/`Program`/`Properties`/`Property Table`（`StringField`） | 内核 `gn_table_open` 只认 `key_type == 3`（`src/db/ffi_table.rs:94-96`），复合键要 UC-C5，当前阶段不做 | 终态要「全库归 Rust」时必须扩 ABI；表本身不会因此丢语义 |
| 「无 JVM 可读」证据是一次性的 | `native/ghidra-native/tests/mem_rows_no_jvm.rs` 写死三张内存表与它们的字段类型表 | 第 4 项判据只要求「至少一个不经 Java 的读取用例」 | **每一片**的 M3 都要同类证据；每片重写一遍解析器是纯浪费。**已工具化（2026-12-08，DA83）**：`dbdump --verify <oracle.txt>` + `docs/programdb/tools/verify-nojvm-read.ps1`，oracle 由 Java `TableDigest.java` 产出，比对为真值校验（PASS/FAIL + exit code），空表/缺表/篡改一律不漏；真实符号域库四场景证据见 `docs/programdb/evidence/l1-mem/20261208-nojvm-verify-tool/` |
| `A11/U6 mapped 子块` | 壳侧显式失败（`MemoryMapDB.createByteMappedBlock`/`createBitMappedBlock` 抛 `UnsupportedOperationException`；`MemoryBlockDB` 单点读写抛 `MemoryAccessException`），内核 mapped span 仍返回 `-12`，无产品能力 | DA176 两步裁定 + `check-l1-mem-mapped-zero.ps1` 闸门 PASS（`mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`） | 含 mapped 子块的 `.gbf` 与 `createByteMappedBlock`/`createBitMappedBlock` 调用者；T1 收口前须下沉 `ByteMappingScheme`/地址重入/bit-mapped 逐位路径 |
| 直写表需回灌 `modCount` | 当前只有 Java 写表，故无第二写者 | §11.7 审计：`MemoryMapDB` 只缓存 `blocks`/`nameBlockMap`，所有写都经 `db.Table` | 阶段 B/P 若由 Rust 直接写表，必须先解决；否则 `nameBlockMap` 会交出陈旧对象。**2026-12-11 表级已回灌**：`gn_table_mod_count`（`Engine.view_epoch`）+ `NativeTableStorage` 双比（DA114），内核直写表时页缓存会失效；`nameBlockMap` 仍由 Java `invalidateCache` 驱动，T3/T4 落地时复核 |

> **T1 LS-1 实现批次残余债务（2026-12-15，DA178）**：上表之外新增七项（D1–D7），详见 `evidence/rust-core/ls1/CONTRACT.md` §4：
> - D1 壳接线：U1–U5、U7 的 Rust ABI 已落地但 Java 产品壳未接线调用（当前仅测试树/FFI 可达；U0/U6 已接）。**已闭环（2026-12-15，DA185 回填）**：D1 批次单元 0–8 全绿并提交，证据 `evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md`；本句保留为 DA178 当时事实。
> - D2 U4 ByteMapped 1:1 split：`gn_mem_struct_plan` 返回 `-2`（需 overlay 链编码），唯一真实功能缺口。
> - D3 A11 终态：T1 收口前的 mapped 语义下沉未开始（已在上面 `A11/U6` 行与 DA177 登记）。
> - D4 文件字节级 O1/O2 与无 JVM 真库证据：U1–U5 无全库 `.gbf`/`.prp` 逐字节对拍；U5 R5/R6/R8、U4/U7 壳级对拍未产出；真库 `dbdump --verify` 仅 U0。
> - D5 U7 事件边界：11（ADDED）无生产者、14（MOVED）永不发、Java 派发与对象型还原、O7 未覆盖。
> - D6 U2 遗留未取证项：有符号 space 负偏移、64 位近顶块、overlay、`allAddrSet` 身份语义、`getKey` 可见面。
> - D7 U5 记录生命周期：`reload`/`attach` 后需重推 chain 记录；写非跨节点原子；旧记录 refs 延至 detach/reload 释放。
>
> **订正（2026-12-16，DA185）**：D1 已闭环（见上）；D4 的「U4/U7 壳级对拍」、D5 的「Java 派发」、D7 的「重推 chain 记录」三项随 D1 批次部分闭环（`MemoryMapStructureNativeTest` 4 例、`MemoryEventDispatchNativeTest` 3 例双环境、`MemoryBlockDB.pushNativeImage()` 推点），**全库 `.gbf`/`.prp` 逐字节对拍与真库 `dbdump --verify` 仍缺**。另新增第八项：
> - **D8 A18 `rebuild` 产品内显式失败未实施**：DA176 已裁终态为产品内显式失败（`t1-ls1-memory-spec.md` §1.3、`t1-target-spec.md` §9.2、契约 §10.6 第 9 条），但 `Table.java:540`、`DBHandle.java:201`、`ConsistencyCheck.java:82` 三处均未落地（HEAD `feae61c345` 复核）。终态归属不改判、不得登记「终态留 Java」；实施另立单元。上表 `rebuild` 留 Java（D8）行与 §11.11 的「按收益停车」结论均以本条为现行口径。

> **收口裁决（2026-12-16，DA186）**：owner 对 `../design/t1-ls1-closeout-spec.md` §5 三问与 D4 对拍口径的裁决：
> - **Q1＝下水（a）**：产品壳内 A 类六处 Java 回退通道终态＝**下沉内核**（不登记「终态留 Java」T1 例外）；C2 逐条处置。
> - **Q2＝(a)**：D2 ByteMapped 1:1 split 的处置＝**补 overlay 链编码**使内核接受 1:1 split，产品与 oracle 归一（C4）；不裁「产品拒绝」。
> - **Q3＝(b)**：O7 与事件 11/14＝**登记后续片依赖**，不阻断 LS-1 收口（O7 归分析调度/内置分析器片；事件 11 归 addBlock 内核路径；事件 14 现网保真、改判须单独定调）。
> - **Q4＝(a)**：D4 全库 `.gbf`/`.prp` 逐字节对拍口径＝**掩码**墙钟时间戳/随机 fileId/程序 id/日期文本等已知非确定字段后逐字节比较。
> - 现状：C0 落字；C1（D8）已实施（`d80879682e`）、C3 之 D6 已补（`c1dfbc3297`）、D4 已产出 cmd.exe 语料差异归因（`2ee91b48f7`，部分）；C2/C4/C5/C6 待开工。落字见 `t1-target-spec.md` §9.2.2、`rust-core-boundary-contract.md` §10.6。


## §12 `LS-4` `M1`：索引 backing table 的只读落地（2026-12-09 追加）

`LS-4` 的前置 ①（内核能读索引 backing table）在 `l2/mem` 上补完了，范围严格限「只读字节」。

- **入口**：`gn_table_raw_iter_open` / `gn_table_raw_iter_next_page`（ABI append-only，契约 §10.1 第 6 条）。
  键是页上原始 `IndexField` 字节，体是记录字节；分页两阶段，条目不切分。
- **族判定**：`fieldkey::key_shape` 按 `key_type` 的高低半字节选节点族（`0x33`/`0x36` → 定宽键，
  `0x34` → 变长键）；打开外来根（`gn_table_open` 传入 `root_buffer_id`）时按节点首字节校验，
  因为 `Node::parse` 只认 long 键类型 0–2。
- **reader**：`reader_can_open` 对非 long 键表放行，行数码/摘要按原始字节算；
  `dbdump --list/--raw/--digest/--verify` 对两类键都工作。
- **证据**：npp 基线库 34 张非空索引表、90,007 键与 Java `Table.indexIterator` 逐字节一致
  （`docs/programdb/evidence/ls4-m1/20261209-rawkey-oracle/npp-java-oracle/report.md`）。
- **没做的**：Java 侧没有接线（`NativeTableStorage` 尚无 `gn_table_raw_iter_*` 的 binding，
  迁移属 `LS-4` `M2` 之后）；索引**写**路径不做；`0x05`（`BinaryField` 键）一类仍拒绝；
  `0x00`/`0x04`（字段键表 `Program`/`DataTypeManager`/`Properties`/`Property Table`/`Calling Conventions`）
  能按原始字节读，但没有与 Java 对拍——`D3`「字段键表留 Java」的**读**侧其实已经松动，写侧仍不动；
  `shell32.dll` 语料未跑同一套对拍。
- **为什么不再往下扩**：`AddressMapDB` 的地址键算术（`encodeRelative`/`encodeAbsolute`/
  `getKeyRanges` 归一化）留在 Java（契约 §10.1「内核不得」第 4 条），本片只交字节。


### 12.1 Java 侧接线与索引行流差分（2026-12-10）

`LS-4` `M1` 的第二轮把内核能力接到 Java 的行流上，并用真实程序验证「同一程序、同一开关前后，
索引行流逐条相同」。上节「没做的」两条（Java 侧没有接线、`shell32` 未跑）由本节取代。

- **绑定**：`db/NativeRawKeyCursor.java` 用 FFM（`Linker.nativeLinker()`，不经 JNA）直连
  `gn_table_open`/`gn_table_raw_iter_open`/`gn_table_raw_iter_next_page`/`gn_table_get_shape`/
  `gn_table_iter_close`；页按 `[len][key][len][body]` 解析，游标只交键，body 留给调用方按 schema 读。
  长度字段是**非对齐**大端 `i32`（`4+keyLen` 处），一字节键表（`ByteField`，如 `Categories`）会踩到，
  集成测试全用 16 字节键所以原实现没暴露 —— 真实库一轮才打出来。
- **接线点**：`db/FieldIndexTable` 的三个 `indexIterator` 重载先试内核；开关
  `ghidra.db.nativeL2IndexRow.enabled`（默认关）。**只服务无界前向扫描**：任何 `min/max/start`
  与 `0x34` 变长索引列都记 `unsupportedIterators` 后回 Java（契约 §10.1 第 8 条）。
  原生行流只读：`delete()` 记 `deleteRefused` 后抛 `UnsupportedOperationException`。
- **为什么有界扫描留给 M2**：`LongField.getBinaryData()` 是朴素二进制补码（`LongField.java:174-179`），
  负键编码后按字节序反而大于所有非负键，而树按 `Field.compareTo`（数值序）排序。内核只做字节序比较，
  数值序边界要么在 Java 换算、要么改树的排序语义（M2）。收窄比静默给错行强。
- **差分门禁**：`docs/programdb/tools/verify-index-stream.ps1` + `Ghidra/Framework/DB/ghidra_scripts/IndexRowDigest.java`。
  同一打开的 program 内，对每张表的每个索引列各跑一遍（开关关 = Java，开关开 = 内核），行摘要为
  `Field.getBinaryData()` 的 FNV-1a 64，逐列比对并校验库文件 sha256 前后不变。
  - `notepad++.exe`：54 表 / 46 索引列 / 15 列有行 / **65,371 行**由内核服务，`fallback=0`、`mismatch=0`，
    8 个 `0x34` 列两侧一致拒绝；库 sha256 `15B1C41A…`。
  - `shell32.dll`（完整分析导入，71 表）：72 表 / 64 索引列 / 30 列有行 / **327,515 行**由内核服务，
    `fallback=0`、`mismatch=0`，8 个 `0x34` 列两侧一致拒绝；库 sha256 `E09F2F70…`。
  - 证据：`docs/programdb/evidence/ls4-m1/20261210-index-stream/{npp,shell32}/`
    （`command.txt` 记 dll 与库指纹，`rows.txt` 记逐列摘要，`verdict.txt` 记判定）。
- **仍未做**：Java 侧反向遍历（`hasPrevious`/`previous` 抛不支持，内核能力已在）；
  有界/起点行流（M2）；`gn_table_raw_iter_*` 进 `NativeTableStorage` 的正式绑定（`LS-4` 后续里程碑）；
  索引**写**路径。

## 11.11 LS-1 收口（2026-12-11）

§11.10 债务四笔的最终态，全部带证据与裁定：

| 债务 | 结论 | 证据 / 裁定 |
| --- | --- | --- |
| `gn_mem_put_into` 块级写 API | **落地**（ABI 就位；`FileBytes` 段拒写 `-12`、`Buffer` 段可写；Java 已接线） | DA113；2026-12-11 评审 B1 裁定（`ls1-mem-blocker-adjudication-2026-12-11.md` §2）：镜像给 original 链而 Java 写 layered 链，写穿会腐败 original；2026-12-12 DA139 落地 Java 接线（Buffer 段整段路由、其余段 Java 分发、独立写计数 `getNativeServedWrites()`），无性能收益、价值在删第二套写实现；量测沿 DA68 §10.4 探针读数（`putByte/putBytes` 0 次 / 0 B），无独立证据目录 |
| 增量镜像 | **机制就位、默认关闭**（`GHIDRA_MIRROR_DEDUPE`，记账与开关同关，DA118 P0） | DA117 + DA118、`docs/programdb/evidence/ls1-t5/20261211-mirror-hit-rate/`（命中率 40.3%，无提速） |
| `rebuild` 归内核 | **按收益停车**（npp 一轮 0 次调用，ABI 未实现） | DA116、`docs/programdb/evidence/ls1-t4/20261211-rebuild-census/` |
| 字段键表（`key_type != 3`）归内核 | **按收益停车**（5,174,966 次点查中 `StringField` 仅 1,827 次 ≈ 0.035%） | DA115、`docs/programdb/evidence/ls1-t3/20261211-fieldkey-census/` |

四笔的共同判据沿用 DA104/DA105 的「先量真实路径，再决定做不做」；本轮不再新增
未量测的迁移。

> **更正（同日复核）**：上表 T1 行的证据列写成了 `docs/programdb/evidence/ls1-t1/`，该目录并不存在——
> T1 的证据是 DA68 §10.4 的既有探针读数（`putByte/putBytes` 在目标语料上 0 次 / 0 B），
> 不是一份新的证据目录。

> **订正（2026-12-12，T5 Java 接线落地）**：上表首行「Java 不接线」已过期。`gn_mem_put_into` 现已由
> `NativeMemoryView.putInto` 绑定、`MemoryBlockDB` 的私有 `putBytes`/`putByte` 对 Buffer 段整段路由
> （`canRouteWriteToNative`），仅全成功计 `getNativeServedWrites()`；FileBytes/Uninitialized/mapped/unrouted
> 段仍由 Java 分发写 layered 链，kernel `plan_write -12` 拒写语义不变。双链镜像契约未做、亦非接线前置
> （量测 0 次/0B，无性能收益，价值在删 Java 分发层的第二套写实现）。证据：`MemoryBlockWriteEquivalenceTest`
> tests=5（新增 Buffer 段 kernel-served 与 FileBytes 段零写两守卫），六类闸门 PASS。

> **订正（2026-12-16，DA185）**：上表 `rebuild` 归内核行的「按收益停车」不再是 A18 的终态口径。DA176 已判
> **产品内显式失败**（`DBHandle.rebuild`/`Table.rebuild` 抛 `UnsupportedOperationException`、不降级到 Java 引擎；
> `ConsistencyCheck` 的 `isConsistent` 仍走内核 `gn_table_is_consistent`，不一致时报告「本构建不支持 rebuild」
> 并停止、不提供 rebuild 分支；Java 引擎 rebuild 只留测试树 oracle）。该裁定**截至 HEAD `feae61c345` 零实施**
> （`Table.java:540`、`DBHandle.java:201`、`ConsistencyCheck.java:82`），现登记为 LS-1 残余债务 **D8**
> （`evidence/rust-core/ls1/CONTRACT.md` §4）。「内核 rebuild 不做」（DA116）与 0 调用的量测事实不变。
> 另：上表「增量镜像」行的 40.3% 命中率证据错配已由 DA176 订正（该读数属 `BufferFile::write_all` 载荷去重，
> 不是内存镜像增量收益），见 `t1-ls1-memory-spec.md` §1.2/§1.3。

> **LS-1 T1 收口复核（2026-12-16，DA188/DA189）**：C2g（开关关恢复 Java 结构路径，`JavaMemBlockStructureOracle` 回产品码、仅开关关使用；开关开仍纯内核显式失败）、C3（D4 第二语料 notepad++.exe 完整负载掩码一致、真库 `dbdump --verify`、U5 R8 写后样本 PASS；npp 开关开腿 `.gbf` 确定性少 16384 B 定位为内核变长 B-tree `put_variable_body` 更新语义缺陷并修复——按 Java `VarRecNode.updateRecord` 删除后从根重新下降，回归 `oversized_update_redescends_into_the_previous_leaf`，`cargo test --offline --lib` 636 passed，修复后两腿 `.gbf` 尺寸相等 20267008/20283392）、C5e（`check-l1-mem-mapped-zero.ps1` 改判 `-CrossCheck` 正/负 mode、T11 mapped 全库掩码对拍、D6 实库 native mapped 读腿 5 正例与 Java oracle 逐字节相等、D10 Java `ByteMappingScheme` 127:127 短写越界登记为已知 oracle 缺陷不改产品码）均完成，证据 `docs/programdb/evidence/rust-core/ls1/CONTRACT.md` §4.2、`ls1/C5e/`、`ls1/d4/npp-page-diff/`、`c3/`。残余：C2 薄壳未豁免 604 处（登记债务）、事件 11/14/O7 归后续片（DA186 Q3=b）、mapped 差异 D1–D4/D10 登记、变长 B-tree 其它边界未穷尽。§11.10 的 `A11/U6 mapped 子块` 与 `rebuild` 行以本节与 DA176/DA186/DA188 为现行口径。

> **残余债务处理轮（2026-12-16，DA190）**：变长 B-tree 边界**闭合**（`put_variable_body` 叶分裂后目标叶仍满按 Java `LongKeyRecordNode.putRecord` 递归重试再分裂；`btree-boundaries/CONTRACT.md`，lib 641 passed）；C2 薄壳 604 已全量分桶（A 真实语义 280 / B 过度计入 299 / C 开关测试注入 25；第一刀 C2h 预期 604→572，待 owner 裁决 6 项；`c2/C2-debt/CONTRACT.md`）；D5 事件 11/14/`fireBlockAdded` 树投影按 DA186 Q3=b 归后续片，对象型 old/new 补 3 测（`MemoryEventDispatchNativeTest` 7/0/0/0；`ls1/events-debt/CONTRACT.md`）；D6-b `allAddrSet` 身份补证闭合（`MemoryMapAddressSetViewNativeTest` 1/0/0/0），D6-a `getKey` 仍开（需新导出/裁定）；D7-a/D7-b 补证闭合（`mem_file_bytes_layered_no_jvm` 11 passed；`ls1/d6d7-debt/CONTRACT.md`）。仍开：C2 604、事件 11/14/O7、D6-a。

> **残余债务 owner 裁决（2026-12-16，DA191）**：①C2 604：先做 **C2h「镜像编组下沉内核」**（`MemoryBlockDB.pushNativeFileBytesChains`+`pushNativeMappedSubs`+`pushNativeProjectionKeys` 下沉内核自解层链/映射规格/投影 key，预期 604→572；无新导出、不 bump ABI、仅 switch-on 镜像路径可达、开关关逐字节不变），C2 其余 6 项待后续评审；②D6-a `getKey` 调用顺序/缓存副作用：**登记为接口终态残余（不改 ABI、不新增导出）**，本项关闭；③D5 事件 11/14/O7：确认按 DA186 Q3=b 归后续片（addBlock 内核路径/事件模型片/分析调度片），本轮不开工。见 DA191。

> **C2h 可行性退回与 owner 改判（2026-12-16，DA192）**：`c2/C2h/CONTRACT.md` 调查证明三方法数据所有权在 Java（FileBytes 层链映射只在 File Bytes 表 BinaryCodedField 列、mapped 源地址/scheme 只在 V3 子行 data1/data2、投影 key 在独立句柄族 0x01 的不可变地址图快照），无新导出不可实施，门禁仍 604。owner 改判：允许 **additive 新导出**（不改既有结构/签名、不 bump `GN_ABI_VERSION`）做方案 A——新导出绑定 blocks/subs/file_bytes 表句柄与地址图快照句柄到 bm mem store，内核加 File Bytes 行编组、V3 子行按块读取、地址图 decode；消减 FileBytes 16 + mapped 11 → **604→577**；`pushNativeProjectionKeys` 5 条留壳并登记，后续单独立「地址图 key 创建/持久化下沉」单元（A3）。见 DA192。

> **C2h 实施验收（2026-12-17，DA193）**：新导出 `gn_mem_bind_sources`（纯追加，ABI 未 bump）落地，绑定形态为**表根 buffer id + AMAP v1 快照字节 + rank→spaceId + 7 specialId**（替代 DA192 文字中的表句柄/地址图句柄；因 native-mem 默认不开 Java 表引擎与原生地址图，根 id+快照两种表后端均可用；lead 复核接受）。`MemoryBlockDB` 删除 `pushNativeFileBytesChains`/`pushNativeMappedSubs` 及调用，内核在 `put_image` 提交镜像时自派生 FileBytes 层链与 mapped 记录（unbound 时旧拒绝语义 -12/-20 不变）；`pushNativeProjectionKeys` 5 条留壳（A3）。lead 复核：门禁 `total=797 exempted=220 unexempted=577`（604→577）；7 个 Java 测试类 90 测试全 0 失败；`cargo --lib` 641 passed；`mem_c2h_derived_no_jvm` 2 passed；fmt/头文件对账 PASS。见 DA193。
