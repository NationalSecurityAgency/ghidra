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
- **D7 开关与回退**：`ghidra.db.nativeMem.enabled`，默认 `false`；`fallbackWarnings == 0` 是放行条件；回退=关开关，且必须能在一分钟内完成。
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
