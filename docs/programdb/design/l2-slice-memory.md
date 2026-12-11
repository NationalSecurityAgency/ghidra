# LS-1 摸底报告：`ghidra.program.database.mem` 字节平面

状态：**已立项；M1 / M1b / M1c / M2-lite 已交付；M3 基线已测（内存表行已在内核，M3 收敛为等价证据 + 收口，见 `l2-slice-memory-design.md` §11），M3 已于 2026-12-08 按 DA79 收口**（阶段判据与实测见 `l2-slice-memory-design.md` §8–§10）。阶段口径只写 `M1`/`M2`/`M3`；`LS-1` 是编号，只出现在 `docs/programdb/STAGE-INDEX.md` §4 的编号表里。

路径前缀约定：`mem/X.java` = `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/X.java`；`t/X.java` = `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/X.java`。

## 1. `ghidra.program.database.mem` 现状剖面

### 1.1 包内类（21 个）

| 类 | 职责 | 关键行 |
|---|---|---|
| `MemoryMapDB` | `Memory` 实现 + `ProgramDBModule`；块集合与全部字节 API 的入口 | mem/MemoryMapDB.java:44、:1255-1287、:1492-1540 |
| `MemoryMapDBAdapter` | 表与块的抽象工厂，按版本派生子类；列常量在此汇总 | mem/MemoryMapDBAdapter.java:31、:36-71、:165-313 |
| `MemoryMapDBAdapterV3` | 当前记录编码（`Memory Blocks` / `Sub Memory Blocks` 编解码、按 `maxSubBlockSize` 切子块） | mem/MemoryMapDBAdapterV3.java:80-86、:171-187、:389-396 |
| `MemoryMapDBAdapterV0/V1/V2` | 旧版本记录编解码与升级路径 | mem/MemoryMapDBAdapterV0.java:154、mem/MemoryMapDBAdapterV2.java:122 |
| `MemoryBlockDB` | 一个块的字节读写（逐子块循环 + 二分定位）与结构操作（split/join/convert/delete） | mem/MemoryBlockDB.java:40、:436、:487、:523-534、:641-700 |
| `SubMemoryBlock` | 子块抽象：一个块内按载体切段的统一接口 | mem/SubMemoryBlock.java |
| `BufferSubMemoryBlock` | 载体=DBBuffer（链）；持 `final DBBuffer buf` | mem/BufferSubMemoryBlock.java:29-34、:110 |
| `FileBytesSubMemoryBlock` | 载体=上传文件字节（经 `FileBytes` 影子链） | mem/FileBytesSubMemoryBlock.java |
| `ByteMappedSubMemoryBlock` / `BitMappedSubMemoryBlock` | 载体=别的地址区间（不持链） | mem/ByteMappedSubMemoryBlock.java、mem/BitMappedSubMemoryBlock.java |
| `UninitializedSubMemoryBlock` | 载体=无（读返回初始值，不触盘） | mem/UninitializedSubMemoryBlock.java |
| `ByteMappingScheme` | 位/字节映射编码（mapped 块） | mem/ByteMappingScheme.java |
| `FileBytes` / `FileBytesAdapter` / `FileBytesAdapterV0` / `FileBytesAdapterNoTable` | 上传文件描述 + `File Bytes` 表 + original/layered 双链 | mem/FileBytes.java:38-72、mem/FileBytesAdapterV0.java:32-39、:149-155 |
| `AddressSourceInfo` / `MemoryBlockSourceInfoDB` | 地址 → 字节来源（FileBytes 偏移） | mem/MemoryBlockSourceInfoDB.java |
| `MemoryBlockInputStream` | 块内容流适配 | mem/MemoryBlockInputStream.java |

### 1.2 表清单

| 表名 | 列（V3 编号） | 行数量级 | 谁写 |
|---|---|---|---|
| `Memory Blocks` | `NAME=0`/`COMMENTS=1`/`SOURCE=2`/`FLAGS=3`/`START_ADDR=4`/`LENGTH=5`/`SEGMENT=6` | 1 行/块 | `MemoryMapDBAdapterV3` 的 `create*Block`/`updateBlockRecord`（mem/MemoryMapDBAdapter.java:36-42、:242） |
| `Sub Memory Blocks` | `SUB_PARENT_ID=0`/`SUB_TYPE=1`/`SUB_LENGTH=2`/`SUB_START_OFFSET=3`/`SUB_INT_DATA1=4`/`SUB_LONG_DATA2=5` | ≥ 块数：一个块按 `maxSubBlockSize` 切多条链（测试里切片=16，t/MemBlockDBTest.java:38）；split/join 时增减 | mem/MemoryMapDBAdapter.java:44-71、:285；切片点 mem/MemoryMapDBAdapterV3.java:171-187 |
| `File Bytes` | `FILENAME=0`/`OFFSET=1`/`SIZE=2`/`BUF_IDS=3`/`LAYERED_BUF_IDS=4` | 1 行/上传文件 | mem/FileBytesAdapterV0.java:32-39、:78-79 |

三张表在 mem 包内**没有** `startTransaction`（全包 grep 零命中）：事务由调用方（`ProgramDB`）持有，字节读写是「事务内的裸操作」。

### 1.3 字节载体

- 所有真实字节最终落在 `DBBuffer`（运行时实现即 `db.ChainedBuffer`，C1 已迁）。**全包只有三处造链**：
  - 块创建：mem/MemoryMapDBAdapterV3.java:454-456 `handle.createBuffer(length)`；
  - import 上传：mem/MemoryMapDBAdapterV3.java:439-441 `handle.createBuffer((int) length)`；
  - FileBytes：mem/FileBytesAdapterV0.java:190-194（original）与 :149-155（layered 影子，`handle.createBuffer(buffers[i])`）。
- 子块形态 5 种，是否持链：Buffer（持 1 条链）、FileBytes（经 FileBytes 的影子链）、ByteMapped/BitMapped（不持链，指向别处地址）、Uninitialized（无字节）。
- 一个块可跨多个子块 → 多条链：mem/MemoryMapDBAdapterV3.java:171-187 按 `numFullBlocks = length / maxSubBlockSize` 循环建链；`MemoryBlockDB.subBlocks` 是 `List`（mem/MemoryBlockDB.java:40），按偏移二分（:523-534）。
- 读写都是「逐子块循环」：get 起点 mem/MemoryBlockDB.java:436，put 起点 :487，循环内每段再调一次子块载体。

### 1.4 与 `ProgramDB` 的事务/事件耦合

| 路径 | 锁 | 事件/副作用 | 位置 |
|---|---|---|---|
| 读 `getBytes(Address,…)` | **无锁** | 无；跨块用 `lastRead` 累加，跨块失败就 `break`（静默短读），只有 `numRead==0 && size>0` 才抛 | mem/MemoryMapDB.java:1260-1287（抛出点 :1284） |
| 写 `setBytes(Address,…)` | `lock.write()` | 写前 `checkMemoryWrite` 预检（映射块递归检查目标块） | mem/MemoryMapDB.java:1492、:287-360 |
| 写单字节 `setByte` | `lock.write()` | 同上 | mem/MemoryMapDB.java:1511 |
| 字节变更扇出 | — | `fireBytesChanged`：`program.getCodeManager().memoryChanged(addr,end)` + `setChanged(MEMORY_BYTES_CHANGED)` | mem/MemoryMapDB.java:471-483 |
| 块结构变更 | `lock.write()` | `fireBlockAdded`（还调 `program.getTreeManager().addMemoryBlock`）、`fireBlockSplit`、`fireBlockRemoved`、`fireBlockMoved`、`fireBlocksJoined`、`fireBlockChanged`（重建 `nameBlockMap`） | :428-434、:436-439、:441-444、:446-449、:458-460、:462-469 |
| 块大小/内容变更 | `lock.write()` | `fireBlockChanged` + `fireBytesChanged(整块)` | :996-997、:1027-1028 |

要点：**写字节的成本大头不在存储，而在 `fireBytesChanged` 把反汇编/列表缓存整体打脏**；读路径则完全不进锁。这两条与「存储慢」的直觉相反，也决定了任何下沉都必须原样保留事件时机与「读不加锁」。

## 2. 可观察面清单（O1–O5 在本包的实际风险点）

| 契约项 | 本包落点（路径:行） | 覆盖状态 |
|---|---|---|
| O1 文件字节 | 三表行编码 + 页分配顺序；FileBytes 双链（mem/FileBytesAdapterV0.java:149-155）；块大小变更后重写（mem/MemoryMapDB.java:996-997） | **无** mem 级 `.gbf` 逐字节用例；只有仓库级「项目目录逐文件 sha256 一致」，见 §3 |
| O2 返回值/迭代顺序 | `getBytes` 静默 clamp（`len = (int) Math.min(len, length - offset)`，mem/MemoryBlockDB.java:436-460）；跨块短读返回 `numRead` 而非抛（mem/MemoryMapDB.java:1264-1286）；块大小来自 `LENGTH` 列（:811 `getSize`） | 部分：t/MemBlockDBTest.java:314-355（跨子块读写） |
| O3 异常类型与步 | `"Unable to read bytes at "`（:1284）、`"Attempted to write beyond address space"`（:1530）、`"invalid address range specified for address "`（:313）、`"Length must be > 0, got "`（:648）、`"Split cannot be done on block start address"`（:873）、`"Blocks are not contiguous"`（:952） | 部分（t/MemBlockDBTest.java:400-420 覆盖非连续 join）；**异常消息与类型本身无用例断言** |
| O4 checkpoint/undo 可见性 | 唯一脏信号 `setChanged(MEMORY_BYTES_CHANGED)`（:476）；undo 由记录层承担，本包不参与 | **无**用例 |
| O5 惰性 I/O 时机 | 读即读页、无缓存；`Uninitialized` 块不触盘 | **无**用例 |
| （风险）并发可见性 | 读不加锁 vs 写取写锁（:1260 vs :1492） | **无**用例 |

## 3. 差异可比性

- 仓库现成比较器是**功能级导出比较**：`docs/programdb/tools/compare-db.ps1:124-195` 逐函数比反汇编/反编译文本与符号，不是 `.gbf` 字节比较。
- 字节级判据已有但粒度粗：`docs/programdb/evidence/l1-b3/green/main-repo-byte-identical.txt`（项目目录逐文件 sha256 对比）。适合做「整体没坏」的地基，定位不到具体表行。
- mem 包测试**可脱 GUI 跑且确定性**：t/MemBlockDBTest.java:60-63 直接 `new MemoryMapDB(handle, addrMap, true, lock)` + `new MemoryMapDBAdapterV3(handle, mem, MAX_SUB_BLOCK_SIZE, true)` + `new FileBytesAdapterV0(handle, true)`，无随机、无时钟依赖。活跃 `@Test` 29 个；另有 8 个 `testGetByteSource*` 整段被注释（t/MemBlockDBTest.java:722-944）—— 即来源解析子系统的覆盖缺口。
- 结论：**可做差分基线**，但需要补一个「mem 子系统快照」：按 `Memory Blocks`/`Sub Memory Blocks`/`File Bytes` 三表导出（记录键 + 列值 + `BUF_IDS` 指向的链内容 sha256），才能把 O1 差异定位到行。现成 g6 比较器（`docs/programdb/tools/run-l1-btree-g6.ps1:146-162`，判据 `RESULT: PASS` / `SECTIONS: 8/8` / 墙钟 2.1s、5%）只对功能与总耗时负责，不能替代它。

## 4. 先测什么再动手

| # | 必须先量出的事实 | 可执行的测量方法 | 结果会怎样改变切片顺序 |
|---|---|---|---|
| 1 | `getBytes` 的真实调用长度分布（跨子块 vs 块内） | 在 mem/MemoryBlockDB.java:436 与 :487 插计数（长度分桶、子块数），`analyzeHeadless` 跑 notepad++ 全量分析；探针体例照 `docs/programdb/tools/L1TableProbe.java`（脚本化 + `.out.txt` 落证据） | 多数调用 < 16 B → 「一次 downcall 换一次循环」的批量收益不成立，应改测 `getByte` 或先做事件侧；多数为跨子块大长度 → 可先做 M1 |
| 2 | 每次读命中几个子块、二分深度 | 同一探针统计 `getSubBlock`（mem/MemoryBlockDB.java:523-534）调用次数与 `findBlock` 迭代深度 | 平均子块数≈1 → 单块内下沉是空转（收益≈0），第一片收益应转去 FileBytes |
| 3 | 写路径里事件扇出占多少 | JFR 采样 `getCodeManager().memoryChanged` 与 `setChanged` 栈；**G6 门禁禁止 JFR**（`docs/programdb/tools/run-l1-btree-g6.ps1:344`），须用独立探针，体例见 `docs/programdb/evidence/l1-btree/g6/da63-wave4/raw/jfr-on.txt` | 事件占比 >30% → 存储下沉优先级下调，先做事件合并（否则 M2 做完了也测不出收益） |
| 4 | 表读写 vs 字节读写的热度比 | 同一探针在 `MemoryMapDBAdapterV3.getBuffer`（:350）与 `updateBlockRecord` 计数 | 表侧更热 → 顺序反转为「先等 C2 表、后字节」，M1/M2 让位给 C2 |
| 5 | FileBytes 双链的真实盘占用 | import 后统计 `File Bytes` 表里 `BUF_IDS` 与 `LAYERED_BUF_IDS` 覆盖的链总字节数 / `.gbf` 总量 | 占比高 → 第一片收益点在 FileBytes 而非 block bytes；切片对象要换 |

（1、2 是最便宜的两条：一次全量分析就能拿到；建议先做这两条再决定是否投 3–5。）

## 5. LS-1 编号与裁定（已裁定）

- `LS-1` = 编号，只登记在 `docs/programdb/STAGE-INDEX.md` §4；本文与实现按 `M1`/`M2`/`M3` 表述。
- 裁定 ①：**「同片」= M1（只读）/ M2（写）/ M3（表所有权）三个阶段**，不要求一个 PR 内把表也下沉；M3 以 C2 完成为门；**切片不算完成直到 M3**。
- 裁定 ②：**D2 例外成立** —— 页与链（`ChainedBuffer`）所有权已整体归内核（C1 完成、契约测试通过），因此「页链 native、块行 Java」合法，M1/M2 可以先只下沉字节平面。
- 裁定 ③：**契约 §3.2 是新代码错误分类的唯一权威**；`db.NativeTableStorage` 的旧映射（`invalid_state → IllegalStateException`、`buffer too small → IOException`）登记为债务，不由本片修。
- 状态：已立项；**M1 / M1b / M1c / M2-lite 已交付；M3 已于 2026-12-08 按 DA79 收口**（M2 的范围与探针见 `l2-slice-memory-design.md` §10，DA68；本文 §6 的「当前不执行」已由 M1 落地取代，仅作决策留痕）。

## 6. 切入点（M1 已按此处落地；下表为决策留痕）

- 一度落过一版未接线骨架（`NativeMemoryBackend` FFM 客户端 + `MemoryBlockDB` 单点 `L2_NATIVE_BYTES` 接线），按「先摸底、不着急动手」**已回退，代码零改动**；本节只留结论。
- 切入点仍是 `MemoryBlockDB.getBytes(long offset, byte[] b, int off, int len)`：① 可观察面最小（只读、无锁、无事件，只剩 O2/O3/O5 三项）；② ABI 面最小（标量 + `byte[]`，不触发页视图规则）；③ 上层形状已就位 —— `MemoryMapDB.getBytes` 本来就是「找块 → 调块 getBytes → 累加」的循环（:1264-1277），换内层不惊动调用方。
- 但这条优先级**由 §4-1/§4-2 的数据决定**：若子块数≈1 且调用都很短，应改攻 FileBytes（§4-5）。

## 7. 与前提不符之处 / 最反直觉的一条

1. 本树**没有 `ghidra.program.database.MemoryManager` 类**，也没有 `Ghidra/Program` 模块或 `:Program` 工程；实际管理器是 `MemoryMapDB`（mem/MemoryMapDB.java:44），编译单元是 `:SoftwareModeling`。任务前提里「按 102 处 `buf` 使用最大者」的扫描结论不适用于本树。
2. 契约 §5 没有 `program/database` 行（与 `docs/programdb/STAGE-INDEX.md` §5① 一致），本包的 O1–O5 目前只能由设计文档自述。
3. **最反直觉**：`FileBytes` 的字节在 DB 里是**两条链**——original + layered 影子（mem/FileBytesAdapterV0.java:149-155，`handle.createBuffer(buffers[i])`），块字节写入走影子链。所以同一个上传文件的字节在首次写之后同时存在两份，t/MemBlockDBTest.java:515 起的用例正是在断言「改动值」与「原始值」都能读回。任何下沉若只认 original 链，会**静默读到旧字节**，且 O1 的字节账会直接差一整份文件。
