# L0 设计：db.buffers 块存储层迁移到 Rust

日期：2026-11-25（Asia/Tokyo）
状态：**已执行收口**（2026-11-27）——L0 门禁逐门结果见 `docs/programdb/MVP-ACCEPTANCE.md`；G6 按 DA46 记 FAIL（已知、不再修），生产 native 开关默认关闭。
前置：`docs/programdb/db-api-surface.md`（API 兼容面盘点）
最终目标约束：CLI 兼容、Java API 兼容、保留 C++、其余转 Rust（ProgramDB 在范围内）。

---

## 1. 目标与非目标

### 目标
1. 由 Rust 实现 `.gbf` 文件的读写、空闲块管理、缓冲区缓存、checkpoint、undo/redo 和恢复快照，即 `LocalBufferFile` 和 `BufferMgr` 的计算与 I/O 部分。
2. Java 端 `db.buffers` 的**公开类型签名完全不变**（类名、方法签名、异常类型、可继承性）。上层 70 个 `db` 类和 762 个使用文件都不改。
3. **`.gbf` 双向字节兼容**：Rust 写的文件 Java 原版能读，Java 原版写的文件 Rust 能读。现有工程无需迁移。
4. 灰度开关加 Java fallback，沿用反汇编切片的门禁模式。

### 非目标（本步不做）
- 不动 `db` 包（Table、B+ 树、DBRecord 等），这是 L1 的范围。
  > **限定（2026-11-27 审计）**：此"不动"是 L0 阶段性的。DA32 之后 `BufferMgr` 已变为门面（`enum Impl`）、`JavaBufferMgr` 作为 change-map 源长期保留，因此 L1 的边界不是"零改动"，而是"在门面之下迁引擎"。详见 `l1-scope-audit.md`。
- 不动远程和 RMI（`RemoteManagedBufferFileHandle`、`RemoteBufferFileHandle`、GhidraServer），只替换它们底下的本地文件。
- 不改 `.gbf` 格式，不加 checksum、版本字段或任何新结构。
- 不改 FileSystem 模块（`PackedDatabase` / `VersionedDatabase` / `PrivateDatabase`）。

---

## 2. 已核实的格式事实（来源：`LocalBufferFile.java`）

| 项 | 值 |
|---|---|
固定头偏移（全部大端，32 字节，写侧 `LocalBufferFile.java:518-526`、读侧 `:458-487` 逐字段对齐；**已核对，勿再改动**）：

| 字段 | 偏移 | 宽度 | 备注 |
|---|---|---|---|
| 魔数 | 0 | 8 | `0x2f30312c34292c2aL` |
| fileId | 8 | 8 | `FILE_ID_OFFSET=8` |
| 头格式版本 | 16 | 4 | `HEADER_FORMAT_VERSION = 1` |
| blockSize | 20 | 4 | 范围 `[512, 65536]`；默认 buffer 16 KiB（`BufferMgr.DEFAULT_BUFFER_SIZE`） |
| 首个空闲块索引 | 24 | 4 | `-1` 表示没有空闲块 |
| 用户参数个数 | 28 | 4 | 之后紧接参数区，从偏移 32 开始 |
| 用户参数 | `count:int`，之后每项为 `nameLen:int + UTF-8 name + value:int`；固定头长 32（`VER1_FIXED_HEADER_LENGTH`），总长不得超过 bufferSize；参数名不超过 40（`MAX_PARAM_NAME_LENGTH`）。**顺序（Q1 已核实）**：容器是 `Hashtable`（`LocalBufferFile.java:110`），`getParameterNames()` 返回 `keys()` 哈希桶序（`:332-341`），`writeHeader` 按该序写（`:525-537`）——非插入序、非排序、跨运行/JDK 不稳定。**Rust 必须消费 Java 门面传入的顺序，不得自行推导或排序** |
| 块布局 | 第 0 块是文件头；buffer `i` 位于第 `i+1` 块（`bufferCount = len/blockSize - 1`）；文件长度必须是 blockSize 的整数倍，否则判为 "Corrupt file" |
| 块前缀 | 5 字节（`BUFFER_PREFIX_SIZE`）：`flags:byte` + `id:int`；`bufferSize = blockSize - 5` |
| 空块 | `flags & 0x01`（`EMPTY_BUFFER`）。空块的 `id` 字段存的是**下一个空闲块索引**，构成空闲链表；读出时 `id = -1` |
| 空闲链表写回（Q2 已核实） | 内存 `freeIndexes` 恒升序（`setFreeIndexes` 内 `Arrays.sort`，`LocalBufferFile.java:348-352`）；`writeHeader` 按升序逐个 `putFreeBlock(index, prev)`（`:509-513`），每块链向**更小**的 index，`-1` 终止；头字段记**最后写入=最大 free index**（`:522`）。即：落盘是**以最大 index 为头的 LIFO 递减链**；读侧 `buildFreeIndexList`（`:543-568`）走链后重新升序排序。消费侧 `IndexProvider`（`IndexProvider.java:44-49/:71-76`）压栈后 pop 最大者（LIFO 分配） |
| 索引上限 | `MAX_BUFFER_INDEX = Integer.MAX_VALUE - 1` |
| 完整性 | **没有 checksum** |
| 相关文件 | `.gbf` 本体、`.ps` / `tmp*` 预存盘文件、`.tmp`、`ghidra*.cache` 缓存文件、版本文件、ChangeMap 文件、恢复文件（`RecoveryFile`） |

字节序：Java `RandomAccessFile` 一律大端。Rust 必须固定使用 `to_be_bytes` / `from_be_bytes`。

---

## 3. 架构

```
Java（签名不变）                         Rust（ghidra_native cdylib）
───────────────────────────            ─────────────────────────────
db.buffers.BufferMgr        ──FFM──▶   gn_bufmgr_*      缓存 / checkpoint / undo / recovery
db.buffers.LocalBufferFile  ──FFM──▶   gn_bfile_*       .gbf 读写 / 空闲链表 / 参数头
db.buffers.DataBuffer       （留在 Java，值对象；data[] 批量拷贝）
LocalManagedBufferFile / VersionFile / ChangeMap / RecoveryFile
                            ──FFM──▶   gn_vfile_* / gn_recovery_*（见 §6 分期）
Remote* / BufferFileAdapter（不动，仍包装本地 BufferFile）
```

### 3.1 Java 门面策略
- `LocalBufferFile` 和 `BufferMgr` 是**非 final 的公开类**，可能被外部继承。所以**不换类、只换实现**：类保留，字段和方法签名保留，方法体委托给一个 `NativeBufferBackend`（包内私有）。
- 门面边界是**外部可继承性的切点**：`LocalManagedBufferFile extends LocalBufferFile` 等内部子类保留在 Java 侧，不要求它们成为 native 门面的一部分。
- 原来的 Java 实现整体搬到 `JavaBufferBackend`，作为 fallback 和 oracle。
- 后端选择：`-Dghidra.db.nativeBuffers.enabled`。~~初期默认 false，按门禁逐步改成默认 true~~ **已被 DA46 取代：生产环境两个 native 开关（`ghidra.db.nativeBuffers.enabled` / `ghidra.db.nativeBufferMgr.enabled`）默认保持 `false`，不再计划"逐步改 true"**（L0 的 G6 记 FAIL、已知不再修，按功能达标收口）；运行时还必须在构建时写 build id 资源、加载时与 native 库导出 build id 比对，失配时警告并禁用 native。tracked `ghidra_native.dll` 按 MVP Q5 裁决删除，DLL 只来自本次构建。
- `DataBuffer` 不迁移：它只是 `id/dirty/empty/data[]` 的值对象，有 29 个生产文件直接用它。跨 FFM 时只拷贝 `data[]`。

### 3.2 Rust 模块
```
ghidra_native/
  src/db/
    gbf.rs        头 / 块前缀 / 空闲链表 编解码（纯函数，可 fuzz）
    bfile.rs      LocalBufferFile 等价物（文件句柄、get/put、参数、只读、clone、delete）
    bufmgr.rs     缓存（LRU，与 Java 同策略）、checkpoint 链、undo/redo、modCount、lock count
    cache_file.rs ghidra*.cache 临时文件
    recovery.rs   恢复快照（§6 第二期）
    ffi.rs        extern "C"：句柄表、错误码、last_error（thread_local）、panic 捕获
```

### 3.3 ABI 约定（沿用统一内核规范）
- 不透明句柄 `u64`，Rust 端用 slot map 管理，防止悬垂指针。
- 每个函数返回 `i32` 错误码，详细信息通过 `gn_last_error()` 取。
- **错误码到 Java 异常一一映射**，保持原有异常类型：`IOException`、`EOFException`、`ClosedException`、`IllegalArgumentException`、`NoSuchElementException`、`CancelledException`。消息文本也尽量一致，因为有代码和测试可能匹配消息字符串。
- buffer 传递：Java 用 `MemorySegment` 包住 `data[]`（或用 confined Arena 拷贝），每次调用只拷一次。
- 并发：Java 侧原有的 `synchronized` 保留在门面上，保证锁语义不变；Rust 内部再加一把 `Mutex`，防止误用。
- `TaskMonitor` 取消：通过回调函数指针 `cancel_check()` 轮询，调用方向是 Rust 到 Java（upcall），只在长操作中使用（save、clone、recover）。

---

## 4. 必须保持的行为语义（兼容检查清单）

| 类别 | 语义 |
|---|---|
| 文件 | 只读打开、`setReadOnly()` 后写入要抛异常、`delete()` 返回值、`dispose()` 幂等、close 后访问抛 `ClosedException` |
| 头 | 参数增删查、`getParameterNames()` 的顺序（要核实 Java 用的是哪种 Map，顺序影响写出的字节）、参数超长时抛 "Buffer size too small" |
| 空闲链表 | `getFreeIndexes` / `setFreeIndexes` 的顺序语义；写回时链表方向与 Java 一致（影响字节级兼容） |
| BufferMgr | `getBuffer` / `createBuffer` / `releaseBuffer` / `deleteBuffer`；lock count；`checkpoint()` 返回值；`undo(redoable)` / `redo()`；`getAvailableUndoCount` / `RedoCount`；`maxUndos` 截断；`clearCheckpoints()`；`saveAs` 时重基线；`isChanged` / `getModCount` / `atCheckpoint`；`setCorruptedState` / `isCorrupted` |
| 保存 | `save(comment, changeSet, monitor)`、`saveAs(outFile, associate, monitor)`、预存盘 `.ps` 文件的生命周期、`cleanupOldPreSaveFiles` / `cleanupOldCacheFiles` |
| 恢复 | `takeRecoverySnapshot`、`recover`、`canRecover`、`clearRecoveryFiles`、`dispose(keepRecoveryData)` |
| 统计 | cache hits/misses、`getStatusInfo()` 等（可放宽为"数值合理"，不要求一致） |

> 字节级一致只要求**落盘结果**一致。内存缓存的淘汰顺序可以不同，只要对外语义（undo 次数、modCount、是否 changed）相同。

---

## 5. 验收门禁

| 门 | 内容 | 判定 |
|---|---|---|
| G0 格式 | `gbf.rs` 单元测试 + 对 `.gbf` 头和块前缀的 fuzz（cargo-fuzz） | 不 panic；非法输入返回和 Java 同类的错误 |
| G1 自带测试 | `Ghidra/Framework/DB/src/test`（22 个文件 / 13.4k 行）在 native 后端下全绿，特别是 `db.buffers` 的测试（如 `VersionedLocalBufferFileTest`） | 100% 通过 |
| G2-sem 双向往返 | 对同一操作序列，Java 后端写 → Rust 读、Rust 写 → 原版 Java 读，并用导出比对器验证 listing/符号/函数/引用语义一致 | 硬门禁，必须通过 |
| G2-byte 逐字节 | 两边各自写出的文件逐字节相等（fileId 固定种子或比对时排除） | ⛔ **已永久废弃（DA27）**：纯 Java 自身两次运行就差 27,387 B，逐字节门禁无意义；不得再作为通过条件，只在历史文档保留结论 |
| G3 语料 | 打开 N 个真实工程（x86 / ARM / 大型程序，含历史版本创建的），只读打开并遍历全部 buffer，与 Java 结果逐块比对 | 全部一致 |
| G4 上层测试 | SoftwareModeling + TraceModeling + FileSystem 中依赖 DB 的测试集在 native 后端下全绿 | 与 Java 后端相同的通过集 |
| G5 端到端 | `analyzeHeadless` 导入、分析、保存，再用 Java 原版打开；GUI 打开、编辑、undo/redo、保存；**进程被杀 → 重开工程 → 最后保存状态完整** | 行为无差异；RecoveryFile 自动恢复不纳入 MVP |
| G6 性能 | JFR 对比同一工作负载的总耗时和 FFM 调用次数 | ❌ **L0 判 FAIL（已知、不再修，DA46）**：同配方端到端墙钟 **+38.5%（+16.2 s）**；结论"buffer 级过边界的形状注定是负收益"。**该门禁原样迁到 L1 作硬门禁**：≤+5%（基线 42.7 s ⇒ ≤+2.1 s），导入与打开两周期都测（历史"阈值待定，建议 ≤5%"已被 DA46 定案取代） |
| G7 负向 + native 生效 | P1：启动日志 `nativeBuffers=ACTIVE` 且 native downcall 计数 > 0；P2：native 写入时故意改一个字节，确认导出结果变化（证明测试有鉴别力）；验收后删除探针 | P1 与 P2 必须同时成立；仅 P1 成立视为 no-op |

---

## 6. 分期

| 期 | 范围 | 说明 |
|---|---|---|
| L0-a | `gbf.rs` + `LocalBufferFile`（get/put/头/空闲链表/参数/只读/delete/clone）**+ `LocalManagedBufferFile` 非版本子集**（save/pre-save、`putFreeBlock` 覆写 `LocalManagedBufferFile.java:263-273`、block-stream hook） | R1 已核实：本地工程 day-1 走 `PrivateDatabase`→`LocalManagedBufferFile`，此子集必须在第一期；先做只读，再做读写；过 G0–G3 |
| L0-b | `BufferMgr`：缓存、checkpoint、undo/redo、save/saveAs、cache 文件 | 过 G1、G4、G5、G6 |
| L0-c | `VersionFile`、`ChangeMap`、`RecoveryFile`（版本和恢复，仅 `VersionedDatabase`/共享工程路径） | 本地工程不用（`Database.java:429-447` 供给全 null）；共享工程和版本管理；GhidraServer 走本地文件的部分一起覆盖 |
| L0-d | ~~默认开启，Java 后端降为 fallback~~ **已作废（DA46）**：生产环境两个 native 开关默认保持 `false`，L0 按功能达标收口，"切默认开启"不再执行 | 原表文保留以便追溯；现结论见 `docs/programdb/MVP-ACCEPTANCE.md` §0/§9 |

---

## 7. 风险与对策

| 风险 | 对策 |
|---|---|
| FFM 调用粒度过细（每次 getBuffer 都要过边界） | BufferMgr 整体放在 Rust，Java 只在 get/release 时过一次边界；用 JFR 量化，必要时批量预取 |
| 没有 checksum，格式错误不容易发现 | ~~G2 逐字节比对~~ **G2-byte 已按 DA27 永久废弃**；改用 G2-sem 语义比对 + G3 语料 + G7 扰动验证 |
| 参数和空闲链表的顺序影响字节一致 | 实现前先核实 Java 用的容器类型和遍历顺序，写成测试 |
| 外部继承 `LocalBufferFile` / `BufferMgr` | 保留类和可覆写方法；protected 和包内方法的语义也照旧（实施前先跑继承点复核） |
| 跨 FFM 的异常和消息文本 | 错误码映射表加消息模板，G1 / G4 覆盖 |
| `finalize()`（BufferMgr 里有）和 native 资源释放 | 改用 `Cleaner` 兜底释放 native 句柄，`dispose()` 仍是主路径 |
| 恢复和版本文件格式还没细查 | L0-c 开始前单独做格式核实文档 |
| 构建和分发 | 依赖第 0 步：统一 `ghidra_native` cdylib 并接入 Gradle |

---

## 8. 开放问题（待决策）

1. L0 是否必须等第 0 步（统一内核 + Gradle）完成？建议：L0-a 可以和第 0 步并行开发，但合入前必须先完成第 0 步。
2. ~~G6 性能阈值定多少？~~ **已定（DA46）**：L0 的 G6 判 FAIL（已知、不再修，实测 +38.5% / +16.2 s）；同一条门禁原样迁到 L1 作硬门禁，阈值 **≤+5%**（基线 42.7 s ⇒ ≤+2.1 s），导入与打开两周期都测。
3. 外部插件对 `db.buffers` 的兼容等级：只保证公开 API，还是连 protected 也保证？建议先保证公开 API 与外部继承行为，protected/包内 hook 作为内部实现细节。
4. ~~fileId 生成：沿用 Java 的 `Random` 语义，还是允许 Rust 用自己的随机源？建议沿用 Java 语义或在 G2-byte 比对时固定种子/排除，不影响 G2-sem。~~ **G2-byte 已按 DA27 永久废弃**，本问题随之关闭（fileId 不再需要固定种子或排除，只要求 G2-sem 一致）。
5. `PrivateDatabase` vs `VersionedDatabase` 的版本文件/ChangeMap 路径需在 step 2 最终确认；在确认前不得宣称 R1 已关闭。

---

## 9. 下一步
- [x] 核实 `getParameterNames` 的容器顺序和 `freeIndexes` 的写回顺序，补进 §2（Q1=Hashtable.keys() 哈希桶序、Q2=升序数组/LIFO 落盘链，见 `l0-recon-findings.md`）
- [ ] 细查 `VersionFile` / `ChangeMap` / `RecoveryFile` 的格式（L0-c 前置；本地工程不用，R1 已核实）
- [x] 复核 `LocalBufferFile` / `BufferMgr` 的外部子类和 protected 使用（Q5：`LocalManagedBufferFile` 覆写包内 `putFreeBlock`（`:263-273`）并大量 super 调用，门面必须保留这些 hook；详见 `l0-recon-findings.md`）
- [ ] 起草 `gn_bfile_*` / `gn_bufmgr_*` 的 ABI 草案（`l0-abi-draft.md` 已有草案，Q1–Q3 已关闭；需补"写头参数顺序由门面传入"的 ABI 入口）
