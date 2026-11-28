# L1 B2 详细设计：native 崩溃恢复

日期：2026-11-28（Asia/Tokyo）
状态：**已评审并批准（DA51/DA53）；已实现并通过 G5 验收（DA54）**
依据：`l1-design.md` §2.2（DA51）、DA53、`l1-step1-cost-estimate.md` §2/§3/§5/§8。

## 1. 意图与边界

B1 已让打开周期的本地 `LocalManagedBufferFile` 主 `BufferMgr` 在双开关下走 native，但 native 当前不构造 `RecoveryMgr`，快照为 no-op、恢复不可用。B2 要关闭这个每次打开都会遇到的数据丢失缺口，使 native managed 程序库具备与 Java 等价的崩溃恢复能力。

**范围裁决：迁恢复格式与 buffer 数据面，不迁 A/B 编排。** Rust 负责 `RecoveryFile` 磁盘格式、buffer map/free 链、buffer 字节、原生 `Bm` 恢复应用和 durability；Java 保留 `RecoveryMgr` 的 A/B 轮换、时间戳选择、快照生命周期、`DBChangeSet` 回调、删除策略和公开门面。这符合 DA51“编排留 Java，经门面调 Rust 文件 I/O”，也避免 Rust 回调 Java。

非目标：

- 不迁 `LocalManagedBufferFile` 状态机或 `PreSaveTask`。
- 不迁 `DBChangeSet`、`DBHandle`、Table/Schema/事务层。
- 不迁 VersionFile/VersionFileHandler（B3）。
- 不实现完整 Rust `RecoveryMgr` 类。
- 不设 G6；生产 native managed 开关仍默认关闭。

## 2. 方案选择

### 方案 A：RecoveryFile 门面 + Java RecoveryMgr（采纳）

- 现有 `RecoveryFile` 改为门面，内部选择 Java/native 实现。
- `RecoveryMgr` 编排不变，经门面读写 native 快照。
- native `BufferMgr.recover` 调 Rust `RecoveryFile::apply_to_bm`。
- 优点：最小调用面、保留 Java 生命周期和 changeSet 边界、可直接复用 B1 FFI 模式。
- 代价：`RecoveryMgr` 本身仍是 Java；L1′ 前它属于保留编排，不违背“存储格式归 Rust”。

### 方案 B：完整 Rust RecoveryMgr（不采纳）

A/B 轮换、时间戳、文件删除、changeSet 回调和任务取消全部进 Rust。需要新增 Java upcall 或把 changeSet 协议也迁 Rust，范围和并发面显著扩大，偏离 DA51。

### 方案 C：仅用 Rust buffer 桥接，RecoveryFile 留 Java（不采纳）

只能让 native buffer 被 Java 快照读取，未迁移恢复磁盘格式，无法满足 B2 的格式层目标和字节对拍。

## 3. 硬约束

1. 复用 `ghidra.db.nativeBufferMgr.enabled` 与 `ghidra.db.nativeManaged.enabled` 双开关；不新增 B2 开关，二者默认 false。
2. 保持 `.gbf` V1 与 Java 公开/包内 API、异常类型和原文兼容。
3. 逐字保留历史错名：magic 键 `~RF.VersionFile`，valid 键 `~RF.OrigBufCnt`，空串 changeSet 需求键 `""`。
4. 参数落盘序由 Java 显式传给 Rust；Rust 不自行推导 Hashtable 枚举序。
5. 语义级对拍是主门禁；字节相等只用于受控小文件，并只掩可证明非确定的字段。
6. `canRecover` 永远只看磁盘，不受进程模式门控（DA34）。
7. native 恢复必须可取消；取消/IO 失败后按既有契约标记 corrupted，绝不静默回退到 Java 实例。
8. Windows 下快照提交前必须 `fsync`/FlushFileBuffers 或等价 durability；仅 `flush()` 不够。
9. B2 验收通过后才移除“native managed 无崩溃恢复”WARN；生产默认开启仍等 L1 G6。

## 4. 磁盘格式

### 4.1 文件与参数

快照文件为源文件同目录的 `snapshotA.grf` / `snapshotB.grf`，changeSet 为 `changeA.grf` / `changeB.grf`。RecoveryFile 是普通 GBF V1：块 0 为头，物理块 `i+1` 存逻辑 buffer `i`，块前缀为 `flags:u8 + id:i32`，payload 为 `blockSize-5`。

| 参数 | 含义 |
|---|---|
| `~RF.VersionFile` | magic `0x38DE7654` |
| `~RF.OrigBufCnt` | valid 标志 `1/0`，不是 buffer 数量 |
| `~RF.SrcIdHi/Low` | 源 fileId 的高低 32 位 |
| `~RF.TimestampHi/Low` | close 时墙钟毫秒 |
| `~RF.BufferCount` | 源逻辑 index 数 |
| `~RF.MapIndex` | buffer map 首节点物理 index |
| `~RF.FreeListIndex/Size` | 源逻辑 free list 首节点与长度 |
| `""` | 非零表示需要对应 changeSet 文件 |

### 4.2 节点布局

- 两类链节点 payload 偏移 0 都是 `next physical index`，偏移 4 起为 entries。
- map entry：`(源逻辑 ID, 恢复物理 ID)`，8 字节对齐，有效边界 `(payloadSize-8) & ~7`。
- free entry：源空闲逻辑 ID，4 字节对齐，有效边界 `(payloadSize-4) & ~3`。
- 两类链均以 `-1` 终止。
- 新节点 payload 先清零；更新时整链重写并**原地复用 next 节点**。逻辑终止符后的旧节点不释放、不清空，陈旧 next 指针也保留。不得照搬 VersionFile 的追加节点算法。

### 4.3 三份 free list 不得混淆

1. payload 中的源逻辑 free list；
2. `IndexProvider` 中的恢复物理索引 LIFO 栈；
3. GBF 头/空闲块 prefix 中的恢复文件物理 free chain。

map 字节顺序来自 Java `IntIntHashtable.getKeys()` 的桶顺序，不是插入顺序。Rust 移植 `IntIntHashtable` 的容量、重排与桶序算法，不新增逐 key FFI，也不用 `BTreeMap` 排序代替。free 保存升序，但删除 map 按调用者 free 数组原顺序执行，会影响后续物理分配。

## 5. Rust 核心 API

新增 `native/ghidra-native/src/db/recovery.rs`：

```text
RecoveryFile::create(path, src_file_id, index_count, buffer_size, param_order)
RecoveryFile::open_write(path, src_file_id, param_order)
RecoveryFile::open_read(path)
RecoveryFile::is_valid_for(src_file_id)
RecoveryFile::timestamp/source_file_id/index_count
RecoveryFile::set_index_count/set_free_index_list
RecoveryFile::put_buffer/get_buffer/remove_buffer
RecoveryFile::user_parameter_names/get/set/clear_user_parameters
RecoveryFile::set_parameter_order
RecoveryFile::close
RecoveryFile::apply_to_bm(&mut Bm, cancel)
```

实现拥有 `BufferFile + IndexProvider + source_file_id/index_count + map/free 首节点 + 精确 map 容器`。不复用 ChainedBuffer：RF 链没有 type 8/9、length、next@5、index base 或 XOR 字段，B1 ChainedBuffer 与 RF 不兼容。

`apply_to_bm` 顺序：

1. 校验目标 `Bm` 的 buffer size 与源快照一致；
2. 扩展 index 空间；
3. 恢复源 free list；
4. 按升序源逻辑 ID 覆盖 modified buffer；
5. checkpoint 并清除 modified-since-snapshot；
6. 任一失败/取消保持 corrupted，不发布半恢复状态。

`Bm` 需补 `set_index_count`、`set_free_index_list`、`reset_modified_since_snapshot` 和受控恢复入口；不得由 Java 逐 buffer downcall 恢复。

## 6. FFI 与 Java 门面

新增 `NativeRecoveryBackend`，复用 B1 的 generation handle、每句柄 mutex、thread-local error、两段式输出、panic-safe 和 monitor 模式。建议导出：

```text
gn_recovery_create_write / open_write / open_read
gn_recovery_is_valid_for / get_timestamp / get_source_id / get_index_count
gn_recovery_set_index_count / set_free_index_list
gn_recovery_put_buffer / get_buffer / remove_buffer
gn_recovery_get_user_params / get_user_param / set_user_param / clear_user_params
gn_recovery_set_parameter_order
gn_recovery_close / dispose
gn_recovery_apply
```

`RecoveryFile` 改为门面，现有 Java 实现移入包内 `JavaRecoveryFile`；公开/包内方法签名不变。门面选择规则：

- 打开时由所属 `BufferMgr` 显式绑定后端：native manager 且 L0+B1 均开启时用 native，否则 Java。
- 后端实例一旦绑定，单个 RecoveryFile 生命周期内不随运行期开关变化；`canRecover` 是一次性磁盘探测，可按当前开关选择后端。
- backend 缓存命中时仍重查双开关；native backend 不可用只记录一次 WARN 后回 Java 文件实现，绝不改变已选 `BufferMgr` 实例身份。

`BufferMgr` native 分支：

- 懒构造并持有 Java `RecoveryMgr`，与 Java 路径一致；
- `takeRecoverySnapshot/getRecoveryChangeSetFile/clearRecoveryFiles/recover` 走统一 `RecoveryMgr`；
- `recover(RecoveryFile, index, monitor)` 调 `gn_recovery_apply`；
- save/saveAs 关联源、换源成功、dispose 按既有规则 clear/dispose；
- 移除 recovery no-op 与“不支持恢复”抛错。

`RecoveryMgr` 的 A/B 选择、同时间戳双弃、槽轮换、changeSet 文件判定和删除策略保持 Java。文件删除仍 best-effort，但失败必须 WARN，不能假装成功；`canRecover` 下次按磁盘实况重新判定。

## 7. 错误、并发与耐久性

- 保留原文：`Can not update invalid recovery file`、`Recovery file not associated with source file`、`Invalid recovery file`、`Corrupt recovery file`、`Recovery file is corrupt - bad free list`、`Recovery file is corrupt - bad buffer map`、`Version file is closed`、`Version file is read-only`。
- Java 对重复 map key、负恢复 index、map 环校验不足。Rust 必须避免死循环/越界，可更早以既有 `bad buffer map` 文案拒绝损坏快照；这是唯一允许的“更早拒绝”差异，需 fixture 记录。
- 锁序固定 `snapshotLock → BufferMgr monitor → recovery handle → Bm handle`；不得出现反向获取。
- 快照期间阻断修改；取消检查覆盖 map/free 链重写和 buffer 拷贝。
- close 前 sync 数据与元数据；A/B 文件保持“无效文件 + 完成后置 valid”的现有发布语义，不引入 tmp+rename。发布顺序为“数据 sync → 写 valid → 再次 sync”；任一步失败都必须向上传播。
- `startSnapshot` 失败回退槽号；`endSnapshot` 的 close/sync IO 不得吞掉；abort 必须清理 snapshot 与 change 文件。上述属于修复既有 Java 缺陷，B2 双模式测试同时覆盖。
- 保存/换源前的恢复清理使用内部 checked 路径：先将旧快照置 invalid，再删除；无法使旧快照失效或删除时，保存/换源失败，不能留下下次可能误恢复的 valid 旧盘。公开 `clearRecoveryFiles()` 保持 void/best-effort，但失败必须 WARN。
- native 恢复取消或 IO 失败时立即 dispose native `Bm` 句柄、保留 corrupted 状态；门面所有后续 mutator 在入口拒绝，不依赖逐个封死 Rust 内部方法。

## 8. 测试与验收

### 8.1 单元与字节 fixture

- create/update/read 三模式；valid/invalid/srcId mismatch；缺 key/损坏 free/损坏 map；close 重开。
- map/free 链扩容、原地复用、陈旧尾部字节、LIFO 物理分配、参数序。
- Java/native 受控文件逐字节比较，仅掩 GBF fileId；timestamp 用可控时钟或单独掩去。
- Java 写→native 读、native 写→Java 读。

### 8.2 集成

- `RecoveryFileTest` 4 项、`RecoveryDBTest` 4 项在 native managed 开/关两组运行。
- changeSet 空/非空、undo/undo-redo、save 后清恢复、dispose 保留/删除。
- `canRecover` 在 B1 开/关均只看磁盘。
- native 快照后 `modifiedSinceSnapshot=false`，再次修改后 true。

### 8.3 G5 杀进程矩阵

新增独立子进程驱动，不增加生产钩子：

1. 打开→编辑→显式快照→杀进程→重开恢复提示→校验修改与 undo/redo。
2. 快照 A/B 写入期间杀进程。
3. pre-save、change-data、save/签入 rename、换源窗口杀进程。
4. Windows 文件锁/delete 失败/rename 失败注入。
5. 每种杀点校验最后保存状态完整、无非选中旧盘误恢复、无静默坏数据。

杀点通过子进程日志标记、snapshot/change/tmp/bak 文件出现或增长、源文件版本号变化等外部可观察状态定位；每个杀点最多重试 3 次，必须捕获“已进入目标阶段”的证据后才杀进程。若外部状态在预算内不可观察，该杀点判 FAIL，不得静默跳过。退出码不是唯一证据；必须采集恢复提示、文件状态、导出语义和反编译对拍。

### 8.4 B2 出口

- Rust 全量测试通过；native RecoveryFile 与 Java 对拍通过。
- native managed `RecoveryDBTest`/`RecoveryFileTest` 全绿，0 skip。
- G5 杀进程矩阵通过。
- 真实 ProgramDB：native 快照/杀进程/重开恢复成功；负向 B1 关闭走 Java 且行为一致。
- change-map 回退 WARN=0；B1 无恢复 WARN 在 B2 启用路径消失。
- 双开关仍默认 false；生产默认开启仍受 L1 G6 约束。

## 9. Builder check 裁决

1. **G5 杀点**：不加生产钩子；用日志/文件/版本号外部标记 + 每点最多 3 次重试，无法观察即 FAIL。代价是测试 driver 更复杂，且少数窄窗口可能受机器调度影响。
2. **恢复失败封死**：取消/IO 失败立即 dispose native `Bm`，门面入口拒绝后续 mutator。代价是必须释放句柄并保留 corrupted 诊断，不能原地重试。
3. **运行期开关**：RecoveryFile 后端在打开时按所属 BufferMgr 绑定，单文件生命周期不切换。代价是运行中改开关只影响新实例/新探测，不影响已打开快照。
4. **Windows 删除失败**：保存/换源走 checked 清理，先失效再删，失败即中止保存；公开 clear 仍 best-effort + WARN。代价是文件锁可能导致保存失败，但不会下次误恢复 valid 旧盘。
5. **map 桶序**：Rust 移植 `IntIntHashtable` 桶序，不增加逐 key FFI。代价是 Rust 多一份需字节 fixture 守护的数据结构实现。

## 10. 风险与回滚

- **Windows 非原子删除/重命名**：保留 A/B 与 valid 标志，失败 WARN，G5 注入验证。
- **半恢复状态**：取消/失败标记 corrupted，必须 dispose，不提供继续写路径。
- **字节序偏差**：字段级对照 + 受控 fixture；语义门禁不被字节 fixture 替代。
- **Java RecoveryMgr 仍是编排**：L1′ 前保留；若未来要求全 Rust 编排，另立里程碑，不在 B2 偷偷扩范围。
- **回滚**：B1 双开关关闭即回到 Java RecoveryMgr/RecoveryFile；native 快照文件保持 Java 可读，禁止格式升级。

## 11. 待批准事项

1. 认可方案 A 的边界：Rust RecoveryFile + Java RecoveryMgr 编排。
2. 认可损坏 map 可更早拒绝，但复用既有异常文案。
3. 认可修复 RecoveryMgr 的槽回退、close IO、abort 清理和 delete WARN。
4. 批准后进入 builder check，再生成 TDD 实施计划；产品代码由 subagent 在隔离 worktree 落地。
