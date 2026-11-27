# L0 第 4 步 · S2 执行方案：BufferMgr 变门面，旧实现留作对照

日期：2026-11-26
上游：`docs/programdb/design/l0-buffermgr-recon.md`（契约）、`docs/programdb/L0-STEP4-S1-ACCEPTANCE.md`（S1 内核已可用）
下游：S3 迁 save/saveAs/参数、S4 收口 out-of-scope、~~S5 拆桥（删除 Java 实现）~~ **S5 已按 DA32 暂缓（`JavaBufferMgr` 长期保留，拆桥不执行）**

## 1. 目标与不变量

S2 只做一件事：**`db.buffers.BufferMgr` 从"实现"变成"门面"**，把 buffer 访问面与事务面无条件交给 Rust 内核；`save`/`saveAs`/参数/统计仍留在 Java（S3 再迁），但必须通过同一门面读到 native 的缓冲。

硬不变量（违反即回退）：

1. **默认关闭**：`-Dghidra.db.nativeBufferMgr.enabled` 未开启时，行为与今天**逐字节等价**（走原 Java 实现），`git diff` 之外无副作用。
2. **旧实现必须留在仓库里**作为对照实现：整类搬迁到 `db.buffers.JavaBufferMgr`（不改语义、不改错误串），`BufferMgr` 按开关分派。S5 才删。
3. **异常契约不变**：调用方捕获的异常类型与文案不变（`IOException` / `IllegalArgumentException` / `IllegalStateException`，含 `"Buffer size mismatch"`、`"Empty buffer file must be provided"`、`"pre-cache thread already active"`、`"Save not allowed"`、`"Corrupted BufferMgr state"`）。
4. **锁语义留在 Java**：`BufferMgr` 的 `synchronized` 方法边界不动（native 侧不加内部锁），S2 不引入并发模型变化。
5. **不做增量半途**：S2 结束时 buffer 面在 native 模式下**全部**走 native（不允许"有的方法走 native、有的偷偷走 Java"），否则 P2 门禁会假通过。

## 2. 面切分（S2 迁 / 不迁）

| BufferMgr 方法族 | S2 归属 | 依据 |
|---|---|---|
| 构造（`BufferMgr(File)`、`BufferMgr(int)`、`BufferMgr(File,int)` 等）、`getBufferSize`、`getLockCount` | 门面 → native `open` | recon §3 |
| `getBuffer`/`createBuffer`/`releaseBuffer(DataBuffer)`/`deleteBuffer`/`getAllocatedCount`/`getFreeIndexes`/`setFreeIndexes` | native | 缓冲面 |
| `checkpoint`/`undo`/`redo`/`atCheckpoint`/`hasUndoCheckpoints`/`hasRedoCheckpoints`/`getUndoCheckpointCount`/`getRedoCheckpointCount`/`clearCheckpoints`/`setMaxUndos`/`getMaxUndos` | native | 事务面（DA26：缓冲级 undo 属第 1 步） |
| `getModCount`/`isChanged`/`modifiedSinceSnapshot`/`setCorruptedState`/`isCorrupted`/`getCacheStats`/`resetCacheStats`/`getStatusInfo`/`cleanupOldCacheFiles` | native | 观察/统计面 |
| `save(ManagedBufferFile,String,TaskMonitor)`、`saveAs`、`getSaveParameters`/`setSaveParameter`/`clearParameters`（缓存文件侧）、`canSave` | **Java（S3）** | save 平面是 native stub；S2 让 Java 侧通过门面读 native 缓冲来写 `.gbf` |
| `enablePreCache`/`isPreCachingEnabled`/`getPreCacheTaskMonitor`、恢复相关 | **Java 原样（S4）** | recon 已证非版本本地项目不用；S4 决定是否抛 `UnsupportedOperationException` |

S2 里的 `save` 必须做到：native 模式下用**门面 API**（`getBufferSize`、`getAllocatedCount`、`getBuffer`/`releaseBuffer`、`getFreeIndexes`、`getSaveParameters`）遍历节点并写出 `.gbf`，不得直接读老实现的私有字段。（如果重构后老 `doSave` 只通过门面就能跑，最优解是复用它而不是重写。）

## 3. 开关与降级

- 开关：`-Dghidra.db.nativeBufferMgr.enabled`（true/TRUE/1）。
- 开关开启但后端不可用（DLL 缺失 / build-id 失配 / ABI 主版本不符）→ **WARN + 静默回退 Java 实现**，绝不抛异常（与 `NativeBufferBackend` 既有风格一致）。回退必须在 P1 日志里可见：`Msg.info(... "L0 native BufferMgr ACTIVE ...")` / `Msg.warn(... "falling back to Java BufferMgr")`。
- 不允许"开了一半"：`open` 失败即整体回退，不做部分方法回退。

## 4. P1/P2 门禁（沿用 G7 式双断言）

- **P1 生效**：headless 日志出现 `L0 native BufferMgr ACTIVE dll=… abi=0x10000` 且 shutown 时 `[L0] nativeBufferMgr downcalls=<n>`，`n` 远大于 0（参考：第 3 步的缓冲面 downcalls=13374）。
- **P2 有影响**：临时在 native `b.mgr` 写路径注入 1 字节扰动 → 导出的工程状态必须变化；撤掉扰动后必须恢复 PASS（照抄第 3 步 P2 的做法与清理纪律）。
- 语义门禁仍是 **G2-sem**（`compare-db.ps1` 7/7），G2-byte 已按 DA27 永久废弃。

## 5. 交付物

1. `db.buffers.JavaBufferMgr`（原实现搬迁，public/包内可见性按需要放宽，语义零改动）。
2. `db.buffers.BufferMgr`（门面，构造+分派+回退，方法签名与抛错不变）。
3. `docs/programdb/tools/BufferMgrDualModeTest.java`（两个实现同输入跑同一组断言，输出 `MODE=native|java` 与逐项 PASS/FAIL）。
4. 一份提交；`git diff` 里不得出现无关文件。

## 6. 风险与预案

| 风险 | 预案 |
|---|---|
| `BufferMgr` 有 ~100 个方法/字段被 `db.buffers` 与 `FileSystem` 依赖，搬迁会牵出可见性问题 | 先做"字段/方法引用点清单"再动手；包内可见性只在必须处放宽，不改成 public |
| 老实现有私有字段被同包其他类直接访问 | 保留字段名与可见性原样搬迁；编译错误逐条修，不重命名 |
| native 模式下 `save` 需要遍历节点，可能与老 `doSave` 的缓存假设冲突 | 首选复用老 `doSave` 逻辑；若其依赖 `nodeList` 内部结构，则加一个"通过门面读"的适配层，**不**在新路径里复制一份 save |
| 回退路径带来的双份状态 | 门面构造时一次性决定实现并写进 final 字段，运行期不切换 |