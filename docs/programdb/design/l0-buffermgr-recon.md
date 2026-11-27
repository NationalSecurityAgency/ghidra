# L0 侦察：`BufferMgr` 边界与 FFI 切面

范围：`Ghidra\Framework\DB\src\main\java\db\buffers\BufferMgr.java`（2133 行，下称 **BM**）。
判据：所有结论给 `file:line`；不确定处写 `未确认` 并说明确认手段。

先给出与任务书的三处事实纠正（后续所有小节依赖）：

- 缓存文件不是 `bufferFileCache*.tmp` / `.bf`，前缀/后缀是 `CACHE_FILE_PREFIX="ghidra"`、`CACHE_FILE_EXT=".cache"`（BM:48-49），对象是 `new LocalBufferFile(bufferSize, "ghidra", ".cache")`（BM:257），落在 `Application.getUserTempDirectory()`（BM:2123）。
- 公有面**没有** `startPreCache/stopPreCache/isPreCaching`；只有 `enablePreCache()`（BM:282），`startPreCacheIfNeeded/stopPreCache/preCacheSourceFile/preCacheBuffer` 全部 private（BM:708/685/732/774）。
- `getMaxUndos()` 返回的是 **checkpoint 数**，即 `maxUndos+1`（BM:597-598 vs BM:220）。

## 1. 公有契约清单

### 1.1 生命周期

| 签名 | 行 | 语义 |
|---|---|---|
| `public BufferMgr() throws IOException` | BM:155 | 无源文件；16KB / 4MB / 10 undos 默认 |
| `public BufferMgr(int requestedBufferSize, long approxCacheSize, int maxUndos) throws IOException` | BM:167 | 同上可调；无源文件 |
| `public BufferMgr(BufferFile sourceFile) throws IOException` | BM:178 | 有源文件，默认缓存与 undo |
| `public BufferMgr(BufferFile sourceFile, long approxCacheSize, int maxUndos) throws IOException` | BM:190 | 内部转调 `this(sourceFile,0,approxCacheSize,maxUndos)`（BM:191），bufferSize 从源文件取 |
| `private BufferMgr(BufferFile,int,long,int)` | BM:203-235 | 真正初始化：索引表、baseline checkpoint、cache 文件 |
| `public void dispose()` / `public void dispose(boolean keepRecoveryData)` | BM:402 / BM:414 | 释放 recoveryMgr、sourceFile、cacheFile，置空全部链表，`removeInstance`（BM:422-475） |
| `protected void finalize() throws Throwable` | BM:372 | 仅 `dispose(true)` |
| `public void enablePreCache()` | BM:282 | 仅当 `preCacheStatus==INIT` 且源文件是远程 `BufferFileAdapter` 才起线程 |
| `public void setDBVersionedSourceFile(LocalManagedBufferFile) throws IOException` | BM:1778 | 换源文件并重建索引表/cache（BM:1801-1810）；版本化场景，本阶段不支持 |
| `public boolean canSave() throws IOException` | BM:1452 | `corruptedState` → false；否则看 `sourceFile instanceof ManagedBufferFile` 的 `canSave()`（BM:1456-1459） |
| `public void save(String comment, DBChangeSet changeSet, TaskMonitor monitor) throws IOException, CancelledException` | BM:1828 | 经 `getSaveFile` 写新版本，`doSave` 后 `doSetSourceFile`（BM:1855-1896） |
| `public void saveAs(BufferFile outFile, boolean associateWithNewFile, TaskMonitor monitor) throws IOException, CancelledException` | BM:1913 | 写外部空文件；`associateWithNewFile` 决定是否接管为源（BM:1951-1953） |
| `public static void cleanupOldCacheFiles()` | BM:2122 | 删临时目录下所有 `ghidra*.cache` |

### 1.2 Buffer 访问

| 签名 | 行 | 语义 |
|---|---|---|
| `public synchronized DataBuffer getBuffer(int id) throws IOException` | BM:963 | 取 buffer 并 `locked=true`、`++lockCount`；同一 id 二次取抛 IOException（BM:981-982, BM:831） |
| `public DataBuffer createBuffer() throws IOException` | BM:996 | 分配新索引，`setDirty(true)/setEmpty(false)`，`++lockCount`（BM:1004-1018） |
| `public void releaseBuffer(DataBuffer buf) throws IOException` | BM:1031 | 按 `buf.isDirty()` 分派到 releaseDirty/Clean（BM:1034-1039），异常走 `handleCorruptionException`（BM:1042） |
| `public void deleteBuffer(int id) throws IOException` | BM:1153 | = getBuffer + `setEmpty(true)/setDirty(true)` + releaseBuffer（BM:1160-1163） |
| `public synchronized int getLockCount()` | BM:350 | 当前被借出的 buffer 数 |
| `public int getBufferSize()` | BM:357 | 每 buffer 字节数（非同步） |
| `public BufferFile getSourceFile()` | BM:364 | |
| `int getParameter(String)` / `void setParameter(String,int)` | BM:383 / BM:392 | 包内可见，直接转发 cacheFile（参数实际存在 cache 文件里） |

### 1.3 事务 / undo / redo

| 签名 | 行 | 语义 |
|---|---|---|
| `public boolean atCheckpoint()` | BM:1175 | `currentCheckpointHead == null`，即无未提交改动 |
| `public boolean checkpoint()` | BM:1186 | 无改动返回 false（BM:1189-1192）；有锁先抛 AssertException（BM:1194-1197）；成功清 `currentCheckpointHead` 返回 true |
| `public synchronized long getModCount()` | BM:1209 | 每次脏 release +1（BM:1098） |
| `public synchronized boolean isChanged()` | BM:1219 | `currentCheckpoint!=0 \|\| currentCheckpointHead!=null \|\| hasNonUndoableChanges` |
| `public boolean hasUndoCheckpoints()` | BM:1251 | `checkpointHeads.size() > 1` |
| `public boolean hasRedoCheckpoints()` | BM:1259 | `redoCheckpointHeads.size() != 0` |
| `public int getAvailableUndoCount()` | BM:1266 | `checkpointHeads.size()-1` |
| `public int getAvailableRedoCount()` | BM:1273 | `redoCheckpointHeads.size()` |
| `public boolean undo(boolean redoable) throws IOException` | BM:1284 | 有锁抛 AssertException（BM:1288-1291）；无历史返回 false（BM:1294-1296）；redoable 时把 checkpoint 移入 redo 栈（BM:1348-1351），否则丢弃并清空 redo 栈（BM:1353-1357） |
| `public boolean redo()` | BM:1374 | **无 checked 异常**；有锁抛 AssertException（BM:1378-1381）；把 redo 栈顶还原为当前 checkpoint（BM:1392-1441） |
| `public void setMaxUndos(int maxUndos)` | BM:567 | `maxCheckpoints = maxUndos<0 ? 10 : maxUndos+1`（BM:570）；随后 pack 到上限并清 redo 栈（BM:571-574） |
| `public int getMaxUndos()` | BM:597 | 返回 `maxCheckpoints`（= 配置值+1，差一语义） |
| `public void clearCheckpoints()` | BM:582 | `checkpoint(); setMaxUndos(0); setMaxUndos(old)`（BM:586-588）——见 §2 的 +1 漂移问题 |
| `public synchronized boolean modifiedSinceSnapshot()` | BM:1466 | 上次 recovery snapshot 之后是否改过 |

### 1.4 统计 / 诊断

`getCacheHits()` BM:2067、`getCacheMisses()` BM:2071、`getLowBufferCount()` BM:2075、`resetCacheStatistics()` BM:2079、`getStatusInfo()` BM:2085（纯文本状态）、`getAllocatedBufferCount()` BM:2114（`indexCount-freeIndexCount`）、`getFreeBufferCount()` BM:2118。

### 1.5 恢复（本阶段 out of scope，仅列签名）

`takeRecoverySnapshot(DBChangeSet,TaskMonitor)` BM:1479、`getRecoveryChangeSetFile()` BM:1589、`clearRecoveryFiles()` BM:1602、`recover(TaskMonitor)` BM:1625、包内 `recover(RecoveryFile,int,TaskMonitor)` BM:1651、`static canRecover(BufferFileManager)` BM:1744。

### 1.6 pre-cache 线程

- `startPreCacheIfNeeded()` BM:708-726：`preCacheThread != null` 先抛 `IllegalStateException("pre-cache thread already active")`（BM:709-711）；随后仅当 `sourceFile instanceof BufferFileAdapter && isRemote()` 才真正建线程（BM:712-718）；线程名 `"Pre-Cache"`、`MIN_PRIORITY`（BM:721-722）。
- `stopPreCache()` BM:685-702：`interrupt()` + `preCacheLock.wait()` 等线程收尾（BM:690-697）。
- `preCacheSourceFile()` BM:732-766：从 `getInputBlockStream` 逐块读、`preCacheBuffer` 落 cache 文件；`finally` 里 `STOPPED / thread=null / notifyAll`（BM:760-764）。
- 触发点只有两处：构造期 `alwaysPreCache`（BM:271-273，属性 `db.always.precache` BM:38）与 `enablePreCache()`（BM:283-287）。

## 2. 状态与不变量

### 2.1 字段表（BM:55-148）

| 字段 | 行 | 性质 |
|---|---|---|
| `static HashSet<BufferMgr> openInstances` | BM:55 | 静态注册表，ctor 加入（BM:234）、dispose 移除（BM:475），关闭钩子统一 `dispose(true)`（BM:301-316） |
| `maxCheckpoints` | BM:57 | = maxUndos+1（BM:220, BM:570）；注释写"minimum = 2"，因为 0 号是 baseline |
| `maxCacheSize` | BM:58 | **以 buffer 个数计**，`approxCacheSize/bufferSize`，下限 64KB（BM:223-225） |
| `currentCheckpoint` | BM:60 | 单调递增的事务序号，初值 0（ctor 的 startCheckpoint，BM:228） |
| `corruptedState` | BM:62 | 粘滞错误位；置位后多数入口抛 `IOException("Corrupted BufferMgr state")` |
| `sourceFile` / `cacheFile` | BM:64-65 | 源 `.gbf`（可为 null）/ 临时 cache `LocalBufferFile` |
| `snapshotLock` | BM:68 | 二级锁，所有写操作先拿它再拿 `this`（BM:997-998 等） |
| `modifiedSinceSnapshot` / `hasNonUndoableChanges` / `modCount` | BM:69-71 | 见 §2.3 |
| `bufferSize` | BM:73 | buffer 字节数，源文件存在时取自源（BM:211） |
| `cacheHead/cacheTail/cacheSize/buffersOnHand` | BM:80-83 | 内存 LRU 双向链表 + 计数 |
| `lockCount` | BM:84 | 借出的 buffer 数 |
| `Stack<DataBuffer> freeBuffers` | BM:89 | 复用池，与 `buffersOnHand` 计数耦合（BM:676-680） |
| `cacheHits/cacheMisses/lowWaterMark` | BM:92-94 | 统计 |
| `checkpointHeads` | BM:99 | undo 栈，**index 0 恒为 baseline** |
| `redoCheckpointHeads` | BM:104 | redo 栈 |
| `currentCheckpointHead` | BM:110 | 当前未提交事务的 node 链头；null = 在 checkpoint 上 |
| `baselineCheckpointHead` | BM:116 | 最老可达版本链头，ctor 里 `= currentCheckpointHead`（BM:229） |
| `indexProvider` / `cacheIndexProvider` | BM:121-126 | 源文件索引（id 分配）与 cache 文件索引（diskCacheIndex 分配） |
| `ObjectArray bufferTable` | BM:134 | id → version-list head；容量 `indexCount+1024`（BM:136, BM:210） |
| `preCacheStatus/preCacheThread/preCacheLock` | BM:146-148 | 取值 `INIT/RUNNING/INTERUPTED/STOPPED`（BM:142-144） |

### 2.2 不变量

- **I1** `currentCheckpointHead == null ⇔ atCheckpoint()`（BM:1175）；`DBHandle` 直接用它判"有未提交改动"（DBHandle.java:518, DBHandle.java:564）。
- **I2** `checkpointHeads.get(0) == baselineCheckpointHead` 且 `size() >= 1`；ctor 先 `startCheckpoint()` 再取 (BM:228-229)，之后只在 `packCheckpoints` 里改 0 号链内容（BM:500-501）。
- **I3** `node.checkpoint != currentCheckpoint` ⇒ 该 node 必须先落盘到 cache 文件（`getBuffer` 的 BM:976-978），这样"读出来的 buffer 可以安全修改"。
- **I4** version 链首始终是"当前版本"：`getCachedBufferNode` 取 `bufListHead.nextVersion`（BM:901）；`releaseDirtyBuffer` 里 `node.prevVersion.id` 必须是 HEAD（BM:1121-1124，否则 `AssertException("Head expected")`）。
- **I5** `node.empty` 与 `indexProvider` 空闲表必须一致：empty 的 node 对应已释放索引（BM:1134-1137）；undo/redo 逐 id 对账，任何不一致都抛 AssertException（BM:1312-1343, BM:1397-1431）。这是全类最脆弱的不变量。
- **I6** `lockCount > 0` 时 checkpoint/undo/redo/save/saveAs/setDBVersionedSourceFile 全部拒绝（BM:1194-1196, BM:1288-1291, BM:1378-1381, BM:1841-1843, BM:1926-1928, BM:1795-1797）；`initializeCache` 也拒绝（BM:239-241）。
- **I7** `cacheSize <= maxCacheSize`（BM:610）；超限时借 `freeBuffers` 或驱逐 `cacheTail.prevCached`，都失败抛 `IOException("Out of cache buffer space")`（BM:626-630）。
- **I8** `diskCacheIndex >= 0` 的 node 与 `cacheIndexProvider` 已分配索引一一对应；`disposeNode` 负责归还（BM:527-530）。

### 2.3 派生状态 vs 真独立状态

派生（可由源文件与 cache 文件重建）：`bufferSize`（BM:211/216）、`indexProvider` 初值（BM:208-209 `getIndexCount()/getFreeIndexes()`）、`bufferTable` 初容量（BM:210）、`cacheFile` 全部内容（纯缓存，`initializeCache` 里整个删掉重建，BM:243-257）。

真独立内存态（原生侧必须原样持有，无法从文件重建）：`checkpointHeads` / `redoCheckpointHeads` / `currentCheckpointHead` / `baselineCheckpointHead` / `bufferTable` / `currentCheckpoint` / `lockCount` / `modCount` / `buffersOnHand` / `freeBuffers` / 统计计数 / 三个布尔旗标 / `recoveryMgr` / pre-cache 状态。

### 2.4 几个实现细节（写实现前必须知道）

- `hasNonUndoableChanges` 只在 `packCheckpoints` 置 true（BM:509），只在 `doSetSourceFile` 与 `dispose` 清（BM:2059, BM:473）→ 一旦发生历史丢弃，`isChanged()` 在 undo 回 baseline 后仍为 true（BM:1220，这是有意的）。
- `clearCheckpoints()` 有 +1 漂移：`oldMaxCheckpoints = maxCheckpoints`（已是 maxUndos+1），再 `setMaxUndos(oldMaxCheckpoints)` 会令 `maxCheckpoints = 旧值+1`（BM:585-588 vs BM:570），每次调用 undo 上限多 1。
- `checkpoint()` 的 javadoc 说"The redo stack will be cleared"（BM:1183），但实现只 `currentCheckpointHead = null`（BM:1199）；真正清 redo 栈的是下一次 `startCheckpoint`（BM:1230）。
- `returnToCache` 有 `// TODO: Set buffer ID`（BM:667）：node.buffer 的 id 由调用方（`createBuffer` BM:1014 / `getBufferNode` 的 `sourceFile.get` BM:815）保证，manager 自己不设。

## 3. 异常与日志契约

调用方确实在分支上依赖这些；FFI 映射必须保类型、保消息、保"置不置 corruptedState"的差别。

### 3.1 受检异常（`IOException`）

| 消息 | 行 | 触发条件 |
|---|---|---|
| `"Unable to re-initialize buffer cache while in-use"` | BM:240 | `initializeCache` 时 `lockCount != 0`（`setDBVersionedSourceFile` 路径） |
| `"Corrupted BufferMgr state"` | BM:966, BM:1001, BM:1157, BM:1483, BM:1655, BM:1792, BM:1838, BM:1919 | `corruptedState` 已置位；`getBuffer/createBuffer/deleteBuffer/takeRecoverySnapshot/recover/setDBVersionedSourceFile/save/saveAs` |
| `"Invalid buffer: " + id` | BM:972 | node 已删除或 buffer 为空 |
| `"Out of cache buffer space"` | BM:629 | cache 满且无空闲 buffer 且无可驱逐 node |
| `"Invalid buffer"` | BM:810 | `sourceFile == null` 却请求不存在的 id |
| `"Locked buffer: " + id` | BM:831 | 同一 id 被重复借出（**测试依赖它**，BufferMgrTest:142-149） |
| `"Invalid or locked buffer"` | BM:915 | `loadCachedNode` 遇到 locked/empty |
| `"Save not allowed"` | BM:1834, BM:1864 | 源不是 `ManagedBufferFile`，或 `getSaveFile()` 返回 null |
| `"Attempted save while buffers are locked"` | BM:1842 | `save` 时 `lockCount != 0` |
| `"Attempted saveAs while buffers are locked"` | BM:1927 | `saveAs` 时 `lockCount != 0` |
| `"Attempted checkout update while buffers are locked"` | BM:1796 | `setDBVersionedSourceFile` 时 `lockCount != 0` |

特殊：`canSave()` 在 `corruptedState` 时 **返回 false 而不抛**（BM:1453-1455），很多上层靠这个布尔值判断能否提交。

### 3.2 非受检异常

| 类型 | 消息 | 行 |
|---|---|---|
| `IllegalStateException` | `"pre-cache thread already active"` | BM:710 |
| `UnsupportedOperationException` | `getClass().getSimpleName()+".setDBSourceFile not allowed: "+sourceFile.getClass()` | BM:1784-1785 |
| `UnsupportedOperationException` | `"unsupported use of preCacheSourceFile"` | BM:735 |
| `IllegalArgumentException` | `"Buffer size mismatch"` | BM:1788 |
| `IllegalArgumentException` | `"Empty buffer file must be provided"` | BM:1923 |
| `RuntimeException` | `"Invalid use of recovery manager"` | BM:1487 |
| `RuntimeException` | `"Recovery snapshot only permitted for update of existing file"` | BM:1493-1494 |
| `AssertionError` | `"Invalid buffer state"` | BM:1116 |
| `ghidra.util.exception.ClosedException` | （无消息） | BM:896 |
| `ghidra.util.exception.AssertException` | `"Head expected"` / `"Can't checkpoint with locked buffers (N locks found)"` / `"Can't undo with locked buffers (N locks found)"` / `"Can't redo with locked buffers (N locks found)"` | BM:1123 / BM:1195-1196 / BM:1289-1290 / BM:1379-1380 |
| `AssertException`（无消息） | — | BM:664, BM:939, BM:1077, BM:1095, BM:1313, BM:1334, BM:1402, BM:1426 |

`AssertException` 是**内部一致性断言**，不是"用户错误"：每一条都对应 §2 的某个不变量被破坏。native 侧若把它们降级成普通 IO 错误，测试会从"断言崩溃"变成"静默错数据"。

### 3.3 `handleCorruptionException` 的分流（必须复刻）

`BM:1052-1069`：`ClosedException` 直接当 `IOException` 抛且**不置** `corruptedState`（BM:1055-1058，注释说明这是关库时的正常竞态）；其余异常先 `Msg.error(this, errorText, exception)`（BM:1060）再置 `corruptedState = true`（BM:1061），`IOException` 原样抛（BM:1062-1064），非 `RuntimeException` 包成 `RuntimeException`（BM:1065-1068）。调用点只有两个：`releaseBuffer` 传 `"BufferMgr buffer release failed"`（BM:1042）、`deleteBuffer` 传 `"BufferMgr buffer delete failed"`（BM:1166）。

### 3.4 日志

- `Msg.trace`：`"Pre-cache started..."`（BM:737）、`"Pre-cache added " + n + " of " + total + " buffers to cache"`（BM:749-750）。
- `Msg.error`：`"pre-cache failure: " + e.getMessage()`（BM:757）、`"Buffer file recover failed using: " + recoveryFile.getFile()`（BM:1731）、`handleCorruptionException` 的两条 errorText（BM:1060）。
- 断言/异常之外的错误一律不吞：`releaseBuffer`/`deleteBuffer` 的 `catch (Exception)` 都转 `handleCorruptionException`（BM:1041-1043, BM:1165-1167）。

### 3.5 FFI 状态码映射（建议）

`GN_E_IO` ← IOException；`GN_E_CLOSED` ← ClosedException；`GN_E_ILLEGAL_ARG` ← IllegalArgumentException；`GN_E_ILLEGAL_STATE` ← IllegalStateException / UnsupportedOperationException / AssertException / AssertionError；`GN_E_NO_SUCH_ELEMENT` ← `getParameter` 的 NoSuchElementException。消息用 `gn_last_error()` 逐字返回（header :110），Java 侧 `NativeBufferBackend` 用消息前缀重建异常类型与文本——**注意**消息含 `\u0020+ id` 动态部分（如 `"Locked buffer: 7"`），匹配时要用前缀而非全等。

## 4. 与 LocalBufferFile/LocalManagedBufferFile 的边界

`BufferMgr` 从不直接读写 `.gbf` 头；一切文件语义都经 `BufferFile`/`ManagedBufferFile` 接口（接口契约见 BufferFile.java:26-159、ManagedBufferFile.java:24-107）。

### 4.1 委托给源文件（sourceFile）

| 用途 | 调用 | 行 |
|---|---|---|
| 构造期取索引数/空闲表/buffer 大小 | `getIndexCount()/getFreeIndexes()/getBufferSize()` | BM:208-211 |
| 读入一个 buffer | `sourceFile.get(buf, id)` | BM:815 |
| 释放 | `sourceFile.dispose()` | BM:429 |
| 保存出口 | `LocalManagedBufferFile.getSaveFile(monitor)` / `ManagedBufferFile.getSaveFile()` | BM:1855 / BM:1860 |
| 版本注记 | `outFile.setVersionComment(comment)` | BM:1871 |
| 变更集文件 | `getSaveChangeDataFile()` | BM:1879 |
| 保存收尾（提交/丢弃） | `saveCompleted(success)` | BM:1892 |
| 能否保存 | `ManagedBufferFile.canSave()` | BM:1457 |
| undo 时算源文件索引上界 | `sourceFile.getIndexCount()` | BM:1305 |

### 4.2 `saveAs` 对输出文件的操作

`outFile.getIndexCount() != 0` 则拒绝（BM:1922，`IllegalArgumentException`）→ `doSave` 写块（BM:2004-2023）→ `outFile.setFreeIndexes(...)`（BM:2028，**必须在流式写完之后**，注释 BM:2025-2027）→ `setParameter` 逐条（BM:2033）→ `outFile.setReadOnly()` 收尾（BM:1942）；失败则 `outFile.delete()`（BM:1947）。

### 4.3 缓存文件（cacheFile 是 `LocalBufferFile`，不是 `ManagedBufferFile`）

建/删：BM:257 / BM:243-245 / BM:433。读写：`get` BM:917、BM:1552；`put` BM:945、BM:949。参数读写：BM:384、BM:393、BM:263-266、BM:2031-2034。`getBufferSize` BM:613、BM:1520。

### 4.4 谁写头、`putFreeBlock` 在哪

- `BufferMgr` **不调用 `putFreeBlock`**（全文无该符号）。空闲索引链的维护完全下沉到实现侧；`putFreeBlock` 现有导出在头文件（ghidra_native_db.h:194，镜像 `LocalBufferFile.putFreeBlock`）。
- 头的实际写入点只有三处：`setFreeIndexes`（BM:2028）、`setParameter`（BM:2033）、`setReadOnly`（BM:1942），加上 `saveCompleted`（BM:1892）——后者按接口 javadoc 负责"把保存文件重开为只读以提交"（ManagedBufferFile.java:71-79）。`LocalManagedBufferFile.saveCompleted` 内部是否调 `putFreeBlock`：`未确认`，确认方式为读 `LocalManagedBufferFile.java` 的 `saveCompleted`。
- `setReadOnly` 也在 `BufferFile` 接口里（BufferFile.java:40-47，"读改写后重开为只读，或用于提交新版本"）；`BufferMgr` 只在 `saveAs` 里对 outFile 调用（BM:1942）。

## 5. 缓存文件与 save/saveAs 语义

### 5.1 缓存文件是什么

每个 `BufferMgr` 一个临时 `LocalBufferFile`，命名 `ghidra*.cache`（BM:48-49, BM:257），位置 `Application.getUserTempDirectory()`（BM:2123）。它保存"已被逐出内存或被新版本取代"的 buffer 字节 + 全部文件参数（构造时从源文件复制一份，BM:262-267）。`diskCacheIndex` 由 `cacheIndexProvider` 分配（BM:944），node 释放时归还（BM:528）。

写入时机：`unloadCachedNode`（BM:935-952，索引未分配则分配，`isDirty` 则覆写，然后 `isDirty=false`）；`getBuffer` 在 `node.checkpoint != currentCheckpoint || currentCheckpointHead == null` 时强制落盘（BM:976-978）；`preCacheBuffer`（BM:789，随后把内存 buffer 丢回池）。
读取时机：`loadCachedNode`（BM:917）、`takeRecoverySnapshot`（BM:1552）。
删除时机：重建时（BM:243-245）、`dispose` 时（BM:432-435）、VM 关闭钩子兜底（BM:301-316）、启动期 `cleanupOldCacheFiles()`（BM:2122-2132）。

### 5.2 `save` 如何 rebaseline

`save()` 顺序（BM:1828-1899）：取 `getSaveFile`（BM:1855/1860）→ 可选 `setVersionComment`（BM:1871）→ `doSave`（BM:1874）→ 可选 changeSet 写入（BM:1877-1887，非版本化场景为 null）→ `finally saveCompleted(success)`（BM:1892）→ `doSetSourceFile(outFile)`（BM:1896）。

`doSetSourceFile`（BM:2037-2065）是 rebaseline 的核心：dispose 旧源（BM:2040-2043）→ `setMaxUndos(0)` 把所有版本压进 baseline（BM:2047）→ `currentCheckpointHead = null` 强制下次修改开新 checkpoint（BM:2048）→ 恢复 maxCheckpoints（BM:2049）→ 遍历 baseline 链把 `modified=false, checkpoint=0`（BM:2052-2057）→ `currentCheckpoint = 0`、`hasNonUndoableChanges = false`（BM:2058-2059）→ 换 `sourceFile`（BM:2060）→ `recoveryMgr.clear()`（BM:2062-2064）。**cache 文件不删也不清**：baseline 版本仍靠它承载。

失败路径：`doSave` 抛异常 → `success=false` → `saveCompleted(false)` 使输出文件失效（ManagedBufferFile.java:74-77）→ `doSetSourceFile` 不执行，`sourceFile` 保持旧值（BM:1891-1896）。

### 5.3 `saveAs` 复制什么、不复制什么

复制：所有"非空 且 (`id >= preSaveCnt` 或 `checkpoint != 0` 或 `modified`)"的 buffer（判据 BM:1986、写入 BM:2014-2015；`preSaveCnt` 即输出文件原有索引数，BM:1968）、空闲索引表（BM:2028）、全部参数（BM:2031-2034）。
不复制：recovery 数据、undo/redo 历史（新文件只有 baseline）；`associateWithNewFile=false` 时调用方负责 dispose 输出文件（BM:1906-1907）；`true` 时走 `doSetSourceFile` 接管并 rebaseline（BM:1951-1953）。
`bufCount` 预扫描（BM:1979-1999）是给远程流式传输用的"块数先验"：不在 cache 里的 id 会被 `getBuffer/releaseBuffer` 临时拉进 cache（BM:1990-1998），这一步会改 `lockCount` 与缓存内容——native 化时必须照做，否则 `LocalBufferFile.getOutputBlockStream` 的计数与实际写入块数不符。

### 5.4 参数存储位置的坑

`BufferMgr.getParameter/setParameter`（BM:383-394）读写的是 **cache 文件**，不是源文件；`doSave` 时再把 cache 文件的参数复制到输出文件（BM:2031-2034）。因此"参数只在 save 之后才落到 .gbf"，native 实现若把参数直接存源文件，`saveAs` 到新文件的语义会变。

## 6. FFI 面设计草案

约定沿用现有 `gn_bfile_*`：`gn_handle` 句柄（`GN_NULL_HANDLE` 非法，header :44-46, :61）、返回 `int32_t` 状态码、出参用指针、`gn_buf` 双向字节面（header :135-141）。`gn_buf` 的两阶段长度协商沿用 `gn_bfile_get`（header :180）：首次以 `data=NULL/data_len=0` 调用拿长度，再按长度分配后二次调用。

### 6.1 导出清单（草案）

生命周期（薄封装）：
```
int32_t gn_bmgr_open(const char *source_path_utf8,        /* NULL = 无源文件 */
                     int32_t requested_buffer_size, int64_t approx_cache_size,
                     int32_t max_undos, gn_handle *out);
int32_t gn_bmgr_close(gn_handle bm);                      /* 等价 dispose(false) */
int32_t gn_bmgr_dispose(gn_handle bm);                    /* 幂等，同 gn_bfile_dispose */
int32_t gn_bmgr_get_buffer_size(gn_handle bm, int32_t *out);
int32_t gn_bmgr_get_lock_count(gn_handle bm, int32_t *out);
int32_t gn_bmgr_is_corrupted(gn_handle bm, uint8_t *out);
int32_t gn_bmgr_set_corrupted_state(gn_handle bm);
```
四个 Java 构造器收敛到一个 `gn_bmgr_open`：`source_path==NULL` 时用 `requested_buffer_size` + `LocalBufferFile.getRecommendedBufferSize`（BM:216），否则忽略它并用源文件值（BM:211）。

Buffer 访问（需要批量传字节）：
```
int32_t gn_bmgr_get_buffer(gn_handle bm, int32_t id, gn_buf *inout,
                           int32_t *out_id, uint8_t *out_empty, uint8_t *out_dirty);
int32_t gn_bmgr_create_buffer(gn_handle bm, gn_buf *inout, int32_t *out_id);
int32_t gn_bmgr_release_buffer(gn_handle bm, int32_t id, const gn_buf *in,
                               uint8_t dirty, uint8_t empty);
int32_t gn_bmgr_delete_buffer(gn_handle bm, int32_t id);
int32_t gn_bmgr_get_allocated_count(gn_handle bm, int32_t *out);
int32_t gn_bmgr_get_free_count(gn_handle bm, int32_t *out);
```
`release_buffer` 显式带 `id/dirty/empty` 是**必须**的：Java 侧 `releaseBuffer` 靠 `buf.isDirty()` 分派（BM:1034），而 `getBuffer` 不改 dirty、`createBuffer` 置 dirty（BM:1015）——裸字节数组无法表达这两个位。

事务（薄封装，布尔出参）：
```
int32_t gn_bmgr_at_checkpoint(gn_handle bm, uint8_t *out);
int32_t gn_bmgr_checkpoint(gn_handle bm, uint8_t *out_ok);
int32_t gn_bmgr_undo(gn_handle bm, uint8_t redoable, uint8_t *out_ok);
int32_t gn_bmgr_redo(gn_handle bm, uint8_t *out_ok);
int32_t gn_bmgr_clear_checkpoints(gn_handle bm);
int32_t gn_bmgr_set_max_undos(gn_handle bm, int32_t max_undos);
int32_t gn_bmgr_get_max_undos(gn_handle bm, int32_t *out);
int32_t gn_bmgr_has_undo(gn_handle bm, uint8_t *out);
int32_t gn_bmgr_has_redo(gn_handle bm, uint8_t *out);
int32_t gn_bmgr_get_undo_count(gn_handle bm, int32_t *out);
int32_t gn_bmgr_get_redo_count(gn_handle bm, int32_t *out);
int32_t gn_bmgr_get_mod_count(gn_handle bm, int64_t *out);
int32_t gn_bmgr_is_changed(gn_handle bm, uint8_t *out);
int32_t gn_bmgr_modified_since_snapshot(gn_handle bm, uint8_t *out);
```
`gn_bmgr_get_max_undos` 必须原样返回 `maxCheckpoints`（含 +1 语义，BM:597-598），否则 `DBHandle.setMaxUndos/getMaxUndos` 往返不闭合。

统计 / 诊断：
```
int32_t gn_bmgr_get_cache_stats(gn_handle bm, int64_t *hits, int64_t *misses,
                                int32_t *low_water, int32_t *cache_size,
                                int32_t *buffers_on_hand);
int32_t gn_bmgr_get_status_info(gn_handle bm, char *buf, uint32_t cap, uint32_t *out_len);
int32_t gn_bmgr_reset_cache_stats(gn_handle bm);
int32_t gn_bmgr_cleanup_old_cache_files(void);
```
`get_status_info` 用与 `gn_bfile_get_param_names` 相同的两阶段字符串协商（header :207）。

保存：
```
int32_t gn_bmgr_can_save(gn_handle bm, uint8_t *out);
int32_t gn_bmgr_save(gn_handle bm, const char *comment_utf8, const gn_monitor *mon);
int32_t gn_bmgr_save_as(gn_handle bm, gn_handle out_file, uint8_t associate,
                        const gn_monitor *mon);
```
`save(..., DBChangeSet changeSet, ...)` 的 changeSet 分支（BM:1877-1887，走 `DBHandle` + `changeSet.write`）**不进 native**：非版本化本地项目恒为 null，FFI 面直接不暴露该参数。

### 6.2 分类

**(a) 纯薄委托**（无数据面，一次 handle 调用即可）：`open/close/dispose/get_buffer_size/get_lock_count/is_corrupted/set_corrupted_state`、全部事务与计数类 14 个、`can_save`、`reset_cache_stats/cleanup_old_cache_files`。

**(b) 需要批量数据面**：`get_buffer/create_buffer/release_buffer`（`gn_buf` 双向；buffer 大小由 `get_buffer_size` 事先获知，故可用定长二次调用，无需 3 阶段）。`save/save_as` 不需要搬字节——数据在 native 侧，Java 只给 comment/monitor。

**(c) pre-cache 线程**：**不移植**。理由：`startPreCacheIfNeeded` 只在 `sourceFile instanceof BufferFileAdapter && isRemote()` 时启动（BM:712-718），mode A 非版本化本地项目下该分支永不成立；`enablePreCache()` 保留为 Java 空实现即可（BM:282-288 的语义在没有 remote adapter 时也就是个 no-op）。若将来要支持远程，方向是 native 内部线程 + `void (*progress)(uint32_t,uint32_t,void*)` 回调，而不是 Java 线程逐块调 native（后者每块一次 FFM 往返，正是 pre-cache 要避免的）。

**(d) `DBListener` 回调**：**全部留 Java**。理由三条：①`BufferMgr` 自身没有任何 listener 概念（全文无 `DBListener` 引用），`updateStarted/updateEnded/undoStackChanged/saveCompleted` 由 `DBHandle`/`ProgramDB` 触发；②native 侧回调 Java 需要 FFM upcall stub，生命周期与 GC 都难管；③Java facade 在 native 调用返回后按返回值自行发通知，语义完全等价（`undoStackChanged` 的判据用 `gn_bmgr_get_undo_count` 前后比较即可）。

## 7. 风险清单

按"会造成什么具体故障"排序。

**R1（最高）缓存一致性：Java 手里的 buffer 字节 vs native cache 文件。** `getBuffer` 把 node 从内存 cache 摘出并 `locked=true`（BM:979-982），字节所有权转移到 Java；native 侧如果把同一 node 又写进 `ghidra*.cache`（例如 `unloadCachedNode` BM:935-952 或 pre-cache BM:774-793），就有两份真值 → 提交后读到旧数据，undo 恢复成旧版本，且**测试不一定抓到**（BufferMgrTest 单线程、小 cache）。约束：借出（locked）期间 native 侧不得为该 node 保留任何字节副本；`diskCacheIndex` 必须视为"无 Java 引用"的标记。

**R2 DataBuffer identity / isDirty 语义丢失。** 若 FFI 用裸 `byte[]`，`isDirty`（BM:1034）、`empty`（BM:1132）、`id`（BM:1014）三个位没有任何载体 → 脏 buffer 被当干净（修改静默丢失）或干净 buffer 被当脏（每次读都产生一个 checkpoint 版本，undo 栈迅速被 pack 掉，且 `isChanged()` 永远 true）。必须按 §6.1 把这些位做成显式 FFI 参数。

**R3 block-stream 交互。** `doSave` 用 `LocalBufferFile.getOutputBlockStream(outFile, bufCount, monitor)` 一次性流式写出（BM:2004-2023），`bufCount` 先要预扫描一遍（BM:1979-1999）；`preCacheSourceFile` 用 `getInputBlockStream`（BM:740-748）。如果 native 把 save 实现成"回调 Java 逐块写"，每个 block 一次 FFM 往返，大程序集会退化到不可用；save 必须整体在 native 完成，只在结束时回 Java 报进度/成功。

**R4 `UndoableTransaction` / `DBRollbackException` 传播。** 回滚路径是 `DBHandle.doEndTransaction` 在 commit=false 时调 `bufferMgr.undo(false)` 然后 **抛** `DBRollbackException`（DBHandle.java:530-532），外层 `endTransaction` 捕获后 `notifyDbRestored()`（DBHandle.java:495-497）。因此 native `undo` 只能返回布尔/状态码，不能"抛异常跨 FFI"；Java 侧必须保留异常类型与时机，否则回滚变成静默失败（上层以为回滚了，实际数据还在）。

**R5 线程安全。** 入口普遍是 `synchronized(snapshotLock){ synchronized(this){ ... } }`（如 BM:1088-1089, BM:1187-1188），但 `getBuffer` 只有 `synchronized(this)`（BM:963）而 `getLockCount/getModCount/isChanged` 又是单锁。native 侧必须给每个 mgr 一把互斥锁并把所有导出串行化，否则 node 双向链表会被并发拉断（表现为 `AssertException` 或死循环）。`DBHandle` 的 `synchronized(db)` 外层串行化**未确认**（本次只确认了 `synchronized(this)`：DBHandle.java:512, DBHandle.java:641, DBHandle.java:687）；确认方式：读 `ProgramDB` 里对 `DBHandle` 的调用点。

**R6 索引/空闲表双份真相。** `undo`/`redo` 逐 id 对账 `node.empty` 与 `indexProvider`（BM:1305-1346, BM:1394-1434），任何分歧直接 `AssertException`。若 Java 侧还保留一份 `indexProvider`（例如为了 `getAllocatedBufferCount`），两份必然分叉 → 撤销后 buffer id 复用错乱（写坏别人的数据）。结论：索引表只能存在于 native。

**R7 recovery 与 cache 文件耦合。** `takeRecoverySnapshot` 直接读 `cacheFile.get(buf, node.diskCacheIndex)`（BM:1550-1553）——cache 文件一旦搬进 native，recovery 也必须进 native。本阶段 out of scope，所以 Java 面必须把 `takeRecoverySnapshot/getRecoveryChangeSetFile/clearRecoveryFiles/recover` 显式改成 `UnsupportedOperationException`（BM:1479, BM:1589, BM:1602, BM:1625），并确认 `DBHandle` 的调用点不会在生产路径上触发。

**R8 `corruptedState` 粘滞语义。** 一旦置位，`getBuffer`（BM:965）、`createBuffer`（BM:1000）、`deleteBuffer`（BM:1156）、`save`（BM:1837）、`setDBVersionedSourceFile`（BM:1791）等全部抛 `IOException("Corrupted BufferMgr state")`，`canSave` 返回 false（BM:1453-1455）。native 若只返回错误码而不"记住"该状态，测试里"出错后一切都失败"的期望会消失，上层还会继续用已损坏的库。

**R9 关闭钩子与 temp 文件泄漏。** `openInstances` + JVM shutdown hook 会对残留实例 `dispose(true)`（BM:295-316），`dispose` 里 `cacheFile.delete()`（BM:432-435）。native handle 若未被 dispose，`ghidra*.cache` 会残留；`cleanupOldCacheFiles()`（BM:2122-2132）只在启动期清理——测试里表现为临时目录膨胀而非失败，容易漏掉。

**R10 `clearCheckpoints` 的 +1 漂移（现存缺陷，移植时要么照抄要么修）。** BM:585-588 把已是 `maxUndos+1` 的 `maxCheckpoints` 又传给 `setMaxUndos`（BM:570 再加 1）。原生实现若"顺手修正"，`getMaxUndos()` 的返回值会与旧实现不同 → 任何断言 undo 容量的上层代码行为变化。建议：**照抄**并在注释里标注，等单独 issue。

## 8. 测试盘点

目录清单（`Ghidra\Framework\DB\src\test\java\db\buffers\`）：`BufferMgrTest.java`(877) / `DataBufferTest.java`(371) / `DummyBufferFileMgr.java`(73) / `LocalBufferFileTest.java`(315) / `VersionedLocalBufferFileTest.java`(1280) / `VersionFileTest.java`(171)。

全目录 grep `new BufferMgr` 只有 4 处，全在 `BufferMgrTest`：`BufferMgrTest.java:111`、`:715`、`:844`（另两处为 `BufferMgr` 类型声明/字段 :37）。`DummyBufferFileMgr.java` 只是 `BufferFileManager` 的桩，不构造 `BufferMgr`。→ **本目录内唯一直接覆盖 `BufferMgr` 的测试是 `BufferMgrTest`**。

夹具：`BUFFER_SIZE=256`、`CACHE_SIZE=4096`（BufferMgrTest:34-35）；`setUp` 建临时目录（:57-66）；`tearDown` `mgr.dispose()` + `deleteDir`（:68-76）；`initNewFile` 用 `new BufferMgr(BUFFER_SIZE, CACHE_SIZE, 10)`（:109-120）——注意 **maxUndos=10 时 `maxCheckpoints=11`**（BM:220），`testUndoAll` 的 "10 次" 断言正建立在此（:382）。

| 测试 | 行 | 断言要点 |
|---|---|---|
| `testCreateBuffer` | :122-178 | 新建前 `!isChanged()`（:127）；`createBuffer` 后 `getLockCount()==1`（:130）；脏释放后 `isChanged()`（:135）；对同一 id 二次 `getBuffer` 抛 `IOException`（:142-149，靠 BM:831）；字节往返 `Arrays.equals(fillPattern1,...)`（:155）；release 后 lockCount 归零（:153/:166/:176） |
| `testUpdateBuffer` | :179-206 | 覆盖写后 `validDataBuf`（:203）；释放/重取期间 lockCount 1↔0 |
| `testDeleteBuffer` | :208-235 | lockCount 全程 0 收尾（:214-234）；删除走 `setEmpty(true)+dirty` 路径（BM:1160-1163） |
| `testUndo` | :237-353 | `undo(true)` 后 `!hasUndoCheckpoints()/hasRedoCheckpoints()`（:253-255）、`!isChanged()`（:257）；多级 undo（:314-340）；栈底 `!undo(true)`（:352）；**id 复用**（:292 `buf.getId()==id`、:299 `id+1`） |
| `testUndoAll` | :355-389 | 循环 undo 计数 `assertEquals(10,count)`（:382）；到底 `!undo(true)`（:388）；但 `isChanged()` **仍 true**（:385）← `hasNonUndoableChanges`/`packCheckpoints` 的可见效果（BM:509, BM:1220） |
| `testRollback` | :391-497 | `undo(false)` 清 redo 栈（:403-405、:430-432）；id 复用（:436、:443）；`undo(false)` 到底后 `!hasUndoCheckpoints()&&!hasRedoCheckpoints()`（:483-484） |
| `testRedo` | :499-689 | `atCheckpoint()` 与 `getAllocatedBufferCount()` 全序列（:506-604）；`redo()` 序列（:617-666）每个 checkpoint 后 `atCheckpoint()` 恒 true；栈空 `!redo()`（:679） |
| `testSaveAs` | :691-720 | `saveAs` 到 `LocalBufferFile` 后 `!isChanged()`（:710）；重新打开读到 `fillPattern1`（:718） |
| `testSave` | :723-876 | 版本号推进 0→1→2→3→4（:757, :792, :808, :834）、`bfile.exists()` 与 `!exists()` 交替（:753/:762, :788/:793, :804/:809, :830/:835）；保存后新分配 id 为 `50+i`（:767）、`55+i`（:821）；:844 `new BufferMgr(bf)` 重开读回 fillPattern1/2（:850/:856/:862） |

**step-4 门禁**：`BufferMgrTest` 全文一字不改通过。命令（模块路径按仓库既有写法 `:DB:`，见 `docs\programdb\impl\w3-kernel-gradle-report.md:43-44`）：

```
gradlew :DB:test --tests db.buffers.BufferMgrTest
gradlew :DB:test --tests "db.buffers.*"        # 含 DataBufferTest / LocalBufferFileTest 回归
gradlew :DB:test                                # 整模块
```
native 打开后再跑一遍（两次都要绿）：
```
gradlew :DB:test --tests db.buffers.BufferMgrTest -Dghidra.db.nativeBufferMgr.enabled=true
```
`未确认`：仓库里除 `db.buffers` 外是否还有其它模块的测试间接依赖 `BufferMgr`（例如 `Features/Base` 的 ProgramDB 测试）。确认方式：`grep -r "BufferMgr" Ghidra/*/src/test` 或 `gradlew :DB:test --tests "db.*"` 之后再跑受影响模块的 test 任务。

## 9. 实施切分建议

每阶段都保持"树可构建 + 现有测试全绿"，且每阶段只碰一个可独立回滚的面。

**S1 — native 内核（不上线，flag 关闭）**
最小改动：`native/ghidra-native/src/db/bmgr.rs` 实现 node 模型（version 链 / checkpoint 链 / baseline）、`IndexProvider`、cache 文件（复用 `bfile.rs`，文件名 `ghidra*.cache`）、get/create/release/delete、checkpoint/undo/redo/packCheckpoints、计数与旗标；`ffi_bmgr.rs` 只导出 §6.1 的 (a) 类 + `get/create/release/delete_buffer`；`BufferMgr.java` **一行不改**。
门禁：`gradlew :DB:test` 保持原状（没有被调到）；新增 Rust 侧单测比对三条最容易错的行为——undo 的 id 复用（BM:1316-1341）、`packCheckpoints` 后 `hasNonUndoableChanges`（BM:509）、`undo(false)` 清 redo（BM:1353-1357）。

**S2 — 切 buffer 访问 + 事务（风险最高的一步，必须单 commit）**
最小改动：`BufferMgr` 变成 facade，旧的实现类原样搬到 `db.buffers.JavaBufferMgr`（flag 关闭时仍用它，保证 `BufferMgrTest` 有对照物）；facade 在 flag 打开时把 `getBuffer/createBuffer/releaseBuffer/deleteBuffer/checkpoint/undo/redo/atCheckpoint/isChanged/getModCount/has*/getAvailable*/setMaxUndos/getMaxUndos/clearCheckpoints/getAllocatedBufferCount/getFreeBufferCount/getLockCount` 全转 native；`DataBuffer` 字节与 `id/dirty/empty` 按 §6.1 显式过界。
门禁：`gradlew :DB:test --tests db.buffers.BufferMgrTest` 与 `... -Dghidra.db.nativeBufferMgr.enabled=true` **两次都绿**；对拍方式：同一测试类跑两遍，断言输出一致。

**S3 — save/saveAs/参数/统计**
最小改动：`doSave` 整体下沉（含 `getOutputBlockStream` 与 `setFreeIndexes` 顺序，BM:2004-2028）、`gn_bmgr_save/save_as/can_save`；`getParameter/setParameter` 改走 native cache 文件（BM:383-394）；`getStatusInfo/getCacheHits/.../resetCacheStatistics` 走 `gn_bmgr_get_cache_stats`。`setDBVersionedSourceFile`（BM:1778）在 native 下显式 `UnsupportedOperationException`。
门禁：`testSave`/`testSaveAs`（BufferMgrTest:691-876）两模式绿；`gradlew :DB:test` 整模块绿。

**S4 — 收口 out-of-scope 面**
最小改动：`takeRecoverySnapshot/getRecoveryChangeSetFile/clearRecoveryFiles/recover/canRecover` 在 native 下抛 `UnsupportedOperationException`（BM:1479/1589/1602/1625/1744）；`enablePreCache` 变 no-op（BM:282）；`dispose` 里 native handle 必须幂等释放；保留 `cleanupOldCacheFiles`（BM:2122，改成删 native 命名规则的临时文件）。
门禁：`gradlew :DB:test` 全绿；手工验证 temp 目录无 `ghidra*.cache` 残留。

**S5 — 拆桥**（**已按 DA32 暂缓，不执行；以下为历史计划**：`JavaBufferMgr` 长期保留为 change-map 源，打开工程周期走它，native BufferMgr 只服务 import 周期；生产 native 开关默认保持 false，见 DA46）
最小改动：删 `JavaBufferMgr`、删 flag 分支、默认 native；`BufferMgr` 只剩 §1 的公有签名。
门禁：`gradlew :DB:test`、`gradlew :DB:test --tests "db.buffers.*"`，再跑一次受影响上层模块（`未确认`范围，见 §8）。

排序理由：S1/S2 决定 undo/redo 与索引一致性（R6），必须最先拿到对拍证据；save（S3）虽然数据量大但语义简单（R3 只要"整体在 native"即可）；恢复/预缓存（S4）是纯删减，放在主路径稳定之后风险最低。