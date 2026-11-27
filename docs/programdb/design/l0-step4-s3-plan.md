# L0 第 4 步 · S3 执行方案：save / saveAs / 参数 / 统计面迁 native

日期：2026-11-26
上游：S1（内核+FFI+Java 客户端）、S2（门面化，缓冲/事务/观察面已走 native，`docs/programdb/L0-STEP4-S2-ACCEPTANCE.md`）
下游：S4 收口 out-of-scope、~~S5 拆桥（删 `JavaBufferMgr`）~~ **S5 已按 DA32 暂缓（`JavaBufferMgr` 长期保留，拆桥不执行）**

## 1. 为什么 S3 必须做

S2 之后 native 缓冲面已在生产路径（一次真实分析 1119 万次 downcall），但**保存面仍是 Java**：`gn_bmgr_save` / `gn_bmgr_save_as` 在 S1 里是 stub（返回 `GN_E_ILLEGAL_STATE`），门面用"逐 id 探测 + 块流写 `.gbf`"的 Java 路径兜住。这有两个代价：

1. **不忠实**：native 持有唯一权威的节点/索引状态，Java 侧再枚举一遍等于两套状态机对账，S2 已因此在 `isAllocated()`/对账上踩过坑。
2. **不完整**：`save()` 的语义（重基线、`clearCheckpoints`、`hasNonUndoableChanges`、参数复制、`canSave()` 的嵌套判断）没有一处是 native 保证的，S5 删 `JavaBufferMgr` 时无处可退。

S3 的目标就是让"保存一次工程"整条链路都由 native 完成。

## 2. 范围

### 2.1 Rust 侧（`bmgr.rs` + `ffi_bmgr.rs`）

1. **`save(comment, monitor)`**：按 Java `BufferMgr.doSave` 的顺序 —— ①`canSave()` 检查；②把缓存里最新版本的已分配缓冲逐块写入 `sourceFile`（`LocalManagedBufferFile.putBuffer` 语义，落 `putFreeBlock`/`putFreeBlock(id,-1)` 与块前缀）；③复制缓存参数到 `.gbf` 头；④重基线（`clearCheckpoints()` + `current_checkpoint = 0`，对应 `JavaBufferMgr.java:2075`）；⑤`modCount`/`isChanged()` 变化；⑥返回是否 changed。
2. **`save_as(out_file, associate, monitor)`**：写出新 `.gbf`（`index_count` 语义：新文件 `getIndexCount()==0`）、必要时 `setSourceFile`（`associate=true`）。
3. **`can_save()` 落地真语义**：`!corrupted && sourceFile != null && sourceFile.isManaged() && …`（照 `JavaBufferMgr` 的嵌套判断逐条搬，含 `"Save not allowed"` 文案）。
4. **参数面**：缓存参数 → `.gbf` 头参数的复制由 native 做；`getSaveParameter`/`setSaveParameter`/`clearParameters` 已有导出，S3 只需确认保存时真的落盘。
5. **ABI 增补（只在必要时）**：若 `doSave` 需要"空闲索引列表"或"逐 id 是否脏/是否需要写"，就在 ABI 里加对应查询（`gn_bmgr_get_free_indexes`、`gn_bmgr_get_dirty_ids`），**不要**让 Java 再用"逐 id 探测 + 用错误文案判断空闲"的写法。ABI 变更要同步 C 头、Java 绑定、`l0-abi-draft.md`，并在提交信息里说明是增量（不算破坏性变更，因为尚未有任何外部消费者）。
6. **monitor**：保存过程要响应 `TaskMonitor.isCancelled()`（经既有 `gn_monitor` upcall），取消 → `GN_E_CANCELLED`。

### 2.2 Java 侧（`BufferMgr.java` 门面）

1. `save`/`saveAs`/`canSave`/保存参数在 native 模式下一律走 native；Java 模式下仍走 `JavaBufferMgr`。
2. 删掉 S2 为兜底加的"逐 id 探测枚举 + 块流写"路径（native 模式不再需要），保留必要的前置校验与异常文案。
3. `handleNativeCorruption` 与 `ClosedException` 放行规则不变。
4. `save()` 之后 `getSourceFile()`/`isChanged()`/`getModCount()` 的可见结果必须与 Java 模式逐字段一致。

### 2.3 不迁（明确留在 Java，写进 S4）

- `LocalManagedBufferFile` 源的 change-map / 版本化（Rust 无此层）→ 版本化工程仍整体回退 Java。
- 恢复快照 / `recover(RecoveryFile…)` / pre-cache。

## 3. 门禁（S3 出口）

| 门禁 | 命令 | 期望 |
|---|---|---|
| Rust 单测 | `cargo test --lib` | 全绿（S2 基线 64 + S3 新增） |
| JUnit（native 开） | `-I %TEMP%\l0native.init.gradle :DB:test --tests db.buffers.BufferMgrTest` | **9/9 PASSED**，其中 `testSave`/`testSaveAs` 走 native 保存面 |
| JUnit（native 关） | `:DB:test --tests db.buffers.LocalBufferFileTest --tests 'db.buffers.*BufferMgr*'` | 12 passed / 0 failed |
| 双模式对拍 | `BufferMgrDualModeTest` 两种模式 | 都 `DUAL RESULT: PASS 0`，`8.save`/`8.saveAs` 从 SKIP 变 PASS |
| G2-sem | headless off vs on + `compare-db.ps1` | 7/7 PASS |
| **G3（关键）** | native 写出工程 → 纯 Java（native 关）打开并导出 → 与 on 导出比对 | 7/7 PASS。这是 `.gbf` 双向兼容的回归点（DA25） |
| P2 | 在 native 保存路径注入 1 字节扰动 → 导出的工程状态必须变化；撤除后恢复 | 与 S2 P2 同纪律 |
| 回退 | 开关关掉后 `:DB:test` 全绿 | 与 S2 相同基线 |

## 4. 风险

| 风险 | 预案 |
|---|---|
| 保存语义比缓冲面复杂（重基线、参数落盘、`putFreeBlock` 顺序） | 以 `JavaBufferMgr.doSave` 为唯一规范，逐行对照实现；不"顺手改进" |
| 保存路径写错会**毁工程文件**（不是崩溃，是静默错数据） | 所有 E2E 在 `%TEMP%` 副本上跑；G3 用纯 Java 打开验证；先跑 `testSaveAs`（写新文件，不覆盖源）再跑 `testSave` |
| ABI 增补引发两侧漂移 | 头文件 + Java 绑定 + 文档同一次提交；`gn_bmgr_*` 全名 ASCII 扫描确认导出 |
| monitor 取消路径 | 与 Java 的 `TaskMonitor` 语义一致：取消返回 `GN_E_CANCELLED`，门面转 `IOException` 或原异常类型（照 Java 行为） |

## 5. 交付物

- Rust：`bmgr.rs`（save/save_as/can_save/参数落盘/重基线）、`ffi_bmgr.rs`（导出 + monitor 取消）、必要时 ABI 增补。
- Java：`BufferMgr.java` 门面保存面切 native 并删除兜底探测路径。
- 文档：`docs/programdb/L0-STEP4-S3-ACCEPTANCE.md`、DA29、`l0-abi-draft.md`（若增补 ABI）。
- 每步一个提交，`git diff` 不得含无关文件。