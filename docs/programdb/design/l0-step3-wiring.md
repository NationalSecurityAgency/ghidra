# L0 步骤 3 接线设计：`LocalBufferFile` → native bfile

日期：2026-11-26（Asia/Tokyo）
状态：**设计，待实施**
上游：`docs/programdb/mvp-plan.md` §3.2 步骤 3、`docs/programdb/design/l0-buffer-layer-design.md`、`docs/programdb/design/l0-abi-draft.md`

---

## 1. 目标与非目标

目标：让 `.gbf` 的**字节读写与头部/空闲链/参数维护**由 Rust 完成，Java 侧 `LocalBufferFile` 只保留类型契约与对象外观（`DataBuffer` 语义、`BufferFile` 接口行为）。出口是 G2-sem（原版 Java 语义一致）+ G3（Rust 写 → 原版 Java 读）。

非目标：`LocalManagedBufferFile` 的版本/ChangeMap 子集、`BufferMgr`（步骤 4）、`InputBlockStream`/`OutputBlockStream`（Q6 裁决留 Java）。

## 2. 接线方式（选定方案）

不改调用点、不改方法签名。在 `LocalBufferFile` 内新增两个字段：

```java
private final NativeBufferBackend nativeBackend;  // null = 纯 Java 旧路径
private long nativeHandle;                        // GN_NULL_HANDLE = 无
```

- 开关：系统属性 `ghidra.db.nativeBuffers.enabled`（默认 **false**），`NativeBufferBackend.tryLoad()` 返回非 null 且属性为 true 时才启用。
- 构造函数在完成既有 Java 初始化后，若启用则 `create`/`open` native 句柄，并**用 native 的 getter 回填 Java 字段**（`blockSize`、`bufferSize`、`bufferCount`、`fileId`、`userParms`、`freeIndexes`）。这样所有既有 getter 与子类观察到的状态不变。
- 读路径：`get(DataBuffer,int)` → `nativeBackend.get(handle,index,scratch)`；把 `id`/`empty`/payload 写回 `DataBuffer`；`dirty=false`。语义与 Java 逐条对齐（见 §4）。
- 写路径：`put(DataBuffer,int)` → `nativeBackend.put(handle,index,id,empty,data)`；`index >= bufferCount` 时同步 `bufferCount = index+1`（与 Java `:730-734` 一致）。
- 生命周期：`close()` / `setReadOnly()` / `delete()` / `dispose()` 转 native；`nativeBackend.close()` 在 `dispose` 时释放 arena。
- **回退**：任何 native 不可用（库缺失、ABI 主版本不符、build-id 失配、开关关闭）→ 字段为 null，全部走原 Java 代码路径，行为与今天完全一致。

### 2.1 双文件句柄问题（必须先想清楚）

Java 侧 `raf`（`RandomAccessFile`）不能关：`LocalInputBlockStream` / `LocalOutputBlockStream` 直接用 `raf`（Q6 裁决：block stream 留 Java）。而 native 的 `BufferFile` 自己也会打开同一个路径。所以 native 模式下**同一文件有两个句柄**：Java 一个、Rust 一个。

规则（必须在实现里写死）：

1. **native 模式下 `raf` 只服务 block stream**：`readHeader()` / `writeHeader()` / 所有块 `get`/`put` / `putFreeBlock` / `truncate` / 空闲链与参数落盘全部走 native。`flush()` 在 native 模式下直接 `return true`（native 每次调用即落盘，无缓冲）。
2. **不允许混写同一偏移**：block stream 打开期间，Java 用 `raf` 写整块；此时不该同时有 `put`。这是既有契约（`activeOutputBlockStream` 已用于互斥保护 `close()`），实现只需保持既有顺序。
3. **头只由 native 写**：`writeHeader()` 在 native 模式下是 no-op；`fileId` 由 native 在 `create` 时生成并回填 Java 字段（Java 侧 `random.nextLong()` 不再使用）。
4. `LocalBufferFileTest` 是门禁：开关 off 与 on 两种模式下测试结果必须一致。

### 2.2 方法级映射（源码行号来自当前 master）

| Java 方法 | 行 | native 模式动作 |
|---|---|---|
| `LocalBufferFile(int,String,String)` 临时文件 | `:196-206` | 保留 Java 建临时文件；`raf` 打开后 `native.createBufferFile(path, bufferSize)` |
| `LocalBufferFile(File,int)` 新建 | `:218-235` | 同上；`fileId` 用 native 回填值 |
| `LocalBufferFile(File,boolean)` 打开 | `:243-249` | `raf` 打开后 `native.openBufferFile(path, readOnly)`；不再调 `readHeader()`，改由 native getter 回填 `blockSize/bufferSize/bufferCount/fileId/userParms/freeIndexes` |
| `readHeader()` | `:453-500` | native 模式下不调用（保留代码供 fallback） |
| `writeHeader()` | `:502-541` | native 模式下 no-op（`setParamOrder` 由各 mutator 触发同步） |
| `get(DataBuffer,int)` | `:655-692` | 保留 `index > bufferCount` 与 "Bad buffer size" 的 Java 校验（文案不变）→ `native.get(handle,index,data)`；空块 `setId(-1)/setEmpty(true)` 且不动 `data`；`setDirty(false)` |
| `put(DataBuffer,int)` | `:694-735` | 保留只读/上限/"Bad buffer size" 校验 → `native.put(handle,index,buf.getId(),empty,data)`；`index >= bufferCount` 时 `bufferCount = index+1` |
| `putFreeBlock(int,int)` | `:577-592` | `native.putFreeBlock(handle,index,next)`；`index == bufferCount` 时 `bufferCount++`；`index > bufferCount` 抛 `EOFException("Free buffer index too large (i > n)")` |
| `truncate(int)` | `:752-761` | `native.truncate(handle,indexCount)` + 同步 `bufferCount` + 裁掉超范围 freeIndexes |
| `setFreeIndexes(int[])` | `:349-356` | 先 Java 校验（升序等既有逻辑）→ `native.setFreeIndexes(handle,indexes)` |
| `setParameter/clearParameters` | `:314/:327` | 改 `userParms` 后 `native.setParam/clearParams`；名字顺序由 `setParamOrder` 在写头前同步 |
| `flush()` | `:768-792` | native 模式直接 `return true`（见 §2.1 第 1 条） |
| `setReadOnly()` | `:822-833` | `native.setReadOnly(true)` → `raf.close()` → `raf = new RandomAccessFile(file,"r")` → `readOnly = true` |
| `close()` | `:852-885` | native：`flush()`（no-op）→ `native.close(handle)`（native 内部写头）→ `raf.close()` |
| `delete()` | `:888-908` | `native.delete(handle)` → `raf.close()` → 文件删除 |
| `dispose()` | `:795-819` | 末尾追加 `nativeBackend.dispose(handle)`（幂等） |
| `clone(File,TaskMonitor)` | `:918-935` | `native.cloneFile(handle,destPath)`（native 已实现含 monitor 取消） |

## 3. 实施前必须先补的 ABI 缺口

对照 `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java` 的包内/受保护方法，当前 ABI 草案缺两项，**必须补上**，否则 `LocalManagedBufferFile` 无法工作：

| 缺口 | Java 出处 | 语义 | 建议签名 |
|---|---|---|---|
| 立即写入单个空闲块 | `putFreeBlock(int index, int nextFreeIndex)` `:577-592`（被 `LocalManagedBufferFile.java:263-273` 覆写并 `super` 调用） | 写 5 字节前缀（`EMPTY_BUFFER` + next），`index == bufferCount` 时 `++bufferCount`；`index > bufferCount` → `EOFException("Free buffer index too large (i > n)")` | `int32_t gn_bfile_put_free_block(gn_handle f, int32_t index, int32_t next_index)` |
| 截断到指定块数 | `truncate(int indexCount)` `:752-760`（包内，`BufferMgr` 用） | 只读时 `IOException("File is read-only")`；`file.setLength((indexCount+1)*blockSize)` 并更新 `bufferCount` | `int32_t gn_bfile_truncate(gn_handle f, int32_t index_count)` |

另需补齐 Java 侧 FFM 绑定（`NativeBufferBackend` 当前精简掉了）：`delete`、`isReadOnly`、`setReadOnly`、`getFileId`、`peek`、`poke`、`clone`，加上上述两个新函数。

## 4. 语义对齐要点（逐条来自 Java 源码）

| 操作 | Java 行为 | native 要求 |
|---|---|---|
| `get` 越界 | `index > bufferCount` → `EOFException("Buffer index too large (i > bufferCount)")` | `GN_E_EOF` + 同文案 |
| `get` 空块 | `empty=true`、`id=-1`、payload 不动 | 同 |
| `get` payload 长度 | `data.length != bufferSize` → `IllegalArgumentException("Bad buffer size")` | `GN_E_ILLEGAL_ARG` + 同文案 |
| `put` 只读 | `IOException("File is read-only")` | `GN_E_IO` + 同文案 |
| `put` index 上限 | `index > MAX_BUFFER_INDEX` → `EOFException("Buffer index too large, exceeds max-int")` | `GN_E_EOF` + 同文案 |
| `put` 空块 | 只写 5 字节前缀，不 zero 旧 payload | 同（已在 `bfile.rs` 实现） |
| `put` 扩容 | `index >= bufferCount` → `bufferCount = index+1` | 同 |
| 头写入时机 | `close()` / `setReadOnly()` / `delete()` 时 `writeHeader()` | 同（`bfile.rs` 已实现） |
| 参数顺序 | `Hashtable.keys()` 序，由门面传入 | `gn_bfile_set_param_order` |
| 空闲链 | 升序数组 → LIFO 递减链，头=最大 index | 已实现 |
| `truncate` 后 freeIndexes | Java 清理超出范围的 free index | native 需同样处理 |

## 5. 验收门禁

| 门禁 | 判定 | 做法 |
|---|---|---|
| **P1 native 真跑** | downcall 计数 > 0 且有非 fallback 的句柄 | 临时探针：`NativeBufferBackend` 静态计数 + 退出时打印；headless 跑一次导入；计数写进日志 |
| **P2 产出可观测影响** | 扰动 Rust 侧写出的某一字节 → 导出结果变化 | 扰动探针：临时让 native `put` 对 payload 首字节做 XOR 0x01；导出对比必须出现差异；**验收后删除探针** |
| **G2-sem** | 原版 Java 打开 Rust 写出的 .gbf，语义一致 | 用未打补丁的 Ghidra 打开同一工程，导出 listing/符号，与 native 模式导出比对 |
| **G2-byte** | ~~降级为参考项（Q1 参数序跨运行不稳定），不作为硬门禁~~ **已由 DA27 永久废弃**（Java 自身两次运行就差 27,387 字节，与参数序无关），不再作为门禁 | 同进程内两模式写出后逐字节比对，差异仅允许参数区顺序 |
| **G3** | Rust 写 → 原版 Java 读 | 与 G2-sem 同一次实验 |
| **G0/G1** | Rust 单测全绿、cargo build 干净 | `cargo test` |

## 6. 实施顺序

1. 补 ABI 缺口（`put_free_block`、`truncate`）+ Rust 单测 → 提交
2. 补 Java FFM 绑定（含 delete/readOnly/fileId/peek/poke/clone）→ javac 过
3. `LocalBufferFile` 双路径接线（默认 false）→ 单测 + headless 冒烟（开关 off/on 各一次）
4. P1/P2 探针 → 证据 → 删探针
5. G2-sem/G3 实验 → 验收报告 → 提交

## 7. 风险

| 风险 | 说明 | 对策 |
|---|---|---|
| 双写不一致 | Java 字段与 native 状态可能漂移（如 `bufferCount`） | native 为唯一真源；Java 字段只在构造时回填 + `put` 扩容时同步；`close` 后不再读 Java 字段做判断 |
| 句柄泄漏 | `LocalBufferFile` 未 close 就 GC | 记录句柄计数探针；`dispose` 兜底；MVP 阶段不引入 Cleaner |
| 子类覆写 `putFreeBlock` | `LocalManagedBufferFile` 依赖立即写入语义 | 已补 `gn_bfile_put_free_block`（§3），不做内存缓冲近似 |
| 并发 | `LocalBufferFile` 方法多为 `synchronized` | native 调用在 Java 监视器内，句柄表用 mutex；不做额外锁 |

## 8. 实施结果与实测证据（2026-11-26）

### 8.1 已落地

| 项 | 状态 |
|---|---|
| Rust `bfile` 文件层 + 22→24 个 `gn_bfile_*` 导出 | ✅ `cargo test` 39 passed |
| Java FFM 后端（`NativeBufferBackend`，含 delete/readOnly/fileId/putFreeBlock/truncate/peek/poke/clone/setFileId/setBufferCount） | ✅ javac EXIT=0 |
| `LocalBufferFile` 双路径接线（默认关闭） | ✅ 486 行改动 |
| 双模式驱动 `docs/programdb/tools/LocalBufferFileDualModeTest.java` | ✅ PASS |

### 8.2 双模式实测（同一驱动，仅切换开关）

| 项 | 纯 Java | native | 结论 |
|---|---|---|---|
| 主文件 `mode.gbf`（6 块 + 空块 + 参数 + truncate） | PASS | PASS（`NATIVE_BACKED=true`） | — |
| 空闲链文件 `mode-free.gbf`（8 块，free=[6,7]，落盘 LIFO 链） | PASS | PASS | — |
| `SHA_NOFILEID`（主文件，屏蔽 fileId） | `bc9f84a3…d1a5f5` | **同值** | 逐字节一致 |
| `SHA2_NOFILEID`（空闲链文件） | `9bb87320…1313ad` | **同值** | 含 free 链一致 |
| 字节差异 | — | 仅偏移 `8..15`（8 字节随机 fileId） | 符合预期 |
| 交叉读：Java 写 → native 读 | — | PASS | G3 方向 |
| 交叉读：native 写 → Java 读 | — | PASS | G3 方向 |
| 交叉读（空闲链文件，双向） | — | PASS（`FREES=6,7`、块 6/7 为空） | G3 方向 |

结论：**L0 文件层的 `.gbf` V1 读写已由 Rust 承接，字节级与原 Java 实现等价（除随机 fileId），双向可交叉读**。参数区顺序也一致（`alpha,beta`），说明 `setParamOrder` 通路正确。

### 8.3 实施中发现并修掉的语义偏差（Rust 侧）

发现过程中 Rust 层一度与原 Java 语义不符，靠 Java 侧补偿掩盖；按"Rust 必须忠实镜像 Java"原则全部改到 Rust 侧，补偿已删除：

| 偏差 | 原 Java 语义 | 修正 |
|---|---|---|
| `put_free_block` 把索引插入空闲列表 | `putFreeBlock` 只写 5 字节前缀 + 必要时 `bufferCount++`，不动 `freeIndexes` | 删除插入逻辑 |
| `set_param` 拒绝重名 | `Hashtable.put` 覆盖值、保留位置 | 改为原地覆盖 |
| `truncate` 保留 `index == index_count` 的空闲索引 | 截断后只存在 `0..index_count-1` | 改 `retain(i < index_count)` |
| 缺 `set_file_id` / `set_buffer_count` | `setFileId`/`setBufferCount` 是受保护 mutator，`LocalManagedBufferFile` 重建时需要 | 新增两个导出 |

### 8.4 遗留（下一步要处理）

1. **`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` 会变陈旧**：`copyNativeToModule` 只挂在 `:DB:jar`/`:DB:assembleGhidraModule` 上，`processResources` 只重算 build id 资源 → 只跑 `processResources` 时 os 目录里的 DLL 仍是旧字节，build id 失配 → 后端被禁用（WARN）。headless 端到端前必须先 `:DB:jar` 或显式 `-Dghidra.db.native.buffers.dll=<新构建>`。**建议把 `copyNativeToModule` 也挂到 `:DB:processResources`。**
2. **`LocalManagedBufferFile` 真实工程路径未验**：目前证据只在 `LocalBufferFile` 层；真实 headless 工程走 `LocalManagedBufferFile`（save/pre-save + `putFreeBlock` 覆写），必须单独跑。
3. **P1/P2 门禁未做**：双模式驱动已给出 `NATIVE_BACKED=true` 与交叉读，但 MVP 要求的"启动日志 + downcall 计数"（P1）与"扰动探针"（P2）留到 headless 端到端阶段补。
4. **block stream 路径**：`LocalOutputBlockStream` 通过 `raf` 写头块，native 句柄需 `refreshNativeState()` 重开刷新；该调用已加，但没有覆盖测试。