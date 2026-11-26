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
| **G2-byte** | 降级为参考项（Q1 参数序跨运行不稳定），不作为硬门禁 | 同进程内两模式写出后逐字节比对，差异仅允许参数区顺序 |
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
| 子类覆写 `putFreeBlock` | `LocalManagedBufferFile` 依赖立即写入语义 | 先补 `gn_bfile_put_free_block`（§3），不做内存缓冲近似 |
| 并发 | `LocalBufferFile` 方法多为 `synchronized` | native 调用在 Java 监视器内，句柄表用 mutex；不做额外锁 |