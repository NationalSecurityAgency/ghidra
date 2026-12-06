# C1 · M2 设计说明：四个结构操作下沉内核

日期：2026-12-06
上游：`docs/programdb/rust-core-c1-chained-buffer-plan.md` §2/§4（M2 定义）、`docs/programdb/rust-core-boundary-contract.md`（FFI 风格、错误码）
下游：M3 随机序列差分（本单元的差分测试已提前铺设）

## 1. Java 侧现在实际做了什么

四个操作的共同点：**结构变更 = 改内存里的 id 表 + 按表改页面**。`ChainedBuffer` 不持有页面，所有页面改动都走 `bufferMgr.getBuffer/createBuffer/releaseBuffer/deleteBuffer`。

`setSize(int, boolean)`：`prepareStructuralChange()`（close + `reloadNativeIdTables`）→ `grow` 或 `shrink`。

- `grow(newSize, preserveData)`：`size` 先改成新值，再分三支。
  - 单页且 `newSize > dataSpace`（升格）：`createBuffer()` 新数据页；`copy(1, firstBuffer, 5, oldSize)` 搬旧载荷；`[1+oldSize, 1+indexedDataSpace)` 清零（XOR 链写掩码，掩码下标从 `oldSize` 起，即数据相对偏移）；`createIndex(firstBuffer)` 把**原页原地**改成索引页（同一 id，不 clear 页面：只写 type/length/next 和 125 个 `-1` 槽，页尾 `[509,512)` 留着旧载荷）；按需 `appendIndexBuffer` 追加索引页；最后 `addBuffer(0, newData)` 写槽 0 并给数据页置 type=9。
  - 单页且 `newSize <= dataSpace`：只重写长度字段，**不清零**。
  - 已索引：`dataBufferIdTable` 扩到 `indexCount` 补 `-1`；索引页不够就从**最后一个**索引页 `appendIndexBuffer`（新页 type=8/length=-1/next=-1，写满 125 个 `-1` 槽，旧页回填 next）；最后重写首节点长度字段。
- `shrink(newSize, preserveData)`：`size` 先改成新值。
  - 单页：只重写长度字段（**不截断内容**）。
  - 已索引：先试 `shrinkToSingleBuffer`（`newSize <= bufferSize-5` 时）——首索引页原地改 type=9 + 长度，`copy(5, oldData0, 1, newSize)` 只搬 `newSize` 字节（页尾保留索引页字节），然后删除**所有**数据和索引节点（除首节点）；否则删掉 `[newIndexCount, oldIndexCount)` 的数据节点、截断表、删 `[newIndexBufferCount, old)` 的索引节点、重写长度字段。**被删数据节点的索引槽不回写**（留下已释放的 id）。

`split(int offset)`：`prepareStructuralChange()` → 新建 `new ChainedBuffer(size-offset, useXORMask, ...)`（同混淆位，走完整 create）→ 逐节点循环：`bufferDataOffset = offset % dataSpace`，`dataSize = min(dataSpace-bufferDataOffset, cnt)`；槽 `>= 0` 时读 `dataSize` 字节（XOR 链按 `bufferDataOffset` 起解掩码）、写到新链的连续偏移；**只有** `bufferDataOffset == 0`（整个节点在切分点左侧）才 `deleteBuffer` + 槽置 `-1`；最后 `shrink(offset, true)`。

`append(ChainedBuffer src)`：`prepareStructuralChange()`（两侧都做）→ `grow(size + src.size, true)` → 删 src 的全部索引页并置 `firstBufferId = -1` → 逐数据节点：`dataSize_i = min(src.dataSpace, src.size - i*src.dataSpace)`，槽 `>= 0` 时读 `dataSize_i` 字节（src 的混淆位，掩码每节点从 0 起）、写到本链 `offset` 处、立刻 `deleteBuffer` 该节点 → 最后 src 置 `size=0`、两张表 `null`。

`fill(InputStream in)`：读循环在 Java（`data[dataSpace]`、`readLen = min(length, readSpace)`、`cnt = in.read(...)`、写 `readLen` 字节、越界部分保留 buffer 旧内容），写入通过 `putBytes` 落到 lazy 分配的节点上。

结论：四个操作**没有**依赖未文档化的调用顺序；它们全部是「改表 + 按表写页」，且每条落盘字节都由上面这些写入顺序决定。

## 2. 与内核现有能力的差集

| 能力 | 内核 M1 现状 | M2 需要 |
|---|---|---|
| 单页/索引布局、XOR、懒分配数据节点 | 有（`create`/`open`/`put`/`get`） | — |
| 索引链**追加**与「原页原地升格」 | 无（`create_index` 只用于全新页，且 `fill(0)`） | `grow` 的升格路径必须**不清零**页尾 |
| 索引链**收缩**、尾部数据节点释放、槽回写 | 无 | `shrink` |
| 数据节点搬迁（跨节点读→写） | 无 | `split`/`append` 的复制循环 |
| 带 XOR 位的新链创建 | 无（`create` 硬编码 `false`） | `split` 的 `create_with_xor`（单页分支要写掩码而不是 0） |
| 外壳读取 shape / id 表 | 无 | `gn_chained_shape` / `gn_chained_tables` |

## 3. 新增内核 API 与 FFI

内核（`native/ghidra-native/src/db/chained.rs`）：

```rust
pub struct ChainedShape {   // size, data_space, data_base_offset, data_count, index_count, indexes_per_buffer
    pub size: i32, pub data_space: i32, pub data_base_offset: i32,
    pub data_count: i32, pub index_count: i32, pub indexes_per_buffer: i32,
}

impl ChainedBuffer {
    pub fn create_with_xor(size: i32, mgr: &mut Bm, use_xor_mask: bool) -> Result<Self, BmError>;
    pub fn set_size(&mut self, mgr: &mut Bm, new_size: i32, preserve_data: bool) -> Result<(), BmError>;
    pub fn split(&mut self, mgr: &mut Bm, offset: i32) -> Result<ChainedBuffer, BmError>;  // 返回新链；由 FFI 注册句柄
    pub fn append(&mut self, mgr: &mut Bm, other: &mut ChainedBuffer) -> Result<(), BmError>;
    pub const fn shape(&self) -> ChainedShape;
    pub fn data_table(&self) -> &[i32];
    pub fn index_table(&self) -> &[i32];
    // 私有：grow / promote_to_index / append_index_pages / write_index_slot /
    //       write_length_field / shrink / shrink_to_single
    // fill 不新增内核入口：壳侧把读循环的每次写转成已有的 gn_chained_put。
}
```

FFI（`native/ghidra-native/src/db/ffi_chained.rs`，全部 `#[no_mangle]` + `gn_chained_` 前缀，沿用 `ffi_body!`/`with_bm`/`map_bm`）：

| 导出 | 语义 | 错误码 |
|---|---|---|
| `gn_chained_set_size(bm, id, new_size, preserve_data: u8)` | 等价 `setSize` | `GN_E_ILLEGAL_ARG`（`Zero length buffer not permitted` / `Maximum bufer size is …` / 尺寸越界）、`GN_E_ILLEGAL_STATE`（句柄不存在/过期）、`GN_E_IO`（`Invalid Buffer`、页 I/O） |
| `gn_chained_split(bm, id, offset, out_id)` | 等价 `split`，新链已注册句柄（refs=1） | `GN_E_ILLEGAL_ARG`（`ChainedBuffer offset out of bounds`）、`GN_E_ILLEGAL_STATE`、`GN_E_IO` |
| `gn_chained_append(bm, dst_id, src_id)` | 等价 `append`（src 表清空、`first_buffer_id=-1`） | `GN_E_ILLEGAL_ARG`（`Illegal DBBuffer argument`/尺寸溢出）、`GN_E_ILLEGAL_STATE`、`GN_E_IO` |
| `gn_chained_shape(bm, id, out: *mut i32)` | 6 个 int32：size, data_space, data_base_offset, data_count, index_count, indexes_per_buffer | 同上 |
| `gn_chained_tables(bm, id, dst: *mut i32, cap, out_len)` | 数据表后接索引表 | `GN_E_ILLEGAL_ARG`（cap 不够 / `null out pointer`） |

错误分类沿用 M1：只有参数问题走 `GN_E_ILLEGAL_ARG`，句柄状态走 `GN_E_ILLEGAL_STATE`，页面/布局问题走 `GN_E_IO`（文案 `Invalid Buffer`）。**不新增**任何错误类别。

## 4. 逐字节等价性论证要点

1. **判据**：`.gbf` 是「页 id → 512 字节」的映射，页内容 + 已分配位图决定字节。只要 (a) 每次 `create_buffer` 拿到的 id 序列一致、(b) 每个被 dirty 释放的页内容一致、(c) `delete_buffer` 的调用集合与顺序一致，落盘就一致。
2. id 序列一致：内核所有分配都走 `Bm::create_buffer`，与 Java `bufferMgr.createBuffer` 同一套低水位分配；Java 侧的 `ChainedBuffer` 在 native 模式下不再自己 `createBuffer`（`getBuffer` 的 lazy 分配分支在 native 路径不可达），所以**不会有第二处分配**。
3. 页内容一致的三处易错点，全部按 Java 原样实现：
   - 升格时**不清零首索引页**（`[509,512)` 保留旧载荷），否则与 Java 差 3 字节；
   - `shrinkToSingleBuffer` 只搬 `newSize` 字节，页尾保留索引页字节；
   - 收缩时不回写被删数据节点的索引槽（保留已释放 id）。
4. 复制语义一致：`split`/`append` 的读都是「按节点整块读、按数据相对偏移解掩码、按本链偏移写」，与 Java 的 `getBytes`/`putBytes` 同一掩码下标。
5. 清零语义一致：`grow` 升格时新数据页 `[1+oldSize, 1+indexedDataSpace)` 用 `xorMaskByte(offset)`；其余部分由 `create_buffer` 的零页 + `initializeAllocatedBuffer`（内核 `allocate_data_buffer`）保证。
6. `fill(InputStream)` 的分片不改变字节：连续写入的任意分片，落盘结果相同（掩码下标由节点内偏移决定）；唯一被保留的是「`cnt < readLen` 时缓冲区尾部不重写」，内核侧同样只写 `readLen` 字节。
7. **索引页尾部字节（实测发现，最初写漏）**：一个索引页只有 `[0,1)`、`[1,5)`、`[5,9)` 与 `[9,9+4*indexes_per_buffer)` 属于字段；`getBufferSize()=507` 时 `[505,507)` 无字段归属。Java `createIndex`/`appendIndexBuffer` 从不写这两字节，页从空闲链复用时它们保留旧内容；内核最初对索引页做了 `fill(0)`，差分测试在第 2046 字节（块 3 偏移 510）抓到 `java 0x32 / native 0x00`。结论：`create_index`/`append_index_pages` 一律不清页，只写字段与槽位。

## 5. 测试计划（含实际结果）

内核单测（`chained.rs`，实际新增 10 个，`cargo test --release --offline --lib` → 418 passed / 0 failed，基线 408）：跨节点 `split`（切点落在节点中部/边界、切后源链收缩、新链内容逐字节等于切分前区间）；`set_size` 增长（单页→索引、索引→更多索引）与收缩（索引→单页、索引→更少索引），收缩后原偏移读零；`append` 到第二条链（含 src 表被清空、id 全部释放）；`fill` 跨未分配区间（间隔写、读回零与写入值，并核对只分配覆盖到的节点）；XOR 链 `create_with_xor` + `split`。全部断言 `lock_count() == 0`。

FFI 层：**未单独写 C 层单测**（未测），五个导出由 Java 差分测试间接覆盖；`gn_chained_shape`/`gn_chained_tables` 与 Java 表一致这一点由差分测试里 `getBufferCount()` 参与轨迹比较间接验证。

差分（`ChainedBufferNativeDifferentialTest`）：随机序列（create/set/setSize/split/append/fill(区间)/fill(流)/delete/checkpoint+delete/重开再删），混淆开与关、只读、跨 checkpoint 删除，**200 步 × 3 种子**（`0x5eed0001..0003`），比较返回值、异常类型、`getBufferCount()`、读回内容与 `.gbf` 逐字节（跳过 8 字节 file id）。

验收：「结构操作不再 close 重载」的证据 = `NativeChainedBackend.openCalls(manager, id)` 计数在 setSize/split/append/fill 前后不变（`ChainedBufferNativeTest.testStructuralOperationsDoNotReopenTheChain`）+ `prepareStructuralChange()`/`reloadNativeIdTables()`/`dropUnaddressableNodes()` 已整体删除（全树 grep 只剩注释）。

## 6. 未测与已知分歧（事实记录，不是待办）

1. **`setSize(0)` 是以 Java 为基准唯一不成立的行为差**。Java `setSize(0, true)` 走 `shrink(0, ...)` 并正常返回，留下长度字段为 0 的链（该对象之后无法再被 `open` 复现）；内核按构造函数同一规则拒绝，返回 `GN_E_ILLEGAL_ARG` + `Zero length buffer not permitted`，壳侧包成 `AssertException`。**保留内核拒绝**：零长链在该格式里无意义，且产品代码无调用者。证据：`grep -rn "setSize(0\b" Ghidra/ --include=*.java` 命中 6 处，全部是无关类型（`JSONToken`、`Rectangle2D.setSize`、antlr 生成的 `SleighCompiler`），**没有一处是 `db.ChainedBuffer`**。随机差分生成器 `randomSize(Random)` 不产生 0，因此该分歧在随机序列里无覆盖，改由显式用例 `ChainedBufferNativeDifferentialTest.testKnownDivergenceOnZeroLengthSetSize` 钉住（断言 Java 允许且长度变 0、native 抛 `AssertException`）。
2. **`append` 仍会从页面重开源链一次**：`ffi_chained.rs:405-418` 的 `gn_chained_append` 先 `ChainedBuffer::open(m, src_id)`（走完源链的索引页）再合并；壳侧 `nativeAppend` 不把已打开的源表交给内核。所以「结构操作零页访问」对 `setSize`/`split`/`fill(InputStream)` 成立，对 `append` **不成立**（`append` 的代价是 O(src 节点数) 的一次页读，而非重载整条目标链）。
3. **真实库中结构操作的频次未测**，因此移除 O(nodes) 重载的收益没有基线数字。
4. `setSize` 之外的尺寸边界（`newSize < 0`、`newSize` 溢出 `i32`）只有内核单测覆盖，随机差分不生成负尺寸。
