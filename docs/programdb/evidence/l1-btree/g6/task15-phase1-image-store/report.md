# Phase 1：跨操作节点镜像缓存（P1）

只做 P1：把 P0 空挂的 `NodeImageStore` 接上，并把“同一文件单 handle”前提落到代码；
不做 P2（迭代器零拷贝），不做 pin/租约。

## 0 结论

| 结构指标 | P0（缓存关） | P1（缓存开） | 变化 |
|---|---:|---:|---:|
| `parse_calls / node_gets` | 99.92%（2,735,226 / 2,737,742） | **30.0%**（815,263 / 2,717,022） | 3.33× 下降 |
| 节点镜像命中率 | 0.092% | **70.0%**（1,899,243 / 2,714,471） | — |
| 节点路径 `Bm::get_buffer` | 2,735,226 | **815,263** | −70.2% |
| 全部 `Bm::get_buffer` | 未计数 | 1,703,126（含 chain） | 新增口径 |
| 每次操作结束 `lock_count` | 0 | **0** | 不变 |

判定：P1 有用。命中率 70%，冷读减少 70%，且失效规则在整轮 307 万次 engine 调用里
没有一次“操作内不可归因变更”（`clears_read=0`、`clears_write=0`）。

P2（命中路径零复制）见 §8：`image_copy_bytes` 44.97 GB → 1.766 GiB（−95.8%），
`parse`/`buffer.get`/命中率与 P1 持平，墙钟仍落在噪声内。

## 1 改动

### Rust（`native/ghidra-native/src/db/btree`）

- `node.rs`
  - `NodeImageStore`：从 P0 的骨架改成 LRU + 字节预算 + 代数；
    `insert/get/remove/clear/begin/finish_read/finish_write`，预算 =
    `GN_NODE_IMAGE_PAGES`（默认 1024）× buffer_size。
  - `OpJournal`：新增 `store`/`read_only`/`touched`/`mod_delta`；
    `get` 命中镜像时不调 `get_buffer`、不 parse；未命中读一次、复制成 `Arc` 入缓存、
    只读操作立即归还 pin；`delete_buffer` 精确驱逐。
  - `release_all`：对“命中镜像但实际被写”的节点补一次 `get_buffer` 取 pin，
    保持 BufferMgr 要求的 get → dirty-release 成对。
- `engine.rs`
  - `Engine.images: Arc<Mutex<NodeImageStore>>`，`with_node_cache(engine, read_only, body)`
    在同一入口完成 M0/M_end 记账与失效。
  - 诊断计数拆细：`GN_CACHE store_hits/store_misses/buffer_gets/store_clears/
    clears_begin/clears_read/clears_write/bm_get_buffer_calls`。
  - `count_node_get` 不再顺带计 `parse_calls`；parse 只在真正 `Node::parse` 处计。
- `leaf_var.rs`：chain 分配/写入的 `mod_count` 增长记到同一 `mod_delta`（否则变量记录写
  会被误判成外部写入，整轮多清空约 22 万次——实测确认）。
- `bmgr.rs`
  - `SHARED_PATHS` + `PathShare`：按 canonical source path 计数活着的 native `Bm`；
    `Bm::is_shared()` / `shared_handle_count()`。
  - `get_buffer_calls()` 全局计数（结构指标用）。
- `ffi_bmgr.rs`：新增 `gn_bmgr_get_shared_handles(bm, out)`。

### Java（`Ghidra/Framework/DB/src/main/java/db`）

- `NativeTableStorage.tryOpen`：`gn_bmgr_get_shared_handles > 1` → 记一次 `Msg.warn`
  （每个 handle 只报一次）并返回 null，该表回退 Java 路径。
- `Table.tableRecordChanged`：storage 存在、`tracksOwnRoot()` 为真、且 master 记录的
  root 与当前 root 不同 → `resetNativeStorage()`。
- `TableStorage.tracksOwnRoot()`（默认 false，`NativeTableStorage` 返回 true）。

## 2 单 handle 检测：实现与误伤面

**约束**：native 表模式下，同一 .gbf 文件只允许一个 native `Bm` 打开并写。原因是两个
`Bm` 各有独立内存缓存与独立 `mod_count`，一个写对另一个完全不可见——镜像缓存会静默过期。

**检测（三道，互相独立）**：

1. Rust `Bm` 级：`Bm::open` 按 `canonicalize(source_path)` 注册，`PathShare` 在 `Bm`
   drop 时在注册表锁内减计数并清理表项，避免“先减后开”的竞态。无 source 的纯内存
   manager（测试/临时缓存）不注册，`is_shared()` 恒 false。
2. Rust 引擎级：`with_node_cache` 每次操作读一次 `is_shared()`；为真时本次操作不使用
   镜像，并清掉已有镜像。覆盖“先开了表、后来才开第二个 handle”的情况——Java 侧无法
   把已选 native 的表迁回 Java，但 Rust 侧下一次操作即停用缓存。
3. Java 级：`tryOpen` 在真正 open 之前探测共享；为真则**不开 native**，该表走 Java。

**会不会误伤正常用法**：

- 同一 `Bm` 下多张表只算 1 个 handle，不触发。
- 无 source file 的 manager（内存缓存）不参与计数。
- 只有“同一 canonical 路径上有两个活着的 `Bm`”才触发。G6 全量导入里
  `native=51/51`、`store_clears` 全部来自代数比对而非 shared 分支，说明单 handle 路径
  下没有误触。
- 触发后的代价只有性能（回退 Java / 不缓存），不改变语义；`Msg.warn` 每个 handle 只报一次。

## 3 失效规则与实测分布

`generation` = 镜像被验证时的 `Bm::mod_count`。

1. 入口取 `M0`；`generation != M0` → 清空。
2. 操作内所有自增 `mod_count` 的调用（dirty release、`delete_buffer`、chain 分配与
   物理删除）都计入 `k`。
3. 结束读 `M_end`：`M_end − M0 == k` → 写操作驱逐本操作触及的全部 id、`generation =
   M_end`；否则清空且不推进代数。
4. 提交失败 / shared → 清空。

整轮实测（307 万次 engine 调用）：

| 计数 | 值 |
|---|---:|
| `store_clears` | 320,149 |
| `clears_begin`（入口代数不符） | 320,149 |
| `clears_read`（读操作内不可归因） | **0** |
| `clears_write`（写操作内不可归因） | **0** |

即：操作内部的一致性检查从未失败；“操作之间被绕开引擎直接写 buffer”确实存在
（`fixture.replace` 式测试与 `cursor::corrupt_unvisited_leaf_after_first_page_...` 在
去掉入口检查后会直接失败），入口清空是必要代价，不是保守过头。

## 4 回归

| 项 | 结果 |
|---|---|
| `cargo test` | 367 passed / 0 failed / 1 ignored |
| `:DB:test` | 434 tests / 0 failed / 26 skipped |
| 双向交叉打开（`NativeTablePersistenceTest`，java-first + native-first + 物理/语义对拍） | `BTREE_CROSS_OPEN PASS directions=2/2 physicalDumps=16/16 semanticViews=8/8 productionFfmCursor=1/1 indexedVariableChains=4/4` |
| ON 全量导入（G6 语料） | `B1_RESULT PASS`，`B1_FUNCTIONAL readWrite/undo/redo`，`native=51/51` |

所有门禁使用同一份最终产物：`ghidra_native.dll` sha256
`db185a848475550098a7e0678d0d9866cc812dbd30401a4839123c9048e82e12`。

关于 G2-sem：仓库里的 `%TEMP%\e2e-db4-run.ps1` 那套 G2-sem 只打开
`nativeBuffers/nativeBufferMgr`（不打开 nativeTable），并且用的是主仓 checkout 的
DLL 路径，**对 P1 没有任何覆盖**，所以没有拿它冒充回归。P1 的语义等价用表层的
双向交叉打开代替：native 写 / Java 读、Java 写 / native 改 / Java 再读，
`semanticViews=8/8`、`physicalDumps=16/16` 全部一致（含稀疏变量列与 ChainedBuffer）。

`lock_count == 0` 的验证：新增的 6 个 P1 测试在每次操作后断言
`fixture.bm.lock().lock_count() == 0`；`NativeTablePersistenceTest` 的
`BTREE_LIFECYCLE_PHASE ... pins=0`、`BTREE_RELOAD ... pins=0` 与既有 checkpoint
测试（要求边界时刻无 pin）全绿。

## 5 已知边界

- 入口清空把“其它表在同一 `Bm` 上写”也当成可疑事件，实测占 100% 的清空来源；这是
  正确性优先的取舍（镜像按 buffer id 缓存，无法便宜地区分是哪个表写的）。
- 写操作里“命中镜像但被修改”的节点会在提交时补一次 `get_buffer` 取 pin；这是
  BufferMgr 的 get/dirty-release 协议要求，不是缓存回退。
- 变量记录（chain）写会分配/写 chain buffer，这些 dirty release 已计入 `k`；漏计会让
  每次变量写都清空整表（本轮实现中途实测到 22 万次，已修）。
- 未做：跨表共享同一份镜像（每表一份 store）、P2 迭代器零拷贝、pin/租约。

## 6 墙钟测量（3 对 cache ON/OFF，native 表模式）

配对口径：两次运行都是 native 表，只切换镜像缓存（`GN_NODE_IMAGE_CACHE=0` 等价 P0，
store 完全不挂载）。**不**用 `-Mode on/off`——那是 native 表整体 vs Java（本轮实测
48 s vs 33 s），不含 P1 的信息。

| 轮次 | cache OFF（s） | cache ON（s） | 配对差（ON−OFF） |
|---|---:|---:|---:|
| 1 | 48.379 | 48.345 | −0.034 |
| 2 | 47.370 | 49.449 | +2.079 |
| 3 | 48.423 | 48.371 | −0.052 |
| **中位数** | **48.379** | **48.371** | **−0.052** |

- 本轮 OFF 离散度（极差）= **1.053 s**，ON 极差 1.104 s，全部 6 次极差 2.079 s。
- 判定阈值用本轮自己的 OFF 极差 **1.053 s**（不沿用 4.016 s）。
- |Δ中位数| = **0.008 s** ≪ 1.053 s → **未分辨**。

落在预期范围内：Phase 0 量到的可移除工作只有 parse 0.405 s + 节点路径
`Bm::get_buffer` 0.377 s = **0.782 s**，P1 按 70% 折算 ≈ 0.55 s；连“全部移除”的
0.782 s 都小于本轮 OFF 极差 1.053 s，所以本轮测不出来是方法分辨率问题，不是无效。
配对差中位数 −0.052 s，方向上 ON 略快，但量级在噪声内。

## 7 同轮结构计数器（3 次中位数）

| 指标 | cache OFF | cache ON | 变化 |
|---|---:|---:|---:|
| `node_gets` | 2,749,684 | 2,748,201 | 持平 |
| `parse_calls / node_gets` | 99.9%（2,747,533） | **29.9%**（822,410） | −70.1% |
| 镜像命中率 | — | **70.0%**（1,922,591 / 2,744,966） | — |
| 节点路径 `buffer_gets` | 2,747,533 | 822,410 | −70.1% |
| 全部 `bm_get_buffer_calls` | 3,523,226 | 1,711,244 | −51.4% |
| `body_copies` | 35,542,640 | 35,547,469 | 持平（+0.01%） |
| `body_bytes` | 359,766,781 | 359,823,505 | 持平（+0.02%） |
| `descent_steps` | 1,173,811 | 1,173,222 | 持平 |
| `image_copy_bytes` | 0 | **44.97 GB** | 新增 |

多出来的复制没有跑到别的地方（`body_copies/body_bytes/descent_steps` 全持平），
但它本身的量级不能忽略：44.97 GB ÷ 2,744,966 次镜像取用 = **16,384 B/次**，即每次
命中/未命中都整页复制一次（page = 16 KiB）。也就是说 P1 用“整页 memcpy”换掉了
“parse + BufferMgr get/release 记账”，两边都是秒级，互相抵消，这正是墙钟落在噪声
带里的原因。要把这部分复制也去掉是 P2（迭代器零拷贝）的事，本轮不做。

## 8 P2：命中路径零复制

### 8.1 复制来源（动手前先定位）

`44.97 GB / 2,744,966 次取用 = 16,384 B` 说明每次**取用**（命中 + 未命中）都整页复制，
不是只在写路径复制。确切位置是 `node.rs` 的：

```rust
fn from_image(buffer_id: i32, image: &Arc<Vec<u8>>) -> Self {
    super::engine::diag::count_image_copy(image.len());
    Self::from_validated(buffer_id, image.as_ref().clone())   // 整页 16 KiB 复制
}
```

原因是 `Node` 的数据字段只有一种形态：

```rust
bytes: Rc<RefCell<Vec<u8>>>
```

`Vec<u8>` 是自有缓冲区，无法指向 `NodeImageStore` 里那份 `Arc<Vec<u8>>`，所以
`OpJournal::get` 只要把镜像变成 `Node` 就必须 `.clone()` 一整页。两个调用点都走这里：

1. store 命中：`OpJournal::get` → `Node::from_image(id, &image)`；
2. 只读未命中：从 `Bm::get_buffer` 拿到 `bytes` 后 `Arc::new(bytes)` 入 store，
   又用同一个 `from_image` 建 Node，于是同一页被复制一次。

因此命中/未命中的复制次数都恒为 1 页，与 miss 数（82 万）无关，总量正好是
取用次数 × 16 KiB。这就是 P2 要去掉的那一次复制。

### 8.2 改动（`node.rs` 为主）

- 新增 `NodeBytes { Owned(Vec<u8>), Shared(Arc<Vec<u8>>) }`，`Node.bytes` 改为
  `Rc<RefCell<NodeBytes>>`（`original_bytes` 同理），并实现 `Deref<Target=[u8]>`；
  `leaf_fixed` / `interior` / `leaf_var` 里既有的 `read_*(&node.bytes.borrow(), ..)`
  与切片访问全部不用改。
- `Node::from_image` 删除，换成 `Node::from_shared(id, Arc)`：store 命中与只读未命中
  都直接借用那份镜像，`image_copy_bytes` 不再增加。
- `bytes_mut` = 一次性快照 + 一次 COW：
  - 快照：`Owned` 仍 clone（abort 需要原字节）；`Shared` 只克隆 `Arc`，零复制；
  - 提升：`Shared` → `Owned` 恰好一次（此处才 `count_image_copy`），之后本操作内
    所有写都复用这份工作副本。
- 写操作（`read_only=false`）不再把未命中的页插入镜像：这些 id 在提交时会被
  `finish_write` 全部驱逐，插进去也永远不会被读到，只是白拷一页。因此写路径
  `bytes.clone()` 也一并去掉。
- `release_all` / `abort` 的零拷贝释放分支适配 `NodeBytes`：只有 `Owned` 才可能
  `Rc::try_unwrap` 成 `Vec` 交回 plane 池；`Shared` 退回复制式释放（不复制，仅借用
  切片），不会把镜像误回收。
- P1 的失效规则（入口代数、`M_end−M0≠k` 清空、写后驱逐 touched、root 守卫）与
  单 handle 检测/回退逻辑均未改动。

### 8.3 结构指标（3 次中位数，native 表模式，同一 DLL）

| 指标 | cache OFF | cache ON（P2） | P1 ON（上一轮） |
|---|---:|---:|---:|
| `node_gets` | 2,740,951 | 2,740,006 | 2,748,201 |
| `parse_calls / node_gets` | 99.9%（2,738,435） | **30.1%**（824,232） | 29.9% |
| 镜像命中率 | — | **69.7%**（1,910,930） | 70.0% |
| 节点路径 `buffer_gets` | 2,738,435 | **824,232** | 822,410 |
| 全部 `bm_get_buffer_calls` | 3,513,262 | **1,714,938** | 1,711,244 |
| `body_copies` | 35,366,006 | 35,430,942 | 35,547,469 |
| `body_bytes` | 358,408,129 | 358,951,180 | 359,823,505 |
| `descent_steps` | 1,166,922 | 1,169,736 | 1,173,222 |
| `image_copy_bytes` | 0 | **1,896,409,757（1.766 GiB）** | 44.97 GB |
| 复制页数（÷16 KiB） | 0 | **≈115.7 千页** | 2,744,966 页 |
| `store_clears` / `clears_begin` | — | 325,261 / 325,261 | 320,149 |
| `clears_read` / `clears_write` | — | **0 / 0** | 0 / 0 |

复制量：44.97 GB → **1.766 GiB**，**−95.8%**（约少拷 43 GB/轮）。剩下的复制只可能来自
“镜像节点第一次被写”的 COW：每轮约 11.6 万页，而取用次数约 274 万、miss 约 82 万，
即命中路径不再复制、只读未命中也不复制。`clears_read/clears_write` 仍为 0，说明 P1 的
代数记账没有被 P2 破坏（入口清空次数与 P1 同量级：32.5 万 vs 32.0 万）。

`body_copies` 配对差为 +235,047 / +64,936 / −143,753（中位 +64,936，+0.18%），符号不一致，
且小于 OFF 组自身极差 121,745 页次；按“不上升”判定为**未上升（噪声内）**。
`body_bytes`、`descent_steps` 同样持平。

`lock_count` 每次操作结束仍为 0：`cargo test` 370 个用例（含 P1/P2 的每个操作后断言）
全绿；交叉打开的 `BTREE_LIFECYCLE_PHASE ... pins=0` / `BTREE_RELOAD ... pins=0` 全绿。

### 8.4 墙钟（3 对 cache ON/OFF，native 表模式）

| 轮次 | cache OFF（s） | cache ON（s） | 配对差（ON−OFF） |
|---|---:|---:|---:|
| 1 | 48.418 | 47.367 | −1.051 |
| 2 | 47.316 | 47.315 | −0.001 |
| 3 | 47.353 | 47.376 | +0.023 |
| **中位数** | **47.353** | **47.367** | **−0.001** |

- 本轮 OFF 极差 = **1.102 s**（第 1 次是冷启动，48.418），ON 极差 0.061 s。
- 阈值沿用本轮自己的 OFF 极差 1.102 s；|Δ中位数| = **0.014 s** ≪ 1.102 s → **未分辨**。
- 不据此下“P2 无效”的结论：去掉的是 43 GB/轮的整页 memcpy，但本轮导入的墙钟由文件 IO、
  Java/FFI 往返与 BufferMgr 记账主导，memcpy 在 16 KiB 页（L2 内）上的耗时被这些等待掩盖。
  P1 已证明即使把 parse + `get_buffer` 全移除（0.782 s）也小于阈值，P2 的复制量还要更小。

### 8.5 回归

| 项 | 结果 |
|---|---|
| `cargo test` | **370 passed / 0 failed / 1 ignored**（新增 3 个 P2 测试） |
| `:DB:test`（全量 434，native table DLL） | 434 tests / **9 failed** / 0 skipped；失败名单与 task14e 记录的既有 9 条**逐条相同**，`NEW_FAILURES=0` |
| 双向交叉打开（`run-l1-btree-cross-open.ps1 -SkipBuild`） | `BTREE_CROSS_OPEN PASS directions=2/2 physicalDumps=16/16 semanticViews=8/8 productionFfmCursor=1/1 indexedVariableChains=4/4`，pins=0 |
| 全量导入 6 次 | 全部 `B1_RESULT PASS`、`B1_FUNCTIONAL readWrite=true undo=true redo=true`、`B1_NATIVE_TABLES` |

说明：P1 报告里的“434 / 0 failed / 26 skipped”无法用 native-table 脚本复现；本轮用
`native-table-real.init.gradle` 跑的是既有 9 条（删除/路由/并发类，与 P2 改动无关）。
另跑了 `native-managed.init.gradle` 配置（不启用 nativeTable，P2 代码在该配置下不可达）
得 434 / 5 failed / 7 skipped，5 条是上述 9 条的子集，同样无新增。

所有门禁使用同一份最终产物 `ghidra_native.dll` sha256
`95886d8f63475686f1a38c4942553a45c19a5b481e55b800953cc5041fd04e7a`。

新增测试（`tests.rs::p1_image_store`）：
`a_store_hit_borrows_the_image_and_copies_once_on_first_write`（命中借用同一分配、
写首次 COW、第二次写指针不变、快照借用镜像）、
`a_write_operation_never_images_a_page_it_reads`（写未命中不入镜像、pin 在操作结束时归还）、
`a_read_only_miss_images_through_the_same_allocation_it_reads`（只读未命中读的就是刚入缓存的那份）。



