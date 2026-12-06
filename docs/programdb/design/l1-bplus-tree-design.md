# L1 原生 B+ 树持久化引擎详细设计

状态：**已批准（DA60，2026-11-29）**  
日期：2026-11-29  
范围：L1 主体范围 B；承接 `l1-table-dbrecord-design.md`（DA58/DA59）

## 1. 意图与范围

把 `gn_table_*` 背后的进程内 `BTreeMap` 替换为真实、持久化、兼容 Java 的 Rust B+ 树引擎。引擎只经 native `BufferMgr` 读写节点与 ChainedBuffer，参与现有 checkpoint/undo/redo，并保证：

- Java 写出的库可由 native 直接打开、查询、修改、保存；反向亦然。
- 磁盘节点布局、键前缀、record body、root/count/max 与索引语义不变。
- 生产三个 native 开关继续默认 `false`；真实门禁通过前不得默认打开。

本设计覆盖 long-key 主表的 fixed/variable record、间接 ChainedBuffer、分裂/删除/重平衡、双向迭代、统计与一致性检查。

**非目标**：Field key、Master/index backing table、128 sparse columns、未知 field type、新磁盘格式、第二套事务日志、`DBBuffer`/`ChainedBuffer` 的 Java 公开 API 迁移、ProgramDB/G6 的实际执行（本设计只定义其门禁）。

## 2. 硬约束

1. native table 必须绑定 native `BufferMgr`；禁止 Rust B+ 树回调 Java buffer。
2. 整表选择后端；native 选中后失败直接抛出，禁止按方法/按记录回退 Java。
3. 所有节点/链字节只经所属 `Bm`；不得直接打开源文件、不得引入私有持久化缓存。
4. 物理 undo/redo 由 `BufferMgr` 负责；树引擎不得增加第二套日志或树感知回滚。
5. 复用 `DBRecordCodec` 的 body；transport envelope 不得落盘。
6. 保持 `Table`/`DBRecord` 公开签名、异常与可继承性；`gn_table_*` C ABI 不变。
7. Rust 继续 std-only、无第三方依赖、release panic 保持 `unwind`。
8. 生产构建必须包含真实引擎；`test-table-engine` 只用于 ABI/FFM 合约测试。

## 3. 现状与缺口

已交付：`DBRecordCodec`、`TableStorage`/`NativeTableStorage`、`gn_table_*` ABI、Table 路由与生命周期、三开关门控、双模式 scoped 验收。

缺口：

- `native/ghidra-native/src/db/table.rs` 当前只有 `BTreeMap` 测试引擎；production feature-off 导出 `GN_E_ILLEGAL_STATE`。
- Rust `Bm` 已具备 buffer 分配/读写、checkpoint/undo/redo、save/saveAs、free-list 与恢复原语（`native/ghidra-native/src/db/bmgr.rs:1119-1652,1812-2085`）。
- Rust `chained.rs` 已能解析 type 8/9、XOR 与单数据节点，但缺多 index node 遍历、懒数据节点分配与删除（`native/ghidra-native/src/db/chained.rs:109-165,302-377`）。
- Java B+ 树是兼容性基准：`NodeMgr.java:54-119`、`LongKeyInteriorNode.java:26-52`、`LongKeyRecordNode.java:195-227`、`VarRecNode.java:24-50`、`ChainedBuffer.java:146-165,760-803`。

## 4. 方案取舍

### A. 完整兼容移植（已选）

按 Java 节点格式与算法逐项移植，内部按 fixed → variable/ChainedBuffer → rebalance/统计 → 真门禁分阶段。优点是交叉打开风险最低、可直接复用 Java 测试语料与一致性定义；缺点是前期工作量最大。

### B. fixed-record 纵切先行

先只支持固定长度 body，variable/sparse/ChainedBuffer 后置。能较早演示持久化，但无法覆盖真实 ProgramDB 主表，不能作为 L1 完成口径。本设计不采用，但实现计划可按 A 的内部阶段拆交付。

### C. Rust 新格式 + 转换

长期可脱离 Java 布局，但违反“磁盘格式不变、仅靠开关交叉打开”的硬约束，且转换层会引入第二套正确性面。不采用。

## 5. 总体架构

### 5.1 Rust 模块

建议新增 `native/ghidra-native/src/db/btree/`：

- `mod.rs`：`Engine`、open/create、操作上下文与 root 传播。
- `node.rs`：节点类型、header、buffer 引用、容量计算。
- `interior.rs`：long-key interior 的查找、插入、分裂、删除、合并/重分配。
- `leaf_fixed.rs`：fixed-record leaf。
- `leaf_var.rs`：variable-record leaf 与间接记录。
- `cursor.rs`：范围/方向/页编码。
- `stats.rs`：统计与一致性遍历。

扩展现有 `db/chained.rs`，提供完整的多节点链读写/删除；不新建第二套 ChainedBuffer 实现。

### 5.2 构建与 feature 模型

- 默认 `cargo build --release`：编译真实持久化引擎。
- `cfg(test)` 或 `test-table-engine`：使用进程内内存引擎，只验证 ABI/FFM 合约。
- 删除“production 一律 not linked”的旧门控；新增 production smoke test，用临时 `.gbf` + 真实 `Bm` 证明默认构建可 open/get/put/delete/save/reopen。
- 现有 `native-table.init.gradle` 继续用于 ABI-only Java 测试；真实持久化集成测试使用新的 real-mode init script（构建默认 release DLL，不加 `test-table-engine`）。

### 5.3 Handle 与所有权

`gn_table_open` 除记录 root/schema 外，保留对应 `Bm` 的强引用与代际标识。后续操作重新解析 bmgr handle：已 dispose/已换源返回 `GN_E_BAD_HANDLE` 或 `GN_E_CLOSED`，不得使用旧指针。关闭顺序固定为 cursor → table → BufferMgr。

### 5.4 操作上下文与 node cache

每次 `get/put/delete/iter_*_page/stats/consistent` 使用操作级 `NodeCache`：

- 以 buffer id 去重 pin；同一节点多次修改只 dirty release 一次。
- 所有路径在 `finally` 中释放全部 pin；checkpoint/undo/redo/save 前锁数必须为 0。
- cursor 调用之间不保留 pin：页数据复制到调用方后立即释放 leaf buffer。
- DBHandle monitor 与 Rust `Bm` mutex 提供串行化；不引入回调重入。

该模型复刻 Java `NodeMgr.releaseNodes()` 的语义，但不把 pin 留到下一个 ABI 调用，避免 cursor 长期占用 buffer。

## 6. 磁盘格式（兼容基准）

所有整数 big-endian；id 为有符号 i32，`-1` 表示不存在。偏移均相对 `DataBuffer` payload，不是 `.gbf` 文件块。

### 6.1 节点类型

| 值 | 类型 |
|---:|---|
| 0 | long-key interior |
| 1 | long-key variable-record leaf |
| 2 | long-key fixed-record leaf |
| 3 | variable-key interior |
| 4 | variable-key leaf |
| 5 | fixed-key interior |
| 6 | fixed-key/variable-record leaf |
| 7 | fixed-key/fixed-record leaf |
| 8 | ChainedBuffer index |
| 9 | ChainedBuffer data |

来源：`NodeMgr.java:54-119`。第一阶段只实现 0/1/2/8/9。

### 6.2 long-key 节点

- interior header：`type:u8[0] | keyCount:i32[1]`，header=5；entry 从 5 开始，`key:i64 | childId:i32`，entry=12。
- leaf header：`type:u8[0] | keyCount:i32[1] | prevLeafId:i32[5] | nextLeafId:i32[9]`，header=13。
- fixed leaf：entry 从 13 开始，`key:i64 | record[R]`，entry=`8+R`。
- variable leaf：entry 从 13 开始，`key:i64 | recordOffset:i32 | indirectFlag:u8`，entry=13；record body 从 buffer 尾部向下增长，物理顺序为 `RecN … Rec0`。
- variable record 长度由相邻 offset 推断：`len(0)=bufferSize-offset(0)`，`len(i)=offset(i-1)-offset(i)`。
- indirect record 的 4 字节 payload 是 ChainedBuffer 首 buffer id。

分隔键是**子节点最小键**，不是传统最大值分隔。下降时选择最后一个 `separator <= searchKey` 的 child；否则 child 0。来源：`LongKeyInteriorNode.java:26-52,193-212`。

### 6.3 fixed/variable 选择与间接存储

- leaf 类型由 `schema.isVariableLength()` 决定：false → fixed leaf（record length 为 `schema.getFixedLength()`，允许为 0）；true → variable leaf。来源：`LongKeyRecordNode.java:541-548`。
- variable leaf 间接阈值：`recordLength > (((B - 13) >> 2) - 13)`，即至少留约四条 entry 的空间；超过则写 ChainedBuffer，leaf 只存 4 字节 id。来源：`VarRecNode.java:286-307,333-373`。
- sparse body 复用 `SparseRecord`：非 sparse 字段后跟 `u8 presentSparseCount`，再跟重复的 `u8 columnIndex, encodedField`；sparse 列强制 variable length。来源：`SparseRecord.java:27-94`。

### 6.4 ChainedBuffer

- 非 index 数据节点：`type:u8=9 | length/i32 | payload`，payload 起点 5。
- index 数据节点：`type:u8=9 | payload`，payload 起点 1。
- index 节点：`type:u8=8 | length/i32 | nextIndexId:i32 | dataBufferId:i32...`，id 表起点 9。
- length 最高位为 XOR 标志，低 31 位为逻辑长度；XOR mask 为固定 128 字节循环，按每个数据节点内偏移计算。record overflow 链不使用 XOR。来源：`ChainedBuffer.java:35-94,146-165,760-803`。
- index capacity=`floor((B-9)/4)`；indexed payload capacity=`B-1`；index node 数=`ceil(indexCount/indexesPerBuffer)`。
- 大链创建时**一次性分配全部 index node**，数据节点在首次写入时懒分配；未分配 data id 为 `-1`，读取时按 Java 语义零填充（`ChainedBuffer.java:904-929`）。来源：`ChainedBuffer.java:777-803,1415-1481`。
- 逻辑 size 在链创建时固定；树记录替换通过“新链写入 → 替换 id → 删除旧链”完成，不实现链内 append/resize。

## 7. 树算法

### 7.1 Open / create

- `rootBufferId < 0`：空表，首次 put 创建 leaf 并返回其 id。
- `rootBufferId >= 0`：读取 root，校验 type/keyCount/capacity/child id；schema 与 Java TableRecord 已匹配，节点本身不存 schema version。
- 非法 root、类型不符、越界 offset、环链均返回错误；不得把损坏树当空表。

### 7.2 查找与读取

1. 从 root 下降，interior 二分查找最后一个 `separator <= key`。
2. leaf 二分查找 key。
3. fixed leaf 直接复制 body；variable leaf 按 offset 复制 body 或按 id 读取 ChainedBuffer。
4. `get` 未命中返回 `found=0`；`has` 同理。

### 7.3 Put / update

- 已存在：替换 body；direct↔indirect 转换时创建新链/释放旧链；leaf 空间不足按插入路径分裂。
- 新记录：在 leaf 二分插入点写入；若插入点为 0，递归更新祖先 separator 为新的 leaf 最小键。
- leaf 放不下且插入点在最右：复刻 Java 特例，新建**单记录右 leaf**，更新 sibling link 后向 parent 插入。来源：`LongKeyRecordNode.java:342-367`。
- 其他情况分裂 leaf：
  - fixed：`splitIndex = keyCount / 2`；
  - variable：按已用 payload 中点选择 split index（`VarRecNode.getSplitIndex`，`:227-247`）。
- 分裂后链接 sibling，向 parent 插入右 leaf 的最小键；parent 满则按 `keyCount/2` 分裂 interior，必要时创建两 child 新 root。来源：`LongKeyInteriorNode.java:386-410`。
- 返回最终 root；Table 负责在同一事务中更新 TableRecord。

### 7.4 Delete

- 找到 leaf/key，删除 body；indirect record 先删除链。
- leaf 非空：前移后续 entry/body；若 key 0 改变，递归更新祖先 separator。
- leaf 变空：从双向链表摘除、删除 leaf buffer，调用 parent.deleteChild。
- **叶子不合并、不借调**；underfull leaf 合法。
- interior 删除：
  - 两 child 根：删除根， surviving child 成为 root；
  - 否则删除 entry；child keyCount `<= maxKeyCount/2` 时与兄弟平衡；
  - 优先右兄弟，右兄弟不存在时用左兄弟；
  - 合并后总数可容纳则删除右节点并上溯删除 separator，否则按总数中点重分配。来源：`LongKeyInteriorNode.java:427-511`。
- 返回最终 root；空树 root=`-1`。

### 7.5 迭代

- open 时按 bounds/start/direction 下降并定位首条；inclusive/exclusive 与 `LongKeyRecordIterator` 一致。
- 页内继续当前 leaf；页尽沿 next/prev sibling；双向切换从 last key 的严格邻位重开。
- 单条放不下返回 `GN_E_BUFFER_TOO_SMALL`、精确 required bytes、`count=0`、不移动位置；部分页返回 `GN_OK + has_more=1`。
- cursor 不跨调用持 pin；页复制后立即释放 leaf。
- Java facade 已按 `Table.modCount` 关闭旧 cursor 并重定位；直接 ABI 调用方不得在 cursor 存活期间并发改表。

### 7.6 Rebuild、统计、一致性

- rebuild 继续由 Java `Table` 驱动迭代/重建索引；引擎只需提供正确迭代与 root。
- 统计遍历整棵树：`bufferCount` 包含 tree node 与每个 ChainedBuffer 的底层 buffer；`interiorNodeCnt`/`recordNodeCnt` 分类计数；`size = bufferCount * bufferSize`。来源：`Table.java:328-377`。
- 一致性至少复刻 Java：leaf key 严格递增、parent separator 等于 child 最小键、separator 范围递增、leaf 双向链接在两端正确；可额外检查 type/capacity/offset/环链等不会拒绝合法 Java 树的错误。来源：`LongKeyInteriorNode.java:101-178`、`LongKeyRecordNode.java:84-127`。
- 取消监控沿用 `gn_monitor`；损坏树返回 false 或 `GN_E_INTERNAL`，不得 panic 越界。

## 8. BufferMgr 与事务集成

- 节点创建：`Bm::create_buffer`；读取：`get_buffer`；修改完成后 `release_buffer(dirty=true)`；删除：`delete_buffer`。get/create 后必须恰好 release 一次。`create_buffer_into` 的输入 plane 是 output-only，引擎必须写全 header/entry 并按 Java 行为清理未用区。
- 每次 dirty release 自动进入 version graph；undo/redo 恢复的是物理 buffer 字节与 id 分配状态，因此 root、sibling、parent separator、ChainedBuffer id 都必须是普通 versioned buffer 内容。
- `NodeCache` 在操作结束时统一释放；任何 checkpoint/undo/redo/save 路径不得持有 pin。
- 操作失败不隐式回滚：异常向上传播，由 DBHandle 事务/undo 恢复物理状态；这与 Java 的失败模型一致，也满足“native 失败不回退”。
- save/saveAs 换 native handle 后，`DBHandle` 已通过 `resetNativeStoragesIfHandleChanged` 关闭并重建 table storage；引擎不得缓存旧 `Bm`。
- close 顺序：cursor → table storage → BufferMgr；dispose 幂等。

## 9. FFM / C ABI

`gn_table_*` 的签名与页格式不变，仅替换后端实现并调整 feature 可用性。

| 情况 | 返回 |
|---|---|
| 参数/schema 不支持 | `GN_E_ILLEGAL_ARG` |
| stale/disposed handle | `GN_E_BAD_HANDLE` / `GN_E_CLOSED` |
| 页不足 | `GN_E_BUFFER_TOO_SMALL` + required bytes，无部分输出 |
| 节点损坏/环链/越界（读写/变更路径） | `GN_E_INTERNAL` + `gn_last_error` 详情 |
| `is_consistent` 发现结构损坏 | 返回 false；取消仍返回 `GN_E_CANCELLED` |
| panic | `GN_E_INTERNAL`，绝不 unwind 进 JVM |
| cancellation | `GN_E_CANCELLED` |

`gn_table_open` 在真实引擎下必须验证 root；`root>=0` 不再是“忽略并开空表”。`gn_table_is_consistent` 对结构性损坏返回 false（与 `Table.isConsistent` 捕获 IOException 后返回 false 一致），取消返回 `GN_E_CANCELLED`。

## 10. 构建、测试与门禁

### 10.1 单元测试

- Java golden vectors：fixed/variable leaf、interior、ChainedBuffer type 8/9、XOR、sparse body。
- 随机模型对拍：std-only 确定性随机序列，模型用 `BTreeMap`，验证 get/put/delete/迭代/root 与不变量。
- 分裂/删除序列：最右追加、fixed/variable split、interior split、两 child 根坍缩、合并/重分配、空树。
- ChainedBuffer：单节点、多 index node、懒 data node、XOR、删除、损坏 offset/环链。
- production smoke：临时 `.gbf` + 默认 feature 构建，open→put→save→close→reopen→get。

### 10.2 Java/native 交叉后端硬门禁

两个方向都必须执行：

1. Java 写 → native open/modify/save → Java reopen。
2. native 写 → Java open/modify/save → native reopen。

比较不能只停在 record body；必须覆盖物理节点、键前缀、leaf 链接、root/count/max 与二级索引。允许树形状不同，但必须满足 Java 不变量且 Java 可继续修改。

### 10.3 真实事务与恢复

- 覆盖 put/delete/split/merge 后 undo/redo，验证 root、节点、链与 TableRecord 一致。
- 复用 B2 crash matrix：snapshot、A/B writes、pre-save、change-data、rename、source switch、lock/delete/rename failure。
- save/saveAs/reload 后旧 cursor/handle 全部失效；新 storage 按新 root 重开。

### 10.4 G6

真实引擎落地后才运行 G6：同一 workload/configuration、无 JFR、OFF/ON 交替多轮；native ON 相对 Java OFF 的导入与打开周期墙钟增幅均 ≤5%（现行绝对口径 ≤+2.1 s）。ProgramDB 主 `LocalManagedBufferFile` 必须为 native、该实例 `handleCalls>0`、change-map fallback WARN=0。来源：`MVP-ACCEPTANCE.md:191-204`、`l1-design.md:37-49`。

> **更新（DA65）**：本节（`:247`）「导入与打开周期墙钟增幅均 ≤5%（**现行绝对口径 ≤+2.1 s**）」中的
> 门槛数值与「现行绝对口径」的断言是**旧门禁**，作历史引述保留。现行口径为 **cycle ≤6.0 s / ≤10 %**
> （DA65；权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D）；旧 ≤+5 % / ≤+2.1 s / 1.745 s 由 DA65 作废。
> 本节其余要求（真实引擎落地后才跑 G6、同一 workload/configuration、**无 JFR**、OFF/ON 交替多轮、
> ProgramDB 主 `LocalManagedBufferFile` 必须为 native、`handleCalls>0`、change-map fallback WARN=0）继续有效。

## 11. 实施阶段（供后续计划拆分）

1. **B+1 固定记录核心**：节点 codec、fixed leaf/interior、open/get/put/split/delete/rebalance、root 传播；Java fixed-schema 交叉打开。
2. **B+2 变长与 ChainedBuffer**：variable leaf、间接记录、多 index node/懒 data node、XOR、sparse body；Java variable-schema 交叉打开。
3. **B+3 完整语义**：双向迭代、统计、一致性、rebuild、边界/损坏测试；真实 undo/redo/save/reload。
4. **B+4 真门禁**：双向交叉后端、B2 crash matrix、ProgramDB compare、G6 双周期；生产开关仍保持 false 直至全部通过。

每个阶段独立测试、独立评审、独立提交；不得用内存引擎结果替代持久化门禁。

## 12. 风险与防护

- **Java 特殊算法**：最右追加单 leaf、叶子不合并、interior 半满平衡必须逐项复刻；用黄金向量与随机对拍防护。
- **ChainedBuffer 复杂度**：先完成 type 8/9 全格式，再启用 variable leaf；禁止半套间接存储上线。
- **物理 undo 的部分写**操作级 node cache 确保零 pin；失败由事务回滚，不声称单 ABI 调用天然原子。
- **性能**：使用 `Bm::copy_buffer_into/create_buffer_into`，避免页/body 多次复制；以 0.78 µs/record-call 预算复测。
- **feature 混淆**：默认构建真实引擎；`test-table-engine` 明确标为 ABI-only，真实集成测试禁止使用。
- **上游 maxKey rebuild 缺陷**：本设计不复制反向扫描 bug；native 与 Java 都保持 high-water 语义，扫描方向修复另立上游变更。

## 13. 待批准决定

1. 采用完整兼容移植，默认生产构建启用真实引擎，`test-table-engine` 降为 ABI-only。
2. 使用操作级 node cache，cursor 不跨 ABI 调用持 pin。
3. 一致性以 Java 检查为下限，可增加不拒绝合法 Java 树的损坏检测。
4. 真实门禁通过前三个生产开关继续默认 false；不得以本设计或单元测试通过为由提前打开。
5. 实现按 B+1→B+2→B+3→B+4 分阶段；每阶段过独立评审后才进入下一阶段。

## 14. 主要证据索引

- Java 节点类型：`Ghidra/Framework/DB/src/main/java/db/NodeMgr.java:54-119`
- long-key interior：`LongKeyInteriorNode.java:26-52,101-178,193-212,386-511`
- long-key leaf：`LongKeyRecordNode.java:195-227,268-287,314-403`
- fixed/variable leaf：`FixedRecNode.java:25-57`、`VarRecNode.java:24-50,92-153,227-277,333-373`
- ChainedBuffer：`ChainedBuffer.java:35-94,146-165,760-803,859-888,1415-1481`
- Table 统计/一致性：`Table.java:328-377,549-677`
- Rust BufferMgr：`native/ghidra-native/src/db/bmgr.rs:1119-1652,1812-2085`
- 既有 ABI：`native/ghidra-native/include/ghidra_native_db.h:594-698`
- 交叉后端与 G6 要求：`docs/programdb/design/l1-table-dbrecord-design.md:486-516`、`docs/programdb/MVP-ACCEPTANCE.md:191-204`

## 15. 修订（2026-12-01）：pin 的边界口径

第 4 节和 §12/§13 里“cursor 不跨 ABI 调用持 pin”是**当前实现的保守选择**，
不是 checkpoint 的硬性要求。对照 Java 兼容实现：OFF 的零拷贝迭代
（`LongKeyRecordNode`/`VarRecNode` 迭代器）在迭代器存活期间本身就持 pin。

因此真实约束是 **checkpoint/undo/redo/save 等边界时刻 `lock_count == 0`**，
而不是“任何时刻都不能持 pin”。后续节点缓存（P1）与游标窗口（P3）按此口径设计：
允许跨调用持 pin 或租约，但必须在上述边界前释放/冲刷；若采用跨调用 pin，
Bm 的边界入口需要能触发缓存/游标租约的冲刷。

## 16. P1：跨操作节点镜像缓存与单 handle 约束

### 16.1 单 handle 使用约束（新增硬约束）

**native 表模式下，同一个数据库文件（.gbf 源文件）只允许一个 native `Bm` 打开并写。**
原因是镜像缓存的一致性只能通过 `Bm::mod_count` 观察：两个 `Bm` 各有独立内存缓存，
一个写不会改变另一个的 `mod_count`，缓存值会静默过期。

检测与降级（三道）：

| 层 | 机制 | 行为 |
|---|---|---|
| Rust `Bm` | 按 `canonicalize(source_path)` 维护进程级引用计数（`SHARED_PATHS`，`PathShare` 在 `Bm` drop 时注销） | `Bm::shared_handle_count()` / `is_shared()` |
| Rust 引擎 | `with_node_cache` 每次操作检查 `is_shared()` | 共享时**不使用**镜像缓存（清空并只走 `Bm::get_buffer`），绝不跨 handle 共享镜像 |
| Java | `NativeTableStorage.tryOpen` 调 `gn_bmgr_get_shared_handles`，>1 时记 `Msg.warn` 并返回 null | 该表**回退 Java 路径** |

口径：一个 `Bm` 下多张表只计 1 个 handle；只有第二个 `Bm`/第二个 `DBHandle` 才触发。
后打开第二 handle 时，已选 native 的表无法迁移回 Java，但 Rust 侧在下一次操作即停用缓存
（正确性不受影响，只损失缓存命中）。

### 16.2 NodeImageStore

`Engine` 持有一个 `NodeImageStore`（`Arc<Mutex<..>>`，无 pin、无 `Rc`，满足 `Engine: Send`）：

- **读未命中**：`Bm::get_buffer` → `Node::parse` → 页字节直接移入 `Arc<Vec<u8>>` 入缓存 →
  只读操作**立即 clean release**（pin 归还）并继续读这份镜像，不做二次复制；写操作保留
  pin 到提交，且**不**把该页插入镜像（提交时 `touched` 必被驱逐，插入只会白拷一页）；
- **命中**：不调 `get_buffer`、不 parse，节点直接借用镜像（`NodeBytes::Shared`），零复制；
- **写时复制（COW）**：镜像节点第一次 `bytes_mut` 时才提升为自有工作副本（一次整页复制，
  `image_copy_bytes` 只在这里计数），同一操作内后续写复用该副本；变更前的快照对镜像节点
  只克隆 `Arc`，abort/clean release 因此也不需要额外复制；
- **LRU**：预算 = 1024 页 × buffer_size（`GN_NODE_IMAGE_PAGES` 可覆盖），
  按字节驱逐最久未用；已发出去的 `Arc` 由引用计数保活；
- **精确驱逐**：`OpJournal::delete_buffer` 立即按 id 移除；写提交后移除本操作触及的全部 id
  （`touched`），避免把旧页当新页返回；
- **测量开关**：`GN_NODE_IMAGE_CACHE=0|off|false` 整体摘除镜像（等价 P0 行为，同一份
  二进制内做 ON/OFF 对照）；`GN_NODE_IMAGE_PAGES` 覆盖页数预算。

### 16.3 失效键（代数）

`generation` = 镜像被验证时对应的 `Bm::mod_count`。

1. 操作入口取 `M0`；`generation != M0` → **清空镜像**（见下方实测依据）。
   操作内所有会自增 `mod_count` 的调用（dirty release、`Bm::delete_buffer`、
   chain 分配与物理删除）都经 `OpJournal::with_bm` 或共享的 `mod_delta` 计数器
   计量，累计成 `k`。
2. 操作结束读 `M_end`：
   - `M_end − M0 == k` → 写操作驱逐 `touched`，`generation = M_end`；
   - `M_end − M0 ≠ k` → **整表清空，且不推进 `generation`**。
3. 提交失败（`commit_failed`）→ 清空。

入口清空的实测依据：G6 语料 307 万次 engine 调用里，操作内部 `M_end − M0 == k`
**恒成立**（`clears_read=0`、`clears_write=0`），全部 32.6 万次清空都来自入口代数比对
（`clears_begin=325510`）。入口检查捕捉的是“两次操作之间，有绕开本引擎的 BufferMgr
直接写”这类变更——`bmr.replace(...)` 式测试（`a_direct_write_between_operations_is_not
_served_from_the_store`、`cursor::corrupt_unvisited_leaf_after_first_page_...`）证明它
真实存在：不清空就会把旧页当成新页返回。代价是命中率上限，但正确性优先（§16.1 口径）。
同一 `Bm` 下其它表写自己的 buffer 也会触发清空，这是可接受的保守代价。

`mod_count` 之外还有两条不经过它的变更路径，用别的守卫：

- **undo/redo/abort**：`DBHandle.reloadTables()` → `Table.resetNativeStorage()`（既有路径）；
- **master 记录里的 root 变化**：`Table.tableRecordChanged()` 新增守卫——storage 存在、
  `tracksOwnRoot()` 为真（只有 `NativeTableStorage` 为真）且新 root 与已知 root 不同，
  就直接 `resetNativeStorage()`，下次操作按新 root 重开。
  残留假设：任何“改页但不改 root”的路径必须经过 `reloadTables`，本守卫不覆盖它。

### 16.4 pin 口径

读操作结束 `lock_count == 0`，且只读操作在 cache 命中时完全不碰 BufferMgr；
写操作对“命中但实际被修改”的节点在 `release_all` 时补一次 `get_buffer` 取 pin，
保证仍是 get/dirty-release 成对（BufferMgr 要求 dirty release 时 buffer 不在内存缓存中）。
边界时刻（checkpoint/undo/save）仍要求 `lock_count == 0`，见 §15。
