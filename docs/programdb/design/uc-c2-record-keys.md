# UC-C2 设计：记录号与字段键

状态：**设计已落地（G1/G2/G3/G5/G6 已关账，DA173–DA176）；原「设计草案（待裁决；代码未动）」过期**。D1 记录号自持、D2 删除不回收、D6 回滚可复用 key 已由 G1/G3 实现；D3（字段键复合键比较）/D5（游标代际）/D7（引擎自证）由 G7/G2/G6 关账。本文仍是 `M3`（`LS-1` 的表所有权阶段）的硬前置——契约的 D8 要求「M2 开始写之前必须先有 C2 设计文档」，`M3` 同理（`docs/programdb/design/l2-slice-memory-design.md:154`、`docs/programdb/decision-log.md` DA68）。残余：壳侧 bind/alloc 接线 + master 第 7 列双写定序（`t1-ls1-memory-spec.md` U0，DA176）；A19 字段键表点查 ABI + 接线归 `UC-C2`，与 G7 同片收口。

写作口径：`db/X.java` = `Ghidra/Framework/DB/src/main/java/db/X.java`；`program/X.java` = `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/X.java`；`native/…` = `native/ghidra-native/src/…`。

## 1 这份文档要定什么，不要定什么

契约把 C2 登记为「记录号分配/回收 + 字段键表」，判据是「差分 trace + 文件字节」（`docs/programdb/rust-core-boundary-contract.md:134-141`）。本文只定两件事：

1. **记录号**（行的主键）在内核接管行存储之后归谁管、复不复用、回滚后怎么算；
2. **字段键**（`IndexField` 那种复合键）是否进入内核。

不定的：增量镜像（D13）、checkpoint/undo 记账（C3）、字段编码本身（它在 Java，且本轮没有搬的理由，见 §2.3）。

## 2 事实（都是读代码得到的，不是推测）

### 2.1 记录号是调用方算出来的，`Table` 只提供算术

- 唯一的计数器是 `db/Table.java:46` 的 `private long maximumKey;`；对外只有两件事：
  - `db/Table.java:815-821` `public long getKey()` —— `getMaxKey() + 1`，`Long.MIN_VALUE` 时返回 `0`；
  - `db/Table.java:802-808` `public long getMaxKey()` —— 取自 `tableRecord.getMaxKey()`，javadoc 明说「may not reflect records which have been removed」。
- 分配点是调用方，全仓 **约 29 处**（`table.getKey()` 24 处、`getMaxKey() + 1` 5 处），例：`program/mem/FileBytesAdapterV0.java:82`、`program/bookmark/BookmarkDBAdapterV3.java:209`、`program/symbol/VariableStorageDBAdapterV2.java:60`、`program/util/SharedRangeMapDB.java:224`。
- 高水位持久化在 **master record**：`db/TableRecord.java:236`；每次路由写入时抬高 `db/Table.java:1310-1313`（`if (maximumKey < recKey) { maximumKey = recKey; tableRecord.setMaxKey(maximumKey); }`）、`:1353-1356`；重载时恢复 `:266`。
- **字段键表不维护高水位**：`db/Table.java:1402` 注释「NOTE: Maximum key is not tracked」。
- **删除不回收**：`db/Table.java:1422-1467` 只改 `recordCount`/`rootBufferId`；内核侧删除也没有墓碑（`native/db/table.rs:335-341`）。

### 2.2 内核只认 long key，且行体里没有 key

- `native/db/ffi_table.rs:94-96`：`if key_type != 3 { return Err(illegal("only long keys are supported")) }`，`const LONG_TYPE: u8 = 3`。`gn_table_open` 的签名是 `(i32, i64 bmgr, i32 root, u8 key_type, i32 schema_version, ptr field_types, i32 len, ptr out)`（`:188-241`）。
- 行体 = `DBRecord.length()` 个字节的字段值，**不含 key、不含长度、不含类型**（`db/DBRecordCodec.java:36-39`）；key 作为独立 `i64` 走 ABI（`gn_table_put(table, key, body, body_len, …)`，`native/db/ffi_table.rs:563-582`）。
- 页信封是 `[key][bodyLen][body]`（`native/db/ffi_table.rs:1132`）。
- 定长叶 = 13 字节头 + `(key:i64be, body[R])*`（`native/db/btree/leaf_fixed.rs:1`、`:53-61`）；变长叶的溢出体经 `ChainedBuffer` 存（`native/db/btree/leaf_var.rs:9-15`）。
- 内核**没有**计数器、没有自由表：`native/db/table.rs:90-100` 只有 `BTreeMap<i64, Vec<u8>>` + `fixed_length: Option<i32>`；`put_body_observed` 就是 `data.rows.insert(key, body.to_vec())`（`:309-329`）。
- `schema_version` 收到就丢：`native/db/table.rs:234-239`（形参 `_schema_version`），`ffi_table.rs:219-222` 还把 `i32` 收窄成 `u8`。

### 2.3 字段编码全在 Java，内核只看粗粒度尺寸

- 类型常量 `db/Field.java:63-133`；编码契约 `db/Field.java:353`（`write`）、`:364`（`read`）、`:378`（`readLength`）、`:387`（`length`）。
- 9 个具体子类（`StringField`、`BinaryField`、`FixedField10`、`Byte/Short/Int/Long/BooleanField`、`IndexField`），布局例如：`StringField` = 4 字节 BE 长度 + UTF-8，null 为 `-1`（`db/StringField.java:103-114`）；`IndexField` = 复合（索引字段 + 主键），类型字节打包两者（`db/IndexField.java:106-120`、`:277-278`）。
- 内核 `/native/db/ffi_table.rs:70-80` 的 `field_length` 只把类型映射成 1/2/4/8/10 字节或「变长」，用来算定长行体长度与做长度校验；**它不解析任何字段**。
- 白名单是 **schema 谓词，不是表名清单**：`db/NativeTableStorage.java:548-553` → `DBRecordCodec.isSupported(schema)`（long key 节点 + 编码类型 0–7 + 稀疏列 < 128，`db/DBRecordCodec.java:50/56/64/242-265`）。因此「能进内核」的集合是动的，随 schema 而变。

### 2.4 事务的边界在页，不在行

- `startTransaction()` 只是翻开关并返回编号（`db/DBHandle.java:480-491`）；提交/回滚走 `doEndTransaction`：提交 `masterTable.flush(); bufferMgr.checkpoint()`，回滚 `bufferMgr.undo(false); reloadTables()`（`db/DBHandle.java:530-551`）。
- 表层事后反应：root 移位就丢 native 存储，否则 `nativeStorage.invalidateViews()`，并把 `maximumKey` 从 master record 重读（`db/Table.java:240-268`）。
- 内核参与：页持久化、页版本链、checkpoint/undo/redo、pin 记账、链 id 的 epoch 失效（`native/db/bmgr.rs:2444-2483`、`:489-494`、`:894-911`）。**不参与**：记录号、行身份、master record 的 `maxKey`、以及任何「事务感知的 key 分配」——它只看到孤立的 `put(key)/delete(key)`，从不被告知事务何时开始。

## 3 决定

**D1 本轮（`M3` 及之后，直到 master 表迁移）记录号由 Java 独占分配；内核不加计数器、不加自由表。**（这不是「永久归 Java」：见 §7）
理由：分配点在调用方（约 29 处），高水位在 master record 里随事务一起走，回滚/重载/`rebuild` 都已围绕它写。把计数器搬进内核会立刻产生「谁是权威」的第二真相，正是契约 D1（单一真相）禁止的形状。代价可以接受：内核本来就必须接受外部给定的 key（现状签名如此），它不需要知道「下一个是多少」。

**D2 「删除不回收」写成硬不变量，并加一条测试钉住。**
Java 现状不回收（`:1422-1467`），内核现状无墓碑（`table.rs:335-341`）。C2 把它写进契约并用测试固定：删除若干行后再插入，`getKey()` 必须严格单调、且不等于任何已删除的 key。将来若要回收（自由表 + 可见性契约 + 回收顺序的 oracle），那是新决定，不能顺手做进来。

**D3 字段键表（`IndexField` / `key_type != 3`）留在 Java，写入契约的「不迁移清单」。**
理由：`IndexField` 的键是复合值、比较语义打包在类型字节里（`db/IndexField.java:277-278`），而内核只认 `key_type == 3`（`ffi_table.rs:94-96`）。把复合键比较搬进内核是一次独立且更险的搬家；而 `M3` 要动的 `Memory Blocks` / `Sub Memory Blocks` 都是 long key，用不到它。

**D4 `schema_version` 目前是死参数：本轮只登记，不改行为。**
现状收到即丢（`table.rs:234-239`）。一旦内核成为行的权威，「用旧 schema 打开新表」就会静默读错——这是 C2 之后必须补的一环（校验 + 错误码 + 差分用例）。本轮不改，是为了不让行为变更混进设计提交；它记在 §5 的未决项里。

**D5 游标失效仍由 Java 的 `modCount` 负全责，内核游标不追踪失效。**
`db/Table.java:76` 的 `modCount` 在每次写入时递增（`:1285`、`:1481`），迭代器断言它（`:2720` 等）；内核游标只按 `last_key` 续读（`native/db/table.rs:108-115`）。C2 用一条测试把责任固定下来：native 游标打开期间 Java 层写入新行 → 迭代器按 `modCount` 抛错，而不是静默返回旧窗口。

**D6 回滚后允许复用已发出的 key，且这一点必须可观察。**
`DBHandle.java:547-551` 回滚即重载表，`Table.java:266` 重读高水位，所以事务内发出去的 key 回滚后可以再发一次。这不是缺陷，是现状语义；但**文件字节比较看不见它**（key 不在行体里，`DBRecordCodec.java:36-39`），所以 C2 的判据必须是事件序列（D7）。

**D7 差分 trace 记事件，不靠时间戳；文件字节降为二级判据。**
一条记录至少含 `(table, event, key, bytesLen, txnId)`，`event ∈ {getKey, put, delete, txnBegin, txnEnd, rollback, rebuild, iteratorInvalidate}`，按事件序而非墙钟排序。文件字节只在「同一事务序列、两个引擎各跑一遍」时比较，并按 `l2-slice-memory-design.md` §10.6 的口径排除每次运行都变的 id 字段（12-06 实测：**同一引擎跑两遍，存盘文件也不逐字节相同**，差异在固定偏移的 5 个字节）。

**D8 `rebuild` 留在 Java，其既有的方向性偏离如实登记。**
`db/Table.java:505-554` 的 `rebuild` 自己遍历重建；`:529-531` 的比较方向让它实际取到**最小** key，靠 `:540-542`（仅在更高时才写回）没造成后果。C2 不改它，但在契约的「已知偏离」里登记，防止将来有人照着这段写内核侧 rebuild。

## 4 要写进契约的条款（`rust-core-boundary-contract.md` 的 C1/C2/C3 登记处）

- **记录号**：Java 独占分配；内核只接受外部给定的 `i64` key，不分配、不回收、不维护高水位。
- **字段键表**：不在迁移范围；`key_type != 3` 由内核拒绝（已是现状，登记为契约行为）。
- **`schema_version`**：当前不校验（记账项，见 §5）。
- **游标失效**：Java 侧 `modCount` 负全责；内核游标无失效概念。
- **不可见的 key**：key 不在行体里，任何「只比文件字节」的等价判据都不足以覆盖记录号相关行为。

## 5 未决与不做

未决（需要在 C2 之后单独决定或单独立项）：

1. `schema_version` 校验（D4）——涉及错误码与旧库兼容策略；
2. 记录号回收（D2 的对立面）——需要自由表与回收顺序的 oracle；
3. `rebuild` 是否下沉（D8）——现在留在 Java；
4. `IndexField` 比较语义下沉（D3）——不与 M3 绑定。

不做：增量镜像（D13）、checkpoint 记账（C3）、字段编码迁移（无收益，见 §2.3）。

## 6 放行 `M3` 的条件

1. 本文被裁决（记一条 DA）；
2. §3 的 D1/D2/D5/D6/D7 各自有可执行的测试设计（`M3` 的实现只要能对着这四条写测试，就不再需要更多设计）；
3. `M3` 的第一件事不是写代码，而是把 `Memory Blocks` / `Sub Memory Blocks` 的 schema 与 `MemoryMapDBAdapter` 的行编解码接进 D7 的 trace 格式——先让 trace 能跑，再换引擎。

## 7 与最终目标的关系

最终目标（用户口径）：存储层换成 Rust，同时保留 Java 兼容壳；契约 D2 规定 Java **永久**兼容模式、禁止半混合。

**这两种终态必须分开看，C2 只对其中一种成立：**

- **(a) 壳永久在场**——Java 仍是 API 面，Rust 拥有字节与行。C2 完全匹配：`Table.getKey()`（`db/Table.java:815-821`）本来就位于**引擎边界之上**的壳里，与底下是 Java 还是 Rust 无关；记录号归壳，是壳/引擎分界的自然结果，不是「Java 发动机独占」。
- **(b) Rust 能脱离 Java 独立运行**——C2 不成立。两处会留在 Java：记录号计数器、字段键表。

**缺口如实登记（各有触发条件，不是「以后再说」）：**

1. **记录号计数器住在 master record 里**（`db/TableRecord.java:236`，`db/Table.java:1310-1313` 写入、`:266` 重载），而 master 表被白名单排除（`db/NativeTableStorage.java:548-553` 是 schema 谓词）。所以「计数器下沉」被**master 表迁移**门控——那是独立迁移单元，不是 C2 能单方面决定的。若将来要 (b)，先做 master 表，再把计数器搬进内核（届时 `getKey` 变成内核回填）。
2. **字段键表**依赖内核复合键比较（现在只认 `key_type == 3`，`ffi_chained.rs`/`ffi_table.rs:94-96`）。这是内核的新能力，不与 M3 绑定；若 (b) 是目标，它必须单独立项。

**结论**：C2 是「让壳继续拥有行身份」的契约。它服务 (a)，不服务 (b)，并且把 (b) 需要的两件事写成了带触发条件的缺口，而不是隐含地宣布「Java 永远管键」。

> **更新（DA70）**：`(a)/(b)` 已被正式化为部署形态 **T1/T2/T3**。C2 服务 T1；T2/T3 需要的四件事（记录号自持、复合键、引擎侧游标失效、`schema_version` 校验）逐条登记在 §8。

## 8 终态差距（按 T1/T2/T3 三种部署形态逐条对照）

用户在 2026-12-07（DA70）把最终目标定为「一个 Rust 版 Ghidra 引擎，可三种形态部署」，其中 **T3 纯库形态没有 JVM**。所以本文 §3 的每一条决定都要标出「本轮是否已够用」与「终态还缺什么」：

| 决定 | 本轮（M3）够用吗 | 终态要求 | 阻塞点 / 后续单元 |
|---|---|---|---|
| D1 记录号归壳 | 够用（壳代算，key 是参数） | 引擎自持计数；壳可以代算，但不得是唯一实现 | 原阻塞点（计数器住在 master record（`db/TableRecord.java:236`），master 表被白名单排除（`db/NativeTableStorage.java:548-553`）⇒ 需 **C2-b：master 表 + 记录号计数器迁移**）**已解除**（DA173–DA176：G1 落地 `gn_table_key_state`/`gn_table_alloc_key`/`gn_table_bind_master`，master 表脱离白名单、计数器归引擎）⇒ 残余：**壳侧 bind/alloc 接线 + master 第 7 列（`maxKey`）双写定序**（独立小片 `t1-ls1-memory-spec.md` U0） |
| D2 删除不回收 | 够用 | 同（由引擎维护，壳侧只断言） | 无；现状即终态 |
| D3 字段键表留 Java | 够用（M3 用不到） | T3 要能打开带索引表的库 ⇒ 内核需复合键比较 | 内核只认 `key_type == 3`（`ffi_table.rs:94-96`）⇒ 需内核复合键能力 |
| D4 schema_version 只记账 | 够用 | 引擎必须校验（T3 无 Java 兜底） | 需定义错误码与旧库策略 ⇒ 未决项 1 |
| D5 游标失效归 Java `modCount` | 够用 | 引擎侧游标需自带代际（无 Java 时没人递增 `modCount`） | 内核游标只按 `last_key` 续读（`native/db/table.rs:108-115`）⇒ 需内核失效语义 |
| D6 回滚可复用已发 key | 够用 | 同，且必须由引擎 undo 保证 | 无；页级 undo 已随 C1 交付 |
| D7 事件 trace 为判据 | 够用 | 同；但 T3 无 oracle，需要引擎自证用例 | 需「自我一致性」测试集（另立） |

> **更新（DA71）**：T3 必须打开原生库，因此表中 D1/D3 两行由「终态要求」升为「终态必须」，只是不在当前阶段做。`

> **更新（DA72）**：阶段已改定——T1 是过渡、**T2（Rust 进程为主）是终态**、T3 暂缓。因此本表不是「遥远的将来」，而是终态差距；唯一待定的前提是「JVM 是否只在跑脚本时存在」。`

**结论**：本文是**过渡契约**，服务 T1；T2/T3 需要的四件事（记录号自持、复合键、引擎侧游标失效、schema 校验）已逐条登记，不再是隐含假设。`M3` 不需要等它们：key 是 `put(key, bytes)` 的参数，将来加 `next_key` 是增量 API，不返工。
