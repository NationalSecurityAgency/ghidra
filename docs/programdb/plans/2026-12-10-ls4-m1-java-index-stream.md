# `LS-4` `M1-Java`：地址索引迭代器下沉到内核（计划）

状态：**执行中**（2026-12-10 用户裁定立项「开」，DA101）。分支 `master`。
上游：`rust-core-boundary-contract.md` §10.1（含 §10.1 第 6 条证据同库）、`design/l2-slice-index-filebytes.md`
§4.1/§5/§8、`decision-log.md` DA99/DA100/DA101、`plans/2026-12-09-ls4-m1-rawkey-read.md`（内核只读能力，
已交付）。

## 1. 目标与非目标

**目标**：`AddressIndexKeyIterator` / `AddressIndexPrimaryKeyIterator` 的取值流从 Java `IndexTable`
改为内核索引流，开关可回退；判据为片设计 §4.1 六条（判据 1 的 `servedRows>0` / `fallbackWarnings=0`、
判据 5 的索引流逐条相同、判据 6 证据同库）。

**非目标**：

- 不下沉 `AddressKeyRecordIterator` / `AddressKeyIterator` 的记录读取（探针已原生，等本里程碑判据通过再动）。
- 不下沉 `File Bytes`（V0 只有 1 行）与 `AddressMapDB` 整表装载；不碰 `getBaseAddresses` 的缓存语义
  （判据 4 只要它不变）。
- 不在 Rust 侧复刻 `encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/`getKeyRanges`（契约 §10.1）。
- 不做索引表的**写**（仍只由 Java 写）。
- 不支持 `0x34`（`IndexField(String,Long)`）——字符串序是 `StringField.compareTo` 的 UTF-16 序，
  不是字节序；本里程碑只覆盖 `0x33`/`0x36`，`0x34` 一律走 Java 并计入 `unsupportedIterators`。

## 2. 事实基线（实施时不得凭记忆改写）

### 2.1 单一插入点

`Table.indexFieldIterator(Field min, Field max, boolean before, int columnIndex)`
（`Ghidra/Framework/DB/src/main/java/db/Table.java:2052-2061`）是 `AddressIndexKeyIterator` 两个范围
构造器的唯一入口（`AddressIndexKeyIterator.java:113-122`、`:168-186`），内部转
`IndexTable.indexIterator(min, max, before)`（`IndexTable.java:230`）。上游序语义由
`IndexTable.indexIterator` 决定：索引键 = `索引列字节 || 主键字节`（`IndexField.java:193-201`）。

### 2.2 方向与范围是硬缺口（本轮实测）

`gn_table_raw_iter_next_page` 在 `direction != 0` 时直接 `illegal("raw-key iteration is forward only")`
（`native/ghidra-native/src/db/ffi_table.rs:1775-1777`）；`field_iter` 只做全表升序
（`plans/2026-12-09-ls4-m1-rawkey-read.md` §1 非目标）。而 `AddressIndexKeyIterator`：

- `atStart=false` 的构造器要**降序**（`AddressIndexKeyIterator.java:117-123`）；
- `hasPrevious()`/`previous()` 在 range 之间来回切（`:224-262`）；
- 范围外的 `findKeyRange` 分支要「定位到相邻 range 的端点」（`:163-177`）。

⇒ 内核缺两项能力：**原始键反向遍历**、**原始键范围/锚点定位**。本计划先补这两项，再谈 Java 下沉；
否则 Java 侧只能全表扫描 + 客户端过滤，判据 5 能过但 `M1` 的性能意义为零。

### 2.3 可比较性边界

`0x33`（`Long||Long`）与 `0x36`（`Boolean||Long`）的键字节序 = `IndexField.compareTo` 的数值序
（大端、无符号、定宽）。`0x34` 的键含字符串，字节序 ≠ `StringField.compareTo`（UTF-16 码元序），
且索引值被截到 64 B（`IndexField.MAX_INDEX_FIELD_LENGTH`），前缀截断会破坏序。⇒ 范围定位只对
`0x03`/`0x33`/`0x36` 开放；其余键型一律 `illegal`，由 Java 侧回退。

### 2.4 现有绑定与开关的写法

- 开关：`System.getProperty`，默认 `false`，形如 `ghidra.db.nativeTable.enabled`
  （`NativeTableStorage.java:100`）、`ghidra.db.nativeAddressMap.enabled`（`NativeAddressMap.java:78`）。
- 本里程碑新增：`ghidra.db.nativeL2IndexRow.enabled`（默认 `false`）。
- `Table` 持有 `rootBufferId`（`Table.java:44`、`:92`）与 `nativeStorage`（`:130`）；
  索引 backing table 的 `Table` 实例在 `IndexTable.indexTable` 字段里。
- `gn_table_open(gn_handle bmgr, int32_t root_buffer_id, uint8_t key_type, int32_t schema_version,
  const uint8_t *field_types, int32_t field_types_len, gn_handle *out_table)`
  （`include/ghidra_native_db.h:794`）：`key_type = 0x30 | indexedType` 即原始键形态。

## 3. 任务

### Task 1：内核反向原始键遍历（`field_iter.rs` / `table` 游标层）

- 在 `field_iter` 增加反向游标：从最右叶的最右项开始，逐项向左；跨叶时走 `Prev`（var-key 叶的
  `Prev` 已在 `fieldnode` 解析过，见 `plans/2026-12-09-...md` §2 表）或父节点条目索引。
- 边界：空表 → 立即 `has_prev=false`；单叶/多层/叶内多记录三种形态都要有测试；
  反序遍历的键序列必须等于正序遍历的逆序（用同一份真实库 `db.1.gbf` 做性质测试）。
- 只读，不新增写路径。

### Task 2：原始键范围与锚点（`Bounds` 的字节键版本）

- 新增原始键 `Bounds`：`[lo, hi]` 为字节串 + 闭/开；定位 = 从根下降做字节比较（定宽码元，见 §2.3）。
- `gn_table_raw_iter_open` 扩展为带 `min/max` 的重载（append-only：新增导出，旧导出语义不变），
  另加 `anchor` + `inclusive` 变体以支持 `AddressIndexKeyIterator.java:184-186` 的「从 startKey 开始」。
- 键型校验：`0x03`/`0x33`/`0x36` 放行，其余 `illegal("raw-key bounds need a fixed-width key")`。
- 测试：范围两端闭/开、空范围、越界锚点、`0x36`（9 字节）与 `0x03`（8 字节）。

### Task 3：FFI 与 Rust 集成测试（`ffi_table.rs`、`include/ghidra_native_db.h`、`tests/raw_key_ffi.rs`）

- 新导出：`gn_table_raw_iter_open_bounded(table, min, min_len, max, max_len, direction, *out_cursor)`、
  `gn_table_raw_iter_open_at(table, anchor, anchor_len, inclusive, direction, *out_cursor)`。
- 取消 `raw_iter_next_page` 的 forward-only 限制：`direction=1` 从游标反向取页（页内条目仍按
  取出顺序排列，`[keyLen][key][bodyLen][body]` 格式不变）。
- 头文件追加声明 + 注释写清方向语义与错误码；门禁 `check-header-exports.ps1` 必须 PASS。

### Task 4：Java 绑定（`NativeTableStorage` 或新 `db.NativeRawKey`）

- 绑定 `gn_table_raw_iter_open*` / `gn_table_raw_iter_next_page` / `gn_table_get_shape`；
  错误码到 `DbError` 的映射沿用现有 `abiFailure` 路径。
- 迭代器生命周期：`AutoCloseable`，`gn_table_iter_close` 恰好一次；bmgr 句柄由现有会话/单例提供。

### Task 5：`Table.indexFieldIterator` 原生路径 + 开关 + 计数

- 在 `Table.java:2052` 处：开关开 && 索引 backing table 可用 && 键型 ∈ {`0x33`,`0x36`} →
  返回 `db.NativeIndexFieldIterator`（实现 `DBFieldIterator`：`hasNext/next/hasPrevious/previous/delete`）。
- `delete()` 落 Java 路径（原生只读）：开关开时 `delete()` 抛 `UnsupportedOperationException`，
  与「只读形态」一致并在 `fallbackWarnings` 之外单列 `deleteRefused`。
- 计数：`servedRows`（原生给出的索引项）、`unsupportedIterators`（键型不支持）、`fallbackWarnings`
  （开关开却回退到 Java，正常情况下必须为 0）。

### Task 6：差分 trace 与证据

- 工具：在 `verify-code-m1.ps1` 风格上加 `verify-index-stream.ps1`：同一 `AddressSetView` 下，
  分别用开关关/开各跑一遍，落 `[indexValue][primaryKey]` 序列，逐条比对（与判据 5 一一对应）。
- 语料：`notepad++.exe` + `shell32.dll`，`-noanalysis`，n≥1（规模证据见片设计 §7）。
- 证据目录：`docs/programdb/evidence/ls4-m1/20261210-index-stream/`；oracle 必须带库指纹（判据 6）。

### Task 7：文档与台账

- 契约 §10.1 追加「原始键反向 + 范围定位」的义务与两条禁令的对应关系；
- 片设计 §4.1 判据 1 的口径补注（`unsupportedIterators` / `deleteRefused` 与 `fallbackWarnings` 的分界）；
- `STAGE-INDEX.md` `LS-4` 行进度的里程碑备注；新决策另起 DA 号（从 `DA102` 起）。

## 4. 风险与停车条件

- **语义对照风险**：`IndexTable.indexIterator` 的 `before/after` 精确站位（`IndexTable.java:239-247`）
  若与内核 `anchor + inclusive` 不能一一对应 → 停车，先写「站位语义表」再动手。
- **性能风险**：反向/范围若退化成整叶扫描，`M1` 无意义 → 判据 3（G6 护栏）兜底。
- **停车**：片设计 §5 三条 + DA101 新增一条（顺序语义无法在不加第二写者的前提下保住）。

## 5. 验收（本里程碑）

1. 开关关 = 纯 Java（同一 jars 只差开关），`.gbf` 布局不变；
2. 开关开：`servedRows > 0`、`fallbackWarnings = 0`、`unsupportedIterators` 只含 `0x34` 表；
3. 索引流差分逐条相同（判据 5）；
4. 证据同库（判据 6）；
5. 内核侧新能力有 Rust 测试覆盖（正/反/范围/锚点/空表/越界），门禁 `check-header-exports.ps1` PASS。
## 6. 实现记录（2026-12-10，T2/T3 完成）

| 任务 | 主题 | 状态 | 内容 |
| --- | --- | --- | --- |
| T3 | 变长键的记录长度按 Java 规则算，不猜 | ✔ | `fieldnode.rs`：`inline_length` 对变长键改用 `full_record_length - key_length`（`fieldnode.rs` 内 `var_key_leaf` 分支），不再用“相邻 offset 相减”的定长近似；新测试 `var_key_leaf_reads_string_keys_and_inline_bodies` 钉住 `[key][record]` 紧凑排布 |
| T2 | 反向与区间迭代 | ✔ | `field_iter.rs`：`open_bounded(bm, root, shape, record_length, lower, upper, reverse)`、`Verdict{Emit,Skip,Stop}`、`open`/`open_reverse` 改为薄封装；`engine.rs`：`raw_iter_open_range(table, lower, upper, reverse)` 与 `raw_iter_next_page` 的方向分支；`ffi_table.rs`：`gn_table_raw_iter_open_range`；门禁升到 208 条声明 |
| T4 | Java 侧绑定原始键游标 | ✔ | 新 `db/NativeRawKeyCursor.java`（FFM `Linker.nativeLinker()` 直连，不经 JNA）：`gn_table_open`/`gn_table_raw_iter_open`/`gn_table_raw_iter_next_page`/`gn_table_get_shape`/`gn_table_iter_close` 九个 downcall 句柄；页按 `[len][key][len][body]` 解析（body 跳过，游标是键游标）；`recordCount()` 取 `gn_table_get_shape.record_count`；`GN_E_BUFFER_TOO_SMALL` 翻倍重试到 1 MiB |
| T5 | `indexFieldIterator` 的原生路径 | ✔ | 新 `db/NativeIndexFieldIterator.java`（`public`，实现 `DBFieldIterator`）：`hasNext/next` 由内核给行，`previous()` 抛 `UnsupportedOperationException`，`delete()` 入 `deleteRefused` 后抛「native index rows are read only」；`FieldIndexTable` 三个 `indexIterator` 重载先试原生，变长索引（`0x34`）与**任何有界形式**都记 `unsupportedIterators` 后回 Java |
| T6 | 真实程序差分门禁 | ✔ | `IndexRowDigest.java`（同一 open program 内开关关/开两遍）+ `verify-index-stream.ps1`（剥 `INFO *.java> ` 前缀、大小写敏感匹配 `TOTAL tables=`、导入模式 `-Import`）；npp 65,371 行、shell32 327,515 行，`fallback=0`/`mismatch=0`，8 个 `0x34` 列两侧同拒；证据 `evidence/ls4-m1/20261210-index-stream/{npp,shell32}/` |
| T7 | 文档与台账 | ✔ | 契约 §10.1 第 7/8 条；片设计 §12.1；`STAGE-INDEX.md` 2026-12-10 第二轮备注；`decision-log.md` `DA102` |

偏离记录：

- **D1（区间扫描只对定长键开放）**：`engine.rs` 的 `raw_iter_open_*` 在 `bounds` 非空且键为变长形状时返回 `GN_E_ILLEGAL_ARG`（"raw-key bounds need a fixed-width key"）。理由：变长键的区间定位需要按 Java 的 key 比较语义做变长比较与游标回溯，而 M1 的验收目标是 npp/shell32 的索引表（0x33/0x36 都是定长），变长索引表（0x34）本来就要在 Java 侧跳过；先收窄语义，把变长键留到 M2。
- **D2（导出面合并）**：计划里写的 `open_bounded`/`open_at` 两个导出没有各自拆出来，改由单个 `gn_table_raw_iter_open_range(table, min, min_len, min_flags, max, max_len, max_flags, direction, out_cursor)` 承担：`flags` 取 `0=无边界 / 1=含 / 2=不含`，方向字节必须与游标方向一致（否则 `GN_E_ILLEGAL_ARG`）。少一个导出、少一处方向错误面。

- **D3（M1 只服务无界前向扫描）**：`FieldIndexTable.nativeIndexIterator` 在 `minField != null || maxField != null || startField != null || !before` 时记 `unsupportedIterators` 并回 Java。理由：`LongField.getBinaryData()` 是朴素二进制补码（`LongField.java:174-179`），负键编码后按字节序反而大于所有非负键，而 Ghidra 的树按 `Field.compareTo`（数值序）排 —— 数值边界 ≠ 字节边界，符号感知排序是 M2 的工作。M1 的目标是「无界全表前向扫描完全由内核服务」，收窄比静默给错行强。
- **D4（测试放在 `db` 包而非 `api`）**：`NativeIndexRowStreamTest.java` 需要 `new FieldIndexTable(...)`（包内构造）和 `Table.getRootBufferId()`，`api` 包里没有公开入口；测试进 `db` 包不改变生产代码可见性。
- **D5（原生实现类改为 `public`）**：`NativeIndexFieldIterator` 及 `ENABLED_PROPERTY`/`isEnabled`/`servedRows`/`unsupportedIterators`/`fallbackWarnings` 由包内改为 `public`，因为 `IndexRowDigest.java`（`ghidra_scripts`，未命名包）要读计数；`recordUnsupported`/`recordFallback`/`DELETE_REFUSED` 保持包内。
## 7. 实现记录（2026-12-10 第三轮，有界扫描落地，**取代 D3**）

目标从「只服务无界前向扫描」推到「有界区间也由内核服务」，因为反向与区间两个内核入口已经就位，
剩下的障碍只是**数值序 vs 字节序**。

| 项 | 落地 | 位置 |
| --- | --- | --- |
| 键序 | 新增 `KeyOrder{Unsigned,Signed}` 与 `compare_keys`；`KeyOrder::for_key_type` 对 `0x03`/`0x33`（`LongField` 索引）返回 `Signed`。`Signed` 只翻转**首字节**的符号位，其余字节按无符号比较 —— 这正是二补码整数数值序的单调变换，`find_child_floor`、叶内二分起点、上下界判定三处统一用它 | `src/db/table.rs`、`src/db/btree/fieldnode.rs`、`src/db/btree/field_iter.rs` |
| 引擎 | `open_raw_iter` 把 `KeyOrder::for_key_type(engine.key_type)` 交给 `FieldIter::open_bounded(..., order, lower, upper, reverse)`（8 参） | `src/db/btree/engine.rs` |
| Java 区间 | `NativeIndexFieldIterator.bounds(keyType, min, max)` 把数值边界换算成一条字节边界：下界取「最小主键」、上界取「最大主键」的编码，再拼上索引值；符合 `IndexFieldIterator(min,max,before)` 的含界语义，**跨零区间不再拆段** | `db/NativeIndexFieldIterator.java` |
| Java 接线 | `FieldIndexTable.nativeIndexIterator`：`min/max` 有值即开内核区间游标；仍回 Java 的只剩 `startField != null`（位置而非边界）与 `before=false`（反向起点），两者各自记 `unsupportedIterators` | 同上、`db/FieldIndexTable.java` |

偏离与新增口径：

- **D3 作废**：M1 不再收窄到无界扫描。替代口径是「定长键的数值边界由内核按符号感知比较」，变长键仍按 D1 拒绝。
- **D6（主键极值用编码而非常量）**：区间边界的主键部分必须由 `Field.setBinaryData(0x00…/0xFF…)` 造出，不能写死 `LongField.MIN_VALUE`/`MAX_VALUE` 的整数常量 —— `0x80…` 在符号感知比较下仍是最小，但 `0xFF…` 不是最大（最大是 `0x7F…`）；实测用 `MIN_VALUE` 会丢掉每个区间第一行（`[10..19]` 只得 `11..19`）。
- **D7（地址端点只测 `LongField` 索引列）**：`AddressIndexKeyIterator` 用 `LongField(min/max)` 造边界，索引列不是 `LongField`（`BooleanField` 的 `0x36` 等）时 Java 侧自己抛 `IllegalArgumentException: incorrect index value or key type`，变长列则抛 `UnsupportedOperationException`。差分脚本对这两类打印 `REFUSEDADDR` 并跳过，端点口径因此是「地址键 `LongField` 索引列」。
- **D8（复合键的次键序仍是字节序）**：`compare_keys` 只翻转首个键字节，即「索引值按数值序、主键按无符号字节序」。主键为正（Ghidra 的记录 ID）时两者一致；主键为负且与同一索引值并列时，内核的次序与 Java `IndexField.compareTo`（数值序）会不同。两语料的索引行主键都是正的，门禁无法暴露该差异 —— **M2 必须为每个键分量各自翻转符号位**，或由 Java 传显式比较器。

门禁复测（同一批库文件，`-readOnly`，sha256 前后一致）：

| 语料 | 行流（无界） | 端点（有界） | refused | fallback | mismatch | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| `notepad++.exe` | 54 表 / 46 列 / 65,371 行 | 54 表 / 46 列 / 51,854 行 | 8（`0x34`，两侧同拒） | 0 | 0 | PASS |
| `shell32.dll` | 72 表 / 64 列 / 327,515 行 | 72 表 / 64 列 / 251,284 行 | 10（`0x34`，两侧同拒） | 0 | 0 | PASS |

内核与 Java 单测：`cargo test --release --offline` = 529 lib + 集成套件全绿（0/1/8/2/1/11/5/9/1）；
`gradlew :DB:test --tests db.NativeIndexRowStreamTest` = 8/8 全绿（负数、跨零、开放区间、退格 Java、变长拒绝、删除可见性、重复值）。

## 8. 实现记录（2026-12-10 第四轮，`M2` 地址索引流：有界 + 双向 + 起始端语义）

`DA103` 把 `M2` 第一项重排为「接线 `backward_start`，先修 `D8`」。实际落地时发现真正的阻塞不是反向绑定，
而是**迭代器的起始端语义**与**复合键的次键序**两件事，两者都在本轮修掉。

| 项 | 落地 | 位置 |
| --- | --- | --- |
| 键序（`D8` 兑现） | `KeyOrder` 由「翻转首字节」改为**逐分量**：`for_key_type` 给出分量表（`0x03`→`[(8,有符号)]`、`0x33`→`[(8,有符号),(8,有符号)]`、`0x36`→`[(1,无符号),(8,有符号)]`、`0x00`→`[(1,无符号)]`，其余无符号），`compare_keys` 按分量翻转符号位 | `src/db/table.rs`、`src/db/btree/engine.rs` |
| 起始端语义 | `NativeIndexFieldIterator` 记住 `before`：全新且未发出行时，`before=true` 的 `hasPrevious()`、`before=false` 的 `hasNext()` 直接为 false —— 这正是 `AddressIndexKeyIterator.hasNext()` 推进 keyRange 的 `if (it.hasPrevious()) it.previous();` 惯用法所依赖的语义 | `db/NativeIndexFieldIterator.java` |
| Java 接线 | `bounds()` 下界只拼 `minField`、上界只拼 `maxField`；`before=false` 的反向起点也开内核游标。仍回 Java 的只剩 `startField != null` 与变长索引 | `db/FieldIndexTable.java` |
| 换向 | 以最后发出的键为排他锚点重开游标，计 `turnarounds`；因此 `servedRows` 会大于行数 | 同上 |

本轮修掉的三个问题（按发现顺序）：

1. **反向起点曾被判「有界不适用」**：`gn_table_raw_iter_open_range` 在 `before=false` 时上界为「最大行之前」，
   早先只允许前向，`Label History#0`（10,839 行）在开关打开时一行也拿不到。
2. **起始端语义缺失（真正根因，`rows=0`）**：`AddressIndexKeyIterator.hasNext()` 切换 keyRange 后执行
   `if (it.hasPrevious()) it.previous();`。我们的迭代器在**全新正向**迭代器上 `hasPrevious()` 返回 true、
   并把该区间最后一行交出去；随后以该键为排他锚点重开前向游标得到空流 —— 每个 keyRange 贡献 0 行。
   修法见上表第二行；新增三个 JUnit 用例钉住该语义。
3. **`D8` 只翻转首字节**：`0x33` 复合键的第二个分量（主键）仍按无符号比较。两语料主键都是正数，
   门禁暴露不出，但语义必须逐分量。

复测（`D:\prog\github\ghidra-l2mem`，`l2/mem`，开关默认关；证据
`evidence/ls4-m1/20261210-index-timing/` 的 `bench-npp/` 与 `cycle/npp/`）：

| 口径 | OFF | ON | 差 |
| --- | --- | --- | --- |
| 微基准（npp 基线库 37 个索引列，3 轮中位） | 199.607 ms | 73.972 ms | **2.70×** |
| 端到端（npp `-noanalysis` 导入，2 轮中位） | 232.1775 s | 230.5935 s | **−1.584 s / −0.68%**（限 6 s / 10%，`PASS`） |

两模式行数一致（`rowsEqual=true`，51,854 行）；`servedOn` 微基准 207,416 项、端到端 29,664 项；
`fallback=0`、`unsupported=0`（两语料地址索引列都是定长键）。

行流差分门禁（`docs/programdb/tools/verify-index-stream.ps1`，双引擎同库对拍，`-readOnly`）：

| 语料 | 表/列 | 内核服务行 | 两侧同拒 | fallback | mismatch | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| `notepad++.exe` | 54 / 46 | 65,371 | 8（`0x34`） | 0 | 0 | `PASS`（`npp-m2`） |
| `shell32.dll` | 72 / 64 | 327,515 | 10（`0x34`） | 0 | 0 | `PASS`（`shell32-m2`） |

证据 `evidence/ls4-m1/20261210-index-stream/{npp-m2,shell32-m2}/`（`verdict.txt` + `command.txt`；
库文件 sha256 `15B1C41A…7CEB2` / `E09F2F70…5F9AD`）。
`gradlew :DB:test --tests db.NativeIndexRowStreamTest` = **14/14**；`cargo test --offline` = **533 lib**
+ 集成套件 0/1/8/2/1/11/5/9/1 全绿；`check-header-exports.ps1` = `declarations=208 exports=208 PASS`。
