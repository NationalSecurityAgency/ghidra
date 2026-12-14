# G1 片设计：单一记录键分配器（master 表 + 高水位 + `next_key`）

> **片编号**：G1（阻塞项 A06 / A07）　**状态**：已落地（2026-12-14）。
> **依据**：`docs/programdb/design/t1-foundation-spec.md:4`（DA173 已采纳：不改代码 / 不改开关默认 / 不改 `.gbf` 布局）、
> `docs/programdb/design/t1-foundation-spec.md:23-24`（A06/A07 归入 G1）、
> `docs/programdb/rust-core-boundary-contract.md:56`（引擎自足第 1 条点名「记录号分配」）、
> `docs/programdb/decision-log-da120-152-slices.md:1717`（ABI 纪律：新增导出 + 壳侧只读，既有导出/结构逐字节不变）。
> **依赖**：`UC-C2`（`docs/programdb/design/uc-c2-record-keys.md:119-137`）、A14 页级 undo（`docs/programdb/inventory/2026-12-14-storage-kernel.md:24`）。
> **引用格式**：仓库根相对 `文件:行号`；本次没有读到的符号一律写「未找到，需实现阶段确认」，不编造行号。

**本文不做的事**：不实现 `next_key`、不打开 master 表写路径的开关、不变更任何 ABI 既有导出、不定义 G3 的回滚复用顺序
（`docs/programdb/design/t1-foundation-spec.md:59` 把 G3 单列）、不改事件粒度（`Q1`，`docs/programdb/decision-log-da120-152-slices.md:1737`）。

---

## 1. 现状（三件事的只读勘定）

### 1.1 master 表在 Rust 侧的读取路径（只读，且只读前 7 列）

- root 定位：`native/ghidra-native/src/db/native_reader.rs:38` 把 `PARMS_BUFFER_ID` 定为 `0`；
  `:211-217` `read_master_root()` 读 buffer 0，要求长度 ≥ 10，从 `parms[6..9]` 以大端 `i32` 取 master root；
  `:153-155` 说明该值在 open 时缓存，因为只要有表 handle，内核就锁住 buffer 0，事后重读会报 `Locked buffer: 0`。
- schema 常量：`native/ghidra-native/src/db/native_reader.rs:40-41` `MASTER_FIELDS = [4,2,2,0,5,4,2,3,2]`，
  与 `Ghidra/Framework/DB/src/main/java/db/TableRecord.java:39-49` 的九列字段类型逐项对应
  （第 7 列 `LongField` = MaxKey，见 `TableRecord.java:35`、`:47`）。
- `master()`：`native/ghidra-native/src/db/native_reader.rs:219-253` 用 `TableMeta{name:"Master Table", root: master_root(),
  key_type: LONG_TYPE, field_types: MASTER_FIELDS, indexed_column:-1}`（`:221-228`）调 `rows(&master)`（`:230`），
  逐行解码 name/version/root/key_type/field_types/comment/indexed_column（`:232-242`）。
  **注意：`:232-242` 只解到 indexed_column（第 6 列）；MaxKey（第 7 列）与 RecordCount（第 8 列）被跳过**，
  即 Rust reader 目前不读、也不暴露高水位。
- 真正取行：`native/ghidra-native/src/db/native_reader.rs:255-274` `rows()` 以 `gn_table_open(...)`（`:258-266`）打开表，
  `iter_table` 分页迭代后关闭/销毁 handle（`:270-273`）。可打开性判据在 `:142-146`：key_shape 合法、字段类型全 ≤7、sparse <128。
- 结论：**Rust 已有 master 表的完整只读通道，但没有高水位读出通道**。

### 1.2 写路径里 master 表被排除的具体位置与理由

排除有两道，均为「schema 身份 / 私有字段不可达」型，不是字节格式不支持：

1. `Ghidra/Framework/DB/src/main/java/db/Table.java:117-132` `selectNativeStorage()`：
   `:118-119` `if (tableRecord == null || tableRecord.getIndexedColumn() >= 0)`，注释写
   “master table, index backing table, or an invalidated table”，命中时 `:120-121` 置
   `storageSelected = true` 后返回，**不到 `:130` 的 `NativeTableStorage.tryOpen(...)`**。
   逐项核对后：**这一行实际只短路「失效表」（`tableRecord == null`）与「索引 backing table」
   （`getIndexedColumn() >= 0`，字段定义 `db/TableRecord.java:34`、读取 `:272-274`）**。
   master 表不满足它——`db/MasterTable.java:50` 用 `indexedColumn = -1` 构造，且 `tableRecord` 非 null。
   注释里把 master 一起枚举，但代码对 master 的**实际**排除发生在下面第 2 道的 schema 身份谓词；
   这是本次只读勘察的一处「注释与代码不完全对齐」，实现阶段不可只凭该注释判断。
2. `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java:502-530` `tryOpen()` 的闸门依次是
   `:504` `isRequested()`、`:507` `isWhitelisted(schema)`、`:510` `tryLoad()`、`:514-517` native bmgr handle、`:518-529` 共享源文件回退。
   白名单实现在 `:557-576`，其注释 `:560-569` 给出理由：master 表用单例 `TableRecord.getTableRecordSchema()` 建表
   （`MasterTable.java:50`），而本类拿不到 `Table` 的私有 `TableRecord`，故按 schema 身份排除，代价只是用户表恰好复用该单例时多一次 Java 回退；
   代码是 `:571-573` `if (schema == null || schema == TableRecord.getTableRecordSchema()) return false;`，
   `:575` 再走 `DBRecordCodec.isSupported(schema)`。
   `getTableRecordSchema()` 的单例定义在 `Ghidra/Framework/DB/src/main/java/db/TableRecord.java:55`、暴露于 `:280-281`。
   同谓词 `:566-569` 也排除了二级索引 backing table（key 为 `IndexField`，不满足 `useLongKeyNodes()`）。
3. codec 谓词：`Ghidra/Framework/DB/src/main/java/db/DBRecordCodec.java:242-265`
   `isSupported()` 要求 `:243-245` `schema.useLongKeyNodes()`、`:249-256` 字段类型 ∈ 0..7、`:258-264` sparse 列 <128。
   master schema 本身是长键（`TableRecord.java:55` 的 `Schema(0, "TableNum", ...)`）且九列类型全在 0..7（`TableRecord.java:39-49`），
   所以**字节层面并非不可编码，排除理由是私有 `TableRecord` 不可达 + 单例 schema 身份判断**。
4. 开关背景（不改动）：`NativeTableStorage.java:468-487` `isRequested()` 要求三个 property 同时开启，
   `:479-486` 未设置即 `false`。G1 不改这些默认值（规格 `docs/programdb/design/t1-foundation-spec.md:74`）。

### 1.3 高水位计数器当前在哪一侧；删除是否回收

- **在 Java 侧**。`Ghidra/Framework/DB/src/main/java/db/Table.java:46` `private long maximumKey`；
  `:92-94` 构造时从 `tableRecord.getMaxKey()` 载入；`:292-308` `tableRecordChanged()` 在 undo/redo/refresh 后从
  master 记录重读（`:306` `maximumKey = tableRecord.getMaxKey()`）。
- 持久化位置是 **master 表的记录字段**：`TableRecord.java:35` `MAX_KEY_COLUMN = 7`、`:47` `LongField`、
  `:77` 新记录初始化为 `Long.MIN_VALUE`、`:236-246` `getMaxKey()`/`setMaxKey()` 读写第 7 列。
- 抬升点：`Table.java:1316-1334` `putRecord()` 分派到 `:1346-1380` `putNativeRecord()`（`:1372-1375` 抬升）
  或 `:1387-1418` `putLongKeyRecord()`（`:1415-1417` 抬升）；字段键路径 `putFieldKeyRecord()`（`:1330`）不维护高水位。
- **删除不回收**：`Table.java:1484-1531` `deleteRecord()` 与 `:1545-1566` `deleteNativeRecord()` 只改 root/recordCount，
  **不触碰 `maximumKey`**；唯一回退发生在整表清空：`:752-786` `deleteAll()` / `:1577-1589` `deleteNativeAll()` 的
  `:1588` / `:778` `setMaxKey(maximumKey = Long.MIN_VALUE)`。
- master 表自己的键则由 `Ghidra/Framework/DB/src/main/java/db/MasterTable.java:39` `nextTableNum = 0` 维护：
  `:61-68` 打开旧库时从最后一条记录的 tableNum +1 恢复，`:84-102` 建表时 `:88` `new TableRecord(nextTableNum++, ...)`
  并 `:89` `table.putRecord(...)`，`:111-134` 删表记录（`:118`）不回退 `nextTableNum`——与「删除不回收」同构。
  DBParms 只存 master root：`DBParms.java:36-38` parm 0/1/2，`:93-95` 偏移 = 6 + 4×parm；native 侧对应 `native_reader.rs:36-38`、`:211-217`。
- **Rust 侧没有计数器**：`native/ghidra-native/src/db/ffi_table.rs:586-605` `gn_table_put` / 头文件
  `native/ghidra-native/include/ghidra_native_db.h:939-941` 的 key 是调用方传入参数；
  `native/ghidra-native/src/db/table.rs:575-595` `put_body_observed`（`:592` `rows.insert(key, ...)`）与
  `:637-644` `delete_key`（`:640` `rows.remove(&key)`）只动行表，没有高水位字段。
  已有的 `native/ghidra-native/src/db/table.rs:239-249` 之类 `next_key` 只是分页游标续读键，不是分配器（本次 grep 全仓 `nextKey` 仅命中游标，如
  `Ghidra/Framework/DB/src/main/java/db/NativeRawKeyCursor.java:312`）。
- 用户点名的 `TableManager.java`、`KeyList.java`：**全树 grep 未找到，需实现阶段确认**；
  `Ghidra/Framework/Generic/src/main/java/ghidra/util/datastruct/LongArrayList.java:23-35` 只是 `long[]` 容器，
  `:57-59` 的 `add()` 等与键分配无关。

## 2. Java oracle 语义（逐条类名.方法名:行号）

| 语义 | oracle 结论 | 证据 |
|---|---|---|
| 键从哪开始 | `Table.getKey()` 在 `maximumKey == Long.MIN_VALUE` 时返回 `0`，否则 `getMaxKey()+1` | `db/Table.java:862-869`（`:863-864`）；新 master 记录高水位初值 `Long.MIN_VALUE` 见 `db/TableRecord.java:77` |
| 是否预留 | `getKey()` 只读，不改状态；仅发 `TraceSink.event("getKey", name, key, 0)` | `db/Table.java:862-869`（`:865-867`） |
| 高水位含义 | `getMaxKey()` javadoc：曾分配过的最大键，可能已无对应记录 | `db/Table.java:846-855`（`:847-850`） |
| 抬升时机 | 任意 put（含覆盖写）若 `recKey > maximumKey` 则抬升；`recKey` 来自调用方 `DBRecord` | `db/Table.java:1300-1334`、`1346-1380`（`:1348`,`:1372-1375`）、`1387-1418`（`:1405`,`:1415-1417`） |
| 删除后复用 | 单条删除不复用、不回退；只有整表清空才重置 | `db/Table.java:1484-1531`、`1545-1566` vs `:752-786`（`:778`）、`1577-1589`（`:1588`） |
| master 表自身 | `MasterTable` 用自己的 `nextTableNum` 从 0 起分配表号，重开取最后一条 +1，删表不回退 | `db/MasterTable.java:39`、`46-69`（`:66-68`）、`84-102`（`:88-89`）、`111-134`（`:118`） |
| 持久化与重载 | 高水位在 master 记录第 7 列；`Table` 构造与 `tableRecordChanged()` 都从该列重读 | `db/TableRecord.java:35`,`77`,`236-246`；`db/Table.java:92-94`,`292-308` |
| 回滚后的可见性 | `DBHandle.doEndTransaction()` 回滚走 `bufferMgr.undo(false); reloadTables()`，重载经 `tableRecordChanged()` 重读高水位 | `db/DBHandle.java:532-563`（`:554-557`）；`db/Table.java:292-308` |
| 关闭/未选 native | 三开关默认关时全部走 Java B+ 树；这是**对拍 oracle**，不是产品能力 | `db/NativeTableStorage.java:468-487`、`502-530`；规格 `docs/programdb/design/t1-foundation-spec.md:73` |

> `Table.nextKey` 方法：**未找到**（grep `Ghidra/` 的 `nextKey(` 命中全部是游标，如
> `Ghidra/Framework/DB/src/main/java/db/FieldIndexTable.java:174`），因此本文把「分配器入口」命名为 `next_key` 类新导出，
> 不声称 Java 有同名方法。

## 3. 目标 ABI（append-only）与高水位落点

### 3.1 ABI 形状（钉死「新导出 + 新结构体」）

沿用 `gn_table_get_shape` 的既有纪律：`native/ghidra-native/include/ghidra_native_db.h:1716-1725` 的注释明确
“Append-only: the struct above and its export are untouched; this is a new type and a new symbol”，
现有 `gn_table_shape` 在 `:1726-1735`，Rust 侧 `native/ghidra-native/src/db/ffi_table.rs:60-75` `GnTableShape`
与 `:1743-1780` `gn_table_get_shape` 是现成模板；DA173 也点名 G1 按此形态追加
（`docs/programdb/decision-log-da120-152-slices.md:1717`）。

建议（**形状提案，尚未落地**）：

- 新结构体 `gn_key_state { int64_t max_key; int64_t next_key; }`，`repr(C)`；字段顺序/对齐仿 `ffi_table.rs:66-75`（`i64` 在前无需 padding）。
- 新导出 `gn_table_key_state(gn_handle table, gn_key_state *out_state) -> int32_t`，
  仿 `ffi_table.rs:1744-1780` 的 `require_out` → `ensure_linked` → 先清零 out → 成功填值路径；
  `next_key = (max_key == INT64_MIN) ? 0 : max_key + 1`，与 `db/Table.java:863-864` 逐字同构。
- **纯读、不预留**：连续两次调用且中间无 put，返回同一个 key，与 Java `getKey()` 无副作用一致（`db/Table.java:862-869`）。
  高水位抬升由引擎内部 put 路径完成（见 3.2），因此壳侧只读即可拿到正确答案，满足「壳侧只读不写」
  （`docs/programdb/design/t1-foundation-spec.md:57`）与 DA173 的「壳侧只读」（`docs/programdb/decision-log-da120-152-slices.md:1717`）。
- 既有 `gn_table_put`（`ghidra_native_db.h:939-941`、`ffi_table.rs:586-605`）、`gn_table_delete`（`ghidra_native_db.h:964-965`）、
  `gn_table_get_shape`（`:1735`）**逐字节不改**：key 仍是 `put` 的参数，新增状态不进入任何既有结构。
- 壳侧要的是「引擎自证」而非 Java 代算：契约第 1 条要求记录号分配无 JVM 也能正确工作
  （`docs/programdb/rust-core-boundary-contract.md:56`），T3 无 JVM（`docs/programdb/design/t1-foundation-spec.md:59`、
  `docs/programdb/rust-core-boundary-contract.md:52`）。

### 3.2 高水位持久化落点：候选与推荐

| 候选 | 证据 | 评价 |
|---|---|---|
| **A. master 表记录第 7 列 MaxKey（推荐）** | `db/TableRecord.java:35`,`47`,`77`,`236-246`；Java 写入点 `db/Table.java:1372-1375`,`1415-1417`；Rust 已能按 `[4,2,2,0,5,4,2,3,2]` 解 master 行体 `native/ghidra-native/src/db/native_reader.rs:40-41`,`219-253` | **零 `.gbf` 布局变化**（字段已存在），与 Java oracle 同位置，天然进入页级 undo 域（UC-C3 `docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md:7`）；代价是必须先让 master 表可写，即解除 §1.2 第 2 道的 schema 身份谓词（第 1 道对 master 命不中，见 §1.2 逐项核对）。 |
| B. DBParms 新增 parm（如 parm 3） | `db/DBParms.java:36-38` 现有仅 parm 0/1/2；`:93-95` 偏移 `6+4*parm`；root 读取 `native/ghidra-native/src/db/native_reader.rs:36-38`,`211-217` | 要改 DBParms 数据长度与 Java `refresh()` 口径，等于改参数缓冲区内容格式；与「同一份库三形态可读写」的约束（`docs/programdb/rust-core-boundary-contract.md:59`）冲突面更大。**不推荐**；若采纳须 owner/契约确认。 |
| C. 内存计数器 + 镜像记账 | Rust 现在无此状态（`native/ghidra-native/src/db/table.rs:575-595`,`637-644`）；契约要求可持久化自足（ `:56`） | 重开库即丢高水位，直接违反「重开后不丢」与无 JVM 自足，**否决**。 |
| D. 另开文件/新 buffer 存计数器 | `.gbf` 布局硬约束 `docs/programdb/design/t1-foundation-spec.md:71` | 引入新格式分支，非 append-only ABI，**否决**。 |

**推荐 A**，并把「master 表可写」限定为最小改动：按 §1.2 的实际判据，**只需**把
`NativeTableStorage.java:571-573` 的 schema 单例身份判断改为「仅当该 schema 确实属于 master 才回退」的
可识别形式；`Table.java:118-122` 的短路本身对 master 命不中，无需为 master 放宽
（若实现中改变该行，须保留索引 backing table / 失效表的短路）。这是实现阶段的事，本文不改代码。

**需要 owner / 契约确认的点（不确定，不在本文拍板）**：

1. `next_key` 是纯读 peek（本文建议，匹配 `db/Table.java:862-869`）还是「发号即预留」？若是预留，需要再追加一个 append-only 发号导出，且 Java `getKey()` 的无副作用语义会被改写，须契约裁决。
2. `put(key)` 传入的 key 比当前高水位大时是否无条件抬升？本文按 Java `db/Table.java:1372-1375`,`1415-1417` 取「是」，包括覆盖写；若产品要求只认发号器发出的 key，需另立口径。
3. 整表清空是否要新的 `gn_table_*` 重置入口？Java `deleteAll()` 会把高水位重置为 `Long.MIN_VALUE`（`db/Table.java:778`,`1588`），而 G1 的红测未覆盖整表清空；建议纳入 G3 或单列，避免 G1 扩大 ABI。
4. DBParms 候选 B 是否完全排除（若排除，契约 §10 共同不变量应明确「高水位只在 master 记录」）；当前契约只写「不改 `.gbf` 字节布局」（`docs/programdb/design/t1-foundation-spec.md:71`），未点名 parm。
5. master 行体第 7 列在开关关闭时仍需 Java `TableRecord.getMaxKey()` 可读（`db/TableRecord.java:236-238`），对拍两侧必须同一编码；编码本身见 `db/TableRecord.java:39-49` 与 `native/ghidra-native/src/db/native_reader.rs:40-41`。

### 3.3 「删除不回收」的保证点

- 单一写入口：只有引擎内部 put 路径（候选 A 落地后位于 master 记录第 7 列）可以抬升高水位；
  `gn_table_delete` 的路径 `ffi_table.rs:1011` → `table.rs:637-644` 不得触碰该字段，对应 Java `db/Table.java:1484-1566` 不回退。
- 不从「现存最大行 key」反推高水位：`table.rs:575-595` 的 `rows.insert` / `:637-644` 的 `rows.remove` 是纯行操作；
  若用 `rows` 最大值反推，删除最大 key 即会回收（与 `db/Table.java:846-850` javadoc 冲突）。
- 重开库从 master 第 7 列恢复（`native_reader.rs:219-253` 读行体；Java 对应 `db/Table.java:92-94`），不从行表扫描恢复。
- 引擎自足判据：`docs/programdb/rust-core-boundary-contract.md:56` 与出口判据 4/5
  （`docs/programdb/design/t1-foundation-spec.md:72-73`）。

## 4. 与 A14 undo 的关系（为 G3 留的前提）

- A14 已关账：页级 undo / checkpoint 在 `native/ghidra-native/src/db/bmgr.rs`（`docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md:7` 记 `at_checkpoint`/`checkpoint`/`undo(redoable)`/`redo` 等导出，`:13-16` 钉住提交边界与 undo 可见效果）；
  G3 依赖 G1/G2/UC-C3/G6（`docs/programdb/design/t1-foundation-spec.md:59`），Q1 影响其判据形态（`docs/programdb/decision-log-da120-152-slices.md:1737`）。
- Java 现状的链路是：`DBHandle.doEndTransaction()` 回滚 → `bufferMgr.undo(false); reloadTables()`（`db/DBHandle.java:554-557`）→
  `Table.tableRecordChanged()` 从 master 记录重读高水位（`db/Table.java:292-308`，`:306`）→ 下一次 `getKey()` 落在回滚后的值（`db/Table.java:862-869`）。
- G1 必须提供四个前提（**只提供前提，不定义 G3 的复用顺序**）：
  1. **同域持久化**：高水位写在 master 记录第 7 列（`db/TableRecord.java:35`,`236-246`），因此与行页一起进入 A14 页级 undo 域
     （`docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md:7-16`），而不是进程内存或独立文件。
  2. **回滚后重读**：undo 之后 `gn_table_key_state` 必须读到恢复后的页字节；任何引擎侧缓存须失效，等价于 `Table.tableRecordChanged()` 的 `:301` `invalidateViews()` 与 `:306` 重读。
  3. **删除不回退与 undo 正交**：已提交事务里删除最大 key 不回退（`db/Table.java:1484-1566`）；未提交事务里 put 新 key 再 undo 时，高水位随页回到旧值（`db/DBHandle.java:554-557`）。两者不能混为一条「单调」规则。
  4. **接口级可断言**：`gn_table_key_state` 在 undo 前后值与 master 行体第 7 列字节同时可观测（对拍口径见 §6），使 G3 能写「回滚后复用已发 key」的接口级用例，而不依赖 Java 事件 trace
     （`docs/programdb/design/uc-c2-record-keys.md:130` D6、`docs/programdb/design/t1-foundation-spec.md:59`）。
- 事务编排本身归 G2（`docs/programdb/design/t1-foundation-spec.md:58`），G1 不实现跨调用事务。

## 5. 红测清单（先失败后绿；每条「输入 → 期望 → 现状为何失败 → 断言点」）

> 全部用例对当前 commit 先跑成 RED 并留日志，才允许实现；出口判据 `docs/programdb/design/t1-foundation-spec.md:69`。
> 未落地前，新导出 `gn_table_key_state` 在头文件中不存在（`native/ghidra-native/include/ghidra_native_db.h:1716-1735` 只到 `gn_table_get_shape`），
> 因此前四例的 RED 首先表现为「符号/状态缺失」，这是预期的红色形态，不是测试写错。

1. **键分配单调**
   - 输入：新库、空表；循环 3 次「读 `next_key` → 用该 key `gn_table_put`（头文件 `:939-941`）」。
   - 期望：三次取到 `0,1,2`；最后 `max_key = 2`、`next_key = 3`。
   - 现状为何失败：无 `next_key` 导出；引擎 `put` 只 `rows.insert(key, ...)`（`table.rs:592`）不抬升任何计数器。
   - 断言点：`gn_table_key_state` 的三个值；master 行体第 7 列（列定义 `TableRecord.java:35`,`236-246`）；与 Java `Table.getKey()` 的 trace（`Table.java:862-869`）逐条相同。
2. **删除不回收**
   - 输入：表内 keys `0,1,2`，删除 key `2`（`ghidra_native_db.h:964-965`），再读 `next_key`。
   - 期望：`next_key = 3`，`max_key = 2` 不变。
   - 现状为何失败：`delete_key` 只删行（`table.rs:637-644`）；若按现存行反推会得 `2`，且根本没有高水位可断言。
   - 断言点：删除前后 `gn_table_key_state` 完全相同；对照 Java `db/Table.java:1484-1566` 不写 `setMaxKey`。
3. **重开库后高水位不丢**
   - 输入：put keys `0,1` → checkpoint（`docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md:7`）→ 关闭 → 用 `dbdump`/`native_reader` 重开。
   - 期望：`next_key = 2`；master 行第 7 列仍为 `1`。
   - 现状为何失败：reader 只解前 7 列（`native_reader.rs:232-242`），完全无高水位输出；Rust 无计数器（`table.rs:575-595`）。
   - 断言点：新导出读值 + `native_reader.rs:219-253` master 行体解析出的第 7 列；无 JVM 读取用 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`（规格 `:72`）。
4. **master 表记录与内存元数据一致**
   - 输入：连续 put/delete 后，同一次调用内取 `gn_table_key_state` 与原始 master 行体。
   - 期望：`max_key` 与行体第 7 列逐字节相同；`record_count` 与行数一致（后者已有 `gn_table_get_shape`，头文件 `:1726-1735`、`ffi_table.rs:1743-1780`）。
   - 现状为何失败：master 表写路径被 schema 身份谓词排除（`NativeTableStorage.java:571-575`；`Table.java:118-122` 的短路对 master 命不中，见 §1.2），Java `TableRecord` 写而内核看不到；reader 跳过第 7 列（`native_reader.rs:232-242`）。
   - 断言点：字段级字节比较（不要求整页相同，见 §6）；Java 侧 `TableRecord.getMaxKey()`（`TableRecord.java:236-238`）作 oracle。
5. **回滚后复用（接口级）**
   - 输入：事务内 put key `0` → undo（`docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md:7`）→ 读 `next_key`。
   - 期望：回到事务前的值 `0`（新库即 `0`），master 行第 7 列恢复 `Long.MIN_VALUE`（`TableRecord.java:77`）。
   - 现状为何失败：undo 编排在 Java `DBHandle.java:554-557`，引擎表侧无高水位可随页回滚；`table.rs:637-644` 的删除又永不回退，两者在引擎里无法区分。
   - 断言点：`gn_table_key_state` 前/后值；master 行体字段级 golden（UC-C3 的中间态 golden 口径 `docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md:16`）；本例只钉「可复用状态可观测」，复用顺序留 G3（`t1-foundation-spec.md:59`）。

## 6. 对拍方案

- **Java 侧口径**：关开关的测试树（`NativeTableStorage.java:474-486` 默认 false，`:504-509` 直接回退 Java），
  跑 `Table.getKey()`（`Table.java:862-869`）与 `putRecord()`（`:1316-1334`），采集 `TraceSink.event("getKey", ...)`（`:865-867`）序列。
  这是 oracle，不计入产品能力（`docs/programdb/design/t1-foundation-spec.md:73`）；契约 C2 行要求「复用顺序、回收后可见性」+「差分 trace + 文件字节」（`docs/programdb/rust-core-boundary-contract.md:176`）。
- **Rust 侧口径**：同一操作脚本经新导出 `gn_table_key_state` 采集 `(table, max_key, next_key)` 序列；
  与 Java trace 按事件序号逐条比对（同一张表、同一 put key 序列），差异即失败。
- **master 表字节级比较的可行性**：
  - **字段级可行**：master 行体九列类型固定 `TableRecord.java:39-49`，Rust 侧同常量 `native_reader.rs:40-41`；
    `rows()` 暴露原始行体（`native_reader.rs:255-274`），所以第 7 列（MaxKey，`TableRecord.java:35`）的 8 字节可按 Java `LongField` 编码逐字节比。
  - **整页/整文件不承诺**：master root 与页分配受建表顺序、buffer 复用影响（`MasterTable.java:84-102` 写 root 回 DBParms `:92`），
    两侧不必整页相同；G1 的字节断言限定在 master 记录的 MaxKey 列与 `gn_table_get_shape` 的 `record_count`
    （`ghidra_native_db.h:1726-1735`），不把整文件 hash 当出口。
  - 无 JVM 路径用 `dbdump --verify` 与 `docs/programdb/tools/verify-nojvm-read.ps1`（`docs/programdb/design/t1-foundation-spec.md:72`）。

## 7. 风险与回退 + CONTRACT 落盘计划

**失败面**

1. 打开 master 表写路径可能误放行普通用户表：现有排除是 schema 身份谓词（`NativeTableStorage.java:560-573`），
   `MasterTable.java:50` 与用户表共享单例 schema；收窄时必须同时保留 `Table.java:118-122` 的索引表/失效表短路，并用 §5-4 用例守住。
2. 高水位与主行不同步：put 成功但 master 第 7 列未写、或 undo 后缓存未失效（`Table.java:301` 的 Java 对应语义），会产生「`next_key` 落后」或「回不去」。
3. ABI 越界：改动既有 `gn_table_put`/`gn_table_delete`/`gn_table_shape` 即违反 `docs/programdb/decision-log-da120-152-slices.md:1717` 与 `ghidra_native_db.h:1719-1720`；以头文件/符号表 diff 作门禁。
4. 整表清空语义未覆盖：Java 会重置（`Table.java:778`,`1588`），G1 若不做重置入口，对拍时该用例必须标为「不在 G1 范围」（见 §3.2 确认点 3）。
5. Java 侧若继续由 `getKey()` 代算并成为唯一实现，将违反 DA172（`docs/programdb/rust-core-boundary-contract.md:57`、`docs/programdb/design/t1-foundation-spec.md:73`）；必须以无 JVM 用例（§5-3）证明引擎自足。

**开关关掉后的行为**：三个 property 未开启时 `NativeTableStorage.isRequested()` 返回 false（`NativeTableStorage.java:474-486`），
`tryOpen()` 在 `:504-509` 即回退，master 表与普通表都走 Java B+ 树；此时 `Table.getKey()` 照旧（`Table.java:862-869`），
新导出属于引擎侧能力、不参与产品开关默认（`docs/programdb/design/t1-foundation-spec.md:74`）。**回退口径只用于对拍，不计完成度**（同文件 `:73`）。

**证据落盘计划**：`docs/programdb/evidence/rust-core/g1/CONTRACT.md`（格式参照 `docs/programdb/evidence/rust-core/uc-c3/CONTRACT.md:1-29`）记录：

- 搬运了什么：master 行第 7 列高水位、引擎 put 抬升点、`gn_key_state`/`gn_table_key_state` 新导出、master 写路径白名单收窄。
- 钉住的不变量：从 0 起、put 抬升、单条删除不回退、重开不丢、master 字段与内存状态一致、undo 后状态可重读；逐条引 §5 用例 ID。
- 取证：RED → GREEN 日志、Java trace 差分、master MaxKey 字段级字节比较、`dbdump --verify` / 无 JVM 脚本输出、头文件与符号表 append-only diff。
- 未覆盖：G2 事务编排、G3 复用顺序、G4 崩溃恢复、G6 事件粒度、性能护栏；整表清空重置（§3.2 确认点 3）。

## 8. 仍不确定的点（如何在实现阶段验证）

1. `TableManager.java` / `KeyList.java` / `Table.nextKey` **未找到**：实现前再以 `grep -R` 复核；若确有等价类，需补进 §2 oracle 表。
2. 高水位候选 A 的 master 写路径收窄方式：需读 `NativeTableStorage.open()`（`:530` 起）确认 native handle 对 master 的 root 变化是否自动回写 DBParms（Java 在 `MasterTable.java:92`、`:122` 显式写）。
3. `next_key` peek vs 预留（§3.2 确认点 1）：以 owner/契约裁决为准；若改预留，§5-1 的「连续读」断言要重写。
4. 整表清空重置是否纳入 G1（§3.2 确认点 3）：以契约 §5 C2 行「回收后可见性」（`docs/programdb/rust-core-boundary-contract.md:176`）的 owner 解释为准。
5. 生产 btree 引擎（非 `cfg(test)` 的 `table.rs` 内存引擎，`native/ghidra-native/src/db/table.rs:1-6`）里 master 行体的读写落点尚未逐行核对：实现前确认 `btree::engine` 的 put 路径与 `ffi_table.rs` 的 `table::*` 分派一致，再决定计数器状态挂在哪一层；本设计只钉「必须落在 master 记录第 7 列」这个可观察结果。

## 9. 落地差异（2026-12-14）

实际实现与 §3 提案的差异，逐条对应上面的章节：

1. **持久化方式落在候选 A 的「引擎侧直接改列」，不是候选 D 的 TableRecord 写路径**（§3.2 候选 A/D）：Rust ABI 里没有
   `DBRecord`/`TableRecord` 对象模型，壳侧也不参与写，所以 `gn_table_bind_master` 交接「master 根 + 本表记录号」后，
   引擎构造一个临时的 master 引擎视图（共享 `bm` 与页镜像 `BlockImages`，`root` 指向 master 根），对 master 记录做
   **同键同长度**的 `put_body_observed_in`，只改第 7 列的 8 字节（`btree/engine.rs` 的 `persist_max_key` /
   `patch_max_key`）。行体长度变化直接报 `bad_link`；重写后根节点若发生变化直接报错（替换同键不会移动 root，
   变了就说明绑定已失效）。
   **已知语义差异**：`put_body_observed_in` 每次都会自己从池里取一个 `OpJournal`，所以 master 列的落盘是**独立事务**，
   与「记录写入」不在同一次 journal/undo 里；Java 的 `maximumKey` 更新与记录写在同一个 DBHandle 锁区间内。
   若 G3 要求「put 失败连 maxKey 一起回滚」，需要把抬升挪进 put 的 cache 闭包（本单元不做）。
2. **导出比草案多两个**：§3.1 只提结构体 `gn_key_state` + `gn_table_key_state`（本文 §3.1）；落地按任务书补了
   `gn_table_alloc_key`（等价 Java `getKey()` 的 peek）与 `gn_table_bind_master`。补 bind 的理由：Rust 引擎不知道
   自己的 master 记录在哪，必须由壳侧把「master 根 + 本表记录号」这两个只读事实交进来；未 bind 的表
   `key_state` 报 `(INT64_MIN, 0)`，put 仍会抬升内存计数但**不落盘**（`note_key_used` 的 `master: None` 分支），
   所以「打开后必须 bind」是壳侧编排责任（G2 面）。三条原型见
   `include/ghidra_native_db.h:1768-1775`。
3. **peek 而不是预留**（§3.2 确认点 1）：`gn_table_alloc_key` 纯查询、不落盘、不产生 journal 条目；
   owner 若要预留语义，需要重写这个导出和 §5-1 的断言。§5-1 用例写的是「循环 3 次读同一值」，落地测试读了 2 次
   （断言点相同：两次都等于 `max_key + 1` 且状态不变）。
4. **整表清空重置没有入口**（§3.2 确认点 3）：Rust ABI 里没有任何 clear/deleteAll 等价导出（核对了
   `ffi_table.rs` 全部导出清单），所以「重置到 `Long.MIN_VALUE` 并落盘」在本单元不可达；不变量保持
   「删除永不回退」这一更严格形态（`db/Table.java:1484-1531`、`:1545-1566`）。设计 §3.2 确认点 3 仍未决，
   留给 G3/G4 的复用顺序。
5. **master 表白名单收窄没做**（§1.2 的 `NativeTableStorage.java:502-530`/`:557-576`）：属壳侧改动，
   Rust 侧只提供事实交接入口；壳侧 predicate 原样运行。
6. **内存引擎也落地了一份**（草案未提）：`db/table.rs` 在 `cfg(test)` 下遮蔽生产引擎，故补了
   `TableData.max_key` 与 `key_state`/`alloc_key`/`bind_master` 三个同签名桩（`bind_master` 报 illegal），
   让 lib 单元测试与 FFI 测试走同一套 `table::*` 分派。副作用：`btree/tests.rs` 四处 `Engine { … }` 字面量
   需要补 `max_key`/`master` 字段。
7. **抬升点放包装器而非 `put_body_observed_in`**：`put_body_observed`（`engine.rs:926-938`）与
   `session_put_body_observed`（`:2987-3000`）在写入成功后 `note_key_used`；内部函数不收，因为 G1 自己的
   master 行体重写直接调 `put_body_observed_in`，放进去会自递归。
8. **§4 的 undo 前提与 §6 的对拍没做**：undo 后 `max_key` 不重读（Java 靠 `Table.tableRecordChanged:292-308` 的
   `invalidateViews`），对拍方案未执行；二者分别在 G3/G4 与本设计 §6 的后续批次里。
9. **§8 问题 1（`TableManager`/`KeyList`/`Table.nextKey`）未额外复核**：实现只按 §2 已知 oracle（`getKey` +
   `putNativeRecord` 抬升点）落地，没有发现第二个分配器，但也没有再跑 `grep -R` 补证。

取证与不变量清单见 `docs/programdb/evidence/rust-core/g1/CONTRACT.md`。
