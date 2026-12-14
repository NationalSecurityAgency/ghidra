# U0 片设计：G1 壳侧尾巴（A13 记录号分配与删除不回收的壳侧解除）

> **片编号**：U0（T1 LS-1 内存片；覆盖 A13 的前两个子语义）　**状态**：设计（只写文档；本次不改代码 / 不改开关默认 / 不改 `.gbf` 布局 / 不排期）
> **依据**：`docs/programdb/design/t1-ls1-memory-spec.md:4`（DA176 已采纳，硬约束）、`:62`（U0 内容）、`:71-73`（单元号与依赖序）、`:75-84`（出口判据）、`:102`（Q3 裁定）、
> `docs/programdb/decision-log-da153-slices.md:25`（A13 裁决原文）、
> `docs/programdb/rust-core-boundary-contract.md:667`（§10.6 A13 接口义务）、`:683`（O 判据映射）、
> `docs/programdb/evidence/rust-core/g1/CONTRACT.md`（G1 已落地证据与未覆盖项）、
> `docs/programdb/design/uc-c2-record-keys.md:3`、`:125`（D1 行已订正，残余＝本片）、
> `docs/programdb/inventory/2026-12-14-ls1-memory.md:23`、`:50`（A13 行与 DA176 注记）。
> **依赖**：G1（键分配器 ABI，已关账）、G2（事务/undo 编排，已关账）、G3（回滚后 key 复用/`max_key_dirty`，已关账）；本片是 G1 的**壳侧尾巴**，不重做上述三片。
> **引用格式**：仓库根相对 `文件:行号`；本次未读到的符号一律写「未找到，需实现阶段确认」，不编造行号。本次只读勘察的结论均为 DA176 之后当前 `master` 工作树的实读结果（HEAD `25aee46023`）。

---

## 1. 范围与不做的边界

### 1.1 A13 三个子语义分别由谁解除

| 子语义 | 归属 | 现状 | 本片动作 |
|---|---|---|---|
| ① 记录号分配（"下一个 key 是谁"） | **G1 已解除**（Rust 拥有） | 引擎持高水位：master 第 7 列（`maxKey`）为持久化真相，`gn_table_alloc_key` 是纯 peek（`native/ghidra-native/src/db/ffi_table.rs:1889-1907`）；壳侧 `Table.getKey()` 仍是唯一给出答案的 Java 实现（`Ghidra/Framework/DB/src/main/java/db/Table.java:862-869`） | 只把壳侧 `getKey()` **接线**到内核 peek；不重写分配语义 |
| ② 删除不回收（删行后不复用 key） | **G1 已解除**（Rust 拥有） | 抬升只在「成功的 put 且 key 更大」时发生，delete 永不回退高水位（`native/ghidra-native/src/db/btree/engine.rs:3087-3097`；`tests/raw_key_ffi.rs:1211-1227` 已钉住） | 不重做；接线后经端到端用例复验可观察行为不变 |
| ③ 回滚后 key 复用 | **G2/G3 已关账** | `max_key_dirty` 在页平面移动/undo 后从 master 行体重读（`engine.rs:437-440`、`:3060-3077`）；G3 证据见 G1 CONTRACT | **不做**，沿用 G2/G3 |
| ④ 本片新增（A13 的收尾） | **U0** | 壳侧 `gn_table_bind_master`/`gn_table_alloc_key` 在 Java 源码中 **0 命中**（实读 `Ghidra/Framework/DB/src` 全量 `*.java` grep：无匹配）；即 native 表打开后从未向引擎交接 master 位置，高水位仍由 Java 持有并写第 7 列 | bind/alloc 接线 + master 第 7 列**双写定序** |

### 1.2 本片必做

1. `NativeTableStorage.Loader` 增加三个新符号的 FFM 绑定（`gn_table_bind_master`、`gn_table_alloc_key`、`gn_table_key_state`），**只追加 MethodHandle 字段**，不改任何既有描述符/导出/结构体。
2. native 表打开后、首次 `getKey()`/put 前，壳侧调用 `gn_table_bind_master(handle, masterRoot, tableNum)`；重开/backend 重置后重新 bind。
3. `Table.getKey()` 在 native 后端下改走内核 peek；Java 侧只翻译返回值与错误，不计算 key。
4. 定义并钉住 master 第 7 列的**双写定序**（§4.3）：内核成功 put 时先原地改写 col7，Java 镜像随后抬升到**同一个** recKey；Java master flush 后再写同值、同长度，幂等。
5. 一条 Java 端到端用例（bind → alloc → 写 → 存盘 → 重开 → 再 bind 读到同一 maxKey，且 master 行体长度不变），复用 G1 既有 FFI 用例，先红后绿。
6. 无 JVM 证据：`dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`。

### 1.3 明确不做

- 不实现/修改 `next_key_after`、`note_key_used`、`persist_max_key`、`refresh_max_key` 等引擎语义（G1/G3 已实现）。
- **不**为 master 表打开 native 写路径：白名单谓词 `NativeTableStorage.isWhitelisted`（`Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java:571-574`）与 `Table.selectNativeStorage` 短路（`:117-122`）**保持原样**；G1 CONTRACT 明确「壳侧 master 表白名单收窄不在 G1，属 G2/G4 面」（`docs/programdb/evidence/rust-core/g1/CONTRACT.md:103-105`），本片不动。master 表继续走 Java B+ 树，内核只通过 bind 读它的第 7 列。
- 不新增/改 `.gbf` 字节布局；ABI 只 append-only（`native/ghidra-native/include/ghidra_native_db.h:1809-1810` 的纪律）；不翻三个开关默认（`NativeTableStorage.java:100`、`:106`、`:65`）。
- 不重做 G2 事务编排、G3 回滚复用、G6 事件（O6 不在本片判据内）；不碰 A18 `rebuild`（DA176 判「产品内显式失败」）与 A19 字段键点查（归 `UC-C2`/G7）。
- 不在 Java 侧实现任何分配/抬升语义；测试树里的 Java 引擎只作 oracle（DA172，`docs/programdb/design/t1-target-spec.md:268`）。

---

## 2. Java oracle 事实（实读源码）

### 2.1 记录号分配与高水位读取

- `Ghidra/Framework/DB/src/main/java/db/Table.java:46`：`private long maximumKey`（Java 内存镜像）。
- `Table.java:85-99` 构造器：`:92-94` 从 `tableRecord.getRootBufferId()/getRecordCount()/getMaxKey()` 装载镜像，`:98` `selectNativeStorage()`。
- `Table.java:853-855` `public long getMaxKey()` → `tableRecord.getMaxKey()`（**public API 当前数据源是 master 行的 Java 镜像**）。
- `Table.java:862-869` `public long getKey()`：`:863` `long maximum = getMaxKey();`，`:864` `maximum == Long.MIN_VALUE ? 0 : maximum + 1`；`:865-867` `TraceSink.event("getKey", …)`。**这是当前唯一的分配实现（壳侧），必须被接线替换，而不是被 Java 重写。**
- `Table.java:292-308` `tableRecordChanged()`：`:306` `maximumKey = tableRecord.getMaxKey()`——undo/redo/refresh 后重读镜像（与 G3 `max_key_dirty` 对应）。
- `Table.java:1316-1334` `putRecord()`：`:1322-1325` native 后端 → `putNativeRecord()`；`:1326-1331` Java 长键/字段键路径。
- `Table.java:1346-1380` `putNativeRecord()`：`:1348` `recKey = record.getKey()`；`:1355/1365` `storage.put(...)`；`:1368-1371` 回写 root；`:1372-1375` **Java 侧抬升** `if (maximumKey < recKey) { maximumKey = recKey; tableRecord.setMaxKey(maximumKey); }`。
- `Table.java:1387-1419` `putLongKeyRecord()`：`:1415-1417` Java 引擎的等价抬升点（oracle 对照）。
- `Table.java:332-334` `getTableNum()` → `tableRecord.getTableNum()`（bind 所需的 table_num）。
- `Table.java:203-208` `nativeProjectionHandle()`、`:223-225` `hasNativeStorageForTest()`、`:163-170` `resetNativeStorage()`（重开/页平面重置后必须重新 bind 的锚点）。

### 2.2 master record 布局与 `maxKey` 列号

- `Ghidra/Framework/DB/src/main/java/db/TableRecord.java:28-36` 列号：NAME=0、VERSION=1、BUFFER_ID=2、KEY_TYPE=3、FIELD_TYPES=4、FIELD_NAMES=5、COLUMN_INDEXED=6、**`MAX_KEY_COLUMN = 7`（`:35`）**、RECORD_COUNT=8。
- `TableRecord.java:39-49` 九列字段类型：`String, Int, Int, Byte, Binary, String, Int, **Long**（`:47`，max primary key ever used）, Int`；`:52-53` 列名含 `"MaxKey"`；`:55` 单例 `schema = new Schema(0, "TableNum", fields, names)`。
- `TableRecord.java:236-246` `getMaxKey()`/`setMaxKey()` 读写第 7 列；`:68-80` 构造器把第 7 列初始化为 `Long.MIN_VALUE`（`:77`）；`:144` `getTableNum()`；`:280-281` `getTableRecordSchema()`。
- `MasterTable.java:50` master 表用**单例** `TableRecord.getTableRecordSchema()` 建表（key=0，`indexed=-1`）；`:58` `new Table(dbh, masterRecord)`；`:84-102` `createTableRecord()`（`:88` `nextTableNum++`、`:89` `table.putRecord(tableRecord.getRecord())`、`:92` 更新 master root 到 DBParms）；`:151-192` `refreshTableRecords()`（`:154-158` 从 DBParms 重读 master root）；`:200-207` `flush()` 把脏 master 行逐条 `table.putRecord(rec)`。
- master root 的壳侧来源：`Ghidra/Framework/DB/src/main/java/db/DBParms.java:36` `MASTER_TABLE_ROOT_BUFFER_ID_PARM = 0`（偏移见 `:48`）；`Ghidra/Framework/DB/src/main/java/db/DBHandle.java:408` `getDBParms()`（包级可见）；`MasterTable.java:52`、`:92`、`:122` 的读写范例；`DBHandle.java:89` 空库初始化为 -1。

### 2.3 `NativeTableStorage` 打开/建表/写入路径

- `NativeTableStorage.java:502-531` `tryOpen(Table, BufferMgr, int, Schema)`：`:504` `isRequested()`（三开关）、`:507` `isWhitelisted(schema)`、`:510` `tryLoad()`、`:514-517` native bmgr handle、`:518-529` 共享源文件回退、`:530` `open(...)`。
- `NativeTableStorage.java:557-576` `isWhitelisted()`：`:571-574` `schema == null || schema == TableRecord.getTableRecordSchema()` → `false`（**master 表被排除在此**）；`:575` 再判 `DBRecordCodec.isSupported(schema)`。
- `NativeTableStorage.java:606-663` `open(...)`：`:617-623` `gn_table_open(...)`（`Field.LONG_TYPE`、version、字段类型数组）、`:629-661` 可选 `gn_session_open` 与 pin limit、`:662` 构造实例。
- `NativeTableStorage.java:588-604` `openWithHandleForTest(...)`：测试专用越开关入口（本片端到端用例可复用，但**产品路径**不得依赖它）。
- `NativeTableStorage.java:1255-1277` `put()`：`:1263`/`:1267` 用 `record.getKey()` 下发 `gn_session_put`/`gn_table_put`，`:1274` `check(...)`。
- `NativeTableStorage.java:1598-1628` `check()` 错误显式映射：`GN_E_ILLEGAL_ARG`→`IllegalArgumentException`（`:1610-1611`）、`GN_E_IO/EOF`→`IOException`（`:1618-1620`）、`GN_E_ILLEGAL_STATE/INTERNAL`→`IllegalStateException`（`:1623-1626`）；`:1630-1636` `message()` 附 `gn_last_error()`；`:1638-1646` `abiFailure()`。
- `NativeTableStorage.java:1804-1839` `Loader` 构造绑定 `gn_last_error`、`gn_table_open`、`gn_table_close`、`gn_table_get/put/delete`、`gn_table_iter_*` 等；**未绑定** `gn_table_bind_master`/`gn_table_alloc_key`/`gn_table_key_state`（本片只在此追加）。

### 2.4 当前壳侧分配点（接线后由内核给 key）

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java:366` `V3_SUB_BLOCK_SCHEMA.createRecord(subBlockTable.getKey())`；`:380` `V3_BLOCK_SCHEMA.createRecord(memBlockTable.getKey())`。
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytesAdapterV0.java:83` `SCHEMA.createRecord(table.getKey())`。
- 这些调用点**不改代码**：接线放在 `Table.getKey()` 内，所有上层自动受益。

### 2.5 白名单排除与"当前壳侧分配点"的结论

- 0 命中核验：`grep -E "gn_table_bind_master|gn_table_alloc_key|gn_table_key_state" Ghidra/Framework/DB/src/**/*.java` 无结果（本片勘察时实读）；C 侧导出只在头文件/Rust 测试里出现。
- master 表**实际**排除点是 `NativeTableStorage.java:572` 的 schema 单例比较；`Table.java:118-122` 的注释虽写 "master table"，但代码只短路失效表与索引 backing 表（`tableRecord == null || getIndexedColumn() >= 0`），master 表不满足该条件——这一"注释与代码不完全对齐"沿用 G1 设计的勘察结论（`docs/programdb/design/g1-record-key-allocator-design.md:39-47`），实现者不要凭注释判断。

---

## 3. Rust 现状（G1 已交付，本片只读调用）

### 3.1 ABI 导出（`native/ghidra-native/include/ghidra_native_db.h`）

- `:1801-1843` G1 段：注释声明 append-only、不改既有导出/结构（`:1809-1810`）；`:1813-1816` peek 语义；`:1817-1818` delete 不回退、无 deleteAll 导出；`:1819-1821` 仅长键；`:1822-1828` 未 bind 行为与 G5 版本值；`:1830-1832` 原地改写、`.gbf` 布局与 journal 不变。
- `:1835-1838` `typedef struct gn_key_state { int64_t max_key; int64_t next_key; }`（max 在前，offset 8 为 next）；`:1840` `gn_table_key_state(gn_handle, gn_key_state*)`；`:1841` `gn_table_alloc_key(gn_handle, int64_t*)`；`:1842-1843` `gn_table_bind_master(gn_handle, int32_t master_root, int64_t table_num)`。
- `:1975`、`:1985` G5 的 `gn_table_schema_version`（只读，本片不调用）。

### 3.2 FFI 层（`native/ghidra-native/src/db/ffi_table.rs`）

- `:1840-1851` `GnKeyState` 文档与 `#[repr(C)]` 结构（`max_key`/`next_key`）。
- `:1859-1879` `gn_table_key_state`：NULL out → illegal；`table::key_state` 结果写入 out。
- `:1889-1907` `gn_table_alloc_key`：纯 peek，连续两次返回同值；注释明确对齐 `Table.java:1372-1375`（只在 put 时抬升）。
- `:1930-1940` `gn_table_bind_master`：`ensure_linked()` 后转 `table::bind_master`；文档 `:1914-1918` 声明 col7 原地同长改写。
- `:1952-1970` `gn_table_schema_version`（本片可选校验用，不改）。

### 3.3 引擎层（`native/ghidra-native/src/db/btree/engine.rs`）

- `:2966-2976` `next_key_after(max_key)`：`i64::MIN → 0`，否则 `wrapping_add(1)`。
- `:2980-2985` `key_state()`：`refresh_max_key` 后返回 `(max_key, next_key)`。
- `:3006-3018` `alloc_key()`：`refresh_max_key` → `next_key_after`；`:3015` `emit(GN_EV_GET_KEY, …)`（G6 事件，壳侧 TraceSink 是另一路，见 §7）。
- `:3023-3025` `table_number()`：未 bind 的事件 table_num=0。
- `:3031-3054` `bind_master(table, master_root, table_num)`：拒负 root（`:3033-3035`）、`read_master_body`（`:3036`）、解码 schema version（`:3043-3046`，G5）、解码 col7（`:3047-3050`）、`engine.master = Some((master_root, table_num))`（`:3051`）。
- `:3060-3077` `refresh_max_key()`：仅 `max_key_dirty` 时重读 master col7；bind 后由页平面失效置脏（`:437-440`）。
- `:3087-3097` `note_key_used()`：put 抬升；`key <= max_key` 直接返回（delete/低 key 不回退）；`Some(master)` 时 `persist_max_key`；persist 失败保留抬升的内存标记并报错（不回退计数）。
- `:3103-3122` `master_engine()`、`:3125-3129` `read_master_body()`（按 table_num 找 master 行）。
- `:3134-3155` `persist_max_key()`：`patch_max_key` 原地改 col7、`:3148` 走普通长键写路径、`:3149-3153` root 若移动则报 internal。
- `:3166-3173` `max_key_offset()`、`:3177-3184` `sized_end()`、`:3190` `decode_schema_version()`、`:3196-3199` `decode_max_key()`、`:3202-3210` `patch_max_key()`（偏移计算细节）。
- `:3226-3238` `session_put_body_observed()` 经 `note_key_used`（本片只经 `gn_table_put`/`gn_session_put` 间接触发）。

### 3.4 内存引擎桩（`native/ghidra-native/src/db/table.rs`）

- `:587-613` `put_body_observed()`：`:607-608` 抬升 `data.max_key`（不回退）；
- `:616-620` `key_state()`、`:624-626` `alloc_key()`（纯读）、`:630-632` `bind_master()` 明确返回 illegal（内存引擎无 master）、`:636-638` `schema_version()`、`:640-646` `next_key_after()`。

### 3.5 既有 G1 FFI 用例（本片直接复用）

- `native/ghidra-native/tests/raw_key_ffi.rs:1005-1274` `key_state_tracks_max_key_and_survives_save_reopen`：
  `:1016` `MASTER_FIELDS=[4,2,2,0,5,4,2,3,2]`、`:1018` `TABLE_NUM=1`、`:1023-1046` `master_body()`、`:1049-1059` `max_key_of()`；
  `:1114-1136` 播种 col7=42；`:1141-1149` 未 bind `(i64::MIN,0)`；`:1152-1158` bind 后 `(42,43)`；`:1162-1177` 两次 alloc 均为 43 且状态不变；`:1185-1209` put 50 抬升到 `(50,51)`、master 行体长度不变且 col7=50；`:1211-1227` 两次 delete 不回退；`:1231-1239` 存盘；`:1243-1272` 新 manager 重开 + rebind 仍 `(50,51)`。
- G1 证据：`docs/programdb/evidence/rust-core/g1/CONTRACT.md:73-104`（FFI 覆盖点与未覆盖项）；先红证据见同文 `:77-88`（未链接时编译失败 + 禁用 `note_key_used` 的行为探针失败）。

---

## 4. 接线设计（只接，不加语义）

### 4.1 Java 侧接在哪些类/方法

| 落点 | 改动性质 | 说明 |
|---|---|---|
| `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java` 的 `Loader`（`:1804` 起） | 追加 3 个 MethodHandle 字段与 `bind(...)` 调用 | 只追加，不改任何既有字段/描述符；FFM 描述符：`bind_master(i64, i32, i64)→i32`、`alloc_key(i64, ADDRESS)→i32`、`key_state(i64, ADDRESS)→i32`（`gn_key_state` 两个 i64，out 为调用方 scratch 段，长度 16） |
| `NativeTableStorage` 实例方法（新增，如 `bindMaster(int masterRoot, long tableNum)`、`allocKey()`、`keyState()`） | 新增薄封装 | 复用 `SCRATCH`（`:402`）与 `check(lib, rc, export)`（`:1598-1628`）；任何非零 rc 一律显式抛异常，禁止静默回退 Java |
| `Ghidra/Framework/DB/src/main/java/db/TableStorage.java`（接口 `:42` 起） | 追加 default 方法 | `default void bindMaster(int root, long tableNum) {}` + `default long allocKey() { throw new UnsupportedOperationException(); }`；Java 后端不实现，native 实现覆写；避免改既有方法签名 |
| `Table.java:85-99` 构造器 / `:117-132` `selectNativeStorage()` / `:150-155` `getNativeStorage()` | 在 native storage 选定成功后调用 `storage.bindMaster(masterRoot, tableNum)` | `masterRoot = db.getDBParms().get(DBParms.MASTER_TABLE_ROOT_BUFFER_ID_PARM)`（包级可见，`DBHandle.java:408`、`DBParms.java:36`）；`tableNum = getTableNum()`（`:332-334`）。masterRoot < 0（空库）按 §4.4 显式报错，不静默跳过。bind 失败按 `:112-115` 的既有纪律抛 `IOException`（表不得半 native 半 Java） |
| `Table.java:163-170` `resetNativeStorage()`、`:182-189` `closeStorage()` | 重置后下一次 `getNativeStorage()` 重新 bind | 重开/undo 页平面移动后引擎会重新加载 col7（G3 `max_key_dirty`，`engine.rs:437-440`）；壳侧重 bind 保证新 handle 有正确 master 绑定 |
| `Table.java:862-869` `getKey()` | 在 native 后端下改走 `storage.allocKey()` | 保留 `:865-867` Trace；Java 后端（开关关闭/测试对拍）仍走原 `:863-864`，不删、不改语义。内核 peek 返回即答案（O2） |
| `Table.java:1346-1380` `putNativeRecord()` | **不改逻辑**，只钉住双写定序（§4.3） | `:1372-1375` 的 Java 镜像抬升必须保留（master flush 需要），但值必须等于本次 `recKey`，不得由 Java 计算新 key |
| `TableRecord` / `MasterTable` | **不改** | 第 7 列的 Java 写仍是 `TableRecord.setMaxKey`（`:244-246`）→ `MasterTable.flush()`（`:200-207`）；本片不改 master record 布局、不改 flush 时机 |

### 4.2 bind / alloc 的调用顺序

1. `Table` 构造 → `selectNativeStorage()` → `NativeTableStorage.tryOpen()` → `open()`：`gn_table_open` 成功（`:617-627`）。
2. **同一 selection 内、在任何 `getKey()`/put 之前**：`storage.bindMaster(masterRoot, tableNum)` → `gn_table_bind_master`。master_root 取自 DBParms[0]，table_num 取自 `Table.getTableNum()`——两者都是壳侧已有事实（`ffi_table.rs:1912-1914` 明确这一点）。
3. `getKey()` → `storage.allocKey()` → `gn_table_alloc_key`（纯 peek，无状态变更，`ffi_table.rs:1881-1887`）。
4. `putRecord(record)` → `storage.put(record)`：引擎在成功写入时经 `note_key_used` 抬升并 `persist_max_key` 原地改写 master col7（§4.3）。
5. `MasterTable.flush()`：Java 镜像抬升后的 master 行回写同值 col7。
6. 存盘/重开 → 新 `Table` 构造 → 重新走 1–2 步 bind → `key_state.max_key` 与存盘前一致。
7. 任一 `resetNativeStorage()` 后：下一次操作重新 bind（步骤 2）。

> **不变式（实现者必须保持）**：bind 永远先于 alloc；未 bind 的表 `key_state` 为 `(i64::MIN, 0)`（`header:1822-1823`、`ffi_table.rs:1857`），任何"未 bind 就分配"都属缺陷，不得靠 Java 镜像掩盖。

### 4.3 master 第 7 列双写定序（本片核心设计决定）

master col7 有**两个写入者**：内核 `persist_max_key`（put 成功时同步写）与 Java 镜像 `TableRecord.setMaxKey` → `MasterTable.flush`（延迟写）。定序如下：

```
T0  bind（内核读 col7 = M，装入 engine.max_key；Java 镜像 maximumKey = M）
T1  getKey → 内核 peek 返回 M+1（不写）        [M = i64::MIN 时返回 0]
T2  put(recKey=M+1)：
      a) 内核 put 数据行成功 → note_key_used(M+1) → persist_max_key 原地改 col7：M+1（同 key、同长度）
      b) 内核返回 PutResult 给壳
      c) Java 镜像抬升：maximumKey = recKey; tableRecord.setMaxKey(recKey)   [Table.java:1372-1375]
T3  MasterTable.flush()：Java 把镜像 col7=M+1 写回 master 行（同值、同长度，幂等）
T4  存盘 / 重开 / rebind：内核从 master 行读回 M+1 → key_state=(M+1, M+2)
```

**规则**：

1. **内核写在前，Java 镜像写在后**（`storage.put()` at `:1365` 先于 `:1372-1375`），保证 Java 镜像抬升时内核 col7 已落盘同值；Java 永远不是 key 的计算者。
2. **同值、同长度**：Java 镜像只写 `recKey`（本次 put 的 key），不写别的数；内核 `persist_max_key` 用 `patch_max_key` 原地改 8 字节（`engine.rs:3143-3148`），master 行体总长度不变（既有 FFI 断言 `raw_key_ffi.rs:1204-1209`）。
3. **只升不降**：两侧都遵守 `key <= max` 不写（`engine.rs:3089-3091`；Java `:1372`）；delete 不回退（G1 已钉）。
4. **失败路径**：若内核 persist 失败，`note_key_used` 保留内存抬升并报错（`engine.rs:3083-3085`），`NativeTableStorage.check()` 抛异常（`java:1598-1628`）；壳侧**不得**吞掉错误或退回 Java 写 col7。若 Java master flush 与内核写之间发生 undo/页平面移动，G3 的 `max_key_dirty` 重读负责收敛（`engine.rs:3060-3077`），本片不改。
5. **禁止**：Java 用 `maximumKey + 1` 自行算 key 后写 master；Java 用旧 body 覆盖内核已抬升的 col7；把内核 persist 的 rc 映射成"警告 + 继续"。

### 4.4 错误如何显式报告（不静默回退）

- 所有三个新导出走 `NativeTableStorage.check(lib, rc, export)`：`GN_E_ILLEGAL_ARG`（未 bind 之外的非法参数、master 行缺第 7 列、字段键表）→ `IllegalArgumentException`；`GN_E_ILLEGAL_STATE`（如 `gn_table_schema_version` 未 bind）→ `IllegalStateException`；`GN_E_IO/EOF` → `IOException`；linkage 失败 → `abiFailure()`（`NativeTableStorage.java:1598-1646`）。
- bind 失败是**打开失败**：`Table.selectNativeStorage()` 沿用 `:112-115` 的既有纪律抛 `IOException`，不允许半 native 半 Java。
- masterRoot < 0（空库/未初始化 DBParms，`DBHandle.java:89`）→ 壳侧显式 `IOException("master root unavailable for native key binding")`，不把 -1 传给内核（`engine.rs:3033-3035` 也会拒）。
- 关闭开关/无 DLL 时 `tryOpen()` 返回 null（`NativeTableStorage.java:504-512`），`getKey()` 走 Java oracle 路径——这是**测试对拍/现网开关关闭**行为，不计入产品能力（DA172；`t1-target-spec.md:268`）。

### 4.5 薄壳门禁自检（实现阶段）

- `git diff -U0` 中不得出现既有 `GN_API` 声明/结构体字段被删改；`native/ghidra-native/include/ghidra_native_db.h` 的新增只能出现在文件尾追加区（G1 先例：`docs/programdb/evidence/rust-core/g1/CONTRACT.md:96-100` 记 `41 0` 行追加）。
- Java 侧新增代码不得出现 `maximum + 1` 形式的分配表达式（除 Java oracle 分支原样保留处）；静态检查：`grep` 新增行里 `getKey()` 的 native 分支必须委托给 `allocKey()`。

---

## 5. 先红后绿用例与 O 判据映射

### 5.1 红（先写，必须失败）

1. **Rust 侧复用 G1 红线**（已完成，作为回归基线）：`native/ghidra-native/tests/raw_key_ffi.rs::key_state_tracks_max_key_and_survives_save_reopen`（`:1005`）——在 G1 落地前因未链接的 `gn_table_alloc_key`/`gn_table_bind_master`/`gn_table_key_state` 导入编译失败；G1 CONTRACT `:77-88` 记录了红证据。
2. **Java 端到端新增（本片主红线）**：新建 `Ghidra/Framework/DB/src/test/java/db/NativeTableKeyWiringTest.java`，测试名 `testBindAllocWriteSaveReopenRebindSameMaxKey`，附断言 `testMasterRowBodyLengthUnchanged`（可同一用例内）：
   - 前置：`@Before`/`@After` 保存/恢复三开关，按 `TableKeyPolicyDifferentialTest.java:63-96` 的既有模式置 `ghidra.db.nativeTable.enabled`、`ghidra.db.nativeBufferMgr.enabled`、`ghidra.db.nativeManaged.enabled` 为 `true`；`Assume.assumeTrue(kernelAvailable())`（同文 `:113-133`）。
   - 流程：`DBHandle` + managed buffer file → 在一个已提交事务里 `db.createTable("U0Keys", SCHEMA)`（模式参照 `TableKeyPolicyDifferentialTest.java:56-57`）→ 打开表，断言 `table.hasNativeStorageForTest()`（`:223-225`）→ 记录 `masterRowLength` → `long k = table.getKey()` → `SCHEMA.createRecord(k)` + `table.putRecord(rec)` → 检查 `table.getMaxKey()==k` → `db.saveAs(...)`/`Session` 存盘 → 关闭 → 新 `DBHandle` 打开同一文件 → `table.getKey()` 应等于 `k+1` → 再读 master 行体长度应等于 `masterRowLength`、col7==k。
   - **红因**：接线前 `gn_table_bind_master` 0 命中，native 表未 bind，`getKey()` 走 Java 镜像；或未存盘 rebind 就丢高水位；或断言"底层 handle 已 bind"失败（可用 `NativeTableStorage` 测试钩子暴露 bind 状态，或用 `key_state` 间接断言）。实现阶段按实际钩子选择，不编造现成 API。
3. **接线静态红**：新增一条断言 Java 源码中 `gn_table_bind_master`/`gn_table_alloc_key` 绑定存在的脚本/单测（当前 0 命中），接线后转绿。

### 5.2 绿（接线完成后）

- `cargo test --offline --test raw_key_ffi`（G1 既有 10 例，含上述 FFI 用例）全绿。
- 新 JUnit 用例全绿：`getKey()` 序列、rebind 后 maxKey、master 行体长度三项断言通过。
- 三个开关关闭时 `TableKeyPolicyDifferentialTest.testKeyPolicyMatchesBetweenEngines`（`:98-106`）仍绿（Java oracle 分支未动）。
- `git diff -U0` 检查 ABI 只追加、默认开关未翻、`.gbf` 布局未改。

### 5.3 O 判据映射（U0 → O1/O2/O4；`t1-ls1-memory-spec.md:78`、`t1-target-spec.md:258-261`）

| O | 判定内容 | 本片证据 |
|---|---|---|
| O1 文件字节 | 同输入/同序列产出的 `.gbf` 逐字节相同 | master col7 同值同长原地改写（`engine.rs:3143-3155`；FFI 断言 `raw_key_ffi.rs:1204-1209`）；Java 镜像写同值（§4.3）；`verify-nojvm-read.ps1` 的 sha256 溯源 + `dbdump --verify` DIGEST |
| O2 API 返回内容与顺序 | `getKey()`/`getMaxKey()` 返回值、记录迭代顺序一致 | 端到端用例断言 rebind 后 `getKey()==k+1`、`getMaxKey()==k`；两次 alloc 同值（G1 FFI `:1162-1177`）；`TableKeyPolicyDifferentialTest` 两引擎对拍 |
| O4 版本与 undo 可见效果 | checkpoint/undo/redo、`isChanged`/`hasUndo` 一致 | G3 `max_key_dirty` 重读（`engine.rs:3060-3077`、`437-440`）＋ Java `tableRecordChanged()`（`Table.java:292-308`）双侧重载；端到端存盘/重开等价于 checkpoint 重开 |

> O3（异常类型与时机）虽非 U0 判据，§4.4 的显式错误映射需保证 bind/alloc 失败抛类明确；O6（事件）不在本片判据内（G6 已关账）。

---

## 6. 无 JVM 证据计划

沿 `t1-ls1-memory-spec.md:80` 与 `docs/programdb/tools/verify-nojvm-read.ps1`：

1. 用上节的 Java 用例（可作 oracle 生成器）产出存盘 `.bf`，并用 `Ghidra/Framework/DB/ghidra_scripts/TableDigest.java:2`、`:60`、`:83` 的 `DIGEST <name> count= keyfnv= bodyfnv=` 格式生成 oracle（至少包含数据表 `U0Keys` 与 master 表）。
2. 执行 `pwsh docs/programdb/tools/verify-nojvm-read.ps1 -Database <saved.bf> -Tables "U0Keys,Master Table" -Evidence docs/programdb/evidence/rust-core/u0/nojvm`：脚本在 `-Oracle` 为空时用 `analyzeHeadless` + `TableDigest.java` 生成 oracle（`:39-80`），用 `dbdump --identity` 打上 sha256/bytes/FNV 溯源戳（`:68-80`），调用 `dbdump <Db> --verify <oracle>`（`:86-98`），校验溯源 sha256 出现在输出中（`:100-105`），落盘 `oracle.txt`/`verify.txt`（`:106-125`），**原样透传 dbdump 退出码**（`:130`）。
3. `dbdump --verify` 的比较在 Rust 侧完成（`native/ghidra-native/src/dbdump.rs:5`、`:17-18`、`:35-37`、`:94`），逐表输出 `VERIFY <name> PASS/FAIL`（`native_reader.rs:999`、`:1002`）；`tests/dbdump_verify.rs` 钉住退出码语义。
4. **col7 专项**：若 `dbdump` 的 DIGEST 覆盖 master 行体全部字节（含第 7 列），O1/O2 由该证据直接成立；若其读者只解到前 7 列（G1 勘察记录 `native_reader.rs:232-242` 的 `TableMeta` 只解列 0-6，需实现阶段确认 DIGEST 走的是 raw body 还是 TableMeta），则 col7 的**无 JVM**证据由 G1 FFI 用例的 Rust-only 重开断言补足（`raw_key_ffi.rs:1243-1272`），并在证据文档注明覆盖边界。不得把"Java 读回同值"冒充无 JVM 证据。
5. 证据落盘 `docs/programdb/evidence/rust-core/u0/CONTRACT.md`（`t1-ls1-memory-spec.md:83`），记录搬运了什么、钉住哪些不变量、哪些未覆盖。**本次只写设计文档，不建该目录/文件。**

---

## 7. 风险 / 停车条件 / 未取证项

### 7.1 风险

- **双写竞争**：Java `MasterTable.flush()` 若用旧 DBRecord body（col7 低于内核已抬升值）回写，会回退高水位 → 缓解：严格 §4.3 规则 1/2，`putNativeRecord` 的镜像抬升必须对所有 native put 生效；端到端用例覆盖"put 后立刻 flush"。
- **未 bind 却分配**：新 handle 未 bind 时 `key_state` 为 `(i64::MIN, 0)`，若 Java 镜像仍给旧值会掩盖缺陷 → 缓解：bind 作为打开的一部分，失败即抛；端到端断言 handle 已 bind。
- **重开/undo 后 stale 绑定**：`resetNativeStorage()`（`Table.java:163-170`）后旧 handle 作废（`nativeProjectionHandle` 文档 `:196-199`），必须重新 bind；G3 `max_key_dirty` 只在 `master.is_some()` 时置脏（`engine.rs:437-440`）。
- **事件双计**：内核 `alloc_key` 发 `GN_EV_GET_KEY`（`engine.rs:3015`），Java `getKey()` 仍发 `TraceSink.event`（`Table.java:865-867`）；两者是不同 sink（G6 事件队列 vs Java trace），但需确认 O6 判据不受影响（本片不判 O6）。
- **多 handle 同 master**：G1 CONTRACT `:123-125` 明确不跨 handle 串行化，以后写者为准；本片不引入锁。
- **master root 移动**：`persist_max_key` 若导致 master root 变化会报 internal（`engine.rs:3149-3153`）；壳侧须显式报错，不得重试掩盖。

### 7.2 停车条件（出现即停，向 owner 报告）

1. 需要修改既有 `GN_API` 导出签名/结构体布局，或翻任何开关默认，或改 `.gbf` → 违反硬约束（`t1-ls1-memory-spec.md:79-82`）。
2. 需要把「master 表白名单排除」纳入本片（缩小 `NativeTableStorage.java:571-574` 谓词）→ 属 G2/G4 面，G1 CONTRACT `:103-105` 明确不在本片。
3. 需要把分配/抬升语义写进 Java（如 Java 自行计算 `maximum+1` 作为产品路径）→ 违反 DA172 薄壳门禁。
4. 双写无法保证「同值同长度」或无法显式报告内核 persist 失败 → 违反 O1 与 §4.4。
5. 回滚后 key 复用语义出现回归 → 挂 G2/G3，本片不修。
6. owner 改判 G1 CONTRACT `:128-130` 的未裁决点（peek vs 预留、deleteAll 重置）→ 需重写设计，不在本片吞掉。

### 7.3 未取证项（本次只读勘察未确认，实现阶段必须核实）

- `dbdump` 的 `DIGEST` 是否覆盖 master 行体第 7 列（§6 第 4 点）；`native_reader.rs:232-242` 的 TableMeta 只读列 0-6 是否也用于 DIGEST——**未读全 `dbdump.rs`/`native_reader.rs` 的 DIGEST 路径**，不编造结论。
- FFM 描述符中 `gn_key_state` out 参数的精确布局（两个 i64、长度 16、按指针传递）需在 `Loader` 实现时以 FFM 约定确认；G1 FFI 用例用 Rust 结构体直传，不等同于 Java FFM 描述符。
- 端到端用例的存盘 API 具体形态（`DBHandle.saveAs` vs `Session.create/open`，参照 `NativeTablePersistenceTest.java:357-388`、`:695-700`）与"取 master 行体长度"的可用测试钩子——本次未逐行读 `Session` 实现，实现阶段确认。
- Java 侧是否需要把 `getMaxKey()`（public API，`:853-855`）也切到内核 `key_state.max_key`：当前设计**不切**，靠双写定序保证 Java 镜像与内核 col7 恒等；若实现阶段发现 native put 可绕过 `putNativeRecord`（如 G7 字段键索引维护直写），需重新评估并报 owner。
- 三开关的组合矩阵（`NativeTableStorage.java:65`、`:100`、`:106`）在端到端用例中的全组合路径未取证；本片只覆盖"全开（native）"与"全关（Java oracle）"两端。

---

## 8. 精确行号引用与事实清单（供实现者直接用）

### 8.1 规格/裁决

| 事实 | 位置 |
|---|---|
| 片规格已采纳、硬约束 | `docs/programdb/design/t1-ls1-memory-spec.md:4`、`:79-84` |
| U0 定义与判据原文 | 同上 `:62`、`:71-73`、`:78`、`:102` |
| DA176 A13 裁决原文 | `docs/programdb/decision-log-da153-slices.md:25` |
| 契约 §10.6 A13 义务 | `docs/programdb/rust-core-boundary-contract.md:667`、`:683` |
| A13 盘点行 / DA176 注记 | `docs/programdb/inventory/2026-12-14-ls1-memory.md:23`、`:50` |
| D1 行订正（残余＝U0） | `docs/programdb/design/uc-c2-record-keys.md:3`、`:125` |
| O 判据定义 | `docs/programdb/design/t1-target-spec.md:258-261` |
| G1 证据与未覆盖项 | `docs/programdb/evidence/rust-core/g1/CONTRACT.md:3`、`:96-130` |
| G1 设计勘察（白名单两道排除） | `docs/programdb/design/g1-record-key-allocator-design.md:39-59` |
| 无 JVM 工具 | `docs/programdb/tools/verify-nojvm-read.ps1:13-21`、`:86-130` |

### 8.2 Java oracle

| 事实 | 位置 |
|---|---|
| `maximumKey` 字段 / `getKey()` / `getMaxKey()` | `Ghidra/Framework/DB/src/main/java/db/Table.java:46`、`:862-869`、`:853-855` |
| 构造装载 / `tableRecordChanged` 重读 | 同上 `:92-94`、`:292-308`（`:306`） |
| `putNativeRecord` 抬升点 / Java 引擎抬升点 | 同上 `:1372-1375`、`:1415-1417` |
| `getTableNum()` / `nativeProjectionHandle()` / `resetNativeStorage()` | 同上 `:332-334`、`:203-208`、`:163-170` |
| master 列号 / 字段类型 / 单例 schema | `Ghidra/Framework/DB/src/main/java/db/TableRecord.java:28-36`（`:35`）、`:39-49`、`:52-55` |
| `setMaxKey` / 初始化 `Long.MIN_VALUE` | 同上 `:236-246`、`:77` |
| master 表构造 / 建表 / flush | `Ghidra/Framework/DB/src/main/java/db/MasterTable.java:50`、`:58`、`:84-102`、`:200-207` |
| master root 参数 | `Ghidra/Framework/DB/src/main/java/db/DBParms.java:36`、`:48`；`DBHandle.java:89`、`:408` |
| `tryOpen` / 白名单排除 / 打开 / 写 / 错误映射 / Loader | `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java:502-531`、`:571-574`、`:606-663`、`:1255-1277`、`:1598-1646`、`:1804-1839` |
| 测试开关模式 / native 可用性 Assume | `Ghidra/Framework/DB/src/test/java/db/TableKeyPolicyDifferentialTest.java:50-52`、`:63-96`、`:98-133` |
| 分配调用点（不改） | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java:366`、`:380`；`FileBytesAdapterV0.java:83` |
| 0 命中核验 | `Ghidra/Framework/DB/src` 全量 `*.java` grep `gn_table_bind_master|gn_table_alloc_key|gn_table_key_state` = 无匹配（本次实读） |

### 8.3 Rust 现状 / 用例

| 事实 | 位置 |
|---|---|
| G1 ABI 段 / 结构体 / 三导出 | `native/ghidra-native/include/ghidra_native_db.h:1801-1843`（`:1835-1838`、`:1840-1843`） |
| `GnKeyState` / 三个 FFI 导出 | `native/ghidra-native/src/db/ffi_table.rs:1840-1851`、`:1859-1879`、`:1889-1907`、`:1930-1940` |
| `next_key_after` / `key_state` / `alloc_key` | `native/ghidra-native/src/db/btree/engine.rs:2966-2976`、`:2980-2985`、`:3006-3018` |
| `bind_master` / `refresh_max_key` / `note_key_used` | 同上 `:3031-3054`、`:3060-3077`、`:3087-3097` |
| `persist_max_key` / col7 偏移工具 | 同上 `:3134-3155`、`:3166-3210` |
| `max_key_dirty` 置脏（页平面移动） | 同上 `:437-440` |
| 内存引擎桩 | `native/ghidra-native/src/db/table.rs:587-646` |
| G1 FFI 端到端用例 | `native/ghidra-native/tests/raw_key_ffi.rs:1005-1274`（关键断言 `:1152-1158`、`:1185-1209`、`:1211-1227`、`:1243-1272`） |
| `dbdump --verify` 与无 JVM 脚本 | `native/ghidra-native/src/dbdump.rs:5`、`:17-18`、`:35-37`、`:94`；`docs/programdb/tools/verify-nojvm-read.ps1:86-130` |
| oracle 格式 | `Ghidra/Framework/DB/ghidra_scripts/TableDigest.java:2`、`:60`、`:83` |

---

> **实现者提醒**：本文只做设计与取证规划，未创建任何源代码/测试/头文件和开关改动。端到端用例与证据目录（如 `docs/programdb/evidence/rust-core/u0/CONTRACT.md`）属实现阶段产物，按 `t1-ls1-memory-spec.md:83` 另片落盘。
