# `LS-4` M1：只读字节键内核（field-key BTree 读取）计划

状态：**待执行**（2026-12-09 用户裁定「先写计划，再动手」）。分支 `l2/mem`。
上游：`rust-core-boundary-contract.md` §10.1（内核 4 条禁令 / 缓存失效信号）、`design/l2-slice-mem.md`、
`design/l2-slice-mem-design.md`、`decision-log.md` DA82/DA87–DA90。

## 1. 目标与非目标

**目标**：让 native 内核**只读**地遍历 Ghidra 的另外三个 BTree 节点族（定宽键、变长键、IndexField 键），
从而让 `dbdump` 能像读 long-key 表一样读**索引 backing table**（`Symbols` 的 8 个索引、`Comment History`
的 1 个索引等）。判据：npp 基线库 100 张表（其中 51 张当前 `reader=unsupported`）逐表与 Java oracle
**digest 相等**，`reader=unsupported` 计数归零。

**非目标**（写清楚，防范围漂移）：

- 不做字节键的**写**路径（创建/更新/删除/分裂/合并）。非 long 键的 `gn_table_put/delete` 继续返回
  `illegal("only long keys are supported")`。
- 不做**按键查找/范围扫描**（`get`/`has`/`iter_open(min,max)`/`first/last_key_in_range`/`iter_open_anchored`）。
  本片只做**全表升序遍历**；比较语义（`StringField.compareTo` 的字符序 vs 字节序）留到需要 seek 时再定。
- 不把索引 backing table 交给 native storage（Java 侧 `Table.java:117-119` 本就排除）。
- 不下沉 Java 迭代器（`RecordIterator` / `FieldKeyRecordIterator`）。
- 不改 `.gbf` 布局，不改 ABI 版本号（追加导出，先例：`gn_table_get_shape`）。

## 2. 事实基线（Java 侧权威，实施时不得凭记忆改写）

节点类型字节 = 每个 BTree buffer 的第 0 字节（`db/NodeMgr.java:54-57`）。键字节 → 节点族
（`db/Schema.java:358-376`、`db/Table.java:314-335`、`db/NodeMgr.java:251-342`）：

| KEY_TYPE 字节 | 含义 | 键宽 | 节点族 |
|---|---|---|---|
| `3` | LongField | 8 | 0 内部 / 1 叶 VarRec / 2 叶 FixedRec（**既有路径**） |
| `0` | ByteField | 1 | 5 / 6 / 7 |
| `0x33` | IndexField(Long,Long) | 16 | 5 / 6 / 7 |
| `0x36` | IndexField(Boolean,Long) | 9 | 5 / 6 / 7 |
| `4` | StringField | 变长 | 3 内部 / 4 叶 |
| `0x34` | IndexField(String,Long) | 变长（索引值被截到 64B） | 3 / 4 |

键类型编码 `((pkType << 4) | indexedType)`（`db/IndexField.java:270-280`；`Field.java:123-138`
`FIELD_TYPE_MASK=0x0F`、`INDEX_FIELD_TYPE_SHIFT=4`，高半 `0xf` 保留、`8`=LegacyIndexField）。
索引键字节 = 索引列字节 `||` 主键字节（`IndexField.java:193-201`，PK 必为定宽）。

**族判定以根节点第 0 字节为准**，不只看 schema：Java 对旧库有「根 buffer 是 VarKey 节点就强制走
VarKey 族」的兼容逻辑（`db/TableRecord.java:190-204`）。键宽对定宽族由 KEY_TYPE 算出（节点不存键宽，
`db/FixedKeyNode.java:23-59`）；变长族由 `keyType.readLength(buf, keyOff)` 算出。

节点字节布局（全部 big-endian，偏移相对 buffer 起点）：

- **FixedKey（族 5/6/7）** 头 5B：`[0]=type | [1..5)=keyCount`。
  - 5 内部：条目从 5 起，每条 `keySize+4`：`[Key(keySize)][ChildId(4)]`。
  - 6 叶：头 13B（`prevId@5`、`nextId@9`）；条目从 13 起，每条 `keySize+5`：
    `[Key(keySize)][RecOff(4)][Ind(1)]`；记录体在节点尾端连续存放，
    `index 0` 的体一直到 buffer 末尾，其余 `len(i) = RecOff(i-1) - RecOff(i)`
    （`db/FixedKeyVarRecNode.java:137-153`）。
  - 7 叶：头 13B；条目从 13 起，每条 `keySize+recLen`：`[Key(keySize)][Record(recLen)]`，
    `recLen = schema.getFixedLength()`（零列索引表 `recLen = 0`，此时条目就只有键）。
- **VarKey（族 3/4）** 头 6B：`[0]=type | [1]=keyType | [2..6)=keyCount`。
  - 3 内部：条目从 6 起，每条 8B：`[KeyOff(4)][ChildId(4)]`；键字节从尾端向下生长
    （`db/VarKeyInteriorNode.java:30-42/271-274`）。
  - 4 叶：头 14B（`prevId@6`、`nextId@10`）；条目从 14 起，每条 5B：`[KeyOff(4)][Ind(1)]`；
    键在其 `KeyOff` 处，长度 = `keyType.readLength`；**记录体紧接键之后**：
    `recOff(i) = KeyOff(i) + keyLen(i)`，`len(i) = recOff(i-1) - recOff(i)`（`index 0` 到 buffer 末尾）
    （`db/VarKeyRecordNode.java:44-52/466-477`）。
- 变长键字段编码：`String` = `4B BE 长度(-1=null)` + bytes（`db/StringField.java:103-137`）。
- `Ind != 0`：记录不在节点内，`RecOff` 处是 4 字节 chained buffer id；体由 `ChainedBuffer` 组装
  （`db/VarKeyRecordNode.java:576-589`；Rust 侧已有同语义 `src/db/btree/cursor.rs:673-690`）。
- 索引 backing table 的记录体是**零列**（`db/FieldIndexTable.java:29-31/67-73`），所以一行信息全在键里；
  节点 6 的体长因此为 0（除 sparse 无）。
- master 表里索引表与主表**同名**，靠 `TableRecord.getIndexedColumn()` 区分（`-1`=主表，`>=0`=被索引列号，
  `db/TableRecord.java:264-274`）。

## 3. 命名与格式决定

1. **表标签**：主表 `name`；索引 backing table `name#<col>`（`col` = COLUMN_INDEXED）。`dbdump --list`
   与 oracle、`--verify` 三处必须用同一标签，否则 `compare_digest` 对不上号。
2. **原始键页格式**：`[keyLen:u32be][key][bodyLen:i32be][body]`（逐条），与既有 long-key 页
   `[key:i64be][bodyLen:i32be][body]` 并列，不复用。
3. **ABI 只追加**：新导出追加在头文件 extern 块末尾；`tools/check-header-exports.ps1` 的
   `declarations == exports` 必须保持 PASS（171 → 173）。
4. **键读取以字节为真**：内核与 reader 都把键当不透明字节串，本片不解码键内容（不解 `IndexField` 结构）。

## 4. 任务

每步先红后绿；每个任务一个小 commit，message 见各任务末行。

### Task 1：键类型解码（`src/db/btree/fieldkey.rs`）

**文件**：Create `native/ghidra-native/src/db/btree/fieldkey.rs`；Modify `native/ghidra-native/src/db/btree/mod.rs`（挂模块）。

**接口（后续任务依赖）**：

```rust
pub(crate) enum KeyShape {
    Fixed(usize),                    // 定宽键字节数（0/1/2/3/6/7 族与 0x33/0x36）
    Var { pk_len: Option<usize> },   // 变长键；pk_len = Some(8) 表示 IndexField(String,Long)
}
pub(crate) fn key_shape(key_type: u8) -> Result<KeyShape, i32>;   // 非法 → illegal("unsupported key type")
pub(crate) fn node_family(node_type: u8) -> Result<NodeFamily, i32>; // Interior/LeafVarRec/LeafFixedRec 或 illegal
pub(crate) fn var_key_len(pk_len: Option<usize>, bytes: &[u8], off: usize) -> Result<usize, i32>;
```

- 步骤 1：写测试 `fieldkey::tests`：
  `key_shape(0x33)==Fixed(16)`、`0x36==Fixed(9)`、`0==Fixed(1)`、`3==Fixed(8)`、
  `4==Var{pk_len:None}`、`0x34==Var{pk_len:Some(8)}`；`5`(=BINARY_OBJ)、`0x3f`（保留 0xf 高半）、`0x08`
  返回 Err。`var_key_len(None, [0,0,0,3,b'a',b'b',b'c',0], 0)==7`、`(None, [0xff,0xff,0xff,0xff], 0)==0`、
  `(Some(8), [0,0,0,2,1,2, 9,9,9,9,9,9,9,9], 0)==10`。
- 步骤 2：`cargo test --offline fieldkey` 变红（模块不存在）。
- 步骤 3：实现（表驱动 match，错误走 `crate::db::btree::internal(...)` 同一套错误码）。
- 步骤 4：`cargo test --offline fieldkey` 绿。
- 步骤 5：commit `LS-4 M1: 键类型解码与节点族映射`。

### Task 2：节点只读访问器（`src/db/btree/fieldnode.rs`）

**文件**：Create `native/ghidra-native/src/db/btree/fieldnode.rs`；Modify `mod.rs`。

**接口**：

```rust
pub(crate) struct FieldLeaf<'a> { /* bytes, shape, node_type */ }
impl<'a> FieldLeaf<'a> {
    pub(crate) fn new(bytes: &'a [u8], shape: KeyShape) -> Result<Self, i32>;
    pub(crate) fn key_count(&self) -> usize;
    pub(crate) fn key(&self, index: usize) -> Result<&'a [u8], i32>;
    pub(crate) fn record(&self, index: usize) -> Result<RecordSlot, i32>; // Inline{off,len} | Indirect{chain}
    pub(crate) fn previous_leaf(&self) -> Option<i32>;
    pub(crate) fn next_leaf(&self) -> Option<i32>;
}
pub(crate) struct FieldInterior<'a> { /* bytes */ }
impl<'a> FieldInterior<'a> {
    pub(crate) fn new(bytes: &'a [u8], shape: KeyShape) -> Result<Self, i32>;
    pub(crate) fn child(&self, index: usize) -> Result<i32, i32>;   // 0 <= index < key_count
}
pub(crate) enum RecordSlot { Inline { offset: usize, length: usize }, Indirect { chain: i32 } }
```

- 步骤 1：测试用手工 buffer（`vec![0u8; 256]` + 定长写入）覆盖：
  (a) 定宽叶 6 三条键 `[0..16)/[16..32)/[32..48)`，体分别在尾端 → `record(0)` 到末尾、`record(1)` 长度差；
  (b) 定宽叶 7 `recLen=0`（零列索引表）→ `key(i)` 正确、`record(i)==Inline{len:0}`；
  (c) 变长叶 4：两条 `String` 键 + 空体，`record(i).offset == KeyOff + keyLen`；
  (d) `Ind=1` → `record(i)==Indirect{chain}`；
  (e) 内部 3/5：`child(0)` 正确；`key_count()==0` 的叶返回空。
- 步骤 2：`cargo test --offline fieldnode` 红。
- 步骤 3：实现（偏移算术集中在本文件，越界一律 `Err` 不 panic）。
- 步骤 4：绿。步骤 5：commit `LS-4 M1: field-key 节点只读访问器`。

### Task 3：全表升序迭代器（`src/db/btree/field_iter.rs`）

**文件**：Create `native/ghidra-native/src/db/btree/field_iter.rs`；Modify `mod.rs`。

**接口**：

```rust
pub(crate) struct FieldIter { /* bm: Arc<Mutex<Bm>>, root, shape, leaf: Option<(i32, Vec<u8>)>, index */ }
impl FieldIter {
    pub(crate) fn open(bm: Arc<Mutex<Bm>>, root: i32, shape: KeyShape) -> Result<Self, i32>;
    pub(crate) fn next(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>, i32>; // (key, body)
}
```

- 步骤 1：测试覆盖：
  (a) 单叶 3 键按升序返回，体逐字节相符；
  (b) 两叶用 `nextId` 串起来 + 一个内部节点（`child(0)` 指向左叶）→ 5 键全序返回；
  (c) `Indirect` 体：用 `ChainedBuffer::create` 造 >64 字节内容，把其 id 塞进记录槽 → `next()` 组出完整体；
  (d) 空表（`key_count()==0` 叶）→ 立刻 `None`；
  (e) 节点类型与 `shape` 不匹配（例如定宽表根是 3）→ 在 `open` 时按根字节改判族，不报错。
- 步骤 2：`cargo test --offline field_iter` 红。
- 步骤 3：实现：`open` 读根 buffer → 若内部则一路 `child(0)` 到叶（同时用根字节定族）→ 叶内按索引升序；
  叶尽则读 `nextId`。体：`Inline` 切片拷贝，`Indirect` 用 `ChainedBuffer::open(bm, id).get(0, len)`。
- 步骤 4：绿。步骤 5：commit `LS-4 M1: field-key 全表升序迭代器`。

### Task 4：FFI 追加原始键遍历（`engine.rs` / `ffi_table.rs` / 头文件）

**状态：✔ 已实施（2026-12-09）**，偏差见本节末「实施记录」。

**文件**：Modify `native/ghidra-native/src/db/btree/engine.rs`、`src/db/ffi_table.rs`、
`include/ghidra_native_db.h`、`docs/programdb/tools/check-header-exports.ps1`（若需白名单）。

**接口（追加，不改既有签名）**：

```c
GN_API int32_t gn_table_raw_iter_open(gn_handle table, gn_handle *out_cursor);
GN_API int32_t gn_table_raw_iter_next_page(gn_handle cursor, uint8_t direction,
                                          void *out_page, int32_t page_cap,
                                          int32_t *out_entries, int32_t *out_bytes);
/* direction: 0 = 升序（本片唯一支持）；页 = 逐条 [keyLen:u32be][key][bodyLen:i32be][body] */
```

- 步骤 1：Rust 单测：
  (a) 定宽 16B 键表（用既有 `Fixture` 的 bmgr 手工写一张 field-key 树）→ 页解码后键/体正确；
  (b) `key_type=4` 的表 `gn_table_open` **成功**，但 `gn_table_put` 返回 `illegal("only long keys are supported")`
  （改写 `ffi_table.rs:2477` 现有断言）；
  (c) `direction != 0` 返回 `illegal`；空表返回 `out_entries=0`、`rc=0`（不是 EOF 错误）；
  (d) 非 long 表上 `gn_table_get` / `gn_table_get_statistics` / `gn_table_iter_open` 均返回 `illegal`。
- 步骤 2：红。步骤 3：实现：
  - `Engine` 增 `pub key_type: u8`，`open_table(..., key_type: u8, ...)` 透传（调用点：`ffi_table.rs` 与测试 fixture）；
  - `parse_schema` 不再因 `key_type != 3` 报错，改为白名单 `{0,1,2,3,4,6,7,0x33,0x34,0x36}`，其余仍 `illegal`；
  - 写路径（`put/put_observed/delete/delete_observed`）在 `engine.key_type != 3` 时返回
    `illegal("only long keys are supported")`；
  - **long-key 专用入口在非 long 表上一律 `illegal`**，不许静默走错解析：`gn_table_get/has`、
    `gn_table_iter_open`（i64 界）、`gn_table_get_statistics`、`gn_table_get_shape`、`gn_table_read_at`、
    `first/last_key_in_range`、`iter_open_anchored`；
  - `engine::open_table` 的 `validate_root` 仅在 `key_type == 3` 时按 long-key 布局校验；其他键类型跳过，
    交给迭代器按根节点字节逐节点判定（否则 field-key 根节点 3/4/5/6/7 会被误判为「invalid leaf root」）；
  - 游标表沿用既有 `CursorState` 注册机制（新增 `RawCursor` 槽，关闭走 `gn_table_iter_close`）。
- 步骤 4：`cargo test --offline` 全绿 + `powershell -File docs/programdb/tools/check-header-exports.ps1`
  输出 `declarations=173 exports=173 RESULT PASS`。
- 步骤 5：commit `LS-4 M1: FFI 追加原始键全表遍历（ABI append-only）`。

**实施记录（与上文字面不同之处，均为落地时验证过的选择）**：

- 页是两阶段的：容量装不下**一条**时什么也不写，`*out_bytes` 报该条字节数并返回
  `GN_E_BUFFER_TOO_SMALL`，条目留在 `pending` 里等重试。原先写的「超大条单独返回」会让调用方按
  `page_cap` 分配的缓冲区被写越界（实测可复现堆损坏），故改成与 `gn_table_iter_next_page` 一致的两阶段。
- 拒绝点是统一的 `ensure_long_keys(&engine)?`（`engine.key_type != 3` → `GN_E_ILLEGAL_ARG`），
  挂在 `with_engine_mut` 上，因此 get/put/has/delete/statistics/shape/read_at/iter/边界键全部覆盖，
  不需要逐个入口写判断。
- 外来根的校验不走 `cache.get`：`Node::parse` 只认节点类型 0–2，field-key 根（3–7）会被报成
  「unsupported or corrupt node type」。改为 `validate_foreign_root(&image)` 只看首字节是否属于
  `fieldkey::node_family`。
- 测试是**集成测试** `native/ghidra-native/tests/raw_key_ffi.rs`：`cfg(test)` 构建下 `table::` 解析到内存假引擎，
  测不到外来键表；集成测试构建里 `table::` 才是 btree engine。节点镜像用
  `gn_bmgr_create_buffer_view` → 直接写 → `gn_bmgr_unpin_buffer(..., dirty=1)` 灌入
  （`gn_bmgr_create_buffer` + `release_buffer(dirty=1)` 实测读回全 0）。
- 定宽叶的 `RecOff` 必须**降序**且以**缓冲区字节长度**为基准（记录从节点尾部长起），写成升序或按镜像长度算
  都会触发 `record offsets are not descending` / 体长错位。

### Task 5：reader 放开索引表（`native_reader.rs` / `dbdump.rs`）

**状态：✔ 已实施（2026-12-09）**，偏差见本节末「实施记录」。

**文件**：Modify `native/ghidra-native/src/db/native_reader.rs`、`src/dbdump.rs`、`tests/oracle_verify.rs`。

**接口**：

```rust
impl TableMeta {
    pub fn label(&self) -> String;                 // name 或 name#indexed_column
    pub fn reader_can_open(&self) -> bool;         // 白名单键类型 + 列类型 <= 7 + sparse 规则不变
}
impl Database {
    pub fn rows_raw(&self, meta: &TableMeta) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String>;
    pub fn digest(&self, meta: &TableMeta) -> Result<TableDigest, String>; // key_type != 3 时走 rows_raw
}
```

- 步骤 1：测试：
  (a) 原始键页解析（`[keyLen][key][bodyLen][body]` 两条，含空体）；
  (b) `parse_oracle_digest` 接受标签 `Symbols#0`；
  (c) `key_type=0x33` 的 `TableMeta` 现在 `reader_can_open()==true`。
- 步骤 2：红。步骤 3：实现：
  - `TableMeta` 增 `indexed_column: i32`（master 列 6，`MASTER_FIELDS[6] == 2` 已是 Int），`label()` 见 §3.1；
  - `master()` 按标签去重（同主表名 + 不同列号并存）；
  - `rows()` 保持 long-key 兼容；`rows_raw()` 用 `gn_table_raw_iter_open/next_page`；
  - `digest()`：`key_type == 3` 走原 `fnv1a(key.to_be_bytes())`；否则 `fnv1a(key_bytes)`（与 Task 6 的
    Java oracle 定义一致：对 `getBinaryData()` 的原始字节做 FNV-1a 64）；
  - `dbdump --list` 打印 `label  key=<hex>  reader=ok|unsupported`；`--digest`/`--verify` 对两种键都工作。
- 步骤 4：`cargo test --offline` 全绿；`cargo run --bin dbdump -- <db> --list` 中 `reader=unsupported` 计数
  从 51 降到 0（若某表仍 unsupported，记下原因，不允许悄悄跳过）。
- 步骤 5：commit `LS-4 M1: reader 支持索引 backing table（原始键页）`。

**实施记录（跑真库才发现的两处，均已修）**：

- `reader_can_open()` 改为 `fieldkey::key_shape(key_type).is_ok() && 列类型<=7 && sparse<128`，
  即「内核能摊开这个键族」。npp 基线库实测：100 表 **unsupported 0**（原 51），16 张索引表以
  `name#col` 标签出现，长表与索引表行数对齐（`Symbols` 11484 = `Symbols#0/#1/#2` 11484）。
- `FieldIter::read_node` 只 `get_buffer` 不 `release_buffer` → 几十个叶子后 bmgr 报
  `-101 Out of cache buffer space`（`bmgr.rs:1775` 的 `locked`/`lock_count` 是 pin 计数）。改成读完立刻
  `release_buffer(id, &image, false, false)`（只读，不脏）。
- 空表根是 `-1` 而不是缓冲区 id：原样传给 `get_buffer(-1)` 会报 `Buffer index out of range`
  （npp 里 14 张空索引表全中）。`FieldIter::open` 现在 `root < 0` 直接返回空迭代器，一个缓冲区都不碰。
- `--list` 对原始键表也报行数；`--all` 仍只列 long 键表（行文本只对 long 键有定义）；`--raw` 对原始键表
  把键打成十六进制。`--digest`/`--verify` 对两种键都工作，原始键表的 `bodyfnv` 等于 FNV 初值
  （索引表零列、体为空）。
- 空表不能作为证据：`compare_digest` 拒绝 `count=0` 的 oracle 行（既有规则），`Properties` 这类空表
  只能证明「能打开」，不能证明「读得对」。

### Task 6：Java oracle + 证据

**状态：✔ 已实施（2026-12-09）**，偏差见本节末「实施记录」。

**文件**：Create `Ghidra/Framework/DB/ghidra_scripts/TableRawDigest.java`、
`docs/programdb/tools/verify-rawkey-read.ps1`；Modify `docs/programdb/tools/verify-nojvm-read.ps1`（可复用其参数风格）。

- 步骤 1：脚本行为（与 `TableDigest.java` 输出格式一致，便于同一套解析）：
  - 参数 = 主表名列表；空则处理所有带索引的表；
  - 反射拿 `dbh.getMasterTable()`、`getTableRecords()`，筛 `getIndexedColumn() >= 0` 且名字命中参数；
  - 反射 `Table(DBHandle, TableRecord)` 构造 backing table（`setAccessible(true)`），
    `table.iterator()` 遍历，键字节 = `rec.getKeyField().getBinaryData()`，
    体 = 逐列 `rec.getBinaryData(i)`（零列 → 空）；
  - 每表输出一行：`DIGEST <name>#<col> count=<n> keyfnv=<hex16> bodyfnv=<hex16>`；
  - 反射失败时打印 `SKIP <label> reason=<...>` 并 exit 非零（不许静默降级）。
- 步骤 2：`verify-rawkey-read.ps1`：`analyzeHeadless ... -postScript TableRawDigest.java "<names>"` →
  抽 `^DIGEST ` 写 oracle → `dbdump <db> --verify <oracle>` → 把输出与 `RESULT: PASS/FAIL` 落到
  `docs/programdb/evidence/ls4-m1-rawkey/<corpus>-n<i>/summary.txt`。
- 步骤 3：跑 npp 基线库（`build/l2-baseline/baseline-java/project/p.rep/idata/00/~00000000.db/db.1.gbf`，
  100 表 / 51 张索引键表）。判据：`--list` 全部 `reader=ok`，`--verify` 输出 `RESULT: PASS`，逐表行数一致。
- 步骤 4：证据目录补 `report.md`（表清单、每表行数、digest、失败项与原因）。
- 步骤 5：commit `LS-4 M1: 索引表只读等价证据（npp 100 表）`。

**实施记录（2026-12-09）**

- 索引 backing table 实为 **46 张**（本节步骤 3 写的 51 张是早期误计：把 100 张表的
  `#<col>` 行与主表数混算）。`dbdump --list` 对 100 张表全部 `reader=ok`。
- Java 口径试了三种，只有最后一种对：
  - `Table.indexKeyIterator()` → `IndexTable.keyIterator()`：返回**主键**（实测 8 字节），错；
  - `IndexTable.indexIterator()`（反射）：返回**索引列值**，不是复合键，错；
  - `Table.indexIterator(column)`：按索引序返回记录，用
    `rec.getFieldValue(column).getBinaryData()` 接 `rec.getKeyField().getBinaryData()`
    才得到 `db.IndexField` 的 16 字节键 —— 采用这个。
- 此前一版把「变长键（`0x34`）页上键带长度前缀、自尾向头生长」当成内核 bug 的假设**不成立**：
  换到正确 Java 口径后，7 张 `0x34` 表（Bookmarks0#0/#1、Categories#1、Enumeration Data Types#2/#5、
  Symbols#9/#10 等）逐字节一致；内核 `FieldIter` 的页布局解析本来就是对的。
- 证据：`docs/programdb/evidence/ls4-m1/20261209-rawkey-oracle/npp-java-oracle/`
  （`verify.txt`、`rawkey-oracle.txt`、`report.md`）。release `dbdump` 复现：
  34 张非空索引表全 PASS，**90,007 个索引键逐字节一致**。
- 工具：`TableRawDigest.java` 放在 19.1 树的 `Ghidra/Framework/DB/ghidra_scripts/`，
  经 `-scriptPath` 交给基线 12.0.4 的 `analyzeHeadless`（脚本只用两侧都有的 DB API）。
  `verify-rawkey-read.ps1` 默认 `Root` 取脚本上一级、支持 `-Evidence`/`-KeepNative`/`-NoJava`，
  并做库 SHA256 前后核对。
- 库保护：Java 侧 `-readOnly`，脚本前后 SHA256 不一致即报错。此前一次 Java 保存把
  `db.1.gbf` 顶替成 `db.2/db.3.gbf`，已从 `db.3.gbf` 复原，本片全部证据都在复原后的库上跑。
- 未做：`shell32.dll` 语料对拍（本机尚无按 L2 pair 重生成的 shell32 基线库），已写进
  `report.md` 的「未覆盖」，也在本轮结论里如实标注。

### Task 7：文档与台账

**状态：✔ 已实施（2026-12-09）**，两处偏差见本节末「实施记录」。

**文件**：Modify `docs/programdb/rust-core-boundary-contract.md`（§10.1 追加条目）、
`docs/programdb/decision-log.md`（新增 DA：LS-4 M1 只读字节键的范围裁定与契约登记）、
`docs/programdb/design/l2-slice-memory-design.md`（新增 §12「索引 backing table 只读」）、
`docs/programdb/STAGE-INDEX.md`（本计划与本片状态行）、`docs/programdb/impl/`（如已有分片实现记录）。

- 步骤 1：契约 §10.1 追加第 6 条：「内核新增只读字节键遍历 `gn_table_raw_iter_*`；键语义为不透明字节串；
  非 long 键的写路径仍不支持」。
- 步骤 2：DA 记录三件事：范围（只读遍历，不做 seek/写）、族判定以根节点字节为准的理由、
  表标签 `name#col` 的约定（否则证据无法对齐）。
- 步骤 3：`STAGE-INDEX` 状态行 + 计划链接。
- 步骤 4：`git status` 干净，`cargo test --offline` 全绿，门禁 PASS；commit
  `LS-4 M1: 契约与设计台账（只读字节键）`。

**实施记录（2026-12-09）**

- **DA 号从计划的 DA91 改成 DA99**：DA89–DA93 已被 `l2/code` 分支占用、DA95–DA98 已在 master，
  本分支若按计划写 DA91 会撞号。记录见 `decision-log.md` 「DA99」。
- **设计文件名纠正**：计划写的 `design/l2-slice-mem-design.md` 不存在，实际是
  `design/l2-slice-memory-design.md`，新小节落在其 §12。
- 契约：§10.1 第 5 条补「落地」段（46 张全开、34 张对拍 PASS），新增第 6 条（只读字节键遍历的
  ABI 形状、两阶段分页、long-key 入口统一拒绝、写路径仍留 Java）。
- `STAGE-INDEX`：只在 `LS-4` 状态备注块后追加分支注释（按本分支规矩不改状态单元格、不发号）。
- 验收复核（2026-12-09 23:24–23:27）：`check-header-exports.ps1` → `declarations=173 exports=173
  RESULT PASS`；`cargo test --offline` 全绿（Rust 代码自 `72068f4340` 起未再改动）；
  npp 基线库 `dbdump --list` 100 表 `reader=ok`、`--verify` `RESULT: PASS`。

### Task 8：oracle 与数据库文件的绑定（证据卫生，2026-12-10）

**状态：✔ 已实施（2026-12-10）**

**问题**：摘要只在**同一个库文件**内可比。同一语料重导一次就是另一个文件；键里带墙钟值的表会跟着变
（本项目实测 `Composite Data Types#8`、`Enumeration Data Types#5`）。把新库拿去核旧 oracle 会得到
两行 `FAIL`，看上去像读者缺陷 —— 2026-12-09 那一轮真的踩了，还为此怀疑过「变长键页布局」多花一轮排查。
人工记住「要用同一个库」不算工程手段，所以把它变成工具行为。

**修法（三层，缺一层就会漏）**：

1. `dbdump <db> --identity` 打印 `IDENTITY basename=<name> bytes=<n> fnv=<hex16>`。`fnv` 是全文件
   FNV-1a 64（顺序读一遍）；只比长度不够 —— 同语料重导后长度不变，内容变了。
2. `verify-rawkey-read.ps1` / `verify-nojvm-read.ps1` 把这一行改写成 oracle 首行
   `# db basename=… bytes=… fnv=… sha256=… produced=… by=…`（`sha256` 由脚本自己算，同时写进 `verify.txt`）。
3. `dbdump --verify` 先读这个头（`parse_oracle_provenance`），**在比对任何摘要之前**核对 `bytes` + `fnv`：
   不符即报 `oracle … was produced from a different database …` 并以非零码退出，**不产出** `VERIFY … FAIL` 行，
   从而不会把「拿错库」误读成「读错了行」。头部缺失（2026-12-10 之前的 oracle）只警告、不拒绝，保持向后兼容；
   脚本另外断言 dbdump 回显了同一个 `sha256`，防止旧版 `dbdump` 静默跳过检查。

**已知边界（写成文字，不靠记忆）**：`Composite Data Types#8`、`Enumeration Data Types#5` 的键含墙钟值，
两次导入之间不可逐字节比较；同一个库里读两遍当然相同。这不是内核缺陷，也不该被当作偶发噪声。

**证据**：`docs/programdb/evidence/ls4-m1/20261210-rawkey-oracle-provenance/`（`rawkey-oracle.txt`、
`verify.txt`、`report.md`）。同一库：`RESULT: PASS`；把同一份 oracle 指向另一份库、或只改动一个字节的副本，
`dbdump` 直接拒绝并说明原因。

## 5. 风险与停车条件

- **体长靠偏移差**：定宽叶 6 与变长叶 4 都假设记录体在节点内连续存放。若某表 digest 只在体长上不符、
  键全对，说明该假设对某些写入路径不成立 → 停车，改按 schema 逐字段算体长（`Schema.getFixedLength`
  + `readLength`），不要在偏移差上打补丁。
- **稀疏表**：`sparse` 扩展列的表体是变长（`Schema.java:305`），体长仍走偏移差；若不符同样转 schema 推导。
- **截断**：`IndexField` 长度 ≥64 时写侧截断（`IndexField.java:42-55`）。我们只读字节，天然一致；
  若 oracle 出现「同前缀多行」，那是截断的正常结果，不是 bug。
- **反射拿 backing table**：`Table(DBHandle, TableRecord)` 是包内可见。反射被模块系统拦下 → 停车，
  改用降级 oracle（`table.indexKeyIterator(col)` 的 PK 序列）并记 DA；降级会丢「索引列字节」维度。
- **性能**：迭代器沿用 bmgr 页缓存；`--all` 100 表不得引入超时（既有 `--verify` + 超时常量沿用）。
- **范围越界**：任何人提出「顺便把写路径也做了」→ 回到 DA91 重新裁定，不在本计划内扩。

## 6. 验收（整片）

1. `cargo test --offline` 全绿；`check-header-exports.ps1` → `declarations=173 exports=173 RESULT PASS`。
2. npp 基线库：`dbdump --list` 100 表全 `reader=ok`；`dbdump --verify <oracle>` → `RESULT: PASS`；
   且 oracle 首行声明的 `bytes`/`fnv` 必须与被核的库文件一致（Task 8：跨库对拍是无效证据，
   `dbdump` 会拒绝执行而不是给出 `FAIL`）。
3. 既有 long-key 行为零回归（`tests/oracle_verify.rs`、`tests/mem_rows_no_jvm.rs` 原断言不动）。
4. 契约 §10.1 与 DA91 落地；`STAGE-INDEX` 指向本计划与证据目录。
