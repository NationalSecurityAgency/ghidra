# T1 LS-1 U1（A02）块表行写入与列编码设计

> 状态：设计（先红后绿尚未执行）。本文只描述 U1 的产品能力设计与取证计划；Java 源码只作 oracle，不作为产品能力。
> 硬约束：不改 `.gbf` 字节布局；ABI 只 append-only；不翻开关默认；先红后绿；本任务只建本文，不改源码/测试/头文件/开关。
> 事实口径：以下“行号”均以本仓库当前工作树为准，Java oracle 逐条 `read` 核实；行体编码是 `DBRecordCodec`/`DBRecord.write` 对 `Schema` 字段序列的平铺，主键不在 body 内。

## 0. 结论摘要（给实现者的落点）

U1 不是“把 Java 写块表的调用改去 native”，而是补齐 Rust 侧**按 V3 既有字节布局构造/读写 `Memory Blocks`、`Sub Memory Blocks` 行**的能力，并用同 workload 的红→绿测试证明 O1/O2。

三条已核实、直接推翻旧草稿的关键事实：

1. **子块主键独立分配**：`createSubBlockRecord` 的 key 是 `subBlockTable.getKey()`，父块 ID 只是 body 列 0；不存在 `(parentKey<<32)|subIndex` 规则（`MemoryMapDBAdapterV3.java:362-376`）。
2. **`createMemoryBlockRecord` 只写 5 列**：Name(0)、Start(4)、Length(5)、Flags(3)、Segment(6)；Comments(1)/Source Name(2) 留 null，落盘为 BE4 `-1`（`:378-387`；`StringField.java:92-114`）。旧草稿说它写 name/comments/source 是错的。
3. **`FileBytesSubMemoryBlock` 的 Data1 不是越界读**：列 4 是 4-byte `IntField`（`MemoryMapDBAdapterV3.java:66-70`），构造处 `getLongValue` 只是把 `int` 字段宽读为 `long`（`IntField.java:170-183`）；落盘仍是 4 字节大端，不是 8 字节，也不是 Java bug。

设计落点：复用现有 `gn_table_open/get/put/delete/alloc_key` 管 long-key 行，新增纯 Rust 行编解码函数与“按 `maxSubBlockSize` 生成子块计划”的纯逻辑/FFI；不扩 `GnMemSub`；不改任何现存结构体字节布局；新增符号须 bump ABI minor 并在 `lib.rs` 记录（`lib.rs:24-32`）。

## 1. 范围与不做的边界

### 1.1 做什么（本单元交付的产品能力）

| 能力 | 表 | Java oracle |
| --- | --- | --- |
| 按 V3 schema 编码/解码块行（7 列） | `Memory Blocks` (V3) | `MemoryMapDBAdapterV3.createMemoryBlockRecord`/`updateBlockRecord` |
| 按 V3 schema 编码/解码子块行（6 列） | `Sub Memory Blocks` (V3) | `MemoryMapDBAdapterV3.createSubBlockRecord`/`updateSubBlockRecord` |
| 按 `maxSubBlockSize` 把初始化块切成 Buffer 子块序列 | 两表结合 | `MemoryMapDBAdapterV3.createInitializedBlock`（`:164-200`） |
| original/layered 链 ID 与偏移列落盘（Data1/Data2，按类型分列） | `Sub Memory Blocks` | `MemoryMapDBAdapter.java:49-71` 与五类子块构造/split |
| key 分配与子块 key 规则 | 两表 | `Table.getKey()`、`MemoryMapDBAdapterV3.java:366` |

### 1.2 明确不做

- **不写 `File Bytes` 表行与 FileBytes 字节内容**：该表 V0 五行（`FileBytesAdapterV0.java:32-45`）、original/layered 双链缓冲与分层写归 LS-4/U5；U1 只把“layered FileBytes 行 ID + 偏移”写进子块列（`inventory:12`；`docs/programdb/design/t1-ls1-u5-filebytes-layered-write-design.md:33`）。
- **不重做 A01 行读/列解码、A04 镜像、A05/A07/A08/A10 读路径**（`t1-ls1-memory-spec.md:35`）。
- **不改 `.gbf` 列义/编码**：列号、类型、大端字节宽、type 常量必须与 Java 一致；本设计只允许新增 Rust 侧实现与 ABI 符号。
- **不翻开关默认**，不引入 Java 回退作为产品路径（DA172；`t1-ls1-memory-spec.md:81-82`）。
- **不实现 mapped（Bit/ByteMapped）的地址重入与映射公式**（归 U6）；U1 只按已给 encoded address / scheme 落列（`t1-ls1-memory-spec.md:68`）。
- **不自行实现记录号分配器语义**：U1 只消费/k 传递已分配的 key；A13/U0 的 alloc/bind 语义不在本片（`t1-ls1-memory-spec.md:62`）。
- **不新增未取证的 ABI 字段/结构复用**：`GnMemSub` 32B 布局冻结（`ffi_mem.rs:224-257`）。

## 2. Java oracle 事实（精确 file:line）

### 2.1 V3 列定义、列号、字段类型

`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java:35-70`：

- 版本与表名：`:35` `V3_VERSION=3`；`:36` `TABLE_NAME="Memory Blocks"`；`:37` `SUB_BLOCK_TABLE_NAME="Sub Memory Blocks"`。
- 块表列号 `:39-45`：`Name=0, Comments=1, Source Name=2, Flags=3, Start Address=4, Length=5, Segment=6`。
- 子块列号 `:47-52`：`Parent ID=0, Type=1, Length=2, Starting Offset=3, Source ID(Data1)=4, Source Address/Offset(Data2)=5`。
- 子块类型常量 `:54-58`：`BIT_MAPPED=0, BYTE_MAPPED=1, BUFFER=2, UNINITIALIZED=3, FILE_BYTES=4`。
- 块 schema `:60-64`：`new Schema(3,"Key", {String,String,String,Byte,Long,Long,Int}, 名字同上)`；key 为 long（`Schema(String versionId,String keyName,...)`）。
- 子 schema `:66-70`：`new Schema(3,"Key", {Long,Byte,Long,Long,Int,Long}, 名字同上)`；key 为 long。
- 构造与建表 `:82-108`：`maxSubBlockSize` 存入 `:86`；`create=true` 时 `:90-91` 用两 schema 建表。Java 默认传入 `Memory.GBYTE`（1 GiB，`MemoryMapDBAdapter.java:82-86`）。

字段编码（全部大端，来自 `Ghidra/Framework/DB/src/main/java/db/`）：

| 类型 | 字节宽 | 编码 | oracle |
| --- | --- | --- | --- |
| Byte | 1 | 原值 1 byte | `ByteField.java:180-196` |
| Int | 4 | BE4：`(v>>24),(v>>16),(v>>8),v` | `IntField.java:170-197` |
| Long | 8 | BE8：`(v>>56)...v` | `LongField.java:174-193` |
| String | 4+N | null→BE4 `-1`；否则 BE4 长度 + UTF-8 字节 | `StringField.java:40,92-114` |

类型码：`Field.java:63-105` 定义 `BYTE=0, SHORT=1, INT=2, LONG=3, STRING=4, BINARY_OBJ=5, BOOLEAN=6, FIXED_10=7`；两表 field type 数组为块 `[4,4,4,0,3,3,2]`、子块 `[3,0,3,3,2,3]`。

body 布局（key 不在 body 内）：

```text
Memory Blocks body:
  [len0:BE4][utf8(name)][len1:BE4][utf8(comments)][len2:BE4][utf8(source)]
  [flags:u8][start:BE8][length:BE8][segment:BE4]
Sub Memory Blocks body（固定 37 字节）:
  [parent:BE8][type:u8][length:BE8][offset:BE8][data1:BE4][data2:BE8]
```

oracle：`DBRecordCodec.java:79-117` 编码时 `record.write(buf,0)` 且要求 consumed==length；`:176-194` 解码时 `schema.createRecord(key)` + `record.read`，同样校验 consumed；`DBRecord.java:458-463` 按 `fieldValues` 顺序写；`DBRecord.java:44-64` 非 sparse 表用 `DBRecord` 构造并 `newField()` 占位（两表非 sparse，`Schema.java:529-531`）。块行是变长（字符串），子块行固定 37 字节。

### 2.2 行体构造与 CRUD 调用点（逐函数）

**`createMemoryBlockRecord(name,startAddr,length,flags)`**（`MemoryMapDBAdapterV3.java:378-387`）逐行事实：

- `:380` `DBRecord record = V3_BLOCK_SCHEMA.createRecord(memBlockTable.getKey())` — key 由块表分配。
- `:381` `record.setString(0,name)`；`:382` `setLongValue(4, addrMap.getKey(startAddr,true))`；`:383` `setLongValue(5,length)`；`:384` `setByteValue(3,(byte)flags)`；`:385` `setIntValue(6,getSegment(startAddr))`。
- **不设置列 1/2**，故 Comments/Source Name 落盘为 null（`0xFFFFFFFF`）；`getSegment` 在 `:399-404`，非 `SegmentedAddress` 时返回 0。

**`updateBlockRecord(record)`**（`:339-342`）就是 `memBlockTable.putRecord(record)`；记录 key 不变，body 按 §2.1 全量重编码。上层修改哪些列见 `MemoryBlockDB.java:299,319,429,526,1173,1184,1257`（setName/setComment/setSource/flags 等），U1 只保证“给定 record 按 V3 列序重编码”。

**`createSubBlockRecord(parentKey, startingOffset, length, type, data1, data2)`**（`:362-376`）逐行事实：

- `:366` `DBRecord record = V3_SUB_BLOCK_SCHEMA.createRecord(subBlockTable.getKey())` — **子块 key 由子表独立分配**。
- `:367-372` 依次写列 0 parentKey(L)、1 type(B)、2 length(L)、3 startingOffset(L)、4 data1(I)、5 data2(L)。
- `:373` `subBlockTable.putRecord(record)`，`:375` 返回 record。

**`deleteSubBlock(key)`**（`:334-337`）按子块自身 key 删；`deleteMemoryBlock(block)`（`:328-332`）按 `block.getID()` 删块行；`updateSubBlockRecord(record)`（`:344-347`）就是 `subBlockTable.putRecord(record)`。

**`getBlockRecord`**：Java 侧没有独立 `getBlockRecord` 方法；块行读取走 `refreshMemory()`（`:115-141`）遍历 `memBlockTable.iterator()`，`record.getKey()` 即块 ID（`:126`），`block.refresh(record,...)`（`:129`）或 `new MemoryBlockDB(this,record,...)`（`:132`）；`getMemoryBlocks()`（`:143-146`）返回排序缓存。子块读走 `getSubBlockMap()`（`:389-397`）遍历子表并按 body 列 0 分组；`createSubBlock(record)`（`:412-429`）按 Type 字节分派，未知类型抛 `AssertException("Unhandled sub block type: " + byteValue)`（`:427`）。U1 的“按 key 读行”对应现有 `gn_table_get`，不是 Java 里的方法名。

**`maxSubBlockSize` 切分**（`:164-200`）：`:175` `numFullBlocks=(int)(length/maxSubBlockSize)`；`:176` `lastSubBlockSize=(int)(length%maxSubBlockSize)`；`:177-184` 循环 `createBufferSubBlock(key,blockOffset,maxSubBlockSize,is)`，`blockOffset += maxSubBlockSize`；`:185` 最后 `memBlockTable.putRecord(blockRecord)`（块行在子块之后写）。`createBufferSubBlock`（`:431-437`）先 `createBuffer`（`:439-451`，`handle.createBuffer((int)length)`）再 `createSubBlockRecord(parent,offset,length,BUFFER, buffer.getId(), 0)`。取消时 `:191-199` 删子行并释放缓冲。DBBuffer 整块路径 `:221-239`、未初始化路径 `:241-256`、split 路径 `:258-274` 各写一个子块；FileBytes 路径 `:289-307`、mapped 路径 `:309-326` 分别按 §2.4 落 Data1/Data2。

### 2.3 V2 / V0 列定义（只读/升级 oracle，不是写目标）

`MemoryMapDBAdapterV2.java:32-44`：V2 列 `NAME=0, COMMENTS=1, SOURCE=2, PERMISSIONS=3, START_ADDR=4, BLOCK_TYPE=5, OVERLAY_ADDR=6, LENGTH=7, CHAIN_BUF=8, SEGMENT=9`；`:57-64` 注释 schema 类型 `{String,String,String,Byte,Long,Short,Long,Long,Int,Int}`。读点 `:88-111`；写路径 `:153,159,166,171,181,186,209,214,220,226,233` 共 11 处 `UnsupportedOperationException`。

`MemoryMapDBAdapterV0.java:34-52`：V0 表名 `"Memory Block"`，列 `NAME=0, BUFFER_ID=1, COMMENTS=2, DESCRIPTION=3(deprecated), SOURCE_NAME=4, SOURCE_OFFSET=5(deprecated), IS_READ=6, IS_WRITE=7, IS_EXECUTE=8, START_ADDR=9, LENGTH=10, TYPE=11, BASE_ADDR=12, SOURCE_BLOCK_ID=13(deprecated), SEGMENT=14(V1)`；`:60-76` 注释 schema 类。读点 `:119-174`；写路径 `:199,205,209,214,224,229,236,254,259,265,271,278` 共 12 处不支持。`MemoryMapDBAdapter.java:100-128` 的 `findReadOnlyAdapter/upgrade` 只把 V2/V0 用于只读或升级；U1 不写这两版。

### 2.4 Data1/Data2 逐类型语义（按列写死）

别名来自 `MemoryMapDBAdapter.java:49-71`：列 4 `SUB_INT_DATA1_COL`（注释“data buffer ID / layered data buffer ID / encoded mapping scheme / not used”），列 5 `SUB_LONG_DATA2_COL`（注释“starting offset / encoded mapped source address / not used”）。

| Type | Data1（列4，BE4 int） | Data2（列5，BE8 long） | 赋值点 / 读取点 |
| --- | --- | --- | --- |
| `BUFFER(2)` | buffer/chain ID (`int`) | 0 | 写 `V3.java:231,435`；读 `BufferSubMemoryBlock.java:33` `getIntValue` |
| `FILE_BYTES(4)` | **layered** FileBytes 行 ID（`int` 落盘） | FileBytes 对象内起始偏移 | 写 `V3.java:299-300` `(int)fileBytes.getId()` + `offset`；读 `FileBytesSubMemoryBlock.java:34-35`（Data1 用 `getLongValue` 宽读、Data2 `getLongValue`） |
| `BYTE_MAPPED(1)` | encoded mapping scheme (`int`) | encoded mapped source address (`long`) | 写 `V3.java:318-319` `addrMap.getKey(...)`；读 `ByteMappedSubMemoryBlock.java:43-44` |
| `BIT_MAPPED(0)` | 0 | encoded mapped source address (`long`) | 写 `V3.java:278-279`（scheme 0）；读 `BitMappedSubMemoryBlock.java:39` |
| `UNINITIALIZED(3)` | 0 | 0 | 写 `V3.java:249`；Javadoc `MemoryMapDBAdapter.java:55-56,68` |

`IntField.java:170-183` 证明 `getLongValue()` 返回 `int` 字段值并 `getBinaryData()` 写 BE4；所以 `FileBytesSubMemoryBlock.java:34` 的宽读不改变落盘字节宽度，native 一律写 BE4。`FileBytesSubMemoryBlock.split`（`:155-168`）改列 2 长度后 `updateSubBlockRecord`（`:161`），新子块用 `:163` `getIntValue(DATA1)` + `:165` `fileBytesOffset+offset` 再 `createSubBlockRecord(0,0,...)`（父 ID 为 0，待上层 `setParentIdAndStartingOffset` 回填）。

### 2.5 链 ID（original/layered）赋值点与列归属

- `FileBytesAdapterV0.java:32-45`：`File Bytes` V0 五行，列 3 `Chain Buffer IDs`(original)、列 4 `Layered Chain Buffer IDs`(layered)，均为 `BinaryField`；`:75-93` `createFileBytes` 先 `createBuffers`(:78) 再 `createLayeredBuffers`(:79)，`:87-88` 分别写两列，`:89` putRecord。`:145-159` `getIds`/`createLayeredBuffers` 逐链 `handle.createBuffer(buffers[i])` 造等长影子链。
- `FileBytes.java:60-73`：从 `BUF_IDS_COL`/`LAYERED_BUF_IDS_COL` 取两级 ID 并 `adapter.getBuffer(...)` / `getBuffer(id,original)`；`:77-79` `getId()` 是 FileBytes 行 ID。
- `MemoryMapDB.java:2110-2118` `getLayeredFileBytes(long)` 按 `layeredFileBytes.getId()` 查 `fileBytesAdapter.getAllFileBytes()`，不存在抛 `IOException("No File Bytes found for ID: " + fileBytesID)`。
- **`MemoryMapDBAdapterV3.java:299-300` 写的是 layered ID**：`createFileBytesBlock` 用 `(int) fileBytes.getId()`；`FileBytesSubMemoryBlock.java:34-36` 构造时也按 layered 查。U1 子块 Data1 只落 layered ID；original 链只存在于 File Bytes 表（LS-4），U1 不得把 original ID 写进子块列，也不得写 File Bytes 表。
- `BufferSubMemoryBlock.java:31-35` 用 Data1 取 buffer ID，`:43-50` `getNativeChainId()` 返回该 ID；与 `GnMemSub.chain_id`（`ffi_mem.rs:251-257`）是同一类“读侧可见链”，但 U1 的职责是把它持久化为列 4，不改内存镜像 ABI。

## 3. 现有表行/字段键 ABI 复用面与内存域结构

### 3.1 已落地的表行 ABI（G7 已落地，直接复用）

来源 `native/ghidra-native/src/db/ffi_table.rs`：

| ABI | 精确位置 | U1 用法/限制 |
| --- | --- | --- |
| `gn_table_open(bmgr:u64, root:i32, key_type:u8, schema_version:i32, field_types:*const u8, len:i32, out:*mut u64)` | `:209-262` | 两表 `key_type=3`(long)、`schema_version=3`；field types 块 `[4,4,4,0,3,3,2]`、子块 `[3,0,3,3,2,3]`；`parse_schema` 校验（`:243-246`） |
| `gn_table_get(table,key:i64,out_body,out_cap,out_len,out_found)` | `:495-503` | 缺 key → `GN_OK`,found=0,len=0（`:557-560`）；cap 不足 → `GN_E_BUFFER_TOO_SMALL=-9` 并写准确 len（`:568-570`）；NULL body 为探测 |
| `gn_table_put(table,key:i64,body,body_len,out_root,out_inserted)` | `:578-599` | 写已编码 body；U1 直接复用 |
| `gn_table_delete` | `:853` | 子块重建/split 时删旧 key |
| `gn_table_get_shape` | `:1802` | 测试断言 schema/field types |
| `gn_table_alloc_key` | `:1889-1907` | 纯读、long-key 表；Java `db/Table.java:1372-1375` 仅在 put 时抬水位，故 U1 不把它当完整分配器 |
| `gn_table_bind_master` | `:1930` | 测试夹具复用（master 第 7 列 maxKey 由 U0 负责） |
| `gn_table_put_fieldkey` / `gn_table_delete_fieldkey` | `:880-930` / `:935-974` | 仅 field-key 表（`0x34/0x84`），key 为 `[len][value][primaryKey]`；U1 两表是 long-key，**不走 fieldkey** |

错误码基线：`native/ghidra-native/src/lib.rs:34-41` `GN_OK=0, GN_E_ILLEGAL_ARG=-4, GN_E_SCHEMA_VERSION=-11, GN_E_INTERNAL=-101`；`ffi_table.rs:16-17` `GN_E_ILLEGAL_STATE=-7, GN_E_BUFFER_TOO_SMALL=-9`。

### 3.2 内存域现有结构（`ffi_mem.rs` / `mem.rs`）

- 错误码 `ffi_mem.rs:182-208`：`GN_MEM_BAD_HANDLE=-1`、`GN_MEM_ILLEGAL_ARG=-2`、`GN_MEM_NOT_IN_BLOCK=-12`（不服务该字节，绝不写）、`GN_MEM_UNAVAILABLE=-13`（链暂不可用，可能留下已写前缀）。
- `#[repr(C)] GnMemSub`（`:224-257`）：`kind:u32, chain_id:i32, byte_len:i64, block_offset:u64, chain_base:u64`，size 32/align 8；`kind` 即 V3 type 0..=4 加 wire-only `Unrouted=5`（`mem.rs:33-58`）；`chain_base` 是窗口在链内起点。**不扩此结构**。
- `MemStore`（`:274-297`）：`images:HashMap<i32,BlockImage>`、`file_bytes_hits:u64`、`owned/unavailable:HashMap<i32,BTreeSet<i32>>`、`generation:u64`、`block_addr:HashMap<i32,BlockAddrInfo>`、`span_keys:HashMap<i32,Vec<(i64,i64)>>`；`BlockAddrInfo`（`:299-307`）`space_id:u32, base_offset:i64, perm:u8`。
- 已导出镜像 ABI：`gn_mem_attach` `:621`、`gn_mem_reload` `:632`、`gn_mem_detach` `:647`、`gn_mem_put_into` `:893`、`gn_mem_get_into` `:1044`、`gn_mem_set_span_keys` `:1242`、`gn_mem_initialized_generation` `:1301`、`gn_mem_initialized_iter` `:1384`（无 `gn_mem_put_image` 符号，旧草稿误记）。
- 纯逻辑层 `native/ghidra-native/src/db/mem.rs`：`SubKind` `:33-74`、`SubBlock` `:96`、`Span` `:111`、`BlockImage` `:124`；`BlockImage.resolve` 以 `chain_base` 重基（`:129` 起）。`SubKind::from_u8` 拒绝 0..=5 以外值（`:63-73`）。
- ABI 版本纪律：`lib.rs:24-32` `GN_ABI_VERSION=0x0001_0001`，注释已记录 `GnMemSub` 24→32 的 v1.1；新增导出/结构须 append-only 并 bump minor。

## 4. 拟新增/改动的 append-only ABI 与实现落点

> 全部为**新增符号/新纯逻辑函数**；不改、不删、不重排任何现有符号、结构、错误码数值。实现落点在后续实现片新增文件/函数；本任务只写本文档。

### 4.1 行编解码（新文件 `native/ghidra-native/src/db/row_codec_memory.rs`，纯 Rust + `#[no_mangle]` FFI）

```rust
#[repr(C)]
pub struct GnMemBlockRowV3 {
    pub name: *const u8, pub name_len: i32,       // NULL/len<0 => SQL NULL column
    pub comments: *const u8, pub comments_len: i32,
    pub source: *const u8, pub source_len: i32,
    pub flags: u8,
    pub start_addr: i64, pub length: i64, pub segment: i32,
}
#[repr(C)]
pub struct GnMemSubRowV3 {
    pub parent_id: i64, pub kind: u8, pub length: i64,
    pub start_offset: i64, pub data1: i32, pub data2: i64,
}
pub extern "C" fn gn_mem_encode_block_row_v3(
    row: *const GnMemBlockRowV3, out_body: *mut u8, out_cap: i32, out_len: *mut i32
) -> i32;
pub extern "C" fn gn_mem_encode_sub_row_v3(
    row: *const GnMemSubRowV3, out_body: *mut u8, out_cap: i32, out_len: *mut i32
) -> i32;
pub extern "C" fn gn_mem_decode_block_row_v3(
    body: *const u8, body_len: i32, out: *mut GnMemBlockRowV3
) -> i32;
pub extern "C" fn gn_mem_decode_sub_row_v3(
    body: *const u8, body_len: i32, out: *mut GnMemSubRowV3
) -> i32;
```

语义：

- 编码严格按 §2.1 字节序；字符串 `len<0`/NULL → BE4 `-1`，`len=0` → BE4 `0` 无负载；UTF-8 由 Rust 侧按字节原样写（与 Java `getBytes("UTF-8")`（`StringField.java:40,95`）一致）。
- 子块 body 固定 37 字节；`kind` 必须在 `0..=4`（持久化类型），否则 `GN_MEM_BAD_ROW`。**不写入 wire-only `Unrouted=5`**。
- 解码校验 body 实长恰好等于 schema 解析长度（consumed==length，对齐 `DBRecordCodec.java:176-194`）；块行三个字符串按 BE4 长度切片；失败返回 `GN_MEM_BAD_ROW`。
- `out_cap` 不足返回 `GN_E_BUFFER_TOO_SMALL=-9` 并写所需 `out_len`（与 `gn_table_get` 的容量协议一致）；NULL 指针/负长度返回 `GN_E_ILLEGAL_ARG=-4`。
- `decode` 不读 key：key 不在 body 内；父 ID 一致性由 §4.2 的 key 校验负责。

### 4.2 切块与落盘助手（追加到 `ffi_mem.rs`（FFI）+ `mem.rs`（纯逻辑））

```rust
#[repr(C)]
pub struct GnMemSubBlockSpec {
    pub parent_id: i64, pub kind: u8, pub length: i64,
    pub start_offset: i64, pub data1: i32, pub data2: i64,
}
pub extern "C" fn gn_mem_sub_block_plan(
    total_len: i64, max_sub_block_size: i64,
    kind: u8, data1: i32, data2_base: i64,
    out_specs: *mut GnMemSubBlockSpec, out_cap: i32, out_count: *mut i32
) -> i32;
pub extern "C" fn gn_mem_sub_block_commit(
    table: u64, parent_key: i64, specs: *const GnMemSubBlockSpec, spec_count: i32,
    out_root: *mut i32
) -> i32;
pub extern "C" fn gn_mem_sub_block_update_columns(
    table: u64, sub_key: i64, spec: *const GnMemSubBlockSpec, out_root: *mut i32
) -> i32;
```

语义：

- `gn_mem_sub_block_plan`：纯计算，`num_full=total/max`、`last=total%max`，`start_offset += max`；产生 `num_full + (last>0)` 个 spec，每个 `kind/data1/data2_base` 按 §2.4 填入，Buffer 子块 `data2=0`。`max<=0 || total<0` → `GN_MEM_ILLEGAL_ARG=-2`；输出容量不足 → `GN_E_BUFFER_TOO_SMALL=-9` 并写所需 count，对齐 Java `(int)` 截断（`:175-176`）。不做 IO、不分配缓冲（缓冲链由 U5/LS-4 提供 ID）。
- `gn_mem_sub_block_commit`：对每个 spec 用 §4.1 `gn_mem_encode_sub_row_v3` 得 37 字节，调现有 `gn_table_put(table,key,body,37,..)`。**sub key 必须是 `<sub table>.alloc_key()` 的返回值**（`ffi_table.rs:1889-1907`），不是 parent/index 组合；逐条 put 的语义与 Java `createSubBlockRecord`（`:366,373`）一致。返回最后一个 root（或首个错误） via `out_root`。
- `gn_mem_sub_block_update_columns`：读旧 body → 用 §4.1 解码 → 只替换指定列（split 场景：列 2 length / 列 3 offset / 列 4 data1 / 列 5 data2）→ 重编码 → `gn_table_put(table,sub_key,..)`；key 不变，列序不变。对齐 `updateSubBlockRecord`（`:345-347`）与 `SubMemoryBlock.split`（`:155-168`）。
- 块行写入不另设专用 ABI：调用者用 §4.1 编码块 body 后直接 `gn_table_put(mem_block_table, key, body, len, ..)`，与 `updateBlockRecord`（`:339-342`）等价。key 由 `gn_table_alloc_key` 取并与 U0 的 bind 语义对齐（`Table.java:1372-1375`）。
- `original/layered` 链 ID 的**值**由上层显式传入（FILE_BYTES 的 data1 是 layered FileBytes 行 ID，来自 LS-4 已落盘表；BUFFER 的 data1 是 buffer/chain ID）；U1 不创建链、不改 File Bytes 表。

### 4.3 错误码与版本（append-only）

- 复用：`GN_OK=0`, `GN_E_ILLEGAL_ARG=-4`, `GN_E_BUFFER_TOO_SMALL=-9`, `GN_E_SCHEMA_VERSION=-11`, `GN_E_INTERNAL=-101`（`lib.rs:34-41`, `ffi_table.rs:16-17`）；`GN_MEM_ILLEGAL_ARG=-2`（`ffi_mem.rs:185`）。
- 新增（不覆写 -3..-13）：`GN_MEM_BAD_ROW=-14`（列宽/类型/UTF-8/长度不一致）、`GN_MEM_BAD_SUB_KEY=-15`（保留给后续 key 校验，不在本片启用）。在 `ffi_mem.rs` 错误码段之后新增常量并在 `include/ghidra_native.h` 同步注释；不改已有常量数值。
- ABI 版本：`GN_ABI_VERSION` minor `0x0001_0001` → `0x0001_0002`，`lib.rs:24-32` 注释列出新符号；Java 侧版本检查逻辑不改默认（append-only 纪律）。

## 5. 先红后绿用例清单 + O 判据映射

### 5.1 用例表

| 阶段 | 测试文件 | 用例名 | 断言点 | O |
| --- | --- | --- | --- | --- |
| 红1（字节编码） | `native/ghidra-native/tests/mem_row_codec_no_jvm.rs`（新建） | `v3_block_row_matches_java_byte_layout` | 三空串时 body 为 `FF FF FF FF`×3 + flags + start/length BE8 + segment BE4；非空/非 ASCII name 时 BE4 长度==UTF-8 字节数，列序无 key、无 padding | O1 |
| 红2 | 同上 | `v3_sub_row_is_37_bytes_be_and_types_0_to_4` | 固定 37B；parent/length/offset/data2 为 BE8、type 为 u8、data1 为 BE4；kind=5/255 被拒 | O1 |
| 红3（maxSubBlockSize） | 同上 | `split_respects_max_sub_block_size_boundary` | `total=Memory.GBYTE+1, max=GBYTE` 得 2 spec：长度 `(GBYTE,1)`、偏移 `(0,GBYTE)`；`total=2*GBYTE` 恰好 2 个、无零长尾块 | O2 |
| 红4（Data1/Data2） | 同上 | `data1_data2_per_type_match_java_columns` | BUFFER→(chainId,0)；FILE_BYTES→(layeredId,offset)；BYTE_MAPPED→(scheme,encodedAddr)；BIT_MAPPED→(0,encodedAddr)；UNINITIALIZED→(0,0)；FILE_BYTES 的 Data1 仅 4 字节 | O1,O2 |
| 红5（sub key/CRUD） | `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryBlockRecordDiffTest.java`（扩，仅测试树 oracle） | `testSubBlockKeyIsIndependentAndParentColumnCarriesLink` | 建多子块后：每个子块 key 来自子表自身 `getKey()`、`record.body[0..8]==parentKey`；`deleteSubBlock(key)` 只删自身；不存在 `(parent<<32)|i` 规律 | O2 |
| 红6 | 同上 | `testCreateBlockLeavesCommentsSourceNullAndUpdatePreservesKey` | 创建后列1/2 为 BE4 `-1`；`updateBlockRecord` 后 key 不变、body 长度/列序与 V3 一致 | O1,O2 |
| 红7（引擎对拍） | 同上（复用 `:86-94`、`:101-160`） | `testV3BlockAndSubRowsByteIdenticalAcrossEngines` | 同 workload 下 Java/native 两表行 dump 逐列逐字节相等且 `javaRows.size()>=12`；删后 key 不复用、回滚 key 释放仍成立 | O1,O2,O4 |
| 红8（无 JVM 读回） | `native/ghidra-native/tests/mem_rows_no_jvm.rs`（复用 `:20-57`） | `v3_rows_decode_without_jvm` | 用 Java 夹具 `.bin`（`-xread-java.bin`）经生产 ABI 读两表，断言 §4.1 decode 出的字段等于 `-xread-java.dump.txt`；不启动 JVM | O1,O2 |
| 绿 | 新 `row_codec_memory.rs` + `mem.rs`/`ffi_mem.rs` 纯追加 | 以上红测转绿 | `git diff` 仅新增文件/新符号；不改 `.gbf` 布局、不开新默认开关、无 Java 产品依赖 | O1,O2,O4 |

### 5.2 O 判据映射

契约定义（`docs/programdb/rust-core-boundary-contract.md:14-28`）：O1 = 同输入/操作下 `.prp`/`.gbf` 字节一致（含 checkpoint/undo）；O2 = API 返回内容/顺序一致；O4 = 版本/undo 可见效果。规格 `t1-ls1-memory-spec.md:78` 指定 U0/U1 → O1/O2/O4。

- **O1**：红1/2/4/6/7/8 + 无 JVM `db.dump` 文本逐行一致（`:196-213`），证明 body 与落盘字节不被列义漂移改变。
- **O2**：红3/5/7，`getMemoryBlocks()` 排序与 `SubMemoryBlock` 顺序一致（`:139-145`、`:389-397`），key 分配/删除/回滚行为一致（`:101-160`）。
- **O4**：红7 复用回滚/删除用例（`:166-189`），写入后 undo/版本可见效果一致。

## 6. 无 JVM 证据计划

1. **夹具生成（仅一次，Java 测试树，非产品）**：`MemoryBlockRecordDiffTest#testEitherEngineReadsTheOthersFile` 带 `-PmemrowsFixture=<dir>\db`，产出 `<dir>\db-xread-java.bin` 与 `<dir>\db-xread-java.dump.txt`（`MemoryBlockRecordDiffTest.java:196-213,243-246`）。
2. **纯 Rust 读取**：`native/ghidra-native/tests/mem_rows_no_jvm.rs:1-13,18-57` 设 `MEMROWS_FIXTURE`，`Database` 经 `gn_bmgr_*`/`gn_table_*` 读 `["Memory Blocks","Sub Memory Blocks","File Bytes"]`，`db.dump` 与 oracle 文本比对；`dump` 拒空表。
3. **CLI 复验**：`docs/programdb/tools/verify-nojvm-read.ps1` 调 `dbdump --verify` 校验同一 `.bin`（工具链引用见 `docs/programdb/design/l2-slice-memory-design.md:410-441`）。
4. **写入侧无 JVM 证据**：新增 Rust-only 测试用 `gn_mem_encode_*_v3` → `gn_table_put` → `gn_table_get` 写新 DB 并比对固定 BE 十六进制，全程无 JVM，证明产品能力在 Rust。
5. **证据落盘**：按 `t1-ls1-memory-spec.md:83`，命令、库 sha256、逐列摘要写入 `docs/programdb/evidence/rust-core/u1/CONTRACT.md`（本任务不创建该目录，仅列要求）。

## 7. 风险 / 停车条件 / 未取证项

- **R1 key 分配语义**：`gn_table_alloc_key` 是纯读（`ffi_table.rs:1889-1907`），Java `Table.getKey()` 只在 put 时抬水位（`Table.java:1372-1375`）。停车：U0/A13 未定前，U1 只消费已分配 key，不自行推进 master 水位；红5/红7 必须覆盖删后不复用与回滚释放。
- **R2 子块 key 误判**：旧草稿的 `(parent<<32)|i` 错误已被 `:366` 推翻。停车：任何测试/实现若用组合 key，立即停；必须用子表 `getKey()`/`gn_table_alloc_key`。
- **R3 ABI 版本纪律**：新增符号/结构若不 bump minor，停车（`lib.rs:24-32`）。`GnMemSub` 不扩字段。
- **R4 切块整数截断**：Java `:175-176` 用 `(int)` 截断，`numFullBlocks` 为 `int`，超 `Integer.MAX_VALUE` 会溢出；按 Java 原样复现并登记为 oracle 限制，不擅自改。`maxSubBlockSize` 默认 `Memory.GBYTE`（`MemoryMapDBAdapter.java:82-86`）。
- **R5 双链不混写**：FILE_BYTES Data1 只写 layered ID（`V3.java:299-300` 与 `FileBytesSubMemoryBlock.java:34-36`）；original 链归 `File Bytes` 表列 3（LS-4）；`gn_mem_put_into` 对 FileBytes 段 `-12` 语义保持（`l2-slice-memory-design.md:418-441`）。
- **R6 mapped 范围**：U1 仅落 encoded address/scheme；地址重入与比例编码归 U6，未实现前不得声称 mapped 段可读。
- **未取证项**：① `table.getKey()` 真实初值/水位与 master 第 7 列双写时序（U0 范围）；② `dbdump --verify` 当前 CLI 参数；③ `Memory.GBYTE` 常量精确定义行（当前只核实 `MemoryMapDBAdapter.java:83,86` 的传参）；④ split 后父 ID 回填顺序（`SubMemoryBlock.setParentIdAndStartingOffset` 在 `V3.java:266` 调用，实现前需再读其函数体确认只改列 0/3）。

## 8. 精确行号引用与事实清单

| 事实 | 精确位置 |
| --- | --- |
| U1=A02 范围/出口判据/开关/证据目录 | `docs/programdb/design/t1-ls1-memory-spec.md:24,63,71,78-83` |
| 地基 ABI 纪律（append-only/无 JVM/Java 不作产品） | `docs/programdb/design/t1-foundation-spec.md:67-75` |
| O1–O5 定义、红→绿 | `docs/programdb/rust-core-boundary-contract.md:14-28` |
| A02 边界：列义在 Java、File Bytes 归 LS-4 | `docs/programdb/inventory/2026-12-14-ls1-memory.md:12,35` |
| V3 版本/表名/列号/类型/子类型/schema | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java:35-70` |
| V3 构造/maxSubBlockSize | 同上 `:82-108`；`MemoryMapDBAdapter.java:82-86` |
| V3 `createMemoryBlockRecord` 只写列0/3/4/5/6 | `MemoryMapDBAdapterV3.java:378-387`；`getSegment :399-404` |
| V3 `updateBlockRecord` / `updateSubBlockRecord` / delete | 同上 `:328-347` |
| V3 `createSubBlockRecord` key 独立 + 六列赋值 | 同上 `:362-376` |
| V3 `createInitializedBlock` 切分 + 取消清理 | 同上 `:164-200`；`createBufferSubBlock :431-437`；`createBuffer :439-451` |
| V3 DBBuffer/uninit/split/FileBytes/mapped 子块写入 | 同上 `:221-239,241-256,258-274,289-307,309-326` |
| V3 `refreshMemory`/`getSubBlockMap`/`createSubBlock` 分派 | 同上 `:115-146,389-397,412-429` |
| Data1/Data2 Javadoc 逐类型语义 | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapter.java:49-71` |
| BUFFER Data1 读 | `BufferSubMemoryBlock.java:31-35,43-50` |
| FILE_BYTES Data1/Data2 读/写/split | `FileBytesSubMemoryBlock.java:32-36,155-168`；`MemoryMapDBAdapterV3.java:299-300` |
| MAPPED Data1/Data2 读 | `ByteMappedSubMemoryBlock.java:43-44`；`BitMappedSubMemoryBlock.java:39` |
| File Bytes 双链列与造链 | `FileBytesAdapter.java:36-40`；`FileBytesAdapterV0.java:32-45,75-93,145-159`；`FileBytes.java:60-79`；`MemoryMapDB.java:2110-2118` |
| V2 列/只读 | `MemoryMapDBAdapterV2.java:32-44,57-64,88-111,153-233`；`MemoryMapDBAdapter.java:100-128` |
| V0 列/只读 | `MemoryMapDBAdapterV0.java:34-52,60-76,119-174,199-278` |
| 字段类型码与 BE 编码 | `Ghidra/Framework/DB/src/main/java/db/Field.java:63-105`；`ByteField.java:180-196`；`IntField.java:170-197`；`LongField.java:174-193`；`StringField.java:40,92-114` |
| body 编解码（key 不在 body） | `DBRecordCodec.java:79-117,176-194`；`DBRecord.java:44-64,458-477`；`Schema.java:529-531` |
| 表 ABI：open/get/put/delete/shape/alloc_key/bind_master/fieldkey | `native/ghidra-native/src/db/ffi_table.rs:209-262,495-503,578-599,853,1802,1889-1907,1930,880-974` |
| 内存域错误码/GnMemSub/MemStore/SubKind | `native/ghidra-native/src/db/ffi_mem.rs:182-208,224-257,274-307`；`mem.rs:33-74,96-129` |
| 已导出镜像 ABI | `ffi_mem.rs:621,632,647,893,1044,1242,1301,1384` |
| ABI 版本纪律 | `native/ghidra-native/src/lib.rs:24-41` |
| 无 JVM 夹具/测试 | `native/ghidra-native/tests/mem_rows_no_jvm.rs:1-13,18-57`；`MemoryBlockRecordDiffTest.java:86-94,101-160,196-213` |
| 既有债务（不迁移项） | `docs/programdb/design/l2-slice-memory-design.md:418-441` |
