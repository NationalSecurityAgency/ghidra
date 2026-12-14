# G7 片设计：字段键表的更新就地改写与 chained 体写形态

> 片编号：G7（阻塞项 A02「字段键表的更新就地改写与 chained 体写形态」）
> 规格与契约来源：`docs/programdb/design/t1-foundation-spec.md` §1.1（A02 行，第 32 行）、§3（G7 行，第 63 行）、§4（出口判据，第 67–75 行）；`docs/programdb/rust-core-boundary-contract.md` §1.2（第 26–28 行）、§1.4（第 44 行起）、§10（第 243 行起）。
> 状态：草案（骨架先行，证据后补）。所有行号均为当前仓库快照，引用格式为 `文件:行号`。
> 纪律：本文只读代码、不写代码、不跑 cargo、不改其它文件、不改开关默认、不改 `.gbf` 字节布局。

---

## 1. 现状：三类被拒情形

字段键写路径的公共入口与错误映射集中在 `native/ghidra-native/src/db/btree/engine.rs`：

- `put_fieldkey_body`（`engine.rs:943–949`）与 `delete_fieldkey_body`（`engine.rs:953–955`）都转到 `fieldkey_write(table, key, Some(body) / None)`（第 948、954 行）。
- `fieldkey_write` 定义在 `engine.rs:1091`。
- 统一的叶子写错误 → 错误码映射 `map_write_err` 在 `engine.rs:1173–1183`，由 `illegal()`（`engine.rs:933–936`，置 `GN_E_ILLEGAL_ARG`）与 `internal()`（`engine.rs:139–141`，置 `GN_E_INTERNAL`）落码。
- FFI 对外入口：`gn_table_put_fieldkey`（`native/ghidra-native/src/db/ffi_table.rs:889–939`，注释块第 883–886 行）、`gn_table_delete_fieldkey`（`ffi_table.rs:944–983`）；二者把 `table::put_fieldkey_body` / `table::delete_fieldkey_body` 的返回值原样透传（第 928、972 行）。
- 注意：`native/ghidra-native/src/db/table.rs:560–573` 是**内存/扁平引擎**的桩，任何字段键操作都直接 `Err(illegal("field-key tables need the persistent engine"))` → `GN_E_ILLEGAL_ARG`。即字段键表只在持久引擎可用，这与三类拒绝无关但会影响测试选型。

逐类情形：

| 情形 | 判定位置 | 触发路径 | 返回错误码 | 消息文本 |
|---|---|---|---|---|
| **已存在键更新** | 映射 `engine.rs:1176`（`W::Exists`）；触发 `engine.rs:1351`（`Err(W::Exists) => abort_err!(...)`）与 `engine.rs:1600–1602`（分裂后比较 `Ordering::Equal => abort_err!(...)`） | 插入函数 `insert_var_key` / `insert_fixed_key`（`engine.rs:1284`、`1289`）遇到同键返回 `W::Exists`，写入被当作纯 insert，不做就地改写 | `GN_E_ILLEGAL_ARG` | `field-key update pending (insert-only)` |
| **chained 体（大字段体/间接体）** | 映射 `engine.rs:1177`（`W::TooLarge`）、`engine.rs:1178`（`W::Indirect`） | 由插入函数返回；注释 `engine.rs:940–941`「chained bodies still refuse」、`ffi_table.rs:885`「…and chained bodies refuse for now」 | `GN_E_ILLEGAL_ARG` | `field-key body too large for inline storage` / `field-key indirect body unsupported` |
| **页满分裂（split）** | 映射字符串仍在 `engine.rs:1175`（`W::Full` → `field-key leaf full (split pending)`，`GN_E_ILLEGAL_ARG`）；注释 `engine.rs:940–941`、`ffi_table.rs:883–885` 仍称 split 拒绝 | **但主写循环已实现分裂**：叶分裂在 `engine.rs:1352–1613`（`W::Full` 分支，`split_var_leaf` / `split_fixed_leaf` 见第 1365、1372 行），内部分裂在 `engine.rs:1475–1578`（`split_var_interior` / `split_fixed_interior` 见第 1489、1494 行） | 若 `W::Full` 真流到 `map_write_err` 则为 `GN_E_ILLEGAL_ARG`；正常路径下已内联处理，不再对外拒绝 | `field-key leaf full (split pending)` |

**split 结论（写实）**：文档注释（`engine.rs:940–941`、`ffi_table.rs:883–885`）与 `map_write_err` 的消息（`engine.rs:1175`）**仍把 split 描述为“待办/拒绝”，但这是滞后表述**；当前 `fieldkey_write` 的写循环**已经实现**叶级满页分裂（`engine.rs:1352–1613`：`split_var_leaf :1365`、`split_fixed_leaf :1372`）与内部节点分裂（`engine.rs:1475–1578`：`split_var_interior :1489`、`split_fixed_interior :1494`），含兄弟链与 separator 向上插入。因此本文按“**代码已实现分裂、注释滞后**”记录；是否仍有某条边界路径把 `W::Full` 暴露到 `map_write_err`，留待 §5 红测 4 实测确认，不为制造“红”而回退已实现逻辑。

另需记录：写入口在 `engine.rs:1172` 无条件 `view_epoch = view_epoch.wrapping_add(1)`，注释（`engine.rs:941–942`）明确“被拒的写仍计入 may have moved”。这是写操作（含被拒写）的**可观察副作用**，影响 O4/O1 判据。

---

## 2. Java oracle 语义

> 路径已更正：表引擎不在 `Ghidra/Features/Base/...`，而在 **`Ghidra/Framework/DB/src/main/java/db/`**。本节证据均取自该包下的 `Table.java`、`VarKeyRecordNode.java`、`FixedKeyRecordNode.java`、`FixedKeyVarRecNode.java`、`FixedKeyFixedRecNode.java`、`RecordNode.java`、`FieldKeyRecordNode.java`、`VarKeyNode.java`、`FixedKeyNode.java`、`ChainedBuffer.java`、`NativeChainedBackend.java`、`NativeFieldKeyTable.java`，引用格式 `类名.方法名:行号`（文件均在 `Ghidra/Framework/DB/src/main/java/db/` 下）。

### 2.1 三个问题的直接答案

| 问题 | 结论 | 关键证据 |
|---|---|---|
| ① 已存在键更新：就地改写还是删除+重插？ | **先尝试就地改写；放不下时回退为删除+重插**。字段键叶的 `putRecord` 遇到同键走 `updateRecord`，而不是先 delete 再 put；`updateRecord` 容量够则原地搬移/复用 chained 并写入，容量不够才 `deleteRecord(key,null).getLeafNode(key).putRecord(record,null)`。定长记录叶永远就地覆盖。 | `VarKeyRecordNode.putRecord:299–311`、`VarKeyRecordNode.updateRecord:672,708–720,723–725`；`FixedKeyVarRecNode.updateRecord:282,314–326,328–331`；`FixedKeyFixedRecNode.updateRecord:146–150`；`FixedKeyRecordNode.putRecord:331,336–343` |
| ② 体超过内联阈值：阈值、链节点布局、间接指针在哪？ | 阈值是 **“每节点至少 4 条记录”** 的字节公式（变长键与定长键略有不同）；超限后叶内只保留一个 **4 字节 chained buffer id**，chained 节点由 `ChainedBuffer` 拥有：单 data node 或 index node + data nodes；indirect 标志在条目的独立 flag 字节，id 写在原 body 位置。 | `VarKeyRecordNode.updateRecord:682–698`、`insertRecord:745–777`；`FixedKeyVarRecNode.updateRecord:289–305`、`insertRecord:348–382`；`ChainedBuffer` 类注释 `:27–59`、构造 `:162–213`、`createIndex:890–895`；`NativeChainedBackend` 类注释 `:30–44` |
| ③ 分裂阈值与父级更新顺序？ | 叶插入条目前先判剩余空间：不够且是最大键则**追加新叶**，否则**先分裂叶再从根重做插入**；内部节点满则分裂并向上插入 separator。顺序固定为：建新叶/新内部节点并链接兄弟 → 搬移数据（`splitData`）→ `parent.insert(...)` 或建新根 → 若新条目成为索引 0，沿父链 `keyChanged` 传播；根 id 由 `Table.putFieldKeyRecord` 写回。 | `VarKeyRecordNode.putRecord:313–336`、`split:237–262`、`getSplitIndex:611–632`、`splitData:639–663`；`FixedKeyRecordNode.putRecord:345–368`、`split:223–248`；`VarKeyInteriorNode.insert:508–518,530–545`、`split:557–592`；`FixedKeyInteriorNode.insert:351–370`、`split:380–404`；`Table.putFieldKeyRecord:1454–1462` |

### 2.2 逐条证据

**（1）更新已存在键。**

- `Table.putRecord:1316` 按存储形态分派：native storage → `putNativeRecord:1324`，long key → `putLongKeyRecord:1327`，否则 → `putFieldKeyRecord:1330`（字段键表走后者）。
- `Table.putFieldKeyRecord:1436–1457`：建立/取得根，`leaf = rootNode.getLeafNode(recKey)`（第 1456 行），`rootNode = leaf.putRecord(record, isIndexed ? this : null)`（第 1457 行），仅当根 id 变化才写回 table record（第 1458–1462 行）；`recordCount` 由 `nodeMgr.releaseNodes()` 的增量更新（第 1467–1475 行）；字段键表**不跟踪 maximumKey**（第 1464 行）。
- 接口契约：`FieldKeyRecordNode.putRecord:42` 明确是 “Insert or Update a record”。
- 变长键叶 `VarKeyRecordNode.putRecord:299–311`：`getKeyIndex(key) >= 0` 时先回调 `table.updatedRecord(...)`（第 307 行；该回调只维护二级索引，见 `Table.updatedRecord:476–487`，**不是**记录写策略），然后 `updateRecord(index, record)`（第 309 行）并直接返回其根（第 310 行）。
  - `VarKeyRecordNode.updateRecord:672–721`：同长/变长但放得下时（`len <= getFreeSpace() + oldLen`，第 708 行）按 `dataShift = oldLen - len` 搬移其余记录并原地写入（第 711–719 行），返回当前根（第 720 行）。
  - 放不下时 `VarKeyRecordNode.updateRecord:723–725`：`deleteRecord(key, null).getLeafNode(key).putRecord(record, null)` —— 这才是 Java 的删除+重插回退，**仅在就地放不下时发生**。
- 定长键叶：`FixedKeyRecordNode.putRecord:331–343` 同键 → `updatedRecord`（第 339 行）→ `updateRecord(index, record)`（第 341 行）。其中：
  - `FixedKeyVarRecNode.updateRecord:282–326` 与变长键叶同构（就地条件 `:314`，回退 `:328–331`）；
  - `FixedKeyFixedRecNode.updateRecord:146–150` 直接 `record.write(buffer, getRecordOffset(index) + keySize)`，定长记录永远就地覆盖。
- 结论（对 O1）：Rust 必须复刻“**优先就地、放不下才删除+重插**”的两段式行为；不能把更新一律实现为删除+重插，也不能一律强制就地。

**（2）大字段体串链。**

- 阈值公式（min 4 records per node，源码注释）：
  - 变长键：`VarKeyRecordNode.updateRecord:682` 与 `insertRecord:745` 均为 `((buffer.length() - HEADER_SIZE) >> 2) - ENTRY_SIZE - keyLen`；其中 `HEADER_SIZE = VARKEY_NODE_HEADER_SIZE + 2 * ID_SIZE`（`VarKeyRecordNode:47`）、`ENTRY_SIZE = OFFSET_SIZE + INDIRECT_OPTION_SIZE`（`:52`，即 4+1=5 字节，见 `:43–45`）、`keyLen = key.length()`（`:675`）。判定 `useIndirect = len > maxRecordLength`（`:684`、`:746`）。
  - 定长键变长记录：`FixedKeyVarRecNode.updateRecord:289` 与 `insertRecord:348` 均为 `((buffer.length() - HEADER_SIZE) >> 2) - entrySize`，`entrySize = keySize + OFFSET_SIZE(4) + INDIRECT_OPTION_SIZE(1)`（`:60`、`:74`），`HEADER_SIZE = RECORD_LEAF_HEADER_SIZE`（`:41`；`FixedKeyRecordNode.RECORD_LEAF_HEADER_SIZE = FIXEDKEY_NODE_HEADER_SIZE + 2*ID_SIZE`，`:42`）。判定 `:291`、`:349`。
  - 定长键定长记录无 chained：`FixedKeyFixedRecNode.updateRecord:146–150` 原地写满固定长度；`insertRecord:125–142` 仅检查 `keyCount == (buffer.length() - HEADER_SIZE) / entrySize`（第 130 行）。
- 叶内间接形态：
  - 变长键叶条目槽 = `HEADER_SIZE + index*ENTRY_SIZE` 存 key 偏移（`VarKeyRecordNode:466–467`），`HEADER_SIZE + OFFSET_SIZE + index*ENTRY_SIZE` 存 indirect flag（`:504–505` 读、`:513–515` 写）；超限时 `len = 4`（`:688`、`:748`），id 写在原 body 位置：更新路径 `buffer.putInt(offset + keyLen + oldLen - 4, chainedBuffer.getId())`（`:697`，注释承认假设 old len > 4），插入路径 `buffer.putInt(offset + keyLen, chainedBuffer.getId())`（`:771`）；读回走 `new ChainedBuffer(nodeMgr.getBufferMgr(), bufId)`（`:580–583`），`getRecordOffset` 对 indirect 返回负 buffer id（`:592–597`）。
  - 定长键变长记录叶布局见 `FixedKeyVarRecNode` 类注释 `:28–38`（`IndFlag` 在 `:36–37`），flag 读写在 `:112–123`，id 位置为 `offset + oldLen - 4`（更新，`:303`）或 `offset`（插入，`:376`），读回在 `:197–200` / `:210–212`。
  - 更新时若已是 indirect，**复用**原 chain 并改尺寸：`VarKeyRecordNode.updateRecord:690–693` / `FixedKeyVarRecNode.updateRecord:297–300` 构造 `ChainedBuffer(mgr, id)` 后 `setSize(record.length(), false)`；不再 indirect 时删除 chain（`VarKeyRecordNode:702–704`、`FixedKeyVarRecNode:308–310`）。
- chain 节点布局（`ChainedBuffer` 类注释 `:27–59`）：
  - 非索引 data node：`| 9 (1) | Obfuscation/DataLength(4) | Data ... |`（`:39–41`）；索引 data node：`| 9 (1) | Data ... |`（`:42–44`）；index node：`| 8 (1) | Obfuscation/DataLength(4) | NextIndexId(4) | DataBuffer1Id(4) | ... |`（`:45–51`），DataLength 只用于第一个 index buffer（`:51`），混淆由长度字段最高位表示（`:53–55`）；上限约 2 GB（`:33–34`）。
  - 偏移常量：`NODE_TYPE_OFFSET=0`、`DATA_LENGTH_OFFSET=1`、`NEXT_INDEX_ID_OFFSET=5`、`INDEX_BASE_OFFSET=9`、`DATA_BASE_OFFSET_NONINDEXED=5`、`DATA_BASE_OFFSET_INDEXED=1`（`:88–95`）。
  - 构造：`size <= dataSpace` 时单 data node（`:197–207`，节点类型在 `:204`、长度在 `:205`），否则 `createIndex(firstBuffer)`（`:210–212`；`:890–895`）；`setSize:427–452` 长大超过 `dataSpace` 时转为 indexed（`:471–495`）。字段键叶调用的是 `new ChainedBuffer(record.length(), nodeMgr.getBufferMgr())`（`VarKeyRecordNode:769–770`），即非混淆、无未初始化数据源（对应构造 `:236–238`）。
- native 归属：`ChainedBuffer` 构造在 `!enableObfuscation && uninitializedDataSource == null` 且 BufferMgr 为 kernel 时委派给 native（`:186–192`）；`NativeChainedBackend` 类注释 `:30–37` 明确 **字节级决策（节点布局、XOR mask、索引串链、懒分配 data node）全部由内核做**，Java 实现只在非 native manager 下运行且必须 bit-identical（`:46–49`）；chain handle 缓存的 id 表在 undo/redo/recovery/外部删节点后失效（`:39–44`，`GN_E_ILLEGAL_STATE` + 重开重试一次）。这与契约 §2 把 `ChainedBuffer` 归 L0 一致，也意味着 G7 的 chained 形态必须按“内核产出的字节 == Java 实现字节”验收。

**（3）页满分裂与父级更新顺序。**

- 变长键叶：`VarKeyRecordNode.putRecord:313–323` 先 `insertRecord`；空间不足时 `VarKeyRecordNode.insertRecord:751–752` 返回 false。若插入位置是最大键则**追加新右叶**（`putRecord:325–332`，`appendLeaf:271–296`），否则**分裂叶再从根重做**（`putRecord:334–336`，注释 `:230–233` 要求分裂后从根继续）。
  - 分裂点按字节中点：`getSplitIndex:611–632`（`halfway = ((keyCount==0 ? buffer.length() : getRecordKeyOffset(keyCount-1)) + buffer.length()) / 2`，`:613–614`），搬移右半数据到新叶：`splitData:639–663`。
  - `VarKeyRecordNode.split:237–262` 顺序：建新叶并链接兄弟（`:240–244`）、修正旧右兄弟的 prev（`:246–249`）、`splitData(newLeaf)`（`:252`）、有父则 `parent.insert(newLeaf)`（`:254–256`），无父则建 `VarKeyInteriorNode` 作为新根（`:259–261`）。
- 定长键叶：`FixedKeyRecordNode.putRecord:345–368` 同构（追加 `:357–364`、分裂 `:366–368`）；`FixedKeyVarRecNode.insertRecord:354–356` / `FixedKeyFixedRecNode.insertRecord:130–131` 为空间判据；`FixedKeyVarRecNode.getSplitIndex:229–250`、`splitData:253–279`；`FixedKeyFixedRecNode.splitData:171–187` 用 `splitIndex = keyCount / 2`（`:175`）。`FixedKeyRecordNode.split:223–248` 顺序与变长键一致：链接兄弟（`:226–235`）→ `splitData`（`:238`）→ `parent.insert(newBufId, newLeaf.getKeyField(0))`（`:240–243`）或新根（`:245–247`）。
- 内部节点：`VarKeyInteriorNode.insert(VarKeyNode):508–518` 以 `(key.length() + ENTRY_SIZE) > getFreeSpace()`（`:514`）判满 → `split(newKey,newId,node)`（`:557–592`）；`FixedKeyInteriorNode.insert(int,Field):351–370` 以 `keyCount == maxKeyCount`（`:354`）判满 → `split`（`:380–404`）。两者都是先把右半 keys 移到新内部节点（`moveKeysRight`：变长 `:565`、定长 `:385`），用 `rightKey = newNode.getKeyField(0)` 决定新孩子放左还是右（变长 `:568–574`、定长 `:388–394`），再 `parent.insert(newNode)`（变长 `:577`）/ `parent.insert(newNode.getBufferId(), rightKey)`（定长 `:398`），无父则建新根（变长 `:588–590`、定长 `:402–403`）。
- 父 separator 传播顺序：新条目落在 index 0 且存在父节点时调用 `parent.keyChanged(oldKey, newKey, node)` —— 叶变长 `VarKeyRecordNode:316–318`（用 `getKeyField(1)` 作旧值）、叶定长 `FixedKeyRecordNode:348–350`、内部变长 `VarKeyInteriorNode.insert:541–543`、内部定长 `FixedKeyInteriorNode.insert:365–367`；`VarKeyInteriorNode.keyChanged:424–442` 自身溢出时再 `split` 并向上递归（`:434`、`:442`）。根 id 最终由 `Table.putFieldKeyRecord:1457–1462` 写回，`releaseNodes` 增量更新 `recordCount`（`:1467–1475`）。
- `RecordNode.getRecordOffset:32` 的接口注释明确：正数为页内偏移，负数为“专用 buffer 中的间接存储 bufferID”，与上述 flag+id 形态一致。

### 2.3 Java 侧 native 适配层（只约束返回码，不定义 body 写形态）

- `NativeFieldKeyTable.put(byte[]):133–146` 把整个 key 编码 `[len][value][pk]` 作为 keyBytes 传入 `gn_table_put_fieldkey`，**body 指针为 `MemorySegment.NULL`、长度 0**（`:137–138`；类注释 `:43–44` 说明这些索引记录 body 恒为空），调用 `check(loader, rc, "gn_table_put_fieldkey")`（`:143`）后回写 `rootBufferId`（`:144`）。
- `check:207–210`：`rc != GN_OK(0)` 即抛 `IOException`。`put` **没有先 delete 再 put**，也**没有对“键已存在”做任何特殊处理**：它期望 kernel 对同键 put 直接返回成功；当前 Rust 的 `GN_E_ILLEGAL_ARG`（`engine.rs:1176`）在该路径上只会变成一次 IOException/回退。
- 结论：该适配层只覆盖**空 body 的二级索引维护**（`NativeFieldKeyTable` 类注释 `:31–45`），不是带 body / chained 表的 oracle；G7 的 body、chained、split 写形态以 §2.1–2.2 的主表引擎为准，但**返回码契约必须兼顾该适配层：同键 put 不能继续拒绝**。

---

## 3. 目标行为（O1/O2 视角）

判据定义（`rust-core-boundary-contract.md:16–22`）：O1 = 同输入、同操作序列（含中间 checkpoint 与 undo）产出的 `.prp`/`.gbf` **逐字节**相同；O2 = API 返回内容与顺序（记录/键/行的返回值与迭代顺序）逐条相同。G7 映射 O1/O2（`t1-foundation-spec.md:70`）。

**就地改写 vs 删除+重插的字节层差异是否可观察**：可观察。两者在以下层面会产生不同字节：

1. **槽位/页内布局**：同长就地覆盖只改 body 字节，节点头、key 计数、槽位顺序不变；删除+重插会触发槽内搬移与计数变化，可能改变页内字节排布。
2. **buffer id / root 分配**：删除+重插在“删空非根叶”时会触发 `engine.rs:1636–1638` 的 `illegal("field-key leaf removal pending")`；若删空根叶再插回则可能走 `engine.rs:1198–1225` 新建根叶（`alloc_zeroed`），改变 root buffer id 与文件分配，属 O1 差异。
3. **view_epoch**：`engine.rs:1172` 每次写（含被拒）都递增，属于 O4/可观察状态面；删除+重插是两次写、就地是一次写，epoch 增量不同。
4. **separator 传播**：`engine.rs:1298–1342` 在首键变化时沿 `child_idx == 0` 链更新父 separator；两种策略对首键的影响不同，可能改变内部节点字节。

**是否要求与 Java 产物逐字节一致**：是。契约 §1.1 O1（`rust-core-boundary-contract.md:18`）与 §6.1 逐字节 golden（第 205 行）要求同序列产物完全相同；`t1-foundation-spec.md:71` 同时要求不改 `.gbf` 布局。因此 G7 必须复刻 Java 的实际写形态，不能仅满足“语义等价”。**Java 的实际写形态已由 §2 取证**，目标形态据此定稿如下（不再“待 oracle 确认”）：

**目标写形态（由 §2 Java 证据推出）**：

| 情形 | Java 行为（oracle） | Rust 目标 |
|---|---|---|
| 同键更新，页内放得下 | **就地改写**：变长叶按 `dataShift` 搬移其余记录后原地写 body（`VarKeyRecordNode.updateRecord:708–720`）；定长记录叶直接覆盖（`FixedKeyFixedRecNode.updateRecord:146–150`）；不重建节点、不动 root | 同左：同长/变长内联更新走原地覆盖/页内搬移，禁止无条件 delete+put |
| 同键更新，页内放不下 | **删除+重插回退**：`deleteRecord(key,null).getLeafNode(key).putRecord(record,null)`（`VarKeyRecordNode.updateRecord:723–725`；定长键变长记录同构 `FixedKeyVarRecNode.updateRecord:328–331`） | 复刻该回退，且必须与 Java 同序产生相同的叶分裂/根新建副作用 |
| body 超过内联阈值 | **转 chained**：叶内只留 4 字节 chain id + 1 字节 indirect flag；已有 chain 则复用并 `setSize`（`VarKeyRecordNode.updateRecord:690–693`、`:697–698`；`FixedKeyVarRecNode.updateRecord:297–305`） | 按 `ChainedBuffer` 布局写链（§2.2(2)），复用/新建/删除 chain 的时机与 Java 一致 |
| 页满 | **叶**：最大键追加新叶，否则先分裂再从根重做（`VarKeyRecordNode.putRecord:325–336`；`FixedKeyRecordNode.putRecord:357–368`）；**内部**：`keyCount==maxKeyCount` 或 `(key.length()+ENTRY_SIZE)>getFreeSpace()` 时分裂并向上插 separator（`FixedKeyInteriorNode.insert:351–370`、`VarKeyInteriorNode.insert:508–518`） | 现有实现（`engine.rs:1352–1613`、`1475–1578`）作为基线保留，按 Java 的 split 点与父级更新顺序对拍；不为“补齐”重写已实现逻辑 |

- 已存在键：写入应成功并返回新 body（O2），且文件字节与 Java 同序列一致（O1）；当前拒绝（`GN_E_ILLEGAL_ARG`）为错误状态，必须先红。
- chained 体：超出内联阈值的 body 应走 chained buffer 写形态，保持可读、可 undo；当前 `W::TooLarge` / `W::Indirect` 拒绝为错误状态。注意 native 路径下 chain 字节由内核产出（`NativeChainedBackend:34–37` 要求与 Java 实现 bit-identical），故 O1 验收的是“内核 chain 字节 == Java chain 字节”，而非 Java 侧再写一遍。
- split：现有实现（`engine.rs:1352–1613`、`1475–1578`）作为基线保留，需与 Java 分裂口径对拍；不接受为了“补齐”而重写已关账的分裂逻辑。

---

## 4. ABI 与格式影响

- **不改 `.gbf` 字节布局**：`rust-core-boundary-contract.md:250`（§10 共同不变量 1）、`t1-foundation-spec.md:71`（§4 第 3 条）为硬约束。就地改写与 chained 体写都必须沿用现有字段键节点格式（变长叶 type 4 / 定长叶 type 7 / 内部 type 3、5，见 `engine.rs:1129–1156`），不得引入新节点类型或新页格式。
- **是否需新导出**：现有 `gn_table_put_fieldkey`（`ffi_table.rs:889`）与 `gn_table_delete_fieldkey`（`ffi_table.rs:944`）已覆盖“按字节键写 body / 删键”的入参形态（`key`/`key_len`、`body`/`body_len`、`out_root_buffer_id`、`out_inserted`/`out_deleted`）。就地改写与 chained 体写若仍复用“一个 key + 一段 body”的语义，**不需要新导出**；仅在需要暴露 chained buffer 的显式句柄/阈值配置等新能力时才扩 ABI，且必须 **append-only**：既有导出与结构体逐字节不变（契约 §10.1 第 281 行的 `gn_table_get_shape` 纪律，`t1-foundation-spec.md:71`、`engine.rs` 所在 §4 第 3 条）。本文当前结论：**优先零新导出；若扩则 append-only**。
- **ABI 稳定面**：错误码继续走现有 `GN_E_ILLEGAL_ARG` / `GN_E_INTERNAL`（`engine.rs:933–936`、`139–141`），不改变 `ffi_table.rs:928/972` 的透传契约；`gn_table_put_fieldkey` / `delete` 的 out 参数语义（成功写 root 与 inserted/deleted 标志，失败由 ffi_body 返回码表达，`ffi_table.rs:929–937`、`973–981`）保持不变。
- **chained buffer 归属**：契约 §2（`rust-core-boundary-contract.md:76`）把 `ChainedBuffer` 列入 L0 内核所有权，因此 chained 体写形态在内核侧完成，不经 Java、不新增写者（§10 共同不变量 3，第 253 行）。

---

## 5. 红测清单（先红后绿）

判据来源：契约 §1.2 `rust-core-boundary-contract.md:26–28`（用例先失败、落地后转绿）与 §6（第 203–209 行）。以下 5 例在“当前代码”下先跑出失败（或记录为已通过的基线项），落地后转绿。断言点均指向可观察面（O1 字节 / O2 返回 / O4 epoch / 错误码），并以 §2 的 Java oracle 作为期望来源。

| # | 用例 | 输入 | 期望（目标） | 现状为何失败 | 断言点 |
|---|---|---|---|---|---|
| 1 | **同长更新** | 插入 key K、body B（长度 n）；再 `gn_table_put_fieldkey(K, B'，len n)` | 返回成功、body 变为 B'，root/迭代顺序不变；与 Java **就地改写**同序列逐字节一致（`VarKeyRecordNode.updateRecord:708–720`；定长叶 `FixedKeyFixedRecNode.updateRecord:146–150`） | `insert_*_key` 对已存在 K 返回 `W::Exists`，`engine.rs:1351` → `GN_E_ILLEGAL_ARG`（`field-key update pending (insert-only)`，第 1176 行） | 返回 `GN_OK`；读回 body == B'；O1 与 Java golden 逐字节相同；root id 不变（对齐 `engine.rs:1349` 的 `cur_root`）；页内槽位/计数不变（Java 同长无 `dataShift`） |
| 2 | **变长更新** | 插入 K/B（n）；写 B''（m≠n，仍在内联阈值内） | 成功；按 Java `dataShift = oldLen - len` 搬移其余记录后原地写（`VarKeyRecordNode.updateRecord:711–719`）；若放不下则按 Java 回退 delete+reinsert（`:723–725`）；与 Java 一致 | 同 #1，`W::Exists` 拒绝；无变长覆盖/搬移路径 | 读回 body == B''；无 `W::Full`/`W::TooLarge` 误报（第 1175/1177 行）；O1 逐字节（分别覆盖“放得下”与“回退”两分支）；若首键变化，父 separator 按 `VarKeyRecordNode.putRecord:317` / `engine.rs:1298–1342` 更新 |
| 3 | **跨页阈值 chained** | body 长度超过 Java 内联上限 `((buffer.length()-HEADER_SIZE)>>2)-ENTRY_SIZE-keyLen`（`VarKeyRecordNode.updateRecord:682`） | 成功写入 chained 体；叶内留 4 字节 chain id + indirect flag（`:688`、`:697`、`:513–515`），chain 节点布局按 `ChainedBuffer:39–51`；可读回、可 undo | `W::TooLarge`（`engine.rs:1177`）或 `W::Indirect`（第 1178 行）→ `GN_E_ILLEGAL_ARG`，注释 `engine.rs:940–941`、`ffi_table.rs:885` 明确拒绝 | 返回 `GN_OK`；同序列后 `.gbf` 与 Java golden 逐字节相同（含 chain data/index 节点字节，`NativeChainedBackend:34–37` 要求 kernel 与 Java bit-identical）；`view_epoch` 入口只递增一次（`engine.rs:1172`）；chain 读回 body == 原写入 |
| 4 | **页满分裂** | 连续插入到某叶/内部满页（构造 Java `getSplitIndex:611–614` 的中点条件与 `VarKeyInteriorNode.insert:514` 的满判据） | 分裂成功、兄弟链与父 separator 正确、迭代顺序不变；与 Java 相同 split 点与父级更新顺序（`VarKeyRecordNode.split:237–262`、`FixedKeyInteriorNode.insert/split:351–404`） | **当前可能不失败**（分裂已在 `engine.rs:1352–1613`、`1475–1578` 实现）；仅当 `W::Full` 流到 `map_write_err`（第 1175 行）才返回 `GN_E_ILLEGAL_ARG`。需实测确认是否仍红 | 与 Java 同序列 O1 逐字节一致；叶/内部 first key separator 正确（`engine.rs:1380–1398`、`1502–1521`；Java 侧 `VarKeyRecordNode:317`、`FixedKeyInteriorNode:365–367`）；无 `W::Exists` 误报（第 1522、1600 行） |
| 5 | **更新后 undo** | checkpoint → 更新 K 的 body（分别取同长就地分支与变长回退分支）→ undo → 读回 | 回到更新前 body 与 root；字节与 Java 同序列含 undo 的产物一致（`Table.putFieldKeyRecord:1467–1475` 的 `recordCount` 回退与根写回需一并检查） | 现状更新即被拒（`GN_E_ILLEGAL_ARG`），无法构造“更新后 undo”序列；且写入口递增 epoch（`engine.rs:1172`），即使被拒也计入（第 941–942 行），需确认 undo 是否回滚该递增 | undo 后 body == 原值、root 复原；O4 可见效果与 Java 一致（`rust-core-boundary-contract.md:21`）；O1 字节一致（第 205 行）；就地分支的 epoch 增量与回退分支不同，trace 中分别记录 |

> 补充：用例 1/2/3/5 的“现状失败”均为确定性拒绝；用例 4 是**待实测的基线项**，若当前已通过则记为绿基线、仅需与 Java 对拍，不得为“制造红”而改坏已关账逻辑。用例 2/5 覆盖 Java 的两条更新分支（就地与回退），二者字节与 epoch 增量不同，必须分别建 golden。

---

## 6. 对拍方案与比较口径

按契约 §6（`rust-core-boundary-contract.md:203–209`）：

1. **逐字节 golden**：同一初始 `.prp`/`.gbf` + 同一操作序列（含 #1–#5，且中间插入 checkpoint 与 undo），分别在 Java oracle 与 Rust 内核上执行，比较产物 `.prp`/`.gbf` 逐字节相同（O1）。Java oracle 取 §2 定位的 `Ghidra/Framework/DB/src/main/java/db/`（`Table.putFieldKeyRecord:1436`、`VarKeyRecordNode.putRecord/updateRecord`、`FixedKeyVarRecNode.updateRecord`、`ChainedBuffer`）在测试树内运行（§1.3，第 30–40 行）。**注意 golden 必须用主表引擎生成，不能用 `NativeFieldKeyTable` 当 oracle**：它只维护 body 为空的二级索引（`NativeFieldKeyTable:43–44`、`:133–145`），不覆盖 body/chained 写形态。
2. **差分 trace**：逐步比较 `gn_table_put_fieldkey` / `gn_table_delete_fieldkey` 的返回码、`out_root_buffer_id`、`out_inserted`/`out_deleted`，以及字段键的迭代顺序（O2，`rust-core-boundary-contract.md:19`）。错误码对照按 §6.4 的异常分类表（第 208 行）落为可执行用例。**新增同键 put 返回码专项**：Java 适配层 `NativeFieldKeyTable.put:133–145` 不先 delete、不特判“键已存在”，`check:207–210` 只认 `GN_OK(0)`；故 Rust 的同键 put 必须返回 `GN_OK` 并写回 root，不能继续返回 `GN_E_ILLEGAL_ARG`（`engine.rs:1176`）——这是 §5 用例 1–3 的返回码基线。
3. **恢复一致性**：在分裂/更新写一半时杀进程，比较两引擎恢复结果逐字节（§6.3，第 207 行）。
4. **无 JVM 证据**：按 `t1-foundation-spec.md:72`，至少一条 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1` 用例，证明产物不经 Java 可读；与 Java oracle 对拍是**测试行为**，不构成产品能力（第 73 行，DA172）。
5. **性能护栏**：ON/OFF import 比值不得高于基线 +0.02（§6.5，第 209 行）；G7 不得因 chained 写引入显著回归。
6. **先红后绿门槛**：上述用例在当前代码上先失败（或记录绿基线），落地后转绿；O1–O5 全绿方可合入（§1.2，第 26–28 行）。

**比较口径的边界**：Java oracle 已定位在 `Ghidra/Framework/DB/src/main/java/db/`（§2），对拍脚本与 golden 生成路径明确：主表引擎 `Table.putRecord:1316 → putFieldKeyRecord:1436` 走叶的 `putRecord/updateRecord`。仍需在实现阶段注意两点：(a) `NativeFieldKeyTable` 是**空 body 索引适配层**，只能用于返回码/根 id 的交叉校验，不能当 body/chained oracle（§2.3）；(b) native 路径下 chained 字节由内核产出（`NativeChainedBackend:34–37`），对拍要比较“内核 chain 字节 vs Java `ChainedBuffer` 字节”，而不是 Java 侧再写一遍。分裂逻辑（`engine.rs:1352–1613`、`1475–1578`）作为既有实现纳入对拍，但不因对拍而重写。

---

## 7. 风险与回退 + CONTRACT 记录要点

**风险**：

- R1（高）：Java 写形态已取证（§2），但 **native 路径的 chain 字节必须 bit-identical**（`NativeChainedBackend:34–37`）；Rust 的 `ChainedBuffer` 实现若与 Java 的 data/index 节点布局（`:39–51`）或懒分配顺序有差异，O1 对拍会失败。缓解：以 `ChainedBuffer` 构造/增长（`ChainedBuffer:162–213`、`:427–453`）的逐字节 golden 为验收门槛，先对拍 chain 节点再对拍表。
- R1b（中）：`NativeFieldKeyTable.put:133–145` 期望同键 put 返回 `GN_OK`（`check:207–210` 只认 0），而当前 Rust 在 `engine.rs:1176` 返回 `GN_E_ILLEGAL_ARG`。若实现只修 body 表而漏掉空 body 索引路径，适配层会抛 IOException。缓解：§6 差分 trace 增加“同键 put 返回码”专项断言。
- R2（中）：分裂“注释滞后于代码”（§1、`engine.rs:1175` vs `1352–1613`），可能在测试里出现“以为该红却已绿”的误判；缓解：用例 4 先实测再定红绿，不修改已关账逻辑。
- R3（中）：`view_epoch` 在写入口无条件递增（`engine.rs:1172`），被拒写也计入（第 941–942 行）；就地改写（1 次写）与删除+重插（2 次写）的 epoch 增量不同，可能影响 O4。缓解：对拍 trace 中显式比较 epoch 增量与 undo 后状态。
- R4（中）：`table.rs:560–573` 的内存/扁平引擎桩拒绝所有字段键操作；测试必须选持久引擎，否则会得到无关的 `GN_E_ILLEGAL_ARG`。
- R5（低）：扩 ABI 的诱惑；纪律是优先零新导出，若扩必须 append-only（§4、`t1-foundation-spec.md:71`）。

**回退**：按契约 §10 注记（`rust-core-boundary-contract.md:256`），DA172 后“回退”仅指**测试树内关开关由 Java 路径产出对照产物**，不是产品运行时降级；产品内不得保留 Java 写者（§10 不变量 3，第 253 行；§8 禁止清单第 230 行）。本片不改开关默认（`t1-foundation-spec.md:74`），不引入第二条写者。

**`docs/programdb/evidence/rust-core/g7/CONTRACT.md` 记录要点**（按契约 §7 第 5 条，`rust-core-boundary-contract.md:219`；`t1-foundation-spec.md:75`）：

1. 搬运了什么：字段键「更新就地改写（含放不下时的 delete+reinsert 回退）」与「chained 体写」两类写形态；分裂保持既有实现（`engine.rs:1352–1613`、`1475–1578`）不重写。Java oracle 锚点：`Table.putRecord:1316`、`VarKeyRecordNode.updateRecord:672–725`、`FixedKeyVarRecNode.updateRecord:282–331`、`FixedKeyFixedRecNode.updateRecord:146–150`、`ChainedBuffer:27–59`。
2. 钉住的不变量：不改 `.gbf` 布局；ABI 零新增或 append-only；O1/O2 逐字节与顺序一致；同键 put 返回 `GN_OK`（`NativeFieldKeyTable.check:207–210`）；错误码仍为 `GN_E_ILLEGAL_ARG`/`GN_E_INTERNAL`；`view_epoch` 入口递增语义（`engine.rs:1172`）。
3. 未覆盖 / 待确认：Java 主表引擎已定位，但 native 路径 chain 字节 bit-identical 需实测（R1）；分裂是否仍红待实测（R2）；undo 对 epoch 的回滚口径待对拍（R3）；`NativeFieldKeyTable` 仅覆盖空 body 索引，不是 body/chained oracle（§2.3）。
4. 证据类型：逐字节 golden、差分 trace、恢复一致性、异常分类表、无 JVM 读取、性能护栏（§6 各条）及先红后绿记录。

---

## 不确定点

1. **Java oracle 路径**：已由 lead 核实并取证——表引擎在 `Ghidra/Framework/DB/src/main/java/db/`（不在 `Ghidra/Features/Base/...`）；「更新已存在键」「大字段体串链」「页满分裂」三项语义均已在 §2 以 `类名.方法名:行号` 给出，不再是“未找到”。
2. **split 现状矛盾**：注释（`engine.rs:940–941`、`ffi_table.rs:883–885`）与 `map_write_err`（第 1175 行）称 split 拒绝，但写循环已实现叶分裂与内部分裂（第 1352–1613、1475–1578 行）；本文按“代码已实现、注释滞后”记录（§1），是否仍有边界路径暴露 `W::Full` 需实测（R2、§5 用例 4）。
3. **阈值的具体数值**：Java 阈值是**含 `buffer.length()` 的公式**（`VarKeyRecordNode:682/745`、`FixedKeyVarRecNode:289/348`），具体字节数取决于运行时页大小与 schema（`keyLen`/`entrySize`）；本文只固定公式与常量来源（`HEADER_SIZE`/`ENTRY_SIZE` 见 `VarKeyRecordNode:47,52`、`FixedKeyVarRecNode:41–44,60`），不在文档中编造数值。红测构造超阈值 body 时按公式计算。
4. **native chain 字节的 bit-identical 验收**：`NativeChainedBackend:34–37` 要求内核复刻 Java 字节，但本片未读内核侧 `gn_chained_*` 实现；O1 能否达成取决于内核 chain 写路径，需在实现阶段对拍（R1）。
5. **undo 对 `view_epoch` 的处理**：`engine.rs:1172` 入口递增、被拒也计入（第 941–942 行），undo 是否回退该递增需与 Java 对拍确认（R3）。Java 侧 `Checkpoint`/undo 实现未在本片取证范围内，故只记录为待确认。
6. **`NativeFieldKeyTable` 的覆盖边界**：该适配层只传空 body（`:137–138`、`:43–44`），无法用它验证 body/chained 写形态；但它决定了“同键 put 必须返回 `GN_OK`”的返回码契约（`:207–210`）。两者不矛盾，实现时需同时满足。
