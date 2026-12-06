# LS-1 `mem` 片清点：字节路径、映射语义、`new byte[]` 归属

状态：**只读调查完成；代码零改动；未跑任何测量、未跑测试**。本文只登记「代码里必然成立的事实」与「必须靠测量/造判据才能定的空白」，不做性能判断。

路径前缀约定：

| 前缀 | 实际路径 |
|---|---|
| `mem/X.java` | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/X.java` |
| `db/X.java` | `Ghidra/Framework/DB/src/main/java/db/X.java` |
| `db/buffers/X.java` | `Ghidra/Framework/DB/src/main/java/db/buffers/X.java` |
| `rust/X.rs` | `native/ghidra-native/src/db/X.rs` |
| `t/X.java` | `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/X.java` |

---

## §1 清点表

### 1.1 包内 21 个类（行数为实测 `Get-Content` 计数，TOTAL 6,780）

| 类 | 行数 | 职责 | 是否直接触及 `DBBuffer` | 关键行 |
|---|---|---|---|---|
| `MemoryMapDB` | 2156 | `Memory` 实现 + `ProgramDBModule`；块集合、地址→块解析、全部字节 API 入口、锁与事件 | **否**（全文 0 次 `DBBuffer`，grep 证据） | :44、:405-426、:1244-1252、:1260-1287、:1490-1549、:471-483 |
| `MemoryBlockDB` | 740 | 一个块：逐子块循环读写、二分定位子块、split/join/convert/delete | 是（仅 `:641 adapter.createBuffer`、`:691 getBuffer()` 两处，均为结构/升级用途，非字节路径） | :40、:330、:435、:447、:486、:496、:523、:534、:475 |
| `MemoryMapDBAdapter` | 316 | 抽象工厂：列常量、版本选择、升级、块/子块记录 CRUD 的抽象面 | 是（`:132`、`:165`、`:207`、`:251`） | :31、:36-77、:79-157、:165-313 |
| `MemoryMapDBAdapterV3` | 460 | 当前版本记录编解码；按 `maxSubBlockSize` 切子块；两处造链 | 是（`:222`、`:350`、`:433`、`:439-440`、`:454-455`） | :36-70、:82-108、:165-200、:350-355、:389-397、:412-429、:439-458 |
| `MemoryMapDBAdapterV2` | 236 | 旧版本编解码 | 是（`:151`、`:185`、`:195`） | :151、:185、:195 |
| `MemoryMapDBAdapterV0` | 281 | 最旧版本编解码 | 是（`:203`、`:228`、`:240`） | :203、:228、:240 |
| `MemoryMapDBAdapterV1` | 51 | `extends MemoryMapDBAdapterV0`，只改 `VERSION = 1`，无自有存储引用 | 否（继承自 V0） | :26-27、:48-50 |
| `SubMemoryBlock` | 256 | 子块抽象（`getByte/getBytes/putByte/putBytes/join/split/isMapped/getType`） | 否（只有抽象方法） | :80、:96、:114、:129、:148、:177、:184、:215 |
| `BufferSubMemoryBlock` | 122 | 载体 = 一条 `ChainedBuffer` 链 | **是**（`final DBBuffer buf;` :29） | :29、:34、:45、:54、:62、:71、:90、:110 |
| `FileBytesSubMemoryBlock` | 124 | 载体 = 上传文件的 **layered** 视图 | 否（只持 `FileBytes`） | :27-28、:34、:45、:53、:59、:67、:107-108 |
| `ByteMappedSubMemoryBlock` | 205 | 载体 = 另一地址区间的**字节映射**视图 | 否 | :29-45、:58-75、:78-97、:100-118、:121-140、:171-198 |
| `BitMappedSubMemoryBlock` | 185 | 载体 = 另一地址区间的**位映射**视图（1 源字节 = 8 逻辑字节） | 否 | :58-63、:71-92、:95-112、:140-145、:147-158 |
| `ByteMappingScheme` | 357 | byte-mapped 的「文件偏移 ↔ 内存地址」比例编码与批量转发 | 否（只调 `Memory`/`MemoryBlock`） | :26、:32-34、:159-171、:186-207、:221-260、:273-298、:326-329 |
| `UninitializedSubMemoryBlock` | 91 | 载体 = 无；读抛/返回初始值，写抛 | 否 | :38-45、:49、:54、:59、:73-85 |
| `FileBytes` | 398 | 一个上传文件的描述 + **original/layered 两条链族**的访问 | **是**（`DBBuffer[] originalBuffers` :38、`DBBuffer[] layeredBuffers` :39） | :38-39、:51-75、:115-130、:142-198、:220-236、:266-305、:307-324、:326-362 |
| `FileBytesAdapter` | 141 | 抽象基类：`File Bytes` 表列常量、版本选择、`getBuffer`/`getBuffer(id,shadow)`、`MAX_BUF_SIZE` | **是**（`:104`、`:119`） | :33-40、:51-80、:95-96、:104-124、:126-133 |
| `FileBytesAdapterV0` | 219 | 当前版本：建 original 链族 + layered 链族 | **是**（`:78-79`、`:141`、`:149-155`、`:158-218`） | :32-45、:76-92、:141-155、:177-198 |
| `FileBytesAdapterNoTable` | 61 | 无表旧库（只读/升级用）；`createFileBytes` 抛 `UnsupportedOperationException` | 是（`:42` 返回 null） | :36-44 |
| `AddressSourceInfo` | 137 | 地址 → 字节来源（FileBytes 偏移 / mapped 源） | 否 | :30-44、:62-71、:96-104、:114-136 |
| `MemoryBlockSourceInfoDB` | 121 | 子块 ↔ 地址区间/FileBytes/mappedRange 的视图 | 否 | :45、:50、:66-71、:91-101、:104-110 |
| `MemoryBlockInputStream` | 123 | 块内容转 `InputStream` | 否（调 `block.getByte/getBytes(long)`） | :92-102、:105-121 |

### 1.2 adapter 家族（8 个类）

| 类 | 行数 | 表 | 备注 |
|---|---|---|---|
| `MemoryMapDBAdapter`（abstract） | 316 | — | `getAdapter` 只在 `CREATE`/当前版本时返回 V3：`mem/MemoryMapDBAdapter.java:79-98`；升级顺序 V2→V1→V0（`:100-115`）；`upgrade` `:117-157` |
| `MemoryMapDBAdapterV3` | 460 | `Memory Blocks`、`Sub Memory Blocks` | `VERSION` 与列定义 `:36-70`；**唯一**被写入新库的版本 |
| `MemoryMapDBAdapterV2` | 236 | 同上（旧列布局） | 只读/升级 |
| `MemoryMapDBAdapterV1` | 51 | 同上 | 只读/升级；`extends V0` |
| `MemoryMapDBAdapterV0` | 281 | 同上 | 只读/升级；`getBuffer` `:240` |
| `FileBytesAdapter`（abstract） | 141 | — | `MAX_BUF_SIZE = 1_000_000_000`（`:34`）；`getAdapter` `:51-71` |
| `FileBytesAdapterV0` | 219 | `File Bytes` | `SCHEMA` `:41-45`；列 `0..4` `:35-39` |
| `FileBytesAdapterNoTable` | 61 | 无 | 旧库占位 |

计数口径：8 个类 = **2 个抽象基类**（`MemoryMapDBAdapter`、`FileBytesAdapter`）+ **6 个具体**（`MemoryMapDBAdapterV0/V1/V2/V3`、`FileBytesAdapterV0`、`FileBytesAdapterNoTable`）。把 `MemoryMapDBAdapterV1`（51 行，只改 `VERSION = 1`，`mem/MemoryMapDBAdapterV1.java:27`）按「`V0` 的版本别名」计，则「adapter 变体」= **7**，与任务书口径一致；「21 个主类」也含这 8 个。

### 1.3 5 种子块

`SUB_TYPE` 码见 `mem/MemoryMapDBAdapterV3.java:54-58`；`SUB_INT_DATA1_COL`/`SUB_LONG_DATA2_COL` 的复用语义见 `mem/MemoryMapDBAdapter.java:49-71`。

| 子块 | 码 | 载体 | 是否持链 | `putByte` 落点 | 造/删记录 |
|---|---|---|---|---|---|
| `BitMappedSubMemoryBlock` | 0 | 另一地址区间的位平面 | 否 | `doPutByte`：`memMap.getByte` + 位掩码 + `memMap.setByte`（:147-158） | `V3:412-429` |
| `ByteMappedSubMemoryBlock` | 1 | 另一地址区间的字节平面 | 否 | `memMap.setByte(sourceAddr, b)`（:100-118） | 同上 |
| `BufferSubMemoryBlock` | 2 | **一条 `ChainedBuffer`** | **是** | `buf.putByte((int) offsetInSubBlock, b)`（:62） | 同上 + `V3:439-458` 造链 |
| `UninitializedSubMemoryBlock` | 3 | 无 | 否 | 抛 `"Attempted to write to an uninitialized block"`（:54） | 同上 |
| `FileBytesSubMemoryBlock` | 4 | `FileBytes` 的 **layered** 链族 | 否（借用别处的链） | `fileBytes.putByte(...)` → layered 链（:59、`mem/FileBytes.java:220-236`） | 同上 |

一个块 → 多条链的唯一来源是 `maxSubBlockSize`（生产值 `Memory.GBYTE`，由 `mem/MemoryMapDBAdapter.java:79-98` 在构造 V3 时传入），见 `mem/MemoryMapDBAdapterV3.java:175-179`。

---

## §2 字节路径图

### 2.1 单字节读（完整链，箭头为调用）

```
MemoryMapDB.getByte(Address)                         mem/MemoryMapDB.java:1244-1252
  └─ getBlockDB(addr)                                mem/MemoryMapDB.java:405-426
       lastBlock.contains(addr) 缓存 → binarySearch(blocks) → index-2 → block.contains(addr) 复核
  └─ MemoryBlockDB.getByte(Address)                  mem/MemoryBlockDB.java:330-333
       checkValid(); long offset = getBlockOffset(addr);  return getByte(offset);
       └─ getBlockOffset(Address)                    mem/MemoryBlockDB.java:475
  └─ MemoryBlockDB.getByte(long)                     mem/MemoryBlockDB.java:435-445
       SubMemoryBlock subBlock = getSubBlock(offset); return subBlock.getByte(offset);
       └─ getSubBlock(long)                          mem/MemoryBlockDB.java:523-532
            lastSubBlock.contains(offset) 缓存 | findBlock 二分  mem/MemoryBlockDB.java:534-549
  └─ 5 路分派（SubMemoryBlock 子类）
       ├─ BufferSubMemoryBlock.getByte                mem/BufferSubMemoryBlock.java:45
       │    return buf.getByte((int) offsetInSubBlock);
       │    └─ DBBuffer.getByte(int)                  db/DBBuffer.java:136-141
       │         synchronized (dbh) { dbh.checkIsClosed(); return buf.getByte(offset); }
       │         └─ ChainedBuffer.getByte(int)        db/ChainedBuffer.java:1078-1104
       │              [native 分支] return nativeGetByte(offset);        :1085-1087
       │                 └─ NativeChainedBackend.nativeGetByte
       │                    └─ gn_chained_get_byte(...)   rust/ffi_chained.rs:263
       │                       └─ ChainedBuffer::get_byte   rust/chained.rs:541
       │              [java 分支] BufferMgr.getBuffer(id) → DataBuffer.getByte(dataBaseOffset+off)  :1097-1098
       ├─ FileBytesSubMemoryBlock.getByte            mem/FileBytesSubMemoryBlock.java:45
       │    fileBytes.getModifiedByte(fileBytesOffset + offsetInSubBlock)
       │    └─ FileBytes.getModifiedByte(long)       mem/FileBytes.java:115-118
       │         return getByte(layeredBuffers, offset);
       │         └─ FileBytes.getByte(DBBuffer[],long)  mem/FileBytes.java:307-324
       │              maxBufferSize = buffers[0].length();  index = offset/maxBufferSize
       │              return buffers[dbBufferIndex].getByte(localOffset)
       │              └─ DBBuffer.getByte → ChainedBuffer.getByte  （同上）
       ├─ ByteMappedSubMemoryBlock.getByte           mem/ByteMappedSubMemoryBlock.java:58-75
       │    sourceAddr = byteMappingScheme.getMappedSourceAddress(mappedAddress, offsetInSubBlock);
       │    return memMap.getByte(sourceAddr);        ← **重入 MemoryMapDB 顶层**（再从 §2.1 开头走一遍）
       ├─ BitMappedSubMemoryBlock.getByte            mem/BitMappedSubMemoryBlock.java:58-63
       │    getBitOverlayByte → memMap.getByte(mappedAddress + offset/8)  :140-145
       │    ← **重入 MemoryMapDB 顶层**
       └─ UninitializedSubMemoryBlock.getByte        mem/UninitializedSubMemoryBlock.java:38-45
            offset 越界 → IllegalArgumentException；否则 throw MemoryAccessException(...)   ← 不触盘
```

### 2.2 批量读

```
MemoryMapDB.getBytes(Address,byte[],int,int)          mem/MemoryMapDB.java:1260-1287（无锁）
  while (numRead < size) { addr = addr.addNoWrap(lastRead); block = getBlock(addr);
    if (block == null) break;                                   ← 静默短读
    if (block.isInitialized() || block.isMapped()) lastRead = block.getBytes(addr, dest, numRead+dIndex, size-numRead);
    else break; numRead += lastRead; }
  if (numRead == 0 && size > 0) throw MemoryAccessException("Unable to read bytes at " + addr)   :1283-1285

  └─ MemoryBlockDB.getBytes(long,byte[],int,int)      mem/MemoryBlockDB.java:447-473
       len = (int) Math.min(len, length - offset);                                 :456
       while (totalCopied < len) { subBlock = getSubBlock(offset + totalCopied);
         totalCopied += subBlock.getBytes(offset + totalCopied, b, off + totalCopied, len - totalCopied); }
```

各子块 `getBytes` 的载体落点：`BufferSubMemoryBlock:54 buf.get(...)`；`FileBytesSubMemoryBlock:53 fileBytes.getModifiedBytes(...)`（→ `mem/FileBytes.java:326-362` 跨 `maxBufferSize` 循环）；`ByteMapped:78-97` → `ByteMappingScheme.getBytes(...)`（`mem/ByteMappingScheme.java:221-260`）；`BitMapped:71-92` 逐字节 8× 放大；`Uninitialized:49` 抛。

### 2.3 写

```
MemoryMapDB.setByte(Address,byte)                     mem/MemoryMapDB.java:1490-1501   lock.write()
MemoryMapDB.setBytes(Address,byte[],int,int)          mem/MemoryMapDB.java:1508-1549   lock.write()，两遍循环（先只校验、后写）
  └─ MemoryBlockDB.putByte(Address,byte)              mem/MemoryBlockDB.java:350-358
       lock.write(); checkValid(); memMap.checkMemoryWrite(this, addr, 1);
       putByte(offset, b); memMap.fireBytesChanged(addr, 1);
  └─ MemoryBlockDB.putBytes(Address,byte[],int,int)   mem/MemoryBlockDB.java:366-378（checkMemoryWrite(this, addr, len)）
  └─ putByte(long)/putBytes(long)                     mem/MemoryBlockDB.java:486-494 / 496-521（逐子块循环，同 §2.2）
  └─ 子块：Buffer → buf.putByte/put :62/:71 ；FileBytes → fileBytes.putByte/putBytes :59/:67
           ByteMapped → memMap.setByte :100 ；BitMapped → doPutByte（读改写）:147-158
           Uninitialized → throw :54
  └─ fireBytesChanged(Address,int)                    mem/MemoryMapDB.java:471-483
       program.getCodeManager().memoryChanged(addr, end); program.setChanged(MEMORY_BYTES_CHANGED, addr, end, null, null);
```

### 2.4 旁路清单（关键：**没有存储旁路**）

把全包 `DBBuffer` 的 54 处引用（grep 结果）按用途分完，结论：

1. **字节读写没有一条绕过 `DBBuffer`**。`MemoryBlockDB` 的 5 个入口（:330/:337/:342/:435/:447）以及写侧（:350/:366/:486/:496）全部收口到 `SubMemoryBlock`，而 4 种有字节的载体中 2 种（Buffer、FileBytes）直接落到 `DBBuffer.getByte/get/putByte/put`。
2. **两种 mapped 子块不是旁路，而是重入**：`ByteMappedSubMemoryBlock.java:67` 与 `BitMappedSubMemoryBlock.java:143` 调的是 `memMap.getByte(...)`（= `MemoryMapDB`），最终仍会落到某个 Buffer/FileBytes 子块。`ioPending` 是这条重入链的防环位，但**至少两处构造了异常却没抛**（`mem/ByteMappedSubMemoryBlock.java:60-62`、`mem/BitMappedSubMemoryBlock.java:121-123`：`new MemoryAccessException("Cyclic Access");` 单独成句、异常对象被丢弃）。
3. **`InputStream` 只出现在写入方向的数据源**，不是读旁路：`mem/MemoryMapDBAdapterV3.java:439-451`（`createBuffer(long,InputStream)` → `handle.createBuffer((int) length)` + `buf.fill(is)`）与 `mem/FileBytesAdapterV0.java:196-200`（`buffer.fill(mis)`）。字节仍然穿过 `DBBuffer.fill` → `ChainedBuffer.fill(InputStream)`（`db/ChainedBuffer.java:1331-1377`）。
4. **`UninitializedSubMemoryBlock` 不产生字节**，也没有载体。
5. `MemoryMapDB.java` 全文 **0 次** `DBBuffer` —— 它只是「地址 → 块 → 调块」的调度层。

### 2.5 `FileBytes` 的 original / layered 是否共享页

**不共享页；共享的是「未写页的读穿透」。**

- 建链：`mem/FileBytesAdapterV0.java:149-155` `layeredBuffers[i] = handle.createBuffer(buffers[i]);` → `db/DBHandle.java:1026-1030` `new ChainedBuffer(shadowBuffer.length(), true, shadowBuffer.buf, 0, bufferMgr)`，即把 original 链当 **`uninitializedDataSource`**。
- 读穿透点：`db/ChainedBuffer.java:1003-1009`（批量）与 `:1092-1094`（单字节）——只有该数据节点 id `< 0`（从未写过）时才去 `uninitializedDataSource.get(...)`。
- 重新打开：`mem/FileBytes.java:72` `adapter.getBuffer(bufferIds[i], originalBuffers[i])` → `db/DBHandle.java:1056-1059` `new ChainedBuffer(bufferMgr, id, shadowBuffer.buf, 0)`。
- 写：`mem/FileBytes.java:220-236` 与 `:266-305` **只写 `layeredBuffers`**；原文链那份字节从此不可变，`getOriginalByte` 才能读回旧值（`:127-130`）。

=> 首次写之后，被写过的页在盘上有两份，未写过的页只有一份。

---

## §3 三件事的结论

### 3.1 `MemoryBlockDB` 的字节读写是否全程经过 `DBBuffer`

**是，全程经过，没有旁路。** 五条入口逐一跟到底：`getByte(Address)`（`mem/MemoryBlockDB.java:330-333`）→ `getByte(long)`（:435-445）→ `getSubBlock(offset)`（:523-532，命中 `lastSubBlock` 缓存否则二分 `findBlock` :534-549）→ `BufferSubMemoryBlock.getByte`（`mem/BufferSubMemoryBlock.java:45`）→ `DBBuffer.getByte`（`db/DBBuffer.java:136-141`）→ `ChainedBuffer.getByte`（`db/ChainedBuffer.java:1078-1104`）。批量版走同一分派（:447-473 → `BufferSubMemoryBlock:54`）。`FileBytesSubMemoryBlock` 读的**不是** `DBBuffer` 而是 `FileBytes`（`mem/FileBytesSubMemoryBlock.java:45` → `mem/FileBytes.java:115-118`），但 `FileBytes` 内部立刻落到自己的 `layeredBuffers` 数组（`mem/FileBytes.java:307-324`），也就是**另一族 `DBBuffer`**；两族不共享页，只靠 `uninitializedDataSource` 做未写页的读穿透（§2.5）。

> **对详细设计的直接后果**：LS-1 的 Rust 边界不能画在 `DBBuffer` 之上再自己造页访问，也不能画在 `memory.setBytes` 这一层——因为存储侧已经被 C1 吃掉、而且 `ChainedBuffer` 之下**已经有** native FFM 后端（§4.3），mem 片真正可下沉的只有「地址 → (链, 链内偏移)」的算术与段循环；并且任何下沉版都必须同时持有 `FileBytes` 的 **layered 视图**（写要落 `layeredBuffers`、`getOriginalByte` 要落 `originalBuffers`），否则会静默读到旧字节，把 `t/MemBlockDBTest.java` 里依赖「原值/改值并存」的用例打挂（**具体是哪个用例未查**，见 §5-12）。

### 3.2 `ByteMappingScheme` 的语义与设计约束

映射规则（**纯算术，无状态**）：

```java
// mem/ByteMappingScheme.java:159-171
public Address getMappedSourceAddress(Address mappedAddress, long offsetInSubBlock) {
    long sourceOffset = (mappedSourceByteCount * (offsetInSubBlock / mappedByteCount))
                      + (offsetInSubBlock % mappedByteCount);
    return mappedAddress.addNoWrap(sourceOffset);
}
```

- 比例编码：`(schemeDestByteCount << 7) | (schemeSrcByteCount & 0x7F)`（`mem/ByteMappingScheme.java:326-329`），`0` 表示 1:1（同文件 :44-49、:113-119），校验限 `1..0x7F` 且 dest ≤ src，非法抛 `"invalid byte mapping ratio: " + d + ":" + s`（:307-314）。三个字段全是 `final int`（:32-34），来源是 `Sub Memory Blocks` 记录的 `SUB_INT_DATA1_COL`（`mem/ByteMappedSubMemoryBlock.java:44-45`）。
- **`BitMappedSubMemoryBlock` 根本不使用 `ByteMappingScheme`**：位序硬编码为 `/8`、`%8`、`>> (offset%8) & 0x01`（`mem/BitMappedSubMemoryBlock.java:142-144`），映射比例恒为「1 源字节 : 8 逻辑字节」。
- 写回：byte-mapped 的 `putByte` = `memMap.setByte(sourceAddr, b)`（`mem/ByteMappedSubMemoryBlock.java:100-118`）；bit-mapped 的 `putByte` = **读改写**，一次逻辑字节写 = 一次 `memMap.getByte(addr)` + 一次 `memMap.setByte(addr, value)`（`mem/BitMappedSubMemoryBlock.java:147-158`，`value &= ~mask` / `value |= mask`）。两者都**回到 `MemoryMapDB` 顶层重新做地址解析**，各自独立触发 `fireBytesChanged`。
- 该映射不携带任何 Java 侧运行时状态：`mappedAddress` 来自记录 `SUB_LONG_DATA2_COL`（`mem/ByteMappedSubMemoryBlock.java:42-43`），scheme 来自 `SUB_INT_DATA1_COL`，二者都是记录里读出的常量。

> **对详细设计的直接后果**：LS-1 的 Rust 接口**不需要**暴露 byte-mapping 原语——映射是「源地址 = 纯函数(块内偏移, 两个记录字段)」，Java 侧算好 `(目标块, 目标偏移)` 再调 `DBBuffer` 即可；把映射下沉只会把「地址解析」这一层语义搬走，却换不来任何存储侧收益，反而必须把 mapped 块的重入与事件顺序一起搬过去。

### 3.3 `new byte[]` 21 处的性质与范围归属

| 处数 | 位置 | 性质 | 拷贝量级 | 是否按地址映射 |
|---|---|---|---|---|
| 1 | `mem/ByteMappingScheme.java:236` `byte[] buf = new byte[bufSize];`（`bufSize = mappedSourceByteCount * ((len / mappedByteCount) + 1)`，:235） | byte-mapped 非 1:1 批量读的**放大缓冲**（先多读再过滤） | 与请求量成正比（放大 ≤ src:dest 比例） | **是** |
| 2 | `mem/MemoryMapDB.java:1047`、`:1094` `byte[] b = new byte[bytes.length];` | `findBytes` 的**搜索模式副本**（每条候选地址复制一次待比模式） | = 模式长度（每次匹配尝试一份） | 否 |
| 6 | `mem/MemoryMapDB.java:1291`/`:1301` `new byte[2]`；`:1358`/`:1368` `new byte[4]`；`:1425`/`:1435` `new byte[8]` | 标量读（`getShort`/`getInt`/`getLong` 各 2 个重载）的**临时中转** | 常数 ≤ 8 B | 否 |
| 6 | `mem/MemoryMapDB.java:1320`/`:1336` `[2*nElem]`；`:1387`/`:1403` `[4*nElem]`；`:1454`/`:1470` `[8*nElem]` | 数组读（`getShorts`/`getInts`/`getLongs`）的**中转 + 逐元素重排** | = N × 元素宽度，与调用方 `dest` 数组同量级 | 否 |
| 6 | `mem/MemoryMapDB.java:1553`/`:1561` `[2]`；`:1573`/`:1580` `[4]`；`:1592`/`:1600` `[8]` | 标量写（`setShort`/`setInt`/`setLong`）的**临时中转** | 常数 ≤ 8 B | 否 |
| 0 | `mem/AddressSourceInfo.java`（137 行全文） | **一处也没有**；全文不碰 `byte[]`、不碰 `DBBuffer` | — | — |

按「是否产生额外整块拷贝 / 是否按地址映射」这条判据逐类裁决：

- **标量 12 处（读 6 + 写 6）**：拷贝是常数级（≤8 B），只是为借用 `getBytes`/`setBytes` 的批量口。**不属于字节平面**，留在 Java；它们是 `DBBuffer` 的**调用方**，不是存储实现。
- **数组读 6 处**：`byte[N*nElem]` + 逐元素 re-pack 是**与请求同量级的整块拷贝**，按判据命中「额外整块拷贝」。但它们的**调用点**只是便利方法，真正问题是「批量原语不能直填调用方数组」。裁决：**调用点留 Java，但 LS-1 的批量原语必须以「直填 dest、零中转」为验收条件**（即 `gn_mem_get_bytes(addr, len, dst)` 级原语；对照 `rust/ffi_chained.rs:317 gn_chained_get_into` 已有的 into 形态）。换句话说：这 6 处不作为下沉对象，而作为「LS-1 必须消灭的中转」写进验收。
- **`findBytes` 2 处**：命中「整块拷贝」但**不按地址映射**、不碰存储结构，属于搜索算法。**排除**出 LS-1（其拷贝开销登记为 §5 的候选优化点，不在本片）。
- **`ByteMappingScheme.java:236` 1 处**：**同时**命中「按地址映射」与「整块放大拷贝」，但它属于 mapped 语义；按 §3.2 裁决「映射不下沉」，故**排除**，并登记为「mapped 块若真实存在且热，再重估」。

> **对详细设计的直接后果**：21 处里没有一处需要为了「它是 `new byte[]`」而下沉；需要下沉的判据是「它所在的循环把地址翻译成 (链, 偏移)」，也就是 `MemoryBlockDB` 的 4 个字节方法（:435/:447/:486/:496）与 5 种子块载体，而不是 `MemoryMapDB` 的 20 处便利缓冲；同时 LS-1 的读原语必须支持**写入调用方内存**（`get_into` 形态），否则 `getShorts/getInts/getLongs` 的 6 处中转永远消不掉，下沉后总拷贝量不会下降。

---

## §4 范围裁决

### 4.1 进 LS-1（字节平面，必须下沉 / 必须由 Rust 拥有语义）

| 项 | 位置 | 理由（判据） |
|---|---|---|
| 子块定位：`getSubBlock` / `findBlock` 二分 | `mem/MemoryBlockDB.java:523-549` | 把地址偏移翻译成 (子块, 子块内偏移)，是字节平面的核心算术；`lastSubBlock` 是纯缓存 |
| 逐子块读循环 `getBytes(long,...)` | `mem/MemoryBlockDB.java:447-473` | 段循环 + `Math.min(len, length-offset)` 的静默 clamp 属于 O2 可观察面 |
| 逐子块写循环 `putBytes(long,...)` / `putByte(long,...)` | `mem/MemoryBlockDB.java:486-521` | 同上，写侧 |
| 载体分派：Buffer 直通 | `mem/BufferSubMemoryBlock.java:45/:54/:62/:71` | 落到 `DBBuffer` 的 4 个字节方法，是「链 + 链内偏移」的唯一真实落点 |
| 载体分派：FileBytes **layered** 视图 + `maxBufferSize` 跨链切分 | `mem/FileBytesSubMemoryBlock.java:45/:53/:59/:67` + `mem/FileBytes.java:307-362` | 按地址映射的跨链切分；写必须落 layered（§2.5） |
| 载体语义：Uninitialized 的固定异常文案 | `mem/UninitializedSubMemoryBlock.java:38-59` | O3 可观察面（异常消息本身） |
| 载体语义：mapped 子块的**分派存在性**（2 种，读/写最终都重入 §2.1） | `mem/ByteMappedSubMemoryBlock.java:58-97`、`mem/BitMappedSubMemoryBlock.java:58-92` | 下沉的 `get_bytes` 必须能表达「本段字节不在这里」，否则 mapped 块会被误算成未初始化；**只搬分派，不搬映射公式**（§3.2 裁决） |

### 4.2 明确排除（留 Java，只作为 `DBBuffer` 的调用方）

| 项 | 位置 | 排除理由 |
|---|---|---|
| `Memory` 接口的全部便利方法（标量/数组/搜索/`setXxx`） | `mem/MemoryMapDB.java:1291-1608`、`:1039-1150` | 常量级或搜索语义的中转，不含存储；`findBytes` 是算法不是存储 |
| 地址→块解析 + `lastBlock` 缓存 + `allAddrSet` | `mem/MemoryMapDB.java:377-426`、`:56`/`:95`/`:123`/`:160-178` | 纯索引层，与页无关 |
| 锁与事件：`lock.write()`、`checkMemoryWrite` 及其递归、`fireBytesChanged` | `mem/MemoryMapDB.java:1490/:1508`、`:287-374`、`:471-483` | 事件时机是 O4 的可观察面，且成本在反汇编缓存不在存储 |
| 三张表的全部所有权（行编解码、`create*/update*/delete*`） | `mem/MemoryMapDBAdapter*`、`mem/FileBytesAdapter*` | M3 / C2 的范围 |
| 结构操作：`split` / `join` / `convertToInitialized` / `uninitializeBlock` / `initializeBlock` | `mem/MemoryBlockDB.java:581-688`、`mem/BufferSubMemoryBlock.java:87-116`、`mem/FileBytesSubMemoryBlock.java:71-111`、`mem/ByteMappedSubMemoryBlock.java:171-198` | 需要 `chained_split`/`append` 语义（C1 已有），归 M2 之后 |
| 视图类：`AddressSourceInfo`、`MemoryBlockSourceInfoDB`、`MemoryBlockInputStream` | 各自全文 | 只读视图 / 流适配，零存储 |
| mapped 块的映射公式与地址重入（`ByteMappingScheme`、`memMap.getByte/setByte`） | `mem/ByteMappingScheme.java:159-298`、`mem/ByteMappedSubMemoryBlock.java:58-140`、`mem/BitMappedSubMemoryBlock.java:58-158` | 是「地址解析」不是「存储」；纯算术且无状态，留在 Java 侧算好源地址再调 `DBBuffer`（§3.2 裁决）；`ByteMappingScheme.java:236` 的放大缓冲一并留此 |

### 4.3 边界证据（谁已经在 Rust 侧）

`DBBuffer` 之下**已经是** native 门面：`db/ChainedBuffer.java:138` 持有 `NativeChainedBackend`，`:1667-1673` 的 `nativeBackendFor` 在 `bufferMgr.getNativeHandle() == 0` 时返回 null，否则走 `gn_chained_*`（`rust/ffi_chained.rs:60/94/115/142/162/186/226/263/288/317/351/373/405/426/462`；实现 `rust/chained.rs:541/546/551/565/611/797/1147/1207`）。默认关闭：`db/buffers/BufferMgr.java:284-291` `isNativeRequested()` 在属性缺省时返回 `false`（属性名 `ghidra.db.nativeBufferMgr.enabled`，`:56`）。

另两条会影响 LS-1 形状的既存事实：

1. `db/DBHandle.java:1011-1013` `createBuffer(int)` 传 `enableObfuscation = true`，而 `db/ChainedBuffer.java:186-192` 只在 `!enableObfuscation && uninitializedDataSource == null` 时走 native create → **造链永远是 Java，重开后的读写才可能 native**。
2. `db/ChainedBuffer.java:280-289` 的 `attachNative` 位于 `else` 分支（`uninitializedDataSource == null` 时）→ **layered FileBytes 链永不接入 native**（`db/DBHandle.java:1026-1030`、`:1056-1059` 都带 shadow）。

---

## §5 仍未知

| # | 未知项 | 类型 | 说明 |
|---|---|---|---|
| 1 | `getBytes` 的真实调用长度分布（跨子块 vs 块内） | **需要测量** | `mem/MemoryBlockDB.java:447` 分桶探针；纪律本次禁测 |
| 2 | 每次读命中几个子块、`findBlock` 二分深度 | **需要测量** | 生产 `maxSubBlockSize = Memory.GBYTE`（`mem/MemoryMapDBAdapter.java:79-98` 传入 V3）→ 小于 1 GiB 的块只有 1 个子块，「实际子块数≈1」的**假设未验证** |
| 3 | 写路径里 `fireBytesChanged` 扇出占比 | **需要测量** | `mem/MemoryMapDB.java:471-483`；G6 门禁禁止 JFR |
| 4 | `FileBytes` 双链的真实盘占用比 | **需要测量** | `BUF_IDS` vs `LAYERED_BUF_IDS` 覆盖链字节 / `.gbf` 总量 |
| 5 | byte-mapped / bit-mapped 块在真实程序中是否存在、占比多少 | **需要造判据** | 本树没有「mapped 块存在性」的判据；`ByteMappingScheme` 的 dest:src 上限 0x7F（:307-314）是否会被导入器触及，未查到调用方 |
| 6 | `ByteMappingScheme.getMappedAddress`（逆映射，:186-207）的调用面 | **需要查调用面** | 未查到调用方；若无人调用则为死码，可随映射一起留 Java |
| 7 | `MemoryBlockDB.getBuffer()`（:691）的调用面 | **需要查调用面** | 只服务旧版本升级（`mem/MemoryMapDBAdapter.java:117-157`） |
| 8 | `MemoryMapDBAdapterV0/V2` 的逐列布局是否与 V3 语义一致（尤其 `SUB_INT_DATA1_COL` 在旧版是否另作他用） | **需要读代码** | 本次只核对了版本号与 `getBuffer`/`createBuffer` 的位置，未逐列比对 |
| 9 | `MemoryBlockDB` 的 `split`/`join` 在「块跨多子块」时的合并条件是否完备 | **需要读代码** | `possiblyMergeSubBlocks`（:670-676）与 `sequenceSubBlocks`（:662-668）未逐行复核 |
| 10 | native 通路何时为真（`nativeHandle != 0` 的实际开启条件、默认配置） | **需要测量/需要查** | `db/buffers/BufferMgr.java:284-300` 两个开关（`ghidra.db.nativeBufferMgr.enabled`、`ghidra.db.nativeManaged.enabled`）缺省均为关；真实部署是否开启未查 |
| 11 | 全包真实行数口径 | **已用实测替代** | 21 个类合计 **6,780** 行（逐文件计数见 §1.1），不是任务书的 5,975 |
| 12 | `MemBlockDBTest` / `FileBytesTest` 的行数与活跃用例数 | **需要测量/需要读** | 本次未读测试文件；实测行数 `t/MemBlockDBTest.java` **1027**、`t/FileBytesTest.java` **299**（任务书作 916/246，与旧文 §3 的「活跃 `@Test` 29 个、8 个注释块 `t/MemBlockDBTest.java:722-944`」同样未复核） |

---

## §6 与 `docs/programdb/design/l2-slice-memory.md` 的差异点（以代码为准）

| # | 旧说法 | 代码事实 | 处理 |
|---|---|---|---|
| 1 | 任务书口径「21 个主类、5,975 行」，`ByteMappingScheme`(326)、`BitMappedSubMemoryBlock`(166)、`FileBytesSubMemoryBlock`(106) | 实测 21 个类 **6,780** 行；`ByteMappingScheme` **357**、`BitMappedSubMemoryBlock` **185**、`FileBytesSubMemoryBlock` **124** | **修正**：以 §1.1 实测值为准；旧值疑似来自更早的树 |
| 2 | 旧文 §1.3「全包只有三处造链」，并把 FileBytes 描述为「两条链」 | 造链代码点 4 处（`V3:439-440`、`V3:454-455`、`FileBytesAdapterV0:190-194`、`:149-155`），但 **FileBytes 每个上传文件是 `bufCount × 2` 条链**：`bufCount = ceil(size / MAX_BUF_SIZE)`，`MAX_BUF_SIZE = 1_000_000_000`（`mem/FileBytesAdapter.java:34`、`mem/FileBytesAdapterV0.java:177-198`） | **修正**：「两条链」应写「两族各 `bufCount` 条」；`MAX_BUF_SIZE` ≠ `Memory.GBYTE`，这是两套独立切片常量 |
| 3 | 旧文 §1.3「所有真实字节最终落在 `DBBuffer`（运行时实现即 `db.ChainedBuffer`，C1 已迁）」 | 成立，且更强：`ChainedBuffer` 在本树已有 **FFM native 后端**（`db/ChainedBuffer.java:116-140`、`:1667-1673`；`db/NativeChainedBackend.java:57`；`rust/ffi_chained.rs`、`rust/chained.rs`），只是被 `ghidra.db.nativeBufferMgr.enabled`（缺省关）门控 | **补充**：旧文会让 LS-1 误以为 Rust 边界在 `DBBuffer` 之下还要再造一层；实际已经在，LS-1 只应做 `DBBuffer` **之上**的算术 |
| 4 | 旧文 §1.4 表：写 `setBytes` 在 `:1492`、写单字节 `setByte` 在 `:1511` | 反了：`setByte` = `mem/MemoryMapDB.java:1490-1501`（`lock.write()` 在 `:1492`）；`setBytes` = `:1508-1549`（`lock.write()` 在 `:1511`） | **修正** |
| 5 | 旧文 §2 O2「静默 clamp 在 `mem/MemoryBlockDB.java:436-460`」 | clamp 语句在 **:456**（`len = (int) Math.min(len, length - offset);`），方法体 `:447-473` | **修正行号**，结论不变 |
| 6 | 旧文 §1.1 关键行：读起点 `:436`、put 起点 `:487`、`getSubBlock` `:523-534` | `getByte(long)` 在 **:435**、`putByte(long)` 在 **:486**、`putBytes(long)` 在 **:496**、`getSubBlock` `:523-532`、`findBlock` `:534-549` | **修正行号** |
| 7 | 旧文 §1.1 把「全部字节 API 的入口」写在 `MemoryMapDB` 行，易读成它触盘 | `mem/MemoryMapDB.java` 全文 **0 次** `DBBuffer`（grep 54 处引用的分布见 §2.4） | **补充**：`MemoryMapDB` 是调度层，字节只在 `BufferSubMemoryBlock` 与 `FileBytes` 落地 |
| 8 | 任务书「`new byte[]` 21 处…还是 `AddressSourceInfo` 之类」 | `mem/AddressSourceInfo.java` **零处**；21 处 = `ByteMappingScheme:236` ×1 + `MemoryMapDB` ×20（6 标量读 / 6 数组读 / 6 标量写 / 2 `findBytes`） | **修正**：分类见 §3.3 |
| 9 | 旧文 §7-3「最反直觉：`FileBytes` 双链」 | 成立，但还有更硬的一条：**layered 链永不接入 native**（`db/ChainedBuffer.java:280-289` 的 `attachNative` 在 `uninitializedDataSource == null` 分支；`db/DBHandle.java:1026-1030`、`:1056-1059` 总带 shadow）→ C1 的 native 通路在 FileBytes 写入路径上是**空的** | **补充**：这直接决定「M1 只读下沉」若只覆盖 block bytes，则 FileBytes 写入路径的收益恒为 0 |
| 10 | 旧文 §7-1「本树没有 `MemoryManager`、管理器是 `MemoryMapDB`」 | 复核成立（`mem/MemoryMapDB.java:44` `public class MemoryMapDB implements Memory, ProgramDBModule`） | 保持 |
| 11 | 旧文 §4「先测什么」5 条 | 与本次纪律冲突（禁测） | 全部原样保留为 §5 待测，不执行 |

---

## 附：本次调查的一手命令（可复现，只读）

在仓库根 `D:\prog\github\ghidra` 下执行（全部只读，无构建、无测试）：

```powershell
$mem = "Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem"
$db  = "Ghidra\Framework\DB\src\main\java\db"

# §1.1 行数（实测 6,780）
Get-ChildItem $mem\*.java | ForEach-Object { "{0,-32}{1}" -f $_.Name, (Get-Content $_.FullName).Count }

# §2.4 / §6-7 `DBBuffer` 触及面（全包 54 处；`MemoryMapDB.java` 应为 0）
Select-String -Path $mem\*.java -Pattern 'DBBuffer' | Group-Object Filename |
  ForEach-Object { "{0,-34}{1}" -f $_.Name, $_.Count }

# §3.3 `new byte[` 全包 21 处
Select-String -Path $mem\*.java -Pattern 'new byte\['

# §3.2 映射公式与位序（确认「纯算术、无状态」）
Select-String -Path $mem\ByteMappingScheme.java -Pattern 'getMappedSourceAddress|schemeDestByteCount << 7|invalid byte mapping ratio'
Select-String -Path $mem\BitMappedSubMemoryBlock.java -Pattern 'blockOffset / 8|blockOffset % 8|memMap.setByte'

# §4.3 native 边界（`ChainedBuffer` 之下已是 FFM；`attachNative` 只在无 shadow 分支）
Select-String -Path $db\ChainedBuffer.java -Pattern 'nativeBackendFor|attachNative|uninitializedDataSource != null'
Select-String -Path $db\DBHandle.java -Pattern 'public synchronized DBBuffer createBuffer|shadowBuffer'
Select-String -Path $db\buffers\BufferMgr.java -Pattern 'NATIVE_ENABLED_PROPERTY|isNativeRequested'
Select-String -Path "native\ghidra-native\src\db\ffi_chained.rs" -Pattern 'pub extern "C" fn'
```

> 注：以上命令只读文件与源码文本；不产生 `build/` 产物、不触发 Gradle、不运行 `MemBlockDBTest`/`FileBytesTest`。
