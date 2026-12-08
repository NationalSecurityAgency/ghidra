# `LS-4` 片设计：索引表 + `FileBytes` 行的迁移

**状态**：提案（2026-12-08）。**未立项** —— 前置第 5 条（大语料判据 n≥8 容忍口径）未满足，
按 `STAGE-INDEX.md` §3 的规矩「缺一条就停下报数」，本文件只把范围与判据写到可评审的程度。

**编号**：`LS-4`（`LS-1` = 内存块/mem、`LS-2` = `Listing`/`CodeManager`、`LS-3` = 符号表）。
对应 `STAGE-INDEX.md` §4 第 1 行（索引表 + `FileBytes` 行的迁移）。

**本文不做的事**：不给收益预测。`STAGE-INDEX.md:119` 列的四个分桶（`FileBytes`/`MemoryBlockDB`
字节读 18.50 s、索引迭代器初始化 13.51 s、索引写 5.82 s、索引扫描 4.94 s）与载体槽 1.947 s
是**待验证的候选成本**，不是本片的收益主张；任何收益数字须先过 `GR-C1`/`GR-C3`/`GR-C7`。

---

## 1. 范围（表 + manager/adapter + 调用点）

| 对象 | 位置 | 行数 | 本片处置 |
|---|---|---|---|
| `Address Map` 表（V1） | `program/database/map/AddressMapDBAdapterV1.java` | 191 | 行编解码下沉；Java 只留 `AddressFactory` 语义 |
| `AddressMapDB` | `program/database/map/AddressMapDB.java` | 930 | 读路径下沉（含 `addresses[]` 缓存的装载/失效）；写路径 M2 |
| `AddressMapDBAdapter` / `V0` / `NoTable` | 同目录 | 123 / 136 / 188 | 版本分派留 Java（读旧库时无法回避） |
| `AddressIndexKeyIterator` | 同目录 | 253 | **M1 主体**：范围扫描改 Rust 侧 key 流 |
| `AddressIndexPrimaryKeyIterator` | 同目录 | 231 | **M1 主体**：同上 |
| `AddressKeyRecordIterator` | 同目录 | 413 | 迭代器外壳留 Java，取行下沉 |
| `AddressKeyIterator` / `AddressKeyAddressIterator` | 同目录 | 317 / 94 | 同上 |
| `File Bytes` 表（V0） | `program/database/mem/FileBytesAdapterV0.java` | 192 | 行编解码下沉 |
| `FileBytesAdapter` / `NoTable` | 同目录 | 120 / 51 | 版本分派留 Java |
| `FileBytes` | 同目录 | 385 | 语义对象留 Java（对外 API 不变） |
| `FileBytesSubMemoryBlock` | 同目录 | 161 | 读路径已由 `LS-1` `M1b` 覆盖，本片不动 |

包级基数（实测，`evidence/l2-code/20261208-scope/` 同源口径）：`program/database/map` 13 文件/3,663 行；
`program/database/mem` 22 文件/7,039 行（其中 `LS-1` 已收口 `MemoryBlockDB` 一侧）。

## 2. 与 `LS-1` 的边界（避免重复劳动）

- `LS-1` 已收口：`MemoryBlockDB` 的块字节平面、`Memory Blocks`/`Sub Memory Blocks` 两表、
  **`FileBytes` 子块读**（`M1b`，走 original 链）。
- 本片收口：**索引侧**（地址→记录键的扫描与迭代器初始化）与 **`File Bytes` 行**（表的行编解码与
  buffer id 链的解析），不重复块字节平面。
- 判据不重叠：`LS-1` 的 `served/nativeBytes/覆盖率` 量的是字节读；本片量的是**行数 × 扫描次数**
  与**行摘要**（见 §4）。

## 3. 三类清单（按 `STAGE-INDEX.md` §3 第 4 条，字段级）

### ① 必须同片迁的 manager/adapter（B 类）

`AddressMapDBAdapterV1`、`AddressMapDB`（读半侧）、四个地址迭代器、`FileBytesAdapterV0`。
不可留在下片的：`AddressMapDB.readAddresses()` 与迭代器共享同一份键编码，拆开会出现两套地址语义。

### ② 事件 / undo 语义面

- `FileBytes` 的建/删**不直接 fire 事件**：`FileBytesAdapterV0.createFileBytes/deleteFileBytes` 只改表。
  用户在导入期建、在 `MemoryMapDB` 的块操作里才见到事件。
- 真正的事件面在 `MemoryMapDB`：`ProgramEvent.MEMORY_BLOCK_ADDED`（`:511`）、`MEMORY_BLOCK_SPLIT`（`:517`）、
  `MEMORY_BLOCK_REMOVED`（`:522`）、`MEMORY_BLOCKS_JOINED`（`:527`/`:539`）、`MEMORY_BLOCK_CHANGED`（`:544`）、
  `MEMORY_BYTES_CHANGED`（`:556`），每条后接 `DomainObjectEvent.RESTORED`。
- **约束**：本片**不改事件面** —— 事件仍由 Java `MemoryMapDB` 发；Rust 侧只回「改了什么」，
  不得自己 fire。这条与 `UC-C3`（checkpoint/undo）已关闭的 DoD 一致（DA84）。
- undo：`File Bytes` 的写入在事务内，回滚后行必须消失（headless 回滚不生效的现象属 host 层，
  `LS-1` 的 D6 用例已覆盖记录级回滚）。

### ③ 记录编码面（`Address`/`DataType` 编进 `db.Record` 的部分）

**`Address Map`（V1，key = "Key"）**

| 列 | 类型 | 语义 | 编码注意 |
|---|---|---|---|
| `Space Name` | `StringField` | 地址空间名 | 已删除空间写成 `Deleted_<name>`，`segment != 0` 时再拼 `_<segment>` |
| `Segment` | `IntField` | 段号 | 与空间 id 合成地址：`(spaceId << ADDR_OFFSET_SIZE) \| segment` |
| `Deleted` | `BooleanField` | 空间是否已删 | 为真时构造 `TYPE_DELETED` 的 `GenericAddressSpace`，并强制 `segment = 0` |

**`File Bytes`（V0，key = "Key"）**

| 列 | 类型 | 语义 | 编码注意 |
|---|---|---|---|
| `Filename` | `StringField` | 源文件名 | 仅展示用，不参与寻址 |
| `Offset` | `LongField` | 文件内起始偏移 | 与 `Size` 一起界定有效区间 |
| `Size` | `LongField` | 字节数 | 决定链的分块数：`ceil(Size / maxBufSize)` |
| `Chain Buffer IDs` | `BinaryField` | `int[]` 缓冲区 id 链 | `BinaryCodedField(int[])`；顺序即字节顺序 |
| `Layered Chain Buffer IDs` | `BinaryField` | `int[]` 层化副本 id 链 | **同一份字节写两遍**（`createLayeredBuffers` 逐块 `handle.createBuffer(buf)`） |

> 层化副本是本片最大的隐藏成本：`createFileBytes` 对每个块都产生 original 与 layered 两条 buffer，
> 即导入期 `File Bytes` 的字节写入量 ×2。M2 必须单列这条，不得当作「顺手优化」。

## 4. 三阶段与判据

沿用 `DA67` 的阶段划分（`M1` 只读 → `M2` 写 → `M3` 表所有权）。

### `M1` 只读路径

- 内容：`AddressIndexKeyIterator`/`AddressIndexPrimaryKeyIterator` 的范围扫描改 Rust 侧 key 流；
  `AddressMapDB.readAddresses()` 的整表装载改按需；`File Bytes` 行读改 Rust 侧行视图。
- 判据（全部要）：
  1. 开关关 = 纯 Java（同一 jars，只差开关），开关开时 `servedRows > 0` 且 `fallbackWarnings = 0`；
  2. 同一语料双引擎（Java / native）`dbdump --digest` 对 `Address Map`、`File Bytes` 两表摘要一致；
  3. G6 回归护栏不退化（DA65 口径：cycle ON−OFF ≤ 6.0 s 且 ≤ 10 %）；
  4. `getBaseAddresses(forceRead=false)` 的缓存语义保持：`recordCount` 变化时必须重读。

### `M2` 写路径

- 内容：`createFileBytes`/`deleteFileBytes`/`refresh` 的写路径下沉；`Address Map` 的新增/删除段。
- 判据：写后读回（建 → 读 → 删 → 读，四步双引擎逐字相同）；事件面零改动（§3②）；
  `refresh()` 的「属性变了就 invalidate」语义保持（`FileBytes.refresh(record)` 返回 false 的路径）。

### `M3` 表所有权

- 内容：两表行归内核，Java 只留语义 manager；`Address` 的构造仍归 Java（`AddressFactory` 依赖）。
- 判据：无 JVM 读库（`dbdump --verify`，DA83 工具）能列出 `Address Map`/`File Bytes` 且行数与 Java 一致；
  所有权审计证明无第二写者（沿用 `LS-1` `M3` 的口径）。

## 5. 停车条件与回滚开关

- **开关**：`-Dghidra.db.nativeL2IndexRow.enabled`（默认 `false`）。关掉即回纯 Java 语义 + Rust 存储，
  `.gbf` 字节布局不变 —— 这是 DA85 §三第 3 条要求的「关哪个开关回到纯 Java 语义」。
- **停车条件（三条，任一触发即停并报数）**：
  1. `M1` 在两个大语料上都让 G6 回归护栏退化 > 10 % → 停，回滚开关，保留结论。
  2. `Address Map` 的 `addresses[]` 缓存语义无法在不改 Java 调用方的前提下保住 → 停，先做缓存面决策。
  3. 层化副本双写导致导入期成本上升且无法在 `M2` 内解决 → 停，先做「层化副本存储决策」。
- **不带病推进**：`M1` 判据 2 不成立（摘要不一致）时不得进入 `M2`。

## 6. 前置状态（按 `STAGE-INDEX.md` §3 六条）

| # | 判据 | 状态 |
|---|---|---|
| 1 | 存储侧先就位（`UC-C1`：`AddressMapDB` + 索引页已在 Rust） | ✔（契约 `:132-133`） |
| 2 | L1′ 删除前提 | ✔ 就本片而言 —— 本片**不删** L1 存储层实现，按 DA85 只需「可关开关回退 + `.gbf` 布局不变」 |
| 3 | 门禁有结论（DA65 的 G6 PASS） | ✔，但注意其**不覆盖 import** |
| 4 | 片内三类清单 | ✔ 本文 §3 现写 |
| 5 | 大语料判据可用（两语料 + n≥8 容忍口径） | **✘ 未满足** —— 这是本片仍是「提案」的唯一原因 |
| 6 | 回滚与停车条件 | ✔ 本文 §5 |

## 7. 未测 / 未定（不掩盖）

- 四个分桶的归属未验证（是否真落在本片范围，需 `GR-C2` 的「插桩槽名与调用路径归属」检查）。
- 第二个大语料未定（`LS-1` 用的是 notepad++.exe；本片要求两个）。
- `refresh()` 在多视图/多事务下的行为未测。
