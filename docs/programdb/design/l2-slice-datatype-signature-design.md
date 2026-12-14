# `LS-5c` 片设计：DataType 签名簇子片（`program.database.data` c 子拆分）

> 依据：DA64（L2 = 业务域纵向迁移）、DA67（LS 编号与片内 M1/M2/M3）、DA148（LS-5 七片发号登记、
> §1010 行「Calling Conventions/DataTypeManager 两表 reader 支持为内核前置任务」）、DA157（LS-5a 立项，
> 三子片分开立项）、DA165（LS-5a 关账）、DA169（LS-5b 关账）、DA170（本片发号，2026-12-14）、
> 用户 2026-12-14 裁定（「发号 LS-5c 签名簇，但先只做内核前置（非长键表打开）」）。
> 前置实测见摸底底稿 `docs/programdb/design/l2-slice-datatype.md` §1/§4/§5。
> **状态：已立项（DA170，2026-12-14）；M0 内核前置已完成（本单，证据见 §2.4）；M1/M2/M3 未开工。**
> Settings 四表（含两个 `* Names` 伴随表）归属未定，本片不预占。

## 0 一句话

签名簇三表 = `Function Definitions` + `Function Parameters`（长键表，两语料 `-noanalysis` 基线 **0 行**）
+ `Calling Conventions`（**域内唯一非长键主表**：`key=0x00` ByteField 单字节键，两语料同样 **0 行**）。
三表都「已经在内核表引擎里服务」，本片要证的是**逐表行等价**；而本轮先把它的前置打掉：
内核**能不能打开并读对**一张非长键表——结论是「打开」早已具备（LS-4 `M1` 落地的 `key_shape` 判定，
`reader_can_open` 对 `0x00`/`0x04` 均返回 true），缺的是**「读对了」的对照口径**（Java 侧没有原始键行
摘要脚本，Rust 侧 `digest()` 的非长键分支从未进过对拍）。本轮补的正是这条口径：构造语料 + Java 原始键
行 oracle + Rust `dbdump --verify` 对拍，两语料 PASS（§2.4）。

## 1 范围（三类清单）

行数为 2026-12-14 当前工作树实测（`dbdump --list`，npp `db.4.gbf` / shell32 `db.1.gbf`，`-noanalysis` 基线）。

| 表 | 行数（npp / shell32） | 键 | 字段 | adapter（最新版） |
|---|---:|---|---|---|
| `Function Definitions` | **0 / 0**（`root=-1`） | LongField（`key=0x03`） | 10（Name, Comment, Category ID, Return Type ID, Flags, Call Conv ID, Source Archive ID, Source Data Type ID, Source Sync Time, Last Change Time） | `FunctionDefinitionDBAdapterV2.java:41-46`（`getRecords:127`） |
| `Function Parameters` | **0 / 0**（`root=-1`） | LongField（`key=0x03`） | 6（ParentId, DtId, Name, Comment, Ordinal, DtLength） | `FunctionParameterAdapterV1.java:39-43`（`getRecords:96`） |
| `Calling Conventions` | **0 / 0**（`root=-1`） | **ByteField（`key=0x00`）** | 1（Name:String；`V0_CALLING_CONVENTION_NAME_COL=0`） | `CallingConventionDBAdapterV0.java:43-44`（id 分配 `:140-170`） |

- 三表各带少量索引 backing table（`key=0x33`，`Function Definitions#2`/`#7`、`Function Parameters#0`），
  LS-4 `M1` 后逐字节可读，本片不重复取证，沿用 LS-4 证据。
- **本片不含**：`DataTypeManager`（StringField 键的版本表，归 a 子片「版本表」只读对拍口径）；
  `merge`/`Transformer`/`IDConverter`/`Utilities`（出片）；Settings 四表（归属未定）。
- 三表两语料均 0 行 ⇒ **判据⑤对它们只能验「空表形状等价（ver/root=-1/rows=0）」**，行编解码往返
  须以构造负载兜底（同 Typedefs 的既有裁定，片设计 §8）。

## 2 前置实测（本轮 M0 的全部结论）

### 2.1 「能打开」不是缺口

`native/ghidra-native/src/db/btree/fieldkey.rs:93 key_shape` 对 `0x00`（ByteField）返回 `Fixed(1)`、
对 `0x04`（StringField）返回 `Var{pk_len:None}`；`native_reader.rs:142 reader_can_open` 就由它判定。
两语料现行实测 `Calling Conventions ver=0 root=-1 key=0x00 rows=0 reader=ok`
（旧证据 `evidence/l2-mem/20261209-n8/*/tables.txt:39` 仍是 `reader=unsupported`，那是 LS-4 `M1`
落地**之前**的快照，已过期，不得再引用作现状）。`dbdump --list` 对非长键表走 `rows_raw`，空表正常报 0。

### 2.2 「读对」才是缺口

- Rust `native_reader.rs:430 digest()` 已有非长键分支：键按节点原始字节入 FNV，体按列长度前缀+值入 FNV。
  该分支**从未与 Java 对拍**过（LS-4 `M1` 的对拍对象是索引 backing table 的**复合键**，
  `TableRawDigest.java` 只挖 `getIndexedColumns()` 的次级索引）。
- Java 侧 `TableDigest.java` 用 `DBRecord.getKey()` 取键——**只对长键有定义**；直接拿它对
  `Calling Conventions` 跑会把每行的键都哈希成 0 而「静默通过」。故本轮新增
  `Ghidra/Framework/DB/ghidra_scripts/TableRawRowDigest.java`：键改用
  `DBRecord.getKeyField().getBinaryData()`，体哈希与 `TableDigest.java` 逐字节同形
  （4 字节大端长度，null 为 `-1`，再值字节，按 schema 序）。对长键表它哈希的就是同样 8 个大端字节，
  因此是新口径的超集，不另立第二套语义。

### 2.3 键序：`ByteField` 是有符号比较（已裁定，登记为风险）

`db/ByteField.java:132 compareTo` 与 `:144 compareTo(DataBuffer,int)` 都用 **Java 有符号 byte** 比较，
所以 Java B+ 树把 `0xff` 排在 `0x00` 之前；而 Rust `table.rs:90 KeyOrder::for_key_type(0x00)` 声明
`components = [(1,false)]`（**无符号**）。实测影响：顺序读走叶链（不依赖比较），两语料实测行序均为
`ff, 02, 03`，与 Java 同序，摘要同值——故**当前读路径无差**。风险在于将来若用 `bounds` 定位
（`open_cursor` 带界）做单行/区间读，无符号声明会与 Java 相反；在 M1 用它之前必须先把 `0x00` 的
`KeyOrder` 改成有符号，或证明界路径不经该比较。本单不改代码，仅登记。

### 2.4 前置证据（PASS，双语料）

工具链 `docs/programdb/tools/run-ls5c-rawtable-pair.ps1`：复制源工程 → `MakeCallingConventionCorpus.java`
（无 `-readOnly`，故行进落盘库）写入 `ls5c_alpha:2,ls5c_beta:3,ls5c_high:255` 三行 → 取保存产生的最新
`.gbf` → `TableRawRowDigest.java -readOnly` 出 Java oracle → `dbdump <db> --verify <oracle>` 判 PASS
（判定只在 Rust，脚本不按文本判）。

| 语料 | 库文件 | bytes | `DIGEST Calling Conventions` |
|---|---|---:|---|
| npp | `db.5.gbf` | 19939328 | `count=3 keyfnv=f91a401be4107d65 bodyfnv=7eddb2c8812a9911` |
| shell32 | `db.2.gbf` | 35045376 | `count=3 keyfnv=f91a401be4107d65 bodyfnv=7eddb2c8812a9911` |

两语料摘要**逐字节同值**（同一构造负载），原始行序同为 `key=ff` / `key=02` / `key=03`（= Java 有符号序）。
证据 `docs/programdb/evidence/ls5c-prereq/20261214-rawtable/{npp,shell32}/verify.txt` + `rawtable-oracle.txt`。
`Function Definitions`/`Function Parameters` 的 `count=0` 行被脚本按「0 行不证 reader」丢弃并记入报告
（`dropped:` 两行），不是静默跳过。

## 3 依赖理由（为何与 a/b 分开）

1. 键型不同：c 是域内唯一非长键主表，行编解码的字面语义（单字节键、无 `createKey` 种类合成）与 a/b 的
   长键 `datatype_id` 路径无关，开关缝也不同（`NativeTableStorage` 的 `put`/`decodeBody` 只对长键生效）。
2. 零行占比最高：三表两语料全 0，判据⑤的可用面最小（对比 b 子片五表有行、唯 Typedefs 零行）。
3. 前置独立：非长键读取路径是 c 的硬前置（契约 §495 原文），先行验证可避免与 codec 混在一起归因。

## 4 阶段

| 阶段 | 内容 | 状态 |
|---|---|---|
| `M0` | 内核前置：非长键表「打开 + 读对」取证（§2），Java 原始键行 oracle + 构造语料 + 双语料对拍 | **完成（DA170）** |
| `M1` | c 三表行编解码下沉内核骨架：独立开关（默认关）、`Function Definitions`/`Function Parameters` 长键路径复用 a/b 形态、`Calling Conventions` 单字节键编码/解码 + 键序裁定落地（§2.3） | 未开工 |
| `M2` | 接线与回归：Java 壳 + Rust codec + `NativeTableStorage` 缝、`encodes()` 活性自证、`:DB:test`/`:SoftwareModeling:test` 非退化 | 未开工 |
| `M3` | 出口取证：三表构造负载 digest 差分对（0 行兜底）、跨引擎互读、trace、无 JVM 读、开关双腿 | 未开工 |

## 5 出口判据（M3 验收）与停车

1. **行等价**：三表构造负载（含 `Function Definitions`→`Function Parameters` 父子、`Call Conv ID`
   回指 `Calling Conventions` 行）在 Java 腿与内核腿 digest 逐字节同；
2. **零行兜底**：两语料 0 行只验空表形状，行编解码由 §8 第 1 项构造负载背；
3. **跨引擎互读**：内核写入的库 Java 可读回同值，反向同；
4. **无 JVM 读**：`dbdump` 对落盘库三表可出摘要并与 Java oracle 一致（M0 已对 `Calling Conventions` 成立）；
5. **非退化**：`:DB:test` 与 `:SoftwareModeling:test` 基线不退化（基线数随 M1 动工前复跑钉死）。

**停车条件**：①非长键 `KeyOrder` 与实际树序在界读上被判为不一致且无法本轮修（§2.3）；②`Calling
Conventions` 行编解码需要扩 ABI（新增键形状以外的语义）；③任何要求改 `.gbf` 布局或翻已有开关默认的
设计；④构造负载无法覆盖 `Call Conv ID` 回指；⑤需要动 `DataTypeManager` 版本表或 Settings 四表。

## 6 风险

1. **键序有符号/无符号不一致（§2.3）**：M1 若用界读必须先修，否则错行。
2. **`Function Definitions`/`Function Parameters` 两语料 0 行**：判据只能靠构造负载，构造不真则判据空转。
3. **`Calling Conventions` id 分配上限 127**（`removeFirstAvailableKey` 到 `Byte.MAX_VALUE`）：构造负载写
   `0xff` 可测键序，但产品路径永不产生该行，结论只覆盖 reader 不含 adapter 语义。
4. **`Call Conv ID` 是跨表引用**（`Function Definitions` 的 Call Conv ID 列 → `Calling Conventions` 行键）：
   删除/替换传播口径须在 M1 定，不得默认「拒绝删除」以外什么都不写。
5. **函数签名的规范化**（参数名/注释/`varargs`/无返回）在 Java 侧是属性而非列：行级等价只覆盖列，不覆盖
   语义等价；本片只对行。

## 7 待勘定（M1 动工前须落字）

1. `Calling Conventions` 单字节键的行体编码在 `NativeTableStorage` 的哪条缝进入（长键路径整条不适用）。
2. `Function Definitions` 的 `Call Conv ID` 与 `Calling Conventions` 行键的引用完整性检查落点。
3. `ByteField` 键的 `KeyOrder` 是否改成有符号（§2.3），以及 `0x33` 索引表里 Byte 索引列是否同受其影响。
4. 构造负载的落盘形态（临时工程 vs 内存 `DBHandle`）与证据留档口径。

## 8 侦察（M0 已完成，登记备查）

- reader 闸门：`fieldkey.rs:93/144`、`native_reader.rs:142/332/430`；非长键 dump 走 `rows_raw`。
- oracle 侧：`TableDigest.java`（长键）、`TableRawDigest.java`（次级索引复合键）、
  `TableRawRowDigest.java`（**本单新增**，主表原始键行）。
- 构造语料：`MakeCallingConventionCorpus.java`（**本单新增**）。
- 编排：`run-ls5c-rawtable-pair.ps1`（**本单新增**）。
