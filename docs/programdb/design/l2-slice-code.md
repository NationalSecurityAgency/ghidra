# `LS-2` 切片提案：code（`CodeManager` / Listing 记录）

状态：**已立项（2026-12-09，master `DA90`），范围收窄**——`Comment History` 出片为 `LS-2b`（2026-12-11 已立项开工，见 `docs/programdb/plans/2026-12-11-ls2b-m1-comment-history.md`），余下三主表 + 两依赖表见 §0（收窄裁定表随本次合并从 master 带入）。
进入判据见 `STAGE-INDEX.md` §3。§4（等价判据）与 §5（停车条件）已于
2026-12-08 定稿：结论是**不可判**，只能写失败形态 + 停车，判据落在 `-noanalysis` 基线等价上。

本提案与 `l2-slice-index-filebytes.md`（`LS-4`）平级，同为 L2 的候选切片；两者互不包含，
可以先后立项，也可以只做其一。

## 0. 范围收窄（DA90，2026-12-09，owner 裁定）

原文（§1）按业务域圈了六张表；**裁定收窄**为下表口径，理由只有一条：
DA89 的 ② 复核证明**只有 `Comment History` 撞上未实现的索引页读路径**，其余三张主表都能读。

| 表 | 片内角色 | 依据 |
|---|---|---|
| `Instructions` | **片内（行）** | `reader=ok`，无索引兄弟表 |
| `Data` | **片内（行）** | 同上 |
| `Comments` | **片内（行）** | 同上 |
| `Prototypes` | 片内（**只读解码依赖**） | `instruction` 行带 `proto_id`，解码必须能读 protos；但 protos 的创建/写入仍归 Java `PrototypeManager`（§3.1 不变），故只读 |
| `ContextTable` | 片内（**只读解码依赖**） | `instruction` 行带 `context`，解码必须能读 context；所有权仍归 Java |
| `Comment History` | **出片 → `LS-2b`（2026-12-11 已立项，M1 读归内核 + M2 写归内核完成，见 `plans/2026-12-11-ls2b-m1-comment-history.md`、`plans/2026-12-11-ls2b-m2-history-row-codec.md`）** | 原卡点（同名索引 backing table `reader=unsupported`）已由 `LS-4` `M1` 补齐：`key=0x33` 索引 backing table 可读（`Comment History#0` 4,399 键，`evidence/ls4-m1/20261210-rawkey-oracle-provenance/report.md`）；M1 补主键流原生接线（`NativePrimaryKeyIterator`，同 JVM 对拍 16/16 + 无 JVM 两语料两表 VERIFY PASS，证据 `evidence/ls2b-m1/20261211-nojvm-{npp,shell32}/`）；M2 行编解码归内核（`gn_code_history_encode/decode`，Rust 560 / 门禁 228=228 / Java 10/10，含跨路互读，见决策日志 DA-待定-ls2b「M2 结果」），读写双归内核，开关默认关；该表唯一写入者在 `UserDB` 域，不在 `database/code` 包内（§2） |

- **证据**：`l2/mem` 分支 `docs/programdb/evidence/l2-mem/20261209-n8/{npp-n9,shell32-n1}/tables.txt`
  两语料一致：三主表 `reader=ok` 且无索引兄弟；`Comment History` 的索引 backing table 不可读。
- **判据后果**：DA89 的 ① 在收窄范围下**成立**（三主表可读、无索引依赖），DA87 的「六条全 ✔」仍作废，
  但作废的理由不再是「① 缺」，而是「原范围含 `Comment History`」。
- **不动的部分**：§4 等价判据、§5 停车条件全部对收窄后的范围仍然适用；
  §3 的三类清单（写出 / 不写出 / 字段化）只把 `Comment History` 行移到 `LS-2b`。
- **`LS-2b` 的前置**：索引页 reader（`key=0x33` 索引 backing table 可读），那是内核任务，
  不是本片能自补的；故本片不预告 `LS-2b` 日期。**（2026-12-11 更新：前置已由 `LS-4` `M1` 补齐，`LS-2b` 已立项开工，见 `plans/2026-12-11-ls2b-m1-comment-history.md`；本条保留原样以便取证。）**

---

## 1. 范围

### 1.1 代码规模（2026-12-09 复测；12-08 原值留在注里）

| 包 | 文件数 | 行数（非空） | `import db.*` | `putRecord` | `getRecord` |
|---|---:|---:|---:|---:|---:|
| `program/database/code` | 33 | 10,502 | 14 | 30 | 51 |
| `program/model/listing` | 71 | 11,982 | 0 | 0 | 0 |
| （参照）`program/database/symbol` | 45 | 10,958 | 23 | 13 | 31 |

口径：`Get-Content | Where-Object { $_.Trim() -ne '' }` 计**非空行**；
`putRecord`/`getRecord` 计全文本正则命中（含接口与测试内的实现）。
明细与采样口径见 `docs/programdb/evidence/l2-code/20261208-scope/`，复现用
`docs/programdb/tools/l2-code-scope.ps1`。

> **12-08 原值与差异（据实记）**：`code` 包当时是 32 文件 / 9,488 行 / `putRecord` 19 / `getRecord` 27，
> `listing` 是 71 / 12,042。差额来自本分支 12-08→12-09 的 native code 投影工作
> （新增 `NativeCodeAdapter.java`，`CodeManager.java` 由 3,065 增到 3,261 行，读写原语随之增）。
> **12-08 的结论仍然成立但幅度变窄**：`code` 包仍比 `symbol` 包轻（10,502 vs 10,958，差 456 行），
> 但已不是当时「轻 1,470 行」的量级；真正的成本依旧不在 `db.*` 直写（14 处），而在对象图中心性（§3.1）。

### 1.2 表与行数（notepad++.exe 全分析，`docs/programdb/evidence/l1-tables/20261208-0148-table-report-analysis/tables.txt`）

| 表 | 行数 | 键 | 列 | 归属代码 |
|---|---:|---|---|---|
| `Instructions` | 363,996 | `Address`（long，经 `AddressMapDB`） | `Proto ID`(int)、`Flags`(byte) | `InstDBAdapter.java:37-42`（schema v1） |
| `Data` | 66,895 | `Address`（long） | `Data Type ID`(long) | `DataDBAdapter.java:37-40`（schema v0） |
| `Comments` | 8,348 | `Address`（long） | 5 × `String`（EOL/PRE/POST/PLATE/REPEATABLE） | `CommentsDBAdapter.java:66`（schema v1） |
| `Comment History` | 8,348 | `Address`（long） | 7 列 | `CommentHistoryAdapter.java` |
| `Prototypes` | 2,238 | `Keys`（int，外部键） | `Bytes`(binary)、`Address`(long)、`InDelaySlot`(bool) | `PrototypeManager.java:73-75`（建表 `:505`） |
| `ContextTable` | 未出现 | `Keys`（int，外部键） | 上下文 blob | `PrototypeManager.java:75`（按需 `createTable`，`:527-529`） |

→ 本表是**原提案口径**（六张表）；收窄后的片内口径见 §0，差异只有 `Comment History` 一行（出片）。
`ContextTable` 在本语料的 62 张表里**不存在**——说明这一段没有非默认上下文覆盖；这本身是
一条判据输入（见 §4）。表结构版本会随 `InstDBAdapterV0/V1`、`CommentsDBAdapterV0/V1`、
`DataDBAdapterV0`、`ProtoDBAdapterV0/V1`、`CommentHistoryAdapterV0/NoTable` 等按需升级，
升级路径本身有 `VersionException(upgradable)` 语义。

---

## 2. 与其它切片的边界

| 相邻切片 | 边界 |
|---|---|
| `LS-1`（内存） | 内存是「块 → 字节流」；listing 是「地址 → 定长结构化记录」。`LS-1` 的字节流经 `File Bytes`；listing 不产生字节，**两片不共享表**。 |
| `LS-4`（File Bytes） | `LS-4` 只碰 `File Bytes` / `Address Map`；本片只碰 §1.2 六张表。**无表重叠**，但两者都依赖「地址 ↔ 键」的编码（`AddressMapDB`）。 |
| 已完成的 `LS-3`（符号域） | 无共享表。共享的是同一个 `AddressMapDB` 与同一套 `ProgramDB` 事务/事件基础设施。 |

---

## 3. 三类清单

### 3.1 必须仍是 B 类（Java 侧）的 manager / adapter

按 §3-4 的口径，下列类型在 kernel 有对应物之前**必须留在 Java**：

| 类型 | 规模 | 为什么必须留 |
|---|---:|---|
| `CodeManager`（`database/code/CodeManager.java`） | 3,261 行 | **18 个文件引用它，其中 9 个把它作为构造入参**（`CodeUnitDB.java:71`、`DataDB.java:73`、`InstructionDB.java:71`、`DataComponent.java:52`、`CodeUnitKeyIterator`、`CodeUnitRecordIterator`、`DataKeyIterator`、`NativeCodeAdapter`、`ProgramRegisterContextDB`）；`ListingDB.java`（453 行）有 **63 处** `codeMgr.` 委托。它是对象图的收口点，不是一层薄适配。（口径：`CodeManager\s+\w+\s*[,)]` 命中 9 个文件；全文 `\bCodeManager\b` 命中 18 个） |
| `CodeUnitDB` / `InstructionDB` / `DataDB` / `DataComponent` | 691 / 815 / 693 / 258 行 | 都持有 `CodeManager` 引用并共享其缓存（`CodeUnitCache.java`：54 行）；把记录所有权搬到 kernel 会让这四个类同时变成「壳」。 |
| `PrototypeManager` | 587 行 | 自建 `Prototypes` + `ContextTable` 两张表，且持 `Register` 上下文；没有独立于 `Program` 的生命周期。 |
| `CommentsDBAdapter` + `V0` + `V1`；`CommentHistoryAdapter` 族 | 214 + 185 + 146；156 / 90 / 52 行 | 版本升级逻辑（v0→v1 列迁移）写在 adapter 内部，属于 Java 侧语义。（旧稿把 `CommentHistoryAdapterV0` 的 90 行记在 `CommentsDBAdapter` 名下，已按实测拆开） |
| `StringDiff` / `StringDiffUtils` | 116 + 295 行 | 注释历史的文本差分，纯 Java 算法。 |

推论：本片即便立项，**kernel 只能拿「记录读写 + 地址键编解码」**，不能拿 `CodeManager`
本身；这与 `LS-3` 的结论同构（表行归内核，管理器留 Java）。

### 3.2 事件面（2026-12-08 逐条核完）

`CodeManager` 发出的 `ProgramEvent` **只有三类**（全文 `ProgramEvent.` 计数）：

| 事件 | 处数 | 位置 |
|---|---|---|
| `CODE_ADDED` | 3 | `CodeManager.java:580`（块内批量）、`:634`（单条 instruction）、`:1896`（单条 data） |
| `CODE_REMOVED` | 2 | `CodeManager.java:2052`、`:2164` |
| `CODE_REPLACED` | 1 | `CodeManager.java:3129` |

注释与代码单元属性**不经 `CodeManager`**：`ProgramDB.java:1167` 发 `CODE_UNIT_PROPERTY_CHANGED`，
`DBPropertyMapManager.java:498` 发 `CODE_UNIT_PROPERTY_ALL_REMOVED`。⇒ 本片要下沉的记录变更只需
kernel 提供「变更通知」三件（added/removed/replaced），注释面另按属性表口径处理，事件仍由 Java 发。
与 `LS-1` 已确定的 DA80 语义一致：kernel 侧「拆卸无条件成功、使用必须报错」。

### 3.3 记录编码面（决定 Rust 侧能不能独立解码）

| 依赖 | 编码 | 现状 |
|---|---|---|
| 地址键（`database/map/AddressMapDB.java` 的 `encode`/`decode`） | `AddressMapDB.encode(Address)` → long（含 spaceId/segment 位移） | `LS-4` 已要求 kernel 提供「地址键范围流 + 行原语」，本片复用同一原语 |
| `Instructions.Proto ID`（读写在 `database/code/InstDBAdapter.java`，schema 见 `:37-39`） | int，指向 `Prototypes.Keys` | **跨表整数外键**，无外键约束；kernel 解码 instruction 需能按 id 取 prototype（`PrototypeManager.java:73-75`、建表 `:505`） |
| `Data.Data Type ID`（`database/code/DataDBAdapter.java:37-40`） | long，指向 `DataTypeManager` 的 id 空间 | **跨管理器整数外键**：DataType 本体在 Java 的 `DataTypeManager`，不在本片表内 |
| `Prototypes.Bytes`（`PrototypeManager.java:73-75`、建表 `:505`） | binary（原始 instruction 字节） | 自足 |
| `Prototypes.Address` | long（经 `AddressMapDB`） | 复用地址键 |
| `Comments.*`（`CommentsDBAdapter.java:65-67` 的 schema v1） | String × 5 | 自足 |

结论：本片的「无 JVM 可读」证据**不可能只靠这些表达成**——`Data Type ID` 指向的类型管理器
仍在 Java。这与 `LS-3` 的 `Symbols` 情形相同，故本片若立项，验收只能写「记录级双向互读 +
地址键/时间戳/标志位逐字段相等」，**不能**写「无 JVM 可解出 listing 语义」。若要写后者，
必须先有 `DataTypeManager` 的切片，那不在 L2 的名单里。

---

## 4. 等价判据（2026-12-08 定稿）

### 4.1 判读所需的两组证据

| 证据 | 数与结论 | 出处 |
|---|---|---|
| npp 复测（已有，G6 口径） | **ON 8 轮里 2 轮偏离**（A：多 10,515 条 instructions；C：少 403 条），**OFF 4/4 稳定**；`functions` 恒为 8,811；偏离只在 instructions/symbols/references | `l2-planning-assessment.md:217-227` |
| 偏离的性质 | 不是数据损坏：`-noanalysis` 导入的未分析基线 **ON/OFF 逐项相同**；偏离全部落在 `DecompilerSwitchAnalyzer` 的「计算跳转 → switch 恢复」 | 同上 |
| 本次 n=8 全分析（新增） | 8/8 `exit=0`；分析器每次都真跑（`Decompiler Switch Analysis` 单轮 60.6 s）；日志级 `ConcurrentModificationException` **0 次**；单轮墙钟 240.6–301.9 s | `docs/programdb/evidence/l2-race/20261208-2028-native/summary.txt` |

按预注册规则（`run-l2-race-probe.ps1` 头部）：`race_runs = 2`（复用已有 G6 复测口径）落在
「1..2 ⇒ 不可判：只能写失败形态 + 停车」区间。

**本实验设计时的观察面是错的，据实记录**：原假设「竞态会以
`ConcurrentModificationException` 出现在日志里」被 8/8 证伪 —— 偏离**不走异常路径**，
而是**结果层面的顺序敏感**（同一引擎、同一语料，两次全分析给出不同 instruction 数）。
用「日志里找异常」当判据会得到「永不触发」的假绿。这一条对后续任何切片都适用：
**判据必须落在落盘结果上，不能落在异常日志上。**

### 4.2 由此得到的判据（可写与不可写）

**可以写**（当前唯一可判的等价判据）：

1. **`-noanalysis` 基线等价**：同一语料，`-import -noanalysis` 之后，L2 前后 / ON-OFF
   两侧的逐表行数与逐行内容必须**完全相同**。这条把分析顺序排除在外，所以它能判 L2 自身
   有没有错 —— 已有的 `LS-3` 做法（三次观测、逐字节相同）可直接复用。
   **例外（DA86）**：引用 datatype 记录键的表（`Data` 的 `Data Type ID`）不做字节级比较，
   改按第 2 条的名字级比较；理由是引擎选择会改变 `Composite Data Types` 的键↔名映射
   （shell32 上 73/131 键不同、1,218 行 `Data` 值不同，但解析出的类型名 1,218/1,218 相同）。
2. 记录级双向互读（§3.3 允许的范围内）：`Instructions`/`Data`/`Comments` 的
   `(地址键, Proto ID/Data Type ID, Flags, 5 列注释)` 逐字段相等；其中 **`Proto ID` / `Data Type ID`
   比较的是解析后的目标名字**（`Composite Data Types` 等表的键→名），不是原始整数。

> **前提（2026-12-09 补）：第 1、2 条只在「两腿活性成立」时才有意义。**
> 摘要相同也可能是**两腿都在 java 上跑** —— native 后端在 build-id 校验失败时是静默关闭的
> （NativeTableStorage.java:687 直接 
eturn null，只留 WARN，退出码仍是 0）。
> 2026-12-09 的 evidence/l2-baseline/20261209-master-merge-shell32/ 就是这样拿到
> erdict=PASS 的：ACTIVE 命中 0、uild-id resource 警告 211 条（该目录已标 INVALID.md）。
> 因此判据连带两条：native 腿日志必须有 L1 native table ACTIVE ... abi=0x10001 且
> 无 build-id 警告、无 alling back；java 腿必须一条 ACTIVE 都没有。
> 自检已固化在 	ools/run-l2-baseline-pair.ps1，通过样例见
> evidence/l2-baseline/20261209-2354/（npp）与 20261209-master-buildid-fix/（shell32）。

> **DA88 备注（顺序依赖的查法）**：datatype 记录键编号随引擎变化的根因已查明并修复
> （PE 延迟导入按 `HashMap<ThunkData,…>` 的身份哈希序标注 → 复合类型创建顺序不定）。
> 一般化口径：凡「按需创建 + 记录键」的路径，若上游用 `HashMap<无 hashCode 的对象, …>`
> 的迭代顺序驱动，身份哈希就会泄漏成持久化编号。判 L2 的顺序依赖时按这条查。

**不可写**（会被判为假判据）：

- ❌ 全分析四指纹相等 —— 已知 ON 2/8 偏离，会产生假失败，且无法区分「L2 实现错误」
  与「分析顺序竞态」（`l2-planning-assessment.md:225`）；
- ❌ 「日志里没有 `ConcurrentModificationException`」—— 本实验已证伪该观察面；
- ❌ 「n 轮全绿 ⇒ 竞态不存在」—— 2/8 的置信区间很宽，措辞只能是「8 轮中 2 轮偏离」。

### 4.3 结论

`LS-2` 的验收门槛**只能是 `-noanalysis` 基线等价**；全分析口径只能作为
**失败形态清单**（记录「k/n 轮偏离 {instructions ±N}」）随片上报，不作判据。


## 5. 停车条件与开关

1. **`-noanalysis` 基线出现任何一项不等 ⇒ 停车**。这是 L2 自身回归的唯一判据（§4.2 第 1 条），
   一旦红，先回退开关再定位，不得带着红基线继续扩片。
2. **全分析偏离落在本片自己的表上 ⇒ 停车**（`Instructions`/`Data`/`Comments` 行数或内容变化）。
   落在 `symbols`/`references` 是已知的分析顺序效应（§4.1），落在本片表上则无法归因。
3. **`ContextTable` 这类「按需存在」的表出现 ⇒ 停车复核**。§1.2 里它在本语料不存在；
   若新语料出现该表，说明上下文覆盖路径从未被测过，先补测再谈迁移。
4. 开关：`-Dghidra.db.nativeTable.enabled=false` 回退到 Java 表；回退后必须仍能通过
   `-noanalysis` 基线等价（否则说明回退路径本身坏了）。

## 6. 前置状态

| 前置 | 状态 |
|---|---|
| DA64（L2 授权）、DA70–DA74（终态口径） | 满足 |
| 表行由内核服务（`LS-3` 的 M1/M2） | 满足（`87ad3e97ba` / `0d2efd6ee2`） |
| 范围与规模勘定 | **满足**（§1，`0e68ecd8fa`） |
| 记录级双向互读的先例 | 满足（`LS-3` 的 `MemoryBlockRecordDiffTest` 可作为模板） |
| 竞态可判 | **已判：不可判，只能写失败形态 + 停车**（§4.1；n=8 全分析 + G6 复测 2/8） |
| `-noanalysis` 基线判据 | **满足**（§4.2 第 1 条，`LS-3` 已用它做过三次观测） |
| 三类清单 | **满足**（`STAGE-INDEX.md` §3-4 三张表 §3.1/§3.2/§3.3）：§3.2 的事件枚举也已逐条核完 —— `CodeManager.java` 全文 `ProgramEvent.CODE_*` 计 **6 处**（`CODE_ADDED` ×3、`CODE_REMOVED` ×2、`CODE_REPLACED` ×1），无第四类 |
| 契约 L2 条款 | **已写入（2026-12-09）**：`rust-core-boundary-contract.md` §5 的 `LS-2` 行 + §10.2（范围 / 不变量 / 证据口径 / 停车条件 / 回退五栏）；DA 号按「只在 master 分配」留 `DA-待定` |
| 第二个大语料 | **已做（DA86 + DA88）**：`shell32.dll` 8,189,472 B。DA86 时 `Data` 的 bodyfnv 两腿不同（datatype 记录键编号被引擎置换，语义相同）；DA88 查明根因为 PE 延迟导入的哈希序并按 thunk 地址排序修复，**修复后 `shell32.dll` 与 `notepad++.exe` 两腿六表全 SAME**（`20261208-2233-shell32-fixcheck`、`20261208-2239-npp-fixcheck`）。DA86 的名字级判据保留为更稳口径 |

## 7. 未测 / 未查

- ~~`CodeManager` 触发的 `ProgramEvent` 精确枚举（§3.2）~~ —— **已核（2026-12-09）**：6 处（3/2/1），见 §6；
- `Data` 的组件化行（`DataComponent`）是否在同表内以地址算术表达，还是另有行；
- `ContextTable` 在其它语料下的出现条件；
- ~~**datatype 记录键编号为何随引擎变化**~~ —— **已结清（DA88）**：根因是
  `DelayImportDataDirectory.markupImportByName` 按 `HashMap<ThunkData,…>` 的身份哈希序标注，
  `ThunkData` 未覆写 `hashCode()`，故创建顺序逐次运行即变；已改为按 thunk 地址排序，
  修复后 `shell32.dll`/`notepad++.exe` 两腿六表逐字节相同。
