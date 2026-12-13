# `LS-5a` 片设计：DataType 脊梁子片（`program.database.data` a 子拆分）

> 依据：DA64（L2 = 业务域纵向迁移）、DA67（LS 编号与片内 M1/M2/M3）、DA148（LS-5 七片发号登记）、DA157（本片正式立项）、用户 2026-12-13 裁定（「三子片分开立项」+「拒绝删除」）。
> 前置实测见 `docs/programdb/design/l2-slice-datatype.md`（摸底底稿，9108e1c6de）与 `docs/programdb/evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39-76`。
> **状态：已立项（DA157，2026-12-13）；M1 未开工。** 本文是正式立项的片设计；摸底稿保留在原位作证据链，不改动。
> 本片只覆盖登记子拆分 a（脊梁）六表；b 叶类型、c 签名簇后续各自发号（LS-5b / LS-5c 待定），本片不预占。

## 0 一句话

DataType 脊梁六表（Composite / Component / DT_PARENT_CHILD / Categories / Archive IDs / 版本表）的行
**已经在内核表引擎里服务**（长键主表语料中 `reader=ok`），所以本片和 LS-3 同型：不是「把行搬进内核」，
而是证明脊梁逐表行等价、盘清 datatype_id 分配/解析归属、把跨片删除策略从现状的非对称处理
收紧为「被引用即拒绝删除」的显式契约，并留下「无 JVM 可读」的证据。
行「已在内核」不等于「行编解码已归内核」——后者须逐表对拍（摸底稿 §0）。

## 1 范围

**表**（行数取自 npp `-noanalysis` 基线，`evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39-76`；本片只含 a 子拆分）：

| 表 | 行数（npp） | 字段 | adapter（最新版） |
|---|---:|---|---|
| `Composite Data Types` | 26 | 13（Name, Comment, Is Union, Category ID, Length, Alignment, Number Of Components, Source Archive ID, Source Data Type ID, Source Sync Time, Last Change Time, Pack, MinAlign） | `CompositeDBAdapterV5V6.java:58-65`（ver 6） |
| `Component Data Types` | 197 | 7（ParentId, Offset, DtId, FieldName, Comment, Size, Ordinal） | `ComponentDBAdapterV0.java:33-41` |
| `DT_PARENT_CHILD` | 59 | 2（Parent, Child，均 Long） | `ParentChildDBAdapterV0.java:36-38,56` |
| `Categories` | 2 | 2（Name, Parent） | `CategoryDBAdapterV0.java:31-33` |
| `Data Type Archive IDs` | 1 | 5（DomainFileId, Name, Type:byte, LastSync, Dirty:boolean） | `SourceArchiveAdapterV0.java:40-43` |
| `DataTypeManager`（版本表） | —（普通 reader 不开） | 1（String 值，键名含 `DB Version`/`GHIDRA Version`；键 StringField key=4） | 非 adapter 直管，`DataTypeManagerDB.java:98-102,477-519`（`DBStringMap`） |

**本片表计数口径（摸底修正一）**：登记口径「15 基础 adapter → 18 张 `.gbf` 表」与物理实测不符——
物理主表 19 张（15 adapter 管 18 张：Settings 一 adapter 管 4 张含两个 `* Names` 伴随表，其余 14 个各管 1 张；
版本表由 `DBStringMap` 管理、不属 adapter），登记「18」差 1 张伴随表的合并口径未写明（摸底稿 §1、§2）。
本片按 a 子拆分取六表（含版本表），不随登记口径的 18/19 之争变动；STAGE-INDEX 回填时更正为 19 并注合并项。

**代码面**（本片要碰的 Java 边角，行号为 2026-12-13 当前工作树实测）：

- `DataTypeManagerDB`（`DataTypeManagerDB.java:67`）：datatype_id 分配/解析（`createKey :3337-3340`、
  `getTableID :2597-2598`、`getDataType(long) :2038-2055`、`getID :2006-2035`、`getResolvedID :1978-1990`）、
  记录键分配 `Table.getKey()`（`db/Table.java:862-869`，空表返 0、删除不回收）、删除队列
  （`removeInternal :2100-2140`→`addDataTypeToDelete :2117/:2136`→`removeQueuedDataTypes :2142-2167`→
  `deleteDataTypesUsed :2154` 钩子→`deleteDataType :2164` 落删）、替换队列
  （`replaceDataType :1649-1711`→`replaceQueuedDataTypes :1729-1779`→`replaceDataTypesUsed :1759` 钩子）、
  `DBStringMap` 版本键读写（`:98-102,477-519`）。
- `ProgramDataTypeManager`（`ProgramDataTypeManager.java:44`）：删除钩子 `deleteDataTypesUsed :262-279`
  （清 LS-2 / 失效 LS-3、Functions）、替换钩子 `:255-259`（三方并列改列）、事件发出点 13 种
  （`ProgramDataTypeManager.java:89,157-166,169-175,178-184,187-220,223-247`）。
- 六表对应 adapter 的 create/get/update/remove（摸底稿 §3 表）：Composite（`:111/:145/:155/:167`，getRecords `:150`）、
  Component（`:77/:99/:104/:109`）、ParentChild（`:70`/无单条 update/getRecord，`:79` 扫描删）、
  Category（`:92/:64/:74/:102`，根类别固定 0 `DataTypeManagerDB.java:83,:272`）、
  SourceArchive（`:85/:103/:118/:123`，本地记录 `:78-79` 键 `LOCAL_ARCHIVE_KEY`）。

**出片（本片不碰）**：b 叶类型（Typedef/Pointer/Array/Enum(+Values)/Built-in）、c 签名簇
（FuncDef/FuncParam/Calling Conventions）、Settings 四表（归属未定，单列）、
merge/Transformer/IDConverter/Utilities、`dtarchive` 归属文件（11 个，glob 口径摸底稿 §1）。
`Built-in datatypes` 表归 b 子片；但 BUILT_IN 种类（=0）参与 datatype_id 合成（§6），其分配/解析在本片钉死，
表行编解码归 b。

**消费者**：摸底稿 §6.6——无登记的运行期调用次数数字，运行期量级 `[未知]`，本片不引用结构性计数作判据；
静态入口为 `DataTypeManager.java:276 getID`、`:285 getDataType(long)`，高频内部消费者实例见摸底稿 §6.6。
M1 若需量化须运行时插桩（摸底稿 §10）。

## 2 为什么先立 a 脊梁，而不是整片或先 b/c

- 登记子拆分 a/b/c 是按依赖方向切的：脊梁（Composite/Component/ParentChild/Categories/Archive IDs/版本表）
  定义 datatype_id 的种类合成与解析分发，叶类型与签名簇只是消费者。先立脊梁，b/c 的边界
  （谁发行 id、谁引用）才有落点；反之先立叶类型须把脊梁的分配语义重复定义一遍。
- 用户 2026-12-13 裁定「三子片分开立项」：整片 92 文件/28,845 行（2.3× LS-2，登记口径）一次立项的
  停车与回退粒度太粗；分开后每子片可独立回退、独立数表。
- 跨片删除策略（拒绝删除）的切入点在脊梁：删除入口在 `DataTypeManagerDB`（脊梁类），
  三处引用扫描的写方分属 LS-2/LS-3/Functions，但拒绝判定与队列化改造点全在脊梁侧（§6、§9.3）。
  b/c 不先于 a 还有一条硬理由：三处扫描要读的列只有脊梁的 id 定义稳定后才可钉死，
  叶类型行（Pointer→base 等片内引用）删不删取决于脊梁。

## 3 前置（逐条判定，六条判据）

| # | 前置 | 状态 |
|---|---|---|
| 1 | 存储侧先就位（UC-C1/C3/C4） | ✔ 本片范围：五张长键主表语料中 `reader=ok`（摸底稿 §2；LS-4 M1 后原始字节可打开，见契约 §10.1 第 5 条）；版本表 key=4 行编解码未接线——本片 M1 第一件事是把版本表读路径单列勘定（§8 待勘定第 1 项），不计为入口阻断，但 M1 出口不得宣称版本表已对拍直到该项关闭 |
| 2 | L1′ 删除前提（DA85 放宽：可关开关回退 + 不改 `.gbf` 布局） | ✔ 登记评估可满足；本片立项时复核（独立开关形态见 §4 M2、停车条件 §5） |
| 3 | 门禁有结论（DA65 PASS） | ✔ DA65（PASS 6.0s/10%，n=1，不覆盖 import）；本片验收沿用 G6 回归护栏，不得退化 |
| 4 | 片内三类清单齐备 | ✔ 本片写齐：必须同片迁 manager/adapter = §1 代码面；事件/undo 语义面 = §9.4；记录编码面 = §9.1/§9.2。契约 §10.3 条款随本立项同步写入（DA157） |
| 5 | 大语料判据可用（两语料 n≥8 容忍） | ✔ 本片范围：脊梁六表在两语料 `-noanalysis` 基线均有行（Composite 26、Component 197、ParentChild 59、Categories 2、Archive IDs 1，摸底稿 §2/§5；版本表以两键读回对拍计）；零行表四类（Typedefs/FuncDef/FuncParam/Settings）**出本片**，不拖累本片判据⑤。逐表 digest 差分对仍须补（M1 出口判据第 2 条，DA148 补齐路径的本片分摊） |
| 6 | 回滚与停车条件写明 | ✔ 本片 §5 数值化；回退开关见 §4 M2 |

登记订正（随 DA157 一并回填 STAGE-INDEX）：「18 张表」更正为物理 19 张并注合并项（摸底稿 §1）；
「native 仅 `CompositeDataTypeRow` 接线（`rust-core-boundary-contract.md:271`）」与代码树不符——
全仓 grep `CompositeDataTypeRow` 零命中，契约 :271 现为 LS-4 M1 索引 reader 条款（摸底稿 §8-2），以代码树为准更正。

## 4 三个阶段

**`M1` 只读投影与脊梁勘定（已完成：勘定 DA159、骨架 DA160）**
- 版本表（`DataTypeManager`，key=4 StringField）读路径单列勘定：只做 `DB Version`/`GHIDRA Version`
  两条记录的读回对拍、不随脊梁「顺带」进来（摸底稿 §4）——对拍口径在 M1 动工前钉死，写进契约 §10.3 第 5 条。
- 六表逐表 digest 差分对（DA148 补齐路径的本片分摊）：两语料 `-noanalysis` 基线复跑 dbdump 取证
  （LS-4 M1 后索引 reader 状态已变，登记快照须以复跑为准，摸底稿 §7）。
- datatype_id 合成/解码/分配全链复核（§9.2）与四处引用面复核（§9.3）：跨片三方只读存在性扫描
  的骨架定位（不写扫描代码，M1 只钉口径）。
- BUILT_IN 种类 0 与 DEFAULT=0 碰撞举证（摸底稿 §6.1 `[未知]`）：核 builtin 表是否恒非空；
  若首键=0 可达，登记为风险并在本片裁定处置（不得留给 b 子片）。

**`M2` 写路径与删除收紧（已完成：删除收紧 DA161/DA162、脊梁五表行编解码 DA163/DA164）**
- 脊梁六表行体编解码下沉（形态对齐 LS-2 `nativeCodeRowCodec`：独立开关，例如
  `-Dghidra.db.nativeDataTypeRowCodec.enabled`，默认关；关时字节不变）。
- **删除拒绝落地**（用户裁定「拒绝删除」）：三处跨片引用存在性扫描新写只读路径（骨架分别复用
  `CodeManager.java:2636-2644`、`SymbolManager.java:2261-2286` 类型过滤口径、
  `FunctionManagerDB.java:1139-1148` 返回列口径）；拦截点前移至入队前
  （`DataTypeManagerDB.java:2117/:2136` 之前），不在 `deleteDataTypesUsed :2154` 钩子处
  （彼时 `notifyDeleted :2149` 副作用已发生）。拒绝以返回 false/逐项跳过表达（先例
  `:2112-2114` id≤0、批量 `:2131-2133` 逐项跳过），不抛受检 `DataTypeDependencyException`
  （现签名 `DataTypeManager.java:341,356` 未声明，抛它须改接口+实现+调用方，属跨模块签名变更）。
  例外三处按序豁免：BAD 直删（`:2105-2108`、接口 `DataTypeManager.java:332-336,346-350` 占位保留）、
  id≤0（`:2111-2114`）、位域阻塞保留跳删（`:2158-2163`，与跨片引用同命中时的处置顺序须在 M2 动工前钉死）。
- 替换路径保留全表扫描改写语义（§9.5）；SymbolManager 替换异常路径不失效缓存瑕疵
  （`SymbolManager.java:2296-2298`）统一为 finally 失效——此项改 LS-3 侧代码，须与 LS-3 边界单独登记，
  不在本片 M2 默认范围内顺带改（摸底稿 §6.5-3）。

**`M3` 表所有权（出口判据五条全绿关账，DA165；DT 开关翻默认另立单待裁决）**
- 脊梁六表所有权归内核：Java 侧只留 `DataTypeManager` 对象映射（dtCache/builtin 双向映射）与事件翻译；
  内核产结构化变更流 (kind, datatype_id, 旧id→新id 映射)，映射形状沿用 `Map<Long,Long>`（摸底稿 §6.5-5）。
- 出口证据：「无 JVM 可读」六表行与 Java oracle 逐字节相同（工具复用 DA83 `dbdump --verify`）；
  键分配仍归 `Table.getKey()` 单一分配器，内核不得引第二个分配器（契约 §10.2.1 第 5 条同口径）。

## 5 退出判据与停车条件（沿用 LS-1 五条，主语换本片）

1. D7 trace 在脊梁六表上有确定性驱动，两引擎 trace 逐条相同（键序列 + 字段值）。
2. 逐表 digest 差分对全绿：脊梁六表逐表建对（长键五表两语料 `-noanalysis` 基线行数/内容两腿一致；
   版本表两键读回对拍一致）；引用 datatype 记录键的记录按 DA86 名字级比较，不做字节级比较（契约 §10.2 证据口径第 1 条）。
3. 两引擎存盘文件互相读回相等（LS-1 `testEitherEngineReadsTheOthersFile` 同款）。
4. **无 JVM 读脊梁六表行**与 Java oracle 逐字节相同（版本表只认两键对拍口径，不宣称整表等价）。
5. `:SoftwareModeling:test` 与 `:DB:test` 非退化（基线见 LS-3 片设计 §5 第 5 条口径，M1 动工前复跑钉死基线数）。

**停车条件（数值化）**
- `-noanalysis` 基线任一脊梁表行数或内容不等 ⇒ 停；先关开关回退再定位，不得带红基线扩片。
- 记录键编号随引擎变化 ⇒ 停并按 DA88 查法定位（`HashMap` 迭代序泄漏成持久化编号），不得当实现错误归因。
- 合成语料触发跨片拒绝删除而误拒/漏拒（§9.3 三方口径任一不等）⇒ 停；拒绝语义未钉死前不得进 M2。
- 两表非长键 reader（版本表 key=4、C 簇 Calling Conventions key=0）未就绪 ⇒ 本片不得扩围到 c 子片；
  版本表读路径未钉死 ⇒ M1 不得宣称完成。
- BUILT_IN 首键=0 碰撞若在语料中可达 ⇒ 停并裁定处置后方可继续（§6 风险 3）。

## 6 已知风险（都要在 M1 里先量出来，不许边写边发现）

1. **三处引用扫描各有口径缺口**（不能只抄骨架）：LS-2 扫描与清除耦合、返回 void（`CodeManager.java:2633-2654`，
   命中不短路、不上报；`:2634` 自取写锁，预检路径锁安排另行设计）；LS-3 须复刻类型过滤
   （`SymbolManager.java:2268-2285` 仅 PARAMETER/LOCAL_VAR/GLOBAL_VAR 与外部地址 LABEL），
   否则误判非变量类符号的 datatype 列；Functions 仅覆盖返回类型列，thunk 跳过（`FunctionManagerDB.java:1143-1145`）
   在预检中照搬会漏检 thunk 记录，须单独定夺。预检重扫成本在每次删除时逐条比对全表，无索引——
   性能风险须在 M1 量出删除流量级（摸底稿 §6.6 运行期次数 `[未知]`）。
2. **拒绝表达的调用方静默**：主要生产调用方忽略 `remove()` 返回值且无捕获
   （`DataTypeTreeDeleteTask.java:180`、`CategoryDB.java:297` 路径）——返回 false 不断流但 UI 无提示；
   若改抛非受检异常须先钉 UI 侧承接面，属 M2 动工前置（§8 待勘定第 3 项）。
3. **BUILT_IN 种类 0 与 DEFAULT=0 碰撞**：`createKey(0, tableKey)=tableKey`，空表首键=0 将与
   DEFAULT(0) 重合（摸底稿 §6.1 `[未知]`）。代码上成立，实际 builtin 表恒非空与否未核；类别 ID 空间同值异义
   （DEFAULT datatype_id / ROOT_CATEGORY_ID / LOCAL_ARCHIVE_KEY 三处 0）靠上下文区分，误读即错位。
4. **版本表 key=4 非 adapter 直管**：`DBStringMap` 管理、StringField 变长键，不能沿长键行编解码路线；
   若默认随脊梁顺带进来将扩片。处置单列（§4 M1、契约 §10.3 第 5 条）。
5. **删除后悬空 id 读路径兜底未追**（摸底稿 §10 `[未知]`）：拒绝删除落地后悬空面收窄，
   但存量库中已悬空的 Symbols/Functions 列读时解析失败兜底表现仍须在 M1 追清，不得假设。
6. **`getID` 不校验归属的宽容语义**（`DataTypeManagerDB.java:2019-2027`，注释 `:2020-2022` 自认存疑）：
   外来 `DataTypeDB` 直接返回行键。是否保留在本片钉死（摸底稿 §6.5-7），不得默认沿用。

## 7 本提案要求的三处登记（立项时同步完成）

1. `STAGE-INDEX.md` §2 消歧表 `:50` LS-5 行：状态改「已立项（DA157；a 脊梁先行，b/c 后续各自发号）」；
   §4 第 4 行：范围更正为物理 19 张表口径（脊梁六表/本片、叶类型五表、签名簇三表、Settings 四表待定）、
   前置六项按 §3 回填、验收口径按 §5；§4.1 `:203` LS-5 行：同口径回填。
2. `rust-core-boundary-contract.md` §5 新增 LS-5 行（状态：已立项 DA157，a 脊梁；不变量见 §10.3）；
   新增 §10.3 条款（本片对内核的义务与不变量）。
3. `decision-log-da120-152-slices.md` 尾部追加 DA157 条目（本立项裁决与三处登记落点）。
   `design/l2-slice-datatype.md` 摸底稿保留不改（证据链）。

## 8 待勘定（M1 开工前必须回答，按此顺序）

1. **版本表读路径口径**：`DataTypeManager`（key=4）是进本片行编解码，还是仅做两键读回对拍后出片单立项？
   （摸底稿 §4 裁定点；回答写入契约 §10.3 第 5 条后方可开工 M1。）
   **【2026-12-13 已勘定（DA159）】不进本片行编解码，仅两键读回对拍**——已入契约 §10.3 第 5 条
   （`rust-core-boundary-contract.md:469-473`）。出片后另立；两键对拍须新写小 oracle。
2. **逐表 digest 差分对补齐**：脊梁六表逐表对的工具链与期望基线（摸底稿 §7；DA148 补齐路径本片分摊）。
   **【2026-12-13 已勘定（DA159）】判据口径已钉**：工具 `tools/run-l2-baseline-pair.ps1`
   （java 腿显式关两行编解码开关 `nativeL2IndexRow/nativeCodeRowCodec=false`，native 腿显式开；
   行级掩码用 dbdump `--raw` 输出逐字节对位）。证据落盘：
   `evidence/ls5a-spine-digest/20261213-npp-r2/`（npp：五表中 Component/ParentChild/Categories BODY 同；
   Composite/ArchiveIDs BODY 异，行级核对证实差异全在墙钟/UniversalID 轴，见 `20261213-npp-r2-rowdiff/masked-diff-v2.txt`）；
   第二语料 shell32 同口径 `20261213-shell32-r1/`（五表中 Component 427/ParentChild 63/Categories 4 BODY 同；Composite 131/ArchiveIDs 1 BODY 异，行级掩码见 `20261213-shell32-r1-rowdiff/masked-diff.txt`）；版本表不计入
   `COUNT+KEYFN+ BODYFN` 判据（按第 1 项两键对拍口径另办）。`-noanalysis` 基线逐表
   `COUNT+KEYFN` 两腿全同是硬门，BODY 差异须逐表做行级掩码归因后方判同型等价（§5 第 2 条行级细化）。
3. **拒绝删除的承接面**：返回 false 时 UI/调用方如何提示（`DataTypeTreeDeleteTask.java:180` 现忽略返回值）；
   批量 `remove(List,…)`（`DataTypeManager.java:356`，void）的逐项跳过语义是否可接受为最终口径，
   还是须改签名并登记跨模块变更面。
   **【2026-12-13 已勘定（DA159）】维持现有 `boolean false` / 批量逐项跳过，不改签名、不登记跨模块变更**——
   单删 `remove` 无 throws（`DataTypeManager.java:341`）、批量仅声明 `CancelledException`（`:356`），
   改受检 `DataTypeDependencyException`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/data/DataTypeDependencyException.java`，非 `DataTypeManager.java:25`）须动接口+全部实现+全部调用方，与现有
   false/跳过先例不一致。生产调用方无一处消费单删返回值（`:180`/`:185`、`CategoryDB.java:297,515`、
   `DataTypeSymbol.java:153`、`CompEditorModel.java:1358`、`StackEditorModel.java:1098`、
   `DataTypeMergeManager.java:839,850` 均忽略），承接面定稿：
   - **单删被拒**：`DataTypeTreeDeleteTask.removeNode`（`:175-187`）接 `:180` 返回值，`!removed` 时
     `plugin.getTool().setStatusInfo(...)` 状态栏提示（该删除为后台 Task 无模态父窗口；`setStatus` 包内不可见，
     须用 `getTool().setStatusInfo` 或在 plugin 暴露 public helper）。
   - **批量被拒**：`DataTypeManagerDB.removeInternal(List)`（`:2123-2140`）收集跳过项循环末发**一条** `Msg.warn`
     汇总（复用 `:2160` 位域 warn 风格）；`remove(List)`（`:2201-2220`）跨 chunk 汇总只发一条——
     `removeInternal` 改返私有结果不改 public 接口；UI 层 `DataTypeTreeDeleteTask.run()` 累计后发一条状态栏汇总。
   - **`CategoryDB.removeCategory`（`:278-314`）必须补门禁**：现为无条件删类别记录（`:304-307`），
     若批量逐项跳过会留「类别已消失、类型仍在」静默面；须在 `:304` 前确认本类别类型已删空（`return false`），
     并修正 `:291` 递归忽略返回值问题。
   - 批量路径现无 BAD 分支（BAD 落入 `:2131-2133` id≤0 跳过，与单删 `:2105-2108` 直删不一致），M2 统一口径。
   - 已知局限：`boolean false` 不能区分「不存在/id≤0/跨片引用拒绝」原因，须在拒绝点 `Msg.warn` 记录原因；
     精确原因表达若产品要求须另行登记签名变更（触动面清单见勘定底稿，此处不预占）。
4. **位域阻塞与跨片引用同命中时的处置顺序**：位域登记只在通知回调中产生（`:2341` 链），须在排空循环内才有值；
   预检点晚于该登记还是单独处理，须先钉（复核结论 (a)）。
   **【2026-12-13 已勘定（DA159）】钉序已定**：① BAD/id≤0 豁免 → ② 跨片预检前移到入队前 →
   ③ 排空期位域保留作第二道线，保留 id 传入集合剔除、修正单删返回值。第 3 项承接面结论同批落字（§9.3 增补）。
5. **悬空 id 读路径兜底表现**（摸底稿 §10）：Symbols/Functions 读已悬空 datatype_id 的实际表现，M1 追清后登记。
   **【2026-12-13 已勘定（DA159）】实际表现已钉**：`getDataType(long)` 解析层对悬空 id 统一返 `null`
   （`DataTypeManagerDB.java:2038-2056`，无“悬空即抛/即 Bad”分支）；包装层 storage-aware 兜底——
   Variables：`VariableSymbolDB.java:241-255`（storage==null→`DEFAULT`、void storage→`VoidDataType`、
   否则→`Undefined.getUndefinedDataType(size)`）；Functions：`FunctionDB.java:394-410`
   （`DEFAULT`，仅 `hasCustomVariableStorage()` 时再看 storage 得 void/Undefined）；
   LS-2 `Data` 路径无兜底（`CodeManager.java:3055-3057`，仅登记、不进本片）。**现有测试未覆盖删除后
   跨片悬空读，M1 须新增存量悬空用例**。M2 内核须复刻“Symbols 无条件看 storage、Functions 条件看 storage”差异。
6. **BUILT_IN 首键碰撞举证**（摸底稿 §6.1）：builtin 表恒非空否；可达时的处置裁定。
   **【2026-12-13 已勘定（DA159）】不可达，举证链闭合**：`BuiltinDBAdapterV0.java:92-96`
   `if (tableKey<=100) tableKey=100` 后 `createKey(BUILT_IN=0, tableKey)`，故所有 builtin id 恒 ≥100，
   空表首键=0 与 DEFAULT=0 碰撞在现行代码不可达；唯一建行入口为 `createRecord`
   （`DataTypeManagerDB.java:3072/:3080` 的 `createBuiltIn/createMissingBuiltIn` + `BuiltInDtArchiveDB.java:41-45,87-98` 单例播种，先于用户创建）。
   `createKey(0,0)=0` 若真出现会被 `getDataType(0)` DEFAULT 分支吞掉（`:2042-2044`）——该陷阱因钳制不触发。
   语料首键经验佐证仍缺 `dbdump --rows` 主键列输出（`tables.txt:40` 仅 schema/行数），仅作佐证不阻塞裁定；M2 可直接采用 `tableKey>=100` 不变量。
7. **NativeCodeView 平面 proto_id/datatype 布局**（摸底稿 §10 `[未知]`）：与 Java 侧一致性复核（归 LS-2 邻域，只钉口径不扩片）。
   **【2026-12-13 已勘定（DA159）】一致，差异清单空（只钉口径不扩片）**：Java `NativeCodeView.java:89-132`
   五 `structLayout` 与 Rust `ffi_code.rs:8-62` `#[repr(C)]`、C 头 `ghidra_native_db.h:1128-1176` 逐字段同构
   （字段顺序/类型/偏移/尺寸全同，含尾部填充）。`proto_id` 口径 = Instructions 表 `PROTO_ID_COL`
   （`InstDBAdapter.java:37-41`，int 行键）引用 Prototypes 表 Keys（`PrototypeManager.java:52,280,292`；
   `ProtoDBAdapterV1.java:71,82-83`），不是 datatype_id 合成值；`datatype_id` 口径 = Data 表 LongField
   原值（`DataDBAdapter.java:37-40`），本平面无种类高位解码（合成归 `DataTypeManagerDB.createKey`）。
   保障现状 = 双边单元测试断言（`NativeCodeViewTest.java:211-239` + `ffi_code.rs:2500-2594`），非编译期静态断言，
   Java↔Rust 无自动交叉对拍；本项零确认偏差。

## 9 侦察结果（2026-12-13，只读；内容源自摸底稿 `l2-slice-datatype.md` 与立项复核）

### 9.1 脊梁六表真实编码（`M1` 第 1 项）

- Composite：`CompositeDBAdapterV5V6.java:58-65`（ver 6，13 列，列名见 §1）；create `:111`、get `:145`、
  update `:155`、remove `:167`，`getRecords :150`（摸底稿 §3）。
- Component：`ComponentDBAdapterV0.java:33-41`（7 列）；create `:77`、get `:99`、update `:104`、remove `:109`；
  抽象声明 `ComponentDBAdapter.java:71-107`。
- ParentChild：`ParentChildDBAdapterV0.java:36-38,56`（2 列 Parent/Child 均 Long）；create `:70`、
  无单条 update/getRecord、扫描删 `:79`。父子记录清理在删除路径 `:2371`（`deleteDataTypeRecord` 内一带）。
- Categories：`CategoryDBAdapterV0.java:31-33`（2 列 Name/Parent）；createRecord `:92`、get `:64`、
  update `:74`、remove `:102`。根类别固定 0（`DataTypeManagerDB.java:83 ROOT_CATEGORY_ID`、`:272` 建根）；
  类别用本表裸键、不加种类偏移（`CategoryDBAdapterV0.java:88`），事件里类别 ID 与 datatype_id 分开发（§9.4）。
- Archive IDs：`SourceArchiveAdapterV0.java:40-43`（5 列）；create `:85`、getRecord `:103`、update `:118`、
  removeRecord `:123`、`deleteRecord :98`；本地管理器记录 `:78-79`（键 `LOCAL_ARCHIVE_KEY=0`）。
- 版本表：非 adapter，由 `DataTypeManagerDB.java:98-102,477-519` 的 `DBStringMap` 管理；键 StringField（key=4），
  值含 `DB Version`/`GHIDRA Version`（`DB_VERSION=3`，`:81`）。**长键行编解码路线不适用**，单列处置（§4 M1、§8 第 1 项）。
- 记录键分配：各子表建记录前 `createKey(种类, table.getKey())`（Composite `CompositeDBAdapterV5V6.java:124`、
  Component `ComponentDBAdapterV0.java:80`、Category 裸键 `CategoryDBAdapterV0.java:88`）；
  升级路径沿用旧记录键重建、不重新分配（摸底稿 §6.1）。

### 9.2 datatype_id 合成/解码/分配（`M1` 第 2 项）

- 合成：`DataTypeManagerDB.java:3337-3340` `createKey(tableID, tableKey)` = `(long)tableID << 56 | tableKey`；
  种类常量 `:85-94`（BUILT_IN=0, COMPOSITE=1, COMPONENT=2, ARRAY=3, POINTER=4, TYPEDEF=5, FUNCTION_DEF=6,
  PARAMETER=7, ENUM=8, BITFIELD=9；BITFIELD 仅编码无表）。
- 解码：`:2597-2598` `getTableID(dataID) = dataID >> 56`（`DATA_TYPE_KIND_SHIFT=56`，`:96`）。
- 记录键分配 = `Table.getKey()` = maxKey+1（`db/Table.java:862-869`，空表返 0、键单调递增、删除不回收）；
  内核不得引第二个分配器（契约 §10.2.1 第 5 条同口径，本片 M3 沿用）。
- 哨兵：`DEFAULT_DATATYPE_ID=0`、`NULL_DATATYPE_ID=-1`、`BAD_DATATYPE_ID=-2`
  （`DataTypeManager.java:52,57,62`）；解析端 `DataTypeManagerDB.java:2038-2055` `getDataType(long)`：
  -1→null、0→`DataType.DEFAULT`、-2→`BadDataType`，余者按高位种类分发（BUILT_IN 走 builtin 表、
  BITFIELD 走位域合成、`dtCache` 兜底）。
- 双向映射：`getID(DataType)`（`:2006-2035`）——位域走 `createKey(BITFIELD,…)`（`:2017`）、
  DB 类型直接返回行键 `dtDb.getKey()`（`:2019-2027`，注释 `:2020-2022` 自认不校验归属，§6 风险 6）、
  builtin 查 `builtIn2IdMap`（`:2030`）；`getResolvedID`（`:1978-1990`）先 resolve 再取 ID。
- 本地/Universal 双轨：`LOCAL_ARCHIVE_KEY=0`、`BUILT_IN_ARCHIVE_KEY=1`（`DataTypeManager.java:69-72`）；
  本管理器 UniversalID 取自 DB 数据库 ID（`DataTypeManagerDB.java:853,861`，0→null 表示未升级）；
  创建分发 `createDataType :2695-2754`（新本地类型 `:2705`、无源 archive 配新 UniversalID `:2709`、
  外来 archive 存其 SourceArchiveID 值 `:2711-2713`）。**跨片列只许存本地 id，禁止存 UniversalID**（摸底稿 §6.5-6）。

### 9.3 引用面与删除/替换传播（`M1` 第 3 项）

**跨片引用面（物理列留原片，LS-5 只发行值定义替换/拒绝契约）**

| 持有方 | 列 | 位置 | 处置 |
|---|---|---|---|
| LS-2 `Data` 表 | `DATA_TYPE_ID_COL=0` | `DataDBAdapter.java:40`；读 `CodeManager.java:2640,3055,3390,3678`、写 `DataDBAdapterV0.java:164` | 只存 long |
| LS-3 `Symbols` 表（稀疏第 7 列） | `V6_SYMBOL_DATATYPE_COL=7` | `SymbolDatabaseAdapterV6.java:50`（V5 同 7、V4 同 7、V3 为 8）；读 `SymbolManager.java:304,352,357,2286`、写 `SymbolDB.java:545,560` | 只存 long；Function 参数/变量不单独存列、即 Symbols 行 |
| Functions 表（返回类型） | `RETURN_DATA_TYPE_ID_COL=0` | `FunctionAdapter.java:37`；读写 `FunctionDB.java:388,395`，替换扫描 `FunctionManagerDB.java:1147,1150` | 只存 long |
| LS-5 内部 | Pointer→base `PointerDBAdapter.java:37`；Array→element `ArrayDBAdapter.java:33`；Component→成员 `ComponentDBAdapter.java:35`；Typedef→base `TypedefDBAdapter.java:35`；FunctionDefinition→返回 `FunctionDefinitionDBAdapter.java:51` 一带 | LS-5 内引用归内核（b/c 子片表行归各自子片，id 定义归本片） |

**现行删除语义（非对称，本片立项收紧的起点）**
- 队列化删除 `DataTypeManagerDB.java:2142-2167`：先 `removeUseOfDataType :2149`（`notifyDeleted :2184` 级联，
  父类型可经 `addDataTypeToDelete :2307-2312` 继续排队，`:2309 deleteStarted()`）→
  `deleteDataTypesUsed(deletedIds) :2154`（先于删记录）→ 逐 id `deleteDataType(id,true) :2164`。
- Program 侧钩子 `ProgramDataTypeManager.java:262-279`，注释 `:263-265` 原文确认悬空隐患：
  LS-2 `clearData(deletedIds) :272` 真处理（全表扫描清命中 Data，`CodeManager.java:2633-2654`，
  逐地址 `clearCodeUnits`；注释 `:267` 自认应替换而非清除）、
  LS-3 `invalidateCache(false) :277` 与 Functions `:278` 只失效不改列。
- 拒绝删除口径（用户裁定，契约 §10.3）：拦截点**前移至入队前**——钩子处（`:2154`）已产生
  `notifyDeleted`/`deleteStarted` 副作用，彼时拒绝会留下「已通知、未落库」不一致中间态；
  真正「删除前」拦截须落在 `addDataTypeToDelete`（`:2117` 单删 / `:2136` 批量）之前。
  拒绝表达不用受检 `DataTypeDependencyException`（`DataTypeManager.java:341` `boolean remove` 无 throws、
  `:356` 批量仅声明 `CancelledException`；照搬须改接口+全部实现+全部调用方）——
  先例为返回 false（单删不存在/哨兵 `:2101-2114`）与逐项跳过（批量 `:2131-2133`）、警告保留跳删（位域 `:2160-2162`）。
- 例外三处按序豁免：(a) BAD 直删 `:2105-2108` 绕过排队与钩子（批量路径无此分支，BAD 落入 `:2131-2133` 跳过）；
  (b) id≤0 拒绝 `:2111-2114`（批量 `:2130-2133`）；(c) 位域阻塞保留 `:2158-2163`
  （登记入口 `blockDataTypeRemoval :2082-2092`，文档 `:2075-2079`；每轮删后清空 `:2166`）。
  扫描/拒绝必须将 BAD 豁免置于判定之前或之外；位域与跨片引用同命中顺序见 §8 第 4 项。
- **承接面与同命中顺序增补（2026-12-13 勘定，DA159）**：承接面定稿维持 `boolean false` / 逐项跳过不改签名
  （§8 第 3 项）；同命中全局序 BAD 直删 > id≤0 拒绝 > 跨片引用拒绝（入队前，`blockedRemovalsByID` 此时恒
  `null`、无预登记入口）> 位域保留（排空期后置兜底）（§8 第 4 项）。批量 BAD 分支缺失、`CategoryDB` 无门禁、
  级联入队须集中预检三项列为 M2 前置缺口（§8 第 3/4 项细化）。
- 三处扫描现状（复核订正）：三方均只有「全表扫描+改写/清除」，无只读存在性查询 API；
  可复用骨架分别为 `CodeManager.java:2636-2644`、`SymbolManager.java:2261-2286`、
  `FunctionManagerDB.java:1139-1148`。订正一处旧引用：`SymbolManager.java:304,352,357` 不是删除/替换扫描，
  是旧变量存储升级/迁移代码（`:292-294` 过滤、`:300 moveReferencesTo`；`:329-386 migrateFromOldVariableStorageManager`）；
  真正的符号 datatype 列全表扫描是 `replaceDataTypes :2259-2299`（类型过滤 `:2268-2285`，读列 `:2286`）。当前删除路径根本不调用它。

**替换语义（保留不动）**
- 入口 `DataTypeManagerDB.java:1649-1711`：目标先克隆（resolve）进管理器（`:1663-1676`）→ `replace() :1713-1727`
  （替换类型 `dependsOn` 被替换类型则抛 `DataTypeDependencyException :1720-1723`）。
- `replaceQueuedDataTypes :1729-1779`：先 `replaceUsesInOtherDataTypes :1752` 通知 LS-5 内父类型 →
  建 `Map<Long,Long> 旧ID→新ID :1755` → 钩子 `replaceDataTypesUsed :1759`（声明 `:1785`）→
  删旧记录（notify=false，`:1769`）→ 发替换通知（`:1777`）。
- Program 侧钩子三方并列改列（`ProgramDataTypeManager.java:255-259`：Code/Symbol/Function 各调
  `replaceDataTypes(map)`）；Archive 侧两钩均 no-op（`ArchiveDataTypeManagerDB.java:381-388`，独立 archive 无外部持有方）。
  三方实现均为全表扫描匹配改写（Code `CodeManager.java:3385-3405`、Symbol `SymbolManager.java:2259-2299`、
  Function `FunctionManagerDB.java:1137-1163`，仅返回类型列、跳 thunk）。

### 9.4 事件面与缓存失效（`M1` 第 4 项）

- 事件枚举 13 种（`ProgramEvent.java:96-108`）：`DATA_TYPE_CATEGORY_ADDED/REMOVED/RENAMED/MOVED`、
  `DATA_TYPE_ADDED/REMOVED/RENAMED/MOVED/CHANGED/SETTING_CHANGED/REPLACED`、`SOURCE_ARCHIVE_ADDED/CHANGED`。
- Program 侧发出点全在翻译层 `ProgramDataTypeManager.java`（`:89`、`:157-166`、`:169-175`、`:178-184`、
  `:187-220`、类别 `:223-247`），载荷均为 datatype_id 本地长整型；替换事件额外带旧路径与替换类型对象。
  Archive 侧镜像发出点 `ArchiveDataTypeManagerDB.java:310,318,325,333,341,348` 与类别 `:355,362,369,376`。
- 非 ProgramEvent 内部面：`InvalidatedListener`（接口 `InvalidatedListener.java:27`，注册
  `DataTypeManagerDB.java:2059-2066`，触发 `:2068-2072`）、`DataTypeManagerChangeListener`
  （注册 `DataTypeManager.java:307,313`，实现转发 `DataTypeManagerDB.java:3480-3486`，适配器
  `DataTypeManagerChangeListenerHandler.java:34,43,51`）、对象级回调 `dt.notifyDeleted()`（`:2341`）、
  `dataTypeDeleted :2351`、`dataTypeReplaced :1777`。
- LS-5 自有缓存整表失效：`DataTypeManagerDB.java:3279-3299`（dtCache/sourceArchive 缓存/builtin 双向映射/
  类别缓存/settings/`lazySortedDataTypes`/`enumValueMap`/UniversalID 索引），末尾 `fireInvalidated()`（`:3295`）。
- 契约口径（摸底稿 §6.5-4/5）：内核只产结构化变更流 (kind, datatype_id, 旧→新映射)，壳翻译为 ProgramEvent；
  跨片缓存各片自理，失效时机由替换/删除契约钉死（拒绝删除后删除路径的 `invalidateCache(false)` 仅剩无引用删成功时触发）。

### 9.5 测试面现状

- 本轮未跑测试（立项轮只改文档）；基线数（`:SoftwareModeling:test` 与 `:DB:test`）随 M1 动工前复跑钉死（§5 第 5 条）。
- 摸底稿 §10 六项缺口转入 §8 待勘定，不在立项轮关闭。
