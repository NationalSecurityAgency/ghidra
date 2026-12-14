# `LS-5b` 片设计：DataType 叶类型子片（`program.database.data` b 子拆分）

> 依据：DA64（L2 = 业务域纵向迁移）、DA67（LS 编号与片内 M1/M2/M3）、DA148（LS-5 七片发号登记）、
> DA157（LS-5a 立项，三子片分开立项）、DA165（LS-5a M2/M3 关账）、DA166（登记漂移回填）、
> 用户 2026-12-14 裁定（「直接发号 LS-5b，建立目标，开工」）。
> 前置实测见 `docs/programdb/design/l2-slice-datatype.md`（摸底底稿，9108e1c6de）与 LS-5a 片设计
> `docs/programdb/design/l2-slice-datatype-design.md`（脊梁六表已立项并关账）。
> **状态：已立项（DA167，2026-12-14）；M1/M2/M3 已关账（DA168/DA169，2026-12-14），出口判据五条全绿。** 本文是正式立项的片设计；摸底稿保留在原位作证据链，不改动。
> 本片只覆盖登记子拆分 b（叶类型）五表（六张物理表，Enum Values 独立成表）；c 签名簇、Settings 后续各自发号（LS-5c 待定），本片不预占。

## 0 一句话

叶类型五表（Typedef / Pointer / Array / Enum + Enum Values / Built-in）的行**同样已经在内核表引擎里服务**
（摸底稿 §1：两语料 `-noanalysis` 基线实测 17/13/3/2/53 行，Typedefs 零行），所以本片和 LS-5a 同型：
不是「把行搬进内核」，而是证明叶类型逐表行等价、盘清叶内引用（Pointer→base、Array→element、
Typedef→base）的删除/替换传播口径，并留下「无 JVM 可读」的证据。
本片与 LS-5a 的关键差异有三：① **Built-in 表是 BUILT_IN 种类（0）的行体归属**——id 合成/解析已在 a 子片钉死
（契约 §10.3 不变量第 6 条，钳制 `tableKey>=100` 不变量），本片只取行编解码；② **Typedefs 在两语料零行**——
digest 差分对判据对该表不适用，须以构造测试或含 typedef 语料兜底（§8 第 1 项，M1 动工前钉死）；
③ **Enum Values 无 datatype_id**——其行键为裸 `Enum Value ID`、以 `Enum ID` 列回指 Enum 表行键，
不走种类高位合成，逐表对拍口径须单列。
行「已在内核」不等于「行编解码已归内核」——后者须逐表对拍（摸底稿 §0）。

## 1 范围

**表**（行数取自 npp `-noanalysis` 基线，`evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39-76`；
本片只含 b 子拆分，字段为 2026-12-14 当前工作树实测）：

| 表 | 行数（npp） | 字段 | adapter（最新版） |
|---|---:|---|---|
| `Typedefs` | **0** | 8（Data Type ID, Flags:Short, Name, Category ID, Source Archive ID, Universal Data Type ID, Source Sync Time, Last Change Time） | `TypedefDBAdapterV2.java:34-48`（`V2_SCHEMA:43`，键名 `Typedef ID`） |
| `Pointers` | 3 | 3（Data Type ID, Category ID, Length:byte） | `PointerDBAdapter.java:33-35`（`SCHEMA`，键名 `Pointer ID`） |
| `Arrays` | 13 | 4（Data Type ID, Dimension:Int, Length:Int, Cat ID） | `ArrayDBAdapterV1.java:40-44`（`V1_SCHEMA`，键名 `Array ID`） |
| `Enumeration Data Types` | 2 | 8（Name, Comment, Category ID, Size:byte, Source Archive ID, Source Data Type ID, Source Sync Time, Last Change Time） | `EnumDBAdapterV1.java:43-48`（`V1_ENUM_SCHEMA`，键名 `Enum ID`） |
| `Enumeration Values` | 53 | 4（Name, Value, Enum ID, Comment） | `EnumValueDBAdapterV1.java:32-34`（`SCHEMA`，键名 `Enum Value ID`，索引列 `ENUMVAL_ID_COL`） |
| `Built-in datatypes` | 17 | 3（Name, Class Name, Category ID） | `BuiltinDBAdapterV0.java:35-37`（`V0_SCHEMA`，键名 `Data Type ID`） |

**本片表计数口径**：物理六表（Enum 与 Enum Values 分列）。LS-5a 片设计 §1 的「物理主表 19 张」口径下，
b 子拆分含上列六张；Enum Values 的行键是本表裸键（`table.getKey()`，`EnumValueDBAdapterV1.java:68`），
不经 `createKey` 合成——与 Enum 行的 `Enum ID` 键（亦为裸表键，`EnumDBAdapterV1.java:85` 的
`createRecord(key)`，其中 key 由调用方按种类合成后传入，见 §9.1）分工不同，逐表对拍时按裸键比较。

**代码面**（本片要碰的 Java 边角，行号为 2026-12-14 当前工作树实测；五表对应 Manager 类：
`TypedefDB.java` / `PointerDB.java` / `ArrayDB.java` / `EnumDB.java` / `BuiltInDataTypeManagerDB.java`）：

- 五表 adapter 的 create/get/update/remove（摸底稿 §3 表）：Typedef（`TypedefDBAdapterV2.java:86/:103/:113/:122`，
  `getRecords:108`）、Pointer（抽象声明 `PointerDBAdapter.java:124-154`，V2 实现 `:61/:72/:87/:82`，`getRecords:77`）、
  Array（`ArrayDBAdapterV1.java:76/:91/:106/:101`，`getRecords:96`）、Enum（`EnumDBAdapterV1.java:81/:99/:109/:117`，
  `getRecords:104`）、EnumValue（`EnumValueDBAdapterV1.java:66/:77/:87/:82`，`getRecords:97`）、
  Builtin（`BuiltinDBAdapterV0.java:89/:69/:79/:84`，`getRecords:107`）。
- 叶内引用列（摸底稿 §9.3/§184）：Pointer→base `PointerDBAdapter.java:37`（`PTR_DT_ID_COL=0`，即
  `Data Type ID` 列存被指基类型 datatype_id）、Array→element `ArrayDBAdapter.java:33`、Typedef→base
  `TypedefDBAdapter.java:35`——三列均只存 long，归本片内核（id 定义归 LS-5a，行体归本片）。
- Built-in 播种与钳制：`BuiltinDBAdapterV0.java:92-96` 建行前 `if (tableKey<=100) tableKey=100`；
  单例播种先于用户创建（`BuiltInDtArchiveDB.java:41-45,87-98`，DA159 引）。本片只取行编解码，
  钳制语义与 `tableKey>=100` 不变量沿用契约 §10.3 不变量第 6 条，不在本片重裁。
- 删除/替换传播（沿用 LS-5a 已立契约，不另立）：`DataTypeManagerDB` 删除队列 / 替换队列
  （`removeInternal`→`addDataTypeToDelete`→`removeQueuedDataTypes`→`deleteDataType`，LS-5a 片设计 §4/§9.3）；
  叶内父类型经 `notifyDeleted` 级联（Component→成员同型机制）——叶内引用被删时父行（Pointer/Array/Typedef）
  的通知处置在 M1 勘定（§8 第 3 项），跨片三方（LS-2/LS-3/Functions）拒绝契约已由 LS-5a 钉死（契约 §10.3
  不变量第 3 条），本片直接继承、不重做。

**事件面**（沿用 LS-5a §9.4 口径，本片只登记叶类型涉及面）：13 种 `ProgramEvent` 中
`DATA_TYPE_ADDED/REMOVED/RENAMED/MOVED/CHANGED/REPLACED` 与类别四种均可由叶类型触发
（Typedef 改名/改基、Enum 值增删经 `EnumDB` 内部面）；内核只产结构化变更流
`(kind, datatype_id, 旧id→新id 映射)`，13 种事件发出仍归 Java 壳翻译层
（`ProgramDataTypeManager.java:89,157-166,169-175,178-184,187-220,223-247`，契约 §10.3 范围第 4 条）。
本片不新增事件类型、不改翻译层。

**编码面**（五表逐表，最新版 adapter 为准）：

- Typedef：`TypedefDBAdapterV2` ver 2，8 列（Long/Short/String/Long/Long/Long/Long/Long），
  键名 `Typedef ID`；历史版本 V0/V1 由升级路径沿用旧键重建、不重新分配（摸底稿 §6.1）。
- Pointer：`PointerDBAdapterV2`（基类 `PointerDBAdapter.java:33-35` SCHEMA，ver 取
  `PointerDBAdapterV2.VERSION`），3 列（Long/Long/Byte），键名 `Pointer ID`，索引列 `PTR_CATEGORY_COL=1`。
- Array：`ArrayDBAdapterV1` ver 1，4 列（Long/Int/Int/Long），键名 `Array ID`，索引列 `V1_ARRAY_CAT_COL`。
- Enum：`EnumDBAdapterV1` ver 1，8 列（String/String/Long/Byte/Long/Long/Long/Long），键名 `Enum ID`。
- EnumValue：`EnumValueDBAdapterV1` ver 1，4 列（String/Long/Long/String），键名 `Enum Value ID`，
  索引列 `ENUMVAL_ID_COL`（`Enum ID` 列）；行键裸分配（`:68 table.getKey()`）。
- Builtin：`BuiltinDBAdapterV0` ver 0，3 列（String/String/Long），键名 `Data Type ID`，
  索引列 `V0_BUILT_IN_CAT_COL`。

## 2 为什么 b 单独立项、且排在 a 之后

登记口径（DA148）已把 LS-5 拆为 a 脊梁 / b 叶类型 / c 签名簇三子片分开发号，用户于 2026-12-13 裁定
「三子片分开立项」。b 的依赖理由：叶类型行引用的 datatype_id 合成/解码与解析分发由 a 子片钉死
（契约 §10.3 范围第 2 条：种类常量 `DataTypeManagerDB.java:85-94` 含 ARRAY=3、POINTER=4、TYPEDEF=5、
ENUM=8，BUILT_IN=0 行归本片）；叶内父子引用（Pointer→base 等）的删除传播须在脊梁拒绝契约
（DA161/DA162 已落地）之后接续，不得在 a 未关账时并行改删除路径。a 子片已于 DA165 关账，
故 b 可在本片独立立项开工（用户 2026-12-14 裁定）。

## 3 前置六条（对 b 范围重判）

| # | 判据 | b 范围判定 |
|---|---|---|
| 1 | 大语料长键表 reader 就绪（LS-4 M1 后） | ✔ 五表行键均为长整型裸键或种类合成键，走既有长键 reader 路线（LS-5a 五表同路线已验）；Enum Values 裸键同理。版本表 key=4 的 StringField 键问题不涉本片（版本表已出片，契约 §10.3 不变量第 5 条） |
| 2 | datatype_id 分配/解析归属已钉 | ✔ LS-5a 已钉（契约 §10.3 范围第 2 条）：`createKey:3337-3340`、种类常量 `:85-94`、哨兵语义、`getDataType:2038-2055` 分发；BUILT_IN 首键碰撞已证不可达（DA159）。本片只补叶内三引用列的**行体**归属 |
| 3 | 删除/替换契约已立 | ✔ 跨片拒绝删除契约（DA161/DA162，契约 §10.3 不变量第 3 条）已关账；本片只勘定**叶内级联**（父类型被删时 Pointer/Array/Typedef 行处置）并入既有契约，不另立拒绝语义 |
| 4 | 片内三类清单齐备 | ✔ 本片写齐：代码面 = §1 代码面；事件面 = §1 事件面；编码面 = §1 编码面。契约 §10.4 条款随本立项同步写入（DA167） |
| 5 | 大语料判据可用（两语料 n≥8 容忍） | **△ 部分可用**：Built-in(17)/Arrays(13)/Pointers(3)/Enum(2)/Values(53) 两语料均有行，可建 digest 差分对；**Typedefs 两语料零行**（摸底稿 §5：`-noanalysis` 导入不写 typedef 行，用户显式操作才写）——该表判据须以构造测试兜底或另找含 typedef 语料，口径在 M1 动工前钉死并登记（§8 第 1 项）。Enum Values 引用 Enum 行键，按 DA86 名字级比较口径细化（§5 第 2 条） |
| 6 | 回滚与停车条件写明 | ✔ 本片 §5 数值化；回退开关见 §4 M2（独立开关 `ghidra.db.nativeDataTypeLeafRowCodec.enabled`，与 DT 脊梁开关互不牵连） |

## 4 三个阶段

**`M1` 只读投影与叶类型勘定（已完成，DA168）**
- 独立开关骨架：新建 `DataTypeLeafNativeRowSwitch`（属性
  `ghidra.db.nativeDataTypeLeafRowCodec.enabled`，默认关），形态对齐 LS-5a `DataTypeNativeRowSwitch`
  （包私有 final 类、`Boolean.parseBoolean(...,"false")` 口径）；M1 只 ship 开关与绑定点，
  不接任何原生编解码（关/开均走 Java 路径，字节不变）。
- Typedefs 零行基线口径勘定：定构造测试兜底方案（程序内建若干 typedef 行后双引擎对拍）或
  含 typedef 语料的 digest 对方案，写入 §8 第 1 项结论；未钉死前 M1 不得宣称完成。
- 逐表 digest 差分对（DA148 补齐路径的本片分摊）：五张非零行表两语料 `-noanalysis` 基线复跑
  dbdump 取证，工具链与期望基线在 M1 出口前钉死（§8 第 2 项；工具复用 LS-5a 已验的
  `tools/run-l2-baseline-pair.ps1` 双腿钉法，开关换本片叶子开关）。
- 叶内引用删除/替换传播勘定：Pointer/Array/Typedef 父行在基类型被拒删/被替换时的处置
  （级联通知 vs 保留行），与 LS-5a 跨片契约的衔接点定位（§8 第 3 项，只钉口径不写拦截代码——
  跨片拦截已落地，叶内若需新增拦截面在 M2 登记）。
- Built-in 行体勘定：17 行播种顺序与键钳制（`:92-96`）的双引擎一致性只读复核（§8 第 4 项）。

**`M2` 写路径编解码（已完成，DA169）**
- 叶类型五表行体编解码下沉（形态对齐 LS-5a `NativeDataTypeRowCodec` 的 per-table Kind 选择：
  独立开关 `ghidra.db.nativeDataTypeLeafRowCodec.enabled`，默认关；关时字节不变）。
  Enum Values 作为独立 Kind 纳入（裸键、不合成）。
- 叶内级联按 M1 钉死口径落地（若需新增壳侧处置，登记后在 `DataTypeManagerDB` 删除队列衔接，
  不改跨片拒绝契约签名）。

**`M3` 表所有权（已关账，DA169）**
- 叶类型五表所有权归内核：Java 侧只留 `TypedefDB/PointerDB/ArrayDB/EnumDB/BuiltInDataTypeManagerDB`
  对象映射与事件翻译；内核产结构化变更流沿用 `(kind, datatype_id, 旧id→新id 映射)`。
- 出口证据：「无 JVM 可读」五表行与 Java oracle 逐字节相同（工具复用 DA83 `dbdump --verify`）；
  键分配仍归 `Table.getKey()` 单一分配器，内核不得引第二个分配器（契约 §10.2.1 第 5 条同口径）；
  Typedefs 以 M1 钉死的兜底口径（构造测试或 typedef 语料）验无 JVM 读回。

## 5 退出判据与停车条件（沿用 LS-1 五条，主语换本片）

1. D7 trace 在叶类型五表上有确定性驱动，两引擎 trace 逐条相同（键序列 + 字段值）。
2. 逐表 digest 差分对全绿：五表逐表建对（Built-in/Arrays/Pointers/Enum/Enum Values 两语料
   `-noanalysis` 基线行数/内容两腿一致；Typedefs 按 §8 第 1 项兜底口径）；引用 datatype 记录键的
   记录（Pointer/Array/Typedef 三引用列、Enum Values 的 `Enum ID` 列）按 DA86 名字级比较，
   不做字节级比较（契约 §10.2 证据口径第 1 条）。
3. 两引擎存盘文件互相读回相等（LS-1 `testEitherEngineReadsTheOthersFile` 同款）。
4. **无 JVM 读叶类型五表行**与 Java oracle 逐字节相同（Typedefs 按兜底口径，不宣称两语料基线等价）。
5. `:SoftwareModeling:test` 与 `:DB:test` 非退化（基线见 LS-3 片设计 §5 第 5 条口径，M1 动工前复跑钉死基线数）。

**停车条件（数值化）**
- `-noanalysis` 基线任一叶类型表（Typedef 兜底口径除外）行数或内容不等 ⇒ 停；先关开关回退再定位，
  不得带红基线扩片。
- 记录键编号随引擎变化 ⇒ 停并按 DA88 查法定位（`HashMap` 迭代序泄漏成持久化编号），不得当实现错误归因。
- Typedef 兜底口径未钉死（§8 第 1 项）⇒ M1 不得宣称完成；兜底构造测试双引擎不等 ⇒ 停。
- 叶内级联口径未钉死（§8 第 3 项）⇒ 不得进 M2 写路径。
- Built-in 表出现 `tableKey<100` 钳制外行键 ⇒ 停（契约 §10.3 不变量第 6 条护栏，DA159 举证的守门）。

## 6 已知风险（都要在 M1 里先量出来，不许边写边发现）

1. **Typedefs 零行使差分对判据落空**：两语料 `-noanalysis` 基线 Typedefs 恒 0 行且 `root=-1`
   （摸底稿 §2/§5），逐表 digest 对对该表只能验「同空」。兜底方案（构造测试/含 typedef 语料）
   须可复现、计入判据⑤基线，口径未钉死前不得以「零行打平」冒充通过。
2. **Enum Values 裸键与 Enum 行键的双口径**：Enum 行键经种类合成（ENUM=8），Enum Values 行键裸分配、
   以 `Enum ID` 列回指 Enum 行键（`EnumValueDBAdapterV1.java:68`）。跨引擎对拍时 Values 行键序可能
   随插入序变化，须按 DA86 名字级/引用级口径比较，不得字节级硬比键序（§5 第 2 条已钉原则，M1 钉细则）。
3. **叶内级联与跨片拒绝的同命中面**：基类型被跨片引用拒删时，持有它的 Pointer/Array/Typedef 父行
   不动（拒绝保留）——但基类型被**允许删除**（无跨片引用）时父行处置须钉死：级联删除父行、
   还是保留父行成悬空（读路径兜底同 LS-5a §8 第 5 项：`getDataType` 对悬空 id 返 `null`，
   包装层 storage-aware 兜底）。M1 须追清现行实际行为后登记（§8 第 3 项），不得按脊梁口径默认沿用。
4. **Built-in 播种的双引擎确定性**：17 行单例播种若在两引擎下插入序或键分配不同，
   `builtIn2IdMap` 双向映射（契约 §10.3 不变量第 1 条留壳侧）可能漂移。M1 只读复核两引擎
   Built-in 表逐行一致；不一致 ⇒ 按 DA88 查法定位。
5. **`getID` 宽容语义的叶类型面**（`DataTypeManagerDB.java:2019-2027`，LS-5a §6 风险 6 同源）：
   LS-5a 未在本片重裁该语义（契约 §10.3 不变量第 6 条前半仍为「须钉死」态——实际由 LS-5a M1
   勘定维持现状，见 DA160）。本片直接继承维持现状的裁定，不在本片另行收紧或放宽；若叶内引用面
   出现新的宽容读路径，登记为风险而非顺带改。
6. **Enum Values 孤儿行（M1 勘定实证，DA168）**：Enum 类型整行删除后其 Values 行无清理落点成孤儿
   （§8 第 3 项）。本片 M2 编解码只复刻「删 Enum 本行」的现行落点，不顺带修复；孤儿行对读路径无害
   （`getValueIdsInEnum` 经索引列按 Enum 行键查，他者不可见）。修复须另立单登记，不得在本片 M2 顺带改。

## 7 本提案要求的三处登记（立项时同步完成）

1. `STAGE-INDEX.md` §2 消歧表 LS-5 行：状态改「已立项（DA167；a 脊梁已关账 DA165，b 叶类型本片立项，c 待发号）」；
   §4 第 4 行：范围注记回填 b 已立项（五表/六物理表）、前置六项按 §3、验收口径按 §5；§4.1 LS-5 行同口径回填。
2. `rust-core-boundary-contract.md` §5 LS-5a 行状态补记 b 发号；新增 §10.4 条款（本片对内核的义务与不变量）。
3. `decision-log-da120-152-slices.md` 尾部追加 DA167 条目（本立项裁决与三处登记落点）。
   `design/l2-slice-datatype.md` 摸底稿与 `design/l2-slice-datatype-design.md`（LS-5a 片设计）保留不改（证据链）。

## 8 待勘定（M1 开工前必须回答，按此顺序）

1. **Typedefs 零行兜底口径**：构造测试方案（程序内建 typedef 后双引擎逐行对拍）还是另找含 typedef
   语料建 digest 对？判据⑤基线数如何计入？（摸底稿 §2/§5；回答落字本项后方可宣称 M1 完成。）
   **【2026-12-14 已勘定（DA168）】兜底口径钉死为构造测试**：两语料零行不变，digest 对只验「同空」；
   逐行等价由内存构造测试兜底——`DataTypeLeafAdapterOracleTest#testTypedefFallbackRowsRoundTripExactly`
   经 `TypedefDBAdapterV2.createRecord` 建行后八列全断言（Data Type ID/Flags/Name/Category ID/
   Source Archive ID/Universal Data Type ID/Source Sync Time/Last Change Time）+ 类别索引 + 迭代计数 +
   删后 miss；空表腿由 `testEmptyTablesReadBackEmpty` 覆盖（本片 §9.5 基线数已钉）。
   M2 原生行回来后同一构造测试须在双引擎下复跑（开关开/关两态），不另找含 typedef 语料。
2. **逐表 digest 差分对补齐**：叶类型五表逐表对的工具链与期望基线（摸底稿 §7；DA148 补齐路径本片分摊）。
   工具复用 LS-5a 已验双腿钉法（`tools/run-l2-baseline-pair.ps1`），native 腿开关换
   `ghidra.db.nativeDataTypeLeafRowCodec.enabled`。
   **【2026-12-14 已勘定（DA168）】工具链可直接复用**：`run-l2-baseline-pair.ps1` 表清单由 `-Tables`
   参数传入（缺省为 LS-2 六表），本片传叶类型五表名即可（Typedefs 按第 1 项兜底口径不入表清单）；
   脚本已含三开关双腿钉法与 ACTIVE 活性自证，本片须在 M2 时给脚本增第四开关
   （`nativeDataTypeLeafRowCodec`）的双腿钉法与活性行，此增补随 M2 代码同批登记、不在本 M1 单预占。
   M1 出口基线数已实测钉死（§9.5）。
3. **叶内引用删除/替换传播实际行为**：基类型被删（允许路径）时 Pointer/Array/Typedef 父行现行处置
   （级联删/保留悬空/拒绝），替换时三引用列同步改写口径；与 LS-5a 跨片契约的衔接（同命中序是否
   需增补叶内级）。
   **【2026-12-14 已勘定（DA168）】级联自排队、同命中序无需增补叶内级**：`DataTypeManagerDB.notifyDeleted`
   （`:2539-2548`，注释 `:2545-2547` 自认 pointers/arrays may invoke addDataTypeToDelete）经
   `DataTypeDB.notifyDeleted :466-470` 遍历 `getParentDataTypes(key)`；三叶 `dataTypeDeleted`
   （`PointerDB.java:380-394`、`ArrayDB.java:381-397`、`TypedefDB.java:334-348`）均在
   `dt == getDataType()`（基类型相等）时 `addDataTypeToDelete(this, key)` 自排队、成功才置
   `deleting=true`（LS-5a M2 已就地改三处，注释自认跨片拒删时父行保留不动）——衔接点即既有门
   `addDataTypeToDelete`，同命中序（BAD > id≤0 > 跨片拒绝 > 位域保留）对叶内级联天然成立，
   本片不增补叶内序。替换三列全覆盖：`dataTypeReplaced` 三叶均已实现（`PointerDB.java:326`、
   `ArrayDB.java:256`、`TypedefDB.java:296`，基类相等时改写引用列；Typedef `:312` 直改
   `TYPEDEF_DT_ID_COL` 并换 parent 挂接 `:309-311`）。**实证缺口登记**：Enum 类型整行删除时
   `deleteDataTypeRecord` ENUM 分支（`:2631-2633`）只删 `enumAdapter` 本行，
   `deleteDataType :2564-2592` 无 Values 清理段，`EnumDB` 内 Values 删除仅见
   `remove(String) :220`（单值删）与 `replaceWith :244-246`（全删重建）——整类删除后 Values 行成
   孤儿行（索引列查不到他者、行永久残留）。此为现行 Java 行为，本片 M2 编解码只复刻「删 Enum 行」
   的落点，不顺带修复孤儿行；修复另立登记（风险 6）。
4. **Built-in 播种双引擎一致性**：17 行在两引擎下逐行（Name/Class Name/Category ID）一致否，
   键钳制（`BuiltinDBAdapterV0.java:92-96`）在两引擎路径下同效否。
   **【2026-12-14 已勘定（DA168）】钳制不变量已由构造测试钉死、逐行一致性待 M2 双腿复跑取证**：
   `DataTypeLeafAdapterOracleTest#testBuiltinRowsRoundTripAndKeyClamp` 经
   `BuiltinDBAdapterV0.createRecord` 建首行断言键 = `createKey(BUILT_IN,100)` 且种类解码 0，
   三列读回精确、次行键 >100 且互异。两语料 17 行播种的逐行 digest 对拍属第 2 项工具链在 M2
   的出口证据，M1 不宣称（§5 第 2 条 M2/M3 分摊）。

## 9 侦察结果（2026-12-14，只读；内容源自摸底稿 `l2-slice-datatype.md` 与本轮代码实测）

### 9.1 叶类型五表真实编码（`M1` 第 1 项侦察面）

- Typedef：`TypedefDBAdapterV2.java:34-48`（ver 2，8 列，列名见 §1）；create `:86`、get `:103`、
  update `:113`、remove `:122`，`getRecords :108`。列常量 `:34-41`（`V2_TYPEDEF_DT_ID_COL=0` …
  `V2_TYPEDEF_LAST_CHANGE_TIME_COL=7`），`Flags` 为 ShortField（`:44`）。
- Pointer：`PointerDBAdapter.java:33-35`（SCHEMA ver=`PointerDBAdapterV2.VERSION`，3 列
  Long/Long/Byte，键名 `Pointer ID`）；列常量 `:37-39`（`PTR_DT_ID_COL=0`、`PTR_CATEGORY_COL=1`、
  `PTR_LENGTH_COL=2`）；抽象 create/get/update/remove 声明 `:124-154`，V2 实现
  `PointerDBAdapterV2.java:61/:72/:87/:82`，`getRecords :77`。
- Array：`ArrayDBAdapterV1.java:40-44`（ver 1，4 列 Long/Int/Int/Long，键名 `Array ID`）；
  create `:76`、get `:91`、update `:106`、remove `:101`，`getRecords :96`。
- Enum：`EnumDBAdapterV1.java:43-48`（ver 1，8 列，`Size` 为 ByteField `:45`，键名 `Enum ID`）；
  create `:81`、get `:99`、update `:109`、remove `:117`，`getRecords :104`；
  `createRecord(key)` 的 key 由调用方合成传入（种类 ENUM=8，`DataTypeManagerDB.java:85-94`，
  LS-5a §9.2）。
- EnumValue：`EnumValueDBAdapterV1.java:32-34`（ver 1，4 列 String/Long/Long/String，
  键名 `Enum Value ID`，索引列 `ENUMVAL_ID_COL`）；create `:66` 用 `table.getKey()` 裸分配行键
  （`:68`），get `:77`、update `:87`、remove `:82`，`getRecords :97`。
- Builtin：`BuiltinDBAdapterV0.java:35-37`（ver 0，3 列 String/String/Long，键名 `Data Type ID`）；
  create `:89`（钳制 `:92-96`）、get `:69`、update `:79`、remove `:84`，`getRecords :107`。
- 记录键分配：各叶表建记录前 `createKey(种类, table.getKey())`（Typedef/Pointer/Array/Enum 同
  LS-5a §9.1 口径；EnumValue 裸键、Category 裸键除外）；升级路径沿用旧记录键重建、不重新分配
  （摸底稿 §6.1）。

### 9.2 datatype_id 叶类型种类（沿用 LS-5a，本片只登记行归属）

- 种类常量（`DataTypeManagerDB.java:85-94`，LS-5a §9.2）：BUILT_IN=0、ARRAY=3、POINTER=4、
  TYPEDEF=5、ENUM=8。本片五表行键一律经 `createKey(种类, tableKey)` 合成（EnumValue 裸键除外，见 §9.1），
  内核不得引第二个分配器（契约 §10.2.1 第 5 条）。
- 解析分发（`DataTypeManagerDB.java:2038-2055`）：BUILT_IN 走 builtin 表双向映射
  （`builtIn2IdMap`，留壳侧，契约 §10.3 不变量第 1 条）；其余叶种类按高位分发至各叶表行。
  本片不改分发逻辑，只取行编解码。

### 9.3 引用面与删除/替换传播（`M1` 第 3 项）

**叶内引用面（物理列留本片，id 定义归 LS-5a）**

| 持有方 | 列 | 位置 | 处置 |
|---|---|---|---|
| Pointer → base | `Data Type ID`（`PTR_DT_ID_COL=0`） | `PointerDBAdapter.java:37` | 只存 long，本片行内核 |
| Array → element | `Data Type ID` | `ArrayDBAdapter.java:33` | 只存 long，本片行内核 |
| Typedef → base | `Data Type ID`（`V2_TYPEDEF_DT_ID_COL=0`） | `TypedefDBAdapterV2.java:34` | 只存 long，本片行内核 |
| EnumValue → Enum | `Enum ID`（索引列 `ENUMVAL_ID_COL`） | `EnumValueDBAdapterV1.java:32-34` | 只存 long（Enum 行键），本片行内核 |

**跨片引用面**：与 LS-5a §9.3 同三方（LS-2 `Data`、LS-3 `Symbols` 稀疏列、Functions 返回类型列），
物理列留原片，拒绝/替换契约已由 LS-5a 钉死落地（契约 §10.3 范围第 3 条、不变量第 3/4 条），
本片叶类型 id 作为被引用方直接继承，不重做探针。

**删除/替换语义（本片 M1 勘定对象，现状待 §8 第 3 项追清）**
- 队列化删除与三序豁免（BAD 直删 > id≤0 > 跨片入队前拒绝 > 位域排空期保留）沿用 LS-5a 片设计
  §9.3 增补口径；叶内父类型（Pointer/Array/Typedef）在基类型删除排空时的通知处置现行实现
  待 M1 实测登记（风险 3）。
- 替换路径三方并列改列沿用 LS-5a §9.3 口径；叶内三引用列在 `replaceDataTypesUsed` 链中的
  同步改写由 `DataTypeManagerDB.replaceUsesInOtherDataTypes` 通知面承担（LS-5a §9.3），
  本片 M1 复核叶内三列是否全覆盖，缺口登记 §8 第 3 项。

### 9.4 事件面与缓存失效（沿用 LS-5a §9.4，本片无新增）

- 13 种 `ProgramEvent` 发出点全在翻译层（`ProgramDataTypeManager.java:89,157-166,169-175,178-184,187-220,223-247`）；
  叶类型增删改经同一翻译层发出（含 `DATA_TYPE_CHANGED` 于 Typedef 改基/Enum 值变时）。
- LS-5 自有缓存整表失效（`DataTypeManagerDB.java:3279-3299`，含 `enumValueMap`）沿用；
  内核只产结构化变更流，跨片缓存各片自理（契约 §10.3 范围第 4 条）。

### 9.5 测试面现状

- **【2026-12-14 M1 基线已实测钉死（DA168）】**：`:SoftwareModeling:test` 1089 tests / 3 failures（既有
  环境类：`ParserTest#testLALRWithEpsilon37`、`ParserTest#testEndsOptionalWhitespaceEpsilon`、
  `SleighPreprocessorTest#testExternal`——干净树复跑同红、本片新文件移走后仍红，证非本片回归）/
  9 skipped；`:DB:test` 576 tests / 0 failures / 61 skipped；两套 BUILD SUCCESSFUL。
  出口判据第 5 条「非退化」以此为基线：新增测试全绿、既有失败集不得扩大。
- LS-5a 已有测试（`DataTypeNativeRowSwitchTest` 等 8 个类）为本片 M1 测试的模板；
  本片 M1 新增开关测试类（`DataTypeLeafNativeRowSwitchTest` 4 测）与 oracle 测试类
  （`DataTypeLeafAdapterOracleTest` 4 测：空表读回/Builtin 钳制武断言/Typedef 兜底构造逐列对拍/
  POINTER 悬空兜底）已落盘全绿（§8 第 1/4 项口径落点）。
