# 盘点：LS-5b DataType 叶类型（2026-12-14）
- 日期：2026-12-14（Asia/Tokyo）
- 口径：`design/t1-semantic-inventory-spec.md`；依据 DA171 / DA172
- 状态：盘点记录——只登记归属现状，不改代码 / 开关默认 / `.gbf` 布局
- 范围：`program.database.data` b 子片 `Typedefs` / `Pointers` / `Arrays` / `Enumeration Data Types` / `Enumeration Values` / `Built-in datatypes` 六表（行体与四引用列、键分配、删除/级联、解析反查、事件与开关形态），归属结论只登记不裁决。

## 1 盘点表

| # | 语义项 | 现状归属 | 证据 | 判据映射 | 债务/停车 | 发行阻塞 | 补齐形态 | 依赖 |
|---|---|---|---|---|---|---|---|---|
| A1 | `Typedefs` 8 列行体编解码：base Data Type ID / Name / Flags / Category ID / Source Archive ID / Universal ID / Source Sync Time / Last Change Time，零行形状与 TYPEDEF 种类键往返（零行表的判据缺口并入 A15，兜底口径见片设计 §8 第 1 项 `:184-193`） | R? | `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeLeafAdapterOracleTest.java:33-37,63-84,121-176`；契约 §10.4 不变量 3 `:558-560`、停车 3 `:584`；片设计 §3 第 5 项 `:100`、§8 第 1 项 `:184-190` | O1、O2；硬约束 4 | 两语料恒 0 行，digest 仅证「同空」；构造测试只在 Java 内存句柄往返，无双语料逐行 digest / 无 JVM 读回（契约不变量 3 明禁「零行冒充通过」） | 阻塞 | 行编解码→语义判断 | A5；A10；A15；owner 裁决兜底口径 |
| A2 | `Pointers` 3 列行体编解码：指向类型 `PTR_DT_ID_COL=0` / Category ID / Length（含 `ByteField` 长度），两语料 keyfnv/bodyfnv 零差 | R | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/PointerDBAdapter.java:33-39`；`docs/programdb/evidence/ls5b-leaf-digest/20261214-m3/legA-notepad++/summary.txt:5`、`legA-shell32/summary.txt:5`；契约 §10.4 证据口径 1 `:572-575` | O1、O2；硬约束 3（同一份库同一格式） | 无 | 不阻塞（测试树可用即可） | 只读 | A5；A10 |
| A3 | `Arrays` 4 列行体编解码：element Data Type ID / Dimension / Length / Category ID（含负维度、大长度边界），两语料 keyfnv/bodyfnv 零差 | R | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/ArrayDBAdapterV1.java:34-44`；`evidence/ls5b-leaf-digest/20261214-m3/legA-notepad++/summary.txt:6`、`legA-shell32/summary.txt:6`；`legC-trace/trace-native.txt:7-9` | O1、O2；硬约束 3 | 无 | 不阻塞（测试树可用即可） | 只读 | A5；A10 |
| A4 | `Enumeration Data Types` 8 列行体编解码与两语料行等价：Name/Comment/Category ID/Size/Source Archive ID/Universal ID/Source Sync Time/Last Change Time（BODY DIFF 限 col5/6/7 墙钟与 UnID，col0-4 逐字节同） | R | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/EnumDBAdapterV1.java:43-48`；`evidence/ls5b-leaf-digest/20261214-m3/legA-shell32/masked-diff-enum.txt:2-7`；`legA-notepad++/summary.txt:7`、`legA-shell32/summary.txt:7`；契约 §10.4 证据口径 1 `:572-575` | O1、O2；硬约束 3 | 若 owner 要求逐字节 BODY 全等仍须定口径；现按 DA86 名字级/掩码口径接受 | 不阻塞（测试树可用即可） | 行编解码→语义判断（掩码口径落字另单） | A5；A10；④文档不一致 |
| A5 | `Enumeration Values` 4 列行体及枚举值顺序/值映射：Name / Value / Enum ID 回指列 / Comment，行键裸分配，两语料 keyfnv/bodyfnv 零差（属「Enum 两表及 Values 映射顺序」判据） | R | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/EnumValueDBAdapterV1.java:32-34,68-69`；`evidence/ls5b-leaf-digest/20261214-m3/legA-notepad++/summary.txt:8`、`legA-shell32/summary.txt:8`；契约 §10.4 范围 2 `:539-544`、不变量 5 `:564-566` | O1、O2、O3；硬约束 3 | 裸键序按 DA86 名字级比较、不按字节硬比（片设计 §6 第 2 项 `:158-160`） | 不阻塞（测试树可用即可） | 只读 | A4；A10 |
| A6 | `Built-in datatypes` 3 列行体如实往返（Name / Class Name / Category ID），两语料 keyfnv/bodyfnv 零差；播种与 `builtIn2IdMap` 薄壳映射一致性（类别归属并入 A6；映射身份并入 A11，不另列） | R | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/BuiltinDBAdapterV0.java:30-37`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/DataTypeManagerDB.java:2822-2881,3284`；`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeLeafAdapterOracleTest.java:86-119`；`evidence/ls5b-leaf-digest/20261214-m3/legA-notepad++/summary.txt:9`、`legA-shell32/summary.txt:9`；契约 §10.4 不变量 1 `:554-555` | O1、O2、O3、O5（身份缓存）；硬约束 3 | 无 | 不阻塞（测试树可用即可） | 只读 | A7；A10；A11 |
| A7 | `BUILT_IN` 首键钳制 `tableKey>=100`（100 保留 DEFAULT/BAD，DA161 哨兵语义）与键唯一性 | R | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/BuiltinDBAdapterV0.java:92-96`；`DataTypeLeafAdapterOracleTest.java:86-119`；契约 §10.4 不变量 4 `:561-563`、停车 4 `:585`；片设计 §6 第 4 项 `:165-167`、§8 第 4 项 `:216-219` | O1、O2、O3；硬约束 5 | 无 | 不阻塞（测试树可用即可） | 只读 | A6 |
| A8 | 叶内四引用列（Pointer→base / Array→element / Typedef→base / EnumValue→Enum ID）原值 long 往返，种类合成/解码沿用 LS-5a、禁止存 UniversalID | R | 契约 §10.4 范围 2 `:539-544`、不变量 2 `:556-557`；`evidence/ls5b-leaf-digest/20261214-m3/legC-trace/trace-native.txt:1-15`；片设计 §3 第 2 项 `:97` | O1、O2；硬约束 2（壳只做适配） | 无 | 不阻塞（测试树可用即可） | 只读 | A1；A2；A3；A4；A5 |
| A9 | 六表行键分配：五表经 `createKey(种类, Table.getKey())`、Enum Values 裸 `Table.getKey()`，内核不得引第二分配器 | R | 契约 §10.4 不变量 5 `:564-566`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/EnumValueDBAdapterV1.java:68`；`evidence/ls5b-leaf-digest/20261214-m3/legC-trace/trace-java.txt:1-18`（与 trace-native 键序列同） | O1、O2；硬约束 2 | 无 | 不阻塞（测试树可用即可） | 只读 | A1；A5 |
| A10 | 叶内删除/替换传播：基类型被拒删时 Pointer/Array/Typedef 父行保留；允许删除时自排队删除父行；替换时 `dataTypeReplaced` 改写引用；Enum 整行删除后 Values 孤儿行现行行为 | R | 片设计 §8 第 3 项 `:198-213`、§6 第 3 项/第 6 项 `:161-174`；契约 §10.4 范围 4 `:548-550`；`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeLeafAdapterOracleTest.java:178-207` | O2、O3；硬约束 5（语义一次性到位） | 孤儿行修复须另立单，本盘不计本片；M2 停车条件 5（级联口径未钉死不得进写路径，已由 DA169 关账落字） | 不阻塞（测试树可用即可） | 行编解码→语义判断 | A1；A2；A3；A5 |
| A11 | 叶类型解析/反查 `getDataType(long)`：悬空 id 返 `null`、不伪造占位；`getID` 宽容语义维持 LS-5a 现状（含 DEFAULT/BAD 哨兵归属，并入 A11 不另列） | J+R（真相在 J：解析分发与缓存留 Java 壳，内核只保证原值行体；无 JVM 侧无等价解析 API） | 契约 §10.4 不变量 1 `:554-555`、不变量 6 `:567-568`；`DataTypeLeafAdapterOracleTest.java:178-207`；片设计 §6 第 5 项 `:168-171`；目标规格 §5.2 `:186-206` | O2、O3、O4；硬约束 2 | 继承 LS-5a M1 勘定裁定（DA160），本片不收紧/放宽；产品无 Java 引擎 ⇒ 解析链无归属 | 阻塞 | 行编解码→语义判断（解析归属另裁） | A8；A10；owner 裁决归属 |
| A12 | 叶类型触发的 `DATA_TYPE_CHANGED` / `DATA_TYPE_ADDED` / `DATA_TYPE_REMOVED` 等 13 种 `ProgramEvent` 产生规则与顺序 | J | 契约 §10.4 范围 3 `:545-547`（结构化变更流归内核，13 种事件发出归 Java 翻译层）；目标规格 §5.3 `:208-215`、§6.1 O6 `:258-262` | O6、O2；硬约束 1、2 | 契约明文留 Java，DA172 后产品内无 Java 引擎 ⇒ 事件产生规则无人拥有；§9.2 第 5 项粒度未裁 | 阻塞 | 编排→调度 | A10；O6 粒度裁决（§9.2 第 5 项） |
| A13 | 叶类型表多版本 adapter 行编解码（V0/V1/V2、升级路径）归 Rust；Java 适配层只翻译 | J | 契约 §10.4 范围 1 `:532-538`（ver 0/1/2）；目标规格 §5.2 `:188-196`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/PointerDBAdapter.java:53-56` | O1、O4；硬约束 3、5 | 本片 M1–M3 只钉现版本行体，多版本升级语义未单独取证 | 阻塞 | 行编解码→语义判断 | A1；A2；A3；A4；A5；A6 |
| A14 | 叶开关 `ghidra.db.nativeDataTypeLeafRowCodec.enabled` 默认关、关时字节不变；产品端native 表 ACTIVE 与显式失败形态（回退仅服务测试树对拍） | J+R（真相在 J：开关骨架在 Java 壳，内核原生 codec 在 Rust；产品启用需翻默认） | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/DataTypeLeafNativeRowSwitch.java:14,24-26`；`docs/programdb/evidence/ls5b-leaf-digest/20261214-m3/legA-notepad++/summary.txt:3`；契约 §10.4 回退 `:588-593`；DA172 `:52-53`；STAGE-INDEX.md `:205` | O1、O2；硬约束 1 | 叶开关保持默认关、翻默认另立单待裁决（STAGE-INDEX.md:205） | 待裁决（规格 §8 第 3 项；默认阻塞） | 需翻开关默认（另立单） | A1–A10；owner 裁决 |
| A15 | 六表两语料 digest 差分对、D7 trace、跨引擎互读与无 JVM `dbdump --verify` 出口判据（Typedef 兜底口径缺口见 A1） | R | `evidence/ls5b-leaf-digest/20261214-m3/legD-verify-notepad++/verify.txt:4,10-16`；`legD-selfcompare-notepad++/verify.txt:10-16`；`legC-trace/trace-native.txt:1-18`；STAGE-INDEX.md `:205`；契约 §10.4 证据口径 1–2 `:570-578` | O1、O2、O3；硬约束 1 | Typedef 不进五表无 JVM 判据（A1 缺证据）；M3 五条全绿仅指五表 | 不阻塞（测试树可用即可） | 只读 | A1；A2–A6；A14 |

> 注：A1 的「零行表 digest 只验同空」与「构造测试仅 Java 内存句柄往返，无双引擎逐行对拍」是 A1 判 `R?` 的唯一理由；A15 的 R 仅覆盖五表无 JVM 判据，不为 A1 背书。类别归属（Category 路径）与 `DEFAULT`/`BAD` 哨兵语义归 LS-5a 脊梁，本域并入 A7/A11 不重复立项。

## 2 本域发行阻塞项

| # | 语义项 | 归属 | 为何阻塞 | 依赖 |
|---|---|---|---|---|
| A1 | `Typedefs` 8 列行体编解码（零行兜底） | R? | 两语料恒 0 行、digest 只验同空；构造测试不是双引擎对拍，契约明禁「零行冒充通过」⇒ 在 Rust 侧有实现但证据不足 | A5；A10；A15；owner 裁决兜底口径 |
| A11 | 叶类型解析/反查 `getDataType` 与 `getID` 宽容 | J+R | 真相在 Java 壳，产品不含 Java 引擎 ⇒ 悬空/宽容语义无人拥有；内核不持有 DataType 对象 | A8；A10；owner 裁决归属 |
| A12 | 叶类型 `DATA_TYPE_*` 事件产生规则与顺序 | J | 契约明文留 Java 翻译层，DA172 后产品内无引擎；O6 粒度未裁（§9.2 第 5 项） | A10；O6 粒度裁决 |
| A13 | 六表多版本 adapter 行编解码归 Rust | J | 目标规格 §5.2 要求版本迁移属 Rust，现状 Java 适配层仍拥有 ver0/1/2 升级语义，产品路径不可达 | A1–A6；目标规格 §5.2 |
| A14 | 叶开关默认关与产品端启用 | J+R | 开关骨架默认关、翻默认另立单待裁决；产品 native 表 ACTIVE 依赖测试树证据 | A1–A10；owner 裁决 |

> A14 按「规格 §8 第 3 项范围外延豁免未裁 ⇒ 默认阻塞」登记；A4 的 BODY DIFF 已由掩码举证限墙钟/UnID，按规则「R 有对拍证据→不阻塞」。

## 3 待裁决问题（本域）

1. **零行表兜底口径是否算证据**（A1）：`Typedefs` 两语料恒 0 行、无 JVM 读回只到五表；§8 第 1 项构造测试是 Java 内存句柄往返而非双引擎对拍，owner 须裁决该口径能否满足契约不变量 3 / DA169 出口判据，还是需要含 typedef 语料或补双引擎构造对拍。
2. **解析反查归属**（A11/A12）：`getDataType`/`getID` 宽容与 13 种事件当前按契约留 Java 壳；DA172 后产品无 Java 引擎，须裁决归 Rust 语义层还是按 §8 第 3 项把该域排除出 T1 首版。
3. **叶开关默认与回退重读**（A14）：`nativeDataTypeLeafRowCodec` 默认关、翻默认另立单（STAGE-INDEX.md:205）；DA172 后契约 §10.4 回退表述是否一律改注为「测试树对拍」并保留产品端显式失败，须 owner 定稿。

## 4 文档不一致登记（本域）

| 位置 A | 表述 A | 位置 B | 表述 B | 以何为准 |
|---|---|---|---|---|
| 契约 §10.4 回退 `:590-593` | 「独立回退到 Java 路径…产物仍可被纯 Java 引擎打开」 | DA172 `:30-42,52-53`；契约 §1.3 修订 `:30-42`、`:255` 注记 | Java 引擎只进测试树 oracle，产品发行物不含 Java；「回退」仅指测试树对拍 | 以 DA172 / 契约 §1.3 注记为准，§10.4 回退表述需按注记重读 |
| 契约 §10.4 范围 3 `:545-547` | 13 种 `ProgramEvent` 发出仍归 Java 翻译层 | 目标规格 §5.3 `:208-215`；DA172 | 引擎自足、事件产生规则是 Rust 必带语义；产品内无 Java 翻译层 | 以 DA172 / 目标规格 §5.3 为准，契约该条登记为 DA172 后待改 |
| 片设计 §5 退出判据 2 `:137-140`、契约证据口径 1 `:572-575` | 「五表两语料逐表 digest 差分对全绿、引用列按 DA86 名字级比较」 | `evidence/ls5b-leaf-digest/20261214-m3/legA-notepad++/summary.txt:7,12-13`、`legA-shell32/summary.txt:7,12-13` | `Enumeration Data Types` BODY DIFF、verdict=FAIL（虽掩码后 col0-4 同）；两语料原始 digest 口径仍红 | 以掩码归因证据 `legA-shell32/masked-diff-enum.txt:2-7` 为准解释差异；若 owner 要求原始 digest 全绿须另裁 |
| 片设计 §8 第 4 项 `:216-219` | Built-in 17 行播种顺序两引擎一致「已按 DA169 取证」 | `legA-notepad++/summary.txt:9`（17 行）对 `legA-shell32/summary.txt:9`（15 行） | 两语料 Built-in 行数 17 vs 15（各自 ON/OFF 同语料一致，非跨语料同数） | 判据只要求同语料两腿一致，不要求跨语料同数；片设计「17 行」须注明为 npp 基线，非全局常量 |

## 5 未取证 / 未覆盖

- A1：`Typedefs` 构造测试只在 Java 内存 `DBHandle` 往返（`DataTypeLeafAdapterOracleTest.java:121-176`），没有双引擎构造行 digest 对、也没有无 JVM 读回；两语料零行 digest（`digest-typedefs-java.txt` / `digest-typedefs-native.txt`）只能证明同空。
- A11/A12：无 JVM 侧没有 `getDataType`/`getID` 解析与事件产生的可执行路径或差分证据；A12 的 O6 顺序证据只在 Java 侧产生逻辑中，无双语料 trace。
- A13：多版本 adapter 升级语义（V0→V1→V2）未单独取证；M1–M3 证据只覆盖现版本行体与 ON/OFF 等价。
- A14：产品端 `nativeDataTypeLeafRowCodec` 翻默认后的持久化行为未取证；当前 `summary.txt:3` 的 native ACTIVE=1 是测试树开关态，不能当产品默认证据。
- A10：Enum 整行删除后 Values 孤儿行现行行为已在片设计登记（`design/l2-slice-datatype-leaf-design.md:172-174`），但无双引擎差分样例；修复不在本片。

## 6 本域计数
语义项 15 条：R=10 / R?=1 / J=2 / J+R=2 / —=0；发行阻塞 x=5 条。
