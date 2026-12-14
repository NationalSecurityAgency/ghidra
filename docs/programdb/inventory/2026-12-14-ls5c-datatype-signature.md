# 盘点：LS-5c DataType 签名簇（2026-12-14）
- 日期：2026-12-14（Asia/Tokyo）
- 口径：`design/t1-semantic-inventory-spec.md`；依据 DA171 / DA172
- 状态：盘点记录——只登记归属现状，不改代码 / 开关默认 / `.gbf` 布局
- 范围：`program.database.data` c 子片 `Function Definitions` / `Function Parameters` / `Calling Conventions` 三张主表（含各自主键、零行形状与 `Call Conv ID` 跨表引用原值）及邻接的 `FunctionDefinition` / `FunctionSignature` / `Prototype` 签名模型、`parseSignature` 解析入口——模型/解析的域归属按本文判定并写明，结论只登记不裁决。

## 1 盘点表

| # | 语义项 | 现状归属 | 证据 | 判据映射 | 债务/停车 | 发行阻塞 | 补齐形态 | 依赖 |
|---|---|---|---|---|---|---|---|---|
| A1 | 三表两语料空表形状等价（`ver` / `root=-1` / `rows=0` / `reader=ok`） | R | `design/l2-slice-datatype-signature-design.md:23-36`；`rust-core-boundary-contract.md:603,635`；`evidence/ls5c-prereq/20261214-rawtable/`；DA170 `:1574,1579-1580` | O1、O2；硬约束 1（引擎自足，无 JVM 证据） | 无登记；M0 完成、M3 尚未复跑 | 不阻塞（测试树可用即可） | 只读 | 无（LS-4 `M1` `key_shape`） |
| A2 | `Calling Conventions` 非长键（`0x00` ByteField）原始键行读对：Java `TableRawRowDigest.java` oracle 与 Rust `dbdump --verify` 双语料逐字节同、行序 `ff,02,03` | R | DA170 `:1575-1582`；片设计 §2.2 `:48-58`、§2.4 `:69-84`；契约 §10.5 不变量 4 / 证据口径 3 `:625-627,636-637`；`evidence/ls5c-prereq/20261214-rawtable/{npp,shell32}/verify.txt` | O1、O2；硬约束 1、2（壳只做适配 / 同一份库同一格式） | 风险登记：顺序读走叶链无差，界读前须修键序或证明不经比较（片设计 §2.3 `:60-67`；契约停车条件 1 `:642`） | 不阻塞（测试树可用即可） | 行编解码→语义判断（界读键序裁定另单） | LS-4 `M1`（`key_shape` 判定） |
| A3 | `Function Definitions` 表 10 列行体编解码：Name/Comment/Category ID/Return Type ID/Flags/Call Conv ID/Source Archive ID/Source Data Type ID/Source Sync Time/Last Change Time，以及 0 行兜底构造负载 | J | 片设计 §1 `:27`、§4 M1 `:98`；契约 §10.5 范围 1 / 不变量 3 / 证据口径 1 `:603-607,623-624,633-635`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/FunctionDefinitionDBAdapterV2.java:41-46,84-109` | O1、O2；硬约束 5（语义一次性到位） | M1/M2/M3 未开工（DA170 `:1568,1592`）；零行判据空转风险（片设计 §6 第 2 项 `:118`） | 待裁决（§8 第 3 项域外豁免口径未定，默认阻塞） | 行编解码→语义判断 | 构造负载兜底（片设计 §8）；LS-5a 长键 codec 形态 |
| A4 | `Function Parameters` 表 6 列行体编解码与参数序/序数 `ordinal` 往返：ParentId/DtId/Name/Comment/Ordinal/DtLength，以及 0 行兜底构造负载 | J | 片设计 §1 `:28`、§4 M1 `:98`；契约 §10.5 范围 1 / 不变量 2 / 证据口径 1 `:603-607,621-623,633-635`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/FunctionParameterAdapterV1.java:32-43,76-87` | O1、O2；硬约束 5 | 同 A3（M1/M2/M3 未开工、零行兜底未落字） | 待裁决（§8 第 3 项域外豁免口径未定，默认阻塞） | 行编解码→语义判断 | 构造负载兜底（片设计 §8）；`ParentId` 真值依赖 LS-5a 脊梁 |
| A5 | `Function Definitions.CALL_CONV_ID_COL` → `Calling Conventions` 行键原值（ByteField 原始字节）往返，含引用完整性/删除替换传播口径 | J+R（真相在 J：内核只存原值字节，解析/传播仍由 Java 适配层决定） | 契约 §10.5 范围 3 / 不变量 2 / 停车条件 4 `:612-615,621-622,645`；片设计 §6 第 4 项 `:121-122`、§7 第 2 项 `:129`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/FunctionDefinitionDB.java:719-727,741-749` | O1、O2、O3；硬约束 1、2 | 引用完整性落点未定（片设计 §7 第 2 项）；未落字不得进 M2 写路径（契约停车条件 4） | 阻塞 | 行编解码→语义判断（引用口径先落字） | A2；A3；owner 裁决 §7 第 2 项 |
| A6 | 调用约定名↔ID 分配语义：保留 `default`/`unknown`、名字查表、`removeFirstAvailableKey` 连续可复用分配、`Byte.MAX_VALUE` 上限 127、缓存失效 | J | 片设计 §6 第 3 项 `:119-120`；契约 §10.5 不变量 1/5 `:619-620,628-629`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/CallingConventionDBAdapterV0.java:51-54,84-101,104-137,139-186` | O2、O3；硬约束 2、3（壳只做适配 / 形态可裁剪） | 规范归 Java 翻译层（契约 §10.5 范围 3），产品内无 Java 引擎 ⇒ 语义悬空 | 阻塞 | 行编解码→语义判断 | A2（键读对）；封顶策略 owner 裁决 |
| A7 | 三表行键分配：长键两表 `DataTypeManagerDB.createKey` 合成、调用约定表 `Table.getKey()` / `removeFirstAvailableKey` 分配，内核不得引入第二分配器 | J | 契约 §10.5 不变量 5 `:628-629`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/FunctionParameterAdapterV1.java:78-79`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/FunctionDefinitionDBAdapterV2.java:94-96`；同上 `CallingConventionDBAdapterV0.java:153-162` | O1、O2；硬约束 2、5 | 分配真相留 Java（契约明文），与 DA172 产品无 Java 引擎冲突 | 阻塞 | 行编解码→语义判断（键分配归属另裁） | UC-C2 / C2-b（记录号自持） |
| A8 | 三表 `0x33` 索引 backing table（`Function Definitions#2/#7`、`Function Parameters#0`）原始字节可读、沿用 LS-4 证据 | R | 契约 §10.5 范围 1 `:607`；片设计 §1 `:31-32`；LS-4 索引证据 `docs/programdb/evidence/ls4-m1/20261210-rawkey-oracle-provenance/verify.txt:4,22-23` | O1、O2；硬约束 1 | 非长键主表索引列是否同受键序影响未裁（片设计 §7 第 3 项 `:130`） | 不阻塞（测试树可用即可） | 只读 | LS-4 `M1` |
| A9 | 签名模型 API 语义（`FunctionDefinition` 的 `setArguments` / `setReturnType` / `setVarArgs` / `setNoReturn` / `setCallingConvention` / `replaceArgument` 与 `FunctionSignature` / `Prototype` 行为）：归属 LS-5c 还是 `program.model` 域 | J | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/data/FunctionDefinition.java:26-104`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/listing/FunctionSignature.java:27-40`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/FunctionDefinitionDB.java:708-749`；契约 §10.5 不变量 1 `:619-620`；目标规格 §5.2 `:186-206`、§4.1 `:121-126` | O2、O3；硬约束 2、5 | 片设计 §0 只说三表行等价、明确「本片只对行」（§6 第 5 项 `:123-124`），模型 API 未纳范围；契约禁止内核持有 Java 对象 | 待裁决（并入 A10 的归属问题一并裁决；本片不预占模型域） | 编排→调度（若归模型域则另立域盘点，本片只镜像签名） | A3；A4；owner 裁决模型域归属 |
| A10 | 签名文本解析入口 `CParserUtils.parseSignature(...)` / `PrototypeModel` 解析所得 `FunctionDefinitionDataType` 的语义等值（参数名/注释/`varargs`/无返回） | J | `Ghidra/Features/Base/src/main/java/ghidra/app/util/cparser/C/CParserUtils.java:78-99,187-204`；片设计 §6 第 5 项 `:123-124`「在 Java 侧是属性而非列，本片只对行」；目标规格 §5.2 `:204-206` | O2、O3；硬约束 1、2 | 出片声明见片设计 §1 `:33-34`（`merge`/`Transformer` 出片，解析未点名）；产品无 Java 引擎 ⇒ 解析链无归属 | 待裁决（归 LS-5c 还是 C-分析/导入或 `program.model` 域） | 行编解码→语义判断（若留 Java 则须在 T1 内定终态） | A9；C-分析/导入语料 |
| A11 | 签名变更触发的 `DATATYPE_*` 事件族（`DATA_TYPE_ADDED/CHANGED/REMOVED/REPLACED/RENAMED/MOVED/SETTING_CHANGED` 等）产生规则与顺序 | J | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/ProgramDataTypeManager.java:168-247`；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/FunctionDefinitionDB.java:719-727`；契约 §10.5 范围 3 `:613`「13 种 `ProgramEvent` 仍归 Java 翻译层」；目标规格 §5.3 `:214`、O6 `:259` | O6、O2；硬约束 1、2、5 | 事件产生规则明文留 Java，与 DA172 无 Java 引擎冲突；§9.2 第 5 项粒度过未裁 | 阻塞 | 编排→调度 | O6 粒度裁决（§9.2 第 5 项）；A9/A10 对象语义归属 |
| A12 | 三表写侧内核 codec：独立开关 `-Dghidra.db.nativeDataTypeSignatureRowCodec.enabled`（示例名）后的 `Function Definitions`/`Function Parameters` 长键行写入 + `Calling Conventions` 单字节键写入、跨引擎互读与 `encodes()` 活性自证 | — | 片设计 §4 M1/M2 `:98-100`「未开工」；契约 §10.5 范围 2 `:611`「M1 起 codec 须落在独立开关之后」、证据口径 3 `:636-637`；DA170 `:1573,1592`；存储缺口 `native/ghidra-native/src/db/btree/fieldnode.rs:21-22`、`fieldkey.rs:23-25`（非长键写路径未实现） | O1、O2、O4；硬约束 1、2、4、5 | M1/M2/M3 全未开工；写侧依赖存储缺口；键序风险（界读）与引用口径未落字为停车条件 | 阻塞 | 只读→写（需先补存储缺口，禁止改 `.gbf` 布局/翻默认） | §5.1 字段键表写路径；A2/A5/A7 |

## 2 本域发行阻塞项

| # | 语义项 | 归属 | 为何阻塞 | 依赖 |
|---|---|---|---|---|
| A11 | `DATATYPE_*` 事件产生规则与顺序 | J | 契约明文归 Java 翻译层，产品发行物不含 Java 引擎 ⇒ 产生规则无人拥有；且 O6 严格顺序 vs 批边界合并未裁（§9.2 第 5 项） | §9.2 第 5 项；A9/A10 |
| A6 | 调用约定名↔ID 分配/封顶/保留 ID 语义 | J | 全部留在 Java 适配层，产品路径无法执行；127 上限与保留 ID 属可观察 O2/O3 | A2；封顶策略裁决 |
| A7 | 三表行键分配（合成键 / `removeFirstAvailableKey`） | J | 契约禁止内核引入第二分配器但产品内无 Java 分配者，且 C2-b 记录号自持未实现（§5.1 / DA71） | UC-C2 / C2-b |
| A5 | `Call Conv ID` 跨表引用原值与删除/替换传播 | J+R | Java 是真相（内核只存字节），引用完整性落点未落字 ⇒ M2 写路径不得进 | A2/A3；owner 裁决 |
| A3 | `Function Definitions` 10 列行编解码 | J | M1/M2/M3 未开工、零行兜底未落字；§8 第 3 项豁免未裁时默认阻塞 | 构造负载；LS-5a 形态 |
| A4 | `Function Parameters` 6 列行编解码与 `ordinal` | J | 同 A3；参数序真值依赖脊梁 `ParentId` | 构造负载；LS-5a 脊梁 |
| A9 | 签名模型 API 语义归属 | J | 归属未定（LS-5c vs `program.model`），不裁决则模型语义在产品内无人拥有 | owner 裁决；A3/A4 |
| A10 | `parseSignature` / `Prototype` 解析语义归属 | J | 解析在 Java 文本工具链，产品路径不可达且本片明确「只对行」 | owner 裁决；A9 |
| A12 | 三表写侧内核 codec 与跨引擎互读 | — | 未实现（M1/M2/M3 未开工），且非长键写路径本身是存储缺口；不补则产品内三表只读不可写 | §5.1 字段键表写路径；A2/A5/A7 |

> A3/A4/A9/A10 按「§8 第 3 项范围外延豁免」未裁 ⇒ 记 `待裁决`；表内按默认阻塞列出。A1/A2/A8 已有双语料对拍或无 JVM 证据，按规则「R 有对拍证据→不阻塞」判不阻塞。

## 3 待裁决问题（本域）

1. **签名模型归属**：`FunctionDefinition` / `FunctionSignature` / `Prototype` 的 API 语义（A9/A10）归 LS-5c（本片扩范围）还是 `program.model` 域另立盘点？本片设计与契约均只覆盖三表行，「本片只对行」，本盘点不预占。
2. **`Call Conv ID` 引用完整性落点**（片设计 §7 第 2 项 / 契约停车条件 4）：删除被引用调用约定时的传播口径（拒绝删除 vs 级联替换）由谁定、落在哪一层？
3. **零行表阻塞豁免**：A3/A4 两表两语料恒 0 行，若 owner 采规格 §8 第 3 项「该域不进 T1 首版发行范围」，是否可豁免行等价阻塞？（本盘点默认不豁免）

## 4 文档不一致登记（本域）

| 位置 A | 表述 A | 位置 B | 表述 B | 以何为准 |
|---|---|---|---|---|
| `rust-core-boundary-contract.md:649-651`（§10.5 回退） | 「开关默认关…回退到 Java 路径」 | DA172 / `t1-target-spec.md:326`、`:264` | Java 引擎只进测试树、产品内不回退；「回退」仅指测试树对拍 | 以 DA172/目标规格 §6.2 为准，契约回退表述需按注记重读 |
| 契约 §10.5 范围 3 `:612-614` | 规范化/解析与 13 种 `ProgramEvent` 归 Java 翻译层 | `t1-target-spec.md:30,34,214` | 引擎自足 / 语义一次性到位 / 事件产生规则归 Rust | 以目标规格 §1.1、§5.3 为准，契约该条应登记为 DA172 后待改 |
| 片设计 §1 `:33-34`、§6 第 5 项 `:123-124` | 签名规范化「在 Java 侧是属性而非列；本片只对行」 | `t1-target-spec.md:49,101,109` | `program.model` 语义归 Rust，判定「语义上发生了什么」属 Rust | 以目标规格为准；本片只对行是对**范围**的限定，不是终态归属的证明 |
| 证据 `docs/programdb/evidence/l2-mem/20261209-n8/*/tables.txt:39`（旧快照） | `Calling Conventions reader=unsupported` | 片设计 §2.1 `:44-46`；DA170 `:1574`；契约 §10.1 第 5 条注记 | `reader=ok`（LS-4 `M1` 后现状） | 以 DA170/片设计 §2.1 为准；旧快照过期不得再引用 |

## 5 未取证 / 未覆盖

- A3/A4 构造负载尚未落盘、尚无 digest 差分对证据（`root=-1` 0 行不能冒充通过；契约不变量 3 `:623-624`）；证据口径见契约证据口径 1 `:633-635`，当前只登记为待补。
- A5 删除/替换传播口径未落字（片设计 §7 第 2 项 `:129`），无对拍证据，也无可判定的 O3 用例。
- A6/A7 封顶与键分配的「无 JVM 证据」未取证：三表写路径能力本身依赖存储缺口 §5.1「字段键表（非长键）写路径」未实现（`native/ghidra-native/src/db/btree/fieldnode.rs:21-22`、`native/ghidra-native/src/db/btree/fieldkey.rs:23-25`）；A2 的读对 PASS 不能当作写侧已覆盖。
- A9/A10 未取证：本片设计无签名模型/解析判据，`parseSignature` 仅见 Java 文本工具链（`CParserUtils.java:187`），无原生侧等价物或双语料对拍证据。
- A11 未取证：13 种 `ProgramEvent` 产生规则只在 Java 侧（`ProgramDataTypeManager.java:168-247`），无 O6 顺序差分证据；§9.2 第 5 项粒度未裁。
- 文档一致性：DA170 明言 M1/M2/M3 未开工（`:1568,1592`），本盘点所有对本片语义的判定均为「现状归属」而非完成度背书。

## 6 本域计数
语义项 12 条：R=3 / R?=0 / J=6 / J+R=1 / —=2；发行阻塞 x=9 条。
