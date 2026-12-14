# 盘点：LS-5a DataType 脊梁（2026-12-14）
- 日期：2026-12-14（Asia/Tokyo）
- 口径：`design/t1-semantic-inventory-spec.md`；依据 DA171 / DA172
- 状态：盘点记录——只登记归属现状，不改代码 / 开关默认 / `.gbf` 布局
- 范围：本子片六表（Composite / Component / `DT_PARENT_CHILD` / Categories / Archive IDs / 版本表）的行编解码与 id/删除/事件/缓存伴随语义，含出片边界（merge / Transformer / IDConverter / Utilities、Settings 四表）与 DT 开关状态

## 1 盘点表

| # | 语义项 | 现状归属 | 证据 | 判据映射 | 债务/停车 | 发行阻塞 | 补齐形态 | 依赖 |
|---|---|---|---|---|---|---|---|---|
| A01 | `Composite Data Types`（13 列 ver6）行体编解码与逐行往返 | R | `evidence/ls5a-spine-digest/20261213-m3/legD-verify-notepad++/verify.txt:11`（无 JVM `count=26 PASS`）、`:9-16`；`native/ghidra-native/src/db/ffi_code.rs:2665,2736`（Rust 编/解码）；DA164 / DA165 §四 | O1、O2；硬约束 1、5 | DA165 §四 BODY 差异全归因墙钟/UnID（col8/9/10），非语义差 | 不阻塞（测试树可用即可，Java adapter 仅 oracle） | 无（已归 R，守对拍证据） | UC-C1/存储长键 reader |
| A02 | `Component Data Types`（7 列）行体编解码、`Offset` 入 `Int` 列 quirk | R | `evidence/ls5a-spine-digest/20261213-m3/legD-verify-notepad++/verify.txt:12`；`ffi_code.rs:2794,2881`；DA164 / DA165 §四 | O1、O2；硬约束 1 | DA165 `DataTypeRecordDiffTest` 已含 quirk 行，无未闭债务 | 不阻塞（测试树可用即可） | 无（已归 R） | A01（Composite 父键） |
| A03 | `DT_PARENT_CHILD`（Parent/Child 均 Long，含 `Long.MIN/MAX` 边）行体编解码 | R | `evidence/ls5a-spine-digest/20261213-m3/legD-verify-notepad++/verify.txt:13`；`ffi_code.rs:2424,2450`；DA163 首腿 / DA165 §四 | O1、O2；硬约束 1 | 无未闭债务（DA165 双向互读覆盖边界值） | 不阻塞（测试树可用即可） | 无（已归 R） | A01、A02（父子 id 定义） |
| A04 | `Categories`（2 列裸键，根类别固定 0）行体编解码 | R | `evidence/ls5a-spine-digest/20261213-m3/legD-verify-notepad++/verify.txt:14`；`ffi_code.rs` LS-5a codec 段（`:2421-2893`）；片设计 §9.1（`:245-247`）；DA163 | O1、O2；硬约束 1 | 并入 A04：`tableKey>=100` 不变量写入侧钳制见 A07；根类别 0 建行路径 `DataTypeManagerDB.java:83,272` | 不阻塞（测试树可用即可） | 无（已归 R） | A07（id 合成） |
| A05 | `Data Type Archive IDs`（5 列，含 `LOCAL_ARCHIVE_KEY=0` 本地记录）行体编解码 | R | `evidence/ls5a-spine-digest/20261213-m3/legD-verify-notepad++/verify.txt:15`；DA163 / DA165 §四（BODY 差 3B 归因 `LastSyncTime`） | O1、O2；硬约束 1 | DA165 BODY 差已 100% 归因墙钟轴；0 同值异义（DEFAULT / ROOT / LOCAL）靠上下文区分，并入 A04 登记 | 不阻塞（测试树可用即可） | 无（已归 R） | A07 |
| A06 | 版本表（`DataTypeManager`，key=4 `StringField`，`DBStringMap` 管）`DB Version`/`GHIDRA Version` 两键读回对拍与整表读路径 | J | `DataTypeManagerDB.java:81,101-102,515-536`（Java 侧读路径）；DA158 §一 / DA159 §一 / 契约 §10.3 不变量 5（`rust-core-boundary-contract.md:489-493`）；DA160 `DataTypeVersionPairingTest` | O1、O2、O3；硬约束 1、5 | 债务：明确「不进本片行编解码、出片后另立」（DA159 §一）；停车条件 §10.3 第 4 条「版本表读路径未钉死 ⇒ M1 不得宣称完成」 | **阻塞**（产品路径决定升级判定；DA172 后 Java 引擎不在产品，且无 JVM 证据只覆盖五长键表、明确不含版本表） | 行编解码→语义判断（另立单：两键小 oracle + 整表归属裁决） | A07；owner 裁决是否进 T1 首版（规格 §8 第 3 项） |
| A07 | `datatype_id` 合成/解码（`createKey((kind<<56)\|tableKey)` / `getTableID>>56`）与哨兵原值往返（DEFAULT=0/NULL=-1/BAD=-2）、解析分发 `getDataType(long)` | J | `DataTypeManagerDB.java:3544`（`createKey`）、`:2804`（`getTableID`）、`:2079,2595`（调用）、解析分发 `:2038-2056`（片设计 §9.2 `:258-270`）；`native/ghidra-native/src` 全仓未命中种类高位合成/解码（未取证 Rust 实现）；契约 §10.3 范围 2（`:460-467`） | O2、O3；硬约束 1、2、5 | 契约 §10.3 范围 2 称「内核可以拿走」但 M3 未下沉（文档不一致 §4-3）；`getID` 宽容语义（`:2019-2027`）DA159 第 6 项仅"钉死维持"未下沉 | **阻塞**（id 值/解析结果由 Java 壳决定，产品无 Java 引擎；Rust 未取证实现） | 行编解码→语义判断（把合成/哨兵/分发下沉内核；不得引第二分配器） | A01–A05（行键）；`Table.getKey()` 单一分配器（`db/Table.java:862`） |
| A08 | 悬空 `datatype_id` 读兜底：`getDataType` 返 `null` + storage-aware 差异（Variables 无条件看 storage / Functions 仅 `hasCustomVariableStorage`） | J | `DataTypeManagerDB.java:2539-2590`；片设计 §8 第 5 项（`:210-217`）；DA159 §五 / DA160 `DataTypeDanglingIdTest`；LS-2 `Data` 无兜底（`CodeManager.java:3055-3057`） | O2、O3；硬约束 1、5 | 债务：「M2 内核须复刻两处差异」，native 侧对拍未取证（§5）；存量悬空用例 Java 侧全绿不等于 Rust 覆盖 | **阻塞**（产品路径决定悬空读结果；Java 引擎不在产品） | 行编解码→语义判断（内核复刻 storage-aware 差异 + 悬空对拍） | A07（解析分发） |
| A09 | 拒绝删除：跨片三方只读存在性扫描（LS-2 `Data` / LS-3 `Symbols` / Functions 返回列）+ 入队前拦截点 | J | `DataTypeManagerDB.java:2475,2497`（`crossSliceReferenceExists`/入队门）；`ProgramDataTypeManager.java:259,262,265`（壳侧编排）；契约 §10.3 不变量 3（`:484-487`）；DA162 + 片设计 §9.3（`:276-313`） | O2、O3；硬约束 1、2、5 | 契约明确「拒绝删除是壳侧契约、不是内核写路径」（不变量 3），与 §1.1 硬约束 2「壳只做适配」冲突（§4-1）；Java 测试绿 ≠ Rust 拥有 | **阻塞**（语义判断在产品 Java 壳内，DA172 后壳不得承载语义） | 编排→调度（拒绝判定下沉内核，壳只翻译结果） | A07；LS-2/LS-3/Functions 出口（跨片只读） |
| A10 | 同命中序：BAD 直删 > id≤0 拒绝 > 跨片入队前拒绝 > 位域排空期保留 | J | `DataTypeManagerDB.java:2497` 及删除队列 `:2142-2186`；DA161 §一 / DA162 §二；契约 §10.3 范围 3（`:475`）；片设计 §8 第 4 项（`:206-209`） | O2、O3；硬约束 1、2 | 序 3/序 4 代码均已落地但均在 Java 壳；native 侧无同源实现证据（§5） | **阻塞**（顺序决定可观察的删/留结果，产品路径在 Java 壳） | 编排→调度（顺序语义下沉内核） | A09、A11 |
| A11 | 级联保留闭包：被拒种子沿 `DT_PARENT_CHILD` 依赖边取闭包、边快照 `drainChildSnapshot` 与排空末尾恢复 | J | DA162 §二（`computeCascadeRetainedClosure :2281-2308`、`drainChildSnapshot :2314-2324`、`:2245-2250`）；契约 §10.3 范围 3（`:475`）；六测全绿 | O2、O4；硬约束 1、2 | Java 壳实现；Rust 侧未取证；边恢复错则依赖方日后删基不通知（DA162 红测已证） | **阻塞**（闭包决定可观察保留集，产品路径在 Java 壳） | 编排→调度（闭包计算下沉内核） | A03、A09、A10 |
| A12 | 替换路径三方并列全表扫描改写（`Map<Long,Long>` 旧→新；Code/Symbol/Function 各 `replaceDataTypes`） | J | `DataTypeManagerDB.java:1649-1779`；`ProgramDataTypeManager.java:255-259`；契约 §10.3 不变量 4（`:488`）；片设计 §9.3（`:315-324`） | O1、O2、O4；硬约束 1、2 | 契约明确「内核不代行跨片改写」；与 §1.1 硬约束 2 冲突（§4-1）；写侧跨片编排留壳 | **阻塞**（改写决定产品内跨片列内容） | 编排→调度（结构化变更流下发，壳只执行列写入） | A07；LS-2/LS-3/Functions 出口 |
| A13 | 13 种 `ProgramEvent` 产生规则与顺序（4 类别 + 7 数据类型 + 2 归档） | J | `ProgramEvent.java:96-108`（13 枚举已核）；发出点 `ProgramDataTypeManager.java:89,159,165,172,181,189,196,205,213,219,225,232,239,245`；契约 §10.3 范围 4（`:476-477`）；片设计 §9.4（`:326-341`） | O6；硬约束 1、2、5 | 契约 §10.3 范围 4「发出归 Java 壳翻译层」与 `t1-target-spec.md:214`（§5.3「产生规则与顺序归 Rust」）冲突（§4-1）；内核结构化变更流 `(kind,id,map)` 无落地证据（§5） | **阻塞**（O6 事件序列由 Java 壳决定；产品内无 Java 引擎） | 编排→调度（内核产结构化变更流，壳仅翻译） | A07、A09、A12 |
| A14 | `DbCache` 身份对象（dtCache / catCache / sourceArchiveDBCache：同 id 返同一实例、失效时机） | J | `DataTypeManagerDB.java:140-142,298-300`（三缓存）、`:2086,1015,1637`（`getCachedInstance`）、`:3279-3299`（整表失效 + `fireInvalidated`）；契约 §10.3 不变量 1（`:481`）；片设计 §9.4（`:338-341`） | O2、O4、O6；硬约束 1、2 | 契约明确「不持有/不缓存 DataType 对象，dtCache 留壳侧」；与 §1.1 硬约束 2 冲突（§4-1）；对象身份为可观察返回值 | **阻塞**（同 id 对象身份/失效时机由 Java 壳决定） | 编排→调度（身份映射留薄壳但须由内核失效事件驱动） | A13（失效事件） |
| A15 | 版本迁移 adapter（`*AdapterV0..Vn`：Composite V0/V1/V2V4/V5V6、Component V0、Category V0、SourceArchive V0、ParentChild V0 等 15 基础 adapter 的版本链）迁移逻辑归 Rust | J | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/data/` 下各 `*AdapterV*.java`（如 `CompositeDBAdapterV5V6.java:78-98` 的 `openMode`/`VersionException` 分支）；`t1-target-spec.md:204`（§5.2 域级硬要求 1）；`native/ghidra-native/src` 未命中 datatype 版本迁移（未取证 Rust 实现） | O1、O4、O5；硬约束 1、5 | 域级硬要求 1 明确「迁移逻辑归 Rust」，M3 五表关账未覆盖迁移；全链仍 Java | **阻塞**（持久化语义的升级入口仍由 Java 决定；产品无 Java 引擎） | 行编解码→语义判断（迁移逻辑下沉，Java 留类签名与升级入口外观） | A01–A05；UC-C4 恢复 |
| A16 | Settings 四表归属（1 adapter 管 4 张含两个 `* Names` 伴随表） | — | `SettingsDBAdapterV0.java`/`V1.java`、`SettingsCache.java`、`SettingDB.java`（仅路径存在）；片设计 §1（`:29-32` 计数口径）、§1 出片（`:51-53`）；STAGE-INDEX.md:132「Settings 四表待定」 | O1、O2；硬约束 1、5 | 停车：归属未定、单列（DA157 立项裁定）；两语料零行、出本片判据⑤ | 待裁决（规格 §8 第 3 项范围外延 / 是否进 T1 首版） | 行编解码→语义判断（先裁定归属，再排实现） | owner 裁决；19 表口径统一 |
| A17 | merge / `DataTypeArchiveTransformer` / `IDConverter` / `Utilities` / `dtarchive` 归属文件出片边界 | — | `DataTypeArchiveTransformer.java`、`DataTypeIDConverter.java`、`DataTypeUtilities.java`、`DataTypeArchiveMergeManagerFactory.java`（仅路径存在）；片设计 §1 出片（`:51-55`）；`t1-target-spec.md:343`（§9.2 第 4 项范围外延） | O7、O2；硬约束 1 | 出片（本片不碰）；`dtarchive` 归属 11 文件 glob 口径未逐项取证（§5） | 待裁决（是否纳入 T1 发行范围，只有 owner 能定） | 编排→调度（先定范围再定形态） | owner 裁决 |
| A18 | DT 开关 `ghidra.db.nativeDataTypeRowCodec.enabled` 默认状态与去留 | — | `DataTypeNativeRowSwitch.java:30,36`（默认 `"false"`）；DA165 §五（保持默认关、翻默认另立单）；DA172 §二.2（开关去留/翻默认另立单，`decision-log-da120-152-slices.md:1664,1689`）；`t1-target-spec.md:239`（同类开关默认现状不变口径） | O1、O2；硬约束 1、3 | 停车：翻默认须六腿复测 + 计数器/活性日志口径复核（DA164 §四 / DA165 §五）；本盘点不动默认 | 待裁决（是否构成发行阻塞由 owner 裁决——默认关 + 产品无 Java 引擎时产品路径归属未定） | 需翻开关默认（另立单） | A01–A05；DA158 先例（两开关已翻 true） |

> 并入登记：A04 并入「`tableKey>=100` 不变量写入侧钳制」（`BuiltinDBAdapterV0.java:93-96`，表行归 LS-5b、id 定义归本片，DA159 第 6 项不可达举证）；A05 并入「DEFAULT/ROOT/LOCAL 三处 0 同值异义」上下文区分；A01–A05 并入「物理 19 表口径」（19 表含两 `* Names` 伴随表合并项，见 §4-4）。三者均指不到独立 O 判据，故不单列。

## 2 本域发行阻塞项

| # | 语义项 | 归属 | 为何阻塞 | 依赖 |
|---|---|---|---|---|
| A06 | 版本表两键读回与整表读路径 | J | 产品无 Java 引擎，版本判定读路径仍在 Java `DBStringMapAdapter`；无 JVM 证据只覆盖五长键表 | A07；owner 范围裁决 |
| A07 | datatype_id 合成/解码/哨兵/解析分发 | J | id 值与解析结果由 Java 壳决定，Rust 侧未取证实现 | A01–A05；单一分配器 |
| A08 | 悬空 id 读兜底（storage-aware 差异） | J | 悬空读结果由 Java 壳决定，内核未复刻两处差异 | A07 |
| A09 | 拒绝删除跨片扫描与入队前拦截 | J | 语义判断在 Java 壳，违反 §1.1「壳只做适配」 | A07；跨片出口 |
| A10 | 同命中序 | J | 删/留顺序由 Java 壳决定 | A09、A11 |
| A11 | 级联保留闭包 | J | 保留集由 Java 壳决定，边快照/恢复未下沉 | A03、A09、A10 |
| A12 | 替换三方全表扫描改写 | J | 跨片列改写由 Java 壳执行 | A07；跨片出口 |
| A13 | 13 种 ProgramEvent 产生与顺序 | J | O6 事件序列由 Java 壳决定，内核结构化变更流未落地 | A07、A09、A12 |
| A14 | DbCache 身份对象与失效 | J | 对象身份/失效时机由 Java 壳决定 | A13 |
| A15 | 版本迁移 adapter 归 Rust | J | 域级硬要求 1 未达，升级入口仍由 Java 决定 | A01–A05；UC-C4 |

## 3 待裁决问题（本域）

1. **DT 开关翻默认是否算发行阻塞**（A18）：DA165/DA172 均写「另立单」，未定是否须在 T1 发行前完成；默认关 + 产品不含 Java 引擎时，脊梁五表的产品读取路径归属未定。需 owner 裁决翻默认单是否列入发行门槛。
2. **J 类是否一律阻塞 / 是否允许域豁免**（A06–A15）：规格 §8 第 3 项「是否所有 J / R? 一律判阻塞，还是允许『该域不进 T1 首版发行范围』」未裁；本盘点按「一律阻塞」登记，若owner 给豁免须回填。
3. **出片项是否进 T1 首版**（A16 / A17）：Settings 四表与 merge/Transformer/IDConverter/Utilities 的发行范围，属规格 §9.2 第 4 项「范围外延」，只有 owner 能定。

## 4 文档不一致登记（本域）

| 位置 A | 表述 A | 位置 B | 表述 B | 以何为准 |
|---|---|---|---|---|
| `rust-core-boundary-contract.md:476-477`（§10.3 范围 4） | 「13 种 ProgramEvent 的发出仍归 Java 壳的翻译层」 | `design/t1-target-spec.md:214`（§5.3） | 「产生规则与顺序归 Rust（新增 O6）；派发到 Java 监听器归壳」 | 以最新的 `t1-target-spec.md` §5.3（DA171/DA172）为准，契约 §10.3 范围 4 待修 |
| `rust-core-boundary-contract.md:481`（§10.3 不变量 1） | 「不持有/不缓存 DataType 对象，dtCache 留壳侧」；`:484-488`（不变量 3/4）「拒绝删除是壳侧契约、内核不代行跨片改写」 | `design/t1-target-spec.md:31,34`（§1.1 硬约束 2/5） | 「壳只做适配」「T1 不得再有把语义从 Java 搬进 Rust 的迁移」 | 以 §1.1 硬约束为准（DA171），契约 §10.3 不变量 1/3/4 的「留壳」口径待 owner 复核 |
| `rust-core-boundary-contract.md:460-467`（§10.3 范围 2） | datatype_id 分配/解析原语「内核可以拿走」 | `DataTypeManagerDB.java:3544,2804,2038-2056`、`native/ghidra-native/src` 未命中合成/解码 | M3 关账（DA165）未下沉合成/解析，代码仍在 Java，Rust 侧未取证 | 以代码树与实际归属（A07 = J）为准；「可以拿走」是许可非完成声明，规格措辞待修 |
| `STAGE-INDEX.md:132`（§4 第 4 行） | 「登记『18 张』差 1 张伴随表合并项」旧口径 | `design/l2-slice-datatype-design.md:29-32`（§1 摸底修正一） | 物理主表 19 张（Settings 一 adapter 管 4 张含两个 `* Names` 伴随表），版本表 `DBStringMap` 管不属 adapter | 以最新片设计 §1 的 19 张口径为准（DA157 已回填） |
| `design/l2-slice-datatype-design.md:258`（§9.2） / `:250-251`（§9.1） | `createKey :3337-3340`、`getTableID :2597-2598`、版本表 `:98-102,477-519` | `DataTypeManagerDB.java:3544,2804,101-102,515-536` | 行号已漂移（写代码行号为 `:3544/:2804/:101-102/:515-536`） | 以当前代码行号为准，片设计行号待顺手订正（不影响语义结论） |

## 5 未取证 / 未覆盖

- 版本表整表等价：M3 #4 `dbdump --verify` 只验五长键表（`legD-verify-*/verify.txt:4`），DA165 明确「版本表只认两键对拍，不宣称整表等价」；整表读路径未取证。
- A07/A08 的 Rust 侧合成/解码与 storage-aware 悬空兜底：`native/ghidra-native/src` 未命中种类高位合成/解析分发；DA160 oracle 测试是 Java 侧，不等于 Rust 覆盖。
- A09–A14 的 native 实现证据：DA161/DA162 六测、`DataTypeCrossRefRejectTest`、`DbCache` 失效等证据均为 Java 测试，Rust 侧同源实现与双引擎对拍未取证。
- A15 版本迁移 adapter：`native/ghidra-native/src` 未命中 datatype 版本迁移逻辑；`*AdapterV0..Vn` 迁移仍在 Java。
- A16 Settings 四表、A17 merge/Transformer/IDConverter/Utilities 与 `dtarchive` 11 文件的逐项语义：仅有路径/出片登记，无逐项取证（出片项，按粒度规则不单列判据）。
- `dbdump --rows` 主键列输出缺失：builtin 首键语料经验佐证仍缺（DA159 第 6 项只作佐证、不阻塞裁定）。

## 6 本域计数
语义项 18 条：R=5 / R?=0 / J=10 / J+R=0 / —=3；发行阻塞 10 条（另 3 条待裁决：A16 / A17 / A18）。
