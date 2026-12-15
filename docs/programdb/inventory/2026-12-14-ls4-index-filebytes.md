# 盘点：LS-4 索引表 + FileBytes 行（2026-12-14）
- 日期：2026-12-14（Asia/Tokyo）
- 口径：`design/t1-semantic-inventory-spec.md`；依据 DA171 / DA172
- 状态：盘点记录——只登记归属现状，不改代码 / 开关默认 / `.gbf` 布局
- 范围：索引侧四类键流（索引字段流/主键流/主表长键流）+ 两个地址行表（ADDRESS MAP V1 / File Bytes V0）的行编解码与缓存 + 地址键算术与有界/反向迭代 + 写侧与开关，Java 仅测试树 oracle

## 1 盘点表
| # | 语义项 | 现状归属 | 证据 | 判据映射 | 债务/停车 | 发行阻塞 | 补齐形态 | 依赖 |
|---|---|---|---|---|---|---|---|---|
| A01 | `ADDRESS MAP` V1 行编解码：`Space Name`(String)/`Segment`(Int)/`Deleted`(Bool) 三列，基址=`segment<<ADDR_OFFSET_SIZE`，`Deleted_<name>[_<segment>]` 命名与 `TYPE_DELETED` 解释 | `J+R` | `map/AddressMapDBAdapterV1.java:31-33/:64-88`；契约 §10.1 第 2 条；E `evidence/ls4-m1/20261211-m3-nojvm/report.md:19/:23`（17 行 count/keyfnv/bodyfnv 全等，Rust 无 JVM） | O1、O2、O5 | `Deleted_` 前缀语义名归 Java，内核只保三字段原值 | 不阻塞（Rust 真相，无 JVM 逐字节对拍） | 行编解码→语义判断（字段解释归 Rust，语义名留壳） | `LS-1` 表引擎、契约 §10.1 |
| A02 | `File Bytes` V0 行编解码：`Filename`/`Offset`/`Size`/`Chain Buffer IDs[]`/`Layered Chain Buffer IDs[]` 五列，两 id 数组保序往返（`BinaryCodedField(int[])`） | `J+R` | `mem/FileBytesAdapterV0.java:41-45/:76-93`；契约 §10.1 第 3 条；E `evidence/ls4-m1/20261211-m3-nojvm/report.md:20/:24`（1 行全字段等） | O1、O2、O5 | 行创建归 A13，此项只登记编解码 | 不阻塞（Rust 真相，无 JVM 对拍） | 行编解码→语义判断（数组编解码归 Rust） | `LS-1` 表引擎、契约 §10.1 |
| A03 | 文件字节链式缓冲布局：`maxBufSize` 分块数 `size/maxBufSize`+余数、末块 `sizeLastBuf`、每块顺序 `createBuffer`，layered 用 `handle.createBuffer(buffers[i])` 建稀疏影子 | `J+R` | `mem/FileBytesAdapterV0.java:162-198/:153-159`；片设计 §3③ 改正（layered 非字节×2，按节点分配）；DA109（22 次调用/1 行落盘） | O1（字节平面）、O5（惰性 IO） | `deleteFileBytes` 不释放缓冲链（片设计 §3③）另见 A13 | 不阻塞（布局经无 JVM 行体还原验证） | 行编解码→语义判断（分块/影子布局归 Rust） | A02、`LS-1` |
| A04 | 地址键编码算术归谁：`encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/`getKeyRanges` 的 `0x33` 变长索引族编码，native 已由 `NativeAddressMap` 承接真相，Java 编排并行保留 | `J+R` | `map/AddressMapDB.java:208-226/:324-372/:472/:1170-1174`；`db/NativeAddressMap.java:264/:328/:380`；`native/ghidra-native/src/db/address_map.rs`；契约 §10.1（内核不得复制地址算术） | O2（键序）、O5 | Java 源码仍在但 native 生效时由 `nativeKeyRanges` 供值；关开关纯 Java 可开 | 不阻塞（Rust/native 真相且 A06/A09 有对拍） | 编排→调度（算术真相在 Rust，Java 编排壳） | `LS-1`、契约 §10.1 |
| A05 | `0x34` 变长索引键两侧同拒：`FieldIndexTable.java` 与内核均抛 `UnsupportedOperationException`/`GN_E_ILLEGAL_ARG`，不得下沉 | `J+R` | `map/FieldIndexTable.java:252-254/:301-303`；契约 §10.1 第 6/8 条（:313/:335）；片设计 §4.1「不迁移」 | O3（异常类型与时机） | 两侧同拒是既有语义，迁即超界 | 不阻塞（两侧行为一致，Java 仅 oracle） | 行编解码→语义判断（拒绝语义归 Rust，不改行为） | A04 |
| A06 | 索引字段流（`indexFieldIterator`）与主键流（`indexKeyIterator`）的行集/顺序/起点语义（含 `before`/`after` 与跨 range），双语料逐条差分 | `J+R` | `map/AddressIndexKeyIterator.java:113-122/:185-186`；`map/AddressIndexPrimaryKeyIterator.java:114-121/:168-183/:232-245`；STAGE-INDEX.md:228（65,371/327,515 行 fallback=0 mismatch=0）；DA101/DA104 | O2（结果集与顺序）、O5 | 带 `startField` 重载全仓无调用点（片设计 §4.1），留 Java | 不阻塞（Rust 真相，双语料对拍 PASS） | 编排→调度（流服务归 Rust） | A04、A08、A10 |
| A07 | 主表长键记录流：`AddressKeyRecordIterator` 用 `table.iterator`/`firstKeyInRange`/`lastKeyInRange`（受 `supportsKeyRangeProbe` 门控）、空段判空不开游标 | `J+R` | `map/AddressKeyRecordIterator.java:225/:240-277/:311-326/:345/:369`；契约 §10.1 第 1 条 | O2（范围结果集）、O5 | 空段探针与延迟打开缩进已核 | 不阻塞（探针/区间游标有契约与差分证据） | 编排→调度（范围流归 Rust） | A04、A08 |
| A08 | 主表长键主键流：`AddressKeyIterator` 用 `longKeyIterator`+`first/lastKeyInRange`，`defer`/`resolvePending` 延迟打开与空段判空 | `J+R` | `map/AddressKeyIterator.java:146/:167-204/:223/:237-251/:270/:300`；契约 §10.1 第 1 条 | O2、O5 | 同 A07；方向与起点语义由 A10 承接 | 不阻塞（同 A07） | 编排→调度 | A04、A07 |
| A09 | 定长键有界区间与符号序：`KeyOrder::Signed` 对 `0x03`/`0x33` 翻首字节符号位（二补码数值序），端点行逐条 PASS | `J+R` | 契约 §10.1 第 5 条追加（:317-320）；STAGE-INDEX.md:229-230（端点 51,854/251,284 行 PASS）；DA104（D8 兑现） | O2（键序/边界）、O3 | 复合键主键分量仍无符号（`compare_keys` 只翻首字节），见 §3 | 不阻塞（Rust 真相，双语料端点 PASS） | 行编解码→语义判断（比较器归 Rust） | A04、A06 |
| A10 | 反向起点与 `before=false` 起点语义：`NativeIndexFieldIterator` 复刻 DBFieldIterator 起始端，反向只单向消费 | `J+R` | 契约 §10.1 第 7/8 条（:328-339）；DA104（before=false 归内核，换取方向重发中间行） | O2（起始位置/顺序）、O5 | startField 留 Java（A06）；换方向需重建迭代器 | 不阻塞（Rust 真相，DA104 落地有据） | 编排→调度（起点定位归 Rust） | A06、A09 |
| A11 | 46 张索引 backing table 的 `reader=ok`：npp 100 张表在 `fieldkey::key_shape` 判定后全可开（含 `0x00`/`0x04` 非长键表） | `R` | 契约 §10.1 第 5 条（:289-293）；STAGE-INDEX.md:220-221；E `evidence/ls4-m1/20261211-m3-nojvm/`（dbdump 无 JVM） | O1、O5（可读） | `0x04` 等「能读≠读对」，逐字节对拍另见 A12 | 不阻塞（Rust 真相 + 无 JVM 证据） | 行编解码→语义判断（open 判定归 Rust） | `LS-1`、契约 §10.1 |
| A12 | 非空索引表逐字节对拍：npp 34 张表、90,007 个索引键（主要 `0x33`、含 `0x34`）键/体摘要与 Java 一致，oracle 绑定库指纹 | `R` | E `evidence/ls4-m1/20261210-rawkey-oracle-provenance/report.md:21/:27`；契约 §10.1 第 5 条；DA112 | O1（逐字节） | shell32 未对拍（本机无基线库）；索引表由 Java 写，只证读等价 | 不阻塞（Rust 真相 + 逐字节对拍） | 行编解码→语义判断（读等价已归 Rust） | A11 |
| A13 | 写侧留 Java 仅初始化期：地址区间增删段（`setEntries`/`addBaseAddress`）与 `createFileBytes`/`deleteFileBytes`；运行期不引入第二写者 | `J` | `map/AddressMapDBAdapterV1.java:121-164/:195-205`；`mem/FileBytesAdapterV0.java:76-93/:135-143`；DA109/DA110；片设计 §4.3（写者全初始化期） | O4（写后读回/undo）、O6 | 运行期写路径单列债务（DA110）；删除缓冲泄漏未举证 | 阻塞（写侧真相在 Java 且属产品路径非 oracle，产品无 JVM/DA172；DA110 仅作债务记账）；**2026-12-15 DA179：owner 裁定另立下沉单，排在 LS-2 之后（保持阻塞，不阻断 LS-2）** | 只读→写（写侧下沉另案，非本盘点动作） | DA109/DA110、A01/A02 |
| A14 | 缓存失效语义：`getBaseAddresses(false)` 仅 `recordCount` 变才重读；`refresh` 对账 66 次/0 失效、`fileBytesInvalidated=0` | `J+R` | `map/AddressMapDBAdapterV1.java:94-99`；DA112（4/4 过）；DA109（refresh 66/invalidated 0）；契约 §10.1 第 4 条（`gn_table_shape` record_count） | O5（惰性重载）、O4 | 多视图 refresh 未测（片设计 §7） | 不阻塞（Rust 真相有 recordCount 原语 + 缓存语义对拍） | 编排→调度（失效信号归 Rust） | A01、A02、契约 §10.1 |
| A15 | 两表无 JVM 独立读：`dbdump --verify` 读 ADDRESS MAP 17 行 + File Bytes 1 行，count/keyfnv/bodyfnv 与 Java oracle 全等且不依赖 JVM | `R` | E `evidence/ls4-m1/20261211-m3-nojvm/report.md:18-21`；DA83/DA110；契约 §6.3 | O1、O2（引擎自足） | 仅 npp 一语料实现无 JVM 表读 | 不阻塞（Rust 真相 + 无 JVM 证据） | 行编解码→语义判断（无 JVM 读链归 Rust） | A01、A02、`LS-1` |
| A16 | 开关 `ghidra.db.nativeL2IndexRow.enabled` 默认 false：关=纯 Java、开=Rust 服务；`.gbf` 布局不变、事件面不增、无第二写者 | `J+R` | 片设计 §5（开关默认 false）；契约 §10 共同不变量（:248-255）；DA101；DA172 | O1（布局）、O6（事件）、薄壳门禁 | 是否翻默认另立单（规格 §8 第 3 项），本盘点不改默认 | 不阻塞（**2026-12-15 回填**：DA158（2026-12-13）已翻默认——`NativeIndexFieldIterator.java:74`、`NativeCodeRowCodec.java:60` 均为 `Boolean.parseBoolean(System.getProperty(..., "true").trim())`，现行默认开；本条「默认 false / 待裁决」为 DA158 前快照，见 `decision-log-da120-152-slices.md:1240`、DA166 复核 `:1469`） | 需翻开关默认（已由 DA158 完成，非本盘点动作） | 全体 |
| A17 | Java 引擎仅测试树 oracle：产品路径不得依赖 JVM 得到可观察结果，回退仅对拍用 | `J+R` | DA172；契约 §10 第 4 条（DA172 注记）；`STAGE-INDEX.md:18`（dbdump --verify）；DA110 | O1–O7 全项 | 翻默认属单独决策（A16） | 不阻塞（测试树可用即可；产品由 Rust 支撑） | 只读→写（产品侧由 Rust 承担） | 全体 |
| A18 | 非长键表「能读≠读对」：`0x00` 表 Calling Conventions 已双语料 PASS；`0x04` 四表已补逐字节对拍（`Properties` 0 行无正证据，余 3 张非空表 PASS） | `R` | 契约 §10.1 第 5 条（:290-295，2026-12-15 更新）；契约 §10.5 M0（DA170，:606-626）；E `evidence/ls4-a18/20261215-rawtable/report.md`（oracle 已修 StringField BE4 前缀；3 表 PASS / 41 行；0x00 回归 `npp-regression/` PASS；`Properties` 0 行无正证据） | O1（逐字节） | `Properties` 0 行无法构成正证据；`0x05` BinaryField 键仍拒开（契约 §10.1 第 5 条） | 不阻塞（非空 0x04 表已逐字节对拍；Properties 空表口径见 §5） | 行编解码→语义判断（补对拍归 Rust） | A11、`LS-5c` M0 |
| A19 | 索引 backing table 行编码零改动：`db.IndexTable`/`IndexField`/`LegacyIndexField` 只读语义，改即 P0 | `J+R` | 片设计 §3① / §4 不变量⑤；契约 §10 共同不变量（.gbf 布局不改）；A12 摘要对拍佐证 | O1（文件字节）、O4 | B 类必须同片迁，不得改行编码 | 不阻塞（Rust 只读且对拍证不变） | 行编解码→语义判断（只读约束归 Rust） | A11/A12、契约 §10 |

## 2 本域发行阻塞项
| # | 语义项 | 归属 | 为何阻塞 | 依赖 |
|---|---|---|---|---|
| A13 | 写侧（地址段增删 / FileBytes 行创建删除） | `J` | 写侧真相在 Java 且属产品路径、非 oracle-only；产品无 JVM（DA172），DA110 仅作债务记账未消除产品路径依赖；**2026-12-15 DA179：owner 裁定另立下沉单，排在 LS-2 之后** | DA109/DA110、A01/A02、DA179 |

## 3 待裁决问题（本域）
1. A18：**已解（2026-12-15）**——4 张 `0x04` 表已补逐字节对拍（`Properties` 0 行除外）；证据见 §1 A18 行。
2. A16：**已解（2026-12-15 回填）**——`ghidra.db.nativeL2IndexRow.enabled` 已由 DA158（2026-12-13）翻为默认 true（`NativeIndexFieldIterator.java:74`），不再是 owner 待裁决项；本条原文（「默认关、需另立单裁定」）为 DA158 前快照。
3. A09：复合键主键分量的符号翻转（`compare_keys` 仅翻首字节，DA104 残留 M2）是否在 T1 首版收口，还是随 T2 债务登记。
4. A13：写侧（地址段增删 / FileBytes 行创建删除）属产品路径但按 DA110 停在 Java 初始化期；产品无 JVM（DA172）时这部分写语义由谁承担、是否另立下沉单或明确出片，需 owner 裁决。**已裁（2026-12-15 DA179）：另立下沉单，排在 LS-2 之后；下沉单规格/排期待立，A13 不改判为已解。**

## 4 文档不一致登记（本域）
| 位置 A | 表述 A | 位置 B | 表述 B | 以何为准 |
|---|---|---|---|---|
| `docs/programdb/rust-core-boundary-contract.md:182`（§5 `LS-4` 行） | 「**阻塞在存储侧**……100 张表里 51 张打不开（46 张索引表：`0x33`×37/`0x34`×8/`0x36`×1）」 | `docs/programdb/rust-core-boundary-contract.md:289-293`（§10.1 第 5 条，为最新条款） | `reader_can_open` 改由 `fieldkey::key_shape` 判定后「**100 张表全部 `reader=ok`**」，46 张索引表 + 5 张非长键表也能按原字节读 | 以 §10.1 第 5 条（:289-293）为准；**2026-12-15 复核：§5 `LS-4` 行内已有「订正 2026-12-14，DA173」注（原文保留作立项期记录），已消化** |
| `docs/programdb/design/l2-slice-index-filebytes.md:6`（§6 前置状态第 1 条） | 内核前置「2026-12-09 ✘（无 `address_map.rs`、46 张索引 unsupported）」，结论「本片不立项」 | `docs/programdb/STAGE-INDEX.md:214/:224`；契约 §10.1 第 5 条（:289-293） | DA101 已立项、`M1`/`M2`/`M3` 已验收，`native/ghidra-native/src/db/address_map.rs` 存在、46 张索引 reader=ok 且 34 表对拍 | 以 STAGE-INDEX + 契约 §10.1 + DA101/DA104/DA110 为准；片设计 §6 为立项时旧快照，需回填 |

## 5 未取证 / 未覆盖
- A12：shell32 语料无按 L2 pair 重生成的基线库，索引表未逐字节对拍；仅 npp 语料成证。
- A18：`0x04` 表已在 shell32 baseline 库对拍 PASS（`Properties` 0 行除外，无正证据）；npp 语料 0x04 表未单独对拍（0x00 回归已 PASS `evidence/ls4-a18/20261215-rawtable/npp-regression/`）。
- A13：`deleteFileBytes` 是否另有 `handle.releaseBuffer` 未举证（DA109遗留）；删除后缓冲链未释放（片设计 §3③）。
- A14：`refresh` 多视图/并发失效语义未测（片设计 §7）。
- A09：复合键主键分量符号翻转（DA104 残留 M2）无对拍用例。
- A03：layered 链式缓冲按节点分配记账只据源码与对拍行体，未做分配级对拍。
- 全域：规格 §8 未决 1–9 与 §9.2 未决 4–9（范围外延、事件粒度、薄壳门禁、线程、性能阈值、第三方 Analyzer 驱动）未全部裁决，相关项仅登记归属不宣称 T1 覆盖完成。

## 6 本域计数
语义项 19 条：R=4 / R?=0 / J=1 / J+R=14 / —=0；发行阻塞 2 条。
