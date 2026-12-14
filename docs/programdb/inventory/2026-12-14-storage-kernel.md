# 盘点：存储内核域（2026-12-14）
- 日期：2026-12-14（Asia/Tokyo）
- 口径：`design/t1-semantic-inventory-spec.md`；依据 DA171 / DA172
- 状态：盘点记录——只登记归属现状，不改代码 / 开关默认 / `.gbf` 布局
- 范围：`t1-target-spec.md` §5.1 六缺口 + `uc-c2-record-keys.md` §8（D1–D7）

## 1 盘点表

| # | 语义项 | 现状归属 | 证据 | 判据映射 | 债务/停车 | 发行阻塞 | 补齐形态 | 依赖 |
|---|---|---|---|---|---|---|---|---|
| A01 | 非长键节点族（定长 5/6/7、变长 3/4）插入/删除、叶与内部分裂、根替换，与 Java 逐字节对拍 | R | `native/ghidra-native/src/db/btree/engine.rs:943`/`:953`；`native/ghidra-native/src/db/ffi_table.rs:889`/`:944`；DA131–DA136（`docs/programdb/decision-log-da120-152-slices.md:448`/`:486`/`:525`/`:598`/`:637`）；Rust 612/0、DA136 全文件双向互读 | O1/O2；硬约束 1 | 原 `fieldnode.rs:22`/`fieldkey.rs:23` 写路径未实现条目已由 DA132–DA136 关闭；本项为已补缺口 | 不阻塞（有 DA131–DA136 对拍与无 JVM 互读证据） | 只读→写（已完成） | UC-C2（LS-3 索引维护面） |
| A02 | 字段键表的更新就地改写与 chained 体写入形态（A01 未覆盖的写形态） | R? | DA136 §三 `docs/programdb/decision-log-da120-152-slices.md:658-660`记为「不必需项」；`engine.rs:940-942` 明言「Update-in-place and chained bodies still refuse」 | O1/O2；硬约束 1 | 停车于 DA136 §三；注释仍以写路径未实现口径描述（`fieldnode.rs:21-22`） | 阻塞 | 只读→写 | A01；UC-C2 后续单元（未立项） |
| A03 | 非长键 reader 能打开并按原始字节读其 `(indexValue, primaryKey)` 流，列序与 `db.IndexField` 编码一致 | R | `native/ghidra-native/src/db/btree/fieldkey.rs:144`/`native/ghidra-native/src/db/table.rs:90-149`；契约 §10.1 第 5 条 `docs/programdb/rust-core-boundary-contract.md:284-295`（34 张索引表、90,007 键逐字节对拍 PASS）；DA129/DA130 | O1/O2；硬约束 1 | 契约 §5 `LS-4` 行仍写「51 张打不开」，见 §4 | 不阻塞（有对拍证据） | 行编解码→语义判断（已完成） | UC-C2 |
| A04 | 引擎自持事务的开始/提交/回滚与同线程重入计数，不依赖 Java 侧 pin | J | `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:540-557`；Rust 仅有 `native/ghidra-native/src/db/ffi_bmgr.rs:388-403` `gn_bmgr_set_pin_limit`、`:405-414` `gn_bmgr_unpin_all`（页 pin 代际，非业务事务）；`native/ghidra-native/src/db/btree/cursor.rs:1-6` 无 pin 跨 ABI | O4/O5；硬约束 1/2 | `t1-target-spec.md:178` 六缺口②；缺 C2 事务编排单元（未立项） | 阻塞 | 编排→调度；需扩 ABI | A14；UC-C3 后续（事务语义单元未立项） |
| A05 | 崩溃恢复语义口径：`.grf` 快照 vs WAL，A/B 快照选取/应用编排归谁 | J+R | `native/ghidra-native/src/db/recovery.rs:1-3`/`:53`（「Java continues to own A/B orchestration」）；`Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryMgr.java:74`/`:249-272`/`:355-365`；`RecoveryFile.java:35-84`；`NativeRecoveryBackend.java:44`/`:98-143`；DA84 C1 关账 | O4/O5；硬约束 1/4 | `t1-target-spec.md:179` 六缺口③；WAL 口径未定，见 §5 | 阻塞（Java 真相在产品路径上被触发；DA172 后产品无 Java 引擎） | 编排→调度；需裁决恢复口径 | A14；owner 裁决（§3 Q2） |
| A06 | 记录号分配：master 表 + 高水位计数器 + `getKey` 回填，壳不得为唯一实现（C2-b） | J | `Ghidra/Framework/DB/src/main/java/db/Table.java:862-869`；`db/TableRecord.java:237`/`:245`（MAX_KEY_COLUMN=7）；`db/NativeTableStorage.java:571-576`（master 表被白名单排除）；契约 §1.4 第 1 条 `docs/programdb/rust-core-boundary-contract.md:56`；§8 D1 `uc-c2-record-keys.md:125`；DA129 C2-b 认定 | O1/O2/O6；硬约束 1 | `uc-c2-record-keys.md:133`（DA71 升为终态必须）；master 表白名单并入本项 | 阻塞 | 行编解码→语义判断；需扩 ABI | C2-b；A07/A11 |
| A07 | 删除不回收：删除记录后高水位不回退，引擎维护、壳侧只断言 | J | `uc-c2-record-keys.md:126`（D2「无缺口，现状即终态」）；`Table.java:853-869` 高水位不因 delete 回退；契约 §1.4 第 1 条 `:56` | O1/O2；硬约束 1 | DA71 `:133` D2 未升格，但 DA172 后「壳侧只断言」无 Java 可断言 | 阻塞（J 且产品路径触发） | 行编解码→语义判断 | C2-b；A06 |
| A08 | 复合键比较（C5）：`key_type == 3` 之外各列按自身符号/Java String 顺序比较 | R | `native/ghidra-native/src/db/table.rs:89-149`/`:156-177`；`native/ghidra-native/src/db/btree/fieldkey.rs:144-147`；契约 §10.1 第 5 条 `:284-295`（DA130 变长索引对拍 PASS）；DA103/DA130 | O1/O2；硬约束 1 | 六缺口表「内核只认 key_type==3」已过期，见 §4 | 不阻塞（有对拍证据） | 行编解码→语义判断（已完成） | UC-C2；A03 |
| A09 | `schema_version` 校验、错误码与旧库策略 | J | `native/ghidra-native/src/db/ffi_table.rs:241-244`：仅 `u8::try_from` 越界检查，无版本匹配；`native/ghidra-native/src/db/btree/engine.rs:55`/`:617` 只存字段；§8 D4 `uc-c2-record-keys.md:128`（未决项 1） | O1/O3；硬约束 1 | `t1-target-spec.md:341-348` 未决项 1 未裁；错误码未定义 | 阻塞 | 需扩 ABI；需 owner 裁决错误码与旧库策略 | owner 裁决（§3 Q3） |
| A10 | 内核侧游标失效代际：无 Java `modCount` 时游标须能感知并发写并失效 | J | `Ghidra/Framework/DB/src/main/java/db/Table.java:76`/`:2785`/`:3477`/`:4618`（`modCount`/`expectedModCount`）；Rust `native/ghidra-native/src/db/table.rs:108-115` 只按 `last_key` 续读；`engine.rs:63`/`:376-379` `view_epoch` 是零拷贝 view 失效，非迭代器失效；§8 D5 `uc-c2-record-keys.md:129` | O2/O5；硬约束 1 | `t1-target-spec.md:182` 六缺口⑥；缺 C6 单元 | 阻塞 | 编排→调度；需扩 ABI | C6；A04 |
| A11 | 回滚后复用已发 key 的语义（D6），必须由引擎 undo 保证而非 Java 事件 | J | `Ghidra/Framework/DB/src/main/java/db/DBHandle.java:554-557`（`bufferMgr.undo(false); reloadTables()`）；§8 D6 `uc-c2-record-keys.md:130`；页级 undo R 侧 DA84 C1 关账（契约 §9 第 3 条） | O1/O4/O6；硬约束 1 | 页级 undo 已交付，但「event trace 为判据」在 Java 侧；并入 D7 自证 | 阻塞（J 且产品路径触发） | 编排→调度 | C2-b；C3；A06；A12/A13 |
| A12 | D7 引擎自证 self-consistency 用例集：无 oracle 时证明回滚复用/键分配等自洽 | — | `uc-c2-record-keys.md:131`（D7「需自我一致性测试集，另立」）；`native/ghidra-native/src/db` 全目录无 TraceSink/事件 trace 实现；Java 有 `Table.java:865-867` 事件行为但产品在无 JVM 下无自证 | O1/O4/O6；硬约束 1 | 另立测试集（未立项） | 阻塞（— 且 Java 引擎有该行为） | 只读→写（测试能力） | D7 测试集立项；A13 |
| A13 | 事件序列产生：记录读写/`getKey` 的 trace 事件类型、顺序、参数与批量禁事件行为 | J | `Ghidra/Framework/DB/src/main/java/db/Table.java:865-867`/`:871-880`；契约 §10 共同不变量第 2 条 `docs/programdb/rust-core-boundary-contract.md:251`；§8 D7 `uc-c2-record-keys.md:131`；`t1-target-spec.md:259`（O6）/`:344`（未决项 5） | O6；硬约束 1/2 | 事件派发粒度见 §9.2 第 5 项未决 | 阻塞 | 编排→调度 | D7；A12；owner 裁决（§3 Q1） |
| A14 | 长键 put/delete、页信封 `[key][bodyLen][body]`、页级 undo 与脏页 checkpoint 记账 | R | `native/ghidra-native/src/db/btree/cursor.rs:913-944`/`:1418-1457`；契约 §9 第 3 条 DA84 C1 关账（`:238`）；DA131 变长叶格式对拍 | O1/O2/O4；硬约束 1 | C3 已关账，不重复计入；本项为事务/恢复的底层依赖 | 不阻塞（有 DA84/DA131 证据） | 只读→写（已完成） | UC-C1/C3（已关账） |
| A15 | 邻居项登记：增量镜像（D13）、checkpoint/undo 记账（C3）、字段编码本体；判定归属，不重复计入六缺口 | R | `native/ghidra-native/src/db/changemap.rs`；`native/ghidra-native/src/db/bmgr.rs`；契约 §9 第 3 条 `:238`（DA84 关账）；`ffi_table.rs:85-169` 字段类型编解码 | O1/O4；硬约束 1 | 已登记债务，非六缺口 | 不阻塞 | — | A14 |

master 表白名单（`db/NativeTableStorage.java:571-576`）指不到独立 O 判据，并入 A06，不单列。崩溃恢复 A/B Java 编排（`RecoveryMgr.java:74`/`:249-272`）并入 A05。

## 2 本域发行阻塞项

| # | 语义项 | 归属 | 为何阻塞 | 依赖 |
|---|---|---|---|---|
| A02 | 字段键表就地改写/chained 体 | R? | Rust 有实现但 DA136 §三记为「不必需项」，无对拍证据；DA172 后 Java 兜底不可计入 | A01；UC-C2 后续单元 |
| A04 | 跨调用事务自持 | J | 真相在 Java `DBHandle:540-557`，产品发行物无 Java 引擎 | A14；事务编排单元未立项 |
| A05 | 崩溃恢复口径 | J+R | A/B 编排在 Java `RecoveryMgr`，Rust 只持 `.grf` 快照；Java 真相在产品路径触发 | A14；owner 裁决 |
| A06 | 记录号 C2-b | J | `Table.getKey` 唯一实现，master 表被白名单排除，无 Rust 计数器 | C2-b；A07/A11 |
| A07 | 删除不回收 | J | 高水位不回退靠 Java 断言，DA172 后无 Java 可断言 | C2-b；A06 |
| A09 | schema_version 校验 | J | Rust 只做 u8 越界检查，无版本/错误码/旧库策略 | owner 裁决（未决项 1） |
| A10 | 游标失效 C6 | J | Rust 无 `modCount` 对应物，`view_epoch` 语义不同 | C6；A04 |
| A11 | 回滚复用已发 key | J | `DBHandle:554-557` 编排 undo/reload，事件判据在 Java | C2-b；C3；A06；A12/A13 |
| A12 | D7 引擎自证测试集 | — | 两侧都无引擎自证；无 oracle 时无法证明自洽 | D7 立项；A13 |
| A13 | 事件序列产生 | J | O6 要求引擎产生规则归 Rust，现由 `Table.trace` 产生；产品无 Java | D7；A12；owner 裁决 |

## 3 待裁决问题（本域）

- Q1（owner）：O6 事件严格顺序 vs 批边界合并（`t1-target-spec.md:344` §9.2 第 5 项）——决定 A13 的补齐形态与判据强度。
- Q2（owner）：崩溃恢复以 `.grf` 为准还是补 WAL；A/B 编排是否下沉 Rust（`t1-target-spec.md:179` 六缺口③）——决定 A05。
- Q3（owner）：`schema_version` 不匹配的错误码与旧库策略（`uc-c2-record-keys.md:128` 未决项 1）——决定 A09 的 ABI 形状。
- Q4（owner）：是否允许存储内核域不进 T1 首版发行范围（`t1-semantic-inventory-spec.md:80` §8 第 3 项）——若允许，上表 10 条阻塞可改判 «待裁决»；本盘点按「不允许」计。

## 4 文档不一致登记（本域）

| 位置 A | 表述 A | 位置 B | 表述 B | 以何为准 |
|---|---|---|---|---|
| `docs/programdb/design/t1-target-spec.md:177`（引用 `native/ghidra-native/src/db/btree/fieldnode.rs:21-22`、`fieldkey.rs:23-24`） | 「写路径未实现」（六缺口①证据） | `native/ghidra-native/src/db/btree/engine.rs:943`/`:953`、`native/ghidra-native/src/db/ffi_table.rs:889`/`:944`、DA131–DA136 | 字段键写路径已落地并对拍；旧注释未更新 | DA 链与代码现状（A01 为已补缺口） |
| `docs/programdb/design/t1-target-spec.md:181-182`（六缺口⑤⑥） | 内核只认 `key_type == 3`、需补复合键比较 | `native/ghidra-native/src/db/table.rs:90-149`、`fieldkey.rs:144-147`、契约 §10.1 第 5 条 `:284-295` | 已按各列符号/Java String 顺序对拍 34 张索引表 | 最新代码与契约 §10.1（A08/A03 已覆盖比较，缺口是 C6 失效而非比较） |
| `docs/programdb/design/uc-c2-record-keys.md:127`（D3） | 「内核只认 `key_type == 3`，需内核复合键能力」 | `native/ghidra-native/src/db/ffi_table.rs:116`、`fieldkey.rs:144-147` | `check_key_type` 已按 `key_shape` 分类并支持 raw-key 族 | 代码现状（D3 的比较能力已落地，剩余是 A02 写形态） |
| `docs/programdb/rust-core-boundary-contract.md:180`（§5 `LS-4` 行） | 「阻塞在存储侧，51 张表打不开」 | 同文 §10.1 第 5 条 `:284-295` | `key_shape` 判定后 100 张表全部 `reader=ok`，34 张索引表对拍 PASS | 最新条款 §10.1（规格 §4 第 3 条点名项） |
| `native/ghidra-native/src/db/recovery.rs:53` | 「Java continues to own A/B orchestration」 | DA172（契约 §1.4 `:68`、§1.3 `:30-40`） | 产品发行物不含 Java 引擎，A/B 编排不可依赖 Java | DA172（该注释为 A05 阻塞证据，非产品能力） |
| `native/ghidra-native/src/db/ffi_table.rs:112-115` | 「field-key tables ... read-only here」 | 同文 `:889`/`:944` + `engine.rs:943`/`:953` | 已有 `gn_table_put_fieldkey` / `gn_table_delete_fieldkey` 导出 | 导出与 DA136（注释指 record codec，不指写 ABI） |

## 5 未取证 / 未覆盖

- A09：旧库策略、版本不匹配的具体错误码——未取证（§8 D4 标为未决项 1）。
- A05：WAL 恢复口径、与 Java `.grf` A/B 编排的逐字节对照——未取证。
- A04：事务同线程重入计数的 ABI 形态——未取证（无 `gn_trans*` 导出）。
- A12：无 oracle 的引擎自证用例集——未取证（仅登记「另立」）。
- A02：就地改写/chained 体写路径的对拍证据——未取证（DA136 §三记为不必需项）。
- 契约 §10.1 第 5 条记 4 张 `0x04` String 键表「能读未对拍」，属本域外读者明细，保留 `R?` 口径，不计入六缺口语义项。

## 6 本域计数

语义项 15 条：R=5 / R?=1 / J=7 / J+R=1 / —=1；发行阻塞 10 条。

## 7 缺口 → 语义项映射

六缺口表 1:1（可多对一）：
- 字段键表（非长键）写路径 → A01（主体，R）+ A02（未覆盖写形态，R?）
- 跨调用事务 → A04（J）
- 崩溃恢复 → A05（J+R）
- 记录号分配 C2-b → A06（J）
- 复合键比较 C5 → A08（R）
- 游标失效 C6 → A10（J）

§8 D1–D7 逐行：
- D1 记录号归壳 → A06
- D2 删除不回收 → A07
- D3 字段键表留 Java → A08（比较）+ A01/A02（写形态）
- D4 `schema_version` 只记账 → A09
- D5 游标失效归 Java `modCount` → A10
- D6 回滚可复用已发 key → A11（语义）+ A14（页级 undo 底层）
- D7 事件 trace 为判据 → A12（自证）+ A13（事件产生）
