# G5（A09）schema 版本策略 — 契约

日期：2026-12-14　裁决：DA174　状态：**已完成**（`GN_E_SCHEMA_VERSION` + 绑定时比对 + 红→绿 + 全量绿；旧库升级仍由 Java 侧 `OpenMode` 决定，本片只钉"不符即显式失败"）

> **待改（2026-12-14，DA175）**：本片把比对搬进内核 `bind_master` 并返回 `GN_E_SCHEMA_VERSION`，与 DA175 `Q3` 修订（引擎只暴露存储的版本值，判定与升级留在 adapter/壳侧）不一致；按后续片单把比对移回 adapter/壳侧并补只读版本入口。`GN_E_SCHEMA_VERSION`（`-11`）已登记契约 §3.2。

## 1. 搬运了什么（Java 语义 → 内核）

- Java 把表的 schema 版本存进 master 记录第 1 列（`db/TableRecord.java:29` 的 `VERSION_COLUMN=1`，`:75` 写入、`:172-178` `parseSchema` 读回），并在 **adapter 构造时 fail-fast**：`data/CompositeDBAdapterV1.java:58-68`（`version != VERSION` → `throw new VersionException(version < VERSION)`），错误文本样例 `oldfunction/OldFunctionDBAdapterV0.java:59-65`「Expected version 0 for table X but got N」。
- 本片把"比对"搬进内核，把"怎么办"留在壳：
  - `native/ghidra-native/src/lib.rs`：新增**单一来源**常量 `GN_E_SCHEMA_VERSION = -11`（原错误码段 `-11` 空闲；`-12`/`-13` 已被 `GN_MEM_*` 占用，DA91 A 方案禁止私有邻接值）。
  - `native/ghidra-native/src/db/btree/engine.rs`：抽出 `sized_end`（be32 长度列），新增 `decode_schema_version`（第 1 列，`db/TableRecord.java:29`）；`bind_master` 在读到 master 行体后先比对 `engine.schema_version`（即 `gn_table_open` 的入参）与记录列 1：不等则 `set_err("schema version mismatch for table N: expected X, found Y")` 并返回 `GN_E_SCHEMA_VERSION`，**不写盘、不改记录**。
  - `native/ghidra-native/include/ghidra_native_db.h`：新增 `GN_E_SCHEMA_VERSION (-11)` 宏与注释；`gn_table_open`/`gn_table_bind_master` 文档补比对语义。
  - `docs/programdb/design/l1-table-dbrecord-design.md` §7.5：补 `GN_E_SCHEMA_VERSION → VersionException` 映射行。
- 时机与 Java 对齐：只在**打开/绑定**时校验一次（`bind_master`），不在每次 get/put；因此 `schema_version` 参数从"死参数"（`db/table.rs:474-511` 原为 `_schema_version` 丢弃）变成有约束的输入。Java 现有调用点（`db/NativeTableStorage.java:606-623` 传 `schema.getVersion()`）恰好等于记录值，故对 Java 调用方行为不变，不是破坏性变更。

## 2. 不变量

1. `.gbf` 布局不变：只读 master 第 1 列，不新增字节、不新增文件、不改写记录（失败路径 `key_state` 仍报未绑定 `(INT64_MIN, 0)`）。
2. ABI 只追加：新增一个错误码宏与常量，无导出签名/结构体变化；`check-header-exports.ps1` → `declarations=265 exports=265` PASS。
3. 无 JVM：全部断言走 Rust 测试与 `dbdump --list`（Rust 二进制读 Java 库）。
4. 旧库升级路径不被内核"顺手做掉"：native 只报"版本不符"事实，`OpenMode.UPGRADE` 的临时表复制重建（`CompositeDBAdapter.java:144-177`）与只读回退（`:109-130`）仍由 Java 执行；内核不静默按传入版本解释行体（`docs/programdb/design/uc-c2-record-keys.md:62`）。

## 3. 取证

- 红：`logs/red-schema-version-test.txt` — 临时关掉比对（`if false && stored != expected`）后 `bind_rejects_a_mismatched_schema_version` FAILED（`tests\schema_version_ffi.rs:119`）；已还原。
- 绿：`logs/cargo-test-20261214.txt` — lib `606 passed; 0 failed`，`schema_version_ffi` `1 passed`，其余集成 1/38/2/1/11/10/9/1/9/1 全 ok。
- 布局/无 JVM：`logs/dbdump-list-java-gbf.txt` — `dbdump.exe <java .gbf> --list` exit 0，`100 tables`，每行带 `ver=`（正是从 master 第 1 列解出的版本，`native_reader.rs:249`）、`reader=ok`。
- 头文件一致：`logs/check-header-exports.txt` → PASS。

## 4. O 判据映射（`t1-foundation-spec.md` §6）

- O1（布局不变）：满足——只读不写，`dbdump` 仍 100/100 `reader=ok`。
- O4（证据落盘）：本节 + `logs/` 四条。
- O5（无 JVM）：`dbdump` 为 Rust 二进制读 Java 产物。
- O6（壳侧一致性）：本片只交付"显式失败"；Java `VersionException` 映射与 `OpenMode` 分流属于壳接线，已在 §1/§2.4 写明边界，未在本片翻开关。

## 5. 未覆盖 / 留给后续

- 壳侧接线（`NativeTableStorage`/adapter 构造处捕获 `GN_E_SCHEMA_VERSION` → `VersionException(isUpgradable)`）未在本 checkout 落地——本 checkout 无统一 db handle，按 G2 同款边界处理。
- 三向覆盖（小于/等于/大于当前版本）中的"大于"与"小于"由同一比对覆盖；旧库真实升级（UPGRADE 模式重建表）未在本片跑 Java 端到端，属 G4/G6 之外的壳任务。
- 错误码"8 份复制常量"的收敛（DA89/DA91 的 `db/error.rs`）未在本片做；本片只保证新码单一来源（`lib.rs`）且头文件同步。
