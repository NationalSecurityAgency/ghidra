# G5（A09）schema 版本策略 — 契约

日期：2026-12-14　裁决：DA174　状态：**已完成（DA175 收口：引擎只暴露存储版本值 + 只读入口 `gn_table_schema_version`；全量绿）**

> **修订（2026-12-14，DA175 收口）**：按 DA175 `Q3`，版本比对已移出内核——`bind_master` 只把 master 第 1 列解码成 `stored_schema_version`（不再与 `gn_table_open` 入参比较、不返回 `GN_E_SCHEMA_VERSION`），并新增只读导出 `gn_table_schema_version`（未绑定 → `GN_E_ILLEGAL_STATE`）；`GN_E_SCHEMA_VERSION`（`-11`）保留定义并登记在契约 §3.2，由 adapter/壳侧比对后报告。`tests/schema_version_ffi.rs` 改为断言「不同版本仍绑定成功 + 报告存储值 + 记录不被改写」。本次收口证据见 `docs/programdb/evidence/rust-core/da175/`。

## 1. 搬运了什么（Java 语义 → 内核）

- Java 把表的 schema 版本存进 master 记录第 1 列（`db/TableRecord.java:29` 的 `VERSION_COLUMN=1`，`:75` 写入、`:172-178` `parseSchema` 读回），并在 **adapter 构造时 fail-fast**：`data/CompositeDBAdapterV1.java:58-68`（`version != VERSION` → `throw new VersionException(version < VERSION)`），错误文本样例 `oldfunction/OldFunctionDBAdapterV0.java:59-65`「Expected version 0 for table X but got N」。
- 本片（DA174 初版把比对搬进内核；DA175 收口后内核只暴露值、判定留在 adapter/壳侧）：
  - `native/ghidra-native/src/lib.rs`：新增**单一来源**常量 `GN_E_SCHEMA_VERSION = -11`（原错误码段 `-11` 空闲；`-12`/`-13` 已被 `GN_MEM_*` 占用，DA91 A 方案禁止私有邻接值）。DA175 后该常量保留给 adapter/壳侧使用，内核不再返回。
  - `native/ghidra-native/src/db/btree/engine.rs`：抽出 `sized_end`（be32 长度列），新增 `decode_schema_version`（第 1 列，`db/TableRecord.java:29`）；`bind_master` 在读到 master 行体后把列 1 解码进 `engine.stored_schema_version`，**不与入参比较、不写盘、不改记录**（DA175）；新增只读口 `schema_version(table)` 返回该存储值，未绑定 → `GN_E_ILLEGAL_STATE`。`gn_table_open` 的 `schema_version` 入参仍是 Engine 字段，但只作诊断/记录，不参与判定。
  - `native/ghidra-native/src/db/ffi_table.rs`：新增导出 `gn_table_schema_version(table, out_version)`（只读；NULL out → `GN_E_ILLEGAL_ARG`）。
  - `native/ghidra-native/include/ghidra_native_db.h`：`GN_E_SCHEMA_VERSION (-11)` 宏与注释改为 DA175 口径（内核不比、壳侧可报）；`gn_table_open`/`gn_table_bind_master` 文档补 DA175 语义；文件尾 append-only 新增 `gn_table_schema_version` 声明。
  - `native/ghidra-native/tests/schema_version_ffi.rs`：用例改名 `bind_reports_the_stored_schema_version_without_judging`，断言版本不同仍绑定成功、出口报告存储值 2、记录不变、未绑定 → `GN_E_ILLEGAL_STATE`。
  - `docs/programdb/design/l1-table-dbrecord-design.md` §7.5：补 `GN_E_SCHEMA_VERSION → VersionException` 映射行。
- 时机与 Java 对齐：Java 在 adapter 构造时校验；本片只在**绑定**时读取一次存储值，get/put 不校验。Java 现有调用点（`db/NativeTableStorage.java:606-623` 传 `schema.getVersion()`）无需改动——比对与 `VersionException` 映射在壳侧完成。

## 2. 不变量

1. `.gbf` 布局不变：只读 master 第 1 列，不新增字节、不新增文件、不改写记录（未绑定 `key_state` 仍报 `(INT64_MIN, 0)`）。
2. ABI 只追加：新增一个错误码宏与导出 `gn_table_schema_version`（声明 append 在头文件尾），无既有签名/结构体变化；`check-header-exports.ps1` → `declarations=273 exports=273` PASS。
3. 无 JVM：全部断言走 Rust 测试与 `dbdump --list`（Rust 二进制读 Java 库）。
4. 旧库升级路径不被内核"顺手做掉"：native 只暴露存储的版本值，`OpenMode.UPGRADE` 的临时表复制重建（`CompositeDBAdapter.java:144-177`）与只读回退（`:109-130`）仍由 Java 执行；内核不静默按传入版本解释行体（`docs/programdb/design/uc-c2-record-keys.md:62`）。

## 3. 取证

- 红（DA174 初版）：`logs/red-schema-version-test.txt` — 临时关掉比对（`if false && stored != expected`）后 `bind_rejects_a_mismatched_schema_version` FAILED（`tests\schema_version_ffi.rs:119`）；已还原。该用例已按 DA175 被 `bind_reports_the_stored_schema_version_without_judging` 取代，红日志保留为历史。
- 绿（DA174 初版）：`logs/cargo-test-20261214.txt` — lib `606 passed; 0 failed`，`schema_version_ffi` `1 passed`，其余集成 1/38/2/1/11/10/9/1/9/1 全 ok。
- 绿（DA175 收口）：`docs/programdb/evidence/rust-core/da175/schema-version-ffi.txt`（`1 passed`）、`da175/full-test.txt`（全量，lib `623 passed; 0 failed`，所有 target ok）、`da175/header-check.txt`（`declarations=273 exports=273` PASS）、`da175/fmt.txt`（exit 0）。
- 布局/无 JVM：`logs/dbdump-list-java-gbf.txt` — `dbdump.exe <java .gbf> --list` exit 0，`100 tables`，每行带 `ver=`（正是从 master 第 1 列解出的版本，`native_reader.rs:249`）、`reader=ok`。
- 头文件一致：`logs/check-header-exports.txt` → PASS。

## 4. O 判据映射（`t1-foundation-spec.md` §6）

- O1（布局不变）：满足——只读不写，`dbdump` 仍 100/100 `reader=ok`。
- O4（证据落盘）：本节 + `logs/` 四条。
- O5（无 JVM）：`dbdump` 为 Rust 二进制读 Java 产物。
- O6（壳侧一致性）：本片交付只读版本出口；adapter 侧的比对、`VersionException` 映射与 `OpenMode` 分流属于壳接线，已在 §1/§2.4 写明边界，未在本片翻开关。

## 5. 未覆盖 / 留给后续

- 壳侧接线（`NativeTableStorage`/adapter 构造处比较 `gn_table_schema_version` 与期望版本 → `GN_E_SCHEMA_VERSION`/`VersionException(isUpgradable)`）未在本 checkout 落地——本 checkout 无统一 db handle，按 G2 同款边界处理。
- 三向覆盖（小于/等于/大于当前版本）中的"大于"与"小于"由同一比对覆盖；旧库真实升级（UPGRADE 模式重建表）未在本片跑 Java 端到端，属 G4/G6 之外的壳任务。
- 错误码"8 份复制常量"的收敛（DA89/DA91 的 `db/error.rs`）未在本片做；本片只保证新码单一来源（`lib.rs`）且头文件同步。
