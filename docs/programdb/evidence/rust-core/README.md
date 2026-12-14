# Rust 存储内核地基 G1–G7 单元索引

日期：2026-12-14　规格：`docs/programdb/design/t1-foundation-spec.md`（DA173 采纳）
裁决：DA173（采纳与边界）、DA174（Q1/Q2/Q3 + G3 判据形态）

本目录是规格 §4「出口判据」的落盘位置：每个单元一份 `CONTRACT.md`（搬运了什么 / 钉住的不变量 /
取证 / O 判据映射 / 未覆盖），外加 `logs/` 下的原始输出。全量复核输出见
[`t1-final-verification.txt`](t1-final-verification.txt)。

## 单元总览

| 单元 | 阻塞项 | 状态 | O 判据 | 关键证据 |
|---|---|---|---|---|
| [G1 记录键分配器](g1/CONTRACT.md) | A06、A07 | 已落地（FFI 层功能/语义钉住） | O1/O2 | `tests/raw_key_ffi.rs` 10 例；`logs/` |
| [G2 引擎自持事务与游标代际](g2/CONTRACT.md) | A04、A10 | 已完成（含 R7 会话级失效、R8 无 JVM 重开） | O4/O5 | `tests/txn_ffi.rs` 9 例；`logs/` |
| [G3 回滚键复用语义](g3/CONTRACT.md) | A11 | 已落地并转绿 | O1/O4/O6 | `tests/key_reuse_ffi.rs`；`logs/` |
| [G4 崩溃恢复口径](g4/CONTRACT.md) | A05 | 已落地并转绿 | O4/O5 | `tests/recovery_restore_ffi.rs` 10 例；`logs/` |
| [G5 schema 版本策略](g5/CONTRACT.md) | A09 | 已完成（`GN_E_SCHEMA_VERSION`） | O1/O3 | `tests/schema_version_ffi.rs`；`logs/` |
| [G6 事件产生与引擎自证](g6/CONTRACT.md) | A13、A12 | 已落地并转绿 | O6 | `tests/events_ffi.rs` 8 例 + `db/events.rs` 6 单测；`logs/` |
| [G7 字段键写形态](g7/CONTRACT.md) | A02 | 已落地；O1 双向对拍 PASS | O1/O2 | `tests/raw_key_ffi.rs` 字段键用例 + Java↔Rust 对拍；`logs/` |

## 最终复核（一次跑齐）

`t1-final-verification.txt` 记录：

- `cargo test --offline`：lib **615 passed**，全部集成 target（abi_declarations 1、code_row_codec 38、
  dbdump_verify 2、events_ffi 8、key_reuse_ffi 1、mem_rows_no_jvm 1、oracle_verify 11、raw_key_ffi 10、
  recovery_restore_ffi 10、schema_version_ffi 1、table_persistent_engine 9、table_persistent_smoke 1、
  txn_ffi 9）**0 failed**。
- `cargo fmt -- --check`：干净。
- `docs/programdb/tools/check-header-exports.ps1`：`declarations=272 exports=272`、`RESULT PASS`。
- `docs/programdb/tools/verify-nojvm-read.ps1`（Java baseline `db.1.gbf`、`Comment History#0`）：
  `VERIFY … PASS count=4399`、`RESULT: PASS`、exit 0。
- `dbdump --list` 读 Java DB：100 张表、逐行 `reader=ok`（无 JVM）。

## 共同边界（七个单元一致）

- **`.gbf` 字节布局不变**：G1–G6 不新增页格式；G7 复用既有 chained 格式。Java 基线库的
  `dbdump --verify` 与 Java 侧 `TableRawDigest` 双向对拍均 PASS。
- **ABI append-only**：`GN_ABI_VERSION` 不变，头文件 diff 只有新增行（0 删除）；既有结构/导出未动。
- **不翻开关默认**：未改任何 feature flag 默认值；`ghidra.db.nativeL2IndexRow.enabled=false`
  只在 oracle 取证命令里临时设置，用于强制 Java B-tree 作对拍基准。
- **无 JVM 证据**：每个单元都有只走 `gn_*` 导出的用例；共享的 `verify-nojvm-read.ps1` 与
  `dbdump --list/--verify` 证明读侧不依赖 JVM。
- **不以 Java 实现充当产品能力**（DA172）：Java 只作 oracle 与派发/域对象层，产品能力在 Rust 侧。

## 先红后绿（规格 §4 第 1 条）

红证据逐单元落在 `logs/`：G1 `red-key-allocation.txt`（关掉高水位抬升）、G2 `red-txn-undo.txt`
（关掉 undo/redo 后的表失效）、G3 `red-key-reuse.txt`（关掉 `max_key_dirty`）、G4
`red-recovery-restore-ffi.txt`（实现前跑测试）、G5 `red-schema-version-test.txt`（关掉版本比对）、
G6 `red-events-ffi.txt`（实现前跑测试）、G7 `red-fieldkey-chain-record.txt`（把 chain id 读回
`offset` 而非 `offset + key_len`）。G1/G2/G3/G7 的红灯是**行为级探针**：临时回退该单元修好的那
一处，测试按预期 FAILED，随后还原并复核转绿（探针行已从源码中清除，`git diff` 无残留）。

## 已知未覆盖（各单元 CONTRACT「未覆盖」详述）

- 壳侧（Java adapter / thin shell）白名单收窄与调用方改造不在本规格内（G1 注明）。
- 域对象层事件派发与 `DBChangeEvent` 批合并仍属 Java；Rust 只给「队列 + 拉取」（G6 注明）。
- G7 的 chained body 无法进入 Java 对拍：Java `Table` 无法表达「带体的字段键表」（G7 注明）。
- 旧库升级策略仍由 Java 侧 `OpenMode` 决定，Rust 只钉「版本不符即显式失败」（G5 注明）。
