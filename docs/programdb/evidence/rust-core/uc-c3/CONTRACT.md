# UC-C3 checkpoint / undo — 单元完成记录

日期：2026-12-08　裁决：DA84　状态：DoD 已关闭（功能/语义/一致性）

## 搬运了什么

- 物理版本链：`native/ghidra-native/src/db/bmgr.rs` 的 `at_checkpoint`(:2305)、`checkpoint`(:2313)、`undo(redoable)`(:2444)、`redo`(:2549)、`clear_checkpoints`(:2639)、`undo_count`/`redo_count`(:2342/:2347)；含 `maxUndos` 截断与 `saveAs` 重基线。
- FFI：`gn_bmgr_*`（B1 验收列出）；Java `BufferMgr` 门面在开关打开时转发到 native。
- Java 公开 API、错误串、`DBHandle.doEndTransaction` 的 commit=false → `undo(false)` 路径不变。

## 钉住的不变量（契约 §5 `UC-C3` 行）

- **提交边界**：checkpoint 链 / undo 链的节点分配与 Java 一致。
- **undo 可见效果**：单事务回滚、嵌套事务（外层未结束时的中间态）与 Java 逐字一致。
- **锁计数交互**：`lockCount > 0` 时 checkpoint/undo/redo 拒绝（上游 `BufferMgr` 语义照抄）。
- **逐字节 golden 含中间态**：`docs/programdb/evidence/l1-b1/state-compare.json` / `state-compare.txt`。

## 取证

- B1（DA53，`docs/programdb/L1-B1-ACCEPTANCE.md`）：`cargo test --lib` 124/0；DB 双模式多类全绿；红绿自证 `docs/programdb/evidence/l1-b1/final-fix/`（final-fix-1/2/3 的 red → green）。
- B2（DA54）：checkpoint 压平后的恢复对拍；G5 10/10。
- B3（DA56）：版本链重建 8/8 exact 86。
- G4（`docs/programdb/G4-STATUS.md`）：native ON/OFF 两侧 1639/9 相同，`NEW_FAILURES=0`。

## 未覆盖

- §7 第 4 项性能护栏（ON/OFF ≤ 基线 +0.02）**未为本单元单独测量**；G6 口径见 DA65，生产开关默认关闭。
- Program 级 undo 编排（`ProgramDBChangeSet` / `DomainObjectTransactionManager` 回调）属第 2 步，不在本单元。
- 远程 Ghidra Server 场景未验。
