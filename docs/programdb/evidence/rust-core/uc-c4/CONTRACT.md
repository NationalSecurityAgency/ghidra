# UC-C4 恢复 / 崩溃一致性 — 单元完成记录

日期：2026-12-08　裁决：DA84　状态：DoD 已关闭（功能/语义/一致性）

## 搬运了什么

- `native/ghidra-native/src/db/ffi_recovery.rs`：`gn_recovery_*` 共 **25** 个导出（`create_write`:210、`invalidate`:244、`open_write`:270、`open_read`:296、`is_valid_for`:317 … `apply`:814）；覆盖 RecoveryFile 磁盘格式、map/free 链、参数、durability、损坏检查。
- 原生 `Bm` 恢复应用：`gn_recovery_apply`(:814)。
- Java `RecoveryMgr` 的 A/B 轮换、时间戳选择、生命周期、`DBChangeSet` 回调**留在门面**（方案 A，DA51/DA54）；`BufferMgr` native managed 恢复接线、失败隔离、save/source-switch cleanup 已落地。

## 钉住的不变量（契约 §5 `UC-C4` 行）

- **恢复产出**：杀进程后两引擎导出状态逐字节相同。
- **粘性 corruption 的触发与解除**：`invalidate` / `is_valid_for` 逐字语义。
- **错误路径**：损坏快照以既有 `bad buffer map` 文案拒绝（唯一允许的「更早拒绝」差异，有 fixture 记录）。

## 取证

- B2（DA54，`docs/programdb/L1-B2-ACCEPTANCE.md`）：`cargo test --lib` 192/0；G5 杀进程矩阵 **10/10 attempt 1**；语义对拍 8/8、decompiled 86 exact、KNOWN-ND=0；红绿 `docs/programdb/evidence/l1-b2/green/red-mutation` 与 `green-mutation`；25 个导出见 `docs/programdb/evidence/l1-b2/green/dll-exports.txt`。
- DA57：第 1 步 B1/B2/B3 全部完工；`docs/programdb/G4-STATUS.md`：native ON/OFF 两侧 `NEW_FAILURES=0`。

## 未覆盖

- §7 第 4 项性能护栏**未为本单元单独测量**（G6 口径见 DA65，开关默认关闭）。
- Java `RecoveryMgr` 编排仍在壳里，未迁 Rust；「Rust 进程为主」时须重做编排（T2 债）。
- 远程 Ghidra Server 场景未验。
