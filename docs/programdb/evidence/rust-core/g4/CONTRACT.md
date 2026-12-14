# G4 崩溃恢复 A/B 编排（DA174）— 单元完成记录

日期：2026-12-14　裁决：DA174　状态：**已落地并转绿**

## 搬运了什么

- `native/ghidra-native/src/db/recovery.rs`：
  - 新增恢复编排：`Selection {None, AmbiguousEqualTimestamp, A, B}`、`SnapshotCandidate {path, valid_for_source, timestamp}`、`select_snapshot`（对应 `Ghidra/Framework/DB/src/main/java/db/RecoveryMgr.java:91-106`）、`probe_candidate`（`open_read` + `is_valid_for(dbHandle, fileName)` + `timestamp`，任何 IO/解析失败退化为「不存在」，镜像 Java 吞 `IOException`）、`ApplyReport`、`restore_from_pair(bm, dir, source_file_id, require_change_set, monitor)`；
  - `restore_from_pair` 先查取消与 `txn_depth()/at_checkpoint()`，再探测 `snapshotA.grf`/`snapshotB.grf`，按 Java 规则选择，选中者以 `open_read` 打开并走既有 `apply_to_bm` 发布路径（沿用两段式 VALID、ascending id、sticky corruption）；
  - 成功后保留选中者及其 change set、对落选 slot 的 `snapshotX.grf`/`changeX.grf` 做 best-effort 删除（`NotFound` 忽略，其余错误记入 `ApplyReport.cleanup_error`）；
  - 模块 doc 第 :53 行由「Java 继续拥有 A/B 编排」改为「Rust 拥有 A/B 编排，change set 的**内容**应用仍在 Java」。
- `native/ghidra-native/src/db/ffi_recovery.rs`：新增 `gn_recovery_restore`（见下），只锁被恢复的 Bm handle，局部 `RecoveryFile` 不进入全局 recovery handle 表；`out_slot` 写 0=A/1=B、`out_timestamp` 写选中者内嵌时间戳。
- `native/ghidra-native/include/ghidra_native_db.h`：在 `gn_recovery_apply` 之后追加声明与 doc comment（out 参数、错误码、落选者 best-effort 删除、选中者保留、apply 失败 poison+dispose）。
- 新增 `native/ghidra-native/tests/recovery_restore_ffi.rs`（516 行，10 个用例），全部用既有 `RecoveryFile` 写路径（create + put buffers/pages + close）造快照，不手搓字节。

## 钉住的不变量

- **选择规则与 Java 一致**：候选无效（打不开/解析失败/`is_valid_for` 为假）等同不存在；两候选内嵌时间戳相等 → `AmbiguousEqualTimestamp`（**不应用任何快照**：两对 `snapshotX.grf`/`changeX.grf` 都 best-effort 删除，`out_slot = 2`，调用仍返回 `GN_OK`），不发明 tie-breaker；仅 B 严格更新才选 B，否则选 A（`RecoveryMgr.java:91-106`、`RecoveryMgr.getRecoveryFile:274-284`：等时间戳时 Java 删两份 `File` 后仍选 B 应用，但其两份文件已被删除，外部观察等价于「不恢复且两份都消失」）。
- **`require_change_set` 门禁**：非 0 时选中 slot 的 `changeX.grf` 必须存在，缺失即 `GN_E_IO`（«不要恢复»，设计 §1.2 末条）；change set 的**内容应用仍在 Java**，本单元不读不写 change 内容。
- **发布语义未改**：页面仍经 `Bm::apply_recovery` 的「全部校验 → 按 id 升序发布」，失败 sticky `corrupted_state`；epoch 仅在成功时 chained。
- **失败处理沿用 `gn_recovery_apply`**：apply 失败 → 错误码 `map_bm` + `last_error`，已 poisoned 的 bm 按既有语义 dispose；选择/门禁类错误不 dispose（重试脚注：这是 Java 侧可以重试的错误，非页损坏）。
- **无 WAL、无格式变化**：`.grf`/`.gbf` 磁盘布局零改动；ABI append-only（无既有签名/结构改动，`GN_ABI_VERSION` 不变）；无新错误码（复用 `GN_E_IO=-1`、`GN_E_ILLEGAL_STATE=-7`、`GN_E_CANCELLED=-6`、`GN_E_ILLEGAL_ARG=-4`、`GN_E_BAD_HANDLE=-100`）；未翻任何 feature-flag 默认；未改 Java 源码。

## 取证

- 先红后绿：`native/ghidra-native/tests/recovery_restore_ffi.rs`。
  - 红灯：首次运行 `error[E0432]: unresolved import ghidra_native::db::ffi_recovery::gn_recovery_restore`，exit 101（`logs/red-recovery-restore-ffi.txt`）。
- 绿：`cargo fmt` 无差异；`cargo test --offline --test recovery_restore_ffi` → `10 passed; 0 failed`（`logs/green-recovery-restore-ffi.txt`）。
- 全量：`cargo test --offline` 全绿 —— lib `609 passed; 0 failed`，集成 1/38/2/1/1/11/10/10/1/9/1/9 全 ok（含 `recovery_restore_ffi` 10 条；`logs/green-full.txt`、`logs/green-lib.txt`）。
- 头文件：`docs/programdb/tools/check-header-exports.ps1` → `declarations=266 exports=266`、`RESULT PASS`（`logs/green-header-exports.txt`）。
- 无 JVM 证据：全部用例只经 Rust FFI 与内存/临时目录 `Bm`，不做 JVM 装载（10 条用例均不引用 Java 类；新增导出不新增 JNI 依赖）。
- O 判据映射（`rust-core-boundary-contract.md:16-22`，G4 出口 O4/O5 见 `t1-foundation-spec.md:70`）：
  - **O4**（版本/undo 可见效果）：B 更新时恢复出 B 的页/行、A 更新时恢复出 A、单候选与双无效的边界均有断言；成功恢复走 `apply_to_bm` 的 epoch/chained 与 checkpoint 语义，失败时 `is_corrupted` 可观察。
  - **O5**（惰性 I/O 时机）：探测只 `open_read` 读头并逐页 `put_buffer` 读候选；`require_change_set` 在 `open_read` 之前判存在性；取消在任何页发布前返回 `GN_E_CANCELLED`（`cancelled_monitor_is_reported_before_any_page_is_published`）。
  - **O1**（文件字节）：本单元不改 `.grf`/`.gbf` 布局，快照由既有写路径产出，故不新增字节面；对拍见「未覆盖」。
  - **O2/O3**：恢复面不改变行返回顺序与 API 错误类型；选择类错误用既有错误码，未新增异常类别。
- **与任务清单的偏差（按设计为准）**：任务写「A kept on disk, B kept」，但权威设计/Java `RecoveryMgr.java:91-106` 是「保留选中者，best-effort 删除落选者」。实现与用例（`newer_b_is_selected_and_a_is_dropped`、`newer_a_is_selected_and_b_is_dropped`）按设计执行：选中者及其 change set 保留，落选 slot 的 snapshot/change 删除。

## 第二轮复核修复（2026-12-14）

- **等时间戳改为 Java 对齐**：原实现把 `Selection::AmbiguousEqualTimestamp` 映射为 `GN_E_ILLEGAL_STATE` 并保留两份文件，历史旧库（2ms 去重前的等时间戳快照）永远打不开；Java `RecoveryMgr.getRecoveryFile:274-284` + `RecoveryMgr.java:99-106` 是「两份都删、不应用」。现 `restore_from_pair` 在该分支下对 `snapshotA.grf`/`changeA.grf`/`snapshotB.grf`/`changeB.grf` 逐个 best-effort 删除，返回 `Ok(ApplyReport { pages_applied: 0, selected: 2, timestamp, cleanup_error })`；`ApplyReport.selected` 语义扩展为「0 = A，1 = B，2 = 未应用快照（等时间戳，两对已删，manager 未动）」。
- 同步改写：`ffi_recovery.rs` 的 `gn_recovery_restore` doc（错误列表去掉「等时间戳」，说明 out_slot=2 语义）、`include/ghidra_native_db.h` 的 `gn_recovery_restore` 注释块（同上，含 Java 行号）、`tests/recovery_restore_ffi.rs` 用例改名并补 `changeA.grf`/`changeB.grf` 与四个文件全被删除的断言（rc=GN_OK、slot==2、timestamp==A 的时间戳、allocated==0、!is_corrupted）。
- 复核后测试状态：`cargo test --offline --test recovery_restore_ffi` → `10 passed; 0 failed`；全量 `cargo test --offline` 全 target 绿（lib 623）；`cargo fmt -- --check` exit 0；`check-header-exports.ps1` → `declarations=272 exports=272`、`RESULT PASS`。

## 未覆盖 / 已知偏差

- **未做与 Java 的逐字节 oracle 对拍**（设计 §155 第 7 条）：对拍需要 Java 侧产 `.grf` 并跑 Java `RecoveryMgr`，与本单元「测试不得装载 JVM」约束冲突，留待有 JVM 的集成阶段；本单元以「Rust 内部一致性 + 选择规则逐条用例」替代。
- **change set 的实际应用**仍由 Java 完成，本单元只做「存在性门禁」；未造 change set 内容应用用例。
- **时间戳相等**只用人工构造的等时间戳 `.grf` 覆盖；真实旧库（2ms sleep 去重前的历史文件）未取样本。
  - 复核后行为已改为 Java 对齐：两对文件 best-effort 删除、不应用快照、`out_slot = 2`、返回 `GN_OK`；用例 `equal_timestamps_recover_nothing_and_remove_both_pairs`。
- 恢复失败的注入覆盖面：`apply_failure_poisons_and_disposes_the_manager` 只覆盖「页面数据错配导致 `apply_to_bm` 失败」一种 poison 路径，未覆盖磁盘中途读失败。
- 清理失败的 `cleanup_error` 需在 Windows 上文件被占用才可稳定触发，未造专门用例（代码路径已在 `restore_from_pair` 中，失败不改变恢复成功码）。
