# G4 片设计：崩溃恢复口径收口（A05 / `.grf` A/B 快照）

> **设计草案，未落地**。只读勘察；本轮未改任何源码、测试或其它文件，只写本文。

> **片编号**：G4（阻塞项 A05）　**状态**：设计草案，未实现（2026-12-14）。
> **依据**：`docs/programdb/design/t1-foundation-spec.md:60`（G4 行）、`:70`（出口 O4/O5）、`:71`（`.gbf` 布局不变 + ABI append-only）、`:72`（无 JVM 证据 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`）、`:74`（不翻开关默认）、`:75`（证据落 `docs/programdb/evidence/rust-core/g4/CONTRACT.md`）、`:89` 与 `:94`（DA174 裁定）、`docs/programdb/rust-core-boundary-contract.md:21-22`（O4/O5 定义）、`:28`（先红后绿）。
> **引用格式**：仓库根相对 `文件:行号`；未读到的符号一律标注「未找到，需实现阶段确认」，不编造行号。

**owner 裁决（DA174，`t1-foundation-spec.md:94`）**：以 `.grf` 快照为准；A/B 选取与逐页应用编排下沉 Rust；**不引入 WAL**（改格式会违反硬约束 4 并使 C4 证据失效）。本文严格遵守该裁决，只做口径收口，不改 `.gbf`/`.grf` 磁盘格式。

**本文不做的事**：不实现任何导出、不改 Java `BufferMgr`/`DBHandle` 代码、不改任何既有导出签名或结构、不写 `changeA/B.grf`（DBChangeSet 仍由 Java 拥有，`docs/programdb/design/l1-design.md:72`）、不新增 WAL 或版本字段、不定义 G3 的回滚键复用顺序、不产生 G6 事件、不翻转任何开关默认值。G4 的上层测试历史含义（`docs/programdb/design/l0-step5-mvp-acceptance-plan.md:30`）与本文的地基单元 G4 不是同一件事，勿混用。

---

## 1. Java 语义摘要（逐条带 file:line）

### 1.1 快照文件与位置

- A/B 快照固定名为 `snapshotA.grf` / `snapshotB.grf`，配套变更集为 `changeA.grf` / `changeB.grf`：`Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryMgr.java:33-34`。
- 四个文件与被恢复的 `LocalBufferFile` 位于同一父目录：`RecoveryMgr.java:307-316`。
- `.grf` 本身就是一个 GBF V1 块文件：块 0 为头，物理块 `i+1` 存逻辑 buffer `i`，块前缀 `flags:u8 + id:i32`，payload 为 `blockSize-5`：`docs/programdb/design/l1-b2-design.md:55`。这与 Rust 侧 `native/ghidra-native/src/db/recovery.rs:1` 的模块说明一致。

### 1.2 A/B 选取规则（`RecoveryMgr.java:249-305`）

- 逐个尝试 A、B：文件存在才打开；`isValid()` 为真才纳入候选，并取 `rf.getTimestamp()` 作为比较时间；任何 `IOException` 被吞掉，等价于「该文件不可用」：`RecoveryMgr.java:253-267`。
- `isValid()` 的语义 = 解析成功 + `~RF.OrigBufCnt`（valid 标志）为 VALID + 源 file id 匹配：`JavaRecoveryFile.java:146-159`、`:289-319`；解析校验 magic `0x38DE7654`（`JavaRecoveryFile.java:34`、`:292-294`）、时间戳（`JavaRecoveryFile.java:296-303`，缺参数时回落到 `file.lastModified()`）、源 id、index count、buffer map、free list（`:305-313`，缺参数 → `IOException("Corrupt recovery file")`，`:315-317`）。**注意**：选取比较用的是内嵌 `~RF.TimestampHi/Low`，不是文件系统 `lastModified()`；后者只用于 `lastSnapshotTime`（`RecoveryMgr.java:77`）和写快照时的去重（`RecoveryMgr.java:340-349`）。
- 两候选都在时：时间戳相等 → 记 warn `Recover files have same timestamp` 并**两个都弃用**（返回 null）：`RecoveryMgr.java:274-284`；B 的时间戳更大 → 选 B：`RecoveryMgr.java:285-287`；否则选 A：`RecoveryMgr.java:289-290`。落选者总是被关闭：`RecoveryMgr.java:292-300`。只有 A 有效则选 A（`:302`），只有 B 有效则选 B（`:304`）。
- 「是否需要 changeSet」由快照参数 `CHANGE_SET_REQUIRED_PARM` 决定；若需要但对应 `changeA/B.grf` 不存在，则**不执行恢复**：`RecoveryMgr.java:79-89`。

### 1.3 崩溃判定与恢复入口

- Java 没有独立的「崩溃标记」：是否在打开时尝试恢复由 `DBHandle(bufferFile, recover, monitor)` 的 `recover` 参数触发 `bufferMgr.recover(monitor)`：`Ghidra/Framework/DB/src/main/java/db/DBHandle.java:124-129`。是否存在可用快照由磁盘探测决定（见 1.5）。
- `BufferMgr.recover(monitor)` 的准入闸门：`LocalBufferFile`、当前无 `recoveryMgr`、`!corruptedState`、`!nativeMgr.isChanged(handle)`、`lockCount == 0`：`Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:1951-1973`；Java 分支对应 `JavaBufferMgr.java:1664-1679`。
- 恢复构造完成后，`recovered=true`；随后**删除落选的一对**（snapshot + change，best-effort），保留选中的快照：`RecoveryMgr.java:74-106`。

### 1.4 逐页应用顺序

- Java 实现（`JavaBufferMgr.java:1690-1775`）：`startCheckpoint()` → 按 recovery 的 index count 扩展并补齐 buffer table → 恢复 free list → **按 `bufferIndexes` 升序**逐页：`checkCancelled` → `indexProvider.allocateIndex(index)` → `createNewBufferNode` → `DataBuffer` 填 id/dirty/!empty → `recoveryFile.getBuffer(buf, index)` → 节点标 dirty/modified/!empty、`snapshotTaken[recoveryIndex]=true` → `returnToCache` → 最后 `checkpoint()`（`:1739-1768`）；失败则 `corruptedState=true`（`:1770-1775`）。
- native 路径的编排入口是 `BufferMgr.recover(RecoveryFile,int,monitor)` → `recoveryFile.apply(handle, monitor)`（`BufferMgr.java:1983-1991`）；`RecoveryFile.apply` 在 native 后端上委派 `NativeRecoveryBackend.apply`（`Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryFile.java:139-145`）。
- Rust 已实现的语义与之一致：`RecoveryFile::apply_to_bm` 校验 open/valid/取消/buffer size，按 source id 升序读页，再交 `Bm::apply_recovery`（`native/ghidra-native/src/db/recovery.rs:334-386`）；`Bm::apply_recovery` 先完成全部校验和预留、再按 id 升序发布，任一失败置 `corrupted_state`，成功则 `bump_chained_epoch()`（`native/ghidra-native/src/db/bmgr.rs:2956-3014`、`:3014-3055`）。

### 1.5 恢复后状态

- **失败**：`BufferMgr.java:1992-2031` 置 `corruptedState=true`、`nativeHandle=0`，detach 所有 outstanding views、`nextGeneration()`、dispose 失败的 native handle，并把异常抛给调用方。Rust FFI 对应 `ffi_recovery.rs:838-856`：apply 失败时先 poison Bm，再 dispose 该 Bm handle（锁序 recovery→bm，禁止反向，见 `ffi_recovery.rs:4-6`、`:808-812`）。
- **成功**：`lastSnapshotTime = getFile().lastModified()`（`RecoveryMgr.java:77`），选中的快照**保留**于磁盘，落选者被 best-effort 删除（`:99-106`）。`Bm::apply_recovery` 成功后推进 chained epoch（`bmgr.rs:2973-2976`），故恢复前页句柄全部失效。
- **明确清理**：`clearChecked` 会先对每个已存在的快照 `invalidateSnapshot`（durably invalid）再删除，任一步失败即中止调用方：`RecoveryMgr.java:179-192`；best-effort 版本见 `:198-207`。
- **磁盘探测**：`RecoveryMgr.canRecover(LocalBufferFile)` 只调用 `getRecoveryFile(null, bf, snapshots)`，不依赖任何 native 实例状态：`RecoveryMgr.java:216-247`；`JavaBufferMgr.java:1783-1807` 另有 version ≥ 1 的前置检查。

### 1.6 `.grf` 发布与格式要点（供逐字节对拍）

- 参数键为 `~RF.*` 前缀：`~RF.VersionFile`（magic）、`~RF.SrcIdHi/Low`、`~RF.OrigBufCnt`（valid，命名与语义相反）、`~RF.TimestampHi/Low`、`~RF.MapIndex`、`~RF.FreeListIndex`、`~RF.FreeListSize`、`~RF.BufferCount`：`JavaRecoveryFile.java:40-51`。
- 关闭时先保存 buffer map / free list / count / timestamp，再 `VALID=0 + flushStrict()`，最后 `VALID=1 + flushStrict()` 两段式发布：`JavaRecoveryFile.java:260-287`。Rust 的 `RecoveryFile::close` 复刻了同一顺序（`recovery.rs:485-539`）。
- buffer map 链节点：偏移 0 存 next index，偏移 4 起存 `(realIndex, recoveryIndex)` int 对，`maxOffset=(bufferSize-8)&~7`；free list 链：偏移 0 存 next，偏移 4 起存 4 字节 index，`maxOffset=(bufferSize-4)&~3`：`JavaRecoveryFile.java:321-425`、`:427-528`。Rust 的 `read_map/read_free/save_chain` 对应实现见 `recovery.rs:586-675`、`:677-760`。
- 版本文件 `.ver.N.gbf` 是另一类标准块文件（`native/ghidra-native/src/db/version_file.rs:1-10`），Rust 侧只读（`:10`），magic `0x382D3435`（`:20`）、参数与链解析见 `:22-30`、`:280-313`。G4 **不改其语义**。

### 1.7 现有 Rust ABI 面

- `NativeRecoveryBackend` 绑定 **25 个** `gn_recovery_*` 导出：`NativeRecoveryBackend.java:44`、`:97-144`；Rust 实现在 `native/ghidra-native/src/db/ffi_recovery.rs:209-858`，错误码常量见 `:18-24`（`GN_E_IO=-1`、`GN_E_EOF=-2`、`GN_E_CLOSED=-3`、`GN_E_NO_SUCH_ELEMENT=-5`、`GN_E_CANCELLED=-6`、`GN_E_BAD_HANDLE=-100`）。
- **关键缺口**：`recovery.rs:53` 的注释仍写着「Java continues to own A/B orchestration」。25 个导出只覆盖单文件/单页原语：写/打开/校验/时间戳/源 id/count/map/free/put/get/remove/user params/close/dispose/apply/invalidate；**没有任何一个导出接受 A、B 两个路径并完成“选取 + 应用”**（逐项签名见 `docs/programdb/design/l2-native-abi-inventory.md:231-255`）。这正是 DA174 要求下沉的部分。

---

## 2. Rust 下沉方案

### 2.1 分层与新增/复用函数（均在 `native/ghidra-native/src/db/recovery.rs`）

下沉分三层，前两层为纯函数，第三层才碰 IO / Bm：

1. **纯选择函数（新增）**
   ```rust
   pub(crate) enum Selection { None, AmbiguousEqualTimestamp, A, B }
   pub(crate) struct SnapshotCandidate { path: PathBuf, valid_for_source: bool, timestamp: i64 }
   pub(crate) fn select_snapshot(a: Option<&SnapshotCandidate>,
                                b: Option<&SnapshotCandidate>) -> Selection;
   ```
   规则逐条复刻 `RecoveryMgr.java:270-304`：两候选都在且时间戳相等 → `AmbiguousEqualTimestamp`；B 更新 → `B`；否则 `A`；仅一候选存在且 `valid_for_source` → 该候选；否则 `None`。可单测：无需磁盘、无需 JVM、无需 Bm。

2. **候选探测（薄 IO 壳，新增）**
   ```rust
   pub(crate) fn probe_candidate(path: &Path, source_file_id: i64) -> Option<SnapshotCandidate>;
   ```
   内部复用既有 `RecoveryFile::open_read`（`recovery.rs:176-178`）、`is_valid_for`（`:230`）、`timestamp`（`:231`），打开失败 / 解析失败 / valid 标志或源 id 不匹配 → `None`（对齐 Java 吞 IOException 的行为，`RecoveryMgr.java:265-266`）。**不**用 `lastModified()` 参与选取（对齐 1.2）。

3. **应用（复用，少量包装）**
   - 复用 `RecoveryFile::apply_to_bm`（`recovery.rs:334-386`）与 `Bm::apply_recovery`（`bmgr.rs:2962-2978`）完成逐页应用；不重写页逻辑。
   - 新增 `pub(crate) struct ApplyReport { pages_applied: usize, selected: usize, timestamp: i64 }`，由 `apply_snapshot` 返回，供测试断言顺序与页数。
   - 新增编排函数 `pub(crate) fn restore_from_pair(bm: &mut Bm, dir: &Path, source_file_id: i64, monitor: &dyn Fn() -> bool) -> Result<ApplyReport, BmError>`：`probe_candidate(A/B)` → `select_snapshot` → `open_read` 选中者 → `apply_snapshot`；`AmbiguousEqualTimestamp`/`None`/changeSet 缺失均由 FFI 层映射为错误码；失败路径保持 Rust 既有 poison 语义（`recovery.rs:382-385`、`bmgr.rs:2970-2976`）。

### 2.2 ABI：需要新增导出（append-only）

**结论：新增 1 个导出 `gn_recovery_restore`，不改动现有 25 个导出的任何签名、结构或字节布局；`GN_ABI_VERSION`（`native/ghidra-native/src/lib.rs:32`）不变。**

理由：DA174 要求「选取 + 编排」归 Rust；现有导出中 `gn_recovery_apply` 只接受**已经打开**的单个快照句柄（`ffi_recovery.rs:814-818`），若继续由 Java 决定打开哪一个，Java 仍然拥有编排权，裁决落空。不能靠复用 `gn_recovery_open_read` + `gn_recovery_apply` 达成下沉，因为那恰恰是「Java 选、Rust 应用」的旧分工。纯函数只放在 crate 内部则 JVM 侧无入口，产品路径无法消费。

提案签名（命名沿用 `gn_recovery_*` 前缀；声明追加到 `native/ghidra-native/include/ghidra_native_db.h`，不动既有声明）：

```c
/* 选取 snapshotA/B.grf、校验并逐页应用到 bm；成功写 out_slot(0/1) 与 out_timestamp。 */
GN_API int32_t gn_recovery_restore(
    gn_handle bm,
    const char *directory,          /* 源文件父目录，UTF-8 */
    int64_t source_file_id,
    uint8_t require_change_set,     /* 对应 Java CHANGE_SET_REQUIRED_PARM */
    uint8_t *out_slot,
    int64_t *out_timestamp,
    const gn_monitor *monitor);
```

- **错误码**：完全复用现有数值，不新增错误码。`GN_OK=0`（`native/ghidra-native/src/lib.rs:35`）；无可用快照 / 校验失败 → `GN_E_IO(-1)`（`ffi_bmgr.rs:27`）；时间戳相同双弃 → `GN_E_ILLEGAL_STATE(-7)`（`ffi_bmgr.rs:34`，与 `NativeRecoveryBackend.java:59` 的 `-7` 一致）；取消 → `GN_E_CANCELLED(-6)`（`ffi_bmgr.rs:29`）；空指针/非法 UTF-8 → `GN_E_ILLEGAL_ARG(-4)`（`lib.rs:36`）；坏 Bm 句柄 → `GN_E_BAD_HANDLE(-100)`（`ffi_bmgr.rs:36`）。落选快照的删除/失效失败**不改变**恢复结果（对齐 Java best-effort，`RecoveryMgr.java:99-106`），但应在 `gn_last_error` 文本中记录。
- **锁序**：与 `gn_recovery_apply` 相同——先解析 Bm 句柄，全程只持有 Bm handle 的锁；内部候选探测使用局部句柄，不进入全局 recovery 句柄表，因此不存在第二个跨句柄锁；禁止任何 Bm→recovery 的反向调用（`ffi_recovery.rs:808-812` 的纪律延续）。
- **失败处理**：任何失败保持 `Bm::apply_recovery` 的 sticky corruption（`bmgr.rs:2970-2972`）与 FFI 的 handle dispose（`ffi_recovery.rs:853-855`）；Java 侧 `BufferMgr.java:1992-2031` 的 detach/`nextGeneration` 逻辑不改。
- **ABI 纪律**：新增符号必须同步登记到 `native/ghidra-native/tests/abi_declarations.rs` 的双向枚举（该文件当前前缀 `gn_code_`，`:23`，实现阶段把新前缀纳入或另立一致性测试），并在头文件以 append-only 方式追加；禁止改 `gn_table_shape` 等既有结构布局（`t1-foundation-spec.md:71`）。

> 备选方案「零新增导出」曾考虑：Java 继续调用 25 个旧导出，仅把 `select_snapshot` 写成 Rust 纯函数供测试用。已否决——产品编排权仍在 Java，不满足 DA174。

### 2.3 选取与应用的单测拆分

| 纯函数 | 可单测命题 | 不需要 |
|---|---|---|
| `select_snapshot` | A/B 均有效且 B 新 → B；A 新 → A；相等 → Ambiguous；仅一有效 → 该；都无效 → None | 磁盘、JVM、Bm |
| `probe_candidate` | 合法 `.grf` → candidate；magic/参数/源 id 错误 → None；时间戳回退 lastModified | JVM（用 Rust 写 fixture） |
| `apply_snapshot` / `apply_to_bm` | 升序应用、幂等、free list 校验、取消、失败 poison | JVM |
| `restore_from_pair` | 选 B 并应用；双弃；落选者失效/删除；changeSet gate | JVM |

测试落在 `native/ghidra-native/src/db/recovery.rs` 的 `#[cfg(test)]` 模块（现有测试从 `:770` 起，例如 `create_writes_exact_internal_parameters_and_invalid_flag`、`invalidate_snapshot_truncates_and_durably_clears_valid`、`close_final_sync_failure_does_not_claim_valid_or_closed`、`timestamp_is_persisted_and_bounded_by_close`）与 `ffi_recovery.rs` 的 `#[cfg(test)]`（apply 相关用例见 `:1500-1714`）。

---

## 3. 与 `.gbf` / `.grf` 格式的关系

- **零格式变更**：不新增 `.grf` / `.gbf` 字段，不改 magic（`.gbf` container `0x2f30312c34292c2a`，`native/ghidra-native/src/db/gbf.rs:12`；`.grf` 参数 magic `0x38DE7654`，`JavaRecoveryFile.java:34`），不改 header format version（`gbf.rs:14`）或固定头长（`:16`）。G4 只消费既有字节，不生产新布局（`t1-foundation-spec.md:71`）。
- **不引入 WAL**：DA174（`t1-foundation-spec.md:94`）明确禁止；新增日志既违反硬约束 4，也使 C4 证据失效。
- **不改版本文件语义**：`.ver.N.gbf` 继续由 Rust 只读（`version_file.rs:1-10`），`VF_MAGIC`/参数链解析（`:20`、`:280-313`）原样；G4 不触碰 `VersionHandler`。
- **`.grf` 与 `.gbf` 的关系**：`.grf` 是承载恢复参数的 GBF V1 块文件（`l1-b2-design.md:55`）；`buffer map`/`free list` 链节点布局与 `VersionFile` 同构但原地复用 next 节点（`docs/programdb/design/l1-step1-cost-estimate.md:29`），Rust 的 `save_chain` 已保持陈旧尾巴（`recovery.rs:677-760`）。逐字节对拍必须覆盖这条链的原地复用语义。
- **崩溃注入点（用截断/半写模拟，不造新格式）**：
  1. 截断 `.grf` 末尾 → map/free 链读失败 → `probe_candidate` 返回 None（Java `parseFile` 抛 `Corrupt recovery file`，`JavaRecoveryFile.java:315-317`）。
  2. 半写发布：把 `~RF.OrigBufCnt` 置 1 但破坏 chain/参数 → `is_valid_for` 虽真却解析失败 → 回落另一快照；这正是 Java 两段式发布（`JavaRecoveryFile.java:277-282`）要防的状态。
  3. 时间戳参数缺失 → 回落到文件 `lastModified()`（`JavaRecoveryFile.java:296-303`、`recovery.rs:180-228`），用于验证回退口径一致。
  4. 源 file id 不匹配 / map 中 source id 与块内 id 不符 / free index 越界 → `GN_E_IO` 不选或应用失败（Java `BAD_BUFFER_MAP`/`BAD_FREE`，`JavaRecoveryFile.java:54-55`；Rust `recovery.rs:353-375`）。
  5. 两个快照同时半写 → `None`，强回归「宁可不恢复，也不使用可疑快照」。

---

## 4. 先红后绿用例集

契约门槛：`rust-core-boundary-contract.md:28` 要求契约用例先失败、落地后转绿；G4 出口 O4/O5（`t1-foundation-spec.md:70`，定义见 `rust-core-boundary-contract.md:21-22`）。以下每条先在**当前代码**上写成失败用例，再实现：

1. **A/B 选择纯函数**（红：`select_snapshot` 尚不存在）：
   构造两个有效 candidate，`ts(A)=100, ts(B)=101` → 期望 `Selection::B`；反转时间戳 → 期望 `A`。oracle：`RecoveryMgr.java:285-290`。
2. **较新文件胜出（端到端）**：Java 侧写 A/B 两份合法 `.grf`（时间戳不同），Rust `gn_recovery_restore` 应用到两个独立 Bm；期望两者读到的页集合与选中的 B 一致，落选的 A 被失效/删除。oracle：`RecoveryMgr.java:74-106`。
3. **校验失败回退**：A 被截断或 magic 破坏、B 合法 → 选 B；A/B 都破坏 → `GN_E_IO` 且不改 Bm 状态。oracle：`RecoveryMgr.java:253-267`、`RecoveryMgr.java:302-304`。
4. **同时间戳双弃**：两合法 candidate 时间戳相同 → `GN_E_ILLEGAL_STATE(-7)`，Bm 不被触碰。oracle：`RecoveryMgr.java:274-284`。
5. **逐页应用幂等与顺序**：同一快照对两个新开 Bm 各应用一次，期望 buffer table、free list、每页字节逐字节相同；`ApplyReport.pages_applied` 相同且日志顺序为升序 source id。oracle：`JavaBufferMgr.java:1739-1768`、`bmgr.rs:3014`。
6. **崩溃后重开**：用上述 5 类注入造半写/截断快照，重开恢复后的 `.gbf`；用 `dbdump <db>.gbf --verify <oracle>` 逐表 PASS（机制见 `native/ghidra-native/src/dbdump.rs:17-21`、`:357-384`），并经 `docs/programdb/tools/verify-nojvm-read.ps1` 生成/校验来源一致的 oracle（`:319-351` 的 provenance 检查防止混用）。oracle：`mem_rows_no_jvm.rs:20-57` 的无 JVM 读法、`dbdump_verify.rs:35-72` 的机制。
7. **与 Java 现状逐字节对照**：Java 写 `.grf` + Java 恢复出的 `.gbf` 作为 oracle；Rust 从同一 `.grf` 恢复出的 `.gbf` 与 oracle 逐字节相等（O1），且 `dbdump --digest` 的每张表 `keyfnv/bodyfnv` 相等（O4/O5）。对拍必须覆盖：参数键顺序（`RecoveryFile.java:427-443` 的 Java `Hashtable` 顺序）、map/free 链原地复用（`recovery.rs:677-760`）、两段式 VALID 发布（`JavaRecoveryFile.java:277-282`）。
8. **失败传播**：注入 cache write 失败（`bmgr.rs:3063-3069` 的 `#[cfg(test)]` 钩子），期望 `corrupted_state` sticky、Bm handle 被 dispose、generation 推进；Java 侧 `BufferMgr.java:1992-2031` 的 detach 语义不被绕过。
9. **changeSet gate**：合法快照但 `require_change_set=1` 且 change 文件缺失 → 不恢复、返回 `GN_E_IO`。oracle：`RecoveryMgr.java:79-88`。

**证据落盘**：实现期把红→绿记录、注入脚本、逐字节 diff 摘要写入 `docs/programdb/evidence/rust-core/g4/CONTRACT.md`（`t1-foundation-spec.md:75`），并记录未覆盖项（见 §6）。

---

## 5. 与 G2（事务）的边界

G2 已落地：事务 depth/commit/abort（`docs/programdb/evidence/rust-core/g2/CONTRACT.md`）与游标代际 `gn_table_generation` / `gn_table_iter_generation` / `gn_table_iter_is_stale`（`native/ghidra-native/src/db/ffi_table.rs:1687-1721`）。G4 与之的边界：

- **准入即事务边界**：恢复只允许在 `txn_depth == 0` 且 `Bm::at_checkpoint()`（G2 的 checkpoint 平面 `bmgr.rs:2321-2345`）时进行；`lockCount != 0` 直接拒绝（Java `BufferMgr.java:1955-1967`、`bmgr.rs:2994-2998`）。对应 `gn_recovery_restore` 在 depth>0 时返回 `GN_E_ILLEGAL_STATE(-7)`，不做部分恢复。
- **成功后代际重置**：`Bm::apply_recovery` 成功会 `bump_chained_epoch()`（`bmgr.rs:2973-2976`）；还必须调用 `btree::engine::reset_tables_on_bmgr`（`native/ghidra-native/src/db/btree/engine.rs:412-437`）让所有挂在该 Bm 上的表：root 失效则置 -1、`root_image=None`、`view_epoch += 1`、master 的 `max_key_dirty=true`。G2 的契约行 `docs/programdb/design/g2-engine-transaction-cursor-design.md:261` 已声明「A/B `.grf` 选取由 G4 追加，不复用 G2 的提交边界（G2 不写盘）」，本片遵守。
- **失败后代际**：沿用 `ffi_recovery.rs:849-856` 的 dispose 与 Java `BufferMgr.java:2008-2011` 的 detach + `nextGeneration()`；恢复前打开的游标一律视为 stale，通过 G2 的 generation 判定拒绝，**不**做静默重锚（页 id 空间已整体替换，与 G2 的 undo 重锚语义不同）。
- **事务缓存状态**：恢复成功后应把 G2 的 `cached_changed_state` 重置为 `Bm::is_changed()` 的结果（`bmgr.rs:2866` / `ffi_bmgr.rs:982` 语义），避免旧事务快照让 `isChanged` 误报；Java 侧 `txnStartingModCount` 在恢复路径上应清零或走既有 `DBHandle.notifyDbRestored()`（`DBHandle.java:507-519`）由集成期决定，本片只规定 Rust 侧导出原子、不持有跨调用事务状态。

---

## 6. 未覆盖 / 风险

1. **DBChangeSet（changeA/B.grf）仍属 Java**（`l1-design.md:72`）：G4 只收口 `.grf` 快照 A/B 的选取与应用；changeSet 参数 gate 已纳入（§4-9），但变更集内容本身的逐字节对拍不在本片。
2. **Java 壳的改动不在本设计范围**：新增 `gn_recovery_restore` 后，`NativeRecoveryBackend.java:97-144` 的绑定表与 `RecoveryMgr.java:63-107` 的编排调用需要在实现片同步改造；本轮不改源码。注意 Java 现有注释「twenty-five exports」（`:44`）届时应更新为 26。
3. **无 JVM 恢复 fixture 尚不存在**：`native/ghidra-native/tests/` 现有 recovery 相关覆盖主要落在 `recovery.rs` 的 `#[cfg(test)]`（从 `:770` 起）与 `ffi_recovery.rs` 的 `#[cfg(test)]`（apply 用例 `:1500-1714`），集成测试 `mem_rows_no_jvm.rs` / `dbdump_verify.rs` 只覆盖「已恢复 `.gbf` 的无 JVM 读取」，不覆盖「从 `.grf` 恢复」；实现期需新增 Java 写 `.grf` 的 fixture 并在证据中记录生成方式。
4. **时间戳相等的历史文件**：写快照用 2ms sleep 去重（`RecoveryMgr.java:340-349`），但旧库可能仍有相同内嵌时间戳；DA174 口径要求照 Java「双弃」处理，不得发明 tie-breaker（会改变 O4/O5）。
5. **`corruptedState` 不可逆**：失败恢复后只能重开 Bm（`BufferMgr.java:1986-1988`、`bmgr.rs:2970-2972`）；这个限制需在 `CONTRACT.md` 明确登记，不得在 G4 内悄悄加「自动重建」。
6. **mem 镜像失效未挂钩**：`ls1-mem-rust-review-2026-12-11.md` 的 R-M7 指出 undo/recovery 会使链句柄过期而 `ffi_mem.rs` 无失效钩子；G4 只保证表代际重置（§5），mem 镜像依赖 Java 整表 reload 级联，属未覆盖风险。
7. **跨域句柄数值空间重叠**：`docs/programdb/design/l2-native-abi-inventory.md:360` 记录各域首个句柄都是 1，误传不可检测；新导出接受 `gn_handle bm`，调用方必须确保传入的是 Bm 句柄。
8. **开关默认值**：`NativeRecoveryBackend.tryLoad()` 的开关判定（`NativeRecoveryBackend.java:147-159`）与 `ghidra.db.nativeBufferMgr.enabled`（`:47`）保持原样；G4 不翻默认（`t1-foundation-spec.md:74`），对拍只在测试树内用关开关的 Java 实现作 oracle（`:73`）。
