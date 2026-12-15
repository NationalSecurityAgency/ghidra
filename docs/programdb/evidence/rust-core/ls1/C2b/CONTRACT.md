# LS-1 C2b 壳侧收口契约（A2+A4 结构操作下沉，Java oracle 迁测试树）

> 状态：已收口（2026-12-16）。依据 `docs/programdb/design/t1-ls1-c2-fallback-disposition-design.md` §2 A2/A4、§3 C2b、§5 D-2/D-5/D-6，以及 `docs/programdb/evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md` 单元 5 现状。
> 口径：Gradle 退出码不可信（`ignoreFailures`），结论以 `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-<FQCN>.xml` 的 `tests/failures/errors/skipped` 四元组为准；XML 会被后续运行覆盖，本记录数字均在对应运行后即时读取。

## 1 实现（仅 Java 壳；ABI 未变、Rust 未改）

- 改动文件：
  - 生产：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java`、`.../MemoryBlockDB.java`
  - 测试树：新增 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemBlockStructureOracle.java`（233 行，由产品内 Java 结构算法迁入的测试 oracle）；修改 `MemBlockDBTest`、`MemoryBlockRecordDiffTest`、`MemoryEventDispatchNativeTest`、`MemoryMapStructureNativeTest`、`MemoryBlockNativeReadTest`。
- **`tryNativeStructure` 去掉 Java 回退（返回 void）**，按 DA187 D-2/D-5/D-6 显式失败：
  - 开关关 / 句柄已锁存不可用 / 无 native buffer manager / 无 view / 无表投影句柄 → `UnsupportedOperationException("T1: native structure runtime is not available (...)" )`；
  - 计划状态：`GN_MEM_ILLEGAL_ARG` → `IllegalArgumentException(view.lastError())`；`GN_MEM_BAD_ROW`/`GN_MEM_BAD_SUB_KEY` → `IOException`；`GN_MEM_BAD_HANDLE` → 锁存 `nativeStructureUnusable` + `UnsupportedOperationException`；`GN_MEM_UNAVAILABLE`/`GN_MEM_NOT_IN_BLOCK` → 按内核/镜像故障 `UnsupportedOperationException`；`GN_E_BUFFER_TOO_SMALL` → 用 `neededKeys` 扩池重试再失败则 `IOException`；`GN_MEM_INTERNAL`/默认 → `IllegalStateException`；
  - commit / rebuild 失败 → `IOException`。产品代码不再安装 Java oracle：`requireStructureOracle()` 无 oracle 时抛 `UnsupportedOperationException("T1: native structure runtime is unavailable and no Java oracle is installed")`；测试通过 `setStructureOracleForTests(StructureOracle)` 注入，`MemBlockStructureOracle.INSTANCE` 是唯一实现（测试树）。
- **五个结构入口去掉重复 Java 前置算法**：`MemoryMapDB.join` 的 initialized 一致性/连续性/mapped 检查，`MemoryMapDB.split` 的 contains/start/OTHER overlay/bit-mapped/ByteMapped 非 1:1 检查等语义前置改由内核 plan 判定（`GN_MEM_ILLEGAL_ARG` → `IllegalArgumentException`），壳只保留归属/代际/锁等等待性检查与一次 FFI 调用；`MemoryBlockDB` 五方法（split/join/initializeBlock/uninitializeBlock/delete）在开关关时走 `requireStructureOracle()`（仅测试可注入）。
- **事件**：结构操作提交后只由 `dispatchNativeEvents()` 重放内核队列；产品内 `fireBlockChanged`/`fireBytesChanged`/`fireBlockAdded` 的 Java 直发回退分支在结构路径上保持既有口径（Q3=b）。`MemoryMapDB.initializeBlocks()` 之后的 `pushNativeAddrIndex()` 与 `pushNativeFileBytesChains()` 记账不变。
- **ABI 未变**：未改 Rust/头文件/`EXPECTED_MINOR`（仍 3）；复用既有 `gn_mem_struct_*` / `gn_mem_rebuild_from_tables` 导出。
- 测试对齐：
  - `MemBlockDBTest` 37 例：显式选择开关关的 oracle 环境并注入 `MemBlockStructureOracle.INSTANCE`；
  - `MemoryBlockRecordDiffTest`：注入 oracle（switch 关双环境）；
  - `MemoryMapStructureNativeTest` 6 例：`open(boolean nativeOn)` → `open(nativeOn)`/`open(nativeOn, nativeTablesOn)`，新增 `BUFFER_SWITCH`/`MANAGED_SWITCH` 局部开关与 `tableState(Env)` 只读探针，新增 `testUnavailableStructureFailsExplicitly`，并把 `open(false)` 环境注入 oracle；
  - `MemoryEventDispatchNativeTest` 4 例：新增 `testNoDirectFireOnNativeCommit`，用 `RecordingProgram` 断言 `mem.split` 后 Java 无直接 `fireEvent`、仅 `dispatchNativeEvents(mem)` 重放且与 oracle 环境事件一致；
  - `MemoryBlockNativeReadTest` 14 例：`openMemory(nativeOn)` 同时设 `ghidra.db.nativeTable.enabled`；`testDetachedImageLatchesAfterOneWarning` 的“结构变化解除锁存”改走合法 `uninitializeBlock()` → `initializeBlock(0x66)`（初始化块再初始化按 D-5 显式失败）。

## 2 测试证据

- 回归四元组（最终一遍，`logs/c2b-regression5.log`，命令：`.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests <8 类>`）：
  - `ghidra.program.database.mem.MemBlockDBTest`：tests=37 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryEventDispatchNativeTest`：tests=4 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryMapStructureNativeTest`：tests=6 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryBlockRecordDiffTest`：tests=7 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.FileBytesWritePathTest`：tests=6 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryBlockNativeReadTest`：tests=14 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryMapAddressIndexNativeTest`：tests=5 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MappedBlockExplicitFailureTest`：tests=4 failures=0 errors=0 skipped=0
- 过程日志：`logs/c2b-new-tests.log`（初跑：结构 6/0/0/0，事件 4 例中 `testNoDirectFireOnNativeCommit` 失败——测试手工接线 `program.getMemory()==null`，`dispatchNativeEvents()` 未排空；改调 `dispatchNativeEvents(mem)` 后转绿）、`logs/c2b-structure-first.log`（4/1）、`logs/c2b-readtest.log`（`MemoryBlockNativeReadTest` 由 14/3 到 14/0，3 失败均为表投影未开 + 初始化块再初始化）、`logs/c2b-regression4.log`（8 类首次回归，`MemoryBlockNativeReadTest` 3 失败）、`logs/c2b-regression5.log`（最终绿）。
- 薄壳门禁（`docs/programdb/tools/check-thin-shell.ps1 -ReportPath`，退出码 1 = 尚有未豁免命中，属基线未清零）：
  - 前（`C2b-thin-shell-before.txt`）：SUMMARY total=743 exempted=114 unexempted=629；BY_FILE MemoryBlockDB.java=210 MemoryMapDB.java=289 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=198；
  - 后（`C2b-thin-shell-after.txt`）：total=713 exempted=109 unexempted=604；BY_FILE MemoryBlockDB.java=204 MemoryMapDB.java=265 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=198；BY_RULE R1=242 R2=75 R3=88 R4=44 R5=45 R7=219；豁免 C2-02 由 45→41、C2-04 由 31→30，C2-01/03/05 不变。

## 3 剩余风险 / 边界

- 产品运行期不再有 Java 结构算法：开关关且无 oracle 时，任何结构操作调用（split/join/initializeBlock/uninitializeBlock/delete）抛 `UnsupportedOperationException`；这是 DA187 D-2/D-5 的显式失败口径，开关默认仍 `false`（`MemoryMapDB.java` 的 `sampleNativeMemSwitch`），开关关回归靠测试树 oracle 证明“内核结果 == 原 Java 结果”。
- 结构前置条件现由内核 plan 决定异常类型：原有壳内 `IllegalArgumentException` 文本（如 `Split cannot be done on ...`）由内核 `-2` 文本承担；`MemoryBlockException`（join 不连续/初始化态不一致）在 native 路径下改现为 `IllegalArgumentException`，这是 D-1/O3 口径变更，回归测试均以 native 判据断言。
- 开关开但表引擎未开的组合在 C2b 后显式失败（原先静默回退 Java oracle）：测试需同时设置 `ghidra.db.nativeTable.enabled`（模块内 `MemoryMapStructureNativeTest`/`MemoryBlockNativeReadTest` 已本地选择），产品期表引擎默认随内存引擎开启，不翻默认。
- 写路由回退（C2-05，`canRouteWriteToNative`/`putNative`→Java）仍在，属 C2e；跨块读回退属 C2c（已落）；C2d 的内核侧已落但 Java 壳接线与 ABI minor 4 属后续单元，尚未接线。
