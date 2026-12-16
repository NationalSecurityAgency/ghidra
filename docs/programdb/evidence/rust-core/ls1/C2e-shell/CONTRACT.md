# T1 LS-1 C2e-shell — 跨块写壳接线 + ABI minor 5 证据 / CONTRACT

- 日期：2026-12-16
- 任务来源：lead 分派 / 接管（c2e-shell 子代理 AUTH 403 失败两次后由 lead 手写完成）。
- 内核侧：已提交 `d1c3ba3ca7`（`gn_mem_put_bytes_at`，复用 `GnCrossReadResult`，`GN_CROSS_WRITE_*` 五状态，单趟写循环，ABI minor 5）。证据：`../C2e/CONTRACT.md`。
- 结论：C2e 跨块写（A5）Java 壳接线完成——`MemoryMapDB.setBytes` 走内核跨块写、`MemoryBlockDB` 单块写走内核单块写，两者都不再回退 Java 重写；`FileBytes` 的 Java 影链在内核写后刷新；红→绿→9 类回归→`NativeMemoryViewTest` 全绿；未做任何 git 写操作（commit/stage）。

## 1. 范围

- Java 产品代码：`NativeMemoryView`、`MemoryMapDB`、`MemoryBlockDB`、`FileBytesAdapter`、`FileBytesAdapterV0`、`FileBytesAdapterNoTable`。
- Java 测试：新增 `CrossBlockWriteNativeTest`（8 例 W1–W8）；改 `MemoryEventDispatchNativeTest`（去掉类级 mapped-oracle 标志）；改 `NativeMemoryViewTest`（ABI minor 5 字面量）。
- 未做（不属本单元）：内核 `ffi_mem.rs`/头文件（已随 `d1c3ba3ca7` 提交）；C5 mapped 下沉；C2f 薄壳门禁/开关关逐字节回归；默认开关未翻（`ghidra.db.nativeMem.enabled` 默认仍 `"false"`）。

## 2. 接线与语义

### 2.1 ABI（minor 5）

- `NativeMemoryView.EXPECTED_MINOR = 5`（`NativeMemoryView.java:107`）；类注释记录 `gn_mem_put_bytes_at` + `GN_CROSS_WRITE_*` 追加（`:101-102`）。
- 常量 `GN_CROSS_WRITE_OK = 0 / NO_BYTES = 1 / NOT_SERVED = 2 / INTERNAL = 3 / UNINITIALIZED = 4`（`NativeMemoryView.java:285-297`）；绑定 `memPutBytesAt`（`:519`、`:627`）；包装 `putBytesAt(long manager, int spaceId, long startOffset, byte[] source, int sIndex, int size)`（`:1646`，参数窗口/空指针检查后一次 FFI，`count`/`status`/`endAddr` 原样回传）。

### 2.2 `MemoryMapDB.setBytes` 跨块写路由（`MemoryMapDB.java:2330-2438`）

- 开关关 → `setBytesJava`（原两趟循环保持逐字节一致，DA186 Q1=a），无 Java 回退语义在开关开路径上。
- mapped-oracle 测试模式 → `setBytesJava`（U6 A11 测试树 oracle 口径，DA187 D-5）。
- `size <= 0` 直接返回；参数窗口错误交 `setBytesJava` 保留历史异常；尚无 native manager / view / 地址索引未推送 → `setBytesJava`（仅初始化场景）。
- `nativeCrossWriteUnusable` 已锁存 → `IllegalStateException("native cross-block write is latched unusable; invalidate the address index to retry")`；代次撕裂 `view.addrIndexGeneration(manager) != pushed` → `IllegalStateException`（不做重推重试，C2a 口径）；`prepareNativeWrite` 失败 → `IllegalStateException`。
- 一次 `view.putBytesAt(...)`；结果为空 → 锁存 + `IllegalStateException("native cross-block write returned no result at ...")`。
- 写后先刷新被写范围的 `FileBytes` Java 影链：`last = address.addNoWrap(size - 1)`（`AddressOverflowException` 时取 space `getMaxAddress()`），调 `refreshFileBytesAfterNativeWrite(address, last)`（`:2398`）。
- 状态处理：`OK` → `nativeCrossWrites++` + `dispatchNativeEvents()` + 返回（短写属于已定义结果：前缀已落盘，不抛异常、不续跑 Java）；`NO_BYTES` → 事件派发 + `MemoryAccessException("Address " + endAddr + " does not exist in memory")`；`UNINITIALIZED` → 事件派发 + `MemoryAccessException("Attempted to write to an uninitialized block")`；`NOT_SERVED` → 事件派发 + `MemoryAccessException("T1: mapped sub-block write is not served by the native memory runtime")`；其它状态 → 锁存 + 事件派发 + `IllegalStateException`。
- 观测计数：`static getNativeCrossWrites()` / `resetNativeCrossWrites()`（`:479-484`），仅测试/探针用；`invalidateCache` 等处复位 `nativeCrossWriteUnusable`（`:508`、`:605`）。

### 2.3 `MemoryBlockDB` 单块写路由

- `putByte(Address,..)`（`:459-475`）/`putBytes(Address,..)`（`:481-500`）：native 服务后 `memMap.dispatchNativeEvents()`，否则 `fireBytesChanged`（与既有口径一致）。
- `isNativeWritePath()`（`:1258`）：`memMap.isNativeMemSwitchOn() && !MemoryMapDB.isMappedOracleForTests()`；开关开、非 oracle 模式时不再有 Java 分发回退。
- `putByte`/`putBytes` 单块入口（`:1180`/`:1213`）→ `storeSingleBlockNative(offset, b, off, len)`（`:813`）：view/manager 不可用或 `nativeUnusable` → `IllegalStateException`；`pushNativeImage` 失败 → 锁存 `nativeUnusable` + `IllegalStateException`；`view.putInto(...)` 整段成功 → 写计数 + `memMap.refreshFileBytesAfterNativeWrite(this)`（`:834`）并返回；`GN_MEM_NOT_IN_BLOCK`（-12）→ `touchesUninitialized(...)` 为真抛未初始化消息，否则抛 `"T1: mapped sub-block write is not served by the native memory runtime"`；其它负码/短写 → 锁存 + `IllegalStateException`。
- Java 算法 `putByteJava`（`:1192`）/`putBytesJava`（`:1227`）保留，只被开关关或 mapped-oracle 测试树命中；`canRouteWriteToNative`/`putNative` 及其 GAP→Java 回退删除（C2-05 对应回退通道已删）。

### 2.4 `FileBytes` Java 影链刷新（W2/W3 的根因修复）

- `FileBytesAdapter.refreshFileBytesAfterNativeWrite(FileBytes)`（`FileBytesAdapter.java:163`）；`FileBytesAdapterV0`（`:135`）：`table.getRecord(fileBytes.getId())`，`record == null || !fileBytes.refresh(record)` 则 `fileBytes.invalidate()`；`FileBytesAdapterNoTable` 空实现（`:57`）。
- `MemoryMapDB.refreshFileBytesAfterNativeWrite(MemoryBlockDB written)`（`:256`）：遍历 `fileBytesAdapter.getAllFileBytes()`，`written.uses(fileBytes)` 则调上面的 adapter；窗形式 `refreshFileBytesAfterNativeWrite(Address start, Address last)`（`:278`）：按块范围相交判断（`getBlock` 逐块），避免内核只写前缀时漏刷；`IOException` → `dbError`。

## 3. 红 / 绿 / 回归 / 静态检查

所有 Java gradle 命令统一：`.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle ...`；以 `build/test-results/test/TEST-<FQCN>.xml` 的 `tests/failures/errors/skipped` 判定（gradle exit 不可靠）。

- **RED**（C2e 壳接线后首跑，`logs/c2e-shell-red.log`）：`CrossBlockWriteNativeTest` → `tests=8 failures=5 errors=0 skipped=0`。失败：W2 `testCrossBlockWriteLayerBoundary`、W3 `testFileBytesWriteAtMaxBufferOffsets`（`FileBytes.getModifiedBytes` 读回原值——Java `ChainedBuffer` 节点表在内核 layered 写后陈旧）；W4 `testWriteToBlockInteriorUninitializedRejected`（`Address ram:00004006` 不存在——`adapter.createBlock` 后地址索引未推，测试需 `invalidateCache(true)`）；W5 `testWriteToMappedBlockFailsExplicitly`、W8 `testByteMappedSplitThenWriteThroughSource`（建 mapped 子块时被 `rejectMappedSubBlocks` 拒绝——测试树需 `setMappedOracleForTests(true)` 包裹建块，写前复位）。
- **GREEN**（修复后，`logs/c2e-tests-run3.log`）：`CrossBlockWriteNativeTest` → `tests=8 failures=0 errors=0 skipped=0`。
- **回归**（一次 gradle 调用，最终日志 `logs/c2e-shell-regression2.log`，gradle exit 0）：
  - `ghidra.program.database.mem.CrossBlockWriteNativeTest` — tests=8 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.FileBytesWritePathTest` — tests=7 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryBlockNativeReadTest` — tests=14 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryMapStructureNativeTest` — tests=6 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryEventDispatchNativeTest` — tests=4 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryMapAddressIndexNativeTest` — tests=5 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MappedBlockExplicitFailureTest` — tests=4 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryBlockRecordDiffTest` — tests=7 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemBlockDBTest` — tests=37 failures=0 errors=0 skipped=0
- 过程：首轮 9 类回归（`logs/c2e-shell-regression.log`）只有 `MemoryEventDispatchNativeTest` tests=4 failures=2（`testSuppressedEventsDoNotReachProgram` :280、`testBytesChangedFiresOnceWithDecodedAddresses` :259）；单独复跑同样 2 失败（`logs/c2e-events-alone.log`）；详见 §4.1。
- **ABI Java 单测**：`:DB:test --tests db.NativeMemoryViewTest`（带 init 脚本，日志 `logs/c2e-shell-native-view.log`）→ tests=14 failures=0 errors=0 skipped=0。
- **header/export**：`check-header-exports.ps1` → `declarations=299 exports=299`、`RESULT PASS`，exit 0（内核 C2e 追加 `gn_mem_put_bytes_at` 后 298→299）。
- **薄壳门禁**：`check-thin-shell.ps1 -ReportPath docs/programdb/evidence/rust-core/ls1/C2e-shell-thin-shell-after.txt` → `SUMMARY total=738 exempted=84 unexempted=654 files=4 registerEntries=5 staleEntries=0`、`BY_FILE MemoryBlockDB.java=190 MemoryMapDB.java=299 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=203`、`RESULT FAIL`（基线未清零，属预期；退出码 1）。豁免表本轮未改：`C2-01..C2-05` 行条文是 C2 开工时基线，C2-05 的 `canRouteWriteToNative`/`putNative` 已在本单元删除，条文待 C2f 复核时更新，不在本单元静默改登记册。
- **DLL**：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`，size 1,861,632 bytes，SHA256 `4D29EF33101EE5206B052A2C2C9E4EB0D54B7F17ED75D442F33CE3A91E7FCB11`，`abi=0x10005`（`logs/c2e-shell-regression2.log` 有 `L1 native memory view/table/chained buffer ACTIVE` 行）。

## 4. 判定与偏差

### 4.1 `MemoryEventDispatchNativeTest` 2 失败的根因与修法

- 现象：ABI 5 + 工作树（C2e 壳）下 `MemoryEventDispatchNativeTest` 4 例中 2 失败；C2d 时代（ABI 4）4 例曾通过。
- 排除内核引入：保留 `NativeMemoryView` 的 minor 5 改动（否则 `tryLoad` 精确 ABI 比对失败会整体跳过），只 `git stash` 掉 `SoftwareModeling` 下的 C2e 产品改动，并临时移走引用新计数器的 `CrossBlockWriteNativeTest` → `MemoryEventDispatchNativeTest` 4/0/0/0（时间戳 09:42:30）；`stash pop` 与测试文件已复原。另一次更早的 probe（连 `NativeMemoryView` 一起 stash）无效：minor 4 对 ABI 5 DLL 时 `tryLoad()` 返回 null，测试被 `assumeTrue` 跳过、XML 未刷新（仍是 09:30 结果）。
- 根因：该测试 `setUp` 类级设置 `MemoryMapDB.setMappedOracleForTests(true)`（自 D1 U7 起就有）。C2c/C2e 按 DA186 Q1=a / D5 把「mapped-oracle 测试树」定义为走 Java walk：`MemoryMapDB.setBytes`/`getBytes` 与 `MemoryBlockDB.isNativeWritePath()` 在 oracle 标志为真时都走 Java 原算法。故该测试里的 `block.putBytes` 变成 Java 直发 `fireBytesChanged`（内核队列留 6 条事件、被抑制门后仍产生 1 条程序事件），与本类「内核写→队列→统一派发」的断言语义不符。
- 修法：`MemoryEventDispatchNativeTest.setUp/tearDown` 去掉 `setMappedOracleForTests` 的设置（保留 `setStructureOracleForTests` 注入的 switch-off oracle Env；`open(false)` 的 oracle 环境仍依赖 `setStructureOracleForTests`，不依赖 mapped-oracle 标志）。改后该类 4/0/0/0（`logs/c2e-shell-regression2.log` 的 00:49:16Z 结果）。
- 非弱化：该测试断言全部保留（事件数、地址、RESTORED 顺序、队列残留），只调整测试环境选择——写路径要断言内核事件时不能开 mapped-oracle 模式。

### 4.2 与 oracle 的已知偏差（引用内核契约）

- 单趟写循环：`setBytes` 不再像 Java oracle 那样先预扫描全程，第 2 块缺失/mapped 时已写前缀真实落盘、`count` 如实（内核 `../C2e/CONTRACT.md` §4 登记，shell 侧不续跑 Java）。mapped 写在内核覆盖前是显式 `NOT_SERVED`（DA187 D-5）；C5 再接管。
- `MemoryEventDispatchNativeTest` 的类级 mapped-oracle 改为不设置属测试环境对齐，不是产品语义变化。

## 5. 未决 / 交接

- 未提交，等待 lead 统一 git add/commit；working tree 的 `.agents/`、`.trae/`、`ghidra_native_build.properties`、`logs/`、`skills-lock.json` 等 untracked 项保持原样。
- 后续：C5（mapped 读/写/bit-mapped 下沉）→ C2f（薄壳门禁 + 开关关逐字节回归 + 出口证据）；C3 剩余（第二语料、真库 `dbdump --verify`、U5 R8）在 C2f 之后按 closeout 单执行。
- 已知遗留：豁免表 `C2-05` 条文指向已删除的 `canRouteWriteToNative`/`putNative`，C2f 复核时重扫更新；`MemoryMapDB.java` 的 `nativeMemEnabled` 默认 `"false"` 未翻。
