# LS-1 C2a 壳侧收口契约（A3 地址→块一致性查找下沉）

> 状态：已收口（2026-12-16）。依据 `docs/programdb/design/t1-ls1-c2-fallback-disposition-design.md` §2 A3（:93-117）、§3 C2a（:226-237）、§4.3、§5 D-1/D-4，以及 `docs/programdb/evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md` 单元 3 现状。
> 口径：Gradle 退出码不可信（`ignoreFailures`），结论以 `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-<FQCN>.xml` 的 `tests/failures/errors/skipped` 四元组为准；XML 会在后续 test 运行时被覆盖，本记录的数字均在对应运行后即时读取。

## 1 实现（仅 Java 壳；ABI 未变）

- 改动文件：
  - `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java`
  - `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryMapAddressIndexNativeTest.java`
- `getBlockDB(Address)`：`lastBlock` 快速路径保持不变；开关开时把内核结果分派为四类：
  - `HIT` → 写 `lastBlock` 并返回块；
  - `MISS`（一致的 `found=false`）→ **直接返回 null，不进 Java 二分搜索**（设计 §3 C2a 判据）；
  - `INCONSISTENT`（代际撕裂/外来索引/内核给出的 block id 不在当前 Java 块表）→ **显式 `IllegalStateException("native address index generation mismatch (torn or foreign index)")`**，不回退 Java 二分；
  - `USE_JAVA` → 仅“壳侧从未 push 索引”（`pushed<0` / `manager==0` / `view==null`）这一历史初始化场景保留 Java 二分，避免回归全库未初始化程序；开关关路径完全不变。
- `getBlockDBNative(Address)` 由返回 `MemoryBlock`（null 表示回退）改为返回私有 `NativeBlockLookup(kind, block)`，代际在 find 前后各采样一次；内核调用失败（`hit==null`）也归入 `INCONSISTENT` 显式失败，不再静默交回 Java。Java 二分入口新增 `nativeAddrJavaSearches` 计数器做“未进入 Java 搜索”的证据探针（包内 `getNativeAddrJavaSearches()` / `resetNativeAddrJavaSearches()`）。
- 测试 `MemoryMapAddressIndexNativeTest` 由 3 例扩到 5 例：
  - `testFindBlockMatchesJavaBinarySearch` 增加 Java 搜索计数 == 0 断言；
  - `testInvalidateCacheForcesRepush` 增加间隙 lookup 不进 Java 的断言；
  - `testGenerationDetectsTornView` 由“回退 Java 得 b”改为“显式失败且 Java 计数 == 0”；
  - 新增 `testMissDoesNotEnterJavaSearch`（gap 探针：`getNativeAddrLookups()>0` 且 Java 计数 == 0）；
  - 新增 `testTornReturnsExplicitFailure`（代际不一致：`IllegalStateException` 消息含 generation，trusted native lookups == 0，Java 计数 == 0）。
- **ABI 未变**：未改 Rust/native 源码、头文件、`NativeMemoryView.EXPECTED_MINOR`（仍为 3，运行日志 `abi=0x10003`）、`check-header-exports.ps1`、导出签名/默认开关/.gbf。复用既有 `gn_mem_find_block` / `gn_mem_addr_index_generation` / `gn_mem_set_addr_index` 导出；无需 bump `0x0001_0004`。

## 2 测试证据

- RED（`logs/c2a-red.log`，UTF-16LE；新测试对旧生产代码）：`5 tests completed, 5 failed`，失败点为 `testTornReturnsExplicitFailure`、`testMissDoesNotEnterJavaSearch`、`testInvalidateCacheForcesRepush`、`testFindBlockMatchesJavaBinarySearch`、`testGenerationDetectsTornView`；Gradle 输出 `BUILD SUCCESSFUL` 系 `ignoreFailures`，不可作为判据。
- GREEN（`logs/c2a-green.log`）：命令 `.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests "ghidra.program.database.mem.MemoryMapAddressIndexNativeTest"`；5 例逐条 PASSED；XML 四元组 **tests=5 failures=0 errors=0 skipped=0**。运行期 DLL `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` sha256=`726685605239e43571b5a0c1874723a91054dbf02a431355ccfa76f64f3f8f90`，abi=0x10003。
- REGRESSION（`logs/c2a-regression.log`）：命令同上追加 `--tests "ghidra.program.database.mem.MemBlockDBTest" --tests "ghidra.program.database.mem.MemoryBlockNativeReadTest"`；BUILD SUCCESSFUL in 3m29s；XML 四元组：
  - `ghidra.program.database.mem.MemBlockDBTest`：**tests=37 failures=0 errors=0 skipped=0**；
  - `ghidra.program.database.mem.MemoryBlockNativeReadTest`：**tests=13 failures=0 errors=0 skipped=0**。
- 三次 Gradle 运行严格串行（另一代理的 cargo 测试并行但不涉及 Java/Gradle）；无 git commit，未改设计/决策日志/豁免表。

## 3 剩余风险 / 边界

- 设计 §3 C2a 只要求“代际不一致显式失败 + 一致 miss 不走 Java”。本实现将 `USE_JAVA` 限定在“壳侧未 push 过索引”的初始化场景；若未来要求所有开关开路径彻底零 Java 回退，需要另立单元处理该场景（当前全库回归通过，风险低）。
- 内核 FFI 失败（`findBlock` 返回 null）也映射为显式失败而非 Java 回退，与“撕裂显式失败”一致；若出现瞬态 FFI 故障，用户将看到异常而非降级查询，这是设计取舍（不静默吞错）。
- 跨块读 `getBytes` 路径的代际检查/状态映射属于 D1 单元 4 与 C2c 范围，本单元未改；C2c 契约中遗留的 status 4 映射仍由 lead 处理。
- 工作树中另有其他代理的 native/Rust 改动（C2c 等）与 untracked 文件，均非本任务产物，未触碰。
