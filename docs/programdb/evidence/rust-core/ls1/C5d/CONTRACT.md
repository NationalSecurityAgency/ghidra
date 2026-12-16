# T1 LS-1 C5d 完工契约：壳接线（mapped 守卫解除 + 内核服务）

日期：2026-12-16。范围：按设计稿 `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md`
§4.3 步骤 3→4→5 顺序，把 `NativeMemoryView` 的 mapped ABI 绑定与记录编组、`MemoryBlockDB`
与 `MemoryMapDB` 的 mapped 守卫解除、以及读/写路由接到 C5a–C5c 内核上。ABI 已由 lead 升
到 `0x0001_0006` 并重建 DLL（`GN_ABI_VERSION` live=0x10006，见 `logs/c5d-baseline.log`
ACTIVE 行）。全程未改 `check-l1-mem-mapped-zero.ps1`，未改 `mappedOracleForTests=false` /
`ghidra.db.nativeMem.enabled=false` 默认值，未提交。

## 1. 落点（file:line，最终工作树）

`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`（+167）：

- `:109` `EXPECTED_MINOR = 6`（lead 已改；本次仅在测试里跟进断言，见 §3）。
- `:137-151` 常量 `GN_MEM_MAPPED_UNSUPPORTED=-20` / `CYCLE=-21` / `BAD_SCHEME=-22` /
  `OVERFLOW=-23`（lead 已加）。
- `:403-421` `GnMemMappedSub` 布局常量：`MAPPED_SUB_BYTES=64`、`ALIGN=8`、
  kind@0 flags@4 block_id@8 sub_index@12 sub_offset@16 sub_length@24 source_base@32
  source_space_id@40 mapping_scheme@44 length_bits@48 reserved@56；
  `MAPPED_KIND_BIT_MAPPED=0`、`MAPPED_KIND_BYTE_MAPPED=1`、`MAPPED_FLAG_LENGTH_BITS=1`。
- `:560-565` 字段；`:692-714` 六个 `NativeDll.bind`：`gn_mem_mapped_scheme_encode`、
  `gn_mem_mapped_register(BM, ADDRESS, i32)`、`gn_mem_mapped_resolve`、`gn_mem_mapped_unmap`、
  `gn_mem_mapped_get`、`gn_mem_mapped_put`。`gn_mem_sub_block_plan_mapped` 未绑定（壳侧未用）。
- `:918-923` `public record MappedSub(kind, flags, blockId, subIndex, subOffset, subLength,
  sourceBase, sourceSpaceId, mappingScheme, lengthBits)`。
- `:1086-1156` `setMappedSubs(long manager, MappedSub[] subs)`：64B/条小端编组（未对齐
  `JAVA_INT_UNALIGNED`/`JAVA_LONG_UNALIGNED`，`Arena.ofConfined`），调用
  `gn_mem_mapped_register`；空数组传 `NULL,0`（内核会清**整句柄**注册，壳侧不得对非 mapped 块
  调用——`pushNativeMappedSubs` 在 `mapped.isEmpty()` 时直接返回）。
- `:2620-2629` `describe(int)` 的 `-20..-23` 文案（lead 已加，此处保留）。

`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java`：

- `:519/:527` `rejectMappedRead/Write` → 改为 `rejectMappedSideState(op)`（`:531-540`）：
  `!isMapped() || !switchOn || oracle` 直接放行；否则 `nativeUnusable || mgr==0 ||
  getNativeView()==null` 时抛 `mappedFailure(op, GN_MEM_MAPPED_UNSUPPORTED)`。
  `mappedFailure`（`:542-546`）消息
  `"T1: mapped sub-block <op> is not served by the native memory runtime (gn_mem code <code>: <describe>)"`。
- `:657-673` `isNativeReadAvailable`：映射块不再强制 Java；mapped 仅在
  `isMappedOracleForTests()` 时强制 Java（测试位），其余按 `nativeUnusable/switchOn/mgr/view`
  决定。
- `:693-714` `canRouteToNative`：mapped 子块不再 `return false`；只剩
  `!subBlock.isMapped() && !subBlock.isInitialized()` 与 FileBytes 无链窗拒绝。
- `:752-792` `readNative`：镜像推送失败 / `-12` GAP / 其他负码时，对 mapped 块一律抛
  `mappedFailure("read", code)`（-12 不再静默回 Java，也不出现对已注册块）；`:765-767`
  先 `memMap.ensureMappedSourceImages(this)`，失败抛 `-20`。
- `:849-907` `storeSingleBlockNative`：`view==null||mgr==0||nativeUnusable` 对 mapped 抛
  `mappedFailure("write", -20)`（`:854-862`）；镜像推送失败 mapped → `mappedFailure("write", lastError)`；
  `-12` 仍保留 uninitialized 文案（`touchesUninitialized`），mapped → `mappedFailure("write", count)`；
  其他负码 mapped → `mappedFailure("write", count)`（`:899-903`）；恢复前该分支落到
  `IllegalStateException`，缺失源 `-13` 时会漏成非 mapped 显式失败（日志 `logs/c5d-test2.log`）。
- `:986-1007` `pushNativeImage`：镜像 push 成功后即 `pushNativeMappedSubs(view, mgr, blockId,
  subs)`（`:1006`）。`put_image`/`detach` 会清该块记录，因此每次 attach/reload 都重推。
- `:1168-1195` `pushNativeMappedSubs`：按 `subBlocks` 顺序把 ByteMapped/BitMapped 子块编为
  `MappedSub`：byte = kind 1、flags 0、`getEncodedMappingScheme()`、lengthBits 0；
  bit = kind 0、flags 0、scheme 0、lengthBits = `subBlock.getLength()`；sourceBase =
  `getMappedAddress().getOffset()`，sourceSpaceId = `getMappedAddress().getAddressSpace().getSpaceID()`
  （与既有 `SubSpec` 同一套 space id 转换）。非 mapped 块直接返回（严禁空数组调用 register）。
- `:1352-1357` `isNativeWritePath` 只由 switch/oracle 决定（原本就不含 mapped 门）。
- `:460/:483` putByte(Address)/putBytes(Address) 仍先 `rejectMappedWrite()`；`:594/:614`
  getByte/getBytes 仍先 `rejectMappedRead()`——现为"侧状态缺失才抛"。

`ByteMappedSubMemoryBlock.java`：`:52-63` 新增 `getMappedAddress()`、
`getEncodedMappingScheme()`（`record.getIntValue(SUB_INT_DATA1_COL)`；1:1 存 0 或 129 均原样）。
`BitMappedSubMemoryBlock.java`：`:75-78` 新增 `getMappedAddress()`。

`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java`：

- `:153-158`（原）`rejectMappedSubBlocks()` 已删除；原调用点 `createBitMappedBlock`(原 :1410) /
  `createByteMappedBlock`(原 :1444) / clone(原 :1501) 的调用已撤；创建时序与 fit check 未变。
  Adapter 层测试位回退门保留不动：`MemoryMapDBAdapterV3:211-216`（createBlock 的 MAPPED 分支）、
  `:325-328`（createMappedBlock）：`!isMappedOracleForTests()` 即抛
  `"T1: mapped sub-blocks are not supported in the product runtime (A11/U6)"`。
- `:2003-2010` `getBytes` 的 `GN_CROSS_READ_NOT_SERVED` 分支：已注册 mapped 由内核一次跨块读
  服务（C5c `cross_read_checked`），这里只可能是未注册/无归属；显式抛 `MemoryAccessException`
  带地址文案（不静默回 Java）。`:2022-2049` `getBytesJava` 只在 switch-off
  （`:1941-1946`）、oracle 测试位（`:1947-1952`）、参数窗口错误、索引尚未推送时可达。
- `:2099-2120` 新增 `ensureMappedSourceImages(MemoryBlockDB)` 递归把 mapped 子块的源块镜像
  attach（`visited` 按块 ID，环由内核报 -21 而非壳侧死循环）；`ensureNativeReadImages`
  （`:2061` 起）对 mapped 块调用它；`:2527` 起 `prepareNativeWrite` 对 mapped 块同样调用。
- `:874-902` `checkMemoryWriteMappedBlock`（既有）继续在壳侧递归源块做写检查（OQ-10：写检查
  留壳、内核只纯函数）；`prepareNativeWrite` 的 mapped 无条件拒写与 `block.isMapped()` 分支
  已移除，改为对所有块 `checkMemoryWrite(block, ...)`（`:2527-2560` 区域）。
- `:2445-2453` `setBytes` 的 `GN_CROSS_WRITE_NOT_SERVED` 文案同步（未注册/无归属显式失败）。

## 2. 语义要点

- switch on（`nativeMem.enabled=true`）且 oracle=false：mapped 读/写在
  `isNativeReadAvailable`/`canRouteToNative` 放行后经 `gn_mem_get_into`/`gn_mem_put_into`
  （单块）与 `gn_mem_get_bytes_at`/`gn_mem_put_bytes_at`（跨块）由内核服务，源块镜像由
  `ensureMappedSourceImages` 递归 attach，mapped 记录随每次 `pushNativeImage` 重推。
- switch off（默认）：`isNativeReadAvailable`/`isNativeWritePath` 为 false，走既有 Java 路径；
  `getBytes` 走 `getBytesJava`；与基线一致（`MappedBlockExplicitFailureTest` 两态均验）。
- oracle 测试位 true：mapped 强制 Java（`isNativeReadAvailable` :667、`getBytes` :1947），
  测试树用 Java 走 mapped。
- 负码到壳的映射：`-12`（单块 `get_into`/`put_into`）对 mapped 视为侧状态缺失，抛带码含义的
  `MemoryAccessException`（单块），跨块 `NOT_SERVED` 抛 `MemoryAccessException` 带地址；
  `-13`（缺源，壳体 `mappedFailure`）、`-21/-22/-23`（环/非法 scheme/越界）一律显式抛，不吞。
- 创建路径：`MemoryMapDB` 不再无条件拒 mapped 建块；adapter 的测试位回退门仍在，默认
  oracle=false 下 adapter 仍拒 API 建档（A11 回退守卫保留），从库加载已有 mapped 块不受影响。
- 写路径：`putByte/putBytes` 的 mapped 拒绝已由 `rejectMappedWrite` 的侧状态判定替代；
  `prepareNativeWrite` 不再对 mapped 特判，`checkMemoryWrite` 仍先于内核写执行。
- 内核侧空数组语义：`gn_mem_mapped_register` count=0 清整句柄；壳体只在 mapped 块且有 mapped
  子块时调用，且一次推送该块全部 mapped 子块。

## 3. 测试（红 → 绿）

新增/改动的测试：
- `MappedBlockExplicitFailureTest.java`（重写，:116-247）：创建仍拒（sw 两态断言
  `UnsupportedOperationException` 文案 UNSUPPORTED）；读/写 switch-off 与 switch-on 均得 Java
  结果（switch-on 断言 native 计数增量）；**新增** `testMappedBlockWithMissingSourceFailsExplicitly`
  （源缺失 mapped 块，读抛 `MemoryAccessException` READ_DENIED + `-13` describe 文本；
  写抛 WRITE_DENIED + `-13`）；`testNormalBufferReadWriteStillWorks` 保留。
- `MemoryBlockNativeReadTest.java`（:593-625）：`testNotServedFailsExplicitlyInsteadOfResumingJava`
  改为 `testMappedRunIsServedByKernel`（已注册 mapped 与初始化块同一窗口一次内核读，结果为
  源字节）。
- `CrossBlockWriteNativeTest.java`（:323-365 W5、:411-455 W8）：W5
  `testWriteToMappedBlockFailsExplicitly` → `testWriteAcrossMappedBlockIsServed`（跨入 mapped
  块写落地到源块；mapped 头的写入落地源块）；W8 1:1 byte-mapped split 后源地址写、mapped 地址
  写都经内核；`MAPPED_DENIED` 常量删除。
- `MemoryBlockNativeDifferentialTest.java`（:1004-1047）：模型注释与
  `isInitializedKernelSpan` 只排除 `KIND_UNINITIALIZED`（mapped 由内核服务）；该测试在
  **基线（stash 主改动后）即** 2 failures（`logs/c5d-baseline.log`：3 tests, 2 failed：
  `testFileBytesSpanTooSmallToBeServedIsNotRouted`、`testRandomReadsAgreeWithTheJavaPath`），
  改后仍同 2 failures（`logs/c5d-diff.log`），非本单元引入；FileBytes-live 计数模型陈旧，
  见 §5。
- `Ghidra/Framework/DB/src/test/java/db/NativeMemoryViewTest.java`：`testTryLoadAcceptsAbiMinorFive`
  → `testTryLoadAcceptsAbiMinorSix`（0x0001_0006；lead 的 ABI bump 后该断言原失败，已修）。

命令（均带 `-I docs/programdb/tools/native-mem.init.gradle`，offline）：
- `.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests ghidra.program.database.mem.MappedBlockExplicitFailureTest --tests ghidra.program.database.mem.MemoryBlockNativeReadTest --tests ghidra.program.database.mem.CrossBlockWriteNativeTest --tests ghidra.program.database.mem.MemBlockDBTest --tests ghidra.program.database.mem.MemoryMapStructureNativeTest --tests ghidra.program.database.mem.MemoryBlockNativeOutcomeTest`
  （`logs/c5d-test-final.log`，Gradle exit=0）
- `... :DB:test --tests db.NativeMemoryViewTest --tests db.NativeMemoryViewBindingTest`
  （`logs/c5d-db2.log`，exit=0）
- `... :SoftwareModeling:test --tests ghidra.program.database.mem.MemoryBlockNativeDifferentialTest`
  （`logs/c5d-diff.log`，exit=0）

XML 四元组（tests/failures/errors/skipped）：

| XML | tests | failures | errors | skipped |
|---|---|---|---|---|
| `ghidra.program.database.mem.MappedBlockExplicitFailureTest` | 5 | 0 | 0 | 0 |
| `ghidra.program.database.mem.MemoryBlockNativeReadTest` | 14 | 0 | 0 | 0 |
| `ghidra.program.database.mem.CrossBlockWriteNativeTest` | 8 | 0 | 0 | 0 |
| `ghidra.program.database.mem.MemBlockDBTest` | 37 | 0 | 0 | 0 |
| `ghidra.program.database.mem.MemoryMapStructureNativeTest` | 6 | 0 | 0 | 0 |
| `ghidra.program.database.mem.MemoryBlockNativeOutcomeTest` | 5 | 0 | 0 | 0 |
| `db.NativeMemoryViewTest` | 14 | 0 | 0 | 0 |
| `db.NativeMemoryViewBindingTest` | 2 | 0 | 0 | 0 |
| `ghidra.program.database.mem.MemoryBlockNativeDifferentialTest` | 3 | 2 | 0 | 0（基线同 2） |

红相依据：改动前（lead 的 `NativeMemoryView` 常量在位、守卫未解）`MappedBlockExplicitFailureTest`
为 5 tests / 0 fail（守卫口径），`MemoryBlockNativeReadTest` 等绿；解锁后 mapped 读/写走
内核。缺失源 `-13` 用例曾在 `logs/c5d-test2.log` 红（写落到 `IllegalStateException`），按
§1 `storeSingleBlockNative` 修复后绿（`logs/c5d-test4.log`）。

## 4. 门禁

- 改动前（工作树仅 lead 的 NativeMemoryView 常量/describe）与全部步骤之后各跑一次：
  `powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1`
  → `RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`，exit=0。脚本未改；
  脚本重写的 `docs/programdb/evidence/l1-mem/20261207-filebytes-native-gate/mapped-gate.json` 仅
  `timestamp` 变化，已 `git checkout --` 复原。
- 未触及 `docs/programdb/tools/check-l1-mem-mapped-zero.ps1`、`mappedOracleForTests=false`（:108）、
  `ghidra.db.nativeMem.enabled` 默认值（`MemoryMapDB` 构造读取的系统属性，未改）。
- 未 commit。

## 5. 未做 / 遗留 / 待 lead 裁定

- **`gn_mem_sub_block_plan_mapped` 未绑定**：壳侧目前只 `pushNativeImage` 的 `SubSpec` 走
  既有 plan 路径，mapped 结构操作（split/join 等）由 C5b/C4 的既有通道；若 C5e 需要壳侧调用
  mapped planner，再在 `NativeMemoryView` 补绑定（`gn_mem_sub_block_plan_mapped` 签名见
  `ghidra_native_db.h:2694`）。
- **adapter 测试位回退门未动**：`MemoryMapDBAdapterV3:211-216` 与 `:325-328` 仍以
  `!isMappedOracleForTests()` 抛 `UnsupportedOperationException("... A11/U6")`，因此默认
  oracle=false 下 API 建 mapped 块仍被拒（加载库中已有 mapped 块不受影响）。设计 §4.3 步 4 写
  「仅保留测试位保护语义」——保留位置在 adapter；若 lead 期望 product 路径新建 mapped 块，
  需要改这个判定（本单元未越权改）。
- **`MemoryBlockNativeDifferentialTest` 2 failures 为基线既有**（`logs/c5d-baseline.log` 同 2 例；
  模型期望 10209 / 实测 18972，`testFileBytesSpanTooSmallToBeServedIsNotRouted` 期望 0 / 实测
  29）；本次只把 mapped 的模型谓词改成「mapped 可路由」以对齐 C5d，不修 FileBytes-live 模型，
  请 lead 裁定归属（C5e/单列）。
- **`MemoryBlockNativeDifferentialTest` 的 `testBitMappedSpanPastZeroReadsItsOwnWindow` 仍绿**；
  **`MemoryBlockNativeReadTest` 原 NOT_SERVED 显式失败用例已改为内核服务绿**，未在库中找到其余
  依赖旧 NOT_SERVED 文案的壳侧测试（grep `A11/U6`、`mapped sub-block ... not served` 只剩
  adapter 与重写后的测试常量）。
- **`getBytesJava` 仍可达于 switch-off（product 默认）路径**（`:1941-1946`）：这是 lead
  要求的「开关关闭行为与基线一致（Java 正常服务 mapped）」；设计 §4.3 步 5 的「仅测试树可达」
  按「switch-on 产品路不回落」理解（oracle 测试位 :1947 与 switch-off 是仅有的入口）。如需
  严格只测试树可达，需改 switch-off 语义，属裁定项。
- 未提交、未改闸门脚本、未改 DLL/ABI（lead 已重建 DLL：sha256
  333a608c…87ef，live=0x10006）。
- `MappedBlockExplicitFailureTest` 的创建拒断言仍匹配 adapter 的 `A11/U6` 文案（该处未改）；
  `testMappedCreationFailsWithoutWritingRows` 保持原期望（默认 oracle=false → 拒）。
- 测试中 `MemoryMapDB.setMappedOracleForTests(true/false)` 的成对使用沿用既有风格；
  未改 `mappedOracleForTests` 默认值。
