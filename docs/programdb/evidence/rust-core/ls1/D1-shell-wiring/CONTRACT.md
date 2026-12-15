# LS-1 D1 壳接线：证据契约（进行中）

> 状态：**进行中（部分单元已绿）**。本目录由 D1 实施批次维护；设计依据 `docs/programdb/design/t1-ls1-d1-shell-wiring-design.md`。
> 口径：Gradle 退出码不可信；结论一律取 `Ghidra/Framework/DB/build/test-results/test/TEST-*.xml` 与 `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-*.xml` 的 `tests/failures/errors/skipped` 四元组。

## 1 单元进度

| 单元 | 内容 | Java 落点 | 状态 | 红日志 | 绿日志 | 绿阶段 XML 四元组 |
|---|---|---|---|---|---|---|
| 0 | ABI minor 前置（`EXPECTED_MINOR=2`） | `NativeMemoryView.java:98`；`NativeMemoryViewTest` | ✅ 绿 | `logs/unit0-red.log`（tests=1 skipped=1） | `logs/unit0-green.log` | `tests=14 skipped=0 failures=0 errors=0` |
| 1 | ABI 绑定骨架 + 结构体常量 | `NativeMemoryView.java`；`NativeMemoryViewBindingTest` | ✅ 绿 | `logs/unit1-red.log` | `logs/unit1-layout-fix.log` | `tests=2 failures=0 errors=0 skipped=0` |
| 2 | U1 行编解码接线 | `MemoryMapDBAdapterV3.java` | ✅ 绿 | `logs/unit2-run1.log` | `logs/unit2-run5.log` | `tests=7 failures=0 errors=0 skipped=0` |
| 3 | U2 地址索引接线 | `MemoryMapDB.java`/`NativeMemoryView.java` | ✅ 绿 | `logs/unit3-red.log`（tests=3 failures=3，push 临时禁用探针） | `logs/unit3-green.log` | `tests=3 failures=0 errors=0 skipped=0` |
| 4 | U3 跨块读接线 | `MemoryMapDB.getBytes` + `NativeMemoryView.getBytesAt` + `MemoryBlockDB.ensureNativeImage` | ✅ 绿 | `logs/unit4-run1.log`（tests=13 failures=1，非实现缺位红：mapped 代理解禁条件未覆盖读取） | `logs/unit4-green.log` | `tests=13 failures=0 errors=0 skipped=0` |
| 5 | U4 结构操作接线 | `MemoryMapDB.java`/`MemoryBlockDB.java` | 待做 | — | — | — |
| 6 | U5 FileBytes 链接线 | `FileBytesAdapterV0.java`/`FileBytes.java`/`MemoryMapDB.java` | 待做 | — | — | — |
| 7 | U7 事件详情绑定 | `NativeMemoryView.java` + 事件队列绑定 | ✅ 绿 | `logs/unit7-red.log` | `logs/unit7-green.log` | `tests=4 failures=0 errors=0 skipped=0` |
| 8 | U7 事件派发接线 | `MemoryMapDB.java` | 待做 | — | — | — |

## 2 已核实事实（lead 记录）

- `GN_ABI_VERSION = 0x0001_0002`（`native/ghidra-native/src/lib.rs:43`）。单元 0 前 `NativeMemoryView.EXPECTED_MINOR=1` 且精确比较 → `tryLoad()` 返回 null（`NativeMemoryViewTest` 被 `assumeTrue` 跳过：红阶段 XML `tests=1 skipped=1`）；单元 0 改为 2 后 `tests=14 skipped=0 failures=0 errors=0`（`NativeMemoryViewTest` 全绿，含新增 `testTryLoadAcceptsAbiMinorTwo`）。
- 与 U1 设计稿 `:232`「Java 侧版本检查逻辑不改默认」的冲突：本批以单元 0 supersede；ABI append-only 纪律约束内核，不要求 Java 客户端停在旧 minor。
- DLL：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`（1851392B，2026-12-15 14:43:13）由 `cargo build --release` 重新构建并复制，与源码一致（含 U2 五个导出）；`docs/programdb/tools/native-mem.init.gradle` 在测试期写 build-id。
- 不得从 Java 绑定：`gn_mem_struct_image_subs` / `gn_mem_struct_attached_blocks`（`ffi_mem.rs:3273/:3297` 的 `pub(crate)` helper，非公共导出）。


- **结构体布局订正（lead，2026-12-15 14:40）**：`GnMemBlockRowV3` 的 C 头 `ghidra_native_db.h:2020-2031`（与 Rust `row_codec_memory.rs` 的 `#[repr(C)]` 一致）实际布局为 `name ptr@0, name_len i32@8, comments ptr@16, comments_len i32@24, source ptr@32, source_len i32@40, flags u8@44, start_addr i64@48, length i64@56, segment i32@64`，**size 72/align 8**。初版 Java FFM 常量与设计稿 `:102` 误记为 80/`flags@48...segment@72`，导致单元 2 首跑 7/7 失败（DBRecord body 被错位解析：flags=0、start_addr 读成 0x2000000020000000 等）。已订正 `NativeMemoryView.java` 常量与 `NativeMemoryViewBindingTest.testStructLayoutConstantsMatchHeader` 断言（`testSubRowKey...` 等 2 个新增测试与 5 个既有测试此后全绿），并订正设计稿 `t1-ls1-d1-shell-wiring-design.md:102`。复核：`unit1-layout-fix.log` → DB 三类 `14/2/4` 全绿；`unit2-run5.log` → SoftwareModeling `MemoryBlockRecordDiffTest` `tests=7 failures=0 errors=0`。
- **单元 4 落点（lead，2026-12-15 15:47）**：`NativeMemoryView.java` 新增 `CrossReadResult(count,status,endAddr)` record、`GN_CROSS_READ_OK/NO_BYTES/NOT_SERVED/INTERNAL` 常量与 `getBytesAt(manager,spaceId,startOffset,dst,dstOff,size)` wrapper（非法参数或内核状态非 GN_OK 或 `count<0||count>size` → 返回 null 并走 `fail*` 记录；`size==0` 时 out 传 `MemorySegment.NULL`）；`MemoryBlockDB` 新增包内 `ensureNativeImage()`（懒挂载 J-M6 的镜像）；`MemoryMapDB.getBytes` 在 `size>0 && nativeMemEnabled && !nativeCrossReadUnusable && view.addrIndexGeneration(manager)==nativeAddrIndexGeneration && ensureNativeReadImages(addr,size)` 时走一次 `view.getBytesAt(...)`：`OK` 返回 count；`NO_BYTES` 抛与 Java 同型同文的 `MemoryAccessException`（地址由 `result.endAddr()` 经既有 `AddressSpace` 还原）；`NOT_SERVED` 从 `result.endAddr()` 恢复 Java 循环 `getBytesJava(...)`；记一次 `nativeCrossReads`；wrapper 返回 null 或未知状态 → `latchNativeCrossReadUnusable()`（每轮索引 push/失效后重置，只记一次 fallback warning）；原循环原样抽为私有 `getBytesJava`。测试 `MemoryBlockNativeReadTest` 新增 3 例（`testCrossBlockReadMatchesJavaLoop`、`testNoBytesThrowsSameMemoryAccessException`、`testNotServedResumesFromEndAddr`），`@Before` 重置 `MemoryMapDB.resetNativeCrossReads()`。调试记录：`unit4-run1.log`（testNotServed 因 mapped oracle 标志只在创建期置位、读取期被 `rejectMappedRead` 拒绝 → 改为整段 try/finally 保持置位）；`unit4-run2.log`（计数器 2 而非 1：mapped 源地址读取本身也是一次内核跨块读 → 断言改为 delta>0）；`unit4-run3.log`（直接内核探针用 spaceId 0 得到 NO_BYTES → 改用 `addr(...).getAddressSpace().getSpaceID()`）。全类 13/13 绿（`logs/unit4-green.log`，XML `tests=13 failures=0 errors=0 skipped=0`）；回归 `db.NativeMemoryViewTest` 14/14、`MemBlockDBTest` 37/37（`logs/unit4-regression.log`）。
- **偏差记录（单元 4）**：设计稿 §1.4 写“开关打开且 `view != null` 时一次 downcall 替代整个循环”；实现额外加了索引代际相等检查（防止读到过期索引）、窗口内块镜像预挂载（内核仅在镜像已 attach 时才能读取块，属壳侧簿记，不重写块间遍历）与 ABI 级失败的一次性 latch 回退（O7）。三者均不改变 oracle 语义。（`Ghidra/Framework/DB/build/test-results/test` 仅留最近一次运行）；上表四元组以对应 `logs/unit*-green.log` 与当时 XML 读取为准。
- `MemoryMapDB.(boolean)` 的 native 开关在**构造时采样一次**（`MemoryMapDB.java:174-191` `sampleNativeMemSwitch`）；`open(true)` 后 `clearProperty` 不影响已建实例的 native 路径（单元 2 测试依赖该语义）。
- **单元 3 落点（lead，2026-12-15 15:13）**：`NativeMemoryView.java` 新增 `AddrBlockDesc`/`AddrBlockHit`/`AddrRange` 三个 record 与 `setAddrIndex`/`findBlock`/`addrSetRanges`/`addrIndexGeneration`/`invalidateCache` 五个 wrapper（布局常量已在单元 1 就位）；`MemoryMapDB.java` 在 `initializeBlocks()` 末尾 `pushNativeAddrIndex()`（开关开 + manager 非 0 + 内核视图可用时，用 `getID()`/`getStart()`/`getSize()`/space id/权限/`isMapped`/`isInitialized` 组装描述符，flags bit2 恒 0 因 `GenericAddress.compareTo` 无符号；按 (space_id, base_offset) 无符号序排序后 push，成功后记录 `nativeAddrIndexGeneration`），`getBlockDB()` 在 `lastBlock` 快速路径后走 `getBlockDBNative()`（push 代际与内核代际不等或 find 期间代际移动 → 返回 null 交回 Java 二分；`found=0` 也交回 Java 返回 null；命中 `block_id` 按 `blocks` 的 `getID()` 还原），`invalidateCache(boolean)` 先 `invalidateNativeAddrIndex(all)` 再 `reloadAll()`（reload 内 `initializeBlocks()` 重推）。新增测试 `MemoryMapAddressIndexNativeTest`（SoftwareModeling）：`testFindBlockMatchesJavaBinarySearch`（15 个探针含块首/块尾/间隙/邻接，3 段 coalesced ranges 核对）、`testInvalidateCacheForcesRepush`（代际前进 + 重新可查 + 间隙 miss 仍走内核计数）、`testGenerationDetectsTornView`（外来 push 把 b 区间指向 a 的 block_id，内核 find 确认返回 a，但 `getBlock(0x6010)` 必须回退 Java 得 "b"；invalidate+reload 后内核恢复可用）。添加 `MemoryMapDB.getNativeAddrLookups()/resetNativeAddrLookups()` 测试计数（同 `getMemFallbackWarnings` 风格）。回归：`MemBlockDBTest`（init gradle 下开关为开）`tests=37 failures=0 errors=0 skipped=0`，`logs/unit3-regression.log`。
## 3 剩余债务（本批不改）

- D2–D7 见 `docs/programdb/evidence/rust-core/ls1/CONTRACT.md` §4。
