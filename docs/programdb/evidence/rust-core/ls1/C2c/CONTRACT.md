# LS-1 C2c 壳侧收口契约（A1 跨块读下沉）

> 状态：**已收口**（2026-12-16）。内核侧由子代理 `c2c-kernel` 交付（提交 `c34b412d62`）；
> Java 壳侧与收口由 lead 完成。依据 `docs/programdb/design/t1-ls1-c2-fallback-disposition-design.md`
> §2 A1（`getBytesJava` 跨块读循环）、§3 C2c、§5 D-3/D-5（DA187），以及 DA186 Q2=a 的 C4
> 1:1 ByteMapped split 语义。

## Kernel contract

- `gn_mem_get_bytes_at` keeps the existing 32-byte `GnCrossReadResult` layout and
  returns `GN_OK` for loop outcomes. No ABI bump, no added export, no struct
  layout change, no C header change in this unit.
- `native/ghidra-native/src/db/ffi_mem.rs:1631` appends the public macro-equivalent
  status `GN_CROSS_READ_UNINITIALIZED = 4`. Status 4 is distinct from
  `READ_NO_BYTES = 1` and `READ_NOT_SERVED = 2`.
- A block whose **first** sub-block is Uninitialized keeps the existing silent
  short-read behavior; status 4 is for a block-interior Uninitialized span in an
  otherwise initialized block. This preserves the Java oracle's chunk loop:
  sub-blocks before the first Uninitialized byte are valid output, then
  `UninitializedSubMemoryBlock.getBytes` throws.
- On status 4: `count` is the initialized prefix copied before the first
  Uninitialized byte; `end_addr` is that byte's address, i.e. the current loop
  address advanced by `count` bytes of the current block window; `reserved` is
  `[0, 0]`; `rc = GN_OK`. If the request starts on the Uninitialized span,
  `count = 0` and `end_addr = start_offset`.
- A Buffer-only read of the same attached block still returns `READ_OK = 0`,
  with its bytes and `end_addr` unchanged. No byte of an Uninitialized span is
  zero-filled by this path.

## Tests and evidence

- Target suite: `native/ghidra-native/tests/mem_crossblock_read_no_jvm.rs`,
  now 24 tests: the original 21 plus
  `r8c_buffer_then_block_interior_uninitialized_returns_status_4`,
  `r8d_single_byte_request_hits_block_interior_uninitialized_without_partial_read`,
  `r8e_buffer_read_through_the_same_block_stays_ok`.
- `cargo fmt --manifest-path native/ghidra-native/Cargo.toml`: clean.
- `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_crossblock_read_no_jvm`:
  24 passed, 0 failed (`logs/c2c-kernel-green.log`).
- `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml`:
  858 passed across 26 suites, 0 failed; largest lib suite 634 passed
  (`logs/c2c-kernel-regression.log`).
- RED state before implementation is preserved in `logs/c2c-kernel-red.log`:
  22 passed, 2 failed (status 4 expectations on r8c/r8d).

## Out of scope / risks for lead

- Java shell wiring: **done by lead** (see §3 below).
- `native/ghidra-native/include/ghidra_native_db.h`: **done by lead** — appended
  `GN_CROSS_READ_UNINITIALIZED 4` and amended the `NOT_SERVED` comment to say the
  shell no longer re-runs the remainder (no export/layout change; `check-header-exports.ps1`
  PASS declarations=298 exports=298).
- FileBytes-live mirroring and any D-1 ABI change were not needed for this
  unit; no deviation was found and no new export was added.
- Residual edge case: `read_block_into` still plans the whole requested window
  before truncating at the first Uninitialized span. A FileBytes span after that
  span can therefore still be counted in `file_bytes_hits`, and a mapped /
  unrouted span later in the same window is rejected by `plan_read` before
  status 4 can win. The C2c tests cover the design's Buffer+Uninitialized shape;
  C2d/lead should decide whether that precedence/accounting needs tightening.
- Other modified/untracked files observed in `git status` were pre-existing and
  were not touched by this task. No commit was made; design/decision docs were
  not modified.

## 3 Java 壳侧落点（lead，2026-12-16）

- `NativeMemoryView.java`：新增公共常量 `GN_CROSS_READ_UNINITIALIZED=4`（紧邻
  `GN_CROSS_READ_OK/NO_BYTES/NOT_SERVED/INTERNAL`）；`getBytesAt` wrapper 不变（返回
  `CrossReadResult(status,endAddr,count)`）。
- `MemoryMapDB.getBytes(Address, byte[], int, int)`（开关开路径，`:1862` 起）：
  - 开关关（`!nativeMemEnabled`）→ `getBytesJava`（历史 Java walk，字节等价）；
  - 测试树 mapped oracle 模式（`isMappedOracleForTests()`）→ `getBytesJava`（仅测试树；
    产品 flag 恒 false，DA187 D-5）；
  - `size<=0` → 0；目标数组越界/`dest==null`/`dIndex<0` → 交 `getBytesJava` 保持历史异常
    形态（本次即靠此分支让「太短的 dest」抛 `IndexOutOfBoundsException`）；
  - 未 push 索引（`manager==0 || view==null || pushed<0`）→ `getBytesJava`（与 C2a USE_JAVA
    同口径的初始化场景）；
  - `nativeCrossReadUnusable` / 代际不等 → 显式 `IllegalStateException`；
  - `ensureNativeReadImages(addr,size)` 失败 → 显式 `IllegalStateException`；
  - `view.getBytesAt(...)` 结果 `null` → latch + 显式 `IllegalStateException`；
  - `GN_CROSS_READ_OK(0)` → `count`；`NO_BYTES(1)` → `MemoryAccessException("Unable to read bytes at "
    + endAddr)`；`UNINITIALIZED(4)` → `MemoryAccessException("Attempted to read from uninitialized block")`；
    `NOT_SERVED(2)` → **不再恢复 Java 循环**，`MemoryAccessException("T1: mapped sub-block read is not
    served by the native memory runtime")`（DA187 D-5，待 C5 接内核）；其余状态 → latch + 显式失败；
  - 每次内核往返 `nativeCrossReads.incrementAndGet()`（OK/NO_BYTES/UNINITIALIZED/NOT_SERVED）。
- `getBytesJava` 为原 `getBytes` 循环的原样提取（私有），并加 DA186 Q1=a 注释。
- `MemoryBlockNativeReadTest`：
  - `testNotServedResumesFromEndAddr` 改写为 `testNotServedFailsExplicitlyInsteadOfResumingJava`
    （mapped 块由 oracle 标志包住 create，flag 复位后 `mem.getBytes` 显式失败、内核计数 +1、
    内核探针 status=NOT_SERVED/endAddr=首 mapped 地址、无 fallback warning）；
  - 新增 `testMidBlockUninitializedThrowsSameAsOracle`（Buffer+块内 Uninitialized：显式抛同文
    `MemoryAccessException`，先 `getBytes` 任何字节让 Java 侧/镜像建立；内核 xml 14 例）。
- `MemoryMapStructureNativeTest`（C4 对齐）：旧 `testByteMappedOneToOneSplitRefused` 改为
  `testByteMappedOneToOneSplitMatchesOracle`（native/ oracle 双环境 both split 1:1 byte-mapped
  block，`structureState` 逐行对拍）；新增 `testByteMappedNonOneToOneSplitRefused`（scheme 1:2
  仍 `IllegalArgumentException` 且行不变）。XML 5/0/0/0。
- 测试树适配：`db.NativeMemoryViewTest.testTryLoadAcceptsAbiMinorTwo` → `testTryLoadAcceptsAbiMinorThree`
  （E2/DA182 已把 ABI 升到 `0x0001_0003`，该断言未同步；`DLL abi=0x10003`）。

## 4 证据（`docs/programdb/evidence/rust-core/ls1/C2c/logs/`）

- `c2c-kernel-red.log` / `c2c-kernel-green.log` / `c2c-kernel-regression.log`：内核侧
  （24/24 目标用例、全量 858 passed / 26 suites）。
- `c2c-green.log`：`MemoryBlockNativeReadTest` **tests=14 failures=0 errors=0 skipped=0**；
  `c2c-structure.log`：`MemoryMapStructureNativeTest` **tests=5 failures=0 errors=0 skipped=0**。
- `c2c-regression.log`（命令：`:SoftwareModeling:test` 11 类 + `:DB:test` 3 类，带
  `-I docs/programdb/tools/native-mem.init.gradle`）：
  - `FileBytesWritePathTest` 6/0/0/0、`MappedBlockExplicitFailureTest` 4/0/0/0、`MemBlockDBTest`
    37/0/0/0、`MemoryBlockNativeReadTest` 14/0/0/0、`MemoryBlockRecordDiffTest` 7/0/0/0、
    `MemoryEventDispatchNativeTest` 3/0/0/0、`MemoryMapAddressIndexNativeTest` 5/0/0/0、
    `MemoryMapStructureNativeTest` 5/0/0/0、`NativeCodeEventWiringTest` 5/0/0/0、
    `NativeEventDispatcherTest` 4/0/0/0、`NativeMemoryViewBindingTest` 2/0/0/0、
    `NativeMemoryViewEventDetailTest` 4/0/0/0；
  - `db.NativeMemoryViewTest` 首次 14 例 1 失败（旧 AbiMinorTwo），修后
    `c2c-dbview.log`：**tests=14 failures=0 errors=0 skipped=0**；
  - `MemoryBlockNativeDifferentialTest` 3 例 1 失败（`testRandomReadsAgreeWithTheJavaPath`：
    round=0 块首即 byte-mapped 的块，在 U6/A11 产品口径下 `MemoryBlockDB.getBytes` 先
    `rejectMappedRead()` → 期望 `IndexOutOfBoundsException` 的 dest-too-short 子用例得到
    `MemoryAccessException`）。该测试自 U6 起未再入回归集，属 **A11 落地的既存陈旧测试**
    （与本单元无关），本轮不擅自改其 oracle 模型，登记为后续（C5/薄壳收口时按 A11 产品
    口径重写映射段期望）。
- `check-header-exports.ps1`：declarations=298 exports=298 PASS；`cargo fmt --check`：clean。
- 运行期 DLL `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`
  1863680B sha256=`f42de1433614f16f10d69e101a95846f2f09b2dfc0e3687ca947c9f28a110a1c`（`abi=0x10003`，无 bump）。

## 5 剩余风险 / 边界

- 内核 `NOT_SERVED` 成为显式失败后，mapped 读在产品路径（开关开）报
  `MemoryAccessException` 而不是旧 Java 映射语义；C5 把 mapped sink 到内核后该分支改接
  内核结果。
- 窗口内先 Uninitialized 后 FileBytes/mapped 的优先级/计数残留（见上 §2 最后一条）。
- `MemoryBlockNativeDifferentialTest` 陈旧失败（见 §4）。
