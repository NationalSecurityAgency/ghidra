# T1 LS-1 C2d-shell — Java 壳接线 + ABI minor bump 证据 / CONTRACT

- 日期：2026-12-16
- 任务来源：lead 分派（T1 LS-1 收口；内核侧已提交 `b3e78f9e09`）。
- 结论：FileBytes-live（wire kind 6）已在 Java 壳/ABI 层接好；红→绿→定向回归→8 类回归全部通过；未做任何 git 写操作（commit/stage/checkout/reset/stash/restore），原有 untracked 噪声未触碰。

## 1. 范围

- Java 产品代码：`FileBytesSubMemoryBlock`、`MemoryBlockDB`、`MemoryMapDB`、`FileBytes`、`FileBytesAdapter`、`NativeMemoryView`。
- Java 测试：`FileBytesWritePathTest`（新增一个红-绿用例）、`MemoryBlockNativeReadTest`（按 C2d 新语义更新旧断言）、`NativeMemoryViewTest`（ABI minor 字面量）。
- Rust/头文件：`native/ghidra-native/src/lib.rs`（`GN_ABI_VERSION` + 单测）、`native/ghidra-native/include/ghidra_native_db.h`（ABI 注释）。
- 重建并替换 DLL，跑 header/export 检查、Rust lib test、cargo fmt。
- 证据：本目录 `CONTRACT.md` 与 `logs/`。
- 未做且禁止：内核 `mem.rs`/`ffi_mem.rs` 逻辑、C2d 内核 CONTRACT、默认开关/gradle 属性/schema/WAL/第二写者变更、任何 git 写命令。C2d 内核 CONTRACT 保持原样。

## 2. 接线与 ABI 影响

- `getNativeSegments()`：未写层仍 emit kind 4（`MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES`）；已写层（`isShadowSparse(layer) == false`）emit `NativeMemoryView.SUB_KIND_FILE_BYTES_LIVE`（kind 6），`chain_id`/`chain_base`（层内偏移）/`byte_len`/`block_offset` 与原有算法相同。null 仅保留给真正不可描述的 span（非法 layer count/size、file offset 越界、offset+len 超出文件、layer 索引越界）。
- `pushNativeFileBytesChains()`：kind 4 与 kind 6 的 segment 都计入 `usedOriginals`，确保只被 live segment 使用的层也推送 `GnMemFileBytesChain`。记录仍在 image attach 后推送；`canRouteToNative()` 仍以 `getNativeSegments()==null` 计 `fileBytesSkipped`，故新语义只影响真 null。
- 必要的失效通知：FileBytes 的 layered `putByte`/`putBytes` 写完后通过 `FileBytesAdapter.fileBytesModified(FileBytes)` → `MemoryMapDB.fileBytesModified` → `MemoryBlockDB.markNativeImageDirtyForFileBytes()` 把附着 image 标脏；下一次 native 读重推 image，使已写层以 kind 6 重出。该写路径已持有 memory-map 锁，通知只改 volatile 标志，不再取锁。
- ABI：`GN_ABI_VERSION` 与 `NativeMemoryView.EXPECTED_MINOR` 由 minor 3 → 4（`0x0001_0003` → `0x0001_0004`），头文件 ABI 注释、`NativeMemoryView` 类注释与 `NativeMemoryViewTest` 对应字面量同步；kernel ABI 单测改为 `abi_version_is_v1_4`。无新增导出、无结构体变化。

## 3. 改动文件与关键行（工作树 diff 行号）

| 文件 | 行段 | 内容 |
| --- | --- | --- |
| `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java` | :100-105、:138-148、:151-161、:747-750 | doc minor 4、`EXPECTED_MINOR = 4`、`SUB_KIND_UNROUTED` 注释修正、新增 `SUB_KIND_FILE_BYTES_LIVE = 6`、`SubSpec` wire 文档 |
| `Ghidra/Framework/DB/src/test/java/db/NativeMemoryViewTest.java` | :114-121 | `testTryLoadAcceptsAbiMinorFour`，期望 `0x0001_0004` |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytesSubMemoryBlock.java` | :23、:51-56、:76-91 | import `NativeMemoryView`；文档；删除“任一层已写即 null”；按层发 kind 4/6 |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java` | :961-964、:1070-1071、:1085-1086、:1145-1153 | reload 注释；chain 收集含 kind 6；`markNativeImageDirtyForFileBytes()` |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java` | :200、:218-236 | production ctor 与 `init()` 绑定 `fileBytesAdapter.memMap = this`；`fileBytesModified` 逐 block 标脏 |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytes.java` | :301、:370 | layered `putByte` / `putBytes` 后发修改通知 |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/FileBytesAdapter.java` | :141-152 | `void fileBytesModified(FileBytes fileBytes)` |
| `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/FileBytesWritePathTest.java` | :448-503、:294-303、:587-599 等 | 新测试 `testWrittenLayerIsServedNativelyAcrossBlocks`；detach 后显式重 attach；地址索引刷新 |
| `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryBlockNativeReadTest.java` | :224-339、:375-378 | 按 C2d kind 6 语义更新 3 个旧断言/计数（其中 `testFileBytesSpanIsNotServedOnceItHasBeenWritten` → `testFileBytesSpanIsServedOnceItHasBeenWritten`、`testSmallFileBytesAreNeverServed` → `testSmallFileBytesAreServedFromLayeredChain`） |
| `native/ghidra-native/src/lib.rs` | :7、:16-18、:52-55、:136-137 | `GN_ABI_VERSION: u32 = 0x0001_0004`、注释、单测 `abi_version_is_v1_4` |
| `native/ghidra-native/include/ghidra_native_db.h` | :2491-2494 | ABI minor 4 注释 |
| DLL（构建产物） | `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` | 唯一发现的 DLL 拷贝路径；已用新 DLL 替换 |
| 证据 | `docs/programdb/evidence/rust-core/ls1/C2d-shell/CONTRACT.md` + `logs/` | 本文件与 red/green/native-read/regression/native-view 日志 |

## 4. 红 / 绿 / 回归 / 静态检查

所有 Java gradle 命令统一：`.\\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle ...`；以 `build/test-results/test/TEST-<FQCN>.xml` 的 `tests/failures/errors/skipped` 判定（gradle exit 不可靠，`ignoreFailures=true`）。

- **RED**（接线前，仅新测试失败）：`FileBytesWritePathTest` → `tests=7 failures=1 errors=0 skipped=0`；失败用例 `testWrittenLayerIsServedNativelyAcrossBlocks`。日志：`logs/c2d-shell-red.log`。
- **GREEN**（接线后）：`FileBytesWritePathTest` → `tests=7 failures=0 errors=0 skipped=0`。日志：`logs/c2d-shell-green.log`。
- **定向回归**：`MemoryBlockNativeReadTest` → `tests=14 failures=0 errors=0 skipped=0`。日志：`logs/c2d-shell-native-read.log`。
- **最终 8 类回归**（一次 gradle 调用，日志 `logs/c2d-shell-regression.log`，gradle exit 0）：
  - `ghidra.program.database.mem.FileBytesWritePathTest` — tests=7 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryBlockNativeReadTest` — tests=14 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryMapStructureNativeTest` — tests=6 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryEventDispatchNativeTest` — tests=4 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryMapAddressIndexNativeTest` — tests=5 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MappedBlockExplicitFailureTest` — tests=4 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemoryBlockRecordDiffTest` — tests=7 failures=0 errors=0 skipped=0
  - `ghidra.program.database.mem.MemBlockDBTest` — tests=37 failures=0 errors=0 skipped=0
- **Rust 单测**：`cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --lib abi_version_is_v1_4` → `1 passed; 0 failed`（既有 155 条 warning，无新增）。
- **ABI Java 单测**：`:DB:test --tests db.NativeMemoryViewTest`（带 `native-mem.init.gradle`，日志 `logs/c2d-shell-native-view.log`）→ `tests=14 failures=0 errors=0 skipped=0`（不带 init 脚本时会因 native 开关关闭而整体 skip，属预期）。
- **fmt**：`cargo fmt --manifest-path native/ghidra-native/Cargo.toml --check` → exit 0，无 diff。
- **header/export**：`powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-header-exports.ps1` → `declarations=298 exports=298`、`RESULT PASS: every export is declared and every declaration is exported`、exit 0。

DLL：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`，size 1,865,216 bytes，SHA256 `C422A4FCFBA5B3532B888A77C5077E2131F61F4FFC9CF988969D2D3496565CDC`（grep 全 Ghidra 树只有这一处拷贝；构建日志确认 minor `0x10004` 且同 hash）。

## 5. 旧断言为何需要更新（非弱化）

- `MemoryBlockNativeReadTest` 原先有 3 处基于“FileBytes 永不入核”的旧语义：written layer 的 hit 不增、小文件 span 不入投影、三态混排中 FileBytes 不投影。C2d 内核将 kind 6 视为 servable（计入 `file_bytes_hits`、进入 initialized projection），这些断言是设计要求的预期变化，已按新值精确更新（计数/投影段数），未使用宽松断言或放宽错误检查。
- `NativeMemoryViewTest` 只改了一个 ABI minor 字面量/方法名（3→4），没有弱化任何断言。
- 修复过程中发现的真实壳缺陷：layered write 不会让已附着 native image 失效，导致写后读仍命中旧 kind 4/original 镜像；已按 §2 的通知链修复。另：adapter 直接创建的 tail block 需 `invalidateCache(true)` 刷新已推送地址索引，已在测试中显式处理。

## 6. 未决 / 交接

- C2e（跨 mem block 写 / 读的下一步）与 C2f 不在本次范围；本任务只让已写层的跨块读写与 Java oracle 一致。
- 未提交，等待 lead 审阅并统一提交；工作树中的 `.agents/`、`.trae/`、`C2e/`、`ghidra_native_build.properties`、`logs/`、`skills-lock.json` 等 untracked 项保持原样。
- 无已知遗留失败；`NativeMemoryViewTest` 已单独跑过（14/0/0/0，见 §4）。
