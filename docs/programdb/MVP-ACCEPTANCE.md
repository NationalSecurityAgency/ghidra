# L0 MVP 验收汇总（G0–G8 逐门判定）

日期：2026-11-27
HEAD：`95bdf83f86`（验收期间只做测量，未改产品代码；产物为本文、`PERF-ATTRIBUTION.md`、`PERF-OPT-RESULT.md`、`FLOOR-DOWNCALL-RESULT.md`、`L0-STEP4-CONCURRENCY.md`、`archive/L0-PERF-ARCHIVE.md`）。文中各门证据里的 HEAD 是**测量当时**的提交，非当前 HEAD。
门禁定义来源：`docs/programdb/design/l0-buffer-layer-design.md` §5，按 `docs/programdb/MVP-REVIEW.md` 的 Q1/Q3/Q4 修订

## 0. 一句话结论

**功能面达标（G0/G1/G2-sem/G2-byte 已废弃/G3/G4/G5/G7/G8 全部有证据通过），性能面 G6 记为 FAIL（已知、不再修）**。L0 作为"Rust 真正接管 Ghidra 存储"的功能验证成立，作为"性能改进"是负收益。**用户裁决（m12096）**：G6 记为 FAIL、已知、不再修；结论写成"buffer 级过边界的形状注定是负收益，+38.5%"；**生产环境 native 开关默认关闭**（`ghidra.db.nativeBuffers.enabled` / `ghidra.db.nativeBufferMgr.enabled` 均默认 `false`，已核实）；**L0 按功能达标收口**。G6 作为硬门禁原样迁到 L1（见 §9）。

| 门禁 | 内容 | 判定 | 证据 |
|---|---|---|---|
| G0 | `.gbf` 编解码单元测试 | ✅ PASS（88 passed / 0 failed） | `cargo test --lib` |
| G1 | `:DB` 自身测试在 native 后端下全绿 | ✅ PASS（320/320，两模式同集） | 见 §2 |
| G2-sem | 双向往返 + 导出语义一致（硬门禁） | ✅ PASS（8/8 sections，含 decompiled C） | `L0-STEP3-E2E.md`、`STEP5-CCODE-EVIDENCE.md` |
| G2-byte | 逐字节相等 | ⛔ 按 DA27 **永久废弃**（Java 自身两次运行就差 27,387 字节） | `L0-STEP3-E2E.md` §4 |
| G3 | 真实工程语料，Java 侧打开 native 写出的工程 | ✅ **PASS（G3 第2步验收 4/4 通过：e2e-proj3 导入+打开、cp-ab-a1 打开、CPProj 大库 OneDriveSetup.exe 打开，均 8/8 位相同；表数实测 58/64/58+64 表）**；跨架构与旧版本仍缺 | §4.1、`%TEMP%\g3-accept\RESULT.md`、DA47/DA49 |
| G4 | 上层模块（SoftwareModeling/TraceModeling/FileSystem）测试 | ✅ **PASS（0 new failures）**：曾发现 1 个真实缺陷（`BufferMgr.canRecover` 静态探测按"模式"而非"磁盘"判断，4 个 `db.RecoveryDBTest` 失败，DA34）；DA34+DA35 修复后整轮重取证 → 1639 tests / 9 fail（= 基线失败集，`NEW_FAILURES=0`）、`:FileSystem` **17/0**、`:DB:test` 320/0 | §3、§3.3 |
| G5 | 端到端 + 进程被杀 → 重开 → 状态完整 | ✅ PASS（5/5 判定：A、A2、B1、B2a、B2b + open 周期） | `STEP5-G5-EVIDENCE.md` |
| G6 | 性能不得明显退化（建议 ≤5%） | ❌ **FAIL（已知、不再修）：buffer 级过边界的形状注定是负收益，+38.5%（+16.2 s）**；两轮 D2-b 优化后 +38.5%（优化前干净基线 +76%，带 JFR 的旧数字 +89%）；DA37 缓存行为不可达、DA38 机制层可达（下限 20 ns/downcall）、DA42/DA44 归因（2.5 µs 随每次调用走，98.9% 归因；固定成本 0.65 µs）。**生产默认关闭，L0 按功能达标收口；G6 硬门禁迁到 L1** | `PERF-ATTRIBUTION.md`、`PERF-OPT-RESULT.md`、`FLOOR-DOWNCALL-RESULT.md`、`DA42`–`DA45` |
| G7 | P1 native 真生效 + P2 扰动可观测 | ✅ PASS（双断言同时成立） | 见 §5 |
| G8 | 并发回归（多线程 get/release/create 双模式） | ✅ PASS（native/java 均 `CONC RESULT: PASS 0`；红态 `FAIL 4` 已证） | §3.4、`L0-STEP4-CONCURRENCY.md` |

> 性能全过程的归档汇总见 `docs/programdb/archive/L0-PERF-ARCHIVE.md`（L1 输入）。

## 1. G0：编解码单元测试

`cd native\ghidra-native; cargo test --lib` → `test result: ok. 81 passed; 0 failed`（gbf 13 + bfile 11 + bmgr 25 + ffi_bfile 7 + ffi_bmgr 若干 + lib 3）。多次重建后同结果（S2 时 64、S3 时 74、S4 后 81）。**D2-b 第二轮后最终为 88 passed / 0 failed**（新增 2 个句柄表并发/失效句柄用例，见 `PERF-OPT-RESULT.md` §3）。

## 2. G1：`:DB` 自身测试（native 后端）

| 运行 | 结果 |
|---|---|
| `:DB:test --tests db.buffers.BufferMgrTest`（native ON） | tests=9 failures=0 errors=0（含 testSave / testSaveAs / testUndo / testRedo / testUndoAll / testUpdateBuffer / testDeleteBuffer / testRollback / testCreateBuffer） |
| `:DB:test --tests db.buffers.LocalBufferFileTest` + `*BufferMgr*`（native OFF） | 12 passed / 0 failed |
| `:DB:test`（**全模块**，native OFF） | BUILD SUCCESSFUL（5m7s）；日志中 `ERROR BufferMgr buffer release failed … AssertException: Unexpected Error` 为该测试类的既有负向路径噪声 |
| `:DB:test`（**全模块**，native ON） | **320 tests / 0 failures / 0 errors / 0 skipped**（19 suites） |

### 2.1 全模块 native 运行的实测记录

- 命令：`.\gradlew.bat :DB:test --continue -I %TEMP%\g4\native.init.gradle`（init 脚本把两开关置 true 并钉死 DLL 路径，避免 Test JVM 继承不到系统属性）
- 结果：`BUILD SUCCESSFUL`（3m27s）；XML 汇总 **suites=19 tests=320 fail=0 err=0 skip=0**
- 基线对照（同命令换 `java.init.gradle`，两个 native 开关置 false）：**suites=19 tests=320 fail=0 err=0 skip=0** —— 两侧是同集全绿
- native 确实参与：`db-native.log` 内 `L0 native buffer manager ACTIVE dll=…ghidra_native.dll abi=0x10000` × 16、`L0 native buffers ACTIVE` × 11、`[L0]` 标记 × 55、`[L0] nativeBufferMgr downcalls=206291` 等，`build-id mismatch` = 0；基线日志里同样标记数为 0
- 脚本：`%TEMP%\g4\db-g1-drive.ps1`；日志 `%TEMP%\g4\db-{baseline,native}.log`；XML 快照 `%TEMP%\g4\db-xml-{baseline,native}\`

## 3. G4：上层模块

方法与判据：三个模块（`:SoftwareModeling`、`:Framework-TraceModeling`、`:FileSystem`）分别在 **native OFF 基线** 与 **native ON** 下跑全量 `:test --continue`，解析 JUnit XML 逐用例对比，要求 **new failures = 0**（即"与 Java 后端相同的通过集"，允许两侧都失败的既有失败）。

| 模块 | 基线（native OFF） | native（ON，修复前） | native（ON，DA34+DA35 修复后，最终取证） |
|---|---|---|---|
| `:SoftwareModeling` | tests=1035 fail=3 skip=3 | tests=1035 fail=3 skip=3 | tests=1035 fail=3 skip=3 |
| `:Framework-TraceModeling` | tests=587 fail=6 skip=18 | tests=587 fail=6 skip=18 | tests=587 fail=6 skip=18 |
| `:FileSystem` | tests=17 fail=0 skip=0 | tests=17 **fail=4** skip=0 | tests=17 **fail=0** skip=0 |
| 合计 | 1639 用例 / 9 失败 | 1639 用例 / 13 失败（new=4） | 1639 用例 / 9 失败（**new=0**） |

> 最终判定：**G4 PASS（0 new failures）**。中途发现的 4 个 new failure 是真实缺陷（`canRecover` 按模式判断，DA34），已修复并复跑；并发缺陷（DA35）修复后整轮重取证，FileSystem 恢复 17/0。

### 3.1 实测记录

- 基线：`.\gradlew.bat :SoftwareModeling:test :Framework-TraceModeling:test :FileSystem:test --continue -I %TEMP%\g4\java.init.gradle` → BUILD SUCCESSFUL，墙钟 1436 s，`NATIVE_EVIDENCE baseline buffersActive=0 mgrActive=0 downcalls=0`（确认开关确实关死）。
- native：同命令换 `native.init.gradle`（两开关 true + 钉死 DLL 路径），并先 `cleanTest` 强制重跑（第一次尝试在 DLL 被另一个测试 JVM 占用时失败：`copyNativeToModule` 报 `ghidra_native.dll (另一个程序正在使用此文件)`，属并发构建冲突，非缺陷）→ BUILD SUCCESSFUL，墙钟 1522 s，`NATIVE_EVIDENCE native2 mgrActive=47 bufActive=16 buildIdMismatch=0`、`nativeBufferMgr downcalls=15,876,966`、`nativeBuffers downcalls=10,694`。
- 逐用例对比（同 `{module}::{classname}.{name}` 键）：基线失败集 9 个、native 失败集 13 个、**new failures = 4**。
- 基线那 9 个既有失败（两侧都失败，与本工作无关）：`Framework-TraceModeling::BytesTracePcodeEmulatorTest.{testDoublePUSH,testDoublePUSH_pCode,testInjectedInterrupt,testJMP,testMOV_EAX_dword_RBPm2_x64}`、`Framework-TraceModeling::DBTraceReferenceManagerTest.testGetReferenceSourcesAndDestinations`、`SoftwareModeling::ParserTest.{testEndsOptionalWhitespaceEpsilon,testLALRWithEpsilon37}`、`SoftwareModeling::SleighPreprocessorTest.testExternal`。
- 脚本/产物：`%TEMP%\g4\g4-native2.ps1`、`run-native2.log`、`xml-native2\`；基线 `run-baseline.log`、`xml-baseline\`。

### 3.2 那 4 个 new failure 的性质：一个真实缺陷（不是豁免项）

全部是 `db.RecoveryDBTest.{testRecovery, testRecoveryWithUndo, testRecoveryWithUndoRedo, testRecoveryWithSave}`，失败点是**第一条断言** `assertTrue(dbItem.canRecover())`（`RecoveryDBTest.java:146 / :201 / :253 / :302`），不是数据被写坏、不是异常。

**判定（DA34）：这是 `BufferMgr.canRecover` 的实现缺陷，不是 Q4 的预期后果。**

- 缺陷位置：`Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:1383-1390`（静态方法）原本写成
  ```java
  if (isNativeRequested() && NativeBufferMgrBackend.tryLoad() != null) {
      return false;   // "the mode as a whole has no recovery snapshots"
  }
  return JavaBufferMgr.canRecover(bfMgr);
  ```
  即按**进程模式**判断，且明确注释"never inspects the files"。
- 但这个测试里干活的实例是 **Java 回退实例**：源文件是 `LocalManagedBufferFile`，`isNativeEligible` 判它不可 native（缺 change-map）→ 整体走 Java `BufferMgr`（日志有 `WARN … LocalManagedBufferFile sources are not supported … falls back to Java BufferMgr`），因此它**确实**写了恢复快照（`init()` 里 `takeRecoverySnapshot` 返回 true）。
- 于是：快照文件在磁盘上、`JavaBufferMgr.canRecover(bfMgr)` 本来会返回 true，却被静态探测的"模式门"谎报为 false。**Q4 定的是"native 实例不写快照"，实现把它扩大成了"native 模式下整个进程都不认恢复文件"** —— 这是把范围搞错了。
- 修复（DA34）：静态探测必须**永远**委派给真实磁盘检查 `JavaBufferMgr.canRecover(bfMgr)`（它只调 `RecoveryMgr.canRecover(bf)`，无实例状态）；Q4 对 **native 实例**的约束保持不变（`takeRecoverySnapshot` 仍干净 no-op 返回 false、`recover` 仍对 native 实例抛 `IllegalStateException`）。全 native 工程自然报 false 的原因是"根本没有快照文件"，而不是探测撒谎。
- 复跑要求：修复后 `:FileSystem:test` 应为 17 tests / 0 fail（`RecoveryDBTest` 4 个用例全绿，总数仍 17），且 `:DB:test` 320/0 不变。

### 3.3 最终取证（DA34 + DA35 修复后，最终产物）

产物：DLL 375,808 B sha256 `9AF5B87FBE8CDA93517852BA0A9C31277EDB0C22767C172C7E9C04DE8122C8C7`（= props = `DB.jar` 内嵌，`RESULT: CONSISTENT`）。

- **G1**（`:DB:cleanTest :DB:test`，native ON）：19 suites / **320 tests / 0 fail / 0 err / 0 skip**，墙钟 466 s。
- **G4**（三模块 `cleanTest` + `test --continue`，native ON，墙钟 1456 s）：1639 tests / 9 fail / 0 err / 21 skip，与基线失败集**逐用例相同** → `NEW_FAILURES=0`；`:FileSystem` 17/0（`RecoveryDBTest` 4/4）。
- native 参与确证（不看报告是否全绿）：`NATIVE_EVIDENCE mgrActive=47 bufActive=16 buildIdMismatch=0`、`nativeBufferMgr downcalls=15,834,586`。
- 脚本/产物：`%TEMP%\g4\verify-da36.ps1`、`run-native-final.log`、`db-native-final.log`。

### 3.4 G8：并发回归门禁（新增，DA35）

判据：`docs/programdb/tools/BufferMgrConcurrencyTest.java`（4 线程 × 120 轮并发 get/release/create）在 java 与 native 两模式都必须 `CONC RESULT: PASS 0`。

实测（最终产物）：native `6/6 PASS`、`downcalls=98682`、`corrupted=false finalMismatch=0`、`CONC RESULT: PASS 0`；java `CONC RESULT: PASS 0`。红态（HEAD 版 `BufferMgr` + 修复后 DLL）`CONC RESULT: FAIL 4`，`5.create contentMismatch=10852`、`6.health finalMismatch=141`、`corrupted=false`（静默写坏）。明细见 `L0-STEP4-CONCURRENCY.md`。

## 4. 端到端功能（G2-sem / G3 / G5）摘要

完整证据见对应文档，这里只列判定所需的最小集：

| 场景 | 结果 |
|---|---|
| import 周期：ON vs OFF 导出比对（7 段） | PASS 7/7，state.json 均 475,670 B |
| import 周期：ON vs OFF 导出比对（8 段，含 decompiled C） | PASS 8/8，四份导出字节相同 629,646 B |
| open 周期：纯 Java 打开 ON 写出的工程（G3） | PASS 7/7 与 8/8 多轮 |
| open 周期：ON 处理并保存 → OFF 重开 | PASS 8/8 |
| 进程被杀（5 个窗口） | 全部"重开可用 + 最后保存状态完整"，无静默坏数据 |
| decompiled C 负向对照 | 改 5 处标识符 → FAIL 4 行 / exit 1（证明有鉴别力） |

### 4.1 G3 的语料局限（必须说清）

门禁原文要求"打开 N 个真实工程（x86 / ARM / 大型程序，含历史版本创建的），只读打开并遍历全部 buffer"。验收当时可用的语料只有 **1 个**：`GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`（x86-32 PE，110,592 B，导入后 `.gbf` 2.19 MB、86 函数）。本 checkout 当时没有 ARM 程序、没有大型程序（如 10 MB+ 或数十万函数）、没有"历史版本 Ghidra 创建的工程"可用于对照。

> **DA49 更新（G3 第2步验收完成，4/4 PASS）**：用 DA47 归档的语料跑 native ON vs 纯 Java OFF 双周期对拍，全部 8/8 sections 位相同、退出码 0：
>
> | 场景 | ON / OFF 墙钟 | 导出大小 / SHA256 前缀 | 判定 |
> |---|---|---|---|
> | e2e-proj3 导入 | 51.2 s / 38.1 s | 629,646 B / `FA972154…A1F`（与 L0 基线一致） | PASS 8/8 |
> | e2e-proj3 打开 | 20.1 s / 20.4 s | 2,377,862 B / `B0C55389…B5D` | PASS 8/8 |
> | cp-ab-a1 打开 | 463.5 s / 469.9 s | 28,243,252 B / `933BDF8C…E73` | PASS 8/8 |
> | CPProj 打开（大库 OneDriveSetup.exe，GBF 174,981,120 B） | 455.3 s / 478.1 s | 28,243,252 B（decompiled 13,865/13,865 exact、KNOWN-ND=0、FAIL=0、FIRST_DIFFS none） | PASS 8/8 |
>
> cp-ab-a1 规模：13,865 functions / 109,491 symbols / 832,597 instructions / 473,265 refs / 1,751 datatypes / 56,618 definedData，无截断段。表数用只读脚本 `CountTablesScript.java` 调 `DBHandle(File).getTableCount()` 实测：e2e-proj3 1 GBF/58 表、cp-ab-a1 1 GBF/64 表、CPProj 2 GBF/58+64 表。native 激活证据：ON 日志三条 ACTIVE 行、cp-ab-a1 `nativeBufferMgr downcalls=1008` / `nativeBuffers downcalls=99428`、CPProj `1007` / `100030`。完整证据在 `%TEMP%\g3-accept\`（`RESULT.md`、`cmp.json`、`timings.tsv`、各 on/off 日志）。
>
> 如实记录：①打开周期单实例回退 WARN（`LocalManagedBufferFile sources are not supported … falls back to Java BufferMgr`）是 DA32 已知回退，native buffer backend 仍 ACTIVE；②即使 `-readOnly`，headless 仍重写 `idata\~index.dat/.bak`、`versioned\~index.*` 并消费 `idata\~journal.bak`，但 GBF / `project.prp` / `.prp` / `.gpr` 哈希与 `SHA256SUMS.txt` 完全一致，语料主体未改；③大库导出 `decompiled_errors 2 ok=13863 error=2` 在 ON/OFF 完全相同、非 native 引入；④CPProj 的 WinHelloCPP.exe 导出与 e2e-proj3 打开逐字节相同、非独立证据，大库分支才是关键。
>
> **仍缺**：跨架构（ `%TEMP%\arm-sample.elf` 实为 ELF64 BE EM_PPC）与旧版本（276 个工程创建时间全在 2026-11-23～27），属后续第 3/4 批。

因此 G3 的结论应表述为：**在可用语料（含 175 MB 单 GBF 大库与 58/64 表的多表工程）上，native ON 与纯 Java OFF 两种模式完整打开并遍历全部 buffer、导出 8/8 位相同**；"多架构 / 跨版本"两种覆盖仍缺（大型已补齐并通过），属后续验证债（已在 §7 记录）。

## 5. G7：双断言

- **P1（native 真跑）**：import 周期日志三条 ACTIVE 行（`L0 native buffer manager ACTIVE … abi=0x10000`、`L0 native BufferMgr ACTIVE …`、`L0 native buffers ACTIVE …`）+ `[L0] nativeBufferMgr downcalls=11,208,664`、`[L0] nativeBuffers downcalls=13,374`；OFF 侧标记数 = 0。
- **P2（产出可观测影响）**：
  - 缓冲文件层（`bfile.rs::put_buffer` index 20 首字节 `^=0x01`）→ ON 导出比对 `FAIL`、sections 1/7、dataTypes 272→77；
  - 缓冲管理器层（`bmgr.rs::release_dirty_buffer` 7 次注入）→ 6 次不可见、第 7 次（id 63）导致导出中止 `SCRIPT ERROR: memory or external address required`（runnable 但输出确实变化）；
  - 两者都完整回退（探针标记 0、`git diff -- native/` 空、DLL sha 复原），回退后门禁复跑全绿。
- 结论：**不是 no-op**，native 写入的字节确实决定上游输出。

## 6. G6：性能（FAIL）

| 项 | 优化前（干净基线） | D2-b 第一轮后 | D2-b 第二轮后（当前） |
|---|---|---|---|
| OFF 均值 | 40.6 s | 40.6 s | 42.15 s |
| ON 均值 | 71.5 s | 59.0 s | **58.37 s** |
| 退化 | +30.9 s / +76% | +18.4 s / +45% | **+16.2 s / +38.5%** |
| downcall 总数（buffer mgr） | 11,451,624 | ~5,718,000 | ~5,717,000 |
| 折算到每次 buffer 取放 | 2.70 µs | 3.22 µs | **2.84 µs** |

> 口径说明：旧版本这里写的是 `+38.1 s / +89%`、`OFF 42.7 s / ON 80.8 s` —— 那一跑 ON 侧带了 `-XX:StartFlightRecording`，JFR 放大了绝对值（也把百分比从 +76% 抬到 +89%）。干净基线是 71.5 s / +30.9 s / +76%。两轮 D2-b 优化的完整记录见 `PERF-OPT-RESULT.md`（DA36）。

原始归因（`PERF-ATTRIBUTION.md`）：**跨界调用编排**（varargs MethodHandle 195 ns vs 精确绑定 14 ns、每调用新建 4 KB Arena 185–290 ns、双向 4 KB 拷贝）+ **Rust 侧每次调用的重复克隆/两次全局锁/缓存落盘**；JFR 显示 storage+foreign 帧从 1.4% 升到 31.5%。

两轮优化已把跨界编排的四个来源逐项消掉（精确绑定、线程内复用 Arena/平面、尺寸缓存、Rust 去重复拷贝 + `RwLock` 句柄表）。**剩余项已由对照测量重新定位（DA37）**：

- `.gbf` 缓存文件读回 **不是 native 独有开销，也不是瓶颈**：同一工作负载下 native 每次运行只读 27 次（合计 0.67–0.74 ms），Java 读 3,975 次（合计 103–106 ms），单次成本两侧同量级（native 24.9–27.4 µs、Java 26.1–26.7 µs；热路径下限 ~12 µs）。命中率 native 99.999%、Java 99.88%。
- 因此 `savable = (27 − 3975) × ~25 µs ≈ −0.10 s`（负值）。上一版写的 `cache_reads=2,856,378` 是**插桩点放错**（该计数器与 `get` 次数重合，统计的是每-get 路径而非 `cf.get_buffer`）；正确插桩后同一位置是 27 次/运行。
- Rust 侧查表+锁 161 ns、额外 4 KB 拷贝 61 ns —— 已远小于实测 2.84 µs/downcall，微优化到此为止。
- 余额约 2.71 µs/downcall（≈15.0 s）曾被判为"native 侧真实工作（handle 表 + per-handle `Mutex` + 缓存/文件 I/O）"——**该表述已被 DA37/DA42 取代**：缓存/文件 I/O 已由 DA37 排除（native 每次运行只读 27 次）；DA42 归因实验把 2.5 µs 拆开（98.9% 归因，残差 0.21 s）：**1,805 ns 是 `new DataBuffer(plane.clone())` 的 4 KB 冷拷贝**（记录级调用没有），**约 1.26 µs 是每次调用固定成本**（FFI 跳板 187 + Java 胶水 912 + Rust 句柄/锁 161）。DA44 实测把固定成本压到 **0.65 µs**（critical + 堆段，胶水 286 ns），低于 0.78 µs 硬预算；DA45 实测记录级含编解码 **124–135 ns/次**。Java 编排 132 ns + FFI 边界 ~20 ns 合计 <0.14 µs（DA38 JMH 空 downcall 实测，4 KB 拷贝占 108 ns）。
- 大缓存 A/B（4 MiB → 64 MiB）：Java −0.31 s（与 3,975 次读 × 26 µs ≈ 0.10 s 量级相符），native −1.68 s 但 27 次读最多解释 0.7 ms，属跑序/状态噪声；即使全部计入，native 仍 +13.4 s（+38.6%），约为 +2.1 s 门槛的 6 倍（「6 倍」以当时 `≤+2.1 s` 为量尺；按 DA65 现行 `≤6.0 s / ≤10 %` 为 2.2 倍，但 +38.6% 仍远超 10%，故此条结论不变）。

**决策已作出（DA46，用户 m12096 裁决）**：`≤+5%` 靠缓存行为不可达（DA37）、机制层可达（DA38）、固定成本可达 0.65 µs（DA44）、记录级含编解码 124–135 ns（DA45）⇒
- **L0 的 G6 记为 FAIL、已知、不再修**，结论写成"buffer 级过边界的形状注定是负收益，+38.5%"；
- **生产环境 native 开关默认关闭**（`ghidra.db.nativeBuffers.enabled` / `ghidra.db.nativeBufferMgr.enabled` 均默认 `false`，已核实）；
- **L0 按功能达标收口**；G6 硬门禁**原样迁到 L1**（见 §9）。

## 7. 遗留与后续

1. `JavaBufferMgr` 按 DA32 保留（change-map 源需要它）；打开工程后的程序库当前仍是 Java 平面 —— 见 `L0-NATIVE-SCOPE-FINDING.md`。
2. R1 级别：版本化源（`LocalManagedBufferFile` with change-map）整实例回退 Java，属 L1 范围。
3. 恢复快照在 native 模式下是干净 no-op（Q4），`canRecover=false`；跨模式混用工程不受影响。
4. 构建不可重现（PE 时间戳），build-id 守卫读 `DB.jar` 内资源 —— 内核改动后必须跟 `:DB:jar`。
5. headless 在"程序打不开"时仍 exit 0，脚本化场景要读日志判定。
6. G6 相关优化项已列 `PERF-ATTRIBUTION.md` §5（复用 Arena / 精确绑定 / 删冗余 `getBufferSize` / Rust 去重复拷贝 / ~~批量 ABI / 零拷贝~~）。**后两项已被 DA45 否决**（原型实测逐条 124–135 ns 已达标，批量无必要），`PERF-ATTRIBUTION.md` 该节为历史记录。
7. **G3 验证债**：~~缺 ARM / 大型程序 / 跨版本工程语料~~ → **大型已补齐且通过**（DA47 归档 715 MB，DA49 第2步验收 4/4 PASS：e2e-proj3 导入+打开、cp-ab-a1 打开、CPProj 大库 OneDriveSetup.exe 打开，均位相同；表数实测 58/64/58+64，见 §4.1）；**仍缺跨架构与旧版本**（`arm-sample.elf` 实为 EM_PPC；276 工程全为 2026-11-23～27 新建），属第 3/4 批。
8. ~~**G4 的 4 个恢复用例**：等用户对 D1 拍板~~ → 已闭合：判定为真实缺陷并修复（DA34），最终 G4 `NEW_FAILURES=0`（§3.3）。
9. **并发面（DA35）**：`save`/`saveAs` 与并行分析的并发模型仍无压力测试；`ffi_bfile` close 竞态的错误码可能漂移为 `GN_E_IO`（`L0-STEP4-CONCURRENCY.md` §5）。

## 8. 决策状态

| 编号 | 问题 | 结论 |
|---|---|---|
| **D1** | native 模式下恢复快照被关闭；`db.RecoveryDBTest` 4 个用例失败 | **用户判定：真实缺陷，既不改测试也不豁免** → 根因是 `BufferMgr.canRecover` 静态探测按"模式"而非"磁盘"判断（把 Q4 的"native 实例不写快照"扩大成"进程内一律不认恢复文件"）。修复方向与证据见 §3.2（DA34）。修复后 G4 复跑必须 0 new failures。 |
| **D2** | G6 性能门禁（建议 ≤5%），优化前干净基线 **+76%**（+30.9 s） | **已执行 D2-b 两轮**：Java 侧精确绑定/复用平面/尺寸缓存 + Rust 侧去重复拷贝/`RwLock` 句柄表 ⇒ **+16.2 s / +38.5%**（downcall −50.1%、µs/downcall −12%，见 `PERF-OPT-RESULT.md`）。**用户裁决（DA46）：L0 G6 记 FAIL、已知、不再修**；生产默认关闭；G6 原样迁 L1 作硬门禁（§9）。~~下一步待选：D2-c / `.gbf` 缓存 I/O / 降级~~（`.gbf` 已被 DA37 否决，批量 ABI 已被 DA45 否决）。 |
| **D3** | 用户报告的两处并发缺陷（`releaseBuffer` 无锁共用平面；Rust `take_bm` 把并发变失败） | **核实为真、已修复（DA35）**：Java 门面复刻锁序 + Rust 每句柄 `Arc<Mutex<_>>` 排队；新增 G8 并发门禁（红态 `FAIL 4` / 141/144 内容错 → 绿态双模式 PASS）。修复后全部功能门禁重新取证：G1 320/0、G4 `NEW_FAILURES=0`、G2-sem/G3 8/8、一致性 CONSISTENT。 |
## 9. L1 的 G6 硬门禁（用户 m12096 裁决；数值口径已由 DA65 更新为 ≤6.0 s / ≤10 %）

L0 的 G6 记为 FAIL、已知、不再修；**同一条门禁原样搬到 L1，作为硬门禁**（「原样」指配方、双周期与判定流程不动；数值口径见下表与表下注）：

| 项 | 现行内容（DA65，2026-12-06 起） | 历史（DA46 / DA63，已作废） |
|---|---|---|
| 指标 | 端到端墙钟相对基线的增量 | — |
| 门槛 | **cycle ≤6.0 s 且 ≤10 %**（权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D） | 原「**≤ +5%**（基线 42.7 s ⇒ ≤ **+2.1 s**）」 |
| 周期 | **导入与打开两个周期都要测**（打开周期同样受 DA32 change-map 前提约束） | — |
| 配方 | 同一配方：无 JFR 的干净交替跑（DA36 口径），native ON vs OFF | — |
| 判定 | 任一周期 > **6.0 s** 或 > **10 %** ⇒ L1 G6 FAIL；2026-12-06 master 实测 cycle −12.100 s / −2.9 % ⇒ **PASS** | 原「任一周期 > +2.1 s ⇒ L1 G6 FAIL」 |
| 依据 | 实验2（DA45）记录级含编解码 124–135 ns/call ≤ 0.78 µs（= 2.1 s / 2.68M），有 6–7× 余量；实验1（DA44）固定成本 0.65 µs；但**正式 B+树 + 全表迁移后的真实数字仍须按本门禁实测** | — |

> **更新（DA65）**：G6 已于 2026-12-06 由 DA65 自 **cycle ≤+2.1 s / ≤5 %** 放宽为 **cycle ≤6.0 s / ≤10 %**
> （权威：`docs/programdb/L1-G6-PERF-RECORD.md` 附录 D；脚本参数 `-CycleDeltaLimitSeconds` / `-CycleDeltaLimitPercent`）。
> 本表「门槛」「判定」两行是**可执行规则**，故就地改为 DA65 口径，旧值逐字保留在「历史（DA46 / DA63，已作废）」列：
> 原句 ①「门槛 ｜ **≤ +5%**（基线 42.7 s ⇒ ≤ **+2.1 s**）」、②「判定 ｜ 任一周期 > +2.1 s ⇒ L1 G6 FAIL」。
> 「依据」列里「= 2.1 s / 2.68M」是 DA45 的**预算换算**（2.1 s ÷ 2.68M ≈ 0.78 µs/call），不是门槛值，故原样保留。
> 旧门限下的「本轮 G6 认证：未通过」判定同由 DA65 作废，现行判定为 PASS（数字见附录 D）。
> 第 20 行 L0 的 G6 行、第 165/189 行的 `+2.1 s 门槛`/`≤+5%` 是 **L0 时期的历史陈述**，不改；凡与 L1 现行门禁对读处，一律以本表为准。

注意：L1 的预算分母是 2.68M 次（A+B+E+迭代器创建 2.32M + D 组 0.36M，DA41/DA45）；L0 的 5.54M 是 buffer 级 get+release，两者不可混用。