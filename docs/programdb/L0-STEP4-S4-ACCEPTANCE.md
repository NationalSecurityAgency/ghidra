# L0 第 4 步 · S4 验收记录：越界路径"响亮失败 / 显式降级"

> **状态注记（2026-11-27）**：本文是 S4 当时的历史记录，正文与数字保留不改写。其中两处结论已被后续决策取代，阅读时以注记为准：
> ① **DA34**：`canRecover` 的"模式门"（§1 门面修复 2、§4 第 2/4 条、§7 第 1 条）**作废** —— 改为始终委派 `JavaBufferMgr.canRecover`（只看磁盘），"native 模式直接 false"是真实缺陷。
> ② **DA32**：§5 表格里"`JavaBufferMgr` 在 S5 删除"**作废** —— 拆桥/删 `JavaBufferMgr` 暂缓，`JavaBufferMgr` 长期保留为 change-map 源（open 周期走它），native BufferMgr 只服务 import 周期。
> 当前权威结论见 `docs/programdb/MVP-ACCEPTANCE.md`。

S4 的目标不是加能力，而是**给所有故意不支持的路径定性**：要么整实例回退到 Java 实现并打一条固定可搜索的日志，要么降级成干净 no-op，并且**证明这些路径上一次 native downcall 都没有**。
四个负向证明由 `docs/programdb/tools/L0OutOfScopeTest.java` 驱动，两个模式都必须 PASS：

```
java   -Dghidra.db.nativeBufferMgr.enabled=false -cp "<jars>;<out>" L0OutOfScopeTest
native --enable-native-access=ALL-UNNAMED \
       -Dghidra.db.nativeBufferMgr.enabled=true \
       -Dghidra.db.nativeBufferMgr.dll=<repo>\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll \
       -cp "<jars>;<out>" L0OutOfScopeTest
```

## 1. 交付内容

| 项 | 文件 | 说明 |
| --- | --- | --- |
| 门面修复 1 | `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:1311-1324` | `takeRecoverySnapshot` native 分支改为 clean no-op：删掉原来两条 `throw`，改为打一次固定 INFO 后 `return false` |
| 门面修复 2 | `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:1383-1390` | 静态 `canRecover(BufferFileManager)` 加模式门：native 模式直接 `false`，不再去盘上探测 Java 恢复文件。**⚠️ 已被 DA34 取代**：该"模式门"是真实缺陷（按进程模式而非磁盘判断），已改为**始终委派 `JavaBufferMgr.canRecover(bfMgr)`（只看磁盘）**；模式只决定"该实例会不会写快照"。本行保留原文以便追溯 |
| 门面修复 3 | `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:65,321-332` | 固定文本常量 `RECOVERY_NOOP_TEXT` + 一次性日志 `logRecoveryNoopOnce()` |
| 负向证明驱动 | `docs/programdb/tools/L0OutOfScopeTest.java` | 默认包，单文件，双模式可跑；9（java）/ 10（native）个 case 全 PASS，`SCOPE RESULT: PASS 0`，exit 0 |
| 驱动落盘输出 | `docs/programdb/tools/L0OutOfScopeTest.java.out.txt` / `L0OutOfScopeTest.native.out.txt` | 两模式逐字输出（同 §2.1） |
| 本记录 | `docs/programdb/L0-STEP4-S4-ACCEPTANCE.md` | 四案例表 + 逐字输出 + 回归门禁 + L0 边界清单 + 未证明项 |

**没有改动 Rust**：四个路径全部能在 Java 门面层用"不回退 / 不下行"证明，内核不需要新查询。

## 2. 四个负向证明总表

`downcalls` 指 `NativeBufferMgrBackend.downcallCount()` 的增量（进程级计数器，驱动在每个 case 前后取差值）。

| # | 案例 | 断言 | 固定日志文本 | 观测到的 native downcall | java 模式 | native 模式 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 版本化 / change-map 源（`LocalManagedBufferFile`） | 该实例**整实例**回退 Java：`impl=JAVA javaMgr=set nativeMgr=null handle=0`；实例可用（roundtrip=true）但一次 native downcall 都没有；4 个公开构造器里带 `BufferFile` 的 2 个都得到 java 形状 ⇒ 不存在半 native 实例 | `L0 native BufferMgr: LocalManagedBufferFile sources are not supported by the S1 native kernel (no change-map support) - this instance falls back to Java BufferMgr` | **+0** | `warn=absent`（无回退语义，本来就整实例 Java） | `warn=fixed-text-captured`（整串逐字比较） |
| 2 | pre-cache 线程（只对远程源 + `BufferFileAdapter` 有意义） | native 模式 `enablePreCache()` 立即返回，不开线程：`preCacheThreads=0->0` | 无（设计上是静默返回；`BufferMgr.java:480-484` 的 `if (isNative()) return;` 带注释 `pre-cache remains Java-side (S4)`）⇒ 用**线程快照 0→0 + downcall +0** 作为证据 | **+0** | `preCacheThreads=0->0`（本地源本来就不会开；远程源不可驱动，见 §6） | `preCacheThreads=0->0`，实例形状 `impl=NATIVE` |
| 3 | 恢复快照（MVP-REVIEW Q4） | `takeRecoverySnapshot(...)` **返回 false、不抛**；`canRecover(...)==false`；盘上已有 `snapshotA.grf` 后 size/hash/mtime **指纹不变**（不删不写）；`clearRecoveryFiles()` 也不碰它们 | `L0 native BufferMgr: takeRecoverySnapshot is a clean no-op (recovery snapshots are Java-only; no snapshot file is written, canRecover() stays false, existing files are left untouched) - MVP-REVIEW Q4` | **窗口内 +0**（窗口只含 `takeRecoverySnapshot` + `clearRecoveryFiles`；`checkpoint()` 属合法原生工作，放在窗口外） | 按 Java 契约**抛**：`RuntimeException:"Invalid use of recovery manager"`、`RuntimeException:"Recovery snapshot only permitted for update of existing file"`；真快照能写、`canRecover=true`、写后指纹变化 ⇒ 证明"no-op"是 native 模式语义而不是 Java 行为 | `returned=false threw=none log=fixed-text-captured downcalls=+0` |
| 4 | 无游离 cache 文件 | 正常 create/get/checkpoint/save 周期后 `Application.getUserTempDirectory()` 下**没有** `ghidra*.cache`：`produced=0 tempDirFiles=[]`；java 模式**有**：`produced=1 files=[ghidra….cache]`；两种模式下 dispose 后都不留残留 | 无（这本身是"不该出现的日志/文件都被观测到"的负向证据） | native +18（**合法**工作 downcall：create/get/checkpoint/save，不是越界路径）、java +0 | `produced=1` | `produced=0` |

补充说明（重要，不伪装）：

- **Java 侧确实会写恢复文件**（`RecoveryMgr`：`snapshotA/B.grf`、`changeA/B.grf`）。所以 Q4 的"干净 no-op"不是"因为 Java 从不快照所以自动成立"，而是**必须显式实现**的差异——这正是 §1 门面修复 1 的理由。
- 案例 1 的"没有混合实例"不是靠日志断言，而是靠**结构证据**：`BufferMgr.java:171-172` 在构造器里一次性决定实现（`if (!isNativeEligible(sourceFile)) { logIneligibleOnce(sourceFile); ... }`），`isNativeEligible`（`:251`）对 `LocalManagedBufferFile` 返回 false，native 分支一旦不选就 `javaMgr = new JavaBufferMgr(...)`、`nativeMgr = null`、`nativeHandle = 0`；驱动再读这 4 个字段确认形状。
- 案例 2 的"没有远程源可测"是真实的能力缺口，驱动打印 `INFO … not-exercisable: …`（见 §6），不使用 SKIP/PASS 掩盖。

### 2.1 逐字驱动输出（两模式，落盘副本见 `docs/programdb/tools/L0OutOfScopeTest.java.out.txt` / `L0OutOfScopeTest.native.out.txt`）

java 模式（`nativeBackend=disabled`，9 PASS / 0 FAIL，exit 0）：

```
MODE=java  INFO run workdir=%TEMP%/scope-<uniq> tempDir=C:\Users\qiang\AppData\Local\Temp\ghidra nativeBackend=disabled
MODE=java  INFO downcalls.atStart=0
MODE=java  1.fallback.managed  PASS  warn=absent(not-applicable-in-java-mode) shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0] downcalls=+0 roundtrip=true
MODE=java  1.fallback.ctors  PASS  fileCtorsChecked=2 javaShaped=2 skipped=[3-arg, 0-arg]
MODE=java  2.precache.nothread  PASS  shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0] preCacheThreads=0->0 downcalls=+0
MODE=java  INFO not-exercisable: remote pre-cache (the only Java pre-cache case) needs a remote BufferFileAdapter, i.e. a live Ghidra Server; JavaBufferMgr.startPreCacheIfNeeded returns unless sourceFile instanceof BufferFileAdapter && isRemote(), and BufferMgr.enablePreCache() returns immediately when impl=NATIVE (S4)
MODE=java  2.precache.localSource  PASS  shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0] preCacheThreads=0->0 downcalls=+0
MODE=java  INFO empty Java-created buffer file -> shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0] warn=absent (native kernel reports Corrupt file for a file whose header is written only on close; the facade then falls back to Java - unchanged by S4)
MODE=java  3.recovery.javaContract  PASS  threw=RuntimeException:"Invalid use of recovery manager" log=absent
MODE=java  3.recovery.plainSource  PASS  shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0] threw=RuntimeException:"Recovery snapshot only permitted for update of existing file" (Java contract; native mode no-ops instead)
MODE=java  3.recovery.untouched  PASS  recoveryFiles=1 fingerprintsEqual=true lifecycleThrew=false canRecover=true canSave=true snapshot=true lifecycle=snapshot:RuntimeException:"Recovery snapshot only permitted for update of existing file"
MODE=java  4.cachefile.absent  PASS  produced=1 files=[ghidra15295702210573428267.cache] downcalls=+0 roundtrip=true shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0]
MODE=java  4.cachefile.cleanup  PASS  baseline=0 residueAfterDispose=0
MODE=java  INFO summary passes=9 fails=0 downcalls.atEnd=0
SCOPE RESULT: PASS 0
```

native 模式（`nativeBackend=loaded`，10 PASS / 0 FAIL，exit 0；最后两行是 `NativeBufferMgrBackend` 关闭钩子的 stderr，被 `2>&1` 合并后重复一次）：

```
MODE=native  INFO run workdir=%TEMP%/scope-<uniq> tempDir=C:\Users\qiang\AppData\Local\Temp\ghidra nativeBackend=loaded
MODE=native  INFO downcalls.atStart=0
MODE=native  1.fallback.managed  PASS  warn=fixed-text-captured shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0] downcalls=+0 roundtrip=true
MODE=native  1.fallback.ctors  PASS  fileCtorsChecked=2 javaShaped=2 skipped=[3-arg, 0-arg]
MODE=native  2.precache.nothread  PASS  shape=[impl=NATIVE javaMgr=null nativeMgr=set handle=1] preCacheThreads=0->0 downcalls=+0
MODE=native  INFO not-exercisable: remote pre-cache (the only Java pre-cache case) needs a remote BufferFileAdapter, i.e. a live Ghidra Server; JavaBufferMgr.startPreCacheIfNeeded returns unless sourceFile instanceof BufferFileAdapter && isRemote(), and BufferMgr.enablePreCache() returns immediately when impl=NATIVE (S4)
MODE=native  2.precache.localSource  PASS  shape=[impl=NATIVE javaMgr=null nativeMgr=set handle=12884901889] preCacheThreads=0->0 downcalls=+0
MODE=native  INFO empty Java-created buffer file -> shape=[impl=JAVA javaMgr=set nativeMgr=null handle=0] warn=fixed-text-captured (native kernel reports Corrupt file for a file whose header is written only on close; the facade then falls back to Java - unchanged by S4)
MODE=native  3.recovery.noop  PASS  returned=false threw=none log=fixed-text-captured downcalls=+0
MODE=native  3.recovery.canRecover  PASS  canRecover=false
MODE=native  3.recovery.plainSource  PASS  shape=[impl=NATIVE javaMgr=null nativeMgr=set handle=30064771073] returned=false threw=none log=absent
MODE=native  3.recovery.untouched  PASS  recoveryFiles=1 fingerprintsEqual=true lifecycleThrew=false snapshotThrew=false downcalls=+0 canSave=true snapshot=true
MODE=native  INFO canRecover with genuine leftovers=false (native mode reports false per Q4; the leftovers stay on disk)
MODE=native  4.cachefile.absent  PASS  produced=0 tempDirFiles=[] downcalls=+18 roundtrip=true shape=[impl=NATIVE javaMgr=null nativeMgr=set handle=51539607553]
MODE=native  4.cachefile.cleanup  PASS  baseline=0 residueAfterDispose=0
MODE=native  INFO summary passes=10 fails=0 downcalls.atEnd=90
SCOPE RESULT: PASS 0
[L0] nativeBufferMgr downcalls=90
[L0] nativeBufferMgr downcalls=90
```

## 3. 门禁证据（全部实测）

| 门禁 | 命令 | 结果 |
| --- | --- | --- |
| 一致性不变式（改动后必跑） | `powershell -NoProfile -File docs\programdb\tools\verify-native-consistency.ps1` | `SUMMARY: 12 pass, 0 fail, 0 warn` / `RESULT: CONSISTENT`，dll=props=jar=`72ac4d90bb191f7951c474002eca53a03fb28b2b4da728c1de9ea13457c18af3` |
| Rust 单测 | `cargo test --lib`（`native\ghidra-native`） | `test result: ok. 74 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out` |
| JUnit native 模式 | `.\gradlew.bat -I $env:TEMP\l0native.init.gradle :DB:test --tests db.buffers.BufferMgrTest --rerun-tasks` | `BUILD SUCCESSFUL in 3m 31s`；`TEST-db.buffers.BufferMgrTest.xml` → `tests=9 failures=0 errors=0 skipped=0 time=2.631`；日志含 `INFO L0 native buffer manager ACTIVE dll=…\ghidra_native.dll abi=0x10000 (NativeBufferMgrBackend.java:325)` |
| JUnit java 模式 | `.\gradlew.bat :DB:test --tests db.buffers.LocalBufferFileTest --tests 'db.buffers.*BufferMgr*' --rerun-tasks` | `BUILD SUCCESSFUL in 3m 41s`；`BufferMgrTest tests=9 failures=0` + `LocalBufferFileTest tests=3 failures=0` ⇒ **12 passed / 0 failed** |
| 四个负向证明 java 模式 | 见文首命令 | 9 PASS / 0 FAIL，`SCOPE RESULT: PASS 0`，exit 0 |
| 四个负向证明 native 模式 | 见文首命令 | 10 PASS / 0 FAIL，`SCOPE RESULT: PASS 0`，exit 0 |

两个模式的 JUnit 日志里都出现既存噪声 `ERROR BufferMgr buffer release failed … AssertException: Unexpected Error`（java 侧来自 `JavaBufferMgr.java:1059 handleCorruptionException`，native 侧来自 `BufferMgr.java:727 handleNativeCorruption`）：这是测试源码故意触发的损坏路径，两模式都有、`BUILD SUCCESSFUL`、`failures=0`，与 S4 无关。

## 4. 与 S4 方案的偏差 / 本轮修掉的真实缺陷

1. **真实缺陷（已修）**：native 模式下 `takeRecoverySnapshot` 会**抛异常**（旧代码保留了两条 Java 断言：`RuntimeException("Invalid use of recovery manager")`、`RuntimeException("Recovery snapshot only permitted for update of existing file")`）。上层 `DBHandle.takeRecoverySnapshot`（`DBHandle.java:281-303`）是周期调用的，抛异常会冒到事务/插件层 ⇒ 直接违反 Q4"不抛"。修复见 `BufferMgr.java:1311-1324`。
2. **真实缺陷（当时判为已修，后被 DA34 判为修错方向）**：静态 `BufferMgr.canRecover(BufferFileManager)` 与模式无关（S3 前是 `return JavaBufferMgr.canRecover(bfMgr)`），native 模式下仍会去盘上打开版本文件、探测 Java 恢复文件并**可能返回 true**，而上层拿到 true 后会尝试恢复一个本模式永远不写的快照。当时的修复是加"模式门"（`BufferMgr.java:1383-1390`）。**DA34 更正**：模式门本身是一个真实缺陷——它把 Q4 的"native 实例不写快照"扩大成"native 模式下整个进程都不认恢复文件"，导致 native 开关开着但该实例是 Java 回退实例（如 `LocalManagedBufferFile` 源）且确实写了快照时被谎报为不可恢复（`db.RecoveryDBTest` 4 个用例首条断言失败）。**正确修复：`canRecover` 始终委派 `JavaBufferMgr.canRecover(bfMgr)`（只看磁盘），不受模式影响**；Q4 对 native 实例的约束（`takeRecoverySnapshot` 干净 no-op、`recover` 抛 `IllegalStateException`）保持不变。
3. **已确认无需修复**：门面不存在"半 native 实例"的代码路径——实现选择在构造器里一次性完成，`isNativeEligible` 先于 backend 打开，native 分支不会构造 `JavaBufferMgr`，Java 分支不会保留 `nativeMgr`/`nativeHandle`；驱动对 4 个公开构造器中的 2 个带 `BufferFile` 的逐个取形状验证（`javaShaped=2`）。
4. **偏差（已知取舍，记录在案；结论已被 DA34/DA32 改写）**：`canRecover` 是静态方法、只拿到 `BufferFileManager`，**无法知道某个 caller 最终会不会回退到 Java**。因此在"native 开关打开 + 版本化源（真实工程 DB 总是 `LocalManagedBufferFile`）"的组合下：实例本身是 Java 回退（恢复功能其实还在），但 `canRecover` 仍报告 false。取这个方向的理由：Q4 明确要求 native 模式 `canRecover()==false`；~~S5 删除 `JavaBufferMgr` 后版本化源不再回退，这个 false 就变成严格正确的答案~~ **已被 DA32 取代（拆桥/删 `JavaBufferMgr` 暂缓，`JavaBufferMgr` 长期保留）**，因此"等 S5 后自动严格正确"不再成立；本轮不引入 `canRecover` 的实例级重载（那属于新语义，S4 不允许发明）。代价是：开关打开期间，真实工程 DB 的"崩溃后恢复"入口会被关掉——`L0` 的开关默认关闭，且该开关在 S5 前只用于验证，可接受。**DA34 最终结论**：`canRecover` 改为始终委派 `JavaBufferMgr.canRecover`（只看磁盘），上述"模式门"整体作废；**DA46 最终结论**：生产两个 native 开关默认保持 `false`。
5. 驱动侧两个实现约束（不是产品缺陷）：`LocalBufferFile` 文件后端要求 `bufferSize + 5 >= 512`，所以驱动用 507；`new LocalBufferFile(new File(..), size)` 创建的是**未写头的空文件**，native 内核会报 `Corrupt file` 并回退 Java（`L0 native BufferMgr open failed (gn_bmgr_open: Corrupt file) - falling back to Java BufferMgr`），因此驱动用"先 saveAs 写盘、再只读重开"的方式造合法文件（`reopenSaved`）。

## 5. L0 里**仍然是 Java**的部分（按设计，S4 只给它们定性）

| 面 | 现状 | 在 L0 结束时的归属 |
| --- | --- | --- |
| 恢复快照 / 恢复写入 | native 模式 no-op；`recover(...)` 抛 `IllegalStateException("L0 native BufferMgr: recovery write is not supported (S4)")`；`getRecoveryChangeSetFile()`→null；`clearRecoveryFiles()` 不动盘 | 一直 Java（`RecoveryMgr` 整个类），S5 也不迁 |
| 版本化 / change-map 源 | `LocalManagedBufferFile` 源 ⇒ 整实例回退 `JavaBufferMgr`，WARN 一条固定文本 | 一直 Java；S5 只删门面回退，不迁 change-map |
| pre-cache 线程 | 仅 Java、仅远程 `BufferFileAdapter` 源；native 模式直接返回 | 一直 Java |
| `JavaBufferMgr` 本体 + 它的磁盘 cache 文件（`ghidra*.cache`） | native 模式不构造 ⇒ 不产生 cache 文件；java 模式照旧产生并在 dispose 时删除 | ~~S5 删除（`JavaBufferMgr` 与 `BufferMgr.CACHE_FILE_PREFIX/CACHE_FILE_EXT` 一起）~~ **已被 DA32 取代：`JavaBufferMgr` 长期保留**（change-map 源 / open 工程周期走它），S5 拆桥暂缓；native BufferMgr 只服务 import 周期 |
| Java 侧 `ioPlane` 字节拷贝 | native 分支用 host 侧 `byte[]` 中转 `getBuffer/releaseBuffer` | 一直 Java（Java 是 host，marshalling 不可消除） |
| 未写头/空 GBF 文件的 open | 内核报 `Corrupt file` ⇒ 门面回退 Java 并打固定 WARN | 一直如此（这是回退机制，不是越界能力） |

## 6. 未证明项（有原因，不冒充 PASS）

1. **远程源 pre-cache 的"不该开线程"没有在真远程源上验证**：`JavaBufferMgr.startPreCacheIfNeeded()` 只在 `sourceFile instanceof BufferFileAdapter && isRemote()` 时才建线程，构造一个远程 adapter 需要一个活的 Ghidra Server 连接；纯驱动做不到。驱动打印
   `INFO not-exercisable: remote pre-cache (the only Java pre-cache case) needs a remote BufferFileAdapter, i.e. a live Ghidra Server; … BufferMgr.enablePreCache() returns immediately when impl=NATIVE (S4)`。
   已证明的部分：native 模式下 `enablePreCache()` 与其它任何操作都不新增 pre-cache 线程（线程快照 0→0），且 downcall +0；代码层面 `BufferMgr.java:480-484` 是**在触达任何 Java/native 后端的入口处**直接 return 的。
2. **真实工程 DB（`LocalManagedBufferFile`）在 native 开关打开时的端到端恢复 no-op 没有做 GUI/工程级验证**：这类库在 native 模式下走的是 Java 回退实例（§4 第 4 条），因此"native no-op"只在纯 `LocalBufferFile` 源上成立；驱动用 plain 源覆盖了后者，前者等价于"Java 模式下恢复照旧"（同一 case 在 java 模式的断言）。端到端属于步骤 5 的 MVP 验收。
3. **ABI minor 前向兼容只 WARN 不 disable**（`docs/programdb/design/l0-step4-s4-s5-plan.md §1` 的另一条）本轮未改动、未复测：S1 的 ABI 协商（`EXPECTED_MAJOR=1` + `abi=0x10000` ACTIVE 日志）已覆盖，且本轮没有改 `ghidra_native_db.h`。

## 7. 遗留

- 上面 §4 第 4 条的 `canRecover` 静态门是"模式级"答案；~~S5 拆桥时应把它变成**唯一**答案（届时版本化源也走 native，false 天然正确），或按需加 `canRecover(BufferFile)` 实例级重载~~ **已被 DA34/DA32 取代**：DA34 直接改为始终委派 `JavaBufferMgr.canRecover`（只看磁盘），不再依赖"模式"；DA32 定 `JavaBufferMgr` 长期保留、拆桥暂缓，因此"届时 false 天然正确"的前提不成立。现在加实例级重载属于发明新语义，不做。
- 远程源 pre-cache 的负向证明（§6 第 1 条）建议在步骤 5 的 MVP 验收里用真 Ghidra Server 补一条，或明确把它列为 L0 非目标。