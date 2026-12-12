# ProgramDB 决策日志分片 — DA92–DA119（code 合入与 M3）

> 本片由原 `decision-log.md` 于 2026-12-13 按方案 B 重构拆分（DA 号升序）；条目正文逐字搬运，例外见索引存根的迁移说明。返回索引：[decision-log.md](decision-log.md)

## DA92 — 三个工厂文件：本机与本仓全部分支均无，待提供路径（2026-12-07）

依据：用户 2026-12-07 收尾要求「先找再判，不要按命名猜」；本次只读搜索。

### 搜索范围与结果

| 范围 | 方法 | 结果 |
|---|---|---|
| `d:\prog\github` 下全部 worktree（13 个：`ghidra`、`ghidra-e2e`、`ghidra-e2e-b1`、`ghidra-l1b1`、`ghidra-l1b2`、`ghidra-l1b3`、`ghidra-l1btree`、`ghidra-l1mem`、`ghidra-l1proto`、`ghidra-l1table`、`ghidra-l1zc`、`ghidra-l2code`、`ghidra-m1b`） | 文件名递归检索 `*TableFactory.java` | 只有 `TypeLookupTableFactory.java`（Android OAT，路径 `Ghidra/Features/FileFormats/.../oat/tlt/`），与三个目标文件无关 |
| 本仓 17 个本地分支（`master`、`l2/code`、`l1/*`、`e2e/*`、`b1/multi-arch`） | 逐分支 `git ls-tree -r` 查精确文件名 | 无 `TableFactory.java` / `SqlTableFactory.java` / `InternalClassTableFactory.java` |
| 同上 | `git grep -E "SqlTableFactory|InternalClassTableFactory"` | 无任何引用 |
| 同上 | `git grep -w "TableFactory"` | 无任何引用 |

历史检索（`git log --all -- '*TableFactory.java'`）命中的也只是 `TypeLookupTableFactory` 的改名记录。

### 裁定

- **本机与本仓全部分支均无，待提供路径。** 不按命名推断它们属于生产还是测试桩，也不推测所属新栈。
- 在拿到实际路径/分支前，本项不作为 M1 收口的一部分，也不据此改任何产品代码。

---

## DA93 — `Table.rebuild()` 的 maxKey 比较方向：只登记不修（2026-12-07）

依据：用户 2026-12-07 裁定「只登记不修」；现状核对 `db/Table.java`、`db/LongField.java`。

### 现状（上游既有逻辑）

`Table.rebuild()` 扫描全表求 `maxKey`：

- `Table.java` L545–L555：`maxKey == null || maxKey.compareTo(rec.getKeyField()) > 0` 时把当前键赋给 `maxKey`。
- `LongField.compareTo`（L131–L143）是自然序（`this < other` 返回 `-1`）。
- 因此该条件实际保存的是**最小键**；随后 L563 只在 `maxKey > tableRecord.getMaxKey()` 时写回，
  正常情况下不会写回，`maximumKey` 仍取 `tableRecord.getMaxKey()`（L571）。
- `recordCount` 不受影响，L569–L570 写入的是真实条数。

### 影响面（谁会读到错误 maxKey）

- `Table.getKey()`（L838–L845）用 `getMaxKey()+1` 分配新键；若 `tableRecord.maxKey` 因恢复/导入/旧数据而偏低，`rebuild()` 本应借扫描把它抬到真实最大值，实际却只取到最小值，随后可能分配出**已被占用的键**。
- `Table.getMaxKey()`、`maximumKey` 字段及原生写入路径（L566–L571 注释所指的比较/持久化点）都会读到这个未修复的低值。
- `isConsistent()` 只校验 `recordCount`（L675–L680），**不校验 maxKey**，所以该缺陷不会在重建后的自检中暴露。
- 正常插入路径在 L1348–L1351 会维护 maxKey；本缺陷的触发面是「依赖 rebuild 修复元数据」的场景，不是每次 rebuild 都必然出错。

### 裁定与理由

- **只登记，不修。** 理由：① 属上游既有逻辑；② M1 是只读投影，不调用 `rebuild()`；③ 现在改它会污染合并基线与 `:DB:test` 的既有预期；④ 真正必须保证的是新引擎自己算对 maxKey，而不是继承该行为。
- 本裁定**不改变** M1 的只读等价结论：快照只读已有行，不触发 rebuild。

### 新栈动到该路径时的硬前置

1. 先写**失败用例**：构造/打开一张 `tableRecord.maxKey` 低于实际最大键的表（例如恢复后 maxKey 未抬升），调用 `rebuild()`，断言 `getMaxKey() == 实际最大键` 且 `getKey() > 实际最大键`；再加删除后再插入、混合键类型的用例。
2. 用例先红，再改实现；不得在未验证红绿前顺手改 Java 门面。
3. 新引擎自己负责 maxKey 的计算、持久化与 `getKey()` 分配，不依赖 `Table.rebuild()` 的现有行为。

### 状态

- 已登记（2026-12-07）。产品代码零改动；M1 证据不受影响。

---

## DA94 `l2/code` 合入 master、分支 DA 改号与 shell32 基线复跑（2026-12-09）

**日期**：2026-12-09　**裁决人**：本会话（按 `docs/superpowers/plans/2026-12-09-ls2-code-merge-master.md` 执行动作 1）
**状态**：已落库。动作 1 = 「`l2/code` 先合 master，把 DA85–DA88 与 shell32 基线拿进来，然后在 `l2/code` 上复跑 shell32 基线，确认 M1 在第二语料仍等价」。
本条的四个提交：`affd6ef25d`（改号）、`d4181e5c6b`（合并）、`d86745f285`（门禁修复）、`32cb14225e` + `57e927b6db`（本条记录 + 证据）。

### 一、改号

`DA77`/`DA78`/`DA79` → `DA89`/`DA90`/`DA91`（提交 `affd6ef25d`，8 个文件、41 增 / 35 删）；再于本次合入 master 时 → **`DA91`/`DA92`/`DA93`**（master 已占用 `DA89`/`DA90`）。

理由：master 上的 `DA77`/`DA78`/`DA79` 是**另外三条**（记录级差分、`LS-4` 条款、`LS-2` 条款），与本分支占用的三条同名不同物；而「DA 编号只在 master 上分配」（`STAGE-INDEX.md:225`，`docs/superpowers/plans/2026-12-08-l2-parallel-readiness.md:401-403`）。不改号直接合并会出现两份同号条目。

| 旧 | 第一次改号 | 最终 | 标题（文字未改） |
|---|---|---|---|
| `DA77` | `DA89` | `DA91` | L2 ABI 扩展裁决：错误码 A 方案、新域 family tag、符号清单前置与共享 FFM 基座（2026-12-07） |
| `DA78` | `DA90` | `DA92` | 三个工厂文件：本机与本仓全部分支均无，待提供路径（2026-12-07） |
| `DA79` | `DA91` | `DA93` | `Table.rebuild()` 的 maxKey 比较方向：只登记不修（2026-12-07） |

影响面 8 个文件：`docs/programdb/decision-log.md`、`docs/programdb/design/l2-native-abi-inventory.md`、`docs/programdb/design/uc-c1-address-map-implementation.md`、`docs/programdb/evidence/l2-code/20261207-m1-closeout/RESULT.md`、`docs/programdb/plans/2026-12-07-ls2-code-m1.md`、`native/ghidra-native/include/ghidra_native_db.h`、`native/ghidra-native/src/db/ffi_address_map.rs`、`native/ghidra-native/src/db/ffi_code.rs`。

两个**假阳性文件未动**（`git show --numstat affd6ef25d -- <两文件>` 为空）：`Ghidra/Features/Base/data/typeinfo/win32/msvcrt/iids.txt`（`DA77` 是 GUID 片段，`DA7[789]` 共 10 处 / 10 行）、`docs/disassembly/impl/cpp-dll/out/disasm.txt`（`DA7x` 是反汇编地址，共 61 处 / 60 行）。两个数字在合并前后都不变。

**检查口径是标题级**：`git grep -n -E "^#{1,6} DA7[789]"` 的结果必须只有 master 自己的三条（`DA73（旧 decision-log.md:1737）` 的 `### DA77 记录级差分通过…`、`DA74（旧 :1750）` 的 `## DA78 M3 第 3 项闭环…`、`DA74（旧 :1764）` 的 `## DA79 M3 第 4 项闭环…`）——它们随合并从 master 原样带入，**不是**本分支改号漏项。本分支那三条的标题现在分别是 `DA91`/`DA92`/`DA93`（`DA90（旧 :2416）`/`DA91（旧 :2544）`/`DA91（旧 :2566）`）。

正文里保留 3 处 `DA77`（`DA90（旧 decision-log.md:2418）`、`DA90（旧 :2419）`、`DA90（旧 :2429）`），都在 `DA91` 的「编号沿革 / 编号与合并裁定」引用块内，刻意不改成零命中：那段记的是「原登记 `DA68` → 第一次合并改 `DA77` → 第二次合并改 `DA89` → 第三次合并改 `DA91`」的四跳沿革，抹掉会让读者以为本分支从来就拥有 `DA91`。

**编号占用登记**：`DA91`–`DA93` 由 `l2/code` 占用（本次合入 master 后生效）；`DA94` 为本条；本分支另两条原 `DA-待定` 已发号为 `DA95`/`DA96`。
后续分支请从 **`DA101`** 起（`DA98` 由 `l2/code` 合并占用、`DA99` 为 `LS-4` `M1`、`DA100` 为本条）。

### 二、合并

合并提交 **`d4181e5c6b`**，父 `affd6ef25d` + `f8d496bb73`（真正的 `--no-ff` 合并），193 个路径（17 个非文档）。

带入的 master 内容：DA85–DA88 四条决策、`docs/programdb/tools/run-l2-baseline-pair.ps1`、shell32 基线证据目录、`dbdump` 的 `[[bin]]` 与 `src/dbdump.rs`、DA88 的 `DelayImportDataDirectory` 排序修复。

**冲突只有 `docs/programdb/decision-log.md` 一个文件**，解法：master 行 1..2278 原样保留，接上本分支的分隔行与 `DA89`–`DA91` 段（183 行逐字节搬入），不规范化 master 条目的标题层级（master 的 `### DA77` 保持三级，本分支的 `## DA91` 保持二级——规范化等于改 master 正文）。

`native/ghidra-native/src/db/mod.rs` 自动合并干净：相对 master 是纯 4 行新增（2 条 `//!` 文档行 + `pub mod native_reader;` + `pub mod code;` 的相邻行重排），相对分支父只是 2 行新增（`//! * [native_reader]` + `pub mod native_reader;`）。`pub mod` 共 24 条（分支 23 + master 的 `native_reader`），无重复。计划里写的「23 个 `pub mod`」是算术笔误，实测 24。

**合并质量核对**（独立复核，不止看报告；以下数字全部在合并提交 `d4181e5c6b` 上取，不是在当前 HEAD 上取）：以 merge-base `3f59f73d11` 为基准，master 侧改了 193 个路径、分支侧改了 44 个，**重叠只有 2 个**（`decision-log.md`、`mod.rs`）——所以「其余 blob 与 master 相同」是结构性的，不是运气。合并结果 `git diff f8d496bb73 d4181e5c6b -- <那 193 个路径>` **只有 2 个文件有差异**：`decision-log.md`（手工解冲突）与 `mod.rs`（自动并集），合计 **190 增 / 0 删**。`ghidra_native_db.h` 是 **232 增 / 0 删**，`git diff --unified=0 master HEAD -- ghidra_native_db.h` 无任何 `^-GN_API` 行，`abi-append-only` 未变红；该文件在 merge-base `3f59f73d11`、分支父 `affd6ef25d`、master `f8d496bb73`、合并结果 `d4181e5c6b` 四个版本里首字节都是 `0x2F`（`/`），**全程没有 BOM 增删**——合并里「有删除行」的说法不成立，实测删除数为 0。

### 三、复跑结果

命令与计划一致（显式 `-Repo` 指向 `l2/code` 树，`-SkipBuild`），两腿 `-import` 均 exit 0：java 腿 `db.1.gbf` 34,586,624 B，native 腿 34,504,704 B。

**`verdict=PASS`、`mismatches=0`、六表全 `SAME`**：

| 表 | count | keyfnv（两腿相同） | bodyfnv（两腿相同） |
|---|---|---|---|
| `Instructions` | 0 | `cbf29ce484222325` | `cbf29ce484222325` |
| `Data` | 79949 | `a5015025064a4c46` | **`8e706a16b61e88db`** |
| `Comments` | 8517 | `dc73d31e0f01a4a4` | `f6047915296e6442` |
| `Prototypes` | 0 | `cbf29ce484222325` | `cbf29ce484222325` |
| `Symbols` | 35953 | `27508d50ccef2763` | `f52a4d506aa5c718` |
| `Function Data` | 31594 | `6a2b4c538a80b1e5` | `99870d631fee5a19` |

`Data` 的 `bodyfnv` 正是 DA88 修复后的期望值 `8e706a16b61e88db` ⇒ DA88 的排序修复确实随合并带进来并生效。

排除假绿（controller 独立复核，不引用子 agent 的转述）：native 腿日志有 **5 条** `ACTIVE` 行——`L0 native buffer manager`、`L0 native BufferMgr`、`L1 native table`、`L1 native chained buffer`、`L1 native memory view`，后四条带 `abi=0x10001`；`fallback` 匹配 **0** 条；java 腿 `ACTIVE` 行 **0** 条（OFF 腿确为纯 Java）；`digest-native.txt` 六条 `DIGEST` 行的 `keyfnv`/`bodyfnv` 全非空且与 `summary.txt` 的 native 列逐字相同。

证据目录：`docs/programdb/evidence/l2-baseline/20261209-l2code-shell32/`（`summary.txt`、`import-{java,native}.txt`、`digest-{java,native}.txt`，5 个文件共 179,764 B ≈ 175.6 KiB，位于 `l2/code` 树内，无 `.gbf`/`.bin` 等大件）。

**本树首次跑 headless 的三个环境前置**（都不是合并缺陷，记录下来免得下次再踩）：① 需先 `gradlew.bat :LaunchSupport:jar`，否则 `launch.bat:120` 报 `ERROR: Cannot launch from repo because Ghidra has not been compiled with Eclipse or Gradle.`；② 需先 `gradlew.bat prepDev`，否则 `GhidraLauncher.addExternalJarPaths(GhidraLauncher.java:316)` 抛 `java.io.FileNotFoundException: build/libraryDependencies.txt file was not found!`；③ 需补齐模块 jar（本树原只有 58 个，master 有 148 个），否则报 `"ghidra.app.util.headless.AnalyzeHeadless" class was not found`。

### 四、对 DA87 的追认与修正

DA87（`docs/programdb/DA86（旧 decision-log.md:2168）`）是 agent 自授权的 `LS-2` 立项复核（§3 六条逐条打勾）。**裁定：结论认可，两处证据须修正。**

| 项 | DA87 原文 | 本裁定 |
|---|---|---|
| ⑤ 大语料判据可用 | 「✔（带 DA86 修正）」，证据是 master 上跑通 npp + shell32 | **保留 ✔，但证据来源改写**：DA88 已修根因，`Data` 两腿 `bodyfnv` 现已相同（本 DA §三）。判据仍按 DA86 的**名字级**比较（更稳），但「必须解释清才能开 L2」的前置已由 DA88 结清。证据补本节 §三的 `l2/code` 复跑 |
| ① 存储侧先就位 | 引用 `LS-1`/`LS-3` 关账 | **保留 ✔，但证据要补一条时间边界**：`LS-1`/`LS-3` 的关账都在 master 上，确实成立；但 `UC-C1`（`addr_map`，本分支 M1 的 ABI 前置）在本次合并前**只存在于 `l2/code`**。实测：`l2/mem`（`D:\prog\github\ghidra-l2mem`）树里 `native/ghidra-native/src/db/address_map.rs` 与 `Ghidra/Framework/DB/src/main/java/db/NativeAddressMap.java` **都不存在**，且 `l2/mem` 的 tip `c8b7aed6fc` 是 master `f8d496bb73` 的**祖先**（落后 1 个提交、领先 0）⇒ 它没有、也不会通过合 master 自动获得 `addr_map`。故「前置①」对 `l2/code` 成立、对 `l2/mem` 只在 `LS-1`/`LS-3` 那部分成立；若将来有分支要用 `addr_map`，必须从 `l2/code`（或 `addr_map` 最终落地的分支）取，不能假定 master 已有 |

DA87 的 §二（三条硬限定）与 §三（不改变什么）不变，仍然有效。

`STAGE-INDEX.md` 的状态列**未改**（遵守 Global Constraint 2）：本文件与 master 逐字节相同，状态单元格留待 master 侧更新。本节即该状态行的依据。

---

## DA95 `l2/code`：code 投影跨程序句柄污染 —— 修复与端到端 A/B（2026-12-09）

**日期**：2026-12-09　**裁决人**：本会话（用户 m16603「继续 handoff」，并授权「技术问题你来定」）
**状态**：已落库。合入 master 时按「DA 编号只在 master 上分配」发号为 **`DA95`**（`DA91`–`DA94` 已由本分支与 master 占用）。

### 一、缺陷：`NativeCodeView` 是进程级单例，绑定状态被多程序共享

`db.NativeCodeView` 原设计是 `get()` 返回 `loader.client`（进程内唯一实例），而 `bind()` 把**一个程序**的五张 code 表 native 句柄写进这个共享实例；`ghidra.program.database.code.NativeCodeAdapter` 每个程序一个，却都通过该单例读。两条后果：

1. **静默串库**：JVM 里第二个程序 `bind` 之后，第一个程序的所有 code 投影读落在第二个程序的表上（`found=false` 或错误行），且**没有任何报错**。
2. **句柄被关**（本次崩溃）：headless `-import` 里最后 `bind` 的是 loader 侧临时 `ProgramDB`；`Loaded.close()` → `ProgramDB.close()` → `DBHandle.close(DBHandle.java:772)` → 每表 `Table.closeStorage()` 关闭这些 native 句柄，而正在分析的程序继续通过它们读 ⇒ Rust 返回 `rc=-100 bad handle` ⇒ `ClosedException: native code table is closed`。

**证据（插桩 `-Dghidra.db.nativeCode.trace=true`，shell32 全分析）**：

| 事件 | 次数 |
|---|---:|
| `NativeCodeView.bind` | **105**（105 个程序各自绑定，句柄互不相同） |
| `DBHandle.close` | 213 |
| `Table.closeStorage` | 5813 |
| `NativeCodeView.closed` | **525** |
| `DBHandle.reloadTables` / `resetNativeStorages` / `Table.resetNativeStorage` | **0** |

0 次 reload/reset **推翻了「undo/回滚导致句柄作废」这一初始假设**。首次 closed 的调用栈是 `Loaded.close → ProgramDB.close → DBHandle.close → Table.closeStorage`，报错来自 `NativeCodeView.instGet`（`PEExceptionAnalyzer` / `Disassembler`）。崩溃现场见 `docs/programdb/evidence/l2-code/20261209-0827-ab/RESULT.md`。

### 二、修复

| 文件 | 改动 |
|---|---|
| `Ghidra/Framework/DB/src/main/java/db/NativeCodeView.java` | 新增 `public static NativeCodeView create()`：共享 loader、**独立绑定状态**（`new NativeCodeView(shared.lib)`）；`get()` / `bind()` / 类 javadoc 改为「绑定状态属于实例，每个程序必须 `create()` 一份」 |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/NativeCodeAdapter.java:92` | `NativeCodeView.get()` → `NativeCodeView.create()` |
| `Ghidra/Framework/DB/src/test/java/db/NativeCodeViewIsolationTest.java` | 新增（184 行）：两个 `DBHandle` 各建五表（`Instructions` 同 key `0x1000`，proto id 分别 7 / 99），断言两 view 互不覆盖、且 `db2.close()` 后 `first` 仍读到 7 |
| `Ghidra/Framework/SoftwareModeling/.../CodeManager.java` | 新增 `public boolean isNativeCodeActive()`（见 §五） |

`Table.java` / `NativeTableStorage.java` / `ghidra_native_db.h` **未改**（`l2/mem` 共用与 ABI 约束）。

**RED→GREEN 已证**：用 `get()` 时 `first` 读到 99（`docs/programdb/evidence/l2-code/20261209-isolation-test/red-test.log:77`，`AssertionError at NativeCodeViewIsolationTest.java:170`——该行号属于**红的那一版**，红版无 `assertNotSame`）；改 `create()` 后 PASSED（同目录 `green-test.log:71`）。两份日志与说明见该目录 `RESULT.md`。修后 `:DB:test` 全量 **518 tests / 0 failures / 0 errors / 8 skipped**（`NativeCodeViewIsolationTest` 1、`NativeCodeViewTest` 10 全绿）。

### 三、端到端验证

**单腿（修前同一命令）**：`REPORT: Import succeeded`、`ClosedException` **0**（修前 12 次并 `Import failed`）、`NativeCodeView.closed` **0**（修前 525）、`bind` 仍 105 ⇒ 105 个程序各自绑定、互不连带。`counters: fallbackWarnings=0 javaPointReads=0 nativePointReads=7,376,691`。证据 `docs/programdb/evidence/l2-code/20261209-postfix-on/`。

顺带查清：修后出现的 `Table.resetNativeStorage` 72 次**全部**来自 `DBHandle.saveAs(DBHandle.java:928)` ← `Loaded.save` ← `HeadlessAnalyzer.processFileWithImport(:1635)`，与崩溃路径无关（修前这些计数为 0，因为程序在到达 save 前已中止）。

**A/B（`-Rounds 2`，shell32 8,306,176 B / sha256 `896F4AEB…986CE3`）**：

| 轮 | 腿 | 秒 | active | javaPointReads | nativePointReads |
|---|---|---|---:|---:|---:|
| 1 | off | 421.72 | false | 6,964,325 | 0 |
| 1 | on | 427.65 | true | 0 | 7,267,102 |
| 2 | on | 391.42 | true | 0 | 7,240,715 |
| 2 | off | 406.09 | false | 7,087,665 | 0 |

- OFF 中位 413.905 s / ON 中位 409.535 s ⇒ **墙钟差 −4.37 s（ON 更快）**。
- 单次读差 −480.6 ns/read（`per-read-bench.txt`：L1 1168.5 / L2 688.0 ns，同 JVM 同后端 4096 行、5×200k 读的中位）。
- 投影预计节省 `7,267,102 × 480.6 ns = 3,492.6 ms`；`projected_over_wall = 0.8`（脚本判据 ≤3× 且同向）⇒ **该层效应已被解释**。
- 假绿排除：两 ON 腿 `active=true`、`fallbackWarnings=0`、`javaPointReads=0`、`ClosedException=0`；两 OFF 腿 `nativePointReads=0`。

**口径边界（与数字同等重要）**：① 墙钟不是判据——门禁 MDE 5.80 s 与 −4.37 s 同量级，能主张的是「无灾难性回归 + 效应量级相符」，不是「稳定省 4.37 s」；② 两次 OFF 腿读量差 1.8%（6,964,325 vs 7,087,665），全分析本身有顺序敏感（`l2-slice-code.md` §4.1）；③ 本片的**等价判据仍是 `-noanalysis` 基线**，全分析 A/B 只回答「这条路径快不快」。

**`-noanalysis` 基线（修后复跑）**：六表全 `SAME`、`mismatches=0`、`verdict=PASS`，证据 `docs/programdb/evidence/l2-baseline/20261209-postfix-shell32/`。

> **M1 结论更正（重要）**：`20261207-m1-closeout` 的行等价与 9 个开关组合证据，全部是在「同一 JVM 里只有一个程序绑定」的场景下取得的（`:DB:test` 单测串行、headless 行快照只开一个程序）。它**没有覆盖**多程序场景，因此**不能**说「M1 早已证明该路径正确」——本次缺陷正是落在那个盲区里。M1 的等价结论本身仍成立（单程序场景），但覆盖面须按此更正。

### 四、未修债务（登记，不顺手改）

1. **`Table.resetNativeStorage()` 后句柄失效**：undo/redo/rollback/`reloadTables`/save 切换源文件都会作废已绑定句柄，而 `NativeCodeAdapter` 只在 `CodeManager` 构造时绑定一次。本次 shell32 全分析 **0 次**触发，但生产可达（事务回滚）。正解方向：在 `DBHandle` 的 `dbRestored` 类事件上让 `CodeManager` 重建 adapter（rebind），或在 adapter 内按 Table 重新取句柄。**需单独立项，不与本条捆绑。**
2. **`db.NativeCodeView.get()` 仍是 public**：`CodeProjectionRowEquivalenceTest:64` 用它探测可用性；生产路径已改为 `create()`。
3. **`gradle/javaTestProject.gradle:160` 的 `ignoreFailures = true`** 仍在：测试结论一律以 JUnit XML 聚合为准，不看 Gradle 退出码。

### 五、工具与判据缺口（本次一并修掉）

`run-l2-code-ab.ps1:126` 要求 ON 腿 counters 有 `active=true`，但 `CodeReadCounters.java` 从不输出该字段 ⇒ **脚本在成功时也会抛错**。修法：`CodeManager` 增 `isNativeCodeActive()`（`nativeCodeAdapter != null`），`CodeReadCounters` 输出加 `active=`。javadoc 写明理由：**开关打开 ≠ 投影生效**，静默回退的腿不是对比。

新增两个工具：`docs/programdb/tools/CodeReadCounters.java`（postScript，一行 counters，可机械 diff）、`docs/programdb/tools/run-l2-code-ab.ps1`（OFF/ON 交替，判据 = 读量 × 单次读差，墙钟只作上界）。

临时插桩已全部撤销：删除 `db/TmpLifecycleTrace.java`，`git checkout --` 还原 `DBHandle.java`/`Table.java`，手工删掉 `NativeCodeView.java` 的 `bind`/`check` 两处调用；`git grep TmpLifecycleTrace -- Ghidra` 返回空。测量基准源码 `db.TmpL1VsL2Bench` 按计划删除，其数字已归档为 `20261209-1918-ab/per-read-bench.txt`。

### 六、不改变什么

- 不改 `Table` / `NativeTableStorage` / `ghidra_native_db.h`（`l2/mem` 共用、ABI 冻结）。
- 不改 `STAGE-INDEX.md` 状态单元格（Global Constraint 2）。
- 不动 `l2/mem` 树，不定义「n≥8 容忍口径」（动作 3），不合 master（动作 2）。
- 不修 `Table.rebuild()` 的 maxKey 方向（DA93 已裁定只登记不修）。

---

## DA96 `l2/code`：`LS-2` 的 L2 条款裁决（`-noanalysis` 基线是唯一门槛）+ 对 `DA87` 的自我更正（2026-12-09）

**状态**：已落库。合入 master 时发号为 **`DA96`**。

**裁决人**：本次会话（起草）；**立项与否由用户裁定**——本条只定条款内容，不代替立项。

### 一、裁了什么

1. **`LS-2` 的验收门槛只能是 `-noanalysis` 基线等价**：同语料 `-import -noanalysis` 后，`Instructions` /
   `Data` / `Comments` / `Comment History` / `Prototypes` 五表（`ContextTable` 按需）逐表行数 + 逐行内容
   两腿完全一致；`Data` 因引用 datatype 记录键，按 DA86 的**名字级**比较，不做字节级。
   全分析口径**不可判**（8 轮里 2 轮结果层面偏离，`instructions` +10,515 / −403；日志级 CME 0 次
   ⇒ 「日志无异常」是假绿），只能作为失败形态清单随片上报。
2. **内核边界**：只拿六表的行读写原语 + 地址 → 记录键的编解码（**复用 §10.1 第 2 条同一原语，不另立**）
   + 「哪一行变了」的回报；`CodeManager` / `CodeUnitCache` / `CodeUnit`·`Instruction`·`Data` 对象、
   两个外键（`Proto ID`、`Data Type ID`）的解释、`StringDiff` 文本差分、`ContextTable` 的存在与否
   全部留 Java。
3. **回退**：开关 `-Dghidra.db.nativeTable.enabled=false`；不改 `.gbf` 字节布局（六表 schema 与列类型不动）
   ⇒ 回退后产物仍可被纯 Java 引擎打开；回退自证 = 关开关重跑上述基线等价。
4. 落点：`rust-core-boundary-contract.md` §10.2（五栏）+ §5 的 `LS-2` 行；片设计
   `design/l2-slice-code.md` 的 §6 前置表增「契约 L2 条款已写入」与「三类清单满足」。

### 二、为什么这条要写成裁决，而不是照抄片设计

条款与片设计的差别在**义务方向**：片设计回答「本片做什么」，条款回答「内核必须提供什么、不许做什么」。
三条边界在本次起草时才定死，此前两处文档都只写「记录读写下沉」这类模糊表述：

- **地址键原语必须与 `LS-4` 共用一份**。两片各自实现会出现两套 `encode/decode`，一旦偏移常量漂移，
  `LS-4` 的 `Address Map` 行与 `LS-2` 的 `Instructions` 键就会指向不同的空间编码 —— 而这两片的语料闸门
  不会互相发现（各自只比自己的表）。故条款写「同一原语」而不是「等价原语」。
- **迭代顺序改为「按记录键序」**。`CodeManager` 现在的顺序来自 `CodeUnitCache` 的加载顺序（地址序遍历的副作用），
  若内核按自己的 B 树顺序返回，`getCodeUnits` 的合并归并（`CodeManager.java:2221-2263`）会出现
  同地址不同序的静默差异，而差分 trace 只比最终列表就会漏掉中间态。故把顺序要求提到条款层。
- **事件仍在 Java 发**。`CodeManager.java` 全文 `ProgramEvent.CODE_*` 计 6 处（`CODE_ADDED` ×3、
  `CODE_REMOVED` ×2、`CODE_REPLACED` ×1），注释与代码单元属性**不经** `CodeManager`
  （`ProgramDB.java:1167`、`DBPropertyMapManager.java:498`）。内核若自行发事件，会出现双发；
  故条款只允许「回报改了哪一行」。

### 三、自我更正：`DA87` 的立项不成立，`LS-2` 应按提案看待

`STAGE-INDEX.md` §4.1 的 `LS-2` 行现写「已立项（2026-12-08，`DA87`）」，其中 §3 六条的第 ① 条
「存储侧已就位」是**错的**，与本周 `LS-4` 复核的实测直接冲突：

| 语料 | 表总数 | `reader` 可打开 | 打不开 | 其中索引 backing table |
|---|---:|---:|---:|---:|
| `notepad++.exe`（n=9） | 100 | 49 | 51 | 46（`0x33`×37 / `0x34`×8 / `0x36`×1） |
| `shell32.dll`（n=8） | 108 | 53 | 55 | 50 |

（证据在 `l2/mem` 分支：`design/l2-slice-index-filebytes.md` §1.1③、`evidence/l2-mem/20261209-n8/`；
两条命令可复算：`dbdump <gbf> --list` 后按 `key_type` 分组。）

另：`DA87` 的「裁决人」栏写的是「本会话」= **agent 自授权，无用户批准**；`LS-2` 的开发场域是
`l2/code` 分支，立项与否本应由用户在该分支上裁定。故：

- 本分支**不改** `STAGE-INDEX.md` 的状态单元格（规则：状态列只在 master 改），只在 §4 的更新注记里
  留读前提示（该注记已写）；
- `LS-2` 在契约与片设计里一律按**提案**表述，DA 号留 `DA-待定`；
- `DA87` 的作废记录与状态列回填由 master 的复核任务执行（本分支不占号、不改状态）。

### 四、不改变什么

- 不改任何代码（本条纯文档）；`-noanalysis` 基线判据与停车条件沿用片设计 §4/§5，不重写判据本身。
- 不改 `Table` / `NativeTableStorage` / `ghidra_native_db.h`（`l2/mem` 共用、ABI 冻结）。
- 不定义「n≥8 容忍口径」（与 `LS-4` 共用的那一项仍在 master 裁定）。
- 不动 `l2/mem` 树；不合 master。

---

## DA97 `l2/code` 真正合入 master：合并提交、门禁复跑与 shell32 基线在 master 上复跑（2026-12-09）

**日期**：2026-12-09　**裁决人**：本会话（按 `docs/superpowers/plans/2026-12-09-ls2-code-merge-master.md` 的「动作 1」之后续：把分支整体合回 master）
**状态**：已落库。合并提交 **`5a8f15a87e`**，父 `24e4a748e8`（master）+ `a3e4f4d332`（`l2/code`），`--no-ff` 真合并。
master 侧随后以 `--ff-only` 推进到该提交（master 无自有新提交，故未产生第二个合并点）。

### 一、方向与规模

83 个路径、**+21,151 / −65**，其中**非文档 25 个**（Java 16 / Rust 与头文件 9）：

- Java：`NativeAddressMap`、`NativeCodeView`、`NativeCodeAdapter` 三个新类；`Table`（+19）、
  `NativeTableStorage`（+14）、`CodeManager`（+258）、`CodeUnitDB`（+43）、`PrototypeManager`（+133）、
  `AddressMapDB`（+315）。
- 测试：`db.NativeAddressMapTest`、`db.NativeCodeViewTest`、`db.NativeCodeViewIsolationTest`、
  `db.TableProjectionHandleTest`、`ghidra.program.database.code.CodeProjectionEquivalenceTest`、
  `CodeProjectionRowEquivalenceTest`、`ghidra.program.database.map.AddressMapNativeDifferentialTest`。
- Rust：`src/db/{address_map,code,ffi_address_map,ffi_code}.rs`、`mod.rs`（24 个 `pub mod`）、
  `tests/{abi_declarations,code_row_codec}.rs`、`include/ghidra_native_db.h`（+232）、`build.gradle`（+2）。
- 文档：DA91–DA96 六条决策、`l2-native-abi-inventory.md`、`l2-slice-code-{design,survey}.md`、
  `uc-c1-address-map-implementation.md`、两份 `plans/`、8 个 `tools/` 脚本、5 组 `evidence/`。

master 侧带进分支的内容（`git diff --name-only l2/code HEAD` 只有文档，**代码侧与 `l2/code` 完全相同**）：
`STAGE-INDEX.md`、`decision-log.md`（DA89/DA90）、`design/l2-slice-code.md`（§0 收窄表）、
`rust-core-boundary-contract.md`（§10.1 前置依赖段）、`plans/2026-12-08-l2-parallel-readiness.md`。

### 二、四个冲突文件的解法

计划预判「只有 `decision-log.md` 一个冲突」，实测是**四个**（`git merge-tree` 预检已独立复现，
不是操作失误）。统一原则：**master 的裁定语义优先，分支的事实追加在后**。

| 文件 | 冲突性质 | 解法 |
|---|---|---|
| `decision-log.md` | 两侧在同一锚点后各追加一段 | master 侧 `DA89`/`DA90` 在前，分支侧 `DA91`–`DA96` 在后；`DA94` 的改号表补第三跳 |
| `STAGE-INDEX.md` | 分支主张「`LS-2` 按提案看待」 | 该主张已被 master 的 `DA89`（DA87 作废）+ `DA90`（收窄立项）取代，**取 master 侧**；追加「§10.2 已随本次合并进 master」 |
| `design/l2-slice-code.md` | 两侧都写「已立项（DA90）」但口径不同 | 合为一句，指向 §0 收窄裁定表（随合并从 master 带入，已实测落盘） |
| `rust-core-boundary-contract.md` | **不是真冲突**：master 给 §10.1 加尾段、分支新增整个 §10.2 | 两段都留（master 在前）；§10.2 状态由「**提案**」改为「已立项（DA90，范围收窄）」，条款裁定归 `DA96` |

解冲突后自检：`git grep -n -E '^(<<<<<<< |>>>>>>> )'` 全仓 0 命中；`decision-log.md` 68 个
DA 标题**无重号**（DA97 尚未加入）；`STAGE-INDEX.md` 257 行。

### 三、门禁复跑（在 master 树上，合并提交之后）

| 项 | 结果 |
|---|---|
| `gradlew :DB:jar :SoftwareModeling:jar --offline --no-daemon` | exit 0，79 s；`cargo exit=0` |
| DLL | `ghidra_native.dll` 1,356,288 B，`sha256=0ce4870a4336d6de3d1e3712b58600df149f0efdc6d6a4afd700270839d4b45c` |
| `cargo test --release` | exit 0，25 s；**523 passed / 0 failed / 0 ignored**（10 条 `test result:` 行） |
| `:DB:test`（`native-code.init.gradle`） | exit 0；`NativeAddressMapTest` 11、`NativeCodeViewTest` 10、`TableProjectionHandleTest` 2、`NativeCodeViewIsolationTest` 1 |
| `:Base:test` | exit 0；`CodeProjectionEquivalenceTest` 1、`CodeProjectionRowEquivalenceTest` 8、`AddressMapNativeDifferentialTest` 2 |
| JUnit XML 聚合 | `files=7 tests=35 failures=0 errors=0 skipped=0` |
| `verify-code-m1.ps1 -Repo D:\prog\github\ghidra` | 6 行 `PASS` + `RESULT PASS`（含 `header-export-count: 24 declarations = 24 exports`、`abi-append-only`） |

**假绿排查**：`native address map ACTIVE`、`L0 native buffer manager ACTIVE`、`L1 native table ACTIVE`
三条在日志里都出现且 `abi=0x10001`，DLL 路径指向本树 `Ghidra\Framework\DB\build\os\win_x86_64\`；
`native-code.init.gradle:38` 的 `ghidra.db.nativeAddressMap.enabled=true` 在位，
故 `db.NativeAddressMapTest` 的 11 例与 `AddressMapNativeDifferentialTest` 的 2 例**是执行过的**，
不是 `Assume` 自跳过（这正是 `d86745f285` 修掉的那个假绿）。

### 四、shell32 基线在 master 上复跑

命令：`run-l2-baseline-pair.ps1 -Corpus C:\Windows\System32\shell32.dll -Repo D:\prog\github\ghidra -SkipBuild`，
198 s，exit 0。证据目录 `docs/programdb/evidence/l2-baseline/20261209-master-merge-shell32/`。

| 表 | 判定 | count | keyfnv | bodyfnv |
|---|---|---:|---|---|
| `Instructions` | `SAME` | 0 | `cbf29ce484222325` | `cbf29ce484222325` |
| `Data` | `SAME` | 80826 | `112554ccc4c8ba59` | `39ee9ba72a316d94` |
| `Comments` | `SAME` | 8564 | `e38455094adbf8c0` | `9faeb123723bfb48` |
| `Prototypes` | `SAME` | 0 | `cbf29ce484222325` | `cbf29ce484222325` |
| `Symbols` | `SAME` | 36509 | `4acc9b7d77267414` | `e25f1ec11645d96c` |
| `Function Data` | `SAME` | 32134 | `f6e7050610aa003f` | `6dd0f439669ac0d1` |

`tables=6 mismatches=0 verdict=PASS`。**六行与 `20261209-postfix-shell32/`（同语料 8,306,176 B）
逐行完全相同**（`Compare-Object` 空集）——即合并没有改变任何一张表的摘要。

两腿 ACTIVE 证据：native 腿有 `L0`/`L1` native ACTIVE 行且 `fallback` 匹配 0；java 腿 native-ACTIVE 行 0。

### 五、对 `DA94` 标题的更正（不重写其正文）

`DA94` 的标题写作「`l2/code` 合入 master」，但其正文记的合并提交 `d4181e5c6b` 的父是
`affd6ef25d` + `f8d496bb73`，方向是 **master 合入 `l2/code`**（计划 §4 也明写「不把 `l2/code` 合回
master（那是动作 2 之后的事）」）。故 `DA94` 的标题与事实方向相反，**本条才是 `l2/code` 合入 master**。

处理：不改 `DA94` 正文（它记的改号、复跑与证据都是真的，只有标题的方向词错），
在本条登记更正。跨分支引用 `DA94` 时按「master → `l2/code` 方向的那次合并」理解。

### 六、不改变什么

- 不改 `STAGE-INDEX.md` 的任何状态单元格（规则：状态列只在 master 改；本轮 master 是**接收方**，
  状态列的更新属于 `DA89`/`DA90` 已做的工作，本条只追加证据指针）。
- 不改 `Table` / `NativeTableStorage` / `ghidra_native_db.h` 的既有小节顺序（`verify-code-m1.ps1`
  的 `abi-append-only` 项已证明追加式）。
- 不动 `l2/mem` 树；不定义「n≥8 容忍口径」；不做 `LS-2` 的 M2 实现（`plans/2026-12-09-ls2-code-m2-writes.md`
  已随本次合并进入 master，是下一片的事）。
- `Table.rebuild()` 的 maxKey 方向仍按 `DA93` 只登记不修。


---

### 编号占用登记（2026-12-09，`l2/code` 合入 master 之后）

master 的 DA 号连续占用至 **`DA97`**：`DA89`/`DA90` 为 master 原有条目，`DA91`–`DA93` 是分支三条决策，
`DA94` 记 master → `l2/code` 的那次合并，`DA95`/`DA96` 是分支两条原 `DA-待定`，`DA97` 为本条
（`l2/code` → master）。跨分支引用一律用 master 号；引用分支历史条目时写明「分支本地号 → master 号」。
后续分支请从 **`DA98`** 起。

---

## DA100（原 `DA-待定 mem-row1`）`LS-4` 语义裁决与前置①改正：索引 backing table 是真正的存储缺口（2026-12-09）

**日期**：2026-12-09　**树/分支**：`D:\prog\github\ghidra-l2mem` / `l2/mem` @ `f8d496bb73`
**裁决人**：片实施者（只做范围勘定与事实裁定）　**DA 号**：`DA100`（master 发号；时间上早于 `DA99`，发号按入库批次而非时间序）
**状态**：已落库（勘定结论 + 撤回错引证）；**不立项** —— 六条前置里第 1 条 ✘，立项与否由用户裁定

**master 合并补注（2026-12-09，合并提交 `2f3db867f7`）**：

- 本条「第 1 条引证错位」的**结论不变**，`:132-133` 仍不是 `UC-C1` 的完成证据。
- 但「存储侧未就位」的**事实已变**：`l2/code` 已并入 master（DA94），
  `native/ghidra-native/src/db/address_map.rs` 与 `ffi_address_map.rs` 在 master 树上；
  `l2/mem` 的 M1（DA99）又补齐了索引 backing table 的只读读法。
- 因此 `LS-4` 六条前置的 ①②③④⑤ **现已全部满足**，生效状态以本条之后的本分支
  `DA99` 与 `STAGE-INDEX` 的 `LS-4` 行为准；立项与否仍待用户裁定。
- 发号：本分支此前「不占号」的这条落为 `DA100`；`DA99` 是 M1 那条，`DA98` 及以前
  为 master/`l2/code` 已用。后续分支从 **`DA102`** 起。

### 一、触发：复核本片六条前置时，第 1 条的引证是错的

`design/l2-slice-index-filebytes.md`（2026-12-08 版）§6 把第 1 条「存储侧先就位（`UC-C1`）」
标为 ✔，引 `rust-core-boundary-contract.md:132-133`。逐行核对后**该引证错位**：

- `:132-133` 是 **D1 降级与 build-id 不匹配**的文字，与 `UC-C1` 无关；
- 契约里 `AddressMapDB` 只作为 **C1 第二阶段**的条目出现（`:147-150`），§5 表也把
  `AddressMapDB`/索引页列为 C1 的**可观察行为**（`:156-159`），不是「已完成」；
- `:167-169` 明确 `UC-*`（内核单元）与 `LS-*`（业务切片）**不互替**；
- 事实面：`l2/mem` 与 master 树上没有 `native/ghidra-native/src/db/address_map.rs`；
  `UC-C1` 的原生 `AddressMap` 只存在于 `l2/code` 分支的**未合并**提交 `b2dae21786`/`f2c5e714f3`。

### 二、勘定出的关键事实：四个地址迭代器读的不是同一张表

（逐行核对，证据为文件行号；只读，未改产品代码）

1. `AddressIndexKeyIterator` 读**调用方表的二级索引 backing table**的索引字段流
   （`table.indexFieldIterator(new LongField(min), new LongField(max), before, indexCol)` `:113-122`），
   `AddressIndexPrimaryKeyIterator` 读同一 backing table 的**主键流**（`table.indexKeyIterator(...)` `:114-121`）。
   **两者都不读 `ADDRESS MAP`，也不读主表记录。**
2. `AddressKeyRecordIterator` / `AddressKeyIterator` 读**主表**长键范围（`table.iterator(min,max,key)` `:239-246`、
   `table.longKeyIterator(...)` `:167`），空段判定走 `firstKeyInRange`/`lastKeyInRange`，而这两个探针
   **已经是原生实现**（`Table.java:878-927`、`supportsKeyRangeProbe` 由 `TableStorage` 提供）。
3. `AddressKeyAddressIterator` 不访问 DB（`:32-35`、`:78`）。
4. `AddressMapDB` **不持有** `addresses[]`：数组在 adapter，`readAddresses()` 按
   `new Address[table.getRecordCount()]`（`AddressMapDBAdapterV1.java:65`）后**全表枚举**（`:66-87`）；
   `getBaseAddresses(forceRead)` 仅在 `forceRead || recordCount != addresses.length` 时重读（`:94-99`）。
   ⇒ 缓存语义只需「全表行流 + 行数观测」，**不需要**把 `addrToIndexMap`/`allKeyRanges` 下沉。

### 三、真正的存储缺口：46 张索引 backing table 内核打不开（实测）

`dbdump --list` 于 npp `-noanalysis` 工程（100 张物理表）：

| key 类型 | 含义（`db/Field.java:63-115`：低半字节=索引列类型，高半字节=主键类型） | 表数 | reader |
|---|---|---|---|
| `3`（`0x03`） | LONG 主键，普通表（含 `ADDRESS MAP` root=535、`File Bytes` root=534） | 49 | `ok` |
| `51`（`0x33`） | LONG 索引列 + LONG 主键 | 37 | **`unsupported`** |
| `52`（`0x34`） | STRING 索引列 + LONG 主键 | 8 | **`unsupported`** |
| `54`（`0x36`） | BOOLEAN 索引列 + LONG 主键 | 1 | **`unsupported`** |
| `4` / `0` | STRING 主键（`Program` 等）/ `Calling Conventions` | 4 / 1 | `unsupported` |

判据是 `native/ghidra-native/src/db/native_reader.rs:125-129`：`reader_can_open` 要求
`key_type == LONG_TYPE(3)` 且列类型全 ≤ 7。**51 张表打不开，其中 46 张正是本片 `M1` 要读的索引表**（`0x33`×37、`0x34`×8、`0x36`×1）；另 5 张是 STRING 主键表（`Program`/`DataTypeManager`/`Properties`/`Property Table`）与未实体化的 `Calling Conventions`（`key=0`，`root=-1`）。
第二语料 `shell32.dll` 更强：**108 张表，`unsupported` 55 张，其中索引表 50 张**（`0x33`×41、`0x34`×8、`0x36`×1），
`reader=ok` 53 张 = `key=3` 全部。两语料同向 ⇒ 这不是单工程巧合。

### 四、裁定（四条）

1. **前置①判 ✘**，`LS-4` 维持「提案，未立项」；片设计 §6 的 ✔ 与旧引证一并改正（保留原文取证）。
2. **`M1` 的判据新增第 5 条「索引流差分」**：同一 `AddressSetView` 下索引字段序列与主键序列逐条相同。
   理由：本片的真实成本在索引 backing table，而不在两表行读 —— 旧判据只盖住了行摘要。
3. **地址键算术不下沉**（`encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/`getKeyRanges` 留 Java）。
   已写进契约 §10.1「内核不得」第 4 条。理由是避免第二套地址语义，与 `UC-C1` 的键算术不重复劳动。
4. **片设计 §3③ 的「层化副本字节 ×2」结论撤回**（事实错误）：`createLayeredBuffers` 调
   `handle.createBuffer(DBBuffer)` 建的是**稀疏影子缓冲**（`db/DBHandle.java:1046-1050`），
   `FileBytes.isShadowSparse` 以 `countAllocatedDataNodes()==0` 判定（`FileBytes.java:141-149`），
   `LS-1` 实测语料上 layered 链已分配槽 **0/522**。成本口径改为「元数据与节点分配」。
   连带：停车条件第 3 条（原以「层化双写」为前提）作废，替换为「索引 backing table reader 打不开」。

### 五、前置⑤本轮已满足（两语料 × n≥8，17/17 PASS）

`run-l2-baseline-pair.ps1` 跑 `notepad++.exe`（8,546,288 B，9 对）与 `shell32.dll`（8,306,176 B，8 对）
双引擎 `-noanalysis` 导入（`-Tables 'ADDRESS MAP,File Bytes'`），逐次取 `dbdump --digest` 比对。
结果见 `evidence/l2-mem/20261209-n8/SUMMARY.md`：**17/17 `verdict=PASS`**，
两表 **count/keyfnv/bodyfnv 全部 SAME**，且语料内 n 次运行**零方差**（`ADDRESS MAP` 在两语料上
摘要完全相同，因为基址条目同为 `ram` 的三个 segment 值）。
⇒ `STAGE-INDEX.md` §3 第 5 条（两个大语料 + n≥8 容忍口径）对本片**不再是缺口**，
剩余唯一缺口是第 1 条。

**如实标注覆盖规模**：`-noanalysis` 工程里这两张表很小 —— `ADDRESS MAP` 3 行（`ram:0`、
`ram:0xFFFFFFFE`、`ram:0x7FFFFFFE`）、`File Bytes` 1 行（整份文件一条记录，`size=0x8267f0`）。
所以「SAME」证明的是**行编码与大字段往返**一致，不是索引扫描规模；后者要靠 `M1` 判据 5 的差分 trace。
（另记：`Memory Blocks` 8 行、`ADDRESS MAP` 3 行不是 1:1 —— 已勘定 v1 表行是「基址条目（space+segment）」，
不是一块一行，`AddressMapDBAdapterV1.java:84-114`；见片设计 §3③/§7。）

### 六、证据与小节改动

- `docs/programdb/design/l2-slice-index-filebytes.md`：§1.1（勘定）、§3③（层化改正 + `deleteFileBytes` 债务）、
  §4（四要素 + `M1` 判据 5）、§5（停车条件 3 改写）、§6（前置表）、§8（内核缺口四条）。
- `docs/programdb/rust-core-boundary-contract.md`：§5 增 `LS-4` 行；§10.1 第 1 条拆成「索引流/主表键流」、
  新增第 5 条（索引 reader）、「内核不得」增第 4 条（键算术）。
- `docs/programdb/evidence/l2-mem/20261209-n8/`：两语料 16 次双引擎基线与摘要。
- 只读勘定源：`AddressMapDBAdapterV1.java`、`AddressIndexKeyIterator.java`、`AddressIndexPrimaryKeyIterator.java`、
  `AddressKeyRecordIterator.java`、`AddressKeyIterator.java`、`AddressKeyAddressIterator.java`、
  `FileBytesAdapterV0.java`、`db/Table.java`、`db/Field.java`、`db/native_reader.rs`、`db/ffi_table.rs`。

### 七、未决（留给用户 / master）

1. 是否先**单独立项**「索引 backing table reader」（§8-①，与本片业务语义无关，可独立验收）——
   这是解除 `LS-4` 第 1 条缺口的唯一路径；本 DA 不代为立项。
2. `LS-2` 的立项 DA87「裁决人=本会话」的自授权问题仍在 master 上待用户裁定（见 `f8d496bb73`）。
3. `deleteFileBytes` 不释放两条 buffer 链是否为上游既有缺陷，需上游取证后再决定 `M2` 删除路径是否下沉。

### DA99 `LS-4` `M1`：只读字节键的范围裁定与契约登记（2026-12-09，分支 `l2/mem`；编号跳过 DA89–DA98 以免与 `l2/code`/master 撞号）

**裁定**：`LS-4` 的前置 ① 只做「索引 backing table 的**只读字节**遍历」，不做 seek、不做写。

1. **范围**：新增 `gn_table_raw_iter_open` / `gn_table_raw_iter_next_page`，键是 `IndexField` 原始字节
   （不透明字节串），体是记录字节。区间筛选、排序语义、`Address` 构造全部留在 Java。
   写路径仍走 Java `BTree`——内核不新增索引写入，也不缓存索引。
2. **族判定以节点字节为准**：`key_type` 的高低半字节只用来**选**节点族（`0x33`/`0x36` 定宽、`0x34` 变长），
   打开外来根时一律按节点首字节核对（`Node::parse` 只认 long 键类型 0–2，外来根走原始镜像校验）。
   理由：`key_type` 是 schema 声明，页上实际节点类型才是事实；两者不一致时以页为准并拒绝，不猜。
3. **表标签约定 `name#col`**：证据行用「主表名 + 索引列号」，因为 backing table 名是内部编号
   （如 `BigRefList_20000000003fcfa0`），只靠名字对不上 Java 的 `Table.getIndexedColumns()`。
4. **空表不算证据**：`count=0` 的 oracle 行一律丢弃——空表只能证明「能打开」，不能证明「读得对」。
   npp 的 46 张索引表里 12 张是空表，实际比对 34 张。
5. **口径切换留痕**：Java 侧先试 `Table.indexKeyIterator()`（返回主键，8 字节）与
   `IndexTable.indexIterator()`（返回索引列值），都错；只有 `Table.indexIterator(column)` +
   `getFieldValue(col).getBinaryData() || getKeyField().getBinaryData()` 得到 16 字节复合键。
   脚本因此写死这条路径，`SKIP` 时非零退出，不许静默降级。
6. **证据**：34 张表 / 90,007 键逐字节一致（`evidence/ls4-m1/20261209-rawkey-oracle/npp-java-oracle/`）；
   库 SHA256 前后一致（`-readOnly` + 脚本核对）。此前一次 Java 保存顶替过 `db.1.gbf`，已从 `db.3.gbf` 复原。
7. **未覆盖**：`shell32.dll` 语料未跑同一套对拍；索引写路径；`0x00`/`0x04` 字段键表
   （`Program`/`DataTypeManager`/`Properties`/`Property Table`/`Calling Conventions`）虽已能读，
   但没有 oracle，属「能读≠读对」；`0x05`（`BinaryField` 键）仍拒绝；
   Java 侧 binding（`LS-4` `M2` 之后）。

---

## DA101 `LS-4` 立项：内核前置已由 `M1` 证据补齐，进入 `M1-Java`（2026-12-10）

**日期**：2026-12-10　**树/分支**：`D:\prog\github\ghidra` / `master`
**裁决人**：用户（2026-12-10 00:21「开」）　**DA 号**：`DA101`
**状态**：已立项 —— 里程碑 `M1-Java` 开工；`M2`（写路径）/`M3`（表所有权）未开

### 一、触发

`design/l2-slice-index-filebytes.md` §6 六条前置里，第 1 条长期是 ✘（`§8-①` 索引 backing table
reader 缺失）。2026-12-09 的 `LS-4` `M1`（DA99）与 2026-12-10 的证据卫生（Task 8）把这条补上了，
按 §3「缺一条就停下报数」的反面，现在到了可以立项的时候。

### 二、前置复核（逐条，证据指针）

| # | 判据 | 2026-12-10 状态 | 证据 |
|---|---|---|---|
| 1 | 存储侧先就位 | **✔** | 46/46 索引 backing table `reader=ok`（`0x33`×37、`0x34`×8、`0x36`×1）；oracle 34 表 / 90,007 键逐字节一致（`evidence/ls4-m1/20261210-rawkey-oracle-provenance/`） |
| 2 | L1′ 删除前提 | ✔ | 本片不删 L1 存储层，只需「可关开关回退 + `.gbf` 布局不变」 |
| 3 | 门禁有结论 | ✔ | DA65 的 G6 PASS；注意其不覆盖 import |
| 4 | 片内三类清单 | ✔ | 片设计 §3（字段级） |
| 5 | 大语料判据可用 | ✔ | npp 9 对 + `shell32` 8 对，17/17 PASS、两表摘要全 SAME、零方差 |
| 6 | 回滚与停车条件 | ✔ | 片设计 §5 三条（第 3 条已按证伪结果替换） |

### 三、裁决

- **立项**。范围与判据不重新发明，直接引片设计 §4（`M1`/`M2`/`M3`）与 §5（停车条件）。
- **当前里程碑：`M1-Java`**。只做三件事：
  1. Java 侧绑定 `gn_table_raw_iter_open` / `gn_table_raw_iter_next_page` / `gn_table_get_shape`
     （导出自 2026-12-09 起已在 `ghidra_native_db.h`，门禁 206=206）；
  2. `AddressIndexKeyIterator` / `AddressIndexPrimaryKeyIterator` 的取值流改内核索引流
     （`IndexTable.indexIterator` 的等价物在 Rust 侧）；
  3. 开关 `-Dghidra.db.nativeL2IndexRow.enabled`，默认 `false`；关掉 = 纯 Java 语义、
     `.gbf` 布局不变。
- **不在本里程碑内**：`AddressKeyRecordIterator` / `AddressKeyIterator` 的取记录下沉
  （探针已原生，等判据 5 通过后再动）、`File Bytes` 行读（V0 只有 1 行，规模证据见片设计 §7）、
  四个地址算术（`encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/`getKeyRanges`）——
  那是 `UC-C1` 的活，**不在 Rust 侧复刻**。

### 四、真门槛

- 判据 1：开关关 = 纯 Java；开关开时 `servedRows > 0` 且 `fallbackWarnings = 0`。
- 判据 5：同一 `AddressSetView` 下，索引字段序列与主键序列**逐条**相同（含 `before/after` 方向、
  跨 range 切换）。
- 判据 6：证据同库 —— oracle 首行记 `bytes`/`fnv`/`sha256`，跨库对拍 `dbdump` 直接拒绝
  （`LS-4` `M1` Task 8，2026-12-10）。
- 新增停车条件（本里程碑专有）：若 Java 侧切换后 `IndexTable` 的顺序语义无法在不开第二写者的
  前提下保住 → 停，报数，不硬改语义。

### 五、不改变什么

- 索引 backing table **仍只由 Java 写**（只读形态，片设计 §8「内核不得②」）。
- 不改 `.gbf` 布局；不改 `ghidra_native_db.h` 既有小节顺序（追加式，`abi-append-only` 项守）。
- `LS-2b`（`Comment History`）的前置同为本节 ①，本轮不顺手立项。
- 不改 `DA93`（`Table.rebuild()` maxKey 方向）与 `DA100` 的结论。

---

## DA102 `LS-4` `M1-Java` 实施记录：内核反向/区间 + Java 行流开关 + 双语料差分 PASS（2026-12-10）

**日期**：2026-12-10　**树/分支**：`D:\prog\github\ghidra-l2mem` / `l2/mem`
**裁决人**：用户（2026-12-10 00:41「你只能修 l2/mem 分支，禁止修改其他分支」）　**DA 号**：`DA102`
**状态**：`M1-Java` 实施完成并过门禁；`M2`（写路径/有界扫描/反向 Java 绑定）未开
**Changed on 2026-12-10**：收益测量（`DA103`）显示本里程碑在端到端周期里 `servedRows=0`，
产品收益为零；`M2` 的第一项据此改为接线 `backward_start`，`D8` 提前。本条的功能验收结论不变。

### 一、交付

| 层 | 交付 | 位置 |
|---|---|---|
| 内核 | 原始键**反向**与**区间**定位：`gn_table_raw_iter_open_reverse`、`gn_table_raw_iter_open_range(table, min, min_len, min_flags, max, max_len, max_flags, direction, out_cursor)`；区间是树的定位（根按分隔键二分下降、进叶二分起点），空/越界区间立即 `GN_E_EXHAUSTED` | `ffi_table.rs`、`engine.rs`、`field_iter.rs`、`fieldnode.rs` |
| 契约 | §10.1 第 7/8 条：反向/区间的义务与「字节序 ≠ 数值序」禁令对照；Java 行流开关与四个计数的分界 | `rust-core-boundary-contract.md` |
| Java 绑定 | `db/NativeRawKeyCursor.java`（FFM 直连，非 JNA；页 `[len][key][len][body]`，非对齐大端 i32） | `Ghidra/Framework/DB/src/main/java/db/` |
| Java 接线 | `db/NativeIndexFieldIterator.java` + `FieldIndexTable` 三个 `indexIterator` 重载先试内核；开关 `ghidra.db.nativeL2IndexRow.enabled` 默认 `false` | 同上 |
| 门禁 | `docs/programdb/tools/verify-index-stream.ps1` + `Ghidra/Framework/DB/ghidra_scripts/IndexRowDigest.java` | 同左 |
| 证据 | npp 与 shell32 两语料逐列差分 | `docs/programdb/evidence/ls4-m1/20261210-index-stream/{npp,shell32}/` |

### 二、验收结果（判据 1 与判据 5）

| 语料 | 表/索引列 | 有行索引列 | 内核服务行数 | refused | fallback | mismatch | 判定 |
|---|---|---|---|---|---|---|---|
| `notepad++.exe` | 54 / 46 | 15 | 65,371 | 8（`0x34`，两侧同拒） | 0 | 0 | PASS |
| `shell32.dll` | 72 / 64 | 30 | 327,515 | 8（`0x34`，两侧同拒） | 0 | 0 | PASS |

差分口径：**同一打开的 program 内**，同一索引列跑两遍（开关关 = Java `indexFieldIterator`，
开关开 = 内核游标），行摘要 = `Field.getBinaryData()` 的 FNV-1a 64，逐列逐序比对；两侧库文件
sha256 前后不变（`-readOnly`）。判据 1（`servedRows > 0`、`fallbackWarnings = 0`）由表内数字直接满足。

### 三、偏离（详 `plans/2026-12-10-ls4-m1-java-index-stream.md` §6）

- **D1** 区间扫描只对定长键开放（变长键带边界 → `GN_E_ILLEGAL_ARG`）。
- **D2** 导出面合并：计划里的 `open_bounded`/`open_at` 由单个 `gn_table_raw_iter_open_range` 承担。
- **D3** **M1 只服务无界前向扫描**：`min/max/start` 任一存在即记 `unsupportedIterators` 回 Java。
  理由：`LongField.getBinaryData()` 是朴素补码（`LongField.java:174-179`），负键字节序与数值序相反；
  符号感知排序属 M2。
- **D4** 测试进 `db` 包（需要 `new FieldIndexTable(...)` 与 `Table.getRootBufferId()`）。
- **D5** `NativeIndexFieldIterator` 与四个计数改 `public`，供 `ghidra_scripts` 的 oracle 读取。

### 四、本轮打出的两个真实缺陷

1. **非对齐 i32**：页条目第二处长度在 `4 + keyLen`，一字节键表（`ByteField`）使其非 4 对齐；
   集成测试全用 16 字节键所以未暴露，真实库一轮即 `Target offset 13 is incompatible with alignment
   constraint 4`。修法：`ValueLayout.JAVA_INT.withOrder(BIG_ENDIAN).withByteAlignment(1)`。
2. **行为错误而非格式错误**：区间测试失败起初像“摘要算法差异”，实为边界比较用字节序对比数值序
   （见 D3）—— 这正是 DA101「真门槛」想逼出来的那类错误。

### 五、不改变什么

- 索引 backing table **仍只由 Java 写**；原生行流只读（`delete()` 记 `deleteRefused` 后抛）。
- 不改 `.gbf` 布局；ABI 仍 append-only（门禁 `check-header-exports.ps1` 通过）。
- `DA93`/`DA100`/`DA101` 的结论不变；`LS-2`/`LS-2b` 不因本轮顺手推进。

### 六、修正（2026-12-10 第三轮：有界区间由内核服务，`D3` 作废）

`D3` 的原口径是「M1 只服务无界前向扫描」，理由为 `LongField` 的朴素补码编码与字节序相反。
该理由成立，但应对办法不是收窄，而是让内核理解数值序：

- **内核**：`db::table::KeyOrder{Unsigned,Signed}` + `compare_keys`；`KeyOrder::for_key_type` 对
  `0x03`/`0x33` 返回 `Signed`。`Signed` 翻转**首字节**符号位、其余按无符号比较（二补码的单调变换）；
  `FieldInterior::find_child_floor(key, order)`、叶内二分起点、`KeyBound::admits_lower/upper` 统一使用它。
  `FieldIter::open_bounded` 增 `order` 参数（8 参），`engine::open_raw_iter` 按表键型传入。
- **Java**：`NativeIndexFieldIterator.bounds` 把 `min/max` 译成单条字节边界（下界=最小主键编码、上界=最大主键编码），
  跨零区间不再拆段；主键极值必须用 `Field.setBinaryData` 造（用 `LongField.MIN_VALUE` 会漏掉每个区间首行）。
  仍回 Java 的只剩 `startField` 与 `before=false`。
- **门禁复测**（`evidence/ls4-m1/20261210-index-stream/`）：npp 行流 65,371 行 PASS、地址端点 51,854 行 PASS；
  shell32 行流 327,515 行 PASS、地址端点 251,284 行 PASS；`fallback=0`、`mismatch=0`，库文件 sha256 前后不变。
- **端点口径收窄**：`AddressIndexKeyIterator` 只用 `LongField` 造边界，故差分脚本对变长列与非 `LongField` 索引列
  打印 `REFUSEDADDR` 并跳过（Java 侧本来就会抛），端点证据只覆盖 `LongField` 索引列。
- **残留（`M2`，`D8`）**：`compare_keys` 只翻转首个键字节，复合键的主键分量仍是无符号字节序；
  主键为正时与 Java 一致，主键为负且并列时次序会不同 —— 两语料未暴露，`M2` 必须逐分量翻转或改传比较器。

单测：`cargo test` 529 lib + 集成套件全绿；`db.NativeIndexRowStreamTest` 8/8（负数、跨零、开放区间、变长拒绝等）。

> **Amended on 2026-12-10**：`DA103` 的端到端测量确认本里程碑 `servedRows=0`，产品收益为零；
> 上述验收事实（逐行一致、门禁 PASS）不变，但本节第「三」段 §6 原把 `M1` 性能和 13.51 s 分桶
> 连在一起的表述不再成立；13.51 s 的载体是 `Symbols#1` 反向扫描（`DA103` §二）。

---

## DA103 `LS-4` `M1` 收益裁决：产品收益为零，载体是 `Symbols#1` 反向扫描（2026-12-10）

**日期**：2026-12-10　**树/分支**：`D:\prog\github\ghidra-l2mem` / `l2/mem` @ `349dbceb45`
**裁决人**：用户（2026-12-10「开始1，2」= 清账提交 + 落台账；测量经用户「好」授权）　**DA 号**：`DA103`
**状态**：`M1` 功能完成但**产品收益为零**；`M2` 不按原顺序开工，先接线 `backward_start` 复测

### 一、裁决

按 `DA101` §四「真门槛」与 `design/l2-slice-index-filebytes.md` §5 停车条件的精神，
在 `M1` 开关默认关闭、`M2` 尚未开工时先量收益，再决定是否扩大投入。裁决如下：

1. **`M1` 不宣称产品收益**。逐行正确性与门禁已由 `DA102` 证明，但端到端周期里内核索引流
   `servedRows=0`：它服务的无界前向扫描不是分析周期热点，微基准的加速无法转化为周期收益。
2. **`M2` 范围重排**。第一项改为接线 `backward_start`（反向起点，**不是** `startField` 位置起点），
   用同一套工具复测 Go/No-Go；变长键边界（`0x34`）端到端零出现，明确**不做**。
3. **`D8` 优先级前移**。`compare_keys` 只翻转首个键字节，复合键主键分量仍按无符号序；
   反向扫描一上线就进入复合键比较路径，`M2` 接线前必须先逐分量翻转（或改传比较器）。
4. **开关继续默认关闭**；是否在 `M2` 复测达标后改为默认开，留待 `DA104`（若复测为正）裁定。

### 二、证据与数值

- 微基准（同进程交替开关，npp 基线项目，37 列，5 轮中位）：构造 OFF 1.365 ms → ON 0.955 ms；
  扫描 OFF 102.436 ms → ON 45.570 ms（`2.25×`）；行数均 51,854，`servedOn=311124`、`fallbackOn=0`。
- 端到端（全新项目 + 完整 import/分析，交替 OFF/ON，2 轮）：OFF 中位 266.686 s、ON 中位 274.422 s，
  `delta=+7.736 s / +2.9 %`；`servedRows=0`、`unsupportedIterators=14832`、`fallbackWarnings=0`。
- 拒绝明细：`REFUSAL REASON backward_start count=14832`、`REFUSAL COLUMN Symbols#1 reason=backward_start count=14832`。
  即整个周期只构造 14,832 次索引行迭代器，**全部**是 `Symbols#1` 反向扫描；
  `13.51 s ÷ 14,832 ≈ 0.91 ms/次` 与分桶量级吻合 —— 13.51 s 的载体是**反向扫描**，不是变长键。
- 证据目录：`evidence/ls4-m1/20261210-index-timing/RESULT.md`（判定），`npp/verdict.txt`、
  `cycle/{npp,probe,probe2}/cycles.txt`（计数与周期）；可再生的 `headless*.txt`/`timing.txt` 不提交
  （`evidence/README.md`）。采集工具已随提交 `349dbceb45` 入库。

### 三、与既有文档的对照（agreement search）

| 文档 | 原句/原口径 | 处理 |
|---|---|---|
| `decision-log.md` `DA102` §六第 4 条 | 「残留（`M2`，`D8`）…`M2` 必须逐分量翻转或改传比较器」 | **一致**，本裁决把 `D8` 提前到 `M2` 第一项，不改原文 |
| `design/l2-slice-index-filebytes.md` §1.1 | 「13.51 s … 是待验证候选成本，不是本片收益主张」 | **一致**，本裁决兑现「待验证」，确认其载体是反向扫描 |
| `design/l2-slice-index-filebytes.md:117` | 「`AddressIndexKeyIterator` … 它是 `M1` 的性能主体（13.51 s 分桶）」 | 该行表述不再成立：已改为「原先登记」，并在该文件 §3 表后加 `Amended on 2026-12-10` 勘误注 |
| `design/l2-slice-index-filebytes.md:214` | 「仍在 `M2`：反向 Java 绑定、`startField` 位置起点、变长键边界…」 | **一致**，本裁决把「反向 Java 绑定」提到首位并明确「变长键边界不做」 |
| `STAGE-INDEX.md` `LS-4` 第三轮备注 | 「仍留 `M2` 的只剩 Java 反向绑定、`startField` 起点、变长键边界…」 | **一致**，追加本轮收益结论 |
| `rust-core-boundary-contract.md:300/308` | 「仍回 Java 的只有 `startField` 与 `before=false`…变长索引…回 Java」 | **一致**，本裁决不改变契约的 M1 口径 |

### 四、不改变什么

- `DA101`/`DA102` 的功能验收结论不变；`DA102` 的 `D3` 作废不变。
- 索引 backing table 仍只由 Java 写；`.gbf` 布局不变；ABI 仍 append-only。
- 本裁决不授权 `M2` 开工，只**重排**其第一项与前置；实际开工仍须用户另发指令。

---

## DA104 `LS-4` `M2` 第一项落地：地址索引流的有界区间与反向起点（2026-12-10）

**日期**：2026-12-10　**树/分支**：`D:\prog\github\ghidra-l2mem` / `l2/mem`
**裁决人**：用户（2026-12-10「开始m2」）　**DA 号**：`DA104`
**状态**：`M2` 第一项完成；端到端收益仍在噪声量级，产品收益结论同 `DA103`

### 一、做了什么

1. **`D8` 兑现**：`KeyOrder` 由「只翻转首字节」改为**逐分量**符号感知（`0x03`/`0x33` 家族主键分量也按有符号比较），
   使复合索引键的次序与 Java `IndexField.compareTo` 一致。
2. **起始端语义**：`NativeIndexFieldIterator` 复刻 `DBFieldIterator` 的「第一行之前 / 最后一行之后」语义 ——
   全新迭代器在起始端那一侧 `hasPrevious()`（`before=true`）或 `hasNext()`（`before=false`）为 false。
   这是本轮真正的修复：`AddressIndexKeyIterator.hasNext()` 推进 keyRange 时用
   `if (it.hasPrevious()) { it.previous(); }`，缺这条语义时每段都被吃掉末行、整段返回空流（`rows=0`）。
3. **接线**：`before=false` 的反向起点与 `min`/`max` 有界区间都开内核游标；`bounds()` 下界/上界各只拼一侧。
   仍留 Java 的只剩 `startField`（位置不是边界）与变长索引（`0x34`）。

### 二、数字（开关默认关；OFF/ON 同库同轮次）

| 口径 | OFF | ON | 差 |
| --- | --- | --- | --- |
| 微基准（npp 37 个地址索引列，3 轮中位） | 199.607 ms | 73.972 ms | 2.70× |
| 端到端（npp 导入，2 轮中位） | 232.1775 s | 230.5935 s | −1.584 s / −0.68%（`PASS`，限 6 s / 10%） |

两模式行数一致（51,854）；`servedOn` 微基准 207,416、端到端 29,664；`fallback=0`、`unsupported=0`。
行流差分门禁双语料 `PASS`（同一套 `verify-index-stream.ps1`）：`notepad++.exe` 54 表 / 46 列 / 65,371 行、
`shell32.dll` 72 表 / 64 列 / 327,515 行，`fallback=0`、`mismatch=0`，变长键两侧同拒（8 / 10 列）。
单测：JUnit 14/14、内核 533 lib + 集成全绿、头文件门禁 208=208。
证据：`docs/programdb/evidence/ls4-m1/20261210-index-timing/`（`bench-npp/`、`cycle/npp/`）与
`…/20261210-index-stream/{npp-m2,shell32-m2}/`。

### 三、必须记账的分歧

- **换向会重发**：Java 的迭代器是逐行游标，我们的是「以最后发出的键为排他锚点重开游标」，
  因此 `previous()` 之后再 `next()` 会重发中间行（`servedRows` 约为行数的 4 倍）。`AddressIndexKeyIterator`
  只单向消费，门禁不受影响；**不得**把本迭代器当作可随机游走的全序游标。
- **`IndexField` 截断（`MAX_INDEX_FIELD_LENGTH=64`）与 `LegacyIndexField` 变体**仍留 Java。

### 四、不改变什么

- 开关仍默认关；`.gbf` 布局、ABI 仍 append-only（本轮只改 Java 与既有导出语义）。
- `DA103` 的收益结论不变：端到端 −0.68% 属噪声，产品载体仍是 `Symbols#1` 反向扫描。

---

## `DA-待定` `LS-4` `M1` 收口验收：只读行流达标，两项定「不迁移」（2026-12-10）

**日期**：2026-12-10　**树/分支**：`D:\prog\github\ghidra-l2mem` / `l2/mem`
**裁决人**：用户（2026-12-10「按顺序开始」＝先收口、再归因测量）　**DA 号**：**待发号**（草稿按 `DA107` 预留）
**状态**：`M1` 只读路径验收通过（判据 1/2/3/5/6），判据 4 记 debt；`startField` 与变长键（`0x34`）**不迁移**

### 一、验收结论

`LS-4` `M1` 的五条可测判据都有结论（判据 4 未测，如实记账）：

| 判据 | 结论 | 证据 |
| --- | --- | --- |
| 1 开关关纯 Java / 开时 `servedRows>0` 且 `fallbackWarnings=0` | ✔ | 双语料门禁 `fallback=0` |
| 2 双引擎两表摘要一致 | ✔ | `evidence/l2-mem/20261209-n8/SUMMARY.md` 17/17 `SAME` |
| 3 G6 护栏不退化 | ✔ | 端到端 −1.584 s / −0.68 %（限 6 s / 10 %） |
| 4 `getBaseAddresses(forceRead=false)` 缓存语义 | ✘ 未测 | `ADDRESS MAP` 3 行，`-noanalysis` 不触发重读 |
| 5 索引流差分逐条相同 | ✔ | 65,371 / 327,515 行，`mismatch=0` |
| 6 证据同库（`bytes`/`fnv`/`sha256`） | ✔ | `DA102` 第五节 |

### 二、两项「不迁移」（本轮新定，均以调用点/Java 自身行为为据）

1. **`startField` 位置起点**：`Table.indexFieldIterator(min,max,startField,before,col)`
   （`Ghidra/Framework/DB/src/main/java/db/Table.java:2084`）全仓无调用点 —— `AddressIndexKeyIterator`
   的 7 处调用全为 4 参（`min,max,before,col`），`Features` 侧用 `indexFieldIterator(min,max,before,col)`
   （`FunctionsTable.java:97`）与 `indexIterator(col,start,end,atStart)`（VT 各 adapter）。
   ⇒ 内核不实现，保留 Java 回退（无人触发）。
2. **变长索引键（`0x34`）**：`FieldIndexTable.java:252-254` 与 `:301-303` 自身抛
   `UnsupportedOperationException("Due to potential truncation issues, operation not permitted on variable length fields")`；
   `IndexField.java:206-207` 对变长 `setBinaryData` 抛 `IllegalFieldAccessException`。
   门禁里 8 / 10 列正是这批，两侧同拒。⇒ 内核不迁；迁了会从「同拒」变成「内核多给行」，制造 mismatch。

### 三、台账修正（本次一并改）

- `STAGE-INDEX.md` §2 `LS-4` 行原写「**提案，2026-12-08；未立项**……立项与发号待 master 裁决」，
  与 §4.1 片表「**已立项（2026-12-10，`DA101`）**」自相矛盾 —— 以 §4.1 为准改正。
- 片设计 §4.1 进度行原写「仍在 `M2`：反向 Java 绑定、`startField`、变长键边界、主键分量符号翻转」，
  四项里三项已落地（`DA104`），改为逐判据状态 + 「不迁移」清单。
- 片设计 §5 停车条件第 3 条按字面「`0x33`/`0x34` 仍 `unsupported` → 停」会因 `0x34` 误停，加注说明
  「`0x34` 两侧同拒，不触发」。
- 契约 §10.1 第 7 条尾句、第 8 条回退清单与反向遍历口径同步到 `M2` 实测。

### 四、不改变什么

- 开关仍默认关；`.gbf` 布局与 ABI 仍 append-only；索引 backing table 仍只由 Java 写。
- `DA103`/`DA104` 的收益结论不变：索引读在端到端是噪声，产品收益不成立。
- 本次不授权 `M2` 写路径开工；下一步是「导入时间归因测量」，再据数据选下一片。

---

## `DA-待定` 计数器快路径：把每句柄调用计数移出装箱 map（2026-12-10）

**日期**：2026-12-10　**树/分支**：`D:\prog\github\ghidra-l2mem` / `l2/mem`
**裁决人**：用户（2026-12-10「1」＝先做计数器快路径）　**DA 号**：**待发号**
**状态**：已实现、已测；**无行为变化**

### 一、问题与证据

归因（`evidence/ls4-m1/20261210-attribution/import-npp/report.md`）显示
`java/util/concurrent/ConcurrentHashMap.get` 的 **2.8%** 全部来自
`NativeBufferMgrBackend.countHandleCall`。两层原因：数据面每次原生调用都做一次
`ConcurrentHashMap.get(long)`（`NativeBufferMgrBackend.java:628`，12 处调用点），而 key 是
`Long` ⇒ 每次调用还装箱一个 `Long`。日志汇总 **92.3 M** 次数据面调用（88 个管理器，
最大单个 58.5 M），即每次导入要多付 9,200 万次装箱与查表。

### 二、改法（`Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java`）

- 新增 `HandleCounter{ long bm; AtomicLong calls; }`、`volatile HandleCounter hotHandle`、
  `volatile HandleCounter[] counters`（本加载器开过的全部句柄）；
- `open()` 登记、`dispose()` 注销；`countHandleCall(long)` 先比 `hotHandle`，再扫实例数组，
  最后才回落到既有静态 `HANDLE_CALLS`（跨实例/既有测试兼容）；
- `handleCalls(bm)` 与逐句柄语义不变——`ChangeMapFileNativeTest.backendCountsOnlyDataCallsAndPerHandle`
  仍断言精确计数。

### 三、实测（同语料、同口径：native 路径、带分析、JFR `profile`）

| 阶段 | 墙钟 | `ConcurrentHashMap.get` | 其中 `countHandleCall` |
| --- | --- | --- | --- |
| 改前 | 302.3 s | 2.8% | 2.8% |
| 只缓存最近句柄（第一版，不够） | 334.4 s | 1.4% | 1.4% |
| 数组扫描（最终版） | 247.6 s | **0.1%** | 0（余项为 log4j/Felix 启动） |

⇒ 整机 CPU 份额 **2.8% → 0.1%**，并去掉每次调用的 `Long` 装箱分配（也减轻 GC 压力）。

### 四、门禁

- `db.NativeIndexRowStreamTest`：全 PASS；`db.buffers.ChangeMapFileNativeTest` +
  `db.buffers.BufferMgrNativeViewLifecycleTest`：`BUILD SUCCESSFUL`（含精确计数器断言）；
- `verify-index-stream.ps1`（npp，process 模式）：`RESULT: PASS`，
  `TOTAL tables=63 columns=55 served=124,503 unsupported=10 fallback=0 mismatch=0`，
  `TOTALADDR rows=92,191`（证据 `evidence/ls4-m1/20261210-index-stream/npp-counter-fix/`）。

### 五、不改变什么

- 开关仍默认关；ABI 与 `.gbf` 布局不变；计数器口径（每句柄、只计数据面）不变。
- 墙钟三跑 302.3 / 334.4 / 247.6 s（±15%）**不作收益声明**；本条只声明 CPU 份额，
  与 `DA103` 的「收益属噪声」结论不冲突。

---

## DA105 `l2/code`：code-M2 关账 —— 写路径早在 `Table`，本片只交证据与门禁（2026-12-10）

**日期**：2026-12-10　**裁决人**：本会话（用户指示「继续 Task 6」）
**状态**：已落库。DA 号 **`DA105`**（master 现有最高 `DA101`；`l2/mem` 已占 `DA102`–`DA104`）。

### 一、裁了什么

`LS-2` 的 M2（写）**关账**，结论是：**写路径不需要新建，它早在 code 切片之前就已经下沉**。
本片对 M2 的交付是证据与门禁，不是代码。

原计划的 M2（`design/l2-slice-code-design.md` §3.3 的 M2 行、`plans/2026-12-09-ls2-code-m2-writes.md`）
有两个前提，都被实测推翻：

| 原前提 | 实测 | 处置 |
|---|---|---|
| 「三主表写入仍由 Java 编码后直接落盘，需把写路径下沉到 kernel」 | `Table.putRecord`（`Ghidra/Framework/DB/src/main/java/db/Table.java:1292-1310`）自 `003895bcc9`（2026-11-29，master 祖先）起就分派到 `putNativeRecord`（`:1322`）→ `gn_table_put`；`deleteRecord`（`:1460`）→ `deleteNativeRecord`（`:1521`）→ `gn_table_delete` | Task 1/2/3 **整笔回退**（`f3dd33ce96` 撤销 `aa077b36d6` + `40d3a71fe0`） |
| 「操作序列含中间 checkpoint/undo 的 `.gbf` 逐字节一致」可作判据 | DA27 §4 已永久废弃：同一 `db.1.gbf` 纯 Java 两次运行差 **27,387 B**（首差偏移 8，`fileId`），Java vs native 差 **19,302 B** | Task 4 **取消**，判据改为语义视图等价 |

### 二、为什么回退而不是「顺手接上」

若照原计划接线，会同时违反三条既有裁定：

1. **§4.3 禁止第二份存储语义**：native 开启时壳里仍有独立的行编码与写入路径。
2. **账目失真**：`putNativeRecord` 在 `:1344-1355` 维护 `rootBufferId` / `recordCount` / `maximumKey`；
   adapter 侧写完不更新这三笔，Java 侧立即错。
3. **ABI 冗余**：`gn_table_put` 的 `body` 是 `const uint8_t *` 不透明字节，内核**从不解释行体**
   （`ffi_table.rs` 的 `gn_table_put` 只校验长度/空指针后转 `table::put_body`）⇒ `gn_code_*_put`
   只能是 `gn_table_put` 的薄包装，多一层跨界而无收益。

### 三、M2 的实际交付

1. **语义视图等价证据**（Task 5，`fd1f6c3c70`）：`-noanalysis` 下的确定性变更工作负载
   （`Ghidra/Framework/DB/ghidra_scripts/CodeMutationDriver.java`），三表四腿 12 个摘要全同：
   `Instructions` 28 行 `56dc2b6ec7e1972f`、`Data` 45,907 行 `e2a810efe8a9d91f`、
   `Comments` 4,401 行 `037eac2ba3e858d6`。证据 `evidence/l2-code/20261210-code-mutation/`。
2. **路径证据**（防假绿，同一条证据里）：OFF 腿 `javaPoints=116,957 / nativePoints=0`；
   ON 腿 `javaPoints=0 / nativePoints=136,203 / nativeRows=45,964`。两腿走完全不同的代码路径而摘要相同，
   「SAME」才有意义。
3. **静态门禁从 6 项扩到 10 项**（Task 6），四项新增从**两个方向**钉住上面的裁定：
   - `table-put-routes-to-native` / `table-delete-routes-to-native`：路由必须仍在（防绕开）；
   - `code-no-write-exports`：头与 `ffi_code.rs` 两侧 `gn_code_*_put/delete` 计数**都必须为 0**
     （断言为零而非断言相等——「两边一起长 6 个」也能通过相等判据）；
   - `native-adapter-no-write-api`：`NativeCodeAdapter` 不得长出写方法（防第二路径回潮）。
   四项**都做过变异体红测**，不是只跑一次绿。
4. **片设计新增 §3.4**：把「写路径早已在 `Table`」「`.gbf` 字节相等不可作判据」「判据必须带路径证据」
   「静态门禁钉住方向」四条写成后来者不必重走的路标；§3.3 的 M2 行标注「两处已推翻，见 §3.4」。

### 四、红测中修掉门禁自身的两个假绿（这条比结果更重要）

- **`Test-Route` 的 40 行窗口匹配到了方法定义**：`private void putNativeRecord(TableStorage storage, DBRecord record)`
  就在 `putRecord` 下方约 20 行处，所以删掉调用 `putNativeRecord(storage, record);` 后，
  正则 `putNativeRecord\(` 仍然命中定义，检查**照样 PASS**。改成只匹配调用形态
  `putNativeRecord\(storage,\s*record\)` 后，R1/R2 才真的变红。
- **R4 首版变异体叫 `deleteRecordStub`**，而正则要求 `deleteRecord` 紧跟 `(`，所以没匹配上，
  检查 PASS。改用真实签名 `deleteRecord(long key)` 后 FAIL。

两个缺陷是同一类：**判据写出来了，但它测量的不是我以为的东西**。这也解释了为什么「红测」必须用
真实形态的变异体，而不能只用一个「看起来会破坏条件」的改动。

### 五、M2 出口四条验收的落点

| 验收 | 落点 |
|---|---|
| 1. Task 1–6 全绿 | Task 1–3 作废、Task 4 取消、Task 5–6 完成（作废/取消本身是裁定结果，不是未完成） |
| 2. ON 走 kernel / OFF 走 Java | Task 5 的 `COUNTERS`；另有 `db.NativeCodeViewTest` 的 `putRecord` 后由内核 `gn_code_*` 读回（10/10，`requireNative=true`） |
| 3. 语义视图等价 | Task 5：三表 12 个摘要观测全同 |
| 4. 回退演练 | 同一份证据的 OFF 腿（`javaPoints=116,957 / nativePoints=0`，摘要与 ON 相同） |

### 六、不改变什么

- 不改 `Table` / `NativeTableStorage` / `ghidra_native_db.h`（`l2/mem` 共用、ABI 冻结）；
  `git diff` 里这三个文件零改动。
- 不改 `STAGE-INDEX.md` 状态单元格（Global Constraint 2：状态列只在 master 改）。
- 不动 `l2/mem` 树。
- **不宣称 code 片完成**：片设计 §3.3 写明「片不算完成直到 code-M3」，M3（表所有权、行编解码归内核、
  地址键编码）尚未开始，也没有计划。M3 若要做行所有权，回退掉的 `aa077b36d6`（三个 `encode_*` 行编码器）
  的价值需重新评估——当时判定「为第二写路径服务」，但 M3 的行编解码是另一回事，不能沿用「已作废」的结论。

---

## DA106 `l2/code`：code 投影在事务边界后重绑定句柄（回滚不再抛 `ClosedException`）（2026-12-10）

**日期**：2026-12-10　**分支**：`fix/native-code-handle-rollback`（基于 `l2/code` `77f11426d5`，未 push）
**状态**：已落库。关闭 `DA95` §四.1 的「事务边界」部分；save 切换源文件一路仍开（见 §四）。

### 一、核准（先于改动，只读）

- 回归来源 `5a8f15a87e`（2026-12-09 合入 LS-2 code 切片）成立：其第一父 `24e4a748e8` 中
  `git ls-tree -r --name-only` 对 `NativeCodeView.java`、`NativeCodeAdapter.java`、
  `native-code.init.gradle` **零匹配**。
- 相关提交成立：`0e970e16df`（view + init.gradle）、`eeb9086513`（prototype/context 投影）、
  `ba2395bbfa`（CodeManager 走 adapter）。
- 触发条件成立：`:Base:test` 加 `-I docs/programdb/tools/native-code.init.gradle`（打开
  `ghidra.db.nativeCode.enabled=true` 等开关）。
- 复现（master `0fac92f87d`，只跑测试、不改工作树）：
  `:Base:test --tests ghidra.framework.data.OptionsDBTest` = **58 tests / 42 failures**，
  全部为 `DomainObjectException: ClosedException: native code table is closed`。
  栈与本条描述逐帧一致：
  `NativeCodeView.check:1192 ← openCursor:645 ← contextIter:625 ←
  NativeCodeAdapter.loadContextTable:435 ← PrototypeManager.populatePrototypesNative:358 ←
  clearCache:406 ← CodeManager.invalidateCache:2993 ← ProgramDB.clearCache:1872 ←
  DomainObjectAdapterDB.invalidate:498 ← domainObjectRestored:511 ←
  DomainObjectTransactionManager.endTransaction:179 ← OptionsDBTest.tearDown:73`。
- 加重情节核实：`ba2395bbfa` 把 `CodeProjectionRowEquivalenceTest.tearDown` 的
  `endTransaction(tx, false)` 改成 `true`（`git show ba2395bbfa -- <该文件>` 只有这一行）。
  本分支已恢复为 `false`。

### 二、根因

DA95 修掉的是「进程级单例被多程序共享」；本次是另一半：`NativeCodeView.bind()` 把五张 code 表的
`gn_table_*` 句柄**复制**进 adapter，而 adapter 只在 `CodeManager` 构造时 bind 一次。
`DBHandle.doEndTransaction(..., commit=false)` → `bufferMgr.undo(false)` → `reloadTables()` →
每张存活表 `Table.resetNativeStorage()` 关闭 native storage；随后
`domainObjectRestored()` → `ProgramDB.clearCache()` → `CodeManager.invalidateCache()` →
`PrototypeManager.clearCache()` → `populatePrototypesNative()` 仍用旧句柄 ⇒ Rust `rc=-100`
⇒ `ClosedException`。失败点不是「回滚后读到了旧行」，而是「回滚后第一次 native 读用了已 dispose 的句柄」。
这也解释了为什么 `OptionsDBTest` 自己从不读 code：失败发生在 `tearDown` 回滚后的 cache 重建里。

### 三、修法：按当前表代重绑定（rebind），失败才整特性回退

| 文件 | 改动 |
|---|---|
| `NativeCodeAdapter.java` | 保存 `DBHandle`；新增 `rebind()`：按 `TABLE_NAMES` 从当前 handle 重取五表并 `view.bind(...)` |
| `CodeManager.java` | `invalidateCache(boolean)` 在清缓存前调用 `rebindNativeCodeAdapter()`；rebind 失败才置空 adapter、`++fallbackWarnings`、`protoMgr.setNativeAdapter(null)` |
| `CodeProjectionRowEquivalenceTest.java` | 恢复 `tearDown` 的 `endTransaction(tx, false)`；新增 `nativeProjectionSurvivesTransactionRollback` |

**为什么选 rebind**：

1. `CodeManager.invalidateCache` 正是 `DomainObjectAdapterDB.domainObjectRestored` 的入口，
   覆盖 rollback、undo、redo 和数据库 restore；事务边界后投影仍是 native，`fallbackWarnings`
   正常保持 0，测量腿不会因为一次回滚被悄悄降级。
2. 存活表在 `Table.resetNativeStorage()` 后由 `nativeProjectionHandle()` 惰性重选 storage，
   所以重取到的就是当前代的句柄；不需要改 `Table` / `NativeTableStorage` / Rust ABI。
3. 代价只在边界上：每次 `invalidateCache` 多 5 次 `DBHandle.getTable` 和 5 次句柄读取；
   点读/迭代热路径没有新增分支。回滚本身已要全表 `reloadTables`，这是常数级增量。

**为什么不选整特性回退**：回滚后同一个 `ProgramDB` 仍被继续使用（`OptionsDBTest` 的 listing、
原型、上下文都要读）；整体退回 Java 会让 `fallbackWarnings` 每次回滚递增，既失去「为什么退回」
的区分度，也把可恢复的句柄失效变成永久降级。因此只有 **rebind 真的失败**（表消失或不再 native）
才走整特性回退；不存在「这条读 native、下条读 Java」的混合语义。

### 四、未修（继续登记）

- **save / saveAs 切换源文件**：走 `DBHandle.resetNativeStoragesIfHandleChanged`，不经过
  `domainObjectRestored`，本条修法不覆盖。仍可能在 save 后首次读暴露 `ClosedException`，
  生产可达；需另立一条（可在 `CodeManager` 接到 save 完成事件时做同样的 rebind）。
- `db.NativeCodeView.get()` 仍 public（DA95 §四.2）。
- `gradle/javaTestProject.gradle` 的 `ignoreFailures = true` 仍在（DA95 §四.3），结论按 JUnit XML。

### 五、验证（JUnit XML 判定）

- 新用例 `CodeProjectionRowEquivalenceTest.nativeProjectionSurvivesTransactionRollback`：
  commit 夹具 → 读指令/原型/上下文 → 事务里写一条注释 → `endTransaction(false)` → 再读；
  断言不抛异常、指令行保留、投影仍 active、`fallbackWarnings=0`、原型/上下文再次由 native
  迭代读出。修前红（`DomainObjectException: ClosedException` 落在 `endTransaction(false)`），
  修后绿。
- `OptionsDBTest`：修前 **58/42 failed**，修后 **58/0**。
- 全量 `:Base:test -I docs/programdb/tools/native-code.init.gradle`：**1957 tests / 10 failed /
  1 skipped**，XML 中 `ClosedException` 出现 **0 次**（修前同一命令的 47 条来源即该类异常）。
- 「其余失败不新增」：将修复临时回退后只跑这 10 条所在的 6 个测试类，其中 9 条原样复现
  （`CreateFunctionCmdTest` 2、`FunctionStackAnalysisCmdTest` 2、`PreProcessorTest` 1、
  `ConstantPropogationReferenceTest` 2、`SymbolicPropogatorTest` 2）；第 10 条
  `SearchAndReplaceDialogTest.testBasicEnablementAndStatus` 是 Swing 模态时序抖动，
  单独复跑通过。修后全量里的这 10 条与上述基线同集，没有新增失败。

### 六、不改变什么

- 不改 `Table` / `NativeTableStorage` / `ghidra_native_db.h`（`l2/mem` 共用、ABI 冻结）。
- 不改 `STAGE-INDEX.md` 状态单元格。
- 不动 `l2/mem` 树；不动 master 工作树（结束时复核分支仍为 `master`、`git status` 与开始时相同）。


---

> **合并改号（2026-12-11，`master` → `l2/mem`）**：`l2/code` 切片先占用了 `DA105`/`DA106`（code-M2 关账、事务边界后重绑定）。本分支原 `DA105`–`DA109` 顺次改为 **`DA107`–`DA111`**（原 `DA105`→`DA107`、`DA106`→`DA108`、`DA107`→`DA109`、`DA108`→`DA110`、`DA109`→`DA111`），内容未改，仅改号；下一条新裁决从 **`DA112`** 起。

---

## DA107 `LS-4` 后续 A 片裁决：原生胶水的每次借阅分配是设计使然，本片停车（2026-12-10）

- 事实：一次 npp 导入（原生三开关，306.9 s）计数器为 `segmentViews=46,424,386`、`bufferWrappers=46,424,386`、`nodeObjects=38,828,668`，单 manager `handleCalls=58,937,802`、`viewReleases=29,468,878`。两个借阅计数逐个相等 ⇒ 每次取页各造一个段与一个 `DataBuffer`；分配视图里它们占 7.41% 与 4.06%。节点对象的 38.8 M 来自硬缓存的整批清空。证据：`docs/programdb/evidence/ls4-m1/20261210-attribution/glue-counters/`。
- 裁决：不池化、不复用。`PinnedPage` 的"借出即独占、release 后视图死亡"契约由 `BufferMgrNativeViewLifecycleTest` 四条用例钉住（`releasedPageViewRejectsEveryAccessor`、`copyFromAReleasedViewThrowsIllegalStateInsteadOfNullPointer`、`doubleReleaseOfAMaterialisedBufferIsRejectedCleanly`、`viewOfAnEarlierManagerGenerationIsRejected`）；池化会让死视图复活并可能指向别的页，直接违反这四条。段对象绑地址，页逐出后地址复用，同样不可缓存。
- 保留：`db/NativeAllocCounters` 与 `L1-B1` dispose 行里的 `segmentViews= bufferWrappers= nodeObjects=`。它是后续任何借阅模型改动的复测尺，本身不改行为。
- 不做什么：本片没有改读写路径，不做收益声明；306.9 s 与其它跑次同属 ±15% 噪声。
- 下一步：若要消掉这 11.5%，须单独立项"按 id 共享的缓冲视图缓存"（Java 路径已有等价物：按 id 缓存 `DataBuffer`、引用计数归零才解 pin），并把上述四条生命周期用例的语义改写一起纳入验收。

---

## DA108 `LS-4` 后续 3 号分片裁决：解码侧分配不是时间，不动代码（2026-12-10）

- 事实（同一份 `.jfr`，`docs/programdb/evidence/ls4-m1/20261210-attribution/decode-time/`）：`ParserWalker` 类只占分配权重 0.30%（站点那 5.51% 是它内部的 `int[65]`），`GenericAddress` 6.27%；两者自耗时均 0.00%。解码含子调用共 10.94%（`Disassembler.disassemble`），摊在解析与语义生成，不落在某个分配点。
- 真正的原生税：`callPinBuffer` 3.03% + `callUnpinBuffer` 2.79% 自耗时（46.4 M 次 pin/unpin 的 FFM 出入）+ `MemorySessionImpl.checkValidStateRaw` 2.21%（每次 `MemorySegment` 访问的作用域检查），合计约 8%。
- 裁决：不动代码。复用 `ParserWalker` 的面包屑数组最多省 0.3% 分配权重、0% CPU；要动 8% 那条只能批量化借阅（一次摸多页），与 A 片撞同一堵墙（改借阅模型）。
- 下一步：回到 `DA103` 排的 M2 写路径（能力对等），或单独立项"批量化借阅"（性能只在这里）。

---

## DA109 `LS-4` `M2` 写路径裁定：导入期只写 22 行、删除零流量，本片停在探针（2026-12-10）

- **读数**（`docs/programdb/evidence/ls4-m1/20261210-m2-write-count/`，一次 npp 导入、原生路径）：
  `fileBytesCreate=22`、`fileBytesBytes=34,177,984`、`fileBytesBuffers=22`、`fileBytesLayered=22`、
  `fileBytesRefresh=66`、`fileBytesInvalidated=0`、`fileBytesDelete=0`。
- **判读**：写是一次性的——导入期 22 行、34 MB、各 1 个平铺缓冲 + 1 个层化缓冲，运行期零写；
  `refresh` 66 次全部命中"未变"；删除路径在本文语料上一次未调用。
- **裁定**：不为写路径新建内核导出。按 `DA68` 先例，没有流量支撑的下沉只会新增 ABI 面与失效分支。
  `LS-4` `M2` 的读侧已由 `DA104` 完成（有界区间 + 反向起点 + `KeyOrder` 逐分量符号感知，微基准 `2.70×`）；
  写侧到此停车，`design/l2-slice-index-filebytes.md` §4.2 的判据保留，等有真实写流量的产品路径
  用同一探针复测。
- **遗留**：§3③（`deleteFileBytes` 是否另有 `handle.releaseBuffer`）在本文语料上没有举证对象；
  `startField`（全仓无调用点）与变长索引 `0x34` 部族维持"两侧同拒"。
- **工具增量**：`db/NativeWriteCounters`（7 个计数器）+ `db/NativeWriteCountersTest`（2 例），
  计数随 `BufferMgr.dispose` 的 `L1-B1` 行打印；无行为改动。

---

## DA110 `M3` 判据口径：读归内核 + 写留 Java 仅初始化期（2026-12-11）

**裁决人**：用户（m07390「同意，开工」，就 m07389 提出的口径给出同意）　**状态**：已落库；`LS-4` `M3` 据此收口

### 问题
`design/l2-slice-index-filebytes.md` §4.3 的 `M3` 写的是「两表行归内核，Java 只留语义 manager」，判据含
「所有权审计证明无第二写者」。写路径已按 `DA109` 停车（导入期一次、删除零流量）。按字面读，
「还有 Java 写者」就永远过不了 `M3`，等于让片永远收不了口。

### 事实
1. `LS-1` 的 `M3` 五条判据（`design/l2-slice-memory-design.md:234-242`）**没有一条要求内核写**：第 3 条是
   「两种引擎产出的库互相读回」，第 4 条是「Rust 侧无 JVM 吐出 `Memory Blocks` 行与 Java 一致」。
   `DA79` 明写这组证据「不证明无 Java 也能写这些表」——**先例就是读写分开记**。
2. `LS-4` 的 `M3` 证据已成立：`ADDRESS MAP` 17 行、`File Bytes` 1 行，无 JVM 读出与 Java oracle 逐位相同
   （`evidence/ls4-m1/20261211-m3-nojvm/`，`VERIFY … PASS` + `RESULT: PASS`，oracle 首行记 `bytes`/`fnv`/`sha256`）。
3. 写者盘点（同证据 `report.md` §四）：两表全部写者在**初始化期**（`AddressMapDBAdapterV1.setEntries:121-133`/
   `addBaseAddress:142-151`、`FileBytesAdapterV0.createFileBytes:76-89`）；`deleteFileBytes` **无生产调用点**
   （与 `DA109` 的 `delete=0` 相符）；运行期只有 `refresh` 的只读对账（66 次 / 0 次失效）。

### 勘误（`DA109`）
`DA109` 的「导入期 22 行」应读作「**22 次调用、1 行落盘**」：本库 `File Bytes` 实测 1 行（8,546,288 B 整文件，
2 平铺 + 2 层化 buffer id），累计 34 MB 来自导入管线的多次尝试/临时库。结论方向不变（写一次性、删除零流量）。

### 裁定
1. **`M3` 达标 = 读归内核**：两表行能被无 JVM 读出并与 Java 逐位相同，且写者盘点证明**运行期无第二写者**。
2. **写留 Java 且仅限初始化期**，不属 `M3` 判据；运行期写路径单列为债务，等真实流量出现时用 `DA109` 的探针复测。
3. 本口径适用于后续各片（`LS-1`/`LS-3` 已是这个形态），不另记例外。

### 落地
- `design/l2-slice-index-filebytes.md` §4.3 进度（`M3` 读侧收口；未闭项：`M1` 判据 4）。
- `STAGE-INDEX.md` `LS-4` 行状态追记；证据 `docs/programdb/evidence/ls4-m1/20261211-m3-nojvm/`。

---

## DA111 两片收口：`LS-3` `M3` 债务记账、`LS-2` `M2` 停放（2026-12-11）

**状态**：已落库

### `LS-3` `M3`
按 `design/l2-slice-symbol-design.md` §4「`M3` 债务收口」执行：本片只记账、不做引擎改动。
- 登记 `T2` 前置三笔：原生索引、`C2-b` 记录号计数器（master 表迁移 + 计数器下沉）、`UC-C5` 复合键。
- 出口按 `DA110` 口径（读归内核）已由 §5 判据 1–5 的既有证据覆盖；本轮**未重测**，状态以 §5 与 `DA82` 为准。
- 结论：`LS-3` 的 `M1`/`M2`/`M3` 均有记录，剩余是 `T2` 前债务，不再有片内工作。

### `LS-2` `M2`
- 依据：`design/l2-slice-code-design.md` §3.3 的 `code-M2` 依赖 `UC-C2`/`UC-C3`/`UC-C4`（写路径要 undo 语义），
  且写路径无流量证据（`DA109` 同款探针口径）。
- 裁定：`code-M2` **停放**，不建内核导出；三个 `UC` 单元未就绪即不启动。
- `M1` 只读路径的结论不受影响（`DA90` 范围）。

### 复查时点
阶段 B 门槛清单撰写时统一复核：`LS-3` 的三笔 `T2` 前置 + `LS-2` 的 `UC-C2/C3/C4` + `LS-4` 的 `M1` 判据 4。

---

## DA112 `LS-4` `M1` 判据 4 闭合：地址图基址缓存语义在内核表层复测通过（2026-12-11）

**状态**：已落库

**背景**：`M1` 五条可测判据里判据 4 一直记债（`DA110` 明写「未测」）。原先以为它需要「段增删后重开」的负载（`-noanalysis` 工程里不出现），复核后该判据问的不是负载，而是表层的两个事实：`getRecordCount()` 写后立即可见、同数改值不触发重读 —— 都可用现成 API 直接构造。

**做法**：新增 `Ghidra/Features/Base/src/test/java/ghidra/program/database/map/AddressMapBaseAddressCacheTest.java`，直接驱动生产谓词（`AddressMapDBAdapterV1.getBaseAddresses`，`:95-98`），四例：计数 0→1→2 每次重读、同数改值不重读、`forceRead=true` 才重读、删除 2→1 重读。为让「内核表层」可证，配套 `docs/programdb/tools/native-table-module.init.gradle`（在 `native-mem.init.gradle` 之上打开 `ghidra.db.nativeTable.enabled`，DLL 指向模块副本），测试内断言 `BufferMgr.getNativeHandle()!=0` **且** `Table.nativeProjectionHandle()!=0`，不满足则 `Assume` skip —— 不会把 Java 回退当内核结论。

**结果**：Java 表层 4 例（3 过 1 skip）；内核表层（native buffer + native table，模块 DLL sha256 `e393163f…`）4/4 过。证据 `evidence/ls4-m1/20261211-criterion4-cache/`（两份 JUnit XML + `verdict.txt`）。

**口径**：`M1` 判据 4 记为 ✔；`LS-4` 未闭项只剩运行期写路径（`DA109`/`DA110`）。范围声明：夹具是单 64 位空间 + `DBHandle` 表，未跑导入/分析，证明的是表层计数与迭代语义，不是整会话地址图生命周期。

**落地**：`design/l2-slice-index-filebytes.md` §4.1 判据 4 与 §4.3 进度、`L2-STAGE-A-EXIT-REVIEW.md` 债务行与 `LS-4` 行、`STAGE-INDEX.md` 的 `LS-4` 单元格同步改写。

---

## DA113 `LS-1` 债务 T1：块级写 ABI 落地、Java 侧不接线（2026-12-11）

- **落地的**：`gn_mem_put_into(gn_handle, int32_t block_id, int64_t offset, const uint8_t *src, int64_t len)`，`int64_t` 返回实际写入字节数（≥ 0）或负错误码。语义与 `gn_mem_get_into` 对偶：一次 `resolve` 出子块 span，逐 span 交给 `chained::put`，`FileBytes` 段写到 `chain_base + 偏移`；越界按 Java 的 `Math.min` 口径静默截断。
- **错误面**：`Uninitialized` 与位映射 span 一律 `GN_E_NOT_IN_BLOCK`(-12)——写它们等于让块拥有存储，那是壳的结构性改动；链打不开或写失败 `GN_E_UNAVAILABLE`(-13)；`-2` 非法参数、`-1` 死句柄，且句柄先于参数判定。
- **为什么不做 Java 接线**：计划里 T1 的第一步是量测消费者。`MemoryBlockDB` 的写路径是「`gn_bmgr_pin_buffer` 取指针 → 写字节 → `gn_bmgr_unpin_buffer(dirty=1)`」，块级 ABI 今天没有调用点；接上它只会给每次 `putByte` 加一次解析。真正的消费者是 T5（结构操作后的增量对账），因此 ABI 先就位、接线随 T5 落地。
- **验证**：`cargo test --offline` 537 + 9 套集成全绿（新增 4 组：跨 span 写、`FileBytes` 段按 `chain_base` 重定位、拒绝 `Uninitialized`、参数拒绝与零长合法）；`check-header-exports.ps1` 209=209 PASS。
- **债务状态**：`gn_mem_put_into` 从「无 ABI」变成「有 ABI、无 Java 调用方」；§11.10 的 T1 行据此改写，
- **量测（沿用既有探针）**：DA68 §10.1/§10.4 的探针已在 npp import + 打开上量过 `MemoryBlockDB.putByte/putBytes`：**0 次 / 0 B**（8.5 MB 语料与全分析的 98 MB 写入都在 `ChainedBuffer` 链级）。按计划 §0 的停车条件 1，T1 的「Java 接线」不立项，只保留 ABI；第二消费者（T5 增量镜像）出现时再接。债务本身不关闭。

---

## DA114 `LS-1` 债务 T2：回灌复用引擎的 `view_epoch`，不新建计数（2026-12-11）

- **决定**：T2 的「内核变更计数」直接读 `Engine.view_epoch`，不新增 `TableState.mod_count`。
- **依据**：`put_body_observed_in`（`native/ghidra-native/src/db/btree/engine.rs:923-927`）与 `delete_key_in`（`:1419-1422`）在入口就自增 `view_epoch`，注释写明「失败的写也可能已碰过页」；一次 `put` 只进一次，天然是「一次调用一次」的口径，与 `Table.modCount` 对齐。
- **取舍**：计数偏保守——失败的写也让 Java 判页过期。方向安全（漏失效才是 bug），与引擎自己的视图失效规则同源；要精确时再在 Ok 分支补独立计数，ABI 不变。
- **落地面**：`engine::table_mod_count(table) -> Result<u64, i32>`（锁 `Engine` 读 `view_epoch`）→ `gn_table_mod_count(table, out *mut i64) -> i32` → `NativeTableStorage.compareModCount()` 在 Java 计数之外再比内核计数。测试构建的扁平引擎返回 `Ok(0)`（无页缓存，集成测试走生产引擎）。
- **状态**：**已落地**——内核 ABI `2261544a1d`、Java 双比 `5cc307461e`；判据用例 `NativeTableStorageTest.kernelModCountMovesOnWritesAndHoldsOnReads`（写→计数增、读→不动、删→再增）绿。

---

## DA115 字段键表（T3）按收益停车：只补点查 ABI，不搬 `0x34/0x36` 节点族

- **日期**：2026-12-11
- **问题**：§11.10 的「字段键表归内核」这笔要做到什么程度。
- **量测**：npp `import+open` 一轮 5,174,966 次 `Table.getRecord*(Field)` 点查，字段键（`StringField`）1,827 次、`ByteField` 0 次；字段键索引在树内无迭代消费者。证据 `docs/programdb/evidence/ls1-t3/20261211-fieldkey-census/`。
- **决定**：只补内核点查入口（`key_type ∈ {0x34, 0x36}` 的 `get_raw`），Java 侧不接线；不实现字段键的区间/反向扫描，也不搬节点族。
- **理由**：收益上限约全部点查的 0.035%，成本是一整个节点族的读写面；与 T1 同源——等第二个消费者出现再接线。
- **代价**：字段键表继续由 Java 侧读写；若将来有按字段键扫描的需求（本树目前没有），这笔要重开。

- **勘误（2026-12-11 复核）**：上文「决定：只补内核点查入口」从未落地——实际连点查 ABI 也未实现，
  按同一收益逻辑一并停掉（见计划 `docs/programdb/plans/2026-12-11-ls1-debt-closeout.md` T3 节末「台账修正」）。
  本条的量测结论（0.035%）不变；DA115 的「只补点查 ABI」字句作废。

---

## DA116 `rebuild` 归内核（T4）停车：真实周期 0 调用

- **日期**：2026-12-11
- **量测**：npp `import+analysis` 一轮中 `Table.rebuild(TaskMonitor)` 调用 0 次（`docs/programdb/evidence/ls1-t4/20261211-rebuild-census/`）。
- **决定**：不实现内核 `rebuild`；表重建继续由 Java 做（与 D8 原判一致）。
- **理由**：停车条件 1——0 调用且无第二消费者；搬一个无人调用的全表扫描 + 索引重建入口是纯负债。
- **代价**：若将来出现「分析中途重建表」的路径（本树目前没有），T4 要重开。

---

## DA117 `LS-1` 债务 T5：增量镜像就位、默认关闭（2026-12-11）

- **决定**：`BufferFile::write_all` 保留「同偏移同签名跳过重写」的增量镜像，但**默认关闭**，仅当环境变量 `GHIDRA_MIRROR_DEDUPE` 存在时生效。
- **依据**（`docs/programdb/evidence/ls1-t5/20261211-mirror-hit-rate/`，提交 `fde0fd95d7`）：一轮 npp `import+analysis` 共 134,010 次载荷写入，其中 54,010 次与缓存中同偏移最后载荷签名相同（命中率 **40.3%**）；墙钟 453.866 s，与镜像前 436 s / 457 s 无差别——写入不是时间主导项。
- **安全边界**：仅当载荷落在 `BufferFile` 已知长度内才可跳过；`sync_data()` 开头清空缓存（一次同步尝试即持久化边界，之后磁盘字节不再可假定为缓存以为的那样）；三处 `set_len` 之后丢弃越过新末尾的条目并重置长度。签名是 length+FNV-1a，不能证明字节相同——命中即跳过依赖的是「本进程写过这份签名对应字节且其后未被同步边界冲掉」，见 `bfile.rs` 的 `mirrored`/`payload_sig`。
- **重开条件**：出现 I/O 受限环境（机械盘、网络盘、容器限流）的导入耗时数据，或写入字节量本身成为配额约束时，再评估默认开启。

---

## DA118 LS-1 复核补洞（P0/P1，2026-12-11）

- **背景**：LS-1 收口后复核发现两处未闭：DA117 的「默认关闭」未真正关死（关时仍记账），T2 的端到端验证仍是桩（test-table-engine 的 `table_mod_count` 恒返回 0）。
- **决定（P0）**：`BufferFile::write_all` 的全部去重记账（签名计算、`mirrored` 插入、已知长度维护）关进 `mirror_dedupe` 开关。默认关闭时永不跳过、永不记账；`MIRROR` 计数器仍计数（诊断读数不变）。新增 4 个单测钉死四种行为（关死、跳过后同步清缓存、异载荷/越界仍写、截断丢弃越界条目）。
- **决定（P1）**：`TableSlot` 新增 `kernel_mod_count`，在 `put`/`delete` 入口 bump（与生产引擎 `view_epoch`「写入口即 bump、读不 bump」一致），close 后仍可读且不被 root snapshot 重置。端到端用例 `kernelModCountMovesOnWritesAndHoldsOnReads` 改为真实运行（此前因 DLL 定位顺序问题一直 SKIPPED）。
- **附带修复**：`btree::fieldkey` 取消 cfg 门控（纯键形算术，`native_reader` 在 test-table-engine 构建下需要它）；八处 `locateDll` 对齐 `NativeAddressMap`/`NativeCodeView` 的既有顺序——显式系统属性优先于 `Application.getOSFile`，防已安装模块 DLL 遮蔽测试/开发覆盖（这是 native-table 测试长期 SKIPPED 的根因）。
- **证据**：`cargo test --lib` 541 passed；test-table-engine DLL sha256=`b091dae8f16651bd3960a90e26d96e33b20e02cba5b7795752db98c4e6a8df32`；`kernelModCountMovesOnWritesAndHoldsOnReads` 与 `testCrudRoundtripThroughFfm` PASSED。
- **提交**：`a21fc5304b`。
- **不做**：不默认开启镜像去重（DA117 不变）；不实现 T3/T4 的 ABI（DA115/DA116 不变）。

---

## DA-待定-ls2b `LS-2b Comment History` 立项开工：前置已由 `LS-4` `M1` 补齐（2026-12-11）

- **决定**：`LS-2b`（`Comment History` 表 + 其 `0x33` 索引 backing table，自 `LS-2` 切出）立项开工，分支 `l2/ls2b`，worktree `D:\prog\github\ghidra-l2ls2b`；M1 只做读路径（见计划 `docs/programdb/plans/2026-12-11-ls2b-m1-comment-history.md`）。
- **依据**：DA90 的唯一前置「索引页 reader（`key=0x33` 索引 backing table 可读）」已满足——`LS-4` `M1` 在 `l2/mem` 补齐（DA101：46/46 索引 backing table `reader=ok`，oracle 34 表 / 90,007 键逐字节一致；`Comment History#0` 4,399 键在 `0x33 IndexField(Long,Long)` 族内 PASS，`docs/programdb/evidence/ls4-m1/20261210-rawkey-oracle-provenance/report.md`）；2026-12-11 量测：npp `import+analysis` 一轮 `Comment History` 写入 56,512 行（`CommentHistoryAdapterV0.createRecord` 调用次数，操作数同为 56,512），真实路径可达（PeLoader 写 plate/eol/pre 注释）。
- **范围**：M1 = `Comment History` 主表行读归内核（经既有 `gn_table_*`/reader 面）+ 只读差分（开关默认关、统计器计数）；写入仍留 Java（与 LS-4 `M3` 同款「读归内核、写留 Java」），运行期写路径另行量测后立项。
- **顺序**：本片在 `LS-3` 原生索引（2,062,046 次/轮，2026-12-11 量测）之前开工——前置齐、范围只一张表；原生索引的列分布（Primary 列 59.2%）留待其单独里程碑。
- **编号**：本条为分支内 `DA-待定`，合入 master 时由主 agent 统一发号（依 `STAGE-INDEX.md` §6.1 规则 1）。

### T1 勘察结果（2026-12-11）

- 结论：**补最小接线，不需扩 ABI**。主表行读已全接线（差三开关）；按地址取历史的索引查询走未接线的主键流（`keyIterator`/`PrimaryKeyIterator`），缺口仅 Java 侧一处（`FieldIndexTable.keyIterator(Field,Field,boolean)` 原生分支 + 新增 `NativePrimaryKeyIterator`），所需 `gn_table_raw_iter_*` 符号均已导出并声明。细节见计划 `docs/programdb/plans/2026-12-11-ls2b-m1-comment-history.md` §2 T1。

### M1 结果（2026-12-11）

- **接线已落地**：`FieldIndexTable.nativePrimaryKeyIterator` 试探分支 + 新类 `db/NativePrimaryKeyIterator.java`（逐主键产出、不去重；`delete()` 委托主表删除保留现语义；开关复用 `ghidra.db.nativeL2IndexRow.enabled` 同源开关，默认关）。`NativeIndexFieldIterator` 仅增两个包私有计数包装（`recordServed`/`recordTurnaround`，供 `servedRows` 判据共用），既有逻辑零改动；变长索引键计数回退 Java。未扩 ABI（门禁 211=211 零漂移）。
- **T3a 同 JVM 对拍全绿**：`NativeIndexRowStreamTest` 新增前向/反向两用例（CH 真实形态 `[addr,addr]` 前向 + 同值多记录），开关 OFF/ON 主键序列逐项一致、`servedRows` 增量 == 查询行数、`fallbackWarnings`/`unsupportedIterators` 增量 == 0；整类 16/16 PASS、无跳过（模块 DLL `e393163f…` 等同判据，运行时原文见计划 §2 T3）。
- **T3b 无 JVM 对拍全绿**：新脚本 `docs/programdb/tools/verify-ls2b-nojvm-read.ps1`（rawkey 护栏套两表：`-readOnly` 只读 oracle + 跑前后 SHA256 + provenance 头 + Rust 回报 sha 校验；count=0/缺表直接 FAIL 不静默），两语料同文件对拍各两表 VERIFY PASS、exit 0——npp 主表/#0 count=4399（#0 keyfnv `fef9306c3bc31886` 与 LS-4 既有 oracle 一致）、shell32 两表 count=8564（当场 oracle，未引用旧行数）。证据 `docs/programdb/evidence/ls2b-m1/20261211-nojvm-{npp,shell32}/`。CH 主表每行写墙钟 `Date`，跨文件 bodyfnv 不可比，此腿严禁跨文件（同文件 + provenance 绑定）。
- **未做**：运行期写路径仍留 Java（与 LS-4 M3 同款）；`keyIteratorBefore/After` 等重载未接（留 Java，含计数待后续裁决）；开关默认关不变。

### M2 前置量测（2026-12-11，master 同步后 `b2ee880579`）

- **方法**：`CommentHistoryAdapterV0` 五方法静态计数探针（临时注入、量毕整文件回滚），npp `import+analysis` 一轮真实路径（Java 引擎腿），证据 `evidence/ls2b-m2/20261211-write-census/`（REPORT + probe 原文 + 日志全文）。
- **读数**：`create=52563 update=0 delete=0 byAddress=0 all=0 dataLen=0`——`createRecord` 52,563 次/轮，与立项量测 56,512 同量级；`updateRecord`/`deleteRecords`/`getRecordsByAddress`/`getAllRecords` 均为 0。`dataLen=0` 为删除型 diff 主导（`CodeManager.addCommentHistoryRecord` :3405–3411 旧注释→空、`StringDiffUtils` 删除路径产 `textDeleted` 的 text=null），单列不入裁定。
- **裁定**：写面只有 `createRecord → putRecord` 在真实负载下被调用；M2 若立项范围限 CH 行编解码归内核，不做 update/delete 面。CH 写在分析期（非 LS-4 M3「仅初始化期」口径），立项须单独论证 `putRecord` 占比收益再做；本轮只落量测与裁定，不动产品代码。

### M2 结果（2026-12-11，计划 `docs/programdb/plans/2026-12-11-ls2b-m2-history-row-codec.md`）

- **归属**：CH 七列行编解码归内核（`gn_code_history_encode` / `gn_code_history_decode`，`GnCodeHistoryFields` 48B，date@40），Java 经 `NativeTableStorage.Loader` 绑定；`forSchema` 精确七列匹配（LONG/BYTE/INT/INT/STRING/STRING/LONG）才选中，开关 `ghidra.db.nativeCodeRowCodec.enabled` 同源（默认关；2026-12-12 订正：原 `nativeCodeRow` 为笔误，代码实证 `NativeCodeRowCodec.java:43`）。只覆盖 `createRecord → putRecord` 的编解码面，不碰 update/delete。
- **验收全绿**：Rust `cargo test --offline --lib` 560 通过（0 失败，含新布局断言 `history_fields_layout_is_pinned`）；`check-header-exports.ps1` 门禁 228=228 PASS；Java `NativeCodeRowCodecTest` 10/10 PASS 无跳过（`historyKernelBodyEqualsJavaBody` 字节等价、`historyRowsRoundTrip` 三行往返 + 跨路互读 OK）。ABI 扩 2 导出（226→228）。
- **布局教训**：Rust `repr(C)` 的 `GnCodeHistoryFields` 因 `date: i64` 8 对齐实际 48B、date@40；Java 初版误按 44B/@36 分配/读取，date 被 halves 互换（`0x0506070801020304`）。已双侧钉死布局 + 断言测试，后续 FFI 新结构体沿用此例：先测布局单测再接线。
- **未做**：update/delete 面不归内核（量测为 0）；键形 `key_type != 3` 仍走 Java（归 LS-1 四笔债务之一）；开关默认关不变。

---

> **合并改号（2026-12-11，master → l2/code）**：mem 片（LS-1/LS-3/LS-4）已先行合入 master 并占用 DA107–DA118，
> 本分支原 DA107–DA110（code-M3 第一批/M3-4/M3-10/M3-5 登记）顺次改为 **DA119–DA122**，内容未改、仅改号；
> 下一条新裁决从 **DA123** 起。

---

## DA119 `l2/code`：三主表行编解码归内核（code-M3 第一批）（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`（HEAD `5b74dd1bb7` 起，未 push）
**状态**：已落库。关闭 M3-1a/1b/2a/2b/3a/3b 的「三主表」部分；M3 整体**未完成**（清单见 §五）。

### 一、口径（本批唯一解释，供 owner 复核）

- **归内核**：`Instructions`/`Data`/`Comments` 行体的字节布局、字段顺序、null(-1)/空串(0)、UTF-8、
  i32/i64 大端、变长前缀。编解码各只有一份实现（`native/ghidra-native/src/db/code.rs`）。
- **留 Java**：`Schema`/`DBRecord` 公开对象与字段访问。理由是它们属 §4.1 要求保留的公开面；
  壳只按 schema 列序把字段值搬进 ABI，不再知道字节布局。这是本批对「schema 所有权」的最小解释，
  不含把 `Schema` 对象本身迁入 Rust；后者需另立设计。
- **写路径不动**：仍只有 `Table.putRecord` → `putNativeRecord` → `NativeTableStorage.put` →
  `gn_table_put`；`gn_code_*_put/delete` 仍为 0。
- **开关**：`-Dghidra.db.nativeCodeRowCodec.enabled`（默认 false）。关闭时 `rowCodec == null`，
  走 `DBRecordCodec`，字节与现行为相同。

### 二、实现

1. `code.rs`：新增 `encode_instruction`/`encode_data`/`encode_comment`/`comment_body_len`，
   与既有 `decode_*` 互逆；4 个 golden 单测。
2. ABI：只追加 6 个导出——`gn_code_inst_encode`/`gn_code_data_encode`/`gn_code_comment_encode`、
   `gn_code_inst_decode`/`gn_code_data_decode`/`gn_code_comment_decode`，并新增
   `gn_code_comment_fields` 结构（5 对 offset/len）。头 30 声明 = 30 导出。
3. `db.NativeCodeRowCodec`：三张 schema 精确匹配（键名 + 列名 + 列类型 + 非稀疏），把
   `DBRecord` 的字段值搬进 ABI 并回填；记录 `encodes/decodes` 路径计数。
4. `NativeTableStorage`：`put` 先试 `rowCodec.encode`，否则 `DBRecordCodec.encode`；
   四个解码点统一进 `decodeBody`（内核或 Java 唯一兜底）。窗口路径的堆段先拷入线程内本地段
   （FFM 拒绝堆段跨界）。
5. 事务/事件/undo 仍在 Java；`endTransaction(false)`/`undo()`/`redo()` 后由 DA106 的重绑定路径恢复可读。

### 三、门禁与证据

- **字节等价**（权威 = `DBRecord.write`）：Instructions 30 组、Data 5 组、Comments 25 组
  （null/空串/UTF-8/4000 字符），内核输出与 Java 输出逐字节相同（`db.NativeCodeRowCodecTest`）。
- **写后双路径可读**：同一提交内三表各写一行，`Table.getRecord`（内核解码）与 `NativeCodeView`
  读回一致。
- **回滚/undo/redo 可读**：`endTransaction(false)` 后已提交行仍在、未提交行消失；`undo()` 删除、
  `redo()` 恢复，三个阶段视图重绑后均可读，`ClosedException` 0 次。
- **静态门禁 10 → 13**：新增 `table-put-routes-code-rowcodec`、
  `rowcodec-single-decode-dispatch`（Java 解码点必须恰好 1 个）、
  `rowcodec-single-boundary`（code 包不得直连 codec/新导出）；三项均做真实形态变异体红测。
- 证据目录：`docs/programdb/evidence/l2-code/20261211-code-m3-rowcodec/`。

### 四、为什么不是第二写路径

M2 回退的是「adapter 侧新建 `gn_code_*_put`」。本批编码器挂在 `NativeTableStorage.put` 的
**唯一**写路径上，调用后仍由同一条 `gn_table_put` 落盘并维护 `rootBufferId`/`recordCount`/
`maximumKey`；没有新的写原语，也没有绕开 `Table` 账目。M2 的 `code-no-write-exports` 仍为 0。

### 五、M3 未完成清单

| # | 状态 | 说明 |
|---|---|---|
| M3-1a/1b/2a/2b/3a/3b | 完成 | 三主表行编解码与事务边界用例 |
| M3-4 | 未开始 | `Prototypes`/`ContextTable` 行所有权 + 键分配；C3/C4 已关账 |
| M3-5 | 阻塞 | mem M3 未开工（地址空间视图）〔更正：LS-1 M3 已按 DA79 收口；真实原因为 mem 无交付/计划且与契约 §10.1-4 冲突，见 DA122〕 |
| M3-6 | 阻塞 | mem M3 + 三路归并循环依赖〔更正：mem 无地址集投影交付/计划，见 DA122〕 |
| M3-7 | 阻塞 | mem 写事件时机未冻结〔更正：mem 无事件时机交付/计划；`memoryChanged` 本为 Java→code 回调，见 DA122〕 |
| M3-8 | **移出本片范围** | 多消费者共享属性表；owner 裁决降级为独立切片，**不计入 M3 未完成** |
| M3-9 | **本片不做** | 与事务/edit 日志共享同一份真相，迁出会产生第二真相；owner 裁决留 Java |
| M3-10 | 未开始 | 交叉打开矩阵；C4 已关账 |
| M3-11 | 未开始 | 契约 L2 条款与 ABI 补全 |

### 六、不改变什么

- 不动 `l2/mem` 树；不动 master 工作树（`D:\prog\github\ghidra`）。
- 不改 `STAGE-INDEX.md` 状态单元格（状态列只在 master 改）。
- 不 push。

### 七、owner 裁决（2026-12-11）：§一 口径为正式口径

- §一 的最小口径**不是临时折中，是正式口径**：`Schema`/`DBRecord` 等公开对象留 Java，
  行体字节布局归内核，写唯一走 `gn_table_put`。后续 M3-4 的 `Prototypes`/`ContextTable`
  行编解码按同一口径执行，不再逐表申请解释。
- M3-9（`CommentHistory`）：**本片不做**。它与事务、edit 日志共享同一份真相，迁出会产生第二真相。
- M3-8（`Property Map - Lengths`）：**移出本片范围**，降级为独立切片（多消费者共享属性表），
  **不计入 M3 未完成项**。
