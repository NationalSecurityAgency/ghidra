# T1 LS-1 收口单（收口裁定包，2026-12-17 生效）
日期：2026-12-16 起草；2026-12-17 收口裁定（Asia/Tokyo）
状态：**生效（收口裁定包）**。本文是 LS-1 的范围、单元划分、出口判据与 owner 裁决的落字处；§9 为 2026-12-17 收口裁定（DA198–DA202），§10 为收口判定。本次只改文档：**不改产品代码、不改任何开关默认、不改 `.gbf` 布局、不动生成物与门禁脚本、不启动编辑器、不做 git 提交**。
依据：DA171/DA172（`t1-target-spec.md` §1.1、§4.5、§4.6、§9.1）、DA176/DA177/DA178（`t1-ls1-memory-spec.md`、`../evidence/rust-core/ls1/CONTRACT.md`）、DA185（D1 闭环回填 + D8 登记）、DA182（`GN_ABI_VERSION` 现值 `0x0001_0003`）、DA186–DA197（Q1–Q4、C2h、C7–C10、M5）、DA198–DA202（本单 §9）。
事实核实基准：master `bb2ed4375024af7821885543995866c880b044ad`（2026-12-17 22:25 +0800，`ci(m5): zero-tolerance gate for generated proxy artifacts`）。本裁定以该提交的**代码 + 文档**为准；旧基准 `feae61c345`（2026-12-16）的读数只作为历史对照保留。
**已落地批次（DA194–DA197 + M5）**：C10 测试旁路包内可见、C8 mapped 建块恢复产品路径、C7 产品默认原生并删除 switch-on Java 回退、C9 双层门禁 + CI、M5 生成物零容忍；master 静态核验见 §3.1。D8/A18 的实施已在 `d80879682e` 提交，不再是工作树在制项。
**未执行项**：本沙箱无 `pwsh` / JDK 25 / Gradle，C9 Ratchet、`proxygen --check`、Gradle 四元组无法复跑；§3.1 只做**静态核验**并逐项标「未执行」。不得把静态核验写成门禁 PASS。
关系文档：`t1-ls1-memory-spec.md`（片规格，U0–U7）、`t1-target-spec.md`（§4.5 薄壳门禁、§4.6 第 4 条、§6 可观察集、§9.2 终态归属登记）、`l2-slice-memory-design.md` §11.10/§11.11、`../rust-core-boundary-contract.md` §10.6、`../evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md`、`../inventory/2026-12-14-ls1-memory.md`。
路径约定：`docs/...`、`Ghidra/...`、`native/...` 为仓库根相对；无前缀文件名指本目录（`docs/programdb/design/`）同级文档。

---

## 0 一句话

把 LS-1 从「**ABI + 接线已就位**」推到「**T1 语义归属已到位**」：先裁产品壳内 Java 回退路径的归属（Q1，本文不代裁），再按 C0–C6 七个单元关闭 D2–D8 与证据缺口；**片收口与 T1 发行门槛（翻开关默认）分两本账**，不混为一个阻塞。

## 1 收口的起点（现状事实）

### 1.1 已到位（不重做、不重新取证）

| 面 | 事实 | 出处 |
|---|---|---|
| 9 条发行阻塞 | A02/A03/A06/A09/A11/A12/A13/A14/A15 → U0–U7 全部落地 | DA178、`ls1/CONTRACT.md` §1/§2 |
| 壳接线 | D1 批次单元 0–8 全绿并提交（`4d33ec76d3`、`4cd0d66eb0`、`97e2db18c1`、`a0e17d83d4`、`79459f56b1`、`92efb935a1`） | DA185、`ls1/D1-shell-wiring/CONTRACT.md` |
| 内核与门禁 | 全量 843 passed / 0 failed、header 298=298、`fmt` 0、mapped 闸门 PASS | `ls1/recheck-20261216/` |
| 已判 `R` 的项 | A01/A04/A05/A07/A08/A10/A16 不重做 | `t1-ls1-memory-spec.md` §1.2 |
| 片内阶段 | `M1`/`M1b`/`M1c`/`M2-lite`/`M3` 完成状态不变 | DA79/DA113–DA118 |

### 1.2 未到位（三类，本单的范围）

**A 类：产品壳内仍有 Java 语义回退（归属未裁，Q1）**

| 落点 | 原现状（收口前） | 改判（DA194–DA197，2026-12-17） | 落地状态 |
|---|---|---|---|
| `MemoryMapDB.getBytes`/`getBytesJava` | `GN_CROSS_READ_NOT_SERVED` 时从 `end_addr` 恢复 `getBytesJava(...)`；`getBytesJava` 是完整的 Java 逐块循环，**在产品源码内** | **已下沉**：跨块读全由内核 `gn_mem_get_bytes_at` 承载，`getBytesJava` 删除；Java 循环迁测试树 `JavaMemoryWalk` | 已落地（C7） |
| `MemoryMapDB.tryNativeStructure` false 分支 | 开关关、latch、`manager==0`、`view==null`、表句柄 0、`-1`、`-12`、`-13` 时 `return false`，调用方继续走 Java oracle | **已显式失败**：改 `runStructure(op)`（void，成功返回/失败抛），`return false` 与 Java oracle 分支删除 | 已落地（C7） |
| `MemoryMapDB.getBlockDBNative` 交回 Java | 代际不等 / `found==0` / 代际移动 → null 或 `USE_JAVA`，交回 Java 二分查找 | **已显式失败**：`resolveBlockNative` 明确定义 HIT/MISS/INCONSISTENT，索引缺失抛 `IllegalStateException`，Java 二分查找删除 | 已落地（C7） |
| `MemoryBlockDB` 五个结构入口 | `split`/`join`/`initializeBlock`/`uninitializeBlock`/`delete` 在 `tryNativeStructure` 返回 false 后按原有 Java 逻辑执行 | **已下沉**：五个入口只组 `StructOp` 调 `runStructure`；Java 算法移测试树 `JavaMemBlockStructureOracle` | 已落地（C7） |
| `MemoryBlockDB` 写路由 Java 分发 | `canRouteWriteToNative` 只路由 Buffer 段；FileBytes/Uninitialized/mapped/unrouted 段仍由 Java 分发写 layered 链 | **已显式失败**：`putByte/putBytes` 只走内核单块写，`-12` 是显式拒绝；`putByteJava/putBytesJava` 删除，Java 写语义迁测试树 `JavaMemoryWalk` | 已落地（C7） |
| `MemoryMapDB.java:278` `ghidra.db.nativeMem.enabled` 默认 `"false"` | 默认关 ⇒ 上述 Java 路径就是**实际产品路径** | **已裁并落地**：开关退休、产品默认原生；显式 `false` 在构造期抛 `UnsupportedOperationException`（compatibility mode removed），`manager==0 \|\| view==null` 抛 native memory runtime unavailable | 已落地（C7） |

> 口径说明：上表不是「D1 做错了」——D1 的任务是把 ABI 接到壳上，回退是它按设计稿保留的 oracle 通道（`ls1/D1-shell-wiring/CONTRACT.md` §2 偏差记录）。问题在于**这些通道位于产品源码而非测试树**，与 DA172 之后的 T1 口径冲突，且从未被登记为约束 5 的例外。DA194–DA197 逐条改判后，六行全部转为「已下沉」或「已显式失败」，无一行登记为 T1 例外。

**B 类：已裁未做 / 产品与 oracle 语义分叉**

| 项 | 事实 | 出处 |
|---|---|---|
| **D8** A18 `rebuild` 产品内显式失败 | DA176 已裁终态；**HEAD 口径**三处均未落地：`Ghidra/Framework/DB/src/main/java/db/Table.java:540`、`db/DBHandle.java:201`（`:204` 逐表调用）、`Ghidra/Features/Base/developer_scripts/ConsistencyCheck.java:82`。**工作树口径**：三处均已改（未提交，行号已位移），另有未跟踪的 `RebuildExplicitFailureTest`；实施在制、未取证、未关账 | DA185、`ls1/CONTRACT.md` §4 D8；工作树实证 2026-12-16 |
| **D2** ByteMapped 1:1 split | `native/ghidra-native/src/db/mem_struct.rs:909-912` 返回 `-2`（`mem_illegal`，缺 overlay 编码器）；产品侧按 D1 单元 5 直接抛 `IllegalArgumentException`，而 **Java oracle 接受该 split** → 产品与 oracle 真实分叉 | `ls1/D1-shell-wiring/CONTRACT.md` §2 单元 5 偏差记录 |

**C 类：证据与边界残余**

| 项 | 缺口 |
|---|---|
| **D3** A11 终态 | mapped 语义下沉未开始（`ByteMappingScheme` 比例编码 + 地址重入 + bit-mapped 逐位 + `-20..-23` + `gn_mem_mapped_*`）；DA176 明写为 **T1 收口前**必做 |
| **D4** 文件字节级证据 | 全库 `.gbf`/`.prp` 逐字节对拍缺；真库 `dbdump --verify` 只有 U0（`u0/nojvm/`）；U5 R8 未产出。壳级对拍已由 D1 部分补上（`MemoryMapStructureNativeTest` 4、`MemoryEventDispatchNativeTest` 3 双环境、`FileBytesWritePathTest` 6） |
| **D5** 事件边界 | 事件 11（ADDED）无生产者（addBlock 路径未接内核）；14（MOVED）永不发；`fireBlockAdded` 树投影、对象型 old/new 还原、**O7 未覆盖** |
| **D6** U2 未取证项 | 有符号 space 负偏移、64 位近顶块、overlay 空间、`allAddrSet` 身份语义、`getKey` 键序可观察面 |
| **D7** U5 生命周期 | 写非跨节点原子（失败 `-13`）；旧记录 refs 延至 detach/reload 释放。（chain 重推已由 D1 单元 6 闭环） |

## 2 为什么 Q1 是收口前置

三条现行权威口径同时指向「产品内不得静默回退」：

1. `t1-target-spec.md` §4.6 第 4 条：「因产品发行物不含 Java 引擎，**未开通的签名在产品内只能显式失败，不得静默回退**；发行前全量签名必须全部开通。」
2. `t1-target-spec.md` §4.5 门禁 1/2：proxy 体只允许编组、空值/边界检查、一次 FFI、错误码→异常映射、拆箱、句柄记账；**不得**有语义分支、循环、`db.*` 引用、表名/字段名常量、跨方法可变状态。
3. 契约 §10.6 不变量 4 + 停车 3：产品内不可用一律显式失败、不降级到 Java 引擎；以 Java 实现充当产品能力的单元 ⇒ 停。

因此：**D2–D8 全部关闭也不等于 T1 收口**——只要 §1.2 A 类通道仍在产品源码内且开关开时可达，内存域的语义就仍由 Java 承担一部分。Q1 不裁，C2 无法定形，C3 的对拍对象也含回退路径（对拍结论会失真）。

## 3 收口单元（C0–C6）

| 单元 | 覆盖 | 内容 | 依赖 | 判据要点 | 需 owner 先裁 |
|---|---|---|---|---|---|
| **C0 归属裁决落字** | Q1/Q2/Q3 | 把裁决写入 `t1-target-spec.md` §9.2（例外须给终态归属）、契约 §10.6（增补回退处置条款）、`l2-slice-memory-design.md` §11.10、STAGE-INDEX §4.1；纯文档 | 无 | 三处台账齐、与代码实证一致；例外项逐条有终态归属（约束 5） | **是（Q1/Q2/Q3）** |
| **C1 D8 `rebuild` 显式失败（接管在制）** | D8 | **接管工作树在制改动并复核收口**，不重做：`Table.rebuild`/`DBHandle.rebuild` 抛 `UnsupportedOperationException`（不降级）；`ConsistencyCheck` 的 `isConsistent` 仍走 `gn_table_is_consistent`，不一致时报告「本构建不支持 rebuild」并停止、不提供 rebuild 分支；Java 引擎 rebuild 只留测试树 oracle。复核四点：① `rebuildOracleForTests` 是 `public static` 测试位，须确认产品路径无任何调用点、且 oracle 测试 `@After` 复位（否则等于给产品留了静默开关）；② `DBHandle.rebuild` 逐表上抛的时机与 oracle 一致（首表即抛，不做部分重建）；③ `ConsistencyCheck` 不再提供 rebuild 分支；④ 未跟踪测试须纳入版本控制并按四元组取证 | C0（口径确认） | 先红后绿（红测已在制，须先跑出红再绿）；O3（异常类型与时机）+ O5；开关关行为逐字节不变；无 JVM 用例（脚本路径不经 Java 引擎） | 否（DA176 已裁） |
| **C2 产品回退路径处置** | §1.2 A 类 | 按 Q1 裁定逐条处置：下沉内核 / 改显式失败 / 登记例外并给终态；含 `getBytesJava`、`tryNativeStructure` 的 false 分支、`getBlockDBNative` 交回 Java、结构操作 Java oracle、写路由 Java 分发 | C0 | 薄壳门禁（§4.5）静态扫描通过或豁免表已登记；O2/O3 与 oracle 逐项相等；**不得**新增 Java 语义作为产品能力 | **是（Q1）** |
| **C3 证据补齐** | D4、D6 | 全库 `.gbf`/`.prp` 逐字节对拍（两语料）；真库 `dbdump --verify` + `verify-nojvm-read.ps1` 覆盖 U1–U5/U7；U5 R8；D6 五项未取证面（signed 负偏移、近顶块、overlay、`allAddrSet` 身份、`getKey` 键序） | C1、C2（对拍对象须是处置后的产品路径） | O1/O2/O5；无 JVM 真库证据每单元至少一条；对拍须同库（sha256 前后不变） | 否 |
| **C4 D2 语义分叉处置** | D2 | 按 Q2：补 overlay 链编码使内核接受 1:1 split，**或**裁「产品拒绝」为终态并同步改 oracle 判据与用例 | C0、C2 | O1/O2/O3；产品与 oracle 不再分叉（或分叉经裁定并登记）；ABI append-only | **是（Q2）** |
| **C5 A11 mapped 终态下沉** | D3 | `ByteMappingScheme` 比例编码 + 地址重入 + bit-mapped 逐位路径；`-20..-23` 错误码 + `gn_mem_mapped_*`（append-only，需 minor bump 裁决）；解除壳侧显式失败守卫与 `mapped=0` 闸门的「现在一步」口径 | C3（证据工具）、C2 | `ByteMappedMemoryBlockTest`（`test.slow`）+ 构造语料对拍；O1/O2/O3/O5；mapped 闸门改判须 owner 裁定（不得自行放宽） | 否（DA176 已裁两步） |
| **C6 边界残余收口** | D5、D7 | 事件 11 生产者（addBlock 接内核）、14 的现网定调、`fireBlockAdded` 树投影、对象型 old/new 还原、O7；U5 写原子性与旧记录 refs 生命周期 | C2、C5 | O4/O6/O7；事件序列与 oracle 逐条一致；不新增第二写者/WAL | **部分（Q3）** |
| **C7 产品默认切原生、删除 switch-on Java 回退** | §1.2 A 类、默认开关 | 先补显式失败再删回退：`pushNativeAddrIndex` 构造/init 末尾强制、`manager==0 \|\| view==null` 构造期抛；`getBlockDB` 删 `USE_JAVA`、索引缺失抛 `IllegalStateException`；参数窗口错误改 proxy 内同型检查；`getBytes` 删 mapped-oracle 与 setup-only 回退；`readNative` push 失败改抛；`canRouteToNative` 无链窗显式失败；Java 结构/读写语义迁测试树（`JavaMemBlockStructureOracle`/`JavaMemoryWalk`）；`tryNativeStructure`→`runStructure(op)`；开关退休 | C2、C5 | 产品源码 `getBytesJava\|setBytesJava\|JavaMemBlockStructureOracle` = 0；默认启动可开库→读→写→存盘→重开；`-Dghidra.db.nativeMem.enabled=false` 构造期显式失败；掩码对拍 MASKED-IDENTICAL；`dbdump --verify` + `verify-nojvm-read.ps1` PASS；`getMemFallbackWarnings()==0` 且 `getFileBytesSkipped()==0` | 是（DA196，已裁） |
| **C8 恢复 mapped 子块创建** | A11 产品路径 | 删 `MemoryMapDBAdapterV3.createBlock/createMappedBlock` 两处 `isMappedOracleForTests()` 守卫；恢复 `updateAddressMapForAllAddresses` 与 bit/byte 委托（与上游逐字节对齐）；`mappedOracleForTests` 只保留强制 Java 读；重写 `MappedBlockExplicitFailureTest` ≥7 例 | C5 | 无 ABI、无 `.gbf` 布局变更；新建 mapped 块写入后可重开、可读写；缺源块读/写抛 -13/-23 且不计 served；A02 建块行写登记 §9.2.1 | 是（DA195，已裁） |
| **C9 双层门禁 + CI** | §4.5 门禁 | 扫描集合目录级（`mem/**/*.java` + 3 个 DB 桥类，另加 `db.Table` 仅供 R8/Scope-A）；角色 proxy/marshalling/value/evidence/l0-guard，未分类直接 FAIL；Scope-A 符号白名单恒 0；Scope-B 棘轮 `-Mode Ratchet -Baseline thin-shell-baseline.json`；`thin-shell-gate.yml` 串 fmt/test/header/Ratchet/R8 并设 required check；跨平台路径改正斜杠 | C7、C10 | Scope-A `unexempted_A=0`；Scope-B `new=0 stale=0 unexempted≤baseline`；合成用例（插语义 if → exit 1，删 → exit 0；新增未分类 .java → exit 1）；PR 上 required 实际运行 | 是（DA197，已裁） |
| **C10 测试旁路降为包内可见** | A18/D8 测试位 | 三个 oracle setter 去 `public` 改包内可见并注明 test-tree only；产品 `src/main` 调用点清零（跨包测试调用删除）；新增 `db/RebuildOracleVisibilityTest`、`mem/MemoryOracleVisibilityTest`；门禁新增 R8 | 无 | `getDeclaredMethod` 存在且非 public，`getMethod` 抛 `NoSuchMethodException`；R8 命中即 FAIL；残余风险（反射 `setAccessible(true)`）登记 | 是（DA194，已裁） |

### 3.1 收口实施批次核验（2026-12-17，master `bb2ed437`）

**静态核验（已做）**

| 单元 | 核验点 | 结果 | 证据（master 路径:行） |
|---|---|---|---|
| C7 产品默认原生 | 产品源码无 `getBytesJava` / `setBytesJava` / `tryNativeStructure` / `getBlockDBNative` / `putByteJava` / `putBytesJava` / `nativeMemEnabled` 采样 | **PASS（静态）** | `mem/MemoryMapDBBase.java:64`（仅保留常量名）、`:231`（显式 `false` 抛 `compatibility mode removed`）；`NativeMemoryView.java`/`MemoryBlockDBBase.java` 无上述符号 |
| C7 读路径不回退 | `findBytes` / `getShorts` / `getInts` / `getLongs` 仍由 `MemoryMapDBBase` 的 Java 体承载，`MemoryMapDBWire` 直接转交 `*Body` | **未关闭（本轮裁为 DA199 迁 Rust）** | `mem/MemoryMapDBBase.java:1731/1778/1864/2122/2189`；`mem/MemoryMapDBWire.java:83/167/195/239` |
| C8 mapped 建块 | `MemoryMapDBAdapterV3` 无 `isMappedOracleForTests()` 守卫 | **PASS（静态）** | `mem/MemoryMapDBAdapterV3.java`（0 命中）；`MemoryMapDBAdapterV3Base.java` 承接建块/地址图注册 |
| C9 门禁资产 | 脚本、基线、workflow、proxygen、生成物 3 文件均在库 | **PASS（资产存在）** | `tools/check-thin-shell.ps1`、`tools/thin-shell-baseline.json`（`entryCount=561`）、`.github/workflows/thin-shell-gate.yml`、`tools/proxygen/`、`proxy/generated/ls1-memory/.../` |
| C9 基线 stale | 561 条基线引用的 31 个文件全部存在（含父包 `NativeEventDispatcher.java`）；`entryCount=561==len(entries)` | **无 stale（静态）**；Ratchet 未执行 | `tools/thin-shell-baseline.json`（`generatedAt=2026-12-17`，`note` 记 M5 重生成） |
| C10 测试位 | `setMappedOracleForTests` / `setRebuildOracleForTests` 仅测试树调用；`setStructureOracleForTests` 已随 C7 删除；R8 规则在脚本内 | **PASS（静态）** | `MemoryOracleVisibilityTest.java`、`RebuildOracleVisibilityTest.java`；`tools/check-thin-shell.ps1` R8 |
| M5 CI required | workflow 有 `thin-shell-gate` 与 `mem-regression` 两个 job、生成物零容忍步骤、147 测试断言 | **代码/配置在库**；GitHub required 勾选**无法确认** | `.github/workflows/thin-shell-gate.yml:14/55/69/89/162`；`evidence/rust-core/m5/CONTRACT.md` §5/§7 |
| D2 1:1 ByteMapped split | `mem_struct.rs` 已放行 1:1 byte-mapped split 并调用共享 overlay 编码器 | **PASS（静态）** | `native/ghidra-native/src/db/mem_struct.rs:946-965`、`:163-185` |
| D3/A11 mapped 终态 | `gn_mem_mapped_*` 导出与 `mem_mapped.rs` 编解码在库；Java 侧绑定 | **PASS（静态）**；对拍读数见 DA188/DA189 | `native/.../mem_mapped.rs:370/544/611/650/709`；`db/NativeMemoryView.java:696-707` |
| D5 事件 11 | `GN_EV_MEM_BLOCK_ADDED=11` 仅有常量与测试数组，无生产者 | **未关闭（登记后续片，DA186 Q3=b）** | `native/.../events.rs:51`、`:575-600` |
| D8/A18 rebuild | 产品三处显式失败 | **PASS（已提交 `d80879682e`）** | `evidence/rust-core/ls1/d8/CONTRACT.md` |

**未执行（工具缺失，不写成 PASS）**：`check-thin-shell.ps1 -Mode ScopeA/Ratchet/Generated`、`proxygen --check`、`cargo test`、Gradle `:DB:test` / `:SoftwareModeling:test`、真库 `dbdump --verify`。本沙箱 `pwsh`/`java`/`gradle` 均不存在（`command -v` 为空）；`cargo` 存在但无 `dependencies/` 与 JDK 25 配套，本轮不跑。


理由：C1 已裁且实施在制（工作树未提交），只剩复核与取证，最便宜；C2 决定后续所有对拍的对象；C3 在处置后一次跑齐比边改边补便宜；C4 是小分叉、须在 C5 之前定形（两者都碰 mapped/overlay 编码）；C5 最贵，留到边界清楚之后；C6 的事件 11 生产者依赖 addBlock 路径，与 C5 同批更省。

## 4 出口判据

### 4.1 每单元（沿用 `t1-ls1-memory-spec.md` §4 八条）

1. 先红后绿（契约 §1.2）；2. 该单元映射的 O 判据全绿；3. 不改 `.gbf` 布局、ABI append-only；4. 至少一条不经 Java 的读取/执行用例（`dbdump --verify` + `verify-nojvm-read.ps1`）；5. 不以 Java 实现充当产品能力；6. 不翻开关默认；7. 证据落盘 `../evidence/rust-core/<unit>/CONTRACT.md`；8. 若选择「先留 Java、后补 Rust」必须在 §9.2 有登记与终态归属。

### 4.2 片级（本单新增，五条全满足才记 LS-1 收口）

1. **归属清楚**：§1.2 A 类每条通道要么已下沉/显式失败，要么经 Q1 登记为 T1 例外且有终态归属；薄壳门禁（§4.5）可机械复跑，豁免表落 `docs/programdb/tools/`。
2. **债务清零或改判**：D2–D8 逐条关闭，或经 owner 改判并登记（不得以「语料 mapped=0」「0 调用」自行豁免，契约 §10.6 不变量 5、停车 4）。
3. **可观察集全绿**：O1–O7，其中 **O7（分析产出）目前未覆盖**，须在 C6 补齐或经 Q3 登记为后续片依赖。
4. **文件字节级与无 JVM 真库证据**：两语料全库 `.gbf`/`.prp` 逐字节对拍 + 真库 `dbdump --verify`（不再只有 U0）。
5. **台账三处齐**：片设计 §11.10/§11.11、`ls1/CONTRACT.md` §4、STAGE-INDEX §4.1 + `decision-log`（发号由 owner 裁决后统一做）。

### 4.3 片收口 ≠ T1 发行

~~`ghidra.db.nativeMem.enabled` 默认仍 `false`（`MemoryMapDB.java:278`），翻默认另立单。~~ **2026-12-17 订正（C7/DA196）**：开关已按 owner 裁决退休，产品默认原生；`ghidra.db.nativeMem.enabled` 只保留常量名，显式 `false` 在 `MemoryMapDB` 构造期抛 `UnsupportedOperationException`（compatibility mode removed）。「翻默认」不再是待办，而是本单已落地的产品事实；片收口与 T1 发行的其余区别（证据面、O7）不变。

## 5 需 owner 先裁决（本文不代裁）

| # | 问题 | 阻塞单元 | 选项与代价 |
|---|---|---|---|
| **Q1**（**已裁并落地，DA186/DA194–DA197**：选 (a) 下沉内核 + (b) 显式失败组合，六行见 §1.2 改判表；C7 已把 switch-on Java 回退全部删除） | 产品壳内 Java 回退通道（§1.2 A 类六处）的终态归属 | C2（并影响 C3/C4/C6 的对拍对象） | **(a) 下沉内核**：语义彻底归 Rust，最符合 T1，但要把 `getBytesJava` 循环、结构操作 Java 算法、写分发全部补进内核（工作量最大，可能需扩 ABI）；**(b) 改显式失败**：不可服务即抛（与 U6 mapped 同款），最便宜、立即满足 §4.6 第 4 条，但产品会拒绝真实存在的负载（FileBytes 段写、mapped 读、`NOT_SERVED` 跨块读），须先量测这些路径在目标语料的触达频次；**(c) 登记 T1 例外**：按约束 5 在 §9.2 逐条登记终态归属与解除条件，收口可推进但 T1「语义一次性到位」被打了折扣，须明确例外清单与到期片 |
| **Q2** | D2 ByteMapped 1:1 split 的终态 | C4 | **(a) 补 overlay 链编码**使内核接受（与 C5 的 mapped 下沉共用编码面，宜同批）；**(b) 裁「产品拒绝」为终态**并同步改 oracle 判据与 `MemoryMapStructureNativeTest` 的 1:1 拒绝用例口径（便宜，但改变现网可观察行为，须确认无真实消费者） |
| **Q3** | O7 与事件 11/14 是否必须在 LS-1 内覆盖 | C6 | **(a) 本单覆盖**（addBlock 接内核 + 树投影 + 对象型还原 + 分析产出对拍）；**(b) 按 DA184 同型口径登记为后续片依赖、不阻断 LS-1 收口**（须指明依赖片与解除条件）。注：14（MOVED）现网实发 `JOINED`，属现网保真项，改判须单独定调 |

> **状态（2026-12-17）**：Q1–Q4 均已裁并由 C0/C4/C5/C7–C9 落地（`t1-target-spec.md` §9.2.2/§9.2.3）；本节的「裁决前」约束对后续单元不再生效，保留为过程记录。
>
> 三项裁决前 C0 不得落字为「已裁」，C2/C4/C6 不得开工；C1/C3/C5 的开工不受 Q1–Q3 阻塞（C1 依 DA176、C5 依 DA176 两步裁定），但 C3 的对拍须在 C2 定形后跑，否则结论含回退路径。

## 6 不动的东西

- 不改代码、不改任何开关默认、不改 `.gbf` 字节布局、不发号、不排期；本文只立范围与判据。
- 不提交、不回滚、不改写工作树在制的 D8 改动与未跟踪测试（`Table.java`、`DBHandle.java`、`ConsistencyCheck.java`、`RebuildExplicitFailureTest.java`）；C1 开工前先与在制作者对齐，避免双写同一处。
- 不推翻 DA176 对 A18（产品内显式失败）与 A11（T1 必迁、两步）的裁定；不把 A18 登记为「终态留 Java」（契约 §10.6 停车 4）。
- 不重做已判 `R` 的 A01/A04/A05/A07/A08/A10/A16，不重做已关账的 U0–U7 与地基 G1–G7。
- 不改 `U0`–`U7`、`M1`–`M3` 的完成状态与 `LS-n` 编号；不新增 WAL/第二写者。
- A17（增量镜像）仍按 DA176 拆条、不登记、不阻塞；A19（字段键表）仍归 `UC-C2`，不在本单。

## 7 复用的证据面与工具（不新造）

- 无 JVM：`dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`，oracle 由 `TableDigest.java` 产出；真库证据现只有 `../evidence/rust-core/u0/nojvm/`。
- 门禁：`docs/programdb/tools/check-header-exports.ps1`（现 298=298）、`check-l1-mem-mapped-zero.ps1`（现 PASS，`mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`）、`cargo fmt --check`、`cargo test --offline`。
- 测试期开开关：`docs/programdb/tools/native-mem.init.gradle`（**不改产品默认**）。
- 现成判据测试：`ByteMappedMemoryBlockTest`（`test.slow`，C5）、`MemBlockDBTest` 37、`MemoryBlockNativeReadTest` 13、`MemoryMapAddressIndexNativeTest` 3、`MemoryMapStructureNativeTest` 4、`FileBytesWritePathTest` 6、`MemoryBlockRecordDiffTest` 7、`MemoryEventDispatchNativeTest` 3、`NativeMemoryViewTest` 14、`MappedBlockExplicitFailureTest` 4、`NativeTableKeyWiringTest` 2。
- **需新增的唯一门禁**：薄壳静态扫描（§4.5 第 4 条：源码/字节码扫描 + 白名单豁免表），落 `docs/programdb/tools/`，与既有门禁脚本并列；C2 的判据依赖它。
- 判据口径：Gradle 退出码不作判据，一律取 `TEST-*.xml` 的 `tests/failures/errors/skipped` 四元组（`ls1/D1-shell-wiring/CONTRACT.md` 口径）。

## 8 本文自身的验收

- D2–D8 七条残余全部有单元归属（C1→D8、C2→A 类、C3→D4/D6、C4→D2、C5→D3、C6→D5/D7），无遗漏、无重复计入。
- 每个单元都能指到 O 判据、无 JVM 证据与 append-only 三条硬要求。
- Q1–Q3 明确标为 owner 项，本文不代裁、不预设结论；例外项要求终态归属（约束 5）。
- 片收口与发行门槛（翻默认）分账写明。
- 2026-12-17 收口裁定（§9）逐项给出结论、依据与残余风险；未执行项标「未执行」，无法确认项标「无法确认」。

---

## 收口裁定包（DA198–DA202，2026-12-17）

## 9 裁定

### 9.0 DA198：DA194 重号处置

**事实**：`DA194` 同时被两条路线占用——① LS-1 C10 实施（master `decision-log.md:178`、`decision-log-da153-slices.md:585`，权威索引已登记）；② T3 路线裁决（`design/t1-s1-generative-proxy-design.md` 多行、`design/t1-s1-proxy-predev-ruling.md:202`、`rust-core-boundary-contract.md` 的 T3 注记旧版、`tools/proxygen/verify/AbiVerifier.java:9/28`）。master 已删除两份 S-1 设计文档，T3 正文只剩 `AbiVerifier.java` 注释与契约旧注（若仍在分支）。

**裁定**：**保留 `DA194 = C10`**（已在权威索引与契约 §10.6 落地，改动成本最低且不与 master 冲突）；**T3 路线改号 `DA198`**。T3 文档与契约旧注中的 `DA194` 全部改为 `DA198`，并在改号处加「原 DA194 因与 C10 重号改号」注记；`AbiVerifier.java` 为工具源码，本轮只改 docs，**不改**，登记为注释口径残余（owner=C9/T3 工具维护，解除条件=下次 proxygen 变更时同步改注释）。

### 9.1 DA199：多字节读/搜索迁 Rust（Q1=a 的未覆盖部分）

**结论**：**迁 Rust**，不登记「终态留 Java」。`findBytes` / `match` / `getShorts` / `getInts` / `getLongs` 属于 T1 内存域语义，按契约 §10.6 A06「跨块读取循环」与 C2-debt A 桶处置进入内核；Java 只保留签名与编组。

**依据（master `bb2ed437` 实证）**：

| 项 | 证据 |
|---|---|
| 搜索仍在 Java | `mem/MemoryMapDBBase.java:1731-1775` `findBytesBody(Address,byte[],byte[],boolean,TaskMonitor)`（`getLoadedAndInitializedAddressSetBody`）；`:1778-1841` `findBytesBody(Address,Address,...)`（`getAllInitializedAddressSetBody` + `endAddr` 边界）；`:1864-1940` `match`（掩码比较 + 前向 `-j` 跳步） |
| 多字节读仍在 Java | `:2122/2127/2143` `getShortsBody`；`:2189` `getIntsBody`；`:2229`（`getLongBody` 之后）`getLongsBody`；端序来自 `defaultEndian`（`:138/189/206/794`），显式重载用 `BIG_ENDIAN`/`LITTLE_ENDIAN` |
| 生成壳只转交 | `mem/MemoryMapDB.java:104-110/226-271/322-333` → `MemoryMapDBWire.java:83-88/167-204/239-248` → `handle.base().*Body` |
| 债务计数 | `evidence/rust-core/c2/C2-debt/CONTRACT.md` §3.1：`findBytes` 12、`match` 9、`getShorts/getInts/getLongs` 4+4+4 = **33 条 A 桶** |

**可实施方案**

1. **复用 FFI（不新造读路径）**：搜索与多字节读的字节获取一律复用 `gn_mem_get_bytes_at`（`include/ghidra_native_db.h:2200`，一次跨块读、`GnCrossReadResult` 带回 `count/status/end_addr`），不复制 `plan_read`/`write_spans` 的 clamp 与 FileBytes 记账。
2. **新增 FFI（append-only，按 DA192 先例不 bump `GN_ABI_VERSION`）**：
   - `gn_mem_search_open(bm, start_space, start_offset, end_space, end_offset, bounded, pattern, mask, pattern_len, forward, out_cursor)`；
   - `gn_mem_search_step(cursor, max_addresses, out_addr, out_skipped, out_done)`：返回 HIT/MISS/PAUSED/错误；`out_skipped` 复刻 `match` 的 `-j` / `-bytes.length` 跳步数，供 Java `monitor.incrementProgress`；
   - `gn_mem_search_close(cursor)`；
   - `gn_mem_get_multibyte(bm, space, offset, width, count, big_endian, out_bytes, out_count)`：宽度 2/4/8，内核按端序逐元素组装并写入调用方缓冲；不保留指针。
   - **约束**：只追加声明/实现，不改既有结构体、不改既有导出签名；`check-header-exports.ps1` 的 298=298 按新增条数机械更新；`.gbf` 布局不变；无新错误码（复用 `GN_E_ILLEGAL_ARG=-4`、`GN_CROSS_READ_*`）。
3. **端序语义**：内核不持有语言状态；`big_endian` 由壳按重载传入（默认 `defaultEndian`，显式重载传 `isBigEndian`）。小端=低字节在前，大端=高字节在前；符号扩展由 Java 拆箱完成（`short`/`int` 符号扩展保持不变），内核只保证字节→整数的位型一致。部分元素（不足 `width`）按 `gn_mem_get_bytes_at` 的短读语义返回已读元素数，不补零、不跨 gap。
4. **搜索算法与游标**：内核按两套地址集合复刻两个重载——`bounded=0` 用 loaded+initialized 集，`bounded=1` 用 initialized 集并以 `end_addr` 截断；候选地址逐点 `get_bytes_at(pattern_len)`，短读/未初始化/overflow 按 Java `match` 的 0 处理（不跳错）；无掩码走 `Arrays.equals` 快速路径，有掩码走按位比较；前向无命中时按 `-j` 跳步（与 Java 结果一致，进度计数同型）。后向不跳步，命中即返回。游标是显式生命周期对象，绑定调用线程，不跨 downcall 保留 pin（与 `btree/cursor.rs:6-7` 同口径）。
5. **Java 壳如何委托**：`MemoryMapDBBase` 删除 `findBytesBody` / `match` / `getShortsBody` / `getIntsBody` / `getLongsBody`；`MemoryMapDBWire` 的同名方法改为一次 `NativeMemoryView` 调用（打开→步进→关闭），`monitor.isCancelled()` 与 `incrementProgress(skipped)` 只在步进边界；`TaskMonitor==null` 仍按 `TaskMonitor.DUMMY`。参数窗口（`dIndex/nElem` 越界）保留壳内同型检查（C7 已确立）。
6. **测试与兼容性**：
   - Rust：`native/ghidra-native/tests/mem_search_no_jvm.rs`（前向/后向、掩码/null 掩码、后缀跳步、`end_addr` 截断、跨块 pattern、gap/未初始化中止、多 space、overflow）与 `mem_multibyte_no_jvm.rs`（LE/BE × 2/4/8 × 块边界 × 短读 × 符号位）。
   - Java：`MemorySearchNativeTest`、`MemoryMultiByteReadNativeTest`，以测试树 `JavaMemoryWalk` 为 oracle 逐例对拍；沿用 `MemBlockDBTest`、`FileBytesWritePathTest` 回归。
   - 兼容性：返回值/异常类型（`MemoryAccessException`、`AddressOverflowException`）与现网一致；掩码 null、`bytes.length==0`、`monitor` 取消、`endAddr` 同 space 边界逐例对拍；不改 `.gbf`，开关关行为不适用（C7 后无 switch-off 产品路径）。
7. **硬阻断（必须显式列出，不得静默改口径）**：
   - **H1：§4.5 门禁「proxy 体不得有循环」与「搜索需在步进边界检查 `TaskMonitor` 取消」冲突**。证据：`t1-target-spec.md` §4.5 门禁 1/2；`tools/check-thin-shell.ps1` R2；`MemoryMapDBBase.findBytesBody` 现有 `while (it.hasNext() && !monitor.isCancelled())`。可选解：**(A) 在 C9 角色表新增 `cursor-driver` 角色**，只允许「`step` + `monitor` 的单层预算循环」，禁语义分支/`db.*`/常量；**(B) 单次阻塞 FFI**，牺牲搜索中途取消；**(C) FFM upcall 到 `TaskMonitor`**，属 §4.4 回调白名单第 ② 类但需线程模型扩展。**裁定取 (A)**；因 A 要改门禁脚本角色表，本轮（docs-only）不改脚本，登记为 **C9 门禁修订前置**，在 DA199 修复单元落地前完成，否则新代码会被 R2 判红。
   - **H2：`findBytes` 的进度计数是现网可观察量**。`match` 的 `-j` 跳步会改变 `monitor.incrementProgress` 的次数；内核必须返回同一 `skipped`，否则监控显示不同。已纳入方案（`out_skipped`），不是阻断。
8. **终态与解除条件**：终态=Rust；owner=LS-1 C2 A 桶 + native mem FFI；解除条件=上述导出落地、Java 体删除、对拍与门禁通过、`findBytes|match|getShortsBody|getIntsBody|getLongsBody` 在产品源码为 0。本轮**未实现**，不声称已修。

**残余风险**：搜索游标生命周期与取消粒度；`pattern_len` 上限（建议 4096，超限 `-4`）；大语料搜索性能未测；`defaultEndian` 由壳传布尔值，属簿记不属语义，但需在薄壳门禁中归 `value/bookkeeping` 角色；H1 未解决前新代码无法过 C9。

### 9.2 DA200：线程模型（T1 §9.2 第 7 项）

**结论（写死为 T1 最小模型）**：

1. **同步调用**：所有 `gn_*` 在**调用方 Java 线程**同步执行，downcall 返回即完成；**T1 不引入 Rust worker / 线程池 / 异步队列 / 后台任务**。
2. **无 JNI attach/detach**：本工程用 `java.lang.foreign`（FFM）downcall（`db/buffers/NativeBufferMgrBackend.java:26-35/183-197` 的 `Linker`/`SymbolLookup`/`MethodHandle`），不是 JNI；全仓无 `AttachCurrentThread`/`GetEnv`/`JavaVM`。`gn_last_error` 是 Rust `thread_local!`（`native/ghidra-native/src/lib.rs:75`），错误按调用线程隔离；**同一次调用的返回值与 `gn_last_error` 必须在同一线程读取**。
3. **FFM 线程约束**：downcall 钉住 carrier thread（JDK 25）；库调用不得依赖虚拟线程调度，不得在 `synchronized` 块外假设可重入。Ghidra 事务线程为平台线程。
4. **句柄/DBHandle 线程约束**：native handle 是 opaque `u64`，**非线程安全**（`NativeBufferMgrBackend.java:59`）。同一 `DBHandle`/`manager`/`view`/`block handle` 同一时刻只允许一个线程使用；跨线程共享必须由 Java 侧锁串行化（`db.DBHandle` 的 `synchronized` 事务模型，`db/DBHandle.java:480/507`）；L0 内部 per-handle `Arc<Mutex<_>>` 只保证**排队不损坏**，不提供跨线程语义（DA35）。
5. **锁序**：Java lock → native lock，单向；native 内**不得**回调 Java 去取 Java lock（T1 无 Rust→Java 回调）。禁止 ABBA。
6. **回调**：T1 关闭 Rust→Java 回调；事件由 Java `dispatchNativeEvents` 在调用方线程轮询，`TaskMonitor` 只在壳驱动的批/步边界检查。将来若启用 upcall，须另裁并登记 `t1-target-spec.md` §4.4 白名单。
7. **事务/游标**：`DBHandle` 单活事务、同线程重入计数；native 不跨 ABI 调用保留 pin（`btree/cursor.rs:6-7`）；搜索游标绑定线程、必须 `close`、不得跨线程传递；`close/free` 必须在同一线程或由 Java lock 串行化，不得在 cleaner/finalizer 线程调用 native。
8. **错误边界**：native panic 必须在 FFI 边界 catch 成错误码，不得 unwind 跨语言；每次调用入口清空 `thread_local` 错误。

**落字位置**：`t1-target-spec.md` §9.2 第 7 项改为「已裁（DA200）」并指向本节；契约 §10.6 不变量增补第 8 条。**残余风险**：虚拟线程若被用于 DB 事务会因 pinning 退化，需在调用点禁用；未来 T2 内嵌 JVM 时若引入 Rust 线程，必须另立线程模型（本条只覆盖 T1）。

### 9.3 DA201：`DBIndexedTableTest` 22/24 定性

**结论**：22/24 失败是**内核 field-key 不支持 Binary indexed key**，不是 D8/rebuild 引入；**登记修复单元 `DBK-1`，不声称已修**。

**定性证据**：
- 失败统一为 `gn_table_open failed: error -4: unsupported key type`；`-4 = GN_E_ILLEGAL_ARG`（`include/ghidra_native_db.h:78`）。
- 抛出点：`native/ghidra-native/src/db/btree/fieldkey.rs:93-121` `key_shape`。`IndexField` 键类型字节 = `(primaryKeyType << 4) | indexedType`（`db/IndexField.java:270-280`）。
- 测试用 `DBTestUtils.createLongKeyTable`（主键 `LongField`=3），索引列为 `Int=2/Short=1/Long=3/String=4/Binary=5/Fixed10=7`；`Field.canIndex` 排除 Boolean/Byte（`db/Field.java:559-567`）。
- `key_shape` 接受 `STRING(4)`（Var）与 `{0,1,2,3,6,7}`（Fixed），**不接受 `BINARY_OBJ_TYPE=5`**（`db/Field.java:93`；`fieldkey.rs:75-85` 注释明确 `BINARY_OBJ` 不支持）⇒ **具体键类型 = `0x35`（primary Long 3 | indexed Binary 5，十进制 53）**。
- 失败面：使用 `DBTestUtils.ALL_TYPES`（schema 10，第 6 索引列为 Binary）与 `SINGLE_BINARY`（schema 7）的 22 个用例，覆盖前/后/随机迭代、findRecords、update/delete iterator、`testConsistencyAndIndexRebuild`。24 例中通过的两例为 `testEmptyLongKeyIterator`（`ALL_TYPES` 但 0 行）与 `testRecordIteratorExtents`（`SINGLE_SHORT`）——由失败名单取补集确认（`post-d8-dbindexedtable-failing-cases.txt`）。**无法确认**：`testEmptyLongKeyIterator` 0 行为何未触 `key_shape`（推断为未发生索引写入，未单独取证）。
- 基线对照：D8 前后逐例失败集合完全一致（`evidence/rust-core/ls1/d8/logs/baseline-dbindexedtabletest-quadruple.txt`、`post-d8-dbindexedtable-failing-cases.txt`），D8 零新增失败。

**修复单元 `DBK-1`**：
| 项 | 内容 |
|---|---|
| owner | native B-tree field-key（`fieldkey.rs`/`fieldnode.rs`）+ LS-1 键覆盖 |
| 终态 | 支持 `BINARY_OBJ(5)` 作为 `IndexField` 的 indexed 组件：`key_shape` 返回 `Var{pk_len:Some(8)}`，Var-key family（node 3/4）按字节长度解码二进制键；比较按无符号字节序 |
| 解除条件 | `DBIndexedTableTest` 24/24 全绿（XML `tests=24 failures=0 errors=0`）；新增内核红→绿用例（binary indexed key 的插入/查找/删除/迭代）；`DBTestUtils` 其它组合无回归 |
| 范围/约束 | 纯内核行为，不改 `.gbf`、不 bump `GN_ABI_VERSION`、不改 Java 测试语义；若 Var-key 长度/比较需新导出则退回评审 |
| 是否阻断 LS-1 | **不阻断**（LS-1 内存三表为长键 `key_type=3`）；阻断「DB 全量绿」与 D8 之外的键覆盖证明 |

**残余风险**：`BinaryField` 的 null/空值/长度前缀语义需在单元内以 Java oracle 对拍确认；`key_shape` 放行后可能暴露 Var-key 二进制比较的边界（空 key、超长 key）；不能据「预计只是 key_shape」直接改，必须先红后绿。

### 9.4 DA202：C2 剩余 577 条与 owner 6 项处置

**读数口径**：master 上 C2h 落地后门禁读数 `total=797 exempted=220 unexempted=577 files=5`（DA193）。**无法确认**：C2h 后未重新分桶，577 的 A/B/C 构成未复核；604 时的 A280/B299/C25 只能作历史对照，不得直接换算成 577 的分桶。

**处置表**（owner 6 项来自 `evidence/rust-core/c2/C2-debt/CONTRACT.md` §7）：

| # | 项 | 原计数 | 裁定 | owner | 终态 | 解除条件 | 阻断 |
|---|---|---|---|---|---|---|---|
| 1 | `NativeMemoryView` 被门禁按代理规则过度计入 | 214 | **接受为债务，不逐符号豁免**；走工具规则修订（`role=marshalling-tool` 允许集：`GN_*` 错误码、`failLocally`/`lastError*`、wire 结构体偏移、纯编组循环；仍禁语义分支/`db.*`/表名/缓存） | C9 门禁规则评审 | 门禁口径修正，代码本身即为薄壳编组 | 规则修订签字 + 复扫 214→0，报告保留 `BY_FILE` 审计行 | 否（非产品语义） |
| 2 | 产品壳内 B 桶（同宿方法的类型引用/错误码/簿记） | 85（C2f 重生成后计数可能变化，**无法确认**） | **接受为债务，随宿主单元消减**；不单独剔除 | 各宿主单元 | Rust（宿主下沉后自然消失） | 宿主方法变薄后复扫该键归零 | 否 |
| 3 | 开关采样/测试注入字段与守卫 | 25（C7 后**无法确认**现值） | **接受为债务，但必须先重基线**：C7 已退休开关，`nativeMemEnabled/sampleNativeMemSwitch` 等应减少；`mappedOracleForTests` 属 C10 包内可见 hook | C9 + C10 | hook 包内可见（C10 已做）；开关元数据删除 | 按 C7 后代码重跑并重新分桶；C 桶=0 | **阻断 C9「零债务」声明**，不阻断语义收口 |
| 4 | `findBytes`/`match`/字节序多字节读的新导出 | 33（A 桶） | **批准 additive 新导出**，按 DA199 迁 Rust | LS-1 C2 A 桶 + native FFI | Rust | DA199 的导出落地 + 对拍 + 产品 Java 体=0 | **是（原唯一 ABI 授权阻断，已由 DA199 解除）** |
| 5 | `MemoryMapDBAdapterV3` schema 常量 21 + 字段 7 | 28 | **接受为债务，归 C11/A02**：schema 常量作为单一来源暂留 Java 并登记，随建块行写下沉删除 | C11/A02 | 内核 `gn_mem_struct_add_block` 单一来源 | C11 落地 + 常量删除 + 逐字节对拍 | 否（已登记 §9.2.1 A02） |
| 6 | 新单元完成后豁免表 stale 清理签字 | 流程项 | **接受为流程债务**：每单元完成即清理 stale 符号，owner 签字 | owner | 豁免表与代码同步 | 每次单元收口时签字；`staleEntries=0` | 否 |

**真正的收口阻断项**：
1. **#4 的 ABI 授权**——已由 DA199 解除（批准 additive 新导出）；在 DA199 落地前，`findBytes/match/多字节读`仍是终态 Java，违反约束 5。
2. **#1/#3 的门禁口径未校准**——不阻断语义归属，但阻断「C9 读数=0 / 零债务」的可信度；在重基线前，577 只能作为**登记债务**，不能写成「已清零」。
3. **A 桶剩余语义的登记完整性**——除 DA199 的 33 条外，`setBytes` 余项、`prepareNativeWrite`、`refreshFileBytesAfterNativeWrite`、`checkRange`、结构建块/合并、AdapterV3 行编组等必须落到 **C2i–C2m**（顺序见 C2-debt §6）：C2i 结构/建块、C2j 查询与字节序（DA199 接管）、C2k 读路由收敛、C2l 写侧余项、C2m 开关/测试注入终态。每项须有 owner/终态/解除条件；**没有登记项才是收口阻断**。
4. **事件 11/14/O7、C11、A3（投影 key）**：已按 DA186 Q3=b / §9.2.1 / DA192 登记为后续片，不阻断 LS-1。

**结论**：577 可作为**登记债务**接受，前提是上表 1–6 与 C2i–C2m 全部有 owner/终态/解除条件；不得以「已分桶」代替「已登记」，也不得把 577 写成 0。

### 9.5 残余登记汇总（本裁定新增/更新）

| 项 | 类型 | owner | 终态 | 解除条件 | 阻断 LS-1 |
|---|---|---|---|---|---|
| 多字节读/搜索（33 条） | 修复单元 `MEM-SEARCH-1`（DA199） | LS-1 C2 A 桶 + native FFI | Rust | 新导出落地 + 对拍 + Java 体=0 + H1 解决 | 否（登记） |
| `DBIndexedTableTest` 22/24 | 修复单元 `DBK-1`（DA201） | native field-key | Rust 支持 Binary indexed | 24/24 绿 + 红绿用例 | 否 |
| C2 577 | 登记债务（DA202） | 见 §9.4 表 | 见 §9.4 表 | 见 §9.4 表 | 否（登记） |
| 事件 11/14 | 后续片（DA186 Q3=b） | addBlock 内核路径/事件模型片 | Rust | 事件 11 生产者 + 14 定调 | 否 |
| O7 | 后续片（DA186 Q3=b） | 分析调度/内置分析器片 | Rust | O7 判据取证 | 否 |
| A02 建块行写 | 后续片 C11（§9.2.1） | C11 | `gn_mem_struct_add_block` | 导出落地 + 逐字节对拍 | 否 |
| A3 投影 key | 后续片（DA192） | 地址图 key 单元 | Rust | key 创建/持久化下沉 | 否 |
| `AbiVerifier.java` DA194 注释 | 文档/注释残余（DA198） | C9/T3 工具维护 | 注释改 DA198 | 下次 proxygen 变更同步 | 否 |
| `DBIndexedTableTest` 两例通过原因 | 未确认项 | DBK-1 | — | 逐例 XML 核对 | 否 |

## 10 LS-1 收口判定（2026-12-17）

| 维度 | 判定 | 说明 |
|---|---|---|
| **片级收口（C0–C10 + M5）** | **可收口** | C7–C10 代码已落地，D2/C4 与 A11/C5 的 mapped 导出/编码已在库，D1/D8 已闭环，C9 资产与基线在库且静态无 stale；M5 本地项有证据。**条件**：§9 裁定落字、C2 577 与下列修复单元登记、M5 的 GitHub required 勾选完成（当前**无法确认**）。 |
| **已关闭** | C10、C8、C7、C9（资产/静态）、M5（本地可跑部分）、D1、D8、D2/C4、D3/C5（mapped 导出/绑定在库）、D6、D7 | 证据见 §3.1 与 DA194–DA197、DA188/DA189、DA190。 |
| **本轮代码必须完成（宣称收口前）** | 无新增产品代码 | 本轮只改 docs；C7–C10 已由 master 代码完成。若把「T1 内存域语义一次性到位」作为收口定义，则 **DA199（多字节/搜索）、DBK-1、C2i–C2m 必须先完成**，LS-1 不能收口。 |
| **登记后续片** | DA199、DBK-1、C2i–C2m、C11、事件 11/14、O7、A3、B-tree 其它边界、`AbiVerifier` 注释 | 均有 owner/终态/解除条件；不阻断片级收口。 |
| **仍未确认** | M5 CI required 是否已在 GitHub 勾选；C7 后 C2 577 的 A/B/C 重分桶；`DBIndexedTableTest` 两例通过原因；`pwsh`/JDK25/Gradle 门禁复跑 | 本沙箱无对应工具/远端权限；不得写成 PASS。 |

**一句话判定**：**LS-1 可以作为「片收口」关闭**——语义归属（六处回退已删/显式失败）、门禁与证据、债务登记三本账齐全；但**不得宣称「T1 内存域语义已全部在 Rust」**：多字节读/搜索（33 条）、Binary indexed key、C2 剩余 A 桶与 C11/A02 仍是登记中的 Rust 待办。若 owner 要求「语义一次性到位」，则 LS-1 保持开放，直到 DA199、DBK-1、C2i–C2m 完成。