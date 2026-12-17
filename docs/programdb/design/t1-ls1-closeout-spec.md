# T1 LS-1 收口单（草案，待 owner 裁决）

日期：2026-12-16（Asia/Tokyo）
状态：**草案**——本文只定 LS-1 的收口范围、单元划分、出口判据与需 owner 裁决项；**不改代码、不改任何开关默认、不改 `.gbf` 布局、不发号、不排期**。采纳与发号由 owner 裁决后统一做（届时回填 `../STAGE-INDEX.md` §4.1、契约 §10.6 与 `../decision-log.md`）。
依据：DA171/DA172（`t1-target-spec.md` §1.1、§4.5、§4.6、§9.1）、DA176/DA177/DA178（`t1-ls1-memory-spec.md`、`../evidence/rust-core/ls1/CONTRACT.md`）、DA185（D1 闭环回填 + D8 登记）、DA182（`GN_ABI_VERSION` 现值 `0x0001_0003`）。
事实核实基准：HEAD `feae61c345`，2026-12-16；复核日志 `../evidence/rust-core/ls1/recheck-20261216/`（lib 634 / 全量 843 passed、`fmt` 0、header 298=298、mapped 闸门 PASS）。
**工作树另有在制改动（本文不接管、不提交、不改）**：D8/A18 的实施正在工作树中进行且未提交——`Ghidra/Framework/DB/src/main/java/db/Table.java`（`rebuildOracleForTests` 测试位 + `rejectRebuildInProduct()` + `rebuild` 首行拒绝）、`db/DBHandle.java`（`UnsupportedOperationException` 原样上抛、不回退）、`Ghidra/Features/Base/developer_scripts/ConsistencyCheck.java`，以及未跟踪的 `Ghidra/Framework/DB/src/test/java/db/RebuildExplicitFailureTest.java`（6 测，含 oracle 开关复位）。故 §1.2 B 类与 C1 的「未落地」一律指 **HEAD 口径**；C1 的任务是**接管并复核这批在制工作**，不是从零重做（见 §3 C1 行与 §5 注）。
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

**建议顺序（依赖序，不排期）**：C0 → C1 → C2 → C3 → C4 → C5 → C6；**收口实施序（2026-12-17）**：C10 → C8 → C7 → C9。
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
- 不含任何代码改动、开关默认改动、格式改动、发号或排期。