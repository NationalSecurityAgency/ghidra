# C2 薄壳门禁未豁免 604 处债务盘点（C2-debt）

- 日期：2026-12-16
- 性质：只做盘点与方案；**未改产品代码、未改 `docs/programdb/tools/`、未改豁免表、未新增豁免行**。豁免表为 owner 签字口径，本报告不代替签字。
- 仓库：`D:\prog\github\ghidra`（Windows / PowerShell）
- 输入依据：`c2/C2g/thin-shell-after.log`、`c2/C2f/CONTRACT.md` §3、`docs/programdb/tools/check-thin-shell.ps1`、`docs/programdb/tools/thin-shell-exemptions.md`、`ls1/CONTRACT.md` §4.2、`design/t1-ls1-c2-fallback-disposition-design.md`、`decision-log-da153-slices.md` DA186/DA187/DA188。

## 1. 全量读数（复跑）

脚本报告只截前 250 条（`-First 250`）。按 C2f 做法在 `%TEMP%` 下复制脚本、**只把截断改大**（`-First 10000`），未改仓库内脚本：

```powershell
# 1) 复制脚本到 %TEMP%，仅把 "Select-Object -First 250" 改成 "-First 10000"
Copy-Item docs\programdb\tools\check-thin-shell.ps1 "$env:TEMP\c2debt-check-thin-shell-allhits.ps1"
(Get-Content "$env:TEMP\c2debt-check-thin-shell-allhits.ps1" -Raw).Replace('Select-Object -First 250','Select-Object -First 10000') |
  Set-Content "$env:TEMP\c2debt-check-thin-shell-allhits.ps1" -NoNewline -Encoding UTF8

# 2) 复跑（报告落盘到证据目录，仓库脚本未动）
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\c2debt-check-thin-shell-allhits.ps1" `
  -Root 'D:\prog\github\ghidra' `
  -Exemptions 'docs\programdb\tools\thin-shell-exemptions.md' `
  -ReportPath 'docs\programdb\evidence\rust-core\c2\C2-debt\thin-shell-allhits.log'
# 退出码 1 = 仍有未豁免命中（预期，登记债务）
```

读数与 C2g 一致（`SUMMARY total=824 exempted=220 unexempted=604 files=5 registerEntries=10 staleEntries=0`，`RESULT FAIL`，exit 1）：

| 维度 | 读数 |
|---|---|
| BY_RULE | R1=296 R2=91 R3=117 R4=44 R5=48 R7=228 |
| BY_FILE | JavaMemBlockStructureOracle.java=33 `MemoryBlockDB.java=220` `MemoryMapDB.java=311` `MemoryMapDBAdapterV3.java=46` `NativeMemoryView.java=214` |
| 全量明细 | 本目录 `thin-shell-allhits.log`（604 条未豁免命中 + 登记行命中 + 汇总，共 646 行） |

说明：第 5 个文件 `JavaMemBlockStructureOracle.java` 的 33 条全部已被 C2-10 登记豁免（开关关 Java oracle，DA188），不属于本报告的 604 条。604 条分布在 4 个文件：MemoryBlockDB / MemoryMapDB / MemoryMapDBAdapterV3 / NativeMemoryView。

## 2. 分桶口径

按**行级**判定（每条命中按其 `owner` 与 `evidence` 唯一归桶），规则可机械复算：读 `thin-shell-allhits.log` 中 `^\s+\[R\d\] ` 明细行，按 `\[(R\d)\] (\S+)\.java:(\d+) owner=(\S+) role=(\S+) :: (.*)` 解析，然后用下面的判定（顺序即优先级）：

1. 文件 `NativeMemoryView.java` → **B**（role=marshalling-tool，见 §4）。
2. 文件 `MemoryMapDBAdapterV3.java` → **A**（schema 适配器，真实剩余）。
3. `evidence` 含 `nativeMemEnabled|nativeMemSwitchText|nativeMemSwitchOn|sampleNativeMemSwitch|isNativeMemSwitchOn|mappedOracleForTests|isMappedOracleForTests|structureOracle`，或 owner ∈ `{isNativeWritePath, dispatchNativeEvents}` → **C**。
4. 规则 R3 且 `evidence` 为 `R3 import db.` / `R3 unqualified ` → **B**（导入/类型引用）。
5. `evidence` 含 `NativeMemoryView|GN_MEM_|GN_CROSS_|gn_mem|nativeFaultCode|nativeUnusable|nativeCrossWriteUnusable|nativeCrossReadUnusable|nativeViewResolved|nativeImage|getNativeView|getNativeBufferMgrHandle`，或 owner ∈ `{getNativeFaultCode, nativeOutcome, mappedFailure, latchNativeUnusable, getNativeView}` → **B**。
6. 其余 → **A**。

分桶结果（合计 604）：

| 桶 | 含义 | 计数 | 占比 | 文件构成 |
|---|---|---|---|---|
| **A** | 真实剩余 Java 语义/回退，需后续单元下沉内核 | **280** | **46.4%** | MemoryMapDB 146 + MemoryBlockDB 88 + MemoryMapDBAdapterV3 46 |
| **B** | 门禁过度计入的壳侧编组/簿记（wire/错误码/类型引用/句柄代次） | **299** | **49.5%** | NativeMemoryView 214 + MemoryBlockDB 65 + MemoryMapDB 20 |
| **C** | 开关采样/测试注入字段与守卫 | **25** | **4.1%** | MemoryMapDB 19 + MemoryBlockDB 6 |
| 合计 | | **604** | 100% | |

C 桶 25 条组成：MemoryMapDB `setBytes` 3、`dispatchNativeEvents` 3、`isNativeMemEnabled` 2、`MemoryMapDB`（构造器）2、`requireStructureOracle` 2、`sampleNativeMemSwitch` 1、`isNativeMemSwitchOn` 1、`field:nativeMemSwitchText` 1、`field:nativeMemSwitchOn` 1、`field:mappedOracleForTests` 1、`field:structureOracle` 1、`field:nativeMemEnabled` 1（合计 19）；MemoryBlockDB `isNativeReadAvailable` 3、`isNativeWritePath` 2、`rejectMappedSideState` 1（合计 6）。

B 桶 85 条（产品壳部分）：MemoryBlockDB 65 = `storeSingleBlockNative` 16、`readNative` 9、`pushNativeFileBytesChains` 8、`pushNativeMappedSubs` 6、`rejectMappedSideState` 4、`latchNativeUnusable` 4、`getNativeView` 3、`pushNativeProjectionKeys` 3、`nativeOutcome` 2、`getNativeFaultCode` 2、`mappedFailure` 1、`getBuffer` 1、`<class>` 1、`MemoryBlockDB`（构造器）1、`refresh` 1、`getStructureRecord` 1、`field:record` 1、`isNativeReadAvailable` 1；MemoryMapDB 20 = `setBytes` 8、`MemoryMapDB`（构造器）4、`decodeNativeEventAddress` 3、`latchNativeCrossWriteUnusable` 1、`field:nativeCrossWriteUnusable` 1、`field:dbHandle` 1、`<class>` 1、`prepareNativeWrite` 1。

## 3. A 桶（280）：真实剩余 Java 语义/回退，逐方法

### 3.1 MemoryMapDB.java（146）

| 方法/owner | 命中 | 性质（为何不是 §4.5 薄壳） | 建议处置 |
|---|---|---|---|
| `findBytes` | 12 | Java 字节搜索算法（循环 + 逐字节比较） | 下沉内核（`gn_mem_find_bytes` 类新导出，需 bump → owner） |
| `match` | 9 | 搜索模式匹配/掩码比较 | 同上 |
| `setBytes` | 15 | 跨块写路由里的开关分支（3 条归 C）、参数校验、Java 兜底调用 | 剩余语义下沉（C2e 已走内核，余错误码/守卫归口） |
| `refreshFileBytesAfterNativeWrite` | 8 | 内核写后要求 Java 侧刷新 FileBytes 镜像（镜像簿记） | 下沉内核（写后镜像失效/刷新由内核内聚） |
| `prepareNativeWrite` | 5 | 写前镜像准备（逐子块收集） | 下沉内核 |
| `checkRange` | 5 | 地址/边界语义校验 | 下沉内核（或降为允许的边界检查，需规则评审） |
| `decodeNativeEventAddress` | 4 | 事件地址解码（A1 事件 API 编组） | 下沉内核/归 NativeMemoryView 编组（二者选一需口径） |
| `getShorts` / `getInts` / `getLongs` | 4+4+4 | 按 `defaultEndian` 组装多字节（字节序语义） | 下沉内核（字节序语义应在内核解码层） |
| `createInitializedBlock` | 4 | 建块 + 表/索引写入编排 | 下沉内核（V3 创建行语义） |
| `join` | 3 | 合并块 + 重算索引/表 | 下沉内核 |
| `checkMemoryWrite` / `checkMemoryWriteMappedBlock` | 3+2 | 写前权限/映射校验 | 下沉内核 |
| `createInitializedBlock` 之外的 `getBlocks` / `fixupOverlaySpaceName` / `checkFileBytesRange` / `createByteMappedBlock` / `getBlockById` / `equals` / `getLayeredFileBytes` / `removeBlock` / `getMappedRange` / `toString` / `setBytesJava` / `createBlock` / `checkRangeForInstructions` / `inUse` / `getBlock` / `moveBlock` / `fileBytesModified` / `checkMemoryWriteNonMappedBlock` 等 | 各 1–2 | 建/删/移块、索引维护、overlay 命名、映射块创建、Java 回退 oracle | 逐项按“V3 行/索引语义下沉内核”立项 |
| `setBytesJava` | 2 | DA186 Q1=a 的 Java 回退 oracle（现由开关关使用） | 保留为 oracle 或迁测试树（需单元决策） |

### 3.2 MemoryBlockDB.java（88）

| 方法/owner | 命中 | 性质 | 建议处置 |
|---|---|---|---|
| `storeSingleBlockNative` | 22 | 单块写薄壳：代次/镜像/`putInto`/错误码→异常 | 语义下沉内核；剩余守卫与错误映射需 §4.5 规则评审（见 §4.2） |
| `pushNativeFileBytesChains` | 16 | 由 Java 侧 FileBytes 对象收集分层链，构造 `FileBytesChain[]` | 下沉内核：内核按 `chain_id` 自解层链，Java 不再集链 |
| `readNative` | 13 | 跨读薄壳：镜像/代次/`getInto`/错误码 | 下沉内核 |
| `pushNativeMappedSubs` | 11 | 由 Java 侧 mapped 子块构造 `MappedSub[]`（kind/offset/scheme） | 下沉内核：内核按映射表自解 |
| `isNativeReadAvailable` | 9 | 读路由判定（开关/latch/首子块类型/view） | 下沉内核（路由应由内核 status 表达；D-3） |
| `canRouteToNative` | 8 | 逐区间裁剪/FileBytes 段可路由判定（`getNativeSegments==null` 拒路由） | 下沉内核（D-4 前该判定即 D-4 风险点） |
| `getBytes` | 6 | 跨块读薄壳的循环/clamp/镜像 | 归 C2c 余项，下沉内核 |
| `pushNativeProjectionKeys` | 5 | 由地址集合算 span key 投影 | 下沉内核（key 应由内核行/索引派生） |
| `rejectMappedSideState` | 5 | mapped 侧非法状态拒绝（含开关/代次） | 错误码映射收口；非独立债务 |
| `latchNativeUnusable` | 4 | 失败后就地 latch + 计数 | 簿记归口（D-4 第4项句柄映射相邻） |
| `getByte` / `getBuffer` / `indexOfSubBlockAt` / `getNativeView` / `<class>` / `refresh` / `isNativeWritePath` / `getBlockOffset` / `touchesUninitialized` / `getNativeFaultCode` / `field:record` / `uses` / `nativeOutcome` | 各 1–3 | 读/写/簿记/模型字段访问 | 随宿主单元消减 |
| 字段与 `set*`（`startAddress`/`length`/`subBlocks`/`adapter`/`mappedBlocks`/`lastSubBlock` 等） | 各 1 | 模型状态字段 | 随宿主单元或 §4.5 规则评审 |

### 3.3 MemoryMapDBAdapterV3.java（46）

| 类别 | 命中 | 性质 | 建议处置 |
|---|---|---|---|
| R4 表名/列名常量 | 21 | `TABLE_NAME`、`V3_*_COL`、`SUB_*_COL` 等 schema 字面量 | **owner 裁决**：schema 常量单一来源归属（Java 登记白名单 vs 工具规则）或随行编组下沉内核一起删 |
| R5 字段 | 7 | `handle`/`*Table`/`memMap`/`addrMap`/`memoryBlocks`/`maxSubBlockSize` | 适配器状态；随 V3 行编组下沉消减 |
| R1 分支 | 11 | create/schema 刷新/建块/建映射块/`nativeRowCodec` 开关/probe | 行编组下沉内核；开关分支归 C2h |
| R2 循环 | 6 | `refreshMemory`、`createInitializedBlock`、`createBlock`、`getSubBlockMap` | 下沉内核 |
| R3 类型引用 | 1 | `import db.*` | 规则评审 |

## 4. B 桶（299）：门禁过度计入的壳侧编组/簿记

### 4.1 NativeMemoryView.java 214 条（role=marshalling-tool）

**为什么按 §4.5 口径仍被计**：门禁对扫描集内所有文件套“代理方法体”规则（R1 任何 if/switch/flambda、R2 非纯编组循环、R3 `db.*`/非限定类型、R4 表名/列名类常量、R5 跨方法可变字段、R7 回退 token），**没有为 role=marshalling-tool 设独立规则集**。§4.5 原文明确允许代理体含“参数编组、null/边界检查、一次 FFI 调用、错误码→异常映射、句柄/代次簿记”，而 `NativeMemoryView` 正是这些编组的宿主：`failLocally(GN_MEM_*)`/`return GN_MEM_*`/`case GN_MEM_*` 131 条（R7）、wire 常量/结构体偏移/错误码常量 23 条（R4，如 `SPAN_KEY_BYTES`、`BLOCK_ROW_V3_*_OFFSET`、`GN_MEM_BAD_SUB_KEY`、`GN_EVENT_NO_KEY`）、边界/空值/错误码 switch 39 条（R1）、编组循环 17 条（R2，如 `putImage`/`setFileBytesChains`/`setMappedSubs`/`encodeBlockRowV3`）、字段 4 条（R5：`instance`、`loadAttempted`、`lastErrorCode`、`lastErrorText`）。R3=0。

**建议处置**：**工具规则评审**（首选）——为 `role=marshalling-tool` 增设 §4.5 编组允许集（只放行 `GN_*` 错误码常量比较/返回、`failLocally`/`lastError*` 错误映射、wire 结构体偏移常量、纯编组循环；**仍禁止**语义分支、`db.*` 引用、表名常量、缓存/策略状态），并在报告中保留 `BY_FILE NativeMemoryView` 以便审计；**不推荐整文件/类级静默豁免**，也**不建议符号登记**（214 条逐符号登记不可维护，且会掩盖新语义）。若 owner 倾向符号登记，则须按 C2-06..C2-09 方式登记类角色 + 规则开关，并在门禁规则里写死“编组允许集”边界。两种方式都需要 owner 对**工具规则修订**签字（工具规则不是豁免表可替代的）。

### 4.2 产品壳内 85 条（MemoryBlockDB 65 + MemoryMapDB 20）

**为什么被计**：这些都是 §4.5 允许的编组/错误码/簿记构造，被门禁的通用模式计入——R3（`import db.DBBuffer/DBRecord/NativeMemoryView`、字段/构造器签名里的 `DBRecord`/`DBHandle`/`DBBuffer` 类型引用）、R7（`GN_MEM_*`/`nativeFaultCode`/`nativeUnusable`/`nativeCrossWriteUnusable`/`nativeImage*`/`nativeViewResolved`/`getNativeView`/`getNativeBufferMgrHandle` 等回退 token 出现在判断与错误文案中）、R1（各类 null/边界分支）。它们与 A 桶**同居一个宿方法**（如 `readNative` 的 9 条 B 行、`storeSingleBlockNative` 的 16 条 B 行），宿主方法体本身仍含真实语义（A 行还在），所以**不能单独删除这些行**，也不会因“从读数中移除”而降低真实债务。

**建议处置**：**维持登记、随宿主单元一起消减**（不单独剔除、不单独登记白名单）；只对“宿主方法已变薄后残留的纯错误文案/类型引用”考虑规则修订（R3 对非编组文件的 import 允许、R7 错误码常量白名单），规则修订须评审且不得静默豁免。若 owner 要求读数只反映“必须下沉的语义”，则需明确规则修订的边界（见 §7 裁决项 2）。

## 5. C 桶（25）：开关采样/测试注入

**为什么当前保持不豁免**：DA187 D-4 四项白名单（lastBlock 身份缓存、镜像预挂载、代际记账、句柄映射）明确**不含**开关元数据；开关默认值 `ghidra.db.nativeMem.enabled="false"` 是配置默认值、属“六处”口径中的第六行，C2f 复核明确不列豁免表、不静默放行；开关采样/测试注入（`nativeMemSwitchOn`/`switchText`/`sampleNativeMemSwitch`/`structureOracle`/`mappedOracleForTests` 及 `isNativeMemSwitchOn`、`isNativeReadAvailable`/`isNativeWritePath`/`requireStructureOracle`/`dispatchNativeEvents` 中的开关守卫）是测试可注入性与开关语义的载体，直接放行等于把“开关存在”合法化，会掩盖 A 桶里依赖开关分支的 Java 回退。

**建议处置**：**维持登记（不豁免）**；需要 owner 裁决的是：① 是否允许把“开关元数据 + 测试注入字段”作为一类**独立登记**（类似 C2-06..C2-09 的符号登记，注明理由=测试注入/开关语义），还是继续留在未豁免基线；② 开关本身在 C2 收口后的终态（保留为测试注入点 vs 最终随 DA186 Q1=a 消除）。裁决前不动这些字段与守卫。

## 6. 不需要 owner 就能开工的第一刀

> 前提：按 DA186 Q1=a，剩余 Java 语义下沉内核的方向已授权；**不新增导出、不 bump ABI、不改开关关路径（逐字节不变）、不碰豁免表**。

**C2h 第一刀：镜像编组下沉内核（switch-on 路径）**

| 项 | 内容 |
|---|---|
| 文件 | `MemoryBlockDB.java`（宿主方法 `pushNativeImage` 不动，仅删被调用的编组） |
| 方法 | `pushNativeFileBytesChains`（16）、`pushNativeMappedSubs`（11）、`pushNativeProjectionKeys`（5） |
| 预期消减 | **32 条**（A 15 / B 17）；604 → 572 |
| 做法 | 内核在镜像提交（`putImage`/`setFileBytesChains`/`setMappedSubs`/`setSpanKeys` 所在层）按已有 V3 行与 `chain_id` 自解层链、映射规格与投影 key；Java 侧不再持有 FileBytes 分层/映射子块/地址集合知识，只保留 D-4 第 2 项已登记的镜像预挂载外壳 |
| 依赖 | 内核对 `chain_id` 的分层链解析、mapped 子块规格、投影 span key 的生成需在内核内实现（内部代码，**无新导出、无 ABI bump**）；不涉及 switch-off 路径（这些方法仅开关开镜像路径可达）；`canRouteToNative`/`isNativeReadAvailable` 暂留 |
| 测试面 | `FileBytesWritePathTest`、`MemoryBlockNativeReadTest`、`MemoryMapStructureNativeTest`、`NativeMemoryViewTest`、`MemoryEventDispatchNativeTest`、`MappedBlockExplicitFailureTest`、`MemBlockDBTest`；C3 两语料掩码对拍（npp/cmd）+ 开关关逐字节回归 |
| 是否需 owner | **否**（方向已授权、无 ABI 变更、无豁免变更）；若内核自解会改变 ABI/行为，则退回设计评审 |

**可选更小的“止血”刀**（若不接受内核改动先行）：`MemoryBlockDB.touchesUninitialized`（2）+ `storeSingleBlockNative`/`readNative` 里 mapped/uninitialized 错误分类改为直接以内核返回码判断（约 6–10 条），无 ABI 变更、无新导出；但它只是把错误分类收敛，不消除语义债务，故列为 C2h 的可选前半步。

后续顺序建议（均属 A 桶）：C2i 结构/建块语义（`createInitializedBlock`/`join`/`moveBlock`/`removeBlock`/V3 适配器 R4/R5，需 owner 先定 schema 常量归属）→ C2j 查询与字节序（`findBytes`/`match`/`getShorts`…，需新导出 + bump，需 owner 按 D-1 先例批复）→ C2k 读路由收敛（`isNativeReadAvailable`/`canRouteToNative`/`readNative` 余项，D-3/D-4 后续）→ C2l 写侧余项（`setBytes` 开关分支 + `prepareNativeWrite`/`refreshFileBytesAfterNativeWrite`，与 C2e 衔接）→ C2m 开关/测试注入终态（依赖 §7 裁决 3）。每一步都应在完成后同步清理豁免表 stale 符号（**由 owner 签字变更**）。

## 7. 需 owner 裁决项

1. **NativeMemoryView 214 条的口径**：工具规则修订（增设 marshalling-tool 允许集）vs 符号/类角色登记。推荐工具规则修订；需评审规则边界（防止放行语义分支/db.*/表名常量）。无论哪种都不能静默豁免。
2. **产品壳 85 条 B 行的读数口径**：确认“不单独剔除、随宿主单元消减”；若要单独放行 R3 类型引用/R7 错误码常量，需批准规则修订及其边界。
3. **开关与测试注入（C 桶 25 条）终态**：是否登记为独立白名单类别（符号登记），或维持未豁免基线直至开关本身随 Q1=a 消除；并明确 `ghidra.db.nativeMem.enabled` 默认值与 `mappedOracleForTests`/`structureOracle` 的保留期限。
4. **新导出与 ABI**：`findBytes`/`match`/字节序 `getShorts/getInts/getLongs` 等下沉需要新导出，是否按 DA187 D-1 先例（append-only + bump）批复；或要求先复用现有导出（此时这些方法无法消减）。
5. **MemoryMapDBAdapterV3 的 R4 schema 常量（21）+ R5 字段（7）**：是否允许 schema 常量作为“单一来源”保留在 Java 并登记（参考 D-4 第 4 项思路），或随行编组迁移内核一并删除。
6. **豁免表衔接**：新单元完成后删除已迁走符号的登记行（C2-01..C2-10 内的 stale 符号），由 owner 签字；本轮未改。

## 8. 结论

- 604 = A 280（46.4%，真实剩余，需下沉内核）/ B 299（49.5%，门禁过度计入：NativeMemoryView 编组 214 + 壳内允许构造 85）/ C 25（4.1%，开关采样与测试注入，维持不豁免）。
- 可立即开工且无需 owner 的第一刀：**C2h 镜像编组下沉内核**（MemoryBlockDB `pushNativeFileBytesChains` 16 + `pushNativeMappedSubs` 11 + `pushNativeProjectionKeys` 5，预期消减 32 条，604 → 572；无新导出/无 bump/不动开关关路径）。
- 需 owner 签字的 6 项如 §7；在签字前，脚本规则、豁免表与本报告口径均保持现状，`RESULT FAIL` 的 604 为登记债务。
