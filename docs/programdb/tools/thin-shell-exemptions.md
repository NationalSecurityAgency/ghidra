# C2 薄壳静态扫描豁免表（LS-1 收口）

本表是 `docs/programdb/tools/check-thin-shell.ps1` 的唯一豁免输入。只有本轮 C2 处置明确登记的既有回退通道可列入；任何其他命中默认 FAIL，不得静默豁免。每行必须给出 C2 通道落点、终态归属与解除条件，缺项脚本直接报错（exit 2）。

状态标记：`C2 下沉内核，Q1=a，DA186`（见 docs/programdb/design/t1-target-spec.md §9.2.2）。

字段口径：
- `文件`：源码文件名（basename），与扫描集合逐字匹配。
- `方法/符号`：方法名或 `field:<字段名>`；`;` 分隔多个符号。
- `规则`：R1 语义分支 / R2 循环 / R3 db.* / R4 表名/字段常量 / R5 跨方法可变状态 / R6 缓存策略类 / R7 Java 回退；`ALL` 表示该符号的全部命中。
- `登记行`：当前产品源码中的 file:line 证据。
- `C2 通道落点`：该回退通道在 C2 产品回退路径中的处置位置。
- `终态归属`：C2 下沉内核后该代码/职责的最终归属。
- `解除条件`：删除豁免所需要的、可机械验证的条件。

| ID | 文件 | 方法/符号 | 规则 | 登记行 | C2 通道落点 | 终态归属 | 解除条件 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C2-01 | MemoryMapDB.java | getBytes;getBytesJava;latchNativeCrossReadUnusable;field:nativeCrossReadUnusable | ALL | 1934-2049;2130-2136;:83 | C2 读回退通道：跨读未命中后 getBytesJava 逐块 Java 读取，跨读失效时锁存 nativeCrossReadUnusable | C2 下沉内核，Q1=a，DA186：读回退与失效标志下沉 Rust 内核，Java 侧只保留签名镜像与编组 | 内核提供等价的跨读溢出/逐块读取及失效标志接口，Java 回退与字段删除后复扫无此符号命中 |
| C2-02 | MemoryMapDB.java | tryNativeStructure;getNativeView;field:nativeStructureUnusable;field:nativeViewResolved;field:nativeView | ALL | 648-700;738-748;:98;:67;:66 | C2 结构操作回退通道：tryNativeStructure 不可用分支（未开通/句柄缺失/表缺失/内核不可用）以显式失败结束，C2b 后不再交回 Java oracle | C2 下沉内核，Q1=a，DA186：结构操作由内核终态承载，Java 仅保留编组与显式失败 | 内核覆盖 delete/split/join/initialize/uninitialize 全部结构路径，Java oracle 与三态字段删除后复扫无此符号命中 |
| C2-03 | MemoryMapDB.java | getBlockDB;getBlockDBNative;field:nativeAddrIndexGeneration | ALL | 997-1048;1055-1120;:75 | C2 块定位回退通道：getBlockDBNative 的 USE_JAVA（壳侧从未 push 索引）/未找到/代际不一致分支，getBlockDB 交回 Java 二分查找 | C2 下沉内核，Q1=a，DA186：块定位索引与代次下沉内核，Java 不保留可命中分支 | 内核块定位覆盖全部代次/缺失路径并移除 Java 二分回退与代次字段后复扫无此符号命中 |
| C2-04 | MemoryBlockDB.java | delete;split;initializeBlock;join;uninitializeBlock | ALL | 1441/1473/1483/1493/1503 | C2 结构操作 Java oracle：五个结构操作只在开关关由产品 Java 实现执行（C2g/DA188 回迁至 JavaMemBlockStructureOracle；测试树 oracle 委托它），产品 MemoryBlockDB 仅保留子块记录薄包装 | C2 下沉内核，Q1=a；C2g/DA188 裁定：开关关保留 Java 结构语义，开关开纯内核无 Java 回退 | 内核覆盖结构路径且开关关对拍不再需要 Java 结构算法（新 owner 裁定）后复扫无此符号命中 |
| C2-05 | MemoryBlockDB.java | putByte;putBytes;field:nativeUnusable;field:nativeFaultCode | ALL | 1273-1294;1296-1340;:54;:55 | C2 写通道（C2e 后）：putByte/putBytes 在 isNativeWritePath() 为假时走 Java subBlock 写路径；开关开写分发 Java 已由 C2e 删除，canRouteWriteToNative/putNative 已不存在 | C2 写路径终态在内核（C2e ABI 0x0001_0006）；开关关默认路径与映射测试树保留 Java oracle 以维持逐字节一致（DA186 Q1=a） | 内核覆盖非字节映射 sub-block 写与 GAP 补齐且开关关回归证据固定，产品删除写 Java oracle 后复扫无此符号命中 |
| C2-06 | MemoryMapDB.java | lastBlock | R5 | :168 | DA187 D-4 白名单 1：getBlockDB 的 lastBlock 身份缓存（命中即返回同一 Java 对象） | 终态保留：薄壳身份缓存，不承载读写/结构语义 | getBlockDB 移除身份缓存、改由内核索引直接给出 Java 对象后复扫无此符号命中 |
| C2-07 | MemoryMapDB.java | ensureNativeReadImages;ensureMappedSourceImages | ALL | 2061-2123 | DA187 D-4 白名单 2：跨块读前镜像预挂载（逐块 ensureNativeImage；mapped 源块递归预挂载，visited 防环） | 终态保留：镜像预挂载簿记；字节裁定与循环结果仍在内核 | 内核在一次调用内自行 attach 所需镜像（或预挂载由内核完成）后删除这两个方法并复扫无此符号命中 |
| C2-08 | MemoryMapDB.java | pushNativeAddrIndex;invalidateNativeAddrIndex;getNativeBufferMgrHandle;getNativeViewHandle;nativeView;nativeViewResolved | ALL | :66;:67;310-333;500-515;597-636 | DA187 D-4 白名单 3/4：地址索引代际记账（push/invalidate 写 nativeAddrIndexGeneration）与原生句柄映射（DBHandle→manager/view 句柄，视图懒加载） | 终态保留：代际与句柄记账，属薄壳必要状态；不含读写/结构语义分支 | 内核直接持有代际与句柄（壳侧无本地代际/视图字段）后复扫无此符号命中 |
| C2-09 | MemoryBlockDB.java | ensureNativeImage;pushNativeImage;buildNativeImage;releaseNativeImage;markNativeImageDirty;nativeImageAttached;nativeImageHandle;nativeImageStale;nativeView;nativeViewResolved | ALL | :51-:57;962-970;986-1015;1076-1093;1212-1217;1243-1253 | DA187 D-4 白名单 2/4：块镜像预挂载（ensureNativeImage/pushNativeImage/buildNativeImage）与镜像句柄记账（attach/reload/detach 状态、nativeImage* 与视图字段） | 终态保留：镜像 pre-mount 与句柄记账；块内字节语义在内核 | 内核自行 attach 所需镜像且壳侧不再记录镜像句柄后删除相关方法与字段并复扫无此符号命中 |
| C2-10 | JavaMemBlockStructureOracle.java | delete;split;initializeBlock;join;uninitializeBlock;getIndexOfSubBlockToSplit;createBufferSubBlock;sequenceSubBlocks;possiblyMergeSubBlocks;<class> | ALL | 22-259 | DA188：开关关 Java 结构路径（原测试树 MemBlockStructureOracle 的五个结构算法迁回产品码；MemoryMapDB.requireStructureOracle 仅在 nativeMemEnabled=false 时返回本实现，开关开不调用本类） | 终态保留（开关关专用）：C2b 前产品 Java 结构语义原样；开关开为纯内核、tryNativeStructure 显式失败，无 Java 回退 | 后续 owner 裁定删除开关关 Java 结构路径（或内核覆盖且开关关逐字节对拍不再需要 Java 结构算法）后删除本文件并复扫无此符号命中 |

> 除上述 C2-01..C2-05 回退通道与 C2-06..C2-09 DA187 D-4 白名单四项外，脚本命中一律不豁免，作为 C2 基线保留在 FAIL 明细中；新增代码不得套用本表，必须走 C2 评审后新增带落点/归属/解除条件的行。
>
> C2f（2026-12-16）复核：删除 C2-05 中已随 C2e 删除的 `canRouteWriteToNative`/`putNative` 两个 stale 符号，C2-04 的终态说明更正为 C2b 已迁入测试树 oracle；新增 C2-06..C2-09 为 DA187 D-4 四项白名单（lastBlock 身份缓存、镜像预挂载、代际记账、句柄映射），均按符号登记，未做任何整文件豁免。仍有未豁免命中（V3 适配器/NativeMemoryView 编组、开关采样与测试注入字段、未下沉读写/结构残留等）保留在 FAIL 中，分类见 `docs/programdb/evidence/rust-core/c2/C2f/CONTRACT.md`。
>
> C2g（2026-12-16，DA188）：开关关（`ghidra.db.nativeMem.enabled=false`）恢复产品 Java 结构路径，新增 C2-10（仅开关关使用）；C2-04 的落点/终态说明同步改为「产品 Java 实现 + 测试树委托 + 开关关专用」。开关开仍为纯内核、`tryNativeStructure` 显式失败、无 Java 回退。未新增其它豁免。
>
> 关于「六处」口径：收口单 §1.2 A 类共六行，其中五行是上列代码回退通道（本表 C2-01..C2-05 覆盖 `getBytesJava` / `tryNativeStructure` false / `getBlockDBNative` 交回 Java / 结构操作 Java oracle / 写路由 Java 分发）；第六行是 `MemoryMapDB.java:278` 的 `ghidra.db.nativeMem.enabled` 默认 `"false"` 开关。该行是配置默认值而非薄壳代码形态，本轮任务明确「不要改开关默认」，故不列入豁免表，其相关命中（如 `nativeMemSwitchText`/`nativeMemSwitchOn` 字段、`sampleNativeMemSwitch` 分支）保留在未豁免基线中，不静默放行。
