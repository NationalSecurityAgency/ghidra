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
| C2-06 | MemoryMapDB.java | lastBlock | R5 | :168 | DA187 D-4 白名单 1：getBlockDB 的 lastBlock 身份缓存（命中即返回同一 Java 对象） | 终态保留：薄壳身份缓存，不承载读写/结构语义 | getBlockDB 移除身份缓存、改由内核索引直接给出 Java 对象后复扫无此符号命中 |
| C2-07 | MemoryMapDB.java | ensureNativeReadImages;ensureMappedSourceImages | ALL | 2061-2123 | DA187 D-4 白名单 2：跨块读前镜像预挂载（逐块 ensureNativeImage；mapped 源块递归预挂载，visited 防环） | 终态保留：镜像预挂载簿记；字节裁定与循环结果仍在内核 | 内核在一次调用内自行 attach 所需镜像（或预挂载由内核完成）后删除这两个方法并复扫无此符号命中 |
| C2-08 | MemoryMapDB.java | pushNativeAddrIndex;invalidateNativeAddrIndex;getNativeBufferMgrHandle;getNativeViewHandle;nativeView;nativeViewResolved | ALL | :66;:67;310-333;500-515;597-636 | DA187 D-4 白名单 3/4：地址索引代际记账（push/invalidate 写 nativeAddrIndexGeneration）与原生句柄映射（DBHandle→manager/view 句柄，视图懒加载） | 终态保留：代际与句柄记账，属薄壳必要状态；不含读写/结构语义分支 | 内核直接持有代际与句柄（壳侧无本地代际/视图字段）后复扫无此符号命中 |
| C2-09 | MemoryBlockDB.java | ensureNativeImage;pushNativeImage;buildNativeImage;releaseNativeImage;markNativeImageDirty;nativeImageAttached;nativeImageHandle;nativeImageStale;nativeView;nativeViewResolved | ALL | :51-:57;962-970;986-1015;1076-1093;1212-1217;1243-1253 | DA187 D-4 白名单 2/4：块镜像预挂载（ensureNativeImage/pushNativeImage/buildNativeImage）与镜像句柄记账（attach/reload/detach 状态、nativeImage* 与视图字段） | 终态保留：镜像 pre-mount 与句柄记账；块内字节语义在内核 | 内核自行 attach 所需镜像且壳侧不再记录镜像句柄后删除相关方法与字段并复扫无此符号命中 |

> C7（2026-12-17）收口：C2-01..C2-05 与 C2-10 六行已随「产品默认切原生、删除 switch-on Java 回退」落地而删除（`getBytesJava`/`setBytesJava`/`tryNativeStructure`/`getBlockDBNative`/`putByteJava`/`putBytesJava`/`nativeMemEnabled` 采样在产品源码中为 0，Java 结构算法移至测试树 `JavaMemBlockStructureOracle`）。本表只保留 C2-06..C2-09 四项 DA187 D-4 白名单。
>
> 除 C2-06..C2-09 四项 DA187 D-4 白名单外，脚本命中一律不豁免：Scope-A 符号白名单必须为 0；其余未豁免命中进入 `thin-shell-baseline.json` 棘轮（新命中/同键增长/条目失效均 FAIL）。新增代码不得套用本表，必须走评审后新增带落点/归属/解除条件的行。
>
> C2f（2026-12-16）复核：删除 C2-05 中已随 C2e 删除的 `canRouteWriteToNative`/`putNative` 两个 stale 符号，C2-04 的终态说明更正为 C2b 已迁入测试树 oracle；新增 C2-06..C2-09 为 DA187 D-4 四项白名单（lastBlock 身份缓存、镜像预挂载、代际记账、句柄映射），均按符号登记，未做任何整文件豁免。仍有未豁免命中（V3 适配器/NativeMemoryView 编组、开关采样与测试注入字段、未下沉读写/结构残留等）保留在 FAIL 中，分类见 `docs/programdb/evidence/rust-core/c2/C2f/CONTRACT.md`。
>
> C2g（2026-12-16，DA188）：开关关（`ghidra.db.nativeMem.enabled=false`）恢复产品 Java 结构路径，新增 C2-10（仅开关关使用）；C2-04 的落点/终态说明同步改为「产品 Java 实现 + 测试树委托 + 开关关专用」。开关开仍为纯内核、`tryNativeStructure` 显式失败、无 Java 回退。未新增其它豁免。
>
> 关于「六处」口径：收口单 §1.2 A 类共六行，其中五行是上列代码回退通道（本表 C2-01..C2-05 覆盖 `getBytesJava` / `tryNativeStructure` false / `getBlockDBNative` 交回 Java / 结构操作 Java oracle / 写路由 Java 分发）；第六行是 `MemoryMapDB.java:278` 的 `ghidra.db.nativeMem.enabled` 默认 `"false"` 开关。该行是配置默认值而非薄壳代码形态，本轮任务明确「不要改开关默认」，故不列入豁免表，其相关命中（如 `nativeMemSwitchText`/`nativeMemSwitchOn` 字段、`sampleNativeMemSwitch` 分支）保留在未豁免基线中，不静默放行。
