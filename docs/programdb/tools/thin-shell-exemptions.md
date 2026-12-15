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
| C2-01 | MemoryMapDB.java | getBytes;getBytesJava;latchNativeCrossReadUnusable;field:nativeCrossReadUnusable | ALL | 1821/1840/1911;:81 | C2 读回退通道：跨读未命中后 getBytesJava 逐块 Java 读取，跨读失效时锁存 nativeCrossReadUnusable | C2 下沉内核，Q1=a，DA186：读回退与失效标志下沉 Rust 内核，Java 侧只保留签名镜像与编组 | 内核提供等价的跨读溢出/逐块读取及失效标志接口，Java 回退与字段删除后复扫无此符号命中 |
| C2-02 | MemoryMapDB.java | tryNativeStructure;getNativeView;field:nativeStructureUnusable;field:nativeViewResolved;field:nativeView | ALL | 499-551;579-589;:88;:65;:64 | C2 结构操作回退通道：tryNativeStructure false 分支（未开通/句柄缺失/表缺失/内核不可用）交回 Java oracle | C2 下沉内核，Q1=a，DA186：结构操作由内核终态承载，Java 仅保留编组与显式失败 | 内核覆盖 delete/split/join/initialize/uninitialize 全部结构路径，Java oracle 与三态字段删除后复扫无此符号命中 |
| C2-03 | MemoryMapDB.java | getBlockDB;getBlockDBNative;field:nativeAddrIndexGeneration | ALL | 809/843-876;:73 | C2 块定位回退通道：getBlockDBNative 返回 null（代次过期/未找到/句柄不可用）后 getBlockDB 交回 Java 二分查找 | C2 下沉内核，Q1=a，DA186：块定位索引与代次下沉内核，Java 不保留可命中分支 | 内核块定位覆盖全部代次/缺失路径并移除 Java 二分回退与代次字段后复扫无此符号命中 |
| C2-04 | MemoryBlockDB.java | delete;split;initializeBlock;join;uninitializeBlock | ALL | 1273/1309/1354/1389/1425 | C2 结构操作 Java oracle：五个结构操作在 tryNativeStructure 失败后执行 Java 侧记录树操作 | C2 下沉内核，Q1=a，DA186：结构操作终态在内核，Java oracle 属于本轮登记待下沉回退 | 内核逐项验证 O2/O3 与 oracle 逐字节/逐项相等且 Java oracle 删除后复扫无此符号命中 |
| C2-05 | MemoryBlockDB.java | putByte;putBytes;canRouteWriteToNative;putNative;field:nativeUnusable;field:nativeFaultCode | ALL | 1187/1216/835/869;:54;:55 | C2 写路由回退通道：canRouteWriteToNative 拒绝或 putNative 返回 GAP 后退回 Java subBlock 写路径 | C2 下沉内核，Q1=a，DA186：写路由与失效故障码下沉内核，Java 只做编组/异常映射 | 内核覆盖非字节映射 sub-block 写与 GAP 补齐，Java 分发/标志字段删除后复扫无此符号命中 |

> 除上述五条已登记回退通道（C2-01..C2-05）外，脚本命中一律不豁免，作为 C2 基线保留在 FAIL 明细中；新增代码不得套用本表，必须走 C2 评审后新增带落点/归属/解除条件的行。
>
> 关于「六处」口径：收口单 §1.2 A 类共六行，其中五行是上列代码回退通道（本表 C2-01..C2-05 覆盖 `getBytesJava` / `tryNativeStructure` false / `getBlockDBNative` 交回 Java / 结构操作 Java oracle / 写路由 Java 分发）；第六行是 `MemoryMapDB.java:278` 的 `ghidra.db.nativeMem.enabled` 默认 `"false"` 开关。该行是配置默认值而非薄壳代码形态，本轮任务明确「不要改开关默认」，故不列入豁免表，其相关命中（如 `nativeMemSwitchText`/`nativeMemSwitchOn` 字段、`sampleNativeMemSwitch` 分支）保留在未豁免基线中，不静默放行。
