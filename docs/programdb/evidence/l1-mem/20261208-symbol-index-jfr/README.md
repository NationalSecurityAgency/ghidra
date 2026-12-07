# 符号路径的 CPU 占比（JFR 采样，2026-12-08）

`LS-3` 范围修正（片设计 §9.10）提出「先量索引代价再决定」。这是那次测量。

## 方法

- 全分析导入 notepad++.exe（8,546,288 B），native 四档全开（日志有四个 `L0/L1 … ACTIVE`）。
- JFR 用 `settings=profile`（`jdk.ExecutionSample`，10 ms 周期），选项写进
  `Ghidra/RuntimeScripts/support/launch.properties` 的 `VMARGS`（**跑完已复原**；
  放进 `JAVA_TOOL_OPTIONS` 会污染 launcher 的 stdout，导致 `ClassNotFoundException`）。
- 墙钟 **249.6 s**，记录 14.1 MB，**5,484 个样本**（样本只覆盖 RUNNABLE 的 Java 线程，
  合计约 54.8 s，所以下面的百分比是「已采样 CPU 的占比」，不是墙钟占比）。

## 结果

| 指标 | 样本数 | 占全部样本 |
|---|---|---|
| 全部样本 | 5,484 | 100% |
| 栈里出现 `SymbolManager.*` | **443** | **8.1%** |
| 其中出现索引帧（`IndexTable`/`IndexField`/`FixedKeyRecordNode`/`IndexRecordIterator`） | 227 | 4.1% |
| 其中出现 `DbCache`/`DbObject.isValid`/`needsRefreshing` | 55 | 1.0% |
| 其中出现 `jdk.internal.foreign`（`MemorySessionImpl`/`SegmentBulkOperations`） | 57 | 1.0% |
| 其中出现 Listing/Instruction 写入 | 69 | 1.3% |

符号样本内部的热点方法（按栈中出现次数）：`createMemoryFunctionSymbol` 144、`createLabel` 129、
`getPrimarySymbol` 99、`getSymbols` 53、`getSymbol` 48、`createExternalCodeSymbol` 47。
符号样本的**栈顶**帧以 `MemorySessionImpl.checkValidStateRaw` 19、`HashMap.put` 16、
`SegmentBulkOperations.copy` 15、`IndexField.<init>` 10、`FixedKeyRecordNode.getKeyIndex` 10 为主。

全部样本的栈顶热点（对照）：`HashMap.getNode` 223、`String.charAt` 150、`HashMap$TreeNode.find` 125、
`HashMap.putVal` 113、`RedBlackTree.fixAfterInsertion` 80 —— 都不是符号域特有。

## 判读

1. **符号路径不是 CPU 大头**：只占已采样 CPU 的 8.1%，其中索引查询约 4.1%。
   所以「为了性能把索引搬到内核」是没有依据的——索引的原生实现只能算
   「脱离 JVM」的**语义债**（终态 `T2` 必须做），不是性能项。
2. 符号样本的一半以上时间在**通用的哈希/字符串/红黑树**上，说明瓶颈不在「跨界」，
   而在 Java 侧的数据结构；这与 `LS-1` 的结论一致（跨界是页粒度拷贝时才贵）。
3. 符号写入（`createMemoryFunctionSymbol`+`createLabel` ≈ 273 个样本）比查询更重，
   与消费者计数（写 ≈ 11.6 万次）方向一致：**`M2` 的写语义才是本片的主要工作量**。

## 局限

- 采样只覆盖 Java 线程且只统计 RUNNABLE，阻塞在 I/O/原生调用里的时间看不到；
  因此不能把 8.1% 换算成秒。
- 单次运行、单语料；没有做 OFF 对照（索引表两个引擎都是 Java B 树，对照意义不大）。
- `%` 的分母是「全部 Java 线程样本」，包含反编译等分析与本片无关的开销。

## 复现

```powershell
# 1) 临时把下面几行追加到 Ghidra\RuntimeScripts\support\launch.properties
#    VMARGS=-XX:StartFlightRecording=settings=profile,dumponexit=true,filename=<abs>\analysis-on.jfr
#    VMARGS=-Dghidra.db.nativeBufferMgr.enabled=true
#    VMARGS=-Dghidra.db.nativeManaged.enabled=true
#    VMARGS=-Dghidra.db.nativeTable.enabled=true
#    VMARGS=-Dghidra.db.nativeMem.enabled=true
# 2) 先建好工程目录（否则 AnalyzeHeadless 直接失败）
New-Item -ItemType Directory -Force build\l1-symjfr\proj2
.\Ghidra\RuntimeScripts\support\analyzeHeadless.bat build\l1-symjfr\proj2 jfr `
  -import "C:\Program Files\Notepad++\notepad++.exe" -deleteProject
# 3) 复原 launch.properties，然后
jfr print --events jdk.ExecutionSample --stack-depth 24 ...\analysis-on.jfr > samples.txt
```