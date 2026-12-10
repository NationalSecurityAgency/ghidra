# 分配归因 — npp 导入（原生三开关，非门禁口径）

- 日期：2026-12-10
- 语料：`docs/programdb/evidence/l2-mem/corpus/notepad++.exe`
- 命令：`analyzeHeadless.bat build\attrib-alloc p -import <corpus>`，带分析；
  `GHIDRA_JAVA_OPTIONS` = 原生三开关 + `-XX:StartFlightRecording=settings=profile,filename=build\attrib\import-npp-alloc.jfr`
- 结果：`EXIT=0`，墙钟 **309.7 s**，JFR 14,804,788 B
- 聚合：`jfr view allocation-by-class|allocation-by-site`（`jfr print --json` 在该事件类型上超过 15 分钟未完成，已弃用）
- 原始视图：`alloc-classes.txt`、`alloc-sites.txt`（同目录）

## 分配压力 —— 类别前 12

| 类别 | 压力 |
|---|---|
| `int[]` | 7.91% |
| `jdk.internal.foreign.NativeMemorySegmentImpl` | 7.61% |
| `ghidra.program.model.address.GenericAddress` | 6.27% |
| `byte[]` | 5.85% |
| `java.util.HashMap$Node[]` | 5.81% |
| `java.lang.Object[]` | 4.59% |
| `java.util.HashMap$Node` | 4.51% |
| `db.buffers.DataBuffer` | 4.06% |
| `AbstractHashedMap$HashEntry[]` | 3.69% |
| `java.util.LinkedHashMap$Entry` | 3.25% |
| `java.lang.Integer` | 3.16% |
| `db.LongField` | 2.79% |

其后：`HashMap` 3.06%、`ArrayList` 2.45%、`RedBlackEntry` 1.99%、`Long` 1.61%、
`FixedHandle` 1.47%、`db.LongKeyInteriorNode` 1.23%、`String` 1.02%、
`FfiDisassemblerBackend$FfiVarnode` 1.01%、`db.FixedRecNode` 0.95%。

## 分配压力 —— 站点前 12

| 站点 | 压力 |
|---|---|
| `java.util.HashMap.resize()` | 5.81% |
| `sleigh.ParserWalker.<init>` | 5.51% |
| `address.GenericAddressSpace.getUncheckedAddress(long)` | 4.56% |
| `java.util.HashMap.newNode(...)` | 4.51% |
| `jdk.internal.foreign.SegmentFactories.makeNativeSegmentUnchecked(long,long,...)` | 4.16% |
| `db.buffers.BufferMgr.getBuffer(int)` | 4.06% |
| `AbstractHashedMap.<init>(int,float)` | 3.67% |
| `java.util.LinkedHashMap.newNode(...)` | 3.25% |
| `java.lang.Integer.valueOf(int)` | 3.16% |
| `sleigh.FfiDisassemblerBackend.readDecodedInstruction(MemorySegment,boolean)` | 2.74% |
| `db.NodeMgr.getLongKeyNode(int)` | 2.53% |
| `java.util.ArrayList.grow(int)` | 2.45% |

其后：`NodeMgr.releaseNodes()` 2.28%、`RedBlackTree.getOrCreateEntry` 1.99%、
`NativeMemorySegmentImpl.dup` 1.78%、`Long.valueOf` 1.61%、
`SegmentFactories.makeNativeSegmentUnchecked(long,long)` 1.47%、`LongField.newField()` 1.18%。

## 解读

1. **共享容器占大头**：`HashMap.resize` + `HashMap.newNode` + `LinkedHashMap.newNode` +
   `AbstractHashedMap` ≈ 17.2%。它们分散在 sleigh 解析、varnode 上下文、地址表里，
   不是某个域自己的数据模型。
2. **FFM 段 = 7.4%**（`makeNativeSegmentUnchecked` 4.16% + 1.47% + `NativeMemorySegmentImpl.dup` 1.78%）。
   这是**原生路径本身**带来的：每次 pin 页面都 `addr.reinterpret(len)` 生成新段
   （`NativeBufferMgrBackend.java:966`、`:992`），每次取原始指针都 `MemorySegment.ofAddress(...)`。
   纯 Java 路径没有这笔账 —— 它是迁移的**新增成本**，与收益同量级时就会互相抵消。
3. **kh 层对象**：`BufferMgr.getBuffer` 4.06%（每次取页一个 `DataBuffer`）、
   `NodeMgr.getLongKeyNode` 2.53% + `releaseNodes` 2.28% + `LongKeyInteriorNode` 1.23% +
   `FixedRecNode` 0.95% + `LongField` 2.79% + `Field[]` 0.81% ≈ **14.6%**。
   这一段是 L0/L1 内核侧的模型对象：读一行就造一串对象，和 M1 的"返回行"API 形状直接相关。
4. **地址对象 6.3%**（`GenericAddressSpace.getUncheckedAddress` 4.56% + `getAddressInThisSpaceOnly` 1.02%
   + `GenericAddress` 类 6.27%）：地址域，但空闲缓存/复用会改变语义，先不动。
5. **装箱 4.8%**（`Integer` 3.16% + `Long` 1.61%）：计数器快路径已经把其中大头拿掉过，
   剩下的要看调用点。

## 对"下一片"的含义

- 按**时间占比**看，单域迁移上限约 3%（`listing/code` 14.8% 中可迁移部分、`datatype` 3.7%、`symbol` 2.4%），
  而共享地基（`kh:` 32.3% + GC 14.7% + 原生簿记 6.1% = 53%）不归任何单域。
- 分配归因给出的**可动项在原生胶水与 kh 模型对象**上：FFM 段复用（每次 pin 一段 → 按页缓存段）、
  `DataBuffer` 复用、行/键对象改视图式返回。三项都落在 14.6% + 7.4% 里，且都不需要新语义。
- 因此 **M2（写路径）在性能上没有理由**（`save/pack` 只占 0.1%）；它的价值是能力对等，不是速度。
  真正有速度依据的下一片是"原生胶水分配"这一层。

## 不作收益声明

本轮只做分配归因，没有改代码、没有跑门禁；墙钟 309.7 s 与其它跑次的 302.3/334.4/247.6 s 同属 ±15% 噪声，
不用于任何加速结论。
