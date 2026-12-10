# 3 号分片评估：解码侧的分配不是时间

问题来自上一份分配视图：`sleigh.ParserWalker.<init>` 5.51%、`GenericAddressSpace.getUncheckedAddress`
4.56%。本片先回答"这 10.7% 分配压力是不是时间"，再决定要不要动代码。

## 同一份记录，换一个视角

`build\attrib\import-npp-alloc.jfr`（原生三开关，`analyzeHeadless -import`，309.7 s，主线程
6606 个执行样本，42,527 个分配样本）。

**按类别的分配权重**（不是按站点）：

| 类 | 分配权重 | 说明 |
|---|---|---|
| `int[]` | 7.91% | 数组，含 `ParserWalker` 的 `int[65]` 面包屑 |
| `NativeMemorySegmentImpl` | 7.61% | 每次 pin 一段 |
| `GenericAddress` | 6.27% | 地址对象 |
| `db.buffers.DataBuffer` | 4.06% | 每次取页一个包装 |
| `LongField` | 2.79% | 索引行键 |
| **`ParserWalker`（类本身）** | **0.30%** | 站点那 5.51% 是**它内部数组**算在它头上 |

**按 CPU 自耗时**（`hot-methods`，自耗时 = 样本落在该方法本身）：

| 方法 | 自耗时 |
|---|---|
| `java.util.HashMap.getNode` | 4.42% |
| **`NativeBufferMgrBackend.callPinBuffer`** | **3.03%** |
| **`NativeBufferMgrBackend.callUnpinBuffer`** | **2.79%** |
| `HashMap.putVal` / `HashMap.put` | 2.50% / 2.44% |
| `HashMap$TreeNode.find` | 2.30% |
| `jdk.internal.foreign.MemorySessionImpl.checkValidStateRaw` | 2.21% |
| `db.NodeMgr.releaseNodes` | 2.01% |

`ParserWalker.<init>` 与 `GenericAddress.<init>` 自耗时 **0.00%**——分配本身不进时间账（TLAB 撞针），
这正是 A 片已经学到的"分配视图不是时间视图"。

**按 CPU 含子调用看解码**：`Disassembler.disassemble` 10.94%、`SleighLanguage.parse` 6.34%、
`SleighInstructionPrototype.getParserContext` 6.18%、`FfiDisassemblerBackend.decodeManyImpl` 2.68%、
`GenericAddress.compareTo` 1.50%、`GenericAddressSpace.equals` 0.88%。解码占 11%，但摊在解析、
语义生成、句柄解析上，不是某个可点掉的分配点。

## 数据真正指向的两件事

1. **原生税的边界开销**：`callPinBuffer` 3.03% + `callUnpinBuffer` 2.79% = **5.82%** 自耗在两次
   下调用（46.4 M 次 pin/unpin 的 FFI 出入），另有 `checkValidStateRaw` 2.21% 是每次
   `MemorySegment` 访问的 JVM 作用域检查。合计约 **8%** 是"走原生"本身的固定成本。
2. **HashMap 流量 4.42%**：深度二调用者是 `WeakReferenceCache.get`（82 个样本）、
   `VarnodeContext.getMemoryValue`（54）、`SleighParserContext.getFixedHandle`（40）、
   `RegisterManager.getRegister`（28）——大头在解码/上下文，不在表路径。

## 裁决

**不动代码。** 理由不是"难"，是"改了也看不见"：解码侧的分配没有时间份额，把 `ParserWalker` 的
面包屑数组改成复用，最多省 0.3% 的分配权重、0% 的 CPU。要动的是 8% 那条原生税，而它只能靠
"一次借阅摸多页"（批量化 pin/访问）来省——那又是改借阅模型，与 A 片撞的是同一堵墙。

## 复跑

见 `command.txt`：同一份 `.jfr` 上跑 `hot-methods` 与两个脚本即可；`shares.txt`/`callers.txt` 是
本次输出。
