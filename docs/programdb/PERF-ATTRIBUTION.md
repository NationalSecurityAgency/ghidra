# 性能归因：native 存储后端为什么比纯 Java 慢（历史记录：当时 +89%）

> **历史归档说明（2026-11-27 文档治理）**：本文是最早的归因记录，**所有 +89% / 80.8 s / 13.3 µs 数字均为测量当时口径**——那一跑 ON 侧带了 `-XX:StartFlightRecording`，JFR 放大了绝对值。干净基线是 **+76%（71.5 s / +30.9 s）**，两轮 D2-b 优化后是 **+38.5%（+16.2 s）**（DA36）。本文 §5 的优化建议里「批量 ABI / 零拷贝是必须」**已被 DA45 否决**（原型实测逐条含编解码 124–135 ns 已达标）；「剩余成本」判断被 DA37/DA42 取代（缓存 I/O 排除、2.5 µs 已归因）。历史正文保留以便对照，最新口径见 `MVP-ACCEPTANCE.md` §6、`archive/L0-PERF-ARCHIVE.md`、DA36/DA37/DA42/DA45/DA46。

日期：2026-11-27
执行：协调者（原 subagent `s-perf-attrib` 上下文耗尽后接手；其已落盘的部分结论并入本文，见 §6）
HEAD：`8ce79d0ae1`（**测量时 HEAD，非当前**；测量期间未改任何产品代码，未重建 DLL/DB.jar）

## 0. 结论（先看这段）

1. **G6 当时不达标，且差距巨大**：L0 设计规定"性能不得明显退化，建议 ≤5%"，当时实测 **+89%**（42.7 s → 80.8 s，带 JFR）。**口径注**：干净基线 +76%（DA36），两轮 D2-b 优化后 +38.5%（+16.2 s），DA46 裁决 L0 记 FAIL 不再修。
2. 慢的部分**几乎全部在存储后端自己的调用链上**，不是 JVM 整体变慢：JFR 采样里 storage 相关帧从 1.4% 升到 21.1%（加上 foreign 帧共 31.5%），折算 ≈ +24 s 的 on-CPU，与 +38 s 的墙钟差同向同量级。
3. 单次调用成本已被拆开量化：**每次 downcall 的编排成本（varargs MethodHandle + 每调用新建 Arena + 双向 4 KB 拷贝）≈ 0.9–1.4 µs；Rust 侧每次调用还有 `to_vec()` 克隆与两次全局 `Mutex` 加锁**。而 `gn_buffer` 一次读/放要 2 次 downcall，一次 get+release 共 4 次。
4. 因此"Rust 更快"这个假设在当前 ABI 形态下**不成立**：性能瓶颈是**跨界调用次数与每次调用的固定开销**，不是 Rust 算得慢。
5. ~~要把 G6 拉回 ≤5%，必须做**批量/零拷贝 ABI**（一次调用搬多块、复用 Arena、`invokeExact` 精确绑定、去掉冗余 `getBufferSize`、共享内存或 mmap），而不是微调。即使全部做到，≤5% 也只是乐观估计；更现实的目标是 +10–20%。~~ → **DA36 已用微调（复用 Arena/invokeExact/删 getBufferSize/Rust 去拷贝）拿到 +38.5%；DA44/DA45 进一步证明逐条记录级可达标，批量/零拷贝非必须**（最新口径见文首归档说明）。

## 1. 交替测量（消除漂移）

样本 `GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`（110,592 B），同一 JVM 选项，差异只有两个 native 开关；顺序 OFF→ON→OFF→ON 交替。

| 运行 | 墙钟 | `[L0] nativeBuffers` | `[L0] nativeBufferMgr` | ACTIVE 行 | build-id mismatch | `.gbf` |
|---|---|---|---|---|---|---|
| off1 | 42.4 s | — | — | 0 | 0 | 2.09 MB |
| on1 | 82.7 s | 11,949 | 11,510,216 | 3 | 0 | 2.09 MB |
| off2 | 43.0 s | — | — | 0 | 0 | 2.09 MB |
| on2 | 78.9 s | 11,945 | 11,458,220 | 3 | 0 | 2.09 MB |

- OFF 均值 42.7 s，ON 均值 80.8 s ⇒ **+38.1 s / +89%**。
- 输出不受影响：`.gbf` 大小相同，导出比对 8/8 PASS（见 `STEP5-G5-EVIDENCE.md`、`STEP5-CCODE-EVIDENCE.md`）。
- 11.48 M 次 buffer-manager downcall ÷ 4 次/操作（get = 2、release = 2）≈ **2.87 M 次 buffer 取放**；+38.1 s ÷ 2.87 M ≈ **13.3 µs/操作**的净增成本。

## 2. JFR 归因（ON vs OFF，同一负载）

`-XX:StartFlightRecording=settings=profile,dumponexit=true`，`jfr print --events jdk.ExecutionSample --stack-depth 8`。

| 类别 | ON（1799 样本 / 81 s） | OFF（1081 样本 / 36.8 s） |
|---|---|---|
| storage-backend（`NativeBufferMgrBackend` / `BufferMgr` / `NativeBufferBackend`） | **379（21.1%）** | 15（1.4%） |
| foreign 其它（Arena/MemorySegment/MemorySession） | **187（10.4%）** | 15（1.4%） |
| 其它业务逻辑 | 970（53.9%） | 780（72.2%） |
| 正则（`ClassSearcher`/`DataTypeComparator`，两模式都有） | 181（10.1%） | 201（18.6%） |
| classpath 扫描 | 77（4.3%） | 67（6.2%） |
| 文件 IO | 5（0.3%） | 3（0.3%） |

- storage+foreign 样本：ON 566 vs OFF 30 ⇒ **+536 样本**；采样间隔 ≈ 81 s / 1799 ≈ 45 ms ⇒ **≈ +24 s on-CPU** 落在存储跨界路径上。与墙钟 +38 s 同向（差值来自 GC 与 off-CPU 抖动）。
- 正则那 181 个样本与本后端无关（`ghidra.util.classfinder.ClassSearcher.getExtensionPointSuffix` / `DataTypeUtilities`，OFF 模式下比例更高），可以排除"是 native 让别的代码变慢"。
- `jdk.NativeMethodSample` 在这里没有鉴别力：3007 个样本中 2174 个是 `sun.awt.windows.WToolkit.eventLoop`（AWT 空闲线程），Rust 帧不会单独出现在该事件里。

## 3. 单次调用成本（微基准，`%TEMP%\perf5\OpCost.java`）

同一 DLL、同一 FFM 路径，200 万次 × 4 轮取稳定值：

| 组件 | 签名/形态 | ns/次 |
|---|---|---|
| downcall（精确绑定） | `MethodHandle.invokeExact()`，无参 `int` | **12–14** |
| downcall（后端实际用法） | `invokeWithArguments(Object[])`，`MethodType.genericMethodType` | **138–195**（≈14×） |
| 每次调用新建 Arena + 4 KB | `Arena.ofConfined()` + `allocate(4096)` | **185–290** |
| 4 KB 拷贝 Java→native | `MemorySegment.copy(byte[],...)` | 91 |
| 4 KB 拷贝 native→Java | `MemorySegment.copy(...,byte[])` | 89 |
| 4 KB 克隆（Rust `to_vec()` 同构） | `byte[].clone()` | 400 |

按当前代码路径（`NativeBufferMgrBackend.getBuffer` = `getBufferSize` + `getBuffer`；`releaseBuffer` 同理）折算一次 get+release：

```
4 × varargs(195)          =  780 ns
4 × Arena 4KB(185)        =  740 ns
2 进 + 2 出 4KB 拷贝      =  360 ns
Rust 侧 to_vec ×2~3       =  800–1200 ns
------------------------------------------------
估计 ≈ 2.7–3.1 µs/操作
```

实测 13.3 µs/操作，是上述估计的 4 倍多，说明还有更贵的东西：

- **Rust 每次调用都过一遍 `catch_unwind` + 全局 `HANDLES` 两次 `Mutex` 加锁**（`ffi_bmgr.rs:35-45`、`:146-195`）；
- **`gn_bmgr_get_buffer` 内部会 `unload_cached_node`（写缓存文件）再 `take_from_cache`（克隆 Vec）**（`bmgr.rs` 的 `get_buffer`），异常路径与旧 checkpoint 的缓冲区每次都要落盘一次；
- **每调用新建 4 KB native 段**在 11.5 M 次量级上造成巨量分配与释放（本 ON 运行有 294 次 young GC），这是"每调用 Arena"设计直接导致的；
- **`getBufferSize` 是纯冗余 downcall**：buffer size 对同一管理器是常量，却每次 get/release 都问一遍（占 11.5 M 里的约 1/2）。

## 4. 判定：G6 现在 FAIL

| 口径 | 数值 | 结论 |
|---|---|---|
| L0 设计 G6 目标 | ≤5% 退化 | — |
| 实测（当时，带 JFR） | +89%（+38.1 s） | **FAIL**；干净基线 +76%，优化后 +38.5%（DA36） |
| 可修复部分（估算） | 复用 Arena + `invokeExact` 绑定 + 去掉冗余 `getBufferSize` + Rust 去重复拷贝 | 已由 D2-b 两轮实现，实测退化降到 **+38.5%**（DA36），未到 +10–20% 的 optimism 估计 |
| 达标（≤5%）所需 | ~~批量 ABI（一次搬多块）/ 零拷贝（共享内存或 mmap，字节只在一侧落地）~~ | **已被 DA45 否决**：原型实测逐条含编解码 124–135 ns/次 ≤ 0.78 µs 预算，批量 ABI 无必要。DA46 最终把 G6 原样迁 L1 作硬门禁 |

诚实结论（**当时口径，已被 DA44/DA45/DA46 修正**）：~~在当前"每次 get/release 一次跨界调用 + 每调用 4 KB 拷贝"的形态下，native 存储不可能达到 ≤5% 的性能门禁；即使做完全部微观优化，也需要批量或共享内存才能接近。~~ → DA44 实测固定成本可压到 0.65 µs（< 0.78 µs 预算），DA45 实测记录级含编解码 124–135 ns，**逐条已达标、批量/共享内存非必须**。这不否定"Rust 拥有状态"的架构目标，但 L0 的 buffer 级形态**当前是性能负收益**（+38.5%）——DA46 据此裁决 L0 记 FAIL 不再修、生产默认关闭、功能达标收口。

## 5. 给 L1 的输入（按性价比排序，均带本文证据）

> **口径注**：第 1–4 条已由 D2-b 两轮实现（DA36）。第 5–6 条（批量 ABI / 零拷贝）**已被 DA45 否决**，L1 定案为**逐条 + 迭代器首页带回**。

1. **复用 Arena / 避免每调用分配**（185–290 ns/次 → ~0）：改动小、收益大。✅ D2-b 已实现。
2. **精确绑定 `MethodHandle` 使 `invokeExact` 生效**（195 → 14 ns/次）。✅ D2-b 已实现。
3. **删掉 `getBufferSize` 的冗余 downcall**（直接砍掉约一半的 11.5 M 调用）。✅ D2-b 已实现。
4. **Rust 侧去重复拷贝**：`to_vec()` 两次 → 一次；释放路径避免 `take_from_cache` 克隆。✅ D2-b 已实现。
5. ~~**批量 ABI**：`gn_bmgr_get_buffers(ids[], out_planes[])` / `gn_bmgr_release_buffers(...)`，把 4 次调用压到 1 次~~ → **DA45 否决**（逐条已达标）。
6. ~~**零拷贝/共享内存**（真正的数量级解法）：Java 侧不再复制 4 KB，改为共享映射区 + 偏移~~ → DA44 用 critical + 堆段把胶水压到 286 ns，4 KB 拷贝在**记录级**调用中根本不存在，无需共享内存。

## 6. 原 subagent 已确认的代码级事实（并入，未改代码）

- `NativeBufferMgrBackend.getBuffer`（`NativeBufferMgrBackend.java:648-662`）先调 `getBufferSize`，再 `getBufferPass`（`:1003-1034`）：`Arena.ofConfined()`、`allocate(4096)`、`copy(data→block)`、三个 out 参数分配、downcall、`copy(block→data)`。
- `BufferMgr.releaseBuffer`（`BufferMgr.java:702-732`）用 `planeOf(buf)` 把 `DataBuffer` 复制进平面；`NativeBufferMgrBackend.releaseBuffer`（`:713-738`）再 `getBufferSize` + `Arena.ofConfined()` + 4 KB 拷贝 + downcall。
- Rust `gn_bmgr_release_buffer`（`ffi_bmgr.rs:481-509`）`slice::from_raw_parts(...).to_vec()`，随后 `Bm::release_clean_buffer`/`release_dirty_buffer`（`bmgr.rs:1095-1104`）再 `data.to_vec()` 一次。
- 每个导出都被 `catch_unwind`（`ffi_body!`，`ffi_bmgr.rs:35-45`）包住，且 `HANDLES` 全局 `Mutex` 每调用被 `take_bm`/`put_bm` 拿两次（`:146-195`）。
- Java 侧统一走 `i32(MethodHandle, Object...)` → `h.invokeWithArguments(args)`（`NativeBufferMgrBackend.java:1076-1084`），varargs + 装箱 + `asType` 适配，不是 `invokeExact`。
- 由此推出的每次操作 downcall 数：`getBuffer` = 2、`releaseBuffer` = 2、`createBuffer(null)` = 2、`createBuffer(data)` = 4 —— 与实测 11.45 M 吻合（≈2.87 M 次取放）。

## 7. 复现

```powershell
$env:JAVA_HOME='C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'
# 交替四跑（脚本 %TEMP%\perf5-run.ps1）：OFF→ON→OFF→ON，ON 的第 1 轮带 JFR
powershell -NoProfile -ExecutionPolicy Bypass -File $env:TEMP\perf5-run.ps1
# OFF 基线 + JFR
powershell -NoProfile -ExecutionPolicy Bypass -File $env:TEMP\perf5\off-jfr.ps1
# 微基准
javac -d $env:TEMP\perf5 $env:TEMP\perf5\OpCost.java
java --enable-native-access=ALL-UNNAMED -cp $env:TEMP\perf5 OpCost
```

产物：`%TEMP%\perf5\{on1,on2,off1,off2}.{out,err}.txt`、`on1.jfr`、`off1.jfr`、`on1-samples.txt`、`off1-samples.txt`、`OpCost.java`。