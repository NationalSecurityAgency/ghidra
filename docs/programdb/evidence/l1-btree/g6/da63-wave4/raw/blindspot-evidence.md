# 盲区排查数据（2026-12-02，不改产品代码）

配对：diag-off wall 32.252 / diag-on wall 43.314（快状态，JFR settings=tcpu.jfc：
ThreadCPULoad 周期 1 s）。旧慢状态配对 jfr-off 42.413 / jfr-on 54.495 保留作对照。

## 1. 方法级（JFR ExecutionSample / NativeMethodSample 叶帧，占比，%）

ExecutionSample（Java on-CPU，全部 state=RUNNABLE）

| 组 | OFF 1038 | ON 1150 |
|---|---:|---:|
| jvm（java./jdk./sun.） | 56.1% | 59.1% |
| ghidra app | 27.3% | 20.3% |
| javaBm（BufferMgr） | 1.4% | 6.3% |
| jdb.other（db.*） | 8.8% | 5.9% |
| ffi（jdk.internal.foreign 等胶水） | 0.7% | 2.8% |
| jdb.iter | 0.9% | 1.7% |
| jdb.put | 0.2% | 0.4% |
| jdb.get | 0.3% | 0 |
| codec | 0 | 0 |
| 其他 | 4.4% | 3.6% |

ON 新出现的顶层叶方法：`db.buffers.NativeBufferMgrBackend.callReleaseBuffer` 3.9%、
`getBuffer` 1.4%、`java.util.ArrayList.remove(Object)` 4.1%（OFF 为 0）。

NativeMethodSample（in-native，含阻塞型 native，叶帧=发起 downcall 的 Java 方法）

| 组 | OFF 1457 | ON 1999 |
|---|---:|---:|
| AWT eventLoop（空闲） | 71.6% | 70.6% |
| jvm（ProcessImpl.waitFor 7.5% 等） | 23.7% | 17.2% |
| ghidra app（FfiDisassemblerBackend.decodeMany 4.5%） | 4.6% | 3.6% |
| jdb.put（NativeTableStorage.put） | 0 | 2.9% |
| jdb.iter（openWindowAt） | 0 | 2.3% |
| javaBm（callGetBuffer/callReleaseBuffer） | 0 | 1.9% |
| jdb.other（get 等） | 0 | 1.7% |

结论 1：native 栈里没有任何 Rust 帧（Windows 上 JFR 不展开 native 栈），engine./ffi.
只能看到 Java 调用点，看不到 Rust 内部；codec 在两个模式下均 0 个叶帧样本。

## 2. 采样覆盖率（为什么折算秒数不能用）

- 全部样本 state=RUNNABLE：阻塞/被调度出让的墙钟根本没有样本。
- 样本量与墙钟不同步：Java 样本 1038→1150（+10.8%）而墙钟 +34.3%；
  慢状态对 1454→1480（+1.8%）而墙钟 +28.5%。
- 主线程阻塞可精确计量部分（ThreadPark 精确时长）两人相等：9.48 s vs 9.21 s；
  JavaMonitorWait/Enter、ThreadSleep、FileRead/Write 计数两人基本相同。

## 3. 精确线程 CPU（ThreadCPULoad，1 s 周期，×16/100 标定，总和=进程 CPU）

| 线程 | OFF s | ON s | Δ |
|---|---:|---:|---:|
| main | 15.52 | 23.87 | +8.35 |
| C1 CompilerThread0 | 6.39 | 13.15 | +6.76 |
| C2 CompilerThread0 | 5.69 | 9.11 | +3.42 |
| JFR Periodic Tasks | 4.35 | 8.12 | +3.77 |
| Parallel Decompiler-1 | 0.28 | 1.91 | +1.64 |
| FelixResolver-5/13 | 0 | 1.61 | +1.61 |
| 其余（含 Analysis pool） | — | — | ≈-0.3 |
| **合计** | **54.2** | **69.8** | **+15.6** |

CompilerStatistics（累计 totalTimeSpent）：28.6 s → 35.2 s（+6.6 s），
编译次数 17,021 → 17,365（+2%）。同一 JVM 参数：`-XX:CICompilerCount=2`。

## 4. 结论

- 6.85 s 墙钟残差无法用方法级采样定位：采样只覆盖 RUNNABLE、样本配额不随墙钟增长、
  native 栈无 Rust 帧。任何"样本数×周期"的秒数都不能当作归属，故不给方法级秒数。
- 能确认的是 CPU 侧增量（+15.6 s）落在 main（+8.4）、JIT 编译器线程（+10.2）、
  JFR 自身（+3.8），而不是 Analysis/Decompiler 线程（≈0）。
- 因此"未归因"的主体是 off-CPU 等待 + JIT/JFR 的额外 CPU，不是某个 DB 方法。
