# JMH 空 downcall 下限实验（DA38）

日期：2026-11-27
目的：回答用户两个问题 —— (1) 2.5 µs/downcall 里有多少是 Java 侧自己代码能去掉的；(2) 理论下限是多少。本实验**不是**为了继续在 L0 上优化，而是给 G6 的口径与 L1 的估算提供数字。

## 1. 方法与产物

- JMH 1.37 / JDK 25.0.5+8-LTS / 1 fork / warmup 3×2 s / measurement 5×2 s / `Mode.AverageTime` / `OutputTimeUnit.NANOSECONDS` / 单线程。
- 被测导出 `gn_floor_empty(i64 bm, i32 id, u8* buf, i32* out_id, u8* out_empty, u8* out_dirty) -> i32`：签名与 `gn_bmgr_get_buffer` **逐字节相同**，函数体只 `black_box(args); return 0`。
- 临时 DLL 经 `-Dfloor.dll=<path>` + `SymbolLookup.libraryLookup(Path, Arena.ofShared())` 加载，**未**部署到 `build/os` 或 `build/generated-resources`，生产产物保持 `304ac7a8…`（374,272 B）。
- 原始数据与复现命令：`%TEMP%\jmh-floor\RESULT.md`、`run1.log`/`run2.log`/`run3.log`。

## 2. 变式（同签名、空实现）

| 变式 | 内容 |
|---|---|
| A | 现状：`invokeExact` + 每线程 Arena 平面 + 4 KB `MemorySegment.copy` + `AtomicLong` 计数 |
| B | A − `AtomicLong` |
| C | B − 4 KB 拷贝（只填 `GN_BUF` header） |
| D | `Linker.Option.critical(true)` + 每次 `MemorySegment.ofArray(byte[])`（堆段，不建 Arena、不拷贝） |
| E | D 但堆段预绑定（去掉每次 `ofArray`） |
| G | E + 4 KB 拷贝（堆→堆），在 critical 下给拷贝定价 |
| H | critical + 预绑定 **native(Arena)** 平面、不拷贝 |
| F | 空 Java 方法（无 downcall）= 编排下限 |

> 任务书原写 "E = 静态绑定 MethodHandle（去掉 invokeExact 的动态签名检查）"。实测 `invokeExact` 对 downcall 句柄**没有**每次调用的动态签名检查（编译期即静态绑定），所以 E 与 D 的唯一差别落在"每次 `ofArray` 分配"（D−E ≈ 1.5 ns）。真正带动态签名的慢路径是 `invokeWithArguments`，生产代码未用。

## 3. 结果（ns/op，中位；run2 为主表）

| 变式 | run1 (1 s) | run2 (2 s) | run3 (2 s) | 中位 |
|---|---|---|---|---|
| A 现状 | 132.051 ± 24.252 | 133.335 ± 41.467 | 103.529 ± 5.442 | 132.1 |
| B A−计数 | 138.295 ± 33.882 | 125.715 ± 2.426 | 125.286 ± 3.305 | 125.7 |
| C B−拷贝 | 32.731 ± 6.376 | 25.198 ± 7.579 | 22.633 ± 1.172 | 25.2 |
| D critical+每次 ofArray | 23.563 ± 8.297 | 21.280 ± 3.387 | 19.315 ± 0.470 | 21.3 |
| E D 但堆段预绑定 | 21.081 ± 6.786 | 19.830 ± 2.649 | 18.770 ± 1.088 | 19.8 |
| G E+4 KB 拷贝 | 129.691 ± 24.202 | 128.349 ± 17.094 | 118.085 ± 9.882 | 128.3 |
| H critical+native 平面 | 失败 | 18.587 ± 4.166 | 16.908 ± 0.762 | 17.7 |
| F 空 Java 方法 | 1.048 ± 0.280 | 1.035 ± 0.138 | 0.964 ± 0.036 | 1.0 |

派生量（run2）：

| 量 | 计算 | ns/op | 含义 |
|---|---|---|---|
| A−F | 133.335 − 1.035 | **132.30** | 编排 + 跨界总成本 |
| C−F | 25.198 − 1.035 | 24.16 | `invokeExact` + Arena 平面 + header |
| D−F | 21.280 − 1.035 | **20.25** | **理论下限（critical）** |
| E−F | 19.830 − 1.035 | **18.80** | 理论下限（预绑定堆段） |
| H−F | 18.587 − 1.035 | 17.55 | critical + native 平面 |
| A−C | 133.335 − 25.198 | **108.14** | **4 KB 拷贝单独成本** |
| G−E | 128.349 − 19.830 | 108.52 | critical 下拷贝同样 ≈108 ⇒ 拷贝是拷贝，不是跨界 |
| D−E | 21.280 − 19.830 | 1.45 | 每次 `ofArray` |
| A−B | 133.335 − 125.715 | 7.62 | `AtomicLong`（噪声内 ≈0） |

## 4. 折算到 5.54M 次/运行

| 变式 | ns/op | × 5.54M |
|---|---|---|
| F | 1.035 | 0.006 s |
| H | 18.587 | 0.103 s |
| E | 19.830 | 0.110 s |
| **D** | 21.280 | **0.118 s** |
| C（生产形状、无拷贝） | 25.198 | 0.140 s |
| A（现状） | 133.335 | 0.739 s |

对照实测：2.84 µs/downcall × 5.54M = 15.7 s ≈ ON−OFF 的 16.22 s。

- Java 侧编排（A−F = 132 ns）只占 2.84 µs 的 **4.7%**；
- FFI 跨界本身（E−F = 19.8 ns）占 **0.7%**；
- **约 2.71 µs/downcall（≈15.0 s）是 native 侧真实工作**（handle 表 + per-handle `Mutex` + 缓存/文件 I/O），既不是 Java 编排也不是 downcall 机制。

## 5. 判定

1. **≤+5% 在 downcall 机制层面完全可达**：下限约 20 ns/downcall（0.11 s / 5.54M），比 0.38 µs 门限（= 2.1 s / 5.54M）低 **19 倍**；即使按现状 A 也只有 0.739 s。
2. **G6 未达不构成"机制不可行"**，因此**不能**以"FFI 是瓶颈"为由把 G6 盖棺定论；真实原因是 native 侧工作量（≈15.0 s）。
3. **预算式**：要 ≤+5%，native 工作需 ≤ ~0.36 µs/downcall（2.1 s / 5.54M）减去 Java 侧 ~0.02–0.14 µs。
4. **L1/D2-c 的 Java 侧目标**：≤25 ns/downcall（变式 C：非 critical、Arena 平面、无拷贝）；4 KB 拷贝必须去掉或下沉 native（0.60 s/5.54M）。但抹掉全部 Java 编排只回收 0.74 s / 16.2 s，剩余 ~15.5 s 必须在 native 侧解决。
5. **对 L0 的处置**：G6 保持 FAIL 的事实不变，但结论从"机制层无望"改为"**native 侧工作量待攻**"；L0 可按功能达标收口，G6 随 D2-c 进 L1。

## 6. 教训

- **"跨界贵"必须用空实现量，不能靠推断**：实测 FFI 边界 20 ns、Java 编排 132 ns，而 4 KB 拷贝一项就 108 ns —— 若按直觉先砍 FFI，方向会完全错。
- **拷贝是拷贝**：critical 与否、堆段还是 native 段，4 KB 拷贝都 ≈108 ns；要省它只能不拷（下沉 native 或共享内存）。
- **A−B ≈ 0** 说明 `AtomicLong` 计数不是问题，不必为它设计无锁方案。