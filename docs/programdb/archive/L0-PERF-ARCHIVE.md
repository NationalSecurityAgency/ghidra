# L0 性能优化全归档（D2-b 全过程 → L1 输入）

日期：2026-11-27
性质：**归档**。原始文件保留在原位（`docs/programdb/`、`docs/programdb/design/`），本文是它们的索引 + 完整过程链 + 结论与教训汇总，供 L1 阶段直接引用。
覆盖区间：DA33（G6 首次判 FAIL）→ DA34 → DA35 → DA36（D2-b 两轮）→ DA37（cache-miss 对照）→ DA38（JMH 空 downcall 下限）。

> ## ⚠️ 历史归档：结论已被 DA42 / DA45 / DA46 取代
>
> 本文件是 D2-b 过程归档，**正文数字与过程记录保留不改写**。但下列结论已作废，**L1 不得再引用本文件作为决策依据**：
>
> - **DA42**：增量成本 98.9% 已归因（残差 0.21 s）；`get` 4,124 ns 分解：Rust 997 / FFI 187 / Java 胶水 912 / `new DataBuffer(plane.clone())` 4 KB 1805 / 其它 122 / 残差 51（ns）。本文 §0 "机制层不是瓶颈"的定性仍成立，但"~2.71 µs/downcall 全是 native 真实工作"的粒度已被替换。
> - **DA43**：DA42 的"逐条不可行"只是**上限结论**，已开实验 1/2。
> - **DA44**：实验 1 固定成本 0.65 µs < 0.78 µs 硬预算（硬预算 = 2.1 s，不是 1.47 s）。
> - **DA45**：实验 2 记录级含编解码 124–135 ns/次 ⇒ **L1 定案：逐条记录级 + 迭代器创建时带回第一页；不做批量 ABI；不上移 manager/adapter**。本文 §7/§8 里"优先攻 native 大粒度 / D2-c 批量 / 零拷贝"的方向**已被否决或降级**。
> - **DA46**：用户裁决 —— L0 的 G6 记 FAIL、已知不再修（"buffer 级过边界的形状注定是负收益，+38.5%"）；生产 native 开关默认关闭；L0 按功能达标收口；**L1 的 G6 原样迁来作硬门禁**（同配方端到端墙钟 ≤+5%，基线 42.7 s ⇒ ≤+2.1 s，导入与打开两周期都测）。本文 §2 的"G6 口径待定"已由此关闭。
>
> 权威结论：`docs/programdb/MVP-ACCEPTANCE.md`（§3 / §9）。

---

## 0. 一句话

L0 的 native 存储后端相对纯 Java **慢 +38.5%（+16.2 s）**，G6（建议 ≤+5%）**FAIL**；但机制层不是瓶颈——**FFI 边界仅 ~20 ns/downcall、Java 编排 132 ns**，理论下限比 ≤+5% 门限低 19 倍；**约 2.71 µs/downcall（≈15.0 s）是 native 侧真实工作**，这是 L1 必须攻的部分。

> **已被 DA42/DA43/DA45 取代（见顶部横幅）**：该 2.71 µs 的归因已细化为 `get` 4,124 ns 的 6 段分解（DA42，98.9% 归因），且 L1 定案为**逐条记录级**（DA45：含编解码 124–135 ns/次），"2.71 µs 全是 native 真实工作、L1 必须攻大粒度"的表述不再作为 L1 依据。DA46 另裁定 L0 G6 记 FAIL、不再修，L1 继承同一 G6 作硬门禁（≤+5%，基线 42.7 s ⇒ ≤+2.1 s）。

---

## 1. 时间线

| 阶段 | 决策 | 结论 | 产物 |
|---|---|---|---|
| 步骤 5 验收 | DA33 | G6 首次判 FAIL（+89%，含 JFR 放大） | `MVP-ACCEPTANCE.md`、`PERF-ATTRIBUTION.md` |
| 用户选 D2-b | — | 先做廉价优化再复测；批量/零拷贝留 D2-c | `design/l0-perf-opt-plan.md` |
| 第一轮 O1+O2+O3 | DA36 | Java 侧：+76% → **+45%**（+18.4 s），downcall −50.1% | 提交 `372dd2f75c` |
| 第二轮 O4+O5 | DA36 | Rust 侧：+45% → **+38.5%**（+16.2 s），µs/downcall −12% | 提交 `e06fa44bf0` |
| 用户要求对照 | DA37 | cache miss **不是** native 独有（native 27 次 vs Java 3,975 次），`savable ≈ −0.1 s` | `FLOOR-DOWNCALL-RESULT.md` 前身、`decision-log.md` |
| 用户要求下限实验 | DA38 | 空 downcall：FFI ~20 ns、编排 132 ns、拷贝 108 ns；下限 20 ns/downcall | `FLOOR-DOWNCALL-RESULT.md` |

---

## 2. 测量口径（先读这段，否则数字会被误读）

- 工作负载：`GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`（110,592 B）导入 + 全量分析，每轮全新项目目录，`-Xmx2g`。
- 方式：**OFF/ON 交替**跑（避免机器漂移），ON 侧读 `[L0] nativeBufferMgr downcalls=`。
- **作废数字**：`+89%`（80.8 s）那跑 ON 侧带了 `-XX:StartFlightRecording`，JFR 放大绝对值；干净基线是 **71.5 s / +30.9 s / +76%**。引用性能时必须用干净基线。
- 单跑不出结论（G4 假绿教训），一律多跑取均值。

| 阶段 | ON 均值 | OFF 均值 | 净增 | downcalls | µs/downcall |
|---|---|---|---|---|---|
| 优化前（干净基线） | 71.5 s | 40.6 s | **+30.9 s（+76%）** | 11,451,624 | 2.70 |
| 第一轮 O1+O2+O3 | 59.0 s（57.4/59.5/60.0） | 40.6 s | **+18.4 s（+45%）** | ~5,718,000 | 3.22 |
| 第二轮 O4+O5 | **58.37 s（57.8/58.4/58.9）** | **42.15 s（41.7/42.6）** | **+16.2 s（+38.5%）** | ~5,717,000 | **2.84** |

> 第一轮 µs/downcall 反而升高（2.70→3.22）是"次数减半而总时长没同比减半"的算术结果，不是某处变慢；第二轮降到 2.84。

---

## 3. 归因（原始，DA33 / `PERF-ATTRIBUTION.md`）

- JFR：storage 帧 1.4% → 21.1%，加 foreign 帧共 31.5%，折算 ≈ +24 s on-CPU，与墙钟 +38 s 同向同量级 ⇒ **慢在存储后端自己的调用链**，不是 JVM 整体变慢。
- 单次成本拆解（微基准 `%TEMP%\perf5\OpCost.java`，200 万次 × 4 轮）：

| 组件 | ns/次 |
|---|---|
| downcall（`invokeExact` 精确绑定） | 12–14 |
| downcall（`invokeWithArguments` varargs，生产实际用法） | 138–195 |
| 每次新建 Arena + 4 KB | 185–290 |
| 4 KB 拷贝 Java→native / native→Java | 91 / 89 |
| 4 KB 克隆（Rust `to_vec()` 同构） | 400 |

- 当时结论（后被 DA38 修正）：瓶颈是"跨界调用次数 + 每次固定开销"，不是 Rust 算得慢；要 ≤5% 必须批量/零拷贝 ABI。

---

## 4. D2-b 计划与两轮执行（DA36）

计划：`design/l0-perf-opt-plan.md`（O1–O5、门禁 P-1..P-7、风险 R1–R5）。约束：不改 Rust 存储语义、不改 `.gbf` 格式、不改 ABI 版本（`0x0001_0000`）、不引入批量 API。

### 第一轮 O1+O2+O3（Java，提交 `372dd2f75c`）

只改 `Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java`（+358/−99）；`BufferMgr.java` 零改动，锁与错误文案逐字不变。

- **O1 精确绑定**：热路径导出改 `MethodHandle.invokeExact`（12–14 ns）替代 `invokeWithArguments`（138–195 ns）；冷门导出保留通用路径。
- **O2 复用平面**：`ThreadLocal<Scratch>` 持 1 个 confined `Arena` + 只增不减数据平面 + 可复用出参平面，每操作 4 次分配 → 0；线程私有，G8 并发门禁不受影响。
- **O3 尺寸缓存**：每句柄缓存 `bufferSize`（`open` 填、`close/dispose` 丢、`refreshBufferSize()` 逃生口），每取放 **4 次 downcall → 2 次**。

### 第二轮 O4+O5（Rust，提交 `e06fa44bf0`）

只改 `native/ghidra-native/src/db/{bmgr.rs,ffi_bmgr.rs}`（+262/−56）；**C ABI、`ghidra_native_db.h`、`GN_ABI_VERSION`、Java 全部零改动**。

- **O4 去重复拷贝**：`gn_bmgr_release_buffer` 不再 `to_vec()`，把调用方平面 `&[u8]` 借给内核；新增 `Bm::copy_buffer_into` / `create_buffer_into` 一次拷进调用方平面；`cache_write` 不再克隆；`Bm` 平面池 `MAX_POOLED_PLANES=8`（`dispose` 清空）。一次"取+放"净拷贝 **3 → 2 次**。
- **O5 全局句柄表锁移出排他路径**：`HANDLES` 由 `Mutex<HashMap>` 改 `RwLock<Table{next_index, slots: Vec<Slot>}>`，每 downcall 只取共享读锁做代号校验 + `Arc::clone`，写锁只在 insert/close/dispose；dispose 槽成墓碑，索引/代号稳定、旧句柄不复活。锁序不变：表读锁 → 校验 → `Arc::clone` → 放表锁 → 每句柄 Mutex → 函数体。
- 有意保留：空缓冲路径仍把（Java 侧已清零的）平面拷进管理器——跳过会把复用平面里的陈旧字节留在 `.gbf` 里。

### 门禁（两轮均全绿）

`cargo test --lib` **88 passed**（新增 `second_call_on_one_handle_waits_for_the_first`、`lookup_rejects_stale_and_closed_handles_with_their_abi_codes`）；`RESULT: CONSISTENT` dll=props=jar=`229ce0890f482702c8110f70512b6db9f406cd42a52c0cd7429b23be6c5d735f`（374,272 B）；`CONC`/`DUAL` 双模式 `PASS 0`；导出 629,646 B / `FA9721542076F70C…` 与优化前**逐字节相同**；G2-sem 8/8、G3 8/8；G1 320/0；G4 `NEW_FAILURES=0`。

---

## 5. 剩余成本在哪（实测，非推测）

一次性插桩（已完整移除，`grep -c 'TEMPORARY|BMSTAT|STAT_|tmp_bench'` = 0）：

```
[BMSTAT] get=2856194 release=2857686 cache_writes=665 cache_reads=2856378
[L0] nativeBufferMgr downcalls=5715477
```

- ~~`cache_reads=2.86M` 说明缓存读是瓶颈~~ —— **DA37 推翻**：插桩点放错（与 `get` 几乎同数），正确插桩后 native 每次运行只读 **27 次**（0.67–0.74 ms），Java 读 3,975 次（103–106 ms）。
- Rust 微基准：**查表+加锁 161 ns/次**、**额外 4 KB 拷贝 61 ns/次** ⇒ 句柄/锁/拷贝合计远小于实测 2.84 µs/downcall。

---

## 6. cache-miss 对照（DA37，`decision-log.md`）

| 配置 | 墙钟 | get | hits | misses | writes | µs/读 |
|---|---|---|---|---|---|---|
| Java 4 MiB | 34.83 / 34.72 s | 3,250,589 | 3,245,747 | **3,975** | 1,631 | 26.1–26.7 |
| native 4 MiB | 49.99 / 49.75 s | 2,772,023 | 2,772,129 | **27** | 634 | 24.9–27.4 |
| Java 64 MiB | 34.44 / 34.50 s | — | — | 0 | — | — |
| native 64 MiB | 48.11 / 48.27 s | — | — | 0 | — | — |

- 强制未命中（`-Dcmstat.cache.size=65536`）：native 11.6 µs / Java 17.6 µs ⇒ 取 12–27 µs/读。
- `savable = (27−3975) × ~25 µs = −98.7 ms ≈ −0.1 s`（**负**）⇒ **≤+5% 靠缓存行为不可达**；`.gbf` I/O 缓冲方案否决。
- 64 MiB 那对 native 反而快 1.68 s，无法用 27 次读解释 ⇒ 噪声。
- native 运行内另有 Java 回退 mgr（DA32 import/open 分层）get=536,799 / misses=3,945，已排除在表外。

---

## 7. 空 downcall 下限（DA38，`FLOOR-DOWNCALL-RESULT.md`）

JMH 1.37 / JDK 25.0.5+8 / 1 fork / warmup 3×2 s / measure 5×2 s / AverageTime / ns，中位。被测导出 `gn_floor_empty(i64,i32,u8*,i32*,u8*,u8*)->i32` 与 `gn_bmgr_get_buffer` **签名逐字节相同**、函数体只 `black_box(args); return 0`；临时 DLL 走 `-Dfloor.dll=`，未部署。

| 变式 | 中位 ns/op | ×5.54M |
|---|---|---|
| F 空 Java 方法（编排下限） | 1.0 | 0.006 s |
| H critical + 预绑定 native 平面 | 17.7 | 0.103 s |
| E critical + 预绑定堆段 | 19.8 | 0.110 s |
| **D critical + 每次 `ofArray`（理论下限）** | **21.3** | **0.118 s** |
| C `invokeExact` + Arena 无拷贝 | 25.2 | 0.140 s |
| G E + 4 KB 拷贝 | 128.3 | — |
| B A−`AtomicLong` | 125.7 | — |
| **A 现状** | **132.1** | 0.739 s |

派生：`A−F=132.3`（编排+跨界）、**`D−F=20.25`（下限）**、`A−C=108.14`（**4 KB 拷贝单独成本**）、`G−E=108.52`（critical 下拷贝同样 ≈108 ⇒ 拷贝是拷贝）、`D−E=1.45`（每次 `ofArray`）、`A−B=7.62`（`AtomicLong` 噪声内 ≈0）。

- 门限：`≤+5%` = 2.1 s / 5.54M = **0.38 µs/downcall**；下限 20 ns 比它低 **19 倍**。
- 纠正：`invokeExact` 对 downcall 句柄**没有**每次动态签名检查（编译期静态绑定）；慢路径 `invokeWithArguments` 生产未用。
- 预算式：要 ≤+5%，native 工作需 ≤ ~0.36 µs/downcall 减去 Java 侧 ~0.02–0.14 µs。

---

## 8. 给 L1 的输入（结论）

1. **G6 不能以"机制不可行"盖棺**：机制层 ≤+5% 可达；缺口在 native 侧工作量（≈15.0 s / 2.71 µs per downcall）。**已被 DA46 取代**：用户裁决 G6 记 FAIL、已知不再修；L1 继承同一 G6 作硬门禁（≤+5%，基线 42.7 s ⇒ ≤+2.1 s）。
2. ~~**优先攻 native 侧**：handle 表 + per-handle `Mutex` + 缓存/文件 I/O 的实际工作量；这是唯一还有数量级空间的地方。~~ **已被 DA42/DA43/DA45 取代**：归因细化为 `get` 4,124 ns 六段分解（DA42），"逐条不可行"仅为上限结论（DA43），实验 2 定案**逐条记录级 + 迭代器创建带回第一页**（DA45：124–135 ns/次含编解码）；"优先攻 native 大粒度"不再是 L1 路线。
3. **Java 侧目标 ≤25 ns/downcall**（变式 C：非 critical、Arena 平面、无拷贝）；4 KB 拷贝必须去掉或下沉 native（0.60 s/5.54M）。但抹掉全部 Java 编排只回收 **0.74 s / 16.2 s**。**已被 DA42 修正**：4 KB 拷贝段实测 1805 ns（`new DataBuffer(plane.clone())`），是 `get` 4,124 ns 的最大单项；DA45 定案按记录级逐条处理，不再要求"抹掉全部 Java 编排"。
4. ~~**D2-c 批量/零拷贝 ABI** 仍是把 5.54 M 次调用降一个量级的架构手段（`gn_bmgr_get_buffers(ids[], out_planes[])` / mmap 共享窗口）。~~ **已被 DA45 否决**：L1 定案**不做批量 ABI**、不上移 manager/adapter。
5. **不要再做的**：`.gbf` 缓存 I/O 缓冲（DA37 否决）、`AtomicLong` 无锁化（A−B≈0）、微调句柄锁/拷贝（已收益递减）。（本条仍有效；DA37 的量化对照见 §6。）
6. ~~**G6 口径待定**（用户裁决）：D2-c 进 L1 ／ 降级为只记录 ／ 推到 L1 一起做。~~ **已被 DA46 裁决**：L0 的 G6 记 FAIL、不再修；G6 原样迁到 L1 作硬门禁（同配方端到端墙钟 ≤+5%，基线 42.7 s ⇒ ≤+2.1 s，导入与打开两周期都测）。

---

## 9. 教训（可复用到 L1）

- **"跨界贵"必须用空实现量**：实测 FFI 20 ns、编排 132 ns、拷贝 108 ns；按直觉先砍 FFI 方向会完全错。
- **拷贝是拷贝**：critical 与否、堆段还是 native 段，4 KB 都 ≈108 ns；要省只能不拷。
- **对照实验先于优化**：DA37 用 facade 已有计数器（`JavaBufferMgr:99-100`、`BufferMgr:1466-1507`）免插桩就推翻了"缓存读是瓶颈"。
- **插桩点必须自证**：`cache_reads` 与 `get` 同数量级就是放错位置的信号。
- **JFR 会放大绝对值**：跨方案比必须同条件（无 JFR）交替跑。
- **工具坑**：Gradle CLI 的 `-Dghidra.db.nativeBufferMgr.enabled=true` **不会**传给 fork 的测试 JVM（`gradle/javaTestProject.gradle` 固定 `jvmArgs`），必须用 init 脚本 `systemProperty(...)` + `--rerun`；PowerShell `>` 写 UTF-16 会让 `javac` 报"不可映射字符 (0xFF)"，须 `[System.IO.File]::WriteAllText(..., UTF8Encoding($false))`；`Copy-Item` 保留旧 mtime 会让 cargo 复用旧构建。

---

## 10. 文件索引

| 文件 | 内容 |
|---|---|
| `docs/programdb/PERF-ATTRIBUTION.md` | 原始归因（+89%、JFR 表、微基准、L1 六项建议） |
| `docs/programdb/PERF-ATTRIBUTION-STATUS.md` | 归因期工作日志 |
| `docs/programdb/design/l0-perf-opt-plan.md` | D2-b 计划（O1–O5、P-1..P-7、R1–R5）+ 第一轮回填 |
| `docs/programdb/PERF-OPT-RESULT.md` | 两轮结果（三轮表、门禁、剩余成本、判定） |
| `docs/programdb/FLOOR-DOWNCALL-RESULT.md` | DA38 空 downcall 下限（8 变式、派生、折算、教训） |
| `docs/programdb/decision-log.md` | DA33–DA38 完整条目与状态行 |
| `docs/programdb/MVP-ACCEPTANCE.md` | G0–G8 逐门表（G6 行含 DA37/DA38 口径） |
| `docs/programdb/design/l0-bmgr-concurrency-rust.md`、`l0-bfile-concurrency-rust.md` | DA35 并发设计 |
| `docs/programdb/tools/BufferMgrConcurrencyTest.java`、`BufferMgrDualModeTest.java`、`compare-db.ps1`、`ExportStateScript.java` | 门禁驱动 |
| `%TEMP%\perf5\OpCost.java`、`%TEMP%\jmh-floor\`（`RESULT.md`、`run{1,2,3}.log`） | 微基准与 JMH 原始数据（临时，未入库） |