# L0 D2-b 性能优化结果（两轮）

> **口径注（2026-11-27 文档治理）**：本文记录 D2-b 两轮优化的**实测结果**，数字有效。但其中几处**推论已被后续 DA 取代**：「剩余成本是 native 侧真实工作/缓存 I/O」被 DA37/DA42 修正、「批量 ABI / 零拷贝是唯一出路」被 DA45 否决（原型实测逐条 124–135 ns 已达标）、「决策点交用户」已由 DA46 裁决。详见 §4/§5 行内注记与 `docs/programdb/archive/L0-PERF-ARCHIVE.md`。

对象：native BufferMgr 数据面（`NativeBufferMgrBackend` ⇄ `ghidra_native.dll`）。
工作负载：`WinHelloCPP.exe`（110,592 B）导入 + 全量分析，每轮全新项目目录，`-Xmx2g`。
测量方式：交替运行（OFF/ON 交替，避免机器漂移），ON 侧读 `[L0] nativeBufferMgr downcalls=` 计数。

## 0. 一句话结论

两轮廉价优化把 native 相对纯 Java 的开销从 **+30.9 s（+76%）** 压到 **+16.2 s（+38.5%）**，downcall 次数 **−50.1%**、每次 downcall 成本 **−12%**；**仍未达到 G6 的 ≤+5%（也未达到本轮 ≤+25% 的中间目标）**。剩余成本已不在"句柄锁 + 拷贝"这一层：Rust 侧查表+锁 161 ns/次、4 KB 拷贝 61 ns/次，合计远小于实测 2.84 µs/次。~~要继续收窄必须动架构（批量 ABI / 零拷贝）或 `.gbf` 缓存文件 I/O~~ → **已被 DA37/DA45 取代**：缓存 I/O 被 DA37 否决，批量 ABI 被 DA45 原型实测否决（逐条 124–135 ns 已达标）；DA46 最终裁决 L0 的 G6 记 FAIL 不再修，迁到 L1。

## 1. 三轮数字（同一机器、同一工作负载）

| 阶段 | ON 均值 | OFF 均值 | 净增 | downcalls | µs/downcall |
|---|---|---|---|---|---|
| 优化前（干净基线） | 71.5 s（单跑） | 40.6 s | **+30.9 s（+76%）** | 11,451,624 | 2.70 |
| 第一轮 O1+O2+O3（Java） | 59.0 s（57.4/59.5/60.0） | 40.6 s | **+18.4 s（+45%）** | ~5,718,000 | 3.22 |
| 第二轮 O4+O5（Rust） | **58.37 s（57.8/58.4/58.9）** | **42.15 s（41.7/42.6）** | **+16.2 s（+38.5%）** | ~5,717,000 | **2.84** |

> 注明两处口径差异：①`PERF-ATTRIBUTION.md` 里的 **+89%（80.8 s）** 是在 ON #1 上带 `-XX:StartFlightRecording` 跑出来的，JFR 放大了绝对值；干净基线是 71.5 s。②第一轮之后 µs/downcall 反而升高（2.70→3.22）是"次数减半而总时长没同比减半"的算术结果，不是某处变慢；第二轮把它降到 2.84。

## 2. 第一轮（O1+O2+O3，Java 侧，提交 `372dd2f75c`）

只改 `Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java`（+358/−99）；`BufferMgr.java` 零改动，锁与错误文案逐字不变。

- **O1 精确绑定**：热路径导出（`get/create/release buffer`、所有 `(i64,ptr)` 出参调用）改走精确类型的 `MethodHandle.invokeExact` 包装（12–14 ns），替代通用 `invokeWithArguments`（138–195 ns）；冷门导出保留通用路径。
- **O2 复用平面**：`ThreadLocal<Scratch>` 持有 1 个 confined `Arena` + 只增不减的数据平面 + 可复用出参平面，每次缓冲操作从 4 次分配降到 0；线程私有，因此 G8 并发门禁不受影响。
- **O3 尺寸缓存**：每句柄缓存 `bufferSize`（`open` 时填、`close/dispose` 时丢、新增 `refreshBufferSize()` 逃生口），`get/create/release` 不再各发一次 `gn_bmgr_get_buffer_size` → **每取放 4 次 downcall 变 2 次**。

门禁：`CONC RESULT: PASS 0`（java+native）、`DUAL RESULT: PASS 0`（java+native）、`BufferMgrTest` 9/0 + `LocalBufferFileTest` 3/0 两模式绿、导出 JSON 与 OFF 逐字节相同（629,646 B，sha256 `FA9721542076F70C…`）。

工具坑：Gradle CLI 的 `-Dghidra.db.nativeBufferMgr.enabled=true` **不会传给 fork 的测试 JVM**（`gradle/javaTestProject.gradle` 固定 `jvmArgs`），必须用 init 脚本 `systemProperty(...)` 并加 `--rerun`。

## 3. 第二轮（O4+O5，Rust 侧）

只改 `native/ghidra-native/src/db/{bmgr.rs,ffi_bmgr.rs}`（+262/−56）；**C ABI、`ghidra_native_db.h`、`GN_ABI_VERSION`、Java 全部零改动**。

- **O4 去掉重复拷贝**：`gn_bmgr_release_buffer` 不再 `to_vec()`，直接把调用方平面 `&[u8]` 借给内核；新增 `Bm::copy_buffer_into` / `create_buffer_into` 让 `get/create` 一次拷进调用方平面；`cache_write` 不再克隆平面；`Bm` 增加平面池（`MAX_POOLED_PLANES=8`，`dispose` 清空），稳态取放零分配。一次"取+放"循环的净拷贝 **3 次 → 2 次**。
- **O5 把全局句柄表锁移出排他路径**：`HANDLES` 从 `Mutex<HashMap>` 改为 `RwLock<Table{ next_index, slots: Vec<Slot> }>`，**每次 downcall 只取共享读锁**做代号校验 + `Arc::clone`，写锁只在 insert/close/dispose；被 dispose 的槽保留为墓碑，索引与代号映射稳定、旧句柄不会复活。锁序不变：表读锁 → 校验 → `Arc::clone` → **放表锁** → 每句柄 Mutex → 函数体。并发调用仍在每句柄 Mutex 上排队（G8 不变）。
- 有意保留：空缓冲路径仍把（Java 侧已清零的）平面拷进管理器——若跳过就会把复用平面里的陈旧字节留在 `.gbf` 里。

门禁：`cargo test --lib` **88 passed**（新增 2 个：`second_call_on_one_handle_waits_for_the_first` 证明排队而非报错、`lookup_rejects_stale_and_closed_handles_with_their_abi_codes` 钉死 `-100`/`-3`）；`cargo build --release` exit 0；`RESULT: CONSISTENT`（DLL 374,272 B sha256 `229ce0890f482702c8110f70512b6db9f406cd42a52c0cd7429b23be6c5d735f` = props = jar）；`CONC`/`DUAL` 双模式 `PASS 0`；导出 629,646 B / `FA9721542076F70C…` 与第一轮及优化前逐字节相同；G2-sem 8/8、G3 8/8。

## 4. 剩余 +16.2 s 花在哪（实测，非推测）

一次性插桩（已完整移除，`grep -c 'TEMPORARY|BMSTAT|STAT_|tmp_bench'` = 0）得到同一工作负载的操作构成：

```
[BMSTAT] get=2856194 release=2857686 cache_writes=665 cache_reads=2856378
[L0] nativeBufferMgr downcalls=5715477
```

- ~~磁盘缓存**写**只有 665 次，**读**却有 2.86 M 次~~ —— **这行已被 DA37 推翻**：`cache_reads=2856378` 是插桩点放错（与 `get=2856194` 几乎相同，说明计数器装在每-get 路径上，不是 `cf.get_buffer`）。按同一位置正确插桩后，**native 每次运行只读 27 次**（0.67–0.74 ms），Java 读 3,975 次（103–106 ms）。
- Rust 侧微基准（调试构建，随后移除）：**查表+加锁 161 ns/次**、**额外 4 KB 拷贝 61 ns/次** ⇒ 句柄/锁/拷贝三者合计仍远小于实测 **2.84 µs/downcall**。
- 因此剩下的 2.84 µs 曾被判为"每次 downcall 的固定开销（Java 胶水 + FFI 边界 + 句柄表）"——**该表述已被 DA38 修正**：JMH 空 downcall 实测 FFI 边界仅 ~20 ns、Java 编排 132 ns（4 KB 拷贝占 108 ns），合计 <0.14 µs；~~约 2.71 µs/downcall（≈15.0 s）是 native 侧真实工作（handle 表 + per-handle `Mutex` + 缓存/文件 I/O）~~ → **该表述已被 DA37/DA42 取代**：DA37 排除缓存/文件 I/O；DA42 把 2.5 µs 完整归因（98.9%，残差 0.21 s），最大单项是 4 KB 冷拷贝 1,805 ns，另有约 1.26 µs 每次调用固定成本（FFI 187 + Java 胶水 912 + Rust 句柄/锁 161）。DA44 实测固定成本可压到 0.65 µs，DA45 实测记录级含编解码 124–135 ns。

**结论：仅靠对 Rust 句柄/拷贝做微优化已到收益递减；`.gbf` 缓存 I/O 缓冲已被 DA37 否决**（native 读次数比 Java 少 147 倍，`savable ≈ −0.1 s`）。~~继续压只剩：1. 批量 ABI / 零拷贝（唯一有希望接近 ≤+5% 的方向）；2. Java 胶水层再压~~ → **已被 DA44/DA45 取代**：Java 胶水实测可压到 286 ns（固定成本 0.65 µs < 0.78 µs 预算），记录级含编解码实测 124–135 ns，**逐条已达标、批量 ABI 无必要**（DA45）。

## 5. 判定

- **G6 仍为 FAIL**（+38.5%，目标 ≤+5%）。D2-b 的价值是证明了"廉价优化能拿到 −40% 开销、−50% downcall"，D2-b 的对照测量（DA37）进一步证明**缓存行为不是原因、继续微优化无法达门**。
- ~~决策点交用户：进入 D2-c／降级／推到 L1~~ → **已由 DA46 裁决**：L0 的 G6 记 FAIL 已知、不再修，结论写成"buffer 级过边界的形状注定是负收益，+38.5%"；生产 native 开关默认关闭；L0 按功能达标收口；**G6 硬门禁原样迁到 L1**（≤+5% ⇒ ≤+2.1 s，导入+打开双周期）。DA38/DA44/DA45 已证明机制层与记录级均可达标，故不能以"FFI 不可行"盖棺。

## 6. 产物

- 提交：`372dd2f75c`（第一轮 O1+O2+O3）、本轮（O4+O5）、`372dd2f75c` 之前为 `cf5b25c59c`（并发修复 DA35）。
- 计划与证据：`docs/programdb/design/l0-perf-opt-plan.md`、`docs/programdb/PERF-ATTRIBUTION.md`（原始归因）、本文档。
- 驱动与脚本：`docs/programdb/tools/BufferMgrConcurrencyTest.java`、`BufferMgrDualModeTest.java`、`compare-db.ps1`、`ExportStateScript.java`；E2E 脚本 `%TEMP%\e2e-db45-run.ps1`。