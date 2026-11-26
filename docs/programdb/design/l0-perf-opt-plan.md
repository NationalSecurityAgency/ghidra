# L0 性能优化计划（D2-b：先做一轮廉价优化再复测）

日期：2026-11-27
依据：`docs/programdb/PERF-ATTRIBUTION.md`（+89% 归因、逐组件微基准）
用户决策：**D2-b**（先做确定收益的优化；批量/零拷贝 ABI 留待 D2-c）
约束：m02449/m06219（协调者只写文档/派发/核验，产品代码由 subagent 落地）、m06651/m06654（subagent 耗尽只在原 agent 续）、m08505（保持 1–2 subagent）

## 0. 目标与预期

| 项 | 当前 | 目标（本轮） |
|---|---|---|
| 同负载墙钟退化 | +89%（42.7 s → 80.8 s） | **+20% 以内**（乐观 +10%） |
| 每 buffer 取放净成本 | ≈ 13.3 µs | **≤ 4 µs** |
| 每次操作 downcall 数 | 4（get 2 + release 2） | **2**（各 1） |
| 每操作 native 内存分配 | 4 × 4 KB arena | **0（复用）** |

**明确不做**：不改 Rust 的存储语义、不改 `.gbf` 格式、不改 ABI 版本号（`0x0001_0000` 不变）、不引入批量 API（那是 D2-c）。**若本轮只到 +20% 左右，就如实记录并把批量/零拷贝 ABI 作为 L1 的必选项提交给用户**。

## 1. 优化项（按性价比排序，逐项可独立回退）

### O1 — 精确绑定 MethodHandle，走 `invokeExact`（预期最大单项收益）

- 现状：`NativeBufferMgrBackend.java:1076-1084` 的 `i32(MethodHandle, Object...)` → `h.invokeWithArguments(args)`；微基准 138–195 ns/次（精确绑定仅 12–14 ns）。
- 改法：为每个导出按 `MethodType` 生成专用 call site（`invokeExact` 的静态签名调用），热路径（`getBuffer` / `releaseBuffer` / `put`）全部走精确形态；仅保留 varargs 通道给冷路径。
- 预期：每操作 4 次调用省 ≈ 4 × 180 ns ≈ **0.7 µs**（13.3 µs 的 5%）；配合 O2/O3 才有意义，但它是后面的前提（复用指针不再需要每次装箱）。

### O2 — 复用 4 KB 平面与 Arena（去掉每调用分配）

- 现状：`NativeBufferMgrBackend.getBufferPass`（`:1003-1034`）每次 `Arena.ofConfined()` + `allocate(4096)`；`releaseBuffer`（`:713-738`）同样。OPEN 运行有 294 次 young GC。
- 改法：每个 `NativeBufferMgrBackend` 实例持有**一个**长生命周期 `Arena.ofShared()` + 一个 `MAX_BUFFER_SIZE`（65536）大小的可复用段；或用 `Arena.ofConfined()` 但按线程 ThreadLocal 缓存 + 显式 `close()` 时统一释放。段内容每次调用前不需要清零（native 只读入参）。
- 预期：每操作 4 × 185–290 ns ≈ **1.0 µs** 直接归零，并且 GC 压力基本消失（当前 294 次 young GC 对 80 s 运行的贡献可能数秒）。

### O3 — 删掉每次 get/release 的冗余 `getBufferSize` downcall

- 现状：`getBuffer`（`:648-662`）先 `getBufferSize` 再 `getBufferPass`；`releaseBuffer` 同理。buffer size 对同一 manager 是常量。
- 改法：句柄创建时缓存 `bufferSize`，热路径不再调用；只在句柄建立/重开时读一次。
- 预期：downcall 从 4 次/操作 → **2 次**，等于把 O1+O2 的收益再乘一次；同时删掉约一半的 11.48 M 调用。

### O4 — Rust 侧去掉重复拷贝

- 现状：`gn_bmgr_release_buffer`（`ffi_bfile.rs:481-509` 类似位置）先 `slice::from_raw_parts(...).to_vec()`，随后 `bmgr.rs:1095-1104` 又 `data.to_vec()`；`get_buffer` 路径 `take_from_cache` 也会克隆。
- 改法：让 `release_*_buffer` 接受 `&[u8]`/`Vec<u8>` 一次所有权转移（`Vec::from_raw_parts` 不合法时退化为单次 `to_vec`），删除第二份克隆；`get_buffer` 用 `std::mem::take` 或直接 `copy_from_slice` 到出参，避免中间 Vec。
- 预期：每操作省 1–2 次 4 KB 拷贝（每次 ≈ 400 ns）≈ **0.4–0.8 µs**。

### O5 — 降低全局锁竞争（只在数据表明必要）

- 现状：`ffi_bmgr.rs` 的 `HANDLES` 全局 `Mutex` 每调用两次（`:146-195`，`take_bm`/`put_bm`）。
- 改法：句柄表改为 `RwLock` + 读多写少路径，或按 slot 分片（sharded）降低争用。
- 前置：**先用 JFR 的 monitor 事件确认锁竞争真的存在**（当前只有 ExecutionSample，看不到 block）。若看不到竞争，跳过此项，不要凭直觉改。

## 2. 验收门禁（顺序执行，任一项失败即回退）

| # | 门禁 | 命令 / 判据 |
|---|---|---|
| P-1 | Rust 单测 | `cd native\ghidra-native; cargo test --lib` → 81 passed / 0 failed |
| P-2 | 一致性 | `native\ghidra-native\tools\verify-native-consistency.ps1` → `RESULT: CONSISTENT`（dll = props = DB.jar） |
| P-3 | `:DB` 全量 | `:DB:test -I %TEMP%\g4\native.init.gradle` → 320 tests / 0 fail / 0 err（G1 不得退化） |
| P-4 | 双模式对拍 | `BufferMgrDualModeTest`（java 与 native 两模式）→ 均 `DUAL RESULT: PASS 0` |
| P-5 | 端到端语义 | `%TEMP%\e2e-db4-run.ps1` 三步（on/off/jread）→ G2-sem 8/8 + G3 8/8 |
| P-6 | G7 双断言 | P1：`L0 native … ACTIVE` + downcalls > 0；P2：`bfile.rs` 扰动仍使导出变化（探针验完必须删净） |
| P-7 | 性能复测 | `%TEMP%\perf5-run.ps1` 交替四跑（OFF→ON→OFF→ON）→ 记录均值与退化百分比；与 42.7 s / 80.8 s 基线对比 |

## 3. 执行切分（两个 subagent，串行，避免同文件并发写）

- **第一轮（单 agent，串行）**：O1 + O2 + O3 全部在 Java 侧（`NativeBufferMgrBackend.java` 为主 + `BufferMgr.java` 的 `releaseBuffer`/`getBuffer` 门面段）。理由：这三项改的是同一批调用点，分开做会互相冲突。
- **第二轮（单 agent）**：O4（纯 Rust，`ffi_bmgr.rs` + `bmgr.rs`）。与第一轮文件不重叠，但**必须等第一轮落地并复测完**，否则性能数字无法归因到单项。
- **O5 只在证据支持时做**。

## 4. 风险

| 风险 | 说明 | 缓解 |
|---|---|---|
| R1 | 复用 Arena 后若某次调用抛异常，残留段可能被下一次误用 | 复用段只作为**出参/入参缓冲**，每次调用前不假设内容；异常路径不读取段内容 |
| R2 | `invokeExact` 绑定错签名 → `WrongMethodTypeException` 在运行时才炸 | 每个绑定在 `tryLoad` 阶段做一次 `assert` 式自检（用固定小参数调用一次 ABI 探针函数） |
| R3 | Rust 去掉拷贝后引入别名/UB | 用 `cargo test` 覆盖 + `--release` 下跑 P-3/P-5；不接受 `unsafe` 扩大 |
| R4 | 测量噪声导致"看似变快" | 一律交替四跑取均值，单跑数字不出结论（G4 假绿教训） |
| R5 | 本轮做到 +10–20% 仍达不到 ≤5% | 明确把"批量/零拷贝 ABI"列为 L1 必选项写入 `MVP-ACCEPTANCE.md` §6，不粉饰 |

## 5. 交付物

- 代码提交（subagent 落地，协调者核验）+ 每项优化的"改前/改后"微基准数字（`%TEMP%\perf5\OpCost.java` 扩展）。
- `docs/programdb/PERF-OPT-RESULT.md`：七道门禁结果表 + 四跑墙钟表 + 与 `PERF-ATTRIBUTION.md` 的对比 + 剩余差距归因 + 对 D2-c 的建议。
- `decision-log.md` 追加 **DA35**；`MVP-ACCEPTANCE.md` §6 更新 G6 判定（若仍 >5%，记为"经优化后仍不达标，需 D2-c"）。