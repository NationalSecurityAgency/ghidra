# P0 槽位树测量执行方案（只写文档，不跑）

日期：2026-12-02  
性质：**只写文档，不跑测量、不改代码**。等窗口方案 P1 的配对测量结束后照此执行。  
上游：`window-abi-plan.md` §5 P0（给 Java 侧逐记录成本定价）；`consumer-migration-plan.md` §1.3、§6 C0。  
下游：P0 的 slot 树是 `consumer-migration-plan.md` 里 R1–R9 排序与“键迭代占比”的唯一入口数据。

> **并发禁令**：P1 的配对测量还在同一台机器上跑。本方案执行前必须确认没有其他 Ghidra/Java 基准、JFR、打包、编辑器构建在跑；否则两边的数都作废。执行窗口由 P1 结束后单独开。

---

## 0. 目的与两个父数

P0 只回答三件事：

1. **Java 侧逐记录成本**到底占主线程 CPU 多少（窗口方案 P0 的出口：覆盖 ≥95%，子项和与父项差 <5%；若 Java 逐记录合计 <1.0 s → 方向收益不足，停）。
2. 把 12.082 s 的四个分项（native 4.08 / Java 非 native 4.27 / GC 0.83 / 残差 6.85）落到可复核的槽位上；其中 6.85 再拆成 `4.27 Java + 2.58 真未定价`。
3. 算出**键迭代占全部 iterator open 的比例**（按次数和按时间两个口径），供 R1 原型判断是否 ≥20%。

**两个父数，不能混用：**

| 父数 | 值 | 用途 | 来源 |
|---|---:|---|---|
| 主线程 CPU Δ | 8.35 s | P0 覆盖率的分母（≥95%） | 窗口方案 §3.1（ThreadCPULoad）；P0 另用 `getCurrentThreadCpuTime()` 复核 |
| 墙钟 Δ | 12.082 s | 12.08 分项对账的父数 | 窗口方案 §3.1（JFR 慢配对） |

槽位和是**各线程 wall 的求和**，不是关键路径；不要拿槽位总和直接等于 12.082。覆盖率只对主线程 CPU 8.35 负责；墙钟 12.082 只做分项映射与未归因说明。

---

## 1. 采哪些计数器

### 1.1 时间槽（root 级 self，临时 `ResidualDiag`）

槽位命名沿用 task16 的 root 名，避免另立一套。每个槽位记录 `count`、`total_ns`、`self_ns`（`self = total − 子槽 total`）。

| 槽位 | 插点（当前 worktree 行号） | 量什么 | 父槽 |
|---|---|---|---|
| `table.get` | `Table.getRecord(long)` L969 入口/出口；`Table.getRecord(Field)` L995→L1026 | 整个 get root（含 native/Java 分支） | — |
| `native.get` | `NativeTableStorage.get` L906→L946 | native get 分支 | `table.get`（long）/ root（Field） |
| `ffi.get` | `NativeTableStorage.get` 内 `sessionGetH/getH.invokeExact` L916–L921 前后 | downcall + Rust + 返回拷贝 | `native.get` |
| `native.get.self` | Rust `gn_table_get` L474 / `gn_session_get` L490 的 engine 段 | 纯 Rust engine | `ffi.get` |
| `record.decode`（get） | `NativeTableStorage.get` L1034 的 `DBRecordCodec.decode` 前后 | decode + `createRecord` | `native.get` |
| `table.put` | `Table.putRecord` L1255→出口；`putNativeRecord` L1282 | 整个 put root | — |
| `ffi.put` | `NativeTableStorage.put(record, observer)` 内 `sessionPutH/putH.invokeExact` L1291–L1296 前后 | downcall + Rust | `table.put` |
| `native.put.self` | Rust `gn_table_put` L563 / `gn_session_put` L586 的 engine 段 | 纯 Rust engine | `ffi.put` |
| `record.encode` | `NativeTableStorage.put` L1211 的 `DBRecordCodec.encode` 前后 | encode 到 scratch | `table.put` |
| `put.old.upcall` | `NativeTableStorage.oldRecordStub` L930 入口→返回 | Rust→Java upcall 全过程 | `table.put` |
| `put.old.decode` | `oldRecordStub` 内 `DBRecordCodec.decode` L874 前后 | 旧记录 decode | `put.old.upcall` |
| `table.has` | `Table.hasRecord(long)` L911→出口；`hasRecord(Field)` L938 | has root | — |
| `native.has` | `NativeTableStorage.has` L1178 | native has 分支 | `table.has` |
| `ffi.has` | `NativeTableStorage.has` 内 `sessionHasH/hasH.invokeExact` 前后 | downcall + Rust | `native.has` |
| `table.delete` | `Table.deleteRecord(long)` L1420；`deleteNativeRecord` L1478 | delete root | — |
| `ffi.delete` | `NativeTableStorage.delete` L1286 内 downcall 前后 | downcall + Rust | `table.delete` |
| `iter.next` | `NativeRecordIterator.hasNext` L1939 / `next` L1967 入口→出口 | 整个迭代 root | — |
| `iter.first` | `NativeTableStorage.iterator` L1395 的 `openAt` 调用处（或第一次 `hasNext` 触发的 `openAt` L2400） | 每次查询的首次打开 + 首页 | `iter.next` |
| `iter.step` | `NativeRecordIterator.advance` L2168 / `fetchPage` L2586 | 每次步进/换页 | `iter.next` |
| `iter.next.self` | `NativeRecordIterator.next` L1967 / `hasNext` L1939 的 Java 自身 | Java 迭代器自身 | `iter.next` |
| `iter.decode` | `NativeRecordIterator.decode` L2711→`DBRecordCodec.decode` L2712 前后 | 每条记录 decode | `iter.next` |
| `iter.keyopen` | `NativeLongKeyIterator.iterator()` L3243–L3248（首次使用才 open） | 键迭代器打开 | `iter.keyopen` |
| `iter.keynext` | `NativeLongKeyIterator.next` L3261–L3267 | 键迭代器每键：物化 `DBRecord` 再 `getKey` | `iter.keynext` |
| `buffer.get` | `BufferMgr.getBuffer` L708 入口→出口 | Java BufferMgr 取页 | `table.put` / `iter.*` |
| `buffer.release` | `BufferMgr.releaseBuffer` L774 入口→出口 | Java BufferMgr 还页 | `table.put` / `iter.*` |
| `db.close` | `NativeTableStorage.close` / `DBHandle.close` | close/checkpoint | — |
| `getRecordAt` | `NativeTableStorage.getRecordAt` L948；`getRecordAtPage` L1076 | 记录视图路径 | — |

Rust 侧 `native.*.self` 用临时 `gn_diag_take` 一次性取回，不要逐记录回调 Java；插入点只在 `ffi_table.rs` 的：
`gn_table_get` L474、`gn_session_get` L490、`gn_table_put` L563、`gn_session_put` L586、`gn_table_has` L799、`gn_session_has` L805、`gn_table_delete` L836、`gn_session_delete` L849、`gn_table_iter_next_page` L1079、`gn_table_read_window` L1320。

### 1.2 纯计数（不计时）

| 计数器 | 插点 | 含义 |
|---|---|---|
| `iter.open.total` | `NativeTableStorage.iterator` L1395 / `new NativeRecordIterator` L1395 | 全部 native record-iterator 打开 |
| `iter.open.keyonly` | `NativeLongKeyIterator.iterator()` L3243 首次使用 | 键迭代器实际打开（懒打开，只算真正用到的） |
| `iter.created.keyonly` | `Table.longKeyIterator*(...)` L2458/L2479/L2501 | 键迭代器对象创建（意图；与实际打开分开） |
| `iter.created.record` | `Table.iterator*` / `AddressKeyRecordIterator` 构造 | 记录迭代器创建 |
| `iter.records` | `NativeRecordIterator` 交付的 `DBRecord` 数 | 记录迭代交付量 |
| `iter.keynext` | `NativeLongKeyIterator.next` L3261 | 键迭代交付量 |
| `put.root` / `put.indexed` / `put.old.upcall` | `Table.putNativeRecord` L1282 | put 分类计数 |
| `get.root` / `get.field` / `has.root` / `delete.root` | `Table` 对应入口 | 操作计数 |
| `ffi.get/put/has/delete` | `NativeTableStorage` 对应 downcall | FFI 调用次数 |
| `buffer.get/release` | `BufferMgr` L708/L774 | Java Bm 次数 |

**键迭代占比（两个口径）：**

```
count_share = iter.open.keyonly / iter.open.total
time_share  = Δ(iter.keyopen) / Δ(iter.first)
```

- `count_share` 是 `consumer-migration-plan.md` §5.4 第 0b 项的判据（≥20%）。
- `time_share` 用于检查“键迭代虽然次数少、但每次更贵”的反例；两者不一致时，以 `count_share` 决定是否换调用点，以 `time_share` 解释 R1 的可去秒数。
- 不要用 `iter.created.keyonly` 当分母：`NativeLongKeyIterator` 是懒打开，创建了不一定使用；只用 `iter.open.keyonly`。

### 1.3 临时 `ResidualDiag` 的形态

task16 的 `ResidualDiag` 不在当前源码里（是临时插桩）。P0 需要重新加一个**不提交**的临时类：

```java
// db/ResidualDiag.java（临时，不提交）
final class ResidualDiag {
    static boolean on;                  // -Dghidra.db.residualDiag=<dir>
    static void enter(int slot);        // ThreadLocal<ArrayDeque<Long>> push
    static void exit(int slot);         // pop; total += now-start; self = total - children
    static void count(int counter);     // LongAdder
    static void dump(Path dir);         // JVM shutdown hook 或显式调用
}
```

- 槽位用常量 int，父子关系在 dump 时按显式 `parent` 表计算，不靠栈顺序猜。
- `System.nanoTime` 只在 `on=true` 时调用；计时轮必须带 `-Dghidra.db.residualDiag=<dir>`。
- 每个槽位输出 `count / total_ns / self_ns`；空槽也输出（`count=0`），便于对账时确认“没插上”。
- `dump` 用一次性文件写，不在热路径写盘。

---

## 2. 插在哪里：Java/Rust 两层的边界

### 2.1 Java 侧

- **root 槽**只包公开入口：`Table.getRecord*`、`putRecord`、`hasRecord*`、`deleteRecord*`、`longKeyIterator*`、`NativeTableStorage.iterator`。
- **子槽**包 native 分支与编解码：`NativeTableStorage.get/put/has/delete`、`DBRecordCodec.encode/decode`、`BufferMgr.getBuffer/releaseBuffer`、`NativeRecordIterator.*`。
- **upcall 单独成槽**：`put.old.upcall` 必须包住 `oldRecordStub` 整个方法体，`put.old.decode` 只包 `DBRecordCodec.decode`；这样能区分“upcall 跳板成本”和“旧记录解码成本”。
- **懒打开**：`iter.first` 插在 `NativeTableStorage.iterator` L1391 的 `openAt` 调用处；如果打开发生在 `NativeLongKeyIterator.iterator()` L3243 的首次 `storage.iterator(...)`，让 `iter.first` 与 `iter.keyopen` 同时命中（父 `iter.first`，子 `iter.keyopen`），不要重复计时。
- **不要插**：`Table.getRecord(Field)` 的 Java 分支如果只是转调 `getRecord(long)`，只在 `getRecord(long)` 计时，避免父子重复；`getRecord(Field)` 只在 native 分支直接计 `native.get`。

### 2.2 Rust 侧

- 只在 `gn_table_*`/`gn_session_*` 的 engine 段加一对 `Instant::now()`，结果累加到全局 `AtomicU64`；不要 per-record 回调 Java。
- `gn_table_iter_next_page` / `gn_table_read_window` 的计时包住“页解析 + body 拷贝”，不包 FFI 包装。
- `gn_diag_take(out: *mut GnDiag)` 在运行结束时由 Java 调一次；`GnDiag` 固定字段：`get_self_ns/put_self_ns/has_self_ns/delete_self_ns/iter_page_ns/iter_window_ns` + 对应 count。
- 临时 Rust 计时不要进产品构建；P0 结束后删除。

### 2.3 明确不采的

- 不采 JIT 编译线程的 CPU（用进程 CPU/ThreadCPULoad 单独看，槽位树不承担）。
- 不采 GC 暂停（用 `-Xlog:gc*` 单独一轮）。
- 不采非主线程的分析线程（除非要解释 12.082 的未归因；那属于另一张表，不混进 P0 的 8.35 覆盖）。
- 不采 `System.nanoTime` 之外的 wall（避免时钟源混用）。

---

## 3. 输出格式

目录：`docs/programdb/evidence/l1-btree/g6/p0-slot-tree/`（原始产物）；汇总写入 `report.md`。

### 3.1 `slots.jsonl`（一行一个 run×slot）

```json
{"run":"p0-on-01","pair":1,"mode":"ON","slot":"ffi.put","parent":"table.put","depth":2,"count":254165,"total_ns":1533700000,"self_ns":1533700000,"thread":"main","unit":"ns"}
```

必填字段：`run, pair, mode, slot, parent, depth, count, total_ns, self_ns, thread, unit`。  
`self_ns` 对 root 槽是 `total − 子槽 total`；对叶子槽等于 `total_ns`。

### 3.2 `counters.jsonl`

```json
{"run":"p0-on-01","pair":1,"mode":"ON","counter":"iter.open.total","value":532733}
```

### 3.3 `meta.json`

```json
{
  "run": "p0-on-01", "pair": 1, "mode": "ON",
  "wall_s": 47.466,
  "main_thread_cpu_s": 0.0,
  "gc_pause_s": 0.0,
  "jvm_args": ["-Xmx2g", "-Dghidra.db.residualDiag=..."],
  "config": {"windowRead": true, "session": false, "recordView": false, "txnPin": false},
  "build_sha256": "...",
  "corpus": "WinHelloCPP.exe", "corpus_sha256": "7A98...8202",
  "started": "2026-12-02T...", "ended": "2026-12-02T..."
}
```

`main_thread_cpu_s` 用 `com.sun.management.OperatingSystemMXBean.getCurrentThreadCpuTime()` 在运行前后取差；`gc_pause_s` 只在带 `-Xlog:gc*` 的单独一轮填，计时轮填 0。

### 3.4 `reconcile.md`（脚本生成，不手写）

必须包含四张表：

1. **OFF/ON/Δ**：每个 root 槽的 `count/total/self`，按 task16 §3 的格式。
2. **覆盖**：`sum(slot Δ) / 8.35`；每个 root 的 `子项和 / 父项`（<5%）。
3. **12.08 映射**：`native / Java / GC / 其它命名 / 残差` 五行，带来源与容差。
4. **键迭代占比**：`iter.open.keyonly / iter.open.total`（count）与 `iter.keyopen / iter.first`（time），以及目标调用点的分项（可选）。

### 3.5 `slot_rootself.csv`

root 槽 ×（OFF, ON, Δ, Δ/10.67）矩阵，供回归和报告直接引用。

---

## 4. 怎么和 12.08 的分项对账

### 4.1 两条对账线

**线 A：主线程 CPU 覆盖（P0 出口）**

```
parent_A = 8.35 s            （窗口方案 §3.1 ThreadCPULoad；P0 用 getCurrentThreadCpuTime 复核）
child_A  = Σ Δ(所有主线程槽位)
要求：child_A / parent_A ≥ 95%
      每个 root 的 |Σ 子槽 − root| / root < 5%（双向，防重复计时）
```

不满足时：不写“覆盖 95%”，把缺口列成 `unattributed_A`，并说明是哪个 root 的哪一段没插上。

**线 B：12.08 墙钟分项（只做映射，不做覆盖）**

```
native   = Σ Δ(native.*.self)                目标 4.08（JFR native 桶）；槽位和可能因重叠略高，报告差值，不硬压
java     = Σ Δ(java 槽：decode/encode/glue/iter.self/buffer)   目标 ≤4.27
gc       = GC 日志暂停 Δ                     目标 0.83
other    = 其它命名项                        目标 0.32（P0 必须命名；命名不了就写 unidentified）
residual = 12.082 − native − java − gc − other   目标 6.85
           其中 Java 非 native 4.27 + 真未定价 2.58（仅在槽位确认 4.27 后拆）
```

关键约束：

- **不要**要求 `child_A = 12.082`；主线程 CPU 只占墙钟的一部分，JIT/GC/其他线程/IO 不在里面。
- **不要**把 `java` 槽位当成 4.27 的全部：4.27 是 ThreadCPULoad 的 Java 非 native 总量，槽位树只覆盖存储路径；差额是“其它 Java 分析工作”，要单列，不能硬塞进存储槽。
- **不要**把 `6.85` 直接乘比例；它已闭式为 `12.082−0.32−4.08−0.83`，并且 `4.27` 在其中。P0 只确认这个闭式是否成立，不重新定义。
- 如果 `other 0.32` 无法命名：保留 `unidentified`，并从可动池里扣掉；不要把它归到 Java 或 native 里凑数。

### 4.2 槽位到 12.08 的映射表（执行时逐行填）

| 12.08 项 | 目标值 | 槽位来源 | 允许误差 | 备注 |
|---|---:|---|---:|---|
| native | 4.08 | `native.get/put/has/delete.self` + `iter_page/window` | 报告差值 | JFR native 桶；子桶有重叠，不硬压 |
| Java 非 native（存储路径） | ≤4.27 | `record.decode/encode`、`native.*` 的 Java 胶水、`iter.next.self`、`buffer.*`、`put.old.*` | 不设下限 | 只覆盖存储路径；差额单列 |
| GC | 0.83 | `-Xlog:gc*` 暂停总和 | ±0.1 s | 单独一轮 |
| 其它命名 | 0.32 | 待命名（以 P0 实测为准；候选：`db.close`、commit、javaBm） | — | 命名不了写 unidentified |
| 残差 | 6.85 | `12.082 − 上四项` | — | 含 4.27 Java + 2.58 未定价 |

### 4.3 对账不平时怎么写

- 先查“空槽”：`count=0` 的槽位是否真的没走到；有没有父子重复计时。
- 再查“口径”：`getRecord(Field)` vs `getRecord(long)`、懒打开、upcall 是否被重复计入。
- 最后才查“未归因”：把缺口写成 `unattributed_A/B`，给出绝对值，不写百分比结论。
- **不允许**为了闭合而调低容差、合并槽位或把缺口塞进 `6.85`。

---

## 5. 键迭代占比怎么算

### 5.1 分母

`iter.open.total` = `NativeTableStorage.iterator` L1395 的入口次数（所有 native record-iterator 打开）。

### 5.2 分子

`iter.open.keyonly` = `NativeLongKeyIterator.iterator()` L3243 首次使用、真正调用 `storage.iterator(...)` 的次数。

注意：

- `Table.longKeyIterator*` 创建对象时**不打开**（懒打开，见 `NativeLongKeyIterator` 注释 L3237–L3242）；所以不能拿创建数当分子。
- `iter.open.keyonly` 必须插在 `NativeLongKeyIterator.iterator()` 的 `iterator == null` 分支里，且只在真正调用 `storage.iterator` 时 +1。
- 如果 `longKeyIterator` 创建后从未 `hasNext/next`，它不会进分子，也不会进 `iter.open.total`；这正确反映“没有真正打开”。

### 5.3 比例

```
count_share = iter.open.keyonly / iter.open.total
time_share  = Δ(iter.keyopen) / Δ(iter.first)
```

- 目标调用点分项（可选）：在 `AddressKeyIterator` 的 7 处 `table.longKeyIterator`（L167/179/191/204/223/273/303）和 `AddressKeyRecordIterator` 的 `table.iterator` 调用处，用线程局部 tag 计数；tag 只在 P0 临时启用。
- 判据：`count_share ≥ 20%` 才保留 R1 原型的收益上限；否则换调用点或停（`consumer-migration-plan.md` §5.5 第 4 条）。
- 报告必须同时给 `count_share` 和 `time_share`；只给一个都算不完整。

---

## 6. 执行顺序（P1 结束后照此跑）

| 步骤 | 动作 | 产物/出口 |
|---:|---|---|
| 1 | 确认 P1 配对测量已结束；无其他 Ghidra/Java/编辑器/打包进程；记录 `Get-Process` 与显存/CPU | 空闲快照 |
| 2 | 打临时 diag 包（`ResidualDiag` + Rust `gn_diag_take`），**不提交**；记录 build SHA | diag JAR/DLL |
| 3 | 1 对 warmup（OFF/ON），丢弃 | 只用于预热 |
| 4 | 5 对交替 OFF/ON（同语料、同 JVM 参数、无 JFR），每对间隔 10 s | `slots.jsonl`、`counters.jsonl`、`meta.json` |
| 5 | 单独一轮 JFR：`jdk.ThreadCPULoad` + `jdk.ObjectAllocationSample`（不作墙钟） | `threadcpu.jsonl`、`alloc.jsonl` |
| 6 | 单独一轮 GC：`-Xlog:gc*`（不作槽位） | `gc.log` |
| 7 | 跑 `reconcile` 脚本 | `reconcile.md`、`slot_rootself.csv` |
| 8 | 写 `report.md`：覆盖、映射、键占比、未归因、结论 | P0 报告 |

**为什么分开跑：** JFR 会失真（task16 §2 的 JFR 轮墙钟不作数）；GC 日志会改变时序；diag 的 `nanoTime` 会把 ON 抬高约 1 s。三者不能塞进同一轮墙钟。

**配对次数：** 窗口方案 §4.1 要求每模式 ≥5 次；P0 用 5 对。若 OFF 极差 > Δ 的 10%，加到 7 对并报告；不要用单对点估计。

---

## 7. 停车条件与证伪

1. **Java 侧逐记录合计 <1.0 s** → 停（窗口方案 P0 证伪）；方向收益不足，不再进入 P1/P3。
2. **覆盖 <95% 或任一 root 的子项和/父项差 >5%** → 不写秒数，列 `unattributed`；先补插点或拆槽位，不得硬凑。
3. **键迭代占比 <20%** → 换调用点或停；R1 的 1.4–2.9 s 上限不成立。
4. **`other 0.32` 命名失败** → 保留 `unidentified`，从可动池扣掉；不得归入 Java/native。
5. **任何槽位改变了语义**（例如为了计时提前触发懒打开）→ 停；P0 只观察，不改变打开时机。
6. **diag 把 ON 抬高超过 Δ 的 10%** → 槽位只作相对分解，不用于墙钟；墙钟另跑干净轮。
7. **发现 P1 仍在跑 / 有并发基准** → 立即停，等窗口；不重试、不“跑一半看看”。

---

## 8. 交付清单

- `docs/programdb/evidence/l1-btree/g6/p0-slot-tree/report.md`
- `.../slots.jsonl`、`.../counters.jsonl`、`.../meta.json`
- `.../reconcile.md`、`.../slot_rootself.csv`
- `.../threadcpu.jsonl`、`.../alloc.jsonl`、`.../gc.log`
- 临时 diag 补丁的 diff（单独存放，不提交）
- 结论必须回答：Java 逐记录合计多少、覆盖多少、`count_share` 多少、`other 0.32` 是什么、`6.85` 闭式是否成立。

---

## 9. 依据

- `docs/programdb/design/window-abi-plan.md` §3.1（12.082 闭式）、§3.2（9.18/2.90）、§5 P0（覆盖率与 <1.0 s 停车）。
- `docs/programdb/design/consumer-migration-plan.md` §1.3、§5.4（键占比 ≥20%）、§5.5、§6 C0。
- `docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md` §1.3（getRecord(Field) 口径）、§2（配对与 JFR 失真）、§3（root self 槽位格式）、§5.1（Java 0.95 s）。
- 代码：`NativeTableStorage.java:906/1178/1199/1204/1286/1391/1939/1967/2168/2400/2586/2635/2711/3243/3261`；`Table.java:911/938/969/995/1255/1282/1420/1478/2458/2479/2501`；`DBRecordCodec.java:99/128/143/180`；`BufferMgr.java:708/774`；`ffi_table.rs:474/490/563/586/799/805/836/849/1079/1320`。
