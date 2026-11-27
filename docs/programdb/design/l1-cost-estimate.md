# L1 成本估算方案：记录级调用次数与 ABI 预算

日期：2026-11-27（Asia/Tokyo）
状态：**已执行**（§3 方案 → §7 实测结果与判定）。L1 ABI 定案见 **DA45**（逐条记录级 + 迭代器创建带回首页；不做批量 ABI；不上移 manager），G6 口径见 **DA46**（L0 记 FAIL 不再修，原样迁 L1 作硬门禁 ≤+5%）。
上游：`docs/programdb/MVP-ACCEPTANCE.md` §6（G6 FAIL）、`docs/programdb/PERF-ATTRIBUTION.md`
目的：L1（B+ 树 / Table → Rust）开工**前**，用实测的记录级调用次数判断它能否满足性能门禁，并据此定 L1 ABI 的粒度。**结论已产出（§7），本文件同时保留原始方案以便对照。**

---

## 0. 背景与结论前提

- L0 结论：每个 4 KB buffer 过一次边界，**get+release 一次循环**（2 次 downcall + 4 KB 拷贝）实测约 **2.5 µs**；5.54M 次 get+release → **+16.2 s / +38.5%**（两轮 D2-b 后）。缓存行为已排除（DA37），L0 内不可能到 ≤+5%（DA46 已据此判定 L0 G6 记 FAIL 不再修）。
- L1 后过边界的单位变成**记录级操作**。调用次数会降，但每次要传的东西会变（键、记录编码）。**不保证一定更快**，所以先估算。

## 1. 预算公式

```
基线（纯 Java）       T0 = 42.7 s
门槛（+5%）           Δmax = 0.05 × T0 ≈ 2.1 s

Σ_i  N_i × c_i  +  N_buf_residual × c_buf  ≤  Δmax
```

| 符号 | 含义 | 来源 |
|---|---|---|
| `N_i` | 第 i 类记录级调用的次数 | **本方案实测**（§3） |
| `c_i` | 第 i 类调用每次的跨边界成本 | 下限实验（`MVP-ACCEPTANCE.md` 讨论的"空 downcall + critical 堆段"测底），未做前先用 §2 假设值 |
| `N_buf_residual` | L1 后仍需过边界的 buffer 级调用（`ChainedBuffer` / `DBBuffer` 直接字节访问） | **本方案实测** |
| `c_buf` | buffer 级每次成本 | **132.1 ns（现状）/ 25.2 ns（下限）**，见 §2 的 DA38 横幅（原写"现值约 2.5 µs"是 get+release 循环口径，已更正） |

判定量：**每次记录调用允许的平均成本** `c_allow = (Δmax − N_buf_residual × c_buf) / Σ N_i`。

## 2. 粗估（原始版，已被 DA38 取代）

> **状态（2026-11-27 更新）**：本节写于下限实验之前，`c_i` 用的是假设值。DA38 已实测同签名空 downcall：
> `invokeExact` + Arena 平面无拷贝 = **25.2 ns**、`critical` + 预绑定堆段 = **19.8 ns**（每次 `ofArray` 21.3）、现状（Arena + 4 KB 拷贝）= **132.1 ns**、纯 Java 空方法 = 1.0 ns。
> 因此下文"按 1M 算 `c_allow ≈ 2 µs`"的宽松结论**作废**：真实 `c_allow` 必须用 §3 实测的 `ΣN_i` 重算，且 `c_buf` 应取 25.2–132.1 ns 而非 2.5 µs 的"每次操作"口径（2.5 µs 是 get+release 一次循环，含 2 次 downcall 与 4 KB 拷贝）。
> 保留原始推理过程以便对照。

- 一次记录操作从 B+ 树根走到叶，约读 2～4 个节点。按 3 个 buffer 估，2.77M 次 buffer 取放 ≈ **0.7M～1.4M 次记录级调用**。
- 按 1M 算，`c_allow ≈ 2 µs`。记录调用通常只传几十字节，不需要 4 KB 拷贝，**看起来可行但余量小**。
- 两个变数可能推翻这个估计：
  1. **迭代器**：分析阶段若大量逐条 `next()`，一页上几十到上百条记录，记录级调用次数可能**多于** buffer 级。
  2. **直接字节访问**：`ChainedBuffer` / `DBBuffer`（FileBytes、内存块等）按字节范围操作 buffer，L1 后这部分 buffer 级调用会保留。

## 3. 实测方案（约半天）

### 3.1 方法
沿用 SCOPEPROBE 的做法：**临时插桩计数探针 → 跑负载 → 完整回退**（探针标记计数 0、`git diff` 空、build-id 一致）。

- 计数器：每个探针一个 `static final LongAdder`，JVM shutdown hook 打印 `[L1PROBE] <name>=<count>`（stdout 和 stderr 各一份，和现有 `[L0] downcalls` 一致）。
- 开关：`-Dghidra.db.l1probe=true`，默认关闭；关闭时探针只读一个 `static final boolean`，对测量干扰可忽略。
- **两种模式都跑**：native OFF（纯 Java，作为基准分布）。记录级调用次数与存储后端无关，OFF 一轮即可得到 N；ON 一轮只用于交叉核对 buffer 级计数。

### 3.2 探针清单

方法名已对照 `Ghidra/Framework/DB/src/main/java/db/` 源码（2026-11-27）。

| 组 | 计数项 | 插桩位置 |
|---|---|---|
| A 点查 | `get` | `Table.getRecord`（全部重载） |
| A 点查 | `getNeighbor` | `Table.getRecordAfter` / `getRecordAtOrAfter` / `getRecordAtOrBefore` / `getRecordBefore` |
| A 点查 | `has` | `Table.hasRecord` |
| A 点查 | `find` | `Table.findRecords`、`getMatchingRecordCount` |
| B 写 | `put` | `Table.putRecord` |
| B 写 | `delete` | `Table.deleteRecord` / `deleteRecords` / `deleteAll` |
| C 迭代器创建 | `iterCreate` | `Table.iterator` / `longKeyIterator` / `fieldKeyIterator` / `indexIterator*` / `indexKeyIterator*` / `indexFieldIterator` |
| C 迭代步进 | `iterNext` | 所有 `RecordIterator` / `DBLongIterator` / `DBFieldIterator` 实现类的 `next` / `previous` |
| C 迭代探测 | `iterHas` | 同上的 `hasNext` / `hasPrevious` |
| C 迭代删除 | `iterDelete` | 同上的 `delete` |
| D 直接字节 | `chainedGet` / `chainedPut` | `ChainedBuffer.get*` / `put*` / `fill` / `append` / `delete` / `split` / `setSize` |
| D 直接字节 | `dbBufGet` / `dbBufPut` | `DBBuffer` 同名方法 |
| E 元数据 | `tableMeta` | `Table.getRecordCount` / `getMaxKey` / `getKey` |
| F 事务 | `txStart` / `txEnd` | `DBHandle.startTransaction` / `openTransaction` / `endTransaction` |
| G 对照 | `bufGet` / `bufRelease` / `bufCreate` | `BufferMgr.getBuffer` / `releaseBuffer` / `createBuffer`（门面层，两种模式都计） |

> 迭代器实现类不只在 `db` 包里：`ghidra.program.database.map.AddressKeyRecordIterator`、`QueryRecordIterator` 等（见 `db-api-surface.md` §3）。**只在 `db` 包内的基础迭代器插桩**，外层包装器最终都会调到它们，避免重复计数。插桩前列出调用关系确认一遍。

### 3.3 附加指标

| 指标 | 计算方式 | 用途 |
|---|---|---|
| 每次 `next` 对应的 buffer 访问数 | `bufGet` 在迭代期间的增量 ÷ `iterNext` | 判断批量迭代的收益 |
| 迭代占比 | `iterNext ÷ ΣN_i` | 判断是否要把批量迭代作为 L1 前提 |
| 平均迭代长度 | `iterNext ÷ iterCreate` | 定批量大小（64/128/256） |
| 直接字节占比 | `(D 组) ÷ (bufGet + bufRelease)` | 判断 `ChainedBuffer` / `DBBuffer` 是否必须进 L1 |
| 每事务记录操作数 | `(A+B 组) ÷ txEnd` | 判断事务级批量是否值得 |

### 3.4 负载
| 周期 | 内容 | 说明 |
|---|---|---|
| 导入 | WinHelloCPP.exe：import + 全量分析 + `ExportStateScript.java` | 与 G6 完全相同的配方（`STEP5-G5-EVIDENCE.md` §9） |
| 打开 | 打开上面保存的工程 + `ExportStateScript.java` | 打开周期程序库走 Java 路径，调用分布可能不同 |

每个周期跑 2 次，取计数（应完全一致；不一致说明有非确定性，记录差异）。

## 4. 结果表模板

```
| 组 | 计数项 | 导入周期 | 打开周期 |
|---|---|---|---|
| A | get | | |
| A | getNeighbor | | |
| A | has | | |
| A | find | | |
| B | put | | |
| B | delete | | |
| C | iterCreate | | |
| C | iterNext | | |
| C | iterHas | | |
| C | iterDelete | | |
| D | chainedGet / chainedPut | | |
| D | dbBufGet / dbBufPut | | |
| E | tableMeta | | |
| F | txStart / txEnd | | |
| G | bufGet / bufRelease / bufCreate | | |
| — | ΣN_i（A–E） | | |
| — | c_allow = (2.1 s − N_buf_residual × c_buf) / ΣN_i | | |
```

## 5. 判定规则 → L1 ABI 要求

| 实测结果 | L1 ABI 要求 |
|---|---|
| ΣN ≤ 1M，迭代占比低 | 逐条记录级 ABI 即可：`DBRecord` 扁平编码、`invokeExact`、无每调用 Arena |
| `iterNext` 占主导 | ~~**迭代器从第一版起就批量返回**（批量大小按"平均迭代长度"定），点查保持逐条~~ → **已被 DA41/DA45 取代**：iterNext 实测仅占 19.22%（955,463 / 4,972,249，DA41），定案为**迭代器创建时带回第一页**，不做批量返回 |
| ΣN ≥ 5M 且分散在点查 | ~~记录级粒度不够：L1 边界上移到 manager / adapter 级批量操作，或 **ProgramDB adapter 一起迁到 Rust**~~ → **未触发**（DA41：ΣN=4,972,249 < 5M），DA45 定案不上移 manager |
| D 组占比高 | L1 范围必须包含 `DBBuffer` / `ChainedBuffer`（DA39/DA45 已采纳） |
| `c_allow` < 下限实验测出的单次成本 | 即使最优 ABI 也达不到 ≤5%：G6 在 L1 继续"只记录"，或门槛按数据重新定（**实测未触发**：`c_allow`=468–479 ns 远高于下限 25.2 ns，见 §7.4） |

## 6. 执行步骤

1. 列出 `db` 包内基础迭代器实现类及外层包装器的调用关系，确定插桩点（§3.2 注）。
2. 加探针（只改 `Ghidra/Framework/DB/src/main/java/db/**`），`-Dghidra.db.l1probe=true` 开启。
3. 跑 §3.4 两个周期 × 2 次，native OFF；再跑导入周期 native ON 一次做对照。
4. 填 §4 表，算 §3.3 指标，按 §5 判定。
5. **完整回退探针**：`git diff -- Ghidra/` 为空、`[L1PROBE]` 标记计数 0、build-id 一致。
6. 结果写入本文 §7，并在 `decision-log.md` 记一条决策（L1 ABI 粒度）。

## 7. 结果（2026-11-27 实测，`s-l1probe`）

### 7.1 结果表

| 组 | 计数项 | 导入 OFF-1 | 导入 OFF-2 | Δ% | 导入 ON-1 | 打开 OFF-1 | 打开 OFF-2 |
|---|---|---|---|---|---|---|---|
| A | get | 497,163 | 493,312 | −0.77 | 529,921 | 18,987 | 16,990 |
| A | getField | 21,129 | 20,977 | −0.72 | 21,506 | 2,363 | 2,358 |
| A | getNeighbor / Field | 0 / 0 | 0 / 0 | — | 0 / 0 | 0 / 0 | 0 / 0 |
| A | has | 397,379 | 396,243 | −0.29 | 415,192 | 5,319 | 5,148 |
| A | hasField | 8 | 8 | 0 | 8 | 0 | 0 |
| A | find | 41,852 | 41,851 | 0 | 41,852 | 582 | 582 |
| B | put | 406,739 | 406,739 | 0 | 406,739 | 433 | 433 |
| B | delete | 7,705 | 7,705 | 0 | 7,705 | 0 | 0 |
| B | deleteField | 7,703 | 7,703 | 0 | 7,703 | 0 | 0 |
| B | deleteRange / Field | 9 / 0 | 9 / 0 | 0 | 9 / 0 | 0 / 0 | 0 / 0 |
| B | deleteAll | 2 | 2 | 0 | 2 | 0 | 0 |
| C | iterCreate | 743,976 | 742,439 | −0.21 | 757,526 | 11,735 | 11,555 |
| C | iterNext | 357,896 | 357,069 | −0.23 | 367,305 | 10,467 | 10,296 |
| C | iterHas | 1,325,481 | 1,324,135 | −0.10 | 1,333,250 | 42,796 | 42,584 |
| C | iterDelete | 122 | 122 | 0 | 122 | 0 | 0 |
| D | chainedGet / Put | 228,039 / 2,727 | 224,127 / 2,727 | −1.72 / 0 | 235,249 / 2,727 | 39,254 / 0 | 39,252 / 0 |
| D | dbBufGet / Put | 117,563 / 5 | 115,605 / 5 | −1.67 / 0 | 121,165 / 5 | 19,628 / 0 | 19,627 / 0 |
| E | tableMeta | 165,333 | 165,333 | 0 | 165,333 | 256 | 256 |
| F | txStart / txEnd | 0\* / 34 | 0\* / 34 | — | 0\* / 34 | 0\* / 6 | 0\* / 6 |
| G | bufGet / Release / Create | 0\* / 0\* / 0\* | 0\* / 0\* / 0\* | — | 2,860,596 / 2,862,037 / 1,441 | 0\* / 0\* / 0\* | 0\* / 0\* / 0\* |
| — | **ΣN_i（A–E）** | **4,291,991** | **4,277,853** | −0.33 | **4,384,102** | **149,457** | **146,723** |
| — | ΣN_i（A–C,E，不含 D） | 3,943,657 | 3,934,993 | −0.22 | 4,024,956 | 90,575 | 87,844 |
| — | **c_allow**（N_res=D，c_buf=132.1 ns） | **478 ns** | **479 ns** | — | **468 ns** | **22,700 ns** | **23,400 ns** |
| — | c_allow（N_res=D，c_buf=25.2 ns） | 487 ns | 488 ns | — | 477 ns | 23,100 ns | 23,800 ns |

\* = 探针缺陷或分支限制，见 §7.2。导入 ON 轮 `[L0] nativeBufferMgr downcalls=5,724,281`，wall 48 s、exit 0。

`c_allow` 计算式：`c_allow = (2.1e9 − N_res × c_buf) / ΣN_i`。
- 导入 OFF-1：N_res=D=348,334，c_buf=132.1 ns → (2.1e9 − 46.0e6)/4,291,991 = **478 ns**
- 导入 ON-1（L1 后最可能口径）：N_res=D=359,146 → **468 ns**
- 保守把 G 组也算残余（N_res=D+G=6,081,779，132.1 ns）→ **322 ns**；乐观界 c_buf=25.2 ns → **484 ns**
- 打开周期 c_allow ≈ **22.7–23.8 µs**（ΣN 小两个数量级，预算几乎不构成约束）

### 7.2 与 §3.2 的 4 条差异（影响口径，必须记住）

1. **`bufGet/bufRelease/bufCreate` 在 OFF 轮恒 0**：三个门面探针位于 `if (isNative())` 分支内，OFF 走 Java 分支不经过。§3.2 要求"两模式都计"实际只有 ON 轮有效 ⇒ §3.3 的"直接字节占比"在 OFF 轮无分母，只能用 `D/(D+G)` 口径。
2. **`txStart` 恒 0 是插桩缺陷，不是真实值**：锚点 `long txId = startTransaction();` 命中匿名 `Transaction` 内部，`startTransaction` 的探针落进 `if (isClosed())` 分支。只有 `txEnd`（34 / 6）可信。
3. **`iterNext` 是下界**：8 个迭代器类中只有 2 个 `RecordIterator` 的 `next/previous` 被插（4 处），6 个 key 迭代器的 12 个 `next/previous` 未插。`iterHas` 覆盖全部 8 类 ⇒ `iterHas/iterNext=3.70` 被高估，真实 `iterNext` ∈ [357,896, 1,324,135]。→ **已由 DA41 解决**：补齐 12 处后 iterNext=955,463（ON），落在区间内偏上。
4. **Field 重载单列**：`getField/getNeighborField/hasField/deleteField/deleteRangeField` 与 long 版是委托关系，ΣN_i 只取 long 基础计数，Field 计数作重叠量单列。

### 7.3 §3.3 六项派生指标

| 指标 | 导入 OFF | 导入 ON | 打开 OFF | 说明 |
|---|---|---|---|---|
| 每次 `next` 对应 buffer 访问数 | 不可测（bufGet=0\*） | **7.79**（上界，含非迭代路径） | 不可测 | 扣 D 组后 7.14 |
| 迭代占比 `iterNext ÷ ΣN_i` | **8.34%**（下界） | 8.38% | **7.00%** | 若 iterNext 修正到 iterHas 量级则 ~25%；**DA41 实测 19.22%**（955,463 / 4,972,249，ON） |
| 平均迭代长度 `iterNext ÷ iterCreate` | **0.481** | 0.485 | **0.892** | 绝大多数迭代器创建后 ≤1 次 next；**DA41 修正为 1.2613**（补齐 12 处 next 后） |
| 直接字节占比 | 无分母；`D/(D+G)`=100% | **5.91%** | 同 OFF | D 组不是主导但不可消除 |
| 每事务记录操作数 `(A+B) ÷ txEnd` | **39,731** | 41,218 | **4,220** | 单事务内记录操作极密集（事务仅 34 次）⇒ 事务级批量收益有限 |
| `iterHas ÷ iterNext`（附加） | **3.70** | 3.63 | **4.09** | hasNext 被反复调用，C 组最大单项（31% ΣN）；DA41 修正后 ON 为 **1.3954** |

**C 组结构（导入 OFF-1）**：iterHas 1,325,481（30.9% ΣN）+ iterCreate 743,976（17.3%）+ iterNext 357,896（8.3%）+ iterDelete 122。**主导项是 hasNext 与 create，不是 next。**

### 7.4 §5 判定

| §5 行 | 实测 | 触发 |
|---|---|---|
| ΣN ≤ 1M，迭代占比低 | ΣN=4.29M（导入）/0.149M（打开） | 否 |
| `iterNext` 占主导 | iterNext 仅 8.3%；C 组 56.5% 由 iterHas+iterCreate 构成 | **否（但 C 组整体主导）** |
| ΣN ≥ 5M 且分散点查 | 4.29M；~~iterNext 覆盖率修正后可达 **5.26M**~~ **→ DA41 否定**：真实 iterNext=955,463，ΣN=**4,972,249 < 5M** | **否（余量 0.56%）** |
| D 组占比高 | 5.91%（ON） | 否（但不可消除） |
| `c_allow` < 下限单次成本 | c_allow ≈ 468–478 ns vs 下限 25.2 ns | **否**（DA40 指出拿 c_allow 比空 downcall 是错分母；DA42 已归因，见 §7.5） |

**结论（已被 DA45/DA46 取代）**：原写「G6 在 L1 只是有条件可行——条件是查清 2.5 µs 未归因」→ DA42 已完成归因（98.9%，残差 0.21 s），DA45 用原型实测**记录级含编解码 124–135 ns/次 ≤ 0.78 µs 预算**，DA46 用户裁决 **L1 的 G6 原样迁来作硬门禁**（≤+5% / ≤+2.1 s，导入与打开双周期）。

### 7.5 L1 ABI 要求（**DA45 定案**；DA46 定 G6 口径）

> **2026-11-27 三次修正（本节此前并存 DA42 口径 7 条与 DA39 口径 5 条两套结论，已合并为一套）**：
> ①用户审阅（m11955）指出原版拿 c_allow≈478 ns 比空 downcall 下限 25.2 ns 是错分母，且「压到约 12k 次」算高（迭代器平均 next 0.48 次，创建本身要过边界，C 组下限≈iterCreate 744k）。
> ②DA42 归因实验把 2.5 µs 完整拆开（98.9%，残差 0.21 s）：**1805 ns 是 `new DataBuffer(plane.clone())` 的 4 KB 冷拷贝**（记录级调用没有），**1.26 µs 是每次调用固定成本**（FFI 187 + Java 胶水 912 + Rust 句柄/锁 161）；据此推出的「逐条不可行、改批量」**只是上限结论**（DA43）。
> ③**DA45 原型实测否决了批量结论**：记录级**含编解码 124–135 ns/次**（固定 24–52 ns，对照 L0 Java 路径 7,635 ns）⇒ **定案：逐条记录级 + 迭代器创建时带回第一页；不做批量 ABI；不上移 manager/adapter**。DA46 用户裁决：L0 的 G6 记 FAIL 不再修，**L1 的 G6 原样迁来作硬门禁**（≤+5% ⇒ ≤+2.1 s，导入与打开两周期都测）。
> 下述 1–6 条即定案内容；被划掉的表述保留只为展示演化。

**前提 0（最高优先级，先于 ABI）：L1 第一步必须让 native BufferMgr 支持 `LocalManagedBufferFile` 与 change-map。**

理由（DA32 已证实）：打开已有工程时程序库走 `JavaBufferMgr`，因为 change-map 源不走 native。若 L1 把 B+ 树搬进 Rust，打开周期里 Rust 的 B+ 树要读的 buffer 在 Java 的 BufferMgr 里，只有两种结局：每读一个节点回调 Java 一次（比现在更慢），或打开周期整个继续走 Java。按「整个过程的存储都由 Rust 承担」的目标，**L1 只覆盖导入周期就是不合格的**。这一条排在 ABI 之前。

1. **逐条记录级 + 迭代器首页带回**（DA45 定案）：点查 A 组 936k（21.8% ΣN）+ 写 B 组 414k 走逐条 `DBRecord` 扁平编码 + `invokeExact` + 无每调用 Arena；迭代器一次 downcall 返回首页 `(key[], count, hasMore)`，Java 缓存该页，`hasNext/next` 本地命中零 downcall。~~改为批量 `getRecords(long[])`~~（DA42 上限结论，已被 DA45 实测否决）。
2. **调用量（DA41 实测 iterNext=955,463）**：A+B+E+迭代器创建 = **2,324,268**，加 D 组 359,146 = **2,683,414 ≈ 2.68M 次记录级操作**，**逐条**过边界；预算 2.1 s ⇒ 每次 ≤0.78 µs。
3. **L1 必须显式包含 `DBBuffer` + `ChainedBuffer` 字节通道**（D 组 0.36M 无法用记录级 ABI 表达，且不可消除）。
4. **记录编解码要单独测**：`DBRecord` 留 Java ⇒ put/get 都要字段编解码；**DA45 已实测 124–135 ns/次，占 0.78 µs 预算的 16–17%**。
5. ~~**边界上移升为必做**~~（DA42 上限结论）→ **不做**（DA41：ΣN=4,972,249 < 5M，第 3 行不触发；DA45 定案不上移 manager）。
6. **G6 判定**：L0 记 FAIL 不再修（DA46）；L1 以「端到端墙钟 ≤+5%（≤+2.1 s），导入与打开双周期」为硬门禁（DA46），原型实测单次 124–135 ns 表明机制层可达，剩余风险在 G 组残余与打开周期的 change-map 前提（前提 0）。

> **已删除**：此处原并存第二组（DA39 口径）5 条结论（逐条 / 迭代器批量 / 边界上移条件触发 / 必含 DBuffer / G6 可达标），与上文 DA45 定案重复且措辞过时（"迭代器第一版就必须批量"、"边界上移条件触发"、"未归因 2.5 µs"）。其**正确内核**已并入上文 1–6 条：逐条记录级、迭代器首页带回、必含 `DBBuffer`/`ChainedBuffer`。演化过程见 `decision-log.md` DA39/DA41/DA42/DA43/DA45。

### 7.6 回退证据（协调者复核）

- `git diff --stat -- Ghidra/` 空；`git status --short` 只剩 `.agents/`、`bg_1.pid`、`skills-lock.json`。
- `git grep -I 'L1PROBE' -- 'Ghidra/'` → 0 命中；`L1Probe.java` 已删（`Test-Path` = False）。
- DLL 未变：`304ac7a87cd8f7f86f78b27e48c3de7da4b8e7e0182a615ad6478479e934e8d8`，374,272 B。
- 原始数据：`%TEMP%\l1probe\results\L1-*.json`（5 份）、`logs\`、`exports\`；抽查 `L1-IMP-ON-1.json` 与上表逐项吻合（get=529921、iterHas=1333250、bufGet=2860596、chainedGet=235249、dbBufGet=121165、txEnd=34、exit=0）。

### 7.7 未决（DA41 已解决第 1 条；其余为口径限制，非阻塞）

1. ~~`iterNext` 真实值未知~~ **已由 DA41 解决**：真实值 955,463（ON），ΣN=4,972,249 < 5M（余量 0.56%，任何口径变化都会越线），§5 第 3 行不触发。
2. `txStart` 未测到；"每事务记录操作数"用 `txEnd` 反推。
3. "每次 next 对应 buffer 访问数"在 OFF 轮不可测；ON 轮 7.79 是上界。
4. `indexIterator*` 6 个重载中 1 个多行签名漏插 `ITER_CREATE`（误差 <3.6%）。

## 8. 依赖与未决

- ~~`c_i` 的取值依赖"空 downcall + critical 堆段"下限实验~~ → **已解决（DA38）**：`c_buf` 现取 25.2 ns（`invokeExact` + Arena、无拷贝）到 132.1 ns（现状）区间，乐观界用 19.8 ns（`critical` + 预绑定堆段）。本方案 `c_allow` 算出来后与该区间直接对比即可。
- 本方案只估算**存储层**的边界成本。L2 语义层 manager 迁移后边界会再次上移，届时另做估算。
