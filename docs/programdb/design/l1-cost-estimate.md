# L1 成本估算方案：记录级调用次数与 ABI 预算

日期：2026-11-27（Asia/Tokyo）
状态：**方案，待执行**
上游：`docs/programdb/MVP-ACCEPTANCE.md` §6（G6 FAIL）、`docs/programdb/PERF-ATTRIBUTION.md`
目的：L1（B+ 树 / Table → Rust）开工**前**，用实测的记录级调用次数判断它能否满足性能门禁，并据此定 L1 ABI 的粒度。

---

## 0. 背景与结论前提

- L0 结论：每个 4 KB buffer 过一次边界，单次约 **2.5 µs**，5.54M 次 get+release → **+16.2 s / +38.5%**（两轮 D2-b 后）。缓存行为已排除，L0 内不可能到 ≤+5%。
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
| `c_buf` | buffer 级每次成本 | 现值约 2.5 µs |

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
| `iterNext` 占主导 | **迭代器从第一版起就批量返回**（批量大小按"平均迭代长度"定），点查保持逐条 |
| ΣN ≥ 5M 且分散在点查 | 记录级粒度不够：L1 边界上移到 manager / adapter 级批量操作，或 **ProgramDB adapter 一起迁到 Rust** |
| D 组占比高 | L1 范围必须包含 `DBBuffer` / `ChainedBuffer` |
| `c_allow` < 下限实验测出的单次成本 | 即使最优 ABI 也达不到 ≤5%：G6 在 L1 继续"只记录"，或门槛按数据重新定 |

## 6. 执行步骤

1. 列出 `db` 包内基础迭代器实现类及外层包装器的调用关系，确定插桩点（§3.2 注）。
2. 加探针（只改 `Ghidra/Framework/DB/src/main/java/db/**`），`-Dghidra.db.l1probe=true` 开启。
3. 跑 §3.4 两个周期 × 2 次，native OFF；再跑导入周期 native ON 一次做对照。
4. 填 §4 表，算 §3.3 指标，按 §5 判定。
5. **完整回退探针**：`git diff -- Ghidra/` 为空、`[L1PROBE]` 标记计数 0、build-id 一致。
6. 结果写入本文 §7，并在 `decision-log.md` 记一条决策（L1 ABI 粒度）。

## 7. 结果

（待填）

## 8. 依赖与未决

- ~~`c_i` 的取值依赖"空 downcall + critical 堆段"下限实验~~ → **已解决（DA38）**：`c_buf` 现取 25.2 ns（`invokeExact` + Arena、无拷贝）到 132.1 ns（现状）区间，乐观界用 19.8 ns（`critical` + 预绑定堆段）。本方案 `c_allow` 算出来后与该区间直接对比即可。
- 本方案只估算**存储层**的边界成本。L2 语义层 manager 迁移后边界会再次上移，届时另做估算。
