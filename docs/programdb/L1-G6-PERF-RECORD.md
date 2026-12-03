# L1 G6 性能优化完整记录（截至 2026-12-03）

> 仓库：`D:\prog\github\ghidra-l1btree`，分支 `l1/btree`，HEAD `0f1893d6a0`
> 性质：汇总文档。**不产生新测量、不改代码、不跑基准**；所有数字来自 §附录 B 的素材（仓库 `docs/programdb` 及相邻台账、本轮 temp 证据目录）。
> 标签：`[实测]` 原始计数器/日志/配对墙钟直接读出；`[推算]` 由原始值经公式得到；`[假设]` 含未实测单价、比例或外推。
> 冲突处理：旧数与本轮数冲突时，旧数标 **作废**，不圆场；作废清单见附录 A。

---

## 0. 三句话读法

1. 只看**同一轮、同一构建、交替 ON/OFF** 的配对差；跨轮只能看方向，不能相减。
2. 只认**实测单价**：`N × c_remove − M × c_add`，两边都要测；全表均值与"每次调用都如此"的推算一律不作依据。
3. 每改一层，剩余构成就变：上一轮的归组表不能搬到下一轮用。
4. 标签只加在会改变结论的数字旁；表内未标 `[推算]`/`[假设]` 的数值，均来自对应轮次的实测日志或计数。

---

## 1. 结论

### 1.1 现在 Δ 落在多少

| 节点 | 代码状态 | ON（s） | OFF（s） | 同轮配对 Δ（s） | 距 1.745 s |
|---|---|---:|---:|---:|---:|
| 起点 2026-12-01 | wave3B，干净 HEAD | 44.307 / 44.362 | 32.262 / 32.254 | **12.08** `[实测，两轮 G6 干净对]` | +10.34 |
| Route B 后 | 消费侧改点读/存在性探针 | 40.296（中位） | 32.307（中位） | **7.140**（6 对中位）`[实测]` | +5.395 |
| stub 复用后 | indexed put 复用每线程 stub | 38.336（中位） | 33.335（中位） | **4.993**（3 对中位）`[实测]` | +3.248 |
| 最终 | observed put 改默认 get+put；机械项落地 | 36.305（中位） | 32.273（中位） | **4.049**（3 对中位）`[实测]` | **+2.304** |
| 同代码补足 6 对 | 同上 | — | — | **4.55**（中位，全距 2.99–5.13）`[实测]` | +2.805 |

- 最新口径取 **4.049 s**；考虑同代码 6 对中位 4.55 s，当前应表述为 **约 4.0–4.6 s**。
- 名义累计已移除 `12.08 − 4.049 = 8.03 s`；但 12.08 是另一轮、口径不同，后面是配对中位，**跨轮不可相加**，8.03 只作量级。
- Route B 一轮的 OFF 极差 **2.053 s**、ON 极差 0.995 s；最终 6 对的 Δ 全距 **2.14 s**。单对差异落在这个带内时不能算收益。

### 1.2 门禁还差多少

- 门禁有两个数：**1.745 s**（干净基线 34.9 s 的 5%）与 DA46 的 **≤+2.1 s**；脚本按每轮 `min(2.1, 5%×OFF)` 判。当前 OFF 32.273 s 对应 5% 为 1.614 s，所以按更严的 1.745 s 说。
- 4.049 s → 还差 **2.304 s**；4.55 s → 还差 **2.805 s**。当前 Δ 约为门禁的 **2.3–2.6 倍**。
- 噪声：5 对 MDE 在快状态 0.715 s、慢状态 2.407 s；慢状态 OFF 极差 2.071 s 已大于 1.745 s，属"不可判定"。**门禁能否复现取决于当天机器状态，不取决于代码。**

### 1.3 已量化但没做的项

| 项 | 秒数 | 性质 | 与其它项的关系 | 为什么没做 |
|---|---:|---|---|---|
| 索引对象复用（`IndexField`/`DBRecord` 每次新建） | **0.060** | `[实测：16.1 ms + 44.5 ms]` | 独立 | 要改 `IndexTable` 插入接口，收益小 |
| 批量跨界（batch8/32） | **0.28–0.35** | `[实测单价 × 实测次数投影]` | 与符号/索引项部分重叠 | 判定不值得：0.9–1.0% 墙钟，换跨层 API |
| Symbols 8 索引（删/合并/延后建） | **0.765–0.78** | `[实测按列]` | 与"符号抖动"重叠 | 要 V7 schema 或 DB 核心 API；可删的外部三个仅 72 ms |
| 索引表 native 化（var-key 组合键） | **≈0.3** | `[推算，未实测]` | 与上一项部分重叠 | 要把引擎主键从 i64 扩成变长组合键，工程量最大 |
| 不加载 3 个导入 DLL（符号抖动） | **≈0.80** | `[实测单价 × 次数]` | **与 Symbols 索引项重叠**，不可再相加 | 是导入语义决策，会降低外部符号解析质量 |
| observed put 的 upcall 通道（路径一） | **0** | `[实测证伪]` | — | 语义卡住；且 1.31 s 本身不成立 |
| 逐入口残差 | **0.611** | `[实测差值]` | 当前残差 | 单调用点计时已到噪声底，需 JFR 分配采样或 native 逐入口探针 |
| 热消费者循环进 Rust（L2） | 无实测值；旧模型 2.3–4.2 s | `[推算/假设]` | 已包含在旧的 9.18 s 上界内，不是额外收益 | 未授权；且旧模型建立在已作废的 12.08 分桶上 |

> 0.060 + 0.35 + 0.78 + 0.3 不能直接相加：符号索引与符号抖动、批量写与索引写有重叠。**没有任何"已量化项组合"能在不碰语义的前提下补上 2.3 s。**

### 1.4 一句话判断

**1.745 s 尚未达到，但也未被证明结构性不可达。** 已落地部分把 Δ 从 12.08 s 压到约 4.0–4.6 s；剩余缺口要么靠语义决策（符号/导入库），要么靠尚未实测的 L2 类改造，要么靠重新定义门禁口径。这三条都需要用户拍板。

---

## 2. 优化记录表

### 2.1 起点前史（11-29 ~ 12-01，跨轮，仅示方向）

> 这些轮次的 OFF 从 32.2 s 漂到 41.5 s，**不能与后来的 12.08/7.14/4.99/4.05 相减**。只用于说明 12.08 s 是怎么来的。

| 日期 | 改了什么 | 关键实测 | 配对 Δ | 结论 |
|---|---|---|---:|---|
| 11-29 ~ 12-01 | Task 14 首次 G6（干净 HEAD） | import ON 54.4035 / OFF 33.202 | **+21.2015** | 功能全过，性能 FAIL |
| 11-29 ~ 12-01 | 平面复用（plane pool） | 766,350 次取平面，命中 766,328（99.9971%） | **+20.6860** | 墙钟未动；分配不是主因 |
| 11-29 ~ 12-01 | 分配优化（slice/offset codec、复用 body、迭代器自有页） | GC/分配下降 | **+20.153** | 仍未闭环 |
| 12-01 前 | Read-path wave 1（惰性 original_bytes、借用 body） | JFR ON 52.427→53.502（无收益） | **+14.6195** | OFF 同时漂移，非因果 |
| 2026-12-01 | Read-path wave 2（兄弟提示、`find_leaf` 深度检测） | JFR ON 51.533→47.376，但 OFF −5.877% | **+15.675** | 提示在跨叶溢出时很少命中 |
| 2026-12-01 | wave 3 诊断 | 3.07 M 次表调用：Java 19.17 s / Rust 14.26 s；`iter_open` 910,921 次 / 5.8 s；`has` 命中 18.4%；`as_fixed_leaf` 465.1 M 次比较、0 拒绝 | 不可比 | 定位到"每次 ABI 调用重建解析 + 无跨调用缓存" |
| 2026-12-01 | wave 3B（O(1) 结构解析；has 只查键存在） | 读路径结构解析下降；功能/指纹全过 | **+12.077**（15.675→12.077，−3.60） | 记为 12.08 起点 |

同时期还有两个"结构对、墙钟无感"的改动：

- **P1 节点镜像缓存**：`parse_calls/node_gets` 99.92%→30.0%，命中率 0→70%，`get_buffer` −70.2%；墙钟仍在噪声内。
- **P2 命中零复制**：`image_copy_bytes` 44.97 GB→1.766 GiB（−95.8%）；墙钟不动。

这两项保留，作为后续底座；但不能计入 12.08→4.05 的收益。

### 2.2 本轮逐轮（2026-12-02 ~ 12-03）

| 日期 | 轮次 | 改了什么 | 关键实测单价 | 同轮配对（或同构建 A/B）前→后 | 是否保留 |
|---|---|---|---|---|---:|
| 12-02 | 存储层三件 | 限定窗口、整页接管、索引旧记录就地回调 | — | 与 Route B 交错落地，无独立同轮配对；贡献未从 12.08→7.140 中单独分离 | 保留 |
| 12-02 | clean 内部页镜像 | clean 内部页 pin 后零拷贝入镜像；dirty 照常驱逐 | put **18.67→17.21 µs**（−1.46）；内部页 pin 0.611→0.00104 次/put；命中 29.54%→99.88% | 同二进制 A/B：put 路径 **−0.372 s（−7.8%）** | 保留 |
| 12-02 | **Route B** | 消费侧把"用迭代器问存在性/邻域"换成点读/存在性探针：`checkValidAddressRange`、`AddressRangeMapDB` 三个邻域取、`getRecordBefore/After`、`hasPrevious` 回退环 | 分站见 §2.3；s1 的 0 条 read_at 边际 **1.2 µs/次**，替代探针 **0.67 µs/次** | **12.08 → 7.140**（6 对中位；min 6.106） | 保留 |
| 12-02 | **stub 复用** | indexed put 不再每次 `Arena.ofConfined()+upcallStub`；改为每写线程一个长生命周期 arena+stub | indexed put **45.03→20.83 µs**；stub 新建 94,148→**11** 次；stub 总耗时 2.009 s→**18.4 ms**；Arena 0.083→0 | **7.140 → 4.993**（3 对中位；实测降 2.147，探针算 2.280） | 保留 |
| 12-02 | **P1 窗口 ABI 实验** | 只读游标 + 1024 条/窗 + 64 KiB 租约池，A/B 同构建 | crossing **5,997.6→5,949.6 次/1k（1.008×）**；`read_at` 905,545→899,423；墙钟 57.469→58.442 | 同构建 A/B：**+0.973 s（更慢）** | **回退**：实验代码已删除 |
| 12-02 | 惰性 open 分析 | 只测量，不改代码 | read_at 后从未 advance = 0；60.5% 是空存在性检查 | 可省 **≈0 s** | **未采用** |
| 12-03 | observed put 路径二 + 机械项 | observed put 改走默认 `get+put`；get/put/read_at 直接 decode/encode 到 native 段；开关缓存为字段 | indexed put **21.50→21.53 µs**（不变）；plain put **5.87→5.28**；get **1.68→1.52**；read_at **0.765→0.645** | **4.993 → 4.049**（3 对中位）；但探针能证的只有 **0.308 s**，其余在 ±1 s 噪声内 | 保留（机械项）；路径二中性 |
| 12-03 | observed put 路径一 | native 只在真有旧值时回调 | — | 未实施 | **停**：改 ABI 行为 + 索引/undo 顺序 |
| 12-03 | 索引维护分解 | 只读计数，不改代码 | 观察者总 1.475 s / 94,148 次 = **15.66 µs/put**；索引项写入 202,328 次（2.15/put）；每次写入 6.7 µs；对象构造 0.060 s（实测） | — | 分析保留，未改 |
| 12-03 | 批量跨界实验 | native 增 `put_batch/get_batch`，临时 JUnit 基准直连生产 DLL | plain **4.50→3.67 µs/put**（batch32）；observed 模型 **6.126→3.947**；全量投影 **0.33–0.35 s**（0.9–1.0% 墙钟） | 未接产品路径 | **未采用**；代码已移除 |
| 12-03 | Symbols 索引决策 | 只读分析 8 个索引的消费者与按列写入 | 总 **0.765→0.78 s**（按列收口）；Address 138.8 / Name 201.8 / Namespace 138.5 / Hash 129.4 / Primary 97.9 ms；外部三个仅 72 ms；ExtOrigImportName 0 写入 | — | **未采用**：要 V7 或 DB 核心 API |
| 12-03 | 符号抖动分析 | 只读按程序/调用栈计数 | 创建 14,314、删除 **612**；94% 创建来自 3 个临时 DLL 程序；不加载它们约 **0.80 s** | — | **未采用**：导入语义决策 |

### 2.3 Route B 分站明细（各站跨轮独立测量，不可相加）

| 站点 | read_at 前→后 | 迭代器构造 前→后 | 区域墙钟 前→后 | Δ墙钟 | 说明 |
|---|---:|---:|---:|---:|---|
| s1 `CodeManager.checkValidAddressRange`（hasPrevious 13 站合计） | 303,670→149,769 | 148,159→0 | 365.6→100.3 ms | **−265 ms** | 未清零：替换为 `isEmptyKeyRange` |
| s2 `checkValidAddressRange` inst/data 存在性 | 467,068/467,084→347,246/347,764 | 219,820/219,836→90,858/91,376 | 2,319/4,633→780/794 ms | **−1.53 s**（低样本；4,633 记热噪） | 剩余 ~91k 构造是真枚举 |
| s3 `AddressRangeMapDB` 三个邻域取 | 139,464/139,635→74,500/74,471 | 75,175/74,986→3/14 | 806/850→138/186 ms | **−0.66 s** | 含跨 key-range 回退 |
| s8 `InstDBAdapterV1.getRecordBefore` | 61,586→35,641/39,654 | 17,726→0 | 170.1→36.8/38.1 ms | **−133 ms** | |
| s9 `DataDBAdapterV0.getRecordBefore` | 30,719→16,510/16,691 | 15,315→0 | 174.3→26.8/30.0 ms | **−147 ms** | |
| s5 `DataDBAdapterV0.getRecordAfter` | 64,962→67,483 | 64,962→0 | 578.7→101.5 ms | **−477 ms** | read_at 不降：定位读仍 1 次/调用 |
| s6 `InstDBAdapterV1.getRecordAfter` | 66,046→66,573 | 66,045→0 | 251.5→42.9 ms | **−209 ms** | 同上 |
| **合计** | | | | **≈3.42 s** | 与配对 4.94 s 差 ~1.5 s（跨轮 + 对象 GC），**不可加总** |

剩余站点（同轮 ON 探针）合计 17,805 次构造、构造墙钟 ≈0.22 s；其中唯一"单条消费、理论可换"的是 `AddressRangeMapIterator` ← `NamespaceManager.overlapsNamespace`（10,042 次，14.3 µs/次），上限 ≈0.13 s，占当时 7.14 s 的 1.8%，且替换后可能仍需 2 次定位读，净收益接近 0。**结论：7.14 s 缺口的约 6.9 s 不在"迭代器构造/消费站点"这条线上。**

---

## 3. 被证伪的假设

### 3.1 窗口 ABI：以为能降 crossing ≥8×

**原假设**：只读游标 + 64 KiB 租约窗口，可以把每条记录一次 crossing 降一个量级。
**实测**（同一构建 A/B，8 条/窗 vs 1024 条/窗）：墙钟 **57.469→58.442（+0.973 s，更慢）**；按"每条被消费记录"计的 crossing **5,997.6→5,949.6 次/1k（1.008×，要求 ≥8×）**；其中仅 open 就占 **2,961 次/1k**——即使窗口成本归零也降不到 750 次/1k。
**错在哪**：把"窗口交付记录数"当分母（B 组交付 20×，但 99.1% 不被物化），得到 20× 的假象；忽略 open/迭代器滞留。无租约上限时 18.173 s 直接 OOM；加上限 8 后，64 KiB 只服务约 8 个长期迭代器，B 组每次 open 平均只交付 37.1 条（应约 590）。
**现状**：判据 ①③ 均未过，方案按停止条件不进 P2；实验代码已删除。

### 3.2 惰性 open：以为打开时不下沉能省钱

**原假设**：把下降定位从 open 推迟到首次 `next()`，可省掉一部分 open 成本。
**实测**：read_at 后**从未 advance** 的次数 = **0**；552,233 次（60.5%）是"步进后立刻空"的存在性检查，惰性实现下 hasNext 仍要下降。
**错在哪**：把"结果为空"当成"不需要定位"。
**现状**：可省 **≈0 s**；不做。

### 3.3 批量跨界：以为逐条 crossing 是主成本

**原假设**：把逐条 put/get 批量化，能摊掉跨界开销。
**实测**：plain **4.500→3.670 µs/put**（batch32），observed 模型 **6.126→3.947**；全量投影 **0.33–0.35 s（N=32）/ 0.28–0.30 s（N=8）**，占 36.3 s 墙钟的 **0.9–1.0%**。observed 真实单价 21.5 µs 里 15.66 µs 是索引维护，批量化碰不到；observed 的一半节省还依赖跨记录重排。
**错在哪**：把 crossing 当主项；实际每次跨界的固定开销只有 **0.7–1.0 µs**（与 §3.1 的 3.79 µs/read_at 中的 FFM 残差 0.405 µs 同量级）。
**现状**：未产品化；实验代码已移除。

### 3.4 put_observed 的 1.31 s：以为 upcall 是白付的

**原假设**：observed put 21.50 µs vs plain 5.87 µs，差值 15.6 µs 是"每次都跨界回调"的成本，94,148 次合计可去 **1.313 s**。
**实测**：改走默认 `get + plain put` 后，observed **21.53 µs**，与改前持平。分解：get 1.52 + plain put 5.28 + **观察者/索引 14.73**。索引维护 1.475 s（15.66 µs/put）是语义必需；其中仅对象构造 **0.060 s** 可去（实测：`IndexField` 16.1 ms + `DBRecord` 44.5 ms）。
**错在哪**：用两条路径的差值当"可去"，没测替代路径的 add 成本（治理清单 C9）；旧 span 里的 14.7 µs 换条路径也得做。
**现状**：路径二保留（中性）；路径一因 ABI 行为 + 索引/undo 顺序停；**1.31 s 作废**。

### 3.5 6.85 s 的归因：把一个未定价残差当成"可去除池"

**原假设**：12.08 里有 6.85 s 未归因，它代表还能拿走的 DB 工作。
**实测**：它来自**单对** JFR 慢配对的减法（`12.082−0.32−4.08−0.83`）。后续 ThreadCPULoad 显示：CPU 增量 **+15.6 s** 落在 main +8.4、C1/C2 编译器线程 +10.2、JFR 自身 +3.8，分析/反编译线程 ≈0；RIP 叶帧显示 native 仅占主线程 **4.7%**（约 2 s），没有任何单帧超过约 0.15 s；ETW 那次因镜像不匹配不能作证。
**错在哪**：把"未归因"当成"未做的工作"；实际主体是 off-CPU 等待 + JIT/JFR 的额外 CPU，不能按 DB 方法逐项拿掉。
**现状**：6.85 s 作为"可去秒数"**作废**；当前只用 **0.611 s（12.2%）残差**这一同轮口径。

### 3.6 结构性不可达：用单对分解当结构下限

**原假设**：native 全归零仍 ≥**7.17 s**；窗口 + 搬循环 + 消分配仍 ≥**2.90 s**；所以 1.745 s 不可达。
**实测**：后续同轮配对把 Δ 从 12.08 降到 7.14（−4.94）、4.99（−2.147）、**4.05**。当前 Δ **4.05 < 7.17**，直接推翻"native 归零仍 ≥7.17"；7.17 的构成里 4.27 是 `8.35−4.08` 的**推算**，2.58 是**未定价**，二者都不是下界。"把 9.18 s 全部移除"从未实测。
**错在哪**：把单对 JFR 的残差分解当结构常数；把未定价残差当下限；忽略"每改一层构成就变"。
**现状**：**"不可达"作废**；改为"未达到，且现有已量化项不足以闭合 2.30 s"。

### 3.7 最早的 12.08 分桶

**当时的用法**：native 4.08 + Java 非 native 4.27 + GC 0.83 + 其它 0.32 + 残差 6.85；并明确 4.27 已包含在 6.85 内。
**错在哪**：
1. 样本是两轮 G6 干净对（或单对 JFR 慢配对），不是 3×OFF/3×ON 的配对中位；
2. **4.27 是推算**（ThreadCPULoad 的 8.35 减 native 4.08），不是实测；
3. 代码随后已换，构成不可复用；
4. 该组数字在转抄中被重复相加过（`4.08+4.27+0.83+6.85=16.03`，重复计入 4.27）；
5. "native 4.08 s"与后来实测的 native 占比 4.7%×约 37 s ≈ 2 s 不一致（不同轮，仅说明不能沿用）。
**现状**：仅作历史现象保留；当前结论只用同轮配对与逐操作探针。

### 3.8 "15 倍符号抖动"

**原假设**：14,314 次插入 / 948 个最终符号 ≈ 15×，同时约 1.19 万次删除，是同一批符号反复建删。
**实测**：一次导入 JVM 里创建了 **4 个程序**；**94%（13,464 次）属于 gdi32/kernel32/user32 三个临时程序**（4,043 / 5,276 / 4,145），主程序只有 850 次创建、102 次删除。符号记录删除总共 **612 次**；"1.19 万次删除"是 `FieldIndexTable.deleteEntry` 的**索引项**删除调用（更新时先删旧项再加新项）。34 个事务、26 次提交、**0 次 abort**。
**错在哪**：分母用了"最终符号数"而不是"创建来源"；把索引项删除当记录删除。
**现状**：主程序内没有 15× 抖动；能拿的 0.80 s 只能改"是否加载 3 个导入库"的语义。

---

## 4. 方法

### 4.1 同轮配对与阈值怎么定

- **做法**：同一构建、同一配置、同一语料，ON/OFF 交替、单机串行；每模式 3–6 次；**每一对的原始值都留**。
- **主指标**：配对差的中位（`median(ON_i − OFF_i)`），不是"两个中位数之差"。举例：bench-s56 的配对差中位 **7.140 s**，两个中位数之差是 **7.989 s**，两者不能混用。
- **阈值**：取**当轮 OFF 极差**，不取历史值。例子：bench-s56 OFF 极差 2.053 s；wave4 5 对 OFF 极差 0.167 s；task16 1.980 s。
- **分辨力**：`n = (2.80·σ_d / 1.745)²`，`MDE = 2.80·σ_d/√n`。快状态 5 对 MDE 0.715 s；慢状态 5 对 MDE 2.407 s（OFF 极差 2.071 s 已大于门禁），要 10 对才到 1.702 s，属临界。
- **判定**：Δ 必须**超过当轮阈值**才叫"分辨出来"；小于 1.745 s 才叫"过门禁"。"未分辨"不等于 PASS。

### 4.2 为什么必须实测单价而不是推算

两个反例：

1. **open 路线 B 的 2.0–3.4 s 估计**：用 913k 次混合样本的 **3.79 µs/read_at** 均值去乘站点数。s1 实测：0 条 read_at 的边际成本只有 **1.2 µs**（365.6 ms ÷ 303,670），替代探针 **0.67 µs**，净 1.7 µs × 154k ≈ **0.26 s**，与实测 0.265 s 一致；s1 按均值应得 0.58 s，**高估 2.2 倍**。**这个估算作废**；路线本身后来逐站实测落地（§2.3），不能再用均值批量外推。
2. **stub 新建的 5.4 s**：按"25.4 万次 put 都新建"推算。实测只有 **37.0%（94,148 次）** 是 indexed put，其余是 plain put；按实测 21.34 µs 乘真实次数得 **2.009 s**。

规则：收益公式是 `N × c_remove − M × c_add`，`c_add` 必须单独测；只算 remove、把替代成本当零，一律不算收益。

### 4.3 残差怎么闭合

- 当前：7 个调用点合计 **4.382 s**，占配对 4.993 s 的 **87.8%**；残差 **0.611 s（12.2%）**。
- 上一轮：合计 5.596 s，占 7.14 s 的 78.4%，残差 1.544 s（21.6%）。
- 探针归组总和在同一配置内会在 **4.25–4.46 s** 间摆动（±0.1 s），**0.61 s 已接近该方法噪声底**；要再切，需要 JFR 分配采样或 native 逐入口探针，per-call 计时切不开。
- 残差不改名：不叫 instrumentation / contention / 真实类别；只列候选（调用方 Java、FFM/JIT 帧切换、GC）。

### 4.4 跨轮为什么不可比

- OFF 在 32.2–41.5 s 间漂移；同代码的 6 对 Δ 全距 2.99–5.13 s。
- 站点前后值来自不同轮：**不能相减**，更不能加总。分站合计 3.42 s 与配对 4.94 s 的 ~1.5 s 差，就是跨轮 + 对象 GC，未再拆。
- 例子：task16 的 11.034 s（旧构建、同轮有效）、12.08（两轮 G6 干净对）、7.14 s（新代码配对）三者**不能相减**；只能在各自轮次内解释。

### 4.5 单位为什么必须标清

- **read_at ≠ 迭代器构造**：一次导入 **913,110 次 `gn_table_read_at`** 来自 **530,120 个迭代器构造**（1.69 次/构造，因方向翻转/reopen）。"90 万次 open"指的是 `gn_table_read_at`，不是 Java 迭代器数。两者不可相减、不可互换。
- **P1 的分母**必须用"被消费记录"（Java `decode` 物化数 303,839/303,720），不能用"窗口交付记录"（1.67 M/33.4 M）；换分母会把 1.008× 变成 20×。
- **put 的三个口径**：总 put 254,165；indexed 94,148；plain 160,017。observed 路径二之后，plain 变成 254,165、get 多出 94,148（589,169）；单价比较必须用新分母。
- **百分比**写清分母；"上限"写清是 zero-cost removal 还是 1:1 replacement。

### 4.6 证据怎么落盘与校验

- **每轮必留**：四项指纹（`instructions 3045/befa477b1de673c1`、`functions 86/b054479e1bdbd1b7`、`symbols 948/d954180ceb11045b`、`references 1232/50091839f66e939e`）、项目字节（project 4,392,002 / `.gbf` 4,390,912）、B1 三标记（readWrite/undo/redo true、`B1_NATIVE_TABLES` OK）。
- **探针**：`static final` 门控，属性关闭时零开销；测完即删，验收 `probe_refs=0`；临时基准类删除；Rust/Java 重新编译。
- **单测**：stub 阶段 `db.NativeTableStorageTest` **21/21**（含 2 条 stub 专项）；最终 **20/20**（删 2 条 stub 用例、加 1 条 indexed put 观察者用例）；Rust 最近一次 `db::ffi_table` **8/8**。
- **原始产物**：日志、JFR、CSV、RIP 采样与符号化文本、`import.log` 的 `GN_*` 行都落盘；报告只做汇总，关键数字可回到"文件 + 字段"。
- **反例**：wave4 的墙钟只存在控制台，`import.log` 没有 `wall_seconds`，此类数字只能标"控制台转录、不可复核"。

### 4.7 "每改一层构成就变"

- stub 复用后，indexed put 从 4.24 s 降到 1.96 s，"put 占 59.4%"的旧归组立即失效。
- observed 路径二把 put 调用数 160,017→254,165、get 492k→589k，旧单价对比不再成立。
- Route B 后，剩余 554k 次 read_at 中 96.8% 是定位读与枚举取窗，旧的"迭代器构造站点"只占 3.2%。
- 所以：**每轮重新归组、重建平衡表；禁止把上一轮的分桶、单价、残差直接搬到下一轮。**

---

## 5. 未提交改动清单

> 现场读取：`git status --porcelain`、`git diff --numstat`（2026-12-03）。产品代码 **36 个文件 +9,610/−1,863**；全仓含文档/证据 **67 个文件 +9,917/−4,468**（含删除）。均未提交。

### 5.1 产品代码（Java）

| 文件 | 行数 | 改了什么 | 本轮验证 |
|---|---|---:|---|
| `db/NativeTableStorage.java` | +1188/−73 | Route B 点读/存在性通道、窗口读路径、开关缓存、迭代器调整；删除每次 put 新建 upcall stub 的整套机器 | 最终指纹/字节一致；单测 20/20 |
| `db/TableStorage.java` | +133/−0 | 新默认接口：`put(record, observer)`（默认 get+put）、`tracksOwnRoot`、`supportsKeyRangeProbe`、`firstKeyInRange`/`lastKeyInRange`、`getRecordAt`、`invalidateViews` | 同上 |
| `db/Table.java` | +228/−122 | 点读入口、`hasRecord` 快速路径、`nativeAnyKeyAtOrBefore`、懒打开 `NativeLongKeyIterator`、root 变化时重置 storage | 同上 |
| `db/DBRecordCodec.java` | +356/−7 | 新增 `encode(schema, record, MemorySegment, len)`、`decode(schema, key, MemorySegment, offset, len)`；get/put/read_at 去掉 `native→byte[]`、`byte[]→native` 拷贝 | 同上 |
| `db/DBHandle.java` | +39/−35 | storage 生命周期/root 跟踪配套 | 同上 |
| `db/buffers/BufferMgr.java` | +66/−46 | native buffer manager 取还路径配套 | 同上 |
| `db/buffers/NativeBufferMgrBackend.java` | +20/−1 | 同上 | 同上 |

### 5.2 产品代码（SoftwareModeling，Route B 消费侧）

| 文件 | 行数 | 改了什么 |
|---|---:|---|
| `code/CodeManager.java` | +14/−14 | `checkValidAddressRange` 改用 `getRecordAtOrAfter` + `getRecordBefore` |
| `code/DataDBAdapter.java` / `DataDBAdapterV0.java` | +18/−0、+12/−4 | 增加 `getRecordAtOrAfter`/`getRecordBefore` 点读 |
| `code/InstDBAdapter.java` / `InstDBAdapterV0.java` / `InstDBAdapterV1.java` | +19、+10、+12/−4 | 同上 |
| `map/AddressKeyIterator.java` | +119/−33 | 邻域/存在性路径调整 |
| `map/AddressKeyRecordIterator.java` | +215/−31 | 新增 `isEmptyKeyRange`（存在性探针），减少空迭代器构造 |
| `util/AddressRangeMapDB.java` | +117/−9 | 三个邻域取改点读 |

### 5.3 产品代码（Rust native）

| 文件 | 行数 | 改了什么 |
|---|---:|---|
| `src/db/btree/engine.rs` | +1754/−1142 | 读路径 O(1) 结构解析、窗口/游标、has 只查键存在、镜像缓存接线 |
| `src/db/btree/cursor.rs` | +1008/−14 | 游标/窗口跨叶交付、方向与边界处理 |
| `src/db/ffi_table.rs` | +1135/−164 | `read_at`/`read_window`/`iter_next_page` 等导出与窗口读路径；**批量导出已移除**（当前源码无 `put_batch/get_batch`） |
| `src/db/btree/table.rs` | +318/−9 | 表级游标/边界 |
| `src/db/bmgr.rs` | +288/−4 | 页版本/镜像与 release 计数 |
| `src/db/btree/node.rs` | +660/−78 | `NodeImageStore`、结构解析 O(1) |
| `src/db/btree/leaf_var.rs` / `leaf_fixed.rs` / `stats.rs` / `mod.rs` | +43/−22、+5、+6/−6、+1/−1 | 变长叶链、定长叶、统计配套 |
| `include/ghidra_native_db.h` | +115/−0 | 新导出声明 |
| `src/db/ffi_bmgr.rs`、`src/lib.rs` | +100/−1、+1/−1 | 共享 handle 探测、模块注册 |
| `tests/table_persistent_engine.rs`、`src/db/btree/tests.rs` | +335/−4、+713/−33 | 真实持久化/游标/窗口回归 |

### 5.4 测试

`DBRecordCodecTest` (+34/−1)、`NativeTablePersistenceTest` (+14/−1)、`NativeTableStorageTest` (+498/−0)、`TableStorageRoutingTest` (+9/−3)、`VersionFileNativeTest` (+7/−0)；另有未跟踪目录 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/map/`。

### 5.5 文档与证据

- 修改：`docs/programdb/decision-log.md`（+130/−1，DA63 及 Phase 0 状态）、`docs/programdb/design/l1-bplus-tree-design.md`（+85）、`docs/programdb/tools/native-table-real.init.gradle`（+4）、`.superpowers/sdd/2026-11-29-l1-bplus-tree/progress.md`（+22，wave 1–3B 台账）、`docs/programdb/evidence/l1-btree/g6/` 下的 `corpus.json`、`gate-command.txt`、`round-*/metrics|state.json`、`runtime-hashes.json`、`source-hashes.json`（索引/指纹刷新）。
- 未跟踪（新设计/证据）：`design/window-abi-plan.md`、`design/consumer-migration-plan.md`、`design/g6-target-engine-budget.md`、`design/g6-gate-redefinition-proposal.md`、`design/p0-slot-tree-measurement-plan.md`、`design/endgame-storage-record-access-plan.md`、`design/pending-da45-amendment-anchored-open.md`、`design/l1-direction-agnostic-open-design.md`；`evidence/PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md`、`evidence/PERF-REPORT-REVIEW-2026-12-02.md`；`evidence/l1-btree/g6/{da63-wave4,phase0-narrowing,task14e-route1-matrix,task14f-methodology-audit,task14f-phase0-residual,task15-phase1-image-store,task16-on-vs-off-work}/`。
- **提交前曾显示为删除**（相对 `docs/programdb/evidence/l1-btree/g6/`）：`cargo-build.txt`、`g6-failure.json`、`gate-summary.txt`、`gradle-jars.txt`、`profiling/*`、`self-test/*`、`task14-tests/*`、`task-14-report.md`。已逐个从 HEAD 恢复，本次提交不含删除；`jar-build-id.txt` 是修改（删 1 行），不是删除。
- 仓库根还有未跟踪的 `q1jfr-off.jfr`、`q1jfr-on.jfr`、`target-l1table/`，属临时产物。

### 5.6 验证到什么程度

| 项 | 状态 |
|---|---|
| 四项指纹 | 最终二进制在多次 ON/OFF 中完全一致 `[实测]` |
| 项目字节 | project 4,392,002 / `.gbf` 4,390,912 一致 `[实测]` |
| B1 功能 | readWrite/undo/redo true、`B1_NATIVE_TABLES` OK `[实测]` |
| 单测 | `db.NativeTableStorageTest` 20/20；Rust `db::ffi_table` 8/8 `[实测]` |
| 探针残留 | `probe_refs=0`，临时类/批量导出已删除 `[实测]` |
| 完整 G6 脚本 | **未重跑**：最近数字来自手工 3/6 对配对，不是门禁脚本 `[缺口]` |
| 打开周期 | **未在新代码上复测**；旧值为 −0.009 ~ +2.521 s，跨轮不可用 `[缺口]` |
| 全量正式验收 | **未做**：没有 5×OFF/5×ON、没有每轮原始值落盘的门禁报告 `[缺口]` |

---

## 6. 遗留

### 6.1 还能做什么、值多少秒

| 排序 | 项 | 可去秒数 | 依据 | 前置条件 |
|---:|---|---:|---|---|
| 1 | 符号抖动：不加载 3 个导入 DLL | ≈0.80 `[实测单价×次数]` | 13,464 个符号 ×（主表 5.27 + 索引 ≈54 µs） | 导入语义决策；会降低外部符号解析 |
| 2 | Symbols 索引重构（5 热 + 外部 3 个） | 0.71 集中在热索引 / 0.072 才是可删项 | 5 热索引按列实测：138.8+201.8+138.5+129.4+97.9 ms | V7 schema 或 DB 核心 API；热索引删任何一个都破 API/热路径 |
| 3 | 批量跨界 | 0.33–0.35 `[实测外推]` | batch32 投影 | 新调用点 + 跨层 API；observed 半程还依赖重排 |
| 4 | 索引表 native（var-key） | ≈0.3 `[推算，未实测]` | native plain put 5.28 µs 粗估 | 引擎主键改变长组合键；工程量最大 |
| 5 | 索引对象复用 | 0.060 `[实测]` | `IndexField` 16.1 ms + `DBRecord` 44.5 ms（392,072 个对象） | 改 `IndexTable` 插入接口，不改语义 |
| 6 | 残差 0.611 s | 未测 | 单调用点计时噪声底 | JFR 分配采样 / native 逐入口探针 |
| 7 | L2 消费者循环 | 无实测 | 旧模型 2.3–4.2 s（已含在旧 9.18 s 内） | 未授权；旧模型基于作废分桶，需重新取证 |

> 1 与 2 重叠（符号抖动里的索引写入就是 Symbols 索引成本），3 与 2 也部分重叠。**不能把 0.80 + 0.71 + 0.35 相加。**

### 6.2 需要什么决策

1. **门禁口径**：是继续按 1.745 s 硬判，还是按 `g6-gate-redefinition-proposal.md` 把"真值超标 / 贴阈值 / 不可复现"分开？当前 open 周期真值约 +4.99%，正好压在 5% 上，任何规则通过率都趋近 50%。
2. **是否动语义**：符号/导入库（≈0.80 s）与 Symbols schema（≈0.78 s）都能到秒级，但都改变产品行为或工程格式。
3. **是否授权 L2**：把 `iter.next` 与高频 get/put/has 的消费者循环搬进 Rust。旧推算说上限可到 1.20 s，但那是**假设表**，不是实测；在授权前需要一轮同轮配对原型。
4. **是否接受"当前不可达 1.745"**：如果 1–3 都不做，剩余只有 0.060 + 0.35 + 0.3 ≈ 0.7 s 量级，Δ 仍在 3.3 s 以上。

### 6.3 下一步最小验证（按性价比）

1. **补门禁级证据**：对当前二进制跑 5×OFF/5×ON，导入 + 打开双周期，每对原始值落盘；先确认 4.05–4.55 s 在正式协议下可复现。
2. **重测打开周期**：旧值跨轮不可用；打开周期可能已经是 PASS 或已在阈值边缘。
3. **选一个语义项做单站配对**：优先"不加载 3 个导入 DLL"（0.80 s，改动集中），按同轮配对验证净收益与符号质量损失。
4. **残差定价**：用 JFR 分配采样回答 0.611 s 里有多少是 `DBRecord`/`byte[]` 分配，再决定是否值得动 API。

---

## 附录 A：作废 / 不可用数字清单

| 旧数字 | 原用途 | 现状 |
|---|---|---|
| 12.08 分桶（native 4.08 / Java 非 native 4.27 / GC 0.83 / 残差 6.85） | 当作当前构成与收益上界 | **作废**：两轮 G6 / 单对 JFR、4.27 为推算、代码已换；仅作历史现象 |
| 7.17 s "native 归零下限" | 证明不可达 | **作废**：当前 Δ 4.05 < 7.17 |
| 2.90 s "窗口+搬循环+消分配下限" | 证明不可达 | **未证实**：基于未定价 2.58 s 与从未实测的 9.18 s 移除 |
| "结构性不可达" | 结论 | **作废**：改为"未达到，现有已量化项不足以闭合 2.30 s" |
| Route B 2.0–3.4 s 估计 | 站点收益 | **作废**：s1 实测净 0.26 s，均值单价高估 2.2× |
| "25.4 万次 put 都新建 stub → 5.4 s" | stub 收益 | **作废**：只有 94,148 次 indexed，实测 2.009 s |
| "observed upcall 可去 1.31 s" | 下一站 | **作废**：替代路径实测 21.53 µs，差值主要是索引维护 |
| "15× 符号抖动 / 1.19 万次删除" | 符号优化 | **作废**：94% 来自 3 个临时 DLL；记录删除仅 612 |
| 57.64 GB release copies / 51.2 GB allocations / "88% clean" | 拷贝成本 | **作废**（已撤回）：字节/分配量不是时间 |
| DA61 "open 910k→538k" 目标 | 锚点打开验收 | **作废**：实测锚点打开净 +5.84 s |
| task14e 15.06 s 基线 | 基线 | **作废作基线**：单个 ON 减最慢 OFF，控制台转录 |
| task16 11.034 s | 进度对比 | **同轮有效，但不可与 12.08/7.14 相减** |

## 附录 B：素材索引

**仓库内（`D:\prog\github\ghidra-l1btree`）**

- [decision-log.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/decision-log.md)（DA45 / DA46 / DA62 / DA63）
- [g6-target-engine-budget.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/g6-target-engine-budget.md)
- [PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md)
- [PERF-REPORT-REVIEW-2026-12-02.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/PERF-REPORT-REVIEW-2026-12-02.md)
- [phase0-narrowing/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/phase0-narrowing/report.md)
- [task16-on-vs-off-work/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task16-on-vs-off-work/report.md)
- [task15-phase1-image-store/report.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/task15-phase1-image-store/report.md)
- [da63-wave4-evidence.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/evidence/l1-btree/g6/da63-wave4/raw/da63-wave4-evidence.md)
- [window-abi-plan.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/window-abi-plan.md)
- [consumer-migration-plan.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/consumer-migration-plan.md)
- [p0-slot-tree-measurement-plan.md](file:///D:/prog/github/ghidra-l1btree/docs/programdb/design/p0-slot-tree-measurement-plan.md)
- [progress.md](file:///D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/progress.md)（wave 1–3B 台账）

**本轮证据目录（`C:\Users\qiang\Documents\Trae-CN\temp_20261201_01`）**

- [balance-table.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/balance-table.md)
- [unit-cost-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/unit-cost-result.md)
- [stub-reuse-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/stub-reuse-result.md)
- [regroup-499-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/regroup-499-result.md)
- [observed-put-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/observed-put-result.md)
- [index-maintenance-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/index-maintenance-result.md)
- [batch-crossing-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/batch-crossing-result.md)
- [symbols-index-decision.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/symbols-index-decision.md)
- [symbol-churn-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/symbol-churn-result.md)
- [p1-crossing-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/p1-crossing-result.md)
- [open-cost-result.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/open-cost-result.md)
- [blindspot-evidence.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/blindspot-evidence.md)
- [window-abi-plan.md（原始副本）](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/window-abi-plan.md)

> 说明：`p0-slot-tree-measurement-plan.md` 与 `consumer-migration-plan.md` 实际位于仓库 `docs/programdb/design/`，不在 `temp_20261201_01`；上表按实际位置引用。
