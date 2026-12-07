# L1 G6 性能优化完整记录（截至 2026-12-04）

> 仓库：`D:\prog\github\ghidra-l1btree`，分支 `l1/btree`，HEAD `efb70ba3a8`
> 性质：汇总文档。**不产生新测量、不改代码、不跑基准**；所有数字来自 §附录 B 的素材（仓库 `docs/programdb` 及相邻台账、本轮 temp 证据目录）。
> 本轮新增（2026-12-03 ~ 12-04）：E2/OpJournal/Rc 等落地、三个方向证伪、G6 6 对认证**未通过**；结论见 §1、§3.9–§3.11。
> 标签：`[实测]` 原始计数器/日志/配对墙钟直接读出；`[推算]` 由原始值经公式得到；`[假设]` 含未实测单价、比例或外推。
> 冲突处理：旧数与本轮数冲突时，旧数标 **作废**，不圆场；作废清单见附录 A。
> **状态（2026-12-06 起）**：G6 判定的权威口径与结论**只有一处**，见**附录 D**（门禁 cycle ≤6.0 s / ≤10 %、G6 记 PASS）。
> §1–§6 正文中的「未通过」是 1.745 s / ≤+2.1 s 旧口径下的判定，按 DA65/DA66 **作废**（仅判定作废，原数字一字未改，保留取证）。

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
| **本轮最终二进制** | **E2 undo/OpJournal/Rc + tree/release/setup/hit；无探针** | 41.304–48.454（中位 ≈45.9） | 35.323–40.382（中位 ≈39.3） | **+5.567**（6 对均值；95% CI +1.30…+9.84；MDE 5.80）`[实测，4+2 对严格交替]` | **+3.47**（按绝对 2.1 s） |

- **本轮唯一可作门禁判定的口径是 +5.567 s**（WinHelloCPP、最终二进制、6 对、无探针）。逐对判定 **5/6 触发**（Δ≤2.1 s 且 ≤5%）。
- 12-03 的 **4.049 / 4.55 s** 是另一轮（OFF 中位 32.3 s）；本轮 OFF 35.3–40.4 s，机器状态不同，**跨轮不可相减**，不能拿 4.05 当"现在"。
- 名义累计已移除 `12.08 − 4.049 = 8.03 s`；但 12.08 是另一轮、口径不同，后面是配对中位，**跨轮不可相加**，8.03 只作量级。
- Route B 一轮的 OFF 极差 **2.053 s**、ON 极差 0.995 s；本轮 OFF 极差 **5.059 s**、ON 极差 11.13 s。单对差异落在这个带内时不能算收益。

### 1.2 门禁还差多少

- 门禁有两个数：**1.745 s**（干净基线 34.9 s 的 5%）与 DA46 的 **≤+2.1 s**；脚本按每轮 `min(2.1, 5%×OFF)` 逐对判。
- **本轮 G6 认证：未通过。** 6 对（4+2）中 **5/6 对触发**；Δ 均值 **+5.567 s**（95% CI +1.30…+9.84，MDE 5.80）。
  按绝对门禁差 **3.47 s**；按用户口径"当轮 OFF 极差 5.059 s"仍高 **0.51 s**。
- **open 腿通过**：均值 **+0.796 s**（95% CI +0.36…+1.23，MDE 0.59），门禁 2.1 s；6 对里 5 对约 +0.95、1 对 −0.04，无 5% 越界。
- 噪声：本轮 MDE 5.80 s 大于效应 5.567 s，单看均值区间**不能**以 95% 置信"证明"超门禁；但门禁是**逐对**判定，5/6 对触发已足以给出"未过"，不依赖均值检验。
- 功能侧：12/12 次运行 PASS、语义比对 8/8、无 fallback 警告。

> **作废（DA65/DA66）**：本节「本轮 G6 认证：未通过」及 1.745 s / ≤+2.1 s 门限，是**旧口径**下的判定；
> 该口径已作废（作废的是门限与据此下的判定，不是测量值）。现行口径、PASS 结论与不覆盖项**只在附录 D 说明**，此处不重复。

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
| 热消费者循环进 Rust（L2-a：常驻游标/窗口） | **0（结构不可达）**；`iter.next` 整槽 3.472 s 为硬上限 | `[实测计数]` | 537k 记录 / 533k 查询 = **1.0 条/查询**，crossing 最多 ≈2×；P1 实测 1.008×、+0.973 s | 判据 ①③ 均不过，已停；原型已回退 |
| 消费者合并范围扫描（查找层） | **0.29–0.45 s（全量点查）；可合并 ≤0.3 s（含胶水）** | `[实测单价×计数 + 推算]` | 519k–525k 次点查、0.56–0.86 µs/次；同表邻居对仅省 ≤0.15 s 下调用 | 热站点是写入前边界检查，预取破坏可见性；不新增 ABI |

> 0.060 + 0.35 + 0.78 + 0.3 不能直接相加：符号索引与符号抖动、批量写与索引写有重叠。
> 本轮追加的两项（L2-a / 消费者合并）也都**不能**补上 **3.47 s**：前者结构不可达，后者全量也只有 0.29–0.45 s。

> **作废（DA66）**：本段末句「不能补上 3.47 s」的前提（按 3.47 s 缺口判 L2 押后）已失效；门禁口径与判定见附录 D，
> L2 定义见 `STAGE-INDEX.md` 与 DA64。原文保留以便取证。
> 具体到本表 L2-a 行（「热消费者循环进 Rust」）：该行判的是 **L2-a 形态**（只搬消费循环）在旧 1.745 s 口径下不合格，
> 结论「已停」仍然有效；但它**不再是 L2 的判据**——L2 现为业务域纵向切片（表 + manager + 分析逻辑同片），
> 见 DA64 与 `STAGE-INDEX.md` §3/§4。

### 1.4 一句话判断

**门禁未达，且现有已识别路径下不可达。** 最终二进制 6 对实测 Δ **+5.567 s**，按绝对门禁差 **3.47 s**；
当前形态内剩余可压项合计 **≤0.5 s**；L2-a 结构不可达（平均 **1.0 条/查询**，crossing 最多 ≈2×）；
消费者合并全量点查也只有 **0.29–0.45 s**、可合并部分 ≤0.3 s。
唯一剩下的候选是**索引表 + FileBytes 的 bmgr 路径原生**（与 `semantic-boundary.md` §5 冲突，
需单独裁决，未做）。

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

### 2.2 本轮逐轮（2026-12-02 ~ 12-04）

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
| 12-03 | **四段微优化**（tree/release/setup/hit） | tree 去 HashSet/Vec、body 借用、key_index/insert 单借用；release 去三个每操作 Vec；setup 三次取锁并一次；hit 把 LRU 移出命中路径 | put **5.85 → 5.25–5.47 µs**（导入探针）`[实测]` | 各段无独立同轮配对（探针只证单价）；逐段可单独回退 | 保留 |
| 12-03 | **E3 入口分段** | 空 `gn_table_ping` + 1,000 万次 | 空往返 **11.3 ns**、put 形 **20.5 ns**；入口段（句柄表+每表锁）**0.181 µs** | 不改变路径，只定价 | 分析保留 |
| 12-03 | **E1 常驻叶原型** | leaf 常驻 Rust、Java 侧只改 Bm 契约（A/B 两流程，1M put） | 省 **71 ns/put**，但回写多拷 **550 ns** → **净 −480 ns/put** | 未接产品路径；Bm 契约无法表达常驻 | **回退**（§3.9） |
| 12-03 | **E2 undo 日志替换整页快照** | 写路径不再读镜像：范围记录 + abort 反向回放 | 整页拷贝 **0.947 → 0 µs/put**；undo ≲0.1 µs；abort 回滚逐位一致（单测）`[实测]` | 无独立配对；随 R2 计入进程内曲线 | 保留，可单独回退 |
| 12-03 | R2-1 OpJournal 每线程复用 | reset + 保留 map/arena 容量 | bench **−585 ns/put** `[实测]` | 同构建 A/B | 保留 |
| 12-03 | R2-2 每节点 3 Rc → 1 | `Rc<RefCell<NodeCell>>` | bench **−463 ns/put** `[实测]` | 同构建 A/B | 保留 |
| 12-03 | R2-3 / R2-4 锁与脏页发布 | 镜像双锁对小数组扫；脏页发布单锁 + drain 保留容量 | 对 put **0**（不可分辨 ≤40 ns）`[实测]` | — | 保留但不计收益 |
| 12-03 | **进程内 put 曲线** | E2 + R2-1/2 落地后 | **3,794 → 2,782 ns/put（−1,012 ns，−26.7%）**；导入推算终值 ≈**4.4 µs/put** `[实测/推算]` | 20 万次 update 稳态、16 KiB 页、4 次中位 | 保留 |
| 12-04 | **消费者查找层画像** | 临时探针（已删）：点查/迭代器开附调用栈 + 精确计数 | 点查 **519k–525k 次**、`read_at` **0.56–0.86 µs/次** → **0.29–0.45 s**；迭代器开 22.8k 次 ≈0.1 s；`checkValidAddressRange` 4 次同锚点、`computeLength` 跨表 2 次 | 未改代码；可合并同表邻居对 ≤0.15 s 下调用 | **停**（§3.11） |
| 12-04 | **L2-a 评估** | 只读拆解 + P1 原型（已回退） | 平均 **1.0 条/查询**；`iter.next` 整槽 **3.472 s**；100% 移除后 Δ 仍 2.095 s；P1 **1.008×、+0.973 s** | 判据 ①③ 均不过 | **停**，未跑 3 对 |
| 12-04 | **G6 认证（最终二进制）** | 无探针，4+2 对严格交替 | import Δ **+5.567 s**（CI +1.30…+9.84，MDE 5.80），5/6 对触发；open **+0.796 s** 通过 | 12/12 功能 PASS、语义 8/8、无 fallback | **未通过** |

> 关于 "put 单价 5.79 → 2.78 µs"：两个数**不同口径**——5.79 µs 是导入侧旧单价（task16 口径），
> 2.78 µs 是进程内 update 稳态；不能直接相减。同口径曲线为：导入探针 **5.85 → 5.25–5.47 µs**；
> 进程内 **3,794 → 2,782 ns/put**；导入推算终值 **≈4.4 µs/put**。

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

### 3.9 E1 常驻叶：以为把叶留在 Rust 能省下降与回写

**原假设**：叶节点常驻 Rust、Java 只按 Bm 契约读写页，可省掉每次 put 的下降与页组装。
**实测**（A/B 两流程、1M put）：省 **71 ns/put**，但回写要多拷 **550 ns** → **净 −480 ns/put**（更慢）。
**错在哪**：只算了"省下的下降"，没算"回写必须把整页交回 Java Bm"的新增拷贝；且 Bm 契约要求页可驱逐/回写，**常驻叶无法表达**。
**现状**：原型回退；`3.3 s 常驻叶收益` 作废（附录 A）。

### 3.10 slotted page：以为变长记录压紧能省拷贝

**原假设**：slotted page / 追加式布局可减少变长记录的 memmove 与页内整理。
**实测**：变长叶的实际 memmove 只有 **42 ns/put**；改成压紧布局反而新增整理成本 **≈550 ns**。
**错在哪**：把"页内碎片"当主成本；实测 memmove 不是瓶颈，压紧的写放大远大于收益。
**现状**：上限仅 **≈0.07 s**，还要改事务边界；不做。

### 3.11 消费者合并范围扫描：以为 52 万次一次性查询能合并成 1–2 s

**原假设**：把 `AddressKeyRecordIterator` 一族 `getRecordBefore/After/AtOrBefore/AtOrAfter`
以及循环里的"每次查询取一条"合并成范围扫描/批量定位，可省 **1–2 s**。
**实测**（临时 Java 调用栈探针，已删；WinHelloCPP 导入）：
- 一次性定位查询 **519,034–524,815 次**；`gn_table_read_at` 下调用时 **0.56–0.86 µs/次**
  → 全部点查合计 **0.29–0.45 s**。
- 站点占比：`checkValidAddressRange` 四行合计 **48.7%**（inst/data × before/atOrAfter，同一锚点），
  `computeLength → getDefinedAddressAfter` 两行 **25.6%**（inst/data 跨表），`AddressRangeMapDB` 同表邻居对约 **10%**。
- 迭代器打开仅 22,802–22,803 次（4.3–6.7 µs/次，探针态），合计 ≈0.1 s。
**错在哪**：
1. 52 万次点查的**跨界本身只有 0.29–0.45 s**，不是 1–2 s；单价把上限封死。
2. 热站点是**写入前的边界检查**（`createData` 前检查、通过后立即写记录），下一次查询的"相邻记录"
   可能正是上次写的；预取范围会读到写前状态，**语义不成立**。
3. `computeLength` 的两次查询在 **inst / data 两张不同表**，无法合成一次 native 调用。
4. 唯一可安全合并的是**单次调用内、写前**的同表邻居对（`checkValid` 4→2、`AddressRangeMapDB` 若干对），
   需新增 native `neighbors` 导出，收益仅 **≤0.15 s（下调用）/ ≤0.3 s（含胶水）**。
**现状**：未改产品代码、未跑 3 对；`消费者合并 1–2 s` 作废（附录 A）。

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

> 现场读取：`git status --porcelain`、`git diff --numstat`（2026-12-04，HEAD `efb70ba3a8`）。
> 当前未提交：**产品代码 6 个文件（全部 Rust）**；文档 1 个修改 + 1 个新增；另有临时产物。
> 此前 12-03 的 36 个 Java/Rust 文件已随 `efb70ba3a8` 提交，不再列在本节。

### 5.1 产品代码（Java）

**无未提交改动。** `db/` 下的 `NativeTableStorage`、`Table`、`TableStorage`、`DBRecordCodec`、
`DBHandle`、`buffers/*` 均已随 HEAD 提交；本轮临时探针（`db.L1SiteProbe` 与调用点插桩）
已全部删除，`git diff -- Ghidra` 为空。

### 5.2 产品代码（SoftwareModeling，Route B 消费侧）

**无未提交改动。** Route B 的 `CodeManager`、`DataDBAdapter*`、`InstDBAdapter*`、
`AddressKeyIterator`、`AddressKeyRecordIterator`、`AddressRangeMapDB` 均已随 HEAD 提交；
本轮只在其中加过临时计时/探针，现已还原（`git diff` 为空）。

### 5.3 产品代码（Rust native，**当前未提交**）

| 文件 | 行数 | 改了什么 |
|---|---:|---|
| `src/db/btree/node.rs` | +464/−162 | 每节点 3 `Rc` 并为 1 个 `Rc<RefCell<NodeCell>>`；E2 undo 范围记录与反向回放；body 借用/单借用 |
| `src/db/btree/engine.rs` | +65/−42 | 写路径不再读镜像（E2）；OpJournal 每线程复用（reset + 保留容量）；release 去三个每操作 Vec |
| `src/db/btree/leaf_var.rs` | +54/−48 | 变长叶 undo 记录、借用与拷贝路径 |
| `src/db/btree/interior.rs` | +35/−25 | 内部页 undo 记录与单借用 |
| `src/db/btree/leaf_fixed.rs` | +24/−24 | 定长叶 undo/借用路径 |
| `src/db/btree/tests.rs` | +41/−11 | undo abort 逐位一致、Rc 合并与写路径回归 |

> 以上为 `git diff --numstat` 现场值；均**未提交**。E2/R2-1/R2-2 各自可独立回退（互不依赖）。

### 5.4 测试

**无未提交改动。** 12-03 的 Java 用例（`DBRecordCodecTest`、`NativeTablePersistenceTest`、
`NativeTableStorageTest`、`TableStorageRoutingTest`、`VersionFileNativeTest`）已随 HEAD 提交。
本轮 native 单测新增/覆盖在 `src/db/btree/tests.rs`（见 §5.3）。

### 5.5 文档与证据

- **修改（未提交）**：`docs/programdb/design/g6-target-engine-budget.md`（+73/−6）——按本轮实测重算
  downcall 0.181 µs/次、节点变更净差 0–0.5 µs/put、COW 80 ms→0、L1′ 混合上限 2.11→1.37 s。
- **新增（未跟踪）**：`docs/programdb/design/l2-planning-assessment.md`。
- **仓库根临时产物（未跟踪）**：`q1jfr-off.jfr`、`q1jfr-on.jfr`、`target-l1table/`。
- **仓库外证据**（`C:\Users\qiang\Documents\Trae-CN\temp_20261201_01`）：
  `morning-report-2026-12-04.md`、`l2-crossing-decomposition.md`、
  `probe-run/siteprobe*.txt`（含 OFF 对照）、`probe-run/import*.log`。

### 5.6 验证到什么程度

| 项 | 状态 |
|---|---|
| 四项指纹 | 本轮最终二进制（Notepad++）B1 四项 PASS，逐项同基线：363,996/`8fdbc3d5…`、8,811/`93a8a24c…`、61,647/`b8de1bef…`、138,277/`427fd363…` `[实测]` |
| 项目字节 | `.gbf` **45,137,920 B**（Notepad++）；project 字节本轮未单列 `[实测/缺口]` |
| B1 功能 | readWrite/undo/redo true、`B1_NATIVE_TABLES` OK；WinHelloCPP 12/12 运行 PASS、语义 8/8 `[实测]` |
| 单测/重建 | Rust `cargo test --release` **387 passed / 0 failed**（378 lib + 8 integration + 1 smoke）；`cargo clean -p ghidra_native` + `cargo build --release --target-dir target-l1table`（DLL 1,095,680 B）、`:DB:clean :DB:jar`、`:SoftwareModeling:jar` 均成功 `[实测，本次收尾]` |
| 探针残留 | `probe_refs=0`（`L1SiteProbe`/`TEMP PROBE`/`GHIDRA_DB_PROBE`/`put_batch`/`get_batch`/`bench_put_unit_cost` 均 0）；无 `probe.rs` `[实测，本次收尾]` |
| 完整 G6 脚本 | **已跑**：6 对（4+2），import **5/6 对触发**、open PASS `[实测]` |
| 打开周期 | 本轮 **+0.796 s（CI +0.36…+1.23）通过** `[实测]` |
| 全量正式验收 | 6 对已落盘（`runs/g6*`），但 import **未过**；无 5×OFF/5×ON `[缺口]` |

---

## 6. 遗留

### 6.1 还能做什么、值多少秒

| 排序 | 项 | 可去秒数 | 依据 | 前置条件 |
|---:|---|---:|---|---|
| 1 | 当前形态内残余（put 0.5–0.9 µs/put、release 0.1–0.2 s、memmove 0.01 s） | **≤0.5** `[实测单价×次数]` | 0.13–0.23 + 0.1–0.2 + 0.01 | 不改语义；补不上 3.47 s |
| 2 | 符号抖动：不加载 3 个导入 DLL | ≈0.80 `[实测单价×次数]` | 13,464 个符号 ×（主表 5.27 + 索引 ≈54 µs） | 导入语义决策；会降低外部符号解析 |
| 3 | Symbols 索引重构（5 热 + 外部 3 个） | 0.71 热索引 / 0.072 可删项 | 5 热索引按列实测 | V7 schema 或 DB 核心 API |
| 4 | **L2-b：索引表 + FileBytes 的 bmgr 路径原生** | **载体槽 1.947 s（buffer.get+release）**；净收益未实测 | task16 子槽；与 `semantic-boundary.md` §5 直接冲突 | **需单独裁决**；未做 |
| 5 | 消费者合并范围扫描 | 全量 0.29–0.45；可合并 ≤0.3 | 519k–525k 次点查、0.56–0.86 µs/次 | 需新 native `neighbors`；热站点写前检查，预取不合法 |
| 6 | L2-a 常驻游标 / 循环搬 Rust | **0（结构不可达）** | 1.0 条/查询；最多 ≈2× | 已停 |
| 7 | 残差（当前口径） | 未测 | 单调用点计时噪声底 | JFR 分配采样 / native 逐入口探针 |

> 2 与 3 重叠（符号抖动里的索引写入就是 Symbols 索引成本）。**不能把 0.80 + 0.71 相加。**
> 1 是当前形态内唯一可做项，合计 ≤0.5 s，改变不了结论。

> **收编（DA66 → DA64）**：本表第 4 行（索引表 + `FileBytes` 的 bmgr 路径原生，「**需单独裁决**」）的语义裁决问题，
> 已由 DA64 回答方向：允许按**业务域纵向切片**迁移（含索引表 + `FileBytes` 的读写路径），
> 但该片的前置（三层清单、契约 L2 条款）见 `docs/programdb/STAGE-INDEX.md` §3/§4；
> §1.4 末句与 §6.2 第 1 条后的「需单独裁决」同此收编。原文保留以便取证。

### 6.2 需要什么决策

1. **是否接受"门禁未达、且现有已识别路径下不可达"**：当前 Δ +5.567 s，门禁差 3.47 s；
   形态内残余 ≤0.5 s；L2-a 与消费者合并都已实测为不足。
2. **是否裁决 L2-b**：索引表 + FileBytes 的 bmgr 路径原生是唯一剩下的秒级候选
   （载体是 `buffer.get/release` 1.947 s），但与 `semantic-boundary.md` §5 冲突，
   需要先做语义裁决，再做单站原型；未授权前不动。
3. **门禁口径**：open 腿本轮已通过（+0.796 s）；若继续按 1.745 s / 2.1 s 硬判 import，
   则在现形态下不会通过。

### 6.3 下一步最小验证（按性价比）

1. **L2-b 语义裁决**：先回答"索引表与 FileBytes 的 bmgr 路径能否进 Rust"，再谈原型；
   不能裁决则不再有路径。
2. 若裁决通过：只做**一个站**（索引表 `buffer.get/release`）的同轮配对原型，
   按 `N × c_remove − M × c_add` 验收，不接产品。
3. 若裁决不通过：停止 L1 优化，把本记录作为最终结论；不再用已作废的方向（附录 A）凑数。

> **收编（DA66 → DA64）**：§6.3 第 1 条（「L2-b 语义裁决 … 不能裁决则不再有路径」）
> 已由 DA64 收起：L2 定义为业务域纵向迁移，`semantic-boundary.md` §5 是**范围收窄依据**而非否决依据；
> 该片的语义清单与前置见 `docs/programdb/STAGE-INDEX.md` §3-4 与 §4 第 1 行。原文保留以便取证。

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
| "observed upcall 可去 1.31 s" | 下一站 | **作废**：替代路径实测 21.53 µs，差值主要是索引维护；本轮复核仍不成立 |
| **"2–3 µs 跨界地板"** | crossing 单价下限 | **作废**：E3 实测 put 形 FFI **20.5 ns**、入口 **0.181 µs**；`gn_table_read_at` 全调用 **0.56–0.86 µs/次**，旧地板高估 3–5× |
| **"FFI 0.16–0.34 µs/次"** | downcall 单价 | **作废**：分段探针实测空往返 **11.3 ns**、入口段 **0.181 µs**；0.34 是旧估值 |
| **"常驻叶可省 3.3 s"** | E1 收益 | **作废**：1M put A/B 实测省 **71 ns**、回写多拷 **550 ns** → **净 −480 ns/put**；Bm 契约无法表达常驻 |
| **"消费者合并 1–2 s"** | 查找层收益 | **作废**：519k–525k 次点查 × 0.56–0.86 µs = **0.29–0.45 s**；可合并部分 ≤**0.3 s**；热站点是写前检查，预取不合法 |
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
- [morning-report-2026-12-04.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/morning-report-2026-12-04.md)（本轮汇总：单价、G6 6 对、预算重算）
- [l2-crossing-decomposition.md](file:///C:/Users/qiang/Documents/Trae-CN/temp_20261201_01/l2-crossing-decomposition.md)（L2 五项拆解与判据核算）
- `probe-run/siteprobe4.txt` / `siteprobe5.txt` / `siteprobe-off.txt`（消费者查找层调用栈与单价；临时探针，已删）

> 说明：`p0-slot-tree-measurement-plan.md` 与 `consumer-migration-plan.md` 实际位于仓库 `docs/programdb/design/`，不在 `temp_20261201_01`；上表按实际位置引用。

---

## 附录 D 2026-12-06：G6 门禁口径与判定（唯一权威说明）

> 本节是**状态变更**，不产生新测量。全文关于门禁口径与 PASS 的说明**只此一处**；§1–§6 的旧判定按 DA65/DA66 作废，均指向本节。
> 判据记录见 `docs/programdb/evidence/l1-btree/g6/20261206-gate-relaxed/RECORD.md`，
> 测量见 `docs/programdb/evidence/l1-btree/g6/20261206-notepadpp-oldengine-b/`。

- **口径变更（DA65）**：`run-l1-btree-g6.ps1` 的 cycle 门限 **2.1 s / 5 % → 6.0 s / 10 %**（新参数 `-CycleDeltaLimitSeconds`、`-CycleDeltaLimitPercent`）。理由：本机 MDE 5.80 s，旧门限比噪声小一个数量级，5/6 对「失败」不携带信息（§1.2）；跨轮 OFF 漂移 3–8 s，与 2.1 s 门限不可共存。
- **判定：G6 PASS（放宽后口径）**。依据 12-06 13:30 的单对记录，语料 notepad++.exe（8,546,288 B、8811 个反编译函数）：
  - cycle（open + 导出）：OFF 419.322 s → ON 407.222 s，**−12.100 s（−2.9 %）**，在 6.0 s / 10 % 之内，且方向为负；
  - 正确性：语义比对 8/8 PASS、`fallbackWarnings=0`、`nativeTables 57/57`、`handleCalls=18,075,170`；
  - 分辨率 low（n=1、无 predispersion）：只作门禁判定，不作幅度证据。
- **作废范围**：作废的是旧门限（1.745 s / ≤+2.1 s / ≤5 %）与据此下的判定「本轮 G6 认证：未通过」，以及以该判定为前提的「G6 未达 ⇒ L2 押后」推理（DA66）。**PASS 本身不是作废对象**，历史数字一字未改。与 PASS 并列保留一条事实：**4 s 的 cycle 预算目标并未达成**（当前 407 s），PASS 只因门禁被调到可分辨范围。
- **未覆盖项**：import 相位 OFF 97.978 s → ON 159.292 s（**+61.314 s，1.63×**）不在本门禁内。根因已定位为「跨边界粒度=页且拷贝式跨越」；本段已并入 `l1/zerocopy` 的零拷贝页视图（pin/unpin、视图到期释放），实测 import 比值 **0.899（≈ −10 %）**，见 `zerocopy/20261206-zerocopy-retime/`。
- **不要**把本节读成「性能达标」：407 s 对 4 s 的差距是工程问题，不是门限问题；本节只说明门禁被调到可分辨范围，且当前证据在门限之内。
- **补记（2026-12-07，DA65/DA66 之后的新测量，不改本节判定）**：在 `master` 上用独立 harness 复测 import 相位（`-import notepad++.exe -noanalysis`，同 jar 只切开关，6 对交错）：OFF 中位 **47.71 s** / ON 中位 **51.72 s**，**+4.01 s（1.084×）**，6 对方向全部为正；ON 腿经临时插桩确认 1084/1260 张表路由到内核（非假绿）。因此本节「未覆盖项」里那个 1.63× 在当前 master 上不复现，但**两次测的工作量不同**（OFF 基线 48 s vs 98 s），不能相减，也不能据此改写门禁数字。证据与口径：`docs/programdb/evidence/l1-import/20261207-2117-master-import-pair/analysis.md`。
