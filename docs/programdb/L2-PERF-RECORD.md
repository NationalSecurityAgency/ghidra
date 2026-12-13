# L2 原生行路径性能优化完整记录（截至 2026-12-13）

> 仓库：`D:\prog\github\ghidra`，分支 `master`，HEAD `64df94de3d`
> 性质：汇总文档。**不产生新测量、不改代码、不跑基准**；所有数字来自 §附录 B 的素材。L2 优化主线自 2026-12-12（DA140 解禁条件）至 2026-12-13（DA154–DA156 五刀），截至本记录：**≤+10% OFF 达标（+3.48%）；两开关已于 2026-12-13 经 DA158 另立单翻默认（默认开），本记录其后的「默认仍关」表述均为翻默认前快照（订正见 DA166）**。
> 「L2」指 Ghidra DB 业务域纵向切片的原生行路径（`nativeL2IndexRow` 索引行流 + `nativeCodeRowCodec` 代码行编解码）；本记录主体是 LS-3 T2（索引行流）的性能归因链（WinHelloCPP 导入+全分析写路径 A/B，DA152/DA154/DA156 六腿），翻默认须两开关打包另立单；code 行编解码本身无独立写路径 A/B 数字，不在此单独记性能。
> 标签：`[实测]` 原始计数器/日志/配对墙钟直接读出；`[推算]` 由原始值经公式得到；`[假设]` 含未实测单价、比例或外推。
> 冲突处理：旧数与本轮数冲突时，旧数标 **作废**，不圆场；作废清单见附录 A。
> **判定权威**：台账条文（DA152/DA154/DA156）为唯一权威，本记录**只汇总、不另立裁决**；本记录与 DA 条冲突时以 DA 条为准。

---

## 0. 三句话读法

1. 只看**同一轮、同一构建、交替 ON/OFF** 的配对差；跨轮只能看方向，不能相减。
2. 只认**实测单价**：`N × c_remove − M × c_add`，两边都要测；全表均值与"每次调用都如此"的推算一律不作依据。
3. 每改一层，剩余构成就变：上一轮的归组表不能搬到下一轮用。
4. 标签只加在会改变结论的数字旁；表内未标 `[推算]`/`[假设]` 的数值，均来自对应轮次的实测日志或计数。

---

## 1. 结论

### 1.1 现在 Δ 落在多少

| 节点 | 代码状态 | ON（s，中位） | OFF（s，中位） | 同轮配对 Δ | 距 ≤+10% OFF |
|---|---|---:|---:|---:|---:|
| 起点（DA152） | DA150 prime + DA151 消费期回退；DLL `356187c7…` | 59.0 | 45.6 | **+13.4 s（+29.4%）** `[实测，n=3 交错六腿]` | +8.84 s（阈值 50.2 s） |
| 第二刀后（DA154 回溯登记） | prime 保留游标 | 53.9 | 45.2 | **+19.2%** `[实测，DA154 条回溯登记；六腿原始值未单独留档]` | — |
| 第三刀后（DA154） | 维护写 Arena 复用 + 点查表句柄复用；DLL `be7f8bad…` | 58.5 | 45.3 | **+28.3%**（成对 +13.0/+12.9/+13.2 s）`[实测]` | 未达 |
| **最终（DA155/DA156 合并复测）** | **共享句柄懒打开删 prime + field-key 事务零拷贝借用；DLL `3418651b…`** | **47.6** | **46.0** | **+1.6 s（+3.48%，比值 1.0348）** `[实测]` | **达标**（阈值 50.6 s，余量 3.0 s） |

- **本轮唯一可作判定口径的是最终六腿 +3.48%**（WinHelloCPP 导入+全分析、同口径 n=3 交错六腿、最终 DLL）。成对差 +1.7/+1.1/+2.1 s，中位 ON-OFF 差 +1.6 s；DA156 条同步登记「比值 1.0348」，与最终壁钟中位比一致（46.0×1.0348=47.6）。
- 12-12 的 **+29.4%（+13.4 s）** 是另一轮（机理未修：DA150/DA151 之前）；DA154 的 **+28.3%** 是第三刀轮次。**跨轮不可相减**：OFF 中位在 45.2–46.0 s 间漂移、ON 中位跨度 47.6–59.0 s，「+29.4% → +3.48%」只作量级叙述（DA156 条登记「已优化约 11.8 s」，为跨轮名义差），不得当作单值收益相加。
- 最终轮 OFF 极差 0.6 s（45.5–46.1）、ON 极差 0.5 s（47.2–47.7）；成对差极差 1.0 s。**单刀改动若预期收益 <2 s 级，在此噪声带内不可分辨**，须合并复测定论（DA155/DA156 合并复测即此理由）。

### 1.2 目标还差多少

- 目标（DA152 §三立项）：**≤+10% OFF**（ON 中位 ≤ OFF 中位×1.10），保持字节等价/行数复原/六腿正确性不回退；达标前 `nativeL2IndexRow` 与 `nativeCodeRowCodec` 默认续关。
- **最终判定：达标。** +3.48% < +10%，阈值 50.6 s，ON 中位 47.6 s 余量 3.0 s；六腿 `exit=0`、`scriptErrors=0`、`lockedBuffer=0`，ON 腿 `fallbackWarnings=0`，Symbols 1674 / Label History 1881 行数六腿全等 `[实测]`。
- **达标 ≠ 翻默认。** 两开关默认仍关：`nativeL2IndexRow`（`Ghidra/Framework/DB/src/main/java/db/NativeIndexFieldIterator.java:73`，`Boolean.getBoolean` 默认 false）、`nativeCodeRowCodec`（`Ghidra/Framework/DB/src/main/java/db/NativeCodeRowCodec.java:60`，默认 `"false"`）。翻默认须另立单裁决并跑全门禁，本轮明确未翻（DA156 §三）。**【2026-12-14 回填（DA166）：翻默认已由 DA158 单独裁决并落地——两开关现行默认均为 `"true"`（`NativeIndexFieldIterator.java:74`、`NativeCodeRowCodec.java:60`、行号以代码树为准），本节文字为 DA158 前快照保留作史，不得作现行默认值依据。】**
- 噪声边界：剩余 +1.6 s 中位差在 n=3 噪声带内，DA156 条登记「不再逐项拆分」。「达标」是门限判定，不是「ON 已等于 OFF」的证明。

### 1.3 已量化但没做的项

| 项 | 秒数 | 性质 | 与其它项的关系 | 为什么没做 |
|---|---:|---|---|---|
| 剩余 ON–OFF 中位差 | **+1.6 s（+3.48%）** | `[实测同轮差]` | 当前残差 | 在 n=3 噪声带内，不再逐项拆分（DA156 §二） |
| `releaseNativeHandles()` 接 `DBHandle` close/reload 钩子 | 未定价 | `[实测：无真实调用点]` | 独立 | 当前仅定义、无调用点；接钩子须补专门单测（DA154 未决②、DA156 未决①） |
| `prime()` 本体单删 | 未定价 | `[实测：无生产调用点]` | 独立 | 本体保留待评估；测试外无引用可另行单删（DA156 未决②） |
| 逐入口单价拆分（per-row/per-call/构造冷路径/Rust 审计） | 未测完 | `[实测归因已收束至两类，见 §1.4]` | 与上两项不重叠 | 达标后剩余量级 < MDE，不值得再拆 |

> 上表三项**不能相加**：第一项是同轮残差总量，后三项是未定价的工程项，不是可去秒数池。

### 1.4 一句话判断

**目标达标、默认不翻。** 最终六腿中位 +3.48%（≤+10% OFF）；DA152 +29.4% 的大头已归因为两类并实测消除——构造冷路径（每扫描 `gn_table_open`＋构造期 `prime()` 预取往返，DA155 消除）与 Rust 侧每写整页双克隆（DA156 借款镜像消除）；per-call 的 Arena/句柄开销（DA154）已被同口径复测证明被噪声淹没，wrapper 回退成本测为 0。翻默认须另立单。

---

## 2. 优化记录表

### 2.1 前史：语料分歧归因（DA140–DA152，跨轮，仅示方向）

> 这一段不是性能优化，是**正确性归因**；它决定了性能数字读法（机理未闭合前的 ON 墙钟含少行落盘，不得当作现行性能）。OFF 中位在 36–46 s 间漂移，**不能与后来的配对相减**。

| 日期 | 改了什么 | 关键实测 | 配对 Δ | 结论 |
|---|---|---|---:|---|
| 2026-12-11 | DA140 T2 收口：隔离实验全绿（读对拍 0 不一致、写侧收敛、`NativeIndexRowStreamTest` 双库同序 600 操作全等） | 语料审计 ON 两跑 1239/1300、OFF 稳 1674，系统性少 ~400 行；读侧 724 主符号×四类查询 0 不一致 | — | 默认不翻；立解禁条件（分歧归因 + 正式 A/B） |
| 2026-12-12 | DA142 digest 分歧差分：尾段 1494–1770 整段缺失约 277 行 + 同 key 内容不同 906 行 | OFF 两跑 1674 稳、ON 两跑 1150/1397（少 524/277） | — | 「尾段未落盘 vs 读视图滞后」未区分；不翻 |
| 2026-12-12 | DA144 列级归因：多重集差分 | OFF-ON 左多 328/416、右多 51/52；缺失集中 type06/07、Flags02；存量行列值 diff=0 | — | 「系统性行缺失 + 少量 ID 漂移」，非列值损坏 |
| 2026-12-12 | DA145 同 JVM 交错压力（2000 次写后双读回与 TreeMap 三方对照） | 逐轮逐面一致；`servedRows/pointQueries/maintenanceWrites` 真增长、回退不变 | — | **机制 A（native 迭代漏行）排除**；剩机制 B（上层时序决策） |
| 2026-12-12 | DA146 只读重开正式 A/B 六腿 | 计数六腿全等（allSymbols=2654 等）；wall OFF 10.2/ON 10.3 s（噪声级） | +0.1 s | 只读半边满足；写路径未测 |
| 2026-12-12 | DA147 机制 B 首偏离 pass 二分（per-analyzer-off） | 单关 Stack 塌 07 段、单关 Decompiler PID 塌 06 段、双关塌至 1/0 | — | 首偏离 pass = {Stack, Decompiler Parameter ID} |
| 2026-12-12 | DA149 写路径正式 A/B + 单线判据腿 | ON 中位 41.6/OFF 36.3（慢约 15%，n=3 仅登记）；ON 少行 372–443；单线 ON 1540 vs OFF 1674、Locked 4 | — | 纯并行时序假说被否证（判读后被 DA150 订正）；不翻 |
| 2026-12-12 | DA150 构造期急切 `prime()` 修复 | 单线分歧完全塌缩（1674/1881、多重集相等、`gn_table_open` 失败 0）；并行仍少行（约 1413） | — | 构造期失败延迟暴露为主因；并行机理未闭 |
| 2026-12-12 | DA151 消费期回退包装（`NativeFallbackFieldIterator`） | 并行三腿 1674/1881 复原；腿 d/f `fallbackWarnings=4` 真实回退续行；单测 33/33 | — | **机理闭合，行数缺口塌缩**；解禁第一项达成 |
| 2026-12-12 | DA152 Phase 4 正式 A/B 收口六腿 | OFF 45.8/45.6/45.0（中位 45.6）、ON 59.1/59.0/58.7（中位 59.0） | **+13.4 s（+29.4%）** | 数据补齐但为负收益；裁决不翻，立 ≤+10% 优化目标 |

### 2.2 本轮逐刀（2026-12-13，DA154–DA156）

| 日期 | 刀 | 改了什么 | 关键实测单价/计数 | 同轮配对前→后 | 是否保留 |
|---|---|---|---|---|---|
| 12-13 | 第一刀 | 归因立项（DA152 §三下一步①逐项拆分目标）：per-row/per-call/构造冷路径/Rust 审计四路候选登记 | — | — | 登记保留 |
| 12-13 | 第二刀 | `prime()` 保留游标：省构造期开-关-重开 | OFF 中位 45.2 / ON 中位 53.9 | +29.4% → **+19.2%**（DA154 条回溯登记） | 保留，随 DA155 被懒打开替代 |
| 12-13 | 第三刀（DA154） | 维护写共享 Arena scratch 复用（`Arena.ofShared()`）；点查 `findPrimaryKeysNative` 表句柄复用（`openTableHandle`+`openForTable`） | 每次维护写 −`Arena.ofConfined()` 三分配（165k 次）；每次点查 −open/close/dispose（44k 次） | **无可分辨改善**：+28.3%（成对 +13.0/+13.2/+12.9 s），与第二刀 +19.2% 差落在两批漂移内 | 保留（正确性 33/33 + 六腿零回退），不计收益 |
| 12-13 | 第四刀（DA155） | 扫描共享表句柄懒打开：`sharedCursorOpener()`（`FieldIndexTable.java`）首次推进经 `nativePointQueryTable()`（root 键控）取句柄再 `openForTable`；删三构造点构造期 `prime()` | 每扫描 −1 次 `gn_table_open`（及 close/dispose）；构造未推进迭代器零开销 | 与第五刀**合并复测**（单刀收益不可分辨） | 保留 |
| 12-13 | 第五刀（DA156） | Rust：`FieldkeyTxn::load` 改借用镜像 `TxnImage::Borrowed`（`native/ghidra-native/src/db/btree/engine.rs`），`stage_image` 只记脏，替代整页双克隆 | 稳态写约 `2d+1` 次整页拷贝（d 为层深）→ 借用就地改写 | **合并复测 +3.48% 达标**（成对 +1.7/+1.1/+2.1 s） | 保留 |

> 五刀构成说明：第一至三刀代码随 `e123103cbb` 提交（含 DA154 第三刀与第二刀 `prime` 保留游标），第四、五刀在 `e123103cbb` 内一并落盘；DA155 正文与第四/五刀合并六腿证据在 `64df94de3d` 补齐。此处按 DA 台账编号叙述，不按提交批次切分。

### 2.3 审计计数对照（各轮独立测量，不可相加）

| 轮次 | servedRows | pointQueries | maintenanceWrites | fallbackWarnings | unsupportedIterators |
|---|---:|---:|---:|---:|---:|
| DA151 并行腿 c/d/f | 63741 / — / — | 44025 / — / — | 164844 | 0 / 4 / 4 | 7522 |
| DA152 六腿 ON | 55151–63065 | 44026–44027 | 164844 恒定 | 2/4/1 | 7522 |
| DA154 第三刀六腿 ON | 60756–61749 | 44026–44027 | 164844 恒定 | 0 | 7522 |
| DA156 最终六腿 ON | 61273–63644 | 44026–44027 | 164844 恒定 | 0 | 7522 |

- **maintenanceWrites 164844 在 DA151–DA156 全程恒定**，是写路径确定性计数锚点；`unsupportedIterators=7522` 为变长扫描 parity 拒绝（DA140 同值），单列不入回退。
- servedRows 逐腿浮动（55k–64k）反映分析非确定性轨迹差，不作性能分母。

---

## 3. 被证伪的假设

### 3.1 纯 ConcurrentQ 并行时序：以为少行只是并发调度问题

**原假设**：ON 并行少行源于 ConcurrentQ 并行时序。
**实测**：单线判据腿（`-max-cpu 1`）ON 仍少 134 行（1540 vs 1674）、`Locked buffer: 68` 复现 4 次，OFF 恒 0（DA149）。
**错在哪**：把并行少行（372–443 行）与单线少行（134 行）混为一谈；单线可达 ⇒ 主因不在调度并发。DA150 进一步订正：主因是构造期借根页失败延迟到首行消费期暴露（订正见 §3.2）。
**现状**：`纯并行时序假说` 作废（附录 A）。

### 3.2 「单线未塌缩 ⇒ 纯时序被否证」判读本身的订正

**原判读**（DA149 §二）：单线分歧未塌缩 ⇒ 纯 ConcurrentQ 并行时序假说被否证、主因与并发无关。
**实测**：DA150 构造期急切 `prime()` 后，单线分歧**完全塌缩**（多重集相等、`gn_table_open` 失败 0）；DA149 的 Locked 单线复现登记仍成立，但归因以 DA150 为准。
**错在哪**：把「构造期取首行失败」当成「消费期失败」，漏了构造点这个回退窗口。
**现状**：DA149 该句判读作废，机理以 DA150/DA151 为准（附录 A）。

### 3.3 per-call 微优化：以为 Arena/句柄开销是大头

**原假设**：维护写每写新建 Arena、点查每次 open/close 句柄，是 +19% 缺口的大头。
**实测**：第三刀（DA154）同口径复测 ON 中位 58.5 s（+28.3%），与第二刀 +19.2% **无可分辨改善**（ON 极差 0.5 s、OFF 极差 0.4 s）；两项每调用节省（165k 写×Arena 分配、44k 点查×3 FFI）经 A/B 证明被 ±1 s 级噪声淹没。wrapper 回退成本另测为 0（`fallbackWarnings=0` 六腿）。
**错在哪**：按调用次数×单价推算，没测替代路径的 `c_add`；且大头在构造冷路径与整页克隆，不在 per-call。
**现状**：`per-call 大头论` 作废（附录 A）；第三刀代码保留（正确性已证），但不计收益。

### 3.4 `Arena.ofConfined()` 复用：以为 confined scratch 可跨线程共享

**原假设**：维护写 Arena scratch 可用 confined 语义复用。
**实测**：首跑 on 腿触发 `WrongThreadException` 回退 719–1056 次/腿，墙钟 60.3/59.2/59.3 s；该轮作废留证（`legresults-invalid-confinedarena.txt`）。
**错在哪**：维护路径跨分析线程，confined 生命周期与跨线程矛盾。
**现状**：改为 `Arena.ofShared()` 后复测成立；confined 版轮次作废（附录 A）。

### 3.5 「+15% 旧批」冒充现行性能

**原用法**：DA149 旧批六腿（OFF 36.6/36.3/36.2、ON 41/41.8/41.6，慢约 15% 且缺行）当作行数复原后的性能基线。
**实测**：机理已变（DA150/DA151 修复后 ON 行数复原、慢速扩大至 +29.4%），旧批与现行不可直接比。
**错在哪**：把机理变更前的数字搬到机理变更后当基线（同 §4.4 跨轮不可比）。
**现状**：登记为历史对照，不得冒充现行性能（DA152 §二）；作废作基线（附录 A）。

### 3.6 单线判据的 Locked 残余：以为 `gn_table_raw_iter_open` 文案统一掩盖分支可不分

**原假设**：残余 `Locked buffer: 68` 经 `NativeRawKeyCursor.open` 文案统一，分支不分亦可定性。
**实测**：机理闭合后仍有独立残余（DA150 单线 1 次、并行 2 次，栈落 `SleighInstructionPrototype:1033/:1077`），文案三分支（无界/区间/反向）不分，分支级定位未细分。
**错在哪**：统一文案掩盖了分支；定性够用、定位不够。
**现状**：残余登记在案（DA150 §三限制），非本轮性能刀范围；不冒充已闭合。

### 3.7 机制 B「可接受」：以为定位到 pass 即等于可接受

**原假设**：DA145 排除机制 A、DA147 定位首偏离 pass = {Stack, Decompiler PID}，即分歧可接受。
**错在哪**：DA145 明示机制 B 只是把风险定位到上层，不是可接受性结论；DA147 明示机理与可接受性未裁决。
**现状**：`机制 B 已闭合/可接受` 作废；机理最终由 DA150/DA151 的借出失败通路闭合（非时序窗），见 §2.1。

---

## 4. 方法

### 4.1 同轮配对与阈值怎么定

- **做法**：同一构建、同一 DLL、同一语料（WinHelloCPP 导入+全分析、每腿全新工程），OFF/ON 交替、单机串行；每模式 3 次；**每一腿原始值都留**（`LEGRESULT` 行含 wallSeconds、行数 digest、审计计数）。
- **主指标**：配对差的中位（`median(ON_i − OFF_i)`），不是「两个中位数之差」。例：DA152 成对差 +13.3/+13.4/+13.7 s，中位 **+13.4 s**；OFF 中位 45.6、ON 中位 59.0 之差同为 13.4 s（本轮恰合），但判读仍以成对差为准。百分比写清分母：`+13.4/45.6 = +29.4%`（分母 OFF 中位）。
- **阈值**：取**当轮 OFF 中位×1.10**（相对门限），不取历史绝对秒数。例：最终轮阈值 50.6 s（46.0×1.10），ON 中位 47.6 s 余量 3.0 s。
- **分辨力**：n=3 交错中位数对约 1 s 级改动不可分辨（DA154 未决③）；单刀预期收益须 ≫2 s 或合并复测。DA155/DA156 即按此理由合并复测一次定论。
- **判定**：Δ 超过当轮阈值才叫「未达」；小于阈值叫「达标」。达标不等于翻默认（翻默认另立单，须全门禁）。

### 4.2 为什么必须实测单价而不是推算

两个本轮反例：

1. **per-call 推算（DA154）**：按次数推算（165k 写×Arena、44k 点查×3 FFI）应为秒级，实测同口径 A/B **无可分辨改善**。按次数×均值单价外推高估，被噪声淹没。
2. **wrapper 回退成本推算**：DA151/DA152 腿 `fallbackWarnings=1–4` 次/腿，直觉上回退重建应贵；实测最终轮六腿 `fallbackWarnings=0` 且 +3.48% 达标，wrapper 回退成本测为 **0**（DA156 §二）。只算 remove、漏算 add（替代路径），结论反转。

规则：收益公式是 `N × c_remove − M × c_add`，`c_add` 必须单独测；只算 remove、把替代成本当零，一律不算收益。

### 4.3 残差怎么闭合

- 当前残差：最终轮成对差 +1.1~+2.1 s，中位 +1.6 s（+3.48%），在 n=3 噪声带内（成对差极差 1.0 s），DA156 条登记「不再逐项拆分」。
- 上一轮残差：DA154 后剩余约 +13 s 未拆分，候选四路（构造冷路径、逐行 FFI 频次 61k+44k、Rust `validate_bm`/open 审计、wrapper 回退）。逐项归因后收束为两类实测大头（构造冷路径、整页克隆），非残差改名。
- 残差不改名：不叫 instrumentation / contention；只列候选，闭合以「同轮配对 + 审计计数」为准。

### 4.4 跨轮为什么不可比

- OFF 中位在 36.2–46.1 s 间漂移（DA149→DA152→DA156），ON 中位 41.6–59.0 s；同代码两轮 Δ 全距可达数秒。
- 机理变更（DA150/DA151）前后、DLL 变更（356187c7→be7f8bad→3418651b）前后，**不能直接相减**，更不能加总。「+29.4%→+19.2%→+28.3%→+3.48%」仅作同口径量级序列叙述，每步涨跌须以当轮配对为准；DA154 条明示第二刀 53.9 与第三刀 58.5 之差落在两批漂移内，不作「第三刀变慢」读法。
- 例子：DA149 旧批「慢约 15%」与 DA152「+29.4%」不可比（机理不同），见 §3.5。

### 4.5 单位为什么必须标清

- **`maintenanceWrites` ≠ put/写调用数**：164844 是索引维护写计数（含增删改写路径的维护面），与 DA149 的 164299 同量级、DA151 后恒定；不与 `servedRows`（61k–64k 逐腿浮动）互换分母。
- **`pointQueries` 44026–44027 vs `servedRows` 61273–63644**：点查与逐行服务是两条通路，次数不可相加当「总 FFI」。
- **`unsupportedIterators=7522`** 是变长扫描 parity 拒绝计数，单列不入回退；写「零回退」须注明 `fallbackWarnings=0` 而非含 unsupported。
- **百分比**写清分母（OFF 中位）；「已优化约 11.8 s」是跨轮名义中位差（59.0−47.6=11.4，DA156 按 +29.4% 基线折算登记约 11.8），非同轮实测收益，不得当单值相加。

### 4.6 证据怎么落盘与校验

- **每轮必留**：六腿 `LEGRESULT`（wallSeconds、symbolsDigest/labelDigest 行数、lockedBuffer、scriptErrors、五项审计）、DLL sha256、逐行 `symbols/labelhistory` dump。报告的关键数字可回到「文件 + 字段」（见附录 B）。
- **单测**：`NativeIndexRowStreamTest` 全套（DA151 后 33/33，含 wrapper 两用例与 interleave 三方对照；DA150 后 31 用例）；DA155 测试口径同步订正（构造成功且回退计数未动、借用页跨首次推进恰记一次回退）。裸调用自足性缺陷（未设 managed 开关致假绿）已在 `@BeforeClass` 补设并登记，非本修复引入。
- **正确性判读不以 fnv 相等为准**：`fnv` 逐跑不同（分析非确定，DA140/DA142 一致）；判读以行数（1674/1881）+ 内容键多重集对称差（与 OFF-OFF 基线比）为准，残差为 switchD/caseD 地址与 type07 offset 的分析漂移。
- **无效轮留证不删**：旧 `DB.jar` 腿（`leg-on-1cpu-da150` 1526 行）、confined Arena 轮（`legresults-invalid-confinedarena.txt`）、build-id 轮（`legresults-invalid-buildid.txt`）原样留盘，结论不引用其墙钟。

### 4.7 「每改一层构成就变」

- DA150 `prime()` 后，构造期回退窗口消失，剩余构成变为消费期重开失败（DA151 时序窗假说失效）。
- DA151 wrapper 落地后，`fallbackWarnings=1–4` 的回退成本进入账目；最终轮懒打开后 `fallbackWarnings=0`，该项归零。
- DA155 删 `prime()` 后，构造冷路径构成消失，Rust 整页克隆成为唯一秒级大头（DA156）。
- 所以：**每轮重新归组、重建平衡表；禁止把上一轮的分桶、单价、残差直接搬到下一轮。**

---

## 5. 改动清单（已提交）

> 现场读取：`git show --stat e123103cbb`、`64df94de3d`（2026-12-13，HEAD `64df94de3d`，master，未 push）。
> 本轮 8 个产品/测试文件已随 `e123103cbb` 提交；DA155/DA156 台账与证据摘要随 `64df94de3d` 提交。**无未提交产品改动**（工作区残余均为未跟踪证据/临时产物，见 §5.5）。

### 5.1 产品代码（Java，`e123103cbb`）

| 文件 | 改了什么 |
|---|---|
| `Ghidra/Framework/DB/src/main/java/db/FieldIndexTable.java` | 三构造点回退包装（DA151）；`sharedCursorOpener()` 共享表句柄懒打开（DA155）；点查表句柄复用 `nativePointQueryTable()`（DA154）；`releaseNativeHandles()` 统一释放（定义，无调用点） |
| `Ghidra/Framework/DB/src/main/java/db/NativeFieldKeyTable.java` | 维护写 Arena scratch 复用（`Arena.ofShared()`，DA154） |
| `Ghidra/Framework/DB/src/main/java/db/NativeIndexFieldIterator.java` | `prime()` 本体（DA150 引入、DA155 后无生产调用）；开关键定义 `:52/:73` 默认 false |
| `Ghidra/Framework/DB/src/main/java/db/NativePrimaryKeyIterator.java` | `prime()` 本体（DA150 引入、DA155 后无生产调用） |
| `Ghidra/Framework/DB/src/main/java/db/NativeRawKeyCursor.java` | `openTableHandle`/`openForTable` 共享句柄路径（DA154/DA155）；close 只释放游标 |
| `Ghidra/Framework/DB/ghidra_scripts/IndexStreamCounters.java` | 审计计数导出（+2 行） |

### 5.2 产品代码（Rust native，`e123103cbb`）

| 文件 | 改了什么 |
|---|---|
| `native/ghidra-native/src/db/btree/engine.rs` | `TxnImage::Borrowed(&mut Vec<u8>)` 借用镜像（DA156）：`FieldkeyTxn::load` 就地改写，`stage_image` 只记脏，替代整页双克隆（稳态约 `2d+1` 次拷贝）；commit/abort 经 `release_buffer_owned` 原地移交；`image()` 保留克隆借用供只读 |

> DA150/DA151 的 Rust 侧无改动（DLL sha256 全程 `356187c7…` 不变），机理修复全在 Java 侧。

### 5.3 测试

| 项 | 状态 |
|---|---|
| `Ghidra/Framework/DB/src/test/java/db/NativeIndexRowStreamTest.java` | DA150 三条构造期用例、DA151 两条 wrapper 用例、interleave 三方对照（含 managed 开关自足修复）、DA143 三条四重载用例；全套 **33/33**（DA151 后口径，DA155 同步订正后仍全绿） |

### 5.4 文档与证据（已提交）

- **台账**：`docs/programdb/decision-log-da120-152-slices.md`（DA140–DA156 正文）、`docs/programdb/decision-log.md`（DA 索引行）。
- **证据**：`docs/programdb/evidence/ls3-t2-phase4-closeout/20261215-write-ab/`（`SUMMARY-WRITE-AB.md` 四节补遗、`legresults*.txt`、`leg-*.log`、`symbols-*.txt`、`labelhistory-*.txt`）、`20261212-digest-repro/`、`20261212-column-diff/`、`20261212-interleave/`、`20261213-formal-ab/`、`20261214-pass-bisect/`、`20261214-segment/`。

### 5.5 归因原始件与无效轮的处置（2026-12-13 清理）

- JFR 归因腿采样原始件（`jfr-attr{1,2}-*.{jfr,samples.txt}`、`leg-attr*.log`、`symbols/labelhistory-attr*.txt`，约 41 MB）：DA154 候选归因的采样原始件，未形成 DA 条判读、不引用其秒数，已删除（脚本 `diff-jfr.py`/`summarize-jfr.py` 与运行脚本 `run-profile-leg.ps1` 保留入库备复用）。
- 无效轮留证（`legresults-invalid-*.txt`、`legresults-pre-*.txt`）：小体积、被台账与 §5.5/附录 A 引用，已入库留证，墙钟不作基线（见附录 A）。
- `build/` 工程目录与 `.gbf` 为本地产物，不提交。

### 5.6 验证到什么程度

| 项 | 状态 |
|---|---|
| 六腿正确性 | 最终轮六腿 exit=0、scriptErrors=0、lockedBuffer=0、fallbackWarnings=0；Symbols 1674 / Label History 1881 六腿全等 `[实测]` |
| 内容键多重集 | DA152 OFF-ON 对称差 147–195，与 OFF-OFF 基线 28–212 同量级，残差为分析非确定性漂移 `[实测]` |
| 写计数确定性 | `maintenanceWrites=164844` DA151–DA156 全程恒定；`unsupportedIterators=7522` parity 项不变 `[实测]` |
| 单测 | `NativeIndexRowStreamTest` 33/33，failures/errors/skipped 全 0（JUnit XML 复核）`[实测]` |
| DLL 溯源 | 每轮六腿统一 DLL sha256 并登记（356187c7… DA149–DA152、be7f8bad… DA154、3418651b… DA156）`[实测]` |
| 翻默认 | **未翻**：两开关默认 false（源码行号见 §1.2）`[实测]` |

---

## 6. 遗留

### 6.1 还能做什么、值多少秒

| 排序 | 项 | 可去秒数 | 依据 | 前置条件 |
|---:|---|---:|---|---|
| 1 | 剩余 ON–OFF 中位差 +1.6 s（+3.48%） | 未拆分（噪声带内） | 最终六腿成对差 +1.1~+2.1 s `[实测]` | 需 ≥6 对交错或逐入口探针；达标后性价比低 |
| 2 | `releaseNativeHandles()` 接 close/reload 钩子 | 未定价（正确性项，非秒数） | 当前仅定义、无真实调用点（DA154 未决②） | 接 `DBHandle` 钩子须补专门单测；现保障为 per-use root 键控 + 失败即弃 |
| 3 | `prime()` 本体单删 | 未定价 | 无生产调用点（DA156 未决②） | 测试外无引用论证后单删 |
| 4 | 翻默认两开关（打包） | 收益为零字节差、性能已达标 | DA140 解禁两项均达成；字节等价已证 | **须另立单裁决**并跑全门禁（含 turnaround 故意分歧用例口径） |

> 1 与 2、3 不重叠：1 是同轮残差总量，2、3 是工程清理项，不产生秒数池。

### 6.2 需要什么决策

1. **是否另立单翻默认**：解禁条件两项（归因闭合 + 正式 A/B 数据）均已达成、≤+10% 达标，但翻默认的回归面（DB 全量、init 脚本不全局开启、turnaround 故意分歧）须在单内钉清。本记录不替决。
2. **门限口径是否沿用 ≤+10% 相对门限**：DA153 的 L1 G6 绝对门限（6.0 s）在 400 s 级周期不可分辨已登记未决；L2 若复用此口径须先议相对门限/多轮中位数（承 DA153 未决），非本条裁决。

### 6.3 下一步最小验证（按性价比）

1. **翻默认单**：改两开关默认值为 true，跑 DB 全量 + 写路径六腿复测（预期中位仍 ≤+10% OFF）+ `NativeIndexRowStreamTest` 全绿；任一不满足即回退本记录结论。
2. 若不翻：本记录即 L2 性能优化收口结论；残余 +1.6 s 不再拆分（噪声带内），`releaseNativeHandles()`/`prime()` 两项按普通清理单处理。

---

## 附录 A：作废 / 不可用数字清单

| 旧数字/判读 | 原用途 | 现状 |
|---|---|---|
| DA149「慢约 15%」旧批（OFF 36.3/ON 41.6 且缺行） | 写路径性能基线 | **作废作基线**：机理未修（缺行）、与 DA152 不可比；仅历史对照 |
| DA149「单线未塌缩 ⇒ 纯时序被否证」判读 | 机理归因 | **作废**：DA150 订正为构造期失败延迟暴露；Locked 单线登记仍成立 |
| 「尾段未落盘 / 读视图滞后机制 B」二分 | 分歧机理 | **作废**：DA144 已定性为行缺失非列损，DA150/DA151 闭合为借出失败通路 |
| 「per-call Arena/句柄是大头」 | 第三刀收益预期 | **作废**：DA154 同口径无分辨改善，被噪声淹没 |
| confined Arena 首跑轮（ON 60.3/59.2/59.3，`WrongThreadException` 719–1056 次） | 第三刀复测 | **作废**：语义与跨线程矛盾，以 `ofShared()` 复测为准；文件留证 |
| 旧 `DB.jar` 无 prime 字节腿（单线 1526 行/Locked 10） | DA150 复验 | **作废**：以 `:DB:jar` 重建后 `-da150b` 为准 |
| build-id 轮（OFF 41.5/41.1/40.8、ON 62.7/63.2/62.5） | 中间复测 | **作废**：DLL 不匹配轮，不作基线（文件留证） |
| `legresults-pre-opt1/pre-zerocopy1` 墙钟 | 优化前基线 | **作废作基线**：前者为 DA149 机理未修轮、后者为 zerocopy 前轮，机理/DLL 均不同 |
| 「已优化约 11.8 s」单值 | 收益主张 | **降格**：跨轮名义量级（DA156 登记），非同轮实测收益，不得相加 |
| fnv 逐跑相等作判据 | digest 等价 | **作废**：fnv 逐跑不同系分析非确定，判读以行数+多重集为准 |

## 附录 B：素材索引

**仓库内台账**

- [decision-log-da120-152-slices.md](decision-log-da120-152-slices.md)（DA140–DA156 正文）
- [decision-log.md](decision-log.md)（DA 索引行）
- [L1-G6-PERF-RECORD.md](L1-G6-PERF-RECORD.md)（体裁模板；其 §4.1/§4.2/§4.4 方法口径被本记录沿用）

**仓库内证据（`evidence/ls3-t2-phase4-closeout/`）**

- [SUMMARY-WRITE-AB.md](evidence/ls3-t2-phase4-closeout/20261215-write-ab/SUMMARY-WRITE-AB.md)（写路径六腿汇总 + DA150/DA151/DA152/Perfopt 第三、四五刀补遗）
- [legresults-da152-formal.txt](evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults-da152-formal.txt)
- [legresults-da155-da156.txt](evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults-da155-da156.txt)
- [legresults-invalid-confinedarena.txt](evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults-invalid-confinedarena.txt)
- [legresults-invalid-buildid.txt](evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults-invalid-buildid.txt)
- `20261212-digest-repro/`、`20261212-column-diff/`、`20261212-interleave/`、`20261213-formal-ab/`、`20261214-pass-bisect/`、`20261214-segment/`（归因链原始证据）

**代码锚点**

- `Ghidra/Framework/DB/src/main/java/db/NativeIndexFieldIterator.java:52/:73`、`NativeCodeRowCodec.java:43/:60`（开关默认 false）
- `FieldIndexTable.java`（三构造点、`sharedCursorOpener()`、`nativePointQueryTable()`、`releaseNativeHandles()`）
- `NativeFallbackFieldIterator.java`（DA151 消费期回退 wrapper）
- `native/ghidra-native/src/db/btree/engine.rs`（`TxnImage::Borrowed`，DA156）

---

## 附录 C 2026-12-13：达标判定口径（与 DA156 条一致）

> 本附录是**状态登记**，不产生新测量；达标判定与 DA156 条为同一结论，本记录不另立口径。

- **口径**：WinHelloCPP 导入+全分析、n=3 交错六腿、最终 DLL `3418651b9aae95defdbae9967b73f1f65957e05a809c5d044c25fdac923b7707`；中位 ON 47.6 s / OFF 46.0 s = **+3.48%**，≤+10% OFF（阈值 50.6 s）→ **达标**。
- **正确性并列成立**：六腿行数全等、fallbackWarnings=0、maintenanceWrites=164844 恒定（见 §5.6）。
- **不覆盖项**：翻默认未做（两开关仍默认 false）；`releaseNativeHandles()` 仍无调用点；`prime()` 本体保留；剩余 +3.48% 未拆分。见 §6。
- **不要**把本判定读成「L2 已上线」：达标只说明性能门限在当轮证据内成立，翻默认须另立单并跑全门禁。
