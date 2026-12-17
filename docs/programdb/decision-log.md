# ProgramDB 决策日志（索引）

> 全局 DA 编号与反汇编切片共用：`DA0`–`DA10`、`DA18`–`DA21`、`DA23` 在 `docs/disassembly/decision-log.md`，`DA11`–`DA17`、`DA22`、`DA24` 散在 `docs/disassembly/review/HARDENING-REPORT.md`、`docs/disassembly/E2E-VALIDATION.md`、`docs/programdb/design/decision-input.md` 与 `docs/programdb/stage0-acceptance.md`（2026-12-11 出口评审核对；此前只写「见 docs/disassembly/decision-log.md」，与实际声明位置不符）。本文件只收 ProgramDB 路线（切片③）的决策。
> 硬约束：协调者只写文档/派发/核验（m02449，m06219 澄清只限协调者本人）；产品代码由 subagent 落地；subagent 耗尽只在原 agent 续（m06651/m06654）。
> 编排（2026-12-13 重构）：本文件为索引存根，正文按 DA 号段拆在同目录四个分片中（见下表）；新条目追加到当前末分片，DA 号永不重编号。迁移前单文件版本见 git 历史（`ffa577ccbbb4a235439dca14872f2a7fd8ff371a` 的 `docs/programdb/decision-log.md`）。

## 分片地图

| 号段 | 文件 |
|---|---|
| DA25–DA63（L0/L1 地基） | [decision-log-da025-063-l0-l1.md](decision-log-da025-063-l0-l1.md) |
| DA64–DA91（L2 定义与 LS 立项） | [decision-log-da064-091-l2-definition.md](decision-log-da064-091-l2-definition.md) |
| DA92–DA119（code 合入与 M3） | [decision-log-da092-119-code-merge.md](decision-log-da092-119-code-merge.md) |
| DA120–DA152（LS 各片推进） | [decision-log-da120-152-slices.md](decision-log-da120-152-slices.md) |

> 文件名号段为拆分时口径（2026-12-13）；DA153 已追加在末分片尾部，文件名不随追加改动。

## 全局索引

| 编号 | 标题 | 分片 | 备注 |
|---|---|---|---|
| DA25 | A 模式改为过渡期 + `.gbf` 默认写旧格式（2026-11-26） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA26 | undo 分两层：buffer 级第 1 步必做，Program 级后置（2026-11-26） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA27 | L0 步骤 3 收口：flush 返回值语义、P2 实证、字节门禁正式废弃（2026-11-26） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA28 | L0 步骤 4 S2：`BufferMgr` 变门面，Java 实现留作对照（2026-11-26） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA29 | L0 步骤 4 S3：保存面（save/saveAs/参数）迁 native（2026-11-26） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA30 | L0 步骤 4 S4：越界路径收口（整实例回退 / 干净 no-op + 固定文本 + 零 downcall）（2026-11-26） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA31 | 缓冲文件改名必须通知 native 句柄：新增 `gn_bfile_set_path`（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA32 | S5 重新定位：native 覆盖的是瞬态数据库，拆桥暂缓（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) | 部分被 DA50 推翻（见 DA50 标题） |
| DA33 | 步骤 5 MVP 验收完成：功能面通过（含 2 项带条件），性能门禁 G6 FAIL（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA34 | `canRecover` 静态探测必须看磁盘，不能看模式（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA35 | 并发缺陷：门面 native 分支必须复刻 Java 锁序，Rust 端并发要排队不能报错（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA36 | D2-b 两轮优化的结果与判定：G6 仍 FAIL，微优化已到收益递减（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA37 | `.gbf` 缓存读回不是 native 独有开销：G6 的 ≤+5% 靠缓存行为不可达（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA38 | JMH 空 downcall 下限：FFI 边界仅 ~20 ns，2.71 µs 是 native 侧真实工作（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA39 | L1 成本实测：记录级 ΣN=4.29M、c_allow≈468–478 ns，G6 可达但 ABI 必须"逐条 + 迭代器按页批量" | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA40 | L0 未归因开销（约 2.5 µs/call）必须先查清，L1 结论改为「有条件可行」 | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA41 | iterNext 复测：真实值 955,463，ΣN=4,972,249（距 5M 仅 0.56%），C 组下限≈iterCreate 成立 | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA42 | 归因完成：2.5 µs 随每次调用走（98.9% 归因），L1 逐条记录级 ABI 不可行 | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA43 | L1 路线待两个便宜实验定标：实验1（去 4 KB 拷贝）与实验2（L1 竖切原型） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA44 | 实验1 结果：46 GB 分配/GC 放大属实，胶水降到 286 ns（未到 200 ns），但固定成本 0.65 µs 仍在 2.1 s 硬预算内 | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA45 | 实验2（L1 竖切原型）：记录级含编解码 124–135 ns/call ≤ 0.78 µs，L1 走逐条 + 迭代器首页带回 | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) | 架构结论被 DA62 撤销（实测事实保留） |
| DA46 | L0 收口裁决（用户 m12096）：G6 FAIL 已知不再修、native 默认关闭、L0 功能达标；G6 硬门禁原样迁 L1 | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA47 | G3 第1批盘点：本地已有大语料可用，跨架构/旧版本仍是缺口 | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA48 | 文档治理：清除过时/矛盾表述（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA49 | G3 第2步验收：大语料双周期对拍 4/4 PASS（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA50 | L1 设计裁决：推翻 DA32 决定部分（成本摸底先行）、删 Java 限定存储层、linux/mac 后移（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA51 | L1 第 1 步定案：范围 B（拆 B1/B2/B3）、远程 (b) 暂缓、"成本翻倍"不成立（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA52 | B1 详细设计评审：有条件通过（ChainedBuffer 口径需拍板）（2026-11-27） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA53 | L1 B1 实现与功能验收通过（2026-11-28） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA54 | L1 B2 实现与 G5 崩溃恢复验收通过（2026-11-28） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA55 | L1 B3 设计批准：方案 A 与“超出摸底范围”口径（小决策）（2026-11-28） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA56 | L1 B3 实现与验收通过（2026-11-29） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA57 | 第 1 步（B1/B2/B3）全部完工：change-map、崩溃恢复、版本文件读侧已在 Rust；推进 L1 主体（2026-11-29） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA58 | L1 主体 Table/DBRecord 详细设计批准（2026-11-29） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA59 | native table 三开关门控（2026-11-29） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA60 | L1 原生 B+ 树持久化引擎详细设计批准（2026-11-29） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA61 | DA45 增量修订批准：新增锚点窗口打开入口（2026-12-01） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA62 | 撤销 DA45 的 ABI 形状结论（2026-12-01） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) |  |
| DA63 | G6 目标口径：不惜代价达标，允许改 L0 buffer ABI 与重写存储引擎；设计先行（2026-12-02） | [decision-log-da025-063-l0-l1](decision-log-da025-063-l0-l1.md) | 部分被 DA64（L2 行）/ DA65（门禁行）取代，作废清单见 DA66 |
| DA64 | L2 的定义：业务域纵向迁移（用户裁定，A6 正式答案）（2026-12-06） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA65 | G6 门禁口径变更：2.1 s / 5 % → 6.0 s / 10 %，G6 记 PASS（2026-12-06） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA66 | 记账作废清单：因「G6 未达预期 ⇒ L2 押后」而写下的全部表述（2026-12-06） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA67 | L2 切片编号体系 `LS-n` 与 LS-1 立项：D2 例外、片完成=到 M3、错误分类债务（2026-12-06） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA68 | LS-1 M2 开工：D8 前置只对 M3 生效、M2 范围按实测收窄（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA69 | UC-C2 设计草案提交：记录号与字段键（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA70 | 最终目标定稿：Rust 版 Ghidra 引擎的三种部署形态（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA71 | T3 必须打开原生库；分阶段推进，当前阶段只做存储（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA72 | 修正形态的阶段定位：T1 过渡、T2 终态、T3 暂缓（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA73 | 反编译器保持 C++/FFI；JVM 摆放按「对象模型归属」判定（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA74 | 路线确认：R/L 为中间态、P 为终态形状；承诺无 JVM 依赖（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA75 | M3 的基线：内存表早就在内核里（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) | DA74 内 ### 子节（父条目 DA74） |
| DA76 | 行级 trace 的位置、形状与第一份结果（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) | DA74 内 ### 子节（父条目 DA74） |
| DA77 | 记录级差分通过 + 门禁脚本的假绿来源（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) | DA74 内 ### 子节（父条目 DA74） |
| DA78 | M3 第 3 项闭环、所有权审计、第 4 项范围（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA79 | M3 第 4 项闭环：无 JVM 读库（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA80 | 「管理器释放后 close 该不该被拒」的裁定（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA81 | `LS-1` 状态写实、全领域表清单实测与 `LS-3`（符号域）立案 | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA82 | 无 JVM 读取器放大到真实工程：57/57 行数一致、10 张表 9 张内容逐位相同 | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA83 | 无 JVM 可读证据工具化（`dbdump --verify`，2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) | DA82 内 ### 子节（父条目 DA82） |
| DA84 | `UC-C3`/`UC-C4` 证据关账：从「已实现」到「DoD 关闭」（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA85 | `§3-2` 适用范围裁定：A5/C1 只约束「删 L1 存储层 Java 双实现」，不构成 L2 单片入口前置（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA86 | 引擎选择会改变 datatype 记录键编号：`Data.Type ID` 不同、语义相同（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA87 | `LS-2` 立项复核：§3 六条逐条打勾（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) | 被 DA89 更正结论、DA96 自我更正（原文保留） |
| DA88 | `Data.Type ID` 随引擎变化：根因是 PE 延迟导入的哈希序，已修（2026-12-08） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA89 | `LS-2` / `LS-4` 入口复核的第二轮：① 被推翻，两片均不立项（2026-12-09） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA90 | `LS-2` 收窄范围后立项：`Comment History` 出片为 `LS-2b`（2026-12-09） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA91 | L2 ABI 扩展裁决：错误码 A 方案、新域 family tag、符号清单前置与共享 FFM 基座（2026-12-07） | [decision-log-da064-091-l2-definition](decision-log-da064-091-l2-definition.md) |  |
| DA92 | 三个工厂文件：本机与本仓全部分支均无，待提供路径（2026-12-07） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA93 | `Table.rebuild()` 的 maxKey 比较方向：只登记不修（2026-12-07） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA94 | `l2/code` 合入 master、分支 DA 改号与 shell32 基线复跑（2026-12-09） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA95 | `l2/code`：code 投影跨程序句柄污染 —— 修复与端到端 A/B（2026-12-09） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA96 | `l2/code`：`LS-2` 的 L2 条款裁决（`-noanalysis` 基线是唯一门槛）+ 对 `DA87` 的自我更正（2026-12-09） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA97 | `l2/code` 真正合入 master：合并提交、门禁复跑与 shell32 基线在 master 上复跑（2026-12-09） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA98 | — | — | 无正文条目；仅编号占用登记（DA94/DA97/DA100 文内提及） |
| DA99 | `LS-4` `M1`：只读字节键的范围裁定与契约登记（2026-12-09） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) | DA100 内 ### 子节（父条目 DA100） |
| DA100 | （原 `DA-待定 mem-row1`）`LS-4` 语义裁决与前置①改正：索引 backing table 是真正的存储缺口（2026-12-09） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA101 | `LS-4` 立项：内核前置已由 `M1` 证据补齐，进入 `M1-Java`（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA102 | `LS-4` `M1-Java` 实施记录：内核反向/区间 + Java 行流开关 + 双语料差分 PASS（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA103 | `LS-4` `M1` 收益裁决：产品收益为零，载体是 `Symbols#1` 反向扫描（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA104 | `LS-4` `M2` 第一项落地：地址索引流的有界区间与反向起点（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA-待定（LS-4 M1 收口验收） | `LS-4` `M1` 收口验收：只读行流达标，两项定「不迁移」（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) | 未发号（见下方说明） |
| DA-待定（计数器快路径） | 计数器快路径：把每句柄调用计数移出装箱 map（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) | 未发号（见下方说明） |
| DA105 | `l2/code`：code-M2 关账 —— 写路径早在 `Table`，本片只交证据与门禁（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA106 | `l2/code`：code 投影在事务边界后重绑定句柄（回滚不再抛 `ClosedException`）（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA107 | `LS-4` 后续 A 片裁决：原生胶水的每次借阅分配是设计使然，本片停车（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA108 | `LS-4` 后续 3 号分片裁决：解码侧分配不是时间，不动代码（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA109 | `LS-4` `M2` 写路径裁定：导入期只写 22 行、删除零流量，本片停在探针（2026-12-10） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA110 | `M3` 判据口径：读归内核 + 写留 Java 仅初始化期（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA111 | 两片收口：`LS-3` `M3` 债务记账、`LS-2` `M2` 停放（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA112 | `LS-4` `M1` 判据 4 闭合：地址图基址缓存语义在内核表层复测通过（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA113 | `LS-1` 债务 T1：块级写 ABI 落地、Java 侧不接线（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA114 | `LS-1` 债务 T2：回灌复用引擎的 `view_epoch`，不新建计数（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA115 | 字段键表（T3）按收益停车：只补点查 ABI，不搬 `0x34/0x36` 节点族 | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA116 | `rebuild` 归内核（T4）停车：真实周期 0 调用 | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA117 | `LS-1` 债务 T5：增量镜像就位、默认关闭（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA118 | LS-1 复核补洞（P0/P1，2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA-待定-ls2b | `LS-2b Comment History` 立项开工：前置已由 `LS-4` `M1` 补齐（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) | 立项条目；其 M3 收口已由 DA143 正式发号，原条目保留 |
| DA119 | `l2/code`：三主表行编解码归内核（code-M3 第一批）（2026-12-11） | [decision-log-da092-119-code-merge](decision-log-da092-119-code-merge.md) |  |
| DA120 | `l2/code`：`Prototypes`/`ContextTable` 行编解码归内核；键分配留 `Table`（code-M3-4）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA121 | `l2/code`：交叉打开矩阵与旧工程开/存/重开（code-M3-10）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA122 | `l2/code`：M3-5 地址键所有权与契约 §10.1-4 冲突（待 owner 裁决）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA123 | `l2/code`：M3-5 地址键裁决取消出片（B）+ M3-6 只读投影路线（C）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA124 | `l2/code`：M3-7 `memoryChanged` 失效契约按契约边界收口（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA125 | `l2/code`：M3-6 只读投影交付（DA123 路线 C 落地）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA126 | `l2/code`：M3-6 归并消费落地，code 片按修订范围收口（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA127 | 登记清理：阶段 A 复核清单与 STAGE-INDEX 注记的两处过期条目（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA128 | `db/Table`：rebuild 取最大键而非最小键（§11.10 已知偏离修复）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA129 | `LS-3` T2 开工：原生索引执行序列立项 + C2-b 认定 + Phase 1 点查原生化（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA130 | `LS-3` T2 Phase 2：变长索引点查原生化（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA131 | `LS-3` T2 Phase 3 探针：变长叶内核写格式与 Java 逐字节对拍（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA132 | `LS-3` T2 Phase 3 第一步：字段键引擎写入口（单叶根，探针级）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA133 | `LS-3` T2 Phase 3：字段键分裂与内部分支引擎落地（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA134 | `LS-3` T2 Phase 3：变长索引维护路由（Java 接线第一批）（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA135 | `LS-3` T2 Phase 3：固定宽索引维护原生化（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA136 | `LS-3` T2 Phase 3 收口：全文件双向互读门禁（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA137 | `LS-1` mem 评审三 Blocker 裁定落地（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA138 | `LS-1` mem 评审残余收尾：J-M3/J-M6 落地、T-M1 闸门、T-M2 等式断言与 280B 标注（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 「未做」清单其后由 DA139 落地（状态订正段已合并入本条） |
| DA139 | `LS-1` T5 块级写接线与两语料闸门重跑（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 文首副本与文末副本逐字相同，迁移时删除文首副本 |
| DA140 | `LS-3` T2 Phase 4 审计：0x32 路由补齐 + 查询面对账 + 默认不翻（2026-12-11） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA141 | `LS-2` code 评审加固收口：游标代次、迭代器失败态、硬门堵漏（2026-12-12，commit `2e105bb4c4`） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA142 | `LS-3` T2 Phase 4 digest 分歧复现与差分归因：尾段整段缺失、默认不翻不变（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA143 | `LS-2b` M3 收口：非表所有权口径、四重载接线、台账发号（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA144 | `LS-3` T2 Phase 4 列级归因：系统性行缺失（非列值损坏）、存量行列值完好、归因未闭（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA145 | `LS-3` T2 Phase 4 同 JVM 交错压力实验：机制 A 排除、机制 B 为唯一剩余机制、归因仍未闭合（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA146 | `LS-3` T2 Phase 4 正式 A/B（同字节只读重开）：六腿计数全等、零回退、性能噪声级（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA147 | `LS-3` T2 Phase 4 机制 B 首偏离 pass 定位：Stack + Decompiler Parameter ID 双 pass（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA148 | 未登记业务域 L2 登记裁决：七片发号（LS-5～LS-11）、一立一项、三不独立成片（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA149 | LS-3 T2 写路径正式 A/B 与单线程判据腿（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA150 | `LS-3` T2 构造期急切 prime 修复：单线程分歧完全塌缩、并行少行机理未闭（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA151 | `LS-3` T2 消费期回退修复：并行少行机理闭合，行数缺口塌缩、翻默认待正式 A/B（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA152 | `LS-3` T2 Phase 4 正式 A/B 收口：ON 中位慢 29.4%、行数复原，裁决不翻默认（2026-12-12） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA153 | `L1` G6 门禁口径漂移订正（DA65 基数已过期）：master 双周期复跑 r2 import 绝对差 FAIL、均值 +1.6%，open 两轮显著更快（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 预留号兑现；见下方编号空洞节订正 |
| DA154 | `LS-3` T2 Perfopt 第三刀：维护写 Arena 复用 + 点查表句柄复用，A/B +28.3%（与第二刀 +19.2% 无分辨差），per-call 开销被噪声淹没（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA155 | `LS-3` T2 Perfopt 第四刀：扫描改共享表句柄懒打开、删构造期 `prime()`，审计计数与行数不变（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA156 | `LS-3` T2 Perfopt 第五刀：field-key 事务零拷贝借用，六腿中位 +3.5% 达标 ≤+10%、默认续关（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA157 | `LS-5a` DataType 脊梁子片正式立项：片设计 + 契约 §10.3 落盘，M1 未开工（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA158 | 翻默认收口：两开关默认 true + 点查 Java BufferMgr 回退缺陷修复，六腿中位 0.0%（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA159 | `LS-5a` 七项待勘定关账：第 1/2 项关账、M1 开工门满足；第 3/4/6 项口径定稿待 M2（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA160 | `LS-5a` M1 开工（只读投影骨架 + 两键对拍/悬空 oracle）：开关默认关、七测全绿，M2 等第 3/4/6 项（2026-12-13） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) |  |
| DA171 | T1 目标规格立项：Rust 拥有全部非 UI 语义、Java 保留签名级镜像薄壳（2026-12-14） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 修订 DA70/DA72 的 T1 定义；规格 `design/t1-target-spec.md`；§9 九项未决待裁决 |
| DA172 | T1 规格 §9.1 三项裁决：proxy 工具链定案、Java 引擎 oracle-only、API 全量生成分批开通（2026-12-14） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 修订契约 §1.3 / §4-D1 / §4-D2；规格 §4.6 / §5.5 / §6.2 / §6.5 / §8 / §9 落字；开关去留与翻默认另立单 |
| DA173 | T1 补地基规格采纳：存储内核 10 条阻塞收口为 `G1`–`G7`，`Q1`–`Q3` 在途（2026-12-14） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 规格 `design/t1-foundation-spec.md` 采纳；`t1-target-spec.md` §5.1 缺口表订正；契约 §5 `LS-4` 行订正注记；不含各 `LS` 域 61 条阻塞 |
| DA174 | T1 补地基四项裁决：事件严格逐事件、恢复以 `.grf` 为准、schema 版本对齐 Java、`G3` 取引擎自证（2026-12-14） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 解除 `G6`/`G4`/`G5`/`G3` 阻塞；契约 §10 共同不变量第 2 条加订正注记 |
| DA175 | T1 补地基三项修订：`Q3` 引擎只暴露存储版本值、`Q1` 事件队列不得丢事件、`Q2` 理由改写（2026-12-14） | [decision-log-da120-152-slices](decision-log-da120-152-slices.md) | 修订 DA174 的 Q1/Q2/Q3 落法；`GN_E_SCHEMA_VERSION` 登记契约 §3.2；规格 §3 裁决列与 `t1-target-spec.md` §5.1 缺口表同步 |
| DA176 | T1 补片三项裁决：A11 mapped 进首版、A17/A18/A19 终态登记、A13 壳侧尾巴独立小片（2026-12-14） | [decision-log-da153-slices](decision-log-da153-slices.md) | 规格 `design/t1-ls1-memory-spec.md` 采纳；`t1-target-spec.md` §9.2 增设「终态归属登记」；契约 §10.6；`uc-c2-record-keys.md` 状态/D1 订正 |
| DA177 | T1 LS-1 实现批次技术裁定：ABI minor 2 与 `-14/-15` 一次性分配、U2 `flags` bit2=signed_space、end-based 溢出判定、U6 现在一步与 mapped=0 闸门（2026-12-15） | [decision-log-da153-slices](decision-log-da153-slices.md) | 头文件尾部追加 U1/U2 区段；`check-l1-mem-mapped-zero.ps1` 新增；§11.10 与规格 §1.3 新增 A11/U6 债务行 |
| DA178 | T1 LS-1 内存片实现批次收口：U0–U7 全部落地、组合复核通过、残余债务 D1–D7 登记（2026-12-15） | [decision-log-da153-slices](decision-log-da153-slices.md) | 汇总 `evidence/rust-core/ls1/CONTRACT.md`；契约 §10.6 状态行、规格状态行、片设计 §11.10 债务行、STAGE-INDEX 追记同步 |
| DA179 | LS-4 A13 写侧残余归属裁决：另立下沉单，排在 LS-2 之后（2026-12-15） | [decision-log-da153-slices](decision-log-da153-slices.md) | A13 保持阻塞判定不阻断 LS-2；下沉单规格/排期待立 |
| DA180 | LS-2 #17/#18 事件路线：壳提交完成事实、内核拥有事件面；oldValue 壳侧同次调用保留（2026-12-15） | [decision-log-da153-slices](decision-log-da153-slices.md) | 不选全量编排下沉、不选 oldValue=null/重建对象；ABI/详情/统一派发待设计稿 |
| DA181 | LS-2 #10 记录键账目两项裁决：`deleteAll` 新增清表重置导出回到 0；范围只收 native 白名单表（2026-12-15） | [decision-log-da153-slices](decision-log-da153-slices.md) | 不选「内核不回退/Java 也不重置」与「登记冲突暂不动」；非白名单表键分配归各自片；门禁重定义与用例待单元设计 |
| DA182 | LS-2 #17/#18 事件片单元设计定稿：E0 统一派发器（先行）+ E1 内核事件面 + E2 壳接线 + E3 证据；ABI minor bump 0x00010003；gate 不做薄镜像、按 visible 分流、RESTORED 单侧；导出保持 err-out 签名（2026-12-15） | [decision-log-da153-slices](decision-log-da153-slices.md) | 不选共存旧 DLL 可选绑定、不选直接返回 seq、1–8 行事件仍丢弃但计数（另立单）；E2 第 6 处等 #10 收口 |
| DA183 | LS-2 #5 `ContextTable` 版本升级裁决：登记为壳侧编排，暂不迁内核（2026-12-16） | [decision-log-da153-slices](decision-log-da153-slices.md) | 不选内核缺口立项、不选转 LS-5a；存在性/按需建表/`VersionException(upgradable)` 归 `PrototypeManager`，依赖 LS-5 schema 版本语义；新语料出现即按停车 3 复核 |
| DA184 | LS-2 残余 8 条 owner 裁决：全部登记为后续片依赖、不阻断 LS-2 收口（2026-12-16） | [decision-log-da153-slices](decision-log-da153-slices.md) | #7/#8 注释历史与事务 undo、#9/#12/#21 LS-4 索引流、#14 LS-1 mapped span、#15 CodeUnitFactory、#19 共享属性表；不改阻塞判定口径 |
| DA185 | LS-1 文档订正：D1 壳接线闭环回填、A18 终态未实施登记为 D8（2026-12-16） | [decision-log-da153-slices](decision-log-da153-slices.md) | docs-only；D1 九单元已绿（`4d33ec76d3`…`92efb935a1`），A18 三处产品行为零实施（`Table.java:540`/`DBHandle.java:201`/`ConsistencyCheck.java:82`）；不改 DA176 终态裁定、不改代码/开关/`.gbf`；复核 lib 634 / 全量 843 / header 298=298 / mapped 闸门 PASS |
| DA186 | LS-1 收口裁决落字：Q1 下沉内核、Q2 补 overlay 链编码、Q3 登记后续片依赖、Q4 掩码后逐字节（2026-12-16） | [decision-log-da153-slices](decision-log-da153-slices.md) | 落字 target-spec §9.2.2 / 契约 §10.6 / 片设计 §11.10 / STAGE-INDEX §4.1 / ls1/CONTRACT §4；C1（D8）`d80879682e`、D6 `c1dfbc3297`、D4 部分 `2ee91b48f7` 已提交；C2/C4/C5/C3 剩余/C6 待做 |
| DA187 | C2/C5 实施裁决：C2 D-1..D-6 方案 A（append-only+bump 0x0001_0004、UnsupportedOperationException、Uninitialized 独立 status、白名单四项、接受显式失败过渡）、C5 M-DEC-1..7 按设计建议（2026-12-16） | [decision-log-da153-slices](decision-log-da153-slices.md) | 落字 C2/C5 设计状态行；随后 C2 设计稿/门禁基线提交；待开工 C4→C2a/C2b/C2c→C2d→C2e→C5→C2f |
| DA194 | LS-1 C10 实施：测试旁路降为包内可见、门禁新增 R8（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | 三个 oracle setter 去 public；产品调用点清零；`db.Table` 进 R8-only 扫描；残余风险＝反射 `setAccessible` 仍可绕过 |
| DA195 | LS-1 C8 实施：mapped 子块创建恢复产品路径（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | 删两处 `isMappedOracleForTests()` 守卫、恢复 `updateAddressMapForAllAddresses` 与上游委托；建块行写登记 §9.2.1 A02（后续 C11）；mapped 闸门正向 PASS |
| DA196 | LS-1 C7 实施：产品默认原生、删除 switch-on Java 回退（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | `runStructure` 显式失败、`getBlockDBNative` 删除、Java 结构/读写语义迁测试树、开关退休（显式 false 构造期抛）；Scope-A=0、fallback/skipped 恒 0 |
| DA197 | LS-1 C9 实施：双层门禁 + CI（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | 目录级扫描 + 角色 + 未分类 FAIL；Scope-A 恒 0；Scope-B 棘轮 baseline 517 键/842 命中；`thin-shell-gate.yml` 五步并设 required check |
| DA-待定-m5 | M5 登记：C9 门禁收口（角色表/棘轮基线/生成物零容忍/CI + Java mem 回归）（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | 分支内编号，master 按规则发号；`M5` 为 Mode B 迁移里程碑（非 `LS-1-M1/M2/M3`）；不替代 C11；证据 `evidence/rust-core/m5/CONTRACT.md` |
| DA198 | `DA194` 重号处置：保留 `DA194=C10`，T3 路线改号 `DA198`（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | 只改 docs；T3 设计文档/契约旧注改号并保留原号注记；`AbiVerifier.java` 注释为工具源码不改，登记残余 |
| DA199 | LS-1 多字节读/搜索迁 Rust：复用 `gn_mem_get_bytes_at`，新增 append-only 搜索游标与多字节导出（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | 不登记终态 Java；端序由壳传布尔值、内核组装；H1（§4.5 proxy 禁循环 vs 取消）以 C9 新增 `cursor-driver` 角色解决，本轮不改脚本；未实现，登记修复单元 |
| DA200 | LS-1 线程模型写死：同步调用方 Java 线程、无 Rust worker、FFM 无 JNI attach/detach、句柄非线程安全（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | 锁序 Java→native 单向；无 Rust→Java 回调；搜索游标/close 绑定线程；T1 §9.2 第 7 项关闭 |
| DA201 | `DBIndexedTableTest` 22/24 定性：Binary indexed key `0x35` 不支持，登记修复单元 DBK-1（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | `-4=GN_E_ILLEGAL_ARG`；`key_shape` 不接受 `BINARY_OBJ(5)`；不声称已修、不阻断 LS-1；解除=24/24 绿 |
| DA202 | LS-1 C2 剩余 577 与 owner 6 项处置：接受为登记债务，逐项给 owner/终态/解除条件（2026-12-17） | [decision-log-da153-slices](decision-log-da153-slices.md) | #4 新导出由 DA199 解除；#1/#3 门禁口径未校准，阻断「零债务」声明；A 桶剩余归 C2i–C2m/C11/A3；LS-1 片级可收口、T1 语义未全到位 |
| DA203 | C11/A02 建块行写：行/子块归内核，`Address Map` base 行创建留壳（2026-12-18，重建版） | [decision-log-da153-slices](decision-log-da153-slices.md) | 不改签名/不加 `space_name`；base 行需 `Space Name`、地址键归 Java（#9/DA123）；adopt-existing-sub-row 留 Java；登记残项，不阻塞 LS-2 |
| DA204 | LS-2b 三缺陷登记：`createDelete` 起点、历史删除键型、历史全量键型存疑（2026-12-18，重建版） | [decision-log-da153-slices](decision-log-da153-slices.md) | 只登记不修；W3 `70/0/0/18` 的 18 skip＝沙箱无 native runtime，非失败 |
| DA205 | LS-2 code 表范围收口；46 条既有 `:DB:test` 失败登记为残项；沙箱回滚与重建留痕（2026-12-18） | [decision-log-da153-slices](decision-log-da153-slices.md) | 与 `827c7dcc` 逐行一致、0 新增；归属表引擎/DBK；W2 拆分属历史形状损失；重建分支 `ls2/closeout-r2` |

> **索引漂移登记（2026-12-14）**：本表缺 `DA161`–`DA170` 十行（正文已在 `decision-log-da120-152-slices.md`）。本轮只补 `DA171`–`DA173`，未代为回填前十条；回填由 owner 决定是否另立单。

## 编号空洞与预留

- **DA0–DA24**（ProgramDB 路线之外）：`DA0`–`DA10`、`DA18`–`DA21`、`DA23` 在 `docs/disassembly/decision-log.md`；`DA11`–`DA17`、`DA22`、`DA24` 散在 `docs/disassembly/review/HARDENING-REPORT.md`、`docs/disassembly/E2E-VALIDATION.md`、`docs/programdb/design/decision-input.md` 与 `docs/programdb/stage0-acceptance.md`。
- **DA75/DA76/DA77**：`DA74` 内的 `###` 子节；**DA83**：`DA82` 内的 `###` 子节；**DA99**：`DA100` 内的 `###` 子节。均未升为独立条目，引用时直接用该 DA 号。
- **DA98**：无正文条目，仅编号占用登记。
- **DA153**：已兑现（2026-12-13）——`L1` G6 门禁口径漂移订正条，落于末分片 `decision-log-da120-152-slices.md` 尾部。原预留登记见 `tools/run-l1-btree-g6.ps1:192` 注释（迁移前单文件为 `decision-log.md` 旧版，本索引存根 2026-12-13 记录）。
- **未发号条目（3 条）**：`DA-待定（LS-4 M1 收口验收）`、`DA-待定（计数器快路径）`、`DA-待定-ls2b`。因 DA153 已被预留，本次迁移不发号，原文保留在 DA92–DA119 分片的原位置；发号由 master 按既有规则另行处理。

## 新增条目规则

- 只在 master 上发号（`STAGE-INDEX.md` §6.1 规则 1）；分支内用 `DA-待定-<片>`，合入时统一发号。
- 追加到当前末分片（`decision-log-da120-152-slices.md`）；该分片超过约 1600 行时再切新分片（如 `decision-log-da154-*.md` 顺延）。DA153 本身仍归 DA65 漂移订正条，已追加在该末分片尾部（2026-12-13）。
- 标题格式不变：`## DAxxx <标题>（YYYY-MM-DD）`，以保证锚点稳定。
- 正文建议瘦身模板：背景（≤5 行）→ 决定 → 证据（只给链接，不内嵌全量数据）→ 未决项；实测长报告放 `evidence/`，条目只留结论与指针。

## 迁移说明（2026-12-13，方案 B）

- 来源：单文件 `decision-log.md`（4955 行，DA25–DA152 共 124 个 `## DA` 标题，含 2 组重复）。
- 去重：DA139 文首/文末副本逐字相同，只保留文末顺排副本；DA138 保留文末完整版，文首压缩版独有的「状态订正（DA139）」引用块已合并到保留副本末尾。除此之外，正文逐字搬运；分片间 `---` 分隔符已归一化。
- 排序：全文按 DA 号升序（原有三段逆序插段已拉平）；3 条未发号条目保留在数值邻位。
- 行号引用：条目内历史 `decision-log.md:<行号>` 自引用共改写 21 处（完整式 13 处、裸行号式 8 处），改写为 DA 号引用并保留旧行号备查（形如 `DA64（旧 decision-log.md:1361）`）。历史 dated 记录中的行号引用不回改，其行号指迁移前版本（见 git 历史 `ffa577ccbbb4a235439dca14872f2a7fd8ff371a`）。
- 核验：迁移脚本 `tools/refactor-decision-log-20261213.py` 在写入后逐条回读分片并与预期条目文本做多重集比对（122 条编号条目 + 3 条未发号条目，无丢失、无重复号）；脚本同时打印各分片条目数与号段范围。
- 同目录分片：分片放在与索引同一目录，正文中的裸相对路径（`evidence/`、`design/`、`tools/`）无需改写即可继续解析。
