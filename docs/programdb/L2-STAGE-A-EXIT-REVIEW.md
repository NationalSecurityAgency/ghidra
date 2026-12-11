# L2 阶段 A 出口评审（2026-12-11）

> 评审人：agent（由用户 m07487「好」授权执行）。本文件是**评估记录**，出口判定待用户追认后落决策条目。
> 口径依据：`decision-log.md` DA74 的「阶段 A 附加约束」四条、DA79 的片完成判据形态、`STAGE-INDEX.md` §3 的进入判据
> （出口即各片 `M3` 已按判据完成且债务有登记）。

## 0 结论摘要

**判定：通过（有条件）。** 三条独立证据线同时成立：

1. **判据层**：三片（`LS-1`/`LS-3`/`LS-4`）的 `M3` 都有记录，且都留下「无 JVM 可读」证据；`LS-2` 按停放处理（`DA111`），不阻塞出口。
2. **机器门禁当场复跑全绿**：头部/导出门禁 `208=208 PASS`；内核单测 `533` 条全绿；四组无 JVM 证据文件逐字节可比。
3. **债务有登记**：`LS-1` 四笔（片设计 §11.10）、`LS-3` 三笔 `T2` 前置（`DA111`）、`LS-4` 运行期写路径（`M1` 判据 4 已于 2026-12-11 闭合，`DA112`）、`LS-2` 的 `UC-C2/C3/C4`。

**条件**：五条未闭项进阶段 B 前的强制复核（§4）；评审当场修掉 5 处过期/失真文档（§3）。

## 1 评审提纲（先定什么算数）

| 层 | 检查项 | 什么算数 | 怎么查 |
|---|---|---|---|
| A1 | 头部与导出对称 | `check-header-exports.ps1` 打印 `declarations=N exports=N` 且 `RESULT PASS` | 当场复跑 |
| A2 | 内核单测非退化 | `cargo test --offline` 全部 `test result: ok`，0 failed | 当场复跑 |
| A3 | 每片「无 JVM 可读」证据 | 存在可比对的产物（dump/oracle+verify），且行数/摘要一致；反例也须在证据里 | 逐目录核 |
| A4 | ABI 自足（约束②） | 导出面不依赖 JVM/`Application`/单例；oracle 仍为 Java（约束④） | 读契约 §1.4 + 证据 |
| B1 | 决策引用可解析 | 文档里每个 `DA\d+` 都能在某个 decision-log 的标题级声明里找到 | 脚本扫描 |
| B2 | 状态五处一致 | `STAGE-INDEX` §4.1 / 契约 §5 / roadmap 阶段 A 行 / 片设计 §4-§5 互相不矛盾 | 逐行比对 |
| B3 | 债务有指针 | 每笔债务在片设计有正文、在 `STAGE-INDEX` 有指针 | 读两处 |
| C | 出口判定 | 上述全绿 + 未闭项清单成文 | 本文件 §4 |

## 2 当场复跑（机器证据）

| 项 | 命令 | 结果 |
|---|---|---|
| 头部/导出门禁 | `docs/programdb/tools/check-header-exports.ps1` | `declarations=208 exports=208` / `RESULT PASS` / exit 0 |
| 内核单测 | `cargo test --offline`（`native/ghidra-native`） | lib `533 passed`；集成 `0/1/8/2/1/11/5/9/1/0` 全 `ok`；exit 0 |

## 3 逐片判定

| 片 | `M3` 记录 | 「无 JVM 可读」证据（A3） | 债务 | 判定 |
|---|---|---|---|---|
| `LS-1` | ✔ `DA79`（2026-12-08） | `evidence/l1-mem/20261208-nojvm-fixture/`：`db-xread-java.dump.txt` 与 `db-xread-native.dump.txt` 各 **324 行**（`Memory Blocks` 3 / `Sub Memory Blocks` 320 / `File Bytes` 1），两份 33,618 B 且 `Compare-Object` 差异 **0** | 四笔（`gn_mem_put_into` 未实现、增量镜像未做、`rebuild` 留 Java、字段键表留 Java），片设计 §11.10 | ✔ |
| `LS-3` | ✔ `DA111`（2026-12-11，债务记账） | `evidence/l1-mem/20261208-nojvm-verify-tool/run-2-native-pass/verify.txt`：`VERIFY Symbols PASS count=11484`、`VERIFY Label History PASS count=11495`、`RESULT: PASS`；同目录 `run-4-native-divergence` 是反例（工具不会假通过） | 三笔 `T2` 前置（原生索引、`C2-b` 记录号计数器、`UC-C5` 复合键） | ✔ |
| `LS-4` | ✔ `DA110`（2026-12-11，读侧） | `evidence/ls4-m1/20261211-m3-nojvm/`：`ADDRESS MAP` 17 行 / `File Bytes` 1 行，`RESULT: PASS`（oracle 首行带库身份）；另有 `20261209-rawkey-oracle` 的 **34 表** `VERIFY … PASS` | 写路径（运行期，`DA109` 停车）；`M1` 判据 4 ✔（`DA112`） | ✔（带未闭项） |
| `LS-2` | — 停放 `DA111` | `M1` 只读投影证据见 `DA90` | `M2` 前置 `UC-C2/C3/C4` | 不阻塞出口 |

工序侧的附加约束（`DA74`）：① ABI 未写死「壳拥有语义」的形状——`gn_table_raw_iter_open_range` 只收字节键、`KeyOrder` 逐分量符号感知（`DA104`）可作证；② ABI 自足——导出面无 JVM/`Application` 依赖（`check-header-exports.ps1` 直接解析 Rust 源码与头文件）；③ 每片留「无 JVM」证据——见上表；④ oracle 仍是 Java——三处 oracle 均由 `TableDigest.java` 产出。

## 4 评审当场修掉的失真文档

| # | 问题 | 真实状态 | 处理 |
|---|---|---|---|
| F1 | `decision-log.md:3` 写「DA1–DA24 见 `docs/disassembly/decision-log.md`」 | 那份日志只声明 `DA0`–`DA10`、`DA18`–`DA21`、`DA23`；`DA11`–`DA17`/`DA22`/`DA24` 分散在 `disassembly/review/HARDENING-REPORT.md`、`disassembly/E2E-VALIDATION.md`、`programdb/design/decision-input.md`、`programdb/stage0-acceptance.md` | 改指针为「按号段列明位置」 |
| F2 | `rust-engine-roadmap.md` 阶段 A 行只写到 `LS-3` 的 `M1`/`M2` | `LS-4` `M1`/`M2`/`M3` 与 `LS-3` `M3`、`LS-2` `M2` 均已收口/停放 | 状态列补全并标注 2026-12-11 复核 |
| F3 | 契约 §5 `LS-4` 行仍写「提案，未立项（2026-12-08）」，且该行前多一个空行把表截断 | `DA101` 已立项、`M1` 已验收、`M2` 落地/停车、`M3` 读侧收口 | 状态改写 + 删空行 |
| F4 | 契约 §5 `LS-2` 行仍写「提案未立项、DA 号留 `DA-待定`」 | `DA90` 已立项（收窄）、`M1` 已落地、`M2` 停放（`DA111`） | 状态改写 |
| F5 | 契约 §5 表下注解读「末三行 `LS-1`/`LS-3`/`LS-2`」 | 实为四行（多了 `LS-4`） | 改为「末四行」 |

引用可解析性扫描（B1）：全仓 `DA\d+` 引用对 `decision-log.md`（85 条标题级声明）+ 反汇编侧日志核对，**悬挂引用 0 条**；扫描过程本身找出了 F1。

## 5 未闭项（阶段 B 前强制复核）

1. `LS-1` 四笔债务（`gn_mem_put_into`、增量镜像、`rebuild` 留 Java、字段键表留 Java）。
2. `LS-3` 三笔 `T2` 前置（原生索引、`C2-b`、`UC-C5`）。
3. `LS-4` 运行期写路径（`DA109` 停车）；`M1` 判据 4 已闭（`DA112`，`evidence/ls4-m1/20261211-criterion4-cache/`）。
4. `LS-2` `M2` 的前置三单元 `UC-C2`/`UC-C3`/`UC-C4`。
5. 契约层面的两处欠账（roadmap §3）：§1.3 的「Java 引擎不得删除」在 P 形态下需改为「测试树内 oracle」；§6 差分矩阵在 B/C 之后需补「自证用例」。两者都约定在 B/C 边界前解决。

> **后续更正（2026-12-11，DA127）**：第 1、4 项已处置/满足，不再作为阶段 B 未闭项；
> §0 与 §3 的历史表述保留备查，更正只适用于本节复核清单。
> - 第 1 项（LS-1 四笔债务）：已于本评审之后同日按 T1–T5 收口——`gn_mem_put_into` 落地（DA113，
>   Java 不接线）、增量镜像机制就位默认关（DA117/DA118）、`rebuild` 与字段键表按量测停车
>   （DA116/DA115）；终态见片设计 §11.11。停车项的复测触发条件仍按各 DA 有效。
> - 第 4 项（UC-C2/C3/C4）：已满足——code-M2 已关账（DA105），code 片 M3 已收口（DA126），
>   「停放（DA111）」表述作废。第 2、3、5 项维持不变。

## 6 方法与局限（免得这份评审变成「看文档说文档好」）

- **能当场跑的都不引用旧记录**：门禁、单测、LS-4 的无 JVM 比对都是本轮重跑；`LS-1`/`LS-3` 的证据是重跑成本高（需旧工程与旧库）而改为**复核产物本身**（文件字节数、行数、`Compare-Object` 差异、`VERIFY` 行）。
- **文档一致性用脚本查**，不靠通读：`DA` 引用可解析性扫描找出了 F1；五处状态表是逐行读出来比对的。
- **未做**：`:DB:test` / `:SoftwareModeling:test` 未当场重跑（约 10 分钟量级），引用的是 2026-12-10 的记录；建议阶段 B 开工前重跑一次全量 Java 测试作为基线。
