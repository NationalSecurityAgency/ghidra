# MVP 计划评审清单

日期：2026-11-26（Asia/Tokyo）
状态：**已评审：部分采纳（Q1–Q4 采纳，Q5 改用替代方案）**
对应文档：[mvp-plan.md](mvp-plan.md)（草案）
评审对象：L0 存储层 MVP（`db.buffers` → Rust）

> 本清单列出 5 条必须先定的问题和 3 个附带点，每条给出建议、理由、以及需要同步修改的文档位置。逐条勾选采纳或否决后，由协调者落盘到对应文档。

---

## 必须先定的 5 个问题

### Q1. 怎么证明 Rust 真的跑了？

**问题**：MVP 开关 `-Dghidra.db.nativeBuffers.enabled` 初期默认 false（[l0-buffer-layer-design.md](design/l0-buffer-layer-design.md):64）。如果没加"native 后端已生效"的可观测断言，§2 的所有比对都可能在纯 Java 后端上默默跑通——这正是反汇编切片 G7 实证门禁抓到的 no-op 陷阱（native 跑了 96785 次，dump 却逐字节相同）。存储路径比反汇编更容易 no-op，因为 Java 门面还在。

**建议（采纳 / 否决）**：
- [x] **采纳**：加 G7 式双断言，两条都写进 §2 完成标准
  - **P1（真跑了）**：启动日志打印 `nativeBuffers=ACTIVE` + native downcall 计数 >0（每次 headless 都自证）
  - **P2（有鉴别力）**：故意扰动探针——Rust 写入时改一个字节，跑一次，确认导出结果**发生变化**，验收后删探针
- [ ] **否决**（或另提方案）

**需要改**：`mvp-plan.md` §2（完成标准）、`l0-buffer-layer-design.md` §5（新增 G0.5/G7-native 门禁）。

---

### Q2. §2 "一致"用什么工具比对？

**问题**：文档只列了要比的东西（listing、符号/函数/引用、C 代码），没指定导出脚本和比对器。反汇编切片有 `compare-oracle.ps1` + golden/candidate 双采集；MVP 没有对应物，等于无法验收。另外反编译 C 代码在本仓库 Stage 0 就有 1/32 的 C++ 内部非确定性（unordered-map 迭代，已标 KNOWN-ND），需要定 normalize 规则或白名单，否则"逐字节一致"这条永远过不了。

**建议（采纳 / 否决）**：
- [x] **采纳**：建 `docs/programdb/tools/`：
  - `ExportStateScript.java`（postScript，按地址规范化导出 listing/符号/函数/引用为 JSON）
  - `compare-db.ps1`（逐文件比对，exit 0/1/2，沿用 `compare-oracle.ps1` 模式）
  - **反编译 C 代码单独设门禁**：normalize 空白 + KNOWN-ND 白名单（Stage 0 那 1/32 的 unordered-map 迭代不确定性），不作为硬字节门槛
- [ ] **否决**（或另提方案）

**需要改**：`mvp-plan.md` §2（比对工具与门禁定义）。

---

### Q3. G2 的"逐字节相等"和 R2/随机 fileId 怎么取舍？

**问题**：[l0-buffer-layer-design.md](design/l0-buffer-layer-design.md):111 要求 Java 写→Rust 读、Rust 写→Java 读且两边文件逐字节相等，同时自己注明"fileId 是随机数，要固定种子或比对时排除"。[mvp-plan.md](mvp-plan.md):74 的 R2（参数写出顺序、空闲链表写回顺序不清楚）也指向这一点。需要明确：**验收门槛到底是"字节一致"还是"原版 Java 能正确打开+语义一致"**？如果 Rust 用自己的空闲块分配策略，字节一致必然做不到，但 §4.2 想要的"Rust 写、原版 Java 读"照样成立。两者混着写，步骤 3 的出口会扯皮。

**建议（采纳 / 否决）**：
- [x] **采纳**：硬门槛改为 G2-sem（"原版 Java 能打开 + 语义一致"）；把"逐字节相等"降为 G2-byte：仅在 Q1/Q2 核实后发现"复刻 Java 写序很便宜"才保留，否则不作为出口。fileId 测试固定种子，比对时单独标注排除的字节范围
- [ ] **否决**（或另提方案）

**理由**：字节一致是手段不是目的。MVP 的目标是数据兼容（.gzf 交换/GhidraServer/混合团队），只要原版 Java 读得出正确状态就达成；Rust 若用了不同的空闲块分配顺序，字节必然不同但兼容性完好。

**需要改**：`mvp-plan.md` §4.2/§6 步骤 3 出口、`l0-buffer-layer-design.md` §5 G2。

---

### Q4. G5 的"崩溃后恢复"与 §4.1 砍掉 RecoveryFile 直接冲突

**问题**：`mvp-plan.md` §4.1 第 56 行写「崩溃恢复快照（RecoveryFile）：native 模式下直接关闭自动恢复」，但门禁 G5（[l0-buffer-layer-design.md](design/l0-buffer-layer-design.md):115）明确包含「崩溃后恢复」。MVP 是宣布 G5 中这一项不适用，还是要改砍掉清单？现在 §2 的完成定义里没提崩溃恢复，但门禁表没同步。

**建议（采纳 / 否决）**：
- [x] **采纳**：G5 中"崩溃后恢复"**明确豁免并改写**：native 模式下不做 RecoveryFile 快照，改为"进程异常终止 → 重新打开工程 → 最后已保存状态完整"。同步 `l0-buffer-layer-design.md` §5 G5 和 `mvp-plan.md` §4.1（已落盘）。
  - 评审附注：关闭恢复必须是**干净的 no-op**。上层定时调用 `takeRecoverySnapshot` 时返回"未做快照"，不能抛异常；`canRecover` 返回 false；不得删除或改写纯 Java 模式之前留下的恢复文件。G5 改写后加一条用例覆盖这三点。
  - **Q4 修正（2026-11-27，DA34）**：以上"`canRecover` 返回 false"必须理解为 **native 实例不写快照 ⇒ 其自身没有可恢复的快照**，而不是"native 模式下整个进程的静态探测一律返回 false"。写成后者是一个真实缺陷：静态探测 `BufferMgr.canRecover(BufferFileManager)` 按**模式**判断而不看磁盘，导致"native 开关开着、但该实例是 Java 回退实例（如 `LocalManagedBufferFile` 源）且确实写下了快照"时被谎报为不可恢复（`RecoveryDBTest` 4 个用例因此在首条断言失败）。正确约束是：**静态探测 `canRecover` 必须如实反映磁盘上的恢复文件，不受模式影响**；模式只决定"这个实例会不会写快照"。
- [ ] **否决**（或另提方案）

**理由**：豁免后仍有可验证的持久性门禁，不需要实现恢复快照，且和 §2 完成定义（导入→分析→保存→重开）一致。

**需要改**：`mvp-plan.md` §4.1、`l0-buffer-layer-design.md` §5 G5。

---

### Q5. 步骤 1 要"删掉仓库里提交的 ghidra_native.dll"，与第 0 步交付和 fallback 冲突

**问题**：第 0 步设计里 tracked `Ghidra/Framework/DB/os/win_x86_64/ghidra_native.dll` 是部署位（[step0-unified-native-kernel.md](design/step0-unified-native-kernel.md):58），S5 发布 zip 也要求三产物齐全；刚才的裁决还把 tracked 与 gradle 字节漂移记为"W5 重同步"。MVP 步骤 1 却要删掉它，同时 §4.2 又要求"一键退回纯 Java"作安全网。到底是**删掉 tracked DLL、只认本次构建产物**，还是**保留 tracked 作为 fallback、只禁止误加载**？这两种做法的构建/加载逻辑完全不同。

**建议（采纳 / 否决）**：
- [ ] **采纳**：**不删 tracked DLL**，改成"禁止误加载旧产物"：启动时校验 native 库的 build id/hash 与本次 Gradle 产物一致，不符则日志告警并禁用 native 后端；同时把 tracked `ghidra_native.dll` 重同步到当前字节（收掉第 0 步遗留的 `FF226B1A` vs `35AF9EEF` 漂移）。fallback 只靠 `-Dghidra.db.nativeBuffers.enabled=false`，与 DLL 是否存在无关
- [x] **否决**（或另提方案）——**采纳启动校验，不采纳保留 tracked DLL**
  - 理由里有两点不成立：① S5 发布 zip 里的 DLL 来自 `build/os/<platform>`（Gradle 产物），不是 tracked 的 `os/`，删 tracked DLL 不影响 S5；② fallback 是走纯 Java，本身就不需要 DLL，"fallback 依赖被删的文件"不成立。
  - 保留 tracked 二进制会让漂移反复出现（已经发生过一次），而且每次 Rust 变更都要手动重同步。
  - 替代方案：(a) **采纳启动校验**：构建时把 build id 写进 Java 侧生成的资源文件，加载时与 native 库导出的 build id 比对，不符就告警并禁用 native；(b) **删除 tracked DLL**，dll 只来自本次构建；(c) 修正 `cargoBuild`：只有"没装 cargo"才跳过并告警，**编译失败必须让 Gradle 失败**（第 0 步审计第 3 条，本项原文未覆盖）。
  - 需要改：`mvp-plan.md` §6 步骤 1 按 (a)(b)(c) 写；`step0-unified-native-kernel.md` §3 删除"tracked 部署位"一行、§10 的"W5 重同步"改为"删除 tracked DLL"。

**理由**：删 tracked DLL 会破坏第 0 步 S5 的"zip 内三产物齐全"验收，还让 fallback 依赖一个被删的文件。误加载的真正风险来自构建产物优先级/陈旧 `build/os`，用启动校验直接堵住，比删文件更精准。

**需要改**：`mvp-plan.md` §6 步骤 1、`step0-unified-native-kernel.md` §10（W5 重同步说明）。

---

## 三个附带点

### S1. R1 已核实一半：本地工程确实用 LocalManagedBufferFile，但版本文件待定 —— ✅ **已落实（步骤 2 已出结论）**

`PrivateDatabase`（[PrivateDatabase.java](Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/db/PrivateDatabase.java):29/:66/:119-165）确实直接用 `LocalManagedBufferFile`。但"是否走版本文件/ChangeMap"取决于实例化 `PrivateDatabase` 还是 `VersionedDatabase`（[VersionedDatabase.java](Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/db/VersionedDatabase.java):151/:297/:342 才带 version/checkinId）。这决定 §3.2 版本文件路径是否第一天就做，步骤 2 的结论会直接改变步骤 3 的范围。

**待办**：步骤 2 必须把这个问题写成明确结论。
> **已落实（2026-11-27）**：步骤 2 已完成，结论落在 `docs/programdb/design/l0-recon-findings.md`；版本文件 / ChangeMap 归属由 **DA32** 定案 —— 打开工程周期走 `JavaBufferMgr`（change-map 源），`JavaBufferMgr` 长期保留，native BufferMgr 只服务 import 周期。因此"版本文件路径第一天就做"的问题不再影响步骤 3 范围。

### S2. §3.1 "接口最窄，只有块的读写、checkpoint 和 undo" 与 DA26 口径略窄

按 DA26（[decision-log.md](decision-log.md)），buffer 级还必须含 redo、`maxUndos` 截断、`clearCheckpoints`/`saveAs` 的 re-baseline，否则事务回滚和 Program 撤销会失效。§3.2 已经列了 redo/save/saveAs，§3.1 那句建议同步。

**待办**：`mvp-plan.md` §3.1 补一句。
> **已落实（2026-11-27）**：`mvp-plan.md` §3.1 已补 redo / `maxUndos` 截断 / `clearCheckpoints` / `saveAs` re-baseline 四项（DA26 口径）。

### S3. 门面边界不清 —— ✅ **已落实（DA32 定案）**

§4.1 说砍掉"外部继承 `db.buffers` 类"的兼容，但生产代码里 `LocalManagedBufferFile extends LocalBufferFile`、测试里大量实例化 `LocalManagedBufferFile`。如果 Java 侧保留同名 facade 类做委派，内部继承可以不动；要说清"砍的是外部可继承性，不是内部继承关系"，否则 G1 测试范围会有歧义。

**待办**：`mvp-plan.md` §4.1 加注。
> **已落实（2026-11-27）**：门面边界按 **DA32** 定案 —— Java 侧保留同名 facade（`BufferMgr` / `JavaBufferMgr`）做委派，**内部继承关系不动**；`JavaBufferMgr` 长期保留。`mvp-plan.md` §4.1 已加注"砍的是外部可继承性，不是内部继承关系"，G1 测试范围据此确定。

---

## 评审结论

- [ ] Q1–Q5 全部采纳
- [x] 部分采纳（注明哪几条）：Q1、Q2、Q3、Q4 采纳（Q4 附 no-op 要求）；Q5 采纳启动校验，否决保留 tracked DLL，按 Q5 下的替代方案 (a)(b)(c) 执行；~~S1–S3 待办照单接受~~ **S1–S3 待办均已落实（2026-11-27，见各节 ✅ 注记；步骤 2 结论见 `docs/programdb/design/l0-recon-findings.md`，DA32 已定）**
- [ ] 全部否决（注明理由）

评审人：Quick（代 Standon 审阅，待本人确认）  日期：2026-11-26