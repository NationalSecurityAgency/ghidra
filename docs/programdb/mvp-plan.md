# MVP 计划：让 Rust 存储跑通 Ghidra 真实负载

日期：2026-11-26（Asia/Tokyo）
状态：**已执行收口**（2026-11-27）——L0 门禁逐门判定见 `docs/programdb/MVP-ACCEPTANCE.md`；G6 按 DA46 记为 FAIL（已知、不再修），生产 native 开关默认关闭，L0 按功能达标收口。
最终目标约束：CLI 兼容、Java API 兼容、保留 C++、其余转成 Rust（ProgramDB 在范围内）。
现阶段目标：**先让程序跑起来，再考虑更全面的兼容。**

相关文档：
- `docs/programdb/db-api-surface.md`（db.* API 兼容面盘点）
- `docs/programdb/design/l0-buffer-layer-design.md`（L0 设计）
- `docs/programdb/design/l0-abi-draft.md`（L0 ABI 草案）
- `docs/programdb/design/step0-unified-native-kernel.md`（第 0 步，已实施）

---

## 1. MVP 思路

挑一条最窄的端到端路径，让 Rust **真正接管核心状态**，并在真实负载下跑通。

- **范围可以窄**：只做 L0（`db.buffers` → Rust），只支持 win_x86_64、本地工程。
- **验证不能放松**：结果必须和纯 Java 版本一致，否则"跑起来"没有意义。
- **其余兼容一律推后**：多平台、共享仓库、Python 脚本、第三方插件等。

## 2. "跑起来"的定义（MVP 完成标准）

> 用 `analyzeHeadless` 导入一批真实二进制，跑完自动分析，用 postScript 把所有函数反编译出来，保存工程，然后在 GUI 里重新打开、修改、撤销、再保存。**整个过程的存储由 Rust 承担，输出结果和纯 Java 版本一致。**

"一致"指比对以下导出结果（Q1 硬门禁）：
- listing（指令和数据）
- 符号、函数、引用
- 反编译出来的 C 代码

反编译 C 代码单独做归一化，并保留 KNOWN-ND 白名单（参考 Stage0 的 1/32 非确定性），不作为硬字节门禁。

native 后端生效必须同时满足 G7 式双断言（Q1）：
1. **P1 native 真跑**：启动日志出现 `nativeBuffers=ACTIVE`，且 native downcall 计数 > 0。
2. **P2 产出可观测影响**：注入扰动探针（Rust 写入时改一个字节），确认导出结果发生变化；验收后删除探针。仅 P1 成立而 P2 不成立，视为 no-op，不得宣称 MVP 通过。

## 3. 范围：只做 L0（db.buffers → Rust）

### 3.1 为什么是 L0
- **最小的"Rust 拥有状态"**：Ghidra 的每个工程、每次写入都经过它，接上就是真实的生产路径。
- **接口最窄**：只有块的读写、checkpoint、undo/redo、redo 与 maxUndos 截断、clearCheckpoints、saveAs 时的重基线。上层 70 个 `db` 类和 23 万行语义层都不用动。
- **能尽早暴露真正的风险**：大规模调用时 FFM 的开销、并发、和 JVM 生命周期的配合。
- **为 L1 提供输入**：B+ 树和 Table 的设计要等拿到 L0 的数据之后再定。

### 3.2 MVP 必须包含
| 项 | 说明 |
|---|---|
| `LocalBufferFile` → Rust | `.gbf` V1 格式读写、空闲链表、参数头、只读、delete |
| `LocalManagedBufferFile`（非版本子集）→ Rust | R1 已核实：本地工程 day-1 就走它（`PrivateDatabase.java:124/:151/:165`），save/pre-save 与 `putFreeBlock` 覆写（`LocalManagedBufferFile.java:263-273`）必须覆盖；VersionFile/ChangeMap 保持 Java |
| `BufferMgr` → Rust | 缓存、checkpoint、undo/redo、maxUndos 截断、clearCheckpoints、save/saveAs 重基线、cache 文件 |
| 版本文件 / ChangeMap | **不做**（R1 已核实：本地非共享工程不创建/读取版本文件；仅 `VersionedDatabase` 用，见 `docs/programdb/design/l0-recon-findings.md`） |
| Java fallback 开关 | `-Dghidra.db.nativeBuffers.enabled=false`，出问题时一键退回纯 Java |
| native 生效双断言 | P1 native 真跑（启动日志 + downcall 计数）、P2 扰动探针（改字节→输出变化），探针验收后删除 |
| 导出比对工具 | `docs/programdb/tools/ExportStateScript.java` + `compare-db.ps1`，exit 0/1/2 约定 |
| 构建 ID/哈希启动校验 + 删除 tracked DLL | 构建时把 build id 写进 Java 侧资源文件，加载时与 native 库导出 build id 比对，不符告警并禁用 native；删除 tracked `ghidra_native.dll`，DLL 只来自本次构建（Q5 (a)(b)） |
| G5 重定义 | 明确为"进程被杀 → 重开工程 → 最后保存状态完整"；RecoveryFile 恢复不纳入 MVP |
| **native 覆盖边界（DA32）** | 导入/新建周期：BufferMgr 与文件层都 native；打开已保存工程：程序库是 `LocalManagedBufferFile`，缓冲层 Java 回退、文件层可 native；版本化/change-map 源整体 Java。证据 `docs/programdb/L0-NATIVE-SCOPE-FINDING.md`。**不得宣称"打开工程后缓冲层已是 Rust"** |

### 3.3 构建与门面边界
- 门面是**外部可继承性的切点**：保留 `LocalBufferFile` / `BufferMgr` 公开类型签名与外部继承行为；内部实现 `LocalManagedBufferFile extends LocalBufferFile` 保留在 Java 侧，不作为外部门面的一部分。
- **删除 tracked `ghidra_native.dll`**（Q5 否决保留）：DLL 只来自本次构建，不再有 `FF226B1A…` vs `35AF9EEF…` 的字节漂移；加载时用 build id 校验，不符告警并禁用 native。`cargoBuild` 只有"没装 cargo"才跳过并告警，编译失败必须让 Gradle 失败。

## 4. 范围取舍

### 4.1 明确砍掉，以后再做
| 先不做 | 原因 |
|---|---|
| Linux、macOS | 只做 win_x86_64 |
| GhidraServer、共享仓库、远程 RMI | 只支持本地工程 |
| 崩溃恢复快照（RecoveryFile） | native 模式下直接关闭自动恢复，GUI 照常可用；MVP 的 G5 改为"进程被杀→重开→最后保存状态完整" |
| PyGhidra、Jython、第三方插件兼容 | 只要求仓库里自带的代码能跑 |
| 外部继承 `db.buffers` 类的兼容 | 门面先做成能用的，可继承性以后再补 |
| 性能优化 | 只测量，不优化，作为 L1 设计的输入 |
| 新 `.gbf` 格式、DataBuffer Externalizable | 不做 |
| 终局宿主模式（Rust 当宿主） | 不做 |

### 4.2 看着能砍、其实不能砍
1. **checkpoint 和 undo**：不能当成"GUI 才用的功能"砍掉。事务中止时（`endTransaction(commit=false)`）要靠 BufferMgr 回滚，分析器有时就会中止事务。没有 undo，headless 也会写出错误的数据。DA26 进一步确认：buffer 级 checkpoint/undo/redo、maxUndos 截断、clearCheckpoints 与 saveAs 重基线都必须在 step 1；Program 级编排放到 step 2。
2. **`.gbf` 按 V1 格式读写**：几乎不增加工作量，而且能让"Rust 写、原版 Java 读"直接当验证工具用。出问题时也能用原版 Ghidra 打开现场排查。默认写 V1；新格式在当前没有具体需求时不做，未来若需要再显式开关。
3. **Java fallback 开关**：MVP 阶段出问题时，能一键退回纯 Java 是唯一的安全网。
4. **构建必须可靠**：见第 0 步审计第 3 条。`cargoBuild` 只有"没装 cargo"才跳过并告警，编译失败必须让 Gradle 失败；删除 tracked 旧 DLL，加载时校验 build id，不符时警告并禁用 native。否则你可能以为在测 Rust，实际跑的是旧二进制或者纯 Java。
5. **R1 已核实（结论）**：本地非共享工程走 `LocalDatabaseItem` → `PrivateDatabase` → `LocalManagedBufferFile`（`DBBufferFileManager`，`minChangeDataVer=-1`、`checkoutId=-1`），版本文件/ChangeMap 供给全部返回 null（`Database.java:429-447`），day-1 不需要；但 `LocalManagedBufferFile` 本身（save/pre-save、`putFreeBlock` 覆写）在 day-1 热路径上，step 3 必须覆盖。证据：`docs/programdb/design/l0-recon-findings.md`。

## 5. 风险

| # | 风险 | 对策 |
|---|---|---|
| R1 | ~~本地工程是否也走版本文件~~ **已核实关闭**：本地=PrivateDatabase+LocalManagedBufferFile（非版本），版本文件/ChangeMap day-1 不用；但 LocalManagedBufferFile 的 save/putFreeBlock 在热路径 | step 3 范围 = LocalBufferFile + LocalManagedBufferFile（非版本子集）；证据 `docs/programdb/design/l0-recon-findings.md`（LocalDatabaseItem.java:79/:262/:551/:582、PrivateDatabase.java:124/:151/:165、Database.java:429-447） |
| R2 | ~~参数名写出顺序（Q1）、空闲链表写回顺序（Q2）不清楚~~ **已核实**：Q1=`Hashtable.keys()` 哈希桶序（`LocalBufferFile.java:110/:332-341`），跨运行/JDK 不稳定 → Rust 必须消费 Java 门面给的顺序，不得自行推导/排序；Q2=内存数组升序（`:348-352` Arrays.sort）、落盘 LIFO 链头为最大 index 递减到 -1（`:509-522`） | G2-byte 连 Java 自身跨运行都不稳定，进一步支持 G2-sem 为硬门禁；Rust 写头参数序由门面传入（ABI 需补顺序入口） |
| R3 | 大规模调用时 FFM 开销过大 | MVP 只测量；数据作为 L1 设计输入 |
| R4 | 构建不可靠，测的可能不是 Rust | 步骤 1 先修：删 tracked 旧 DLL、cargoBuild 失败即 Gradle 失败、运行时校验 build ID/哈希失配时禁用 native |
| R5 | 只验 native 调用计数就宣称成功，实际是 no-op | 强制 G7 式 P1+P2 双断言；P2 扰动探针验收后删除 |
| R6 | 反编译 C 代码字节比对受非确定性影响 | C 代码单独归一化 + KNOWN-ND 白名单，不作硬字节门禁 |

## 6. 实施顺序（约 4–6 周，估算）

| 步 | 内容 | 约时 | 出口 |
|---|---|---|---|
| 1 | **修构建、运行时守卫与删除 tracked DLL**：`cargoBuild` 只有"没装 cargo"才跳过并告警，编译失败让 Gradle 报错；构建时把 build id 写进 Java 资源，加载时与 native 库导出比对，不符告警并禁用 native；删除 tracked `ghidra_native.dll`，DLL 只来自本次构建 | 2–3 天 | 编译失败时 Gradle 报错；运行时只能加载本次构建产物；失配时 fallback |
| 2 | ~~查清本地工程实际用到的 db.buffers 路径~~ **已完成**：R1/Q1/Q2 结论见 `docs/programdb/design/l0-recon-findings.md`；Q3–Q6 有简报 | 0.5–1 天 | ✅ 结论已写进本文和 L0 设计 |
| 3 | **`LocalBufferFile` + `LocalManagedBufferFile`（非版本子集）→ Rust**：含 save/pre-save 语义与 `putFreeBlock`/block-stream hook | 1–1.5 周 | ✅ **已完成**：G0（`cargo test` gbf/bfile 39 项）、G2-sem（真实工程 off vs on 7/7 PASS，`docs/programdb/L0-STEP3-E2E.md` §2）、G3（纯 Java 打开 native 写出的工程 7/7 PASS）、P1（`ACTIVE` + downcalls=13374）、P2（扰动探针 FAIL 1/7，已回退）；G2-byte 按 DA27 永久废弃 |
| 4 | **`BufferMgr` → Rust**：缓存、checkpoint、undo/redo、redo、maxUndos 截断、clearCheckpoints、save/saveAs 重基线 | 2–3 周 | S1 ✅（内核 34 导出 + Java FFM 客户端，真 DLL 冒烟 PASS）、S2 ✅（门面化：双模式对拍两模式 PASS、native 模式 `BufferMgrTest` 9/9、headless downcalls=11,197,338、G2-sem 7/7；`docs/programdb/L0-STEP4-S2-ACCEPTANCE.md`、DA28）。S3 ✅（保存面迁 native：`cargo test --lib` 74 passed、`BufferMgrTest` 9/9 含 testSave/testSaveAs、双模式 save/saveAs 由 SKIP 转 PASS、G2-sem 7/7、**G3 native 写→纯 Java 读 7/7**、headless downcalls=11,208,664；`docs/programdb/L0-STEP4-S3-ACCEPTANCE.md`、DA29）。S4 ✅（越界路径收口：版本化源整实例回退 + 一行固定 WARN、pre-cache 零线程零 downcall、恢复快照干净 no-op（`takeRecoverySnapshot` 返回 false 不抛）+ `canRecover` 模式门、native 模式零 `ghidra*.cache`；双模式驱动 java 9 / native 10 case 全 PASS、cargo 74 passed、JUnit 9/9（native）与 12/0（java）、一致性 CONSISTENT；`docs/programdb/L0-STEP4-S4-ACCEPTANCE.md`、DA30）。S5 ✅ 按 DA32 重新定位（探针实证 open 周期程序库走 Java 回退、native downcall=0 → **拆桥暂缓**，`JavaBufferMgr` 保留为 change-map 源的长期实现；边界写入 §3.2 与验收口径；`docs/programdb/L0-NATIVE-SCOPE-FINDING.md`） |
| 5 | **MVP 验收** | 3–5 天 | 跑通 §2 的端到端流程，结果和纯 Java 一致；G5 为"进程被杀→重开→最后保存状态完整"；同时记录性能数据 |

门禁编号 G0–G7 的定义见 `l0-buffer-layer-design.md` §5，并按 MVP-REVIEW.md 的 Q1/Q3/Q4 修订执行。

## 7. 交付物

做完以后得到的是：
- 一个**导入期与瞬态数据库真正存储在 Rust 里的 Ghidra**，能日常使用、能一键回退到纯 Java；已保存工程库的缓冲层仍是 Java 回退（DA32 边界），文件层可 native；
- `docs/programdb/tools/ExportStateScript.java` 与 `docs/programdb/tools/compare-db.ps1`，可复用的导出与比对工具（含 decompiled C 语义门禁）；
- native 生效的 P1/P2 双断言证据与扰动探针记录（验收后探针删除）；
- 设计 L1 需要的数据：FFM 调用量、耗时分布、并发行为。

## 8. 下一步
- [x] 评审本文的范围和砍掉清单（MVP-REVIEW.md，用户已确认）
- [x] 执行步骤 1（修构建与运行时守卫）
- [x] 执行步骤 2（核实 R1、Q1、Q2）→ `docs/programdb/design/l0-recon-findings.md`
- [x] 执行步骤 3（`LocalBufferFile` + `LocalManagedBufferFile` 非版本子集 → Rust）→ `docs/programdb/L0-STEP3-E2E.md`
- [x] 执行步骤 4（`BufferMgr` → Rust，S1–S4）→ `docs/programdb/L0-STEP4-S{1,2,3,4}-ACCEPTANCE.md`；S5 按 DA32 重新定位
- [x] 执行步骤 5（MVP 验收）→ `docs/programdb/MVP-ACCEPTANCE.md`（G0–G8 逐门判定）+ `docs/programdb/PERF-ATTRIBUTION.md`（DA33）
  - 结果（按 DA46/DA47/DA34/DA36 更新；**历史数字保留可追溯**）：
    - G0/G1/G2-sem/G2-byte(已废弃)/G5/G7/G8 ✅；G3 ⚠️→**PASS**：DA47 语料盘点完成，715 MB 大语料已归档到 `D:\prog\github\ghidra-corpus\`（cp-headless-proj 528 MB / cp-ab-a1 175 MB / e2e-proj3 12 MB，有 Candidate/Golden 配对），"语料仅 1 个"已不再是现状；仅"跨架构 / 旧版本"仍缺。
    - G4 ✅ **PASS（0 new failures）**：最终 1639 用例 / 9 失败（= 基线失败集）、`:FileSystem` 17/0、`:DB:test` 320/0。历史行写的"new failures=4 全为 `db.RecoveryDBTest`（Q4 关闭恢复的预期后果）"**是错的**：那 4 个是 `BufferMgr.canRecover` 按模式判断的真实缺陷，按 DA34 修复后归零。
    - G6 ❌ **FAIL（已知、不再修）**：历史行写的 `+89%` 是带 `-XX:StartFlightRecording` 的一跑，**作废**（DA36）；干净基线 +76%（ON 71.5 s / OFF 40.6 s = +30.9 s），两轮 D2-b 后 **+38.5%（+16.2 s）**。生产 native 开关默认关闭，L0 按功能达标收口（DA46）。
- [x] 待决 D1（native 模式恢复快照）→ **已闭合（DA34）**：判定为真实缺陷，既不改测试也不豁免；`canRecover` 改为始终委派 `JavaBufferMgr.canRecover`（只看磁盘），Q4 对 native 实例的约束不变。
- [x] 待决 D2（G6 处置）→ **已裁决（DA46）**：G6 记 FAIL、已知、不再修；结论"buffer 级过边界的形状注定是负收益，+38.5%"；生产默认关闭；G6 原样迁到 L1 作硬门禁（同配方端到端墙钟 ≤+5%，基线 42.7 s ⇒ ≤+2.1 s，导入与打开两周期都测）。
- [x] 待决 D3（两处并发缺陷）→ 已修复（DA35），新增 G8 并发门禁（红态 `FAIL 4` / 绿态双模式 PASS）。
