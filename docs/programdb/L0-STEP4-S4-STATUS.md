# L0 第 4 步 · S4 进行状态（实时追加，防止上下文丢失）

日期：2026-11-26（Asia/Tokyo）
任务：把 L0 明确不做的四条路径"响亮地"收口，产出负面证明。
方案：`docs/programdb/design/l0-step4-s4-s5-plan.md` §1
基线：HEAD `dd7565340a`

## 步骤清单

| # | 步骤 | 状态 |
|---|---|---|
| 0 | 建本状态文件 | DONE |
| 1 | 读代码：BufferMgr 门面 / JavaBufferMgr 恢复+预缓存+缓存文件 / LocalManagedBufferFile | 进行中 |
| 2 | 修门面缺陷（若存在半 native 实例 / 恢复 no-op 语义不符） | 待定 |
| 3 | 写 `docs/programdb/tools/L0OutOfScopeTest.java` | 待定 |
| 4 | 构建 + 一致性检查（必做，否则测的是纯 Java） | 待定 |
| 5 | 双模式跑驱动，记录输出 | 待定 |
| 6 | 回归门禁：cargo / JUnit 双模式 / consistency | 待定 |
| 7 | 写 `L0-STEP4-S4-ACCEPTANCE.md` | 待定 |
| 8 | DA30 + mvp-plan 勾选 + 提交 | 待定 |

## 进展记录

### 步骤 0-1（首轮）
- 已读：`design/l0-step4-s4-s5-plan.md`（S4 四行表）、`L0-STEP4-S3-ACCEPTANCE.md`（证据风格）、`design/l0-step5-mvp-acceptance-plan.md`（§5 明确不做 + §2.6 判据 4 = 恢复干净 no-op）、`BufferMgr.java`（全文 1542 行）、`tools/BufferMgrDualModeTest.java` 头部 1-150。
- 事实：门面当前 `takeRecoverySnapshot` 在 native 下 **会抛 RuntimeException**（`!(sourceFile instanceof LocalBufferFile)` / `!canSave()`），而 Q4 要求干净 no-op（返回 false、canRecover=false、不抛）。→ 需要改。
- 事实：`isNativeEligible()` 对 `LocalManagedBufferFile` 返回 false，门面整体回退 Java（`this.javaMgr` 非空，`nativeMgr==null`），结构上不可能出现"半 native"实例；需用驱动证明该实例 native downcall 数为 0。
- 待查：JavaBufferMgr 的 takeRecoverySnapshot / enablePreCache / 缓存文件创建逻辑。