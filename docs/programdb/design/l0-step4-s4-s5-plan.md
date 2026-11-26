# L0 第 4 步 · S4/S5 方案：收口 out-of-scope 与拆桥

日期：2026-11-26
上游：S3（`docs/programdb/design/l0-step4-s3-plan.md`，save/saveAs/参数面迁 native）
下游：步骤 5 MVP 验收（`docs/programdb/design/l0-step5-mvp-acceptance-plan.md`）

## 1. S4：把 L0 明确不做的能力"响亮地"收口

L0 只管缓冲层。S4 的目的不是补功能，而是**让未支持的路径不可能被静默当成支持**——要么明确回退 Java，要么抛出带解释的异常。

| 能力 | L0 现状 | S4 要做 |
|---|---|---|
| 版本化 / change-map 源（`LocalManagedBufferFile` 源） | 门面 WARN 后整体回退 Java | 保留回退，但把 WARN 收敛成一条可检索的固定文案并写进验收文档；**不得**出现"部分 native 部分 Java"的混合实例 |
| 预缓存（`enablePreCache`） | Java 侧保留 | native 模式下：远程源仍走 Java；非远程源本就无条件不起线程。S4 只需确认 native 模式下不会误起线程 |
| 恢复快照（`takeRecoverySnapshot` / `recover(RecoveryFile…)`） | Java 侧保留 | native 模式下按 MVP-REVIEW Q4 的裁决：**干净 no-op**（返回"未做快照"，`canRecover=false`，不抛异常、不动既有纯 Java 恢复文件） |
| 缓存文件物理位置 | native 内存态 + `.gbf` 源 | 明确：native 模式不产生 `ghidra*.cache` 临时文件；关闭时清理逻辑保持 Java 原样 |
| 未知/未来 ABI | build-id + major 校验 | 已有；S4 补一条：ABI minor 前进时只 WARN 不禁用 |

S4 的验收形式是**负面测试**：native 开，逐一走上述四条路径，断言"回退或 no-op，且日志有一条固定文案，且没有任何 native downcall 发生在该路径上"。

## 2. S5：拆桥（删除 `JavaBufferMgr`）

拆桥是这一层"真的换成 Rust 了"的唯一硬证据。它必须最后做，因为它是不可逆的。

### 2.1 前置条件（全部达成才允许动）

1. S3 门禁全绿（含 G3：native 写 → 纯 Java 读 7/7）。
2. S4 负面测试全绿。
3. `BufferMgr.java` 门面里对 `JavaBufferMgr` 的引用只剩两处：`Impl.JAVA` 分支的构造、以及版本化/change-map 回退分支。
4. 步骤 5 的 G5（进程被杀 → 重开 → 最后保存状态完整）在 native 模式下通过。

### 2.2 拆桥步骤

1. **先切默认**：`ghidra.db.nativeBufferMgr.enabled` 默认 false → true，跑一轮全量 `:DB:test` + G2-sem + G3。默认值切换本身要单独一个提交，便于回退。
2. **保留回退开关**：`-Dghidra.db.nativeBufferMgr.enabled=false` 必须仍然可用——即"删 `JavaBufferMgr`"与"保留 Java 路径"是两件事。真正的拆桥定义是：**删掉 `JavaBufferMgr`，版本化/change-map 源改为明确的 `UnsupportedOperationException`**（不再回退纯 Java）。
   - 若产品需求要求版本化工程仍可打开，则拆桥降级为"`JavaBufferMgr` 仅服务版本化源，非版本源全 native"，并在文档里写清这条长期存在（见 DA25/DA17 的成本判断）。
3. 删除后清理：`BufferMgr.java` 的 `enum Impl` / `normaliseNativeText` / `isFreeIndexText` / `nativeText` 等 S2 期间的适配代码一并移除，`BufferMgr` 回归单一实现。
4. 文档：`docs/programdb/L0-STEP4-S5-ACCEPTANCE.md` + DA30；`mvp-plan.md` 步骤 4 全勾。

### 2.3 拆桥不得跨过的红线

- 不得为了让测试变绿而放宽已有断言；`JavaBufferMgr` 的逐条语义（尤其是 `clearCheckpoints` 的 +1 漂移、三处 "should be free but is not" 断言）在 native 内核里必须逐字对应。
- 拆桥提交必须能在单一 revert 下恢复（不要和 ABI 变更、行为变更混在同一个提交里）。

## 3. 顺序与产出

| 阶段 | 产出 | 门禁 |
|---|---|---|
| S4 | 负面测试脚本 `docs/programdb/tools/L0OutOfScopeTest.java` + 回退文案表 | 四路径全部"回退/no-op + 固定文案 + 0 native downcall" |
| S5-a | 默认开启提交 | `:DB:test` 全绿、G2-sem、G3 |
| S5-b | 拆桥提交 | 同上 + G5 |
| 收尾 | `L0-STEP4-S5-ACCEPTANCE.md`、DA30、step4 全勾 | 全部证据可复跑 |