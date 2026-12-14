# 决策日志分片：DA153 起（`LS-1` 内存片与后续 T1 补片）

本分片自 `DA176` 起（`DA153`–`DA175` 仍留在前一分片 `decision-log-da120-152-slices.md` 尾部，未迁移）。
编号规则与索引见 `decision-log.md`；只追加 `## DAxxx <标题>（YYYY-MM-DD）` 标题。

---

## DA176 T1 补片三项裁决：mapped 入首版、A17/A18/A19 终态登记、A13 壳侧尾巴独立小片（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：owner 裁决已落字；本单不改代码、不改任何开关默认、不改 `.gbf` 布局、不排期。

### 一、背景

`LS-1` 内存域盘点（`inventory/2026-12-14-ls1-memory.md`）给出 8 条发行阻塞与 §3 三项待裁决：A11 mapped 子块是否进 T1 首版；A17/A18/A19 三项「按收益停车」与约束 5 的冲突；A13 记录号分配与删除不回收的跨域先后。owner 于 2026-12-14 逐项裁决，并指示「按顺序推进，直到完成 LS-1 内存片」。

### 二、决定

1. **A11 进 T1 首版，改判「T1 必迁」**（两步）：
   - **现在（便宜）**：壳侧对 mapped 的创建/读写**显式失败**，不留 Java 语义；把「语料 mapped=0」固化成**回归闸门**（现已有实测脚本可用）；债务登记。
   - **T1 收口前**：下沉 `ByteMappingScheme` 比例编码 + 地址重入 + bit-mapped 逐位路径；判据用现成 `ByteMappedMemoryBlockTest`（`test.slow`）+ 构造语料对拍；需扩 ABI；依赖 A03 与 A05。
2. **A17/A18/A19 逐条填进 §9.2「终态归属登记」**（约束 5 自己的要求，原先该登记面是空的）：
   - **A17**：不是约束 5 冲突，且证据错配（DA117 的 40.3% 实为 `BufferFile::write_all` 载荷写入去重命中率、不是内存镜像收益）⇒ **拆条**、**不登记 §9.2**、**不阻塞**。
   - **A18**：真冲突，两条停车理由都不成立；**不能登记「终态留 Java」**⇒ 判「T1 必迁」或「产品内显式失败」，本单选**产品内显式失败**：产品内 `DBHandle.rebuild` 与 `Table.rebuild` 抛 `UnsupportedOperationException`（不降级到 Java 引擎）；`ConsistencyCheck` 脚本的 `isConsistent` 仍走内核 `gn_table_is_consistent`，不一致时报告「本构建不支持 rebuild」并停止、不提供 rebuild 分支；Java 引擎的 rebuild 只保留在测试树 oracle。
   - **A19**：能力已在 Rust，缺的是点查 ABI + 接线、归属错位 ⇒ **移出 LS-1 计数、归 `UC-C2`**；残余与 G7 同片收口。
3. **A13**：按「前两个子语义先解除、第三个挂 G2/G3」处理——壳侧 `bind_master`/`alloc_key` 接线 + master 第 7 列（`maxKey`）双写定序立成**独立小片**（G1 的壳侧尾巴）；判据 = G1 已有 FFI 用例 + 一条 Java 端到端用例（bind → alloc → 写 → 存盘 → 重开 → 再 bind 读到同一 maxKey，且 master 行体长度不变）；同时订正 `design/uc-c2-record-keys.md:3` 状态行与 §8 D1 行阻塞点表述。
4. **§9.2 增设「终态归属登记」类**（`design/t1-target-spec.md` §9.2），三项逐条填（见第 2 条），A17 拆条不入登记。

### 三、落点

1. `docs/programdb/design/t1-ls1-memory-spec.md` 新增（已采纳）：范围、单元 U0–U7、依赖、出口判据、三项裁决表、终态归属登记。
2. `docs/programdb/design/t1-target-spec.md` §9.2 增设「终态归属登记」类并填 A17/A18/A19。
3. `docs/programdb/design/uc-c2-record-keys.md:3` 状态行与 §8 D1 行阻塞点按第 3 条订正。
4. `docs/programdb/rust-core-boundary-contract.md` §10.6 新增 LS-1 条款。
5. `docs/programdb/inventory/2026-12-14-ls1-memory.md` §3 加裁决注记、§6 计数按裁决改为 9 条阻塞（A11 进门）、待裁决 0。
6. `docs/programdb/STAGE-INDEX.md` §5 ① 的「LS-1/LS-3 仍缺条款」注释按 §10.6 落盘后订正（LS-3 仍未写）。
7. 本条追加于新分片 `decision-log-da153-slices.md`；`decision-log.md` 全局索引增行。

### 四、理由

- A11：mapped 是内存语义的一部分，T1 不迁就留 Java 语义；「语料 mapped=0」只能证明不阻塞当下，不能替代迁移。先做显式失败与闸门，是不给壳留 Java 语义的便宜路径。
- A17：增量镜像与全量 `gn_mem_reload` 的语义等价（O1–O6 一致），属性能优化；原停车证据测的是 BufferFile 写入去重，不能支持「镜像增量收益」，且不构成约束 5 的冲突。
- A18：rebuild 是维护/修复路径，不在可观察集；产品内显式失败避免把「终态留 Java」写进登记，同时保持检查能力（`isConsistent` 已走内核）。
- A19：字段键写形态已由 G7 落进内核（DA174/175 收口），剩余缺口是点查 ABI + 接线，属 `UC-C2` 域。
- A13：分配与删除不复用已由 G1 的 ABI 落地，回滚复用 key 由 G2/G3 已关账；壳侧接线与顺序是独立小片，不阻塞 LS-1 其余单元。

### 五、未决

- 规格 §9.2 第 4–9 项仍未决；开关去留与翻默认另立单（DA172 连带待办）。
- `LS-1` 其余 53 条 `LS` 域阻塞项的顺序待本片收口后按盘点 §2.9 依赖链排。

### 六、不动的东西

- 不改代码、不改任何开关默认、不改 `.gbf` 字节布局、不排期；各 `LS` 域阻塞项不在本单（`LS-1` 9 条由 `t1-ls1-memory-spec.md` 承接）。
