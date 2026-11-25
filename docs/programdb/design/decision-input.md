# ProgramDB 阶段0 — 决策输入汇总（DA17）

> 汇总三份阶段0 调研报告，给出「是否值得做 / 做哪一层 / 如何做」的建议。
> 三份源报告：
> - `docs/programdb/design/gpr-format-survey.md`（.gbf 磁盘格式，72 行）
> - `docs/programdb/design/db-layer-seam.md`（db 层可拆分点，128 行）
> - `docs/programdb/design/semantic-boundary.md`（语义层耦合面，105 行）

## 1. 三报告交叉一致性

| 维度 | 结论 | 一致性 |
|---|---|---|
| 存储层纯度 | `db` 包（97 文件）零 `import ghidra.program.*`，与 Program 语义完全解耦 | ✅ gpr/dbseam/semantic 三方一致 |
| 耦合方向 | 单向：`program/database` → `db`（387 处 `^import db.` 实测），反向无依赖 | ✅ semantic §2 + dbseam §4 |
| 磁盘格式 | `.gpr` 是 0 字节标记，真数据在 `.rep/idata/00/~00000000.db/db.1.gbf`；物理魔数 `0x2f30312c34292c2aL`（ASCII `/01,4),*`）写点 `LocalBufferFile.java:36/518`；DB_VERSION=34 是语义层属性不是物理头 | ✅ gpr §1-2 + 真实样本 |
| 语义层可重写性 | 不可行：Program 约 50 直接方法 + 3 父接口、事件/undo、Address/DataType 编码进 db 记录 | ✅ semantic §1/§3/§5 |
| 只读 vs 读写复刻 | 只读可行（1k–1.8k 行粗估）；读写难（6k–10k 行粗估 + B+树分裂 + Java DataOutput + 变长字段） | gpr §6 |
| 工作量 | Rust 替换 `BufferMgr`/`BufferFile` 缓冲层 2–4 人月；含 B+树 6–12 人月 | dbseam §5/§6 |
| 性能动机 | JFR 归因 DB 时间 65% 内部维护；重写性能收益≈0（前序实测） | 已知锚点 |

## 2. 三条候选路线（回顾）

- **(A) Rust 重写 db 存储引擎**：字节级复刻 DB_VERSION=34 磁盘格式 + B+树 + 事务，Java 语义层原样。可行（db 包纯存储），但读写兼容老 `.gpr` 需 6–12 人月 + 大量对拍；性能收益≈0；价值=架构完整性。
- **(B) Rust 重写 ProgramDB 语义层**：不可行（Program 契约树 + 事件/undo + 版本化适配器矩阵，10 万行量级）。
- **(C) Rust 旁路计算**：Java 导快照 → Rust 批量算 → Java 回写。前序已在常量分析里论证可行，但非"替换 ProgramDB"，不改变存储归属。

## 3. DA17 建议

**建议：暂缓 (A) 的完整读写复刻；若继续，只做 (A) 的只读子集作为"验证性切片"，并把 (C) 作为长期 Paste。**

分阶段理由：
1. **完整 (A) ROI 差**：6–12 人月 + 字节级兼容风险，换来的只是"存储引擎换成 Rust"，而性能收益≈0、Java 语义层仍需原样保留——纯架构完整性目标，在反编译器/反汇编器两个切片已完成且验证了"Rust/FFI 替换可行"之后，边际价值低。
2. **只读子集是低成本探路**：1k–1.8k 行 Rust 读头/块/参数/字段/记录，能对真实 `.gbf` 样本（`db.1.gbf` 3 MB）解析出 program 元数据。**能证明格式理解正确**，为将来任何写入方案打地基；不做也能立即收尾。
3. **(C) 旁路计算才是框架内收益点**：常量分析已验证"Java 快照→Rust 批量算→Java 回写"模式可行（虽然本地优化被 A/B 否掉了，但架构价值在）。若目标是"让 Rust 承担计算"，(C) 比重写存储更直接。

**三个选项给用户**：
- **选项 1（推荐）：收尾项目**。反编译器 + 反汇编器两个垂直切片已完成冻结，ProgramDB 判定为"不值得做完整复刻"，写最终总结报告，关闭项目。
- **选项 2：做只读探针**。派 subagent 用 Rust 写 `.gbf` 只读解析器（1k–1.8k 行），对真实样本解析出头/块/参数/表清单，作为"格式理解正确"的证明；不改任何产品代码。
- **选项 3：转 (C) 旁路计算**。挑一个具体 analyzer（如常量传播或函数识别）做 Java 快照→Rust 批量算→Java 回写的完整原型，延续已有的 Program DB 加速研究。

## 4. 证据锚点（便于复核）

- 物理魔数：`Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java:36`（MAGIC_NUMBER=0x2f30312c34292c2aL）、写点 :518、读校验 :458-461。
- 头布局（v1）：`LocalBufferFile.java:62-87`（magic8 + fileId8 + version4 + blockSize4 + firstFree4 + parmCnt4 + 参数区）。
- DB_VERSION=34：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDB.java:129`（语义层属性，非物理头）。
- 纯存储组件：`db/Buffer.java:24`、`db/buffers/BufferMgr.java:38-45`、`db/Field.java:55`、`db/DBRecord.java:28`、`db/BTreeNode.java:33`、`db/NodeMgr.java:52`。
- 事务/锁：`db/DBHandle.java:467-499`（单活事务）、`Ghidra/Framework/Project/src/main/java/ghidra/util/Lock.java:23-30`（ReentrantReadWriteLock）。
- Program 契约：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/listing/Program.java:59`（约 50 直接方法 + 3 父接口）。
- 真实样本：`$env:TEMP\e2e-proj9\Golden9.rep\idata\00\~00000000.db\db.1.gbf`（3,080,192B），魔数 `/01,4),*`、blockSize=0x4000。
