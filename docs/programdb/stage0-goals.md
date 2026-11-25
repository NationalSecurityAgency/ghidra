# ProgramDB 阶段0 目标与任务板

> 项目：把 Ghidra 改造成 Rust-native 为主、Java 退为兼容壳（用户 m01857 选 B）。
> 路线 3（冻结 seam → 垂直切片）：① 反编译器（阶段 0-2 已完成）② 反汇编/SLEIGH（已完成，DA16 冻结）③ **ProgramDB（当前，最后且最难）**。
> 协调者约束：m02449 docs-only；本阶段仅调研（只写 docs/programdb/），不碰产品代码。

## 0. 先决认知（已实测，禁止推翻）

- **不能简单"拆出 Rust"**：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database` = 382 文件 / 108,301 行 / 95,756 非空；`Ghidra/Framework/DB/src/main/java/db` = 97 文件 / 31,606 / 27,869；`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model` = 695 文件 / 124,229 / 110,632。
- **语义层与存储层焊接**：`program/database` 里 387 处 `import db.*`。ProgramDB 实现 `Program`（整个公开契约，数千接口方法 + 事件/事务/锁/undo）。
- **三种拆法**（前序分析结论）：
  - (A) Rust 重写 `db` 存储引擎 —— 最可行，但必须**字节级复刻 DB_VERSION=34 磁盘格式**才能兼容老 `.gpr`；性能天花板极小（JFR 归因 DB 时间 65% 是内部维护，重写收益≈0）。
  - (B) Rust 重写 ProgramDB 语义 —— 不可行（实现 Program 全契约）。
  - (C) Rust 旁路计算（Java 导快照 → Rust 批量算 → Java 回写）—— 推荐，但非"替换 ProgramDB"。
- **DB_VERSION = 34** 在 `ProgramDB.java:129`。管理器：getListing() :571、getSymbolTable() :576、getMemory() :591、getReferenceManager() :600、getDataTypeManager() :613、getFunctionManager() :618。
- **缓存**：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/DbCache.java:27-35` 先无锁查缓存；`DbObject.java:118-138` 用 modification count 快速判断刷新。
- **持久化**：`.gpr`/project 文件是持久化载体；Program DB 是内存对象模型。
- **真实样本（2026-11-25 实测锚点）**：`.gpr` 文件本身是 **0 字节标记**；真正的数据库在 `<proj>.rep\idata\00\~00000000.db\db.1.gbf`。样本：`$env:TEMP\e2e-proj9\Golden9.rep\idata\00\~00000000.db\db.1.gbf`（3,080,192 字节）。文件头前 64 字节 hex：`2f 30 31 2c 34 29 2c 2a a9 df c2 d7 75 06 2c 90 00 00 00 01 00 00 40 00 ff ff ff ff ...`；ASCII 魔数 `/01,4),*`（`2f 30 31 2c 34 29 2c 2a`）；offset 16=`00 00 00 01`；offset 20=`00 00 40 00`(=16384，疑页大小)；offset 24=`ff ff ff ff`。grep 魔数源码写点是磁盘格式入口。
- **地址编码**：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressMapDB.java:36-46` 把 Address→long，带 type 标签（absolute/relocatable/register/stack/external/hash/no address）。
- **缓冲**：`Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:38-46` DEFAULT_BUFFER_SIZE=16*1024、DEFAULT_CACHE_SIZE=4*1024*1024、`db.always.precache` + `DBHandle.java:384-390` enablePreCache()（标 "WARNING! EXPERIMENTAL !!!"）。
- **事务/锁**：`DBHandle.java:467-478` `public synchronized long startTransaction()` 单活事务；`:491-499` endTransaction 提交/回滚 checkpoint；`Ghidra/Framework/Project/src/main/java/ghidra/util/Lock.java:23-30` extends ReentrantReadWriteLock（读共享/写独占）。

## 1. 阶段0 目标

- **G1 磁盘格式摸底**：`.gpr` / Program DB 文件（DB_VERSION=34）的实际字节布局、文件头、对象编码、索引结构、压缩/校验。产出：磁盘格式事实清单 + 可复刻难度评估。
- **G2 db 层可拆分点**：`Ghidra/Framework/DB/src/main/java/db` 里哪些是"纯存储引擎"（缓冲/事务/锁/记录编码），哪些与上层语义耦合。产出：可独立成 Rust 存储层的接口清单 + 边界。
- **G3 语义层边界**：`program/database` 与 `program/model` 的耦合面（387 处 import db.* 的分布、Program 契约规模）。产出：哪些能留在 Java、哪些必须随存储层迁移的判定。
- **G4 决策输入汇总**：汇总 G1-G3，给出「是否值得做 (A) Rust 存储引擎 / (C) 旁路计算 / 暂缓」的建议，供 DA17 决策。

## 2. 交付物

- `docs/programdb/design/gpr-format-survey.md`（G1）
- `docs/programdb/design/db-layer-seam.md`（G2）
- `docs/programdb/design/semantic-boundary.md`（G3）
- `docs/programdb/design/decision-input.md`（G4，协调者汇总）

## 3. 完成判据

- 三份调研报告落盘且含 file:line 证据。
- 协调者读回核验，写 `docs/programdb/stage0-acceptance.md`。
- `git diff -- 'Ghidra/**'` 仍仅 2 个既有 CP 插桩文件（产品代码零改动）。

## 4. 明确不做

- 不改任何产品代码（仅 docs/programdb/ 写入）。
- 不实现 Rust 存储引擎（那是阶段 1，需用户另行授权）。
- 不跑 headless 采集（本阶段纯调研）。