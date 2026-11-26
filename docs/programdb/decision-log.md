# ProgramDB 决策日志

> 全局 DA 编号与反汇编切片共用（DA1–DA24 见 `docs/disassembly/decision-log.md`）。本文件只收 ProgramDB 路线（切片③）的决策。
> 硬约束：协调者只写文档/派发/核验（m02449，m06219 澄清只限协调者本人）；产品代码由 subagent 落地；subagent 耗尽只在原 agent 续（m06651/m06654）。

## DA25 — A 模式改为过渡期 + `.gbf` 默认写旧格式（2026-11-26）

用户 m09748 提出两个设计问题，要求核实是否真实存在。协调者读源码逐条核实后确认**两个都真实存在**，其中第 2 个文档有事实错误。

### 问题 1：A 模式被写成永久架构 — 属实（措辞/范围问题）

- 原文：`design/step0-unified-native-kernel.md` §2 标题「A 模式宿主契约（**钉死**）」+ 表格「Rust **永远**是被加载的库」；`strategy-recommendation.md` §1「选 A 并**写死成契约**」。
- 与终局目标冲突：用户总目标（m01857 选 B）是「程序转成 Rust 为主、CLI 由 Rust 实现、Java 退兼容壳」；若 Rust 永远只是 JVM 里的库，终局只能是「Java 程序 + Rust 加速」，`analyzeHeadless` 也永远不可能由 Rust 实现。
- 用户在 m07638 确认的是「现阶段 A 模式」，不是「Rust 永远只是库」。
- **修订**：§2 改为「A 模式宿主契约（**过渡期固定**，第 0～2 步）」；新增 §2.1 终局模式（Rust 进程宿主、CLI 由 Rust 实现、Java 退 JNI 嵌入 JVM 或 IPC 客户端进程）+ 三条切换触发条件（语义层 manager 全迁完 / Rust 内核可独立承载 CLI 生命周期 / 用户明确指令），当前均不实现。

### 问题 2：`.gbf` 首开迁移与兼容目标冲突 — 属实，且文档混淆两层格式

- 原文：`design/step0-unified-native-kernel.md` §7 规定「Rust 读旧 `.gbf`（实现 Java DataBuffer Externalizable+压缩 FORMAT_VERSION=0xEA 的读侧即可），写新格式；不做原版旧 Java 读新档」；`strategy-recommendation.md` §2.1 把 DataBuffer Externalizable 当作 `.gbf` 双向兼容成本。
- **事实更正（源码核实）**：
  - `.gbf` 块格式在 `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java`：魔数 `MAGIC_NUMBER=0x2f30312c34292c2aL`（:36）+ 文件头 `HEADER_FORMAT_VERSION=1`（:56，V1 固定头 32 字节 :96）+ 每块 5 字节前缀 `BUFFER_PREFIX_SIZE=5`（:93，flags 1 + DataBuffer ID 4）；`put` 直接 `raf.write(data,0,bufferSize)`（:727），**不经过** `writeExternal`。
  - `DataBuffer` 的 `Externalizable` + 压缩 `FORMAT_VERSION=0xEA`（`DataBuffer.java:28/:47/:287-328/:362-395`）是 **DataBuffer 对象的 Java 序列化/传输格式**（GhidraServer/远程传输），**不是 `.gbf` 块格式**。
  - 因此「读旧 `.gbf` 需要实现 DataBuffer Externalizable」是概念混淆；读旧档只需 LocalBufferFile 块格式。
- 单向升级后果（用户指出，成立）：工程被新版打开即单向升级，旧版 Ghidra 再也打不开；影响 `.gzf` 交换 / GhidraServer 共享仓库 / 混合版本团队；超出「Java API 兼容」范畴，属数据兼容。
- **修订**：§7 改为 ① **读写均保持 V1 块格式、双向字节兼容**（当前没有新格式需求，不设升级开关、不写新格式分支——用户 m09822），Rust 写出的 `.gbf` 原版/旧版 Java 均可直接打开；② G2 门禁恢复「Rust 写 → 原版 Java 读」；③ `l0-buffer-layer-design.md` 目标 #3「双向字节兼容、不改格式」恢复有效；④ DataBuffer Externalizable 兼容列为独立可选项，与 `.gbf` 块格式解耦，不阻塞第 1 步。
- `strategy-recommendation.md` 同步修订：§0 路线、§1（A=过渡期 / B=终局）、§2.1（两层格式更正 + 保持 V1 双向兼容）、§5 四步表（步 0/1）、§7 门槛两条。
- 2026-11-26 收敛（用户 m09822）：「新格式」无任何具体需求，已从两份文档中删除，不设新格式分支。

### 落盘文件

- `docs/programdb/design/step0-unified-native-kernel.md`（§2 + 新增 §2.1 + §7 重写 + §10 修订记录追加）
- `docs/programdb/strategy-recommendation.md`（§0/§1/§2.1/§5/§7）
- 本文件（新建）

### 状态

- DA25：已决策（文档修订完成，产品代码零改动；第 1 步开工前以本裁决为准；2026-11-26 按 m09822 删掉新格式分支）。