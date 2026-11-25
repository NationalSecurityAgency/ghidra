# 阶段 0 目标：协议捕获与契约冻结

> 所属计划：[3.1 反编译器 Rust 化](../3.1-rust-decompiler-plan.md)
> 性质：**无产品代码**阶段。只产出协议规格、录制工具、回放夹具与金标准。
> 成功判据：协议契约从 Java 客户端与 C++ 服务端两侧交叉核实；能对 x86-64 + ARM 各录制一份含 p-code 与 C 输出的 golden；录制的字节能喂回 Java 侧正确解析。

## 目标（GOALS）

### G1 — 冻结线协议契约（wire protocol contract）
从两侧交叉核实，产出唯一权威的协议规格：
- 命令帧 / 回调帧 / string / byte / exception 的**精确字节布局**（含字面字节数组）；
- 所有命令码；全部 21 个回调查询码及其参数/响应编码；
- 启动握手（进程参数、`registerProgram`、`archId`）与关闭流程。
- **交叉验证**：Java 客户端规格与 C++ 服务端规格必须一致，差异逐条登记。

### G2 — 透明管道录制代理
- 在 Java 与现有 `decompile.exe` 之间挂一个透明代理，双向转发 stdin/stdout 并把字节流落盘；
- 不改变 Java 侧行为（对 Java 而言代理就是 `decompile.exe`）；
- 产出可复现的一次真实会话录制：`registerProgram` + `decompileFunction` 全流程。

### G3 — 回放夹具
- 把录制的字节喂回 `DecompileProcess`，确认 Java 侧能逐帧正确解析；
- 作为后续所有阶段的测试底座（阶段 1 的 Rust 后端必须能通过这个夹具）。

### G4 — Golden 覆盖门槛
- 至少 **x86-64 + ARM** 两个架构；
- 每个架构含 **p-code 输出** 与 **C 文本输出**；
- 建立 golden 目录布局与清单（manifest）。

## 交付物

| 编号 | 交付物 | 路径 |
|---|---|---|
| D1 | Java 客户端协议规格 | `docs/stage0/protocol-java.md` |
| D2 | C++ 服务端协议规格 | `docs/stage0/protocol-cpp.md` |
| D3 | 录制代理 + 回放夹具设计 | `docs/stage0/capture-replay-design.md` |
| D4 | 辅助工具代码（如有） | `docs/stage0/tools/` |

## 范围外（本阶段不做）

- 不写 Rust 产品代码（阶段 1）；
- 不做 C++→Rust 逻辑 port（计划已排除）；
- 不改任何 Java / C++ 生产代码。

## 并行分工（subagent）

三个独立工作域，并行执行、写入互不重叠：
1. **协议分析·Java 侧** → `protocol-java.md`
2. **协议分析·C++ 侧** → `protocol-cpp.md`
3. **录制/回放基础设施设计** → `capture-replay-design.md` + `tools/`

集成方（主 agent）负责交叉验证两侧规格并确认阶段 0 执行路径。
