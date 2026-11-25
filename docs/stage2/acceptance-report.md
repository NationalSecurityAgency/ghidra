# 阶段 2 验收报告：Java 兼容壳接口冻结

> 日期：2026-11-24
> 角色：协调者（docs-only：只分配/跟踪/决策/验收 + 写文档，禁止改产品代码——用户 m02449）
> 范围：`docs/3.1-rust-decompiler-plan.md` 阶段 2——保留 `DecompInterface` 作为 Java SDK 门面，**只冻结接口设计，不替换协议、不改产品代码**。

## 1. 结论

**阶段 2 通过验收。** 三份调查报告已落盘、交叉一致；D6/D7/D8 已决策并写入决策日志；自包含接口冻结文档 `docs/stage2/interface-freeze.md`（120 行、无残留占位符）已完成；阶段 2 未改任何产品代码。

## 2. 交付物清单

| 文件 | 行数 | 内容 | 验收 |
|---|---|---|---|
| `docs/stage2/task-board.md` | — | Wave 1–3 任务板与状态跟踪 | ✅ |
| `docs/stage2/decision-log.md` | — | D5 范围锁定 + D6/D7/D8 决策 | ✅ |
| `docs/stage2/design/java-api-surface.md` | 169 | Java API 面盘点（L1/L2/L3 分层依据） | ✅ |
| `docs/stage2/design/cli-compat-surface.md` | 117 | CLI/Headless 兼容面盘点 | ✅ |
| `docs/stage2/design/rust-kernel-api.md` | 99 | Rust 内核对外 API 三方案对比 + 推荐 C | ✅ |
| `docs/stage2/interface-freeze.md` | 120 | 自包含接口冻结基线（§1–§8） | ✅ 无 SECTION_N 占位符 |
| `docs/stage2/acceptance-report.md` | — | 本报告 | ✅ |

## 3. 决策落定

- **D5**（范围，继承锁定）：只冻结接口设计，不实现、不替换协议、不改产品代码。
- **D6**（对外内核 API）：冻结 **C 形态**——把阶段 1 已字节一致的管道协议正式文档化为跨语言契约；CLI/Java/GUI 在契约层平等消费；A（gRPC/protobuf）/B（扩展 extern "C" FFI）仅预留演进接缝，本阶段不实现。冻结 5 类要素：函数/消息签名、数据格式、错误模型、生命周期、版本策略。
- **D7**（Java 兼容壳）：三层——L1 `DecompInterface`/`DecompileResults` 二进制兼容；L2 `DecompileProcess`/Factory 仅源码兼容可演进；L3 `DecompileCallback` 随协议冻结。
- **D8**（CLI/Headless）：`analyzeHeadless` 全参数（大小写不敏感）+ `-preScript`/`-postScript` 子参数 + `DecompInterface` 调用序列 + `DecompileResults` 结果面必须冻结；`ifacedecomp`/`consolemain` 文本 CLI 定为开发者面可演进；分析级与函数级两个超时独立透传。

## 4. 验收检查（逐条）

| 检查项 | 结果 | 证据 |
|---|---|---|
| 三份调查报告落盘且交叉一致、无未标注矛盾 | ✅ | 169/117/99 行均已核验；§2.2 的「7 动词 vs 6 动词」矛盾已按决策日志冻结为 7 并标注于 `interface-freeze.md:25` |
| D6/D7/D8 已决策并写入 decision-log | ✅ | `docs/stage2/decision-log.md` D6/D7/D8 条款完整、状态「已决策」 |
| `interface-freeze.md` 自包含、无占位符、可执行 | ✅ | 120 行；脚本检查无 `SECTION_N` 残留；§1–§8 齐备 |
| 未改任何产品代码 | ✅ | `git diff --name-only -- 'Ghidra/**'` = 仅 2 个既有 CP 插桩文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`，阶段 0 前已存在），阶段 2 零新增产品代码改动 |
| 未动阶段 0/1 产物 | ✅ | 所有阶段 2 写入均在 `docs/stage2/` 下 |

## 5. 遗留与前置（不阻塞阶段 2）

- #3 ElementId→回调映射、#5 PackedFormat 负数编码：C 契约「完全可复现」的前置，需后续抓包解码。
- #6 `decompileFunction(Function,int)` 两参数重载、#7 `getDecompiledCode()`/`getDecompileTimeout()`：当前源码不存在，需核实历史调用方依赖；壳层若提供只能「新增包装方法」，不得改 L1 既有签名。
- `DecompileCallback` 精确查询清单（~19–21）需逐条核对并登记编码表。
- 文本 CLI 完整 ~100 命令清单为开发者面可演进，未逐一冻结。

## 6. 与全局路线的关系

阶段 1 已交付「Rust 进程壳 + 内嵌 C++ 引擎」并全绿验收（31+1 golden 字节一致、1 ND 语义一致、GUI F5 正常、Java 零改动）；阶段 2 把这套已工作的对外接口**冻结为契约**，为后续「CLI/Java/GUI 成为 Rust 内核平等消费者」提供解耦基线。按计划，3.1 最小闭环 = 阶段 0 + 阶段 1 + 阶段 2 接口冻结，均已完成。
