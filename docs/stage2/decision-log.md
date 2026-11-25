# 阶段 2 决策日志：Java 兼容壳接口冻结

> 阶段 2 范围（`docs/3.1-rust-decompiler-plan.md` §阶段2）：保留 `DecompInterface` 作为 Java SDK 门面；**本计划内只冻结接口设计，不强行替换协议、不改产品代码**。
> 终局方向（用户 m01857 选 B）：Rust-native 为主，Java 退到兼容壳，CLI / Java / GUI 成为 Rust 内核的平等消费者。
> 协调者边界（用户 m02449）：docs-only，只分配/跟踪/决策/验收 + 写文档，禁止改代码。

## D5 — 阶段 2 范围（继承锁定）

- 决策：只冻结接口设计（Java SDK 门面 + Rust 内核对外 API + CLI 兼容面），产出自包含的接口契约文档；不实现协议替换（如 gRPC/protobuf）、不改任何 `Ghidra/**` 产品代码。
- 依据：计划 §阶段2「本计划内只冻结接口设计，不强行替换协议，避免一次改太多」+ 用户 docs-only 约束。
- 状态：已生效。

## D6 — Rust 内核对外 API 形态

- 决策：**冻结 C 形态为阶段 2 对外 API 基线**——把阶段 1 已字节一致工作的管道字节协议（`ghidra_process.cc` commandmap 7 动词 + 哨兵/PackedFormat 数据格式）正式文档化为跨语言契约；CLI/Java/GUI 在契约层平等消费（各自实现客户端，不经 Java）。A（gRPC/protobuf）/B（扩展 extern "C" FFI）仅作未来演进方向预留接缝边界与升级路径，**本阶段不实现、不替换协议**。
- 理由：C 是唯一完全满足「只冻结接口设计 / 不实现 / 不替换协议 / 不改产品代码 + Java 零改动」的形态，风险与工作量最低且与阶段 1 成果零冲突；A/B 均需改 Java、推翻「Java 零改动」前提。
- 冻结范围：`interface-freeze.md` 冻结 5 类要素（① 函数/消息签名 ② 数据格式 ③ 错误模型 ④ 生命周期 ⑤ 版本策略），沿用 D1 的「协调者审批、禁止单方改动」治理原则。
- 开放前置：#3（ElementId→回调映射）、#5（PackedFormat 负数编码）列为「契约完全可复现」的前置，但**不阻塞阶段 2 冻结**——阶段 1 已实证字节一致工作，阶段 2 只冻结接口形状。
- 依据：`docs/stage2/design/rust-kernel-api.md`（三方案对比 + 推荐）、`docs/stage1/decision-log.md` D1、docs-only 约束。
- 状态：已决策。

## D7 — Java 兼容壳兼容性边界

- 决策：按三层冻结——**L1（必须二进制兼容，只叠加不改签名）** `DecompInterface` + `DecompileResults`（及其 `DecompiledFunction`/`ClangTokenGroup` 返回类型）；**L2（仅源码兼容，可自由演进）** `DecompileProcess`/`DecompileProcessFactory`（进程管理内部实现，阶段 1 Rust 替换零 Java 改动即实证可演进）；**L3（随协议版本冻结）** `DecompileCallback` 查询契约。
- 待核实（不阻塞冻结）：`decompileFunction(Function,int)` 两参数重载在源文件未找到（仅 3 参数 `:769`）；`getDecompiledCode()`/`getDecompileTimeout()` 在结果类不存在（实际 `getC()`/`isTimedOut()`）——冻结时须标注历史调用方依赖，壳层不得新增无源方法。
- 依据：`docs/stage2/design/java-api-surface.md`（§5 分层建议、§6 D7 输入）。
- 状态：已决策。

## D8 — CLI / Headless 兼容面

- 决策：**必须冻结** `analyzeHeadless` 全参数面（`-import`/`-process`/`-postScript`/`-scriptPath`/`-readOnly`/`-noanalysis`/`-analysisTimeoutPerFile`/`-processor`/`-cspec` 等，大小写不敏感）与 `-preScript`/`-postScript` 子参数语义；**必须冻结** `DecompInterface` 调用序列 + `DecompileResults` 结果面（GhidraScript 存量脚本零改动前提）；**定为开发者面、可演进** `consolemain`/`ifaceterm`/`ifacedecomp` 文本 CLI（`-i`/`-s`、`source`、~100 个 `Ifc*` 命令），Rust 内核可暂不实现或仅覆盖核心 `decompile`/`dump`/`print`/`disassemble` + `source`/`-i`。
- 双旋钮约束：`-analysisTimeoutPerFile`（分析级）与 `decompileFunction(...,timeoutSecs,...)`（函数级）为独立超时，兼容壳须分别透传，不可合并。
- 依据：`docs/stage2/design/cli-compat-surface.md`（§4 兼容范围建议、§5 D8 输入）。
- 状态：已决策。
