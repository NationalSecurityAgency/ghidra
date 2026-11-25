# 阶段 2 任务板：Java 兼容壳接口冻结

> 协调者只写文档与验收，不改代码。实现/调查由 subagent 承担，写入范围互斥。
> 目标（`docs/3.1-rust-decompiler-plan.md` §阶段2）：冻结 Java SDK 门面 + Rust 内核对外 API + CLI 兼容面，产出自包含接口契约；本阶段不改产品代码、不替换协议。
> 前置：阶段 1 已完成并验收（`docs/stage1/acceptance-report.md`）——Rust 进程壳 + 内嵌 C++ 引擎，31+1 golden 字节一致、GUI F5 正常、Java 零改动。

## 依赖链

```
[Wave 1 三路并行调查] → [决策 D6/D7/D8] → [Wave 2 冻结接口文档] → [Wave 3 验收]
   java-api ┐
   cli-compat ├→ D6/D7/D8 → interface-freeze.md → 文档交叉检查
   kernel-api┘
```

## Wave 1 — 三路并行调查（互不依赖，写入范围互斥）

| ID | 任务 | Owner | 写入范围（互斥） | 交付物 | 状态 |
|---|---|---|---|---|---|
| W2.1 | 盘点反编译器对 Java 调用方暴露的公开 API 面（DecompInterface / DecompileCallback / 返回类型），标注必须逐字兼容的 SDK 门面与兼容性约束 | `s3-java-api` | `docs/stage2/design/java-api-surface.md`（仅此文件） | Java 门面清单 + file:line + 兼容性分层建议（供 D7） | done（169 行；D7 已决策：L1 二进制兼容/L2 源码兼容/L3 随协议冻结） |
| W2.2 | 盘点 CLI/Headless 兼容面（analyzeHeadless 参数、反编译脚本 API、DecompInterface 调用模式），给出老命令兼容范围建议 | `s3-cli` | `docs/stage2/design/cli-compat-surface.md`（仅此文件） | CLI/脚本兼容面清单 + 建议（供 D8） | done（117 行；D8 已决策：headless 参数+DecompInterface 冻结，文本 CLI 开发者面可演进） |
| W2.3 | 设计 Rust 内核对外原生 API 契约（B 路线解耦点：CLI/Java/GUI 平等消费者），对比 gRPC/protobuf vs 扩展 C ABI vs 保持管道的取舍 | `s3-kernel` | `docs/stage2/design/rust-kernel-api.md`（仅此文件） | 对外 API 形态对比 + 推荐（供 D6） | done（99 行；D6 已决策：冻结 C 形态管道契约，A/B 预留演进） |

## Wave 2 — 决策与冻结（D6/D7/D8 已落，2026-11-24）

- [x] D6 / D7 / D8 写入 `docs/stage2/decision-log.md`
- [x] 派发合并任务产出 `docs/stage2/interface-freeze.md`（s3-freeze 落 84 行骨架耗尽上下文，协调者补齐 §3–§8，终稿 120 行无占位符）

## Wave 3 — 验收（协调者执行，只读 + 文档）

- [x] 三份调查报告已验收（均落盘、内容一致、互不矛盾；D6/D7/D8 决策已落）
- [x] `interface-freeze.md` 自包含、可执行（120 行，无 SECTION_N 占位符）
- [x] 确认未改任何产品代码（`git diff --name-only -- 'Ghidra/**'` 仅含 2 个既有 CP 插桩文件）
- [x] 写 `docs/stage2/acceptance-report.md`（阶段 2 验收通过）

**阶段 2 状态：DONE（全部 Wave 完成）。**

## 变更记录

- 2026-11-24：建立本板；阶段 1 已全绿并还原现场；派发 Wave 1 三路调查。
- 2026-11-24：Wave 1 三份报告验收；D6（冻结 C 管道契约）、D7（Java 三层兼容）、D8（headless 参数+DecompInterface 冻结、文本 CLI 开发者面）已决策；派发 interface-freeze.md 合并任务。
