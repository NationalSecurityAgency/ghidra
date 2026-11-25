# 阶段 1 任务板：Rust 协议壳 + 内嵌 C++ 引擎

> 协调者只写文档与验收，不改代码。实现由 subagent 承担，写入范围互斥。
> 目标（`docs/3.1-rust-decompiler-plan.md` §阶段1）：Rust 二进制替换 `decompile.exe`，Java 零改动，输出逐字节一致。
> 验收底座：阶段 0 的 `docs/stage0/tools/validate-replay.ps1` + 两架构 goldens（x86-64 32 会话，ARM 1 会话；其中 1 个已知 C++ 自身 ND 会话）。

## 关键依赖链

```
[Wave 1 调查/技术验证]  →  [决策 D1：协议归属接缝]  →  [Wave 2 实现]  →  [Wave 3 验收]
   ffi-seam  ┐
   toolchain ├─→ D1 ──────────────────────────────→ 实现 ───────────→ 回放/golden 差分
   proto-spec┘
```

## Wave 1 — 调查与技术验证（并行，互不依赖）

| ID | 任务 | Owner | 写入范围（互斥） | 交付物 | 状态 |
|---|---|---|---|---|---|
| W1-A | 设计 C++→Rust FFI 接缝：现有 `decompile.exe` 的 `main`/`readCommand` 循环如何暴露成 C ABI 库供 Rust 调用，且保持字节行为不变 | `s1-ffi` | `docs/stage1/design/ffi-seam.md`（仅此文件） | 接缝方案 + 最小 C ABI 面 + 全局状态/初始化清单 + 风险 | done（验收，推荐 Option B） |
| W1-B | 打通 Rust(MSVC) + C++(MSVC) 混编链接工具链（最小 hello 跨语言调用），并盘点 decompile.exe 的实际 C++ 源文件清单 | `s1-toolchain` | `docs/stage1/spikes/mixed-link/`、`docs/stage1/design/toolchain-spike.md` | 可复现的最小混编命令 + 源文件清单 + 可行性结论 | done（验收，VIABLE with caveats） |
| W1-C | 基于阶段 0 goldens 设计 Rust 协议层模块边界（分帧、string/byte 帧、生命周期），标注对 D1 的依赖假设 | `s1-proto` | `docs/stage1/design/rust-protocol-spec.md`（仅此文件） | Rust 模块划分 + 帧 API 草案 + 测试用例映射 | done（验收） |

## Wave 2 — 实现（D1=B 已决 2026-11-24；owner 只写各自互斥目录）

| ID | 任务 | Owner | 写入范围（互斥） | 交付物 / 验收 | 状态 |
|---|---|---|---|---|---|
| W2-A | C++ `extern "C"` FFI 接缝：产出静态库 `ghidra_decomp_ffi.lib`，内含 init/run/shutdown/last_error；优先通过 `/Dmain=ghidra_original_main` 复用原始 main 启动路径以保字节一致 | `s2-cpp` | `docs/stage1/impl/cpp-ffi/**`（仅此目录） | 静态库 `.lib` + 构建脚本 + 简短说明；单独编译成功 | done（2026-11-24 验收；590MB lib、81 obj、四符号 bare） |
| W2-B | Rust 进程壳 `rust-decompile.exe`：调 ABI、只写 stderr、传播退出码、`build.rs` 链接 C++ 库；用自造 stub lib 验证自身可编译 | `s2-rust` | `docs/stage1/impl/rust-decompile/**`（仅此目录） | cargo 工程 + stub 链接自测通过 + 简短说明 | done（2026-11-24 验收；stub 自测 exit 0/stdout 空） |
| W2-C | 集成链接与回放冒烟：真实 C++ 库 + Rust exe 链接、对阶段 0 golden 跑 `validate-replay.ps1 -Backend`、写结果 | `s2-integration` → `s2-fix` | `docs/stage1/impl/integration/**`（仅此目录） | 至少一个确定性 x86 golden 字节一致 + ARM ≥1；报告 | DONE（s2-fix：WHOLEARCHIVE 修复后 x86+ARM 字节一致，全量 31 PASS + 1 KNOWN-ND；RETRY.md 已核验） |

**ABI 契约以 `docs/stage1/decision-log.md` 的 D1 冻结条款为准**，任何一方不得单方变更。

## Wave 3 — 验收（协调者执行，只读运行 + 文档）

- [x] golden 回放：`validate-replay.ps1` 跑 Rust 后端，31 个确定性会话逐字节一致 + ARM 1/1 + 已知 ND 会话语义比对（协调者独立复跑，2026-11-24）
- [x] 差分测试：同一批函数 C++ vs Rust 后端 C 文本 / p-code XML 对比（字节级一致蕴含，见 acceptance-report）
- [x] Java 侧 `git diff` 为空（Decompiler Java 零改动；全仓 2 个 M 文件为更早的常量分析插桩）
- [x] GUI F5 反编译正常（用户真机确认 2026-11-24；验证后原版 decompile.exe 已还原）
- [x] 写 `docs/stage1/acceptance-report.md`

## 变更记录

- 2026-11-24：建立本板；派发 Wave 1 三个调查任务。
- 2026-11-24：Wave 1 三份文档全部验收；D1 决策 = B（进程内 FFI，冻结 ABI）；新增 Wave 2 三个实现任务。
- 2026-11-24：W2-A（C++ FFI 库）、W2-B（Rust 进程壳）均验收 done；派发 W2-C 集成冒烟。
- 2026-11-24：W2-C 首轮 FAIL（577B/977B 错误帧）；D4 裁定根因为静态库全局构造器未被拉入；派发 s2-fix 用 /WHOLEARCHIVE 返工。
- 2026-11-24：s2-fix 完成，WHOLEARCHIVE 修复后 x86+ARM 字节一致、全量 31+1 PASS / 1 KNOWN-ND；W2-C 转 DONE。
- 2026-11-24：Wave 3 全部验收通过（含用户 GUI F5 真机确认）；原版 decompile.exe 已还原；写 acceptance-report.md。阶段 1 完成。
