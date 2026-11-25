# 阶段 1 决策日志

> 协调者（root）维护；记录影响实现方向的决策及依据。subagent 不得改本文件。

## D0 — 阶段 1 范围锁定（来自 `docs/3.1-rust-decompiler-plan.md`）

- 决策：Rust 做协议壳 + 进程生命周期；**不改 Java、不做 C++→Rust 逻辑 port**；反编译引擎保持 C++。
- 依据：反编译仅占分析样本 0.9%；现有 197k 行 C++ 引擎已足够快，Rust 重写不带来速度收益；3.1 的正当理由是架构统一（进程边界 Rust 化）。
- 状态：已由用户确认（m01914 "不做阶段2，重新计划"）。

## D1 — 协议层归属（已决 2026-11-24）

- 决策：**方案 B（进程内 FFI）**。Rust 二进制拥有进程生命周期（`main`/参数/退出码），通过单一 `extern "C"` 接缝调用 C++ 引擎；C++ 保留 `ghidra_process.cc` 的 `readCommand` 主循环、7 动词分发、反向回调与**全部 stdout 格式化**。
  - 明确排除方案 A（Rust 重写帧协议）：属逻辑 port，需复制 PackedFormat/哨兵/反向回调，字节一致性风险高（`ffi-seam.md` §1）。
  - 明确排除"薄代理"变体（Rust spawn 原 C++ exe 再透传管道）：那只是阶段 0 的 cp-proxy，仍交付 C++ exe，不达成"进程边界 Rust 化"。
- 依据：
  - W1-A `ffi-seam.md`：Option B 字节一致性最强，ABI 面恒定（init/run/shutdown），无逐动词语义跨边界。
  - W1-B `toolchain-spike.md`：Rust(MSVC)+C++(MSVC) 混编 VIABLE；最小 hello 运行成功；`marshal.cc` 用 Gradle 原样 flags 编译通过。
  - W1-C `rust-protocol-spec.md`：Rust 自持帧协议需解决反向回调死锁；Option B 下该问题不存在（C++ 单线程内联交错）。
- **冻结的 ABI 契约（W2-A / W2-B 各自实现，任何一方不得单方改动；如需变更须经协调者更新本条）**：
  - 不透明句柄 `GhidraDecompSession`
  - `int ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out)`
  - `int ghidra_decomp_run(GhidraDecompSession *)`
  - `void ghidra_decomp_shutdown(GhidraDecompSession *)`
  - `const char *ghidra_decomp_last_error(GhidraDecompSession *)`
  - 静态库名 `ghidra_decomp_ffi`，产物目录 `docs/stage1/impl/cpp-ffi/out/`
  - Rust 最终 exe 预期路径 `docs/stage1/impl/rust-decompile/target/release/rust-decompile.exe`
  - 所有全局初始化按 `ffi-seam.md` §2 顺序**在 init 内完成**；`run` 阻塞至 Java 断开；Rust 只写 stderr，绝不写 stdout。
  - 构建注意：`ghidra_process.cc` 含 `main()`，编入静态库时须用 `/Dmain=ghidra_original_main` 避免与 Rust `main` 冲突；`/GL` 对象链接需 `/LTCG`；CRT 统一 `/MD`。
- 遗留开放问题 #3（ElementId→回调映射）、#5（PackedFormat 负数编码）**不阻塞 D1**；验收 oracle 仍按 D2。
- 状态：已生效。

## D2 — 验收 oracle 处理（已定）

- 决策：31 个确定性 x86-64 会话 + 1 个 ARM 会话用逐字节 SHA256 比对；1 个 C++ 自身 ND 会话（`1795512574121`）改用语义比对（C 文本 / p-code 结构）。
- 依据：同一 stdin 重放 4 次得 4 个不同 SHA256，确认是 C++ 引擎内部不确定性（疑似 unordered-map 迭代序），非代理引入。
- 状态：已生效（阶段 0 实测）。

## D3 — 协调者边界（用户 m02449）

- 决策：root 只分配/跟踪/决策/验收 + 写文档；**禁止直接改代码**；实现一律派发 subagent，写入范围互斥。
- 状态：已生效。

## D4 — W2-C 回放失败的根因判定与返工方向（2026-11-24，协调者裁定）

- 现象：W2-C 链接 PASS，但 Rust exe 回放 x86(1795512564477) 得 577 B、ARM(1795513957939) 得 977 B，均为协议错误帧 `No architecture registered with decompiler`（原 C++ exe 同 harness 回放 PASS，金标准/脚本无问题）。
- 集成 agent 的假设「shim 少了 `sortCapabilities()`/`scanForSleighDirectories()`」**经核对源码被否决**：原始 `ghidra_process.cc:511-530` 的 main 也只做 `AttributeId::initialize()`/`ElementId::initialize()`/`CapabilityPoint::initializeAll()` 三步，与 `ffi_shim.cc:48-59` 完全一致，原始 exe 并不调用那两个函数。
- 真正机制（协调者查证）：`CapabilityPoint::CapabilityPoint()`（capability.cc:33-37）靠**全局静态初始化器**把各 capability 注册进链表；原始 exe 把所有 80 个 `.obj` 直接链接进可执行文件，所有全局构造都执行；而 FFI 版把这些对象打进 `.lib`，Rust exe 链接时 `link.exe` **按需抽取对象**——只贡献全局构造、无被引用符号的对象不会被拉入，导致 capability/架构注册表不完整。错误字面量 `No architecture registered with decompiler` 出自 ghidra_process.cc:100-101，是 registerProgram 之后某命令用 arch id 取到 null 的表现（即 registerProgram 的 `ghidra->init(store)` 因缺表而失败，archlist 未写入）。
- 决策（返工方向，主假设）：在 Rust 链接注入 `/WHOLEARCHIVE:ghidra_decomp_ffi.lib`，强制拉入全部对象以复现原始 exe 的全局构造行为；这是最小、最贴合根因的修复。
- 兜底（若 WHOLEARCHIVE 仍失败）：在 `ffi_shim` 内临时把 `registerProgram` 的 `ghidra->init(store)` 抛出的确切异常写到 stderr，定位到底缺哪张表，再决定是否补 `libdecomp.cc` 的完整 `startDecompilerLibrary()` 路径。
- 写入范围例外：因 s2-rust / s2-integration 均已结束、无并发冲突，本次修复临时授予 fix agent 同时写 `docs/stage1/impl/rust-decompile/**`（仅 build.rs 等链接脚本）与 `docs/stage1/impl/integration/**`（重测记录）；不得改生产 `Ghidra/**` 源码。
- 状态：已验证通过（2026-11-24）。s2-fix 将 Rust 链接改为 `/WHOLEARCHIVE:ghidra_decomp_ffi.lib` 后，x86(1795512564477)/ARM(1795513957939) 两会话字节一致，全量 31 PASS + 1 KNOWN-ND + 0 FAIL；兜底诊断未触发。D4 根因判定与修复方向均成立。
