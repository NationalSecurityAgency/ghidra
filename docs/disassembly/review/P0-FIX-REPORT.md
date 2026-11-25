# P0 高危缺陷修复报告

本报告记录独立代码评审 `docs/disassembly/review/code-review.md` 中三项 P0 高危缺陷（H-1、H-2、H-3）的修复过程与结果。

写入范围严格限定为任务授权的文件；未改动 `Ghidra/**`、`design/**`、`decision-log.md`、`E2E-VALIDATION.md`。

## H-1：Java flows 循环缺少 reinterpret + 静默吞异常

**状态：已修复。**

- 文件：`docs/disassembly/tools/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java:541-556`（原 :541-550）。
- 根因：`flowsPtr` 是零长度的 `ADDRESS` 视图，原代码直接 `flowsPtr.getAtIndex(JAVA_LONG, i)`；`i>=1` 时越界抛 `IndexOutOfBoundsException`，被 `catch (Throwable ignore)` 静默吞掉，导致 `flow_count>=2` 的指令 flows 被截断。
- 修法：
  1. 在读取前 `MemorySegment flowsArr = flowsPtr.reinterpret((long) flowCount * 8)`，之后用 `flowsArr.getAtIndex(JAVA_LONG, i)` 读取，与 pcode（:558）、inputs（:570）、deltas（:604）的既有做法一致。
  2. 新增 `catch (IndexOutOfBoundsException e)` 分支，写入 `lastError = "flows decode out of bounds: " + e`，不再静默吞掉；其余非预期 `Throwable` 仍保持 best-effort 语义。
- 验证方式：期望 coordinator 的 headless 测试中 `flow_count>=2` 的指令能读出全部 flows，不再被截断；`lastError` 不再因该越界被静默忽略。

## H-2：C++ session / SnapshotLoadImage 缺少并发保护

**状态：已修复（采用方案①：session 级 `std::mutex`，batch 全程持锁）。**

- 文件：`docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc:378-386`（结构体）、`:476-479`（init）、`:517-521`（batch_decode 持锁）、`:749-762`（shutdown 异常保护）。
- 根因：`GhidraDisasmSession::runtimes` map 无锁写入（`get_runtime` 的 `s->runtimes[key] = rt`）、`rt->loader->setSnapshot` 原地修改共享快照；并发 batch 会互相覆盖。
- 方案选择理由：stage-1 已确认 Java 侧串行调用 DLL，方案①（单个 session 级 mutex 覆盖整个 batch）最简单、与当前「单进程串行」运行模型一致，且不需要改造 `LanguageRuntime` 的所有权/生命周期（方案②需要局部快照副本 + `unique_ptr` 隔离，复杂度更高且会改变现有指针语义）。
- 修法：
  1. `GhidraDisasmSession` 增加 `std::mutex mutex` 成员。
  2. `ghidra_disasm_init` 初始化 `sla_search_paths` 时持有该锁。
  3. `ghidra_disasm_batch_decode` 在参数校验后、`get_runtime` 之前构造 `std::lock_guard<std::mutex> lock(session->mutex)`，锁的作用域覆盖整个 batch（直到函数返回，包含 `setSnapshot` 与所有解码/输出块构造）。
  4. `ghidra_disasm_shutdown` 不持锁（删除 session 时持有其自身 mutex 是未定义行为；stage-1 串行契约保证 shutdown 在 batch 完成之后调用），但加了异常保护（见 H-3）。
- 遗留风险：若未来 Java 侧改为并发调用，batch 会被串行化而失去并行度；届时可重新评估方案②。

## H-3：C++ 异常穿越 extern "C" 边界

**状态：已修复。**

- 文件：`docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`，五个 `extern "C"` 导出函数全部加了异常边界：
  - `ghidra_disasm_init`: :461-491
  - `ghidra_disasm_batch_decode`: :496-726（try 从函数体开头覆盖到 `return 0`，catch 在末尾）
  - `ghidra_disasm_batch_free`: :730-743（void 返回，catch 中只 `set_error`）
  - `ghidra_disasm_shutdown`: :748-763（void 返回，catch 中只 `set_error`）
  - `ghidra_disasm_last_error`: :768-780（返回 `const char*`，catch 中用 `static thread_local std::string fallback` 保证返回指针的生命周期）
- 根因：`decoded`、`push_back`、`vpool`/`ops` 等操作可能抛 `std::bad_alloc` 等异常，穿过 `extern "C"` 边界会触发 `std::terminate`。
- 修法：每个导出函数体用 `try { ... } catch (const std::exception &e) { set_error(...); return <错误码>; } catch (...) { set_error("...unknown exception"); return <错误码>; }` 包裹；返回 void 的函数在 catch 中只记录错误。`set_error` 使用 `thread_local` 存储，在 catch 中调用本身不会再抛（`std::string` 赋值理论上仍可抛 bad_alloc，但这是异常路径的最后防线，实践中可接受）。
- 未改 `.h` / `.bat`：新增的 try/catch 和 mutex 全是 `.cc` 内部实现细节，不改变 ABI 签名或构建脚本。

## 汇总

- **改动文件（3 个）**：
  1. `docs/disassembly/tools/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`（H-1）
  2. `docs/disassembly/impl/cpp-dll/ghidra_disasm_shim.cc`（H-2、H-3）
  3. `docs/disassembly/review/P0-FIX-REPORT.md`（本报告）
- **未改动**：`ghidra_disasm.h`、`build.bat`、`Ghidra/**`、`design/**`、`decision-log.md`、`E2E-VALIDATION.md`。
- **是否需重建 DLL**：`.h` / `.bat` 未改，ABI 与构建配置不变；但 `.cc` 源文件改动必须重新编译才能生效，coordinator 的 headless 测试流程需包含重建步骤（本次子任务按约定不重建）。
- **遗留风险**：
  1. Java 侧 `readDecodedInstruction` 中其余 `catch (Throwable ignore)`（mnemonic、pcode、deltas）仍保持 best-effort 静默语义，本次只修正 H-1 指定的 flows 部分。
  2. H-2 采用全局串行方案，未来若需要并行解码需重新设计快照隔离（方案②）。
  3. `set_error` 内部 `std::string` 赋值理论上可能抛 `bad_alloc`，构成异常边界的最后残余风险（极低概率）。
  4. 本次未跑 headless 测试、未重建 DLL，由 coordinator 统一验证。
