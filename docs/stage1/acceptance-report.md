# 阶段 1 验收报告：Rust 协议壳 + 内嵌 C++ 引擎

> 日期：2026-11-24
> 范围（`docs/3.1-rust-decompiler-plan.md` §阶段1）：Rust 二进制替换 `decompile.exe`，Java 零改动，输出逐字节一致。
> 决策依据：`docs/stage1/decision-log.md`（D1=B 进程内 FFI、D4 WHOLEARCHIVE 根因与修复）。
> 验收底座：阶段 0 goldens（`docs/stage0/tools/validate-replay.ps1`、`docs/stage0/tools/golden-manifest.json`、`docs/stage0/crosscheck.md` §6）。

## 1. 交付物清单

| 组件 | 路径 | 状态 |
|---|---|---|
| C++ FFI 静态库 | `docs/stage1/impl/cpp-ffi/`（`ffi_shim.cc`、`build.bat`、`out/ghidra_decomp_ffi.lib`） | done；lib 590,293,016 B / 81 obj（80 引擎 + shim）/ 4 个裸 C 符号 |
| Rust 进程壳 | `docs/stage1/impl/rust-decompile/`（`Cargo.toml`、`build.rs`、`src/main.rs`、`stub/`自测） | done；stub 自测 exit 0 / stdout 空 |
| 集成 | `docs/stage1/impl/integration/`（`INTEGRATION.md`、`RETRY.md`） | done；WHOLEARCHIVE 修复后全绿 |
| Rust 可执行文件 | `docs/stage1/impl/rust-decompile/target/release/rust-decompile.exe` | 2,473,472 B，存在 |

**ABI（D1 冻结，未变更）**：`ghidra_decomp_init(int argc, char** argv, GhidraDecompSession** out)` / `ghidra_decomp_run(*)` / `ghidra_decomp_shutdown(*)` / `ghidra_decomp_last_error(*)`。

## 2. 关键修复记录（D4）

- W2-C 首轮：Rust exe 链接成功但回放输出 `No architecture registered with decompiler`（x86 577B / ARM 977B）；原 C++ exe 同脚本 PASS，排除金标准问题。
- 根因：`CapabilityPoint::CapabilityPoint()`（`capability.cc:33-37`）依赖全局静态初始化器注册 capability；原始 exe 直链全部 `.obj`，FFI 版打成 `.lib` 后 `link.exe` 按需抽对象，只贡献全局构造的对象被丢弃 → 注册表不全。
- 修复：`docs/stage1/impl/rust-decompile/build.rs` 以 `cargo:rustc-link-arg=/WHOLEARCHIVE:ghidra_decomp_ffi.lib` 取代 `-l static=ghidra_decomp_ffi`（保留 link-search + `/LTCG`），强制拉入整库。
- 兜底诊断（捕获 `ghidra->init(store)` 异常）未触发，无需改 `cpp-ffi`。

## 3. 验收项结果

| # | 验收项 | 方法 | 结果 |
|---|---|---|---|
| 1 | x86 确定性 golden 逐字节一致 | `validate-replay.ps1 -Backend <rust.exe> -CaptureDir cp-stage0-captures`（协调者独立复跑） | ✅ PASS=31 / KNOWN-ND=1（`1795512574121`，C++ 后端自身非确定性）/ FAIL=0 / TIMEOUT=0 / TOTAL=32 |
| 2 | 关键点名会话字节一致 | 同上，逐会话 | ✅ x86 `1795512564477` 54,916 B 一致（SHA256 `DFCEA14B…E31852`）；ARM `1795513957939` 12,604 B 一致 |
| 3 | ARM golden | `validate-replay.ps1 -Backend <rust.exe> -CaptureDir cp-stage0-captures-arm`（协调者独立复跑） | ✅ PASS=1 / TOTAL=1 |
| 4 | 差分测试（C 文本 / p-code XML） | 回放输出**逐字节**一致已覆盖：字节相同 ⟹ 解码出的 C 文本与 p-code/XML 必然相同 | ✅ 由 #1/#3 蕴含（比文本比对更强的字节级保证） |
| 5 | Java 侧 `git diff` 为空 | `git diff --stat -- 'Ghidra/Features/Decompiler/src/main/java/**'` | ✅ 空。全仓仅 2 个 M 文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`），系更早的常量分析插桩（+69 行），与 3.1 无关 |
| 6 | GUI F5 反编译正常 | 真机验证：把 Rust exe 同名替换到 `Ghidra/Features/Decompiler/build/os/win_x86_64/decompile.exe`，启动 GUI，导入 x86-64 程序、完成分析、对函数按 F5 | ✅ 用户实际操作确认正常（2026-11-24）；验证后原版 decompile.exe 已还原（2,624,512 B），备份已删除 |

## 4. 剩余事项与建议

- **真机 GUI F5 验证已完成**（2026-11-24 用户确认）：Rust exe 同名替换后 GUI 反编译正常，无错误帧；验证后 `decompile.exe` 已还原为原版 C++（2,624,512 B），临时备份 `decompile_gui_backup.exe` 已删除，现场无残留。下列为后续工程化建议（非验收阻塞）：
- **CI 固化**：建议把 `GHIDRA_FFI_LIB_DIR` 前置构建 + `/WHOLEARCHIVE` 链接固化为构建脚本（当前 doctest/stub 已过，但完整 lib 路径为手工验证）。
- **未决协议疑问**（非阻塞，来自 `rust-protocol-spec.md`）：#3 ElementId→Java 回调映射、#5 PackedFormat 负数编码；当前 byte-exact PASS 说明阶段 1 不依赖其解析即可工作，留待阶段 2/后续按需捕获。
- **临时授权回收**：s2-fix 曾被授权写 `rust-decompile/**` 构建脚本 + `integration/**`（因前序 agent 结束无并发），现已结束；后续写入范围恢复互斥约定。

## 5. 结论

阶段 1 的**协议保真目标已全部达成并通过验收**：Rust 进程壳 + 内嵌原 C++ 引擎（进程内 FFI）在 31 个确定性 x86 golden 与 1 个 ARM golden 上逐字节一致，Java 侧零改动，唯一 ND 会话按约定走语义比对且字节长度一致；GUI F5 真机验证由用户确认正常，验证后现场已还原。Wave 3 验收项全部完成。建议进入 3.1 的后续阶段评估（Java 兼容壳接口冻结），或按用户决定收尾。
