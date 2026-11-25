# W2-C Retry 报告（Rust 回放 No architecture registered 修复）

## 背景
- 故障：Rust exe 回放阶段 0 golden 输出 `No architecture registered with decompiler` 错误帧
- 需字节一致会话：x86 `1795512564477` / ARM `1795513957939`

## 根因（已确证）
- `capability.cc:33-37` `CapabilityPoint::CapabilityPoint()` 靠全局静态初始化器把各 capability 注册进链表
- 原始 exe 直接链 80 个 `.obj`，所有全局构造执行；FFI 版打成 `.lib` 后，`link.exe` 按需抽取对象 → 只贡献全局构造而无被引用符号的对象被丢弃 → 注册表不完整 → `ghidra->init(store)` 失败 → `No architecture registered with decompiler`（字面量在 `ghidra_process.cc:100-101`）

## 修复方案
- Rust 链接阶段注入 MSVC `/WHOLEARCHIVE:ghidra_decomp_ffi.lib`，强制把 `.lib` 全部对象拉入，复现原始 exe 行为

## 改动（仅 1 个文件）
`docs/stage1/impl/rust-decompile/build.rs`
- 删除 `println!("cargo:rustc-link-lib=static=ghidra_decomp_ffi");`
- 新增 `println!("cargo:rustc-link-arg=/WHOLEARCHIVE:ghidra_decomp_ffi.lib");`
- 保留 `cargo:rustc-link-search=native=...` 与 `/LTCG`
- 理由：单用 WHOLEARCHIVE 拉入整库所有 obj，避免与 `-l static=` 并存产生重复符号

## 构建结果
- `cargo build --release` exit code = 0
- 无 duplicate symbol / LNK 错误，无 warning
- exe 大小：2,473,472 bytes
- 路径：`docs/stage1/impl/rust-decompile/target/release/rust-decompile.exe`

## 回放验证（逐会话）
| 会话 | gold bytes | got bytes | 结果 |
|------|-----------|-----------|------|
| x86 `1795512564477` | 54,916 | 54,916 | PASS |
| ARM `1795513957939` | 12,604 | 12,604 | PASS |

x86 SHA256 = DFCEA14B2FFC5734D0B586DE1DA1E180E5F7A7FA4FCB30D91363AF7379E31852（脚本校验 SHA256 一致）

## 全量回放结果
- CaptureDir `cp-stage0-captures`（x86 32 会话）：
  - PASS=31, KNOWN-ND=1（`1795512574121`，gold=113288B got=113288B，C++ 后端本身非确定性，脚本已识别）, FAIL=0, TIMEOUT=0, TOTAL=32
- CaptureDir `cp-stage0-captures-arm`（ARM 1 会话）：
  - 1795513957939 PASS

## 验收判定
- ✅ x86 `1795512564477` 字节一致
- ✅ ARM `1795513957939` 字节一致
- ✅ 全量 31 PASS + 1 KNOWN-ND，符合 W2-C 验收标准
- ✅ 诚实记录：无失败、无超时、无 build 错误

## 兜底诊断
- 未触发：WHOLEARCHIVE 直接成功，无需修改 cpp-ffi 或加 try/catch

## 下一步建议
- 本修复已满足 W2-C，无需 cpp-ffi owner 介入
- 建议在 `build.rs` 顶部保留 WHOLEARCHIVE 必要性注释（已加），并在 CI 中固化 `GHIDRA_FFI_LIB_DIR` 构建前置步骤
- 如未来链接方式变更（如改为 DLL），需重新评估全局构造初始化策略