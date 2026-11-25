# W1 报告：统一 Rust 内核 cdylib 骨架（第 0 步 · S1 门禁）

日期：2026-11-25 ｜ Owner：s18-kernel-rust ｜ 设计依据：`docs/programdb/design/step0-unified-native-kernel.md` §3/§4
**结论：S1 PASS**（cargo build --release 干净通过；导出表恰含 v1 四函数；P/Invoke ping 实测通过）

## 1. 文件清单（本轮新建，共 4 个，无其他改动）

| 文件 | 内容 |
|---|---|
| `native/ghidra-native/Cargo.toml` | 单 crate，`name="ghidra_native"`、edition 2021、`[lib] crate-type=["cdylib"]`、`panic="unwind"`（catch_unwind 必需）、零第三方依赖 |
| `native/ghidra-native/src/lib.rs` | 4 个 `#[no_mangle] extern "C"` 导出，全体 `catch_unwind` 包裹；thread_local `LAST_ERR: RefCell<CString>`（初始空串，永不为 NULL）+ `LAST_KIND: RefCell<i32>`（初始 0）；panic→`set_err("panic",-101)` 返回 -101；含 `#[cfg(test)]` 3 个单测（未在本轮运行） |
| `native/ghidra-native/include/ghidra_native.h` | 手写 C 头：guard `GHIDRA_NATIVE_H`、`<stdint.h>`、`_WIN32` 下 `GN_EXPORTS`→dllexport/dllimport（非 Win 用 visibility default）、`enum GnativeError`（GN_OK=0/-1/-4/-100/-101/-102）、4 原型 + extern "C" 包裹，风格对齐 `ghidra_disasm.h` |
| `docs/programdb/impl/w1-kernel-rust-report.md` | 本报告 |

ABI 语义与 §4 一致：`gn_abi_version()=0x00010000`；`gn_native_ping(seed,out)`: `*out=seed^0x5A5A` 返回 0，NULL→`GN_E_ILLEGAL_ARG(-4)` + last_error("null out pointer")。

## 2. 构建（S1 证据，全部为真实命令输出）

`cargo build --release`（`native\ghidra-native`，cargo/rustc 1.100 msvc）：

```text
cargo :    Compiling ghidra_native v0.1.0 (D:\prog\github\ghidra\native\ghidra-native)
    Finished `release` profile [optimized] target(s) in 2.40s
```

（中间 PowerShell 报 `NativeCommandError` 仅是 cargo 进度写 stderr 的包装，非构建错误。）

产物 `target\release\ghidra_native.dll`：

```text
Name          : ghidra_native.dll
Length        : 124416
LastWriteTime : 11/25/2026 11:41:21 PM
SHA256=79AD2D9A34CEBAF73CE045EDF4D3F21E63C3646577A835E04AD63CA2E141B760
```

## 3. 导出表（dumpbin，断言恰 4 个 gn_*：通过）

```text
dumpbin: C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe
           4 number of functions
           4 number of names
          1    0 00001680 gn_abi_version = gn_abi_version
          2    1 00001690 gn_last_error = gn_last_error
          3    2 00001840 gn_last_error_kind = gn_last_error_kind
          4    3 000019C0 gn_native_ping = gn_native_ping
```

## 4. ping 冒烟（PowerShell P/Invoke，Cdecl）

```text
ret=0 echo=0x486E abi=0x00010000
```

`gn_native_ping(0x1234)` → 0x1234^0x5A5A = **0x486E** ✅（与设计 §5 Java 侧冒烟断言同值）。

## 5. 遗留问题 / 注意事项

- **dumpbin 无需 vcvars**：`cmd /c '"...vcvars64.bat" && dumpbin ...'` 经 pwsh→cmd 引号嵌套会把命令行搅碎（实测报 `LNK1181: 无法打开输入文件""`，与编译无关）；直接用 `...\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe /exports <dll>` 绝对路径即可，后续波次/`verify-native.ps1` 建议照此写。
- `#[cfg(test)]` 单测本轮未跑（S1 不含），W2 前可 `cargo test` 补验（注意：tests 以 cdylib-only 运行需 cargo 生成 test harness，若报错可在 [lib] 加 `"rlib"` 或另置 tests/）。
- `gn_abi_version` panic 分支返回 `-101 as u32`（0xFFFFFF9B）→ major 校验失败 → Java 侧按 §2 契约静默回退，语义安全。
- DLL 尚未部署到 `Ghidra/Framework/DB/os|build/os/win_x86_64/`（W2/W3 范围）；`gn_last_error` 指针生命周期为"同线程下次设错前有效"，头文件已注明。
- S2–S5（NativeKernelLoader/gradle/回归）按 §9 分波属 W2–W4。
