# L0 步骤1 验收记录：构建加固 + build-id 守卫 + 删除 tracked DLL

日期：2026-11-26（Asia/Tokyo）

上游：`docs/programdb/mvp-plan.md` §6 步骤1、`docs/programdb/MVP-REVIEW.md` Q5
产物提交：`ae3b907c3c`（3 files, +129/−11，其中删除 `Ghidra/Framework/DB/os/win_x86_64/ghidra_native.dll` 124416 B）

---

## 1. 验收项与证据

| # | 要求 | 证据 | 结论 |
|---|---|---|---|
| S1-a | `cargo` 编译失败必须让 Gradle 失败 | `:ghidra-native:cargoBuild` 在 `gbf.rs` 缺失时 `cargo` exit=101 → `:DB:jar` **BUILD FAILED**（原文 `Process 'command 'cargo'' finished with non-zero exit value 101`） | PASS |
| S1-b | 只有「根本没装 cargo」才 skip+warn | 用 `CARGO=cargo-definitely-not-on-path-9f4a` 且移走 DLL 跑 `:ghidra-native:generateNativeBuildIdResource --rerun-tasks` → `cargo executable not found …; skipping native build` + `no native dll; skipping build-id resource (native will be disabled at runtime)`，`BUILD SUCCESSFUL` | PASS |
| S1-c | 无 DLL 时必须清掉 stale 哈希 | 预置 `deadbeef` 哈希 + 移走 DLL → 资源文件被删除，`BUILD SUCCESSFUL` | PASS |
| S1-d | build-id 资源由构建生成且与 DLL 一致 | `native/ghidra-native/build/generated-resources/ghidra_native_build.properties` 与 `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties` 均为 `ghidra.native.kernel.sha256=35af9eef967fb2f02b8896b4b066cfcbf297140436ff3431ea5dc9fa3cf1b26d`，等于 `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` 的 SHA-256 | PASS |
| S1-e | 哈希失配 / 资源缺失 → WARN + 禁用，不抛异常 | 三个 case 已由 s-step1-build 实证：匹配→`available=true abi=0x10000`；DLL 篡改全零→`WARN … mismatch … disabled`；资源缺失→`WARN … missing … disabled` | PASS |
| S1-f | tracked DLL 必须删除 | `ae3b907c3c` 中 `D Ghidra/Framework/DB/os/win_x86_64/ghidra_native.dll`；`Application.getModuleOSFile` 先查 `build/os/<plat>`（`Ghidra/Framework/Generic/src/main/java/ghidra/framework/Application.java:469-470`），删 tracked 副本不影响加载 | PASS |
| S1-g | **无手工 env 的真实 headless 自动加载** | 见 §2 | PASS |

## 2. 运行时自动加载终验（协调者独立执行）

命令（仓库根 `D:\prog\github\ghidra`，`JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot`）：

```
analyzeHeadless.bat <临时项目目录> smoke1 -import docs\disassembly\impl\samples\x86-64.bin \
  -processor x86:LE:64:default -noanalysis \
  -scriptPath docs\programdb\tools -postScript KernelSmoke.java
```

日志原文（`$env:TEMP\step1_smoke.log`，`HL_EXIT=0`）：

```
INFO  KernelSmoke.java> KERNEL_AVAILABLE=true
INFO  KernelSmoke.java> KERNEL_ABI=0x10000
INFO  KernelSmoke.java> KERNEL_PING=0/0x486E
```

不含任何 `WARN kernel:`（失配/缺失）行。

关键点：本次没有设置 `ghidra.native.kernel.dll` 属性，DLL 由 `Application.getOSFile("ghidra_native.dll")` 在模块 `build/os/win_x86_64/` 自动解析；`KERNEL_AVAILABLE=true` 同时证明 build-id 资源与 DLL 哈希**匹配成功**（失配会 WARN 并禁用）。脚本内部只设置了 `ghidra.native.kernel.enabled=true`，这是功能开关，不是路径依赖。

## 3. 遗留（不阻塞步骤2/3）

1. `ghidra_disasm.dll`（反汇编切片）仍以 tracked 文件形式存在于 `Ghidra/Framework/SoftwareModeling/os/win_x86_64/`，尚未纳入 build-id 守卫；本步只治理 `ghidra_native.dll`。
2. `build.gradle` 中 `generateNativeBuildIdResource` 的 `inputs.files({ dllFile.isFile() ? [dllFile] : [] })` 是条件式输入：Gradle 用 `.optional()` 仍会校验缺失文件，故采用该写法。若将来 Gradle 行为变化需重新验证 S1-b。
3. PDB / ATL 缺失仍靠 `-x :PDB:win_x86_64PDBMake` 绕过（与 L0 无关）。