# 前两切片固化报告（goal-9fb6ee53 前置阶段）

日期：2026-11-25 ｜ 执行：协调者（VCS/部署/核验）｜ 约束：产品代码内容零修改，仅合并与部署

## 1. 反汇编切片（N1 混合，C++ Sleigh FFI 已改为默认关闭）

| 项 | 状态 | 证据 |
|---|---|---|
| b1/multi-arch 并入 master | ✅ | merge `64fa393eb3`（ort）；产品 3 文件：`SleighLanguage.java` +216、新 `FfiBackedInstructionPrototype.java`(200)、`FfiDisassemblerBackend.java`(782)；提交 `a5578675f7`/`55a73c6c72` |
| DLL 纳入构建产物 | ✅ | `Ghidra/Framework/SoftwareModeling/os/win_x86_64/ghidra_disasm.dll` 2,559,488B，提交 `28173365bf`；未被 gitignore（check-ignore exit 1） |
| **自动加载（去手动 env）** | ✅ | 无 `ffiBackend.dll` 属性跑 headless candidate：EXIT=0、8 JSON、**fallbackCount 全 0**、无 "backend unavailable"；对 `constsize-x86-revert` 现成 golden **8/8 PASS**（`$env:TEMP\autoload-check\`） |
| 加载顺序依据 | — | `FfiDisassemblerBackend.initialize():203-243` ①`Application.getOSFile("ghidra_disasm.dll")`（`Application.java:461-502`：先 build/os 后 os）②DLL_PATH_PROP ③loaderLookup |
| **当前状态更新（2026-12-11）** | ✅ | 因 master 上 56 个失败与 T1 过渡定位，`FfiDisassemblerBackend.ENABLE_PROP` 默认值已由 `true` 改回 `false`；不设属性时 `available=false` 并回退纯 Java Sleigh，显式 `-Dghidra.disassembly.ffiBackend.enabled=true` 才进入 C++ FFI 路径。上表“默认开启”记录保留作历史验收证据。 |

## 2. 反编译器切片（stage1 Rust shell + 内嵌 C++ 引擎）

| 项 | 状态 | 证据 |
|---|---|---|
| 部署前终验回放 | ✅ | release exe `2,473,472B`（11/24 19:31）对 32+1 会话：**PASS=31 KNOWN-ND=1 FAIL=0**（x86）+ ARM 1/1（`$env:TEMP\deploy-replay-{x86,arm}.log`）|
| 部署 | ✅ | `Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe`（tracked，入库）+ 覆盖运行时 `build/os/win_x86_64/decompile.exe`（hash 一致）；原版备份 `build/os/win_x86_64/decompile.exe.orig-cpp`（2,624,512B） |
| 生产路径 A/B 冒烟 | ✅ | 真实 `DecompInterface`→子进程管道，WinHelloCPP 5 函数：Rust 与原版 C++ **逐行一致**（len 507/1345/1194/916/226），双 EXIT=0（`$env:TEMP\decmpsmoke-{A,B}.log`） |
| 注意 | ⚠ | 运行时 `build/os` 优先于源树 `os/`；重新执行 C++ 构建任务会覆盖 `build/os`——构建链正名属"统一 Rust cdylib + Gradle"步骤 |

## 3. 回退路径

- 反汇编：默认走 Java 全路径；`-Dghidra.disassembly.ffiBackend.enabled=true -Dghidra.disassembly.ffiBackend.archList=x86:LE:32:default` 才启用 C++ Sleigh FFI（archList 可按架构回滚）。
- 反编译：`Copy-Item decompile.exe.orig-cpp decompile.exe -Force` 即回原 C++。

## 4. 边界核验

主仓库 `git diff -- 'Ghidra/**'` 仅 2 个既有 CP 插桩文件；本次新增均为**提交/部署**，无代码内容改动。

## 5. 结论

两切片从"旁路验证/未部署"升级为**主分支默认生效的生产工件**，各有自动加载或 A/B 冒烟证据；固化完成，可进入 ProgramDB 第 0 步（A 模式详细设计）。
