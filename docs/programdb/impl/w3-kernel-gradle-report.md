# W3 报告：Rust 内核 Gradle 接入（第 0 步）

日期：2026-11-26 ｜ 执行：s20-kernel-gradle（写）+ 协调者（核验/补跑）｜ 范围裁决：strategy-recommendation.md §5、step0-unified-native-kernel.md

## 新建/改动文件

| 文件 | 说明 |
|---|---|
| `native/ghidra-native/build.gradle` | 42+ 行：cargoBuild / copyNativeToModule / packageNativeRelease 三任务 + `:DB` 挂链 |
| `native/ghidra-native/tools/verify-native.ps1` | 发布包冒烟（存在+尺寸、SHA 重算、P/Invoke abi+ping），exit=失败数 |
| `settings.gradle` | +1 行 `includeProject('ghidra-native', 'native', true)` |
| `dependencies/flatRepo/com.microsoft.z3.jar` | **环境修复**（非 tracked）：488B 占位符→真 jar 202,685B，SHA=4E74B7ED…C099B 与 `Ghidra/Extensions/SymbolicSummaryZ3/Module.manifest` 期望一致；占位符备份 `com.microsoft.z3.jar.placeholder.bak` |

## 关键坑（全部实证后修复）

1. **Gradle 9 无 task 级 `exec()`**：DefaultTask.doLast 里 `exec {}` 抛 "Could not find method exec()"，被 try/catch 吞 → cargoBuild 静默空转（症状=UP-TO-DATE 但无产物）。修复=`providers.exec{}`，且**必须 `.result.get()` 才真正启动进程**（`h.exitValue` 属性访问在 Property 上再次 MissingProperty，第二版才修对）。
2. **Groovy 双引号插值 `$_`**：packageNativeRelease 的 powershell 命令串里 `$_` 被 GString 吞 → "Could not create provider for value source ProcessOutputValueSource"；转义 `\$_` 修复。
3. **z3 占位符 jar 阻断一切 gradle**：`hash.gradle` 在 taskGraph.whenReady 重抛 classpath 哈希校验失败（hash.gradle:60-64），任何模块的任何 gradle 调用都 BUILD FAILED。绕法 `--configure-on-demand` 可临时跑，根治=替换真 jar（本文档上表）。

## 门禁证据（真实命令输出）

- **cargoBuild/copyNativeToModule（无绕法完整构建）**：`BUILD SUCCESSFUL in 16s`，`cargo exit` 0（w3-gradle5.log：`Finished`+`copied ghidra_native.dll -> Ghidra\Framework\DB\build\os\win_x86_64`）；新产物 `build/rust-target/release/ghidra_native.dll` 124,416B SHA=**35AF9EEF…**（rebuild 字节与 W2 的 FF226B1A 不同=cargo 增量非确定性，已知；ABI 断言不变）。
- **packageNativeRelease**：`build/native-release/` 七件套（ABI-MANIFEST.txt 458B、ghidra_disasm.dll 2,559,488B、ghidra_native.dll 124,416B、ghidra_native.h 2,103B、rust-decompile.exe 2,473,472B、SHA256SUMS.txt、verify-native.ps1）；`ghidra_native.dll` 三处副本 SHA 全等 35AF9EEF。
- **verify-native.ps1**：**9×PASS + SUMMARY fail=0，VERIFY_EXIT=0**（3 存在含尺寸 / 4 SHA / abi 0x00010000 / ping rc=0 echo=0x486E）。
- **S5-lite**：`gradlew -m :DB:jar` 输出任务序 `:ghidra-native:cargoBuild → :ghidra-native:copyNativeToModule → :DB:jar` + hook 日志行——DB 构建链已串入 cargo。完整 `buildGhidra` 全量包不在本波（z3 修好后随时可跑，归 W4 之后决策）。
- **S4-lite（headless 冒烟，吃 gradle 新产物）**：`KERNEL_AVAILABLE=true / KERNEL_ABI=0x10000 / KERNEL_PING=0/0x486E`，EXIT=0，无新 hs_err（仅 11/24 旧档）；`build/os` 搜索优先序证明加载的就是 Gradle 构建的 35AF9EEF。

## 遗留

- cargo 重建字节非确定性（同源码不同 SHA）→ 发布包以 ABI-MANIFEST 记实际哈希；确定性构建（`--locked`+固定 toolchain）归第 1 步。
- 平台矩阵仅 win_x86_64（硬编码）；linux/mac 路径未接。
- cargo 缺失跳过路径（onlyIf）未实测（本机 cargo 恒在）。
- `:DB` 挂链只挂 jar/assembleGhidraModule 名匹配；assembleDistribution 全链验证留给下次完整 buildGhidra。
- flatRepo z3 的 os/*.so/.dll 原生件仍缺（hash.gradle 对找不到的非 jar 文件只 WARN 不 FAIL，已确认不阻断）。
