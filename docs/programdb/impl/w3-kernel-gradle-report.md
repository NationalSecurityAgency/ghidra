# ProgramDB 第0步 W3 报告：ghidra-native 接入 Gradle + 一键发布

日期：2026-11-26 (UTC+8)｜环境：Windows pwsh / JDK Temurin 25.0.5.8 / Gradle 9.9.1 (wrapper dists 缓存) / cargo 1.100

## 1. 交付文件清单

新建/修改（本波唯一仓库改动面）：
- `native/ghidra-native/build.gradle`（新建，~90 行，独立精简风格）
- `settings.gradle:46`（新增一行 `includeProject('ghidra-native', 'native', true)`，miscellaneous 段）
- `docs/programdb/impl/w3-kernel-gradle-report.md`（本文件）
- `native/ghidra-native/tools/verify-native.ps1`（前序 agent 建，本波接入发布链）

发布产物（`build/native-release/`，packageNativeRelease 生成）：
ghidra_native.dll 124,416B｜ghidra_disasm.dll 2,559,488B｜rust-decompile.exe 2,473,472B｜ghidra_native.h 2,103B｜verify-native.ps1 2,753B｜SHA256SUMS.txt（5 条）｜ABI-MANIFEST.txt（849B）。

部署位：`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`（copyNativeToModule 写入，sha256=35af9eef…cf1b26d）。基线手工位 sha256=FF226B1A…412A29 同尺寸重建位，字节差为 rebuild 预期（任务书已声明非问题），ABI 断言不受影响。

## 2. build.gradle 三任务设计

- `cargoBuild`：providers.exec `cargo build --release`（cwd=projectDir，CARGO_TARGET_DIR=build/rust-target），捕获 stdout；cargo 不在 PATH 时 WARN 容错不 fail（本机正常路径真跑）。输入 src/Cargo.toml/include，输出 target/release/ghidra_native.dll。
- `copyNativeToModule`：dependsOn cargoBuild；拷 DLL→DB build/os/win_x86_64 并打印 SHA256。
- `packageNativeRelease`：dependsOn copyNativeToModule；聚合五件套到 rootProject `build/native-release/`，**最后**统一计算 SHA256SUMS.txt（排除自身与 ABI-MANIFEST）+ ABI-MANIFEST.txt（abi_version=0x00010000、generated_utc、A 模式说明、files: 各文件 sha256）。
- 挂链：evaluationDependsOn(':DB') + `dbProj.tasks.matching{jar|assembleGhidraModule}.all{dependsOn copyNativeToModule}`。

关键顺序修正（本波）：并发版本先算 SHA256SUMS 后拷 verify-native.ps1，且 ABI-MANIFEST 自含 hash 永失配 → 重排为 copy 在前、校验文件计算在最后。修正后重跑全链验证通过。

## 3. Gradle 验证记录（关键输出行）

V1 `gradlew -q projects`：`+--- Project ':ghidra-native'`（路径 `\native\ghidra-native`）。
V2 `gradlew -q :ghidra-native:tasks --all`：cargoBuild / copyNativeToModule / packageNativeRelease 三任务注册。
V3 `gradlew :ghidra-native:cargoBuild :ghidra-native:copyNativeToModule --rerun-tasks` exit=0：
```
> Task :ghidra-native:cargoBuild        cargo exit={exitValue=0}
copied ghidra_native.dll sha256=35af9eef967fb2f02b8896b4b066cfcbf297140436ff3431ea5dc9fa3cf1b26d
  -> D:\prog\github\ghidra\Ghidra\Framework\DB\build\os\win_x86_64
BUILD SUCCESSFUL in 13s
```
V4 `gradlew :ghidra-native:packageNativeRelease` exit=0：`ABI-MANIFEST entries: 5`、`native-release at ...\build\native-release`，七文件齐（见 §1）。
V5 `powershell -File build\native-release\verify-native.ps1` exit=0：**11 项全 PASS，SUMMARY fail=0**（存在 3 + sha256 5（含 verify-native.ps1 自身新鲜 sha=d974f7b4…）+ P/Invoke `abi 0x00010000` + `ping rc=0 echo=0x486E`）。

## 4. S5-lite（构建链证据，未跑完整构建）

- `gradlew -q :DB:tasks --all | Select-String assembleDistribution` → 无输出：assembleDistribution 只存在于 rootProject 级（`gradle/distributableGhidraModule.gradle:187-188 rootProject.assembleDistribution { dependsOn assemble }`）。
- `gradlew :DB:jar --dry-run` exit=0，任务图：
```
:ghidra-native:cargoBuild SKIPPED
:ghidra-native:copyNativeToModule SKIPPED
:DB:jar SKIPPED
```
即链路 root assembleDistribution → :DB assemble → :DB jar → copyNativeToModule → cargoBuild 已串入；配置期日志 `ghidra-native: hooked copyNativeToModule into :DB (jar/assembleGhidraModule)`。tracked `Ghidra/Framework/DB/os/win_x86_64` 已满足分发（nativeProject.gradle:42-44 只拷 build/os/**，distributableGhidraModule assembleDistribution_${platform} 打包 build/os 与 os）。

## 5. S4-lite（headless kernel 冒烟，1 次）

JAVA_HOME=`C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot`；
`Ghidra\RuntimeScripts\support\analyzeHeadless.bat D:\prog\github\ghidra\build\tmp-smoke-b7cd67a9 w3smoke -import GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe -processor x86:LE:32:default -scriptPath docs\programdb\tools -postScript KernelSmoke.java -analysisTimeoutPerFile 180`（projRoot 新建 GUID 后缀；日志 tmp-smoke-b7cd67a9\smoke.log）。EXIT=0，断言三值全中：
```
KERNEL_AVAILABLE=true
KERNEL_ABI=0x10000
KERNEL_PING=0/0x486E
```
（KernelSmoke.java 自 setProperty ghidra.native.kernel.enabled=true，反射 db.buffers.NativeKernelLoader load/isAvailable/abi/ping(0x1234)。）无关 WARN：ExportDataDirectory 100e31dc、PEFunctionsThatDoNotReturn——既有分析噪音。

## 6. 环境修复（非仓库文件，重要遗留说明）

首次跑任意 :ghidra-native 任务被全局 hash gate 拦截：
`SHA-256 hash mismatch ... module Ghidra\Extensions\SymbolicSummaryZ3: lib/com.microsoft.z3.jar expected 4e74b7edb867c044dc3af70dd73cce4877bb5d94f009b712eabb3622046c099b actual 7c298473…d0dd`——本机 `dependencies/flatRepo/com.microsoft.z3.jar` 是 488B placeholder（dependencies/ 被 .gitignore:6 忽略，非 git 内容）。按 `gradle/support/fetchDependencies.gradle:180-188` 官方源下载 z3-4.13.0-x64-glibc-2.31.zip（直连两次截断，经镜像成功 sha=bc31ad12…全匹配期望）解压出 bin/com.microsoft.z3.jar（202,685B，sha256=4e74b7edb867… 与 Module.manifest 精确一致）覆盖 placeholder → 全构建恢复。**教训：placeholder 依赖会让所有 Gradle 任务在 hash 校验处失败，先查 flatRepo 再查自身脚本。**

## 7. 并发与分工说明

lead 指令（m00016）：build.gradle 由前序 agent 落盘、本波不重写。实际期间另有一路 agent 并行扩充同一文件（cargoBuild→providers.exec、追加 tools/verify-native.ps1 copy、SHA256SUMS 派生 manifest），与本波补的 SHA 打印/manifest 生成重叠；本波做了最小重排 edit 修掉顺序缺陷（§2），其余保留其实现。settings.gradle include 行唯一、未动其他既有文件、未动 Ghidra/** 源码（DB build/os 的 DLL 为任务书指定的部署产物）。

## 8. 遗留

1. `Ghidra/Framework/DB/os/win_x86_64/ghidra_native.dll`（tracked 位）与新构建位 FF226B1A… vs 35af9eef…：如需 tracked 位同步 rebuild 字节，由 lead 决定是否 `git add` 覆盖提交（本波按约束未动 tracked os/ 位，仅写 build/os/）。
2. cargoBuild 输出行 `cargo exit={exitValue=0, failure=null}` 打印 execResult 对象，可改为 `exitValue`；纯观感。
3. `tasks --all` 存在 "Task name must be unique" 提示（来自既有主构建同名任务聚合），不影响三任务寻址。
4. rust-decompile.exe / ghidra_disasm.dll 源目录若缺失仅 WARN 跳过聚合（本环境两者俱在）。
5. 未跑 root `assembleDistribution`/`binDistribution` 完整构建（任务书 S5-lite 明确不跑）；dry-run 已证链。
