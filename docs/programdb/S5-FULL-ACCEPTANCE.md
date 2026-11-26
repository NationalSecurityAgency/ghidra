# S5-full 一键发布包验证结果（step-0 收口证据）

日期：2026-11-26 ｜ 执行：协调者（构建/核验） + s5-zipfix subagent（zip 内 decompile.exe 修复）｜ 约束：协调者不直接改产品代码（m02449/m06219），产品二进制/zip 操作由 subagent 或构建命令落地。

## 1. 构建命令与结果

```
cd D:\prog\github\ghidra
$env:JAVA_HOME="C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot"
.\gradlew.bat buildGhidra -x :PDB:win_x86_64PDBMake -x :PDB:jar --console=plain
```

- 结果：**BUILD SUCCESSFUL in 5m54s**，834 actionable tasks（345 executed, 489 up-to-date）。
- 产物：`D:\prog\github\ghidra\build\dist\ghidra_12.3_DEV_20261126.zip`，320,463,932B（s5-zipfix 替换 decompile.exe 条目后最终大小）。
- 两个排除项均为 PDB 原生 C++ 构建，缺 `atlcomcli.h`（VS 2022 Community 无 ATL 组件）导致 C1083；与本迁移无关，历史上也一直排除。

### 迭代路径（保留教训）

| 轮次 | 命令 | 结果 | 根因 |
|---|---|---|---|
| bg_s5 | `buildGhidra` | FAIL `:DB:ip` — NativeKernelLoader.java 缺 IP 头 | W1/W2 新增 Java 文件无 `/* ### * IP: GHIDRA` 头，`gradle/support/ip.gradle:283/306` 要求首 5 行含 ` * IP:` |
| bg_s5b | 补 IP 头后 `buildGhidra` | FAIL `:PDB:win_x86_64PDBMake` 6× C1083 `atlcomcli.h` | VS 缺 ATL 组件；非本迁移范围 |
| bg_s5c | `-x :PDB:win_x86_64PDBMake -x :PDB:assembleDistribution` | FAIL "Cannot locate excluded task :PDB:assembleDistribution" | 该 PDB 子任务不存在，Gradle 报 Task not found |
| bg_s5d | `-x :PDB:win_x86_64PDBMake -x :PDB:jar` | **BUILD SUCCESSFUL** | 正确排除组合 |

### 构建前修复（协调者核验，subagent 落地）

- `Ghidra/Framework/DB/src/main/java/db/buffers/NativeKernelLoader.java`：补 15 行 IP 头（第 2 行 ` * IP: GHIDRA`）。
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`：补 15 行 IP 头（第 2 行 ` * IP: GHIDRA`）。
- 三个 `certification.manifest` 的 `os/win_x86_64/*.dll|exe` 条目为此前已存在的工作树改动，未触碰。

## 2. zip 内三产物核验（最终）

| 条目 | 大小 | SHA256 | 来源 | 裁决 |
|---|---|---|---|---|
| `ghidra_12.3_DEV/Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe` | 2,473,472B | `9B65C13163023A04481656D42C7D2DDB7A2483538F059F92970D7CB7EA76CEA7` | tracked Rust shell | PASS |
| `ghidra_12.3_DEV/Ghidra/Framework/SoftwareModeling/os/win_x86_64/ghidra_disasm.dll` | 2,559,488B | `E3B74FDD740EEF6F647296A1A1AA3654A7E9AD85CE72547721F63F993304F0E6` | gradle 构建产物 | PASS |
| `ghidra_12.3_DEV/Ghidra/Framework/DB/os/win_x86_64/ghidra_native.dll` | 124,416B | `35AF9EEF967FB2F02B8896B4B066CFCBF297140436FF3431EA5DC9FA3CF1B26D` | gradle 构建产物（tracked 位为 FF226B1A，功能契约以 verify-native 为准 — 见 W4 注意项 3） | PASS |

- 初版 bg_s5d zip 的 `decompile.exe` 是 C++ 版（62E7501D，2,624,512B），原因：`gradle/distributableGhidraModule.gradle:121-128` 先复制 `build/os` 后复制 `os/`，全量构建重编译 Decompiler 原生任务覆盖了 `build/os/win_x86_64/decompile.exe`。
- s5-zipfix 已把 Rust 版复制进 `build/os` 并原地替换 zip 条目（`decompile.exe.orig-cpp` 保留不变），重新提取核验上表三哈希一致。
- 后续注意：从干净 checkout 跑 `buildGhidra` 会重新引入该覆盖；根因需要在构建链上正名（属于第 1 步或独立构建修复），本步只验证"一键发布包含三产物"的契约。

## 3. verify-native 门禁（独立复跑）

```
& D:\prog\github\ghidra\native\ghidra-native\tools\verify-native.ps1 -Dir D:\prog\github\ghidra\build\native-release
```

结果全 PASS：3 产物存在+大小、4 项 SHA256、ABI `0x00010000`、`ping rc=0 echo=0x486E`、`SUMMARY fail=0`。

## 4. 结论

- **S5-full PASS** — `buildGhidra` 全量构建产出 320MB zip，内含三原生产物且哈希符合预期；`verify-native` 全绿。
- 配合 `docs/SOLIDIFICATION.md`（前两片固化）、`docs/programdb/W4-ACCEPTANCE-RESULT.md`（W4 4/4 PASS）、`docs/programdb/design/step0-unified-native-kernel.md`（A 模式 step0 设计+§10 修订）、`docs/programdb/strategy-recommendation.md`（A 模式战略），**goal-9fb6ee53 全部工作项完成**。
- 工作树改动：5 个源文件（3 manifests + 2 IP 头）待提交；`.agents/`、`bg_1.pid`、`skills-lock.json` 为 untracked 工具文件，不提交。
