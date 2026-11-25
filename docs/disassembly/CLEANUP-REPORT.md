# G7 临时探针清理报告

日期：2026-11-25

## 清理项清单（已从 worktree 源码全部删除）

worktree 路径：`D:\prog\github\ghidra-e2e-b1\Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\app\plugin\processors\sleigh\`

### SleighLanguage.java
- 删除 `g7.forceFallback` 检查：FFI 分支入口恢复为 `if (ffiEnabled && ffiBackend != null)`。
- 删除 `G7_PARSE_ENTERED` / `G7_R_NULL` / `G7_R_NOT_OK` / `G7_R_OK` 原子计数器声明。
- 删除构造器末尾 `g7.ctor.ffiEnabled` / `g7.ctor.backendLoaded` property 写入。
- 删除 parse FFI 分支内 `g7.parse.branchEntered` / `g7.parse.rNull` / `g7.parse.rNotOk` / `g7.parse.rOk` / `g7.parse.exception` property 写入及对应计数递增。
- 全文搜索 `g7.` / `forceFallback` / `G7_OK` / `G7_R_` / `G7_PARSE` → 0 命中。

### FfiDisassemblerBackend.java
- 删除 `G7_OK_CALLS` 计数器及其 shutdown hook（`G7-Probe-Counter`，原输出 `[G7] native_ok_calls=...`）。
- 删除 `load()` 中 `g7.load.result` property 写入。
- 删除 `isEnabled()` 中 `g7.load.isEnabled` property 写入。
- 删除 `matchesArch()` 中 `g7.load.archMatch` 成功/失败 property 写入。
- 删除 `decodeMany()` 中 `G7_OK_CALLS.incrementAndGet()` 与 `g7.native_ok_calls` property 写入。
- 全文搜索 `g7.` / `forceFallback` / `G7_OK` → 0 命中。

## 保留项（未回退）

- `matchesArch` 真修复保留：`if (archId.equalsIgnoreCase(trimmed) || archId.toLowerCase().startsWith(lang.toLowerCase() + ":"))`（FfiDisassemblerBackend.java 第 341 行）——完整 id 匹配 + 语言前缀兼容。
- s13/s14 集成逻辑全部原样保留：FFI 字段、`slaPath` 捕获、`exportContextWords`、`decodeOneWithContext`、`applyFfiFields` 校验。
- 未使用 `.g7bak` 恢复（那会丢掉 s13/s14 集成）。

## 编译与部署证据

- 编译配方：`E2E-BUILD.md` 中 javac recipe 的 classpath 规则（递归收集主仓库 `build/classes/java/main` 目录 + `lib/flatRepo` 下 jar）；实际枚举 91 个 main 目录 + 170 个 jar = 261 项。
- JDK：`C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot\bin\javac.exe`，参数 `-proc:none`。
- 命令对两个 worktree 源文件同时编译，`javac-exit=0`，无错误。
- 产出 8 个 class（输出目录 `D:\prog\github\ghidra-e2e-b1\Ghidra\Framework\SoftwareModeling\build\classes\java\main\ghidra\app\plugin\processors\sleigh\`）：
  - `SleighLanguage$1.class` 1941
  - `SleighLanguage$FfiDecodeException.class` 481
  - `SleighLanguage.class` 50287
  - `FfiDisassemblerBackend$FfiContextDelta.class` 609
  - `FfiDisassemblerBackend$FfiDecodedResult.class` 2084
  - `FfiDisassemblerBackend$FfiPcodeOp.class` 1166
  - `FfiDisassemblerBackend$FfiVarnode.class` 521
  - `FfiDisassemblerBackend.class` 19471
- 已部署 8 个 class 到主仓库 `D:\prog\github\ghidra\Ghidra\Framework\SoftwareModeling\build\classes\java\main\ghidra\app\plugin\processors\sleigh\`，逐文件字节数一致。
- 已重新注入两个运行时 jar（先删同名旧 entry，再用 `zip.CreateEntry` + `entry.Open()` + `File.OpenRead().CopyTo()`，Add-Type `System.IO.Compression` 与 `System.IO.Compression.FileSystem`；未使用 `CreateEntryFromFile`）：
  - `D:\prog\github\ghidra\Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar`
  - `D:\prog\github\ghidra\build\dist\ghidra_12.3_DEV\Ghidra\Framework\SoftwareModeling\lib\SoftwareModeling.jar`
- jar 内路径：`ghidra/app/plugin/processors/sleigh/<class名>`。回读验证：两个 jar 共 16 个 entry，字节数与 SHA256 均与编译产物一致（16/16 hashMatch=True）。

## 验收自查

| 检查项 | 结果 |
|---|---|
| worktree 两个文件全文 `g7.` / `forceFallback` / `G7_OK` | 0 命中 |
| `matchesArch` 完整 id + 语言前缀修复仍在 | 是（第 341 行） |
| 两个 jar 内 8 个 entry 与编译产物一致 | 是（字节数 + SHA256 全匹配） |
| 主仓库 `git diff --name-only -- 'Ghidra/**'` | 仅 2 个既有 CP 插桩文件：`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`；无 `SleighLanguage.java`、无 `FfiDisassemblerBackend.java` |
| headless 运行 | 未执行 |
| 主仓库 `Ghidra/**` 产品源码改动 | 无（仅 2 个既有 CP 插桩文件） |
