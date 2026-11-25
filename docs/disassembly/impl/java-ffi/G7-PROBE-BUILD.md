# G7 Probe Build Report

日期：2026-11-25
分支/工作目录：`D:\prog\github\ghidra-e2e-b1` (b1/multi-arch)
主仓库产品源码 `D:\prog\github\ghidra\Ghidra\**`：零改动（仅部署 ignored `build/classes` 产物）。

## 改动清单

### 1. `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.java`（仅 worktree）

- **:96** 新增字段：
  `private static final java.util.concurrent.atomic.AtomicLong G7_OK_CALLS = new java.util.concurrent.atomic.AtomicLong();`
- **:97-100** 新增 static initializer，注册 JVM shutdown hook（线程名 `G7-Probe-Counter`），退出时 `System.err.println("[G7] native_ok_calls=" + G7_OK_CALLS.get())`。
- **:531** 计数插入点：在 `decodeManyImpl` 的 `for (int i = 0; i < count; i++)` 循环里，`readDecodedInstruction(...)` 返回非 null、`all.add(r)` 之后，判断 `if (r.status == 0) { G7_OK_CALLS.incrementAndGet(); }`。
  - 这是 native 成功结果的唯一构造路径：`readDecodedInstruction` 在 :655 构造 `new FfiDecodedResult(..., status, inDelaySlot)`；此处按每条 status==0 的指令计一次，覆盖 `decodeOneWithContext` 与所有 `decodeManyWithContext`/`decodeOne` 调用（它们都委托给 `decodeManyImpl`），因此每批每条成功指令都会计数。
  - 没有在 `decodeOneWithContext` 里单独计数，避免重复计数；该入口的结果同样来自这里的循环。

### 2. `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`（仅 worktree）

- **:426** FFI 分支入口改为：
  `if (ffiEnabled && ffiBackend != null && !Boolean.getBoolean("g7.forceFallback")) {`
  只加这一个条件，其余逻辑未变。

### 3. `D:\prog\github\ghidra\docs\disassembly\tools\G7ProbeScript.java`（新建，主仓库 docs，untracked）

- GhidraScript，`run()` 遍历 `currentProgram.getListing().getInstructions(true)`，每行格式：
  `地址|mnemonic|length|toString()`（地址用 `insn.getAddress().toString()`；`Instruction` 没有 `getAddressAsString()`，javac 首次编译报「找不到符号」后已修正）。
- 路径解析：`getScriptArgs()` 中若有 `-g7out`，取其后一个参数作为路径；否则取最后一个非空参数；都没有则默认 `System.getProperty("java.io.tmpdir") + "/g7-dump.txt"`。
- 写出：`Files.write(Path.of(path), lines, StandardCharsets.UTF_8)`。
- 未 import `FfiDisassemblerBackend`，无 sourcepath 依赖。

## 编译

使用 E2E-BUILD.md 的 javac 配方（JDK `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot\bin\javac.exe`，`-proc:none`）：
- classpath = 主仓库 91 个 `build/classes/java/main` 目录 + 170 个 `lib/*.jar` 与 `dependencies/flatRepo/*.jar`
- 输出目录 = `D:\prog\github\ghidra-e2e-b1\Ghidra\Framework\SoftwareModeling\build\classes\java\main`
- 三个源文件一起编译：`FfiDisassemblerBackend.java`、`SleighLanguage.java`、`G7ProbeScript.java`
- **javac exit code = 0**（首次 exit 1 是脚本用了不存在的 `getAddressAsString()`，修正后 exit 0）。

## 部署（ignored 构建产物，非产品源码）

复制到 `D:\prog\github\ghidra\Ghidra\Framework\SoftwareModeling\build\classes\java\main\ghidra\app\plugin\processors\sleigh\`：

- `FfiDisassemblerBackend.class` (19909 bytes)
- `FfiDisassemblerBackend$FfiContextDelta.class` (609)
- `FfiDisassemblerBackend$FfiDecodedResult.class` (2084)
- `FfiDisassemblerBackend$FfiPcodeOp.class` (1166)
- `FfiDisassemblerBackend$FfiVarnode.class` (521)
- `SleighLanguage.class` (50353)
- `SleighLanguage$1.class` (1941)
- `SleighLanguage$FfiDecodeException.class` (481)

复制到 `D:\prog\github\ghidra\docs\disassembly\tools\`：

- `G7ProbeScript.class` (2696 bytes)

复制方式：`Get-ChildItem -LiteralPath <srcDir> -File 'FfiDisassemblerBackend*.class' | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination <dst> -Force }`（同样复制 `SleighLanguage*.class`），未用 LiteralPath 加通配符。

## G7ProbeScript 输出参数用法

`-postScript G7ProbeScript.java -g7out <绝对路径>`：脚本从 `getScriptArgs()` 中识别 `-g7out` 并取其后一项作为 dump 路径（headless 会把 `-g7out`/`<path>` 原样传入 args）。若不带 `-g7out`，则取最后一个非空参数；都没有则写到 `%TEMP%/g7-dump.txt`（即 `java.io.tmpdir`）。

示例：
```
... -postScript D:\prog\github\ghidra\docs\disassembly\tools\G7ProbeScript.java -g7out D:\prog\github\ghidra\docs\disassembly\dump_A.txt
```

未执行 headless 采集。

## 补丁 P1（shutdown hook 日志未被 headless Tee 捕获 → 改用 System property）

lead 完成双次采集后确认 P2（dump A/B 完全一致、0 diff → no-op）。因 `[G7] native_ok_calls` shutdown-hook 日志未进入 headless 日志，补一处 property 观测点：

- worktree `FfiDisassemblerBackend.java:531-533` 的 `if (r.status == 0)` 块内，在 `G7_OK_CALLS.incrementAndGet();` 之后新增：
  `System.setProperty("g7.native_ok_calls", Long.toString(G7_OK_CALLS.get()));`
  System property 为 JVM 全局，脚本侧通过 `System.getProperty("g7.native_ok_calls")` 可靠读取（lead 已在 `docs/disassembly/tools/G7ProbeScript.java` 的 `println` 诊断中加入读取）。shutdown hook 与字段保留不变。

重新编译（同配方，这次三个源文件一起：`FfiDisassemblerBackend.java`、`SleighLanguage.java`、lead 更新后的 `G7ProbeScript.java`）：**javac-exit=0**。

重新部署（同配方）：
- 主仓库 `Ghidra/Framework/SoftwareModeling/build/classes/java/main/ghidra/app/plugin/processors/sleigh/`：8 个 `FfiDisassemblerBackend*.class` / `SleighLanguage*.class` 全部刷新（`FfiDisassemblerBackend.class` 现 19998 bytes，时间戳 11/25/2026 1:51:30 PM）。
- `docs/disassembly/tools/G7ProbeScript.class` 重新编译部署（3218 bytes，时间戳 11/25/2026 1:51:49 PM），含 `native_ok_calls`/`forceFallback`/`ffiEnabledProp`/指令数/dump 路径诊断输出。

本次未执行 headless 采集。

## 诊断探针第二轮（定位 P1 `<unset>`：构造期未启用 vs parse 全 fallback）

P1 property 从未 set，新增以下 JVM 全局属性发布点（仍仅 worktree 产品代码）：

### SleighLanguage.java（诊断计数器 :112-120）
- `:112-120` 新增 4 个 `private static final AtomicLong`：`G7_PARSE_ENTERED`、`G7_R_NULL`、`G7_R_NOT_OK`、`G7_R_OK`。
- `:154` `g7.ctor.ffiEnabled` = `String.valueOf(this.ffiEnabled)`；`:155` `g7.ctor.backendLoaded` = `String.valueOf(this.ffiBackend != null)`（FFI 构造块结束后，含 catch 分支之后）。
- `:438-439` `g7.parse.branchEntered` = `G7_PARSE_ENTERED.incrementAndGet()`（parse FFI 分支条件成立后第一行）。
- `:448` `g7.parse.rNull`；`:451` `g7.parse.rNotOk`（`r != null && !r.isOk()`）；`:454` `g7.parse.rOk`（`r != null && r.isOk()`），均为累加计数。
- `:493` `g7.parse.exception` = 类名 + ": " + message（FFI 分支 `catch (Throwable t)`，记最后一次）。

### FfiDisassemblerBackend.java
- `:214-215` `g7.load.result` = `available=... lastError=...`（`load(String exePath)` 内 `initialize()` 之后）。
- `:327` `g7.load.isEnabled`（`isEnabled()` 每次调用发布最新值）。
- `:352` `g7.load.archMatch=true <lang>` / `:356` `g7.load.archMatch=false archId=... list=...`（`matchesArch()` 每次调用发布）。

### G7ProbeScript.java（lead 的 docs 工具脚本）
末尾 println 扩为四行，新增打印 `g7.ctor.*`、`g7.parse.branchEntered/rNull/rNotOk/rOk/exception`、`g7.load.*`。

重新编译三个源文件：**javac-exit=0**。重新部署：主仓库 8 个产品 class（`FfiDisassemblerBackend.class` 20350 bytes、`SleighLanguage.class` 51092 bytes，1:58 PM）+ `docs/disassembly/tools/G7ProbeScript.class`（3998 bytes，1:58 PM）。未执行 headless 采集。

## matchesArch 真 bug 修复 + 运行时 jar 注入

诊断属性抓到 `archMatch=false archId=x86:LE:32:default list=x86:LE:32:default`：原 `matchesArch` 把白名单项截成 `x86` 后用完整 archId 比较，永远 false。

- worktree `FfiDisassemblerBackend.java:348-352`：比较条件改为
  `if (archId.equalsIgnoreCase(trimmed) || archId.toLowerCase().startsWith(lang.toLowerCase() + ":")) {`
  完整 archId 精确匹配 + 语言前缀兼容；`g7.load.archMatch` 诊断保留（`true <lang>` / `false archId=... list=...`）。

重新编译两个产品文件：**javac-exit=0**。
部署：主仓库 `build/classes/java/main/.../sleigh/` 8 个 class 刷新（`FfiDisassemblerBackend.class` 20460 bytes，2:01:43 PM；`SleighLanguage.class` 51092 bytes）。

运行时 jar 注入（PowerShell 5.1：`Add-Type -AssemblyName System.IO.Compression` + `System.IO.Compression.FileSystem`，`ZipFile.Open(..., ZipArchiveMode::Update)`；`CreateEntryFromFile` 是 ZipFile 扩展方法，故改用 `zip.CreateEntry` + `entry.Open()` + `FileStream.CopyTo`；class 名用单引号数组以保留 `$`）：
- `D:\prog\github\ghidra\Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar`
- `D:\prog\github\ghidra\build\dist\ghidra_12.3_DEV\Ghidra\Framework\SoftwareModeling\lib\SoftwareModeling.jar`
两个 jar 均先删旧 entry 再写入 8 个新 class（路径 `ghidra/app/plugin/processors/sleigh/<class>.class`），jar 长度 4,942,824 bytes（2:02:22 PM）。回读验证：两 jar 内 8 个 entry 字节数与 worktree 编译产物逐一一致（`FfiDisassemblerBackend.class` 20460、`SleighLanguage.class` 51092 等）。`.g7bak` 备份保留未动。G7ProbeScript 未改。未执行 headless 采集。
