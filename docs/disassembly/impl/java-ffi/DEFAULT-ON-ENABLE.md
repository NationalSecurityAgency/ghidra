# FFI 后端默认开启（严格白名单）验证

## 改动

- 文件：`D:\prog\github\ghidra-e2e-b1\Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\app\plugin\processors\sleigh\FfiDisassemblerBackend.java`
- `ENABLE_PROP` 注释：default false → default true；:64。
- `initialize()`：由 `Boolean.getBoolean(ENABLE_PROP)` 改为读取 `System.getProperty(ENABLE_PROP, "true")`，仅当显式 `-Dghidra.disassembly.ffiBackend.enabled=false`（忽略大小写、trim）时关闭；禁用文案改为 `disabled via -Dghidra.disassembly.ffiBackend.enabled=false`；:209-213。
- `matchesArch()`：`ARCH_LIST_PROP` 缺省值由空串改为 `x86:LE:32:default`；未显式设置 archList 时仅允许 x86-32；显式 archList 仍按原逻辑解析并按 id/语言前缀匹配；:320-346。
- 其余 ABI 布局、decode 流程、fallback、shutdown、N1 prototype 写入逻辑均未改；`SleighLanguage` 不改动，继续通过 `isEnabled() && matchesArch()` 自动跟随新默认。

## Jar 产物状态

- 编译：`javac -proc:none -encoding UTF-8`，JDK25，完整 261 项 classpath；最终干净编译 exit=0。
- 部署：5 个 class 注入主仓库 `Ghidra/Framework/SoftwareModeling/build/classes/java/main/...` 及两个 `SoftwareModeling.jar`（build/libs 与 build/dist/.../lib）；SHA256 两侧核验一致。
- 注入后核验：`FfiDisassemblerBackend.class` = 19521 B，两个 jar 均含 `disabled via` 和默认 `x86:LE:32:default` 字符串，均不含临时探针标记。
- 主仓库 `Ghidra/**` 源码无本次改动；仅两个既有 CP 插桩文件保持原状。

## 最小自检（无 ffiBackend JVM 属性）

方法：临时探针版本中记录 `System.getProperty(ENABLE_PROP)`、`System.getProperty(ARCH_LIST_PROP)`、`matchesArch` 结果，并在 `new FfiDecodedResult` 处累计 `status==0` 的 native 成功次数；通过 `-postScript` 打印。为让 headless 在没有 DLL_PATH_PROP 的情况下加载本地 DLL，临时 class 内硬编码了 DLL 路径；JVM 命令行未设置任何 `-Dghidra.disassembly.ffiBackend.*` 属性。验证后立即重新编译干净源码并重新注入两个 jar，删除临时探针脚本/源码。

- x86-32，`WinHelloCPP.exe`，`-processor x86:LE:32:default`：headless exit=0；探针输出 `lang=x86:LE:32:default instructions=2964 enableProp=<unset> archListProp=<unset> match.x86:LE:32:default=true nativeDecoded=58260`。结论：默认开启生效，x86-32 命中白名单，native decode 成功调用 >0，FFI 分支实际介入。
- ARM，`arm-delay.bin`，`-processor ARM:LE:32:v8`：headless exit=0；探针输出 `lang=ARM:LE:32:v8 instructions=5 enableProp=<unset> archListProp=<unset> match.ARM:LE:32:v8=false nativeDecoded=<unset>`。结论：默认白名单只含 x86-32，ARM 不匹配，走 Java fallback，无 crash。

## fallback 保留与已知限制

- `FfiDisassemblerBackend.load()` 仍捕获所有初始化异常：`available=false` 并 log，不抛给语言注册；`SleighLanguage` 按 `isEnabled() && matchesArch()` 决定，失败或非白名单即关闭 FFI 并使用 Java Sleigh path。
- 生产 jar 未内置 `ghidra_disasm.dll`；在没有 OSFile 可发现路径且未设置 `DLL_PATH_PROP` 的干净 headless 中，backend 初始化会因找不到 DLL 符号而安全回退到 Java。这是既有部署限制，与本次默认开关改动无关；本次 x86 探针通过临时 class 内硬编码 DLL 路径验证了默认启用/白名单逻辑。
- p-code 仍由 Java Sleigh 生成（N1 阶段 1 限制不变）。
