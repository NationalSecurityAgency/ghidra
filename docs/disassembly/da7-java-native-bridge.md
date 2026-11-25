## DA7 — Java→native 调用桥接方式（2026-11-24，Wave 3 派发前实测）

- **实测证据（本轮协调者亲测）**：Java 25.0.5 的 FFM（Foreign Function & Memory API）**能直接调用显式加载的 DLL**（`SymbolLookup.libraryLookup("kernel32", arena)` + `Linker.nativeLinker().downcallHandle(...)`），`GetCurrentProcessId` 返回 pid 4132，exit 0。**无需 `--enable-native-access` 即可运行**，仅打印一条「restricted method / 未来版本将阻断」的 warning。`defaultLookup()` 在 Windows 上查不到 `GetCurrentProcessId`/`getpid`（kernel32 不在默认 lookup 里），必须**显式 `libraryLookup("<dll>", arena)`** 加载自己的 DLL。
- **决策 = 采用 FFM（JEP 454），不走 JNI、不走 JNA**。理由：
  1. Ghidra 现状**无 JNA 依赖**（全仓 grep 仅 SymZ3 用 `System.load`），引入 JNA 需新增三方库 + 加载器，违背「最小改动」；
  2. Java 25 自带 FFM，`SymbolLookup.libraryLookup` + `downcallHandle` 即可调用我们自己的 `.dll`，**零三方依赖、零 native 头文件、零 JNI_OnLoad 样板**，比 JNI 少写一层 JNI shim；
  3. 实测无需 flag（只 warning），可直接在 `SleighLanguage` 构造期加载 `ghidra_disasm.dll`（`Application.getOSFile(...)` 定位，同 SymZ3 先例）。
- **落地形态**：C++ 侧产物由「静态库 `ghidra_decomp_ffi.lib`」改为「**DLL `ghidra_disasm.dll`**」，导出 5 个 `extern "C"` 符号（DA6 已冻结：init / batch_decode / batch_free / shutdown / last_error）。stage-1 的 `/WHOLEARCHIVE` 静态库链接经验仍适用（DLL 内部链接，构造器拉取问题在 DLL 内解决）。构建由「扩展 stage-1 build.bat」升级为「链接为 DLL」——仍走同一批 .cc + zlib，不新增编译单元。
- **未决（交由 Wave 3 实现时确认）**：① DLL 内 `DWORD WINAPI DllMain` 是否需特殊处理（建议最小化：不做任何工作，仅 `TRUE` 返回）；② `--enable-native-access=ALL-UNNAMED` 是否要写进 `analyzeHeadless.bat` 的 vmargs（首版可先用 warning 跑通，后续再加固）；③ DLL 部署位置（`Application.getOSFile` 指向 `Ghidra/Features/Decompiler/build/os/win_x86_64/` 或独立目录）。