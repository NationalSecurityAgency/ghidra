# 第 0 步设计：统一 Rust 内核 `ghidra_native` + Gradle 构建接入

日期：2026-11-25（Asia/Tokyo）
状态：**草案，待评审**
最终目标约束：CLI 兼容、Java API 兼容、保留 C++、其余转成 Rust（ProgramDB 在范围内）。
下游依赖：`docs/programdb/design/l0-buffer-layer-design.md`、`l0-abi-draft.md`（L0 的产物是本内核里的一个模块）。

---

## 1. 为什么先做这一步

| 现状问题 | 证据 | 本步解决方式 |
|---|---|---|
| 两套接缝：反编译走管道 + Rust exe，反汇编走 Java FFM 直连 C++ DLL | `rust-decompile.exe`；`ghidra_disasm.dll` 的 5 个导出 | 所有 native 能力只从一个 Rust 产物出去 |
| 反汇编链路里没有 Rust | `ghidra_disasm.h` 由 C++ shim 直接导出 | 改由 Rust 导出、Rust 托管 C++ |
| 构建靠手写 bat、写死 VS 路径 | `cpp-dll/build.bat` 里的 `VCVARS=C:\Program Files\...\2022\Community\...` | cargo + `cc` crate，自动探测 MSVC；Gradle 调用 cargo |
| 部署靠往 jar 注入 class、手放 DLL | N1 设计 §执行步骤 2 | 产物进标准的 `build/os/<platform>/`，随 `buildGhidra` 打包 |
| 后续 Rust 切片（L0/L1、Loader、分析器）没有落脚点 | — | 内核成为所有 Rust 模块的宿主 |

**本步不改任何 C++ 逻辑、不改 Java 行为、不改管道协议。**验收标准只有一条：替换后与现在逐字节、逐字段等价。

---

## 2. 产物形态

```
<GHIDRA_INSTALL>/Ghidra/Features/Decompiler/os/win_x86_64/
    decompile.exe          ← Rust bin（原 rust-decompile.exe），静态链接 C++ 反编译引擎
<GHIDRA_INSTALL>/Ghidra/Framework/Native/os/win_x86_64/      （新模块，见 §5）
    ghidra_native.dll      ← Rust cdylib：反汇编（托管 C++ SLEIGH）+ db（L0）+ 以后的所有模块
```

**为什么分两个产物：**
- `decompile.exe` 必须保持**独立进程**，因为 `DecompileProcess` 的契约就是起子进程、走管道（D6 冻结）。进程隔离也是现有的崩溃隔离手段。
- 除此之外的所有能力都放进进程内的 `ghidra_native.dll`，Java 通过 FFM 调用。
- 两个产物共用同一个 Rust workspace 和同一套 C++ 构建逻辑。C++ 引擎会被编进两个产物各一份，这是可以接受的代价（磁盘多十几 MB，换来进程模型不变）。

**长期方向（不在本步）：**等 L1/L2 让 ProgramDB 进入 Rust 之后，`decompile.exe` 的回调查询可以改成在进程内直接读 Rust 数据模型，到那时再评估是否把反编译也并入 dll。本步只保证这条路不被堵死。

---

## 3. Cargo workspace 结构

```
native/                              （仓库根下新目录，与 Ghidra/ 平级）
  Cargo.toml                         [workspace]
  rust-toolchain.toml                锁定 Rust 版本
  crates/
    gn-abi/          ABI 公共件：句柄 slot map、错误码、thread_local last_error、
                     catch_unwind 包装宏、gn_monitor 回调、gn_abi_version
    gn-cxx/          C++ 引擎构建（build.rs + cc crate），产出两个静态库：
                       libdecomp_engine  （80 个 .cc，与 stage1 清单一致）
                       libsleigh_engine  （80 + 9 SLEIGH + 7 zlib，与 cpp-dll 清单一致）
                     以及 C++ shim：ffi_shim.cc、ghidra_disasm_shim.cc（原样搬入，不改逻辑）
    gn-disasm/       Rust 包装 C++ 反汇编 shim：会话、mutex、batch 上限、错误转换
    gn-db/           L0：.gbf / BufferMgr（按 L0 设计）
    ghidra-native/   cdylib，汇总导出所有 gn_* 符号 + 兼容别名（§4.2）
    decompile/       bin，即原 rust-decompile（main.rs 原样搬入）
  include/
    ghidra_native.h  唯一的公开 C 头（由 cbindgen 生成，入库并在 CI 里比对）
  tests/             跨 crate 集成测试、golden 回放
```

### 3.1 C++ 源码清单的唯一来源
- 现在 80 个 .cc 的清单分别写在 `stage1 build.bat` 和 `cpp-dll/build.bat` 里，有两份。
- 改为由 `gn-cxx/sources.toml` 统一维护，`build.rs` 读取它。源码路径直接指向 `Ghidra/Features/Decompiler/src/decompile/cpp/`，**不复制 C++ 源码**。
- 编译选项照搬现有脚本：`/EHsc /O2 /MD /D_SECURE_SCL=0 /D_HAS_ITERATOR_DEBUGGING=0 /Dmain=ghidra_original_main /DLOCAL_ZLIB /DNO_GZIP …`。
- `/GL` 和 `/LTCG`：Rust 的 link.exe 加 `/LTCG` 是 stage1 已知的需求。建议 `cc` 构建时**不开 `/GL`**，避免和 Rust 的 LTO 混用出问题；性能影响用 G6 衡量。

### 3.2 静态初始化陷阱（DA4 / D4 教训）
- C++ 能力注册依赖全局构造函数。静态库只会被拉入"被引用到的 obj"。
- `decompile` bin：保留 `/WHOLEARCHIVE:decomp_engine.lib`（stage1 已验证）。
- `ghidra-native` cdylib：对 `sleigh_engine` 同样加 `/WHOLEARCHIVE`；同时在 G1 里加一项检查：启动后能力注册表的条目数必须与旧 DLL 相同。
- Linux/macOS 对应 `-Wl,--whole-archive` / `-Wl,-force_load`。

### 3.3 工具链探测
- 用 `cc` crate 自动找 MSVC（它内部就是走 vswhere 的逻辑），**不再写死 VS 路径**，这也一并关掉了 code-review 的 L-1。
- 构建完成后用 `dumpbin /exports`（Linux 用 `nm -D`）断言导出符号表和 `include/ghidra_native.h` 一致，关掉 L-2。

---

## 4. 导出符号与兼容

### 4.1 统一约定（所有新函数）
沿用 `l0-abi-draft.md` §0：`gn_` 前缀、`uint64` 句柄（slot + generation）、返回 `int32` 错误码、`gn_last_error()` 用 thread_local、所有导出包 `catch_unwind`、调用方分配内存。

公共入口：
```c
uint32_t    gn_abi_version(void);          /* 主<<16 | 次 */
const char *gn_build_info(void);           /* git rev、rustc 版本、C++ 编译器版本、构建时间 */
int32_t     gn_capabilities(uint64_t *out_bits);  /* bit0=disasm bit1=db_l0 ... */
const char *gn_last_error(void);
```

### 4.2 反汇编：先兼容、后迁移
- **阶段 0a（本步）**：`ghidra-native.dll` 原样导出旧的 5 个符号
  `ghidra_disasm_init / batch_decode / batch_free / shutdown / last_error`，
  签名和结构体布局与 `ghidra_disasm.h` **逐字节相同**（DA9 教训：结构体做字段级对照，CI 里用 `static_assert(offsetof…)` 加 Rust `memoffset` 测试双向校验）。
  Java 侧 `FfiDisassemblerBackend` 只改**加载的库名**，从 `ghidra_disasm` 改成 `ghidra_native`，其它不动。
- 这些旧符号的 Rust 实现只做三件事：转发到 C++ shim；补上 code-review M-4 要求的 batch 上限（4096 条 / 64 KiB，超限返回错误）；在 Rust 端加锁和 panic 兜底。**解码逻辑不变。**
- **阶段 0b（后续）**：新增 `gn_disasm_*`（句柄化、调用方分配内存的版本），Java 切换过去，旧符号标记为 deprecated，保留一个大版本。

### 4.3 反编译
- `decompile` bin：`main.rs` 原样迁入，4 函数 ABI（D1）不变，管道协议（D6）不变。
- 唯一的变化是文件名：产物直接叫 `decompile.exe`，放在 Decompiler 模块的 `os/<platform>/` 下，**替换** Gradle 原生构建出的 C++ `decompile.exe`。`DecompileProcessFactory` 不用改。
- 原 C++ 版 `decompile.exe` 保留为构建选项（§5.3），用作 oracle 和回退。

---

## 5. Gradle 接入

### 5.1 新模块 `Ghidra/Framework/Native`
- 内容：`build.gradle`、`Module.manifest`，以及一个小的 Java 类 `ghidra.framework.nativelib.GhidraNative`：
  - 统一负责找到并加载 `ghidra_native.dll`，通过 `Application.getOSFile("ghidra_native.dll")` 定位，和现有 `getOSFile("decompile")` 的机制一致；
  - 检查 `gn_abi_version()` 主版本，不匹配就记警告，返回"不可用"，让调用方走 Java fallback；
  - 提供共享的 `Linker` / `SymbolLookup`，以及错误码到 Java 异常的映射工具（L0 的门面复用它）。
- 依赖方向：`SoftwareModeling` 和 `DB` 依赖 `Native`；`Native` 不依赖任何 Ghidra 业务模块。

### 5.2 任务
```
:Native:cargoBuild        调 cargo build --release --target <triple> -p ghidra-native -p decompile
:Native:cargoTest         cargo test --workspace
:Native:checkExports      符号表与 ghidra_native.h 比对
:Native:installNatives    拷到 build/os/<platform>/（ghidra_native）以及
                          Decompiler 的 build/os/<platform>/（decompile）
buildNatives_<platform>   依赖 installNatives（接入 Ghidra 现有的 native 构建入口）
```
- 平台名映射：`win_x86_64 → x86_64-pc-windows-msvc`，`linux_x86_64 → x86_64-unknown-linux-gnu`，`mac_arm_64 → aarch64-apple-darwin` 等，复用 `getCurrentPlatformName()`。
- 打包：`distributableGhidraModule.gradle` 已经会把 `build/os/${platform.name}` 拷进发布 zip，**新模块不需要额外的打包逻辑**。
- cargo 增量构建：Gradle task 声明 inputs 为 `native/**`、C++ 源目录和 `sources.toml`，outputs 为产物文件，保证 up-to-date 判断正确。

### 5.3 开关
| 属性 | 默认 | 作用 |
|---|---|---|
| Gradle `-PnativeDecompiler=rust\|cpp` | `rust` | 选择打包哪个 `decompile.exe`；`cpp` 走 Ghidra 原生的 C++ 构建 |
| 运行时 `-Dghidra.disassembly.ffiBackend.enabled` | 维持 DA21 现状（true，仅 x86-32） | 不变 |
| 运行时 `-Dghidra.native.disabled=true` | false | 总开关：`GhidraNative` 直接报告不可用，所有调用方走 Java |

### 5.4 前置环境
- 新增构建依赖：Rust 工具链（版本由 `rust-toolchain.toml` 锁定）。
- 需要在 `gradle/root/usage.gradle` 和 `DevGuide.md` 里写明。`fetchDependencies` 不负责下载 Rust，和现有对 MSVC/gcc 的处理方式一致。

---

## 6. 验收门禁

| 门 | 内容 | 判定 |
|---|---|---|
| G0 构建 | 干净 checkout 后执行 `gradle buildNatives_win_x86_64 buildGhidra`，不需要任何手工步骤、不注入 jar | 成功，发布 zip 里包含两个产物 |
| G1 反编译等价 | stage0 的 32 个 x86 会话 + ARM golden 回放 | 31 个字节一致 + 1 个非确定性会话语义一致（与现状相同）；能力注册表条目数与旧版相同 |
| G2 反汇编等价 | `compare-oracle.ps1`：x86-32 的 8 对 + 多架构（x86-64 3 / ARM 5 / MIPS 2） | 与 `e2e-out9` / B1 结果完全相同（包括已知差距，不多也不少） |
| G3 Java 零行为变化 | `git diff -- 'Ghidra/**'` 只允许出现：`FfiDisassemblerBackend` 的库名一行、`GhidraNative` 新模块、build.gradle 接入 | 符合 |
| G4 GUI / CLI | GUI F5 反编译、反汇编 listing 正常；`analyzeHeadless` 导入加分析加反编译脚本正常 | 与现状无差异 |
| G5 负向 | 超限 batch、无效句柄、重复释放、多线程并发 decode、强制 C++ 抛异常、故意让 ABI 主版本不匹配 | 只返回错误码或回退到 Java，不崩溃 |
| G6 性能 | 同一工作负载对比旧 DLL 和旧 exe（JFR + 墙钟时间） | 不得有明显退化（建议 ≤5%；取消 `/GL` 的影响在这里量化） |
| G7 ABI 布局 | `DecodedInstruction` 等结构体在 C 和 Rust 两边做 offsetof/size 对照测试 | 全部一致 |

---

## 7. 分期

| 期 | 内容 | 约时 |
|---|---|---|
| 0-1 | workspace 骨架、`gn-abi`、`gn-cxx`（读 sources.toml，用 cc 编出两个静态库）、`decompile` bin 迁入 | 3–5 天 |
| 0-2 | `ghidra-native` cdylib 导出 5 个旧符号 + batch 上限；ABI 布局测试 | 3–4 天 |
| 0-3 | Gradle 的 `Native` 模块、`GhidraNative` 加载器、`installNatives`、打包 | 4–6 天 |
| 0-4 | 跑 G0–G7，补文档（DevGuide、decision-log） | 3–5 天 |

合计约 2.5–4 周。这是估计，还没核实。最大的不确定性在 0-1 里用 cc crate 复现现有 MSVC 编译选项、以及 `/WHOLEARCHIVE` 在 cdylib 上的行为。

L0-a（`gn-db`）可以从 0-1 完成后开始并行开发，但合入前必须先过本步的 G0。

---

## 8. 风险与对策

| 风险 | 对策 |
|---|---|
| cc crate 编出的 obj 和现有 bat 不一致，导致输出差异 | G1/G2 逐字节比对兜底；先逐一照搬编译选项，再决定是否调整 |
| cdylib 下 `/WHOLEARCHIVE` 失效，C++ 能力注册缺失 | 注册表条目数检查（G1）；必要时改用 `+whole-archive` 链接修饰符（Rust 1.61+ 的 `-l static:+whole-archive=`） |
| 两份 C++ 引擎带来重复的全局状态 | 两者在不同进程里（exe 一份、JVM 里的 dll 一份），不会共享状态 |
| C++ 运行时冲突（JVM 进程内已有别的 `/MD` DLL） | 统一用 `/MD`，和现有 `ghidra_disasm.dll` 的做法相同，已经在 GUI 里验证过 |
| Rust 工具链提高了构建门槛 | 锁定版本；`-PnativeDecompiler=cpp` 加 `-Dghidra.native.disabled` 能保证不装 Rust 也能构建、能运行（只是没有 native 加速） |
| 多平台 | 本步只要求 win_x86_64 过全部门禁；linux_x86_64 至少要能编译并通过 G1/G2，其它平台作为后续项 |

---

## 9. 开放问题（待决策）

1. `native/` 目录放在仓库根，还是放到 `Ghidra/Framework/Native/src/main/rust/`？建议放仓库根，因为 Rust workspace 的工具链对嵌套目录不友好；Gradle 模块只引用它。
2. 默认打包哪个 `decompile.exe`？建议本步过了门禁就默认 `rust`。
3. 没装 Rust 的开发者，构建时是自动降级（`-PnativeDecompiler=cpp` 且不出 `ghidra_native.dll`）还是直接报错？建议自动降级并打警告。
4. 是否同时把 L0 的 `gn-db` 骨架放进 0-1？建议放：只建空 crate 和 ABI 头，不导出函数。
5. 头文件用 cbindgen 生成还是手写？建议用 cbindgen 生成并入库，CI 比对，防止漂移。

---

## 10. 下一步
- [ ] 评审本文 §9 的五个开放问题
- [ ] 0-1：建 workspace 骨架，把两份 bat 里的源码清单合并成 `sources.toml` 并比对是否一致
- [ ] 确认 `FfiDisassemblerBackend` 里加载库名的位置（预计只改一行）
- [ ] 在 `docs/disassembly/decision-log.md` 或新的 `docs/native-kernel/decision-log.md` 记一条决策（建议编号 K1）
