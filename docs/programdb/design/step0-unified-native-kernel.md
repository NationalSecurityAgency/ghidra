# 第 0 步详细设计：统一 Rust 内核 cdylib + 版本化 C ABI + Gradle 一键

日期：2026-11-25 ｜ 状态：**已实施，见 §10 修订记录**
上游契约：`docs/programdb/strategy-recommendation.md`（§1 A 模式、§5 第 0 步行、§6 双 C++ 库隔离）——用户 m07560 同意、m07638 确认 A 模式。
固化前提：`docs/SOLIDIFICATION.md`（两切片已并入 master 且默认生效）✅

---

## 1. 范围

**做**：`ghidra_native` cdylib crate 骨架 + 版本化 C ABI 头 + Java 装载门面 + Gradle 接入（cargo 存在才构建）+ 一键发布包任务。
**不做**：
- L0 存储层逻辑（`gn_bfile_*`/`gn_bufmgr_*` 实现）——第 1 步，ABI 草案已就绪（`design/l0-abi-draft.md`）；
- 两份已落地 C++ 产物合并——策略 §6：`ghidra_disasm.dll`（C++）与 `decompile.exe`（Rust 壳+内嵌 C++）保持独立 DLL/exe，各自 Java FFM downcall，避免 CapabilityPoint 全局构造器/fresh ContextInternal/CRT 交叉污染；
- `.gbf` 兼容——见 §7 裁决。

**第 0 步的完成定义**：全新 checkout → 一条 gradle 命令 → `ghidra_native.dll` 进 `build/os/<platform>` 并进发布 zip → headless JVM 不经任何环境变量即可加载它并调通 `gn_native_ping`，版本不符时 Java 侧静默回退。

---

## 2. A 模式宿主契约（过渡期固定）

**定位：A 模式是过渡期（第 0～2 步）的宿主模式，不是终局架构。** 终局模式与切换条件见 §2.1。现阶段所有已落地切片与第 0/1/2 步实现均按 A 模式执行。

| 项 | 契约（过渡期） |
|---|---|
| 宿主 | Java 进程（headless/GUI）；Rust 是被加载的库 |
| 调用方向 | Java→Rust：FFM downcall（JEP 454，已在反汇编切片验证）；Rust→Java：仅 `gn_monitor` 取消回调 upcall，长操作限定 |
| L0 存储 | L0 的 `gn_bfile_*` / `gn_bufmgr_*` 走同一 Java→Rust FFM downcall；Java 侧保留原有 `synchronized` 与门面签名，Rust 内部再加 `Mutex` |
| 句柄 | `uint64_t`（slot 低 32 位 + generation 高 32 位），无效句柄返回 `GN_E_BAD_HANDLE`（`l0-abi-draft.md` §3.1） |
| 失败语义 | ABI 主版本不符/加载失败 → 记 WARN + 回退 Java 后端，**不让应用失败**（`l0-abi-draft.md` §5） |

### 2.1 终局模式与切换条件（不实现，仅记录方向）

终局目标（用户总目标 m01857 选 B）：**程序转成 Rust 为主，CLI 由 Rust 实现，Java 退成兼容壳**。终局宿主模式：

| 项 | 终局契约 |
|---|---|
| 宿主 | Rust 进程（`analyzeHeadless` 等 CLI 由 Rust 实现，直接持有数据+计算+调度） |
| Java 位置 | 二选一：① Rust 通过 JNI Invocation API 嵌入 JVM（GUI/插件/Java API 门面继续在嵌入 JVM 内跑）；② Java 退成独立客户端进程，经 IPC 连接 Rust 宿主 |
| 调用方向 | Rust→Java：JNI upcall 或 IPC；Java→Rust：不再是主调用方向 |

**从 A 切到终局的触发条件（满足其一即启动终局迁移，当前均未满足）：**
1. 第 2 步语义层 manager 全部迁完（`import db.*` 387 处清零、Program 契约树由 Rust 实现），Java 侧只剩 GUI/插件门面；
2. Rust 存储+分析内核稳定到可以承载 CLI 生命周期（无 Java 进程也能跑 `analyzeHeadless` 等价命令）；
3. 用户明确下达终局迁移指令。

**切换前不做的事**：不重写 GUI/headless 驱动/分析调度为 Rust；不引入 JNI 嵌入 JVM；不改变现有 CLI 的 Java 实现。A 模式下的"Rust 为主"含义不变——Rust 拥有全部核心状态与计算，Java 是薄壳。

## 3. 工件与目录

```
native/ghidra-native/                 # 与 GPL/ 平级的顶层 crate（不混进 Ghidra/** 模块扫描）
  Cargo.toml                          # 实际：单 crate crate-type=["cdylib"]（见 §10-1）
  src/abi/       handles.rs errors.rs version.rs    # slot map / thread_local last_error / ABI 常量
  src/kernel/    lib.rs               # extern "C" 导出（catch_unwind 全包裹）
  src/db/        (第 1 步填充 gbf.rs bfile.rs bufmgr.rs …)
  include/ghidra_native.h             # 手写头（同 ghidra_disasm.h 风格；不引 cbindgen）
Ghidra/Framework/DB/os/win_x86_64/ghidra_native.dll # 第 0 步曾作为 tracked 部署位；MVP Q5 裁决后删除，DLL 只来自本次构建
Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll # gradle 产物位（运行时优先，Application.java:514-521）
```

运行时搜索序（实测+源码）：`getOSFile(name)` = 所有模块 `build/os/<plat>` → 所有模块 `os/<plat>` → ARM64/Rosetta 回退。`buildNatives.gradle` 重跑会覆盖 `build/os`，与 decompile.exe 同一注意事项（SOLIDIFICATION §2）。

## 4. ABI v1（第 0 步子集，其余归第 1 步）

```c
GN_API uint32_t    gn_abi_version(void);     // 0x00010000（主<<16|次）
GN_API const char *gn_last_error(void);      // thread_local UTF-8
GN_API int32_t     gn_last_error_kind(void);
GN_API int32_t     gn_native_ping(int32_t seed, int32_t *out_echo);  // out=seed^0x5A5A; 兼作链路金丝雀
```
规则沿用 `l0-abi-draft.md` §0 表：全 `catch_unwind`；调用方分配内存（ping 输出走 `out` 指针）；错误码 0/正=成功、负=错误；主版本破坏性、次版本只增函数。

## 5. Java 装载门面

`db.buffers.NativeKernelLoader`（包内私有，第 1 步被 `NativeBufferBackend` 复用）：
1. `Application.getOSFile("ghidra_native.dll")`（SymZ3/ghidra_disasm 同款三级链：getOSFile → `-Dghidra.native.kernel.dll` → 类路径 loader 查找）；
2. `SymbolLookup.libraryLookup` + `Linker`，bind 4 个函数；
3. `gn_abi_version()` 主版本 == 1？否 → WARN + available=false；
4. 冒烟：`gn_native_ping(0x1234)==0x486E`？否 → available=false；
5. 开关 `-Dghidra.native.kernel.enabled`（默认 **false**，第 0 步不接任何生产路径，纯容器验证）。

## 6. Gradle 接入 + 一键发布

- `native/ghidra-native/build.gradle`（新顶层工程，settings 里 include `:GhidraNative`）：
  - `cargoBuild`：Exec，`cargo build --release --target <triple>`；`environment` 透传 `CARGO_TARGET_DIR=build/rust-target`；**cargo 不在 PATH → 任务跳过 + 警告**（不阻断 buildGhidra，对齐 PDB 缺 ATL 的 -x 先例）；
  - `copyNativeToModule`：产物拷入 `Ghidra/Framework/DB/build/os/win_x86_64/`；挂到 `:DB:assembleGhidraModule` dependsOn（若该任务链不存在，则挂 `processResources` 后钩子，实现时核实）；
  - `assembleDistribution` 块：按 `gradle/nativeProject.gradle:34-46` 模式把 `native/ghidra-native/**`（源码+头）拷进发布树，DLL 走 DB 模块既有 os 目录打包；
- `packageNativeRelease`：汇总三件产物（`ghidra_native.dll`、`ghidra_disasm.dll`、`decompile.exe`）+ 头文件 + 各自 SHA256 + `gn_abi_version` 输出 → `build/native-release/`，附 `verify-native.ps1` 冒烟脚本；
- 已知环境坑（先例记录）：`:PDB:win_x86_64PDBMake` 缺 ATL 需 `-x`；GhidraServer `yajsw-stable-13.18.zip` 需 `dependencies/GhidraServer/` 占位（stub 必须是真 zip+真 jar，sbom.gradle:65 校验）；ghidra.bin 缺席走 DEPS_DIR fallback。 + Gradle-9 三坑（task 级 exec 移除→providers.exec；GString 吞 $_ →转义；z3 占位 jar hash 门禁，绕见 w3 报告 §6）

## 7. `.gbf` 格式兼容裁决（进第 1 步前必须落档，2026-11-26 修订）

**事实更正**：`design/l0-buffer-layer-design.md`（20:14 草案）目标 #3 写"双向字节兼容、不改格式"；`strategy-recommendation.md` §2.1（21:08，用户 m07560 同意）曾改为**首开迁移**，并把"实现 Java DataBuffer Externalizable+压缩 FORMAT_VERSION=0xEA 的读侧"当作读旧 `.gbf` 的前置——**这是概念混淆，现予更正**：

- `.gbf` 块文件格式在 `LocalBufferFile.java`：魔数 `MAGIC_NUMBER=0x2f30312c34292c2aL`（:36）+ 文件头 `HEADER_FORMAT_VERSION=1`（:56，V1 固定头 32 字节 :96）+ 每块 5 字节前缀 `BUFFER_PREFIX_SIZE=5`（:93，flags 1 + DataBuffer ID 4）；`put` 直接写原始 data（:727），**不经过** `writeExternal`。
- `DataBuffer` 的 `Externalizable` + 压缩 `FORMAT_VERSION=0xEA`（`DataBuffer.java:28/:47/:287-328/:362-395`）是 **DataBuffer 对象的 Java 序列化/传输格式**（GhidraServer/远程传输用），**不是 `.gbf` 块格式**。读旧 `.gbf` 只需实现 LocalBufferFile 块格式，不需要 DataBuffer Externalizable。

**裁决（取代首开迁移，2026-11-26）：**
1. **读写均保持 V1 块格式，不引入新格式**：Rust 读写均按 `HEADER_FORMAT_VERSION=1` 块格式，产出的 `.gbf` 原版 Java 可直接打开——保 `.gzf` 交换 / GhidraServer 共享仓库 / 混合版本团队兼容。当前**没有定义新格式的需求**，不设升级开关、不写新格式分支。
2. **G2 门禁恢复"Rust 写 → 原版 Java 读"**：Rust 读旧档逐块一致 + Rust 写 → 原版 Java `LocalBufferFile` 可读 + Rust 写→Rust 读往返一致。
3. `l0-buffer-layer-design.md` 目标 #3"双向字节兼容、不改格式"**恢复为有效目标**，第 1 步开工时按本裁决对齐。
4. DataBuffer Externalizable 兼容（若 GhidraServer 传输需要）列为**独立可选项**，与 `.gbf` 块格式解耦，不阻塞第 1 步。

开放问题 Q1–Q6（`l0-abi-draft` §4）仍留第 1 步入口。

## 8. 验收门禁

| 门 | 内容 | 判定 |
|---|---|---|
| S1 | `cargo build --release` 干净通过；导出表恰含 v1 四函数（dumpbin） | 通过 |
| S2 | headless 无 env：`NativeKernelLoader` available=true、ping 通、日志无 WARN | `analyzeHeadless -postScript KernelSmoke.java` |
| S3 | 篡改 `gn_abi_version` 返回 0x0002xxxx 重编 → Java 侧 WARN + available=false，Ghidra 正常启动 | 回退语义 |
| S4 | 回归基线不变：x86-32 反汇编 8/8 PASS + 反编译 31/32 回放（证明没扰动已固化两切片） | 全绿 |
| S5 | `gradle buildGhidra -x :PDB:win_x86_64PDBMake` 后发布 zip 内含 `ghidra_native.dll`（`packageNativeRelease` 可独立跑） | 在包 |

## 9. 执行分波（全部 subagent 落地，协调者核验）

- **W1** crate 骨架 + 头文件 + ping/abi_version/last_error 实现 + S1（owner: s18-kernel-rust）
- **W2** `NativeKernelLoader` + `KernelSmoke.java` + S2/S3（owner: s19-kernel-java；S3 用临时探针后清理）
- **W3** gradle 接入 + `packageNativeRelease` + S5 + 环境坑写入本文档 §6 修订记录（owner: s20-kernel-gradle）
- **W4** S4 回归复跑 + `step0-acceptance.md` + decision-log DA24 + 战略文档 §7 门槛勾销（协调者核验，采集复用 autoload-check/deploy-replay 配方）

约束：写范围互斥；subagent 耗尽只在原 agent 续（m06651/m06654）；主仓库产品代码改动只限 §3 列出的新文件与 `Ghidra/Framework/DB/**` 新增（不改既有类）。

## 10. 实施修订记录（2026-11-26）

- 单crate非workspace（src/lib.rs 118行4导出 gn_abi_version/gn_native_ping/gn_last_error/gn_last_error_kind，ABI=0x10000 见 ghidra_native.h）
- S1-S3 全 PASS 见 w1/w2 报告
- W3 gradle 接入 + packageNativeRelease→build/native-release 七件套 + verify-native fail=0（本文件 §6 三坑）
- AUTOLOAD_PROVEN 运行时闭合——run4 探针 getOSFile 命中 os\win_x86_64\ghidra_disasm.dll 2,559,488B + GATE2 零属性候选 8/8 PASS strictDiff=0（docs/programdb/W4-ACCEPTANCE-RESULT.md）
- 已知漂移（历史记录）tracked DB os dll FF226B1A vs gradle 35AF9EEF；MVP Q5 裁决为**删除 tracked DLL + 构建时写 build id 资源、加载时比对失配禁用**，漂移问题随之关闭，不再做 W5 重同步。见 `mvp-plan.md` §3.3/§6 步骤 1。
- 2026-11-26 修订（用户 m09748 提出、m09822 收敛）：① §2 A 模式从"钉死/永远"改为**过渡期固定**，新增 §2.1 终局模式（Rust 宿主、CLI 由 Rust 实现、Java 退 JNI 嵌入或客户端进程）与切换条件（不实现）；② §7 `.gbf` 裁决从"首开迁移"改为**读写均保持 V1 块格式、双向字节兼容**（用户 m09822 要求删掉无需求的"新格式显式开关"），并更正"DataBuffer Externalizable=`.gbf` 块格式"的概念混淆（`.gbf` 块格式在 `LocalBufferFile.java:36/:56/:93`，DataBuffer Externalizable 是传输层 `DataBuffer.java:28/:47`）。
