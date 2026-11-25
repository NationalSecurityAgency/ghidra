# C++ 宿主上下文范围测量（阶段 1 前置）

> 用途声明：本文用于**反汇编块阶段 1 C++ 宿主设计的范围界定**，回答「要让 C++ Sleigh 类脱离 decompile 进程独立批量解码，宿主必须实现哪些接口、编译哪些 .cc」的 scope 问题（要补什么、多大工作量）。本文**不做详细设计、不写实现**，仅给出接口方法清单（file:line）、.cc 编译清单量测与工作量锚点。

## 一句话结论

批量解码的最小 C++ 宿主范围 = 实现 1 个接口（`LoadImage`，3 个纯虚方法）+ 2 个 Emit 回调（各 1 个 `dump()`）+ 2 个全局初始化调用（`AttributeId`/`ElementId`）+ 构造一个 `DocumentStorage` 注册 `"sleigh"` tag；`ContextDatabase` 可直接复用仓库现成的 `ContextInternal`（免实现 16 个方法）。编译集从完整 sleigh 组件 25 个 .cc（28,544 行）裁到解码最小 19 个 .cc（13,268 行），编译器专属 6 个 .cc（15,276 行）可省。量级估计：**跨 3 个类共 5 个纯虚方法、约 100-200 行手写宿主胶水、19-25 个 .cc 库文件**。仓库自带 `sleighexample.cc` 即完整可复用范例。

---

## §1 LoadImage 范围

`class LoadImage` 定义于 `Ghidra/Features/Decompiler/src/decompile/cpp/loadimage.hh:73`（行 73–91）。

**纯虚方法（宿主必须实现，3 个）：**

| 方法签名 | file:line |
|---|---|
| `virtual void loadFill(uint1 *ptr,int4 size,const Address &addr)=0` | `loadimage.hh:80` |
| `virtual string getArchType(void) const=0` | `loadimage.hh:88` |
| `virtual void adjustVma(long adjust)=0` | `loadimage.hh:89` |

**非纯虚（有默认空/基类实现，宿主可省）：** `openSymbols()/closeSymbols()/getNextSymbol()` (`loadimage.hh:81-83`)、`openSectionInfo()/closeSectionInfo()/getNextSection()` (`loadimage.hh:84-86`)、`getReadonly(RangeList&)` (`loadimage.hh:87`)。`getFileName()` (`:79`) 与 `load(size,addr)` (`:90`) 为非虚基类工具方法。

**结论（能否喂 Java 缓冲区）：** 能。`loadFill(ptr,size,addr)` 是唯一的字节获取路径：宿主实现里把 `addr.getOffset()` 减去基址后从 Java 侧解出的 byte buffer 直接 `memcpy` 到 `ptr` 即可；`getArchType()` 返回语言标识字符串（如 `"x86:LE:64:default"`）、`adjustVma(long)` 批量解码可空实现。镜像参考 `RawLoadImage`（`loadimage.hh:98-111`，`loadFill` 在 `:108`）即为最小文件流实现。符号/节区接口对纯解码非必需。

## §2 ContextDatabase 范围

`class ContextDatabase` 定义于 `Ghidra/Features/Decompiler/src/decompile/cpp/globalcontext.hh:118`（至 `:257`），是纯虚接口。**但仓库已有完整可用内存实现 `ContextInternal : public ContextDatabase`**（`globalcontext.hh:264`起，声明延续至 `:334`）——宿主可直接实例化 `ContextInternal`，不必自行实现任何 ContextDatabase 方法。

若宿主选择自己实现（最小集合，按 Sleigh 实际调用路径）：`getVariable` 两个重载 (`globalcontext.hh:128/:135`)、`getRegionForSet` (`:149`)、`getRegionToChangePoint` (`:161`)、`getDefaultValue` 两个重载 (`:168/:175`)、`getContextSize` (`:182`)、`registerVariable` (`:193`)、`getContext` 两个重载 (`:199/:209`)、`getTrackedDefault` (`:214`)、`getTrackedSet` (`:220`)、`createSet` (`:229`)、`encode/decode` (`:234/:239`)、`decodeFromSpec` (`:246`) —— 合计约 **16 个纯虚方法**。非虚便利方法 `setVariableDefault/getDefaultValue/setVariable/getVariable/setContextChangePoint/setContextRegion/setVariableRegion/getTrackedValue` (`:248-256`) 由基类实现，不需重写。

**结论（最小规模）：** 复用 `ContextInternal` 时此接口宿主的额外实现量为 **0**；只需在 `Sleigh(LoadImage*, ContextDatabase*)` 构造时传入一个 `ContextInternal` 实例，并在 `initialize()` 前可选调用 `decodeFromSpec` 装载 `.sla` 携带的 context_data（多数架构不需要，默认值即可解码）。

## §3 DocumentStorage / .sla 装载范围

`Sleigh::initialize(DocumentStorage &store)` 在 `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.cc:531-555`。关键步骤：

1. `store.getTag("sleigh")` 取名为 `"sleigh"` 的 XML 元素（`sleigh.cc:535`），缺失则抛 `LowlevelError("Could not find sleigh tag")` (`:537`)。
2. 取 `el->getContent()` 作为 `.sla` 文件路径，用 `ifstream s(el->getContent(), std::ios_base::binary)` 打开 (`:539`)，失败抛错 (`:541`)。
3. `sla::FormatDecode decoder(this); decoder.ingestStream(s); decode(decoder);` (`:538/:542-544`) 从 `.sla` 二进制格式装载指令集。
4. `discache = new DisassemblyCache(...)` 建立解码缓存 (`:554`)。

`class DocumentStorage` 定义于 `Ghidra/Features/Decompiler/src/decompile/cpp/xml.hh:258`（至 `:291`），构造无需参数（无显式构造函数），关键 API：`parseDocument(istream&)` (`xml.hh:270`)、`openDocument(const string& filename)` (`:278`)、`registerTag(const Element* el)` (`:284`)、`getTag(const string& nm)` (`:290`)。`Document : public Element` 在 `xml.hh:215`。

**结论（怎么把 .sla 路径喂进去）：** 宿主构造一个 `DocumentStorage`，用 `parseDocument()` 解析一段最小 XML（如 `<sleigh>/path/to/x86.sla</sleigh>`）或自行建 `Document`/`Element`，调用 `registerTag` 把该元素以 `"sleigh"` 注册，再把 store 传入 `initialize()`。此路径不需要完整 `.sld` 处理器规范 XML——`.sla` 已包含解码所需的全部表。*(待验证：某些带 context_data 的架构是否需在 store 中同时提供 `<context_data>` 元素。)*

## §4 Emit 回调范围

*(注：回调类实际定义在 `translate.hh`，非 `sleigh.hh`；`sleigh.hh` 只声明使用它们的方法。)*

**`AssemblyEmit`** — `class AssemblyEmit` 在 `Ghidra/Features/Decompiler/src/decompile/cpp/translate.hh:120`（至 `:134`），纯虚回调仅 1 个：
- `virtual void dump(const Address &addr,const string &mnem,const string &body)=0` (`translate.hh:133`) —— `mnem` 即助记符，`body` 为操作数文本。

**`PcodeEmit`** — `class PcodeEmit` 在 `translate.hh:94`（至 `:114`），纯虚回调仅 1 个：
- `virtual void dump(const Address &addr,OpCode opc,VarnodeData *outvar,VarnodeData *vars,int4 isize)=0` (`translate.hh:110`) —— 每条 p-code 指令回调一次，`opc` 为 opcode，`outvar`（可空）为输出 varnode，`vars/isize` 为输入 varnode 数组。非虚 `decodeOp(const Address&, Decoder&)` (`:113`) 由基类提供。

**触发入口：** `Sleigh::printAssembly(AssemblyEmit&, const Address&)` 声明 `sleigh.hh:188`、实现 `sleigh.cc:698`；`Sleigh::oneInstruction(PcodeEmit&, const Address&)` 声明 `sleigh.hh:187`、实现 `sleigh.cc:717`。`Translate` 抽象基类对应纯虚在 `translate.hh:458`。另有 `AddressResolver`（`translate.hh:142-159`，`resolve()` 在 `:158`）仅在分段架构常量寻址时需要，普通扁平地址空间可省。

**结论：** 宿主实现 **2 个类、各 1 个 `dump()` 方法** 即可拿到助记符与完整 p-code；回调体内把 `string`/`OpCode`/`VarnodeData` 编组送回 Java 侧。仓库自带参考实现 `sleighexample.cc`（见 §7）。

## §5 全局初始化范围

各入口的初始化调用对比：

| 入口 | `AttributeId::initialize()` | `ElementId::initialize()` | `CapabilityPoint::initializeAll()` | `_setmode` | SIGSEGV |
|---|---|---|---|---|---|
| `sleighexample.cc:306-307` | ✅ | ✅ | ❌ | ❌ | ❌ |
| `libdecomp.cc:23-25/35-37/47-49` | ✅ | ✅ | ✅ | ❌ | 见下 |
| `ghidra_process.cc:519-524` | ✅ | ✅ | ✅ | ✅ (`:519-520`) | 见下 |

- `AttributeId::initialize()` 定义 `marshal.cc:54`，`ElementId::initialize()` 定义 `marshal.cc:96` —— **批量解码必需**，注册 XML 属性/元素 ID 表，`DocumentStorage.parseDocument()` 与 `.sla` 解码都依赖它们。
- `CapabilityPoint::initializeAll()` 定义 `capability.cc:40` —— `sleighexample.cc` 是纯解码示例，**没有调用它**即可完成汇编与 p-code 输出。结论：**反编译/反编译器能力注册专属，批量解码可省**。
- `_setmode(_fileno(stdin/stdout), _O_BINARY)` (`ghidra_process.cc:519-520`) 仅 Windows 下二进制 stdin/stdout 反编译协议所需 —— 批量解码走内存缓冲区与 Java FFI，**可省**。
- SIGSEGV handler：deompile 进程内为捕获访存异常而设；Sleigh 解码路径本身不依赖它（`sleighexample.cc` 无此逻辑），批量解码**可省**（但值得在 C++ 侧加一个兜底以防异常越过 FFI 边界，属设计阶段取舍）。

**结论（必需/可省）：** 必需 = `AttributeId::initialize()` (`marshal.cc:54`) + `ElementId::initialize()` (`marshal.cc:96`) 两个；可省 = `CapabilityPoint::initializeAll()`、`_setmode`、SIGSEGV handler。仓库自带的独立解码例子 `sleighexample.cc:293-334` 完整演示了这一最小初始化集。

## §6 .cc 编译清单（含量测）

`buildNatives.gradle` 中 sleigh 组件位于 `Ghidra/Features/Decompiler/buildNatives.gradle:156-225`（**注意路径是 Decompiler feature 下，非 `Ghidra/Build/Gradle/`**）。清单（`:177-204`）：

**手写 C++（21 个，`:177-197`）：** `marshal.cc` `:177` · `space.cc` `:178` · `float.cc` `:179` · `address.cc` `:180` · `pcoderaw.cc` `:181` · `translate.cc` `:182` · `opcodes.cc` `:183` · `metatype.cc` `:184` · `globalcontext.cc` `:185` · `sleigh.cc` `:186` · `pcodecompile.cc` `:187` · `sleighbase.cc` `:188` · `slghsymbol.cc` `:189` · `slghpatexpress.cc` `:190` · `slghpattern.cc` `:191` · `semantics.cc` `:192` · `context.cc` `:193` · `slaformat.cc` `:194` · `compression.cc` `:195` · `filemanage.cc` `:196` · `slgh_compile.cc` `:197`

**bison/flex 生成物（4 个，`:201-204`）：** `xml.cc` · `pcodeparse.cc` · `slghparse.cc` · `slghscan.cc`

**C（`:211-216`）：** `Ghidra/Features/Decompiler/src/decompile/zlib/*.c`（配合 `#define LOCAL_ZLIB` (`:221`), `NO_GZIP` (`:222`)）

**行数实测（`Measure-Object -Line`，源目录 `Ghidra/Features/Decompiler/src/decompile/cpp/`）：**

| .cc | 行数 | .cc | 行数 |
|---|---:|---|---:|
| slgh_compile.cc | 3723 | slghparse.cc | 3235 |
| slghscan.cc | 3162 | pcodeparse.cc | 2905 |
| slghsymbol.cc | 2152 | xml.cc | 2003 |
| slghpatexpress.cc | 1391 | marshal.cc | 1168 |
| address.cc | 1024 | translate.cc | 978 |
| semantics.cc | 961 | pcodecompile.cc | 860 |
| slghpattern.cc | 842 | sleigh.cc | 704 |
| space.cc | 620 | float.cc | 586 |
| globalcontext.cc | 547 | slgh_compile.hh→ — | — |
| filemanage.cc | 355 | sleighbase.cc | 342 |
| context.cc | 283 | slaformat.cc | 237 |
| compression.cc | 138 | pcoderaw.cc | 112 |
| metatype.cc | 147 | opcodes.cc | 69 |

**完整 sleigh 组件：25 个 .cc 合计 28,544 行**（+ zlib `*.c` 5,311 行）。

**批量解码最小集 vs 可裁集（依据依赖分析）：**

- **解码必需（建议保留，19 个 .cc，13,268 行）：** `sleigh.cc` · `sleighbase.cc` · `slaformat.cc` · `slghsymbol.cc` · `slghpattern.cc` · `semantics.cc` · `context.cc` · `globalcontext.cc` · `translate.cc` · `address.cc` · `space.cc` · `float.cc` · `pcoderaw.cc` · `opcodes.cc` · `metatype.cc` · `marshal.cc` · `compression.cc` · `filemanage.cc` · `xml.cc`
  - 依据：`slaformat.cc:16` include `slaformat.hh`（`slaformat.hh` 被 `slghpattern.cc:17` include）；`slghpattern.cc:16` include `slghpattern.hh`；`slghsymbol.cc:17` include `sleighbase.hh`；`semantics.cc:16` include `semantics.hh`；`sleigh.cc:16` include `sleigh.hh`。这些文件构成 `.sla` 解码/模式匹配/p-code 语义链。`xml.cc` 为 `DocumentStorage.parseDocument()` 所需（§3）。`compression.cc`/`filemanage.cc` 分别服务 `.sla` 解压与文件打开。
- **编译器专属可裁（6 个 .cc，15,276 行）：** `slgh_compile.cc` (3723) · `slghparse.cc` (3235) · `slghscan.cc` (3162) · `pcodeparse.cc` (2905) · `slghpatexpress.cc` (1391) · `pcodecompile.cc` (860)
  - 依据：`slgh_compile.cc:16` include `slgh_compile.hh`，`slghparse.cc:94` / `slghscan.cc:1150` include `slgh_compile.hh`，`pcodeparse.cc:93` include `pcodeparse.hh`，`slghpatexpress.cc:16` include `slghpatexpress.hh`，`pcodecompile.cc` 实现 `PcodeCompile::*` 方法（`pcodecompile.cc:119` 等）——这些是 `.slaspec → .sla` 编译期路径，`.sla` 已含编译好的 decode 表，独立解码不需要。
  - **注意**：`slghpatexpress.cc`/`slghpattern.cc` 命名相近但角色不同——`slghpattern.cc:17` include `slaformat.hh`（运行期 pattern 匹配），应**保留**；`slghpatexpress.cc` 是编译期表达式树，`可裁`。
  - 裁剪需实际链接验证：可能存在跨文件符号引用（例如 `Sleigh` 构造过程中间接引用编译期对象）需要保留个别文件。

## §7 工作量锚点

综合以上测量，宿主需补的东西按量级：

| 项 | 数量 | 说明 |
|---|---:|---|
| 必须实现的接口类 | **1** | `LoadImage`（`loadimage.hh:73`）；`ContextDatabase` 用现成 `ContextInternal` (`globalcontext.hh:264`) 免实现 |
| `LoadImage` 纯虚方法 | **3** | `loadFill`/`getArchType`/`adjustVma` (`:80/:88/:89`) |
| Emit 回调类 + 方法 | **2 类 × 1 方法** | `AssemblyEmit::dump` (`translate.hh:133`)、`PcodeEmit::dump` (`translate.hh:110`) |
| 全局初始化调用 | **2** | `AttributeId::initialize()` (`marshal.cc:54`) + `ElementId::initialize()` (`marshal.cc:96`) |
| .cc 编译数量 | **~19（最小）~ 25（完整 sleigh 组件）** | 本文 §6；最小 13,268 行 / 完整 28,544 行 (+ zlib 5,311 行) |
| DocumentStorage 装配 | **1 段 XML + 2 次调用** | `parseDocument()` + `registerTag("sleigh")` (`xml.hh:270/:284`)，传 `initialize()` (`sleigh.cc:531`) |
| 参考完整实现 | **1 个现成例子** | `sleighexample.cc:72-99` (LoadImage)、`:107-113/:136-163` (Emit)、`:293-334` (完整 main) |

**一句话量级估计：一个 FFI 宿主 shim 的 C++ 侧约 100-200 行手写胶水代码（`MyLoadImage` ~20 行 + 两个 Emit 类 ~30 行 + 初始化/装配 ~15 行 + FFI 编组 ~50-100 行）；编译 19-25 个 .cc（13k-29k 行库代码）；需实现 3 + 2 = 5 个纯虚方法，跨 3 个接口类。** 相比阶段 1 的 80 .cc 完整解码库，范围缩小到约 1/4 的 .cc 数量、约 1/2 的 C++ 行数，且大量代码可直接复用仓库自带 `sleighexample.cc` 的模式。

**这些事实用于阶段 1 C++ 宿主设计范围界定。**

## 遗留问题

1. **.cc 裁剪需链接验证**：§6 的「可裁 6 个 .cc」基于 include/实现依赖推断，未经实际链接；若 `Sleigh::decode` 间接引用编译期符号，可能需要保留 `slghpatexpress.cc` 或 `pcodecompile.cc`。建议阶段 1 先用完整 25 .cc 链接成功，再逐个剔除验证。
2. **context_data 处理**：带 `<context_data>` 的架构（如 ARM Thumb、MIPS16）是否必须在 `DocumentStorage` 中额外注册处理器规格元素、或调用 `ContextInternal::decodeFromSpec()` (`globalcontext.hh:246`)，尚未针对目标架构逐一确认。`sleighexample.cc:330-331` 用 `setVariableDefault()` 手工设置 `addrsize`/`opsize`。
3. **FFI 边界异常**：SIGSEGV handler 在批量解码中能否省略取决于是否允许 C++ 异常跨 FFI；需在阶段 1 设计时决定 C++ 侧兜底策略（本文仅标为「可省」）。
4. **zlib 依赖**：`.sla` 若经压缩存储需 `compression.cc` + zlib `*.c` (5,311 行)；若预解压 `.sla`，理论上可进一步裁掉，需确认实际 `.sla` 文件编码。
5. **buildNatives.gradle 路径修正**：任务背景给的 `buildNatives.gradle:156-225` 实际位于 `Ghidra/Features/Decompiler/buildNatives.gradle`，本文已使用正确路径。

---

## §8 最大化复用 C++ 源码：增量扩展 stage-1 静态库

> 本小节回应用户「尽量保留和复用 C++ 源码」的要求。结论：以**修改 stage-1 build.bat 的 SRCS 清单**方式扩展为首选，而不是另建独立 sleigh 静态库。

### 8.0 已核实基线（不在本节重复验证）

- stage-1 `SRCS` 80 个 .cc 清单见 `docs/stage1/impl/cpp-ffi/build.bat:29`（pwsh 实测解析：split by 空格 → 80 项，无任何路径参数）。
- sleigh 组件 25 .cc 见 `Ghidra/Features/Decompiler/buildNatives.gradle:177-204`。
- 交集（pwsh 实测）10 个：`marshal.cc · space.cc · float.cc · address.cc · pcoderaw.cc · translate.cc · opcodes.cc · metatype.cc · globalcontext.cc · xml.cc`。
- 差集（解码必需但 stage-1 库缺失）9 个：`sleigh.cc · sleighbase.cc · slghsymbol.cc · slghpattern.cc · semantics.cc · context.cc · slaformat.cc · compression.cc · filemanage.cc`。

### 8.1 方案对比

| 方案 | 操作 | 复用已编译对象 | 链接工作量 | 风险 |
|---|---|---|---|---|
| **A：扩展 stage-1 库 SRCS** | 在 `build.bat:29` 的 `set "SRCS=..."` 末尾追加 9 个 .cc | ✅ 复用已 80 个 obj（增量编译：仅重编新加的 9 个 + ffi_shim） | 不变（单 lib） | 链接器需重新跑一次，但通常秒级 |
| **B：独立 sleigh 静态库** | 新建 `build_sleigh.bat` 编 9 个 .cc 成 `ghidra_sleigh.lib`，Rust 同时给两个 lib | ❌ 9 个 .cc 已编译后，stage-1 那 80 个 .obj 不能复用（不同 lib 需重新打包/路径耦合），且 9 个 .cc 与 stage-1 的 10 个交集文件在各自 lib 各编一次 | Rust 链接命令行要加新 lib 路径 + /WHOLEARCHIVE | 两份 lib 的编译选项必须严格一致（`/GL /MD /Dmain=ghidra_original_main` 等 `build.bat:26` 的 CFLAGS），否则链接器报 C 运行期/CRT 混链 |

**推荐方案 A（扩展 stage-1 库 SRCS）**：理由：(1) stage-1 的 `build.bat` 已经处理 `/WHOLEARCHIVE`、`/Dmain=ghidra_original_main`、`/GL /MD` 等全部 MSVC 兼容项（`build.bat:26`），新加的 9 个 .cc 自动继承同一套 CFLAGS；(2) 复用已编译的 10 个交集 obj，零额外编译；(3) Rust 侧 `cargo:rustc-link-arg=/WHOLEARCHIVE:ghidra_decomp_ffi.lib`（`docs/stage1/impl/rust-decompile/build.rs:35`）只需一个 lib 名，不需要改 build.rs；(4) 链接顺序只有一次 `lib /nologo /OUT:... "%OBJ%\*.obj"`（`build.bat:54`），无跨 lib 解析。

### 8.2 符号/全局初始化/链接冲突风险清单

1. **`Translate` 抽象类已存在（无冲突）**：`translate.hh:448` 的 `virtual int4 oneInstruction(PcodeEmit &emit,const Address &baseaddr) const=0` 是纯虚，`translate.cc` 实现 `Translate::translate` 等方法；`sleigh.cc:717` 的 `Sleigh::oneInstruction(...)` 继承 `Translate` 实现该纯虚。两者签名不同类，链接器不会冲突。
2. **`ContextDatabase` / `ContextInternal` 重复**：`globalcontext.hh:264` 的 `ContextInternal` 已实现 `ContextDatabase`；**stage-1 已编译 `globalcontext.cc`**（见 §6 完整 sleigh 组件未列出，但 stage-1 SRCS 包含 `globalcontext.cc`，交集已确认）。新增的 `context.cc`（sleigh 上下文二进制流）与 `globalcontext.cc` 是**不同类**（`context.cc:16` include `context.hh`，定义 `Context`/`ContextSymbol`；`globalcontext.hh:118` 定义 `ContextDatabase`）。无重定义风险。
3. **`GhidraTranslate` 与 `Sleigh` 共存**：`ghidra_translate.cc:120` 的 `GhidraTranslate::oneInstruction(...)` 是 decompile 子类路径（集成进 `Funcdata`），与 `Sleigh` 是**两条独立解码路径**，同一进程内可并存（`ghidra_decomp.cc` 在 decompile 块走 GhidraTranslate，FFI 批量解码块走 Sleigh）。链接期无符号冲突，但运行期要注意不要同时初始化两个 `Translate` 实例。
4. **`/WHOLEARCHIVE` 行为不变**：`/WHOLEARCHIVE:ghidra_decomp_ffi.lib`（`build.rs:35`）强制把整个 lib 所有 obj 拉入，新加的 9 个 obj 自动被拉入，无需额外 link 指令。
5. **`LOCAL_ZLIB` / `NO_GZIP` 宏**：`buildNatives.gradle:221-222` 对 sleigh 组件定义 `LOCAL_ZLIB` 与 `NO_GZIP`。**stage-1 当前 CFLAGS（`build.bat:26`）没有定义这两个宏**——但 `compression.cc:16` 只 include `compression.hh`，`compression.hh:22-25` 根据 `#ifdef LOCAL_ZLIB` 选择 `#include "../zlib/zlib.h"` 或 `<zlib.h>`。stage-1 已有 `zlib.cc` 在 `SRCS`（`build.bat:29` 第 19 项 `crc32.cc`...实际 zlib 代码需核实），若不定义 `LOCAL_ZLIB` 会走系统 `<zlib.h>`；Windows 上需确认 zlib 头文件可达。**建议**：在 stage-1 的 `SRCS` 扩展同时，把 `LOCAL_ZLIB` 与 `NO_GZIP` 加到 CFLAGS，并把 `src/decompile/zlib/*.c` 也加进 SRCS 列表（参考 `buildNatives.gradle:211-216` 的 `srcDir "src/decompile/zlib"`）。
6. **`pcodeparse.cc` / `slghparse.cc` / `slghscan.cc`**：这三个是 bison/flex 生成的解析器（`pcodeparse.cc:3175` 是 `PcodeParse::PcodeParse(...)`），**解码路径不需要**；保留 stage-1 库不含它们即可。但 `inject_ghidra.cc:17`、`ifacedecomp.cc:20` include `pcodeparse.hh`——若 stage-1 后续要支持注入/反编译，需要这两个文件，与 sleigh 无关。
7. **`ffi_shim.cc` 中的 `ghidra_decomp_init` 路径**：`build.bat:47` 编译 `ffi_shim.cc` 进同一 lib，FFI 调用链不会受 sleigh 新增影响，因为 `ghidra_decomp_init` 走的是 `GhidraArchitecture` 而非 `Sleigh`。新增 9 个 .cc 仅在需要 `Sleigh::initialize` 时由宿主代码显式触发。

### 8.3 推荐增量扩展步骤（复用优先）

1. 在 `docs/stage1/impl/cpp-ffi/build.bat:29` 的 `set "SRCS=...xml.cc"` 末尾追加：`sleigh.cc sleighbase.cc slghsymbol.cc slghpattern.cc semantics.cc context.cc slaformat.cc compression.cc filemanage.cc`（9 个）。
2. 同一 `CFLAGS` 末尾追加 `/DLOCAL_ZLIB /DNO_GZIP`（与 `buildNatives.gradle:221-222` 对齐）。
3. 在 `SRCS` 末尾追加 zlib 源（参考 `buildNatives.gradle:213-214` 的 `srcDir "src/decompile/zlib"` include `"*.c"`；实际文件名以 `Ghidra/Features/Decompiler/src/decompile/zlib/` 目录为准）。
4. 重跑 `build.bat`：`for %%f in (%SRCS%)` 循环（`build.bat:32-44`）增量编译 9 个新 .cc + zlib .c，其余 80 个 obj 保留。
5. `lib /nologo /OUT:"%OUT%\ghidra_decomp_ffi.lib" "%OBJ%\*.obj"`（`build.bat:54`）自动重打包，Rust 侧无需改动。
6. 验证：`dumpbin /linkermember out\ghidra_decomp_ffi.lib | findstr /C:"Sleigh::" /C:"SleighBase::" /C:"slgh::"` 应能匹配到 `Sleigh::oneInstruction`、`SleighBase::translate`、`slghsymbol::` 等符号。

### 8.4 不推荐方案 B 的理由汇总

- 独立 sleigh lib 会让 `cargo:rustc-link-arg` 路径耦合两套 lib 文件名与 `GHIDRA_FFI_LIB_DIR` 环境变量（`docs/stage1/impl/rust-decompile/build.rs` 当前只引用一个 lib）。
- 跨 lib 链接要求两个 lib 的 `/MD`、`/GL`、`/EHsc` 等编译选项**逐字节一致**，否则 MSVC 链接器报 `LNK2038` 或 `LNK4217`。把同一批 .cc 拆到两个 lib 增加维护成本。
- `/WHOLEARCHIVE` 跨两个 lib 时若 lib 名包含路径或特殊字符，cargo link-arg 解析易错。
- 复用度更低：方案 B 无法复用 stage-1 已编译的 10 个交集 obj（需在新 lib 中重复编译或额外链接两者），与「尽量复用 C++ 源码」目标相悖。

**结论：方案 A（扩展 stage-1 build.bat 的 SRCS）是「复用优先」的唯一推荐路径。**