# C++ 宿主与构建设计（Ghidra 反汇编 FFI 后端，阶段1）

> 状态：设计稿，供阶段1实现与验收。标注「已冻结」的条目来自上游决策（DA1/DA2/DA3 与任务硬约束），不在此重开讨论；标注「建议」的条目留给实现方选择。

## 1. 目标与边界
本节说明本文要解决的设计问题与不重复的工作。占位：借鉴 cpp-host-scope 的范围测量结论，但不重做测量。

本文目标：为阶段1「Ghidra 反汇编 FFI 后端」给出 C++ 宿主与构建的可实现设计，覆盖对象图、快照取字节、Emit 收集、初始化与 `.sla` 装载、增量构建、验收点。设计依据 `docs/disassembly/design/cpp-host-scope.md`（范围测量）与 `docs/disassembly/scope-summary.md` §5/§6（宿主细节与清单），并受上游决策 DA1/DA2/DA3 约束。

边界声明（不重做）：`cpp-host-scope.md` 已完成范围测量——最小集是 `LoadImage`（3 个纯虚）+ `PcodeEmit`/`AssemblyEmit`（各 1 个 `dump()`）+ 2 个全局初始化 + `DocumentStorage` 注册 `"sleigh"` tag，`ContextInternal` 免实现（`cpp-host-scope.md:7`、`:124-129`）；19 个解码必需 .cc、6 个编译器专属 .cc 可裁（`:111-116`），手写胶水约 100-200 行（`:132`）。本文直接采用这些结论，不再复核行数、include 链或接口清单。若阶段1实现中发现范围结论不成立，记录到 §7，不在此重测。

**已冻结**（任务硬约束）：最大化复用 C++、扩展 stage-1 `ghidra_decomp_ffi.lib`、快照取字节、最小初始化、沿用 stage-1 工具链。**建议**：§5 的 Sleigh 实例缓存策略、§7 的 delay-slot 处理与风险缓解，均可由阶段1实现方调整但需记录。

## 2. C++ 宿主对象图
本节描述宿主对象、生命周期与所有权。占位：handle → Sleigh + LoadImage + ContextInternal + PcodeEmit/AssemblyEmit + DocumentStorage。

文字对象图（箭头 = 持有/引用，标注所有权）：

```
Extern "C" opaque handle (GhidraDecompSession 风格，沿用 stage-1 init/run/shutdown)
  ├─ owns: SleighCache { languageId -> LanguageRuntime }        （进程级或 handle 级，见 §5 建议）
  │    └─ LanguageRuntime owns:
  │         ├─ Sleigh              （由 .sla initialize 而来；解码主力，线程约束见 §7）
  │         ├─ ContextInternal     （实现 ContextDatabase；随 LanguageRuntime 生命周期）
  │         └─ DocumentStorage     （仅 initialize 期用；可销毁或随 runtime 保留）
  ├─ per-batch: SnapshotLoadImage  （DA3 push 快照：const uint8_t* + size + baseAddr，无反向回调）
  │    └─ 引用 Java 传入字节，不拥有；仅 batch 调用期间有效
  └─ per-instruction: BatchEmitSink implements PcodeEmit + AssemblyEmit
       └─ 引用 batch 输出缓冲区，不拥有；每条指令复用/清空收集状态
```

要点：

- `Sleigh` 构造需要 `LoadImage*` 与 `ContextDatabase*`；`LoadImage` 是快照视图，不等于语言；`ContextInternal` 复用现成实现（`globalcontext.hh:264`），额外实现量为 0（`cpp-host-scope.md:33`、`:124`）。
- `Sleigh::initialize(DocumentStorage&)` 期间读取 `"sleigh"` tag 并装载 `.sla`（`sleigh.cc:531-555`）；`DocumentStorage` 装配参考 `sleighexample.cc:318-325`。
- 生命周期顺序（建议）：进程/句柄初始化时做全局 XML ID 初始化（§5）→ 按语言懒建 `LanguageRuntime` → 每次 batch 构造 `SnapshotLoadImage`（绑定 Java 快照指针）→ 每条指令重置 `BatchEmitSink` → batch 结束释放快照引用 → `shutdown` 释放 cache 与全部 runtime。
- `BatchEmitSink` 必须不持有跨 batch 指针；输出内存所有权在 batch 输出结构（Java 侧或 FFI 分配，由 ABI 决定）。首版不做 `native → Java` 回调（DA3 已冻结）。

## 3. LoadImage 快照实现
本节描述 LoadImage 三个纯虚方法与快照边界处理。占位：对齐 sleighexample.cc:85-99。

**已冻结（DA3）**：取字节 = Java push 快照；`LoadImage` 从 Java 传入的 `const uint8_t*` 连续字节读，不做 native→Java 回调。直接复用 `sleighexample.cc:85-99` 的 `MyLoadImage::loadFill` 读法。

接口来源：`LoadImage` 定义于 `loadimage.hh:73`，三个纯虚为 `loadFill(:80)` / `getArchType(:88)` / `adjustVma(:89)`（`cpp-host-scope.md:11-25`）。建议实现 `SnapshotLoadImage : public LoadImage`：

- 成员（不拥有）：`const uint8_t* data`、`int4 length`、`uintb baseaddr`，构造时一次性绑定，生命周期仅限一次 batch 调用（§2）。
- `loadFill(uint1* ptr, int4 size, const Address& addr)`：照 `sleighexample.cc:85-99` 逐字节计算 `start = addr.getOffset()`、`curoff = start + i`、`max = baseaddr + (length-1)`；窗口内 `ptr[i] = data[curoff - baseaddr]`，窗口外 `ptr[i] = 0`（`:92-98`）。窗口外填 0 而非报错是范例既有语义，避免解码器偶发 over-read 越界崩溃；若 ABI 能给出精确 `[start,end)`，可选择性把越界记为 status 警告（**建议**，非冻结）。
- `getArchType() const`：返回标识字符串；范例返回 `"myload"`（`:79`），实际可用语言 id 或 `"snapshot"`。该值仅作标识，不驱动字节读取。
- `adjustVma(long adjust)`：空实现（`:80`），批量解码无重定位需求。
- 边界/整数安全（**建议**）：`addr.getOffset()` 与 `baseaddr` 均为 `uintb`；做减法前确认 `curoff >= baseaddr && curoff <= max`，并且 `diff < length`；`size` 为 `int4`，循环用 `int4 i`，避免把负 size 传入导致越写。`const uint8_t*` 只读，不修改 Java 快照内存；batch 返回前不得留存指针。

与 ABI 的关系：一次 batch 输入应带 `(baseAddr, byteCount, const uint8_t* snapshot)`；Sleigh 用同一 `SnapshotLoadImage` 服务该区间全部指令。若 Java 侧一次只 push 连续 block（DA3），不同 block 各自构造新 snapshot view；这正是批量而非逐指令回调的前提（`cpp-sleigh-ffi.md:43-52`）。

## 4. Emit 回调与指令输出填充
本节描述 Emit 回调如何把 PcodeOpRaw 收进 batch 输出。占位：Varnode 空间映射与 PCODE_MAX=75。

接口与入口（已冻结事实）：`PcodeEmit::dump(const Address&,OpCode,VarnodeData*,VarnodeData*,int4)` 在 `translate.hh:110`，`AssemblyEmit::dump(const Address&,const string&,const string&)` 在 `:133`（**在 translate.hh，非 sleigh.hh**）；触发入口 `Sleigh::printAssembly` (`sleigh.cc:698`，`emit.dump` 在 `:712`) 与 `Sleigh::oneInstruction` (`sleigh.cc:717`)。范例输出器见 `sleighexample.cc:107-113`（assembly）与 `:136-163`（p-code）。

设计（建议）：

- `BatchEmitSink` 同时实现两个接口，内部保存指向当前 batch 中「当前指令输出槽」的指针。每条指令开始时先 `printAssembly`（拿 mnemonic/body → `length` 由返回值给出，`sleigh.cc:713-714`），再 `oneInstruction`（拿 p-code），然后提交一条 batch 输出记录；下一条指令重置 sink 状态。
- `AssemblyEmit::dump`：把 `mnem` 拷入输出槽的 `mnemonic` 字段，`body` 按 ABI 约定保留为操作数文本（若 Java 消费端仅要长度/助记符，可只拷 mnemonic）。注意 `addr` 是机器指令地址，不是 p-code 序号。
- `PcodeEmit::dump`：每回调一次是一条 p-code op；用 `opc` 映射到 ABI 的 opcode 编号，`addr`+序号组成 SeqNum（对齐 `PcodeOpRaw` 的 `seq`/`opcode`/`out`/`in` 结构，`pcoderaw.hh:123-127`）。`outvar == nullptr` 表示无输出（`sleighexample.cc:152-155`），`vars[0..isize-1]` 依序为输入。把每条 op 追加入当前指令的 p-code 数组；batch 输出结构里每条指令带 `pcodeCount + pcode[]`。
- **Varnode 空间映射**：`VarnodeData = {AddrSpace* space, uintb offset, uint4 size}` (`pcoderaw.hh:35-38`)。转成 ABI 三元组时，`space->getName()` → 空间名/空间 id（Java `AddressSpace` 名需一一对应），`offset` → 地址偏移，`size` → 字节数。对常量空间，偏移即常量值；对寄存器/内存空间，名字必须让 Java 侧能重建等价 Varnode。范例 `print_vardata` (`sleighexample.cc:141-147`) 展示了同一 trio 的取法。
- **容量上限**：Java `PcodeOp.PCODE_MAX=75`（`scope-summary.md:32`，`PcodeOp.java:138`），C++ 侧不保证单指令 p-code 条数天然低于此值。建议在 sink 内设 `PCODE_MAX=75` 硬上限：超过时本条指令标记 `status = PCODE_OVERFLOW` 并停止追加（或按 ABI 决定截断/整批失败），不得写越界。该策略需与 Java 消费端对齐（**未决**，见 §7）。
- 若首版 p-code 不纳入输出（`scope-summary.md:32` 标为遗留），本节的 `PcodeEmit` 可先做空收集但仍需实现接口；建议首版即收集，因为这是选择 C++ 后端的核心价值之一（`cpp-sleigh-ffi.md:68`）。

## 5. 全局初始化与 .sla 装载
本节描述初始化顺序、.sla 路径来源与实例缓存。占位：AttributeId/ElementId 与 DocumentStorage。

初始化（已冻结）：仅调用 `AttributeId::initialize()`（`marshal.cc:54`）与 `ElementId::initialize()`（`marshal.cc:96`），顺序如 `sleighexample.cc:306-307`；省 `CapabilityPoint::initializeAll()`、`_setmode`、SIGSEGV handler（`cpp-host-scope.md:72-77`）。建议在句柄 init 中做一次且仅一次（幂等保护由实现方确保）。

.sla 装载流程（已冻结事实）：`Sleigh::initialize(DocumentStorage&)` (`sleigh.cc:531-555`) 执行 `store.getTag("sleigh")` (`:535`) → 取 `el->getContent()` 作为路径 → `ifstream(..., binary)` 打开 (`:539`) → `sla::FormatDecode` 读入并 `decode()` (`:538,544`) → 建 `DisassemblyCache` (`:554`)。`DocumentStorage` 装配照 `sleighexample.cc:318-325`：解析 `<sleigh>/path/to/<lang>.sla</sleigh>` 最小 XML，`parseDocument()` → `getRoot()` → `registerTag(root)` → `initialize(store)`。无需完整 `.sld`，但带 `context_data` 的架构可能需要额外元素（`cpp-host-scope.md:46` 遗留项）。`ContextInternal` 随 `Sleigh` 构造传入（`:315,:319`），context 默认值可用 `setVariableDefault("addrsize"/"opsize",...)`（`:330-331`）。

**语言实例缓存策略（建议）**：约 150 个 `.sla` 文件，建议 **按语言 id 懒建并缓存一个 `LanguageRuntime`（内含一个 `Sleigh` + `ContextInternal` + 已装载解码表）**，键为 ABI 传入的语言/`languageId`。理由：`Sleigh::initialize` 装载 `.sla` + 建 `DisassemblyCache` 成本高且重复装载无收益；`DisassemblyCache` 按地址缓存 ParserContext，只有实例存活才有效（`cpp-sleigh-ffi.md:48`）。若同一 batch 跨语言，按语言分别取实例。缓存挂在哪一层（进程级 vs 句柄级）由 ABI 决定：若 stage-1 风格句柄可多次 init，建议进程级单例缓存以跨句柄复用；线程约束见 §7。

**两种缓存不冲突（关键澄清）**：此处「每语言一个 `Sleigh` 实例缓存」是 **native 解码引擎缓存**（减少 `.sla` 装载、保留 `DisassemblyCache`），键 = 语言 id；Java 侧 `SleighLanguage.instructProtoMap`（`SleighLanguage.java:95/193/397-400`，`scope-summary.md:25`）缓存的是 **`SleighInstructionPrototype` 对象**（键 = 指令字节/上下文），并要求 FFI 结果包装成同 hashCode 的 proto 走原 `computeIfAbsent`。二者位于不同层级、不同键、不同目的，互不替代：native 缓存让解码快，Java 缓存让对象复用与语义透明。首版建议两者都保留。

## 6. 构建增量方案
本节描述 build.bat 的增量改动与链接参数同步。占位：9 个 .cc + zlib + /WHOLEARCHIVE。

**已冻结（DA2）**：扩展现有 `docs/stage1/impl/cpp-ffi/build.bat` 的 `SRCS`，复用 80 个已编译 object；否决独立 sleigh lib。stage-1 的 80 源与 sleigh 25 源交集 10 个（marshal/space/float/address/pcoderaw/translate/opcodes/metatype/globalcontext/xml）已在库内，缺的正是下列 9 个（`cpp-host-scope.md:152-155`、`:164`）。

精确 diff 描述（改的是 stage-1 build 脚本，不是产品代码；本文只记录设计，不实施）：

1. `docs/stage1/impl/cpp-ffi/build.bat:26` 的 `CFLAGS` 末尾追加 ` /DLOCAL_ZLIB /DNO_GZIP`，其余 `/nologo /EHsc /W3 /O2 /Oy /GL /MD /Dmain=ghidra_original_main /I"%CPP%" /c` 保持原样。理由：`compression.hh:22-25` 依 `LOCAL_ZLIB` 选 `../zlib/zlib.h` 或系统 `<zlib.h>`；Gradle sleigh 组件同样定义这两个宏（`buildNatives.gradle:221-222`），而 stage-1 CFLAGS 原缺（`cpp-host-scope.md:172`）。
2. `build.bat:29` 的 `set "SRCS=...xml.cc"` 末尾追加 9 个：`sleigh.cc sleighbase.cc slghsymbol.cc slghpattern.cc semantics.cc context.cc slaformat.cc compression.cc filemanage.cc`。不要加入 6 个编译器专属 .cc（`slgh_compile/slghparse/slghscan/pcodeparse/slghpatexpress/pcodecompile`，`cpp-host-scope.md:113`）。
3. zlib：按 `buildNatives.gradle:211-216` 把 `Ghidra/Features/Decompiler/src/decompile/zlib/*.c` 纳入编译循环（`:32-44` 同构，路径换为 `%CPP%\zlib\%%f`，可补 `/I"%CPP%\zlib"`）。实测该目录有 7 个 `.c`：`adler32.c deflate.c inffast.c inflate.c inftrees.c trees.c zutil.c`。stage-1 SRCS 已含 `crc32.cc`（`build.bat:29`）而 zlib 目录无 `crc32.c`，无重复定义风险。
4. shim：`build.bat:46-51` 继续只编一个 `ffi_shim.cc`；batch decode 的 extern "C" 导出追加到同一 shim/同一 lib，不新建第二份库。`lib /nologo /OUT:... "%OBJ%\*.obj"`（`:54`）不变；`:61` 的 `dumpbin /linkermember` 验证需补上新增 batch 导出名。
5. 增量数量：新增 object = 9（.cc）+ 7（.c）= **16 个**；总 obj 从当前 81（80 + `ffi_shim.obj`，`build.bat:6-7,53`）变为 **97**；仅这 16 个（及改动的 shim）需重编，其余 80 个 obj 复用。

工具链与 Rust 边界（已冻结）：`/GL`（`build.bat:26`）对应 Rust `docs/stage1/impl/rust-decompile/build.rs:39` 的 `/LTCG`；`build.rs:35` 已有 `cargo:rustc-link-arg=/WHOLEARCHIVE:ghidra_decomp_ffi.lib`。只要库名/路径不变，**build.rs 与 link-arg 零改动**，这也是否决独立 sleigh lib 的关键理由（独立库会引入第二组 `/WHOLEARCHIVE` 与跨库 CRT 一致性风险，`cpp-host-scope.md:162,188`）。零改动的边界仅限构建链接：新增 batch 函数本身要进 shim/头文件；Java/JNI 或 Rust 转发层是否增加调用点属于 ABI/挂载点设计，不是本增量方案的一部分。若未来改库名，必须同步 `build.rs:35` 的 link-arg 并重新验证 `/WHOLEARCHIVE`（stage-1 曾因漏抽全局注册 object 而出问题，`cpp-sleigh-ffi.md:59`）。

## 7. 未决项与验收检查点
本节列出未决项、风险与验收清单。占位：delay-slot、性能/内存风险、缓存层级关系。

未决项 / need-decision（阶段1实现前拍板，本文不代替决策）：

1. **delay-slot 在 C++ 侧怎么处理**（最大未决）：Java 侧经 grep 核实有 7 处 `parse(..., true)` delay-slot 调用点（`Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`；详见 `batch-abi-freeze.md` §6.1，初稿的「8 处」已修正）；C++ `Sleigh::initialize` 已按 `maxdelayslotbytes > 1` 把 DisassemblyCache 参数调为 8/256（`sleigh.cc:548-553`），引擎侧支持，但 FFI batch 是否把 delay-slot 指令纳入同一条输出、`delaySlotByteCount`/`delaySlot` 字段如何填（ABI 字段已列于 `scope-summary.md:31`）、Java 7 处是否首版走 FFI，均未冻结。建议：首版 batch 连续覆盖 delay-slot 字节并在每条记录填 `delaySlotByteCount`，7 处 Java 调用点随 `flags.bit0` 走 FFI、错误时逐条回退 Java（与 `batch-abi-freeze.md` §6.3 建议一致），待 oracle 通过后再定稿。
2. **p-code 首版范围与 PCODE_MAX 溢出语义**：首版是否输出 p-code（`scope-summary.md:32` 标遗留）以及超过 75 条时截断/失败/分块，需与 Java 消费端一次性定死（§4）。
3. **context 初始值传播**：ABI 输入带 `(addr,space,num,mask,value)` 五元组（`scope-summary.md:33`），C++ 侧写入 `ContextInternal` 的时机、batch 结束回读 `contextCommitDelta` 的一致性，以及带 `context_data` 架构是否需额外 XML 元素（`cpp-host-scope.md:46`），待目标架构验证。
4. **over-read 字节数**：DA3 接受「需 over-read 足够字节覆盖变长指令 + delay slot」（`decision-log.md:46`），具体冗余量由调用方与 ABI 约定（建议按 block 尾部多 push 若干字节；窗口外填 0 语义见 §3）。
5. **缓存挂接层级**：§5 建议每语言一个 `Sleigh` 实例缓存，但是进程级还是句柄级、并发访问策略（见下）需结合最终 ABI 的线程模型决定。
6. **SIGSEGV 兜底**：批量解码可省 handler（`cpp-host-scope.md:75`），但异常越过 FFI 边界的风险需在 shim 层以 `last_error` 捕获（建议，非冻结）。

风险 / 性能与内存：

- 每语言一个 `Sleigh` 常驻 ≈ 150 份解码表 + `DisassemblyCache`，内存可能显著；建议懒建 + 按最近使用淘汰（LRU/上限可配置），首次命中加载成本由批量调用摊薄。该建议不改动 `instructProtoMap`，两者层级不同（§5）。
- `Sleigh` 内部的 `DisassemblyCache`/`ContextCache` 未证明线程安全；建议同语言实例串行或加锁，batch 内用不同语言实例可并行（待验证）。这与 DA3「native 持不可变快照」的线程安全优势并不矛盾，但快照不能补偿共享 `Sleigh` 的可变缓存。
- `/WHOLEARCHIVE` 会把全部（含新 9+7）object 拉入最终二进制，体积增大；这是 stage-1 既有取舍（`cpp-sleigh-ffi.md:59`）。新增 16 个 obj 的体积/启动开销需实测（`decision-log.md` DA2 胶水预算仅估行数，不估体积）。

验收检查点（阶段1结束时逐项核）：

1. 构建：扩展后的 `build.bat` 在 MSVC 下成功产出同一 `ghidra_decomp_ffi.lib`；80 个原 obj 未重编（可从编译日志计数确认仅 16 新 obj + shim）；`dumpbin /linkermember` 能看到 batch decode 导出（§6）。
2. 链接：Rust `build.rs` 零改动；`/WHOLEARCHIVE:ghidra_decomp_ffi.lib` + `/LTCG` 链接通过且解码入口可调用。
3. 引擎：一次 batch 对 x86-64/ARM 各语言，从 `<sleigh>` 注册的 `.sla` 成功 `Sleigh::initialize`；`AttributeId`/`ElementId` 初始化后无 XML ID 缺失错误；`ContextInternal` 默认值按架构设置。
4. 取字节：`SnapshotLoadImage` 三纯虚齐全；窗口外读返回 0 且不越界；调用返回后 native 不保留 `const uint8_t*`。
5. 输出：`printAssembly`/`oneInstruction` 分别经两个 emit 填出 length/mnemonic/p-code；Varnode 三元组映射与 Java 侧等价；`PCODE_MAX=75` 上限有明确 status 语义。
6. oracle：proto 字段级对比 length/mnemonic/flowType/pcode/delaySlotByteCnt/contextCommitDelta（DA1-Q4，`decision-log.md:20`）；FFI 包装成同 hashCode 的 `SleighInstructionPrototype` 走原 `instructProtoMap`（`scope-summary.md:25`）。
7. 缓存：同一语言连续两次 batch 不重复 `.sla` 装载（可日志验证）；native 每语言缓存与 Java proto 缓存并存且互不干扰。
8. 文档边界：阶段1不得改动 `Ghidra/**`、`docs/stage1/**`、其它 design 文件；本文为 docs-only 产物，构建脚本改动属实现阶段另行授权。
