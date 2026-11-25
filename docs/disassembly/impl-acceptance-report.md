# 反汇编块 阶段 1 Wave 3 实现产物验收报告

> 协调者 docs-only（用户 m02449）；本报告只记录验收结论，不改产品代码。
> 日期：2026-11-24　授权：用户 m03247「开始」。

## 1. 范围与结论

Wave 3 三路实现产物全部交付并经协调者核验：**通过（带已知偏差，见 §4）**。三路写入范围互斥，均为文档目录（非 Ghidra 产品代码）：

| 任务 | owner（含补缺） | 产物目录 | 结论 |
|---|---|---|---|
| S7.1 native DLL | `s7-cpp-dll2` | `impl/cpp-dll/` | ✅ DLL 编译链接成功，5/5 导出齐全 |
| S7.2 Java FFM 后端 + 补丁 | `s7-java-ffi2` | `impl/java-ffi/` | ✅ 5 handle 对齐 ABI；交叉核验抓到并修复一处 struct 偏移 bug |
| S7.3 golden 采集/比对工具 | `s7-tools2` | `tools/` | ✅ compare-oracle.ps1 自测 PASS/FAIL 分类正确 |

产品代码零改动核验：`git diff --name-only -- 'Ghidra/**'` 仅返回 2 个**既有**常量传播插桩文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`），反汇编阶段改动为 0。

## 2. 逐项核验

### S7.1 native DLL（`impl/cpp-dll/`）
- 交付：`ghidra_disasm.h`（117 行，冻结 ABI）、`ghidra_disasm_shim.cc`（17,140 B，5 个 `extern "C" GHIDRA_DISASM_API`）、`build.bat`（80 stage-1 源 + SLEIGH 源 + 7 zlib 源 + shim，`/DLOCAL_ZLIB /DNO_GZIP /DGHIDRA_DISASM_EXPORTS`，`cl /LD`）、`README.md`（写实记录）。
- 实测：`out/ghidra_disasm.dll` = **2,554,368 字节**；`dumpbin /exports` 5/5 导出（init/batch_decode/batch_free/shutdown/last_error，ord 1–5 齐全）；编译链接 0 error（仅 `filemanage.cc` 3 处上游 C4267 警告）。
- 构建过程修复记录：LF→CRLF（cmd.exe 吞首字符）、`link.exe`+cl flags → `cl /LD`（LNK1561）、补 `slghpatexpress.cc`（26 个 LNK2001）。均为构建脚本/源清单修正，非 shim 逻辑返工。
- 与设计文档的偏差：解码源实链需 **10 个** SLEIGH .cc（设计写 9 个，补 `slghpatexpress.cc`）；README 已如实记录。

### S7.2 Java FFM 后端（`impl/java-ffi/`）
- 交付：`FfiDisassemblerBackend.java`（728 行）、`SleighLanguage.patch.md`（275 行）、`README.md`（172 行）。临时语法检查文件已删除，目录仅 3 件。
- 5 个 downcall handle：`init`/`batchDecode`/`batchFree`/`shutdown`/`lastError`，与 `batch-abi-freeze.md` §4.1 逐个对应（`FunctionDescriptor.of/.ofVoid` 共 5 处，`Linker.nativeLinker().downcallHandle` 5 处）。
- FFM 实测校正（Java 25.0.5）：`paddingLayout(4)` 对齐 `address_space_id` 后的 8 字节边界（BatchRequest byteSize=80）；`SegmentAllocator.allocateFrom(String)`；`MemorySegment.getString(long)`；native 输出指针用实例 `reinterpret()` + `asSlice()` 读取。
- **交叉核验抓到的 bug（DA9）**：初版 `DecodedInstruction` 偏移表把 `mnemonic`/`flow_type` 对调并按 88 字节 record 读取，与 native 头文件（遵循冻结文档 §3.1）的 `…mnemonic@16, flow_type@24 … sizeof=96` 不一致。已由 s7-java-ffi2 在写入范围内修复（偏移表 123–149 行 + `reinterpret(88)`→`reinterpret(96)`），协调者读回确认逐字段一致。
- patch 覆盖：`SleighLanguage.patch.md` 给出字段区（:104 后）、构造（:113 后）、parse 分派（:388 后 :390 前）的精确插入点；保留 :391-392 Java 构造 + :397-400 `computeIfAbsent` + :411-412 `applyCommits` 原逻辑，保证 hashCode 一致；灰度回滚属性与 archList 白名单齐备。

### S7.3 golden/比对工具（`tools/`）
- 交付：`golden-manifest-disasm.json`、`capture-golden.ps1`、`compare-oracle.ps1`（652 行）、`README.md`（149 行）、`selftest/{golden,candidate,result}.json`。
- `compare-oracle.ps1` 实现 oracle-schema.md §5 的严格字段（length/flowType/flows/status/contextCommitDelta 5 元组/address 对齐/delaySlot/batch 元数据）+ N1–N5 规范化（N1 mnemonic、N2 uint64 hex、N3 seqnum.index 分组重编号、N4 unique 偏移双射 T0..Tn、N5 spaceMap）；逐指令 PASS/FAIL/KNOWN-ND、字段级一致率、`-OutJson`、exit 0/1/2。
- 自测实测：2 条指令、36 字段槽、一致率 97.22%、PASS/FAIL=1/1（N1 多空格判一致、length 2→3 判 FAIL）、exit code=1，均符合预期。

## 3. 决策落盘

- DA7（Java→native 桥 = FFM / native = DLL）已落 `decision-log.md` + `da7-java-native-bridge.md`。
- DA8（golden 架构口径：x86:LE:32:default，PE machine=0x014C 实证；ARM:LE:32:v8）已落盘并同步到 manifest/capture 脚本。
- DA9（DecodedInstruction ABI 偏移修复）已落 `decision-log.md`。

## 4. 已知偏差 / 遗留（不阻塞本轮实现验收，进入 S7.4 集成需处理）

1. **C++ shim 首版简化**（`impl/cpp-dll/README.md` §5/§6）：`flow_type/flows/flow_count` 填 0/NULL/0；`delay_slot_*` 全 0（`is_in_delay_slot` 映 flags.bit0）；`context_deltas` NULL/0；mnemonic 只存 token 不含 body；context words 用全掩码 change point 近似。→ 这些字段的 oracle 维度在 S7.5 验收时会 FAIL，需按 `acceptance-plan.md` 判定是否属首版允许简化或必须补齐。
2. **Sleigh 跨 batch 复用 / loader 栈上生命周期**：README §6 记录，集成时需复核多 batch 调用安全性。
3. **Java 侧 TODO**（`SleighLanguage.patch.md`）：`applyFfiFields(...)` 集成层待实现；跨 `MemBuffer` block 首版 TODO；context words 首版简化；DLL 部署路径 / DllMain / native-access 警告 / session 并发锁待集成验证。
4. **subagent 上下文耗尽模式**：s7-cpp-dll / s7-java-ffi / s7-tools 首轮均耗尽上下文未收束，补缺 agent（s7-*-2）按"先看落盘、只补缺口"教训完成。此模式贯穿 Wave 3，交付质量未受影响但轮次增加。

## 5. 下一步

- S7.4 集成：三路产物合并 → 按 patch 应用（**不改产品代码，产出 patch/说明**）→ 端到端跑通（DLL 加载 → batch_decode → oracle 比对）。
- S7.5 验收：按 `acceptance-plan.md` 8 维 30 条逐条执行；`enabled=false` 二分定位；产出最终 acceptance-report。
- 协调者持续 docs-only。
