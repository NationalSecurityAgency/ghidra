# DisasmOracleCaptureScript — 使用说明

端到端验证的 oracle 导出 hook。作为 GhidraScript 在 `analyzeHeadless -postScript` 下运行，对同一批地址导出逐指令 JSON，供 `compare-oracle.ps1` 字段级比对。

## 原理

- **不落地产品代码 patch**：`SleighLanguage.patch.md` 里的 `applyFfiFields` 仍是 TODO，直接 patch 会让 FFI 分支总 fallback。因此本 hook 绕开 `SleighLanguage`，直接并排调用两条解码路径：
  - golden（`FFI enabled=false`）：`currentProgram.getListing().getInstructionAt(addr)` 的 Java 解码结果。
  - candidate（`FFI enabled=true`）：`FfiDisassemblerBackend.decodeOne(buf, null, false, archId, slaPath)` 的 native 解码结果。
- 两条路径使用**同一份内存字节快照**（`Memory.getBytes(addr, 64)`），`bytesSha256` 用同一算法，`compare-oracle.ps1` 据此配对 golden/candidate。

## 参数（analyzeHeadless -postScript 之后）

| 参数 | 说明 | 默认 |
|---|---|---|
| `-archId <id>` | 架构 id，如 `x86:LE:32:default` | 由 `currentProgram.getLanguage().getLanguageID()` 推断 |
| `-jsonDir <dir>` | JSON 输出目录（必填） | — |
| `-sla <path>` | FFI 后端用的 `.sla` 绝对路径 | 按 archId 自动推断，见下表 |

自动映射（`resolveSla`，仅 candidate/FFI 路径使用；golden 不使用 `.sla`）：

| archId 前缀 | `.sla` |
|---|---|
| `x86:LE:64` | `Ghidra/Processors/x86/data/languages/x86-64.sla` |
| `x86:LE:32` | `Ghidra/Processors/x86/data/languages/x86.sla` |
| `ARM` | `Ghidra/Processors/ARM/data/languages/ARM8_le.sla` |
| `MIPS:LE:32` | `Ghidra/Processors/MIPS/data/languages/mips32le.sla` |

不支持的 archId 会直接抛 `IllegalArgumentException`（不静默 fallback 到 x86.sla）。
| `-count <n>` | 采样地址数（从每个 execute block 起点每 16 字节取一个） | 8 |

输出文件：`<label>+<start>+<end>+<sha12>.json`，golden/candidate 用不同 `-jsonDir`。

## 运行（主仓库 dev 模式）

FFI 后端 class 需已在 `Ghidra/Framework/SoftwareModeling/build/classes/java/main/ghidra/app/plugin/processors/sleigh/`（见 `../impl/java-ffi/E2E-BUILD.md`）。DLL 路径：`../impl/cpp-dll/out/ghidra_disasm.dll`。

```powershell
# golden（FFI 关闭）
$env:GHIDRA_HEADLESS_JAVA_OPTIONS = '-Dghidra.disassembly.ffiBackend.enabled=false -Xmx4G'
& analyzeHeadless.bat <proj> Golden -import <binary> `
   -scriptPath docs/disassembly/tools -postScript DisasmOracleCaptureScript.java `
   -archId x86:LE:32:default -jsonDir <out>\golden -count 8

# candidate（FFI 开启）
$env:GHIDRA_HEADLESS_JAVA_OPTIONS = '-Dghidra.disassembly.ffiBackend.enabled=true -Dghidra.disassembly.ffiBackend.dll=<dll绝对路径> -Dghidra.disassembly.ffiBackend.archList=x86:LE:32:default -Xmx4G'
& analyzeHeadless.bat <proj> Candidate -import <binary> `
   -scriptPath docs/disassembly/tools -postScript DisasmOracleCaptureScript.java `
   -archId x86:LE:32:default -jsonDir <out>\candidate -count 8
```

## 字段对齐（compare-oracle.ps1）

- 顶层：`schemaVersion`/`recordKind`/`backend`/`archId`/`slaPath`/`addressSpaceId`/`start`/`end`/`bytesBaseAddr`/`bytesLen`/`bytesHex`/`bytesSha256`/`initialContextWords`/`contextWordCount`/`flags`/`sourceLabel`/`determinism`/`spaceMap`/`opcodeMap`/`fallbackCount`/`instructions`。
- 严格比对批元数据：`archId`/`bytesSha256`/`determinism`/`fallbackCount`/`bytesLen`/`flags`/`schemaVersion`（compare-oracle.ps1:459）——golden/candidate 必须一致。注意 `fallbackCount` 当前 golden=0，candidate 若 decodeOne 返回 null 会递增，可能导致 batch 级 FAIL；这是**真实信号**，不是 bug。
- 每条指令：`index`/`address`/`length`/`mnemonic`/`flowType`/`flows`/`delaySlot`(4字段)/`fallThrough`/`pcode`/`contextCommitDelta`(5元组)/`status`(`code`+`name`+`message`)。
- pcode varnode 的 `space`：Java 侧用 Ghidra 地址空间名（如 `ram`/`register`），FFI 侧用 `s<spaceId>`，通过顶层 `spaceMap`（N5 规范化）对齐；本 hook 暂用空 `spaceMap`，因此 space 名称不一致会被判 FAIL——这是待解决项，不是脚本错误。

## 已知限制

- context words 首版简化（两边都传 0）；`contextCommitDelta` 两边都为空数组（shim 保守填 0/NULL，Java 路径本 hook 也留空），因此这一维度会"一致"但不是真实验证。
- delay_slot：Java 路径用 `Instruction.isInDelaySlot()`，FFI 用结果字段；x86-32 样本无 delay slot，两边都 false。
- 跨 memory block 的字节快照不支持（首版单 block，over-read 16 字节边界）。
- `fallThrough==address+length` 不变量由 compare-oracle.ps1:324-343 强制校验。
- hook 不在 headless 里做 `_JAVA_OPTIONS` 设置；FFM 的 `SymbolLookup.libraryLookup` 无需 `--enable-native-access`（实测 restricted-method warning 不阻塞）。

## 编译校验

```powershell
# 用 E2E-BUILD.md 里的 classpath 构造法，javac -cp $cp -d <tmp> DisasmOracleCaptureScript.java
# 已验证 JAVAC_EXIT=0（JDK 25.0.5）
```
