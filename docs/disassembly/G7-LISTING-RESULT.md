# G7′′ listing 面实证门禁结果：native 产出真正驱动 Ghidra listing

日期：2026-11-26（Asia/Tokyo）
状态：**门禁通过**。反汇编集成的最终命题——"native 结果驱动 listing 面"——首次获得端到端实证。
背景：G7（见 `G7-GATE-RESULT.md`）证明旧集成结构 no-op；N1 hybrid（DA20）后 listing 面等价性一直未验证。本次以默认开启的 master 构建直接跑 oracle 框架双采集对比。

---

## 1. 实验设置

| 项 | 值 |
|---|---|
| 构建 | 主仓库 `D:\prog\github\ghidra` master，jar 内 SleighLanguage/FfiDisassemblerBackend/FfiBackedInstructionPrototype 均为 N1 终态（含本次 mnemonic token 化修复） |
| 样本 | WinHelloCPP.exe，x86:LE:32:default，-noanalysis |
| golden | `-Dghidra.disassembly.ffiBackend.enabled=false`（纯 Java listing） |
| candidate | `-D...enabled=true -D...archList=x86:LE:32:default -D...dll=docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll`，**走 listing 捕获**（同脚本、同 schema、两侧对称） |
| 采集器 | `docs/disassembly/tools/DisasmOracleCaptureScript.java`（两侧同 hook） |
| 比对器 | `docs/disassembly/tools/compare-oracle.ps1`（规则未动） |
| 证据 | `$env:TEMP\listing-e2e\{golden,candidate}`，8 对 JSON |

关键差异 vs 历史 8/8 基线：历史 candidate 用 emitFfi（直连后端结果序列化）；本次 candidate 完全经 `listing.getInstructionAt()` 读出——即 FfiBackedInstructionPrototype 覆写 getter 的实际产出。

## 2. 结果

```
LISTING-E2E: 8 对 JSON 全 RESULT: PASS
每对: field agree rate 100%, Strict diffs 0, Normalized diffs 0
candidate fallbackCount sum = 0   （无 "FFI requested but backend unavailable"）
```

- 助记符面：token 化修复生效（golden "MOV" == candidate listing "MOV"）。
- p-code 面：listing 输出的 native p-code（seq offset=指令地址、register id、size）与 Java 基线逐字段一致。
- flow/length/fallThrough：一致。

## 3. 结论

1. **切片②反汇编集成的最终成功标准达成**：FFI 默认开启、fallback=0、listing 面（Ghidra 所有消费者的真实视图）与 Java 基线逐字节语义一致。这是 DA16/N1 阶段1/阶段2 链条的收口实证。
2. 本次修复唯一实质改动：`FfiBackedInstructionPrototype` 构造里 nativeMnemonic 取首 token（对齐 `getMnemonicString()` 语义）；旧 7405B class 从未包含该逻辑（18:05 编译自未改源码），jar 内为 7813B 新版。
3. 遗留不变：仅 x86-32 白名单；p-code unique-space 命名等归一化维度未动；ARM/x86-64 白名单仍开放项（DA18/FOLLOW-UPS §2.5）。

## 4. 产物状态

- 修改：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/FfiBackedInstructionPrototype.java`（worktree b1/multi-arch，未提交，待 s17 收口入库）。
- 部署：`build/classes` + `SoftwareModeling.jar`（build/libs 与 e2e-b1 dist 两处）entry 均 7813B、SHA 一致。
- 报告：`docs/disassembly/impl/integration/MNEMONIC-TOKEN-FIX.md`（改动+编译证据）、本文件（门禁裁决）。
