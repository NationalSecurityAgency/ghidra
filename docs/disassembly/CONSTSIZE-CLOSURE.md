# const-size 单点修复（方案1）收尾报告

日期：2026-11-25
关联：计划 `docs/superpowers/plans/2026-11-25-const-size-fix.md`、设计 `docs/superpowers/specs/2026-11-25-const-size-fix-design.md`、builder check `docs/superpowers/specs/2026-11-25-const-size-fix-review.md`
状态：**方案1 失败并已回退；x86-32 恢复 DA22 全绿基线；根因记为 P1 遗留**

## 1. 目标与结论

方案1 目标：修掉 B1 多架构验证暴露的 `pcode const varnode size 8(golden) vs 4(candidate)` 差异，然后按分架构梯度把 x86-64/ARM 加入默认 FFI 白名单。

**结论：方案1 不成立，已回退。** const varnode 宽度是**架构/模板相关**的，不存在单一的"正确宽度"：
- x86-32 golden 期望 **4**；
- x86-64 / ARM 部分常量 golden 期望 **8**；
- C++ native `raw_size` 在所有架构都发 8（把 spacebase const 当 64 位），**不是权威值**；
- Java SLEIGH 按模板声明 `vntpl.getSize().fix(walker)` 发射宽度（`PcodeEmit.java:438`），才是 golden 的来源。

任何"无脑 raw_size" 或 "无脑 4" 的单点修改都会破坏另一个架构。正确修复需要按架构 + const offset + 模板语义推导宽度，超出本方案范围。

## 2. 执行轨迹（TDD）

| 任务 | 结果 | 证据 |
|---|---|---|
| T1 step0 探针钉死 C++ raw_size | G0=MIXED(1,8)，实质 8；确认 native 对 POP/stmdb spacebase const 发 8 | `CONSTSIZE-PROBE-RESULT.md`；CSPROBE 样本 `opc=1 mnem=POP RBP i=0 spaceIdx=0 offset=0x0 size=8` |
| T2 放宽 shim 收窄（`shim_spacebase_const_size` 改为无条件 `return raw_size`） | 编译/导出 OK | DLL 2,557,952B / mtime 20:33:08 / 5 导出 |
| T3 x86-64 回归 | **PASS 3/3**，const-size 8vs4 归零 | `$env:TEMP\constsize-x64-regress`，compare pass=3 fail=0 err=0 |
| T4 ARM 回归 | const-size 归零，但残留独立 flows 差异，**不能加白名单** | `$env:TEMP\constsize-arm-regress`，pass=1 fail=4；4 FAIL 全 `flows: golden="0x0" cand=(空)`（BL 目标），属独立 flow 目标解析问题 |
| x86-32 回归（计划外补充门禁） | **FAIL 1/8**（7 个 FAIL） | `$env:TEMP\constsize-x86-regress`；全部 `Normalized diffs=5`，`pcode[N] in=(const,0x1a1,4)` golden vs `(...,8)` candidate @ 0x401002/6/a/d/10 |

**关键教训**：x86-64/ARM 的单点 PASS 是假象——const-size 修好了这两个架构，却破坏了原本全绿的 x86-32。若不做 x86-32 补充门禁就会带着回归收尾。这说明**跨架构单点修改必须以全部已启用架构的回归为门禁**，不能只看目标架构。

## 3. 回退（收尾动作）

- s10-abi-fix 于 2026-11-25 20:57 回退 `ghidra_disasm_shim.cc:186-194`：
  ```
  static uint4 shim_spacebase_const_size(const InstrTmp* in, OpCode opc, uint4 raw_size) {
    if (opc == CPUI_LOAD && shim_mnemonic_is_return_variant(in->mnemonic))
      return raw_size;   // RET 变体保留原生指针宽度
    return 4;            // 其余回到方案1前基线
  }
  ```
  known-AddrSpace 校验段（`:241-266`）与 `shim_mnemonic_is_return_variant`（`:170-184`）保持不动。
- 探针块 `CSPROBE/CONSTSIZE_PROBE/constsize` 全部删除（grep 命中 0）。
- DLL 重建 = **2,559,488B / mtime 2026-11-25 20:57:56** / dumpbin 5 导出齐全（batch_decode/batch_free/init/last_error/shutdown）。
- `CONSTSIZE-PROBE.md` 追加「回退收尾」段，记录失败原因、回退基线、产物、复验责任。

## 4. x86-32 回退后复验（协调者独立核验）

主仓库 headless（WinHelloCPP.exe，x86:LE:32:default）：golden `enabled=false` / candidate `enabled=true` + DLL 绝对路径 + `archList=x86:LE:32:default`，各 8 JSON，两侧不同 GUID projRoot。

- GOLD_EXIT=0 / GOLD_JSON=8；CAND_EXIT=0 / CAND_JSON=8；HS_ERR=0。
- compare-oracle.ps1 逐对：**REVERT pass=8 fail=0 err=0 total=8**；每对 Strict diffs=0 / Normalized diffs=0；PASS 条数 8/7/6/5/4/3/2/1、0 FAIL。
- 产物：`$env:TEMP\constsize-x86-revert\{golden,candidate,results}`。

**结论：回退后 x86-32 恢复 DA22 全绿基线。const-size 方案1 收尾完成。**

## 5. 遗留（转 P1，留未来）

| 遗留 | 优先级 | 说明 |
|---|---|---|
| const 宽度架构相关 | **P1** | 需按架构 + const offset + SLEIGH 模板语义推导宽度；x86-32=4、x86-64/ARM 部分=8；native `raw_size` 不是权威。修复须以**全部已启用架构回归**为门禁 |
| ARM flows BL 目标缺失 | **P1** | ARM 4 个 FAIL：`flows: golden="0x0" cand=(空)`，独立 flow 目标解析问题；ARM 因此不能加入默认白名单（会把错误引用写进 listing） |
| x86-64 已具备加入白名单条件 | 记录 | const-size 已归零、3/3 PASS；但需 s17 改 Java 默认 archList 并做四门禁回归后才能启用，本轮未改 |

## 6. 产品边界

- `git diff --name-only -- 'Ghidra/**'` 全程仅 2 个既有 CP 插桩文件（`ConstantPropagationAnalyzer.java`、`SymbolicPropogator.java`）；本方案未改 Ghidra 产品源码。
- 所有 native 改动在 worktree `D:\prog\github\ghidra-e2e-b1`（分支 `b1/multi-arch`）的 `docs/disassembly/impl/cpp-dll/`。
- 未改 ABI（`ghidra_disasm.h`）、未改 `compare-oracle.ps1` 规则、未改 Java FFI 后端语义。
