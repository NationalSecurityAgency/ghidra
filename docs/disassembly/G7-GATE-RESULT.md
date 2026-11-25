# G7 实证门禁结果：native 真的跑了，但产出被丢弃（no-op 确认）

日期：2026-11-25
状态：**门禁执行完毕**，结论明确
背景：s13+s14 的 FFI 集成编译通过，但结构性审查发现 native 结果 `r` 只被 `applyFfiFields` 校验、指令字段仍全由 Java `cacheInfo` 填充。G7 用「可证伪实验」判定 native 是否真的进入执行路径并影响产出。设计见 `g7-gate-design.md`。

---

## 1. 两个命题与判据

| 命题 | 判据 | 结果 |
|---|---|---|
| P1：native 在 Ghidra 进程内真被调用且成功 | `native_ok_calls > 0` | ✅ **成立**：`native_ok_calls=96785` |
| P2：native 分支对最终指令产出有可观测影响 | dump A ≠ dump B | ❌ **不成立**：dump A == dump B（完全相同） |

**结论：native 确实在 Ghidra 进程内大量执行（96,785 次成功解码），但打开/关闭它对最终反汇编结果零影响——功能 no-op 被实证确认。**

## 2. 实验设置

- 样本：`WinHelloCPP.exe`（x86:LE:32:default，13859 条指令）
- launcher：主仓库 `analyzeHeadless.bat`（worktree launcher 缺编译产物不可用）
- 同一个 FFI-enabled 构建（探针 class 注入运行时 `SoftwareModeling.jar`）
- 唯一变量：**Run A 无 `-Dg7.forceFallback`；Run B 有 `-Dg7.forceFallback=true`**（`SleighLanguage.parse` 的 FFI 分支入口多一个开关条件，B 完全绕过 FFI 分支走纯 Java）

### Run A5（native on）

```
[G7-PROBE] native_ok_calls=96785 forceFallback=false ffiEnabledProp=true
           instructions=13859
[G7-PROBE] ctor.ffiEnabled=true ctor.backendLoaded=true parse.branchEntered=17486
[G7-PROBE] parse.rNull=<unset> rNotOk=<unset> rOk=17486 exception=<unset>
[G7-PROBE] load.result=available=true lastError=null isEnabled=true archMatch=true x86
```

### Run B5（forceFallback=true）

```
[G7-PROBE] native_ok_calls=<unset> forceFallback=true ffiEnabledProp=true
           instructions=13859
[G7-PROBE] ctor.ffiEnabled=true ctor.backendLoaded=true parse.branchEntered=<unset>
[G7-PROBE] parse.rNull=<unset> rNotOk=<unset> rOk=<unset> exception=<unset>
[G7-PROBE] load.result=available=true lastError=null isEnabled=true archMatch=true x86
```

两 run 都成功（EXITCODE=0，无 hs_err）。B5 的 `native_ok_calls=<unset>` + `parse.branchEntered=<unset>` 证明 forceFallback 确实关掉了 FFI 分支（后端仍加载、arch 仍匹配，只是 parse 不进分支）。

### 产出比对

```
A5(native on):  lines=13859 sha=A9D7EDB9C7617F76E5B81DA254F59B933F7C654D0A26EB72B88AD3C70DEE2286
B5(fallback):   lines=13859 sha=A9D7EDB9C7617F76E5B81DA254F59B933F7C654D0A26EB72B88AD3C70DEE2286
IDENTICAL_BYTES=True   DIFF_LINES=0
```

dump 内容 = 每条 listing 指令 `address|mnemonic|length|toString()`，是 `SleighLanguage.parse` 产物的直接反映。

## 3. 过程中发现并修复的真实 bug（G7 的前置条件）

诊断探针第一轮（A3）显示所有属性 `<unset>`，进一步追查发现两层问题：

1. **运行时 classpath 是 jar 不是 build/classes**：主仓库从 `build/libs/SoftwareModeling.jar`（和 dist 副本）加载，部署到 `build/classes/...` 的散装 class 从未生效。 jar 内 `SleighLanguage.class` 55,035 B = 无 FFI 的旧版。→ 把探针 class 注入两个 jar 后属性开始生效。
2. **`matchesArch` 逻辑 bug（s13/s14 原始代码，非探针引入）**：`FfiDisassemblerBackend.java:343-354` 取 archList 条目冒号前前缀（`x86`）去和完整 `archId`（`x86:LE:32:default`）做 `equalsIgnoreCase` → 永远 false。诊断证据：`archMatch=false archId=x86:LE:32:default list=x86:LE:32:default`（两者相同却 false）。→ 修复为完整匹配 + 前缀兼容 `archId.equalsIgnoreCase(trimmed) || archId.toLowerCase().startsWith(lang.toLowerCase() + ":")` 后，`archMatch=true x86`，native 才开始跑（A5）。

**关键**：A/B dump 的对比是在 A5（matchesArch 已修、native 真跑了 96,785 次）与 B5（同一构建、仅 forceFallback 绕过分支）之间做的，因此 no-op 结论有效——不是"native 没跑导致的假等价"。

## 4. 定性

- `SleighLanguage.parse` 的 FFI 分支（`SleighLanguage.java:425-472`）：native 解码 → `applyFfiFields` 仅校验（throw-only，6 条）→ 仍用 Java `new SleighInstructionPrototype(...)` + `cacheInfo(buf, context, true)` 填全部字段 → Java `computeIfAbsent` + `applyCommits`。`r` 从不写入 proto。
- `SleighInstructionPrototype.java:417-427` 的 hashCode "Trust entirely in hash" 由 buf 内容算，两条分支必然产出同一 proto。
- 因此 **native 是纯开销**：每条指令多一次 FFM 调用 + context 导出（含反射）+ native 解码，结果丢弃。性能净负。

## 5. 结论与建议

- **不要**把当前集成标为"完成"。它是"进程内 FFI 链路打通 + 生产环境差分校验器"，不是"native 接管解码"。
- 已实证的能力：classloader 加载 FFI 后端、FFM 调用 DLL、Ghidra 进程内导出真实 context（x86 首字 `0x05000000`）、传真实 `.sla`——这些是旁路 oracle 验证不到的。
- 真正让 native 生效需选：N1 混合模式（native 产 p-code，其余 Java）/ N2 逻辑 port（DA1 已否决）/ N3 保持校验模式并如实定名。
- 附带产出：`matchesArch` bug 是真实缺陷，即便走 N3 也应保留该修复（否则后端永不可用）。

## 6. 产物与状态

- 证据：dump A5/B5、runA5/B5.log 在 `$env:TEMP\g7-gate\`。
- 探针：worktree 分支 `b1/multi-arch` 的产品代码改动（G7 计数器、forceFallback 开关、诊断属性、matchesArch 修复）；`docs/disassembly/tools/G7ProbeScript.java`；`docs/disassembly/impl/java-ffi/G7-PROBE-BUILD.md`。
- 主仓库产品源码始终零改动；改动只在 worktree + ignored 构建产物（jar/class）。
- 下一步：按用户决策回退临时探针（保留 matchesArch 修复），或转 N1/N3。
