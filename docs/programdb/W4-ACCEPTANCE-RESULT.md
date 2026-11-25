# W4 全门禁复验结果（step-0 收口证据）

日期：2026-11-26 ｜ 执行：w4-acceptance subagent（零源码改动，产物全在 `$env:TEMP\w4-acceptance\`）｜ 核验：协调者独立复核 GATE3 + git 状态

## 结论：4/4 PASS

| 门禁 | 裁决 | 关键证据 |
|---|---|---|
| 1 反编译回放 | **PASS** | shipped `decompile.exe` SHA256=9B65C131…EA76CEA7（2,473,472B）先校验后跑；x86 `PASS=31 KNOWN-ND=1 FAIL=0 TIMEOUT=0 TOTAL=32`；ARM `PASS=1/1`（`gate1\{x86,arm}-replay.log`） |
| 2 反汇编 oracle E2E | **PASS** | `PAIRS_PASS=8 PAIRS_FAIL=0 ERR=0 TOTAL=8`，8 对全 Strict=0/Norm=0；**候选侧未设任何 dll/archList 属性**（`backend":"ffi"`、`fallbackCount: 0`）→ 同时构成自动加载的 listing 面证据 |
| 3 内核 smoke | **PASS** | `verify-native.ps1` 全 PASS、`SUMMARY fail=0`、`abi 0x00010000`、`ping rc=0 echo=0x486E`；headless KernelSmoke：`KERNEL_AVAILABLE=true / KERNEL_ABI=0x10000 / KERNEL_PING=0/0x486E` |
| 4 ARM 回退 | **PASS** | 双跑 dump `IDENTICAL_BYTES=True DIFF_LINES=0`（sha BF1572E4…，5 行，add/bx/stmdb/bl/ldmia） |

## AUTOLOAD_PROVEN（固化-2 终证）

- 直接 API 探针（无 -D 无 env）：`getOSFile("ghidra_disasm.dll") => SoftwareModeling\os\win_x86_64\ghidra_disasm.dll isFile=true len=2559488`、`backend.available=true isEnabled=true lastError=null matchesArch(x86:LE:32:default)=true DECISION backendUsedForThisProgram=true`（`%TEMP%\g7-autoload-proj\run4.log`）
- 代码依据：`FfiDisassemblerBackend.java:210` 默认 true、`:223` getOSFile 优先
- GATE2 的零属性候选侧 8/8 与 GATE4 的 ARM 回退恒等共同闭合

## 注意项（进 W5/第 1 步前处理）

1. `G7ProbeScript.java` 带 UTF-8 BOM → headless 编译报 illegal character；现工作树有未提交的 BOM 修复（`M docs/disassembly/tools/G7ProbeScript.java`），待提交。
2. 同属未提交：`native/ghidra-native/build.gradle`（Gradle-9 三项修复：providers.exec / `\$_` 转义 / z3 hash 门禁绕过）+ `docs/programdb/impl/w3-kernel-gradle-report.md` 重写版——W5 第一动作 = 提交。
3. tracked `DB/os/.../ghidra_native.dll`（FF226B1A…）vs gradle 重建（35AF9EEF…）字节不等——按 W2 裁决「契约以功能为准不以字节 SHA 为准」可接受，但 W5 应把 tracked 位重同步或改用构建链产出并记录。
4. step0 设计文档修订记录（§10/§11）此前一轮 subagent 声明后未落盘——重派完成。
5. 已知残留：S5-full（真 gradle 全量构建 zip 含 dll）与发布可复现性属 W5；`hs_err_pid3408.log`（11-24 旧 crash）与本次无关。
