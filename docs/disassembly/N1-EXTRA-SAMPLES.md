# N1 扩充样本回归证据

## 状态

- [x] 骨架已落盘
- [x] 样本 1：WallaceSrc.exe
- [x] 样本 2：WallaceVersion2.exe
- [x] 汇总

## 方法

沿用 P2' 采集方式：主仓库 `analyzeHeadless.bat`，`x86:LE:32:default`，golden `enabled=false` / candidate `enabled=true` + DLL_PATH_PROP + archList，hook 为 `DisasmOracleCaptureScript.java`，逐对运行 `compare-oracle.ps1`。

## 样本结果

- WallaceSrc.exe：golden/candidate JSON 指令数 13/122（各 8 文件）；有效配对 1 对、指令数 1/1；一致率 88.89%（16/18 字段槽）；strictDiff=2（flowType golden=15/cand=5、flows golden=空/cand=0x78600）；fallbackCount=0；PASS/FAIL=FAIL（compare exit=1；另 7 对因采样地址分叉未配对，无 crash）。
- WallaceVersion2.exe：golden/candidate JSON 数 8/8、指令数 13/122；有效配对 1 对（1 指令）；一致率 88.89%（16/18 字段槽）；strictDiff=2（flowType golden=15/cand=5、flows golden=空/cand=0x78600）；fallbackCount=0（两侧）；PASS/FAIL=FAIL（compare exit=1；另 7 对因采样地址分叉未配对），无 crash。

## 汇总

两样本门禁结论一致：均为 FAIL（compare exit=1），但 fallbackCount=0、两侧采集无 crash。唯一可配对记录均暴露同一真实差异：INT3 的 `flowType` golden=15 / candidate=5，`flows` golden=空 / candidate=0x78600。该差异属于 DA11 已记录的 native flow p-code 近似盲区（INT3 terminator），不是 N1 回归，也不是采集失败；样本 1/2 各自另有 7 对文件因采样地址分叉未配对，按采样差异记录。