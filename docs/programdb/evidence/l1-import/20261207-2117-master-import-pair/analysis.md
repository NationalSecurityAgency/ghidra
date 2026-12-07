# 2026-12-07 21:17 — master 上 import 相位 ON/OFF 复测

## 问的是什么

12-06 的门禁记录写着 import 相位 OFF 97.978 s → ON 159.292 s（+61.314 s，1.63×），但那次测量发生在 `l1/zerocopy` 与 `C1` 合入之前。这份证据回答一个更窄的问题：**在当前 master 上，native 表引擎建库是不是还明显比 Java 慢**。

因此测的是 import 相位（`-import <语料> -noanalysis -deleteProject`），不含分析、导出与打开相位——那两段主要由 Java 侧的分析与反编译决定，不是存储引擎能改变的。

## 怎么测的

- 同一份 jar（`master`，`:DB:jar :SoftwareModeling:jar` 现构建），唯一的差别是运行时开关：
  - OFF：`-Dghidra.db.nativeTable.enabled=false -Dghidra.db.nativeMem.enabled=false`
  - ON：两个开关都为 `true`
  - 两档共用 `-Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true`
- 语料 `C:\Program Files\Notepad++\notepad++.exe`，8,546,288 B。
- 6 对，交错顺序（第 1、3、5 对 off→on，第 2、4、6 对 on→off），每腿全新项目目录，计的是整次 headless 调用的墙钟（JVM 启动在内，与门禁同口径）。
- 脚本 `docs/programdb/tools/run-l1-import-pair.ps1`；转录见同目录 `p*-run.txt`。

## 结果

| 对 | 顺序 | OFF (s) | ON (s) | ON−OFF (s) |
|---|---|---|---|---|
| 1 | off→on | 47.83 | 53.03 | +5.20 |
| 2 | on→off | 47.70 | 62.03 | +14.33 |
| 3 | off→on | 47.72 | 51.11 | +3.39 |
| 4 | on→off | 47.08 | 52.00 | +4.92 |
| 5 | off→on | 46.94 | 50.49 | +3.55 |
| 6 | on→off | 48.62 | 51.44 | +2.82 |

- 中位：OFF 47.71 s / ON 51.72 s，**比值 1.0840（+4.01 s）**。
- 6 对**方向全部为正**（ON 更慢），没有一对翻转。
- 成对差值的均值 +5.70 s（受第 2 对的 62.03 s 单点离群拉高），去掉该点后均值 +3.98 s、中位 +4.24 s。
- 与门禁那次（+61.3 s）相比，同一台机器上的量级差了一个数量级；但两者的绝对时长也不同（本次 OFF ≈ 48 s，门禁那次 OFF ≈ 98 s），说明两次测的不是同样多的工作量，**不能直接相减**。

## 一个必须先排除的假绿

ON 腿如果其实没路由到内核，那「ON ≈ OFF」就毫无意义。本次用临时插桩验证过：在 `Table.selectStorage()` 之后加一行 `Msg.debug(this, "L1 route " + getName() + " -> " + (nativeStorage != null ? "NATIVE" : "JAVA"))`，跑一对后统计——

- ON 腿：**1084 条 `-> NATIVE`、176 条 `-> JAVA`**（共 1260 次表打开）；
- OFF 腿：1260 条全部 `-> JAVA`。

插桩已 `git checkout --` 复原，未入库。所以 ON 腿确实把绝大多数表交给了内核，+4 s 是真实开销，不是假绿。

## 判读

1. **import 相位的 1.63× 在 master 上不复现。** 现在的中位开销是 +4.0 s（+8.4%），6/6 同号。
2. 门禁那次的 1.63× 与本次的 +8.4%不能互相否定：两者的 OFF 基线相差一倍（98 s vs 48 s），说明驱动脚本那次做的事情更多（或机器状态不同）。要判定「门禁口径下 import 是否仍慢一倍」，必须在门禁那个 harness 里复测，不能用本证据替代。
3. 本轮结论只覆盖 import 相位：open/export 相位仍以 12-06 的 −12.1 s 为准。
4. 一处仍需记住的偏差：`-noanalysis` 建库并不等于门禁里的「import」；本证据的价值是给出**同一 harness 内、方向一致的偏差估计**，不是给门禁数字打补丁。

## 复现

```powershell
cd D:\prog\github\ghidra
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-l1-import-pair.ps1 -Pairs 6
```

脚本自动写 `runs.txt` / `timing.json` / `command.txt` / `p*-run.txt`，并在 ON 腿没出现 `L1 native table ACTIVE`、或 OFF 腿出现了它时直接报错。
