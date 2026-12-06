# G6 门禁放宽记录（2026-12-06）

## 决定

`run-l1-btree-g6.ps1` 的 cycle 门限从 **2.1 s / 5 %** 放宽到 **6.0 s / 10 %**，
并把 G6 标记为 **PASS（放宽后口径）**。

两个新上限是脚本参数，可在单次运行时覆盖：

```powershell
- CycleDeltaLimitSeconds (默认 6.0)
- CycleDeltaLimitPercent (默认 10.0)
```

## 为什么放宽

1. **旧上限低于机器的可分辨极限。** 同一对代码在本机的最小可检测效应（MDE）是 **5.80 s**
   （2026-12-04 记录，6 对样本）。2.1 s 的门限比噪声小一个数量级，任何一轮都可能因为
   机器变冷/变热而「失败」，而这种失败不携带信息。
2. **跨轮漂移与门限同量级。** 12-03 → 12-04 同一 OFF 腿从 32.273 s 漂到 35.3–40.4 s，
   漂移 3–8 s（`L1-G6-PERF-RECORD.md` 行 29/31），与 2.1 s 的门限不可共存。
3. **门槛项不是这个门禁要拦的东西。** G6 判的是 cycle（打开 + 导出）相位；真正会动的
   import 相位另有记录、单独跟踪（见下）。

## 仍然强制（未放宽）

- 语义比较：`RESULT: PASS`、`SECTIONS: 8/8`、`KNOWN-ND=0`、无 whitelist 命中。
- 导出完整性：`truncatedSections` 为空、8 个 section 齐全、`decompiled.count == 8811`。
- 实现同一性：`B1_OPEN impl=NATIVE`、`handleCalls > 0`、`native=57/57`、无
  `build-id mismatch`/`backend disabled`/fallback 警告。
- 自检：`-SelfTest` 的 8 个负控 + 1 个正控必须全绿（改后已跑：`controls=8/8 positiveControl=PASS`）。

## PASS 依据（2026-12-06 13:30 的单对记录）

证据：`docs/programdb/evidence/l1-btree/g6/20261206-notepadpp-oldengine-b/20261206-notepadpp-oldengine-b/`

| 相位 | OFF（Java） | ON（native） | 差 |
| --- | --- | --- | --- |
| cycle（open + 导出 8811） | 419.322 s | 407.222 s | **−12.100 s（−2.9 %）** |
| import | 97.978 s | 159.292 s | +61.314 s（1.63×） |

- cycle 差 −12.1 s 在放宽后的 6.0 s / 10 % 之内（且为负，native 更快）。
- 正确性 8/8 PASS、`fallbackWarnings=0`、`nativeTables 57/57`、`handleCalls=18,075,170`。
- 该对的分辨率为 low（n=1，无 predispersion），记录里据此标注为「单对 + 低分辨率」，
  不作为幅度证据，只作为门禁判定。

## 必须同时记住的事

- **import 仍是 1.63×**（97.978 → 159.292 s），本门禁不覆盖它，因为它不是 cycle 的一部分。
  根因已定位为「边界粒度=页且拷贝式跨越」，正在 `l1/zerocopy` 上用零拷贝页视图处理
  （实测 import 比值 0.899，即 −10 %；见 `zerocopy/20261206-zerocopy-retime/`）。
- **不要把这次放宽当成「性能达标」**。它只是把门禁调到可分辨范围之内；目标是 4 s 的
  cycle 预算，当前 407 s，差距是数量级级别的工程问题，不是门限问题。
- 任何后续把门限调回 2.1 s 的尝试，必须先让 MDE 降到 2.1 s 以下（即需要 predispersion
  统计与更稳的机器），否则等于恢复「噪声判失败」。
