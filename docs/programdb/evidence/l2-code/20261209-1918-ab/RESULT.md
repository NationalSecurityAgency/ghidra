# LS-2 `code` 端到端 OFF/ON A/B — 修后首份可用数字（2026-12-09 19:18）

分支 `l2/code`，语料 `C:\Windows\System32\shell32.dll`（8,306,176 B，
sha256 `896F4AEB5B662316C27D1CBBE11AF16FD9D7CBB8B0C92047DD90E9F20E986CE3`，
mtime 2026-12-09 06:44:50）。`-Rounds 2`，`-SkipBuild`，两腿交替（off/on、on/off）。

## 结论：**PASS**

| 轮 | 腿 | 秒 | active | fallbackWarnings | javaPointReads | nativePointReads | nativeIterationRows |
|---|---|---|---:|---|---:|---:|---:|
| 1 | off | 421.72 | false | 0 | 6,964,325 | 0 | 0 |
| 1 | on | 427.65 | **true** | 0 | 0 | 7,267,102 | 4,170,772 |
| 2 | on | 391.42 | **true** | 0 | 0 | 7,240,715 | 4,170,772 |
| 2 | off | 406.09 | false | 0 | 7,087,665 | 0 | 0 |

- `off_median_seconds=413.905`、`on_median_seconds=409.535` ⇒ **墙钟差 −4.37 s（ON 更快）**。
- 单次读成本差 `−480.6 ns/read`（`per-read-bench.txt`，L1 1168.5 / L2 688.0 ns）。
- 投影预计节省 `7,267,102 × 480.6 ns = 3,492.6 ms`；`projected_over_wall = 0.8`
  （脚本判据 ≤ 3×，且两者同向）⇒ 该层的效应**已被解释**。

## 假绿排除

- 两个 ON 腿 `active=true`、`fallbackWarnings=0`、`javaPointReads=0`
  ⇒ 投影真的接管了全部 code 点读，不是「开关开着但回退」。
- 两个 ON 腿 `ClosedException` 计数 **0**（修前同一语料 12 次并 `Import failed`）。
- 两个 OFF 腿 `nativePointReads=0` ⇒ OFF 腿确为纯 Java 路径。
- 日志里唯一的 `fallback` 字样是 counters 行自身的 `fallbackWarnings=0`（`:657`）。

## 口径边界（必须与数字一起读）

1. **墙钟不是判据，只作上界检查。** 门禁 MDE 5.80 s 与本次 −4.37 s 同量级，
   单看墙钟不能证明加速；能证明的是「读量 × 单次读差」与墙钟同向且量级相符。
2. **两次 OFF 腿的读量不同**（6,964,325 vs 7,087,665，差 1.8%），
   说明全分析本身有顺序敏感（`l2-slice-code.md` §4.1 已知：npp 上 ON 2/8 轮偏离）。
   故此处不主张「稳定 4.37 s」，只主张「无灾难性回归 + 效应量级相符」。
3. **本片的等价判据是 `-noanalysis` 基线**，不是全分析（§4.2）。全分析 A/B 只回答
   「这条路径到底快不快」，不回答「等价不成立」。
4. 语料是 `shell32.dll` 的**当前版本**（8,306,176 B）。同日 04:01 的基线证据用的是
   8,189,472 B 的旧版（mtime 已变），两者数字不可相减。

## 产物

- `summary.txt` — 脚本生成的判读摘要（含上表全部字段）。
- `r{1,2}-{off,on}-run.txt` — 两腿完整 headless 日志。
- `r{1,2}-{off,on}-counters.txt` — `CodeReadCounters` 输出（一行，可机械 diff）。
- `per-read-bench.txt` — 单次读成本基准（来源 `build/tmp-l1-vs-l2-bench.txt`，
  bench 源码 `db.TmpL1VsL2Bench` 已按计划删除）。

## 复跑命令

```powershell
MSYS_NO_PATHCONV=1 cmd.exe /d /c "powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-l2-code-ab.ps1 -Corpus C:\Windows\System32\shell32.dll -Rounds 2 -SkipBuild"
```
