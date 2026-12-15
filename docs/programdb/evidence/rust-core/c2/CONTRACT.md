# T1 LS-1 C2 薄壳静态扫描门禁（CONTRACT）

依据：`docs/programdb/design/t1-target-spec.md` §4.5（薄壳门禁 1/2/3/4 的精确条文）、`docs/programdb/design/t1-ls1-closeout-spec.md` §1.2 A 类六处 / §4.1 判据 / §7 唯一新增门禁、§9.2 Q1=a（DA186）。本证据目录沿用既有 `docs/programdb/evidence/rust-core/<单元>/CONTRACT.md` 写法；本单元为 C2（产品回退路径处置）。日期：2026-12-16（Asia/Tokyo）。

## 1. 交付与范围

本轮**只新增工具与证据**，未改任何产品 Java/Rust 代码、开关默认、`.gbf`、ABI；未做 git commit（由 lead 统一提交）。

| 文件 | 作用 |
|---|---|
| `docs/programdb/tools/check-thin-shell.ps1` | 薄壳静态扫描门禁；PowerShell，UTF-8，无外部依赖 |
| `docs/programdb/tools/thin-shell-exemptions.md` | 本轮 C2 回退通道登记与豁免表（唯一豁免输入） |
| `docs/programdb/evidence/rust-core/c2/logs/thin-shell-scan.log` | 本树真实复跑明细（未豁免命中前 250 条 + 汇总 + 登记行） |
| `docs/programdb/evidence/rust-core/c2/CONTRACT.md` | 本证据文件（工具用法、口径、基线、复跑命令、取舍） |

扫描集合固定为 4 个 LS-1 内存原生 proxy/壳层源文件（相对仓库根）：

1. `Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem\MemoryMapDB.java`
2. `Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem\MemoryBlockDB.java`
3. `Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem\MemoryMapDBAdapterV3.java`
4. `Ghidra\Framework\DB\src\main\java\db\NativeMemoryView.java`

其中 `NativeMemoryView.java` 角色标记为编组工具（marshalling-tool），其余三个标记为 shell-proxy；角色标记用于证据展示，当前规则不因角色自动豁免任何命中（§5 限制）。脚本先掩掉注释与字符串体再按行判据扫描，避免注释误报；表名字符串单独保留用于 R4。

## 2. 扫描口径（对齐 §4.5 条文）

规则 ID 与 §4.5 条文对应（`check-thin-shell.ps1 -ListRules` 可打印）：

| 规则 | 条文 | 机械口径 |
|---|---|---|
| R1 | §4.5-2 语义分支（空值与错误码分支除外） | `if` / `else if` / `switch` / 三元条件；仅纯空值检查（`== null`、`!= null`）、错误码/原生有效性标志、边界/范围比较视为允许；其余条件报命中 |
| R2 | §4.5-2 循环（纯编组循环除外） | `for` / `while` / `do` 循环头；本基线不自动区分纯编组循环，全部报出，由登记行或人工复核判定 |
| R3 | §4.5-2 对 `db.*` 内部实现的引用 | `db.<Type>` 限定名、`import db.<Type>`、`import db.*`；通配符 import 按命中保留（无法静态解析具体类型，见 §5） |
| R4 | §4.5-2 表名/字段名常量 | `*_COL` / `*_TABLE` / `*_SCHEMA` / 含 `_NAME` / `_FIELD` / `_KEY` 的字段常量；字符串字面量 `"Memory Blocks"` 等表名 |
| R5 | §4.5-2 跨方法的可变状态 | 非 `final` 类级字段（`private volatile boolean ...`、`private long ...` 等） |
| R6 | §4.5-3 新增缓存/策略类 | `class` / `interface` / `enum` / `record` 名含 `Cache` / `Policy` / `Strategy` |
| R7 | §4.5-4 / §4.6.4 显式失败而非静默回退；配合 §9.2 Q1=a | `*Java` 回退方法名（`getBytesJava`）、原生路由/失效标志（`getBlockDBNative`、`tryNativeStructure`、`canRouteWriteToNative`、`native*Unusable`、`nativeFaultCode`、`gn_mem_*` 等）、原生方法内 `return false/null/-1` |

§4.5-1 允许的形态（参数编组、空值/边界检查、一次 FFI 调用、错误码→异常映射、返回拆箱、句柄记账）本身不产生命中；R1 的允许条件表落实其中的空值/边界/错误码分支例外。R6 是 §4.5-3 的独立条文，不是 §4.5-2 五项之一，故单列。

豁免规则：每个命中逐条匹配 `docs/programdb/tools/thin-shell-exemptions.md` 的表行（文件 basename + 方法/`field:` 符号 + 规则，首条命中行生效）。表中每行强制包含 C2 通道落点、终态归属、解除条件，缺任一列脚本 exit 2。未命中任何登记的 hit 记为 unexempted，脚本 exit 1（FAIL）；本轮不把任何未登记命中静默放行。

## 3. 工具用法与退出码

仓库根执行（Windows PowerShell 5.1+，无需外部依赖）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\check-thin-shell.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\check-thin-shell.ps1 `
  -ReportPath docs\programdb\evidence\rust-core\c2\logs\thin-shell-scan.log
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\check-thin-shell.ps1 -ListRules
```

可选参数：`-Root <repo>`（默认由脚本所在路径向上三级解析）、`-Exemptions <path>`（默认 `docs\programdb\tools\thin-shell-exemptions.md`）。退出码：**0 = PASS**（无未豁免命中，§4.5 门禁对扫描集合通过）；**1 = FAIL**（存在未豁免命中，C2 基线仍开放）；**2 = 工具错误**（源文件/登记表缺失、登记行三要素不全等）。`-ReportPath` 输出 UTF-8（无 BOM）明细报告；父任务指定的路径为 `docs\programdb\evidence\rust-core\c2\logs\thin-shell-scan.log`。

报告字段：`SUMMARY total/exempted/unexempted/files/registerEntries/staleEntries`、`BY_RULE`、`BY_FILE`、各登记行命中数（`EXEMPTIONS USED`）、stale 登记行、未豁免命中明细（前 250 条，含 file:line/owner/rule/evidence/源码行）、全部 `REGISTER` 行、末行 `RESULT PASS/FAIL`。

## 4. 当前基线（本树真实复跑，2026-12-16）

复跑命令：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\check-thin-shell.ps1 `
  -ReportPath docs\programdb\evidence\rust-core\c2\logs\thin-shell-scan.log
```

实际输出摘要（exit **1 = FAIL**，这是当前树预期的基线结果，不是工具故障）：

```text
SUMMARY total=743 exempted=157 unexempted=586 files=4 registerEntries=5 staleEntries=0
BY_RULE R1=252 R2=81 R3=89 R4=44 R5=51 R7=226
BY_FILE MemoryBlockDB.java=210 MemoryMapDB.java=289 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=198
RESULT FAIL: 586 unexempted thin-shell hit(s); C2 baseline remains open (no silent exemption).
```

- 命中总数：**743**（每命中按规则计，单行可命中多规则）。
- 登记豁免：**157**，分属 5 个登记行（覆盖收口单 §1.2 A 类五行代码回退通道：`getBytesJava` / `tryNativeStructure` false / `getBlockDBNative` 交回 Java / 结构操作 Java oracle / 写路由 Java 分发）；stale 登记行 **0**。
- 未豁免基线：**586**，分布在 4 个文件；报告保存前 250 条明细与总数，其余以 `... N more hits omitted` 明示，未偷偷丢弃。
- 规则分布：R1=252 / R2=81 / R3=89 / R4=44 / R5=51 / R6=0 / R7=226。
- 文件分布：MemoryMapDB.java=289 / NativeMemoryView.java=198 / MemoryBlockDB.java=210 / MemoryMapDBAdapterV3.java=46。

当前登记行命中数（来自报告的 `EXEMPTIONS USED`）：

| 登记行 | 命中数 | 覆盖的回退点 |
|---|---:|---|
| C2-01 | 25 | `getBytesJava` 逐块 Java 读回退（MemoryMapDB.java:1821/1840）与读失效标志 |
| C2-02 | 45 | `tryNativeStructure` false 分支（MemoryMapDB.java:499-551） |
| C2-03 | 21 | `getBlockDBNative` 交回 Java（MemoryMapDB.java:809/843）与代次字段 |
| C2-04 | 31 | 五个结构操作 Java oracle（MemoryBlockDB.java:1273/1309/1354/1389/1425） |
| C2-05 | 35 | 写路由 Java 分发（MemoryBlockDB.java:835/869/1187/1216）与失效标志 |

每行的 C2 通道落点、终态归属（`C2 下沉内核，Q1=a，DA186`）、解除条件逐字见 `docs/programdb/tools/thin-shell-exemptions.md`。C2-01..C2-05 是豁免表全部条目；V3 适配器和 NativeMemoryView 的命中**未**登记豁免，全部留在 586 的 FAIL 基线里。

「六处」口径说明：收口单 §1.2 A 类共六行——上列五行代码回退通道（本表 C2-01..C2-05），加第六行 `MemoryMapDB.java:278` 的 `ghidra.db.nativeMem.enabled` 默认 `"false"`。第六行是配置默认值而非薄壳代码形态，本轮任务明确「不要改开关默认」，故不列入豁免表；其相关命中（`nativeMemSwitchText`/`nativeMemSwitchOn` 字段、`sampleNativeMemSwitch` 分支等）保留在未豁免基线中。

## 5. 当前状态与遗留限制

1. **门禁未关闭（预期）**：当前产品源码尚含 §1.2 A 类六处回退通道和大量既有壳内语义，586 个未豁免命中即基线；按 §4.1 判据，C2 处置（回退下沉内核）完成并清理基线后才能转 PASS。本轮交付的是可机械复跑的门禁与基线证据，不宣称 C2 已完成。
2. **源码扫描为主**：§4.5-4 允许字节码或源码。当前未把 `javap` 作为依赖：构建产物不一定就绪，源码足以识别 §4.5-2 的语义分支/循环/`db.*`/表名常量/可变字段与 §4.6.4 的显式失败形态。可选交叉核验（非门禁依赖）：`javap -p -c -classpath <build-classes> ghidra.program.database.mem.MemoryMapDB`，核对编译后方法体无源码未覆盖的隐藏分支；结果不纳入本基线数字。
3. **纯编组循环未自动识别**：R2 将所有 `for/while/do` 报出；§4.5-2 的「纯编组循环除外」目前靠登记行/人工判定，没有自动区分。这是保守策略（宁可多报，不静默放行）。
4. **`import db.*` 未做类型解析**：R3 报出通配符 import 本身，但不展开到具体 `db.*` 类型使用；未使用的通配 import 也可能误报。态度同上：未登记即 FAIL。
5. **登记行是符号级而非逐行**：豁免按方法/`field:` 符号匹配，覆盖该方法/字段范围内的全部规则命中；若某方法内新增语义分支也会被同一登记行覆盖，故解除条件要求「删除回退/字段后复扫无此符号命中」，并需在 C2 评审时复核登记行敏感度。
6. **角色不自动豁免**：即便标记为编组工具，`NativeMemoryView.java` 的命中仍计入基线；§4.6.2 的编组工具类角色确认后应另立证据并调整口径，不在此轮静默处理。
7. **重跑生成器 diff 为空**（§4.6-3）属于 proxy 生成工具链的门禁，未在本脚本实现，留给生成器工具链单元；本脚本只覆盖 §4.5-4 的薄壳静态扫描 + 豁免表。

## 6. 证据索引

- `docs/programdb/tools/check-thin-shell.ps1`（新脚本；用法见头部注释与 `-ListRules`）
- `docs/programdb/tools/thin-shell-exemptions.md`（5 条 C2 登记行；每行含落点/归属/解除条件）
- `docs/programdb/evidence/rust-core/c2/logs/thin-shell-scan.log`（本树真实运行明细；末行 RESULT FAIL）
- 本文件：`docs/programdb/evidence/rust-core/c2/CONTRACT.md`

未改：产品 Java/Rust 代码、开关默认、`.gbf`、ABI；未 git commit。
