# C5e mapped 闸门改判提案（`check-l1-mem-mapped-zero.ps1`）

- 状态：**已执行**（owner 签字 `docs/programdb/decision-log-da153-slices.md` DA188，2026-12-16，C5 M-DEC-4）。`docs/programdb/tools/check-l1-mem-mapped-zero.ps1` 已按本提案重写；执行读数与退出码见 `CONTRACT.md` §3、`gate/` 下产物。本文保留为签字依据与提案原文，以下「未执行」表述均为提案时点的历史记录。
- 依据：设计 `docs/programdb/design/t1-ls1-c5-mapped-sink-design.md` §4.4（与 §5 M-DEC-4）；裁决登记 `docs/programdb/decision-log-da153-slices.md` DA176（U6「现在」一步的负向闸门）。
- 当前脚本事实（130 行）：
  - 判定式 `:59`：`$pass = ($mapped.Count -eq 0) -and ($unknown.Count -eq 0) -and ($blocks.Count -gt 0)`；
  - mapped 收集 `:48`（block）与 `:54`（source），`subType 0/1`；
  - unknown 口径 `:58`：`$_ -notin 2, 3, 4`；
  - 失败出口 `:117-128`（mapped 出现即 FAIL、unknown FAIL、blocks<=0 FAIL），成功出口 `:129`；
  - `-SelfTest` `:71-91`：clean（subType 4+2）须 PASS、dirty（source subType=0）须 FAIL 且 `MappedSubBlocks -eq 1`；
  - 输出 JSON `:105-114` 当前字段：`corpus, blocks, mappedSubBlocks, observedSubTypes, unknownSubTypes, gatePass, timestamp`。
- 当前实跑（旧语料，`gate/mapped-gate.json`）：`RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`，exit 0。
- 下沉后必然转红的原因：C5 语料含 mapped 行（见同目录 `CONTRACT.md` §2.1：`Sub Memory Blocks` 中 subType 0/1 共 9 行），`:59` 的 `mapped.Count -eq 0` 不再成立。

## 提案五条（对应设计 §4.4 五条）

### 1. 保留两条硬判定（不放宽）

- `unknown subtype` 改为「observed 不在 `{0,1,2,3,4}` → FAIL」：current `:58` 的 `-notin 2,3,4` 改为 `-notin 0,1,2,3,4`（mapped 0/1 从「unknown」中释放，unknown 仍逐项 FAIL，出口仍保留 `:121-124` 语义）。
- 保留 `blocks > 0` 判定（`:59` 末项、`:125-128` 出口不变）。
- 其余失败路径（无法读证据 JSON exit 2 `:96-99`）不变。

### 2. 负向 → 正向能力闸门：mapped 出现时须有 mapped 侧状态与 oracle 对拍一致的证据

把「mapped 出现即 FAIL」改为有条件的正向判定：

- 新增可选参数 `-CrossCheck <json>`（缺省空字符串）：一份对拍证据描述文件（见下「正向证据最小契约」）。
- 判定：
  - `mapped.Count -eq 0`：维持旧行为（负向模式），`gatePass` 仅由 unknown/blocks 决定；
  - `mapped.Count -gt 0`：必须同时满足
    1. `-CrossCheck` 给出且文件可读、JSON 可解析；
    2. 证据 `corpus` 指向本次 `-EvidenceJson` 的同一文件（路径规范化后相等，或 `corpusSha256` 等于本证据文件的 sha256）；
    3. 证据 `mappedSubBlocks` 等于本次观测的 `mapped.Count`（不允许多报/漏报）；
    4. 证据 `compared` 为真，且 `result` 为 `PASS`，且带 `dbSha256`（被验库指纹）——即 Java oracle 摘要 ↔ 无 JVM `dbdump --verify` 已对拍通过（T12 产物，见 `CONTRACT.md` §2.2）；
    5. 证据中的 `schemes`（或行明细摘要）与本次观测的子块 scheme 集合一致。
  - 任一不满足 → FAIL（exit 1），错误信息列出缺哪一项。
- 判定输出 `:117-120` 的 mapped FAIL 分支改为上述逻辑；`:129` 成功行区分 `mode=negative|positive`（见第 4 条）。

### 3. 保留 `-SelfTest` 负控，并新增「mapped 存在但无对拍证据 → FAIL」用例

- 保留 clean（subType 4+2）PASS 与 dirty（source subType 0）FAIL 两个现有断言（`:73-74, 84`）。
- 新增第三例（mapped 存在且提供合法 `-CrossCheck` → PASS）与第四例（mapped 存在、`-CrossCheck` 缺省或 `result != PASS` → FAIL）：
  - `mapped-present-no-evidence` 必须 FAIL；
  - `mapped-present-with-good-evidence` 必须 PASS（防止闸门永久红/形同虚设）；
  - 自检输出同时打印四例结果；任一不符 exit 1。

### 4. 旧语料/新语料分记，`mapped-gate.json` 增 `mode` 字段

- `mapped-gate.json`（`:105-114`）新增字段：
  - `mode`: `"negative"`（mapped=0）或 `"positive"`（mapped>0 且证据一致）；
  - `crossCheck`: 对拍证据路径或 `null`；
  - `crossCheckPass`: `true/false/null`；
  - 其余字段保持向后兼容（`corpus, blocks, mappedSubBlocks, observedSubTypes, unknownSubTypes, gatePass, timestamp` 不改名）。
- 旧语料默认 `docs\programdb\evidence\l1-mem\20261207-filebytes-native-gate\mem-slice-on.json` 仍按 negative 模式记录（当前输出保持 `mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`）；新 mapped 语料须显式传 `-EvidenceJson` 与 `-CrossCheck`，输出写到新证据目录（例如 `docs/programdb/evidence/rust-core/ls1/C5e/gate/mapped-gate.json`），不覆盖旧语料的 `mapped-gate.json`。

### 5. owner 签字要求（DA176 两步裁定）

- 本改判属 DA176「现在一步」口径变更，须 owner 先签字（设计 §5 M-DEC-4）：
  - 签字前：`check-l1-mem-mapped-zero.ps1` 与任何判定结果不得改动；C5 相关提交不得夹带该脚本修改；旧闸门继续按 negative 模式绿；
  - 签字后：按本提案一次改判，同时保留旧语料 negative 结果作为历史证据；
  - 签字落点：`docs/programdb/decision-log-da153-slices.md`（或 owner 指定的决策登记文件）新增判条，注明本提案路径与日期。

## 正向证据最小契约（供 owner 审阅）

`-CrossCheck` 文件由 C5e 证据生成（当前对应 `nojvm/verify.txt` 的摘要化产物，建议文件名 `nojvm/verify.json`），字段建议：

```json
{
  "corpus": "docs/programdb/evidence/rust-core/ls1/C5e/schema.json",
  "corpusSha256": "<sha256 of schema.json>",
  "dbSha256": "508B8883...F68595DE",
  "mappedSubBlocks": 9,
  "schemes": [0, 129, 130, 260, 16383],
  "tables": ["Memory Blocks", "Sub Memory Blocks", "File Bytes"],
  "oracle": "TableDigest (Java)",
  "noujvm": "dbdump --verify",
  "compared": true,
  "result": "PASS"
}
```

注：`mappedSubBlocks` 的值需在实现改判时按 `schema.json` 实际计数（`subBlocks` 中 subType 0/1 的行）；`schemes` 为 `data1` 去重集合（`0/129/130/260/16383`）。该 JSON 本单元尚未生成——若 owner 批准本提案，随闸门改判一并产出，不改脚本前不落盘。

## 提案未做/边界

- 未修改 `check-l1-mem-mapped-zero.ps1`；未改任何证据 JSON 的既有判定结果；未改 `-SelfTest` 现有语义（仅提案新增两例）。
- 未改产品 Java/Rust 语义、未反转任何开关默认值、未改 `.gbf` 布局。
- 实现时预计 `git diff` 仅 `docs/programdb/tools/check-l1-mem-mapped-zero.ps1` 与本提案/证据目录（须在 owner 签字后另行提交，本单元不提交）。

## 执行记录（DA188 后）

- 签字：`docs/programdb/decision-log-da153-slices.md` DA188（C5 M-DEC-4，2026-12-16）批准按本提案执行。
- 脚本改动：`docs/programdb/tools/check-l1-mem-mapped-zero.ps1` 重写（保留硬判定，新增 `-CrossCheck`、`mode=negative|positive`、`crossCheck/crossCheckPass/observedSchemes` 字段、`-SelfTest` 新增 mapped 无证据 FAIL / mapped 有证据 PASS 两例）。详见 `CONTRACT.md` §3.2。
- 证据产出：`gate/corpus-mapped-slice.json`（自 `schema.json` 派生，mapped=9）、`gate/crosscheck-mapped.json`（对拍证据，T12 PASS）、`gate/mapped-gate-negative.json`（旧语料，PASS mode=negative，exit 0）、`gate/mapped-gate-positive.json`（C5e 语料 + `-CrossCheck`，PASS mode=positive，exit 0）、`gate/mapped-gate-positive-nocrosscheck.json`（无证据负控，FAIL，exit 1）、`gate/selftest.txt`（exit 0）。
- 提案中「该 JSON 本单元尚未生成」等表述为提案时点历史；实际已在 `gate/` 落盘。schema 调整说明见 `CONTRACT.md` §5.1。
