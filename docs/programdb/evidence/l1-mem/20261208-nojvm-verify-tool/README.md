# `dbdump --verify`：把无 JVM 读库证据从人眼比对变成一条命令

日期：2026-12-08
关联：DA82（LS-3 M1/M2 完成）、`l2-slice-memory-design.md` §11.10 债务⑤、计划 `docs/superpowers/plans/2026-12-08-m3-nojvm-evidence-tool.md`

## 目的

阶段 A 的每一片 M3 都要证明「这张表的行能脱离 JVM 读出来」。过去这条证据是
`run-e-java-tabledigest.txt`（Java `TableDigest.java` 打印）与
`run-d-nojvm-digest.txt`（`dbdump --digest` 打印）两份文件**人眼比对**——昂贵、易错，
且历史上有过「空表对空表」的假绿。本次把比对固化进 Rust 工具：`dbdump <db> --verify <oracle>`，
PASS/FAIL + exit code，人只看一行结果。

## 工具链

- `native_reader.rs`：`parse_oracle_digest`（解析 Java 的 `DIGEST` 行）、`compare_digest`
  （逐表比 count/keyfnv/bodyfnv）、`VerifyReport`（PASS/FAIL 行）。纯函数，11 个单测。
- `dbdump --verify <oracle.txt>`：读 oracle、对库算摘要、打印结果、FAIL 时 `exit 1`。
- `docs/programdb/tools/verify-nojvm-read.ps1`：薄包装，可选先用 `analyzeHeadless` +
  `TableDigest.java` 生成 oracle，再调 `dbdump --verify`，落证据，透传 exit code。

### 防假绿规则（写进单测与实现）

- oracle 为空 / 文件不存在 → FAIL（不静默跳过）。
- `missing=1` / `error="..."` 行 → 解析即拒绝。
- 表名重复 → 拒绝。
- 表在库里不存在或读不了 → FAIL。
- **count=0 的表 → FAIL**（历史假绿：`File Bytes` 空对空曾看起来像通过）。
- hex 按 `u64` 比较，`Long.toHexString` 不补零（`abc` 与 `0abc` 相等，正确）。
- `dbdump: ` 进度行被跳过（用户 `2>&1` 混入 oracle 时不会误判为坏行）。

## 端到端验证（真实符号域库）

oracle 来源：`20261208-symbol-xread/run-e-java-tabledigest.txt`，Java 引擎跑
`TableDigest.java 'Symbols,Label History'` 的真实输出（`TableDigest.java:83`）：

```
DIGEST Symbols count=11484 keyfnv=cf857e6e0f3ff0ed bodyfnv=ad6b9c7ab1379089
DIGEST Label History count=11495 keyfnv=5843cedd7d26f69c bodyfnv=df733041d09d7b04
```

| # | 数据库 | oracle | 期望 | 实测 | exit | 证据目录 |
|---|--------|--------|------|------|------|----------|
| 1 | Java 引擎写（`l1-symxread/…/db.2.gbf`） | 两表全量 | PASS | 两表 PASS | 0 | `run-1-java-pass` |
| 2 | Native 引擎写（`l1-symxread2/…/db.1.gbf`） | 仅 `Symbols` | PASS | PASS | 0 | `run-2-native-pass` |
| 3 | Java 库 | 篡改 `Symbols` bodyfnv 末位 | FAIL | `bodyfnv oracle=…088 reader=…089` | 1 | `run-3-tampered-fail` |
| 4 | Native 库 | 两表全量 | FAIL（`Label History` 已知口径差异） | `Symbols` PASS、`Label History` FAIL | 1 | `run-4-native-divergence` |

场景 4 的 FAIL **不是缺陷**：`Label History` 带 `Date`/`User` 两列，两次导入时间与运行者不同，
跨库 `bodyfnv` 本就不同（`df733…` vs `2cdb9…`），见 `20261208-symbol-xread/analysis.md:45-46`
与 decision-log §十二。工具如实报出差异，正是它该有的行为。

## 结论

`dbdump --verify` 在真实符号域库上复现了 DA82 的手工结论（`Symbols` 跨引擎逐字节相同），
并把「空表假绿」「跨库口径差异」都变成显式 PASS/FAIL。债务⑤（无 JVM 可读证据一次性手写）
至此工具化，后续每片 M3 只需一条命令 + 一份 oracle。

## 复现命令

```powershell
$ps = 'docs\programdb\tools\verify-nojvm-read.ps1'
$ev = 'docs\programdb\evidence\l1-mem\20261208-nojvm-verify-tool'
$javaDb = 'build\l1-symxread\proj\xread.rep\idata\00\~00000001.db\db.2.gbf'
powershell -NoProfile -ExecutionPolicy Bypass -File $ps `
  -Database $javaDb -Tables 'Symbols,Label History' `
  -Oracle "$ev\oracle-java-both.txt" -Evidence "$ev\run-1-java-pass"
```

`dbdump` 需先 `cargo build --release --manifest-path native/ghidra-native/Cargo.toml`。
