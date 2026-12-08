# M3「无 JVM 可读」证据工具 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把每片 M3 的「无 JVM 可读」证据从「人眼看两个 digest」变成一条命令：`dbdump --verify <java-oracle.txt>`，PASS/FAIL + exit code。

**Architecture:** 解析与比对逻辑放进 `native_reader`（纯函数、可单测），`dbdump` 只做 CLI 编排（读文件、算 digest、打印、exit code）。Java oracle 仍由现有 `TableDigest.java` 生成，工具不碰 JVM。

**Tech Stack:** Rust 2021，std only（仓库约束：零第三方 crate）；PowerShell 5.1 用于薄包装。

**Spec:** `docs/programdb/design/l2-slice-memory-design.md` §11.10 债务⑤；`docs/programdb/decision-log.md` DA82/DA83。

## Global Constraints

- 零第三方 crate（`native/ghidra-native/Cargo.toml` `[dependencies]` 必须保持为空）。
- 所有跨 FFI 的导出必须 `catch_unwind`；本工具只走 `native_reader`，不新增导出。
- `Long.toHexString` **不补零**：oracle 里的 `keyfnv`/`bodyfnv` 可能是 1–16 位十六进制，必须按 `u64` 解析比较，不能按字符串比。
- 防假绿：空 oracle、`missing=1`、`error="..."`、count=0、表名对不上，全部判 FAIL，不得静默跳过。
- 证据类输出写 `docs/programdb/evidence/`，可再生产物（`.bin`）不入库。

---

### Task 1: oracle 解析与比对（纯函数）

**Files:**
- Modify: `native/ghidra-native/src/db/native_reader.rs`（文件末尾追加）
- Test: `native/ghidra-native/tests/oracle_verify.rs`（新建）

**Interfaces:**
- Consumes: `TableDigest { count, key_fnv, body_fnv }`（`native_reader.rs:413-420`，已存在）
- Produces:
  - `pub struct OracleDigest { pub name: String, pub count: usize, pub key_fnv: u64, pub body_fnv: u64 }`
  - `pub fn parse_oracle_digest(text: &str) -> Result<Vec<OracleDigest>, String>`
  - `pub enum TableCheck { Pass { name: String, count: usize }, Fail { name: String, detail: String } }`
  - `pub fn compare_digest(oracle: &[OracleDigest], actual: &[(String, Result<TableDigest, String>)]) -> Vec<TableCheck>`
  - `pub struct VerifyReport { pub checks: Vec<TableCheck> }`，方法 `passed() -> bool`、`lines() -> Vec<String>`

- [ ] **Step 1: 写失败测试**

`native/ghidra-native/tests/oracle_verify.rs`：

```rust
use ghidra_native::db::native_reader::{
    compare_digest, parse_oracle_digest, TableCheck, TableDigest, VerifyReport,
};

fn d(count: usize, key: u64, body: u64) -> TableDigest {
    TableDigest { count, key_fnv: key, body_fnv: body }
}

#[test]
fn parses_two_digest_lines() {
    let text = "DIGEST Symbols count=11484 keyfnv=cf857e6e0f3ff0ed bodyfnv=ad6b9c7ab1379089\n\
                DIGEST Label History count=11495 keyfnv=5843cedd7d26f69c bodyfnv=df733041d09d7b04\n";
    let got = parse_oracle_digest(text).expect("two well-formed lines parse");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].name, "Symbols");
    assert_eq!(got[0].count, 11484);
    assert_eq!(got[0].key_fnv, 0xcf857e6e0f3ff0ed);
    assert_eq!(got[0].body_fnv, 0xad6b9c7ab1379089);
    assert_eq!(got[1].name, "Label History");
    assert_eq!(got[1].count, 11495);
}

#[test]
fn accepts_hex_without_leading_zeros() {
    // Long.toHexString does not zero-pad: a hash starting with 0 prints 15 chars.
    let got = parse_oracle_digest("DIGEST T count=1 keyfnv=abc bodyfnv=1\n").unwrap();
    assert_eq!(got[0].key_fnv, 0xabc);
    assert_eq!(got[0].body_fnv, 0x1);
}

#[test]
fn rejects_empty_text() {
    assert!(parse_oracle_digest("").is_err());
    assert!(parse_oracle_digest("\n\n").is_err());
}

#[test]
fn rejects_missing_and_error_lines() {
    assert!(parse_oracle_digest("DIGEST Symbols missing=1\n").is_err());
    assert!(parse_oracle_digest("DIGEST Symbols error=\"boom\"\n").is_err());
}

#[test]
fn rejects_malformed_line() {
    assert!(parse_oracle_digest("DIGEST Symbols count=1\n").is_err());
    assert!(parse_oracle_digest("Symbols count=1 keyfnv=1 bodyfnv=1\n").is_err());
}

#[test]
fn rejects_duplicate_table_names() {
    let text = "DIGEST T count=1 keyfnv=1 bodyfnv=1\nDIGEST T count=2 keyfnv=2 bodyfnv=2\n";
    assert!(parse_oracle_digest(text).is_err());
}

#[test]
fn compare_passes_when_every_field_matches() {
    let oracle = parse_oracle_digest("DIGEST T count=2 keyfnv=aa bodyfnv=bb\n").unwrap();
    let actual = vec![(String::from("T"), Ok(d(2, 0xaa, 0xbb)))];
    let checks = compare_digest(&oracle, &actual);
    assert_eq!(checks, vec![TableCheck::Pass { name: String::from("T"), count: 2 }]);
    assert!(VerifyReport { checks }.passed());
}

#[test]
fn compare_fails_on_count_key_or_body_mismatch() {
    let oracle = parse_oracle_digest("DIGEST T count=2 keyfnv=aa bodyfnv=bb\n").unwrap();
    for bad in [d(3, 0xaa, 0xbb), d(2, 0xab, 0xbb), d(2, 0xaa, 0xbc)] {
        let checks = compare_digest(&oracle, &[(String::from("T"), Ok(bad))]);
        assert!(matches!(checks[0], TableCheck::Fail { .. }), "{bad:?} must fail");
        assert!(!VerifyReport { checks }.passed());
    }
}

#[test]
fn compare_fails_when_oracle_table_is_unreadable_or_absent() {
    let oracle = parse_oracle_digest("DIGEST Gone count=1 keyfnv=1 bodyfnv=1\n").unwrap();
    let checks = compare_digest(&oracle, &[]);
    assert!(matches!(checks[0], TableCheck::Fail { .. }));
}

#[test]
fn compare_fails_on_empty_table_even_when_both_sides_are_zero() {
    // The historical false green: an empty table matched an empty oracle.
    let oracle = parse_oracle_digest("DIGEST T count=0 keyfnv=cbf29ce484222325 bodyfnv=cbf29ce484222325\n").unwrap();
    let checks = compare_digest(&oracle, &[(String::from("T"), Ok(d(0, 0xcbf29ce484222325, 0xcbf29ce484222325)))]);
    assert!(matches!(checks[0], TableCheck::Fail { .. }));
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cargo test --release --offline --test oracle_verify`
Expected: 编译失败，`unresolved import ... compare_digest`。

- [ ] **Step 3: 实现**

在 `native_reader.rs` 末尾追加：

```rust
/// One `DIGEST` line from the Java oracle (`Ghidra/Framework/DB/ghidra_scripts/TableDigest.java`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleDigest {
    pub name: String,
    pub count: usize,
    pub key_fnv: u64,
    pub body_fnv: u64,
}

/// Parse the oracle text `DIGEST <name> count=<n> keyfnv=<hex> bodyfnv=<hex>`.
///
/// `Long.toHexString` does not zero-pad, so a hash starting with 0 arrives one to
/// sixteen digits long; both sides are compared as `u64`, never as text.
///
/// Refuses anything the gate must not silently accept: empty input, `missing=1`,
/// `error="..."`, a malformed line, or the same table named twice.
pub fn parse_oracle_digest(text: &str) -> Result<Vec<OracleDigest>, String> {
    let mut out: Vec<OracleDigest> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let at = number + 1;
        let rest = line
            .strip_prefix("DIGEST ")
            .ok_or_else(|| format!("oracle line {at} does not start with 'DIGEST ': {line}"))?;
        if rest.contains("missing=") {
            return Err(format!("oracle line {at} says the Java side has no such table: {line}"));
        }
        if rest.contains("error=") {
            return Err(format!("oracle line {at} is an error line: {line}"));
        }
        let mut parts = rest.splitn(2, ' ');
        let name = parts.next().unwrap_or_default().to_string();
        if name.is_empty() {
            return Err(format!("oracle line {at} has no table name"));
        }
        let tail = parts.next().ok_or_else(|| format!("oracle line {at} has no digest fields"))?;
        let mut count: Option<usize> = None;
        let mut key_fnv: Option<u64> = None;
        let mut body_fnv: Option<u64> = None;
        for field in tail.split_whitespace() {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| format!("oracle line {at} has a field without '=': {field}"))?;
            match key {
                "count" => {
                    count = Some(value.parse().map_err(|_| format!("oracle line {at}: bad count {value}"))?)
                }
                "keyfnv" => {
                    key_fnv = Some(
                        u64::from_str_radix(value, 16)
                            .map_err(|_| format!("oracle line {at}: bad keyfnv {value}"))?,
                    )
                }
                "bodyfnv" => {
                    body_fnv = Some(
                        u64::from_str_radix(value, 16)
                            .map_err(|_| format!("oracle line {at}: bad bodyfnv {value}"))?,
                    )
                }
                other => return Err(format!("oracle line {at}: unknown field {other}")),
            }
        }
        let (count, key_fnv, body_fnv) = match (count, key_fnv, body_fnv) {
            (Some(c), Some(k), Some(b)) => (c, k, b),
            _ => return Err(format!("oracle line {at} is missing count/keyfnv/bodyfnv: {line}")),
        };
        if out.iter().any(|d| d.name == name) {
            return Err(format!("oracle names the table {name} twice"));
        }
        out.push(OracleDigest { name, count, key_fnv, body_fnv });
    }
    if out.is_empty() {
        return Err(String::from("the oracle file has no DIGEST line; refusing to verify nothing"));
    }
    Ok(out)
}

/// One table's verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableCheck {
    Pass { name: String, count: usize },
    Fail { name: String, detail: String },
}

/// Compare every oracle entry with what the JVM-free reader computed for that table.
///
/// `actual` carries one entry per oracle name; a name the caller could not compute is
/// passed as `Err`. Extra entries are ignored: the oracle decides what is in scope.
pub fn compare_digest(
    oracle: &[OracleDigest],
    actual: &[(String, Result<TableDigest, String>)],
) -> Vec<TableCheck> {
    oracle
        .iter()
        .map(|want| {
            if want.count == 0 {
                return TableCheck::Fail {
                    name: want.name.clone(),
                    detail: String::from("the oracle says this table has no rows; an empty table cannot prove a reader works"),
                };
            }
            let got = match actual.iter().find(|(name, _)| *name == want.name) {
                Some((_, Ok(digest))) => digest,
                Some((_, Err(e))) => {
                    return TableCheck::Fail { name: want.name.clone(), detail: e.clone() }
                }
                None => {
                    return TableCheck::Fail {
                        name: want.name.clone(),
                        detail: String::from("the reader did not produce a digest for this table"),
                    }
                }
            };
            if got.count != want.count {
                return TableCheck::Fail {
                    name: want.name.clone(),
                    detail: format!("count oracle={} reader={}", want.count, got.count),
                };
            }
            if got.key_fnv != want.key_fnv {
                return TableCheck::Fail {
                    name: want.name.clone(),
                    detail: format!("keyfnv oracle={:016x} reader={:016x}", want.key_fnv, got.key_fnv),
                };
            }
            if got.body_fnv != want.body_fnv {
                return TableCheck::Fail {
                    name: want.name.clone(),
                    detail: format!("bodyfnv oracle={:016x} reader={:016x}", want.body_fnv, got.body_fnv),
                };
            }
            TableCheck::Pass { name: want.name.clone(), count: got.count }
        })
        .collect()
}

/// A whole verification run.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub checks: Vec<TableCheck>,
}

impl VerifyReport {
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| matches!(c, TableCheck::Pass { .. }))
    }

    pub fn lines(&self) -> Vec<String> {
        self.checks
            .iter()
            .map(|check| match check {
                TableCheck::Pass { name, count } => {
                    format!("VERIFY {name} PASS count={count}")
                }
                TableCheck::Fail { name, detail } => format!("VERIFY {name} FAIL {detail}"),
            })
            .collect()
    }
}
```

- [ ] **Step 4: 跑测试确认通过**

Run: `cargo test --release --offline --test oracle_verify`
Expected: 10 passed。

- [ ] **Step 5: 提交**

```bash
git add native/ghidra-native/src/db/native_reader.rs native/ghidra-native/tests/oracle_verify.rs
git commit -m "feat(native-reader): parse and compare a Java table-digest oracle"
```

---

### Task 2: `dbdump --verify` CLI

**Files:**
- Modify: `native/ghidra-native/src/dbdump.rs`
- Test: `native/ghidra-native/tests/dbdump_verify.rs`（新建）

**Interfaces:**
- Consumes: Task 1 的 `parse_oracle_digest` / `compare_digest` / `VerifyReport`；`Database::{open, master, digest}`
- Produces: CLI `dbdump <db.gbf> --verify <oracle.txt>`，exit 0 = 全 PASS，exit 1 = 任一 FAIL 或读不了 oracle。

- [ ] **Step 1: 写失败测试**

`native/ghidra-native/tests/dbdump_verify.rs`：

```rust
//! `dbdump --verify` must turn a Java digest oracle into an exit code.
//!
//! The oracle here is produced by `dbdump --digest` on the same file, so the test proves
//! the mechanism (parse, compare, exit code, tamper detection) without needing a JVM.
//! Correctness against a Java-written oracle is a separate, recorded evidence run.

use std::path::{Path, PathBuf};
use std::process::Command;

fn dbdump() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dbdump"))
}

fn fixture() -> Option<PathBuf> {
    match std::env::var("MEMROWS_FIXTURE") {
        Ok(v) => Some(PathBuf::from(format!("{v}-xread-java.bin"))),
        Err(_) => None,
    }
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(dbdump()).args(args).output().expect("spawn dbdump");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn verify_passes_on_a_matching_oracle_and_fails_after_tampering() {
    let Some(db) = fixture() else {
        eprintln!("MEMROWS_FIXTURE is not set; skipping");
        return;
    };
    assert!(db.is_file(), "missing {}", db.display());

    let (code, digest_text) = run(&[
        db.to_str().unwrap(),
        "--digest",
        "Memory Blocks,Sub Memory Blocks,File Bytes",
    ]);
    assert_eq!(code, 0, "{digest_text}");

    let oracle = std::env::temp_dir().join("dbdump-verify-oracle.txt");
    std::fs::write(&oracle, &digest_text).unwrap();
    let (code, text) = run(&[db.to_str().unwrap(), "--verify", oracle.to_str().unwrap()]);
    assert_eq!(code, 0, "matching oracle must pass: {text}");
    assert!(text.contains("RESULT: PASS"), "{text}");

    // Flip one hex digit of the first bodyfnv: the gate must notice.
    let tampered = digest_text.replacen("bodyfnv=", "bodyfnv=0", 1);
    assert_ne!(tampered, digest_text);
    std::fs::write(&oracle, &tampered).unwrap();
    let (code, text) = run(&[db.to_str().unwrap(), "--verify", oracle.to_str().unwrap()]);
    assert_eq!(code, 1, "a tampered oracle must fail: {text}");
    assert!(text.contains("RESULT: FAIL"), "{text}");
    let _ = std::fs::remove_file(&oracle);
}

#[test]
fn verify_fails_when_the_oracle_is_empty_or_missing() {
    let Some(db) = fixture() else { return };
    let empty = std::env::temp_dir().join("dbdump-verify-empty.txt");
    std::fs::write(&empty, "").unwrap();
    let (code, text) = run(&[db.to_str().unwrap(), "--verify", empty.to_str().unwrap()]);
    assert_eq!(code, 1, "{text}");
    let _ = std::fs::remove_file(&empty);

    let (code, text) = run(&[
        db.to_str().unwrap(),
        "--verify",
        Path::new("does-not-exist-oracle.txt").to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "{text}");
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cargo test --release --offline --test dbdump_verify`
Expected: 失败——`--verify` 被当成 unknown option，exit 2。

- [ ] **Step 3: 实现**

`dbdump.rs` 改动：
1. 模块文档加 `--verify` 一行。
2. `usage()` 文本加 `[--verify <oracle.txt>]`。
3. 解析 `--verify` 到 `verify: Option<String>`。
4. 无任何选项时仍 `usage()`。
5. `run()` 末尾：读 oracle 文件 → `parse_oracle_digest` → 对每个名字找 meta 并 `database.digest(meta)` → `compare_digest` → 打印 `VerifyReport::lines()` 与 `RESULT: PASS/FAIL`；FAIL 时 `std::process::exit(1)`。

关键片段：

```rust
if let Some(oracle_path) = verify {
    let text = std::fs::read_to_string(&oracle_path)
        .map_err(|e| format!("cannot read oracle {oracle_path}: {e}"))?;
    let oracle = parse_oracle_digest(&text)?;
    let mut actual: Vec<(String, Result<TableDigest, String>)> = Vec::new();
    for want in &oracle {
        let computed = metas
            .iter()
            .find(|m| m.name == want.name)
            .ok_or_else(|| format!("the master table has no {} table", want.name))
            .and_then(|meta| database.digest(meta));
        actual.push((want.name.clone(), computed));
    }
    let report = VerifyReport { checks: compare_digest(&oracle, &actual) };
    for line in report.lines() {
        println!("{line}");
    }
    println!("RESULT: {}", if report.passed() { "PASS" } else { "FAIL" });
    if !report.passed() {
        std::process::exit(1);
    }
}
```

- [ ] **Step 4: 跑测试确认通过**

Run: `MEMROWS_FIXTURE=docs/programdb/evidence/l1-mem/20261208-nojvm-fixture/db cargo test --release --offline --test dbdump_verify -- --nocapture`
Expected: 2 passed（无 fixture 时打印 skipping 也算通过，但本次必须真跑）。

- [ ] **Step 5: 提交**

```bash
git add native/ghidra-native/src/dbdump.rs native/ghidra-native/tests/dbdump_verify.rs
git commit -m "feat(dbdump): --verify turns a Java digest oracle into an exit code"
```

---

### Task 3: 薄包装 `verify-nojvm-read.ps1`

**Files:**
- Create: `docs/programdb/tools/verify-nojvm-read.ps1`

**Interfaces:**
- Consumes: `dbdump --verify`（Task 2）；可选 `analyzeHeadless` + `TableDigest.java` 生成 oracle。
- Produces: 一条命令完成「生成 oracle → 验证 → 落证据」。

参数：

```powershell
param(
  [Parameter(Mandatory)] [string]$Db,
  [Parameter(Mandatory)] [string]$Tables,
  [string]$Oracle = '',
  [string]$Evidence = '',
  [string]$Dbdump = '',
  [string]$Project = '',
  [string]$Program = '',
  [string]$Headless = ''
)
```

行为：
1. `-Oracle` 为空且给了 `-Project`/`-Program`：调 headless `-process <Program> -noanalysis -postScript TableDigest.java '<Tables>'`，从 stdout 抽 `DIGEST ` 行写 oracle。
2. `-Oracle` 为空且没给 project：报错并提示两种用法。
3. 调 `dbdump --verify`，捕获 stdout/stderr 与 exit code。
4. 写 `<Evidence>\verify.txt`（命令、dbdump 版本行、oracle、结果）与 `<Evidence>\oracle.txt`。
5. 透传 exit code。

- [ ] **Step 1: 写脚本**（内容按上面 5 条）
- [ ] **Step 2: 用现有符号库手工跑通**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/verify-nojvm-read.ps1 `
  -Db build\l1-symxread\proj\xread.rep\idata\00\~00000001.db\db.2.gbf `
  -Tables 'Symbols,Label History' `
  -Oracle docs\programdb\evidence\l1-mem\20261208-symbol-xread\oracle-digest.txt
```

Expected: `RESULT: PASS`，exit 0。（该 oracle 文件在 Task 4 生成。）
- [ ] **Step 3: 提交**

```bash
git add docs/programdb/tools/verify-nojvm-read.ps1
git commit -m "tools: verify-nojvm-read.ps1 wraps oracle generation and dbdump --verify"
```

---

### Task 4: 用 LS-3 真实库做端到端验证并落证据

**Files:**
- Create: `docs/programdb/evidence/l1-mem/20261208-nojvm-verify-tool/README.md`
- Create: `docs/programdb/evidence/l1-mem/20261208-nojvm-verify-tool/oracle-digest.txt`

**Interfaces:**
- Consumes: Task 3 的脚本；`build\l1-symxread\...\db.2.gbf`（Java 引擎写）、`build\l1-symxread2\...\db.1.gbf`（Native 引擎写）。

- [ ] **Step 1: 生成 oracle（Java 引擎，已知期望值）**

用 headless `-process` + `TableDigest.java 'Symbols,Label History'` 对 `build\l1-symxread` 的库取摘要，落 `oracle-digest.txt`。期望 `Symbols count=11484 keyfnv=cf857e6e0f3ff0ed bodyfnv=ad6b9c7ab1379089`。

- [ ] **Step 2: 两个库各跑一次 `--verify`**

Java 写的库与 Native 写的库都必须 `RESULT: PASS`（`Label History` 跨库 bodyfnv 不同，所以 oracle 按库各生成一份；或用 `Symbols` 单表跨库验证）。
- [ ] **Step 3: 反证**

把 oracle 里 `Symbols` 的 `bodyfnv` 改一位，重跑必须 `RESULT: FAIL`、exit 1。
- [ ] **Step 4: 写 README**（命令、结果表、反证、与 `20261208-symbol-xread/analysis.md` 手工结论一致）
- [ ] **Step 5: 提交**

```bash
git add docs/programdb/evidence/l1-mem/20261208-nojvm-verify-tool
git commit -m "evidence(l1-mem): dbdump --verify reproduces the symbol cross-read digests"
```

---

### Task 5: 债务收口与文档

**Files:**
- Modify: `docs/programdb/design/l2-slice-memory-design.md` §11.10 债务⑤
- Modify: `docs/programdb/STAGE-INDEX.md`（LS-3 M3 行）
- Modify: `docs/programdb/decision-log.md`（新增 DA83）
- Modify: `docs/programdb/design/rust-engine-roadmap.md`（§2.3 证据工具一句）

- [ ] **Step 1: §11.10 债务⑤ 改为已解决**，写明工具路径与用法。
- [ ] **Step 2: STAGE-INDEX**：LS-3 M3 的「债务⑤」划掉，注明「M3 只剩 §11.10 其余五笔 + 本片记账」。
- [ ] **Step 3: DA83**：记录工具形态选择（A 方案）与理由、防假绿规则。
- [ ] **Step 4: 提交**

```bash
git add docs/programdb
git commit -m "docs(programdb): debt 5 closed — the no-JVM evidence tool is dbdump --verify"
```

---

### Task 6: 提交 `TableKeyPolicyDifferentialTest.java`

**Files:**
- Add: `Ghidra/Framework/DB/src/test/java/db/TableKeyPolicyDifferentialTest.java`（当前未跟踪，228 行）

- [ ] **Step 1: 先跑它**

Run: `.\gradlew.bat :DB:test --tests 'db.TableKeyPolicyDifferentialTest'`
Expected: JUnit XML 里 0 failures（`ignoreFailures=true` 让 exit code 不可信，必须读 XML）。

- [ ] **Step 2: 通过则提交；不通过则先修再提交**

```bash
git add Ghidra/Framework/DB/src/test/java/db/TableKeyPolicyDifferentialTest.java
git commit -m "test(db): differential key-policy test for UC-C2 D2/D5/D6"
```

---

## Review Focus

- **oracle 的 hex 不补零**：`Long.toHexString(0x0abc…)` 打印 15 位。按字符串比会误判 FAIL；按 `u64` 比才对。
- **空表对空表**：历史上 `File Bytes` 空对空让一次「通过」是假绿。`count=0` 必须 FAIL。
- **oracle 缺表**：Java 侧 `missing=1` 必须 FAIL，不能当成「这张表不参与」。
- **`--verify` 与 `--digest` 同库同进程**：`Database` 持有 buffer 0 锁，`master()` 只能读一次（`native_reader.rs:136-139`）；实现时复用同一个 `metas`，不要二次 `master()`。
- **exit code 必须可信**：`dbdump` 的 FAIL 走 `std::process::exit(1)`，不要靠 stderr 文本。
