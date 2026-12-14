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

fn run_raw(args: &[&str]) -> std::process::Output {
    Command::new(dbdump())
        .args(args)
        .output()
        .expect("spawn dbdump")
}

fn run(args: &[&str]) -> (i32, String) {
    let out = run_raw(args);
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

    // Progress lines go to stderr; only stdout is a valid oracle.
    let oracle_text = String::from_utf8_lossy(
        &run_raw(&[
            db.to_str().unwrap(),
            "--digest",
            "Memory Blocks,Sub Memory Blocks,File Bytes",
        ])
        .stdout,
    )
    .into_owned();

    let oracle = std::env::temp_dir().join("dbdump-verify-oracle.txt");
    std::fs::write(&oracle, &oracle_text).unwrap();
    let (code, text) = run(&[db.to_str().unwrap(), "--verify", oracle.to_str().unwrap()]);
    assert_eq!(code, 0, "matching oracle must pass: {text}");
    assert!(text.contains("RESULT: PASS"), "{text}");

    // Change the last hex digit of the first line's bodyfnv. Adding a leading zero would
    // not work: both sides compare as u64, so `0abc` == `abc` by design.
    let mut lines: Vec<String> = oracle_text.lines().map(String::from).collect();
    let last = lines[0].pop().expect("first digest line is non-empty");
    lines[0].push(if last == '0' { '1' } else { '0' });
    let tampered = lines.join("\n") + "\n";
    assert_ne!(tampered, oracle_text);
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
