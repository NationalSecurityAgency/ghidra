//! The oracle side of the no-JVM evidence gate: parse what `TableDigest.java` printed and
//! compare it with what a JVM-free reader computed.
//!
//! Every refusal below exists because the gate must not pass on nothing: an empty oracle, a
//! table the Java side reported as missing, an error line, or a table with no rows are all
//! failures rather than silent skips. The empty-table case is the historical false green —
//! `File Bytes` matched "no rows" against "no rows" and looked like a pass.

use ghidra_native::db::native_reader::{
    compare_digest, parse_oracle_digest, TableCheck, TableDigest, VerifyReport,
};

fn d(count: usize, key: u64, body: u64) -> TableDigest {
    TableDigest {
        count,
        key_fnv: key,
        body_fnv: body,
    }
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
    // Long.toHexString does not zero-pad: a hash starting with 0 prints 15 digits.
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
    assert_eq!(
        checks,
        vec![TableCheck::Pass {
            name: String::from("T"),
            count: 2
        }]
    );
    assert!(VerifyReport { checks }.passed());
}

#[test]
fn compare_fails_on_count_key_or_body_mismatch() {
    let oracle = parse_oracle_digest("DIGEST T count=2 keyfnv=aa bodyfnv=bb\n").unwrap();
    for bad in [d(3, 0xaa, 0xbb), d(2, 0xab, 0xbb), d(2, 0xaa, 0xbc)] {
        let checks = compare_digest(&oracle, &[(String::from("T"), Ok(bad))]);
        assert!(
            matches!(checks[0], TableCheck::Fail { .. }),
            "{bad:?} must fail"
        );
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
fn skips_the_tools_own_progress_lines() {
    // `dbdump` writes `dbdump: …` to stderr; a user who redirects `2>&1` into the oracle
    // file gets them mixed in. That prefix is ours, so it is skipped, not rejected.
    let text = "dbdump: 3 tables in db.bin\n\
                DIGEST T count=1 keyfnv=aa bodyfnv=bb\n\
                dbdump: T: 1 rows\n";
    let got = parse_oracle_digest(text).expect("progress lines are skipped");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].name, "T");
}

#[test]
fn compare_fails_on_empty_table_even_when_both_sides_are_zero() {
    // The historical false green: an empty table matched an empty oracle.
    let oracle =
        parse_oracle_digest("DIGEST T count=0 keyfnv=cbf29ce484222325 bodyfnv=cbf29ce484222325\n")
            .unwrap();
    let checks = compare_digest(
        &oracle,
        &[(
            String::from("T"),
            Ok(d(0, 0xcbf29ce484222325, 0xcbf29ce484222325)),
        )],
    );
    assert!(matches!(checks[0], TableCheck::Fail { .. }));
}
