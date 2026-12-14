//! `dbdump` — read a Ghidra database with no JVM.
//!
//! Usage:
//!   dbdump <database.gbf> [--list] [--tables a,b,c] [--all] [--raw name [--limit n]]
//!          [--digest a,b,c] [--verify <oracle.txt>]
//!
//! `--list`      one line per table the master table registers: name, schema version,
//!               root buffer id, key type, field type codes, row count (or `-` when the
//!               reader cannot open it), and whether this reader supports it.
//! `--tables`    rows of the named tables, in the order given, in the oracle's column
//!               format (`name<TAB>key<TAB>col1|col2|…`) so they can be diffed against
//!               what Java reads out of the same file.
//! `--all`       the same output for every long-key table the reader can open.
//! `--digest`    `DIGEST <name> count=<n> keyfnv=<hex16> bodyfnv=<hex16>` per named table,
//!               the shape `TableDigest.java` prints, so row contents can be compared
//!               without shipping every row through the terminal.
//! `--verify`    read a `DIGEST` oracle file (as printed by `TableDigest.java` or by
//!               `--digest`), compare it with this database, print one `VERIFY … PASS/FAIL`
//!               line per table plus `RESULT: PASS/FAIL`, and exit 1 on any failure. Empty
//!               or missing oracles, missing tables and empty tables all fail: the gate
//!               must never pass on nothing.
//!
//! This is stage A's evidence tool (`l2-slice-memory-design.md` §11.10): every L2 slice
//! has to show that its rows can be read without Java, and the reader itself lives in
//! `ghidra_native::db::native_reader` so slices do not each grow their own parser.

use ghidra_native::db::native_reader::{
    compare_digest, lower_hex, parse_oracle_digest, parse_oracle_provenance, Database, TableDigest,
    VerifyReport, LONG_TYPE,
};
use std::path::PathBuf;

fn usage() -> ! {
    eprintln!(
        "usage: dbdump <database.gbf> [--identity] [--list] [--tables a,b,c] [--all] \
         [--raw name [--limit n]] \
         [--digest a,b,c] [--verify <oracle.txt>]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        usage();
    }
    let path = PathBuf::from(&args[0]);
    let mut list = false;
    let mut all = false;
    let mut tables: Vec<String> = Vec::new();
    let mut digests: Vec<String> = Vec::new();
    let mut verify: Option<String> = None;
    let mut identity = false;
    let mut raw: Option<String> = None;
    let mut limit: usize = 5;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--list" => list = true,
            "--all" => all = true,
            "--identity" => identity = true,
            "--raw" => {
                i += 1;
                let value = match args.get(i) {
                    Some(v) => v,
                    None => usage(),
                };
                raw = Some(value.clone());
            }
            "--limit" => {
                i += 1;
                let value = match args.get(i) {
                    Some(v) => v,
                    None => usage(),
                };
                limit = value.parse::<usize>().unwrap_or(5);
            }
            "--digest" => {
                i += 1;
                let value = match args.get(i) {
                    Some(v) => v,
                    None => usage(),
                };
                digests.extend(value.split(',').filter(|s| !s.is_empty()).map(String::from));
            }
            "--tables" => {
                i += 1;
                let value = match args.get(i) {
                    Some(v) => v,
                    None => usage(),
                };
                tables.extend(value.split(',').filter(|s| !s.is_empty()).map(String::from));
            }
            "--verify" => {
                i += 1;
                let value = match args.get(i) {
                    Some(v) => v,
                    None => usage(),
                };
                verify = Some(value.clone());
            }
            other => {
                eprintln!("dbdump: unknown option {other}");
                usage();
            }
        }
        i += 1;
    }
    if !list
        && !all
        && tables.is_empty()
        && digests.is_empty()
        && verify.is_none()
        && !identity
        && raw.is_none()
    {
        usage();
    }

    if let Err(message) = run(
        &path,
        list,
        all,
        &tables,
        &digests,
        verify.as_deref(),
        raw.as_deref(),
        limit,
        identity,
    ) {
        eprintln!("dbdump: {message}");
        std::process::exit(1);
    }
}

fn run(
    path: &PathBuf,
    list: bool,
    all: bool,
    tables: &[String],
    digests: &[String],
    verify: Option<&str>,
    raw: Option<&str>,
    limit: usize,
    identity: bool,
) -> Result<(), String> {
    let database = Database::open(path)?;
    let metas = database.master()?;
    if !identity {
        eprintln!(
            "dbdump: {} tables in {}, usable page bytes {}",
            metas.len(),
            path.display(),
            database.buffer_size()
        );
    }

    if list {
        for meta in &metas {
            let rows = if meta.reader_can_open() {
                let counted = if meta.key_type == LONG_TYPE {
                    database.rows(meta).map(|r| r.len())
                } else {
                    database.rows_raw(meta).map(|r| r.len())
                };
                match counted {
                    Ok(count) => count.to_string(),
                    Err(e) => {
                        eprintln!("dbdump: {} unreadable: {e}", meta.label());
                        String::from("-")
                    }
                }
            } else {
                String::from("-")
            };
            let fields: Vec<String> = meta.field_types.iter().map(|t| t.to_string()).collect();
            println!(
                "{}\tver={}\troot={}\tkey=0x{:02x}\tfields={}\trows={}\treader={}",
                meta.label(),
                meta.version,
                meta.root_buffer_id,
                meta.key_type,
                fields.join(","),
                rows,
                if meta.reader_can_open() {
                    "ok"
                } else {
                    "unsupported"
                }
            );
        }
    }

    let wanted: Vec<String> = if all {
        metas
            .iter()
            .filter(|m| {
                m.reader_can_open() && m.key_type == LONG_TYPE && m.label() != "Master Table"
            })
            .map(|m| m.label())
            .collect()
    } else {
        tables.to_vec()
    };
    if !wanted.is_empty() {
        let (lines, counts) = database.dump(&wanted)?;
        for line in &lines {
            println!("{line}");
        }
        for (name, count) in &counts {
            eprintln!("dbdump: {name}: {count} rows");
        }
        eprintln!("dbdump: {} rows total", lines.len());
    }

    if let Some(name) = raw {
        let meta = metas
            .iter()
            .find(|m| m.label() == name && m.reader_can_open())
            .ok_or_else(|| format!("the master table has no readable {name} table"))?;
        if meta.key_type == LONG_TYPE {
            for (key, body) in database.rows(meta)?.into_iter().take(limit) {
                println!("RAW {name} key={key} body={}", lower_hex(&body));
            }
        } else {
            for (key, body) in database.rows_raw(meta)?.into_iter().take(limit) {
                println!(
                    "RAW {name} key={} body={}",
                    lower_hex(&key),
                    lower_hex(&body)
                );
            }
        }
    }

    if !digests.is_empty() {
        for name in digests {
            let meta = metas
                .iter()
                .find(|m| m.label() == *name && m.reader_can_open())
                .ok_or_else(|| format!("the master table has no readable {name} table"))?;
            match database.digest(meta) {
                Ok(d) => println!(
                    "DIGEST {name} count={} keyfnv={:016x} bodyfnv={:016x}",
                    d.count, d.key_fnv, d.body_fnv
                ),
                Err(e) => println!("DIGEST {name} error=\"{e}\""),
            }
        }
    }

    if identity {
        let (bytes, fnv) = file_fingerprint(path)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        println!("IDENTITY basename={name} bytes={bytes} fnv={fnv:016x}");
        database.dispose();
        return Ok(());
    }

    let verified = match verify {
        Some(oracle_path) => {
            let outcome = verify_oracle(&database, &metas, oracle_path, path);
            database.dispose();
            match outcome {
                Ok(passed) => passed,
                Err(message) => return Err(message),
            }
        }
        None => {
            database.dispose();
            true
        }
    };
    if !verified {
        std::process::exit(1);
    }
    Ok(())
}

/// FNV-1a 64 over the whole file, with the byte length: an identity fingerprint, not a
/// cryptographic hash. One pass over the database, and it tells two imports of the same
/// corpus apart -- a rebuild has the same length, so length alone cannot.
fn file_fingerprint(path: &PathBuf) -> Result<(u64, u64), String> {
    use std::io::Read;
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = vec![0u8; 1 << 16];
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        for &byte in &buf[..read] {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        total += read as u64;
    }
    Ok((total, hash))
}

/// Refuse an oracle that describes a different database file.
///
/// Digests are comparable only inside the file they were produced from: rows whose key or
/// body holds a wall-clock value (the `MAX_TYPE_ID`-style columns of `Composite Data Types`
/// and `Enumeration Data Types`) differ between two imports of the same corpus. Verifying a
/// fresh database against an old oracle therefore reports reader failures that are really
/// mixing, which is exactly the false red this check exists to prevent.
///
/// The size check needs no hashing, so it runs on every verify; the sha256 is echoed for the
/// orchestrating script and for the evidence report.
fn check_provenance(text: &str, oracle_path: &str, db_path: &PathBuf) -> Result<(), String> {
    let provenance = parse_oracle_provenance(text)?;
    let (actual, actual_fnv) = file_fingerprint(db_path)?;
    let same =
        provenance.bytes == Some(actual) && provenance.fnv.map(|f| f == actual_fnv).unwrap_or(true);
    match provenance.bytes {
        Some(bytes) if !same => Err(format!(
            "oracle {oracle_path} was produced from a different database ({} bytes, sha256 \
             {}), but {} is {actual} bytes. Digests from two different database files are not \
             comparable -- some tables store wall-clock values in their keys -- so regenerate \
             the oracle from this file.",
            bytes,
            provenance.sha256.as_deref().unwrap_or("unknown"),
            db_path.display()
        )),
        Some(bytes) => {
            println!(
                "ORACLE db={} bytes={bytes} fnv={:016x} sha256={}",
                provenance.db.as_deref().unwrap_or("unknown"),
                provenance.fnv.unwrap_or(0),
                provenance.sha256.as_deref().unwrap_or("unknown")
            );
            Ok(())
        }
        None => {
            println!(
                "ORACLE warning: {oracle_path} records no database provenance, so the digests \
                 are only comparable with the database they were produced from"
            );
            Ok(())
        }
    }
}

/// Compare the database with a `DIGEST` oracle and print one line per table.
///
/// Returns whether every table passed; a missing or unparsable oracle is an `Err`, which
/// the caller turns into exit code 1 rather than a silent skip.
fn verify_oracle(
    database: &Database,
    metas: &[ghidra_native::db::native_reader::TableMeta],
    oracle_path: &str,
    db_path: &PathBuf,
) -> Result<bool, String> {
    let text = std::fs::read_to_string(oracle_path)
        .map_err(|e| format!("cannot read oracle {oracle_path}: {e}"))?;
    check_provenance(&text, oracle_path, db_path)?;
    let oracle = parse_oracle_digest(&text)?;
    let mut actual: Vec<(String, Result<TableDigest, String>)> = Vec::new();
    for want in &oracle {
        let computed = metas
            .iter()
            .find(|m| m.label() == want.name && m.reader_can_open())
            .ok_or_else(|| format!("the master table has no readable {} table", want.name))
            .and_then(|meta| database.digest(meta));
        actual.push((want.name.clone(), computed));
    }
    let report = VerifyReport {
        checks: compare_digest(&oracle, &actual),
    };
    for line in report.lines() {
        println!("{line}");
    }
    println!("RESULT: {}", if report.passed() { "PASS" } else { "FAIL" });
    Ok(report.passed())
}
