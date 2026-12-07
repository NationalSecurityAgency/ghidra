//! `dbdump` — read a Ghidra database with no JVM.
//!
//! Usage:
//!   dbdump <database.gbf> [--list] [--tables a,b,c] [--all] [--raw name [--limit n]]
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
//!
//! This is stage A's evidence tool (`l2-slice-memory-design.md` §11.10): every L2 slice
//! has to show that its rows can be read without Java, and the reader itself lives in
//! `ghidra_native::db::native_reader` so slices do not each grow their own parser.

use ghidra_native::db::native_reader::{lower_hex, Database};
use std::path::PathBuf;

fn usage() -> ! {
    eprintln!("usage: dbdump <database.gbf> [--list] [--tables a,b,c] [--all] [--raw name [--limit n]]");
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
    let mut raw: Option<String> = None;
    let mut limit: usize = 5;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--list" => list = true,
            "--all" => all = true,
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
            other => {
                eprintln!("dbdump: unknown option {other}");
                usage();
            }
        }
        i += 1;
    }
    if !list && !all && tables.is_empty() && digests.is_empty() && raw.is_none() {
        usage();
    }

    if let Err(message) = run(&path, list, all, &tables, &digests, raw.as_deref(), limit) {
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
    raw: Option<&str>,
    limit: usize,
) -> Result<(), String> {
    let database = Database::open(path)?;
    let metas = database.master()?;
    eprintln!(
        "dbdump: {} tables in {}, usable page bytes {}",
        metas.len(),
        path.display(),
        database.buffer_size()
    );

    if list {
        for meta in &metas {
            let rows = if meta.reader_can_open() {
                match database.rows(meta) {
                    Ok(r) => r.len().to_string(),
                    Err(e) => {
                        eprintln!("dbdump: {} unreadable: {e}", meta.name);
                        String::from("-")
                    }
                }
            } else {
                String::from("-")
            };
            let fields: Vec<String> = meta.field_types.iter().map(|t| t.to_string()).collect();
            println!(
                "{}\tver={}\troot={}\tkey={}\tfields={}\trows={}\treader={}",
                meta.name,
                meta.version,
                meta.root_buffer_id,
                meta.key_type,
                fields.join(","),
                rows,
                if meta.reader_can_open() { "ok" } else { "unsupported" }
            );
        }
    }

    let wanted: Vec<String> = if all {
        metas
            .iter()
            .filter(|m| m.reader_can_open() && m.name != "Master Table")
            .map(|m| m.name.clone())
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
            .find(|m| m.name == name && m.reader_can_open())
            .ok_or_else(|| format!("the master table has no readable {name} table"))?;
        for (key, body) in database.rows(meta)?.into_iter().take(limit) {
            println!("RAW {name} key={key} body={}", lower_hex(&body));
        }
    }

    if !digests.is_empty() {
        for name in digests {
            let meta = metas
                .iter()
                .find(|m| m.name == *name && m.reader_can_open())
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

    database.dispose();
    Ok(())
}
