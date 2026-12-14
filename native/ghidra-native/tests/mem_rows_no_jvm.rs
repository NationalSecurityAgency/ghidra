//! M3 §11.4 item 4: read a Java-written database with no JVM at all.
//!
//! The fixture is written by the Java test
//! `MemoryBlockRecordDiffTest#testEitherEngineReadsTheOthersFile` when it is
//! run with `-PmemrowsFixture=<dir>\db`; the same run leaves the oracle text
//! `<fixture>-xread-java.dump.txt`, which is exactly what Java reads back out
//! of that file. This test reads the same bytes through the production ABI
//! (`gn_bmgr_*` + `gn_table_*`) with the reader in
//! `ghidra_native::db::native_reader` — the same reader `dbdump` uses, so a
//! slice's evidence and this test cannot drift apart.
//!
//! It needs no classpath, no `libjvm`, no Ghidra checkout layout: only the
//! `.bin` file and a Rust process.

use ghidra_native::db::native_reader::Database;
use std::path::PathBuf;

const TABLES: [&str; 3] = ["Memory Blocks", "Sub Memory Blocks", "File Bytes"];

#[test]
fn reads_the_memory_rows_of_a_java_written_database() {
    let dir = match std::env::var("MEMROWS_FIXTURE") {
        Ok(v) => PathBuf::from(v),
        Err(_) => {
            eprintln!("MEMROWS_FIXTURE is not set; skipping the no-JVM read test");
            return;
        }
    };
    let database = PathBuf::from(format!("{}-xread-java.bin", dir.display()));
    let oracle_path = PathBuf::from(format!("{}-xread-java.dump.txt", dir.display()));
    assert!(database.is_file(), "missing {}", database.display());
    assert!(oracle_path.is_file(), "missing {}", oracle_path.display());

    let db = Database::open(&database).expect("the database opens through the production ABI");
    eprintln!("page size {} bytes", db.buffer_size());
    let names: Vec<String> = TABLES.iter().map(|s| s.to_string()).collect();

    // `dump` refuses an empty table: an empty table on both sides would let a broken
    // reader pass silently.
    let (lines, counts) = db
        .dump(&names)
        .expect("every memory table is readable without Java");
    for (name, count) in &counts {
        eprintln!("{name}: {count} rows");
    }
    let mine = format!("{}\n", lines.join("\n"));
    let expected = std::fs::read_to_string(&oracle_path).expect("oracle text");
    assert_eq!(
        mine, expected,
        "the no-JVM reader disagrees with Java on the memory rows"
    );
    eprintln!(
        "no-JVM reader matched all {} rows of {}",
        lines.len(),
        database.display()
    );
    db.dispose();
}
