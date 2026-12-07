//! M3 §11.4 item 4: read a Java-written database with no JVM at all.
//!
//! The fixture is written by the Java test
//! `MemoryBlockRecordDiffTest#testEitherEngineReadsTheOthersFile` when it is
//! run with `-PmemrowsFixture=<dir>\db`; the same run leaves the oracle text
//! `<fixture>-xread-java.dump.txt`, which is exactly what Java reads back out
//! of that file. This test opens the same bytes through the production ABI
//! (`gn_bmgr_*` + `gn_table_*`), walks the master table to find the memory
//! tables, dumps their rows in the oracle's format and compares line by line.
//!
//! It needs no classpath, no `libjvm`, no Ghidra checkout layout: only the
//! `.bin` file and a Rust process.

use ghidra_native::db::ffi_bfile::GnBuf;
use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_dispose, gn_bmgr_get_buffer, gn_bmgr_get_buffer_size, gn_bmgr_open,
};
use ghidra_native::db::ffi_table::{
    gn_table_close, gn_table_dispose, gn_table_iter_close, gn_table_iter_next_page,
    gn_table_iter_open, gn_table_open,
};
use ghidra_native::gn_last_error;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

const GN_OK: i32 = 0;
/// `Field.LONG_TYPE` — every table this test touches is keyed by a long.
const LONG_TYPE: u8 = 3;
const PARMS_BUFFER_ID: i32 = 0;
const PAGE_CAP: usize = 256 * 1024;

fn last_error() -> String {
    let ptr = gn_last_error();
    if ptr.is_null() {
        return String::from("(no message)");
    }
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

fn fail(what: &str, rc: i32) -> ! {
    panic!("{what} failed with {rc}: {}", last_error());
}

/// What a master-table record says about one table.
struct TableMeta {
    name: String,
    version: i32,
    root_buffer_id: i32,
    key_type: u8,
    field_types: Vec<u8>,
}

/// A cursor over one encoded record body (`DBRecord.write` lays the fields out
/// back to back, in declaration order).
struct Body<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Body<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = self.at + n;
        assert!(end <= self.bytes.len(), "record body is truncated at {}", self.at);
        let slice = &self.bytes[self.at..end];
        self.at = end;
        slice
    }

    fn byte(&mut self) -> u8 {
        self.take(1)[0]
    }

    fn int(&mut self) -> i32 {
        let b = self.take(4);
        i32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }

    /// A variable-length field: `-1` means "no value" (`StringField.write` and
    /// `BinaryField.write` both use that sentinel).
    fn beer_var(&mut self) -> Option<&'a [u8]> {
        let len = self.int();
        if len < 0 {
            return None;
        }
        Some(self.take(len as usize))
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// One decoded page: `[key:i64be][bodyLen:i32be][body]` per entry (§7.4).
fn entries(page: &[u8], bytes_out: i32) -> Vec<(i64, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 12 <= bytes_out as usize {
        let key = i64::from_be_bytes([
            page[at],
            page[at + 1],
            page[at + 2],
            page[at + 3],
            page[at + 4],
            page[at + 5],
            page[at + 6],
            page[at + 7],
        ]);
        let len = i32::from_be_bytes([page[at + 8], page[at + 9], page[at + 10], page[at + 11]]);
        let start = at + 12;
        let end = start + len.max(0) as usize;
        assert!(end <= bytes_out as usize, "entry overruns the page");
        out.push((key, &page[start..end]));
        at = end;
    }
    out
}

/// Every row of `table`, ascending by key.
fn rows(table: u64) -> Vec<(i64, Vec<u8>)> {
    let mut page = vec![0u8; PAGE_CAP];
    let mut bytes_out = 0i32;
    let mut count = 0i32;
    let mut has_more = 0u8;
    let mut cursor = 0u64;
    let rc = gn_table_iter_open(
        table,
        i64::MIN,
        i64::MAX,
        i64::MIN,
        1,
        0,
        page.as_mut_ptr(),
        PAGE_CAP as i32,
        &mut bytes_out,
        &mut count,
        &mut has_more,
        &mut cursor,
    );
    if rc != GN_OK {
        fail("table iter open", rc);
    }
    let mut out = Vec::new();
    loop {
        out.extend(entries(&page, bytes_out).into_iter().map(|(k, b)| (k, b.to_vec())));
        if has_more == 0 {
            break;
        }
        bytes_out = 0;
        count = 0;
        has_more = 0;
        let rc = gn_table_iter_next_page(
            cursor,
            0,
            page.as_mut_ptr(),
            PAGE_CAP as i32,
            &mut bytes_out,
            &mut count,
            &mut has_more,
        );
        if rc != GN_OK {
            fail("table iter next page", rc);
        }
    }
    let _ = gn_table_iter_close(cursor);
    out
}

fn open_table(bmgr: u64, meta: &TableMeta) -> u64 {
    let mut table = 0u64;
    let rc = gn_table_open(
        bmgr,
        meta.root_buffer_id,
        meta.key_type,
        meta.version,
        meta.field_types.as_ptr(),
        meta.field_types.len() as i32,
        &mut table,
    );
    if rc != GN_OK {
        fail(&format!("open table {}", meta.name), rc);
    }
    table
}

/// The oracle's column format: raw bytes as lower-case hex, and `toString()`
/// of the field value when the field holds nothing.
fn dump_row(name: &str, key: i64, body: &[u8], field_types: &[u8]) -> String {
    let mut body = Body { bytes: body, at: 0 };
    let mut line = format!("{name}\t{key}\t");
    for &t in field_types {
        match t {
            0 => line.push_str(&lower_hex(body.take(1))),
            1 => line.push_str(&lower_hex(body.take(2))),
            2 => line.push_str(&lower_hex(body.take(4))),
            3 => line.push_str(&lower_hex(body.take(8))),
            4 => match body.beer_var() {
                Some(b) => line.push_str(&lower_hex(b)),
                None => line.push_str("StringField: null"),
            },
            5 => match body.beer_var() {
                Some(b) => line.push_str(&lower_hex(b)),
                None => line.push_str("BinaryField: null"),
            },
            6 => line.push_str(&lower_hex(body.take(1))),
            7 => line.push_str(&lower_hex(body.take(10))),
            other => panic!("field type {other} is not part of the wire format"),
        }
        line.push('|');
    }
    line
}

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
    let oracle = PathBuf::from(format!("{}-xread-java.dump.txt", dir.display()));
    assert!(database.is_file(), "missing {}", database.display());
    assert!(oracle.is_file(), "missing {}", oracle.display());

    let bmgr = open_bmgr(&database);
    let parms = read_buffer(bmgr, PARMS_BUFFER_ID);
    let master_root = i32::from_be_bytes([parms[6], parms[7], parms[8], parms[9]]);
    eprintln!("parms: master table root buffer = {master_root}");

    let master = TableMeta {
        name: String::from("Master Table"),
        version: 0,
        root_buffer_id: master_root,
        key_type: LONG_TYPE,
        field_types: vec![4, 2, 2, 0, 5, 4, 2, 3, 2],
    };
    let master_handle = open_table(bmgr, &master);
    let mut wanted = Vec::new();
    for (_key, body) in rows(master_handle) {
        let mut b = Body { bytes: &body, at: 0 };
        let name = b
            .beer_var()
            .map(|raw| String::from_utf8_lossy(raw).into_owned())
            .unwrap_or_default();
        let version = b.int();
        let root_buffer_id = b.int();
        let key_type = b.byte();
        let field_types = b.beer_var().map(|raw| raw.to_vec()).unwrap_or_default();
        eprintln!(
            "master: {name} v{version} root={root_buffer_id} key={key_type} fields={field_types:?}"
        );
        if name == "Memory Blocks" || name == "Sub Memory Blocks" || name == "File Bytes" {
            wanted.push(TableMeta { name, version, root_buffer_id, key_type, field_types });
        }
    }

    let expected = std::fs::read_to_string(&oracle).expect("oracle text");
    let order = ["Memory Blocks", "Sub Memory Blocks", "File Bytes"];
    let mut lines = Vec::new();
    for name in order {
        let meta = wanted
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("the master table has no {name} table"));
        let table = open_table(bmgr, meta);
        let mut count = 0usize;
        for (key, body) in rows(table) {
            lines.push(dump_row(name, key, &body, &meta.field_types));
            count += 1;
        }
        // An empty table on both sides would let a broken reader pass silently.
        assert!(count > 0, "the {name} table has no rows to compare");
        eprintln!("{name}: {count} rows");
        let _ = gn_table_close(table);
        let _ = gn_table_dispose(table);
    }

    let mine = format!("{}\n", lines.join("\n"));
    assert_eq!(
        mine, expected,
        "the no-JVM reader disagrees with Java on the memory rows"
    );
    eprintln!("no-JVM reader matched all {} rows of {}", lines.len(), database.display());

    let _ = gn_table_dispose(master_handle);
    let _ = gn_table_close(master_handle);
    let _ = gn_bmgr_dispose(bmgr);
}

fn open_bmgr(database: &Path) -> u64 {
    let path = CString::new(database.to_string_lossy().into_owned()).expect("path");
    let mut bmgr = 0u64;
    let rc = gn_bmgr_open(path.as_ptr(), 0, 64 * 1024, 10, &mut bmgr);
    if rc != GN_OK {
        fail(&format!("open {}", database.display()), rc);
    }
    bmgr
}

fn read_buffer(bmgr: u64, id: i32) -> Vec<u8> {
    let mut size = 0i32;
    let rc = gn_bmgr_get_buffer_size(bmgr, &mut size);
    if rc != GN_OK {
        fail("get buffer size", rc);
    }
    let mut data = vec![0u8; size as usize];
    let mut buf = GnBuf {
        id,
        empty: 0,
        dirty: 0,
        _pad: [0; 2],
        data: data.as_mut_ptr(),
        data_len: size as u32,
    };
    let mut out_id = 0i32;
    let mut empty = 0u8;
    let mut dirty = 0u8;
    let rc = gn_bmgr_get_buffer(bmgr, id, &mut buf, &mut out_id, &mut empty, &mut dirty);
    if rc != GN_OK {
        fail(&format!("read buffer {id}"), rc);
    }
    data
}
