//! Read a Ghidra database's tables with no JVM at all (stage A evidence reader).
//!
//! This is the reusable half of the "no JVM can read the rows" evidence that every
//! L2 slice has to produce (`rust-engine-roadmap.md` §2.3): open a `.gbf`, walk the
//! master table to learn each table's root buffer, key type and field types, then
//! iterate rows and print them in the oracle's column format. Nothing here knows
//! about memory blocks, symbols or functions — a slice supplies the table names.
//!
//! Everything goes through the production C ABI (`gn_bmgr_*` / `gn_table_*`), so the
//! reader exercises exactly the surface an external embedder would use. Errors come
//! back as `Err(String)` carrying the kernel's own message; no panic escapes.
//!
//! Wire formats relied on (both are Java's, not ours):
//! * `DBRecord.write` lays the fields out back to back in declaration order
//!   (`db/DBRecord.java:458-463`), and `StringField`/`BinaryField` prefix their
//!   bytes with a big-endian length, `-1` meaning "no value"
//!   (`db/StringField.java:108`).
//! * An iteration page is `[key:i64be][bodyLen:i32be][body]` per entry
//!   (`src/db/table.rs`).

use crate::db::ffi_bfile::GnBuf;
use crate::db::ffi_bmgr::{
    gn_bmgr_dispose, gn_bmgr_get_buffer, gn_bmgr_get_buffer_size, gn_bmgr_open,
};
use crate::db::ffi_table::{
    gn_table_close, gn_table_dispose, gn_table_iter_close, gn_table_iter_next_page,
    gn_table_iter_open, gn_table_open,
};
use crate::gn_last_error;
use std::ffi::{CStr, CString};
use std::path::Path;

/// Long-key tables only: `gn_table_open` rejects any other key type
/// (`src/db/ffi_table.rs:94-96`).
pub const LONG_TYPE: u8 = 3;
/// `DBParms` parm 0 holds the master table's root buffer id
/// (`db/DBParms.java:42-48`, field offsets via `db/DBParms.java`).
const PARMS_BUFFER_ID: i32 = 0;
const PAGE_CAP: usize = 256 * 1024;
/// The master table's own schema (`db/TableRecord.java`, nine fields).
const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];

fn last_error() -> String {
    let ptr = gn_last_error();
    if ptr.is_null() {
        return String::from("(no message)");
    }
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

fn failed<T>(what: &str, rc: i32) -> Result<T, String> {
    Err(format!("{what} failed with {rc}: {}", last_error()))
}

/// What one master-table record says about one table.
#[derive(Debug, Clone)]
pub struct TableMeta {
    pub name: String,
    pub version: i32,
    pub root_buffer_id: i32,
    pub key_type: u8,
    pub field_types: Vec<u8>,
}

impl TableMeta {
    /// Whether this reader can open the table at all: long keys and every field type
    /// inside the wire format we decode.
    pub fn reader_can_open(&self) -> bool {
        self.key_type == LONG_TYPE && self.field_types.iter().all(|t| *t <= 7)
    }
}

/// An open database: only the buffer manager, plus the page size it reports.
pub struct Database {
    bmgr: u64,
    buffer_size: i32,
    /// Read once at open time: the kernel keeps buffer 0 locked while any table handle
    /// exists, so re-reading the parms later fails with "Locked buffer: 0".
    master_root: i32,
}

impl Database {
    pub fn open(path: &Path) -> Result<Database, String> {
        let text = path
            .to_str()
            .ok_or_else(|| String::from("database path is not valid UTF-8"))?;
        let c_path = CString::new(text).map_err(|_| String::from("path contains a NUL byte"))?;
        let mut bmgr = 0u64;
        // requested_buffer_size = 0: adopt the page size recorded in the file header.
        let rc = gn_bmgr_open(c_path.as_ptr(), 0, 64 * 1024, 10, &mut bmgr);
        if rc != crate::GN_OK {
            return failed(&format!("open {}", path.display()), rc);
        }
        let mut size = 0i32;
        let rc = gn_bmgr_get_buffer_size(bmgr, &mut size);
        if rc != crate::GN_OK {
            return failed("buffer size", rc);
        }
        let mut database = Database { bmgr, buffer_size: size, master_root: 0 };
        database.master_root = database.read_master_root()?;
        Ok(database)
    }

    pub fn buffer_size(&self) -> i32 {
        self.buffer_size
    }

    /// Read one buffer's bytes, copying them out of the kernel's page.
    pub fn read_buffer(&self, id: i32) -> Result<Vec<u8>, String> {
        let mut data = vec![0u8; self.buffer_size.max(0) as usize];
        let mut buf = GnBuf {
            id,
            empty: 0,
            dirty: 0,
            _pad: [0; 2],
            data: data.as_mut_ptr(),
            data_len: data.len() as u32,
        };
        let mut out_id = 0i32;
        let mut empty = 0u8;
        let mut dirty = 0u8;
        let rc = gn_bmgr_get_buffer(self.bmgr, id, &mut buf, &mut out_id, &mut empty, &mut dirty);
        if rc != crate::GN_OK {
            return failed(&format!("read buffer {id}"), rc);
        }
        Ok(data)
    }

    /// The master table's root buffer id, from `DBParms.length`/parm 0
    /// (`db/DBParms.java:135`).
    pub fn master_root(&self) -> i32 {
        self.master_root
    }

    fn read_master_root(&self) -> Result<i32, String> {
        let parms = self.read_buffer(PARMS_BUFFER_ID)?;
        if parms.len() < 10 {
            return Err(format!("parms buffer is only {} bytes", parms.len()));
        }
        Ok(i32::from_be_bytes([parms[6], parms[7], parms[8], parms[9]]))
    }

    /// Every table the database knows about, in the master table's key order.
    pub fn master(&self) -> Result<Vec<TableMeta>, String> {
        let master = TableMeta {
            name: String::from("Master Table"),
            version: 0,
            root_buffer_id: self.master_root(),
            key_type: LONG_TYPE,
            field_types: MASTER_FIELDS.to_vec(),
        };
        let mut out = Vec::new();
        for (_key, body) in self.rows(&master)? {
            let mut b = Body { bytes: &body, at: 0 };
            let name = b
                .beer_var()?
                .map(|raw| String::from_utf8_lossy(raw).into_owned())
                .unwrap_or_default();
            let version = b.int()?;
            let root_buffer_id = b.int()?;
            let key_type = b.byte()?;
            let field_types = b.beer_var()?.map(|raw| raw.to_vec()).unwrap_or_default();
            out.push(TableMeta { name, version, root_buffer_id, key_type, field_types });
        }
        Ok(out)
    }

    /// Rows of one table, ascending by key: `(key, encoded body)`.
    pub fn rows(&self, meta: &TableMeta) -> Result<Vec<(i64, Vec<u8>)>, String> {
        let mut table = 0u64;
        let rc = gn_table_open(
            self.bmgr,
            meta.root_buffer_id,
            meta.key_type,
            meta.version,
            meta.field_types.as_ptr(),
            meta.field_types.len() as i32,
            &mut table,
        );
        if rc != crate::GN_OK {
            return failed(&format!("open table {}", meta.name), rc);
        }
        let result = self.iter_table(table);
        let _ = gn_table_close(table);
        let _ = gn_table_dispose(table);
        result
    }

    fn iter_table(&self, table: u64) -> Result<Vec<(i64, Vec<u8>)>, String> {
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
        if rc != crate::GN_OK {
            return failed("table iter open", rc);
        }
        let mut out = Vec::new();
        loop {
            for (key, body) in entries(&page, bytes_out)? {
                out.push((key, body.to_vec()));
            }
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
            if rc != crate::GN_OK {
                let _ = gn_table_iter_close(cursor);
                return failed("table iter next page", rc);
            }
        }
        let _ = gn_table_iter_close(cursor);
        Ok(out)
    }

    /// Oracle-format lines for the named tables, in the order given, plus each table's
    /// row count. Errors if a table is missing or unreadable by this reader; an empty
    /// table is an error too, because "empty on both sides" would let a broken reader pass.
    pub fn dump(&self, names: &[String]) -> Result<(Vec<String>, Vec<(String, usize)>), String> {
        let metas = self.master()?;
        let mut lines = Vec::new();
        let mut counts: Vec<(String, usize)> = Vec::new();
        for name in names {
            let meta = metas
                .iter()
                .find(|m| m.name == *name)
                .ok_or_else(|| format!("the master table has no {name} table"))?;
            if !meta.reader_can_open() {
                return Err(format!(
                    "{name} has key type {} and fields {:?}; this reader only decodes long-key tables",
                    meta.key_type, meta.field_types
                ));
            }
            let rows = self.rows(meta)?;
            if rows.is_empty() {
                return Err(format!("the {name} table has no rows to compare"));
            }
            for (key, body) in &rows {
                lines.push(dump_row(name, *key, body, &meta.field_types)?);
            }
            counts.push((name.clone(), rows.len()));
        }
        Ok((lines, counts))
    }

    pub fn dispose(self) {
        let _ = gn_bmgr_dispose(self.bmgr);
    }
}

/// A cursor over one encoded record body (`DBRecord.write` lays the fields out back to
/// back, in declaration order).
pub struct Body<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Body<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at + n;
        if end > self.bytes.len() {
            return Err(format!(
                "record body is truncated: wanted {} bytes at {}, body is {}",
                n,
                self.at,
                self.bytes.len()
            ));
        }
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Ok(slice)
    }

    pub fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub fn int(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A variable-length field: `-1` means "no value" (`StringField.write` and
    /// `BinaryField.write` both use that sentinel).
    pub fn beer_var(&mut self) -> Result<Option<&'a [u8]>, String> {
        let len = self.int()?;
        if len < 0 {
            return Ok(None);
        }
        Ok(Some(self.take(len as usize)?))
    }
}

pub fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// One decoded page: `[key:i64be][bodyLen:i32be][body]` per entry.
fn entries(page: &[u8], bytes_out: i32) -> Result<Vec<(i64, &[u8])>, String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    if bytes_out < 0 || bytes_out as usize > page.len() {
        return Err(format!("page reports {bytes_out} bytes, buffer is {}", page.len()));
    }
    let end_of_page = bytes_out as usize;
    while at + 12 <= end_of_page {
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
        if end > end_of_page {
            return Err(format!("an entry overruns the page at {at}"));
        }
        out.push((key, &page[start..end]));
        at = end;
    }
    Ok(out)
}

/// The oracle's column format: raw bytes as lower-case hex, and the field's `toString()`
/// when it holds nothing.
pub fn dump_row(name: &str, key: i64, body: &[u8], field_types: &[u8]) -> Result<String, String> {
    let mut cursor = Body { bytes: body, at: 0 };
    let mut line = format!("{name}\t{key}\t");
    for &t in field_types {
        match t {
            0 => line.push_str(&lower_hex(cursor.take(1)?)),
            1 => line.push_str(&lower_hex(cursor.take(2)?)),
            2 => line.push_str(&lower_hex(cursor.take(4)?)),
            3 => line.push_str(&lower_hex(cursor.take(8)?)),
            4 => match cursor.beer_var()? {
                Some(b) => line.push_str(&lower_hex(b)),
                None => line.push_str("StringField: null"),
            },
            5 => match cursor.beer_var()? {
                Some(b) => line.push_str(&lower_hex(b)),
                None => line.push_str("BinaryField: null"),
            },
            6 => line.push_str(&lower_hex(cursor.take(1)?)),
            7 => line.push_str(&lower_hex(cursor.take(10)?)),
            other => return Err(format!("field type {other} is not part of the wire format")),
        }
        line.push('|');
    }
    Ok(line)
}
