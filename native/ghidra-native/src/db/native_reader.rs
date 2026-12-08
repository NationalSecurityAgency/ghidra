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

/// `Schema.FIELD_EXTENSION_INDICATOR`: in a table's encoded field types it separates the
/// flat column types from the extension bytes that follow.
const FIELD_EXTENSION_INDICATOR: u8 = 255;

/// `Schema.SPARSE_FIELD_LIST_EXTENSION`: the extension type whose data is the sparse column
/// list. The byte right after `FIELD_EXTENSION_INDICATOR` is the extension type, so the
/// sparse column numbers start one byte later (reading them from the indicator itself made
/// the first sparse index appear to be the extension type — see DA82).
const SPARSE_FIELD_LIST_EXTENSION: u8 = 1;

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
    /// The encoded type of every schema column, in column order. `Schema.getEncodedFieldTypes`
    /// writes these first and then the sparse column indexes after `FIELD_EXTENSION_INDICATOR`,
    /// so the types of sparse columns are here too.
    pub fn column_types(&self) -> &[u8] {
        match self.field_types.iter().position(|t| *t == FIELD_EXTENSION_INDICATOR) {
            Some(at) => &self.field_types[..at],
            None => self.field_types.as_slice(),
        }
    }

    /// The bytes after the field extension indicator, starting with the extension type.
    pub fn extension_data(&self) -> Option<&[u8]> {
        self.field_types
            .iter()
            .position(|t| *t == FIELD_EXTENSION_INDICATOR)
            .map(|at| &self.field_types[at + 1..])
    }

    /// The column indexes that are sparse, ascending — a sparse column's value is written
    /// only when it holds one. `Schema.initializeFields` reads these as
    /// `[FIELD_EXTENSION_INDICATOR][SPARSE_FIELD_LIST_EXTENSION][column indexes...]`
    /// (`db/Schema.java:236-260`), so the type byte has to be skipped.
    pub fn sparse_columns(&self) -> &[u8] {
        let ext = match self.extension_data() {
            Some(bytes) => bytes,
            None => return &[],
        };
        if ext.first() != Some(&SPARSE_FIELD_LIST_EXTENSION) {
            return &[];
        }
        let data = &ext[1..];
        match data.iter().position(|b| *b == FIELD_EXTENSION_INDICATOR) {
            Some(end) => &data[..end],
            None => data,
        }
    }

    pub fn is_sparse(&self, column: usize) -> bool {
        self.sparse_columns().iter().any(|c| *c as usize == column)
    }

    /// Schema column count.
    pub fn column_count(&self) -> usize {
        self.column_types().len()
    }

    /// Whether this reader can open the table at all: long keys, every field type inside
    /// the wire format we decode, and fewer sparse columns than the 128 the Java codec
    /// refuses to roundtrip (`db/DBRecordCodec.java:64`).
    pub fn reader_can_open(&self) -> bool {
        self.key_type == LONG_TYPE
            && self.column_types().iter().all(|t| *t <= 7)
            && self.sparse_columns().len() < 128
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
                lines.push(dump_row(name, *key, body, meta)?);
            }
            counts.push((name.clone(), rows.len()));
        }
        Ok((lines, counts))
    }

    pub fn dispose(self) {
        let _ = gn_bmgr_dispose(self.bmgr);
    }

    /// Row digest of one table: count plus key/body FNV hashes, comparable with what
    /// `TableDigest.java` computes over the same table on the Java side.
    pub fn digest(&self, meta: &TableMeta) -> Result<TableDigest, String> {
        if !meta.reader_can_open() {
            return Err(format!("{} is not a long-key table this reader decodes", meta.name));
        }
        let rows = self.rows(meta)?;
        let mut key_fnv = FNV_OFFSET;
        let mut body_fnv = FNV_OFFSET;
        for (key, body) in &rows {
            key_fnv = fnv1a(key_fnv, &key.to_be_bytes());
            for value in decode_columns(body, meta)?.iter() {
                match value {
                    Some(bytes) => {
                        body_fnv = fnv1a(body_fnv, &(bytes.len() as i32).to_be_bytes());
                        body_fnv = fnv1a(body_fnv, bytes);
                    }
                    None => body_fnv = fnv1a(body_fnv, &(-1i32).to_be_bytes()),
                }
            }
        }
        Ok(TableDigest { count: rows.len(), key_fnv, body_fnv })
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

/// One table's row digest: a count plus two FNV-1a 64 hashes, so a JVM-free reader can
/// claim more than "the row count matches".
#[derive(Debug, Clone, Copy)]
pub struct TableDigest {
    pub count: usize,
    /// FNV-1a over every key as 8 big-endian bytes.
    pub key_fnv: u64,
    /// FNV-1a over every column value, each prefixed by its 4-byte length (`-1` for "no
    /// value"), in schema order — the shape `TableDigest.java` hashes on the Java side.
    pub body_fnv: u64,
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a(mut state: u64, bytes: &[u8]) -> u64 {
    for b in bytes {
        state ^= *b as u64;
        state = state.wrapping_mul(FNV_PRIME);
    }
    state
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

/// One column's value: `None` for the "no value" sentinel of the variable-length types.
fn column_value<'a>(cursor: &mut Body<'a>, t: u8) -> Result<Option<&'a [u8]>, String> {
    Ok(Some(match t {
        0 => cursor.take(1)?,
        1 => cursor.take(2)?,
        2 => cursor.take(4)?,
        3 => cursor.take(8)?,
        4 | 5 => return cursor.beer_var(),
        6 => cursor.take(1)?,
        7 => cursor.take(10)?,
        other => return Err(format!("field type {other} is not part of the wire format")),
    }))
}

/// Zero bytes for the fixed-width field types, used to fill in a sparse column a row did not
/// write: Java's `DBRecord.getBinaryData` reports that column as the field's zero value
/// (only the variable-length types stay `null`), so the digest has to reproduce it.
const ZEROS: [u8; 10] = [0; 10];

fn zero_fill(t: u8) -> Option<&'static [u8]> {
    match t {
        0 | 6 => Some(&ZEROS[..1]),
        1 => Some(&ZEROS[..2]),
        2 => Some(&ZEROS[..4]),
        3 => Some(&ZEROS[..8]),
        7 => Some(&ZEROS[..10]),
        _ => None,
    }
}

/// One record body decoded into per-column values, in schema order. `None` is a column that
/// holds no value: a null variable-length field. A sparse column the row did not write is
/// returned as its field's zero value, which is what Java sees.
pub fn decode_columns<'a>(
    body: &'a [u8],
    meta: &TableMeta,
) -> Result<Vec<Option<&'a [u8]>>, String> {
    let types = meta.column_types();
    let mut cursor = Body { bytes: body, at: 0 };
    let mut values: Vec<Option<&'a [u8]>> = vec![None; types.len()];
    // Non-sparse columns come first, in column order (`db/DBRecordCodec.java:29-31`).
    for column in 0..types.len() {
        if !meta.is_sparse(column) {
            values[column] = column_value(&mut cursor, types[column])?;
        }
    }
    // Then the count of present sparse columns and, ascending, each column with its value.
    if !meta.sparse_columns().is_empty() {
        let present = cursor.byte()? as i8;
        if present < 0 {
            return Err(format!("a sparse row reports {present} present columns"));
        }
        for _ in 0..present {
            let column = cursor.byte()? as usize;
            let t = *types.get(column).ok_or_else(|| {
                format!(
                    "a sparse row names column {column} but the schema has {} columns",
                    types.len()
                )
            })?;
            values[column] = column_value(&mut cursor, t)?;
        }
    }
    // A sparse column the row did not write still reads as the field's zero value, not as
    // "no value" — Java fills it in when it decodes the row (`db/SparseRecord`), and the
    // digest has to agree with what Java reports.
    for column in 0..types.len() {
        if meta.is_sparse(column) && values[column].is_none() {
            values[column] = zero_fill(types[column]);
        }
    }
    Ok(values)
}

/// The oracle's column format: raw bytes as lower-case hex, and the field's `toString()`
/// when it holds nothing.
pub fn dump_row(name: &str, key: i64, body: &[u8], meta: &TableMeta) -> Result<String, String> {
    let values = decode_columns(body, meta)?;
    let types = meta.column_types();
    let mut line = format!("{name}\t{key}\t");
    for (column, value) in values.iter().enumerate() {
        match value {
            Some(bytes) => line.push_str(&lower_hex(bytes)),
            None => line.push_str(match types[column] {
                4 => "StringField: null",
                5 => "BinaryField: null",
                _ => "null",
            }),
        }
        line.push('|');
    }
    Ok(line)
}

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
/// `Long.toHexString` does not zero-pad, so a hash starting with 0 arrives one to sixteen
/// digits long; both sides are compared as `u64`, never as text.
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
        // `dbdump` writes its own progress lines to stderr; a user who redirects `2>&1`
        // into the oracle file gets them mixed in. That prefix is unambiguously ours, so
        // it is skipped rather than treated as a malformed digest.
        if line.starts_with("dbdump: ") {
            continue;
        }
        let at = number + 1;
        let rest = line.strip_prefix("DIGEST ").ok_or_else(|| {
            format!("oracle line {at} does not start with 'DIGEST ': {line}")
        })?;
        if rest.contains("missing=") {
            return Err(format!(
                "oracle line {at} says the Java side has no such table: {line}"
            ));
        }
        if rest.contains("error=") {
            return Err(format!("oracle line {at} is an error line: {line}"));
        }
        // A table name may contain spaces (`Label History`), so the boundary is the
        // first ` count=` field, not the first space.
        let split_at = rest
            .find(" count=")
            .ok_or_else(|| format!("oracle line {at} has no digest fields: {line}"))?;
        let name = rest[..split_at].to_string();
        if name.is_empty() {
            return Err(format!("oracle line {at} has no table name"));
        }
        let tail = &rest[split_at + 1..];
        let mut count: Option<usize> = None;
        let mut key_fnv: Option<u64> = None;
        let mut body_fnv: Option<u64> = None;
        for field in tail.split_whitespace() {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| format!("oracle line {at} has a field without '=': {field}"))?;
            match key {
                "count" => {
                    count = Some(
                        value
                            .parse()
                            .map_err(|_| format!("oracle line {at}: bad count {value}"))?,
                    )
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
            _ => {
                return Err(format!(
                    "oracle line {at} is missing count/keyfnv/bodyfnv: {line}"
                ))
            }
        };
        if out.iter().any(|d| d.name == name) {
            return Err(format!("oracle names the table {name} twice"));
        }
        out.push(OracleDigest {
            name,
            count,
            key_fnv,
            body_fnv,
        });
    }
    if out.is_empty() {
        return Err(String::from(
            "the oracle file has no DIGEST line; refusing to verify nothing",
        ));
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
                    detail: String::from(
                        "the oracle says this table has no rows; an empty table cannot prove a reader works",
                    ),
                };
            }
            let got = match actual.iter().find(|(name, _)| *name == want.name) {
                Some((_, Ok(digest))) => digest,
                Some((_, Err(e))) => {
                    return TableCheck::Fail {
                        name: want.name.clone(),
                        detail: e.clone(),
                    }
                }
                None => {
                    return TableCheck::Fail {
                        name: want.name.clone(),
                        detail: String::from(
                            "the reader did not produce a digest for this table",
                        ),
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
                    detail: format!(
                        "keyfnv oracle={:016x} reader={:016x}",
                        want.key_fnv, got.key_fnv
                    ),
                };
            }
            if got.body_fnv != want.body_fnv {
                return TableCheck::Fail {
                    name: want.name.clone(),
                    detail: format!(
                        "bodyfnv oracle={:016x} reader={:016x}",
                        want.body_fnv, got.body_fnv
                    ),
                };
            }
            TableCheck::Pass {
                name: want.name.clone(),
                count: got.count,
            }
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
        !self.checks.is_empty()
            && self
                .checks
                .iter()
                .all(|c| matches!(c, TableCheck::Pass { .. }))
    }

    pub fn lines(&self) -> Vec<String> {
        self.checks
            .iter()
            .map(|check| match check {
                TableCheck::Pass { name, count } => {
                    format!("VERIFY {name} PASS count={count}")
                }
                TableCheck::Fail { name, detail } => {
                    format!("VERIFY {name} FAIL {detail}")
                }
            })
            .collect()
    }
}
