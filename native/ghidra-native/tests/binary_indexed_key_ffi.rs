//! DBK-1: `IndexField(Binary, Long)` (`key_type` `0x35`) over the persistent
//! B+ tree engine.
//!
//! A binary indexed value is stored exactly like a `StringField` value --
//! `[i32 len][bytes]`, `len == -1` for null (`db/BinaryField.java:90-122`) --
//! with the fixed-width primary key appended (`db/IndexField.java:105-125`).
//! The var-key node family (types 3/4) assigns no key width, so the length
//! prefix drives decoding. Ordering is Java's `BinaryField.compareTo`
//! (`db/BinaryField.java:145-171`): unsigned bytes lexicographically, a shorter
//! prefix first, null before everything, then the primary key. That differs
//! from the `StringField` family, which compares UTF-16 code units.
//!
//! These tests drive the public FFI the Java shell uses: open, put, exact-key
//! range reads, delete, forward/reverse iteration and `findRecords`-shaped
//! value ranges.

use std::ffi::CStr;

use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open, gn_bmgr_save};
use ghidra_native::db::ffi_table::{
    gn_table_close, gn_table_delete_fieldkey, gn_table_iter_close, gn_table_open,
    gn_table_put_fieldkey, gn_table_raw_iter_next_page, gn_table_raw_iter_open,
    gn_table_raw_iter_open_range, gn_table_raw_iter_open_reverse,
};

/// `0x35` = `(LongField 3) << 4 | BinaryField 5`.
const KEY_TYPE_BINARY_LONG: u8 = 0x35;
/// `0x34` = `(LongField 3) << 4 | StringField 4`, kept as the string twin.
const KEY_TYPE_STRING_LONG: u8 = 0x34;

const GN_OK: i32 = 0;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn open_mem_bmgr() -> u64 {
    let mut handle = 0u64;
    let rc = gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut handle);
    assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
    assert_ne!(handle, 0);
    handle
}

fn open_file_bmgr(path: &std::path::Path) -> u64 {
    use std::ffi::CString;
    let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
    let mut handle = 0u64;
    let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut handle);
    assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
    assert_ne!(handle, 0);
    handle
}

fn temp_path(tag: &str) -> std::path::PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("gn_{tag}_{}_{nanos}.gbf", std::process::id()));
    ghidra_native::db::bfile::BufferFile::create(&path, 1024)
        .expect("create temporary .gbf")
        .close()
        .expect("close temporary .gbf");
    path
}

/// Full stored index key: `[i32 len][value][i64 primary]`; `None` is the
/// `BinaryField` null (`len == -1`).
fn bkey(value: Option<&[u8]>, primary: i64) -> Vec<u8> {
    let mut key = match value {
        Some(value) => {
            let mut bytes = (value.len() as i32).to_be_bytes().to_vec();
            bytes.extend_from_slice(value);
            bytes
        }
        None => (-1i32).to_be_bytes().to_vec(),
    };
    key.extend_from_slice(&primary.to_be_bytes());
    key
}

fn open_table(bm: u64, root: i32, key_type: u8) -> u64 {
    let mut table = 0u64;
    let rc = gn_table_open(bm, root, key_type, 0, std::ptr::null(), 0, &mut table);
    assert_eq!(rc, GN_OK, "table open failed: {}", last_error());
    assert_ne!(table, 0);
    table
}

fn put(table: u64, key: &[u8], root: &mut i32) -> u8 {
    let mut inserted = 0u8;
    let rc = gn_table_put_fieldkey(
        table,
        key.as_ptr(),
        key.len() as i32,
        std::ptr::null(),
        0,
        root,
        &mut inserted,
    );
    assert_eq!(rc, GN_OK, "put {:?}: {}", key, last_error());
    inserted
}

fn delete(table: u64, key: &[u8], root: &mut i32) -> u8 {
    let mut deleted = 0u8;
    let rc = gn_table_delete_fieldkey(table, key.as_ptr(), key.len() as i32, root, &mut deleted);
    assert_eq!(rc, GN_OK, "delete {:?}: {}", key, last_error());
    deleted
}

/// `min_flags`/`max_flags`: 0 = unbounded, 1 = inclusive, 2 = exclusive.
fn open_range(
    table: u64,
    min: &[u8],
    min_flags: u8,
    max: &[u8],
    max_flags: u8,
    direction: u8,
) -> (i32, u64) {
    let mut cursor = 0u64;
    let rc = gn_table_raw_iter_open_range(
        table,
        if min.is_empty() {
            std::ptr::null()
        } else {
            min.as_ptr()
        },
        min.len() as i32,
        min_flags,
        if max.is_empty() {
            std::ptr::null()
        } else {
            max.as_ptr()
        },
        max.len() as i32,
        max_flags,
        direction,
        &mut cursor,
    );
    (rc, cursor)
}

fn raw_page(cursor: u64, direction: u8, cap: i32) -> (i32, i32, i32, Vec<u8>) {
    let mut buffer = vec![0u8; cap.max(0) as usize];
    let mut entries = -1i32;
    let mut bytes = -1i32;
    let rc = gn_table_raw_iter_next_page(
        cursor,
        direction,
        buffer.as_mut_ptr(),
        cap,
        &mut entries,
        &mut bytes,
    );
    (rc, entries, bytes, buffer)
}

/// `[keyLen:u32be][key][bodyLen:i32be][body]` page decoding.
fn decode_page(bytes: &[u8], count: i32) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut decoded = Vec::new();
    let mut offset = 0usize;
    for _ in 0..count.max(0) {
        let key_len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let key = bytes[offset..offset + key_len].to_vec();
        offset += key_len;
        let body_len = i32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
        offset += 4;
        let body_len = body_len.max(0) as usize;
        let body = bytes[offset..offset + body_len].to_vec();
        offset += body_len;
        decoded.push((key, body));
    }
    decoded
}

fn range_rows(table: u64, min: &[u8], max: &[u8]) -> Vec<Vec<u8>> {
    let (rc, cursor) = open_range(table, min, 1, max, 1, 0);
    assert_eq!(rc, GN_OK, "range open: {}", last_error());
    let (rc, entries, _, page) = raw_page(cursor, 0, 64 * 1024);
    assert_eq!(rc, GN_OK, "range page: {}", last_error());
    let rows: Vec<Vec<u8>> = decode_page(&page, entries)
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    rows
}

fn all_rows(table: u64, direction: u8) -> Vec<Vec<u8>> {
    let mut cursor = 0u64;
    let rc = if direction == 0 {
        gn_table_raw_iter_open(table, &mut cursor)
    } else {
        gn_table_raw_iter_open_reverse(table, &mut cursor)
    };
    assert_eq!(rc, GN_OK, "raw iterator open: {}", last_error());
    let (rc, entries, _, page) = raw_page(cursor, direction, 64 * 1024);
    assert_eq!(rc, GN_OK, "raw iterator page: {}", last_error());
    let rows: Vec<Vec<u8>> = decode_page(&page, entries)
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    rows
}

/// A binary indexed key of every width (empty, one byte, eight bytes, and a
/// value long enough to blow past Java's 64-byte index truncation) inserts,
/// reads back by exact key, deletes and iterates both ways, and the rows are
/// still there after a save/reopen.
#[test]
fn binary_indexed_key_roundtrips_empty_short_and_long_values() {
    let path = temp_path("binary_indexed_roundtrip");
    let bm = open_file_bmgr(&path);
    let table = open_table(bm, -1, KEY_TYPE_BINARY_LONG);

    let empty: &[u8] = &[];
    let one = [0x00u8];
    let eight = [0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let long: Vec<u8> = std::iter::once(0x00u8)
        .chain(std::iter::repeat(0xAA).take(99))
        .collect();
    let cases: [(&[u8], i64); 4] = [(empty, 100), (&one, 101), (&eight, 102), (&long, 103)];

    let mut root = -1i32;
    // Insert out of iteration order so ordering is produced by the tree.
    for (value, primary) in [cases[2], cases[0], cases[3], cases[1]] {
        assert_eq!(put(table, &bkey(Some(value), primary), &mut root), 1);
    }
    assert!(root >= 0);

    // Exact-key reads hit the right row (this is the `Table.getRecord` shape:
    // index value + primary key).
    for (value, primary) in cases {
        let key = bkey(Some(value), primary);
        assert_eq!(range_rows(table, &key, &key), vec![key.clone()]);
    }

    // Unsigned byte order, shorter prefix first: empty < [00] < 00 01.. <
    // 00 AA... The primary key only breaks ties.
    let expected: Vec<Vec<u8>> = cases.iter().map(|(v, p)| bkey(Some(v), *p)).collect();
    assert_eq!(all_rows(table, 0), expected);
    let mut reversed = expected.clone();
    reversed.reverse();
    assert_eq!(all_rows(table, 1), reversed);

    // Delete the one-byte row; a repeat delete reports not-deleted.
    let one_key = bkey(Some(&one), 101);
    assert_eq!(delete(table, &one_key, &mut root), 1);
    assert_eq!(delete(table, &one_key, &mut root), 0);
    assert_eq!(range_rows(table, &one_key, &one_key), Vec::<Vec<u8>>::new());

    // The long key is real storage, not a side table: save and reopen by root.
    let saved = path.with_extension("saved.gbf");
    let saved_c = std::ffi::CString::new(saved.to_string_lossy().into_owned()).unwrap();
    assert_eq!(
        gn_bmgr_save(bm, saved_c.as_ptr(), std::ptr::null()),
        GN_OK,
        "save: {}",
        last_error()
    );
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);

    let bm = open_file_bmgr(&saved);
    let table = open_table(bm, root, KEY_TYPE_BINARY_LONG);
    let long_key = bkey(Some(&long), 103);
    assert_eq!(
        range_rows(table, &long_key, &long_key),
        vec![long_key.clone()]
    );
    assert_eq!(
        all_rows(table, 0),
        vec![bkey(Some(empty), 100), bkey(Some(&eight), 102), long_key,]
    );
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&saved);
}

/// Rows that share an index value are broken apart by the primary key in
/// ascending signed-long order, no matter which order they were inserted in.
#[test]
fn binary_indexed_tie_break_orders_primary_key_ascending() {
    let bm = open_mem_bmgr();
    let table = open_table(bm, -1, KEY_TYPE_BINARY_LONG);
    let value = [0x01u8, 0x02];
    let mut root = -1i32;
    for primary in [7i64, i64::MIN, -1, 42, 0, i64::MAX] {
        put(table, &bkey(Some(&value), primary), &mut root);
    }
    let expected: Vec<Vec<u8>> = [i64::MIN, -1, 0, 7, 42, i64::MAX]
        .iter()
        .map(|primary| bkey(Some(&value), *primary))
        .collect();
    assert_eq!(all_rows(table, 0), expected);
    let mut reversed = expected.clone();
    reversed.reverse();
    assert_eq!(all_rows(table, 1), reversed);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// Binary values sort as unsigned bytes: a `0x00` prefix sorts below `0x7f`,
/// `0x80` sorts above `0x7f` (not below, as a signed byte would), and `0xff`
/// sorts last. Null sorts before the empty value.
#[test]
fn binary_indexed_values_compare_as_unsigned_bytes() {
    let bm = open_mem_bmgr();
    let table = open_table(bm, -1, KEY_TYPE_BINARY_LONG);
    let mut root = -1i32;
    let values: [Option<&[u8]>; 7] = [
        Some(&[0xFF]),
        Some(&[0x80]),
        Some(&[0x7F]),
        Some(&[0x00, 0xFF]),
        Some(&[]),
        None,
        Some(&[0x00, 0x00]),
    ];
    // Insert in a scrambled order so the tree produces the ordering.
    for index in [3usize, 0, 6, 1, 5, 2, 4] {
        put(table, &bkey(values[index], index as i64), &mut root);
    }
    // null < empty < 00 00 < 00 ff < 7f < 80 < ff (unsigned, prefix first).
    let order = [5usize, 4, 6, 3, 2, 1, 0];
    let expected: Vec<Vec<u8>> = order
        .iter()
        .map(|index| bkey(values[*index], *index as i64))
        .collect();
    assert_eq!(all_rows(table, 0), expected);
    let mut reversed = expected.clone();
    reversed.reverse();
    assert_eq!(all_rows(table, 1), reversed);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// The same value bytes order differently under a binary index (`0x35`) than
/// under a string index (`0x34`): `BinaryField.compareTo` is unsigned bytes,
/// `StringField.compareTo` is UTF-16 code units. The bytes `ee 80 80` encode
/// U+E000 and `f0 90 80 80` encode U+10000, whose UTF-16 lead unit 0xD800
/// sorts *below* U+E000 while its first byte 0xF0 sorts *above* 0xEE.
#[test]
fn binary_indexed_order_differs_from_string_index_order() {
    let bm = open_mem_bmgr();
    let u_e000 = [0xEEu8, 0x80, 0x80];
    let u_10000 = [0xF0u8, 0x90, 0x80, 0x80];

    let binary_table = open_table(bm, -1, KEY_TYPE_BINARY_LONG);
    let mut root = -1i32;
    put(binary_table, &bkey(Some(&u_10000), 1), &mut root);
    put(binary_table, &bkey(Some(&u_e000), 2), &mut root);
    assert_eq!(
        all_rows(binary_table, 0),
        vec![bkey(Some(&u_e000), 2), bkey(Some(&u_10000), 1)],
        "a binary index orders the raw bytes unsigned"
    );

    let string_table = open_table(bm, -1, KEY_TYPE_STRING_LONG);
    let mut root = -1i32;
    put(string_table, &bkey(Some(&u_10000), 1), &mut root);
    put(string_table, &bkey(Some(&u_e000), 2), &mut root);
    assert_eq!(
        all_rows(string_table, 0),
        vec![bkey(Some(&u_10000), 1), bkey(Some(&u_e000), 2)],
        "a string index orders UTF-16 code units"
    );

    assert_eq!(gn_table_close(binary_table), GN_OK);
    assert_eq!(gn_table_close(string_table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// `findRecords` shape: a range over one index value returns every primary key
/// that carries it, ascending, and nothing from neighbouring values.
#[test]
fn binary_indexed_find_records_returns_every_primary_key() {
    let bm = open_mem_bmgr();
    let table = open_table(bm, -1, KEY_TYPE_BINARY_LONG);
    let target = [0xDEu8, 0xAD, 0xBE, 0xEF];
    let other = [0xDEu8, 0xAD, 0xBE, 0xF0];
    let mut root = -1i32;
    for primary in [9i64, 4, 100] {
        put(table, &bkey(Some(&target), primary), &mut root);
    }
    put(table, &bkey(Some(&other), 5), &mut root);
    put(table, &bkey(None, 6), &mut root);

    let all = range_rows(
        table,
        &bkey(Some(&target), i64::MIN),
        &bkey(Some(&target), i64::MAX),
    );
    assert_eq!(
        all,
        vec![
            bkey(Some(&target), 4),
            bkey(Some(&target), 9),
            bkey(Some(&target), 100),
        ]
    );

    // Upper bound inclusive on the middle primary key.
    let up_to_nine = range_rows(
        table,
        &bkey(Some(&target), i64::MIN),
        &bkey(Some(&target), 9),
    );
    assert_eq!(
        up_to_nine,
        vec![bkey(Some(&target), 4), bkey(Some(&target), 9)]
    );

    // Lower bound exclusive: strictly above primary 4.
    let (rc, cursor) = open_range(
        table,
        &bkey(Some(&target), 4),
        2,
        &bkey(Some(&target), i64::MAX),
        1,
        0,
    );
    assert_eq!(rc, GN_OK, "{}", last_error());
    let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    let rows: Vec<Vec<u8>> = decode_page(&page, entries)
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    assert_eq!(rows, vec![bkey(Some(&target), 9), bkey(Some(&target), 100)]);
    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// Growth through leaf splits and an interior root: 200 binary rows insert in
/// reverse order, read back in unsigned byte order both ways, and deletes keep
/// the tree readable.
#[test]
fn binary_indexed_tree_grows_across_leaf_splits() {
    let path = temp_path("binary_indexed_growth");
    let bm = open_file_bmgr(&path);
    let table = open_table(bm, -1, KEY_TYPE_BINARY_LONG);
    let mut root = -1i32;
    let mut first_root = -1i32;
    let rows: Vec<(Vec<u8>, i64)> = (0..200i64)
        .map(|primary| {
            (
                vec![(primary % 7) as u8, (primary % 251) as u8, 0x40],
                primary,
            )
        })
        .collect();
    for (index, (value, primary)) in rows.iter().enumerate().rev() {
        let inserted = put(table, &bkey(Some(value), *primary), &mut root);
        assert_eq!(inserted, 1, "row {index}");
        if index == rows.len() - 1 {
            first_root = root;
        }
    }
    assert_ne!(
        root, first_root,
        "200 inserts must have split the root leaf"
    );

    // Byte order of the value, then the primary key.
    let sorted = |rows: &[(Vec<u8>, i64)]| -> Vec<Vec<u8>> {
        let mut rows = rows.to_vec();
        rows.sort_by(|(left, left_pk), (right, right_pk)| {
            left.cmp(right).then(left_pk.cmp(right_pk))
        });
        rows.iter()
            .map(|(value, primary)| bkey(Some(value), *primary))
            .collect()
    };
    let expected = sorted(&rows);
    assert_eq!(all_rows(table, 0), expected);
    let mut reversed = expected.clone();
    reversed.reverse();
    assert_eq!(all_rows(table, 1), reversed);

    // Delete every third row; the survivors stay in order.
    for (index, (value, primary)) in rows.iter().enumerate() {
        if index % 3 == 0 {
            assert_eq!(delete(table, &bkey(Some(value), *primary), &mut root), 1);
        }
    }
    let survivors: Vec<(Vec<u8>, i64)> = rows
        .iter()
        .enumerate()
        .filter(|(index, _)| index % 3 != 0)
        .map(|(_, row)| row.clone())
        .collect();
    assert_eq!(all_rows(table, 0), sorted(&survivors));

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
}

/// A value whose stored key cannot fit a node is refused without corrupting
/// the table: the next well-sized insert still reads back.
#[test]
fn binary_indexed_oversized_value_is_refused_cleanly() {
    let path = temp_path("binary_indexed_oversize");
    let bm = open_file_bmgr(&path);
    let table = open_table(bm, -1, KEY_TYPE_BINARY_LONG);
    let mut root = -1i32;
    let oversized: Vec<u8> = vec![0x5A; 1200];
    let key = bkey(Some(&oversized), 1);
    let mut inserted = 0u8;
    let rc = gn_table_put_fieldkey(
        table,
        key.as_ptr(),
        key.len() as i32,
        std::ptr::null(),
        0,
        &mut root,
        &mut inserted,
    );
    assert!(
        rc != GN_OK,
        "a key wider than a node must be refused, got rc=0 inserted={inserted}"
    );
    assert_eq!(inserted, 0);

    // The refused write left no half-built root behind.
    let small = bkey(Some(&[1u8, 2, 3]), 7);
    assert_eq!(put(table, &small, &mut root), 1);
    assert_eq!(range_rows(table, &small, &small), vec![small]);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
}
