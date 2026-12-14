//! LS-4 M1 T4: the raw-key C ABI over index backing tables (§7.4 extension).
//!
//! These run against the persistent B+ tree engine — an integration test is the
//! only build where `table::` resolves to `btree::engine` (`cfg(test)` compiles
//! the in-memory engine instead), and the shared buffer manager is the same one
//! the Java side drives, so the node images below are laid out exactly as
//! `db/FixedKeyRecordNode.java` writes them.

use std::ffi::CStr;

use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_close, gn_bmgr_create_buffer_view, gn_bmgr_open, gn_bmgr_save, gn_bmgr_unpin_buffer,
};
use ghidra_native::db::ffi_table::{
    gn_table_close, gn_table_delete, gn_table_delete_fieldkey, gn_table_get,
    gn_table_get_statistics, gn_table_has, gn_table_iter_close, gn_table_open, gn_table_put,
    gn_table_put_fieldkey, gn_table_raw_iter_next_page, gn_table_raw_iter_open,
    gn_table_raw_iter_open_range, gn_table_raw_iter_open_reverse,
};

/// `lib.rs` keeps the status codes crate-private; the ABI values are stable.
const GN_OK: i32 = 0;
const GN_E_ILLEGAL_ARG: i32 = -4;
const GN_E_BUFFER_TOO_SMALL: i32 = -9;
const GN_E_BAD_HANDLE: i32 = -100;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn open_bmgr() -> u64 {
    let mut handle = 0u64;
    let rc = gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut handle);
    assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
    assert_ne!(handle, 0);
    handle
}

/// Store a node image in a fresh buffer and return its id.  A block holds the
/// node image itself (byte 0 is the node type); the 5-byte `BufferMgr` header is
/// not part of it.  The bytes go in through a pinned view — the same flow the
/// Java node writer uses (`BufferMgr.createBuffer` -> pin -> write -> release).
fn write_node(bm: u64, build: impl FnOnce(usize) -> Vec<u8>) -> i32 {
    let mut id = 0i32;
    let mut ptr: *mut u8 = std::ptr::null_mut();
    let mut len = 0i32;
    assert_eq!(
        gn_bmgr_create_buffer_view(bm, &mut id, &mut ptr, &mut len),
        GN_OK,
        "buffer create failed: {}",
        last_error()
    );
    let size = len as usize;
    // The node lays its records out against the end of the *buffer*, so the image
    // builder needs the buffer's byte length, not the size of its own header area.
    let image = build(size);
    assert!(image.len() <= size, "node image exceeds one buffer");
    unsafe {
        std::ptr::copy_nonoverlapping(image.as_ptr(), ptr, image.len());
        std::ptr::write_bytes(ptr.add(image.len()), 0, size - image.len());
    }
    assert_eq!(
        gn_bmgr_unpin_buffer(bm, id, 0, std::ptr::null(), 1, 0),
        GN_OK,
        "buffer unpin failed: {}",
        last_error()
    );
    id
}
/// Fixed-key leaf (node type 6): `[key][RecOff][Ind]` entries from byte 13
/// (`db/FixedKeyRecordNode.java`).  A zero record length — index backing tables
/// have no body columns — makes every body empty, and records are packed from the
/// end of the node so their offsets descend.
fn fixed_key_leaf(size: usize, key_width: usize, keys: &[Vec<u8>]) -> Vec<u8> {
    let mut image = vec![0u8; 13 + keys.len() * (key_width + 5)];
    image[0] = 6;
    image[1..5].copy_from_slice(&(keys.len() as u32).to_be_bytes());
    image[5..9].copy_from_slice(&(-1i32).to_be_bytes());
    image[9..13].copy_from_slice(&(-1i32).to_be_bytes());
    let mut offset = 13;
    // Records are packed from the end of the node and their offsets descend, so
    // index 0 sits closest to the buffer end. With no body columns every record
    // starts at the buffer end and every body is empty.
    let end = size as u32;
    for key in keys {
        assert_eq!(key.len(), key_width);
        image[offset..offset + key_width].copy_from_slice(key);
        image[offset + key_width..offset + key_width + 4].copy_from_slice(&end.to_be_bytes());
        image[offset + key_width + 4] = 0;
        offset += key_width + 5;
    }
    image
}

fn raw_page(cursor: u64, direction: u8, cap: i32) -> (i32, i32, i32, Vec<u8>) {
    let mut buffer = vec![0u8; cap.max(0) as usize];
    let mut entries = -1i32;
    let mut bytes = -1i32;
    let rc = if cap < 0 {
        gn_table_raw_iter_next_page(
            cursor,
            direction,
            std::ptr::null_mut(),
            cap,
            &mut entries,
            &mut bytes,
        )
    } else {
        gn_table_raw_iter_next_page(
            cursor,
            direction,
            buffer.as_mut_ptr(),
            cap,
            &mut entries,
            &mut bytes,
        )
    };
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

fn index_field_long_long(primary: i64) -> Vec<u8> {
    let mut key = vec![0u8; 8];
    key.extend_from_slice(&primary.to_be_bytes());
    key
}

/// The raw iterator hands an index table's field bytes back verbatim, and every
/// long-key entry point rejects the same handle instead of reading those bytes as
/// one `i64` key plus a short record.
#[test]
fn raw_key_table_yields_field_keys_and_rejects_long_entries() {
    let bm = open_bmgr();
    let keys: Vec<Vec<u8>> = [7i64, 8, 9]
        .iter()
        .map(|primary| index_field_long_long(*primary))
        .collect();
    let root = write_node(bm, |size| fixed_key_leaf(size, 16, &keys));
    let mut table = 0u64;
    // 0x33 = IndexField(Long, Long): indexed long (8) || primary long (8).
    let rc = gn_table_open(bm, root, 0x33, 0, std::ptr::null(), 0, &mut table);
    assert_eq!(rc, GN_OK, "raw table open failed: {}", last_error());

    let mut body = vec![0u8; 8];
    let mut len = 0i32;
    let mut found = 0u8;
    let mut out_root = 0i32;
    assert_eq!(
        gn_table_get(table, 7, body.as_mut_ptr(), 8, &mut len, &mut found),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        gn_table_put(table, 7, b"x".as_ptr(), 1, &mut out_root, &mut found),
        GN_E_ILLEGAL_ARG
    );
    let mut present = 0u8;
    assert_eq!(gn_table_has(table, 7, &mut present), GN_E_ILLEGAL_ARG);
    let mut deleted = 0u8;
    assert_eq!(
        gn_table_delete(table, 7, &mut out_root, &mut deleted),
        GN_E_ILLEGAL_ARG
    );
    let mut stats =
        unsafe { std::mem::zeroed::<ghidra_native::db::ffi_table::GnTableStatistics>() };
    assert_eq!(
        gn_table_get_statistics(table, &mut stats),
        GN_E_ILLEGAL_ARG,
        "statistics walked the foreign leaf with long-key entry sizes"
    );

    let mut cursor = 0u64;
    assert_eq!(
        gn_table_raw_iter_open(table, &mut cursor),
        GN_OK,
        "raw iterator open failed: {}",
        last_error()
    );
    let (rc, entries, bytes, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "raw iterator page failed: {}", last_error());
    assert_eq!(entries, 3);
    assert!(bytes > 0);
    let decoded = decode_page(&page, entries);
    let expected: Vec<(Vec<u8>, Vec<u8>)> =
        keys.iter().map(|key| (key.clone(), Vec::new())).collect();
    assert_eq!(decoded, expected);
    // Exhausted: a second page is empty, not an error.
    let (rc, entries, _, _) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK);
    assert_eq!(entries, 0);
    // The raw iterator closes through the ordinary iterator handle.
    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    assert_eq!(gn_table_iter_close(cursor), GN_E_BAD_HANDLE);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

#[test]
fn raw_key_iteration_rejects_unknown_types_and_bad_pages() {
    let bm = open_bmgr();
    let root = write_node(bm, |size| fixed_key_leaf(size, 9, &[vec![0x5a; 9]]));

    // An unknown key type belongs to no node family.
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x99, 0, std::ptr::null(), 0, &mut table),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(table, 0);

    // 0x36 = IndexField(Boolean, Long): one byte flag || primary long.
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x36, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );
    let mut cursor = 0u64;
    assert_eq!(
        gn_table_raw_iter_open(table, &mut cursor),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(
        raw_page(cursor, 1, 64).0,
        GN_E_ILLEGAL_ARG,
        "reverse raw iteration must be refused"
    );
    assert_eq!(raw_page(cursor, 0, -1).0, GN_E_ILLEGAL_ARG);
    // A page too small for the single entry reports the retry size, writes nothing
    // and keeps the row pending for the retry.
    let (rc, entries, bytes, _) = raw_page(cursor, 0, 1);
    assert_eq!(rc, GN_E_BUFFER_TOO_SMALL, "{}", last_error());
    assert_eq!(entries, 0);
    assert_eq!(bytes as usize, 4 + 9 + 4);
    let (rc, entries, bytes, page) = raw_page(cursor, 0, 64);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(entries, 1);
    assert_eq!(bytes as usize, 4 + 9 + 4);
    assert_eq!(
        decode_page(&page, entries),
        vec![(vec![0x5a; 9], Vec::new())]
    );

    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// A descending raw iterator scans leaf entries last-to-first, so an index stream
/// is served without buffering a page.
#[test]
fn reverse_raw_iteration_yields_rows_in_descending_key_order() {
    let bm = open_bmgr();
    let keys: Vec<Vec<u8>> = [7i64, 8, 9]
        .iter()
        .map(|primary| index_field_long_long(*primary))
        .collect();
    let root = write_node(bm, |size| fixed_key_leaf(size, 16, &keys));
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x33, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );

    let mut cursor = 0u64;
    assert_eq!(
        gn_table_raw_iter_open_reverse(table, &mut cursor),
        GN_OK,
        "raw reverse iterator open failed: {}",
        last_error()
    );
    // The page direction must echo the cursor's own direction, not override it.
    assert_eq!(
        raw_page(cursor, 0, 4096).0,
        GN_E_ILLEGAL_ARG,
        "an ascending page on a descending cursor must be refused"
    );
    let (rc, entries, _, page) = raw_page(cursor, 1, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(entries, 3);
    let mut expected: Vec<(Vec<u8>, Vec<u8>)> =
        keys.iter().map(|key| (key.clone(), Vec::new())).collect();
    expected.reverse();
    assert_eq!(decode_page(&page, entries), expected);
    // Exhausted at the first entry, not at a phantom row before it.
    let (rc, entries, _, _) = raw_page(cursor, 1, 4096);
    assert_eq!(rc, GN_OK);
    assert_eq!(entries, 0);

    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// Open a range cursor; `flags` 0 means "no bound on that side" and `min`/`max`
/// must be empty then.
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

/// `gn_table_raw_iter_open_range` serves a `[min,max]` slice of an index table:
/// each bound inclusive or exclusive, either direction, and an unsatisfiable or
/// inverted range opens an iterator whose first page is empty.
#[test]
fn raw_range_iteration_honours_bounds_flags_and_direction() {
    let bm = open_bmgr();
    let keys: Vec<Vec<u8>> = [10i64, 20, 30]
        .iter()
        .map(|primary| index_field_long_long(*primary))
        .collect();
    let root = write_node(bm, |size| fixed_key_leaf(size, 16, &keys));
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x33, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );

    // [20, +inf) ascending.
    let (rc, cursor) = open_range(table, &keys[1], 1, &[], 0, 0);
    assert_eq!(rc, GN_OK, "{}", last_error());
    let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(
        decode_page(&page, entries),
        vec![(keys[1].clone(), Vec::new()), (keys[2].clone(), Vec::new())]
    );
    assert_eq!(gn_table_iter_close(cursor), GN_OK);

    // (20, +inf): exclusive lower bound skips the bound row itself.
    let (rc, cursor) = open_range(table, &keys[1], 2, &[], 0, 0);
    assert_eq!(rc, GN_OK, "{}", last_error());
    let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(
        decode_page(&page, entries),
        vec![(keys[2].clone(), Vec::new())]
    );
    assert_eq!(gn_table_iter_close(cursor), GN_OK);

    // (-inf, 20] descending: the descending twin needs no buffered page.
    let (rc, cursor) = open_range(table, &[], 0, &keys[1], 1, 1);
    assert_eq!(rc, GN_OK, "{}", last_error());
    let (rc, entries, _, page) = raw_page(cursor, 1, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(
        decode_page(&page, entries),
        vec![(keys[1].clone(), Vec::new()), (keys[0].clone(), Vec::new())]
    );
    assert_eq!(gn_table_iter_close(cursor), GN_OK);

    // No key satisfies the range, and an inverted range likewise: open and stop.
    let high = index_field_long_long(99);
    let cases: Vec<(Vec<u8>, u8, Vec<u8>, u8)> = vec![
        (high, 1, Vec::new(), 0),
        (keys[2].clone(), 1, keys[0].clone(), 1),
    ];
    for (min, min_flags, max, max_flags) in cases {
        let (rc, cursor) = open_range(table, &min, min_flags, &max, max_flags, 0);
        assert_eq!(rc, GN_OK, "{}", last_error());
        let (rc, entries, _, _) = raw_page(cursor, 0, 4096);
        assert_eq!(rc, GN_OK);
        assert_eq!(entries, 0, "no row may fall outside [{min:?}, {max:?}]");
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
    }

    // Argument checks: an unknown flag value and bytes passed under "no bound"
    // are both refused before a cursor exists, as is an unknown direction.
    let (rc, cursor) = open_range(table, &keys[0], 3, &[], 0, 0);
    assert_eq!(rc, GN_E_ILLEGAL_ARG);
    assert_eq!(cursor, 0);
    let (rc, cursor) = open_range(table, &keys[0], 0, &[], 0, 0);
    assert_eq!(rc, GN_E_ILLEGAL_ARG);
    assert_eq!(cursor, 0);
    let (rc, cursor) = open_range(table, &[], 0, &[], 0, 2);
    assert_eq!(rc, GN_E_ILLEGAL_ARG);
    assert_eq!(cursor, 0);

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// Var-key leaf (type 4): `keys` are already `[valueLen:i32][value][primaryKey]`,
/// packed from the tail, with `[KeyOff][Ind]` entries from byte 14
/// (`db/VarKeyRecordNode.java`).
fn var_key_leaf(size: usize, keys: &[Vec<u8>]) -> Vec<u8> {
    let mut image = vec![0u8; size];
    image[0] = 4;
    image[1] = 4;
    image[2..6].copy_from_slice(&(keys.len() as u32).to_be_bytes());
    image[6..10].copy_from_slice(&(-1i32).to_be_bytes());
    image[10..14].copy_from_slice(&(-1i32).to_be_bytes());
    let mut cursor = size;
    for (index, key) in keys.iter().enumerate() {
        cursor -= key.len();
        image[cursor..cursor + key.len()].copy_from_slice(key);
        let entry = 14 + index * 5;
        image[entry..entry + 4].copy_from_slice(&(cursor as u32).to_be_bytes());
        image[entry + 4] = 0;
    }
    image
}

/// A variable-width key (0x34) iterates in full stored encoding and accepts
/// bounds under the dedicated Java-order comparator (DA130): the string
/// part compares by UTF-16 code units, then the signed primary key.
#[test]
fn raw_range_accepts_a_variable_width_key() {
    let bm = open_bmgr();
    // IndexField(String, Long): the string field's value bytes followed by the
    // primary key; the node stores `[valueLen][value][primaryKey]`.
    let pairs: Vec<(&[u8], i64)> = vec![(b"alpha", 10), (b"beta", 20)];
    let leaf_keys: Vec<Vec<u8>> = pairs
        .iter()
        .map(|(text, primary)| {
            let mut key = (text.len() as i32).to_be_bytes().to_vec();
            key.extend_from_slice(text);
            key.extend_from_slice(&primary.to_be_bytes());
            key
        })
        .collect();
    // Rows come back in full stored encoding (length prefix included, DA130).
    let expected: Vec<(Vec<u8>, Vec<u8>)> = leaf_keys
        .iter()
        .map(|key| (key.clone(), Vec::new()))
        .collect();
    let root = write_node(bm, |size| var_key_leaf(size, &leaf_keys));
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );

    let mut cursor = 0u64;
    assert_eq!(
        gn_table_raw_iter_open(table, &mut cursor),
        GN_OK,
        "{}",
        last_error()
    );
    let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    let decoded = decode_page(&page, entries);
    assert_eq!(decoded, expected);
    assert_eq!(gn_table_iter_close(cursor), GN_OK);

    // A lower bound at the beta row admits exactly that row.
    let (rc, cursor) = open_range(table, &leaf_keys[1], 1, &[], 0, 0);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_ne!(cursor, 0);
    let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(decode_page(&page, entries), expected[1..].to_vec());
    assert_eq!(gn_table_iter_close(cursor), GN_OK);

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

/// DA132: field-key put/delete on a fresh 0x34 table round-trips through the
/// raw iterator and survives a manager close/reopen on the same file --
/// the written leaf is persistent storage in Java's node format, not an
/// in-memory side structure. Duplicate puts refuse; deleting a missing
/// key reports `deleted=0` without error.
#[test]
fn fieldkey_put_delete_roundtrip_survives_reopen() {
    use std::ffi::CString;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn idx_key(value: &str, pk: i64) -> Vec<u8> {
        let mut key = (value.len() as i32).to_be_bytes().to_vec();
        key.extend_from_slice(value.as_bytes());
        key.extend_from_slice(&pk.to_be_bytes());
        key
    }
    fn open_file_bmgr(path: &std::path::Path) -> u64 {
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bm = 0u64;
        let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bm);
        assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
        assert_ne!(bm, 0);
        bm
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "gn_fieldkey_probe_{}_{nanos}.gbf",
        std::process::id()
    ));
    ghidra_native::db::bfile::BufferFile::create(&path, 1024)
        .expect("create temporary .gbf")
        .close()
        .expect("close temporary .gbf");

    let bm = open_file_bmgr(&path);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );
    let mut root = -1i32;
    let mut inserted = 0u8;
    for (value, pk) in [("alpha", 1000i64), ("beta", 1001), ("alpha", 1002)] {
        let key = idx_key(value, pk);
        assert_eq!(
            gn_table_put_fieldkey(
                table,
                key.as_ptr(),
                key.len() as i32,
                std::ptr::null(),
                0,
                &mut root,
                &mut inserted,
            ),
            GN_OK,
            "{}",
            last_error()
        );
        assert_eq!(inserted, 1);
        assert!(root >= 0);
    }
    // A same-key put is an update, not an error (G7, Java
    // `VarKeyRecordNode.putRecord:299-311`): `inserted` reports 0.
    let dup = idx_key("alpha", 1000);
    assert_eq!(
        gn_table_put_fieldkey(
            table,
            dup.as_ptr(),
            dup.len() as i32,
            std::ptr::null(),
            0,
            &mut root,
            &mut inserted,
        ),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(inserted, 0);
    // Delete beta; deleting it again reports not-deleted without error.
    let beta = idx_key("beta", 1001);
    let mut deleted = 0u8;
    assert_eq!(
        gn_table_delete_fieldkey(
            table,
            beta.as_ptr(),
            beta.len() as i32,
            &mut root,
            &mut deleted
        ),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(deleted, 1);
    assert_eq!(
        gn_table_delete_fieldkey(
            table,
            beta.as_ptr(),
            beta.len() as i32,
            &mut root,
            &mut deleted
        ),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(deleted, 0);

    // The alpha rows read back in Java order under an exact-value range.
    let lo = idx_key("alpha", i64::MIN);
    let hi = idx_key("alpha", i64::MAX);
    let (rc, cursor) = open_range(table, &lo, 1, &hi, 1, 0);
    assert_eq!(rc, GN_OK, "{}", last_error());
    let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(
        decode_page(&page, entries),
        vec![
            (idx_key("alpha", 1000), Vec::new()),
            (idx_key("alpha", 1002), Vec::new()),
        ]
    );
    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK);

    // Persist via save (the smoke-test model: close alone does not flush
    // newly allocated buffers to the source file), then reopen the saved
    // file in a fresh manager and read the leaf back by root id (DA133).
    let saved = path.with_extension("saved.gbf");
    let saved_c = CString::new(saved.to_string_lossy().into_owned()).unwrap();
    assert_eq!(
        gn_bmgr_save(bm, saved_c.as_ptr(), std::ptr::null()),
        GN_OK,
        "save: {}",
        last_error()
    );
    assert_eq!(gn_bmgr_close(bm), GN_OK);

    let bm = open_file_bmgr(&saved);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "reopen root={root}: {}",
        last_error()
    );
    let mut cursor = 0u64;
    assert_eq!(
        gn_table_raw_iter_open(table, &mut cursor),
        GN_OK,
        "{}",
        last_error()
    );
    let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
    assert_eq!(rc, GN_OK, "{}", last_error());
    assert_eq!(
        decode_page(&page, entries),
        vec![
            (idx_key("alpha", 1000), Vec::new()),
            (idx_key("alpha", 1002), Vec::new()),
        ]
    );
    assert_eq!(gn_table_iter_close(cursor), GN_OK);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&saved);
}

/// G7: a same-key put rewrites the row (inline in place, or delete+reinsert
/// when the body grows past what the neighbours leave free), and bodies above
/// Java's inline ceiling move into a chained buffer whose id sits in the leaf
/// (`VarKeyRecordNode.updateRecord:672-726`). Bodies must survive a shrink back
/// to inline, a grow again, a delete, and a save/reopen.
#[test]
fn fieldkey_update_and_chained_bodies_roundtrip() {
    use std::ffi::CString;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn idx_key(value: &str, pk: i64) -> Vec<u8> {
        let mut key = (value.len() as i32).to_be_bytes().to_vec();
        key.extend_from_slice(value.as_bytes());
        key.extend_from_slice(&pk.to_be_bytes());
        key
    }
    fn open_file_bmgr(path: &std::path::Path) -> u64 {
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bm = 0u64;
        let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bm);
        assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
        assert_ne!(bm, 0);
        bm
    }
    fn put(table: u64, key: &[u8], body: &[u8], root: &mut i32) -> u8 {
        let mut inserted = 0u8;
        let (ptr, len) = if body.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (body.as_ptr(), body.len() as i32)
        };
        assert_eq!(
            gn_table_put_fieldkey(
                table,
                key.as_ptr(),
                key.len() as i32,
                ptr,
                len,
                root,
                &mut inserted
            ),
            GN_OK,
            "put {} bytes: {}",
            body.len(),
            last_error()
        );
        inserted
    }
    fn read_row(table: u64, key: &[u8]) -> Option<Vec<u8>> {
        let (rc, cursor) = open_range(table, key, 1, key, 1, 0);
        assert_eq!(rc, GN_OK, "open: {}", last_error());
        let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
        assert_eq!(rc, GN_OK, "page: {}", last_error());
        let rows = decode_page(&page, entries);
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        assert!(rows.len() <= 1);
        rows.into_iter().next().map(|(_, body)| body)
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "gn_fieldkey_update_{}_{nanos}.gbf",
        std::process::id()
    ));
    ghidra_native::db::bfile::BufferFile::create(&path, 1024)
        .expect("create temporary .gbf")
        .close()
        .expect("close temporary .gbf");

    let bm = open_file_bmgr(&path);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );
    let mut root = -1i32;
    let key = idx_key("alpha", 1000);
    // A 1024 byte node with a 17 byte key keeps bodies up to 230 bytes inline
    // ((1024 - 14) / 4 - 5 - 17), so 200 is inline and 600 is chained.
    let inline_small: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
    let inline_tiny: Vec<u8> = (0..50u32).map(|i| i as u8).collect();
    let chained: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
    let chained_big: Vec<u8> = (0..900u32).map(|i| (i % 253) as u8).collect();

    assert_eq!(put(table, &key, &[], &mut root), 1);
    assert_eq!(read_row(table, &key), Some(Vec::new()));

    // Shrink/grow inside the inline ceiling: in place, `inserted` is 0.
    assert_eq!(put(table, &key, &inline_small, &mut root), 0);
    assert_eq!(read_row(table, &key), Some(inline_small.clone()));
    assert_eq!(put(table, &key, &inline_tiny, &mut root), 0);
    assert_eq!(read_row(table, &key), Some(inline_tiny.clone()));

    // Cross the ceiling: the body moves to a chained buffer.
    assert_eq!(put(table, &key, &chained, &mut root), 0);
    assert_eq!(read_row(table, &key), Some(chained.clone()));
    assert_eq!(put(table, &key, &chained_big, &mut root), 0);
    assert_eq!(read_row(table, &key), Some(chained_big.clone()));

    // Back under the ceiling: the chain is released and the body is inline.
    assert_eq!(put(table, &key, &inline_tiny, &mut root), 0);
    assert_eq!(read_row(table, &key), Some(inline_tiny.clone()));

    // A chained row deletes like any other, and a second row keeps the tree
    // readable across the release.
    let other = idx_key("beta", 1001);
    assert_eq!(put(table, &other, &chained_big, &mut root), 1);
    assert_eq!(read_row(table, &other), Some(chained_big.clone()));
    let mut deleted = 0u8;
    assert_eq!(
        gn_table_delete_fieldkey(
            table,
            other.as_ptr(),
            other.len() as i32,
            &mut root,
            &mut deleted
        ),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(deleted, 1);
    assert_eq!(read_row(table, &other), None);
    assert_eq!(read_row(table, &key), Some(inline_tiny.clone()));

    // The chained body is storage, not a side table: save and reopen.
    assert_eq!(put(table, &key, &chained_big, &mut root), 0);
    let saved = path.with_extension("saved.gbf");
    let saved_c = CString::new(saved.to_string_lossy().into_owned()).unwrap();
    assert_eq!(
        gn_bmgr_save(bm, saved_c.as_ptr(), std::ptr::null()),
        GN_OK,
        "save: {}",
        last_error()
    );
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);

    let bm = open_file_bmgr(&saved);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "reopen root={root}: {}",
        last_error()
    );
    assert_eq!(read_row(table, &key), Some(chained_big.clone()));
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&saved);
}

/// DA135: the fixed-width (0x33) twin of the tree-growth test above --
/// leaf splits by entry count, interior growth, deletes, then save and
/// reopen read the same rows back in key order.
#[test]
fn fixedkey_tree_grows_across_splits_and_survives_save_reopen() {
    use std::ffi::CString;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fkey(value: i64, pk: i64) -> Vec<u8> {
        let mut key = value.to_be_bytes().to_vec();
        key.extend_from_slice(&pk.to_be_bytes());
        key
    }
    fn open_file_bmgr(path: &std::path::Path) -> u64 {
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bm = 0u64;
        let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bm);
        assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
        assert_ne!(bm, 0);
        bm
    }
    fn collect_all(table: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut cursor = 0u64;
        assert_eq!(
            gn_table_raw_iter_open(table, &mut cursor),
            GN_OK,
            "{}",
            last_error()
        );
        let mut rows = Vec::new();
        loop {
            let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
            assert_eq!(rc, GN_OK, "{}", last_error());
            if entries == 0 {
                break;
            }
            rows.extend(decode_page(&page, entries));
        }
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        rows
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "gn_fixedkey_tree_{}_{nanos}.gbf",
        std::process::id()
    ));
    ghidra_native::db::bfile::BufferFile::create(&path, 1024)
        .expect("create temporary .gbf")
        .close()
        .expect("close temporary .gbf");

    const N: i64 = 200;
    let expected_all: Vec<(Vec<u8>, Vec<u8>)> = (0..N)
        .map(|i| (fkey(i * 7 - 300, 5000 + i), Vec::new()))
        .collect();

    let bm = open_file_bmgr(&path);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 0x33, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );
    let mut root = -1i32;
    let mut first_root = -1i32;
    for i in 0..N {
        let key = fkey(i * 7 - 300, 5000 + i);
        let mut inserted = 0u8;
        assert_eq!(
            gn_table_put_fieldkey(
                table,
                key.as_ptr(),
                key.len() as i32,
                std::ptr::null(),
                0,
                &mut root,
                &mut inserted,
            ),
            GN_OK,
            "put {i}: {}",
            last_error()
        );
        assert_eq!(inserted, 1, "put {i}");
        if i == 0 {
            first_root = root;
        }
    }
    assert_ne!(
        root, first_root,
        "200 inserts must have split the root leaf"
    );
    assert_eq!(collect_all(table), expected_all);

    let mut deleted = 0u8;
    for i in (0..N).step_by(3) {
        let key = fkey(i * 7 - 300, 5000 + i);
        assert_eq!(
            gn_table_delete_fieldkey(
                table,
                key.as_ptr(),
                key.len() as i32,
                &mut root,
                &mut deleted,
            ),
            GN_OK,
            "delete {i}: {}",
            last_error()
        );
        assert_eq!(deleted, 1, "delete {i}");
    }
    let expected_remaining: Vec<(Vec<u8>, Vec<u8>)> = expected_all
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 0)
        .map(|(_, row)| row.clone())
        .collect();
    assert_eq!(collect_all(table), expected_remaining);
    assert_eq!(gn_table_close(table), GN_OK);

    let saved = path.with_extension("saved.gbf");
    let saved_c = CString::new(saved.to_string_lossy().into_owned()).unwrap();
    assert_eq!(
        gn_bmgr_save(bm, saved_c.as_ptr(), std::ptr::null()),
        GN_OK,
        "save: {}",
        last_error()
    );
    assert_eq!(gn_bmgr_close(bm), GN_OK);

    let bm = open_file_bmgr(&saved);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x33, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "reopen root={root}: {}",
        last_error()
    );
    assert_eq!(collect_all(table), expected_remaining);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&saved);
}

/// G1: single record-key allocator. The engine owns the per-table high-water
/// mark ("max key ever used", Java `Table.maximumKey`, `db/Table.java:46`):
/// `gn_table_bind_master` loads it from the master record's column 7
/// (`db/TableRecord.java:35,47,77,236-246`), `gn_table_alloc_key` is a pure
/// read like `Table.getKey()` (`db/Table.java:862-869`), a put raises it only
/// when the stored key is greater (`:1372-1375`), a delete never lowers it
/// (`:1484-1531`), and every raise is written back into the same master-record
/// body, so a save plus a fresh-manager reopen reports the same mark.
#[test]
fn key_state_tracks_max_key_and_survives_save_reopen() {
    use std::ffi::CString;
    use std::time::{SystemTime, UNIX_EPOCH};

    use ghidra_native::db::ffi_table::{
        gn_table_alloc_key, gn_table_bind_master, gn_table_key_state, GnKeyState,
    };

    /// The master table's own nine-column schema (`db/TableRecord.java:39-49`):
    /// String, Int, Int, Byte, Binary, String, Int, Long, Int.
    const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];
    /// Table number the master table assigns to the data table (`TableNum`).
    const TABLE_NUM: i64 = 1;

    /// One master-table record body in Java's storage order, all big-endian:
    /// name, schema version, root, key type, field types, field names, indexed
    /// column, max key, record count (`db/TableRecord.java:39-49`).
    fn master_body(
        name: &str,
        root: i32,
        key_type: u8,
        field_types: &[u8],
        field_names: &str,
        max_key: i64,
        record_count: i32,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(name.len() as i32).to_be_bytes());
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(&0i32.to_be_bytes());
        body.extend_from_slice(&root.to_be_bytes());
        body.push(key_type);
        body.extend_from_slice(&(field_types.len() as i32).to_be_bytes());
        body.extend_from_slice(field_types);
        body.extend_from_slice(&(field_names.len() as i32).to_be_bytes());
        body.extend_from_slice(field_names.as_bytes());
        body.extend_from_slice(&(-1i32).to_be_bytes());
        body.extend_from_slice(&max_key.to_be_bytes());
        body.extend_from_slice(&record_count.to_be_bytes());
        body
    }

    /// Column 7 of that layout, decoded independently of the engine.
    fn max_key_of(body: &[u8]) -> i64 {
        let sized = |at: usize| -> usize {
            let len = i32::from_be_bytes(body[at..at + 4].try_into().unwrap());
            at + 4 + len as usize
        };
        let at = sized(0); // name
        let at = sized(at + 4 + 4 + 1); // version, root, key type; then field types
        let at = sized(at); // field names
        let at = at + 4; // indexed column
        i64::from_be_bytes(body[at..at + 8].try_into().unwrap())
    }

    fn open_file_bmgr(path: &std::path::Path) -> u64 {
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bm = 0u64;
        let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bm);
        assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
        assert_ne!(bm, 0);
        bm
    }
    fn key_state(table: u64) -> (i64, i64) {
        let mut state = GnKeyState::default();
        assert_eq!(
            gn_table_key_state(table, &mut state),
            GN_OK,
            "{}",
            last_error()
        );
        (state.max_key, state.next_key)
    }
    fn put(table: u64, key: i64, body: &[u8], root: &mut i32) -> u8 {
        let mut inserted = 0u8;
        assert_eq!(
            gn_table_put(
                table,
                key,
                body.as_ptr(),
                body.len() as i32,
                root,
                &mut inserted,
            ),
            GN_OK,
            "put {key}: {}",
            last_error()
        );
        inserted
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path =
        std::env::temp_dir().join(format!("gn_key_state_{}_{nanos}.gbf", std::process::id()));
    ghidra_native::db::bfile::BufferFile::create(&path, 1024)
        .expect("create temporary .gbf")
        .close()
        .expect("close temporary .gbf");

    let bm = open_file_bmgr(&path);

    // The master table itself: long keys, no fixed record length (the nine
    // columns include strings). It holds the data table's record at
    // `TABLE_NUM`, seeded with a mark of 42 -- as a Java-produced database
    // would carry it after 43 keys had been handed out.
    let mut master = 0u64;
    assert_eq!(
        gn_table_open(
            bm,
            -1,
            3,
            0,
            MASTER_FIELDS.as_ptr(),
            MASTER_FIELDS.len() as i32,
            &mut master,
        ),
        GN_OK,
        "master open: {}",
        last_error()
    );
    let seeded = master_body("Data", -1, 3, &[2], "Value", 42, 0);
    let mut master_root = -1i32;
    assert_eq!(
        put(master, TABLE_NUM, &seeded, &mut master_root),
        1,
        "seed master record"
    );
    assert!(master_root >= 0);

    // The data table: long keys, one INT column, so 4-byte bodies.
    let mut data = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 3, 0, [2u8].as_ptr(), 1, &mut data),
        GN_OK,
        "data open: {}",
        last_error()
    );

    // Unbound, nothing has been handed out: Java's `Long.MIN_VALUE` mark and a
    // `getKey()` of 0.
    assert_eq!(key_state(data), (i64::MIN, 0));

    // Binding reads column 7 of the master record.
    assert_eq!(
        gn_table_bind_master(data, master_root, TABLE_NUM),
        GN_OK,
        "bind: {}",
        last_error()
    );
    assert_eq!(key_state(data), (42, 43));

    // `getKey()` hands the key out without reserving it: the second call sees
    // the same state (`db/Table.java:862-869`).
    let mut next = 0i64;
    assert_eq!(
        gn_table_alloc_key(data, &mut next),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(next, 43);
    assert_eq!(
        gn_table_alloc_key(data, &mut next),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(next, 43);
    assert_eq!(key_state(data), (42, 43));

    // A key below the mark leaves it alone (`maximumKey < recKey` is false).
    let mut data_root = -1i32;
    assert_eq!(put(data, 7, &7i32.to_be_bytes(), &mut data_root), 1);
    assert_eq!(key_state(data), (42, 43));

    // A greater key raises it and rewrites the master-record body in place.
    assert_eq!(put(data, 50, &50i32.to_be_bytes(), &mut data_root), 1);
    assert_eq!(key_state(data), (50, 51));
    let mut buf = vec![0u8; 256];
    let mut len = 0i32;
    let mut found = 0u8;
    assert_eq!(
        gn_table_get(
            master,
            TABLE_NUM,
            buf.as_mut_ptr(),
            buf.len() as i32,
            &mut len,
            &mut found,
        ),
        GN_OK,
        "master get: {}",
        last_error()
    );
    assert_eq!(found, 1);
    assert_eq!(
        len as usize,
        seeded.len(),
        "the master record body must be rewritten at its original length"
    );
    assert_eq!(max_key_of(&buf[..len as usize]), 50);

    // A delete never lowers the mark, and deleting it again changes nothing.
    let mut deleted = 0u8;
    assert_eq!(
        gn_table_delete(data, 50, &mut data_root, &mut deleted),
        GN_OK,
        "delete: {}",
        last_error()
    );
    assert_eq!(deleted, 1);
    assert_eq!(
        gn_table_delete(data, 50, &mut data_root, &mut deleted),
        GN_OK,
        "delete again: {}",
        last_error()
    );
    assert_eq!(deleted, 0);
    assert_eq!(key_state(data), (50, 51));

    assert_eq!(gn_table_close(data), GN_OK);
    assert_eq!(gn_table_close(master), GN_OK);
    let saved = path.with_extension("saved.gbf");
    let saved_c = CString::new(saved.to_string_lossy().into_owned()).unwrap();
    assert_eq!(
        gn_bmgr_save(bm, saved_c.as_ptr(), std::ptr::null()),
        GN_OK,
        "save: {}",
        last_error()
    );
    assert_eq!(gn_bmgr_close(bm), GN_OK);

    // A fresh manager on the saved file: the mark comes back from the master
    // record, not from any process state.
    let bm = open_file_bmgr(&saved);
    let mut master = 0u64;
    assert_eq!(
        gn_table_open(
            bm,
            master_root,
            3,
            0,
            MASTER_FIELDS.as_ptr(),
            MASTER_FIELDS.len() as i32,
            &mut master,
        ),
        GN_OK,
        "master reopen: {}",
        last_error()
    );
    let mut data = 0u64;
    assert_eq!(
        gn_table_open(bm, data_root, 3, 0, [2u8].as_ptr(), 1, &mut data),
        GN_OK,
        "data reopen root={data_root}: {}",
        last_error()
    );
    assert_eq!(
        gn_table_bind_master(data, master_root, TABLE_NUM),
        GN_OK,
        "rebind: {}",
        last_error()
    );
    assert_eq!(key_state(data), (50, 51));
    let mut next = 0i64;
    assert_eq!(
        gn_table_alloc_key(data, &mut next),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(next, 51);
    assert_eq!(gn_table_close(data), GN_OK);
    assert_eq!(gn_table_close(master), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&saved);
}

/// DA133: enough inserts to force leaf splits and an interior root, then
/// deletes, save, and a fresh-manager reopen -- the whole tree must read
/// back in Java order with bodies intact.
#[test]
fn fieldkey_tree_grows_across_splits_and_survives_save_reopen() {
    use std::ffi::CString;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn idx_key(value: &str, pk: i64) -> Vec<u8> {
        let mut key = (value.len() as i32).to_be_bytes().to_vec();
        key.extend_from_slice(value.as_bytes());
        key.extend_from_slice(&pk.to_be_bytes());
        key
    }
    fn open_file_bmgr(path: &std::path::Path) -> u64 {
        let path_c = CString::new(path.to_string_lossy().into_owned()).unwrap();
        let mut bm = 0u64;
        let rc = gn_bmgr_open(path_c.as_ptr(), 1024, 64 * 1024, 10, &mut bm);
        assert_eq!(rc, GN_OK, "bmgr open failed: {}", last_error());
        assert_ne!(bm, 0);
        bm
    }
    fn collect_all(table: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut cursor = 0u64;
        assert_eq!(
            gn_table_raw_iter_open(table, &mut cursor),
            GN_OK,
            "{}",
            last_error()
        );
        let mut rows = Vec::new();
        loop {
            let (rc, entries, _, page) = raw_page(cursor, 0, 4096);
            assert_eq!(rc, GN_OK, "{}", last_error());
            if entries == 0 {
                break;
            }
            rows.extend(decode_page(&page, entries));
        }
        assert_eq!(gn_table_iter_close(cursor), GN_OK);
        rows
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "gn_fieldkey_tree_{}_{nanos}.gbf",
        std::process::id()
    ));
    ghidra_native::db::bfile::BufferFile::create(&path, 1024)
        .expect("create temporary .gbf")
        .close()
        .expect("close temporary .gbf");

    const N: i64 = 200;
    let expected_all: Vec<(Vec<u8>, Vec<u8>)> = (0..N)
        .map(|i| {
            (
                idx_key(&format!("k{i:04}"), i),
                (i as i32).to_be_bytes().to_vec(),
            )
        })
        .collect();

    let bm = open_file_bmgr(&path);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );
    let mut root = -1i32;
    let mut first_root = -1i32;
    for i in 0..N {
        let key = idx_key(&format!("k{i:04}"), i);
        let body = (i as i32).to_be_bytes();
        let mut inserted = 0u8;
        assert_eq!(
            gn_table_put_fieldkey(
                table,
                key.as_ptr(),
                key.len() as i32,
                body.as_ptr(),
                body.len() as i32,
                &mut root,
                &mut inserted,
            ),
            GN_OK,
            "put {i}: {}",
            last_error()
        );
        assert_eq!(inserted, 1, "put {i}");
        if i == 0 {
            first_root = root;
        }
    }
    assert_ne!(
        root, first_root,
        "200 inserts must have split the root leaf"
    );
    assert_eq!(collect_all(table), expected_all);

    // Delete every third row; no leaf empties at this density.
    let mut deleted = 0u8;
    for i in (0..N).step_by(3) {
        let key = idx_key(&format!("k{i:04}"), i);
        assert_eq!(
            gn_table_delete_fieldkey(
                table,
                key.as_ptr(),
                key.len() as i32,
                &mut root,
                &mut deleted,
            ),
            GN_OK,
            "delete {i}: {}",
            last_error()
        );
        assert_eq!(deleted, 1, "delete {i}");
    }
    let expected_remaining: Vec<(Vec<u8>, Vec<u8>)> = expected_all
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 0)
        .map(|(_, row)| row.clone())
        .collect();
    assert_eq!(collect_all(table), expected_remaining);
    assert_eq!(gn_table_close(table), GN_OK);

    let saved = path.with_extension("saved.gbf");
    let saved_c = CString::new(saved.to_string_lossy().into_owned()).unwrap();
    assert_eq!(
        gn_bmgr_save(bm, saved_c.as_ptr(), std::ptr::null()),
        GN_OK,
        "save: {}",
        last_error()
    );
    assert_eq!(gn_bmgr_close(bm), GN_OK);

    let bm = open_file_bmgr(&saved);
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, root, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "reopen root={root}: {}",
        last_error()
    );
    assert_eq!(collect_all(table), expected_remaining);
    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&saved);
}
