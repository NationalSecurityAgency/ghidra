//! LS-2 row-shape state matrix over the C ABI, no JVM: the five `Comments`
//! STRING columns and the two `Comment History` STRING columns in all three
//! states the wire format distinguishes — null (`len == -1`), empty
//! (`len == 0`) and text (`len == n`).
//!
//! The per-column matrix is what makes a column-order or a null/empty collapse
//! visible: the shared golden body in `code.rs` mixes the states across the
//! five columns, so it cannot tell which column lost its null.

#![allow(unused_unsafe)]

use ghidra_native::db::ffi_bmgr::gn_bmgr_open;
use ghidra_native::db::ffi_code::{
    gn_code_comment_decode, gn_code_comment_encode, gn_code_comment_get, gn_code_comment_iter_next,
    gn_code_comment_iter_open, gn_code_history_decode, gn_code_history_encode, GnCodeComment,
    GnCodeCommentFields, GnCodeHistoryFields,
};
use ghidra_native::db::ffi_table::{gn_table_open, gn_table_put};

const GN_OK: i32 = 0;
const GN_E_FAILURE: i32 = -1;
const GN_E_ILLEGAL_ARG: i32 = -4;

/// The five `Comments` columns in schema order (`CommentsDBAdapter:47-51`).
const COLUMNS: usize = 5;
const TEXT: &[u8] = "中".as_bytes();

fn be_i32(value: i32) -> [u8; 4] {
    value.to_be_bytes()
}

/// Decode a whitespace-separated lowercase hex string.
fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (0..digits.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&digits[index..index + 2], 16).unwrap())
        .collect()
}

fn encode_comment(cols: [Option<&[u8]>; COLUMNS]) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; 256];
    let mut used = 0i32;
    let ptr = |blob: Option<&[u8]>| -> (*const u8, i32) {
        match blob {
            None => (std::ptr::null(), -1),
            Some(bytes) if bytes.is_empty() => (std::ptr::null(), 0),
            Some(bytes) => (bytes.as_ptr(), bytes.len() as i32),
        }
    };
    let (eol, eol_len) = ptr(cols[0]);
    let (pre, pre_len) = ptr(cols[1]);
    let (post, post_len) = ptr(cols[2]);
    let (plate, plate_len) = ptr(cols[3]);
    let (repeatable, repeatable_len) = ptr(cols[4]);
    let rc = unsafe {
        gn_code_comment_encode(
            eol,
            eol_len,
            pre,
            pre_len,
            post,
            post_len,
            plate,
            plate_len,
            repeatable,
            repeatable_len,
            out.as_mut_ptr(),
            out.len() as i32,
            &mut used,
        )
    };
    if rc != GN_OK {
        return Err(rc);
    }
    out.truncate(used as usize);
    Ok(out)
}

fn decode_comment(body: &[u8]) -> Result<GnCodeCommentFields, i32> {
    let mut out = GnCodeCommentFields::default();
    let rc = unsafe { gn_code_comment_decode(body.as_ptr(), body.len() as i32, &mut out) };
    if rc != GN_OK {
        return Err(rc);
    }
    Ok(out)
}

fn pairs(fields: &GnCodeCommentFields) -> [(i32, i32); COLUMNS] {
    [
        (fields.eol_off, fields.eol_len),
        (fields.pre_off, fields.pre_len),
        (fields.post_off, fields.post_len),
        (fields.plate_off, fields.plate_len),
        (fields.repeat_off, fields.repeat_len),
    ]
}

/// One `Comments` body with every column null.
fn all_null_body() -> Vec<u8> {
    be_i32(-1).repeat(COLUMNS)
}

fn open_bmgr() -> u64 {
    let mut bm = 0u64;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK
    );
    bm
}

fn open_table(bm: u64, fields: &[u8]) -> u64 {
    let mut handle = 0u64;
    assert_eq!(
        gn_table_open(
            bm,
            -1,
            3,
            0,
            fields.as_ptr(),
            fields.len() as i32,
            &mut handle
        ),
        GN_OK
    );
    handle
}

fn put(table: u64, key: i64, body: &[u8]) {
    let (mut root, mut inserted) = (-1i32, 0u8);
    assert_eq!(
        gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted
        ),
        GN_OK
    );
}

#[test]
fn comments_column_state_matrix_is_null_empty_text() {
    for column in 0..COLUMNS {
        for state in 0..3 {
            let mut cols: [Option<&[u8]>; COLUMNS] = [None; COLUMNS];
            cols[column] = match state {
                0 => None,
                1 => Some(&[][..]),
                _ => Some(TEXT),
            };
            let body = encode_comment(cols).expect("encode");
            // Hand-built from the schema: five STRING fields, i32be length
            // where -1 is null and 0 is the empty string.
            let mut expected = Vec::new();
            for blob in cols.iter() {
                match blob {
                    None => expected.extend_from_slice(&be_i32(-1)),
                    Some(bytes) if bytes.is_empty() => expected.extend_from_slice(&be_i32(0)),
                    Some(bytes) => {
                        expected.extend_from_slice(&be_i32(bytes.len() as i32));
                        expected.extend_from_slice(bytes);
                    }
                }
            }
            assert_eq!(body, expected, "column {column} state {state}");

            let fields = decode_comment(&body).expect("decode");
            let decoded = pairs(&fields);
            for (index, (offset, len)) in decoded.iter().enumerate() {
                match (index == column, state) {
                    (false, _) => assert_eq!(*len, -1, "column {index} must stay null"),
                    (true, 0) => assert_eq!(*len, -1, "column {column} null is -1"),
                    (true, 1) => assert_eq!(*len, 0, "column {column} empty is 0"),
                    (true, _) => {
                        assert_eq!(*len, TEXT.len() as i32);
                        let start = *offset as usize;
                        assert_eq!(&body[start..start + TEXT.len()], TEXT);
                        // The offset must point into the body, not at it.
                        assert!(start >= 4, "offsets are relative to the body start");
                    }
                }
            }
        }
    }
    // Every column null, and every column empty: two distinct bodies.
    let empty = encode_comment([Some(&[][..]); COLUMNS]).expect("encode");
    assert_eq!(all_null_body(), be_i32(-1).repeat(COLUMNS));
    assert_eq!(empty, be_i32(0).repeat(COLUMNS));
    assert_ne!(empty, all_null_body());
    assert_eq!(
        pairs(&decode_comment(&all_null_body()).expect("null body")),
        [(0, -1); COLUMNS]
    );
    assert_eq!(
        // An empty column still advances the offset (4, 8, ...) while a null
        // one parks at 0; `len` is what tells them apart.
        pairs(&decode_comment(&empty).expect("empty body")),
        [(4, 0), (8, 0), (12, 0), (16, 0), (20, 0)]
    );
}

#[test]
fn comments_rows_keep_null_and_empty_apart_in_a_real_table() {
    let bm = open_bmgr();
    let table = open_table(bm, &[4, 4, 4, 4, 4]); // five STRING columns
    let null_eol = encode_comment([None, None, None, None, None]).expect("encode");
    let empty_eol = encode_comment([Some(&[]), None, None, None, None]).expect("encode");
    let text_eol =
        encode_comment([Some(TEXT), Some(b"plate"), None, None, Some(&[])]).expect("encode");
    put(table, 1, &null_eol);
    put(table, 2, &empty_eol);
    put(table, 3, &text_eol);

    let mut meta = GnCodeComment {
        key: 0,
        found: 0,
        eol_off: 0,
        eol_len: 0,
        pre_off: 0,
        pre_len: 0,
        post_off: 0,
        post_len: 0,
        plate_off: 0,
        plate_len: 0,
        repeat_off: 0,
        repeat_len: 0,
    };
    let mut bytes = [0u8; 64];
    let (mut used, mut required) = (0i32, 0i32);
    for (key, eol_len, pre_len) in [(1i64, -1i32, -1i32), (2, 0, -1), (3, TEXT.len() as i32, 5)] {
        assert_eq!(
            unsafe {
                gn_code_comment_get(
                    table,
                    key,
                    &mut meta,
                    bytes.as_mut_ptr(),
                    bytes.len() as i32,
                    &mut used,
                    &mut required,
                )
            },
            GN_OK
        );
        assert_eq!(meta.found, 1);
        assert_eq!(
            (meta.eol_len, meta.pre_len),
            (eol_len, pre_len),
            "key {key}"
        );
    }

    // The same three rows through the cursor, in key order.
    let ranges = [1i64, 3];
    let mut cursor = 0u64;
    assert_eq!(
        unsafe { gn_code_comment_iter_open(table, ranges.as_ptr(), 1, &mut cursor) },
        GN_OK
    );
    let mut rows = [meta; 3];
    let mut seen = Vec::new();
    loop {
        let (mut count, mut used, mut required, mut more) = (1i32, 0i32, 0i32, 0u8);
        assert_eq!(
            unsafe {
                gn_code_comment_iter_next(
                    cursor,
                    rows.as_mut_ptr(),
                    rows.len() as i32,
                    bytes.as_mut_ptr(),
                    bytes.len() as i32,
                    &mut count,
                    &mut used,
                    &mut required,
                    &mut more,
                )
            },
            GN_OK
        );
        if count == 0 {
            assert_eq!(more, 0);
            break;
        }
        seen.push((rows[0].key, rows[0].eol_len, rows[0].repeat_len));
    }
    assert_eq!(seen, [(1, -1, -1), (2, 0, -1), (3, TEXT.len() as i32, 0)]);
}

fn encode_history(
    address: i64,
    comment_type: u8,
    pos1: i32,
    pos2: i32,
    data: Option<&[u8]>,
    user: Option<&[u8]>,
    date: i64,
) -> Result<Vec<u8>, i32> {
    let ptr = |blob: Option<&[u8]>| -> (*const u8, i32) {
        match blob {
            None => (std::ptr::null(), -1),
            Some(bytes) if bytes.is_empty() => (std::ptr::null(), 0),
            Some(bytes) => (bytes.as_ptr(), bytes.len() as i32),
        }
    };
    let (data_ptr, data_len) = ptr(data);
    let (user_ptr, user_len) = ptr(user);
    let mut out = vec![0u8; 256];
    let mut used = 0i32;
    let rc = unsafe {
        gn_code_history_encode(
            address,
            comment_type,
            pos1,
            pos2,
            data_ptr,
            data_len,
            user_ptr,
            user_len,
            date,
            out.as_mut_ptr(),
            out.len() as i32,
            &mut used,
        )
    };
    if rc != GN_OK {
        return Err(rc);
    }
    out.truncate(used as usize);
    Ok(out)
}

fn decode_history(body: &[u8]) -> Result<GnCodeHistoryFields, i32> {
    let mut out = GnCodeHistoryFields::default();
    let rc = unsafe { gn_code_history_decode(body.as_ptr(), body.len() as i32, &mut out) };
    if rc != GN_OK {
        return Err(rc);
    }
    Ok(out)
}

/// A `Comment History` body, hand-built from `CommentHistoryAdapter:30-38`:
/// Address LONG, Comment Type BYTE, Pos1 INT, Pos2 INT, String Data STRING,
/// User STRING, Date LONG.
fn expected_history(
    address: i64,
    comment_type: u8,
    pos1: i32,
    pos2: i32,
    data: Option<&[u8]>,
    user: Option<&[u8]>,
    date: i64,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&address.to_be_bytes());
    body.push(comment_type);
    body.extend_from_slice(&pos1.to_be_bytes());
    body.extend_from_slice(&pos2.to_be_bytes());
    for blob in [data, user] {
        match blob {
            None => body.extend_from_slice(&be_i32(-1)),
            Some(bytes) if bytes.is_empty() => body.extend_from_slice(&be_i32(0)),
            Some(bytes) => {
                body.extend_from_slice(&be_i32(bytes.len() as i32));
                body.extend_from_slice(bytes);
            }
        }
    }
    body.extend_from_slice(&date.to_be_bytes());
    body
}

#[test]
fn history_string_data_and_user_cover_three_states() {
    let states: [Option<&[u8]>; 3] = [None, Some(&[][..]), Some(b"plate text")];
    for data in states {
        for user in states {
            let body = encode_history(0x1000, 3, -1, 7, data, user, 0x0102_0304_0506_0708)
                .expect("encode");
            assert_eq!(
                body,
                expected_history(0x1000, 3, -1, 7, data, user, 0x0102_0304_0506_0708),
                "data={data:?} user={user:?}"
            );
            let fields = decode_history(&body).expect("decode");
            assert_eq!(fields.address, 0x1000);
            assert_eq!(fields.comment_type, 3);
            assert_eq!((fields.pos1, fields.pos2), (-1, 7));
            assert_eq!(fields.date, 0x0102_0304_0506_0708);
            for (blob, (offset, len)) in [
                (data, (fields.data_off, fields.data_len)),
                (user, (fields.user_off, fields.user_len)),
            ] {
                match blob {
                    None => assert_eq!(len, -1, "null keeps -1"),
                    Some(bytes) if bytes.is_empty() => assert_eq!(len, 0, "empty keeps 0"),
                    Some(bytes) => {
                        assert_eq!(len, bytes.len() as i32);
                        let start = offset as usize;
                        assert_eq!(&body[start..start + bytes.len()], bytes);
                    }
                }
            }
        }
    }
}

#[test]
fn history_body_matches_the_schema_byte_layout() {
    // Captured shape from the Java `historyKernelBodyEqualsJavaBody` values
    // (`NativeCodeRowCodecTest.java:283-320`): address 0x1000, type 3,
    // Pos1 -1, Pos2 7, String Data null (a deletion diff), User "qiang",
    // date 0x0102030405060708.
    let body = encode_history(
        0x1000,
        3,
        -1,
        7,
        None,
        Some(b"qiang"),
        0x0102_0304_0506_0708,
    )
    .expect("encode");
    let expected = hex("0000000000001000 \
                        03 \
                        ffffffff \
                        00000007 \
                        ffffffff \
                        00000005 \
                        7169616e67 \
                        0102030405060708");
    assert_eq!(body, expected);
    assert_eq!(body.len(), 38, "8+1+4+4+4+4+8 fixed part plus 5 user bytes");
    let fields = decode_history(&body).expect("decode");
    assert_eq!((fields.data_len, fields.user_len), (-1, 5));
    assert_eq!(
        &body[fields.user_off as usize..],
        b"qiang\x01\x02\x03\x04\x05\x06\x07\x08"
    );
}

#[test]
fn history_rejects_malformed_bodies_and_bad_lengths() {
    let body = encode_history(1, 0, 0, 0, Some(b"x"), None, 2).expect("encode");
    assert_eq!(
        decode_history(&body[..body.len() - 1]).err(),
        Some(GN_E_FAILURE)
    );
    let mut trailing = body.clone();
    trailing.push(0);
    assert_eq!(decode_history(&trailing).err(), Some(GN_E_FAILURE));
    // -2 is neither null (-1) nor a length, so the body is malformed rather
    // than silently reading as null.
    let mut bad = body.clone();
    bad[17..21].copy_from_slice(&be_i32(-2)); // String Data prefix
    assert_eq!(decode_history(&bad).err(), Some(GN_E_FAILURE));
    // The encoder refuses the same length instead of writing it.
    let mut out = [0u8; 64];
    let mut used = 0i32;
    let rc = unsafe {
        gn_code_history_encode(
            1,
            0,
            0,
            0,
            b"x".as_ptr(),
            -2,
            std::ptr::null(),
            -1,
            2,
            out.as_mut_ptr(),
            out.len() as i32,
            &mut used,
        )
    };
    assert_eq!(rc, GN_E_ILLEGAL_ARG);
    assert_eq!(used, 0);
}
