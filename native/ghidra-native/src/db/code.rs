//! Pure row-body codecs for the LS-2 `code` slice.
//!
//! A body is exactly the `DBRecord.write` byte string for the table schema:
//! big-endian integers, `STRING`/`BINARY` = `i32 len (-1 = null) | bytes`, and
//! `BOOLEAN` = one byte (0/1).
//!
//! M1 added only the decoders (read-only projection). M2 adds the encoders so a
//! write can be performed kernel-side; each `encode_*` is the exact inverse of
//! its `decode_*`, and the tests pin that both ways (decode∘encode is identity on
//! the struct, encode∘decode is identity on the bytes).

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProjectError {
    Malformed(&'static str),
    /// A field is longer than `i32::MAX`, so the row format cannot express it.
    /// The format stores every STRING/BINARY length as a big-endian `i32`.
    FieldTooLong(&'static str),
}

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, at: 0 }
    }

    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], ProjectError> {
        if n > self.buf.len().saturating_sub(self.at) {
            return Err(ProjectError::Malformed(what));
        }
        let s = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    fn i32(&mut self, what: &'static str) -> Result<i32, ProjectError> {
        let b = self.take(4, what)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i64(&mut self, what: &'static str) -> Result<i64, ProjectError> {
        let b = self.take(8, what)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn u8(&mut self, what: &'static str) -> Result<u8, ProjectError> {
        Ok(self.take(1, what)?[0])
    }

    /// A STRING/BINARY field: `-1` is null, `n >= 0` is n bytes.
    fn blob(&mut self, what: &'static str) -> Result<Option<&'a [u8]>, ProjectError> {
        let n = self.i32(what)?;
        if n < 0 {
            return Ok(None);
        }
        Ok(Some(self.take(n as usize, what)?))
    }

    fn finish(self, what: &'static str) -> Result<(), ProjectError> {
        if self.at == self.buf.len() {
            Ok(())
        } else {
            Err(ProjectError::Malformed(what))
        }
    }
}

pub(crate) fn decode_instruction(body: &[u8]) -> Result<(i32, u8), ProjectError> {
    let mut r = Reader::new(body);
    let proto = r.i32("instruction.proto_id")?;
    let flags = r.u8("instruction.flags")?;
    r.finish("instruction.trailing")?;
    Ok((proto, flags))
}

/// Inverse of [`decode_instruction`]: `proto_id:i32be | flags:u8`.
pub(crate) fn encode_instruction(proto_id: i32, flags: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.extend_from_slice(&proto_id.to_be_bytes());
    out.push(flags);
    out
}

pub(crate) fn decode_data(body: &[u8]) -> Result<i64, ProjectError> {
    let mut r = Reader::new(body);
    let datatype = r.i64("data.datatype_id")?;
    r.finish("data.trailing")?;
    Ok(datatype)
}

/// Inverse of [`decode_data`]: `datatype_id:i64be`.
pub(crate) fn encode_data(datatype_id: i64) -> Vec<u8> {
    datatype_id.to_be_bytes().to_vec()
}

pub(crate) struct CommentFields<'a> {
    pub eol: Option<&'a [u8]>,
    pub pre: Option<&'a [u8]>,
    pub post: Option<&'a [u8]>,
    pub plate: Option<&'a [u8]>,
    pub repeatable: Option<&'a [u8]>,
}

pub(crate) fn decode_comment(body: &[u8]) -> Result<CommentFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let eol = r.blob("comment.eol")?;
    let pre = r.blob("comment.pre")?;
    let post = r.blob("comment.post")?;
    let plate = r.blob("comment.plate")?;
    let repeatable = r.blob("comment.repeatable")?;
    r.finish("comment.trailing")?;
    Ok(CommentFields {
        eol,
        pre,
        post,
        plate,
        repeatable,
    })
}

/// Append one STRING/BINARY field: `-1` for `None`, else `len | bytes`.
fn put_blob(out: &mut Vec<u8>, value: Option<&[u8]>, what: &'static str) -> Result<(), ProjectError> {
    match value {
        None => out.extend_from_slice(&(-1i32).to_be_bytes()),
        Some(bytes) => {
            let len = i32::try_from(bytes.len()).map_err(|_| ProjectError::FieldTooLong(what))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
    }
    Ok(())
}

/// Inverse of [`decode_comment`]: five `blob` fields in schema order.
pub(crate) fn encode_comment(f: &CommentFields<'_>) -> Result<Vec<u8>, ProjectError> {
    // 5 × 4 length bytes, plus whatever the payloads add.
    let mut out = Vec::with_capacity(20);
    put_blob(&mut out, f.eol, "comment.eol")?;
    put_blob(&mut out, f.pre, "comment.pre")?;
    put_blob(&mut out, f.post, "comment.post")?;
    put_blob(&mut out, f.plate, "comment.plate")?;
    put_blob(&mut out, f.repeatable, "comment.repeatable")?;
    Ok(out)
}

pub(crate) fn decode_prototype(body: &[u8]) -> Result<(Option<&[u8]>, i64, bool), ProjectError> {
    let mut r = Reader::new(body);
    let bytes = r.blob("prototype.bytes")?;
    let address = r.i64("prototype.address")?;
    let delay = r.u8("prototype.in_delay_slot")?;
    r.finish("prototype.trailing")?;
    Ok((bytes, address, delay != 0))
}

pub(crate) fn decode_context(body: &[u8]) -> Result<Option<&[u8]>, ProjectError> {
    let mut r = Reader::new(body);
    let text = r.blob("context.register_context")?;
    r.finish("context.trailing")?;
    Ok(text)
}

pub(crate) struct PageEntry<'a> {
    pub key: i64,
    pub body: &'a [u8],
}

/// Split an iterator page `[key:i64be][body_len:i32be][body]...`.
pub(crate) fn decode_page_entries(
    page: &[u8],
    count: i32,
) -> Result<Vec<PageEntry<'_>>, ProjectError> {
    if count < 0 {
        return Err(ProjectError::Malformed("page.count"));
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut at = 0usize;
    for _ in 0..count {
        let header = page
            .get(at..at + 12)
            .ok_or(ProjectError::Malformed("page.entry.header"))?;
        let key = i64::from_be_bytes(header[0..8].try_into().unwrap());
        let len = i32::from_be_bytes(header[8..12].try_into().unwrap());
        at += 12;
        if len < 0 {
            return Err(ProjectError::Malformed("page.entry.body"));
        }
        let body = page
            .get(at..at + len as usize)
            .ok_or(ProjectError::Malformed("page.entry.body"))?;
        out.push(PageEntry { key, body });
        at += len as usize;
    }
    if at != page.len() {
        return Err(ProjectError::Malformed("page.trailing"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be_i32(v: i32) -> [u8; 4] {
        v.to_be_bytes()
    }

    fn be_i64(v: i64) -> [u8; 8] {
        v.to_be_bytes()
    }

    #[test]
    fn instruction_decodes_exact_five_bytes() {
        let mut b = Vec::new();
        b.extend_from_slice(&be_i32(42));
        b.push(0xA5);
        assert_eq!(decode_instruction(&b), Ok((42, 0xA5)));
    }

    #[test]
    fn instruction_rejects_truncated_and_trailing() {
        assert!(decode_instruction(&[0, 0, 0]).is_err());
        let mut b = Vec::new();
        b.extend_from_slice(&be_i32(1));
        b.push(0);
        b.push(0); // trailing
        assert!(decode_instruction(&b).is_err());
    }

    #[test]
    fn data_decodes_exact_eight_bytes() {
        assert_eq!(
            decode_data(&be_i64(0x0102_0304_0506_0708)),
            Ok(0x0102_0304_0506_0708)
        );
        assert!(decode_data(&be_i64(1)[..7]).is_err());
        let mut b = be_i64(1).to_vec();
        b.push(0);
        assert!(decode_data(&b).is_err());
    }

    /// Decode a lowercase hex string; used to pin tests to real Java output.
    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Captured from the existing Java `db.DBRecord.write` (RowBodyGolden),
    // not inferred from source. EOL=null, PRE="", POST="中", PLATE="a",
    // REPEATABLE=null.
    const COMMENT_BODY: &str = "ffffffff0000000000000003e4b8ad0000000161ffffffff";
    // Bytes={DE,AD}, Address=0x1000, InDelaySlot=true.
    const PROTO_BODY: &str = "00000002dead000000000000100001";
    // Bytes=null, Address=0, InDelaySlot=false.
    const PROTO_NULL_BODY: &str = "ffffffff000000000000000000";
    const CONTEXT_TEXT_BODY: &str = "00000003616263";
    const CONTEXT_NULL_BODY: &str = "ffffffff";
    const CONTEXT_EMPTY_BODY: &str = "00000000";
    const CONTEXT_UTF8_BODY: &str = "00000003e4b8ad";

    #[test]
    fn comment_decodes_real_java_bytes() {
        let b = hex(COMMENT_BODY);
        let f = decode_comment(&b).unwrap();
        assert_eq!(f.eol, None);
        assert_eq!(f.pre, Some(&[][..]));
        assert_eq!(f.post, Some("\u{4e2d}".as_bytes()));
        assert_eq!(f.plate, Some(&b"a"[..]));
        assert_eq!(f.repeatable, None);
    }

    #[test]
    fn comment_rejects_truncated_real_bytes() {
        let b = hex(COMMENT_BODY);
        assert!(decode_comment(&b[..b.len() - 1]).is_err());
    }

    #[test]
    fn prototype_decodes_real_java_bytes() {
        let b = hex(PROTO_BODY);
        assert_eq!(
            decode_prototype(&b),
            Ok((Some(&[0xDE, 0xAD][..]), 0x1000, true))
        );
        assert_eq!(decode_prototype(&hex(PROTO_NULL_BODY)), Ok((None, 0, false)));
        assert!(decode_prototype(&b[..b.len() - 1]).is_err());
    }

    #[test]
    fn context_decodes_real_java_bytes() {
        assert_eq!(
            decode_context(&hex(CONTEXT_TEXT_BODY)),
            Ok(Some(&b"abc"[..]))
        );
        assert_eq!(decode_context(&hex(CONTEXT_NULL_BODY)), Ok(None));
        assert_eq!(decode_context(&hex(CONTEXT_EMPTY_BODY)), Ok(Some(&[][..])));
        assert_eq!(
            decode_context(&hex(CONTEXT_UTF8_BODY)),
            Ok(Some("\u{4e2d}".as_bytes()))
        );
    }

    #[test]
    fn page_entries_parse_two_records() {
        let mut page = Vec::new();
        page.extend_from_slice(&10i64.to_be_bytes());
        page.extend_from_slice(&5i32.to_be_bytes());
        page.extend_from_slice(&[1, 2, 3, 4, 5]);
        page.extend_from_slice(&20i64.to_be_bytes());
        page.extend_from_slice(&8i32.to_be_bytes());
        page.extend_from_slice(&[9u8; 8]);
        let e = decode_page_entries(&page, 2).unwrap();
        assert_eq!((e[0].key, e[0].body), (10, &[1, 2, 3, 4, 5][..]));
        assert_eq!((e[1].key, e[1].body.len()), (20, 8));
        assert!(decode_page_entries(&page, 3).is_err());
    }

    // ---- M2 encoders: every encoder must be the exact inverse of its decoder ----

    #[test]
    fn instruction_encode_is_the_inverse_of_decode() {
        // Edge values: 0, -1, i32::MIN/MAX for the id; 0x00/0xFF for the byte.
        for proto in [0i32, -1, i32::MIN, i32::MAX, 0x0102_0304] {
            for flags in [0u8, 1, 0xFF] {
                let body = encode_instruction(proto, flags);
                assert_eq!(body.len(), 5, "instruction body is fixed at 5 bytes");
                assert_eq!(decode_instruction(&body), Ok((proto, flags)));
            }
        }
    }

    #[test]
    fn data_encode_is_the_inverse_of_decode() {
        for dt in [0i64, -1, i64::MIN, i64::MAX, 0x0102_0304_0506_0708] {
            let body = encode_data(dt);
            assert_eq!(body.len(), 8, "data body is fixed at 8 bytes");
            assert_eq!(decode_data(&body), Ok(dt));
        }
    }

    #[test]
    fn comment_encode_is_the_inverse_of_decode() {
        let empty: &[u8] = &[];
        let a: &[u8] = b"a";
        let zh: &[u8] = "\u{4e2d}".as_bytes();
        let bin: &[u8] = &[0x00, 0xFF, 0x7F, 0x80];
        // Every field independently null / empty / non-empty, so the five
        // length prefixes cannot be silently permuted.
        let cases: [(Option<&[u8]>, Option<&[u8]>, Option<&[u8]>, Option<&[u8]>, Option<&[u8]>); 5] = [
            (None, None, None, None, None),
            (Some(empty), Some(empty), Some(empty), Some(empty), Some(empty)),
            (None, Some(empty), Some(zh), Some(a), None),
            (Some(bin), None, Some(a), None, Some(zh)),
            (Some(zh), Some(bin), None, Some(empty), Some(a)),
        ];
        for (eol, pre, post, plate, repeatable) in cases {
            let f = CommentFields {
                eol,
                pre,
                post,
                plate,
                repeatable,
            };
            let body = encode_comment(&f).expect("comment body encodes");
            let back = decode_comment(&body).expect("encoded comment decodes");
            assert_eq!(back.eol, eol);
            assert_eq!(back.pre, pre);
            assert_eq!(back.post, post);
            assert_eq!(back.plate, plate);
            assert_eq!(back.repeatable, repeatable);
        }
    }

    /// The encoders must reproduce the exact bytes Java writes. These are the
    /// same golden strings the decoders are pinned to, so a format drift breaks
    /// both directions at once instead of silently agreeing with itself.
    #[test]
    fn comment_encode_reproduces_real_java_bytes() {
        let f = CommentFields {
            eol: None,
            pre: Some(&[]),
            post: Some("\u{4e2d}".as_bytes()),
            plate: Some(b"a"),
            repeatable: None,
        };
        assert_eq!(encode_comment(&f).unwrap(), hex(COMMENT_BODY));
    }

    #[test]
    fn all_null_comment_matches_the_five_minus_one_prefixes() {
        let f = CommentFields {
            eol: None,
            pre: None,
            post: None,
            plate: None,
            repeatable: None,
        };
        let body = encode_comment(&f).unwrap();
        assert_eq!(body, vec![0xFFu8; 20], "5 × i32 -1");
        assert_eq!(decode_comment(&body).unwrap().eol, None);
    }

    /// Any negative length means null, not just `-1`. This is Java's rule
    /// (`StringField.read` and `BinaryField.read` both test `len < 0`), and the
    /// encoder's choice of `-1` is only one legal spelling of null. A decoder
    /// that demanded exactly `-1` would reject rows Java happily reads.
    #[test]
    fn any_negative_length_is_null_like_java() {
        for negative in [-1i32, -2, i32::MIN] {
            let mut body = Vec::new();
            body.extend_from_slice(&negative.to_be_bytes());
            body.extend_from_slice(&(-1i32).to_be_bytes());
            body.extend_from_slice(&0i32.to_be_bytes());
            body.extend_from_slice(&(-1i32).to_be_bytes());
            body.extend_from_slice(&(-1i32).to_be_bytes());
            let f = decode_comment(&body).expect("any negative length is null");
            assert_eq!(f.eol, None, "len={negative}");
            assert_eq!(f.pre, None);
            assert_eq!(f.post, Some(&[][..]));
            assert_eq!(f.plate, None);
            assert_eq!(f.repeatable, None);
        }
    }

    /// The canonical null spelling the encoder emits is `-1`, matching Java's
    /// `putInt(offset, -1)` in `StringField.write`/`BinaryField.write`.
    #[test]
    fn encoder_writes_minus_one_for_null() {
        let f = CommentFields {
            eol: None,
            pre: None,
            post: None,
            plate: None,
            repeatable: None,
        };
        assert_eq!(encode_comment(&f).unwrap(), vec![0xFFu8; 20]);
    }
}
