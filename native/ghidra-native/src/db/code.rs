//! Pure row-body decoders for the LS-2 `code` slice (M1, read-only).
//!
//! A body is exactly the `DBRecord.write` byte string for the table schema:
//! big-endian integers, `STRING`/`BINARY` = `i32 len (-1 = null) | bytes`, and
//! `BOOLEAN` = one byte (0/1).

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProjectError {
    Malformed(&'static str),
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

pub(crate) fn decode_data(body: &[u8]) -> Result<i64, ProjectError> {
    let mut r = Reader::new(body);
    let datatype = r.i64("data.datatype_id")?;
    r.finish("data.trailing")?;
    Ok(datatype)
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

/// Write the `Instructions` body: `proto_id` (i32be) followed by `flags`.
pub(crate) fn encode_instruction(
    proto: i32,
    flags: u8,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    if out.len() < 5 {
        return Err(ProjectError::Malformed("instruction.out"));
    }
    out[..4].copy_from_slice(&proto.to_be_bytes());
    out[4] = flags;
    Ok(5)
}

/// Write the `Data` body: `datatype_id` (i64be).
pub(crate) fn encode_data(datatype: i64, out: &mut [u8]) -> Result<usize, ProjectError> {
    if out.len() < 8 {
        return Err(ProjectError::Malformed("data.out"));
    }
    out[..8].copy_from_slice(&datatype.to_be_bytes());
    Ok(8)
}

/// Field values for one `Comments` row; `None` is a null column, `Some(&[])`
/// is an empty string. The wire format is the inverse of [`decode_comment`].
pub(crate) struct CommentBody<'a> {
    pub eol: Option<&'a [u8]>,
    pub pre: Option<&'a [u8]>,
    pub post: Option<&'a [u8]>,
    pub plate: Option<&'a [u8]>,
    pub repeatable: Option<&'a [u8]>,
}

/// Exact body length of a `Comments` row, validating the i32 length prefix.
pub(crate) fn comment_body_len(fields: &CommentBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 0usize;
    for blob in [
        fields.eol,
        fields.pre,
        fields.post,
        fields.plate,
        fields.repeatable,
    ] {
        total += 4;
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("comment.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `Comments` body: five `STRING` fields, `-1` for null.
pub(crate) fn encode_comment(
    fields: &CommentBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = comment_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::Malformed("comment.out"));
    }
    let mut at = 0usize;
    for blob in [
        fields.eol,
        fields.pre,
        fields.post,
        fields.plate,
        fields.repeatable,
    ] {
        match blob {
            None => {
                out[at..at + 4].copy_from_slice(&(-1i32).to_be_bytes());
                at += 4;
            }
            Some(bytes) => {
                out[at..at + 4].copy_from_slice(&(bytes.len() as i32).to_be_bytes());
                at += 4;
                out[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
            }
        }
    }
    Ok(at)
}

/// `Prototypes` body length: BINARY bytes, i64be address, one byte boolean.
pub(crate) fn prototype_body_len(bytes: Option<&[u8]>) -> Result<usize, ProjectError> {
    let mut total = 4 + 8 + 1;
    if let Some(b) = bytes {
        i32::try_from(b.len()).map_err(|_| ProjectError::Malformed("prototype.len"))?;
        total += b.len();
    }
    Ok(total)
}

/// Write the `Prototypes` body; the inverse of [`decode_prototype`].
pub(crate) fn encode_prototype(
    bytes: Option<&[u8]>,
    address: i64,
    in_delay_slot: bool,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = prototype_body_len(bytes)?;
    if out.len() < need {
        return Err(ProjectError::Malformed("prototype.out"));
    }
    let mut at = 0usize;
    match bytes {
        None => {
            out[..4].copy_from_slice(&(-1i32).to_be_bytes());
            at = 4;
        }
        Some(b) => {
            out[..4].copy_from_slice(&(b.len() as i32).to_be_bytes());
            out[4..4 + b.len()].copy_from_slice(b);
            at = 4 + b.len();
        }
    }
    out[at..at + 8].copy_from_slice(&address.to_be_bytes());
    at += 8;
    out[at] = u8::from(in_delay_slot);
    Ok(at + 1)
}

/// `ContextTable` body length: one STRING field.
pub(crate) fn context_body_len(text: Option<&[u8]>) -> Result<usize, ProjectError> {
    let mut total = 4;
    if let Some(b) = text {
        i32::try_from(b.len()).map_err(|_| ProjectError::Malformed("context.len"))?;
        total += b.len();
    }
    Ok(total)
}

/// Write the `ContextTable` body; the inverse of [`decode_context`].
pub(crate) fn encode_context(
    text: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = context_body_len(text)?;
    if out.len() < need {
        return Err(ProjectError::Malformed("context.out"));
    }
    match text {
        None => {
            out[..4].copy_from_slice(&(-1i32).to_be_bytes());
            Ok(4)
        }
        Some(b) => {
            out[..4].copy_from_slice(&(b.len() as i32).to_be_bytes());
            out[4..4 + b.len()].copy_from_slice(b);
            Ok(4 + b.len())
        }
    }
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

    // LS-2 code-M3: encoders. The expected bytes are what Java
    // `db.DBRecord.write` produces for the same schema (big-endian ints,
    // STRING = i32 len with -1 for null, BOOLEAN = one byte), captured via
    // the `:DB` golden bodies already used by the decoders above.
    const INST_BODY: &str = "0000002a40";
    const INST_BODY_NEG: &str = "ffffffff80";
    const DATA_BODY: &str = "0000000000001234";
    const DATA_BODY_NEG: &str = "ffffffffffffffff";

    #[test]
    fn instruction_encodes_exact_java_bytes() {
        let mut out = [0u8; 5];
        assert_eq!(encode_instruction(42, 0x40, &mut out), Ok(5));
        assert_eq!(out.to_vec(), hex(INST_BODY));
        assert_eq!(encode_instruction(-1, 0x80, &mut out), Ok(5));
        assert_eq!(out.to_vec(), hex(INST_BODY_NEG));
        let mut small = [0u8; 4];
        assert!(encode_instruction(1, 0, &mut small).is_err());
    }

    #[test]
    fn data_encodes_exact_java_bytes() {
        let mut out = [0u8; 8];
        assert_eq!(encode_data(0x1234, &mut out), Ok(8));
        assert_eq!(out.to_vec(), hex(DATA_BODY));
        assert_eq!(encode_data(-1, &mut out), Ok(8));
        assert_eq!(out.to_vec(), hex(DATA_BODY_NEG));
        let mut small = [0u8; 7];
        assert!(encode_data(1, &mut small).is_err());
    }

    #[test]
    fn comment_encodes_the_decoded_golden_back() {
        let src = CommentBody {
            eol: None,
            pre: Some(&[]),
            post: Some("\u{4e2d}".as_bytes()),
            plate: Some(&b"a"[..]),
            repeatable: None,
        };
        let mut out = vec![0u8; comment_body_len(&src).unwrap()];
        assert_eq!(encode_comment(&src, &mut out), Ok(out.len()));
        assert_eq!(out, hex(COMMENT_BODY));
    }

    #[test]
    fn comment_encoding_rejects_a_short_buffer() {
        let src = CommentBody {
            eol: Some(b"x"),
            pre: None,
            post: None,
            plate: None,
            repeatable: None,
        };
        let mut out = vec![0u8; comment_body_len(&src).unwrap() - 1];
        assert!(encode_comment(&src, &mut out).is_err());
    }

    // LS-2 code-M3-4: `Prototypes` / `ContextTable` encoders, pinned to the
    // same Java-captured bodies the decoders above use.
    #[test]
    fn prototype_encodes_real_java_bytes() {
        let mut out = [0u8; 15];
        assert_eq!(
            encode_prototype(Some(&[0xDE, 0xAD]), 0x1000, true, &mut out),
            Ok(15)
        );
        assert_eq!(out.to_vec(), hex(PROTO_BODY));
        assert_eq!(encode_prototype(None, 0, false, &mut out), Ok(13));
        assert_eq!(out[..13].to_vec(), hex(PROTO_NULL_BODY));
        let mut small = [0u8; 14];
        assert!(encode_prototype(Some(&[0xDE, 0xAD]), 0, false, &mut small).is_err());
    }

    #[test]
    fn context_encodes_real_java_bytes() {
        let mut out = [0u8; 7];
        assert_eq!(encode_context(Some(b"abc"), &mut out), Ok(7));
        assert_eq!(out.to_vec(), hex(CONTEXT_TEXT_BODY));
        assert_eq!(encode_context(None, &mut out), Ok(4));
        assert_eq!(out[..4].to_vec(), hex(CONTEXT_NULL_BODY));
        assert_eq!(encode_context(Some(&[]), &mut out), Ok(4));
        assert_eq!(out[..4].to_vec(), hex(CONTEXT_EMPTY_BODY));
        assert_eq!(encode_context(Some("\u{4e2d}".as_bytes()), &mut out), Ok(7));
        assert_eq!(out.to_vec(), hex(CONTEXT_UTF8_BODY));
        let mut small = [0u8; 6];
        assert!(encode_context(Some(b"abc"), &mut small).is_err());
    }
}
