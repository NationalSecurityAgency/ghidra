//! Pure row-body decoders for the LS-2 `code` slice (M1, read-only).
//!
//! A body is exactly the `DBRecord.write` byte string for the table schema:
//! big-endian integers, `STRING`/`BINARY` = `i32 len (-1 = null) | bytes`, and
//! `BOOLEAN` = one byte (0/1).

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProjectError {
    /// Stored body does not match the schema (decode side) → FFI `-1`.
    Malformed(&'static str),
    /// Caller-supplied output buffer is too small (encode side) → FFI `-9`.
    /// Kept distinct from [`Malformed`](ProjectError::Malformed) so Java can
    /// tell "grow the buffer" apart from "the stored body is corrupt".
    MalformedOut(&'static str),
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

    /// A STRING/BINARY field: `-1` is null, `n >= 0` is n bytes. Any other
    /// negative length (`< -1`) is malformed — Java's `DBRecord` writer only
    /// ever emits `-1` for null, so a more negative prefix means corruption.
    fn blob(&mut self, what: &'static str) -> Result<Option<&'a [u8]>, ProjectError> {
        let n = self.i32(what)?;
        if n == -1 {
            return Ok(None);
        }
        if n < -1 {
            return Err(ProjectError::Malformed(what));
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
    // Lenient by design (Ns note): Java writes 0/1, but any nonzero byte is
    // accepted as true here rather than rejecting the whole body. Tightening
    // to `delay == 1` would change behavior on legacy rows; leave as is.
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
        return Err(ProjectError::MalformedOut("instruction.out"));
    }
    out[..4].copy_from_slice(&proto.to_be_bytes());
    out[4] = flags;
    Ok(5)
}

/// Write the `Data` body: `datatype_id` (i64be).
pub(crate) fn encode_data(datatype: i64, out: &mut [u8]) -> Result<usize, ProjectError> {
    if out.len() < 8 {
        return Err(ProjectError::MalformedOut("data.out"));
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
        return Err(ProjectError::MalformedOut("comment.out"));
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
        return Err(ProjectError::MalformedOut("prototype.out"));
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
pub(crate) fn encode_context(text: Option<&[u8]>, out: &mut [u8]) -> Result<usize, ProjectError> {
    let need = context_body_len(text)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("context.out"));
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

/// One `Comment History` row (LS-2b M2): the seven columns in schema order.
/// `data`/`user` are STRING columns; `None` is null, `Some(&[])` is empty.
pub(crate) struct HistoryFields<'a> {
    pub address: i64,
    pub comment_type: u8,
    pub pos1: i32,
    pub pos2: i32,
    pub data: Option<&'a [u8]>,
    pub user: Option<&'a [u8]>,
    pub date: i64,
}

pub(crate) fn decode_history(body: &[u8]) -> Result<HistoryFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let address = r.i64("history.address")?;
    let comment_type = r.u8("history.comment_type")?;
    let pos1 = r.i32("history.pos1")?;
    let pos2 = r.i32("history.pos2")?;
    let data = r.blob("history.data")?;
    let user = r.blob("history.user")?;
    let date = r.i64("history.date")?;
    r.finish("history.trailing")?;
    Ok(HistoryFields {
        address,
        comment_type,
        pos1,
        pos2,
        data,
        user,
        date,
    })
}

/// Field values for one `Comment History` row; the inverse of [`decode_history`].
pub(crate) struct HistoryBody<'a> {
    pub address: i64,
    pub comment_type: u8,
    pub pos1: i32,
    pub pos2: i32,
    pub data: Option<&'a [u8]>,
    pub user: Option<&'a [u8]>,
    pub date: i64,
}

/// Exact body length of a `Comment History` row, validating the i32 length prefix.
pub(crate) fn history_body_len(fields: &HistoryBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 8 + 1 + 4 + 4 + 8;
    for blob in [fields.data, fields.user] {
        total += 4;
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("history.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `Comment History` body: i64be address, one byte type, two i32be
/// positions, two STRING fields (`-1` for null), i64be date.
pub(crate) fn encode_history(
    fields: &HistoryBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = history_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("history.out"));
    }
    let mut at = 0usize;
    out[at..at + 8].copy_from_slice(&fields.address.to_be_bytes());
    at += 8;
    out[at] = fields.comment_type;
    at += 1;
    out[at..at + 4].copy_from_slice(&fields.pos1.to_be_bytes());
    at += 4;
    out[at..at + 4].copy_from_slice(&fields.pos2.to_be_bytes());
    at += 4;
    for blob in [fields.data, fields.user] {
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
    out[at..at + 8].copy_from_slice(&fields.date.to_be_bytes());
    at += 8;
    Ok(at)
}

/* ---- LS-5a M2 datatype first leg --------------------------------------- *
 *
 * Three row shapes for the datatype slice, in schema order: `ParentChild`
 * (key "KEY": Parent ID, Child ID — both LONG, a pure 16-byte scalar body),
 * `Category` (key "Category ID": Name STRING, Parent ID LONG), and
 * `ArchiveIDs` (key "Archive ID": Domain File ID STRING, Name STRING,
 * Type BYTE, Last Sync Time LONG, Dirty Flag BOOLEAN). Same wire contract
 * as the other codecs above: big-endian integers, STRING = i32 len
 * (-1 null) | bytes, BOOLEAN = one byte.
 */

/// Decode a `ParentChild` body into `(parent, child)`.
pub(crate) fn decode_parent(body: &[u8]) -> Result<(i64, i64), ProjectError> {
    let mut r = Reader::new(body);
    let parent = r.i64("parent.parent_id")?;
    let child = r.i64("parent.child_id")?;
    r.finish("parent.trailing")?;
    Ok((parent, child))
}

/// Write the `ParentChild` body: parent (i64be) followed by child (i64be).
pub(crate) fn encode_parent(
    parent: i64,
    child: i64,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    if out.len() < 16 {
        return Err(ProjectError::MalformedOut("parent.out"));
    }
    out[..8].copy_from_slice(&parent.to_be_bytes());
    out[8..16].copy_from_slice(&child.to_be_bytes());
    Ok(16)
}

/// One decoded `Category` row; `name` is `None` for a null column.
pub(crate) struct CategoryFields<'a> {
    pub name: Option<&'a [u8]>,
    pub parent: i64,
}

pub(crate) fn decode_category(body: &[u8]) -> Result<CategoryFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let name = r.blob("category.name")?;
    let parent = r.i64("category.parent")?;
    r.finish("category.trailing")?;
    Ok(CategoryFields { name, parent })
}

/// Field values for one `Category` row; the inverse of [`decode_category`].
pub(crate) struct CategoryBody<'a> {
    pub name: Option<&'a [u8]>,
    pub parent: i64,
}

/// Exact body length of a `Category` row, validating the i32 length prefix.
pub(crate) fn category_body_len(fields: &CategoryBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 4 + 8;
    if let Some(bytes) = fields.name {
        i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("category.len"))?;
        total += bytes.len();
    }
    Ok(total)
}

/// Write the `Category` body: one STRING field (`-1` for null), i64be parent.
pub(crate) fn encode_category(
    fields: &CategoryBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = category_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("category.out"));
    }
    let mut at = 0usize;
    match fields.name {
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
    out[at..at + 8].copy_from_slice(&fields.parent.to_be_bytes());
    Ok(at + 8)
}

/// One decoded `ArchiveIDs` row; blobs are `None` for null columns.
pub(crate) struct ArchiveFields<'a> {
    pub domain: Option<&'a [u8]>,
    pub name: Option<&'a [u8]>,
    pub type_b: u8,
    pub last_sync: i64,
    pub dirty: bool,
}

pub(crate) fn decode_archive(body: &[u8]) -> Result<ArchiveFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let domain = r.blob("archive.domain_file_id")?;
    let name = r.blob("archive.name")?;
    let type_b = r.u8("archive.type")?;
    let last_sync = r.i64("archive.last_sync_time")?;
    let dirty = r.u8("archive.dirty_flag")?;
    r.finish("archive.trailing")?;
    // Lenient like `decode_prototype`: Java writes 0/1, but any nonzero byte
    // is accepted as true rather than rejecting the whole body.
    Ok(ArchiveFields {
        domain,
        name,
        type_b,
        last_sync,
        dirty: dirty != 0,
    })
}

/// Field values for one `ArchiveIDs` row; the inverse of [`decode_archive`].
pub(crate) struct ArchiveBody<'a> {
    pub domain: Option<&'a [u8]>,
    pub name: Option<&'a [u8]>,
    pub type_b: u8,
    pub last_sync: i64,
    pub dirty: bool,
}

/// Exact body length of an `ArchiveIDs` row, validating the i32 length prefixes.
pub(crate) fn archive_body_len(fields: &ArchiveBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 1 + 8 + 1;
    for blob in [fields.domain, fields.name] {
        total += 4;
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("archive.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `ArchiveIDs` body: two STRING fields (`-1` for null), one byte
/// type, i64be last sync time, one byte boolean dirty flag.
pub(crate) fn encode_archive(
    fields: &ArchiveBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = archive_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("archive.out"));
    }
    let mut at = 0usize;
    for blob in [fields.domain, fields.name] {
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
    out[at] = fields.type_b;
    at += 1;
    out[at..at + 8].copy_from_slice(&fields.last_sync.to_be_bytes());
    at += 8;
    out[at] = u8::from(fields.dirty);
    Ok(at + 1)
}

/// One decoded `Composite Data Types` row (13 columns, schema version 6);
/// blobs are `None` for null columns. Body column order: Name, Comment,
/// Is Union, Category ID, Length, Alignment, Number Of Components,
/// Source Archive ID, Source Data Type ID, Source Sync Time,
/// Last Change Time, Pack, MinAlign.
pub(crate) struct CompositeFields<'a> {
    pub name: Option<&'a [u8]>,
    pub comment: Option<&'a [u8]>,
    pub is_union: bool,
    pub category_id: i64,
    pub length: i32,
    pub alignment: i32,
    pub num_components: i32,
    pub source_archive_id: i64,
    pub source_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
    pub pack: i32,
    pub min_align: i32,
}

pub(crate) fn decode_composite(body: &[u8]) -> Result<CompositeFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let name = r.blob("composite.name")?;
    let comment = r.blob("composite.comment")?;
    let is_union = r.u8("composite.is_union")?;
    let category_id = r.i64("composite.category_id")?;
    let length = r.i32("composite.length")?;
    let alignment = r.i32("composite.alignment")?;
    let num_components = r.i32("composite.num_components")?;
    let source_archive_id = r.i64("composite.source_archive_id")?;
    let source_data_type_id = r.i64("composite.source_data_type_id")?;
    let source_sync_time = r.i64("composite.source_sync_time")?;
    let last_change_time = r.i64("composite.last_change_time")?;
    let pack = r.i32("composite.pack")?;
    let min_align = r.i32("composite.min_align")?;
    r.finish("composite.trailing")?;
    // Lenient like `decode_prototype`: Java writes 0/1, but any nonzero byte
    // is accepted as true rather than rejecting the whole body.
    Ok(CompositeFields {
        name,
        comment,
        is_union: is_union != 0,
        category_id,
        length,
        alignment,
        num_components,
        source_archive_id,
        source_data_type_id,
        source_sync_time,
        last_change_time,
        pack,
        min_align,
    })
}

/// Field values for one `Composite Data Types` row; the inverse of
/// [`decode_composite`]. Note: the fixed part of this body is
/// 1+8+4+4+4+8+8+8+8+4+4 = 61 bytes (the task spec's "69" does not match
/// its own column list; 61 is the sum of the Java schema's field widths).
pub(crate) struct CompositeBody<'a> {
    pub name: Option<&'a [u8]>,
    pub comment: Option<&'a [u8]>,
    pub is_union: bool,
    pub category_id: i64,
    pub length: i32,
    pub alignment: i32,
    pub num_components: i32,
    pub source_archive_id: i64,
    pub source_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
    pub pack: i32,
    pub min_align: i32,
}

/// Exact body length of a `Composite Data Types` row, validating the i32
/// length prefixes.
pub(crate) fn composite_body_len(fields: &CompositeBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 4 + 4 + 1 + 8 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + 4 + 4;
    for blob in [fields.name, fields.comment] {
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("composite.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `Composite Data Types` body: two STRING fields (`-1` for
/// null), one byte boolean, i64be category id, three i32be ints, four
/// i64be longs, two i32be ints.
pub(crate) fn encode_composite(
    fields: &CompositeBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = composite_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("composite.out"));
    }
    let mut at = 0usize;
    for blob in [fields.name, fields.comment] {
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
    out[at] = u8::from(fields.is_union);
    at += 1;
    out[at..at + 8].copy_from_slice(&fields.category_id.to_be_bytes());
    at += 8;
    out[at..at + 4].copy_from_slice(&fields.length.to_be_bytes());
    at += 4;
    out[at..at + 4].copy_from_slice(&fields.alignment.to_be_bytes());
    at += 4;
    out[at..at + 4].copy_from_slice(&fields.num_components.to_be_bytes());
    at += 4;
    out[at..at + 8].copy_from_slice(&fields.source_archive_id.to_be_bytes());
    at += 8;
    out[at..at + 8].copy_from_slice(&fields.source_data_type_id.to_be_bytes());
    at += 8;
    out[at..at + 8].copy_from_slice(&fields.source_sync_time.to_be_bytes());
    at += 8;
    out[at..at + 8].copy_from_slice(&fields.last_change_time.to_be_bytes());
    at += 8;
    out[at..at + 4].copy_from_slice(&fields.pack.to_be_bytes());
    at += 4;
    out[at..at + 4].copy_from_slice(&fields.min_align.to_be_bytes());
    Ok(at + 4)
}

/// One decoded `Component Data Types` row (7 columns, schema version 0);
/// blobs are `None` for null columns. Body column order: Parent, Offset,
/// Data Type ID, Field Name, Comment, Component Size, Ordinal.
pub(crate) struct ComponentFields<'a> {
    pub parent: i64,
    pub offset: i32,
    pub data_type_id: i64,
    pub field_name: Option<&'a [u8]>,
    pub comment: Option<&'a [u8]>,
    pub size: i32,
    pub ordinal: i32,
}

pub(crate) fn decode_component(body: &[u8]) -> Result<ComponentFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let parent = r.i64("component.parent")?;
    let offset = r.i32("component.offset")?;
    let data_type_id = r.i64("component.data_type_id")?;
    let field_name = r.blob("component.field_name")?;
    let comment = r.blob("component.comment")?;
    let size = r.i32("component.size")?;
    let ordinal = r.i32("component.ordinal")?;
    r.finish("component.trailing")?;
    Ok(ComponentFields {
        parent,
        offset,
        data_type_id,
        field_name,
        comment,
        size,
        ordinal,
    })
}

/// Field values for one `Component Data Types` row; the inverse of
/// [`decode_component`].
pub(crate) struct ComponentBody<'a> {
    pub parent: i64,
    pub offset: i32,
    pub data_type_id: i64,
    pub field_name: Option<&'a [u8]>,
    pub comment: Option<&'a [u8]>,
    pub size: i32,
    pub ordinal: i32,
}

/// Exact body length of a `Component Data Types` row, validating the i32
/// length prefixes.
pub(crate) fn component_body_len(fields: &ComponentBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 8 + 4 + 8 + 4 + 4 + 4 + 4;
    for blob in [fields.field_name, fields.comment] {
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("component.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `Component Data Types` body: i64be parent, i32be offset,
/// i64be data type id, two STRING fields (`-1` for null), two i32be ints.
pub(crate) fn encode_component(
    fields: &ComponentBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = component_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("component.out"));
    }
    let mut at = 0usize;
    out[at..at + 8].copy_from_slice(&fields.parent.to_be_bytes());
    at += 8;
    out[at..at + 4].copy_from_slice(&fields.offset.to_be_bytes());
    at += 4;
    out[at..at + 8].copy_from_slice(&fields.data_type_id.to_be_bytes());
    at += 8;
    for blob in [fields.field_name, fields.comment] {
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
    out[at..at + 4].copy_from_slice(&fields.size.to_be_bytes());
    at += 4;
    out[at..at + 4].copy_from_slice(&fields.ordinal.to_be_bytes());
    Ok(at + 4)
}

/* ---- LS-5b M2 datatype leaf codec -------------------------------------- *
 *
 * Six leaf row shapes, in table order: `Typedefs` (key "Typedef ID", 8
 * columns: LONG | SHORT | STRING | LONG | LONG | LONG | LONG | LONG),
 * `Pointers` (key "Pointer ID", 3 columns: LONG | LONG | BYTE),
 * `Arrays` (key "Array ID", 4 columns: LONG | INT | INT | LONG),
 * `Enumeration Data Types` (key "Enum ID", 8 columns: STRING | STRING |
 * LONG | BYTE | LONG | LONG | LONG | LONG),
 * `Enumeration Data Type Values` (key "Enum Value ID", 4 columns:
 * STRING | LONG | LONG | STRING), and `Built-in datatypes` (key
 * "Data Type ID", 3 columns: STRING | STRING | LONG). Same wire contract
 * as the other codecs: big-endian integers (SHORT = 2 bytes), STRING =
 * i32 len (-1 null) | bytes.
 */

/// One decoded `Typedefs` row (8 columns, schema version 2); the blob is
/// `None` for a null column. Body column order: Data Type ID, Flags,
/// Name, Category ID, Source Archive ID, Universal Data Type ID,
/// Source Sync Time, Last Change Time.
pub(crate) struct LeafTypedefFields<'a> {
    pub data_type_id: i64,
    pub flags: i16,
    pub name: Option<&'a [u8]>,
    pub category_id: i64,
    pub source_archive_id: i64,
    pub universal_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
}

pub(crate) fn decode_leaf_typedef(body: &[u8]) -> Result<LeafTypedefFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let data_type_id = r.i64("leaf_typedef.data_type_id")?;
    let flags_bytes = r.take(2, "leaf_typedef.flags")?;
    let flags = i16::from_be_bytes([flags_bytes[0], flags_bytes[1]]);
    let name = r.blob("leaf_typedef.name")?;
    let category_id = r.i64("leaf_typedef.category_id")?;
    let source_archive_id = r.i64("leaf_typedef.source_archive_id")?;
    let universal_data_type_id = r.i64("leaf_typedef.universal_data_type_id")?;
    let source_sync_time = r.i64("leaf_typedef.source_sync_time")?;
    let last_change_time = r.i64("leaf_typedef.last_change_time")?;
    r.finish("leaf_typedef.trailing")?;
    Ok(LeafTypedefFields {
        data_type_id,
        flags,
        name,
        category_id,
        source_archive_id,
        universal_data_type_id,
        source_sync_time,
        last_change_time,
    })
}

/// Field values for one `Typedefs` row; the inverse of
/// [`decode_leaf_typedef`].
pub(crate) struct LeafTypedefBody<'a> {
    pub data_type_id: i64,
    pub flags: i16,
    pub name: Option<&'a [u8]>,
    pub category_id: i64,
    pub source_archive_id: i64,
    pub universal_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
}

/// Exact body length of a `Typedefs` row, validating the i32 length prefix.
pub(crate) fn leaf_typedef_body_len(fields: &LeafTypedefBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 8 + 2 + 4 + 8 + 8 + 8 + 8 + 8;
    if let Some(bytes) = fields.name {
        i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("leaf_typedef.len"))?;
        total += bytes.len();
    }
    Ok(total)
}

/// Write the `Typedefs` body: i64be data type id, i16be flags, one STRING
/// field (`-1` for null), five i64be longs.
pub(crate) fn encode_leaf_typedef(
    fields: &LeafTypedefBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = leaf_typedef_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("leaf_typedef.out"));
    }
    let mut at = 0usize;
    out[at..at + 8].copy_from_slice(&fields.data_type_id.to_be_bytes());
    at += 8;
    out[at..at + 2].copy_from_slice(&fields.flags.to_be_bytes());
    at += 2;
    match fields.name {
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
    for value in [
        fields.category_id,
        fields.source_archive_id,
        fields.universal_data_type_id,
        fields.source_sync_time,
        fields.last_change_time,
    ] {
        out[at..at + 8].copy_from_slice(&value.to_be_bytes());
        at += 8;
    }
    Ok(at)
}

/// One decoded `Pointers` row (3 columns, schema version 2 PointerDBAdapterV2);
/// body column order: Data Type ID, Category ID, Length.
pub(crate) struct LeafPointerFields {
    pub data_type_id: i64,
    pub category_id: i64,
    pub length: u8,
}

pub(crate) fn decode_leaf_pointer(body: &[u8]) -> Result<LeafPointerFields, ProjectError> {
    let mut r = Reader::new(body);
    let data_type_id = r.i64("leaf_pointer.data_type_id")?;
    let category_id = r.i64("leaf_pointer.category_id")?;
    let length = r.u8("leaf_pointer.length")?;
    r.finish("leaf_pointer.trailing")?;
    Ok(LeafPointerFields {
        data_type_id,
        category_id,
        length,
    })
}

/// Field values for one `Pointers` row; the inverse of [`decode_leaf_pointer`].
pub(crate) struct LeafPointerBody {
    pub data_type_id: i64,
    pub category_id: i64,
    pub length: u8,
}

/// Exact body length of a `Pointers` row (fixed 17 bytes).
pub(crate) fn leaf_pointer_body_len(_fields: &LeafPointerBody) -> Result<usize, ProjectError> {
    Ok(8 + 8 + 1)
}

/// Write the `Pointers` body: two i64be longs and one byte length.
pub(crate) fn encode_leaf_pointer(
    fields: &LeafPointerBody,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = leaf_pointer_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("leaf_pointer.out"));
    }
    out[..8].copy_from_slice(&fields.data_type_id.to_be_bytes());
    out[8..16].copy_from_slice(&fields.category_id.to_be_bytes());
    out[16] = fields.length;
    Ok(17)
}

/// One decoded `Arrays` row (4 columns, schema version 1); body column
/// order: Data Type ID, Dimension, Length, Cat ID.
pub(crate) struct LeafArrayFields {
    pub data_type_id: i64,
    pub dimension: i32,
    pub length: i32,
    pub category_id: i64,
}

pub(crate) fn decode_leaf_array(body: &[u8]) -> Result<LeafArrayFields, ProjectError> {
    let mut r = Reader::new(body);
    let data_type_id = r.i64("leaf_array.data_type_id")?;
    let dimension = r.i32("leaf_array.dimension")?;
    let length = r.i32("leaf_array.length")?;
    let category_id = r.i64("leaf_array.category_id")?;
    r.finish("leaf_array.trailing")?;
    Ok(LeafArrayFields {
        data_type_id,
        dimension,
        length,
        category_id,
    })
}

/// Field values for one `Arrays` row; the inverse of [`decode_leaf_array`].
pub(crate) struct LeafArrayBody {
    pub data_type_id: i64,
    pub dimension: i32,
    pub length: i32,
    pub category_id: i64,
}

/// Exact body length of an `Arrays` row (fixed 24 bytes).
pub(crate) fn leaf_array_body_len(_fields: &LeafArrayBody) -> Result<usize, ProjectError> {
    Ok(8 + 4 + 4 + 8)
}

/// Write the `Arrays` body: i64be data type id, two i32be ints, i64be cat id.
pub(crate) fn encode_leaf_array(
    fields: &LeafArrayBody,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = leaf_array_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("leaf_array.out"));
    }
    let mut at = 0usize;
    out[at..at + 8].copy_from_slice(&fields.data_type_id.to_be_bytes());
    at += 8;
    out[at..at + 4].copy_from_slice(&fields.dimension.to_be_bytes());
    at += 4;
    out[at..at + 4].copy_from_slice(&fields.length.to_be_bytes());
    at += 4;
    out[at..at + 8].copy_from_slice(&fields.category_id.to_be_bytes());
    Ok(at + 8)
}

/// One decoded `Enumeration Data Types` row (8 columns, schema version 1);
/// blobs are `None` for null columns. Body column order: Name, Comment,
/// Category ID, Size, Source Archive ID, Source Data Type ID,
/// Source Sync Time, Last Change Time.
pub(crate) struct LeafEnumFields<'a> {
    pub name: Option<&'a [u8]>,
    pub comment: Option<&'a [u8]>,
    pub category_id: i64,
    pub size: u8,
    pub source_archive_id: i64,
    pub source_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
}

pub(crate) fn decode_leaf_enum(body: &[u8]) -> Result<LeafEnumFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let name = r.blob("leaf_enum.name")?;
    let comment = r.blob("leaf_enum.comment")?;
    let category_id = r.i64("leaf_enum.category_id")?;
    let size = r.u8("leaf_enum.size")?;
    let source_archive_id = r.i64("leaf_enum.source_archive_id")?;
    let source_data_type_id = r.i64("leaf_enum.source_data_type_id")?;
    let source_sync_time = r.i64("leaf_enum.source_sync_time")?;
    let last_change_time = r.i64("leaf_enum.last_change_time")?;
    r.finish("leaf_enum.trailing")?;
    Ok(LeafEnumFields {
        name,
        comment,
        category_id,
        size,
        source_archive_id,
        source_data_type_id,
        source_sync_time,
        last_change_time,
    })
}

/// Field values for one `Enumeration Data Types` row; the inverse of
/// [`decode_leaf_enum`].
pub(crate) struct LeafEnumBody<'a> {
    pub name: Option<&'a [u8]>,
    pub comment: Option<&'a [u8]>,
    pub category_id: i64,
    pub size: u8,
    pub source_archive_id: i64,
    pub source_data_type_id: i64,
    pub source_sync_time: i64,
    pub last_change_time: i64,
}

/// Exact body length of an `Enumeration Data Types` row, validating the i32
/// length prefixes.
pub(crate) fn leaf_enum_body_len(fields: &LeafEnumBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 4 + 4 + 8 + 1 + 8 + 8 + 8 + 8;
    for blob in [fields.name, fields.comment] {
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("leaf_enum.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `Enumeration Data Types` body: two STRING fields (`-1` for
/// null), i64be category id, one byte size, four i64be longs.
pub(crate) fn encode_leaf_enum(
    fields: &LeafEnumBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = leaf_enum_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("leaf_enum.out"));
    }
    let mut at = 0usize;
    for blob in [fields.name, fields.comment] {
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
    out[at..at + 8].copy_from_slice(&fields.category_id.to_be_bytes());
    at += 8;
    out[at] = fields.size;
    at += 1;
    for value in [
        fields.source_archive_id,
        fields.source_data_type_id,
        fields.source_sync_time,
        fields.last_change_time,
    ] {
        out[at..at + 8].copy_from_slice(&value.to_be_bytes());
        at += 8;
    }
    Ok(at)
}

/// One decoded `Enumeration Data Type Values` row (4 columns, schema
/// version 1); blobs are `None` for null columns. Body column order:
/// Name, Value, Enum ID, Comment.
pub(crate) struct LeafEnumValueFields<'a> {
    pub name: Option<&'a [u8]>,
    pub value: i64,
    pub enum_id: i64,
    pub comment: Option<&'a [u8]>,
}

pub(crate) fn decode_leaf_enum_value(body: &[u8]) -> Result<LeafEnumValueFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let name = r.blob("leaf_enum_value.name")?;
    let value = r.i64("leaf_enum_value.value")?;
    let enum_id = r.i64("leaf_enum_value.enum_id")?;
    let comment = r.blob("leaf_enum_value.comment")?;
    r.finish("leaf_enum_value.trailing")?;
    Ok(LeafEnumValueFields {
        name,
        value,
        enum_id,
        comment,
    })
}

/// Field values for one `Enumeration Data Type Values` row; the inverse of
/// [`decode_leaf_enum_value`].
pub(crate) struct LeafEnumValueBody<'a> {
    pub name: Option<&'a [u8]>,
    pub value: i64,
    pub enum_id: i64,
    pub comment: Option<&'a [u8]>,
}

/// Exact body length of an `Enumeration Data Type Values` row, validating
/// the i32 length prefixes.
pub(crate) fn leaf_enum_value_body_len(
    fields: &LeafEnumValueBody<'_>,
) -> Result<usize, ProjectError> {
    let mut total = 4 + 8 + 8 + 4;
    for blob in [fields.name, fields.comment] {
        if let Some(bytes) = blob {
            i32::try_from(bytes.len())
                .map_err(|_| ProjectError::Malformed("leaf_enum_value.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `Enumeration Data Type Values` body: STRING field (`-1` for
/// null), i64be value, i64be enum id, STRING field (`-1` for null).
pub(crate) fn encode_leaf_enum_value(
    fields: &LeafEnumValueBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = leaf_enum_value_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("leaf_enum_value.out"));
    }
    let mut at = 0usize;
    match fields.name {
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
    out[at..at + 8].copy_from_slice(&fields.value.to_be_bytes());
    at += 8;
    out[at..at + 8].copy_from_slice(&fields.enum_id.to_be_bytes());
    at += 8;
    match fields.comment {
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
    Ok(at)
}

/// One decoded `Built-in datatypes` row (3 columns, schema version 0);
/// blobs are `None` for null columns. Body column order: Name,
/// Class Name, Category ID.
pub(crate) struct LeafBuiltinFields<'a> {
    pub name: Option<&'a [u8]>,
    pub class_name: Option<&'a [u8]>,
    pub category_id: i64,
}

pub(crate) fn decode_leaf_builtin(body: &[u8]) -> Result<LeafBuiltinFields<'_>, ProjectError> {
    let mut r = Reader::new(body);
    let name = r.blob("leaf_builtin.name")?;
    let class_name = r.blob("leaf_builtin.class_name")?;
    let category_id = r.i64("leaf_builtin.category_id")?;
    r.finish("leaf_builtin.trailing")?;
    Ok(LeafBuiltinFields {
        name,
        class_name,
        category_id,
    })
}

/// Field values for one `Built-in datatypes` row; the inverse of
/// [`decode_leaf_builtin`].
pub(crate) struct LeafBuiltinBody<'a> {
    pub name: Option<&'a [u8]>,
    pub class_name: Option<&'a [u8]>,
    pub category_id: i64,
}

/// Exact body length of a `Built-in datatypes` row, validating the i32
/// length prefixes.
pub(crate) fn leaf_builtin_body_len(fields: &LeafBuiltinBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 4 + 4 + 8;
    for blob in [fields.name, fields.class_name] {
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("leaf_builtin.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

/// Write the `Built-in datatypes` body: two STRING fields (`-1` for null),
/// i64be category id.
pub(crate) fn encode_leaf_builtin(
    fields: &LeafBuiltinBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = leaf_builtin_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::MalformedOut("leaf_builtin.out"));
    }
    let mut at = 0usize;
    for blob in [fields.name, fields.class_name] {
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
    out[at..at + 8].copy_from_slice(&fields.category_id.to_be_bytes());
    Ok(at + 8)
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
        let key = i64::from_be_bytes(
            header[0..8]
                .try_into()
                .expect("page entry header is exactly 12 bytes"),
        );
        let len = i32::from_be_bytes(
            header[8..12]
                .try_into()
                .expect("page entry header is exactly 12 bytes"),
        );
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

/* ---- code-unit merge starts (LS-2 code-M3-6, DA126) ---- *
 *
 * The three start streams of the merged code-unit sequence: instruction
 * records, defined-data records, and the initialized segments of the
 * memory projection (DA125). Ranks order ties at one start key:
 * instruction < data < memory. (Java's legacy two-stream merge picks
 * data on an instruction/data tie; that tie cannot occur in a valid
 * listing — a key holds either an instruction or defined data, never
 * both — so the rank only orders the reachable ties: a defined unit
 * against the memory segment underneath it.)
 *
 * Extents deliberately stay out of this layer: unit lengths come from
 * Java-side objects (instruction prototypes, data types), so the
 * address-walk that skips contained addresses remains in Java
 * (`CodeUnitRecordIterator`). The kernel owns the single ordering
 * semantics (contract O2); Java owns objects. Resume is stateless:
 * `(resume_key, resume_rank)` names the last emitted row, and the next
 * page continues strictly after it.
 */

/// Merge rank of instruction rows.
pub(crate) const MERGE_RANK_INST: u8 = 0;
/// Merge rank of defined-data rows.
pub(crate) const MERGE_RANK_DATA: u8 = 1;
/// Merge rank of initialized-memory rows.
pub(crate) const MERGE_RANK_MEMORY: u8 = 2;
/// Resume sentinel: no row emitted yet on this scan.
pub(crate) const MERGE_RESUME_START: u8 = u8::MAX;

/// One merged start row: the unit's start key, its stream rank, and the
/// stream's payload (`proto_id` / `datatype_id` / packed `perm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeRow {
    pub key: i64,
    pub rank: u8,
    pub ref_id: i64,
    pub flags: u8,
}

/// Pick the next row after `(resume_key, resume_rank)` among the three
/// stream heads. `cands[i]` is stream `i`'s head `(key, rank)` or `None`
/// when that stream is exhausted within bounds. A head is eligible when
/// nothing was emitted yet (`resume_rank == MERGE_RESUME_START`), or its
/// key is past the resume key, or it sits on the resume key with a
/// higher rank. Returns `(key, rank, stream_index)`.
pub(crate) fn pick_merge_next(
    cands: &[(Option<i64>, u8); 3],
    resume_key: i64,
    resume_rank: u8,
) -> Option<(i64, u8, usize)> {
    let mut best: Option<(i64, u8, usize)> = None;
    for (index, (key, rank)) in cands.iter().enumerate() {
        let key = match key {
            Some(key) => *key,
            None => continue,
        };
        if resume_rank != MERGE_RESUME_START
            && (key < resume_key || (key == resume_key && *rank <= resume_rank))
        {
            continue;
        }
        let cand = (key, *rank, index);
        if best.map_or(true, |b| (cand.0, cand.1) < (b.0, b.1)) {
            best = Some(cand);
        }
    }
    best
}

/// Merge three key-sorted start streams into one sorted row list,
/// clipped to `[lo, hi]` and resuming strictly after
/// `(resume_key, resume_rank)`. `inst` items are
/// `(key, proto_id, flags)`, `data` items are `(key, datatype_id)`,
/// `mem` items are `(key_lo, perm)`. This is the pure reference for the
/// stateless FFI page function, which probes the same streams by seek
/// instead of materializing them.
#[allow(dead_code)] // pure reference for the FFI page function; exercised by tests
pub(crate) fn merge_starts(
    inst: &[(i64, i64, u8)],
    data: &[(i64, i64)],
    mem: &[(i64, u8)],
    lo: i64,
    hi: i64,
    resume_key: i64,
    resume_rank: u8,
) -> Vec<MergeRow> {
    let heads: [Option<i64>; 3] = [
        inst.first().map(|row| row.0),
        data.first().map(|row| row.0),
        mem.first().map(|row| row.0),
    ];
    let mut idx = [0usize; 3];
    let mut heads = heads;
    // Skip heads the resume point already passed: eligibility only ever
    // moves forward, so an ineligible head would otherwise block its
    // stream forever.
    if resume_rank != MERGE_RESUME_START {
        for stream in 0..3 {
            let rank = [MERGE_RANK_INST, MERGE_RANK_DATA, MERGE_RANK_MEMORY][stream];
            while let Some(key) = heads[stream] {
                if key < resume_key || (key == resume_key && rank <= resume_rank) {
                    idx[stream] += 1;
                    heads[stream] = nth_key(inst, data, mem, stream, idx[stream]);
                } else {
                    break;
                }
            }
        }
    }
    let (mut cur_key, mut cur_rank) = (resume_key, resume_rank);
    let mut out = Vec::new();
    loop {
        let cands = [
            (heads[0], MERGE_RANK_INST),
            (heads[1], MERGE_RANK_DATA),
            (heads[2], MERGE_RANK_MEMORY),
        ];
        let (key, rank, stream) = match pick_merge_next(&cands, cur_key, cur_rank) {
            Some(picked) => picked,
            None => break,
        };
        if key < lo || key > hi {
            // Heads are sorted, so a head below `lo` can only be skipped
            // forward; past `hi` every stream is done.
            if key > hi {
                break;
            }
            idx[stream] += 1;
            heads[stream] = nth_key(inst, data, mem, stream, idx[stream]);
            continue;
        }
        let row = match stream {
            0 => MergeRow {
                key,
                rank,
                ref_id: inst[idx[0]].1,
                flags: inst[idx[0]].2,
            },
            1 => MergeRow {
                key,
                rank,
                ref_id: data[idx[1]].1,
                flags: 0,
            },
            _ => MergeRow {
                key,
                rank,
                ref_id: mem[idx[2]].1 as i64,
                flags: 0,
            },
        };
        out.push(row);
        cur_key = key;
        cur_rank = rank;
        idx[stream] += 1;
        heads[stream] = nth_key(inst, data, mem, stream, idx[stream]);
    }
    out
}

fn nth_key(
    inst: &[(i64, i64, u8)],
    data: &[(i64, i64)],
    mem: &[(i64, u8)],
    stream: usize,
    index: usize,
) -> Option<i64> {
    match stream {
        0 => inst.get(index).map(|row| row.0),
        1 => data.get(index).map(|row| row.0),
        _ => mem.get(index).map(|row| row.0),
    }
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
        assert_eq!(
            decode_prototype(&hex(PROTO_NULL_BODY)),
            Ok((None, 0, false))
        );
        assert!(decode_prototype(&b[..b.len() - 1]).is_err());
    }

    #[test]
    fn history_round_trips_three_states() {
        // (data, expected decode) triples: null / empty / normal text.
        let cases: [(Option<&[u8]>, Option<&[u8]>); 3] = [
            (None, None),
            (Some(&[][..]), Some(&[][..])),
            (Some(&b"plate text"[..]), Some(&b"plate text"[..])),
        ];
        for (data, want) in cases {
            let body = HistoryBody {
                address: 0x1000,
                comment_type: 3,
                pos1: -1,
                pos2: 7,
                data,
                user: Some(b"qiang"),
                date: 0x0102_0304_0506_0708,
            };
            let need = history_body_len(&body).unwrap();
            let mut buf = vec![0u8; need];
            let n = encode_history(&body, &mut buf).unwrap();
            assert_eq!(n, need);
            let f = decode_history(&buf).unwrap();
            assert_eq!(f.address, 0x1000);
            assert_eq!(f.comment_type, 3);
            assert_eq!(f.pos1, -1);
            assert_eq!(f.pos2, 7);
            assert_eq!(f.data, want);
            assert_eq!(f.user, Some(&b"qiang"[..]));
            assert_eq!(f.date, 0x0102_0304_0506_0708);
        }
    }

    #[test]
    fn history_rejects_truncated_and_trailing() {
        let body = HistoryBody {
            address: 1,
            comment_type: 0,
            pos1: 0,
            pos2: 0,
            data: Some(b"x"),
            user: None,
            date: 2,
        };
        let need = history_body_len(&body).unwrap();
        let mut buf = vec![0u8; need];
        encode_history(&body, &mut buf).unwrap();
        assert!(decode_history(&buf[..buf.len() - 1]).is_err());
        let mut trailing = buf.clone();
        trailing.push(0);
        assert!(decode_history(&trailing).is_err());
    }

    #[test]
    fn history_user_null_round_trip() {
        let body = HistoryBody {
            address: 0,
            comment_type: 5,
            pos1: 0,
            pos2: 0,
            data: None,
            user: None,
            date: 0,
        };
        let need = history_body_len(&body).unwrap();
        let mut buf = vec![0u8; need];
        let n = encode_history(&body, &mut buf).unwrap();
        assert_eq!(n, need);
        let f = decode_history(&buf).unwrap();
        assert_eq!(f.data, None);
        assert_eq!(f.user, None);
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

    // LS-2 code-M3-6 (DA126): pure merge ordering, tie ranks, bounds
    // clipping and stateless resume. The FFI page function probes the
    // same streams by seek; `merge_starts` is the materialized reference
    // both are pinned against.
    #[test]
    fn merge_orders_by_key_then_rank() {
        let inst = [(100, 7, 0x40), (130, 8, 0)];
        let data = [(100, 55), (120, 56)];
        let mem = [(100, 5), (110, 1), (130, 2)];
        let rows = merge_starts(&inst, &data, &mem, 100, 130, 0, MERGE_RESUME_START);
        let got: Vec<(i64, u8, i64)> = rows.iter().map(|r| (r.key, r.rank, r.ref_id)).collect();
        assert_eq!(
            got,
            [
                (100, MERGE_RANK_INST, 7),
                (100, MERGE_RANK_DATA, 55),
                (100, MERGE_RANK_MEMORY, 5),
                (110, MERGE_RANK_MEMORY, 1),
                (120, MERGE_RANK_DATA, 56),
                (130, MERGE_RANK_INST, 8),
                (130, MERGE_RANK_MEMORY, 2),
            ]
        );
        assert_eq!(rows[0].flags, 0x40);
    }

    #[test]
    fn merge_clips_to_bounds() {
        let inst = [(90, 1, 0), (100, 2, 0), (140, 3, 0)];
        let data = [(95, 9)];
        let mem = [(99, 1), (101, 1)];
        let rows = merge_starts(&inst, &data, &mem, 100, 130, 0, MERGE_RESUME_START);
        let got: Vec<(i64, u8)> = rows.iter().map(|r| (r.key, r.rank)).collect();
        assert_eq!(got, [(100, MERGE_RANK_INST), (101, MERGE_RANK_MEMORY)]);
    }

    #[test]
    fn merge_resume_pages_concatenate_to_the_full_sequence() {
        let inst = [(100, 7, 0), (130, 8, 0)];
        let data = [(100, 55), (120, 56)];
        let mem = [(100, 5), (110, 1)];
        let full = merge_starts(&inst, &data, &mem, 0, 200, 0, MERGE_RESUME_START);
        // Resume after the (100, DATA) row: inst@100 must stay skipped,
        // memory@100 must still surface.
        let rest = merge_starts(&inst, &data, &mem, 0, 200, 100, MERGE_RANK_DATA);
        assert_eq!(rest, full[2..]);
        // Resume after everything: empty.
        let last = full.last().unwrap();
        assert!(merge_starts(&inst, &data, &mem, 0, 200, last.key, last.rank).is_empty());
        // Empty streams merge to nothing.
        assert!(merge_starts(&[], &[], &[], 0, 200, 0, MERGE_RESUME_START).is_empty());
    }

    // R5-1: only -1 is null; any other negative length prefix is malformed,
    // and a length disagrees with the remaining bytes. A -5 prefix must not
    // silently decode as null (previously every negative was null).
    #[test]
    fn blob_rejects_negative_lengths_below_minus_one() {
        let mut neg5 = (-5i32).to_be_bytes().to_vec();
        assert!(decode_context(&neg5).is_err(), "-5 must not decode as null");
        assert!(decode_comment(&neg5).is_err());
        let mut neg2 = (-2i32).to_be_bytes().to_vec();
        assert!(decode_context(&neg2).is_err());
        assert!(decode_prototype(&neg2).is_err());
        // A known-bad body: length 5 but only 1 byte follows.
        let mut short = 5i32.to_be_bytes().to_vec();
        short.push(b'x');
        assert!(decode_context(&short).is_err());
        // -1 still null, 0 still empty (guard against over-tightening).
        assert_eq!(decode_context(&[0xff, 0xff, 0xff, 0xff]), Ok(None));
        assert_eq!(decode_context(&[0, 0, 0, 0]), Ok(Some(&[][..])));
        neg5.clear();
    }

    // R5-2: encode-side failures are distinguishable from decode-side
    // malformed input so the FFI can map encode -> -9 and decode -> -1.
    #[test]
    fn encode_out_too_small_is_distinct_from_malformed() {
        let mut small = [0u8; 4];
        let err = encode_instruction(1, 0, &mut small).unwrap_err();
        assert_eq!(err, ProjectError::MalformedOut("instruction.out"));
        let mut small8 = [0u8; 7];
        assert_eq!(
            encode_data(1, &mut small8).unwrap_err(),
            ProjectError::MalformedOut("data.out")
        );
        assert_eq!(
            encode_comment(
                &CommentBody {
                    eol: Some(b"x"),
                    pre: None,
                    post: None,
                    plate: None,
                    repeatable: None
                },
                &mut [0u8; 1],
            )
            .unwrap_err(),
            ProjectError::MalformedOut("comment.out")
        );
        assert_eq!(
            encode_prototype(Some(&[0xDE]), 0, false, &mut [0u8; 1]).unwrap_err(),
            ProjectError::MalformedOut("prototype.out")
        );
        assert_eq!(
            encode_context(Some(b"abc"), &mut [0u8; 1]).unwrap_err(),
            ProjectError::MalformedOut("context.out")
        );
        assert_eq!(
            encode_history(
                &HistoryBody {
                    address: 0,
                    comment_type: 0,
                    pos1: 0,
                    pos2: 0,
                    data: Some(b"x"),
                    user: None,
                    date: 0,
                },
                &mut [0u8; 1],
            )
            .unwrap_err(),
            ProjectError::MalformedOut("history.out")
        );
    }

    // LS-5a M2 second leg: Composite (13 col) / Component (7 col) bodies.
    // Expected bytes are hand-built from the Java schema field widths
    // (big-endian ints, STRING = i32 len with -1 for null, BOOLEAN = one
    // byte): the 61/28 fixed parts are the sums of those widths.
    #[test]
    fn composite_round_trips_three_states() {
        let cases: [(Option<&[u8]>, Option<&[u8]>); 3] = [
            (Some(b"Point"), Some(b"a 2-D point")),
            (None, None),
            (Some(&[][..]), Some(&[][..])),
        ];
        for (name, comment) in cases {
            let body = CompositeBody {
                name,
                comment,
                is_union: true,
                category_id: 0x0102_0304_0506_0708,
                length: -12,
                alignment: 8,
                num_components: 3,
                source_archive_id: -1,
                source_data_type_id: 42,
                source_sync_time: 0x1122_3344_5566_7788u64 as i64,
                last_change_time: -99,
                pack: 2,
                min_align: 4,
            };
            let need = composite_body_len(&body).unwrap();
            let fixed = 4 + 4 + 1 + 8 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + 4 + 4;
            let blobs = name.map_or(0, |b| b.len()) + comment.map_or(0, |b| b.len());
            assert_eq!(need, fixed + blobs);
            let mut buf = vec![0u8; need];
            let n = encode_composite(&body, &mut buf).unwrap();
            assert_eq!(n, need);
            let f = decode_composite(&buf).unwrap();
            assert_eq!(f.name, name);
            assert_eq!(f.comment, comment);
            assert!(f.is_union);
            assert_eq!(f.category_id, 0x0102_0304_0506_0708);
            assert_eq!(f.length, -12);
            assert_eq!(f.alignment, 8);
            assert_eq!(f.num_components, 3);
            assert_eq!(f.source_archive_id, -1);
            assert_eq!(f.source_data_type_id, 42);
            assert_eq!(f.source_sync_time, 0x1122_3344_5566_7788u64 as i64);
            assert_eq!(f.last_change_time, -99);
            assert_eq!(f.pack, 2);
            assert_eq!(f.min_align, 4);
            // Truncated and trailing variants are rejected, not panicked.
            assert!(decode_composite(&buf[..buf.len() - 1]).is_err());
            let mut trailing = buf.clone();
            trailing.push(0);
            assert!(decode_composite(&trailing).is_err());
        }
    }

    #[test]
    fn composite_boolean_is_lenient_nonzero() {
        // Java writes 0/1; any nonzero byte decodes as true (same rule as
        // decode_prototype). Re-encoding canonicalizes back to 1.
        let body = CompositeBody {
            name: None,
            comment: Some(b"x"),
            is_union: true,
            category_id: 0,
            length: 0,
            alignment: 0,
            num_components: 0,
            source_archive_id: 0,
            source_data_type_id: 0,
            source_sync_time: 0,
            last_change_time: 0,
            pack: 0,
            min_align: 0,
        };
        let need = composite_body_len(&body).unwrap();
        let mut buf = vec![0u8; need];
        encode_composite(&body, &mut buf).unwrap();
        // Name prefix (4B) + comment prefix (4B) + comment byte @8, Is Union @9.
        buf[9] = 0x80;
        let f = decode_composite(&buf).unwrap();
        assert!(f.is_union);
    }

    #[test]
    fn composite_rejects_bad_length_prefix() {
        // -2 (below the -1 null sentinel) is malformed, never null.
        let mut bad = (-2i32).to_be_bytes().to_vec();
        bad.extend_from_slice(&[0u8; 57]);
        assert!(decode_composite(&bad).is_err());
    }

    #[test]
    fn component_round_trips_three_states() {
        let cases: [(Option<&[u8]>, Option<&[u8]>); 3] = [
            (Some(b"field0"), Some(b"comment")),
            (None, None),
            (Some(&[][..]), Some(&[][..])),
        ];
        for (field_name, comment) in cases {
            let body = ComponentBody {
                parent: -7,
                offset: 16,
                data_type_id: 0x0102_0304_0506_0708,
                field_name,
                comment,
                size: -3,
                ordinal: 5,
            };
            let need = component_body_len(&body).unwrap();
            let fixed = 8 + 4 + 8 + 4 + 4 + 4 + 4;
            let blobs = field_name.map_or(0, |b| b.len()) + comment.map_or(0, |b| b.len());
            assert_eq!(need, fixed + blobs);
            let mut buf = vec![0u8; need];
            let n = encode_component(&body, &mut buf).unwrap();
            assert_eq!(n, need);
            let f = decode_component(&buf).unwrap();
            assert_eq!(f.parent, -7);
            assert_eq!(f.offset, 16);
            assert_eq!(f.data_type_id, 0x0102_0304_0506_0708);
            assert_eq!(f.field_name, field_name);
            assert_eq!(f.comment, comment);
            assert_eq!(f.size, -3);
            assert_eq!(f.ordinal, 5);
            assert!(decode_component(&buf[..buf.len() - 1]).is_err());
            let mut trailing = buf.clone();
            trailing.push(0);
            assert!(decode_component(&trailing).is_err());
        }
    }

    #[test]
    fn component_rejects_bad_length_prefix() {
        let mut bad = be_i64(1).to_vec();
        bad.extend_from_slice(&be_i32(0));
        bad.extend_from_slice(&be_i64(2));
        bad.extend_from_slice(&(-2i32).to_be_bytes());
        assert!(decode_component(&bad).is_err());
    }

    // LS-5b M2 leaf tables: Typedef (8 col) / Pointer (3 col) / Array
    // (4 col) / Enum (8 col) / EnumValue (4 col) / Builtin (3 col). Fixed
    // parts are the sums of the Java schema field widths (big-endian ints,
    // STRING = i32 len with -1 for null, SHORT = 2 bytes, BYTE = 1 byte):
    // typedef 8+2+4+8*5 = 54, pointer 8+8+1 = 17, array 8+4+4+8 = 24,
    // enum 4+4+8+1+8*4 = 49, enum_value 4+8+8+4 = 24, builtin 4+4+8 = 16.
    #[test]
    fn leaf_typedef_round_trips_three_states() {
        let cases: [Option<&[u8]>; 3] = [Some(b"my_type"), None, Some(&[][..])];
        for name in cases {
            let body = LeafTypedefBody {
                data_type_id: 0x0102_0304_0506_0708,
                flags: -1234,
                name,
                category_id: -9,
                source_archive_id: 1,
                universal_data_type_id: 42,
                source_sync_time: 0x1122_3344_5566_7788u64 as i64,
                last_change_time: -99,
            };
            let need = leaf_typedef_body_len(&body).unwrap();
            let fixed = 8 + 2 + 4 + 8 + 8 + 8 + 8 + 8;
            assert_eq!(need, fixed + name.map_or(0, |b| b.len()));
            let mut buf = vec![0u8; need];
            let n = encode_leaf_typedef(&body, &mut buf).unwrap();
            assert_eq!(n, need);
            let f = decode_leaf_typedef(&buf).unwrap();
            assert_eq!(f.data_type_id, 0x0102_0304_0506_0708);
            assert_eq!(f.flags, -1234);
            assert_eq!(f.name, name);
            assert_eq!(f.category_id, -9);
            assert_eq!(f.source_archive_id, 1);
            assert_eq!(f.universal_data_type_id, 42);
            assert_eq!(f.source_sync_time, 0x1122_3344_5566_7788u64 as i64);
            assert_eq!(f.last_change_time, -99);
            assert!(decode_leaf_typedef(&buf[..buf.len() - 1]).is_err());
            let mut trailing = buf.clone();
            trailing.push(0);
            assert!(decode_leaf_typedef(&trailing).is_err());
            assert_eq!(
                encode_leaf_typedef(&body, &mut vec![0u8; need - 1]).unwrap_err(),
                ProjectError::MalformedOut("leaf_typedef.out")
            );
        }
    }

    #[test]
    fn leaf_typedef_rejects_bad_length_prefix() {
        // -2 (below the -1 null sentinel) is malformed, never null.
        let mut bad = be_i64(1).to_vec();
        bad.extend_from_slice(&(-5i16).to_be_bytes());
        bad.extend_from_slice(&(-2i32).to_be_bytes());
        assert!(decode_leaf_typedef(&bad).is_err());
    }

    #[test]
    fn leaf_pointer_round_trips() {
        let body = LeafPointerBody {
            data_type_id: 0x0102_0304_0506_0708,
            category_id: -2,
            length: 0xFE,
        };
        assert_eq!(leaf_pointer_body_len(&body).unwrap(), 17);
        let mut buf = vec![0u8; 17];
        let n = encode_leaf_pointer(&body, &mut buf).unwrap();
        assert_eq!(n, 17);
        // Hand-built expectation: two i64be longs and one byte.
        let mut expect = be_i64(0x0102_0304_0506_0708).to_vec();
        expect.extend_from_slice(&be_i64(-2));
        expect.push(0xFE);
        assert_eq!(buf, expect);
        let f = decode_leaf_pointer(&buf).unwrap();
        assert_eq!(f.data_type_id, 0x0102_0304_0506_0708);
        assert_eq!(f.category_id, -2);
        assert_eq!(f.length, 0xFE);
        assert!(decode_leaf_pointer(&buf[..16]).is_err());
        let mut trailing = buf.clone();
        trailing.push(0);
        assert!(decode_leaf_pointer(&trailing).is_err());
        assert_eq!(
            encode_leaf_pointer(&body, &mut vec![0u8; 16]).unwrap_err(),
            ProjectError::MalformedOut("leaf_pointer.out")
        );
    }

    #[test]
    fn leaf_array_round_trips() {
        let body = LeafArrayBody {
            data_type_id: -7,
            dimension: 16,
            length: -3,
            category_id: 0x0102_0304_0506_0708,
        };
        assert_eq!(leaf_array_body_len(&body).unwrap(), 24);
        let mut buf = vec![0u8; 24];
        let n = encode_leaf_array(&body, &mut buf).unwrap();
        assert_eq!(n, 24);
        let mut expect = be_i64(-7).to_vec();
        expect.extend_from_slice(&be_i32(16));
        expect.extend_from_slice(&be_i32(-3));
        expect.extend_from_slice(&be_i64(0x0102_0304_0506_0708));
        assert_eq!(buf, expect);
        let f = decode_leaf_array(&buf).unwrap();
        assert_eq!(f.data_type_id, -7);
        assert_eq!(f.dimension, 16);
        assert_eq!(f.length, -3);
        assert_eq!(f.category_id, 0x0102_0304_0506_0708);
        assert!(decode_leaf_array(&buf[..23]).is_err());
        let mut trailing = buf.clone();
        trailing.push(0);
        assert!(decode_leaf_array(&trailing).is_err());
        assert_eq!(
            encode_leaf_array(&body, &mut vec![0u8; 23]).unwrap_err(),
            ProjectError::MalformedOut("leaf_array.out")
        );
    }

    #[test]
    fn leaf_enum_round_trips_three_states() {
        let cases: [(Option<&[u8]>, Option<&[u8]>); 3] = [
            (Some(b"COLOR"), Some(b"a color enum")),
            (None, None),
            (Some(&[][..]), Some(&[][..])),
        ];
        for (name, comment) in cases {
            let body = LeafEnumBody {
                name,
                comment,
                category_id: 0x0102_0304_0506_0708,
                size: 0xFE,
                source_archive_id: -1,
                source_data_type_id: 42,
                source_sync_time: 0x1122_3344_5566_7788u64 as i64,
                last_change_time: -99,
            };
            let need = leaf_enum_body_len(&body).unwrap();
            let fixed = 4 + 4 + 8 + 1 + 8 + 8 + 8 + 8;
            let blobs = name.map_or(0, |b| b.len()) + comment.map_or(0, |b| b.len());
            assert_eq!(need, fixed + blobs);
            let mut buf = vec![0u8; need];
            let n = encode_leaf_enum(&body, &mut buf).unwrap();
            assert_eq!(n, need);
            let f = decode_leaf_enum(&buf).unwrap();
            assert_eq!(f.name, name);
            assert_eq!(f.comment, comment);
            assert_eq!(f.category_id, 0x0102_0304_0506_0708);
            assert_eq!(f.size, 0xFE);
            assert_eq!(f.source_archive_id, -1);
            assert_eq!(f.source_data_type_id, 42);
            assert_eq!(f.source_sync_time, 0x1122_3344_5566_7788u64 as i64);
            assert_eq!(f.last_change_time, -99);
            assert!(decode_leaf_enum(&buf[..buf.len() - 1]).is_err());
            let mut trailing = buf.clone();
            trailing.push(0);
            assert!(decode_leaf_enum(&trailing).is_err());
        }
    }

    #[test]
    fn leaf_enum_rejects_bad_length_prefix() {
        let mut bad = (-2i32).to_be_bytes().to_vec();
        bad.extend_from_slice(&[0u8; 45]);
        assert!(decode_leaf_enum(&bad).is_err());
    }

    #[test]
    fn leaf_enum_value_round_trips_three_states() {
        let cases: [(Option<&[u8]>, Option<&[u8]>); 3] = [
            (Some(b"RED"), Some(b"the red value")),
            (None, None),
            (Some(&[][..]), Some(&[][..])),
        ];
        for (name, comment) in cases {
            let body = LeafEnumValueBody {
                name,
                value: -42,
                enum_id: 0x0102_0304_0506_0708,
                comment,
            };
            let need = leaf_enum_value_body_len(&body).unwrap();
            let fixed = 4 + 8 + 8 + 4;
            let blobs = name.map_or(0, |b| b.len()) + comment.map_or(0, |b| b.len());
            assert_eq!(need, fixed + blobs);
            let mut buf = vec![0u8; need];
            let n = encode_leaf_enum_value(&body, &mut buf).unwrap();
            assert_eq!(n, need);
            let f = decode_leaf_enum_value(&buf).unwrap();
            assert_eq!(f.name, name);
            assert_eq!(f.value, -42);
            assert_eq!(f.enum_id, 0x0102_0304_0506_0708);
            assert_eq!(f.comment, comment);
            assert!(decode_leaf_enum_value(&buf[..buf.len() - 1]).is_err());
            let mut trailing = buf.clone();
            trailing.push(0);
            assert!(decode_leaf_enum_value(&trailing).is_err());
        }
    }

    #[test]
    fn leaf_enum_value_rejects_bad_length_prefix() {
        let mut bad = (-2i32).to_be_bytes().to_vec();
        bad.extend_from_slice(&[0u8; 20]);
        assert!(decode_leaf_enum_value(&bad).is_err());
    }

    #[test]
    fn leaf_builtin_round_trips_three_states() {
        let cases: [(Option<&[u8]>, Option<&[u8]>); 3] = [
            (
                Some(b"undefined"),
                Some(b"ghidra.program.model.data.Undefined"),
            ),
            (None, None),
            (Some(&[][..]), Some(&[][..])),
        ];
        for (name, class_name) in cases {
            let body = LeafBuiltinBody {
                name,
                class_name,
                category_id: 0x0102_0304_0506_0708,
            };
            let need = leaf_builtin_body_len(&body).unwrap();
            let fixed = 4 + 4 + 8;
            let blobs = name.map_or(0, |b| b.len()) + class_name.map_or(0, |b| b.len());
            assert_eq!(need, fixed + blobs);
            let mut buf = vec![0u8; need];
            let n = encode_leaf_builtin(&body, &mut buf).unwrap();
            assert_eq!(n, need);
            let f = decode_leaf_builtin(&buf).unwrap();
            assert_eq!(f.name, name);
            assert_eq!(f.class_name, class_name);
            assert_eq!(f.category_id, 0x0102_0304_0506_0708);
            assert!(decode_leaf_builtin(&buf[..buf.len() - 1]).is_err());
            let mut trailing = buf.clone();
            trailing.push(0);
            assert!(decode_leaf_builtin(&trailing).is_err());
        }
    }

    #[test]
    fn leaf_builtin_rejects_bad_length_prefix() {
        let mut bad = (-2i32).to_be_bytes().to_vec();
        bad.extend_from_slice(&[0u8; 12]);
        assert!(decode_leaf_builtin(&bad).is_err());
    }

    #[test]
    fn pick_next_applies_the_resume_rule() {
        let cands = [(Some(100), 0), (Some(100), 1), (Some(90), 2)];
        // From start: smallest (key, rank) wins.
        assert_eq!(
            pick_merge_next(&cands, 0, MERGE_RESUME_START),
            Some((90, 2, 2))
        );
        // After (100, INST): the data row on the same key is next.
        assert_eq!(pick_merge_next(&cands, 100, 0), Some((100, 1, 1)));
        // After (100, DATA): nothing at 100 is eligible any more.
        assert_eq!(pick_merge_next(&cands, 100, 1), None);
        // Exhausted streams never win.
        let none = [(None, 0), (None, 1), (None, 2)];
        assert_eq!(pick_merge_next(&none, 0, MERGE_RESUME_START), None);
    }
}
