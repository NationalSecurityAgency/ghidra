//! Field-key (non-long) BTree key decoding: Ghidra's `FixedKey` and `VarKey` node families.
//!
//! Three key families exist in Ghidra and Rust currently implements only the first
//! (`node.rs`: 8-byte long keys, node types 0/1/2):
//!
//! * long keys: `KEY_TYPE` byte `3`, always 8 bytes wide.
//! * fixed-length keys: node types 5/6/7, key width comes from the schema key field
//!   (never stored in the node) — `db/FixedKeyNode.java:23-59`.
//! * variable-length keys: node types 3/4, header carries the key type byte and every
//!   entry carries an absolute key offset — `db/VarKeyNode.java:25-38`.
//!
//! The family is chosen by the schema (`db/Schema.java:358-376`) with one compatibility
//! twist: an old database whose root buffer happens to be a var-key node is forced onto
//! the var-key family even when the schema says the key is fixed length
//! (`db/TableRecord.java:190-204`). We therefore decide the family from the root node's
//! type byte, and use [`key_shape`] only for the key width.
//!
//! This module is pure decoding: no buffer manager, no FFI. Node layouts live in
//! `fieldnode.rs`.

use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL};

/// Node type of the long-key family. Field-key tables write the var-key leaf (4) and the
/// fixed-key fixed-record leaf (7) instead (`engine.rs` G7, DA173).
pub(crate) const LONG_KEY_TYPE: u8 = 3;

/// `Field.FIELD_TYPE_MASK`.
const FIELD_TYPE_MASK: u8 = 0x0f;
/// `Field.INDEX_FIELD_TYPE_SHIFT`.
const INDEX_FIELD_TYPE_SHIFT: u32 = 4;
/// `Field.LEGACY_INDEX_LONG_TYPE`: an index whose primary key is an implicit long.
const LEGACY_INDEX_LONG_TYPE: u8 = 8;
/// `Field.FIELD_RESERVED_15_TYPE`.
const RESERVED_FIELD_TYPE: u8 = 0x0f;
/// `LongField.length()`.
const LONG_FIELD_LENGTH: usize = 8;

/// Primitive type codes (`db/Field.java:63-105`).
const BYTE: u8 = 0;
const SHORT: u8 = 1;
const INT: u8 = 2;
const LONG: u8 = 3;
const STRING: u8 = 4;
/// `Field.BINARY_OBJ_TYPE`: a variable-length `[i32 len][bytes]` field, exactly like
/// `StringField` (`db/BinaryField.java:95-123`).
const BINARY: u8 = 5;
const BOOLEAN: u8 = 6;
const FIXED_10: u8 = 7;

/// How wide a key is, as bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyShape {
    /// Fixed-width key: this many bytes, no length prefix anywhere.
    Fixed(usize),
    /// Variable-length key. `pk_len` is `Some(n)` for an `IndexField` whose primary key
    /// part is the fixed-width `n` bytes that trail the variable indexed value.
    Var { pk_len: Option<usize> },
}

/// Which layout a node type byte names (`db/NodeMgr.java:65-119`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeFamily {
    Interior,
    LeafVarRec,
    LeafFixedRec,
}

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

fn illegal(message: &str) -> i32 {
    set_err(message, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

/// `Field.length()` for the fixed-width primitives. `None` means variable length
/// (`STRING`, `BINARY_OBJ`) or a type that is never a key width on its own.
fn fixed_field_length(field_type: u8) -> Option<usize> {
    match field_type {
        BYTE | BOOLEAN => Some(1),
        SHORT => Some(2),
        INT => Some(4),
        LONG => Some(8),
        FIXED_10 => Some(10),
        _ => None,
    }
}

/// Decode a schema key type byte into the width of the keys stored in its nodes.
///
/// `IndexField` types pack `(primaryKeyType << 4) | indexedType` (`db/IndexField.java:270-280`);
/// the key bytes are the indexed value followed by the primary key (`:193-201`), and the
/// primary key is always fixed width (`:42-55`).
pub(crate) fn key_shape(key_type: u8) -> Result<KeyShape, i32> {
    // `StringField` and `BinaryField` share the `[i32 len][bytes]` layout, so both name
    // the plain var-key family (`db/StringField.java:103-137`, `db/BinaryField.java:95-123`).
    if key_type == STRING || key_type == BINARY {
        return Ok(KeyShape::Var { pk_len: None });
    }
    if let Some(length) = fixed_field_length(key_type) {
        return Ok(KeyShape::Fixed(length));
    }
    if key_type & !FIELD_TYPE_MASK == 0 {
        return Err(illegal("unsupported key type"));
    }
    let indexed = key_type & FIELD_TYPE_MASK;
    let primary = (key_type >> INDEX_FIELD_TYPE_SHIFT) & FIELD_TYPE_MASK;
    if primary == RESERVED_FIELD_TYPE {
        return Err(illegal("unsupported key type"));
    }
    let primary_length = if primary == LEGACY_INDEX_LONG_TYPE {
        LONG_FIELD_LENGTH
    } else {
        fixed_field_length(primary).ok_or_else(|| illegal("unsupported key type"))?
    };
    // A binary indexed value is var-width too; the fixed-width primary key still trails it.
    if indexed == STRING || indexed == BINARY {
        return Ok(KeyShape::Var {
            pk_len: Some(primary_length),
        });
    }
    let indexed_length =
        fixed_field_length(indexed).ok_or_else(|| illegal("unsupported key type"))?;
    Ok(KeyShape::Fixed(indexed_length + primary_length))
}

/// Which layout a node type byte uses. Node types 8/9 are chained-buffer nodes, not
/// BTree nodes, and are rejected here.
pub(crate) fn node_family(node_type: u8) -> Result<NodeFamily, i32> {
    match node_type {
        0 | 3 | 5 => Ok(NodeFamily::Interior),
        1 | 4 | 6 => Ok(NodeFamily::LeafVarRec),
        2 | 7 => Ok(NodeFamily::LeafFixedRec),
        _ => Err(internal("unsupported or corrupt node type")),
    }
}

/// The var-key family stores a key-type byte at offset 1 (`db/VarKeyNode.java:25-38`).
pub(crate) fn is_var_key_family(node_type: u8) -> bool {
    node_type == 3 || node_type == 4
}

/// Classify a key type byte for the ABI layer.
///
/// `Ok(true)` is a long-key table, where the record codec applies; `Ok(false)`
/// is a supported raw-key family, which is read-only here. An unknown type is
/// rejected up front instead of at the first node access.
pub(crate) fn check_key_type(key_type: u8) -> Result<bool, i32> {
    let _ = key_shape(key_type)?;
    Ok(key_type == LONG_KEY_TYPE)
}

/// `NodeMgr.NODE_HEADER_SIZE` + 4-byte key count (`db/FixedKeyNode.java:32-35`).
pub(crate) const FIXED_HEADER_SIZE: usize = 5;
/// node type + key type + 4-byte key count (`db/VarKeyNode.java:31-38`).
pub(crate) const VARKEY_HEADER_SIZE: usize = 6;
/// Previous-leaf id + next-leaf id (`db/FixedKeyRecordNode.java:39-42`).
pub(crate) const LEAF_LINKS_SIZE: usize = 8;

/// Offset of the first entry in a leaf.
pub(crate) fn leaf_header_size(var_key: bool) -> usize {
    if var_key {
        VARKEY_HEADER_SIZE + LEAF_LINKS_SIZE
    } else {
        FIXED_HEADER_SIZE + LEAF_LINKS_SIZE
    }
}

/// Offset of the key count field.
pub(crate) fn key_count_offset(var_key: bool) -> usize {
    if var_key {
        VARKEY_HEADER_SIZE - 4
    } else {
        FIXED_HEADER_SIZE - 4
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<usize, i32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| internal("node offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| internal("node access out of bounds"))?;
    Ok(u32::from_be_bytes(slice.try_into().unwrap()) as usize)
}

/// Length of a variable-length key stored at `offset`.
///
/// `StringField` lays out `[i32 len][bytes]`, `len == -1` meaning null
/// (`db/StringField.java:103-137`); an `IndexField` appends the fixed-width primary key
/// after that (`db/IndexField.java:123-124`).
pub(crate) fn var_key_len(
    pk_len: Option<usize>,
    bytes: &[u8],
    offset: usize,
) -> Result<usize, i32> {
    let raw = read_u32(bytes, offset)? as u32 as i32;
    let value_len = if raw < 0 { 0 } else { raw as usize };
    let total = 4usize
        .checked_add(value_len)
        .and_then(|len| len.checked_add(pk_len.unwrap_or(0)))
        .ok_or_else(|| internal("key length overflow"))?;
    if offset.saturating_add(total) > bytes.len() {
        return Err(internal("variable key exceeds node buffer"));
    }
    Ok(total)
}

/// Split a variable key into its string part and trailing primary-key part.
/// `None` for the value is the stored null (`len == -1`); a short or
/// inconsistent buffer is `None` overall and the caller falls back to
/// plain byte order, matching `compare_keys`' short-key rule.
fn split_var_key(bytes: &[u8], pk_len: usize) -> Option<(Option<&[u8]>, &[u8])> {
    let raw = i32::from_be_bytes(bytes.get(0..4)?.try_into().ok()?);
    if raw < 0 {
        return bytes.get(4..4 + pk_len).map(|pk| (None, pk));
    }
    let len = raw as usize;
    let value = bytes.get(4..4 + len)?;
    let pk = bytes.get(4 + len..4 + len + pk_len)?;
    Some((Some(value), pk))
}

/// Compare two stored strings the way Java's `String.compareTo` does: by
/// UTF-16 code units, not by scalar or byte order. The two orders differ
/// exactly where supplementary characters meet the U+E000..U+FFFF range
/// (a surrogate pair's lead unit 0xD800 sorts below U+E000 in UTF-16
/// order but the scalar is greater). Invalid UTF-8 cannot occur in a
/// Java-written key; if it somehow does, byte order is the fallback.
fn compare_string_values(left: Option<&[u8]>, right: Option<&[u8]>) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left), Some(right)) => {
            let (Ok(left), Ok(right)) = (core::str::from_utf8(left), core::str::from_utf8(right))
            else {
                return left.cmp(right);
            };
            let mut li = left.encode_utf16();
            let mut ri = right.encode_utf16();
            loop {
                match (li.next(), ri.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(l), Some(r)) => {
                        if l != r {
                            return l.cmp(&r);
                        }
                    }
                }
            }
        }
    }
}

/// Compare two `BinaryField` values the way Java's `BinaryField.compareTo`
/// does (`db/BinaryField.java:145-171`): unsigned bytes, a shorter prefix
/// first, null before every non-null value.
fn compare_binary_values(left: Option<&[u8]>, right: Option<&[u8]>) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        // `[u8]::cmp` is lexicographic unsigned order, shorter prefix first.
        (Some(left), Some(right)) => left.cmp(right),
    }
}

/// Compare two variable keys (`[i32 len][value][pk]`, DA130) the way the
/// Java B-tree orders them: the value part by Java `String.compareTo`
/// (UTF-16 code units) or, for a `BinaryField` index, as unsigned bytes
/// (DBK-1), then the fixed-width primary key by its own signedness.
/// Malformed keys fall back to bytewise order.
pub(crate) fn compare_var_keys(
    left: &[u8],
    right: &[u8],
    pk_len: usize,
    pk_signed: bool,
    binary: bool,
) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    let (Some((lval, lpk)), Some((rval, rpk))) =
        (split_var_key(left, pk_len), split_var_key(right, pk_len))
    else {
        return left.cmp(right);
    };
    let value_order = if binary {
        compare_binary_values(lval, rval)
    } else {
        compare_string_values(lval, rval)
    };
    match value_order {
        Ordering::Equal => {}
        other => return other,
    }
    if pk_signed {
        match (lpk.first(), rpk.first()) {
            (Some(l0), Some(r0)) => (l0 ^ 0x80)
                .cmp(&(r0 ^ 0x80))
                .then_with(|| lpk.get(1..).unwrap_or(&[]).cmp(rpk.get(1..).unwrap_or(&[]))),
            _ => lpk.cmp(rpk),
        }
    } else {
        lpk.cmp(rpk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string_key(value: &[u8]) -> Vec<u8> {
        let mut bytes = (value.len() as i32).to_be_bytes().to_vec();
        bytes.extend_from_slice(value);
        bytes
    }

    #[test]
    fn key_shape_maps_every_supported_key_byte() {
        assert_eq!(key_shape(0x33), Ok(KeyShape::Fixed(16))); // IndexField(Long,Long)
        assert_eq!(key_shape(0x36), Ok(KeyShape::Fixed(9))); // IndexField(Boolean,Long)
        assert_eq!(key_shape(0x00), Ok(KeyShape::Fixed(1))); // ByteField
        assert_eq!(key_shape(0x03), Ok(KeyShape::Fixed(8))); // LongField
        assert_eq!(key_shape(0x07), Ok(KeyShape::Fixed(10))); // FixedField10
        assert_eq!(key_shape(0x04), Ok(KeyShape::Var { pk_len: None })); // StringField
        assert_eq!(key_shape(0x05), Ok(KeyShape::Var { pk_len: None })); // BinaryField
        assert_eq!(key_shape(0x34), Ok(KeyShape::Var { pk_len: Some(8) })); // IndexField(String,Long)
        assert_eq!(key_shape(0x35), Ok(KeyShape::Var { pk_len: Some(8) })); // IndexField(Binary,Long)
        assert_eq!(key_shape(0x84), Ok(KeyShape::Var { pk_len: Some(8) })); // LegacyIndexField(String)
    }

    #[test]
    fn key_shape_rejects_types_the_reader_cannot_decode() {
        assert_eq!(key_shape(0x3f), Err(GN_E_ILLEGAL_ARG)); // reserved 0xf primary
        assert_eq!(key_shape(0x08), Err(GN_E_ILLEGAL_ARG)); // high nibble only
        assert_eq!(key_shape(0x0f), Err(GN_E_ILLEGAL_ARG)); // reserved indexed type
        assert_eq!(key_shape(0xf5), Err(GN_E_ILLEGAL_ARG)); // reserved primary on binary
    }

    #[test]
    fn node_family_follows_the_type_byte() {
        assert_eq!(node_family(0), Ok(NodeFamily::Interior));
        assert_eq!(node_family(3), Ok(NodeFamily::Interior));
        assert_eq!(node_family(5), Ok(NodeFamily::Interior));
        assert_eq!(node_family(1), Ok(NodeFamily::LeafVarRec));
        assert_eq!(node_family(4), Ok(NodeFamily::LeafVarRec));
        assert_eq!(node_family(6), Ok(NodeFamily::LeafVarRec));
        assert_eq!(node_family(2), Ok(NodeFamily::LeafFixedRec));
        assert_eq!(node_family(7), Ok(NodeFamily::LeafFixedRec));
        assert_eq!(node_family(8), Err(GN_E_INTERNAL));
        assert_eq!(node_family(9), Err(GN_E_INTERNAL));
    }

    #[test]
    fn var_key_len_reads_the_string_prefix_and_primary_key() {
        let mut plain = string_key(b"abc");
        plain.resize(8, 0);
        assert_eq!(var_key_len(None, &plain, 0), Ok(7));

        let null: [u8; 4] = (-1i32).to_be_bytes();
        assert_eq!(var_key_len(None, &null, 0), Ok(4));

        let mut indexed = string_key(&[1, 2]);
        indexed.extend_from_slice(&[9; 8]);
        assert_eq!(var_key_len(Some(8), &indexed, 0), Ok(14));
    }

    #[test]
    fn var_key_len_rejects_truncated_keys() {
        assert_eq!(var_key_len(None, &[0, 0, 0], 0), Err(GN_E_INTERNAL));
        assert_eq!(
            var_key_len(None, &[0, 0, 0, 9, 1, 2, 3], 0),
            Err(GN_E_INTERNAL)
        );
        assert_eq!(
            var_key_len(Some(8), &[0, 0, 0, 1, 7, 1, 2, 3, 4, 5, 6], 0),
            Err(GN_E_INTERNAL)
        );
    }

    fn idx_key(value: Option<&str>, pk: i64) -> Vec<u8> {
        let mut bytes = match value {
            Some(v) => {
                let mut b = (v.len() as i32).to_be_bytes().to_vec();
                b.extend_from_slice(v.as_bytes());
                b
            }
            None => (-1i32).to_be_bytes().to_vec(),
        };
        bytes.extend_from_slice(&pk.to_be_bytes());
        bytes
    }

    #[test]
    fn var_key_compare_uses_java_string_order_then_signed_pk() {
        use core::cmp::Ordering;
        // Length-first byte order would put "c" (len 1) before "ba" (len 2);
        // Java compares the strings themselves first.
        assert_eq!(
            compare_var_keys(
                &idx_key(Some("ba"), 5),
                &idx_key(Some("c"), 0),
                8,
                true,
                false
            ),
            Ordering::Less
        );
        // Prefix: shorter string first, as String.compareTo.
        assert_eq!(
            compare_var_keys(
                &idx_key(Some("a"), 9),
                &idx_key(Some("aa"), 0),
                8,
                true,
                false
            ),
            Ordering::Less
        );
        // Same value: the signed primary key decides (-1 < 0 numerically).
        assert_eq!(
            compare_var_keys(
                &idx_key(Some("x"), -1),
                &idx_key(Some("x"), 0),
                8,
                true,
                false
            ),
            Ordering::Less
        );
        assert_eq!(
            compare_var_keys(
                &idx_key(Some("x"), 7),
                &idx_key(Some("x"), 7),
                8,
                true,
                false
            ),
            Ordering::Equal
        );
        // Null sorts before every string, empty included (StringField.compareTo).
        assert_eq!(
            compare_var_keys(&idx_key(None, 0), &idx_key(Some(""), 0), 8, true, false),
            Ordering::Less
        );
        // Supplementary characters compare by UTF-16 lead unit (0xD800),
        // below U+E000 -- scalar order would say the opposite.
        assert_eq!(
            compare_var_keys(
                &idx_key(Some("\u{10000}"), 0),
                &idx_key(Some("\u{E000}"), 0),
                8,
                true,
                false
            ),
            Ordering::Less
        );
    }

    #[test]
    fn binary_var_key_compares_unsigned_bytes_not_strings() {
        use core::cmp::Ordering;
        fn bin_key(value: Option<&[u8]>, pk: i64) -> Vec<u8> {
            let mut bytes = match value {
                Some(value) => {
                    let mut b = (value.len() as i32).to_be_bytes().to_vec();
                    b.extend_from_slice(value);
                    b
                }
                None => (-1i32).to_be_bytes().to_vec(),
            };
            bytes.extend_from_slice(&pk.to_be_bytes());
            bytes
        }
        // Unsigned bytes: 0x80 is above 0x7f, while a signed byte would invert it.
        assert_eq!(
            compare_var_keys(
                &bin_key(Some(&[0x7f]), 0),
                &bin_key(Some(&[0x80]), 0),
                8,
                true,
                true
            ),
            Ordering::Less
        );
        // 0x00 prefix sorts below every non-null value; null sorts below 0x00.
        assert_eq!(
            compare_var_keys(
                &bin_key(Some(&[0x00, 0xff]), 0),
                &bin_key(Some(&[0x01]), 0),
                8,
                true,
                true
            ),
            Ordering::Less
        );
        assert_eq!(
            compare_var_keys(&bin_key(None, 0), &bin_key(Some(&[0x00]), 0), 8, true, true),
            Ordering::Less
        );
        // Prefix: the shorter value first (`BinaryField.compareTo`), not by length.
        assert_eq!(
            compare_var_keys(
                &bin_key(Some(&[0x01]), 0),
                &bin_key(Some(&[0x01, 0x00]), 0),
                8,
                true,
                true
            ),
            Ordering::Less
        );
        // The UTF-16 vs byte-order trap: U+E000 (ee 80 80) is *below*
        // U+10000 (f0 90 80 80) as bytes, above it as UTF-16 code units.
        assert_eq!(
            compare_var_keys(
                &bin_key(Some(&[0xee, 0x80, 0x80]), 0),
                &bin_key(Some(&[0xf0, 0x90, 0x80, 0x80]), 0),
                8,
                true,
                true
            ),
            Ordering::Less
        );
        // Same value: the signed primary key breaks the tie.
        assert_eq!(
            compare_var_keys(
                &bin_key(Some(&[0x00]), -1),
                &bin_key(Some(&[0x00]), 0),
                8,
                true,
                true
            ),
            Ordering::Less
        );
    }

    #[test]
    fn header_sizes_match_the_java_layouts() {
        assert_eq!(FIXED_HEADER_SIZE, 5);
        assert_eq!(VARKEY_HEADER_SIZE, 6);
        assert_eq!(leaf_header_size(false), 13);
        assert_eq!(leaf_header_size(true), 14);
        assert_eq!(key_count_offset(false), 1);
        assert_eq!(key_count_offset(true), 2);
    }
}
