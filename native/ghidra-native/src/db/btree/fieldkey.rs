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

/// Long keys are the only family the write path supports; kept here so callers have one
/// place to compare against.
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

impl KeyShape {
    pub(crate) fn is_variable(self) -> bool {
        matches!(self, KeyShape::Var { .. })
    }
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
/// (`STRING`) or a type this reader does not handle as a key (`BINARY_OBJ`).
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
    if key_type == STRING {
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
    if indexed == STRING {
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
        assert_eq!(
            key_shape(0x34),
            Ok(KeyShape::Var {
                pk_len: Some(8)
            })
        ); // IndexField(String,Long)
        assert_eq!(
            key_shape(0x84),
            Ok(KeyShape::Var {
                pk_len: Some(8)
            })
        ); // LegacyIndexField(String)
    }

    #[test]
    fn key_shape_rejects_types_the_reader_cannot_decode() {
        assert_eq!(key_shape(0x05), Err(GN_E_ILLEGAL_ARG)); // BinaryField key
        assert_eq!(key_shape(0x3f), Err(GN_E_ILLEGAL_ARG)); // reserved 0xf primary
        assert_eq!(key_shape(0x08), Err(GN_E_ILLEGAL_ARG)); // high nibble only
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
