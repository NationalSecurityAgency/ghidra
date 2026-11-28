//! Pure codec for the Ghidra `.gbf` V1 block-file format.
//!
//! This module contains no file I/O, no FFI, and uses only `std`. It models the
//! on-disk layout of a block-file: a fixed header (with an ordered parameter
//! table) followed by fixed-size blocks that carry a 5-byte prefix.
//!
//! All integers are stored BIG-ENDIAN.

use std::fmt;

/// File magic for a Ghidra block file.
pub const MAGIC: i64 = 0x2f30312c34292c2a;
/// Supported header format version.
pub const HEADER_FORMAT_VERSION: i32 = 1;
/// Length of the fixed header (parameters follow immediately after it).
pub const FIXED_HEADER_LENGTH: usize = 32;
/// Size of the per-block prefix (flags + buffer id).
pub const BUFFER_PREFIX_SIZE: usize = 5;
/// Maximum length, in bytes, of a parameter name.
pub const MAX_PARAM_NAME_LENGTH: usize = 40;
/// Smallest legal block size.
pub const MINIMUM_BLOCK_SIZE: i32 = 512;
/// Largest legal block size.
pub const MAXIMUM_BLOCK_SIZE: i32 = 65536;
/// Flag bit marking a block as "empty" (free list member).
pub const EMPTY_BUFFER: u8 = 0x01;
/// Highest permitted buffer index.
pub const MAX_BUFFER_INDEX: i32 = i32::MAX - 1;

/// Error type for all codec operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GbfError {
    /// Underlying I/O style failure.
    Io(String),
    /// Read past the end of the available data.
    Eof(String),
    /// Invalid argument supplied by the caller.
    IllegalArg(String),
    /// Malformed / inconsistent on-disk data.
    Corrupt(String),
    /// Operation cancelled through a monitor callback.
    Cancelled,
}

impl GbfError {
    /// Build an `Io` error.
    pub fn io<S: Into<String>>(message: S) -> Self {
        GbfError::Io(message.into())
    }

    /// Build an `Eof` error.
    pub fn eof<S: Into<String>>(message: S) -> Self {
        GbfError::Eof(message.into())
    }

    /// Build an `IllegalArg` error.
    pub fn illegal_arg<S: Into<String>>(message: S) -> Self {
        GbfError::IllegalArg(message.into())
    }

    /// Build a `Corrupt` error.
    pub fn corrupt<S: Into<String>>(message: S) -> Self {
        GbfError::Corrupt(message.into())
    }

    /// Build a cancellation error.
    pub fn cancelled() -> Self {
        GbfError::Cancelled
    }

    /// The human readable inner message.
    pub fn message(&self) -> &str {
        match self {
            GbfError::Io(m) => m,
            GbfError::Eof(m) => m,
            GbfError::IllegalArg(m) => m,
            GbfError::Corrupt(m) => m,
            GbfError::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for GbfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for GbfError {}

/// A decoded block-file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// File magic (must equal [`MAGIC`]).
    pub magic: i64,
    /// Identifier of the owning file.
    pub file_id: i64,
    /// Header format version (must equal [`HEADER_FORMAT_VERSION`]).
    pub header_format_version: i32,
    /// Size of every block, including its prefix.
    pub block_size: i32,
    /// Head of the free chain, or `-1` when there are no free blocks.
    pub first_free_index: i32,
    /// Parameters in exact on-disk order. Never sorted.
    pub params: Vec<(String, i32)>,
}

impl Header {
    /// Number of usable payload bytes inside one block.
    pub fn buffer_size(&self) -> usize {
        if self.block_size <= 0 {
            return 0;
        }
        (self.block_size as usize).saturating_sub(BUFFER_PREFIX_SIZE)
    }

    /// Look up a parameter value by name.
    pub fn param(&self, name: &str) -> Option<i32> {
        self.params
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
    }

    /// Number of blocks in a file of `file_len` bytes (header excluded).
    pub fn buffer_count(&self, file_len: u64) -> Result<i32, GbfError> {
        if self.block_size <= 0 {
            return Err(GbfError::corrupt("Corrupt file"));
        }
        let block_size = self.block_size as i64;
        if (file_len as i64) % block_size != 0 {
            return Err(GbfError::corrupt("Corrupt file"));
        }
        Ok((file_len / block_size as u64) as i32 - 1)
    }
}

/// The 5-byte prefix that starts every block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockPrefix {
    /// Flag bits; see [`EMPTY_BUFFER`].
    pub flags: u8,
    /// Buffer index stored in the block, or `-1`.
    pub id: i32,
}

impl BlockPrefix {
    /// True when the block is a free-list entry.
    pub fn is_empty(&self) -> bool {
        self.flags & EMPTY_BUFFER != 0
    }
}

// ---------------------------------------------------------------------------
// Low level, panic-free readers/writers
// ---------------------------------------------------------------------------

fn read_slice(buf: &[u8], off: usize, len: usize) -> Result<&[u8], GbfError> {
    let end = off
        .checked_add(len)
        .ok_or_else(|| GbfError::corrupt("Corrupt file"))?;
    buf.get(off..end)
        .ok_or_else(|| GbfError::corrupt("Corrupt file"))
}

fn read_i64(buf: &[u8], off: usize) -> Result<i64, GbfError> {
    let raw = read_slice(buf, off, 8)?;
    let arr: [u8; 8] = raw
        .try_into()
        .map_err(|_| GbfError::corrupt("Corrupt file"))?;
    Ok(i64::from_be_bytes(arr))
}

fn read_i32(buf: &[u8], off: usize) -> Result<i32, GbfError> {
    let raw = read_slice(buf, off, 4)?;
    let arr: [u8; 4] = raw
        .try_into()
        .map_err(|_| GbfError::corrupt("Corrupt file"))?;
    Ok(i32::from_be_bytes(arr))
}

fn write_slice(out: &mut [u8], off: usize, bytes: &[u8]) -> Result<(), GbfError> {
    let end = off
        .checked_add(bytes.len())
        .ok_or_else(|| GbfError::corrupt("Corrupt file"))?;
    let dest = out
        .get_mut(off..end)
        .ok_or_else(|| GbfError::corrupt("Corrupt file"))?;
    dest.copy_from_slice(bytes);
    Ok(())
}

fn write_i64(out: &mut [u8], off: usize, value: i64) -> Result<(), GbfError> {
    write_slice(out, off, &value.to_be_bytes())
}

fn write_i32(out: &mut [u8], off: usize, value: i32) -> Result<(), GbfError> {
    write_slice(out, off, &value.to_be_bytes())
}

// ---------------------------------------------------------------------------
// Header codec
// ---------------------------------------------------------------------------

/// Decode a header from `buf`. `file_len` is the total size of the file the
/// header came from (used for the block-count consistency check).
pub fn decode_header(buf: &[u8], file_len: u64) -> Result<Header, GbfError> {
    if buf.len() < FIXED_HEADER_LENGTH {
        return Err(GbfError::corrupt("Corrupt file"));
    }

    let magic = read_i64(buf, 0)?;
    if magic != MAGIC {
        return Err(GbfError::io("Unrecognized file format"));
    }

    let file_id = read_i64(buf, 8)?;
    let header_format_version = read_i32(buf, 16)?;
    if header_format_version != HEADER_FORMAT_VERSION {
        return Err(GbfError::io("Unrecognized file format"));
    }

    let block_size = read_i32(buf, 20)?;
    if block_size < MINIMUM_BLOCK_SIZE || block_size > MAXIMUM_BLOCK_SIZE {
        return Err(GbfError::io(format!(
            "Unsupported block size: {}",
            block_size
        )));
    }

    if (file_len as i64) % (block_size as i64) != 0 {
        return Err(GbfError::io("Corrupt file"));
    }

    let first_free_index = read_i32(buf, 24)?;
    let param_count = read_i32(buf, 28)?;

    let mut params: Vec<(String, i32)> = Vec::new();
    let mut off = FIXED_HEADER_LENGTH;
    let mut index: i64 = 0;
    while index < param_count as i64 {
        let name_len = read_i32(buf, off)?;
        off += 4;
        if name_len < 0 {
            return Err(GbfError::corrupt("Corrupt file"));
        }
        let name_len = name_len as usize;
        if name_len > MAX_PARAM_NAME_LENGTH {
            return Err(GbfError::illegal_arg("Parm name too long"));
        }
        let raw_name = read_slice(buf, off, name_len)?;
        off += name_len;
        let name = std::str::from_utf8(raw_name)
            .map_err(|_| GbfError::illegal_arg("Invalid parm name encoding"))?
            .to_string();
        let value = read_i32(buf, off)?;
        off += 4;
        params.push((name, value));
        index += 1;
    }

    Ok(Header {
        magic,
        file_id,
        header_format_version,
        block_size,
        first_free_index,
        params,
    })
}

/// Encode a header into exactly `block_size` bytes, zero padded.
pub fn encode_header(h: &Header) -> Result<Vec<u8>, GbfError> {
    if h.block_size < MINIMUM_BLOCK_SIZE || h.block_size > MAXIMUM_BLOCK_SIZE {
        return Err(GbfError::io(format!(
            "Unsupported block size: {}",
            h.block_size
        )));
    }

    let block_size = h.block_size as usize;
    let buffer_size = block_size.saturating_sub(BUFFER_PREFIX_SIZE);

    let mut running = FIXED_HEADER_LENGTH;
    let mut seen: Vec<&str> = Vec::with_capacity(h.params.len());
    for (name, _) in &h.params {
        if seen.iter().any(|n| *n == name.as_str()) {
            return Err(GbfError::illegal_arg("Duplicate parm name"));
        }
        let name_len = name.len();
        if name_len > MAX_PARAM_NAME_LENGTH {
            return Err(GbfError::illegal_arg("Parm name too long"));
        }
        running = running
            .checked_add(8)
            .and_then(|v| v.checked_add(name_len))
            .ok_or_else(|| GbfError::io("Buffer size too small"))?;
        if running > buffer_size {
            return Err(GbfError::io("Buffer size too small"));
        }
        seen.push(name.as_str());
    }

    let mut out = vec![0u8; block_size];
    write_i64(&mut out, 0, h.magic)?;
    write_i64(&mut out, 8, h.file_id)?;
    write_i32(&mut out, 16, h.header_format_version)?;
    write_i32(&mut out, 20, h.block_size)?;
    write_i32(&mut out, 24, h.first_free_index)?;
    write_i32(&mut out, 28, h.params.len() as i32)?;

    let mut off = FIXED_HEADER_LENGTH;
    for (name, value) in &h.params {
        write_i32(&mut out, off, name.len() as i32)?;
        off += 4;
        write_slice(&mut out, off, name.as_bytes())?;
        off += name.len();
        write_i32(&mut out, off, *value)?;
        off += 4;
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Block prefix codec
// ---------------------------------------------------------------------------

/// Decode the 5-byte block prefix.
pub fn decode_block_prefix(block: &[u8]) -> Result<BlockPrefix, GbfError> {
    if block.len() < BUFFER_PREFIX_SIZE {
        return Err(GbfError::corrupt("Corrupt file"));
    }
    let flags = *block
        .first()
        .ok_or_else(|| GbfError::corrupt("Corrupt file"))?;
    let id = read_i32(block, 1)?;
    Ok(BlockPrefix { flags, id })
}

/// Encode the 5-byte block prefix.
pub fn encode_block_prefix(p: &BlockPrefix) -> [u8; BUFFER_PREFIX_SIZE] {
    let mut out = [0u8; BUFFER_PREFIX_SIZE];
    out[0] = p.flags;
    let id = p.id.to_be_bytes();
    out[1] = id[0];
    out[2] = id[1];
    out[3] = id[2];
    out[4] = id[3];
    out
}

// ---------------------------------------------------------------------------
// Free chain helpers
// ---------------------------------------------------------------------------

/// Validate a free-list index against the number of buffers in the file.
pub fn check_free_index(index: i32, buffer_count: i32) -> Result<(), GbfError> {
    if index > buffer_count {
        return Err(GbfError::eof(format!(
            "Free buffer index too large ({} > {})",
            index, buffer_count
        )));
    }
    Ok(())
}

/// Validate an ordinary buffer index (`n` is the buffer count).
pub fn check_buffer_index(i: i32, n: i32) -> Result<(), GbfError> {
    if i > n - 1 {
        return Err(GbfError::eof(format!(
            "Buffer index too large ({} > {})",
            i,
            n.saturating_sub(1)
        )));
    }
    Ok(())
}

/// Build the free chain links to write, mirroring the Java writer:
///
/// ```text
/// prev = -1;
/// for index in freeIndexes { putFreeBlock(index, prev); prev = index; }
/// ```
///
/// Each entry links to the previously written (smaller) index, so the returned
/// vector is in write order and its last element is the largest index. The
/// value stored in the header as `firstFreeIndex` is that last index.
pub fn build_free_chain(ascending: &[i32]) -> Vec<(i32, i32)> {
    let mut links = Vec::with_capacity(ascending.len());
    let mut prev: i32 = -1;
    for index in ascending {
        links.push((*index, prev));
        prev = *index;
    }
    links
}

/// Reconstruct the ascending list of free buffer indexes by walking the chain
/// from `first_free` through `chain_links` (which maps index -> next index).
pub fn rebuild_free_indexes(
    first_free: i32,
    chain_links: &[(i32, i32)],
) -> Result<Vec<i32>, GbfError> {
    let mut out: Vec<i32> = Vec::new();
    let mut current = first_free;
    while current != -1 {
        if out.contains(&current) {
            return Err(GbfError::corrupt("Corrupt file"));
        }
        let next = chain_links
            .iter()
            .find(|(index, _)| *index == current)
            .map(|(_, next)| *next)
            .ok_or_else(|| GbfError::corrupt("Corrupt file"))?;
        out.push(current);
        current = next;
    }
    out.sort_unstable();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_header(magic: i64, version: i32, block_size: i32) -> Vec<u8> {
        let mut buf = vec![0u8; FIXED_HEADER_LENGTH];
        buf[0..8].copy_from_slice(&magic.to_be_bytes());
        buf[8..16].copy_from_slice(&0i64.to_be_bytes());
        buf[16..20].copy_from_slice(&version.to_be_bytes());
        buf[20..24].copy_from_slice(&block_size.to_be_bytes());
        buf[24..28].copy_from_slice(&(-1i32).to_be_bytes());
        buf[28..32].copy_from_slice(&0i32.to_be_bytes());
        buf
    }

    #[test]
    fn header_roundtrip() {
        let header = Header {
            magic: MAGIC,
            file_id: 0x1122_3344_5566_7788,
            header_format_version: HEADER_FORMAT_VERSION,
            block_size: 1024,
            first_free_index: -1,
            params: vec![("foo".to_string(), 7), ("bar".to_string(), -3)],
        };
        let encoded = encode_header(&header).expect("encode");
        assert_eq!(encoded.len(), 1024);
        let decoded = decode_header(&encoded, 1024).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(decoded.buffer_size(), 1024 - BUFFER_PREFIX_SIZE);
        assert_eq!(decoded.param("bar"), Some(-3));
    }

    #[test]
    fn param_order_preserved() {
        let header = Header {
            magic: MAGIC,
            file_id: 9,
            header_format_version: HEADER_FORMAT_VERSION,
            block_size: 512,
            first_free_index: -1,
            params: vec![
                ("zz".to_string(), 1),
                ("aa".to_string(), 2),
                ("mm".to_string(), 3),
            ],
        };
        let encoded = encode_header(&header).expect("encode");
        let decoded = decode_header(&encoded, 512).expect("decode");
        assert_eq!(decoded.params, header.params);
        let names: Vec<&str> = decoded.params.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["zz", "aa", "mm"]);
    }

    #[test]
    fn empty_free_chain() {
        assert!(build_free_chain(&[]).is_empty());
        let header = Header {
            magic: MAGIC,
            file_id: 1,
            header_format_version: HEADER_FORMAT_VERSION,
            block_size: 512,
            first_free_index: -1,
            params: Vec::new(),
        };
        let encoded = encode_header(&header).expect("encode");
        let decoded = decode_header(&encoded, 512).expect("decode");
        assert_eq!(decoded.first_free_index, -1);
    }

    #[test]
    fn single_free_chain() {
        assert_eq!(build_free_chain(&[5]), vec![(5, -1)]);
    }

    #[test]
    fn three_free_chain() {
        let links = build_free_chain(&[2, 4, 7]);
        assert_eq!(links, vec![(2, -1), (4, 2), (7, 4)]);
        let rebuilt = rebuild_free_indexes(7, &links).expect("rebuild");
        assert_eq!(rebuilt, vec![2, 4, 7]);
        assert_eq!(rebuild_free_indexes(-1, &links).expect("empty"), Vec::<i32>::new());
        assert!(rebuild_free_indexes(2, &links).is_ok());
        let missing = rebuild_free_indexes(9, &links).expect_err("missing link");
        assert_eq!(missing.message(), "Corrupt file");
    }

    #[test]
    fn bad_magic() {
        let buf = raw_header(0x0bad_0bad_0bad_0bad, HEADER_FORMAT_VERSION, 512);
        let err = decode_header(&buf, 512).expect_err("bad magic");
        assert_eq!(err.message(), "Unrecognized file format");
    }

    #[test]
    fn bad_version() {
        let buf = raw_header(MAGIC, HEADER_FORMAT_VERSION + 1, 512);
        let err = decode_header(&buf, 512).expect_err("bad version");
        assert_eq!(err.message(), "Unrecognized file format");
    }

    #[test]
    fn bad_block_size() {
        let buf = raw_header(MAGIC, HEADER_FORMAT_VERSION, 511);
        let err = decode_header(&buf, 512).expect_err("bad block size");
        assert_eq!(err.message(), "Unsupported block size: 511");
    }

    #[test]
    fn file_len_not_multiple() {
        let buf = raw_header(MAGIC, HEADER_FORMAT_VERSION, 1024);
        let err = decode_header(&buf, 1500).expect_err("bad length");
        assert_eq!(err.message(), "Corrupt file");
    }

    #[test]
    fn truncated_header_no_panic() {
        let buf = raw_header(MAGIC, HEADER_FORMAT_VERSION, 512);
        for len in 0..FIXED_HEADER_LENGTH {
            let slice = &buf[..len];
            assert!(
                decode_header(slice, 512).is_err(),
                "prefix length {} must fail",
                len
            );
        }
    }

    #[test]
    fn block_prefix_roundtrip() {
        let prefix = BlockPrefix {
            flags: EMPTY_BUFFER,
            id: 42,
        };
        let encoded = encode_block_prefix(&prefix);
        assert_eq!(encoded.len(), BUFFER_PREFIX_SIZE);
        let decoded = decode_block_prefix(&encoded).expect("decode prefix");
        assert_eq!(decoded, prefix);
        assert!(decoded.is_empty());
        let plain = BlockPrefix { flags: 0, id: -1 };
        let decoded = decode_block_prefix(&encode_block_prefix(&plain)).expect("decode prefix");
        assert_eq!(decoded, plain);
        assert!(!decoded.is_empty());
        for len in 0..BUFFER_PREFIX_SIZE {
            assert!(decode_block_prefix(&[0u8; 4][..len]).is_err());
        }
    }

    #[test]
    fn param_size_overflow() {
        let params: Vec<(String, i32)> = (0..10)
            .map(|i| (format!("param_{:0>34}", i), i as i32))
            .collect();
        let header = Header {
            magic: MAGIC,
            file_id: 3,
            header_format_version: HEADER_FORMAT_VERSION,
            block_size: 512,
            first_free_index: -1,
            params,
        };
        let err = encode_header(&header).expect_err("overflow");
        assert_eq!(err.message(), "Buffer size too small");
    }

    #[test]
    fn duplicate_param_name() {
        let header = Header {
            magic: MAGIC,
            file_id: 4,
            header_format_version: HEADER_FORMAT_VERSION,
            block_size: 512,
            first_free_index: -1,
            params: vec![("dup".to_string(), 1), ("dup".to_string(), 2)],
        };
        let err = encode_header(&header).expect_err("duplicate");
        assert_eq!(err.message(), "Duplicate parm name");
    }
}