//! Ghidra `ChainedBuffer` disk-layout codecs and buffer-manager I/O.
//!
//! Small buffers use one non-indexed data node. Large buffers eagerly allocate
//! an index-node chain, while data nodes are allocated zero-filled on first
//! write. Indexed data uses Ghidra's XOR mask, reset at each data node.

use std::collections::HashSet;

use super::bmgr::{Bm, BmError, BmErrorKind};

/// Index-node marker (`NodeMgr.CHAINED_BUFFER_INDEX_NODE`).
pub const NODE_TYPE_INDEX: u8 = 8;
/// Data-node marker (`NodeMgr.CHAINED_BUFFER_DATA_NODE`).
pub const NODE_TYPE_DATA: u8 = 9;

/// Byte offset of the one-byte node type.
pub const NODE_TYPE_OFFSET: usize = 0;
/// Byte offset of the big-endian obfuscation/data-length field.
pub const DATA_LENGTH_OFFSET: usize = 1;
/// Byte offset of the next index-buffer id.
pub const NEXT_INDEX_ID_OFFSET: usize = 5;
/// Byte offset of the first data-buffer id in an index node.
pub const INDEX_BASE_OFFSET: usize = 9;
/// Data payload offset in a non-indexed data node.
pub const DATA_BASE_OFFSET_NONINDEXED: usize = 5;
/// Data payload offset in an indexed data node.
pub const DATA_BASE_OFFSET_INDEXED: usize = 1;

/// Ghidra's fixed 128-byte XOR mask (`ChainedBuffer.java:62-80`).
pub const XOR_MASK_BYTES: [u8; 128] = [
    0x59, 0xea, 0x67, 0x23, 0xda, 0xb8, 0x00, 0xb8, 0xc3, 0x48, 0xdd, 0x8b, 0x21, 0xd6, 0x94, 0x78,
    0x35, 0xab, 0x2b, 0x7e, 0xb2, 0x4f, 0x82, 0x4e, 0x0e, 0x16, 0xc4, 0x57, 0x12, 0x8e, 0x7e, 0xe6,
    0xb6, 0xbd, 0x56, 0x91, 0x57, 0x72, 0xe6, 0x91, 0xdc, 0x52, 0x2e, 0xf2, 0x1a, 0xb7, 0xd6, 0x6f,
    0xda, 0xde, 0xe8, 0x48, 0xb1, 0xbb, 0x50, 0x6f, 0xf4, 0xdd, 0x11, 0xee, 0xf2, 0x67, 0xfe, 0x48,
    0x8d, 0xae, 0x69, 0x1a, 0xe0, 0x26, 0x8c, 0x24, 0x8e, 0x17, 0x76, 0x51, 0xe2, 0x60, 0xd7, 0xe6,
    0x83, 0x65, 0xd5, 0xf0, 0x7f, 0xf2, 0xa0, 0xd6, 0x4b, 0xbd, 0x24, 0xd8, 0xab, 0xea, 0x9e, 0xa6,
    0x48, 0x94, 0x3e, 0x7b, 0x2c, 0xf4, 0xce, 0xdc, 0x69, 0x11, 0xf8, 0x3c, 0xa7, 0x3f, 0x5d, 0x77,
    0x94, 0x3f, 0xe4, 0x8e, 0x48, 0x20, 0xdb, 0x56, 0x32, 0xc1, 0x87, 0x01, 0x2e, 0xe3, 0x7f, 0x40,
];

/// Decoded fixed node metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeHeader {
    /// Node type, either [`NODE_TYPE_INDEX`] or [`NODE_TYPE_DATA`].
    pub node_type: u8,
    /// Logical chained-buffer length with the XOR flag removed.
    pub data_length: i32,
    /// Whether payload bytes use [`XOR_MASK_BYTES`].
    pub use_xor_mask: bool,
    /// Next index-buffer id; absent on data nodes.
    pub next_index_id: Option<i32>,
}

/// Read a Ghidra big-endian 32-bit integer.
pub fn read_i32(bytes: &[u8], offset: usize) -> Result<i32, BmError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| BmError::io("ChainedBuffer integer offset overflow"))?;
    let field = bytes
        .get(offset..end)
        .ok_or_else(|| BmError::io("Truncated ChainedBuffer integer"))?;
    Ok(i32::from_be_bytes(
        field.try_into().expect("four-byte field"),
    ))
}

/// Write a Ghidra big-endian 32-bit integer.
pub fn write_i32(bytes: &mut [u8], offset: usize, value: i32) -> Result<(), BmError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| BmError::io("ChainedBuffer integer offset overflow"))?;
    let field = bytes
        .get_mut(offset..end)
        .ok_or_else(|| BmError::io("Truncated ChainedBuffer integer"))?;
    field.copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Encode the data-length field, whose MSB selects XOR obfuscation.
pub const fn encode_data_length(size: i32, use_xor_mask: bool) -> i32 {
    size | if use_xor_mask { i32::MIN } else { 0 }
}

fn invalid_buffer() -> BmError {
    BmError::io("Invalid Buffer")
}

fn cancelled_or(cancel: &dyn Fn() -> bool, error: BmError) -> BmError {
    if error.kind() == BmErrorKind::Cancelled || cancel() {
        BmError::cancelled()
    } else {
        error
    }
}

fn release_open_buffer(
    mgr: &mut Bm,
    id: i32,
    bytes: &[u8],
    cancel: &dyn Fn() -> bool,
) -> Result<(), BmError> {
    mgr.release_buffer(id, bytes, false, false)
        .map_err(|error| cancelled_or(cancel, error))
}

fn index_layout(buffer_size: usize, size: i32) -> Result<(i32, i32, usize, usize), BmError> {
    let data_space = buffer_size as i32 - DATA_BASE_OFFSET_INDEXED as i32;
    let indexes_per_buffer = (buffer_size as i32 - INDEX_BASE_OFFSET as i32) / 4;
    if size <= 0 || data_space <= 0 || indexes_per_buffer <= 0 {
        return Err(invalid_buffer());
    }
    let index_count = ((size - 1) / data_space + 1) as usize;
    let index_buffer_count = (index_count - 1) / indexes_per_buffer as usize + 1;
    Ok((
        data_space,
        indexes_per_buffer,
        index_count,
        index_buffer_count,
    ))
}

/// Decode the fixed metadata at the start of a node.
pub fn decode_node_header(bytes: &[u8]) -> Result<NodeHeader, BmError> {
    let node_type = *bytes.first().ok_or_else(invalid_buffer)?;
    let raw_length = read_i32(bytes, DATA_LENGTH_OFFSET)?;
    let use_xor_mask = raw_length < 0;
    let data_length = raw_length & i32::MAX;
    match node_type {
        NODE_TYPE_INDEX => Ok(NodeHeader {
            node_type,
            data_length,
            use_xor_mask,
            next_index_id: Some(read_i32(bytes, NEXT_INDEX_ID_OFFSET)?),
        }),
        NODE_TYPE_DATA => Ok(NodeHeader {
            node_type,
            data_length,
            use_xor_mask,
            next_index_id: None,
        }),
        _ => Err(invalid_buffer()),
    }
}

/// A chained byte buffer over the native buffer manager.
///
/// Both non-indexed and indexed layouts retain Java's on-disk node sizes,
/// big-endian fields, `-1` lazy-data sentinel, and per-data-node XOR mask.
#[derive(Debug)]
pub struct ChainedBuffer {
    size: i32,
    first_buffer_id: i32,
    use_xor_mask: bool,
    index_buffer_id_table: Vec<i32>,
    data_buffer_id_table: Vec<i32>,
    indexes_per_buffer: i32,
    data_base_offset: usize,
    data_space: i32,
}

impl ChainedBuffer {
    /// Create a chained buffer without XOR obfuscation.
    pub fn new(size: i32, mgr: &mut Bm) -> Result<Self, BmError> {
        Self::create(size, mgr)
    }

    /// Create a chained buffer using Java's single-node or indexed layout.
    pub fn create(size: i32, mgr: &mut Bm) -> Result<Self, BmError> {
        if size == 0 {
            return Err(BmError::illegal_arg("Zero length buffer not permitted"));
        }
        if size < 0 {
            return Err(BmError::illegal_arg(format!(
                "Maximum bufer size is {}; given size of {}",
                i32::MAX,
                size
            )));
        }

        let (id, mut buffer) = mgr.create_buffer()?;
        let data_space = mgr.buffer_size() - DATA_BASE_OFFSET_NONINDEXED as i32;
        if data_space <= 0 {
            let error = invalid_buffer();
            mgr.release_buffer(id, &buffer, true, true)?;
            return Err(error);
        }
        if size <= data_space {
            buffer.fill(0);
            buffer[NODE_TYPE_OFFSET] = NODE_TYPE_DATA;
            write_i32(
                &mut buffer,
                DATA_LENGTH_OFFSET,
                encode_data_length(size, false),
            )?;
            mgr.release_buffer(id, &buffer, true, false)?;
            return Ok(Self {
                size,
                first_buffer_id: id,
                use_xor_mask: false,
                index_buffer_id_table: Vec::new(),
                data_buffer_id_table: vec![id],
                indexes_per_buffer: 0,
                data_base_offset: DATA_BASE_OFFSET_NONINDEXED,
                data_space,
            });
        }

        Self::create_index(mgr, id, size, buffer)
    }

    fn create_index(
        mgr: &mut Bm,
        first_id: i32,
        size: i32,
        mut buffer: Vec<u8>,
    ) -> Result<Self, BmError> {
        let (data_space, indexes_per_buffer, index_count, index_buffer_count) =
            index_layout(buffer.len(), size)?;
        let mut index_buffer_id_table = Vec::with_capacity(index_buffer_count);
        let mut current_id = first_id;
        buffer.fill(0);
        buffer[NODE_TYPE_OFFSET] = NODE_TYPE_INDEX;
        write_i32(
            &mut buffer,
            DATA_LENGTH_OFFSET,
            encode_data_length(size, false),
        )?;
        write_i32(&mut buffer, NEXT_INDEX_ID_OFFSET, -1)?;

        let result: Result<(), BmError> = loop {
            for slot in 0..indexes_per_buffer as usize {
                if let Err(error) = write_i32(&mut buffer, INDEX_BASE_OFFSET + slot * 4, -1) {
                    mgr.release_buffer(current_id, &buffer, false, true)?;
                    return Err(error);
                }
            }
            index_buffer_id_table.push(current_id);
            if index_buffer_id_table.len() == index_buffer_count {
                mgr.release_buffer(current_id, &buffer, true, false)?;
                break Ok(());
            }

            let (next_id, mut next) = match mgr.create_buffer() {
                Ok(next) => next,
                Err(error) => {
                    // This fresh allocation has no Bm version node until its
                    // first dirty release. Clean release cannot unlock it.
                    let _ = mgr.release_buffer(current_id, &buffer, true, true);
                    return Err(error);
                }
            };
            next.fill(0);
            next[NODE_TYPE_OFFSET] = NODE_TYPE_INDEX;
            let init_result = (|| {
                write_i32(&mut next, DATA_LENGTH_OFFSET, -1)?;
                write_i32(&mut next, NEXT_INDEX_ID_OFFSET, -1)?;
                write_i32(&mut buffer, NEXT_INDEX_ID_OFFSET, next_id)
            })();
            if let Err(error) = init_result {
                mgr.release_buffer(next_id, &next, true, true)?;
                mgr.release_buffer(current_id, &buffer, false, true)?;
                return Err(error);
            }
            if let Err(error) = mgr.release_buffer(current_id, &buffer, true, false) {
                mgr.release_buffer(next_id, &next, true, true)?;
                return Err(error);
            }
            current_id = next_id;
            buffer = next;
        };
        result?;

        Ok(Self {
            size,
            first_buffer_id: first_id,
            use_xor_mask: false,
            index_buffer_id_table,
            data_buffer_id_table: vec![-1; index_count],
            indexes_per_buffer,
            data_base_offset: DATA_BASE_OFFSET_INDEXED,
            data_space,
        })
    }

    /// Open an existing data node or index-node chain without cancellation.
    pub fn open(mgr: &mut Bm, buffer_id: i32) -> Result<Self, BmError> {
        Self::open_with_cancel(mgr, buffer_id, &|| false)
    }

    /// Open an existing data node or index-node chain, checking cancellation
    /// while each index buffer is pinned. Every return path releases its pin.
    pub fn open_with_cancel(
        mgr: &mut Bm,
        buffer_id: i32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Self, BmError> {
        if cancel() {
            return Err(BmError::cancelled());
        }
        let first = match mgr.get_buffer(buffer_id) {
            Ok(buffer) => buffer,
            Err(error) => return Err(cancelled_or(cancel, error)),
        };
        let header = match decode_node_header(&first) {
            Ok(header) => header,
            Err(error) => {
                release_open_buffer(mgr, buffer_id, &first, cancel)?;
                return Err(cancelled_or(cancel, error));
            }
        };
        let size = header.data_length;
        if size <= 0 {
            release_open_buffer(mgr, buffer_id, &first, cancel)?;
            return Err(cancelled_or(cancel, invalid_buffer()));
        }
        match header.node_type {
            NODE_TYPE_DATA => {
                let data_space = first.len() as i32 - DATA_BASE_OFFSET_NONINDEXED as i32;
                if size > data_space {
                    release_open_buffer(mgr, buffer_id, &first, cancel)?;
                    return Err(cancelled_or(cancel, invalid_buffer()));
                }
                release_open_buffer(mgr, buffer_id, &first, cancel)?;
                if cancel() {
                    return Err(BmError::cancelled());
                }
                Ok(Self {
                    size,
                    first_buffer_id: buffer_id,
                    use_xor_mask: header.use_xor_mask,
                    index_buffer_id_table: Vec::new(),
                    data_buffer_id_table: vec![buffer_id],
                    indexes_per_buffer: 0,
                    data_base_offset: DATA_BASE_OFFSET_NONINDEXED,
                    data_space,
                })
            }
            NODE_TYPE_INDEX => Self::open_index(mgr, buffer_id, first, header, cancel),
            _ => unreachable!("decode_node_header validates the node type"),
        }
    }

    fn open_index(
        mgr: &mut Bm,
        buffer_id: i32,
        first: Vec<u8>,
        header: NodeHeader,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Self, BmError> {
        let (data_space, indexes_per_buffer, index_count, index_buffer_count) =
            match index_layout(first.len(), header.data_length) {
                Ok(layout) => layout,
                Err(error) => {
                    release_open_buffer(mgr, buffer_id, &first, cancel)?;
                    return Err(cancelled_or(cancel, error));
                }
            };
        let mut index_buffer_id_table = Vec::with_capacity(index_buffer_count);
        let mut data_buffer_id_table = vec![0; index_count];
        let mut index_ids = HashSet::with_capacity(index_buffer_count);
        let mut data_ids = HashSet::with_capacity(index_count);
        let mut current = Some(first);
        let mut current_id = buffer_id;

        let result = (|| {
            let mut data_index = 0usize;
            for index_buffer in 0..index_buffer_count {
                if cancel() {
                    return Err(BmError::cancelled());
                }
                let bytes = current.as_ref().expect("current index buffer is locked");
                if bytes.first() != Some(&NODE_TYPE_INDEX)
                    || !index_ids.insert(current_id)
                    || (index_buffer > 0 && read_i32(bytes, DATA_LENGTH_OFFSET)? != -1)
                {
                    return Err(invalid_buffer());
                }
                index_buffer_id_table.push(current_id);
                let count =
                    (indexes_per_buffer as usize).min(data_buffer_id_table.len() - data_index);
                for slot in 0..count {
                    let id = read_i32(bytes, INDEX_BASE_OFFSET + slot * 4)?;
                    // A slot inside the used range may still name a node the owning chain has
                    // already released: the Java engine only rewrites a slot when it allocates
                    // the node (ChainedBuffer.addBuffer) and leaves the stale id behind when it
                    // shrinks, because it never reads the slot again once its in-memory table
                    // says -1. Such a slot is unallocated for everyone - the node is gone and
                    // the Java engine reads zeros from it - so a released id inside the range
                    // is treated as -1 here instead of being reported as corruption. An id
                    // outside the range is still corruption, because the Java engine would
                    // address it and fail.
                    let id = if id >= 0 && id < mgr.index_count() && !mgr.is_allocated(id) {
                        -1
                    }
                    else {
                        id
                    };
                    if id < -1 || (id >= 0 && !data_ids.insert(id)) {
                        return Err(invalid_buffer());
                    }
                    data_buffer_id_table[data_index + slot] = id;
                }
                data_index += count;
                let next_id = read_i32(bytes, NEXT_INDEX_ID_OFFSET)?;
                if index_buffer + 1 == index_buffer_count {
                    if next_id != -1 {
                        return Err(invalid_buffer());
                    }
                    break;
                }
                if next_id < 0 || index_ids.contains(&next_id) {
                    return Err(invalid_buffer());
                }
                let bytes = current.take().expect("current index buffer is locked");
                release_open_buffer(mgr, current_id, &bytes, cancel)?;
                current_id = next_id;
                current = Some(mgr.get_buffer(current_id)?);
            }
            Ok(())
        })();
        if let Some(bytes) = current {
            release_open_buffer(mgr, current_id, &bytes, cancel)?;
        }
        result.map_err(|error| cancelled_or(cancel, error))?;
        if cancel() {
            return Err(BmError::cancelled());
        }

        for &id in &data_buffer_id_table {
            if cancel() {
                return Err(BmError::cancelled());
            }
            if id >= 0 && (!mgr.is_allocated(id) || index_ids.contains(&id)) {
                return Err(cancelled_or(cancel, invalid_buffer()));
            }
        }

        let chained = Self {
            size: header.data_length,
            first_buffer_id: buffer_id,
            use_xor_mask: header.use_xor_mask,
            index_buffer_id_table,
            data_buffer_id_table,
            indexes_per_buffer,
            data_base_offset: DATA_BASE_OFFSET_INDEXED,
            data_space,
        };
        chained
            .validate_layout()
            .map_err(|error| cancelled_or(cancel, error))?;
        if cancel() {
            return Err(BmError::cancelled());
        }
        Ok(chained)
    }

    fn validate_layout(&self) -> Result<(), BmError> {
        let expected_data_nodes = if self.index_buffer_id_table.is_empty() {
            1
        } else {
            ((self.size - 1) / self.data_space + 1) as usize
        };
        let expected_index_buffers = if self.index_buffer_id_table.is_empty() {
            0
        } else {
            (expected_data_nodes - 1) / self.indexes_per_buffer as usize + 1
        };
        if self.size <= 0
            || self.data_space <= 0
            || self.data_buffer_id_table.len() != expected_data_nodes
            || self.index_buffer_id_table.len() != expected_index_buffers
            || (!self.index_buffer_id_table.is_empty()
                && self.index_buffer_id_table[0] != self.first_buffer_id)
            || self.data_buffer_id_table.iter().any(|&id| id < -1)
        {
            return Err(invalid_buffer());
        }
        Ok(())
    }

    /// Maximum buffer count, including not-yet-allocated data-node slots.
    pub const fn buffer_count(&self) -> i32 {
        self.data_buffer_id_table.len() as i32 + self.index_buffer_id_table.len() as i32
    }

    /// Delete every allocated data node and index node through [`Bm`].
    pub fn delete(&mut self, mgr: &mut Bm) -> Result<(), BmError> {
        if self.first_buffer_id < 0 {
            return Err(BmError::illegal_state("Invalid Buffer"));
        }
        for &id in &self.data_buffer_id_table {
            if id >= 0 {
                mgr.delete_buffer(id)?;
            }
        }
        for &id in &self.index_buffer_id_table {
            mgr.delete_buffer(id)?;
        }
        self.data_buffer_id_table.clear();
        self.index_buffer_id_table.clear();
        self.size = 0;
        self.first_buffer_id = -1;
        Ok(())
    }

    /// Id of the first node, suitable for reopening with [`Self::open`].
    pub const fn get_id(&self) -> i32 {
        self.first_buffer_id
    }

    /// Does this chain address buffer id `id` (its first node, a data node or an
    /// index node)?
    ///
    /// The handle registry uses this to notice that one of its nodes was freed
    /// from the outside: the id can then be reallocated to a foreign page, and a
    /// `get`/`put` through the cached table would read or write somebody else's
    /// bytes instead of failing. Entry `-1` in the tables means "not allocated
    /// yet" and never matches.
    pub(crate) fn owns_id(&self, id: i32) -> bool {
        if id < 0 {
            return false;
        }
        self.first_buffer_id == id
            || self.data_buffer_id_table.contains(&id)
            || self.index_buffer_id_table.contains(&id)
    }

    /// Logical byte length.
    pub const fn length(&self) -> i32 {
        self.size
    }

    /// Read one byte.
    pub fn get_byte(&mut self, mgr: &mut Bm, offset: i32) -> Result<u8, BmError> {
        Ok(self.get(mgr, offset, 1)?[0])
    }

    /// Write one byte without allocating additional data nodes.
    pub fn put_byte(&mut self, mgr: &mut Bm, offset: i32, byte: u8) -> Result<(), BmError> {
        self.put(mgr, offset, &[byte])
    }

    /// Read `len` bytes, returning zeros for unallocated data nodes.
    pub fn get(&mut self, mgr: &mut Bm, offset: i32, len: i32) -> Result<Vec<u8>, BmError> {
        self.check_range(offset, len)?;
        let mut output = vec![0u8; len as usize];
        self.get_into(mgr, offset, &mut output)?;
        Ok(output)
    }

    /// [`ChainedBuffer::get`] written straight into `dst` — the read path behind
    /// `gn_chained_get` / `gn_chained_get_into` (C1, M1).
    ///
    /// Same validation and the same bytes as [`ChainedBuffer::get`]: the range
    /// check runs before a page is touched, so an out-of-range request fails
    /// without locking a buffer, and every page is released clean on every path
    /// (including the corrupt-node ones).
    pub fn get_into(&mut self, mgr: &mut Bm, offset: i32, dst: &mut [u8]) -> Result<(), BmError> {
        let len = i32::try_from(dst.len()).map_err(|_| BmError::illegal_arg("Bad buffer size"))?;
        self.check_range(offset, len)?;
        let mut done = 0usize;
        let mut position = offset;
        while done < dst.len() {
            let node_offset = (position % self.data_space) as usize;
            let count = (self.data_space as usize - node_offset).min(dst.len() - done);
            let id = self.data_id(position)?;
            if id >= 0 {
                let buffer = mgr.get_buffer(id)?;
                if buffer.first() != Some(&NODE_TYPE_DATA) {
                    let error = invalid_buffer();
                    mgr.release_buffer(id, &buffer, false, false)?;
                    return Err(error);
                }
                let start = self.data_base_offset + node_offset;
                let end = start + count;
                if end > buffer.len() {
                    let error = invalid_buffer();
                    mgr.release_buffer(id, &buffer, false, false)?;
                    return Err(error);
                }
                dst[done..done + count].copy_from_slice(&buffer[start..end]);
                mgr.release_buffer(id, &buffer, false, false)?;
                if self.use_xor_mask {
                    for (index, byte) in dst[done..done + count].iter_mut().enumerate() {
                        *byte ^= XOR_MASK_BYTES[(node_offset + index) % XOR_MASK_BYTES.len()];
                    }
                }
            }
            else {
                // Unallocated node: Java reads zeros here (`ChainedBuffer.getBytes` fills the
                // destination when the table entry is -1), so the caller's bytes must be
                // overwritten rather than left as they were. `get` pre-zeroes its vector and
                // never noticed; `get_into` writes into the caller's memory, where the
                // leftovers of an earlier call would otherwise be read back as data.
                dst[done..done + count].fill(0);
            }
            done += count;
            position += count as i32;
        }
        Ok(())
    }

    /// Write bytes, allocating and zero-filling each new indexed data node.
    pub fn put(&mut self, mgr: &mut Bm, offset: i32, data: &[u8]) -> Result<(), BmError> {
        let len = i32::try_from(data.len())
            .map_err(|_| BmError::illegal_arg("ChainedBuffer input is too large"))?;
        self.check_range(offset, len)?;
        let mut done = 0usize;
        let mut position = offset;
        while done < data.len() {
            let node_offset = (position % self.data_space) as usize;
            let count = (self.data_space as usize - node_offset).min(data.len() - done);
            let index = position / self.data_space;
            let mut id = self.data_id(position)?;
            if id < 0 {
                id = self.allocate_data_buffer(mgr, index as usize)?;
            }
            let mut buffer = mgr.get_buffer(id)?;
            if buffer.first() != Some(&NODE_TYPE_DATA) {
                let error = invalid_buffer();
                mgr.release_buffer(id, &buffer, false, false)?;
                return Err(error);
            }
            let start = self.data_base_offset + node_offset;
            let end = start + count;
            if end > buffer.len() {
                let error = invalid_buffer();
                mgr.release_buffer(id, &buffer, false, false)?;
                return Err(error);
            }
            for (index, byte) in data[done..done + count].iter().enumerate() {
                buffer[start + index] = if self.use_xor_mask {
                    byte ^ XOR_MASK_BYTES[(node_offset + index) % XOR_MASK_BYTES.len()]
                } else {
                    *byte
                };
            }
            mgr.release_buffer(id, &buffer, true, false)?;
            done += count;
            position += count as i32;
        }
        Ok(())
    }

    fn allocate_data_buffer(&mut self, mgr: &mut Bm, index: usize) -> Result<i32, BmError> {
        let (id, mut buffer) = mgr.create_buffer()?;
        buffer.fill(0);
        buffer[NODE_TYPE_OFFSET] = NODE_TYPE_DATA;
        let logical_len = (self.size as i64 - index as i64 * self.data_space as i64)
            .min(self.data_space as i64) as usize;
        if self.use_xor_mask {
            for (offset, byte) in buffer[self.data_base_offset..self.data_base_offset + logical_len]
                .iter_mut()
                .enumerate()
            {
                *byte = XOR_MASK_BYTES[offset % XOR_MASK_BYTES.len()];
            }
        }

        let index_buffer_index = index / self.indexes_per_buffer as usize;
        let index_id = *self
            .index_buffer_id_table
            .get(index_buffer_index)
            .ok_or_else(invalid_buffer)?;
        let result = (|| {
            let mut index_buffer = mgr.get_buffer(index_id)?;
            if index_buffer.first() != Some(&NODE_TYPE_INDEX) {
                let error = invalid_buffer();
                mgr.release_buffer(index_id, &index_buffer, false, false)?;
                return Err(error);
            }
            let slot = INDEX_BASE_OFFSET + (index % self.indexes_per_buffer as usize) * 4;
            write_i32(&mut index_buffer, slot, id)?;
            mgr.release_buffer(index_id, &index_buffer, true, false)
        })();
        if let Err(error) = mgr.release_buffer(id, &buffer, true, false) {
            return Err(error);
        }
        result?;
        self.data_buffer_id_table[index] = id;
        Ok(id)
    }

    /// Range check shared by every read/write path, including the FFI layer
    /// (`gn_chained_get` / `gn_chained_put` validate *before* they turn a caller
    /// pointer into a slice, so a bad request never touches caller memory).
    pub(crate) fn check_range(&self, offset: i32, len: i32) -> Result<(), BmError> {
        if self.first_buffer_id < 0 {
            return Err(BmError::illegal_state("Invalid Buffer"));
        }
        if offset < 0 || len < 0 || offset > self.size || len > self.size - offset {
            return Err(BmError::illegal_arg("ChainedBuffer offset out of bounds"));
        }
        Ok(())
    }

    fn data_id(&self, offset: i32) -> Result<i32, BmError> {
        self.data_buffer_id_table
            .get((offset / self.data_space) as usize)
            .copied()
            .ok_or_else(|| BmError::illegal_arg("ChainedBuffer offset out of bounds"))
    }
}

fn open() -> Bm {
    Bm::open(None, 1024, 64 * 1024, 1).expect("open buffer manager")
}

fn create_raw(bm: &mut Bm, bytes: &[u8]) -> i32 {
    let (id, mut buffer) = bm.create_buffer().expect("create raw buffer");
    buffer[..bytes.len()].copy_from_slice(bytes);
    bm.release_buffer(id, &buffer, true, false)
        .expect("release raw buffer");
    id
}

fn data_node(size: i32, xor: bool, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; DATA_BASE_OFFSET_NONINDEXED as usize + payload.len()];
    bytes[NODE_TYPE_OFFSET as usize] = NODE_TYPE_DATA;
    write_i32(
        &mut bytes,
        DATA_LENGTH_OFFSET as usize,
        encode_data_length(size, xor),
    )
    .expect("encode data length");
    bytes[DATA_BASE_OFFSET_NONINDEXED as usize..].copy_from_slice(payload);
    bytes
}

fn index_node(buffer_size: usize, size: i32, xor: bool, next_id: i32, data_ids: &[i32]) -> Vec<u8> {
    let mut bytes = vec![0u8; buffer_size];
    bytes[NODE_TYPE_OFFSET] = NODE_TYPE_INDEX;
    write_i32(
        &mut bytes,
        DATA_LENGTH_OFFSET,
        encode_data_length(size, xor),
    )
    .expect("index length");
    write_i32(&mut bytes, NEXT_INDEX_ID_OFFSET, next_id).expect("index next");
    for (slot, &id) in data_ids.iter().enumerate() {
        write_i32(&mut bytes, INDEX_BASE_OFFSET + slot * 4, id).expect("index data id");
    }
    bytes
}

#[test]
fn node_header_codecs_preserve_xor_flag_and_index_link() {
    let bytes = [
        NODE_TYPE_INDEX,
        0x80,
        0x00,
        0x00,
        0x05,
        0x00,
        0x00,
        0x00,
        0x07,
    ];
    assert_eq!(
        decode_node_header(&bytes).expect("decode index header"),
        NodeHeader {
            node_type: NODE_TYPE_INDEX,
            data_length: 5,
            use_xor_mask: true,
            next_index_id: Some(7),
        }
    );
    assert_eq!(encode_data_length(5, true), i32::MIN | 5);
    assert_eq!(encode_data_length(i32::MAX, false), i32::MAX);

    let data_header = [NODE_TYPE_DATA, 0x00, 0x00, 0x00, 0x03, 0xaa];
    assert_eq!(
        decode_node_header(&data_header).expect("decode data header"),
        NodeHeader {
            node_type: NODE_TYPE_DATA,
            data_length: 3,
            use_xor_mask: false,
            next_index_id: None,
        }
    );
}

#[test]
fn node_header_codec_rejects_invalid_types_and_short_input() {
    let err = decode_node_header(&[7, 0, 0, 0, 1]).expect_err("invalid node type");
    assert_eq!(err.kind(), BmErrorKind::Io);
    assert_eq!(err.message(), "Invalid Buffer");
    assert!(decode_node_header(&[NODE_TYPE_INDEX, 0, 0, 0]).is_err());
}

#[test]
fn integer_codec_is_big_endian() {
    let mut bytes = [0u8; 6];
    write_i32(&mut bytes, 1, 0x1234_5678).expect("write i32");
    assert_eq!(&bytes, &[0, 0x12, 0x34, 0x56, 0x78, 0]);
    assert_eq!(read_i32(&bytes, 1).expect("read i32"), 0x1234_5678);
    assert!(read_i32(&bytes, 3).is_err());
}

#[test]
fn new_allocates_one_nonindexed_data_node_and_reopens() {
    let mut bm = open();
    let mut chained = ChainedBuffer::new(16, &mut bm).expect("new chained buffer");
    assert_eq!(chained.get_id(), 0);
    assert_eq!(chained.length(), 16);
    assert_eq!(
        chained.get(&mut bm, 0, 16).expect("initial get"),
        vec![0; 16]
    );

    chained.put(&mut bm, 2, &[0x10, 0x20, 0x30]).expect("put");
    chained.put_byte(&mut bm, 15, 0xee).expect("put byte");
    assert_eq!(chained.get_byte(&mut bm, 3).expect("get byte"), 0x20);
    assert_eq!(
        chained.get(&mut bm, 1, 15).expect("get range"),
        [0, 0x10, 0x20, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xee]
    );

    let raw = bm.get_buffer(chained.get_id()).expect("get raw node");
    assert_eq!(raw[0], NODE_TYPE_DATA);
    assert_eq!(
        read_i32(&raw, DATA_LENGTH_OFFSET as usize).expect("length"),
        16
    );
    assert_eq!(
        &raw[DATA_BASE_OFFSET_NONINDEXED as usize..DATA_BASE_OFFSET_NONINDEXED as usize + 16],
        &[0, 0, 0x10, 0x20, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xee]
    );
    bm.release_buffer(chained.get_id(), &raw, false, false)
        .expect("release raw node");

    let mut reopened = ChainedBuffer::open(&mut bm, chained.get_id()).expect("open chained buffer");
    assert_eq!(reopened.length(), 16);
    assert_eq!(
        reopened.get(&mut bm, 0, 16).expect("reopened get"),
        [0, 0, 0x10, 0x20, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xee,]
    );
    bm.dispose();
}

#[test]
fn byte_and_range_io_enforce_bounds_without_modifying_data() {
    let mut bm = open();
    let mut chained = ChainedBuffer::new(4, &mut bm).expect("new");
    chained.put(&mut bm, 0, &[1, 2, 3, 4]).expect("put");

    for (offset, len) in [(-1, 1), (4, 1), (3, 2), (i32::MAX, 1)] {
        assert_eq!(
            chained
                .get(&mut bm, offset, len)
                .expect_err("get bounds")
                .kind(),
            BmErrorKind::IllegalArg
        );
        assert_eq!(
            chained
                .put(&mut bm, offset, &[0; 2])
                .expect_err("put bounds")
                .kind(),
            BmErrorKind::IllegalArg
        );
    }
    assert!(chained.get_byte(&mut bm, -1).is_err());
    assert!(chained.put_byte(&mut bm, 4, 0).is_err());
    assert!(chained
        .get(&mut bm, 4, 0)
        .expect("empty get at end")
        .is_empty());
    chained.put(&mut bm, 4, &[]).expect("empty put at end");
    assert_eq!(chained.get(&mut bm, 0, 4).expect("unchanged"), [1, 2, 3, 4]);
    bm.dispose();
}

#[test]
fn xor_nodes_round_trip_and_apply_mask_per_data_node() {
    let mut bm = open();
    let plain = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
    let mut stored = plain;
    for (index, byte) in stored.iter_mut().enumerate() {
        *byte ^= XOR_MASK_BYTES[index];
    }
    let id = create_raw(&mut bm, &data_node(6, true, &stored));
    let mut chained = ChainedBuffer::open(&mut bm, id).expect("open xor node");
    assert_eq!(chained.get(&mut bm, 0, 6).expect("decoded get"), plain);

    chained.put_byte(&mut bm, 1, 0xab).expect("xor put byte");
    let raw = bm.get_buffer(id).expect("get xor node");
    assert_eq!(
        raw[DATA_BASE_OFFSET_NONINDEXED as usize + 1],
        0xab ^ XOR_MASK_BYTES[1]
    );
    bm.release_buffer(id, &raw, false, false)
        .expect("release xor node");
    assert_eq!(
        ChainedBuffer::open(&mut bm, id)
            .expect("reopen xor node")
            .get(&mut bm, 0, 6)
            .expect("reopen get"),
        [0x10, 0xab, 0x30, 0x40, 0x50, 0x60]
    );
    bm.dispose();
}

#[test]
fn existing_index_chain_reads_and_writes_across_data_nodes() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let size = data_space * 2 + 1;
    let data_ids = [
        create_raw(&mut bm, &data_node(size, true, &[])),
        create_raw(&mut bm, &data_node(size, true, &[])),
        create_raw(&mut bm, &data_node(size, true, &[])),
    ];
    let mut index = vec![0u8; INDEX_BASE_OFFSET as usize + 3 * 4];
    index[0] = NODE_TYPE_INDEX;
    write_i32(
        &mut index,
        DATA_LENGTH_OFFSET as usize,
        encode_data_length(size, true),
    )
    .expect("index length");
    write_i32(&mut index, NEXT_INDEX_ID_OFFSET as usize, -1).expect("index next");
    for (slot, id) in data_ids.into_iter().enumerate() {
        write_i32(&mut index, INDEX_BASE_OFFSET as usize + slot * 4, id).expect("index data id");
    }
    let index_id = create_raw(&mut bm, &index);
    let mut chained = ChainedBuffer::open(&mut bm, index_id).expect("open indexed chain");

    let payload = vec![0x5a; size as usize];
    chained
        .put(&mut bm, 0, &payload)
        .expect("put indexed payload");
    assert_eq!(
        chained.get(&mut bm, 0, size).expect("get indexed payload"),
        payload
    );
    assert_eq!(
        chained.get_byte(&mut bm, data_space).expect("second node"),
        0x5a
    );
    assert_eq!(
        chained.get_byte(&mut bm, size - 1).expect("third node"),
        0x5a
    );

    let second = bm.get_buffer(data_ids[1]).expect("get second node");
    assert_eq!(
        second[DATA_BASE_OFFSET_INDEXED as usize],
        0x5a ^ XOR_MASK_BYTES[0],
        "mask restarts at each data node"
    );
    bm.release_buffer(data_ids[1], &second, false, false)
        .expect("release second node");
    bm.dispose();
}

#[test]
fn create_switches_to_indexed_layout_immediately_above_single_node_capacity() {
    let mut bm = open();
    let single_space = bm.buffer_size() - DATA_BASE_OFFSET_NONINDEXED as i32;
    let mut single = ChainedBuffer::new(single_space, &mut bm).expect("new full single node");
    assert_eq!(single.buffer_count(), 1);
    assert_eq!(bm.allocated_count(), 1);
    let raw = bm.get_buffer(single.get_id()).expect("get single node");
    assert_eq!(raw[0], NODE_TYPE_DATA);
    bm.release_buffer(single.get_id(), &raw, false, false)
        .expect("release single node");
    single.delete(&mut bm).expect("delete single node");

    let mut indexed = ChainedBuffer::new(single_space + 1, &mut bm).expect("new indexed node");
    assert_eq!(indexed.buffer_count(), 2, "one index and one data slot");
    assert_eq!(bm.allocated_count(), 1, "only the index is allocated");
    let raw = bm.get_buffer(indexed.get_id()).expect("get index node");
    assert_eq!(raw[0], NODE_TYPE_INDEX);
    assert_eq!(
        read_i32(&raw, INDEX_BASE_OFFSET).expect("first data id"),
        -1
    );
    bm.release_buffer(indexed.get_id(), &raw, false, false)
        .expect("release index node");
    indexed.delete(&mut bm).expect("delete indexed node");
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn create_builds_eager_index_chain_and_allocates_data_nodes_lazily() {
    let mut bm = open();
    let buffer_size = bm.buffer_size() as usize;
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let indexes_per_buffer = (buffer_size - INDEX_BASE_OFFSET) / 4;
    let size = data_space * indexes_per_buffer as i32 + 1;
    let mut chained = ChainedBuffer::create(size, &mut bm).expect("create large chained buffer");

    assert_eq!(chained.buffer_count(), indexes_per_buffer as i32 + 3);
    assert_eq!(bm.allocated_count(), 2, "only index nodes are eager");
    assert_eq!(
        chained.get(&mut bm, 0, size).expect("zero get"),
        vec![0; size as usize]
    );
    assert_eq!(
        bm.allocated_count(),
        2,
        "reads must not allocate data nodes"
    );

    let first = bm.get_buffer(chained.get_id()).expect("get first index");
    assert_eq!(first[0], NODE_TYPE_INDEX);
    assert_eq!(read_i32(&first, DATA_LENGTH_OFFSET).expect("size"), size);
    let next_id = read_i32(&first, NEXT_INDEX_ID_OFFSET).expect("next index");
    assert!(next_id >= 0);
    for slot in 0..indexes_per_buffer {
        assert_eq!(
            read_i32(&first, INDEX_BASE_OFFSET + slot * 4).expect("data id"),
            -1
        );
    }
    bm.release_buffer(chained.get_id(), &first, false, false)
        .expect("release first index");
    let second = bm.get_buffer(next_id).expect("get second index");
    assert_eq!(second[0], NODE_TYPE_INDEX);
    assert_eq!(
        read_i32(&second, DATA_LENGTH_OFFSET).expect("unused length"),
        -1
    );
    assert_eq!(
        read_i32(&second, NEXT_INDEX_ID_OFFSET).expect("last next"),
        -1
    );
    assert_eq!(
        read_i32(&second, INDEX_BASE_OFFSET).expect("last data id"),
        -1
    );
    bm.release_buffer(next_id, &second, false, false)
        .expect("release second index");

    chained
        .put_byte(&mut bm, size - 1, 0x5a)
        .expect("allocate final data node");
    assert_eq!(bm.allocated_count(), 3);
    assert_eq!(chained.buffer_count(), indexes_per_buffer as i32 + 3);
    let mut expected = vec![0; size as usize];
    expected[size as usize - 1] = 0x5a;
    assert_eq!(
        chained.get(&mut bm, 0, size).expect("get after put"),
        expected
    );

    let mut reopened = ChainedBuffer::open(&mut bm, chained.get_id()).expect("reopen large chain");
    assert_eq!(
        reopened.get(&mut bm, 0, size).expect("reopened get"),
        expected
    );
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn put_allocates_each_lazy_data_node_crossed_by_the_write() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let size = data_space * 2 + 1;
    let mut chained = ChainedBuffer::new(size, &mut bm).expect("new large chain");
    assert_eq!(bm.allocated_count(), 1);

    chained
        .put(&mut bm, data_space - 2, &[1, 2, 3, 4, 5])
        .expect("write across lazy nodes");
    assert_eq!(bm.allocated_count(), 3);
    let mut expected = vec![0; size as usize];
    expected[data_space as usize - 2..data_space as usize + 3].copy_from_slice(&[1, 2, 3, 4, 5]);
    assert_eq!(
        chained.get(&mut bm, 0, size).expect("get crossed nodes"),
        expected
    );
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn lazy_xor_nodes_are_zero_filled_and_reset_the_mask_per_node() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let size = data_space * 2 + 1;
    let index = index_node(bm.buffer_size() as usize, size, true, -1, &[-1, -1, -1]);
    let index_id = create_raw(&mut bm, &index);
    let mut chained = ChainedBuffer::open(&mut bm, index_id).expect("open xor chain");
    assert_eq!(
        chained.get(&mut bm, 0, size).expect("unallocated xor read"),
        vec![0; size as usize]
    );

    let offset = data_space + 130;
    chained
        .put_byte(&mut bm, offset, 0xab)
        .expect("lazy xor write");
    assert_eq!(bm.allocated_count(), 2);
    let mut expected = vec![0; size as usize];
    expected[offset as usize] = 0xab;
    assert_eq!(
        chained.get(&mut bm, 0, size).expect("decoded xor read"),
        expected
    );

    let index = bm.get_buffer(index_id).expect("get xor index");
    let data_id = read_i32(&index, INDEX_BASE_OFFSET + 4).expect("second data id");
    assert!(data_id >= 0);
    bm.release_buffer(index_id, &index, false, false)
        .expect("release xor index");
    let raw = bm.get_buffer(data_id).expect("get lazy xor data node");
    assert_eq!(raw[0], NODE_TYPE_DATA);
    for (index, &stored) in raw[DATA_BASE_OFFSET_INDEXED..].iter().enumerate() {
        let plain = if index == 130 { 0xab } else { 0 };
        assert_eq!(stored, plain ^ XOR_MASK_BYTES[index % XOR_MASK_BYTES.len()]);
    }
    bm.release_buffer(data_id, &raw, false, false)
        .expect("release lazy xor data node");
    bm.dispose();
}

#[test]
fn delete_releases_all_data_and_index_buffers_and_invalidates_the_chain() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let size = data_space + 1;
    let mut chained = ChainedBuffer::new(size, &mut bm).expect("new chain");
    chained
        .put(&mut bm, 0, &[1, 2, 3])
        .expect("allocate data nodes");
    assert_eq!(bm.allocated_count(), 2);

    chained.delete(&mut bm).expect("delete chain");
    assert_eq!(bm.allocated_count(), 0);
    assert_eq!(bm.free_count(), 2);
    assert_eq!(bm.lock_count(), 0);
    assert_eq!(chained.get_id(), -1);
    assert_eq!(chained.length(), 0);
    assert_eq!(chained.buffer_count(), 0);
    assert!(chained.get(&mut bm, 0, 1).is_err());
    assert!(chained.put(&mut bm, 0, &[1]).is_err());
    assert_eq!(
        chained.delete(&mut bm).expect_err("second delete").kind(),
        BmErrorKind::IllegalState
    );

    let mut single = ChainedBuffer::new(4, &mut bm).expect("new single node");
    single.delete(&mut bm).expect("delete single node");
    assert_eq!(bm.allocated_count(), 0);
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn delete_releases_every_index_node_and_reused_buffers_are_zero_initialized() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let indexes_per_buffer = (bm.buffer_size() as usize - INDEX_BASE_OFFSET) / 4;
    let size = data_space * indexes_per_buffer as i32 + 1;
    let mut chained = ChainedBuffer::new(size, &mut bm).expect("new multi-index chain");
    chained
        .put(&mut bm, 0, &[0xaa; 3])
        .expect("allocate first data node");
    chained
        .put_byte(&mut bm, size - 1, 0xbb)
        .expect("allocate last data node");
    assert_eq!(bm.allocated_count(), 4);

    chained.delete(&mut bm).expect("delete multi-index chain");
    assert_eq!(bm.allocated_count(), 0);
    assert_eq!(bm.free_count(), 4);
    assert_eq!(bm.lock_count(), 0);

    let mut reused = ChainedBuffer::new(size, &mut bm).expect("reuse freed index nodes");
    assert_eq!(bm.allocated_count(), 2);
    assert_eq!(
        reused
            .get(&mut bm, 0, size)
            .expect("reused chain starts zeroed"),
        vec![0; size as usize]
    );
    reused
        .put_byte(&mut bm, 0, 0xcc)
        .expect("write reused data node");
    assert_eq!(reused.get_byte(&mut bm, 0).expect("read reused data"), 0xcc);
    assert_eq!(reused.get_byte(&mut bm, 1).expect("read reused zero"), 0);
    reused.delete(&mut bm).expect("delete reused chain");
    assert_eq!(bm.allocated_count(), 0);
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn delete_uses_buffer_manager_undo_and_redo_semantics() {
    let mut bm = open();
    let mut chained = ChainedBuffer::new(4, &mut bm).expect("new chain");
    let id = chained.get_id();
    bm.checkpoint().expect("checkpoint before delete");
    chained.delete(&mut bm).expect("delete chain");
    assert_eq!(bm.allocated_count(), 0);

    assert!(bm.undo(true).expect("undo delete"));
    assert_eq!(bm.allocated_count(), 1);
    let restored = ChainedBuffer::open(&mut bm, id).expect("open restored chain");
    assert_eq!(restored.length(), 4);
    assert!(bm.redo().expect("redo delete"));
    assert_eq!(bm.allocated_count(), 0);
    bm.dispose();
}

#[test]
fn failed_index_release_does_not_double_release_the_current_buffer() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let indexes_per_buffer = (bm.buffer_size() as usize - INDEX_BASE_OFFSET) / 4;
    let size = data_space * indexes_per_buffer as i32 + 1;
    bm.fail_next_dirty_release_after_io();

    let error = ChainedBuffer::new(size, &mut bm).expect_err("injected index release failure");
    assert_eq!(error.kind(), BmErrorKind::Closed, "{error:?}");
    assert_eq!(
        bm.allocated_count(),
        1,
        "only the index node flushed before the injected failure remains"
    );
    assert_eq!(bm.free_count(), 1, "unpersisted next index must be freed");
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn failed_next_index_allocation_preserves_the_error_and_cleans_up_with_one_cache_slot() {
    let mut bm = Bm::open(None, 64 * 1024, 64 * 1024, 1).expect("open one-slot buffer manager");
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let indexes_per_buffer = (bm.buffer_size() as usize - INDEX_BASE_OFFSET) / 4;
    let size = data_space * indexes_per_buffer as i32 + 1;

    let error = ChainedBuffer::new(size, &mut bm).expect_err("second index exceeds one-slot cache");
    assert_eq!(error.kind(), BmErrorKind::Io, "{error:?}");
    assert_eq!(error.message(), "Out of cache buffer space");
    assert_eq!(bm.lock_count(), 0);
    assert!(!bm.is_corrupted());

    let mut chained = ChainedBuffer::new(4, &mut bm).expect("reuse manager after failed create");
    chained
        .put_byte(&mut bm, 0, 0x5a)
        .expect("write after failed create");
    assert_eq!(
        chained
            .get_byte(&mut bm, 0)
            .expect("read after failed create"),
        0x5a
    );
    assert_eq!(bm.lock_count(), 0);
    assert!(!bm.is_corrupted());
    bm.dispose();
}

#[test]
fn open_with_cancel_cancels_inside_multi_index_chain_and_releases_pin() {
    let mut bm = open();
    let buffer_size = bm.buffer_size() as usize;
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let indexes_per_buffer = (buffer_size - INDEX_BASE_OFFSET) / 4;
    let size = data_space * (indexes_per_buffer as i32 + 1) + 1;

    // The successor is a data node, so opening without cancellation fails while
    // that successor is pinned. Cancellation at the second index-buffer check
    // must take precedence over the corruption error.
    let second_id = create_raw(&mut bm, &data_node(1, false, &[]));
    let first_id = create_raw(
        &mut bm,
        &index_node(
            buffer_size,
            size,
            false,
            second_id,
            &vec![-1; indexes_per_buffer],
        ),
    );
    let checks = std::cell::Cell::new(0);
    let error = ChainedBuffer::open_with_cancel(&mut bm, first_id, &|| {
        checks.set(checks.get() + 1);
        checks.get() == 3
    })
    .expect_err("cancellation inside the index chain");
    assert_eq!(error.kind(), BmErrorKind::Cancelled, "{error:?}");
    assert_eq!(checks.get(), 3);
    assert_eq!(bm.lock_count(), 0);
    assert!(!bm.is_corrupted());

    // The existing non-cancellable entry point still reports the corruption.
    let error = ChainedBuffer::open(&mut bm, first_id).expect_err("corrupt successor");
    assert_eq!(error.kind(), BmErrorKind::Io, "{error:?}");
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn open_rejects_corrupt_lengths_index_links_and_data_ids() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;

    for bytes in [
        data_node(0, false, &[]),
        data_node(data_space + 1, false, &[]),
        index_node(bm.buffer_size() as usize, 0, false, -1, &[]),
        index_node(bm.buffer_size() as usize, data_space + 1, false, -1, &[-2]),
    ] {
        let id = create_raw(&mut bm, &bytes);
        assert!(ChainedBuffer::open(&mut bm, id).is_err());
        assert_eq!(bm.lock_count(), 0);
        bm.delete_buffer(id).expect("delete corrupt node");
    }

    let indexes_per_buffer = (bm.buffer_size() as usize - INDEX_BASE_OFFSET) / 4;
    let index_count = indexes_per_buffer + 2;
    let size = data_space * (index_count as i32 - 1) + 1;
    let buffer_size = bm.buffer_size() as usize;
    let first_id = create_raw(
        &mut bm,
        &index_node(buffer_size, size, false, -1, &vec![-1; indexes_per_buffer]),
    );
    assert!(
        ChainedBuffer::open(&mut bm, first_id).is_err(),
        "missing next index"
    );
    assert_eq!(bm.lock_count(), 0);
    bm.delete_buffer(first_id)
        .expect("delete missing-next index");

    let second_id = create_raw(&mut bm, &index_node(buffer_size, 0, false, -1, &[-1]));
    let first_id = create_raw(
        &mut bm,
        &index_node(
            buffer_size,
            size,
            false,
            second_id,
            &vec![-1; indexes_per_buffer],
        ),
    );
    assert!(
        ChainedBuffer::open(&mut bm, first_id).is_err(),
        "invalid later index length"
    );
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn open_rejects_cyclic_links_duplicate_data_ids_and_non_index_successors() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let indexes_per_buffer = (bm.buffer_size() as usize - INDEX_BASE_OFFSET) / 4;
    let buffer_size = bm.buffer_size() as usize;
    let multi_index_size = data_space * (indexes_per_buffer as i32 + 1) + 1;
    let cycle_id = create_raw(
        &mut bm,
        &index_node(
            buffer_size,
            multi_index_size,
            false,
            -1,
            &vec![-1; indexes_per_buffer],
        ),
    );
    let mut cycle = bm.get_buffer(cycle_id).expect("get cycle index");
    write_i32(&mut cycle, NEXT_INDEX_ID_OFFSET, cycle_id).expect("write cycle link");
    bm.release_buffer(cycle_id, &cycle, true, false)
        .expect("release cycle index");
    assert!(
        ChainedBuffer::open(&mut bm, cycle_id).is_err(),
        "index cycle"
    );
    assert_eq!(bm.lock_count(), 0);
    bm.delete_buffer(cycle_id).expect("delete cycle index");

    let data_id = create_raw(&mut bm, &data_node(1, false, &[]));
    let duplicate_id = create_raw(
        &mut bm,
        &index_node(buffer_size, data_space + 1, false, -1, &[data_id, data_id]),
    );
    assert!(
        ChainedBuffer::open(&mut bm, duplicate_id).is_err(),
        "duplicate data id"
    );
    assert_eq!(bm.lock_count(), 0);
    bm.delete_buffer(duplicate_id)
        .expect("delete duplicate index");
    bm.delete_buffer(data_id)
        .expect("delete duplicate data node");

    let alias_id = create_raw(
        &mut bm,
        &index_node(buffer_size, data_space + 1, false, -1, &[0, -1]),
    );
    let mut alias = bm.get_buffer(alias_id).expect("get aliased index");
    write_i32(&mut alias, INDEX_BASE_OFFSET, alias_id).expect("write aliased data id");
    bm.release_buffer(alias_id, &alias, true, false)
        .expect("release aliased index");
    assert!(
        ChainedBuffer::open(&mut bm, alias_id).is_err(),
        "data id aliases an index buffer"
    );
    assert_eq!(bm.lock_count(), 0);
    bm.delete_buffer(alias_id).expect("delete aliased index");

    let successor_id = create_raw(&mut bm, &data_node(1, false, &[]));
    let wrong_successor_id = create_raw(
        &mut bm,
        &index_node(
            buffer_size,
            multi_index_size,
            false,
            successor_id,
            &vec![-1; indexes_per_buffer],
        ),
    );
    assert!(
        ChainedBuffer::open(&mut bm, wrong_successor_id).is_err(),
        "data node in index chain"
    );
    assert_eq!(bm.lock_count(), 0);
    bm.delete_buffer(wrong_successor_id)
        .expect("delete wrong-successor index");
    bm.delete_buffer(successor_id)
        .expect("delete data successor");
    bm.dispose();
}

#[test]
fn open_rejects_out_of_range_data_ids() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let buffer_size = bm.buffer_size() as usize;
    let index_id = create_raw(
        &mut bm,
        &index_node(buffer_size, data_space + 1, false, -1, &[i32::MAX, -1]),
    );

    let error = ChainedBuffer::open(&mut bm, index_id).expect_err("out-of-range data id");
    assert_eq!(error.message(), "Invalid Buffer");
    assert_eq!(bm.lock_count(), 0);
    assert!(!bm.is_corrupted());
    bm.dispose();
}

#[test]
fn open_treats_freed_data_id_as_unallocated() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let buffer_size = bm.buffer_size() as usize;
    let index_id = create_raw(
        &mut bm,
        &index_node(buffer_size, data_space + 1, false, -1, &[1, -1]),
    );
    let data_id = create_raw(&mut bm, &data_node(1, false, &[]));
    assert_eq!(data_id, 1);
    bm.delete_buffer(data_id)
        .expect("free referenced data node");

    // The Java engine keeps a released id in a slot it no longer uses (ChainedBuffer.grow only
    // writes the slots it allocates) and reads zeros from it, so the chain must open with that
    // slot unallocated instead of being reported as corrupt.
    let mut chained =
        ChainedBuffer::open(&mut bm, index_id).expect("freed slot is unallocated, not corrupt");
    assert_eq!(chained.data_buffer_id_table, vec![-1, -1]);
    assert_eq!(chained.size, data_space + 1);
    assert_eq!(chained.get(&mut bm, 0, 8).expect("read"), vec![0; 8]);
    // `get_into` writes into the caller's memory, so an unallocated node has to be overwritten
    // with zeros instead of being skipped: whatever the caller had there is not the chain.
    let mut into = vec![0xAAu8; 8];
    chained.get_into(&mut bm, 0, &mut into).expect("read into");
    assert_eq!(into, vec![0; 8]);
    assert_eq!(bm.lock_count(), 0);

    // The first write to that slot allocates a node and records it in the index node.
    chained
        .put(&mut bm, 2, &[0x10, 0x20, 0x30])
        .expect("write allocates the node");
    let allocated = chained.data_buffer_id_table[0];
    assert!(allocated >= 0, "slot 0 holds an allocated node");
    assert_eq!(chained.get_byte(&mut bm, 3).expect("read back"), 0x20);
    let raw = bm.get_buffer(index_id).expect("index node");
    assert_eq!(
        read_i32(&raw, INDEX_BASE_OFFSET as usize).expect("slot 0"),
        allocated
    );
    bm.release_buffer(index_id, &raw, false, false)
        .expect("release index node");
    assert!(!bm.is_corrupted());
    bm.dispose();
}

#[test]
fn open_rejects_invalid_node_and_releases_the_buffer() {
    let mut bm = open();
    let id = create_raw(&mut bm, &[7, 0, 0, 0, 1]);
    let err = ChainedBuffer::open(&mut bm, id).expect_err("invalid node");
    assert_eq!(err.kind(), BmErrorKind::Io);
    assert_eq!(err.message(), "Invalid Buffer");
    assert_eq!(bm.lock_count(), 0);
    bm.dispose();
}

#[test]
fn new_rejects_zero_and_negative_sizes_without_allocating_buffers() {
    let mut bm = open();
    let err = ChainedBuffer::new(0, &mut bm).expect_err("zero size");
    assert_eq!(err.kind(), BmErrorKind::IllegalArg);
    assert_eq!(err.message(), "Zero length buffer not permitted");

    let err = ChainedBuffer::new(-1, &mut bm).expect_err("negative size");
    assert_eq!(err.kind(), BmErrorKind::IllegalArg);
    assert_eq!(bm.allocated_count(), 0);
    bm.dispose();
}
