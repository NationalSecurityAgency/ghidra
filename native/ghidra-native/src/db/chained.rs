//! Ghidra `ChainedBuffer` disk-layout codecs and B1 I/O subset.
//!
//! The metadata for both node types is decoded here. B1 allocates only the
//! single non-indexed data node used by `ChangeMapFile`; existing indexed and
//! XOR-obfuscated nodes can be opened and read/written without growing them.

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
/// This B1 representation retains both index and data id tables so opening an
/// existing full-format node does not discard layout information. It does not
/// allocate index chains or additional data nodes.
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
    /// Create the single non-indexed data node used by `ChangeMapFile`.
    pub fn new(size: i32, mgr: &mut Bm) -> Result<Self, BmError> {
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
        let data_space = mgr.buffer_size() - DATA_BASE_OFFSET_NONINDEXED as i32;
        if size > data_space {
            return Err(BmError::unsupported(
                "Indexed ChainedBuffer allocation is not supported in B1",
            ));
        }

        let (id, mut buffer) = mgr.create_buffer()?;
        buffer.fill(0);
        buffer[NODE_TYPE_OFFSET] = NODE_TYPE_DATA;
        write_i32(
            &mut buffer,
            DATA_LENGTH_OFFSET,
            encode_data_length(size, false),
        )?;
        mgr.release_buffer(id, &buffer, true, false)?;
        Ok(Self {
            size,
            first_buffer_id: id,
            use_xor_mask: false,
            index_buffer_id_table: Vec::new(),
            data_buffer_id_table: vec![id],
            indexes_per_buffer: 0,
            data_base_offset: DATA_BASE_OFFSET_NONINDEXED,
            data_space,
        })
    }

    /// Open an existing data node or index-node chain.
    pub fn open(mgr: &mut Bm, buffer_id: i32) -> Result<Self, BmError> {
        let first = mgr.get_buffer(buffer_id)?;
        let header = match decode_node_header(&first) {
            Ok(header) => header,
            Err(error) => {
                mgr.release_buffer(buffer_id, &first, false, false)?;
                return Err(error);
            }
        };
        let size = header.data_length;
        match header.node_type {
            NODE_TYPE_DATA => {
                let data_space = first.len() as i32 - DATA_BASE_OFFSET_NONINDEXED as i32;
                mgr.release_buffer(buffer_id, &first, false, false)?;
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
            NODE_TYPE_INDEX => Self::open_index(mgr, buffer_id, first, header),
            _ => unreachable!("decode_node_header validates the node type"),
        }
    }

    fn open_index(
        mgr: &mut Bm,
        buffer_id: i32,
        first: Vec<u8>,
        header: NodeHeader,
    ) -> Result<Self, BmError> {
        let data_space = first.len() as i32 - DATA_BASE_OFFSET_INDEXED as i32;
        let indexes_per_buffer = (first.len() as i32 - INDEX_BASE_OFFSET as i32) / 4;
        if data_space <= 0 || indexes_per_buffer <= 0 {
            mgr.release_buffer(buffer_id, &first, false, false)?;
            return Err(invalid_buffer());
        }
        let index_count = (header.data_length - 1) / data_space + 1;
        let index_buffer_count = (index_count - 1) / indexes_per_buffer + 1;
        let mut index_buffer_id_table = Vec::with_capacity(index_buffer_count as usize);
        let mut data_buffer_id_table = vec![0; index_count as usize];
        let mut current = Some(first);
        let mut current_id = buffer_id;

        let result = (|| {
            let mut data_index = 0usize;
            for _ in 0..index_buffer_count {
                let bytes = current.as_ref().expect("current index buffer is locked");
                if bytes.first() != Some(&NODE_TYPE_INDEX) {
                    return Err(invalid_buffer());
                }
                index_buffer_id_table.push(current_id);
                let count =
                    (indexes_per_buffer as usize).min(data_buffer_id_table.len() - data_index);
                for slot in 0..count {
                    data_buffer_id_table[data_index + slot] =
                        read_i32(bytes, INDEX_BASE_OFFSET + slot * 4)?;
                }
                data_index += count;
                if index_buffer_id_table.len() == index_buffer_count as usize {
                    break;
                }
                let next_id = read_i32(bytes, NEXT_INDEX_ID_OFFSET)?;
                if next_id < 0 {
                    return Err(invalid_buffer());
                }
                let bytes = current.take().expect("current index buffer is locked");
                mgr.release_buffer(current_id, &bytes, false, false)?;
                current_id = next_id;
                current = Some(mgr.get_buffer(current_id)?);
            }
            Ok(())
        })();
        if let Some(bytes) = current {
            mgr.release_buffer(current_id, &bytes, false, false)?;
        }
        result?;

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
        chained.validate_layout()?;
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
        if self.data_space <= 0
            || self.data_buffer_id_table.len() != expected_data_nodes
            || self.index_buffer_id_table.len() != expected_index_buffers
            || (!self.index_buffer_id_table.is_empty()
                && self.index_buffer_id_table[0] != self.first_buffer_id)
        {
            return Err(invalid_buffer());
        }
        Ok(())
    }

    /// Id of the first node, suitable for reopening with [`Self::open`].
    pub const fn get_id(&self) -> i32 {
        self.first_buffer_id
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
        let mut done = 0usize;
        let mut position = offset;
        while done < output.len() {
            let node_offset = (position % self.data_space) as usize;
            let count = (self.data_space as usize - node_offset).min(output.len() - done);
            let id = self.data_id(position)?;
            if id >= 0 {
                let buffer = mgr.get_buffer(id)?;
                let start = self.data_base_offset + node_offset;
                let end = start + count;
                if end > buffer.len() {
                    let error = invalid_buffer();
                    mgr.release_buffer(id, &buffer, false, false)?;
                    return Err(error);
                }
                output[done..done + count].copy_from_slice(&buffer[start..end]);
                mgr.release_buffer(id, &buffer, false, false)?;
                if self.use_xor_mask {
                    for (index, byte) in output[done..done + count].iter_mut().enumerate() {
                        *byte ^= XOR_MASK_BYTES[(node_offset + index) % XOR_MASK_BYTES.len()];
                    }
                }
            }
            done += count;
            position += count as i32;
        }
        Ok(output)
    }

    /// Write bytes to already allocated data nodes.
    ///
    /// B1 deliberately returns `Unsupported` for an unallocated node instead
    /// of performing the L2 data-node allocation operation.
    pub fn put(&mut self, mgr: &mut Bm, offset: i32, data: &[u8]) -> Result<(), BmError> {
        let len = i32::try_from(data.len())
            .map_err(|_| BmError::illegal_arg("ChainedBuffer input is too large"))?;
        self.check_range(offset, len)?;
        let mut done = 0usize;
        let mut position = offset;
        while done < data.len() {
            let node_offset = (position % self.data_space) as usize;
            let count = (self.data_space as usize - node_offset).min(data.len() - done);
            let id = self.data_id(position)?;
            if id < 0 {
                return Err(BmError::unsupported("Unallocated ChainedBuffer data node"));
            }
            let mut buffer = mgr.get_buffer(id)?;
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

    fn check_range(&self, offset: i32, len: i32) -> Result<(), BmError> {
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
fn unallocated_data_nodes_read_zero_but_are_not_allocated_on_write() {
    let mut bm = open();
    let data_space = bm.buffer_size() - DATA_BASE_OFFSET_INDEXED as i32;
    let size = data_space + 1;
    let id = create_raw(&mut bm, &data_node(size, false, &[]));
    let mut index = vec![0u8; INDEX_BASE_OFFSET as usize + 8];
    index[0] = NODE_TYPE_INDEX;
    write_i32(&mut index, DATA_LENGTH_OFFSET as usize, size).expect("index length");
    write_i32(&mut index, NEXT_INDEX_ID_OFFSET as usize, -1).expect("index next");
    write_i32(&mut index, INDEX_BASE_OFFSET as usize, id).expect("data id");
    write_i32(&mut index, INDEX_BASE_OFFSET as usize + 4, -1).expect("unallocated id");
    let index_id = create_raw(&mut bm, &index);
    let mut chained = ChainedBuffer::open(&mut bm, index_id).expect("open indexed chain");

    assert_eq!(
        chained
            .get_byte(&mut bm, data_space)
            .expect("unallocated read"),
        0
    );
    assert!(chained.put_byte(&mut bm, data_space, 1).is_err());
    assert_eq!(
        bm.allocated_count(),
        2,
        "write must not allocate an L2 data node"
    );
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
fn new_rejects_zero_and_defers_large_node_allocation_to_l2() {
    let mut bm = open();
    let err = ChainedBuffer::new(0, &mut bm).expect_err("zero size");
    assert_eq!(err.kind(), BmErrorKind::IllegalArg);
    assert_eq!(err.message(), "Zero length buffer not permitted");

    let err = ChainedBuffer::new(
        bm.buffer_size() - DATA_BASE_OFFSET_NONINDEXED as i32 + 1,
        &mut bm,
    )
    .expect_err("large size");
    assert_eq!(err.kind(), BmErrorKind::Unsupported);
    assert_eq!(bm.allocated_count(), 0);
    bm.dispose();
}
