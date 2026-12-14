//! Read side of Ghidra version files (`.ver.N.gbf`).
//!
//! A version file is a standard block file whose parameters describe a buffer
//! map chain (`(origIndex, vfIndex)` 8-byte pairs), a free-index chain (4-byte
//! entries) and the original/target file ids. [`VersionHandler`] opens a
//! contiguous range of version files, validates the file-id linkage, lets the
//! earliest file win for a buffer index and serves old buffers. It mirrors
//! `Ghidra/Framework/DB/src/main/java/db/buffers/VersionFileHandler.java`.
//!
//! This module is read-only: version files are still written by Java.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use super::bfile::BufferFile;
use super::gbf::GbfError;

/// Magic value stored in `~VF.VersionFile`.
pub const VF_MAGIC: i32 = 0x382D_3435;

const MAGIC_KEY: &str = "~VF.VersionFile";
const ORIGINAL_ID_HI_KEY: &str = "~VF.OriginalIdHi";
const ORIGINAL_ID_LOW_KEY: &str = "~VF.OriginalIdLow";
const ORIGINAL_COUNT_KEY: &str = "~VF.OrigBufCnt";
const MAP_KEY: &str = "~VF.MapIndex";
const FREE_LIST_KEY: &str = "~VF.FreeListIndex";
const FREE_LIST_SIZE_KEY: &str = "~VF.FreeListSize";
const TARGET_ID_HI_KEY: &str = "~VF.TargetIdHi";
const TARGET_ID_LOW_KEY: &str = "~VF.TargetIdLow";

/// Offset of the next-block index inside a map/free-list block.
const NEXT_INDEX_OFFSET: usize = 0;
/// Offset of the first map/free-list entry inside a block.
const FIRST_ENTRY_OFFSET: usize = 4;
/// Size of one `(origIndex, vfIndex)` buffer-map entry.
const MAP_ENTRY_SIZE: i32 = 8;
/// Size of one free-index-list entry.
const FREE_LIST_ENTRY_SIZE: i32 = 4;

const CORRUPT_FILE: &str = "Corrupt version file";
const BAD_BUFFER_MAP: &str = "Version file is corrupt - bad buffer map";
const BAD_FREE_LIST: &str = "Version file is corrupt - bad free list";
const WRONG_FILE_ID: &str = "Incorrect version file - wrong file ID";
const CLOSED: &str = "Version file is closed";

/// Failure modes of the version-file read side.
///
/// The messages are the Java texts of `VersionFile`/`VersionFileHandler`; the
/// four corruption texts are preserved verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionError {
    /// Underlying block-file I/O or range failure.
    Io(String),
    /// A caller argument is illegal; the FFI layer maps it to
    /// `GN_E_ILLEGAL_ARG`. Carries the message.
    IllegalArg(String),
    /// The requested version file does not exist.
    FileNotFound(PathBuf),
    /// The caller supplied a buffer of the wrong size.
    BadBufferSize(String),
    /// Missing magic or reserved parameter.
    CorruptFile,
    /// Broken buffer-map chain.
    BadBufferMap,
    /// Broken free-index chain.
    BadFreeList,
    /// Broken file-id linkage between version files.
    WrongFileId,
    /// A parameter is absent; carries its name.
    NoSuchElement(String),
    /// The handler has been closed.
    Closed,
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VersionError::Io(message) => f.write_str(message),
            VersionError::IllegalArg(message) => f.write_str(message),
            VersionError::FileNotFound(path) => write!(f, "{}", path.display()),
            VersionError::BadBufferSize(message) => f.write_str(message),
            VersionError::CorruptFile => f.write_str(CORRUPT_FILE),
            VersionError::BadBufferMap => f.write_str(BAD_BUFFER_MAP),
            VersionError::BadFreeList => f.write_str(BAD_FREE_LIST),
            VersionError::WrongFileId => f.write_str(WRONG_FILE_ID),
            VersionError::NoSuchElement(name) => f.write_str(name),
            VersionError::Closed => f.write_str(CLOSED),
        }
    }
}

impl std::error::Error for VersionError {}

/// Result of [`VersionHandler::get_old_buffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldBuffer {
    /// The buffer was not modified and must come from the current file.
    Missing,
    /// The buffer is empty in the original file (`id = -1`): either a free
    /// index, or a mapped block without payload. Nothing is copied.
    Empty,
    /// The version files serve the buffer; `id` is the stored block id and
    /// `size` the owning version file's buffer size.
    Found { id: i32, size: i32 },
}

/// Map a kernel failure onto the version-file error surface.
///
/// Range/EOF failures of the `.gbf` layer (e.g. a chain `nextIndex` past the
/// end of the file) keep their own text; the corruption texts are produced only
/// by this module.
fn gbf_error(error: GbfError) -> VersionError {
    VersionError::Io(error.message().to_string())
}

/// Big-endian int32 at `offset` inside a block payload.
fn int_at(data: &[u8], offset: usize) -> Result<i32, VersionError> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| VersionError::Io("Unexpected end of file".to_string()))?;
    Ok(i32::from_be_bytes(bytes.try_into().expect("four bytes")))
}

/// Combine the hi/lo halves of a file id the way Java does.
fn file_id(hi: i32, low: i32) -> i64 {
    ((hi as i64) << 32) | (low as u32 as i64)
}

/// Reserved parameter value; a missing key makes the file corrupt.
fn reserved_param(file: &BufferFile, name: &str) -> Result<i32, VersionError> {
    file.get_param(name).ok_or(VersionError::CorruptFile)
}

/// Reject a chain that revisits a block or walks more blocks than the file has.
///
/// Java's `readBufferMap`/`readFreeIndexList` have no bound, so a corrupt
/// `nextIndex` cycle would spin forever. `VersionFile`'s writer never emits such
/// chains; this is a defensive read-side limit (on-disk format unchanged).
fn enter_chain_block(
    file: &BufferFile,
    visited: &mut HashSet<i32>,
    index: i32,
    error: VersionError,
) -> Result<(), VersionError> {
    // Buffer 0..=index_count() can hold chain blocks; more visits than that is
    // a repeat by definition.
    if !visited.insert(index) || visited.len() as i32 > file.index_count() + 1 {
        return Err(error);
    }
    Ok(())
}

/// Walk the buffer-map chain: `nextIndex` at offset 0, `(origIndex, vfIndex)`
/// pairs from offset 4, terminated by a negative `origIndex`.
fn read_buffer_map(file: &mut BufferFile, head: i32) -> Result<Vec<(i32, i32)>, VersionError> {
    let max_offset = file.buffer_size() as i32 - MAP_ENTRY_SIZE;
    let mut data = vec![0u8; file.buffer_size()];
    let mut visited: HashSet<i32> = HashSet::new();
    let mut index = head;
    let mut info = file.get_buffer(index, &mut data).map_err(gbf_error)?;
    if info.empty {
        return Err(VersionError::BadBufferMap);
    }
    enter_chain_block(file, &mut visited, index, VersionError::BadBufferMap)?;
    let mut entries: Vec<(i32, i32)> = Vec::new();
    let mut positions: HashMap<i32, usize> = HashMap::new();
    let mut offset = FIRST_ENTRY_OFFSET;
    loop {
        if offset as i32 > max_offset {
            // The next block is fetched before the entry is read.
            index = int_at(&data, NEXT_INDEX_OFFSET)?;
            enter_chain_block(file, &mut visited, index, VersionError::BadBufferMap)?;
            info = file.get_buffer(index, &mut data).map_err(gbf_error)?;
            if info.empty {
                return Err(VersionError::BadBufferMap);
            }
            offset = FIRST_ENTRY_OFFSET;
        }
        let orig_index = int_at(&data, offset)?;
        if orig_index < 0 {
            return Ok(entries);
        }
        let vf_index = int_at(&data, offset + 4)?;
        // `Hashtable.put`: a duplicate original index keeps its position and
        // takes the version-file index of the later entry.
        match positions.get(&orig_index) {
            Some(&position) => entries[position].1 = vf_index,
            None => {
                positions.insert(orig_index, entries.len());
                entries.push((orig_index, vf_index));
            }
        }
        offset += MAP_ENTRY_SIZE as usize;
    }
}

/// Walk the free-index chain: `nextIndex` at offset 0, 4-byte entries from
/// offset 4, terminated by `-1`.
///
/// Exactly `size` entries must be stored; an empty block, a missing entry and a
/// surplus entry are all the Java "bad free list" condition.
fn read_free_index_list(
    file: &mut BufferFile,
    head: i32,
    size: i32,
) -> Result<Vec<i32>, VersionError> {
    if size < 0 {
        return Err(VersionError::BadFreeList);
    }
    let max_offset = file.buffer_size() as i32 - FREE_LIST_ENTRY_SIZE;
    let mut data = vec![0u8; file.buffer_size()];
    let mut visited: HashSet<i32> = HashSet::new();
    let mut index = head;
    let mut info = file.get_buffer(index, &mut data).map_err(gbf_error)?;
    if info.empty {
        return Err(VersionError::BadFreeList);
    }
    enter_chain_block(file, &mut visited, index, VersionError::BadFreeList)?;
    let mut free = Vec::new();
    let mut offset = FIRST_ENTRY_OFFSET;
    loop {
        if offset as i32 > max_offset {
            index = int_at(&data, NEXT_INDEX_OFFSET)?;
            enter_chain_block(file, &mut visited, index, VersionError::BadFreeList)?;
            info = file.get_buffer(index, &mut data).map_err(gbf_error)?;
            if info.empty {
                return Err(VersionError::BadFreeList);
            }
            offset = FIRST_ENTRY_OFFSET;
        }
        let entry = int_at(&data, offset)?;
        if entry < 0 {
            break;
        }
        if free.len() == size as usize {
            return Err(VersionError::BadFreeList);
        }
        free.push(entry);
        offset += FREE_LIST_ENTRY_SIZE as usize;
    }
    if free.len() != size as usize {
        return Err(VersionError::BadFreeList);
    }
    free.sort_unstable();
    Ok(free)
}

/// Parsed content of one `.ver.N.gbf`.
#[derive(Debug, Clone)]
pub struct VersionMeta {
    /// Payload size of the version file's blocks.
    buffer_size: i32,
    /// Buffer count of the original buffer file.
    original_count: i32,
    /// File id of the original buffer file.
    original_file_id: i64,
    /// File id of the buffer file this version file applies to.
    target_file_id: i64,
    /// `(origIndex, vfIndex)` pairs in file order.
    map: Vec<(i32, i32)>,
    /// Free indexes of the original buffer file, ascending.
    free_indexes: Vec<i32>,
    /// Every parameter in storage order, `~VF.*` keys included.
    params: Vec<(String, i32)>,
}

impl VersionMeta {
    /// Parse `path` read-only; the handle is released again even on failure.
    fn read(path: &Path) -> Result<Self, VersionError> {
        if !path.is_file() {
            return Err(VersionError::FileNotFound(path.to_path_buf()));
        }
        let mut file = BufferFile::open(path, true).map_err(gbf_error)?;
        let parsed = Self::parse(&mut file);
        file.close().map_err(gbf_error)?;
        parsed
    }

    fn parse(file: &mut BufferFile) -> Result<Self, VersionError> {
        if file.get_param(MAGIC_KEY) != Some(VF_MAGIC) {
            return Err(VersionError::CorruptFile);
        }
        let original_count = reserved_param(file, ORIGINAL_COUNT_KEY)?;
        let original_file_id = file_id(
            reserved_param(file, ORIGINAL_ID_HI_KEY)?,
            reserved_param(file, ORIGINAL_ID_LOW_KEY)?,
        );
        let target_file_id = file_id(
            reserved_param(file, TARGET_ID_HI_KEY)?,
            reserved_param(file, TARGET_ID_LOW_KEY)?,
        );
        let map_head = reserved_param(file, MAP_KEY)?;
        let free_head = reserved_param(file, FREE_LIST_KEY)?;
        let free_size = reserved_param(file, FREE_LIST_SIZE_KEY)?;

        let map = read_buffer_map(file, map_head)?;
        let free_indexes = read_free_index_list(file, free_head, free_size)?;
        let params = file
            .param_names()
            .into_iter()
            .filter_map(|name| file.get_param(&name).map(|value| (name, value)))
            .collect();
        Ok(Self {
            buffer_size: file.buffer_size() as i32,
            original_count,
            original_file_id,
            target_file_id,
            map,
            free_indexes,
            params,
        })
    }
}

/// A contiguous chain of version files used to rebuild an older buffer file.
///
/// At most one version file is open at a time; construction leaves the last one
/// open, exactly like `VersionFileHandler`.
#[derive(Debug)]
pub struct VersionHandler {
    /// One path per version file, in ascending version order.
    paths: Vec<PathBuf>,
    /// Parsed content of every version file.
    metas: Vec<VersionMeta>,
    /// Owner of a buffer index: `(version file position, vfIndex)`. The first
    /// file mapping an index wins.
    owners: HashMap<i32, (usize, i32)>,
    /// Position of the version file currently open, if any.
    open_index: Option<usize>,
    /// The single open version file.
    file: Option<BufferFile>,
    /// True once `close` ran.
    closed: bool,
}

impl VersionHandler {
    /// Open the version files `orig_ver .. target_ver` serving `target_file_id`.
    ///
    /// The chain must be contiguous (`paths.len() == target_ver - orig_ver`),
    /// every file must target the next file's original id and the last file
    /// must target `target_file_id`.
    pub fn open(
        paths: &[PathBuf],
        target_file_id: i64,
        target_ver: i32,
        orig_ver: i32,
    ) -> Result<Self, VersionError> {
        let expected = target_ver.saturating_sub(orig_ver);
        if target_ver <= orig_ver || expected as usize != paths.len() {
            // Caller error, not a file problem: the FFI layer maps this to
            // `GN_E_ILLEGAL_ARG`.
            return Err(VersionError::IllegalArg(format!(
                "Illegal version range: {} version file(s) for versions {}..{}",
                paths.len(),
                orig_ver,
                target_ver
            )));
        }

        let mut metas: Vec<VersionMeta> = Vec::with_capacity(paths.len());
        for path in paths.iter() {
            let meta = VersionMeta::read(path)?;
            if let Some(previous) = metas.last() {
                if previous.target_file_id != meta.original_file_id {
                    return Err(VersionError::WrongFileId);
                }
            }
            metas.push(meta);
        }
        // Only the last file's target id has to match the served buffer file.
        if metas.last().map(|meta| meta.target_file_id) != Some(target_file_id) {
            return Err(VersionError::WrongFileId);
        }

        let mut owners: HashMap<i32, (usize, i32)> = HashMap::new();
        for (position, meta) in metas.iter().enumerate() {
            for (orig_index, vf_index) in meta.map.iter() {
                owners.entry(*orig_index).or_insert((position, *vf_index));
            }
        }

        // Parsing closed every handle; keep the last file open like Java does.
        let last = metas.len() - 1;
        let file = BufferFile::open(&paths[last], true).map_err(gbf_error)?;
        Ok(Self {
            paths: paths.to_vec(),
            metas,
            owners,
            open_index: Some(last),
            file: Some(file),
            closed: false,
        })
    }

    /// File id of the original buffer file (first version file only).
    pub fn original_file_id(&self) -> i64 {
        self.metas[0].original_file_id
    }

    /// Buffer count of the original buffer file (first version file only).
    pub fn original_buffer_count(&self) -> i32 {
        self.metas[0].original_count
    }

    /// Free indexes of the original buffer file, ascending (first file only).
    pub fn free_indexes(&self) -> &[i32] {
        &self.metas[0].free_indexes
    }

    /// Parameter names of the first version file in on-disk storage order,
    /// reserved `~VF.*` keys included.
    ///
    /// Java filters the reserved prefix and rebuilds its two `Hashtable` layers
    /// itself, so no enumeration order is inferred here.
    pub fn old_parameter_names(&self) -> Vec<String> {
        self.metas[0]
            .params
            .iter()
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Value of a first-version-file parameter.
    pub fn old_parameter(&self, name: &str) -> Option<i32> {
        self.metas[0]
            .params
            .iter()
            .find(|(stored, _)| stored == name)
            .map(|(_, value)| *value)
    }

    /// Look up the original buffer stored for `index`.
    ///
    /// Without `data` only metadata is reported and no payload reaches the
    /// caller. With `data` the slice must match the owning version file's buffer
    /// size; the payload is read into it. A free index is reported without
    /// touching the file, and an index the version files never modified is
    /// [`OldBuffer::Missing`].
    pub fn get_old_buffer(
        &mut self,
        index: i32,
        data: Option<&mut [u8]>,
    ) -> Result<OldBuffer, VersionError> {
        if self.closed {
            return Err(VersionError::Closed);
        }
        if let Some(&(owner, vf_index)) = self.owners.get(&index) {
            let size = self.metas[owner].buffer_size;
            let mut scratch = Vec::new();
            let buffer: &mut [u8] = match data {
                Some(slice) => {
                    if slice.len() != size as usize {
                        return Err(VersionError::BadBufferSize("Bad buffer size".to_string()));
                    }
                    slice
                }
                None => {
                    scratch.resize(size.max(0) as usize, 0);
                    &mut scratch
                }
            };
            self.open_owner(owner)?;
            let info = self
                .file
                .as_mut()
                .expect("open_owner leaves a handle")
                .get_buffer(vf_index, buffer)
                .map_err(gbf_error)?;
            // A mapped block without payload is an empty buffer in Java too:
            // `LocalBufferFile.get` reports `id=-1, empty=true` and copies nothing.
            if info.empty {
                return Ok(OldBuffer::Empty);
            }
            return Ok(OldBuffer::Found { id: info.id, size });
        }
        if self.metas[0].free_indexes.binary_search(&index).is_ok() {
            return Ok(OldBuffer::Empty);
        }
        Ok(OldBuffer::Missing)
    }

    /// Bit map of the original buffers the version files store.
    ///
    /// Length is `(original_count + 7) / 8`, bits past `original_count` in the
    /// last byte are set and owner indexes at or past the count are ignored.
    pub fn forward_mod_map(&self) -> Vec<u8> {
        let count = self.metas[0].original_count;
        if count <= 0 {
            return Vec::new();
        }
        let len = (count as usize + 7) / 8;
        let mut data = vec![0u8; len];
        let excess = (count % 8) as u32;
        if excess != 0 {
            data[len - 1] |= 0xffu8 << excess;
        }
        for &index in self.owners.keys() {
            if index >= 0 && index < count {
                data[(index / 8) as usize] |= 1u8 << (index % 8);
            }
        }
        data
    }

    /// Close the open version file. Idempotent.
    pub fn close(&mut self) -> Result<(), VersionError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.open_index = None;
        match self.file.take() {
            Some(mut file) => file.close().map_err(gbf_error),
            None => Ok(()),
        }
    }

    /// Make the owner's version file the single open file.
    fn open_owner(&mut self, owner: usize) -> Result<(), VersionError> {
        if self.open_index == Some(owner) && self.file.is_some() {
            return Ok(());
        }
        // Java closes the previous version file before opening the next one.
        if let Some(mut current) = self.file.take() {
            current.close().map_err(gbf_error)?;
        }
        self.open_index = None;
        let file = BufferFile::open(&self.paths[owner], true).map_err(gbf_error)?;
        self.file = Some(file);
        self.open_index = Some(owner);
        Ok(())
    }
}

// The `ffi_version` tests reuse `write_vf` and its fixture helpers so the
// `.ver.N.gbf` writer exists exactly once.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::db::bfile::BufferFile;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// Buffer sizes the plan review requires for the block-boundary fixtures.
    ///
    /// 4096 matters on its own: at that size an exactly full free block ends on
    /// the very last payload byte of the block, so the block-crossing test has
    /// to read the entry at `buffer_size - 4`.
    const BUFFER_SIZES: [i32; 2] = [1024, 4096];

    pub(crate) fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ghidra-native-vf-{}-{}-{}.ver.1.gbf",
            tag,
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    pub(crate) fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
    }

    pub(crate) fn put_i32(data: &mut [u8], offset: usize, value: i32) {
        data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Map entries that fill one chain block exactly (`(buffer_size - 8) / 8`).
    fn map_entries_per_block(buffer_size: i32) -> usize {
        ((buffer_size - MAP_ENTRY_SIZE) / MAP_ENTRY_SIZE) as usize
    }

    /// Free entries that fill one chain block exactly (`(buffer_size - 4) / 4`).
    fn free_entries_per_block(buffer_size: i32) -> usize {
        ((buffer_size - FREE_LIST_ENTRY_SIZE) / FREE_LIST_ENTRY_SIZE) as usize
    }

    /// Blocks [`write_chain`] needs for `count` entries.
    ///
    /// Entries never straddle blocks, and a completely full last data block
    /// puts the `-1` terminator into one additional block.
    fn chain_blocks(count: usize, per_block: usize) -> usize {
        let used = count.div_ceil(per_block);
        if used * per_block == count {
            // The last data block is exactly full, so the terminator needs one.
            used + 1
        } else {
            used
        }
    }

    /// Description of a version file written by [`write_vf`].
    #[derive(Clone)]
    pub(crate) struct VfSpec {
        pub(crate) buffer_size: i32,
        pub(crate) original_count: i32,
        pub(crate) original_id: i64,
        pub(crate) target_id: i64,
        /// `(origIndex, stored buffer id)`; each entry gets its own payload block.
        pub(crate) map: Vec<(i32, i32)>,
        pub(crate) free: Vec<i32>,
        /// Business parameters appended after the nine reserved `~VF.*` keys.
        pub(crate) params: Vec<(&'static str, i32)>,
    }

    impl VfSpec {
        pub(crate) fn new(original_id: i64, target_id: i64) -> Self {
            Self {
                buffer_size: 1024,
                original_count: 10,
                original_id,
                target_id,
                map: Vec::new(),
                free: Vec::new(),
                params: Vec::new(),
            }
        }

        pub(crate) fn with_buffer_size(mut self, buffer_size: i32) -> Self {
            self.buffer_size = buffer_size;
            self
        }

        pub(crate) fn with_original_count(mut self, count: i32) -> Self {
            self.original_count = count;
            self
        }

        pub(crate) fn with_map(mut self, pairs: &[(i32, i32)]) -> Self {
            self.map = pairs.to_vec();
            self
        }

        pub(crate) fn with_free(mut self, indexes: &[i32]) -> Self {
            self.free = indexes.to_vec();
            self
        }

        pub(crate) fn with_params(mut self, params: &[(&'static str, i32)]) -> Self {
            self.params = params.to_vec();
            self
        }
    }

    /// Block layout produced by [`write_vf`].
    pub(crate) struct VfLayout {
        pub(crate) map_index: i32,
        pub(crate) free_index: i32,
        pub(crate) map_blocks: Vec<i32>,
        pub(crate) free_blocks: Vec<i32>,
        /// Payload block index for each map entry, in map order.
        pub(crate) old_blocks: Vec<i32>,
    }

    /// Write a chain of blocks: offset 0 holds the next index, `chunk`-sized
    /// entries start at offset 4 and the list is terminated by `-1`.
    ///
    /// Mirrors `VersionFile.updateBufferMap`/`saveFreeIndexList`: a new block is
    /// started *before* an entry that would not fit, so entries never straddle
    /// blocks.
    fn write_chain(
        file: &mut BufferFile,
        next_index: &mut i32,
        chunk: usize,
        values: &[i32],
    ) -> (i32, Vec<i32>) {
        assert_eq!(values.len() % chunk, 0, "entries are written whole");
        let size = file.buffer_size();
        let max_offset = size as i32 - (chunk * 4) as i32;
        let head = *next_index;
        let mut blocks = Vec::new();
        let mut index = head;
        *next_index += 1;
        let mut data = vec![0u8; size];
        put_i32(&mut data, 0, -1);
        let mut offset = 4usize;
        for group in values.chunks(chunk) {
            if offset as i32 > max_offset {
                let next = *next_index;
                *next_index += 1;
                put_i32(&mut data, 0, next);
                file.put_buffer(index, index, false, Some(&data)).unwrap();
                blocks.push(index);
                index = next;
                data = vec![0u8; size];
                put_i32(&mut data, 0, -1);
                offset = 4;
            }
            for value in group {
                put_i32(&mut data, offset, *value);
                offset += 4;
            }
        }
        if offset as i32 > max_offset {
            let next = *next_index;
            *next_index += 1;
            put_i32(&mut data, 0, next);
            file.put_buffer(index, index, false, Some(&data)).unwrap();
            blocks.push(index);
            index = next;
            data = vec![0u8; size];
            put_i32(&mut data, 0, -1);
            offset = 4;
        }
        put_i32(&mut data, offset, -1);
        file.put_buffer(index, index, false, Some(&data)).unwrap();
        blocks.push(index);
        (head, blocks)
    }

    /// Write a valid `.ver.N.gbf` fixture.
    ///
    /// The nine reserved parameters are stored in the exact order Java writes
    /// them, followed by the business parameters. Map payload blocks hold the
    /// stored buffer id the read side must report back.
    pub(crate) fn write_vf(path: &Path, spec: &VfSpec) -> VfLayout {
        let mut file = BufferFile::create(path, spec.buffer_size).unwrap();
        let mut next: i32 = 0;

        let mut pairs = Vec::with_capacity(spec.map.len() * 2);
        let mut old_blocks = Vec::with_capacity(spec.map.len());
        for (orig, id) in spec.map.iter() {
            let index = next;
            next += 1;
            let payload = vec![*id as u8; spec.buffer_size as usize];
            file.put_buffer(index, *id, false, Some(&payload)).unwrap();
            pairs.push(*orig);
            pairs.push(index);
            old_blocks.push(index);
        }

        let (map_index, map_blocks) = write_chain(&mut file, &mut next, 2, &pairs);
        let (free_index, free_blocks) = write_chain(&mut file, &mut next, 1, &spec.free);

        file.set_param("~VF.VersionFile", VF_MAGIC).unwrap();
        file.set_param("~VF.OriginalIdHi", (spec.original_id >> 32) as i32)
            .unwrap();
        file.set_param("~VF.OriginalIdLow", spec.original_id as i32)
            .unwrap();
        file.set_param("~VF.OrigBufCnt", spec.original_count)
            .unwrap();
        file.set_param("~VF.MapIndex", map_index).unwrap();
        file.set_param("~VF.FreeListIndex", free_index).unwrap();
        file.set_param("~VF.FreeListSize", spec.free.len() as i32)
            .unwrap();
        file.set_param("~VF.TargetIdHi", (spec.target_id >> 32) as i32)
            .unwrap();
        file.set_param("~VF.TargetIdLow", spec.target_id as i32)
            .unwrap();
        for (name, value) in spec.params.iter() {
            file.set_param(name, *value).unwrap();
        }
        file.close().unwrap();

        VfLayout {
            map_index,
            free_index,
            map_blocks,
            free_blocks,
            old_blocks,
        }
    }

    /// Reopen a fixture for writing, apply `edit` and persist the header again.
    pub(crate) fn edit(path: &Path, edit: impl FnOnce(&mut BufferFile)) {
        let mut file = BufferFile::open(path, false).unwrap();
        edit(&mut file);
        file.close().unwrap();
    }

    /// Point `block`'s chain link at `next` and clear the `-1` terminator
    /// [`write_chain`] wrote at `terminator_offset`, so the walk reads entries
    /// past the last stored one and has to cross the block boundary.
    fn patch_chain_block(file: &mut BufferFile, block: i32, next: i32, terminator_offset: usize) {
        let mut data = vec![0u8; file.buffer_size()];
        file.get_buffer(block, &mut data).unwrap();
        put_i32(&mut data, NEXT_INDEX_OFFSET, next);
        put_i32(&mut data, terminator_offset, 0);
        file.put_buffer(block, block, false, Some(&data)).unwrap();
    }

    #[test]
    fn metadata_and_params_roundtrip() {
        let path = temp_path("metadata");
        cleanup(&path);
        let orig_id = 0x1122_3344_5566_7788;
        let target_id = 0x7766_5544_3322_1100;
        let spec = VfSpec::new(orig_id, target_id)
            .with_map(&[(3, 2), (7, 4)])
            .with_free(&[1, 9])
            .with_params(&[("Alpha", 11), ("Beta", 22)]);
        write_vf(&path, &spec);

        let mut h = VersionHandler::open(&[path.clone()], target_id, 2, 1).unwrap();
        assert_eq!(h.original_buffer_count(), 10);
        assert_eq!(h.original_file_id(), orig_id);
        assert_eq!(h.free_indexes(), vec![1, 9]);
        let names = h.old_parameter_names(); // storage order, `~VF.*` included
        assert_eq!(names.last().map(String::as_str), Some("Beta"));
        assert!(names.contains(&"~VF.VersionFile".to_string()));
        assert_eq!(h.old_parameter("Alpha"), Some(11));
        assert_eq!(h.old_parameter("Missing"), None);
        h.close().unwrap();
        cleanup(&path);
    }

    #[test]
    fn earliest_version_wins_and_chain_ids() {
        let first = temp_path("earliest-1");
        let second = temp_path("earliest-2");
        cleanup(&first);
        cleanup(&second);
        let original_id = 0x0101_0202_0303_0404;
        let middle_id = 0x1111_2222_3333_4444;
        let target_id = 0x5555_6666_7777_8888;
        write_vf(
            &first,
            &VfSpec::new(original_id, middle_id).with_map(&[(5, 2)]),
        );
        write_vf(
            &second,
            &VfSpec::new(middle_id, target_id).with_map(&[(5, 9)]),
        );

        let mut h =
            VersionHandler::open(&[first.clone(), second.clone()], target_id, 3, 1).unwrap();
        assert_eq!(h.original_file_id(), original_id);
        assert_eq!(
            h.get_old_buffer(5, None).unwrap(),
            OldBuffer::Found { id: 2, size: 1024 }
        );
        h.close().unwrap();
        cleanup(&first);
        cleanup(&second);
    }

    #[test]
    fn single_block_map_and_free() {
        let path = temp_path("single-block");
        cleanup(&path);
        let spec = VfSpec::new(1, 2)
            .with_map(&[(3, 30), (7, 70)])
            .with_free(&[1, 9]);
        let layout = write_vf(&path, &spec);
        assert_eq!(layout.map_blocks.len(), 1);
        assert_eq!(layout.free_blocks.len(), 1);

        let mut h = VersionHandler::open(&[path.clone()], 2, 2, 1).unwrap();
        assert_eq!(
            h.get_old_buffer(3, None).unwrap(),
            OldBuffer::Found { id: 30, size: 1024 }
        );
        let mut data = vec![0u8; 1024];
        assert_eq!(
            h.get_old_buffer(7, Some(&mut data)).unwrap(),
            OldBuffer::Found { id: 70, size: 1024 }
        );
        assert!(
            data.iter().all(|&byte| byte == 70),
            "payload of the owner block"
        );
        assert_eq!(h.get_old_buffer(1, None).unwrap(), OldBuffer::Empty);
        assert_eq!(
            h.get_old_buffer(1, Some(&mut data)).unwrap(),
            OldBuffer::Empty
        );
        assert_eq!(h.get_old_buffer(4, None).unwrap(), OldBuffer::Missing);
        let mut short = vec![0u8; 8];
        assert_eq!(
            h.get_old_buffer(3, Some(&mut short)),
            Err(VersionError::BadBufferSize("Bad buffer size".to_string()))
        );
        h.close().unwrap();
        cleanup(&path);
    }

    /// A mapped block that carries no payload is an empty buffer, exactly like
    /// `LocalBufferFile.get` reporting `id=-1, empty=true` and copying nothing.
    #[test]
    fn mapped_block_without_payload_is_empty() {
        let path = temp_path("mapped-empty");
        cleanup(&path);
        let layout = write_vf(&path, &VfSpec::new(1, 2).with_map(&[(3, 30)]));
        edit(&path, |file| {
            file.put_buffer(layout.old_blocks[0], -1, true, None)
                .unwrap();
        });

        let mut h = VersionHandler::open(&[path.clone()], 2, 2, 1).unwrap();
        let mut data = vec![0xa5u8; 1024];
        assert_eq!(h.get_old_buffer(3, None).unwrap(), OldBuffer::Empty);
        assert_eq!(
            h.get_old_buffer(3, Some(&mut data)).unwrap(),
            OldBuffer::Empty
        );
        assert!(data.iter().all(|&byte| byte == 0xa5), "payload is not read");
        h.close().unwrap();
        cleanup(&path);
    }

    #[test]
    fn map_chain_multiple_blocks() {
        for buffer_size in BUFFER_SIZES {
            let path = temp_path("map-chain");
            cleanup(&path);
            let pairs: Vec<(i32, i32)> = (0..600).map(|index| (index, index)).collect();
            let spec = VfSpec::new(1, 2)
                .with_buffer_size(buffer_size)
                .with_original_count(600)
                .with_map(&pairs);
            let layout = write_vf(&path, &spec);
            let expected = chain_blocks(pairs.len(), map_entries_per_block(buffer_size));
            assert!(expected >= 2, "600 pairs must cross a block boundary");
            assert_eq!(
                layout.map_blocks.len(),
                expected,
                "600 pairs at buffer size {} span {} blocks: {:?}",
                buffer_size,
                expected,
                layout.map_blocks
            );

            let mut h = VersionHandler::open(&[path.clone()], 2, 2, 1).unwrap();
            assert_eq!(h.original_buffer_count(), 600);
            assert_eq!(
                h.get_old_buffer(0, None).unwrap(),
                OldBuffer::Found {
                    id: 0,
                    size: buffer_size
                }
            );
            let mut last = vec![0u8; buffer_size as usize];
            assert_eq!(
                h.get_old_buffer(599, Some(&mut last)).unwrap(),
                OldBuffer::Found {
                    id: 599,
                    size: buffer_size
                }
            );
            assert!(
                last.iter().all(|&byte| byte == (599 % 256) as u8),
                "payload of the last pair"
            );
            // 600 owners fill the whole (count+7)/8 bit map for both sizes.
            let map = h.forward_mod_map();
            assert_eq!(map.len(), 75);
            assert!(map.iter().all(|&byte| byte == 0xff));
            h.close().unwrap();
            cleanup(&path);
        }
    }

    #[test]
    fn free_chain_multiple_blocks() {
        for buffer_size in BUFFER_SIZES {
            let path = temp_path("free-chain");
            cleanup(&path);
            let free: Vec<i32> = (0..1200).rev().collect();
            let spec = VfSpec::new(1, 2)
                .with_buffer_size(buffer_size)
                .with_original_count(1200)
                .with_free(&free);
            let layout = write_vf(&path, &spec);
            let expected = chain_blocks(free.len(), free_entries_per_block(buffer_size));
            assert!(
                expected >= 2,
                "1200 free entries must cross a block boundary"
            );
            assert_eq!(
                layout.free_blocks.len(),
                expected,
                "1200 free entries at buffer size {} span {} blocks: {:?}",
                buffer_size,
                expected,
                layout.free_blocks
            );

            let mut h = VersionHandler::open(&[path.clone()], 2, 2, 1).unwrap();
            let indexes = h.free_indexes();
            assert_eq!(indexes.len(), 1200);
            assert!(
                indexes.windows(2).all(|pair| pair[0] < pair[1]),
                "sorted ascending"
            );
            assert_eq!(indexes.first(), Some(&0));
            assert_eq!(indexes.last(), Some(&1199));
            assert_eq!(h.get_old_buffer(0, None).unwrap(), OldBuffer::Empty);
            assert_eq!(h.get_old_buffer(500, None).unwrap(), OldBuffer::Empty);
            assert_eq!(h.get_old_buffer(1199, None).unwrap(), OldBuffer::Empty);
            assert_eq!(h.get_old_buffer(1200, None).unwrap(), OldBuffer::Missing);
            h.close().unwrap();
            cleanup(&path);
        }
    }

    /// A chain block filled to its very last byte must still be read correctly.
    ///
    /// An exactly full data block ends on the block's last payload byte (offset
    /// `buffer_size - 8` for a map pair, `buffer_size - 4` for a free entry) and
    /// the `-1` terminator moves into a fresh second block. 4096 is the size the
    /// plan review calls out: the last free entry then occupies the final
    /// payload byte of the block.
    #[test]
    fn exactly_full_chain_blocks() {
        for buffer_size in BUFFER_SIZES {
            // Map: entries_per_block pairs fill block 0 to its last byte.
            let pairs_count = map_entries_per_block(buffer_size);
            let map_path = temp_path("full-map");
            cleanup(&map_path);
            let pairs: Vec<(i32, i32)> = (0..pairs_count as i32)
                .map(|index| (index, index))
                .collect();
            let layout = write_vf(
                &map_path,
                &VfSpec::new(1, 2)
                    .with_buffer_size(buffer_size)
                    .with_original_count(pairs_count as i32)
                    .with_map(&pairs),
            );
            assert_eq!(
                layout.map_blocks.len(),
                2,
                "an exactly full map block at {} needs one extra block for the \
                 terminator: {:?}",
                buffer_size,
                layout.map_blocks
            );

            let mut h = VersionHandler::open(&[map_path.clone()], 2, 2, 1).unwrap();
            let last = pairs_count as i32 - 1;
            assert_eq!(
                h.get_old_buffer(last, None).unwrap(),
                OldBuffer::Found {
                    id: last,
                    size: buffer_size
                }
            );
            let map = h.forward_mod_map();
            assert_eq!(map.len(), pairs_count.div_ceil(8));
            assert!(map.iter().all(|&byte| byte == 0xff));
            h.close().unwrap();
            cleanup(&map_path);

            // Free: entries_per_block entries fill block 0 to its last byte.
            let free_count = free_entries_per_block(buffer_size);
            let free_path = temp_path("full-free");
            cleanup(&free_path);
            let free: Vec<i32> = (0..free_count as i32).collect();
            let layout = write_vf(
                &free_path,
                &VfSpec::new(3, 4)
                    .with_buffer_size(buffer_size)
                    .with_original_count(free_count as i32)
                    .with_free(&free),
            );
            assert_eq!(
                layout.free_blocks.len(),
                2,
                "an exactly full free block at {} needs one extra block for the \
                 terminator: {:?}",
                buffer_size,
                layout.free_blocks
            );

            let mut h = VersionHandler::open(&[free_path.clone()], 4, 2, 1).unwrap();
            let indexes = h.free_indexes();
            assert_eq!(indexes.len(), free_count);
            assert_eq!(indexes.first(), Some(&0));
            assert_eq!(indexes.last(), Some(&(free_count as i32 - 1)));
            // The entry on the last payload byte is served, the next index is not.
            assert_eq!(
                h.get_old_buffer(free_count as i32 - 1, None).unwrap(),
                OldBuffer::Empty
            );
            assert_eq!(
                h.get_old_buffer(free_count as i32, None).unwrap(),
                OldBuffer::Missing
            );
            h.close().unwrap();
            cleanup(&free_path);
        }
    }

    #[test]
    fn forward_mod_map_bits() {
        let path = temp_path("modmap");
        cleanup(&path);
        // original_count=10 keeps the map at two bytes; index 12 is out of range.
        let spec = VfSpec::new(1, 2).with_map(&[(0, 1), (5, 2), (12, 3)]);
        write_vf(&path, &spec);
        let mut h = VersionHandler::open(&[path.clone()], 2, 2, 1).unwrap();
        assert_eq!(h.forward_mod_map(), vec![0x21, 0xfc]);
        h.close().unwrap();
        cleanup(&path);

        // A count that is a multiple of eight has no excess high bits.
        let aligned = temp_path("modmap-aligned");
        cleanup(&aligned);
        write_vf(&aligned, &VfSpec::new(3, 4).with_original_count(16));
        let mut h = VersionHandler::open(&[aligned.clone()], 4, 2, 1).unwrap();
        assert_eq!(h.forward_mod_map(), vec![0x00, 0x00]);
        h.close().unwrap();
        cleanup(&aligned);
    }

    #[test]
    fn corrupt_cases() {
        let original_id = 0x0a0a_0b0b_0c0c_0d0d;
        let target_id = 0x0e0e_0f0f_1010_1111;

        // Missing magic: every parameter is gone.
        let missing = temp_path("corrupt-magic");
        cleanup(&missing);
        write_vf(&missing, &VfSpec::new(original_id, target_id));
        edit(&missing, |file| file.clear_params());
        let h = VersionHandler::open(&[missing.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::CorruptFile);
        assert_eq!(h.to_string(), "Corrupt version file");
        cleanup(&missing);

        // Wrong magic value.
        let wrong = temp_path("corrupt-magic-value");
        cleanup(&wrong);
        write_vf(&wrong, &VfSpec::new(original_id, target_id));
        edit(&wrong, |file| {
            file.set_param("~VF.VersionFile", 0x1234_5678).unwrap();
        });
        let h = VersionHandler::open(&[wrong.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::CorruptFile);
        cleanup(&wrong);

        // Empty map block at the head of the chain.
        let empty_map = temp_path("corrupt-map-head");
        cleanup(&empty_map);
        let layout = write_vf(
            &empty_map,
            &VfSpec::new(original_id, target_id).with_map(&[(3, 30)]),
        );
        edit(&empty_map, |file| {
            file.put_buffer(layout.map_index, -1, true, None).unwrap();
        });
        let h = VersionHandler::open(&[empty_map.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::BadBufferMap);
        assert_eq!(h.to_string(), "Version file is corrupt - bad buffer map");
        cleanup(&empty_map);

        // Empty map block in the middle of a multi-block chain.
        let deep_map = temp_path("corrupt-map-chain");
        cleanup(&deep_map);
        let pairs: Vec<(i32, i32)> = (0..600).map(|index| (index, index)).collect();
        let layout = write_vf(
            &deep_map,
            &VfSpec::new(original_id, target_id)
                .with_original_count(600)
                .with_map(&pairs),
        );
        let second_map_block = layout.map_blocks[1];
        edit(&deep_map, |file| {
            file.put_buffer(second_map_block, -1, true, None).unwrap();
        });
        let h = VersionHandler::open(&[deep_map.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::BadBufferMap);
        cleanup(&deep_map);

        // Empty free block at the head of the chain.
        let empty_free = temp_path("corrupt-free-head");
        cleanup(&empty_free);
        let layout = write_vf(
            &empty_free,
            &VfSpec::new(original_id, target_id).with_free(&[1, 9]),
        );
        edit(&empty_free, |file| {
            file.put_buffer(layout.free_index, -1, true, None).unwrap();
        });
        let h = VersionHandler::open(&[empty_free.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::BadFreeList);
        assert_eq!(h.to_string(), "Version file is corrupt - bad free list");
        cleanup(&empty_free);

        // Empty free block in the middle of a multi-block chain.
        let deep_free = temp_path("corrupt-free-chain");
        cleanup(&deep_free);
        let free: Vec<i32> = (0..1200).rev().collect();
        let layout = write_vf(
            &deep_free,
            &VfSpec::new(original_id, target_id)
                .with_original_count(1200)
                .with_free(&free),
        );
        let second_free_block = layout.free_blocks[1];
        edit(&deep_free, |file| {
            file.put_buffer(second_free_block, -1, true, None).unwrap();
        });
        let h = VersionHandler::open(&[deep_free.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::BadFreeList);
        cleanup(&deep_free);

        // Declared free-list size is larger than the stored list.
        let free_too_large = temp_path("corrupt-free-large");
        cleanup(&free_too_large);
        write_vf(
            &free_too_large,
            &VfSpec::new(original_id, target_id).with_free(&[1, 9]),
        );
        edit(&free_too_large, |file| {
            file.set_param("~VF.FreeListSize", 3).unwrap();
        });
        let h = VersionHandler::open(&[free_too_large.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::BadFreeList);
        cleanup(&free_too_large);

        // Declared free-list size is smaller than the stored list.
        let free_too_small = temp_path("corrupt-free-small");
        cleanup(&free_too_small);
        write_vf(
            &free_too_small,
            &VfSpec::new(original_id, target_id).with_free(&[1, 9]),
        );
        edit(&free_too_small, |file| {
            file.set_param("~VF.FreeListSize", 1).unwrap();
        });
        let h = VersionHandler::open(&[free_too_small.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::BadFreeList);
        cleanup(&free_too_small);

        // Chain link broken: the second file names a different original id.
        let link_first = temp_path("corrupt-link-1");
        let link_second = temp_path("corrupt-link-2");
        cleanup(&link_first);
        cleanup(&link_second);
        write_vf(
            &link_first,
            &VfSpec::new(original_id, 0x2222_3333_4444_5555),
        );
        write_vf(&link_second, &VfSpec::new(0x6666_7777_8888_9999, target_id));
        let h = VersionHandler::open(&[link_first.clone(), link_second.clone()], target_id, 3, 1)
            .unwrap_err();
        assert_eq!(h, VersionError::WrongFileId);
        assert_eq!(h.to_string(), "Incorrect version file - wrong file ID");
        cleanup(&link_first);
        cleanup(&link_second);

        // The final target id does not match the buffer file the handler serves.
        let wrong_target = temp_path("corrupt-target");
        cleanup(&wrong_target);
        write_vf(
            &wrong_target,
            &VfSpec::new(original_id, 0x0aaa_bbbb_cccc_dddd),
        );
        let h = VersionHandler::open(&[wrong_target.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(h, VersionError::WrongFileId);
        cleanup(&wrong_target);
    }

    /// A chain that points back at itself must be rejected, not walked forever.
    ///
    /// `VersionFile`'s writer never emits such chains and Java's
    /// `readBufferMap`/`readFreeIndexList` have no bound, so this is a
    /// defensive read-side limit for corrupt inputs only.
    #[test]
    fn cyclic_map_and_free_are_rejected() {
        let original_id = 0x0b0b_0c0c_0d0d_0e0e;
        let target_id = 0x0f0f_1010_1111_1212;

        // Map: the single map block links to itself and its one pair is
        // followed by zero entries instead of the `-1` terminator.
        let map_path = temp_path("cyclic-map");
        cleanup(&map_path);
        let layout = write_vf(
            &map_path,
            &VfSpec::new(original_id, target_id).with_map(&[(3, 30)]),
        );
        let map_head = layout.map_index;
        let map_terminator = FIRST_ENTRY_OFFSET + MAP_ENTRY_SIZE as usize;
        edit(&map_path, |file| {
            patch_chain_block(file, map_head, map_head, map_terminator);
        });
        let err = VersionHandler::open(&[map_path.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(err, VersionError::BadBufferMap);
        cleanup(&map_path);

        // Free: same self-loop. The declared size is far above the two stored
        // entries, so the size check alone would keep the walk busy for a long
        // time; the cycle has to be detected.
        let free_path = temp_path("cyclic-free");
        cleanup(&free_path);
        let layout = write_vf(
            &free_path,
            &VfSpec::new(original_id, target_id).with_free(&[1, 9]),
        );
        let free_head = layout.free_index;
        let free_terminator = FIRST_ENTRY_OFFSET + 2 * FREE_LIST_ENTRY_SIZE as usize;
        edit(&free_path, |file| {
            patch_chain_block(file, free_head, free_head, free_terminator);
            file.set_param("~VF.FreeListSize", 1_000_000).unwrap();
        });
        let err = VersionHandler::open(&[free_path.clone()], target_id, 2, 1).unwrap_err();
        assert_eq!(err, VersionError::BadFreeList);
        cleanup(&free_path);
    }

    /// `target_ver <= orig_ver` is a caller error, reported as `IllegalArg`
    /// (Task 2 maps it to `GN_E_ILLEGAL_ARG`), never as a file problem.
    #[test]
    fn open_rejects_bad_version_range() {
        let path = temp_path("bad-range");
        cleanup(&path);
        write_vf(&path, &VfSpec::new(1, 2));

        // Zero-length range: `target_ver == orig_ver`.
        let err = VersionHandler::open(&[path.clone()], 2, 2, 2).unwrap_err();
        assert!(matches!(err, VersionError::IllegalArg(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Illegal version range: 1 version file(s) for versions 2..2"
        );

        // Reversed range: `target_ver < orig_ver`.
        let err = VersionHandler::open(&[path.clone()], 2, 1, 2).unwrap_err();
        assert!(matches!(err, VersionError::IllegalArg(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Illegal version range: 1 version file(s) for versions 2..1"
        );
        cleanup(&path);
    }

    /// The path count must be exactly `target_ver - orig_ver`.
    #[test]
    fn open_rejects_path_count_mismatch() {
        let path = temp_path("count-mismatch");
        cleanup(&path);
        write_vf(&path, &VfSpec::new(1, 2));

        // Too few paths for a two-version range.
        let err = VersionHandler::open(&[path.clone()], 2, 3, 1).unwrap_err();
        assert!(matches!(err, VersionError::IllegalArg(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Illegal version range: 1 version file(s) for versions 1..3"
        );

        // Too many paths. One of them does not exist, so `IllegalArg` also
        // proves the count check runs before any version file is opened.
        let absent = temp_path("count-mismatch-absent");
        cleanup(&absent);
        let err = VersionHandler::open(&[absent.clone(), path.clone()], 2, 2, 1).unwrap_err();
        assert!(matches!(err, VersionError::IllegalArg(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Illegal version range: 2 version file(s) for versions 1..2"
        );
        assert!(
            !absent.exists(),
            "no version file is opened before the check"
        );

        // No paths at all.
        let err = VersionHandler::open(&[], 2, 2, 1).unwrap_err();
        assert!(matches!(err, VersionError::IllegalArg(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Illegal version range: 0 version file(s) for versions 1..2"
        );
        cleanup(&path);
    }

    /// The Java texts are verbatim: Task 2 copies `Display` into its last-error
    /// text, so these strings are a contract.
    #[test]
    fn error_display_strings_are_verbatim() {
        assert_eq!(
            VersionError::CorruptFile.to_string(),
            "Corrupt version file"
        );
        assert_eq!(
            VersionError::BadBufferMap.to_string(),
            "Version file is corrupt - bad buffer map"
        );
        assert_eq!(
            VersionError::BadFreeList.to_string(),
            "Version file is corrupt - bad free list"
        );
        assert_eq!(
            VersionError::WrongFileId.to_string(),
            "Incorrect version file - wrong file ID"
        );
        assert_eq!(VersionError::Closed.to_string(), "Version file is closed");
        let missing = PathBuf::from("no-such-dir").join("x.ver.1.gbf");
        assert_eq!(
            VersionError::FileNotFound(missing.clone()).to_string(),
            missing.display().to_string()
        );
    }

    #[test]
    fn lifecycle() {
        let path = temp_path("lifecycle");
        cleanup(&path);
        write_vf(&path, &VfSpec::new(1, 2).with_map(&[(3, 30)]));

        let mut h = VersionHandler::open(&[path.clone()], 2, 2, 1).unwrap();
        assert_eq!(
            h.get_old_buffer(3, None).unwrap(),
            OldBuffer::Found { id: 30, size: 1024 }
        );
        h.close().unwrap();
        let err = h.get_old_buffer(3, None).unwrap_err();
        assert_eq!(err, VersionError::Closed);
        assert_eq!(err.to_string(), "Version file is closed");
        assert_eq!(h.get_old_buffer(1, None), Err(VersionError::Closed));
        h.close().unwrap(); // idempotent
        cleanup(&path);
    }

    #[test]
    fn missing_path() {
        let path = temp_path("missing");
        cleanup(&path);
        let err = VersionHandler::open(&[path.clone()], 7, 2, 1).unwrap_err();
        assert_eq!(err, VersionError::FileNotFound(path.clone()));
        assert_eq!(err.to_string(), path.display().to_string());
        assert!(!path.exists());
    }
}
