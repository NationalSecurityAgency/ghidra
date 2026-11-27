//! Java `ChangeMap` parity and the B1 modification-map file.

use std::fmt;
use std::path::{Path, PathBuf};

use super::bfile::BufferFile;
use super::bmgr::{Bm, BmError, BmErrorKind};
use super::chained::ChainedBuffer;
use super::gbf::GbfError;

/// `ChangeMapFile.MAGIC_NUMBER` (`ChangeMapFile.java:34`).
pub const CHANGEMAP_MAGIC: i32 = 0x73D9_A3BC;
/// `ChangeMapFile.CACHE_SIZE` (`ChangeMapFile.java:35`).
pub const CHANGEMAP_CACHE_SIZE: i64 = 64 * 1024;
/// `BufferMgr.DEFAULT_BUFFER_SIZE` used by `ChangeMapFile.java:72`.
pub const CHANGEMAP_BUFFER_SIZE: i32 = 16384;

/// Exact Java modification-map parameter keys (`ChangeMapFile.java:39-44`).
pub const CHANGEMAP_MAGIC_PARM: &str = "~MF.ModMapFile";
pub const CHANGEMAP_BUFFER_ID_PARM: &str = "~MF.BufferId";
pub const CHANGEMAP_TARGET_ID_HI_PARM: &str = "~MF.TargetIdHi";
pub const CHANGEMAP_TARGET_ID_LOW_PARM: &str = "~MF.TargetIdLow";
pub const CHANGEMAP_INDEX_CNT_PARM: &str = "~MF.IndexCnt";
pub const CHANGEMAP_INITIAL_VERSION_PARM: &str = "~MF.InitialVersion";

/// Scalar target-file facts supplied by the Java facade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetInfo {
    pub file_id: i64,
    pub index_count: i32,
    pub version: i32,
}

/// Change-map errors with the ABI categories used by the Java facade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmErrorKind {
    Io,
    IllegalArg,
    NoSuchElement,
    IllegalState,
    Closed,
    Cancelled,
}

/// Change-map error carrying the exact Java-parity message.
#[derive(Debug, Clone)]
pub struct CmError {
    kind: CmErrorKind,
    message: String,
}

impl CmError {
    fn new(kind: CmErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub const fn kind(&self) -> CmErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for CmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<BmError> for CmError {
    fn from(error: BmError) -> Self {
        let kind = match error.kind() {
            BmErrorKind::Io => CmErrorKind::Io,
            BmErrorKind::IllegalArg => CmErrorKind::IllegalArg,
            BmErrorKind::IllegalState | BmErrorKind::Unsupported => CmErrorKind::IllegalState,
            BmErrorKind::Closed => CmErrorKind::Closed,
            BmErrorKind::Cancelled => CmErrorKind::Cancelled,
        };
        Self::new(kind, error.message())
    }
}

impl From<GbfError> for CmError {
    fn from(error: GbfError) -> Self {
        Self::from(BmError::from(error))
    }
}

fn required_param(file: &BufferFile, path: &Path, name: &str) -> Result<i32, CmError> {
    file.get_param(name).ok_or_else(|| {
        CmError::new(
            CmErrorKind::NoSuchElement,
            format!(
                "Required modification map paramater ({}) not found: {}",
                name,
                path.display()
            ),
        )
    })
}

fn target_id(hi: i32, low: i32) -> i64 {
    ((hi as i64) << 32) | (low as u32 as i64)
}

fn validate_existing(path: &Path, expected_target: i64) -> Result<(), CmError> {
    let file = BufferFile::open(path, true)?;
    if required_param(&file, path, CHANGEMAP_MAGIC_PARM)? != CHANGEMAP_MAGIC {
        return Err(CmError::new(
            CmErrorKind::Io,
            format!("Bad modification map file: {}", path.display()),
        ));
    }
    let hi = required_param(&file, path, CHANGEMAP_TARGET_ID_HI_PARM)?;
    let low = required_param(&file, path, CHANGEMAP_TARGET_ID_LOW_PARM)?;
    if target_id(hi, low) != expected_target {
        return Err(CmError::new(
            CmErrorKind::Io,
            format!(
                "Modification map file does not correspond to target: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Native `ChangeMapFile` (`ChangeMapFile.java:32-286`).
pub struct ChangeMapFile {
    container: Bm,
    chained: ChainedBuffer,
    index_cnt: i64,
    read_only: bool,
    file: PathBuf,
    closed: bool,
}

impl fmt::Debug for ChangeMapFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeMapFile")
            .field("file", &self.file)
            .field("index_cnt", &self.index_cnt)
            .field("read_only", &self.read_only)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl ChangeMapFile {
    /// Write constructor: create a new map or update an existing one.
    pub fn create(file: &Path, old: &TargetInfo, new: &TargetInfo) -> Result<Self, CmError> {
        if file.exists() {
            validate_existing(file, old.file_id)?;
            let mut container =
                Bm::open(Some(file), CHANGEMAP_BUFFER_SIZE, CHANGEMAP_CACHE_SIZE, 1)?;
            let index_cnt = i64::from(
                container
                    .get_parameter(CHANGEMAP_INDEX_CNT_PARM)
                    .ok_or_else(|| {
                        CmError::new(
                            CmErrorKind::NoSuchElement,
                            format!(
                                "Required modification map paramater ({}) not found: {}",
                                CHANGEMAP_INDEX_CNT_PARM,
                                file.display()
                            ),
                        )
                    })?,
            );
            if i64::from(new.index_count) < index_cnt {
                return Err(CmError::new(CmErrorKind::IllegalState, ""));
            }
            let id = container
                .get_parameter(CHANGEMAP_BUFFER_ID_PARM)
                .ok_or_else(|| {
                    CmError::new(
                        CmErrorKind::NoSuchElement,
                        format!(
                            "Required modification map paramater ({}) not found: {}",
                            CHANGEMAP_BUFFER_ID_PARM,
                            file.display()
                        ),
                    )
                })?;
            let chained = ChainedBuffer::open(&mut container, id)?;
            container.set_parameter(CHANGEMAP_TARGET_ID_HI_PARM, (new.file_id >> 32) as i32)?;
            container.set_parameter(CHANGEMAP_TARGET_ID_LOW_PARM, (new.file_id as u32) as i32)?;
            Ok(Self {
                container,
                chained,
                index_cnt,
                read_only: false,
                file: file.to_path_buf(),
                closed: false,
            })
        } else {
            let index_cnt = i64::from(old.index_count);
            let mut container = Bm::open(None, CHANGEMAP_BUFFER_SIZE, CHANGEMAP_CACHE_SIZE, 1)?;
            container.set_parameter(CHANGEMAP_MAGIC_PARM, CHANGEMAP_MAGIC)?;
            container.set_parameter(CHANGEMAP_INITIAL_VERSION_PARM, old.version)?;
            container.set_parameter(CHANGEMAP_INDEX_CNT_PARM, old.index_count)?;

            // Java integer division truncates toward zero. The expression is
            // deliberately kept in i64 so index_cnt == 0 produces one byte,
            // exactly like ChangeMapFile.java:79.
            let size = ((index_cnt - 1) / 8) + 1;
            let mut chained = ChainedBuffer::new(size as i32, &mut container)?;
            container.set_parameter(CHANGEMAP_BUFFER_ID_PARM, chained.get_id())?;

            let last_byte_offset = (index_cnt - 1) / 8;
            let mut last_byte = 0u8;
            let mut index = index_cnt;
            while index % 8 != 0 {
                last_byte |= 1u8 << (index % 8) as u32;
                index += 1;
            }
            chained.put_byte(&mut container, last_byte_offset as i32, last_byte)?;

            container.set_parameter(CHANGEMAP_TARGET_ID_HI_PARM, (new.file_id >> 32) as i32)?;
            container.set_parameter(CHANGEMAP_TARGET_ID_LOW_PARM, (new.file_id as u32) as i32)?;
            Ok(Self {
                container,
                chained,
                index_cnt,
                read_only: false,
                file: file.to_path_buf(),
                closed: false,
            })
        }
    }

    /// Read-only constructor with the same target checks as Java.
    pub fn open_read(file: &Path, target: &TargetInfo) -> Result<Self, CmError> {
        validate_existing(file, target.file_id)?;
        let mut container = Bm::open(Some(file), CHANGEMAP_BUFFER_SIZE, CHANGEMAP_CACHE_SIZE, 1)?;
        let index_cnt = i64::from(
            container
                .get_parameter(CHANGEMAP_INDEX_CNT_PARM)
                .ok_or_else(|| {
                    CmError::new(
                        CmErrorKind::NoSuchElement,
                        format!(
                            "Required modification map paramater ({}) not found: {}",
                            CHANGEMAP_INDEX_CNT_PARM,
                            file.display()
                        ),
                    )
                })?,
        );
        if i64::from(target.index_count) < index_cnt {
            return Err(CmError::new(CmErrorKind::IllegalState, ""));
        }
        let id = container
            .get_parameter(CHANGEMAP_BUFFER_ID_PARM)
            .ok_or_else(|| {
                CmError::new(
                    CmErrorKind::NoSuchElement,
                    format!(
                        "Required modification map paramater ({}) not found: {}",
                        CHANGEMAP_BUFFER_ID_PARM,
                        file.display()
                    ),
                )
            })?;
        let chained = ChainedBuffer::open(&mut container, id)?;
        Ok(Self {
            container,
            chained,
            index_cnt,
            read_only: true,
            file: file.to_path_buf(),
            closed: false,
        })
    }

    /// Set the explicit header parameter order supplied by the Java facade.
    ///
    /// The order is the Java `Hashtable.keys()` enumeration order. Rust never
    /// derives it. This may be called after either constructor and must be
    /// called before close/save for a writable map.
    pub fn set_param_order(&mut self, names: &[&str]) -> Result<(), CmError> {
        if self.closed {
            return Err(CmError::new(CmErrorKind::Closed, "change map is closed"));
        }
        self.container.set_parameter_order(names)?;
        Ok(())
    }

    /// `bufferChanged(index, empty)` (`ChangeMapFile.java:258-275`).
    pub fn buffer_changed(&mut self, index: i64, empty: bool) -> Result<(), CmError> {
        if self.closed {
            return Err(CmError::new(CmErrorKind::Closed, "change map is closed"));
        }
        if index >= self.index_cnt {
            return Ok(());
        }
        let index = i32::try_from(index)
            .map_err(|_| CmError::new(CmErrorKind::IllegalArg, "index out of range"))?;
        let byte_offset = index / 8;
        let bit_mask = 1i32 << ((index % 8) as u32 & 0x1f);
        let current = i32::from(self.chained.get_byte(&mut self.container, byte_offset)?);
        let updated = if empty {
            current & !bit_mask
        } else {
            current | bit_mask
        };
        self.chained
            .put_byte(&mut self.container, byte_offset, updated as u8)?;
        Ok(())
    }

    /// `getModData()` (`ChangeMapFile.java:282-284`).
    pub fn get_mod_data(&mut self) -> Result<Vec<u8>, CmError> {
        if self.closed {
            return Err(CmError::new(CmErrorKind::Closed, "change map is closed"));
        }
        Ok(self
            .chained
            .get(&mut self.container, 0, self.chained.length())?)
    }

    /// `isValidFor(targetFile)` (`ChangeMapFile.java:197-201`).
    ///
    /// The Java method returns a plain boolean. Missing parameters or a closed
    /// map are reported as `false`; the FFI uses [`Self::try_is_valid_for`] so it
    /// can preserve the corresponding ABI error code.
    pub fn is_valid_for(&self, target: &TargetInfo) -> bool {
        self.try_is_valid_for(target).unwrap_or(false)
    }

    /// Fallible form used by the FFI error mapping.
    pub fn try_is_valid_for(&self, target: &TargetInfo) -> Result<bool, CmError> {
        if self.closed {
            return Err(CmError::new(CmErrorKind::Closed, "change map is closed"));
        }
        let hi = self.container.get_parameter(CHANGEMAP_TARGET_ID_HI_PARM);
        let low = self.container.get_parameter(CHANGEMAP_TARGET_ID_LOW_PARM);
        match (hi, low) {
            (Some(hi), Some(low)) => Ok(target_id(hi, low) == target.file_id),
            _ => Err(CmError::new(
                CmErrorKind::NoSuchElement,
                format!(
                    "Required modification map paramater ({}) not found: {}",
                    if hi.is_none() {
                        CHANGEMAP_TARGET_ID_HI_PARM
                    } else {
                        CHANGEMAP_TARGET_ID_LOW_PARM
                    },
                    self.file.display()
                ),
            )),
        }
    }

    /// Close without a cancellation callback.
    pub fn close(&mut self) -> Result<(), CmError> {
        self.close_with_cancel(&|| false)
    }

    /// `close()` tmp+rename dance (`ChangeMapFile.java:219-251`).
    ///
    /// Cancellation is deliberately swallowed, as in Java. The temporary file
    /// is removed and the handle is closed on every failure path.
    pub fn close_with_cancel(&mut self, cancel: &dyn Fn() -> bool) -> Result<(), CmError> {
        if self.closed {
            return Err(CmError::new(CmErrorKind::Closed, "change map is closed"));
        }
        if self.read_only {
            self.container.dispose();
            self.closed = true;
            return Ok(());
        }

        let mut tmp_name = self.file.file_name().unwrap_or_default().to_os_string();
        tmp_name.push(".tmp");
        let tmp = self.file.with_file_name(tmp_name);
        // Java's `new LocalBufferFile(tmpFile, bufferSize)` rejects any existing
        // path before saveAs starts. Leave that stale file untouched, just as
        // ChangeMapFile.close's finally block does when mapFile is still null.
        if tmp.exists() {
            self.container.dispose();
            self.closed = true;
            return Err(CmError::new(
                CmErrorKind::Io,
                format!("File {} already exists", tmp.display()),
            ));
        }
        let result = self.container.save_as(&tmp, cancel);
        match result {
            Ok(()) => {
                self.container.dispose();
                self.closed = true;
                let _ = std::fs::remove_file(&self.file);
                if let Err(_error) = std::fs::rename(&tmp, &self.file) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(CmError::new(
                        CmErrorKind::Io,
                        format!("Failed to update file: {}", self.file.display()),
                    ));
                }
                Ok(())
            }
            Err(error) => {
                let _ = std::fs::remove_file(&tmp);
                self.container.dispose();
                self.closed = true;
                if error.kind() == BmErrorKind::Cancelled {
                    Ok(())
                } else {
                    Err(error.into())
                }
            }
        }
    }

    /// Abort publication and dispose the buffer manager (`ChangeMapFile.java:209-214`).
    pub fn abort(&mut self) {
        if !self.closed {
            self.container.dispose();
            self.closed = true;
        }
    }
}

impl Drop for ChangeMapFile {
    fn drop(&mut self) {
        if !self.closed {
            self.container.dispose();
            self.closed = true;
        }
    }
}

/// In-memory modification bitmap.
///
/// Bit zero is the least-significant bit of the first byte. `None` represents
/// Java's null `mapData`; indexes beyond the bitmap are conservatively treated
/// as changed so newly appended database buffers are never skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeMap {
    map_data: Option<Vec<u8>>,
    max_index: i64,
}

/// Divide by eight with Java's truncation toward zero.
fn java_byte_offset(index: i64) -> i64 {
    let magnitude = index.unsigned_abs() / 8;
    if index < 0 {
        -(magnitude as i64)
    } else {
        magnitude as i64
    }
}

/// Compute Java's five-bit-masked shift mask without narrowing before a read.
fn java_bit_mask(index: i64) -> i32 {
    1i32 << ((index % 8) as u32 & 0x1f)
}

impl ChangeMap {
    /// Construct a map from optional bitmap bytes (`ChangeMap.java:33-36`).
    pub fn new(map_data: Option<Vec<u8>>) -> Self {
        let max_index = map_data
            .as_ref()
            .map_or(-1, |data| data.len() as i64 * 8 - 1);
        Self {
            map_data,
            max_index,
        }
    }

    /// Borrow the underlying bitmap (`ChangeMap.java:42-44`).
    pub fn get_data(&self) -> Option<&[u8]> {
        self.map_data.as_deref()
    }

    /// Returns true when `index` is changed or lies beyond this map.
    ///
    /// Java integer division truncates toward zero, and Java masks shift
    /// distances to five bits. In particular, index `-1` addresses byte zero's
    /// high bit; negative byte offsets still panic as out-of-bounds accesses.
    pub fn has_changed(&self, index: i64) -> bool {
        let Some(data) = self.map_data.as_deref() else {
            return true;
        };
        if index > self.max_index {
            return true;
        }
        let byte_offset = java_byte_offset(index);
        let byte = data[byte_offset as usize];
        i32::from(byte as i8) & java_bit_mask(index) != 0
    }

    /// Returns true when `index` does not exceed the bitmap's maximum index.
    pub fn contains_index(&self, index: i64) -> bool {
        index <= self.max_index
    }

    /// OR `other` into this map over the shorter of the two lengths.
    pub fn add_change_map_data(&mut self, other: &[u8]) {
        let Some(data) = self.map_data.as_mut() else {
            return;
        };
        let limit = data.len().min(other.len());
        for (target, source) in data.iter_mut().zip(other.iter()).take(limit) {
            *target |= source;
        }
    }

    /// Set the supplied indexes, ignoring indexes beyond the map.
    pub fn set_changed_indexes(&mut self, indexes: &[i32]) {
        let Some(data) = self.map_data.as_mut() else {
            return;
        };
        for &index in indexes {
            if i64::from(index) > self.max_index {
                continue;
            }
            let byte_offset = java_byte_offset(i64::from(index));
            let byte = &mut data[byte_offset as usize];
            *byte = (i32::from(*byte as i8) | java_bit_mask(i64::from(index))) as u8;
        }
    }

    /// Clear the supplied indexes, ignoring indexes beyond the map.
    pub fn set_unchanged_indexes(&mut self, indexes: &[i32]) {
        let Some(data) = self.map_data.as_mut() else {
            return;
        };
        for &index in indexes {
            if i64::from(index) > self.max_index {
                continue;
            }
            let byte_offset = java_byte_offset(i64::from(index));
            let byte = &mut data[byte_offset as usize];
            *byte = (i32::from(*byte as i8) & !java_bit_mask(i64::from(index))) as u8;
        }
    }
}

#[test]
fn bitmap_bits_are_lsb_first() {
    let map = ChangeMap::new(Some(vec![0b1000_0001]));

    assert_eq!(map.get_data(), Some([0b1000_0001].as_slice()));
    for index in 0..8 {
        assert_eq!(map.has_changed(index), index == 0 || index == 7);
        assert!(map.contains_index(index));
    }
    assert!(!map.contains_index(8));
}

#[test]
fn absent_and_out_of_range_indexes_are_changed() {
    let absent = ChangeMap::new(None);
    assert_eq!(absent.get_data(), None);
    assert!(!absent.contains_index(0));
    assert!(absent.has_changed(0));
    assert!(absent.has_changed(i64::MAX));

    let empty = ChangeMap::new(Some(Vec::new()));
    assert!(!empty.contains_index(0));
    assert!(empty.has_changed(0));

    let map = ChangeMap::new(Some(vec![0]));
    assert!(map.has_changed(8));
    assert!(map.has_changed(100));
}

#[test]
fn adding_map_data_ors_the_minimum_length() {
    let mut shorter_other = ChangeMap::new(Some(vec![0xf0, 0x0f, 0x55]));
    shorter_other.add_change_map_data(&[0x81, 0x80]);
    assert_eq!(
        shorter_other.get_data(),
        Some([0xf1, 0x8f, 0x55].as_slice())
    );

    let mut longer_other = ChangeMap::new(Some(vec![0x10, 0x20]));
    longer_other.add_change_map_data(&[0x01, 0x82, 0xff]);
    assert_eq!(longer_other.get_data(), Some([0x11, 0xa2].as_slice()));

    let mut unchanged = ChangeMap::new(Some(vec![0xaa]));
    unchanged.add_change_map_data(&[]);
    assert_eq!(unchanged.get_data(), Some([0xaa].as_slice()));
}

#[test]
fn changed_and_unchanged_indexes_skip_out_of_range() {
    let mut map = ChangeMap::new(Some(vec![0x55, 0x00]));
    map.set_changed_indexes(&[0, 1, 7, 8, 8, 15, 16, 100]);
    assert_eq!(map.get_data(), Some([0xd7, 0x81].as_slice()));

    map.set_unchanged_indexes(&[0, 7, 8, 9, 15, 16, 100]);
    assert_eq!(map.get_data(), Some([0x56, 0x00].as_slice()));
}

#[test]
fn negative_one_has_changed_matches_java() {
    assert_eq!(java_byte_offset(-1), 0);
    assert_eq!(java_bit_mask(-1), 1i32 << 31);
    let map = ChangeMap::new(Some(vec![0x80]));

    assert!(map.contains_index(-1));
    assert!(map.has_changed(-1));
    assert!(!ChangeMap::new(Some(vec![0x00])).has_changed(-1));
}

#[test]
fn negative_indexes_set_changed_matches_java() {
    let mut map = ChangeMap::new(Some(vec![0x80]));
    map.set_changed_indexes(&[-1]);
    assert_eq!(map.get_data(), Some([0x80].as_slice()));
    assert!(map.has_changed(-1));

    let mut clear_bit = ChangeMap::new(Some(vec![0x00]));
    clear_bit.set_changed_indexes(&[-1]);
    assert_eq!(clear_bit.get_data(), Some([0x00].as_slice()));
}

#[test]
fn negative_indexes_set_unchanged_matches_java() {
    let mut map = ChangeMap::new(Some(vec![0x80]));
    map.set_unchanged_indexes(&[-1]);
    assert_eq!(map.get_data(), Some([0x80].as_slice()));
    assert!(map.has_changed(-1));

    let mut all_bits = ChangeMap::new(Some(vec![0xff]));
    all_bits.set_unchanged_indexes(&[-1]);
    assert_eq!(all_bits.get_data(), Some([0xff].as_slice()));
}

#[test]
#[should_panic]
fn negative_byte_offset_panics_like_java_array_access() {
    ChangeMap::new(Some(vec![0x00])).has_changed(-8);
}

#[test]
fn empty_map_ignores_index_updates() {
    let mut map = ChangeMap::new(Some(Vec::new()));
    map.set_changed_indexes(&[0, 7]);
    map.set_unchanged_indexes(&[0, 7]);
    assert_eq!(map.get_data(), Some([].as_slice()));
}

#[cfg(test)]
mod file_tests {
    use super::*;
    use crate::db::bfile::BufferFile;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_path(tag: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gn_changemap_{}_{}_{}_{}.gbf",
            tag,
            std::process::id(),
            nanos,
            n
        ))
    }

    fn target(id: i64, index_count: i32) -> TargetInfo {
        TargetInfo {
            file_id: id,
            index_count,
            version: 0,
        }
    }

    fn read_param(path: &Path, name: &str) -> Option<i32> {
        let file = BufferFile::open(path, true).expect("open map");
        file.get_param(name)
    }

    fn param_names(path: &Path) -> Vec<String> {
        let file = BufferFile::open(path, true).expect("open map");
        file.param_names()
    }

    #[test]
    fn create_writes_magic_parameters_and_spare_bits() {
        let path = temp_path("create");
        let mut map =
            ChangeMapFile::create(&path, &target(0x1122_3344_5566_7788, 10), &target(9, 20))
                .expect("create");
        map.set_param_order(&[
            CHANGEMAP_TARGET_ID_HI_PARM,
            CHANGEMAP_INDEX_CNT_PARM,
            CHANGEMAP_INITIAL_VERSION_PARM,
            CHANGEMAP_BUFFER_ID_PARM,
            CHANGEMAP_TARGET_ID_LOW_PARM,
            CHANGEMAP_MAGIC_PARM,
        ])
        .expect("set Java parameter order");

        assert_eq!(map.get_mod_data().expect("data"), vec![0x00, 0xfc]);
        map.buffer_changed(3, false).expect("set");
        map.buffer_changed(4, true).expect("clear");
        map.buffer_changed(10, false).expect("ignore new index");
        assert_eq!(map.get_mod_data().expect("data"), vec![0x08, 0xfc]);
        map.close().expect("close");

        assert!(!path
            .with_file_name(format!(
                "{}.tmp",
                path.file_name().unwrap().to_string_lossy()
            ))
            .exists());
        assert_eq!(
            read_param(&path, CHANGEMAP_MAGIC_PARM),
            Some(CHANGEMAP_MAGIC)
        );
        assert_eq!(read_param(&path, CHANGEMAP_BUFFER_ID_PARM), Some(0));
        assert_eq!(read_param(&path, CHANGEMAP_INDEX_CNT_PARM), Some(10));
        assert_eq!(read_param(&path, CHANGEMAP_TARGET_ID_HI_PARM), Some(0));
        assert_eq!(read_param(&path, CHANGEMAP_TARGET_ID_LOW_PARM), Some(9));
        assert_eq!(
            param_names(&path),
            vec![
                CHANGEMAP_TARGET_ID_HI_PARM,
                CHANGEMAP_INDEX_CNT_PARM,
                CHANGEMAP_INITIAL_VERSION_PARM,
                CHANGEMAP_BUFFER_ID_PARM,
                CHANGEMAP_TARGET_ID_LOW_PARM,
                CHANGEMAP_MAGIC_PARM,
            ]
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn explicit_parameter_order_is_preserved_on_save() {
        let path = temp_path("param_order");
        let mut map = ChangeMapFile::create(&path, &target(1, 8), &target(2, 8)).expect("create");
        let order = [
            CHANGEMAP_TARGET_ID_LOW_PARM,
            CHANGEMAP_MAGIC_PARM,
            CHANGEMAP_BUFFER_ID_PARM,
            CHANGEMAP_TARGET_ID_HI_PARM,
            CHANGEMAP_INITIAL_VERSION_PARM,
            CHANGEMAP_INDEX_CNT_PARM,
        ];
        map.set_param_order(&order).expect("set order");
        map.close().expect("close");

        assert_eq!(param_names(&path), order.map(String::from));

        let mut map = ChangeMapFile::open_read(&path, &target(2, 8)).expect("open read");
        map.set_param_order(&order)
            .expect("set order on read-only handle");
        map.close().expect("close read");
        assert_eq!(
            map.set_param_order(&order)
                .expect_err("closed handle")
                .kind(),
            CmErrorKind::Closed
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn existing_write_updates_target_and_preserves_bitmap() {
        let path = temp_path("update");
        let old = target(0x1234_5678_9abc_def0, 10);
        let mut map = ChangeMapFile::create(&path, &old, &target(1, 10)).expect("create");
        map.buffer_changed(2, false).expect("set");
        map.close().expect("close");

        let mut map =
            ChangeMapFile::create(&path, &target(1, 10), &target(-1i64, 11)).expect("update");
        assert!(map.is_valid_for(&target(-1i64, 11)));
        assert_eq!(map.get_mod_data().expect("data"), vec![0x04, 0xfc]);
        map.buffer_changed(2, true).expect("clear");
        map.close().expect("close");

        assert_eq!(read_param(&path, CHANGEMAP_TARGET_ID_HI_PARM), Some(-1));
        assert_eq!(read_param(&path, CHANGEMAP_TARGET_ID_LOW_PARM), Some(-1));
        let mut map = ChangeMapFile::open_read(&path, &target(-1i64, 11)).expect("open read");
        assert_eq!(map.get_mod_data().expect("data"), vec![0x00, 0xfc]);
        map.close().expect("close read");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn constructors_reject_bad_magic_target_and_missing_parameters() {
        let path = temp_path("bad");
        let mut map = ChangeMapFile::create(&path, &target(7, 8), &target(8, 8)).expect("create");
        map.close().expect("close");

        let err = ChangeMapFile::open_read(&path, &target(9, 8)).expect_err("target mismatch");
        assert_eq!(err.kind(), CmErrorKind::Io);
        assert_eq!(
            err.message(),
            format!(
                "Modification map file does not correspond to target: {}",
                path.display()
            )
        );

        let mut file = BufferFile::open(&path, false).expect("open rw");
        file.set_param(CHANGEMAP_MAGIC_PARM, 0).expect("bad magic");
        file.close().expect("close");
        let err = ChangeMapFile::open_read(&path, &target(8, 8)).expect_err("bad magic");
        assert_eq!(err.kind(), CmErrorKind::Io);
        assert_eq!(
            err.message(),
            format!("Bad modification map file: {}", path.display())
        );

        let mut file = BufferFile::open(&path, false).expect("open rw");
        file.clear_params();
        file.set_param(CHANGEMAP_MAGIC_PARM, CHANGEMAP_MAGIC)
            .expect("magic");
        file.close().expect("close");
        let err = ChangeMapFile::open_read(&path, &target(8, 8)).expect_err("missing target hi");
        assert_eq!(err.kind(), CmErrorKind::NoSuchElement);
        assert_eq!(
            err.message(),
            format!(
                "Required modification map paramater ({}) not found: {}",
                CHANGEMAP_TARGET_ID_HI_PARM,
                path.display()
            )
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn shrinking_target_is_illegal_state_without_a_message() {
        let path = temp_path("shrink");
        let mut map = ChangeMapFile::create(&path, &target(7, 16), &target(8, 16)).expect("create");
        map.close().expect("close");

        let err = ChangeMapFile::create(&path, &target(8, 16), &target(8, 15)).expect_err("shrink");
        assert_eq!(err.kind(), CmErrorKind::IllegalState);
        assert!(err.message().is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn abort_does_not_publish_a_new_or_modified_file() {
        let new_path = temp_path("abort_new");
        let mut map =
            ChangeMapFile::create(&new_path, &target(1, 8), &target(2, 8)).expect("create");
        map.buffer_changed(0, false).expect("set");
        map.abort();
        assert!(!new_path.exists());

        let existing_path = temp_path("abort_existing");
        let mut map =
            ChangeMapFile::create(&existing_path, &target(1, 8), &target(2, 8)).expect("create");
        map.close().expect("close");
        let before = std::fs::read(&existing_path).expect("read before");
        let mut map =
            ChangeMapFile::create(&existing_path, &target(2, 8), &target(3, 8)).expect("update");
        map.buffer_changed(1, false).expect("set");
        map.abort();
        assert_eq!(std::fs::read(&existing_path).expect("read after"), before);
        let _ = std::fs::remove_file(existing_path);
    }

    #[test]
    fn cancelled_close_discards_tmp_and_closes_the_map() {
        let path = temp_path("cancel");
        let mut map = ChangeMapFile::create(&path, &target(1, 8), &target(2, 8)).expect("create");
        map.close_with_cancel(&|| true)
            .expect("cancellation is swallowed");
        assert!(!path.exists());
        assert_eq!(
            map.get_mod_data().expect_err("closed").kind(),
            CmErrorKind::Closed
        );
    }

    #[test]
    fn close_rejects_a_stale_tmp_without_deleting_it() {
        let path = temp_path("stale_tmp");
        let tmp = path.with_file_name(format!(
            "{}.tmp",
            path.file_name().unwrap().to_string_lossy()
        ));
        std::fs::write(&tmp, b"stale").expect("write stale tmp");
        let mut map = ChangeMapFile::create(&path, &target(1, 8), &target(2, 8)).expect("create");
        let err = map.close().expect_err("duplicate tmp");
        assert_eq!(err.kind(), CmErrorKind::Io);
        assert_eq!(
            err.message(),
            format!("File {} already exists", tmp.display())
        );
        assert_eq!(std::fs::read(&tmp).expect("read stale tmp"), b"stale");
        assert!(!path.exists());
        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn close_reports_the_exact_rename_failure_message() {
        let path = temp_path("rename_failure");
        let mut map = ChangeMapFile::create(&path, &target(1, 8), &target(2, 8)).expect("create");
        std::fs::create_dir(&path).expect("create blocking directory");
        let err = map.close().expect_err("rename must fail");
        assert_eq!(err.kind(), CmErrorKind::Io);
        assert_eq!(
            err.message(),
            format!("Failed to update file: {}", path.display())
        );
        let _ = std::fs::remove_dir(path);
    }
}
