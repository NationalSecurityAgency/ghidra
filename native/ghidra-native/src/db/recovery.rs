//! Ghidra recovery-file (`.grf`) format over [`BufferFile`].
//!
//! RF nodes intentionally differ from `ChainedBuffer`: payload offset 0 is the
//! next physical index, followed by 8-byte map pairs or 4-byte free entries.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::bfile::BufferFile;
use super::bmgr::{Bm, BmError, BmErrorKind, IndexProvider};
use super::gbf::GbfError;
use super::intint::IntIntHashtable;

const MAGIC: i32 = 0x38DE7654;
const VALID: i32 = 1;
const PREFIX: &str = "~RF.";
const MAGIC_KEY: &str = "~RF.VersionFile";
const VALID_KEY: &str = "~RF.OrigBufCnt";
const SRC_HI: &str = "~RF.SrcIdHi";
const SRC_LOW: &str = "~RF.SrcIdLow";
const TIME_HI: &str = "~RF.TimestampHi";
const TIME_LOW: &str = "~RF.TimestampLow";
const COUNT_KEY: &str = "~RF.BufferCount";
const MAP_KEY: &str = "~RF.MapIndex";
const FREE_KEY: &str = "~RF.FreeListIndex";
const FREE_SIZE_KEY: &str = "~RF.FreeListSize";
const BAD_MAP: &str = "Recovery file is corrupt - bad buffer map";
const BAD_FREE: &str = "Recovery file is corrupt - bad free list";
const CLOSED: &str = "Version file is closed";
const READ_ONLY: &str = "Version file is read-only";

fn corrupt(message: &str) -> GbfError {
    GbfError::Io(message.to_string())
}

fn param(file: &BufferFile, name: &str) -> Result<i32, GbfError> {
    file.get_param(name)
        .ok_or_else(|| corrupt("Corrupt recovery file"))
}

fn read_i32(data: &[u8], offset: usize) -> Result<i32, GbfError> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| GbfError::corrupt("Corrupt file"))?;
    Ok(i32::from_be_bytes(bytes.try_into().expect("four bytes")))
}

fn write_i32(data: &mut [u8], offset: usize, value: i32) {
    data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

/// Rust-owned recovery snapshot.
///
/// Crash recovery for the A/B pair (`snapshotA.grf` / `snapshotB.grf`) is
/// orchestrated here as well: [`restore_from_pair`] probes both candidates,
/// selects one with [`select_snapshot`] and applies it through
/// [`RecoveryFile::apply_to_bm`]. `changeA.grf` / `changeB.grf` *content* is
/// still applied by Java; this module only enforces the change-set gate.
#[derive(Debug)]
pub struct RecoveryFile {
    file: BufferFile,
    source_file_id: i64,
    index_count: i32,
    timestamp: i64,
    valid: bool,
    /// A valid header may be visible even though durable publication failed.
    valid_publication_attempted: bool,
    modified: bool,
    read_only: bool,
    closed: bool,
    map: IntIntHashtable,
    map_index: i32,
    free_indexes: Vec<i32>,
    free_index: i32,
    indexes: IndexProvider,
    /// Parameter insertion history, independent of explicit disk order. Java
    /// Hashtable collision chains depend on this history when keys are added.
    parameter_insertion_order: Vec<String>,
    /// Create persists BufferCount immediately, but Java inserts its Hashtable
    /// key only at close. Reopened files retain their disk-loaded history.
    created_snapshot: bool,
}

impl RecoveryFile {
    /// Create an invalid snapshot associated with `source_file_id`.
    pub fn create(
        path: &Path,
        source_file_id: i64,
        index_count: i32,
        buffer_size: i32,
        param_order: Vec<String>,
    ) -> Result<Self, GbfError> {
        if index_count < 0 {
            return Err(GbfError::illegal_arg("Bad index count"));
        }
        let mut file = BufferFile::create(path, buffer_size)?;
        file.set_param_order(param_order);
        file.set_param(MAGIC_KEY, MAGIC)?;
        file.set_param(VALID_KEY, 0)?;
        file.set_param(SRC_HI, (source_file_id >> 32) as i32)?;
        file.set_param(SRC_LOW, source_file_id as i32)?;
        file.set_param(COUNT_KEY, index_count)?;
        file.write_header()?;
        Ok(Self {
            file,
            source_file_id,
            index_count,
            timestamp: 0,
            valid: false,
            valid_publication_attempted: false,
            modified: true,
            read_only: false,
            closed: false,
            map: IntIntHashtable::new(),
            map_index: -1,
            free_indexes: Vec::new(),
            free_index: -1,
            indexes: IndexProvider::new(),
            parameter_insertion_order: vec![
                MAGIC_KEY.to_string(),
                VALID_KEY.to_string(),
                SRC_HI.to_string(),
                SRC_LOW.to_string(),
            ],
            created_snapshot: true,
        })
    }

    /// Replace any existing snapshot with a newly created, durably invalid file.
    pub fn invalidate_snapshot(
        path: &Path,
        source_file_id: i64,
        index_count: i32,
        buffer_size: i32,
        param_order: Vec<String>,
    ) -> Result<(), GbfError> {
        let mut recovery =
            Self::create(path, source_file_id, index_count, buffer_size, param_order)?;
        // Durably replace any old valid header before publishing replacement chains.
        recovery.file.sync_data()?;
        recovery.remember_parameter(MAP_KEY);
        recovery.save_chain(recovery.map_keys(), recovery.map_index, true)?;
        recovery.remember_parameter(FREE_KEY);
        recovery.save_chain(recovery.free_indexes.clone(), recovery.free_index, false)?;
        recovery.remember_parameter(FREE_SIZE_KEY);
        recovery.remember_parameter(COUNT_KEY);
        recovery.file.set_param(COUNT_KEY, recovery.index_count)?;
        recovery.file.set_param(FREE_SIZE_KEY, 0)?;
        recovery.file.set_param(FREE_KEY, recovery.free_index)?;
        recovery.file.set_param(MAP_KEY, recovery.map_index)?;
        recovery.file.set_free_indexes(&[])?;
        recovery.file.set_param(VALID_KEY, 0)?;
        recovery.file.write_header()?;
        recovery.file.sync_data()?;
        recovery.modified = false;
        recovery.file.close()
    }

    /// Open a valid snapshot for update, checking its source identity.
    pub fn open_write(
        path: &Path,
        source_file_id: i64,
        param_order: Vec<String>,
    ) -> Result<Self, GbfError> {
        let mut file = BufferFile::open(path, false)?;
        file.set_param_order(param_order);
        if param(&file, VALID_KEY)? != VALID {
            return Err(corrupt("Can not update invalid recovery file"));
        }
        let mut recovery = Self::parse(file)?;
        if recovery.source_file_id != source_file_id {
            return Err(corrupt("Recovery file not associated with source file"));
        }
        let physical_count = recovery.file.index_count();
        let physical_free = recovery.file.get_free_indexes().to_vec();
        recovery.indexes = IndexProvider::with_indexes(physical_count, &physical_free);
        Ok(recovery)
    }

    /// Open a snapshot read-only, whether valid or invalid.
    pub fn open_read(path: &Path) -> Result<Self, GbfError> {
        Self::parse(BufferFile::open(path, true)?)
    }

    fn parse(mut file: BufferFile) -> Result<Self, GbfError> {
        if param(&file, MAGIC_KEY)? != MAGIC {
            return Err(corrupt("Invalid recovery file"));
        }
        let timestamp = match (file.get_param(TIME_HI), file.get_param(TIME_LOW)) {
            (Some(hi), Some(lo)) => ((hi as i64) << 32) | (lo as u32) as i64,
            _ => file
                .path()
                .metadata()
                .and_then(|meta| meta.modified())
                .map_err(|e| GbfError::io(e.to_string()))?
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_millis() as i64)
                .unwrap_or(0),
        };
        let source_file_id =
            ((param(&file, SRC_HI)? as i64) << 32) | (param(&file, SRC_LOW)? as u32) as i64;
        let index_count = param(&file, COUNT_KEY)?;
        let map_index = param(&file, MAP_KEY)?;
        let free_index = param(&file, FREE_KEY)?;
        let free_size = param(&file, FREE_SIZE_KEY)?;
        if index_count < 0 || free_size < 0 {
            return Err(corrupt("Corrupt recovery file"));
        }
        let mut map = IntIntHashtable::new();
        Self::read_map(&mut file, map_index, &mut map)?;
        let free_indexes = Self::read_free(&mut file, free_index, free_size)?;
        let valid = param(&file, VALID_KEY)? == VALID;
        let read_only = file.is_read_only();
        let parameter_insertion_order = file.param_names();
        Ok(Self {
            file,
            source_file_id,
            index_count,
            timestamp,
            valid,
            valid_publication_attempted: false,
            modified: false,
            read_only,
            closed: false,
            map,
            map_index,
            free_indexes,
            free_index,
            indexes: IndexProvider::new(),
            parameter_insertion_order,
            created_snapshot: false,
        })
    }

    /// Whether the on-disk valid flag and source id match.
    pub fn is_valid_for(&self, source_file_id: i64) -> bool {
        self.valid && self.source_file_id == source_file_id
    }

    /// Snapshot timestamp in wall-clock milliseconds.
    pub const fn timestamp(&self) -> i64 {
        self.timestamp
    }

    /// Source buffer-file id encoded in the snapshot.
    pub const fn source_file_id(&self) -> i64 {
        self.source_file_id
    }

    /// Source logical index count.
    pub const fn index_count(&self) -> i32 {
        self.index_count
    }

    /// Snapshot payload size used by the ABI's two-phase buffer output.
    pub(crate) fn buffer_size(&self) -> usize {
        self.file.buffer_size()
    }

    /// Change source index count; newly appended indexes are absent from map.
    pub fn set_index_count(&mut self, count: i32) -> Result<(), GbfError> {
        self.check_writable()?;
        if count < 0 {
            return Err(GbfError::illegal_arg("Bad index count"));
        }
        self.mark_modified()?;
        for index in self.index_count..count {
            self.remove_buffer(index)?;
        }
        self.index_count = count;
        Ok(())
    }

    /// Replace source logical free indexes, preserving Java removal order.
    pub fn set_free_index_list(&mut self, indexes: &[i32]) -> Result<(), GbfError> {
        self.check_writable()?;
        for &index in indexes {
            if index < 0 || index >= self.index_count {
                return Err(GbfError::illegal_arg("Bad buffer index"));
            }
        }
        self.mark_modified()?;
        self.free_indexes = indexes.to_vec();
        self.free_indexes.sort_unstable();
        for &index in indexes {
            self.remove_buffer(index)?;
        }
        Ok(())
    }

    /// Store a modified source buffer, allocating or reusing physical storage.
    pub fn put_buffer(&mut self, id: i32, data: &[u8]) -> Result<(), GbfError> {
        self.check_writable()?;
        if id < 0 {
            return Err(GbfError::illegal_arg("Bad buffer index"));
        }
        if data.len() != self.file.buffer_size() {
            return Err(GbfError::illegal_arg("Bad buffer size"));
        }
        self.mark_modified()?;
        let physical = match self.map.get(id) {
            Some(index) => index,
            None => {
                let index = self.indexes.allocate_index();
                self.map.put(id, index);
                index
            }
        };
        self.file.put_buffer(physical, id, false, Some(data))
    }

    /// Read a modified source buffer; `None` means it is not in the snapshot.
    pub fn get_buffer(&mut self, id: i32, data: &mut [u8]) -> Result<Option<i32>, GbfError> {
        self.check_open()?;
        let physical = match self.map.get(id) {
            Some(index) => index,
            None => return Ok(None),
        };
        let info = self.file.get_buffer(physical, data)?;
        if info.empty {
            return Err(corrupt(BAD_MAP));
        }
        Ok(Some(info.id))
    }

    /// Remove a source buffer from the map and return its physical index to LIFO.
    pub fn remove_buffer(&mut self, id: i32) -> Result<(), GbfError> {
        self.check_writable()?;
        if id < 0 {
            return Err(GbfError::illegal_arg("Bad buffer index"));
        }
        self.mark_modified()?;
        if let Some(index) = self.map.remove(id) {
            self.indexes.free_index(index);
        }
        Ok(())
    }

    /// Stage and apply this snapshot to a native buffer manager (design §5).
    ///
    /// The free list and every mapped source id are validated independently of
    /// the Java-compatible parser, which intentionally accepts historical free
    /// entry values. Modified buffers are read in ascending source-id order before
    /// `Bm` publishes any state. Every failure poisons the target manager.
    pub fn apply_to_bm(&mut self, bm: &mut Bm, cancel: &dyn Fn() -> bool) -> Result<(), BmError> {
        let result = (|| -> Result<(), BmError> {
            self.check_open().map_err(recovery_bm_error)?;
            if !self.valid {
                return Err(BmError::io("Invalid recovery file"));
            }
            if cancel() {
                return Err(BmError::cancelled());
            }
            if self.file.buffer_size() != bm.buffer_size().max(0) as usize {
                return Err(BmError::illegal_arg("Bad buffer size"));
            }

            let mut free = std::collections::HashSet::with_capacity(self.free_indexes.len());
            for &index in &self.free_indexes {
                if index < 0 || index >= self.index_count || !free.insert(index) {
                    return Err(BmError::io(BAD_FREE));
                }
            }
            let mut ids = self.map.keys();
            ids.sort_unstable();
            let mut buffers = Vec::with_capacity(ids.len());
            for id in ids {
                if cancel() {
                    return Err(BmError::cancelled());
                }
                if id < 0 || id >= self.index_count || free.contains(&id) {
                    return Err(BmError::io(BAD_MAP));
                }
                let mut data = vec![0u8; self.file.buffer_size()];
                match self.get_buffer(id, &mut data) {
                    Ok(Some(stored_id)) if stored_id == id => {}
                    Ok(_) => return Err(BmError::io(BAD_MAP)),
                    Err(_) => return Err(BmError::io(BAD_MAP)),
                }
                buffers.push((id, data));
            }
            if cancel() {
                return Err(BmError::cancelled());
            }
            bm.apply_recovery(self.index_count, &self.free_indexes, buffers, cancel)
        })();
        if result.is_err() {
            bm.set_corrupted_state();
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn fail_close_sync_at(&mut self, call: usize) {
        self.file.fail_sync_at(call);
    }

    /// Source buffer ids in Java-compatible IntIntHashtable bucket order.
    pub fn buffer_indexes(&self) -> Result<Vec<i32>, GbfError> {
        self.check_open()?;
        Ok(self.map.keys())
    }

    /// Source logical free indexes in their stored (sorted) order.
    pub fn free_index_list(&self) -> Result<Vec<i32>, GbfError> {
        self.check_open()?;
        Ok(self.free_indexes.clone())
    }

    /// Every stored parameter name, including reserved `~RF.` keys.
    pub fn parameter_names(&self) -> Result<Vec<String>, GbfError> {
        self.check_open()?;
        Ok(self.parameter_insertion_order.clone())
    }

    /// User parameter names in explicit storage order, excluding `~RF.` keys.
    pub fn user_parameter_names(&self) -> Result<Vec<String>, GbfError> {
        self.check_open()?;
        Ok(self
            .file
            .param_names()
            .into_iter()
            .filter(|name| !name.starts_with(PREFIX))
            .collect())
    }

    /// Read any parameter, including recovery-internal names.
    pub fn get_user_parameter(&self, name: &str) -> Result<Option<i32>, GbfError> {
        self.check_open()?;
        Ok(self.file.get_param(name))
    }

    /// Set a user parameter, including reserved names for Java compatibility.
    pub fn set_user_parameter(&mut self, name: &str, value: i32) -> Result<(), GbfError> {
        self.check_writable()?;
        self.mark_modified()?;
        self.file.set_param(name, value)?;
        if !self
            .parameter_insertion_order
            .iter()
            .any(|stored| stored == name)
        {
            self.parameter_insertion_order.push(name.to_string());
        }
        Ok(())
    }

    /// Clear user parameters while preserving every internal recovery key.
    pub fn clear_user_parameters(&mut self) -> Result<(), GbfError> {
        self.check_writable()?;
        self.mark_modified()?;
        let order = self.file.param_names();
        let mut internal = Vec::new();
        for name in order.iter().filter(|name| name.starts_with(PREFIX)) {
            if let Some(value) = self.file.get_param(name) {
                internal.push((name.clone(), value));
            }
        }
        self.file.clear_params();
        self.file.set_param_order(
            order
                .into_iter()
                .filter(|name| name.starts_with(PREFIX))
                .collect(),
        );
        for (name, value) in internal {
            self.file.set_param(&name, value)?;
        }
        self.parameter_insertion_order = self
            .parameter_insertion_order
            .iter()
            .filter(|name| name.starts_with(PREFIX))
            .cloned()
            .collect();
        Ok(())
    }

    /// Supply Java's explicit `Hashtable.keys()` disk order.
    pub fn set_parameter_order(&mut self, names: Vec<String>) {
        let mut insertion = names.clone();
        for name in &self.parameter_insertion_order {
            if !insertion.contains(name) {
                insertion.push(name.clone());
            }
        }
        self.parameter_insertion_order = insertion;
        self.file.set_param_order(names);
    }

    /// Persist map/free chains and source metadata, sync data, then publish valid
    /// and sync the final header. Any error is returned to the caller.
    pub fn close(&mut self) -> Result<(), GbfError> {
        self.close_with_cancel(&|| false)
    }

    /// Close while polling cancellation during map/free-chain serialization.
    pub fn close_with_cancel(&mut self, cancel: &dyn Fn() -> bool) -> Result<(), GbfError> {
        if self.closed {
            return Ok(());
        }
        if !self.read_only && self.modified {
            // Be defensive if a future mutator reaches close without invalidating.
            self.invalidate()?;
            self.remember_parameter(MAP_KEY);
            self.save_chain_with_cancel(self.map_keys(), self.map_index, true, cancel)?;
            self.remember_parameter(FREE_KEY);
            self.save_chain_with_cancel(self.free_indexes.clone(), self.free_index, false, cancel)?;
            self.remember_parameter(FREE_SIZE_KEY);
            self.remember_parameter(COUNT_KEY);
            self.file.set_param(COUNT_KEY, self.index_count)?;
            self.file
                .set_param(FREE_SIZE_KEY, self.free_indexes.len() as i32)?;
            self.file.set_param(FREE_KEY, self.free_index)?;
            self.file.set_param(MAP_KEY, self.map_index)?;
            self.file.set_free_indexes(&self.indexes.free_indexes())?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| GbfError::io(e.to_string()))?
                .as_millis() as i64;
            self.remember_parameter(TIME_HI);
            self.remember_parameter(TIME_LOW);
            self.file.set_param(TIME_HI, (now >> 32) as i32)?;
            self.file.set_param(TIME_LOW, now as i32)?;

            // Persist every non-valid header field and the physical free chain
            // before publishing. BufferFile::close writes valid=1 and performs
            // the final sync before releasing the handle.
            self.file.set_param(VALID_KEY, 0)?;
            self.file.write_header()?;
            self.file.sync_data()?;
            self.valid_publication_attempted = true;
            self.file.set_param(VALID_KEY, VALID)?;
            self.file.close()?;
            self.timestamp = now;
            self.valid = true;
            self.valid_publication_attempted = false;
            self.modified = false;
        } else {
            self.file.close()?;
        }
        self.read_only = true;
        self.closed = true;
        Ok(())
    }

    fn remember_parameter(&mut self, name: &str) {
        let already_persisted = self.file.get_param(name).is_some();
        if !already_persisted || (self.created_snapshot && name == COUNT_KEY) {
            if !self
                .parameter_insertion_order
                .iter()
                .any(|stored| stored == name)
            {
                self.parameter_insertion_order.push(name.to_string());
            }
        }
    }

    fn check_open(&self) -> Result<(), GbfError> {
        if self.closed {
            return Err(corrupt(CLOSED));
        }
        Ok(())
    }

    fn check_writable(&self) -> Result<(), GbfError> {
        self.check_open()?;
        if self.read_only {
            return Err(corrupt(READ_ONLY));
        }
        Ok(())
    }

    fn mark_modified(&mut self) -> Result<(), GbfError> {
        self.invalidate()?;
        self.modified = true;
        Ok(())
    }

    fn invalidate(&mut self) -> Result<(), GbfError> {
        if self.valid || self.valid_publication_attempted {
            self.file.set_param(VALID_KEY, 0)?;
            self.file.write_header()?;
            self.file.sync_data()?;
            self.valid = false;
            self.valid_publication_attempted = false;
        }
        Ok(())
    }

    fn map_keys(&self) -> Vec<i32> {
        self.map.keys()
    }

    fn read_map(
        file: &mut BufferFile,
        head: i32,
        map: &mut IntIntHashtable,
    ) -> Result<(), GbfError> {
        let max = (file.buffer_size() - 8) & !7;
        let mut current = head;
        let mut seen = HashSet::new();
        let mut physical_indexes = HashSet::new();
        let mut data = vec![0; file.buffer_size()];
        loop {
            if current < 0 || current >= file.index_count() || !seen.insert(current) {
                return Err(corrupt(BAD_MAP));
            }
            let info = file
                .get_buffer(current, &mut data)
                .map_err(|_| corrupt(BAD_MAP))?;
            if info.empty {
                return Err(corrupt(BAD_MAP));
            }
            let mut offset = 4;
            loop {
                if offset > max {
                    current = read_i32(&data, 0)?;
                    break;
                }
                let id = read_i32(&data, offset).map_err(|_| corrupt(BAD_MAP))?;
                if id == -1 {
                    return Ok(());
                }
                if id < 0 {
                    return Err(corrupt(BAD_MAP));
                }
                let physical = read_i32(&data, offset + 4).map_err(|_| corrupt(BAD_MAP))?;
                if physical < 0
                    || physical >= file.index_count()
                    || map.contains(id)
                    || !physical_indexes.insert(physical)
                {
                    return Err(corrupt(BAD_MAP));
                }
                map.put(id, physical);
                offset += 8;
            }
        }
    }

    fn read_free(file: &mut BufferFile, head: i32, size: i32) -> Result<Vec<i32>, GbfError> {
        let max = (file.buffer_size() - 4) & !3;
        let mut current = head;
        let mut seen = HashSet::new();
        let mut result = Vec::new();
        let mut data = vec![0; file.buffer_size()];
        loop {
            if current < 0 || current >= file.index_count() || !seen.insert(current) {
                return Err(corrupt(BAD_FREE));
            }
            let info = file
                .get_buffer(current, &mut data)
                .map_err(|_| corrupt(BAD_FREE))?;
            if info.empty {
                return Err(corrupt(BAD_FREE));
            }
            let mut offset = 4;
            loop {
                if offset > max {
                    current = read_i32(&data, 0)?;
                    break;
                }
                let index = read_i32(&data, offset).map_err(|_| corrupt(BAD_FREE))?;
                if index < 0 {
                    result.sort_unstable();
                    return if result.len() == size as usize {
                        Ok(result)
                    } else {
                        Err(corrupt(BAD_FREE))
                    };
                }
                if result.len() >= size as usize {
                    return Err(corrupt(BAD_FREE));
                }
                result.push(index);
                offset += 4;
            }
        }
    }

    fn save_chain(&mut self, entries: Vec<i32>, head: i32, is_map: bool) -> Result<(), GbfError> {
        self.save_chain_with_cancel(entries, head, is_map, &|| false)
    }

    fn save_chain_with_cancel(
        &mut self,
        entries: Vec<i32>,
        head: i32,
        is_map: bool,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), GbfError> {
        if cancel() {
            return Err(GbfError::cancelled());
        }
        let max = if is_map {
            (self.file.buffer_size() - 8) & !7
        } else {
            (self.file.buffer_size() - 4) & !3
        };
        let mut current = head;
        let mut data = vec![0; self.file.buffer_size()];
        if current < 0 {
            current = self.indexes.allocate_index();
            data.fill(0);
            write_i32(&mut data, 0, -1);
            if is_map {
                self.map_index = current;
            } else {
                self.free_index = current;
            }
            // Publish the newly allocated node before the next cancellation poll
            // so a cancelled close remains retryable.
            self.file.put_buffer(current, current, false, Some(&data))?;
        } else {
            let info = self.file.get_buffer(current, &mut data)?;
            if info.empty {
                return Err(corrupt(if is_map { BAD_MAP } else { BAD_FREE }));
            }
        }
        let mut offset = 4;
        let mut position = 0;
        loop {
            if cancel() {
                return Err(GbfError::cancelled());
            }
            if offset > max {
                let mut next = read_i32(&data, 0)?;
                let new_node = next < 0;
                if new_node {
                    next = self.indexes.allocate_index();
                }
                write_i32(&mut data, 0, next);
                self.file.put_buffer(current, current, false, Some(&data))?;
                current = next;
                if new_node {
                    data.fill(0);
                    write_i32(&mut data, 0, -1);
                    self.file.put_buffer(current, current, false, Some(&data))?;
                } else {
                    let info = self.file.get_buffer(current, &mut data)?;
                    if info.empty {
                        return Err(corrupt(if is_map { BAD_MAP } else { BAD_FREE }));
                    }
                }
                offset = 4;
            }
            let value = entries.get(position).copied().unwrap_or(-1);
            if is_map {
                write_i32(&mut data, offset, value);
                if position < entries.len() {
                    write_i32(&mut data, offset + 4, self.map.get(value).expect("map key"));
                }
                offset += 8;
            } else {
                write_i32(&mut data, offset, value);
                offset += 4;
            }
            position += 1;
            if position > entries.len() {
                self.file.put_buffer(current, current, false, Some(&data))?;
                return Ok(());
            }
        }
    }
}

/// A/B snapshot names beside the source buffer file (`LocalBufferFile`).
pub(crate) const SNAPSHOT_A: &str = "snapshotA.grf";
pub(crate) const SNAPSHOT_B: &str = "snapshotB.grf";
pub(crate) const CHANGE_A: &str = "changeA.grf";
pub(crate) const CHANGE_B: &str = "changeB.grf";

/// Outcome of comparing the two snapshot candidates, mirroring
/// `RecoveryMgr.java:270-304` (two valid candidates with equal embedded
/// timestamps are both abandoned with a warning).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selection {
    None,
    AmbiguousEqualTimestamp,
    A,
    B,
}

/// One probed snapshot candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotCandidate {
    pub(crate) path: PathBuf,
    /// False when the file parses but belongs to another source buffer file.
    pub(crate) valid_for_source: bool,
    /// Embedded `~RF.Timestamp` (wall-clock milliseconds), never the file mtime.
    pub(crate) timestamp: i64,
}

/// Pick the snapshot to recover from. Invalid candidates do not compete:
/// B wins only when it is strictly newer than A, otherwise A wins; equal
/// timestamps on two valid candidates are ambiguous.
pub(crate) fn select_snapshot(
    a: Option<&SnapshotCandidate>,
    b: Option<&SnapshotCandidate>,
) -> Selection {
    let a = a.filter(|candidate| candidate.valid_for_source);
    let b = b.filter(|candidate| candidate.valid_for_source);
    match (a, b) {
        (Some(a), Some(b)) => {
            if a.timestamp == b.timestamp {
                Selection::AmbiguousEqualTimestamp
            } else if b.timestamp > a.timestamp {
                Selection::B
            } else {
                Selection::A
            }
        }
        (Some(_), None) => Selection::A,
        (None, Some(_)) => Selection::B,
        (None, None) => Selection::None,
    }
}

/// Probe one snapshot path. Any I/O or parse failure yields `None`, which is
/// the Rust counterpart of Java swallowing the `IOException` per candidate.
pub(crate) fn probe_candidate(path: &Path, source_file_id: i64) -> Option<SnapshotCandidate> {
    let recovery = RecoveryFile::open_read(path).ok()?;
    Some(SnapshotCandidate {
        path: path.to_path_buf(),
        valid_for_source: recovery.is_valid_for(source_file_id),
        timestamp: recovery.timestamp(),
    })
}

/// What [`restore_from_pair`] published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApplyReport {
    /// Pages staged from the selected snapshot (the snapshot's buffer map).
    pub(crate) pages_applied: usize,
    /// 0 = A, 1 = B, 2 = no snapshot applied (equal timestamps: both pairs
    /// were removed best effort and the manager is untouched).
    pub(crate) selected: usize,
    /// The selected snapshot's embedded timestamp.
    pub(crate) timestamp: i64,
    /// Best-effort loser cleanup failure after a successful apply. The apply
    /// itself already succeeded; the loser file is simply still on disk.
    pub(crate) cleanup_error: Option<String>,
}

fn snapshot_name(slot: usize) -> &'static str {
    if slot == 0 {
        SNAPSHOT_A
    } else {
        SNAPSHOT_B
    }
}

fn change_name(slot: usize) -> &'static str {
    if slot == 0 {
        CHANGE_A
    } else {
        CHANGE_B
    }
}

fn remove_best_effort(dir: &Path, name: &str, cleanup_error: &mut Option<String>) {
    match std::fs::remove_file(dir.join(name)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            if cleanup_error.is_none() {
                *cleanup_error = Some(format!("Could not remove {name}: {error}"));
            }
        }
    }
}

/// Crash-recovery orchestration for the A/B pair: probe both snapshots, select
/// one, enforce the change-set gate, apply it, then best-effort remove the
/// loser pair (`RecoveryMgr.java:79-106`).
///
/// The selected snapshot (and its change set) is always kept. Selection
/// failures leave `bm` untouched; all validation and page publication still
/// happen inside [`RecoveryFile::apply_to_bm`], which poisons `bm` on failure.
pub(crate) fn restore_from_pair(
    bm: &mut Bm,
    dir: &Path,
    source_file_id: i64,
    require_change_set: bool,
    monitor: &dyn Fn() -> bool,
) -> Result<ApplyReport, BmError> {
    if monitor() {
        return Err(BmError::cancelled());
    }
    // Design G4 §5: recovery is only legal at a transaction boundary.
    if bm.txn_depth() != 0 || !bm.at_checkpoint() {
        return Err(BmError::illegal_state(
            "Attempted recovery while a transaction is open",
        ));
    }

    let a = probe_candidate(&dir.join(SNAPSHOT_A), source_file_id);
    let b = probe_candidate(&dir.join(SNAPSHOT_B), source_file_id);
    let selected = select_snapshot(a.as_ref(), b.as_ref());
    let candidate = match selected {
        Selection::A => a.as_ref(),
        Selection::B => b.as_ref(),
        Selection::AmbiguousEqualTimestamp => {
            // `RecoveryMgr.getRecoveryFile` returns null when both snapshots
            // carry the same embedded timestamp (`RecoveryMgr.java:274-284`,
            // warning "Recover files have same timestamp"): Java applies no
            // snapshot, leaves `snapshotIndex` at -1 and then best-effort
            // deletes both pairs (`:99-106`). The library still opens with the
            // content of the existing file. Old databases written before the
            // snapshot dedup can carry such a pair, so this must not be an
            // error that leaves the unusable pair on disk for every reopen.
            let timestamp = a
                .as_ref()
                .or(b.as_ref())
                .map(|candidate| candidate.timestamp)
                .unwrap_or(0);
            let mut cleanup_error = None;
            remove_best_effort(dir, SNAPSHOT_A, &mut cleanup_error);
            remove_best_effort(dir, CHANGE_A, &mut cleanup_error);
            remove_best_effort(dir, SNAPSHOT_B, &mut cleanup_error);
            remove_best_effort(dir, CHANGE_B, &mut cleanup_error);
            return Ok(ApplyReport {
                pages_applied: 0,
                selected: 2,
                timestamp,
                cleanup_error,
            });
        }
        Selection::None => return Err(BmError::io("No valid recovery snapshot")),
    };
    let candidate = candidate.expect("a selection of A/B always names a probed candidate");
    let slot = usize::from(selected == Selection::B);

    if require_change_set && !dir.join(change_name(slot)).exists() {
        // `RecoveryMgr.java:85`: a required change set that is absent means
        // "do not recover". Presence is all Java checks; content stays Java's.
        return Err(BmError::io(format!(
            "Missing required change set: {}",
            change_name(slot)
        )));
    }
    if monitor() {
        return Err(BmError::cancelled());
    }

    let mut recovery = RecoveryFile::open_read(&candidate.path).map_err(recovery_bm_error)?;
    let pages_applied = recovery.buffer_indexes().map_err(recovery_bm_error)?.len();
    recovery.apply_to_bm(bm, monitor)?;

    let mut cleanup_error = None;
    let loser = 1 - slot;
    remove_best_effort(dir, snapshot_name(loser), &mut cleanup_error);
    remove_best_effort(dir, change_name(loser), &mut cleanup_error);

    Ok(ApplyReport {
        pages_applied,
        selected: slot,
        timestamp: candidate.timestamp,
        cleanup_error,
    })
}

fn recovery_bm_error(error: GbfError) -> BmError {
    match error {
        GbfError::IllegalArg(message) => BmError::new(BmErrorKind::IllegalArg, message),
        message => BmError::io(message.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::gbf;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "ghidra-native-recovery-{}-{}-{}.grf",
            tag,
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn create(tag: &str, size: i32) -> (std::path::PathBuf, RecoveryFile) {
        let path = path(tag);
        let file = RecoveryFile::create(&path, 0x1122_3344_5566_7788, 100, size, Vec::new())
            .expect("create recovery");
        (path, file)
    }

    fn snapshot(tag: &str, size: i32) -> std::path::PathBuf {
        let (path, mut file) = create(tag, size);
        file.close().expect("close recovery");
        path
    }

    fn header(path: &Path) -> gbf::Header {
        let bytes = std::fs::read(path).unwrap();
        let size = i32::from_be_bytes(bytes[20..24].try_into().unwrap()) as usize;
        gbf::decode_header(&bytes[..size], bytes.len() as u64).unwrap()
    }

    fn block(path: &Path, index: i32) -> Vec<u8> {
        stored_block(path, index)[5..].to_vec()
    }

    fn stored_block(path: &Path, index: i32) -> Vec<u8> {
        let bytes = std::fs::read(path).unwrap();
        let size = header(path).block_size as usize;
        let start = (index as usize + 1) * size;
        bytes[start..start + size].to_vec()
    }

    fn stored_data(path: &Path) -> Vec<u8> {
        let bytes = std::fs::read(path).unwrap();
        let header_size = i32::from_be_bytes(bytes[20..24].try_into().unwrap()) as usize;
        bytes[header_size..].to_vec()
    }

    fn patch_bytes(path: &Path, offset: usize, bytes: &[u8]) {
        let mut contents = std::fs::read(path).unwrap();
        contents[offset..offset + bytes.len()].copy_from_slice(bytes);
        let mut writer = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .unwrap();
        writer.write_all(&contents).unwrap();
        writer.sync_all().unwrap();
    }

    fn patch_block(path: &Path, index: i32, offset: usize, bytes: &[u8]) {
        let start = (index as u64 + 1) * header(path).block_size as u64 + 5 + offset as u64;
        patch_bytes(path, start as usize, bytes);
    }

    fn patch_stored_block(path: &Path, index: i32, bytes: &[u8]) {
        let start = (index as usize + 1) * header(path).block_size as usize;
        patch_bytes(path, start, bytes);
    }

    fn patch_prefix(path: &Path, index: i32, prefix: gbf::BlockPrefix) {
        let start = (index as u64 + 1) * header(path).block_size as u64;
        patch_bytes(path, start as usize, &gbf::encode_block_prefix(&prefix));
    }

    fn restore_header(path: &Path, head: &gbf::Header) {
        let encoded = gbf::encode_header(head).unwrap();
        patch_bytes(path, 0, &encoded);
    }

    fn patch_header(path: &Path, edit: impl FnOnce(&mut gbf::Header)) {
        let mut head = header(path);
        edit(&mut head);
        restore_header(path, &head);
    }

    fn put(file: &mut RecoveryFile, id: i32, byte: u8) {
        file.put_buffer(id, &vec![byte; file.file.buffer_size()])
            .expect("put recovery buffer");
    }

    fn after_failed_final_publication(tag: &str) -> (std::path::PathBuf, RecoveryFile, Vec<u8>) {
        let (path, mut file) = create(tag, 1019);
        put(&mut file, 7, 1);
        file.close().unwrap();
        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        put(&mut write, 7, 2); // successful invalidation is sync call 1
        write.file.fail_sync_at(3); // pre-valid metadata sync is call 2
        let error = write
            .close()
            .expect_err("final sync failure must propagate");
        assert_eq!(error, GbfError::io("injected sync failure"));
        assert_eq!(header(&path).param(VALID_KEY), Some(VALID));
        assert!(!write.valid);
        assert!(write.modified);
        assert!(!write.closed);
        assert!(!write.file.is_closed_for_test());
        let data = stored_data(&path);
        (path, write, data)
    }

    #[test]
    fn create_writes_exact_internal_parameters_and_invalid_flag() {
        let (path, file) = create("params", 1019);
        drop(file);
        let head = header(&path);
        assert_eq!(head.header_format_version, 1);
        assert_eq!(head.param(MAGIC_KEY), Some(0x38DE7654));
        assert_eq!(head.param(VALID_KEY), Some(0));
        assert_eq!(head.param(SRC_HI), Some(0x11223344));
        assert_eq!(head.param(SRC_LOW), Some(1432778632));
        assert_eq!(head.param(COUNT_KEY), Some(100));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn created_parameter_history_matches_java_insertion_sequence_and_reopen() {
        let (path, mut file) = create("java-insertion-history", 1019);
        assert_eq!(
            file.parameter_names().unwrap(),
            [MAGIC_KEY, VALID_KEY, SRC_HI, SRC_LOW]
        );
        file.set_user_parameter(" 6", 6).unwrap();
        file.close().unwrap();
        let expected = [
            MAGIC_KEY,
            VALID_KEY,
            SRC_HI,
            SRC_LOW,
            " 6",
            MAP_KEY,
            FREE_KEY,
            FREE_SIZE_KEY,
            COUNT_KEY,
            TIME_HI,
            TIME_LOW,
        ];
        let head = header(&path);
        let disk_order = head
            .params
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        for name in expected {
            assert!(disk_order.contains(&name), "missing persisted key {name}");
        }
        assert_eq!(file.parameter_insertion_order, expected);
        drop(file);
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert_eq!(read.parameter_names().unwrap(), disk_order);
        assert_eq!(read.get_user_parameter(COUNT_KEY).unwrap(), Some(100));
        read.close().unwrap();
        drop(read);
        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        assert_eq!(write.parameter_names().unwrap(), disk_order);
        write.close().unwrap();
        assert_eq!(
            header(&path)
                .params
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            disk_order
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn new_map_node_leaves_terminator_physical_word_zero() {
        let (path, mut file) = create("map-terminator-zero", 1019);
        put(&mut file, 7, 1);
        file.close().unwrap();
        let map = header(&path).param(MAP_KEY).unwrap();
        let node = block(&path, map);
        assert_eq!(read_i32(&node, 4).unwrap(), 7);
        assert_eq!(read_i32(&node, 8).unwrap(), 0);
        assert_eq!(read_i32(&node, 12).unwrap(), -1);
        assert_eq!(
            read_i32(&node, 16).unwrap(),
            0,
            "Java writes only the terminator source word"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn reused_map_node_preserves_terminator_physical_word() {
        let (path, mut file) = create("map-terminator-stale", 1019);
        put(&mut file, 0, 1);
        put(&mut file, 1, 2);
        file.close().unwrap();
        let map = header(&path).param(MAP_KEY).unwrap();
        assert_eq!(read_i32(&block(&path, map), 16).unwrap(), 1);

        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        write.remove_buffer(1).unwrap();
        write.close().unwrap();
        let node = block(&path, map);
        assert_eq!(read_i32(&node, 12).unwrap(), -1);
        assert_eq!(
            read_i32(&node, 16).unwrap(),
            1,
            "the old physical word is stale tail, not a terminator field"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn put_update_remove_reopen_and_lifo_reuse_preserve_source_ids() {
        let (path, mut file) = create("roundtrip", 1019);
        put(&mut file, 9, 1);
        put(&mut file, 4, 2);
        put(&mut file, 9, 3);
        file.remove_buffer(4).unwrap();
        put(&mut file, 7, 4);
        file.set_index_count(101).unwrap();
        file.close().unwrap();
        drop(file);
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert!(read.is_valid_for(0x1122_3344_5566_7788));
        assert_eq!(read.index_count(), 101);
        assert_eq!(read.get_buffer(4, &mut [0; 1019]).unwrap(), None);
        for (id, byte) in [(9, 3), (7, 4)] {
            let mut data = [0; 1019];
            assert_eq!(read.get_buffer(id, &mut data).unwrap(), Some(id));
            assert_eq!(data, [byte; 1019]);
        }
        read.close().unwrap();
        drop(read);
        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        assert!(write.file.get_free_indexes().is_empty());
        write.remove_buffer(9).unwrap();
        put(&mut write, 12, 5);
        assert_eq!(write.map.get(12), Some(0));
        write.close().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalidation_sync_failure_stops_first_in_place_mutation() {
        let (path, mut file) = create("invalidate-sync-failure", 1019);
        put(&mut file, 7, 1);
        file.close().unwrap();
        let original = block(&path, 0);
        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        write.file.fail_sync_at(1);
        let error = write
            .put_buffer(7, &vec![2; write.file.buffer_size()])
            .expect_err("invalidation failure must stop the mutation");
        assert_eq!(error, GbfError::io("injected sync failure"));
        assert_eq!(header(&path).param(VALID_KEY), Some(0));
        assert_eq!(block(&path, 0), original, "buffer data must be unchanged");
        assert!(
            !write.modified,
            "failed mutation must not mark the object modified"
        );
        assert!(!write.closed);
        assert!(!write.file.is_closed_for_test());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalidate_snapshot_truncates_and_durably_clears_valid() {
        let path = snapshot("invalidate-snapshot", 512);
        assert!(RecoveryFile::open_read(&path)
            .unwrap()
            .is_valid_for(0x1122_3344_5566_7788));
        RecoveryFile::invalidate_snapshot(&path, 0x1122_3344_5566_7788, 7, 512, Vec::new())
            .expect("invalidate snapshot");
        let invalid = RecoveryFile::open_read(&path).expect("open invalid snapshot");
        assert!(!invalid.is_valid_for(0x1122_3344_5566_7788));
        assert_eq!(invalid.index_count(), 7);
    }

    #[test]
    fn invalidate_snapshot_baseline_sync_failure_prevents_chain_publication() {
        let path = snapshot("invalidate-baseline-sync-failure", 512);
        assert!(RecoveryFile::open_read(&path)
            .unwrap()
            .is_valid_for(0x1122_3344_5566_7788));
        crate::db::bfile::fail_next_sync();
        let error =
            RecoveryFile::invalidate_snapshot(&path, 0x1122_3344_5566_7788, 7, 512, Vec::new())
                .expect_err("invalid baseline sync failure must propagate");
        assert_eq!(error, GbfError::io("injected sync failure"));
        let head = header(&path);
        assert_eq!(head.param(VALID_KEY), Some(0));
        assert_eq!(head.param(MAP_KEY), None, "map chain must not be published");
        assert_eq!(
            head.param(FREE_KEY),
            None,
            "free chain must not be published"
        );
        assert!(
            stored_data(&path).is_empty(),
            "no chain blocks may be written"
        );
        assert!(
            RecoveryFile::open_read(&path).is_err(),
            "an incomplete invalid baseline must not be selectable"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn close_pre_valid_sync_failure_leaves_snapshot_invalid_and_open() {
        let (path, mut file) = create("close-pre-valid-sync-failure", 1019);
        put(&mut file, 7, 1);
        file.close().unwrap();
        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        put(&mut write, 7, 2); // successful invalidation is sync call 1
        write.file.fail_sync_at(2);
        let error = write
            .close()
            .expect_err("pre-valid sync failure must propagate");
        assert_eq!(error, GbfError::io("injected sync failure"));
        assert_eq!(header(&path).param(VALID_KEY), Some(0));
        assert!(!write.is_valid_for(0x1122_3344_5566_7788));
        assert!(!write.valid);
        assert!(write.modified);
        assert!(!write.closed);
        assert!(!write.file.is_closed_for_test());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn close_final_sync_failure_does_not_claim_valid_or_closed() {
        let (path, mut file) = create("close-final-sync-failure", 1019);
        put(&mut file, 7, 1);
        file.close().unwrap();
        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        put(&mut write, 7, 2); // successful invalidation is sync call 1
        write.file.fail_sync_at(3); // pre-valid metadata sync is call 2
        let error = write
            .close()
            .expect_err("final sync failure must propagate");
        assert_eq!(error, GbfError::io("injected sync failure"));
        assert_eq!(
            header(&path).param(VALID_KEY),
            Some(VALID),
            "the final header write reaches disk before its sync fails"
        );
        assert!(!write.is_valid_for(0x1122_3344_5566_7788));
        assert!(!write.valid);
        assert!(write.modified);
        assert!(!write.closed);
        assert!(!write.file.is_closed_for_test());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn put_buffer_after_final_sync_failure_reinvalidates_before_mutating() {
        let (path, mut write, original_data) =
            after_failed_final_publication("put-after-final-sync-failure");
        let original_keys = write.map.keys();
        let original_physical = write.map.get(7);
        let original_indexes = write.indexes.free_indexes();
        write.file.fail_sync_at(4); // re-invalidation must be the next sync

        let error = write
            .put_buffer(7, &vec![3; write.file.buffer_size()])
            .expect_err("failed re-invalidation must stop the mutation");
        assert_eq!(error, GbfError::io("injected sync failure"));
        assert_eq!(header(&path).param(VALID_KEY), Some(0));
        assert!(
            stored_data(&path) == original_data,
            "buffer, map, free, and physical-free data must be unchanged"
        );
        assert_eq!(write.map.keys(), original_keys);
        assert_eq!(write.map.get(7), original_physical);
        assert_eq!(write.indexes.free_indexes(), original_indexes);
        assert!(!write.valid);
        assert!(write.modified);
        assert!(!write.closed);
        assert!(!write.file.is_closed_for_test());

        // The one-shot failure is past. Retrying must durably re-invalidate before
        // changing the buffer, and the updated snapshot must still publish.
        write
            .put_buffer(7, &vec![3; write.file.buffer_size()])
            .unwrap();
        assert_eq!(header(&path).param(VALID_KEY), Some(0));
        assert_eq!(block(&path, 0), vec![3; 1019]);
        write.close().unwrap();
        assert!(write.valid);
        assert!(write.closed);
        assert_eq!(header(&path).param(VALID_KEY), Some(VALID));
        drop(write);

        let mut read = RecoveryFile::open_read(&path).unwrap();
        let mut data = [0; 1019];
        assert_eq!(read.get_buffer(7, &mut data).unwrap(), Some(7));
        assert_eq!(data, [3; 1019]);
        read.close().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn close_retry_after_final_sync_failure_reinvalidates_before_saving_chains() {
        let (path, mut write, _) =
            after_failed_final_publication("close-retry-after-final-sync-failure");
        // Make a premature save_chain observable: it would restore this map
        // source id before the pre-valid sync if re-invalidation were skipped.
        let map = header(&path).param(MAP_KEY).unwrap();
        patch_block(&path, map, 4, &99i32.to_be_bytes());
        let original_data = stored_data(&path);
        write.file.fail_sync_at(4); // re-invalidation must precede save_chain

        let error = write
            .close()
            .expect_err("failed re-invalidation must stop the close retry");
        assert_eq!(error, GbfError::io("injected sync failure"));
        assert_eq!(header(&path).param(VALID_KEY), Some(0));
        assert_eq!(read_i32(&block(&path, map), 4).unwrap(), 99);
        assert!(
            stored_data(&path) == original_data,
            "close retry must not rewrite buffer, map, free, or physical-free data"
        );
        assert!(!write.valid);
        assert!(write.modified);
        assert!(!write.closed);
        assert!(!write.file.is_closed_for_test());

        // The one-shot failure is past. A successful retry must re-invalidate,
        // repair the pending chain, and publish the complete snapshot.
        write.close().unwrap();
        assert!(write.valid);
        assert!(write.closed);
        assert_eq!(header(&path).param(VALID_KEY), Some(VALID));
        drop(write);

        let mut read = RecoveryFile::open_read(&path).unwrap();
        let mut data = [0; 1019];
        assert_eq!(read.get_buffer(7, &mut data).unwrap(), Some(7));
        assert_eq!(data, [2; 1019]);
        read.close().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn map_and_free_chains_grow_reuse_next_and_keep_stale_tails() {
        let path = path("chains");
        let mut file =
            RecoveryFile::create(&path, 0x1122_3344_5566_7788, 400, 507, Vec::new()).unwrap();
        for id in 0..130 {
            put(&mut file, id, id as u8);
        }
        file.set_free_index_list(&(130..270).collect::<Vec<_>>())
            .unwrap();
        file.close().unwrap();
        let head = header(&path);
        assert_eq!(head.param(MAP_KEY), Some(130));
        assert_eq!(head.param(FREE_KEY), Some(133));
        assert_eq!(read_i32(&block(&path, 130), 0).unwrap(), 131);
        assert_eq!(read_i32(&block(&path, 131), 0).unwrap(), 132);
        assert_eq!(read_i32(&block(&path, 132), 0).unwrap(), -1);
        assert_eq!(&block(&path, 131)[504..], &[0; 3]);
        assert_eq!(read_i32(&block(&path, 133), 0).unwrap(), 134);

        // Establish an existing physical-free node so shrinking must retain it
        // while extending the chain with newly removed map buffers.
        let mut prepare =
            RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        prepare.remove_buffer(129).unwrap();
        prepare.close().unwrap();
        drop(prepare);
        let before_header = header(&path);
        assert_eq!(before_header.first_free_index, 129);
        let original_nodes: Vec<(i32, Vec<u8>)> = [130, 131, 132, 133, 134]
            .into_iter()
            .map(|index| (index, stored_block(&path, index)))
            .collect();
        let original_physical_free = stored_block(&path, 129);

        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        write.set_free_index_list(&[269, 268]).unwrap();
        for id in (0..129).rev() {
            if id > 5 {
                write.remove_buffer(id).unwrap();
            }
        }
        write.close().unwrap();
        for (index, before) in original_nodes {
            let after = stored_block(&path, index);
            match index {
                130 => {
                    assert_eq!(read_i32(&after[5..], 0).unwrap(), 131);
                    assert_eq!(&before[65..], &after[65..], "stale map tail must survive");
                }
                133 => {
                    assert_eq!(read_i32(&after[5..], 0).unwrap(), 134);
                    assert_eq!(&before[21..], &after[21..], "stale free tail must survive");
                }
                _ => assert_eq!(
                    after, before,
                    "downstream old node {index} must be retained"
                ),
            }
        }

        let after_header = header(&path);
        assert_eq!(
            after_header.first_free_index,
            before_header.first_free_index
        );
        let physical_free = stored_block(&path, 129);
        assert_eq!(physical_free[0], gbf::EMPTY_BUFFER);
        assert_eq!(read_i32(&physical_free, 1).unwrap(), 128);
        assert_eq!(
            physical_free[5..],
            original_physical_free[5..],
            "physical-free payload must not be cleared"
        );
        let mut reopened = BufferFile::open(&path, true).unwrap();
        assert_eq!(reopened.get_free_indexes(), (6..=129).collect::<Vec<_>>());
        reopened.close().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn free_array_order_controls_lifo_physical_allocation() {
        let (path, mut file) = create("lifo", 1019);
        for id in 0..6 {
            put(&mut file, id, id as u8);
        }
        file.close().unwrap();
        drop(file);
        let mut write = RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new()).unwrap();
        for id in 0..6 {
            assert_eq!(write.map.get(id), Some(id));
        }
        write.set_free_index_list(&[4, 2, 3, 1, 0]).unwrap();
        assert_eq!(write.indexes.free_indexes(), [4, 2, 3, 1, 0]);
        put(&mut write, 90, 9);
        put(&mut write, 91, 8);
        assert_eq!(write.map.get(90), Some(0));
        assert_eq!(write.map.get(91), Some(1));
        write.close().unwrap();
        drop(write);

        let head = header(&path);
        let free = head.param(FREE_KEY).unwrap();
        assert_eq!(head.param(FREE_SIZE_KEY), Some(5));
        let node = block(&path, free);
        assert_eq!(
            (4..24)
                .step_by(4)
                .map(|offset| read_i32(&node, offset).unwrap())
                .collect::<Vec<_>>(),
            [0, 1, 2, 3, 4],
            "source free entries must be persisted in ascending order"
        );
        assert_eq!(read_i32(&node, 24).unwrap(), -1);
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert_eq!(read.free_indexes, [0, 1, 2, 3, 4]);
        read.close().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn timestamp_is_persisted_and_bounded_by_close() {
        let (path, mut file) = create("timestamp", 1019);
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        file.close().unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let stamp = file.timestamp();
        assert!((before..=after).contains(&stamp));
        drop(file);
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert_eq!(read.timestamp(), stamp);
        read.close().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn valid_and_source_checks_reject_mismatched_or_invalid_snapshots() {
        let path = snapshot("valid", 1019);
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert!(!read.is_valid_for(1));
        read.close().unwrap();
        assert_eq!(
            RecoveryFile::open_write(&path, 1, Vec::new())
                .unwrap_err()
                .message(),
            "Recovery file not associated with source file"
        );
        patch_header(&path, |head| {
            head.params.retain(|(name, _)| name != VALID_KEY)
        });
        assert_eq!(
            RecoveryFile::open_read(&path).unwrap_err().message(),
            "Corrupt recovery file"
        );
        // Recreate a valid snapshot, then invalidate its publication flag.
        std::fs::remove_file(path).unwrap();
        let path = snapshot("invalid", 1019);
        patch_header(&path, |head| {
            if let Some((_, value)) = head.params.iter_mut().find(|(name, _)| name == VALID_KEY) {
                *value = 0;
            }
        });
        assert!(!RecoveryFile::open_read(&path)
            .unwrap()
            .is_valid_for(0x1122_3344_5566_7788));
        assert_eq!(
            RecoveryFile::open_write(&path, 0x1122_3344_5566_7788, Vec::new())
                .unwrap_err()
                .message(),
            "Can not update invalid recovery file"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn every_required_parameter_is_checked_and_magic_has_java_error() {
        for key in [
            MAGIC_KEY,
            SRC_HI,
            SRC_LOW,
            COUNT_KEY,
            MAP_KEY,
            FREE_KEY,
            FREE_SIZE_KEY,
        ] {
            let path = snapshot("missing", 1019);
            patch_header(&path, |head| head.params.retain(|(name, _)| name != key));
            let error = RecoveryFile::open_read(&path).unwrap_err();
            assert_eq!(error.message(), "Corrupt recovery file");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn corrupt_map_duplicate_negative_out_of_range_and_cycle_are_rejected() {
        let path = path("bad-map");
        let mut write =
            RecoveryFile::create(&path, 0x1122_3344_5566_7788, 400, 507, Vec::new()).unwrap();
        for id in 0..130 {
            put(&mut write, id, id as u8);
        }
        write.close().unwrap();
        let map = header(&path).param(MAP_KEY).unwrap();
        assert_eq!(read_i32(&block(&path, map), 4).unwrap(), 0);
        assert_eq!(read_i32(&block(&path, map), 12).unwrap(), 1);
        let original = block(&path, map);
        for (offset, bytes) in [
            (12, 0i32.to_be_bytes().as_slice()),
            (8, (-1i32).to_be_bytes().as_slice()),
            (16, 0i32.to_be_bytes().as_slice()),
            (8, 999i32.to_be_bytes().as_slice()),
            (4, (-2i32).to_be_bytes().as_slice()),
            (0, map.to_be_bytes().as_slice()),
            (0, 999i32.to_be_bytes().as_slice()),
            (0, (-2i32).to_be_bytes().as_slice()),
        ] {
            patch_block(&path, map, 0, &original);
            patch_block(&path, map, offset, bytes);
            assert_eq!(
                read_i32(&block(&path, map), offset).unwrap(),
                i32::from_be_bytes(bytes.try_into().unwrap())
            );
            let mut direct = BufferFile::open(&path, true).unwrap();
            let mut payload = vec![0; direct.buffer_size()];
            direct.get_buffer(map, &mut payload).unwrap();
            assert_eq!(
                read_i32(&payload, offset).unwrap(),
                i32::from_be_bytes(bytes.try_into().unwrap()),
                "BufferFile must read patched node"
            );
            drop(direct);
            let before_open = std::fs::read(&path).unwrap();
            let before_offset =
                (map as u64 + 1) * header(&path).block_size as u64 + 5 + offset as u64;
            assert_eq!(
                i32::from_be_bytes(
                    before_open[before_offset as usize..before_offset as usize + 4]
                        .try_into()
                        .unwrap()
                ),
                i32::from_be_bytes(bytes.try_into().unwrap()),
                "patch must persist before recovery open"
            );
            match RecoveryFile::open_read(&path) {
                Err(error) => assert_eq!(error.message(), BAD_MAP),
                Ok(_) => {
                    assert_eq!(
                        std::fs::read(&path).unwrap(),
                        before_open,
                        "opening must not rewrite the snapshot"
                    );
                    panic!("corruption at offset {offset} was accepted")
                }
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn corrupt_free_cases_are_independent_and_cover_bounds_empty_and_size() {
        #[derive(Debug, Clone, Copy)]
        enum Corruption {
            BadHeadNegative,
            BadHeadOutOfRange,
            BadNextNegative,
            BadNextOutOfRange,
            CyclicNext,
            EmptyNode,
            SizeTooSmall,
            SizeTooLarge,
        }

        let path = path("bad-free");
        let mut write =
            RecoveryFile::create(&path, 0x1122_3344_5566_7788, 200, 507, Vec::new()).unwrap();
        write
            .set_free_index_list(&(0..130).collect::<Vec<_>>())
            .unwrap();
        write.close().unwrap();
        let original_header = header(&path);
        let free = original_header.param(FREE_KEY).unwrap();
        let original_node = stored_block(&path, free);
        assert_eq!(read_i32(&original_node[5..], 0).unwrap(), free + 1);

        for corruption in [
            Corruption::BadHeadNegative,
            Corruption::BadHeadOutOfRange,
            Corruption::BadNextNegative,
            Corruption::BadNextOutOfRange,
            Corruption::CyclicNext,
            Corruption::EmptyNode,
            Corruption::SizeTooSmall,
            Corruption::SizeTooLarge,
        ] {
            patch_stored_block(&path, free, &original_node);
            restore_header(&path, &original_header);
            match corruption {
                Corruption::BadHeadNegative => patch_header(&path, |head| {
                    if let Some((_, value)) =
                        head.params.iter_mut().find(|(name, _)| name == FREE_KEY)
                    {
                        *value = -2;
                    }
                }),
                Corruption::BadHeadOutOfRange => patch_header(&path, |head| {
                    if let Some((_, value)) =
                        head.params.iter_mut().find(|(name, _)| name == FREE_KEY)
                    {
                        *value = 999;
                    }
                }),
                Corruption::BadNextNegative => {
                    patch_block(&path, free, 0, &(-2i32).to_be_bytes());
                }
                Corruption::BadNextOutOfRange => {
                    patch_block(&path, free, 0, &999i32.to_be_bytes());
                }
                Corruption::CyclicNext => patch_block(&path, free, 0, &free.to_be_bytes()),
                Corruption::EmptyNode => patch_prefix(
                    &path,
                    free,
                    gbf::BlockPrefix {
                        flags: gbf::EMPTY_BUFFER,
                        id: -1,
                    },
                ),
                Corruption::SizeTooSmall => patch_header(&path, |head| {
                    if let Some((_, value)) = head
                        .params
                        .iter_mut()
                        .find(|(name, _)| name == FREE_SIZE_KEY)
                    {
                        *value = 129;
                    }
                }),
                Corruption::SizeTooLarge => patch_header(&path, |head| {
                    if let Some((_, value)) = head
                        .params
                        .iter_mut()
                        .find(|(name, _)| name == FREE_SIZE_KEY)
                    {
                        *value = 131;
                    }
                }),
            }
            assert_eq!(
                RecoveryFile::open_read(&path).unwrap_err().message(),
                BAD_FREE,
                "independent corruption case: {corruption:?}"
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn java_free_list_entry_semantics_are_preserved() {
        let path = path("java-free-entries");
        let mut write =
            RecoveryFile::create(&path, 0x1122_3344_5566_7788, 200, 507, Vec::new()).unwrap();
        write.set_free_index_list(&[0, 0, 1]).unwrap();
        write.close().unwrap();
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert_eq!(read.free_indexes, [0, 0, 1]);
        read.close().unwrap();

        let free = header(&path).param(FREE_KEY).unwrap();
        let original = block(&path, free);
        for (value, size, expected) in [(-2i32, 0, Vec::new()), (999, 1, vec![999])] {
            patch_block(&path, free, 0, &original);
            patch_block(&path, free, 4, &value.to_be_bytes());
            patch_block(&path, free, 8, &(-1i32).to_be_bytes());
            patch_header(&path, |head| {
                if let Some((_, stored)) = head
                    .params
                    .iter_mut()
                    .find(|(name, _)| name == FREE_SIZE_KEY)
                {
                    *stored = size;
                }
            });
            assert_eq!(
                RecoveryFile::open_read(&path).unwrap().free_indexes,
                expected
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn user_parameters_filter_reserved_keys_and_clear_preserves_them() {
        let (path, mut file) = create("user", 1019);
        file.set_user_parameter("zeta", 7).unwrap();
        file.set_user_parameter("", 8).unwrap();
        file.set_user_parameter("alpha", 9).unwrap();
        file.set_parameter_order(vec!["alpha".into(), "zeta".into(), "".into()]);
        assert_eq!(file.user_parameter_names().unwrap(), ["alpha", "zeta", ""]);
        assert_eq!(file.get_user_parameter("").unwrap(), Some(8));
        file.set_user_parameter(MAGIC_KEY, 0).unwrap();
        assert_eq!(file.get_user_parameter(MAGIC_KEY).unwrap(), Some(0));
        file.set_user_parameter(MAGIC_KEY, MAGIC).unwrap();
        file.clear_user_parameters().unwrap();
        assert!(file.user_parameter_names().unwrap().is_empty());
        assert_eq!(file.get_user_parameter(MAGIC_KEY).unwrap(), Some(MAGIC));
        file.close().unwrap();
        assert_eq!(header(&path).param(VALID_KEY), Some(VALID));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn explicit_parameter_order_controls_disk_layout_and_survives_reopen() {
        let (path, mut file) = create("param-order", 1019);
        file.set_user_parameter("zeta", 7).unwrap();
        file.set_user_parameter("alpha", 9).unwrap();
        file.set_user_parameter("", 8).unwrap();
        file.set_parameter_order(vec!["alpha".into(), "zeta".into(), "".into()]);
        file.close().unwrap();
        let head = header(&path);
        assert_eq!(
            head.params[..3]
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["alpha", "zeta", ""]
        );
        drop(file);
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert_eq!(read.user_parameter_names().unwrap(), ["alpha", "zeta", ""]);
        assert_eq!(read.get_user_parameter("").unwrap(), Some(8));
        read.close().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn closed_and_read_only_errors_use_java_messages() {
        let path = snapshot("errors", 1019);
        let mut read = RecoveryFile::open_read(&path).unwrap();
        assert_eq!(
            read.put_buffer(1, &[0; 1019]).unwrap_err().message(),
            READ_ONLY
        );
        assert_eq!(read.remove_buffer(1).unwrap_err().message(), READ_ONLY);
        read.close().unwrap();
        assert_eq!(read.remove_buffer(1).unwrap_err().message(), CLOSED);
        std::fs::remove_file(path).unwrap();

        let (path, mut write) = create("closed", 1019);
        write.close().unwrap();
        assert_eq!(
            write.get_buffer(1, &mut [0; 1019]).unwrap_err().message(),
            CLOSED
        );
        assert_eq!(write.user_parameter_names().unwrap_err().message(), CLOSED);
        std::fs::remove_file(path).unwrap();
    }

    fn candidate(tag: &str, timestamp: i64, valid_for_source: bool) -> SnapshotCandidate {
        SnapshotCandidate {
            path: PathBuf::from(tag),
            valid_for_source,
            timestamp,
        }
    }

    #[test]
    fn selection_matches_recovery_mgr_rules() {
        let a = candidate("a", 100, true);
        let b = candidate("b", 200, true);
        assert_eq!(select_snapshot(None, None), Selection::None);
        assert_eq!(select_snapshot(Some(&a), None), Selection::A);
        assert_eq!(select_snapshot(None, Some(&b)), Selection::B);
        assert_eq!(select_snapshot(Some(&a), Some(&b)), Selection::B);
        assert_eq!(select_snapshot(Some(&b), Some(&a)), Selection::A);
        let same = candidate("b2", 100, true);
        assert_eq!(
            select_snapshot(Some(&a), Some(&same)),
            Selection::AmbiguousEqualTimestamp
        );
    }

    #[test]
    fn selection_ignores_candidates_for_another_source() {
        let a = candidate("a", 100, false);
        let b = candidate("b", 200, true);
        assert_eq!(select_snapshot(Some(&a), None), Selection::None);
        assert_eq!(select_snapshot(Some(&a), Some(&b)), Selection::B);
        assert_eq!(
            select_snapshot(Some(&a), Some(&candidate("b2", 100, false))),
            Selection::None
        );
    }

    #[test]
    fn probe_reads_embedded_timestamp_and_swallows_failures() {
        let snapshot_path = snapshot("probe", 1019);
        let probed =
            probe_candidate(&snapshot_path, 0x1122_3344_5566_7788).expect("valid snapshot");
        assert!(probed.valid_for_source);
        assert_eq!(probed.path, snapshot_path);
        let read = RecoveryFile::open_read(&snapshot_path).unwrap();
        assert_eq!(probed.timestamp, read.timestamp());
        drop(read);
        let wrong_source = probe_candidate(&snapshot_path, 0x1).expect("file still parses");
        assert!(!wrong_source.valid_for_source);
        std::fs::remove_file(&snapshot_path).unwrap();
        assert!(probe_candidate(&snapshot_path, 0x1122_3344_5566_7788).is_none());

        let junk = path("probe-junk");
        std::fs::write(&junk, b"junk").unwrap();
        assert!(probe_candidate(&junk, 0x1122_3344_5566_7788).is_none());
        std::fs::remove_file(junk).unwrap();
    }
}
