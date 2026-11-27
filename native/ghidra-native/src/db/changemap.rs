//! Java `ChangeMap` parity: an LSB-first modification bitmap.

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
    /// As in Java, callers supply non-negative database indexes.
    pub fn has_changed(&self, index: i64) -> bool {
        let Some(data) = self.map_data.as_deref() else {
            return true;
        };
        assert!(index >= 0, "negative change-map index");
        if index > self.max_index {
            return true;
        }
        let byte = data[index as usize / 8];
        byte & (1u8 << (index % 8)) != 0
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
            assert!(index >= 0, "negative change-map index");
            let byte = &mut data[index as usize / 8];
            *byte |= 1u8 << (index % 8);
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
            assert!(index >= 0, "negative change-map index");
            let byte = &mut data[index as usize / 8];
            *byte &= !(1u8 << (index % 8));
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
fn empty_map_ignores_index_updates() {
    let mut map = ChangeMap::new(Some(Vec::new()));
    map.set_changed_indexes(&[0, 7]);
    map.set_unchanged_indexes(&[0, 7]);
    assert_eq!(map.get_data(), Some([].as_slice()));
}
