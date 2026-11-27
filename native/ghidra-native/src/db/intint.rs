//! Rust port of Ghidra's `IntIntHashtable` / `IntKeyIndexer` / `IntListIndexer`.
//!
//! Bucket order, compact key indexes, deletion holes and growth are deliberately
//! reproduced rather than replaced by a sorted map: recovery-file bytes depend on
//! `IntIntHashtable.getKeys()`.

const END: i32 = -1;
const PRIMES: [i32; 28] = [
    17, 37, 67, 131, 257, 521, 1031, 2053, 4099, 8209, 16411, 29251, 65537, 131101, 262147, 524309,
    1048583, 2097169, 4194319, 8388617, 16777259, 33554467, 67108879, 134217757, 268435459,
    536870923, 1073741827, 2147483647,
];

fn next_prime(n: i32) -> i32 {
    PRIMES.into_iter().find(|&prime| prime > n).unwrap_or(0)
}

/// Integer-key/value table with Java-compatible bucket enumeration.
#[derive(Debug, Clone)]
pub struct IntIntHashtable {
    keys: Vec<i32>,
    values: Vec<i32>,
    heads: Vec<i32>,
    links: Vec<i32>,
    free_ptr: i32,
    size: i32,
}

impl IntIntHashtable {
    /// Java's default constructor starts at `Prime.nextPrime(3)`.
    pub fn new() -> Self {
        Self::with_capacity(3)
    }

    /// Create a table, rounding capacity to the next strictly larger prime.
    pub fn with_capacity(capacity: i32) -> Self {
        let capacity = next_prime(capacity);
        assert!(capacity > 0, "Maximum capacity reached");
        // IntIntHashtable rounds once, then IntKeyIndexer rounds again.
        let index_capacity = next_prime(capacity);
        let mut links: Vec<i32> = (0..index_capacity).map(|i| i + 1).collect();
        links[index_capacity as usize - 1] = END;
        Self {
            keys: vec![0; index_capacity as usize],
            values: vec![0; capacity as usize],
            heads: vec![END; index_capacity as usize],
            links,
            free_ptr: 0,
            size: 0,
        }
    }

    /// Current value-array prime capacity (Java's outer `capacity` field).
    pub fn capacity(&self) -> i32 {
        self.values.len() as i32
    }

    fn index_capacity(&self) -> i32 {
        self.keys.len() as i32
    }

    /// Insert or replace a value, preserving the existing compact key index.
    pub fn put(&mut self, key: i32, value: i32) {
        if let Some(index) = self.find_key(key) {
            self.values[index as usize] = value;
            return;
        }
        if self.size >= self.index_capacity() {
            self.grow_keys();
        }
        let index = self.allocate();
        if index >= self.capacity() {
            self.grow_values();
        }
        self.keys[index as usize] = key;
        self.values[index as usize] = value;
        let bucket = self.bucket(key);
        self.links[index as usize] = self.heads[bucket];
        self.heads[bucket] = index;
    }

    /// Look up a value.
    pub fn get(&self, key: i32) -> Option<i32> {
        self.find_key(key).map(|index| self.values[index as usize])
    }

    /// Remove a key, returning its old value and reusing the key-index hole.
    pub fn remove(&mut self, key: i32) -> Option<i32> {
        let index = self.find_key(key)?;
        let bucket = self.bucket(key);
        let head = self.heads[bucket];
        if head == index {
            self.heads[bucket] = self.links[index as usize];
        } else {
            let mut previous = head;
            while self.links[previous as usize] != END {
                if self.links[previous as usize] == index {
                    self.links[previous as usize] = self.links[index as usize];
                    break;
                }
                previous = self.links[previous as usize];
            }
        }
        let value = self.values[index as usize];
        self.links[index as usize] = self.free_ptr;
        self.free_ptr = index;
        self.size -= 1;
        Some(value)
    }

    /// Whether a key is present.
    pub fn contains(&self, key: i32) -> bool {
        self.find_key(key).is_some()
    }

    /// Number of live entries.
    pub fn size(&self) -> i32 {
        self.size
    }

    /// Remove every entry without shrinking the table.
    pub fn remove_all(&mut self) {
        self.heads.fill(END);
        let mut links: Vec<i32> = (0..self.index_capacity()).map(|i| i + 1).collect();
        let last = links.len() - 1;
        links[last] = END;
        self.links = links;
        self.free_ptr = 0;
        self.size = 0;
    }

    /// Java `getKeys()`: ascending bucket, then linked-list head order.
    pub fn keys(&self) -> Vec<i32> {
        let mut out = Vec::with_capacity(self.size as usize);
        for &head in &self.heads {
            let mut index = head;
            while index != END {
                out.push(self.keys[index as usize]);
                index = self.links[index as usize];
            }
        }
        out
    }

    fn bucket(&self, key: i32) -> usize {
        ((key & i32::MAX) % self.index_capacity()) as usize
    }

    fn find_key(&self, key: i32) -> Option<i32> {
        let mut index = self.heads[self.bucket(key)];
        while index != END {
            if self.keys[index as usize] == key {
                return Some(index);
            }
            index = self.links[index as usize];
        }
        None
    }

    fn allocate(&mut self) -> i32 {
        debug_assert_ne!(self.free_ptr, END, "caller grows a full indexer first");
        let index = self.free_ptr;
        self.free_ptr = self.links[index as usize];
        self.links[index as usize] = END;
        self.size += 1;
        index
    }

    fn grow_keys(&mut self) {
        let old_capacity = self.index_capacity();
        let new_capacity = next_prime(old_capacity * 2);
        assert!(new_capacity > old_capacity, "Maximum capacity reached");
        self.keys.resize(new_capacity as usize, 0);
        self.links
            .extend((old_capacity..new_capacity).map(|i| i + 1));
        self.heads.resize(new_capacity as usize, END);
        let old_keys = self.keys[..old_capacity as usize].to_vec();
        let mut links: Vec<i32> = (0..new_capacity).map(|i| i + 1).collect();
        links[new_capacity as usize - 1] = END;
        self.links = links;
        self.heads.fill(END);
        self.free_ptr = 0;
        self.size = 0;
        // Java grows only when full: compact indexes and values stay unchanged.
        for key in old_keys {
            let index = self.allocate();
            self.keys[index as usize] = key;
            let bucket = self.bucket(key);
            self.links[index as usize] = self.heads[bucket];
            self.heads[bucket] = index;
        }
    }

    fn grow_values(&mut self) {
        let new_capacity = self.index_capacity();
        self.values.resize(new_capacity as usize, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_java_fixture_insert_update_delete_and_hole_reuse() {
        let mut table = IntIntHashtable::new();
        assert_eq!(table.index_capacity(), 37);
        assert_eq!(*table.links.last().unwrap(), END);
        for key in [17, 3, 52, 36, 3, -1, i32::MIN, 88, 5, 122, 71] {
            table.put(key, key.wrapping_mul(10));
        }
        assert_eq!(
            table.keys(),
            [-2147483648, 3, 5, 122, 88, 52, 17, -1, 71, 36]
        );
        assert_eq!(table.size(), 10);
        assert_eq!(table.get(3), Some(30));
        assert_eq!(table.get(999), None);
        let hole = table.find_key(36).unwrap();
        let next_free = table.free_ptr;
        assert_eq!(table.remove(36), Some(360));
        assert_eq!(table.remove(36), None);
        assert_eq!(table.free_ptr, hole);
        table.put(70, 700);
        assert_eq!(
            table.find_key(70),
            Some(hole),
            "the smallest compact-index hole must be reused"
        );
        assert_eq!(table.free_ptr, next_free);
        assert_eq!(
            table.keys(),
            [-2147483648, 3, 5, 122, 88, 52, 17, -1, 70, 71]
        );
        assert_eq!(table.get(70), Some(700));
    }

    #[test]
    fn clear_reinsert_and_growth_match_java_fixture_bucket_order() {
        let mut table = IntIntHashtable::new();
        for key in [17, 3, 52, 36, 3, -1, i32::MIN, 88, 5, 122, 71] {
            table.put(key, key);
        }
        table.remove_all();
        assert_eq!(table.size(), 0);
        assert!(table.keys().is_empty());
        for key in [36, 52, 17, 3, 122] {
            table.put(key, key);
        }
        assert_eq!(table.keys(), [3, 122, 52, 17, 36]);

        let mut grown = IntIntHashtable::with_capacity(3);
        for key in [0, 1, 2] {
            grown.put(key, key);
        }
        assert_eq!(grown.capacity(), 17);
        for key in [3, 17, 36, 52, 71, 88, 122] {
            grown.put(key, key);
        }
        assert_eq!(grown.capacity(), 17);
        assert_eq!(grown.keys(), [0, 1, 2, 3, 122, 88, 52, 17, 71, 36]);
        assert_eq!(grown.get(17), Some(17));
        for key in 38..=70 {
            grown.put(key, key * 10);
        }
        assert_eq!(grown.index_capacity(), 131);
        assert_eq!(grown.capacity(), 131);
        assert_eq!(grown.size(), 42);
        assert_eq!(
            grown.keys(),
            [
                0, 1, 2, 3, 17, 36, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
                54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 88, 122
            ]
        );
        assert_eq!(grown.get(17), Some(17));
        assert_eq!(grown.get(70), Some(700));
    }

    #[test]
    fn java_collision_chain_deletes_head_middle_and_tail_and_reuses_holes() {
        for (removed, expected_keys, expected_hole) in [
            (75, vec![38, 1, 100], 2),
            (38, vec![75, 1, 100], 1),
            (1, vec![75, 38, 100], 0),
        ] {
            let mut table = IntIntHashtable::new();
            for key in [1, 38, 75] {
                table.put(key, key * 10);
            }
            assert_eq!(table.index_capacity(), 37);
            assert_eq!(table.keys(), [75, 38, 1]);
            assert_eq!(table.heads[1], 2);
            assert_eq!(table.links[2], 1);
            assert_eq!(table.links[1], 0);
            assert_eq!(table.links[0], END);

            assert_eq!(table.find_key(removed), Some(expected_hole));
            let next_free = table.free_ptr;
            assert_eq!(table.remove(removed), Some(removed * 10));
            assert_eq!(table.keys(), expected_keys[..2]);
            assert_eq!(table.free_ptr, expected_hole);
            table.put(100, 1000);
            assert_eq!(table.find_key(100), Some(expected_hole));
            assert_eq!(table.free_ptr, next_free);
            assert_eq!(table.keys(), expected_keys);
        }
    }

    #[test]
    fn java_collision_chain_order_survives_growth_to_131() {
        let mut table = IntIntHashtable::new();
        for key in 0..38 {
            table.put(key, key);
        }
        assert_eq!(table.index_capacity(), 131);
        assert_eq!(table.capacity(), 131);
        // Key 1 already exists; 132 and 263 collide with it after rehashing.
        table.put(1, 10);
        table.put(132, 1320);
        table.put(263, 2630);
        assert_eq!(table.heads[1], 39);
        assert_eq!(table.links[39], 38);
        assert_eq!(table.links[38], 1);
        assert_eq!(table.links[1], END);
        assert_eq!(table.keys()[..6], [0, 263, 132, 1, 2, 3]);
        assert_eq!(table.size(), 40);
        assert_eq!(table.get(263), Some(2630));
    }

    #[test]
    fn duplicate_detection_survives_index_growth() {
        let mut table = IntIntHashtable::new();
        for key in 0..130 {
            table.put(key, key);
        }
        assert!(table.contains(0));
        assert!(table.contains(129));
        table.put(0, 999);
        assert_eq!(table.size(), 130);
        assert_eq!(table.get(0), Some(999));
    }
}
