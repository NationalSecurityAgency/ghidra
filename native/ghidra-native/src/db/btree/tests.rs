//! Task 2 golden vectors and persistent fixed-node read-path tests,
//! plus Task 3 Java-compatible fixed-record insertion vectors.

use std::sync::{Arc, Mutex};

use super::super::bmgr::Bm;
use super::super::ffi_bmgr;
use super::{engine, Node, NodeCache};
use crate::GN_E_INTERNAL;

const TYPE_OFFSET: usize = 0;
const COUNT_OFFSET: usize = 1;
const INTERIOR_HEADER: usize = 5;
const INTERIOR_ENTRY: usize = 12;
const LEAF_HEADER: usize = 13;
const KEY_SIZE: usize = 8;

fn put_i32(buf: &mut [u8], offset: usize, value: i32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_i64(buf: &mut [u8], offset: usize, value: i64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

// Hand-encoded from LongKeyInteriorNode's layout, not produced by the codec.
fn interior_golden() -> Vec<u8> {
    let mut buf = vec![0x5a; 64];
    buf[TYPE_OFFSET] = 0;
    put_i32(&mut buf, COUNT_OFFSET, 3);
    for (index, (key, child)) in [(i64::MIN, 7i32), (-4, 8), (i64::MAX, 9)]
        .into_iter()
        .enumerate()
    {
        let offset = INTERIOR_HEADER + index * INTERIOR_ENTRY;
        put_i64(&mut buf, offset, key);
        put_i32(&mut buf, offset + KEY_SIZE, child);
    }
    buf
}

// Hand-encoded from FixedRecNode's layout, including leaf links.
fn fixed_leaf_golden(record_length: usize) -> Vec<u8> {
    let mut buf = vec![0xa5; 64];
    buf[TYPE_OFFSET] = 2;
    put_i32(&mut buf, COUNT_OFFSET, 2);
    put_i32(&mut buf, 5, 6);
    put_i32(&mut buf, 9, 10);
    let entry = KEY_SIZE + record_length;
    for (index, (key, body)) in [(-8i64, b"ab".as_slice()), (99, b"cd".as_slice())]
        .into_iter()
        .enumerate()
    {
        let offset = LEAF_HEADER + index * entry;
        put_i64(&mut buf, offset, key);
        if body.len() == record_length {
            buf[offset + KEY_SIZE..offset + entry].copy_from_slice(body);
        }
    }
    buf
}

struct Fixture {
    bm: Arc<Mutex<Bm>>,
    handle: u64,
}

impl Fixture {
    fn new() -> Self {
        let mut handle = 0u64;
        assert_eq!(
            ffi_bmgr::gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut handle),
            crate::GN_OK
        );
        assert_ne!(handle, 0);
        Self {
            bm: ffi_bmgr::lookup_cell(handle).expect("registered bmgr"),
            handle,
        }
    }

    fn install(&self, bytes: &[u8]) -> i32 {
        let mut bm = self.bm.lock().unwrap();
        let (id, mut buffer) = bm.create_buffer().unwrap();
        assert!(bytes.len() <= buffer.len());
        buffer[..bytes.len()].copy_from_slice(bytes);
        bm.release_buffer(id, &buffer, true, false).unwrap();
        id
    }

    fn replace(&self, id: i32, bytes: &[u8]) {
        let mut bm = self.bm.lock().unwrap();
        let mut buffer = bm.get_buffer(id).unwrap();
        assert!(bytes.len() <= buffer.len());
        buffer[..bytes.len()].copy_from_slice(bytes);
        bm.release_buffer(id, &buffer, true, false).unwrap();
    }

    fn open(&self, root: i32) -> u64 {
        engine::open_table(self.handle, root, 7, &[4], Some(2)).expect("open table")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        ffi_bmgr::gn_bmgr_dispose(self.handle);
    }
}

// Two children with disjoint keys and separators equal to child minimum keys.
fn install_tree(fixture: &Fixture) -> i32 {
    let left = fixture.install(&fixed_leaf_golden(2));
    let mut right_bytes = fixed_leaf_golden(2);
    put_i64(&mut right_bytes, LEAF_HEADER, -4);
    put_i64(&mut right_bytes, LEAF_HEADER + 10, 99);
    let right = fixture.install(&right_bytes);
    let mut root = interior_golden();
    put_i32(&mut root, COUNT_OFFSET, 2);
    put_i64(&mut root, INTERIOR_HEADER, -8);
    put_i32(&mut root, INTERIOR_HEADER + KEY_SIZE, left);
    put_i64(&mut root, INTERIOR_HEADER + INTERIOR_ENTRY, -4);
    put_i32(
        &mut root,
        INTERIOR_HEADER + INTERIOR_ENTRY + KEY_SIZE,
        right,
    );
    assert_eq!(i64::from_be_bytes(root[17..25].try_into().unwrap()), -4);
    fixture.install(&root)
}

// Hand-encoded from FixedRecNode's layout, including leaf links. Capacity is
// exactly one 1019-byte Bm payload; keys are consecutive integers starting at 0.
fn fixed_leaf_keys(keys: &[i64], previous: i32, next: i32) -> Vec<u8> {
    let mut buf = vec![0xa5; 1019];
    buf[TYPE_OFFSET] = 2;
    put_i32(&mut buf, COUNT_OFFSET, keys.len() as i32);
    put_i32(&mut buf, 5, previous);
    put_i32(&mut buf, 9, next);
    for (index, key) in keys.iter().enumerate() {
        let offset = LEAF_HEADER + index * 10;
        put_i64(&mut buf, offset, *key);
        buf[offset + KEY_SIZE..offset + 10].copy_from_slice(&body_for(*key));
    }
    buf
}

fn interior_children(children: &[(i64, i32)]) -> Vec<u8> {
    let mut buf = vec![0x5a; 1019];
    buf[TYPE_OFFSET] = 0;
    put_i32(&mut buf, COUNT_OFFSET, children.len() as i32);
    for (index, (key, child)) in children.iter().enumerate() {
        put_i64(&mut buf, INTERIOR_HEADER + index * INTERIOR_ENTRY, *key);
        put_i32(
            &mut buf,
            INTERIOR_HEADER + index * INTERIOR_ENTRY + KEY_SIZE,
            *child,
        );
    }
    buf
}

fn body_for(key: i64) -> Vec<u8> {
    vec![key as u8, (key >> 8) as u8]
}

mod fixed_put {
    use super::*;

    struct Tree {
        fixture: Fixture,
        table: u64,
        root: i32,
    }

    impl Tree {
        fn new(root: i32) -> Self {
            let fixture = Fixture::new();
            let table = fixture.open(root);
            Self {
                fixture,
                table,
                root,
            }
        }

        fn put(&mut self, key: i64, inserted: bool) {
            let (root, actual_inserted) =
                engine::put_body(self.table, key, &body_for(key)).expect("put body");
            assert_eq!(actual_inserted, inserted);
            self.root = root;
        }

        fn leaf(&self, id: i32) -> (Vec<i64>, i32, i32) {
            let mut cache = NodeCache::new(Arc::clone(&self.fixture.bm));
            let node = cache.get(id).unwrap();
            let leaf = node.as_fixed_leaf(2).unwrap();
            let result = (
                (0..leaf.key_count()).map(|index| leaf.key(index)).collect(),
                leaf.previous_leaf(),
                leaf.next_leaf(),
            );
            cache.release_all().unwrap();
            assert_eq!(self.fixture.bm.lock().unwrap().lock_count(), 0);
            result
        }

        fn children_of(&self, id: i32) -> Vec<(i64, i32)> {
            let mut cache = NodeCache::new(Arc::clone(&self.fixture.bm));
            let node = cache.get(id).unwrap();
            let interior = node.as_interior().unwrap();
            let result = (0..interior.key_count())
                .map(|index| (interior.key(index), interior.child(index)))
                .collect();
            cache.release_all().unwrap();
            result
        }

        fn children(&self) -> Vec<(i64, i32)> {
            self.children_of(self.root)
        }

        fn check_no_pins(&self) {
            assert_eq!(self.fixture.bm.lock().unwrap().lock_count(), 0);
            assert!(self.fixture.bm.lock().unwrap().checkpoint().unwrap());
        }
    }

    #[test]
    fn empty_table_insert_and_update_return_root_and_inserted_flag() {
        let mut tree = Tree::new(-1);
        tree.put(7, true);
        assert!(tree.root >= 0);
        let (keys, previous, next) = tree.leaf(tree.root);
        assert_eq!(keys, [7]);
        assert_eq!((previous, next), (-1, -1));
        assert_eq!(engine::get_body(tree.table, 7), Ok(Some(body_for(7))));
        tree.put(7, false);
        assert_eq!(engine::get_body(tree.table, 7), Ok(Some(body_for(7))));
        tree.check_no_pins();
    }

    #[test]
    fn inserts_into_existing_empty_leaf_and_updates_existing_record() {
        let mut tree = Tree::new(-1);
        tree.put(-5, true);
        tree.put(-5, false);
        tree.put(0, true);
        assert_eq!(tree.leaf(tree.root).0, [-5, 0]);
        assert_eq!(engine::get_body(tree.table, -5), Ok(Some(body_for(-5))));
        tree.check_no_pins();
    }

    #[test]
    fn full_rightmost_leaf_appends_one_record_leaf() {
        let keys: Vec<i64> = (0..100).collect();
        let fixture = Fixture::new();
        let root = fixture.install(&fixed_leaf_keys(&keys, -1, -1));
        let mut tree = Tree {
            fixture,
            table: 0,
            root,
        };
        tree.table = tree.fixture.open(root);
        tree.put(100, true);
        let children = tree.children();
        assert_eq!(children, [(0, root), (100, children[1].1)]);
        assert_eq!(tree.leaf(children[0].1), (keys, -1, children[1].1));
        assert_eq!(tree.leaf(children[1].1), (vec![100], children[0].1, -1));
        tree.check_no_pins();
    }

    #[test]
    fn full_root_split_updates_new_separator_for_lower_left_minimum() {
        let keys: Vec<i64> = (0..100).collect();
        let fixture = Fixture::new();
        let root = fixture.install(&fixed_leaf_keys(&keys, -1, -1));
        let mut tree = Tree {
            fixture,
            table: 0,
            root,
        };
        tree.table = tree.fixture.open(root);
        tree.put(-1, true);
        let children = tree.children();
        assert_eq!((children[0].0, children[1].0), (-1, 50));
        assert_eq!(tree.leaf(children[0].1).0, (-1..50).collect::<Vec<_>>());
        assert_eq!(tree.leaf(children[1].1).0, (50..100).collect::<Vec<_>>());
        assert_eq!(engine::get_body(tree.table, -1), Ok(Some(body_for(-1))));
        assert_eq!(engine::get_body(tree.table, 0), Ok(Some(body_for(0))));
        tree.check_no_pins();
    }

    #[test]
    fn full_nonrightmost_leaf_splits_at_half_and_preserves_links_and_separator() {
        let keys: Vec<i64> = (0..100).map(|key| key * 2).collect();
        let fixture = Fixture::new();
        let mut left_bytes = fixed_leaf_keys(&keys, -1, -1);
        let left = fixture.install(&left_bytes);
        let right = fixture.install(&fixed_leaf_keys(&[1000], left, -1));
        put_i32(&mut left_bytes, 9, right);
        fixture.replace(left, &left_bytes);
        let root = fixture.install(&interior_children(&[(0, left), (1000, right)]));
        let mut tree = Tree {
            fixture,
            table: 0,
            root,
        };
        tree.table = tree.fixture.open(root);
        tree.put(1, true);
        let children = tree.children();
        assert_eq!(children.len(), 3);
        assert_eq!(
            (children[0].0, children[1].0, children[2].0),
            (0, 100, 1000)
        );
        let middle = children[1].1;
        let mut expected_left: Vec<i64> = (0..50).map(|key| key * 2).collect();
        expected_left.insert(1, 1);
        assert_eq!(tree.leaf(left).0, expected_left);
        assert_eq!(tree.leaf(left).1, -1);
        assert_eq!(tree.leaf(left).2, middle);
        assert_eq!(
            tree.leaf(middle).0,
            (50..100).map(|key| key * 2).collect::<Vec<_>>()
        );
        assert_eq!(tree.leaf(middle).1, left);
        assert_eq!(tree.leaf(middle).2, right);
        assert_eq!(tree.leaf(right), (vec![1000], middle, -1));
        for key in 0..100 {
            assert_eq!(
                engine::get_body(tree.table, key * 2 + 1),
                Ok((key == 0).then(|| body_for(1)))
            );
        }
        tree.check_no_pins();
    }

    #[test]
    fn full_interior_splits_and_creates_two_child_root() {
        let fixture = Fixture::new();
        let mut leaves = Vec::new();
        let mut children = Vec::new();
        for index in 0..84 {
            let previous = leaves.last().copied().unwrap_or(-1);
            let keys: Vec<i64> = if index == 83 {
                (8300..8400).collect()
            } else {
                vec![index * 100]
            };
            let id = fixture.install(&fixed_leaf_keys(&keys, previous, -1));
            leaves.push(id);
            children.push((index * 100, id));
        }
        // Fill the final leaf so appending 8400 creates a child and forces the
        // already-full root interior node to split.
        let root = fixture.install(&interior_children(&children));
        let mut tree = Tree {
            fixture,
            table: 0,
            root,
        };
        tree.table = tree.fixture.open(root);
        tree.put(8400, true);
        let roots = tree.children();
        assert_eq!(roots.len(), 2);
        assert_eq!((roots[0].0, roots[1].0), (0, 4200));
        assert_eq!(roots[0].1, root);
        let left = tree.children_of(roots[0].1);
        let right = tree.children_of(roots[1].1);
        assert_eq!(left.len(), 42);
        assert_eq!(right.len(), 43);
        assert_eq!(left[0].0, 0);
        assert_eq!(left[41].0, 4100);
        assert_eq!(right[0].0, 4200);
        assert_eq!(right[41].0, 8300);
        assert_eq!(right[42].0, 8400);
        assert_ne!(right[42].1, root);
        assert_ne!(right[42].1, right[41].1);
        assert_eq!(tree.leaf(right[41].1).0, (8300..8400).collect::<Vec<_>>());
        assert_eq!(tree.leaf(right[42].1).0, [8400]);
        assert_eq!(engine::get_body(tree.table, 8400), Ok(Some(body_for(8400))));
        assert_eq!(engine::get_body(tree.table, 8399), Ok(Some(body_for(8399))));
        assert_eq!(engine::get_body(tree.table, 8401), Ok(None));
        tree.check_no_pins();
    }

    #[test]
    fn failed_leaf_append_and_split_discard_staged_bytes_and_release_pins() {
        // old_next passes root-open validation but fails once a split has
        // staged dirty bytes, exercising operation-error cleanup after staging.
        for key in [-1, 100] {
            let keys: Vec<i64> = (0..100).collect();
            let fixture = Fixture::new();
            let mut root_bytes = fixed_leaf_keys(&keys, -1, -1);
            let malformed = fixture.install(&[9; 64]);
            put_i32(&mut root_bytes, 9, malformed);
            let root = fixture.install(&root_bytes);
            let mut tree = Tree {
                fixture,
                table: 0,
                root,
            };
            tree.table = tree.fixture.open(root);
            let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
            let index_count = tree.fixture.bm.lock().unwrap().index_count();
            assert_eq!(
                engine::put_body(tree.table, key, &body_for(key)),
                Err(GN_E_INTERNAL)
            );
            assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
            // Only BufferMgr's empty allocation/free record is committed; no
            // staged mutation of the original leaf is flushed.
            assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count + 1);
            assert!(tree.fixture.bm.lock().unwrap().checkpoint().is_ok());
            assert_eq!(tree.leaf(root), (keys, -1, malformed));
            assert_eq!(engine::get_body(tree.table, key), Ok(None));
            assert_eq!(engine::get_body(tree.table, 0), Ok(Some(body_for(0))));
            assert_eq!(
                tree.fixture.bm.lock().unwrap().index_count(),
                index_count + 1
            );
            // Abort frees the newly created node as empty through BufferMgr;
            // no unreferenced populated node remains.
            let mut bm = tree.fixture.bm.lock().unwrap();
            assert!(bm.get_buffer(index_count).is_err());
            drop(bm);
            assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
            assert!(tree.fixture.bm.lock().unwrap().checkpoint().is_ok());
        }
    }

    #[test]
    fn java_golden_ascending_sequence_matches_leaf_counts_and_separators() {
        let mut tree = Tree::new(-1);
        for key in 0..200 {
            tree.put(key, true);
        }
        let children = tree.children();
        assert_eq!(
            children.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [0, 100]
        );
        let first: Vec<i64> = (0..100).collect();
        let second: Vec<i64> = (100..200).collect();
        assert_eq!(tree.leaf(children[0].1), (first.clone(), -1, children[1].1));
        assert_eq!(tree.leaf(children[1].1), (second, children[0].1, -1));
        for key in 0..200 {
            assert_eq!(engine::get_body(tree.table, key), Ok(Some(body_for(key))));
        }
        assert_eq!(engine::get_body(tree.table, 200), Ok(None));
        tree.check_no_pins();
    }

    #[test]
    fn rejects_wrong_record_length_without_changing_root_or_leaking_pins() {
        let mut tree = Tree::new(-1);
        let (root, inserted) = engine::put_body(tree.table, 1, &body_for(1)).expect("initial put");
        assert!(inserted);
        tree.root = root;
        assert_eq!(engine::put_body(tree.table, 2, &[0; 3]), Err(GN_E_INTERNAL));
        assert_eq!(tree.root, root);
        assert_eq!(engine::get_body(tree.table, 2), Ok(None));
        assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
        tree.check_no_pins();
    }
}

mod fixed_delete {
    use super::*;
    use std::collections::BTreeMap;

    struct Tree {
        fixture: Fixture,
        table: u64,
        root: i32,
    }

    impl Tree {
        fn new(root: i32) -> Self {
            Self::from_fixture(Fixture::new(), root)
        }

        fn from_fixture(fixture: Fixture, root: i32) -> Self {
            let table =
                engine::open_table(fixture.handle, root, 7, &[4], Some(2)).unwrap_or_else(|code| {
                    let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
                    panic!("open table {root}: {code}: {}", message.to_string_lossy())
                });
            Self {
                fixture,
                table,
                root,
            }
        }

        fn delete(&mut self, key: i64, deleted: bool) {
            let (root, actual_deleted) =
                engine::delete_key(self.table, key).unwrap_or_else(|code| {
                    let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
                    panic!("delete key {key}: {code}: {}", message.to_string_lossy())
                });
            assert_eq!(actual_deleted, deleted, "deleting {key}");
            self.root = root;
        }

        fn leaf(&self, id: i32) -> (Vec<i64>, i32, i32) {
            let mut cache = NodeCache::new(Arc::clone(&self.fixture.bm));
            let node = cache.get(id).unwrap();
            let leaf = node.as_fixed_leaf(2).unwrap();
            let result = (
                (0..leaf.key_count()).map(|index| leaf.key(index)).collect(),
                leaf.previous_leaf(),
                leaf.next_leaf(),
            );
            for index in 0..leaf.key_count() {
                assert_eq!(leaf.body(index), body_for(leaf.key(index)));
            }
            cache.release_all().unwrap();
            assert_eq!(self.fixture.bm.lock().unwrap().lock_count(), 0);
            result
        }

        fn children_of(&self, id: i32) -> Vec<(i64, i32)> {
            let mut cache = NodeCache::new(Arc::clone(&self.fixture.bm));
            let node = cache.get(id).unwrap();
            let interior = node.as_interior().unwrap();
            let result = (0..interior.key_count())
                .map(|index| (interior.key(index), interior.child(index)))
                .collect();
            cache.release_all().unwrap();
            result
        }

        fn children(&self) -> Vec<(i64, i32)> {
            self.children_of(self.root)
        }

        fn check_no_pins(&self) {
            assert_eq!(self.fixture.bm.lock().unwrap().lock_count(), 0);
            assert!(self.fixture.bm.lock().unwrap().checkpoint().is_ok());
        }

        // Check separator agreement, occupancy bounds, leaf ordering/links and bodies.
        fn check_model(&self, model: &BTreeMap<i64, Vec<u8>>) {
            self.check_no_pins();
            assert_eq!(self.root < 0, model.is_empty());
            if model.is_empty() {
                return;
            }
            let mut leaves = Vec::new();
            let mut seen = std::collections::HashSet::new();
            self.walk(self.root, model, &mut leaves, &mut seen);
            let mut leaf_ids = std::collections::HashSet::new();
            for (_, _, _, id) in &leaves {
                assert!(leaf_ids.insert(*id), "duplicate leaf {id}");
            }
            assert_eq!(
                leaves
                    .iter()
                    .map(|(keys, _, _, _)| keys.clone())
                    .flatten()
                    .collect::<Vec<_>>(),
                model.keys().copied().collect::<Vec<_>>()
            );
            for (index, (_, previous, next, _)) in leaves.iter().enumerate() {
                assert_eq!(*previous, if index == 0 { -1 } else { leaves[index - 1].3 });
                assert_eq!(*next, leaves.get(index + 1).map_or(-1, |entry| entry.3));
            }
        }

        fn walk(
            &self,
            id: i32,
            model: &BTreeMap<i64, Vec<u8>>,
            leaves: &mut Vec<(Vec<i64>, i32, i32, i32)>,
            seen: &mut std::collections::HashSet<i32>,
        ) {
            assert!(seen.insert(id), "cycle or duplicate child {id}");
            let mut cache = NodeCache::new(Arc::clone(&self.fixture.bm));
            let node = cache.get(id).unwrap();
            if let Some(interior) = node.as_interior() {
                assert!(interior.key_count() >= 2);
                assert!(interior.key_count() <= 84);
                let mut first = true;
                for index in 0..interior.key_count() {
                    let child_id = interior.child(index);
                    let child = cache.get(child_id).unwrap();
                    let child_min = child.as_interior().map_or_else(
                        || child.as_fixed_leaf(2).unwrap().key(0),
                        |node| node.key(0),
                    );
                    assert_eq!(interior.key(index), child_min);
                    if first && id != self.root {
                        assert!(interior.key_count() > 42);
                    }
                    first = false;
                    drop(child);
                    self.walk(child_id, model, leaves, seen);
                }
            } else {
                let leaf = node.as_fixed_leaf(2).unwrap();
                assert!(leaf.key_count() <= 100);
                let keys = (0..leaf.key_count()).map(|index| leaf.key(index)).collect();
                leaves.push((keys, leaf.previous_leaf(), leaf.next_leaf(), id));
            }
            cache.release_all().unwrap();
        }
    }

    fn linked_leaves(fixture: &Fixture, groups: &[&[i64]]) -> (Vec<i32>, Vec<(i64, i32)>) {
        let mut ids = Vec::new();
        let mut children = Vec::new();
        for (index, keys) in groups.iter().enumerate() {
            let previous = if index == 0 { -1 } else { ids[index - 1] };
            let id = fixture.install(&fixed_leaf_keys(keys, previous, -1));
            if index > 0 {
                let bytes = fixed_leaf_keys(
                    groups[index - 1],
                    if index == 1 { -1 } else { ids[index - 2] },
                    id,
                );
                fixture.replace(ids[index - 1], &bytes);
            }
            ids.push(id);
            children.push((keys[0], id));
        }
        (ids, children)
    }

    fn interior_fixture(fixture: &Fixture, counts: &[usize]) -> (i32, Vec<i32>) {
        let mut ids = Vec::new();
        let mut root_children = Vec::new();
        for (group, &count) in counts.iter().enumerate() {
            let mut leaves = Vec::new();
            let mut children = Vec::new();
            for index in 0..count {
                let base = (group * 1000 + index * 10) as i64;
                let id = fixture.install(&fixed_leaf_keys(&[base], -1, -1));
                leaves.push(id);
                children.push((base, id));
            }
            let id = fixture.install(&interior_children(&children));
            ids.push(id);
            root_children.push((children[0].0, id));
        }
        // Keep the tested parent above half-full so the assertions isolate
        // child rebalancing rather than triggering a second-level merge.
        if counts.len() > 2 {
            for index in counts.len()..44 {
                let base = 100_000 + index * 1000;
                let id = fixture.install(&interior_children(&[
                    (
                        base as i64,
                        fixture.install(&fixed_leaf_keys(&[base as i64], -1, -1)),
                    ),
                    (
                        base as i64 + 10,
                        fixture.install(&fixed_leaf_keys(&[base as i64 + 10], -1, -1)),
                    ),
                ]));
                root_children.push((base as i64, id));
            }
        }
        let parent = fixture.install(&interior_children(&root_children));
        let other = fixture.install(&interior_children(&[
            (
                1_000_000,
                fixture.install(&fixed_leaf_keys(&[1_000_000, 1_000_001], -1, -1)),
            ),
            (
                1_000_010,
                fixture.install(&fixed_leaf_keys(&[1_000_010, 1_000_011], -1, -1)),
            ),
        ]));
        let extra = fixture.install(&interior_children(&[
            (
                2_000_000,
                fixture.install(&fixed_leaf_keys(&[2_000_000, 2_000_001], -1, -1)),
            ),
            (
                2_000_010,
                fixture.install(&fixed_leaf_keys(&[2_000_010, 2_000_011], -1, -1)),
            ),
        ]));
        let root = fixture.install(&interior_children(&[
            (root_children[0].0, parent),
            (1_000_000, other),
            (2_000_000, extra),
        ]));
        (root, ids)
    }

    #[test]
    fn deletes_first_middle_and_last_key_and_shifts_bodies() {
        let fixture = Fixture::new();
        let root = fixture.install(&fixed_leaf_keys(&[10, 20, 30], -1, -1));
        let mut tree = Tree::from_fixture(fixture, root);
        tree.delete(20, true);
        assert_eq!(tree.leaf(root).0, [10, 30]);
        tree.delete(10, true);
        assert_eq!(tree.leaf(root).0, [30]);
        tree.delete(30, true);
        assert_eq!(engine::get_body(tree.table, 30), Ok(None));
        tree.check_no_pins();
    }

    #[test]
    fn missing_key_is_a_noop_even_in_single_record_leaf() {
        let fixture = Fixture::new();
        let root = fixture.install(&fixed_leaf_keys(&[10], -1, -1));
        let mut tree = Tree::from_fixture(fixture, root);
        let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
        tree.delete(9, false);
        tree.delete(11, false);
        assert_eq!(tree.leaf(root).0, [10]);
        assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count);
        tree.check_no_pins();
    }

    #[test]
    fn empty_leaf_unlinks_both_siblings_and_deletes_buffer() {
        let fixture = Fixture::new();
        let (ids, children) = linked_leaves(&fixture, &[&[10], &[20], &[30]]);
        let root = fixture.install(&interior_children(&children));
        let mut tree = Tree::from_fixture(fixture, root);
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.delete(20, true);
        assert_eq!(tree.leaf(ids[0]), (vec![10], -1, ids[2]));
        assert_eq!(tree.leaf(ids[2]), (vec![30], ids[0], -1));
        assert_eq!(
            tree.children()
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            [10, 30]
        );
        assert!(tree.fixture.bm.lock().unwrap().get_buffer(ids[1]).is_err());
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count + 1);
        assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
        tree.check_no_pins();
    }

    #[test]
    fn first_key_change_updates_all_ancestor_separators() {
        let fixture = Fixture::new();
        let (leaves, children) = linked_leaves(&fixture, &[&[10, 11], &[20, 21]]);
        let middle = fixture.install(&interior_children(&children));
        let other = fixture.install(&fixed_leaf_keys(&[1000], -1, -1));
        let root = fixture.install(&interior_children(&[(10, middle), (1000, other)]));
        let mut tree = Tree::from_fixture(fixture, root);
        tree.delete(10, true);
        assert_eq!(tree.children_of(middle)[0].0, 11);
        assert_eq!(tree.children()[0].0, 11);
        assert_eq!(tree.leaf(leaves[0]).0, [11]);
        assert_eq!(engine::get_body(tree.table, 10), Ok(None));
        assert_eq!(engine::get_body(tree.table, 11), Ok(Some(body_for(11))));
        tree.check_no_pins();
    }

    #[test]
    fn two_child_root_collapses_to_surviving_leaf() {
        let fixture = Fixture::new();
        let (ids, children) = linked_leaves(&fixture, &[&[10, 11], &[20, 21]]);
        let root = fixture.install(&interior_children(&children));
        let mut tree = Tree::from_fixture(fixture, root);
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.delete(10, true);
        tree.delete(11, true);
        assert_eq!(tree.root, ids[1]);
        assert_eq!(tree.leaf(ids[1]), (vec![20, 21], -1, -1));
        assert!(tree.fixture.bm.lock().unwrap().get_buffer(root).is_err());
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count + 2);
        tree.check_no_pins();
    }

    #[test]
    fn delete_to_empty_publishes_root_minus_one_and_frees_all_buffers() {
        let fixture = Fixture::new();
        let (ids, children) = linked_leaves(&fixture, &[&[10, 11], &[20, 21]]);
        let root = fixture.install(&interior_children(&children));
        let mut tree = Tree::from_fixture(fixture, root);
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.delete(20, true);
        assert_eq!(
            tree.children()
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            [10, 21]
        );
        tree.delete(21, true);
        assert_eq!(tree.root, ids[0]);
        tree.delete(10, true);
        tree.delete(11, true);
        assert_eq!(tree.root, -1);
        assert_eq!(engine::get_body(tree.table, 10), Ok(None));
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count + 3);
        tree.check_no_pins();
        let mut tree = tree;
        tree.put_reinsert_smoke();
    }

    impl Tree {
        fn put_reinsert_smoke(&mut self) {
            let (root, inserted) = engine::put_body(self.table, 42, &body_for(42)).unwrap();
            assert!(inserted);
            self.root = root;
            assert_eq!(self.leaf(root).0, [42]);
            self.delete(42, true);
            assert_eq!(self.root, -1);
            self.check_no_pins();
        }
    }

    #[test]
    fn interior_merge_prefers_right_sibling_and_deletes_it() {
        let fixture = Fixture::new();
        let (root, ids) = interior_fixture(&fixture, &[43, 42, 3, 2]);
        let mut tree = Tree::from_fixture(fixture, root);
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.delete(0, true);
        assert_eq!(tree.root, root);
        let parent = tree.children()[0].1;
        assert_eq!(tree.children_of(parent)[0].1, ids[0]);
        let merged = tree.children_of(ids[0]);
        assert_eq!(merged.len(), 84);
        assert_eq!(merged[0].0, 10);
        assert_eq!(merged[1].0, 20);
        assert_eq!(merged[42].0, 1000);
        assert_eq!(merged[83].0, 1410);
        assert_eq!(tree.children_of(parent)[1].1, ids[2]);
        assert!(tree.fixture.bm.lock().unwrap().get_buffer(ids[1]).is_err());
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count + 2);
        tree.check_no_pins();
    }

    #[test]
    fn interior_redistribution_prefers_right_sibling_over_left() {
        let fixture = Fixture::new();
        let (root, ids) = interior_fixture(&fixture, &[42, 43, 82]);
        let mut tree = Tree::from_fixture(fixture, root);
        tree.delete(1000, true);
        assert_eq!(tree.root, root);
        let parent = tree.children()[0].1;
        assert_eq!(tree.children_of(parent)[1].0, 1010);
        assert_eq!(tree.children_of(parent)[2].0, tree.children_of(ids[2])[0].0);
        assert_eq!(tree.children_of(ids[0]).len(), 42);
        assert_eq!(tree.children_of(ids[1]).len(), 62);
        tree.check_no_pins();
    }

    #[test]
    fn rightmost_interior_redistributes_with_left_sibling() {
        let fixture = Fixture::new();
        let (root, ids) = interior_fixture(&fixture, &[82, 43]);
        let mut tree = Tree::from_fixture(fixture, root);
        tree.delete(1000, true);
        assert_eq!(tree.root, root);
        assert_eq!(tree.children_of(ids[0]).len(), 62);
        assert_eq!(tree.children_of(ids[1]).len(), 62);
        let parent = tree.children()[0].1;
        assert_eq!(tree.children_of(parent)[1].0, tree.children_of(ids[1])[0].0);
        tree.check_no_pins();
    }

    #[test]
    fn interior_merge_at_threshold_eliminates_right_child() {
        let fixture = Fixture::new();
        let (root, ids) = interior_fixture(&fixture, &[42, 43, 42, 2]);
        let mut tree = Tree::from_fixture(fixture, root);
        tree.delete(1000, true);
        assert_eq!(tree.root, root);
        let parent = tree.children()[0].1;
        assert_eq!(tree.children_of(parent)[1].1, ids[1]);
        let merged = tree.children_of(ids[1]);
        assert_eq!(merged.len(), 84);
        assert_eq!(merged[0].0, 1010);
        assert_eq!(merged[83].0, 2410);
        assert_eq!(tree.children_of(tree.children()[0].1)[1].0, 1010);
        assert_eq!(tree.children_of(parent)[2].1, ids[3]);
        assert!(tree.fixture.bm.lock().unwrap().get_buffer(ids[2]).is_err());
        tree.check_no_pins();
    }

    #[test]
    fn error_during_sibling_repair_aborts_leaf_mutation_and_preserves_root() {
        let fixture = Fixture::new();
        let (ids, children) = linked_leaves(&fixture, &[&[10], &[20]]);
        let malformed = fixture.install(&[9; 64]);
        let bytes = fixed_leaf_keys(&[10], -1, malformed);
        fixture.replace(ids[0], &bytes);
        let root = fixture.install(&interior_children(&children));
        let tree = Tree::from_fixture(fixture, root);
        let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        assert_eq!(engine::delete_key(tree.table, 10), Err(GN_E_INTERNAL));
        assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
        assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count);
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count);
        assert_eq!(tree.leaf(ids[0]).0, [10]);
        assert_eq!(tree.leaf(ids[1]).0, [20]);
        assert_eq!(tree.children()[0].1, ids[0]);
        tree.check_no_pins();
    }

    #[test]
    fn error_after_staging_leaf_deletion_restores_root_links_and_counts() {
        let fixture = Fixture::new();
        let mut children = Vec::new();
        let mut ids = Vec::new();
        for key in 0..43 {
            let id = fixture.install(&fixed_leaf_keys(&[key], -1, -1));
            ids.push(id);
            children.push((key, id));
        }
        let middle = fixture.install(&interior_children(&children));
        // Root-open validation accepts this shape, but balancing the deficient
        // middle node fails after the leaf deletion has been staged.
        let missing = fixture.bm.lock().unwrap().index_count() + 1;
        let root = fixture.install(&interior_children(&[(0, middle), (1000, missing)]));
        let tree = Tree::from_fixture(fixture, root);
        let root_before = bm_bytes(&tree.fixture, root);
        let middle_before = bm_bytes(&tree.fixture, middle);
        let leaf_before = bm_bytes(&tree.fixture, ids[42]);
        let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        assert_eq!(engine::delete_key(tree.table, 42), Err(GN_E_INTERNAL));
        assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
        assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count);
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count);
        assert_eq!(bm_bytes(&tree.fixture, root), root_before);
        assert_eq!(bm_bytes(&tree.fixture, middle), middle_before);
        assert_eq!(bm_bytes(&tree.fixture, ids[42]), leaf_before);
        assert_eq!(tree.leaf(ids[42]), (vec![42], -1, -1));
        assert_eq!(engine::get_body(tree.table, 42), Ok(Some(body_for(42))));
        tree.check_no_pins();
    }

    fn bm_bytes(fixture: &Fixture, id: i32) -> Vec<u8> {
        let mut bm = fixture.bm.lock().unwrap();
        let bytes = bm.get_buffer(id).unwrap();
        bm.release_buffer(id, &bytes, false, false).unwrap();
        bytes
    }

    fn assert_recovery_error(result: Result<impl std::fmt::Debug, i32>) {
        assert!(matches!(result, Err(GN_E_INTERNAL)));
        let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
        assert!(
            message.to_string_lossy().contains("recover"),
            "unexpected error: {}",
            message.to_string_lossy()
        );
    }

    fn assert_failed_table_is_fail_closed(tree: &Tree) {
        assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(!tree.fixture.bm.lock().unwrap().is_corrupted());
        assert_recovery_error(engine::get_body(tree.table, 10));
        assert_recovery_error(engine::get_body(tree.table, 20));
        assert_recovery_error(engine::has_key(tree.table, 10));
        assert_recovery_error(engine::put_body(tree.table, 30, &body_for(30)));
        assert_recovery_error(engine::delete_key(tree.table, 20));
        assert_eq!(tree.fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn dirty_release_failure_during_delete_commit_is_fail_closed() {
        let fixture = Fixture::new();
        let root = fixture.install(&fixed_leaf_keys(&[10, 20], -1, -1));
        let tree = Tree::from_fixture(fixture, root);
        let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.fixture
            .bm
            .lock()
            .unwrap()
            .fail_next_dirty_release_after_io();
        assert_eq!(engine::delete_key(tree.table, 10), Err(GN_E_INTERNAL));
        // Bm flushed the dirty leaf before reporting failure. The engine cannot
        // roll those bytes back and must quarantine the table instead.
        assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count + 1);
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count);
        assert_failed_table_is_fail_closed(&tree);
    }

    #[test]
    fn dirty_release_failure_skips_staged_physical_deletes_and_is_fail_closed() {
        let fixture = Fixture::new();
        let (ids, children) = linked_leaves(&fixture, &[&[10], &[20, 21]]);
        let root = fixture.install(&interior_children(&children));
        let tree = Tree::from_fixture(fixture, root);
        let root_before = bm_bytes(&tree.fixture, root);
        let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.fixture
            .bm
            .lock()
            .unwrap()
            .fail_next_dirty_release_after_io();
        assert_eq!(engine::delete_key(tree.table, 10), Err(GN_E_INTERNAL));
        // The surviving leaf's repaired link was flushed, but neither the
        // emptied leaf nor the old root may be physically deleted afterwards.
        assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count + 1);
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count);
        assert_eq!(bm_bytes(&tree.fixture, root), root_before);
        assert_eq!(tree.leaf(ids[1]), (vec![20, 21], -1, -1));
        assert_failed_table_is_fail_closed(&tree);
    }

    #[test]
    fn physical_delete_failure_during_delete_commit_is_fail_closed() {
        let fixture = Fixture::new();
        let (ids, children) = linked_leaves(&fixture, &[&[10], &[20], &[30]]);
        let root = fixture.install(&interior_children(&children));
        let tree = Tree::from_fixture(fixture, root);
        let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.fixture.bm.lock().unwrap().fail_next_delete_after_io();
        assert_eq!(engine::delete_key(tree.table, 20), Err(GN_E_INTERNAL));
        // Both sibling-link writes, the root separator update, and the
        // physical leaf free completed.
        assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count + 4);
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count + 1);
        assert_failed_table_is_fail_closed(&tree);
        assert!(tree.fixture.bm.lock().unwrap().get_buffer(ids[1]).is_err());
    }

    #[test]
    fn physical_delete_failure_of_old_root_is_fail_closed() {
        let fixture = Fixture::new();
        let root = fixture.install(&fixed_leaf_keys(&[10], -1, -1));
        let tree = Tree::from_fixture(fixture, root);
        let mod_count = tree.fixture.bm.lock().unwrap().mod_count();
        let free_count = tree.fixture.bm.lock().unwrap().free_count();
        tree.fixture.bm.lock().unwrap().fail_next_delete_after_io();
        assert_eq!(engine::delete_key(tree.table, 10), Err(GN_E_INTERNAL));
        assert_eq!(tree.fixture.bm.lock().unwrap().mod_count(), mod_count + 1);
        assert_eq!(tree.fixture.bm.lock().unwrap().free_count(), free_count + 1);
        assert_failed_table_is_fail_closed(&tree);
        assert!(tree.fixture.bm.lock().unwrap().get_buffer(root).is_err());
    }

    #[test]
    fn deterministic_random_put_delete_matches_sorted_model() {
        let mut tree = Tree::new(-1);
        let mut model = BTreeMap::new();
        let mut state = 0x5eed_c0de_1234_5678u64;
        for step in 0..1200 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let key = (state % 401) as i64 - 200;
            if state & 0x8000_0000_0000_0000 != 0 {
                let existed = model.insert(key, body_for(key)).is_some();
                let (root, inserted) = engine::put_body(tree.table, key, &body_for(key)).unwrap();
                tree.root = root;
                assert_eq!(inserted, !existed, "put step {step}, key {key}");
            } else {
                let deleted = model.remove(&key).is_some();
                tree.delete(key, deleted);
            }
            assert_eq!(
                engine::get_body(tree.table, key),
                Ok(model.get(&key).cloned()),
                "lookup step {step}, key {key}"
            );
            if step % 40 == 0 {
                tree.check_model(&model);
            }
        }
        tree.check_model(&model);
        // A deterministic reverse drain forces repeated merges and multi-level collapse.
        let keys: Vec<i64> = model.keys().rev().copied().collect();
        for key in keys {
            assert!(model.remove(&key).is_some());
            tree.delete(key, true);
            tree.check_model(&model);
        }
        assert_eq!(tree.root, -1);
    }
}

mod node_codec {
    use super::*;

    #[test]
    fn interior_golden_layout_and_find_child() {
        let bytes = interior_golden();
        assert_eq!(bytes[0], 0);
        assert_eq!(i32::from_be_bytes(bytes[1..5].try_into().unwrap()), 3);
        assert_eq!(INTERIOR_HEADER, 5);
        assert_eq!(INTERIOR_ENTRY, 12);
        assert_eq!(&bytes[5..13], &i64::MIN.to_be_bytes());
        assert_eq!(&bytes[13..17], &7i32.to_be_bytes());
        let node = Node::from_bytes(0, bytes).unwrap();
        let node = node.as_interior().unwrap();
        assert_eq!(node.key_count(), 3);
        assert_eq!(node.key(0), i64::MIN);
        assert_eq!(node.key(2), i64::MAX);
        assert_eq!(node.child(1), 8);
        assert_eq!(node.references(), &[7, 8, 9]);
        for (key, child) in [(i64::MIN, 7), (-5, 7), (-4, 8), (0, 8), (i64::MAX, 9)] {
            assert_eq!(node.child(node.find_child(key)), child);
        }
    }

    #[test]
    fn fixed_leaf_golden_layout_and_insert_space() {
        let bytes = fixed_leaf_golden(2);
        assert_eq!(bytes[0], 2);
        assert_eq!(i32::from_be_bytes(bytes[1..5].try_into().unwrap()), 2);
        assert_eq!(&bytes[5..9], &6i32.to_be_bytes());
        assert_eq!(&bytes[9..13], &10i32.to_be_bytes());
        assert_eq!(LEAF_HEADER, 13);
        assert_eq!(KEY_SIZE + 2, 10);
        assert_eq!(&bytes[13..21], &(-8i64).to_be_bytes());
        assert_eq!(&bytes[21..23], b"ab");
        assert_eq!(&bytes[23..31], &99i64.to_be_bytes());
        let node = Node::from_bytes(4, bytes).unwrap();
        assert_eq!(Node::read(node.buffer().to_vec()).unwrap().key_count(), 2);
        let leaf = node.as_fixed_leaf(2).unwrap();
        assert_eq!(leaf.key_count(), 2);
        assert_eq!(leaf.key(1), 99);
        assert_eq!(leaf.body(1), b"cd");
        assert_eq!(leaf.previous_leaf(), 6);
        assert_eq!(leaf.next_leaf(), 10);
        assert!(leaf.references().is_empty());
        assert_eq!(leaf.insert_space(0), Some(1));
        assert_eq!(leaf.insert_space(2), Some(3));
        assert!(leaf.insert_space(3).is_none());
        assert_eq!(leaf.key_index(99), 1);
        assert_eq!(leaf.key_index(-7), -2);
        assert_eq!(leaf.key_index(i64::MAX), -3);
    }

    #[test]
    fn fixed_leaf_supports_zero_length_records_and_validates_offsets() {
        let node = Node::from_bytes(0, fixed_leaf_golden(0)).unwrap();
        let leaf = node.as_fixed_leaf(0).unwrap();
        assert_eq!(leaf.key_count(), 2);
        assert!(leaf.body(0).is_empty());
        assert!(leaf.insert_space(2).is_some());
        assert!(node.as_fixed_leaf(usize::MAX).is_none());
    }

    #[test]
    fn rejects_bad_type_count_and_computed_offsets() {
        let mut bytes = interior_golden();
        bytes[0] = 9;
        assert!(Node::from_bytes(0, bytes.clone()).is_err());
        bytes[0] = 0;
        put_i32(&mut bytes, COUNT_OFFSET, 6);
        assert!(Node::from_bytes(0, bytes.clone()).is_err());
        put_i32(&mut bytes, COUNT_OFFSET, -1);
        assert!(Node::from_bytes(0, bytes).is_err());

        let mut bytes = fixed_leaf_golden(2);
        bytes[0] = 1;
        assert!(Node::from_bytes(0, bytes.clone()).is_err());
        bytes[0] = 2;
        put_i32(&mut bytes, COUNT_OFFSET, 6);
        assert!(Node::from_bytes(0, bytes.clone()).is_ok());
        assert!(Node::from_bytes(0, bytes)
            .unwrap()
            .as_fixed_leaf(2)
            .is_none());
        assert!(Node::from_bytes(0, vec![0; 4]).is_err());
        let node = Node::from_bytes(0, vec![2; 12]);
        assert!(node
            .as_ref()
            .err()
            .is_some_and(|&code| code == GN_E_INTERNAL));

        let mut bytes = interior_golden();
        put_i32(&mut bytes, INTERIOR_HEADER + KEY_SIZE, -2);
        assert!(Node::from_bytes(0, bytes).is_err());
        let mut bytes = interior_golden();
        put_i64(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY, i64::MIN);
        assert!(Node::from_bytes(0, bytes).is_err());

        let mut bytes = fixed_leaf_golden(2);
        put_i64(&mut bytes, LEAF_HEADER + 10, -9);
        assert!(Node::from_bytes(0, bytes)
            .unwrap()
            .as_fixed_leaf(2)
            .is_none());
    }

    #[test]
    fn node_cache_deduplicates_dirty_release_and_checkpoint_has_zero_locks() {
        let fixture = Fixture::new();
        let root = install_tree(&fixture);
        let mut cache = NodeCache::new(Arc::clone(&fixture.bm));
        let before = fixture.bm.lock().unwrap().mod_count();
        let mut node = cache.get(root).unwrap_or_else(|code| {
            let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
            panic!("cache get failed: {code}: {}", message.to_string_lossy())
        });
        node.buffer_mut()[100] = 0x33;
        node.write(&mut cache, true).unwrap();
        // A repeated get observes the same node and does not re-pin Bm.
        assert_eq!(cache.get(root).unwrap().buffer()[100], 0x33);
        node.buffer_mut()[101] = 0x44;
        node.write(&mut cache, true).unwrap();
        drop(node);
        assert_eq!(fixture.bm.lock().unwrap().mod_count(), before);
        cache.release_all().unwrap_or_else(|code| {
            let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
            panic!(
                "cache release failed: {code}: {}",
                message.to_string_lossy()
            )
        });
        cache.release_all().unwrap();
        let mut bm = fixture.bm.lock().unwrap();
        assert_eq!(bm.lock_count(), 0);
        assert_eq!(bm.mod_count(), before + 1);
        assert!(bm.checkpoint().unwrap());
    }

    #[test]
    fn node_cache_releases_invalid_nodes_and_created_nodes() {
        let fixture = Fixture::new();
        let id = fixture.install(&[9; 64]);
        let mut cache = NodeCache::new(Arc::clone(&fixture.bm));
        assert!(cache.get(id).is_err());
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);

        let node = cache.create(2, -1, -1).unwrap();
        assert_eq!(node.buffer_id(), id + 1, "installed id={id}");
        assert_eq!(node.buffer()[0], 2);
        assert_eq!(node.as_fixed_leaf(2).unwrap().key_count(), 0);
        node.write(&mut cache, true).unwrap();
        drop(node);
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn node_cache_repeated_release_is_idempotent() {
        let fixture = Fixture::new();
        let id = fixture.install(&fixed_leaf_golden(2));
        let mut cache = NodeCache::new(Arc::clone(&fixture.bm));
        let node = cache.get(id).unwrap();
        node.write(&mut cache, true).unwrap();
        drop(node);
        cache.release_all().unwrap();
        cache.release_all().unwrap();
        assert_eq!(cache.get(id).unwrap().buffer_id(), id);
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }
}

mod read_path {
    use super::*;

    #[test]
    fn get_has_miss_and_pin_release() {
        let fixture = Fixture::new();
        let root = install_tree(&fixture);
        let mut probe = NodeCache::new(Arc::clone(&fixture.bm));
        let root_node = probe.get(root).unwrap();
        let interior = root_node.as_interior().unwrap();
        assert_eq!(interior.key(1), -4);
        assert_eq!(interior.find_child(-4), 1);
        let right = probe.get(interior.child(1)).unwrap();
        assert_eq!(right.as_fixed_leaf(2).unwrap().key(0), -4);
        probe.release_all().unwrap();
        let table = fixture.open(root);
        assert_eq!(engine::get_body(table, -8), Ok(Some(b"ab".to_vec())));
        assert_eq!(engine::get_body(table, -4), Ok(Some(b"ab".to_vec())));
        assert_eq!(engine::get_body(table, 99), Ok(Some(b"cd".to_vec())));
        assert_eq!(engine::get_body(table, 98), Ok(None));
        assert!(engine::has_key(table, 99).unwrap());
        assert!(!engine::has_key(table, 100).unwrap());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn below_minimum_keys_are_misses_without_pins() {
        let fixture = Fixture::new();
        let root = install_tree(&fixture);
        let table = fixture.open(root);
        assert_eq!(engine::get_body(table, -9), Ok(None));
        assert!(!engine::has_key(table, -9).unwrap());
        engine::dispose_table(table).unwrap();

        let root = fixture.install(&fixed_leaf_golden(2));
        let table = fixture.open(root);
        assert_eq!(engine::get_body(table, -9), Ok(None));
        assert!(!engine::has_key(table, -9).unwrap());
        engine::dispose_table(table).unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
    }

    #[test]
    fn root_leaf_and_empty_table_reads() {
        let fixture = Fixture::new();
        let root = fixture.install(&fixed_leaf_golden(2));
        let table = fixture.open(root);
        assert_eq!(engine::get_body(table, -8), Ok(Some(b"ab".to_vec())));
        assert_eq!(engine::get_body(table, 100), Ok(None));
        engine::dispose_table(table).unwrap();
        let table = fixture.open(-1);
        assert_eq!(engine::get_body(table, 1), Ok(None));
        assert!(!engine::has_key(table, 1).unwrap());
        engine::dispose_table(table).unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn corrupt_root_and_descendant_fail_without_pins() {
        let fixture = Fixture::new();
        let invalid = fixture.install(&[0; 64]);
        assert!(engine::open_table(fixture.handle, invalid, 7, &[4], Some(2)).is_err());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);

        let child = fixture.install(&[0; 64]);
        let mut bytes = interior_golden();
        put_i32(&mut bytes, COUNT_OFFSET, 2);
        put_i64(&mut bytes, INTERIOR_HEADER, -8);
        put_i32(&mut bytes, INTERIOR_HEADER + KEY_SIZE, child);
        put_i64(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY, 99);
        put_i32(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY + KEY_SIZE, 1);
        let root = fixture.install(&bytes);
        let table = fixture.open(root);
        assert_eq!(engine::get_body(table, -8), Err(GN_E_INTERNAL));
        assert_eq!(engine::has_key(table, -8), Err(GN_E_INTERNAL));
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
        engine::dispose_table(table).unwrap();

        let leaf = fixture.install(&fixed_leaf_golden(2));
        let mut bytes = interior_golden();
        put_i32(&mut bytes, COUNT_OFFSET, 2);
        put_i64(&mut bytes, INTERIOR_HEADER, -8);
        put_i32(&mut bytes, INTERIOR_HEADER + KEY_SIZE, leaf);
        put_i64(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY, 99);
        put_i32(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY + KEY_SIZE, 1);
        // A declared count whose computed entries exceed the buffer is
        // rejected by open, with no pin leak.
        put_i32(&mut bytes, COUNT_OFFSET, 200);
        let root = fixture.install(&bytes);
        assert!(engine::open_table(fixture.handle, root, 7, &[4], Some(2)).is_err());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn child_cycle_is_rejected_without_pins() {
        let fixture = Fixture::new();
        let mut bytes = interior_golden();
        put_i32(&mut bytes, COUNT_OFFSET, 2);
        put_i64(&mut bytes, INTERIOR_HEADER, -8);
        put_i32(&mut bytes, INTERIOR_HEADER + KEY_SIZE, 0);
        put_i64(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY, 99);
        put_i32(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY + KEY_SIZE, 0);
        let root = fixture.install(&bytes);
        let table = fixture.open(root);
        assert_eq!(engine::get_body(table, 0), Err(GN_E_INTERNAL));
        assert_eq!(engine::has_key(table, 0), Err(GN_E_INTERNAL));
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        engine::dispose_table(table).unwrap();
    }
}
