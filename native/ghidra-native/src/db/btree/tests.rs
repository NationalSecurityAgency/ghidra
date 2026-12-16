//! Task 2 golden vectors and persistent fixed-node read-path tests,
//! plus Task 3 Java-compatible fixed-record insertion vectors.

use std::sync::{Arc, Mutex};

use super::super::bmgr::Bm;
use super::super::ffi_bmgr;
use super::node::NodeImageStore;
use super::{engine, node::RecordBody, Node, OpJournal};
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

    fn open_variable(&self, root: i32) -> u64 {
        engine::open_table(self.handle, root, 7, &[4], None).unwrap_or_else(|code| {
            let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
            panic!(
                "open variable table {root}: {code}: {}",
                message.to_string_lossy()
            )
        })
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

#[test]
fn close_table_tolerates_a_disposed_manager_handle() {
    let fixture = Fixture::new();
    let table = fixture.open_variable(-1);
    assert!(engine::put_body(table, 1, b"ab").unwrap().1);
    let cursor = engine::open_cursor(
        table,
        crate::db::table::Bounds {
            min_key: i64::MIN,
            max_key: i64::MAX,
            start_key: i64::MIN,
            start_inclusive: true,
        },
    )
    .unwrap();
    assert_eq!(ffi_bmgr::gn_bmgr_dispose(fixture.handle), crate::GN_OK);
    assert_eq!(engine::close_table(table), Ok(()));
    assert!(
        matches!(engine::next_page(cursor, crate::db::table::Direction::Forward, 4096),
                Err(code) if code == crate::db::table::GN_E_CLOSED)
    );
    assert_eq!(engine::dispose_table(table), Ok(()));
}

#[test]
fn phase0_engine_and_image_store_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<engine::Engine>();
    assert_send::<NodeImageStore>();

    let store = NodeImageStore::new();
    assert_eq!(store.len(), 0);
    assert_eq!(store.generation(), 0);
}

#[test]
fn phase0_lock_count_zero_after_each_engine_operation() {
    fn lock_count(fixture: &Fixture) -> i32 {
        fixture.bm.lock().unwrap().lock_count()
    }

    let fixture = Fixture::new();
    let table = fixture.open_variable(-1);
    assert_eq!(lock_count(&fixture), 0, "after open_table");

    assert!(engine::put_body(table, 1, b"ab").expect("put").1);
    assert_eq!(lock_count(&fixture), 0, "after put_body");
    assert!(engine::put_body(table, 2, b"cd").expect("put").1);

    assert_eq!(
        engine::get_body(table, 1).expect("get"),
        Some(b"ab".to_vec())
    );
    assert_eq!(lock_count(&fixture), 0, "after get_body");

    assert!(engine::has_key(table, 2).expect("has"));
    assert_eq!(lock_count(&fixture), 0, "after has_key");

    let bounds = crate::db::table::Bounds {
        min_key: i64::MIN,
        max_key: i64::MAX,
        start_key: i64::MIN,
        start_inclusive: true,
    };
    let cursor = engine::open_cursor(table, bounds).expect("open cursor");
    assert_eq!(lock_count(&fixture), 0, "after open_cursor");

    let page =
        engine::next_page(cursor, crate::db::table::Direction::Forward, 4096).expect("next page");
    assert!(page.count > 0);
    assert_eq!(lock_count(&fixture), 0, "after next_page");

    engine::close_cursor(cursor).expect("close cursor");
    assert_eq!(lock_count(&fixture), 0, "after close_cursor");

    assert!(engine::delete_key(table, 1).expect("delete").1);
    assert_eq!(lock_count(&fixture), 0, "after delete_key");

    engine::dispose_table(table).expect("dispose table");
    assert_eq!(lock_count(&fixture), 0, "after dispose_table");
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
            let mut cache = OpJournal::new(Arc::clone(&self.fixture.bm));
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
            let mut cache = OpJournal::new(Arc::clone(&self.fixture.bm));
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
            let mut cache = OpJournal::new(Arc::clone(&self.fixture.bm));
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
            let mut cache = OpJournal::new(Arc::clone(&self.fixture.bm));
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
            let mut cache = OpJournal::new(Arc::clone(&self.fixture.bm));
            let node = cache.get(id).unwrap();
            if let Some(interior) = node.as_interior() {
                assert!(interior.key_count() >= 2);
                assert!(interior.key_count() <= 84);
                let mut first = true;
                let mut children = Vec::new();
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
                    children.push(child_id);
                }
                // A nested verifier cache must not re-get a child still pinned by
                // this cache. Parent validation is complete, so release it first.
                cache.release_all().unwrap();
                drop(node);
                for child_id in children {
                    self.walk(child_id, model, leaves, seen);
                }
            } else {
                let leaf = node.as_fixed_leaf(2).unwrap();
                assert!(leaf.key_count() <= 100);
                let keys = (0..leaf.key_count()).map(|index| leaf.key(index)).collect();
                leaves.push((keys, leaf.previous_leaf(), leaf.next_leaf(), id));
                cache.release_all().unwrap();
            }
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

mod variable_leaf {
    use super::*;
    use crate::db::chained::{NODE_TYPE_DATA, NODE_TYPE_INDEX};
    use std::collections::{BTreeMap, HashSet};

    const VAR_ENTRY: usize = 13;
    const BUFFER_SIZE: usize = 1019;
    const INDIRECT_THRESHOLD: usize = 238;

    // Hand-encoded Java VarRecNode: entries grow forward, Rec1 then Rec0
    // occupy the tail, and offsets point at each record's first byte.
    fn variable_leaf_golden() -> Vec<u8> {
        let mut bytes = vec![0xa5; BUFFER_SIZE];
        bytes[0] = 1;
        put_i32(&mut bytes, 1, 2);
        put_i32(&mut bytes, 5, 6);
        put_i32(&mut bytes, 9, 10);
        put_i64(&mut bytes, 13, -8);
        put_i32(&mut bytes, 21, (BUFFER_SIZE - 2) as i32);
        bytes[25] = 0;
        put_i64(&mut bytes, 26, 99);
        put_i32(&mut bytes, 34, (BUFFER_SIZE - 5) as i32);
        bytes[38] = 0;
        bytes[BUFFER_SIZE - 5..BUFFER_SIZE - 2].copy_from_slice(b"cde");
        bytes[BUFFER_SIZE - 2..].copy_from_slice(b"ab");
        bytes
    }

    fn variable_leaf(records: &[(i64, Vec<u8>)], previous: i32, next: i32) -> Vec<u8> {
        let mut bytes = vec![0; BUFFER_SIZE];
        bytes[0] = 1;
        put_i32(&mut bytes, 1, records.len() as i32);
        put_i32(&mut bytes, 5, previous);
        put_i32(&mut bytes, 9, next);
        let mut offset = BUFFER_SIZE;
        for (index, (key, body)) in records.iter().enumerate() {
            offset -= body.len();
            let entry = LEAF_HEADER + index * VAR_ENTRY;
            put_i64(&mut bytes, entry, *key);
            put_i32(&mut bytes, entry + KEY_SIZE, offset as i32);
            bytes[offset..offset + body.len()].copy_from_slice(body);
        }
        bytes
    }

    fn patterned(length: usize, seed: u8) -> Vec<u8> {
        (0..length)
            .map(|index| (seed as usize).wrapping_mul(37).wrapping_add(index) as u8)
            .collect()
    }

    struct Tree {
        fixture: Fixture,
        table: u64,
        root: i32,
    }

    impl Tree {
        fn new() -> Self {
            let fixture = Fixture::new();
            let table = fixture.open_variable(-1);
            Self {
                fixture,
                table,
                root: -1,
            }
        }

        fn from_fixture(fixture: Fixture, root: i32) -> Self {
            let table = fixture.open_variable(root);
            Self {
                fixture,
                table,
                root,
            }
        }

        fn put(&mut self, key: i64, body: &[u8], inserted: bool) {
            let (root, actual) = engine::put_body(self.table, key, body).expect("variable put");
            assert_eq!(actual, inserted, "insert flag for {key}");
            self.root = root;
        }

        fn delete(&mut self, key: i64, deleted: bool) {
            let (root, actual) = engine::delete_key(self.table, key).expect("variable delete");
            assert_eq!(actual, deleted, "delete flag for {key}");
            self.root = root;
        }

        fn cache_engine(&self) -> engine::Engine {
            engine::Engine {
                bm: Arc::clone(&self.fixture.bm),
                images: Arc::new(Mutex::new(NodeImageStore::new())),
                scoped_cache: false,
                max_key_dirty: false,
                bmgr: self.fixture.handle,
                root: self.root,
                commit_failed: false,
                key_type: crate::db::btree::fieldkey::LONG_KEY_TYPE,
                fixed_length: None,
                schema_version: 7,
                field_types: vec![4],
                view_epoch: 0,
                root_image: None,
                max_key: i64::MIN,
                master: None,
                stored_schema_version: None,
            }
        }

        fn raw(&self, id: i32) -> Vec<u8> {
            let mut bm = self.fixture.bm.lock().unwrap();
            let bytes = bm.get_buffer(id).expect("get raw node");
            let result = bytes.clone();
            bm.release_buffer(id, &bytes, false, false).unwrap();
            result
        }

        fn entries(&self, id: i32) -> Vec<(i64, i32, u8)> {
            let bytes = self.raw(id);
            (0..i32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize)
                .map(|index| {
                    let offset = LEAF_HEADER + index * VAR_ENTRY;
                    (
                        i64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap()),
                        i32::from_be_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()),
                        bytes[offset + 12],
                    )
                })
                .collect()
        }

        fn children_of(&self, id: i32) -> Vec<(i64, i32)> {
            let bytes = self.raw(id);
            let count = i32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize;
            (0..count)
                .map(|index| {
                    let offset = INTERIOR_HEADER + index * INTERIOR_ENTRY;
                    (
                        i64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap()),
                        i32::from_be_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()),
                    )
                })
                .collect()
        }

        fn check_no_pins(&self) {
            let mut bm = self.fixture.bm.lock().unwrap();
            assert_eq!(bm.lock_count(), 0);
            assert!(bm.checkpoint().is_ok());
        }

        fn check_model(&self, model: &BTreeMap<i64, Vec<u8>>) {
            self.check_no_pins();
            assert_eq!(self.root < 0, model.is_empty());
            if model.is_empty() {
                assert_eq!(self.fixture.bm.lock().unwrap().allocated_count(), 0);
                return;
            }
            let mut leaves = Vec::new();
            let mut seen = HashSet::new();
            self.walk(self.root, model, &mut leaves, &mut seen);
            assert_eq!(
                leaves
                    .iter()
                    .flat_map(|entry| entry.0.clone())
                    .collect::<Vec<_>>(),
                model.keys().copied().collect::<Vec<_>>()
            );
            let mut leaf_ids = HashSet::new();
            for (index, (_, previous, next, id)) in leaves.iter().enumerate() {
                assert_eq!(*previous, if index == 0 { -1 } else { leaves[index - 1].3 });
                assert_eq!(*next, leaves.get(index + 1).map_or(-1, |entry| entry.3));
                assert!(leaf_ids.insert(*id), "duplicate leaf {id}");
            }
            for (key, body) in model {
                assert_eq!(engine::get_body(self.table, *key), Ok(Some(body.clone())));
            }
        }

        fn walk(
            &self,
            id: i32,
            model: &BTreeMap<i64, Vec<u8>>,
            leaves: &mut Vec<(Vec<i64>, i32, i32, i32)>,
            seen: &mut HashSet<i32>,
        ) {
            assert!(seen.insert(id), "cycle or duplicate node {id}");
            let bytes = self.raw(id);
            if bytes[0] == 0 {
                let children = self.children_of(id);
                assert!(children.len() >= 2);
                for (key, child) in children {
                    let child_bytes = self.raw(child);
                    let child_min = if child_bytes[0] == 0 {
                        i64::from_be_bytes(child_bytes[5..13].try_into().unwrap())
                    } else {
                        i64::from_be_bytes(child_bytes[13..21].try_into().unwrap())
                    };
                    assert_eq!(key, child_min);
                    assert!(model.contains_key(&key));
                    self.walk(child, model, leaves, seen);
                }
            } else {
                assert_eq!(bytes[0], 1);
                let entries = self.entries(id);
                assert!(!entries.is_empty());
                let keys = entries.iter().map(|entry| entry.0).collect();
                leaves.push((
                    keys,
                    i32::from_be_bytes(bytes[5..9].try_into().unwrap()),
                    i32::from_be_bytes(bytes[9..13].try_into().unwrap()),
                    id,
                ));
            }
        }
    }

    #[test]
    fn empty_variable_delete_reports_not_found() {
        // A rootless variable tree is not corrupt: deleting from it is an
        // ordinary "not found", matching the fixed-length path, `has_key` and
        // the Java storage contract. The old `record_length` probe raised an
        // internal error for a legal operation.
        let tree = Tree::new();
        assert_eq!(engine::delete_key(tree.table, 1), Ok((-1, false)));
        tree.check_no_pins();
    }

    #[test]
    fn golden_type1_bytes_and_reverse_payload_round_trip() {
        let golden = variable_leaf_golden();
        let fixture = Fixture::new();
        let root = fixture.install(&golden);
        let table = fixture.open_variable(root);
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let node = cache.get(root).unwrap();
        let leaf = node.as_var_leaf(&cache).unwrap();
        assert_eq!(leaf.key_count(), 2);
        assert_eq!((leaf.key(0), leaf.key(1)), (-8, 99));
        assert_eq!(leaf.body(0).unwrap(), b"ab");
        assert_eq!(leaf.body(1).unwrap(), b"cde");
        assert_eq!((leaf.previous_leaf(), leaf.next_leaf()), (6, 10));
        assert_eq!(&node.buffer()[..golden.len()], golden.as_slice());
        cache.release_all().unwrap();
        assert_eq!(engine::get_body(table, -8), Ok(Some(b"ab".to_vec())));
        assert_eq!(engine::get_body(table, 99), Ok(Some(b"cde".to_vec())));
        assert_eq!(engine::get_body(table, 0), Ok(None));
    }

    #[test]
    fn threshold_238_is_direct_and_239_uses_a_chain() {
        let mut tree = Tree::new();
        let direct = patterned(INDIRECT_THRESHOLD, 1);
        let indirect = patterned(INDIRECT_THRESHOLD + 1, 2);
        tree.put(7, &direct, true);
        assert_eq!(tree.entries(tree.root)[0].2, 0);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 1);
        tree.put(7, &indirect, false);
        let entry = tree.entries(tree.root)[0];
        assert_eq!(entry.2, 1);
        assert!(entry.1 >= BUFFER_SIZE as i32 - 4);
        let chain_id = i32::from_be_bytes(
            tree.raw(tree.root)[entry.1 as usize..][..4]
                .try_into()
                .unwrap(),
        );
        assert!(chain_id >= 0);
        assert_eq!(tree.raw(chain_id)[0], NODE_TYPE_DATA);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 2);
        assert_eq!(engine::get_body(tree.table, 7), Ok(Some(indirect)));
        tree.check_no_pins();
    }

    #[test]
    fn direct_indirect_updates_replace_storage_and_delete_the_old_chain() {
        let mut tree = Tree::new();
        tree.put(1, b"tiny", true);
        tree.put(1, &patterned(239, 3), false);
        let first_chain = i32::from_be_bytes({
            let entry = tree.entries(tree.root)[0];
            let raw = tree.raw(tree.root);
            raw[entry.1 as usize..entry.1 as usize + 4]
                .try_into()
                .unwrap()
        });
        tree.put(1, &patterned(240, 4), false);
        let second_chain = i32::from_be_bytes({
            let entry = tree.entries(tree.root)[0];
            let raw = tree.raw(tree.root);
            raw[entry.1 as usize..entry.1 as usize + 4]
                .try_into()
                .unwrap()
        });
        assert_ne!(first_chain, second_chain);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 2);
        assert!(tree
            .fixture
            .bm
            .lock()
            .unwrap()
            .get_buffer(first_chain)
            .is_err());
        tree.put(1, &patterned(238, 5), false);
        assert_eq!(tree.entries(tree.root)[0].2, 0);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 1);
        assert!(tree
            .fixture
            .bm
            .lock()
            .unwrap()
            .get_buffer(second_chain)
            .is_err());
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(patterned(238, 5))));
        tree.check_model(&BTreeMap::from([(1, patterned(238, 5))]));
    }

    #[test]
    fn removing_records_and_the_last_leaf_deletes_every_indirect_chain() {
        let mut tree = Tree::new();
        let first = patterned(700, 6);
        let second = patterned(1100, 7);
        tree.put(1, &first, true);
        tree.put(2, &second, true);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 5);
        tree.delete(1, true);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 4);
        assert_eq!(
            tree.raw({
                let entry = tree.entries(tree.root)[0];
                let raw = tree.raw(tree.root);
                i32::from_be_bytes(
                    raw[entry.1 as usize..entry.1 as usize + 4]
                        .try_into()
                        .unwrap(),
                )
            })[0],
            NODE_TYPE_INDEX
        );
        assert_eq!(engine::get_body(tree.table, 2), Ok(Some(second)));
        tree.delete(2, true);
        assert_eq!(tree.root, -1);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 0);
        tree.check_no_pins();
    }

    #[test]
    fn sparse_and_empty_bodies_are_opaque_in_direct_and_indirect_storage() {
        let mut tree = Tree::new();
        let sparse = b"\x02\x07sparse\x00\xff\x03value".to_vec();
        let large_sparse = patterned(600, 8);
        tree.put(-1, &[], true);
        tree.put(4, &sparse, true);
        tree.put(9, &large_sparse, true);
        assert_eq!(engine::get_body(tree.table, -1), Ok(Some(vec![])));
        assert_eq!(engine::get_body(tree.table, 4), Ok(Some(sparse.clone())));
        assert_eq!(
            engine::get_body(tree.table, 9),
            Ok(Some(large_sparse.clone()))
        );
        tree.put(4, &[], false);
        tree.put(9, &sparse, false);
        assert_eq!(engine::get_body(tree.table, 4), Ok(Some(vec![])));
        assert_eq!(engine::get_body(tree.table, 9), Ok(Some(sparse)));
        tree.check_no_pins();
    }

    #[test]
    fn split_uses_payload_midpoint_and_corrects_right_offsets() {
        let records: Vec<_> = [(10, 80), (20, 20), (30, 40), (40, 60)]
            .into_iter()
            .map(|(key, len)| (key, patterned(len, key as u8)))
            .collect();
        let fixture = Fixture::new();
        let left_id = fixture.install(&variable_leaf(&records, -1, -1));
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let left = cache.get(left_id).unwrap();
        let right = cache.create(1, left_id, -1).unwrap();
        let mut left_leaf = left.as_var_leaf(&cache).unwrap();
        let mut right_leaf = right.as_var_leaf(&cache).unwrap();
        assert_eq!(left_leaf.split(&mut right_leaf).unwrap(), 1);
        assert_eq!(left_leaf.key_count(), 1);
        assert_eq!(right_leaf.key_count(), 3);
        assert_eq!(
            (0..3)
                .map(|index| right_leaf.key(index))
                .collect::<Vec<_>>(),
            [20, 30, 40]
        );
        for (index, (_, body)) in records.iter().enumerate() {
            let actual = if index == 0 {
                left_leaf.body(0).unwrap()
            } else {
                right_leaf.body(index - 1).unwrap()
            };
            assert_eq!(actual, *body);
        }
        let right_bytes = right.buffer();
        let offsets: Vec<_> = (0..3)
            .map(|index| {
                i32::from_be_bytes(
                    right_bytes[21 + index * VAR_ENTRY..25 + index * VAR_ENTRY]
                        .try_into()
                        .unwrap(),
                )
            })
            .collect();
        assert_eq!(offsets, [999, 959, 899]);
        drop(right_bytes);
        cache.release_all().unwrap();
    }

    #[test]
    fn root_split_propagates_the_new_lower_minimum_and_preserves_bodies() {
        let records: Vec<_> = (0..10).map(|key| (key, patterned(80, key as u8))).collect();
        let fixture = Fixture::new();
        let old_root = fixture.install(&variable_leaf(&records, -1, -1));
        let mut tree = Tree::from_fixture(fixture, old_root);
        let new_body = patterned(80, 99);
        tree.put(-1, &new_body, true);
        let children = tree.children_of(tree.root);
        assert_eq!(
            children.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [-1, 4]
        );
        assert_eq!(
            tree.entries(children[0].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            (-1..4).collect::<Vec<_>>()
        );
        assert_eq!(
            tree.entries(children[1].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            (4..10).collect::<Vec<_>>()
        );
        assert_eq!(engine::get_body(tree.table, -1), Ok(Some(new_body)));
        let mut model: BTreeMap<_, _> = records.into_iter().collect();
        for (key, body) in &model {
            assert_eq!(engine::get_body(tree.table, *key), Ok(Some(body.clone())));
        }
        model.insert(-1, patterned(80, 99));
        tree.check_model(&model);
    }

    #[test]
    fn oversized_update_reinserts_and_splits_without_losing_neighbors() {
        let records: Vec<_> = (0..10).map(|key| (key, patterned(80, key as u8))).collect();
        let fixture = Fixture::new();
        let root = fixture.install(&variable_leaf(&records, -1, -1));
        let mut tree = Tree::from_fixture(fixture, root);
        let replacement = patterned(238, 55);
        {
            let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
            let node = cache.get(root).unwrap();
            let leaf = node.as_var_leaf(&cache).unwrap();
            assert!(!leaf.can_update(5, replacement.len()));
            cache.release_all().unwrap();
        }
        tree.put(5, &replacement, false);
        let children = tree.children_of(tree.root);
        assert_eq!(
            children.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [0, 3]
        );
        assert_eq!(
            tree.entries(children[0].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(
            tree.entries(children[1].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            [3, 4, 5, 6, 7, 8, 9]
        );
        assert_eq!(
            engine::get_body(tree.table, 5),
            Ok(Some(replacement.clone()))
        );
        for (key, body) in &records {
            if *key != 5 {
                assert_eq!(engine::get_body(tree.table, *key), Ok(Some(body.clone())));
            }
        }
        let mut model: BTreeMap<_, _> = records.into_iter().collect();
        model.insert(5, replacement);
        tree.check_model(&model);
    }

    #[test]
    fn oversized_update_in_left_half_reinserts_without_losing_neighbors() {
        let records: Vec<_> = (0..10).map(|key| (key, patterned(80, key as u8))).collect();
        let fixture = Fixture::new();
        let root = fixture.install(&variable_leaf(&records, -1, -1));
        let mut tree = Tree::from_fixture(fixture, root);
        let replacement = patterned(238, 55);
        {
            let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
            let node = cache.get(root).unwrap();
            let leaf = node.as_var_leaf(&cache).unwrap();
            assert!(!leaf.can_update(1, replacement.len()));
            cache.release_all().unwrap();
        }
        tree.put(1, &replacement, false);
        let children = tree.children_of(tree.root);
        assert_eq!(
            children.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [0, 4]
        );
        assert_eq!(
            tree.entries(children[0].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert_eq!(
            engine::get_body(tree.table, 1),
            Ok(Some(replacement.clone()))
        );
        let mut model: BTreeMap<_, _> = records.into_iter().collect();
        model.insert(1, replacement);
        tree.check_model(&model);
    }

    #[test]
    fn failed_chain_creation_rolls_back_node_bytes_and_allocation() {
        let mut tree = Tree::new();
        let original = patterned(70, 11);
        tree.put(1, &original, true);
        let root_before = tree.raw(tree.root);
        let allocated_before = tree.fixture.bm.lock().unwrap().allocated_count();
        let mut cache_engine = tree.cache_engine();
        let error = engine::with_node_cache(&mut cache_engine, false, |cache| {
            cache.fail_next_chain_put();
            let node = cache.get(tree.root)?;
            let mut leaf = node.as_var_leaf(cache).unwrap();
            leaf.update(0, &patterned(239, 12))?;
            Ok(())
        })
        .expect_err("put failure");
        assert_eq!(error, GN_E_INTERNAL);
        let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
        assert_eq!(
            message.to_string_lossy(),
            "injected dirty release failure after I/O"
        );
        assert_eq!(tree.raw(tree.root), root_before);
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(original)));
        assert_eq!(
            tree.fixture.bm.lock().unwrap().allocated_count(),
            allocated_before
        );
        tree.check_no_pins();
    }

    #[test]
    fn failed_chain_creation_preserves_existing_indirect_record_without_leaks() {
        let mut tree = Tree::new();
        let original = patterned(239, 13);
        tree.put(1, &original, true);
        let root_before = tree.raw(tree.root);
        let entry = tree.entries(tree.root)[0];
        let old_chain = i32::from_be_bytes(
            root_before[entry.1 as usize..entry.1 as usize + 4]
                .try_into()
                .unwrap(),
        );
        let chain_before = tree.raw(old_chain);
        let allocated_before = tree.fixture.bm.lock().unwrap().allocated_count();
        let mut cache_engine = tree.cache_engine();
        let error = engine::with_node_cache(&mut cache_engine, false, |cache| {
            cache.fail_next_chain_put();
            let node = cache.get(tree.root)?;
            let mut leaf = node.as_var_leaf(cache).unwrap();
            leaf.update(0, &patterned(700, 14))?;
            Ok(())
        })
        .expect_err("put failure");
        assert_eq!(error, GN_E_INTERNAL);
        assert_eq!(tree.raw(tree.root), root_before);
        assert_eq!(tree.raw(old_chain), chain_before);
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(original)));
        assert_eq!(
            tree.fixture.bm.lock().unwrap().allocated_count(),
            allocated_before
        );
        tree.check_no_pins();
    }

    #[test]
    fn aborted_operation_reclaims_a_successfully_created_chain() {
        let mut tree = Tree::new();
        let original = patterned(70, 24);
        tree.put(1, &original, true);
        let root_before = tree.raw(tree.root);
        let allocated_before = tree.fixture.bm.lock().unwrap().allocated_count();
        let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
        let node = cache.get(tree.root).unwrap();
        let mut leaf = node.as_var_leaf(&cache).unwrap();
        assert!(leaf.insert(1, 2, &patterned(239, 25)).unwrap());
        assert_eq!(
            tree.fixture.bm.lock().unwrap().allocated_count(),
            allocated_before + 1
        );
        assert!(cache.get(i32::MAX).is_err());
        cache.abort().unwrap();

        assert_eq!(tree.raw(tree.root), root_before);
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(original)));
        assert_eq!(engine::get_body(tree.table, 2), Ok(None));
        assert_eq!(
            tree.fixture.bm.lock().unwrap().allocated_count(),
            allocated_before
        );
        tree.check_no_pins();
    }

    #[test]
    fn aborted_remove_preserves_the_retired_chain_until_publication() {
        let mut tree = Tree::new();
        let first = patterned(239, 15);
        let second = patterned(239, 16);
        tree.put(1, &first, true);
        tree.put(2, &second, true);
        let root_before = tree.raw(tree.root);
        let entry = tree.entries(tree.root)[0];
        let old_chain = i32::from_be_bytes(
            root_before[entry.1 as usize..entry.1 as usize + 4]
                .try_into()
                .unwrap(),
        );
        let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
        let node = cache.get(tree.root).unwrap();
        let mut leaf = node.as_var_leaf(&cache).unwrap();
        leaf.remove(0).unwrap();
        assert!(tree.fixture.bm.lock().unwrap().is_allocated(old_chain));
        cache.abort().unwrap();

        assert_eq!(tree.raw(tree.root), root_before);
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(first)));
        assert_eq!(engine::get_body(tree.table, 2), Ok(Some(second)));
        tree.check_no_pins();
    }

    #[test]
    fn aborted_update_preserves_the_retired_chain_until_publication() {
        let mut tree = Tree::new();
        let original = patterned(239, 17);
        tree.put(1, &original, true);
        let root_before = tree.raw(tree.root);
        let entry = tree.entries(tree.root)[0];
        let old_chain = i32::from_be_bytes(
            root_before[entry.1 as usize..entry.1 as usize + 4]
                .try_into()
                .unwrap(),
        );
        let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
        let node = cache.get(tree.root).unwrap();
        let mut leaf = node.as_var_leaf(&cache).unwrap();
        assert!(leaf.update(0, b"direct").unwrap());
        assert!(tree.fixture.bm.lock().unwrap().is_allocated(old_chain));
        cache.abort().unwrap();

        assert_eq!(tree.raw(tree.root), root_before);
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(original)));
        tree.check_no_pins();
    }

    #[test]
    fn aborted_leaf_deletion_preserves_all_chains_until_publication() {
        let mut tree = Tree::new();
        let first = patterned(239, 18);
        let second = patterned(700, 19);
        tree.put(1, &first, true);
        tree.put(2, &second, true);
        let root_before = tree.raw(tree.root);
        let chains: Vec<_> = tree
            .entries(tree.root)
            .iter()
            .map(|entry| {
                i32::from_be_bytes(
                    root_before[entry.1 as usize..entry.1 as usize + 4]
                        .try_into()
                        .unwrap(),
                )
            })
            .collect();
        let allocated_before = tree.fixture.bm.lock().unwrap().allocated_count();
        let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
        let node = cache.get(tree.root).unwrap();
        let leaf = node.as_var_leaf(&cache).unwrap();
        leaf.delete_chains().unwrap();
        assert_eq!(
            tree.fixture.bm.lock().unwrap().allocated_count(),
            allocated_before
        );
        cache.abort().unwrap();

        assert_eq!(tree.raw(tree.root), root_before);
        for id in chains {
            assert!(tree.fixture.bm.lock().unwrap().is_allocated(id));
        }
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(first)));
        assert_eq!(engine::get_body(tree.table, 2), Ok(Some(second)));
        tree.check_no_pins();
    }

    #[test]
    fn failed_node_publication_preserves_retired_chains_and_quarantines_table() {
        let mut tree = Tree::new();
        let original = patterned(239, 20);
        tree.put(1, &original, true);
        let entry = tree.entries(tree.root)[0];
        let old_chain = i32::from_be_bytes({
            let raw = tree.raw(tree.root);
            raw[entry.1 as usize..entry.1 as usize + 4]
                .try_into()
                .unwrap()
        });
        tree.fixture
            .bm
            .lock()
            .unwrap()
            .fail_next_dirty_release_after_io();

        let error = engine::put_body(tree.table, 1, b"direct").expect_err("publication failure");
        assert_eq!(error, GN_E_INTERNAL);
        assert!(tree.fixture.bm.lock().unwrap().is_allocated(old_chain));
        let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
        let node = cache.get(tree.root).unwrap();
        let leaf = node.as_var_leaf(&cache).unwrap();
        assert_eq!(leaf.body(0).unwrap(), b"direct");
        cache.release_all().unwrap();
        let error = engine::get_body(tree.table, 1).expect_err("quarantined table");
        assert_eq!(error, GN_E_INTERNAL);
        let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
        assert_eq!(
            message.to_string_lossy(),
            "table commit failed; recover BufferMgr and reopen the table"
        );
        tree.check_no_pins();
    }

    #[test]
    fn retired_chain_cleanup_failure_occurs_after_publication_and_quarantines_table() {
        let mut tree = Tree::new();
        tree.put(1, &patterned(239, 21), true);
        tree.fixture.bm.lock().unwrap().fail_next_delete_after_io();

        let error = engine::put_body(tree.table, 1, b"direct").expect_err("cleanup failure");
        assert_eq!(error, GN_E_INTERNAL);
        let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
        assert_eq!(
            message.to_string_lossy(),
            "injected physical delete failure after I/O"
        );
        assert_eq!(
            tree.entries(tree.root)[0].2,
            0,
            "node publication preceded cleanup"
        );
        assert_eq!(engine::get_body(tree.table, 1), Err(GN_E_INTERNAL));
        tree.check_no_pins();
    }

    #[test]
    fn abort_cleanup_failure_does_not_replace_the_operation_error_or_leak_buffers() {
        let mut tree = Tree::new();
        let original = patterned(70, 22);
        tree.put(1, &original, true);
        let root_before = tree.raw(tree.root);
        let allocated_before = tree.fixture.bm.lock().unwrap().allocated_count();
        tree.fixture.bm.lock().unwrap().fail_next_delete_after_io();
        let mut cache_engine = tree.cache_engine();
        let error = engine::with_node_cache(&mut cache_engine, false, |cache| {
            cache.fail_next_chain_put();
            let node = cache.get(tree.root)?;
            let mut leaf = node.as_var_leaf(cache).unwrap();
            leaf.update(0, &patterned(239, 23))?;
            Ok(())
        })
        .expect_err("put failure");
        assert_eq!(error, GN_E_INTERNAL);
        let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
        assert_eq!(
            message.to_string_lossy(),
            "injected dirty release failure after I/O"
        );
        assert_eq!(tree.raw(tree.root), root_before);
        assert_eq!(engine::get_body(tree.table, 1), Ok(Some(original)));
        assert_eq!(
            tree.fixture.bm.lock().unwrap().allocated_count(),
            allocated_before
        );
        tree.check_no_pins();
    }

    #[test]
    fn deterministic_random_variable_operations_match_model_and_reopen() {
        let mut tree = Tree::new();
        let mut model = BTreeMap::new();
        let mut state = 0x7a11_0dd0_5eed_1234u64;
        for step in 0..900 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let key = (state % 181) as i64 - 90;
            if state & 1 == 0 {
                let length = [0, 3, 40, 238, 239, 513, 1015, 2000][(state >> 16) as usize % 8];
                let body = patterned(length, state as u8);
                let existed = model.insert(key, body.clone()).is_some();
                let (root, inserted) = engine::put_body(tree.table, key, &body).unwrap();
                tree.root = root;
                assert_eq!(inserted, !existed, "put step {step}, key {key}");
            } else {
                let was_empty = model.is_empty();
                let deleted = model.remove(&key).is_some();
                if was_empty {
                    assert_eq!(engine::delete_key(tree.table, key), Err(GN_E_INTERNAL));
                } else {
                    tree.delete(key, deleted);
                }
            }
            assert_eq!(
                engine::get_body(tree.table, key),
                Ok(model.get(&key).cloned()),
                "step {step}"
            );
            if step % 75 == 0 {
                tree.check_model(&model);
            }
        }
        tree.check_model(&model);
        let old_table = tree.table;
        let reopened = tree.fixture.open_variable(tree.root);
        for (key, body) in &model {
            assert_eq!(engine::get_body(reopened, *key), Ok(Some(body.clone())));
        }
        engine::close_table(old_table).unwrap();
        engine::dispose_table(old_table).unwrap();
        engine::close_table(reopened).unwrap();
        engine::dispose_table(reopened).unwrap();
        tree.check_no_pins();
    }

    // LS-1 D4 npp 4-page diff regression: Java `VarRecNode.updateRecord`
    // (`db/VarRecNode.java:326-330`) deletes a record that cannot grow in place
    // and re-adds it by descending from the root the removal returned. When the
    // record is its leaf's leftmost key, the removal advances the leaf's
    // separator, so the re-add descends into the *previous* leaf and fills
    // (here: appends a new leaf after) that leaf instead of splitting the old
    // one. The native engine used to remove and re-insert inside the same leaf.
    #[test]
    fn oversized_update_redescends_into_the_previous_leaf() {
        let left_records: Vec<_> = (0..68).map(|key| (key, vec![key as u8])).collect();
        let right_records: Vec<_> = (1000..1070).map(|key| (key, vec![0xaa])).collect();
        let fixture = Fixture::new();
        let left_id = fixture.install(&variable_leaf(&left_records, -1, -1));
        let right_id = fixture.install(&variable_leaf(&right_records, -1, -1));
        fixture.replace(left_id, &variable_leaf(&left_records, -1, right_id));
        fixture.replace(right_id, &variable_leaf(&right_records, left_id, -1));
        let root = fixture.install(&interior_children(&[(0, left_id), (1000, right_id)]));
        let mut tree = Tree::from_fixture(fixture, root);
        let replacement = patterned(50, 9);
        {
            let mut cache = OpJournal::new(Arc::clone(&tree.fixture.bm));
            let right = cache.get(right_id).unwrap();
            let leaf = right.as_var_leaf(&cache).unwrap();
            assert!(!leaf.can_update(0, replacement.len()));
            cache.release_all().unwrap();
        }

        tree.put(1000, &replacement, false);

        let children = tree.children_of(tree.root);
        assert_eq!(
            children.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [0, 1000, 1001]
        );
        assert_eq!(
            tree.entries(children[0].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            (0..68).collect::<Vec<_>>()
        );
        assert_eq!(
            tree.entries(children[1].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            [1000]
        );
        assert_eq!(
            tree.entries(children[2].1)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            (1001..1070).collect::<Vec<_>>()
        );
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        assert_eq!(
            engine::get_body(tree.table, 1000),
            Ok(Some(replacement.clone()))
        );
        let mut model: BTreeMap<_, _> = left_records
            .iter()
            .chain(right_records.iter())
            .map(|(key, body)| (*key, body.clone()))
            .collect();
        model.insert(1000, replacement);
        tree.check_model(&model);
    }

    fn tree_height(tree: &Tree, id: i32) -> usize {
        if tree.raw(id)[0] != 0 {
            return 1;
        }
        1 + tree
            .children_of(id)
            .iter()
            .map(|entry| tree_height(tree, entry.1))
            .max()
            .unwrap()
    }

    fn entry_keys(tree: &Tree, id: i32) -> Vec<i64> {
        tree.entries(id).iter().map(|entry| entry.0).collect()
    }

    fn child_keys(tree: &Tree, id: i32) -> Vec<i64> {
        tree.children_of(id).iter().map(|entry| entry.0).collect()
    }

    fn build_leaf_chain(fixture: &Fixture, leaves: &[Vec<(i64, Vec<u8>)>]) -> Vec<i32> {
        let ids: Vec<i32> = leaves
            .iter()
            .map(|records| fixture.install(&variable_leaf(records, -1, -1)))
            .collect();
        for (index, records) in leaves.iter().enumerate() {
            let previous = if index == 0 { -1 } else { ids[index - 1] };
            let next = ids.get(index + 1).copied().unwrap_or(-1);
            fixture.replace(ids[index], &variable_leaf(records, previous, next));
        }
        ids
    }

    // Java `LongKeyRecordNode.deleteRecord`/`removeLeaf` only unlinks a leaf
    // that becomes empty; it never balances or merges variable leaves. The
    // interior parent repairs the separator and, when the root drops to one
    // child, collapses to that leaf. Rust matches; this pins the behavior.
    #[test]
    fn variable_leaf_delete_only_removes_empty_leaves_and_repairs_separators() {
        let fixture = Fixture::new();
        let leaves = build_leaf_chain(
            &fixture,
            &[vec![(10, vec![1]), (11, vec![2])], vec![(20, vec![3])]],
        );
        let root = fixture.install(&interior_children(&[(10, leaves[0]), (20, leaves[1])]));
        let mut tree = Tree::from_fixture(fixture, root);
        let mut model = BTreeMap::from([(10, vec![1]), (11, vec![2]), (20, vec![3])]);
        tree.check_model(&model);

        // Removing a leaf minimum repairs the separator but keeps both records'
        // leaf in place: no leaf-level redistribution or merge happens.
        tree.delete(10, true);
        model.remove(&10);
        assert_eq!(child_keys(&tree, tree.root), [11, 20]);
        assert_eq!(entry_keys(&tree, leaves[0]), [11]);
        tree.check_model(&model);

        tree.delete(11, true);
        model.remove(&11);
        assert_eq!(tree.root, leaves[1]);
        assert_eq!(entry_keys(&tree, tree.root), [20]);
        assert_eq!(tree_height(&tree, tree.root), 1);
        tree.check_model(&model);
    }

    // Java `LongKeyInteriorNode.balanceChild`/`deleteChild`: exact-half-full
    // boundary, redistribution with one moved child and parent separator
    // repair, a no-op redistribution, a full merge, and the root collapse that
    // drops the height. Rust matches; this pins the whole sequence.
    #[test]
    fn variable_interior_redistributes_merges_and_collapses_the_root() {
        let fixture = Fixture::new();
        let mut records: Vec<(i64, Vec<u8>)> = Vec::new();
        for key in 0..43i64 {
            records.push((key, vec![(key % 251) as u8]));
        }
        for key in 1000..1044i64 {
            records.push((key, vec![(key % 251) as u8]));
        }
        records.push((2000, vec![0xee]));
        let leaf_sets: Vec<Vec<(i64, Vec<u8>)>> =
            records.iter().map(|record| vec![record.clone()]).collect();
        let leaves = build_leaf_chain(&fixture, &leaf_sets);
        let mut i1_entries = Vec::new();
        for index in 0..43 {
            i1_entries.push((records[index].0, leaves[index]));
        }
        let i1 = fixture.install(&interior_children(&i1_entries));
        let mut i2_entries = Vec::new();
        for index in 43..87 {
            i2_entries.push((records[index].0, leaves[index]));
        }
        let i2 = fixture.install(&interior_children(&i2_entries));
        let root = fixture.install(&interior_children(&[
            (0, i1),
            (1000, i2),
            (2000, leaves[87]),
        ]));
        let mut tree = Tree::from_fixture(fixture, root);
        let mut model: BTreeMap<i64, Vec<u8>> = records.iter().cloned().collect();
        tree.check_model(&model);
        assert_eq!(tree_height(&tree, tree.root), 3);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 91);

        // I1 drops to exactly half full (42) beside a 44-entry sibling:
        // 86 > 84 moves one child left and advances I2's separator to 1001.
        tree.delete(0, true);
        model.remove(&0);
        assert_eq!(tree.root, root);
        let mut expected_i1: Vec<i64> = (1..=42).collect();
        expected_i1.push(1000);
        assert_eq!(child_keys(&tree, i1), expected_i1);
        assert_eq!(child_keys(&tree, i2), (1001..=1043).collect::<Vec<_>>());
        assert_eq!(child_keys(&tree, tree.root), [1, 1001, 2000]);
        tree.check_model(&model);

        // 42 + 43 = 85 > 84 computes newLeft = 42 and leaves both untouched.
        tree.delete(1, true);
        model.remove(&1);
        let mut expected_i1: Vec<i64> = (2..=42).collect();
        expected_i1.push(1000);
        assert_eq!(child_keys(&tree, i1), expected_i1);
        assert_eq!(child_keys(&tree, tree.root), [2, 1001, 2000]);
        tree.check_model(&model);

        // 41 + 43 = 84 merges I2 into I1 and removes the root separator; the
        // root now has two children but has not collapsed yet.
        tree.delete(2, true);
        model.remove(&2);
        let mut merged: Vec<i64> = (3..=42).collect();
        merged.push(1000);
        merged.extend(1001..=1043);
        assert_eq!(child_keys(&tree, i1), merged);
        assert_eq!(child_keys(&tree, tree.root), [3, 2000]);
        assert_eq!(tree_height(&tree, tree.root), 3);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 87);
        tree.check_model(&model);

        tree.delete(2000, true);
        model.remove(&2000);
        assert_eq!(tree.root, i1);
        assert_eq!(tree_height(&tree, tree.root), 2);
        assert_eq!(child_keys(&tree, tree.root), merged);
        tree.check_model(&model);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 85);
    }

    // Java `LongKeyRecordNode.putRecord` splits a full variable leaf and then
    // recurses with `leaf.putRecord` on the leaf `split().getLeafNode(key)`
    // returned. A payload-midpoint split of this leaf at index 1 leaves the
    // 76-record right half with only 18 free bytes, so the 238-byte direct
    // record cannot be inserted and Java splits that leaf again. Rust used to
    // fail the whole put with an internal error after the first split.
    #[test]
    fn variable_leaf_split_retries_when_the_target_leaf_still_cannot_fit() {
        let mut tree = Tree::new();
        let indirect = patterned(239, 3);
        tree.put(0, &indirect, true);
        let empty = Vec::new();
        for key in 1..=29 {
            tree.put(key, &empty, true);
        }
        for key in 31..=77 {
            tree.put(key, &empty, true);
        }
        let mut model = BTreeMap::new();
        model.insert(0, indirect);
        for key in 1..=29 {
            model.insert(key, Vec::new());
        }
        for key in 31..=77 {
            model.insert(key, Vec::new());
        }
        tree.check_model(&model);
        let leaf_id = tree.root;
        let bytes = tree.raw(leaf_id);
        assert_eq!(bytes[0], 1);
        assert_eq!(i32::from_be_bytes(bytes[1..5].try_into().unwrap()), 77);
        assert_eq!(engine::is_consistent(tree.table), Ok(true));

        let replacement = patterned(238, 8);
        let result = engine::put_body(tree.table, 30, &replacement);
        assert!(
            result.is_ok(),
            "put after variable leaf split failed: {result:?}"
        );
        let (root, inserted) = result.unwrap();
        assert!(inserted);
        tree.root = root;
        model.insert(30, replacement);
        tree.check_model(&model);
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        // Four btree nodes (key-0 leaf, the two 38-record leaves and the
        // interior root) plus the one ChainedBuffer for the indirect record.
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 5);
        let top = tree.children_of(tree.root);
        assert_eq!(
            top.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [0, 1, 40]
        );
        assert_eq!(entry_keys(&tree, top[0].1), [0]);
        let mut middle: Vec<i64> = (1..=29).collect();
        middle.push(30);
        middle.extend(31..=39);
        assert_eq!(entry_keys(&tree, top[1].1), middle);
        assert_eq!(entry_keys(&tree, top[2].1), (40..=77).collect::<Vec<_>>());
    }

    // Java `LongKeyRecordNode.putRecord` -> `split` -> `LongKeyInteriorNode.insert`
    // -> `split`: a leaf split into a full 84-child parent must split that
    // parent, and the promoted child must split the full root, raising a new
    // root. Rust matches; this pins the multi-level cascade and separator fixups.
    #[test]
    fn variable_leaf_split_cascades_through_full_interiors_to_a_new_root() {
        let fixture = Fixture::new();
        let mut leaf_sets: Vec<Vec<(i64, Vec<u8>)>> = Vec::new();
        let mut target_records = Vec::new();
        for index in 0..71 {
            let key = index as i64 * 2;
            target_records.push((key, vec![key as u8]));
        }
        leaf_sets.push(target_records);
        let mut p_keys = Vec::new();
        for index in 0..83 {
            let key = 1000 + index as i64;
            p_keys.push(key);
            leaf_sets.push(vec![(key, vec![(index % 251) as u8])]);
        }
        let mut root_keys = Vec::new();
        for index in 0..83 {
            let key = 3000 + index as i64;
            root_keys.push(key);
            leaf_sets.push(vec![(key, vec![(index % 251) as u8])]);
        }
        let ids = build_leaf_chain(&fixture, &leaf_sets);
        let mut p_entries = vec![(0, ids[0])];
        for index in 0..83 {
            p_entries.push((p_keys[index], ids[1 + index]));
        }
        let p_id = fixture.install(&interior_children(&p_entries));
        let mut root_entries = vec![(0, p_id)];
        for index in 0..83 {
            root_entries.push((root_keys[index], ids[84 + index]));
        }
        let root = fixture.install(&interior_children(&root_entries));
        let mut tree = Tree::from_fixture(fixture, root);
        let mut model: BTreeMap<i64, Vec<u8>> = leaf_sets.iter().flatten().cloned().collect();
        tree.check_model(&model);
        assert_eq!(tree_height(&tree, tree.root), 3);

        let replacement = vec![0x5a];
        tree.put(71, &replacement, true);
        model.insert(71, replacement);
        tree.check_model(&model);
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        assert_eq!(tree_height(&tree, tree.root), 4);
        assert_eq!(tree.fixture.bm.lock().unwrap().allocated_count(), 173);
        let top = tree.children_of(tree.root);
        assert_eq!(
            top.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [0, 3041]
        );
        let left_root = top[0].1;
        let mut expected_left: Vec<i64> = vec![0, 1041];
        expected_left.extend(3000..=3040);
        assert_eq!(child_keys(&tree, left_root), expected_left);
        let left_children = tree.children_of(left_root);
        let mut expected_p: Vec<i64> = vec![0, 70];
        expected_p.extend(1000..=1040);
        assert_eq!(child_keys(&tree, left_children[0].1), expected_p);
        assert_eq!(
            child_keys(&tree, left_children[1].1),
            (1041..=1082).collect::<Vec<_>>()
        );
        let target_children = tree.children_of(left_children[0].1);
        assert_eq!(
            entry_keys(&tree, target_children[0].1),
            (0..35).map(|index| index * 2).collect::<Vec<i64>>()
        );
        let mut expected_right = vec![70, 71];
        expected_right.extend((36..=70).map(|index| index * 2));
        assert_eq!(entry_keys(&tree, target_children[1].1), expected_right);
        assert_eq!(
            child_keys(&tree, top[1].1),
            (3041..=3082).collect::<Vec<_>>()
        );
    }

    // Adjacent to the oversized-update fix: the updated record is the global
    // minimum, so deletion advances the separator through both ancestors, the
    // fresh descent still lands in the leftmost leaf, the re-add splits that
    // leaf, and the promoted separator repairs the left spine up to the root.
    #[test]
    fn variable_oversized_leftmost_update_redescends_splits_and_repairs_ancestors() {
        let fixture = Fixture::new();
        let mut leaf_sets: Vec<Vec<(i64, Vec<u8>)>> = Vec::new();
        leaf_sets.push((0..71).map(|key| (key, vec![key as u8])).collect());
        for key in 1000..1042 {
            leaf_sets.push(vec![(key, vec![(key % 251) as u8])]);
        }
        leaf_sets.push(vec![(2000, vec![0xee])]);
        let ids = build_leaf_chain(&fixture, &leaf_sets);
        let mut p_entries = vec![(0, ids[0])];
        for index in 0..42 {
            p_entries.push((1000 + index as i64, ids[1 + index]));
        }
        let p_id = fixture.install(&interior_children(&p_entries));
        let root = fixture.install(&interior_children(&[(0, p_id), (2000, ids[43])]));
        let mut tree = Tree::from_fixture(fixture, root);
        let mut model: BTreeMap<i64, Vec<u8>> = leaf_sets.iter().flatten().cloned().collect();
        tree.check_model(&model);
        assert_eq!(tree_height(&tree, tree.root), 3);

        let replacement = patterned(238, 11);
        let result = engine::put_body(tree.table, 0, &replacement);
        assert!(
            result.is_ok(),
            "oversized leftmost update failed: {result:?}"
        );
        let (new_root, inserted) = result.unwrap();
        assert!(!inserted);
        tree.root = new_root;
        model.insert(0, replacement.clone());
        tree.check_model(&model);
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        assert_eq!(tree_height(&tree, tree.root), 3);
        let top = tree.children_of(tree.root);
        assert_eq!(
            top.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [0, 2000]
        );
        assert_eq!(top[0].1, p_id);
        let mut p_keys = vec![0, 35];
        p_keys.extend(1000..=1041);
        assert_eq!(child_keys(&tree, p_id), p_keys);
        let children = tree.children_of(p_id);
        assert_eq!(
            entry_keys(&tree, children[0].1),
            (0..=34).collect::<Vec<_>>()
        );
        assert_eq!(
            entry_keys(&tree, children[1].1),
            (35..=70).collect::<Vec<_>>()
        );
        assert_eq!(engine::get_body(tree.table, 0), Ok(Some(replacement)));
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
        assert_eq!(
            (0..3).map(|index| node.child(index)).collect::<Vec<_>>(),
            [7, 8, 9]
        );
        for (key, child) in [(i64::MIN, 7), (-5, 7), (-4, 8), (0, 8), (i64::MAX, 9)] {
            assert_eq!(node.child(node.find_child(key)), child);
        }
    }

    // Interior order/child-id validation is no longer part of the read-path
    // parse; `is_consistent` (stats::check_tree) remains its validator.
    #[test]
    fn interior_parse_accepts_out_of_order_separators() {
        let mut bytes = interior_golden();
        put_i64(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY, i64::MIN);
        assert!(Node::from_bytes(0, bytes).is_ok());
    }

    #[test]
    fn interior_parse_accepts_negative_child_id() {
        let mut bytes = interior_golden();
        put_i32(&mut bytes, INTERIOR_HEADER + KEY_SIZE, -2);
        assert!(Node::from_bytes(0, bytes).is_ok());
    }

    // The fixed-leaf order rescan moved out of `as_fixed_leaf`; a corrupt order
    // is now reported only by `is_consistent`.
    #[test]
    fn fixed_leaf_order_is_not_rescanned_when_opening() {
        let mut bytes = fixed_leaf_golden(2);
        put_i64(&mut bytes, LEAF_HEADER + 10, -9);
        let node = Node::from_bytes(0, bytes).unwrap();
        let leaf = node.as_fixed_leaf(2).expect("order is not checked");
        assert_eq!(leaf.key_count(), 2);
        assert_eq!((leaf.key(0), leaf.key(1)), (-8, -9));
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

        // Interior order and child-id checks are covered by the acceptance tests
        // above; only the size/type boundaries remain parse-time errors.
        let mut bytes = fixed_leaf_golden(2);
        put_i64(&mut bytes, LEAF_HEADER + 10, -9);
        let node = Node::from_bytes(0, bytes);
        assert!(node.is_ok());
        assert!(node.unwrap().as_fixed_leaf(2).is_some());
    }

    #[test]
    fn node_cache_deduplicates_dirty_release_and_checkpoint_has_zero_locks() {
        let fixture = Fixture::new();
        let root = install_tree(&fixture);
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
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
    fn node_cache_retains_fetched_pin_until_release_all_without_reget() {
        let fixture = Fixture::new();
        let id = fixture.install(&fixed_leaf_golden(2));
        fixture.bm.lock().unwrap().reset_cache_stats();
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let mut node = cache.get(id).unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 1);
        node.buffer_mut()[100] = 0x33;
        node.write(&mut cache, true).unwrap();
        drop(node);
        cache.release_all().unwrap();

        let bm = fixture.bm.lock().unwrap();
        assert_eq!(bm.lock_count(), 0);
        let stats = bm.cache_stats();
        assert_eq!(stats.hits + stats.misses, 1, "fetched node was re-get");
    }

    #[test]
    fn node_cache_retains_fetched_pin_until_abort_without_reget() {
        let fixture = Fixture::new();
        let id = fixture.install(&fixed_leaf_golden(2));
        fixture.bm.lock().unwrap().reset_cache_stats();
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let mut node = cache.get(id).unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 1);
        node.buffer_mut()[100] = 0x33;
        node.write(&mut cache, true).unwrap();
        drop(node);
        cache.abort().unwrap();

        let bm = fixture.bm.lock().unwrap();
        assert_eq!(bm.lock_count(), 0);
        let stats = bm.cache_stats();
        assert_eq!(stats.hits + stats.misses, 1, "aborted node was re-get");
    }

    #[test]
    fn aborted_journaled_mutations_restore_page_bytes_exactly() {
        let fixture = Fixture::new();
        let original = fixed_leaf_golden(2);
        let id = fixture.install(&original);
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        {
            let node = cache.get(id).unwrap();
            let mut leaf = node.as_fixed_leaf(2).unwrap();
            leaf.update(0, &[0xaa, 0xbb]);
            leaf.insert(1, 1234, &[0xcc, 0xdd]);
            leaf.remove(0);
            leaf.set_links(7, 8);
            node.write(&mut cache, true).unwrap();
        }
        cache.abort().unwrap();

        let mut probe = OpJournal::new(Arc::clone(&fixture.bm));
        let node = probe.get(id).unwrap();
        assert_eq!(&node.buffer()[..original.len()], &original[..]);
        assert!(
            !node.has_original_snapshot(),
            "journaled writes must not fall back to a whole-page snapshot"
        );
        drop(node);
        probe.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn node_cache_releases_invalid_nodes_and_created_nodes() {
        let fixture = Fixture::new();
        let id = fixture.install(&[9; 64]);
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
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
    fn existing_node_snapshot_is_lazy_and_first_mutation_is_retained_for_abort() {
        let fixture = Fixture::new();
        let original = fixed_leaf_golden(2);
        let id = fixture.install(&original);
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let node = cache.get(id).unwrap();
        assert!(!node.has_original_snapshot(), "get eagerly cloned the node");
        node.bytes_mut()[100] = 0x11;
        assert!(node.has_original_snapshot());
        let snapshot = node.original_snapshot();
        assert_eq!(&snapshot[..original.len()], &original[..]);
        assert_eq!(snapshot.len(), 1019);
        let snapshot_ptr = snapshot.as_ptr();
        drop(snapshot);
        node.bytes_mut()[101] = 0x22;
        assert_eq!(node.original_snapshot().as_ptr(), snapshot_ptr);
        assert_eq!(&node.original_snapshot()[..original.len()], &original[..]);
        drop(node);
        cache.abort().unwrap();

        let mut probe = OpJournal::new(Arc::clone(&fixture.bm));
        assert_eq!(
            &probe.get(id).unwrap().buffer()[..original.len()],
            &original[..]
        );
        assert!(!probe.get(id).unwrap().has_original_snapshot());
        probe.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn clean_existing_node_release_without_snapshot_succeeds() {
        let fixture = Fixture::new();
        let original = fixed_leaf_golden(2);
        let id = fixture.install(&original);
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let node = cache.get(id).unwrap();
        assert!(!node.has_original_snapshot());
        drop(node);
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        let mut probe = OpJournal::new(Arc::clone(&fixture.bm));
        assert_eq!(
            &probe.get(id).unwrap().buffer()[..original.len()],
            &original[..]
        );
        probe.release_all().unwrap();
    }

    #[test]
    fn repeated_interior_get_shares_bytes() {
        let fixture = Fixture::new();
        let id = fixture.install(&interior_golden());
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let first = cache.get(id).unwrap();
        let second = cache.get(id).unwrap();
        assert!(first.shares_cell(&second));
        let interior = second.as_interior().unwrap();
        assert_eq!(
            (0..3)
                .map(|index| interior.child(index))
                .collect::<Vec<_>>(),
            [7, 8, 9]
        );
        cache.release_all().unwrap();
    }

    #[test]
    fn cursor_borrows_fixed_and_inline_variable_bodies_and_owns_indirect() {
        let fixture = Fixture::new();
        let fixed_id = fixture.install(&fixed_leaf_golden(2));
        let mut variable = vec![0x5a; 64];
        variable[0] = 1;
        put_i32(&mut variable, 1, 2);
        put_i64(&mut variable, 13, -8);
        put_i64(&mut variable, 26, 99);
        put_i32(&mut variable, 21, 42);
        put_i32(&mut variable, 34, 39);
        variable[38] = 0;
        variable[25] = 0;
        variable[42..45].copy_from_slice(b"abc");
        variable[39..41].copy_from_slice(b"de");
        let variable_id = fixture.install(&variable);
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        let fixed_node = cache.get(fixed_id).unwrap();
        let fixed = fixed_node.as_fixed_leaf(2).unwrap();
        let body = fixed.body_slice(0);
        assert_eq!(&*body, b"ab");
        assert_eq!(body.as_ptr(), fixed.node.buffer().as_ptr().wrapping_add(21));
        drop(body);
        drop(fixed);
        drop(fixed_node);
        let node = cache.get(variable_id).unwrap_or_else(|code| {
            let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) };
            panic!("variable get failed: {code}: {}", message.to_string_lossy())
        });
        let var = node.as_var_leaf(&cache).unwrap();
        assert!(matches!(
            var.cursor_body(0).unwrap(),
            RecordBody::Borrowed(_)
        ));
        assert!(matches!(
            var.cursor_body(1).unwrap(),
            RecordBody::Borrowed(_)
        ));
        let body = var.cursor_body(0).unwrap();
        match &body {
            RecordBody::Borrowed(bytes) => {
                assert_eq!(bytes.as_ptr(), var.node.buffer().as_ptr().wrapping_add(42));
            }
            RecordBody::Owned(_) => panic!("inline body was copied"),
        }
        assert_eq!(&body.as_ref()[..3], b"abc");
        assert_eq!(body.as_ref().len(), 977);
        drop(body);
        let second = var.cursor_body(1).unwrap();
        assert_eq!(&second.as_ref()[..2], b"de");
        assert_eq!(second.as_ref().len(), 3);
        drop(second);
        drop(var);
        drop(node);

        let mut bm = fixture.bm.lock().unwrap();
        let mut chain = crate::db::chained::ChainedBuffer::new(5, &mut bm).unwrap();
        chain.put(&mut bm, 0, b"large").unwrap();
        let chain_id = chain.get_id();
        drop(chain);
        let mut indirect = vec![0x5a; 1019];
        indirect[0] = 1;
        put_i32(&mut indirect, 1, 1);
        put_i64(&mut indirect, 13, -8);
        put_i32(&mut indirect, 21, 1015);
        indirect[38] = 1;
        indirect[1015..1019].copy_from_slice(&chain_id.to_be_bytes());
        drop(bm);
        let indirect_id = fixture.install(&indirect);
        let node = cache.get(indirect_id).unwrap();
        let var = node.as_var_leaf(&cache).unwrap();
        assert!(matches!(var.cursor_body(0).unwrap(), RecordBody::Owned(_)));
        assert_eq!(var.cursor_body(0).unwrap().as_ref(), b"large");
        cache.release_all().unwrap();
    }

    #[test]
    fn mixed_leaf_scan_page_bytes_match_borrowed_body_layout() {
        let fixture = Fixture::new();
        let mut left_bytes = fixed_leaf_golden(2);
        put_i64(&mut left_bytes, LEAF_HEADER + 10, -7);
        let mut right_bytes = fixed_leaf_golden(2);
        put_i64(&mut right_bytes, LEAF_HEADER, -4);
        let left = fixture.install(&left_bytes);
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
        put_i32(&mut left_bytes, 5, -1);
        put_i32(&mut left_bytes, 9, right);
        put_i32(&mut right_bytes, 5, left);
        put_i32(&mut right_bytes, 9, -1);
        fixture.replace(left, &left_bytes);
        fixture.replace(right, &right_bytes);
        let root = fixture.install(&root);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(
            table,
            crate::db::table::Bounds {
                min_key: i64::MIN,
                max_key: i64::MAX,
                start_key: i64::MIN,
                start_inclusive: true,
            },
        )
        .unwrap();
        let page = engine::next_page(cursor, crate::db::table::Direction::Forward, 4096).unwrap();
        let mut expected = Vec::new();
        for (key, body) in [
            (-8i64, b"ab".as_slice()),
            (-7, b"cd"),
            (-4, b"ab"),
            (99, b"cd"),
        ] {
            expected.extend_from_slice(&key.to_be_bytes());
            expected.extend_from_slice(&2i32.to_be_bytes());
            expected.extend_from_slice(body);
        }
        assert_eq!(page.bytes, expected);
        assert_eq!(page.count, 4);
        assert!(!page.has_more);
    }

    #[test]
    fn node_cache_repeated_release_is_idempotent() {
        let fixture = Fixture::new();
        let id = fixture.install(&fixed_leaf_golden(2));
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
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
        let mut probe = OpJournal::new(Arc::clone(&fixture.bm));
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

    // `has` is Java `Table.hasRecord` parity: descend once and check key
    // presence. It must never open an indirect record's ChainedBuffer.
    #[test]
    fn has_does_not_read_a_corrupt_indirect_chain() {
        let fixture = Fixture::new();
        let table = fixture.open_variable(-1);
        let body = vec![0x5a; 239];
        let (root, inserted) = engine::put_body(table, 7, &body).unwrap();
        assert!(inserted);
        let mut bytes = {
            let mut bm = fixture.bm.lock().unwrap();
            let bytes = bm.get_buffer(root).unwrap();
            bm.release_buffer(root, &bytes, false, false).unwrap();
            bytes
        };
        assert_eq!(bytes[0], 1, "root must be a variable leaf");
        let record_offset = i32::from_be_bytes(bytes[21..25].try_into().unwrap()) as usize;
        assert_eq!(bytes[25], 1, "record must be indirect");
        put_i32(&mut bytes, record_offset, i32::MAX);
        fixture.replace(root, &bytes);

        assert_eq!(engine::has_key(table, 7), Ok(true));
        assert_eq!(engine::get_body(table, 7), Err(GN_E_INTERNAL));
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn has_reports_missing_keys_in_fixed_and_variable_trees() {
        let fixture = Fixture::new();
        let root = install_tree(&fixture);
        let fixed = fixture.open(root);
        assert_eq!(engine::has_key(fixed, -8), Ok(true));
        assert_eq!(engine::has_key(fixed, 100), Ok(false));
        engine::dispose_table(fixed).unwrap();

        let variable = fixture.open_variable(-1);
        engine::put_body(variable, 1, b"a").unwrap();
        engine::put_body(variable, 3, b"c").unwrap();
        assert_eq!(engine::has_key(variable, 3), Ok(true));
        assert_eq!(engine::has_key(variable, 2), Ok(false));
        engine::dispose_table(variable).unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
    }

    #[test]
    fn has_tracks_put_and_delete_in_fixed_and_variable_trees() {
        let fixture = Fixture::new();
        let variable = fixture.open_variable(-1);
        assert_eq!(engine::has_key(variable, 5), Ok(false));
        engine::put_body(variable, 5, b"x").unwrap();
        assert_eq!(engine::has_key(variable, 5), Ok(true));
        engine::delete_key(variable, 5).unwrap();
        assert_eq!(engine::has_key(variable, 5), Ok(false));
        engine::dispose_table(variable).unwrap();

        let root = install_tree(&fixture);
        let fixed = fixture.open(root);
        assert_eq!(engine::has_key(fixed, 42), Ok(false));
        engine::put_body(fixed, 42, b"zz").unwrap();
        assert_eq!(engine::has_key(fixed, 42), Ok(true));
        engine::delete_key(fixed, 42).unwrap();
        assert_eq!(engine::has_key(fixed, 42), Ok(false));
        engine::dispose_table(fixed).unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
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

mod cursor {
    use super::*;
    use crate::db::btree::cursor::LeafHint;
    use crate::db::table::{Bounds, Direction, Page, GN_E_BAD_HANDLE, GN_E_CLOSED};

    fn hint(leaf_id: i32, incoming: i32, direction: Direction) -> LeafHint {
        LeafHint {
            leaf_id,
            incoming,
            direction,
        }
    }

    fn bounds(min_key: i64, max_key: i64, start_key: i64, start_inclusive: bool) -> Bounds {
        Bounds {
            min_key,
            max_key,
            start_key,
            start_inclusive,
        }
    }

    fn all() -> Bounds {
        bounds(i64::MIN, i64::MAX, i64::MIN, true)
    }

    fn decode(page: &Page) -> Vec<(i64, Vec<u8>)> {
        assert_eq!(page.required, None);
        let mut entries = Vec::with_capacity(page.count as usize);
        let mut at = 0usize;
        for _ in 0..page.count {
            assert!(at + 12 <= page.bytes.len());
            let key = i64::from_be_bytes(page.bytes[at..at + 8].try_into().unwrap());
            let length = i32::from_be_bytes(page.bytes[at + 8..at + 12].try_into().unwrap());
            assert!(length >= 0);
            let length = length as usize;
            assert!(at + 12 + length <= page.bytes.len());
            entries.push((key, page.bytes[at + 12..at + 12 + length].to_vec()));
            at += 12 + length;
        }
        assert_eq!(at, page.bytes.len());
        entries
    }

    fn keys(page: &Page) -> Vec<i64> {
        decode(page).into_iter().map(|(key, _)| key).collect()
    }

    fn assert_empty(page: &Page) {
        assert_eq!(
            (page.bytes.len(), page.count, page.has_more),
            (0usize, 0i32, false)
        );
        assert_eq!(page.required, None);
    }

    fn assert_no_pins(fixture: &Fixture) {
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
    }

    fn fixed_tree(fixture: &Fixture, groups: &[&[i64]]) -> (i32, Vec<i32>) {
        assert!(!groups.is_empty());
        let mut leaves = Vec::new();
        for group in groups {
            assert!(!group.is_empty());
            leaves.push(fixture.install(&fixed_leaf_keys(group, -1, -1)));
        }
        for index in 0..leaves.len() {
            let previous = index.checked_sub(1).map_or(-1, |at| leaves[at]);
            let next = if index + 1 < leaves.len() {
                leaves[index + 1]
            } else {
                -1
            };
            fixture.replace(
                leaves[index],
                &fixed_leaf_keys(groups[index], previous, next),
            );
        }
        let root = if leaves.len() == 1 {
            leaves[0]
        } else {
            let children: Vec<_> = groups
                .iter()
                .zip(&leaves)
                .map(|(group, leaf)| (group[0], *leaf))
                .collect();
            fixture.install(&interior_children(&children))
        };
        (root, leaves)
    }

    #[test]
    fn fixed_forward_reverse_and_direction_switch_resume_strictly_after_last_key() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[-8, -4], &[0, 10], &[20, 99]]);
        let table = fixture.open(root);

        let cursor = engine::open_cursor(table, all()).unwrap();
        let page = engine::next_page(cursor, Direction::Forward, 28).unwrap();
        assert_eq!(keys(&page), vec![-8, -4]);
        assert_eq!((page.count, page.has_more, page.required), (2, true, None));
        assert_no_pins(&fixture);

        let page = engine::next_page(cursor, Direction::Reverse, 4096).unwrap();
        assert_eq!(
            keys(&page),
            vec![-8],
            "reverse excludes the last returned -4"
        );
        let page = engine::next_page(cursor, Direction::Forward, 4096).unwrap();
        assert_eq!(
            keys(&page),
            vec![-4, 0, 10, 20, 99],
            "forward excludes the last returned -8"
        );
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();

        let cursor =
            engine::open_cursor(table, bounds(i64::MIN, i64::MAX, i64::MAX, true)).unwrap();
        let page = engine::next_page(cursor, Direction::Reverse, 4096).unwrap();
        assert_eq!(keys(&page), vec![99, 20, 10, 0, -4, -8]);
        assert_eq!(page.has_more, false);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
        assert_no_pins(&fixture);
    }

    #[test]
    fn inclusive_exclusive_starts_clamp_bounds_and_handle_i64_overflow() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[i64::MIN, -10], &[0], &[10, i64::MAX]]);
        let table = fixture.open(root);

        for (direction, inclusive, expected) in [
            (Direction::Forward, true, vec![0, 10, i64::MAX]),
            (Direction::Forward, false, vec![10, i64::MAX]),
            (Direction::Reverse, true, vec![0, -10, i64::MIN]),
            (Direction::Reverse, false, vec![-10, i64::MIN]),
        ] {
            let cursor =
                engine::open_cursor(table, bounds(i64::MIN, i64::MAX, 0, inclusive)).unwrap();
            let page = engine::next_page(cursor, direction, 4096).unwrap();
            assert_eq!(keys(&page), expected);
            engine::close_cursor(cursor).unwrap();
        }

        let cursor = engine::open_cursor(table, bounds(-10, 10, i64::MIN, true)).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 4096).unwrap()),
            vec![-10, 0, 10]
        );
        engine::close_cursor(cursor).unwrap();
        let cursor = engine::open_cursor(table, bounds(-10, 10, i64::MAX, true)).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Reverse, 4096).unwrap()),
            vec![10, 0, -10]
        );
        engine::close_cursor(cursor).unwrap();

        let cursor = engine::open_cursor(table, bounds(-10, 10, -20, true)).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 4096).unwrap()),
            vec![-10, 0, 10]
        );
        engine::close_cursor(cursor).unwrap();
        let cursor = engine::open_cursor(table, bounds(-10, 10, 20, true)).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Reverse, 4096).unwrap()),
            vec![10, 0, -10]
        );
        engine::close_cursor(cursor).unwrap();

        let cursor =
            engine::open_cursor(table, bounds(i64::MIN, i64::MAX, i64::MAX, false)).unwrap();
        assert_empty(&engine::next_page(cursor, Direction::Forward, 4096).unwrap());
        engine::close_cursor(cursor).unwrap();
        let cursor =
            engine::open_cursor(table, bounds(i64::MIN, i64::MAX, i64::MIN, false)).unwrap();
        assert_empty(&engine::next_page(cursor, Direction::Reverse, 4096).unwrap());
        engine::close_cursor(cursor).unwrap();
        let cursor = engine::open_cursor(table, bounds(10, -10, 0, true)).unwrap();
        assert_empty(&engine::next_page(cursor, Direction::Forward, 4096).unwrap());
        assert_empty(&engine::next_page(cursor, Direction::Reverse, 4096).unwrap());
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
        assert_no_pins(&fixture);
    }

    #[test]
    fn cross_leaf_pages_report_partial_page_and_resume_in_both_directions() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2], &[3, 4], &[5, 6]]);
        let table = fixture.open(root);

        let cursor = engine::open_cursor(table, all()).unwrap();
        for (expected, has_more) in [(vec![1, 2], true), (vec![3, 4], true), (vec![5, 6], false)] {
            let page = engine::next_page(cursor, Direction::Forward, 28).unwrap();
            assert_eq!(keys(&page), expected);
            assert_eq!(
                (page.bytes.len(), page.has_more, page.required),
                (28, has_more, None)
            );
            assert_no_pins(&fixture);
        }
        assert_empty(&engine::next_page(cursor, Direction::Forward, 28).unwrap());
        engine::close_cursor(cursor).unwrap();

        let cursor =
            engine::open_cursor(table, bounds(i64::MIN, i64::MAX, i64::MAX, true)).unwrap();
        for expected in [vec![6, 5], vec![4, 3], vec![2, 1]] {
            let page = engine::next_page(cursor, Direction::Reverse, 28).unwrap();
            assert_eq!(keys(&page), expected);
            assert_no_pins(&fixture);
        }
        assert_empty(&engine::next_page(cursor, Direction::Reverse, 28).unwrap());
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn partial_page_has_more_without_required_and_keeps_the_unwritten_entry() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();

        let page = engine::next_page(cursor, Direction::Forward, 15).unwrap();
        assert_eq!(keys(&page), vec![1]);
        assert_eq!((page.bytes.len(), page.count, page.has_more), (14, 1, true));
        assert_eq!(page.required, None);
        let page = engine::next_page(cursor, Direction::Forward, 14).unwrap();
        assert_eq!(keys(&page), vec![2]);
        assert_eq!(page.has_more, false);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
        assert_no_pins(&fixture);
    }

    #[test]
    fn first_entry_overflow_probe_and_retry_leave_position_unchanged() {
        let fixture = Fixture::new();
        let table = fixture.open_variable(-1);
        engine::put_body(table, 1, &[0x5a; 100]).unwrap();
        engine::put_body(table, 2, b"z").unwrap();
        let cursor = engine::open_cursor(table, all()).unwrap();

        for _ in 0..2 {
            let page = engine::next_page(cursor, Direction::Forward, 50).unwrap();
            assert!(page.bytes.is_empty());
            assert_eq!(
                (page.count, page.has_more, page.required),
                (0, true, Some(112))
            );
            assert_no_pins(&fixture);
        }
        let probe = engine::next_page(cursor, Direction::Forward, 0).unwrap();
        assert_eq!(
            (probe.count, probe.has_more, probe.required),
            (0, true, Some(112))
        );

        let page = engine::next_page(cursor, Direction::Forward, 112).unwrap();
        assert_eq!(decode(&page), vec![(1, vec![0x5a; 100])]);
        assert_eq!((page.bytes.len(), page.has_more), (112, true));
        let probe = engine::next_page(cursor, Direction::Forward, 0).unwrap();
        assert_eq!(
            (probe.count, probe.has_more, probe.required),
            (0, true, Some(13))
        );
        let page = engine::next_page(cursor, Direction::Forward, 13).unwrap();
        assert_eq!(decode(&page), vec![(2, b"z".to_vec())]);
        assert_eq!(page.has_more, false);
        assert_empty(&engine::next_page(cursor, Direction::Forward, 0).unwrap());
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
        assert_no_pins(&fixture);
    }

    #[test]
    fn zero_length_fixed_and_variable_bodies_encode_twelve_byte_entries() {
        let fixture = Fixture::new();
        for fixed in [Some(0), None] {
            let table = engine::open_table(fixture.handle, -1, 7, &[4], fixed).unwrap();
            for key in [i64::MIN, i64::MAX] {
                engine::put_body(table, key, &[]).unwrap();
            }
            let cursor = engine::open_cursor(table, all()).unwrap();
            let page = engine::next_page(cursor, Direction::Forward, 12).unwrap();
            assert_eq!(decode(&page), vec![(i64::MIN, Vec::new())]);
            assert_eq!((page.bytes.len(), page.has_more), (12, true));
            let page = engine::next_page(cursor, Direction::Forward, 12).unwrap();
            assert_eq!(decode(&page), vec![(i64::MAX, Vec::new())]);
            assert_eq!(page.has_more, false);
            engine::close_cursor(cursor).unwrap();
            engine::dispose_table(table).unwrap();
            assert_no_pins(&fixture);
        }
    }

    #[test]
    fn variable_bodies_cross_interior_nodes_and_leaf_siblings_without_pins() {
        let fixture = Fixture::new();
        let table = fixture.open_variable(-1);
        let mut expected = Vec::new();
        let mut root = -1;
        for index in 0..40i64 {
            let key = index * 3 - 60;
            let length = ((index * 67) % 400) as usize;
            let body: Vec<u8> = (0..length)
                .map(|offset| (index as u8).wrapping_mul(31).wrapping_add(offset as u8))
                .collect();
            let (new_root, inserted) = engine::put_body(table, key, &body).unwrap();
            root = new_root;
            assert!(inserted);
            expected.push((key, body));
        }
        let mut cache = OpJournal::new(Arc::clone(&fixture.bm));
        assert!(
            cache.get(root).unwrap().as_interior().is_some(),
            "fixture must have interior descent"
        );
        cache.release_all().unwrap();
        assert_no_pins(&fixture);

        let reopened = fixture.open_variable(root);
        let cursor = engine::open_cursor(reopened, all()).unwrap();
        let mut actual = Vec::new();
        let mut caps = [17usize, 73, 257, 4096].into_iter().cycle();
        for _ in 0..100 {
            let cap = caps.next().unwrap();
            let mut page = engine::next_page(cursor, Direction::Forward, cap).unwrap();
            if let Some(required) = page.required {
                assert_eq!(page.count, 0);
                page = engine::next_page(cursor, Direction::Forward, required as usize).unwrap();
            }
            assert_no_pins(&fixture);
            if page.count == 0 {
                assert_empty(&page);
                break;
            }
            actual.extend(decode(&page));
        }
        assert_eq!(actual, expected);

        let cursor =
            engine::open_cursor(reopened, bounds(i64::MIN, i64::MAX, i64::MAX, true)).unwrap();
        let page = engine::next_page(cursor, Direction::Reverse, usize::MAX).unwrap();
        let mut reverse: Vec<_> = decode(&page);
        reverse.reverse();
        assert_eq!(reverse, expected);
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
        engine::dispose_table(reopened).unwrap();
    }

    #[test]
    fn empty_tables_and_empty_ranges_return_empty_pages() {
        let fixture = Fixture::new();
        for fixed in [Some(2), None] {
            let table = engine::open_table(fixture.handle, -1, 7, &[4], fixed).unwrap();
            let cursor = engine::open_cursor(table, all()).unwrap();
            assert_empty(&engine::next_page(cursor, Direction::Forward, 0).unwrap());
            assert_empty(&engine::next_page(cursor, Direction::Reverse, 0).unwrap());
            engine::close_cursor(cursor).unwrap();
            engine::dispose_table(table).unwrap();
        }

        let (root, _) = fixed_tree(&fixture, &[&[1, 2]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, bounds(10, 20, 10, true)).unwrap();
        assert_empty(&engine::next_page(cursor, Direction::Forward, 4096).unwrap());
        assert_empty(&engine::next_page(cursor, Direction::Reverse, 4096).unwrap());
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
        assert_no_pins(&fixture);
    }

    #[test]
    fn explicit_close_is_non_idempotent_and_table_close_dispose_link_cursors() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2]]);
        let table = fixture.open(root);
        let first = engine::open_cursor(table, all()).unwrap();
        let second = engine::open_cursor(table, all()).unwrap();
        assert!(
            matches!(engine::next_page(first ^ 1, Direction::Forward, 4096), Err(code) if code == GN_E_BAD_HANDLE)
        );

        assert_eq!(engine::close_cursor(first), Ok(()));
        assert!(
            matches!(engine::next_page(first, Direction::Forward, 4096), Err(code) if code == GN_E_BAD_HANDLE)
        );
        assert!(matches!(engine::close_cursor(first), Err(code) if code == GN_E_BAD_HANDLE));

        assert_eq!(engine::close_table(table), Ok(()));
        assert_eq!(engine::close_table(table), Ok(()));
        assert!(
            matches!(engine::next_page(second, Direction::Forward, 4096), Err(code) if code == GN_E_CLOSED)
        );
        assert_eq!(engine::close_cursor(second), Ok(()));
        assert!(
            matches!(engine::next_page(second, Direction::Forward, 4096), Err(code) if code == GN_E_BAD_HANDLE)
        );
        assert!(matches!(engine::open_cursor(table, all()), Err(code) if code == GN_E_CLOSED));
        assert_eq!(engine::dispose_table(table), Ok(()));
        assert!(
            matches!(engine::next_page(second, Direction::Forward, 4096), Err(code) if code == GN_E_BAD_HANDLE)
        );

        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert_eq!(engine::dispose_table(table), Ok(()));
        assert!(
            matches!(engine::next_page(cursor, Direction::Forward, 4096), Err(code) if code == GN_E_BAD_HANDLE)
        );
        assert!(matches!(engine::close_cursor(cursor), Err(code) if code == GN_E_BAD_HANDLE));
        assert_no_pins(&fixture);
    }

    #[test]
    fn corrupt_root_after_open_fails_without_pin_leaks() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        fixture.replace(root, &[0; 64]);

        assert!(
            matches!(engine::next_page(cursor, Direction::Forward, 4096), Err(code) if code == GN_E_INTERNAL)
        );
        assert_no_pins(&fixture);
        assert_eq!(engine::close_cursor(cursor), Ok(()));
        engine::dispose_table(table).unwrap();
    }

    fn assert_invalid_single_leaf_links_rejected(previous: i32, next: i32, direction: Direction) {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2]]);
        let table = fixture.open(root);
        let cursor_bounds = match direction {
            Direction::Forward => all(),
            Direction::Reverse => bounds(i64::MIN, i64::MAX, i64::MAX, true),
        };
        let cursor = engine::open_cursor(table, cursor_bounds).unwrap();
        fixture.replace(root, &fixed_leaf_keys(&[1, 2], previous, next));

        assert_eq!(
            engine::next_page(cursor, direction, 4096).unwrap_err(),
            GN_E_INTERNAL,
            "{direction:?} accepted single-leaf links prev={previous}, next={next}"
        );
        assert_no_pins(&fixture);
        assert_eq!(engine::close_cursor(cursor), Ok(()));
        assert_eq!(engine::dispose_table(table), Ok(()));
        assert_no_pins(&fixture);
    }

    #[test]
    fn single_leaf_root_rejects_invalid_previous_link_forward() {
        assert_invalid_single_leaf_links_rejected(-2, -1, Direction::Forward);
    }

    #[test]
    fn single_leaf_root_rejects_invalid_previous_link_reverse() {
        assert_invalid_single_leaf_links_rejected(-2, -1, Direction::Reverse);
    }

    #[test]
    fn single_leaf_root_rejects_invalid_next_link_forward() {
        assert_invalid_single_leaf_links_rejected(-1, -2, Direction::Forward);
    }

    #[test]
    fn single_leaf_root_rejects_invalid_next_link_reverse() {
        assert_invalid_single_leaf_links_rejected(-1, -2, Direction::Reverse);
    }

    #[test]
    fn corrupt_unvisited_leaf_after_first_page_fails_without_pin_leaks() {
        let fixture = Fixture::new();
        let (root, leaves) = fixed_tree(&fixture, &[&[1], &[2]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 14).unwrap()),
            vec![1]
        );
        fixture.replace(leaves[1], &[0; 64]);

        assert!(
            matches!(engine::next_page(cursor, Direction::Forward, 14), Err(code) if code == GN_E_INTERNAL)
        );
        assert_no_pins(&fixture);
        assert_eq!(engine::close_cursor(cursor), Ok(()));
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn interior_and_leaf_sibling_cycles_fail_without_pin_leaks() {
        let fixture = Fixture::new();
        let mut root_bytes = interior_golden();
        put_i32(&mut root_bytes, COUNT_OFFSET, 2);
        put_i64(&mut root_bytes, INTERIOR_HEADER, i64::MIN);
        put_i32(&mut root_bytes, INTERIOR_HEADER + KEY_SIZE, 0);
        put_i64(&mut root_bytes, INTERIOR_HEADER + INTERIOR_ENTRY, 1);
        put_i32(
            &mut root_bytes,
            INTERIOR_HEADER + INTERIOR_ENTRY + KEY_SIZE,
            1,
        );
        let root = fixture.install(&root_bytes);
        let mut cycle = root_bytes.clone();
        put_i32(&mut cycle, INTERIOR_HEADER + KEY_SIZE, root);
        fixture.replace(root, &cycle);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert!(
            matches!(engine::next_page(cursor, Direction::Forward, 4096), Err(code) if code == GN_E_INTERNAL)
        );
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();

        let left = fixture.install(&fixed_leaf_keys(&[1], -1, 0));
        fixture.replace(left, &fixed_leaf_keys(&[1], -1, left));
        let right = fixture.install(&fixed_leaf_keys(&[2], left, -1));
        let root = fixture.install(&interior_children(&[(1, left), (2, right)]));
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert!(
            matches!(engine::next_page(cursor, Direction::Forward, 4096), Err(code) if code == GN_E_INTERNAL)
        );
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    // Wave 2: cursor-local sibling hints only carry leaf ids, so a resumed page
    // inside the hinted leaf must not need the root at all.
    #[test]
    fn hint_lets_the_next_page_skip_a_corrupt_root() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2, 3, 4], &[5, 6]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 30).unwrap()),
            vec![1, 2]
        );
        // Root descent would fail on this node; only the cursor-local hint can
        // serve the resumed position inside the still-linked first leaf.
        fixture.replace(root, &[0; 64]);
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 30).unwrap()),
            vec![3, 4],
            "the hint must serve the next page without a root descent"
        );
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    // Wave 2: the fixed-size descent stack must report a depth limit instead of
    // silently reusing or overflowing its slots. A chain of 32 interior nodes
    // plus a leaf needs 33 path entries.
    #[test]
    fn descent_beyond_the_fixed_stack_fails_with_a_depth_error() {
        let fixture = Fixture::new();
        let leaf = fixture.install(&fixed_leaf_keys(&[1, 2], -1, -1));
        let mut root = leaf;
        for _ in 0..32 {
            root = fixture.install(&interior_children(&[(0, root), (1, root)]));
        }
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert!(matches!(
            engine::next_page(cursor, Direction::Forward, 4096),
            Err(code) if code == GN_E_INTERNAL
        ));
        let message = unsafe { std::ffi::CStr::from_ptr(crate::gn_last_error()) }
            .to_string_lossy()
            .into_owned();
        assert!(
            message.contains("depth"),
            "unexpected depth-limit error: {message}"
        );
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn hint_hit_is_reported_for_a_page_resumed_inside_the_same_leaf() {
        let fixture = Fixture::new();
        let (root, leaves) = fixed_tree(&fixture, &[&[1, 2, 3, 4], &[5, 6]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();

        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 30).unwrap();
        assert_eq!(keys(&page), vec![1, 2]);
        assert!(!used, "the first page descends from the root");
        assert_eq!(
            engine::cursor_hint(cursor),
            Some(hint(leaves[0], -1, Direction::Forward))
        );

        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 30).unwrap();
        assert_eq!(keys(&page), vec![3, 4]);
        assert!(used, "the resumed page must start at the hinted leaf");
        assert_eq!(
            engine::cursor_hint(cursor),
            Some(hint(leaves[1], leaves[0], Direction::Forward))
        );
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn invalid_type_range_and_incoming_hints_fall_back_to_the_root() {
        for case in 0..4 {
            let fixture = Fixture::new();
            let (root, leaves) = fixed_tree(&fixture, &[&[1, 2, 3, 4], &[5, 6]]);
            let table = fixture.open(root);
            let cursor = engine::open_cursor(table, all()).unwrap();
            assert_eq!(
                keys(&engine::next_page(cursor, Direction::Forward, 30).unwrap()),
                vec![1, 2]
            );
            let bad = match case {
                0 => hint(1_000_000, -1, Direction::Forward),
                1 => hint(root, -1, Direction::Forward),
                2 => hint(leaves[1], leaves[0], Direction::Forward),
                _ => hint(leaves[0], 424_242, Direction::Forward),
            };
            assert!(engine::set_cursor_hint(cursor, Some(bad)));

            let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 30).unwrap();
            assert_eq!(keys(&page), vec![3, 4], "case {case}");
            assert!(!used, "case {case} must fall back to the root");
            assert_no_pins(&fixture);
            engine::close_cursor(cursor).unwrap();
            engine::dispose_table(table).unwrap();
        }
    }

    #[test]
    fn direction_switch_ignores_the_stored_hint() {
        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2, 3, 4], &[5, 6]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();

        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 30).unwrap();
        assert_eq!(keys(&page), vec![1, 2]);
        assert!(!used);
        assert!(engine::cursor_hint(cursor).is_some());

        let (page, used) = engine::next_page_observed(cursor, Direction::Reverse, 4096).unwrap();
        assert_eq!(keys(&page), vec![1]);
        assert!(!used, "a forward hint must not serve a reverse page");
        assert_eq!(engine::cursor_hint(cursor), None);

        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 4096).unwrap();
        assert_eq!(keys(&page), vec![2, 3, 4, 5, 6]);
        assert!(!used);
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn first_entry_overflow_keeps_the_leaf_hint_and_the_last_key() {
        let fixture = Fixture::new();
        let table = fixture.open_variable(-1);
        let (root, _) = engine::put_body(table, 1, &[0x5a; 100]).unwrap();
        engine::put_body(table, 2, b"z").unwrap();
        let cursor = engine::open_cursor(table, all()).unwrap();

        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 50).unwrap();
        assert_eq!(
            (page.count, page.has_more, page.required),
            (0, true, Some(112))
        );
        assert!(!used);
        assert_eq!(
            engine::cursor_hint(cursor),
            Some(hint(root, -1, Direction::Forward)),
            "overflow must retain the current leaf"
        );

        // The unchanged last key retries the same entry. The stored hint names
        // this leaf; the retry itself may still need the root because the
        // resume key sits below the leaf minimum.
        let (page, _) = engine::next_page_observed(cursor, Direction::Forward, 112).unwrap();
        assert_eq!(decode(&page), vec![(1, vec![0x5a; 100])]);
        assert_eq!(
            engine::cursor_hint(cursor),
            Some(hint(root, -1, Direction::Forward)),
            "the retry must keep the same leaf hint and last key"
        );

        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 13).unwrap();
        assert!(used);
        assert_eq!(decode(&page), vec![(2, b"z".to_vec())]);
        assert_eq!(engine::cursor_hint(cursor), None);
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn pages_after_inserts_and_deletes_still_return_the_correct_sequence() {
        let fixture = Fixture::new();
        let table = fixture.open_variable(-1);
        for key in 0..300i64 {
            engine::put_body(table, key, &body_for(key)).unwrap();
        }
        let cursor = engine::open_cursor(table, all()).unwrap();
        let mut actual = Vec::new();
        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 14 * 40).unwrap();
        assert!(!used);
        actual.extend(keys(&page));
        assert_eq!(actual, (0..40).collect::<Vec<i64>>());
        assert!(engine::cursor_hint(cursor).is_some());

        // Appends past the tail split the last leaf; the delete happens behind
        // the cursor. The stale hint must not change the returned sequence.
        for key in 300..320i64 {
            engine::put_body(table, key, &body_for(key)).unwrap();
        }
        assert!(engine::delete_key(table, 250).unwrap().1);

        loop {
            let (page, _) =
                engine::next_page_observed(cursor, Direction::Forward, 14 * 40).unwrap();
            if page.count == 0 {
                assert_empty(&page);
                break;
            }
            actual.extend(keys(&page));
        }
        let expected: Vec<i64> = (0..320).filter(|key| *key != 250).collect();
        assert_eq!(actual, expected);
        assert_eq!(engine::cursor_hint(cursor), None);
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn exhaustion_close_and_errors_clear_the_leaf_hint() {
        let fixture = Fixture::new();
        let (root, leaves) = fixed_tree(&fixture, &[&[1, 2], &[3, 4]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 30).unwrap()),
            vec![1, 2]
        );
        assert_eq!(
            engine::cursor_hint(cursor),
            Some(hint(leaves[1], leaves[0], Direction::Forward))
        );
        let (page, used) = engine::next_page_observed(cursor, Direction::Forward, 30).unwrap();
        assert_eq!(keys(&page), vec![3, 4]);
        assert!(used);
        assert_eq!(engine::cursor_hint(cursor), None, "the chain ended");
        assert_empty(&engine::next_page(cursor, Direction::Forward, 30).unwrap());
        assert_eq!(
            engine::cursor_hint(cursor),
            None,
            "exhaustion clears the hint"
        );
        engine::close_cursor(cursor).unwrap();
        assert_eq!(engine::cursor_hint(cursor), None);
        engine::dispose_table(table).unwrap();
        assert_no_pins(&fixture);

        let fixture = Fixture::new();
        let (root, leaves) = fixed_tree(&fixture, &[&[1, 2], &[3, 4]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 30).unwrap()),
            vec![1, 2]
        );
        assert!(engine::cursor_hint(cursor).is_some());
        fixture.replace(leaves[1], &[0; 64]);
        assert!(matches!(
            engine::next_page(cursor, Direction::Forward, 30),
            Err(code) if code == GN_E_INTERNAL
        ));
        assert_eq!(
            engine::cursor_hint(cursor),
            None,
            "an error clears the hint"
        );
        assert_no_pins(&fixture);
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();

        let fixture = Fixture::new();
        let (root, _) = fixed_tree(&fixture, &[&[1, 2], &[3, 4]]);
        let table = fixture.open(root);
        let cursor = engine::open_cursor(table, all()).unwrap();
        assert_eq!(
            keys(&engine::next_page(cursor, Direction::Forward, 30).unwrap()),
            vec![1, 2]
        );
        assert!(engine::cursor_hint(cursor).is_some());
        engine::close_table(table).unwrap();
        assert!(matches!(
            engine::next_page(cursor, Direction::Forward, 30),
            Err(code) if code == GN_E_CLOSED
        ));
        assert_eq!(
            engine::cursor_hint(cursor),
            None,
            "table close clears the hint"
        );
        engine::close_cursor(cursor).unwrap();
        engine::dispose_table(table).unwrap();
        assert_no_pins(&fixture);
    }
}

mod statistics {
    use super::*;

    struct Tree {
        fixture: Fixture,
        table: u64,
        root: i32,
        leaves: Vec<i32>,
    }

    impl Tree {
        fn fixed(groups: &[&[i64]]) -> Self {
            let fixture = Fixture::new();
            let leaves: Vec<i32> = groups
                .iter()
                .map(|keys| fixture.install(&fixed_leaf_keys(keys, -1, -1)))
                .collect();
            for (index, id) in leaves.iter().enumerate() {
                fixture.replace(
                    *id,
                    &fixed_leaf_keys(
                        groups[index],
                        if index == 0 { -1 } else { leaves[index - 1] },
                        leaves.get(index + 1).copied().unwrap_or(-1),
                    ),
                );
            }
            let root = if leaves.is_empty() {
                -1
            } else if leaves.len() == 1 {
                leaves[0]
            } else {
                let children = groups
                    .iter()
                    .zip(&leaves)
                    .map(|(keys, id)| (keys[0], *id))
                    .collect::<Vec<_>>();
                fixture.install(&interior_children(&children))
            };
            let table = fixture.open(root);
            Self {
                fixture,
                table,
                root,
                leaves,
            }
        }

        fn variable() -> Self {
            let fixture = Fixture::new();
            let table = fixture.open_variable(-1);
            Self {
                fixture,
                table,
                root: -1,
                leaves: Vec::new(),
            }
        }

        fn put(&mut self, key: i64, body: &[u8]) {
            let (root, inserted) = engine::put_body(self.table, key, body).expect("put body");
            assert!(inserted);
            self.root = root;
        }

        fn raw(&self, id: i32) -> Vec<u8> {
            let mut bm = self.fixture.bm.lock().unwrap();
            let bytes = bm.get_buffer(id).unwrap();
            bm.release_buffer(id, &bytes, false, false).unwrap();
            bytes
        }

        fn replace(&self, id: i32, bytes: &[u8]) {
            self.fixture.replace(id, bytes);
        }

        fn assert_no_pins(&self) {
            let mut bm = self.fixture.bm.lock().unwrap();
            assert_eq!(bm.lock_count(), 0);
            assert!(bm.checkpoint().is_ok());
        }

        fn assert_stats(&self, expected: (i32, i32, i32, i32, i32)) {
            let stats = engine::statistics(self.table).expect("tree statistics");
            assert_eq!(
                (
                    stats.buffer_count,
                    stats.size,
                    stats.interior_node_count,
                    stats.record_node_count,
                    stats.chained_buffer_count,
                ),
                expected
            );
            self.assert_no_pins();
        }

        fn assert_consistent(&self, expected: bool) {
            assert_eq!(engine::is_consistent(self.table), Ok(expected));
            self.assert_no_pins();
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = engine::dispose_table(self.table);
        }
    }

    fn patterned(length: usize, seed: u8) -> Vec<u8> {
        (0..length)
            .map(|index| seed.wrapping_add((index as u8).wrapping_mul(37)))
            .collect()
    }

    #[test]
    fn empty_tree_has_zero_statistics_and_is_consistent() {
        let tree = Tree::fixed(&[]);
        tree.assert_stats((0, 0, 0, 0, 0));
        tree.assert_consistent(true);
    }

    #[test]
    fn single_leaf_statistics_count_one_tree_buffer() {
        let tree = Tree::fixed(&[&[-8, 99]]);
        tree.assert_stats((1, 1019, 0, 1, 0));
        tree.assert_consistent(true);
    }

    #[test]
    fn multiple_leaves_statistics_classify_interior_and_record_nodes() {
        let tree = Tree::fixed(&[&[-8, -4], &[0, 10], &[20, 99]]);
        tree.assert_stats((4, 4076, 1, 3, 0));
        tree.assert_consistent(true);
    }

    /// `gn_table_get_shape` answers "how many rows", which the node counters in
    /// `assert_stats` cannot: three leaves of two keys each is six rows, not three
    /// record nodes. One traversal produces both answers (`LS-4` 缺口②).
    #[test]
    fn shape_counts_rows_across_leaves_while_statistics_count_nodes() {
        let tree = Tree::fixed(&[&[-8, -4], &[0, 10], &[20, 99]]);
        let (stats, rows) = engine::shape(tree.table).expect("tree shape");
        assert_eq!(rows, 6, "three leaves of two keys each");
        assert_eq!(stats.record_node_count, 3, "three leaves, not six rows");
        assert_eq!(
            (
                stats.buffer_count,
                stats.size,
                stats.interior_node_count,
                stats.chained_buffer_count
            ),
            (4, 4076, 1, 0),
            "shape reports the same node counters as statistics"
        );
        tree.assert_no_pins();
    }

    /// The signal Java compares is the row count itself, so it has to move with
    /// every insert and delete, including inside a single leaf (where every node
    /// counter stays put).
    #[test]
    fn shape_row_count_follows_insert_and_delete_inside_one_leaf() {
        let mut tree = Tree::variable();
        assert_eq!(
            engine::shape(tree.table).expect("empty shape").1,
            0,
            "an empty tree has no rows"
        );
        for key in 1..=3 {
            tree.put(key, &patterned(8, key as u8));
        }
        let (stats, rows) = engine::shape(tree.table).expect("after inserts");
        assert_eq!(rows, 3);
        assert_eq!(stats.record_node_count, 1, "still one leaf");

        assert_eq!(engine::delete_key(tree.table, 2).expect("delete").1, true);
        let (stats, rows) = engine::shape(tree.table).expect("after delete");
        assert_eq!(rows, 2, "the deleted row is gone from the count");
        assert_eq!(
            stats.record_node_count, 1,
            "the node counter is blind to a row disappearing inside a leaf"
        );
        tree.assert_no_pins();
    }

    #[test]
    fn indirect_statistics_count_every_chained_buffer_slot() {
        let mut tree = Tree::variable();
        tree.put(1, &patterned(1100, 1));
        tree.put(2, &patterned(2200, 2));
        tree.assert_stats((8, 8152, 0, 1, 7));
        tree.assert_consistent(true);
    }

    #[test]
    fn fixed_leaf_rejects_duplicate_keys() {
        let tree = Tree::fixed(&[&[1, 2]]);
        let mut bytes = tree.raw(tree.root);
        put_i64(&mut bytes, LEAF_HEADER + 10, 1);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn fixed_leaf_out_of_order_keys_fail_consistency() {
        let tree = Tree::fixed(&[&[1, 2]]);
        let mut bytes = tree.raw(tree.root);
        put_i64(&mut bytes, LEAF_HEADER + 10, 0);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn variable_leaf_rejects_duplicate_keys() {
        let mut tree = Tree::variable();
        tree.put(1, b"a");
        tree.put(2, b"b");
        let mut bytes = tree.raw(tree.root);
        put_i64(&mut bytes, LEAF_HEADER + 13, 1);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn interior_rejects_equal_separators() {
        let tree = Tree::fixed(&[&[1], &[2], &[3]]);
        let mut bytes = tree.raw(tree.root);
        put_i64(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY, 1);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn interior_rejects_separator_that_differs_from_child_minimum() {
        let tree = Tree::fixed(&[&[1, 2], &[3, 4]]);
        let mut bytes = tree.raw(tree.root);
        put_i64(&mut bytes, INTERIOR_HEADER + INTERIOR_ENTRY, 99);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn nested_interior_rejects_bad_child_minimum() {
        let fixture = Fixture::new();
        let leaves = [
            fixture.install(&fixed_leaf_keys(&[0, 1], -1, -1)),
            fixture.install(&fixed_leaf_keys(&[2, 3], -1, -1)),
            fixture.install(&fixed_leaf_keys(&[4, 5], -1, -1)),
            fixture.install(&fixed_leaf_keys(&[6, 7], -1, -1)),
        ];
        let left = fixture.install(&interior_children(&[(0, leaves[0]), (99, leaves[1])]));
        let right = fixture.install(&interior_children(&[(4, leaves[2]), (6, leaves[3])]));
        let root = fixture.install(&interior_children(&[(0, left), (4, right)]));
        let table = fixture.open(root);
        assert_eq!(engine::is_consistent(table), Ok(false));
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
        assert!(fixture.bm.lock().unwrap().checkpoint().is_ok());
        engine::dispose_table(table).unwrap();
    }

    #[test]
    fn interior_rejects_overlapping_child_ranges() {
        let tree = Tree::fixed(&[&[0, 100], &[50, 150]]);
        tree.assert_consistent(false);
    }

    #[test]
    fn first_leaf_rejects_invalid_previous_sibling_id() {
        let tree = Tree::fixed(&[&[1]]);
        let mut bytes = tree.raw(tree.root);
        put_i32(&mut bytes, 5, -2);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn initial_leaf_rejects_invalid_next_sibling_id() {
        let tree = Tree::fixed(&[&[1]]);
        let mut bytes = tree.raw(tree.root);
        put_i32(&mut bytes, 9, -2);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn initial_leaf_rejects_an_unexpected_valid_sibling() {
        let tree = Tree::fixed(&[&[1]]);
        let orphan = tree.fixture.install(&fixed_leaf_keys(&[2], -1, -1));
        let mut bytes = tree.raw(tree.root);
        put_i32(&mut bytes, 9, orphan);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn sibling_links_must_agree_with_parent_traversal_in_both_directions() {
        let tree = Tree::fixed(&[&[1], &[2], &[3]]);
        let mut first = tree.raw(tree.leaves[0]);
        put_i32(&mut first, 9, -1);
        tree.replace(tree.leaves[0], &first);
        tree.assert_consistent(false);

        tree.replace(tree.leaves[0], &fixed_leaf_keys(&[1], -1, tree.leaves[1]));
        let mut middle = tree.raw(tree.leaves[1]);
        put_i32(&mut middle, 5, -1);
        tree.replace(tree.leaves[1], &middle);
        tree.assert_consistent(false);
    }

    #[test]
    fn valid_underfull_leaves_are_not_rejected_or_merged() {
        let tree = Tree::fixed(&[&[-10], &[0], &[10]]);
        tree.assert_consistent(true);
        tree.assert_stats((4, 4076, 1, 3, 0));
    }

    #[test]
    fn corrupt_node_type_returns_false_without_panicking() {
        let tree = Tree::fixed(&[&[1], &[2]]);
        let mut bytes = tree.raw(tree.leaves[0]);
        bytes[TYPE_OFFSET] = 3;
        tree.replace(tree.leaves[0], &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn fixed_leaf_capacity_overflow_returns_false_without_panicking() {
        let tree = Tree::fixed(&[&[1]]);
        let mut bytes = tree.raw(tree.root);
        put_i32(&mut bytes, COUNT_OFFSET, i32::MAX);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn variable_record_offset_overlap_returns_false_without_panicking() {
        let mut tree = Tree::variable();
        tree.put(1, b"a");
        tree.put(2, b"b");
        let mut bytes = tree.raw(tree.root);
        put_i32(&mut bytes, LEAF_HEADER + KEY_SIZE, 0);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn interior_child_cycle_returns_false_without_pins() {
        let tree = Tree::fixed(&[&[1], &[2]]);
        let mut bytes = tree.raw(tree.root);
        put_i32(&mut bytes, INTERIOR_HEADER + KEY_SIZE, tree.root);
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn duplicate_child_ownership_returns_false_without_pins() {
        let tree = Tree::fixed(&[&[1], &[2]]);
        let mut bytes = tree.raw(tree.root);
        put_i32(
            &mut bytes,
            INTERIOR_HEADER + INTERIOR_ENTRY + KEY_SIZE,
            tree.leaves[0],
        );
        tree.replace(tree.root, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn chained_buffer_index_cycle_returns_false_without_pins() {
        let mut tree = Tree::variable();
        tree.put(1, &patterned(1100, 1));
        let leaf = tree.raw(tree.root);
        let record_offset = i32::from_be_bytes(leaf[21..25].try_into().unwrap());
        let chain = i32::from_be_bytes(
            leaf[record_offset as usize..record_offset as usize + 4]
                .try_into()
                .unwrap(),
        );
        let mut bytes = tree.raw(chain);
        put_i32(&mut bytes, 5, chain);
        tree.replace(chain, &bytes);
        tree.assert_consistent(false);
    }

    #[test]
    fn statistics_cycle_is_an_abi_error_and_releases_every_pin() {
        let tree = Tree::fixed(&[&[1], &[2]]);
        let mut bytes = tree.raw(tree.root);
        put_i32(&mut bytes, INTERIOR_HEADER + KEY_SIZE, tree.root);
        tree.replace(tree.root, &bytes);
        assert!(matches!(engine::statistics(tree.table), Err(code) if code == GN_E_INTERNAL));
        tree.assert_no_pins();
    }

    #[test]
    fn pre_cancelled_consistency_returns_cancelled_with_zero_pins() {
        let tree = Tree::fixed(&[&[1], &[2]]);
        let checks = std::cell::Cell::new(0);
        let result = engine::is_consistent_with_cancel(tree.table, || {
            checks.set(checks.get() + 1);
            true
        });
        assert!(matches!(result, Err(code) if code == -6));
        assert_eq!(checks.get(), 1);
        tree.assert_no_pins();
    }

    #[test]
    fn cancellation_during_node_traversal_releases_zero_pins() {
        let tree = Tree::fixed(&[&[1], &[2], &[3]]);
        let checks = std::cell::Cell::new(0);
        let result = engine::is_consistent_with_cancel(tree.table, || {
            checks.set(checks.get() + 1);
            checks.get() >= 4
        });
        assert!(matches!(result, Err(code) if code == -6));
        assert!(checks.get() >= 4);
        tree.assert_no_pins();
    }

    #[test]
    fn cancellation_during_chained_buffer_work_releases_zero_pins() {
        let mut tree = Tree::variable();
        tree.put(1, &patterned(1100, 1));
        let checks = std::cell::Cell::new(0);
        let result = engine::is_consistent_with_cancel(tree.table, || {
            checks.set(checks.get() + 1);
            checks.get() >= 6
        });
        assert!(matches!(result, Err(code) if code == -6));
        assert!(checks.get() >= 6);
        tree.assert_no_pins();
    }

    #[test]
    fn cancellation_inside_chained_index_open_returns_cancelled_not_false() {
        let mut tree = Tree::variable();
        let indexes_per_buffer = (tree.fixture.bm.lock().unwrap().buffer_size() as usize - 9) / 4;
        let data_space = tree.fixture.bm.lock().unwrap().buffer_size() - 1;
        let size = data_space * (indexes_per_buffer as i32 + 1) + 1;
        tree.put(1, &patterned(size as usize, 1));

        let leaf = tree.raw(tree.root);
        let record_offset = i32::from_be_bytes(leaf[21..25].try_into().unwrap());
        let chain = i32::from_be_bytes(
            leaf[record_offset as usize..record_offset as usize + 4]
                .try_into()
                .unwrap(),
        );
        let first_index = tree.raw(chain);
        let second_index = i32::from_be_bytes(first_index[5..9].try_into().unwrap());
        let mut corrupt_successor = tree.raw(second_index);
        corrupt_successor[0] = 9;
        put_i32(&mut corrupt_successor, 1, 1);
        tree.replace(second_index, &corrupt_successor);

        let checks = std::cell::Cell::new(0);
        let result = engine::is_consistent_with_cancel(tree.table, || {
            checks.set(checks.get() + 1);
            // A failed try-lock means the callback is running inside
            // ChainedBuffer::open while an index buffer is still pinned.
            tree.fixture.bm.try_lock().is_err()
        });
        assert_eq!(result, Err(-6));
        assert!(checks.get() > 0);
        tree.assert_no_pins();
        assert!(tree.fixture.bm.lock().unwrap().checkpoint().is_ok());
    }

    #[test]
    fn invalid_and_closed_table_handles_keep_abi_errors() {
        assert!(matches!(
            engine::statistics(u64::MAX),
            Err(code) if code == crate::db::table::GN_E_BAD_HANDLE
        ));
        assert!(matches!(
            engine::is_consistent(u64::MAX),
            Err(code) if code == crate::db::table::GN_E_BAD_HANDLE
        ));

        let tree = Tree::fixed(&[&[1]]);
        engine::close_table(tree.table).unwrap();
        assert!(matches!(
            engine::statistics(tree.table),
            Err(code) if code == crate::db::table::GN_E_CLOSED
        ));
        assert!(matches!(
            engine::is_consistent(tree.table),
            Err(code) if code == crate::db::table::GN_E_CLOSED
        ));
        tree.assert_no_pins();
    }
}

mod root_split_new_minimum {
    use super::*;

    const BUFFER_SIZE: usize = 1019;
    const NODE_HEADER: usize = 5;
    const INTERIOR_ENTRY_SIZE: usize = 12;
    // (1019 - 5) / 12 == 84: an 84-entry interior node has no insert space.
    const INTERIOR_CAPACITY: usize = (BUFFER_SIZE - NODE_HEADER) / INTERIOR_ENTRY_SIZE;
    const VAR_HEADER: usize = 13;
    const VAR_ENTRY_SIZE: usize = 13;

    // Hand-encoded Java VarRecNode layout: forward entries, backward payloads.
    fn variable_leaf(records: &[(i64, Vec<u8>)], previous: i32, next: i32) -> Vec<u8> {
        let mut bytes = vec![0u8; BUFFER_SIZE];
        bytes[TYPE_OFFSET] = 1;
        put_i32(&mut bytes, COUNT_OFFSET, records.len() as i32);
        put_i32(&mut bytes, 5, previous);
        put_i32(&mut bytes, 9, next);
        let mut offset = BUFFER_SIZE;
        for (index, (key, body)) in records.iter().enumerate() {
            offset -= body.len();
            let entry = VAR_HEADER + index * VAR_ENTRY_SIZE;
            put_i64(&mut bytes, entry, *key);
            put_i32(&mut bytes, entry + KEY_SIZE, offset as i32);
            bytes[offset..offset + body.len()].copy_from_slice(body);
        }
        bytes
    }

    // Five direct records totalling 941 bytes leave exactly zero free space in
    // the 1019-byte variable leaf buffer (1019 - 13 - 5 * 13 - 941 == 0).
    fn variable_records() -> Vec<(i64, Vec<u8>)> {
        [238usize, 238, 238, 200, 27]
            .into_iter()
            .enumerate()
            .map(|(index, length)| (index as i64, vec![0x6b; length]))
            .collect()
    }

    // The default 64 KB cache holds roughly 64 nodes; a full interior root
    // plus its 84 leaves needs more, so give this fixture a larger cache.
    fn large_fixture() -> Fixture {
        let mut handle = 0u64;
        assert_eq!(
            ffi_bmgr::gn_bmgr_open(std::ptr::null(), 1024, 4 * 1024 * 1024, 10, &mut handle),
            crate::GN_OK
        );
        assert_ne!(handle, 0);
        Fixture {
            bm: ffi_bmgr::lookup_cell(handle).expect("registered bmgr"),
            handle,
        }
    }

    struct Tree {
        fixture: Fixture,
        table: u64,
        root: i32,
    }

    impl Tree {
        // 84 leaves: the leftmost holds 100 (fixed capacity) records starting at
        // 0, the rest one record each, so the interior root is exactly full.
        fn fixed() -> Self {
            let fixture = large_fixture();
            let mut leaves =
                vec![fixture.install(&fixed_leaf_keys(&(0..100).collect::<Vec<_>>(), -1, -1))];
            for offset in 0..INTERIOR_CAPACITY - 1 {
                leaves.push(fixture.install(&fixed_leaf_keys(&[100 + offset as i64], -1, -1)));
            }
            for index in 0..leaves.len() {
                let previous = if index == 0 { -1 } else { leaves[index - 1] };
                let next = leaves.get(index + 1).copied().unwrap_or(-1);
                let keys = if index == 0 {
                    (0..100).collect::<Vec<_>>()
                } else {
                    vec![99 + index as i64]
                };
                fixture.replace(leaves[index], &fixed_leaf_keys(&keys, previous, next));
            }
            let children = leaves
                .iter()
                .enumerate()
                .map(|(index, id)| (if index == 0 { 0 } else { 99 + index as i64 }, *id))
                .collect::<Vec<_>>();
            assert_eq!(children.len(), INTERIOR_CAPACITY, "root must be full");
            let root = fixture.install(&interior_children(&children));
            let table = fixture.open(root);
            Self {
                fixture,
                table,
                root,
            }
        }

        // 84 leaves: the leftmost is full (zero free bytes) with records 0..5,
        // the rest one record each, so the interior root is exactly full.
        fn variable() -> Self {
            let fixture = large_fixture();
            let mut leaves = vec![fixture.install(&variable_leaf(&variable_records(), -1, -1))];
            for offset in 0..INTERIOR_CAPACITY - 1 {
                leaves.push(fixture.install(&variable_leaf(
                    &[(5 + offset as i64, vec![0x6d])],
                    -1,
                    -1,
                )));
            }
            for index in 0..leaves.len() {
                let previous = if index == 0 { -1 } else { leaves[index - 1] };
                let next = leaves.get(index + 1).copied().unwrap_or(-1);
                let records = if index == 0 {
                    variable_records()
                } else {
                    vec![(4 + index as i64, vec![0x6d])]
                };
                fixture.replace(leaves[index], &variable_leaf(&records, previous, next));
            }
            let children = leaves
                .iter()
                .enumerate()
                .map(|(index, id)| (if index == 0 { 0 } else { 4 + index as i64 }, *id))
                .collect::<Vec<_>>();
            assert_eq!(children.len(), INTERIOR_CAPACITY, "root must be full");
            let root = fixture.install(&interior_children(&children));
            let table = fixture.open_variable(root);
            Self {
                fixture,
                table,
                root,
            }
        }

        fn put(&mut self, key: i64, body: &[u8]) {
            let (root, inserted) = engine::put_body(self.table, key, body).expect("put body");
            assert!(inserted, "key {key} must report inserted");
            self.root = root;
        }

        fn delete(&mut self, key: i64) {
            let (root, deleted) = engine::delete_key(self.table, key).expect("delete key");
            assert!(deleted, "key {key} must report deleted");
            self.root = root;
        }

        fn raw(&self, id: i32) -> Vec<u8> {
            let mut bm = self.fixture.bm.lock().unwrap();
            let bytes = bm.get_buffer(id).expect("get raw node");
            let result = bytes.clone();
            bm.release_buffer(id, &bytes, false, false).unwrap();
            result
        }

        // Raw interior entries straight from the node buffer, not the codec.
        fn root_entries(&self) -> Vec<(i64, i32)> {
            let bytes = self.raw(self.root);
            assert_eq!(bytes[TYPE_OFFSET], 0, "root must be interior");
            let count =
                i32::from_be_bytes(bytes[COUNT_OFFSET..COUNT_OFFSET + 4].try_into().unwrap())
                    as usize;
            (0..count)
                .map(|index| {
                    let offset = INTERIOR_HEADER + index * INTERIOR_ENTRY;
                    (
                        i64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap()),
                        i32::from_be_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()),
                    )
                })
                .collect()
        }

        fn root_separator(&self, index: usize) -> i64 {
            self.root_entries()[index].0
        }

        fn check_no_pins(&self) {
            let mut bm = self.fixture.bm.lock().unwrap();
            assert_eq!(bm.lock_count(), 0);
            assert!(bm.checkpoint().is_ok());
        }
    }

    #[test]
    fn fixed_root_split_with_new_global_minimum_keeps_separators_consistent() {
        let mut tree = Tree::fixed();
        let descent_root = tree.root;
        tree.put(-1, &body_for(-1));
        assert_ne!(tree.root, descent_root, "fixture must split the root");
        assert_eq!(
            tree.root_entries().len(),
            2,
            "a root split leaves a two-child root"
        );
        assert_eq!(
            tree.root_separator(0),
            -1,
            "new root separator 0 must equal the inserted minimum"
        );
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        assert_eq!(engine::get_body(tree.table, -1), Ok(Some(body_for(-1))));
        assert_eq!(engine::get_body(tree.table, 0), Ok(Some(body_for(0))));
        assert_eq!(engine::get_body(tree.table, 182), Ok(Some(body_for(182))));
        tree.check_no_pins();

        tree.delete(-1);
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        assert_eq!(tree.root_separator(0), 0);
        tree.check_no_pins();
    }

    #[test]
    fn variable_root_split_with_new_global_minimum_keeps_separators_consistent() {
        let mut tree = Tree::variable();
        let descent_root = tree.root;
        tree.put(-1, b"n");
        assert_ne!(tree.root, descent_root, "fixture must split the root");
        assert_eq!(
            tree.root_entries().len(),
            2,
            "a root split leaves a two-child root"
        );
        assert_eq!(
            tree.root_separator(0),
            -1,
            "new root separator 0 must equal the inserted minimum"
        );
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        assert_eq!(engine::get_body(tree.table, -1), Ok(Some(b"n".to_vec())));
        assert_eq!(engine::get_body(tree.table, 0), Ok(Some(vec![0x6b; 238])));
        assert_eq!(engine::get_body(tree.table, 87), Ok(Some(vec![0x6d])));
        tree.check_no_pins();

        tree.delete(-1);
        assert_eq!(engine::is_consistent(tree.table), Ok(true));
        assert_eq!(tree.root_separator(0), 0);
        tree.check_no_pins();
    }
}

mod p1_image_store {
    use super::*;
    use std::ffi::CString;
    use std::time::{SystemTime, UNIX_EPOCH};

    const P1_BUFFER_SIZE: usize = 1019;

    /// Hand-encoded Java VarRecNode with sorted records.
    fn var_leaf(records: &[(i64, &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0u8; P1_BUFFER_SIZE];
        bytes[0] = 1;
        put_i32(&mut bytes, 1, records.len() as i32);
        put_i32(&mut bytes, 5, -1);
        put_i32(&mut bytes, 9, -1);
        let mut offset = P1_BUFFER_SIZE;
        for (index, (key, body)) in records.iter().enumerate() {
            offset -= body.len();
            let entry = LEAF_HEADER + index * 13;
            put_i64(&mut bytes, entry, *key);
            put_i32(&mut bytes, entry + KEY_SIZE, offset as i32);
            bytes[25 + index * 13] = 0;
            bytes[offset..offset + body.len()].copy_from_slice(body);
        }
        bytes
    }

    /// An engine over the fixture's buffer manager with its own image store, so
    /// the test can inspect the store without going through the handle registry.
    fn standalone_engine(fixture: &Fixture, root: i32) -> engine::Engine {
        engine::Engine {
            bm: Arc::clone(&fixture.bm),
            images: Arc::new(Mutex::new(NodeImageStore::new())),
            scoped_cache: false,
            max_key_dirty: false,
            bmgr: fixture.handle,
            root,
            commit_failed: false,
            key_type: crate::db::btree::fieldkey::LONG_KEY_TYPE,
            fixed_length: None,
            schema_version: 7,
            field_types: vec![4],
            view_epoch: 0,
            root_image: None,
            max_key: i64::MIN,
            master: None,
            stored_schema_version: None,
        }
    }

    /// Read `key` through a read-only operation; the value proves which page
    /// the descent actually used.
    fn read_value(engine: &mut engine::Engine, key: i64) -> Vec<u8> {
        let root = engine.root;
        engine::with_node_cache(engine, true, |cache| {
            let node = cache.get(root)?;
            let leaf = node.as_var_leaf(cache).expect("variable leaf");
            let index = leaf.key_index(key);
            if index < 0 {
                return Ok(Vec::new());
            }
            leaf.body(index as usize)
        })
        .expect("read")
    }

    fn store_len(engine: &engine::Engine) -> usize {
        engine.images.lock().unwrap().len()
    }

    /// P6: the same engine with per-page version coherence instead of the
    /// store-wide `mod_count` generation.
    fn scoped_engine(fixture: &Fixture, root: i32) -> engine::Engine {
        let mut engine = standalone_engine(fixture, root);
        engine.scoped_cache = true;
        engine
    }

    fn temp_source(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "gn_p1_store_{}_{}_{}.gbf",
            tag,
            std::process::id(),
            nanos
        ));
        drop(crate::db::bfile::BufferFile::create(&path, P1_BUFFER_SIZE as i32).expect("create"));
        path
    }

    #[test]
    fn a_store_hit_skips_buffer_manager_and_parse() {
        let fixture = Fixture::new();
        let root = fixture.install(&var_leaf(&[(7, b"ab")]));
        let mut engine = standalone_engine(&fixture, root);

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        assert_eq!(store_len(&engine), 1, "the read imaged the leaf");

        // Replace the image with a page BufferMgr does not hold. A read that
        // still touches BufferMgr would return "ab"; only a store hit can see
        // the sentinel.
        engine
            .images
            .lock()
            .unwrap()
            .insert(root, Arc::new(var_leaf(&[(7, b"zz")])));
        assert_eq!(read_value(&mut engine, 7), b"zz".to_vec());
        assert_eq!(read_value(&mut engine, 7), b"zz".to_vec());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_direct_write_between_operations_is_not_served_from_the_store() {
        let fixture = Fixture::new();
        let root = fixture.install(&var_leaf(&[(7, b"ab")]));
        let mut engine = standalone_engine(&fixture, root);

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        engine
            .images
            .lock()
            .unwrap()
            .insert(root, Arc::new(var_leaf(&[(7, b"zz")])));

        // A BufferMgr write that bypasses the engine entirely: it bumps
        // mod_count but not the root, so only the entry generation check can
        // see it.
        fixture.replace(root, &var_leaf(&[(7, b"cd")]));

        assert_eq!(read_value(&mut engine, 7), b"cd".to_vec());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn an_unattributed_mod_count_inside_an_operation_clears_every_image() {
        let fixture = Fixture::new();
        let root = fixture.install(&var_leaf(&[(7, b"ab")]));
        let mut engine = standalone_engine(&fixture, root);

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        engine
            .images
            .lock()
            .unwrap()
            .insert(root, Arc::new(var_leaf(&[(7, b"zz")])));

        // A write this operation cannot attribute to its own releases: a direct
        // BufferMgr mutation, i.e. a writer it cannot see.
        engine::with_node_cache(&mut engine, true, |_cache| {
            let mut bm = fixture.bm.lock().unwrap();
            let (id, plane) = bm
                .create_buffer()
                .unwrap_or_else(|e| panic!("{}", e.message()));
            bm.release_buffer(id, &plane, true, false)
                .unwrap_or_else(|e| panic!("{}", e.message()));
            Ok(())
        })
        .expect("operation");

        assert_eq!(
            store_len(&engine),
            0,
            "M_end - M0 != k drops the whole store"
        );
        assert_eq!(
            read_value(&mut engine, 7),
            b"ab".to_vec(),
            "the stale image is not served"
        );
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_committed_write_evicts_every_id_it_touched() {
        let fixture = Fixture::new();
        let root = fixture.install(&var_leaf(&[(7, b"ab")]));
        let mut engine = standalone_engine(&fixture, root);

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        assert_eq!(store_len(&engine), 1);

        engine::with_node_cache(&mut engine, false, |cache| {
            let node = cache.get(root)?;
            let mut leaf = node.as_var_leaf(cache).expect("variable leaf");
            assert!(leaf.update(0, b"cd")?);
            node.write(cache, true)?;
            Ok(())
        })
        .expect("write");

        assert_eq!(store_len(&engine), 0, "commit drops every touched image");
        assert_eq!(read_value(&mut engine, 7), b"cd".to_vec());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_page_stamp_moves_only_for_the_page_that_was_written() {
        let fixture = Fixture::new();
        let first = fixture.install(&var_leaf(&[(7, b"ab")]));
        let second = fixture.install(&var_leaf(&[(9, b"cd")]));

        let before_first = fixture.bm.lock().unwrap().page_version(first);
        let before_second = fixture.bm.lock().unwrap().page_version(second);
        assert!(before_first.is_some());
        assert_ne!(before_first, before_second);

        fixture.replace(first, &var_leaf(&[(7, b"zz")]));

        let after_first = fixture.bm.lock().unwrap().page_version(first);
        let after_second = fixture.bm.lock().unwrap().page_version(second);
        assert_ne!(after_first, before_first, "the written page is re-stamped");
        assert_eq!(
            after_second, before_second,
            "an unrelated page keeps its stamp"
        );
    }

    #[test]
    fn a_scoped_store_keeps_its_images_across_an_unrelated_write() {
        let fixture = Fixture::new();
        let root = fixture.install(&var_leaf(&[(7, b"ab")]));
        let mut engine = scoped_engine(&fixture, root);

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        assert_eq!(store_len(&engine), 1);

        // A write to a different buffer id (another table, or a direct
        // BufferMgr writer) must not drop this tree's images.
        engine::with_node_cache(&mut engine, true, |_cache| {
            let mut bm = fixture.bm.lock().unwrap();
            let (id, plane) = bm
                .create_buffer()
                .unwrap_or_else(|e| panic!("{}", e.message()));
            bm.release_buffer(id, &plane, true, false)
                .unwrap_or_else(|e| panic!("{}", e.message()));
            Ok(())
        })
        .expect("operation");

        assert_eq!(store_len(&engine), 1, "an unrelated write keeps the image");
        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_scoped_store_drops_an_image_whose_page_stamp_moved() {
        let fixture = Fixture::new();
        let root = fixture.install(&var_leaf(&[(7, b"ab")]));
        let mut engine = scoped_engine(&fixture, root);

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());

        // A direct BufferMgr write to this very page re-stamps it; the image
        // taken at the old stamp must be dropped, not served.
        fixture.replace(root, &var_leaf(&[(7, b"cd")]));

        assert_eq!(read_value(&mut engine, 7), b"cd".to_vec());
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_scoped_commit_evicts_only_the_ids_it_touched() {
        let fixture = Fixture::new();
        let first = fixture.install(&var_leaf(&[(7, b"ab")]));
        let second = fixture.install(&var_leaf(&[(9, b"cd")]));
        let mut engine = scoped_engine(&fixture, first);
        engine.root = first;

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        engine::with_node_cache(&mut engine, true, |cache| {
            cache.get(second)?;
            Ok(())
        })
        .expect("read second");
        assert_eq!(store_len(&engine), 2);

        engine::with_node_cache(&mut engine, false, |cache| {
            let node = cache.get(second)?;
            node.write(cache, true)?;
            Ok(())
        })
        .expect("write second");

        let mut store = engine.images.lock().unwrap();
        assert!(
            store.get(first).is_some(),
            "an untouched image survives the commit"
        );
        assert!(store.get(second).is_none(), "a touched image is evicted");
    }

    #[test]
    fn image_store_evicts_by_budget_and_by_id() {
        let mut store = NodeImageStore::with_budget(300);
        for id in 0..3 {
            store.insert(id, Arc::new(vec![0u8; 100]));
        }
        assert_eq!(store.len(), 3);
        assert_eq!(store.used_bytes(), 300);

        assert!(store.get(0).is_some());
        store.insert(3, Arc::new(vec![0u8; 100]));
        assert_eq!(store.len(), 3, "the byte budget keeps three images");
        assert!(
            store.get(1).is_none(),
            "the least recently used id is evicted"
        );

        assert!(store.remove(0));
        assert_eq!(store.used_bytes(), 200);
        assert!(store.get(2).is_some());
        assert!(store.get(3).is_some());
        assert!(!store.remove(99));
    }

    #[test]
    fn a_store_hit_borrows_the_image_for_reads_but_never_for_writes() {
        let fixture = Fixture::new();
        let original = var_leaf(&[(7, b"ab")]);
        let root = fixture.install(&original);
        let store = Arc::new(Mutex::new(NodeImageStore::new()));
        let image = Arc::new(var_leaf(&[(7, b"ab")]));
        store.lock().unwrap().insert(root, Arc::clone(&image));

        // Read path: the node reads the image in place, so its bytes are the
        // very allocation the store hands out.
        let mut cache = OpJournal::with_store(Arc::clone(&fixture.bm), Arc::clone(&store), true);
        let node = cache.get(root).unwrap();
        assert!(node.borrows_image(&image), "a store hit copied the page");
        assert_eq!(node.buffer().as_ptr(), image.as_ptr());
        assert_eq!(&node.buffer()[..original.len()], &original[..]);
        drop(node);
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);

        // Write path: a shared image is never handed to a writer (that would
        // force a 16 KiB copy-on-write promotion). The BufferMgr plane is used
        // instead, and the snapshot taken by an arbitrary mutable borrow is a
        // copy of that plane.
        let mut cache = OpJournal::with_store(Arc::clone(&fixture.bm), Arc::clone(&store), false);
        let node = cache.get(root).unwrap();
        assert!(
            node.owns_bytes(),
            "a write operation borrowed the shared image"
        );
        assert!(!node.has_original_snapshot());
        assert_eq!(&node.buffer()[..original.len()], &original[..]);
        node.bytes_mut()[100] = 0x11;
        assert!(node.has_original_snapshot());
        let working_ptr = node.buffer().as_ptr();
        assert_ne!(working_ptr, image.as_ptr());
        node.bytes_mut()[101] = 0x22;
        assert_eq!(
            node.buffer().as_ptr(),
            working_ptr,
            "second write copied again"
        );
        assert_eq!(
            &node.buffer()[..original.len()],
            &{
                let mut mutated = original.clone();
                mutated[100] = 0x11;
                mutated[101] = 0x22;
                mutated
            }[..]
        );
        assert_eq!(&node.original_snapshot()[..original.len()], &original[..]);
        node.write(&mut cache, true).unwrap();
        drop(node);
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_write_operation_never_images_a_page_it_reads() {
        let fixture = Fixture::new();
        let root = fixture.install(&var_leaf(&[(7, b"ab")]));
        let store = Arc::new(Mutex::new(NodeImageStore::new()));

        let mut cache = OpJournal::with_store(Arc::clone(&fixture.bm), Arc::clone(&store), false);
        let node = cache.get(root).unwrap();
        assert!(node.owns_bytes(), "a miss should keep the BufferMgr plane");
        assert_eq!(store.lock().unwrap().len(), 0, "a write op imaged a page");
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 1);
        node.write(&mut cache, true).unwrap();
        drop(node);
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_read_only_miss_images_through_the_same_allocation_it_reads() {
        let fixture = Fixture::new();
        let original = var_leaf(&[(7, b"ab")]);
        let root = fixture.install(&original);
        let store = Arc::new(Mutex::new(NodeImageStore::new()));

        let mut cache = OpJournal::with_store(Arc::clone(&fixture.bm), Arc::clone(&store), true);
        let node = cache.get(root).unwrap();
        let image = store
            .lock()
            .unwrap()
            .get(root)
            .expect("the miss imaged the leaf");
        assert!(
            node.borrows_image(&image),
            "the read copied the fresh image"
        );
        assert_eq!(node.buffer().as_ptr(), image.as_ptr());
        drop(node);
        cache.release_all().unwrap();
        assert_eq!(fixture.bm.lock().unwrap().lock_count(), 0);
    }

    #[test]
    fn a_second_manager_on_the_same_file_disables_the_store() {
        let path = temp_source("shared");
        let c_path = CString::new(path.to_str().expect("path")).expect("cstring");
        let mut h1 = 0u64;
        let mut h2 = 0u64;
        assert_eq!(
            ffi_bmgr::gn_bmgr_open(
                c_path.as_ptr(),
                P1_BUFFER_SIZE as i32,
                64 * 1024,
                10,
                &mut h1
            ),
            crate::GN_OK
        );
        let bm1 = ffi_bmgr::lookup_cell(h1).expect("manager 1");
        assert!(!bm1.lock().unwrap().is_shared());

        assert_eq!(
            ffi_bmgr::gn_bmgr_open(
                c_path.as_ptr(),
                P1_BUFFER_SIZE as i32,
                64 * 1024,
                10,
                &mut h2
            ),
            crate::GN_OK
        );
        let bm2 = ffi_bmgr::lookup_cell(h2).expect("manager 2");
        assert!(bm1.lock().unwrap().is_shared());
        assert!(bm2.lock().unwrap().is_shared());

        let root = {
            let mut bm = bm1.lock().unwrap();
            let (id, mut plane) = bm.create_buffer().expect("buffer");
            let page = var_leaf(&[(7, b"ab")]);
            plane.copy_from_slice(&page);
            bm.release_buffer(id, &plane, true, false).expect("release");
            id
        };
        let mut engine = engine::Engine {
            bm: Arc::clone(&bm1),
            images: Arc::new(Mutex::new(NodeImageStore::new())),
            scoped_cache: false,
            max_key_dirty: false,
            bmgr: h1,
            root,
            commit_failed: false,
            key_type: crate::db::btree::fieldkey::LONG_KEY_TYPE,
            fixed_length: None,
            schema_version: 7,
            field_types: vec![4],
            view_epoch: 0,
            root_image: None,
            max_key: i64::MIN,
            master: None,
            stored_schema_version: None,
        };

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        assert_eq!(
            store_len(&engine),
            0,
            "a shared manager never images a page"
        );
        assert_eq!(bm1.lock().unwrap().lock_count(), 0);

        drop(bm2);
        assert_eq!(ffi_bmgr::gn_bmgr_dispose(h2), crate::GN_OK);
        assert!(
            !bm1.lock().unwrap().is_shared(),
            "the last drop clears the count"
        );

        assert_eq!(read_value(&mut engine, 7), b"ab".to_vec());
        assert_eq!(store_len(&engine), 1, "a single manager images again");

        drop(engine);
        drop(bm1);
        assert_eq!(ffi_bmgr::gn_bmgr_dispose(h1), crate::GN_OK);
        let _ = std::fs::remove_file(&path);
    }

    /// Regression: a disposed manager must stop counting as an open manager
    /// on its source path. A surviving `Arc<Mutex<Bm>>` (the thread-local
    /// OpJournal pool keeps the last manager's Arc) must not keep the
    /// `PathShare` alive, or reopening the same file after a dispose reports
    /// count 2 and NativeTableStorage falls back to the Java table.
    #[test]
    fn a_disposed_manager_no_longer_counts_as_open() {
        let path = temp_source("disposed_share");
        let c_path = CString::new(path.to_str().expect("path")).expect("cstring");
        let mut h1 = 0u64;
        assert_eq!(
            ffi_bmgr::gn_bmgr_open(
                c_path.as_ptr(),
                P1_BUFFER_SIZE as i32,
                64 * 1024,
                10,
                &mut h1
            ),
            crate::GN_OK
        );
        let bm1 = ffi_bmgr::lookup_cell(h1).expect("manager 1");
        assert_eq!(bm1.lock().unwrap().shared_handle_count(), 1);
        assert!(!bm1.lock().unwrap().is_shared());

        // Simulate the thread-local OpJournal pool: a strong Arc to the
        // manager that outlives the FFI handle and the dispose call.
        let survivor = Arc::clone(&bm1);

        assert_eq!(ffi_bmgr::gn_bmgr_dispose(h1), crate::GN_OK);
        assert!(survivor.lock().unwrap().is_disposed());
        assert_eq!(
            survivor.lock().unwrap().shared_handle_count(),
            0,
            "a disposed manager must release its path registration"
        );

        let mut h2 = 0u64;
        assert_eq!(
            ffi_bmgr::gn_bmgr_open(
                c_path.as_ptr(),
                P1_BUFFER_SIZE as i32,
                64 * 1024,
                10,
                &mut h2
            ),
            crate::GN_OK
        );
        let bm2 = ffi_bmgr::lookup_cell(h2).expect("manager 2");
        assert_eq!(
            bm2.lock().unwrap().shared_handle_count(),
            1,
            "the disposed manager must not keep the path shared"
        );
        assert!(!bm2.lock().unwrap().is_shared());

        assert_eq!(ffi_bmgr::gn_bmgr_dispose(h2), crate::GN_OK);
        drop(survivor);
        let _ = std::fs::remove_file(&path);
    }
}

/// P5: a window read fetches pages per leaf, never per record.
mod p5_window_read {
    use super::*;

    fn standalone_engine(fixture: &Fixture, root: i32) -> engine::Engine {
        engine::Engine {
            bm: Arc::clone(&fixture.bm),
            images: Arc::new(Mutex::new(NodeImageStore::new())),
            scoped_cache: false,
            max_key_dirty: false,
            bmgr: fixture.handle,
            root,
            commit_failed: false,
            key_type: crate::db::btree::fieldkey::LONG_KEY_TYPE,
            fixed_length: Some(2),
            schema_version: 7,
            field_types: vec![3, 0],
            view_epoch: 0,
            root_image: None,
            max_key: i64::MIN,
            master: None,
            stored_schema_version: None,
        }
    }

    fn bounds() -> crate::db::table::Bounds {
        crate::db::table::Bounds {
            min_key: i64::MIN,
            max_key: i64::MAX,
            start_key: i64::MIN,
            start_inclusive: true,
        }
    }

    /// One fixed leaf holding `keys`, no interior node: `root` is the leaf.
    fn single_leaf(fixture: &Fixture, keys: &[i64]) -> i32 {
        fixture.install(&fixed_leaf_keys(keys, -1, -1))
    }

    /// Two linked leaves below one interior root; returns the root id.
    fn two_leaves(fixture: &Fixture) -> i32 {
        let left_keys: Vec<i64> = (0..40).collect();
        let right_keys: Vec<i64> = (40..80).collect();
        let right = fixture.install(&fixed_leaf_keys(&right_keys, -1, -1));
        let left = fixture.install(&fixed_leaf_keys(&left_keys, -1, right));
        fixture.replace(right, &fixed_leaf_keys(&right_keys, left, -1));
        fixture.install(&interior_children(&[(0, left), (40, right)]))
    }

    fn read_window(
        engine: &mut engine::Engine,
        root: i32,
        start: i64,
        direction: crate::db::table::Direction,
        max_records: usize,
    ) -> (i32, usize) {
        engine::with_node_cache(engine, true, |cache| {
            let page = super::super::cursor::read_page(
                cache,
                root,
                Some(2),
                bounds(),
                start,
                direction,
                4096,
                None,
                max_records,
            )?;
            Ok((page.page.count, cache.touched().len()))
        })
        .expect("window read")
    }

    #[test]
    fn one_leaf_window_touches_one_page_regardless_of_record_count() {
        let fixture = Fixture::new();
        let keys: Vec<i64> = (0..80).collect();
        let root = single_leaf(&fixture, &keys);
        let mut engine = standalone_engine(&fixture, root);

        let (count_one, touched_one) = read_window(
            &mut engine,
            root,
            0,
            crate::db::table::Direction::Forward,
            1,
        );
        let (count_64, touched_64) = read_window(
            &mut engine,
            root,
            0,
            crate::db::table::Direction::Forward,
            64,
        );
        assert_eq!(count_one, 1);
        assert_eq!(count_64, 64);
        assert_eq!(touched_one, 1, "one leaf, one get");
        assert_eq!(
            touched_64, touched_one,
            "the page cache covers the whole window: 64 records cost the same one get"
        );
    }

    #[test]
    fn cross_leaf_window_touches_pages_per_leaf_not_per_record() {
        let fixture = Fixture::new();
        let root = two_leaves(&fixture);
        let mut engine = standalone_engine(&fixture, root);

        let (count_small, touched_small) = read_window(
            &mut engine,
            root,
            0,
            crate::db::table::Direction::Forward,
            8,
        );
        let (count_large, touched_large) = read_window(
            &mut engine,
            root,
            0,
            crate::db::table::Direction::Forward,
            64,
        );
        assert_eq!(count_small, 8);
        assert_eq!(count_large, 64);
        assert_eq!(touched_small, 2, "root + first leaf");
        assert_eq!(
            touched_large, 3,
            "root + both leaves: one more page, not 56 more gets"
        );
        assert!((touched_large as i32) < count_large);
    }

    #[test]
    fn reverse_window_walks_leaves_backwards() {
        let fixture = Fixture::new();
        let root = two_leaves(&fixture);
        let mut engine = standalone_engine(&fixture, root);

        let (count, touched) = read_window(
            &mut engine,
            root,
            79,
            crate::db::table::Direction::Reverse,
            64,
        );
        assert_eq!(count, 64);
        assert_eq!(touched, 3, "root + last leaf + previous leaf");
    }

    fn page_keys(page: &crate::db::table::Page) -> Vec<i64> {
        let mut keys = Vec::new();
        let mut at = 0usize;
        while at + 12 <= page.bytes.len() {
            let key = i64::from_be_bytes(page.bytes[at..at + 8].try_into().unwrap());
            let length = i32::from_be_bytes(page.bytes[at + 8..at + 12].try_into().unwrap());
            keys.push(key);
            at += 12 + length as usize;
        }
        assert_eq!(keys.len(), page.count as usize);
        keys
    }

    #[test]
    fn one_shot_read_and_window_continuation_return_each_record_once() {
        let fixture = Fixture::new();
        let table = fixture.open(-1);
        for key in 0..200i64 {
            assert!(engine::put_body(table, key, &body_for(key)).expect("put").1);
        }

        let one = engine::read_at(
            table,
            bounds(),
            crate::db::table::Direction::Forward,
            4096,
            1,
        )
        .expect("one-shot read");
        assert_eq!(one.count, 1);
        assert_eq!(page_keys(&one), vec![0]);

        let cursor = engine::open_cursor(table, bounds()).expect("cursor");
        let first =
            engine::next_page_limited(cursor, crate::db::table::Direction::Forward, 4096, 64)
                .expect("first window");
        let second =
            engine::next_page_limited(cursor, crate::db::table::Direction::Forward, 4096, 64)
                .expect("second window");
        engine::close_cursor(cursor).expect("close");

        let first_keys = page_keys(&first);
        let second_keys = page_keys(&second);
        assert_eq!(first_keys.len(), 64);
        assert_eq!(second_keys.len(), 64);
        assert_eq!(first_keys.last().copied().unwrap() + 1, second_keys[0]);
        assert!(second.has_more);

        engine::dispose_table(table).expect("dispose");
    }
}
