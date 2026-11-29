//! Task 2 golden vectors and persistent fixed-node read-path tests.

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

        let mut node = cache.create(2, -1, -1).unwrap();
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
        let mut node = cache.get(id).unwrap();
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
