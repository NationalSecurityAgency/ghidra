//! Tree statistics and Java-compatible structural consistency checks.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::db::bmgr::BmErrorKind;
use crate::db::chained::ChainedBuffer;
use crate::db::table::Stats;
use crate::{set_err, GN_E_INTERNAL};

use super::engine::{with_node_cache, Engine};
use super::node::{read_i32, Node, OpJournal, KEY_SIZE, VAR_LEAF_ENTRY_SIZE, VAR_LEAF_HEADER_SIZE};

fn lock<T>(cell: &Mutex<T>) -> MutexGuard<'_, T> {
    cell.lock().unwrap_or_else(|error| error.into_inner())
}

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

const GN_E_CANCELLED: i32 = -6;

fn check_cancel(cancel: &dyn Fn() -> bool) -> Result<(), i32> {
    if cancel() {
        set_err("cancelled", GN_E_CANCELLED);
        Err(GN_E_CANCELLED)
    } else {
        Ok(())
    }
}

fn add_count(value: &mut i32, amount: i32) -> Result<(), i32> {
    *value = value
        .checked_add(amount)
        .ok_or_else(|| internal("tree statistics count overflow"))?;
    Ok(())
}

/// Chained-buffer roots referenced by indirect variable-leaf records.
fn variable_chain_ids(node: &Node) -> Result<Vec<i32>, i32> {
    let bytes = node.buffer();
    let mut ids = Vec::new();
    for index in 0..node.key_count() {
        let entry = VAR_LEAF_HEADER_SIZE + index * VAR_LEAF_ENTRY_SIZE;
        if bytes[entry + KEY_SIZE + 4] != 0 {
            let offset = read_i32(&bytes, entry + KEY_SIZE) as usize;
            ids.push(read_i32(&bytes, offset));
        }
    }
    Ok(ids)
}

/// One traversal answers both questions the ABI asks: [`Stats`] (how many nodes)
/// and the row count (how many records).
///
/// The row count exists because `gn_table_statistics` counts *nodes*:
/// `record_node_count` is leaves, not rows, so Java had no observable
/// invalidation signal for `AddressMapDB.getBaseAddresses(forceRead = false)`
/// (`LS-4` 缺口②). Counting rows costs nothing extra here - the walk visits every
/// leaf anyway, so `shape` reuses it instead of opening a second pass.
fn walk(engine: &mut Engine) -> Result<(Stats, i64), i32> {
    if engine.root < 0 {
        return Ok((Stats::default(), 0));
    }
    let length = engine
        .fixed_length
        .map(|length| usize::try_from(length).map_err(|_| internal("invalid fixed record length")))
        .transpose()?;
    let bm = Arc::clone(&engine.bm);
    let root = engine.root;
    let buffer_size = lock(&bm).buffer_size();
    with_node_cache(engine, true, |cache| {
        let mut stats = Stats::default();
        let mut rows: i64 = 0;
        let mut seen = HashSet::new();
        let mut pending = vec![root];
        while let Some(id) = pending.pop() {
            if id < 0 || !seen.insert(id) {
                return Err(internal("cycle or duplicate node ownership in tree"));
            }
            let node = cache.get(id)?;
            add_count(&mut stats.buffer_count, 1)?;
            if let Some(interior) = node.as_interior() {
                if interior.key_count() < 2 {
                    return Err(internal("interior node has fewer than two children"));
                }
                add_count(&mut stats.interior_node_count, 1)?;
                for index in (0..interior.key_count()).rev() {
                    pending.push(interior.child(index));
                }
            } else {
                add_count(&mut stats.record_node_count, 1)?;
                match node.buffer()[0] {
                    1 => {
                        // Node::from_bytes already validated entry capacity,
                        // strict keys, record offsets, and indirect ids.
                        let keys = node
                            .as_var_leaf(cache)
                            .ok_or_else(|| internal("invalid variable leaf"))?
                            .key_count();
                        rows = add_rows(rows, keys)?;
                        for chain_id in variable_chain_ids(&node)? {
                            let mut bm = lock(&bm);
                            let chain = ChainedBuffer::open(&mut bm, chain_id)
                                .map_err(|error| internal(&error.message().to_owned()))?;
                            let count = chain.buffer_count();
                            add_count(&mut stats.chained_buffer_count, count)?;
                            add_count(&mut stats.buffer_count, count)?;
                        }
                    }
                    2 => {
                        let keys = node
                            .as_fixed_leaf(
                                length.ok_or_else(|| internal("fixed-length records required"))?,
                            )
                            .ok_or_else(|| internal("invalid fixed leaf or record length"))?
                            .key_count();
                        rows = add_rows(rows, keys)?;
                    }
                    _ => return Err(internal("unsupported or corrupt node type")),
                }
            }
        }
        stats.size = stats
            .buffer_count
            .checked_mul(buffer_size)
            .ok_or_else(|| internal("tree statistics size overflow"))?;
        Ok((stats, rows))
    })
}

fn add_rows(total: i64, keys: usize) -> Result<i64, i32> {
    let keys = i64::try_from(keys).map_err(|_| internal("record count overflow"))?;
    total
        .checked_add(keys)
        .ok_or_else(|| internal("record count overflow"))
}

pub(super) fn statistics(engine: &mut Engine) -> Result<Stats, i32> {
    walk(engine).map(|(stats, _)| stats)
}

/// Stats plus the row count, from a single traversal (`gn_table_get_shape`).
pub(super) fn shape(engine: &mut Engine) -> Result<(Stats, i64), i32> {
    walk(engine)
}

#[derive(Clone, Copy)]
struct Range {
    minimum: i64,
    maximum: i64,
}

#[derive(Clone, Copy)]
struct LeafInfo {
    id: i32,
    range: Range,
    previous: i32,
    next: i32,
}

enum FrameKind {
    Leaf(LeafInfo),
    Interior {
        keys: Vec<i64>,
        children: Vec<i32>,
        next_child: usize,
        previous_maximum: Option<i64>,
    },
}

struct Frame {
    id: i32,
    kind: FrameKind,
}

fn leaf_info(node: &Node, cache: &OpJournal, length: Option<usize>) -> Result<LeafInfo, i32> {
    let range = match node.buffer()[0] {
        1 => {
            let leaf = node
                .as_var_leaf(cache)
                .ok_or_else(|| internal("invalid variable leaf"))?;
            if leaf.key_count() == 0 {
                return Err(internal("empty variable leaf"));
            }
            let mut previous = None;
            let mut minimum = 0;
            let mut maximum = 0;
            for index in 0..leaf.key_count() {
                let key = leaf.key(index);
                if previous.is_some_and(|last| key <= last) {
                    return Err(internal("variable leaf keys are not strictly increasing"));
                }
                if index == 0 {
                    minimum = key;
                }
                maximum = key;
                previous = Some(key);
            }
            Range { minimum, maximum }
        }
        2 => {
            let leaf = node
                .as_fixed_leaf(length.ok_or_else(|| internal("fixed-length records required"))?)
                .ok_or_else(|| internal("invalid fixed leaf or record length"))?;
            if leaf.key_count() == 0 {
                return Err(internal("empty fixed leaf"));
            }
            let mut previous = None;
            let mut minimum = 0;
            let mut maximum = 0;
            for index in 0..leaf.key_count() {
                let key = leaf.key(index);
                if previous.is_some_and(|last| key <= last) {
                    return Err(internal("fixed leaf keys are not strictly increasing"));
                }
                if index == 0 {
                    minimum = key;
                }
                maximum = key;
                previous = Some(key);
            }
            Range { minimum, maximum }
        }
        _ => return Err(internal("unsupported or corrupt node type")),
    };
    let bytes = node.buffer();
    Ok(LeafInfo {
        id: node.buffer_id(),
        range,
        previous: read_i32(&bytes, 5),
        next: read_i32(&bytes, 9),
    })
}

/// Validate both the index topology and every allocated data node. Reading in
/// bounded chunks avoids materializing an attacker-controlled record body.
fn validate_chain(
    bm: &Arc<Mutex<crate::db::bmgr::Bm>>,
    id: i32,
    cancel: &dyn Fn() -> bool,
) -> Result<(), i32> {
    check_cancel(cancel)?;
    let mut chain = {
        let mut bm = lock(bm);
        ChainedBuffer::open_with_cancel(&mut bm, id, cancel).map_err(|error| {
            if error.kind() == BmErrorKind::Cancelled {
                set_err(error.message(), GN_E_CANCELLED);
                GN_E_CANCELLED
            } else {
                internal(&error.message().to_owned())
            }
        })?
    };
    check_cancel(cancel)?;
    let mut offset = 0;
    while offset < chain.length() {
        let count = (chain.length() - offset).min(4096);
        {
            let mut bm = lock(bm);
            chain
                .get(&mut bm, offset, count)
                .map_err(|error| internal(&error.message().to_owned()))?;
        }
        check_cancel(cancel)?;
        offset += count;
    }
    Ok(())
}

fn new_frame(
    bm: &Arc<Mutex<crate::db::bmgr::Bm>>,
    cache: &mut OpJournal,
    id: i32,
    length: Option<usize>,
    nodes: &mut HashSet<i32>,
    chains: &mut HashSet<i32>,
    leaves: &mut Vec<LeafInfo>,
    cancel: &dyn Fn() -> bool,
) -> Result<Frame, i32> {
    check_cancel(cancel)?;
    if id < 0 || !nodes.insert(id) || chains.contains(&id) {
        return Err(internal("cycle or duplicate node ownership in tree"));
    }
    let node = cache.get(id)?;
    check_cancel(cancel)?;
    if let Some(interior) = node.as_interior() {
        if interior.key_count() < 2 {
            return Err(internal("interior node has fewer than two children"));
        }
        let mut keys = Vec::with_capacity(interior.key_count());
        let mut children = Vec::with_capacity(interior.key_count());
        for index in 0..interior.key_count() {
            let key = interior.key(index);
            if keys.last().is_some_and(|last| key <= *last) {
                return Err(internal("interior separators are not strictly increasing"));
            }
            keys.push(key);
            children.push(interior.child(index));
        }
        check_cancel(cancel)?;
        Ok(Frame {
            id,
            kind: FrameKind::Interior {
                keys,
                children,
                next_child: 0,
                previous_maximum: None,
            },
        })
    } else {
        let leaf = leaf_info(&node, cache, length)?;
        leaves.push(leaf);
        if node.buffer()[0] == 1 {
            for chain_id in variable_chain_ids(&node)? {
                if !chains.insert(chain_id) {
                    return Err(internal("duplicate chained-buffer ownership"));
                }
                validate_chain(bm, chain_id, cancel)?;
            }
        }
        check_cancel(cancel)?;
        Ok(Frame {
            id,
            kind: FrameKind::Leaf(leaf),
        })
    }
}

fn check_tree(
    bm: &Arc<Mutex<crate::db::bmgr::Bm>>,
    root: i32,
    fixed_length: Option<i32>,
    cache: &mut OpJournal,
    cancel: &dyn Fn() -> bool,
) -> Result<bool, i32> {
    check_cancel(cancel)?;
    let length = fixed_length
        .map(|length| usize::try_from(length).map_err(|_| internal("invalid fixed record length")))
        .transpose()?;
    let mut nodes = HashSet::new();
    let mut chains = HashSet::new();
    let mut leaves = Vec::new();
    let mut pending = vec![new_frame(
        bm,
        cache,
        root,
        length,
        &mut nodes,
        &mut chains,
        &mut leaves,
        cancel,
    )?];
    while let Some(frame) = pending.pop() {
        let range = match frame.kind {
            FrameKind::Leaf(leaf) => leaf.range,
            FrameKind::Interior {
                keys,
                children,
                mut next_child,
                previous_maximum,
            } => {
                if next_child < children.len() {
                    let child = new_frame(
                        bm,
                        cache,
                        children[next_child],
                        length,
                        &mut nodes,
                        &mut chains,
                        &mut leaves,
                        cancel,
                    )?;
                    check_cancel(cancel)?;
                    next_child += 1;
                    pending.push(Frame {
                        id: frame.id,
                        kind: FrameKind::Interior {
                            keys,
                            children,
                            next_child,
                            previous_maximum,
                        },
                    });
                    pending.push(child);
                    continue;
                }
                Range {
                    minimum: keys[0],
                    maximum: previous_maximum.ok_or_else(|| internal("missing child range"))?,
                }
            }
        };
        check_cancel(cancel)?;
        if let Some(parent) = pending.last_mut() {
            let FrameKind::Interior {
                keys,
                next_child,
                previous_maximum,
                ..
            } = &mut parent.kind
            else {
                return Err(internal(
                    "leaf or completed interior has a non-interior parent",
                ));
            };
            let expected_minimum = keys[*next_child - 1];
            if expected_minimum != range.minimum
                || previous_maximum.is_some_and(|maximum| range.minimum <= maximum)
            {
                return Err(internal("child minimum or range disagrees with parent"));
            }
            *previous_maximum = Some(range.maximum);
        }
    }
    for (index, leaf) in leaves.iter().enumerate() {
        check_cancel(cancel)?;
        let expected_previous = if index == 0 { -1 } else { leaves[index - 1].id };
        let expected_next = leaves.get(index + 1).map_or(-1, |next| next.id);
        if leaf.previous != expected_previous || leaf.next != expected_next {
            return Err(internal(
                "leaf sibling links disagree with parent traversal",
            ));
        }
        check_cancel(cancel)?;
    }
    check_cancel(cancel)?;
    Ok(true)
}

pub(super) fn is_consistent(engine: &mut Engine) -> Result<bool, i32> {
    is_consistent_with_cancel(engine, &|| false)
}

pub(super) fn is_consistent_with_cancel(
    engine: &mut Engine,
    cancel: &dyn Fn() -> bool,
) -> Result<bool, i32> {
    check_cancel(cancel)?;
    if engine.root < 0 {
        return Ok(true);
    }
    let bm = Arc::clone(&engine.bm);
    let root = engine.root;
    let fixed_length = engine.fixed_length;
    let result = with_node_cache(engine, true, |cache| {
        check_tree(&bm, root, fixed_length, cache, cancel)
    });
    match result {
        Ok(consistent) => {
            check_cancel(cancel)?;
            Ok(consistent)
        }
        // The table handle and BufferMgr were validated before entering the
        // tree. From here, malformed nodes/chains are Java's false verdict.
        Err(GN_E_CANCELLED) => Err(GN_E_CANCELLED),
        Err(_) => Ok(false),
    }
}
