//! Persistent bidirectional table cursors.
//!
//! A cursor retains only its table handle, bounds, last returned key, and an
//! advisory sibling hint made of leaf ids. Every page that cannot use the hint
//! resolves its key from the root again and uses a fresh operation-scoped
//! `NodeCache`; no node bytes or BufferMgr pins survive an ABI call.

use std::collections::HashSet;

use super::super::table::{Bounds, Direction, Page};
use super::engine::{with_node_cache, Engine};
use super::leaf_fixed::FixedLeaf;
use super::node::{Node, NodeCache, RecordBody, VarLeaf};
use crate::{set_err, GN_E_INTERNAL};

const PAGE_ENTRY_HEADER: usize = 12;

/// Fixed capacity for one root descent. Interior nodes always hold at least two
/// children, so an i32 node-id tree cannot have a legitimate path this long.
const MAX_DESCENT: usize = 32;

/// Advisory cursor-local sibling hint. It stores ids and a direction only; no
/// node bytes, `Node`, `Ref`, pin, or owned buffer may cross an ABI call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LeafHint {
    pub(super) leaf_id: i32,
    /// Sibling id expected in `incoming_link(direction)` for that leaf.
    pub(super) incoming: i32,
    pub(super) direction: Direction,
}

pub(super) struct CursorState {
    pub(super) table: u64,
    pub(super) closed: bool,
    pub(super) bounds: Bounds,
    /// Last key actually returned. Empty pages and first-entry overflow leave it
    /// unchanged, so a retry observes exactly the same entry.
    pub(super) last_key: Option<i64>,
    /// Advisory hint for the next same-direction page. Cleared on error,
    /// direction change, exhaustion, and close; the root stays authoritative.
    pub(super) leaf_hint: Option<LeafHint>,
}

pub(super) struct CursorPage {
    pub(super) page: Page,
    pub(super) last_key: Option<i64>,
    pub(super) hint: Option<LeafHint>,
    #[cfg(test)]
    pub(super) used_hint: bool,
}

fn internal(message: &str) -> i32 {
    set_err(message, GN_E_INTERNAL);
    GN_E_INTERNAL
}

fn empty_page() -> CursorPage {
    CursorPage {
        page: Page {
            bytes: Vec::new(),
            count: 0,
            has_more: false,
            required: None,
        },
        last_key: None,
        hint: None,
        #[cfg(test)]
        used_hint: false,
    }
}

fn finish_page(builder: PageBuilder, hint: Option<LeafHint>, used_hint: bool) -> CursorPage {
    let page = builder.finish(hint);
    #[cfg(test)]
    let page = {
        let mut page = page;
        page.used_hint = used_hint;
        page
    };
    #[cfg(not(test))]
    let _ = used_hint;
    page
}

/// Apply the shared memory-engine cursor contract without adding/subtracting at
/// an i64 boundary unless the result exists.
fn resume_key(bounds: Bounds, last_key: Option<i64>, direction: Direction) -> Option<i64> {
    let key = match last_key {
        Some(key) => match direction {
            Direction::Forward => key.checked_add(1)?,
            Direction::Reverse => key.checked_sub(1)?,
        },
        None => match direction {
            Direction::Forward if bounds.start_inclusive => bounds.start_key,
            Direction::Forward => bounds.start_key.checked_add(1)?,
            Direction::Reverse if bounds.start_inclusive => bounds.start_key,
            Direction::Reverse => bounds.start_key.checked_sub(1)?,
        },
    };
    match direction {
        Direction::Forward => {
            let key = key.max(bounds.min_key);
            (key <= bounds.max_key).then_some(key)
        }
        Direction::Reverse => {
            let key = key.min(bounds.max_key);
            (key >= bounds.min_key).then_some(key)
        }
    }
}

enum Leaf<'a> {
    Fixed(FixedLeaf<'a>),
    Variable(VarLeaf<'a>),
}

impl<'a> Leaf<'a> {
    fn new(
        node: &'a Node,
        cache: &'a NodeCache,
        record_length: Option<usize>,
    ) -> Result<Self, i32> {
        match record_length {
            Some(length) => node
                .as_fixed_leaf(length)
                .map(Self::Fixed)
                .ok_or_else(|| internal("invalid fixed leaf or record length")),
            None => node
                .as_var_leaf(cache)
                .map(Self::Variable)
                .ok_or_else(|| internal("invalid variable leaf")),
        }
    }

    fn key_count(&self) -> usize {
        match self {
            Self::Fixed(leaf) => leaf.key_count(),
            Self::Variable(leaf) => leaf.key_count(),
        }
    }

    fn key(&self, index: usize) -> i64 {
        match self {
            Self::Fixed(leaf) => leaf.key(index),
            Self::Variable(leaf) => leaf.key(index),
        }
    }

    fn body(&self, index: usize) -> Result<RecordBody<'_>, i32> {
        match self {
            Self::Fixed(leaf) => Ok(RecordBody::Borrowed(leaf.body_slice(index))),
            Self::Variable(leaf) => leaf.cursor_body(index),
        }
    }

    fn outgoing_link(&self, direction: Direction) -> Result<Option<i32>, i32> {
        let id = match (self, direction) {
            (Self::Fixed(leaf), Direction::Forward) => leaf.next_leaf(),
            (Self::Fixed(leaf), Direction::Reverse) => leaf.previous_leaf(),
            (Self::Variable(leaf), Direction::Forward) => leaf.next_leaf(),
            (Self::Variable(leaf), Direction::Reverse) => leaf.previous_leaf(),
        };
        match id {
            -1 => Ok(None),
            0.. => Ok(Some(id)),
            _ => Err(internal("invalid negative leaf sibling id")),
        }
    }

    fn incoming_link(&self, direction: Direction) -> Result<i32, i32> {
        let id = match (self, direction) {
            (Self::Fixed(leaf), Direction::Forward) => leaf.previous_leaf(),
            (Self::Fixed(leaf), Direction::Reverse) => leaf.next_leaf(),
            (Self::Variable(leaf), Direction::Forward) => leaf.previous_leaf(),
            (Self::Variable(leaf), Direction::Reverse) => leaf.next_leaf(),
        };
        if id < -1 {
            Err(internal("invalid negative leaf sibling id"))
        } else {
            Ok(id)
        }
    }
}

/// Select the lower bound for forward scans, or the rightmost key `<= seek`
/// for reverse scans. An empty reverse range means this leaf has no predecessor.
fn first_index(leaf: &Leaf<'_>, key: i64, direction: Direction) -> Option<usize> {
    let mut insertion = 0;
    let mut end = leaf.key_count();
    while insertion < end {
        let middle = insertion + (end - insertion) / 2;
        if match direction {
            Direction::Forward => leaf.key(middle) < key,
            Direction::Reverse => leaf.key(middle) <= key,
        } {
            insertion = middle + 1;
        } else {
            end = middle;
        }
    }
    match direction {
        Direction::Forward => (insertion < leaf.key_count()).then_some(insertion),
        Direction::Reverse => insertion.checked_sub(1),
    }
}

/// Descend from the root with an allocation-free visited stack. Duplicate
/// detection stays linear over the current path; a path longer than the fixed
/// capacity is a corrupt tree rather than a legitimate one.
pub(super) fn find_leaf(cache: &mut NodeCache, root: i32, key: i64) -> Result<Node, i32> {
    let mut id = root;
    let mut visited = [0i32; MAX_DESCENT];
    let mut depth = 0usize;
    loop {
        if visited[..depth].contains(&id) {
            return Err(internal("cycle in node tree"));
        }
        if depth == MAX_DESCENT {
            return Err(internal("node tree depth exceeds limit"));
        }
        visited[depth] = id;
        depth += 1;
        let node = cache.get(id)?;
        if let Some(interior) = node.as_interior() {
            if interior.key_count() < 2 {
                return Err(internal("interior node has fewer than two children"));
            }
            id = interior.child(interior.find_child(key));
            continue;
        }
        return Ok(node);
    }
}

/// Accept the advisory hint only when it still describes a leaf that can hold
/// the resumed position: expected type and record length, at least one key, the
/// resume key inside its range, and the expected incoming sibling link. Any
/// mismatch falls back to the root, which remains the correctness authority.
fn usable_hint(
    cache: &mut NodeCache,
    hint: LeafHint,
    record_length: Option<usize>,
    start: i64,
    direction: Direction,
) -> bool {
    if hint.direction != direction {
        return false;
    }
    let Ok(node) = cache.get(hint.leaf_id) else {
        return false;
    };
    let Ok(leaf) = Leaf::new(&node, cache, record_length) else {
        return false;
    };
    if leaf.key_count() == 0 || first_index(&leaf, start, direction).is_none() {
        return false;
    }
    let in_range = match direction {
        Direction::Forward => start >= leaf.key(0),
        Direction::Reverse => start <= leaf.key(leaf.key_count() - 1),
    };
    in_range && matches!(leaf.incoming_link(direction), Ok(id) if id == hint.incoming)
}

struct PageBuilder {
    bytes: Vec<u8>,
    count: i32,
    has_more: bool,
    required: Option<i32>,
    last_seen: Option<i64>,
    last_returned: Option<i64>,
}

impl PageBuilder {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            count: 0,
            has_more: false,
            required: None,
            last_seen: None,
            last_returned: None,
        }
    }

    fn check_order(&self, key: i64, direction: Direction) -> Result<(), i32> {
        if self.last_seen.is_some_and(|previous| match direction {
            Direction::Forward => key <= previous,
            Direction::Reverse => key >= previous,
        }) {
            return Err(internal("leaf traversal keys are not strictly ordered"));
        }
        Ok(())
    }

    /// Returns `true` when the next entry did not fit and page construction must
    /// stop. A first-entry overflow never changes `last_returned`.
    fn push(&mut self, key: i64, body: impl AsRef<[u8]>, cap: usize) -> Result<bool, i32> {
        let body = body.as_ref();
        let body_length =
            i32::try_from(body.len()).map_err(|_| internal("record body is too large"))?;
        let entry_length = PAGE_ENTRY_HEADER
            .checked_add(body.len())
            .ok_or_else(|| internal("page entry length overflow"))?;
        if entry_length > cap.saturating_sub(self.bytes.len()) {
            self.has_more = true;
            if self.count == 0 {
                self.required = Some(entry_length.min(i32::MAX as usize) as i32);
            }
            return Ok(true);
        }

        self.bytes.extend_from_slice(&key.to_be_bytes());
        self.bytes.extend_from_slice(&body_length.to_be_bytes());
        self.bytes.extend_from_slice(body);
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| internal("page entry count overflow"))?;
        self.last_seen = Some(key);
        self.last_returned = Some(key);
        Ok(false)
    }

    fn finish(self, hint: Option<LeafHint>) -> CursorPage {
        CursorPage {
            page: Page {
                bytes: self.bytes,
                count: self.count,
                has_more: self.has_more,
                required: self.required,
            },
            last_key: self.last_returned,
            hint,
            #[cfg(test)]
            used_hint: false,
        }
    }
}

fn read_page(
    cache: &mut NodeCache,
    root: i32,
    record_length: Option<usize>,
    bounds: Bounds,
    start: i64,
    direction: Direction,
    cap: usize,
    hint: Option<LeafHint>,
) -> Result<CursorPage, i32> {
    let (mut node, expected_incoming, used_hint) = match hint {
        Some(hint) if usable_hint(cache, hint, record_length, start, direction) => {
            // The validation get above already cached and pinned the leaf.
            (cache.get(hint.leaf_id)?, Some(hint.incoming), true)
        }
        _ => (find_leaf(cache, root, start)?, None, false),
    };
    let mut id = node.buffer_id();
    let mut visited = HashSet::from([id]);
    let mut seek = start;
    let mut expected_incoming = expected_incoming;
    let mut builder = PageBuilder::new();

    loop {
        let (outgoing, incoming, stop, bounded) = {
            let leaf = Leaf::new(&node, cache, record_length)?;
            let incoming = leaf.incoming_link(direction)?;
            if expected_incoming.is_some_and(|expected| incoming != expected) {
                return Err(internal("inconsistent leaf sibling links"));
            }
            let count = leaf.key_count();
            let mut index = first_index(&leaf, seek, direction);
            let mut stop = false;
            let mut bounded = false;
            while let Some(at) = index {
                let key = leaf.key(at);
                if match direction {
                    Direction::Forward => key > bounds.max_key,
                    Direction::Reverse => key < bounds.min_key,
                } {
                    bounded = true;
                    break;
                }
                builder.check_order(key, direction)?;
                let body = leaf.body(at)?;
                if builder.push(key, body, cap)? {
                    stop = true;
                    break;
                }
                index = match direction {
                    Direction::Forward => (at + 1 < count).then_some(at + 1),
                    Direction::Reverse => at.checked_sub(1),
                };
            }
            (leaf.outgoing_link(direction)?, incoming, stop, bounded)
        };

        if stop {
            // The unwritten entry is still in this leaf and `last_key` did not
            // move, so the retry must start here instead of re-descending.
            return Ok(finish_page(
                builder,
                Some(LeafHint {
                    leaf_id: id,
                    incoming,
                    direction,
                }),
                used_hint,
            ));
        }
        if bounded {
            return Ok(finish_page(builder, None, used_hint));
        }
        let Some(next) = outgoing else {
            return Ok(finish_page(builder, None, used_hint));
        };
        if !visited.insert(next) {
            return Err(internal("cycle in leaf sibling links"));
        }
        expected_incoming = Some(id);
        id = next;
        node = cache.get(id)?;
        seek = match direction {
            Direction::Forward => bounds.min_key,
            Direction::Reverse => bounds.max_key,
        };
    }
}

pub(super) fn next_page(
    engine: &mut Engine,
    bounds: Bounds,
    last_key: Option<i64>,
    direction: Direction,
    cap: usize,
    hint: Option<LeafHint>,
) -> Result<CursorPage, i32> {
    if bounds.min_key > bounds.max_key || engine.root < 0 {
        return Ok(empty_page());
    }
    let Some(start) = resume_key(bounds, last_key, direction) else {
        return Ok(empty_page());
    };
    let record_length = match engine.fixed_length {
        Some(length) => {
            Some(usize::try_from(length).map_err(|_| internal("invalid fixed record length"))?)
        }
        None => None,
    };
    let root = engine.root;
    with_node_cache(engine, |cache| {
        read_page(
            cache,
            root,
            record_length,
            bounds,
            start,
            direction,
            cap,
            hint,
        )
    })
}
