//! Persistent bidirectional table cursors.
//!
//! A cursor retains only its table handle, bounds, last returned key, and an
//! advisory sibling hint made of leaf ids. Every page that cannot use the hint
//! resolves its key from the root again and uses a fresh operation-scoped
//! `OpJournal`; no node bytes or BufferMgr pins survive an ABI call.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use super::super::bmgr::Bm;
use super::super::chained::ChainedBuffer;
use super::super::table::{AnchoredPage, Bounds, Direction, Page};
use super::engine::{with_node_cache, Engine};
use super::leaf_fixed::FixedLeaf;
use super::node::{
    read_i32, read_i64, Node, NodeImageStore, OpJournal, RecordBody, VarLeaf,
    FIXED_LEAF_HEADER_SIZE, INTERIOR_ENTRY_SIZE, KEY_SIZE, NODE_HEADER_SIZE, VAR_LEAF_ENTRY_SIZE,
    VAR_LEAF_HEADER_SIZE,
};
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
        cache: &'a OpJournal,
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

    /// Location of the record body inside the leaf image. `None` means the body
    /// is not part of this page (an indirect variable record).
    fn view_span(&self, index: usize) -> Option<(usize, usize)> {
        match self {
            Self::Fixed(leaf) => Some(leaf.body_span(index)),
            Self::Variable(leaf) => leaf.inline_span(index),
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

/// Position of the first record a seek observes, honouring the inclusivity of
/// the start key. Unlike [`first_index`], which only implements the inclusive
/// predicate, this is the exact rule of `getRecordAt`: forward inclusive means
/// `key >= start`, forward exclusive `key > start`; reverse mirrors it.
fn seek_index(leaf: &Leaf<'_>, key: i64, inclusive: bool, direction: Direction) -> Option<usize> {
    let mut low = 0;
    let mut high = leaf.key_count();
    while low < high {
        let middle = low + (high - low) / 2;
        let at = leaf.key(middle);
        let move_right = match direction {
            Direction::Forward if inclusive => at < key,
            Direction::Forward => at <= key,
            Direction::Reverse if inclusive => at <= key,
            Direction::Reverse => at < key,
        };
        if move_right {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    match direction {
        Direction::Forward => (low < leaf.key_count()).then_some(low),
        Direction::Reverse => low.checked_sub(1),
    }
}

/// Result of [`lookup_view`]. `NotRepresentable` means the record exists but its
/// bytes are not inside a shared page image (an indirect variable record, or a
/// tree read without the image store), so the caller must use the copying path.
pub(super) enum ViewLookup {
    Missing,
    View {
        key: i64,
        image: Arc<Vec<u8>>,
        offset: usize,
        length: usize,
    },
    NotRepresentable,
}

/// Locate one record with a single descent and return a zero-copy view of its
/// body inside the borrowed page image. No record body is copied and no page is
/// assembled; only the leaf's entry offsets are read.
///
/// The common case reads the shared page images directly as slices: no `Node`,
/// no per-operation journal and no `Rc` wrapper is built. Anything that needs
/// the journalled path (a shared BufferMgr, transaction pinning) falls back to
/// the `Node`-based descent unchanged.
pub(super) fn lookup_view(
    engine: &mut Engine,
    key: i64,
    inclusive: bool,
    direction: Direction,
) -> Result<ViewLookup, i32> {
    if engine.root < 0 {
        return Ok(ViewLookup::Missing);
    }
    let record_length = match engine.fixed_length {
        Some(length) => {
            Some(usize::try_from(length).map_err(|_| internal("invalid fixed record length"))?)
        }
        None => None,
    };
    let root = engine.root;
    let (m0, direct, root_version) = {
        let bm = lock(&engine.bm);
        (
            bm.mod_count(),
            bm.pin_limit() == 0 && !bm.is_shared(),
            bm.page_version(root),
        )
    };
    if direct {
        let bm = &engine.bm;
        let store = &engine.images;
        let page_versions = engine.scoped_cache;
        let root_image = &mut engine.root_image;
        return lookup_view_images(
            bm,
            store,
            page_versions,
            root_image,
            m0,
            root_version,
            root,
            key,
            inclusive,
            direction,
            record_length,
        );
    }
    lookup_view_journal(engine, root, key, inclusive, direction, record_length)
}

/// The journalled descent used when the shared image store cannot serve the
/// record: a shared BufferMgr, transaction pinning, or a table read without the
/// engine cache. Builds one `Node` per visited page through the `OpJournal`.
fn lookup_view_journal(
    engine: &mut Engine,
    root: i32,
    key: i64,
    inclusive: bool,
    direction: Direction,
    record_length: Option<usize>,
) -> Result<ViewLookup, i32> {
    with_node_cache(engine, true, |cache| {
        let mut node = find_leaf(cache, root, key)?;
        let mut id = node.buffer_id();
        let mut visited = HashSet::from([id]);
        let mut seek = key;
        let mut at_start = true;
        loop {
            let step = {
                let leaf = Leaf::new(&node, cache, record_length)?;
                // Inclusivity applies only to the requested key. After crossing
                // into a sibling the seek is `i64::MIN`/`i64::MAX`, whose only
                // meaningful interpretation is the first/last entry.
                match seek_index(&leaf, seek, inclusive && at_start, direction) {
                    Some(index) => {
                        let record_key = leaf.key(index);
                        let Some((offset, length)) = leaf.view_span(index) else {
                            return Ok(ViewLookup::NotRepresentable);
                        };
                        let Some(image) = node.shared_bytes() else {
                            return Ok(ViewLookup::NotRepresentable);
                        };
                        ViewStep::Done(ViewLookup::View {
                            key: record_key,
                            image,
                            offset,
                            length,
                        })
                    }
                    None => match leaf.outgoing_link(direction)? {
                        Some(next) => ViewStep::Next(next),
                        None => ViewStep::Done(ViewLookup::Missing),
                    },
                }
            };
            let next_id = match step {
                ViewStep::Done(result) => return Ok(result),
                ViewStep::Next(next_id) => next_id,
            };
            if !visited.insert(next_id) {
                return Err(internal("cycle in leaf sibling links"));
            }
            id = next_id;
            node = cache.get(id)?;
            seek = match direction {
                Direction::Forward => i64::MIN,
                Direction::Reverse => i64::MAX,
            };
            at_start = false;
        }
    })
}

enum ViewStep {
    Next(i32),
    Done(ViewLookup),
}

fn lock<T>(cell: &Mutex<T>) -> MutexGuard<'_, T> {
    cell.lock().unwrap_or_else(|error| error.into_inner())
}

/// One validated page image, loaded without building a `Node`. A store hit is
/// the common case; a miss takes the BufferMgr page once, validates it, hands
/// the clean pin straight back and keeps the bytes as the shared image.
fn load_image(
    bm: &Mutex<Bm>,
    store: &Mutex<NodeImageStore>,
    page_versions: bool,
    id: i32,
) -> Result<Arc<Vec<u8>>, i32> {
    let version = if page_versions {
        lock(bm).page_version(id)
    } else {
        None
    };
    let hit = if page_versions {
        lock(store).get_versioned(id, version)
    } else {
        lock(store).get(id)
    };
    if let Some(image) = hit {
        return Ok(image);
    }
    let bytes = lock(bm)
        .get_buffer(id)
        .map_err(|error| internal(&error.message().to_owned()))?;
    if let Err(error) = Node::parse(id, &bytes) {
        let _ = lock(bm).release_buffer(id, &bytes, false, false);
        return Err(error);
    }
    let image = Arc::new(bytes);
    lock(bm)
        .release_buffer(id, image.as_slice(), false, false)
        .map_err(|error| internal(&error.message().to_owned()))?;
    match version {
        Some(version) => lock(store).insert_versioned(id, Arc::clone(&image), version),
        None => lock(store).insert(id, Arc::clone(&image)),
    }
    Ok(image)
}

/// Index of the last interior separator `<= key` (Java `getIdIndex`), read
/// straight from the image: keys below separator 0 use child 0.
fn interior_child_index(image: &[u8], count: usize, key: i64) -> usize {
    let mut low = 0;
    let mut high = count;
    while low < high {
        let middle = low + (high - low) / 2;
        if read_i64(image, NODE_HEADER_SIZE + middle * INTERIOR_ENTRY_SIZE) <= key {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low.saturating_sub(1)
}

/// Descent to the first leaf whose separator range can hold `key`, starting
/// from an already loaded root image so the root is not resolved twice.
fn descend_from_image(
    bm: &Mutex<Bm>,
    store: &Mutex<NodeImageStore>,
    page_versions: bool,
    mut id: i32,
    mut image: Arc<Vec<u8>>,
    key: i64,
) -> Result<(i32, Arc<Vec<u8>>), i32> {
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
        if image[0] != 0 {
            return Ok((id, image));
        }
        let count = read_i32(&image, 1) as usize;
        if count < 2 {
            return Err(internal("interior node has fewer than two children"));
        }
        id = read_i32(
            &image,
            NODE_HEADER_SIZE
                + interior_child_index(&image, count, key) * INTERIOR_ENTRY_SIZE
                + KEY_SIZE,
        );
        image = load_image(bm, store, page_versions, id)?;
    }
}

/// Binary search for the first record a seek observes, mirroring
/// [`seek_index`] exactly but over raw image bytes.
fn image_seek_index(
    count: usize,
    key: i64,
    inclusive: bool,
    direction: Direction,
    key_at: impl Fn(usize) -> i64,
) -> Option<usize> {
    let mut low = 0;
    let mut high = count;
    while low < high {
        let middle = low + (high - low) / 2;
        let at = key_at(middle);
        let move_right = match direction {
            Direction::Forward if inclusive => at < key,
            Direction::Forward => at <= key,
            Direction::Reverse if inclusive => at <= key,
            Direction::Reverse => at < key,
        };
        if move_right {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    match direction {
        Direction::Forward => (low < count).then_some(low),
        Direction::Reverse => low.checked_sub(1),
    }
}

fn var_entry(index: usize) -> usize {
    VAR_LEAF_HEADER_SIZE + index * VAR_LEAF_ENTRY_SIZE
}

fn var_offset(image: &[u8], index: usize) -> usize {
    read_i32(image, var_entry(index) + KEY_SIZE) as usize
}

/// Inline body span `(offset, length)`; the previous entry's offset bounds it,
/// the first body ends at the buffer end (Java `VarRecNode` layout).
fn var_span(image: &[u8], index: usize) -> (usize, usize) {
    let end = if index == 0 {
        image.len()
    } else {
        var_offset(image, index - 1)
    };
    (var_offset(image, index), end - var_offset(image, index))
}

/// One record located through page images, without a `Node`.
pub(super) struct ImageRecord {
    pub(super) key: i64,
    pub(super) image: Arc<Vec<u8>>,
    pub(super) body: ImageBody,
}

/// Where an image-located record's body lives.
pub(super) enum ImageBody {
    /// Inline body at `offset..offset + length` inside `ImageRecord::image`.
    Inline { offset: usize, length: usize },
    /// First buffer id of the chain holding an indirect variable body.
    Indirect { chain: i32 },
}

/// Outcome of an image-path locate for a single-call table entry.
pub(super) enum FastLookup {
    /// Shared manager or transaction pinning: keep the journalled descent.
    Unavailable,
    Missing,
    Found(ImageRecord),
}

/// Locate one record using only page image slices. The caller has already
/// ruled out a shared manager and transaction pinning, and has read the root's
/// page version under the same lock as `m0`.
fn lookup_view_images(
    bm: &Mutex<Bm>,
    store: &Mutex<NodeImageStore>,
    page_versions: bool,
    root_image: &mut Option<(i32, u64, Arc<Vec<u8>>)>,
    m0: i64,
    root_version: Option<u64>,
    root: i32,
    key: i64,
    inclusive: bool,
    direction: Direction,
    record_length: Option<usize>,
) -> Result<ViewLookup, i32> {
    if !page_versions {
        lock(store).begin(m0 as u64);
    }
    let outcome = find_record_in_images(
        bm,
        store,
        page_versions,
        root_image,
        root_version,
        root,
        key,
        inclusive,
        direction,
        record_length,
        true,
    );
    if !page_versions {
        let m_end = lock(bm).mod_count();
        lock(store).finish_read(m0, m_end, 0);
    }
    Ok(match outcome? {
        None => ViewLookup::Missing,
        Some(record) => match record.body {
            ImageBody::Inline { offset, length } => ViewLookup::View {
                key: record.key,
                image: record.image,
                offset,
                length,
            },
            ImageBody::Indirect { .. } => ViewLookup::NotRepresentable,
        },
    })
}

/// Image-path locate for the single-call entries (`get`, `has`, one-record
/// `read_at`). `Unavailable` hands the caller back to the journalled descent;
/// no second descent is attempted here.
pub(super) fn lookup_record(
    engine: &mut Engine,
    key: i64,
    inclusive: bool,
    direction: Direction,
    cross: bool,
) -> Result<FastLookup, i32> {
    if engine.root < 0 {
        return Ok(FastLookup::Missing);
    }
    let record_length = match engine.fixed_length {
        Some(length) => {
            Some(usize::try_from(length).map_err(|_| internal("invalid fixed record length"))?)
        }
        None => None,
    };
    let root = engine.root;
    let (m0, direct, root_version) = {
        let bm = lock(&engine.bm);
        (
            bm.mod_count(),
            bm.pin_limit() == 0 && !bm.is_shared(),
            bm.page_version(root),
        )
    };
    if !direct {
        return Ok(FastLookup::Unavailable);
    }
    let bm = &engine.bm;
    let store = &engine.images;
    let page_versions = engine.scoped_cache;
    let root_image = &mut engine.root_image;
    if !page_versions {
        lock(store).begin(m0 as u64);
    }
    let outcome = find_record_in_images(
        bm,
        store,
        page_versions,
        root_image,
        root_version,
        root,
        key,
        inclusive,
        direction,
        record_length,
        cross,
    );
    if !page_versions {
        let m_end = lock(bm).mod_count();
        lock(store).finish_read(m0, m_end, 0);
    }
    Ok(match outcome? {
        Some(record) => FastLookup::Found(record),
        None => FastLookup::Missing,
    })
}

/// Copy an image-located body. An indirect record is assembled from its chain
/// exactly like the journalled path, but without a `Node` or journal entry.
pub(super) fn read_record_body(bm: &Mutex<Bm>, record: &ImageRecord) -> Result<Vec<u8>, i32> {
    match record.body {
        ImageBody::Inline { offset, length } => Ok(record.image[offset..offset + length].to_vec()),
        ImageBody::Indirect { chain } => {
            let mut guard = lock(bm);
            let mut chain = ChainedBuffer::open(&mut guard, chain)
                .map_err(|error| internal(&error.message().to_owned()))?;
            let length = chain.length();
            chain
                .get(&mut guard, 0, length)
                .map_err(|error| internal(&error.message().to_owned()))
        }
    }
}

/// The single leaf-walk behind every image-path lookup.
#[allow(clippy::too_many_arguments)]
fn find_record_in_images(
    bm: &Mutex<Bm>,
    store: &Mutex<NodeImageStore>,
    page_versions: bool,
    cached_root: &mut Option<(i32, u64, Arc<Vec<u8>>)>,
    root_version: Option<u64>,
    root: i32,
    key: i64,
    inclusive: bool,
    direction: Direction,
    record_length: Option<usize>,
    cross: bool,
) -> Result<Option<ImageRecord>, i32> {
    // The root page carries no data but is visited by every lookup; reuse its
    // image while the page version proves it unchanged.
    let root_image = match cached_root {
        Some((id, version, image)) if *id == root && Some(*version) == root_version => {
            Arc::clone(image)
        }
        _ => {
            let image = load_image(bm, store, page_versions, root)?;
            if let Some(version) = root_version {
                *cached_root = Some((root, version, Arc::clone(&image)));
            }
            image
        }
    };
    let (mut id, mut image) = descend_from_image(bm, store, page_versions, root, root_image, key)?;
    let mut visited = [0i32; MAX_DESCENT];
    let mut depth = 0usize;
    let mut seek = key;
    let mut at_start = true;
    loop {
        if visited[..depth].contains(&id) {
            return Err(internal("cycle in leaf sibling links"));
        }
        if depth == MAX_DESCENT {
            return Err(internal("leaf sibling walk exceeds limit"));
        }
        visited[depth] = id;
        depth += 1;

        // The leaf format follows the schema, exactly like `Leaf::new`; a node
        // whose type disagrees is rejected rather than guessed at.
        let found = match record_length {
            Some(length) => {
                if image[0] != 2 {
                    return Err(internal("invalid fixed leaf or record length"));
                }
                let entry_size = KEY_SIZE + length;
                let count = read_i32(&image, 1) as usize;
                if count != 0 && FIXED_LEAF_HEADER_SIZE + count * entry_size > image.len() {
                    return Err(internal("invalid fixed leaf or record length"));
                }
                image_seek_index(count, seek, inclusive && at_start, direction, |index| {
                    read_i64(&image, FIXED_LEAF_HEADER_SIZE + index * entry_size)
                })
                .map(|index| {
                    let start = FIXED_LEAF_HEADER_SIZE + index * entry_size;
                    (
                        read_i64(&image, start),
                        ImageBody::Inline {
                            offset: start + KEY_SIZE,
                            length,
                        },
                    )
                })
            }
            None => {
                if image[0] != 1 {
                    return Err(internal("invalid variable leaf"));
                }
                let count = read_i32(&image, 1) as usize;
                if count != 0 && VAR_LEAF_HEADER_SIZE + count * VAR_LEAF_ENTRY_SIZE > image.len() {
                    return Err(internal("invalid variable leaf"));
                }
                image_seek_index(count, seek, inclusive && at_start, direction, |index| {
                    read_i64(&image, var_entry(index))
                })
                .map(|index| {
                    let body = if image[var_entry(index) + KEY_SIZE + 4] != 0 {
                        ImageBody::Indirect {
                            chain: read_i32(&image, var_offset(&image, index)),
                        }
                    } else {
                        let (offset, length) = var_span(&image, index);
                        ImageBody::Inline { offset, length }
                    };
                    (read_i64(&image, var_entry(index)), body)
                })
            }
        };

        if let Some((record_key, body)) = found {
            return Ok(Some(ImageRecord {
                key: record_key,
                image,
                body,
            }));
        }

        // An exact-key read stops in the descended leaf, exactly like
        // `key_index`; only a positioned read walks into the next sibling.
        if !cross {
            return Ok(None);
        }
        let link = read_i32(
            &image,
            match direction {
                Direction::Forward => 9,
                Direction::Reverse => 5,
            },
        );
        match link {
            -1 => return Ok(None),
            0.. => id = link,
            _ => return Err(internal("invalid negative leaf sibling id")),
        }
        image = load_image(bm, store, page_versions, id)?;
        seek = match direction {
            Direction::Forward => i64::MIN,
            Direction::Reverse => i64::MAX,
        };
        at_start = false;
    }
}

/// Descend from the root with an allocation-free visited stack. Duplicate
/// detection stays linear over the current path; a path longer than the fixed
/// capacity is a corrupt tree rather than a legitimate one.
pub(super) fn find_leaf(cache: &mut OpJournal, root: i32, key: i64) -> Result<Node, i32> {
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
    cache: &mut OpJournal,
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
    /// Stop once this many records are in the page (`usize::MAX` = byte cap only).
    max_records: usize,
}

impl PageBuilder {
    fn new(max_records: usize) -> Self {
        Self {
            bytes: Vec::new(),
            count: 0,
            has_more: false,
            required: None,
            last_seen: None,
            last_returned: None,
            max_records,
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

    /// Returns `true` when page construction must stop: the next entry did not
    /// fit, or this entry reached the record limit. A first-entry overflow never
    /// changes `last_returned`.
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
        if self.count as usize >= self.max_records {
            // The window ends here; whether the range has another record is
            // answered by the next call, which may return an empty page.
            self.has_more = true;
            return Ok(true);
        }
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

pub(super) fn read_page(
    cache: &mut OpJournal,
    root: i32,
    record_length: Option<usize>,
    bounds: Bounds,
    start: i64,
    direction: Direction,
    cap: usize,
    hint: Option<LeafHint>,
    max_records: usize,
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
    let mut builder = PageBuilder::new(max_records);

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

/// One anchored window: the anchor leaf in ascending key order, the position of
/// the anchor predicate inside that window, and whether either end of the window
/// touches the range boundary. Plain data; no page bytes live past the ABI call.
fn empty_anchored() -> AnchoredPage {
    AnchoredPage {
        page: Page {
            bytes: Vec::new(),
            count: 0,
            has_more: false,
            required: None,
        },
        anchor_index: 0,
        has_prev: false,
        last_key: None,
    }
}

fn anchored_record_length(engine: &Engine) -> Result<Option<usize>, i32> {
    match engine.fixed_length {
        Some(length) => Ok(Some(
            usize::try_from(length).map_err(|_| internal("invalid fixed record length"))?,
        )),
        None => Ok(None),
    }
}

/// First key in the inclusive `[min_key, max_key]` range, without building a
/// cursor, a page or a decoded body. One descent plus at most a short sibling
/// walk; `None` means the range holds no record.
pub(super) fn first_key_in_range(
    engine: &mut Engine,
    min_key: i64,
    max_key: i64,
) -> Result<Option<i64>, i32> {
    if min_key > max_key || engine.root < 0 {
        return Ok(None);
    }
    let root = engine.root;
    let record_length = anchored_record_length(engine)?;
    with_node_cache(engine, true, |cache| {
        let mut id = find_leaf(cache, root, min_key)?.buffer_id();
        let mut visited = HashSet::from([id]);
        loop {
            let next = {
                let node = cache.get(id)?;
                let leaf = Leaf::new(&node, cache, record_length)?;
                if let Some(at) = first_index(&leaf, min_key, Direction::Forward) {
                    let key = leaf.key(at);
                    if key > max_key {
                        return Ok(None);
                    }
                    return Ok(Some(key));
                }
                leaf.outgoing_link(Direction::Forward)?
            };
            match next {
                Some(next_id) if visited.insert(next_id) => id = next_id,
                _ => return Ok(None),
            }
        }
    })
}

/// Last key in the inclusive `[min_key, max_key]` range, mirroring
/// [`first_key_in_range`]. No cursor and no body decode.
pub(super) fn last_key_in_range(
    engine: &mut Engine,
    min_key: i64,
    max_key: i64,
) -> Result<Option<i64>, i32> {
    if min_key > max_key || engine.root < 0 {
        return Ok(None);
    }
    let root = engine.root;
    let record_length = anchored_record_length(engine)?;
    with_node_cache(engine, true, |cache| {
        let mut id = find_leaf(cache, root, max_key)?.buffer_id();
        let mut visited = HashSet::from([id]);
        loop {
            let previous = {
                let node = cache.get(id)?;
                let leaf = Leaf::new(&node, cache, record_length)?;
                if let Some(at) = first_index(&leaf, max_key, Direction::Reverse) {
                    let key = leaf.key(at);
                    if key < min_key {
                        return Ok(None);
                    }
                    return Ok(Some(key));
                }
                leaf.outgoing_link(Direction::Reverse)?
            };
            match previous {
                Some(prev_id) if visited.insert(prev_id) => id = prev_id,
                _ => return Ok(None),
            }
        }
    })
}

/// Direction-agnostic open: return the leaf holding `anchor` in ascending order
/// and report where the anchor predicate lands. The window starts at the leaf's
/// first in-range entry, so a reverse step always has its predecessor in reach.
pub(super) fn open_anchored(
    engine: &mut Engine,
    bounds: Bounds,
    anchor: i64,
    anchor_inclusive: bool,
    cap: usize,
) -> Result<AnchoredPage, i32> {
    if bounds.min_key > bounds.max_key || engine.root < 0 {
        return Ok(empty_anchored());
    }
    let root = engine.root;
    let record_length = anchored_record_length(engine)?;
    with_node_cache(engine, true, |cache| {
        read_anchored(
            cache,
            root,
            record_length,
            bounds,
            anchor,
            anchor_inclusive,
            cap,
        )
    })
}

fn read_anchored(
    cache: &mut OpJournal,
    root: i32,
    record_length: Option<usize>,
    bounds: Bounds,
    anchor: i64,
    anchor_inclusive: bool,
    cap: usize,
) -> Result<AnchoredPage, i32> {
    // The descent key is the anchor clamped into the range: an anchor outside
    // the range must still return the nearest in-range window, not an empty one.
    let locate = anchor.clamp(bounds.min_key, bounds.max_key);
    let mut id = find_leaf(cache, root, locate)?.buffer_id();
    let mut visited = HashSet::from([id]);

    // Move across sibling leaves until one overlaps the asked range.
    loop {
        let (count, first_key, last_key, previous, next) = {
            let node = cache.get(id)?;
            let leaf = Leaf::new(&node, cache, record_length)?;
            let count = leaf.key_count();
            (
                count,
                (count > 0).then(|| leaf.key(0)),
                (count > 0).then(|| leaf.key(count - 1)),
                leaf.outgoing_link(Direction::Reverse)?,
                leaf.outgoing_link(Direction::Forward)?,
            )
        };
        let move_to = if count == 0 || last_key.unwrap_or(i64::MIN) < bounds.min_key {
            next
        } else if first_key.unwrap_or(i64::MAX) > bounds.max_key {
            previous
        } else {
            break;
        };
        match move_to {
            Some(next_id) if visited.insert(next_id) => id = next_id,
            _ => return Ok(empty_anchored()),
        }
    }

    // One node load and one `Leaf` for the whole window: the anchored open runs
    // per iterator, so re-decoding the leaf for start, anchor and bytes would
    // dominate the cost (measured 30 µs/open before this single pass).
    let mut bytes = Vec::new();
    let mut last_key = None;
    let mut overflow_total: Option<usize> = None;
    let (start, end, anchor_index, has_prev, has_more) = {
        let node = cache.get(id)?;
        let leaf = Leaf::new(&node, cache, record_length)?;
        let count = leaf.key_count();
        let start = first_index(&leaf, bounds.min_key, Direction::Forward).unwrap_or(count);
        let mut end = start;
        while end < count && leaf.key(end) <= bounds.max_key {
            end += 1;
        }
        if start >= end {
            return Ok(empty_anchored());
        }
        let mut anchor_at = end;
        for index in start..end {
            let key = leaf.key(index);
            let matches = if anchor_inclusive {
                key >= anchor
            } else {
                key > anchor
            };
            if matches {
                anchor_at = index;
                break;
            }
        }
        let anchor_index =
            i32::try_from(anchor_at - start).map_err(|_| internal("anchor index overflow"))?;
        // Conservative boundary flags: a `true` may cost one more call, a `false`
        // must never hide an entry. `start == 0` means nothing was clipped below.
        let has_prev = start == 0 && leaf.outgoing_link(Direction::Reverse)?.is_some();
        let has_more = end == count && leaf.outgoing_link(Direction::Forward)?.is_some();

        for index in start..end {
            let key = leaf.key(index);
            let body = leaf.body(index)?;
            let body = body.as_ref();
            let body_length =
                i32::try_from(body.len()).map_err(|_| internal("record body is too large"))?;
            let entry_length = PAGE_ENTRY_HEADER
                .checked_add(body.len())
                .ok_or_else(|| internal("page entry length overflow"))?;
            match overflow_total.as_mut() {
                Some(total) => {
                    *total = total
                        .checked_add(entry_length)
                        .ok_or_else(|| internal("page length overflow"))?;
                }
                None if bytes.len().saturating_add(entry_length) > cap => {
                    overflow_total = Some(
                        bytes
                            .len()
                            .checked_add(entry_length)
                            .ok_or_else(|| internal("page length overflow"))?,
                    );
                }
                None => {
                    bytes.extend_from_slice(&key.to_be_bytes());
                    bytes.extend_from_slice(&body_length.to_be_bytes());
                    bytes.extend_from_slice(body);
                    last_key = Some(key);
                }
            }
        }
        (start, end, anchor_index, has_prev, has_more)
    };
    if let Some(total) = overflow_total {
        // Report the whole window as required so the caller grows once and
        // retries the open; the cursor carries no position to preserve.
        let required = total.min(i32::MAX as usize) as i32;
        return Ok(AnchoredPage {
            page: Page {
                bytes: Vec::new(),
                count: 0,
                has_more: false,
                required: Some(required),
            },
            anchor_index: 0,
            has_prev: false,
            last_key: None,
        });
    }
    let count = i32::try_from(end - start).map_err(|_| internal("page entry count overflow"))?;
    Ok(AnchoredPage {
        page: Page {
            bytes,
            count,
            has_more,
            required: None,
        },
        anchor_index,
        has_prev,
        last_key,
    })
}

/// Continue a cursor with an optional per-page record limit. The limit is a
/// presentation bound only: the resumable position is still the last returned
/// key, so the next call continues exactly where this one stopped.
pub(super) fn next_page_limited(
    engine: &mut Engine,
    bounds: Bounds,
    last_key: Option<i64>,
    direction: Direction,
    cap: usize,
    hint: Option<LeafHint>,
    max_records: usize,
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
    with_node_cache(engine, true, |cache| {
        read_page(
            cache,
            root,
            record_length,
            bounds,
            start,
            direction,
            cap,
            hint,
            max_records,
        )
    })
}

/// Positioned read without a cursor slot. One descent (plus sibling walks at
/// leaf boundaries) builds up to `max_records` records inside a single
/// operation, so no page is fetched or released per record.
pub(super) fn read_at(
    engine: &mut Engine,
    bounds: Bounds,
    direction: Direction,
    cap: usize,
    max_records: usize,
) -> Result<CursorPage, i32> {
    if bounds.min_key > bounds.max_key || engine.root < 0 {
        return Ok(empty_page());
    }
    let Some(start) = resume_key(bounds, None, direction) else {
        return Ok(empty_page());
    };
    let record_length = match engine.fixed_length {
        Some(length) => {
            Some(usize::try_from(length).map_err(|_| internal("invalid fixed record length"))?)
        }
        None => None,
    };
    // A one-record window is a point read: serve it from page images without a
    // Node, a journal or a cursor. A wider window keeps the page builder.
    if max_records == 1 {
        match lookup_record(engine, start, true, direction, true)? {
            FastLookup::Unavailable => {}
            FastLookup::Missing => return Ok(empty_page()),
            FastLookup::Found(record) => {
                if match direction {
                    Direction::Forward => record.key > bounds.max_key,
                    Direction::Reverse => record.key < bounds.min_key,
                } {
                    return Ok(empty_page());
                }
                let body = read_record_body(&engine.bm, &record)?;
                return one_record_page(record.key, &body, cap);
            }
        }
    }
    let root = engine.root;
    with_node_cache(engine, true, |cache| {
        read_page(
            cache,
            root,
            record_length,
            bounds,
            start,
            direction,
            cap,
            None,
            max_records,
        )
    })
}

/// A one-record page, byte-identical to what [`PageBuilder`] emits for a single
/// record: `key | length | body`, `has_more` set by the record limit, and
/// `required` when the first entry alone exceeds the capacity.
fn one_record_page(key: i64, body: &[u8], cap: usize) -> Result<CursorPage, i32> {
    let body_length =
        i32::try_from(body.len()).map_err(|_| internal("record body is too large"))?;
    let entry_length = PAGE_ENTRY_HEADER
        .checked_add(body.len())
        .ok_or_else(|| internal("page entry length overflow"))?;
    if entry_length > cap {
        return Ok(CursorPage {
            page: Page {
                bytes: Vec::new(),
                count: 0,
                has_more: true,
                required: Some(entry_length.min(i32::MAX as usize) as i32),
            },
            last_key: None,
            hint: None,
            #[cfg(test)]
            used_hint: false,
        });
    }
    let mut bytes = Vec::with_capacity(entry_length);
    bytes.extend_from_slice(&key.to_be_bytes());
    bytes.extend_from_slice(&body_length.to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(CursorPage {
        page: Page {
            bytes,
            count: 1,
            has_more: true,
            required: None,
        },
        last_key: Some(key),
        hint: None,
        #[cfg(test)]
        used_hint: false,
    })
}
