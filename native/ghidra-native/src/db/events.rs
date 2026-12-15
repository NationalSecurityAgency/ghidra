//! G6 (A13 + A12): row-level event production and the engine's own evidence.
//!
//! Java's row-level event source is `TraceSink` (`Framework/DB/src/main/java/db/
//! TraceSink.java`), reached from `Table.putRecord`/`deleteRecord`/`getKey`
//! (`db/Table.java:862-868`, `:1319-1321`, `:1484-1489`). This module keeps the
//! same facts in a per-manager queue that a caller pulls with `gn_event_poll`,
//! so a pure-Rust test can prove the sequence without a JVM (design §1.3).
//!
//! Three rules make the queue evidence rather than a convenience:
//!
//! * `seq` is assigned at the production point and never reset by `clear`, so
//!   the polled order is the production order (`:76`, DA174).
//! * `visible` is the `eventsEnabled` snapshot taken when the event is produced
//!   (`DomainObjectAdapter.java:57`, `:322`) and is never rewritten afterwards.
//! * Nothing in the queue is dropped by suppression: a disabled manager still
//!   records every event and marks it invisible (design §3.2).
//! * Nothing is dropped on overflow either: the queue grows on demand and every
//!   produced event stays readable in order (DA175, Q1: no silent loss).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use super::bmgr::Bm;

/// `TraceSink.NO_KEY` (`TraceSink.java:50`): the key of an event that has no
/// single row key. A field-keyed record reports this rather than a fabricated
/// number (`db/Table.java:871-879`).
pub const GN_EVENT_NO_KEY: i64 = i64::MIN;

/// Event types, one per Java `TraceSink` event plus the domain-object restore
/// marker (design §1.1).
pub const GN_EV_GET_KEY: i32 = 1;
pub const GN_EV_PUT: i32 = 2;
pub const GN_EV_DELETE: i32 = 3;
pub const GN_EV_PUT_FIELDKEY: i32 = 4;
pub const GN_EV_DELETE_FIELDKEY: i32 = 5;
pub const GN_EV_TXN_BEGIN: i32 = 6;
pub const GN_EV_TXN_END: i32 = 7;
pub const GN_EV_ROLLBACK: i32 = 8;
pub const GN_EV_RESTORED: i32 = 9;
/// Reserved: Java `Table.rebuild` traces (`db/Table.java:510-517`), but no
/// rebuild export exists yet, so nothing produces this event (design §6.5).
pub const GN_EV_REBUILD: i32 = 10;

/* ---------------- U7 (A14/A15): memory-domain events ---------------- */

/// Values 11–17 are U7's append-only extension of `gn_event_type`
/// (`docs/programdb/design/t1-ls1-u7-events-bytes-changed-design.md` §4.1).
/// They follow `ProgramEvent.java:26-32` order so the Java shell can map the
/// type statically; 1–10 above keep their values and meanings.
pub const GN_EV_MEM_BLOCK_ADDED: i32 = 11;
pub const GN_EV_MEM_BLOCK_REMOVED: i32 = 12;
pub const GN_EV_MEM_BLOCK_CHANGED: i32 = 13;
/// Reserved by design §4.1: no Java call site fires `MEMORY_BLOCK_MOVED`
/// (`ProgramEvent.java:29` vs `MemoryMapDB.java:526-528`), so a moved block is
/// reported as [`GN_EV_MEM_BLOCKS_JOINED`] (the historical wire behaviour).
/// Nothing produces this value; it exists so the enum stays 1:1 with Java.
pub const GN_EV_MEM_BLOCK_MOVED: i32 = 14;
pub const GN_EV_MEM_BLOCK_SPLIT: i32 = 15;
pub const GN_EV_MEM_BLOCKS_JOINED: i32 = 16;
pub const GN_EV_MEM_BYTES_CHANGED: i32 = 17;

/* ---------------- LS-2 E1 (DA182): code-domain events ---------------- */

/// Values 18–20 are the append-only code-domain extension of `gn_event_type`
/// (`docs/programdb/design/t1-ls2-code-events-design.md` §3.1). 1–17 keep
/// their values and meanings; the Java shell maps these to
/// `ProgramEvent.CODE_ADDED` / `CODE_REMOVED` / `CODE_REPLACED`.
pub const GN_EV_CODE_BLOCK_ADDED: i32 = 18;
pub const GN_EV_CODE_RANGE_REMOVED: i32 = 19;
pub const GN_EV_CODE_ROW_REPLACED: i32 = 20;

/// Bits 0–47 of an encoded memory address are the space offset, bits 48–62 the
/// address space id; bit 63 is never set, so `GN_EVENT_NO_KEY` (`i64::MIN`)
/// stays distinguishable from every encoded address.
///
/// Design §4.3 leaves the encoding to Rust and forbids Java from recomputing
/// it: `addr1`/`addr2` and the `key` of a memory event carry
/// `(space << 48) | offset`, and the Java shell only decodes it. A space id
/// above [`GN_EVENT_ADDR_MAX_SPACE`] or an offset outside the low 48 bits
/// cannot be encoded and is reported as `GN_EVENT_NO_KEY` (the fact is
/// unknown to the kernel, never guessed).
pub const GN_EVENT_ADDR_OFFSET_BITS: u32 = 48;
pub const GN_EVENT_ADDR_OFFSET_MASK: i64 = (1i64 << GN_EVENT_ADDR_OFFSET_BITS) - 1;
pub const GN_EVENT_ADDR_MAX_SPACE: i64 = (1i64 << (63 - GN_EVENT_ADDR_OFFSET_BITS)) - 1;

/// Encode `(space_id, offset)` as the single `i64` memory events carry, or
/// `None` when the pair does not fit the 15/48 split (design §4.3).
pub fn encode_mem_address(space_id: i64, offset: i64) -> Option<i64> {
    if !(0..=GN_EVENT_ADDR_MAX_SPACE).contains(&space_id) {
        return None;
    }
    if !(0..=GN_EVENT_ADDR_OFFSET_MASK).contains(&offset) {
        return None;
    }
    Some((space_id << GN_EVENT_ADDR_OFFSET_BITS) | offset)
}

/// Inverse of [`encode_mem_address`]; `None` for `GN_EVENT_NO_KEY` and for
/// negative values that no encoder produced.
pub fn decode_mem_address(address: i64) -> Option<(i64, i64)> {
    if address < 0 {
        return None;
    }
    Some((
        address >> GN_EVENT_ADDR_OFFSET_BITS,
        address & GN_EVENT_ADDR_OFFSET_MASK,
    ))
}

/// The full parameters of one memory event (design §4.3), looked up by `seq`.
///
/// This never changes `gn_event`: `addr1`/`addr2` carry the addresses the
/// two-argument Java listeners need (`start`/`end`, `oldStartAddr`/`newStart`)
/// and the two block ids the `old`/`new` object arguments need. `0` means "not
/// applicable" for the ids, `GN_EVENT_NO_KEY` for an address.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnMemEventDetail {
    /// The `gn_event.seq` this detail belongs to.
    pub seq: i64,
    /// Primary address: `start` / `oldStartAddr`.
    pub addr1: i64,
    /// Secondary address: `end` / `newBlock.start`; `GN_EVENT_NO_KEY` when the
    /// event has only one address.
    pub addr2: i64,
    /// SPLIT's original block / JOINED's absorbed block; `0` when not applicable.
    pub block_id_old: i64,
    /// SPLIT's new block / JOINED's result block; `0` when not applicable.
    pub block_id_new: i64,
    pub reserved: [u8; 8],
}

impl Default for GnMemEventDetail {
    fn default() -> Self {
        Self {
            seq: 0,
            addr1: GN_EVENT_NO_KEY,
            addr2: GN_EVENT_NO_KEY,
            block_id_old: 0,
            block_id_new: 0,
            reserved: [0; 8],
        }
    }
}

/// The full parameters of one code-domain event (LS-2 design §3.2), looked
/// up by `seq`. This is a separate 48-byte C record: it never adds a field
/// to `GnMemEventDetail` and never changes `gn_event`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnCodeEventDetail {
    /// The `gn_event.seq` this detail belongs to.
    pub seq: i64,
    /// Encoded start address, or `GN_EVENT_NO_KEY` (offset 8).
    pub addr1: i64,
    /// Encoded end address (inclusive), or `GN_EVENT_NO_KEY` (offset 16).
    pub addr2: i64,
    /// Master table number of the row (offset 24).
    pub table_num: i64,
    /// Row key, or `GN_EVENT_NO_KEY` when there is no single row (offset 32).
    pub row_key: i64,
    /// Fact flags: bit0 range pre-extension, bit1 clearComments hit,
    /// bit2 `DataType.DEFAULT` no-event marker; others zero (offset 40).
    pub flags: u64,
}

impl Default for GnCodeEventDetail {
    fn default() -> Self {
        Self {
            seq: 0,
            addr1: GN_EVENT_NO_KEY,
            addr2: GN_EVENT_NO_KEY,
            table_num: 0,
            row_key: GN_EVENT_NO_KEY,
            flags: 0,
        }
    }
}

/// One row-level event (design §1.2, `gn_event` in `ghidra_native_db.h`).
///
/// The field order and the 8-byte alignment are part of the C ABI; the `type`
/// column is `kind` here only because `type` is a Rust keyword.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnEvent {
    /// Strictly increasing per manager; `clear` does not reset it.
    pub seq: i64,
    /// One of the `GN_EV_*` values.
    pub kind: i32,
    /// Payload bytes; `0` when the event carries none.
    pub len: i32,
    /// Master record key of the table; `0` for manager-level events.
    pub table_num: i64,
    /// Row key; `GN_EVENT_NO_KEY` when there is no single key.
    pub key: i64,
    /// Transaction number; `0` before the manager's first transaction.
    pub txn: i64,
    /// G2 transaction depth when the event was produced.
    pub depth: i32,
    /// `1` when the event may be dispatched, `0` when it was suppressed.
    pub visible: u8,
    pub reserved: [u8; 3],
}

impl Default for GnEvent {
    fn default() -> Self {
        Self {
            seq: 0,
            kind: 0,
            len: 0,
            table_num: 0,
            key: GN_EVENT_NO_KEY,
            txn: 0,
            depth: 0,
            visible: 0,
            reserved: [0; 3],
        }
    }
}

/// One manager's event queue, in production order.
#[derive(Debug)]
pub struct EventQueue {
    events: VecDeque<GnEvent>,
    /// U7 detail payloads by `seq`; only events produced by a memory-domain
    /// production point have one. Dropped with the events on `clear`, so a
    /// stale `seq` is "no such element" rather than a stale parameter set.
    details: HashMap<i64, GnMemEventDetail>,
    /// LS-2 E1 detail payloads by `seq`; code facts get one, no other event
    /// type does. Same lifetime as `details`: clear drops both maps.
    code_details: HashMap<i64, GnCodeEventDetail>,
    /// Last `seq` handed out; `0` before the first event.
    next_seq: i64,
    /// Transaction number of the most recent outermost `begin`
    /// (`TraceSink.txn`, which stays put until the next `begin`).
    txn: i64,
    /// `eventsEnabled` (`DomainObjectAdapter.java:57`); on until switched off.
    enabled: bool,
    /// Cumulative count of events produced while disabled.
    suppressed: i64,
}

impl Default for EventQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl EventQueue {
    pub fn new() -> Self {
        Self {
            events: VecDeque::new(),
            details: HashMap::new(),
            code_details: HashMap::new(),
            next_seq: 0,
            txn: 0,
            enabled: true,
            suppressed: 0,
        }
    }

    /// Append one event, stamping its sequence number, transaction and
    /// visibility at the production point.
    ///
    /// The queue has no capacity cap (DA175, Q1): it grows on demand, so no
    /// produced event is ever dropped or overwritten.
    pub fn push(&mut self, kind: i32, table_num: i64, key: i64, len: i32, depth: i32) {
        self.push_detailed(kind, table_num, key, len, depth, None);
    }

    /// Append one memory-domain event together with its full parameters
    /// (design §4.3/§4.4): the `seq` stamped here is copied into `detail.seq`
    /// so a shell that polled the event can fetch the very same record.
    ///
    /// Everything else (visibility, suppression counter, transaction number,
    /// production-order monotonicity) is exactly [`EventQueue::push`]'s.
    pub fn push_detailed(
        &mut self,
        kind: i32,
        table_num: i64,
        key: i64,
        len: i32,
        depth: i32,
        detail: Option<GnMemEventDetail>,
    ) -> i64 {
        self.next_seq += 1;
        let seq = self.next_seq;
        let visible = u8::from(self.enabled);
        if !self.enabled {
            self.suppressed += 1;
        }
        self.events.push_back(GnEvent {
            seq,
            kind,
            len,
            table_num,
            key,
            txn: self.txn,
            depth,
            visible,
            reserved: [0; 3],
        });
        if let Some(mut detail) = detail {
            detail.seq = seq;
            self.details.insert(seq, detail);
        }
        seq
    }

    /// Append one code-domain fact together with its full parameters. The
    /// queue stamps `seq`/`txn`/`visible` exactly as it does for every other
    /// event; only the detail map differs from [`EventQueue::push_detailed`].
    pub fn push_code_detailed(
        &mut self,
        kind: i32,
        table_num: i64,
        key: i64,
        depth: i32,
        detail: GnCodeEventDetail,
    ) -> i64 {
        self.next_seq += 1;
        let seq = self.next_seq;
        let visible = u8::from(self.enabled);
        if !self.enabled {
            self.suppressed += 1;
        }
        self.events.push_back(GnEvent {
            seq,
            kind,
            len: 0,
            table_num,
            key,
            txn: self.txn,
            depth,
            visible,
            reserved: [0; 3],
        });
        let mut detail = detail;
        detail.seq = seq;
        self.code_details.insert(seq, detail);
        seq
    }

    /// The detail of one queued event, by `seq`; read-only and does not
    /// consume the queue (design §4.3). `None` when the sequence was never
    /// produced, its event was cleared, or the event carries no detail.
    pub fn detail(&self, seq: i64) -> Option<GnMemEventDetail> {
        self.details.get(&seq).copied()
    }

    /// The code detail of one queued event, by `seq`; `None` for every event
    /// that was not produced by a code fact (LS-2 design §3.4).
    pub fn code_detail(&self, seq: i64) -> Option<GnCodeEventDetail> {
        self.code_details.get(&seq).copied()
    }

    /// Open a new transaction number for the outermost `begin`.
    pub fn begin_txn(&mut self) {
        self.txn += 1;
    }

    /// Events waiting, either all of them or only the dispatchable ones.
    pub fn len(&self, visible_only: bool) -> i32 {
        let count = if visible_only {
            self.events.iter().filter(|e| e.visible == 1).count()
        } else {
            self.events.len()
        };
        count as i32
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Consume up to `cap` events from the head.
    ///
    /// `visible_only` is the listener's view: invisible events are skipped and
    /// stay queued, so a suppressed event is neither replayed nor lost.
    pub fn poll(&mut self, cap: usize, visible_only: bool) -> Vec<GnEvent> {
        if !visible_only {
            let take = cap.min(self.events.len());
            return self.events.drain(..take).collect();
        }
        let mut out = Vec::new();
        let mut index = 0;
        while index < self.events.len() && out.len() < cap {
            if self.events[index].visible == 1 {
                if let Some(event) = self.events.remove(index) {
                    out.push(event);
                }
            } else {
                index += 1;
            }
        }
        out
    }

    /// Empty the queue. `seq`, the transaction number and the counters stand.
    pub fn clear(&mut self) {
        self.events.clear();
        // A detail without its event would be a parameter set nothing can
        // dispatch; design §4.3 makes a cleared sequence "no such element".
        self.details.clear();
        self.code_details.clear();
    }

    /// Switch dispatch on or off; returns `true` when this was a `0 → 1`
    /// transition, which is the one case that appends a `GN_EV_RESTORED`
    /// (`DomainObjectAdapter.java:334-340`).
    pub fn set_enabled(&mut self, enabled: bool) -> bool {
        let restored = enabled && !self.enabled;
        self.enabled = enabled;
        restored
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Cumulative count of events produced while disabled.
    pub fn suppressed(&self) -> i64 {
        self.suppressed
    }
}

/// Record one event on the manager behind `bm`.
///
/// Lock order is table → manager (design §6.3): callers may hold a table engine
/// lock, so the manager lock is taken and released here and never held across
/// a table call.
pub(crate) fn emit(bm: &Arc<Mutex<Bm>>, kind: i32, table_num: i64, key: i64, len: i32) {
    crate::db::ffi_bmgr::lock_bm(bm).record_event(kind, table_num, key, len);
}

/// A code address is `GN_EVENT_NO_KEY` or a value the LS-1 encoder could have
/// produced. `(space << 48) | offset` with a 15-bit space and a 48-bit offset
/// covers exactly `0..=i64::MAX`, so every non-negative value is a valid
/// encoding and every other negative value is rejected.
pub fn is_valid_code_address(addr: i64) -> bool {
    addr == GN_EVENT_NO_KEY || addr >= 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The C ABI is the layout: `gn_event` is 48 bytes, 8-byte aligned, and
    /// every column sits where `ghidra_native_db.h` says it does.
    #[test]
    fn event_layout_matches_the_header() {
        fn offset<T, U>(base: &T, field: &U) -> usize {
            (field as *const U as usize) - (base as *const T as usize)
        }
        let event = GnEvent::default();
        assert_eq!(std::mem::size_of::<GnEvent>(), 48);
        assert_eq!(std::mem::align_of::<GnEvent>(), 8);
        assert_eq!(offset(&event, &event.seq), 0);
        assert_eq!(offset(&event, &event.kind), 8);
        assert_eq!(offset(&event, &event.len), 12);
        assert_eq!(offset(&event, &event.table_num), 16);
        assert_eq!(offset(&event, &event.key), 24);
        assert_eq!(offset(&event, &event.txn), 32);
        assert_eq!(offset(&event, &event.depth), 40);
        assert_eq!(offset(&event, &event.visible), 44);
        assert_eq!(offset(&event, &event.reserved), 45);
    }

    #[test]
    fn sequence_and_visibility_are_stamped_at_production() {
        let mut queue = EventQueue::new();
        queue.push(GN_EV_PUT, 1, 4, 6, 0);
        queue.set_enabled(false);
        queue.push(GN_EV_PUT, 1, 5, 6, 0);
        queue.push(GN_EV_DELETE, 1, 5, 0, 0);
        assert!(queue.set_enabled(true));
        assert!(!queue.set_enabled(true), "only 0 -> 1 restores");
        queue.push(GN_EV_RESTORED, 0, GN_EVENT_NO_KEY, 0, 0);

        assert_eq!((queue.len(false), queue.len(true)), (4, 2));
        assert_eq!(queue.suppressed(), 2);
        let all = queue.poll(8, false);
        assert_eq!(
            all.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [1, 2, 3, 4],
            "suppression does not open a gap in the sequence"
        );
        assert_eq!(
            all.iter().map(|e| e.visible).collect::<Vec<_>>(),
            [1, 0, 0, 1]
        );
        assert!(queue.is_empty());
    }

    #[test]
    fn a_visible_view_skips_invisible_events_without_dropping_them() {
        let mut queue = EventQueue::new();
        queue.set_enabled(false);
        queue.push(GN_EV_PUT, 1, 7, 4, 0);
        queue.set_enabled(true);
        queue.push(GN_EV_PUT, 1, 8, 4, 0);

        let visible = queue.poll(8, true);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].key, 8);
        assert_eq!(queue.len(false), 1, "the suppressed event stays queued");
        let rest = queue.poll(8, false);
        assert_eq!((rest[0].key, rest[0].visible), (7, 0));
    }

    #[test]
    fn transaction_numbers_advance_only_on_an_outermost_begin() {
        let mut queue = EventQueue::new();
        queue.push(GN_EV_PUT, 1, 1, 0, 0);
        queue.begin_txn();
        queue.push(GN_EV_TXN_BEGIN, 0, GN_EVENT_NO_KEY, 0, 1);
        queue.push(GN_EV_PUT, 1, 2, 0, 1);
        // An inner begin records nothing and does not open a new transaction.
        queue.push(GN_EV_PUT, 1, 3, 0, 2);
        queue.push(GN_EV_TXN_END, 0, GN_EVENT_NO_KEY, 0, 0);
        queue.push(GN_EV_PUT, 1, 4, 0, 0);
        queue.begin_txn();
        queue.push(GN_EV_TXN_BEGIN, 0, GN_EVENT_NO_KEY, 0, 1);

        let events = queue.poll(16, false);
        assert_eq!(
            events.iter().map(|e| e.txn).collect::<Vec<_>>(),
            [0, 1, 1, 1, 1, 1, 2],
            "events after an end keep the last transaction number, like TraceSink"
        );
    }

    #[test]
    fn clear_keeps_the_sequence_and_the_counters() {
        let mut queue = EventQueue::new();
        queue.set_enabled(false);
        queue.push(GN_EV_PUT, 1, 1, 0, 0);
        queue.set_enabled(true);
        queue.clear();
        assert!(queue.is_empty());
        assert_eq!(queue.suppressed(), 1, "the suppressed count is cumulative");
        queue.push(GN_EV_PUT, 1, 2, 0, 0);
        let events = queue.poll(4, false);
        assert_eq!(events[0].seq, 2, "clear does not reset the sequence");
    }

    #[test]
    fn the_queue_grows_instead_of_dropping_events() {
        let mut queue = EventQueue::new();
        let total = 65_538i64;
        for key in 0..total {
            queue.push(GN_EV_PUT, 1, key, 0, 0);
        }
        assert_eq!(queue.len(false), total as i32);
        let events = queue.poll(1, false);
        assert_eq!(events[0].key, 0, "the oldest event is still the first one");
        assert_eq!(queue.len(false), (total - 1) as i32);
        let remaining = queue.poll(total as usize, false);
        assert_eq!(
            remaining.last().map(|e| e.key),
            Some(total - 1),
            "no event is dropped or overwritten at any depth"
        );
    }

    /// U7 design §4.1: the enum keeps 1–10 and appends 11–17 in
    /// `ProgramEvent.java:26-32` order.
    #[test]
    fn memory_event_types_append_to_the_enum() {
        assert_eq!(
            [
                GN_EV_GET_KEY,
                GN_EV_PUT,
                GN_EV_DELETE,
                GN_EV_PUT_FIELDKEY,
                GN_EV_DELETE_FIELDKEY,
                GN_EV_TXN_BEGIN,
                GN_EV_TXN_END,
                GN_EV_ROLLBACK,
                GN_EV_RESTORED,
                GN_EV_REBUILD,
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
        assert_eq!(
            [
                GN_EV_MEM_BLOCK_ADDED,
                GN_EV_MEM_BLOCK_REMOVED,
                GN_EV_MEM_BLOCK_CHANGED,
                GN_EV_MEM_BLOCK_MOVED,
                GN_EV_MEM_BLOCK_SPLIT,
                GN_EV_MEM_BLOCKS_JOINED,
                GN_EV_MEM_BYTES_CHANGED,
            ],
            [11, 12, 13, 14, 15, 16, 17]
        );
    }

    /// U7 design §4.3: the detail struct is the C ABI — 48 bytes, align 8,
    /// every column at the offset the header documents.
    #[test]
    fn detail_layout_matches_the_header() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<GnMemEventDetail>(), 48);
        assert_eq!(align_of::<GnMemEventDetail>(), 8);
        assert_eq!(offset_of!(GnMemEventDetail, seq), 0);
        assert_eq!(offset_of!(GnMemEventDetail, addr1), 8);
        assert_eq!(offset_of!(GnMemEventDetail, addr2), 16);
        assert_eq!(offset_of!(GnMemEventDetail, block_id_old), 24);
        assert_eq!(offset_of!(GnMemEventDetail, block_id_new), 32);
        assert_eq!(offset_of!(GnMemEventDetail, reserved), 40);
        let detail = GnMemEventDetail::default();
        assert_eq!(detail.addr1, GN_EVENT_NO_KEY);
        assert_eq!(detail.addr2, GN_EVENT_NO_KEY);
        assert_eq!(detail.reserved, [0; 8]);
    }

    /// U7 design §4.3/§7: the address encoding is Rust-owned and pinned by
    /// goldens; Java only decodes it.
    #[test]
    fn memory_address_encoding_golden() {
        assert_eq!(encode_mem_address(0, 0), Some(0));
        assert_eq!(encode_mem_address(3, 0x1005), Some(0x0003_0000_0000_1005));
        assert_eq!(decode_mem_address(0x0003_0000_0000_1005), Some((3, 0x1005)));
        assert_eq!(
            encode_mem_address(GN_EVENT_ADDR_MAX_SPACE, GN_EVENT_ADDR_OFFSET_MASK),
            Some(i64::MAX)
        );
        assert_eq!(
            decode_mem_address(i64::MAX),
            Some((GN_EVENT_ADDR_MAX_SPACE, GN_EVENT_ADDR_OFFSET_MASK))
        );
        assert_eq!(
            encode_mem_address(4, -1),
            None,
            "negative offsets do not fit"
        );
        assert_eq!(
            encode_mem_address(GN_EVENT_ADDR_MAX_SPACE + 1, 0),
            None,
            "a space beyond 15 bits is not encoded"
        );
        assert_eq!(encode_mem_address(1, GN_EVENT_ADDR_OFFSET_MASK + 1), None);
        assert_eq!(decode_mem_address(GN_EVENT_NO_KEY), None);
        assert_eq!(decode_mem_address(i64::MIN), None);
    }

    /// LS-2 E1: the code detail map is disjoint from the memory detail map.
    /// Every 1–17 event reports no code detail; a code event reports no
    /// memory detail. `clear` drops both and leaves `seq` standing.
    #[test]
    fn code_detail_is_only_for_code_events() {
        let mut queue = EventQueue::new();
        let kinds = [
            GN_EV_GET_KEY,
            GN_EV_PUT,
            GN_EV_DELETE,
            GN_EV_PUT_FIELDKEY,
            GN_EV_DELETE_FIELDKEY,
            GN_EV_TXN_BEGIN,
            GN_EV_TXN_END,
            GN_EV_ROLLBACK,
            GN_EV_RESTORED,
            GN_EV_REBUILD,
            GN_EV_MEM_BLOCK_ADDED,
            GN_EV_MEM_BLOCK_REMOVED,
            GN_EV_MEM_BLOCK_CHANGED,
            GN_EV_MEM_BLOCK_MOVED,
            GN_EV_MEM_BLOCK_SPLIT,
            GN_EV_MEM_BLOCKS_JOINED,
            GN_EV_MEM_BYTES_CHANGED,
        ];
        for kind in kinds {
            let seq = queue.push_detailed(kind, 1, 1, 0, 0, None);
            assert_eq!(
                queue.code_detail(seq),
                None,
                "kind {kind} has no code detail"
            );
        }
        let detail = GnCodeEventDetail {
            addr1: 3,
            addr2: 4,
            table_num: 7,
            row_key: 9,
            flags: 1,
            ..GnCodeEventDetail::default()
        };
        let seq = queue.push_code_detailed(GN_EV_CODE_BLOCK_ADDED, 7, 9, 0, detail);
        assert_eq!(seq, 18);
        assert_eq!(queue.detail(seq), None, "a code event has no memory detail");
        assert_eq!(
            queue.code_detail(seq).map(|d| (d.seq, d.addr1, d.flags)),
            Some((seq, 3, 1))
        );
        queue.clear();
        assert_eq!(queue.code_detail(seq), None);
        assert_eq!(
            queue.push_code_detailed(GN_EV_CODE_ROW_REPLACED, 1, 2, 0, detail),
            19,
            "clear does not reset the sequence"
        );
    }

    /// U7: the detail is keyed by the `seq` stamped at production, survives
    /// polling (only `clear` drops it) and does not change the event.
    #[test]
    fn detail_is_keyed_by_the_produced_sequence() {
        let mut queue = EventQueue::new();
        queue.push(GN_EV_PUT, 1, 4, 6, 0);
        let detail = GnMemEventDetail {
            addr1: 0x0003_0000_0000_1005,
            addr2: 0x0003_0000_0000_100a,
            ..GnMemEventDetail::default()
        };
        let seq = queue.push_detailed(GN_EV_MEM_BYTES_CHANGED, 0, 9, 6, 0, Some(detail));
        assert_eq!(seq, 2, "the sequence is the queue's, not a second counter");
        assert_eq!(queue.detail(seq).map(|d| d.seq), Some(seq));
        assert_eq!(queue.detail(1), None, "a plain event carries no detail");

        let polled = queue.poll(8, false);
        assert_eq!(polled[1].kind, GN_EV_MEM_BYTES_CHANGED);
        assert_eq!(
            queue.detail(seq).map(|d| (d.addr1, d.addr2)),
            Some((0x0003_0000_0000_1005, 0x0003_0000_0000_100a)),
            "polling does not consume the detail"
        );
        queue.clear();
        assert_eq!(
            queue.detail(seq),
            None,
            "clear drops the detail with the event"
        );
        assert_eq!(
            queue.push_detailed(GN_EV_MEM_BYTES_CHANGED, 0, 9, 6, 0, Some(detail)),
            3,
            "clear does not reset the sequence"
        );
    }
}
