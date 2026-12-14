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

use std::collections::VecDeque;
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

/// Most events one manager keeps. The oldest are dropped once the queue is
/// full, and [`EventQueue::dropped`] counts the loss, so a long-running manager
/// cannot grow without bound.
pub const EVENT_QUEUE_CAP: usize = 65_536;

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
    /// Last `seq` handed out; `0` before the first event.
    next_seq: i64,
    /// Transaction number of the most recent outermost `begin`
    /// (`TraceSink.txn`, which stays put until the next `begin`).
    txn: i64,
    /// `eventsEnabled` (`DomainObjectAdapter.java:57`); on until switched off.
    enabled: bool,
    /// Cumulative count of events produced while disabled.
    suppressed: i64,
    /// Cumulative count of events dropped by the capacity cap.
    dropped: i64,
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
            next_seq: 0,
            txn: 0,
            enabled: true,
            suppressed: 0,
            dropped: 0,
        }
    }

    /// Append one event, stamping its sequence number, transaction and
    /// visibility at the production point.
    pub fn push(&mut self, kind: i32, table_num: i64, key: i64, len: i32, depth: i32) {
        self.next_seq += 1;
        let visible = u8::from(self.enabled);
        if !self.enabled {
            self.suppressed += 1;
        }
        if self.events.len() >= EVENT_QUEUE_CAP {
            self.events.pop_front();
            self.dropped += 1;
        }
        self.events.push_back(GnEvent {
            seq: self.next_seq,
            kind,
            len,
            table_num,
            key,
            txn: self.txn,
            depth,
            visible,
            reserved: [0; 3],
        });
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

    /// Cumulative count of events dropped by the capacity cap.
    pub fn dropped(&self) -> i64 {
        self.dropped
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
    fn the_capacity_cap_drops_the_oldest_and_counts_the_loss() {
        let mut queue = EventQueue::new();
        for key in 0..(EVENT_QUEUE_CAP as i64 + 2) {
            queue.push(GN_EV_PUT, 1, key, 0, 0);
        }
        assert_eq!(queue.dropped(), 2);
        assert_eq!(queue.len(false), EVENT_QUEUE_CAP as i32);
        let events = queue.poll(1, false);
        assert_eq!(events[0].key, 2, "the two oldest events were dropped");
    }
}
