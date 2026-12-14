//! G6 (A13 + A12): row-level event production and the engine's own evidence.
//!
//! Every case runs over the C ABI only: no JVM, no Java oracle. The queue lives
//! on the `gn_bmgr` handle, so one manager's events are read through the same
//! handle that produced them, across any number of table handles.

use std::ffi::CStr;

use ghidra_native::db::events::{
    GnEvent, GN_EVENT_NO_KEY, GN_EV_DELETE, GN_EV_DELETE_FIELDKEY, GN_EV_GET_KEY, GN_EV_PUT,
    GN_EV_PUT_FIELDKEY, GN_EV_RESTORED, GN_EV_ROLLBACK, GN_EV_TXN_BEGIN, GN_EV_TXN_END,
};
use ghidra_native::db::ffi_bmgr::{
    gn_bmgr_checkpoint, gn_bmgr_close, gn_bmgr_open, gn_txn_abort, gn_txn_begin, gn_txn_commit,
};
use ghidra_native::db::ffi_events::{
    gn_event_clear, gn_event_count, gn_event_poll, gn_event_suppressed_count, gn_events_enabled,
    gn_events_set_enabled,
};
use ghidra_native::db::ffi_table::{
    gn_table_alloc_key, gn_table_bind_master, gn_table_close, gn_table_delete,
    gn_table_delete_fieldkey, gn_table_open, gn_table_put, gn_table_put_fieldkey,
};

const GN_OK: i32 = 0;
const GN_E_ILLEGAL_ARG: i32 = -4;
const GN_E_BAD_HANDLE: i32 = -100;

/// `MASTER_TABLE` record codec: name (string), schema id, key type, version and
/// the nine schema bytes of the long-key master record the engine rewrites.
const MASTER_FIELDS: [u8; 9] = [4, 2, 2, 0, 5, 4, 2, 3, 2];
/// A one-column `BINARY` schema: variable length, so an update may change the
/// body length and the event must report the new one.
const VAR_BODY_FIELDS: [u8; 1] = [5];
/// The table number the fixtures bind to; `Table.getKey()` of the master record.
const TABLE_NUM: i64 = 1;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

/// The master table's own nine-column record (`db/TableRecord.java:39-49`),
/// carrying `maxKey` in column 7.
fn master_body(max_key: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&4i32.to_be_bytes());
    body.extend_from_slice(b"Data");
    body.extend_from_slice(&0i32.to_be_bytes());
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.push(3);
    body.extend_from_slice(&1i32.to_be_bytes());
    body.push(2);
    body.extend_from_slice(&5i32.to_be_bytes());
    body.extend_from_slice(b"Value");
    body.extend_from_slice(&(-1i32).to_be_bytes());
    body.extend_from_slice(&max_key.to_be_bytes());
    body.extend_from_slice(&0i32.to_be_bytes());
    body
}

/// A manager with a master record for table 1 and one bound variable-length
/// data table — the shape every case needs.
struct Fixture {
    bm: u64,
    master: u64,
    data: u64,
}

impl Fixture {
    fn open(max_key: i64) -> Self {
        let mut bm = 0u64;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
            GN_OK,
            "bmgr open: {}",
            last_error()
        );
        let mut master = 0u64;
        assert_eq!(
            gn_table_open(
                bm,
                -1,
                3,
                0,
                MASTER_FIELDS.as_ptr(),
                MASTER_FIELDS.len() as i32,
                &mut master,
            ),
            GN_OK,
            "master open: {}",
            last_error()
        );
        let body = master_body(max_key);
        let mut master_root = -1i32;
        let mut inserted = 0u8;
        assert_eq!(
            gn_table_put(
                master,
                TABLE_NUM,
                body.as_ptr(),
                body.len() as i32,
                &mut master_root,
                &mut inserted,
            ),
            GN_OK,
            "seed master: {}",
            last_error()
        );
        assert!(master_root >= 0);
        // A checkpoint puts the seeded master record behind an undo: `undo`
        // returns to the previous checkpoint, so without one an aborted
        // transaction would also take the seed with it.
        let mut checkpointed = 0u8;
        assert_eq!(
            gn_bmgr_checkpoint(bm, &mut checkpointed),
            GN_OK,
            "checkpoint: {}",
            last_error()
        );
        let mut data = 0u64;
        assert_eq!(
            gn_table_open(bm, -1, 3, 0, VAR_BODY_FIELDS.as_ptr(), 1, &mut data,),
            GN_OK,
            "data open: {}",
            last_error()
        );
        assert_eq!(
            gn_table_bind_master(data, master_root, TABLE_NUM),
            GN_OK,
            "bind master: {}",
            last_error()
        );
        assert_eq!(gn_event_clear(bm), GN_OK, "clear: {}", last_error());
        Self { bm, master, data }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = gn_table_close(self.data);
        let _ = gn_table_close(self.master);
        let _ = gn_bmgr_close(self.bm);
    }
}

fn put(table: u64, key: i64, body: &[u8]) {
    let mut root = 0i32;
    let mut inserted = 0u8;
    assert_eq!(
        gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted,
        ),
        GN_OK,
        "put {key}: {}",
        last_error()
    );
}

fn delete(table: u64, key: i64) -> bool {
    let mut root = 0i32;
    let mut deleted = 0u8;
    assert_eq!(
        gn_table_delete(table, key, &mut root, &mut deleted),
        GN_OK,
        "delete {key}: {}",
        last_error()
    );
    deleted != 0
}

fn alloc(table: u64) -> i64 {
    let mut key = 0i64;
    assert_eq!(
        gn_table_alloc_key(table, &mut key),
        GN_OK,
        "alloc: {}",
        last_error()
    );
    key
}

fn count(bm: u64, visible_only: bool) -> i32 {
    let mut count = 0i32;
    assert_eq!(
        gn_event_count(bm, &mut count, u8::from(visible_only)),
        GN_OK,
        "count: {}",
        last_error()
    );
    count
}

/// Poll the queue in production order and leave it empty of what was read.
fn drain(bm: u64, visible_only: bool) -> Vec<GnEvent> {
    let total = count(bm, visible_only);
    let mut buf = vec![GnEvent::default(); total as usize];
    let mut written = 0i32;
    assert_eq!(
        gn_event_poll(
            bm,
            buf.as_mut_ptr(),
            total,
            &mut written,
            u8::from(visible_only),
        ),
        GN_OK,
        "poll: {}",
        last_error()
    );
    assert_eq!(written, total, "poll reports every counted event");
    buf.truncate(written as usize);
    buf
}

fn kinds(events: &[GnEvent]) -> Vec<i32> {
    events.iter().map(|e| e.kind).collect()
}

fn keys(events: &[GnEvent]) -> Vec<i64> {
    events.iter().map(|e| e.key).collect()
}

/// `seq` is assigned at the production point and never reused or reordered.
fn assert_strictly_increasing(events: &[GnEvent]) {
    assert!(
        events.windows(2).all(|w| w[0].seq < w[1].seq),
        "sequence must be strictly increasing: {:?}",
        events.iter().map(|e| e.seq).collect::<Vec<_>>()
    );
}

// 1. A single put produces getKey then put, both delivered, and the ABI error
//    discipline holds for the whole event surface.
#[test]
fn single_put_records_get_key_then_put() {
    let fx = Fixture::open(0);
    let key = alloc(fx.data);
    assert_eq!(key, 1, "the bound table has no keys yet");
    put(fx.data, key, b"aaaa");

    let events = drain(fx.bm, false);
    assert_eq!(kinds(&events), [GN_EV_GET_KEY, GN_EV_PUT]);
    assert_eq!(
        (events[0].key, events[0].len, events[0].table_num),
        (1, 0, TABLE_NUM),
        "getKey reports the key it computed and a zero length"
    );
    assert_eq!(
        (events[1].key, events[1].len, events[1].table_num),
        (1, 4, TABLE_NUM),
        "put reports the stored key and body length"
    );
    assert_strictly_increasing(&events);
    assert!(
        events
            .iter()
            .all(|e| e.visible == 1 && e.txn == 0 && e.depth == 0),
        "events are visible by default and no transaction is open"
    );
    assert_eq!(
        count(fx.bm, false),
        0,
        "the consuming poll emptied the queue"
    );

    // Error discipline: NULL out pointers and a negative capacity are illegal
    // arguments, an unknown manager is a bad handle, nothing panics.
    let mut n = 0i32;
    assert_eq!(
        gn_event_count(fx.bm, std::ptr::null_mut(), 0),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        gn_event_poll(fx.bm, std::ptr::null_mut(), 1, &mut n, 0),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        gn_event_poll(fx.bm, &mut GnEvent::default(), -1, &mut n, 0),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        gn_event_poll(fx.bm, &mut GnEvent::default(), 1, std::ptr::null_mut(), 0),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        gn_event_suppressed_count(fx.bm, std::ptr::null_mut()),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        gn_events_enabled(fx.bm, std::ptr::null_mut()),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        gn_event_count(0xdead_beef, &mut n, 0),
        GN_E_BAD_HANDLE,
        "an unknown manager is rejected before touching any queue"
    );
}

// 2. Updating one key records two puts with the two body lengths, and the
//    master high-water rewrite that the second put triggers records nothing.
#[test]
fn update_of_one_key_records_two_puts_with_their_lengths() {
    let fx = Fixture::open(0);
    put(fx.data, 7, b"aaaa");
    put(fx.data, 7, b"aaaaaa");

    let events = drain(fx.bm, false);
    assert_eq!(
        kinds(&events),
        [GN_EV_PUT, GN_EV_PUT],
        "a key update is two puts; the master rewrite in between is silent"
    );
    assert_eq!((events[0].key, events[0].len), (7, 4));
    assert_eq!((events[1].key, events[1].len), (7, 6));
    assert_strictly_increasing(&events);
}

// 3. A delete records even when the key is already gone, and the second delete
//    is the engine's own evidence that it found nothing.
#[test]
fn delete_records_even_when_the_key_is_already_gone() {
    let fx = Fixture::open(0);
    put(fx.data, 7, b"aaaa");
    assert_eq!(gn_event_clear(fx.bm), GN_OK);

    assert!(delete(fx.data, 7), "the first delete removes the record");
    assert!(!delete(fx.data, 7), "the second delete finds nothing");

    let events = drain(fx.bm, false);
    assert_eq!(kinds(&events), [GN_EV_DELETE, GN_EV_DELETE]);
    assert!(
        events
            .iter()
            .all(|e| e.key == 7 && e.len == 0 && e.table_num == TABLE_NUM),
        "both deletes are reported with the key and a zero length"
    );
    assert_strictly_increasing(&events);
}

// 4. Field-key writes record put and delete with no long key available, so the
//    key field carries GN_EVENT_NO_KEY rather than a fabricated number.
#[test]
fn fieldkey_writes_record_put_and_delete_with_no_long_key() {
    let mut bm = 0u64;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK,
        "{}",
        last_error()
    );
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(gn_event_clear(bm), GN_OK);

    let mut key = (5i32).to_be_bytes().to_vec();
    key.extend_from_slice(b"alpha");
    key.extend_from_slice(&1000i64.to_be_bytes());
    let body = b"v1v1";
    let mut root = -1i32;
    let mut inserted = 0u8;
    assert_eq!(
        gn_table_put_fieldkey(
            table,
            key.as_ptr(),
            key.len() as i32,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted,
        ),
        GN_OK,
        "{}",
        last_error()
    );
    let mut deleted = 0u8;
    assert_eq!(
        gn_table_delete_fieldkey(
            table,
            key.as_ptr(),
            key.len() as i32,
            &mut root,
            &mut deleted
        ),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(deleted, 1);

    let events = drain(bm, false);
    assert_eq!(kinds(&events), [GN_EV_PUT_FIELDKEY, GN_EV_DELETE_FIELDKEY]);
    assert_eq!(
        (events[0].key, events[0].len),
        (GN_EVENT_NO_KEY, 4),
        "the put reports the body length and no key"
    );
    assert_eq!(
        (events[1].key, events[1].len),
        (GN_EVENT_NO_KEY, 0),
        "the delete reports no key and no length"
    );
    assert_strictly_increasing(&events);

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

// 4b. A same-key field-key put is an update (`inserted = 0`) but still records
//     a PUT_FIELDKEY event: DA174 requires the event stream to follow each
//     operation, not each row that appears.
#[test]
fn fieldkey_update_records_a_put_event() {
    let mut bm = 0u64;
    assert_eq!(
        gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
        GN_OK,
        "{}",
        last_error()
    );
    let mut table = 0u64;
    assert_eq!(
        gn_table_open(bm, -1, 0x34, 0, std::ptr::null(), 0, &mut table),
        GN_OK,
        "{}",
        last_error()
    );
    let mut key = (5i32).to_be_bytes().to_vec();
    key.extend_from_slice(b"alpha");
    key.extend_from_slice(&1000i64.to_be_bytes());
    let body = b"v1v1";
    let mut root = -1i32;
    let mut inserted = 0xFFu8;
    assert_eq!(
        gn_table_put_fieldkey(
            table,
            key.as_ptr(),
            key.len() as i32,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted,
        ),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(inserted, 1, "first put inserts");
    assert_eq!(gn_event_clear(bm), GN_OK);

    let updated = b"v2v2v2";
    assert_eq!(
        gn_table_put_fieldkey(
            table,
            key.as_ptr(),
            key.len() as i32,
            updated.as_ptr(),
            updated.len() as i32,
            &mut root,
            &mut inserted,
        ),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(inserted, 0, "same-key put is an update");

    let events = drain(bm, false);
    assert_eq!(kinds(&events), [GN_EV_PUT_FIELDKEY]);
    assert_eq!(
        (events[0].key, events[0].len),
        (GN_EVENT_NO_KEY, 6),
        "the update reports the new body length and no key"
    );
    assert_strictly_increasing(&events);

    assert_eq!(gn_table_close(table), GN_OK);
    assert_eq!(gn_bmgr_close(bm), GN_OK);
}

// 5. getKey is a peek that emits on every successful call: two peeks report the
//    same key twice, and the next peek moves only after the key is stored.
#[test]
fn alloc_key_is_a_peek_and_each_call_records_get_key() {
    let fx = Fixture::open(0);
    assert_eq!(alloc(fx.data), 1);
    assert_eq!(alloc(fx.data), 1, "the second peek returns the same key");
    put(fx.data, 1, b"aaaa");
    assert_eq!(alloc(fx.data), 2);

    let events = drain(fx.bm, false);
    assert_eq!(
        kinds(&events),
        [GN_EV_GET_KEY, GN_EV_GET_KEY, GN_EV_PUT, GN_EV_GET_KEY]
    );
    assert_eq!(keys(&events), [1, 1, 1, 2]);
    assert!(events.iter().all(|e| e.len == 0 || e.kind == GN_EV_PUT));
    assert_strictly_increasing(&events);
}

// 6. A transaction records its begin and end around the operation events, each
//    event carries the transaction number and the depth it was produced at,
//    and the sequence order is the production order end to end.
#[test]
fn transaction_boundaries_keep_strict_per_event_order() {
    let fx = Fixture::open(0);
    let mut depth = 0i64;
    assert_eq!(gn_txn_begin(fx.bm, &mut depth), GN_OK, "{}", last_error());
    assert_eq!(depth, 1);
    let key = alloc(fx.data);
    assert_eq!(key, 1);
    put(fx.data, key, b"aaaa");
    assert!(delete(fx.data, key));
    let mut committed = 0u8;
    assert_eq!(
        gn_txn_commit(fx.bm, &mut committed),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(committed, 1);

    let events = drain(fx.bm, false);
    assert_eq!(
        kinds(&events),
        [
            GN_EV_TXN_BEGIN,
            GN_EV_GET_KEY,
            GN_EV_PUT,
            GN_EV_DELETE,
            GN_EV_TXN_END
        ]
    );
    assert_strictly_increasing(&events);
    assert!(
        events.iter().all(|e| e.txn == 1),
        "every event carries the transaction it was produced in"
    );
    assert_eq!(
        events[0].depth, 1,
        "begin is recorded at the depth it opened"
    );
    assert!(events[..4].iter().all(|e| e.depth == 1));
    assert_eq!(
        events[4].depth, 0,
        "end is recorded at the depth it closed to"
    );
    assert_eq!(
        (events[0].table_num, events[4].table_num),
        (0, 0),
        "manager-level boundaries are not attributed to a table"
    );
    assert_eq!(
        keys(&events),
        [GN_EVENT_NO_KEY, 1, 1, 1, GN_EVENT_NO_KEY],
        "the delete event names the key it deleted"
    );
    assert_eq!(
        (events[0].len, events[4].len),
        (0, 0),
        "boundary events carry no body length"
    );
}

// 7. Batch suppression: while events are disabled new events are enqueued
//    invisible; re-enabling appends one restored marker, replays nothing, and
//    the suppressed count is cumulative — events are never dropped.
#[test]
fn batch_suppression_marks_events_invisible_and_appends_one_restored() {
    let fx = Fixture::open(0);
    let mut enabled = 1u8;
    assert_eq!(
        gn_events_enabled(fx.bm, &mut enabled),
        GN_OK,
        "{}",
        last_error()
    );
    assert_eq!(enabled, 1, "events are on by default");

    assert_eq!(gn_events_set_enabled(fx.bm, 0), GN_OK);
    assert_eq!(gn_events_enabled(fx.bm, &mut enabled), GN_OK);
    assert_eq!(enabled, 0);
    put(fx.data, 3, b"aaaa");
    assert_eq!(
        gn_events_set_enabled(fx.bm, 0),
        GN_OK,
        "setting the same state again is not a transition"
    );
    assert_eq!(gn_events_set_enabled(fx.bm, 1), GN_OK);
    put(fx.data, 4, b"bbbb");

    let mut suppressed = 0i64;
    assert_eq!(gn_event_suppressed_count(fx.bm, &mut suppressed), GN_OK);
    assert_eq!(suppressed, 1, "one event was produced while disabled");
    assert_eq!((count(fx.bm, false), count(fx.bm, true)), (3, 2));

    let events = drain(fx.bm, false);
    assert_eq!(
        kinds(&events),
        [GN_EV_PUT, GN_EV_RESTORED, GN_EV_PUT],
        "the suppressed put stays in the queue, behind the marker"
    );
    assert_eq!(
        events.iter().map(|e| e.visible).collect::<Vec<_>>(),
        [0, 1, 1],
        "only the suppressed event is invisible"
    );
    assert_eq!(
        (events[1].key, events[1].len, events[1].table_num),
        (GN_EVENT_NO_KEY, 0, 0)
    );
    assert_strictly_increasing(&events);

    // Round two: the dispatch view sees the marker and the write after it, and
    // the suppressed event is still not replayed.
    assert_eq!(gn_events_set_enabled(fx.bm, 0), GN_OK);
    put(fx.data, 5, b"cccc");
    assert_eq!(gn_events_set_enabled(fx.bm, 1), GN_OK);
    put(fx.data, 6, b"dddd");

    let dispatch = drain(fx.bm, true);
    assert_eq!(kinds(&dispatch), [GN_EV_RESTORED, GN_EV_PUT]);
    assert!(dispatch.iter().all(|e| e.visible == 1));
    assert_eq!(
        keys(&dispatch),
        [GN_EVENT_NO_KEY, 6],
        "the suppressed write to key 5 is not replayed"
    );
    assert_eq!(gn_event_suppressed_count(fx.bm, &mut suppressed), GN_OK);
    assert_eq!(suppressed, 2, "the suppressed count accumulates");
    assert_eq!(
        count(fx.bm, false),
        1,
        "the invisible event is still queued, not dropped"
    );
}

// 8. A rollback keeps the operation events and records the rollback itself;
//    the aborted transaction's key is handed out again, and the later getKey
//    is a new event with a new sequence number.
#[test]
fn abort_keeps_the_operation_events_and_the_key_comes_back() {
    let fx = Fixture::open(0);
    let mut depth = 0i64;
    assert_eq!(gn_txn_begin(fx.bm, &mut depth), GN_OK);
    put(fx.data, 1, b"aaaa");
    put(fx.data, 2, b"bbbb");
    let mut undone = 0u8;
    assert_eq!(gn_txn_abort(fx.bm, &mut undone), GN_OK, "{}", last_error());
    assert_eq!(undone, 1);
    assert_eq!(
        alloc(fx.data),
        1,
        "the aborted transaction's key is handed out again"
    );

    let events = drain(fx.bm, false);
    assert_eq!(
        kinds(&events),
        [
            GN_EV_TXN_BEGIN,
            GN_EV_PUT,
            GN_EV_PUT,
            GN_EV_ROLLBACK,
            GN_EV_GET_KEY
        ],
        "a rollback is an event, not a retraction of the events before it"
    );
    assert_eq!(keys(&events), [GN_EVENT_NO_KEY, 1, 2, GN_EVENT_NO_KEY, 1]);
    assert!(events.iter().all(|e| e.txn == 1));
    assert_eq!(events[3].depth, 0, "the rollback is recorded at depth zero");
    assert_eq!(
        events[4].depth, 0,
        "the post-abort peek is outside a transaction"
    );
    assert_strictly_increasing(&events);
}
