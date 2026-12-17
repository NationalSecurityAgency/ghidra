//! T1 LS-2 E1: code-domain kernel facts — types 18/19/20, `GnCodeEventDetail`
//! and the four err-out exports, driven over the C ABI with no JVM.
//!
//! RED phase: written against design §3/§8 before the symbols exist, so the
//! RED log records unresolved imports/missing constants. GREEN re-runs this
//! file unchanged.
#![allow(unused_unsafe)]

use std::ffi::CStr;

use ghidra_native::db::events::{
    decode_mem_address, encode_mem_address, GnEvent, GnMemEventDetail, GN_EVENT_ADDR_MAX_SPACE,
    GN_EVENT_ADDR_OFFSET_MASK, GN_EVENT_NO_KEY, GN_EV_RESTORED,
};
use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open};
use ghidra_native::db::ffi_events::{
    gn_code_commit_block_added, gn_code_commit_range_removed, gn_code_commit_row_replaced,
    gn_code_event_detail, gn_event_clear, gn_event_count, gn_event_poll, gn_event_suppressed_count,
    gn_events_set_enabled, GnCodeEventDetail,
};

const GN_OK: i32 = 0;
const GN_E_ILLEGAL_ARG: i32 = -4;
const GN_E_NO_SUCH_ELEMENT: i32 = -5;
const GN_E_CLOSED: i32 = -3;
const GN_E_BAD_HANDLE: i32 = -100;

const GN_EV_CODE_BLOCK_ADDED: i32 = 18;
const GN_EV_CODE_RANGE_REMOVED: i32 = 19;
const GN_EV_CODE_ROW_REPLACED: i32 = 20;

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

struct Fx {
    bm: u64,
}

impl Fx {
    fn new() -> Self {
        let mut bm = 0u64;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024, 10, &mut bm),
            GN_OK,
            "bmgr open: {}",
            last_error()
        );
        assert_eq!(gn_event_clear(bm), GN_OK);
        Self { bm }
    }

    fn count(&self, visible_only: u8) -> i32 {
        let mut n = -1i32;
        assert_eq!(gn_event_count(self.bm, &mut n, visible_only), GN_OK);
        n
    }

    fn suppressed(&self) -> i64 {
        let mut n = -1i64;
        assert_eq!(gn_event_suppressed_count(self.bm, &mut n), GN_OK);
        n
    }

    fn poll_all(&self, visible_only: u8) -> Vec<GnEvent> {
        let mut all = Vec::new();
        loop {
            let mut buf = [GnEvent::default(); 32];
            let mut got = -1i32;
            assert_eq!(
                gn_event_poll(
                    self.bm,
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    &mut got,
                    visible_only
                ),
                GN_OK
            );
            if got == 0 {
                break;
            }
            all.extend_from_slice(&buf[..got as usize]);
        }
        all
    }

    fn detail(&self, seq: i64) -> Result<GnCodeEventDetail, i32> {
        let mut out = GnCodeEventDetail::default();
        let rc = unsafe { gn_code_event_detail(self.bm, seq, &mut out) };
        if rc == GN_OK {
            Ok(out)
        } else {
            Err(rc)
        }
    }

    fn commit(
        &self,
        kind: i32,
        table_num: i64,
        key: i64,
        addr1: i64,
        addr2: i64,
        flags: u64,
    ) -> i32 {
        let mut err = 99i32;
        let rc = unsafe {
            match kind {
                18 => gn_code_commit_block_added(
                    self.bm, table_num, key, addr1, addr2, flags, &mut err,
                ),
                19 => gn_code_commit_range_removed(
                    self.bm, table_num, key, addr1, addr2, flags, &mut err,
                ),
                20 => gn_code_commit_row_replaced(
                    self.bm, table_num, key, addr1, addr2, flags, &mut err,
                ),
                _ => panic!("unsupported kind"),
            }
        };
        assert_eq!(err, GN_OK, "every successful commit writes *err=0");
        rc
    }
}

#[test]
fn r1_types_append_and_legacy_layouts_do_not_move() {
    use ghidra_native::db::events::{
        GN_EV_DELETE, GN_EV_DELETE_FIELDKEY, GN_EV_GET_KEY, GN_EV_MEM_BLOCKS_JOINED,
        GN_EV_MEM_BLOCK_ADDED, GN_EV_MEM_BLOCK_CHANGED, GN_EV_MEM_BLOCK_MOVED,
        GN_EV_MEM_BLOCK_REMOVED, GN_EV_MEM_BLOCK_SPLIT, GN_EV_MEM_BYTES_CHANGED, GN_EV_PUT,
        GN_EV_PUT_FIELDKEY, GN_EV_REBUILD, GN_EV_ROLLBACK, GN_EV_TXN_BEGIN, GN_EV_TXN_END,
    };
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
    assert_eq!(
        [
            GN_EV_CODE_BLOCK_ADDED,
            GN_EV_CODE_RANGE_REMOVED,
            GN_EV_CODE_ROW_REPLACED,
        ],
        [18, 19, 20]
    );

    let event = GnEvent::default();
    assert_eq!(std::mem::size_of::<GnEvent>(), 48);
    assert_eq!(std::mem::align_of::<GnEvent>(), 8);
    let base = &event as *const GnEvent as usize;
    assert_eq!(&event.seq as *const i64 as usize - base, 0);
    assert_eq!(&event.kind as *const i32 as usize - base, 8);
    assert_eq!(&event.len as *const i32 as usize - base, 12);
    assert_eq!(&event.table_num as *const i64 as usize - base, 16);
    assert_eq!(&event.key as *const i64 as usize - base, 24);
    assert_eq!(&event.txn as *const i64 as usize - base, 32);
    assert_eq!(&event.depth as *const i32 as usize - base, 40);
    assert_eq!(&event.visible as *const u8 as usize - base, 44);

    assert_eq!(std::mem::size_of::<GnMemEventDetail>(), 48);
    assert_eq!(std::mem::align_of::<GnMemEventDetail>(), 8);
    let detail = GnMemEventDetail::default();
    let base = &detail as *const GnMemEventDetail as usize;
    assert_eq!(&detail.seq as *const i64 as usize - base, 0);
    assert_eq!(&detail.addr1 as *const i64 as usize - base, 8);
    assert_eq!(&detail.addr2 as *const i64 as usize - base, 16);
    assert_eq!(&detail.block_id_old as *const i64 as usize - base, 24);
    assert_eq!(&detail.block_id_new as *const i64 as usize - base, 32);
    assert_eq!(&detail.reserved as *const [u8; 8] as usize - base, 40);
}

#[test]
fn r2_code_detail_layout_is_a_new_48_byte_struct() {
    assert_eq!(std::mem::size_of::<GnCodeEventDetail>(), 48);
    assert_eq!(std::mem::align_of::<GnCodeEventDetail>(), 8);
    let d = GnCodeEventDetail::default();
    let base = &d as *const GnCodeEventDetail as usize;
    assert_eq!(&d.seq as *const i64 as usize - base, 0);
    assert_eq!(&d.addr1 as *const i64 as usize - base, 8);
    assert_eq!(&d.addr2 as *const i64 as usize - base, 16);
    assert_eq!(&d.table_num as *const i64 as usize - base, 24);
    assert_eq!(&d.row_key as *const i64 as usize - base, 32);
    assert_eq!(&d.flags as *const u64 as usize - base, 40);
}

#[test]
fn r3_each_commit_appends_exactly_one_event_with_equal_detail() {
    let fx = Fx::new();
    let a1 = encode_mem_address(3, 0x1005).unwrap();
    let a2 = encode_mem_address(3, 0x10ff).unwrap();
    let cases = [
        (18, 11i64, GN_EVENT_NO_KEY, 0u64),
        (19, 12, GN_EVENT_NO_KEY, 0b11),
        (20, 13, 103, 0b100),
    ];
    let mut base = 1i64;
    for (kind, table_num, key, flags) in cases {
        assert_eq!(fx.commit(kind, table_num, key, a1, a2, flags), GN_OK);
        assert_eq!(fx.count(0), 1);
        let events = fx.poll_all(0);
        assert_eq!(events.len(), 1);
        let e = &events[0];
        assert_eq!((e.kind, e.seq, e.visible), (kind, base, 1));
        assert_eq!((e.table_num, e.key, e.len), (table_num, key, 0));
        assert_eq!((e.txn, e.depth), (0, 0));
        let d = fx.detail(e.seq).expect("code detail");
        assert_eq!(
            (d.seq, d.addr1, d.addr2, d.table_num, d.row_key, d.flags),
            (e.seq, a1, a2, table_num, key, flags)
        );
        assert_eq!(fx.detail(e.seq + 1000), Err(GN_E_NO_SUCH_ELEMENT));
        assert_eq!(gn_event_clear(fx.bm), GN_OK);
        base += 1;
    }
    assert_eq!(base, 4, "three sequential commits, seq 1/2/3");
}

#[test]
fn r4_suppressed_commits_are_queued_invisible_and_counted() {
    let fx = Fx::new();
    assert_eq!(gn_events_set_enabled(fx.bm, 0), GN_OK);
    assert_eq!(fx.commit(18, 7, 71, 0, 0, 0), GN_OK);
    assert_eq!(fx.commit(20, 8, 81, 1, 2, 3), GN_OK);
    assert_eq!((fx.count(1), fx.count(0), fx.suppressed()), (0, 2, 2));
    let visible = fx.poll_all(1);
    assert!(visible.is_empty(), "no suppressed event is dispatchable");
    let all = fx.poll_all(0);
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|e| e.visible == 0));
    assert_eq!(
        all.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 2],
        "suppression does not open a seq gap"
    );
    for e in &all {
        assert!(fx.detail(e.seq).is_ok(), "detail survives suppression");
    }
    assert_eq!(gn_event_clear(fx.bm), GN_OK);
    assert_eq!(fx.suppressed(), 2, "clear does not reset the counter");
    assert_eq!(gn_events_set_enabled(fx.bm, 1), GN_OK);
    let restored = fx.poll_all(1);
    assert_eq!(restored.len(), 1);
    assert_eq!((restored[0].kind, restored[0].seq), (GN_EV_RESTORED, 3));
    assert_eq!(fx.detail(restored[0].seq), Err(GN_E_NO_SUCH_ELEMENT));
}

#[test]
fn r5_bulk_commits_keep_every_seq_and_detail_survives_poll_until_clear() {
    let fx = Fx::new();
    let total = 200i32;
    let mut expected = Vec::new();
    for i in 0..total {
        assert_eq!(
            fx.commit(
                20,
                9,
                i as i64,
                encode_mem_address(2, i as i64).unwrap(),
                0,
                0
            ),
            GN_OK
        );
        expected.push(i as i64 + 1);
    }
    assert_eq!(fx.count(0), total);
    let events = fx.poll_all(1);
    assert_eq!(events.len(), total as usize);
    assert_eq!(
        events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        expected,
        "cap=32 loops never drop or reorder an event"
    );
    let last = *events.last().unwrap();
    assert_eq!(
        fx.detail(last.seq).map(|d| d.row_key),
        Ok(total as i64 - 1),
        "poll does not consume the detail"
    );
    assert_eq!(gn_event_clear(fx.bm), GN_OK);
    assert_eq!(fx.detail(last.seq), Err(GN_E_NO_SUCH_ELEMENT));
}

#[test]
fn r6_detail_errors_cover_null_alignment_missing_bad_and_closed_handles() {
    let fx = Fx::new();
    assert_eq!(
        unsafe { gn_code_event_detail(fx.bm, 1, std::ptr::null_mut()) },
        GN_E_ILLEGAL_ARG
    );
    let mut raw = [0u64; 7];
    let misaligned =
        (&mut raw as *mut [u64; 7] as *mut u8).wrapping_add(4) as *mut GnCodeEventDetail;
    assert_eq!(
        unsafe { gn_code_event_detail(fx.bm, 1, misaligned) },
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(
        unsafe { gn_code_event_detail(0, 1, &mut GnCodeEventDetail::default()) },
        GN_E_BAD_HANDLE
    );
    // A plain G6 event and a U7 memory event have no *code* detail.
    assert_eq!(fx.detail(1), Err(GN_E_NO_SUCH_ELEMENT));
    assert_eq!(
        fx.commit(18, 1, 1, GN_EVENT_NO_KEY, GN_EVENT_NO_KEY, 0),
        GN_OK
    );
    let seq = fx.poll_all(0)[0].seq;
    assert!(fx.detail(seq).is_ok());

    let mut err = 9i32;
    assert_eq!(
        unsafe { gn_code_commit_block_added(0, 1, 1, 0, 0, 0, &mut err) },
        GN_E_BAD_HANDLE
    );
    assert_eq!(
        unsafe { gn_code_commit_block_added(fx.bm, 1, 1, 0, 0, 0, std::ptr::null_mut()) },
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(gn_bmgr_close(fx.bm), GN_OK);
    assert_eq!(
        unsafe { gn_code_commit_block_added(fx.bm, 1, 1, 0, 0, 0, &mut err) },
        GN_E_CLOSED
    );
    assert_eq!(
        unsafe { gn_code_event_detail(fx.bm, seq, &mut GnCodeEventDetail::default()) },
        GN_E_CLOSED
    );
}

#[test]
fn r7_address_validation_is_strict_and_no_key_is_accepted() {
    let fx = Fx::new();
    let enc = encode_mem_address(15, GN_EVENT_ADDR_OFFSET_MASK).unwrap();
    assert_eq!(
        decode_mem_address(enc),
        Some((15, GN_EVENT_ADDR_OFFSET_MASK))
    );
    assert_eq!(encode_mem_address(GN_EVENT_ADDR_MAX_SPACE + 1, 0), None);
    assert_eq!(encode_mem_address(0, GN_EVENT_ADDR_OFFSET_MASK + 1), None);
    assert_eq!(decode_mem_address(GN_EVENT_NO_KEY), None);

    let mut err = 9i32;
    for bad in [-1i64, i64::MIN + 1] {
        let before = fx.count(0);
        assert_eq!(
            unsafe { gn_code_commit_block_added(fx.bm, 1, 1, bad, 0, 0, &mut err) },
            GN_E_ILLEGAL_ARG
        );
        assert_eq!(fx.count(0), before, "an illegal address is never enqueued");
    }
    assert_eq!(
        unsafe { gn_code_commit_row_replaced(fx.bm, 1, 1, 0, -2, 0, &mut err) },
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(fx.count(0), 0);

    assert_eq!(fx.commit(18, 4, 44, GN_EVENT_NO_KEY, enc, 0), GN_OK);
    let events = fx.poll_all(0);
    assert_eq!(events.len(), 1);
    let d = fx.detail(events[0].seq).unwrap();
    assert_eq!((d.addr1, d.addr2), (GN_EVENT_NO_KEY, enc));
}

#[test]
fn r8_visibility_is_stamped_at_production_not_at_poll() {
    let fx = Fx::new();
    // One visible fact, then dispatch closes: the already-produced fact keeps
    // the visibility it was stamped with (visible == 1) and stays
    // dispatchable, so polling after the toggle cannot retro-hide it.
    assert_eq!(
        fx.commit(18, 4, 40, GN_EVENT_NO_KEY, GN_EVENT_NO_KEY, 0),
        GN_OK
    );
    assert_eq!(gn_events_set_enabled(fx.bm, 0), GN_OK);
    let visible = fx.poll_all(1);
    assert_eq!(visible.len(), 1);
    assert_eq!(
        (visible[0].kind, visible[0].seq, visible[0].visible),
        (18, 1, 1)
    );
    // A fact produced with dispatch off takes the next sequence number (no
    // gap), is invisible, and keeps its detail.
    assert_eq!(
        fx.commit(19, 5, 50, GN_EVENT_NO_KEY, GN_EVENT_NO_KEY, 0),
        GN_OK
    );
    assert_eq!((fx.count(1), fx.count(0), fx.suppressed()), (0, 1, 1));
    let all = fx.poll_all(0);
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].kind, all[0].seq, all[0].visible), (19, 2, 0));
    assert_eq!(fx.detail(all[0].seq).map(|detail| detail.row_key), Ok(50));
}
