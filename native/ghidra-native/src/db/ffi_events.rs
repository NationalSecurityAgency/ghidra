//! G6 (A13 + A12): the `gn_event_*` C ABI — the row-level event queue of one
//! buffer manager.
//!
//! The queue lives on the `gn_handle bm` that G2 transactions already use
//! (design §1.3), so one manager's events survive across every table handle it
//! opened and are read through the same handle. Every export here is
//! append-only: no `gn_table_*` or `gn_txn_*` signature changes, and no
//! existing struct layout moves (design §1.4).
//!
//! `poll` is consuming and caller-owned: the caller allocates the buffer and
//! the library copies events into it, so no Rust-owned allocation escapes the
//! ABI. `visible_only` selects the listener's view (`1`) or every produced
//! event including the suppressed ones (`0`), which is the self-evidence view.

use std::panic::{catch_unwind, AssertUnwindSafe};

pub use super::events::GnCodeEventDetail;
use super::events::{
    is_valid_code_address, GnEvent, GnMemEventDetail, GN_EV_CODE_BLOCK_ADDED,
    GN_EV_CODE_RANGE_REMOVED, GN_EV_CODE_ROW_REPLACED, GN_EV_RESTORED,
};
use super::ffi_bmgr::{ffi_body, illegal, require_out, with_bm};
use crate::{set_err, GN_E_INTERNAL, GN_OK};

/// `GN_E_NO_SUCH_ELEMENT` (`ffi_version.rs:19` and siblings): the `seq` names
/// no queued event. Reused, not added: U7 adds no error code (design §4.3).
const GN_E_NO_SUCH_ELEMENT: i32 = -5;

/// Events queued on `bm`; `*out_count` is the number of them.
///
/// `visible_only != 0` counts only the dispatchable events. A NULL
/// `out_count` is `GN_E_ILLEGAL_ARG`, an unknown or closed manager is
/// `GN_E_BAD_HANDLE` / `GN_E_CLOSED` like every other `gn_bmgr` export.
#[no_mangle]
pub extern "C" fn gn_event_count(bm: u64, out_count: *mut i32, visible_only: u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_count) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.events.len(visible_only != 0))) {
            Ok(v) => {
                unsafe { *out_count = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Take up to `cap` events from the head of the queue, in production order.
///
/// `*out_len` is the number actually taken. `cap == 0` takes nothing and does
/// not read `dst`; a negative `cap` is `GN_E_ILLEGAL_ARG`, as is a NULL `dst`
/// with a positive `cap`. `visible_only != 0` returns only the dispatchable
/// events and leaves the suppressed ones queued — they are skipped, never
/// replayed and never dropped (design §3.2). The events stay ordered by `seq`,
/// which is assigned at the production point and never merged or reordered
/// (design §1.2).
#[no_mangle]
pub extern "C" fn gn_event_poll(
    bm: u64,
    dst: *mut GnEvent,
    cap: i32,
    out_len: *mut i32,
    visible_only: u8,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_len) {
            return c;
        }
        if cap < 0 {
            return illegal("cap must not be negative");
        }
        if cap > 0 && dst.is_null() {
            return illegal("null event buffer");
        }
        let taken = match with_bm(bm, |m| Ok(m.events.poll(cap as usize, visible_only != 0))) {
            Ok(v) => v,
            Err(c) => return c,
        };
        // The manager lock is already released: the copy into the caller's
        // buffer happens with no lock held.
        for (index, event) in taken.iter().enumerate() {
            unsafe { dst.add(index).write(*event) };
        }
        unsafe { *out_len = taken.len() as i32 };
        GN_OK
    })
}

/// Empty the queue. The sequence number, the transaction number and the
/// suppressed count stand, so a cleared manager still proves what came before.
#[no_mangle]
pub extern "C" fn gn_event_clear(bm: u64) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            m.events.clear();
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Switch dispatch on (`enabled != 0`) or off (`enabled == 0`).
///
/// This is the domain-object layer's `eventsEnabled`
/// (`DomainObjectAdapter.java:57`, `:322`): while off, every new event is still
/// enqueued and sequenced, but marked invisible. The switch from off to on
/// appends exactly one `GN_EV_RESTORED` (`DomainObjectAdapter.java:334-340`)
/// and replays nothing; setting the same state twice is not a transition.
/// Already-queued events keep the visibility they were produced with.
#[no_mangle]
pub extern "C" fn gn_events_set_enabled(bm: u64, enabled: u8) -> i32 {
    ffi_body!({
        match with_bm(bm, |m| {
            if m.events.set_enabled(enabled != 0) {
                m.record_event(GN_EV_RESTORED, 0, super::events::GN_EVENT_NO_KEY, 0);
            }
            Ok(())
        }) {
            Ok(()) => GN_OK,
            Err(c) => c,
        }
    })
}

/// Whether dispatch is on; `*out_enabled` is `1` or `0`.
#[no_mangle]
pub extern "C" fn gn_events_enabled(bm: u64, out_enabled: *mut u8) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_enabled) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.events.enabled())) {
            Ok(v) => {
                unsafe { *out_enabled = v as u8 };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Cumulative number of events produced while dispatch was off.
///
/// This is the engine's own evidence that suppression hid events rather than
/// losing them: the count only ever grows, and the events themselves are still
/// in the queue with `visible == 0`.
#[no_mangle]
pub extern "C" fn gn_event_suppressed_count(bm: u64, out_count: *mut i64) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out_count) {
            return c;
        }
        match with_bm(bm, |m| Ok(m.events.suppressed())) {
            Ok(v) => {
                unsafe { *out_count = v };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// LS-2 E1 (DA182): append one code-domain fact to the manager's queue.
///
/// The three exports below differ only in the event type they stamp; each
/// appends exactly one event, writes `*err = 0` on success and returns
/// `GN_OK`. On any refusal they return the reused error code and enqueue
/// nothing: NULL `err` is `-4`, an address that is neither
/// `GN_EVENT_NO_KEY` nor an LS-1 encoded address is `-4`, and handle errors
/// follow `with_bm` (`-100` bad, `-3` closed). The kernel only records the
/// fact: no table write, no cache change, no Java object is constructed.
fn commit_code_fact(
    bm: u64,
    kind: i32,
    table_num: i64,
    key: i64,
    addr1: i64,
    addr2: i64,
    flags: u64,
    err: *mut i32,
) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(err) {
            return c;
        }
        if !is_valid_code_address(addr1) || !is_valid_code_address(addr2) {
            return illegal("illegal code fact address");
        }
        let detail = GnCodeEventDetail {
            seq: 0, // stamped by the queue
            addr1,
            addr2,
            table_num,
            row_key: key,
            flags,
        };
        match with_bm(bm, |m| {
            Ok(m.record_code_event_detailed(kind, table_num, key, detail))
        }) {
            Ok(_) => {
                unsafe { *err = 0 };
                GN_OK
            }
            Err(c) => c,
        }
    })
}

/// Fact commit for `GN_EV_CODE_BLOCK_ADDED` (18).
#[no_mangle]
pub extern "C" fn gn_code_commit_block_added(
    bm: u64,
    table_num: i64,
    key: i64,
    addr1: i64,
    addr2: i64,
    flags: u64,
    err: *mut i32,
) -> i32 {
    commit_code_fact(
        bm,
        GN_EV_CODE_BLOCK_ADDED,
        table_num,
        key,
        addr1,
        addr2,
        flags,
        err,
    )
}

/// Fact commit for `GN_EV_CODE_RANGE_REMOVED` (19).
#[no_mangle]
pub extern "C" fn gn_code_commit_range_removed(
    bm: u64,
    table_num: i64,
    key: i64,
    addr1: i64,
    addr2: i64,
    flags: u64,
    err: *mut i32,
) -> i32 {
    commit_code_fact(
        bm,
        GN_EV_CODE_RANGE_REMOVED,
        table_num,
        key,
        addr1,
        addr2,
        flags,
        err,
    )
}

/// Fact commit for `GN_EV_CODE_ROW_REPLACED` (20).
#[no_mangle]
pub extern "C" fn gn_code_commit_row_replaced(
    bm: u64,
    table_num: i64,
    key: i64,
    addr1: i64,
    addr2: i64,
    flags: u64,
    err: *mut i32,
) -> i32 {
    commit_code_fact(
        bm,
        GN_EV_CODE_ROW_REPLACED,
        table_num,
        key,
        addr1,
        addr2,
        flags,
        err,
    )
}

/// LS-2 E1 (DA182): the full parameters of the code event with sequence `seq`.
///
/// Read-only, like [`gn_mem_event_detail`]: it never consumes the queue. An
/// event without a code detail (every 1–17 event), an unknown or cleared
/// `seq` all report `GN_E_NO_SUCH_ELEMENT` (-5); NULL or unaligned `out` is
/// `GN_E_ILLEGAL_ARG` (-4); handle errors follow the usual `with_bm` codes.
#[no_mangle]
pub extern "C" fn gn_code_event_detail(bm: u64, seq: i64, out: *mut GnCodeEventDetail) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        if out as usize % std::mem::align_of::<GnCodeEventDetail>() != 0 {
            return illegal("misaligned code event-detail out");
        }
        let detail = match with_bm(bm, |m| Ok(m.events.code_detail(seq))) {
            Ok(detail) => detail,
            Err(c) => return c,
        };
        match detail {
            Some(detail) => {
                // Safety: `out` was checked non-NULL and aligned; the caller
                // promised one writable `gn_code_event_detail`.
                unsafe { out.write(detail) };
                GN_OK
            }
            None => {
                set_err(
                    &format!("no code event detail for seq {seq}"),
                    GN_E_NO_SUCH_ELEMENT,
                );
                GN_E_NO_SUCH_ELEMENT
            }
        }
    })
}

/// U7 (A14/A15): the full parameters of the memory event with sequence `seq`.
///
/// Read-only: it never consumes the queue, so the shell can poll the
/// dispatchable events and then fetch each detail by `seq` (design §4.3). An
/// event that carries no detail — every G6 row event — is
/// `GN_E_NO_SUCH_ELEMENT`, the same code a `seq` that was never produced or
/// was cleared reports. `out` must be non-NULL and 8-byte aligned.
#[no_mangle]
pub extern "C" fn gn_mem_event_detail(bm: u64, seq: i64, out: *mut GnMemEventDetail) -> i32 {
    ffi_body!({
        if let Err(c) = require_out(out) {
            return c;
        }
        if out as usize % std::mem::align_of::<GnMemEventDetail>() != 0 {
            return illegal("misaligned event-detail out");
        }
        let detail = match with_bm(bm, |m| Ok(m.events.detail(seq))) {
            Ok(detail) => detail,
            Err(c) => return c,
        };
        match detail {
            Some(detail) => {
                // Safety: `out` was checked non-NULL and aligned; the caller
                // promised one writable `gn_mem_event_detail`.
                unsafe { out.write(detail) };
                GN_OK
            }
            None => {
                set_err(
                    &format!("no memory event detail for seq {seq}"),
                    GN_E_NO_SUCH_ELEMENT,
                );
                GN_E_NO_SUCH_ELEMENT
            }
        }
    })
}
