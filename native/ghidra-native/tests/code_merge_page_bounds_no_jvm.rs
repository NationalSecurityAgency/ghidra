//! LS-2 code-M3-6 (DA126) boundary regression over the C ABI, no JVM:
//! `gn_code_unit_merge_page` against the documented ordering rules —
//! empty streams, a three-way start tie, a single exhausted stream, and
//! clipping of both page bounds on all three streams.
//!
//! The expected sequences here are the ones `code::merge_starts` (the
//! materialized reference the FFI page is pinned against, `code.rs:1395-1410`)
//! produces for the same inputs.

#![allow(unused_unsafe)]

use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open};
use ghidra_native::db::ffi_code::{gn_code_unit_merge_page, GnCodeUnitRow};
use ghidra_native::db::ffi_mem::{
    gn_mem_attach, gn_mem_set_block_addr, gn_mem_set_span_keys, GnMemSpanKey, GnMemSub,
};
use ghidra_native::db::ffi_table::{gn_table_open, gn_table_put};

const RANK_INST: u8 = 0;
const RANK_DATA: u8 = 1;
const RANK_MEMORY: u8 = 2;
const RESUME_START: u8 = u8::MAX;

struct Fx {
    bm: u64,
    inst: u64,
    data: u64,
}

impl Fx {
    fn new() -> Self {
        let mut bm = 0u64;
        assert_eq!(
            gn_bmgr_open(std::ptr::null(), 1024, 64 * 1024 * 8, 10, &mut bm),
            0
        );
        let inst = open_table(bm, &[2, 0]); // Proto ID INT, Flags BYTE
        let data = open_table(bm, &[3]); // Data Type ID LONG
        Self { bm, inst, data }
    }

    fn put_inst(&self, key: i64, proto: i32, flags: u8) {
        let mut body = proto.to_be_bytes().to_vec();
        body.push(flags);
        put(self.inst, key, &body);
    }

    fn put_data(&self, key: i64, datatype: i64) {
        put(self.data, key, &datatype.to_be_bytes());
    }

    /// Attach one block whose initialized sub-blocks start at `keys`, all
    /// carrying permission bits `perm`.
    fn put_memory(&self, keys: &[i64], perm: u32) {
        let subs: Vec<GnMemSub> = keys
            .iter()
            .enumerate()
            .map(|(index, _)| GnMemSub {
                kind: 2, // Buffer, i.e. an initialized span
                chain_id: -1,
                byte_len: 20,
                block_offset: index as u64 * 20,
                chain_base: 0,
            })
            .collect();
        assert_eq!(
            unsafe { gn_mem_attach(self.bm, 1, subs.as_ptr(), subs.len() as i32) },
            0
        );
        assert_eq!(unsafe { gn_mem_set_block_addr(self.bm, 1, 0, 0, perm) }, 0);
        let spans: Vec<GnMemSpanKey> = keys
            .iter()
            .map(|key| GnMemSpanKey {
                key_lo: *key,
                key_hi: key + 19,
            })
            .collect();
        assert_eq!(
            unsafe { gn_mem_set_span_keys(self.bm, 1, spans.as_ptr(), spans.len() as u32) },
            0
        );
    }

    /// One page; `more` is the has-more flag and the resume pair is dropped.
    fn page(
        &self,
        lo: i64,
        hi: i64,
        resume_key: i64,
        resume_rank: u8,
        cap: i32,
    ) -> (Vec<(i64, u8, i64)>, u8) {
        let mut out = vec![
            GnCodeUnitRow {
                key: 0,
                ref_id: 0,
                kind: 0,
                flags: 0,
                _pad: [0; 6],
            };
            cap as usize
        ];
        let (mut count, mut more, mut next_key, mut next_rank) = (0i32, 0u8, 0i64, 0u8);
        let rc = unsafe {
            gn_code_unit_merge_page(
                self.inst,
                self.data,
                self.bm,
                lo,
                hi,
                resume_key,
                resume_rank,
                u64::MAX,
                out.as_mut_ptr(),
                cap,
                &mut count,
                &mut more,
                &mut next_key,
                &mut next_rank,
            )
        };
        assert_eq!(rc, 0);
        let rows = out[..count.max(0) as usize]
            .iter()
            .map(|row| (row.key, row.kind, row.ref_id))
            .collect();
        (rows, more)
    }

    /// Walk the whole range one row per page; the concatenation must equal
    /// what a single page returns (no row lost or replayed at a tie).
    fn walk(&self, lo: i64, hi: i64) -> Vec<(i64, u8, i64)> {
        let mut all = Vec::new();
        let (mut key, mut rank) = (lo, RESUME_START);
        loop {
            let (rows, more) = self.page(lo, hi, key, rank, 1);
            assert_eq!(rows.len(), 1, "cap=1 page must serve exactly one row");
            all.extend(rows.iter().copied());
            if more == 0 {
                return all;
            }
            key = rows[0].0;
            rank = rows[0].1;
            assert!(all.len() < 16, "the walk must terminate");
        }
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        gn_bmgr_close(self.bm);
    }
}

fn open_table(bm: u64, fields: &[u8]) -> u64 {
    let mut handle = 0u64;
    assert_eq!(
        gn_table_open(
            bm,
            -1,
            3,
            0,
            fields.as_ptr(),
            fields.len() as i32,
            &mut handle
        ),
        0
    );
    handle
}

fn put(table: u64, key: i64, body: &[u8]) {
    let (mut root, mut inserted) = (-1i32, 0u8);
    assert_eq!(
        gn_table_put(
            table,
            key,
            body.as_ptr(),
            body.len() as i32,
            &mut root,
            &mut inserted
        ),
        0
    );
}

#[test]
fn merge_page_empty_streams_yield_an_empty_page() {
    let fx = Fx::new();
    // bm == 0: no projection stream at all.
    let (rows, more) = fx.page(0, 200, 0, RESUME_START, 8);
    assert!(rows.is_empty(), "{rows:?}");
    assert_eq!(more, 0);
    // A resume position that already passed every stream is empty too, and
    // reports no progress.
    let (rows, more) = fx.page(0, 200, 1000, RANK_MEMORY, 8);
    assert!(rows.is_empty(), "{rows:?}");
    assert_eq!(more, 0);
}

#[test]
fn merge_page_orders_a_three_way_tie_instrument_data_memory() {
    let fx = Fx::new();
    fx.put_inst(100, 7, 0x40);
    fx.put_data(100, 55);
    fx.put_memory(&[100], 5);
    let (rows, more) = fx.page(0, 200, 0, RESUME_START, 8);
    assert_eq!(
        rows,
        [
            (100, RANK_INST, 7),
            (100, RANK_DATA, 55),
            (100, RANK_MEMORY, 5)
        ]
    );
    assert_eq!(more, 0);
    // The same rows served one per page: the resume pair must separate the
    // three rows that share key 100.
    assert_eq!(fx.walk(0, 200), rows);
}

#[test]
fn merge_page_survives_a_single_exhausted_stream() {
    let fx = Fx::new();
    fx.put_memory(&[110], 7);
    // No instructions at all.
    fx.put_data(100, 56);
    fx.put_data(130, 57);
    assert_eq!(
        fx.page(0, 200, 0, RESUME_START, 8).0,
        [
            (100, RANK_DATA, 56),
            (110, RANK_MEMORY, 7),
            (130, RANK_DATA, 57)
        ]
    );
    // No data at all, instruction and memory only.
    let fx = Fx::new();
    fx.put_inst(100, 7, 0x40);
    fx.put_memory(&[100], 5);
    assert_eq!(
        fx.page(0, 200, 0, RESUME_START, 8).0,
        [(100, RANK_INST, 7), (100, RANK_MEMORY, 5)]
    );
}

/// The regression this file was added for: the projection stream ignored the
/// lower page bound, so a resume position below `lo` surfaced a memory row
/// that starts before the page. `read_one` clamps the two table streams up to
/// `lo` (`table.rs:793`); the memory stream must clip the same way.
#[test]
fn merge_page_clips_every_stream_to_both_bounds() {
    let fx = Fx::new();
    fx.put_inst(100, 7, 0x40);
    fx.put_inst(130, 8, 0);
    fx.put_data(100, 55);
    fx.put_data(120, 56);
    fx.put_memory(&[80, 100, 164], 5);

    // Full range: every stream participates.
    assert_eq!(
        fx.page(0, 200, 0, RESUME_START, 16).0,
        [
            (80, RANK_MEMORY, 5),
            (100, RANK_INST, 7),
            (100, RANK_DATA, 55),
            (100, RANK_MEMORY, 5),
            (120, RANK_DATA, 56),
            (130, RANK_INST, 8),
            (164, RANK_MEMORY, 5),
        ]
    );
    // Lower bound drops the 80 memory row.
    let clipped = [
        (100, RANK_INST, 7),
        (100, RANK_DATA, 55),
        (100, RANK_MEMORY, 5),
        (120, RANK_DATA, 56),
        (130, RANK_INST, 8),
        (164, RANK_MEMORY, 5),
    ];
    assert_eq!(fx.page(100, 200, 0, RESUME_START, 16).0, clipped);
    // A resume key below `lo` is the same page: resume only ever moves the
    // scan forward, it never re-admits a row outside the bounds.
    assert_eq!(fx.page(100, 200, 50, RANK_INST, 16).0, clipped);
    // Resume below `lo` with the bounds cutting out a memory row mid-range.
    assert_eq!(
        fx.page(110, 130, 100, RANK_INST, 16).0,
        [(120, RANK_DATA, 56), (130, RANK_INST, 8)]
    );
    // Upper bound clips the projection and the tables alike.
    assert_eq!(
        fx.page(0, 99, 0, RESUME_START, 16).0,
        [(80, RANK_MEMORY, 5)]
    );
    // Bounds that hold no row at all.
    assert_eq!(
        fx.page(200, 200, 100, RANK_MEMORY, 16).0,
        [] as [(i64, u8, i64); 0]
    );
    // Resume after every row: no progress, no more.
    assert_eq!(fx.page(0, 200, 164, RANK_MEMORY, 16), (vec![], 0));
}

#[test]
fn merge_page_resume_equals_rank_at_the_same_key() {
    let fx = Fx::new();
    fx.put_inst(100, 7, 0x40);
    fx.put_inst(130, 8, 0);
    fx.put_data(100, 55);
    fx.put_data(120, 56);
    fx.put_memory(&[100, 164], 5);
    // After the data row at 100: the memory row at 100 must still surface.
    assert_eq!(
        fx.page(0, 200, 100, RANK_DATA, 16).0,
        [
            (100, RANK_MEMORY, 5),
            (120, RANK_DATA, 56),
            (130, RANK_INST, 8),
            (164, RANK_MEMORY, 5),
        ]
    );
    // After the memory row at 100 nothing else at 100 is left.
    assert_eq!(
        fx.page(0, 200, 100, RANK_MEMORY, 16).0,
        [
            (120, RANK_DATA, 56),
            (130, RANK_INST, 8),
            (164, RANK_MEMORY, 5),
        ]
    );
    // After the instruction row at 100 both the data and the memory row at
    // 100 remain, in rank order.
    assert_eq!(
        fx.page(0, 200, 100, RANK_INST, 16).0,
        [
            (100, RANK_DATA, 55),
            (100, RANK_MEMORY, 5),
            (120, RANK_DATA, 56),
            (130, RANK_INST, 8),
            (164, RANK_MEMORY, 5),
        ]
    );
}
