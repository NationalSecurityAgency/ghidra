//! G7 O1 evidence helper (not production code): reopen a field-key table in an
//! existing Java-written database and rewrite every key through
//! `gn_table_put_fieldkey`, so the saved file contains records written by the
//! Rust engine on the same root.  A same-key put must report `inserted = 0`
//! (update in place) and must not move the root.
//!
//! Usage:
//!   cargo run --offline --release --example g7_rewrite_fieldkeys -- \
//!       <db-in.gbf> <db-out.gbf> <root> <key-type-hex> [page-cap]
//!
//! Example:
//!   ... -- db.1.gbf db.rust.gbf 602 0x33
//!
//! The helper is deliberately a plain `examples/` binary: no dependencies and
//! no Cargo.toml change.

use std::ffi::CString;
use std::os::raw::c_char;

use ghidra_native::db::ffi_bmgr::{gn_bmgr_close, gn_bmgr_open, gn_bmgr_save};
use ghidra_native::db::ffi_table::{
    gn_table_close, gn_table_iter_close, gn_table_open, gn_table_put_fieldkey,
    gn_table_raw_iter_next_page, gn_table_raw_iter_open,
};

const GN_OK: i32 = 0;

fn last_error() -> String {
    unsafe { std::ffi::CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn check(rc: i32, what: &str) {
    assert_eq!(rc, GN_OK, "{what} failed: {rc}: {}", last_error());
}

/// Decode `[keyLen:u32be][key][bodyLen:i32be][body]` pages.
fn decode_page(bytes: &[u8], entries: i32) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    for _ in 0..entries.max(0) {
        let key_len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        let key = bytes[at..at + key_len].to_vec();
        at += key_len;
        let body_len = i32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()).max(0) as usize;
        at += 4;
        let body = bytes[at..at + body_len].to_vec();
        at += body_len;
        out.push((key, body));
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!(
            "usage: {} <db-in.gbf> <db-out.gbf> <root> <key-type-hex> [page-cap]",
            args[0]
        );
        std::process::exit(2);
    }
    let db_in = CString::new(args[1].as_str()).unwrap();
    let db_out = CString::new(args[2].as_str()).unwrap();
    let root: i32 = args[3].parse().expect("root must be an i32");
    let key_type_text = args[4].trim_start_matches("0x");
    let key_type = u8::from_str_radix(key_type_text, 16).expect("key type must be hex");
    let page_cap: i32 = args
        .get(5)
        .map(|value| value.parse().expect("page cap must be an i32"))
        .unwrap_or(8 * 1024 * 1024);

    let mut bm = 0u64;
    check(
        gn_bmgr_open(
            db_in.as_ptr() as *const c_char,
            1024,
            64 * 1024,
            10,
            &mut bm,
        ),
        "gn_bmgr_open",
    );

    let mut table = 0u64;
    check(
        gn_table_open(bm, root, key_type, 0, std::ptr::null(), 0, &mut table),
        "gn_table_open",
    );

    let mut cursor = 0u64;
    check(gn_table_raw_iter_open(table, &mut cursor), "raw_iter_open");
    let mut keys: Vec<Vec<u8>> = Vec::new();
    loop {
        let mut page = vec![0u8; page_cap as usize];
        let mut entries = 0i32;
        let mut bytes = 0i32;
        check(
            gn_table_raw_iter_next_page(
                cursor,
                0,
                page.as_mut_ptr(),
                page_cap,
                &mut entries,
                &mut bytes,
            ),
            "raw_iter_next_page",
        );
        if entries <= 0 {
            break;
        }
        keys.extend(
            decode_page(&page[..bytes as usize], entries)
                .into_iter()
                .map(|(key, _body)| key),
        );
    }
    check(gn_table_iter_close(cursor), "iter_close");
    println!(
        "READ root={root} key_type=0x{key_type:02x} count={}",
        keys.len()
    );

    let mut current_root = root;
    let mut updates = 0usize;
    for key in &keys {
        let mut out_root = -1i32;
        let mut inserted = 0u8;
        check(
            gn_table_put_fieldkey(
                table,
                key.as_ptr(),
                key.len() as i32,
                std::ptr::null(),
                0,
                &mut out_root,
                &mut inserted,
            ),
            "gn_table_put_fieldkey",
        );
        assert_eq!(inserted, 0, "same-key put must update, not insert");
        if out_root != current_root {
            panic!("root moved during update: {current_root} -> {out_root}");
        }
        current_root = out_root;
        updates += 1;
    }
    println!("UPDATED root={current_root} updates={updates} inserted=0");
    check(gn_table_close(table), "gn_table_close");

    check(
        gn_bmgr_save(bm, db_out.as_ptr() as *const c_char, std::ptr::null()),
        "gn_bmgr_save",
    );
    check(gn_bmgr_close(bm), "gn_bmgr_close");
    println!("SAVED {}", args[2]);
}
