//! T1 LS-1 C5e D6: native mapped reads on the real C5e corpus `.gbf`, no JVM.
//!
//! The C5c/C5d suites build the memory image by hand. This test closes the
//! remaining O2 evidence leg: every block, sub-block and mapped-source fact is
//! read out of the corpus database (`db.1.gbf`) by the kernel's own table
//! reader (`db::native_reader::Database`), then registered through the same
//! ABI the Java shell calls (`gn_mem_attach` / `gn_mem_set_block_addr` /
//! `gn_mem_set_addr_index` / `gn_mem_mapped_register`), and the bytes are read
//! through `gn_mem_mapped_get` for each `C5E_*` block at the addresses the
//! schema oracle used.
//!
//! Mapping from persisted rows to the ABI inputs (mirrors
//! `MemoryBlockDB.buildNativeImage` / `pushNativeMappedSubs`, read-only source):
//!
//! * `Memory Blocks.startKey` and `Sub Memory Blocks.data2` are
//!   AddressMapDB RELOCATABLE keys: `(2 << 60) | (baseIndex << 32) | offset`.
//!   The database's `ADDRESS MAP` holds the single `ram` base (segment 0,
//!   base offset 0 -> baseIndex 0), so the address offset is the low 32 bits.
//! * `Sub Memory Blocks` row -> `GnMemSub`: Buffer (type 2) names chain
//!   `data1`; mapped sub-blocks (types 0/1) carry chain `-1` like the shell's
//!   default `getNativeChainId()`. The FileBytes `ram` block is indexed but not
//!   attached: no mapped source in this corpus resolves into its 0x0..0x40
//!   range, and its layer windows (`File Bytes` original/layered chain ids)
//!   are not part of the mapped read path.
//! * mapped sub-block -> `GnMemMappedSub`: byte-mapped uses `sub_length` in
//!   bytes and `mapping_scheme = data1`; bit-mapped uses `sub_length` and
//!   `length_bits` both equal to the row length, as `pushNativeMappedSubs`
//!   passes for a `BitMappedSubMemoryBlock` (its length is a bit count).
//!
//! The expected bytes are copied verbatim from
//! `docs/programdb/evidence/rust-core/ls1/C5e/schema.json` (`javaReads`), which
//! is the Java oracle's `Memory.getBytes` result on the same corpus.
//!
//! The corpus is not copied into the tree. The test looks for the path in
//! `GHIDRA_C5E_GBF`, then for the checked-in evidence copy relative to the
//! workspace root, and skips (printing `SKIP: ...`) when neither exists.
//! Keeping the binary out of `tests/` avoids a second source of truth for a
//! 425984-byte fixture whose hash is pinned by the evidence README.

#![allow(unused_unsafe)]

use ghidra_native::db::ffi_mem::{gn_mem_attach, gn_mem_set_block_addr, GnMemSub};
use ghidra_native::db::mem_addr_index::{gn_mem_set_addr_index, GnMemBlockDesc};
use ghidra_native::db::mem_mapped::{gn_mem_mapped_get, gn_mem_mapped_register, GnMemMappedSub};
use ghidra_native::db::native_reader::{decode_columns, Database, TableMeta};
use std::ffi::CStr;
use std::path::PathBuf;

const GN_OK: i32 = 0;

/// The corpus program's address space. The `.gbf` rows carry no space id;
/// Ghidra's default RAM space is id 1, the value the C5c harness uses.
const SPACE_RAM: u32 = 1;

/// `mem_mapped.rs` error codes (frozen).
const MAPPED_CYCLE: i64 = -21;
const MAPPED_OVERFLOW: i64 = -23;

/// `db::mem::SubKind` wire values.
const KIND_BIT_MAPPED: i32 = 0;
const KIND_BYTE_MAPPED: i32 = 1;
const KIND_BUFFER: i32 = 2;
const KIND_FILE_BYTES: i32 = 4;

/// `GnMemBlockDesc.flags` bits (U2): bit0 = mapped, bit1 = initialized.
const INDEX_FLAG_MAPPED: u32 = 0x1;
const INDEX_FLAG_INITIALIZED: u32 = 0x2;

/// `AddressMapDB.RELOCATABLE_ADDR_TYPE_LONG` is type 2 in the top nibble.
const RELOCATABLE_TYPE: u64 = 2;
/// `AddressMapDB.ADDR_OFFSET_SIZE`.
const ADDR_OFFSET_SIZE: u32 = 32;

/// Oracle bytes for `C5E_BM_1_1` (1:1-like, enc 129): `schema.json` `javaReads`.
const ORACLE_BM_1_1: &[u8] = &[
    1, 8, 15, 22, 29, 36, 43, 50, 57, 64, 71, 78, 85, 92, 99, 106, 113, 120, 127, 134, 141, 148,
    155, 162, 169, 176, 183, 190, 197, 204, 211, 218, 225, 232, 239, 246, 253, 4, 11, 18, 25, 32,
    39, 46, 53, 60, 67, 74, 81, 88, 95, 102, 109, 116, 123, 130, 137, 144, 151, 158, 165, 172, 179,
    186,
];
/// Oracle bytes for `C5E_BM_1_2` (1:2).
const ORACLE_BM_1_2: &[u8] = &[
    1, 15, 29, 43, 57, 71, 85, 99, 113, 127, 141, 155, 169, 183, 197, 211, 225, 239, 253, 11, 25,
    39, 53, 67, 81, 95, 109, 123, 137, 151, 165, 179,
];
/// Oracle bytes for `C5E_BM_2_4` (2:4).
const ORACLE_BM_2_4: &[u8] = &[
    1, 8, 29, 36, 57, 64, 85, 92, 113, 120, 141, 148, 169, 176, 197, 204, 225, 232, 253, 4, 25, 32,
    53, 60, 81, 88, 109, 116, 137, 144, 165, 172,
];
/// Oracle bytes for `C5E_BM_127_127` (127:127, equals 1:1).
const ORACLE_BM_127_127: &[u8] = ORACLE_BM_1_1;
/// Oracle bytes for `C5E_BIT`: one view byte per source bit, LSB first.
const ORACLE_BIT: &[u8] = &[1, 0, 0, 0, 0, 0, 0, 1];

#[derive(Debug)]
struct BlockRow {
    key: i32,
    name: String,
    start_key: i64,
    length: i64,
}

#[derive(Debug)]
struct SubRow {
    parent: i32,
    sub_type: i32,
    length: i64,
    start_offset: i64,
    data1: i64,
    data2: i64,
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(ghidra_native::gn_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn find_meta<'a>(metas: &'a [TableMeta], name: &str) -> &'a TableMeta {
    metas
        .iter()
        .find(|m| m.label() == name)
        .unwrap_or_else(|| panic!("the master table has no {name} table"))
}

fn column<'a>(cols: &'a [Option<&'a [u8]>], index: usize) -> &'a [u8] {
    cols.get(index)
        .copied()
        .flatten()
        .unwrap_or_else(|| panic!("column {index} is null"))
}

fn as_u8(bytes: &[u8]) -> u8 {
    assert_eq!(bytes.len(), 1, "byte column width");
    bytes[0]
}

fn as_i32(bytes: &[u8]) -> i32 {
    i32::from_be_bytes(bytes.try_into().expect("int column width is 4"))
}

fn as_i64(bytes: &[u8]) -> i64 {
    i64::from_be_bytes(bytes.try_into().expect("long column width is 8"))
}

fn as_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decode a persisted AddressMapDB RELOCATABLE key to its space offset.
/// The C5e database's `ADDRESS MAP` has one base (`ram`, segment 0 at offset
/// 0), so every key must name base index 0 and the offset is the low 32 bits.
fn decode_relocatable_key(key: i64, what: &str) -> i64 {
    assert!(key >= 0, "{what}: address key {key:#x} is negative");
    let bits = key as u64;
    let addr_type = bits >> 60;
    assert_eq!(
        addr_type, RELOCATABLE_TYPE,
        "{what}: address key {key:#x} has type nibble {addr_type}, expected {RELOCATABLE_TYPE}"
    );
    let base_index = (bits >> ADDR_OFFSET_SIZE) & 0x0fff_ffff;
    assert_eq!(
        base_index, 0,
        "{what}: address key {key:#x} names base index {base_index}, but the Address Map has one base at offset 0"
    );
    (bits & 0xffff_ffff) as i64
}

/// Resolve the corpus path: explicit environment override first, then the
/// evidence copy under `docs/`. Returns `None` (skip) when neither exists.
fn locate_gbf() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("GHIDRA_C5E_GBF") {
        if !value.is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    let default = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../docs/programdb/evidence/rust-core/ls1/C5e/project/c5e-mapped.rep/idata/00/~00000000.db/db.1.gbf",
    );
    default.is_file().then_some(default)
}

/// `MemoryBlockDB.buildNativeImage` for a one-sub-block block: attach the
/// image, then push the block's address facts (`pushNativeProjectionKeys`).
fn attach_image(
    bm: u64,
    block: &BlockRow,
    space_id: u32,
    base: i64,
    kind: u32,
    chain_id: i32,
    sub: &SubRow,
) {
    assert_eq!(
        sub.start_offset, 0,
        "{}: sub-block starts at {}",
        block.name, sub.start_offset
    );
    let image = [GnMemSub {
        kind,
        chain_id,
        byte_len: sub.length,
        block_offset: sub.start_offset as u64,
        chain_base: 0,
    }];
    let rc = unsafe { gn_mem_attach(bm, block.key, image.as_ptr(), image.len() as i32) };
    assert_eq!(
        rc,
        GN_OK,
        "gn_mem_attach({}) failed with {rc}: {}",
        block.name,
        last_error()
    );
    // The shell passes the block's read/write/execute bits; `perm` is not
    // consulted by `gn_mem_mapped_get`, so the C5c harness's 5 stands in here.
    let rc = unsafe { gn_mem_set_block_addr(bm, block.key, space_id, base, 5) };
    assert_eq!(
        rc,
        GN_OK,
        "gn_mem_set_block_addr({}) failed with {rc}: {}",
        block.name,
        last_error()
    );
}

fn read_mapped(bm: u64, block_id: i32, len: usize) -> (i64, Vec<u8>) {
    let mut out = vec![0u8; len];
    let rc = unsafe { gn_mem_mapped_get(bm, block_id, 0, out.as_mut_ptr(), len as i64) };
    (rc, out)
}

#[test]
fn c5e_real_gbf_mapped_reads_match_java_oracle() {
    let path = match locate_gbf() {
        Some(path) => path,
        None => {
            eprintln!(
                "SKIP: the C5e real .gbf is not available; set GHIDRA_C5E_GBF to db.1.gbf (or check out the evidence corpus)"
            );
            return;
        }
    };
    let gbf_len = std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .len();
    println!("corpus: {} ({} bytes)", path.display(), gbf_len);

    // The kernel's own table reader opens the real database file. The memory
    // view must use this same buffer-manager handle: `gn_mem_attach` only
    // serves chains the handle owns.
    let db = Database::open(&path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let bm = db.bmgr();
    let metas = db
        .master()
        .unwrap_or_else(|e| panic!("read master table: {e}"));

    // --- Memory Blocks -------------------------------------------------
    let mem_meta = find_meta(&metas, "Memory Blocks");
    let mut blocks = Vec::new();
    for (key, body) in db
        .rows(mem_meta)
        .unwrap_or_else(|e| panic!("read Memory Blocks: {e}"))
    {
        let cols = decode_columns(&body, mem_meta)
            .unwrap_or_else(|e| panic!("decode Memory Blocks row {key}: {e}"));
        blocks.push(BlockRow {
            key: key as i32,
            name: as_string(column(&cols, 0)),
            start_key: as_i64(column(&cols, 4)),
            length: as_i64(column(&cols, 5)),
        });
    }
    assert_eq!(
        blocks.len(),
        11,
        "the C5e corpus has 11 Memory Blocks rows (ram + 10 C5E blocks)"
    );

    // --- Sub Memory Blocks ---------------------------------------------
    let sub_meta = find_meta(&metas, "Sub Memory Blocks");
    let mut subs = Vec::new();
    for (key, body) in db
        .rows(sub_meta)
        .unwrap_or_else(|e| panic!("read Sub Memory Blocks: {e}"))
    {
        let cols = decode_columns(&body, sub_meta)
            .unwrap_or_else(|e| panic!("decode Sub Memory Blocks row {key}: {e}"));
        subs.push(SubRow {
            parent: as_i64(column(&cols, 0)) as i32,
            sub_type: as_u8(column(&cols, 1)) as i32,
            length: as_i64(column(&cols, 2)),
            start_offset: as_i64(column(&cols, 3)),
            data1: as_i32(column(&cols, 4)) as i64,
            data2: as_i64(column(&cols, 5)),
        });
    }
    assert_eq!(
        subs.len(),
        11,
        "the C5e corpus has 11 Sub Memory Blocks rows"
    );

    // --- ADDRESS MAP ----------------------------------------------------
    let addr_meta = find_meta(&metas, "ADDRESS MAP");
    let mut addr_rows = Vec::new();
    for (key, body) in db
        .rows(addr_meta)
        .unwrap_or_else(|e| panic!("read ADDRESS MAP: {e}"))
    {
        let cols = decode_columns(&body, addr_meta)
            .unwrap_or_else(|e| panic!("decode ADDRESS MAP row {key}: {e}"));
        addr_rows.push((
            as_string(column(&cols, 0)),
            as_i32(column(&cols, 1)),
            as_u8(column(&cols, 2)),
        ));
    }
    assert_eq!(addr_rows.len(), 1, "the C5e corpus has one Address Map row");
    let (space_name, segment, deleted) = &addr_rows[0];
    assert_eq!(space_name, "ram", "Address Map row names the ram space");
    assert_eq!(*segment, 0, "the ram base segment is at offset 0");
    assert_eq!(*deleted, 0, "the ram base segment is not deleted");

    let single_sub = |block_key: i32| -> &SubRow {
        let mut found = subs.iter().filter(|s| s.parent == block_key);
        let first = found
            .next()
            .unwrap_or_else(|| panic!("Memory Block {block_key} has no sub-block row"));
        assert!(
            found.next().is_none(),
            "Memory Block {block_key} has more than one sub-block; this corpus expects one"
        );
        first
    };

    // --- corpus fixture facts (same values as schema.json) -------------
    // name, base offset, length, sub type, data1 (scheme / chain id), source offset
    let expected: &[(&str, i64, i64, i32, i64, i64)] = &[
        ("C5E_SRC", 0x1000, 0x100, KIND_BUFFER, 23, 0),
        ("C5E_BM_1_1", 0x2000, 0x40, KIND_BYTE_MAPPED, 129, 0x1000),
        ("C5E_BM_1_2", 0x2040, 0x20, KIND_BYTE_MAPPED, 130, 0x1000),
        ("C5E_BM_2_4", 0x2080, 0x20, KIND_BYTE_MAPPED, 260, 0x1000),
        (
            "C5E_BM_127_127",
            0x20c0,
            0x40,
            KIND_BYTE_MAPPED,
            16383,
            0x1000,
        ),
        ("C5E_BIT", 0x2100, 8, KIND_BIT_MAPPED, 0, 0x1080),
        ("C5E_SELF", 0x2200, 0x20, KIND_BYTE_MAPPED, 0, 0x2200),
        ("C5E_NOSRC", 0x2300, 0x20, KIND_BYTE_MAPPED, 0, 0x3000),
        ("C5E_MUT_A", 0x2400, 0x20, KIND_BYTE_MAPPED, 0, 0x2420),
        ("C5E_MUT_B", 0x2420, 0x20, KIND_BYTE_MAPPED, 0, 0x2400),
    ];
    for &(name, base, length, sub_type, data1, source) in expected {
        let block = blocks
            .iter()
            .find(|b| b.name == name)
            .unwrap_or_else(|| panic!("the corpus has no Memory Block named {name}"));
        let got_base = decode_relocatable_key(block.start_key, name);
        assert_eq!(got_base, base, "{name}: startKey decodes to {got_base:#x}");
        assert_eq!(block.length, length, "{name}: length");
        let sub = single_sub(block.key);
        assert_eq!(sub.sub_type, sub_type, "{name}: sub-block type");
        assert_eq!(sub.length, length, "{name}: sub-block length");
        assert_eq!(sub.start_offset, 0, "{name}: sub-block start offset");
        assert_eq!(sub.data1, data1, "{name}: data1");
        if sub_type == KIND_BIT_MAPPED || sub_type == KIND_BYTE_MAPPED {
            let got_source = decode_relocatable_key(sub.data2, name);
            assert_eq!(
                got_source, source,
                "{name}: data2 decodes to {got_source:#x}"
            );
        }
    }
    let ram = blocks
        .iter()
        .find(|b| b.name == "ram")
        .expect("the corpus has the importer's ram block");
    assert_eq!(decode_relocatable_key(ram.start_key, "ram"), 0);
    assert_eq!(ram.length, 0x40, "ram block length");
    assert_eq!(
        single_sub(ram.key).sub_type,
        KIND_FILE_BYTES,
        "ram block sub type"
    );

    // --- register the shell's inputs on the real buffer-manager handle ---
    let mut index: Vec<GnMemBlockDesc> = Vec::new();
    for block in &blocks {
        let sub = single_sub(block.key);
        let base = decode_relocatable_key(block.start_key, &block.name);
        let mapped = sub.sub_type == KIND_BIT_MAPPED || sub.sub_type == KIND_BYTE_MAPPED;
        index.push(GnMemBlockDesc {
            block_id: block.key,
            space_id: SPACE_RAM,
            base_offset: base,
            length: block.length as u64,
            perm: 5,
            flags: if mapped {
                INDEX_FLAG_MAPPED
            } else {
                INDEX_FLAG_INITIALIZED
            },
        });
        match sub.sub_type {
            KIND_BIT_MAPPED => {
                attach_image(bm, block, SPACE_RAM, base, KIND_BIT_MAPPED as u32, -1, sub)
            }
            KIND_BYTE_MAPPED => {
                attach_image(bm, block, SPACE_RAM, base, KIND_BYTE_MAPPED as u32, -1, sub)
            }
            KIND_BUFFER => attach_image(
                bm,
                block,
                SPACE_RAM,
                base,
                KIND_BUFFER as u32,
                sub.data1 as i32,
                sub,
            ),
            KIND_FILE_BYTES => {
                // `ram` is the importer's File Bytes block. Its image would be
                // the File Bytes layer windows (kind 4/6, from the `File Bytes`
                // row); no mapped source in this corpus resolves into it, so it
                // stays in the address index but has no attached image.
            }
            other => panic!("{}: unexpected sub-block type {other}", block.name),
        }
    }
    index.sort_by_key(|d| d.base_offset);
    let rc = gn_mem_set_addr_index(bm, index.as_ptr(), index.len() as u32, 0);
    assert_eq!(
        rc,
        GN_OK,
        "gn_mem_set_addr_index failed with {rc}: {}",
        last_error()
    );

    // `pushNativeMappedSubs`: one record per mapped sub-block, registered after
    // the image push (an attach drops the block's mapped records).
    let mut mapped_count = 0;
    for block in &blocks {
        let sub = single_sub(block.key);
        if sub.sub_type != KIND_BIT_MAPPED && sub.sub_type != KIND_BYTE_MAPPED {
            continue;
        }
        let source_base = decode_relocatable_key(sub.data2, &format!("{} source", block.name));
        let (kind, mapping_scheme, length_bits) = if sub.sub_type == KIND_BIT_MAPPED {
            // BitMappedSubMemoryBlock: data1 is unused, the row length is the
            // bit count, and the shell passes it as both sub_length and
            // length_bits.
            (KIND_BIT_MAPPED as u32, 0, sub.length)
        } else {
            (KIND_BYTE_MAPPED as u32, sub.data1 as u32, 0)
        };
        let record = GnMemMappedSub {
            kind,
            flags: 0,
            block_id: block.key,
            sub_index: 0,
            sub_offset: sub.start_offset,
            sub_length: sub.length,
            source_base,
            source_space_id: SPACE_RAM,
            mapping_scheme,
            length_bits,
            reserved: 0,
        };
        let rc = unsafe { gn_mem_mapped_register(bm, std::ptr::addr_of!(record), 1) };
        assert_eq!(
            rc,
            GN_OK,
            "gn_mem_mapped_register({}) failed with {rc}: {}",
            block.name,
            last_error()
        );
        mapped_count += 1;
    }
    assert_eq!(mapped_count, 9, "the corpus has nine mapped blocks");

    // --- reads: native vs the Java oracle recorded in schema.json --------
    let by_name = |name: &str| -> &BlockRow {
        blocks
            .iter()
            .find(|b| b.name == name)
            .unwrap_or_else(|| panic!("no block {name}"))
    };

    println!();
    println!("native gn_mem_mapped_get vs Java Memory.getBytes oracle (schema.json):");
    for (name, oracle) in [
        ("C5E_BM_1_1", ORACLE_BM_1_1),
        ("C5E_BM_1_2", ORACLE_BM_1_2),
        ("C5E_BM_2_4", ORACLE_BM_2_4),
        ("C5E_BM_127_127", ORACLE_BM_127_127),
        ("C5E_BIT", ORACLE_BIT),
    ] {
        let block = by_name(name);
        let (rc, native) = read_mapped(bm, block.key, oracle.len());
        assert_eq!(
            rc,
            oracle.len() as i64,
            "{name}: gn_mem_mapped_get returned {rc} ({}); oracle read {} bytes",
            last_error(),
            oracle.len()
        );
        assert_eq!(
            native.as_slice(),
            oracle,
            "{name}: native bytes differ from the Java oracle"
        );
        println!(
            "  {:<16} native={:>3} bytes MATCH oracle={:?}",
            name, rc, oracle
        );
    }

    // C5E_NOSRC: the source block does not exist. Java raises
    // MemoryAccessException; the kernel's mapped read reports the missing
    // source as -23 (standalone surface) with the same address in the message.
    for (name, expected_code, expected_fragment, oracle) in [
        (
            "C5E_NOSRC",
            MAPPED_OVERFLOW,
            "outside every source block",
            "MemoryAccessException: Unable to read bytes at ram:00003000",
        ),
        (
            "C5E_SELF",
            MAPPED_CYCLE,
            "cyclic",
            "(not read by the Java oracle; recursive mapped read)",
        ),
        (
            "C5E_MUT_A",
            MAPPED_CYCLE,
            "cyclic",
            "(not read by the Java oracle; recursive mapped read)",
        ),
        (
            "C5E_MUT_B",
            MAPPED_CYCLE,
            "cyclic",
            "(not read by the Java oracle; recursive mapped read)",
        ),
    ] {
        let block = by_name(name);
        let (rc, _) = read_mapped(bm, block.key, block.length as usize);
        let message = last_error();
        assert_eq!(
            rc, expected_code,
            "{name}: native returned {rc} ({message}), expected {expected_code}"
        );
        assert!(
            message.contains(expected_fragment),
            "{name}: native error {message:?} lacks {expected_fragment:?}"
        );
        println!(
            "  {:<16} native={:<3} {} | oracle={}",
            name, rc, message, oracle
        );
    }

    db.dispose();
}
