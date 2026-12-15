//! T1 LS-1 D6: `getKey` key-order observable surface, exercised through the
//! committed `gn_addr_map_*` C ABI. The snapshot blob is the documented AMAP
//! v1 wire format; no new export and no kernel change is used.
//!
//! §7(4) asks what a product script can observe about `getKey` ordering. The
//! answer pinned here is the *value-level* surface: encode keys, key-range
//! pairs and decode round-trips. Script-visible call order / cache side effects
//! are not exposed by this ABI and remain registered as a residual gap.

use ghidra_native::db::address_map::{
    DESC_FLAG_MEMORY, KIND_REGISTER, KIND_RELOCATABLE, KIND_STACK,
};
use ghidra_native::db::ffi_address_map::{
    gn_addr_map_close, gn_addr_map_decode, gn_addr_map_encode, gn_addr_map_encode_absolute,
    gn_addr_map_key_range, gn_addr_map_open, STATUS_INVALID, STATUS_NEED_CREATE, STATUS_OK,
};

const GN_OK: i32 = 0;
const GN_E_BUFFER_TOO_SMALL: i32 = -9;
const GN_E_ILLEGAL_ARG: i32 = -4;
const TYPE_RAM: i32 = 1;
const TYPE_REGISTER: i32 = 4;
const TYPE_STACK: i32 = 5;

/// AMAP v1: 48B header, two 32B space records, two 16B bases. Space 0 is a
/// 64-bit unsigned RAM space (min 0, max -1 as u64 bits); space 1 is register;
/// space 2 is signed 32-bit stack. Bases 0 and 1 are in space 0 at 0 and
/// 0x1_0000_0000, which is where the key-index boundary shows up.
fn snapshot_blob() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"AMAP");
    b.extend_from_slice(&1u32.to_le_bytes()); // version
    b.extend_from_slice(&0i64.to_le_bytes()); // base_image_offset
    b.extend_from_slice(&0i32.to_le_bytes()); // default rank (RAM)
    b.extend_from_slice(&2i32.to_le_bytes()); // stack rank
    b.extend_from_slice(&(-(1i64 << 31)).to_le_bytes()); // stack min
    b.extend_from_slice(&i64::from(i32::MAX).to_le_bytes()); // stack max (i64)
    b.extend_from_slice(&3u32.to_le_bytes()); // space count
    b.extend_from_slice(&2u32.to_le_bytes()); // base count

    // (rank, type, flags, size_bits, max_offset, min_offset)
    for (rank, type_, flags, bits, max, min) in [
        (0i32, TYPE_RAM, 0u32, 64i32, -1i64, 0i64),
        (1, TYPE_REGISTER, 0, 32, 0xffff_ffff, 0),
        (2, TYPE_STACK, 1, 32, i32::MAX as i64, -(1i64 << 31)),
    ] {
        b.extend_from_slice(&rank.to_le_bytes());
        b.extend_from_slice(&type_.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&bits.to_le_bytes());
        b.extend_from_slice(&max.to_le_bytes());
        b.extend_from_slice(&min.to_le_bytes());
    }
    // (rank, flags, offset): two RAM bases.
    for (rank, offset) in [(0i32, 0i64), (0, 0x1_0000_0000i64)] {
        b.extend_from_slice(&rank.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
    }
    b
}

fn open_map() -> u64 {
    let blob = snapshot_blob();
    let mut handle = 0u64;
    assert_eq!(
        gn_addr_map_open(blob.as_ptr(), blob.len() as u32, &mut handle),
        GN_OK
    );
    handle
}

fn encode(handle: u64, rank: i32, type_: i32, offset: i64, flags: u32, op: i32) -> (i32, i64, i32) {
    let mut key = 0i64;
    let mut status = -1i32;
    let rc = gn_addr_map_encode(
        handle,
        rank,
        type_,
        offset,
        flags,
        0,
        op,
        &mut key,
        &mut status,
    );
    (rc, key, status)
}

fn key_range(
    handle: u64,
    rank: i32,
    type_: i32,
    from: i64,
    to: i64,
    flags: u32,
    absolute: u8,
    out: &mut [i64],
) -> (i32, u32) {
    let mut count = 0u32;
    let rc = gn_addr_map_key_range(
        handle,
        rank,
        type_,
        from,
        flags,
        0,
        rank,
        type_,
        to,
        flags,
        0,
        absolute,
        out.as_mut_ptr(),
        out.len() as u32,
        &mut count,
    );
    (rc, count)
}

/// RAM getKey keys are strictly increasing across a base boundary, including
/// the near-top signed-bit-pattern offsets of a 64-bit space. Script-visible
/// comparison of two keys therefore agrees with address order here.
#[test]
fn d6_get_key_ram_keys_are_monotone_across_base_boundary() {
    let h = open_map();
    let offsets = [0i64, 0x100, 0xffff_ffff, 0x1_0000_0000, 0x1_0000_0010];
    let mut keys = Vec::new();
    for off in offsets {
        let (rc, key, status) = encode(h, 0, TYPE_RAM, off, DESC_FLAG_MEMORY, 1);
        assert_eq!((rc, status), (GN_OK, STATUS_OK));
        keys.push(key);
    }
    assert_eq!(
        keys,
        vec![
            0x2000_0000_0000_0000i64,
            0x2000_0000_0000_0100,
            0x2000_0000_ffff_ffff,
            0x2000_0001_0000_0000,
            0x2000_0001_0000_0010,
        ]
    );
    for w in keys.windows(2) {
        assert!(w[0] < w[1], "keys must follow address order across bases");
    }
    assert_eq!(gn_addr_map_close(h), GN_OK);
}

/// The same RAM range spanning both bases produces two ordered key pairs. The
/// probe/small-buffer convention is part of the observable surface and is
/// pinned here as well.
#[test]
fn d6_get_key_range_pairs_span_bases_in_order() {
    let h = open_map();
    let mut out = [0i64; 4];
    let (rc, count) = key_range(
        h,
        0,
        TYPE_RAM,
        0xffff_fff0,
        0x1_0000_0010,
        DESC_FLAG_MEMORY,
        0,
        &mut out,
    );
    assert_eq!((rc, count), (GN_OK, 2));
    assert_eq!(
        out,
        [
            0x2000_0000_ffff_fff0i64,
            0x2000_0000_ffff_ffff,
            0x2000_0001_0000_0000,
            0x2000_0001_0000_0010,
        ]
    );
    assert!(out[0] < out[1] && out[1] < out[2] && out[2] < out[3]);

    let mut count_probe = 99u32;
    assert_eq!(
        gn_addr_map_key_range(
            h,
            0,
            TYPE_RAM,
            0,
            DESC_FLAG_MEMORY,
            0,
            0,
            TYPE_RAM,
            0xffff_ffff,
            DESC_FLAG_MEMORY,
            0,
            0,
            std::ptr::null_mut(),
            0,
            &mut count_probe,
        ),
        GN_OK
    );
    assert_eq!(count_probe, 1, "out_count counts pairs, not i64 slots");

    let mut short = [0i64; 1];
    let mut short_count = 0u32;
    assert_eq!(
        gn_addr_map_key_range(
            h,
            0,
            TYPE_RAM,
            0,
            DESC_FLAG_MEMORY,
            0,
            0,
            TYPE_RAM,
            0xffff_ffff,
            DESC_FLAG_MEMORY,
            0,
            0,
            short.as_mut_ptr(),
            1,
            &mut short_count,
        ),
        GN_E_BUFFER_TOO_SMALL
    );
    assert_eq!(short_count, 1);
    assert_eq!(gn_addr_map_close(h), GN_OK);
}

/// Register and stack keys have different tags. Stack -1 encodes to a *larger*
/// i64 key than stack 0 because the 32-bit offset is bit-masked, not signed,
/// before the type tag is applied. That is the observable getKey ordering a
/// script would see, even though the decoded address order is reversed.
#[test]
fn d6_get_key_register_and_stack_tags_and_decode_round_trip() {
    let h = open_map();
    let (rc, reg, status) = encode(h, 1, TYPE_REGISTER, 10, 0, 1);
    assert_eq!((rc, status), (GN_OK, STATUS_OK));
    assert_eq!(reg, 0x3000_0000_0000_000ai64);

    let (rc, stack_zero, status) = encode(h, 2, TYPE_STACK, 0, 0, 1);
    assert_eq!((rc, status), (GN_OK, STATUS_OK));
    let (rc, stack_minus_one, status) = encode(h, 2, TYPE_STACK, -1, 0, 1);
    assert_eq!((rc, status), (GN_OK, STATUS_OK));
    assert_eq!(stack_zero, 0x4000_0000_0000_0000i64);
    assert_eq!(stack_minus_one, 0x4000_0000_ffff_ffffi64);
    assert!(
        stack_minus_one > stack_zero,
        "stack key order is not address order"
    );

    let mut offset = 0i64;
    let mut kind = 0i32;
    let mut base_index = 0i32;
    let mut namespace = 0i64;
    let mut flags = 0u32;
    assert_eq!(
        gn_addr_map_decode(
            h,
            stack_minus_one,
            &mut offset,
            &mut kind,
            &mut base_index,
            &mut namespace,
            &mut flags,
        ),
        GN_OK
    );
    assert_eq!(kind, KIND_STACK);
    assert_eq!(offset, -1, "decode restores the signed stack offset");
    assert_eq!(base_index, -1);

    // A non-memory address type's key range is one raw pair, not the
    // memory-base range walk.
    let mut out = [0i64; 2];
    let (rc, count) = key_range(h, 1, TYPE_REGISTER, 0, 0x20, 0, 0, &mut out);
    assert_eq!((rc, count), (GN_OK, 1));
    assert_eq!(out, [0x3000_0000_0000_0000i64, 0x3000_0000_0000_0020]);
    assert_eq!(gn_addr_map_close(h), GN_OK);

    let _ = (KIND_RELOCATABLE, KIND_REGISTER);
}

/// MATCH on an unmapped base is invalid; CREATE is a need-create signal. Both
/// are part of the key surface a script can observe via encode status.
#[test]
fn d6_get_key_match_and_create_statuses() {
    let h = open_map();
    let (rc, key, status) = encode(h, 0, TYPE_RAM, 0x2_0000_0000, DESC_FLAG_MEMORY, 1);
    assert_eq!((rc, status), (GN_OK, STATUS_INVALID));
    assert_eq!(key, -1);
    let (rc, key, status) = encode(h, 0, TYPE_RAM, 0x2_0000_0000, DESC_FLAG_MEMORY, 0);
    assert_eq!((rc, status), (GN_OK, STATUS_NEED_CREATE));
    assert_eq!(key, 0);

    // Absolute encoding shares the same key order for RAM; the stack tag is
    // identical to the relative path.
    let mut key = 0i64;
    let mut status = -1i32;
    assert_eq!(
        gn_addr_map_encode_absolute(h, 2, TYPE_STACK, 10, 0, 0, 1, &mut key, &mut status,),
        GN_OK
    );
    assert_eq!((status, key), (STATUS_OK, 0x4000_0000_0000_000ai64));

    let mut count = 0u32;
    assert_eq!(
        gn_addr_map_key_range(
            h,
            0,
            TYPE_RAM,
            0,
            DESC_FLAG_MEMORY,
            0,
            0,
            TYPE_RAM,
            0xffff_ffff,
            DESC_FLAG_MEMORY,
            0,
            2,
            std::ptr::null_mut(),
            0,
            &mut count,
        ),
        GN_E_ILLEGAL_ARG
    );
    assert_eq!(gn_addr_map_close(h), GN_OK);
}
