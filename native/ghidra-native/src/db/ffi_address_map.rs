//! `gn_addr_map_*` C ABI (UC-C1): the Rust half of `AddressMapDB`.
//!
//! Handles follow DA89: `(family<<56) | (slot<<32) | gen`, family `0x01`. A
//! handle owns one immutable [`Store`] snapshot; every state change (new base
//! address, image base move, language change) is a `reload` from the Java
//! shell, never a partial mutation. This mirrors the M1 shape of the other
//! units: Rust owns the mapping arithmetic, Java owns the `ADDRESS MAP` table
//! write. A token from another family, a stale generation or a closed slot is
//! `GN_E_BAD_HANDLE`; it never falls through to a live store.
//!
//! All buffers are caller-allocated. `gn_addr_map_key_range` uses the same
//! two-phase convention as the rest of the ABI: `out_pairs == NULL` (or a
//! capacity too small) writes only `*out_count` and copies nothing.
//!
//! Error codes: `GN_E_ILLEGAL_ARG` (-4) for bad arguments, `GN_E_BAD_HANDLE`
//! (-100) for a closed/unknown handle, `GN_E_ILLEGAL_STATE` (-7) for a key whose
//! type tag the Java decoder would reject, and `GN_E_INTERNAL` (-101) for a
//! panic. `gn_last_error()` carries the message.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use super::address_map::{AddrDesc, Store};
use crate::{set_err, GN_E_ILLEGAL_ARG, GN_E_INTERNAL, GN_OK};

const GN_E_ILLEGAL_STATE: i32 = -7;
const GN_E_BUFFER_TOO_SMALL: i32 = -9;
const GN_E_BAD_HANDLE: i32 = -100;
/// DA89 family tag for the address-map domain.
const FAMILY_ADDR_MAP: u64 = 0x01;

/// Logical results of `gn_addr_map_encode`, written to `out_status`.
pub const STATUS_OK: i32 = 0;
pub const STATUS_NEED_CREATE: i32 = 1;
pub const STATUS_INVALID: i32 = 2;
pub const STATUS_ILLEGAL_CLASS: i32 = 3;

/// One generation-tagged slot. DA89: new domains use
/// `(family<<56) | (slot<<32) | gen`; family 0x01 is this domain. A slot is
/// reused only after `gen` advances, so a stale token can never hit a new store.
struct Slot {
    gen: u32,
    store: Option<Store>,
}

static STORES: Mutex<Vec<Slot>> = Mutex::new(Vec::new());

fn make_handle(slot: usize, gen: u32) -> u64 {
    (FAMILY_ADDR_MAP << 56) | ((slot as u64) << 32) | gen as u64
}

fn parse_handle(handle: u64) -> Option<(usize, u32)> {
    if (handle >> 56) & 0xff != FAMILY_ADDR_MAP {
        return None;
    }
    // Bits 32-55 are the slot; bits 56-63 are the family.
    Some((((handle >> 32) & 0x00ff_ffff) as usize, handle as u32))
}

macro_rules! ffi_body {
    ($body:block) => {
        match catch_unwind(AssertUnwindSafe(|| $body)) {
            Ok(value) => value,
            Err(_) => {
                set_err("panic", GN_E_INTERNAL);
                GN_E_INTERNAL
            }
        }
    };
}

fn illegal(message: &str) -> i32 {
    set_err(message, GN_E_ILLEGAL_ARG);
    GN_E_ILLEGAL_ARG
}

fn bad_handle() -> i32 {
    set_err("bad address map handle", GN_E_BAD_HANDLE);
    GN_E_BAD_HANDLE
}

fn require_out<T>(pointer: *mut T) -> Result<*mut T, i32> {
    if pointer.is_null() {
        Err(illegal("null out pointer"))
    } else {
        Ok(pointer)
    }
}

fn live_count() -> usize {
    STORES
        .lock()
        .map(|guard| guard.iter().filter(|slot| slot.store.is_some()).count())
        .unwrap_or(0)
}

fn with_store<R>(handle: u64, body: impl FnOnce(&Store) -> R) -> Result<R, i32> {
    let (slot, gen) = match parse_handle(handle) {
        Some(parsed) => parsed,
        None => return Err(bad_handle()),
    };
    let guard = match STORES.lock() {
        Ok(guard) => guard,
        Err(_) => {
            set_err("address map registry poisoned", GN_E_INTERNAL);
            return Err(GN_E_INTERNAL);
        }
    };
    match guard.get(slot) {
        Some(entry) if entry.gen == gen => match entry.store.as_ref() {
            Some(store) => Ok(body(store)),
            None => Err(bad_handle()),
        },
        _ => Err(bad_handle()),
    }
}

/// Crate-internal read of one handle's snapshot (T1 LS-1 C11, A02).
///
/// The add-block kernel path needs the *rank* and space type behind an encoded
/// key, which the decode export deliberately does not report (only the key
/// kind, base index, offset, namespace and flags cross the ABI). This reuses
/// the same immutable [`Store`] the exports read, adds no export and does not
/// change `GN_ABI_VERSION`. `None` for a closed, unknown or cross-family
/// handle, exactly like [`gn_addr_map_encode`].
pub(crate) fn with_store_snapshot<R>(handle: u64, body: impl FnOnce(&Store) -> R) -> Option<R> {
    with_store(handle, body).ok()
}

/// Register a snapshot and return its handle.
#[no_mangle]
pub extern "C" fn gn_addr_map_open(blob: *const u8, len: u32, out_handle: *mut u64) -> i32 {
    ffi_body!({
        if let Err(code) = require_out(out_handle) {
            return code;
        }
        if blob.is_null() {
            return illegal("null address map snapshot");
        }
        if len == 0 {
            return illegal("empty address map snapshot");
        }
        // Safety: the caller guarantees `len` readable bytes at `blob`.
        let bytes = unsafe { std::slice::from_raw_parts(blob, len as usize) };
        let store = match Store::from_blob(bytes) {
            Ok(store) => store,
            Err(message) => {
                set_err(&message, GN_E_ILLEGAL_ARG);
                return GN_E_ILLEGAL_ARG;
            }
        };
        let mut guard = match STORES.lock() {
            Ok(guard) => guard,
            Err(_) => {
                set_err("address map registry poisoned", GN_E_INTERNAL);
                return GN_E_INTERNAL;
            }
        };
        let free = guard.iter().position(|slot| slot.store.is_none());
        let (slot, gen) = match free {
            Some(index) => {
                let mut next = guard[index].gen.wrapping_add(1);
                if next == 0 {
                    next = 1;
                }
                guard[index].gen = next;
                (index, next)
            }
            None => {
                guard.push(Slot {
                    gen: 1,
                    store: None,
                });
                (guard.len() - 1, 1)
            }
        };
        guard[slot].store = Some(store);
        // Safety: checked above.
        unsafe { *out_handle = make_handle(slot, gen) };
        GN_OK
    })
}

/// Replace the snapshot behind an existing handle.
#[no_mangle]
pub extern "C" fn gn_addr_map_reload(handle: u64, blob: *const u8, len: u32) -> i32 {
    ffi_body!({
        if blob.is_null() {
            return illegal("null address map snapshot");
        }
        if len == 0 {
            return illegal("empty address map snapshot");
        }
        // Safety: the caller guarantees `len` readable bytes at `blob`.
        let bytes = unsafe { std::slice::from_raw_parts(blob, len as usize) };
        let store = match Store::from_blob(bytes) {
            Ok(store) => store,
            Err(message) => {
                set_err(&message, GN_E_ILLEGAL_ARG);
                return GN_E_ILLEGAL_ARG;
            }
        };
        let (slot, gen) = match parse_handle(handle) {
            Some(parsed) => parsed,
            None => return bad_handle(),
        };
        let mut guard = match STORES.lock() {
            Ok(guard) => guard,
            Err(_) => {
                set_err("address map registry poisoned", GN_E_INTERNAL);
                return GN_E_INTERNAL;
            }
        };
        match guard.get_mut(slot) {
            Some(entry) if entry.gen == gen && entry.store.is_some() => {
                entry.store = Some(store);
                GN_OK
            }
            _ => bad_handle(),
        }
    })
}

/// Encode one address. `index_op` is 0 create, 1 match, 2 match-or-next,
/// 3 match-or-previous. `out_status` is `STATUS_*`.
#[no_mangle]
pub extern "C" fn gn_addr_map_encode(
    handle: u64,
    rank: i32,
    type_: i32,
    offset: i64,
    flags: u32,
    namespace: i64,
    index_op: i32,
    out_key: *mut i64,
    out_status: *mut i32,
) -> i32 {
    ffi_body!({
        if let Err(code) = require_out(out_key) {
            return code;
        }
        if let Err(code) = require_out(out_status) {
            return code;
        }
        if !(0..=3).contains(&index_op) {
            return illegal("address map index_op must be 0..3");
        }
        let op = index_op as u8;
        let desc = AddrDesc {
            rank,
            type_,
            offset,
            flags,
            namespace,
        };
        // This entry point is the relative (`getKey`) path; absolute callers use
        // gn_addr_map_encode_absolute below.
        let result = with_store(handle, |store| store.encode_relative(&desc, false, op));
        match result {
            Ok(outcome) => {
                let (status, key) = match outcome {
                    super::address_map::EncodeOutcome::Key(key) => (STATUS_OK, key),
                    super::address_map::EncodeOutcome::NeedCreate => (STATUS_NEED_CREATE, 0),
                    super::address_map::EncodeOutcome::Invalid => {
                        (STATUS_INVALID, super::address_map::INVALID_ADDRESS_KEY)
                    }
                    super::address_map::EncodeOutcome::IllegalClass => (STATUS_ILLEGAL_CLASS, 0),
                };
                // Safety: checked above.
                unsafe {
                    *out_key = key;
                    *out_status = status;
                }
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Encode one address with absolute (not image-base-relative) semantics.
#[no_mangle]
pub extern "C" fn gn_addr_map_encode_absolute(
    handle: u64,
    rank: i32,
    type_: i32,
    offset: i64,
    flags: u32,
    namespace: i64,
    index_op: i32,
    out_key: *mut i64,
    out_status: *mut i32,
) -> i32 {
    ffi_body!({
        if let Err(code) = require_out(out_key) {
            return code;
        }
        if let Err(code) = require_out(out_status) {
            return code;
        }
        if !(0..=3).contains(&index_op) {
            return illegal("address map index_op must be 0..3");
        }
        let op = index_op as u8;
        let desc = AddrDesc {
            rank,
            type_,
            offset,
            flags,
            namespace,
        };
        let result = with_store(handle, |store| store.encode_absolute(&desc, op));
        match result {
            Ok(outcome) => {
                let (status, key) = match outcome {
                    super::address_map::EncodeOutcome::Key(key) => (STATUS_OK, key),
                    super::address_map::EncodeOutcome::NeedCreate => (STATUS_NEED_CREATE, 0),
                    super::address_map::EncodeOutcome::Invalid => {
                        (STATUS_INVALID, super::address_map::INVALID_ADDRESS_KEY)
                    }
                    super::address_map::EncodeOutcome::IllegalClass => (STATUS_ILLEGAL_CLASS, 0),
                };
                // Safety: checked above.
                unsafe {
                    *out_key = key;
                    *out_status = status;
                }
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Decode one key. `out_flags` is `DECODE_FLAG_*`; `out_base_index` is -1 for
/// kinds that are not absolute/relocatable.
#[no_mangle]
pub extern "C" fn gn_addr_map_decode(
    handle: u64,
    key: i64,
    out_offset: *mut i64,
    out_kind: *mut i32,
    out_base_index: *mut i32,
    out_namespace: *mut i64,
    out_flags: *mut u32,
) -> i32 {
    ffi_body!({
        for pointer in [
            out_offset as *mut u8,
            out_kind as *mut u8,
            out_base_index as *mut u8,
            out_namespace as *mut u8,
            out_flags as *mut u8,
        ] {
            if pointer.is_null() {
                return illegal("null out pointer");
            }
        }
        let result = with_store(handle, |store| store.decode(key));
        match result {
            Ok(Ok(decoded)) => {
                // Safety: checked above.
                unsafe {
                    *out_offset = decoded.offset;
                    *out_kind = decoded.kind;
                    *out_base_index = decoded.base_index;
                    *out_namespace = decoded.namespace;
                    *out_flags = decoded.flags;
                }
                GN_OK
            }
            Ok(Err(message)) => {
                set_err(&message, GN_E_ILLEGAL_STATE);
                GN_E_ILLEGAL_STATE
            }
            Err(code) => code,
        }
    })
}

/// Compute the key ranges of one address range whose endpoints share an
/// address space. `out_pairs` is `[min0, max0, min1, max1, ...]`; `cap` is the
/// number of `i64` slots. A NULL or too-small buffer writes only `out_count`.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn gn_addr_map_key_range(
    handle: u64,
    start_rank: i32,
    start_type: i32,
    start_offset: i64,
    start_flags: u32,
    start_namespace: i64,
    end_rank: i32,
    end_type: i32,
    end_offset: i64,
    end_flags: u32,
    end_namespace: i64,
    absolute: u8,
    out_pairs: *mut i64,
    cap: u32,
    out_count: *mut u32,
) -> i32 {
    ffi_body!({
        if let Err(code) = require_out(out_count) {
            return code;
        }
        if absolute > 1 {
            return illegal("absolute must be 0 or 1");
        }
        let start = AddrDesc {
            rank: start_rank,
            type_: start_type,
            offset: start_offset,
            flags: start_flags,
            namespace: start_namespace,
        };
        let end = AddrDesc {
            rank: end_rank,
            type_: end_type,
            offset: end_offset,
            flags: end_flags,
            namespace: end_namespace,
        };
        let result = with_store(handle, |store| {
            store.key_ranges(&start, &end, absolute != 0)
        });
        match result {
            Ok(pairs) => {
                let needed = pairs.len().saturating_mul(2);
                let capacity = cap as usize;
                if out_pairs.is_null() {
                    // Probe: only the required slot count is reported.
                    // Safety: checked above.
                    unsafe { *out_count = pairs.len() as u32 };
                    return GN_OK;
                }
                if capacity < needed {
                    // Safety: checked above.
                    unsafe { *out_count = pairs.len() as u32 };
                    set_err(
                        "address map key range buffer too small",
                        GN_E_BUFFER_TOO_SMALL,
                    );
                    return GN_E_BUFFER_TOO_SMALL;
                }
                for (index, (min, max)) in pairs.iter().enumerate() {
                    // Safety: caller supplied at least `needed` slots.
                    unsafe {
                        *out_pairs.add(index * 2) = *min;
                        *out_pairs.add(index * 2 + 1) = *max;
                    }
                }
                // Safety: checked above.
                unsafe { *out_count = pairs.len() as u32 };
                GN_OK
            }
            Err(code) => code,
        }
    })
}

/// Release a handle. Idempotent for a live slot; an unknown handle is an error.
#[no_mangle]
pub extern "C" fn gn_addr_map_close(handle: u64) -> i32 {
    ffi_body!({
        let (slot, gen) = match parse_handle(handle) {
            Some(parsed) => parsed,
            None => return bad_handle(),
        };
        let mut guard = match STORES.lock() {
            Ok(guard) => guard,
            Err(_) => {
                set_err("address map registry poisoned", GN_E_INTERNAL);
                return GN_E_INTERNAL;
            }
        };
        match guard.get_mut(slot) {
            Some(entry) if entry.gen == gen && entry.store.is_some() => {
                entry.store = None;
                let mut next = entry.gen.wrapping_add(1);
                if next == 0 {
                    next = 1;
                }
                entry.gen = next;
                GN_OK
            }
            _ => bad_handle(),
        }
    })
}

/// Alias for [`gn_addr_map_close`]; kept separate so the Java proxy can mirror
/// the rest of the ABI's `close`/`dispose` split without a behaviour surprise.
#[no_mangle]
pub extern "C" fn gn_addr_map_dispose(handle: u64) -> i32 {
    gn_addr_map_close(handle)
}

/// Number of live slots; diagnostics only, used by the tests.
#[no_mangle]
pub extern "C" fn gn_addr_map_live_count(out: *mut u32) -> i32 {
    ffi_body!({
        if let Err(code) = require_out(out) {
            return code;
        }
        // Safety: checked above.
        unsafe { *out = live_count() as u32 };
        GN_OK
    })
}

#[cfg(test)]
mod tests {
    use super::super::address_map::{BLOB_MAGIC, BLOB_VERSION, TYPE_RAM, TYPE_REGISTER};
    use super::*;

    fn blob() -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&BLOB_MAGIC.to_le_bytes());
        blob.extend_from_slice(&BLOB_VERSION.to_le_bytes());
        blob.extend_from_slice(&0i64.to_le_bytes());
        blob.extend_from_slice(&0i32.to_le_bytes());
        blob.extend_from_slice(&2i32.to_le_bytes());
        blob.extend_from_slice(&(-(1i64 << 31)).to_le_bytes());
        blob.extend_from_slice(&(i32::MAX as i64).to_le_bytes());
        blob.extend_from_slice(&2u32.to_le_bytes());
        blob.extend_from_slice(&1u32.to_le_bytes());
        for (rank, type_) in [(0i32, TYPE_RAM), (1, TYPE_REGISTER)] {
            blob.extend_from_slice(&rank.to_le_bytes());
            blob.extend_from_slice(&type_.to_le_bytes());
            blob.extend_from_slice(&0u32.to_le_bytes());
            blob.extend_from_slice(&32i32.to_le_bytes());
            blob.extend_from_slice(&0xffff_ffffi64.to_le_bytes());
            blob.extend_from_slice(&0i64.to_le_bytes());
        }
        blob.extend_from_slice(&0i32.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&0i64.to_le_bytes());
        blob
    }

    #[test]
    fn open_encode_decode_close() {
        let bytes = blob();
        let mut handle = 0u64;
        assert_eq!(
            gn_addr_map_open(bytes.as_ptr(), bytes.len() as u32, &mut handle),
            GN_OK
        );
        assert_ne!(handle, 0);
        let mut key = 0i64;
        let mut status = -1i32;
        assert_eq!(
            gn_addr_map_encode(handle, 1, TYPE_REGISTER, 10, 0, 0, 1, &mut key, &mut status),
            GN_OK
        );
        assert_eq!(status, STATUS_OK);
        assert_eq!(key, 0x3000_0000_0000_000au64 as i64);
        let mut offset = 0i64;
        let mut kind = -1i32;
        let mut base_index = -1i32;
        let mut namespace = 0i64;
        let mut flags = 0u32;
        assert_eq!(
            gn_addr_map_decode(
                handle,
                key,
                &mut offset,
                &mut kind,
                &mut base_index,
                &mut namespace,
                &mut flags
            ),
            GN_OK
        );
        assert_eq!((kind, offset), (3, 10));
        assert_eq!(gn_addr_map_close(handle), GN_OK);
        let mut key = 0i64;
        let mut status = -1i32;
        assert_eq!(
            gn_addr_map_encode(handle, 1, TYPE_REGISTER, 10, 0, 0, 1, &mut key, &mut status),
            GN_E_BAD_HANDLE
        );
    }

    #[test]
    fn null_and_bad_inputs() {
        let mut handle = 0u64;
        assert_eq!(
            gn_addr_map_open(std::ptr::null(), 1, &mut handle),
            GN_E_ILLEGAL_ARG
        );
        let bytes = blob();
        assert_eq!(
            gn_addr_map_open(bytes.as_ptr(), bytes.len() as u32, std::ptr::null_mut()),
            GN_E_ILLEGAL_ARG
        );
    }

    #[test]
    fn cross_domain_and_stale_handles_are_rejected() {
        let bytes = blob();
        let mut handle = 0u64;
        assert_eq!(
            gn_addr_map_open(bytes.as_ptr(), bytes.len() as u32, &mut handle),
            GN_OK
        );
        let mut key = 0i64;
        let mut status = -1i32;
        // Same slot/gen bits, family 0x03: a cross-domain token must not hit.
        let cross = (0x03u64 << 56) | (handle & 0x00ff_ffff_ffff_ffff);
        assert_eq!(
            gn_addr_map_encode(cross, 1, TYPE_REGISTER, 0, 0, 0, 1, &mut key, &mut status),
            GN_E_BAD_HANDLE
        );
        // Stale generation.
        let stale = handle ^ 1;
        assert_eq!(
            gn_addr_map_encode(stale, 1, TYPE_REGISTER, 0, 0, 0, 1, &mut key, &mut status),
            GN_E_BAD_HANDLE
        );
        // Unknown slot.
        let unknown = (FAMILY_ADDR_MAP << 56) | (99u64 << 32) | 1;
        assert_eq!(
            gn_addr_map_encode(unknown, 1, TYPE_REGISTER, 0, 0, 0, 1, &mut key, &mut status),
            GN_E_BAD_HANDLE
        );
        assert_eq!(gn_addr_map_close(handle), GN_OK);
        // Closed slot, and a repeat close, are bad handles (DA89 Q6 style).
        assert_eq!(gn_addr_map_close(handle), GN_E_BAD_HANDLE);
        assert_eq!(
            gn_addr_map_encode(handle, 1, TYPE_REGISTER, 0, 0, 0, 1, &mut key, &mut status),
            GN_E_BAD_HANDLE
        );
    }

    #[test]
    fn key_range_capacity_reports_buffer_too_small() {
        let bytes = blob();
        let mut handle = 0u64;
        assert_eq!(
            gn_addr_map_open(bytes.as_ptr(), bytes.len() as u32, &mut handle),
            GN_OK
        );
        let mut count = 0u32;
        // Probe with NULL: OK and reports the pair count.
        assert_eq!(
            gn_addr_map_key_range(
                handle,
                0,
                TYPE_RAM,
                0,
                8,
                0,
                0,
                TYPE_RAM,
                0x10,
                8,
                0,
                0,
                std::ptr::null_mut(),
                0,
                &mut count
            ),
            GN_OK
        );
        assert_eq!(count, 1);
        let mut one = [0i64; 1];
        assert_eq!(
            gn_addr_map_key_range(
                handle,
                0,
                TYPE_RAM,
                0,
                8,
                0,
                0,
                TYPE_RAM,
                0x10,
                8,
                0,
                0,
                one.as_mut_ptr(),
                1,
                &mut count
            ),
            GN_E_BUFFER_TOO_SMALL
        );
        assert_eq!(count, 1);
        assert_eq!(gn_addr_map_close(handle), GN_OK);
    }
}
