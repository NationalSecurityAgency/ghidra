# T1 LS-1 Unit C2e kernel contract — `gn_mem_put_bytes_at` (cross-block `setBytes`)

Status: kernel implementation + no-JVM tests complete, all green. No Java
changed, no DLL rebuilt/replaced (the shell unit owns both).

## 1. Scope

| In | Out (not this unit) |
|---|---|
| New export `gn_mem_put_bytes_at` — the write mirror of `gn_mem_get_bytes_at` (C2d): one FFI call runs the address → block → next-address loop of Java `MemoryMapDB.setBytes(Address, ...)` (`MemoryMapDB.java:2228-2268`: pre-scan, then per-block `block.putBytes`). | The Java shell (`setBytes` routing, exception-text reproduction, per-block event dispatch) — shell unit. |
| Reuses `GnCrossReadResult` (32 B, unchanged): `count` = bytes actually written, `status`, `end_addr`, reserved zeroed. | |
| New write status vocabulary `GN_CROSS_WRITE_*` (header macros + crate constants), values aligned with the read side's `GN_CROSS_READ_*`. | Mapped-block writing (C5 owns their sinking); `NOT_SERVED` is the explicit failure until then. |

Design basis: `docs/programdb/evidence/rust-core/ls1/C2e/RECON.md` §1
(1.1/1.2/1.3), §3.2, §4, §5; `docs/programdb/design/t1-ls1-c2-fallback-
disposition-design.md` §C2e (:272-280) and §4.1/§4.4. Where RECON §1.3 and
the single-block entrance conflict — `plan_write` refuses a whole window
containing an `Uninitialized` span — the new internal helper
`plan_write_prefix` resolves it (see §3); `plan_write`'s outward semantics
are unchanged.

## 2. Wiring

```c
GN_API int32_t gn_mem_put_bytes_at(gn_handle bm, uint32_t space_id,
                                   int64_t start_offset, const uint8_t *src,
                                   uint32_t len, GnCrossReadResult *out_result);
// ghidra_native_db.h:2247-2249, after gn_mem_get_bytes_at's declaration.
```

- Return code: `0` = the loop ran (read `status`); `-1` = bad handle;
  `-2` = illegal argument (`out_result` NULL/misaligned — 8-byte alignment;
  or `src` NULL with `len > 0`); `-101` = internal failure (mirror
  inconsistency or a panic inside the `ffi_body!` guard; writes nothing).
  Gates run before any resolution, handle first (same order as the read
  side; `cross_write_checked`, `ffi_mem.rs:2203`).
- `src` needs no alignment — a byte copy; only `out_result` is gated.
  `len == 0` is served without touching `src` (`count=0`, `status=OK`,
  `end_addr=start_offset`).
- Statuses (`ffi_mem.rs:1778-1804`, header macros `:2206-2234`):

  | Value | Name | Oracle meaning |
  |---|---|---|
  | 0 | `GN_CROSS_WRITE_OK` | whole request written, or a short write after some bytes |
  | 1 | `GN_CROSS_WRITE_NO_BYTES` | `count == 0 && len > 0`: Java throws `MemoryAccessException` `"Address " + end_addr + " does not exist in memory"` |
  | 2 | `GN_CROSS_WRITE_NOT_SERVED` | the next run is not this path's to write (mapped / `Unrouted` / kind 4·6 without a record / past a 2 GiB chain offset); reported as an explicit failure until C5 (`count` may be > 0 — see §4) |
  | 3 | `GN_CROSS_WRITE_INTERNAL` | a chain the manager cannot reach right now (`-13`) or a mirror/ABI failure; with `rc == 0` the written prefix in `count` is real |
  | 4 | `GN_CROSS_WRITE_UNINITIALIZED` | block-interior `Uninitialized` span: Java throws `MemoryAccessException` `"Attempted to write to an uninitialized block"`; `count` is the writable prefix already written (may be 0) |

- Loop (single pass; `cross_write_checked`, `ffi_mem.rs:2203-2355`):
  `while count < total`: `find_block_for_read` miss → break (whatever was
  written stands); head kind `Uninitialized` → break (silent OK short
  write, the read side's mirror); head `BitMapped|ByteMapped` →
  `NOT_SERVED`; otherwise `write_block_into` plans/writes one block-window
  and the loop accumulates. Zero-progress (`written <= 0` without a stop)
  and over-run guards → `WRITE_INTERNAL` with rc `-101` (the read side's
  R-3, mirrored). `end_addr` is the last chunk's start address — the
  oracle never advances it past `putBytes`'s return, `addNoWrap` overflow
  is swallowed with `addr` left at the last chunk's start, and unsigned
  spaces advance in `u64` (the same `advance_addr` helper the read loop
  uses).

## 3. Per-span disposition

Per-block writes go through the new `plan_write_prefix` (`ffi_mem.rs:967`)
+ `write_block_into` (`:2156`), which resolve exactly as [`plan_write`]/
[`put_spans`] do for chunk writes, so the clamps, the layered-chain
prefill/shadow write and the `-12`/`-13` split cannot drift between the
single-block entrance and this loop:

| Window content | Determination | Result |
|---|---|---|
| index miss | `find_block_for_read` `None` | break; `NO_BYTES` if nothing written yet, else OK short write |
| head `SubKind::Uninitialized` | `image_first_kind` | break, status OK (silent short write; the read side's mirror of `getBytes` returning 0) |
| head `BitMapped` / `ByteMapped` | `image_first_kind` | `NOT_SERVED` at the block's start |
| block-interior `Uninitialized` span | `plan_write_prefix` keeps the writable prefix | prefix written, then status `UNINITIALIZED` at the span's first byte (`count` = earlier blocks + this prefix) |
| `Unrouted` span in the window | `plan_spans` `-12` | `NOT_SERVED` (the whole window is refused; no prefix recovery — only `Uninitialized` stops after a prefix) |
| mapped/`Unrouted` span after a `Buffer` prefix in the same window | `plan_spans` `-12` | `NOT_SERVED` with `count` = earlier blocks only (the refusing block writes nothing) |
| kind 4 `FileBytes` / kind 6 `FileBytesLive` **with** a layered record | `plan_write_prefix` shadow lookup | written to the layered chain (original untouched) |
| kind 4/6 **without** a record | `plan_write_prefix` `-12` | `NOT_SERVED` |
| chain offset past 2 GiB | `plan_spans` `-12` | `NOT_SERVED` |
| chain unreachable (`-13`) | `write_block_into` → `put_spans` / `plan_write_prefix` | status `INTERNAL`, rc `0`, earlier blocks' prefix kept in `count` (the write-side asymmetry: a read's `-13` flattens to `-101` because a short read is indistinguishable from success; a write prefix is not) |
| mirror inconsistency (unknown span kind, zero progress, unknown block image) | shape/`image_first_kind`/progress guards | status `INTERNAL`, rc `-101`, nothing written in this block |

Events: one `GN_EV_MEM_BYTES_CHANGED` per block whose `put_spans`
succeeded, for exactly the bytes that block stored (block-relative offset
+ written length), emitted after the write (`write_block_into`,
`:2156-2188`); a block the loop stops in emits for its written prefix
only, a refused block emits nothing, earlier blocks keep theirs. `put_spans`'s
`-13` mid-block failures return with no event — the documented
partial-write window of the single-block entrance (`ffi_mem.rs:1289-1292`),
carried into the loop unchanged, and the reason `write_block_into` never
sums `total` over a partial `source`.

## 4. Registered deviation from the Java oracle (explicit)

**Location:** §4 of this CONTRACT (also the header comment at
`ghidra_native_db.h:2236-2246` and the code comment at `ffi_mem.rs:2146-2152`,
[`gn_mem_put_bytes_at`]'s doc comment, and the test-file header of
`mem_crossblock_write_no_jvm.rs`).

Java's `setBytes` pre-scans the entire range for block existence before
writing anything (`MemoryMapDB.java:2238-2243 // checkAddresses`), so in
the oracle a missing second block — or a not-served one, via the
pre-scan's own checks — throws with **zero bytes written**. This loop is
single-pass by design (lead decision, the read loop's mirror): the
earlier blocks' bytes are **really on disk** when it stops, `count`
reports that written prefix truthfully, and the shell must never re-run
the remainder after a partial write. Block-internal stops inherit the
same shape (`NOT_SERVED`/`INTERNAL` with `count > 0`).

Evidence: `w6b_mapped_second_block_keeps_the_written_prefix` and
`w9_unavailable_chain_in_second_block_is_internal_with_prefix_kept` pin
the prefix byte-for-byte on disk (chain bytes read back), which is the
deviation's proof, not a claim of oracle parity.

Block-interior `Uninitialized` is not a deviation from the oracle's
*observable* outcome: `MemoryMapDB.java:2251-2260` writes the earlier
sub-blocks of the block and then throws on the `Uninitialized` span
(`MemoryMapDB.java:2263-2269` message), so `plan_write_prefix`'s
prefix-then-stop reproduces it (w4).

## 5. ABI and header (append-only)

- `native/ghidra-native/include/ghidra_native_db.h` (+51 lines, 0
  deletions): after `gn_mem_get_bytes_at`'s declaration, the
  `GN_CROSS_WRITE_*` block (macros `:2206-2234`, deviation note
  `:2236-2246`, declaration `:2247-2249`). No existing declaration,
  struct or macro value changed.
- `native/ghidra-native/src/lib.rs`: `GN_ABI_VERSION` 0x0001_0004 →
  **0x0001_0005** (`lib.rs:61`), doc comment minor-5 sentence, ABI test
  renamed `abi_version_is_v1_5` (`:142`). Existing struct layouts and
  error-code values unchanged; `GnCrossReadResult` is reused verbatim.
- `check-header-exports.ps1`: **declarations=299 exports=299 PASS**
  (`logs/header-exports.log`).

The DLL is NOT rebuilt or replaced by this unit (shell unit owns it), so
the header export count (299) is ahead of the shipped DLL (298) until the
shell rebuild lands minor 5 — expected and harmless (the new symbol is
purely additive; nothing references it until the shell does).

## 6. Files and lines

| File | Change |
|---|---|
| `native/ghidra-native/src/db/ffi_mem.rs` (+414, −0) | `WRITE_*` aliases + `GN_CROSS_WRITE_*` constants (`:1778-1804`); `plan_write_prefix` (`:967`); `write_block_into` (`:2156`); `cross_write_internal` (`:2191`); `cross_write_checked` (`:2203`); `gn_mem_put_bytes_at` (`:2383`). `plan_write` untouched. |
| `native/ghidra-native/include/ghidra_native_db.h` (+51, −0) | `GN_CROSS_WRITE_*` macros + `gn_mem_put_bytes_at` declaration + semantics/deviation comment. |
| `native/ghidra-native/src/lib.rs` (+12/−6) | ABI minor 5 (`0x0001_0005`), doc sentence, `abi_version_is_v1_5`. |
| `native/ghidra-native/tests/mem_crossblock_write_no_jvm.rs` (new, 14 tests) | §7 below. |
| `docs/programdb/evidence/rust-core/ls1/C2e/CONTRACT.md` + `logs/` | This evidence. `RECON.md` untouched. |

No Java file changed; no existing test assertion changed (`cargo fmt`
reflowed only the new test file; the tracked diff is the three files
above, `git diff --stat`: 477 insertions, 6 deletions — the 6 deletions
are lib.rs's ABI-version line/test rename).

## 7. Red/green tests and commands

New file `native/ghidra-native/tests/mem_crossblock_write_no_jvm.rs`,
14 tests (w0, w1, w1b, w2, w3, w4, w5, w6, w6b, w7, w7b, w8, w9, w10):

| Case | Covers |
|---|---|
| w0 | 32 B wire format + field offsets, `GN_CROSS_WRITE_*` values/signatures, `UNINITIALIZED` == read side's 4, symbol links |
| w1 | `len=0` never touches `src` (NULL ok), count 0 / OK / end=start |
| w1b | dead handle −1 (result untouched), NULL/misaligned result −2 + message, NULL src −2, odd src fine |
| w2 | missing block → `count=0`, `NO_BYTES`, `end=start` |
| w3 | two Buffer blocks: full 24-byte write, bytes on disk, 2 per-block `BYTES_CHANGED` events in order |
| w4 | interior `Uninitialized`: prefix on disk + event, status 4, `end` at span start |
| w5 | head `Uninitialized`: silent OK short write, no event for block 2 |
| w6 | mapped (kind 0) first block → `NOT_SERVED`, count 0 |
| w6b | mapped (kind 1) second block → `NOT_SERVED` + prefix kept (deviation evidence) |
| w7 | kind-4 FileBytes **with** record → writes to layered chain, original untouched |
| w7b | kind-6 FileBytesLive without a record → `NOT_SERVED`, no event |
| w8 | `Unrouted` span in window → `NOT_SERVED`, whole window refused, no bytes, no event |
| w9 | `-13` in second block → rc 0 + `INTERNAL`, prefix kept + event, failed block silent (deviation evidence) |
| w10 | three unsigned blocks straddling the i64 sign flip (0x7FFF…FFFC → i64::MIN → +4): 12 bytes written, 3 ordered events (keys `GN_EVENT_NO_KEY` past the 48-bit mask, by design) |

Red phase: the first run (log `logs/cargo-test-c2e.log`) was 7 passed /
7 failed — all 7 failures were test-harness facts, not implementation
bugs: (a) event keys need `gn_mem_set_block_addr` facts pushed (without
them `emit_bytes_changed` correctly reports `GN_EVENT_NO_KEY`) — harness
now pushes them in w3/w4/w5/w6b/w9; (b) the kind-4 case needs a layered
record (`gn_mem_set_file_bytes_chains`, U5) — w7 now pushes one and
asserts the layered chain receives the write while the original is
untouched; (c) w10's unsigned bases exceed the 48-bit event-address mask,
so it asserts ordering/lengths plus the `GN_EVENT_NO_KEY` keys instead of
encoded keys. Green phase: 14/14 (`logs/cargo-test-c2e2.log`).

Commands run (all `--offline`, logs under `logs/`):

- `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_crossblock_write_no_jvm` → 14 passed.
- `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml` (full) → **884 passed, 0 failed** (635 lib unit + 249 integration incl. the 14 new; `logs/cargo-test-full.log`).
- `cargo fmt --manifest-path native/ghidra-native/Cargo.toml --check` → clean after applying `cargo fmt` (reflow touched only the new test file; `logs/cargo-fmt-check2.log`, exit 0).
- `powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-header-exports.ps1` → declarations=299 exports=299 PASS (`logs/header-exports.log`).

## 8. Open items / leftovers

- Shell unit must: rebuild the DLL (ABI minor 5) and route `setBytes` to
  `gn_mem_put_bytes_at`, reproducing the oracle's exception texts from
  (`status`, `end_addr`) — Java throws on the **same** message in both
  the pre-scan and loop phases, so the shell's mapping is total:
  `NO_BYTES` → `"Address " + end_addr + " does not exist in memory"`;
  `UNINITIALIZED` → `"Attempted to write to an uninitialized block"`;
  the shell must dispatch the per-block `BYTES_CHANGED` events and never
  re-run the remainder after a partial write (§4).
- `NOT_SERVED` for mapped runs is temporary until C5 (mapped sinking);
  the status is the explicit failure the shell must surface, never a
  silent success.
- `-13` mid-block partial writes (a span later in the same block fails
  after earlier spans of that block landed, with no event for the
  landed spans) remain the pre-existing single-block-entrance window
  (§3); fixing it needs `put_spans` to report a written count on error,
  which would change `gn_mem_put_into`'s behavior — out of C2e scope,
  registered here rather than silently carried.
