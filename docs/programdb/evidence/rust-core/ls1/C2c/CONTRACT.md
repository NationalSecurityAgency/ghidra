# C2c kernel-side contract (LS-1)

Date: 2026-12-16. Scope: Rust kernel only. This note records the native-side
handoff; Java wiring is explicitly **not done** here and remains with `lead`.

## Kernel contract

- `gn_mem_get_bytes_at` keeps the existing 32-byte `GnCrossReadResult` layout and
  returns `GN_OK` for loop outcomes. No ABI bump, no added export, no struct
  layout change, no C header change in this unit.
- `native/ghidra-native/src/db/ffi_mem.rs:1631` appends the public macro-equivalent
  status `GN_CROSS_READ_UNINITIALIZED = 4`. Status 4 is distinct from
  `READ_NO_BYTES = 1` and `READ_NOT_SERVED = 2`.
- A block whose **first** sub-block is Uninitialized keeps the existing silent
  short-read behavior; status 4 is for a block-interior Uninitialized span in an
  otherwise initialized block. This preserves the Java oracle's chunk loop:
  sub-blocks before the first Uninitialized byte are valid output, then
  `UninitializedSubMemoryBlock.getBytes` throws.
- On status 4: `count` is the initialized prefix copied before the first
  Uninitialized byte; `end_addr` is that byte's address, i.e. the current loop
  address advanced by `count` bytes of the current block window; `reserved` is
  `[0, 0]`; `rc = GN_OK`. If the request starts on the Uninitialized span,
  `count = 0` and `end_addr = start_offset`.
- A Buffer-only read of the same attached block still returns `READ_OK = 0`,
  with its bytes and `end_addr` unchanged. No byte of an Uninitialized span is
  zero-filled by this path.

## Tests and evidence

- Target suite: `native/ghidra-native/tests/mem_crossblock_read_no_jvm.rs`,
  now 24 tests: the original 21 plus
  `r8c_buffer_then_block_interior_uninitialized_returns_status_4`,
  `r8d_single_byte_request_hits_block_interior_uninitialized_without_partial_read`,
  `r8e_buffer_read_through_the_same_block_stays_ok`.
- `cargo fmt --manifest-path native/ghidra-native/Cargo.toml`: clean.
- `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_crossblock_read_no_jvm`:
  24 passed, 0 failed (`logs/c2c-kernel-green.log`).
- `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml`:
  858 passed across 26 suites, 0 failed; largest lib suite 634 passed
  (`logs/c2c-kernel-regression.log`).
- RED state before implementation is preserved in `logs/c2c-kernel-red.log`:
  22 passed, 2 failed (status 4 expectations on r8c/r8d).

## Out of scope / risks for lead

- Java shell wiring is not done: `MemoryMapDB` still handles only statuses 0/1/2
  in its native switch. Status 4 must be mapped to the same-type
  `MemoryAccessException` behavior before end-to-end C2c is complete.
- `native/ghidra-native/include/ghidra_native_db.h` intentionally still lacks
  `GN_CROSS_READ_UNINITIALIZED = 4`; adding it is Java/ABI shell work outside
  this kernel-only task.
- FileBytes-live mirroring and any D-1 ABI change were not needed for this
  unit; no deviation was found and no new export was added.
- Residual edge case: `read_block_into` still plans the whole requested window
  before truncating at the first Uninitialized span. A FileBytes span after that
  span can therefore still be counted in `file_bytes_hits`, and a mapped /
  unrouted span later in the same window is rejected by `plan_read` before
  status 4 can win. The C2c tests cover the design's Buffer+Uninitialized shape;
  C2d/lead should decide whether that precedence/accounting needs tightening.
- Other modified/untracked files observed in `git status` were pre-existing and
  were not touched by this task. No commit was made; design/decision docs were
  not modified.
