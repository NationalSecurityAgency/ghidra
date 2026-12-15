# C4 ByteMapped 1:1 split overlay encoding

## Scope

C4 closes the LS-1 Q2=a gap for `gn_mem_struct_plan` split: a persisted
**1:1 ByteMapped** block must be accepted and split like the Java oracle
instead of being refused by the pre-C4 `data1 != 1` test. Bit-mapped blocks
and non-1:1 byte-mapped blocks retain their existing illegal-argument
refusals and messages.

No Java file, public header, FFI export, ABI version, switch default, or
`.gbf` format was changed. The new encoder surface is Rust-internal only.

## Implementation

In `native/ghidra-native/src/db/mem_struct.rs`:

- Added `decode_byte_scheme` for the persisted `ByteMappingScheme`
  representation: `0` is canonical 1:1; nonzero values are valid only for
  `1 <= m <= s <= 127`, packed as `(m << 7) | s`.
- `is_one_to_one_byte_scheme(scheme: i32) -> bool` accepts canonical `0`
  and the non-canonical 1:1 encoding `129`.
- `Plan::split` now uses that predicate. Non-1:1 byte mappings return the
  existing message `Split cannot be done on a byte-mapped block with {data1}`;
  bit-mapped blocks return `Split cannot be done on a bit-mapped block`.
- For the seam-crossing tail row, a dedicated `KIND_BYTE_MAPPED` branch calls
  the overlay encoder instead of the generic arm that previously zeroed
  `data1` and `data2`. Boundary and moved rows retain their persisted
  encoding.

## Encoder interface

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayTail {
    pub scheme: i32,
    pub encoded_address: i64,
}

pub fn is_one_to_one_byte_scheme(scheme: i32) -> bool;

pub fn encode_overlay_split_tail(
    kind: u8,
    scheme: i32,
    encoded_address: i64,
    advance_bytes: i64,
) -> Option<OverlayTail>;
```

For a 1:1 byte-mapped row, the encoder returns canonical scheme `0` and
`encoded_address.saturating_add(advance_bytes)`. `Plan::split` passes the seam
offset `local` as `advance_bytes`. Other kinds and schemes return `None`.
C5 should call this same function rather than duplicating the encoding rule.

## Tests

New integration tests in
`native/ghidra-native/tests/mem_struct_no_jvm.rs`:

- `c4_one_to_one_byte_mapped_split_advances_the_tail_encoded_address`
  - Block `0x7000..0x7018` has three 1:1 ByteMapped rows with encoded
    addresses `0x9000`, `0x9010`, and `0x9020`.
  - Split offset `12` cuts the second row, so `local = 4`.
  - Head remains in the original block with scheme `0` and encoded address
    `0x9010`.
  - Fresh tail is in the new block with scheme `0` and encoded address
    `0x9014`.
  - The following row moves to the new block unchanged at `0x9020`.
- `c4_non_one_to_one_and_bit_mapped_splits_still_refuse`
  - Bit-mapped remains refused with `bit-mapped`.
  - Scheme `130` (1:2) remains refused with
    `byte-mapped block with 130`.

A library unit test,
`overlay_encoder_advances_only_the_canonical_one_to_one_byte_mapping`,
pins both canonical `0` and non-canonical `129`, refuses 1:2 and bit-mapped
encodings, and checks the returned `OverlayTail` values.

### RED → GREEN evidence

- RED: `logs/c4-red.log` — filtered C4 run before implementation:
  `1 passed; 1 failed; 0 ignored; 0 measured; 18 filtered out`. The 1:1
  split failed with `-2` and
  `Split cannot be done on a byte-mapped block with 0`; the refusal test
  already passed.
- GREEN: `logs/c4-green.log` — full `mem_struct_no_jvm` suite:
  `20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`. This includes
  all original 18 tests.
- Regression: `logs/c4-regression.log` — `cargo test --lib`:
  `635 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`.

Commands run:

```text
cargo fmt --manifest-path native/ghidra-native/Cargo.toml
cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_struct_no_jvm
cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --lib
```

## Deviations

None from the C4 task. The tasteful simplification is to normalize an accepted
non-canonical 1:1 tail scheme (`129`) to canonical `0`, matching the Java
split record construction. HEAD/unseamed rows are not rewritten.

## Uncovered / residual risk

- The implementation follows the C4 specification to advance the persisted
  encoded address (`data2`) by the source-byte offset. It does not decode an
  arbitrary Java `AddressMap` key and perform address arithmetic in address
  space before re-encoding. If future C5/oracle parity cases involve address
  map segments whose keys are not linear in source offset, that mapping needs
  a separate AddressMap-aware follow-up; C4 deliberately does not invent one.
- Non-canonical scheme `129` is covered by the encoder unit test, but the
  end-to-end split fixture uses canonical persisted scheme `0`, matching the
  normal on-disk representation.
- No commit was made, per instruction.
