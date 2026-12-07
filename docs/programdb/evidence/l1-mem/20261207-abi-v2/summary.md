# LS-1 mem: widen the memory image entry to 32 bytes and carry a `chain_base`

Branch `l1/mem-m1b` (base `master` `a503352bf8`). ABI and client change only: `FileBytes`,
`FileBytesSubMemoryBlock` and `MemoryBlockDB` are untouched, so nothing routes `FileBytes` reads
through the kernel yet. What this buys is the ability for a segment to name *where inside its
chain* its bytes start, which is what a file-bytes segment needs before that routing can exist.

## Why

A `GnMemSub` said where a span sits inside a *block* (`block_offset`) and which chain holds its
bytes (`chain_id`), but a `FileBytes` segment's bytes start at `fileBytesOffset` inside
`originalBuffers[layer]`, and the 24-byte entry had no field to say so. Every consumer that wanted
to serve such a segment would have had to reinterpret `chain_offset` and break Buffer spans, whose
window really does start at 0.

## Change

Wire format (`native/ghidra-native/src/db/ffi_mem.rs:251-257`, header
`native/ghidra-native/include/ghidra_native_db.h:715-726`, Java
`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:264-265`):

```c
typedef struct gn_mem_sub {
	uint32_t kind;         /* GN_MEM_KIND_*; out of range = GN_E_ILLEGAL_ARG */
	int32_t  chain_id;
	int64_t  byte_len;
	uint64_t block_offset;
	uint64_t chain_base;   /* v1.1: start of this segment inside its chain */
} gn_mem_sub;              /* 32 bytes, align 8 */
```

- `gn_abi_version()` is `0x00010001` (`native/ghidra-native/src/lib.rs:32`); the value is written
  down in five places and all five moved: `lib.rs`, `include/ghidra_native_db.h:118`,
  `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:98` (new `EXPECTED_MINOR`, compared
  exactly with the major at `:215-221`), `native/ghidra-native/tools/verify-native.ps1:52-53` and
  the ABI-MANIFEST in `native/ghidra-native/build.gradle:92-93`.
- `kind` is a `u32` (it was `u8` + 3 pad bytes), so `chain_id` stays at offset 4 and the struct has
  no implicit padding. The values are the persisted `V3_SUB_TYPE_COL` numbers: 0 BitMapped,
  1 ByteMapped, 2 Buffer, 3 Uninitialized, 4 FileBytes (`GN_MEM_KIND_*`,
  `ghidra_native_db.h:696-713`).
- `byte_len` stays `i64`. Narrowing it to the `u32` of the task sketch would cap one sub-block at
  4 GiB and refuse a larger block's span, for no layout gain; `block_offset` and `chain_base` are
  `u64` on the wire and `i64` in the kernel, refused at decode if out of range.
- `chain_base` is 0 for BitMapped/ByteMapped/Buffer/Uninitialized; for a `FileBytes` segment it is
  `fileBytesOffset`, per layer, because Java slices a joined block into one segment per layer.

Kernel (`native/ghidra-native/src/db/mem.rs`):

- `SubBlock.chain_base` (`:81`); `BlockImage::new` refuses a negative base (`:140`) and a
  `chain_base + byte_len` overflow (`:144`). It cannot check "the window fits the chain" — an
  image carries no chain length — so that half stays Java's (`FileBytesSubMemoryBlock` only emits
  segments that fit their layer) and the constructor's doc says so.
- `resolve` re-bases every span: `let local = offset + consumed - entry.block_offset; let
  chain_offset = entry.chain_base + local;` (`:244-245`), so `Span.chain_offset` means "offset into
  the chain" again, unchanged for the kinds whose base is 0.

Kernel (`native/ghidra-native/src/db/ffi_mem.rs`) — `plan_read` serves `FileBytes` instead of
refusing it:

- FileBytes spans are still counted (`store.file_bytes_hits = store.file_bytes_hits.saturating_add(file_bytes as u64)`,
  `:690`) and are now returned in the read plan, so `write_spans` reads them through their own chain
  exactly like a Buffer: `SubKind::Buffer | SubKind::FileBytes => { chained.get_into(m, offset, piece) }`
  (`:751`). Every byte the kernel produces this way exists and is the layer's byte.
- `image_chain_ids` (`:456`, was `buffer_chain_ids`) now names `Buffer | FileBytes` chains, so an
  image that only has file-bytes segments takes an owner reference on its layer chain at attach and
  drops it at detach. Without that, serving those spans would have answered `-13`.
- `-12` now means only what the kernel genuinely cannot serve on this path: a mapped
  (BitMapped/ByteMapped) span (`:697`), or a segment whose chain offset does not fit a
  `ChainedBuffer` offset (2 GiB, `:713-717`). The latter used to answer `-2`; `-12` is the honest
  code because the bytes are this block's, no chain in either layer can reach them, and the Java
  caller's correct response is to re-read on its own path, not to treat it as a bad argument.
  `-13` remains "chain not openable / block unavailable", `-1`/`-2` remain handle/argument errors.

Java (`Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`):

- `SubSpec` gains `long chainBase` as its fifth component (`:264`); the 4-argument constructor stays
  as the `chainBase == 0` convenience overload, so every existing call site still compiles and means
  what it meant.
- `SUB_BYTES = 32` (`:123`), `SUB_PAD_BYTES` is gone, `SUB_CHAIN_BASE_OFFSET = 24` (`:135`); the
  encoder writes `kind` as an int at 0 (`:593`), `chain_id` at 4, `byte_len` at 8, `block_offset`
  at 16, `chain_base` at 24 (`:597`). The arena is zeroed, so there is no pad byte to write.
- `load()` compares the ABI exactly (`:215-221`): a DLL with the 24-byte entry is refused instead of
  silently decoding `chain_base` out of its neighbour's bytes.

## Verification (JUnit XML aggregates and cargo `test result:` lines, not exit codes)

Worktree `D:\prog\github\ghidra-m1b`, `--offline`, `-I docs\programdb\tools\native-managed.init.gradle`
(native buffer manager, native table and native chained buffer all ACTIVE, and
`L1 native memory view ACTIVE ... abi=0x10001` in the log). DLL
`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`, sha256
`DA0A0B3AA61800210C05533F37DFE6441CE95CE44187F8707CDE5711A62AA8B7`.

```
.\gradlew.bat --offline --console=plain :DB:test :SoftwareModeling:test \
    --tests 'ghidra.program.database.mem.*' --init-script docs\programdb\tools\native-managed.init.gradle
```

(Gradle binds `--tests` to the task it follows, so `:DB:test` ran whole and only
`:SoftwareModeling:test` was filtered.)

| task | XML dir | tests | failures | errors | skipped |
| --- | --- | --- | --- | --- | --- |
| `:SoftwareModeling:test --tests 'ghidra.program.database.mem.*'` | `Ghidra/Framework/SoftwareModeling/build/test-results/test` | 68 | 0 | 0 | 0 |
| `:DB:test` | `Ghidra/Framework/DB/build/test-results/test` | 490 | 0 | 0 | 8 |

Per-class detail: `junit-softwaremodeling-mem.txt` (6 classes: `FileBytesTest` 10,
`MemBlockDBTest` 37, `MemoryBlockNativeDifferentialTest` 3, `MemoryBlockNativeOutcomeTest` 5,
`MemoryBlockNativeReadTest` 8, `MemSliceOracleTest` 5) and `junit-db.txt` (32 classes, including
`db.NativeMemoryViewTest` 11/0/0/0 — it would have skipped instead of passing had the DLL still
reported `0x10000`). The 8 skips are the pre-existing assumption gates
`db.NativeTablePersistenceTest` 5 and `db.TableStorageRoutingTest` 3 ("real-mode runner supplies
driver/classpath").

No `:SoftwareModeling` test moved: the mem package suite is the same 68/0/0/0 as on `a503352bf8`,
so the 24→32 widening needed no product-code change outside the ABI and its client.

`cargo test --release --offline` (`native/ghidra-native`, see `cargo-test.txt`):

| target | result |
| --- | --- |
| `unittests src\lib.rs` | 453 passed, 0 failed |
| `tests\table_persistent_engine.rs` | 7 passed, **1 failed** — pre-existing, see below |
| `tests\table_persistent_smoke.rs` (run separately; cargo stops after the failing target) | 1 passed, 0 failed |

The one failure is
`table_persistent_engine::default_build_opens_real_empty_table_and_rejects_disposed_bmgr`,
`assertion failed: matches!(gn_table_close(table), GN_E_BAD_HANDLE | GN_E_CLOSED)` at
`native/ghidra-native/tests/table_persistent_engine.rs:128`. It is not caused by this change: a
clean worktree at `a503352bf8` (`git worktree add ... a503352bf8`) runs the same test to the same
panic (`0 passed; 1 failed`), while the tree here adds 22 `db::ffi_mem::tests` and 13
`db::mem::tests` cases, all passing.

Note for whoever repeats this: `cargo test --test ffi_mem` does not exist — the mem tests are lib
unit tests, and the only integration targets are `table_persistent_engine` and
`table_persistent_smoke`. `cargo fmt --check` is not a gate in this crate (the base tree already
has 195 rustfmt diffs).

## What the tests pin

- `db::mem::tests::resolve_rebases_a_file_bytes_segment_onto_its_chain_base` and
  `..._restarts_the_chain_base_at_each_file_bytes_segment`: a Buffer at base 0 and FileBytes
  segments at base 41 / 12 / 30 resolve to the right chain offsets, and a segment that straddles a
  seam re-bases each half independently.
- `db::mem::tests::resolve_rejects_an_impossible_chain_base`: negative base refused, `i64::MAX`
  base with a non-zero length refused, `i64::MAX - 4` with length 4 accepted.
- `db::ffi_mem::tests::gn_mem_sub_layout_is_the_32_byte_wire_format`: `size_of == 32`,
  `align_of == 8`, `offset_of!(kind) == 0`, `chain_id == 4`, `byte_len == 8`, `block_offset == 16`,
  `chain_base == 24`.
- `db::ffi_mem::tests::file_bytes_segment_reads_from_its_chain_base`: chain 0..200, segment
  `chain_base 41`, `get_into(offset 0, len 7)` returns bytes 41..48 and `get_into(3, 4)` returns
  44..48.
- `db::ffi_mem::tests::file_bytes_spans_are_served_and_counted`: 24 bytes across a Buffer span and
  a FileBytes span come back as 100..116, `file_bytes_hits` moves by 16, and a Buffer-only read
  leaves the counter alone.
- `db::ffi_mem::tests::file_bytes_chain_is_opened_by_attach_and_released_by_detach` and
  `unopenable_file_bytes_chain_is_unavailable_not_missing`: attach takes ownership of a
  FileBytes-only chain (a closed chain with a live image answers `-13`, not `-12`).
- `db::ffi_mem::tests::file_bytes_accounting_survives_a_beyond_32bit_chain_offset`: a segment past
  2 GiB is refused with `-12`, the destination is untouched, and the 16 counted bytes are still
  counted.
- `db.NativeMemoryViewTest#testChainBaseRoundTripsThroughTheImage`: a 72-byte segment at
  `chainBase 41` answers 41..47 at block offset 0 and 100..106 at block offset 59 — the Java
  encoding carries the base through `attach`/`reload` and back out of the kernel.
- `db.NativeMemoryViewTest#testFileBytesSpansAreServedFromTheirChain`: FileBytes read at the Java
  client level returns the chain's bytes and moves `fileBytesHits`.

## Limits and leftovers

- `FileBytes` routing is still off (`MemoryBlockDB.canRouteToNative`). The next task can turn it on
  and expect the kernel to answer those bytes; nothing in this commit changes what the product does
  with a `FileBytes` block.
- `FileBytesSubMemoryBlock` still emits only segments that fit their layer; the kernel trusts that
  and documents it. A future kernel that learns chain lengths can enforce it.
- Docs not touched, by scope: `docs/programdb/design/l2-slice-memory-design.md:117` already
  describes the 32-byte entry, and the `memFileBytesHits` routing note it carries (decision D4) is
  still the next task's business.
