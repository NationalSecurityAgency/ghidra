# LS-1 mem: stop routing `FileBytes` sub blocks through the kernel

Branch `l1/mem-cnr` (base `master` `1a17a48941`). Product change is one gate; the rest is test
alignment and evidence.

## Why

`MemoryBlockDB.canRouteToNative` let a `FileBytes` sub block through to the Rust kernel, which
holds no bytes for it (`native/ghidra-native/src/db/ffi_mem.rs:186`, `GN_MEM_NOT_IN_BLOCK = -12`):
it only bumped `store.file_bytes_hits` and refused the read (`ffi_mem.rs:610-635`). So every read
touching a `FileBytes` span paid one downcall plus one refusal before the Java read that answered
anyway. The 20261207 corpus (prior evidence dir `20261207-mem-slice-oracle`) shows the scale:
8,566,392 bytes read, only 21 reads natively served, and `FileBytes` is 8,534,016 of 8,566,392
initialized bytes (99.63%).

## Change

`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java`
`canRouteToNative` (`:579-580`; javadoc `:561-562`):

```java
			if (subBlock.isMapped() || !subBlock.isInitialized() ||
				subBlock instanceof FileBytesSubMemoryBlock) {
				return false;
			}
```

- Judged on `subBlock instanceof FileBytesSubMemoryBlock`, not on `getPersistedSubType()`;
  `buildNativeImage()` still sends the persisted subtype and chain id unchanged.
- mapped / `Uninitialized` behaviour is unchanged; the kernel can no longer be asked about a span
  it holds no bytes for.
- Consequence: `file_bytes_hits` is structurally 0 — the Rust counter can only move on a read plan
  that the Java side never issues.

Test alignment (no product code):

- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryBlockNativeDifferentialTest.java`
  — `fileBytesHits` in the model now returns 0 unconditionally ("reaches a file-bytes span is
  refused by the gate, never by the kernel"); the aggregate asserts `expectedFileBytesHits == 0`
  and that `view.fileBytesHits(...)` did not move; `fileBytesFallback` became `fileBytesJavaReads`
  and still has to be exercised (>= 20) so the Java-path coverage does not rot; the fault fixture
  uses three buffer spans, since a gated read has nothing for the kernel to fail on.
- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryBlockNativeReadTest.java`
  — `testFileBytesSpanIsCountedAndFallsBackQuietly` is replaced by
  `testFileBytesSpanIsNotRoutedToTheKernel`; the `FileBytes` branch of
  `testUninitializedSpanNeverReachesTheKernel` now asserts the counter does not move.

Byte equivalence is asserted, not weakened:

- `ghidra.program.database.mem.MemoryBlockNativeReadTest#testFileBytesSpanIsNotRoutedToTheKernel`
  — 32 bytes over a joined `FileBytes`+buffer block equal the expected sequence, no count, no
  fault warning, `getInto` on the block still reports no image, and the buffer tail is still served
  natively (so the gate is not a blanket quiet path).
- `ghidra.program.database.mem.MemoryBlockNativeDifferentialTest#testFileBytesSpanIsNotRoutedToTheKernel`
  — block `[buf 16][fb 64][buf 16]`: windows inside and across the file-bytes span equal the Java
  map *and* the bytes the file was created from, `fileBytesHits` frozen, `getMemFallbackWarnings`
  0, `getInto` refuses to push an image, `getNativeFaultCode()` 0.
- `ghidra.program.database.mem.MemoryBlockNativeDifferentialTest#testRandomReadsAgreeWithTheJavaPath`
  — 300 rounds, `SEED = 20261207`, mixed buf/uninit/fb/mapped spans, byte equality against Java.

## Verification (JUnit XML aggregates, not gradle exit codes)

Both tasks run in worktree `D:\prog\github\ghidra-l1mfb` with
`-I docs\programdb\tools\native-managed.init.gradle` (native buffer manager, native table and
native chained buffer all ACTIVE on `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`,
sha256 `60c0b8176ce5e79b815ed9211e956bdf0e282c08767a68d90440ecbde09cac77`).

| task | XML dir | tests | failures | errors | skipped |
| --- | --- | --- | --- | --- | --- |
| `:SoftwareModeling:test --tests 'ghidra.program.database.mem.*'` | `Ghidra/Framework/SoftwareModeling/build/test-results/test` | 68 | 0 | 0 | 0 |
| `:DB:test` | `Ghidra/Framework/DB/build/test-results/test` | 489 | 0 | 0 | 8 |

Per-class detail: `junit-softwaremodeling-mem.txt` (6 classes: `FileBytesTest` 10,
`MemBlockDBTest` 37, `MemoryBlockNativeDifferentialTest` 3, `MemoryBlockNativeOutcomeTest` 5,
`MemoryBlockNativeReadTest` 8, `MemSliceOracleTest` 5) and `junit-db.txt` (32 classes).

The 8 skips are pre-existing assumption gates, untouched by this change:
`db.NativeTablePersistenceTest` 5 and `db.TableStorageRoutingTest` 3, all
`org.junit.AssumptionViolatedException: real-mode runner supplies driver/classpath`.

Negative control (`negative-control.txt`): with the `FileBytes` gate removed and nothing else
changed, the same two classes fail 4 of 11 —
`MemoryBlockNativeDifferentialTest#testFileBytesSpanIsNotRoutedToTheKernel`,
`MemoryBlockNativeDifferentialTest#testRandomReadsAgreeWithTheJavaPath`,
`MemoryBlockNativeReadTest#testUninitializedSpanNeverReachesTheKernel`,
`MemoryBlockNativeReadTest#testFileBytesSpanIsNotRoutedToTheKernel` — while gradle still exits 0
(`ignoreFailures=true`). The tests pin the gate; the gate is what makes them pass.

## Limits and leftovers

- Not re-run: the corpus-level runner from `20261207-mem-slice-oracle` (it swaps jars/DLL into
  `D:\prog\github\ghidra`). Expected effect there is `servedReads` unchanged (21) and no
  `file_bytes_hits`, i.e. the same answer for less work; the byte-equality claim rests on the
  differential test above.
- Docs not touched, by scope: `docs/programdb/design/l2-slice-memory-design.md:70` (decision D4)
  still describes `memFileBytesHits` as the routing meter whose `== 0` is a release condition. That
  text is now structurally true but for a different reason and should be rewritten in a doc pass.
