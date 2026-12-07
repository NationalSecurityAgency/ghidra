# FileBytes sub-block reads served from the original chain (M1b, Java side)

Branch `l1/mem-m1b`, on top of `724c299b29` ("feat(mem): carry a chain base in the memory image entry",
ABI `0x10001`, 32-byte `GnMemSub`, `chain_base` at byte 24).

## The change

A `FileBytes` sub-block names a window of the file it was cut from (`fileBytesOffset`), and the bytes
of that window are not in the block's own chain: they live in the file's storage chain. Since ABI v2
the kernel can read such a window from an arbitrary `chain_base`, so the block can now describe the
window as native image segments instead of staying in Java.

The one thing that decides whether that is safe is sparseness. A `FileBytes` keeps two chains per
layer: `originalBuffers` (what the file was created from) and `layeredBuffers` (a shadow chain whose
uninitialized data source is the *original* chain). Reads go to the layered chain; writes materialise
a node in it. So while **no** layer has ever been written, the layered chain answers exactly the
original bytes, and the original chain can be served by the kernel. After the first write to any byte
of any layer the layered chain holds the truth and the original chain does not.

`FileBytes.isShadowSparse(layer)` is therefore defined as
`layeredBuffers[layer].countAllocatedDataNodes() == 0`, with `countAllocatedDataNodes()` newly
forwarded from `DBBuffer` to `ChainedBuffer` (a read-only count of the `>= 0` slots in
`dataBufferIdTable`). `FileBytesSubMemoryBlock.getNativeSegments()` returns `null` — "no native
window, keep this read in Java" — as soon as any layer is not sparse, and otherwise cuts the window
into one segment per layer:

| image field | value |
| --- | --- |
| `kind` | `SUB_TYPE_FILE_BYTES` (4) |
| `chainId` | `originalBuffers[layer].getId()` |
| `chainBase` | offset of the segment's first byte **inside that layer** |
| `blockOffset` | segment's first byte inside the block (contiguous from `subBlockOffset`) |
| `byteLen` | bytes taken from that layer |

`MemoryBlockDB.buildNativeImage()` lays the image out from `SubMemoryBlock.getNativeSegments()` and
substitutes the old single-segment placeholder `(kind, chainId, length, offset, 0)` when a sub-block
returns `null` (the entries must tile the block, so a sub-block cannot simply be dropped).
`canRouteToNative()` refuses the read at such a sub-block and calls `countFileBytesSkipped()`
(`AtomicLong`, read back by `MemoryBlockDB.getFileBytesSkipped()`) instead of
`MemoryMapDB.countMemFallbackWarning()`: the bytes are there and the Java path answers them, so this
is an expected gap, not a fault.

## The finding that shaped the tests

`ChainedBuffer` is indexed only when its size exceeds one database buffer (`JavaBufferMgr.DEFAULT_BUFFER_SIZE`
= 16 KiB); a non-indexed chain materialises its single data node in the constructor
(`ChainedBuffer.java:201-207`), so its `countAllocatedDataNodes()` is **1** from the start. A file
bigger than one buffer becomes an indexed chain that starts at **0** allocated nodes.

Consequences:

* a `FileBytes` layer of 16 KiB or less is *never* sparse, so such a file is never served — routing
  it would have been a wrong read, not a missed optimisation;
* the served-routing fixture has to use a file with an indexed layer (`0x10000` bytes in
  `MemoryBlockNativeReadTest`, `0x8000` in the differential corpus);
* real programs keep one layer per `FileBytesAdapter.MAX_BUF_SIZE` (1e9) bytes, so the common case —
  the whole file in one layer, larger than one buffer — is exactly the case that is now served.

## Files changed

* `Ghidra/Framework/DB/src/main/java/db/ChainedBuffer.java` — `public int countAllocatedDataNodes()`
  (read-only; a null table, i.e. an invalidated buffer, counts as the single implicit first node).
* `Ghidra/Framework/DB/src/main/java/db/DBBuffer.java` — forwarding `countAllocatedDataNodes()`
  under the `dbh` monitor.
* `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/SubMemoryBlock.java` —
  `public SubNativeSegment[] getNativeSegments()` (default: one segment, `chainBase` 0) and the nested
  `public record SubNativeSegment(int kind, int chainId, long byteLen, long blockOffset, long chainBase)`.
* `.../mem/FileBytes.java` — package-visible `int getLayerCount()`, `long getLayerSize()`,
  `int getOriginalChainId(int layer)`, `boolean isShadowSparse(int layer)`.
* `.../mem/FileBytesSubMemoryBlock.java` — the `getNativeSegments()` override above.
* `.../mem/MemoryBlockDB.java` — image layout from segments, `FileBytesSubMemoryBlock` gate, and
  `getFileBytesSkipped()` / `countFileBytesSkipped()`.
* `.../mem/MemoryBlockNativeReadTest.java` — three tests replace the "never routed" one:
  `testFileBytesSpanIsServedFromTheOriginalChain`, `testFileBytesSpanIsNotServedOnceItHasBeenWritten`,
  `testSmallFileBytesAreNeverServed`.
* `.../mem/MemoryBlockNativeDifferentialTest.java` — the independent model now predicts served
  FileBytes bytes and gated FileBytes reads instead of a hard zero; the corpus draws three shapes of
  file-bytes span (large and untouched → served, large and written → gated, no bigger than the span →
  gated).

`MemSliceOracle` and `MemSliceOracleTest` are untouched: the oracle reads only
`getNativeServedReads()`, `getNativeServedBytes()` and `getMemFallbackWarnings()`, none of which this
change redefines, and nothing in it depends on the `-12` gap count.

No Rust change was needed: ABI v2 already validates `chain_base`, rebases a window onto it
(`native/ghidra-native/src/db/mem.rs`, `resolve()`), and serves kind 4 exactly like a buffer span. The
`-12` gap arm in `MemoryBlockDB.readNative` stays as a defensive path.

## Verification

Kernel: `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`, sha256
`da0a0b3aa6…a62aa8b7`, matching `ghidra_native_build.properties`; every test log carries
`L1 native memory view ACTIVE … abi=0x10001`.

```
.\gradlew.bat --offline --console=plain :SoftwareModeling:test \
    --tests 'ghidra.program.database.mem.*' \
    --init-script docs/programdb/tools/native-managed.init.gradle
.\gradlew.bat --offline --console=plain :DB:test \
    --init-script docs/programdb/tools/native-managed.init.gradle
```

The init script is required: without `ghidra.db.nativeBufferMgr.dll` nothing is found and every native
test skips green (that is how the first run of this work looked: "no usable DLL, staying on the Java
path").

Aggregated from the JUnit XML, never from the console (the test tasks run with `ignoreFailures=true`):

| task | XML dir | tests | failures | errors | skipped |
| --- | --- | --- | --- | --- | --- |
| `:SoftwareModeling:test --tests 'ghidra.program.database.mem.*'` | `Ghidra/Framework/SoftwareModeling/build/test-results/test` | 70 | 0 | 0 | 0 |
| `:DB:test` | `Ghidra/Framework/DB/build/test-results/test` | 490 | 0 | 0 | 8 |

Per-class detail in `junit-softwaremodeling-mem.txt` (6 classes: `FileBytesTest` 10,
`MemBlockDBTest` 37, `MemoryBlockNativeDifferentialTest` 3, `MemoryBlockNativeOutcomeTest` 5,
`MemoryBlockNativeReadTest` 10, `MemSliceOracleTest` 5) and `junit-db.txt` (32 classes, including
`db.NativeMemoryViewTest` 11/0/0/0, `db.ChainedBufferNativeTest` 28/0/0/0,
`db.ChainedBufferNativeDifferentialTest` 3/0/0/0). The 8 skips are the same environment skips as on
`724c299b29`.

### The tests were red first

`red-check.txt` (console log: `red-check.log`) records one run with the feature switched off
(`FileBytesSubMemoryBlock.getNativeSegments()` returning `null` unconditionally):

```
MemoryBlockNativeReadTest > testFileBytesSpanIsServedFromTheOriginalChain:
    every byte of a FileBytes span must come from the kernel expected:<20000> but was:<0>
MemoryBlockNativeDifferentialTest > testRandomReadsAgreeWithTheJavaPath:
    the kernel must serve the file-bytes bytes the model expects expected:<7350> but was:<0>
```

Both fail on the byte count the kernel reports, not on a structural assertion, so the green run below
is the same assertion being satisfied.

### How many bytes the kernel actually serves now

* `MemoryBlockNativeReadTest.testFileBytesSpanIsServedFromTheOriginalChain`: one 20000-byte read over a
  window that starts at `fileBytesOffset = 40000` of a 0x10000-byte file and crosses two chain nodes,
  plus a one-byte `getByte` at the end → `view.fileBytesHits` moves by exactly **20001**, the bytes
  equal `fileBytes.getModifiedBytes(...)`, `getNativeFaultCode() == 0`, and no gap or warning is
  counted.
* `MemoryBlockNativeReadTest.testFileBytesSpanIsNotServedOnceItHasBeenWritten`: after
  `fileBytes.putByte(fileOffset + 123, 0x77)` the same window moves the counter by **0**,
  `getFileBytesSkipped()` by exactly **1**, answers the modified byte, and still reports 0 faults and
  0 fallback warnings.
* `MemoryBlockNativeDifferentialTest`, 300 rounds (seed `20261207L`), 119 blocks carrying a
  `FileBytes` span:

  ```
  kinds={bitmap=109, buf=174, bytemap=123, fb=119, uninit=126}
  fileBytesJavaReads=42 fileBytesServedReads=24 fileBytesHits=7350 fileBytesGaps=54
  servedNatively=128 uninitializedRefused=93 faults=1
  ```

  `fileBytesHits=7350` is the model's prediction and the kernel's counter, and they are asserted equal;
  `fileBytesGaps=54` is likewise the model's prediction of every gated read (also asserted). The 42
  file-bytes reads that stay in Java are the corpus's written and too-small files. Every read still
  answers byte-for-byte what the Java map answers.
