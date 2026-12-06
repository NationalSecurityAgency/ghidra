# Zero-copy page views: controlled probe, 2026-12-06

Branch `l1/zerocopy` @ `b20b28706f` (base `8d5541be86`, `l1/btree`).
Machine: this workstation, idle. Corpus: `C:\Program Files\Notepad++\notepad++.exe`,
8,546,288 bytes, sha256 `C52C9ED2…B3CF`, 8811 decompiled sections.
Probe: `analyzeHeadless` + `B1OpenCycleScript.java -importPhase true`, full analysis,
`-expectNative true -expectNativeTable true` for the native legs, all three
`ghidra.db.native*` switches false for the Java leg. Every run used a fresh project
directory. Import wall time from `Stopwatch` around the process; the script printed
`B1_RESULT PASS` in every run listed.

## Import wall time

| leg | runs (s) | median |
|---|---|---|
| OFF, Java buffers and tables | 98.8 / 98.6 / 100.9 | **98.8** |
| ON, copied page round trip (base commit) | 123.7 / 121.8 / 124.4 | **123.7** |
| ON, zero-copy page views (this branch) | 105.1 / 106.9 / 107.5 / 108.4 / 110.2 | **107.2** |

- zero-copy vs copied: **−16.5 s (−13.3%)**
- zero-copy vs Java: **+8.4 s (+8.5%)**, down from **+24.9 s (+25.2%)** for the copied path
- the 110.2 s run carried the crossing counters (see below); the clean four have a
  105.1–108.4 s spread, so the median of the clean set is 107.2 s

Open / read-write / undo / redo / save cycle (single pair, same protocol, `-process`):
zero-copy 31.3 s vs copied 41.2 s, both `B1_FUNCTIONAL readWrite=true undo=true redo=true`
and `B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false`.

## What crossed the boundary

`BufferMgr` dispose line of the main `LocalManagedBufferFile` manager, ON leg:

```
handleCalls=18,063,566 viewReleases=9,031,776 materialisedReleases=0
viewToArrayBytes=284,662,185 arrayToViewBytes=70,370,819 viewScalarReads=77,217,118
```

- 9.03 M page releases, **every one a view**, zero `getData()` materialisations.
- 284.7 MB still leave a page through a `byte[]` accessor and 70.4 MB arrive that way
  (record payloads, `ChainedBuffer` ranges). At the measured 118 GB/s array-copy rate
  that is about 3 ms per run — 0.04% of the 8.4 s residual, so the remaining copy paths
  are not worth touching.
- 77.2 M scalar reads (`getByte/getInt/getShort/getLong`) go straight to the page.
- The remaining +8.4 s over the Java leg is 27.1 M crossings plus their bookkeeping
  (about 310 ns per page round trip); that is call granularity, not copying.

## Reproduce

1. Build: `cargo build --release --offline --target-dir target-l1table`;
   `gradle -p . :DB:jar --configure-on-demand`; then write
   `build/resources/main/ghidra_native_build.properties` with
   `ghidra.native.kernel.sha256=<sha256 of the built DLL>` and
   `jar uf build/libs/DB.jar -C build/resources/main ghidra_native_build.properties`
   (the jar is rejected with `build-id mismatch … backend disabled` otherwise).
2. Install `DB.jar` into `Ghidra/Framework/DB/build/libs` and the DLL into
   `Ghidra/Framework/DB/build/os/win_x86_64` of the runtime being probed, and make sure
   `SoftwareModeling.jar` matches the same build (a stale one produces
   `DBRecord schema mismatch` during import).
3. Run the two probe commands with the JVM switches listed above; enable
   `-Dghidra.db.nativeViewStats=true` to get the crossing counters.

## Correctness

- 386 native unit tests (`cargo test --release --offline --lib`) pass, including five
  view-specific ones.
- Both probe legs print `B1_RESULT PASS`.
- `:DB:test`: 437 tests, one failure
  (`RecoveryFileNativeTest.l0OnWithB1OffStillUsesJavaRecovery`, `assertTrue(owner.isNative())`);
  the same test fails identically on the untouched base commit `8d5541be86`, because the
  JUnit JVM cannot load a build-id-stamped DLL in this checkout.
