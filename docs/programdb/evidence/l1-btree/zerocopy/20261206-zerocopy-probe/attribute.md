# Zero-copy probe — build identity, correctness, and timing attribution (2026-12-06)

Corpus: `C:\Program Files\Notepad++\notepad++.exe` (8,546,288 B), full-analysis import via
`analyzeHeadless` + `B1OpenCycleScript.java -expectNative true -expectNativeTable true -importPhase true`
(`C:\Users\qiang\AppData\Local\Temp\l1zc\probe-on3.cmd`), fresh project dir per run, runtime under test
is `D:\prog\github\ghidra`.

## 1. Variants

| variant | worktree | commit | worktree state | DLL (target-l1table/release/ghidra_native.dll) | DB.jar |
|---|---|---|---|---|---|
| T0 | `D:\prog\github\ghidra-zc-a` | `8d5541be86123be7eb6b08cb78a8a80b051eb6e5` | clean, pristine | 1,095,680 B sha256 `8CC21D706AA28688BA2EF7C6DC4464A329A7457C3D03D8A873DAD9760091DD05` | 466,146 B, content `07dc2adbb1e27391…`, 158 entries |
| T1 | `D:\prog\github\ghidra-zc-b` | `8d5541be86…` + eviction hunk | 1 modified file (`native/ghidra-native/src/db/bmgr.rs`) | 1,095,680 B sha256 `7F87CB407415619BBD118C93EDB400BA7DA2A34A47811261C5D779DE6F039566` | 466,147 B, content `0acb735bfe981ffe…`, 158 entries |
| T2a | `D:\prog\github\ghidra-zc-c` | `bc2c668b69…` + 15:57 diff | zero-copy, **pre-guard** snapshot | 1,116,160 B sha256 `928B757E8B2D9270C6E540A8674B26F6F1AE683973EC4D88708AA88178CE680B` | 472,323 B, content `b363752435aaa08f…`, 159 entries |
| T2b | `D:\prog\github\ghidra-zc-c` | `bc2c668b69…` + 16:45 diff | zero-copy **with the newest uncommitted guards** (current l1zc tree) | 1,116,160 B sha256 `769E890EDE578159CDDB36413159C90ECCC7654B2ADDAA09DA3538D05CE371AF` | 473,102 B, content `CC6A141B4394C2D8…`, 159 entries |

"Content digest" = sha256 over the sorted `entry sha256` list of the extracted jar, hence insensitive to
zip timestamps (which change on every re-stamp; the per-round `jar_sha256` in `install-*.txt` therefore
differ for the same variant and are not a usable identity).

Every jar carries exactly one `ghidra.native.kernel.sha256` entry equal to its DLL hash, and every run log
shows `L0 native buffer manager ACTIVE dll=…\ghidra_native.dll abi=0x10000`, so the native backend was
accepted in all rounds.

### Isolation proofs

* **T0 vs T1** — extracting and hashing every entry shows **exactly one** differing entry out of 158:
  `ghidra_native_build.properties` (which must differ, the DLLs differ). 0 entries added or removed, so the
  Java side of T1 is byte-identical to the baseline. Source difference is one hunk: baseline
  `get_cache_buffer` (T0 `native/ghidra-native/src/db/bmgr.rs:1141-1154`) evicted
  `self.nodes[self.cache_tail].prev_cached` unconditionally; T1 walks back from the tail and skips
  candidates with `self.nodes[old].locked || self.nodes[old].buffer.is_none()`.
  No placeholder was needed — the transplanted loop touches only baseline fields (`cache_tail`,
  `prev_cached`, `locked`, `buffer`, `id`, `HEAD`, `unload_cached_node`, `take_from_cache`), so it
  compiles against the pristine baseline without any `views` field; `cargo build` exit 0.
* **T0 vs T2a/T2b** — 5 changed entries (`db/buffers/BufferMgr.class`, `db/buffers/DataBuffer.class`,
  `db/buffers/NativeBufferMgrBackend.class`, `db/buffers/NativeBufferMgrBackend$Scratch.class`,
  `ghidra_native_build.properties`) plus 1 new class `db/buffers/NativeBufferMgrBackend$PinnedPage.class`.

## 2. Build identity per round

Each round re-stamps and re-installs the variant before running, and the installed DLL/jar hashes are
verified against the built ones; `install-<tag>-<variant>.txt` records `installed_dll_sha256` =
`dll_sha256` and `installed_jar_sha256` = `jar_sha256` (`install_ok=true`) in every round, so the binary
under test was constant within each round by construction.

Why the per-round jar SHA-256 values differ while the build is the same: `install-variant.ps1` re-runs
`jar uf` to stamp `ghidra_native_build.properties`, and every `jar uf` rewrites the zip, so entry
timestamps change. Proof of content identity: rebuilding T2b from the same patch
(`D:\prog\github\ghidra-zc-d`, now removed) produced `jar_len=473102`, `entries=159`,
`content_digest=CC6A141B4394C2D8…` — identical to the T2b build — while its file sha256 was
`28CE95593B5D2516DA9B088D0BE88C6A431DC9B8FB6B97503251F69CD2002BE4`, different from the r6
(`D32B00086B80…`) and r8 (`C5DC92E45B95…`) stamps. The stamped property content is identical in all of
them because it carries the DLL hash, and the DLL hash is identical per variant.

| round | variant | DLL sha256 (first 12) | DB.jar len | wall s | tableCalls | handleCalls | viewReleases | materialised | `Invalid buffer state` | `B1_RESULT` |
|---|---|---|---|---|---|---|---|---|---|---|
| r1 | T0 | `8CC21D706AA2` | 466,146 | 278.128 | 12,768,512 | 18,119,717 | – | – | 0 | PASS |
| r1 | T1 | `7F87CB407415` | 466,147 | 284.317 | 12,601,586 | 18,124,373 | – | – | 0 | PASS |
| r1 | T2a | `928B757E8B2D` | 472,323 | 229.193 | 12,483,739 | 18,064,923 | 9,032,455 | 0 | 0 | PASS |
| r2 | T0 | `8CC21D706AA2` | 466,146 | 350.035 | 12,894,929 | 18,093,393 | – | – | 0 | PASS |
| r2 | T1 | `7F87CB407415` | 466,147 | 269.494 | 12,868,955 | 18,125,093 | – | – | 0 | PASS |
| r2 | T2a | `928B757E8B2D` | 472,323 | 240.318 | 12,332,613 | 18,052,556 | 9,026,254 | 0 | 105 (35 ERROR) | PASS |
| r3 | T0 | `8CC21D706AA2` | 466,146 | 272.058 | 12,576,285 | 18,093,257 | – | – | 0 | PASS |
| r3 | T2a | `928B757E8B2D` | 472,323 | 234.826 | 12,696,810 | 18,058,756 | 9,029,355 | 0 | 99 (33 ERROR) | PASS |
| r4 | T1 | `7F87CB407415` | 466,147 | 281.186 | 12,685,455 | 18,089,167 | – | – | 0 | PASS |
| r5 | T0 | `8CC21D706AA2` | 466,146 | 277.015 | 12,521,707 | 18,094,651 | – | – | 0 | PASS |
| r6 | T2b | `769E890EDE57` | 473,102 | 244.497 | 12,751,421 | 18,058,552 | 9,029,252 | 0 | 105 (35 ERROR) | PASS |
| r7 | T1 | `7F87CB407415` | 466,147 | 293.327 | 12,647,378 | 18,094,749 | – | – | 0 | PASS |
| r8 | T2b | `769E890EDE57` | 473,102 | 248.355 | 12,469,534 | 18,070,367 | 9,035,177 | 0 | 0 | PASS |

Open phase (T2b, re-run): `B1_OPEN impl=NATIVE handleCalls=9,834,032`, `B1_KERNEL available=true abi=0x10000`,
`B1_NATIVE_TABLES eligible=59 native=59 tableCalls=10,496,185` (then 59), `B1_FUNCTIONAL readWrite=true
undo=true redo=true`, `B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false`,
`B1_RESULT PASS expectNative=true expectNativeTable=true importPhase=false`, `REPORT: Save succeeded`,
dispose `viewReleases=4,920,247` `materialisedReleases=0`.

## 3. Medians and deltas

| variant | rounds | median s |
|---|---|---|
| T0 (copy path) | 278.128, 350.035, 272.058, 277.015 | **277.6** |
| T1 (+ eviction only) | 284.317, 269.494, 281.186, 293.327 | **282.8** |
| T2a (zero-copy, pre-guard) | 229.193, 240.318, 234.826 | **234.8** |
| T2b (zero-copy + guards) | 244.497, 248.355 | **246.4** |

* **T2b − T0 = −31.2 s (−11.2 %, ratio 0.888)**
* T2a − T0 = −42.8 s (−15.4 %, ratio 0.846)
* **T1 − T0 = +5.2 s (+1.9 %, ratio 1.019)**
* T2b − T1 = −36.4 s
* T2b − T2a = +11.6 s (+4.9 %)

Data-volume comparability: `handleCalls` 18.05–18.13 M (0.4 % spread), `tableCalls` 12.33–12.89 M
(4.4 % spread) over all 13 runs. Only the T2 family has views at all (`viewReleases` 9.03 M, identical to
±0.1 %, `materialisedReleases=0` and `viewToArrayBytes=arrayToViewBytes=viewScalarReads=0` in every T2 run).
T0/T1 cannot produce the view counters, so cross-variant comparability rests on `handleCalls`/`tableCalls`.

## 4. Machine state and why absolute seconds are inflated

The identical scripts measured 105.1–124.4 s earlier today (115.5 s at 15:52 for the phase-1 run); the
rounds above measure 229–350 s. That ≈2.2× inflation is uniform across variants with one outlier (T0 r2,
350 s). Causes, in order of evidence:

* the probe JVM itself uses 350–423 CPU-s per run, i.e. ~1.4 cores sustained;
* machine-wide CPU during runs averaged 33 % of 16 logical CPUs (≈5 cores) while the JVM needed 1.4 —
  other agents' work on the same 8-core Ryzen 7 7745HX package (`decompile` helper processes with up to
  35 s CPU each, DeepSeekRuntime, Gradle daemons, Chrome);
* `Win32_Processor.CurrentClockSpeed` 2017 MHz against `MaxClockSpeed` 3601 MHz; adapter on AC
  (`BatteryStatus 2`), battery 96 %.

Ambient load cannot be removed from this machine, so absolute seconds must not be compared with the
earlier 105–124 s series; only ratios within this session are used. Note the pre/post-guard comparison
(T2a vs T2b) additionally spans different wall-clock windows, so its +4.9 % is consistent with, but not
proof of, guard cost.

## 5. Attribution

* **Zero-copy views: all of the win.** Between −31 s (−11 %) and −43 s (−15 %) depending on which
  zero-copy snapshot is used; in ratio terms 0.85–0.89× the copy path. The earlier series' ratio
  (107/123.5 = 0.866) sits in the same band.
* **`get_cache_buffer` eviction change: +2 % or nothing.** +5.2 s on the median with round spread
  ±12 s and the sign flipping between r1/r2 (T1 faster in r2, slower otherwise). Mechanistically it can
  only add work (it scans the cache list backwards and can refuse an eviction) — it is a correctness guard,
  not an optimisation. Resolution limit of this design is ≈±10 s, so "≈0" means "< 10 s", not exactly zero.
* **New uncommitted guards: about +5 % of the zero-copy gain** (+11.6 s, i.e. they give back roughly a
  third to a quarter of what zero-copy saves), consistent with per-release `HashSet`/`HashMap` bookkeeping
  being added on the ≈9 M view-release and 18 M handle paths.

## 6. Correctness — the guard question

The pre-existing `create_buffer_view` rejection is what misfires, not the new mutual-exclusion guard:

```
ERROR Unexpected Exception: java.io.IOException: Invalid buffer state
ghidra.framework.model.DomainObjectException caused by: java.io.IOException: Invalid buffer state
Caused by: java.io.IOException: gn_bmgr_create_buffer_view: Invalid buffer state
```

It never appears in any T0 (4 runs) or T1 (4 runs) log. It appears in **5 of 8** zero-copy runs: phase-1
l1zc 15:52, r1-T2a was clean, r2-T2a (105 copies / 35 ERROR lines), r3-T2a (99 / 33), r6-T2b (105 / 35),
r8-T2b clean, and the open-phase run on T2b (WARN/ERROR from `WindowsResourceReferenceAnalyzer`). Failing
call sites observed: `db.FixedKeyNode.<init>` via `CallingConventionDBAdapterV0.getCallingConventionId`
(`ApplyDataArchiveAnalyzer`), and now `WindowsResourceReferenceAnalyzer`. In every case the run still ends
with `REPORT: Save succeeded`, exit 0 and `B1_RESULT PASS`; the analyzer transaction that hit the error is
aborted. Clean logs are 36 KB, misfiring logs 185–194 KB.

Reading: a page locked by a transaction pin (or recycled with its buffer freed) is handed out to a caller
that then creates a zero-copy view over it, and the reuse check added in `b20b28706f`
(`native/ghidra-native/src/db/bmgr.rs:1519-1526`, committed, not part of the uncommitted diff) refuses it
with a fatal `DomainObjectException`. The new uncommitted guards (`pinned` refusal in `pin_buffer_view`,
`views` refusal on dispose/delete, `outstandingViews`/`managerGeneration` in `BufferMgr.java`) did **not**
remove it: it still occurs 1 of 2 runs on T2b. So this is a real misfire of a guard, intermittent but
frequent, on real load — it is not fatal to the headless run, but it silently abandons analyzer work.

## 7. Gaps

1. The phase-1 (15:52) full-import log is unrecoverable: `probe-on3.cmd` writes the fixed path
   `D:\prog\github\ghidra-l1zc\build\probe\on3.log`, which round r1 truncated at 16:00:55. Its key lines are
   quoted in §6 from the session transcript; r6/r8 now supply equivalent raw import logs.
2. `probe-open-zc.cmd` cannot be run against an empty project (`-process` mode needs `proj1`, and the batch
   file's `Press any key` prompt hangs a hidden window). It was run here against a copy of r8's imported
   project; log in `raw/open-T2b.log`.
3. Ambient load means absolute seconds are not comparable with the earlier 105–124 s series.
