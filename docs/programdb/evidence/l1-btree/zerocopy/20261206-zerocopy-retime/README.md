# Zero-copy + guard fix vs copy path: retime, 2026-12-06 (evening)

Branch `l1/zerocopy` @ HEAD `1585f5ff17` ("hold the zero-copy view invariants on both
sides of the boundary") against the copy-path build of `l1/btree` @ `8d5541be86`
(parent of `b20b28706f`). Machine: this workstation, no build/test process running.
Only **ratios** are reported; absolute seconds on this box move by more than 2× between
sessions (see "Absolute times" below).

Two legs:

| leg | runtime artifacts |
|---|---|
| **T2** | `D:\prog\github\ghidra-l1zc` HEAD: DLL `target-l1table/release/ghidra_native.dll` sha256 `A9C91DA8…3D971`, 1,116,160 B; `:DB:jar` 473,102 B stamped with that hash |
| **T0** | `%TEMP%\l1zc\baseline-l1btree\`: `DB.jar` 466,144 B sha256 `712F58B9…344C`, `ghidra_native.dll` 1,095,680 B sha256 `D3A46A4A…1B5` (pre-stamped, jar's embedded `ghidra.native.kernel.sha256` equals the DLL hash) |

Both legs run against the `D:\prog\github\ghidra` runtime with `DB.jar`,
`ghidra_native.dll` and `SoftwareModeling.jar` (from `l1btree`, 4,951,107 B) swapped in;
runtime restored to its original hashes afterwards (see `timings.txt`).

Artifact provenance checks (not taken on trust):

- `ghidra_native.dll` rebuilt from the clean HEAD tree: `cargo build --release --offline
  --target-dir target-l1table` (8.5 s, warnings only), then `gradle -p . :DB:jar`
  (`BUILD SUCCESSFUL`), then build-id stamp written **after** the gradle build
  (`build/resources/main/ghidra_native_build.properties`,
  `ghidra.native.kernel.sha256=<DLL sha256>`) and `jar uf` — the jar the gradle build
  produced carried no stamp, so the ordering requirement was actually exercised.
- T2 `db/buffers/BufferMgr.class` (39,918 B) contains the strings from the guard commit
  (`unreleased (first unreleased buffer id=`, `Cannot release buffer `,
  `requireNoOutstandingViews`, `viewReleases`); the T0 class (35,969 B) contains none of
  them. So the two legs really are guard vs pre-guard code, not a stale jar.
- Every round: `installed_dll_sha256 == dll_sha256` (checked by the installer, which
  throws on mismatch), log shows `native buffer manager ACTIVE`, and
  `build-id mismatch` / `backend disabled` never appears (`0` invalid-state lines in all
  four logs).

## Protocol

`analyzeHeadless` + `B1OpenCycleScript.java -importPhase true` on
`C:\Program Files\Notepad++\notepad++.exe` (`x86:LE:64:default`, full analysis), fresh
project directory per round, identical JVM switches on both legs:
`-Xmx2g -Dghidra.db.nativeBufferMgr.dll=… -Dghidra.db.nativeTable.dll=… --enable-native-access=ALL-UNNAMED
-Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true
-Dghidra.db.nativeTable.enabled=true -Dghidra.db.nativeViewStats=true`.
Order **T2, T0, T2, T0**; import wall time from a `Stopwatch` around the headless process,
plus the peak `TotalProcessorTime` of the JVM process tree and 3 s CPU-clock samples.

## Results

| round | leg | import wall (s) | JVM CPU (s) | handleCalls | viewReleases | materialisedReleases | tableCalls | B1_RESULT | exit |
|---|---|---|---|---|---|---|---|---|---|
| r1 | T2 | 236.778 | 345 | 18,087,043 | 9,043,515 | 0 | 12,440,613 | PASS | 0 |
| r2 | T0 | 273.267 | 412 | 18,103,247 | — (no views) | — (no views) | 12,817,247 | PASS | 0 |
| r3 | T2 | 256.604 | 397 | 18,093,741 | 9,046,864 | 0 | 12,710,853 | PASS | 0 |
| r4 | T0 | 275.509 | 406 | 18,098,207 | — (no views) | — (no views) | 12,637,908 | PASS | 0 |

`handleCalls` / `viewReleases` / `materialisedReleases` are the `L1-B1 BufferMgr dispose
impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile` line (the main program
database); `tableCalls` is `B1_NATIVE_TABLES eligible=57 native=57`. T0's `BufferMgr`
has no view layer, so it emits no `viewReleases`/`materialisedReleases` field at all;
absent means zero views were taken, i.e. the copy path.

### Ratios (this is the whole result)

| comparison | T2/T0 | T2 faster by | speedup |
|---|---|---|---|
| pair 1 (r1/r2) | **0.8665** | 13.4 % | 1.154× |
| pair 2 (r3/r4) | **0.9314** | 6.9 % | 1.074× |
| mean of legs (246.691 / 274.388 s) | **0.8991** | 10.1 % | 1.112× |
| geometric mean of the two pair ratios | **0.8983** | 10.2 % | 1.113× |

JVM CPU seconds, which do not depend on machine load, give the same direction and size:
371.0 s vs 409.0 s = **0.907**, so this is CPU work, not just scheduling luck.

### Counter consistency (same workload, same implementation)

| counter | T2 (r1, r3) | T0 (r2, r4) | spread over all four rounds |
|---|---|---|---|
| handleCalls | 18,087,043 / 18,093,741 | 18,103,247 / 18,098,207 | **0.09 %** (all inside 18.0–18.2 M) |
| viewReleases | 9,043,515 / 9,046,864 (0.04 % apart) | 0 (field not emitted) | — |
| materialisedReleases | 0 / 0 | n/a (no views exist) | exact |
| tableCalls | 12,440,613 / 12,710,853 | 12,817,247 / 12,637,908 | 2.98 % |
| `B1_OPEN handleCalls` | 18,080,236 / 18,086,934 | 18,096,440 / 18,091,400 | 0.09 % |

- handleCalls and viewReleases are tight invariants: the four rounds did the same import
  and the same 9.05 M page hand-offs, so the ratio compares like with like.
- `tableCalls` is *not* an exact invariant: two runs of the identical T2 binaries are
  2.2 % apart (12.44 M vs 12.71 M), and the T2/T0 medians differ by only 1.2 %
  (12.58 M vs 12.73 M). It confirms the same 57 table managers went native in every
  round, but it cannot be used as a tighter identity check.

## Verdict

- Zero-copy with the guard fix is faster than the copy path in both interleaved pairs,
  T2/T0 = 0.87 and 0.93, pooled **0.90 (≈1.11×)**. The guard did not eat the gain.
- The guard's own cost is below this machine's noise floor: the post-guard T2 legs
  (236.8 / 256.6 s, mean 246.7) match the pre-guard zero-copy legs measured earlier today
  at `b20b28706f` on this machine (244.5 / 248.4 s, mean 246.4) — ratio **1.001**. That
  comparison is supporting only: those variant trees have since been deleted, so their
  provenance cannot be re-verified now, and the same-implementation wall spread here is
  8 % (T2) / 0.8 % (T0).
- With that spread, a guard overhead below ~±10 % is not resolvable by this method; what
  the data do show is that no overhead large enough to cancel the ~10 % edge appears.

## Absolute times (why only ratios)

The same two probes took 105–124 s in `../20261206-zerocopy-probe/RESULT.md` earlier on
this machine with the same counters. Today every leg is ~2.2× slower (236–276 s) while
the CPU clock stays at 2017 MHz (`clock_max=3601` for one 3 s sample in r4, i.e. brief
turbo). `handleCalls` is unchanged, so the workload is identical and the box is simply
slower/hotter tonight. Absolute seconds across sessions are therefore not comparable;
the interleaved pair ratios above are what the run measures.

## Reproduce

1. `cargo build --release --offline --target-dir target-l1table` in
   `D:\prog\github\ghidra-l1zc\native\ghidra-native`; `gradle -p . :DB:jar
   --configure-on-demand --console=plain`; then write
   `build/resources/main/ghidra_native_build.properties` and
   `jar uf build/libs/DB.jar -C build/resources/main ghidra_native_build.properties`.
2. `install-one.ps1 -Variant T2|T0` (copies DLL + jar into the `D:\prog\github\ghidra`
   runtime, copies `l1btree`'s `SoftwareModeling.jar`, verifies the installed DLL hash).
3. `run-one.ps1 -Variant T2|T0 -Tag rN` — fresh `build/probe/retime/rN-<leg>/project`,
   writes the `run.cmd` wrapper (the `-scriptPath` argument contains `;`), runs headless,
   appends one line to `timings.txt`.
4. `install.ps1 -Which restore`, then compare the three runtime files with
   `D:\prog\github\ghidra-l1btree\build\l1-btree-g6\runtime-backup\original-hashes.json`.

Driver scripts: `%TEMP%\l1zc\retime\{install-one.ps1,run-one.ps1,stats.ps1}`.
Raw logs for the four rounds: `raw/import-r{1..4}-{T2,T0}.log`.
