# RESULT — one G6 pair (OFF/ON) on notepad++.exe, master after the L1+C1 merge

Measurement, NOT a gate verdict: n=1, dispersion skipped by design, resolution declared `low`
→ `stats.json` verdict `UNDECIDED`, reason `n<3`. The numbers below are usable as a gate
judgement ("did the merge change the ON/OFF relationship?") and NOT as magnitude evidence.

Corpus: `C:\Program Files\Notepad++\notepad++.exe`, 8,546,288 B,
SHA256 `C52C9ED2EC6D0B5B3F243B29F2124F98DB56B6BA92BB42A9AF2665709464B3CF`, decompiled 8,811.
Tree under test: `D:\prog\github\ghidra` (master), `source-hashes.json` pins
`head = 459ad6fe0a6ac99bfd9d48547b76a4795956d06f` (branch `master`). Order OFF→ON, one pair.

Note: master advanced while the pair ran (`28047bb1f8`, `32f75107d6`, `5cd83342be` landed
23:1x–23:5x), which is why `stats.json` names commit `5cd83342be33377b6aeabc4990187d14e2c532f2`.
`git diff --stat 459ad6fe0a 5cd83342be` is **docs-only** (14 files under `docs/programdb/`),
so the measured Java/Rust sources are exactly the pinned head; `source-hashes.json` is the
authoritative record of what was built.

| leg | import wall (s) | open wall (s) | Δ import vs OFF | Δ open vs OFF |
|---|---|---|---|---|
| OFF (java)   | 214.545 | 886.581 | — | — |
| ON (native)  | 257.874 | 925.438 | **+43.329 s → 1.202×** | +38.857 s → 1.044× |

`stats.json`: `offMedian 214.545 / onMedian 257.874` (import), `886.581 / 925.438` (open);
`marginImport 21.4545`, `marginOpen 88.6581`; `overall UNDECIDED`.

## Op-level counters (from metrics.json)

| phase | nativeTables | handleCalls | tableCalls | fallbackWarnings | truncatedSections |
|---|---|---|---|---|---|
| import (OFF, java)  | 0/57  | 0 | 0 | 0 | 0 |
| import (ON, native) | **57/57** | 8,539,648 | 12,533,425 | **0** | **0** |
| open (OFF, java)    | 0/58  | 0 | 0 | 0 | 0 |
| open (ON, native)   | **58/58** | 990 | 9,533 | **0** | **0** |

`handleCalls` for the native legs is the `L1-B1 BufferMgr dispose impl=NATIVE` counter; the open
leg additionally records `B1_AFTER_SAVE handleCalls=7723` and a 2,737,949-call dispose aggregate
from the analysis/decompile traffic. Native backends were verified live per leg
(`L0 native buffer manager ACTIVE`, `L1 native table ACTIVE`, `L1 native chained buffer ACTIVE`,
`native buffer manager` build-id never mismatched); the java legs ran with all three
`ghidra.db.native*.enabled=false`, same DLL on the classpath in both legs.

## Correctness

`round-1-native/compare.json` = **PASS**, `sections 8/8`, `knownNd 0`, `decompiled 8811`
(program 14, functions 8811, symbols 61647, instructions 363996, references 138277,
dataTypes 1192, definedData 66895 — golden and candidate identical). Java leg also PASS 8/8;
`java-golden/self-compare.json` PASS 8/8 before the pair, so the golden export itself is clean.

## Artifact provenance (measured binaries)

The gate's `runtime-hashes.json` (taken 2026-12-06T23:08:54, before any leg) records:

| artifact | length | SHA256 |
|---|---|---|
| `Ghidra\Framework\DB\build\libs\DB.jar` | 488,973 | `9A7682F4A6D41CCC98A32B0FE463DC37A6374B4DF501BE77D93DB3463287C389` |
| `Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar` | 4,954,334 | `DA578AE2645FEBE9E742D8CBBBDFB9784E228C8F0B690E579B680A01090CDD07` |
| `native\ghidra-native\target-l1table\release\ghidra_native.dll` (the gate's own build output) | 1,224,192 | `EB6B8A795A416A1535D1049882A5236EEAF7C71FE9C8AD46B349F7C562C3626D` |

Because `-Worktree` == `-MainRepo`, the gate's `Copy-Item $wtDll $mainDll` step was a no-op, so
the JVMs actually loaded **`Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll`,
1,224,192 B, SHA256 `D36EA5D4EC5744AE5E657E7E58BBA21FDA4F6DD507038A827F29D16B61DBF88C`**
(the `dll=` field of every `ACTIVE` log line and of `jvmOptions` in both `metrics.json`).

- The jar was produced by the gate's own `cargo build --release --target-dir target-l1table` +
  `gradle :DB:jar :SoftwareModeling:jar` at 23:08:45–53 from the pinned head; `cargo-build.txt`
  and `gradle-jars.txt` are in this directory. `jar-build-id.txt` is empty (no build-id stamp
  was written). The DLL was **not** rebuilt by the run: `build\os\win_x86_64\ghidra_native.dll`
  is the 22:45 build of the merged source, and `459ad6fe0a` is Java-only
  (`BufferMgr.java`, `DataBuffer.java`), so the DLL content is correct for the pinned head —
  confirmed by the jar's embedded `ghidra.native.kernel.sha256 = d36ea5d4…`
  (`Ghidra\Framework\DB\build\resources\main\ghidra_native_build.properties`) matching that DLL,
  by zero `build-id mismatch` lines in all four logs, and by C1-only classes being live
  (`L1 native chained buffer ACTIVE`, `viewReleases` counters).
- After the run the gate restored the pre-run runtime: `build\l1-btree-g6\runtime-backup\`
  holds `DB.jar` `D4ACA293…` (486,288 B), `ghidra_native.dll` `D36EA5D4…`,
  `SoftwareModeling.jar` `DA578AE2…`, and `original-hashes.json` == `restored-hashes.json`
  (identical file SHA256 `A0AB10CE3007…`) — the runtime is back to its prior state, only the
  freshly built `DB.jar` (`9A7682F4…`) is gone.

## How this was run (deviations from `run-l1-btree-g6.ps1`)

The brief's parameter set (`-Rounds 1`, `-Modes`, `-SessionId`, `-RecordOnly`, notepad++ corpus,
predispersion) belongs to the **`l1/btree-next` 889-line runner**; master's
`docs/programdb/tools/run-l1-btree-g6.ps1` is the older 509-line WinHelloCPP variant
(`-Rounds` 2/4/6/8/10, WinHelloCPP corpus, no `-Modes`/`-SessionId`/`-RecordOnly`, no
predispersion). Following the precedent of `../20261206-notepadpp-oldengine-b`, the pair was
run with a **temp copy** of the btree-next runner,
`%TEMP%\g6-master\run-l1-btree-g6-single.ps1`, so that no tracked file had to be edited:

1. `if ($false -and $Modes.Count -eq 2) {  # G6_MASTER_SINGLE_PAIR: dispersion skipped for this run`
   — six predispersion legs suppressed; the `else` branch still writes `predispersion.json`
   (`resolution: low`, `skipped: true`, `values: []`).
2. `$exportScript` → `docs/programdb/tools/ExportStateScriptCaps.java`, an untracked copy of the
   btree-next exporter with the 20000/5000 caps parameterised (master's exporter truncates and
   the gate rejects truncation). Removed after the run.
3. Runtime copies guarded with `if ($wtJar -ne $mainJar)`, because `-Worktree` == `-MainRepo`
   here (a self-copy would have failed); see "Artifact provenance" for which binary each leg
   really loaded and why the DLL in `build\os\win_x86_64\` is the right one for the pinned head.

Invocation (`gate-command.txt`):

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File %TEMP%\g6-master\run-l1-btree-g6-single.ps1
  -Worktree D:\prog\github\ghidra -MainRepo D:\prog\github\ghidra
  -Evidence D:\prog\github\ghidra\docs\programdb\evidence\l1-btree\g6\20261206-master-g6-pair
  -SessionId 20261206-master-g6-pair -Rounds 1 -RecordOnly
```

`-RecordOnly` is load-bearing: a 1-pair run is `UNDECIDED` by construction (`n<3`), and the
runner throws on an UNDECIDED verdict without it. No tracked file was modified at any point —
`git diff --stat` is empty even before/after this run.

## Conclusion

**The 1.63× is gone.** On master the import leg of the ON/native backend costs **1.202×** the
java leg (+43.329 s on 214.545 s) versus **1.63×** on the pre-merge pair
(`8d5541be86`: OFF 97.978 s, ON 159.292 s). The mechanism is visible in the counters:
handleCalls fell from 18,075,170 to 8,539,648 for the same 57-table import, while tableCalls
stayed flat (12.59M → 12.53M) — the zero-copy view removed the per-access materialisation, so
the native path no longer pays a second copy of the Java traffic.

Caveats, in order of importance:

1. n=1, no dispersion ⇒ resolution `low`; a 1.20× vs 1.63× gap is far larger than any plausible
   session noise in the *ratio*, but a single pair cannot bound it.
2. Absolute seconds are not comparable across sessions on this box: the OFF leg alone runs
   214.5 s here versus 98.0 s in the pre-merge session (2.19×), which is why only ratios are
   quoted above.
3. The 0.899 import ratio in `../zerocopy/20261206-zerocopy-retime` is a **native-vs-native**
   comparison (zero-copy view vs copy path), not native-vs-java, and it comes from a different
   session; it must not be chained with these numbers to predict the ON/OFF ratio.
4. The open leg moved to +4.4 % here versus −2.9 % on the pre-merge pair; the open leg is
   dominated by decompilation (8,811 functions, ~14 min) and its single-pair spread swamps that
   difference, so no claim is made about it.

## Harness provenance (added after the run)

master's tracked `docs/programdb/tools/run-l1-btree-g6.ps1` is the 488-line WinHelloCPP harness: it
takes `-Rounds` from `2,4,6,8,10`, has no `-Modes`/`-SessionId`/`-RecordOnly`, hard-codes
`WinHelloCPP.exe` and has no dispersion stage. It cannot take the 8,546,288-byte notepad++ corpus,
so this run used a temporary copy (the same precedent as `../../20261206-notepadpp-oldengine-b`).
That copy is now stored verbatim next to this record so the number is reproducible:

`harness/run-l1-btree-g6-single.ps1` — 861 lines, 56,710 B, sha256
`2D802602D249E600CCB6DC7326523903028A012F32D3ADA98EC507BE1DAFF4AB`, differing from the temp original
only by `if ($false -and $Modes.Count -eq 2) {  # G6_MASTER_SINGLE_PAIR: dispersion skipped for this run`
(the dispersion stage, ~50 min, is skipped; the `else` branch still writes `predispersion.json` with
`skipped: true`).

Consequence for comparison: the pre-merge pair `20261206-notepadpp-oldengine-b` ran through the same
harness copy, so the 1.63× → 1.20× gap is measured with one instrument. It is the *absolute* seconds
that are not comparable (caveat 2).
