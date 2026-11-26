# STEP5 C-CODE: decompiled-C export + semantic comparison — evidence

Scope: extend `docs/programdb/tools/ExportStateScript.java` with a `decompiled`
section, extend `docs/programdb/tools/compare-db.ps1` with a normalized
`decompiled` gate (N6 + KNOWN-ND whitelist), prove the gate is not hiding real
differences, and run the import and open cycles on
`GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe` (110,592 B)
with the native storage switches on and off. Status log:
[STEP5-CCODE-STATUS.md](STEP5-CCODE-STATUS.md). No decompiler bug fixes and no
DLL/DB.jar rebuild were done (see "Deliberately not done").

## Verdict

| item | result |
|---|---|
| decompiled functions exported | 86 of 86 functions, 0 per-function errors |
| C text volume | 138,808 chars / 4,995 lines, 9..360 lines per function |
| import cycle ON vs OFF | PASS, 8/8 sections, decompiled exact 86/86, KNOWN-ND 0, FAIL 0 |
| open cycle ON vs OFF (G3: native wrote, pure Java read) | PASS, 8/8, exact 86/86, KNOWN-ND 0, FAIL 0 |
| import ON vs open ON | PASS, 8/8, exact 86/86 |
| import ON vs open OFF | PASS, 8/8, exact 86/86 |
| all four exports | byte-identical, SHA-256 `FA9721542076F70C...` (629,646 B each) |
| negative control (identifier renamed in one body) | FAIL, 1 function, 4 diff lines, exit 1 |
| pre-existing 7 sections | byte-identical to the pre-change script's export |

Honest note: every one of the four exports is bit-identical, so **the matrix did
not itself exercise N6** — for this 86-function program the decompiler C was
byte-deterministic across all four storage configurations. N6 exists for the
non-determinism the Stage 0 protocol capture found (C++ unordered-map iteration
order) and is exercised by the controls in "Controls", not by the matrix. It was
not needed to turn any failure green, and nothing in the whitelist was used.

## How to run

Export (headless; `-scriptPath` must be the tools directory, JVM options go
through `GHIDRA_HEADLESS_JAVA_OPTIONS`):

```powershell
$env:JAVA_HOME='C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'
$env:GHIDRA_HEADLESS_JAVA_OPTIONS='-Xmx2g'   # add the native switches for an ON run
& .\Ghidra\RuntimeScripts\support\analyzeHeadless.bat <projectDir> <projectName> `
    -process WinHelloCPP.exe -noanalysis `
    -scriptPath 'docs\programdb\tools' `
    -postScript ExportStateScript.java <out.json> [-maxFunctions <n>]
```

Compare:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\docs\programdb\tools\compare-db.ps1 `
    -Golden <a.json> -Candidate <b.json> [-MaxDiffs 5] [-KnownNdPatterns '<regex>[;<regex>...]']
```

`-KnownNdPatterns` takes one `;`-separated string because `powershell -File`
cannot deliver an array (it joins the elements with `,`).

## Export section shape

```json
"decompiled": { "count": 86, "truncated": false,
                "items": [ { "entry": "0x4010e0", "name": "FUN_004010e0", "c": "\r\nvoid __cdecl ..." } ] }
```

- Items are sorted by entry offset (then name); `count` is the TRUE total even
  when `-maxFunctions` caps `items`.
- A function that fails to decompile carries `{"entry":..., "name":...,
  "error":"..."}` instead of `c`; the script continues. Error strings are
  `decompiler openProgram failed: ...`, `decompileFunction returned null`,
  `decompile timed out|incomplete: ...`, `no C output`, `exception: ...`.
- `-maxFunctions <n>` (also `-maxFunctions=n`, `0` = unlimited) sets
  `truncated: true` and appends `"decompiled"` to `truncatedSections`.
- Progress lines: the seven old `EXPORT <section> <count>` lines, then
  `EXPORT decompiled 86`, then `EXPORT_DONE <path>`. An extra
  `EXPORT decompiled_errors <n> ok=<n> error=<n>` line appears only when a
  function failed.
- The key is written between `definedData` and `truncatedSections`, so the
  existing sections' bytes do not move: the new script's export of the probe
  project equals the pre-change script's export for the first 475,644 chars
  (the old file's `"truncatedSections"` marker offset).

## Runs (all under `%TEMP%\step5-ccode\m\`, never a real user project)

| run | project root | command core | native switches |
|---|---|---|---|
| impon | `...\m\impon` (created) | `-import WinHelloCPP.exe -processor "x86:LE:32:default"` + full auto-analysis | both ON + `--enable-native-access=ALL-UNNAMED` |
| impoff | `...\m\impoff` (created) | same | both OFF |
| openon | `...\m\openon` (copy of impon project) | `-process WinHelloCPP.exe -noanalysis` | both ON |
| openoff | `...\m\openoff` (copy of impon project) | same | both OFF (G3 direction) |

ON options: `-Dghidra.db.nativeBuffers.enabled=true
-Dghidra.db.nativeBufferMgr.enabled=true --enable-native-access=ALL-UNNAMED -Xmx2g`.
OFF options: `-Xmx2g` only, so the only difference between paired runs is the
storage layer. Native engagement, from `impon.log` (verbatim):

```
INFO  L0 native buffer manager ACTIVE dll=D:\prog\github\ghidra\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000
INFO  L0 native buffers ACTIVE dll=D:\prog\github\ghidra\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000
WARN  L0 native BufferMgr: LocalManagedBufferFile sources are not supported by the S1 native kernel (no change-map support) - this instance falls back to Java BufferMgr
[L0] nativeBuffers downcalls=11933
```

openon adds `[L0] nativeBufferMgr downcalls=1997` and
`[L0] nativeBuffers downcalls=919`. No `build-id mismatch` warning appeared in
any run, and `impoff.log`/`openoff.log` contain no native lines at all. The
`LocalManagedBufferFile` fallback warning is the known boundary, not a defect:
the buffer manager falls back to Java for instances carrying a change map, while
the file plane stays native.

## Section counts (identical in all four exports)

| section | count | truncated |
|---|---|---|
| functions | 86 | false |
| symbols | 948 | false |
| instructions | 3045 | false |
| references | 1232 | false |
| dataTypes | 272 | false |
| definedData | 1094 | false |
| decompiled | 86 | false |

## Comparison results (all four combinations)

Every pair prints `SECTION_LIST: program, functions, symbols, instructions,
references, dataTypes, definedData, decompiled` and
`WHITELIST (decompiled KNOWN-ND): none`.

**T1 import cycle: `impon.json` vs `impoff.json`** — exit 0

```
[1/8] program       PASS  counts and entries match
[2/8] functions     PASS  counts and entries match
[3/8] symbols       PASS  counts and entries match
[4/8] instructions  PASS  counts and entries match
[5/8] references    PASS  counts and entries match
[6/8] dataTypes     PASS  counts and entries match
[7/8] definedData   PASS  counts and entries match
[8/8] decompiled    PASS  functions golden=86 candidate=86 exact=86 KNOWN-ND=0 FAIL=0
RESULT: PASS
SECTIONS: 8/8
```

**T2 open cycle + G3 direction: `openon.json` vs `openoff.json`** — exit 0,
identical 8/8 with `decompiled PASS ... exact=86 KNOWN-ND=0 FAIL=0`.
(`openon` reads the project the ON import wrote with natives ON; `openoff` reads
the same ON-written project with natives OFF, i.e. native wrote, pure Java reads.)

**T3 import ON vs open ON: `impon.json` vs `openon.json`** — exit 0, 8/8,
`decompiled PASS ... exact=86 KNOWN-ND=0 FAIL=0`.

**T4 import ON vs open OFF: `impon.json` vs `openoff.json`** — exit 0, 8/8,
`decompiled PASS ... exact=86 KNOWN-ND=0 FAIL=0`.

All four files hash to `FA9721542076F70C...` (SHA-256, 629,646 B), so every
comparison above is exact at the byte level as well as after N6.

## N6 normalization rule list (and why each rule is there)

Applied per function to raw `c` before comparing (`Get-NormalizedC`):

| rule | what it removes | justification |
|---|---|---|
| N6a | `/* Function: ... */` header lines, `/* WARNING: ... */` lines, `/* ... at 0x00xx */` address-comment lines | these carry no semantics; the warning text (jumptable recovery, inlined-function notes, SEH injection) comes from analysis passes whose traversal order is not guaranteed, and the addr comment embeds absolute addresses that are already compared by `entry` |
| N6b | lines made only of dashes (`----`, optionally wrapped `/* ---- */`) | decorative separator whose width is cosmetic |
| N6c | trailing whitespace on every line | whitespace-only difference, invisible to a reader and to the C grammar |
| N6d | runs of blank lines collapsed to one, leading/trailing blank lines trimmed | blank-line counts follow the pretty-printer's block layout and are not stable across token-group construction |

After N6 the comparison is still strict: entry (sorted, exact), `name` (exact),
and every remaining line (exact). A function is reported KNOWN-ND **only** if
every differing line pair is matched by `-KnownNdPatterns`; one unmatched pair
makes the function FAIL with up to `-MaxDiffs` excerpts. The whitelist is empty
by default on purpose: widening it to turn failures green defeats the gate.
Truncated exports compare as sets (N4 semantics): entry sets must match, then
the C text of common entries is compared.

## Controls (this is the proof N6 hides nothing)

1. **Negative control — a real edit must FAIL.** Copy of `impon.json` with one
   local identifier renamed inside one function body only
   (`FUN_004010e0`: `iVar4` -> `qVar4`, 5 occurrences, same file size):

```
[8/8] decompiled    FAIL  4 diff line(s); functions golden=86 candidate=86 exact=85 KNOWN-ND=0 FAIL=1
    decompiled[0x4010e0 FUN_004010e0] line 7: golden=  int iVar4; candidate=  int qVar4;
    decompiled[0x4010e0 FUN_004010e0] line 9: golden=  iVar4 = 0; candidate=  qVar4 = 0;
    decompiled[0x4010e0 FUN_004010e0] line 13: golden=    *param_1 = iVar4; candidate=    *param_1 = qVar4;
    decompiled[0x4010e0 FUN_004010e0] line 14: golden=    iVar4 = iVar4 + 1; candidate=    qVar4 = qVar4 + 1;
RESULT: FAIL   SECTIONS: 7/8   (exit 1)
```

   Restored copy (rewritten from the pristine export): `decompiled PASS ...
   exact=86 KNOWN-ND=0 FAIL=0`, `RESULT: PASS`, `SECTIONS: 8/8`, exit 0.

2. **Volatile-only injection must still PASS.** Same function, C text decorated
   with a `/* Function: FUN_004010e0 at 0x004010e0 */` line, a
   `/* WARNING: This is an inlined function */` line, a 42-dash separator, and
   trailing spaces on a body line: `decompiled PASS ... exact=86 KNOWN-ND=0
   FAIL=0` — N6 collapses exactly those parts and nothing else.

3. **Whitelist is a knob, not a blindfold.** The same identifier rename with
   `-KnownNdPatterns 'iVar4;qVar4'` gives `exact=85 KNOWN-ND=1 FAIL=0`,
   `RESULT: PASS`, and prints
   `WHITELIST (decompiled KNOWN-ND): iVar4 ; qVar4`. Without the whitelist the
   same files FAIL (control 1).

4. **Determinism.** Two independent Java-only exports of the same project are
   byte-identical (SHA-256 match) and compare 8/8 PASS.

5. **`-maxFunctions`.** `-maxFunctions 5` on the openoff project gives
   `decompiled count=86 truncated=True items=5`,
   `truncatedSections=["decompiled"]`, `EXPORT decompiled 86`, and the seven
   other sections unchanged. Comparing `-maxFunctions 3` against
   `-maxFunctions 5` takes the set-mode branch and reports
   `decompiled entry 0x4014e0 (FUN_004014e0) extra in candidate` (+ `0x4016d4`),
   `RESULT: FAIL`, exit 1.

## Honest C-code agreement breakdown

- Functions compared: 86 (all functions in the program); functions with a
  decompiler error: 0.
- Exact-equal after N6: 86 of 86, in all four pairings.
- KNOWN-ND: 0 in all four pairings (no whitelist pattern was needed or used).
- FAIL: 0 in all four pairings. There is therefore no FAIL function name or diff
  excerpt to report from the matrix; the only FAIL ever produced in this work is
  the deliberate negative control in "Controls" item 1.
- Real behavioural differences found by this step: none. The native and Java
  storage paths produced identical program state and identical decompiler C for
  this sample, in both the import and the open cycle.

## Deliberately not done

- No decompiler changes and no decompiler bug fixes; the decompiler binary
  (`Ghidra/Features/Decompiler/build/os/win_x86_64/decompile.exe`, 2,473,472 B)
  was used as-is.
- No rebuild of `ghidra_native.dll` (367,616 B,
  `Ghidra/Framework/DB/build/os/win_x86_64/`) or `DB.jar`, so the build-id guard
  was never at risk; no `build-id mismatch` warning was observed.
- The KNOWN-ND whitelist was left empty rather than populated to suppress noise.
- `LocalManagedBufferFile`'s Java buffer-manager fallback was not fought: it is
  the documented boundary, and the file plane stayed native throughout.