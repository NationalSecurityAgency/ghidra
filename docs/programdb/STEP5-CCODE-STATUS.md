# STEP5 C-CODE: decompiled section + semantic comparison — status log

Started: 2026-11-27 (Asia/Tokyo). Owner: subagent `s-step5-ccode`.
Task: extend `ExportStateScript.java` with a `decompiled` section, extend
`compare-db.ps1` with a normalized semantic `decompiled` gate (N6 + KNOWN-ND
whitelist), negative control, and the full import/open matrix on
`GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`.
Evidence: [STEP5-CCODE-EVIDENCE.md](STEP5-CCODE-EVIDENCE.md).

## Facts verified up front

- HEAD `27c7ba7d20`. Tools: `docs/programdb/tools/ExportStateScript.java` (434 lines),
  `docs/programdb/tools/compare-db.ps1` (380 lines). No
  `docs/programdb/STEP5-CCODE-STATUS.md` existed before this file.
- Decompiler native exe present: `Ghidra/Features/Decompiler/build/os/win_x86_64/decompile.exe`
  = 2,473,472 B (tracked Rust shell) + `decompile.exe.orig-cpp` 2,624,512 B. `sleigh.exe` 816,128 B.
- `ghidra_native.dll` in use: `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` = 367,616 B
  (mtime 2026-11-27 00:45). DO NOT rebuild (build-id guard).
- `analyzeHeadless.bat` and the sample exe both exist. 148 `build/libs/*.jar`.
- API read before writing code (Ghidra 12.3 sources):
  - `DecompInterface.openProgram(Program)` -> boolean
  - `DecompInterface.setOptions(DecompileOptions)` -> boolean
  - `DecompInterface.decompileFunction(Function, int timeoutSecs, TaskMonitor)` -> `DecompileResults`
  - `DecompileResults.getDecompiledFunction()` -> `DecompiledFunction` (null when no markup)
  - `DecompiledFunction.getC()` -> full C text incl. `/* Function: ... */` header lines
    (built by `PrettyPrinter.print()`, which walks `ClangTokenGroup` lines)
  - `DecompileOptions.getDefaultTimeout()` -> int; `new DecompileOptions()` works headless.
  - `FlatProgramAPI.monitor` is `protected`; `getMonitor()` is public.

## Progress

- [x] Read status/tools/API.
- [x] Add `decompiled` section to `ExportStateScript.java`; compile (javac 25, exit 0).
- [x] Extend `compare-db.ps1` (decompiled + N6 + KNOWN-ND whitelist); parses clean.
- [x] Negative control (hand-edited JSON must FAIL) + volatile-only and whitelist controls.
- [x] Matrix: import ON/OFF, open ON/OFF (ON-written project), G3 direction.
- [x] Evidence doc `STEP5-CCODE-EVIDENCE.md` + commits.

## Step log

### Step 1 — ExportStateScript.java: `decompiled` section (done)

Shape appended as the last real section (between `definedData` and
`truncatedSections` so no existing byte moved):

```json
"decompiled": { "count": 86, "truncated": false,
                "items": [ { "entry": "0x4010e0", "name": "FUN_004010e0", "c": "..." } ] }
```

Per-function failure form is `{ "entry": ..., "name": ..., "error": "<msg>" }`.
`-maxFunctions <n>` (also `-maxFunctions=n`) caps the items and sets
`truncated: true` + adds `"decompiled"` to `truncatedSections`.
Progress line `EXPORT decompiled <count>` is printed; an extra
`EXPORT decompiled_errors <n> ok=<n> error=<n>` line is printed only when a
function failed. Existing sections and their output are unchanged: the new
script's export of the probe project is byte-identical to the old script's
export for the first 475,644 characters (proven by direct string compare; the
old file's `"truncatedSections"` marker sits at exactly that offset).
`-maxFunctions 5` verified: `count=86 truncated=True items=5`,
`truncatedSections=["decompiled"]`, other sections unchanged.

### Step 2 — compare-db.ps1: `decompiled` + N6 + whitelist (done)

- N6 normalization: N6a drop volatile comment lines (`/* Function: ... */`,
  `/* WARNING: ...`, `/* ... at 0x00xx */`), N6b drop dash-only separator
  lines, N6c strip trailing whitespace, N6d collapse blank runs + trim ends.
- Comparison per function: entry (sorted, exact), name (exact), then the
  normalized C text line by line. A differing line pair is KNOWN-ND only when
  every differing pair is matched by `-KnownNdPatterns` (BOTH sides, or the
  single present side of an added/removed line); otherwise FAIL with up to
  `-MaxDiffs` diff lines.
- Truncated exports compare as sets: entry sets must match, then C text of the
  common entries is compared.
- Default whitelist is empty on purpose. `SECTION_LIST` and
  `WHITELIST (decompiled KNOWN-ND)` are printed in the summary; exit codes
  (0/1/2) and the seven existing sections are unchanged. `-KnownNdPatterns`
  accepts one `;`-separated string because `powershell -File` cannot deliver an
  array (it joins elements with `,`).
- First validation run (old-script export as golden, new export as candidate):

```
SECTION_LIST: program, functions, symbols, instructions, references, dataTypes, definedData, decompiled
WHITELIST (decompiled KNOWN-ND): none
[1/8] program       PASS  counts and entries match
...
[7/8] definedData   PASS  counts and entries match
[8/8] decompiled    FAIL  section missing in golden
RESULT: FAIL
SECTIONS: 7/8
```
  (The only FAIL is the expected "golden predates the section"; it confirms the
  seven pre-existing sections still compare equal.)

### Step 3 — negative control (done)

Pristine export vs a copy with ONE local identifier renamed inside ONE function
body (`FUN_004010e0`: `iVar4` -> `qVar4`, 5 occurrences inside that function's
C text only, same file size 629,646 B):

```
[1/8] program       PASS
...
[8/8] decompiled    FAIL  4 diff line(s); functions golden=86 candidate=86 exact=85 KNOWN-ND=0 FAIL=1
    decompiled[0x4010e0 FUN_004010e0] line 7: golden=  int iVar4; candidate=  int qVar4;
    decompiled[0x4010e0 FUN_004010e0] line 9: golden=  iVar4 = 0; candidate=  qVar4 = 0;
    decompiled[0x4010e0 FUN_004010e0] line 13: golden=    *param_1 = iVar4; candidate=    *param_1 = qVar4;
    decompiled[0x4010e0 FUN_004010e0] line 14: golden=    iVar4 = iVar4 + 1; candidate=    qVar4 = qVar4 + 1;
RESULT: FAIL   SECTIONS: 7/8   exit 1
```
After restoring the copy from the pristine export: `decompiled PASS ... exact=86
KNOWN-ND=0 FAIL=0`, `RESULT: PASS`, `SECTIONS: 8/8`, exit 0.

Complementary controls:
- volatile-only injection into the same function's C (a `/* Function: ... */`
  header, a `/* WARNING: ... */` line, a `-----` separator, and trailing spaces on
  a body line) still gives `decompiled PASS ... exact=86` — N6 collapses exactly
  the volatile parts and nothing else.
- the same identifier rename WITH a matching whitelist
  (`-KnownNdPatterns 'iVar4;qVar4'`) gives `exact=85 KNOWN-ND=1 FAIL=0`,
  `RESULT: PASS`, and prints the whitelist in the summary. The whitelist is a
  documented knob; its default is empty, so the gate cannot be widened silently.
- determinism check: two independent Java-only exports of the same project are
  byte-identical (SHA-256 equal) and compare 8/8 PASS.

### Step 4 — matrix (done)

Runs (all `%TEMP%\step5-ccode\m\*`, `-scriptPath docs\programdb\tools`,
`-processor x86:LE:32:default` on import, `-noanalysis` on open,
`-Xmx2g` on every run so only the native switches differ):

| run | project root | kind | native switches |
|---|---|---|---|
| impon   | `%TEMP%\step5-ccode\m\impon`   | `-import WinHelloCPP.exe` + full analysis | both ON + `--enable-native-access=ALL-UNNAMED` |
| impoff  | `%TEMP%\step5-ccode\m\impoff`  | same | both OFF |
| openon  | `%TEMP%\step5-ccode\m\openon`  | `-process WinHelloCPP.exe -noanalysis` on a copy of the impon project | both ON |
| openoff | `%TEMP%\step5-ccode\m\openoff` | same copy | both OFF (G3: native wrote, pure Java reads) |

Native engagement evidence (`impon.log`):
`L0 native buffer manager ACTIVE dll=...ghidra_native.dll abi=0x10000`,
`L0 native Buffers ACTIVE ... abi=0x10000`, `[L0] nativeBuffers downcalls=11933`;
plus the known-boundary warning `L0 native BufferMgr: LocalManagedBufferFile
sources are not supported by the S1 native kernel (no change-map support) - this
instance falls back to Java BufferMgr`. No build-id mismatch warning anywhere.
`impoff.log`/`openoff.log` contain no native lines at all.

Results: T1 import ON vs OFF, T2 open ON vs OFF, T3 import ON vs open ON,
T4 import ON vs open OFF — all `RESULT: PASS`, `SECTIONS: 8/8`, and
`decompiled PASS functions golden=86 candidate=86 exact=86 KNOWN-ND=0 FAIL=0`.
All four exports are byte-identical (629,646 B, SHA-256 `FA9721542076F70C...`),
with the same seven section counts (functions 86, symbols 948, instructions 3045,
references 1232, dataTypes 272, definedData 1094, decompiled 86).

Honest note: because the four exports are bit-identical, the matrix did not
itself exercise N6; N6 is exercised by the Step 3 controls. No real C-code
difference between native and Java storage was found for this sample, and the
whitelist was not needed.

### Step 5 — evidence + commits

`docs/programdb/STEP5-CCODE-EVIDENCE.md` written with how-to-run, commands,
the four result tables, the N6 rule list with justification, controls, and the
honest FAIL/KNOWN-ND breakdown. Tool changes and both docs committed with
`feat(tools): ...`. No decompiler fixes, no DLL/DB.jar rebuild.