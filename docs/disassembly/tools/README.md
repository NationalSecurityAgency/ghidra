# Disassembly Oracle Tools

Tools for Wave 3 / Stage 1 disassembly FFI acceptance (Java golden vs FFI candidate).

> Rule source of truth: [`../design/oracle-schema.md`](../design/oracle-schema.md)
> §2.1–2.2 (field list), §5.1–5.4 (comparison flow, strict fields, N1–N5,
> verdict/exit semantics). Golden/candidate top-level JSON shape follows
> [`golden-manifest-disasm.json`](golden-manifest-disasm.json).

## Files

| File | Purpose |
|------|---------|
| `capture-golden.ps1` | Capture driver (skeleton; command-line specification only — hook pending) |
| `compare-oracle.ps1` | Field-level comparator implementing §5.2 strict fields + N1–N5 |
| `golden-manifest-disasm.json` | Top-level JSON format template / manifest |
| `selftest/` | Two hand-written 2-instruction JSONs + generated `result.json` |

---

## `capture-golden.ps1` — capture driver (hook pending)

Launches `analyzeHeadless` twice per sample with the same inputs:
1. FFI disabled → Java baseline (`backend=java`, `recordKind=golden`)
2. FFI enabled → native candidate (`backend=ffi`, `recordKind=candidate`)

The JSON export hook is **not implemented yet**: it must be a GhidraScript /
test-class hook that writes the per-instruction oracle fields from §2.2 into the
top-level format in `golden-manifest-disasm.json`. The `-HookReady` switch is
the explicit gate — without it the script prints the intended command lines and
exits without touching Ghidra. Default `-ArchId` is `x86:LE:32:default`.

```powershell
# Dry run: prints the two analyzeHeadless commands (hook not ready)
pwsh -File docs/disassembly/tools/capture-golden.ps1 `
    -GhidraInstallDir 'D:\prog\github\ghidra' `
    -ProjectDir 'D:\prog\ghidra-projects' -ProjectName 'disasm-oracle' `
    -SampleList 'samples.txt' -OutRoot 'docs/disassembly/tools/captures'
```

Once the hook exists (`DisasmOracleCaptureScript.java` on the script path):

```powershell
pwsh -File docs/disassembly/tools/capture-golden.ps1 `
    -GhidraInstallDir 'D:\prog\github\ghidra' `
    -ProjectDir 'D:\prog\ghidra-projects' -ProjectName 'disasm-oracle' `
    -SampleList 'samples.txt' `
    -HookScriptName 'DisasmOracleCaptureScript.java' -HookReady
```

---

## `compare-oracle.ps1` — field-level comparator

```powershell
pwsh -File docs/disassembly/tools/compare-oracle.ps1 `
    -Golden docs/disassembly/tools/captures/golden/oracle.json `
    -Candidate docs/disassembly/tools/captures/candidate/oracle.json `
    -OutJson docs/disassembly/tools/captures/result.json
```

Parameters:

| Parameter | Required | Meaning |
|-----------|----------|---------|
| `-Golden <path>` | yes | Golden (Java baseline) oracle JSON |
| `-Candidate <path>` | yes | Candidate (FFI backend) oracle JSON |
| `-KnownNd <archId[]>` | no | archIds accepted as known-nondeterministic; N1–N5-normalized diffs on these are reported as `KNOWN-ND`, never as PASS |
| `-OutJson <path>` | no | Machine-readable result (counts, rate, diffs, anchors) |

Per-instruction verdicts: `PASS` / `FAIL` / `KNOWN-ND`.
Exit code: **0** = all PASS (KNOWN-ND reported but non-failing);
**1** = any FAIL; **2** = load/usage error.
This matches `docs/stage0/tools/validate-replay.ps1` (PASS=exit 0, FAIL=exit 1;
KNOWN-ND counted separately at lines 50, 76–78).

### Rule mapping — N1–N5 and strict fields

| Rule | Field(s) | Implemented behavior | `oracle-schema.md` |
|------|----------|----------------------|--------------------|
| strict | `length`, `flowType`, `flows` (ordered, incl. empty), `fallThrough == address + length`, `delaySlot` ×4, `status.code`, `status.name`, `contextCommitDelta` 5-tuple `(addr_space,addr_offset,num,mask,value)`, `pcode[].opcode`, `pcode[].seqnum.offset`, `pcode[].output` / `pcode[].inputs[]` `(space,offset,size)` triples | Exact / ordered equality, no tolerance; mismatch → FAIL | §5.2 :243, §2.2 :43–68 |
| batch strict | `archId`, `bytesSha256`, `determinism`, `fallbackCount`, `bytesLen`, `flags`, `schemaVersion` | Exact equality | §2.1 :20–41 |
| **N1** | `mnemonic` | `Trim()` + collapse consecutive whitespace to one space; **no** case folding (case may carry semantics) | §5.2 :249 |
| **N2** | hex strings (`address`, `offset`, `start`, `end`, `fallThrough`, varnode offsets) | Parse as uintb (`[Convert]::ToUInt64(...,16)`, BigInteger fallback) and compare numerically; ignore leading zeros and case | §5.2 :250 |
| **N3** | `pcode[].seqnum.index` | Renumber `0..n-1` by appearance order within each `seqnum.offset` group | §5.2 :251 |
| **N4** | `pcode` unique-space offsets | Within one instruction, bijection `T0..Tn` in first-appearance order on both sides; size must match | §5.2 :252 (§8 item 3 unresolved) |
| **N5** | `space` names | Resolve ABI `space_id` through record-header `spaceMap` before comparing | §5.2 :253 |

pcode comparison detail follows §5.3 (:257–259); verdict/counting follows
§5.4 (:261–265). Each reported difference carries a `sourceAnchor` pointing
back to the rule line.

---

## archId conflict (DA8 ruling)

The earlier Stage-1 manifest listed x86-64; DA8 resolved the conflict in favor
of **`x86:LE:32:default`** — backed by PE header `machine = 0x014C` (32-bit
x86). The ARM target is **`ARM:LE:32:v8`**. Both
`golden-manifest-disasm.json` and `capture-golden.ps1` have been updated to
these values; the comparator compares `archId` strictly (so a mismatch is a
batch-level FAIL), with `-KnownNd` as the only explicit exception for
known-nondeterministic cases.

---

## Self-test

Two hand-written 2-instruction JSONs in `selftest/` deliberately contain:

- `instr[0]`: candidate mnemonic `"  NOP   "` vs golden `"NOP"` → **N1** normalizes to equal → instruction `PASS`.
- `instr[1]`: candidate `length = 3` vs golden `2` → strict-field failure → instruction `FAIL` (and `fallThrough == address + length` fires too). Candidate `fallThrough` was kept identical to golden, so no accidental N2 diff remains.

Command (run from the repo root):

```powershell
pwsh -File docs/disassembly/tools/compare-oracle.ps1 `
  -Golden docs/disassembly/tools/selftest/golden.json `
  -Candidate docs/disassembly/tools/selftest/candidate.json `
  -OutJson docs/disassembly/tools/selftest/result.json
# exit code: 1
```

Output excerpt:

```
Instructions compared : 2
Field slots compared  : 36
Field agree rate      : 97.22 %
Strict diffs          : 2
Normalized diffs      : 0
PASS / KNOWN-ND / FAIL: 1 / 0 / 1

--- strict differences (FAIL) ---
  [1] length: golden=2  cand=3  (oracle-schema.md SS2.2 (:43-68) length :51 (SS5.2))
  [1] fallThrough==address+length: golden=0x00401003  cand=0x401004  (oracle-schema.md SS2.2 (:43-68) fallThrough :59 (java-mount-design.md:123))

--- per-instruction ---
  instr[0] PASS
  instr[1] FAIL

RESULT: FAIL
```

Verdict: **as expected** — N1 whitespace difference judged equal (instr[0] PASS);
strict `length` difference judged FAIL (instr[1], with the derived
`fallThrough == address + length` invariant firing from the same changed
length); no N2/N3/N4/N5 diff; field agree rate 35/36 = 97.22%; overall FAIL
with exit code 1.
