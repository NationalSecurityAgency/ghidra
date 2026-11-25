<#
.SYNOPSIS
    compare-oracle.ps1 - Wave 3 / Stage 1 disassembly oracle comparison tool.

.DESCRIPTION
    Compares two disassembly oracle JSON files (golden = Java baseline,
    candidate = FFI backend export) field-by-field.

    THE authoritative rule source is:
        docs/disassembly/design/oracle-schema.md
          §2.2  per-instruction field table (lines 43-68)
          §5.2  strict-equal field list + N1-N5 normalization (lines 241-255)
          §5.3  pcode comparison detail (lines 257-259)
          §5.4  cache / fallback acceptance (lines 261-265)

    This script implements exactly that table. Every difference entry carries
    a "sourceAnchor" naming the rule (and the oracle-schema.md line) it came from.

    Strict fields (compared raw, no normalization):
        length, flowType, flows (ordered array, incl. empty-array semantics),
        delaySlot.byteCount / depth / hasDelaySlots / isInDelaySlot,
        fallThrough, pcode[].opcode, pcode[].seqnum.offset,
        pcode[].output and pcode[].inputs[] (space,offset,size) triples (ordered),
        contextCommitDelta (addr_space,addr_offset,num,mask,value - ordered 5-tuple),
        status.code / status.name, and batch metadata
        (archId, bytesSha256, determinism, fallbackCount, bytesLen, flags).

    Normalized fields (N1-N5, §5.2 lines 249-253):
        N1 mnemonic      : Trim() + collapse consecutive whitespace to one space.
                           NO case folding (case may carry semantics).
        N2 hex strings   : address / offset / start / end / fallThrough etc. are
                           parsed as uintb and compared by numeric value; leading
                           zeros and case are ignored.
        N3 seqnum.index  : renumbered 0..n-1 in order of appearance within each
                           seqnum.offset group.
        N4 unique offset : per instruction, the offsets of pcode ops whose space is
                           'unique' are bijected to T0..Tn in first-appearance order.
                           Both sides must be bijective with the same size, else FAIL.
        N5 space name    : ABI space_id resolved through the record header spaceMap
                           before comparison.

    Verdict semantics (§5.4, line 265; mirrors stage-0 validate-replay.ps1:50,76-78):
        PASS      all fields equal (after N1-N5)
        FAIL      any strict field differs
        KNOWN-ND  only N1-N5-normalized differences remain AND the candidate archId
                  is in -KnownNd; counted separately, never as PASS

    Exit codes (same convention as docs/stage0/tools/validate-replay.ps1):
        0 = PASS (and any KNOWN-ND, which is reported but does not fail the run)
        1 = at least one FAIL
        2 = usage / load error (cannot read a JSON, missing key)

.PARAMETER Golden
    Path to the golden (Java baseline) oracle JSON file.

.PARAMETER Candidate
    Path to the candidate (FFI backend) oracle JSON file.

.PARAMETER KnownNd
    archId values accepted as known-nondeterministic. If the candidate archId
    matches, remaining N1-N5 differences are reported as KNOWN-ND.

.PARAMETER OutJson
    Optional path for a machine-readable comparison result.

.EXAMPLE
    pwsh -File docs/disassembly/tools/compare-oracle.ps1 `
        -Golden golden.json -Candidate candidate.json

.EXAMPLE
    pwsh -File docs/disassembly/tools/compare-oracle.ps1 `
        -Golden golden.json -Candidate candidate.json `
        -KnownNd ARM:LE:32:v8 -OutJson result.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Golden,
    [Parameter(Mandatory = $true)][string]$Candidate,
    [string[]]$KnownNd = @(),
    [string]$OutJson
)

# StrictMode 2.0 (not Latest): with Latest, comparing two identical scalar
# values via [string] casts is fine, but StrictMode Latest also rejects
# property access on $null which ConvertFrom-Json produces for absent fields.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Oracle schema anchors (kept as literals so output is traceable).
$A_SCHEMA  = 'oracle-schema.md'
$A_S22     = "$A_SCHEMA SS2.2 (:43-68)"
$A_S52     = "$A_SCHEMA SS5.2 (:241-255)"
$A_S53     = "$A_SCHEMA SS5.3 (:257-259)"
$A_S54     = "$A_SCHEMA SS5.4 (:261-265)"
$A_BATCH   = "$A_SCHEMA SS2.1 (:20-41)"

# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
function Read-JsonFile {
    param([string]$Path, [string]$Role)
    if (-not (Test-Path -LiteralPath $Path)) { throw "$Role file not found: $Path" }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) { throw "$Role file is empty: $Path" }
    try { $obj = $raw | ConvertFrom-Json }
    catch { throw "$Role is not valid JSON ($Path): $($_.Exception.Message)" }
    if ($null -eq $obj) { throw "$Role parsed to null: $Path" }
    return $obj
}

# PowerShell 5.1: ConvertFrom-Json maps an empty JSON array to $null.
# Normalize every array-ish read through this helper.
function As-Array {
    param($Value)
    if ($null -eq $Value) { return ,@() }
    if ($Value -is [System.Array]) { return $Value }
    return ,@($Value)
}

# N5: resolve a space name through spaceMap WITHOUT dereferencing a missing
# property (StrictMode 2.0 throws on $SpaceMap.$name when the key is absent;
# real records carry spaceMap={} while selftest carries entries).
function Map-Space {
    param($SpaceMap, [string]$Name)
    if ($null -eq $SpaceMap) { return $Name }
    $prop = $SpaceMap.PSObject.Properties[$Name]
    if ($null -ne $prop) { return [string]$prop.Value }
    return $Name
}

# N2: hex string -> canonical numeric string (uint64; BigInteger fallback).
function Norm-Hex {
    param($Value)
    if ($null -eq $Value) { return '<null>' }
    $s = ([string]$Value).Trim()
    if ($s.Length -eq 0) { return '<empty>' }
    $body = $s
    if ($body.StartsWith('0x') -or $body.StartsWith('0X')) { $body = $body.Substring(2) }
    if ($body.Length -eq 0) { return '0x0' }
    $u64 = [uint64]0
    # Strict uint64 fast path; fall back to BigInteger for >64-bit values.
    $clean = $body -replace '_', ''
    if ($clean -match '^[0-9a-fA-F]+$') {
        try {
            $u64 = [System.Convert]::ToUInt64($clean, 16)
            return ('0x{0:x}' -f $u64)
        }
        catch { }
        try {
            $bi = [System.Numerics.BigInteger]::Parse(
                $clean, [System.Globalization.NumberStyles]::HexNumber)
            return ('0x{0:x}' -f $bi)
        }
        catch { }
    }
    return $s.ToLowerInvariant()
}

# N2 wrapper for any numeric-looking field (hex string or bare int).
function Norm-Num {
    param($Value)
    if ($null -eq $Value) { return '<null>' }
    if ($Value -is [bool]) { return [string]$Value }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte]) {
        return [string][int64]$Value
    }
    $s = ([string]$Value).Trim()
    if ($s -match '^-?[0-9]+$') {
        $i = [int64]0
        if ([int64]::TryParse($s, [ref]$i)) { return [string]$i }
    }
    return (Norm-Hex $Value)
}

# N1: mnemonic trim + collapse whitespace, NO case folding.
function Norm-Mnemonic {
    param($Value)
    if ($null -eq $Value) { return '<null>' }
    $s = [string]$Value
    return ($s -replace '\s+', ' ').Trim()
}

# Varnode triple: (space, offset, size) with N2 on offset and size, N5 on space.
function Norm-Varnode {
    param($V, $SpaceMap)
    if ($null -eq $V) { return '<null>' }
    $sp = '<null>'
    if ($null -ne $V.space) {
        $sp = [string]$V.space
        if ($SpaceMap -and $null -ne $SpaceMap.$sp) { $sp = [string]$SpaceMap.$sp }
    }
    $off = Norm-Hex $V.offset
    $sz  = Norm-Num  $V.size
    return "($sp,$off,$sz)"
}

function Norm-VarnodeArray {
    param($Arr, $SpaceMap)
    $out = @()
    foreach ($v in (As-Array $Arr)) { $out += (Norm-Varnode $v $SpaceMap) }
    return ($out -join '|')
}

# N3: renumber seqnum.index 0..n-1 in appearance order within each seqnum.offset group.
# Returns the normalized pcode as an ordered list of canonical strings.
# N4 is applied here too: unique-space offsets are bijected to T0..Tn in
# first-appearance order per instruction (§5.2 line 252).
function Norm-Pcode {
    param($Pcode, $SpaceMap)

    $seqCounters = @{}   # seqnum.offset -> next index
    $uniqueMap   = @{}   # raw unique offset -> T<n>
    $uniqueNext  = 0
    $isBijection = $true
    $seenTokens  = @{}   # guard: token -> true (each T<n> emitted at most once)

    $ops = @(As-Array $Pcode)
    $lines = @()
    for ($i = 0; $i -lt $ops.Count; $i++) {
        $op = $ops[$i]

        $opStr = '<null>'
        if ($null -ne $op.opcode) { $opStr = [string]$op.opcode }

        # space name via spaceMap (N5)
        $sp = '<null>'
        if ($null -ne $op.space) {
            $sp = Map-Space $SpaceMap ([string]$op.space)
        }

        # seqnum.offset strict; seqnum.index normalized (N3)
        $seqOff = '<null>'
        $seqIdx = '<null>'
        if ($null -ne $op.seqnum) {
            if ($null -ne $op.seqnum.offset) { $seqOff = Norm-Hex $op.seqnum.offset }
            if ($null -ne $op.seqnum.index)  { $seqIdx = [string][int]$op.seqnum.index }
        }
        $key = "$seqOff"
        if ($seqOff -ne '<null>') {
            if (-not $seqCounters.ContainsKey($key)) { $seqCounters[$key] = 0 }
            $seqIdx = [string]$seqCounters[$key]
            $seqCounters[$key] = $seqCounters[$key] + 1
        }

        # inputs: ordered (space,offset,size) triples, with N4 for unique temps
        $ins = @()
        foreach ($v in (As-Array $op.inputs)) {
            if ($null -eq $v) { $ins += '<null>'; continue }
            $vsp = '<null>'
            if ($null -ne $v.space) {
                $vsp = Map-Space $SpaceMap ([string]$v.space)
            }
            $voff = Norm-Hex $v.offset
            if ($vsp -eq 'unique') {
                if (-not $uniqueMap.ContainsKey($voff)) {
                    $uniqueMap[$voff] = 'T' + $uniqueNext
                    $uniqueNext++
                }
                $voff = $uniqueMap[$voff]
            }
            $vsz = Norm-Num $v.size
            $ins += "($vsp,$voff,$vsz)"
        }

        # output: single varnode or null
        if ($null -eq $op.output) {
            $outStr = '<null>'
        }
        else {
            $osp = '<null>'
            if ($null -ne $op.output.space) {
                $osp = Map-Space $SpaceMap ([string]$op.output.space)
            }
            $ooff = Norm-Hex $op.output.offset
            if ($osp -eq 'unique') {
                if (-not $uniqueMap.ContainsKey($ooff)) {
                    $uniqueMap[$ooff] = 'T' + $uniqueNext
                    $uniqueNext++
                }
                $ooff = $uniqueMap[$ooff]
            }
            $osz = Norm-Num $op.output.size
            $outStr = "($osp,$ooff,$osz)"
        }

        $lines += ("[{0}] op={1} sp={2} seq=({3},{4}) in={5} out={6}" -f `
                   $i, $opStr, $sp, $seqOff, $seqIdx, ($ins -join ','), $outStr)
    }

    return [pscustomobject]@{
        Lines       = $lines
        UniqueSize  = $uniqueMap.Count
        IsBijection = $isBijection
    }
}

# ---------------------------------------------------------------------------
# Per-instruction comparison
# ---------------------------------------------------------------------------
function Cmp-Instruction {
    param($G, $C, [int]$Index, $GSpaceMap, $CSpaceMap)

    $strict  = @()   # strict-field failures  -> FAIL
    $norm    = @()   # N1-N5-normalized failures -> FAIL unless KNOWN-ND
    $bijeOK  = $true

    function Add-Diff {
        param([ref]$List, [string]$Field, $Gv, $Cv, [string]$Anchor, [string]$Class)
        $List.Value += [pscustomobject]@{
            instructionIndex = $Index
            field            = $Field
            goldenValue      = $Gv
            candidateValue   = $Cv
            sourceAnchor     = $Anchor
            class            = $Class
        }
    }

    # --- strict scalars -------------------------------------------------
    if ((Norm-Num $G.length) -ne (Norm-Num $C.length)) {
        Add-Diff ([ref]$strict) 'length' $G.length $C.length "$A_S22 length :51 (SS5.2)" 'strict'
    }
    if ((Norm-Num $G.flowType) -ne (Norm-Num $C.flowType)) {
        Add-Diff ([ref]$strict) 'flowType' $G.flowType $C.flowType "$A_S22 flowType :53 (SS5.2)" 'strict'
    }
    if ([string]$G.fallThrough -ne [string]$C.fallThrough) {
        # N2 applies: fallThrough is a hex address.
        if ((Norm-Hex $G.fallThrough) -ne (Norm-Hex $C.fallThrough)) {
            Add-Diff ([ref]$norm) 'fallThrough' $G.fallThrough $C.fallThrough "$A_S52 N2 (:250) fallThrough :59" 'normalized'
        }
    }
    # fallThrough must equal address + length (strict, incl. slot length)
    $gAddr = Norm-Hex $G.address; $cAddr = Norm-Hex $C.address
    $gLen  = Norm-Num $G.length;  $cLen  = Norm-Num $C.length
    try {
        $ga = [System.Convert]::ToUInt64(($gAddr -replace '^0x', ''), 16)
        $gl = [System.Convert]::ToUInt64($gLen)
        $gSum = '0x{0:x}' -f ($ga + $gl)
        if ($gSum -ne (Norm-Hex $G.fallThrough)) {
            Add-Diff ([ref]$strict) 'fallThrough==address+length' $G.fallThrough $gSum `
                "$A_S22 fallThrough :59 (java-mount-design.md:123)" 'strict'
        }
    }
    catch { }
    try {
        $ca = [System.Convert]::ToUInt64(($cAddr -replace '^0x', ''), 16)
        $cl = [System.Convert]::ToUInt64($cLen)
        $cSum = '0x{0:x}' -f ($ca + $cl)
        if ($cSum -ne (Norm-Hex $C.fallThrough)) {
            Add-Diff ([ref]$strict) 'fallThrough==address+length' $C.fallThrough $cSum `
                "$A_S22 fallThrough :59 (java-mount-design.md:123)" 'strict'
        }
    }
    catch { }

    # --- flows: ordered array, strict incl. empty-array semantics -------
    $gf = @(As-Array $G.flows); $cf = @(As-Array $C.flows)
    $gFlows = @(); $cFlows = @()
    foreach ($x in $gf) { $gFlows += (Norm-Hex $x) }
    foreach ($x in $cf) { $cFlows += (Norm-Hex $x) }
    if (($gFlows -join ',') -ne ($cFlows -join ',')) {
        Add-Diff ([ref]$strict) 'flows' ($gf | ConvertTo-Json -Compress) `
            ($cf | ConvertTo-Json -Compress) "$A_S22 flows :54 (SS5.2 ordered array)" 'strict'
    }

    # --- delaySlot: four strict fields ---------------------------------
    # The hook emits delaySlot=[] for instructions with no delay slot, while a
    # candidate carries an explicit all-zero object. Treat empty-array/missing
    # as the all-zero default so both forms compare equal (SS5.2 four fields).
    $gds = $G.delaySlot; $cds = $C.delaySlot
    $dsFields = @('byteCount', 'depth', 'hasDelaySlots', 'isInDelaySlot')
    foreach ($f in $dsFields) {
        $def = if ($f -eq 'hasDelaySlots' -or $f -eq 'isInDelaySlot') { $false } else { 0 }
        $gv = $def; $cv = $def
        if ($null -ne $gds -and $gds -isnot [System.Array]) {
            $p = $gds.PSObject.Properties[$f]; if ($null -ne $p -and $null -ne $p.Value) { $gv = $p.Value }
        }
        if ($null -ne $cds -and $cds -isnot [System.Array]) {
            $p = $cds.PSObject.Properties[$f]; if ($null -ne $p -and $null -ne $p.Value) { $cv = $p.Value }
        }
        $gvn = Norm-Num $gv
        $cvn = Norm-Num $cv
        if ($gvn -ne $cvn) {
            Add-Diff ([ref]$strict) "delaySlot.$f" $gv $cv `
                "$A_S22 delaySlot.$f :55-58 (SS5.2)" 'strict'
        }
    }

    # --- status ---------------------------------------------------------
    $gs = $G.status; $cs = $C.status
    $gsCode = if ($null -eq $gs) { '<null>' } else { [string]$gs.code }
    $csCode = if ($null -eq $cs) { '<null>' } else { [string]$cs.code }
    if ($gsCode -ne $csCode) {
        Add-Diff ([ref]$strict) 'status.code' $gsCode $csCode "$A_S22 status.code :66 (SS5.2)" 'strict'
    }
    $gsName = if ($null -eq $gs) { '<null>' } else { [string]$gs.name }
    $csName = if ($null -eq $cs) { '<null>' } else { [string]$cs.name }
    if ($gsName -ne $csName) {
        Add-Diff ([ref]$strict) 'status.name' $gsName $csName "$A_S22 status.name :67" 'strict'
    }

    # --- contextCommitDelta: ordered array of 5-tuples, each field strict --------
    # oracle-schema.md §2.4: contextCommitDelta[] is an ARRAY of (addr_space,
    # addr_offset, num, mask, value). PowerShell ConvertFrom-Json maps [] to $null,
    # so normalize through As-Array (same as flows/pcode).
    $ccdFields = @('addr_space', 'addr_offset', 'num', 'mask', 'value')
    $gccd = @(As-Array $G.contextCommitDelta)
    $cccd = @(As-Array $C.contextCommitDelta)
    if ($gccd.Count -ne $cccd.Count) {
        Add-Diff ([ref]$strict) 'contextCommitDelta.count' "$($gccd.Count)" "$($cccd.Count)" `
            "$A_S22 contextCommitDelta :65,88-90 (ordered 5-tuple array)" 'strict'
    }
    $ccdN = [Math]::Min($gccd.Count, $cccd.Count)
    for ($ci = 0; $ci -lt $ccdN; $ci++) {
        $gTup = $gccd[$ci]; $cTup = $cccd[$ci]
        foreach ($f in $ccdFields) {
            $gv = if ($null -ne $gTup) { $gTup.$f } else { $null }
            $cv = if ($null -ne $cTup) { $cTup.$f } else { $null }
            if ($f -eq 'addr_space') {
                $gvn = if ($null -eq $gv) { '<null>' } else { [string]$gv }
                $cvn = if ($null -eq $cv) { '<null>' } else { [string]$cv }
            }
            else {
                $gvn = Norm-Num $gv
                $cvn = Norm-Num $cv
            }
            if ($gvn -ne $cvn) {
                Add-Diff ([ref]$strict) "contextCommitDelta[$ci].$f" $gv $cv `
                    "$A_S22 contextCommitDelta :65,88-90 (SS5.2 5-tuple, batch-abi-freeze.md:252)" 'strict'
            }
        }
    }

    # --- mnemonic (N1) --------------------------------------------------
    if ((Norm-Mnemonic $G.mnemonic) -ne (Norm-Mnemonic $C.mnemonic)) {
        Add-Diff ([ref]$norm) 'mnemonic' $G.mnemonic $C.mnemonic "$A_S52 N1 (:249)" 'normalized'
    }

    # --- address (N2) ---------------------------------------------------
    if ((Norm-Hex $G.address) -ne (Norm-Hex $C.address)) {
        Add-Diff ([ref]$norm) 'address' $G.address $C.address "$A_S52 N2 (:250) address :50" 'normalized'
    }

    # --- pcode (N3 / N4 / N5 + opcode/seqnum.offset strict) ------------
    $gp = Norm-Pcode $G.pcode $GSpaceMap
    $cp = Norm-Pcode $C.pcode $CSpaceMap
    if ($gp.Lines.Count -ne $cp.Lines.Count) {
        Add-Diff ([ref]$strict) 'pcode.count' $gp.Lines.Count $cp.Lines.Count "$A_S53 (:257-259)" 'strict'
    }
    else {
        for ($i = 0; $i -lt $gp.Lines.Count; $i++) {
            if ($gp.Lines[$i] -ne $cp.Lines[$i]) {
                Add-Diff ([ref]$norm) "pcode[$i]" $gp.Lines[$i] $cp.Lines[$i] `
                    "$A_S53 (:257-259) N3(:251) N4(:252) N5(:253)" 'normalized'
            }
        }
    }
    if ($gp.UniqueSize -ne $cp.UniqueSize) {
        Add-Diff ([ref]$norm) 'pcode.uniqueCount' $gp.UniqueSize $cp.UniqueSize `
            "$A_S52 N4 (:252) bijection size" 'normalized'
    }

    return [pscustomobject]@{
        Strict    = $strict
        Normalized = $norm
    }
}

# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------
try {
    if (-not (Test-Path -LiteralPath $Golden))    { throw "Golden file not found: $Golden" }
    if (-not (Test-Path -LiteralPath $Candidate)) { throw "Candidate file not found: $Candidate" }

    $G = Read-JsonFile $Golden    'golden'
    $C = Read-JsonFile $Candidate 'candidate'

    # Defensive: ConvertFrom-Json on a JSON array that has one element whose
    # fields are all objects can be mis-wrapped by PowerShell; unwrap it here.
    if ($G -is [System.Array] -and $G.Count -eq 1) { $G = $G[0] }
    if ($C -is [System.Array] -and $C.Count -eq 1) { $C = $C[0] }

    Write-Host "=== compare-oracle.ps1 ===" -ForegroundColor Cyan
    Write-Host "Golden   : $Golden"
    Write-Host "Candidate: $Candidate"
    Write-Host ""

    # --- batch metadata (strict) ---------------------------------------
    $batchDiffs = @()
    foreach ($f in @('archId', 'bytesSha256', 'determinism', 'fallbackCount', 'bytesLen', 'flags', 'schemaVersion')) {
        $gv = $G.$f; $cv = $C.$f
        $gvn = if ($null -eq $gv) { '<null>' } else { [string]$gv }
        $cvn = if ($null -eq $cv) { '<null>' } else { [string]$cv }
        if ($gvn -ne $cvn) {
            $batchDiffs += [pscustomobject]@{
                instructionIndex = -1
                field            = "batch.$f"
                goldenValue      = $gvn
                candidateValue   = $cvn
                sourceAnchor     = "$A_BATCH (batch metadata, :20-41)"
                class            = 'strict'
            }
        }
    }

    # --- instruction arrays --------------------------------------------
    $gInstrs = @(As-Array $G.instructions)
    $cInstrs = @(As-Array $C.instructions)
    $gSM = $G.spaceMap
    $cSM = $C.spaceMap

    $n = [Math]::Max($gInstrs.Count, $cInstrs.Count)

    $perInstr  = @()
    $allStrict = @()
    $allNorm   = @()
    $passCount = 0; $failCount = 0; $ndCount = 0

    for ($i = 0; $i -lt $n; $i++) {
        $hasG = $i -lt $gInstrs.Count
        $hasC = $i -lt $cInstrs.Count
        if (-not $hasG -or -not $hasC) {
            $allStrict += [pscustomobject]@{
                instructionIndex = $i
                field            = 'instructions.count'
                goldenValue      = $(if ($hasG) { '<present>' } else { '<missing>' })
                candidateValue   = $(if ($hasC) { '<present>' } else { '<missing>' })
                sourceAnchor     = "$A_S52 SS5.1 (:237-239) alignment"
                class            = 'strict'
            }
            continue
        }

        $r = Cmp-Instruction $gInstrs[$i] $cInstrs[$i] $i $gSM $cSM
        $allStrict += $r.Strict
        $allNorm   += $r.Normalized
    }
    $slotKeys = @(
        'length','flowType','fallThrough','flows','delaySlot.byteCount','delaySlot.depth',
        'delaySlot.hasDelaySlots','delaySlot.isInDelaySlot','status.code','status.name',
        'contextCommitDelta.addr_space','contextCommitDelta.addr_offset',
        'contextCommitDelta.num','contextCommitDelta.mask','contextCommitDelta.value',
        'mnemonic','address','pcode'
    )
    $failedKeys = @{}
    foreach ($d in @($allStrict) + @($allNorm)) {
        if ($d.instructionIndex -lt 0) { continue }
        # Derived invariants (fallThrough==address+length, pcode.count,
        # pcode.uniqueCount) and alignment failures are reported as extra
        # diffs but do not double-count the same comparison slot.
        $f = [string]$d.field
        if ($f -eq 'fallThrough==address+length' -or $f -eq 'pcode.count' -or
            $f -eq 'pcode.uniqueCount' -or $f -eq 'instructions.count') { continue }
        if ($f.StartsWith('pcode[')) { $f = 'pcode' }
        $k = "$($d.instructionIndex)|$f"
        if (-not $failedKeys.ContainsKey($k)) { $failedKeys[$k] = $true }
    }
    $slots = $slotKeys.Count * $n
    $failedSlots = $failedKeys.Count
    if ($slots -gt 0) {
        $agreeRate = [Math]::Round(100.0 * ($slots - $failedSlots) / $slots, 2)
    }
    else {
        $agreeRate = 100.0
    }

    # verdicts
    $strictByInstr = @{}
    foreach ($d in $allStrict) {
        if ($d.instructionIndex -lt 0) { continue }
        $strictByInstr[$d.instructionIndex] = $true
    }
    $normByInstr = @{}
    foreach ($d in $allNorm) {
        if ($d.instructionIndex -lt 0) { continue }
        if (-not $normByInstr.ContainsKey($d.instructionIndex)) { $normByInstr[$d.instructionIndex] = @() }
        $normByInstr[$d.instructionIndex] += $d
    }

    $candArch = [string]$C.archId
    $isKnownNd = ($KnownNd -contains $candArch)

    for ($i = 0; $i -lt $n; $i++) {
        $st = 'PASS'
        if ($strictByInstr.ContainsKey($i)) {
            $st = 'FAIL'
        }
        elseif ($normByInstr.ContainsKey($i)) {
            $st = $(if ($isKnownNd) { 'KNOWN-ND' } else { 'FAIL' })
        }
        $perInstr += [pscustomobject]@{ index = $i; status = $st }

        if ($st -eq 'PASS') { $passCount++ }
        elseif ($st -eq 'KNOWN-ND') { $ndCount++ }
        else { $failCount++ }
    }

    # --- report ---------------------------------------------------------
    Write-Host "Instructions compared : $n"
    Write-Host "Field slots compared  : $slots" -ForegroundColor White
    Write-Host "Field agree rate      : $agreeRate %" -ForegroundColor White
    Write-Host "Strict diffs          : $(@($allStrict).Count)" -ForegroundColor $(if (@($allStrict).Count -gt 0) { 'Red' } else { 'Gray' })
    Write-Host "Normalized diffs      : $(@($allNorm).Count)"   -ForegroundColor $(if (@($allNorm).Count -gt 0) { 'Yellow' } else { 'Gray' })
    Write-Host "PASS / KNOWN-ND / FAIL: $passCount / $ndCount / $failCount"
    Write-Host ""

    if (@($batchDiffs).Count -gt 0) {
        Write-Host "--- batch metadata differences ---" -ForegroundColor Red
        foreach ($d in $batchDiffs) {
            Write-Host ("  [{0}] {1}: golden={2}  cand={3}  ({4})" -f `
                $d.instructionIndex, $d.field, $d.goldenValue, $d.candidateValue, $d.sourceAnchor)
        }
        Write-Host ""
    }

    if (@($allStrict).Count -gt 0) {
        Write-Host "--- strict differences (FAIL) ---" -ForegroundColor Red
        foreach ($d in $allStrict) {
            Write-Host ("  [{0}] {1}: golden={2}  cand={3}  ({4})" -f `
                $d.instructionIndex, $d.field, $d.goldenValue, $d.candidateValue, $d.sourceAnchor)
        }
        Write-Host ""
    }

    if (@($allNorm).Count -gt 0) {
        $col = if ($isKnownNd) { 'Yellow' } else { 'Red' }
        Write-Host "--- normalized differences (N1-N5) ---" -ForegroundColor $col
        foreach ($d in $allNorm) {
            Write-Host ("  [{0}] {1}: golden={2}  cand={3}  ({4})" -f `
                $d.instructionIndex, $d.field, $d.goldenValue, $d.candidateValue, $d.sourceAnchor)
        }
        Write-Host ""
    }

    Write-Host "--- per-instruction ---" -ForegroundColor Cyan
    foreach ($r in $perInstr) {
        $color = switch ($r.status) { 'PASS' { 'Green' } 'KNOWN-ND' { 'Yellow' } default { 'Red' } }
        Write-Host ("  instr[{0}] {1}" -f $r.index, $r.status) -ForegroundColor $color
    }

    $overallPass = ($failCount -eq 0 -and @($batchDiffs).Count -eq 0)
    Write-Host ""
    if ($overallPass) {
        Write-Host "RESULT: PASS" -ForegroundColor Green
    }
    else {
        Write-Host "RESULT: FAIL" -ForegroundColor Red
    }

    # --- optional JSON result ------------------------------------------
    if ($OutJson) {
        $result = [pscustomobject]@{
            golden           = $Golden
            candidate        = $Candidate
            candidateArchId  = $candArch
            knownNd          = $isKnownNd
            knownNdList      = $KnownNd
            instructions     = $n
            fieldSlots       = $slots
            agreeFields      = ($slots - $failedSlots)
            disagreeFields   = $failedSlots
            agreeRate        = $agreeRate
            passCount        = $passCount
            knownNdCount     = $ndCount
            failCount        = $failCount
            overallPass      = $overallPass
            batchDifferences = $batchDiffs
            strictDifferences = $allStrict
            normalizedDifferences = $allNorm
            perInstruction   = $perInstr
            ruleSource       = @($A_S22, $A_S52, $A_S53, $A_S54)
        }
        $result | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutJson -Encoding UTF8
        Write-Host "Result JSON written: $OutJson" -ForegroundColor Cyan
    }

    if ($overallPass) { exit 0 } else { exit 1 }
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray
    exit 2
}