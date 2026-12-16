# A11 / T1 LS-1 U6 mapped gate (rewritten per owner sign-off DA188 / M-DEC-4).
#
# Two modes, decided by what the judged evidence contains:
#   negative: no mapped sub-block (subType 0 = bit-mapped, 1 = byte-mapped).  Red line,
#             unchanged from the U6 "now" gate: FAIL when a mapped subtype is present
#             without a cross-check, unknown subtypes outside {0,1,2,3,4}, or no blocks.
#   positive: mapped sub-blocks present.  The gate is a capability gate: it PASSes only
#             when -CrossCheck names a cross-check evidence JSON that matches this corpus:
#             same corpus (path or sha256), mappedSubBlocks count equal, observed mapping
#             schemes equal, compared=true, result=PASS and a dbSha256 fingerprint.
#             Anything missing or mismatched is FAIL.  Never relax the hard checks below.
#
# Read-only: it inspects JSON files and never builds, never writes the judged evidence.
#
# Usage (from the repository root, Windows PowerShell 5.1+):
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1 -SelfTest
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1 `
#       -EvidenceJson <mapped corpus slice JSON> -CrossCheck <cross-check JSON> -OutJson <gate JSON>
#
# Exit codes: 0 = PASS; 1 = FAIL (mapped without/with mismatched cross-check, unknown subtype,
#             no blocks); 2 = the evidence JSON could not be read.
#
# -OutJson defaults to `mapped-gate.json` next to the judged evidence; `-OutJson ''` skips it.

[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$EvidenceJson = 'docs\programdb\evidence\l1-mem\20261207-filebytes-native-gate\mem-slice-on.json',
    [string]$OutJson = '',
    [string]$CrossCheck = '',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $Root = (Resolve-Path (Join-Path $here '..\..\..')).Path
}

function Resolve-RepoPath([string]$path) {
    if ([System.IO.Path]::IsPathRooted($path)) { return [System.IO.Path]::GetFullPath($path) }
    return [System.IO.Path]::GetFullPath((Join-Path $Root $path))
}

function Get-Sha256Hex([string]$path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Measure-MemSlice([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        $doc = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    }
    catch {
        return $null
    }
    $observed = New-Object System.Collections.Generic.List[int]
    $mapped = New-Object System.Collections.Generic.List[string]
    $schemes = New-Object System.Collections.Generic.List[int]
    $blocks = @($doc.blocks)
    foreach ($block in $blocks) {
        if ($null -ne $block.subType) {
            $t = [int]$block.subType
            if (-not $observed.Contains($t)) { $observed.Add($t) }
            if ($t -eq 0 -or $t -eq 1) {
                $mapped.Add("block:${($block.blockId)}:$($block.name)=$t")
                if ($null -ne $block.scheme) {
                    $s = [int]$block.scheme
                    if (-not $schemes.Contains($s)) { $schemes.Add($s) }
                }
            }
        }
        foreach ($src in @($block.sources)) {
            if ($null -eq $src -or $null -eq $src.subType) { continue }
            $t = [int]$src.subType
            if (-not $observed.Contains($t)) { $observed.Add($t) }
            if ($t -eq 0 -or $t -eq 1) {
                $mapped.Add("source:${($block.blockId)}:$($block.name)#$($src.index)=$t")
                if ($null -ne $src.scheme) {
                    $s = [int]$src.scheme
                    if (-not $schemes.Contains($s)) { $schemes.Add($s) }
                }
            }
        }
    }
    $observedSorted = @($observed | Sort-Object)
    $schemesSorted = @($schemes | Sort-Object)
    $unknown = @($observedSorted | Where-Object { $_ -notin 0, 1, 2, 3, 4 })
    return [pscustomobject]@{
        Corpus           = $path
        Blocks           = $blocks.Count
        ObservedSubTypes = $observedSorted
        ObservedSchemes  = $schemesSorted
        MappedSubBlocks  = $mapped.Count
        MappedDetail     = @($mapped)
        UnknownSubTypes  = @($unknown)
    }
}

# Decides the gate for a measured corpus.  Returns Mode, CrossCheck, CrossCheckPass,
# Reasons and Pass.  Negative mode keeps the old rule; positive mode requires a matching
# cross-check evidence file (DA188).
function Test-MappedGate([string]$evidencePath, $measurement, [string]$crossCheckPath) {
    $reasons = New-Object System.Collections.Generic.List[string]
    if ($measurement.Blocks -le 0) { $reasons.Add('evidence has no blocks') }
    if ($measurement.UnknownSubTypes.Count -gt 0) {
        $reasons.Add(("unknown subtype outside {{0,1,2,3,4}} observed={0}" -f (($measurement.ObservedSubTypes | ForEach-Object { $_.ToString() }) -join ',')))
    }

    if ($measurement.MappedSubBlocks -eq 0) {
        return [pscustomobject]@{
            Mode          = 'negative'
            CrossCheck    = ''
            CrossCheckPass = $null
            Reasons       = @($reasons)
            Pass          = ($reasons.Count -eq 0)
        }
    }

    $cc = $null
    $crossCheckPass = $false
    $ccReasons = New-Object System.Collections.Generic.List[string]
    $ccDisplay = ''
    if (-not $crossCheckPath) {
        $ccReasons.Add('mapped subtype present but no -CrossCheck evidence supplied')
    }
    else {
        $ccFull = Resolve-RepoPath $crossCheckPath
        $ccDisplay = $ccFull
        if (-not (Test-Path -LiteralPath $ccFull)) {
            $ccReasons.Add("cross-check evidence not found: $ccFull")
        }
        else {
            try {
                $cc = Get-Content -LiteralPath $ccFull -Raw | ConvertFrom-Json
            }
            catch {
                $ccReasons.Add("cross-check evidence is not readable JSON: $ccFull")
            }
        }
    }

    if ($null -ne $cc) {
        $evFull = [System.IO.Path]::GetFullPath($evidencePath)
        $evSha = $null
        if (Test-Path -LiteralPath $evFull) { $evSha = Get-Sha256Hex $evFull }

        # 1. same corpus: normalized path equal, or corpusSha256 equals this evidence file's sha256.
        $sameCorpus = $false
        $corpus = [string]$cc.corpus
        if ($corpus) {
            try {
                $corpusFull = Resolve-RepoPath $corpus
                if ($corpusFull -ieq $evFull) { $sameCorpus = $true }
            }
            catch {
                # an unparsable corpus path only fails the path branch; the sha branch may still match
            }
        }
        if (-not $sameCorpus -and $cc.corpusSha256 -and $evSha) {
            if (([string]$cc.corpusSha256).ToLowerInvariant() -eq $evSha) { $sameCorpus = $true }
        }
        if (-not $sameCorpus) {
            $ccReasons.Add("cross-check corpus does not match judged evidence (corpus='$corpus', corpusSha256='$($cc.corpusSha256)')")
        }

        # 2. mapped row count equal.
        $ccCount = -1
        try { $ccCount = [int]$cc.mappedSubBlocks } catch { $ccCount = -1 }
        if ($ccCount -ne $measurement.MappedSubBlocks) {
            $ccReasons.Add("cross-check mappedSubBlocks=$ccCount does not equal observed $($measurement.MappedSubBlocks)")
        }

        # 3. observed mapping schemes equal (sorted unique integer sets).
        $ccSchemes = @()
        try { $ccSchemes = @($cc.schemes | ForEach-Object { [int]$_ } | Sort-Object -Unique) } catch { $ccSchemes = @() }
        $obsSchemes = @($measurement.ObservedSchemes | Sort-Object -Unique)
        if (($ccSchemes -join ',') -ne ($obsSchemes -join ',')) {
            $ccReasons.Add("cross-check schemes=[$($ccSchemes -join ',')] do not equal observed [$($obsSchemes -join ',')]")
        }

        # 4. a real comparison that passed, tied to a database fingerprint.
        if ($cc.compared -ne $true) { $ccReasons.Add('cross-check compared is not true') }
        if ([string]$cc.result -ne 'PASS') { $ccReasons.Add("cross-check result='$($cc.result)' is not PASS") }
        if (-not ($cc.dbSha256 -is [string]) -or -not ($cc.dbSha256 -match '^[0-9a-fA-F]{16,}$')) {
            $ccReasons.Add('cross-check dbSha256 is missing or not a hex fingerprint')
        }
    }

    $crossCheckPass = ($ccReasons.Count -eq 0) -and ($null -ne $cc)
    foreach ($r in $ccReasons) { $reasons.Add($r) }

    return [pscustomobject]@{
        Mode           = 'positive'
        CrossCheck     = $ccDisplay
        CrossCheckPass = $crossCheckPass
        Reasons        = @($reasons)
        Pass           = ($reasons.Count -eq 0)
    }
}

if ($SelfTest) {
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("mapped-gate-selftest-$PID")
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    $cleanPath = Join-Path $tmpDir 'clean.json'
    $dirtyPath = Join-Path $tmpDir 'dirty.json'
    $mappedPath = Join-Path $tmpDir 'mapped.json'
    $goodCcPath = Join-Path $tmpDir 'crosscheck-good.json'
    $badCcPath = Join-Path $tmpDir 'crosscheck-fail.json'
    $clean = '{"blocks":[{"blockId":1,"name":"clean","subType":4,"sources":[{"index":0,"subType":4},{"index":1,"subType":2}]}]}'
    $dirty = '{"blocks":[{"blockId":1,"name":"dirty","subType":4,"sources":[{"index":0,"subType":0}]}]}'
    $mapped = '{"blocks":[{"blockId":1,"name":"m1","subType":1,"scheme":129,"sources":[]},{"blockId":2,"name":"m2","subType":0,"scheme":0,"sources":[]}]}'
    try {
        Set-Content -LiteralPath $cleanPath -Value $clean -Encoding ASCII
        Set-Content -LiteralPath $dirtyPath -Value $dirty -Encoding ASCII
        Set-Content -LiteralPath $mappedPath -Value $mapped -Encoding ASCII

        # case 1: clean corpus, no mapped -> PASS (negative)
        $mClean = Measure-MemSlice $cleanPath
        $cleanGate = Test-MappedGate $cleanPath $mClean ''

        # case 2: mapped block without cross-check -> FAIL (mapped present, no evidence)
        $mDirty = Measure-MemSlice $dirtyPath
        $dirtyGate = Test-MappedGate $dirtyPath $mDirty ''

        # case 3: mapped blocks + matching cross-check -> PASS (positive)
        $goodCc = [pscustomobject]@{
            corpus          = $mappedPath
            corpusSha256    = (Get-Sha256Hex $mappedPath)
            mappedSubBlocks = 2
            schemes         = @(0, 129)
            compared        = $true
            result          = 'PASS'
            dbSha256        = ('a' * 64)
        }
        $goodCc | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $goodCcPath -Encoding ASCII
        $mMapped = Measure-MemSlice $mappedPath
        $mappedGoodGate = Test-MappedGate $mappedPath $mMapped $goodCcPath

        # case 4: mapped blocks + cross-check that says FAIL -> FAIL (positive)
        $badCc = [pscustomobject]@{
            corpus          = $mappedPath
            corpusSha256    = (Get-Sha256Hex $mappedPath)
            mappedSubBlocks = 2
            schemes         = @(0, 129)
            compared        = $true
            result          = 'FAIL'
            dbSha256        = ('a' * 64)
        }
        $badCc | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $badCcPath -Encoding ASCII
        $mappedBadGate = Test-MappedGate $mappedPath $mMapped $badCcPath
    }
    finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    $selfPass = $cleanGate.Pass -and (-not $dirtyGate.Pass) -and $mappedGoodGate.Pass -and (-not $mappedBadGate.Pass) `
        -and ($cleanGate.Mode -eq 'negative') -and ($dirtyGate.Mode -eq 'positive') `
        -and ($mMapped.MappedSubBlocks -eq 2)
    Write-Host ("SELF-TEST: clean.corpus={0} clean.mode={1} dirty(no-evidence)={2} dirty.mode={3} mapped+good-evidence={4} mapped+bad-evidence={5} mappedCount={6}" -f `
        $cleanGate.Pass, $cleanGate.Mode, $dirtyGate.Pass, $dirtyGate.Mode, $mappedGoodGate.Pass, $mappedBadGate.Pass, $mMapped.MappedSubBlocks)
    if ($selfPass) {
        Write-Host 'SELF-TEST PASS: clean passes(negative), mapped without evidence fails, mapped with matching evidence passes, mismatched evidence fails'
        exit 0
    }
    Write-Host 'SELF-TEST FAIL'
    exit 1
}

$evidencePath = $EvidenceJson
if (-not [System.IO.Path]::IsPathRooted($evidencePath)) { $evidencePath = Join-Path $Root $evidencePath }
$evidencePath = [System.IO.Path]::GetFullPath($evidencePath)
$result = Measure-MemSlice $evidencePath
if ($null -eq $result) {
    Write-Host "cannot read memory slice evidence: $evidencePath"
    exit 2
}

$gate = Test-MappedGate $evidencePath $result $CrossCheck

$outPath = $OutJson
if ($OutJson -eq '') { $outPath = Join-Path (Split-Path -Parent $evidencePath) 'mapped-gate.json' }
elseif (-not [System.IO.Path]::IsPathRooted($outPath)) { $outPath = Join-Path $Root $outPath }

$record = [pscustomobject]@{
    corpus           = ($evidencePath -replace '\\', '/')
    blocks           = $result.Blocks
    mappedSubBlocks  = $result.MappedSubBlocks
    observedSubTypes = $result.ObservedSubTypes
    observedSchemes  = $result.ObservedSchemes
    unknownSubTypes  = $result.UnknownSubTypes
    mode             = $gate.Mode
    crossCheck       = $(if ($gate.CrossCheck) { ($gate.CrossCheck -replace '\\', '/') } else { $null })
    crossCheckPass   = $gate.CrossCheckPass
    gatePass         = $gate.Pass
    reasons          = @($gate.Reasons)
    timestamp        = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
}
$record | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $outPath -Encoding UTF8

$types = ($result.ObservedSubTypes | ForEach-Object { $_.ToString() }) -join ','
if (-not $gate.Pass) {
    Write-Host ("RESULT FAIL: mode={0} mappedSubBlocks={1} blocks={2} observedSubTypes={3} reasons={4}" -f `
        $gate.Mode, $result.MappedSubBlocks, $result.Blocks, $types, ($gate.Reasons -join '; '))
    exit 1
}
if ($gate.Mode -eq 'positive') {
    $schemes = ($result.ObservedSchemes | ForEach-Object { $_.ToString() }) -join ','
    Write-Host ("RESULT PASS: mode=positive mappedSubBlocks={0} blocks={1} observedSubTypes={2} observedSchemes={3} crossCheckPass={4}" -f `
        $result.MappedSubBlocks, $result.Blocks, $types, $schemes, $gate.CrossCheckPass)
}
else {
    Write-Host ("RESULT PASS: mode=negative mappedSubBlocks={0} blocks={1} observedSubTypes={2}" -f `
        $result.MappedSubBlocks, $result.Blocks, $types)
}
exit 0
