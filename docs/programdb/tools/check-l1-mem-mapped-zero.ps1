# A11 / T1 LS-1 U6 "now" step gate: the recorded memory corpus must not contain mapped
# sub-blocks (subType 0 = bit-mapped, 1 = byte-mapped). The product runtime refuses mapped
# blocks explicitly (MemoryMapDB / MemoryBlockDB guards), and this gate keeps the corpus fact
# that the refusal costs nothing: a mapped subtype appearing in the slice evidence turns red.
#
# Read-only: it inspects a JSON file and never builds, never writes the judged evidence.
#
# Usage (from the repository root, Windows PowerShell 5.1+):
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-l1-mem-mapped-zero.ps1 -SelfTest
#
# Exit codes: 0 = PASS (no mapped subtype, all observed subtypes in {2,3,4});
#             1 = FAIL (mapped subtype present, or an unknown subtype);
#             2 = the evidence JSON could not be read.
#
# -OutJson defaults to `mapped-gate.json` next to the judged evidence; `-OutJson ''` skips it.

[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$EvidenceJson = 'docs\programdb\evidence\l1-mem\20261207-filebytes-native-gate\mem-slice-on.json',
    [string]$OutJson = '',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $Root = (Resolve-Path (Join-Path $here '..\..\..')).Path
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
    $blocks = @($doc.blocks)
    foreach ($block in $blocks) {
        if ($null -ne $block.subType) {
            $t = [int]$block.subType
            if (-not $observed.Contains($t)) { $observed.Add($t) }
            if ($t -eq 0 -or $t -eq 1) { $mapped.Add("block:${($block.blockId)}:$($block.name)=$t") }
        }
        foreach ($src in @($block.sources)) {
            if ($null -eq $src -or $null -eq $src.subType) { continue }
            $t = [int]$src.subType
            if (-not $observed.Contains($t)) { $observed.Add($t) }
            if ($t -eq 0 -or $t -eq 1) { $mapped.Add("source:${($block.blockId)}:$($block.name)#$($src.index)=$t") }
        }
    }
    $observedSorted = @($observed | Sort-Object)
    $unknown = @($observedSorted | Where-Object { $_ -notin 2, 3, 4 })
    $pass = ($mapped.Count -eq 0) -and ($unknown.Count -eq 0) -and ($blocks.Count -gt 0)
    return [pscustomobject]@{
        Corpus           = $path
        Blocks           = $blocks.Count
        ObservedSubTypes = $observedSorted
        MappedSubBlocks  = $mapped.Count
        MappedDetail     = @($mapped)
        UnknownSubTypes  = @($unknown)
        GatePass         = $pass
    }
}

if ($SelfTest) {
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("mapped-gate-selftest-$PID.json")
    $clean = '{"blocks":[{"blockId":1,"name":"clean","subType":4,"sources":[{"index":0,"subType":4},{"index":1,"subType":2}]}]}'
    $dirty = '{"blocks":[{"blockId":1,"name":"dirty","subType":4,"sources":[{"index":0,"subType":0}]}]}'
    try {
        Set-Content -LiteralPath $tmp -Value $clean -Encoding ASCII
        $ok = Measure-MemSlice $tmp
        Set-Content -LiteralPath $tmp -Value $dirty -Encoding ASCII
        $bad = Measure-MemSlice $tmp
    }
    finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
    $selfPass = $ok.GatePass -and (-not $bad.GatePass) -and ($bad.MappedSubBlocks -eq 1)
    if ($selfPass) {
        Write-Host 'SELF-TEST PASS: clean corpus passes, subType=0/1 corpus fails'
        exit 0
    }
    Write-Host "SELF-TEST FAIL: cleanPass=$($ok.GatePass) dirtyPass=$($bad.GatePass) dirtyMapped=$($bad.MappedSubBlocks)"
    exit 1
}

$evidencePath = $EvidenceJson
if (-not [System.IO.Path]::IsPathRooted($evidencePath)) { $evidencePath = Join-Path $Root $evidencePath }
$result = Measure-MemSlice $evidencePath
if ($null -eq $result) {
    Write-Host "cannot read memory slice evidence: $evidencePath"
    exit 2
}

$outPath = $OutJson
if ($OutJson -eq '') { $outPath = Join-Path (Split-Path -Parent $evidencePath) 'mapped-gate.json' }
elseif (-not [System.IO.Path]::IsPathRooted($outPath)) { $outPath = Join-Path $Root $outPath }

$record = [pscustomobject]@{
    corpus           = ($EvidenceJson -replace '\\', '/')
    blocks           = $result.Blocks
    mappedSubBlocks  = $result.MappedSubBlocks
    observedSubTypes = $result.ObservedSubTypes
    unknownSubTypes  = $result.UnknownSubTypes
    gatePass         = $result.GatePass
    timestamp        = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
}
$record | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $outPath -Encoding UTF8

$types = ($result.ObservedSubTypes | ForEach-Object { $_.ToString() }) -join ','
if ($result.MappedSubBlocks -gt 0) {
    Write-Host ("FAIL: mapped subtype present; A11/U6 gate violated ({0})" -f ($result.MappedDetail -join '; '))
    exit 1
}
if ($result.UnknownSubTypes.Count -gt 0) {
    Write-Host ("FAIL: unknown subtype outside {{2,3,4}} observed={0}" -f $types)
    exit 1
}
if ($result.Blocks -le 0) {
    Write-Host 'FAIL: evidence has no blocks'
    exit 1
}
Write-Host ("RESULT PASS: mappedSubBlocks=0 blocks={0} observedSubTypes={1}" -f $result.Blocks, $types)
exit 0
