param(
    [string]$WorkDir = (Join-Path $PSScriptRoot '..\..\..\build\ls1-d4-bytecompare'),
    [string]$EvidenceDir = (Join-Path $PSScriptRoot '..\evidence\rust-core\ls1\d4\full-db-bytecompare'),
    [string]$Dbdump = (Join-Path $PSScriptRoot '..\..\..\native\ghidra-native\build\rust-target\release\dbdump.exe'),
    [int]$Limit = 5000,
    [string]$DbRel = 'project/d4proj.rep/idata/00/~00000000.db/db.1.gbf',
    [string]$Tables = '',
    [string]$Tag = ''
)
# LS-1 D4: classify the raw-row byte differences between the Java leg and the
# native leg of the full-db comparison (see docs/programdb/evidence/rust-core/ls1/d4).
# Output: one line per table with row counts, differing rows, and the union of
# differing byte offsets inside the row body.
# WorkDir holds the two generated projects (false/ = Java leg, true/ = native leg).
#
# DA186 Q4=a masking policy: only the known non-deterministic per-row fields are
# masked, then the rest of every row is compared byte for byte. Ranges are
# [start, end) inside the row body, relative to the row length where the field
# is at a fixed distance from the end:
#   Comment/ Label History / Data Type Archive IDs  [len-8, len)     tail8 (ids + wall clock)
#   Composite Data Types                            [len-32, len-8)  UnID(8) + two 8-byte wall clocks
#   Enumeration Data Types                          [len-24, len)    UnID(8) + two wall clocks
#   Property Table                                  [4, len-1)       property-value string (Date Created epoch text)
#   Metadata                                        [20, len)        value after 4-byte len + "Date Created"
# Any difference outside these ranges is unmasked and the RESULT is MASKED-DIFF.
$ErrorActionPreference = 'Continue'
if (-not $Tables) {
    $Tables = 'Comment History,Label History,Composite Data Types,Enumeration Data Types,' +
        'Data Type Archive IDs,Property Table,Metadata'
}
$tableList = @($Tables -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$tagSuffix = if ($Tag) { "-$Tag" } else { '' }

# Returns one "start:end" string per masked range. Do not return nested arrays:
# PowerShell unrolls them when the function writes to the pipeline.
function Get-MaskRanges([string]$tbl, [int]$len) {
    $spec = switch ($tbl) {
        'Comment History' { "$($len - 8):$len" }
        'Label History' { "$($len - 8):$len" }
        'Data Type Archive IDs' { "$($len - 8):$len" }
        'Composite Data Types' { "$($len - 32):$($len - 8)" }
        'Enumeration Data Types' { "$($len - 24):$len" }
        'Property Table' { "4:$($len - 1)" }
        'Metadata' { "20:$len" }
    }
    return @($spec)
}

$lines = New-Object System.Collections.Generic.List[string]
$totalUnmasked = 0
$totalLenDiff = 0

foreach ($tbl in $tableList) {
    $safe = $tbl -replace ' ', '_'
    $A = @{}
    $B = @{}
    foreach ($leg in 'false', 'true') {
        $file = Join-Path $EvidenceDir "rawall$tagSuffix-$leg-$safe.txt"
        & $Dbdump (Join-Path $WorkDir "$leg/$dbRel") --raw $tbl --limit $Limit 2>$null |
            Out-File -Encoding utf8 $file
        $h = if ($leg -eq 'false') { $A } else { $B }
        Get-Content -Encoding utf8 $file | ForEach-Object {
            if ($_ -match '^RAW (.+?) key=(\S+) body=(\S+)$') { $h[$matches[2]] = $matches[3] }
        }
    }
    $diffRows = 0
    $maskedRows = 0
    $unmaskedRows = 0
    $lenDiff = 0
    $off = @{}
    $unmaskedOff = @{}
    $tailOnly = $true
    foreach ($k in $A.Keys) {
        if (-not $B.ContainsKey($k)) { $lenDiff++; continue }
        $x = $A[$k]; $y = $B[$k]
        if ($x.Length -ne $y.Length) { $lenDiff++; continue }
        $rowDiff = $false
        $rowUnmasked = $false
        $bytes = $x.Length / 2
        $ranges = Get-MaskRanges $tbl $bytes
        for ($i = 0; $i -lt $x.Length; $i += 2) {
            if ($x.Substring($i, 2) -ne $y.Substring($i, 2)) {
                $rowDiff = $true
                $byteIndex = $i / 2
                $off[[int]$byteIndex] = 1
                if ($byteIndex -lt ($bytes - 8)) { $tailOnly = $false }
                $inMask = $false
                foreach ($r in $ranges) {
                    $parts = $r -split ':'
                    if ($byteIndex -ge [int]$parts[0] -and $byteIndex -lt [int]$parts[1]) { $inMask = $true }
                }
                if (-not $inMask) { $rowUnmasked = $true; $unmaskedOff[[int]$byteIndex] = 1 }
            }
        }
        if ($rowDiff) {
            $diffRows++
            if ($rowUnmasked) { $unmaskedRows++ } else { $maskedRows++ }
        }
    }
    $keys = ($off.Keys | Sort-Object)
    $range = if ($keys.Count -eq 0) { '-' } else { (($keys | ForEach-Object { $_ }) -join ',') }
    $ukeys = ($unmaskedOff.Keys | Sort-Object)
    $urange = if ($ukeys.Count -eq 0) { '-' } else { (($ukeys | ForEach-Object { $_ }) -join ',') }
    $line = "TABLE {0} rows={1} diffRows={2} lenDiff={3} diffByteOffsets=[{4}] tail8Only={5} maskedRows={6} unmaskedRows={7} unmaskedByteOffsets=[{8}]" -f `
        ($tbl -replace ' ', '_'), $A.Count, $diffRows, $lenDiff, $range, $tailOnly, $maskedRows, $unmaskedRows, $urange
    $lines.Add($line)
    Write-Output $line
    $totalUnmasked += $unmaskedRows
    $totalLenDiff += $lenDiff
}
$result = if ($totalUnmasked -eq 0 -and $totalLenDiff -eq 0) { 'MASKED-IDENTICAL' } else { 'MASKED-DIFF' }
$summary = "RESULT: $result tables=$($tableList.Count) unmaskedRows=$totalUnmasked lenDiff=$totalLenDiff"
$lines.Add($summary)
Write-Output $summary
$lines | Set-Content -Encoding utf8 (Join-Path $EvidenceDir "mask-check$tagSuffix.txt")


