param(
    [string]$WorkDir = (Join-Path $PSScriptRoot '..\..\..\build\ls1-d4-bytecompare'),
    [string]$EvidenceDir = (Join-Path $PSScriptRoot '..\evidence\rust-core\ls1\d4\full-db-bytecompare'),
    [string]$Dbdump = (Join-Path $PSScriptRoot '..\..\..\native\ghidra-native\build\rust-target\release\dbdump.exe'),
    [int]$Limit = 5000
)
# LS-1 D4: classify the raw-row byte differences between the Java leg and the
# native leg of the full-db comparison (see docs/programdb/evidence/rust-core/ls1/d4).
# Output: one line per table with row counts, differing rows, and the union of
# differing byte offsets inside the row body.
# WorkDir holds the two generated projects (false/ = Java leg, true/ = native leg).
$ErrorActionPreference = 'Continue'
$tables = @(
    'Comment History', 'Label History', 'Composite Data Types',
    'Enumeration Data Types', 'Data Type Archive IDs', 'Property Table', 'Metadata'
)
$dbRel = 'project/d4proj.rep/idata/00/~00000000.db/db.1.gbf'
$lines = New-Object System.Collections.Generic.List[string]

foreach ($tbl in $tables) {
    $safe = $tbl -replace ' ', '_'
    $A = @{}
    $B = @{}
    foreach ($leg in 'false', 'true') {
        $file = Join-Path $EvidenceDir "rawall-$leg-$safe.txt"
        & $Dbdump (Join-Path $WorkDir "$leg/$dbRel") --raw $tbl --limit $Limit 2>$null |
            Out-File -Encoding utf8 $file
        $h = if ($leg -eq 'false') { $A } else { $B }
        Get-Content -Encoding utf8 $file | ForEach-Object {
            if ($_ -match '^RAW (.+?) key=(\S+) body=(\S+)$') { $h[$matches[2]] = $matches[3] }
        }
    }
    $diffRows = 0
    $lenDiff = 0
    $off = @{}
    $tailOnly = $true
    foreach ($k in $A.Keys) {
        if (-not $B.ContainsKey($k)) { $lenDiff++; continue }
        $x = $A[$k]; $y = $B[$k]
        if ($x.Length -ne $y.Length) { $lenDiff++; continue }
        $rowDiff = $false
        for ($i = 0; $i -lt $x.Length; $i += 2) {
            if ($x.Substring($i, 2) -ne $y.Substring($i, 2)) {
                $rowDiff = $true
                $byteIndex = $i / 2
                $off[[int]$byteIndex] = 1
                $bytes = $x.Length / 2
                if ($byteIndex -lt ($bytes - 8)) { $tailOnly = $false }
            }
        }
        if ($rowDiff) { $diffRows++ }
    }
    $keys = ($off.Keys | Sort-Object)
    $range = if ($keys.Count -eq 0) { '-' } else { (($keys | ForEach-Object { $_ }) -join ',') }
    $line = "TABLE {0} rows={1} diffRows={2} lenDiff={3} diffByteOffsets=[{4}] tail8Only={5}" -f `
        ($tbl -replace ' ', '_'), $A.Count, $diffRows, $lenDiff, $range, $tailOnly
    $lines.Add($line)
    Write-Output $line
}
$lines | Set-Content -Encoding utf8 (Join-Path $EvidenceDir 'mask-check.txt')
