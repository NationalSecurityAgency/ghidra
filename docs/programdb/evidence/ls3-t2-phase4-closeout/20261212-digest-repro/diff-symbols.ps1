param(
    [Parameter(Mandatory=$true)][string]$Left,
    [Parameter(Mandatory=$true)][string]$Right,
    [string]$OutFile = ''
)

function Load-Dump([string]$path) {
    $map = @{}
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line -split "`t"
        if ($parts.Count -lt 2) { continue }
        $key = [int64]::Parse($parts[0])
        $map[$key] = ($parts[1..($parts.Count-1)] -join "`t")
    }
    return $map
}

function Key-Ranges([long[]]$keys) {
    if ($keys.Count -eq 0) { return '(none)' }
    $sorted = @($keys | Sort-Object)
    $runs = @()
    $start = $sorted[0]
    $prev = $start
    for ($i = 1; $i -lt $sorted.Count; $i++) {
        $k = $sorted[$i]
        if ($k -ne $prev + 1) {
            $runs += if ($start -eq $prev) { "$start" } else { "$start-$prev" }
            $start = $k
        }
        $prev = $k
    }
    $runs += if ($start -eq $prev) { "$start" } else { "$start-$prev" }
    return ($runs -join ',')
}

$leftMap = Load-Dump $Left
$rightMap = Load-Dump $Right
$leftOnly = @($leftMap.Keys | Where-Object { -not $rightMap.ContainsKey($_) })
$rightOnly = @($rightMap.Keys | Where-Object { -not $leftMap.ContainsKey($_) })
$common = @($leftMap.Keys | Where-Object { $rightMap.ContainsKey($_) })
$diffContent = @($common | Where-Object { $leftMap[$_] -cne $rightMap[$_] })

$lines = @()
$lines += "left=$Left rows=$($leftMap.Count)"
$lines += "right=$Right rows=$($rightMap.Count)"
$lines += "common=$($common.Count) leftOnly=$($leftOnly.Count) rightOnly=$($rightOnly.Count) contentDifferent=$($diffContent.Count)"
$lines += "leftKeyRange=$(($leftMap.Keys | Measure-Object -Minimum -Maximum).Minimum)-$(($leftMap.Keys | Measure-Object -Minimum -Maximum).Maximum)"
$lines += "rightKeyRange=$(($rightMap.Keys | Measure-Object -Minimum -Maximum).Minimum)-$(($rightMap.Keys | Measure-Object -Minimum -Maximum).Maximum)"
$lines += "leftOnlyRanges=$(Key-Ranges $leftOnly)"
$lines += "rightOnlyRanges=$(Key-Ranges $rightOnly)"
$lines += "contentDifferentRanges=$(Key-Ranges $diffContent)"
$lines += "leftOnlyFirst50=$(@($leftOnly | Sort-Object | Select-Object -First 50) -join ',')"
$lines += "leftOnlyLast50=$(@($leftOnly | Sort-Object | Select-Object -Last 50) -join ',')"
$lines += "rightOnlyFirst50=$(@($rightOnly | Sort-Object | Select-Object -First 50) -join ',')"
$lines += "contentDifferentFirst50=$(@($diffContent | Sort-Object | Select-Object -First 50) -join ',')"

$text = $lines -join "`r`n"
$text
if ($OutFile) { [IO.File]::WriteAllText($OutFile, $text + "`r`n", [Text.UTF8Encoding]::new($false)) }
