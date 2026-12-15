param(
    [Parameter(Mandatory)] [string]$A,
    [Parameter(Mandatory)] [string]$B,
    [int]$MaxRanges = 40
)
$ba = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $A))
$bb = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $B))
$n = [Math]::Min($ba.Length, $bb.Length)
$count = 0
$ranges = New-Object System.Collections.ArrayList
$start = -1
for ($i = 0; $i -lt $n; $i++) {
    if ($ba[$i] -ne $bb[$i]) {
        $count++
        if ($start -lt 0) { $start = $i }
    }
    elseif ($start -ge 0) {
        [void]$ranges.Add(('0x{0:x}-0x{1:x}' -f $start, ($i - 1)))
        $start = -1
    }
}
if ($start -ge 0) { [void]$ranges.Add(('0x{0:x}-0x{1:x}' -f $start, ($n - 1))) }
Write-Output ("fileA={0} lenA={1}" -f (Split-Path $A -Leaf), $ba.Length)
Write-Output ("fileB={0} lenB={1}" -f (Split-Path $B -Leaf), $bb.Length)
Write-Output ("diffBytes={0} diffRanges={1}" -f $count, $ranges.Count)
$show = [Math]::Min($ranges.Count, $MaxRanges)
for ($k = 0; $k -lt $show; $k++) { Write-Output ("  " + $ranges[$k]) }
if ($ranges.Count -gt $show) { Write-Output ("  ... {0} more ranges" -f ($ranges.Count - $show)) }
