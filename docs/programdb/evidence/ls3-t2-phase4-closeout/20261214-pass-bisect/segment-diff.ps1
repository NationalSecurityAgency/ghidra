$ErrorActionPreference = 'Stop'
# Segment-compare bisection dumps against the OFF-1 baseline and ON-full legs.
# Content key = Name(col1)|Address(col2) hex (same as multiset-diff.ps1).
# Segments: (SymbolType col4, Flags col5), plus per-segment excess counts.
function Load-Dump([string]$path) {
  $rows = @()
  foreach ($line in [IO.File]::ReadAllLines($path)) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $rows += ,($line -split "`t")
  }
  return $rows
}
function Group-ByContent($rows) {
  $m = @{}
  foreach ($r in $rows) {
    $ck = $r[1] + '|' + $r[2]
    if (-not $m.ContainsKey($ck)) { $m[$ck] = @() }
    $m[$ck] += ,$r
  }
  return $m
}
$base = 'docs/programdb/evidence/ls3-t2-phase4-closeout'
$files = @{
  'off1'         = "$base/20261212-digest-repro/symbols-off-1.txt"
  'off2'         = "$base/20261212-column-diff/symbols-off-2.txt"
  'on1'          = "$base/20261212-column-diff/symbols-on-1.txt"
  'on2'          = "$base/20261212-digest-repro/symbols-on-2.txt"
  'on-stackoff'  = "$base/20261214-pass-bisect/symbols-on-stackoff.txt"
  'off-stackoff' = "$base/20261214-pass-bisect/symbols-off-stackoff.txt"
  'on-decompidoff'  = "$base/20261214-pass-bisect/symbols-on-decompidoff.txt"
  'off-decompidoff' = "$base/20261214-pass-bisect/symbols-off-decompidoff.txt"
  'on-both-off'     = "$base/20261214-pass-bisect/symbols-on-both-off.txt"
  'off-both-off'    = "$base/20261214-pass-bisect/symbols-off-both-off.txt"
  'on-both-off2'    = "$base/20261214-pass-bisect/symbols-on-both-off2.txt"
  'off-both-off2'   = "$base/20261214-pass-bisect/symbols-off-both-off2.txt"
}
$groups = @{}
$counts = @{}
foreach ($n in $files.Keys) {
  if (Test-Path $files[$n]) {
    $rows = Load-Dump $files[$n]
    $groups[$n] = Group-ByContent $rows
    $counts[$n] = $rows.Count
    Write-Output "ROWS $n=$($rows.Count)"
  }
}
function Excess-Report($a, $b) {
  $A = $groups[$a]; $B = $groups[$b]
  $excess = 0; $deficit = 0; $excessKeys = @()
  foreach ($k in $A.Keys) {
    $ac = $A[$k].Count; $bc = 0
    if ($B.ContainsKey($k)) { $bc = $B[$k].Count }
    if ($ac -gt $bc) { $excess += ($ac - $bc); $excessKeys += $k }
    elseif ($bc -gt $ac) { $deficit += ($bc - $ac) }
  }
  foreach ($k in $B.Keys) {
    if (-not $A.ContainsKey($k)) { $deficit += $B[$k].Count }
  }
  Write-Output "PAIR $a vs $b : rowsExcessInLeft=$excess rowsExcessInRight=$deficit excessKeys=$($excessKeys.Count)"
  $bySeg = @{}; $byType = @{}; $byFlags = @{}; $sample = @()
  foreach ($k in $excessKeys) {
    $bc = 0
    if ($B.ContainsKey($k)) { $bc = $B[$k].Count }
    $extra = $A[$k][$bc..($A[$k].Count - 1)]
    foreach ($r in $extra) {
      $seg = $r[4] + '/' + $r[5]
      if (-not $bySeg.ContainsKey($seg)) { $bySeg[$seg] = 0 }; $bySeg[$seg]++
      $t = $r[4]; if (-not $byType.ContainsKey($t)) { $byType[$t] = 0 }; $byType[$t]++
      $f = $r[5]; if (-not $byFlags.ContainsKey($f)) { $byFlags[$f] = 0 }; $byFlags[$f]++
      if ($sample.Count -lt 5) { $sample += ($r -join "`t") }
    }
  }
  $segStr = (($bySeg.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ')
  $typeStr = (($byType.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ')
  $flagStr = (($byFlags.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ')
  Write-Output "  excessBySegment(Type/Flags): $segStr"
  Write-Output "  excessBySymbolType: $typeStr"
  Write-Output "  excessByFlags: $flagStr"
  foreach ($s in $sample) { Write-Output "  sample: $s" }
}
Excess-Report 'off1' 'off2'
Excess-Report 'off1' 'on2'
Excess-Report 'off1' 'on-stackoff'
Excess-Report 'off1' 'on1'
Excess-Report 'on-stackoff' 'on2'
if ($groups.ContainsKey('off-stackoff')) {
  Excess-Report 'off-stackoff' 'on-stackoff'
  Excess-Report 'off1' 'off-stackoff'
  Excess-Report 'on2' 'on-stackoff'
}
if ($groups.ContainsKey('off-decompidoff')) {
  Excess-Report 'off-decompidoff' 'on-decompidoff'
  Excess-Report 'off1' 'off-decompidoff'
  Excess-Report 'on2' 'on-decompidoff'
}
if ($groups.ContainsKey('off-both-off')) {
  Excess-Report 'off-both-off' 'on-both-off'
  Excess-Report 'off1' 'off-both-off'
  Excess-Report 'on2' 'on-both-off'
}
if ($groups.ContainsKey('off-both-off2')) {
  Excess-Report 'off-both-off2' 'on-both-off2'
  Excess-Report 'off-both-off2' 'off-both-off'
}
