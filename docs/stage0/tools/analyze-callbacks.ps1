# Extract callback query IDs (Java->C++ responses) and locate 0x10/0x11 markers.
param([string]$InFile = (Join-Path $env:TEMP 'cp-stage0-captures\stdin-1795512564477.bin'),
      [string]$OutFile = (Join-Path $env:TEMP 'cp-stage0-captures\stdout-1795512564477.bin'))

function Find-All([byte[]]$b, [byte[]]$pat) {
  $res = @()
  for ($i=0; $i -lt $b.Length-$pat.Length; $i++) {
    $ok=$true
    for ($j=0; $j -lt $pat.Length; $j++) { if ($b[$i+$j] -ne $pat[$j]) { $ok=$false; break } }
    if ($ok) { $res += $i }
  }
  return $res
}
function Hex([byte[]]$b, $s, $e) {
  if ($e -ge $b.Length) { $e = $b.Length-1 }
  if ($s -lt 0) { $s=0 }
  return (($b[$s..$e] | ForEach-Object { $_.ToString('x2') }) -join ' ')
}

$qs = [byte[]](0,0,1,8)   # query_response_start
$in = [System.IO.File]::ReadAllBytes($InFile)
$out = [System.IO.File]::ReadAllBytes($OutFile)

"=== Java->C++ query_response_start blocks (first 15) ==="
$pos = Find-All $in $qs
"total query_resp_start in stdin: $($pos.Count)"
$idCount=@{}
foreach ($p in $pos | Select-Object -First 400) {
  # after the 4-byte start marker, find next 00 00 01 XX which is the payload type marker
  $s = $p+4
  # print 16 bytes after marker
  $seg = Hex $in $s ($s+15)
  # the first non-zero content after 00 00 01 0e is a string (ASCII) - try decode
  $ascii = [System.Text.Encoding]::ASCII.GetString($in, $s, [Math]::Min(24,$in.Length-$s))
  $key = ($seg -split ' ')[0..3] -join ' '
  if (-not $idCount.ContainsKey($key)) { $idCount[$key]=0 }
  $idCount[$key]++
}
$idCount.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 25 | ForEach-Object { "{0,5}  next4={1}" -f $_.Value, $_.Key }

"=== sample 6 query blocks full hex ==="
foreach ($p in $pos | Select-Object -First 6) {
  "--- @ $p ---"
  Hex $in ($p) ($p+60)
}

"=== 0x10 marker locations in stdout ==="
$m10 = Find-All $out ([byte[]](0,0,1,16))
"count=$($m10.Count)"
foreach ($p in $m10) { "--- @ $p ---"; Hex $out ($p-8) ($p+20) }
"=== 0x11 marker locations in stdout ==="
$m11 = Find-All $out ([byte[]](0,0,1,17))
"count=$($m11.Count)"
foreach ($p in $m11) { "--- @ $p ---"; Hex $out ($p-8) ($p+20) }