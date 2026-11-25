# Analyze captured decompile protocol byte streams.
# Resolves: command verbs actually used, callback id map, response sentinels, 0x10/0x11.
param([string]$CapDir = (Join-Path $env:TEMP 'cp-stage0-captures'))

function Get-Verbs([byte[]]$b) {
  $cmdStart = [byte[]](0,0,1,2)
  $strStart = [byte[]](0,0,1,14)
  $strEnd   = [byte[]](0,0,1,15)
  $verbs = @{}
  for ($i=0; $i -lt $b.Length-4; $i++) {
    if ($b[$i] -eq 0 -and $b[$i+1] -eq 0 -and $b[$i+2] -eq 1 -and $b[$i+3] -eq 2) {
      # immediately after command_start should be string_start
      $p = $i+4
      if ($p+4 -le $b.Length -and $b[$p] -eq 0 -and $b[$p+1] -eq 0 -and $b[$p+2] -eq 1 -and $b[$p+3] -eq 14) {
        $vs = $p+4; $ve = $vs
        while ($ve -lt $b.Length) {
          if ($ve+4 -le $b.Length -and $b[$ve] -eq 0 -and $b[$ve+1] -eq 0 -and $b[$ve+2] -eq 1 -and $b[$ve+3] -eq 15) { break }
          $ve++
        }
        $verb = [System.Text.Encoding]::ASCII.GetString($b, $vs, [Math]::Min($ve-$vs, 80))
        if ($verb.Length -gt 0 -and $verb -notmatch '[^\x20-\x7e]') {
          if (-not $verbs.ContainsKey($verb)) { $verbs[$verb] = 0 }
          $verbs[$verb]++
        }
      }
    }
  }
  return $verbs
}

# Count sentinel occurrences in raw stream
function Count-Pattern([byte[]]$b, [byte[]]$pat) {
  $n=0
  for ($i=0; $i -lt $b.Length-$pat.Length; $i++) {
    $ok=$true
    for ($j=0; $j -lt $pat.Length; $j++) { if ($b[$i+$j] -ne $pat[$j]) { $ok=$false; break } }
    if ($ok) { $n++ }
  }
  return $n
}

$ins = Get-ChildItem -LiteralPath $CapDir -Filter 'stdin-*.bin' | Sort-Object Name
$outs = Get-ChildItem -LiteralPath $CapDir -Filter 'stdout-*.bin' | Sort-Object Name
"session files: stdin=$($ins.Count) stdout=$($outs.Count)"

$allVerbs = @{}
foreach ($f in $ins) {
  $b = [System.IO.File]::ReadAllBytes($f.FullName)
  $v = Get-Verbs $b
  foreach ($k in $v.Keys) {
    if (-not $allVerbs.ContainsKey($k)) { $allVerbs[$k]=0 }
    $allVerbs[$k] += $v[$k]
  }
}
"=== command verbs across all stdin ==="
$allVerbs.GetEnumerator() | Sort-Object -Property Value -Descending | ForEach-Object { "{0,5}  {1}" -f $_.Value, $_.Key }

# Analyze first pair for response/callback sentinels
$in0 = [System.IO.File]::ReadAllBytes($ins[0].FullName)
$out0 = [System.IO.File]::ReadAllBytes($outs[0].FullName)
"=== first session sentinels ==="
foreach ($pair in @(
  @('cmd_start     ', @(0,0,1,2)),
  @('cmd_end       ', @(0,0,1,3)),
  @('query_resp_st ', @(0,0,1,8)),
  @('query_resp_end', @(0,0,1,9)),
  @('exc_start     ', @(0,0,1,10)),
  @('exc_end       ', @(0,0,1,11)),
  @('byte_start    ', @(0,0,1,12)),
  @('byte_end      ', @(0,0,1,13)),
  @('str_start     ', @(0,0,1,14)),
  @('str_end       ', @(0,0,1,15)),
  @('resp_0x06     ', @(0,0,1,6)),
  @('resp_0x10     ', @(0,0,1,16)),
  @('resp_0x11     ', @(0,0,1,17)),
  @('resp_0x07     ', @(0,0,1,7))
)) {
  $name=$pair[0]; $pat=[byte[]]$pair[1]
  $ci = Count-Pattern $in0 $pat
  $co = Count-Pattern $out0 $pat
  "{0}  stdin={1,4}  stdout={2,4}" -f $name, $ci, $co
}

# stdout: dump first 60 bytes
"stdout first 60: $(($out0[0..59] | ForEach-Object { $_.ToString('x2') }) -join ' ')"