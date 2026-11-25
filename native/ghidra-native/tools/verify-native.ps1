param([string]$Dir = "$PSScriptRoot\..\..\..\build\native-release")
$ErrorActionPreference = 'Stop'
# Fallback: when this script itself is copied into the package dir, $PSScriptRoot IS the package.
if (-not (Test-Path (Join-Path $Dir 'ghidra_native.dll'))) { $Dir = $PSScriptRoot }
$fail = 0

# 1) presence + expected sizes of the three artifacts
$expect = @(
  @{ n = 'ghidra_disasm.dll';  s = 2559488 },
  @{ n = 'ghidra_native.dll';  s = $null },
  @{ n = 'rust-decompile.exe'; s = 2473472 }
)
foreach ($e in $expect) {
  $f = Join-Path $Dir $e.n
  if (Test-Path $f) {
    $len = (Get-Item $f).Length
    if ($null -ne $e.s -and $len -ne $e.s) { Write-Output "FAIL size $($e.n) len=$len expected=$($e.s)"; $fail++ }
    else { Write-Output "PASS exists $($e.n) $len B" }
  } else { Write-Output "FAIL missing $($e.n)"; $fail++ }
}

# 2) SHA-256 recompute vs SHA256SUMS.txt ("<HEX>  <name>" lines)
$sums = Join-Path $Dir 'SHA256SUMS.txt'
if (Test-Path $sums) {
  foreach ($line in (Get-Content $sums)) {
    if ($line -match '^\s*([0-9a-fA-F]{64})\s+(\S.+?)\s*$') {
      $want = $matches[1].ToUpper(); $name = $matches[2]
      $f = Join-Path $Dir $name
      if (-not (Test-Path $f)) { Write-Output "FAIL sums-entry file missing $name"; $fail++; continue }
      $got = (Get-FileHash $f -Algorithm SHA256).Hash
      if ($got -eq $want) { Write-Output "PASS sha256 $name" }
      else { Write-Output "FAIL sha256 $name got=$got want=$want"; $fail++ }
    }
  }
} else { Write-Output "FAIL no SHA256SUMS.txt in $Dir"; $fail++ }

# 3) P/Invoke smoke: gn_abi_version + gn_native_ping (needs ghidra_native.dll resolvable via PATH)
$abiDll = Join-Path $Dir 'ghidra_native.dll'
if (Test-Path $abiDll) {
  $env:PATH = "$Dir;$env:PATH"
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class GnNative {
    [DllImport("ghidra_native", CallingConvention = CallingConvention.Cdecl, EntryPoint = "gn_abi_version")]
    public static extern uint abi();
    [DllImport("ghidra_native", CallingConvention = CallingConvention.Cdecl, EntryPoint = "gn_native_ping")]
    public static extern int ping(int seed, out int echo);
}
'@
  $abi = [GnNative]::abi()
  if ($abi -eq 0x10000) { Write-Output ("PASS abi 0x{0:X8}" -f $abi) }
  else { Write-Output ("FAIL abi 0x{0:X8} expected 0x00010000" -f $abi); $fail++ }
  $echo = 0
  $rc = [GnNative]::ping(0x1234, [ref]$echo)
  if ($rc -eq 0 -and $echo -eq 0x486E) { Write-Output ("PASS ping rc=0 echo=0x{0:X4}" -f $echo) }
  else { Write-Output ("FAIL ping rc=$rc echo=0x{0:X4} want rc=0 echo=0x486E" -f $echo); $fail++ }
} else {
  Write-Output "FAIL pinvoke skipped (ghidra_native.dll absent)"
  $fail++
}

Write-Output ("SUMMARY fail=" + $fail + " dir=" + $Dir)
exit $fail
