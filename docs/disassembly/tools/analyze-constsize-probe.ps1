<#
.SYNOPSIS
  Task 1 G0 gate: extract C++ const varnode raw_size from [CSPROBE] log lines.

.DESCRIPTION
  Parses "[CSPROBE] opc=.. mnem=.. i=.. spaceIdx=.. offset=0x.. size=.." lines
  emitted by the CONSTSIZE_PROBE-gated fprintf in ghidra_disasm_shim.cc.
  Focuses on the known diverging offsets: 0x1b1 (x86-64 POP/RET spacebase),
  0x1a1 (ARM stmdb/ldmia). Prints all lines for those offsets plus a size tally.

.PARAMETER Log
  Path to the probe-*.log produced by run-constsize-probe.ps1

.PARAMETER Offset
  Hex offset to focus on (default '0x1b1'). Use '0x1a1' for ARM.
#>
param(
  [Parameter(Mandatory=$true)][string]$Log,
  [string]$Offset = '0x1b1'
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Log)) { throw "log not found: $Log" }

$lines = @(Select-String -LiteralPath $Log -Pattern '\[CSPROBE\]' | ForEach-Object { $_.Line })
Write-Output "CSPROBE_TOTAL=$($lines.Count)"
if ($lines.Count -eq 0) {
  Write-Output 'G0=NO_DATA (probe did not fire; check CONSTSIZE_PROBE env + DLL rebuild)'
  exit 2
}

$want = $Offset.Trim().ToLower()
Write-Output "=== lines with offset=$want ==="
$focus = @($lines | Where-Object { $_ -match "offset=$want\b" })
$focus | Select-Object -First 30 | ForEach-Object { Write-Output $_ }
Write-Output "FOCUS_COUNT=$($focus.Count)"

Write-Output '=== size tally (all probe lines) ==='
$lines | ForEach-Object {
  if ($_ -match 'size=(\d+)') { $matches[1] }
} | Group-Object | Sort-Object Name | ForEach-Object {
  Write-Output "size=$($_.Name) count=$($_.Count)"
}

# G0 conclusion: for the focus offset, which raw_size does C++ emit?
$sizes = @($focus | ForEach-Object { if ($_ -match 'size=(\d+)') { [int]$matches[1] } } | Sort-Object -Unique)
if ($sizes.Count -eq 0) {
  Write-Output "G0=NO_FOCUS (offset $want not present in this capture; try the other arch)"
} elseif ($sizes.Count -eq 1) {
  Write-Output "G0=raw_size=$($sizes[0]) (single value for offset $want)"
} else {
  Write-Output "G0=MIXED ($($sizes -join ',')) for offset $want"
}
