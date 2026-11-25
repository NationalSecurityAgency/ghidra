<#
.SYNOPSIS
  Run golden (Java) + candidate (FFI) disassembly oracle capture for one architecture.

.DESCRIPTION
  Thin orchestration around analyzeHeadless.bat + DisasmOracleCaptureScript.java.
  Uses the MAIN repo launcher (worktree launcher lacks compiled artifacts) and the
  fixed native DLL under docs/disassembly/impl/cpp-dll/out. Zero product-code edits.

  Golden/candidate share the same -archId script argument and the same hook, so the
  strict batch metadata (archId/bytesSha256/...) pairs naturally for compare-oracle.ps1.

.PARAMETER Arch
  x86-64 | ARM | MIPS

.PARAMETER Sample
  Optional raw sample path; defaults to docs/disassembly/impl/samples/<key>.bin

.PARAMETER OutDir
  Output directory; golden/, candidate/, results/ are created beneath it.

.EXAMPLE
  pwsh -File docs/disassembly/tools/run-multiarch.ps1 -Arch x86-64 -OutDir $env:TEMP/march-x64
#>
param(
  [Parameter(Mandatory=$true)][ValidateSet('x86-64','ARM','MIPS')][string]$Arch,
  [string]$Sample,
  [Parameter(Mandatory=$true)][string]$OutDir
)

$ErrorActionPreference = 'Stop'

$repo   = 'D:\prog\github\ghidra'
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$scriptDir = Join-Path $repo 'docs\disassembly\tools'
$hook   = 'DisasmOracleCaptureScript.java'
$dll    = Join-Path $repo 'docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll'
$javaHome = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'

$map = @{
  'x86-64' = @{ archId='x86:LE:64:default'; sample='x86-64.bin' }
  'ARM'    = @{ archId='ARM:LE:32:v8';      sample='arm-delay.bin' }
  'MIPS'   = @{ archId='MIPS:LE:32:default'; sample='mips-delay.bin' }
}
$cfg = $map[$Arch]
$archId = $cfg.archId
if (-not $Sample) { $Sample = Join-Path $repo "docs\disassembly\impl\samples\$($cfg.sample)" }
if (-not (Test-Path -LiteralPath $Sample)) { throw "sample not found: $Sample" }
if (-not (Test-Path -LiteralPath $headless)) { throw "headless launcher not found: $headless" }
if (-not (Test-Path -LiteralPath $dll)) { throw "DLL not found: $dll" }

$env:JAVA_HOME = $javaHome
$env:PATH = "$javaHome\bin;$env:PATH"
# Hook resolveSla() uses GHIDRA_INSTALL_DIR (else CWD) to locate .sla files.
# Pin it to the main repo so the candidate path matches the actual .sla location
# even when this script is invoked from a worktree.
$env:GHIDRA_INSTALL_DIR = $repo

$goldenDir = Join-Path $OutDir 'golden'
$candDir   = Join-Path $OutDir 'candidate'
$resultsDir = Join-Path $OutDir 'results'
foreach ($d in @($OutDir,$goldenDir,$candDir,$resultsDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

$projRoot = Join-Path $env:TEMP ("march-proj-$Arch-$([guid]::NewGuid().ToString('N').Substring(0,8))")
New-Item -ItemType Directory -Force -Path $projRoot | Out-Null

function Invoke-Capture([bool]$ffi) {
  $projName = if ($ffi) { "Cand_$Arch" } else { "Gold_$Arch" }
  $jsonDir  = if ($ffi) { $candDir } else { $goldenDir }
  if ($ffi) {
    $env:GHIDRA_HEADLESS_JAVA_OPTIONS = "-Dghidra.disassembly.ffiBackend.enabled=true -Dghidra.disassembly.ffiBackend.dll=`"$dll`" -Dghidra.disassembly.ffiBackend.archList=$archId -Xmx4G"
  } else {
    $env:GHIDRA_HEADLESS_JAVA_OPTIONS = '-Dghidra.disassembly.ffiBackend.enabled=false -Xmx4G'
  }
  $args = @(
    $projRoot, $projName,
    '-import', $Sample,
    '-processor', $archId,
    '-scriptPath', $scriptDir,
    '-postScript', $hook,
    '-archId', $archId,
    '-jsonDir', $jsonDir,
    '-count', '8',
    '-analysisTimeoutPerFile', '180'
  )
  Write-Output "=== CAPTURE ffi=$ffi arch=$archId -> $jsonDir ==="
  & $headless @args
  Write-Output "CAPTURE_EXIT=$LASTEXITCODE"
}

Invoke-Capture $false
Invoke-Capture $true

$g = @(Get-ChildItem -LiteralPath $goldenDir -Filter *.json -ErrorAction SilentlyContinue)
$c = @(Get-ChildItem -LiteralPath $candDir -Filter *.json -ErrorAction SilentlyContinue)
Write-Output "=== RESULT: golden=$($g.Count) candidate=$($c.Count) ==="
if ($g.Count -gt 0) { Write-Output "golden[0]=$($g[0].Name)" }
if ($c.Count -gt 0) { Write-Output "candidate[0]=$($c[0].Name)" }
