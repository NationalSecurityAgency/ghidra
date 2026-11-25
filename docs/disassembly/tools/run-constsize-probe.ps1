<#
.SYNOPSIS
  Task 1 (const-size) step-0 probe capture: run FFI candidate side with
  CONSTSIZE_PROBE=1 and collect [CSPROBE] stderr lines from the native DLL.

.DESCRIPTION
  The probe is gated in ghidra_disasm_shim.cc BatchPcodeEmit::dump: when
  CONSTSIZE_PROBE is set in the environment, every p-code input varnode is
  printed to stderr as "[CSPROBE] opc=... mnem=... i=... spaceIdx=... offset=... size=...".
  analyzeHeadless.bat inherits the env var; the in-process DLL reads it via getenv.

  Only the candidate (FFI) side is run; golden is not needed for raw_size.

.PARAMETER Arch
  x86-64 | ARM

.PARAMETER OutDir
  Output directory; probe capture logs written here.

.EXAMPLE
  pwsh -File docs/disassembly/tools/run-constsize-probe.ps1 -Arch x86-64 -OutDir $env:TEMP/constsize-probe-x64
#>
param(
  [Parameter(Mandatory=$true)][ValidateSet('x86-64','ARM')][string]$Arch,
  [Parameter(Mandatory=$true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'

$repo     = 'D:\prog\github\ghidra'
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$scriptDir= Join-Path $repo 'docs\disassembly\tools'
$hook     = 'DisasmOracleCaptureScript.java'
$dll      = Join-Path $repo 'docs\disassembly\impl\cpp-dll\out\ghidra_disasm.dll'
$javaHome = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'

$map = @{
  'x86-64' = @{ archId='x86:LE:64:default'; sample='x86-64.bin' }
  'ARM'    = @{ archId='ARM:LE:32:v8';      sample='arm-delay.bin' }
}
$cfg = $map[$Arch]
$archId = $cfg.archId
$Sample = Join-Path $repo "docs\disassembly\impl\samples\$($cfg.sample)"
foreach ($p in @($headless,$hook,$dll,$Sample)) {
  $target = if ($p -eq $hook) { Join-Path $scriptDir $hook } else { $p }
  if (-not (Test-Path -LiteralPath $target)) { throw "not found: $target" }
}

$env:JAVA_HOME = $javaHome
$env:PATH = "$javaHome\bin;$env:PATH"
$env:GHIDRA_INSTALL_DIR = $repo
$env:CONSTSIZE_PROBE = '1'
$env:GHIDRA_HEADLESS_JAVA_OPTIONS = "-Dghidra.disassembly.ffiBackend.enabled=true -Dghidra.disassembly.ffiBackend.dll=`"$dll`" -Dghidra.disassembly.ffiBackend.archList=$archId -Xmx4G"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$projRoot = Join-Path $env:TEMP ("cps-proj-$Arch-$([guid]::NewGuid().ToString('N').Substring(0,8))")
New-Item -ItemType Directory -Force -Path $projRoot | Out-Null
$log = Join-Path $OutDir "probe-$Arch.log"
$jsonDir = Join-Path $OutDir 'candidate-json'
New-Item -ItemType Directory -Force -Path $jsonDir | Out-Null

$args = @(
  $projRoot, "Probe_$Arch",
  '-import', $Sample,
  '-processor', $archId,
  '-scriptPath', $scriptDir,
  '-postScript', $hook,
  '-archId', $archId,
  '-jsonDir', $jsonDir,
  '-count', '8',
  '-analysisTimeoutPerFile', '180'
)
Write-Output "=== CONSTSIZE PROBE ffi=true arch=$archId -> $log ==="
# DLL writes probe lines to stderr; PowerShell turns redirected stderr into
# NativeCommandError records. Keep EAP=Continue so a single line doesn't abort.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
  & $headless @args *>&1 | Out-File -FilePath $log -Encoding UTF8
  $code = $LASTEXITCODE
} finally {
  $ErrorActionPreference = $prevEap
}
Write-Output "PROBE_EXIT=$code"

$probe = @(Select-String -LiteralPath $log -Pattern '\[CSPROBE\]' -ErrorAction SilentlyContinue)
Write-Output "PROBE_LINES=$($probe.Count)"
$probe | Select-Object -First 40 | ForEach-Object { $_.Line }
