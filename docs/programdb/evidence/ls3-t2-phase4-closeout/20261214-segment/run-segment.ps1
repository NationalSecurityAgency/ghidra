param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [ValidateSet('OFF', 'ON')][string]$Mode = 'OFF',
    [string]$ProjectDir = '',
    [string]$ProjectName = 'p',
    [string]$ProgramName = 'WinHelloCPP.exe',
    [string]$Tag = ''
)

# One read-only segment-digest leg: reopen an EXISTING project with
# -noanalysis -readOnly and run SegmentDigest.java. Only the
# -Dghidra.db.nativeL2IndexRow.enabled switch differs between ON and OFF.
# DLL paths and --enable-native-access mirror 20261213-formal-ab\command.txt
# and run-formal-ab.ps1:22-33,68. Never creates a project, never analyzes.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261214-segment'
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'

if (-not $ProjectDir) {
    # Default: the formal-A/B OFF baseline referenced by command.txt:2.
    # It is build-local (not committed) and may be absent; see SUMMARY-SEG.md.
    $ProjectDir = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261213-formal-ab\build\proj-base'
}
if (-not (Test-Path -LiteralPath (Join-Path $ProjectDir ($ProjectName + '.gpr')))) {
    throw "project missing: $ProjectDir\$ProjectName.gpr (no baseline created by design; pass -ProjectDir/-ProjectName/-ProgramName for an existing project)"
}
if (-not (Test-Path -LiteralPath $dll)) { throw "native dll missing: $dll" }
$dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not $Tag) { $Tag = ('{0}-segment' -f $Mode.ToLower()) }

$baseOptions = @(
    '-Xmx6g'
    '-Dghidra.db.nativeBufferMgr.enabled=true'
    '-Dghidra.db.nativeManaged.enabled=true'
    '-Dghidra.db.nativeMem.enabled=true'
    "-Dghidra.db.nativeBufferMgr.dll=$dll"
    "-Dghidra.db.nativeManaged.dll=$dll"
    "-Dghidra.db.native.buffers.dll=$dll"
    "-Dghidra.native.kernel.dll=$dll"
    '--enable-native-access=ALL-UNNAMED'
)
$options = $baseOptions
if ($Mode -eq 'ON') { $options += '-Dghidra.db.nativeL2IndexRow.enabled=true' }

$utf8 = [Text.UTF8Encoding]::new($false)
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $utf8) }

$argLine = @(
    ('"{0}"' -f $ProjectDir), $ProjectName,
    '-process', $ProgramName,
    '-noanalysis',
    '-readOnly',
    '-scriptPath', ('"{0}"' -f $evidence),
    '-postScript', ('SegmentDigest.java {0}' -f $Tag)
) -join ' '

$saved = $env:GHIDRA_JAVA_OPTIONS
$env:GHIDRA_JAVA_OPTIONS = ($options -join ' ')
$sw = [Diagnostics.Stopwatch]::StartNew()
$ErrorActionPreference = 'Continue'
$out = & cmd.exe /d /s /c "`"$headless`" $argLine"
$exit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
$sw.Stop()
if ($null -eq $saved) { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
else { $env:GHIDRA_JAVA_OPTIONS = $saved }
$wall = [Math]::Round($sw.Elapsed.TotalSeconds, 1)

$logPath = Join-Path $evidence ('leg-{0}.log' -f $Tag)
Write-Text $logPath (($out -join "`r`n") + "`r`n")

$segLines = @($out | Where-Object { $_ -match 'SEGMENT' -and $_.Contains('SEGMENT') } | ForEach-Object {
    $idx = $_.IndexOf('SEGMENT')
    if ($idx -ge 0) { $_.Substring($idx) }
})
$scriptErrors = @($out | Where-Object { $_ -match 'SCRIPT ERROR' })

$commandPath = Join-Path $evidence 'command.txt'
Write-Text $commandPath (
    "mode=$Mode`ntag=$Tag`nproject=$ProjectDir`nprojectName=$ProjectName`nprogram=$ProgramName`n" +
    "dll=$dll`ndll_sha256=$dllHash`nheadless=$headless`n" +
    "GHIDRA_JAVA_OPTIONS=$($options -join ' ')`nscriptPath=$evidence`npostScript=SegmentDigest.java $Tag`n")

$segHeader = 'SEGRESULT mode={0} tag={1} exit={2} wallSeconds={3} project={4}' -f $Mode, $Tag, $exit, $wall, $ProjectDir
$segHeader
foreach ($l in $segLines) { '  ' + $l }
foreach ($e in $scriptErrors) { '  SCRIPT-ERROR ' + $e }

if (($exit -ne 0) -or ($scriptErrors.Count -gt 0) -or ($segLines.Count -eq 0)) {
    throw "segment leg $Tag failed (exit=$exit, scriptErrors=$($scriptErrors.Count), segmentLines=$($segLines.Count)); see $logPath"
}
"evidence=$evidence"
