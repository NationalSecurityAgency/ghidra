param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [ValidateSet('OFF', 'ON')][string]$Mode = 'OFF',
    [int]$Round = 2
)

# Run one digest-repro leg (import + full analysis + SymbolTraceDriver + SymbolsDump)
# into the 20261212-column-diff evidence directory. Same recipe as
# 20261212-digest-repro\run-digest-repro.ps1, but one leg at a time and the dump
# lands next to this script.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261212-column-diff'
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$buildRoot = Join-Path $evidence 'build'
[IO.Directory]::CreateDirectory($buildRoot) | Out-Null
$corpus = Join-Path $repo 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$reproDir = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261212-digest-repro'
$scriptPath = $driverDir + ';' + $reproDir
$dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()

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
    "-Ddump.dir=$evidence"
)

$utf8 = [Text.UTF8Encoding]::new($false)
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $utf8) }

$leg = '{0}-{1}' -f $Mode.ToLower(), $Round
$projectDir = Join-Path $buildRoot ("proj-{0}" -f $leg)
if (Test-Path -LiteralPath $projectDir) { Remove-Item -LiteralPath $projectDir -Recurse -Force }
[IO.Directory]::CreateDirectory($projectDir) | Out-Null

$options = $baseOptions
if ($Mode -eq 'ON') { $options += '-Dghidra.db.nativeL2IndexRow.enabled=true' }
$argLine = @(
    ('"{0}"' -f $projectDir), 'p',
    '-import', ('"{0}"' -f $corpus),
    '-scriptPath', ('"{0}"' -f $scriptPath),
    '-postScript', 'SymbolTraceDriver.java',
    '-postScript', ('SymbolsDump.java {0}' -f $leg)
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

$logPath = Join-Path $evidence ('{0}.log' -f $leg)
Write-Text $logPath (($out -join "`r`n") + "`r`n")
"LEG mode={0} round={1} exit={2} wallSeconds={3}" -f $Mode, $Round, $exit, [Math]::Round($sw.Elapsed.TotalSeconds, 1)
foreach ($d in @($out | Where-Object { $_ -match 'DIGEST |DUMP |SCRIPT ERROR' })) {
    "  " + ($d -replace '^.*(DIGEST |DUMP |SCRIPT ERROR)', '$1')
}
