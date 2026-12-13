param(
    [Parameter(Mandatory = $true)][ValidateSet('OFF', 'ON')][string]$Mode,
    [string]$Repo = 'D:\prog\github\ghidra',
    [string]$Tag = 'attr1'
)

# One attribution leg with JFR recording, same protocol as run-write-ab.ps1.
# JFR via GHIDRA_JAVA_OPTIONS -XX:StartFlightRecording; settings=profile.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261215-write-ab'
$buildRoot = Join-Path $evidence 'build'
$corpus = Join-Path $repo 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$reproDir = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261212-digest-repro'
$scriptPath = $driverDir + ';' + $reproDir

$legLower = $Mode.ToLower()
$jfrPath = Join-Path $evidence ("jfr-{0}-{1}.jfr" -f $Tag, $legLower)
$projectDir = Join-Path $buildRoot ("proj-{0}-{1}" -f $Tag, $legLower)
if (Test-Path -LiteralPath $projectDir) { Remove-Item -LiteralPath $projectDir -Recurse -Force }
[IO.Directory]::CreateDirectory($projectDir) | Out-Null
if (Test-Path -LiteralPath $jfrPath) { Remove-Item -LiteralPath $jfrPath -Force }

$options = @(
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
    "-XX:StartFlightRecording=name=$Tag,settings=profile,dumponexit=true,filename=$jfrPath"
)
if ($Mode -eq 'ON') { $options += '-Dghidra.db.nativeL2IndexRow.enabled=true' }

$argLine = @(
    ('"{0}"' -f $projectDir), 'p',
    '-import', ('"{0}"' -f $corpus),
    '-scriptPath', ('"{0}"' -f $scriptPath),
    '-postScript', 'SymbolTraceDriver.java',
    '-postScript', ('SymbolsDump.java {0}' -f ('{0}-{1}' -f $Tag, $legLower)),
    '-postScript', 'IndexStreamCounters.java'
) -join ' '

$utf8 = [Text.UTF8Encoding]::new($false)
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

$logPath = Join-Path $evidence ('leg-{0}-{1}.log' -f $Tag, $legLower)
[IO.File]::WriteAllText($logPath, (($out -join "`r`n") + "`r`n"), $utf8)
$joined = $out -join "`n"
function Counter([string]$pat) {
    if ($joined -match $pat) { return $Matches[1] } else { return '-' }
}
"PROFILELEG mode=$Mode exit=$exit wallSeconds=$([Math]::Round($sw.Elapsed.TotalSeconds, 1)) servedRows=$(Counter 'servedRows=(\d+)') pointQueries=$(Counter 'pointQueries=(\d+)') maintenanceWrites=$(Counter 'maintenanceWrites=(\d+)') fallbackWarnings=$(Counter 'fallbackWarnings=(\d+)') jfr=$jfrPath exists=$(Test-Path -LiteralPath $jfrPath)"
if ($jfrPath) { Get-Item -LiteralPath $jfrPath -ErrorAction SilentlyContinue | Select-Object Length }
