param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [ValidateSet('OFF', 'ON')][string]$Mode = 'ON',
    [string]$Tag = 'on-1cpu'
)

# Discriminating leg for mechanism B / Locked-buffer concurrency hypotheses:
# identical to run-write-ab legs except -max-cpu 1 (serial analysis).
# If ON/OFF divergence collapses under serial analysis, concurrency timing is
# implicated; if it persists, a read-view staleness mechanism independent of
# parallelism is implicated.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261215-write-ab'
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$buildRoot = Join-Path $evidence 'build'
[IO.Directory]::CreateDirectory($buildRoot) | Out-Null
$corpus = Join-Path $repo 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$reproDir = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261212-digest-repro'
$scriptPath = @($driverDir, $reproDir, $evidence) -join ';'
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

$projectDir = Join-Path $buildRoot ("proj-{0}" -f $Tag)
if (Test-Path -LiteralPath $projectDir) { Remove-Item -LiteralPath $projectDir -Recurse -Force }
[IO.Directory]::CreateDirectory($projectDir) | Out-Null

$options = $baseOptions
if ($Mode -eq 'ON') { $options += '-Dghidra.db.nativeL2IndexRow.enabled=true' }
$argLine = @(
    ('"{0}"' -f $projectDir), 'p',
    '-import', ('"{0}"' -f $corpus),
    '-max-cpu', '1',
    '-scriptPath', ('"{0}"' -f $scriptPath),
    '-postScript', 'SymbolTraceDriver.java',
    '-postScript', ('SymbolsDump.java {0}' -f $Tag),
    '-postScript', 'AuditCounters.java'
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
$joined = $out -join "`n"
$digestSym = ''
if ($joined -match 'DIGEST Symbols rows=(\d+) fnv=([0-9a-f]+)') { $digestSym = "$($Matches[1])/$($Matches[2])" }
$audit = ''
if ($joined -match 'AUDIT servedRows=.*') { $audit = $Matches[0].Trim() }
$locked = @($out | Where-Object { $_ -match 'Locked buffer' }).Count
$scriptErr = @($out | Where-Object { $_ -match 'SCRIPT ERROR' }).Count
'LEGRESULT leg={0} mode={1} maxcpu=1 exit={2} wallSeconds={3} symbolsDigest={4} lockedBuffer={5} scriptErrors={6}' -f $Tag, $Mode, $exit, $wall, $digestSym, $locked, $scriptErr
if ($audit) { '  ' + $audit }
foreach ($d in @($out | Where-Object { $_ -match 'DIGEST |SCRIPT ERROR' })) {
    '  ' + ($d -replace '^.*(DIGEST |SCRIPT ERROR)', '$1')
}
if (($exit -ne 0) -or ($scriptErr -gt 0)) { throw "leg $Tag failed (exit=$exit scriptErrors=$scriptErr); see $logPath" }
