param(
    [string]$Repo = 'D:\prog\github\ghidra'
)

# Six read-only A/B legs against the single OFF baseline project. Order is fixed:
# OFF-1, ON-1, OFF-2, ON-2, OFF-3, ON-3. Each leg reopens build\proj-base with
# -noanalysis -readOnly; only the nativeL2IndexRow switch differs.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261213-formal-ab'
$buildRoot = Join-Path $evidence 'build'
$projectDir = Join-Path $buildRoot 'proj-base'
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()

if (-not (Test-Path -LiteralPath (Join-Path $projectDir 'p.gpr'))) {
    throw "baseline project missing: $projectDir\p.gpr"
}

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
function Append-Text([string]$Path, [string]$Text) {
    [IO.File]::AppendAllText($Path, $Text, $utf8)
}

$legs = @(
    @{ Mode = 'OFF'; Round = 1 },
    @{ Mode = 'ON';  Round = 1 },
    @{ Mode = 'OFF'; Round = 2 },
    @{ Mode = 'ON';  Round = 2 },
    @{ Mode = 'OFF'; Round = 3 },
    @{ Mode = 'ON';  Round = 3 }
)

$resultsPath = Join-Path $evidence 'legresults.txt'
Write-Text $resultsPath ''
$commandPath = Join-Path $evidence 'command.txt'
Write-Text $commandPath (
    "corpus=$repo\GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`n" +
    "project=$projectDir`n" +
    "dll=$dll`ndll_sha256=$dllHash`n" +
    "headless=$headless`n" +
    "GHIDRA_JAVA_OPTIONS(OFF)=$($baseOptions -join ' ')`n" +
    "GHIDRA_JAVA_OPTIONS(ON)=$((($baseOptions + '-Dghidra.db.nativeL2IndexRow.enabled=true') -join ' '))`n" +
    "scriptPath=$evidence`npostScript=AbReopenTraversal.java <leg>`n" +
    "order=OFF-1,ON-1,OFF-2,ON-2,OFF-3,ON-3`n")

foreach ($legSpec in $legs) {
    $mode = $legSpec.Mode
    $round = $legSpec.Round
    $leg = '{0}-{1}' -f $mode.ToLower(), $round
    $options = $baseOptions
    if ($mode -eq 'ON') { $options += '-Dghidra.db.nativeL2IndexRow.enabled=true' }

    $argLine = @(
        ('"{0}"' -f $projectDir), 'p',
        '-process', 'WinHelloCPP.exe',
        '-noanalysis',
        '-readOnly',
        '-scriptPath', ('"{0}"' -f $evidence),
        '-postScript', ('AbReopenTraversal.java {0}' -f $leg)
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

    $logPath = Join-Path $evidence ('leg-{0}.log' -f $leg)
    Write-Text $logPath (($out -join "`r`n") + "`r`n")

    $abtrav = @($out | Where-Object { $_ -match 'ABTRAV ' } | ForEach-Object {
        $_.Substring($_.IndexOf('ABTRAV '))
    })
    $scriptErrors = @($out | Where-Object { $_ -match 'SCRIPT ERROR' })
    $result = 'LEGRESULT mode={0} round={1} exit={2} wallSeconds={3}' -f $mode, $round, $exit, $wall
    Append-Text $resultsPath ($result + "`r`n")
    foreach ($a in $abtrav) { Append-Text $resultsPath ('  ' + $a + "`r`n") }
    foreach ($e in $scriptErrors) { Append-Text $resultsPath ('  ' + $e + "`r`n") }
    $result
    foreach ($a in $abtrav) { '  ' + $a }
    foreach ($e in $scriptErrors) { '  ' + $e }

    $failed = ($exit -ne 0) -or ($scriptErrors.Count -gt 0) -or ($abtrav.Count -eq 0)
    if ($failed) {
        throw "leg $leg failed (exit=$exit, scriptErrors=$($scriptErrors.Count), abtravLines=$($abtrav.Count)); see $logPath"
    }
}

"evidence=$evidence"
