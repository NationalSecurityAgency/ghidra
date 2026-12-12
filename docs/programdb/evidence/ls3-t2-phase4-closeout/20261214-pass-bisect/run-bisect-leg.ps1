param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [ValidateSet('ON', 'OFF')][string]$Mode = 'ON',
    [string]$Tag = 'on-stackoff',
    [string[]]$Disable = @('Stack')
)

# One full-analysis bisection leg: import + analysis (with optional analyzer
# toggles via -preScript SetAnalyzer) + SymbolTraceDriver + SymbolsDump.
# Symbols dump lands in this evidence dir as symbols-<Tag>.txt.
# Recipe mirrors 20261212-column-diff/run-one-leg.ps1:26-55.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261214-pass-bisect'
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
$argParts = @(
    ('"{0}"' -f $projectDir), 'p',
    '-import', ('"{0}"' -f $corpus),
    '-scriptPath', ('"{0}"' -f $scriptPath)
)
foreach ($name in $Disable) {
    $argParts += @('-preScript', ('SetAnalyzer.java "{0}" false' -f $name))
}
$argParts += @(
    '-postScript', 'SymbolTraceDriver.java',
    '-postScript', ('SymbolsDump.java {0}' -f $Tag)
)
$argLine = $argParts -join ' '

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
$setLines = @($out | Where-Object { $_ -match 'SETANALYZER ' } | ForEach-Object {
    $_.Substring($_.IndexOf('SETANALYZER '))
})
$digestLines = @($out | Where-Object { $_ -match 'DIGEST ' } | ForEach-Object {
    $_.Substring($_.IndexOf('DIGEST '))
})
$scriptErrors = @($out | Where-Object { $_ -match 'SCRIPT ERROR' })
$dumpPath = Join-Path $evidence ('symbols-{0}.txt' -f $Tag)
$dumpExists = Test-Path -LiteralPath $dumpPath
$result = 'BISECTRESULT tag={0} mode={1} exit={2} wallSeconds={3} dll_sha256={4} disable={5} dump={6}' -f `
    $Tag, $Mode, $exit, $wall, $dllHash, ($Disable -join ','), $dumpExists
$result
foreach ($s in $setLines) { '  ' + $s }
foreach ($d in $digestLines) { '  ' + $d }
foreach ($e in $scriptErrors) { '  ' + $e }
if (-not $setLines -and $Disable.Count -gt 0) {
    Write-Warning "no SETANALYZER line for tag $Tag; toggle may not have registered"
}
if (($exit -ne 0) -or (-not $dumpExists)) {
    throw "leg $Tag failed (exit=$exit, dump=$dumpExists); see $logPath"
}
