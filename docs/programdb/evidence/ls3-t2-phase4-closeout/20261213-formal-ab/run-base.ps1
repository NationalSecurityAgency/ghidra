param(
    [string]$Repo = 'D:\prog\github\ghidra'
)

# Generate the single OFF baseline project (import + full analysis + SymbolTraceDriver
# + SymbolsDump) for the 20261213 formal A/B. All six read-only legs reopen this
# same project directory.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261213-formal-ab'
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
$options = $baseOptions  # OFF switch: no -Dghidra.db.nativeL2IndexRow.enabled=true

$utf8 = [Text.UTF8Encoding]::new($false)
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $utf8) }

$projectDir = Join-Path $buildRoot 'proj-base'
if (Test-Path -LiteralPath $projectDir) { Remove-Item -LiteralPath $projectDir -Recurse -Force }
[IO.Directory]::CreateDirectory($projectDir) | Out-Null

$argLine = @(
    ('"{0}"' -f $projectDir), 'p',
    '-import', ('"{0}"' -f $corpus),
    '-scriptPath', ('"{0}"' -f $scriptPath),
    '-postScript', 'SymbolTraceDriver.java',
    '-postScript', ('SymbolsDump.java base')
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

$logPath = Join-Path $evidence 'base-analysis.log'
Write-Text $logPath (($out -join "`r`n") + "`r`n")
$digests = @($out | Where-Object { $_ -match 'DIGEST ' })
$lines = @(
    'BASE mode=OFF exit={0} wallSeconds={1}' -f $exit, $wall
    'project={0}' -f $projectDir
    'dll={0}' -f $dll
    'dll_sha256={0}' -f $dllHash
    'GHIDRA_JAVA_OPTIONS={0}' -f ($options -join ' ')
    'scriptPath={0}' -f $scriptPath
    'postScripts=SymbolTraceDriver.java,SymbolsDump.java base'
)
$lines += ($digests | ForEach-Object { 'DIGEST ' + ($_ -replace '^.*(DIGEST )', '$1') })
$lines += ($out | Where-Object { $_ -match 'SCRIPT ERROR' } | ForEach-Object { 'SCRIPT ERROR: ' + $_ })
Write-Text (Join-Path $evidence 'base-leg.txt') (($lines -join "`r`n") + "`r`n")

$lines
if ($exit -ne 0) { throw "baseline analyzeHeadless exited $exit; see $logPath" }
