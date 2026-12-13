param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [int]$Rounds = 3
)

# Formal write-path A/B: import + full analysis legs, OFF/ON alternating
# (OFF-1, ON-1, OFF-2, ON-2, OFF-3, ON-3). Only nativeL2IndexRow differs.
# Recipe mirrors 20261212-column-diff/run-one-leg.ps1. Extracts DIGEST +
# audit counters + Locked-buffer counts per leg. Protocol: AB-PROTOCOL-DRAFT.md
# extended to the write path per DA147 next steps.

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

"DLL sha256=$dllHash corpus=$corpus rounds=$Rounds"
$legResults = @()
for ($r = 1; $r -le $Rounds; $r++) {
    foreach ($mode in @('OFF', 'ON')) {
        $leg = '{0}-{1}' -f $mode.ToLower(), $r
        $projectDir = Join-Path $buildRoot ("proj-{0}" -f $leg)
        if (Test-Path -LiteralPath $projectDir) { Remove-Item -LiteralPath $projectDir -Recurse -Force }
        [IO.Directory]::CreateDirectory($projectDir) | Out-Null

        $options = $baseOptions
        # DA158: both switches default on now; pin explicitly per leg.
        $switchValue = if ($mode -eq 'ON') { 'true' } else { 'false' }
        $options += "-Dghidra.db.nativeL2IndexRow.enabled=$switchValue"
        $options += "-Dghidra.db.nativeCodeRowCodec.enabled=$switchValue"
        $argLine = @(
            ('"{0}"' -f $projectDir), 'p',
            '-import', ('"{0}"' -f $corpus),
            '-scriptPath', ('"{0}"' -f $scriptPath),
            '-postScript', 'SymbolTraceDriver.java',
            '-postScript', ('SymbolsDump.java {0}' -f $leg),
            '-postScript', 'IndexStreamCounters.java'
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
        $joined = $out -join "`n"
        $digestSym = ''
        if ($joined -match 'DIGEST Symbols rows=(\d+) fnv=([0-9a-f]+)') { $digestSym = "$($Matches[1])/$($Matches[2])" }
        $digestLab = ''
        if ($joined -match 'DIGEST Label History rows=(\d+) fnv=([0-9a-f]+)') { $digestLab = "$($Matches[1])/$($Matches[2])" }
        $locked = @($out | Where-Object { $_ -match 'Locked buffer' }).Count
        $scriptErr = @($out | Where-Object { $_ -match 'SCRIPT ERROR' }).Count
        function Counter([string]$pat) {
            if ($joined -match $pat) { return $Matches[1] } else { return '-' }
        }
        $served = Counter 'servedRows=(\d+)'
        $point = Counter 'pointQueries=(\d+)'
        $maint = Counter 'maintenanceWrites=(\d+)'
        $fb = Counter 'fallbackWarnings=(\d+)'
        $unsup = Counter 'unsupportedIterators=(\d+)'
        $line = 'LEGRESULT leg={0} mode={1} exit={2} wallSeconds={3} symbolsDigest={4} labelDigest={5} lockedBuffer={6} scriptErrors={7} servedRows={8} pointQueries={9} maintenanceWrites={10} fallbackWarnings={11} unsupportedIterators={12}' -f `
            $leg, $mode, $exit, $wall, $digestSym, $digestLab, $locked, $scriptErr, $served, $point, $maint, $fb, $unsup
        $legResults += $line
        $line
        if (($exit -ne 0) -or ($scriptErr -gt 0)) {
            Write-Warning "leg $leg exit=$exit scriptErrors=$scriptErr; see $logPath"
        }
    }
}
Write-Text (Join-Path $evidence 'legresults.txt') (($legResults -join "`r`n") + "`r`n")
