<#
.SYNOPSIS
    Times the import leg (create a project from a binary, no analysis) with the native
    table engine off and on, interleaved, N pairs.

.DESCRIPTION
    The gate pair (run-l1-btree-g6.ps1) needs two builds, a driver script and an export
    phase; it answers "what does a whole open/close cycle cost".  This script answers a
    narrower question with far less machinery: on the current branch, is the native
    table engine still slower than the Java one at building a program database?

    Both legs run the same jars; only the runtime switches differ, so the build is shared
    and the only difference between the legs is the engine.  Invocation order alternates
    (off,on),(on,off),... so that a machine that gets slower or faster during the run
    cannot be mistaken for an engine effect.

    Each leg is a fresh `-import <corpus> -noanalysis -deleteProject`; the reported number
    is the wall time of the whole headless invocation, JVM start included, which is the
    same quantity the gate records.

    The engine actually used is checked from the transcript: the native engine prints
    "L1 native table ACTIVE" (and "L1 native memory" for the mem slice), and the script
    fails a leg that claims to be native without that line.

.EXAMPLE
    .\run-l1-import-pair.ps1 -Pairs 2

    Writes docs/programdb/evidence/l1-import/<stamp>-master-import-pair/ and prints the
    per-leg seconds, the medians and the ON/OFF ratio.
#>
param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [string]$Corpus = 'C:\Program Files\Notepad++\notepad++.exe',
    [int]$Pairs = 2,
    [string]$Evidence = '',
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path -LiteralPath $Repo).Path
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
if (-not $Evidence) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $Evidence = Join-Path $repo "docs\programdb\evidence\l1-import\$stamp-master-import-pair"
}
$build = Join-Path $repo 'build\l1-import-pair'
New-Item -ItemType Directory -Force -Path $Evidence, $build | Out-Null

foreach ($required in @($headless, $dll, $Corpus)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "missing: $required" }
}

if (-not $SkipBuild) {
    Write-Host "== build (:DB:jar :SoftwareModeling:jar)"
    $buildLog = Join-Path $Evidence 'build.txt'
    Push-Location $repo
    $null = cmd.exe /d /c "gradlew.bat :DB:jar :SoftwareModeling:jar --offline > `"$buildLog`" 2>&1"
    $buildExit = $LASTEXITCODE
    Pop-Location
    if ($buildExit -ne 0) { throw "build failed, see $buildLog" }
    Write-Host "   ok"
}

# The shared switches: the buffer manager and the managed-tables slice stay on in both
# legs, because the question is about the table engine only.
$common = "-Xmx4g -Dghidra.db.nativeBufferMgr.dll=$dll -Dghidra.native.kernel.dll=$dll " +
    "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
    "-Dghidra.db.nativeManaged.enabled=true"
$switches = @{
    'off' = "$common -Dghidra.db.nativeTable.enabled=false -Dghidra.db.nativeMem.enabled=false"
    'on'  = "$common -Dghidra.db.nativeTable.enabled=true -Dghidra.db.nativeMem.enabled=true"
}

$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$corpusItem = Get-Item -LiteralPath $Corpus
$runs = New-Object System.Collections.ArrayList
$commands = New-Object System.Collections.ArrayList
try {
    for ($pair = 1; $pair -le $Pairs; $pair++) {
        $order = if ($pair % 2 -eq 1) { @('off', 'on') } else { @('on', 'off') }
        foreach ($mode in $order) {
            $runDir = Join-Path $build ("p$pair-$mode")
            Remove-Item -Recurse -Force $runDir -ErrorAction SilentlyContinue
            $project = Join-Path $runDir 'project'
            New-Item -ItemType Directory -Force -Path $project | Out-Null
            $log = Join-Path $Evidence ("p$pair-$mode-run.txt")

            $env:GHIDRA_JAVA_OPTIONS = $switches[$mode]
            $arguments = @(
                '"' + $project + '"', 'proj1',
                '-import', '"' + $corpusItem.FullName + '"',
                '-noanalysis',
                '-deleteProject'
            )
            $cmdFile = Join-Path $runDir 'run.cmd'
            $cmdText = "@echo off`r`ncall `"$headless`" " + ($arguments -join ' ') +
                " > `"$log`" 2>&1`r`nexit /b %errorlevel%`r`n"
            Set-Content -LiteralPath $cmdFile -Value $cmdText -Encoding ascii
            $commands.Add("[p$pair/$mode] `$env:GHIDRA_JAVA_OPTIONS = '$($env:GHIDRA_JAVA_OPTIONS)'") | Out-Null
            $commands.Add("[p$pair/$mode] `"$headless`" " + ($arguments -join ' ')) | Out-Null

            Write-Host "== pair $pair/$mode"
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $null = cmd.exe /d /c "`"$cmdFile`""
            $watch.Stop()
            $seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 2)

            $text = Get-Content -LiteralPath $log -Raw
            if ($text -notmatch 'REPORT: Import succeeded') { throw "import failed in $log" }
            if ($mode -eq 'on' -and $text -notmatch 'L1 native table ACTIVE') {
                throw "the native leg did not activate the table engine, see $log"
            }
            if ($mode -eq 'off' -and $text -match 'L1 native table ACTIVE') {
                throw "the java leg activated the native engine, see $log"
            }
            $runs.Add([pscustomobject]@{ Pair = $pair; Mode = $mode; Seconds = $seconds }) | Out-Null
            Write-Host ("   {0:N2} s" -f $seconds)
        }
    }

    $medians = @{}
    foreach ($mode in @('off', 'on')) {
        $values = @($runs | Where-Object { $_.Mode -eq $mode } | ForEach-Object { $_.Seconds } | Sort-Object)
        $medians[$mode] = if ($values.Count % 2 -eq 1) {
            $values[[int](($values.Count - 1) / 2)]
        }
        else {
            ($values[$values.Count / 2 - 1] + $values[$values.Count / 2]) / 2
        }
    }
    $ratio = $medians['on'] / $medians['off']

    $lines = @(
        "import leg, interleaved, corpus $($corpusItem.FullName) ($($corpusItem.Length) B)",
        "",
        ("{0,-4} {1,-5} {2,10}" -f 'pair', 'mode', 'seconds')
    )
    foreach ($run in $runs) {
        $lines += ("{0,-4} {1,-5} {2,10:N2}" -f $run.Pair, $run.Mode, $run.Seconds)
    }
    $lines += ""
    $lines += ("median off {0:N2} s / on {1:N2} s / on-off {2:N2} s / ratio {3:N4}" -f
        $medians['off'], $medians['on'], ($medians['on'] - $medians['off']), $ratio)
    $lines -join "`n" | Set-Content -LiteralPath (Join-Path $Evidence 'runs.txt') -Encoding utf8
    $commands -join "`n" | Set-Content -LiteralPath (Join-Path $Evidence 'command.txt') -Encoding utf8

    $summary = [ordered]@{
        corpus = @{ path = $corpusItem.FullName; length = $corpusItem.Length }
        pairs = $Pairs
        runs = @($runs)
        medianOff = $medians['off']
        medianOn = $medians['on']
        ratio = $ratio
    }
    $summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Evidence 'timing.json') -Encoding utf8

    Write-Host ""
    $lines | ForEach-Object { Write-Host $_ }
    Write-Host ""
    Write-Host "evidence: $Evidence"
}
finally {
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions }
    else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
}
