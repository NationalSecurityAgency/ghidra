# run-l2-code-ab.ps1 — LS-2 code 层的端到端 OFF/ON 对比（含读量计数）
#
# 为什么这个脚本存在：`LS-2` code 片的等价判据早已满足（行级 + 写后读回），
# 但**从未做过端到端计时**。`shell32` 基线两腿都没启用 code 层
# （`docs/programdb/evidence/l2-baseline/20261209-l2code-shell32/import-*.txt`
# 里 `L2`/`native code` 命中为 0），所以「code 投影到底快不快」至今没有数字。
#
# 墙钟口径不可判：门禁 MDE 5.80 s 远大于预期效应（395,564 次读 × 480.6 ns
# ≈ 190 ms）。所以本脚本同时抓两样东西：
#   1. `CodeReadCounters` 的读量计数（确定性，不受机器抖动影响）；
#   2. 墙钟（只作为「有没有灾难性回归」的上界检查，不作为判据）。
# 判据 = 读量 × 单次读差（`db.TmpL1VsL2Bench` 实测 −480.6 ns/read），
# 并与墙钟差比对：若两者同向且量级相符，才算这条路径被解释清楚。
#
# 用法：
#   & .\docs\programdb\tools\run-l2-code-ab.ps1 -Corpus 'C:\Windows\System32\shell32.dll'
#   & .\docs\programdb\tools\run-l2-code-ab.ps1 -Corpus ... -SkipBuild -Rounds 2
#
# 判读：`code=on` 腿必须 `active=true`（否则是回退，不是对比）；两腿行数相同；
#       墙钟差落在「读量 × 单次差」的 3 倍以内 ⇒ 该层已被解释。

param(
    [Parameter(Mandatory = $true)][string]$Corpus,
    [string]$Repo = 'D:\prog\github\ghidra-l2code',
    [string]$Evidence = '',
    [ValidateSet(1, 2, 3)][int]$Rounds = 2,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path -LiteralPath $Repo).Path
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$tools = Join-Path $repo 'docs\programdb\tools'
$work = Join-Path $repo 'build\l2-code-ab'
if (-not $Evidence) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $Evidence = Join-Path $repo "docs\programdb\evidence\l2-code\$stamp-ab"
}
New-Item -ItemType Directory -Force -Path $Evidence, $work | Out-Null

$corpusItem = Get-Item -LiteralPath $Corpus
foreach ($required in @($headless, $dll)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "missing: $required" }
}

if (-not $SkipBuild) {
    Write-Host '== build (:DB:jar :SoftwareModeling:jar)'
    $buildLog = Join-Path $Evidence 'build.txt'
    Push-Location $repo
    $null = cmd.exe /d /c "gradlew.bat :DB:jar :SoftwareModeling:jar --offline --no-daemon > `"$buildLog`" 2>&1"
    $buildExit = $LASTEXITCODE
    Pop-Location
    if ($buildExit -ne 0) { throw "build failed, see $buildLog" }
    Write-Host '   ok'
}

# Both legs share every switch except the code layer: the question is about the
# code projection alone, and turning the table engine off in one leg would make
# the comparison meaningless (the projection is built on it).
$common = "-Xmx4g -Dghidra.db.nativeBufferMgr.dll=$dll -Dghidra.native.kernel.dll=$dll " +
    "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
    "-Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true " +
    "-Dghidra.db.nativeMem.enabled=true"
$switches = @{
    'off' = "$common -Dghidra.db.nativeCode.enabled=false"
    'on'  = "$common -Dghidra.db.nativeCode.enabled=true -Dghidra.db.nativeCode.requireNative=true"
}

$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$runs = New-Object System.Collections.ArrayList
$commandLines = New-Object System.Collections.ArrayList
try {
    for ($round = 1; $round -le $Rounds; $round++) {
        $order = if ($round % 2 -eq 1) { @('off', 'on') } else { @('on', 'off') }
        foreach ($mode in $order) {
            $runDir = Join-Path $work ("r$round-$mode")
            Remove-Item -Recurse -Force $runDir -ErrorAction SilentlyContinue
            $project = Join-Path $runDir 'project'
            New-Item -ItemType Directory -Force -Path $project | Out-Null
            $log = Join-Path $Evidence ("r$round-$mode-run.txt")
            $counters = Join-Path $Evidence ("r$round-$mode-counters.txt")

            $env:GHIDRA_JAVA_OPTIONS = $switches[$mode]
            # Import and analysis are one invocation: the projection serves reads
            # during analysis, which is where the reads are.
            $arguments = @(
                '"' + $project + '"', 'proj1',
                '-import', '"' + $corpusItem.FullName + '"',
                '-scriptPath', '"' + $tools + '"',
                '-postScript', 'CodeReadCounters.java', '"' + $counters + '"',
                '-analysisTimeoutPerFile', '7200',
                '-deleteProject'
            )
            $cmdFile = Join-Path $runDir 'run.cmd'
            $cmdText = "@echo off`r`ncall `"$headless`" " + ($arguments -join ' ') +
                " > `"$log`" 2>&1`r`nexit /b %errorlevel%`r`n"
            Set-Content -LiteralPath $cmdFile -Value $cmdText -Encoding ascii
            $commandLines.Add("[r$round/$mode] `$env:GHIDRA_JAVA_OPTIONS = '$($env:GHIDRA_JAVA_OPTIONS)'") | Out-Null

            Write-Host "== round $round/$mode"
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $null = cmd.exe /d /c "`"$cmdFile`""
            $watch.Stop()
            $seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 2)

            $text = Get-Content -LiteralPath $log -Raw
            if ($text -notmatch 'REPORT: Import succeeded') { throw "import failed in $log" }
            if ($text -match 'REPORT SCRIPT ERROR') { throw "postScript failed in $log" }
            if ($text -match 'Error during analysis') { throw "analysis error in $log" }
            if (-not (Test-Path -LiteralPath $counters)) { throw "no counters file: $counters" }

            $line = (Get-Content -LiteralPath $counters -Raw).Trim()
            $fields = @{}
            foreach ($pair in ($line -split '\s+')) {
                $kv = $pair -split '=', 2
                if ($kv.Count -eq 2) { $fields[$kv[0]] = $kv[1] }
            }

            # A leg that silently fell back is not a comparison. `requireNative`
            # makes the adapter throw instead of falling back, but the counters
            # are the independent check.
            $active = $fields['active']
            if ($mode -eq 'on' -and $active -ne 'true') {
                throw "code=on leg did not activate the projection (fallbackWarnings=$($fields['fallbackWarnings'])) in $counters"
            }
            if ($mode -eq 'off' -and $fields['nativePointReads'] -ne '0') {
                throw "code=off leg served native point reads in $counters"
            }

            $runs.Add([pscustomobject]@{
                Round   = $round
                Mode    = $mode
                Seconds = $seconds
                Active  = $active
                FallbackWarnings = [long]$fields['fallbackWarnings']
                JavaPoints   = [long]$fields['javaPointReads']
                JavaIters    = [long]$fields['javaIterationReads']
                NativePoints = [long]$fields['nativePointReads']
                NativeBatches= [long]$fields['nativeIterationBatches']
                NativeRows   = [long]$fields['nativeIterationRows']
            }) | Out-Null
            Write-Host ("   {0:N2} s  active={1} nativePointReads={2} nativeIterationRows={3}" -f
                $seconds, $active, $fields['nativePointReads'], $fields['nativeIterationRows'])
        }
    }

    function Get-Median([double[]]$Values) {
        $sorted = @($Values | Sort-Object)
        if ($sorted.Count % 2 -eq 1) { return $sorted[[int](($sorted.Count - 1) / 2)] }
        return ($sorted[$sorted.Count / 2 - 1] + $sorted[$sorted.Count / 2]) / 2
    }

    $offSeconds = Get-Median @($runs | Where-Object { $_.Mode -eq 'off' } | ForEach-Object { $_.Seconds })
    $onSeconds = Get-Median @($runs | Where-Object { $_.Mode -eq 'on' } | ForEach-Object { $_.Seconds })
    $onRun = $runs | Where-Object { $_.Mode -eq 'on' } | Select-Object -First 1

    # The per-read delta measured in isolation (db.TmpL1VsL2Bench, 2026-12-09):
    # L1 1168.5 ns vs L2 688.0 ns on the same rows in the same JVM.
    $perReadDeltaNs = 480.6
    $reads = $onRun.NativePoints
    $projectedMs = [Math]::Round($reads * $perReadDeltaNs / 1e6, 1)
    $wallDelta = [Math]::Round(($onSeconds - $offSeconds) * 1000, 1)

    $summary = Join-Path $Evidence 'summary.txt'
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('# LS-2 code 端到端 OFF/ON — corpus=' + $corpusItem.Name +
        ' bytes=' + $corpusItem.Length)
    $lines.Add('# generated ' + (Get-Date).ToString('s'))
    $lines.Add('# perReadDeltaNs=' + $perReadDeltaNs + ' (db.TmpL1VsL2Bench: L1 1168.5 / L2 688.0)')
    $lines.Add('round|mode|seconds|active|fallbackWarnings|javaPointReads|nativePointReads|nativeIterationBatches|nativeIterationRows')
    foreach ($r in $runs) {
        $lines.Add(('{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}' -f $r.Round, $r.Mode,
            $r.Seconds, $r.Active, $r.FallbackWarnings, $r.JavaPoints,
            $r.NativePoints, $r.NativeBatches, $r.NativeRows))
    }
    $lines.Add('')
    $lines.Add(('off_median_seconds={0}' -f $offSeconds))
    $lines.Add(('on_median_seconds={0}' -f $onSeconds))
    $lines.Add(('wall_delta_ms={0}' -f $wallDelta))
    $lines.Add(('native_point_reads={0}' -f $reads))
    $lines.Add(('projected_saving_ms={0}' -f $projectedMs))
    $lines.Add(('projected_over_wall={0}' -f [Math]::Round($projectedMs / [Math]::Max(1, [Math]::Abs($wallDelta)), 2)))
    [IO.File]::WriteAllLines($summary, $lines, [Text.UTF8Encoding]::new($false))

    Write-Host ''
    Write-Host '== summary'
    $lines | ForEach-Object { Write-Host '   ' $_ }
    Write-Host ''
    Write-Host "evidence: $summary"
}
finally {
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions }
    else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
}
