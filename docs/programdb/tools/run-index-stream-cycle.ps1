# run-index-stream-cycle.ps1 — LS-4 M1 端到端护栏：完整 import+analysis 周期 OFF vs ON
#
# 为什么要它：`M1` 的判据 3 是 G6 回归护栏（DA65 口径：cycle ON−OFF ≤ 6.0 s 且 ≤ 10 %）。
# 微基准（`run-index-stream-timing.ps1`）只证明「同一个迭代器更快」；产品收益必须由
# 真实周期证明，而「内核是否真被走到」由 `IndexStreamCounters.java` 的计数证明。
#
# 做法：每轮两个模式各跑一次**全新** import+analysis（各自独立项目目录，避免状态干扰），
#       记录墙钟与 COUNTERS，交替顺序（偶轮 OFF→ON，奇轮 ON→OFF），取中位比较。
#
# 用法：
#   & .\docs\programdb\tools\run-index-stream-cycle.ps1 -Corpus 'C:\...\notepad++.exe' -Rounds 2 -Label npp
#
# 判读：`cycles.txt` 末尾 `VERDICT ...`；`servedOn` 必须 > 0（否则 ON 没走到内核，墙钟无意义）。

param(
    [Parameter(Mandatory = $true)][string]$Corpus,
    [string]$Worktree = 'D:\prog\github\ghidra-l2mem',
    [int]$Rounds = 2,
    [ValidateSet('OFF', 'ON', 'BOTH')][string]$Modes = 'BOTH',
    [string]$Evidence = '',
    [string]$Label = '',
    [string]$Headless = '',
    [double]$CycleDeltaLimitSeconds = 6.0,
    [double]$CycleDeltaLimitPercent = 10.0
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
if (-not $Evidence) { $Evidence = Join-Path $repo 'docs\programdb\evidence\ls4-m1\20261210-index-timing\cycle' }
if ($Label) { $Evidence = Join-Path $Evidence $Label }
$Evidence = [IO.Path]::GetFullPath($Evidence)
[IO.Directory]::CreateDirectory($Evidence) | Out-Null
if (-not $Headless) { $Headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat' }
if (-not (Test-Path -LiteralPath $Corpus)) { throw "corpus not found: $Corpus" }
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
if (-not (Test-Path -LiteralPath $dll)) { throw "native DLL not built: $dll" }
$dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash
$scriptPath = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'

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
$utf8 = [Text.UTF8Encoding]::new($false)
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $utf8) }

function Quote-Arg([string]$value) {
    if ($value -match "\s") { return '"' + $value + '"' }
    return $value
}

function Invoke-Cycle([string]$Mode, [int]$Round) {
    $projectDir = Join-Path $repo ("build\ls4-cycle\{0}-r{1}" -f $Mode.ToLower(), $Round)
    if (Test-Path -LiteralPath $projectDir) { Remove-Item -LiteralPath $projectDir -Recurse -Force }
    [IO.Directory]::CreateDirectory($projectDir) | Out-Null
    $options = $baseOptions
    # DA158: both switches default on now; every leg must pin its switch
    # explicitly or the OFF leg silently becomes ON.
    $switchValue = if ($Mode -eq 'ON') { 'true' } else { 'false' }
    $options += "-Dghidra.db.nativeL2IndexRow.enabled=$switchValue"
    $options += "-Dghidra.db.nativeCodeRowCodec.enabled=$switchValue"
    $argsList = @(
        (Quote-Arg $projectDir), 'p', '-import', (Quote-Arg $Corpus),
        '-scriptPath', (Quote-Arg $scriptPath), '-postScript', 'IndexStreamCounters.java'
    )
    $saved = $env:GHIDRA_JAVA_OPTIONS
    $env:GHIDRA_JAVA_OPTIONS = ($options -join ' ')
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $Headless
    $pinfo.Arguments = ($argsList -join ' ')
    $pinfo.RedirectStandardOutput = $true
    $pinfo.RedirectStandardError = $true
    $pinfo.UseShellExecute = $false
    $pinfo.CreateNoWindow = $true
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($pinfo)
    $so = $process.StandardOutput.ReadToEndAsync()
    $se = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $wall = $stopwatch.Elapsed.TotalSeconds
    $log = $so.Result + $se.Result
    if ($null -eq $saved) { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
    else { $env:GHIDRA_JAVA_OPTIONS = $saved }
    Write-Text (Join-Path $Evidence ("headless-{0}-r{1}.txt" -f $Mode.ToLower(), $Round)) $log
    $counters = @($log -split "`r?`n" | ForEach-Object {
            if ($_ -match 'COUNTERS (.*?)\s*(?:\(IndexStreamCounters\.java:\d+\))?$') { $Matches[1] }
        })
    [pscustomobject]@{
        Mode = $Mode
        Round = $Round
        WallSeconds = [Math]::Round($wall, 3)
        Exit = $process.ExitCode
        Counters = ($counters -join ' ')
        Log = $log
    }
}

$rows = @()
for ($round = 1; $round -le $Rounds; $round++) {
    $order = if ($Modes -eq 'BOTH') {
        if ($round % 2 -eq 0) { @('ON', 'OFF') } else { @('OFF', 'ON') }
    }
    else { @($Modes) }
    foreach ($mode in $order) {
        $row = Invoke-Cycle $mode $round
        $rows += $row
        "CYCLE mode={0} round={1} wallSeconds={2} exit={3} {4}" -f
            $row.Mode, $row.Round, $row.WallSeconds, $row.Exit, $row.Counters
    }
}

function Get-Median([double[]]$values) {
    if ($values.Count -eq 0) { return [double]::NaN }
    $sorted = @($values | Sort-Object)
    $n = $sorted.Count
    if ($n % 2 -eq 1) { return $sorted[[int][Math]::Floor($n / 2)] }
    return ($sorted[$n / 2 - 1] + $sorted[$n / 2]) / 2.0
}

$off = @($rows | Where-Object { $_.Mode -eq 'OFF' -and $_.Exit -eq 0 } | ForEach-Object { $_.WallSeconds })
$on = @($rows | Where-Object { $_.Mode -eq 'ON' -and $_.Exit -eq 0 } | ForEach-Object { $_.WallSeconds })
$servedOn = 0
foreach ($row in @($rows | Where-Object { $_.Mode -eq 'ON' })) {
    if ($row.Counters -match 'servedRows=(\d+)') { $servedOn += [long]$Matches[1] }
}
$offMedian = Get-Median $off
$onMedian = Get-Median $on
$delta = $onMedian - $offMedian
$percent = if ($offMedian -gt 0) { 100.0 * $delta / $offMedian } else { [double]::NaN }
$expectedLegs = if ($Modes -eq 'BOTH') { 2 * $Rounds } else { $Rounds }
$pass = ($rows.Count -eq $expectedLegs) -and
    (($Modes -eq 'ON') -or $off.Count -eq $Rounds) -and
    (($Modes -eq 'OFF') -or $on.Count -eq $Rounds) -and
    ($servedOn -gt 0) -and ($delta -le $CycleDeltaLimitSeconds) -and ($percent -le $CycleDeltaLimitPercent)
$verdict = "VERDICT result={0} offMedianSeconds={1} onMedianSeconds={2} deltaSeconds={3} deltaPercent={4} servedOn={5} limitSeconds={6} limitPercent={7}" -f
    $(if ($pass) { 'PASS' } else { 'FAIL' }), $offMedian, $onMedian, [Math]::Round($delta, 3),
    [Math]::Round($percent, 2), $servedOn, $CycleDeltaLimitSeconds, $CycleDeltaLimitPercent
$verdict
Write-Text (Join-Path $Evidence 'cycles.txt') (
    "corpus=$Corpus`nrounds=$Rounds`ndll_sha256=$dllHash`n" +
    (($rows | ForEach-Object { "CYCLE mode=$($_.Mode) round=$($_.Round) wallSeconds=$($_.WallSeconds) exit=$($_.Exit) $($_.Counters)" }) -join "`n") +
    "`n" + $verdict + "`n")
Write-Text (Join-Path $Evidence 'command.txt') ("corpus=$Corpus`nROUNDS=$Rounds`nGHIDRA_JAVA_OPTIONS(OFF)=$(($baseOptions + '-Dghidra.db.nativeL2IndexRow.enabled=false' + '-Dghidra.db.nativeCodeRowCodec.enabled=false') -join ' ')`nGHIDRA_JAVA_OPTIONS(ON)=$(($baseOptions + '-Dghidra.db.nativeL2IndexRow.enabled=true' + '-Dghidra.db.nativeCodeRowCodec.enabled=true') -join ' ')")
"evidence=$Evidence"
