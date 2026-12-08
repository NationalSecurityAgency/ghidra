# run-l2-race-probe.ps1 — `LS-2` 入口判据用的「分析顺序敏感」实验（计划 Task 3）
#
# 问题（2026-12-08 实测后修正）：`LS-2` 的功能等价性判据能不能写成「可观察差异清单 + 容忍口径」？
#
# **先说结论，别重复踩**：本脚本最初假设「竞态会以 ConcurrentModificationException 出现在日志里」。
# 2026-12-08 跑 8 轮全分析（npp，native）：8/8 exit 0、分析器每次都真跑
# （`Decompiler Switch Analysis` 单轮 60.6 s）、日志级 CME **0 次**。
# 而 G6 复测同一语料是 **ON 2/8 轮出现结果偏离**（instructions 多 10,515 / 少 403）。
# ⇒ 偏离**不走异常路径**，是结果层面的顺序敏感。判据必须落在**落盘结果**上，
#    落在异常日志上会得到「永不触发」的假绿。详见 `docs/programdb/design/l2-slice-code.md` §4。
#
# 做法：跑 N 次**全分析**（不带 -noanalysis，让默认分析集真跑），每次独立工程、独立日志，
#       逐次统计日志里的 CME 次数（作为「是否走异常路径」的反证）+ 核对分析器确实运行过。
#
# 用法：
#   & .\docs\programdb\tools\run-l2-race-probe.ps1 -Runs 8
#   & .\docs\programdb\tools\run-l2-race-probe.ps1 -Runs 8 -Engine java -SkipBuild
#
# 输出：docs/programdb/evidence/l2-race/<stamp>/（逐次 run-N.txt 日志 + summary.txt）
# 判读：**不要**用 race_runs 决定判据等级（它测错了观察面）。等级由已有 G6 复测的
#       「ON k/8 轮结果偏离」决定 —— npp 上 k=2，按预注册规则落在「只能写失败形态 + 停车」。

param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [string]$Corpus = 'C:\Program Files\Notepad++\notepad++.exe',
    [int]$Runs = 8,
    [ValidateSet('native', 'java')]
    [string]$Engine = 'native',
    [string]$Evidence = '',
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path -LiteralPath $Repo).Path
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$scriptDir = Join-Path $repo 'docs\programdb\tools\scripts'
if (-not $Evidence) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $Evidence = Join-Path $repo "docs\programdb\evidence\l2-race\$stamp-$Engine"
}
$build = Join-Path $repo 'build\l2-race-probe'
New-Item -ItemType Directory -Force -Path $Evidence, $build | Out-Null

foreach ($required in @($headless, $Corpus)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "missing: $required" }
}
if ($Engine -eq 'native' -and -not (Test-Path -LiteralPath $dll)) {
    throw "engine=native but native dll missing: $dll (rebuild, or pass -Engine java)"
}

if (-not $SkipBuild) {
    Write-Host '== build (:DB:jar :SoftwareModeling:jar)'
    $buildLog = Join-Path $Evidence 'build.txt'
    Push-Location $repo
    # --no-daemon 是必需的：常驻 daemon 会继承调用方的 stdout 句柄，在被捕获的管道里
    # （例如 CI/agent 的 `$null = cmd.exe ...`）会让调用方永远等不到 EOF —— 2026-12-08 实测过：
    # 构建 48 s 就 BUILD SUCCESSFUL，之后整个脚本静默挂住 6 分钟以上，run-1 都没开始。
    # 只改文档时更省事的是直接 -SkipBuild。
    $null = cmd.exe /d /c "gradlew.bat :DB:jar :SoftwareModeling:jar --offline --no-daemon > `"$buildLog`" 2>&1"
    $buildExit = $LASTEXITCODE
    Pop-Location
    if ($buildExit -ne 0) { throw "build failed, see $buildLog" }
    Write-Host '   ok'
}

# 生产配置：三个开关按 shipped default 打开（native 路径），这样才能代表真实运行条件。
if ($Engine -eq 'native') {
    $javaOptions = "-Xmx4g -Dghidra.db.nativeBufferMgr.dll=$dll -Dghidra.native.kernel.dll=$dll " +
        "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
        "-Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true " +
        "-Dghidra.db.nativeMem.enabled=true"
} else {
    $javaOptions = '-Xmx4g --enable-native-access=ALL-UNNAMED'
}

$corpusItem = Get-Item -LiteralPath $Corpus
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$rows = New-Object System.Collections.ArrayList
$raceRuns = 0
$totalEvents = 0
$analyzerRuns = 0
try {
    for ($i = 1; $i -le $Runs; $i++) {
        $runDir = Join-Path $build ("r$i")
        Remove-Item -Recurse -Force $runDir -ErrorAction SilentlyContinue
        $project = Join-Path $runDir 'project'
        New-Item -ItemType Directory -Force -Path $project | Out-Null
        $log = Join-Path $Evidence ("run-$i.txt")

        $env:GHIDRA_JAVA_OPTIONS = $javaOptions
        # 注意：没有 -noanalysis —— 全分析是本题的输入条件（分析器与 import 并发）。
        # 参数一律用数组 + splat（`& $headless @argList`）。**不要**手工拼 cmd 字符串：
        # 2026-12-08 实测过，`"-import `"$path`""` 这种嵌套引号交给 `cmd.exe /d /c "..."` 后，
        # -import 之后的**全部**参数会被吞掉 —— 日志里既没有 -noanalysis 生效的痕迹，
        # 也没有 PostScript 执行记录，脚本静默不跑（run-1 白跑一次全分析）。
        $argList = @(
            $project, 'proj1',
            '-import', $corpusItem.FullName,
            '-deleteProject'
        )
        # 不用 -postScript：判据全部来自日志文本扫描（见下方 raceEvents / analyzerSeen），
        # 多挂一个脚本只会多一个失败点（2026-12-08 实测：脚本不存在时 headless 直接
        # "Abort due to Headless analyzer error: Invalid script"，import 都没跑）。

        Write-Host "== run $i/$Runs (engine=$Engine)"
        $watch = [Diagnostics.Stopwatch]::StartNew()
        # analyzeHeadless.bat 往 stderr 写 `[L0] nativeBufferMgr downcalls=...`，在
        # $ErrorActionPreference='Stop' 下会被 PowerShell 当成 NativeCommandError 终止整个脚本
        # （2026-12-08 实测：run 1 刚开始就 exit 1）。本段临时降级为 Continue。
        $savedEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $headless @argList *> $log
        $exit = $LASTEXITCODE
        $ErrorActionPreference = $savedEap
        $watch.Stop()
        $seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 2)

        $events = 0
        $sawAnalyzer = 0
        if (Test-Path -LiteralPath $log) {
            $events = @(Select-String -Path $log -Pattern 'ConcurrentModificationException' -SimpleMatch).Count
            $sawAnalyzer = @(Select-String -Path $log -Pattern 'Decompiler Switch' -SimpleMatch).Count
        }
        if ($events -gt 0) { $raceRuns++ }
        if ($sawAnalyzer -gt 0) { $analyzerRuns++ }
        $totalEvents += $events
        $rows.Add(("{0}|{1}|{2}|{3}|{4}" -f $i, $seconds, $exit, $events, $sawAnalyzer)) | Out-Null
        Write-Host ("   {0}s exit={1} raceEvents={2} analyzerSeen={3}" -f $seconds, $exit, $events, $sawAnalyzer)
    }
} finally {
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions } else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
}

$summary = @(
    "# L2 竞态触发实验 — engine=$Engine corpus=$($corpusItem.Name) runs=$Runs"
    "# generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    'run|seconds|exit|raceEvents|analyzerSeen'
) + $rows + @(
    ''
    "runs=$Runs"
    "race_runs=$raceRuns"
    "race_events_total=$totalEvents"
    "runs_with_analyzer_log=$analyzerRuns"
)
$summaryPath = Join-Path $Evidence 'summary.txt'
Set-Content -LiteralPath $summaryPath -Value $summary -Encoding utf8
$summary | ForEach-Object { Write-Host $_ }
Write-Host "evidence: $Evidence"
