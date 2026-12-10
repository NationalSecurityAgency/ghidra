# run-index-stream-timing.ps1 — LS-4 M1 收益测量：`AddressIndexKeyIterator` 初始化/扫描 OFF vs ON
#
# 为什么需要它：`LS-4` 的授权前提是性能分桶里的「索引迭代器初始化 13.51 s」与
# 「索引扫描 4.94 s」（`design/l2-planning-assessment.md:157`）。逐行正确性已由
# `verify-index-stream.ps1` 证明，但开关默认关，**收益**没有任何证据。
#
# 做法：同一个 DB 用 `-process -noanalysis -readOnly` 打开，跑 `IndexStreamTiming.java`；
#       脚本在**同一进程内**交替切换 `ghidra.db.nativeL2IndexRow.enabled`（该属性每次调用
#       读取），分别计时「构造迭代器」与「排空全部行」，每列每模式取中位。
#
# 用法：
#   & .\docs\programdb\tools\run-index-stream-timing.ps1 `
#       -Project 'D:\prog\github\ghidra-l2mem\build\l2-baseline\baseline-java\project' `
#       -Program notepad++.exe -Rounds 5
#
# 判读：`npp/timing.txt` 里的 `TOTALS mode=OFF/ON` 两行；`VERDICT rowsEqual=true` 是前提。

param(
    [Parameter(Mandatory = $true)][string]$Project,
    [Parameter(Mandatory = $true)][string]$Program,
    [string]$Worktree = 'D:\prog\github\ghidra-l2mem',
    [int]$Rounds = 5,
    [string]$TableFilter = '',
    [string]$Evidence = '',
    [string]$Headless = '',
    [string]$Label = ''
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
if (-not $Evidence) { $Evidence = Join-Path $repo 'docs\programdb\evidence\ls4-m1\20261210-index-timing' }
if ($Label) { $Evidence = Join-Path $Evidence $Label }
$Evidence = [IO.Path]::GetFullPath($Evidence)
[IO.Directory]::CreateDirectory($Evidence) | Out-Null
if (-not $Headless) { $Headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat' }
if (-not (Test-Path -LiteralPath $Headless)) { throw "analyzeHeadless not found: $Headless" }

$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
if (-not (Test-Path -LiteralPath $dll)) { throw "native DLL not built: $dll" }
$dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash

$scriptPath = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$argsList = @(
    $Project, 'p', '-process', $Program, '-noanalysis', '-readOnly',
    '-scriptPath', $scriptPath, '-postScript', 'IndexStreamTiming.java',
    "$Rounds", $TableFilter
)

$nativeOptions = @(
    '-Xmx4g'
    '-Dghidra.db.nativeBufferMgr.enabled=true'
    '-Dghidra.db.nativeManaged.enabled=true'
    '-Dghidra.db.nativeMem.enabled=true'
    "-Dghidra.db.nativeBufferMgr.dll=$dll"
    "-Dghidra.db.nativeManaged.dll=$dll"
    "-Dghidra.db.native.buffers.dll=$dll"
    "-Dghidra.native.kernel.dll=$dll"
    '--enable-native-access=ALL-UNNAMED'
) -join ' '

$savedOptions = $env:GHIDRA_JAVA_OPTIONS
$env:GHIDRA_JAVA_OPTIONS = $nativeOptions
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
$wallSeconds = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
$headlessLog = $so.Result + $se.Result
$exit = $process.ExitCode
if ($null -eq $savedOptions) { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
else { $env:GHIDRA_JAVA_OPTIONS = $savedOptions }

$utf8 = [Text.UTF8Encoding]::new($false)
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $utf8) }

Write-Text (Join-Path $Evidence 'command.txt') (($argsList -join ' ') + "`n" +
    "mode=process`nwallSeconds=$wallSeconds`nexit=$exit`ndll=$dll`ndll_sha256=$dllHash`n" +
    "GHIDRA_JAVA_OPTIONS=$nativeOptions")
Write-Text (Join-Path $Evidence 'headless.txt') $headlessLog

# analyzeHeadless 给每条 println 加 "INFO  <script>.java> " 前缀与 "(<script>.java:NNN)" 后缀。
$timing = @($headlessLog -split "`r?`n" | ForEach-Object {
        if ($_ -match 'INFO\s+IndexStreamTiming\.java>\s+(.*?)\s*(?:\(IndexStreamTiming\.java:\d+\))?$') { $Matches[1] }
    })
Write-Text (Join-Path $Evidence 'timing.txt') (($timing -join "`n") + "`n")

$totals = @($timing | Where-Object { $_ -like 'TOTALS mode=*' })
$verdict = @($timing | Where-Object { $_ -like 'VERDICT *' })
$result = if ($exit -eq 0 -and $totals.Count -eq 2 -and $verdict.Count -eq 1) { 'PASS' } else { 'FAIL' }
Write-Text (Join-Path $Evidence 'verdict.txt') ("result=$result`nexit=$exit`nwallSeconds=$wallSeconds`n" +
    ($totals -join "`n") + "`n" + ($verdict -join "`n") + "`n")

$totals | ForEach-Object { $_ }
$verdict | ForEach-Object { $_ }
"RESULT=$result exit=$exit wallSeconds=$wallSeconds"
"evidence=$Evidence"
