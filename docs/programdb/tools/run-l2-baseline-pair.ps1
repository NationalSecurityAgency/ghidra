# run-l2-baseline-pair.ps1 — 未分析（-noanalysis）基线的 ON/OFF 等价检查
#
# 为什么这个脚本存在：`LS-2` 的等价判据只能是「`-noanalysis` 基线等价」
# （见 `docs/programdb/design/l2-slice-code.md` §4.2）。全分析口径不可判：
# 同一引擎同一语料多次全分析会给出不同的 instruction 数（npp 上 ON 2/8 轮偏离），
# 所以拿全分析结果做判据必然把「实现回归」和「分析顺序效应」混在一起。
#
# 做法：同一语料跑两腿（java 引擎 / native 引擎），只 import 不分析，各自存盘，
#       再用**无 JVM 的** `dbdump --digest` 对同一批表取摘要，逐表比对。
#
# 用法：
#   & .\docs\programdb\tools\run-l2-baseline-pair.ps1 -Corpus 'C:\Windows\System32\shell32.dll'
#   & .\docs\programdb\tools\run-l2-baseline-pair.ps1 -Corpus '...' -SkipBuild -Tables a,b,c
#
# 判读：所有表 `keyfnv` 与 `bodyfnv` 两腿相同 ⇒ PASS；任一不同 ⇒ 停车（先别谈 L2）。

param(
    [Parameter(Mandatory = $true)][string]$Corpus,
    [string]$Repo = 'D:\prog\github\ghidra',
    [string]$Evidence = '',
    [string[]]$Tables = @('Instructions', 'Data', 'Comments', 'Prototypes', 'Symbols', 'Function Data'),
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

# 逗号串（-Tables a,b,c）会作为单个元素传入；统一拆开，否则摘要按名字查找会全部 MISSING。
$Tables = @($Tables | ForEach-Object { $_ -split ',' } | Where-Object { $_ })

$repo = (Resolve-Path -LiteralPath $Repo).Path
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$dbdump = Join-Path $repo 'native\ghidra-native\build\rust-target\release\dbdump.exe'
$work = Join-Path $repo 'build\l2-baseline'
if (-not $Evidence) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $Evidence = Join-Path $repo "docs\programdb\evidence\l2-baseline\$stamp"
}
New-Item -ItemType Directory -Force -Path $Evidence, $work | Out-Null

$corpusItem = Get-Item -LiteralPath $Corpus
foreach ($required in @($headless, $dbdump)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "missing: $required" }
}

if (-not $SkipBuild) {
    Write-Host '== build (:DB:jar :SoftwareModeling:jar)'
    $buildLog = Join-Path $Evidence 'build.txt'
    Push-Location $repo
    # --no-daemon：常驻 daemon 会继承调用方 stdout 句柄，在被捕获的管道里会让调用方等不到 EOF。
    $null = cmd.exe /d /c "gradlew.bat :DB:jar :SoftwareModeling:jar --offline --no-daemon > `"$buildLog`" 2>&1"
    $buildExit = $LASTEXITCODE
    Pop-Location
    if ($buildExit -ne 0) { throw "build failed, see $buildLog" }
}

$engineOptions = @{
    java   = '-Xmx4g --enable-native-access=ALL-UNNAMED'
    native = ("-Xmx4g -Dghidra.db.nativeBufferMgr.dll={0} -Dghidra.native.kernel.dll={0} " +
        "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
        "-Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true " +
        "-Dghidra.db.nativeMem.enabled=true") -f $dll
}

$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$digests = @{}
$exitCodes = @{}
try {
    foreach ($engine in @('java', 'native')) {
        $engineDir = Join-Path $work ("baseline-$engine")
        Remove-Item -Recurse -Force $engineDir -ErrorAction SilentlyContinue
        $project = Join-Path $engineDir 'project'
        New-Item -ItemType Directory -Force -Path $project | Out-Null
        $log = Join-Path $Evidence ("import-$engine.txt")

        $env:GHIDRA_JAVA_OPTIONS = $engineOptions[$engine]
        $argList = @($project, 'p', '-import', $corpusItem.FullName, '-noanalysis')

        Write-Host "== import ($engine, -noanalysis)"
        $savedEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $headless @argList *> $log
        $exitCodes[$engine] = $LASTEXITCODE
        $ErrorActionPreference = $savedEap
        Write-Host ("   exit={0}" -f $exitCodes[$engine])
        if ($exitCodes[$engine] -ne 0) { throw "import failed for $engine, see $log" }

        $gbf = Get-ChildItem -Path $project -Recurse -Filter '*.gbf' |
            Sort-Object Length -Descending | Select-Object -First 1
        if (-not $gbf) { throw "no .gbf produced for $engine under $project" }
        Write-Host ("   db: {0} ({1:N0} B)" -f $gbf.Name, $gbf.Length)

        $out = Join-Path $Evidence ("digest-$engine.txt")
        $err = Join-Path $Evidence ("digest-$engine.err.txt")
        $savedEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $dbdump $gbf.FullName --digest ($Tables -join ',') *> $out
        $ErrorActionPreference = $savedEap
        if (-not (Test-Path -LiteralPath $out)) { throw "dbdump produced no output for $engine" }
        $digests[$engine] = @{}
        foreach ($line in Get-Content -LiteralPath $out) {
            if ($line -match '^DIGEST (.+) count=(\d+) keyfnv=(\S+) bodyfnv=(\S+)') {
                $digests[$engine][$Matches[1]] = @{
                    count = [int]$Matches[2]; key = $Matches[3]; body = $Matches[4]
                }
            }
        }
    }
} finally {
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions } else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
}

$rows = New-Object System.Collections.ArrayList
$mismatches = 0
foreach ($t in $Tables) {
    $j = $digests['java'][$t]
    $n = $digests['native'][$t]
    if (-not $j -or -not $n) {
        $rows.Add(("{0}|MISSING|java={1}|native={2}" -f $t, [bool]$j, [bool]$n)) | Out-Null
        $mismatches++
        continue
    }
    $same = ($j.count -eq $n.count) -and ($j.key -eq $n.key) -and ($j.body -eq $n.body)
    if (-not $same) { $mismatches++ }
    $rows.Add(("{0}|{1}|{2}|{3}|{4}|{5}|{6}" -f $t,
        $(if ($same) { 'SAME' } else { 'DIFF' }),
        $j.count, $j.key, $j.body, $n.key, $n.body)) | Out-Null
}

$summary = @(
    "# L2 未分析基线 ON/OFF 等价 — corpus=$($corpusItem.Name) bytes=$($corpusItem.Length)"
    "# generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    "table|verdict|java_count|java_keyfnv|java_bodyfnv|native_keyfnv|native_bodyfnv"
) + $rows + @(
    ''
    "tables=$($Tables.Count)"
    "mismatches=$mismatches"
    ("verdict=" + $(if ($mismatches -eq 0) { 'PASS' } else { 'FAIL' }))
)
$summaryPath = Join-Path $Evidence 'summary.txt'
Set-Content -LiteralPath $summaryPath -Value $summary -Encoding utf8
$summary | ForEach-Object { Write-Host $_ }
Write-Host "evidence: $Evidence"

