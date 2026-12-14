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
# 判读：所有表 `keyfnv` 与 `bodyfnv` 两腿相同 **且** 两腿活性自证成立 ⇒ PASS；
#       任一不同或活性不成立 ⇒ 停车（先别谈 L2）。
#
# DA158（两开关默认翻 true）后，两腿须显式钉死 `-Dghidra.db.nativeL2IndexRow.enabled`
# 与 `-Dghidra.db.nativeCodeRowCodec.enabled`：java 腿 OFF、native 腿 ON。否则默认漂移
# 会让 java 腿不再是 OFF 基线（日志里 `LS-4 raw-key cursor ACTIVE` 即新默认的自报行，
# 见 `NativeRawKeyCursor.java:510`——仅在 cursor 被扫描路径触达时打印），摘要比较失去
# ON/OFF 语义。活性判据保持全检（java 腿零 ACTIVE），不豁免新默认行。
# L3 M3 追加第三开关 `-Dghidra.db.nativeDataTypeRowCodec.enabled`：同样 java 腿 OFF、
# native 腿 ON；native 腿活性增检 `datatype-M2 native row codec ACTIVE` 自报行
# （NativeTableStorage.java:454-455），未命中即 FAIL。
# LS-5b M2 追加第四开关 `-Dghidra.db.nativeDataTypeLeafRowCodec.enabled`：同样两腿钉死
# java=false / native=true；native 腿活性增检 `datatype-leaf-M2 native row codec ACTIVE`
# 自报行（NativeTableStorage.java 叶 codec 构造器自报），未命中即 FAIL。叶开关默认关，
# 与 spine 开关相互独立；摘要比较语义不变（叶表须经 -Tables 传入才入比较清单，
# Typedefs 按 LS-5b 片设计 §8 第 1 项兜底口径不入清单）。
#
# 为什么有「活性」这一关：摘要相同也可能是**两腿都是 java**。native 腿的原生后端在
# `verifyBuildId` 失败时是**静默**关闭的（`NativeTableStorage.java:687`
# `if (dll == null || !verifyBuildId(dll)) { return null; }`），日志只留一条 WARN，
# 退出码仍是 0。2026-12-09 的 `20261209-master-merge-shell32/` 就是这样拿到
# 211 条 `build-id resource ... missing or unreadable` 警告、`ACTIVE` 命中 0，
# 却仍输出 `verdict=PASS` 的——那次实际是 java 腿 vs java 腿。
# 所以本脚本现在做两道检查：①跑之前验 `DB.jar` 里带正确的 build-id 资源；
# ②跑之后验日志里 native 腿真的 ACTIVE、java 腿真的没碰原生后端。

param(
    [Parameter(Mandatory = $true)][string]$Corpus,
    [string]$Repo = 'D:\prog\github\ghidra',
    [string]$Evidence = '',
    [string[]]$Tables = @('Instructions', 'Data', 'Comments', 'Prototypes', 'Symbols', 'Function Data'),
    [switch]$SkipBuild,
    # 活性检查默认开启。只有在**故意**想测「原生后端不可用时是否等价回退」时才关掉它，
    # 那种场景的结论不能当作 LS-2 的等价判据。
    [switch]$AllowDeadNative,
    [string]$ExpectedAbi = '0x10001'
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
# 每个 run 用独立的临时目录。以前是固定的 `build\l2-baseline\baseline-<engine>`，
# 两个 run 撞车时后一个的 `Remove-Item -Recurse` 会把前一个的 `.gbf` 删掉，
# 前一个随后报 "no .gbf produced"（2026-12-09 23:54 就是这么坏的：
# 另一个 run 在跑 notepad++，把本 run 的 shell32 产物清掉了）。
# 用 run 级唯一目录，互不踩。
$runRoot = Join-Path $work ("run-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $PID)
New-Item -ItemType Directory -Force -Path $Evidence, $runRoot | Out-Null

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

# ---- 活性前置：`:DB` 的 classpath 里必须带**与当前 DLL 一致**的 build-id 资源 ----
# 这个资源由 `native/ghidra-native/build.gradle:113-117` 挂进 `:DB` 的 resources，
# 只在 `:DB:processResources` / `:DB:jar` 时落盘。`-SkipBuild` 跳过构建就会缺它，
# 而运行时只 WARN、不报错，于是整条 native 链静默关闭。在这里挡住。
$dllSha = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
$dbJar = Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar'
if (-not (Test-Path -LiteralPath $dbJar)) { throw "missing: $dbJar (run without -SkipBuild)" }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($dbJar)
try {
    $entry = $zip.Entries | Where-Object { $_.FullName -eq 'ghidra_native_build.properties' }
    $jarSha = $null
    if ($entry) {
        $sr = New-Object System.IO.StreamReader($entry.Open())
        try { $props = $sr.ReadToEnd() } finally { $sr.Dispose() }
        if ($props -match 'ghidra\.native\.kernel\.sha256=([0-9a-f]{64})') { $jarSha = $Matches[1] }
    }
}
finally { $zip.Dispose() }

if (-not $jarSha) {
    $msg = "DB.jar has no build-id resource (native backends would silently disable). " +
        "Rebuild with ':DB:jar' (i.e. drop -SkipBuild), or run ':DB:processResources' first."
    if ($AllowDeadNative) { Write-Warning $msg } else { throw $msg }
}
elseif ($jarSha -ne $dllSha) {
    $msg = "build-id mismatch: DB.jar says $jarSha but the DLL is $dllSha. " +
        "The jar would refuse this DLL and disable every native backend. Rebuild ':DB:jar'."
    if ($AllowDeadNative) { Write-Warning $msg } else { throw $msg }
}
else {
    Write-Host ("== build-id ok sha256={0}" -f $dllSha)
}

## DA158 后两开关（nativeL2IndexRow/nativeCodeRowCodec）默认 true：两腿显式钉死同值，
## 否则 OFF 腿靠不传参即失效（与 run-index-stream-cycle.ps1 同病同治）。
## L3 M3 追加第三开关 nativeDataTypeRowCodec：java=false / native=true，同理显式钉死。
## LS-5b M2 追加第四开关 nativeDataTypeLeafRowCodec（默认关）：同上两腿钉死。
$engineOptions = @{
    java   = '-Xmx4g --enable-native-access=ALL-UNNAMED -Dghidra.db.nativeL2IndexRow.enabled=false -Dghidra.db.nativeCodeRowCodec.enabled=false -Dghidra.db.nativeDataTypeRowCodec.enabled=false -Dghidra.db.nativeDataTypeLeafRowCodec.enabled=false'
    native = ("-Xmx4g -Dghidra.db.nativeBufferMgr.dll={0} -Dghidra.native.kernel.dll={0} " +
        "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
        "-Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true " +
        "-Dghidra.db.nativeMem.enabled=true " +
        "-Dghidra.db.nativeL2IndexRow.enabled=true -Dghidra.db.nativeCodeRowCodec.enabled=true " +
        "-Dghidra.db.nativeDataTypeRowCodec.enabled=true " +
        "-Dghidra.db.nativeDataTypeLeafRowCodec.enabled=true") -f $dll
}

$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$digests = @{}
$exitCodes = @{}
try {
    foreach ($engine in @('java', 'native')) {
        $engineDir = Join-Path $runRoot ("baseline-$engine")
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

        # headless 退出码返回时 `.gbf` 偶尔还没落盘（写盘在 JVM 收尾里），给一个有界的等待。
        $gbf = $null
        for ($attempt = 0; $attempt -lt 10 -and -not $gbf; $attempt++) {
            if ($attempt -gt 0) { Start-Sleep -Milliseconds 500 }
            $gbf = Get-ChildItem -Path $project -Recurse -Filter '*.gbf' -Force |
                Sort-Object Length -Descending | Select-Object -First 1
        }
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

# ---- 活性断言：日志必须自证「native 腿真的走了原生后端、java 腿真的没走」 ----
# 只比摘要不够：两腿都退化成 java 时摘要必然相同。判据取自运行时自报的 ACTIVE 行。
$liveness = @{}
$livenessFailures = New-Object System.Collections.ArrayList
foreach ($engine in @('java', 'native')) {
    $logPath = Join-Path $Evidence ("import-$engine.txt")
    if (-not (Test-Path -LiteralPath $logPath)) {
        $liveness[$engine] = @{ active = 0; buildIdWarn = 0; fallback = 0; abiOk = $false }
        $livenessFailures.Add("$engine leg: log missing ($logPath)") | Out-Null
        continue
    }
    $text = Get-Content -LiteralPath $logPath -Raw
    # `L1 native table ACTIVE ... abi=0x10001` 是表引擎启用的唯一自报行；code/内存链
    # 各自另有 ACTIVE 行，但表引擎活着才是 LS-2 基线的前提。
    $tableActive = [regex]::Matches($text, 'L1 native table ACTIVE[^\r\n]*abi=(0x[0-9a-fA-F]+)')
    # L3 M3 活性增检：datatype-M2 native row codec 的自报行须在 native 腿出现
    # （NativeTableStorage.java:454-455 构造器自报），否则第三开关虽钉 true 却未生效。
    $dtCodecActive = [regex]::Matches($text, 'datatype-M2 native row codec ACTIVE')
    # LS-5b M2 活性增检：datatype-leaf-M2 native row codec 的自报行（叶 codec
    # 构造器自报），否则第四开关虽钉 true 却未生效。
    $dtLeafCodecActive = [regex]::Matches($text, 'datatype-leaf-M2 native row codec ACTIVE')
    $activeCount = [regex]::Matches($text, '\bACTIVE\b').Count
    $buildIdWarn = [regex]::Matches($text, 'build-id resource').Count
    $fallback = [regex]::Matches($text, 'falling back').Count
    $abiOk = ($tableActive.Count -gt 0) -and ($tableActive[0].Groups[1].Value -eq $ExpectedAbi)
    $liveness[$engine] = @{
        active = $activeCount; buildIdWarn = $buildIdWarn
        fallback = $fallback; abiOk = $abiOk; tableActive = $tableActive.Count
        dtCodecActive = $dtCodecActive.Count; dtLeafCodecActive = $dtLeafCodecActive.Count
    }

    if ($engine -eq 'native') {
        if ($tableActive.Count -eq 0) {
            $livenessFailures.Add("native leg: no 'L1 native table ACTIVE' line — the table engine never came up") | Out-Null
        }
        elseif (-not $abiOk) {
            $livenessFailures.Add(("native leg: ABI {0} != expected {1}" -f $tableActive[0].Groups[1].Value, $ExpectedAbi)) | Out-Null
        }
        if ($dtCodecActive.Count -eq 0) {
            $livenessFailures.Add("native leg: no 'datatype-M2 native row codec ACTIVE' line — nativeDataTypeRowCodec never engaged") | Out-Null
        }
        if ($dtLeafCodecActive.Count -eq 0) {
            $livenessFailures.Add("native leg: no 'datatype-leaf-M2 native row codec ACTIVE' line — nativeDataTypeLeafRowCodec never engaged") | Out-Null
        }
        if ($buildIdWarn -gt 0) {
            $livenessFailures.Add("native leg: $buildIdWarn build-id warning(s) — the DLL was rejected") | Out-Null
        }
        if ($fallback -gt 0) {
            $livenessFailures.Add("native leg: $fallback 'falling back' line(s) — a backend gave up") | Out-Null
        }
    }
    else {
        # java 腿必须干净：出现 ACTIVE 或 build-id 警告都说明开关漏了。
        if ($activeCount -gt 0) {
            $livenessFailures.Add("java leg: $activeCount ACTIVE line(s) — the OFF leg is not clean") | Out-Null
        }
        if ($buildIdWarn -gt 0) {
            $livenessFailures.Add("java leg: $buildIdWarn build-id warning(s) — native code was attempted") | Out-Null
        }
    }
}

if ($livenessFailures.Count -gt 0) {
    Write-Host ''
    Write-Host '== liveness FAILED'
    $livenessFailures | ForEach-Object { Write-Host ("   - {0}" -f $_) }
    if (-not $AllowDeadNative) {
        # 摘要比较在活性不成立时没有意义：两腿可能都是 java。直接失败，不写 PASS。
        $livenessSummary = @(
            "# L2 未分析基线 — 活性检查失败（摘要未参与判定）"
            "# corpus=$($corpusItem.Name) bytes=$($corpusItem.Length)"
            "# generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
            ''
            'engine|active_lines|table_active|abi_ok|buildid_warnings|fallback_lines'
        ) + @('java', 'native' | ForEach-Object {
            $l = $liveness[$_]
            "{0}|{1}|{2}|{3}|{4}|{5}" -f $_, $l.active, $l.tableActive, $l.abiOk, $l.buildIdWarn, $l.fallback
        }) + @(
            ''
            'failures:'
        ) + @($livenessFailures | ForEach-Object { "- $_" }) + @(
            ''
            'verdict=FAIL'
        )
        Set-Content -LiteralPath (Join-Path $Evidence 'summary.txt') -Value $livenessSummary -Encoding utf8
        $livenessSummary | ForEach-Object { Write-Host $_ }
        Write-Host "evidence: $Evidence"
        throw "liveness check failed — the summary comparison would be meaningless (see above)"
    }
    Write-Host '   (ignored: -AllowDeadNative)'
}
else {
    Write-Host ("== liveness ok (native ACTIVE={0}, abi={1}; java clean)" -f $liveness['native'].active, $ExpectedAbi)
}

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
    ("# liveness: native table ACTIVE={0} abi_ok={1} buildid_warn={2} fallback={3}; java active={4}" -f
        $liveness['native'].tableActive, $liveness['native'].abiOk,
        $liveness['native'].buildIdWarn, $liveness['native'].fallback,
        $liveness['java'].active)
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

