param(
    [string]$Worktree = "D:\prog\github\ghidra-l1btree",
    [string]$MainRepo = "D:\prog\github\ghidra",
    [string]$Evidence = "",
    [string]$SessionId = "",
    [string]$Gradle = "C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat",
    [ValidateSet(1,2,3,4,6,8,10,12,20)][int]$Rounds = 3,
    [ValidateSet('java','native')][string[]]$Modes = @('java','native'),
    [string]$CorpusPath = "C:\Program Files\Notepad++\notepad++.exe",
    [string]$ExpectedCorpusSha256 = "C52C9ED2EC6D0B5B3F243B29F2124F98DB56B6BA92BB42A9AF2665709464B3CF",
    [long]$ExpectedCorpusLength = 8546288,
    [int]$ExpectedDecompiled = 8811,
    [int[]]$ExportCaps = @(81647,400396,158277,21192),
    [string]$Processor = "x86:LE:64:default",
    [string]$ProcessName = "notepad++.exe",
    [switch]$SkipBuild,
    [switch]$SelfTest,
    [switch]$RecordOnly
)

$ErrorActionPreference = 'Stop'
$script:GateInvocation = $MyInvocation.Line
$repo = (Resolve-Path $Worktree).Path
$main = (Resolve-Path $MainRepo).Path
if (-not $Evidence) { $Evidence = Join-Path $repo 'docs\programdb\evidence\l1-btree\g6' }
$Evidence = [IO.Path]::GetFullPath($Evidence)
$utf8 = [Text.UTF8Encoding]::new($false)
$build = Join-Path $repo 'build\l1-btree-g6'
$native = Join-Path $repo 'native\ghidra-native'
$releaseDll = Join-Path $native 'target-l1table\release\ghidra_native.dll'
$mainJar = Join-Path $main 'Ghidra\Framework\DB\build\libs\DB.jar'
$mainDll = Join-Path $main 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$mainModelingJar = Join-Path $main 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
$wtJar = Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar'
$wtModelingJar = Join-Path $repo 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
$backup = Join-Path $build 'runtime-backup'
$toolsDir = Join-Path $repo 'docs\programdb\tools'
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$scripts = "$driverDir;$toolsDir"
$driver = Join-Path $toolsDir 'B1OpenCycleScript.java'
$exportScript = Join-Path $toolsDir 'ExportStateScriptCaps.java'
$comparator = Join-Path $toolsDir 'compare-db.ps1'
$headless = Join-Path $main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$sectionNames = @('program', 'functions', 'symbols', 'instructions', 'references', 'dataTypes', 'definedData', 'decompiled')
$buildId = Join-Path $repo 'Ghidra\Framework\DB\build\resources\main\ghidra_native_build.properties'
$script:FallbackPatterns = @(
    'LocalManagedBufferFile sources are not supported', 'falling back to Java BufferMgr',
    'WARN native-db:', 'L1 native table load failed',
    'L1-B1 native managed BufferMgr: crash recovery is NOT available yet',
    'REPORT SCRIPT ERROR'
)

function Write-Json([object]$Value, [string]$Path) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 10) + "`n", $utf8)
}

function Assert-NoFallback([string]$Text, [string]$Log) {
    foreach ($pattern in $script:FallbackPatterns) {
        if ($Text -match $pattern) { throw "fallback/warning pattern '$pattern' present in $Log" }
    }
}

function Assert-NativeDriver([string]$Text, [string]$Log, [bool]$ImportPhase = $false) {
    foreach ($marker in @(
        'B1_SWITCHES L0=true B1=true T1=true',
        'B1_RESULT PASS expectNative=true expectNativeTable=true',
        'B1_FUNCTIONAL readWrite=true undo=true redo=true'
    )) {
        if (-not $Text.Contains($marker)) { throw "missing exact native driver marker '$marker': $Log" }
    }
    if (-not $ImportPhase -and -not $Text.Contains('B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false')) {
        throw "missing exact native save marker: $Log"
    }
    $open = [regex]::Match($Text, 'B1_OPEN impl=NATIVE sourceClass=(db\.buffers\.LocalManagedBufferFile|null) handleCalls=(\d+)')
    if (-not $open.Success -or [long]$open.Groups[2].Value -le 0) { throw "native managed identity/traffic failed: $Log" }
    if (-not $ImportPhase -and $Text -notmatch 'B1_AFTER_SAVE impl=NATIVE sourceClass=db\.buffers\.LocalManagedBufferFile handleCalls=[1-9]\d*') {
        throw "native save did not retain LocalManagedBufferFile identity/traffic: $Log"
    }
    $tables = [regex]::Match($Text, 'B1_NATIVE_TABLES eligible=(\d+) native=(\d+) tableCalls=(\d+)')
    if (-not $tables.Success -or [int]$tables.Groups[1].Value -le 0 -or
        $tables.Groups[1].Value -ne $tables.Groups[2].Value -or [long]$tables.Groups[3].Value -le 0) {
        throw "NativeTableStorage coverage/traffic failed: $Log"
    }
    Assert-NoFallback $Text $Log
    return [pscustomobject]@{
        handleCalls = [long]$open.Groups[2].Value
        sourceClass = $open.Groups[1].Value
        eligibleTables = [int]$tables.Groups[1].Value
        nativeTables = [int]$tables.Groups[2].Value
        tableCalls = [long]$tables.Groups[3].Value
        tables = @([regex]::Matches($Text, '(?m)^B1_TABLE name=(\S+) supported=(\S+) storage=(\S+)\r?$') | ForEach-Object {
            [pscustomobject]@{ name=$_.Groups[1].Value; supported=$_.Groups[2].Value; storage=$_.Groups[3].Value }
        })
    }
}

function Assert-JavaDriver([string]$Text, [string]$Log, [bool]$ImportPhase = $false) {
    foreach ($marker in @(
        'B1_SWITCHES L0=false B1=false T1=false',
        'B1_RESULT PASS expectNative=false expectNativeTable=false',
        'B1_FUNCTIONAL readWrite=true undo=true redo=true'
    )) {
        if (-not $Text.Contains($marker)) { throw "missing exact Java driver marker '$marker': $Log" }
    }
    if (-not $ImportPhase -and -not $Text.Contains('B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false')) {
        throw "missing exact Java save marker: $Log"
    }
    $sourcePattern = if ($ImportPhase) { '(db\.buffers\.LocalManagedBufferFile|null)' } else { 'db\.buffers\.LocalManagedBufferFile' }
    if ($Text -notmatch "B1_OPEN impl=JAVA sourceClass=$sourcePattern handleCalls=0") {
        throw "OFF is not Java/zero native traffic: $Log"
    }
    if (-not $ImportPhase -and $Text -notmatch 'B1_AFTER_SAVE impl=JAVA sourceClass=db\.buffers\.LocalManagedBufferFile handleCalls=0') {
        throw "OFF save is not Java/zero native traffic: $Log"
    }
    $tables = [regex]::Match($Text, 'B1_NATIVE_TABLES eligible=(\d+) native=0 tableCalls=0')
    if (-not $tables.Success) {
        throw "OFF selected native tables or generated native table traffic: $Log"
    }
    Assert-NoFallback $Text $Log
    return [pscustomobject]@{
        handleCalls = 0
        sourceClass = $(if ($ImportPhase -and $Text -match 'B1_OPEN impl=JAVA sourceClass=null handleCalls=0') { 'null' } else { 'db.buffers.LocalManagedBufferFile' })
        eligibleTables = [int]$tables.Groups[1].Value
        nativeTables = 0; tableCalls = 0
        tables = @([regex]::Matches($Text, '(?m)^B1_TABLE name=(\S+) supported=(\S+) storage=(\S+)\r?$') | ForEach-Object {
            [pscustomobject]@{ name=$_.Groups[1].Value; supported=$_.Groups[2].Value; storage=$_.Groups[3].Value }
        })
    }
}

function Assert-ExporterSource([string]$Text, [string]$Log) {
    if (-not $Text.Contains("SCRIPT: $exportScript")) {
        throw "exporter source mismatch: expected pinned '$exportScript' in $Log (module-dir copies can shadow by name)"
    }
}

function Assert-Export([string]$Json, [string]$Log) {
    if (-not (Test-Path $Json)) { throw "export JSON missing: $Json" }
    $doc = Get-Content -LiteralPath $Json -Raw -Encoding UTF8 | ConvertFrom-Json
    if (@($doc.truncatedSections).Count -ne 0) { throw "truncated sections in $Json" }
    foreach ($name in $sectionNames) {
        if ($null -eq $doc.$name) { throw "missing export section $name in $Json" }
        if ($doc.$name.PSObject.Properties.Name -contains 'truncated' -and $doc.$name.truncated -eq $true) {
            throw "section $name is truncated in $Json"
        }
    }
    if ([int]$doc.decompiled.count -ne $ExpectedDecompiled -or @($doc.decompiled.items).Count -ne $ExpectedDecompiled) {
        throw "decompiled count expected=$ExpectedDecompiled actual=$($doc.decompiled.count) items=$(@($doc.decompiled.items).Count): $Json"
    }
    if ([int]$doc.functions.count -le 0 -or @($doc.functions.items).Count -ne [int]$doc.functions.count) {
        throw "golden/candidate function export is incomplete: $Json"
    }
    return $doc
}

function Assert-Corpus([string]$Path, [long]$ExpectedLength, [string]$ExpectedSha256) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "corpus missing: $Path" }
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -ne $ExpectedLength) { throw "corpus length mismatch: expected=$ExpectedLength actual=$($file.Length) path=$Path" }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($hash -ne $ExpectedSha256) { throw "corpus sha256 mismatch: expected=$ExpectedSha256 actual=$hash path=$Path" }
    return [pscustomobject]@{ path=$file.FullName; length=$file.Length; sha256=$hash }
}

function New-ExportCapArgs([int[]]$Caps) {
    if ($null -eq $Caps -or $Caps.Count -ne 4) { throw "export caps must contain exactly four integers, got $($Caps.Count)" }
    $zeroCount = @($Caps | Where-Object { $_ -eq 0 }).Count
    if ($zeroCount -eq 4) { return @() }
    if ($zeroCount -gt 0) { throw 'export caps must be all zero or all non-zero; partial caps would silently truncate the remaining sections' }
    return @('-maxSymbols',"$($Caps[0])",'-maxInstructions',"$($Caps[1])",'-maxReferences',"$($Caps[2])",'-maxDataTypes',"$($Caps[3])")
}

function Resolve-EvidenceDir([string]$Base, [string]$SessionId) {
    $target = Join-Path $Base $SessionId
    if (Test-Path -LiteralPath $target) {
        if (@(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) { throw "session already exists: $target" }
    }
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    return (Resolve-Path -LiteralPath $target).Path
}

function Assert-Semantics([string]$Golden, [string]$Candidate, [string]$Log, [string]$Json) {
    $text = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $comparator -Golden $Golden -Candidate $Candidate -OutJson $Json 2>&1
    $joined = $text -join "`n"
    [IO.File]::WriteAllText($Log, $joined)
    if ($LASTEXITCODE -ne 0 -or $joined -notmatch 'RESULT: PASS' -or $joined -notmatch 'SECTIONS: 8/8' -or
        $joined -notmatch 'KNOWN-ND=0' -or $joined -notmatch 'WHITELIST \(decompiled KNOWN-ND\): none' -or
        $joined -match '(?m)^RESULT: FAIL$|^\s*FAIL\b|\] FAIL\b|FAIL=[1-9]|KNOWN-ND [1-9]|ignored extra section') {
        throw "semantic compare failed: $Log"
    }
    $result = Get-Content -LiteralPath $Json -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($result.result -ne 'PASS' -or @($result.sections).Count -ne 8 -or @($result.sections | Where-Object status -ne 'PASS').Count -ne 0) {
        throw "comparator JSON is not 8/8 PASS: $Json"
    }
}

function Get-PairOrder([int]$Pair) {
    if ($Pair -lt 1) { throw "pair must be >= 1, got $Pair" }
    if ($Pair % 2 -eq 1) { return @('java','native') }
    return @('native','java')
}

function Get-Margin([double]$OffMedian) {
    if ($OffMedian -le 0) { throw "OFF median must be positive, got $OffMedian" }
    return 0.10 * $OffMedian
}

function Assert-BothLegs([string[]]$Modes) {
    $java = @($Modes | Where-Object { $_ -eq 'java' }).Count
    $native = @($Modes | Where-Object { $_ -eq 'native' }).Count
    if ($Modes.Count -ne 2 -or $java -ne 1 -or $native -ne 1) {
        throw "gate verdict requires exactly one java and one native mode, got $($Modes -join ',') modes"
    }
}

function Assert-OffOnlyModes([string[]]$Modes) {
    if ($Modes.Count -ne 1 -or $Modes[0] -ne 'java') {
        throw "OFF-only mode must be java, got '$($Modes -join ',')'"
    }
}

function New-CycleStatsDoc([object]$Stats, [double]$Margin, [object]$Verdict) {
    return [pscustomobject]@{
        n=$Stats.n; offMedian=$Stats.offMedian; onMedian=$Stats.onMedian; margin=$Margin
        mean=$Stats.mean; median=$Stats.median; p90=$Stats.p90; sd=$Stats.sd
        u95=$Stats.u95; lower95=$Stats.lower95; mde=$Stats.mde
        verdict=$Verdict.state; reason=$Verdict.reason
    }
}

function New-GateSummaryLine([string[]]$Modes, [int]$Rounds, [object]$Verdict = $null) {
    if ($Modes.Count -eq 2) {
        if ($null -eq $Verdict) { throw 'dual-mode summary requires a verdict' }
        $overall = [string]$Verdict.overall
        $importState = [string]$Verdict.cycles.import.verdict
        $openState = [string]$Verdict.cycles.open.verdict
        return "G6_DUAL_CYCLE $overall import=$importState open=$openState n=$($Verdict.n) marginImport=$($Verdict.margins.import) marginOpen=$($Verdict.margins.open) resolution=$($Verdict.resolution) sections=8/8 knownNd=0 fallbackWarnings=0 truncation=0"
    }
    return "G6_OFF_ONLY mode=$($Modes[0]) rounds=$Rounds"
}

$script:T95Table = @(0.0,
    6.313752, 2.919986, 2.353363, 2.131847, 2.015048, 1.943180, 1.894579, 1.859548, 1.833113, 1.812461,
    1.795885, 1.782288, 1.770933, 1.761310, 1.753050, 1.745884, 1.739607, 1.734064, 1.729133, 1.724718,
    1.720743, 1.717144, 1.713872, 1.710882, 1.708141, 1.705618, 1.703288, 1.701131, 1.699127, 1.697261)

function Get-TQuantile95([int]$Df) {
    if ($Df -lt 1 -or $Df -gt 30) { throw "t table does not cover df=$Df (supported 1..30)" }
    return [double]$script:T95Table[$Df]
}

function Measure-PairedStats([double[]]$Off, [double[]]$On) {
    if ($null -eq $Off -or $null -eq $On) { throw 'paired stats require both legs' }
    if ($Off.Count -ne $On.Count) { throw "paired stats length mismatch: off=$($Off.Count) on=$($On.Count)" }
    $n = $Off.Count
    if ($n -lt 1) { throw 'paired stats require at least one pair' }
    $deltas = @(for ($i = 0; $i -lt $n; $i++) { [double]($On[$i] - $Off[$i]) })
    $offStats = Measure-WallStats $Off
    $onStats = Measure-WallStats $On
    $dStats = Measure-WallStats $deltas
    $sorted = @($deltas | Sort-Object)
    $p90Index = [int][math]::Ceiling(0.9 * $n)
    $p90 = [double]$sorted[$p90Index - 1]
    if ($n -gt 1) {
        $t = Get-TQuantile95 ($n - 1)
        $se = $dStats.sd / [math]::Sqrt($n)
        $u95 = [double]($dStats.mean + $t * $se)
        $lower95 = [double]($dStats.mean - $t * $se)
        $mde = [double](2.8 * $se)
    }
    else {
        # n=1 has no t quantile; record-only runs use the point value and
        # Get-CycleVerdict still returns UNDECIDED for n<3.
        $se = 0.0
        $u95 = [double]$dStats.mean
        $lower95 = [double]$dStats.mean
        $mde = 0.0
    }
    return [pscustomobject]@{
        n=$n; deltas=$deltas; mean=$dStats.mean; median=$dStats.median; p90=$p90; sd=$dStats.sd
        u95=$u95; lower95=$lower95
        mde=$mde; offMedian=$offStats.median; onMedian=$onStats.median
    }
}

function Measure-OffOff([double[]]$Values) {
    if ($null -eq $Values -or $Values.Count -ne 6) {
        throw "off-off dispersion requires exactly 6 values, got $($Values.Count)"
    }
    $stats = Measure-WallStats $Values
    return [pscustomobject]@{
        range=$stats.range; sd=$stats.sd
        pairDeltas=@(
            [double]($Values[1] - $Values[0])
            [double]($Values[3] - $Values[2])
            [double]($Values[5] - $Values[4])
        )
    }
}

function Get-Resolution([double]$RangeImport, [double]$RangeOpen) {
    if ($RangeImport -lt 0 -or $RangeOpen -lt 0) { throw 'off-off ranges must be non-negative' }
    if ($RangeImport -gt 2.0 -or $RangeOpen -gt 2.0) { return 'low' }
    return 'high'
}

function Get-CycleVerdict([object]$Stats, [double]$Margin, [double]$OffOffRange = 0.0) {
    if ($null -eq $Stats) { throw 'verdict requires stats' }
    if ($Margin -le 0) { throw "margin must be positive, got $Margin" }
    if ($OffOffRange -lt 0) { throw "off-off range must be non-negative, got $OffOffRange" }
    $n = [int]$Stats.n
    $mean = [double]$Stats.mean
    $lateFail = ($mean -ge $Margin) -and (($mean - $Margin) -gt (2.0 * $OffOffRange))
    if ($n -lt 3) {
        return [pscustomobject]@{ state='UNDECIDED'; reason='n<3'; margin=$Margin; n=$n }
    }
    # DA70: 3-pair runs must not claim PASS when the gap is inside the
    # OFF-OFF noise resolution.  range > 2.0 s is low resolution; a gap
    # smaller than 2x the observed OFF-OFF range is also unresolved.
    $lowResolution = ($OffOffRange -gt 2.0) -or ($mean -lt (2.0 * $OffOffRange))
    if ($lowResolution) {
        if ($lateFail) { return [pscustomobject]@{ state='FAIL'; reason='low-resolution-early-stop'; margin=$Margin; n=$n } }
        return [pscustomobject]@{ state='UNDECIDED'; reason='low-resolution'; margin=$Margin; n=$n }
    }
    if ([double]$Stats.u95 -lt $Margin) { return [pscustomobject]@{ state='PASS'; reason='u95<margin'; margin=$Margin; n=$n } }
    if ($mean -ge $Margin) { return [pscustomobject]@{ state='FAIL'; reason='mean>=margin'; margin=$Margin; n=$n } }
    return [pscustomobject]@{ state='UNDECIDED'; reason='within-noise'; margin=$Margin; n=$n }
}

function Measure-WallStats([double[]]$Values) {
    $sorted = @($Values | Sort-Object)
    $n = $sorted.Count
    if ($n -lt 1) { throw 'wall-clock stats require at least one sample' }
    $mean = [double](($Values | Measure-Object -Average).Average)
    $median = if ($n % 2 -eq 1) { [double]$sorted[[int](($n - 1) / 2)] } else { [double](($sorted[[int]($n / 2) - 1] + $sorted[[int]($n / 2)]) / 2.0) }
    $sumSq = 0.0
    foreach ($value in $Values) { $sumSq += ($value - $mean) * ($value - $mean) }
    $sd = if ($n -gt 1) { [math]::Sqrt($sumSq / ($n - 1)) } else { 0.0 }
    return [pscustomobject]@{ mean=$mean; median=$median; sd=$sd; min=[double]$sorted[0]; max=[double]$sorted[$n - 1]; range=[double]($sorted[$n - 1] - $sorted[0]) }
}

function Invoke-G6SelfTest {
    $script:results = @()
    function Expect-Rejected([string]$Name, [scriptblock]$Body, [string]$Expected) {
        try { & $Body | Out-Null; throw "negative control unexpectedly accepted: $Name" }
        catch {
            if ($_.Exception.Message -like "*unexpectedly accepted*") { throw }
            if ($_.Exception.Message -notlike "*$Expected*") { throw "wrong rejection for ${Name}: $($_.Exception.Message)" }
            $script:results += [pscustomobject]@{ control=$Name; result='REJECTED'; expected=$Expected; actual=$_.Exception.Message }
        }
    }
    function Expect-Close([string]$Name, [double]$Actual, [double]$Expected, [double]$Tolerance) {
        if ([math]::Abs($Actual - $Expected) -gt $Tolerance) {
            throw "wrong value for ${Name}: expected=$Expected actual=$Actual tolerance=$Tolerance"
        }
        $script:results += [pscustomobject]@{ control=$Name; result='ACCEPTED'; actual=$Actual }
    }
    function Expect-State([string]$Name, [scriptblock]$Body, [string]$Expected) {
        $actual = & $Body
        if ($null -eq $actual -or -not $actual.PSObject.Properties['state']) { throw "missing state for ${Name}" }
        if ($actual.state -ne $Expected) { throw "wrong state for ${Name}: expected=$Expected actual=$($actual.state) reason=$($actual.reason)" }
        $script:results += [pscustomobject]@{ control=$Name; result='ACCEPTED'; state=$actual.state }
    }
    $dir = Join-Path $Evidence 'self-test'
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $corpusFixture = Join-Path $dir 'corpus-fixture.bin'
    [IO.File]::WriteAllBytes($corpusFixture, [byte[]](1..16))
    $corpusFixtureHash = (Get-FileHash -LiteralPath $corpusFixture -Algorithm SHA256).Hash
    Expect-Rejected 'corpus-missing'    { Assert-Corpus (Join-Path $dir 'nope.bin') 16 $corpusFixtureHash } 'corpus missing'
    Expect-Rejected 'corpus-length'     { Assert-Corpus $corpusFixture 17 $corpusFixtureHash } 'corpus length'
    Expect-Rejected 'corpus-sha'        { Assert-Corpus $corpusFixture 16 ('0' * 64) } 'corpus sha256'
    $occupied = Join-Path $dir 'occupied-session'
    New-Item -ItemType Directory -Force -Path $occupied | Out-Null
    [IO.File]::WriteAllText((Join-Path $occupied 'x.txt'), 'x')
    Expect-Rejected 'session-occupied' { Resolve-EvidenceDir $dir 'occupied-session' } 'session'
    Expect-Rejected 'offonly-no-gate'   { Assert-BothLegs @('java') } 'modes'
    Expect-Rejected 'offonly-no-gate-0' { Assert-BothLegs @() } 'modes'
    $offLine = New-GateSummaryLine @('java') 3
    if ($offLine -match 'PASS') { throw "OFF-only summary must not contain PASS, got '$offLine'" }
    $script:results += [pscustomobject]@{ control='offonly-summary-no-pass'; result='ACCEPTED' }
    $null = Assert-BothLegs @('java','native')
    $script:results += [pscustomobject]@{ control='bothlegs-accepted'; result='ACCEPTED' }
    # P5 统计与控制（Task 2）：d=1..10 的配对差
    $zeroOff = @(1..10 | ForEach-Object { 0.0 })
    $d1To10 = @(1..10 | ForEach-Object { [double]$_ })
    $p5 = Measure-PairedStats $zeroOff $d1To10
    Expect-Close 'stats-t95-df9' (Get-TQuantile95 9) 1.833113 1e-6
    Expect-Close 'stats-paired-mean' $p5.mean 5.5 1e-9
    Expect-Close 'stats-paired-sd' $p5.sd 3.027650 1e-5
    Expect-Close 'stats-paired-u95' $p5.u95 7.255 1e-3
    Expect-Close 'stats-paired-p90' $p5.p90 9.0 1e-9
    Expect-Close 'stats-paired-mde' $p5.mde 2.681 1e-3
    Expect-State 'verdict-pass' { Get-CycleVerdict $p5 10.0 0.0 } 'PASS'
    $p5b = Measure-PairedStats $zeroOff @(5..14 | ForEach-Object { [double]$_ })
    Expect-State 'verdict-undecided' { Get-CycleVerdict $p5b 10.0 0.0 } 'UNDECIDED'
    $p5c = Measure-PairedStats $zeroOff @(10..19 | ForEach-Object { [double]$_ })
    Expect-State 'verdict-fail' { Get-CycleVerdict $p5c 10.0 0.0 } 'FAIL'
    $p5n2 = Measure-PairedStats @(0.0,0.0) @(1.0,2.0)
    Expect-State 'verdict-n-below-3' { Get-CycleVerdict $p5n2 10.0 0.0 } 'UNDECIDED'
    $p5earlyFail = Measure-PairedStats @(0.0,0.0,0.0) @(30.0,31.0,32.0)
    Expect-State 'verdict-early-fail-n3' { Get-CycleVerdict $p5earlyFail 10.0 2.0 } 'FAIL'
    $p1 = Measure-PairedStats @(0.0) @(5.0)
    Expect-State 'verdict-n1-undecided' { Get-CycleVerdict $p1 10.0 0.0 } 'UNDECIDED'
    $p5earlyUndecided = Measure-PairedStats @(0.0,0.0,0.0) @(9.0,9.5,10.0)
    Expect-State 'verdict-early-undecided-n3' { Get-CycleVerdict $p5earlyUndecided 10.0 2.0 } 'UNDECIDED'
    $p3pass = Measure-PairedStats @(0.0,0.0,0.0) @(0.8,1.0,1.2)
    Expect-State 'verdict-three-pair-pass' { Get-CycleVerdict $p3pass 10.0 0.5 } 'PASS'
    $p3noise = Measure-PairedStats @(0.0,0.0,0.0) @(0.5,1.0,1.5)
    Expect-State 'verdict-three-pair-within-noise' { Get-CycleVerdict $p3noise 10.0 1.0 } 'UNDECIDED'
    $p3low = Measure-PairedStats @(0.0,0.0,0.0) @(0.5,3.5,0.5)
    Expect-State 'verdict-three-pair-low-resolution' { Get-CycleVerdict $p3low 10.0 3.0 } 'UNDECIDED'
    # 全 0 = 不传参，WinHelloCPP 路径必须逐字节不变
    $defaultArgs = New-ExportCapArgs @(0,0,0,0)
    if (@($defaultArgs).Count -ne 0) { throw "all-zero caps must yield no args, got $($defaultArgs -join ' ')" }
    $script:results += [pscustomobject]@{ control='exportcaps-default-empty'; result='ACCEPTED' }
    # 任一非 0 = 四个参数全传（避免半传导致某 section 仍截断）
    $capArgs = New-ExportCapArgs @(400000,400000,400000,20000)
    if (@($capArgs).Count -ne 8) { throw "expected 8 export cap args, got $(@($capArgs).Count)" }
    if ($capArgs -notcontains '-maxInstructions' -or $capArgs -notcontains '400000') {
        throw "export cap args malformed: $($capArgs -join ' ')"
    }
    $script:results += [pscustomobject]@{ control='exportcaps-explicit'; result='ACCEPTED' }
    # 半传必须被拒绝：只给 instructions 上限会让 symbols/references 静默截断
    Expect-Rejected 'exportcaps-partial' { New-ExportCapArgs @(0,400000,0,0) } 'caps'
    $nativeText = @(
        'B1_OPEN impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=10',
        'B1_SWITCHES L0=true B1=true T1=true',
        'B1_NATIVE_TABLES eligible=8 native=8 tableCalls=20',
        'B1_FUNCTIONAL readWrite=true undo=true redo=true',
        'B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false',
        'B1_AFTER_SAVE impl=NATIVE sourceClass=db.buffers.LocalManagedBufferFile handleCalls=10',
        'B1_RESULT PASS expectNative=true expectNativeTable=true'
    ) -join "`n"
    Expect-Rejected 'missing-native-marker' { Assert-NativeDriver ($nativeText -replace 'B1_SWITCHES[^\n]+', '') 'fixture' } 'missing exact native driver marker'
    Expect-Rejected 'missing-native-traffic' { Assert-NativeDriver ($nativeText -replace 'handleCalls=10', 'handleCalls=0') 'fixture' } 'identity/traffic failed'
    Expect-Rejected 'native-fallback-warn' { Assert-NativeDriver ($nativeText + "`nWARN native-db: fallback") 'fixture' } 'fallback/warning pattern'
    Expect-Rejected 'java-native-traffic' { Assert-JavaDriver (($nativeText -replace 'B1_OPEN[^\n]+', 'B1_OPEN impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=1' -replace 'B1_AFTER_SAVE[^\n]+', 'B1_AFTER_SAVE impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0') -replace 'L0=true B1=true T1=true', 'L0=false B1=false T1=false' -replace 'native=8 tableCalls=20', 'native=0 tableCalls=0' -replace 'expectNative=true', 'expectNative=false' -replace 'expectNativeTable=true', 'expectNativeTable=false') 'fixture' } 'zero native traffic'
    $javaOffText = ($nativeText -replace 'B1_OPEN[^\n]+', 'B1_OPEN impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0' -replace 'B1_AFTER_SAVE[^\n]+', 'B1_AFTER_SAVE impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile handleCalls=0') -replace 'L0=true B1=true T1=true', 'L0=false B1=false T1=false' -replace 'native=8 tableCalls=20', 'native=0 tableCalls=0' -replace 'expectNative=true', 'expectNative=false' -replace 'expectNativeTable=true', 'expectNativeTable=false'
    $javaOff = Assert-JavaDriver $javaOffText 'fixture'
    if ($javaOff.eligibleTables -ne 8) { throw "Java eligible table metric was not parsed: $($javaOff.eligibleTables)" }
    $export = [ordered]@{ truncatedSections=@('functions') }
    foreach ($name in $sectionNames) { $export[$name] = [pscustomobject]@{ truncated=$false; count=86; items=@(1..86) } }
    $json = Join-Path $dir 'truncated.json'
    Write-Json $export $json
    Expect-Rejected 'exporter-truncation' { Assert-Export $json 'fixture' } 'truncated sections'
    $export.truncatedSections = @()
    $export.functions.truncated = $true
    Write-Json $export $json
    Expect-Rejected 'exporter-section-truncation' { Assert-Export $json 'fixture' } 'is truncated'
    Expect-Close 'margin-10pct' (Get-Margin 89.6015) 8.96015 1e-9
    $abbaOdd = @(Get-PairOrder 1)
    if (($abbaOdd -join ',') -ne 'java,native') { throw "wrong odd pair order: $($abbaOdd -join ',')" }
    $script:results += [pscustomobject]@{ control='abba-odd'; result='ACCEPTED' }
    $abbaEven = @(Get-PairOrder 2)
    if (($abbaEven -join ',') -ne 'native,java') { throw "wrong even pair order: $($abbaEven -join ',')" }
    $script:results += [pscustomobject]@{ control='abba-even'; result='ACCEPTED' }
    Expect-Rejected 'bothlegs-duplicate' { Assert-BothLegs @('java','java') } 'modes'
    $passFixture = [pscustomobject]@{
        overall='PASS'; n=10; resolution='high'
        cycles=[pscustomobject]@{ import=[pscustomobject]@{verdict='PASS'}; open=[pscustomobject]@{verdict='PASS'} }
        margins=[pscustomobject]@{ import=8.960; open=32.498 }
    }
    $passLine = New-GateSummaryLine @('java','native') 10 $passFixture
    if ($passLine -notmatch 'PASS') { throw "PASS summary line lost PASS: $passLine" }
    $script:results += [pscustomobject]@{ control='summary-pass-contains-pass'; result='ACCEPTED' }
    $undecidedFixture = [pscustomobject]@{
        overall='UNDECIDED'; n=10; resolution='unknown'
        cycles=[pscustomobject]@{ import=[pscustomobject]@{verdict='UNDECIDED'}; open=[pscustomobject]@{verdict='UNDECIDED'} }
        margins=[pscustomobject]@{ import=8.960; open=32.498 }
    }
    $undecidedLine = New-GateSummaryLine @('java','native') 10 $undecidedFixture
    if ($undecidedLine -match 'PASS') { throw "UNDECIDED summary line must not contain PASS: $undecidedLine" }
    $script:results += [pscustomobject]@{ control='summary-undecided-no-pass'; result='ACCEPTED' }
    $failFixture = [pscustomobject]@{
        overall='FAIL'; n=10; resolution='high'
        cycles=[pscustomobject]@{ import=[pscustomobject]@{verdict='FAIL'}; open=[pscustomobject]@{verdict='UNDECIDED'} }
        margins=[pscustomobject]@{ import=8.960; open=32.498 }
    }
    $failLine = New-GateSummaryLine @('java','native') 10 $failFixture
    if ($failLine -match 'PASS') { throw "FAIL summary line must not contain PASS: $failLine" }
    $script:results += [pscustomobject]@{ control='summary-fail-no-pass'; result='ACCEPTED' }
    Expect-Rejected 'offonly-native-refused' { Assert-OffOnlyModes @('native') } 'java'
    $predHigh = Measure-OffOff @(10.0,10.0,10.0,11.9,10.0,10.0)
    if ((Get-Resolution $predHigh.range 0.0) -ne 'high') { throw "1.9 s range must be high resolution: $($predHigh.range)" }
    $script:results += [pscustomobject]@{ control='predispersion-high'; result='ACCEPTED'; range=$predHigh.range }
    $predLow = Measure-OffOff @(10.0,12.5,10.0,10.0,10.0,10.0)
    if ((Get-Resolution 0.0 $predLow.range) -ne 'low') { throw "2.5 s range must be low resolution: $($predLow.range)" }
    $script:results += [pscustomobject]@{ control='predispersion-low'; result='ACCEPTED'; range=$predLow.range }
    Expect-State 'lowres-pass-downgraded' { Get-CycleVerdict $p5 10.0 2.5 } 'UNDECIDED'
    $p5lowFail = Measure-PairedStats $zeroOff @(30..39 | ForEach-Object { [double]$_ })
    Expect-State 'lowres-fail-guard' { Get-CycleVerdict $p5lowFail 10.0 2.1 } 'FAIL'
    $p5lowNear = Measure-PairedStats $zeroOff @(7..16 | ForEach-Object { [double]$_ })
    Expect-State 'lowres-fail-near' { Get-CycleVerdict $p5lowNear 10.0 2.1 } 'UNDECIDED'
    $positive = Get-CycleVerdict $p5 10.0 0.0
    if ($positive.state -ne 'PASS') { throw "positive verdict fixture failed: $($positive.state)" }
    # 正控制：真实 WinHelloCPP 仍通过——保证旧证据链可复现
    $winHello = 'D:\prog\github\ghidra\GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
    if (Test-Path $winHello) {
        $null = Assert-Corpus $winHello 110592 '7A98A934DE5F578C3A547AF873221B221D037BAFA87CEEE71DD4F089DD228202'
        $script:results += [pscustomobject]@{ control='winhello-accepted'; result='ACCEPTED' }
    }
    $null = Assert-Corpus $CorpusPath $ExpectedCorpusLength $ExpectedCorpusSha256
    $script:results += [pscustomobject]@{ control='pinned-corpus-accepted'; result='ACCEPTED' }
    # 正控制：默认处理器必须是 64 位——notepad++ 在 Program Files 下是 x86-64
    if ($Processor -ne 'x86:LE:64:default') { throw "default processor must be x86:LE:64:default, got '$Processor'" }
    $script:results += [pscustomobject]@{ control='default-processor-64bit'; result='ACCEPTED' }
    Write-Json ([pscustomobject]@{ result='PASS'; controls=$script:results; positiveControl=$positive }) (Join-Path $dir 'summary.json')
    "G6_SELF_TEST PASS controls=$($script:results.Count)/$($script:results.Count) positiveControl=PASS" | Set-Content -Encoding UTF8 (Join-Path $dir 'gate-summary.txt')
    Write-Host "G6_SELF_TEST PASS controls=$($script:results.Count)/$($script:results.Count) positiveControl=PASS"
}

if ($SelfTest) { Invoke-G6SelfTest; return }
if ($Modes.Count -eq 1) { Assert-OffOnlyModes $Modes } else { Assert-BothLegs $Modes }
if (-not $SessionId) {
    $commit8 = ((& git -C $repo rev-parse --short=8 HEAD) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or -not $commit8) { throw 'cannot resolve session commit id' }
    $SessionId = (Get-Date).ToString('yyyyMMdd-HHmm') + '-' + $commit8
}
$Evidence = Resolve-EvidenceDir $Evidence $SessionId

function Write-GateProvenance([string]$Repo, [string]$EvidencePath) {
    $head = (& git -C $Repo rev-parse HEAD)
    if ($LASTEXITCODE -ne 0 -or -not $head) { throw 'cannot resolve gate source HEAD' }
    $branch = (& git -C $Repo branch --show-current)
    if ($LASTEXITCODE -ne 0) { throw 'cannot resolve gate source branch' }
    $nativeTracked = @(& git -C $Repo ls-files -- native/ghidra-native/src native/ghidra-native/include native/ghidra-native/tests)
    if ($LASTEXITCODE -ne 0) { throw 'cannot enumerate native gate sources' }
    $relativePaths = @(
        'Ghidra/Framework/DB/src/main/java/db/DBRecord.java',
        'Ghidra/Framework/DB/src/main/java/db/DBRecordCodec.java',
        'Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java',
        'Ghidra/Framework/DB/src/main/java/db/Schema.java',
        'Ghidra/Framework/DB/src/main/java/db/Table.java',
        'Ghidra/Framework/DB/src/main/java/db/TableStorage.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/ChangeMap.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/ChangeMapFile.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/LocalManagedBufferFile.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/ManagedBufferFile.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferBackend.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/NativeChangeMapBackend.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/NativeKernelLoader.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/NativeRecoveryBackend.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/NativeVersionBackend.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/NativeVersionFileHandler.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryFile.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/RecoveryMgr.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/VersionFile.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/VersionHandler.java',
        'Ghidra/Framework/DB/src/main/java/db/buffers/VersionHandlers.java',
        'Ghidra/Framework/DB/ghidra_scripts/ExportStateScript.java',
        'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/references/BigRefListV0.java',
        'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/references/RefListV0.java',
        'docs/programdb/tools/B1OpenCycleScript.java',
        'docs/programdb/tools/compare-db.ps1',
        'docs/programdb/tools/run-l1-btree-g6.ps1',
        'native/ghidra-native/Cargo.toml',
        'native/ghidra-native/Cargo.lock',
        'native/ghidra-native/build.gradle',
        'Ghidra/Framework/DB/build.gradle',
        'Ghidra/Framework/SoftwareModeling/build.gradle'
    ) + @($nativeTracked | Where-Object { $_ -match '\.(rs|h)$' })
    $relativePaths = @($relativePaths | Sort-Object -Unique)
    $files = @(foreach ($relativePath in $relativePaths) {
        $fullPath = Join-Path $Repo ($relativePath -replace '/', '\')
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { throw "gate source missing: $relativePath" }
        $file = Get-Item -LiteralPath $fullPath
        [pscustomobject]@{ path=$relativePath.Replace('\','/'); length=$file.Length; sha256=(Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash }
    })
    $invocation = $script:GateInvocation
    if ([string]::IsNullOrWhiteSpace($invocation)) {
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
        $invocation = $process.CommandLine
    }
    if ([string]::IsNullOrWhiteSpace($invocation)) { throw 'top-level gate invocation is empty' }
    [IO.File]::WriteAllText((Join-Path $EvidencePath 'gate-command.txt'), $invocation + "`n", $utf8)
    Write-Json ([ordered]@{
        schemaVersion=1; generatedAtUtc=[DateTime]::UtcNow.ToString('o'); worktree=$Repo
        branch=($branch -join ''); head=($head -join '').Trim(); invocation=$invocation
        hashAlgorithm='SHA256'; fileCount=$files.Count; files=$files
    }) (Join-Path $EvidencePath 'source-hashes.json')
}

function Assert-MainTrackedClean {
    git -C $main diff --quiet
    if ($LASTEXITCODE -ne 0) { throw 'main repository has tracked unstaged changes' }
    git -C $main diff --cached --quiet
    if ($LASTEXITCODE -ne 0) { throw 'main repository has tracked staged changes' }
}

function Restore-Backup([string]$Path) {
    $targets = @(
        @{ Backup=(Join-Path $Path 'DB.jar'); Target=$mainJar; Label='DB.jar' },
        @{ Backup=(Join-Path $Path 'ghidra_native.dll'); Target=$mainDll; Label='ghidra_native.dll' },
        @{ Backup=(Join-Path $Path 'SoftwareModeling.jar'); Target=$mainModelingJar; Label='SoftwareModeling.jar' }
    )
    foreach ($item in $targets) {
        $deadline = (Get-Date).AddSeconds(15)
        while ($true) {
            try {
                Copy-Item -LiteralPath $item.Backup -Destination $item.Target -Force -ErrorAction Stop
                if ((Get-FileHash -LiteralPath $item.Backup).Hash -ne (Get-FileHash -LiteralPath $item.Target).Hash) { throw 'restored hash mismatch' }
                break
            }
            catch {
                if ((Get-Date) -ge $deadline) { throw "runtime restore failed for $($item.Label): $($_.Exception.Message)" }
                Start-Sleep -Milliseconds 200
            }
        }
    }
    Get-Item $mainJar,$mainDll,$mainModelingJar | ForEach-Object {
        [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Path 'restored-hashes.json')
}

function Invoke-Logged([string]$Log, [string]$Exe, [string[]]$Arguments, [string]$WorkingDirectory = $repo) {
    $quoted = foreach ($argument in $Arguments) { if ($argument -match '\s') { '"' + $argument + '"' } else { $argument } }
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($quoted -join ' ')
    $info.WorkingDirectory = $WorkingDirectory
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $text = $stdoutTask.Result + $stderrTask.Result
    [IO.File]::WriteAllText($Log, $text)
    Write-Host $text
    if ($process.ExitCode -ne 0) { throw "command failed exit=$($process.ExitCode): $Exe log=$Log" }
}

function Set-Mode([string]$Mode) {
    # L0/B1/T1 are the only mode differences; all are false for a warning-free Java OFF.
    $common = "-Xmx2g -Dghidra.db.nativeBufferMgr.dll=$mainDll -Dghidra.db.nativeTable.dll=$mainDll --enable-native-access=ALL-UNNAMED"
    if ($Mode -eq 'native') {
        $env:GHIDRA_JAVA_OPTIONS = $common + ' -Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true'
    }
    elseif ($Mode -eq 'java') {
        $env:GHIDRA_JAVA_OPTIONS = $common + ' -Dghidra.db.nativeBufferMgr.enabled=false -Dghidra.db.nativeManaged.enabled=false -Dghidra.db.nativeTable.enabled=false'
    }
    else { throw "unknown mode $Mode" }
    if ($env:GHIDRA_JAVA_OPTIONS -match 'StartFlightRecording|JFR') { throw 'JFR is forbidden in G6' }
}

function Write-Cmd([string]$Path, [string[]]$HeadlessArgList) {
    $quoted = @($HeadlessArgList | ForEach-Object { '"' + ($_ -replace '"','\"') + '"' }) -join ' '
    [IO.File]::WriteAllText($Path, "@echo off`r`ncall `"$headless`" $quoted`r`nexit /b %errorlevel%`r`n")
}

function Invoke-Headless([string]$Project, [string[]]$ScriptArgs, [string]$Log, [string]$Mode, [bool]$Analyze = $false) {
    Set-Mode $Mode
    $argsList = @($Project, 'proj1') + $(if ($Analyze) { @() } else { @('-noanalysis') }) + @('-scriptPath', $scripts) + $ScriptArgs
    Write-Cmd "$Log.cmd" $argsList
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process cmd.exe -ArgumentList @('/d','/c',"`"$Log.cmd`"") -NoNewWindow -Wait -PassThru -RedirectStandardOutput "$Log.stdout" -RedirectStandardError "$Log.stderr"
    $watch.Stop()
    $text = [IO.File]::ReadAllText("$Log.stdout") + [IO.File]::ReadAllText("$Log.stderr")
    [IO.File]::WriteAllText($Log, $text)
    Remove-Item -LiteralPath "$Log.stdout","$Log.stderr" -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0) { throw "headless failure exit=$($p.ExitCode): $Log" }
    Assert-NoFallback $text $Log
    return [pscustomobject]@{ text=$text; wallSeconds=[math]::Round($watch.Elapsed.TotalSeconds,3) }
}

Write-GateProvenance -Repo $repo -EvidencePath $Evidence
Assert-MainTrackedClean
$corpus = Assert-Corpus $CorpusPath $ExpectedCorpusLength $ExpectedCorpusSha256
Write-Json ([pscustomobject]@{ path=$corpus.path; length=$corpus.length; sha256=$corpus.sha256; expectedDecompiled=$ExpectedDecompiled }) (Join-Path $Evidence 'corpus.json')

# Recover from forced termination before cleaning the work directory.
if (Test-Path $backup) { Restore-Backup $backup }
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Path $backup | Out-Null
Copy-Item $mainJar (Join-Path $backup 'DB.jar')
Copy-Item $mainDll (Join-Path $backup 'ghidra_native.dll')
Copy-Item $mainModelingJar (Join-Path $backup 'SoftwareModeling.jar')
Get-Item $mainJar,$mainDll,$mainModelingJar | ForEach-Object {
    [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $backup 'original-hashes.json')
$originalDriverHash = (Get-FileHash $driver).Hash
$originalComparatorHash = (Get-FileHash $comparator).Hash
$hadBuildId = Test-Path $buildId
$originalBuildId = if ($hadBuildId) { [IO.File]::ReadAllBytes($buildId) } else { $null }
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$runs = @()
$goldenJson = $null
try {
    if (-not $SkipBuild) {
        Invoke-Logged (Join-Path $Evidence 'cargo-build.txt') 'cargo' @('build','--release','--target-dir','target-l1table') $native
        Invoke-Logged (Join-Path $Evidence 'gradle-jars.txt') $Gradle @('-p',$repo,':DB:jar',':SoftwareModeling:jar','--configure-on-demand','--console=plain') $repo
    }
    foreach ($path in @($releaseDll,$wtJar,$wtModelingJar)) { if (-not (Test-Path $path)) { throw "runtime artifact missing: $path" } }
    New-Item -ItemType Directory -Force -Path (Split-Path $buildId -Parent) | Out-Null
    $dllHash = (Get-FileHash $releaseDll).Hash
    [IO.File]::WriteAllText($buildId, "ghidra.native.kernel.sha256=$dllHash`n")
    Invoke-Logged (Join-Path $Evidence 'jar-build-id.txt') 'jar.exe' @('uf',$wtJar,'-C',(Split-Path $buildId -Parent),'ghidra_native_build.properties') $repo
    Get-Item $wtJar,$wtModelingJar,$releaseDll | ForEach-Object {
        [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Evidence 'runtime-hashes.json')
    if ($wtJar -ne $mainJar) { Copy-Item $wtJar $mainJar -Force }
    if ($wtModelingJar -ne $mainModelingJar) { Copy-Item $wtModelingJar $mainModelingJar -Force }
    if ($releaseDll -ne $mainDll) { Copy-Item $releaseDll $mainDll -Force }

    $goldenDir = Join-Path $Evidence 'java-golden'
    New-Item -ItemType Directory -Force -Path $goldenDir | Out-Null
    $goldenProject = Join-Path $build 'java-golden\project'
    New-Item -ItemType Directory -Force -Path $goldenProject | Out-Null
    $goldenImport = Invoke-Headless $goldenProject @('-import',$CorpusPath,'-processor',$Processor) (Join-Path $goldenDir 'import.log') 'java' $true
    $goldenJson = Join-Path $goldenDir 'state.json'
    $exportCapArgs = @(New-ExportCapArgs $ExportCaps)
    $goldenOpen = Invoke-Headless $goldenProject (@(
        '-process',$ProcessName,'-postScript','B1OpenCycleScript.java','-expectNative','false','-expectNativeTable','false',
        '-postScript',$exportScript
    ) + $exportCapArgs + @('-jsonOut',$goldenJson)) (Join-Path $goldenDir 'open-export.log') 'java'
    $null = Assert-JavaDriver $goldenOpen.text (Join-Path $goldenDir 'open-export.log')
    Assert-ExporterSource $goldenOpen.text (Join-Path $goldenDir 'open-export.log')
    $null = Assert-Export $goldenJson (Join-Path $goldenDir 'open-export.log')
    Assert-Semantics $goldenJson $goldenJson (Join-Path $goldenDir 'self-compare.log') (Join-Path $goldenDir 'self-compare.json')

    if ($false -and $Modes.Count -eq 2) {  # G6_MASTER_SINGLE_PAIR: dispersion skipped for this run
    $predispersion = @()
    foreach ($index in 1..6) {
        $name = "predispersion-$index-java"
        $runDir = Join-Path $Evidence $name
        New-Item -ItemType Directory -Force -Path $runDir | Out-Null
        $project = Join-Path $build "$name\project"
        New-Item -ItemType Directory -Force -Path $project | Out-Null
        $importLog = Join-Path $runDir 'import.log'
        $import = Invoke-Headless $project @(
            '-import',$CorpusPath,'-processor',$Processor,'-postScript','B1OpenCycleScript.java',
            '-expectNative','false','-expectNativeTable','false','-importPhase','true'
        ) $importLog 'java' $true
        $null = Assert-JavaDriver $import.text $importLog $true
        $json = Join-Path $runDir 'state.json'
        $openLog = Join-Path $runDir 'open-export.log'
        $open = Invoke-Headless $project (@(
            '-process',$ProcessName,'-postScript','B1OpenCycleScript.java','-expectNative','false','-expectNativeTable','false',
            '-postScript',$exportScript
        ) + $exportCapArgs + @('-jsonOut',$json)) $openLog 'java'
        $null = Assert-JavaDriver $open.text $openLog
        Assert-ExporterSource $open.text $openLog
        $null = Assert-Export $json $openLog
        Assert-Semantics $goldenJson $json (Join-Path $runDir 'compare.log') (Join-Path $runDir 'compare.json')
        $predispersion += [pscustomobject]@{ index=$index; importWallSeconds=$import.wallSeconds; openWallSeconds=$open.wallSeconds }
        Write-Json $predispersion[-1] (Join-Path $runDir 'metrics.json')
        Write-Host "G6_PREDISPERSION index=$index import=$($import.wallSeconds) open=$($open.wallSeconds)"
    }
    $predImportStats = Measure-OffOff @($predispersion | ForEach-Object { [double]$_.importWallSeconds })
    $predOpenStats = Measure-OffOff @($predispersion | ForEach-Object { [double]$_.openWallSeconds })
    $resolution = Get-Resolution $predImportStats.range $predOpenStats.range
    Write-Json ([pscustomobject]@{
        thresholdSeconds=2.0; resolution=$resolution; values=$predispersion
        import=[pscustomobject]@{ range=$predImportStats.range; sd=$predImportStats.sd; pairDeltas=$predImportStats.pairDeltas }
        open=[pscustomobject]@{ range=$predOpenStats.range; sd=$predOpenStats.sd; pairDeltas=$predOpenStats.pairDeltas }
    }) (Join-Path $Evidence 'predispersion.json')
    }
    else {
        # G6_MASTER_SINGLE_PAIR: no off-off dispersion in a single-pair run; declare low resolution conservatively.
        $predImportStats = [pscustomobject]@{ range=3.0; sd=0.0; pairDeltas=@() }
        $predOpenStats = [pscustomobject]@{ range=3.0; sd=0.0; pairDeltas=@() }
        $resolution = 'low'
        Write-Json ([pscustomobject]@{
            thresholdSeconds=2.0; resolution='low'; skipped=$true; values=@()
            reason='off-off dispersion not collected: single-pair request; low resolution declared conservatively'
        }) (Join-Path $Evidence 'predispersion.json')
    }

    foreach ($round in 1..$Rounds) {
        $pairOrder = @(Get-PairOrder $round)
        $orderTag = if ($pairOrder[0] -eq 'java') { 'OFF-ON' } else { 'ON-OFF' }
        foreach ($mode in $pairOrder) {
            $name = "round-$round-$mode"
            $runDir = Join-Path $Evidence $name
            New-Item -ItemType Directory -Force -Path $runDir | Out-Null
            $project = Join-Path $build "$name\project"
            New-Item -ItemType Directory -Force -Path $project | Out-Null
            $expect = if ($mode -eq 'native') { 'true' } else { 'false' }
            $importLog = Join-Path $runDir 'import.log'
            $import = Invoke-Headless $project @(
                '-import',$CorpusPath,'-processor',$Processor,'-postScript','B1OpenCycleScript.java',
                '-expectNative',$expect,'-expectNativeTable',$expect,'-importPhase','true'
            ) $importLog $mode $true
            $importIdentity = if ($mode -eq 'native') { Assert-NativeDriver $import.text $importLog $true } else { Assert-JavaDriver $import.text $importLog $true }
            $json = Join-Path $runDir 'state.json'
            $openLog = Join-Path $runDir 'open-export.log'
            $open = Invoke-Headless $project (@(
                '-process',$ProcessName,'-postScript','B1OpenCycleScript.java','-expectNative',$expect,'-expectNativeTable',$expect,
                '-postScript',$exportScript
            ) + $exportCapArgs + @('-jsonOut',$json)) $openLog $mode
            $openIdentity = if ($mode -eq 'native') { Assert-NativeDriver $open.text $openLog } else { Assert-JavaDriver $open.text $openLog }
            Assert-ExporterSource $open.text $openLog
            $null = Assert-Export $json $openLog
            Assert-Semantics $goldenJson $json (Join-Path $runDir 'compare.log') (Join-Path $runDir 'compare.json')
            $runs += [pscustomobject]@{
                round=$round; pair=$round; order=$orderTag; mode=$mode; result='PASS'
                importWallSeconds=$import.wallSeconds; openWallSeconds=$open.wallSeconds
                import=$importIdentity; open=$openIdentity; decompiled=$ExpectedDecompiled; truncatedSections=0
                compare='PASS'; sections='8/8'; knownNd=0; fallbackWarnings=0
                jvmOptions=$env:GHIDRA_JAVA_OPTIONS; jfr=$false; freshProject=$project
            }
            Write-Json $runs[-1] (Join-Path $runDir 'metrics.json')
            Write-Host "G6_ROUND round=$round mode=$mode import=$($import.wallSeconds) open=$($open.wallSeconds)"
        }
    }
    if ($Modes.Count -eq 2) {
        Assert-BothLegs $Modes
        $pairs = @()
        $offImport = @(); $onImport = @(); $offOpen = @(); $onOpen = @()
        foreach ($pair in 1..$Rounds) {
            $javaRun = @($runs | Where-Object { $_.round -eq $pair -and $_.mode -eq 'java' })[0]
            $nativeRun = @($runs | Where-Object { $_.round -eq $pair -and $_.mode -eq 'native' })[0]
            if ($null -eq $javaRun -or $null -eq $nativeRun) { throw "missing pair $pair legs" }
            $oi = [double]$javaRun.importWallSeconds; $ni = [double]$nativeRun.importWallSeconds
            $oo = [double]$javaRun.openWallSeconds; $no = [double]$nativeRun.openWallSeconds
            $offImport += $oi; $onImport += $ni; $offOpen += $oo; $onOpen += $no
            $pairs += [pscustomobject]@{
                pair=$pair; order=[string]$javaRun.order
                offImport=$oi; onImport=$ni; offOpen=$oo; onOpen=$no
                dImport=[double]($ni - $oi); dOpen=[double]($no - $oo)
            }
        }
        if ($pairs.Count -ne $Rounds) { throw 'missing paired observations' }
        $importStats = Measure-PairedStats $offImport $onImport
        $openStats = Measure-PairedStats $offOpen $onOpen
        $marginImport = Get-Margin $importStats.offMedian
        $marginOpen = Get-Margin $openStats.offMedian
        $importVerdict = Get-CycleVerdict $importStats $marginImport $predImportStats.range
        $openVerdict = Get-CycleVerdict $openStats $marginOpen $predOpenStats.range
        if ($importVerdict.reason -eq 'low-resolution' -or $openVerdict.reason -eq 'low-resolution') { $resolution = 'low' }
        $states = @($importVerdict.state, $openVerdict.state)
        $overall = if ($states -contains 'FAIL') { 'FAIL' } elseif ($states -contains 'UNDECIDED') { 'UNDECIDED' } else { 'PASS' }
        $cycleDoc = [pscustomobject]@{
            import=(New-CycleStatsDoc $importStats $marginImport $importVerdict)
            open=(New-CycleStatsDoc $openStats $marginOpen $openVerdict)
        }
        $summaryVerdict = [pscustomobject]@{
            overall=$overall; n=$Rounds; resolution=$resolution; cycles=$cycleDoc
            margins=[pscustomobject]@{ import=$marginImport; open=$marginOpen }
        }
        $summaryLine = New-GateSummaryLine $Modes $Rounds $summaryVerdict
        $gateCommit = (& git -C $repo rev-parse HEAD)
        if ($LASTEXITCODE -ne 0 -or -not $gateCommit) { throw 'cannot resolve gate commit id' }
        $statsDoc = [pscustomobject]@{
            schemaVersion=1; sessionId=$SessionId; commit=($gateCommit -join '').Trim()
            corpusSha256=$corpus.sha256; rounds=$Rounds; resolution=$resolution
            offOff=[pscustomobject]@{ rangeImport=$predImportStats.range; rangeOpen=$predOpenStats.range; source='predispersion' }
            pairs=$pairs; cycles=$cycleDoc; overall=$overall; summaryLine=$summaryLine
        }
        Write-Json $statsDoc (Join-Path $Evidence 'stats.json')
        Write-Json ([pscustomobject]@{ result=$overall; overall=$overall; base=($gateCommit -join '').Trim(); rounds=$Rounds
            corpusSha256=$corpus.sha256; corpusLength=$corpus.length; exactDecompiled=$ExpectedDecompiled
            resolution=$resolution; cycles=$cycleDoc; stats=$statsDoc
            runs=$runs; comparatorSha256=$originalComparatorHash; driverSha256=$originalDriverHash
            fallbackWarnings=0; truncatedSections=0; jfr=$false
        }) (Join-Path $Evidence 'summary.json')
        $summaryLine | Set-Content -Encoding UTF8 (Join-Path $Evidence 'gate-summary.txt')
        if (-not $RecordOnly -and $overall -ne 'PASS') { throw "G6 gate ${overall}: $summaryLine" }
        Write-Host "G6_DUAL_CYCLE_RECORD_ONLY $summaryLine"
    }
    else {
        Assert-OffOnlyModes $Modes
        $importSeconds = @($runs | Where-Object mode -eq $Modes[0] | ForEach-Object { [double]$_.importWallSeconds })
        $openSeconds = @($runs | Where-Object mode -eq $Modes[0] | ForEach-Object { [double]$_.openWallSeconds })
        if ($importSeconds.Count -ne $Rounds -or $openSeconds.Count -ne $Rounds) { throw 'missing OFF-only cycle observations' }
        Write-Json ([ordered]@{
            mode=$Modes[0]; rounds=$Rounds
            importSeconds=$importSeconds; openSeconds=$openSeconds
            importStats=(Measure-WallStats $importSeconds); openStats=(Measure-WallStats $openSeconds)
        }) (Join-Path $Evidence 'off-baseline.json')
        New-GateSummaryLine $Modes $Rounds | Set-Content -Encoding UTF8 (Join-Path $Evidence 'gate-summary.txt')
    }
}
finally {
    try {
        Restore-Backup $backup
        Assert-MainTrackedClean
        if ((Get-FileHash $driver).Hash -ne $originalDriverHash) { throw 'B1 driver changed during run' }
        if ((Get-FileHash $comparator).Hash -ne $originalComparatorHash) { throw 'comparator changed during run' }
    }
    finally {
        try {
            if ($hadBuildId) {
                New-Item -ItemType Directory -Force -Path (Split-Path $buildId -Parent) | Out-Null
                [IO.File]::WriteAllBytes($buildId, $originalBuildId)
            }
            elseif (Test-Path $buildId) { Remove-Item $buildId -Force }
        }
        finally {
            if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions } else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
        }
    }
}
