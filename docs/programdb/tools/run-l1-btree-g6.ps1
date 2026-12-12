param(
    [string]$Worktree = "D:\prog\github\ghidra-l1btree",
    [string]$MainRepo = "D:\prog\github\ghidra",
    [string]$Evidence = "",
    [string]$Gradle = "C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat",
    [ValidateSet(2,4,6,8,10)][int]$Rounds = 2,
    [double]$CycleDeltaLimitSeconds = 6.0,
    [double]$CycleDeltaLimitPercent = 10.0,
    [string]$CorpusPath = "",
    [long]$ExpectedCorpusLength = 110592,
    [string]$ExpectedCorpusSha256 = "7A98A934DE5F578C3A547AF873221B221D037BAFA87CEEE71DD4F089DD228202",
    [int]$ExpectedDecompiled = 86,
    [string]$Processor = "x86:LE:32:default",
    [string]$ProcessName = "WinHelloCPP.exe",
    [int[]]$ExportCaps = @(0,0,0,0),
    [switch]$SkipBuild,
    [switch]$SelfTest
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
if ([string]::IsNullOrWhiteSpace($CorpusPath)) { $CorpusPath = Join-Path $main 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe' }
function New-ExportCapArgs([int[]]$Caps) {
    if ($null -eq $Caps -or $Caps.Count -ne 4) { throw "export caps must contain exactly four integers, got $($Caps.Count)" }
    $zeroCount = @($Caps | Where-Object { $_ -eq 0 }).Count
    if ($zeroCount -eq 4) { return @() }
    if ($zeroCount -gt 0) { throw 'export caps must be all zero or all non-zero; partial caps would silently truncate the remaining sections' }
    return @('-maxSymbols',"$($Caps[0])",'-maxInstructions',"$($Caps[1])",'-maxReferences',"$($Caps[2])",'-maxDataTypes',"$($Caps[3])")
}
$script:ExportCapArgs = New-ExportCapArgs $ExportCaps
$script:ExportScript = if ($script:ExportCapArgs.Count -eq 0) { 'ExportStateScript.java' } else { 'ExportStateScriptCaps.java' }
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$scripts = "$driverDir;$toolsDir"
$driver = Join-Path $toolsDir 'B1OpenCycleScript.java'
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

function Assert-Export([string]$Json, [string]$Log) {
    if (-not (Test-Path $Json)) { throw "export JSON missing: $Json" }
    $doc = Get-Content -LiteralPath $Json -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $doc.truncatedSections -or @($doc.truncatedSections).Count -ne 0) { throw "truncated sections in $Json" }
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

function Assert-Corpus([string]$Path, [long]$Length, [string]$Sha256) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "corpus missing: $Path" }
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -ne $Length) { throw "corpus length mismatch: expected=$Length actual=$($file.Length) path=$Path" }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($hash -ne $Sha256) { throw "corpus sha256 mismatch: expected=$Sha256 actual=$hash path=$Path" }
    return [pscustomobject]@{ path=$file.FullName; length=$file.Length; sha256=$hash }
}

function Assert-CycleGate([double]$Off, [double]$On) {
    if ($Off -le 0 -or $On -le 0) { throw 'cycle wall clocks must be positive' }
    $delta = $On - $Off
    $pct = 100.0 * $delta / $Off
    # Thresholds widened 2026-12-06 (DA65): 2.1 s / 5 % -> 6.0 s / 10 %; this
    # machine's MDE is 5.8 s, so the old bound sat inside noise. The main loop
    # below gates BOTH the import and open cycles against these limits (dual
    # cycle). Corpus note: DA65's limit basis record used notepad++.exe
    # (8,546,288 B, 8811 decompiled, cycle OFF 419.322 s -> ON 407.222 s);
    # the tracked runner still defaults to WinHelloCPP.exe (86 decompiled)
    # while -CorpusPath accepts the notepad++ corpus; see decision-log.md DA153.
    # See docs/programdb/evidence/l1-btree/g6/20261206-gate-relaxed/RECORD.md.
    if ($delta -gt $script:CycleDeltaLimitSeconds -or $pct -gt $script:CycleDeltaLimitPercent) {
        throw "G6 cycle threshold failed: OFF=$Off ON=$On delta=$delta pct=$pct limits=$($script:CycleDeltaLimitSeconds)s,$($script:CycleDeltaLimitPercent)%"
    }
    return [pscustomobject]@{ offSeconds=$Off; onSeconds=$On; deltaSeconds=$delta; deltaPct=$pct; result='PASS' }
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
    $dir = Join-Path $Evidence 'self-test'
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $corpusFixture = Join-Path $dir 'corpus-fixture.bin'
    [IO.File]::WriteAllBytes($corpusFixture, [byte[]](1..16))
    $corpusFixtureHash = (Get-FileHash -LiteralPath $corpusFixture -Algorithm SHA256).Hash
    Expect-Rejected 'corpus-missing' { Assert-Corpus (Join-Path $dir 'nope.bin') 16 $corpusFixtureHash } 'corpus missing'
    Expect-Rejected 'corpus-length' { Assert-Corpus $corpusFixture 17 $corpusFixtureHash } 'corpus length'
    Expect-Rejected 'corpus-sha' { Assert-Corpus $corpusFixture 16 ('0' * 64) } 'corpus sha256'
    $null = Assert-Corpus $CorpusPath $ExpectedCorpusLength $ExpectedCorpusSha256
    $script:results += [pscustomobject]@{ control='pinned-corpus-accepted'; result='ACCEPTED'; actual=$CorpusPath }
    $defaultArgs = New-ExportCapArgs @(0,0,0,0)
    if (@($defaultArgs).Count -ne 0) { throw "all-zero caps must yield no args, got $($defaultArgs -join ' ')" }
    $script:results += [pscustomobject]@{ control='exportcaps-default-empty'; result='ACCEPTED' }
    $capArgs = @(New-ExportCapArgs @(400000,400000,400000,20000))
    if ($capArgs.Count -ne 8) { throw "expected 8 export cap args, got $($capArgs.Count)" }
    if ($capArgs -notcontains '-maxInstructions' -or $capArgs -notcontains '400000') {
        throw "export cap args malformed: $($capArgs -join ' ')"
    }
    $script:results += [pscustomobject]@{ control='exportcaps-explicit'; result='ACCEPTED' }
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
    foreach ($name in $sectionNames) { $export[$name] = [pscustomobject]@{ truncated=$false; count=$ExpectedDecompiled; items=@(1..$ExpectedDecompiled) } }
    $json = Join-Path $dir 'truncated.json'
    Write-Json $export $json
    Expect-Rejected 'exporter-truncation' { Assert-Export $json 'fixture' } 'truncated sections'
    $export.truncatedSections = @()
    $export.functions.truncated = $true
    Write-Json $export $json
    Expect-Rejected 'exporter-section-truncation' { Assert-Export $json 'fixture' } 'is truncated'
    Expect-Rejected 'absolute-threshold' { Assert-CycleGate 42.7 49.0 } 'threshold failed'
    Expect-Rejected 'relative-threshold' { Assert-CycleGate 42.7 47.5 } 'threshold failed'
    $pass = Assert-CycleGate 42.7 46.0
    if ($pass.result -ne 'PASS') { throw 'positive threshold fixture failed' }
    Write-Json ([pscustomobject]@{ result='PASS'; controls=$script:results; positiveControl=$pass;
        corpusPath=$CorpusPath; expectedCorpusLength=$ExpectedCorpusLength;
        cycleDeltaLimitSeconds=$script:CycleDeltaLimitSeconds; cycleDeltaLimitPercent=$script:CycleDeltaLimitPercent }) (Join-Path $dir 'summary.json')
    $controlCount = @($script:results).Count
    "G6_SELF_TEST PASS controls=$controlCount/$controlCount positiveControl=PASS absoluteLimit=$($script:CycleDeltaLimitSeconds)s relativeLimit=$($script:CycleDeltaLimitPercent)%" |
        Set-Content -Encoding UTF8 (Join-Path $dir 'gate-summary.txt')
    Write-Host "G6_SELF_TEST PASS controls=$controlCount/$controlCount positiveControl=PASS"
}

if ($SelfTest) { Invoke-G6SelfTest; return }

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
        'docs/programdb/tools/ExportStateScriptCaps.java',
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

if (Test-Path $Evidence) { Remove-Item -Recurse -Force $Evidence }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
Write-GateProvenance -Repo $repo -EvidencePath $Evidence
Assert-MainTrackedClean
$corpus = Assert-Corpus $CorpusPath $ExpectedCorpusLength $ExpectedCorpusSha256
Write-Json ([pscustomobject]@{ path=$corpus.path; length=$corpus.length; sha256=$corpus.sha256;
    expectedDecompiled=$ExpectedDecompiled; processor=$Processor; processName=$ProcessName;
    exportCaps=$ExportCaps; exportScript=$script:ExportScript }) (Join-Path $Evidence 'corpus.json')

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
    Copy-Item $wtJar $mainJar -Force
    Copy-Item $wtModelingJar $mainModelingJar -Force
    Copy-Item $releaseDll $mainDll -Force

    $goldenDir = Join-Path $Evidence 'java-golden'
    New-Item -ItemType Directory -Force -Path $goldenDir | Out-Null
    $goldenProject = Join-Path $build 'java-golden\project'
    New-Item -ItemType Directory -Force -Path $goldenProject | Out-Null
    $goldenCapArgs = @(New-ExportCapArgs $ExportCaps)
    $goldenExportScript = Join-Path $toolsDir $script:ExportScript
    $goldenImport = Invoke-Headless $goldenProject @('-import',$CorpusPath,'-processor',$Processor) (Join-Path $goldenDir 'import.log') 'java' $true
    $goldenJson = Join-Path $goldenDir 'state.json'
    $goldenOpen = Invoke-Headless $goldenProject (@(
        '-process',$ProcessName,'-postScript','B1OpenCycleScript.java','-expectNative','false','-expectNativeTable','false',
        '-postScript',$goldenExportScript
    ) + $goldenCapArgs + @('-jsonOut',$goldenJson)) (Join-Path $goldenDir 'open-export.log') 'java'
    $null = Assert-JavaDriver $goldenOpen.text (Join-Path $goldenDir 'open-export.log')
    $null = Assert-Export $goldenJson (Join-Path $goldenDir 'open-export.log')
    Assert-Semantics $goldenJson $goldenJson (Join-Path $goldenDir 'self-compare.log') (Join-Path $goldenDir 'self-compare.json')

    foreach ($round in 1..$Rounds) {
        foreach ($mode in @('java','native')) {
            $name = "round-$round-$mode"
            $runDir = Join-Path $Evidence $name
            New-Item -ItemType Directory -Force -Path $runDir | Out-Null
            $project = Join-Path $build "$name\project"
            New-Item -ItemType Directory -Force -Path $project | Out-Null
            $expect = if ($mode -eq 'native') { 'true' } else { 'false' }
            $importLog = Join-Path $runDir 'import.log'
            $exportScript = Join-Path $toolsDir $script:ExportScript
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
            ) + $goldenCapArgs + @('-jsonOut',$json)) $openLog $mode
            $openIdentity = if ($mode -eq 'native') { Assert-NativeDriver $open.text $openLog } else { Assert-JavaDriver $open.text $openLog }
            $null = Assert-Export $json $openLog
            Assert-Semantics $goldenJson $json (Join-Path $runDir 'compare.log') (Join-Path $runDir 'compare.json')
            $runs += [pscustomobject]@{
                round=$round; mode=$mode; result='PASS'; importWallSeconds=$import.wallSeconds; openWallSeconds=$open.wallSeconds
                import=$importIdentity; open=$openIdentity; decompiled=$ExpectedDecompiled; truncatedSections=0
                compare='PASS'; sections='8/8'; knownNd=0; fallbackWarnings=0
                jvmOptions=$env:GHIDRA_JAVA_OPTIONS; jfr=$false; freshProject=$project
            }
            Write-Json $runs[-1] (Join-Path $runDir 'metrics.json')
            Write-Host "G6_ROUND round=$round mode=$mode import=$($import.wallSeconds) open=$($open.wallSeconds)"
        }
    }
    $cycles = @()
    foreach ($round in 1..$Rounds) {
        foreach ($cycle in @('import','open')) {
            $property = "${cycle}WallSeconds"
            $off = [double](@($runs | Where-Object { $_.round -eq $round -and $_.mode -eq 'java' })[0].$property)
            $on = [double](@($runs | Where-Object { $_.round -eq $round -and $_.mode -eq 'native' })[0].$property)
            $cycles += [pscustomobject]@{ round=$round; cycle=$cycle; gate=(Assert-CycleGate $off $on) }
        }
    }
    if ($cycles.Count -ne 2 * $Rounds) { throw 'missing cycle observations' }
    $means = @(foreach ($cycle in @('import','open')) {
        $property = "${cycle}WallSeconds"
        $off = [double](@($runs | Where-Object mode -eq 'java') | Measure-Object -Property $property -Average).Average
        $on = [double](@($runs | Where-Object mode -eq 'native') | Measure-Object -Property $property -Average).Average
        [pscustomobject]@{ cycle=$cycle; gate=(Assert-CycleGate $off $on) }
    })
    Write-Json ([pscustomobject]@{ result='PASS'; base=(& git -C $repo rev-parse HEAD); rounds=$Rounds
        corpusSha256=$corpus.sha256; corpusLength=$corpus.length; expectedDecompiled=$ExpectedDecompiled
        processor=$Processor; processName=$ProcessName; exportCaps=$ExportCaps; exportScript=$script:ExportScript
        absoluteLimitSeconds=$script:CycleDeltaLimitSeconds; relativeLimitPct=$script:CycleDeltaLimitPercent
        historicalOffBaselineSeconds=42.7
        actualOffBaselineNote='Actual measured OFF means below are the sole gate denominators; 42.7 s is historical only.'
        resolution="n=$Rounds"
        cycles=$cycles; means=$means; runs=$runs; comparatorSha256=$originalComparatorHash; driverSha256=$originalDriverHash
        fallbackWarnings=0; truncatedSections=0; jfr=$false
    }) (Join-Path $Evidence 'summary.json')
    "G6_DUAL_CYCLE PASS rounds=$Rounds/$Rounds resolution=n=$Rounds cycles=$($cycles.Count)/$($cycles.Count) absoluteLimit=$($script:CycleDeltaLimitSeconds)s relativeLimit=$($script:CycleDeltaLimitPercent)% sections=8/8 knownNd=0 fallbackWarnings=0 truncation=0" |
        Set-Content -Encoding UTF8 (Join-Path $Evidence 'gate-summary.txt')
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
