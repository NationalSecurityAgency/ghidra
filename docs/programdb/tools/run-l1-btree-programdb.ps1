param(
    [string]$Worktree = "D:\prog\github\ghidra-l1btree",
    [string]$MainRepo = "D:\prog\github\ghidra",
    [string]$Evidence = "",
    [string]$Gradle = "C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat",
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$script:GateInvocation = $MyInvocation.Line
$repo = (Resolve-Path $Worktree).Path
$main = (Resolve-Path $MainRepo).Path
if (-not $Evidence) { $Evidence = Join-Path $repo 'docs\programdb\evidence\l1-btree\programdb' }
$Evidence = [IO.Path]::GetFullPath($Evidence)
if (Test-Path $Evidence) { Remove-Item -Recurse -Force $Evidence }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null

$build = Join-Path $repo 'build\l1-btree-programdb'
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
$comparator = Join-Path $toolsDir 'compare-db.ps1'
$headless = Join-Path $main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$pe = Join-Path $main 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
$expectedCorpusSha256 = '7A98A934DE5F578C3A547AF873221B221D037BAFA87CEEE71DD4F089DD228202'
$expectedDecompiled = 86
$sectionNames = @('program', 'functions', 'symbols', 'instructions', 'references', 'dataTypes', 'definedData', 'decompiled')
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$originalDriverHash = (Get-FileHash $driver).Hash
$originalComparatorHash = (Get-FileHash $comparator).Hash
$buildId = Join-Path $repo 'Ghidra\Framework\DB\build\resources\main\ghidra_native_build.properties'
$hadBuildId = Test-Path $buildId
$originalBuildId = if ($hadBuildId) { [IO.File]::ReadAllBytes($buildId) } else { $null }
$script:FallbackPatterns = @(
    'LocalManagedBufferFile sources are not supported',
    'falling back to Java BufferMgr',
    'WARN native-db:',
    'L1 native table load failed',
    'L1-B1 native managed BufferMgr: crash recovery is NOT available yet'
)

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
        'docs/programdb/tools/B2CrashRecoveryDriver.java',
        'docs/programdb/tools/BTreeRecoveryDriver.java',
        'docs/programdb/tools/compare-db.ps1',
        'docs/programdb/tools/run-l1-btree-programdb.ps1',
        'docs/programdb/tools/run-l1-btree-recovery.ps1',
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
        [pscustomobject]@{
            path = $relativePath.Replace('\', '/')
            length = $file.Length
            sha256 = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash
        }
    })
    $invocation = $script:GateInvocation
    if ([string]::IsNullOrWhiteSpace($invocation)) {
        # Windows PowerShell leaves MyInvocation.Line empty for a top-level -File launch.
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
        $invocation = $process.CommandLine
    }
    if ([string]::IsNullOrWhiteSpace($invocation)) { throw 'top-level gate invocation is empty' }
    $utf8 = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText((Join-Path $EvidencePath 'gate-command.txt'), $invocation + "`n", $utf8)
    $manifest = [ordered]@{
        schemaVersion = 1
        generatedAtUtc = [DateTime]::UtcNow.ToString('o')
        worktree = $Repo
        branch = ($branch -join '')
        head = ($head -join '').Trim()
        invocation = $invocation
        hashAlgorithm = 'SHA256'
        fileCount = $files.Count
        files = $files
    }
    [IO.File]::WriteAllText((Join-Path $EvidencePath 'source-hashes.json'),
        ($manifest | ConvertTo-Json -Depth 5) + "`n", $utf8)
}

Write-GateProvenance -Repo $repo -EvidencePath $Evidence

function Assert-MainTrackedClean {
    git -C $main diff --quiet
    if ($LASTEXITCODE -ne 0) { throw 'main repository has tracked unstaged changes' }
    git -C $main diff --cached --quiet
    if ($LASTEXITCODE -ne 0) { throw 'main repository has tracked staged changes' }
}

function Restore-Backup([string]$Path) {
    $targets = @(
        @{ Backup = (Join-Path $Path 'DB.jar'); Target = $mainJar; Label = 'DB.jar' },
        @{ Backup = (Join-Path $Path 'ghidra_native.dll'); Target = $mainDll; Label = 'ghidra_native.dll' },
        @{ Backup = (Join-Path $Path 'SoftwareModeling.jar'); Target = $mainModelingJar; Label = 'SoftwareModeling.jar' }
    )
    foreach ($item in $targets) {
        $deadline = (Get-Date).AddSeconds(15)
        while ($true) {
            try {
                Copy-Item -LiteralPath $item.Backup -Destination $item.Target -Force -ErrorAction Stop
                if ((Get-FileHash -LiteralPath $item.Backup).Hash -ne (Get-FileHash -LiteralPath $item.Target).Hash) {
                    throw 'restored hash mismatch'
                }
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
    $quoted = foreach ($argument in $Arguments) {
        if ($argument -match '\s') { '"' + $argument + '"' } else { $argument }
    }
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
    $common = "-Xmx2g -Dghidra.db.nativeBufferMgr.dll=$mainDll -Dghidra.db.nativeTable.dll=$mainDll --enable-native-access=ALL-UNNAMED"
    if ($Mode -eq 'native') {
        $env:GHIDRA_JAVA_OPTIONS = $common + ' -Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true'
    }
    elseif ($Mode -eq 'java') {
        $env:GHIDRA_JAVA_OPTIONS = $common + ' -Dghidra.db.nativeBufferMgr.enabled=false -Dghidra.db.nativeManaged.enabled=false -Dghidra.db.nativeTable.enabled=false'
    }
    elseif ($Mode -eq 'defaults') {
        $env:GHIDRA_JAVA_OPTIONS = $common
    }
    else { throw "unknown mode $Mode" }
}

function HeadlessArgs([string]$Project, [string[]]$ScriptArgs, [bool]$Analyze = $false) {
    return @($Project, 'proj1') + $(if ($Analyze) { @() } else { @('-noanalysis') }) + @('-scriptPath', $scripts) + $ScriptArgs
}

function Write-Cmd([string]$Path, [string[]]$HeadlessArgList) {
    $quoted = @($HeadlessArgList | ForEach-Object { '"' + ($_ -replace '"','\"') + '"' }) -join ' '
    [IO.File]::WriteAllText($Path, "@echo off`r`ncall `"$headless`" $quoted`r`nexit /b %errorlevel%`r`n")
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
    $open = [regex]::Match($Text, 'B1_OPEN impl=NATIVE sourceClass=(?:db\.buffers\.LocalManagedBufferFile|null) handleCalls=(\d+)')
    if (-not $open.Success -or [long]$open.Groups[1].Value -le 0) { throw "native managed identity/traffic failed: $Log" }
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
        handleCalls = [long]$open.Groups[1].Value
        eligibleTables = [int]$tables.Groups[1].Value
        nativeTables = [int]$tables.Groups[2].Value
        tableCalls = [long]$tables.Groups[3].Value
    }
}

function Invoke-Headless([string]$Project, [string[]]$ScriptArgs, [string]$Log, [string]$Mode, [bool]$Analyze = $false) {
    Set-Mode $Mode
    $argsList = HeadlessArgs $Project $ScriptArgs $Analyze
    $out = "$Log.stdout"
    $err = "$Log.stderr"
    $cmdFile = "$Log.cmd"
    Write-Cmd $cmdFile $argsList
    $p = Start-Process cmd.exe -ArgumentList @('/d', '/c', "`"$cmdFile`"") -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $text = [IO.File]::ReadAllText($out) + [IO.File]::ReadAllText($err)
    [IO.File]::WriteAllText($Log, $text)
    Remove-Item -LiteralPath $out,$err -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0 -or $text -match 'REPORT SCRIPT ERROR') { throw "headless failure exit=$($p.ExitCode): $Log" }
    if ($ScriptArgs -contains 'B1OpenCycleScript.java' -and $Mode -eq 'native' -and $text -notmatch 'B1_RESULT PASS') {
        throw "missing native B1 result: $Log"
    }
    if ($ScriptArgs -contains 'ExportStateScript.java' -and -not $text.Contains('EXPORT_DONE')) {
        throw "missing exact export marker: $Log"
    }
    Assert-NoFallback $Text $Log
    return $text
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
    if ([int]$doc.decompiled.count -ne $expectedDecompiled -or @($doc.decompiled.items).Count -ne $expectedDecompiled) {
        throw "decompiled count expected=$expectedDecompiled actual=$($doc.decompiled.count) items=$(@($doc.decompiled.items).Count): $Json"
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

Assert-MainTrackedClean
if (-not (Test-Path $pe)) { throw "fixed corpus missing: $pe" }
$corpus = Get-Item -LiteralPath $pe
$corpusHash = (Get-FileHash -LiteralPath $pe -Algorithm SHA256).Hash
if ($corpus.Length -ne 110592 -or $corpusHash -ne $expectedCorpusSha256) { throw 'fixed WinHelloCPP corpus hash/length mismatch' }
[pscustomobject]@{
    path = $pe
    length = $corpus.Length
    sha256 = $corpusHash
    expectedDecompiled = $expectedDecompiled
} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Evidence 'corpus.json')

# Forced termination can bypass finally. Restore any stale overlay before cleanup.
if (Test-Path $backup) { Restore-Backup $backup }
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Path $backup | Out-Null
Copy-Item $mainJar (Join-Path $backup 'DB.jar')
Copy-Item $mainDll (Join-Path $backup 'ghidra_native.dll')
Copy-Item $mainModelingJar (Join-Path $backup 'SoftwareModeling.jar')
Get-Item $mainJar,$mainDll,$mainModelingJar | ForEach-Object {
    [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $backup 'original-hashes.json')

$runs = @()
try {
    if (-not $SkipBuild) {
        Invoke-Logged (Join-Path $Evidence 'cargo-build.txt') 'cargo' @('build','--release','--target-dir','target-l1table') $native
        Invoke-Logged (Join-Path $Evidence 'gradle-db-jar.txt') $Gradle @('-p',$repo,':DB:jar',':SoftwareModeling:jar','--configure-on-demand','--console=plain') $repo
    }
    if (-not (Test-Path $releaseDll)) { throw "release DLL missing: $releaseDll" }
    if (-not (Test-Path $wtJar)) { throw "DB.jar missing: $wtJar" }
    if (-not (Test-Path $wtModelingJar)) { throw "SoftwareModeling.jar missing: $wtModelingJar" }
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
    Invoke-Headless $goldenProject @('-import',$pe,'-processor','x86:LE:32:default') (Join-Path $goldenDir 'import.log') 'java' $true | Out-Null
    $goldenJson = Join-Path $goldenDir 'state.json'
    $goldenText = Invoke-Headless $goldenProject @(
        '-process','WinHelloCPP.exe',
        '-postScript','B1OpenCycleScript.java','-expectNative','false','-defaultsProbe','true',
        '-postScript','ExportStateScript.java','-jsonOut',$goldenJson
    ) (Join-Path $goldenDir 'open-export.log') 'defaults'
    if (-not $goldenText.Contains('B1_DEFAULTS L0=false B1=false T1=false impl=JAVA nativeHandleCalls=0 nativeTables=0')) {
        throw 'fresh-JVM three-switch defaults probe failed'
    }
    $null = Assert-Export $goldenJson (Join-Path $goldenDir 'open-export.log')
    Assert-Semantics $goldenJson $goldenJson (Join-Path $goldenDir 'self-compare.log') (Join-Path $goldenDir 'self-compare.json')

    foreach ($run in 1..3) {
        $runDir = Join-Path $Evidence "native-run-$run"
        New-Item -ItemType Directory -Force -Path $runDir | Out-Null
        $project = Join-Path $build "native-run-$run\project"
        New-Item -ItemType Directory -Force -Path $project | Out-Null
        $importLog = Join-Path $runDir 'import.log'
        $importText = Invoke-Headless $project @(
            '-import',$pe,'-processor','x86:LE:32:default',
            '-postScript','B1OpenCycleScript.java','-expectNative','true','-expectNativeTable','true','-importPhase','true'
        ) $importLog 'native' $true
        $importIdentity = Assert-NativeDriver $importText $importLog $true
        $json = Join-Path $runDir 'state.json'
        $openLog = Join-Path $runDir 'open-export.log'
        $openText = Invoke-Headless $project @(
            '-process','WinHelloCPP.exe',
            '-postScript','B1OpenCycleScript.java','-expectNative','true','-expectNativeTable','true',
            '-postScript','ExportStateScript.java','-jsonOut',$json
        ) $openLog 'native'
        $openIdentity = Assert-NativeDriver $openText $openLog
        $null = Assert-Export $json $openLog
        Assert-Semantics $goldenJson $json (Join-Path $runDir 'compare.log') (Join-Path $runDir 'compare.json')
        $runs += [pscustomobject]@{
            run = $run
            result = 'PASS'
            import = $importIdentity
            open = $openIdentity
            decompiled = $expectedDecompiled
            truncatedSections = 0
            compare = 'PASS'
            sections = '8/8'
            knownNd = 0
            fallbackWarnings = 0
        }
    }

    if ($runs.Count -ne 3 -or @($runs | Where-Object result -ne 'PASS').Count -ne 0) { throw 'native run matrix is not exactly 3/3 PASS' }
    $summary = [pscustomobject]@{
        result = 'PASS'
        base = (git -C $repo rev-parse HEAD)
        corpusSha256 = $corpusHash
        corpusLength = $corpus.Length
        exactDecompiled = $expectedDecompiled
        defaults = 'L0=false B1=false T1=false'
        independentNativeRuns = 3
        runs = $runs
        comparatorSha256 = $originalComparatorHash
        fallbackWarnings = 0
    }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $Evidence 'summary.json')
    'PROGRAMDB_COMPARE PASS nativeRuns=3/3 sections=8/8 knownNd=0 exactDecompiled=86 fallbackWarnings=0' |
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
            if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions } else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS }
        }
    }
}
