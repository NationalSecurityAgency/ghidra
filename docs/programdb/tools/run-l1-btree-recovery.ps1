param(
    [string]$Worktree = "D:\prog\github\ghidra-l1btree",
    [string]$MainRepo = "D:\prog\github\ghidra",
    [string]$Evidence = "",
    [switch]$SelfTestOnly
)
$ErrorActionPreference = 'Stop'
$script:GateInvocation = $MyInvocation.Line
$repo = (Resolve-Path $Worktree).Path
$main = (Resolve-Path $MainRepo).Path
$recoveryRoot = Join-Path $repo 'build\l1-btree-recovery'
if (-not $Evidence) {
    $Evidence = if ($SelfTestOnly) { Join-Path $recoveryRoot 'evidence\self-test' }
        else { Join-Path $recoveryRoot 'evidence' }
}
$Evidence = [IO.Path]::GetFullPath($Evidence)
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$build = Join-Path $recoveryRoot $(if ($SelfTestOnly) { 'self-test-work' } else { 'matrix-work' })
$gradle = Join-Path $repo 'gradlew.bat'
$native = Join-Path $repo 'native\ghidra-native'
$releaseDll = Join-Path $native 'target-l1table\release\ghidra_native.dll'
$mainJar = Join-Path $main 'Ghidra\Framework\DB\build\libs\DB.jar'
$mainDll = Join-Path $main 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$mainModelingJar = Join-Path $main 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
$wtJar = Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar'
$wtModelingJar = Join-Path $repo 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
$wtDll = $releaseDll
$backup = Join-Path $build 'runtime-backup'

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

function Restore-Backup([string]$Path) {
    Copy-Item (Join-Path $Path 'DB.jar') $mainJar -Force
    Copy-Item (Join-Path $Path 'ghidra_native.dll') $mainDll -Force
    $modelingBackup = Join-Path $Path 'SoftwareModeling.jar'
    $hasModelingBackup = Test-Path -LiteralPath $modelingBackup
    if ($hasModelingBackup) { Copy-Item $modelingBackup $mainModelingJar -Force }
    if ((Get-FileHash $mainJar).Hash -ne (Get-FileHash (Join-Path $Path 'DB.jar')).Hash -or
        (Get-FileHash $mainDll).Hash -ne (Get-FileHash (Join-Path $Path 'ghidra_native.dll')).Hash -or
        ($hasModelingBackup -and (Get-FileHash $mainModelingJar).Hash -ne (Get-FileHash $modelingBackup).Hash)) { throw 'runtime restore mismatch' }
    $restored = @(Get-Item $mainJar,$mainDll)
    if ($hasModelingBackup) { $restored += Get-Item $mainModelingJar }
    $restored | ForEach-Object {
        [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Path 'restored-hashes.json')
}
# Forced runner termination bypasses finally. Recover any stale overlay BEFORE cleanup.
if (Test-Path $backup) { Restore-Backup $backup }
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Path $backup | Out-Null
Copy-Item $mainJar (Join-Path $backup 'DB.jar')
Copy-Item $mainDll (Join-Path $backup 'ghidra_native.dll')
Copy-Item $mainModelingJar (Join-Path $backup 'SoftwareModeling.jar')
Get-Item $mainJar,$mainDll,$mainModelingJar | ForEach-Object {
    [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $backup 'original-hashes.json')
$toolsDir = Join-Path $repo 'docs\programdb\tools'
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$scripts = "$driverDir;$toolsDir"
$driver = Join-Path $toolsDir 'B2CrashRecoveryDriver.java'
$treeDriver = Join-Path $toolsDir 'BTreeRecoveryDriver.java'
$headless = Join-Path $main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$pe = Join-Path $main 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$script:B1Warning = 'L1-B1 native managed BufferMgr: crash recovery is NOT available yet (RecoveryFile/Mgr land in B2) - data written since last save is lost on crash. Test-switch only.'

function Set-Mode([string]$L0, [string]$B1, [string]$T1) {
    $env:GHIDRA_JAVA_OPTIONS = "-Dghidra.db.nativeBufferMgr.enabled=$L0 -Dghidra.db.nativeManaged.enabled=$B1 -Dghidra.db.nativeTable.enabled=$T1 -Dghidra.db.nativeBufferMgr.dll=$mainDll -Dghidra.db.nativeTable.dll=$mainDll --enable-native-access=ALL-UNNAMED"
}
function Assert-ProcessMarkers([string]$Text, [string]$Log, [string[]]$Required) {
    foreach ($marker in $Required) {
        if (-not $Text.Contains($marker)) { throw "missing exact process marker '$marker': $Log" }
    }
    if ($Text -match 'BTREE_RECOVERY_(SEED|VERIFY)(?! PASS)') { throw "malformed tree marker: $Log" }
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
function HeadlessArgs([string]$Project, [string[]]$ScriptArgs, [bool]$Analyze = $false) {
    # Only the initial import is analyzed. Reopen/process calls must retain -noanalysis.
    return @($Project, 'proj1') + $(if ($Analyze) { @() } else { @('-noanalysis') }) + @('-scriptPath', $scripts) + $ScriptArgs
}
function Write-Cmd([string]$Path, [string[]]$HeadlessArgList) {
    $quoted = @($HeadlessArgList | ForEach-Object { '"' + ($_ -replace '"','\"') + '"' }) -join ' '
    [IO.File]::WriteAllText($Path, "@echo off`r`ncall `"$headless`" $quoted`r`nexit /b %errorlevel%`r`n")
}
function Invoke-Headless([string]$Project, [string[]]$ScriptArgs, [string]$Log, [string]$Mode = 'native', [string]$Commit = '', [bool]$Analyze = $false) {
    if ($Mode -eq 'defaults') { $env:GHIDRA_JAVA_OPTIONS = "-Dghidra.db.nativeBufferMgr.dll=$mainDll --enable-native-access=ALL-UNNAMED" }
    elseif ($Mode -eq 'b2') { Set-Mode 'true' 'true' 'false' }
    else { Set-Mode 'true' $(if ($Mode -eq 'java') {'false'} else {'true'}) $(if ($Mode -eq 'java') {'false'} else {'true'}) }
    if ($Mode -eq 'b2' -and ($env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeTable.enabled=false' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeBufferMgr.enabled=true' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeManaged.enabled=true')) { throw 'B2 import/prepare options incorrect' }
    if ($Mode -eq 'native' -and ($env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeBufferMgr.enabled=true' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeManaged.enabled=true' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeTable.enabled=true' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeBufferMgr.dll=' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeTable.dll=')) { throw 'native mode options incomplete' }
    if ($Mode -eq 'java' -and ($env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeTable.enabled=false' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeBufferMgr.enabled=true' -or
        $env:GHIDRA_JAVA_OPTIONS -notmatch 'ghidra.db.nativeManaged.enabled=false')) { throw 'Java control options incorrect' }
    $args = HeadlessArgs $Project $ScriptArgs $Analyze
    if ($Commit) { $args += @('-commit', $Commit) }
    $out = "$Log.stdout"; $err = "$Log.stderr"; $cmdFile = "$Log.cmd"
    Write-Cmd $cmdFile $args
    $p = Start-Process cmd.exe -ArgumentList @('/d', '/c', "`"$cmdFile`"") -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $text = [IO.File]::ReadAllText($out) + [IO.File]::ReadAllText($err)
    [IO.File]::WriteAllText($Log, $text)
    Remove-Item -LiteralPath $out,$err -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0 -or $text -match 'REPORT SCRIPT ERROR') { throw "headless failure exit=$($p.ExitCode) log=$Log" }
    if ($ScriptArgs -contains 'B2CrashRecoveryDriver.java' -and
        $text -notmatch 'B2_(RESULT PASS|PREPARE_SAVED|SNAPSHOT_DONE)') { throw "missing exact B2 process marker: $Log" }
    if ($ScriptArgs -contains 'BTreeRecoveryDriver.java' -and
        $text -notmatch 'BTREE_RECOVERY_(SEED|VERIFY) PASS') { throw "missing exact tree verification marker: $Log" }
    if ($ScriptArgs -contains 'ExportStateScript.java' -and -not $text.Contains('EXPORT_DONE')) {
        throw "missing exact export marker: $Log"
    }
    return $text
}
function Find-Java([string]$RunId) {
    @(Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object { $_.CommandLine -like "*$RunId*" })
}
function Start-Child([string]$Project, [string]$Dir, [string]$RunId, [string[]]$ScriptArgs) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    Set-Mode true true true
    $env:GHIDRA_JAVA_OPTIONS += " -Db2g5.runId=$RunId"
    $args = HeadlessArgs $Project $ScriptArgs
    Write-Cmd "$Dir\child.cmd" $args
    return Start-Process cmd.exe -ArgumentList @('/d', '/c', "`"$Dir\child.cmd`"") -NoNewWindow -PassThru -RedirectStandardOutput "$Dir\child.stdout" -RedirectStandardError "$Dir\child.stderr"
}
function Read-SharedText([string]$Path) {
    $fs=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    $reader=[IO.StreamReader]::new($fs)
    try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
}
function Stop-Child([string]$RunId, [string]$Dir) {
    $javas = @(Find-Java $RunId)
    if ($javas.Count -ne 1) { throw "expected exactly one JVM for ${RunId}, found $($javas.Count)" }
    foreach ($j in $javas) { Stop-Process -Id $j.ProcessId -Force }
    foreach ($j in $javas) {
        $deadline=(Get-Date).AddSeconds(10)
        while ((Get-Process -Id $j.ProcessId -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 20 }
        if (Get-Process -Id $j.ProcessId -ErrorAction SilentlyContinue) { throw "JVM $($j.ProcessId) survived kill" }
        $parentId = [int]$j.ParentProcessId
        if (Get-Process -Id $parentId -ErrorAction SilentlyContinue) { Wait-Process -Id $parentId -Timeout 10 -ErrorAction SilentlyContinue }
    }
    $text = if (Test-Path "$Dir\child.stdout") { Read-SharedText "$Dir\child.stdout" } else { '' }
    if (Test-Path "$Dir\child.stderr") { $text += Read-SharedText "$Dir\child.stderr" }
    [IO.File]::WriteAllText("$Dir\child.log", $text)
    @($javas | Select-Object ProcessId,CommandLine) | ConvertTo-Json | Set-Content -Encoding UTF8 "$Dir\killed-jvm.json"
    Remove-Item -LiteralPath "$Dir\child.stdout","$Dir\child.stderr" -Force -ErrorAction SilentlyContinue
}
function Wait-Stage([string]$Dir, [string]$Stage, [int]$Seconds = 90) {
    $deadline=(Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path "$Dir\$Stage.stage") { return }
        Start-Sleep -Milliseconds 20
    }
    throw "timeout waiting for stage $Stage in $Dir"
}
function File-ProofDir([string]$Root, [string]$Out) {
    Get-ChildItem $Root -File | Sort-Object Name | Select-Object Name,Length,LastWriteTimeUtc | ConvertTo-Json | Set-Content -Encoding UTF8 $Out
}
function File-Proof([string]$Project, [string]$Out) {
    $root = Get-ChildItem "$Project\proj1.rep\versioned" -Recurse -Directory | Where-Object { @(Get-ChildItem $_.FullName -Filter 'ver.*.gbf' -ErrorAction SilentlyContinue).Count -gt 0 } | Select-Object -First 1
    if (-not $root) { throw 'no versioned database directory' }
    File-ProofDir $root.FullName $Out
    return $root.FullName
}
function Active-Dir([string]$Project) {
    # Saves and transient files (tmp*.ps, change.data.gbf.tmp, db.N.gbf) happen in the
    # open working database under idata, not in the committed versioned history.
    $root = Get-ChildItem "$Project\proj1.rep\idata" -Recurse -Directory | Where-Object { @(Get-ChildItem $_.FullName -Filter 'db.*.gbf' -ErrorAction SilentlyContinue).Count -gt 0 } | Select-Object -First 1
    if (-not $root) { throw 'no active database directory' }
    return $root.FullName
}
function Find-Snapshot([string]$Project, [string]$Filter) {
    Get-ChildItem $Project -Recurse -Filter $Filter -File -ErrorAction SilentlyContinue | Select-Object -First 1
}
function Get-RecoveryValid([string]$Path) {
    # LocalBufferFile header: fixed 28 bytes, then parameter count and length/name/value entries.
    $fs=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    $br=[IO.BinaryReader]::new($fs,[Text.Encoding]::UTF8,$true)
    function Read-Int32BE([IO.BinaryReader]$Reader) {
        $bytes=$Reader.ReadBytes(4); if ($bytes.Length -ne 4) { throw 'truncated recovery header' }
        [Array]::Reverse($bytes); return [BitConverter]::ToInt32($bytes,0)
    }
    try {
        if ($fs.Length -lt 32) { return -1 }
        [void]$br.BaseStream.Seek(28,[IO.SeekOrigin]::Begin)
        $count=Read-Int32BE $br
        for ($i=0; $i -lt $count; $i++) {
            $n=Read-Int32BE $br; if ($n -le 0 -or $n -gt 256) { return -1 }
            $name=[Text.Encoding]::UTF8.GetString($br.ReadBytes($n))
            if ($br.BaseStream.Position + 4 -gt $fs.Length) { return -1 }
            $v=Read-Int32BE $br
            if ($name -eq '~RF.OrigBufCnt') { return $v }
        }
        return -1
    } finally { $br.Dispose(); $fs.Dispose() }
}
function Assert-Semantics([string]$Golden, [string]$Candidate, [string]$CompareLog, [string]$CompareJson, [int]$ExpectedCount) {
    $text = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $toolsDir 'compare-db.ps1') -Golden $Golden -Candidate $Candidate -OutJson $CompareJson 2>&1
    $joined=$text -join "`n"
    [IO.File]::WriteAllText($CompareLog, $joined)
    if ($LASTEXITCODE -ne 0 -or $joined -notmatch 'RESULT: PASS' -or $joined -notmatch 'SECTIONS: 8/8' -or $joined -notmatch 'KNOWN-ND=0' -or $joined -match 'FAIL=[1-9]' -or $joined -match 'ignored extra section') { throw "semantic compare failed: $CompareLog" }
}
function Verify-Candidate([string]$Project, [string]$Dir, [string]$Golden, [string]$ExpectedVersion, [string]$Comment, [bool]$Recovery, [string]$Batch = '', [int]$ExpectedCount = 86) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $log = "$Dir\verify.log"; $json = "$Dir\state.json"
    $a = @('-postScript','B2CrashRecoveryDriver.java','-runDir',$Dir,'-mode','verify','-expectNative','true','-expectRecovery',"$Recovery".ToLower(),'-expectedVersion',$ExpectedVersion,'-comment',$Comment)
    if ($Batch) { $a += @('-batchComment',$Batch) }
    $text = Invoke-Headless $Project $a $log
    if ($text -notmatch 'B2_RESULT PASS' -or $text -notmatch 'B2_UNDO_REDO') { throw "driver verify failed: $log" }
    # Semantic state is the B2 baseline (T1=false); L1 fixture reads are gated separately below.
    $text = Invoke-Headless $Project @('-process','WinHelloCPP.exe','-postScript','ExportStateScript.java','-jsonOut',$json) "$Dir\export.log" 'b2'
    if ($text -notmatch 'EXPORT_DONE') { throw 'export incomplete' }
    $doc = Get-Content $json -Raw | ConvertFrom-Json
    if (@($doc.truncatedSections).Count -ne 0) { throw 'truncated sections' }
    if ($doc.decompiled.count -ne $ExpectedCount) { throw "decompiled exact count expected=$ExpectedCount actual=$($doc.decompiled.count)" }
    Assert-Semantics $Golden $json "$Dir\compare.log" "$Dir\compare.json" $ExpectedCount
    $treeLog = "$Dir\tree-verify.log"
    $treeArgs = @('-postScript','BTreeRecoveryDriver.java','-mode','verify',
        '-expectedFixedRoot',$script:fixedRoot,'-expectedVariableRoot',$script:variableRoot)
    $treeText = Invoke-Headless $Project $treeArgs $treeLog
    Assert-ProcessMarkers $treeText $treeLog @('BTREE_RECOVERY_SWITCHES L0=true B1=true T1=true impl=NATIVE',
        'BTREE_RECOVERY_VERIFY PASS', "BTREE_RECOVERY_STATE fixedRoot=$($script:fixedRoot) variableRoot=$($script:variableRoot) fixedCount=1600 variableCount=8 fixedMax=1599 variableMax=800")
    $scoped = Get-ChildItem $Dir -Filter '*.log' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }
    $all = $scoped -join "`n"
    if ($all -match 'LocalManagedBufferFile sources are not supported') { throw 'change-map fallback WARN' }
    if ($all.Contains($script:B1Warning)) { throw 'B1 unsupported-recovery WARN present' }
}

$originalDriverHash=(Get-FileHash $driver).Hash
$originalTreeHash=(Get-FileHash $treeDriver).Hash
$buildId = Join-Path $repo 'Ghidra\Framework\DB\build\resources\main\ghidra_native_build.properties'
$hadBuildId = Test-Path $buildId
$originalBuildId = if ($hadBuildId) { [IO.File]::ReadAllBytes($buildId) } else { $null }
try {
    Invoke-Logged "$Evidence\cargo-build.txt" 'cargo' @('build','--release','--target-dir','target-l1table') $native
    if ((Get-FileHash $wtDll).Hash -ne (Get-FileHash $releaseDll).Hash) { throw 'release DLL selection mismatch' }
    Invoke-Logged "$Evidence\gradle-db-jar.txt" $gradle @('-p',$repo,':DB:jar',':SoftwareModeling:jar','--configure-on-demand','--console=plain') $repo
    # The module has no declared resources, so Gradle may clean a stale test-only
    # build-id file. Add the matching release hash to the freshly built jar itself.
    New-Item -ItemType Directory -Force -Path (Split-Path $buildId -Parent) | Out-Null
    $dllHash = (Get-FileHash $wtDll).Hash
    [IO.File]::WriteAllText($buildId, "ghidra.native.kernel.sha256=$dllHash`n")
    Invoke-Logged "$Evidence\jar-build-id.txt" 'jar.exe' @('uf',$wtJar,'-C',(Split-Path $buildId -Parent),'ghidra_native_build.properties') $repo
    Get-Item $wtJar,$wtModelingJar,$wtDll | ForEach-Object {
        [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 "$Evidence\runtime-hashes.json"
    Copy-Item $wtJar $mainJar -Force; Copy-Item $wtModelingJar $mainModelingJar -Force; Copy-Item $wtDll $mainDll -Force
    $dumpbin = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $dumpbin) { throw 'dumpbin.exe not found' }
    $exports = & $dumpbin.FullName /exports $wtDll
    $recovery = @($exports | Select-String '\bgn_recovery_').Count
    $bm = @($exports | Select-String '\bgn_bmgr_(get_index_count|reset_modified_since_snapshot)\b').Count
    if ($recovery -ne 25 -or $bm -ne 2) { throw "ABI exports recovery=$recovery bm=$bm" }
    @($exports | Select-String '\bgn_(recovery|bmgr)_') | ForEach-Object Line | Set-Content "$Evidence\dll-exports.txt"
    $prepared = Join-Path $build 'prepared\project'
    New-Item -ItemType Directory -Force -Path $prepared | Out-Null
    Invoke-Headless $prepared @('-import',$pe) "$Evidence\import-v1.log" 'b2' 'v1' $true | Out-Null
    Invoke-Headless $prepared @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$Evidence,'-mode','prepare','-comment','B2-PREPARED-v2','-expectNative','true') "$Evidence\prepare-v2.log" 'b2' 'v2' | Out-Null
    $proof = File-Proof $prepared "$Evidence\prepared-files.json"
    if (-not (Get-ChildItem $proof -Filter 'ver.*.gbf') -or -not (Get-ChildItem $proof -Filter 'change.*.gbf')) { throw 'second version did not create ver.* and change.*' }
    $seedLog = "$Evidence\seed-v3.log"
    $seedText = Invoke-Headless $prepared @('-postScript','BTreeRecoveryDriver.java','-mode','seed') $seedLog 'native' 'v3'
    Assert-ProcessMarkers $seedText $seedLog @('BTREE_RECOVERY_SWITCHES L0=true B1=true T1=true impl=NATIVE','BTREE_RECOVERY_SEED PASS')
    $state = [regex]::Match($seedText, 'BTREE_RECOVERY_STATE fixedRoot=(\d+) variableRoot=(\d+) fixedCount=1600 variableCount=8 fixedMax=1599 variableMax=800 .* pins=0')
    if (-not $state.Success) { throw 'seed did not produce the exact baseline tree state' }
    $script:fixedRoot = $state.Groups[1].Value
    $script:variableRoot = $state.Groups[2].Value
    $proof = File-Proof $prepared "$Evidence\baseline-v3-files.json"
    if (-not (Get-ChildItem $proof -Filter 'ver.*.gbf')) { throw 'tree baseline version 3 was not committed' }
    $baselineLog = "$Evidence\baseline-tree-verify.log"
    $baselineText = Invoke-Headless $prepared @('-postScript','BTreeRecoveryDriver.java','-mode','verify','-expectedFixedRoot',$script:fixedRoot,'-expectedVariableRoot',$script:variableRoot) $baselineLog
    Assert-ProcessMarkers $baselineText $baselineLog @('BTREE_RECOVERY_VERIFY PASS')
    $golden = "$Evidence\golden-state.json"
    Invoke-Headless $prepared @('-process','WinHelloCPP.exe','-postScript','ExportStateScript.java','-jsonOut',$golden) "$Evidence\golden-export.log" 'b2' | Out-Null
    $goldenDoc=Get-Content $golden -Raw | ConvertFrom-Json
    $expectedCount=[int]$goldenDoc.decompiled.count
    if ([int]$goldenDoc.functions.count -eq 0 -or @($goldenDoc.functions.items).Count -eq 0 -or $expectedCount -eq 0 -or @($goldenDoc.decompiled.items).Count -ne $expectedCount) { throw "clean golden is not analyzed: functions=$($goldenDoc.functions.count) decompiled=$expectedCount" }
    "functions=$($goldenDoc.functions.count) exact decompiled count=$expectedCount (clean prepared reopen)" | Set-Content "$Evidence\expected-count.txt"
    if ((Get-Content "$Evidence\expected-count.txt" -Raw) -notmatch "exact decompiled count=$expectedCount\b") { throw 'expected-count.txt was not derived from the analyzed golden' }
    Assert-Semantics $golden $golden "$Evidence\golden-self-compare.log" "$Evidence\golden-self-compare.json" $expectedCount
    if ($SelfTestOnly) {
        $dir = Join-Path $Evidence 'missing-tree-marker'
        if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
        New-Item -ItemType Directory $dir | Out-Null
        $bytes = [IO.File]::ReadAllBytes($treeDriver)
        $text = [Text.Encoding]::UTF8.GetString($bytes)
        $needle = 'mode.toUpperCase() + " PASS"'
        if (-not $text.Contains($needle)) { throw 'tree mutation target absent' }
        [IO.File]::WriteAllText($treeDriver, $text.Replace($needle,
            'mode.toUpperCase() + "_MUTATED"'), [Text.UTF8Encoding]::new($false))
        try {
            $failed = $false
            try {
                Invoke-Headless $prepared @('-postScript','BTreeRecoveryDriver.java','-mode','verify',
                    '-expectedFixedRoot',$script:fixedRoot,'-expectedVariableRoot',$script:variableRoot) "$dir\red.log" | Out-Null
            }
            catch {
                $failed = $true
                "EXPECTED RED: $($_.Exception.Message)" | Set-Content "$dir\red-proof.txt"
            }
            $redText = [IO.File]::ReadAllText("$dir\red.log")
            if (-not $failed -or $redText -notmatch 'BTREE_RECOVERY_VERIFY_MUTATED' -or
                $redText -match 'BTREE_RECOVERY_VERIFY PASS' -or
                $redText -notmatch 'BTREE_RECOVERY_STATE .* pins=0') {
                throw 'missing-marker RED did not fail closed after complete read-only verification'
            }
        }
        finally {
            [IO.File]::WriteAllBytes($treeDriver, $bytes)
            if ((Get-FileHash $treeDriver).Hash -ne $originalTreeHash) { throw 'tree driver restore not byte-identical' }
            (Get-FileHash $treeDriver).Hash | Set-Content "$dir\tree-driver-restored.sha256"
            if ((Get-FileHash $driver).Hash -ne $originalDriverHash) { throw 'B2 driver changed during self-test' }
        }
        $greenText = Invoke-Headless $prepared @('-postScript','BTreeRecoveryDriver.java','-mode','verify',
            '-expectedFixedRoot',$script:fixedRoot,'-expectedVariableRoot',$script:variableRoot) "$dir\green.log"
        Assert-ProcessMarkers $greenText "$dir\green.log" @('BTREE_RECOVERY_VERIFY PASS')
        'PASS: missing exact BTREE_RECOVERY_VERIFY PASS marker was rejected; restored driver passed; B2 driver unchanged' |
            Set-Content "$Evidence\self-test-result.txt"
        return
    }
    $cases = @(
        @{Name='snapshot';Slot='';Recovery=$true;Version=3;Comment='B2-E1';Stage='snapshot'},
        @{Name='a-write';Slot='A';Recovery=$false;Version=3;Comment='BASE';Stage='ab-a-write'},
        @{Name='b-write';Slot='B';Recovery=$true;Version=3;Comment='B2-E1';Stage='ab-b-write'},
        @{Name='presave';Slot='';Recovery=$true;Version=3;Comment='B2-E1';Stage='presave'},
        @{Name='change-data';Slot='';Recovery=$true;Version=3;Comment='B2-E1';Stage='change-data'},
        @{Name='save-rename';Slot='';Recovery=$false;Version=4;Comment='B2-E1';Stage='save-rename-post'},
        @{Name='source-switch';Slot='';Recovery=$false;Version=3;Comment='BASE';Stage='source-switch-deleted'},
        @{Name='lock-fail';Slot='';Recovery=$true;Version=3;Comment='B2-E1';Stage='lock-fail-postunlock'},
        @{Name='delete-fail';Slot='';Recovery=$false;Version=3;Comment='BASE';Stage='delete-fail-postunlock'},
        @{Name='rename-fail';Slot='';Recovery=$false;Version=3;Comment='BASE';Stage='rename-fail-postunlock'}
    )
    $results=@()
    foreach ($case in $cases) {
        # Accepted evidence must be one clean matrix per run, not stale retries.
        1..3 | ForEach-Object {
            $stale = Join-Path $Evidence ($case.Name + '-attempt' + $_)
            if (Test-Path $stale) { Remove-Item -Recurse -Force $stale }
        }
        $casePassed=$false
        for ($attempt=1; $attempt -le 3; $attempt++) {
            $dir = Join-Path $Evidence ($case.Name + '-attempt' + $attempt)
            if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            # Runtime projects belong to the ignored build tree; Evidence keeps text only.
            $project = Join-Path $build "$($case.Name)-attempt$attempt\project"; Copy-Item $prepared $project -Recurse
            $p=$null; $lock=$null
            try {
                $mode = if ($case.Name -eq 'a-write' -or $case.Name -eq 'b-write') { 'ab-write' } else { $case.Name }
                $a = @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$dir,'-mode',$mode,'-comment','B2-E1','-expectNative','true')
                if ($case.Slot) { $a += @('-slot',$case.Slot) }
                if ($case.Batch) { $a += @('-batchComment',$case.Batch) }
                $runId="b2g5-$($case.Name)-$attempt-$([guid]::NewGuid().ToString('N'))"
                $p = Start-Child $project $dir $runId $a
                $root = Active-Dir $project
                File-ProofDir $root "$dir\files-before.json"
                if ($case.Name -eq 'source-switch') {
                    Wait-Stage $dir 'source-switch-entry'
                    $snap=Find-Snapshot $project 'snapshot?.grf'
                    if (-not $snap -or (Get-RecoveryValid $snap.FullName) -ne 1) { throw 'source-switch initial snapshot not valid' }
                    "source-switch valid=1 file=$($snap.Name)" | Set-Content "$dir\stage-proof.txt"
                    $lock=[IO.File]::Open($snap.FullName,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
                    New-Item "$dir\source-switch-entry.release" | Out-Null
                    Wait-Stage $dir 'source-switch-invalid'
                    if ((Get-RecoveryValid $snap.FullName) -ne 0) { throw 'source-switch invalidation not externally observed' }
                    Add-Content "$dir\stage-proof.txt" 'source-switch valid=0 (checked reflected path; delete lock held)'
                    File-ProofDir $root "$dir\files-invalid.json"
                    $lock.Dispose(); $lock=$null
                    New-Item "$dir\source-switch-invalid.release" | Out-Null
                    Wait-Stage $dir 'source-switch-deleted'
                    if (Test-Path $snap.FullName) { throw 'source-switch deletion not externally observed' }
                    Add-Content "$dir\stage-proof.txt" 'source-switch deleted=true'
                    File-ProofDir $root "$dir\files-deleted.json"
                }
                elseif ($case.Name -like '*-fail') {
                    Wait-Stage $dir ($case.Name + '-ready')
                    $snap = Find-Snapshot $project 'snapshot?.grf'
                    if (-not $snap -or (Get-RecoveryValid $snap.FullName) -ne 1) { throw 'injection initial snapshot not valid' }
                    # Deny writes (invalidate must fail) but allow reads (driver proves valid=1 in-place).
                    if ($case.Name -eq 'lock-fail') { $lock=[IO.File]::Open($snap.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read) }
                    elseif ($case.Name -eq 'delete-fail') { $lock=[IO.File]::Open($snap.FullName,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite) }
                    New-Item "$dir\$($case.Name)-ready.release" | Out-Null
                    if ($case.Name -eq 'rename-fail') {
                        Wait-Stage $dir 'rename-fail-completing'
                        $tmp=Get-ChildItem $root -Filter 'tmp*.ps' | Select-Object -First 1
                        if (-not $tmp) { throw 'no tmp pre-save for rename injection' }
                        $lock=[IO.File]::Open($tmp.FullName,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
                        New-Item "$dir\rename-fail-completing.release" | Out-Null
                    }
                    Wait-Stage $dir ($case.Name + '-unlock')
                    File-ProofDir $root "$dir\files-after-failure.json"
                    if ($case.Name -eq 'rename-fail' -and (Get-ChildItem $root -Filter 'db.*.gbf' | Where-Object Name -Match 'db.4.gbf')) { throw 'rename failure unexpectedly committed db.4.gbf' }
                    if ($lock) { $lock.Dispose(); $lock=$null }
                    New-Item "$dir\$($case.Name)-unlock.release" | Out-Null
                    Wait-Stage $dir ($case.Name + '-postunlock')
                }
                else { Wait-Stage $dir $case.Stage }
                if ($case.Name -eq 'snapshot') {
                    $snap=Find-Snapshot $project 'snapshot?.grf'
                    if (-not $snap -or (Get-RecoveryValid $snap.FullName) -ne 1) { throw 'explicit snapshot not externally valid' }
                    "snapshot valid=1 file=$($snap.Name) length=$($snap.Length)" | Set-Content "$dir\stage-proof.txt"
                }
                if ($case.Name -eq 'a-write') {
                    $aFile=Find-Snapshot $project 'snapshotA.grf'
                    if (-not $aFile -or (Get-RecoveryValid $aFile.FullName) -eq 1) { throw 'A-write snapshot missing or already valid' }
                    "A-write external proof: file exists, valid=$((Get-RecoveryValid $aFile.FullName)), length=$($aFile.Length)" | Set-Content "$dir\stage-proof.txt"
                }
                if ($case.Name -eq 'b-write') {
                    $aFile=Find-Snapshot $project 'snapshotA.grf'
                    $bFile=Find-Snapshot $project 'snapshotB.grf'
                    if (-not $aFile -or -not $bFile -or (Get-RecoveryValid $aFile.FullName) -ne 1 -or (Get-RecoveryValid $bFile.FullName) -eq 1) { throw 'B-write predecessor/current proof failed' }
                    "B-write external proof: A valid=$((Get-RecoveryValid $aFile.FullName)), B valid=$((Get-RecoveryValid $bFile.FullName)), B length=$($bFile.Length)" | Set-Content "$dir\stage-proof.txt"
                }
                if ($case.Name -eq 'change-data') {
                    $tmp=Get-ChildItem $root -Filter 'change.*.gbf.tmp' -ErrorAction SilentlyContinue | Where-Object Length -gt 0 | Select-Object -First 1
                    if (-not $tmp) { throw 'change.*.gbf.tmp missing or empty at stage' }
                    "change-data external proof: $($tmp.Name) length=$($tmp.Length), main db not renamed" | Set-Content "$dir\stage-proof.txt"
                }
                if ($case.Name -eq 'presave') {
                    $tmp=Get-ChildItem $root -Filter 'tmp*.ps' | Select-Object -First 1
                    if (-not $tmp) { throw 'pre-save tmp missing' }
                    "presave external proof: $($tmp.Name) length=$($tmp.Length)" | Set-Content "$dir\stage-proof.txt"
                }
                if ($case.Name -eq 'save-rename') {
                    if (-not (Test-Path "$root\db.4.gbf")) { throw 'actual db.4.gbf transition missing' }
                    "save-rename external proof: db.3.gbf -> db.4.gbf; driver version 3 -> 4" | Set-Content "$dir\stage-proof.txt"
                }
                File-ProofDir $root "$dir\files-prekill.json"
                Stop-Child $runId $dir
                $verifyDir = Join-Path $dir 'verify'
                Verify-Candidate $project $verifyDir $golden $case.Version $case.Comment $case.Recovery $case.Batch $expectedCount
                $casePassed=$true
                "PASS attempt=$attempt runId=$runId expectedDecompiled=$expectedCount" | Set-Content "$dir\result.txt"
                $results += [pscustomobject]@{case=$case.Name;attempt=$attempt;result='PASS';runId=$runId}
                break
            }
            catch {
                "FAIL attempt=$attempt $($_.Exception.Message)" | Set-Content "$dir\result.txt"
                $results += [pscustomobject]@{case=$case.Name;attempt=$attempt;result='FAIL';message=$_.Exception.Message}
                if ($lock) { try { $lock.Dispose() } catch {} }
                if ($p) { try { Stop-Child $runId $dir } catch {} }
                if ($attempt -eq 3) { throw }
            }
        }
        if (-not $casePassed) { throw "case did not pass: $($case.Name)" }
    }
    $results | ConvertTo-Json | Set-Content -Encoding UTF8 "$Evidence\attempts.json"
    $javaDir = Join-Path $Evidence 'java-control'; if (Test-Path $javaDir) { Remove-Item -Recurse -Force $javaDir }; New-Item -ItemType Directory $javaDir | Out-Null
    $javaProject = Join-Path $build 'java-control\project'; Copy-Item $prepared $javaProject -Recurse
    Invoke-Headless $javaProject @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$javaDir,'-mode','snapshot','-comment','B2-JAVA','-expectNative','false') "$javaDir\snapshot.log" 'java' | Out-Null
    Invoke-Headless $javaProject @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$javaDir,'-mode','prepare','-comment','B2-JAVA-SAVED','-expectNative','false') "$javaDir\save.log" 'java' 'v4' | Out-Null
    $javaText = (Get-ChildItem $javaDir -Filter '*.log' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
    if ([regex]::Matches($javaText, 'LocalManagedBufferFile sources are not supported').Count -ne 2 -or
        $javaText.Contains($script:B1Warning)) { throw 'Java control fallback evidence mismatch' }
    'PASS: Java control produced the expected fallback in both phases; no unsupported-recovery WARN' |
        Set-Content "$javaDir\expected-fallback.txt"
    $defDir = Join-Path $Evidence 'defaults-probe'; if (Test-Path $defDir) { Remove-Item -Recurse -Force $defDir }; New-Item -ItemType Directory $defDir | Out-Null
    $defProject = Join-Path $build 'defaults-probe\project'; Copy-Item $prepared $defProject -Recurse
    $env:GHIDRA_JAVA_OPTIONS = "-Dghidra.db.nativeBufferMgr.dll=$mainDll --enable-native-access=ALL-UNNAMED"
    if ($env:GHIDRA_JAVA_OPTIONS -match 'ghidra.db.native(BufferMgr|Managed|Table)\.enabled') { throw 'defaults probe sets a native switch' }
    $args=HeadlessArgs $defProject @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$defDir,'-mode','defaults-probe')
    Write-Cmd "$defDir\probe.cmd" $args
    $p=Start-Process cmd.exe -ArgumentList @('/d','/c',"`"$defDir\probe.cmd`"") -NoNewWindow -Wait -PassThru -RedirectStandardOutput "$defDir\stdout" -RedirectStandardError "$defDir\stderr"
    [IO.File]::WriteAllText("$defDir\probe.log",[IO.File]::ReadAllText("$defDir\stdout")+[IO.File]::ReadAllText("$defDir\stderr"))
    Remove-Item -LiteralPath "$defDir\stdout","$defDir\stderr" -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0 -or [IO.File]::ReadAllText("$defDir\probe.log") -notmatch 'B2_DEFAULTS L0=false B1=false impl=JAVA nativeHandleCalls=0') { throw 'fresh-JVM defaults probe failed' }
    $passes = @($results | Where-Object result -eq 'PASS')
    $failures = @($results | Where-Object result -eq 'FAIL')
    if ($cases.Count -ne 10 -or $passes.Count -ne 10 -or $failures.Count -ne 0 -or
        @($passes.case | Sort-Object -Unique).Count -ne 10) { throw 'matrix is not exactly ten clean PASS cases' }
    # The Java control has an explicitly asserted expected fallback; native/B2 evidence must stay clean.
    $allLogs = Get-ChildItem $Evidence -Recurse -Filter '*.log' |
        Where-Object { $_.DirectoryName -notlike "$javaDir*" } |
        ForEach-Object { [IO.File]::ReadAllText($_.FullName) }
    $allText = $allLogs -join "`n"
    if ($allText -match 'LocalManagedBufferFile sources are not supported' -or
        $allText.Contains($script:B1Warning)) { throw 'fallback/unsupported-recovery WARN in matrix evidence' }
    'BTREE_RECOVERY_MATRIX PASS cases=10/10 attempts=' + $results.Count +
        ' baselineVersion=3 saveRenameVersion=4 exactDecompiled=' + $expectedCount +
        ' treeVerification=10/10 nativeFallbackWarnings=0 javaControlFallbacks=2 B2DriverSHA256=' + $originalDriverHash |
        Set-Content "$Evidence\gate-summary.txt"
}
finally {
    try {
        Restore-Backup $backup
        if ((Get-FileHash $driver).Hash -ne $originalDriverHash) { throw 'B2 driver differs from original after run' }
        if ((Get-FileHash $treeDriver).Hash -ne $originalTreeHash) { throw 'tree driver differs from original after run' }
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
            if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS=$oldOptions } else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS }
        }
    }
}
