param(
    [string]$Worktree = "D:\prog\github\ghidra-l1b2",
    [string]$MainRepo = "D:\prog\github\ghidra",
    [string]$Evidence = "",
    [switch]$SelfTestOnly
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
$main = (Resolve-Path $MainRepo).Path
if (-not $Evidence) { $Evidence = Join-Path $repo 'docs\programdb\evidence\l1-b2\green' }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$build = Join-Path $repo 'build\b2-g5'
$mainJar = Join-Path $main 'Ghidra\Framework\DB\build\libs\DB.jar'
$mainDll = Join-Path $main 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$wtJar = Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar'
$wtDll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$backup = Join-Path $build 'runtime-backup'

function Restore-Backup([string]$Path) {
    Copy-Item (Join-Path $Path 'DB.jar') $mainJar -Force
    Copy-Item (Join-Path $Path 'ghidra_native.dll') $mainDll -Force
    if ((Get-FileHash $mainJar).Hash -ne (Get-FileHash (Join-Path $Path 'DB.jar')).Hash -or
        (Get-FileHash $mainDll).Hash -ne (Get-FileHash (Join-Path $Path 'ghidra_native.dll')).Hash) { throw 'runtime restore mismatch' }
    Get-Item $mainJar,$mainDll | ForEach-Object {
        [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Path 'restored-hashes.json')
}
# Forced runner termination bypasses finally. Recover any stale overlay BEFORE cleanup.
if (Test-Path $backup) { Restore-Backup $backup }
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Path $backup | Out-Null
Copy-Item $mainJar (Join-Path $backup 'DB.jar')
Copy-Item $mainDll (Join-Path $backup 'ghidra_native.dll')
Get-Item $mainJar,$mainDll | ForEach-Object {
    [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $backup 'original-hashes.json')
$toolsDir = Join-Path $repo 'docs\programdb\tools'
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$scripts = "$driverDir;$toolsDir"
$driver = Join-Path $toolsDir 'B2CrashRecoveryDriver.java'
$headless = Join-Path $main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$pe = Join-Path $main 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$script:B1Warning = 'L1-B1 native managed BufferMgr: crash recovery is NOT available yet (RecoveryFile/Mgr land in B2) - data written since last save is lost on crash. Test-switch only.'

function Set-Mode([string]$L0, [string]$B1) {
    $env:GHIDRA_JAVA_OPTIONS = "-Dghidra.db.nativeBufferMgr.enabled=$L0 -Dghidra.db.nativeManaged.enabled=$B1 -Dghidra.db.nativeBufferMgr.dll=$mainDll --enable-native-access=ALL-UNNAMED"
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
    else { Set-Mode $(if ($Mode -eq 'java') {'true'} else {'true'}) $(if ($Mode -eq 'java') {'false'} else {'true'}) }
    $args = HeadlessArgs $Project $ScriptArgs $Analyze
    if ($Commit) { $args += @('-commit', $Commit) }
    $out = "$Log.stdout"; $err = "$Log.stderr"; $cmdFile = "$Log.cmd"
    Write-Cmd $cmdFile $args
    $p = Start-Process cmd.exe -ArgumentList @('/d', '/c', "`"$cmdFile`"") -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $text = [IO.File]::ReadAllText($out) + [IO.File]::ReadAllText($err)
    [IO.File]::WriteAllText($Log, $text)
    if ($p.ExitCode -ne 0 -or $text -match 'REPORT SCRIPT ERROR' -or ($ScriptArgs -contains 'B2CrashRecoveryDriver.java' -and $text -notmatch 'B2_(RESULT|PREPARE_SAVED|SNAPSHOT_DONE)')) { throw "headless failure exit=$($p.ExitCode) log=$Log" }
    return $text
}
function Find-Java([string]$RunId) {
    @(Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object { $_.CommandLine -like "*$RunId*" })
}
function Start-Child([string]$Project, [string]$Dir, [string]$RunId, [string[]]$ScriptArgs) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    Set-Mode true true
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
    $text = Invoke-Headless $Project @('-process','WinHelloCPP.exe','-postScript','ExportStateScript.java','-jsonOut',$json) "$Dir\export.log"
    if ($text -notmatch 'EXPORT_DONE') { throw 'export incomplete' }
    $doc = Get-Content $json -Raw | ConvertFrom-Json
    if (@($doc.truncatedSections).Count -ne 0) { throw 'truncated sections' }
    if ($doc.decompiled.count -ne $ExpectedCount) { throw "decompiled exact count expected=$ExpectedCount actual=$($doc.decompiled.count)" }
    Assert-Semantics $Golden $json "$Dir\compare.log" "$Dir\compare.json" $ExpectedCount
    $scoped = Get-ChildItem $Dir -Filter '*.log' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }
    $all = $scoped -join "`n"
    if ($all -match 'LocalManagedBufferFile sources are not supported') { throw 'change-map fallback WARN' }
    if ($all.Contains($script:B1Warning)) { throw 'B1 unsupported-recovery WARN present' }
}

$originalDriverHash=(Get-FileHash $driver).Hash
try {
    Get-Item $wtJar,$wtDll | ForEach-Object {
        [pscustomobject]@{ Path=$_.FullName; Length=$_.Length; SHA256=(Get-FileHash $_.FullName).Hash }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 "$Evidence\runtime-hashes.json"
    Copy-Item $wtJar $mainJar -Force; Copy-Item $wtDll $mainDll -Force
    $dumpbin = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $dumpbin) { throw 'dumpbin.exe not found' }
    $exports = & $dumpbin.FullName /exports $wtDll
    $recovery = @($exports | Select-String '\bgn_recovery_').Count
    $bm = @($exports | Select-String '\bgn_bmgr_(get_index_count|reset_modified_since_snapshot)\b').Count
    if ($recovery -ne 25 -or $bm -ne 2) { throw "ABI exports recovery=$recovery bm=$bm" }
    @($exports | Select-String '\bgn_(recovery|bmgr)_') | ForEach-Object Line | Set-Content "$Evidence\dll-exports.txt"
    $prepared = Join-Path $build 'prepared\project'
    New-Item -ItemType Directory -Force -Path $prepared | Out-Null
    Invoke-Headless $prepared @('-import',$pe) "$Evidence\import-v1.log" 'native' 'v1' $true | Out-Null
    Invoke-Headless $prepared @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$Evidence,'-mode','prepare','-comment','B2-PREPARED-v2','-expectNative','true') "$Evidence\prepare-v2.log" 'native' 'v2' | Out-Null
    $proof = File-Proof $prepared "$Evidence\prepared-files.json"
    if (-not (Get-ChildItem $proof -Filter 'ver.*.gbf') -or -not (Get-ChildItem $proof -Filter 'change.*.gbf')) { throw 'second version did not create ver.* and change.*' }
    $golden = "$Evidence\golden-state.json"
    Invoke-Headless $prepared @('-process','WinHelloCPP.exe','-postScript','ExportStateScript.java','-jsonOut',$golden) "$Evidence\golden-export.log" | Out-Null
    $goldenDoc=Get-Content $golden -Raw | ConvertFrom-Json
    $expectedCount=[int]$goldenDoc.decompiled.count
    if ([int]$goldenDoc.functions.count -eq 0 -or @($goldenDoc.functions.items).Count -eq 0 -or $expectedCount -eq 0 -or @($goldenDoc.decompiled.items).Count -ne $expectedCount) { throw "clean golden is not analyzed: functions=$($goldenDoc.functions.count) decompiled=$expectedCount" }
    "functions=$($goldenDoc.functions.count) exact decompiled count=$expectedCount (clean prepared reopen)" | Set-Content "$Evidence\expected-count.txt"
    if ((Get-Content "$Evidence\expected-count.txt" -Raw) -notmatch "exact decompiled count=$expectedCount\b") { throw 'expected-count.txt was not derived from the analyzed golden' }
    Assert-Semantics $golden $golden "$Evidence\golden-self-compare.log" "$Evidence\golden-self-compare.json" $expectedCount
    if ($SelfTestOnly) {
        foreach ($name in @('red-mutation', 'green-mutation')) {
            $stale = Join-Path $Evidence $name
            if (Test-Path $stale) { Remove-Item -Recurse -Force $stale }
        }
        Remove-Item (Join-Path $Evidence 'self-test-result.txt') -ErrorAction SilentlyContinue
        # Real mutation: disable the explicit-snapshot stage marker, prove the harness
        # fails to obtain stage proof, then restore the driver byte-identically.
        $bytes=[IO.File]::ReadAllBytes($driver)
        $text=[Text.Encoding]::UTF8.GetString($bytes)
        $needle='println("B2_STAGE " + gate);'
        if (-not $text.Contains($needle)) { throw 'mutation target absent' }
        [IO.File]::WriteAllText($driver,$text.Replace($needle,'println("B2_STAGE_MUTATED " + gate); gate("mutated-" + gate);'),[Text.UTF8Encoding]::new($false))
        try {
            $dir=Join-Path $Evidence 'red-mutation'; New-Item -ItemType Directory $dir | Out-Null
            $project=Join-Path $dir 'project'; Copy-Item $prepared $project -Recurse
            $p=Start-Child $project $dir 'b2g5-red-mutation' @('-postScript','B2CrashRecoveryDriver.java','-runDir',$dir,'-mode','snapshot','-comment','B2-RED','-expectNative','true')
            $failed=$false
            try { Wait-Stage $dir 'snapshot' 15 } catch { $failed=$true }
            Stop-Child 'b2g5-red-mutation' $dir
            if (-not $failed) { throw 'mutation unexpectedly supplied stage proof' }
            $mutatedLog=[IO.File]::ReadAllText("$dir\child.log")
            if ($mutatedLog -notmatch 'B2_STAGE_MUTATED snapshot' -or $mutatedLog -match 'B2_STAGE snapshot') { throw 'mutation did not fail for missing stage proof' }
            'EXPECTED RED: mutation removed B2_STAGE snapshot; harness timed out awaiting stage proof' | Set-Content "$dir\mutation-proof.txt"
        }
        finally {
            [IO.File]::WriteAllBytes($driver,$bytes)
            if ((Get-FileHash $driver).Hash -ne $originalDriverHash) { throw 'driver restore not byte-identical' }
            (Get-FileHash $driver).Hash | Set-Content "$dir\driver-restored.sha256"
        }
        $greenDir=Join-Path $Evidence 'green-mutation'; New-Item -ItemType Directory $greenDir | Out-Null
        $greenProject=Join-Path $greenDir 'project'; Copy-Item $prepared $greenProject -Recurse
        $greenId='b2g5-green-mutation'
        $gp=$null
        try {
            $gp=Start-Child $greenProject $greenDir $greenId @('-postScript','B2CrashRecoveryDriver.java','-runDir',$greenDir,'-mode','snapshot','-comment','B2-E1','-expectNative','true')
            $greenRoot=File-Proof $greenProject "$greenDir\files-before.json"
            Wait-Stage $greenDir 'snapshot'
            $greenSnap=Get-ChildItem $greenProject -Recurse -Filter 'snapshot?.grf' | Select-Object -First 1
            if (-not $greenSnap -or (Get-RecoveryValid $greenSnap.FullName) -ne 1) { throw 'GREEN self-test snapshot invalid' }
            'GREEN snapshot stage proof and valid=1' | Set-Content "$greenDir\stage-proof.txt"
            Stop-Child $greenId $greenDir
            Verify-Candidate $greenProject (Join-Path $greenDir 'verify') $golden '2' 'B2-E1' $true '' $expectedCount
            'PASS restored stage enforcement and real crash/reopen verification' | Set-Content "$Evidence\self-test-result.txt"
        }
        finally { if ($gp -and -not $gp.HasExited) { try { Stop-Child $greenId $greenDir } catch {} } }
        return
    }
    $cases = @(
        @{Name='snapshot';Slot='';Recovery=$true;Version=2;Comment='B2-E1';Stage='snapshot'},
        @{Name='a-write';Slot='A';Recovery=$false;Version=2;Comment='BASE';Stage='ab-a-write'},
        @{Name='b-write';Slot='B';Recovery=$true;Version=2;Comment='B2-E1';Stage='ab-b-write'},
        @{Name='presave';Slot='';Recovery=$true;Version=2;Comment='B2-E1';Stage='presave'},
        @{Name='change-data';Slot='';Recovery=$true;Version=2;Comment='B2-E1';Stage='change-data'},
        @{Name='save-rename';Slot='';Recovery=$false;Version=3;Comment='B2-E1';Stage='save-rename-post'},
        @{Name='source-switch';Slot='';Recovery=$false;Version=2;Comment='BASE';Stage='source-switch-deleted'},
        @{Name='lock-fail';Slot='';Recovery=$true;Version=2;Comment='B2-E1';Stage='lock-fail-postunlock'},
        @{Name='delete-fail';Slot='';Recovery=$false;Version=2;Comment='BASE';Stage='delete-fail-postunlock'},
        @{Name='rename-fail';Slot='';Recovery=$false;Version=2;Comment='BASE';Stage='rename-fail-postunlock'}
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
            $project = Join-Path $dir 'project'; Copy-Item $prepared $project -Recurse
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
                    if ($case.Name -eq 'rename-fail' -and (Get-ChildItem $root -Filter 'db.*.gbf' | Where-Object Name -Match 'db.3.gbf')) { throw 'rename failure unexpectedly committed db.3.gbf' }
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
                    if (-not (Test-Path "$root\db.3.gbf")) { throw 'actual db.3.gbf transition missing' }
                    "save-rename external proof: db.2.gbf -> db.3.gbf; driver version 2 -> 3" | Set-Content "$dir\stage-proof.txt"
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
    $javaProject = Join-Path $javaDir 'project'; Copy-Item $prepared $javaProject -Recurse
    Invoke-Headless $javaProject @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$javaDir,'-mode','snapshot','-comment','B2-JAVA','-expectNative','false') "$javaDir\snapshot.log" 'java' | Out-Null
    Invoke-Headless $javaProject @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$javaDir,'-mode','prepare','-comment','B2-JAVA-SAVED','-expectNative','false') "$javaDir\save.log" 'java' 'v3' | Out-Null
    $defDir = Join-Path $Evidence 'defaults-probe'; if (Test-Path $defDir) { Remove-Item -Recurse -Force $defDir }; New-Item -ItemType Directory $defDir | Out-Null
    $defProject = Join-Path $defDir 'project'; Copy-Item $prepared $defProject -Recurse
    $env:GHIDRA_JAVA_OPTIONS = "-Dghidra.db.nativeBufferMgr.dll=$mainDll --enable-native-access=ALL-UNNAMED"
    $args=HeadlessArgs $defProject @('-process','WinHelloCPP.exe','-postScript','B2CrashRecoveryDriver.java','-runDir',$defDir,'-mode','defaults-probe')
    Write-Cmd "$defDir\probe.cmd" $args
    $p=Start-Process cmd.exe -ArgumentList @('/d','/c',"`"$defDir\probe.cmd`"") -NoNewWindow -Wait -PassThru -RedirectStandardOutput "$defDir\stdout" -RedirectStandardError "$defDir\stderr"
    [IO.File]::WriteAllText("$defDir\probe.log",[IO.File]::ReadAllText("$defDir\stdout")+[IO.File]::ReadAllText("$defDir\stderr"))
    if ($p.ExitCode -ne 0 -or [IO.File]::ReadAllText("$defDir\probe.log") -notmatch 'B2_DEFAULTS L0=false B1=false impl=JAVA nativeHandleCalls=0') { throw 'fresh-JVM defaults probe failed' }
    'B2 G5 PASS; B2 excludes G6; production defaults remain off' | Set-Content "$Evidence\gate-summary.txt"
}
finally {
    Restore-Backup $backup
    if ((Get-FileHash $driver).Hash -ne $originalDriverHash) { throw 'driver differs from original after run' }
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS=$oldOptions } else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS }
}
