# run-code-m3-cross-open.ps1 — LS-2 code-M3 Task 10 cross-open matrix.
#
# Why this script exists: M1/M2 proved row equality when the same backend reads
# its own writes. M3 changed the *encoder* (kernel `gn_code_*_encode` behind
# `-Dghidra.db.nativeCodeRowCodec.enabled`), so the open/save/reopen matrix has
# to be rerun in both directions: Rust-written rows must survive a Java
# (row-codec-off, and also pre-M3 master) open/save/reopen, and Java-written
# rows must survive a Rust open/save/reopen.
#
# Matrix (design/l2-slice-code-design.md §6.2):
#   java-built  : import with every native switch off -> Rust open, mutate,
#                 save, reopen -> Rust and Java snapshots must be row-equal.
#   rust-built  : import with native table + kernel row codec on -> Java open
#                 (row codec off), and the pre-M3 master build open; express
#                 save from the master build; reopen Rust -> row-equal.
#   old-project : an M1-era, Java-produced ProjectDB -> Rust open, mutate,
#                 save, reopen -> row-equal.
#
# Judgement is the row snapshot plus the COUNTERS line: ON snapshots must show
# kernel decodes (rowCodecDecodes > 0), OFF snapshots must show 0, and the
# master (pre-M3) snapshot must report -1 (class absent). Row equality alone
# would also pass if both legs silently used the Java codec.
#
# Usage:
#   & .\docs\programdb\tools\run-code-m3-cross-open.ps1
#   & .\docs\programdb\tools\run-code-m3-cross-open.ps1 -SkipBuild -SkipOldJava

param(
    [string]$Repo = 'D:\prog\github\ghidra-l2code',
    [string]$OldJavaRepo = 'D:\prog\github\ghidra',
    [ValidateSet('WinHello', 'Notepad')][string[]]$Corpora = @('WinHello'),
    [switch]$SkipBuild,
    [switch]$SkipOldJava,
    [switch]$SkipOldProject,
    [string]$Evidence = ''
)

$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path -LiteralPath $Repo).Path
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$tools = Join-Path $repo 'docs\programdb\tools'
$gate = Join-Path $tools 'compare-code-rows.ps1'
$work = Join-Path $repo 'build\ls2-code-m3-10'
$logs = Join-Path $work 'logs'

if (-not $Evidence) {
    $Evidence = Join-Path $repo 'docs\programdb\evidence\l2-code\20261211-code-m3-10'
}
if (Test-Path -LiteralPath $Evidence) { Remove-Item -LiteralPath $Evidence -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Evidence, $work, $logs | Out-Null

foreach ($required in @($headless, $gate, (Join-Path $tools 'CodeRowSnapshot.java'),
        (Join-Path $tools 'CodeCrossOpenMutate.java'))) {
    if (-not (Test-Path -LiteralPath $required)) { throw "missing: $required" }
}

$oldHeadless = Join-Path $OldJavaRepo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
if (-not $SkipOldJava -and -not (Test-Path -LiteralPath $oldHeadless)) {
    throw "missing pre-M3 headless: $oldHeadless"
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('# LS-2 code-M3-10 cross-open matrix')
$lines.Add('# generated ' + (Get-Date).ToString('s'))
$lines.Add('repo=' + $repo)
if ($SkipOldJava) { $lines.Add('oldJava=skipped') }
else { $lines.Add('oldJava=' + $OldJavaRepo) }

function Add-Line([string]$Text) {
    Write-Host $Text
    $lines.Add($Text)
}

function Quote-Arg([string]$Value) {
    if ($Value -match '[\s"]') { return '"' + $Value + '"' }
    return $Value
}

function Set-Mode([string]$Mode) {
    switch ($Mode) {
        'native' {
            $env:GHIDRA_JAVA_OPTIONS = "-Xmx4g --enable-native-access=ALL-UNNAMED" +
                " -Dghidra.db.nativeBufferMgr.dll=$dll" +
                " -Dghidra.db.nativeManaged.dll=$dll" +
                " -Dghidra.db.nativeTable.dll=$dll" +
                " -Dghidra.db.nativeCode.dll=$dll" +
                " -Dghidra.db.native.buffers.dll=$dll" +
                " -Dghidra.native.kernel.dll=$dll" +
                " -Dghidra.db.nativeBufferMgr.enabled=true" +
                " -Dghidra.db.nativeManaged.enabled=true" +
                " -Dghidra.db.nativeTable.enabled=true" +
                " -Dghidra.db.nativeCode.enabled=true" +
                " -Dghidra.db.nativeCode.requireNative=true" +
                " -Dghidra.db.nativeCodeRowCodec.enabled=true" +
                " -Dghidra.db.nativeMem.enabled=true" +
                " -Dghidra.db.nativeCode.expectedSha256=$dllHash"
        }
        'off' {
            $env:GHIDRA_JAVA_OPTIONS = "-Xmx4g --enable-native-access=ALL-UNNAMED" +
                " -Dghidra.db.nativeBufferMgr.enabled=false" +
                " -Dghidra.db.nativeManaged.enabled=false" +
                " -Dghidra.db.nativeTable.enabled=false" +
                " -Dghidra.db.nativeCode.enabled=false" +
                " -Dghidra.db.nativeCodeRowCodec.enabled=false" +
                " -Dghidra.db.nativeMem.enabled=false"
        }
        'oldjava' {
            Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue
        }
        default { throw "unknown mode: $Mode" }
    }
}

function Invoke-Headless([string]$Headless, [string[]]$Arguments, [string]$Label, [string[]]$Markers) {
    $log = Join-Path $logs ($Label + '.log')
    $cmdFile = Join-Path $logs ($Label + '.cmd')
    $quoted = @($Arguments | ForEach-Object { Quote-Arg $_ })
    $text = "@echo off`r`ncall `"$Headless`" " + ($quoted -join ' ') +
        " > `"$log`" 2>&1`r`nexit /b %errorlevel%`r`n"
    Set-Content -LiteralPath $cmdFile -Value $text -Encoding ascii

    Write-Host ("headless: {0}" -f $Label)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $null = cmd.exe /d /c "`"$cmdFile`""
    $code = $LASTEXITCODE
    $watch.Stop()

    $output = Get-Content -LiteralPath $log -Raw
    if ($code -ne 0) { throw "headless $Label exit=$code log=$log" }
    if ($output -match 'REPORT SCRIPT ERROR|Error during analysis|Open failed') {
        throw "headless $Label failed; see $log"
    }
    foreach ($marker in $Markers) {
        if ($output -notmatch [regex]::Escape($marker)) {
            throw "headless $Label missing marker '$marker'; see $log"
        }
    }
    Write-Host ("   {0:N1} s" -f $watch.Elapsed.TotalSeconds)
    return $log
}

function Get-Corpus([string]$Name) {
    switch ($Name) {
        'WinHello' {
            return @{
                Name = 'winhello'; Program = 'WinHelloCPP.exe'
                ImportFile = (Join-Path $repo 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe')
            }
        }
        'Notepad' {
            return @{
                Name = 'notepad'; Program = 'notepad++.exe'
                ImportFile = 'C:\Program Files\Notepad++\notepad++.exe'
            }
        }
    }
}

function New-LegDir([string]$Name) {
    $dir = Join-Path $work $Name
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    return $dir
}

function Import-Project($C, [string]$ProjectDir, [string]$ProjectName, [string]$Mode, [string]$Label) {
    if (-not (Test-Path -LiteralPath $C.ImportFile)) { throw "missing corpus: $($C.ImportFile)" }
    New-Item -ItemType Directory -Force -Path $ProjectDir | Out-Null
    Set-Mode $Mode
    $headlessArgs = @($ProjectDir, $ProjectName,
        '-import', $C.ImportFile,
        '-scriptPath', $tools,
        '-analysisTimeoutPerFile', '7200')
    Invoke-Headless $headless $headlessArgs $Label @('REPORT: Import succeeded') | Out-Null
}

function Snapshot-Program([string]$Headless, [string]$ProjectDir, [string]$ProjectName,
        [string]$ProgramName, [string]$OutDir, [string]$Label, [string]$Mode) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    Get-ChildItem -LiteralPath $OutDir -Filter *.rows.txt -ErrorAction SilentlyContinue |
        Remove-Item -Force
    Set-Mode $Mode
    $headlessArgs = @($ProjectDir, $ProjectName,
        '-process', $ProgramName,
        '-noanalysis', '-readOnly',
        '-scriptPath', $tools,
        '-postScript', 'CodeRowSnapshot.java', $OutDir)
    Invoke-Headless $Headless $headlessArgs $Label @('CODE_ROW_SNAPSHOT') | Out-Null
    $file = Get-ChildItem -LiteralPath $OutDir -Filter *.rows.txt | Select-Object -First 1
    if (-not $file) { throw "snapshot $Label produced no .rows.txt in $OutDir" }
    return $file.FullName
}

function Mutate-Save([string]$Headless, [string]$ProjectDir, [string]$ProjectName,
        [string]$ProgramName, [string]$Token, [bool]$ExpectRowCodec, [bool]$ExpectNativeTable,
        [string]$Mode, [string]$Label) {
    Set-Mode $Mode
    $headlessArgs = @($ProjectDir, $ProjectName,
        '-process', $ProgramName,
        '-noanalysis',
        '-scriptPath', $tools,
        '-postScript', 'CodeCrossOpenMutate.java', $Token,
        '-expectRowCodec', $ExpectRowCodec.ToString().ToLowerInvariant(),
        '-expectNativeTable', $ExpectNativeTable.ToString().ToLowerInvariant())
    $log = Invoke-Headless $Headless $headlessArgs $Label @('M3_CROSS_MUTATE PASS')
    $match = [regex]::Match((Get-Content -LiteralPath $log -Raw),
        'M3_CROSS_MUTATE PASS.*? encodes=(-?\d+)')
    if (-not $match.Success) { throw "mutate $Label did not report encodes; see $log" }
    $encodes = [long]$match.Groups[1].Value
    if ($ExpectRowCodec -and $encodes -le 0) {
        throw "mutate $Label expected kernel encodes > 0, got $encodes; see $log"
    }
    if (-not $ExpectRowCodec -and $encodes -ne 0) {
        throw "mutate $Label expected no kernel encodes, got $encodes; see $log"
    }
    return $log
}

function Get-SnapshotCounter([string]$File, [string]$Name) {
    $line = (Select-String -LiteralPath $File -Pattern '^COUNTERS ' | Select-Object -First 1).Line
    if (-not $line) { throw "no COUNTERS line in $File" }
    $match = [regex]::Match($line, '(?:^| )' + [regex]::Escape($Name) + '=([^ ]+)')
    if (-not $match.Success) { throw "no counter $Name in $File" }
    return $match.Groups[1].Value
}

function Assert-NativeSnapshot([string]$File) {
    $active = Get-SnapshotCounter $File 'active'
    if ($active -ne 'true') { throw "expected native snapshot, active=$active in $File" }
    $decodes = [long](Get-SnapshotCounter $File 'rowCodecDecodes')
    if ($decodes -le 0) {
        throw "native snapshot $File decoded $decodes rows through the kernel codec (expected > 0)"
    }
}

function Assert-JavaSnapshot([string]$File) {
    $active = Get-SnapshotCounter $File 'active'
    if ($active -ne 'false') { throw "expected Java snapshot, active=$active in $File" }
    $encodes = [long](Get-SnapshotCounter $File 'rowCodecEncodes')
    $decodes = [long](Get-SnapshotCounter $File 'rowCodecDecodes')
    if ($encodes -ne 0 -or $decodes -ne 0) {
        throw "Java snapshot $File used the kernel row codec (encodes=$encodes decodes=$decodes)"
    }
}

function Assert-PreM3Snapshot([string]$File) {
    $active = Get-SnapshotCounter $File 'active'
    if ($active -ne 'false') { throw "expected old-Java snapshot, active=$active in $File" }
    $decodes = [long](Get-SnapshotCounter $File 'rowCodecDecodes')
    if ($decodes -ne -1) {
        throw "pre-M3 build must not contain db.NativeCodeRowCodec (rowCodecDecodes=$decodes in $File)"
    }
}

function Assert-Marker([string]$File, [string]$Token) {
    if (-not (Get-Content -LiteralPath $File -Raw).Contains($Token)) {
        throw "snapshot $File does not contain the mutation token '$Token'"
    }
}

function Run-Gate([string]$OffFile, [string]$OnFile, [string]$Label) {
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $gate `
        -Off $OffFile -On $OnFile -Label $Label -Expect Native 2>&1 | Out-String
    foreach ($line in ($out -split "`r?`n")) { if ($line) { Add-Line ($Label + ' | ' + $line) } }
    if ($LASTEXITCODE -ne 0) { throw "row gate failed: $Label" }
}

function Run-JavaBuiltLeg($C) {
    Add-Line ('LEG java-built corpus=' + $C.Name)
    $dir = New-LegDir ($C.Name + '-java-built')
    $project = Join-Path $dir 'project'
    $projName = 'proj'
    Import-Project $C $project $projName 'off' ($C.Name + '-java-import')

    $offBefore = Snapshot-Program $headless $project $projName $C.Program (Join-Path $dir 'read-off-before') ($C.Name + '-java-read-off-before') 'off'
    Assert-JavaSnapshot $offBefore

    $token = 'M3-10-' + $C.Name + '-on'
    Mutate-Save $headless $project $projName $C.Program $token $true $true 'native' ($C.Name + '-java-save-on') | Out-Null

    $onAfter = Snapshot-Program $headless $project $projName $C.Program (Join-Path $dir 'read-on-after') ($C.Name + '-java-read-on-after') 'native'
    $offAfter = Snapshot-Program $headless $project $projName $C.Program (Join-Path $dir 'read-off-after') ($C.Name + '-java-read-off-after') 'off'
    Assert-NativeSnapshot $onAfter
    Assert-JavaSnapshot $offAfter
    Assert-Marker $onAfter $token
    Assert-Marker $offAfter $token
    Run-Gate $offAfter $onAfter ($C.Name + '-java-built-rust-save-java-reopen')

    Add-Line ('LEG java-built PASS off-before=' + (Split-Path $offBefore -Leaf) + ' on-after=' + (Split-Path $onAfter -Leaf) + ' off-after=' + (Split-Path $offAfter -Leaf))
}

function Run-RustBuiltLeg($C) {
    Add-Line ('LEG rust-built corpus=' + $C.Name)
    $dir = New-LegDir ($C.Name + '-rust-built')
    $project = Join-Path $dir 'project'
    $projName = 'proj'
    Import-Project $C $project $projName 'native' ($C.Name + '-rust-import')

    $onBefore = Snapshot-Program $headless $project $projName $C.Program (Join-Path $dir 'read-on-before') ($C.Name + '-rust-read-on-before') 'native'
    Assert-NativeSnapshot $onBefore

    if ($SkipOldJava) {
        Add-Line ('LEG rust-built oldJava=skipped')
        return
    }

    $oldBefore = Snapshot-Program $oldHeadless $project $projName $C.Program (Join-Path $dir 'read-old-java-before') ($C.Name + '-rust-read-old-java-before') 'oldjava'
    Assert-PreM3Snapshot $oldBefore
    Run-Gate $oldBefore $onBefore ($C.Name + '-rust-built-read-by-old-java')

    $token = 'M3-10-' + $C.Name + '-oldjava'
    Mutate-Save $oldHeadless $project $projName $C.Program $token $false $false 'oldjava' ($C.Name + '-rust-save-old-java') | Out-Null

    $oldAfter = Snapshot-Program $oldHeadless $project $projName $C.Program (Join-Path $dir 'read-old-java-after') ($C.Name + '-rust-read-old-java-after') 'oldjava'
    $onAfter = Snapshot-Program $headless $project $projName $C.Program (Join-Path $dir 'read-on-after-old-java') ($C.Name + '-rust-read-on-after-old-java') 'native'
    Assert-PreM3Snapshot $oldAfter
    Assert-NativeSnapshot $onAfter
    Assert-Marker $oldAfter $token
    Assert-Marker $onAfter $token
    Run-Gate $oldAfter $onAfter ($C.Name + '-rust-built-old-java-save-rust-reopen')

    Add-Line ('LEG rust-built PASS on-before=' + (Split-Path $onBefore -Leaf) + ' old-java-before=' + (Split-Path $oldBefore -Leaf) + ' old-java-after=' + (Split-Path $oldAfter -Leaf) + ' on-after=' + (Split-Path $onAfter -Leaf))
}

function Run-OldProjectLeg() {
    $source = Join-Path $repo 'build\ls2-code-m1\projects\winhello'
    if (-not (Test-Path -LiteralPath $source)) { throw "missing old project: $source" }
    Add-Line ('LEG old-project source=' + $source)

    $dir = New-LegDir 'old-project-winhello'
    $project = Join-Path $dir 'winhello'
    Copy-Item -LiteralPath $source -Destination $project -Recurse -Force

    $off = Snapshot-Program $headless $project 'wh' 'WinHelloCPP.exe' (Join-Path $dir 'read-off') 'old-project-read-off' 'off'
    $on = Snapshot-Program $headless $project 'wh' 'WinHelloCPP.exe' (Join-Path $dir 'read-on') 'old-project-read-on' 'native'
    Assert-JavaSnapshot $off
    Assert-NativeSnapshot $on
    Run-Gate $off $on 'old-project-open-read'

    $token = 'M3-10-old-project-on'
    Mutate-Save $headless $project 'wh' 'WinHelloCPP.exe' $token $true $true 'native' 'old-project-save-on' | Out-Null
    $onAfter = Snapshot-Program $headless $project 'wh' 'WinHelloCPP.exe' (Join-Path $dir 'read-on-after') 'old-project-read-on-after' 'native'
    $offAfter = Snapshot-Program $headless $project 'wh' 'WinHelloCPP.exe' (Join-Path $dir 'read-off-after') 'old-project-read-off-after' 'off'
    Assert-NativeSnapshot $onAfter
    Assert-JavaSnapshot $offAfter
    Assert-Marker $onAfter $token
    Assert-Marker $offAfter $token
    Run-Gate $offAfter $onAfter 'old-project-save-reopen'
    Add-Line ('LEG old-project PASS off=' + (Split-Path $off -Leaf) + ' on=' + (Split-Path $on -Leaf) + ' on-after=' + (Split-Path $onAfter -Leaf))
}

$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$dllHash = ''
try {
    if (-not $SkipBuild) {
        Add-Line 'BUILD :DB:jar :SoftwareModeling:jar'
        $buildLog = Join-Path $Evidence 'build.txt'
        Push-Location $repo
        $null = cmd.exe /d /c "gradlew.bat :DB:jar :SoftwareModeling:jar --offline --no-daemon > `"$buildLog`" 2>&1"
        $buildExit = $LASTEXITCODE
        Pop-Location
        if ($buildExit -ne 0) { throw "build failed, see $buildLog" }
    }
    foreach ($required in @($dll,
            (Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar'),
            (Join-Path $repo 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'))) {
        if (-not (Test-Path -LiteralPath $required)) { throw "missing build artifact: $required" }
    }
    $dllHash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    Add-Line ('dll_sha256=' + $dllHash)

    foreach ($name in $Corpora) {
        $corpus = Get-Corpus $name
        if (-not $corpus) { throw "unknown corpus: $name" }
        Run-JavaBuiltLeg $corpus
        Run-RustBuiltLeg $corpus
    }
    if (-not $SkipOldProject) {
        Run-OldProjectLeg
    }

    Add-Line 'RESULT PASS'
}
catch {
    Add-Line ('RESULT FAIL ' + $_.Exception.Message)
    throw
}
finally {
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions }
    else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
    $summary = Join-Path $Evidence 'summary.txt'
    [IO.File]::WriteAllLines($summary, $lines, (New-Object Text.UTF8Encoding($false)))
    Write-Host ("summary: " + $summary)
}
