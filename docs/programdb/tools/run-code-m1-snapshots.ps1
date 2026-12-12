param(
    [string]$Repo = 'D:\prog\github\ghidra-l2code',
    [string]$Main = 'D:\prog\github\ghidra',
    [ValidateSet('WinHello', 'Notepad', 'CPProj')][string[]]$Corpora = @('WinHello', 'Notepad'),
    [switch]$SkipPair,
    [switch]$Combos,
    [switch]$ReuseProject,
    [string]$DistRoot = '',
    [string]$SummaryDir = ''
)

$ErrorActionPreference = 'Stop'
$work = Join-Path $Repo 'build\ls2-code-m1'
$backup = Join-Path $work 'main-backup'
$logs = Join-Path $work 'logs'
$snap = Join-Path $work 'snapshots'
$proj = Join-Path $work 'projects'
New-Item -ItemType Directory -Force -Path $work, $logs, $snap, $proj | Out-Null
if (-not $SummaryDir) { $SummaryDir = $work }
New-Item -ItemType Directory -Force -Path $SummaryDir | Out-Null

$scriptPath = Join-Path $Repo 'docs\programdb\tools'
$script = 'CodeRowSnapshot.java'
$gate = Join-Path $scriptPath 'compare-code-rows.ps1'

if ($DistRoot) {
    $headless = Join-Path $DistRoot 'support\analyzeHeadless.bat'
    $mainJar = Join-Path $DistRoot 'Ghidra\Framework\DB\lib\DB.jar'
    $mainModelingJar = Join-Path $DistRoot 'Ghidra\Framework\SoftwareModeling\lib\SoftwareModeling.jar'
}
else {
    $headless = Join-Path $Main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
    $mainJar = Join-Path $Main 'Ghidra\Framework\DB\build\libs\DB.jar'
    $mainModelingJar = Join-Path $Main 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
}
$wtJar = Join-Path $Repo 'Ghidra\Framework\DB\build\libs\DB.jar'
$wtModelingJar = Join-Path $Repo 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
$wtDll = Join-Path $Repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'

foreach ($f in @($wtJar, $wtModelingJar, $wtDll)) {
    if (-not (Test-Path -LiteralPath $f)) { throw "missing worktree artifact: $f (run the Gradle build first)" }
}

# The native table backend resolves the module DLL by its default path, while
# the code view follows -Dghidra.db.nativeCode.dll. Windows loads a copied DLL
# as a separate module with its own handle table, so both must see the SAME
# file: overwrite the default path and point every domain property at it.
$mainDll = if ($DistRoot) {
    Join-Path $DistRoot 'Ghidra\Framework\DB\os\win_x86_64\ghidra_native.dll'
}
else {
    Join-Path $Main 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
}

$targets = @(
    @{ Path = $mainJar; Name = 'DB.jar' },
    @{ Path = $mainModelingJar; Name = 'SoftwareModeling.jar' },
    @{ Path = $mainDll; Name = 'ghidra_native.dll' }
)

function Copy-WithRetry([string]$Source, [string]$Target) {
    for ($i = 0; $i -lt 15; $i++) {
        try {
            Copy-Item -LiteralPath $Source -Destination $Target -Force -ErrorAction Stop
            return
        }
        catch {
            if ($i -eq 14) { throw }
            Start-Sleep -Seconds 2
        }
    }
}

function Restore-Main {
    if (-not (Test-Path $backup)) { return }
    Start-Sleep -Seconds 2
    foreach ($t in $targets) {
        $b = Join-Path $backup $t.Name
        if (Test-Path $b) { Copy-WithRetry $b $t.Path }
    }
    Remove-Item -LiteralPath $backup -Recurse -Force
}

function Install-Worktree {
    New-Item -ItemType Directory -Force -Path $backup | Out-Null
    foreach ($t in $targets) {
        Copy-Item -LiteralPath $t.Path -Destination (Join-Path $backup $t.Name) -Force
    }
    Copy-Item -LiteralPath $wtJar -Destination $mainJar -Force
    Copy-Item -LiteralPath $wtModelingJar -Destination $mainModelingJar -Force
    Copy-Item -LiteralPath $wtDll -Destination $mainDll -Force
    foreach ($t in $targets) {
        $f = Get-Item -LiteralPath $t.Path
        Write-Host ("overlay {0} len={1} sha256={2}" -f $t.Name, $f.Length,
            (Get-FileHash -LiteralPath $t.Path -Algorithm SHA256).Hash)
    }
}

$dllHash = (Get-FileHash -LiteralPath $wtDll -Algorithm SHA256).Hash.ToLowerInvariant()
$common = "-Xmx6g --enable-native-access=ALL-UNNAMED"

# The four switches are independent JVM properties. `-Prereq` names the three
# table-layer gates; the code switch is passed separately so the combos can
# keep it on while one prerequisite is off.
function Set-Mode([bool]$BufferMgr, [bool]$Managed, [bool]$Table, [bool]$Code) {
    if ($BufferMgr -or $Managed -or $Table -or $Code) {
        $env:GHIDRA_JAVA_OPTIONS = $common +
            " -Dghidra.db.nativeBufferMgr.dll=$mainDll" +
            " -Dghidra.db.nativeManaged.dll=$mainDll" +
            " -Dghidra.db.nativeTable.dll=$mainDll" +
            " -Dghidra.db.nativeCode.dll=$mainDll" +
            " -Dghidra.db.native.buffers.dll=$mainDll" +
            " -Dghidra.db.nativeBufferMgr.enabled=$($BufferMgr.ToString().ToLowerInvariant())" +
            " -Dghidra.db.nativeManaged.enabled=$($Managed.ToString().ToLowerInvariant())" +
            " -Dghidra.db.nativeTable.enabled=$($Table.ToString().ToLowerInvariant())" +
            " -Dghidra.db.nativeCode.enabled=$($Code.ToString().ToLowerInvariant())" +
            " -Dghidra.db.nativeCode.expectedSha256=$dllHash"
    }
    else {
        $env:GHIDRA_JAVA_OPTIONS = $common
    }
    $env:GHIDRA_HEADLESS_MAXMEM = '6G'
}

function Assert-MainIdle {
    $busy = @(Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object {
        $_.CommandLine -and
        $_.CommandLine -match 'ghidra\\Ghidra\\RuntimeScripts|D:\\prog\\github\\ghidra\\Ghidra' -and
        $_.CommandLine -notmatch 'ghidra-l2code'
    })
    if ($busy.Count -gt 0) {
        $ids = ($busy | ForEach-Object { $_.ProcessId }) -join ','
        throw "main repo is busy (Gradle/headless PID $ids); wait for it to finish before overlaying jars"
    }
}

function Invoke-Headless([string[]]$HeadlessArgs, [string]$LogName) {
    $log = Join-Path $logs ($LogName + '.log')
    Write-Host ("headless: {0}" -f $LogName)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $text = & $headless @HeadlessArgs 2>&1 | Out-String
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $old
    }
    [IO.File]::WriteAllText($log, $text, (New-Object Text.UTF8Encoding($false)))
    if ($code -ne 0 -or $text -match 'REPORT SCRIPT ERROR|Error during analysis|Open failed') {
        throw "headless failed exit=$code log=$log"
    }
    return $log
}

function Get-Corpus([string]$Name) {
    switch ($Name) {
        'WinHello' {
            return @{
                Name = 'winhello'; ProjLoc = (Join-Path $proj 'winhello'); ProjName = 'wh'
                ImportFile = (Join-Path $Main 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe')
                Process = 'WinHelloCPP.exe'
            }
        }
        'Notepad' {
            return @{
                Name = 'notepad'; ProjLoc = (Join-Path $proj 'notepad'); ProjName = 'np'
                ImportFile = 'C:\Program Files\Notepad++\notepad++.exe'
                Process = 'notepad++.exe'
            }
        }
        'CPProj' {
            return @{
                Name = 'cpproj'; ProjLoc = 'D:\prog\github\ghidra-corpus\cp-headless-proj'; ProjName = 'CPProj'
                ImportFile = ''; Process = ''
            }
        }
    }
}

function Snapshot-Process($C, [string]$OutDir, [string]$LogName) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    Get-ChildItem -LiteralPath $OutDir -Filter *.rows.txt -ErrorAction SilentlyContinue |
        Remove-Item -Force
    $headlessArgs = @($C.ProjLoc, $C.ProjName, '-process')
    if ($C.Process) { $headlessArgs += $C.Process }
    $headlessArgs += @('-noanalysis', '-readOnly', '-scriptPath', $scriptPath,
        '-postScript', $script, $OutDir, '-log', (Join-Path $logs ($LogName + '.log')))
    Invoke-Headless $headlessArgs $LogName | Out-Null
}

function Run-Gate([string]$OffFile, [string]$OnFile, [string]$Label, [string]$Expect) {
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $gate `
        -Off $OffFile -On $OnFile -Label $Label -Expect $Expect 2>&1 | Out-String
    Write-Host $out.TrimEnd()
    Write-Output $out.TrimEnd()
    if ($LASTEXITCODE -ne 0) { throw "gate failed: $Label (expect=$Expect)" }
}

function Run-Pair([string]$Name) {
    $c = Get-Corpus $Name
    if (-not $c) { throw "unknown corpus: $Name" }
    if ($c.ImportFile -and -not (Test-Path -LiteralPath $c.ImportFile)) {
        throw "missing corpus binary: $($c.ImportFile)"
    }
    $offDir = Join-Path $snap ($c.Name + '-off')
    $onDir = Join-Path $snap ($c.Name + '-on')
    New-Item -ItemType Directory -Force -Path $offDir, $onDir | Out-Null

    $gpr = Join-Path $c.ProjLoc ($c.ProjName + '.gpr')
    $rep = Join-Path $c.ProjLoc ($c.ProjName + '.rep')
    $fresh = $c.ImportFile -and -not ($ReuseProject -and (Test-Path $gpr) -and (Test-Path $rep))
    if ($fresh) {
        if (Test-Path $gpr) { Remove-Item -LiteralPath $gpr -Force }
        if (Test-Path $rep) { Remove-Item -LiteralPath $rep -Recurse -Force }
        Set-Mode $false $false $false $false
        $importArgs = @($c.ProjLoc, $c.ProjName, '-import', $c.ImportFile,
            '-scriptPath', $scriptPath,
            '-log', (Join-Path $logs ($c.Name + '-off-import.log')),
            '-analysisTimeoutPerFile', '3600')
        Invoke-Headless $importArgs ($c.Name + '-off-import') | Out-Null
    }

    # Always snapshot OFF and ON as two read-only opens of the same completed
    # project. Taking OFF during import risks comparing a mid-import state.
    Set-Mode $false $false $false $false
    Snapshot-Process $c $offDir ($c.Name + '-off')

    Set-Mode $true $true $true $true
    Snapshot-Process $c $onDir ($c.Name + '-on')

    $offFile = Get-ChildItem -LiteralPath $offDir -Filter *.rows.txt | Select-Object -First 1
    $onFile = Get-ChildItem -LiteralPath $onDir -Filter *.rows.txt | Select-Object -First 1
    if (-not $offFile -or -not $onFile) { throw "$Name missing snapshot output" }
    Run-Gate $offFile.FullName $onFile.FullName $c.Name 'Native'
    Write-Output ("PAIR {0} rows={1} GATE PASS" -f $c.Name, $offFile.Name)
}

function Run-Combos([string]$Name) {
    $c = Get-Corpus $Name
    if (-not $c) { throw "unknown corpus: $Name" }
    $offDir = Join-Path $snap ($c.Name + '-off')
    $offFile = Get-ChildItem -LiteralPath $offDir -Filter *.rows.txt -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $offFile) { throw "missing OFF baseline for combos: $offDir" }

    $cases = @(
        @{ Bits = '000'; BufferMgr = $false; Managed = $false; Table = $false; Code = $true; Expect = 'Fallback' },
        @{ Bits = '001'; BufferMgr = $false; Managed = $false; Table = $true; Code = $true; Expect = 'Fallback' },
        @{ Bits = '010'; BufferMgr = $false; Managed = $true; Table = $false; Code = $true; Expect = 'Fallback' },
        @{ Bits = '011'; BufferMgr = $false; Managed = $true; Table = $true; Code = $true; Expect = 'Fallback' },
        @{ Bits = '100'; BufferMgr = $true; Managed = $false; Table = $false; Code = $true; Expect = 'Fallback' },
        @{ Bits = '101'; BufferMgr = $true; Managed = $false; Table = $true; Code = $true; Expect = 'Fallback' },
        @{ Bits = '110'; BufferMgr = $true; Managed = $true; Table = $false; Code = $true; Expect = 'Fallback' },
        @{ Bits = '111'; BufferMgr = $true; Managed = $true; Table = $true; Code = $true; Expect = 'Native' },
        @{ Bits = '111-code-off'; BufferMgr = $true; Managed = $true; Table = $true; Code = $false; Expect = 'Java' }
    )

    foreach ($case in $cases) {
        $label = $c.Name + '-combo-' + $case.Bits
        $outDir = Join-Path $snap ($case.Bits + '-on')
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null
        Set-Mode $case.BufferMgr $case.Managed $case.Table $case.Code
        Snapshot-Process $c $outDir ($label)
        $onFile = Get-ChildItem -LiteralPath $outDir -Filter *.rows.txt | Select-Object -First 1
        if (-not $onFile) { throw "$label missing snapshot output" }
        Run-Gate $offFile.FullName $onFile.FullName $label $case.Expect
        Write-Output ("COMBO {0} bmgr={1} managed={2} table={3} code={4} expect={5} GATE PASS" -f
            $c.Name, $case.BufferMgr, $case.Managed, $case.Table, $case.Code, $case.Expect)
    }
}

$summaryName = 'snapshots-summary-' + (($Corpora | ForEach-Object { $_.ToLowerInvariant() }) -join '-') + '.txt'
$summary = Join-Path $SummaryDir $summaryName
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("date=" + (Get-Date).ToString('s'))
$lines.Add("repo=" + $Repo)
$lines.Add("main=" + $Main)
$lines.Add("dll_sha256=" + $dllHash)
$lines.Add("abi=0x00010001")

Restore-Main
if (-not $DistRoot) { Assert-MainIdle }
try {
    Install-Worktree

    $ranLegs = 0
    foreach ($name in $Corpora) {
        if (-not $SkipPair) {
            $ranLegs++
            $out = Run-Pair $name 2>&1 | Out-String
            Write-Output $out
            foreach ($l in ($out -split "`r?`n")) { if ($l) { $lines.Add($l) } }
        }
    }

    if ($Combos) {
        foreach ($name in $Corpora) {
            $ranLegs++
            $out = Run-Combos $name 2>&1 | Out-String
            Write-Output $out
            foreach ($l in ($out -split "`r?`n")) { if ($l) { $lines.Add($l) } }
        }
    }

    # A run that executed zero legs must never report PASS (fake-green guard, 2026-12-12 review).
    if ($ranLegs -eq 0) {
        throw "run-code-m1-snapshots executed zero legs (SkipPair=$SkipPair, Combos=$([bool]$Combos), Corpora=$($Corpora -join ',')); refusing to write RESULT PASS"
    }
    $lines.Add("RESULT PASS legs=$ranLegs")
    [IO.File]::WriteAllLines($summary, $lines, (New-Object Text.UTF8Encoding($false)))
    Write-Output ("summary: " + $summary)
}
finally {
    Restore-Main
    Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue
    Remove-Item Env:\GHIDRA_HEADLESS_MAXMEM -ErrorAction SilentlyContinue
}
