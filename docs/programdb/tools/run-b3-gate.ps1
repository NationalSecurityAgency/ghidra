# run-b3-gate.ps1 -- L1 B3 old-version ProgramDB semantic gate.
#
# Design 9.5/9.6: build ONE versioned program store in a native-off JVM, export
# version 1 through the Java handler (golden) and, in a separate fresh JVM,
# through the native handler (candidate); compare with compare-db.ps1; probe the
# production defaults and the single-switch fallback; corrupt ver.1.gbf's magic
# to prove the verbatim "Corrupt version file" text with impl=NATIVE and no Java
# fallback; restore the fixture byte-identically and prove GREEN again.
#
# Rules this runner keeps:
#   * The main repo runtime (DB.jar, ghidra_native.dll) is overlaid from this
#     worktree and restored from a backup in finally; hashes and the main repo
#     tracked git status are compared before/after (byte-identical proof).
#   * Every JVM is tagged -Db3gate.runId=<runId>; throwaway projects, stores and
#     logs live under <repo>\build\b3-gate (gitignored) or the evidence dir.
#   * No product source is touched. -SelfTestOnly mutates only the test driver's
#     corrupt-path marker, restores it byte-identically, and hash-checks it.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-b3-gate.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-b3-gate.ps1 -SelfTestOnly
#
# Evidence: docs\programdb\evidence\l1-b3\green (full run) or \green\selftest.

param(
    [string]$Worktree = "D:\prog\github\ghidra-l1b3",
    [string]$MainRepo = "D:\prog\github\ghidra",
    [string]$Evidence = "",
    [switch]$SelfTestOnly,
    [switch]$DumpOnly,
    [string]$DumpStore = ""
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
$main = (Resolve-Path $MainRepo).Path
if (-not $Evidence) { $Evidence = Join-Path $repo 'docs\programdb\evidence\l1-b3\green' }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$out = if ($SelfTestOnly) { Join-Path $Evidence 'selftest' } else { $Evidence }
if ($SelfTestOnly) {
    if (Test-Path $out) { Remove-Item -Recurse -Force $out }
}
else {
    # One clean evidence set per accepted run; the self-test evidence is kept
    # because it is produced by a separate -SelfTestOnly run.
    Get-ChildItem $Evidence -Force | Where-Object { $_.Name -ne '.gitignore' -and $_.Name -ne 'selftest' } |
        Remove-Item -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $out | Out-Null

$runId = 'b3gate-' + (Get-Date -Format 'yyyyMMddHHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
$build = Join-Path $repo 'build\b3-gate'
$store = Join-Path $build "store-$runId"
$prepared = Join-Path $build 'prepared\project'
$backup = Join-Path $build 'runtime-backup'
$mainJar = Join-Path $main 'Ghidra\Framework\DB\build\libs\DB.jar'
$mainDll = Join-Path $main 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$wtJar = Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar'
$wtDll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$toolsDir = Join-Path $repo 'docs\programdb\tools'
$driverDir = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$scripts = "$driverDir;$toolsDir"
$driver = Join-Path $driverDir 'B3VersionedProgramDriver.java'
$exporter = Join-Path $driverDir 'ExportStateScript.java'
$runner = if ($PSCommandPath) { (Resolve-Path $PSCommandPath).Path } else { (Resolve-Path $MyInvocation.MyCommand.Path).Path }
$headless = Join-Path $main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$pe = Join-Path $main 'GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe'
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$expectedVersion = 1

function Get-Sha([string]$Path) {
    (Get-FileHash -Algorithm SHA256 $Path).Hash
}
function Write-FileProof([string]$Root, [string]$OutFile) {
    Get-ChildItem $Root -Recurse -File | Sort-Object FullName | ForEach-Object {
        [pscustomobject]@{
            Path   = $_.FullName.Substring($Root.Length + 1)
            Length = $_.Length
            SHA256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash
        }
    } | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 $OutFile
}
function Restore-Backup([string]$Path) {
    Copy-Item (Join-Path $Path 'DB.jar') $mainJar -Force
    Copy-Item (Join-Path $Path 'ghidra_native.dll') $mainDll -Force
    if ((Get-Sha $mainJar) -ne (Get-Sha (Join-Path $Path 'DB.jar')) -or
        (Get-Sha $mainDll) -ne (Get-Sha (Join-Path $Path 'ghidra_native.dll'))) {
        throw 'runtime restore mismatch'
    }
    Get-Item $mainJar, $mainDll | ForEach-Object {
        [pscustomobject]@{ Path = $_.FullName; Length = $_.Length; SHA256 = (Get-Sha $_.FullName) }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Path 'restored-hashes.json')
}
# Forced runner termination bypasses finally. Recover any stale overlay BEFORE cleanup.
if (Test-Path $backup) { Restore-Backup $backup }
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Path $backup | Out-Null
Copy-Item $mainJar (Join-Path $backup 'DB.jar')
Copy-Item $mainDll (Join-Path $backup 'ghidra_native.dll')
$originalMainJarHash = Get-Sha $mainJar
$originalMainDllHash = Get-Sha $mainDll
Get-Item $mainJar, $mainDll | ForEach-Object {
    [pscustomobject]@{ Path = $_.FullName; Length = $_.Length; SHA256 = (Get-Sha $_.FullName) }
} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $backup 'original-hashes.json')
$mainStatusBefore = (@(& git -C $main status --porcelain --untracked-files=no) -join "`n")
$runId | Set-Content -Encoding UTF8 (Join-Path $out 'run-id.txt')

function Set-Mode([string]$Mode) {
    $sw = switch ($Mode) {
        'on' { '-Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true' }
        'off' { '' }
        'l0' { '-Dghidra.db.nativeBufferMgr.enabled=true' }
        'b1' { '-Dghidra.db.nativeManaged.enabled=true' }
        default { throw "unknown native mode: $Mode" }
    }
    $env:GHIDRA_JAVA_OPTIONS = ("$sw -Dghidra.db.nativeBufferMgr.dll=$mainDll " +
        "-Db3gate.runId=$runId --enable-native-access=ALL-UNNAMED").Trim()
}
function Write-Cmd([string]$Path, [string[]]$HeadlessArgList) {
    $quoted = @($HeadlessArgList | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '
    [IO.File]::WriteAllText($Path, "@echo off`r`ncall `"$headless`" $quoted`r`nexit /b %errorlevel%`r`n")
}
function Invoke-Headless {
    param(
        [string]$Project,
        [string[]]$ScriptArgs,
        [string]$Log,
        [string]$Mode = 'off',
        [switch]$Analyze,
        [switch]$AllowFailure
    )
    Set-Mode $Mode
    # Only the initial import is analyzed; every reopen keeps -noanalysis.
    $headlessArgs = @($Project, 'proj1') + $(if ($Analyze) { @() } else { @('-noanalysis') }) +
        @('-scriptPath', $scripts) + $ScriptArgs
    $stdout = "$Log.stdout"
    $stderr = "$Log.stderr"
    Write-Cmd "$Log.cmd" $headlessArgs
    # The env file is the per-JVM switch proof: one fresh JVM per invocation.
    [IO.File]::WriteAllText("$Log.env",
        "GHIDRA_JAVA_OPTIONS=$($env:GHIDRA_JAVA_OPTIONS)`r`nrunId=$runId`r`nmode=$Mode`r`n")
    $p = Start-Process cmd.exe -ArgumentList @('/d', '/c', "`"$Log.cmd`"") -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $text = [IO.File]::ReadAllText($stdout) + [IO.File]::ReadAllText($stderr)
    [IO.File]::WriteAllText($Log, $text)
    if (-not $AllowFailure) {
        if ($p.ExitCode -ne 0 -or $text -match 'REPORT SCRIPT ERROR') {
            throw "headless failure exit=$($p.ExitCode) log=$Log"
        }
    }
    return [pscustomobject]@{ Text = $text; Exit = $p.ExitCode }
}
function Assert-NoJvm {
    $left = @(Get-CimInstance Win32_Process -Filter "Name='java.exe'" |
        Where-Object { $_.CommandLine -like "*$runId*" })
    if ($left.Count -ne 0) {
        throw "leftover JVM for runId ${runId}: $($left.ProcessId -join ',')"
    }
}
function Write-ToolHashes([string]$OutDir) {
    $script:toolHashes = @{}
    $list = foreach ($tool in @($driver, $exporter, $runner)) {
        $hash = Get-Sha $tool
        $script:toolHashes[$tool] = $hash
        [pscustomobject]@{ Path = $tool; SHA256 = $hash }
    }
    $list | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $OutDir 'tool-hashes.json')
}
function Assert-ToolHashes([string]$OutDir) {
    $list = foreach ($tool in @($driver, $exporter, $runner)) {
        [pscustomobject]@{ Path = $tool; SHA256 = (Get-Sha $tool) }
    }
    $list | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $OutDir 'tool-hashes-end.json')
    foreach ($item in $list) {
        $expected = $script:toolHashes[$item.Path]
        if ($item.SHA256 -ne $expected) {
            throw "tool hash changed: $($item.Path) expected=$expected actual=$($item.SHA256)"
        }
    }
}
function Write-MainProof([string]$OutDir) {
    $jar = Get-Sha $mainJar
    $dll = Get-Sha $mainDll
    [IO.File]::WriteAllText((Join-Path $OutDir 'main-repo-status-before.txt'), $mainStatusBefore)
    $after = (@(& git -C $main status --porcelain --untracked-files=no) -join "`n")
    [IO.File]::WriteAllText((Join-Path $OutDir 'main-repo-status-after.txt'), $after)
    $sameStatus = ($after -eq $mainStatusBefore)
    $ok = ($jar -eq $originalMainJarHash) -and ($dll -eq $originalMainDllHash) -and $sameStatus
    @(
        "main repo byte-identical after gate: $ok",
        "DB.jar before=$originalMainJarHash after=$jar",
        "ghidra_native.dll before=$originalMainDllHash after=$dll",
        "git tracked status unchanged: $sameStatus"
    ) | Set-Content -Encoding UTF8 (Join-Path $OutDir 'main-repo-byte-identical.txt')
    if (-not $ok) { throw 'main repo is not byte-identical after the gate' }
}

function Read-Int32BE([IO.BinaryReader]$Reader) {
    $bytes = $Reader.ReadBytes(4)
    if ($bytes.Length -ne 4) { throw 'truncated int32' }
    [Array]::Reverse($bytes)
    [BitConverter]::ToInt32($bytes, 0)
}
# VersionFile.MAGIC_NUMBER (0x382D3435) is a ~VF.VersionFile parameter value.
function Set-CorruptVersionMagic([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $br = [IO.BinaryReader]::new($fs, [Text.Encoding]::UTF8, $true)
    try {
        if ($fs.Length -lt 32) { throw "truncated version file: $Path" }
        [void]$br.BaseStream.Seek(28, [IO.SeekOrigin]::Begin)   # LocalBufferFile header
        $count = Read-Int32BE $br
        for ($i = 0; $i -lt $count; $i++) {
            $nameLen = Read-Int32BE $br
            if ($nameLen -le 0 -or $nameLen -gt 512) { throw "bad parameter name length $nameLen in $Path" }
            $name = [Text.Encoding]::UTF8.GetString($br.ReadBytes($nameLen))
            $valuePos = $br.BaseStream.Position
            $value = Read-Int32BE $br
            if ($name -eq '~VF.VersionFile') {
                if ($value -ne 0x382D3435) { throw ('unexpected VersionFile magic 0x{0:X8} in {1}' -f $value, $Path) }
                $corrupt = [byte[]](0x38, 0x2D, 0x34, 0x36)   # 0x382D3435 -> 0x382D3436
                [void]$br.BaseStream.Seek($valuePos, [IO.SeekOrigin]::Begin)
                $br.BaseStream.Write($corrupt, 0, $corrupt.Length)
                $br.BaseStream.Flush()
                return
            }
        }
        throw "no ~VF.VersionFile parameter in $Path"
    }
    finally {
        $br.Dispose()
        $fs.Dispose()
    }
}
function Invoke-DriverExport([string]$StoreDir, [string]$JsonOut, [string]$Log, [string]$Mode) {
    return Invoke-Headless -Project $prepared -ScriptArgs @(
        '-process', 'WinHelloCPP.exe',
        '-postScript', 'B3VersionedProgramDriver.java',
        '-mode', 'export', '-store', $StoreDir, '-version', "$expectedVersion",
        '-jsonOut', $JsonOut
    ) -Log $Log -Mode $Mode
}
function Assert-ExportResult([string]$JsonOut, [string]$Log, [string]$Impl, [int]$ExpectedCount, [string]$Label) {
    $text = [IO.File]::ReadAllText($Log)
    if ($text -notmatch 'B3_RESULT PASS') { throw "$Label did not print B3_RESULT PASS: $Log" }
    $implMatch = [regex]::Match($text, 'B3_IMPL impl=(NATIVE|JAVA) calls=(\d+)')
    if (-not $implMatch.Success) { throw "$Label printed no B3_IMPL marker: $Log" }
    $observed = $implMatch.Groups[1].Value
    $calls = [int]$implMatch.Groups[2].Value
    if ($observed -ne $Impl) { throw "$Label selected impl=$observed, expected ${Impl}: $Log" }
    if ($Impl -eq 'NATIVE' -and $calls -le 0) { throw "$Label native handler reported calls=${calls} log=$Log" }
    if ($Impl -eq 'JAVA' -and $calls -ne 0) { throw "$Label Java handler reported calls=${calls} log=$Log" }
    $countMatch = [regex]::Match($text, 'B3_EXPORT version=(\d+) functions=(\d+) decompiled=(\d+)')
    if (-not $countMatch.Success) { throw "$Label printed no B3_EXPORT marker: $Log" }
    if ([int]$countMatch.Groups[1].Value -ne $expectedVersion) { throw "$Label exported version $($countMatch.Groups[1].Value): $Log" }
    $functions = [int]$countMatch.Groups[2].Value
    $decompiled = [int]$countMatch.Groups[3].Value
    if ($functions -le 0 -or $decompiled -ne $functions) { throw "$Label export counts are invalid: $($countMatch.Value)" }
    if (-not (Test-Path $JsonOut)) { throw "$Label wrote no JSON: $JsonOut" }
    $doc = Get-Content $JsonOut -Raw | ConvertFrom-Json
    if ($doc.schema -ne 'ghidra-program-state/1') { throw "$Label schema is $($doc.schema), not ghidra-program-state/1" }
    if (@($doc.truncatedSections).Count -ne 0) { throw "$Label exported truncated sections: $($doc.truncatedSections -join ',')" }
    if ([int]$doc.functions.count -ne $functions) { throw "$Label JSON functions=$($doc.functions.count), marker=$functions" }
    if ($ExpectedCount -gt 0) {
        if ([int]$doc.decompiled.count -ne $ExpectedCount) { throw "$Label JSON decompiled=$($doc.decompiled.count), expected=$ExpectedCount" }
        if (@($doc.decompiled.items).Count -ne $ExpectedCount) {
            throw "$Label JSON decompiled items=$(@($doc.decompiled.items).Count), expected=$ExpectedCount (truncation)"
        }
    }
    elseif (@($doc.decompiled.items).Count -ne [int]$doc.decompiled.count) {
        throw "$Label JSON decompiled items=$(@($doc.decompiled.items).Count), count=$($doc.decompiled.count) (truncation)"
    }
    return [pscustomobject]@{ Functions = $functions; Decompiled = $decompiled }
}
function Assert-Compare([string]$Golden, [string]$Candidate, [string]$CompareLog, [string]$CompareJson) {
    $text = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $toolsDir 'compare-db.ps1') `
        -Golden $Golden -Candidate $Candidate -OutJson $CompareJson 2>&1
    $joined = @($text) -join "`n"
    [IO.File]::WriteAllText($CompareLog, $joined)
    if ($LASTEXITCODE -ne 0 -or $joined -notmatch 'RESULT: PASS' -or $joined -notmatch 'SECTIONS: 8/8' -or
        $joined -notmatch 'KNOWN-ND=0' -or $joined -match 'KNOWN-ND [1-9]' -or
        $joined -match 'FAIL=[1-9]' -or $joined -match 'ignored extra section' -or
        $joined -notmatch 'FIRST_DIFFS: none') {
        throw "semantic compare failed: $CompareLog"
    }
}
function Invoke-CorruptNegative([string]$StoreDir, [string]$Log) {
    $json = "$Log.json"
    if (Test-Path $json) { Remove-Item -Force $json }
    $r = Invoke-Headless -Project $prepared -ScriptArgs @(
        '-process', 'WinHelloCPP.exe',
        '-postScript', 'B3VersionedProgramDriver.java',
        '-mode', 'export', '-store', $StoreDir, '-version', "$expectedVersion",
        '-jsonOut', $json
    ) -Log $Log -Mode 'on' -AllowFailure
    $text = [IO.File]::ReadAllText($Log)
    if ($r.Exit -eq 0 -and $text -notmatch 'REPORT SCRIPT ERROR') {
        throw "corrupt version chain was accepted (exit=0): $Log"
    }
    if ($text -notmatch 'Corrupt version file') {
        throw "corrupt chain did not report the verbatim 'Corrupt version file' text: $Log"
    }
    if ($text -notmatch 'B3_IMPL impl=NATIVE calls=0') {
        throw "corrupt chain did not report verbatim 'B3_IMPL impl=NATIVE calls=0' (no-fallback proof): $Log"
    }
    if ($text -match 'impl=JAVA') { throw "corrupt chain fell back to the Java handler: $Log" }
    if ($text -match 'B3_RESULT PASS' -or $text -match 'B3_EXPORT version=') {
        throw "corrupt chain produced an export: $Log"
    }
}
function Invoke-SelfTest([string]$StoreDir, [string]$OutDir, [string]$Golden, [int]$ExpectedCount, [string]$DriverHash) {
    # 1. On/off export pair against the same native-off store.
    $candidate = Join-Path $OutDir 'candidate-on.json'
    $r = Invoke-DriverExport $StoreDir $candidate "$OutDir\candidate-export.log" 'on'
    Assert-ExportResult $candidate "$OutDir\candidate-export.log" 'NATIVE' $ExpectedCount 'candidate(native on)' | Out-Null
    Assert-Compare $Golden $candidate "$OutDir\compare.log" "$OutDir\compare.json"
    @(
        'BASELINE PASS: golden native off vs candidate native on',
        'compare RESULT: PASS, SECTIONS: 8/8, KNOWN-ND=0',
        "expected decompiled=$ExpectedCount"
    ) | Set-Content "$OutDir\self-test-baseline.txt"

    # 2. Inject a corrupt ver.1.gbf magic, prove the gate detects it, then prove
    #    the gate goes RED when the verbatim no-fallback marker disappears.
    $vfile = Join-Path $StoreDir 'db\ver.1.gbf'
    $pristine = [IO.File]::ReadAllBytes($vfile)
    $pristineHash = Get-Sha $vfile
    try {
        Set-CorruptVersionMagic $vfile
        $corruptHash = Get-Sha $vfile
        if ($corruptHash -eq $pristineHash) { throw 'corruption did not change ver.1.gbf' }
        "corrupt ver.1.gbf hash=$corruptHash pristine=$pristineHash" | Set-Content "$OutDir\corrupt-fixture.txt"

        Invoke-CorruptNegative $StoreDir "$OutDir\corrupt-negative.log"
        'NEGATIVE CONTROL PASS: corrupt ver.1.gbf -> verbatim "Corrupt version file", B3_IMPL impl=NATIVE calls=0, no Java fallback' |
            Set-Content "$OutDir\corrupt-negative-proof.txt"
        @(
            'EXPECTED RED (main path): corrupt ver.1.gbf export failed with verbatim "Corrupt version file"',
            'gate stayed impl=NATIVE (no Java fallback); fixture will be restored before GREEN'
        ) | Set-Content "$OutDir\self-test-red-corrupt.txt"

        $needle = 'println("B3_IMPL impl=" + (nativeBackendLoaded() ? "NATIVE" : "JAVA") + " calls=0");'
        $replacement = 'println("B3_IMPL impl=" + (nativeBackendLoaded() ? "NATIVE" : "JAVA") + " calls=MUTATED");'
        $savedScripts = $scripts
        $mutScripts = Join-Path $OutDir 'scripts'
        if (Test-Path $mutScripts) { Remove-Item -Recurse -Force $mutScripts }
        New-Item -ItemType Directory -Force -Path $mutScripts | Out-Null
        Copy-Item (Join-Path $driverDir '*') $mutScripts -Force
        Copy-Item (Join-Path (Join-Path $repo 'docs\programdb\tools') '*') $mutScripts -Force
        $mutDriver = Join-Path $mutScripts 'B3VersionedProgramDriver.java'
        $driverBytes = [IO.File]::ReadAllBytes($mutDriver)
        try {
            $source = [Text.Encoding]::UTF8.GetString($driverBytes)
            if (-not $source.Contains($needle)) { throw 'driver mutation target absent' }
            if ([regex]::Matches($source, [regex]::Escape($needle)).Count -ne 1) { throw 'driver mutation target is not unique' }
            [IO.File]::WriteAllText($mutDriver, $source.Replace($needle, $replacement), [Text.UTF8Encoding]::new($false))
            if ((Get-Sha $mutDriver) -eq (Get-Sha $driver)) { throw 'driver mutation did not change the copy' }
            $scripts = $mutScripts
            $red = $null
            try { Invoke-CorruptNegative $StoreDir "$OutDir\corrupt-negative-mutated.log" }
            catch { $red = $_.Exception.Message }
            if (-not $red) { throw 'mutated driver still passed the corrupt gate; the verbatim marker is not enforced' }
            if ($red -notmatch "verbatim 'B3_IMPL impl=NATIVE calls=0'") {
                throw "self-test RED came from the wrong guard: $red"
            }
            "EXPECTED RED: $red" | Set-Content "$OutDir\self-test-red.txt"
        }
        finally {
            $scripts = $savedScripts
            Remove-Item -Recurse -Force $mutScripts
            if ((Get-Sha $driver) -ne $DriverHash) { throw 'tracked driver was modified by the self-test' }
            $DriverHash | Set-Content "$OutDir\driver-untouched.sha256"
        }
    }
    finally {
        [IO.File]::WriteAllBytes($vfile, $pristine)
        if ((Get-Sha $vfile) -ne $pristineHash) { throw 'ver.1.gbf fixture restore not byte-identical' }
        $pristineHash | Set-Content "$OutDir\ver1-restored.sha256"
    }

    # 3. GREEN after restoring the fixture and the driver byte-identically.
    $green = Join-Path $OutDir 'candidate-green.json'
    $r = Invoke-DriverExport $StoreDir $green "$OutDir\candidate-green.log" 'on'
    Assert-ExportResult $green "$OutDir\candidate-green.log" 'NATIVE' $ExpectedCount 'candidate(after fixture restore)' | Out-Null
    Assert-Compare $Golden $green "$OutDir\compare-green.log" "$OutDir\compare-green.json"
    @(
        'SELF-TEST PASS: RED (mutated corrupt-path marker) -> GREEN (restored driver and ver.1.gbf)',
        "ver.1.gbf restored hash=$pristineHash",
        "expected decompiled=$ExpectedCount",
        'compare RESULT: PASS, SECTIONS: 8/8, KNOWN-ND=0, no truncated section'
    ) | Set-Content "$OutDir\self-test-result.txt"
}

$failure = $null
$proofFailure = $null
try {
    Write-ToolHashes $out
    $originalDriverHash = Get-Sha $driver

    # --- main repo overlay: worktree runtime, backed up and restored ---------
    Get-Item $wtJar, $wtDll | ForEach-Object {
        [pscustomobject]@{ Path = $_.FullName; Length = $_.Length; SHA256 = (Get-Sha $_.FullName) }
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $out 'runtime-hashes.json')
    Copy-Item $wtJar $mainJar -Force
    Copy-Item $wtDll $mainDll -Force
    if ((Get-Sha $mainJar) -ne (Get-Sha $wtJar) -or (Get-Sha $mainDll) -ne (Get-Sha $wtDll)) {
        throw 'runtime overlay mismatch'
    }
    $dumpbin = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe' `
        -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $dumpbin) { throw 'dumpbin.exe not found' }
    $exports = @(& $dumpbin.FullName /exports $wtDll)
    $versionExports = @($exports | Select-String '\bgn_version_handler_')
    if ($versionExports.Count -ne 10) {
        throw "ABI exports gn_version_handler_=$($versionExports.Count), expected 10 (stale DLL?)"
    }
    @(
        "gn_version_handler_ exports=$($versionExports.Count) (expected 10)",
        "gn_recovery_ exports=$(@($exports | Select-String '\bgn_recovery_').Count)"
    ) + @($versionExports | ForEach-Object { $_.Line }) | Set-Content -Encoding UTF8 (Join-Path $out 'dll-exports.txt')

    if ($DumpOnly) {
        if (-not $DumpStore) { $DumpStore = Join-Path $build 'dump-store' }
        New-Item -ItemType Directory -Force -Path $prepared | Out-Null
        if (-not (Test-Path (Join-Path $prepared 'proj1.rep'))) {
            Invoke-Headless -Project $prepared -ScriptArgs @('-import', $pe) -Log "$out\dump-import.log" -Mode 'off' -Analyze | Out-Null
        }
        if (-not (Test-Path (Join-Path $DumpStore 'db\ver.1.gbf'))) {
            $r = Invoke-Headless -Project $prepared -ScriptArgs @(
                '-process', 'WinHelloCPP.exe',
                '-postScript', 'B3VersionedProgramDriver.java',
                '-mode', 'build', '-store', $DumpStore
            ) -Log "$out\dump-build.log" -Mode 'off'
            if ($r.Text -notmatch 'B3_RESULT PASS') { throw "dump store build failed: $out\dump-build.log" }
        }
        foreach ($m in @('off', 'on')) {
            Invoke-Headless -Project $prepared -ScriptArgs @(
                '-process', 'WinHelloCPP.exe',
                '-postScript', 'B3VersionedProgramDriver.java',
                '-mode', 'dump-old', '-store', $DumpStore, '-version', '1',
                '-dumpOut', "$out\dump-$m.txt"
            ) -Log "$out\dump-$m.log" -Mode $m | Out-Null
        }
        # Probe: B3 native handler with the Java L0 buffer manager (mode b1).
        Invoke-Headless -Project $prepared -ScriptArgs @(
            '-process', 'WinHelloCPP.exe',
            '-postScript', 'B3VersionedProgramDriver.java',
            '-mode', 'export', '-store', $DumpStore, '-version', '1',
            '-jsonOut', "$out\probe-b1.json"
        ) -Log "$out\probe-b1.log" -Mode 'b1' -AllowFailure | Out-Null
        Invoke-Headless -Project $prepared -ScriptArgs @(
            '-process', 'WinHelloCPP.exe',
            '-postScript', 'B3VersionedProgramDriver.java',
            '-mode', 'export', '-store', $DumpStore, '-version', '1',
            '-jsonOut', "$out\probe-on.json"
        ) -Log "$out\probe-on.log" -Mode 'on' -AllowFailure | Out-Null
        return
    }

    # --- prepared project (import with analysis, native off) -----------------
    New-Item -ItemType Directory -Force -Path $prepared | Out-Null
    $r = Invoke-Headless -Project $prepared -ScriptArgs @('-import', $pe) -Log "$out\import.log" -Mode 'off' -Analyze
    if (-not (Test-Path (Join-Path $prepared 'proj1.rep'))) { throw 'imported project is missing' }

    # --- single native-off store build (one store for golden and candidate) --
    $r = Invoke-Headless -Project $prepared -ScriptArgs @(
        '-process', 'WinHelloCPP.exe',
        '-postScript', 'B3VersionedProgramDriver.java',
        '-mode', 'build', '-store', $store
    ) -Log "$out\build-store.log" -Mode 'off'
    if ($r.Text -notmatch 'B3_BUILD store=.* versions=2' -or $r.Text -notmatch 'B3_RESULT PASS') {
        throw "store build failed: $out\build-store.log"
    }
    $verFile = Join-Path $store 'db\ver.1.gbf'
    if (-not (Test-Path $verFile)) { throw "store build wrote no ver.1.gbf: $verFile" }
    Write-FileProof $store "$out\store-manifest.json"
    $verHash = Get-Sha $verFile

    # --- golden: version 1 through the Java handler (native off) -------------
    $golden = Join-Path $out 'golden-off.json'
    $r = Invoke-DriverExport $store $golden "$out\golden-export.log" 'off'
    $goldenCounts = Assert-ExportResult $golden "$out\golden-export.log" 'JAVA' 0 'golden(native off)'
    $expectedCount = [int]$goldenCounts.Decompiled
    if ($expectedCount -le 0 -or [int]$goldenCounts.Functions -ne $expectedCount) {
        throw "golden counts invalid: functions=$($goldenCounts.Functions) decompiled=$expectedCount"
    }
    "functions=$($goldenCounts.Functions) exact decompiled count=$expectedCount (golden version 1, native off)" |
        Set-Content "$out\expected-count.txt"
    if ([regex]::Match((Get-Content "$out\expected-count.txt" -Raw), 'exact decompiled count=(\d+)').Groups[1].Value -ne
        "$expectedCount") {
        throw 'expected-count.txt was not derived from the golden export'
    }
    Assert-Compare $golden $golden "$out\golden-self-compare.log" "$out\golden-self-compare.json"

    if ($SelfTestOnly) {
        Invoke-SelfTest $store $out $golden $expectedCount $originalDriverHash
    }
    else {
        # --- candidate: same store, version 1, native handler, fresh JVM -----
        $candidate = Join-Path $out 'candidate-on.json'
        $r = Invoke-DriverExport $store $candidate "$out\candidate-export.log" 'on'
        Assert-ExportResult $candidate "$out\candidate-export.log" 'NATIVE' $expectedCount 'candidate(native on)' | Out-Null
        Assert-Compare $golden $candidate "$out\compare.log" "$out\compare.json"

        # --- fresh-JVM defaults and single-switch fallback -------------------
        $r = Invoke-Headless -Project $prepared -ScriptArgs @(
            '-process', 'WinHelloCPP.exe',
            '-postScript', 'B3VersionedProgramDriver.java',
            '-mode', 'defaults', '-store', $store, '-version', "$expectedVersion"
        ) -Log "$out\defaults.log" -Mode 'off'
        if ($r.Text -notmatch 'B3_DEFAULTS' -or $r.Text -notmatch 'B3_IMPL impl=JAVA calls=0' -or
            $r.Text -notmatch 'B3_RESULT PASS') {
            throw 'fresh-JVM defaults probe failed'
        }
        foreach ($probe in @(@{ Mode = 'l0'; Name = 'probe-one-l0' }, @{ Mode = 'b1'; Name = 'probe-one-b1' })) {
            $r = Invoke-Headless -Project $prepared -ScriptArgs @(
                '-process', 'WinHelloCPP.exe',
                '-postScript', 'B3VersionedProgramDriver.java',
                '-mode', 'probe-one', '-store', $store, '-version', "$expectedVersion"
            ) -Log "$out\$($probe.Name).log" -Mode $probe.Mode
            if ($r.Text -notmatch 'B3_IMPL impl=JAVA calls=0' -or $r.Text -notmatch 'B3_RESULT PASS') {
                throw "$($probe.Name) did not stay on the Java handler"
            }
        }

        # --- corrupt ver.1.gbf magic: verbatim text, NATIVE, no fallback -----
        $pristine = [IO.File]::ReadAllBytes($verFile)
        try {
            Set-CorruptVersionMagic $verFile
            if ((Get-Sha $verFile) -eq $verHash) { throw 'corruption did not change ver.1.gbf' }
            Invoke-CorruptNegative $store "$out\corrupt-negative.log"
        }
        finally {
            [IO.File]::WriteAllBytes($verFile, $pristine)
        }
        if ((Get-Sha $verFile) -ne $verHash) { throw 'ver.1.gbf was not restored byte-identically' }
        @(
            'corrupt ver.1.gbf magic -> non-zero exit, verbatim "Corrupt version file", B3_IMPL impl=NATIVE calls=0, no Java fallback',
            "ver.1.gbf restored hash=$verHash"
        ) | Set-Content "$out\corrupt-negative-proof.txt"

        # --- GREEN after the fixture restore --------------------------------
        $restored = Join-Path $out 'candidate-restored.json'
        $r = Invoke-DriverExport $store $restored "$out\candidate-restored.log" 'on'
        Assert-ExportResult $restored "$out\candidate-restored.log" 'NATIVE' $expectedCount 'candidate(after corrupt restore)' | Out-Null
        Assert-Compare $golden $restored "$out\compare-restored.log" "$out\compare-restored.json"

        'B3 gate PASS; production defaults remain off' | Set-Content "$out\gate-summary.txt"
    }
}
catch {
    $failure = $_
    if (Test-Path $out) {
        [IO.File]::WriteAllText((Join-Path $out 'failure.txt'),
            "$($_.Exception.Message)`r`n$($_.ScriptStackTrace)")
    }
}
finally {
    # Every proof step runs even if an earlier one failed; the main repo restore
    # must never be skipped because a JVM check or a status read went wrong.
    foreach ($step in @(
            { Assert-NoJvm },
            { Restore-Backup $backup },
            { Write-MainProof $out },
            { Assert-ToolHashes $out }
        )) {
        try { & $step }
        catch { if (-not $proofFailure) { $proofFailure = $_ } }
    }
    if ($proofFailure -and (Test-Path $out)) {
        [IO.File]::WriteAllText((Join-Path $out 'proof-failure.txt'),
            "$($proofFailure.Exception.Message)")
    }
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions }
    else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
}
if ($failure) { throw $failure }
if ($proofFailure) { throw $proofFailure }