# run-ls1-d4-bytecompare.ps1 -- LS-1 D4 full-database comparison, Java-oracle path vs native path.
#
# For one corpus, build two Ghidra projects from the same import and run the same
# MemD4Workload.java memory-slice workload (split/join, layered putBytes on a
# FileBytes-backed block, createUninitializedBlock) on both. The legs differ in
# exactly one measured variable:
#
#   GHIDRA_JAVA_OPTIONS = <common> -Dghidra.db.nativeMem.enabled=false|true
#
# common pins the DB native-buffer backend exactly as run-l1-mem-slice.ps1 does
# (nativeBufferMgr + nativeManaged ON in both legs), so the memory switch is the
# only difference between the two legs.
#
# Since C2b/C2g (DA188) the switch-on leg is a pure-kernel memory path that
# needs the native table projection; the switch-on leg therefore also pins
# -Dghidra.db.nativeTable.enabled=true (part of that leg's kernel prerequisite,
# not a measured variable). The switch-off leg restores the product Java
# structure path (JavaMemBlockStructureOracle, DA188), so the full
# MemD4Workload.java split/join runs on both legs.
#
# Then, without a JVM:
#   * compare every database file (.gbf/.prp/~index*) byte for byte: size, SHA-256,
#     and for differing files the first differing offset (chunked, never whole-file
#     in memory);
#   * dbdump --identity / --list / --digest for the memory tables, on both legs.
#
# Normalization: NONE is applied to the files. Differences are reported verbatim
# (offset + bytes) and RESULT is DIFF; the script exits 1 on any difference.
# Known non-state files (locks, journals, backups) are still listed and compared;
# they are never silently dropped.
#
# Usage:
#   powershell -NoProfile -File run-ls1-d4-bytecompare.ps1 `
#       [-Corpus C:\Windows\System32\cmd.exe] [-EvidenceDir <dir>] [-WorkDir <dir>]
#       [-Workload MemD4Workload.java] [-Dbdump <dbdump.exe>]
#
# -Workload is the postScript in docs/programdb/tools (default MemD4Workload.java).
# MemD4ReducedWorkload.java is the C2b-era reduced variant (used before DA188
# restored the Java structure path on the switch=false leg; kept only to explain
# the older full-db-bytecompare-npp evidence). It drops the U4 split/join steps;
# since C2g (DA188) both legs run the full MemD4Workload.java. -Dbdump overrides
# the dbdump.exe used for identity/list/digest (default native\ghidra-native\target\release\dbdump.exe).
#
# Exit: 0 = every database file byte-identical and every table digest identical;
#       1 = a difference was found (details in bytecompare.txt / digestcompare.txt);
#       2 = usage / missing tool / workload failure.

param(
    [string]$Corpus = 'C:\Windows\System32\cmd.exe',
    [string]$EvidenceDir = '',
    [string]$WorkDir = '',
    [string]$Tables = 'Memory Blocks,Sub Memory Blocks,File Bytes',
    [string]$Workload = 'MemD4Workload.java',
    [string]$Dbdump = ''
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
if (-not $EvidenceDir) { $EvidenceDir = Join-Path $repo 'docs\programdb\evidence\rust-core\ls1\d4\full-db-bytecompare' }
if (-not $WorkDir) { $WorkDir = Join-Path $repo 'build\ls1-d4-bytecompare' }
$EvidenceDir = [IO.Path]::GetFullPath($EvidenceDir)
$WorkDir = [IO.Path]::GetFullPath($WorkDir)
New-Item -ItemType Directory -Force -Path $EvidenceDir, $WorkDir | Out-Null

$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$tools = Join-Path $repo 'docs\programdb\tools'
$dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
if (-not $Dbdump) { $Dbdump = Join-Path $repo 'native\ghidra-native\target\release\dbdump.exe' }
$dbdump = $Dbdump
foreach ($p in @($headless, (Join-Path $tools $Workload), $dll, $dbdump, $Corpus)) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Output "ERROR: missing $p"; exit 2 }
}
$programName = [IO.Path]::GetFileName($Corpus)
$projectName = 'd4proj'

function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}
function Quote([string]$v) { return '"' + $v + '"' }

$common = "-Xmx4g -Dghidra.db.nativeBufferMgr.dll=$dll -Dghidra.native.kernel.dll=$dll " +
    "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
    "-Dghidra.db.nativeManaged.enabled=true"

function Invoke-Headless([string]$Mode, [string[]]$HeadlessArgs, [string]$LogPath, [string]$Label) {
    $cmd = Join-Path $WorkDir ("{0}-{1}.cmd" -f $Mode, $Label)
    # Precondition of the kernel leg (C2b+, DA188): the pure-kernel memory path
    # reads/writes through the native table projection, so the switch-on leg also
    # pins ghidra.db.nativeTable.enabled=true. The measured variable stays
    # ghidra.db.nativeMem.enabled; the table switch is part of the kernel legs'
    # common prerequisite (like nativeBufferMgr/nativeManaged above).
    $tableOpt = if ($Mode -eq 'true') { ' -Dghidra.db.nativeTable.enabled=true' } else { '' }
    $env:GHIDRA_JAVA_OPTIONS = "$common -Dghidra.db.nativeMem.enabled=$Mode$tableOpt"
    $text = "@echo off`r`ncall " + (Quote $headless) + ' ' + ($HeadlessArgs -join ' ') +
        "`r`nexit /b %errorlevel%`r`n"
    Write-Text $cmd $text
    $sw = [Diagnostics.Stopwatch]::StartNew()
    # PS 5.1 turns native stderr into a terminating error when $ErrorActionPreference
    # is Stop, so run through ProcessStartInfo and merge the two streams ourselves.
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = 'cmd.exe'
    $pinfo.Arguments = '/d /c ' + (Quote $cmd)
    $pinfo.UseShellExecute = $false
    $pinfo.RedirectStandardOutput = $true
    $pinfo.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($pinfo)
    $so = $proc.StandardOutput.ReadToEndAsync()
    $se = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $code = $proc.ExitCode
    $sw.Stop()
    $logText = $so.Result + $se.Result
    Write-Text $LogPath $logText
    Write-Output ("[{0}/{1}] exit={2} elapsed={3:N1}s log={4}" -f
        $Mode, $Label, $code, $sw.Elapsed.TotalSeconds, $LogPath)
    if ($code -ne 0) { throw "headless $Label failed ($Mode, exit $code), see $LogPath" }
    if ($logText -match 'REPORT SCRIPT ERROR') { throw "postScript failed ($Mode, $Label), see $LogPath" }
    return $logText
}

$projects = @{}
foreach ($mode in @('false', 'true')) {
    $dir = Join-Path $WorkDir $mode
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    $project = Join-Path $dir 'project'
    New-Item -ItemType Directory -Force -Path $project | Out-Null
    $projects[$mode] = $project

    $importArgs = @((Quote $project), $projectName, '-import', (Quote $Corpus), '-noanalysis',
        '-scriptPath', (Quote $tools))
    $log = Join-Path $EvidenceDir ("{0}-import.txt" -f $mode)
    Invoke-Headless $mode $importArgs $log 'import' | Out-Null
    if (-not (Select-String -LiteralPath $log -Pattern 'REPORT: Import succeeded' -Quiet)) {
        throw "import did not report success ($mode), see $log"
    }

    $mutateArgs = @((Quote $project), $projectName, '-process', (Quote $programName), '-noanalysis',
        '-scriptPath', (Quote $tools), '-postScript', $Workload)
    $log = Join-Path $EvidenceDir ("{0}-mutate.txt" -f $mode)
    $mutateLog = Invoke-Headless $mode $mutateArgs $log 'mutate'
    if (-not (Select-String -LiteralPath $log -Pattern 'MEMD4_DONE' -Quiet)) {
        throw "workload did not reach MEMD4_DONE ($mode), see $log"
    }
    $markers = @($mutateLog -split "`r?`n" | Where-Object { $_ -match 'MEMD4_' })
    Write-Output ("[{0}] markers:" -f $mode)
    foreach ($m in $markers) { Write-Output ("  " + $m.Trim()) }
    $expect = "MEMD4_SWITCH nativeMem=$mode onMap=$mode"
    if (-not ($markers -match [regex]::Escape($expect))) {
        throw "workload did not report '$expect' ($mode)"
    }
}

# ---------------------------------------------------------------- byte compare
function Get-RelativeFiles([string]$Root) {
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
    $map = @{}
    Get-ChildItem -LiteralPath $Root -Recurse -File -Force | ForEach-Object {
        $rel = $_.FullName.Substring($rootFull.Length)
        $map[$rel] = $_
    }
    return $map
}

function Get-FirstDiff([string]$A, [string]$B) {
    $chunk = 65536
    $sa = [IO.File]::OpenRead($A)
    $sb = [IO.File]::OpenRead($B)
    try {
        $ba = New-Object byte[] $chunk
        $bb = New-Object byte[] $chunk
        $offset = [int64]0
        while ($true) {
            $na = $sa.Read($ba, 0, $chunk)
            $nb = $sb.Read($bb, 0, $chunk)
            if ($na -eq 0 -and $nb -eq 0) { return $null }
            $n = [Math]::Min($na, $nb)
            for ($i = 0; $i -lt $n; $i++) {
                if ($ba[$i] -ne $bb[$i]) {
                    return @{ Offset = ($offset + $i); A = ('0x{0:x2}' -f $ba[$i]); B = ('0x{0:x2}' -f $bb[$i]) }
                }
            }
            if ($na -ne $nb) {
                return @{ Offset = ($offset + $n); A = 'eof-or-shorter'; B = 'eof-or-shorter' }
            }
            $offset += $na
        }
    }
    finally { $sa.Dispose(); $sb.Dispose() }
}

$javaFiles = Get-RelativeFiles $projects['false']
$nativeFiles = Get-RelativeFiles $projects['true']
$allRel = @($javaFiles.Keys + $nativeFiles.Keys | Sort-Object -Unique)

$byteReport = New-Object System.Collections.ArrayList
[void]$byteReport.Add("corpus: $Corpus")
[void]$byteReport.Add("program: $programName")
[void]$byteReport.Add("java-leg (switch false): $($projects['false'])")
[void]$byteReport.Add("native-leg (switch true): $($projects['true'])")
[void]$byteReport.Add("normalization: none")
[void]$byteReport.Add("")
$differing = 0
$identical = 0
foreach ($rel in $allRel) {
    $j = $javaFiles[$rel]
    $n = $nativeFiles[$rel]
    if (-not $j) {
        [void]$byteReport.Add("ONLY-NATIVE $rel bytes=$($n.Length)")
        $differing++
        continue
    }
    if (-not $n) {
        [void]$byteReport.Add("ONLY-JAVA   $rel bytes=$($j.Length)")
        $differing++
        continue
    }
    $js = (Get-FileHash -LiteralPath $j.FullName -Algorithm SHA256).Hash
    $ns = (Get-FileHash -LiteralPath $n.FullName -Algorithm SHA256).Hash
    if ($js -eq $ns -and $j.Length -eq $n.Length) {
        [void]$byteReport.Add("IDENTICAL $rel bytes=$($j.Length) sha256=$js")
        $identical++
    }
    else {
        $diff = Get-FirstDiff $j.FullName $n.FullName
        $detail = if ($diff) {
            "firstDiff=0x{0:x} java={1} native={2}" -f $diff.Offset, $diff.A, $diff.B
        }
        else { 'firstDiff=none-but-hash-or-size-differ' }
        [void]$byteReport.Add("DIFF      $rel javaBytes=$($j.Length) nativeBytes=$($n.Length) " +
            "javaSha256=$js nativeSha256=$ns $detail")
        $differing++
    }
}
[void]$byteReport.Add("")
[void]$byteReport.Add("RESULT: " + $(if ($differing -eq 0) { 'IDENTICAL' } else { 'DIFF' }) +
    " identical=$identical differing=$differing")
Write-Text (Join-Path $EvidenceDir 'bytecompare.txt') (($byteReport.ToArray()) -join "`r`n")

# ---------------------------------------------------------------- dbdump compare
# dbdump writes a one-line diagnostic to stderr; PowerShell 5.1 turns native stderr
# into a terminating NativeCommandError when $ErrorActionPreference is Stop, so the
# dbdump invocations below run under Continue (2>$null discards the diagnostic).
$ErrorActionPreference = 'Continue'
function Find-Gbf([string]$Root) {
    $g = Get-ChildItem -LiteralPath $Root -Recurse -Filter '*.gbf' -File -Force | Select-Object -First 1
    if (-not $g) { throw "no .gbf under $Root" }
    return $g.FullName
}
$gbf = @{ 'false' = (Find-Gbf $projects['false']); 'true' = (Find-Gbf $projects['true']) }
foreach ($mode in @('false', 'true')) {
    $db = $gbf[$mode]
    $lines = New-Object System.Collections.ArrayList
    [void]$lines.Add("database: $db")
    [void]$lines.Add("sha256: $((Get-FileHash -LiteralPath $db -Algorithm SHA256).Hash)")
    [void]$lines.Add("")
    [void]$lines.Add("-- identity --")
    [void]$lines.Add(((& $dbdump $db --identity 2>$null | Out-String).Trim()))
    [void]$lines.Add("")
    [void]$lines.Add("-- list (memory tables) --")
    $list = & $dbdump $db --list 2>$null
    foreach ($l in $list) {
        if ($l -match '^(Memory Blocks|Sub Memory Blocks|File Bytes)\b') { [void]$lines.Add($l) }
    }
    [void]$lines.Add("")
    [void]$lines.Add("-- digest ($Tables) --")
    $digest = & $dbdump $db --digest $Tables 2>$null
    foreach ($l in $digest) { [void]$lines.Add($l) }
    [void]$lines.Add("")
    [void]$lines.Add("-- digest (all tables) --")
    $allTables = @($list | ForEach-Object { ($_ -split "`t")[0] } | Where-Object { $_ -and $_ -notmatch '^(Table|TABLE|name|total)' })
    $allDigest = & $dbdump $db --digest ($allTables -join ',') 2>$null
    foreach ($l in $allDigest) { [void]$lines.Add($l) }
    Write-Text (Join-Path $EvidenceDir ("dbdump-{0}.txt" -f $mode)) (($lines.ToArray()) -join "`r`n")
}

$dJava = @(Get-Content -LiteralPath (Join-Path $EvidenceDir 'dbdump-false.txt') -Encoding UTF8 |
        Where-Object { $_ -match '^DIGEST ' })
$dNative = @(Get-Content -LiteralPath (Join-Path $EvidenceDir 'dbdump-true.txt') -Encoding UTF8 |
        Where-Object { $_ -match '^DIGEST ' })
if ($dJava.Count -eq 0 -or $dNative.Count -eq 0) {
    Write-Output ("ERROR: dbdump produced no DIGEST lines (java={0} native={1}), see dbdump-false/true.txt" -f $dJava.Count, $dNative.Count)
    exit 2
}
$digestReport = New-Object System.Collections.ArrayList
[void]$digestReport.Add("tables: $Tables (and all tables)")
[void]$digestReport.Add("java-leg digest lines: $($dJava.Count)")
[void]$digestReport.Add("native-leg digest lines: $($dNative.Count)")
$digestDiff = 0
$n = [Math]::Max($dJava.Count, $dNative.Count)
for ($i = 0; $i -lt $n; $i++) {
    $a = if ($i -lt $dJava.Count) { $dJava[$i] } else { '<missing>' }
    $b = if ($i -lt $dNative.Count) { $dNative[$i] } else { '<missing>' }
    if ($a -eq $b) { [void]$digestReport.Add("SAME  $a") }
    else {
        [void]$digestReport.Add("DIFF  java=$a")
        [void]$digestReport.Add("      native=$b")
        $digestDiff++
    }
}
[void]$digestReport.Add("")
[void]$digestReport.Add("RESULT: " + $(if ($digestDiff -eq 0) { 'IDENTICAL' } else { 'DIFF' }) +
    " differingDigestLines=$digestDiff")
Write-Text (Join-Path $EvidenceDir 'digestcompare.txt') (($digestReport.ToArray()) -join "`r`n")

Write-Output ("bytecompare: identical={0} differing={1}" -f $identical, $differing)
Write-Output ("digestcompare: differingDigestLines={0}" -f $digestDiff)
if ($differing -ne 0 -or $digestDiff -ne 0) { exit 1 }
exit 0
