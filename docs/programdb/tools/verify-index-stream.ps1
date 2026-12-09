param(
    # Directory that holds <ProjectName>.rep, as analyzeHeadless wants it.
    [Parameter(Mandatory)] [string]$Project,
    # Program name inside the project, e.g. notepad++.exe; with -Import it comes from the file.
    [string]$Program = '',
    # Binary to import into the project before digesting it, for a corpus that has no program
    # yet. The import writes a new database; the read-only check only applies to -process.
    [string]$Import = '',
    # Import without analysis, when the gate is about the import path itself.
    [switch]$NoAnalysis,
    [string]$ProjectName = 'p',
    # Optional comma separated table names; empty means every table of the program.
    [string]$Tables = '',
    [Parameter(Mandatory)] [string]$Evidence,
    # Database file the program saves into; hashed before and after the run.
    [string]$Database = '',
    [string]$Headless = '',
    [string]$Dll = ''
)

# LS-4 M1 "index ROW stream equals Java" gate:
#   1. enable the native buffer manager (the kernel cursor needs its handle) plus the row
#      switch through GHIDRA_JAVA_OPTIONS, which analyzeHeadless reads;
#   2. run IndexRowDigest.java on one program with -noanalysis -readOnly: it digests every
#      indexed column twice in one open program, switch off (Java) and on (kernel);
#   3. compare JROWS against KROWS here, line by line, and keep the exit code;
#   4. write inputs, the headless log, the rows and the verdict under -Evidence.
#
# The digest is FNV-1a 64 over the indexed values in visit order, so a mismatch is a wrong
# row stream, not a formatting difference. Refused columns (variable-length keys) must be
# refused on both sides; fallbacks are allowed but must be zero for this gate to pass,
# because a fallback means the kernel was asked and could not answer.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$Project = [IO.Path]::GetFullPath($Project)
if (-not (Test-Path -LiteralPath $Project)) { throw "project directory not found: $Project" }
if ($Import) {
    $Import = [IO.Path]::GetFullPath($Import)
    if (-not (Test-Path -LiteralPath $Import)) { throw "binary to import not found: $Import" }
    $Program = [IO.Path]::GetFileName($Import)
}
elseif (-not $Program) {
    throw "-Program is required unless -Import names the binary"
}
$Evidence = [IO.Path]::GetFullPath($Evidence)
if (-not (Test-Path -LiteralPath $Evidence)) { New-Item -ItemType Directory -Path $Evidence | Out-Null }
if (-not $Headless) { $Headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat' }
if (-not (Test-Path -LiteralPath $Headless)) { throw "analyzeHeadless not found: $Headless" }
if (-not $Dll) { $Dll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll' }
if (-not (Test-Path -LiteralPath $Dll)) { throw "native DLL not found: $Dll" }
if (-not $Database) {
    $found = @(Get-ChildItem -LiteralPath $Project -Recurse -Filter 'db.1.gbf' -ErrorAction SilentlyContinue)
    if ($found.Count -ne 1) { throw "cannot pick a database under $Project (found $($found.Count)); pass -Database" }
    $Database = $found[0].FullName
}
$Database = [IO.Path]::GetFullPath($Database)
if (-not (Test-Path -LiteralPath $Database)) { throw "database not found: $Database" }

function Quote([string]$v) {
    if ($v -match '\s' -and -not $v.StartsWith('"')) { return '"' + $v + '"' }
    return $v
}
function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

$scriptPath = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
if (-not (Test-Path -LiteralPath (Join-Path $scriptPath 'IndexRowDigest.java'))) {
    throw "IndexRowDigest.java not found under $scriptPath"
}

$tableArgs = @()
if ($Tables) { $tableArgs = @($Tables) }
$headlessArgs = if ($Import) {
    @((Quote $Project), $ProjectName, '-import', (Quote $Import)) +
        @(if ($NoAnalysis) { @('-noanalysis') } else { @() }) +
        @('-scriptPath', (Quote $scriptPath), '-postScript', 'IndexRowDigest.java') + $tableArgs
}
else {
    @((Quote $Project), $ProjectName, '-process', (Quote $Program), '-noanalysis', '-readOnly',
        '-scriptPath', (Quote $scriptPath), '-postScript', 'IndexRowDigest.java') + $tableArgs
}

# Both names are read by db.NativeDll.locate; enabling the buffer manager is what gives the
# kernel its handle, the row switch is flipped in-process by the script itself.
$savedOptions = $env:GHIDRA_JAVA_OPTIONS
# A saved program's tables live in a managed buffer file, so the managed backend has to be
# native too: with only nativeBufferMgr on, BufferMgr refuses the source ("LocalManagedBufferFile
# sources are not supported by the S1 native kernel") and every scan would fall back.
$nativeOptions = ("-Xmx4g -Dghidra.db.nativeBufferMgr.enabled=true " +
    "-Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeMem.enabled=true " +
    "-Dghidra.db.nativeBufferMgr.dll=$Dll -Dghidra.db.nativeManaged.dll=$Dll " +
    "-Dghidra.db.native.buffers.dll=$Dll -Dghidra.native.kernel.dll=$Dll " +
    "--enable-native-access=ALL-UNNAMED")
$env:GHIDRA_JAVA_OPTIONS = $nativeOptions

# An import creates the database, so there is no before-state to hold the run to.
$dbBefore = if ($Import) { '' } else { (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash }
try {
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $Headless
    $pinfo.Arguments = ($headlessArgs -join ' ')
    $pinfo.UseShellExecute = $false
    $pinfo.RedirectStandardOutput = $true
    $pinfo.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($pinfo)
    $so = $proc.StandardOutput.ReadToEndAsync()
    $se = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $headlessLog = $so.Result + $se.Result
}
finally {
    if ($null -eq $savedOptions) { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
    else { $env:GHIDRA_JAVA_OPTIONS = $savedOptions }
}

$dbAfter = if (Test-Path -LiteralPath $Database) { (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash } else { '' }
Write-Text (Join-Path $Evidence 'command.txt') (($headlessArgs -join ' ') + "`n" +
    "mode=$(if ($Import) { 'import' } else { 'process' })`n" +
    "database=$Database`nsha256_before=$dbBefore`nsha256_after=$dbAfter`n" +
    "dll=$Dll`ndll_sha256=$((Get-FileHash -LiteralPath $Dll -Algorithm SHA256).Hash)`n" +
    "GHIDRA_JAVA_OPTIONS=$nativeOptions")
Write-Text (Join-Path $Evidence 'headless.txt') $headlessLog

# analyzeHeadless prefixes every println with "INFO  <script>.java> " and appends the source
# line, so strip both before matching: the comparison must not depend on log decoration.
$rowLines = @($headlessLog -split "`r?`n" |
    ForEach-Object {
        if ($_ -match '^(?:INFO|DEBUG|WARN|ERROR)\s+\S+\.java>\s*(.*)$') { $Matches[1] } else { $_ }
    } |
    ForEach-Object { $_ -replace '\s+\([\w.\-]+\.java:\d+\)\s*$', '' } |
    ForEach-Object { $_.Trim() } |
    # -cmatch: PowerShell -match is case insensitive, and analyzeHeadless prints a
    # "Total Time   283 secs" summary line that would otherwise pass for a TOTAL row.
    Where-Object { $_ -cmatch '^(JROWS |KROWS |JADDR |KADDR |REFUSED |MISSING |MISMATCH |MISMATCHADDR |TOTAL tables=|TOTALADDR tables=)' })
Write-Text (Join-Path $Evidence 'rows.txt') ($rowLines -join "`n")

if ($dbBefore -and $dbAfter -ne $dbBefore) {
    Write-Text (Join-Path $Evidence 'verdict.txt') "RESULT: FAIL`nthe Java pass changed $Database (sha256 $dbBefore -> $dbAfter)"
    throw "the Java pass changed ${Database}: run the gate on a copy, the project must stay read only"
}

$totalLine = @($rowLines | Where-Object { $_ -cmatch '^TOTAL tables=' })
if ($totalLine.Count -ne 1) {
    Write-Text (Join-Path $Evidence 'verdict.txt') "RESULT: FAIL`nno TOTAL line: the script did not finish; see headless.txt"
    throw "IndexRowDigest.java produced no TOTAL line; see $Evidence\headless.txt"
}

$java = @{}
$kernel = @{}
$kernelRefused = @{}
$mismatch = @($rowLines | Where-Object { $_ -match '^MISMATCH ' })
$refused = @{}
foreach ($line in $rowLines) {
    if ($line -match '^JROWS (\S+) count=(\d+) fnv=([0-9a-f]+)') {
        $java[$Matches[1]] = [pscustomobject]@{ Count = [int]$Matches[2]; Fnv = $Matches[3] }
    }
    elseif ($line -match '^KROWS (\S+) count=(\d+) fnv=([0-9a-f]+) served=(\d+) unsupported=(\d+) fallback=(\d+)') {
        $kernel[$Matches[1]] = [pscustomobject]@{ Count = [int]$Matches[2]; Fnv = $Matches[3]
            Served = [int]$Matches[4]; Unsupported = [int]$Matches[5]; Fallback = [int]$Matches[6] }
    }
    elseif ($line -match '^KROWS (\S+) count=(\d+) refused=1 served=(\d+) unsupported=(\d+) fallback=(\d+)') {
        $kernelRefused[$Matches[1]] = [pscustomobject]@{ Count = [int]$Matches[2]
            Served = [int]$Matches[3]; Unsupported = [int]$Matches[4]; Fallback = [int]$Matches[5] }
    }
    elseif ($line -match '^REFUSED (\S+) count=(\d+) reason=(\S+)') {
        $refused[$Matches[1]] = [pscustomobject]@{ Count = [int]$Matches[2]; Reason = $Matches[3] }
    }
}

$problems = @()
# A refused column is refused by FieldIndexTable itself, before any backend: both sides must
# refuse with the same count, and the kernel must not have served rows for it.
foreach ($id in $refused.Keys) {
    if (-not $kernelRefused.ContainsKey($id)) {
        if (-not $kernel.ContainsKey($id)) { $problems += "$id refused by Java without a kernel verdict" }
        continue
    }
    if ($kernelRefused[$id].Count -ne $refused[$id].Count) {
        $problems += "$id refused count differs: java $($refused[$id].Count) kernel $($kernelRefused[$id].Count)"
    }
}
foreach ($id in $java.Keys) {
    if (-not $kernel.ContainsKey($id)) { $problems += "no kernel row for $id"; continue }
    $k = $kernel[$id]
    if ($k.Count -ne $java[$id].Count -or $k.Fnv -ne $java[$id].Fnv) {
        $problems += "$id differs: java $($java[$id].Count)/$($java[$id].Fnv) kernel $($k.Count)/$($k.Fnv)"
    }
    # An empty table proves nothing about a reader, the same rule the raw-key gate uses: it is
    # reported (count=0) but neither served rows nor a fallback there is a failure.
    if ($java[$id].Count -eq 0) { continue }
    if ($k.Fallback -ne 0) { $problems += "$id fell back to Java"; }
    if ($k.Served -eq 0) { $problems += "$id served no row from the kernel"; }
}
foreach ($id in $kernel.Keys) {
    if (-not $java.ContainsKey($id)) { $problems += "kernel row without Java row for $id" }
}
$problems += $mismatch

# The address endpoint (AddressIndexKeyIterator) is what production code calls: it asks for a
# bounded numeric range per key range. Its rows are held to the same rule as the raw column
# stream, and the totals must show the kernel served them instead of falling back.
$javaAddr = @{}
$kernelAddr = @{}
$addrMismatch = @($rowLines | Where-Object { $_ -cmatch '^MISMATCHADDR ' })
foreach ($line in $rowLines) {
    if ($line -match '^JADDR (\S+) count=(\d+) fnv=([0-9a-f]+)(?: reason=(\S+))?$') {
        $javaAddr[$Matches[1]] = [pscustomobject]@{ Count = [int]$Matches[2]; Fnv = $Matches[3]
            Refused = [bool]$Matches[4] }
    }
    elseif ($line -match '^KADDR (\S+) count=(\d+) fnv=([0-9a-f]+) served=(\d+) unsupported=(\d+) fallback=(\d+)( refused=1)?$') {
        $kernelAddr[$Matches[1]] = [pscustomobject]@{ Count = [int]$Matches[2]; Fnv = $Matches[3]
            Served = [int]$Matches[4]; Unsupported = [int]$Matches[5]; Fallback = [int]$Matches[6]
            Refused = [bool]$Matches[7] }
    }
}
foreach ($id in $javaAddr.Keys) {
    if (-not $kernelAddr.ContainsKey($id)) { $problems += "no kernel address stream for $id"; continue }
    $j = $javaAddr[$id]
    $k = $kernelAddr[$id]
    if ($k.Count -ne $j.Count -or $k.Fnv -ne $j.Fnv -or $k.Refused -ne $j.Refused) {
        $problems += "address stream $id differs: java $($j.Count)/$($j.Fnv) refused=$($j.Refused) kernel $($k.Count)/$($k.Fnv) refused=$($k.Refused)"
        continue
    }
    if ($j.Count -eq 0 -or $j.Refused) { continue }
    if ($k.Fallback -ne 0) { $problems += "address stream $id fell back to Java"; }
    if ($k.Served -eq 0) { $problems += "address stream $id served no row from the kernel"; }
}
foreach ($id in $kernelAddr.Keys) {
    if (-not $javaAddr.ContainsKey($id)) { $problems += "kernel address stream without Java row for $id" }
}
$problems += $addrMismatch

$addrTotal = @($rowLines | Where-Object { $_ -cmatch '^TOTALADDR tables=' })
if ($addrTotal.Count -ne 1) {
    $problems += 'no TOTALADDR line: the script did not finish its address pass; see headless.txt'
}
else {
    if ($addrTotal[0] -cmatch 'rows=(\d+) served=(\d+) unsupported=(\d+) fallback=(\d+) mismatch=(\d+)') {
        $addrRows = [int]$Matches[1]
        $addrServed = [int]$Matches[2]
        $addrFallback = [int]$Matches[4]
        if ($Matches[5] -ne '0') { $problems += 'TOTALADDR reports mismatching address streams' }
        if ($addrFallback -ne 0) { $problems += 'address streams fell back to Java' }
        if ($addrRows -gt 0 -and $addrServed -eq 0) {
            $problems += 'the address endpoint served no row from the kernel (bounded scans still fall back)'
        }
    }
}

$servedFromTotal = 0
$unsupportedFromTotal = 0
$fallbackFromTotal = 0
if ($totalLine[0] -cmatch 'served=(\d+) unsupported=(\d+) fallback=(\d+)') {
    $servedFromTotal = [int]$Matches[1]
    $unsupportedFromTotal = [int]$Matches[2]
    $fallbackFromTotal = [int]$Matches[3]
}
if ($servedFromTotal -eq 0) { $problems += 'no row was served by the kernel (switch or DLL off)' }

$verdict = if ($problems.Count -eq 0) { 'PASS' } else { 'FAIL' }
$summary = @(
    "RESULT: $verdict"
    "program=$Program project=$ProjectName mode=$(if ($Import) { 'import' } else { 'process' })"
    $totalLine[0]
    "columns_with_java_rows=$($java.Count) columns_refused=$($refused.Count) kernel_rows=$($kernel.Count)"
    "fallback_total=$fallbackFromTotal unsupported_total=$unsupportedFromTotal served_total=$servedFromTotal"
    "sha256=$dbBefore"
)
if ($problems.Count -gt 0) {
    $summary += 'problems:'
    $summary += @($problems | ForEach-Object { "  $_" })
}
Write-Text (Join-Path $Evidence 'verdict.txt') ($summary -join "`n")

if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Host "  $_" }
    Write-Host "RESULT: FAIL"
    exit 1
}
Write-Host "RESULT: PASS"
exit 0
