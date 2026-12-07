param(
    [string]$Worktree = 'D:\prog\github\ghidra',
    [string]$MainRepo = 'D:\prog\github\ghidra',
    [string]$Corpus = 'C:\Program Files\Notepad++\notepad++.exe',
    [string]$Evidence = '',
    [switch]$NoAnalysis,
    # Keep the temporary project so the program's own database file can be handed to tools
    # that read it without a JVM (dbdump).  Without this the .gbf is deleted with the project.
    [switch]$KeepProject
)

# Stage-A table inventory: import one program with the native table and memory engines
# switched on, then run TableReport to print, per table, the storage engine, the row count
# and the key type.  Read-only apart from the temporary runtime swap below.
#
# Why this exists: the next L2 slice is chosen by "how much of the domain's storage is
# already served by the kernel", and that is a runtime fact, not a static one.  The report
# also tells us where the native whitelist stops (non-long-key tables stay Java) and how
# many rows each domain really holds.
#
# The runtime swap copies this worktree's jars and DLL over the main checkout's copies so
# the headless run executes this tree's code, and restores them in a finally block that
# verifies every restored file by hash.  A build-id mismatch disables the native backends
# silently, so the report is treated as invalid (loud failure) if the log shows one.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
$main = (Resolve-Path $MainRepo).Path
if (-not $Evidence) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $mode = if ($NoAnalysis) { 'noanalysis' } else { 'analysis' }
    $Evidence = Join-Path $repo "docs\programdb\evidence\l1-tables\$stamp-table-report-$mode"
}
$Evidence = [IO.Path]::GetFullPath($Evidence)
if (Test-Path $Evidence) { Remove-Item -Recurse -Force $Evidence }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null

$build = Join-Path $repo 'build\l1-table-report'
New-Item -ItemType Directory -Force -Path $build | Out-Null
$project = Join-Path $build ('proj-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $project | Out-Null
$headless = Join-Path $main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$scripts = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, $utf8)
}

if (-not (Test-Path $headless)) { throw "analyzeHeadless missing: $headless" }

# ---------------------------------------------------------------- provenance

$head = (& git -C $repo rev-parse HEAD).Trim()
$branch = (& git -C $repo branch --show-current).Trim()
$corpusItem = Get-Item -LiteralPath $Corpus
$corpusHash = (Get-FileHash -LiteralPath $Corpus -Algorithm SHA256).Hash
[pscustomobject]@{
    schemaVersion = 1
    generatedAtUtc = [DateTime]::UtcNow.ToString('o')
    worktree = $repo
    branch = $branch
    head = $head
    analysis = (-not $NoAnalysis)
    corpus = [pscustomobject]@{ path = $corpusItem.FullName; length = $corpusItem.Length; sha256 = $corpusHash }
} | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $Evidence 'source-hashes.json')

# ---------------------------------------------------------------- runtime swap

$pairs = @(
    @{ Source = (Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar');
       Target = (Join-Path $main 'Ghidra\Framework\DB\build\libs\DB.jar'); Name = 'DB.jar' },
    @{ Source = (Join-Path $repo 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar');
       Target = (Join-Path $main 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'); Name = 'SoftwareModeling.jar' },
    @{ Source = (Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll');
       Target = (Join-Path $main 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'); Name = 'ghidra_native.dll' }
)
$backup = Join-Path $build 'runtime-backup'
New-Item -ItemType Directory -Force -Path $backup | Out-Null
$swaps = @()
foreach ($pair in $pairs) {
    if (-not (Test-Path $pair.Source)) { throw "missing build output: $($pair.Source)" }
    $srcHash = (Get-FileHash -LiteralPath $pair.Source).Hash
    $dstHash = (Get-FileHash -LiteralPath $pair.Target).Hash
    if ($srcHash -eq $dstHash) { continue }
    Copy-Item -LiteralPath $pair.Target -Destination (Join-Path $backup $pair.Name) -Force
    $swaps += $pair
}
Write-Text (Join-Path $Evidence 'runtime-swap.txt') (
    ($swaps | ForEach-Object { "swap $($_.Name): $($_.Source) -> $($_.Target)" }) -join "`r`n")

function Restore-Runtime {
    foreach ($pair in $swaps) {
        $saved = Join-Path $backup $pair.Name
        Copy-Item -LiteralPath $saved -Destination $pair.Target -Force
        if ((Get-FileHash -LiteralPath $saved).Hash -ne (Get-FileHash -LiteralPath $pair.Target).Hash) {
            throw "runtime restore mismatch: $($pair.Target)"
        }
    }
}

# ---------------------------------------------------------------- run

$dll = $pairs[2].Target
$common = "-Xmx4g -Dghidra.db.nativeBufferMgr.dll=$dll -Dghidra.native.kernel.dll=$dll " +
    "-Dghidra.db.nativeTable.dll=$dll -Dghidra.db.nativeMem.dll=$dll " +
    "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
    "-Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true " +
    "-Dghidra.db.nativeMem.enabled=true"
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$log = Join-Path $Evidence 'headless.log'
try {
    foreach ($pair in $swaps) {
        Copy-Item -LiteralPath $pair.Source -Destination $pair.Target -Force
    }
    $env:GHIDRA_JAVA_OPTIONS = $common
    # Paths with spaces must be quoted: analyzeHeadless splits its own command line, and an
    # unquoted "C:\Program Files\..." corpus turns into "C:\Program" + "not a valid directory".
    $quote = {
        param([string]$value)
        if ($value -match '\s' -and -not $value.StartsWith('"')) { return '"' + $value + '"' }
        return $value
    }
    $arguments = @(
        (& $quote $project), 'l1tables', '-import', (& $quote $Corpus),
        '-scriptPath', (& $quote $scripts), '-postScript', 'TableReport.java'
    )
    if (-not $KeepProject) { $arguments += '-deleteProject' }
    if ($NoAnalysis) { $arguments += '-noanalysis' }
    Write-Text (Join-Path $Evidence 'command.txt') ("analyzeHeadless.bat " + ($arguments -join ' '))
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $headless
    $info.Arguments = ($arguments -join ' ')
    $info.WorkingDirectory = $build
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $text = $stdoutTask.Result + $stderrTask.Result
    Write-Text $log $text
    if ($process.ExitCode -ne 0) { throw "headless failed exit=$($process.ExitCode) log=$log" }
}
finally {
    if ($null -eq $oldOptions) { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
    else { $env:GHIDRA_JAVA_OPTIONS = $oldOptions }
    Restore-Runtime
}

# ---------------------------------------------------------------- validity guards

$text = [IO.File]::ReadAllText($log)
if ($text -match 'build-id mismatch') { throw 'a native backend was disabled by a build-id mismatch; the report would be wrong' }
if ($text -match 'native (buffer-manager|table|memory) backend disabled') { throw 'a native backend reported itself disabled; the report would be wrong' }
if ($text -notmatch '\[TBLSUM\] total=') { throw 'TableReport produced no summary line' }

# ---------------------------------------------------------------- parse

$tables = @()
foreach ($line in ($text -split "`r?`n")) {
    $m = [regex]::Match($line, '\[TBL\] name="(?<name>[^"]+)" ver=(?<ver>-?\d+) fields=(?<fields>-?\d+) key=(?<key>\S+) varLen=(?<var>\S+) rows=(?<rows>-?\d+) engine=(?<engine>\S+)')
    if ($m.Success) {
        $tables += [pscustomobject][ordered]@{
            name = $m.Groups['name'].Value
            version = [int]$m.Groups['ver'].Value
            fields = [int]$m.Groups['fields'].Value
            keyType = $m.Groups['key'].Value
            variableKey = $m.Groups['var'].Value
            rows = [int]$m.Groups['rows'].Value
            engine = $m.Groups['engine'].Value
        }
    }
}
$sum = [regex]::Match($text, '\[TBLSUM\] total=(?<t>\d+) native=(?<n>\d+) java=(?<j>\d+)')
[pscustomobject]@{
    schemaVersion = 1
    generatedAtUtc = [DateTime]::UtcNow.ToString('o')
    analysis = (-not $NoAnalysis)
    total = [int]$sum.Groups['t'].Value
    native = [int]$sum.Groups['n'].Value
    java = [int]$sum.Groups['j'].Value
    nativeRows = ($tables | Where-Object { $_.engine -eq 'native' } | Measure-Object -Property rows -Sum).Sum
    tables = $tables
} | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 (Join-Path $Evidence 'tables.json')

$report = @()
$report += "corpus: $($corpusItem.FullName) ($($corpusItem.Length) B) sha256=$corpusHash"
$report += "analysis: $(-not $NoAnalysis)   head: $head ($branch)"
$report += "total=$($tables.Count) native=$($tables | Where-Object engine -eq 'native' | Measure-Object | Select-Object -ExpandProperty Count) java=$($tables | Where-Object engine -eq 'java' | Measure-Object | Select-Object -ExpandProperty Count)"
$report += ''
$report += ($tables | Sort-Object engine, name | ForEach-Object {
        "{0,-8} {1,8} rows  {2,-10} {3,2} fields  {4}" -f $_.engine, $_.rows, $_.keyType, $_.fields, $_.name })
Write-Text (Join-Path $Evidence 'tables.txt') ($report -join "`r`n")
if ($KeepProject) {
    $gbf = Get-ChildItem -LiteralPath $project -Recurse -Filter *.gbf -File -ErrorAction SilentlyContinue |
        Sort-Object Length -Descending
    Write-Text (Join-Path $Evidence 'project.txt') (
        ("project: " + $project + "`r`n" + (($gbf | ForEach-Object { "gbf: " + $_.FullName + "  " + $_.Length + " B" }) -join "`r`n")))
    Write-Host ("project kept: " + $project)
    foreach ($f in $gbf) { Write-Host ("gbf: " + $f.FullName + "  " + $f.Length + " B") }
}
else {
    Remove-Item -Recurse -Force $project -ErrorAction SilentlyContinue
}
Write-Host "evidence: $Evidence"
Get-Content (Join-Path $Evidence 'tables.txt') | Select-Object -First 60
