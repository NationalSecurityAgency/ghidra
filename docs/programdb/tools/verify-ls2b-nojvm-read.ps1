param(
    # Corpus binary to import with the Java engine (-noanalysis) when -Database is not given.
    [string]$Corpus = '',
    # Existing .gbf produced by this worktree's Java engine leg. -Corpus and -Database are
    # alternatives: pass -Corpus to import first, or pass -Database/-Project/-Program to
    # reuse an already imported database (rawkey mode).
    [string]$Database = '',
    # Directory that holds <ProjectName>.rep, as analyzeHeadless wants it.
    [string]$Project = '',
    [string]$ProjectName = 'p',
    # Program name inside the project (the file name of the imported corpus).
    [string]$Program = '',
    # Evidence output directory. Empty = docs/programdb/evidence/ls2b-m1/<yyyymmdd>-nojvm-<label>/
    [string]$Evidence = '',
    # Short corpus label used in the default evidence directory name (e.g. npp, shell32).
    [string]$Label = '',
    # dbdump location. Empty = native\ghidra-native\build\rust-target\release\dbdump.exe
    # (this worktree's actual build output; the two older scripts still point at target\release).
    [string]$Dbdump = '',
    [string]$Headless = ''
)

# LS-2b M1 (T3b) no-JVM gate for the Comment History main table and its #0 index, on ONE file:
#   1. import the corpus with the Java engine leg (-noanalysis, native backends off), unless
#      -Database already points at a Java-engine database from this worktree;
#   2. digest BOTH tables with analyzeHeadless -readOnly, checking the database SHA256 before
#      and after every pass (TableDigest.java for the main table, TableRawDigest.java for #0);
#   3. build TWO oracles, each stamped with the same-file provenance header (--identity +
#      SHA256, copied from verify-rawkey-read.ps1) so dbdump --verify refuses a foreign
#      database instead of reporting reader failures that are really file mixing;
#   4. run `dbdump --verify` twice (main table, #0 index, each with its own oracle) and let
#      each exit code decide.
#
# Why same-file, and why not --raw/--tables: CommentHistoryAdapterV0 stamps every main-table
# row with a wall-clock Date, so a cross-file bodyfnv comparison is meaningless by construction
# (see native_reader.rs / dbdump.rs). Both sides must read the bytes of one .gbf. The #0 index
# holds several thousand keys, so --raw cannot carry it; --verify/--digest digests are the way.
#
# count=0 is a FAIL here, not a silent drop: both tables are expected non-empty on a real
# import, and an empty table proves nothing about a reader. The rawkey script's drop rule is
# kept visible in the evidence file but never allowed to pass silently.
#
# The comparison itself lives in Rust (dbdump --verify); this script only orchestrates and
# never decides pass/fail by matching text. The dbdump exit code is propagated verbatim.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path

function Quote([string]$v) {
    if ($v -match '\s' -and -not $v.StartsWith('"')) { return '"' + $v + '"' }
    return $v
}
function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}
function Get-DigestLines([string]$Log, [string]$ScriptName) {
    # TableDigest/TableRawDigest print "DIGEST ..." possibly followed by a scripts-logger
    # suffix "(TableDigest.java:60)" when headless logs the script output. Nullable.
    @($Log -split "`r?`n" | Where-Object { $_ -match 'DIGEST ' } |
        ForEach-Object {
            if ($_ -match '(DIGEST .+?)\s*\((?:TableDigest\.java|TableRawDigest\.java|\w+\.java):\d+\)\s*$') { $Matches[1].Trim() }
            elseif ($_ -match '(DIGEST .+)$') { $Matches[1].Trim() }
        } | Where-Object { $_ })
}
function Run-Process([string]$FileName, [string]$Arguments) {
    # Returns @{ Stdout; Stderr; ExitCode; Arguments }. Redirected streams are read async so a
    # chatty child cannot deadlock on a full pipe buffer.
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $FileName
    $pinfo.Arguments = $Arguments
    $pinfo.UseShellExecute = $false
    $pinfo.RedirectStandardOutput = $true
    $pinfo.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($pinfo)
    $so = $proc.StandardOutput.ReadToEndAsync()
    $se = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    @{ Stdout = $so.Result; Stderr = $se.Result; ExitCode = $proc.ExitCode; Arguments = $Arguments }
}

# ---- resolve inputs (rawkey mode) ----
if (-not $Dbdump) { $Dbdump = Join-Path $repo 'native\ghidra-native\build\rust-target\release\dbdump.exe' }
if (-not (Test-Path -LiteralPath $Dbdump)) {
    throw "dbdump not found: $Dbdump (build it with: cargo build --release --offline in native\ghidra-native, or pass -Dbdump)"
}
if (-not $Headless) { $Headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat' }
if (-not (Test-Path -LiteralPath $Headless)) { throw "analyzeHeadless not found: $Headless" }
$scriptPath = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'

$importLog = ''
if ($Corpus) {
    # Import mode: Java engine leg, -noanalysis, native backends off (run-l2-baseline-pair.ps1
    # java branch). The database lands under build\ls2b-baseline\<label>\ (git-ignored), never
    # inside the evidence directory, and an existing import is never silently reused.
    $Corpus = [IO.Path]::GetFullPath($Corpus)
    if (-not (Test-Path -LiteralPath $Corpus)) { throw "corpus not found: $Corpus" }
    $corpusItem = Get-Item -LiteralPath $Corpus
    if (-not $Label) { $Label = [IO.Path]::GetFileNameWithoutExtension($corpusItem.Name) }
    $baselineRoot = Join-Path $repo ("build\ls2b-baseline\$Label")
    $project = Join-Path $baselineRoot 'project'
    if (-not $Project) { $Project = $project }
    if (-not $Program) { $Program = $corpusItem.Name }
    if (-not $Database) {
        if (Test-Path -LiteralPath $baselineRoot) {
            throw "baseline already exists: $baselineRoot. Remove it first or pass -Database to reuse it - an existing import must never be reused silently."
        }
        New-Item -ItemType Directory -Force -Path $Project | Out-Null
        # Java engine leg: engines explicitly off, exactly as run-l2-baseline-pair.ps1 does it.
        $savedOptions = $env:GHIDRA_JAVA_OPTIONS
        $hadOptions = Test-Path Env:GHIDRA_JAVA_OPTIONS
        try {
            $env:GHIDRA_JAVA_OPTIONS = '-Xmx4g --enable-native-access=ALL-UNNAMED'
            $importArgs = @((Quote $Project), $ProjectName, '-import', (Quote $Corpus), '-noanalysis') -join ' '
            $import = Run-Process $Headless $importArgs
            $importLog = $import.Stdout + $import.Stderr
            if ($import.ExitCode -ne 0) { throw "Java-engine import failed (exit $($import.ExitCode)); see evidence import log`n$importLog" }
        } finally {
            if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $savedOptions } else { Remove-Item Env:GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
        }
        # .gbf lands during JVM shutdown; bounded-wait for it, largest wins.
        $gbf = $null
        for ($attempt = 0; $attempt -lt 10 -and -not $gbf; $attempt++) {
            if ($attempt -gt 0) { Start-Sleep -Milliseconds 500 }
            $gbf = Get-ChildItem -Path $Project -Recurse -Filter '*.gbf' -Force |
                Sort-Object Length -Descending | Select-Object -First 1
        }
        if (-not $gbf) { throw "no .gbf produced under $Project; import log:`n$importLog" }
        $Database = $gbf.FullName
    }
}
if (-not $Database) { throw "either pass -Corpus <exe> (import first) or -Database <db.1.gbf> with -Project/-Program (rawkey mode)" }
$Database = [IO.Path]::GetFullPath($Database)
if (-not (Test-Path -LiteralPath $Database)) { throw "database not found: $Database" }
if (-not $Project -or -not $Program) { throw "-Project and -Program are required to digest the Java oracle" }
$Project = [IO.Path]::GetFullPath($Project)
if (-not (Test-Path -LiteralPath $Project)) { throw "project directory not found: $Project" }
if (-not $Label) { $Label = 'corpus' }

$dbShaBefore = (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash
# bytes + FNV-1a of the whole file, taken from dbdump itself so there is one implementation
# (rawkey provenance header, copied verbatim).
$identity = (& $Dbdump $Database --identity 2>$null | Out-String).Trim()
if ($identity -notmatch '^IDENTITY basename=(\S+) bytes=(\d+) fnv=([0-9a-f]{16})$') {
    throw "dbdump --identity did not report the database fingerprint: '$identity'. Rebuild it with cargo build --release in native\ghidra-native."
}
$dbBytes = $Matches[2]

if (-not $Evidence) {
    $Evidence = Join-Path $repo ("docs\programdb\evidence\ls2b-m1\{0}-nojvm-{1}" -f (Get-Date -Format 'yyyyMMdd'), $Label)
}
if (-not [IO.Path]::IsPathRooted($Evidence)) { $Evidence = Join-Path $repo $Evidence }
$Evidence = [IO.Path]::GetFullPath($Evidence)
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null

# One provenance header for both oracles: both digests describe the same file, and --verify
# refuses a foreign database before comparing any digest.
$provenance = ($identity -replace '^IDENTITY ', '# db ') +
    " sha256=$dbShaBefore produced=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) " +
    "by=$([IO.Path]::GetFileName($PSCommandPath))"

# ---- Java oracle pass 1: main table (TableDigest.java), -readOnly, SHA256-guarded ----
$headlessArgsMain = @(
    (Quote $Project), $ProjectName, '-process', (Quote $Program), '-noanalysis', '-readOnly',
    '-scriptPath', (Quote $scriptPath), '-postScript', 'TableDigest.java', (Quote 'Comment History')
)
$hashBeforeMain = (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash
$mainRun = Run-Process $Headless ($headlessArgsMain -join ' ')
$mainLog = $mainRun.Stdout + $mainRun.Stderr
$hashAfterMain = if (Test-Path -LiteralPath $Database) { (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash } else { '' }
if ($hashAfterMain -ne $hashBeforeMain) {
    throw ("the Java pass (TableDigest) changed $Database (hash $hashBeforeMain -> '$hashAfterMain'): " +
        "a saved program rewrote the database, so the two digests would describe different bytes. Run the oracle on a copy of the project.")
}
if ($mainRun.ExitCode -ne 0) { throw "TableDigest headless failed (exit $($mainRun.ExitCode))`n$mainLog" }
$mainLinesAll = @(Get-DigestLines $mainLog 'TableDigest.java')
if (-not $mainLinesAll) { throw "TableDigest.java produced no DIGEST line; see headless output`n$mainLog" }
$mainLines = @($mainLinesAll | Where-Object { $_ -match '^DIGEST Comment History\s' })
if (-not $mainLines) { throw "no 'DIGEST Comment History ...' line from TableDigest.java`n$mainLog" }
if ($mainLines.Count -ne 1) { throw "expected exactly one Comment History digest line, got $($mainLines.Count)`n$($mainLines -join "`n")" }
if ($mainLines[0] -match 'count=0\s') {
    throw "Comment History main table has count=0 on this import - an empty table proves nothing about a reader, refusing to pass silently.`n$($mainLines[0])"
}
if ($mainLines[0] -match 'missing=1') { throw "Comment History main table missing in this database.`n$($mainLines[0])" }
$oracleMain = Join-Path ([IO.Path]::GetTempPath()) ("ls2b-oracle-main-" + [guid]::NewGuid().ToString('N') + '.txt')
Write-Text $oracleMain ($provenance + "`r`n" + ($mainLines -join "`r`n") + "`r`n")

# ---- Java oracle pass 2: #0 index (TableRawDigest.java), -readOnly, SHA256-guarded ----
$headlessArgsIndex = @(
    (Quote $Project), $ProjectName, '-process', (Quote $Program), '-noanalysis', '-readOnly',
    '-scriptPath', (Quote $scriptPath), '-postScript', 'TableRawDigest.java', (Quote 'Comment History')
)
$hashBeforeIndex = (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash
$indexRun = Run-Process $Headless ($headlessArgsIndex -join ' ')
$indexLog = $indexRun.Stdout + $indexRun.Stderr
$hashAfterIndex = if (Test-Path -LiteralPath $Database) { (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash } else { '' }
if ($hashAfterIndex -ne $hashBeforeIndex) {
    throw ("the Java pass (TableRawDigest) changed $Database (hash $hashBeforeIndex -> '$hashAfterIndex'): " +
        "a saved program rewrote the database, so the two digests would describe different bytes. Run the oracle on a copy of the project.")
}
if ($indexRun.ExitCode -ne 0) { throw "TableRawDigest headless failed (exit $($indexRun.ExitCode))`n$indexLog" }
$indexLinesAll = @(Get-DigestLines $indexLog 'TableRawDigest.java')
if (-not $indexLinesAll) { throw "TableRawDigest.java produced no DIGEST line; see headless output`n$indexLog" }
$indexLines = @($indexLinesAll | Where-Object { $_ -match '^DIGEST Comment History#0\s' })
if (-not $indexLines) { throw "no 'DIGEST Comment History#0 ...' line from TableRawDigest.java`n$indexLog" }
if ($indexLines.Count -ne 1) { throw "expected exactly one Comment History#0 digest line, got $($indexLines.Count)`n$($indexLines -join "`n")" }
if ($indexLines[0] -match 'count=0\s') {
    throw "Comment History#0 has count=0 on this import - an empty index proves nothing about a reader, refusing to pass silently.`n$($indexLines[0])"
}
if ($indexLines[0] -match 'missing=1') { throw "Comment History#0 missing in this database.`n$($indexLines[0])" }
$oracleIndex = Join-Path ([IO.Path]::GetTempPath()) ("ls2b-oracle-index-" + [guid]::NewGuid().ToString('N') + '.txt')
Write-Text $oracleIndex ($provenance + "`r`n" + ($indexLines -join "`r`n") + "`r`n")

# ---- Rust verify, twice, each with its own oracle; each exit code decides ----
function Invoke-Verify([string]$OraclePath, [string]$OracleLabel) {
    $run = Run-Process $Dbdump ((Quote $Database) + ' --verify ' + (Quote $OraclePath))
    # Rust must report the oracle's database sha256 back: otherwise its provenance check did
    # not run and a foreign database could be misreported as a reader failure (rawkey rule).
    if ($dbShaBefore -and $run.Stdout -notmatch [regex]::Escape($dbShaBefore)) {
        throw "dbdump did not report the oracle's database sha256 ($dbShaBefore) for $OracleLabel, so its provenance check did not run and a foreign database could be reported as a failure. Rebuild it with cargo build --release in native\ghidra-native.`n$($run.Stdout)"
    }
    return $run
}
$mainVerify = Invoke-Verify $oracleMain 'oracle-main'
$indexVerify = Invoke-Verify $oracleIndex 'oracle-index'

# ---- evidence ----
Copy-Item -LiteralPath $oracleMain -Destination (Join-Path $Evidence 'oracle-main.txt') -Force
Copy-Item -LiteralPath $oracleIndex -Destination (Join-Path $Evidence 'oracle-index.txt') -Force
function Write-VerifyReport([string]$Path, [string]$OracleLabel, $VerifyRun, [string]$HeadlessLog, [string]$HeadlessArgsLine) {
    $report = @()
    $report += "db: $Database"
    $report += "db-sha256: $dbShaBefore"
    $report += "db-bytes: $dbBytes"
    $report += "tables: Comment History (main), Comment History#0 (index)"
    $report += "oracle: $OracleLabel"
    $report += "dbdump: $Dbdump"
    $report += "command: $($VerifyRun.Arguments)"
    $report += "headless-command: $HeadlessArgsLine"
    $report += "exit: $($VerifyRun.ExitCode)"
    $report += ''
    $report += '-- stdout --'
    $report += $VerifyRun.Stdout.TrimEnd()
    $report += '-- stderr --'
    $report += $VerifyRun.Stderr.TrimEnd()
    if ($importLog) { $report += '-- import (Java engine, -noanalysis) --'; $report += $importLog.TrimEnd() }
    $report += '-- headless --'
    $report += $HeadlessLog.TrimEnd()
    Write-Text $Path (($report -join "`r`n") + "`r`n")
}
Write-VerifyReport (Join-Path $Evidence 'verify-main.txt') 'oracle-main.txt' $mainVerify $mainLog ($headlessArgsMain -join ' ')
Write-VerifyReport (Join-Path $Evidence 'verify-index.txt') 'oracle-index.txt' $indexVerify $indexLog ($headlessArgsIndex -join ' ')

Write-Host $mainVerify.Stdout.TrimEnd()
if ($mainVerify.Stderr) { [Console]::Error.WriteLine($mainVerify.Stderr.TrimEnd()) }
Write-Host $indexVerify.Stdout.TrimEnd()
if ($indexVerify.Stderr) { [Console]::Error.WriteLine($indexVerify.Stderr.TrimEnd()) }
Write-Host "evidence: $Evidence"
# Either verify failing fails the gate; the first non-zero code is propagated verbatim.
if ($mainVerify.ExitCode -ne 0) { exit $mainVerify.ExitCode }
exit $indexVerify.ExitCode
