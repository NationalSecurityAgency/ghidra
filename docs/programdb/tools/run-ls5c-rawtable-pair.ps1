param(
    # Project directory that holds <ProjectName>.rep, as analyzeHeadless wants it.
    [Parameter(Mandatory)] [string]$SourceProject,
    [Parameter(Mandatory)] [string]$Program,
    [string]$ProjectName = 'verify-nojvm',
    # Corpus tag, only used to name the working copy under build/ls5c-prereq.
    [Parameter(Mandatory)] [string]$Tag,
    # `name:id` pairs written into `Calling Conventions` (see MakeCallingConventionCorpus.java).
    [string]$Corpus = 'ls5c_alpha:2,ls5c_beta:3,ls5c_high:255',
    [Parameter(Mandatory)] [string]$Evidence,
    [string]$Dbdump = '',
    [string]$Headless = ''
)

# One command for the LS-5c prerequisite: "a non-long-key table is read correctly".
#
# The two corpora carry zero `Calling Conventions` rows under -noanalysis, and a zero-row
# table proves nothing about a reader, so this script builds rows first and then compares
# the Java B+ tree with the Rust reader on the same saved database:
#   1. copy the source project, run MakeCallingConventionCorpus.java (no -readOnly: the rows
#      must reach the saved database);
#   2. take the newest .gbf the save produced;
#   3. run TableRawRowDigest.java -readOnly on that same program (JVM oracle, raw key bytes);
#   4. run `dbdump <db> --verify <oracle>` and keep its exit code.
#
# The comparison lives in Rust (dbdump --verify) and this script never decides pass/fail by
# matching text; the dbdump exit code is propagated verbatim.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$SourceProject = [IO.Path]::GetFullPath($SourceProject)
if (-not (Test-Path -LiteralPath $SourceProject)) { throw "project not found: $SourceProject" }
if (-not $Dbdump) { $Dbdump = Join-Path $repo 'native\ghidra-native\target\release\dbdump.exe' }
if (-not (Test-Path -LiteralPath $Dbdump)) { throw "dbdump not found: $Dbdump (cargo build --release)" }
if (-not $Headless) { $Headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat' }
if (-not (Test-Path -LiteralPath $Headless)) { throw "analyzeHeadless not found: $Headless" }
$scriptPath = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
if (-not [IO.Path]::IsPathRooted($Evidence)) { $Evidence = Join-Path $repo $Evidence }
$Evidence = [IO.Path]::GetFullPath($Evidence)
$work = Join-Path $repo ("build\ls5c-prereq\$Tag\project")

function Quote([string]$v) {
    if ($v -match '\s' -and -not $v.StartsWith('"')) { return '"' + $v + '"' }
    return $v
}
function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}
# NativeCommandError: dbdump writes its banner to stderr, and under
# $ErrorActionPreference='Stop' a redirected native stderr becomes terminating. Every dbdump
# call therefore goes through ProcessStartInfo, which separates the streams explicitly.
function Invoke-Dbdump([string[]]$Arguments) {
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $Dbdump
    $pinfo.Arguments = ($Arguments -join ' ')
    $pinfo.UseShellExecute = $false
    $pinfo.RedirectStandardOutput = $true
    $pinfo.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($pinfo)
    $so = $proc.StandardOutput.ReadToEndAsync()
    $se = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    return @{ Stdout = $so.Result; Stderr = $se.Result; ExitCode = $proc.ExitCode }
}
function Invoke-Headless([string[]]$ExtraArgs) {
    $args = @(
        (Quote $work), $ProjectName, '-process', (Quote $Program), '-noanalysis'
    ) + $ExtraArgs + @('-scriptPath', (Quote $scriptPath))
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $Headless
    $pinfo.Arguments = ($args -join ' ')
    $pinfo.UseShellExecute = $false
    $pinfo.RedirectStandardOutput = $true
    $pinfo.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($pinfo)
    $so = $proc.StandardOutput.ReadToEndAsync()
    $se = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $log = $so.Result + $se.Result
    if ($proc.ExitCode -ne 0) { throw "analyzeHeadless failed (exit $($proc.ExitCode)):`n$log" }
    return $log
}

if (Test-Path -LiteralPath $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path (Split-Path $work) | Out-Null
Copy-Item -Recurse -LiteralPath $SourceProject -Destination $work

$corpusLog = Invoke-Headless @('-postScript', 'MakeCallingConventionCorpus.java', (Quote $Corpus))
$corpusLines = @($corpusLog -split "`r?`n" | Where-Object { $_ -match 'CORPUS ' -or $_ -match 'Save succeeded' })

$dbDir = Join-Path $work "$ProjectName.rep\idata\00\~00000000.db"
if (-not (Test-Path -LiteralPath $dbDir)) { throw "the saved database directory is missing: $dbDir" }
$database = (Get-ChildItem -LiteralPath $dbDir -Filter '*.gbf' |
    Sort-Object LastWriteTime | Select-Object -Last 1).FullName
if (-not $database) { throw "no .gbf under $dbDir" }

$tables = 'Calling Conventions,Function Definitions,Function Parameters'
$digestLog = Invoke-Headless @('-readOnly', '-postScript', 'TableRawRowDigest.java', (Quote $tables))
$digestLines = @($digestLog -split "`r?`n" | Where-Object { $_ -match 'DIGEST ' } |
    ForEach-Object { if ($_ -match '(DIGEST .+?)\s*\((?:[\w$]+\.java):\d+\)\s*$') { $Matches[1] } elseif ($_ -match '(DIGEST .+)$') { $Matches[1].Trim() } })
$digestLines = @($digestLines | Where-Object { $_ })
if (-not $digestLines) { throw "TableRawRowDigest.java produced no DIGEST line:`n$digestLog" }
$kept = @($digestLines | Where-Object { $_ -notmatch 'count=0 ' })
$dropped = @($digestLines | Where-Object { $_ -match 'count=0 ' })
if (-not $kept) { throw "every digest has count=0, nothing to verify`n$digestLog" }

# The digest proves the bytes, not the order a human can see: print the raw rows too, so the
# report shows where a high key (0xff) lands relative to 0x02. `ByteField.compareTo` is a
# signed compare, so the Java tree puts 0xff first; the reader must agree.
# `2>&1` because dbdump writes its "N tables in ..." banner to stderr, which under
# $ErrorActionPreference='Stop' would abort the run through NativeCommandError.
$rawOut = ((Invoke-Dbdump @($database, '--raw', (Quote 'Calling Conventions'))).Stdout -split "`r?`n" |
    Where-Object { $_ -match '^RAW ' }) -join "`r`n"

$dbSha = (Get-FileHash -LiteralPath $database -Algorithm SHA256).Hash
$identity = ((Invoke-Dbdump @($database, '--identity')).Stdout).Trim()
if ($identity -notmatch '^IDENTITY basename=(\S+) bytes=(\d+) fnv=([0-9a-f]{16})$') {
    throw "dbdump --identity did not report a fingerprint: '$identity'"
}
$dbBytes = $Matches[2]
$oracle = Join-Path ([IO.Path]::GetTempPath()) ("ls5c-rawtable-oracle-" + [guid]::NewGuid().ToString('N') + '.txt')
$provenance = ($identity -replace '^IDENTITY ', '# db ') +
    " sha256=$dbSha produced=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) by=$([IO.Path]::GetFileName($PSCommandPath))"
Write-Text $oracle ($provenance + "`r`n" + ($kept -join "`r`n") + "`r`n")

$pinfo = New-Object System.Diagnostics.ProcessStartInfo
$pinfo.FileName = $Dbdump
$pinfo.Arguments = ((Quote $database) + ' --verify ' + (Quote $oracle))
$pinfo.UseShellExecute = $false
$pinfo.RedirectStandardOutput = $true
$pinfo.RedirectStandardError = $true
$proc = [System.Diagnostics.Process]::Start($pinfo)
$so = $proc.StandardOutput.ReadToEndAsync()
$se = $proc.StandardError.ReadToEndAsync()
$proc.WaitForExit()
$stdout = $so.Result
$stderr = $se.Result
$code = $proc.ExitCode

if ($dbSha -and $stdout -notmatch [regex]::Escape($dbSha)) {
    throw "dbdump did not report the oracle's database sha256 ($dbSha), so its provenance check did not run:`n$stdout"
}

New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
Copy-Item -LiteralPath $oracle -Destination (Join-Path $Evidence 'rawtable-oracle.txt') -Force
$report = @()
$report += "tag: $Tag"
$report += "source-project: $SourceProject"
$report += "database: $database"
$report += "db-sha256: $dbSha"
$report += "db-bytes: $dbBytes"
$report += "corpus: $Corpus"
$report += "tables: $tables"
$report += "dbdump: $Dbdump"
$report += "command: $($pinfo.Arguments)"
$report += "oracle digests: $($kept.Count) kept, $($dropped.Count) dropped for count=0"
foreach ($line in $dropped) { $report += "dropped: $line" }
$report += "exit: $code"
$report += ''
$report += '-- stdout --'
$report += $stdout.TrimEnd()
$report += '-- stderr --'
$report += $stderr.TrimEnd()
$report += '-- raw rows --'
$report += $rawOut
$report += '-- corpus pass --'
$report += ($corpusLines -join "`r`n")
$report += ''
$report += '-- digest pass --'
$report += ($digestLines -join "`r`n")
Write-Text (Join-Path $Evidence 'verify.txt') (($report -join "`r`n") + "`r`n")

Write-Host $stdout.TrimEnd()
if ($stderr) { [Console]::Error.WriteLine($stderr.TrimEnd()) }
Write-Host "evidence: $Evidence"
exit $code
